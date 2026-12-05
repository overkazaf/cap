package wailsgui

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/redaction"
	"github.com/overkazaf/cap/internal/store/sqlite"
	"github.com/overkazaf/cap/internal/types"
)

func newTestExpertToolsApp(t *testing.T, flows ...*types.Flow) *App {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	capDir := filepath.Join(home, ".cap")
	if err := os.MkdirAll(capDir, 0o755); err != nil {
		t.Fatalf("mkdir capDir: %v", err)
	}
	flowMap := make(map[string]*types.Flow, len(flows))
	for _, f := range flows {
		if f != nil && f.ID != "" {
			flowMap[f.ID] = f
		}
	}
	app := &App{
		store:            &memFlowStore{flows: flowMap},
		certDir:          capDir,
		events:           NewEventBus(),
		settings:         loadSettings(filepath.Join(capDir, "settings.json")),
		tlsErrors:        map[string]int{},
		connectedDevices: map[string]*connectedDeviceSession{},
		staleDevices:     map[string]bool{},
	}
	t.Cleanup(func() {
		app.mu.Lock()
		aiMgr := app.aiMgr
		pipelineMgr := app.pipelineMgr
		retoolsMgr := app.retoolsMgr
		gatewayMgr := app.gatewayMgr
		app.mu.Unlock()
		if aiMgr != nil {
			aiMgr.CancelAllAgents()
			aiMgr.CancelAllHarnesses()
		}
		if pipelineMgr != nil {
			pipelineMgr.CancelIntake()
		}
		if retoolsMgr != nil {
			retoolsMgr.Shutdown()
		}
		if gatewayMgr != nil {
			_ = gatewayMgr.Shutdown()
		}
	})
	return app
}

func TestExpertToolSpecsAndRoleFilters(t *testing.T) {
	specs := expertToolSpecs()
	exported := ExpertToolSpecs()

	if len(specs) != 19 {
		t.Fatalf("expertToolSpecs() len = %d, want 19", len(specs))
	}
	if len(exported) != 19 {
		t.Fatalf("ExpertToolSpecs() len = %d, want 19", len(exported))
	}

	seen := make(map[string]bool, len(specs))
	for _, sp := range specs {
		if sp.Name == "" || sp.Description == "" || sp.ArgsHint == "" {
			t.Fatalf("incomplete tool spec: %+v", sp)
		}
		if seen[sp.Name] {
			t.Fatalf("duplicate tool spec name %q", sp.Name)
		}
		seen[sp.Name] = true
	}

	expectedAll := []string{
		// 11 existing
		"apk_intake", "device_status", "device_connect", "device_install_launch",
		"frida_status", "frida_run_hook", "flows_inspect", "static_analyze_so",
		"deobf_scan", "record_finding", "shell_probe",
		// 8 new
		"jadx_search_source", "disasm_function", "flow_detail", "crypto_analyze",
		"emulate_run", "verify_parity", "promote_gateway", "export_deployment",
	}
	for _, name := range expectedAll {
		if !seen[name] {
			t.Errorf("expertToolSpecs() missing expected tool %q", name)
		}
	}

	toolNames := func(list []ai.AgentToolSpec) []string {
		out := make([]string, len(list))
		for i, sp := range list {
			out[i] = sp.Name
		}
		sort.Strings(out)
		return out
	}

	roleCases := []struct {
		role string
		want []string
	}{
		{
			role: "static-analyst",
			want: []string{
				"apk_intake", "crypto_analyze", "deobf_scan", "disasm_function",
				"jadx_search_source", "record_finding", "shell_probe", "static_analyze_so",
			},
		},
		{
			role: "dynamic-debugger",
			want: []string{
				"device_connect", "device_install_launch", "device_status", "flow_detail",
				"flows_inspect", "frida_run_hook", "frida_status", "record_finding", "shell_probe",
			},
		},
		{
			role: "algo-restorer",
			want: []string{
				"crypto_analyze", "disasm_function", "emulate_run", "flow_detail",
				"flows_inspect", "jadx_search_source", "record_finding", "static_analyze_so", "verify_parity",
			},
		},
		{
			role: "service-deployer",
			want: []string{
				"export_deployment", "flow_detail", "flows_inspect",
				"promote_gateway", "record_finding", "verify_parity",
			},
		},
	}

	for _, tc := range roleCases {
		got := toolNames(filterToolsForRole(tc.role, specs))
		sort.Strings(tc.want)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("filterToolsForRole(%q) = %v, want %v", tc.role, got, tc.want)
		}
		// Verify case-insensitive / whitespace trimming too.
		gotUpper := toolNames(filterToolsForRole("  "+strings.ToUpper(tc.role)+"  ", specs))
		if !reflect.DeepEqual(gotUpper, tc.want) {
			t.Errorf("filterToolsForRole(upper %q) = %v, want %v", tc.role, gotUpper, tc.want)
		}
	}

	// Unknown and empty roles return all tools.
	for _, unknown := range []string{"", "unknown-role", "generalist"} {
		got := filterToolsForRole(unknown, specs)
		if len(got) != len(specs) {
			t.Errorf("filterToolsForRole(%q) len = %d, want %d", unknown, len(got), len(specs))
		}
	}
}

func TestWithDeviceLockSerializesAndHonorsContext(t *testing.T) {
	// Verify exact device-locked tool classification.
	for _, locked := range []string{"device_connect", "device_install_launch", "frida_run_hook", "frida_status"} {
		if !isDeviceLockedTool(locked) {
			t.Errorf("expected %q to be device-locked", locked)
		}
	}
	for _, parallel := range []string{"jadx_search_source", "disasm_function", "static_analyze_so", "deobf_scan", "crypto_analyze", "emulate_run", "verify_parity", "promote_gateway", "export_deployment"} {
		if isDeviceLockedTool(parallel) {
			t.Errorf("expected %q to run in parallel without device lock", parallel)
		}
	}

	var active int32
	var maxActive int32
	var wg sync.WaitGroup
	const workers = 8
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := withDeviceLock(context.Background(), func() (string, error) {
				cur := atomic.AddInt32(&active, 1)
				for {
					prev := atomic.LoadInt32(&maxActive)
					if cur <= prev || atomic.CompareAndSwapInt32(&maxActive, prev, cur) {
						break
					}
				}
				time.Sleep(5 * time.Millisecond)
				atomic.AddInt32(&active, -1)
				return "ok", nil
			})
			if err != nil {
				t.Errorf("withDeviceLock error: %v", err)
			}
		}()
	}
	wg.Wait()
	if got := atomic.LoadInt32(&maxActive); got != 1 {
		t.Fatalf("withDeviceLock max concurrent = %d, want 1", got)
	}

	// Verify context cancellation while lock is held.
	entered := make(chan struct{})
	release := make(chan struct{})
	doneHolder := make(chan struct{})
	go func() {
		defer close(doneHolder)
		_, _ = withDeviceLock(context.Background(), func() (string, error) {
			close(entered)
			<-release
			return "held", nil
		})
	}()
	<-entered

	cancelCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := withDeviceLock(cancelCtx, func() (string, error) {
		return "should-not-run", nil
	})
	close(release)
	<-doneHolder

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded while lock held, got %v", err)
	}
}

func TestExpertToolCryptoAnalyze(t *testing.T) {
	app := newTestExpertToolsApp(t)
	handler := app.makeExpertToolHandler(newAgentToolContext(ai.AgentRunRequest{CaseID: "case-crypto"}))

	// 1. Identify Base64 payload.
	b64Input := base64.StdEncoding.EncodeToString([]byte(`{"user":"alice","ts":1700000000}`))
	rawIdentify, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "crypto_analyze",
		Args: map[string]any{
			"mode":  "identify",
			"input": b64Input,
		},
	})
	if err != nil {
		t.Fatalf("crypto_analyze identify error: %v", err)
	}
	var identifyOut struct {
		Mode       string `json:"mode"`
		Candidates []struct {
			Format string `json:"format"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(rawIdentify), &identifyOut); err != nil {
		t.Fatalf("unmarshal identify output: %v", err)
	}
	if identifyOut.Mode != "identify" || len(identifyOut.Candidates) == 0 {
		t.Fatalf("unexpected identify output: %s", rawIdentify)
	}
	foundB64 := false
	for _, c := range identifyOut.Candidates {
		if strings.Contains(strings.ToLower(c.Format), "base64") {
			foundB64 = true
			break
		}
	}
	if !foundB64 {
		t.Fatalf("expected base64 candidate in identify output, got: %s", rawIdentify)
	}

	// 2. Run SHA-256.
	wantSum := sha256.Sum256([]byte("cap-expert-crypto-test"))
	wantHex := hex.EncodeToString(wantSum[:])
	rawSHA, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "crypto_analyze",
		Args: map[string]any{
			"mode":          "run",
			"input":         "cap-expert-crypto-test",
			"op":            "sha256",
			"input_format":  "utf8",
			"output_format": "hex",
		},
	})
	if err != nil {
		t.Fatalf("crypto_analyze sha256 error: %v", err)
	}
	var shaOut struct {
		Success bool   `json:"success"`
		Output  string `json:"output"`
	}
	if err := json.Unmarshal([]byte(rawSHA), &shaOut); err != nil {
		t.Fatalf("unmarshal sha output: %v", err)
	}
	if !shaOut.Success || shaOut.Output != wantHex {
		t.Fatalf("sha256 output = %q (success=%v), want %q", shaOut.Output, shaOut.Success, wantHex)
	}

	// 3. Run base64_decode.
	rawB64Dec, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "crypto_analyze",
		Args: map[string]any{
			"mode":          "run",
			"input":         b64Input,
			"op":            "base64_decode",
			"input_format":  "utf8",
			"output_format": "utf8",
		},
	})
	if err != nil {
		t.Fatalf("crypto_analyze base64_decode error: %v", err)
	}
	var decOut struct {
		Success bool   `json:"success"`
		Output  string `json:"output"`
	}
	if err := json.Unmarshal([]byte(rawB64Dec), &decOut); err != nil {
		t.Fatalf("unmarshal base64_decode output: %v", err)
	}
	if !decOut.Success || decOut.Output != `{"user":"alice","ts":1700000000}` {
		t.Fatalf("base64_decode output = %q, want JSON payload", decOut.Output)
	}

	// 4. Decode raw Protobuf wire bytes (field 1 varint 150, field 2 string "testing").
	rawProto, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "crypto_analyze",
		Args: map[string]any{
			"mode":  "protobuf_decode",
			"input": "089601120774657374696e67",
		},
	})
	if err != nil {
		t.Fatalf("crypto_analyze protobuf_decode error: %v", err)
	}
	var protoOut struct {
		Mode       string `json:"mode"`
		FieldCount int    `json:"field_count"`
	}
	if err := json.Unmarshal([]byte(rawProto), &protoOut); err != nil {
		t.Fatalf("unmarshal protobuf output: %v", err)
	}
	if protoOut.Mode != "protobuf_decode" || protoOut.FieldCount != 2 {
		t.Fatalf("unexpected protobuf_decode output: %s", rawProto)
	}
}

func TestExpertToolFlowDetailRedactsSecretsAndDetectsSign(t *testing.T) {
	flow := &types.Flow{
		ID:     "flow-sign-1",
		Method: "POST",
		URL:    "https://api.signlab.test/v1/order?uid=42&ts=1700000001&api_key=super-secret-query-key",
		Host:   "api.signlab.test",
		Path:   "/v1/order",
		Status: 200,
		ReqHeaders: map[string]string{
			"Authorization": "Bearer secret-jwt-token-abcdef123456",
			"Cookie":        "sid=secret-cookie-value",
			"X-Sign":        "aabbccddeeff00112233445566778899",
			"Content-Type":  "application/json",
		},
		ReqBody:     []byte(`{"item":"book","token":"sk-live-secret-9876543210abcdef"}`),
		RespHeaders: map[string]string{"Set-Cookie": "sid=resp-secret", "Content-Type": "application/json"},
		RespBody:    []byte(strings.Repeat("A", maxExpertFlowBodyBytes+1024)),
	}
	app := newTestExpertToolsApp(t, flow)
	handler := app.makeExpertToolHandler(newAgentToolContext(ai.AgentRunRequest{}))

	raw, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "flow_detail",
		Args: map[string]any{"flow_id": "flow-sign-1"},
	})
	if err != nil {
		t.Fatalf("flow_detail error: %v", err)
	}

	if strings.Contains(raw, "secret-jwt-token-abcdef123456") ||
		strings.Contains(raw, "secret-cookie-value") ||
		strings.Contains(raw, "sk-live-secret-9876543210abcdef") ||
		strings.Contains(raw, "super-secret-query-key") ||
		strings.Contains(raw, "resp-secret") {
		t.Fatalf("flow_detail leaked sensitive secret: %s", raw)
	}

	var out struct {
		ID                string            `json:"id"`
		Method            string            `json:"method"`
		Status            int               `json:"status"`
		QueryParams       map[string]string `json:"query_params"`
		ReqHeaders        map[string]string `json:"req_headers"`
		RespBody          string            `json:"resp_body"`
		RespBodyTruncated bool              `json:"resp_body_truncated"`
		SignParams        []string          `json:"sign_params"`
		RedactedCount     int               `json:"redacted_count"`
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("unmarshal flow_detail: %v", err)
	}
	if out.ID != "flow-sign-1" || out.Method != "POST" || out.Status != 200 {
		t.Fatalf("unexpected flow_detail metadata: %+v", out)
	}
	if out.ReqHeaders["Authorization"] != redaction.Placeholder || out.ReqHeaders["Cookie"] != redaction.Placeholder {
		t.Fatalf("expected Authorization & Cookie redacted, got %+v", out.ReqHeaders)
	}
	if out.ReqHeaders["X-Sign"] != "aabbccddeeff00112233445566778899" {
		t.Fatalf("expected X-Sign preserved for RE, got %q", out.ReqHeaders["X-Sign"])
	}
	if out.QueryParams["api_key"] != redaction.Placeholder || out.QueryParams["uid"] != "42" {
		t.Fatalf("unexpected query_params: %+v", out.QueryParams)
	}
	if !out.RespBodyTruncated || len(out.RespBody) > maxExpertFlowBodyBytes {
		t.Fatalf("expected resp_body truncated to <= %d bytes, got len=%d truncated=%v",
			maxExpertFlowBodyBytes, len(out.RespBody), out.RespBodyTruncated)
	}
	if len(out.SignParams) == 0 {
		t.Fatalf("expected detected sign_params, got empty")
	}
	if out.RedactedCount == 0 {
		t.Fatalf("expected redacted_count > 0")
	}
}

func TestExpertToolEmulateParityPromoteAndExportDeployment(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed in PATH")
	}

	payloadStr := "order=9001&ts=1700000123&salt=cap-secret"
	sum := sha256.Sum256([]byte(payloadStr))
	expectedDigest := hex.EncodeToString(sum[:])

	capturedFlow := &types.Flow{
		ID:     "flow-order-9001",
		Method: "POST",
		URL:    "https://api.signlab.local/v2/order?order=9001&ts=1700000123",
		Host:   "api.signlab.local",
		Path:   "/v2/order",
		Status: 200,
		ReqHeaders: map[string]string{
			"X-Sign":       expectedDigest,
			"Content-Type": "application/json",
		},
		ReqBody:  []byte(`{"order":"9001","ts":"1700000123"}`),
		RespBody: []byte(`{"ok":true}`),
	}

	app := newTestExpertToolsApp(t, capturedFlow)

	createdCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "Expert Lifecycle Case",
		PackageName: "com.cap.signlab",
		TargetSO:    "libsignlab.so",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}

	toolCtx := newAgentToolContext(ai.AgentRunRequest{
		CaseID:      createdCase.ID,
		CaseName:    createdCase.Name,
		PackageName: createdCase.PackageName,
		TargetSO:    createdCase.TargetSO,
	})
	handler := app.makeExpertToolHandler(toolCtx)

	// 1. emulate_run: execute Python 3 SHA-256 signer with stdin JSON.
	pySignerCode := `import hashlib, json, sys
data = json.loads(sys.stdin.read() or "{}")
raw = data.get("payload", "")
digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
print(json.dumps({"sign": digest, "headers": {"X-Sign": digest}}))
`
	rawEmu, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "emulate_run",
		Args: map[string]any{
			"engine":      "python",
			"code":        pySignerCode,
			"input_json":  `{"payload":"` + payloadStr + `"}`,
			"timeout_sec": 15,
		},
	})
	if err != nil {
		t.Fatalf("emulate_run error: %v", err)
	}
	var emuOut struct {
		Engine   string `json:"engine"`
		ExitCode int    `json:"exit_code"`
		Sign     string `json:"sign"`
		Stderr   string `json:"stderr"`
	}
	if err := json.Unmarshal([]byte(rawEmu), &emuOut); err != nil {
		t.Fatalf("unmarshal emulate_run output: %v", err)
	}
	if emuOut.Engine != "python" || emuOut.ExitCode != 0 {
		t.Fatalf("emulate_run failed: %+v (raw=%s)", emuOut, rawEmu)
	}
	if emuOut.Sign != expectedDigest {
		t.Fatalf("emulate_run sign = %q, want %q", emuOut.Sign, expectedDigest)
	}

	// 2. verify_parity: exact byte-for-byte match against captured flow X-Sign.
	rawParity, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "verify_parity",
		Args: map[string]any{
			"case_id":       createdCase.ID,
			"flow_id":       capturedFlow.ID,
			"field_name":    "X-Sign",
			"candidate_sig": emuOut.Sign,
		},
	})
	if err != nil {
		t.Fatalf("verify_parity error: %v", err)
	}
	var parityOut struct {
		Matched        bool   `json:"matched"`
		MatchMode      string `json:"match_mode"`
		ExpectedValue  string `json:"expected_value"`
		ActualValue    string `json:"actual_value"`
		RecordedInCase bool   `json:"recorded_in_case"`
	}
	if err := json.Unmarshal([]byte(rawParity), &parityOut); err != nil {
		t.Fatalf("unmarshal verify_parity output: %v", err)
	}
	if !parityOut.Matched || parityOut.MatchMode != "exact" || !parityOut.RecordedInCase {
		t.Fatalf("unexpected verify_parity output: %+v", parityOut)
	}
	if parityOut.ExpectedValue != expectedDigest || parityOut.ActualValue != expectedDigest {
		t.Fatalf("parity digest mismatch: expected=%q actual=%q", parityOut.ExpectedValue, parityOut.ActualValue)
	}

	// 3. promote_gateway: register Python signer & publish /gw/signlab-order.
	rawPromote, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "promote_gateway",
		Args: map[string]any{
			"case_id":        createdCase.ID,
			"signer_name":    "SignLab SHA256 Signer",
			"engine":         "python",
			"script_code":    pySignerCode,
			"flow_id":        capturedFlow.ID,
			"route_slug":     "signlab-order",
			"target_header":  "X-Sign",
			"require_proxy":  false,
			"require_device": false,
		},
	})
	if err != nil {
		t.Fatalf("promote_gateway error: %v", err)
	}
	var promoteOut struct {
		SignerID     string `json:"signer_id"`
		ScriptPath   string `json:"script_path"`
		RouteSlug    string `json:"route_slug"`
		EndpointPath string `json:"endpoint_path"`
		RouteURL     string `json:"route_url"`
		Bound        bool   `json:"bound"`
	}
	if err := json.Unmarshal([]byte(rawPromote), &promoteOut); err != nil {
		t.Fatalf("unmarshal promote_gateway output: %v", err)
	}
	if promoteOut.SignerID == "" || promoteOut.ScriptPath == "" || !promoteOut.Bound {
		t.Fatalf("unexpected promote_gateway output: %+v", promoteOut)
	}
	if promoteOut.RouteSlug != "signlab-order" || !strings.HasSuffix(promoteOut.RouteURL, "/gw/signlab-order") {
		t.Fatalf("unexpected route info: %+v", promoteOut)
	}
	if _, err := os.Stat(promoteOut.ScriptPath); err != nil {
		t.Fatalf("promoted script file missing at %q: %v", promoteOut.ScriptPath, err)
	}

	// 4. export_deployment: write real openapi.json, Dockerfile, docker-compose.yml under <WorkspaceDir>/deploy/.
	rawDeploy, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "export_deployment",
		Args: map[string]any{
			"case_id":     createdCase.ID,
			"listen_addr": "0.0.0.0:9095",
		},
	})
	if err != nil {
		t.Fatalf("export_deployment error: %v", err)
	}
	var deployOut struct {
		DeployDir         string   `json:"deploy_dir"`
		ListenAddr        string   `json:"listen_addr"`
		OpenAPIPath       string   `json:"openapi_path"`
		DockerfilePath    string   `json:"dockerfile_path"`
		DockerComposePath string   `json:"docker_compose_path"`
		RouteCount        int      `json:"route_count"`
		SignerCount       int      `json:"signer_count"`
		Files             []string `json:"files"`
	}
	if err := json.Unmarshal([]byte(rawDeploy), &deployOut); err != nil {
		t.Fatalf("unmarshal export_deployment output: %v", err)
	}
	expectedBase := filepath.Join(app.certDir, "workspaces", createdCase.ID, "deploy")
	if deployOut.DeployDir != expectedBase {
		t.Fatalf("deploy_dir = %q, want %q", deployOut.DeployDir, expectedBase)
	}
	if deployOut.RouteCount < 1 || deployOut.SignerCount < 1 {
		t.Fatalf("expected >=1 route and >=1 signer, got routes=%d signers=%d", deployOut.RouteCount, deployOut.SignerCount)
	}

	openAPIRaw, err := os.ReadFile(deployOut.OpenAPIPath)
	if err != nil {
		t.Fatalf("read openapi.json: %v", err)
	}
	var openAPIDoc map[string]any
	if err := json.Unmarshal(openAPIRaw, &openAPIDoc); err != nil {
		t.Fatalf("openapi.json invalid JSON: %v", err)
	}
	if !strings.Contains(string(openAPIRaw), "/gw/signlab-order") {
		t.Fatalf("openapi.json missing /gw/signlab-order route: %s", string(openAPIRaw))
	}

	dockerfileRaw, err := os.ReadFile(deployOut.DockerfilePath)
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	if !strings.Contains(string(dockerfileRaw), "EXPOSE 9095") {
		t.Fatalf("Dockerfile missing EXPOSE 9095:\n%s", string(dockerfileRaw))
	}

	composeRaw, err := os.ReadFile(deployOut.DockerComposePath)
	if err != nil {
		t.Fatalf("read docker-compose.yml: %v", err)
	}
	if !strings.Contains(string(composeRaw), "9095") {
		t.Fatalf("docker-compose.yml missing port 9095:\n%s", string(composeRaw))
	}

	// Verify 0600 file permissions on exported files.
	for _, p := range []string{deployOut.OpenAPIPath, deployOut.DockerfilePath, deployOut.DockerComposePath} {
		st, statErr := os.Stat(p)
		if statErr != nil {
			t.Fatalf("stat %q: %v", p, statErr)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("file %q mode = %o, want 0600", p, st.Mode().Perm())
		}
	}

	// 5. Path-traversal rejection on export_deployment.
	badInputs := []map[string]any{
		{"out_dir": "../escape"},
		{"out_dir": "../../etc"},
		{"out_dir": "/tmp/evil"},
		{"out_dir": "sub/nested"},
		{"out_dir": ".."},
		{"out_dir": "."},
		{"case_id": "../escape-case"},
		{"case_id": "a\\b"},
	}
	for _, bad := range badInputs {
		if _, err := handler(context.Background(), ai.AgentToolCall{
			Tool: "export_deployment",
			Args: bad,
		}); err == nil {
			t.Errorf("expected path-traversal rejection for args %+v, got nil error", bad)
		}
	}
}

func TestExpertToolsConcurrentParallelRace(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed in PATH")
	}

	app := newTestExpertToolsApp(t)
	createdCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "Concurrent Race Case",
		PackageName: "com.cap.concurrent",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}

	toolCtx := newAgentToolContext(ai.AgentRunRequest{
		CaseID:   createdCase.ID,
		CaseName: createdCase.Name,
	})
	handler := app.makeExpertToolHandler(toolCtx)

	pyCode := `import hashlib, json, sys
d = json.loads(sys.stdin.read() or "{}")
print(json.dumps({"sign": hashlib.sha256(d["v"].encode()).hexdigest()}))
`

	const workers = 9
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := "concurrent-msg-" + string(rune('a'+idx))
			want := sha256.Sum256([]byte(payload))
			wantHex := hex.EncodeToString(want[:])

			switch idx % 3 {
			case 0:
				raw, err := handler(context.Background(), ai.AgentToolCall{
					Tool: "crypto_analyze",
					Args: map[string]any{
						"mode":          "run",
						"input":         payload,
						"op":            "sha256",
						"input_format":  "utf8",
						"output_format": "hex",
					},
				})
				if err != nil {
					errCh <- err
					return
				}
				if !strings.Contains(raw, wantHex) {
					errCh <- errors.New("crypto_analyze digest mismatch: " + raw)
				}
			case 1:
				raw, err := handler(context.Background(), ai.AgentToolCall{
					Tool: "emulate_run",
					Args: map[string]any{
						"engine":      "python",
						"code":        pyCode,
						"input_json":  map[string]any{"v": payload},
						"timeout_sec": 15,
					},
				})
				if err != nil {
					errCh <- err
					return
				}
				if !strings.Contains(raw, wantHex) {
					errCh <- errors.New("emulate_run digest mismatch: " + raw)
				}
			case 2:
				raw, err := handler(context.Background(), ai.AgentToolCall{
					Tool: "verify_parity",
					Args: map[string]any{
						"case_id":       createdCase.ID,
						"field_name":    "X-Sign",
						"expected_sig":  wantHex,
						"candidate_sig": wantHex,
					},
				})
				if err != nil {
					errCh <- err
					return
				}
				if !strings.Contains(raw, `"matched":true`) {
					errCh <- errors.New("verify_parity expected matched=true: " + raw)
				}
			}
		}(i)
	}

	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Errorf("concurrent expert tool error: %v", err)
	}
}

func TestExpertToolJADXSearchSourceAndDisasmFunction(t *testing.T) {
	app := newTestExpertToolsApp(t)
	tmp := t.TempDir()

	// Create a synthetic APK containing a valid minimal ELF64 libsign.so so both
	// jadx_search_source (with link_so) and disasm_function can auto-extract from toolCtx.targetAPK.
	apkPath := filepath.Join(tmp, "expert_demo.apk")
	func() {
		f, err := os.Create(apkPath)
		if err != nil {
			t.Fatalf("create synthetic apk: %v", err)
		}
		defer f.Close()
		zw := zip.NewWriter(f)
		if w, err := zw.Create("AndroidManifest.xml"); err != nil {
			t.Fatalf("create manifest entry: %v", err)
		} else if _, err := w.Write([]byte("com.acme.expert")); err != nil {
			t.Fatalf("write manifest entry: %v", err)
		}
		if w, err := zw.Create("lib/arm64-v8a/libsign.so"); err != nil {
			t.Fatalf("create so entry: %v", err)
		} else if _, err := w.Write(buildMinimalELF64(t, nil)); err != nil {
			t.Fatalf("write so entry: %v", err)
		}
		if err := zw.Close(); err != nil {
			t.Fatalf("close synthetic apk zip: %v", err)
		}
	}()

	// Configure a mock jadx binary that produces a Sign.java class with a native method.
	mockJadx := filepath.Join(tmp, "mock-jadx")
	jadxScript := `#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "1.5.1-mock"
  exit 0
fi
OUT=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-d" ]; then
    OUT="$2"
    shift 2
    continue
  fi
  shift
done
mkdir -p "$OUT/sources/com/acme"
cat > "$OUT/sources/com/acme/Sign.java" <<'EOF'
package com.acme;

public class Sign {
    public static native String computeSign(String payload);
}
EOF
`
	if err := os.WriteFile(mockJadx, []byte(jadxScript), 0o755); err != nil {
		t.Fatalf("write mock jadx: %v", err)
	}
	if err := app.SetSetting("re_jadx_path", mockJadx); err != nil {
		t.Fatalf("SetSetting re_jadx_path: %v", err)
	}

	// Configure a mock radare2 binary so disasm_function returns deterministic disassembly + pseudo-C.
	mockR2 := filepath.Join(tmp, "mock-r2")
	r2Script := `#!/bin/sh
if [ "$1" = "-v" ]; then
  echo "radare2 5.9.0-mock"
  exit 0
fi
cat <<'EOF'
__CAP_PDFJ__
{"name":"JNI_OnLoad","addr":57805,"size":64,"ops":[{"offset":57805,"bytes":"fd7bbfa9","opcode":"stp x29, x30, [sp, -0x10]!","type":"push"},{"offset":57809,"bytes":"00008052","opcode":"mov w0, 0x10006","type":"mov"},{"offset":57813,"bytes":"c0035fd6","opcode":"ret","type":"ret"}]}
__CAP_PDJ__
[]
__CAP_AXTJ__
[]
__CAP_AXFJ__
[]
__CAP_PDG__
__CAP_PDC__
int JNI_OnLoad(void *vm, void *reserved) { return 0x10006; }
EOF
`
	if err := os.WriteFile(mockR2, []byte(r2Script), 0o755); err != nil {
		t.Fatalf("write mock r2: %v", err)
	}
	if err := app.SetSetting("re_r2_path", mockR2); err != nil {
		t.Fatalf("SetSetting re_r2_path: %v", err)
	}

	toolCtx := newAgentToolContext(ai.AgentRunRequest{
		CaseID:    "case-static-re",
		TargetAPK: apkPath,
		TargetSO:  "libsign.so",
	})
	handler := app.makeExpertToolHandler(toolCtx)

	// 1. jadx_search_source: search + read class source + link_so (auto-extracted from APK).
	rawJadx, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "jadx_search_source",
		Args: map[string]any{
			"query":      "computeSign",
			"class_name": "com.acme.Sign",
			"link_so":    "libsign.so",
			"limit":      10,
		},
	})
	if err != nil {
		t.Fatalf("jadx_search_source error: %v", err)
	}
	if len(rawJadx) > maxExpertJADXOutputBytes {
		t.Fatalf("jadx_search_source output exceeded 16 KiB cap: %d bytes", len(rawJadx))
	}
	if !strings.Contains(rawJadx, "computeSign") || !strings.Contains(rawJadx, "com.acme.Sign") {
		t.Fatalf("unexpected jadx_search_source output: %s", rawJadx)
	}

	// 2. disasm_function: auto-resolves extracted libsign.so and returns bounded disasm + pseudo-C.
	rawDisasm, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "disasm_function",
		Args: map[string]any{
			"func":      "JNI_OnLoad",
			"max_lines": 50,
		},
	})
	if err != nil {
		t.Fatalf("disasm_function error: %v", err)
	}
	if len(rawDisasm) > maxExpertDisasmOutputBytes {
		t.Fatalf("disasm_function output exceeded 16 KiB cap: %d bytes", len(rawDisasm))
	}
	if !strings.Contains(rawDisasm, "JNI_OnLoad") || !strings.Contains(rawDisasm, "mov w0, 0x10006") {
		t.Fatalf("unexpected disasm_function output: %s", rawDisasm)
	}
}


func TestPromoteGatewayWorkspacePathAndFlowsInspectHostPort(t *testing.T) {
	flow := &types.Flow{
		ID:        "flow-local-port-1",
		Timestamp: time.Now().UTC(),
		Method:    "POST",
		URL:       "http://127.0.0.1:54321/api/v1/order/sign-check",
		Host:      "127.0.0.1:54321",
		Path:      "/api/v1/order/sign-check",
		ReqHeaders: map[string]string{
			"Content-Type": "application/json",
			"X-App-Id":     "cap-minisign-v1",
			"X-Signature":  "9462c7b3c6b4ddc089eae9039882efee",
		},
		ReqBody:      []byte(`{"order_id":"ORD-1","amount":100}`),
		ReqBodyType:  "json",
		Status:       200,
		RespBody:     []byte(`{"code":0,"status":"ok"}`),
		RespBodyType: "json",
	}

	app := newTestExpertToolsApp(t)
	sqlStore, err := sqlite.New(filepath.Join(app.certDir, "flows.db"))
	if err != nil {
		t.Fatalf("sqlite.New: %v", err)
	}
	defer sqlStore.Close()
	if err := sqlStore.SaveFlow(flow); err != nil {
		t.Fatalf("SaveFlow: %v", err)
	}
	app.store = sqlStore
	reCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "Workspace Promote Regression",
		PackageName: "com.caplab.minisign",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}

	toolCtx := newAgentToolContext(ai.AgentRunRequest{CaseID: reCase.ID})
	handler := app.makeAllExpertToolHandler(toolCtx)

	// 1. flows_inspect(host="127.0.0.1") must match stored flow Host="127.0.0.1:54321".
	rawFlows, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "flows_inspect",
		Args: map[string]any{
			"host":   "127.0.0.1",
			"search": "sign-check",
		},
	})
	if err != nil {
		t.Fatalf("flows_inspect error: %v", err)
	}
	var flowsOut struct {
		TotalReturned int `json:"total_returned"`
		Flows         []struct {
			ID string `json:"id"`
		} `json:"flows"`
	}
	if err := json.Unmarshal([]byte(rawFlows), &flowsOut); err != nil {
		t.Fatalf("unmarshal flows_inspect: %v (%s)", err, rawFlows)
	}
	if flowsOut.TotalReturned != 1 || len(flowsOut.Flows) != 1 || flowsOut.Flows[0].ID != flow.ID {
		t.Fatalf("expected flows_inspect host=127.0.0.1 to match %q, got %s", flow.ID, rawFlows)
	}

	// 2. Write a verified Python signer into the case workspace and promote via workspace_path.
	signerPy := "import json, sys\nprint(json.dumps({'sign': '9462c7b3c6b4ddc089eae9039882efee'}))\n"
	if _, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "workspace_file",
		Args: map[string]any{
			"action":  "write",
			"path":    "minisign_signer.py",
			"content": signerPy,
		},
	}); err != nil {
		t.Fatalf("workspace_file write: %v", err)
	}

	// Traversal must be rejected cleanly.
	if _, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "promote_gateway",
		Args: map[string]any{
			"signer_name":    "evil-signer",
			"workspace_path": "../escape.py",
		},
	}); err == nil {
		t.Fatalf("expected path traversal in workspace_path to fail")
	}

	// Promote using displayed ~/.cap/workspaces/<caseID>/minisign_signer.py hint with engine auto-detection.
	rawPromote, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "promote_gateway",
		Args: map[string]any{
			"signer_name":    "minisign-ws-signer",
			"workspace_path": "~/.cap/workspaces/" + reCase.ID + "/minisign_signer.py",
			"flow_id":        flow.ID,
			"route_slug":     "minisign-ws-check",
			"target_header":  "X-Signature",
		},
	})
	if err != nil {
		t.Fatalf("promote_gateway(workspace_path) failed: %v", err)
	}
	var promoteOut map[string]any
	if err := json.Unmarshal([]byte(rawPromote), &promoteOut); err != nil {
		t.Fatalf("unmarshal promote_gateway: %v", err)
	}
	if promoteOut["workspace_path"] != "minisign_signer.py" {
		t.Errorf("expected workspace_path=minisign_signer.py, got %v", promoteOut["workspace_path"])
	}
	if promoteOut["bound"] != true || promoteOut["endpoint_path"] != "/gw/minisign-ws-check" {
		t.Errorf("unexpected promote_gateway output: %s", rawPromote)
	}
	if promoteOut["gateway_running"] != false {
		t.Errorf("expected gateway_running=false when server stopped, got %v", promoteOut["gateway_running"])
	}
	if hint, _ := promoteOut["next_step_hint"].(string); hint == "" {
		t.Errorf("expected next_step_hint when gateway server is stopped")
	}
}
