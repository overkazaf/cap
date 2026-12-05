package wailsgui

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/gateway"
	"github.com/overkazaf/cap/internal/types"
)

func TestAssessFlowForGatewayPublish_DetectsSigsDynamicParamsSignersAndWorkspaceScripts(t *testing.T) {
	flow := &types.Flow{
		ID:     "flow-kugou-v5",
		Method: http.MethodGet,
		Host:   "gateway.kugou.com",
		Path:   "/v5/url",
		URL:    "https://gateway.kugou.com/v5/url?hash=abc123song&appid=1005&keyword=jay&signature=d41d8cd98f00b204e9800998ecf8427e&ts=1710000000&nonce=n9988&format=json",
		ReqHeaders: map[string]string{
			"X-Sign":     "deadbeef01020304",
			"User-Agent": "KugouApp/12.0",
		},
		Status: 200,
	}
	noSigFlow := &types.Flow{
		ID:     "flow-public-weather",
		Method: http.MethodGet,
		Host:   "api.weather.local",
		Path:   "/v1/forecast",
		URL:    "https://api.weather.local/v1/forecast?city=shanghai&format=json",
		Status: 200,
	}

	app := newTestREGatewayApp(t, map[string]*types.Flow{
		flow.ID:      flow,
		noSigFlow.ID: noSigFlow,
	})
	defer app.Shutdown(nil)

	// Create an active workspace with scripts/ and deploy/ scripts plus a symlink that must be ignored.
	ws, err := app.CreateWorkspace(CreateWorkspaceRequest{Name: "Kugou RE"})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	wsDir, err := app.workspaceDirForCase(ws.ID)
	if err != nil {
		t.Fatalf("workspaceDirForCase: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(wsDir, "scripts"), 0o700); err != nil {
		t.Fatalf("mkdir scripts: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(wsDir, "deploy"), 0o700); err != nil {
		t.Fatalf("mkdir deploy: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "scripts", "kugou_sign.py"), []byte("print('ok')\n"), 0o600); err != nil {
		t.Fatalf("write kugou_sign.py: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "deploy", "worker.js"), []byte("console.log('ok')\n"), 0o600); err != nil {
		t.Fatalf("write worker.js: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "scripts", "notes.txt"), []byte("ignored\n"), 0o600); err != nil {
		t.Fatalf("write notes.txt: %v", err)
	}
	outsideFile := filepath.Join(t.TempDir(), "escape.py")
	_ = os.WriteFile(outsideFile, []byte("print('escape')\n"), 0o600)
	_ = os.Symlink(outsideFile, filepath.Join(wsDir, "scripts", "evil_link.py"))

	// Seed an existing signer and an active AI profile.
	if _, err := app.SaveGatewaySigner(gateway.SignerProvider{
		Name:          "existing-hmac",
		Kind:          gateway.SignerKindBuiltinHMAC,
		Enabled:       true,
		HMACAlgorithm: "sha256",
		HMACSecret:    "s3cr3t",
		InjectTarget:  gateway.InjectTargetQuery,
		InjectField:   "signature",
	}); err != nil {
		t.Fatalf("SaveGatewaySigner: %v", err)
	}
	prof, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "prof-test",
		Name:     "Test Model",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  "http://127.0.0.1:11434/v1",
		Model:    "test-model",
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	if err := app.SetActiveAIProfile(prof.ID); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}

	// Assess signed flow.
	assessment, err := app.AssessFlowForGatewayPublish(flow.ID, "")
	if err != nil {
		t.Fatalf("AssessFlowForGatewayPublish: %v", err)
	}
	if !assessment.RequiresRestoration {
		t.Fatalf("expected RequiresRestoration=true for signed flow")
	}
	if assessment.CaseID != ws.ID {
		t.Fatalf("CaseID = %q, want %q", assessment.CaseID, ws.ID)
	}
	if !assessment.HasActiveAI {
		t.Fatalf("expected HasActiveAI=true")
	}
	if assessment.SuggestedSlug != "v5-url" {
		t.Fatalf("SuggestedSlug = %q, want v5-url", assessment.SuggestedSlug)
	}

	// Verify signature params detected across query and header.
	sigMap := make(map[string]GatewayDetectedSigParam)
	for _, sp := range assessment.DetectedSigParams {
		sigMap[sp.Location+":"+strings.ToLower(sp.Name)] = sp
	}
	for _, wantKey := range []string{"query:signature", "query:ts", "query:nonce", "header:x-sign"} {
		if _, ok := sigMap[wantKey]; !ok {
			t.Fatalf("expected detected sig param %q, got %+v", wantKey, assessment.DetectedSigParams)
		}
	}

	// Verify dynamic params include business inputs (keyword + hash) and deselect fixed boilerplate (appid, format).
	dynMap := make(map[string]GatewaySuggestedDynamicParam)
	for _, dp := range assessment.SuggestedDynamicParams {
		dynMap[dp.Name] = dp
	}
	if kw, ok := dynMap["keyword"]; !ok || !kw.SelectedDefault {
		t.Fatalf("expected keyword suggested & selected by default, got %+v", dynMap["keyword"])
	}
	if h, ok := dynMap["hash"]; !ok || !h.SelectedDefault {
		t.Fatalf("expected hash suggested & selected by default when signature is present, got %+v", dynMap["hash"])
	}
	if fm, ok := dynMap["format"]; !ok || fm.SelectedDefault {
		t.Fatalf("expected format suggested with SelectedDefault=false, got %+v", dynMap["format"])
	}

	// Verify existing signers & safe workspace scripts only.
	if len(assessment.ExistingSigners) != 1 || assessment.ExistingSigners[0].Name != "existing-hmac" {
		t.Fatalf("unexpected ExistingSigners: %+v", assessment.ExistingSigners)
	}
	gotScripts := make(map[string]string)
	for _, sc := range assessment.WorkspaceScripts {
		if filepath.IsAbs(sc.RelPath) || strings.Contains(sc.RelPath, "..") {
			t.Fatalf("unsafe workspace script path exposed: %q", sc.RelPath)
		}
		gotScripts[sc.RelPath] = sc.Engine
	}
	if len(gotScripts) != 2 || gotScripts["scripts/kugou_sign.py"] != "python" || gotScripts["deploy/worker.js"] != "node" {
		t.Fatalf("unexpected WorkspaceScripts: %+v", assessment.WorkspaceScripts)
	}

	// Assess clean flow without signatures.
	cleanAssess, err := app.AssessFlowForGatewayPublish(noSigFlow.ID, ws.ID)
	if err != nil {
		t.Fatalf("AssessFlowForGatewayPublish(noSig): %v", err)
	}
	if cleanAssess.RequiresRestoration || len(cleanAssess.DetectedSigParams) != 0 {
		t.Fatalf("expected clean flow RequiresRestoration=false, got %+v", cleanAssess.DetectedSigParams)
	}
}

func TestPublishRestoredFlowToGateway_RefusesUnrestoredSignedFlowUnlessExplicitDraft(t *testing.T) {
	flow := &types.Flow{
		ID:     "flow-signed-guard",
		Method: http.MethodGet,
		Host:   "api.protected.local",
		Path:   "/v2/play",
		URL:    "https://api.protected.local/v2/play?id=101&signature=abcdef0123456789abcdef0123456789&ts=1710000001",
		Status: 200,
	}
	app := newTestREGatewayApp(t, map[string]*types.Flow{flow.ID: flow})
	defer app.Shutdown(nil)

	// 1. Without signer and without AllowUnrestoredDraft -> must fail with clear actionable error.
	_, err := app.PublishRestoredFlowToGateway(RestoredGatewayPublishRequest{
		FlowID: flow.ID,
		Slug:   "protected-play",
		Name:   "Protected Play",
	})
	if err == nil {
		t.Fatalf("expected error refusing unrestored signed flow publish")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "signature") {
		t.Fatalf("expected actionable signature error, got: %v", err)
	}

	// 2. Explicit AllowUnrestoredDraft -> allowed, tagged as draft_unrestored with detected sig params recorded.
	res, err := app.PublishRestoredFlowToGateway(RestoredGatewayPublishRequest{
		FlowID:               flow.ID,
		Slug:                 "protected-play",
		Name:                 "Protected Play Draft",
		DynamicParams:        []string{"id"},
		AllowUnrestoredDraft: true,
	})
	if err != nil {
		t.Fatalf("expected explicit draft publish to succeed, got: %v", err)
	}
	if res.Route.RestorationMode != gateway.RestorationModeDraftUnrestored {
		t.Fatalf("RestorationMode = %q, want %q", res.Route.RestorationMode, gateway.RestorationModeDraftUnrestored)
	}
	if len(res.Route.DetectedSigParams) == 0 {
		t.Fatalf("expected DetectedSigParams recorded on draft route")
	}
	if res.Route.StaticQuery["id"] != "{{input.id}}" {
		t.Fatalf("expected StaticQuery[id] parameterized, got %q", res.Route.StaticQuery["id"])
	}
}

func TestPublishRestoredFlowToGateway_EndToEndPromotedPythonSignerAndLiveVerify(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed on PATH")
	}

	const sharedSecret = "kugou-test-secret-2026"
	computeExpectedSig := func(hashVal, appID string) string {
		sum := sha256.Sum256([]byte(sharedSecret + ":" + hashVal + ":" + appID))
		return hex.EncodeToString(sum[:])
	}

	var (
		mu             sync.Mutex
		observedHashes []string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		hashVal := q.Get("hash")
		appID := q.Get("appid")
		gotSig := q.Get("signature")
		wantSig := computeExpectedSig(hashVal, appID)
		if hashVal == "" || gotSig != wantSig {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":       false,
				"error":    "invalid signature",
				"got_sig":  gotSig,
				"want_sig": wantSig,
			})
			return
		}
		mu.Lock()
		observedHashes = append(observedHashes, hashVal)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":       true,
			"hash":     hashVal,
			"play_url": "https://cdn.example.local/audio/" + hashVal + ".mp3",
		})
	}))
	defer upstream.Close()

	// Captured flow has a stale/old signature that will fail unless dynamically re-signed.
	capturedFlow := &types.Flow{
		ID:     "flow-kugou-live-1",
		Method: http.MethodGet,
		Host:   "gateway.kugou.com",
		Path:   "/v5/url",
		URL:    upstream.URL + "/v5/url?hash=OLD_CAPTURED_HASH&appid=1005&signature=00000000000000000000000000000000",
		Status: 200,
	}

	app := newTestREGatewayApp(t, map[string]*types.Flow{capturedFlow.ID: capturedFlow})
	defer app.Shutdown(nil)

	// Configure gateway to bind an ephemeral port on loopback for AutoStartGateway.
	gwMgr, err := app.ensureGatewayManager()
	if err != nil {
		t.Fatalf("ensureGatewayManager: %v", err)
	}
	if err := gwMgr.UpdateConfig(gateway.GatewayConfig{ListenAddr: "127.0.0.1:0"}); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}

	// Create workspace and write the restored Python signing script under scripts/.
	ws, err := app.CreateWorkspace(CreateWorkspaceRequest{Name: "Kugou Live Restore"})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	wsDir, err := app.workspaceDirForCase(ws.ID)
	if err != nil {
		t.Fatalf("workspaceDirForCase: %v", err)
	}
	signerScript := `import hashlib, json, sys
req = json.load(sys.stdin)
q = req.get("query") or {}
raw = "kugou-test-secret-2026:" + str(q.get("hash", "")) + ":" + str(q.get("appid", ""))
sig = hashlib.sha256(raw.encode("utf-8")).hexdigest()
json.dump({"sign": sig}, sys.stdout)
`
	if err := os.MkdirAll(filepath.Join(wsDir, "scripts"), 0o700); err != nil {
		t.Fatalf("mkdir scripts: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "scripts", "kugou_v5_signer.py"), []byte(signerScript), 0o600); err != nil {
		t.Fatalf("write signer script: %v", err)
	}

	// Reject traversal workspace script path.
	if _, err := app.PublishRestoredFlowToGateway(RestoredGatewayPublishRequest{
		FlowID:              capturedFlow.ID,
		CaseID:              ws.ID,
		Slug:                "kugou-v5-url",
		RestorationMode:     "promote_local_script",
		WorkspaceScriptPath: "../outside.py",
	}); err == nil {
		t.Fatalf("expected error for workspace path traversal")
	}

	// End-to-end restored publish + auto-start + live verification.
	pubRes, err := app.PublishRestoredFlowToGateway(RestoredGatewayPublishRequest{
		FlowID:              capturedFlow.ID,
		CaseID:              ws.ID,
		Slug:                "kugou-v5-url",
		Name:                "Kugou v5 Play URL",
		DynamicParams:       []string{"hash"},
		RestorationMode:     "promote_local_script",
		ScriptEngine:        "python",
		WorkspaceScriptPath: "scripts/kugou_v5_signer.py",
		SignerName:          "kugou-v5-signer",
		TargetField:         "signature",
		InjectTarget:        gateway.InjectTargetQuery,
		VerifyBeforePublish: true,
		VerifyInputs:        map[string]string{"hash": "FRESH_VERIFY_HASH_01"},
		AutoStartGateway:    true,
	})
	if err != nil {
		t.Fatalf("PublishRestoredFlowToGateway: %v", err)
	}

	if pubRes.Route == nil || pubRes.Signer == nil {
		t.Fatalf("expected non-nil Route and Signer, got %+v", pubRes)
	}
	if !pubRes.GatewayRunning {
		t.Fatalf("expected GatewayRunning=true after AutoStartGateway")
	}
	if pubRes.Route.RestorationMode != gateway.RestorationModeRestoredSigner {
		t.Fatalf("RestorationMode = %q, want %q", pubRes.Route.RestorationMode, gateway.RestorationModeRestoredSigner)
	}
	if pubRes.Route.StaticQuery["hash"] != "{{input.hash}}" {
		t.Fatalf("StaticQuery[hash] = %q, want {{input.hash}}", pubRes.Route.StaticQuery["hash"])
	}
	if pubRes.VerifyResult == nil || pubRes.VerifyResult.Status != http.StatusOK || !pubRes.VerifyResult.OK {
		t.Fatalf("expected live verify HTTP 200, got %+v", pubRes.VerifyResult)
	}
	if pubRes.Route.VerifiedStatus != http.StatusOK || pubRes.Route.VerifiedAt == "" {
		t.Fatalf("expected VerifiedStatus=200 & VerifiedAt populated, got status=%d at=%q", pubRes.Route.VerifiedStatus, pubRes.Route.VerifiedAt)
	}
	if !strings.Contains(pubRes.EndpointURL, "/gw/kugou-v5-url") {
		t.Fatalf("unexpected EndpointURL: %q", pubRes.EndpointURL)
	}
	if !strings.Contains(pubRes.CurlExample, "hash=FRESH_VERIFY_HASH_01") {
		t.Fatalf("expected CurlExample to contain dynamic param, got: %s", pubRes.CurlExample)
	}

	// Verify the live HTTP gateway endpoint is genuinely callable with a brand-new input hash.
	liveResp, err := http.Get(pubRes.EndpointURL + "?hash=LIVE_CLIENT_HASH_99")
	if err != nil {
		t.Fatalf("GET live gateway endpoint: %v", err)
	}
	defer liveResp.Body.Close()
	if liveResp.StatusCode != http.StatusOK {
		t.Fatalf("live HTTP status = %d, want 200", liveResp.StatusCode)
	}
	var env gateway.TestInvokeResult
	if err := json.NewDecoder(liveResp.Body).Decode(&env); err != nil {
		t.Fatalf("decode gateway response: %v", err)
	}
	if !env.OK || env.Status != http.StatusOK {
		t.Fatalf("unexpected gateway envelope: %+v", env)
	}

	mu.Lock()
	gotHashes := append([]string(nil), observedHashes...)
	mu.Unlock()
	if len(gotHashes) != 2 || gotHashes[0] != "FRESH_VERIFY_HASH_01" || gotHashes[1] != "LIVE_CLIENT_HASH_99" {
		t.Fatalf("expected upstream to receive verified & live hashes, got %v", gotHashes)
	}

	// Verify gateway telemetry logs recorded both calls.
	logs := app.ListGatewayLogs(10)
	if len(logs) < 2 {
		t.Fatalf("expected >= 2 invocation telemetry records, got %d", len(logs))
	}
	for _, rec := range logs[:2] {
		if rec.RouteSlug != "kugou-v5-url" || rec.StatusCode != http.StatusOK || !rec.OK {
			t.Fatalf("unexpected invocation log record: %+v", rec)
		}
	}

	// Verify workspace linked the published gateway route slug.
	wsAfter, err := app.GetWorkspaceSummary(ws.ID)
	if err != nil {
		t.Fatalf("GetWorkspaceSummary: %v", err)
	}
	foundRoute := false
	for _, rid := range wsAfter.GatewayRouteIDs {
		if rid == "kugou-v5-url" {
			foundRoute = true
			break
		}
	}
	if !foundRoute {
		t.Fatalf("expected workspace GatewayRouteIDs to contain kugou-v5-url, got %v", wsAfter.GatewayRouteIDs)
	}
}
