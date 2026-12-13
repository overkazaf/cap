package wailsgui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/redaction"
)

func TestAllExpertToolSpecsAndRoleFiltersV2(t *testing.T) {
	wsSpecs := workspaceToolSpecs()
	if len(wsSpecs) != 3 {
		t.Fatalf("workspaceToolSpecs() len = %d, want 3", len(wsSpecs))
	}

	specs := allExpertToolSpecs()
	exported := AllExpertToolSpecs()
	if len(specs) != 36 {
		t.Fatalf("allExpertToolSpecs() len = %d, want 36", len(specs))
	}
	if len(exported) != 36 {
		t.Fatalf("AllExpertToolSpecs() len = %d, want 36", len(exported))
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

	for _, name := range []string{
		"workspace_file", "workspace_run", "http_probe",
		"pkgvault_inspect", "wxapkg_read", "deep_trace", "exec_trace_query",
		"tls_scan_apk", "ios_analyze", "frida_rpc_call", "unidbg_autostub", "flow_streams",
		"pe_analyze", "macos_app_analyze", "asar_read", "ios_devices", "ios_apps",
	} {
		if !seen[name] {
			t.Errorf("allExpertToolSpecs() missing %q", name)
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
				"apk_intake", "asar_read", "crypto_analyze", "deep_trace", "deobf_scan", "disasm_function",
				"ios_analyze", "jadx_search_source", "macos_app_analyze", "pe_analyze", "pkgvault_inspect",
				"record_finding", "shell_probe", "static_analyze_so", "tls_scan_apk", "workspace_file", "wxapkg_read",
			},
		},
		{
			role: "dynamic-debugger",
			want: []string{
				"device_connect", "device_install_launch", "device_status", "exec_trace_query",
				"flow_detail", "flow_streams", "flows_inspect", "frida_rpc_call", "frida_run_hook",
				"frida_status", "ios_apps", "ios_devices", "pkgvault_inspect", "record_finding",
				"shell_probe", "workspace_file",
			},
		},
		{
			role: "algo-restorer",
			want: []string{
				"asar_read", "crypto_analyze", "deep_trace", "disasm_function", "emulate_run", "exec_trace_query",
				"flow_detail", "flow_streams", "flows_inspect", "frida_rpc_call", "http_probe",
				"ios_analyze", "jadx_search_source", "macos_app_analyze", "pe_analyze", "record_finding",
				"static_analyze_so", "unidbg_autostub", "verify_parity", "workspace_file", "workspace_run", "wxapkg_read",
			},
		},
		{
			role: "service-deployer",
			want: []string{
				"export_deployment", "flow_detail", "flow_streams", "flows_inspect", "http_probe",
				"pkgvault_inspect", "promote_gateway", "record_finding", "verify_parity",
				"workspace_file", "workspace_run",
			},
		},
	}

	for _, tc := range roleCases {
		sort.Strings(tc.want)
		got := toolNames(filterToolsForRoleV2(tc.role, specs))
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("filterToolsForRoleV2(%q) = %v, want %v", tc.role, got, tc.want)
		}
		gotUpper := toolNames(filterToolsForRoleV2("  "+strings.ToUpper(tc.role)+"  ", specs))
		if !reflect.DeepEqual(gotUpper, tc.want) {
			t.Errorf("filterToolsForRoleV2(upper %q) = %v, want %v", tc.role, gotUpper, tc.want)
		}
	}

	// Fallback / unknown / single-agent roles receive all 36 tools.
	for _, fallback := range []string{"", "single-agent", "unknown-role"} {
		got := filterToolsForRoleV2(fallback, specs)
		if len(got) != 36 {
			t.Errorf("filterToolsForRoleV2(%q) len = %d, want 36", fallback, len(got))
		}
	}

	// Verify makeAllExpertToolHandler delegates existing tools properly.
	app := newTestExpertToolsApp(t)
	handler := app.makeAllExpertToolHandler(newAgentToolContext(ai.AgentRunRequest{CaseID: "case-delegate"}))
	raw, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "crypto_analyze",
		Args: map[string]any{
			"mode":  "run",
			"op":    "sha256",
			"input": "hello",
		},
	})
	if err != nil {
		t.Fatalf("delegated crypto_analyze failed: %v", err)
	}
	if !strings.Contains(raw, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824") {
		t.Fatalf("unexpected delegated crypto_analyze output: %s", raw)
	}
}

func TestWorkspaceFileLifecycleAndSecurity(t *testing.T) {
	app := newTestExpertToolsApp(t)
	caseID := "case-ws-lifecycle-01"
	handler := app.makeAllExpertToolHandler(newAgentToolContext(ai.AgentRunRequest{CaseID: caseID}))

	call := func(args map[string]any) (map[string]any, error) {
		raw, err := handler(context.Background(), ai.AgentToolCall{
			Tool: "workspace_file",
			Args: args,
		})
		if err != nil {
			return nil, err
		}
		var out map[string]any
		if uErr := json.Unmarshal([]byte(raw), &out); uErr != nil {
			t.Fatalf("unmarshal workspace_file output: %v (raw=%s)", uErr, raw)
		}
		return out, nil
	}

	// 1. Write a multi-line file inside a nested subdir.
	initial := "line1\nline2_bug\nline3\nline4\nline5\n"
	wRes, err := call(map[string]any{
		"action":  "write",
		"path":    "scripts/sign.py",
		"content": initial,
	})
	if err != nil {
		t.Fatalf("write failed: %v", err)
	}
	if wRes["action"] != "write" || wRes["path"] != "scripts/sign.py" {
		t.Fatalf("unexpected write result: %+v", wRes)
	}
	if int(wRes["lines"].(float64)) != 5 {
		t.Fatalf("write lines = %v, want 5", wRes["lines"])
	}

	// Verify 0700 directory permissions and 0600 file permissions on POSIX.
	wsDir, err := app.workspaceDirForCase(caseID)
	if err != nil {
		t.Fatalf("workspaceDirForCase failed: %v", err)
	}
	if runtime.GOOS != "windows" {
		wsInfo, err := os.Stat(wsDir)
		if err != nil {
			t.Fatalf("stat wsDir: %v", err)
		}
		if perm := wsInfo.Mode().Perm(); perm != 0o700 {
			t.Fatalf("workspace dir perm = %04o, want 0700", perm)
		}
		subInfo, err := os.Stat(filepath.Join(wsDir, "scripts"))
		if err != nil {
			t.Fatalf("stat subdir: %v", err)
		}
		if perm := subInfo.Mode().Perm(); perm != 0o700 {
			t.Fatalf("workspace subdir perm = %04o, want 0700", perm)
		}
		fileInfo, err := os.Stat(filepath.Join(wsDir, "scripts", "sign.py"))
		if err != nil {
			t.Fatalf("stat file: %v", err)
		}
		if perm := fileInfo.Mode().Perm(); perm != 0o600 {
			t.Fatalf("workspace file perm = %04o, want 0600", perm)
		}
	}

	// 2. List workspace files.
	lRes, err := call(map[string]any{"action": "list"})
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}
	files, ok := lRes["files"].([]any)
	if !ok || len(files) != 1 {
		t.Fatalf("list files = %+v, want 1 entry", lRes["files"])
	}
	firstFile := files[0].(map[string]any)
	if firstFile["path"] != "scripts/sign.py" {
		t.Fatalf("list first path = %v, want scripts/sign.py", firstFile["path"])
	}

	// 3. Read with line pagination (offset_line=2, max_lines=2).
	rRes, err := call(map[string]any{
		"action":      "read",
		"path":        "scripts/sign.py",
		"offset_line": 2,
		"max_lines":   2,
	})
	if err != nil {
		t.Fatalf("paginated read failed: %v", err)
	}
	if rRes["content"] != "line2_bug\nline3" {
		t.Fatalf("paginated read content = %q, want %q", rRes["content"], "line2_bug\nline3")
	}
	if int(rRes["lines"].(float64)) != 5 || int(rRes["returned_lines"].(float64)) != 2 || rRes["truncated"] != true {
		t.Fatalf("unexpected paginated read metadata: %+v", rRes)
	}

	// 4. Patch exact single target.
	pRes, err := call(map[string]any{
		"action":      "patch",
		"path":        "scripts/sign.py",
		"target":      "line2_bug",
		"replacement": "line2_fixed",
	})
	if err != nil {
		t.Fatalf("patch failed: %v", err)
	}
	if pRes["replaced"] != true {
		t.Fatalf("patch replaced = %v, want true", pRes["replaced"])
	}
	// Missing target must fail.
	if _, err := call(map[string]any{
		"action":      "patch",
		"path":        "scripts/sign.py",
		"target":      "nonexistent_token",
		"replacement": "x",
	}); err == nil {
		t.Fatal("expected patch with missing target to fail")
	}
	// Ambiguous multi-match target must fail.
	if _, err := call(map[string]any{
		"action":      "patch",
		"path":        "scripts/sign.py",
		"target":      "line",
		"replacement": "LINE",
	}); err == nil {
		t.Fatal("expected patch with ambiguous target to fail")
	}

	// 5. Append to file.
	aRes, err := call(map[string]any{
		"action":  "append",
		"path":    "scripts/sign.py",
		"content": "line6\n",
	})
	if err != nil {
		t.Fatalf("append failed: %v", err)
	}
	if int(aRes["lines"].(float64)) != 6 {
		t.Fatalf("append lines = %v, want 6", aRes["lines"])
	}

	// Read full file to verify patch + append.
	fullRes, err := call(map[string]any{
		"action": "read",
		"path":   "scripts/sign.py",
	})
	if err != nil {
		t.Fatalf("full read failed: %v", err)
	}
	wantContent := "line1\nline2_fixed\nline3\nline4\nline5\nline6"
	if fullRes["content"] != wantContent {
		t.Fatalf("full read content = %q, want %q", fullRes["content"], wantContent)
	}

	// Verify 32 KiB read preview cap on a 64 KiB file.
	bigContent := strings.Repeat("A", 64*1024)
	if _, err := call(map[string]any{
		"action":  "write",
		"path":    "big.txt",
		"content": bigContent,
	}); err != nil {
		t.Fatalf("write 64KiB file failed: %v", err)
	}
	bigRead, err := call(map[string]any{
		"action": "read",
		"path":   "big.txt",
	})
	if err != nil {
		t.Fatalf("read 64KiB file failed: %v", err)
	}
	if len(bigRead["content"].(string)) > maxWorkspaceReadBytes || bigRead["truncated"] != true {
		t.Fatalf("expected 32KiB read cap, got len=%d truncated=%v", len(bigRead["content"].(string)), bigRead["truncated"])
	}

	// Verify 256 KiB write cap rejection.
	if _, err := call(map[string]any{
		"action":  "write",
		"path":    "too_big.txt",
		"content": strings.Repeat("B", maxWorkspaceWriteBytes+1),
	}); err == nil {
		t.Fatal("expected write >256KiB to fail")
	}

	// 6. Delete file and confirm removal.
	dRes, err := call(map[string]any{
		"action": "delete",
		"path":   "scripts/sign.py",
	})
	if err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	if dRes["deleted"] != true {
		t.Fatalf("delete result = %+v, want deleted=true", dRes)
	}
	if _, err := call(map[string]any{
		"action": "read",
		"path":   "scripts/sign.py",
	}); err == nil {
		t.Fatal("expected reading deleted file to fail")
	}

	// 7. Strict safeCaseID rejection.
	for _, badCase := range []string{"../evil", "a/b", `a\b`, "case\x00id", "case\nid", "..", ".", "-bad"} {
		if _, err := app.workspaceDirForCase(badCase); err == nil {
			t.Errorf("workspaceDirForCase(%q) succeeded, want error", badCase)
		}
	}

	// 8. Strict path traversal rejection.
	for _, badPath := range []string{"../evil.py", "scripts/../../evil.py", "/etc/passwd", `scripts\evil.py`, "bad\x00.py", "C:evil.py"} {
		for _, act := range []string{"read", "write", "delete"} {
			args := map[string]any{"action": act, "path": badPath}
			if act == "write" {
				args["content"] = "pwn"
			}
			if _, err := call(args); err == nil {
				t.Errorf("workspace_file action=%s path=%q succeeded, want error", act, badPath)
			}
		}
	}

	// 9. Strict symlink escape rejection (file symlink, dir symlink, dangling symlink).
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("OUTSIDE_SECRET"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(wsDir, "leak.txt")); err != nil {
		t.Fatalf("symlink file: %v", err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(wsDir, "escape_dir")); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if err := os.Symlink(filepath.Join(outsideDir, "nonexistent.txt"), filepath.Join(wsDir, "dangling.txt")); err != nil {
		t.Fatalf("symlink dangling: %v", err)
	}

	if _, err := call(map[string]any{"action": "read", "path": "leak.txt"}); err == nil {
		t.Fatal("expected read through escaping file symlink to fail")
	}
	if _, err := call(map[string]any{"action": "write", "path": "escape_dir/pwn.py", "content": "x"}); err == nil {
		t.Fatal("expected write through escaping dir symlink to fail")
	}
	if _, err := call(map[string]any{"action": "read", "path": "escape_dir/secret.txt"}); err == nil {
		t.Fatal("expected read through escaping dir symlink to fail")
	}
	if _, err := call(map[string]any{"action": "write", "path": "dangling.txt", "content": "x"}); err == nil {
		t.Fatal("expected write through dangling escaping symlink to fail")
	}
	// List should not expose escaping symlinks.
	listAfterSymlinks, err := call(map[string]any{"action": "list"})
	if err != nil {
		t.Fatalf("list after symlinks failed: %v", err)
	}
	for _, item := range listAfterSymlinks["files"].([]any) {
		p := item.(map[string]any)["path"].(string)
		if p == "leak.txt" || strings.HasPrefix(p, "escape_dir") || p == "dangling.txt" {
			t.Fatalf("list exposed escaping symlink entry %q", p)
		}
	}
}

func TestWorkspaceRunPythonAndTimeout(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		if _, err2 := exec.LookPath("python"); err2 != nil {
			t.Skip("python3/python not installed in PATH")
		}
	}

	app := newTestExpertToolsApp(t)
	handler := app.makeAllExpertToolHandler(newAgentToolContext(ai.AgentRunRequest{CaseID: "case-ws-run"}))

	// Write sign.py via workspace_file.
	signScript := `import hashlib, json, sys

prefix = sys.argv[1] if len(sys.argv) > 1 else ""
payload = json.loads(sys.stdin.read())
raw = f"{prefix}:{payload['uid']}:{payload['ts']}:{payload['salt']}"
sig = hashlib.sha256(raw.encode("utf-8")).hexdigest()
sys.stderr.write("debug: computed sha256\n")
print(json.dumps({"sign": sig, "raw": raw}))
`
	if _, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "workspace_file",
		Args: map[string]any{
			"action":  "write",
			"path":    "sign.py",
			"content": signScript,
		},
	}); err != nil {
		t.Fatalf("write sign.py failed: %v", err)
	}

	// Execute sign.py via workspace_run (auto-detect python runtime from .py).
	rawOut, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "workspace_run",
		Args: map[string]any{
			"path":       "sign.py",
			"args":       []any{"v2"},
			"input_json": map[string]any{"uid": "42", "ts": 1700000000, "salt": "cap-salt"},
		},
	})
	if err != nil {
		t.Fatalf("workspace_run sign.py failed: %v", err)
	}

	var res map[string]any
	if err := json.Unmarshal([]byte(rawOut), &res); err != nil {
		t.Fatalf("unmarshal workspace_run output: %v", err)
	}
	expectedSum := sha256.Sum256([]byte("v2:42:1700000000:cap-salt"))
	expectedSig := hex.EncodeToString(expectedSum[:])

	if res["runtime"] != "python" {
		t.Fatalf("runtime = %v, want python", res["runtime"])
	}
	if res["path"] != "sign.py" {
		t.Fatalf("path = %v, want sign.py", res["path"])
	}
	if int(res["exit_code"].(float64)) != 0 || res["timed_out"] != false {
		t.Fatalf("unexpected exit/timeout: %+v", res)
	}
	if res["sign"] != expectedSig {
		t.Fatalf("sign = %v, want %s (stdout=%v)", res["sign"], expectedSig, res["stdout"])
	}
	if !strings.Contains(res["stderr"].(string), "debug: computed sha256") {
		t.Fatalf("stderr missing debug line: %q", res["stderr"])
	}

	// Test non-zero exit code reporting.
	if _, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "workspace_file",
		Args: map[string]any{
			"action":  "write",
			"path":    "fail.py",
			"content": "import sys\nsys.stderr.write('boom\\n')\nsys.exit(3)\n",
		},
	}); err != nil {
		t.Fatalf("write fail.py failed: %v", err)
	}
	failRaw, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "workspace_run",
		Args: map[string]any{"path": "fail.py"},
	})
	if err != nil {
		t.Fatalf("workspace_run fail.py returned error instead of exit_code result: %v", err)
	}
	var failRes map[string]any
	if err := json.Unmarshal([]byte(failRaw), &failRes); err != nil {
		t.Fatalf("unmarshal fail.py output: %v", err)
	}
	if int(failRes["exit_code"].(float64)) != 3 || failRes["timed_out"] != false {
		t.Fatalf("expected exit_code=3 timed_out=false, got %+v", failRes)
	}

	// Test strict timeout enforcement.
	if _, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "workspace_file",
		Args: map[string]any{
			"action":  "write",
			"path":    "slow.py",
			"content": "import time\ntime.sleep(10)\n",
		},
	}); err != nil {
		t.Fatalf("write slow.py failed: %v", err)
	}
	slowRaw, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "workspace_run",
		Args: map[string]any{
			"path":        "slow.py",
			"timeout_sec": 1,
		},
	})
	if err != nil {
		t.Fatalf("workspace_run slow.py returned err: %v", err)
	}
	var slowRes map[string]any
	if err := json.Unmarshal([]byte(slowRaw), &slowRes); err != nil {
		t.Fatalf("unmarshal slow.py output: %v", err)
	}
	if slowRes["timed_out"] != true {
		t.Fatalf("expected timed_out=true, got %+v", slowRes)
	}
	if int(slowRes["exit_code"].(float64)) == 0 {
		t.Fatalf("expected non-zero exit_code on timeout, got %+v", slowRes)
	}

	// Test path traversal and unsupported runtime rejection.
	if _, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "workspace_run",
		Args: map[string]any{"path": "../escape.py"},
	}); err == nil {
		t.Fatal("expected workspace_run path traversal to fail")
	}
	if _, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "workspace_run",
		Args: map[string]any{"path": "sign.py", "runtime": "bash"},
	}); err == nil {
		t.Fatal("expected unsupported runtime bash to fail")
	}
}

func TestHTTPProbeLiveAndSecurity(t *testing.T) {
	app := newTestExpertToolsApp(t)
	handler := app.makeAllExpertToolHandler(newAgentToolContext(ai.AgentRunRequest{CaseID: "case-http-probe"}))

	const (
		reqAuthSecret  = "Bearer super-secret-auth-token-98765"
		reqAPIKey      = "sk-live-secret-api-key-1234567890"
		reqTokenVal    = "raw-token-secret-xyz"
		respCookie     = "sid=top-secret-session-cookie-555; HttpOnly"
		respBodySecret = "Bearer leaked-body-token-abcdef12345"
	)

	var seenMethod, seenSign, seenAuth, seenBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/verify":
			seenMethod = r.Method
			seenSign = r.Header.Get("X-Sign")
			seenAuth = r.Header.Get("Authorization")
			b, _ := io.ReadAll(r.Body)
			seenBody = string(b)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Set-Cookie", respCookie)
			w.Header().Set("X-Trace-Id", "trace-abc-001")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"signature_ok","echo":"` + respBodySecret + `"}`))
		case "/big":
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(strings.Repeat("Z", 24*1024)))
		case "/redirect-loop":
			http.Redirect(w, r, "/redirect-loop", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// 1. POST JSON + custom header + assertions + secret redaction.
	raw, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "http_probe",
		Args: map[string]any{
			"method": "POST",
			"url":    srv.URL + "/v1/verify?api_key=query-secret-123&mode=test",
			"headers": map[string]any{
				"Content-Type":  "application/json",
				"X-Sign":        "deadbeef01",
				"Authorization": reqAuthSecret,
				"X-Api-Key":     reqAPIKey,
				"Token":         reqTokenVal,
			},
			"body":            `{"uid":"42"}`,
			"expect_status":   200,
			"expect_contains": "signature_ok",
		},
	})
	if err != nil {
		t.Fatalf("http_probe POST failed: %v", err)
	}

	if seenMethod != http.MethodPost || seenSign != "deadbeef01" || seenAuth != reqAuthSecret || seenBody != `{"uid":"42"}` {
		t.Fatalf("server received unexpected request: method=%q sign=%q auth=%q body=%q", seenMethod, seenSign, seenAuth, seenBody)
	}

	// Ensure zero raw secrets leak anywhere in returned JSON!
	for _, secret := range []string{reqAuthSecret, reqAPIKey, reqTokenVal, respCookie, "top-secret-session-cookie-555", "leaked-body-token-abcdef12345", "query-secret-123"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("http_probe leaked secret %q in output: %s", secret, raw)
		}
	}

	var res map[string]any
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		t.Fatalf("unmarshal http_probe output: %v", err)
	}
	if int(res["status_code"].(float64)) != 200 {
		t.Fatalf("status_code = %v, want 200", res["status_code"])
	}
	if res["expect_passed"] != true {
		t.Fatalf("expect_passed = %v, want true (assertions=%+v)", res["expect_passed"], res["assertions"])
	}
	respHeaders := res["response_headers"].(map[string]any)
	if respHeaders["Set-Cookie"] != redaction.Placeholder {
		t.Fatalf("Set-Cookie = %v, want %s", respHeaders["Set-Cookie"], redaction.Placeholder)
	}
	if respHeaders["X-Trace-Id"] != "trace-abc-001" {
		t.Fatalf("X-Trace-Id = %v, want trace-abc-001", respHeaders["X-Trace-Id"])
	}
	reqHeadersOut := res["request_headers"].(map[string]any)
	for _, sensitiveKey := range []string{"Authorization", "X-Api-Key", "Token"} {
		if reqHeadersOut[sensitiveKey] != redaction.Placeholder {
			t.Fatalf("request_headers[%s] = %v, want %s", sensitiveKey, reqHeadersOut[sensitiveKey], redaction.Placeholder)
		}
	}

	// 2. Failed assertion reporting.
	failRaw, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "http_probe",
		Args: map[string]any{
			"method":          "POST",
			"url":             srv.URL + "/v1/verify",
			"expect_status":   201,
			"expect_contains": "not_present_in_body",
		},
	})
	if err != nil {
		t.Fatalf("http_probe failed-assertion call errored: %v", err)
	}
	var failRes map[string]any
	if err := json.Unmarshal([]byte(failRaw), &failRes); err != nil {
		t.Fatalf("unmarshal failed-assertion output: %v", err)
	}
	if failRes["expect_passed"] != false {
		t.Fatalf("expected expect_passed=false, got %+v", failRes)
	}

	// 3. Bounded response preview (16 KiB) with full body_bytes reported.
	bigRaw, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "http_probe",
		Args: map[string]any{"url": srv.URL + "/big"},
	})
	if err != nil {
		t.Fatalf("http_probe /big failed: %v", err)
	}
	var bigRes map[string]any
	if err := json.Unmarshal([]byte(bigRaw), &bigRes); err != nil {
		t.Fatalf("unmarshal /big output: %v", err)
	}
	if int64(bigRes["body_bytes"].(float64)) != 24*1024 {
		t.Fatalf("body_bytes = %v, want %d", bigRes["body_bytes"], 24*1024)
	}
	if bigRes["body_truncated"] != true || len(bigRes["body_preview"].(string)) > maxHTTPProbePreviewBytes {
		t.Fatalf("expected truncated 16KiB preview, got truncated=%v len=%d", bigRes["body_truncated"], len(bigRes["body_preview"].(string)))
	}

	// 4. Cross-host redirect strips Authorization and Cookie; default follow_redirects=false does not follow.
	var targetSawAuth, targetSawCookie string
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetSawAuth = r.Header.Get("Authorization")
		targetSawCookie = r.Header.Get("Cookie")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("landed"))
	}))
	defer targetSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/final", http.StatusFound)
	}))
	defer redirSrv.Close()

	// Default follow_redirects=false returns 302.
	noFollowRaw, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "http_probe",
		Args: map[string]any{"url": redirSrv.URL},
	})
	if err != nil {
		t.Fatalf("http_probe no-follow redirect failed: %v", err)
	}
	var noFollowRes map[string]any
	_ = json.Unmarshal([]byte(noFollowRaw), &noFollowRes)
	if int(noFollowRes["status_code"].(float64)) != http.StatusFound {
		t.Fatalf("default follow_redirects=false status = %v, want 302", noFollowRes["status_code"])
	}

	// follow_redirects=true crosses host (different port) and strips Authorization + Cookie.
	followRaw, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "http_probe",
		Args: map[string]any{
			"url":              redirSrv.URL,
			"follow_redirects": true,
			"headers": map[string]any{
				"Authorization": "Bearer cross-host-secret",
				"Cookie":        "session=cross-host-cookie",
			},
			"expect_status":   200,
			"expect_contains": "landed",
		},
	})
	if err != nil {
		t.Fatalf("http_probe follow_redirects=true failed: %v", err)
	}
	var followRes map[string]any
	_ = json.Unmarshal([]byte(followRaw), &followRes)
	if followRes["expect_passed"] != true {
		t.Fatalf("expected cross-host redirect expect_passed=true, got %+v", followRes)
	}
	if targetSawAuth != "" || targetSawCookie != "" {
		t.Fatalf("cross-host redirect forwarded sensitive headers: auth=%q cookie=%q", targetSawAuth, targetSawCookie)
	}

	// Redirect loop > 3 hops must fail.
	if _, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "http_probe",
		Args: map[string]any{
			"url":              srv.URL + "/redirect-loop",
			"follow_redirects": true,
		},
	}); err == nil {
		t.Fatal("expected redirect loop > 3 hops to fail")
	}

	// 5. Self-signed TLS with insecure_tls=true succeeds.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("tls-ok"))
	}))
	defer tlsSrv.Close()

	if _, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "http_probe",
		Args: map[string]any{
			"url":          tlsSrv.URL,
			"insecure_tls": false,
		},
	}); err == nil {
		t.Fatal("expected self-signed TLS without insecure_tls to fail")
	}
	tlsRaw, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "http_probe",
		Args: map[string]any{
			"url":             tlsSrv.URL,
			"insecure_tls":    true,
			"expect_status":   200,
			"expect_contains": "tls-ok",
		},
	})
	if err != nil {
		t.Fatalf("http_probe insecure_tls=true failed: %v", err)
	}
	if !strings.Contains(tlsRaw, `"expect_passed":true`) {
		t.Fatalf("unexpected insecure_tls response: %s", tlsRaw)
	}

	// 6. Security rejections: invalid schemes, disallowed methods, CRLF injection, oversized body.
	for _, badURL := range []string{"file:///etc/passwd", "gopher://127.0.0.1:70/", "ftp://example.com/a", "http://", "/relative/path"} {
		if _, err := handler(context.Background(), ai.AgentToolCall{
			Tool: "http_probe",
			Args: map[string]any{"url": badURL},
		}); err == nil {
			t.Errorf("http_probe url=%q succeeded, want error", badURL)
		}
	}
	for _, badMethod := range []string{"DELETE", "TRACE", "CONNECT"} {
		if _, err := handler(context.Background(), ai.AgentToolCall{
			Tool: "http_probe",
			Args: map[string]any{"method": badMethod, "url": srv.URL + "/v1/verify"},
		}); err == nil {
			t.Errorf("http_probe method=%q succeeded, want error", badMethod)
		}
	}
	if _, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "http_probe",
		Args: map[string]any{
			"url":     srv.URL + "/v1/verify",
			"headers": map[string]any{"X-Test": "ok\r\nInjected: evil"},
		},
	}); err == nil {
		t.Fatal("expected CRLF in header value to fail")
	}
	if _, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "http_probe",
		Args: map[string]any{
			"url":     srv.URL + "/v1/verify",
			"headers": map[string]any{"Bad\r\nHeader": "val"},
		},
	}); err == nil {
		t.Fatal("expected CRLF in header name to fail")
	}
	if _, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "http_probe",
		Args: map[string]any{
			"method": "POST",
			"url":    srv.URL + "/v1/verify",
			"body":   strings.Repeat("X", maxHTTPProbeReqBodyBytes+1),
		},
	}); err == nil {
		t.Fatal("expected body > 256KiB to fail")
	}
}

func TestHTTPProbeTwoHopCrossHostRedirectStripsAllSensitiveHeadersAndUnassertedExpectPassed(t *testing.T) {
	app := newTestAIAgentApp(t)
	toolCtx := newAgentToolContext(ai.AgentRunRequest{CaseID: "case-probe-2hop"})
	handler := app.makeAllExpertToolHandler(toolCtx)

	// Host B serves /hop1 -> 302 /hop2 (same-host second hop) and /unauth -> 401.
	var (
		mu             sync.Mutex
		hop1Seen       map[string]string
		hop2Seen       map[string]string
		unauthRequests int
	)
	hostB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		snap := map[string]string{
			"Authorization": r.Header.Get("Authorization"),
			"Cookie":        r.Header.Get("Cookie"),
			"X-Api-Key":     r.Header.Get("X-Api-Key"),
			"Token":         r.Header.Get("Token"),
			"X-Token":       r.Header.Get("X-Token"),
			"X-Secret":      r.Header.Get("X-Secret"),
			"X-Safe":        r.Header.Get("X-Safe"),
		}
		switch r.URL.Path {
		case "/hop1":
			mu.Lock()
			hop1Seen = snap
			mu.Unlock()
			http.Redirect(w, r, "/hop2", http.StatusFound)
		case "/hop2":
			mu.Lock()
			hop2Seen = snap
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("hop2-ok"))
		case "/unauth":
			mu.Lock()
			unauthRequests++
			mu.Unlock()
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer hostB.Close()

	// Host A redirects to Host B /hop1 (different port => different host).
	hostA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, hostB.URL+"/hop1", http.StatusFound)
	}))
	defer hostA.Close()

	// 1. Two-hop redirect (host-a -> host-b/hop1 -> host-b/hop2) must strip ALL sensitive headers on BOTH hops.
	raw, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "http_probe",
		Args: map[string]any{
			"url":              hostA.URL + "/start",
			"follow_redirects": true,
			"headers": map[string]any{
				"Authorization": "Bearer super-secret-auth",
				"Cookie":        "sid=super-secret-cookie",
				"X-Api-Key":     "ak-super-secret",
				"Token":         "tok-super-secret",
				"X-Token":       "xtok-super-secret",
				"X-Secret":      "xsec-super-secret",
				"X-Safe":        "keep-me",
			},
			"expect_status":   200,
			"expect_contains": "hop2-ok",
		},
	})
	if err != nil {
		t.Fatalf("http_probe 2-hop redirect failed: %v", err)
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		t.Fatalf("unmarshal 2-hop output: %v", err)
	}
	if res["has_assertions"] != true || res["expect_passed"] != true {
		t.Fatalf("expected has_assertions=true and expect_passed=true, got %+v", res)
	}

	mu.Lock()
	h1, h2 := hop1Seen, hop2Seen
	mu.Unlock()
	for hopName, hdrs := range map[string]map[string]string{"hop1": h1, "hop2": h2} {
		for _, k := range []string{"Authorization", "Cookie", "X-Api-Key", "Token", "X-Token", "X-Secret"} {
			if hdrs[k] != "" {
				t.Errorf("%s received leaked sensitive header %s=%q", hopName, k, hdrs[k])
			}
		}
		if hdrs["X-Safe"] != "keep-me" {
			t.Errorf("%s expected non-sensitive X-Safe header preserved, got %q", hopName, hdrs["X-Safe"])
		}
	}

	// 2. Unasserted HTTP 401 probe must report has_assertions=false AND expect_passed=false.
	unauthRaw, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "http_probe",
		Args: map[string]any{
			"url": hostB.URL + "/unauth",
		},
	})
	if err != nil {
		t.Fatalf("http_probe /unauth failed: %v", err)
	}
	var unauthRes map[string]any
	if err := json.Unmarshal([]byte(unauthRaw), &unauthRes); err != nil {
		t.Fatalf("unmarshal /unauth output: %v", err)
	}
	if int(unauthRes["status_code"].(float64)) != http.StatusUnauthorized {
		t.Fatalf("status_code = %v, want 401", unauthRes["status_code"])
	}
	if unauthRes["has_assertions"] != false || unauthRes["expect_passed"] != false {
		t.Fatalf("unasserted 401 probe must report has_assertions=false & expect_passed=false, got %+v", unauthRes)
	}
}
