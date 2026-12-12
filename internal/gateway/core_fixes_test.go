package gateway

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGatewayCapturePayloadsAndGzipDecompression(t *testing.T) {
	largePad := strings.Repeat("a", 20*1024)
	secretTok := "super-secret-token-987654"

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload := map[string]any{
			"ok":     true,
			"echo":   r.Header.Get("X-Test-Header"),
			"secret": secretTok,
			"pad":    largePad,
		}
		raw, _ := json.Marshal(payload)
		var gzBuf bytes.Buffer
		gz := gzip.NewWriter(&gzBuf)
		_, _ = gz.Write(raw)
		_ = gz.Close()

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("X-Upstream-Tag", "compressed-ok")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(gzBuf.Bytes())
	}))
	defer upstream.Close()

	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Shutdown() }()

	if !mgr.CapturePayloadsEnabled() {
		t.Fatalf("expected CapturePayloadsEnabled to default to true")
	}

	_, err = mgr.SaveAccount(AccountProfile{
		Name:    "acc-1",
		Token:   secretTok,
		Enabled: true,
		Status:  AccountStatusActive,
	})
	if err != nil {
		t.Fatalf("SaveAccount: %v", err)
	}

	_, err = mgr.SaveRoute(ServiceRoute{
		Slug:           "gz-capture",
		Name:           "Gzip Capture Route",
		Enabled:        true,
		UpstreamMethod: http.MethodPost,
		UpstreamURL:    upstream.URL + "/api/items",
		RequireAccount: true,
	})
	if err != nil {
		t.Fatalf("SaveRoute: %v", err)
	}

	reqBody := `{"query":"hello","pad":"` + strings.Repeat("b", 20*1024) + `"}`
	res, err := mgr.InvokeRoute(context.Background(), "gz-capture", TestInvokeRequest{
		Headers: map[string]string{"X-Test-Header": "hdr-val"},
		Body:    reqBody,
	})
	if err != nil {
		t.Fatalf("InvokeRoute: %v", err)
	}
	if !res.OK || res.Status != http.StatusOK {
		t.Fatalf("expected 200 OK, got ok=%v status=%d err=%s", res.OK, res.Status, res.Error)
	}
	if res.Data == nil {
		t.Fatalf("expected gzipped JSON upstream response to be decompressed and parsed into res.Data")
	}
	if ce := lookupMapFold(res.Headers, "Content-Encoding"); ce != "" {
		t.Fatalf("expected Content-Encoding to be stripped after decompression, got %q", ce)
	}
	if !strings.Contains(res.Body, `"compressed"`[:10]) && !strings.Contains(res.Body, `"ok":true`) {
		t.Fatalf("unexpected decoded response body prefix: %.120s", res.Body)
	}

	logs := mgr.ListLogs(5)
	if len(logs) != 1 {
		t.Fatalf("expected 1 invocation record, got %d", len(logs))
	}
	rec := logs[0]
	if rec.ReqBody == "" || rec.RespBody == "" {
		t.Fatalf("expected ReqBody and RespBody to be captured, got req=%d resp=%d", len(rec.ReqBody), len(rec.RespBody))
	}
	if len(rec.ReqBody) > maxCapturedPayloadBytes {
		t.Fatalf("expected ReqBody bounded to %d bytes, got %d", maxCapturedPayloadBytes, len(rec.ReqBody))
	}
	if len(rec.RespBody) > maxCapturedPayloadBytes {
		t.Fatalf("expected RespBody bounded to %d bytes, got %d", maxCapturedPayloadBytes, len(rec.RespBody))
	}
	if strings.Contains(rec.RespBody, secretTok) {
		t.Fatalf("expected secret token to be redacted in captured RespBody")
	}
	if rec.ReqHeaders["X-Test-Header"] != "hdr-val" {
		t.Fatalf("expected captured ReqHeaders[X-Test-Header]=hdr-val, got %+v", rec.ReqHeaders)
	}
	if strings.Contains(rec.ReqHeaders["Authorization"], secretTok) {
		t.Fatalf("expected Authorization secret to be redacted in captured ReqHeaders, got %q", rec.ReqHeaders["Authorization"])
	}
	if rec.RespHeaders["X-Upstream-Tag"] != "compressed-ok" {
		t.Fatalf("expected captured RespHeaders[X-Upstream-Tag]=compressed-ok, got %+v", rec.RespHeaders)
	}

	// Now explicitly disable payload capture via GatewayConfig.
	cfg := mgr.GetConfig()
	cfg.CapturePayloads = false
	if err := mgr.UpdateConfig(cfg); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	if mgr.CapturePayloadsEnabled() {
		t.Fatalf("expected CapturePayloadsEnabled to be false after UpdateConfig(false)")
	}

	_, err = mgr.InvokeRoute(context.Background(), "gz-capture", TestInvokeRequest{
		Headers: map[string]string{"X-Test-Header": "hdr-val-2"},
		Body:    `{"query":"second"}`,
	})
	if err != nil {
		t.Fatalf("InvokeRoute 2: %v", err)
	}
	logs = mgr.ListLogs(5)
	if len(logs) != 2 {
		t.Fatalf("expected 2 invocation records, got %d", len(logs))
	}
	newest := logs[0]
	if newest.ReqBody != "" || newest.RespBody != "" || len(newest.ReqHeaders) != 0 || len(newest.RespHeaders) != 0 {
		t.Fatalf("expected empty captured payloads when CapturePayloads=false, got reqBody=%q respBody=%q reqHdr=%v respHdr=%v",
			newest.ReqBody, newest.RespBody, newest.ReqHeaders, newest.RespHeaders)
	}
}

func TestResolveFridaPythonPathPrecedence(t *testing.T) {
	dir := t.TempDir()
	configured := filepath.Join(dir, "custom-python")
	envBin := filepath.Join(dir, "env-python")
	for _, p := range []string{configured, envBin} {
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	t.Setenv("CAP_FRIDA_PYTHON", envBin)

	got, err := ResolveFridaPythonPath(configured)
	if err != nil {
		t.Fatalf("ResolveFridaPythonPath(configured): %v", err)
	}
	if got != configured {
		t.Fatalf("expected configured path %q, got %q", configured, got)
	}

	got, err = ResolveFridaPythonPath("")
	if err != nil {
		t.Fatalf("ResolveFridaPythonPath(env): %v", err)
	}
	if got != envBin {
		t.Fatalf("expected CAP_FRIDA_PYTHON %q, got %q", envBin, got)
	}
}

func TestFridaRPCDriverScriptSyntaxAndRemoteOptions(t *testing.T) {
	p := &SignerProvider{
		ID:              "sig-frida-1",
		Name:            "Frida Test",
		Kind:            SignerKindFridaRPC,
		Enabled:         true,
		FridaPackage:    "com.example.target",
		FridaExport:     "signRequest",
		FridaRemoteHost: "192.168.1.50",
		FridaPort:       27043,
		ScriptCode:      `rpc.exports = { signRequest: function(p) { return { sign: "ok" }; } };`,
	}
	code := buildFridaRPCDriverScript(p)
	for _, needle := range []string{
		"enumerate_applications",
		"add_remote_device",
		"192.168.1.50:27043",
		"script.exports_sync",
		"com.example.target",
		"signRequest",
	} {
		if !strings.Contains(code, needle) {
			t.Fatalf("expected generated Frida RPC driver script to contain %q", needle)
		}
	}

	if py, err := exec.LookPath("python3"); err == nil {
		tmp := filepath.Join(t.TempDir(), "driver.py")
		if err := os.WriteFile(tmp, []byte(code), 0o600); err != nil {
			t.Fatalf("write driver: %v", err)
		}
		out, err := exec.Command(py, "-m", "py_compile", tmp).CombinedOutput()
		if err != nil {
			t.Fatalf("python3 -m py_compile failed: %v\n%s", err, string(out))
		}
	}
}

func TestFridaRPCPersistentWorkerReuseAndAutoRespawn(t *testing.T) {
	realPython, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}

	dir := t.TempDir()
	mockFridaDir := filepath.Join(dir, "mockmod")
	if err := os.MkdirAll(mockFridaDir, 0o755); err != nil {
		t.Fatalf("mkdir mockmod: %v", err)
	}
	attachLogPath := filepath.Join(dir, "attach.log")

	// Mock frida module exercising enumerate_applications(), remote host, persistent reuse, and crash/EOF respawn.
	mockFridaPy := fmt.Sprintf(`import os, sys

ATTACH_LOG = %q

class _App:
    def __init__(self, identifier, name, pid):
        self.identifier = identifier
        self.name = name
        self.pid = pid

class _Exports:
    def __init__(self):
        self.calls = 0

    def sign_request(self, payload):
        self.calls += 1
        if payload.get("query", {}).get("crash") == "1":
            os._exit(2)
        return {
            "sign": "sig-" + str(os.getpid()) + "-" + str(self.calls),
            "pid": os.getpid(),
            "calls": self.calls,
        }

class _Script:
    def __init__(self, code):
        self.code = code
        self.exports_sync = _Exports()
    def load(self):
        pass
    def unload(self):
        pass

class _Session:
    def __init__(self, target):
        self.target = target
    def on(self, event, cb):
        pass
    def create_script(self, code):
        return _Script(code)
    def detach(self):
        pass

class _Device:
    def __init__(self, label):
        self.label = label
    def enumerate_applications(self):
        return [_App("com.demo.app", "Demo App", 4242)]
    def enumerate_processes(self):
        return []
    def attach(self, target):
        with open(ATTACH_LOG, "a") as f:
            f.write(f"{self.label}|{target}|{os.getpid()}\n")
        if target != 4242:
            raise RuntimeError("expected resolved PID 4242, got " + repr(target))
        return _Session(target)

class _DM:
    def add_remote_device(self, host):
        return _Device("remote:" + host)

def get_device_manager():
    return _DM()

def get_usb_device(timeout=5):
    return _Device("usb")

def get_device(serial, timeout=5):
    return _Device("serial:" + serial)

def enumerate_devices():
    return []
`, attachLogPath)

	if err := os.WriteFile(filepath.Join(mockFridaDir, "frida.py"), []byte(mockFridaPy), 0o600); err != nil {
		t.Fatalf("write mock frida.py: %v", err)
	}

	wrapperPy := filepath.Join(dir, "python-frida-wrapper.sh")
	wrapperContent := fmt.Sprintf("#!/bin/sh\nexport PYTHONPATH=%q\nexec %q \"$@\"\n", mockFridaDir, realPython)
	if err := os.WriteFile(wrapperPy, []byte(wrapperContent), 0o755); err != nil {
		t.Fatalf("write python wrapper: %v", err)
	}

	execPool := NewSignerExecutor(nil)
	defer execPool.Close()

	provider := &SignerProvider{
		ID:              "signer-frida-persistent",
		Name:            "Persistent Frida Signer",
		Kind:            SignerKindFridaRPC,
		Enabled:         true,
		FridaPackage:    "com.demo.app",
		FridaExport:     "signRequest", // tests camelCase -> snake_case fallback too!
		FridaRemoteHost: "127.0.0.1",
		FridaPort:       27045,
		FridaPythonPath: wrapperPy,
		ScriptCode:      `rpc.exports = { signRequest: function(p) { return p; } };`,
		TimeoutSec:      5,
	}

	// Call 1: cold start, attaches to resolved PID 4242 on remote:127.0.0.1:27045.
	out1, err := execPool.Execute(context.Background(), provider, SignerInput{
		Method: "GET",
		URL:    "https://api.example.com/v1/feed",
		Query:  map[string]string{"page": "1"},
	})
	if err != nil {
		t.Fatalf("Execute 1 failed: %v", err)
	}
	pid1 := stringifyScalar(out1.Raw["pid"])
	if pid1 == "" || stringifyScalar(out1.Raw["calls"]) != "1" {
		t.Fatalf("unexpected call 1 output: %+v", out1)
	}

	// Call 2: MUST reuse the exact same persistent Python worker process (same PID, calls == 2).
	out2, err := execPool.Execute(context.Background(), provider, SignerInput{
		Method: "GET",
		URL:    "https://api.example.com/v1/feed",
		Query:  map[string]string{"page": "2"},
	})
	if err != nil {
		t.Fatalf("Execute 2 failed: %v", err)
	}
	pid2 := stringifyScalar(out2.Raw["pid"])
	if pid2 != pid1 {
		t.Fatalf("expected persistent worker reuse with same PID %s, got %s", pid1, pid2)
	}
	if stringifyScalar(out2.Raw["calls"]) != "2" {
		t.Fatalf("expected calls=2 on reused worker, got %+v", out2.Raw)
	}

	// Trigger unexpected worker crash/EOF: executor must evict dead worker and cleanly auto-respawn on next call.
	_, crashErr := execPool.Execute(context.Background(), provider, SignerInput{
		Method: "GET",
		URL:    "https://api.example.com/v1/feed",
		Query:  map[string]string{"crash": "1"},
	})
	if crashErr == nil {
		t.Fatalf("expected error when worker crashes on both attempts with crash=1")
	}

	// Call 3 (normal input): auto-respawns fresh persistent worker with a new PID!
	out3, err := execPool.Execute(context.Background(), provider, SignerInput{
		Method: "GET",
		URL:    "https://api.example.com/v1/feed",
		Query:  map[string]string{"page": "3"},
	})
	if err != nil {
		t.Fatalf("Execute 3 after crash failed: %v", err)
	}
	pid3 := stringifyScalar(out3.Raw["pid"])
	if pid3 == "" || pid3 == pid1 {
		t.Fatalf("expected respawned worker to have a new PID != %s, got %s", pid1, pid3)
	}

	// Verify attach log recorded remote host + resolved PID 4242.
	attachLogBytes, err := os.ReadFile(attachLogPath)
	if err != nil {
		t.Fatalf("read attach log: %v", err)
	}
	if !strings.Contains(string(attachLogBytes), "remote:127.0.0.1:27045|4242|") {
		t.Fatalf("expected attach log to record remote host and resolved PID 4242, got:\n%s", string(attachLogBytes))
	}

	// Clean shutdown closes all workers.
	execPool.Close()
	execPool.fridaMu.Lock()
	remaining := len(execPool.fridaWorkers)
	execPool.fridaMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 remaining workers after Close(), got %d", remaining)
	}
}

func TestGatewayConfigCapturePayloadsDefaultsAndPersistence(t *testing.T) {
	// 1. Fresh install: NewManager initializes CapturePayloads to true.
	freshDir := t.TempDir()
	freshMgr, err := NewManager(freshDir)
	if err != nil {
		t.Fatalf("NewManager(fresh): %v", err)
	}
	defer func() { _ = freshMgr.Shutdown() }()

	freshCfg := freshMgr.GetConfig()
	if !freshCfg.CapturePayloads {
		t.Fatalf("expected fresh NewManager GetConfig().CapturePayloads == true, got false")
	}
	if !freshMgr.CapturePayloadsEnabled() {
		t.Fatalf("expected fresh NewManager CapturePayloadsEnabled() == true, got false")
	}

	// 2. Legacy config.json without "capture_payloads" key preserves default true.
	legacyDir := t.TempDir()
	legacyGWDir := filepath.Join(legacyDir, "gateway")
	if err := os.MkdirAll(legacyGWDir, 0o755); err != nil {
		t.Fatalf("mkdir legacy gateway dir: %v", err)
	}
	legacyJSON := `{"listen_addr":"127.0.0.1:9191","max_logs":250}`
	if err := os.WriteFile(filepath.Join(legacyGWDir, fileGatewayConfig), []byte(legacyJSON), 0o600); err != nil {
		t.Fatalf("write legacy config.json: %v", err)
	}
	legacyMgr, err := NewManager(legacyDir)
	if err != nil {
		t.Fatalf("NewManager(legacy): %v", err)
	}
	defer func() { _ = legacyMgr.Shutdown() }()

	legacyCfg := legacyMgr.GetConfig()
	if legacyCfg.ListenAddr != "127.0.0.1:9191" || legacyCfg.MaxLogs != 250 {
		t.Fatalf("unexpected legacy config fields: %+v", legacyCfg)
	}
	if !legacyCfg.CapturePayloads || !legacyMgr.CapturePayloadsEnabled() {
		t.Fatalf("expected legacy config without capture_payloads to default to true, got cfg=%v enabled=%v",
			legacyCfg.CapturePayloads, legacyMgr.CapturePayloadsEnabled())
	}

	// 3. Explicit "capture_payloads": false in config.json preserves false.
	disabledDir := t.TempDir()
	disabledGWDir := filepath.Join(disabledDir, "gateway")
	if err := os.MkdirAll(disabledGWDir, 0o755); err != nil {
		t.Fatalf("mkdir disabled gateway dir: %v", err)
	}
	disabledJSON := `{"listen_addr":"127.0.0.1:9292","capture_payloads":false}`
	if err := os.WriteFile(filepath.Join(disabledGWDir, fileGatewayConfig), []byte(disabledJSON), 0o600); err != nil {
		t.Fatalf("write disabled config.json: %v", err)
	}
	disabledMgr, err := NewManager(disabledDir)
	if err != nil {
		t.Fatalf("NewManager(disabled): %v", err)
	}
	defer func() { _ = disabledMgr.Shutdown() }()

	disabledCfg := disabledMgr.GetConfig()
	if disabledCfg.ListenAddr != "127.0.0.1:9292" {
		t.Fatalf("unexpected listen_addr: %q", disabledCfg.ListenAddr)
	}
	if disabledCfg.CapturePayloads || disabledMgr.CapturePayloadsEnabled() {
		t.Fatalf("expected explicit capture_payloads:false to stay false, got cfg=%v enabled=%v",
			disabledCfg.CapturePayloads, disabledMgr.CapturePayloadsEnabled())
	}
}
