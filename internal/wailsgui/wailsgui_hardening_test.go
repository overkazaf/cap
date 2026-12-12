package wailsgui

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/cryptolab"
	"github.com/overkazaf/cap/internal/gateway"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/pkgvault"
	"github.com/overkazaf/cap/internal/proxy"
	"github.com/overkazaf/cap/internal/rules"
	"github.com/overkazaf/cap/internal/store/sqlite"
	captrace "github.com/overkazaf/cap/internal/trace"
	"github.com/overkazaf/cap/internal/types"
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

func buildSyntheticWxapkg(t *testing.T, files map[string][]byte) string {
	t.Helper()
	type entry struct {
		name string
		data []byte
	}
	entries := make([]entry, 0, len(files))
	for k, v := range files {
		entries = append(entries, entry{name: k, data: v})
	}

	// Calculate index length: 4-byte count + for each entry (4-byte nameLen + name + 4-byte offset + 4-byte size)
	indexLen := 4
	bodyLen := 0
	for _, e := range entries {
		indexLen += 4 + len(e.name) + 8
		bodyLen += len(e.data)
	}

	const headerLen = 14 // 1 (0xBE) + 4 (edition) + 4 (indexLen) + 4 (bodyLen) + 1 (0xED)
	buf := bytes.NewBuffer(make([]byte, 0, headerLen+indexLen+bodyLen))
	buf.WriteByte(0xBE)
	_ = binary.Write(buf, binary.BigEndian, uint32(0))
	_ = binary.Write(buf, binary.BigEndian, uint32(indexLen))
	_ = binary.Write(buf, binary.BigEndian, uint32(bodyLen))
	buf.WriteByte(0xED)

	_ = binary.Write(buf, binary.BigEndian, uint32(len(entries)))
	curOffset := uint32(headerLen + indexLen)
	for _, e := range entries {
		_ = binary.Write(buf, binary.BigEndian, uint32(len(e.name)))
		buf.WriteString(e.name)
		_ = binary.Write(buf, binary.BigEndian, curOffset)
		_ = binary.Write(buf, binary.BigEndian, uint32(len(e.data)))
		curOffset += uint32(len(e.data))
	}
	for _, e := range entries {
		buf.Write(e.data)
	}

	outPath := filepath.Join(t.TempDir(), "miniapp.wxapkg")
	if err := os.WriteFile(outPath, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write wxapkg: %v", err)
	}
	return outPath
}

func buildMinimalZipAPK(t *testing.T, files map[string][]byte) string {
	t.Helper()
	outPath := filepath.Join(t.TempDir(), "sample.apk")
	f, err := os.Create(outPath)
	if err != nil {
		t.Fatalf("create apk: %v", err)
	}
	zw := zip.NewWriter(f)
	for name, data := range files {
		w, werr := zw.Create(name)
		if werr != nil {
			t.Fatalf("zip create %s: %v", name, werr)
		}
		if _, werr := w.Write(data); werr != nil {
			t.Fatalf("zip write %s: %v", name, werr)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("file close: %v", err)
	}
	return outPath
}

func gzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(raw); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func newHardeningApp(t *testing.T) (*App, *sqlite.SQLiteStore) {
	t.Helper()
	capDir := t.TempDir()
	st, err := sqlite.New(filepath.Join(capDir, "flows.db"))
	if err != nil {
		t.Fatalf("sqlite.New: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	app := &App{
		ctx:              context.Background(),
		store:            st,
		certDir:          capDir,
		rulesEngine:      rules.NewEngine(),
		events:           NewEventBus(),
		settings:         loadSettings(filepath.Join(capDir, "settings.json")),
		tlsErrors:        make(map[string]int),
		connectedDevices: make(map[string]*connectedDeviceSession),
		staleDevices:     make(map[string]bool),
		termRuns:         make(map[string]*activeTerminalRun),
		swarmRuns:        make(map[string]chan struct{}),
	}
	t.Cleanup(func() {
		app.Shutdown(context.Background())
	})
	return app, st
}

func TestOpenFileInSystemValidationAndDialogs(t *testing.T) {
	app, _ := newHardeningApp(t)

	var opened []string
	origOpen := openFileInSystemFn
	openFileInSystemFn = func(target string) error {
		opened = append(opened, target)
		return nil
	}
	t.Cleanup(func() { openFileInSystemFn = origOpen })

	// Reject empty, control chars, URIs, missing paths.
	for _, bad := range []string{
		"",
		"   ",
		"/tmp/bad\npath",
		"/tmp/bad\x00path",
		"https://example.com/file.txt",
		"http://127.0.0.1:8080/",
		"javascript:alert(1)",
		filepath.Join(t.TempDir(), "definitely-does-not-exist.txt"),
	} {
		if err := app.OpenFileInSystem(bad); err == nil {
			t.Errorf("OpenFileInSystem(%q) succeeded, expected rejection", bad)
		}
	}

	validFile := filepath.Join(t.TempDir(), "report.txt")
	if err := os.WriteFile(validFile, []byte("ok"), 0o600); err != nil {
		t.Fatalf("write valid file: %v", err)
	}
	if err := app.OpenFileInSystem(validFile); err != nil {
		t.Fatalf("OpenFileInSystem(valid): %v", err)
	}
	if len(opened) != 1 {
		t.Fatalf("expected 1 open invocation, got %d", len(opened))
	}

	// Verify darwin filter safety (zero "*.*" on darwin).
	if f := buildNativeSaveFileFilters("darwin", "test.crt"); f != nil {
		t.Fatalf("expected nil save filters on darwin, got %+v", f)
	}
	if f := buildNativeOpenFileFilters("darwin", nil); f != nil {
		t.Fatalf("expected nil open filters for empty exts on darwin, got %+v", f)
	}
	for _, flt := range buildNativeOpenFileFilters("darwin", []string{"apk", "ipa"}) {
		if strings.Contains(flt.Pattern, "*.*") {
			t.Fatalf("darwin open filter must never contain *.*: %+v", flt)
		}
	}

	// Verify OpenFileDialog accepts BOTH string and []string!
	var seenOpts []wailsruntime.OpenDialogOptions
	origOpenDlg := openFileDialogFn
	openFileDialogFn = func(_ context.Context, opts wailsruntime.OpenDialogOptions) (string, error) {
		seenOpts = append(seenOpts, opts)
		return validFile, nil
	}
	t.Cleanup(func() { openFileDialogFn = origOpenDlg })

	got1, err := app.OpenFileDialog("Pick HAR", "*.har;*.json")
	if err != nil || got1 != validFile {
		t.Fatalf("OpenFileDialog(string): got (%q, %v)", got1, err)
	}
	got2, err := app.OpenFileDialog("Pick Cert", []string{"pem", ".crt"})
	if err != nil || got2 != validFile {
		t.Fatalf("OpenFileDialog([]string): got (%q, %v)", got2, err)
	}
	if len(seenOpts) != 2 || len(seenOpts[0].Filters) == 0 || seenOpts[0].Filters[0].Pattern != "*.har;*.json" {
		t.Fatalf("unexpected filter normalization for string exts: %+v", seenOpts)
	}
	if len(seenOpts[1].Filters) == 0 || seenOpts[1].Filters[0].Pattern != "*.pem;*.crt" {
		t.Fatalf("unexpected filter normalization for slice exts: %+v", seenOpts[1].Filters)
	}

	// SaveTextWithDialog cancel vs atomic write.
	saveTarget := filepath.Join(t.TempDir(), "saved.txt")
	origSaveDlg := saveTextDialogFn
	cancelNext := true
	saveTextDialogFn = func(_ context.Context, _ wailsruntime.SaveDialogOptions) (string, error) {
		if cancelNext {
			return "", nil
		}
		return saveTarget, nil
	}
	t.Cleanup(func() { saveTextDialogFn = origSaveDlg })

	if p, err := app.SaveTextWithDialog("note.txt", "hello"); err != nil || p != "" {
		t.Fatalf("SaveTextWithDialog(cancel) = (%q, %v), want ('', nil)", p, err)
	}
	cancelNext = false
	if p, err := app.SaveTextWithDialog("note.txt", "hello world"); err != nil || p != saveTarget {
		t.Fatalf("SaveTextWithDialog(save) = (%q, %v)", p, err)
	}
	raw, err := os.ReadFile(saveTarget)
	if err != nil || string(raw) != "hello world" {
		t.Fatalf("saved content = (%q, %v)", string(raw), err)
	}

	// OpenDirectoryDialog.
	dirTarget := t.TempDir()
	origDirDlg := openDirectoryDialogFn
	openDirectoryDialogFn = func(_ context.Context, _ wailsruntime.OpenDialogOptions) (string, error) {
		return dirTarget, nil
	}
	t.Cleanup(func() { openDirectoryDialogFn = origDirDlg })
	if d, err := app.OpenDirectoryDialog("Select Dir"); err != nil || d != dirTarget {
		t.Fatalf("OpenDirectoryDialog = (%q, %v)", d, err)
	}
}

func TestExecTerminalCommandCwdExitCodeAndKill(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	app, _ := newHardeningApp(t)

	baseDir := t.TempDir()
	subDir := filepath.Join(baseDir, "sub")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	realSub, _ := filepath.EvalSymlinks(subDir)
	if realSub == "" {
		realSub = subDir
	}

	// 1. Persistent cwd across `cd`.
	res1, err := app.ExecTerminalCommand("tab-1", "cd sub && echo ok-from-sub", baseDir)
	if err != nil {
		t.Fatalf("ExecTerminalCommand(cd): %v", err)
	}
	if res1.ExitCode != 0 || res1.TimedOut || res1.Cancelled {
		t.Fatalf("unexpected res1: %+v", res1)
	}
	if strings.TrimSpace(res1.Stdout) != "ok-from-sub" {
		t.Fatalf("stdout = %q, want ok-from-sub (sentinel leaked?)", res1.Stdout)
	}
	if res1.Cwd != realSub {
		t.Fatalf("cwd = %q, want %q", res1.Cwd, realSub)
	}

	// 2. Accurate non-zero exit code without Go error.
	res2, err := app.ExecTerminalCommand("tab-1", "echo err-msg >&2; exit 42", res1.Cwd)
	if err != nil {
		t.Fatalf("ExecTerminalCommand(exit 42): %v", err)
	}
	if res2.ExitCode != 42 {
		t.Fatalf("exit_code = %d, want 42", res2.ExitCode)
	}
	if !strings.Contains(res2.Stderr, "err-msg") {
		t.Fatalf("stderr = %q, want err-msg", res2.Stderr)
	}

	// 3. Per-tab KillTerminalCommand kills blocking child process group promptly.
	done := make(chan TerminalExecResult, 1)
	go func() {
		r, _ := app.ExecTerminalCommand("tab-kill", "sleep 30", baseDir)
		done <- r
	}()

	deadline := time.Now().Add(3 * time.Second)
	killed := false
	for time.Now().Before(deadline) {
		if app.KillTerminalCommand("tab-kill") {
			killed = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !killed {
		t.Fatal("expected KillTerminalCommand(tab-kill) to return true")
	}

	select {
	case r := <-done:
		if !r.Cancelled || r.ExitCode == 0 {
			t.Fatalf("expected cancelled non-zero result, got %+v", r)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("ExecTerminalCommand did not unwind after KillTerminalCommand")
	}

	if app.KillTerminalCommand("tab-nonexistent") {
		t.Fatal("KillTerminalCommand on idle tab must return false")
	}
}

func TestRulesPersistenceGatewayAddrSyncAndToolchainProbe(t *testing.T) {
	app, _ := newHardeningApp(t)

	// 1. Rules persistence across engine restart.
	if err := app.AddRule(rules.Rule{
		ID:      "r-persist-1",
		Name:    "Mock Login",
		Enabled: true,
		Match:   rules.Matcher{Host: "api.demo.test", Path: "/login"},
		Action:  rules.Action{Type: rules.ActionMock, MockStatus: 200},
	}); err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	if err := app.ToggleRule("r-persist-1"); err != nil {
		t.Fatalf("ToggleRule: %v", err)
	}
	loaded, err := rules.LoadRules(filepath.Join(app.certDir, "rules.json"))
	if err != nil || len(loaded) != 1 || loaded[0].ID != "r-persist-1" || loaded[0].Enabled {
		t.Fatalf("persisted rules mismatch: err=%v rules=%+v", err, loaded)
	}

	// 2. Settings gateway_addr syncs to gateway.json even when gatewayMgr == nil.
	if app.gatewayMgr != nil {
		t.Fatal("expected gatewayMgr initially nil")
	}
	if err := app.SetSetting("gateway_addr", "127.0.0.1:19991"); err != nil {
		t.Fatalf("SetSetting(gateway_addr): %v", err)
	}
	cfg := app.GetGatewayConfig()
	if cfg.ListenAddr != "127.0.0.1:19991" {
		t.Fatalf("gateway ListenAddr = %q, want 127.0.0.1:19991", cfg.ListenAddr)
	}

	// 3. ProbeToolchainBinary (found binary, directory, missing binary).
	probeBin := "sh"
	if runtime.GOOS == "windows" {
		probeBin = "cmd"
	}
	resMissing := app.ProbeToolchainBinary("definitely_missing_binary_xyz_999", "")
	if resMissing["found"] != false || resMissing["ok"] != false {
		t.Fatalf("expected missing binary probe to report found=false, got %+v", resMissing)
	}
	resDir := app.ProbeToolchainBinary("", app.certDir)
	if resDir["found"] != true || resDir["ok"] != true || resDir["version"] != "directory" {
		t.Fatalf("expected directory probe ok=true, got %+v", resDir)
	}
	if lp, err := os.Stat("/bin/sh"); err == nil && !lp.IsDir() {
		resFound := app.ProbeToolchainBinary(probeBin, "")
		if resFound["found"] != true || resFound["resolved_path"] == "" {
			t.Fatalf("expected found=true for %s, got %+v", probeBin, resFound)
		}
	}

	// 4. GetCACertPEM.
	pem, err := app.GetCACertPEM()
	if err != nil || !strings.Contains(pem, "BEGIN CERTIFICATE") {
		t.Fatalf("GetCACertPEM = (%q..., %v)", pem[:min(len(pem), 40)], err)
	}
}

func TestFlowsStreamsDecompressionTLSErrorsAndDeleteSequence(t *testing.T) {
	app, st := newHardeningApp(t)

	var (
		evMu   sync.Mutex
		events []string
	)
	app.events.SetEmitter(func(name string, _ ...interface{}) {
		evMu.Lock()
		events = append(events, name)
		evMu.Unlock()
	})

	// Seed a gzip-compressed flow.
	plainJSON := `{"status":"ok","secret":"visible_after_gunzip"}`
	gzBody := gzipBytes(t, []byte(plainJSON))
	flow := &types.Flow{
		ID:          "f10",
		Method:      "POST",
		URL:         "https://api.example.com/v1/stream",
		Host:        "api.example.com",
		Path:        "/v1/stream",
		Status:      200,
		ReqHeaders:  map[string]string{"Content-Encoding": "gzip"},
		ReqBody:     gzipBytes(t, []byte(`{"req":"decoded"}`)),
		RespHeaders: map[string]string{"Content-Encoding": "gzip", "Content-Type": "application/json"},
		RespBody:    gzBody,
		Timestamp:   time.Now().UTC(),
	}
	if err := st.SaveFlow(flow); err != nil {
		t.Fatalf("SaveFlow: %v", err)
	}

	// GetFlowDetail decodes gzip request & response bodies transparently.
	detail, err := app.GetFlowDetail("f10")
	if err != nil {
		t.Fatalf("GetFlowDetail: %v", err)
	}
	if detail.ReqBody != `{"req":"decoded"}` || detail.RespBody != plainJSON {
		t.Fatalf("expected decoded gzip bodies, got req=%q resp=%q", detail.ReqBody, detail.RespBody)
	}

	// Simulate proxy WS & SSE stream events + TLS error callback.
	app.handleProxyStreamEvent(proxy.StreamEvent{
		ID:        "f10-ws-1",
		FlowID:    "f10",
		Timestamp: time.Now().UTC(),
		Type:      proxy.StreamEventWebSocketFrame,
		Direction: proxy.StreamDirectionServerClient,
		Opcode:    "text",
		IsFinal:   true,
		Payload:   []byte(`{"push":"hello"}`),
	})
	app.handleProxyStreamEvent(proxy.StreamEvent{
		ID:          "f10-sse-1",
		FlowID:      "f10",
		Timestamp:   time.Now().UTC(),
		Type:        proxy.StreamEventSSE,
		Event:       "delta",
		LastEventID: "42",
		Payload:     []byte(`chunk-1`),
	})
	app.recordTLSError("pinned.example.com", errors.New("remote error: tls: bad certificate"))

	wsFrames, err := app.GetFlowWSFrames("f10")
	if err != nil || len(wsFrames) != 1 || wsFrames[0].Payload != `{"push":"hello"}` || wsFrames[0].Direction != "server" {
		t.Fatalf("GetFlowWSFrames = (%+v, %v)", wsFrames, err)
	}
	sseEvents, err := app.GetFlowSSEEvents("f10")
	if err != nil || len(sseEvents) != 1 || sseEvents[0].Data != "chunk-1" || sseEvents[0].Event != "delta" {
		t.Fatalf("GetFlowSSEEvents = (%+v, %v)", sseEvents, err)
	}
	tlsErrs := app.GetTLSErrors()
	if len(tlsErrs) != 1 || tlsErrs[0].Host != "pinned.example.com" || tlsErrs[0].Count != 1 {
		t.Fatalf("GetTLSErrors = %+v", tlsErrs)
	}

	evMu.Lock()
	joinedEvents := strings.Join(events, ",")
	evMu.Unlock()
	for _, want := range []string{EventFlowWSFrame, EventFlowSSEEvent, EventTLSError} {
		if !strings.Contains(joinedEvents, want) {
			t.Errorf("missing expected Wails event %q in %q", want, joinedEvents)
		}
	}

	// Sequence create -> list -> delete.
	if err := app.CreateSequence("login-flow", []string{"f10"}); err != nil {
		t.Fatalf("CreateSequence: %v", err)
	}
	seqs, err := app.ListSequences()
	if err != nil || len(seqs) != 1 || seqs[0] != "login-flow" {
		t.Fatalf("ListSequences = (%v, %v)", seqs, err)
	}
	if err := app.DeleteSequence("login-flow"); err != nil {
		t.Fatalf("DeleteSequence: %v", err)
	}
	seqs, _ = app.ListSequences()
	if len(seqs) != 0 {
		t.Fatalf("expected 0 sequences after delete, got %v", seqs)
	}
}

func TestCryptoLabProtobufDiffRecipeExportAndExtendedOps(t *testing.T) {
	app, _ := newHardeningApp(t)

	// Confirm new Track B ops appear in ListCryptoOperations.
	ops := app.ListCryptoOperations()
	opSet := make(map[string]bool, len(ops))
	for _, op := range ops {
		opSet[op.Name] = true
	}
	for _, want := range []string{"sm3", "hmac_sm3", "pbkdf2", "hkdf", "scrypt", "xxtea_encrypt", "chacha20_poly1305_encrypt", "murmur3", "jwt_decode"} {
		if !opSet[want] {
			t.Errorf("ListCryptoOperations missing %q", want)
		}
	}

	// DiffProtobufRawHex: field 1 varint 150 vs 151, field 2 added string "hi".
	// 08 96 01 (field 1 = 150) vs 08 97 01 12 02 68 69 (field 1 = 151, field 2 = "hi")
	diff, err := app.DiffProtobufRawHex("089601", "08970112026869")
	if err != nil {
		t.Fatalf("DiffProtobufRawHex: %v", err)
	}
	if len(diff.Changed) != 1 || len(diff.Added) != 1 {
		t.Fatalf("unexpected ProtobufDiffResult: %+v", diff)
	}

	// ExportCryptoRecipeCode across python, go, js, frida.
	steps := []map[string]any{
		{"op": "sha256", "params": map[string]string{}},
		{"op": "hex_encode", "params": map[string]string{}},
	}
	for _, lang := range []string{"python", "go", "js", "frida"} {
		code, err := app.ExportCryptoRecipeCode(map[string]any{
			"steps": steps,
			"lang":  lang,
		})
		if err != nil || strings.TrimSpace(code) == "" {
			t.Fatalf("ExportCryptoRecipeCode(%s) failed: err=%v code=%q", lang, err, code)
		}
	}
}

func TestWxapkgVaultRPCs(t *testing.T) {
	app, _ := newHardeningApp(t)

	wxPath := buildSyntheticWxapkg(t, map[string][]byte{
		"/app-config.json": []byte(`{"pages":["pages/index/index"]}`),
		"/app-service.js":  []byte(`function sign(x){ return "sig_" + x; }`),
	})

	// Import into Package Vault so we can test lookup by Vault ID!
	item, err := app.ImportPackage(pkgvault.ImportRequest{
		FilePath: wxPath,
		Name:     "Demo MiniApp",
	})
	if err != nil {
		t.Fatalf("ImportPackage(.wxapkg): %v", err)
	}

	// ListWxapkgFiles by Vault ID.
	files, err := app.ListWxapkgFiles(item.ID)
	if err != nil || len(files) != 2 {
		t.Fatalf("ListWxapkgFiles(%s) = (%+v, %v)", item.ID, files, err)
	}

	// ReadWxapkgEntry by Vault ID.
	jsCode, err := app.ReadWxapkgEntry(item.ID, "/app-service.js")
	if err != nil || !strings.Contains(jsCode, "function sign") {
		t.Fatalf("ReadWxapkgEntry = (%q, %v)", jsCode, err)
	}

	// UnpackWxapkg by direct path into <capDir>/pkgvault/unpacked/<safeID>.
	unpacked, err := app.UnpackWxapkg(wxPath, "")
	if err != nil || unpacked.FileCount != 2 || !strings.Contains(unpacked.OutDir, "unpacked") {
		t.Fatalf("UnpackWxapkg = (%+v, %v)", unpacked, err)
	}
	if _, statErr := os.Stat(filepath.Join(unpacked.OutDir, "app-service.js")); statErr != nil {
		t.Fatalf("expected unpacked app-service.js on disk: %v", statErr)
	}
}

func TestGatewayParityDiffRouteIntegrityEndpointPriorityAndSDKExport(t *testing.T) {
	app, st := newHardeningApp(t)

	// Upstream returns HTTP 200 with a mobile business error payload {"code":-1,"msg":"invalid sign"}.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":-1,"msg":"invalid sign","extra_field":"x"}`))
	}))
	defer upstream.Close()

	// Seed baseline flow with HTTP 200 {"code":0,"data":{"id":1},"msg":"ok"} and query+form params.
	flow := &types.Flow{
		ID:          "f-gw-1",
		Method:      "POST",
		URL:         upstream.URL + "/v1/order?channel=android",
		Host:        strings.TrimPrefix(upstream.URL, "http://"),
		Path:        "/v1/order",
		Status:      200,
		ReqHeaders:  map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		ReqBody:     []byte("item=book&qty=2"),
		RespHeaders: map[string]string{"Content-Type": "application/json"},
		RespBody:    []byte(`{"code":0,"msg":"ok","data":{"id":1}}`),
		Timestamp:   time.Now().UTC(),
	}
	if err := st.SaveFlow(flow); err != nil {
		t.Fatalf("SaveFlow: %v", err)
	}

	// Create a dummy HTTP signer endpoint to test endpoint_url priority over workspace_script_path.
	signerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"sign":"live-sig-abc"}`))
	}))
	defer signerSrv.Close()

	pubRes, err := app.PublishRestoredFlowToGateway(RestoredGatewayPublishRequest{
		FlowID:              "f-gw-1",
		Slug:                "order-create",
		DynamicParams:       []string{"channel", "item"},
		RestorationMode:     "promote_local_script",
		ScriptEngine:        "http",
		EndpointURL:         signerSrv.URL + "/sign",
		WorkspaceScriptPath: "scripts/nonexistent_should_be_ignored.py",
		VerifyBeforePublish: true,
	})
	if err != nil {
		t.Fatalf("PublishRestoredFlowToGateway: %v", err)
	}
	if pubRes.Signer == nil || pubRes.Signer.Kind != gateway.SignerKindHTTP {
		t.Fatalf("expected HTTP signer prioritized over workspace_script_path, got %+v", pubRes.Signer)
	}
	if pubRes.ParityDiff == nil {
		t.Fatal("expected non-nil ParityDiff")
	}
	if pubRes.ParityDiff.BusinessOK {
		t.Fatalf("expected BusinessOK=false for HTTP 200 business error, got %+v", pubRes.ParityDiff)
	}
	if pubRes.ParityDiff.BusinessCode != "-1" || !strings.Contains(pubRes.ParityDiff.BusinessMsg, "invalid sign") {
		t.Fatalf("unexpected business error fields: %+v", pubRes.ParityDiff)
	}
	if len(pubRes.ParityDiff.MissingKeys) == 0 || len(pubRes.ParityDiff.ExtraKeys) == 0 {
		t.Fatalf("expected missing & extra JSON keys in parity_diff, got %+v", pubRes.ParityDiff)
	}
	// Route must NOT be falsely marked verified on business error!
	if pubRes.Route.VerifiedStatus != 0 || pubRes.Route.VerifiedAt != "" {
		t.Fatalf("route falsely marked verified despite business error: %+v", pubRes.Route)
	}

	// Mark route verified manually, then unbind signer via UpdateGatewayRoute -> mode recomputed + verified cleared!
	routeCopy := *pubRes.Route
	routeCopy.VerifiedStatus = 200
	routeCopy.VerifiedAt = time.Now().UTC().Format(time.RFC3339)
	routeCopy.DetectedSigParams = []string{"X-Sign"}
	savedVerified, err := app.SaveGatewayRoute(routeCopy)
	if err != nil || savedVerified.VerifiedStatus != 200 {
		t.Fatalf("SaveGatewayRoute(verified) = (%+v, %v)", savedVerified, err)
	}

	unbound := *savedVerified
	unbound.SignerID = ""
	updated, err := app.UpdateGatewayRoute(unbound)
	if err != nil {
		t.Fatalf("UpdateGatewayRoute(unbind): %v", err)
	}
	if updated.RestorationMode != gateway.RestorationModeDraftUnrestored {
		t.Fatalf("RestorationMode = %q, want %q", updated.RestorationMode, gateway.RestorationModeDraftUnrestored)
	}
	if updated.VerifiedStatus != 0 || updated.VerifiedAt != "" {
		t.Fatalf("expected stale verification cleared on signer change, got status=%d at=%q", updated.VerifiedStatus, updated.VerifiedAt)
	}

	// Form-urlencoded POST route SDK export across all 5 languages (must NOT force application/json!).
	formRoute, err := app.SaveGatewayRoute(gateway.ServiceRoute{
		Slug:           "form-post",
		Name:           "Form Post",
		UpstreamURL:    upstream.URL + "/submit",
		UpstreamMethod: "POST",
		StaticHeaders:  map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		StaticQuery:    map[string]string{"channel": "android"},
		BodyTemplate:   "item={{input.item}}",
		DynamicParams:  []string{"channel", "item"},
		Enabled:        true,
	})
	if err != nil {
		t.Fatalf("SaveGatewayRoute(form-post): %v", err)
	}
	curlSDK, err := app.ExportGatewayRouteSDK(formRoute.ID, "curl")
	if err != nil {
		t.Fatalf("ExportGatewayRouteSDK(curl): %v", err)
	}
	if strings.Contains(curlSDK, "application/json") || !strings.Contains(curlSDK, "application/x-www-form-urlencoded") || !strings.Contains(curlSDK, "channel=") {
		t.Fatalf("curl SDK forced JSON or lost query/form separation:\n%s", curlSDK)
	}
	for _, lang := range []string{"python", "node", "go", "typescript"} {
		sdk, err := app.ExportGatewayRouteSDK(formRoute.ID, lang)
		if err != nil || strings.TrimSpace(sdk) == "" {
			t.Fatalf("ExportGatewayRouteSDK(%s) failed: err=%v", lang, err)
		}
		if strings.Contains(sdk, "application/json") {
			t.Errorf("SDK(%s) unexpectedly used application/json for form route:\n%s", lang, sdk)
		}
	}
}

func TestStartAISwarmNonBlockingAndValidation(t *testing.T) {
	app := newTestAIAgentApp(t)

	// 1. Synchronous validation rejection (missing goal).
	if _, err := app.StartAISwarm(ai.SwarmRunRequest{CaseID: "case-nb-empty"}); err == nil {
		t.Fatal("expected synchronous validation error when goal is empty")
	}

	// 2. Non-blocking launch: LLM server blocks on releaseCh; StartAISwarm MUST return immediately!
	blockCh := make(chan struct{})
	inFlight := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case inFlight <- struct{}{}:
		default:
		}
		select {
		case <-blockCh:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "chatcmpl-nb",
			"model": "mock",
			"choices": []map[string]any{{
				"index": 0,
				"message": map[string]any{
					"role":    "assistant",
					"content": `{"action":"finish","summary":"done","verdict":"confirmed","confidence":0.9}`,
				},
				"finish_reason": "stop",
			}},
		})
	}))
	defer srv.Close()

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "p-nb",
		Name:     "NB Mock",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srv.URL,
		APIKey:   "sk-nb-123456",
		Model:    "mock",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	if err := app.SetActiveAIProfile("p-nb"); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}

	reporterOff := false
	start := time.Now()
	sess, err := app.StartAISwarm(ai.SwarmRunRequest{
		CaseID:           "case-nb-async",
		Goal:             "Verify non-blocking launch",
		ExecutionMode:    ai.SwarmExecStaged,
		Roles:            []string{ai.SwarmRoleStatic},
		MaxStepsPerAgent: 1,
		ReporterEnabled:  &reporterOff,
	})
	elapsed := time.Since(start)
	if err != nil {
		close(blockCh)
		t.Fatalf("StartAISwarm: %v", err)
	}
	if elapsed > 2*time.Second {
		close(blockCh)
		t.Fatalf("StartAISwarm blocked for %v; expected immediate non-blocking return", elapsed)
	}
	if sess == nil || sess.Status != ai.SwarmStatusRunning {
		close(blockCh)
		t.Fatalf("expected running initial snapshot, got %+v", sess)
	}

	// Duplicate concurrent launch for same case must fail synchronously!
	if _, dupErr := app.StartAISwarm(ai.SwarmRunRequest{
		CaseID: "case-nb-async",
		Goal:   "Duplicate",
	}); dupErr == nil {
		close(blockCh)
		t.Fatal("expected duplicate concurrent StartAISwarm to fail synchronously")
	}

	select {
	case <-inFlight:
	case <-time.After(3 * time.Second):
		close(blockCh)
		t.Fatal("background swarm goroutine never reached mock LLM")
	}
	close(blockCh)
	if !app.waitAISwarm("case-nb-async", 5*time.Second) {
		t.Fatal("background swarm did not finish cleanly")
	}
	finalSess, err := app.GetAISwarmSession("case-nb-async")
	if err != nil || finalSess.Status != ai.SwarmStatusCompleted {
		t.Fatalf("final session = (%+v, %v)", finalSess, err)
	}
}

func TestGetTraceMermaidCacheBlackboardKindsAndNewAIExpertTools(t *testing.T) {
	app, st := newHardeningApp(t)

	// 1. GetTraceMermaid reuses cached trace result without needing flow/APK on disk.
	app.traceMu.Lock()
	app.traceState = &DeepTraceState{
		RunID:   "trace-1",
		FlowID:  "f99",
		Package: "com.demo.cached",
		Status:  "done",
		Result: &captrace.TraceResult{
			Package: "com.demo.cached",
			Mermaid: "graph TD\n  A[Client] --> B[Signer]",
		},
	}
	app.traceMu.Unlock()

	mermaid, err := app.GetTraceMermaid("f99", "com.demo.cached")
	if err != nil || !strings.Contains(mermaid, "A[Client] --> B[Signer]") {
		t.Fatalf("GetTraceMermaid(cached) = (%q, %v)", mermaid, err)
	}

	// 2. SaveFridaDynamicEvidence maps crypto_key -> ArtifactKindKey.
	evRes, err := app.SaveFridaDynamicEvidence(FridaDynamicEvidenceRequest{
		Title:           "AES Key Capture",
		Target:          "com.demo.cached",
		Mode:            "launch_attach",
		Summary:         "Captured AES-128 key 00112233445566778899aabbccddeeff",
		AddToBlackboard: true,
		BlackboardKind:  "crypto_key",
	})
	if err != nil {
		t.Fatalf("SaveFridaDynamicEvidence(crypto_key): %v", err)
	}
	loadedCase, err := app.GetRECase(evRes.CaseID)
	if err != nil || len(loadedCase.Artifacts) == 0 || loadedCase.Artifacts[0].Kind != notes.ArtifactKindKey {
		t.Fatalf("expected notes.ArtifactKindKey for crypto_key evidence, got %+v", loadedCase)
	}

	// 3. Test new AI expert tools via makeAllExpertToolHandler!
	toolCtx := newAgentToolContext(ai.AgentRunRequest{CaseID: evRes.CaseID})
	handler := app.makeAllExpertToolHandler(toolCtx)

	// 3a. pkgvault_inspect + wxapkg_read
	wxPath := buildSyntheticWxapkg(t, map[string][]byte{
		"/sign.js": []byte(`exports.sign = () => "deadbeef";`),
	})
	pkgItem, err := app.ImportPackage(pkgvault.ImportRequest{FilePath: wxPath, Name: "Tool MiniApp"})
	if err != nil {
		t.Fatalf("ImportPackage: %v", err)
	}
	pvOut, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "pkgvault_inspect",
		Args: map[string]any{"action": "list"},
	})
	if err != nil || !strings.Contains(pvOut, pkgItem.ID) {
		t.Fatalf("pkgvault_inspect failed: out=%q err=%v", pvOut, err)
	}
	wxOut, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "wxapkg_read",
		Args: map[string]any{"action": "read", "target": pkgItem.ID, "entry_path": "/sign.js"},
	})
	if err != nil || !strings.Contains(wxOut, "deadbeef") {
		t.Fatalf("wxapkg_read failed: out=%q err=%v", wxOut, err)
	}

	// 3b. deep_trace (cached trace lookup)
	dtOut, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "deep_trace",
		Args: map[string]any{"flow_id": "f99", "package_name": "com.demo.cached"},
	})
	if err != nil || !strings.Contains(dtOut, "cached_trace") {
		t.Fatalf("deep_trace failed: out=%q err=%v", dtOut, err)
	}

	// 3c. exec_trace_query
	sampleTrace := `[CAP_TRACE] {"seq":1,"ts":1000,"tid":42,"kind":"call","source":"stalker","arch":"arm64","module":"libcrypto.so","module_base":"0x70000000","address":"0x70002000","offset":"0x2000","symbol":"sign_entry"}
[CAP_TRACE] {"seq":2,"ts":1001,"tid":42,"kind":"insn","module":"libcrypto.so","address":"0x70002004","offset":"0x2004","insn":"eor x0, x0, x1","regs":{"x0":"0xdead","x1":"0xbeef"}}`
	sess, err := app.ImportExecTrace("sample-trace", "auto", sampleTrace, "0x70000000")
	if err != nil {
		t.Fatalf("ImportExecTrace: %v", err)
	}
	etOut, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "exec_trace_query",
		Args: map[string]any{"action": "summary", "session_id": sess.ID},
	})
	if err != nil || !strings.Contains(etOut, sess.ID) {
		t.Fatalf("exec_trace_query failed: out=%q err=%v", etOut, err)
	}

	// 3d. tls_scan_apk
	apkPath := buildMinimalZipAPK(t, map[string][]byte{
		"res/xml/network_security_config.xml": []byte(`<network-security-config><domain-config><domain>api.demo.test</domain><pin-set><pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin></pin-set></domain-config></network-security-config>`),
	})
	tlsOut, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "tls_scan_apk",
		Args: map[string]any{"apk_path": apkPath},
	})
	if err != nil || !strings.Contains(tlsOut, `"has_pinning":true`) {
		t.Fatalf("tls_scan_apk failed: out=%q err=%v", tlsOut, err)
	}

	// 3e. ios_analyze (minimal IPA with XML Info.plist + minimal 64-bit ARM64 Mach-O header)
	ipaPath := filepath.Join(t.TempDir(), "Demo.ipa")
	{
		var machoHdr bytes.Buffer
		_ = binary.Write(&machoHdr, binary.LittleEndian, uint32(0xfeedfacf)) // MH_MAGIC_64
		_ = binary.Write(&machoHdr, binary.LittleEndian, uint32(0x0100000c)) // CPU_TYPE_ARM64
		_ = binary.Write(&machoHdr, binary.LittleEndian, uint32(0))          // CPU_SUBTYPE_ARM64_ALL
		_ = binary.Write(&machoHdr, binary.LittleEndian, uint32(2))          // MH_EXECUTE
		_ = binary.Write(&machoHdr, binary.LittleEndian, uint32(0))          // ncmds
		_ = binary.Write(&machoHdr, binary.LittleEndian, uint32(0))          // sizeofcmds
		_ = binary.Write(&machoHdr, binary.LittleEndian, uint32(0x00200000)) // MH_PIE
		_ = binary.Write(&machoHdr, binary.LittleEndian, uint32(0))          // reserved

		f, _ := os.Create(ipaPath)
		zw := zip.NewWriter(f)
		w, _ := zw.Create("Payload/Demo.app/Info.plist")
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.demo.ios</string><key>CFBundleExecutable</key><string>Demo</string></dict></plist>`))
		bw, _ := zw.Create("Payload/Demo.app/Demo")
		_, _ = bw.Write(machoHdr.Bytes())
		_ = zw.Close()
		_ = f.Close()
	}
	iosOut, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "ios_analyze",
		Args: map[string]any{"file_path": ipaPath},
	})
	if err != nil || !strings.Contains(iosOut, "com.demo.ios") {
		t.Fatalf("ios_analyze failed: out=%q err=%v", iosOut, err)
	}

	// 3f. unidbg_autostub
	stubOut, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "unidbg_autostub",
		Args: map[string]any{
			"raw_log": `java.lang.UnsupportedOperationException: com/demo/App->getToken()Ljava/lang/String;`,
		},
	})
	if err != nil || !strings.Contains(stubOut, "getToken") {
		t.Fatalf("unidbg_autostub failed: out=%q err=%v", stubOut, err)
	}

	// 3g. flow_streams + flow_detail gzip decoding
	_ = st.SaveFlow(&types.Flow{
		ID:          "f-stream-tool",
		Method:      "GET",
		URL:         "https://ws.demo.test/events",
		Host:        "ws.demo.test",
		Path:        "/events",
		Status:      101,
		RespHeaders: map[string]string{"Content-Encoding": "gzip"},
		RespBody:    gzipBytes(t, []byte(`{"gunzipped":true}`)),
		Timestamp:   time.Now().UTC(),
	})
	app.handleProxyStreamEvent(proxy.StreamEvent{
		ID:        "f-stream-tool-1",
		FlowID:    "f-stream-tool",
		Timestamp: time.Now().UTC(),
		Type:      proxy.StreamEventWebSocketFrame,
		Direction: proxy.StreamDirectionClientServer,
		Opcode:    "text",
		Payload:   []byte("ping-payload"),
	})
	fsOut, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "flow_streams",
		Args: map[string]any{"flow_id": "f-stream-tool"},
	})
	if err != nil || !strings.Contains(fsOut, "ping-payload") {
		t.Fatalf("flow_streams failed: out=%q err=%v", fsOut, err)
	}
	fdOut, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "flow_detail",
		Args: map[string]any{"flow_id": "f-stream-tool"},
	})
	if err != nil || !strings.Contains(fdOut, `\"gunzipped\":true`) {
		t.Fatalf("flow_detail gzip decode failed: out=%q err=%v", fdOut, err)
	}

	// 3h. frida_rpc_call returns clean error when no active Frida session exists (verifies dispatch & device lock).
	if _, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "frida_rpc_call",
		Args: map[string]any{"action": "list"},
	}); err == nil {
		t.Fatal("expected frida_rpc_call without active session to return an error")
	}

	// 3i. http_probe gzip decompression & invalid proxy_url validation.
	gzSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(gzipBytes(t, []byte(`{"probe_decoded":"yes_gzip"}`)))
	}))
	defer gzSrv.Close()

	probeOut, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "http_probe",
		Args: map[string]any{
			"url":             gzSrv.URL,
			"expect_status":   200,
			"expect_contains": "yes_gzip",
		},
	})
	if err != nil || !strings.Contains(probeOut, `"expect_passed":true`) || !strings.Contains(probeOut, "yes_gzip") {
		t.Fatalf("http_probe gzip decode failed: out=%q err=%v", probeOut, err)
	}
	if _, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "http_probe",
		Args: map[string]any{"url": gzSrv.URL, "proxy_url": "ftp://bad-proxy:21"},
	}); err == nil {
		t.Fatal("expected invalid proxy_url scheme to be rejected")
	}

	// 4. CancelAIDiagnose returns false when idle, and hex encoding sanity for protobuf input.
	if app.CancelAIDiagnose() {
		t.Fatal("expected CancelAIDiagnose() == false when idle")
	}
	if _, err := hex.DecodeString("089601"); err != nil {
		t.Fatal(err)
	}
	_ = cryptolab.ListOperations()
}

func TestAuditFixesGatewayConfigAndSystemPathAbs(t *testing.T) {
	// 1. Existing gateway/config.json listen_addr must NOT be overwritten by settings["gateway_addr"],
	//    and CapturePayloads defaults to true.
	app, _ := newHardeningApp(t)
	gwDir := filepath.Join(app.certDir, "gateway")
	if err := os.MkdirAll(gwDir, 0o755); err != nil {
		t.Fatalf("mkdir gateway dir: %v", err)
	}
	if err := os.WriteFile(
		filepath.Join(gwDir, "config.json"),
		[]byte(`{"listen_addr":"127.0.0.1:19090","max_logs":300}`),
		0o600,
	); err != nil {
		t.Fatalf("write config.json: %v", err)
	}
	app.mu.Lock()
	app.settings["gateway_addr"] = "127.0.0.1:19999"
	app.mu.Unlock()

	cfg := app.GetGatewayConfig()
	if cfg.ListenAddr != "127.0.0.1:19090" {
		t.Fatalf("expected existing config.json listen_addr 127.0.0.1:19090 to be preserved, got %q", cfg.ListenAddr)
	}
	if !cfg.CapturePayloads {
		t.Fatalf("expected GetGatewayConfig().CapturePayloads == true on legacy config.json")
	}

	// 2. validateLocalSystemPath resolves leading-dash relative filenames to absolute paths.
	dashDir := t.TempDir()
	dashFile := filepath.Join(dashDir, "-dash-file.txt")
	if err := os.WriteFile(dashFile, []byte("ok"), 0o600); err != nil {
		t.Fatalf("write dash file: %v", err)
	}
	t.Chdir(dashDir)
	resolved, err := validateLocalSystemPath("-dash-file.txt")
	if err != nil {
		t.Fatalf("validateLocalSystemPath(-dash-file.txt): %v", err)
	}
	if !filepath.IsAbs(resolved) {
		t.Fatalf("expected absolute path from validateLocalSystemPath, got %q", resolved)
	}
	if strings.HasPrefix(resolved, "-") {
		t.Fatalf("resolved path must not start with '-': %q", resolved)
	}
}
