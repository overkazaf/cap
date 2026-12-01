package cli

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/i18n"
	"github.com/overkazaf/cap/internal/recon"
)

func TestRootHelpIncludesReconAndAI(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	orig := i18n.Lang()
	defer i18n.SetLang(string(orig))
	i18n.SetLang("en")

	out, err := execCLI(t, "", "--help")
	if err != nil {
		t.Fatalf("cap --help failed: %v", err)
	}
	for _, want := range []string{"recon", "ai"} {
		if !strings.Contains(out, want) {
			t.Errorf("cap --help missing command %q:\n%s", want, out)
		}
	}
}

func TestCLIReconSubcommands(t *testing.T) {
	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)
	capDir := filepath.Join(homeDir, ".cap")
	if err := os.MkdirAll(capDir, 0o755); err != nil {
		t.Fatalf("mkdir .cap: %v", err)
	}

	// 1. status loads saved recon_* paths from ~/.cap/settings.json
	fakeNmap := filepath.Join(t.TempDir(), "mock-nmap")
	if err := os.WriteFile(fakeNmap, []byte("#!/bin/sh\necho 'Nmap version 7.94'\n"), 0o755); err != nil {
		t.Fatalf("write mock-nmap: %v", err)
	}
	settingsJSON, _ := json.Marshal(map[string]string{
		"recon_nmap_path":      fakeNmap,
		"recon_subfinder_path": "/nonexistent/subfinder",
		"recon_whois_path":     "/nonexistent/whois",
		"recon_dig_path":       "/nonexistent/dig",
	})
	if err := os.WriteFile(filepath.Join(capDir, "settings.json"), settingsJSON, 0o644); err != nil {
		t.Fatalf("write settings.json: %v", err)
	}

	out, err := execCLI(t, "", "recon", "status", "--json")
	if err != nil {
		t.Fatalf("cap recon status --json: %v\n%s", err, out)
	}
	var tc recon.ToolchainInfo
	if err := json.Unmarshal([]byte(out), &tc); err != nil {
		t.Fatalf("unmarshal toolchain info: %v\n%s", err, out)
	}
	if !tc.Nmap.Ready || tc.Nmap.Path != fakeNmap || tc.Nmap.Version != "7.94" {
		t.Fatalf("expected saved recon_nmap_path loaded and ready, got %+v", tc.Nmap)
	}
	out, err = execCLI(t, "", "recon", "status")
	if err != nil || !strings.Contains(out, "nmap") {
		t.Fatalf("cap recon status text failed: err=%v out=%s", err, out)
	}

	// 2. domain (loopback)
	out, err = execCLI(t, "", "recon", "domain", "127.0.0.1", "--json")
	if err != nil {
		t.Fatalf("cap recon domain --json: %v\n%s", err, out)
	}
	var domRep recon.DomainReport
	if err := json.Unmarshal([]byte(out), &domRep); err != nil || domRep.Target != "127.0.0.1" {
		t.Fatalf("unexpected domain report: err=%v rep=%+v", err, domRep)
	}

	// 3. site (--no-discovery --insecure --json and text)
	siteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.26.0")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><head><title>CLI Recon Site</title></head><body>hi</body></html>"))
	}))
	defer siteSrv.Close()

	out, err = execCLI(t, "", "recon", "site", siteSrv.URL, "--no-discovery", "--insecure", "--json")
	if err != nil {
		t.Fatalf("cap recon site --json: %v\n%s", err, out)
	}
	var siteProf recon.SiteProfile
	if err := json.Unmarshal([]byte(out), &siteProf); err != nil || siteProf.Title != "CLI Recon Site" {
		t.Fatalf("unexpected site profile: err=%v prof=%+v", err, siteProf)
	}
	out, err = execCLI(t, "", "recon", "site", siteSrv.URL, "--no-discovery")
	if err != nil || !strings.Contains(out, "CLI Recon Site") {
		t.Fatalf("cap recon site text failed: err=%v out=%s", err, out)
	}

	// 4. tls (--port --json and text)
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()
	parsedTLS, _ := url.Parse(tlsSrv.URL)
	tlsHost, tlsPort, _ := net.SplitHostPort(parsedTLS.Host)

	out, err = execCLI(t, "", "recon", "tls", tlsHost, "--port", tlsPort, "--json")
	if err != nil {
		t.Fatalf("cap recon tls --json: %v\n%s", err, out)
	}
	var tlsRep recon.TLSInspectReport
	if err := json.Unmarshal([]byte(out), &tlsRep); err != nil || tlsRep.Leaf == nil {
		t.Fatalf("unexpected tls report: err=%v rep=%+v", err, tlsRep)
	}
	out, err = execCLI(t, "", "recon", "tls", tlsHost, "--port", tlsPort)
	if err != nil || !strings.Contains(out, "TLS") {
		t.Fatalf("cap recon tls text failed: err=%v out=%s", err, out)
	}

	// 5. subdomains (--no-ct/--no-subfinder/--no-dns/--json)
	if _, err := execCLI(t, "", "recon", "subdomains", "example.test", "--no-ct", "--no-subfinder", "--no-dns"); err == nil {
		t.Fatal("expected error when all subdomain sources are disabled")
	}
	ctSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"name_value":"app.example.test"},{"name_value":"gw.example.test"}]`))
	}))
	defer ctSrv.Close()

	out, err = execCLI(t, "", "recon", "subdomains", "example.test", "--no-subfinder", "--no-dns", "--ct-endpoint", ctSrv.URL+"/?q=%s", "--json")
	if err != nil {
		t.Fatalf("cap recon subdomains --json: %v\n%s", err, out)
	}
	var subRep recon.SubdomainReport
	if err := json.Unmarshal([]byte(out), &subRep); err != nil || subRep.TotalCount != 2 {
		t.Fatalf("unexpected subdomain report: err=%v rep=%+v", err, subRep)
	}

	// 6. ports (--engine native --preset custom --ports --service-version --timeout-ms --json)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nServer: CapTest\r\n\r\n"))
			_ = c.Close()
		}
	}()
	openPort := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)

	out, err = execCLI(t, "", "recon", "ports", "127.0.0.1",
		"--engine", "native",
		"--preset", "custom",
		"--ports", openPort,
		"--service-version",
		"--timeout-ms", "500",
		"--json")
	if err != nil {
		t.Fatalf("cap recon ports --json: %v\n%s", err, out)
	}
	var psRes recon.PortScanResult
	if err := json.Unmarshal([]byte(out), &psRes); err != nil || psRes.OpenCount != 1 {
		t.Fatalf("unexpected portscan result: err=%v res=%+v", err, psRes)
	}
	out, err = execCLI(t, "", "recon", "ports", "127.0.0.1", "--engine", "native", "--ports", openPort, "--timeout-ms", "500")
	if err != nil || !strings.Contains(out, openPort) {
		t.Fatalf("cap recon ports text failed: err=%v out=%s", err, out)
	}

	// 7. history (--json, --show <id>, --clear)
	out, err = execCLI(t, "", "recon", "history", "--json")
	if err != nil {
		t.Fatalf("cap recon history --json: %v\n%s", err, out)
	}
	var entries []recon.ReconHistoryEntry
	if err := json.Unmarshal([]byte(out), &entries); err != nil || len(entries) < 3 {
		t.Fatalf("expected persisted recon history entries, err=%v len=%d", err, len(entries))
	}

	out, err = execCLI(t, "", "recon", "history", "--show", entries[0].ID, "--json")
	if err != nil {
		t.Fatalf("cap recon history --show: %v\n%s", err, out)
	}
	var shown recon.ReconHistoryEntry
	if err := json.Unmarshal([]byte(out), &shown); err != nil || shown.ID != entries[0].ID {
		t.Fatalf("unexpected history --show output: err=%v entry=%+v", err, shown)
	}

	out, err = execCLI(t, "", "recon", "history", "--clear", "--json")
	if err != nil {
		t.Fatalf("cap recon history --clear: %v\n%s", err, out)
	}
	out, err = execCLI(t, "", "recon", "history", "--json")
	if err != nil {
		t.Fatalf("cap recon history after clear: %v\n%s", err, out)
	}
	var remaining []recon.ReconHistoryEntry
	if err := json.Unmarshal([]byte(out), &remaining); err != nil || len(remaining) != 0 {
		t.Fatalf("expected 0 history entries after clear, err=%v len=%d", err, len(remaining))
	}
}

func TestCLIAISubcommands(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	// 1. status & presets
	out, err := execCLI(t, "", "ai", "status", "--json")
	if err != nil {
		t.Fatalf("cap ai status --json: %v\n%s", err, out)
	}
	var initCfg ai.PublicAIConfig
	if err := json.Unmarshal([]byte(out), &initCfg); err != nil || !initCfg.RedactSecrets {
		t.Fatalf("unexpected initial AI status: err=%v cfg=%+v", err, initCfg)
	}

	out, err = execCLI(t, "", "ai", "presets", "--json")
	if err != nil {
		t.Fatalf("cap ai presets --json: %v\n%s", err, out)
	}
	var presets []ai.ProviderPreset
	if err := json.Unmarshal([]byte(out), &presets); err != nil || len(presets) < 5 {
		t.Fatalf("unexpected AI presets: err=%v len=%d", err, len(presets))
	}
	if out, err = execCLI(t, "", "ai", "presets"); err != nil || !strings.Contains(out, "ollama") {
		t.Fatalf("cap ai presets text failed: err=%v out=%s", err, out)
	}

	// Mock OpenAI-compatible provider server
	var mockMode atomic.Int32 // 0=valid fix, 1=bad syntax, 2=destructive rm -rf /
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		userMsg := ""
		for _, m := range body.Messages {
			if m.Role == "user" {
				userMsg = m.Content
			}
		}

		content := "OK"
		if strings.Contains(userMsg, "bad_var") {
			patched := "value = 42\nprint(value)\n"
			switch mockMode.Load() {
			case 1:
				patched = "def broken(:\n"
			case 2:
				patched = "import os\nos.system('rm -rf /')\n"
			}
			diagPayload := map[string]any{
				"root_cause":     "Undefined variable bad_var",
				"error_category": "runtime",
				"confidence":     0.94,
				"fix_kind":       ai.FixKindCodePatch,
				"explanation":    "Defined value = 42 and printed it",
				"patched_code":   patched,
				"verify_hint":    "python3 script.py",
			}
			raw, _ := json.Marshal(diagPayload)
			content = string(raw)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]any{"role": "assistant", "content": content}},
			},
			"usage": map[string]any{"prompt_tokens": 20, "completion_tokens": 18},
		})
	}))
	defer mockSrv.Close()

	// 2. profiles --add (--api-key-env & --api-key), --activate, list, --delete
	t.Setenv("CAP_CLI_AI_KEY", "sk-cli-secret-abcdef123456")
	out, err = execCLI(t, "", "ai", "profiles",
		"--add", "Primary Mock",
		"--provider", "openai_compat",
		"--base-url", mockSrv.URL,
		"--model", "gpt-4.1",
		"--api-key-env", "CAP_CLI_AI_KEY",
		"--json")
	if err != nil {
		t.Fatalf("cap ai profiles --add (env): %v\n%s", err, out)
	}
	if strings.Contains(out, "sk-cli-secret-abcdef123456") {
		t.Fatalf("raw API key must never appear in CLI output:\n%s", out)
	}
	var prof1 ai.PublicProviderConfig
	if err := json.Unmarshal([]byte(out), &prof1); err != nil || !prof1.HasAPIKey || prof1.Name != "Primary Mock" {
		t.Fatalf("unexpected profile 1: err=%v prof=%+v", err, prof1)
	}

	out, err = execCLI(t, "", "ai", "profiles",
		"--add",
		"--provider", "deepseek",
		"--base-url", mockSrv.URL,
		"--api-key", "sk-second-secret-999999999",
		"--json")
	if err != nil {
		t.Fatalf("cap ai profiles --add (preset): %v\n%s", err, out)
	}
	var prof2 ai.PublicProviderConfig
	if err := json.Unmarshal([]byte(out), &prof2); err != nil || prof2.Provider != ai.ProviderOpenAICompat {
		t.Fatalf("unexpected profile 2: err=%v prof=%+v", err, prof2)
	}

	if out, err = execCLI(t, "", "ai", "profiles", "--activate", prof2.ID); err != nil || !strings.Contains(out, prof2.ID) {
		t.Fatalf("cap ai profiles --activate failed: err=%v out=%s", err, out)
	}
	if out, err = execCLI(t, "", "ai", "profiles"); err != nil || !strings.Contains(out, prof1.ID) || !strings.Contains(out, prof2.ID) {
		t.Fatalf("cap ai profiles list failed: err=%v out=%s", err, out)
	}

	// 3. test (--profile and default active)
	out, err = execCLI(t, "", "ai", "test", "--profile", prof1.ID, "--json")
	if err != nil {
		t.Fatalf("cap ai test --profile --json: %v\n%s", err, out)
	}
	var testRes ai.TestConnectionResult
	if err := json.Unmarshal([]byte(out), &testRes); err != nil || !testRes.OK {
		t.Fatalf("unexpected test result: err=%v res=%+v", err, testRes)
	}
	if out, err = execCLI(t, "", "ai", "test"); err != nil || !strings.Contains(out, "OK") {
		t.Fatalf("cap ai test default active failed: err=%v out=%s", err, out)
	}

	// 4. diagnose (--scope, --file, --error, --log-file, --locale, --json)
	workDir := t.TempDir()
	scriptPath := filepath.Join(workDir, "emulate.py")
	origCode := "print(bad_var)\n"
	if err := os.WriteFile(scriptPath, []byte(origCode), 0o644); err != nil {
		t.Fatalf("write script: %v", err)
	}
	logPath := filepath.Join(workDir, "run.log")
	if err := os.WriteFile(logPath, []byte("NameError: name 'bad_var' is not defined\n"), 0o644); err != nil {
		t.Fatalf("write log: %v", err)
	}

	out, err = execCLI(t, "", "ai", "diagnose",
		"--scope", "qiling",
		"--file", scriptPath,
		"--error", "NameError: name 'bad_var' is not defined",
		"--log-file", logPath,
		"--locale", "en",
		"--json")
	if err != nil {
		t.Fatalf("cap ai diagnose --json: %v\n%s", err, out)
	}
	var diagRes ai.DiagnoseResult
	if err := json.Unmarshal([]byte(out), &diagRes); err != nil || diagRes.FixKind != ai.FixKindCodePatch || diagRes.Validation == nil || !diagRes.Validation.Passed {
		t.Fatalf("unexpected diagnose result: err=%v res=%+v", err, diagRes)
	}

	// 5. fix (default prints unified diff without modifying file)
	out, err = execCLI(t, "", "ai", "fix",
		"--scope", "qiling",
		"--file", scriptPath,
		"--log-file", logPath)
	if err != nil {
		t.Fatalf("cap ai fix dry-run: %v\n%s", err, out)
	}
	if !strings.Contains(out, "-print(bad_var)") || !strings.Contains(out, "+value = 42") {
		t.Fatalf("expected unified diff in cap ai fix output:\n%s", out)
	}
	if raw, _ := os.ReadFile(scriptPath); string(raw) != origCode {
		t.Fatalf("dry-run fix must not modify file, got %q", string(raw))
	}
	if _, err := os.Stat(scriptPath + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("dry-run fix must not create .bak file")
	}

	// 6. fix --apply rejects unvalidated syntax error AND destructive patch (rm -rf /) without touching file
	mockMode.Store(1)
	if _, err := execCLI(t, "", "ai", "fix", "--scope", "qiling", "--file", scriptPath, "--log-file", logPath, "--apply"); err == nil {
		t.Fatal("expected cap ai fix --apply to fail when syntax validation fails")
	}
	if raw, _ := os.ReadFile(scriptPath); string(raw) != origCode {
		t.Fatalf("failed syntax validation must leave file unchanged, got %q", string(raw))
	}

	mockMode.Store(2)
	if _, err := execCLI(t, "", "ai", "fix", "--scope", "qiling", "--file", scriptPath, "--log-file", logPath, "--apply"); err == nil {
		t.Fatal("expected cap ai fix --apply to reject destructive rm -rf / patch")
	}
	if raw, _ := os.ReadFile(scriptPath); string(raw) != origCode {
		t.Fatalf("destructive patch rejection must leave file unchanged, got %q", string(raw))
	}
	if _, err := os.Stat(scriptPath + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("rejected destructive patch must not create .bak file")
	}
	mockMode.Store(0)

	// 7. fix --apply writes validated PatchedCode + creates .bak backup
	out, err = execCLI(t, "", "ai", "fix",
		"--scope", "qiling",
		"--file", scriptPath,
		"--log-file", logPath,
		"--apply",
		"--json")
	if err != nil {
		t.Fatalf("cap ai fix --apply --json: %v\n%s", err, out)
	}
	var fixOut struct {
		ai.DiagnoseResult
		Applied    bool   `json:"applied"`
		BackupPath string `json:"backup_path"`
	}
	if err := json.Unmarshal([]byte(out), &fixOut); err != nil || !fixOut.Applied || fixOut.BackupPath != scriptPath+".bak" {
		t.Fatalf("unexpected fix --apply output: err=%v out=%s", err, out)
	}
	if raw, err := os.ReadFile(scriptPath); err != nil || string(raw) != "value = 42\nprint(value)\n" {
		t.Fatalf("patched file content mismatch: err=%v got=%q", err, string(raw))
	}
	if bak, err := os.ReadFile(scriptPath + ".bak"); err != nil || string(bak) != origCode {
		t.Fatalf("backup file content mismatch: err=%v got=%q", err, string(bak))
	}

	// 8. profiles --delete
	if out, err = execCLI(t, "", "ai", "profiles", "--delete", prof2.ID); err != nil || !strings.Contains(out, prof2.ID) {
		t.Fatalf("cap ai profiles --delete failed: err=%v out=%s", err, out)
	}
}

func TestCLIAIUsageSubcommand(t *testing.T) {
	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)

	// 1. Empty state JSON & text.
	out, err := execCLI(t, "", "ai", "usage", "--json")
	if err != nil {
		t.Fatalf("cap ai usage --json (empty): %v\n%s", err, out)
	}
	var emptySum ai.UsageSummary
	if err := json.Unmarshal([]byte(out), &emptySum); err != nil || emptySum.TotalCalls != 0 || emptySum.TotalTokens != 0 {
		t.Fatalf("unexpected empty usage summary: err=%v sum=%+v", err, emptySum)
	}
	if textOut, err := execCLI(t, "", "ai", "usage"); err != nil || !strings.Contains(textOut, "No AI token usage recorded yet") {
		t.Fatalf("cap ai usage empty text failed: err=%v out=%s", err, textOut)
	}

	// 2. Seed records across models & cases via Manager in the isolated HOME.
	mgr, err := ai.NewManager(filepath.Join(homeDir, ".cap"))
	if err != nil {
		t.Fatalf("ai.NewManager: %v", err)
	}
	if err := mgr.Usage().Record(ai.UsageRecord{
		Kind:             ai.UsageKindAgent,
		Model:            "deepseek-reasoner",
		CaseID:           "case-cli-1",
		Scope:            "agent",
		Label:            "step #1 · apk_inspect",
		PromptTokens:     400,
		CompletionTokens: 120,
		LatencyMs:        850,
		Success:          true,
	}); err != nil {
		t.Fatalf("Record 1: %v", err)
	}
	if err := mgr.Usage().Record(ai.UsageRecord{
		Kind:             ai.UsageKindDiagnose,
		Model:            "gpt-4.1",
		CaseID:           "case-cli-2",
		Scope:            ai.ScopeQiling,
		Label:            "emulate.py",
		PromptTokens:     150,
		CompletionTokens: 50,
		LatencyMs:        310,
		Success:          true,
	}); err != nil {
		t.Fatalf("Record 2: %v", err)
	}

	// 3. Global JSON + human-readable table + --limit.
	out, err = execCLI(t, "", "ai", "usage", "--limit", "1", "--json")
	if err != nil {
		t.Fatalf("cap ai usage --limit 1 --json: %v\n%s", err, out)
	}
	var sum ai.UsageSummary
	if err := json.Unmarshal([]byte(out), &sum); err != nil {
		t.Fatalf("unmarshal usage summary: %v\n%s", err, out)
	}
	if sum.TotalCalls != 2 || sum.TotalTokens != 720 || len(sum.ByModel) != 2 || len(sum.Recent) != 1 {
		t.Fatalf("unexpected usage summary: %+v", sum)
	}

	textOut, err := execCLI(t, "", "ai", "usage", "--limit", "10")
	if err != nil {
		t.Fatalf("cap ai usage text: %v\n%s", err, textOut)
	}
	for _, want := range []string{"Total Tokens:", "Today:", "Input / Output:", "By Model:", "deepseek-reasoner", "gpt-4.1", "Recent Calls"} {
		if !strings.Contains(textOut, want) {
			t.Errorf("cap ai usage text missing %q:\n%s", want, textOut)
		}
	}

	// 4. Case filtering (--case) and case-scoped --clear.
	out, err = execCLI(t, "", "ai", "usage", "--case", "case-cli-1", "--json")
	if err != nil {
		t.Fatalf("cap ai usage --case --json: %v\n%s", err, out)
	}
	var caseSum ai.UsageSummary
	if err := json.Unmarshal([]byte(out), &caseSum); err != nil || caseSum.TotalCalls != 1 || caseSum.TotalTokens != 520 {
		t.Fatalf("unexpected case usage summary: err=%v sum=%+v", err, caseSum)
	}

	if out, err = execCLI(t, "", "ai", "usage", "--case", "case-cli-1", "--clear", "--json"); err != nil || !strings.Contains(out, `"cleared": true`) {
		t.Fatalf("cap ai usage --case --clear --json failed: err=%v out=%s", err, out)
	}

	// Only case-cli-2 should remain.
	out, err = execCLI(t, "", "ai", "usage", "--json")
	if err != nil {
		t.Fatalf("cap ai usage after case clear: %v\n%s", err, out)
	}
	var remSum ai.UsageSummary
	if err := json.Unmarshal([]byte(out), &remSum); err != nil || remSum.TotalCalls != 1 || remSum.TotalTokens != 200 {
		t.Fatalf("unexpected remaining usage after case clear: err=%v sum=%+v", err, remSum)
	}

	// 5. Global --clear removes all remaining records.
	if out, err = execCLI(t, "", "ai", "usage", "--clear"); err != nil || !strings.Contains(out, "Cleared all AI usage history") {
		t.Fatalf("cap ai usage --clear failed: err=%v out=%s", err, out)
	}
	out, err = execCLI(t, "", "ai", "usage", "--json")
	if err != nil {
		t.Fatalf("cap ai usage after global clear: %v\n%s", err, out)
	}
	var finalSum ai.UsageSummary
	if err := json.Unmarshal([]byte(out), &finalSum); err != nil || finalSum.TotalCalls != 0 || finalSum.TotalTokens != 0 {
		t.Fatalf("expected 0 usage after global clear: err=%v sum=%+v", err, finalSum)
	}
}


func TestCLIAISkillsHarnessAndWriteup(t *testing.T) {
	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)

	// 1. List 9 built-in RE skills & inspect one via --show.
	out, err := execCLI(t, "", "ai", "skills", "--json")
	if err != nil {
		t.Fatalf("cap ai skills --json: %v\n%s", err, out)
	}
	var builtins []ai.RESkill
	if err := json.Unmarshal([]byte(out), &builtins); err != nil {
		t.Fatalf("unmarshal skills: %v\n%s", err, out)
	}
	if len(builtins) != 9 {
		t.Fatalf("expected 9 built-in skills, got %d", len(builtins))
	}

	showOut, err := execCLI(t, "", "ai", "skills", "--show", "reverse-writeup")
	if err != nil || !strings.Contains(showOut, "reverse-writeup") || !strings.Contains(showOut, "Prompt Body") {
		t.Fatalf("cap ai skills --show failed: err=%v out=%s", err, showOut)
	}

	// 2. Discover & import a local SKILL.md inside isolated HOME.
	localSkillDir := filepath.Join(homeDir, ".claude", "skills", "cli-test-re")
	if err := os.MkdirAll(localSkillDir, 0o755); err != nil {
		t.Fatalf("mkdir local skill: %v", err)
	}
	localSkillPath := filepath.Join(localSkillDir, "SKILL.md")
	if err := os.WriteFile(localSkillPath, []byte("---\nname: CLI Test RE\ndescription: Custom CLI RE skill\n---\n\nAlways verify ELF symbols before hooking.\n"), 0o644); err != nil {
		t.Fatalf("write SKILL.md: %v", err)
	}

	discOut, err := execCLI(t, "", "ai", "skills", "--discover", "--json")
	if err != nil {
		t.Fatalf("cap ai skills --discover --json: %v\n%s", err, discOut)
	}
	var candidates []ai.LocalSkillCandidate
	if err := json.Unmarshal([]byte(discOut), &candidates); err != nil || len(candidates) != 1 {
		t.Fatalf("expected 1 discovered candidate, got err=%v len=%d out=%s", err, len(candidates), discOut)
	}

	impOut, err := execCLI(t, "", "ai", "skills", "--import", localSkillPath, "--category", "static", "--role", "agent", "--json")
	if err != nil {
		t.Fatalf("cap ai skills --import: %v\n%s", err, impOut)
	}
	var imported ai.RESkill
	if err := json.Unmarshal([]byte(impOut), &imported); err != nil || imported.Category != ai.SkillCategoryStatic {
		t.Fatalf("unexpected imported skill: err=%v sk=%+v", err, imported)
	}

	// 3. Configure 2 mock AI profiles against a local httptest server.
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)

		var joined strings.Builder
		for _, m := range body.Messages {
			joined.WriteString(m.Content)
			joined.WriteByte('\n')
		}
		txt := joined.String()

		var content string
		switch {
		case strings.Contains(txt, "executive_summary") || strings.Contains(txt, "agreed_findings"):
			content = `{"executive_summary":"Consensus reached on CLI harness test.","agreed_findings":["Target ELF analyzed"],"divergences":[],"recommended_next":["Verify in Frida"],"model_comparison":{"cli-m1":"Fast","cli-m2":"Thorough"},"overall_verdict":"confirmed"}`
		case strings.Contains(txt, "html_arxiv") || strings.Contains(txt, "arXiv") || strings.Contains(txt, "arxiv-writeup"):
			content = `<!DOCTYPE html><html><head><title>CLI arXiv Paper</title></head><body><h1>CLI arXiv Paper</h1><p>Author: 0xAF</p></body></html>`
		case strings.Contains(txt, "Reverse Engineering Technical Writeup") || strings.Contains(txt, "reverse-writeup"):
			content = "# CLI Reverse Writeup\n\nConfirmed findings from multi-model CLI harness.\n"
		default:
			content = `{"thought":"Analyze target","plan":"Complete CLI trial","action":"finish","summary":"Confirmed signing logic in libcli.so.","key_findings":["libcli.so export verified"],"verdict":"confirmed","confidence":0.9}`
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "chatcmpl-cli-harness",
			"model": body.Model,
			"choices": []map[string]any{
				{"message": map[string]any{"role": "assistant", "content": content}},
			},
			"usage": map[string]any{"prompt_tokens": 90, "completion_tokens": 45, "total_tokens": 135},
		})
	}))
	defer mockSrv.Close()

	if _, err := execCLI(t, "", "ai", "profiles", "--add", "CLI M1", "--id", "cli-m1", "--provider", "openai_compat", "--base-url", mockSrv.URL, "--model", "cli-m1", "--api-key", "sk-cli-m1"); err != nil {
		t.Fatalf("add profile cli-m1: %v", err)
	}
	if _, err := execCLI(t, "", "ai", "profiles", "--add", "CLI M2", "--id", "cli-m2", "--provider", "openai_compat", "--base-url", mockSrv.URL, "--model", "cli-m2", "--api-key", "sk-cli-m2"); err != nil {
		t.Fatalf("add profile cli-m2: %v", err)
	}

	// 4. Run `cap ai harness` with 2 models + skill + auto-writeup.
	hOut, err := execCLI(t, "", "ai", "harness",
		"--goal", "Audit libcli.so signing pipeline",
		"--models", "cli-m1,cli-m2",
		"--skills", "android-re-methodology",
		"--writeup", "reverse-writeup",
		"--case", "case-cli-harness",
		"--steps", "2",
		"--json")
	if err != nil {
		t.Fatalf("cap ai harness --json: %v\n%s", err, hOut)
	}
	var run ai.HarnessRun
	if err := json.Unmarshal([]byte(hOut), &run); err != nil {
		t.Fatalf("unmarshal harness run: %v\n%s", err, hOut)
	}
	if run.Status != ai.HarnessStatusCompleted || len(run.Trials) != 2 || run.Consensus == nil || len(run.Writeups) == 0 {
		t.Fatalf("unexpected CLI harness run result: status=%s trials=%d consensus=%v writeups=%d",
			run.Status, len(run.Trials), run.Consensus != nil, len(run.Writeups))
	}

	// 5. Run `cap ai writeup` targeting arxiv-writeup and writing to --out file.
	outFile := filepath.Join(t.TempDir(), "paper.html")
	wOut, err := execCLI(t, "", "ai", "writeup",
		"--skill", "arxiv-writeup",
		"--case", "case-cli-harness",
		"--profile", "cli-m1",
		"--author", "0xAF",
		"--out", outFile,
		"--json")
	if err != nil {
		t.Fatalf("cap ai writeup --json: %v\n%s", err, wOut)
	}
	var wup ai.GeneratedWriteup
	if err := json.Unmarshal([]byte(wOut), &wup); err != nil {
		t.Fatalf("unmarshal writeup: %v\n%s", err, wOut)
	}
	if wup.Format != ai.WriteupFormatHTMLArxiv || wup.SavedPath != outFile {
		t.Fatalf("unexpected writeup result: %+v", wup)
	}
	rawFile, err := os.ReadFile(outFile)
	if err != nil || !strings.Contains(string(rawFile), "CLI arXiv Paper") {
		t.Fatalf("expected written arXiv HTML file at %s, err=%v content=%q", outFile, err, string(rawFile))
	}
}

func TestCLIAISwarmSubcommand(t *testing.T) {
	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)

	var algoTurn atomic.Int32
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)

		var sysPrompt string
		for _, m := range body.Messages {
			if m.Role == "system" {
				sysPrompt += m.Content + "\n"
			}
		}

		var content string
		switch {
		case strings.Contains(sysPrompt, "Swarm Lead Synthesizer"):
			raw, _ := json.Marshal(map[string]any{
				"executive_summary":  "CLI Swarm completed Static -> Algo -> Deploy pipeline with verified parity.",
				"phase_progress":     map[string]string{"static": "done", "algo": "verified", "deploy": "exported"},
				"verified_endpoints": []string{"POST https://api.cli-swarm.test/v1/sign"},
				"recovered_algo":     "X-Sign = hex(SHA256(payload))",
				"deployment_ready":   true,
				"deployment_paths":   []string{filepath.Join(homeDir, ".cap", "deployments", "case-cli-swarm", "openapi.json")},
				"remaining_gaps":     []string{},
				"recommended_next":   []string{"docker compose up"},
				"overall_verdict":    "confirmed",
			})
			content = string(raw)
		case strings.Contains(sysPrompt, ai.SwarmRoleAlgo):
			if algoTurn.Add(1) == 1 {
				raw, _ := json.Marshal(map[string]any{
					"thought": "Verify parity using CLI verify_parity tool",
					"plan":    "Check expected vs candidate signature",
					"action":  "tool",
					"tool":    "verify_parity",
					"args": map[string]any{
						"expected_sig":  "deadbeef",
						"candidate_sig": "deadbeef",
					},
				})
				content = string(raw)
			} else {
				raw, _ := json.Marshal(map[string]any{
					"thought":      "Parity matched 100%",
					"plan":         "Complete algo-restorer lane",
					"action":       "finish",
					"summary":      "Algorithm parity verified.",
					"key_findings": []string{"verify_parity matched=true"},
					"verdict":      "confirmed",
					"confidence":   0.95,
					"blackboard": []map[string]any{
						{
							"kind":     "parity",
							"title":    "Parity Match",
							"value":    "deadbeef",
							"evidence": "verify_parity",
						},
					},
				})
				content = string(raw)
			}
		case strings.Contains(sysPrompt, ai.SwarmRoleDeploy):
			raw, _ := json.Marshal(map[string]any{
				"thought":      "Deployment bundle ready",
				"plan":         "Finish service-deployer lane",
				"action":       "finish",
				"summary":      "Gateway OpenAPI & Docker bundle ready.",
				"key_findings": []string{"OpenAPI 3.0.3 exported"},
				"verdict":      "confirmed",
				"confidence":   0.92,
			})
			content = string(raw)
		default:
			raw, _ := json.Marshal(map[string]any{
				"thought":      "Static analysis complete",
				"plan":         "Finish static-analyst lane",
				"action":       "finish",
				"summary":      "Located nativeSign in libcli.so.",
				"key_findings": []string{"nativeSign@0x1000"},
				"verdict":      "confirmed",
				"confidence":   0.90,
				"blackboard": []map[string]any{
					{
						"kind":     "symbol",
						"title":    "nativeSign",
						"value":    "libcli.so!0x1000",
						"evidence": "static triage",
					},
				},
			})
			content = string(raw)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "chatcmpl-cli-swarm",
			"model": body.Model,
			"choices": []map[string]any{
				{"message": map[string]any{"role": "assistant", "content": content}},
			},
			"usage": map[string]any{"prompt_tokens": 70, "completion_tokens": 35, "total_tokens": 105},
		})
	}))
	defer mockSrv.Close()

	if _, err := execCLI(t, "", "ai", "profiles",
		"--add", "Swarm Primary",
		"--id", "swarm-p1",
		"--provider", "openai_compat",
		"--base-url", mockSrv.URL,
		"--model", "swarm-model-1",
		"--api-key", "sk-swarm-1"); err != nil {
		t.Fatalf("add profile swarm-p1: %v", err)
	}
	if _, err := execCLI(t, "", "ai", "profiles",
		"--add", "Swarm Algo",
		"--id", "swarm-p2",
		"--provider", "openai_compat",
		"--base-url", mockSrv.URL,
		"--model", "swarm-model-2",
		"--api-key", "sk-swarm-2"); err != nil {
		t.Fatalf("add profile swarm-p2: %v", err)
	}

	// Verify `cap ai list --json` alias works as well.
	listOut, err := execCLI(t, "", "ai", "list", "--json")
	if err != nil || !strings.Contains(listOut, "swarm-p1") {
		t.Fatalf("cap ai list --json failed: err=%v out=%s", err, listOut)
	}

	// Run `cap ai swarm --json` with per-role model override and staged mode.
	swOut, err := execCLI(t, "", "ai", "swarm",
		"--goal", "Recover X-Sign and export deployment bundle",
		"--mode", "staged",
		"--roles", "static-analyst,algo-restorer,service-deployer",
		"--profile", "swarm-p1",
		"--role-model", "algo-restorer=swarm-p2",
		"--concurrency", "3",
		"--steps", "4",
		"--case", "case-cli-swarm",
		"--json")
	if err != nil {
		t.Fatalf("cap ai swarm --json: %v\n%s", err, swOut)
	}
	var sess ai.SwarmSession
	if err := json.Unmarshal([]byte(swOut), &sess); err != nil {
		t.Fatalf("unmarshal swarm session: %v\n%s", err, swOut)
	}
	if sess.Status != ai.SwarmStatusCompleted {
		t.Fatalf("expected status=%q, got %q (err=%q)", ai.SwarmStatusCompleted, sess.Status, sess.LastError)
	}
	if len(sess.Lanes) != 3 || sess.Synthesis == nil || !sess.Synthesis.DeploymentReady {
		t.Fatalf("unexpected CLI swarm result: lanes=%d syn=%+v", len(sess.Lanes), sess.Synthesis)
	}
	// Confirm per-role model override took effect for algo-restorer.
	foundAlgoModel := false
	for _, lane := range sess.Lanes {
		if lane.Role == ai.SwarmRoleAlgo && lane.Model == "swarm-model-2" {
			foundAlgoModel = true
		}
	}
	if !foundAlgoModel {
		t.Fatalf("expected algo-restorer to use swarm-model-2, got lanes=%+v", sess.Lanes)
	}
}
