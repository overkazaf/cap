package wailsgui

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/notes"
)

func newTestBlackboardEvidenceApp(t *testing.T) *App {
	t.Helper()
	return newTestNotesApp(t)
}

func TestAddAISwarmBlackboardEntryRPC(t *testing.T) {
	app := newTestBlackboardEvidenceApp(t)

	// Reject traversal case IDs.
	if _, err := app.AddAISwarmBlackboardEntry(ai.BlackboardAddRequest{
		CaseID: "../escape-case",
		Phase:  "dynamic",
		Title:  "Bad Case",
		Value:  "Should fail",
	}); err == nil {
		t.Fatal("expected traversal case_id to be rejected")
	}

	// Create an active Case and add a Blackboard entry without specifying CaseID.
	c, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "SignLab Case",
		PackageName: "com.demo.signlab",
		TargetSO:    "libsign.so",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}

	res, err := app.AddAISwarmBlackboardEntry(ai.BlackboardAddRequest{
		Phase:  "dynamic",
		Kind:   "signature_algo",
		Title:  "X-Sign Algorithm",
		Value:  "HMAC-SHA256(body + ts, key)",
		Detail: "Verified via Frida hook",
		Source: "operator_blackboard",
	})
	if err != nil {
		t.Fatalf("AddAISwarmBlackboardEntry: %v", err)
	}
	if res == nil || res.Session == nil {
		t.Fatalf("expected non-nil result & session, got %+v", res)
	}
	if res.Session.CaseID != c.ID || res.Session.Status != ai.SwarmStatusIdle {
		t.Fatalf("unexpected session: %+v", res.Session)
	}
	if !res.Entry.Verified || res.Entry.Phase != 2 || res.Entry.Kind != "crypto" {
		t.Fatalf("unexpected entry: %+v", res.Entry)
	}
	wantRoles := []string{ai.SwarmRoleAlgo, ai.SwarmRoleDeploy}
	if !reflect.DeepEqual(res.RecommendedRerunRoles, wantRoles) {
		t.Fatalf("recommended_rerun_roles = %v, want %v", res.RecommendedRerunRoles, wantRoles)
	}
}

func TestSaveFridaDynamicEvidenceEndToEndAndPathSafety(t *testing.T) {
	app := newTestBlackboardEvidenceApp(t)

	// 1. Reject traversal CaseID cleanly.
	if _, err := app.SaveFridaDynamicEvidence(FridaDynamicEvidenceRequest{
		CaseID:        "../../etc/passwd",
		Title:         "Traversal Attempt",
		Summary:       "must fail",
		IncludeScript: true,
		ScriptCode:    "console.log(1)",
	}); err == nil {
		t.Fatal("expected traversal case_id to be rejected")
	}

	// 2. When no Case exists yet, auto-creates Quick Scratchpad Case, writes script + logs
	// strictly inside workspace (even with malicious script_name), creates Note + Artifact + Blackboard!
	logs := make([]string, 0, 520)
	for i := 0; i < 520; i++ {
		logs = append(logs, fmt.Sprintf("[19:00:%02d] [HOOK] sign_call_%d -> sig=deadbeef%03d", i%60, i, i))
	}

	const sampleScript = `Java.perform(() => {
  const Signer = Java.use('com.demo.Signer');
  Signer.sign.implementation = function(body) {
    const out = this.sign(body);
    send({ cap_cat: 'crypto', hook: 'Signer.sign', body, out });
    return out;
  };
});`

	res, err := app.SaveFridaDynamicEvidence(FridaDynamicEvidenceRequest{
		Title:           "Signer.sign Live Capture",
		Target:          "com.demo.signlab",
		Mode:            "launch_attach",
		Summary:         "Confirmed Signer.sign passes plaintext JSON body into libsign.so!0x4180",
		ScriptName:      "../../../etc/passwd\\evil/hook_sign",
		ScriptCode:      sampleScript,
		IncludeScript:   true,
		Logs:            logs,
		IncludeLogs:     true,
		AddToBlackboard: true,
		BlackboardKind:  "hook_finding",
	})
	if err != nil {
		t.Fatalf("SaveFridaDynamicEvidence: %v", err)
	}
	if res.CaseID == "" || res.NoteID == "" || res.ArtifactID == "" {
		t.Fatalf("expected CaseID, NoteID, ArtifactID populated: %+v", res)
	}
	if !strings.HasPrefix(res.ScriptRelPath, "scripts/frida-") || !strings.HasSuffix(res.ScriptRelPath, ".js") || strings.Contains(res.ScriptRelPath, "..") {
		t.Fatalf("unsafe or unexpected script_rel_path: %q", res.ScriptRelPath)
	}
	if !strings.HasPrefix(res.LogRelPath, "evidence/frida-") || !strings.HasSuffix(res.LogRelPath, ".log") || strings.Contains(res.LogRelPath, "..") {
		t.Fatalf("unsafe or unexpected log_rel_path: %q", res.LogRelPath)
	}

	// Verify files exist strictly inside WorkspaceDir with 0600 permissions & expected contents.
	wsDir, err := app.resolveWorkspaceDir(res.CaseID)
	if err != nil {
		t.Fatalf("resolveWorkspaceDir: %v", err)
	}
	scriptAbs := filepath.Join(wsDir, filepath.FromSlash(res.ScriptRelPath))
	logAbs := filepath.Join(wsDir, filepath.FromSlash(res.LogRelPath))

	scriptBytes, err := os.ReadFile(scriptAbs)
	if err != nil {
		t.Fatalf("read saved script file: %v", err)
	}
	if string(scriptBytes) != sampleScript {
		t.Fatalf("saved script content mismatch: got %q", string(scriptBytes))
	}

	logBytes, err := os.ReadFile(logAbs)
	if err != nil {
		t.Fatalf("read saved log file: %v", err)
	}
	logText := string(logBytes)
	if !strings.Contains(logText, "sign_call_519") || !strings.Contains(logText, "truncated 20 additional log lines") {
		t.Fatalf("expected bounded 500-line log tail with truncation footer, got tail=%q", logText[max(0, len(logText)-200):])
	}

	if runtime.GOOS != "windows" {
		for _, p := range []string{scriptAbs, logAbs} {
			fi, statErr := os.Stat(p)
			if statErr != nil {
				t.Fatalf("stat %s: %v", p, statErr)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Fatalf("file %s mode = %#o, want 0600", p, fi.Mode().Perm())
			}
		}
	}

	// Verify Case Note & Pinned Artifact persisted in notesMgr.
	loadedCase, err := app.GetRECase(res.CaseID)
	if err != nil || loadedCase == nil {
		t.Fatalf("GetRECase: err=%v case=%v", err, loadedCase)
	}
	if len(loadedCase.Notes) != 1 || loadedCase.Notes[0].ID != res.NoteID {
		t.Fatalf("expected 1 note matching NoteID, got %+v", loadedCase.Notes)
	}
	noteBody := loadedCase.Notes[0].Content
	if !strings.Contains(noteBody, res.ScriptRelPath) || !strings.Contains(noteBody, res.LogRelPath) || !strings.Contains(noteBody, "Signer.sign") {
		t.Fatalf("note content missing workspace paths or code: %q", noteBody)
	}
	if len(loadedCase.Artifacts) != 1 || loadedCase.Artifacts[0].ID != res.ArtifactID || loadedCase.Artifacts[0].Kind != notes.ArtifactKindHook || loadedCase.Artifacts[0].Module != "frida" {
		t.Fatalf("unexpected pinned artifact: %+v", loadedCase.Artifacts)
	}

	// Verify Swarm Blackboard entry persisted and linked.
	if res.BlackboardEntry == nil || !res.BlackboardEntry.Verified || res.BlackboardEntry.Source != "operator_frida" || res.BlackboardEntry.Phase != 2 {
		t.Fatalf("unexpected blackboard entry: %+v", res.BlackboardEntry)
	}
	if !reflect.DeepEqual(res.RecommendedRerunRoles, []string{ai.SwarmRoleAlgo, ai.SwarmRoleDeploy}) {
		t.Fatalf("unexpected recommended rerun roles: %v", res.RecommendedRerunRoles)
	}
	sess, err := app.GetAISwarmSession(res.CaseID)
	if err != nil || sess == nil || len(sess.Blackboard) != 1 {
		t.Fatalf("expected 1 persisted blackboard entry in swarm session, err=%v sess=%+v", err, sess)
	}
}

func TestAssistFridaScriptWithCaseContextAndMarkdownFallback(t *testing.T) {
	const testAPIKey = "sk-frida-assist-secret-778899"

	var (
		mu              sync.Mutex
		capturedPrompts []string
		callCount       int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		userPrompt := ""
		for _, m := range body.Messages {
			if m.Role == "user" {
				userPrompt = m.Content
			}
		}

		mu.Lock()
		callCount++
		cur := callCount
		capturedPrompts = append(capturedPrompts, userPrompt)
		mu.Unlock()

		var content string
		if cur == 1 {
			// Strict JSON response (including an echoed API key that must be redacted).
			rawJSON, _ := json.Marshal(map[string]any{
				"script":         "Java.perform(() => { send({ cap_cat: 'crypto', hook: 'nativeSign', key: '" + testAPIKey + "' }); });",
				"explanation":    "已结合黑板中的 libsign.so!0x4180 生成安全 Hook 脚本。",
				"highlights":     []string{"自动捕获 nativeSign 入参与返回值", "加入 try/catch 防崩溃保护"},
				"suggested_mode": "launch_attach",
			})
			content = string(rawJSON)
		} else {
			// Markdown fallback response without JSON wrapper.
			content = "Fixed the null-pointer crash in Interceptor.attach:\n```javascript\nInterceptor.attach(ptr('0x4180'), { onEnter(args) { send({ cap_cat: 'native', hook: 'sub_4180' }); } });\n```"
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-test",
			"object":  "chat.completion",
			"created": 1700000000,
			"model":   "gpt-4.1-mini",
			"choices": []map[string]any{
				{
					"index": 0,
					"message": map[string]any{
						"role":    "assistant",
						"content": content,
					},
					"finish_reason": "stop",
				},
			},
			"usage": map[string]any{
				"prompt_tokens":     210,
				"completion_tokens": 95,
				"total_tokens":      305,
			},
		})
	}))
	defer srv.Close()

	app := newTestBlackboardEvidenceApp(t)
	aiMgr, err := app.ensureAIManager()
	if err != nil {
		t.Fatalf("ensureAIManager: %v", err)
	}
	if _, err := aiMgr.UpsertProfile(ai.ProviderConfig{
		ID:       "p-frida-assist",
		Name:     "Test Assist",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srv.URL + "/v1",
		Model:    "gpt-4.1-mini",
		APIKey:   testAPIKey,
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	if err := aiMgr.SetActiveProfile("p-frida-assist"); err != nil {
		t.Fatalf("SetActiveProfile: %v", err)
	}

	// Seed an active Case with pinned Artifact + Swarm Blackboard entry.
	c, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "Assist Target Case",
		PackageName: "com.demo.assist",
		TargetSO:    "libsign.so",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}
	if _, err := app.UpsertREArtifact(c.ID, notes.UpsertArtifactRequest{
		Kind:   notes.ArtifactKindAddress,
		Label:  "nativeSign Offset",
		Value:  "libsign.so!0x4180",
		Module: "re-static",
		Pinned: true,
	}); err != nil {
		t.Fatalf("UpsertREArtifact: %v", err)
	}
	if _, err := app.AddAISwarmBlackboardEntry(ai.BlackboardAddRequest{
		CaseID: c.ID,
		Phase:  "static",
		Kind:   "symbol",
		Title:  "JNI_OnLoad RegisterNatives",
		Value:  "Java_com_demo_Signer_nativeSign -> 0x4180",
		Source: "operator_blackboard",
	}); err != nil {
		t.Fatalf("AddAISwarmBlackboardEntry: %v", err)
	}

	// Call 1: JSON response with case context + current code + recent logs.
	res1, err := app.AssistFridaScript(FridaScriptAssistRequest{
		CaseID:             c.ID,
		Target:             "com.demo.assist",
		Mode:               "launch_attach",
		ActionMode:         "generate",
		Instruction:        "Hook nativeSign and dump input buffer and output hex",
		CurrentCode:        "console.log('existing stub');",
		RecentLogs:         []string{"[INFO] attached pid=1234", "[ERROR] TypeError: cannot read property 'sign'"},
		IncludeCaseContext: true,
		Locale:             "zh-CN",
	})
	if err != nil {
		t.Fatalf("AssistFridaScript(1): %v", err)
	}
	if !strings.Contains(res1.Script, "Java.perform") || strings.Contains(res1.Script, testAPIKey) {
		t.Fatalf("unexpected or unredacted script: %q", res1.Script)
	}
	if res1.SuggestedMode != "launch_attach" || res1.Model != "gpt-4.1-mini" || len(res1.Highlights) != 2 {
		t.Fatalf("unexpected assist result: %+v", res1)
	}

	mu.Lock()
	prompt1 := capturedPrompts[0]
	mu.Unlock()
	for _, want := range []string{"libsign.so!0x4180", "JNI_OnLoad RegisterNatives", "existing stub", "TypeError: cannot read property 'sign'"} {
		if !strings.Contains(prompt1, want) {
			t.Errorf("expected prompt to include %q, got:\n%s", want, prompt1)
		}
	}

	// Verify UsageStore recorded Scope="frida_assist".
	usage := aiMgr.GetUsageSummary(c.ID, 10)
	foundUsage := false
	for _, rec := range usage.Recent {
		if rec.Scope == "frida_assist" && rec.PromptTokens == 210 && rec.CompletionTokens == 95 && rec.Success {
			foundUsage = true
			break
		}
	}
	if !foundUsage {
		t.Fatalf("expected frida_assist usage record in UsageStore, recent=%+v", usage.Recent)
	}

	// Call 2: Markdown fenced JS fallback when model omits JSON.
	res2, err := app.AssistFridaScript(FridaScriptAssistRequest{
		CaseID:             c.ID,
		Target:             "com.demo.assist",
		ActionMode:         "fix_errors",
		CurrentCode:        "Interceptor.attach(null, {});",
		RecentLogs:         []string{"[ERROR] Error: expected a pointer"},
		IncludeCaseContext: false,
		Locale:             "en",
	})
	if err != nil {
		t.Fatalf("AssistFridaScript(2): %v", err)
	}
	if !strings.Contains(res2.Script, "Interceptor.attach(ptr('0x4180')") {
		t.Fatalf("expected fenced JS extracted on markdown fallback, got %q", res2.Script)
	}
	if !strings.Contains(res2.Explanation, "Fixed the null-pointer crash") {
		t.Fatalf("expected explanation extracted on markdown fallback, got %q", res2.Explanation)
	}
}
