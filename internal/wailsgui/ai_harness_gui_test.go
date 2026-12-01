package wailsgui

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/notes"
)

func TestRESkillsCRUDAndLocalImportGUI(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer func() {
		if app.aiMgr != nil {
			app.aiMgr.CancelAllAgents()
			app.aiMgr.CancelAllHarnesses()
		}
	}()

	// 1. Default 9 built-in RE skills are loaded.
	initial := app.ListRESkills()
	if len(initial) != 9 {
		t.Fatalf("expected 9 built-in RE skills, got %d", len(initial))
	}

	// 2. Create a custom RE skill via UpsertRESkill.
	created, err := app.UpsertRESkill(ai.RESkill{
		ID:          "custom-ollvm-check",
		Name:        "OLLVM Control Flow Check",
		Category:    ai.SkillCategoryStatic,
		Role:        ai.SkillRoleAgent,
		Description: "Detect control-flow flattening and bogus control flow in ELF.",
		Tags:        []string{"ollvm", "elf"},
		PromptBody:  "Always inspect dispatcher loops, switch state variables, and opaque predicates.",
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("UpsertRESkill: %v", err)
	}
	if created.ID != "custom-ollvm-check" || created.Builtin {
		t.Fatalf("unexpected created skill: %+v", created)
	}

	if got := len(app.ListRESkills()); got != 10 {
		t.Fatalf("expected 10 skills after custom upsert, got %d", got)
	}

	// 3. Delete custom skill restores count to 9.
	if err := app.DeleteRESkill("custom-ollvm-check"); err != nil {
		t.Fatalf("DeleteRESkill: %v", err)
	}
	if got := len(app.ListRESkills()); got != 9 {
		t.Fatalf("expected 9 skills after delete, got %d", got)
	}

	// 4. Local discovery & import from isolated $HOME/.claude/skills/.
	home := os.Getenv("HOME")
	localDir := filepath.Join(home, ".claude", "skills", "custom-local-re")
	if err := os.MkdirAll(localDir, 0o755); err != nil {
		t.Fatalf("mkdir local skill dir: %v", err)
	}
	skillMDPath := filepath.Join(localDir, "SKILL.md")
	skillMD := "---\nname: Custom Local RE\ndescription: Local playbook for JNI crypto analysis\n---\n\n# Custom Local RE\n\nInspect JNI_OnLoad and RegisterNatives tables first.\n"
	if err := os.WriteFile(skillMDPath, []byte(skillMD), 0o644); err != nil {
		t.Fatalf("write SKILL.md: %v", err)
	}

	candidates := app.DiscoverLocalRESkills()
	if len(candidates) != 1 {
		t.Fatalf("expected 1 local skill candidate, got %d: %+v", len(candidates), candidates)
	}
	if candidates[0].AlreadyImported {
		t.Fatalf("expected candidate AlreadyImported=false before import")
	}

	imported, err := app.ImportLocalRESkill(candidates[0].Path, ai.SkillCategoryStatic, ai.SkillRoleAgent)
	if err != nil {
		t.Fatalf("ImportLocalRESkill: %v", err)
	}
	if imported.ID == "" || !strings.Contains(imported.PromptBody, "RegisterNatives") {
		t.Fatalf("unexpected imported skill: %+v", imported)
	}

	afterImport := app.DiscoverLocalRESkills()
	if len(afterImport) != 1 || !afterImport[0].AlreadyImported {
		t.Fatalf("expected candidate AlreadyImported=true after import, got %+v", afterImport)
	}
}

func TestREHarnessMultiModelAndWriteupsGUI(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer func() {
		if app.aiMgr != nil {
			app.aiMgr.CancelAllAgents()
			app.aiMgr.CancelAllHarnesses()
		}
	}()

	// Fake `cap` binary on PATH for real `shell_probe` tool execution inside harness.
	binDir := t.TempDir()
	fakeCap := filepath.Join(binDir, "cap")
	if err := os.WriteFile(fakeCap, []byte("#!/bin/sh\necho 'cap v0.2.0-harness-test'\n"), 0o755); err != nil {
		t.Fatalf("write fake cap: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	// Create RE case with artifact & note to verify context hydration.
	createdCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "MultiModel SignAudit",
		PackageName: "com.example.signaudit",
		TargetSO:    "libsignaudit.so",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}
	if _, err := app.UpsertREArtifact(createdCase.ID, notes.UpsertArtifactRequest{
		Kind:   notes.ArtifactKindSymbol,
		Label:  "Native Sign Entry",
		Value:  "Java_com_example_signaudit_Signer_sign@0x4010",
		Module: "re-static",
		Pinned: true,
	}); err != nil {
		t.Fatalf("UpsertREArtifact: %v", err)
	}
	if _, err := app.UpsertRENote(createdCase.ID, notes.UpsertNoteRequest{
		Title:    "Initial Triage Note",
		Category: notes.NoteCategoryFinding,
		Module:   "pipeline",
		Content:  "Observed HMAC-SHA256 header X-Audit-Sig computed in libsignaudit.so.",
		Pinned:   true,
	}); err != nil {
		t.Fatalf("UpsertRENote: %v", err)
	}

	// Capture live EventAIHarness ("ai:harness") events.
	var evMu sync.Mutex
	var events []ai.HarnessEvent
	app.events.SetEmitter(func(event string, data ...interface{}) {
		if event != EventAIHarness || len(data) == 0 {
			return
		}
		if ev, ok := data[0].(ai.HarnessEvent); ok {
			evMu.Lock()
			events = append(events, ev)
			evMu.Unlock()
		}
	})

	// Capture received LLM prompts to verify skill & context injection.
	var promptMu sync.Mutex
	var seenPrompts []string
	var modelATurns, modelBTurns int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		var payload struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(rawBody, &payload)

		var allText strings.Builder
		for _, m := range payload.Messages {
			allText.WriteString(m.Role)
			allText.WriteString(": ")
			allText.WriteString(m.Content)
			allText.WriteString("\n")
		}
		joined := allText.String()

		promptMu.Lock()
		seenPrompts = append(seenPrompts, joined)
		isSynthesis := strings.Contains(joined, "executive_summary") || strings.Contains(joined, "agreed_findings")
		isArxivWriteup := strings.Contains(joined, "html_arxiv") || strings.Contains(joined, "arXiv") || strings.Contains(joined, "arxiv-writeup")
		isMdWriteup := !isArxivWriteup && (strings.Contains(joined, "Reverse Engineering Technical Writeup") || strings.Contains(joined, "reverse-writeup") || strings.Contains(joined, "Writeup"))

		var content string
		var pTok, cTok int
		switch {
		case isSynthesis:
			pTok, cTok = 180, 95
			content = `{"executive_summary":"Both models confirmed libsignaudit.so computes X-Audit-Sig.","agreed_findings":["Native entry at Java_com_example_signaudit_Signer_sign@0x4010","CAP CLI healthy"],"divergences":["Model B noted extra key rotation check"],"recommended_next":["Verify signing parity with live flow"],"model_comparison":{"model-alpha":"Fast static correlation","model-beta":"Detailed dynamic risk review"},"overall_verdict":"confirmed"}`
		case isArxivWriteup:
			pTok, cTok = 240, 160
			content = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Security Audit of SignAudit</title></head><body><h1>Security Audit of SignAudit</h1><p>By 0xAF. Confirmed JNI entry Java_com_example_signaudit_Signer_sign@0x4010.</p></body></html>`
		case isMdWriteup:
			pTok, cTok = 210, 130
			content = "# Reverse Engineering Writeup: MultiModel SignAudit\n\n## Executive Summary\nConfirmed `libsignaudit.so` signing pipeline (`Java_com_example_signaudit_Signer_sign@0x4010`).\n"
		case payload.Model == "model-alpha":
			modelATurns++
			if modelATurns == 1 {
				pTok, cTok = 120, 45
				content = `{"thought":"Check local CAP status first","plan":"Probe CAP CLI","action":"tool","tool":"shell_probe","args":{"command":"cap ai status"}}`
			} else {
				pTok, cTok = 150, 60
				content = `{"thought":"Tool succeeded, ready to conclude","plan":"Deliver alpha findings","action":"finish","summary":"Confirmed libsignaudit.so JNI entrypoint at 0x4010.","key_findings":["JNI entry 0x4010","HMAC-SHA256 X-Audit-Sig"],"verdict":"confirmed","confidence":0.92}`
			}
		default:
			modelBTurns++
			pTok, cTok = 140, 55
			content = `{"thought":"Analyze hydrated case context and artifacts","plan":"Deliver beta findings","action":"finish","summary":"Verified libsignaudit.so signing symbol and flagged key rotation review.","key_findings":["JNI entry 0x4010","Key rotation check recommended"],"verdict":"confirmed","confidence":0.88}`
		}
		promptMu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "chatcmpl-harness-test",
			"model": payload.Model,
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
				"prompt_tokens":     pTok,
				"completion_tokens": cTok,
				"total_tokens":      pTok + cTok,
			},
		})
	}))
	defer srv.Close()

	// Configure 2 mock LLM profiles.
	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "prof-alpha",
		Name:     "Alpha Model",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srv.URL + "/v1",
		APIKey:   "sk-alpha-test-secret",
		Model:    "model-alpha",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile alpha: %v", err)
	}
	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "prof-beta",
		Name:     "Beta Model",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srv.URL + "/v1",
		APIKey:   "sk-beta-test-secret",
		Model:    "model-beta",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile beta: %v", err)
	}

	// 1. Run Multi-Model RE Harness with both models + 1 RE skill.
	run, err := app.StartREHarness(ai.HarnessRunRequest{
		CaseID:           createdCase.ID,
		Goal:             "Audit libsignaudit.so signing flow and verify JNI entrypoint",
		ProfileIDs:       []string{"prof-alpha", "prof-beta"},
		SkillIDs:         []string{"android-re-methodology"},
		MaxStepsPerModel: 4,
		Parallel:         false,
		Locale:           "en",
	})
	if err != nil {
		t.Fatalf("StartREHarness: %v", err)
	}
	if run.Status != ai.HarnessStatusCompleted {
		t.Fatalf("expected status completed, got %q (last_error=%q)", run.Status, run.LastError)
	}
	if len(run.Trials) != 2 {
		t.Fatalf("expected 2 model trials, got %d", len(run.Trials))
	}
	if run.Consensus == nil || run.Consensus.OverallVerdict != ai.HarnessVerdictConfirmed {
		t.Fatalf("expected confirmed consensus, got %+v", run.Consensus)
	}
	if run.TotalTokens == 0 {
		t.Fatalf("expected non-zero TotalTokens on harness run")
	}

	// Verify live EventAIHarness events were emitted.
	evMu.Lock()
	evCount := len(events)
	evMu.Unlock()
	if evCount < 3 {
		t.Fatalf("expected at least 3 EventAIHarness events, got %d", evCount)
	}

	// Verify case artifact & note context were hydrated into prompts.
	promptMu.Lock()
	allSeen := strings.Join(seenPrompts, "\n")
	promptMu.Unlock()
	if !strings.Contains(allSeen, "Java_com_example_signaudit_Signer_sign@0x4010") {
		t.Fatalf("expected hydrated case artifact in harness prompt")
	}
	if !strings.Contains(allSeen, "X-Audit-Sig") {
		t.Fatalf("expected hydrated case note in harness prompt")
	}

	// Verify persistence via GetREHarnessRun & ListREHarnessRuns.
	loaded, err := app.GetREHarnessRun(createdCase.ID)
	if err != nil {
		t.Fatalf("GetREHarnessRun: %v", err)
	}
	if loaded.ID != run.ID || len(loaded.Trials) != 2 {
		t.Fatalf("persisted run mismatch: %+v", loaded)
	}
	listed, err := app.ListREHarnessRuns()
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListREHarnessRuns expected 1 run, got %d (err=%v)", len(listed), err)
	}

	// 2. Generate Markdown Writeup (`reverse-writeup`).
	mdWriteup, err := app.GenerateREWriteup(ai.WriteupGenerateRequest{
		CaseID:        createdCase.ID,
		SkillID:       "reverse-writeup",
		ProfileID:     "prof-alpha",
		Author:        "0xAF",
		SaveToDisk:    true,
		RedactSecrets: true,
	})
	if err != nil {
		t.Fatalf("GenerateREWriteup(reverse-writeup): %v", err)
	}
	if mdWriteup.Format != ai.WriteupFormatMarkdown {
		t.Fatalf("expected markdown format, got %q", mdWriteup.Format)
	}
	if mdWriteup.SavedPath == "" {
		t.Fatalf("expected SavedPath to be populated when SaveToDisk=true")
	}
	if _, statErr := os.Stat(mdWriteup.SavedPath); statErr != nil {
		t.Fatalf("expected saved markdown file at %s: %v", mdWriteup.SavedPath, statErr)
	}

	// 3. Generate arXiv HTML Writeup (`arxiv-writeup`).
	arxivWriteup, err := app.GenerateREWriteup(ai.WriteupGenerateRequest{
		CaseID:        createdCase.ID,
		SkillID:       "arxiv-writeup",
		ProfileID:     "prof-beta",
		Author:        "0xAF",
		SaveToDisk:    true,
		RedactSecrets: true,
	})
	if err != nil {
		t.Fatalf("GenerateREWriteup(arxiv-writeup): %v", err)
	}
	if arxivWriteup.Format != ai.WriteupFormatHTMLArxiv {
		t.Fatalf("expected html_arxiv format, got %q", arxivWriteup.Format)
	}
	if !strings.Contains(arxivWriteup.Content, "<html") {
		t.Fatalf("expected HTML document content, got %q", arxivWriteup.Content)
	}
	if _, statErr := os.Stat(arxivWriteup.SavedPath); statErr != nil {
		t.Fatalf("expected saved arXiv HTML file at %s: %v", arxivWriteup.SavedPath, statErr)
	}

	// 4. Verify persistent AI Usage Ledger recorded both harness & writeup tokens.
	usageSummary := app.GetAIUsageSummary(createdCase.ID, 50)
	if usageSummary == nil || usageSummary.TotalTokens == 0 {
		t.Fatalf("expected non-zero AI usage summary for case, got %+v", usageSummary)
	}
	var sawHarness, sawWriteup bool
	for _, rec := range usageSummary.Recent {
		if rec.Kind == ai.UsageKindHarness {
			sawHarness = true
		}
		if rec.Kind == ai.UsageKindWriteup {
			sawWriteup = true
		}
	}
	if !sawHarness || !sawWriteup {
		t.Fatalf("expected usage records for both harness (%v) and writeup (%v), got %+v", sawHarness, sawWriteup, usageSummary.Recent)
	}

	// 5. Clear harness run and confirm idle state.
	if err := app.ClearREHarnessRun(createdCase.ID); err != nil {
		t.Fatalf("ClearREHarnessRun: %v", err)
	}
	afterClear, err := app.GetREHarnessRun(createdCase.ID)
	if err != nil {
		t.Fatalf("GetREHarnessRun after clear: %v", err)
	}
	if afterClear.Status != ai.HarnessStatusIdle {
		t.Fatalf("expected idle status after clear, got %q", afterClear.Status)
	}
}

func TestGenerateREWriteupHydratesSingleModelAgentSession(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer func() {
		if app.aiMgr != nil {
			app.aiMgr.CancelAllAgents()
			app.aiMgr.CancelAllHarnesses()
		}
	}()

	createdCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "Agent Only Case",
		PackageName: "com.example.agentonly",
		TargetSO:    "libagent.so",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}

	var promptMu sync.Mutex
	var writeupPrompt string
	var reqCount int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		var payload struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(rawBody, &payload)

		promptMu.Lock()
		reqCount++
		n := reqCount
		var joined strings.Builder
		for _, m := range payload.Messages {
			joined.WriteString(m.Content)
			joined.WriteByte('\n')
		}
		if n >= 2 {
			writeupPrompt = joined.String()
		}
		promptMu.Unlock()

		content := `{"thought":"Analyze target","plan":"Finish single-agent run","action":"finish","summary":"UNIQUE_AGENT_FINDING_RC4_KEY_SCHEDULE_0x9988"}`
		if n >= 2 {
			content = "# Reverse Writeup\n\nDocumented UNIQUE_AGENT_FINDING_RC4_KEY_SCHEDULE_0x9988.\n"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "chatcmpl-agent-writeup",
			"model": payload.Model,
			"choices": []map[string]any{
				{
					"index":         0,
					"message":       map[string]any{"role": "assistant", "content": content},
					"finish_reason": "stop",
				},
			},
			"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
		})
	}))
	defer srv.Close()

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "prof-single",
		Name:     "Single Model",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srv.URL + "/v1",
		APIKey:   "sk-single-test",
		Model:    "single-model",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}

	// Run single-model AI Agent first (with an RE skill!).
	sess, err := app.StartAIAgent(ai.AgentRunRequest{
		CaseID:   createdCase.ID,
		Goal:     "Identify RC4 key schedule in libagent.so",
		SkillIDs: []string{"android-re-methodology"},
		MaxSteps: 2,
	})
	if err != nil {
		t.Fatalf("StartAIAgent: %v", err)
	}
	if !strings.Contains(sess.FinalSummary, "UNIQUE_AGENT_FINDING_RC4_KEY_SCHEDULE_0x9988") {
		t.Fatalf("unexpected agent final summary: %q", sess.FinalSummary)
	}

	// Now generate a writeup without running the multi-model harness!
	wup, err := app.GenerateREWriteup(ai.WriteupGenerateRequest{
		CaseID:     createdCase.ID,
		SkillID:    "reverse-writeup",
		ProfileID:  "prof-single",
		SaveToDisk: false,
	})
	if err != nil {
		t.Fatalf("GenerateREWriteup: %v", err)
	}
	if wup == nil || !strings.Contains(wup.Content, "UNIQUE_AGENT_FINDING_RC4_KEY_SCHEDULE_0x9988") {
		t.Fatalf("unexpected writeup content: %+v", wup)
	}

	promptMu.Lock()
	gotPrompt := writeupPrompt
	promptMu.Unlock()
	if !strings.Contains(gotPrompt, "UNIQUE_AGENT_FINDING_RC4_KEY_SCHEDULE_0x9988") {
		t.Fatalf("expected cached single-model AgentSession summary to be hydrated into writeup prompt")
	}
}

func TestDeleteREWriteupGUI(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer func() {
		if app.aiMgr != nil {
			app.aiMgr.CancelAllAgents()
			app.aiMgr.CancelAllHarnesses()
		}
	}()

	createdCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "Writeup Delete GUI Case",
		PackageName: "com.example.delwriteup",
		TargetSO:    "libdel.so",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		bodyStr := string(rawBody)
		content := "# Reverse Writeup: Delete Test\n\n## Summary\nVerified `libdel.so`.\n"
		if strings.Contains(bodyStr, "html_arxiv") || strings.Contains(bodyStr, "arxiv-writeup") {
			content = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Delete Test arXiv Paper</title></head><body><h1>Delete Test arXiv Paper</h1><p>Content</p></body></html>`
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "chatcmpl-del-gui",
			"model": "del-model",
			"choices": []map[string]any{
				{
					"index":         0,
					"message":       map[string]any{"role": "assistant", "content": content},
					"finish_reason": "stop",
				},
			},
			"usage": map[string]any{"prompt_tokens": 80, "completion_tokens": 40, "total_tokens": 120},
		})
	}))
	defer srv.Close()

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "prof-del-gui",
		Name:     "GUI Delete Writer",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srv.URL + "/v1",
		APIKey:   "sk-del-gui-test",
		Model:    "del-model",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}

	mdW, err := app.GenerateREWriteup(ai.WriteupGenerateRequest{
		CaseID:     createdCase.ID,
		SkillID:    "reverse-writeup",
		ProfileID:  "prof-del-gui",
		SaveToDisk: true,
	})
	if err != nil {
		t.Fatalf("GenerateREWriteup(markdown): %v", err)
	}
	arxivW, err := app.GenerateREWriteup(ai.WriteupGenerateRequest{
		CaseID:     createdCase.ID,
		SkillID:    "arxiv-writeup",
		ProfileID:  "prof-del-gui",
		SaveToDisk: true,
	})
	if err != nil {
		t.Fatalf("GenerateREWriteup(arxiv): %v", err)
	}

	if _, err := os.Stat(mdW.SavedPath); err != nil {
		t.Fatalf("expected md file on disk: %v", err)
	}
	if _, err := os.Stat(arxivW.SavedPath); err != nil {
		t.Fatalf("expected arxiv file on disk: %v", err)
	}

	// Delete the Markdown writeup via Wails RPC.
	afterFirst, err := app.DeleteREWriteup(createdCase.ID, mdW.ID)
	if err != nil {
		t.Fatalf("DeleteREWriteup(md): %v", err)
	}
	if len(afterFirst.Writeups) != 1 || afterFirst.Writeups[0].ID != arxivW.ID {
		t.Fatalf("expected only arxiv writeup remaining, got %+v", afterFirst.Writeups)
	}
	if _, err := os.Stat(mdW.SavedPath); !os.IsNotExist(err) {
		t.Fatalf("expected deleted md file to be removed, stat err=%v", err)
	}
	if _, err := os.Stat(arxivW.SavedPath); err != nil {
		t.Fatalf("expected remaining arxiv file on disk: %v", err)
	}

	// Deleting an already-removed ID returns an error.
	if _, err := app.DeleteREWriteup(createdCase.ID, mdW.ID); err == nil {
		t.Fatal("expected error when deleting already-removed writeup")
	}

	// Delete the remaining arXiv HTML writeup.
	afterSecond, err := app.DeleteREWriteup(createdCase.ID, arxivW.ID)
	if err != nil {
		t.Fatalf("DeleteREWriteup(arxiv): %v", err)
	}
	if len(afterSecond.Writeups) != 0 {
		t.Fatalf("expected 0 writeups remaining, got %d", len(afterSecond.Writeups))
	}
	if _, err := os.Stat(arxivW.SavedPath); !os.IsNotExist(err) {
		t.Fatalf("expected deleted arxiv file to be removed, stat err=%v", err)
	}

	// Persisted reload confirms empty writeups slice.
	reloaded, err := app.GetREHarnessRun(createdCase.ID)
	if err != nil {
		t.Fatalf("GetREHarnessRun: %v", err)
	}
	if len(reloaded.Writeups) != 0 {
		t.Fatalf("expected 0 writeups on reload, got %d", len(reloaded.Writeups))
	}
}
