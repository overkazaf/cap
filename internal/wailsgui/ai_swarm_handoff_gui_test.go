package wailsgui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/notes"
)

func TestGetAISwarmStageDossierAndCuratedHandoffRPC(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer func() {
		if app.aiMgr != nil {
			app.aiMgr.CancelAllSwarms()
			app.aiMgr.CancelAllAgents()
			app.aiMgr.CancelAllHarnesses()
		}
	}()

	apkDir := t.TempDir()
	apkPath := filepath.Join(apkDir, "signlab.apk")
	if err := os.WriteFile(apkPath, []byte("PK\x03\x04mock-apk-bytes"), 0o600); err != nil {
		t.Fatalf("write mock apk: %v", err)
	}

	createdCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "Stage Handoff RPC Case",
		TargetAPK:   apkPath,
		PackageName: "com.example.handoff",
		TargetSO:    "libhandoff.so",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}

	// Add a pinned static case artifact and note to verify cross-source dossier aggregation.
	if _, err := app.UpsertREArtifact(createdCase.ID, notes.UpsertArtifactRequest{
		Kind:   notes.ArtifactKindAddress,
		Label:  "JNI_OnLoad",
		Value:  "libhandoff.so!0x1100",
		Module: "re-static",
		Note:   "RegisterNatives entry",
		Pinned: true,
	}); err != nil {
		t.Fatalf("UpsertREArtifact: %v", err)
	}
	if _, err := app.UpsertRENote(createdCase.ID, notes.UpsertNoteRequest{
		Title:    "Static Disasm Notes",
		Category: notes.NoteCategoryFinding,
		Module:   "re-static",
		Content:  "Confirmed clean arm64-v8a ELF without packer.",
		Pinned:   true,
	}); err != nil {
		t.Fatalf("UpsertRENote: %v", err)
	}

	// Seed a real workspace file under the case's resolved workspace directory.
	wsDir, err := app.workspaceDirForCase(createdCase.ID)
	if err != nil {
		t.Fatalf("workspaceDirForCase: %v", err)
	}
	staticLog := filepath.Join(wsDir, "static", "elf_symbols.log")
	if err := os.MkdirAll(filepath.Dir(staticLog), 0o700); err != nil {
		t.Fatalf("mkdir static: %v", err)
	}
	if err := os.WriteFile(staticLog, []byte("0x4220 Java_com_example_Handoff_sign\n"), 0o600); err != nil {
		t.Fatalf("write elf_symbols.log: %v", err)
	}

	var staticCalls atomic.Int32
	var dynamicCalls atomic.Int32
	var promptMu sync.Mutex
	var lastDynamicPrompt string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		var sysPrompt, userPrompt string
		for _, m := range body.Messages {
			if m.Role == "system" {
				sysPrompt += m.Content + "\n"
			} else if m.Role == "user" {
				userPrompt += m.Content + "\n"
			}
		}

		role := detectSwarmRoleForGUITest(sysPrompt)
		var content string
		switch role {
		case ai.SwarmRoleStatic:
			turn := staticCalls.Add(1)
			if turn == 1 {
				raw, _ := json.Marshal(map[string]any{
					"thought": "Read static/elf_symbols.log in workspace to verify exported nativeSign symbol",
					"plan":    "Inspect ELF symbol dump in workspace",
					"action":  "tool",
					"tool":    "workspace_file",
					"args": map[string]any{
						"action": "read",
						"path":   "static/elf_symbols.log",
					},
				})
				content = string(raw)
			} else {
				raw, _ := json.Marshal(map[string]any{
					"thought":      "Mapped native sign symbol in libhandoff.so from verified workspace dump",
					"plan":         "Publish static JNI symbol",
					"action":       "finish",
					"summary":      "Located Java_com_example_Handoff_sign at libhandoff.so!0x4220.",
					"key_findings": []string{"JNI sign symbol: libhandoff.so!0x4220"},
					"verdict":      "confirmed",
					"confidence":   0.94,
					"blackboard": []map[string]any{
						{
							"kind":     "symbol",
							"title":    "Handoff native sign",
							"value":    "libhandoff.so!0x4220",
							"evidence": "ELF symtab + workspace static/elf_symbols.log",
						},
					},
				})
				content = string(raw)
			}

		case ai.SwarmRoleDynamic:
			dynamicCalls.Add(1)
			promptMu.Lock()
			lastDynamicPrompt = userPrompt
			promptMu.Unlock()
			raw, _ := json.Marshal(map[string]any{
				"thought":      "Hooked curated static symbol 0x4220",
				"plan":         "Capture runtime signing inputs",
				"action":       "finish",
				"summary":      "Captured live signature via curated 0x4220 hook.",
				"key_findings": []string{"Captured live sign payload at 0x4220"},
				"verdict":      "confirmed",
				"confidence":   0.91,
				"blackboard": []map[string]any{
					{
						"kind":     "hook",
						"title":    "Frida 0x4220 capture",
						"value":    "x-sign=deadbeef",
						"evidence": "Frida trace",
					},
				},
			})
			content = string(raw)

		default:
			raw, _ := json.Marshal(map[string]any{
				"executive_summary": "Swarm static/dynamic handoff complete.",
				"overall_verdict":   "confirmed",
			})
			content = string(raw)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "chatcmpl-handoff-gui",
			"model": body.Model,
			"choices": []map[string]any{
				{"message": map[string]any{"role": "assistant", "content": content}},
			},
			"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 30, "total_tokens": 80},
		})
	}))
	defer srv.Close()

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "mock-handoff-prof",
		Name:     "Mock Handoff LLM",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srv.URL + "/v1",
		APIKey:   "sk-mock-handoff-123456",
		Model:    "mock-handoff-model",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	if err := app.SetActiveAIProfile("mock-handoff-prof"); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}

	// 1. Run static-analyst via StartAISwarm.
	if _, err := startAISwarmAndWait(t, app, ai.SwarmRunRequest{
		CaseID:        createdCase.ID,
		Goal:          "Analyze libhandoff.so signing logic",
		ExecutionMode: ai.SwarmExecAdaptive,
		Roles:         []string{ai.SwarmRoleStatic, ai.SwarmRoleDynamic},
		TargetRoles:   []string{ai.SwarmRoleStatic},
	}); err != nil {
		t.Fatalf("StartAISwarm static: %v", err)
	}
	staticCallsAfterRun1 := staticCalls.Load()
	if staticCallsAfterRun1 < 2 || dynamicCalls.Load() != 0 {
		t.Fatalf("after run 1: staticCalls=%d dynamicCalls=%d, want >=2, 0", staticCallsAfterRun1, dynamicCalls.Load())
	}

	// 2. Call Wails RPC GetAISwarmStageDossier for static-analyst.
	dossier, err := app.GetAISwarmStageDossier(createdCase.ID, ai.SwarmRoleStatic)
	if err != nil {
		t.Fatalf("GetAISwarmStageDossier(static): %v", err)
	}
	if dossier.Role != ai.SwarmRoleStatic || dossier.Phase != 1 || dossier.Status != ai.SwarmLaneStatusCompleted {
		t.Fatalf("unexpected static dossier header: %+v", dossier)
	}
	if dossier.Credibility.Level != ai.SwarmCredibilityHigh {
		t.Fatalf("expected high credibility, got %+v", dossier.Credibility)
	}
	if len(dossier.EvidenceGroups) != 6 || len(dossier.ArtifactGroups) != 4 {
		t.Fatalf("expected 6 evidence groups & 4 artifact groups, got %d & %d", len(dossier.EvidenceGroups), len(dossier.ArtifactGroups))
	}

	// Verify both Blackboard symbol and Case Artifact symbol surfaced, plus on-disk APK & static log.
	var symItems []ai.SwarmCuratedEvidence
	for _, g := range dossier.EvidenceGroups {
		if g.Category == ai.SwarmEvidenceCategorySymbols {
			symItems = g.Items
		}
	}
	if len(symItems) < 2 {
		t.Fatalf("expected >= 2 symbols (blackboard + case artifact), got %+v", symItems)
	}
	var verifiedArts []ai.SwarmCuratedArtifact
	for _, g := range dossier.ArtifactGroups {
		for _, item := range g.Items {
			if item.ExistsOnDisk && item.Verified && item.SHA256Prefix != "" {
				verifiedArts = append(verifiedArts, item)
			}
		}
	}
	if len(verifiedArts) < 2 {
		t.Fatalf("expected >= 2 verified on-disk artifacts (APK + elf_symbols.log), got %+v", dossier.ArtifactGroups)
	}

	// 3. Re-run dynamic-debugger via StartAISwarm with CuratedContext from the dossier.
	if _, err := startAISwarmAndWait(t, app, ai.SwarmRunRequest{
		CaseID:      createdCase.ID,
		TargetRoles: []string{ai.SwarmRoleDynamic},
		CuratedContext: &ai.SwarmCuratedContext{
			SourceRole:        ai.SwarmRoleStatic,
			SourcePhase:       1,
			SourceVerdict:     dossier.Verdict,
			SourceConfidence:  dossier.Confidence,
			IncludeConclusion: true,
			ConclusionExcerpt: dossier.Conclusion,
			Evidence:          symItems,
			Artifacts:         verifiedArts,
			OperatorNote:      "Focus on libhandoff.so!0x4220 in dynamic hook",
			StrictGrounding:   true,
			TargetRoles:       []string{ai.SwarmRoleDynamic},
		},
	}); err != nil {
		t.Fatalf("StartAISwarm curated dynamic: %v", err)
	}

	if staticCalls.Load() != staticCallsAfterRun1 {
		t.Fatalf("static lane must not re-run during curated dynamic handoff: before=%d after=%d", staticCallsAfterRun1, staticCalls.Load())
	}
	if dynamicCalls.Load() < 1 {
		t.Fatalf("expected dynamic lane to execute at least 1 turn, got %d", dynamicCalls.Load())
	}
	promptMu.Lock()
	dynPrompt := lastDynamicPrompt
	promptMu.Unlock()
	if !strings.Contains(dynPrompt, "[OPERATOR-CURATED UPSTREAM CONTEXT — HIGHEST TRUST]") ||
		!strings.Contains(dynPrompt, "libhandoff.so!0x4220") ||
		!strings.Contains(dynPrompt, "Focus on libhandoff.so!0x4220 in dynamic hook") {
		t.Fatalf("dynamic prompt missing curated context:\n%s", dynPrompt)
	}

	// 4. Verify dynamic dossier reflects InjectedContext and HandoffHistory via RPC.
	dynDossier, err := app.GetAISwarmStageDossier(createdCase.ID, ai.SwarmRoleDynamic)
	if err != nil {
		t.Fatalf("GetAISwarmStageDossier(dynamic): %v", err)
	}
	if dynDossier.InjectedContext == nil || dynDossier.InjectedContext.SourceRole != ai.SwarmRoleStatic {
		t.Fatalf("expected InjectedContext on dynamic dossier, got %+v", dynDossier.InjectedContext)
	}
	if len(dynDossier.HandoffHistory) != 1 || dynDossier.HandoffHistory[0].SourceRole != ai.SwarmRoleStatic {
		t.Fatalf("expected 1 HandoffHistory entry on dynamic dossier, got %+v", dynDossier.HandoffHistory)
	}
}
