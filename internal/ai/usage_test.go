package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestUsageStorePersistenceReloadAndFiltering(t *testing.T) {
	capDir := t.TempDir()
	mgr, err := NewManager(capDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	now := time.Now().UTC()
	yesterday := now.Add(-26 * time.Hour).Format(time.RFC3339Nano)
	today1 := now.Add(-5 * time.Minute).Format(time.RFC3339Nano)
	today2 := now.Add(-2 * time.Minute).Format(time.RFC3339Nano)
	today3 := now.Add(-1 * time.Minute).Format(time.RFC3339Nano)

	records := []UsageRecord{
		{
			Timestamp:        yesterday,
			Kind:             UsageKindDiagnose,
			ProfileID:        "p-openai",
			Provider:         ProviderOpenAICompat,
			Model:            "gpt-4.1",
			CaseID:           "case-a",
			Scope:            ScopeQiling,
			Label:            "emulate.py",
			PromptTokens:     300,
			CompletionTokens: 100,
			LatencyMs:        420,
			Success:          true,
		},
		{
			Timestamp:        today1,
			Kind:             UsageKindAgent,
			ProfileID:        "p-deepseek",
			Provider:         ProviderOpenAICompat,
			Model:            "deepseek-reasoner",
			CaseID:           "case-a",
			Scope:            UsageKindAgent,
			Label:            "step #1 · apk_inspect",
			PromptTokens:     500,
			CompletionTokens: 200,
			LatencyMs:        910,
			Success:          true,
		},
		{
			Timestamp:        today2,
			Kind:             UsageKindAgent,
			ProfileID:        "p-anthropic",
			Provider:         ProviderAnthropic,
			Model:            "claude-sonnet-4",
			CaseID:           "case-b",
			Scope:            UsageKindAgent,
			Label:            "step #1 · so_exports",
			PromptTokens:     300,
			CompletionTokens: 100,
			LatencyMs:        650,
			Success:          true,
		},
		{
			Timestamp:        today3,
			Kind:             UsageKindTest,
			ProfileID:        "p-openai",
			Provider:         ProviderOpenAICompat,
			Model:            "gpt-4.1",
			Label:            "Primary OpenAI",
			PromptTokens:     12,
			CompletionTokens: 3,
			LatencyMs:        150,
			Success:          true,
		},
	}

	for _, rec := range records {
		if err := mgr.Usage().Record(rec); err != nil {
			t.Fatalf("Record(%s): %v", rec.Kind, err)
		}
	}

	// Verify file exists with strict 0600 permissions on Unix.
	usagePath := filepath.Join(capDir, usageFileName)
	info, err := os.Stat(usagePath)
	if err != nil {
		t.Fatalf("stat %s: %v", usagePath, err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("ai-usage.json perm = %o, want 0600", perm)
		}
	}

	// Reload via a brand new Manager and verify all fields survived intact.
	reloaded, err := NewManager(capDir)
	if err != nil {
		t.Fatalf("NewManager reload: %v", err)
	}

	global := reloaded.GetUsageSummary("", 20)
	if global.TotalCalls != 4 {
		t.Fatalf("TotalCalls = %d, want 4", global.TotalCalls)
	}
	if global.TotalPromptTokens != 1112 || global.TotalCompletionTokens != 403 || global.TotalTokens != 1515 {
		t.Fatalf("global tokens mismatch: prompt=%d completion=%d total=%d",
			global.TotalPromptTokens, global.TotalCompletionTokens, global.TotalTokens)
	}
	if global.TodayCalls != 3 || global.TodayTokens != 1115 {
		t.Fatalf("today mismatch: calls=%d tokens=%d, want calls=3 tokens=1115", global.TodayCalls, global.TodayTokens)
	}
	if len(global.Recent) != 4 {
		t.Fatalf("len(Recent) = %d, want 4", len(global.Recent))
	}
	// Newest first.
	if global.Recent[0].Kind != UsageKindTest || global.Recent[3].Kind != UsageKindDiagnose {
		t.Fatalf("Recent ordering wrong: first=%s last=%s", global.Recent[0].Kind, global.Recent[3].Kind)
	}

	// Breakdown sorting: TotalTokens desc, then Key asc.
	// deepseek-reasoner (700) > gpt-4.1 (415) > claude-sonnet-4 (400)
	if len(global.ByModel) != 3 {
		t.Fatalf("len(ByModel) = %d, want 3", len(global.ByModel))
	}
	if global.ByModel[0].Key != "deepseek-reasoner" || global.ByModel[0].TotalTokens != 700 ||
		global.ByModel[1].Key != "gpt-4.1" || global.ByModel[1].TotalTokens != 415 ||
		global.ByModel[2].Key != "claude-sonnet-4" || global.ByModel[2].TotalTokens != 400 {
		t.Fatalf("unexpected ByModel order: %+v", global.ByModel)
	}
	// ByKind: agent (1100) > diagnose (400) > test (15)
	if len(global.ByKind) != 3 || global.ByKind[0].Key != UsageKindAgent || global.ByKind[0].TotalTokens != 1100 {
		t.Fatalf("unexpected ByKind: %+v", global.ByKind)
	}
	// ByCase: case-a (1100) > case-b (400); test record has empty CaseID so omitted from ByCase.
	if len(global.ByCase) != 2 || global.ByCase[0].Key != "case-a" || global.ByCase[0].TotalTokens != 1100 ||
		global.ByCase[1].Key != "case-b" || global.ByCase[1].TotalTokens != 400 {
		t.Fatalf("unexpected ByCase: %+v", global.ByCase)
	}

	// Case-filtered summary.
	caseA := reloaded.GetUsageSummary("case-a", 20)
	if caseA.TotalCalls != 2 || caseA.TotalTokens != 1100 || caseA.TodayCalls != 1 || caseA.TodayTokens != 700 {
		t.Fatalf("unexpected case-a summary: %+v", caseA)
	}
	if len(caseA.Recent) != 2 || caseA.Recent[0].Kind != UsageKindAgent || caseA.Recent[1].Kind != UsageKindDiagnose {
		t.Fatalf("unexpected case-a recent: %+v", caseA.Recent)
	}

	// Limit clamping check.
	limited := reloaded.GetUsageSummary("", 2)
	if len(limited.Recent) != 2 {
		t.Fatalf("len(limited.Recent) = %d, want 2", len(limited.Recent))
	}

	// Clear single case.
	if err := reloaded.ClearUsageHistory("case-a"); err != nil {
		t.Fatalf("ClearUsageHistory(case-a): %v", err)
	}
	afterCaseClear := reloaded.GetUsageSummary("", 20)
	if afterCaseClear.TotalCalls != 2 || afterCaseClear.TotalTokens != 415 {
		t.Fatalf("after clearing case-a: calls=%d tokens=%d, want 2/415", afterCaseClear.TotalCalls, afterCaseClear.TotalTokens)
	}
	if len(reloaded.GetUsageSummary("case-a", 20).Recent) != 0 {
		t.Fatalf("expected 0 records for cleared case-a")
	}

	// Clear all.
	if err := reloaded.ClearUsageHistory(""); err != nil {
		t.Fatalf("ClearUsageHistory(all): %v", err)
	}
	afterAllClear := reloaded.GetUsageSummary("", 20)
	if afterAllClear.TotalCalls != 0 || afterAllClear.TotalTokens != 0 || len(afterAllClear.Recent) != 0 || len(afterAllClear.ByModel) != 0 {
		t.Fatalf("expected empty summary after global clear, got %+v", afterAllClear)
	}
}

func TestUsageStoreRingBufferRolloverPreservesLifetimeTotals(t *testing.T) {
	capDir := t.TempDir()
	store, err := newUsageStoreWithLimit(capDir, 5)
	if err != nil {
		t.Fatalf("newUsageStoreWithLimit: %v", err)
	}

	// Insert 12 records into a ring buffer capped at 5 -> 7 oldest roll into archived totals.
	wantPrompt := 0
	wantCompletion := 0
	for i := 1; i <= 12; i++ {
		p := i * 10
		c := i * 5
		wantPrompt += p
		wantCompletion += c
		model := "model-b"
		kind := UsageKindDiagnose
		caseID := "case-1"
		if i%2 == 0 {
			model = "model-a"
			kind = UsageKindAgent
			caseID = "case-2"
		}
		if err := store.Record(UsageRecord{
			Kind:             kind,
			Model:            model,
			CaseID:           caseID,
			PromptTokens:     p,
			CompletionTokens: c,
			LatencyMs:        int64(i * 10),
			Success:          true,
		}); err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
	}

	// Reload from disk with default constructor to confirm persisted archived totals round-trip.
	reloaded, err := NewUsageStore(capDir)
	if err != nil {
		t.Fatalf("NewUsageStore reload: %v", err)
	}

	sum := reloaded.Summary("", 50)
	if sum.TotalCalls != 12 {
		t.Fatalf("TotalCalls = %d, want 12", sum.TotalCalls)
	}
	if sum.TotalPromptTokens != wantPrompt || sum.TotalCompletionTokens != wantCompletion || sum.TotalTokens != wantPrompt+wantCompletion {
		t.Fatalf("lifetime totals mismatch: got (%d, %d, %d), want (%d, %d, %d)",
			sum.TotalPromptTokens, sum.TotalCompletionTokens, sum.TotalTokens,
			wantPrompt, wantCompletion, wantPrompt+wantCompletion)
	}
	if len(sum.Recent) != 5 {
		t.Fatalf("len(Recent) = %d, want 5 (ring buffer cap)", len(sum.Recent))
	}
	// Verify ByModel & ByKind sums match lifetime total 100%.
	modelSum := 0
	for _, b := range sum.ByModel {
		modelSum += b.TotalTokens
	}
	if modelSum != sum.TotalTokens {
		t.Fatalf("sum(ByModel) = %d, want %d", modelSum, sum.TotalTokens)
	}
	kindSum := 0
	for _, b := range sum.ByKind {
		kindSum += b.TotalTokens
	}
	if kindSum != sum.TotalTokens {
		t.Fatalf("sum(ByKind) = %d, want %d", kindSum, sum.TotalTokens)
	}
	caseSum := 0
	for _, b := range sum.ByCase {
		caseSum += b.TotalTokens
	}
	if caseSum != sum.TotalTokens {
		t.Fatalf("sum(ByCase) = %d, want %d", caseSum, sum.TotalTokens)
	}

	// Verify tie-breaking sort order: equal TotalTokens -> Key asc.
	tieStore, err := NewUsageStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewUsageStore tie: %v", err)
	}
	_ = tieStore.Record(UsageRecord{Kind: UsageKindTest, Model: "zeta-model", PromptTokens: 50, CompletionTokens: 50, Success: true})
	_ = tieStore.Record(UsageRecord{Kind: UsageKindTest, Model: "alpha-model", PromptTokens: 60, CompletionTokens: 40, Success: true})
	tieSum := tieStore.Summary("", 10)
	if len(tieSum.ByModel) != 2 || tieSum.ByModel[0].Key != "alpha-model" || tieSum.ByModel[1].Key != "zeta-model" {
		t.Fatalf("expected tie-break by Key asc, got %+v", tieSum.ByModel)
	}
}

func TestUsageAutomaticRecordingAcrossDiagnoseAutoHealTestAndAgent(t *testing.T) {
	var callNum atomic.Int32
	baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := callNum.Add(1)
		w.Header().Set("Content-Type", "application/json")

		var content string
		var promptTok, compTok int
		switch n {
		case 1:
			// TestConnection
			content = "OK"
			promptTok, compTok = 11, 4
		case 2:
			// DiagnoseAndFix
			content = mustJSON(t, map[string]any{
				"root_cause":     "Undefined symbol foo",
				"error_category": "runtime",
				"confidence":     0.9,
				"fix_kind":       FixKindExplanationOnly,
				"explanation":    "Define foo before use.",
			})
			promptTok, compTok = 100, 50
		case 3:
			// RunAutoHealLoop diagnosis
			content = mustJSON(t, map[string]any{
				"root_cause":     "Missing return value",
				"error_category": "runtime",
				"confidence":     0.95,
				"fix_kind":       FixKindCodePatch,
				"explanation":    "Print valid value.",
				"patched_code":   "print('healed')\n",
			})
			promptTok, compTok = 140, 60
		case 4:
			// RunAgent step 1 -> tool call (step mode -> awaiting_approval)
			content = mustJSON(t, map[string]any{
				"thought": "Run tool_probe first.",
				"plan":    "Inspect environment",
				"action":  "tool",
				"tool":    "tool_probe",
				"args":    map[string]any{"arg": "1"},
			})
			promptTok, compTok = 200, 75
		default:
			// ApproveAgentStep -> finish
			content = mustJSON(t, map[string]any{
				"thought": "All set.",
				"plan":    "Finish analysis",
				"action":  "finish",
				"summary": "Probe completed cleanly.",
			})
			promptTok, compTok = 220, 80
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]any{"role": "assistant", "content": content}},
			},
			"usage": map[string]any{
				"prompt_tokens":     promptTok,
				"completion_tokens": compTok,
			},
		})
	}))

	capDir := t.TempDir()
	mgr, err := NewManager(capDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	attach(mgr.client)

	if _, err := mgr.UpsertProfile(ProviderConfig{
		ID:       "prof-usage",
		Name:     "Usage Mock",
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL + "/v1",
		APIKey:   "sk-usage-mock-123456",
		Model:    "gpt-4.1",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}

	// 1. TestConnection propagates tokens and records kind="test".
	testRes := mgr.TestProfileByID(context.Background(), "prof-usage")
	if !testRes.OK || testRes.PromptTokens != 11 || testRes.CompletionTokens != 4 {
		t.Fatalf("unexpected TestProfileByID result: %+v", testRes)
	}

	// 2. DiagnoseAndFix records kind="diagnose".
	if _, err := mgr.DiagnoseAndFix(context.Background(), DiagnoseRequest{
		Scope:     ScopeQiling,
		ErrorText: "NameError: foo",
		Metadata:  map[string]string{"case_id": "case-diag", "file": "script.py"},
	}); err != nil {
		t.Fatalf("DiagnoseAndFix: %v", err)
	}

	// 3. RunAutoHealLoop records kind="auto_heal".
	var runIdx int
	healRes, err := mgr.RunAutoHealLoop(context.Background(), DiagnoseRequest{
		Scope:    ScopeQiling,
		Code:     "print(bad)\n",
		Language: "python",
	}, 2, func(ctx context.Context, code string) (int, string, error) {
		runIdx++
		if runIdx == 1 {
			return 1, "NameError: bad", nil
		}
		return 0, "healed", nil
	}, nil)
	if err != nil || !healRes.Healed {
		t.Fatalf("RunAutoHealLoop failed: err=%v res=%+v", err, healRes)
	}

	// 4. RunAgent + ApproveAgentStep record kind="agent" with case_id and labels.
	tools := []AgentToolSpec{{Name: "tool_probe", Description: "Probe"}}
	execTool := func(ctx context.Context, call AgentToolCall) (string, error) {
		return "probe-ok", nil
	}
	paused, err := mgr.RunAgent(context.Background(), AgentRunRequest{
		CaseID: "case-agent",
		Goal:   "Run probe and finish",
		Mode:   AgentModeStep,
	}, tools, execTool, nil)
	if err != nil || paused.Status != AgentStatusAwaitingApproval {
		t.Fatalf("RunAgent step mode failed: err=%v status=%v", err, paused)
	}
	done, err := mgr.ApproveAgentStep(context.Background(), "case-agent", true, tools, execTool, nil)
	if err != nil || done.Status != AgentStatusCompleted {
		t.Fatalf("ApproveAgentStep failed: err=%v status=%v", err, done)
	}

	// Verify aggregated global ledger.
	sum := mgr.GetUsageSummary("", 50)
	if sum.TotalCalls != 5 {
		t.Fatalf("TotalCalls = %d, want 5", sum.TotalCalls)
	}
	wantPrompt := 11 + 100 + 140 + 200 + 220
	wantComp := 4 + 50 + 60 + 75 + 80
	if sum.TotalPromptTokens != wantPrompt || sum.TotalCompletionTokens != wantComp || sum.TotalTokens != wantPrompt+wantComp {
		t.Fatalf("totals mismatch: got (%d, %d, %d), want (%d, %d, %d)",
			sum.TotalPromptTokens, sum.TotalCompletionTokens, sum.TotalTokens,
			wantPrompt, wantComp, wantPrompt+wantComp)
	}

	kindMap := map[string]UsageBreakdown{}
	for _, b := range sum.ByKind {
		kindMap[b.Key] = b
	}
	if kindMap[UsageKindTest].Calls != 1 || kindMap[UsageKindTest].TotalTokens != 15 {
		t.Fatalf("unexpected test breakdown: %+v", kindMap[UsageKindTest])
	}
	if kindMap[UsageKindDiagnose].Calls != 1 || kindMap[UsageKindDiagnose].TotalTokens != 150 {
		t.Fatalf("unexpected diagnose breakdown: %+v", kindMap[UsageKindDiagnose])
	}
	if kindMap[UsageKindAutoHeal].Calls != 1 || kindMap[UsageKindAutoHeal].TotalTokens != 200 {
		t.Fatalf("unexpected auto_heal breakdown: %+v", kindMap[UsageKindAutoHeal])
	}
	if kindMap[UsageKindAgent].Calls != 2 || kindMap[UsageKindAgent].TotalTokens != 575 {
		t.Fatalf("unexpected agent breakdown: %+v", kindMap[UsageKindAgent])
	}

	// Verify case-filtered agent summary.
	agentCase := mgr.GetUsageSummary("case-agent", 10)
	if agentCase.TotalCalls != 2 || agentCase.TotalTokens != 575 {
		t.Fatalf("unexpected case-agent summary: %+v", agentCase)
	}
}

func TestUsageStoreConcurrencyRace(t *testing.T) {
	store, err := NewUsageStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewUsageStore: %v", err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				if err := store.Record(UsageRecord{
					Kind:             UsageKindAgent,
					Model:            "gpt-4.1",
					CaseID:           "race-case",
					PromptTokens:     10,
					CompletionTokens: 5,
					Success:          true,
				}); err != nil {
					t.Errorf("concurrent Record failed: %v", err)
				}
				_ = store.Summary("race-case", 10)
			}
		}(g)
	}
	wg.Wait()

	sum := store.Summary("", 100)
	if sum.TotalCalls != 48 || sum.TotalTokens != 720 {
		t.Fatalf("concurrent totals = (%d calls, %d tokens), want (48, 720)", sum.TotalCalls, sum.TotalTokens)
	}
}
