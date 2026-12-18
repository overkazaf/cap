package wailsgui

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/workflow"
)

func TestWorkflowGUIRPCsCRUDRecommendAndControl(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer app.Shutdown(context.Background())

	// 1. ListWorkflows returns all 7 built-in presets.
	list, err := app.ListWorkflows()
	if err != nil {
		t.Fatalf("ListWorkflows: %v", err)
	}
	if len(list) != 7 {
		t.Fatalf("expected 7 built-in presets, got %d", len(list))
	}

	// 2. GetWorkflow retrieves a built-in preset.
	preset, err := app.GetWorkflow(workflow.PresetAndroidOneShotSign)
	if err != nil {
		t.Fatalf("GetWorkflow: %v", err)
	}
	if !preset.Builtin || len(preset.Nodes) != 6 {
		t.Fatalf("unexpected preset: %+v", preset)
	}

	// 3. CloneWorkflow creates a custom copy; SaveWorkflow updates version; DeleteWorkflow enforces builtin protection.
	cloned, err := app.CloneWorkflow(workflow.PresetAndroidOneShotSign, "Custom Sign Workflow")
	if err != nil {
		t.Fatalf("CloneWorkflow: %v", err)
	}
	if cloned.Builtin || cloned.Name != "Custom Sign Workflow" {
		t.Fatalf("unexpected cloned workflow: %+v", cloned)
	}

	cloned.Description = "Edited via SaveWorkflow RPC"
	updated, err := app.SaveWorkflow(*cloned)
	if err != nil {
		t.Fatalf("SaveWorkflow: %v", err)
	}
	if updated.Version != 2 {
		t.Fatalf("expected updated version=2, got %d", updated.Version)
	}

	if err := app.DeleteWorkflow(workflow.PresetAndroidOneShotSign); err == nil {
		t.Fatal("expected DeleteWorkflow to reject built-in preset")
	}
	if err := app.DeleteWorkflow(updated.ID); err != nil {
		t.Fatalf("DeleteWorkflow custom: %v", err)
	}

	// 4. RecommendWorkflowsForIntent ranks domain workflows accurately.
	recsHardened, err := app.RecommendWorkflowsForIntent(workflow.RecommendRequest{
		IntentKind:   "analyze_existing",
		Platform:     "android",
		Goal:         "目标有VMP加固，需要Frida hook和unidbg模拟还原签名",
		HasHardening: true,
	})
	if err != nil || len(recsHardened) == 0 || recsHardened[0].WorkflowID != workflow.PresetAndroidHardenedHybrid {
		t.Fatalf("expected hardened preset first, got recs=%+v err=%v", recsHardened, err)
	}

	recsTraffic, err := app.RecommendWorkflowsForIntent(workflow.RecommendRequest{
		IntentKind: "research_only",
		Goal:       "只有抓包HAR流量和截图，直接还原签名",
	})
	if err != nil || len(recsTraffic) == 0 || recsTraffic[0].WorkflowID != workflow.PresetTrafficProtocolDirect {
		t.Fatalf("expected traffic preset first, got recs=%+v err=%v", recsTraffic, err)
	}

	// 5. Verify StartWorkflowRun / GetWorkflowRun / ListWorkflowRuns / SteerWorkflowNode / RerunWorkflowFromNode / CancelWorkflowRun & EventWorkflowRunEvent.
	mgr, err := app.ensureWorkflowManager()
	if err != nil {
		t.Fatalf("ensureWorkflowManager: %v", err)
	}

	var evMu sync.Mutex
	var wfEvents []workflow.WorkflowRunEvent
	app.events.SetEmitter(func(event string, data ...interface{}) {
		if event != EventWorkflowRunEvent || len(data) == 0 {
			return
		}
		if ev, ok := data[0].(workflow.WorkflowRunEvent); ok {
			evMu.Lock()
			wfEvents = append(wfEvents, ev)
			evMu.Unlock()
		}
	})

	blockCh := make(chan struct{})
	enteredCh := make(chan struct{})
	var steerSeen atomic.Bool

	mgr.SetExecutor(workflow.NodeExecutorFunc(func(ctx context.Context, run *workflow.WorkflowRun, node workflow.WorkflowNode, iteration int, feedbackDirective string) (workflow.NodeExecOutcome, error) {
		if strings.Contains(feedbackDirective, "check rsa key") {
			steerSeen.Store(true)
		}
		if node.ID == "intent_gate" {
			select {
			case <-enteredCh:
			default:
				close(enteredCh)
			}
			select {
			case <-blockCh:
			case <-ctx.Done():
				return workflow.NodeExecOutcome{Passed: false, Error: ctx.Err().Error()}, ctx.Err()
			}
		}
		if node.ID == "verify_parity" {
			return workflow.NodeExecOutcome{Passed: true, GoalAchieved: true, Confidence: 0.96, Summary: "parity pass"}, nil
		}
		return workflow.NodeExecOutcome{Passed: true, Summary: "ok", Artifacts: []string{node.ID + ".artifact"}}, nil
	}))

	run, err := app.StartWorkflowRun(workflow.StartRunRequest{
		WorkflowID: workflow.PresetTrafficProtocolDirect,
		Goal:       "Restore API sign from HAR",
	})
	if err != nil {
		t.Fatalf("StartWorkflowRun: %v", err)
	}

	select {
	case <-enteredCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for intent_gate")
	}

	if _, err := app.SteerWorkflowNode(run.ID, "restore_algo", "check rsa key"); err != nil {
		t.Fatalf("SteerWorkflowNode: %v", err)
	}
	close(blockCh)

	finalRun, done := mgr.WaitRun(run.ID, 5*time.Second)
	if !done || finalRun.Status != workflow.RunStatusCompleted || !finalRun.GoalAchieved {
		t.Fatalf("expected completed run, done=%v run=%+v", done, finalRun)
	}
	if !steerSeen.Load() {
		t.Fatal("expected SteerWorkflowNode directive delivered to restore_algo")
	}

	fetched, err := app.GetWorkflowRun(run.ID)
	if err != nil || fetched.ID != run.ID || fetched.Status != workflow.RunStatusCompleted {
		t.Fatalf("GetWorkflowRun mismatch: %+v err=%v", fetched, err)
	}

	// RerunWorkflowFromNode from restore_algo.
	rerun, err := app.RerunWorkflowFromNode(run.ID, "restore_algo", "re-verify with updated nonce")
	if err != nil {
		t.Fatalf("RerunWorkflowFromNode: %v", err)
	}
	finalRerun, done2 := mgr.WaitRun(rerun.ID, 5*time.Second)
	if !done2 || finalRerun.Status != workflow.RunStatusCompleted {
		t.Fatalf("expected rerun completed, done=%v run=%+v", done2, finalRerun)
	}

	runs, err := app.ListWorkflowRuns(10)
	if err != nil || len(runs) < 2 {
		t.Fatalf("expected >= 2 runs from ListWorkflowRuns, got len=%d err=%v", len(runs), err)
	}

	evMu.Lock()
	gotEventCount := len(wfEvents)
	evMu.Unlock()
	if gotEventCount == 0 {
		t.Fatal("expected EventWorkflowRunEvent emissions")
	}

	// Test CancelWorkflowRun on a blocking run.
	cancelEntered := make(chan struct{})
	mgr.SetExecutor(workflow.NodeExecutorFunc(func(ctx context.Context, run *workflow.WorkflowRun, node workflow.WorkflowNode, iteration int, feedbackDirective string) (workflow.NodeExecOutcome, error) {
		select {
		case <-cancelEntered:
		default:
			close(cancelEntered)
		}
		<-ctx.Done()
		return workflow.NodeExecOutcome{Passed: false, Error: ctx.Err().Error()}, ctx.Err()
	}))
	cancelRun, err := app.StartWorkflowRun(workflow.StartRunRequest{
		WorkflowID: workflow.PresetTrafficProtocolDirect,
		Goal:       "Cancel me",
	})
	if err != nil {
		t.Fatalf("StartWorkflowRun (cancel): %v", err)
	}
	<-cancelEntered
	cancelled, err := app.CancelWorkflowRun(cancelRun.ID)
	if err != nil || !cancelled {
		t.Fatalf("expected CancelWorkflowRun=true, got cancelled=%v err=%v", cancelled, err)
	}
	afterCancel, done3 := mgr.WaitRun(cancelRun.ID, 3*time.Second)
	if !done3 || afterCancel.Status != workflow.RunStatusCancelled {
		t.Fatalf("expected cancelled run status, got done=%v status=%s", done3, afterCancel.Status)
	}
}

func TestWorkflowGUISwarmNodeExecutorLiveMultiIterationAndFreshCase(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer func() {
		app.Shutdown(context.Background())
	}()

	// Pre-bind an unrelated stale case so we also prove CreateFreshCase isolates workflow runs cleanly.
	staleCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "Stale Unrelated Case",
		TargetAPK:   "/nonexistent/stale.apk",
		PackageName: "com.stale.app",
	})
	if err != nil {
		t.Fatalf("UpsertRECase stale: %v", err)
	}

	// Mock OpenAI-compatible LLM server driving real SwarmNodeExecutor across 2 self-loop iterations!
	var verifyAttempt atomic.Int32
	var staticAttempt atomic.Int32
	var sawFeedbackInStaticIter2 atomic.Bool

	srvURL := startGUILocalMockServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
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
			n := staticAttempt.Add(1)
			if n >= 2 && strings.Contains(userPrompt, "Missing salt v2") {
				sawFeedbackInStaticIter2.Store(true)
			}
			raw, _ := json.Marshal(map[string]any{
				"thought":      "Inspect static sign helper",
				"plan":         "Record symbol to blackboard",
				"action":       "finish",
				"summary":      "Located Signer.compute in static analysis.",
				"key_findings": []string{"Signer.compute uses HMAC-SHA256 with salt v2"},
				"verdict":      "confirmed",
				"confidence":   0.92,
				"blackboard": []map[string]any{
					{
						"kind":     "symbol",
						"title":    "Signer.compute",
						"value":    "com.example.Signer.compute",
						"evidence": "JADX scan",
					},
				},
			})
			content = string(raw)

		case ai.SwarmRoleAlgo:
			attempt := verifyAttempt.Add(1)
			if attempt == 1 {
				raw, _ := json.Marshal(map[string]any{
					"thought":      "Parity test failed due to missing salt v2",
					"plan":         "Report mismatch so workflow loops back",
					"action":       "finish",
					"summary":      "Parity mismatch: Missing salt v2 in signature input.",
					"key_findings": []string{"Missing salt v2 caused digest mismatch"},
					"verdict":      "unproven",
					"confidence":   0.35,
				})
				content = string(raw)
			} else {
				raw, _ := json.Marshal(map[string]any{
					"thought":      "Parity matches 100% after salt v2 added",
					"plan":         "Confirm parity verification",
					"action":       "finish",
					"summary":      "Parity verified byte-for-byte with salt v2.",
					"key_findings": []string{"100% parity verified"},
					"verdict":      "confirmed",
					"confidence":   0.97,
					"blackboard": []map[string]any{
						{
							"kind":     "parity",
							"title":    "Parity check passed",
							"value":    "exact match on 3/3 samples",
							"evidence": "clean-room verifier",
							"verified": true,
						},
					},
				})
				content = string(raw)
			}

		default:
			raw, _ := json.Marshal(map[string]any{
				"executive_summary": "Swarm step completed.",
				"overall_verdict":   "confirmed",
				"remaining_gaps":    []string{},
			})
			content = string(raw)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "chatcmpl-wf-test",
			"model": "wf-mock-model",
			"choices": []map[string]any{
				{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": content}},
			},
			"usage": map[string]any{"prompt_tokens": 20, "completion_tokens": 15, "total_tokens": 35},
		})
	}))

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "wf-test-prof",
		Name:     "Workflow Test Mock",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srvURL + "/v1",
		APIKey:   "sk-wf-test",
		Model:    "wf-mock-model",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	if err := app.SetActiveAIProfile("wf-test-prof"); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}

	// Track both EventWorkflowRunEvent and EventAISwarm.
	var evMu sync.Mutex
	var wfLoopSeen, swarmEvSeen bool
	app.events.SetEmitter(func(event string, data ...interface{}) {
		evMu.Lock()
		defer evMu.Unlock()
		switch event {
		case EventWorkflowRunEvent:
			if len(data) > 0 {
				if ev, ok := data[0].(workflow.WorkflowRunEvent); ok && ev.Type == workflow.EventIterationLoop {
					wfLoopSeen = true
				}
			}
		case EventAISwarm:
			swarmEvSeen = true
		}
	})

	// Save a compact 3-node self-looping custom workflow (intent_gate -> static_re -> verify_parity -> loop_back static_re).
	customDef, err := app.SaveWorkflow(workflow.WorkflowDef{
		Name:        "Live Swarm Loop Test",
		Description: "3-node live SwarmNodeExecutor self-loop test",
		Category:    "android",
		Platforms:   []string{"android"},
		LoopPolicy: workflow.WorkflowLoopPolicy{
			Enabled:        true,
			MaxIterations:  3,
			TargetScore:    0.85,
			ExitCondition:  workflow.ExitCondParityPass,
			FeedbackPrompt: "Re-analyze static symbols using parity failure diff.",
		},
		Nodes: []workflow.WorkflowNode{
			{ID: "gate", Kind: workflow.NodeKindIntentGate, Label: "Gate", Role: "coordinator", X: 60, Y: 140},
			{ID: "static", Kind: workflow.NodeKindStaticRE, Label: "Static", Role: ai.SwarmRoleStatic, X: 340, Y: 140},
			{ID: "verify", Kind: workflow.NodeKindVerifyParity, Label: "Verify", Role: ai.SwarmRoleAlgo, X: 620, Y: 140},
		},
		Edges: []workflow.WorkflowEdge{
			{ID: "e1", Source: "gate", Target: "static", Kind: workflow.EdgeKindForward, Condition: workflow.EdgeCondAlways},
			{ID: "e2", Source: "static", Target: "verify", Kind: workflow.EdgeKindForward, Condition: workflow.EdgeCondAlways},
			{ID: "e3", Source: "verify", Target: "static", Kind: workflow.EdgeKindLoopBack, Condition: workflow.EdgeCondOnVerifyFail},
		},
	})
	if err != nil {
		t.Fatalf("SaveWorkflow: %v", err)
	}

	started, err := app.StartWorkflowRun(workflow.StartRunRequest{
		WorkflowID:        customDef.ID,
		Goal:              "Restore Signer.compute algorithm",
		Platform:          "android",
		CaseID:            staleCase.ID,
		UnbindStaleTarget: true,
		CreateFreshCase:   true,
		FreshCaseName:     "Fresh Workflow Case",
	})
	if err != nil {
		t.Fatalf("StartWorkflowRun: %v", err)
	}
	if started.CaseID == staleCase.ID || started.TargetAPK != "" {
		t.Fatalf("expected isolated fresh case without stale APK, got caseID=%q targetAPK=%q", started.CaseID, started.TargetAPK)
	}

	mgr, _ := app.ensureWorkflowManager()
	finalRun, done := mgr.WaitRun(started.ID, 15*time.Second)
	if !done {
		t.Fatal("timed out waiting for live SwarmNodeExecutor workflow run")
	}

	if finalRun.Status != workflow.RunStatusCompleted {
		raw, _ := json.MarshalIndent(finalRun, "", "  ")
		t.Fatalf("expected completed run, got status=%s run=%s", finalRun.Status, string(raw))
	}
	if !finalRun.GoalAchieved {
		t.Fatalf("expected GoalAchieved=true on Iter 2, got false")
	}
	if finalRun.CurrentIteration != 2 || len(finalRun.Iterations) != 1 {
		t.Fatalf("expected 2 iterations with 1 loop-back log, got iter=%d logs=%d", finalRun.CurrentIteration, len(finalRun.Iterations))
	}
	if strings.TrimSpace(finalRun.SessionID) == "" {
		t.Fatal("expected Swarm SessionID linked onto WorkflowRun")
	}
	if !sawFeedbackInStaticIter2.Load() {
		t.Fatal("expected Iter 2 static_re Swarm call to receive Iter 1 failure reflection ('Missing salt v2')")
	}

	evMu.Lock()
	gotLoop, gotSwarm := wfLoopSeen, swarmEvSeen
	evMu.Unlock()
	if !gotLoop {
		t.Fatal("expected EventWorkflowRunEvent(iteration_loop) emitted")
	}
	if !gotSwarm {
		t.Fatal("expected EventAISwarm emitted while SwarmNodeExecutor ran")
	}
}

func TestHydrateWorkflowStartRequestBackfillFreshCaseErrorAndRoles(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer app.Shutdown(context.Background())

	boundAPK := filepath.Join(t.TempDir(), "bound-target.apk")
	if err := os.WriteFile(boundAPK, []byte("fake-apk"), 0o600); err != nil {
		t.Fatalf("write fake apk: %v", err)
	}
	boundCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "Bound Case With APK",
		TargetAPK:   boundAPK,
		PackageName: "com.bound.demo",
		TargetSO:    "libsign.so",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}
	if err := app.SetActiveRECase(boundCase.ID); err != nil {
		t.Fatalf("SetActiveRECase: %v", err)
	}

	// 1. P0 #2: When caller omits TargetAPK/TargetPath/PackageID on a bound case, hydrate backfills from Case.TargetAPK.
	hydrated, err := app.hydrateWorkflowStartRequest(workflow.StartRunRequest{
		WorkflowID: workflow.PresetAndroidOneShotSign,
		Goal:       "Analyze bound case sign",
		CaseID:     boundCase.ID,
	})
	if err != nil {
		t.Fatalf("hydrateWorkflowStartRequest (bound case): %v", err)
	}
	if hydrated.TargetAPK != boundAPK || hydrated.TargetPath != boundAPK {
		t.Fatalf("expected backfilled target_apk/target_path=%q, got apk=%q path=%q", boundAPK, hydrated.TargetAPK, hydrated.TargetPath)
	}
	if hydrated.CaseID != boundCase.ID {
		t.Fatalf("expected case_id=%q, got %q", boundCase.ID, hydrated.CaseID)
	}

	// Also backfills when CaseID is omitted and active case holds TargetAPK.
	hydratedActive, err := app.hydrateWorkflowStartRequest(workflow.StartRunRequest{
		WorkflowID: workflow.PresetAndroidOneShotSign,
		Goal:       "Analyze active case sign",
	})
	if err != nil {
		t.Fatalf("hydrateWorkflowStartRequest (active case): %v", err)
	}
	if hydratedActive.TargetAPK != boundAPK || hydratedActive.TargetPath != boundAPK || hydratedActive.CaseID != boundCase.ID {
		t.Fatalf("expected active case backfill, got %+v", hydratedActive)
	}

	// 2. P1 #4: UnbindStaleTarget with empty CaseID must bind defaultScratchpadCaseID and NOT backfill stale APK.
	unboundReq, err := app.hydrateWorkflowStartRequest(workflow.StartRunRequest{
		WorkflowID:        workflow.PresetTrafficProtocolDirect,
		Goal:              "Unbound scratchpad research",
		UnbindStaleTarget: true,
	})
	if err != nil {
		t.Fatalf("hydrateWorkflowStartRequest (unbind): %v", err)
	}
	if unboundReq.CaseID != defaultScratchpadCaseID {
		t.Fatalf("expected defaultScratchpadCaseID=%q when unbinding without case_id, got %q", defaultScratchpadCaseID, unboundReq.CaseID)
	}
	if unboundReq.TargetAPK != "" || unboundReq.TargetPath != "" {
		t.Fatalf("expected empty target when unbinding stale target, got apk=%q path=%q", unboundReq.TargetAPK, unboundReq.TargetPath)
	}

	// 3. P1 #1: resolveSwarmRoleForNode maps emulator and parity-verifier to ai.SwarmRoleAlgo even on custom_agent nodes.
	for _, tc := range []struct {
		name string
		node workflow.WorkflowNode
		want string
	}{
		{
			name: "emulator role on custom_agent",
			node: workflow.WorkflowNode{Kind: workflow.NodeKindCustomAgent, Role: "emulator"},
			want: ai.SwarmRoleAlgo,
		},
		{
			name: "parity-verifier role on custom_agent",
			node: workflow.WorkflowNode{Kind: workflow.NodeKindCustomAgent, Role: "parity-verifier"},
			want: ai.SwarmRoleAlgo,
		},
		{
			name: "parity_verifier role on custom_agent",
			node: workflow.WorkflowNode{Kind: workflow.NodeKindCustomAgent, Role: "parity_verifier"},
			want: ai.SwarmRoleAlgo,
		},
		{
			name: "dynamic-debugger role",
			node: workflow.WorkflowNode{Kind: workflow.NodeKindCustomAgent, Role: "dynamic-debugger"},
			want: ai.SwarmRoleDynamic,
		},
	} {
		if got := resolveSwarmRoleForNode(tc.node); got != tc.want {
			t.Errorf("%s: resolveSwarmRoleForNode(%+v) = %q, want %q", tc.name, tc.node, got, tc.want)
		}
	}

	// 4. P1 #4: CreateFreshCase failure must propagate error cleanly instead of silently falling back to stale active Case.
	if _, err := app.ensureWorkflowManager(); err != nil {
		t.Fatalf("ensureWorkflowManager: %v", err)
	}
	blockingFile := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blockingFile, []byte("block"), 0o600); err != nil {
		t.Fatalf("write blocking file: %v", err)
	}
	app.mu.Lock()
	app.notesMgr = nil
	app.certDir = blockingFile
	app.mu.Unlock()

	if _, err := app.StartWorkflowRun(workflow.StartRunRequest{
		WorkflowID:      workflow.PresetTrafficProtocolDirect,
		Goal:            "Should fail when fresh case cannot be created",
		CreateFreshCase: true,
		FreshCaseName:   "Broken Fresh Case",
	}); err == nil || !strings.Contains(err.Error(), "create fresh case") {
		t.Fatalf("expected StartWorkflowRun to propagate create fresh case error, got err=%v", err)
	}
}

func TestWorkflowGUIPromptNodeDirectLLMRequireKeywordLoopAndREWriteup(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer app.Shutdown(context.Background())

	demoTarget := filepath.Join(t.TempDir(), "sample-sign.apk")
	if err := os.WriteFile(demoTarget, []byte("PK-demo"), 0o600); err != nil {
		t.Fatalf("write demo target: %v", err)
	}

	reCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "Writeup Integration Case",
		TargetAPK:   demoTarget,
		PackageName: "com.demo.sign",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}
	if err := app.SetActiveRECase(reCase.ID); err != nil {
		t.Fatalf("SetActiveRECase: %v", err)
	}
	if _, err := app.UpsertREArtifact(reCase.ID, notes.UpsertArtifactRequest{
		Kind:   notes.ArtifactKindSymbol,
		Label:  "SignEntry",
		Value:  "com.demo.SignHelper.signRequest",
		Module: "re-static",
		Pinned: true,
	}); err != nil {
		t.Fatalf("UpsertREArtifact: %v", err)
	}

	var promptCalls atomic.Int32
	var sawIter1Vars, sawIter2Feedback atomic.Bool
	var sawWriteupMDCall, sawWriteupHTMLCall atomic.Bool

	srvURL := startGUILocalMockServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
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

		var content string
		switch {
		case strings.Contains(sysPrompt, "OUTPUT FORMAT CONTRACT (html_arxiv)"):
			sawWriteupHTMLCall.Store(true)
			content = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Demo Sign arXiv Report</title></head><body><div class="paper"><div class="title">Demo Sign arXiv Report</div><h2>1. Overview</h2><p>Recovered HMAC-SHA256 signing flow for com.demo.sign.</p><pre class="term">SignHelper.signRequest -> HMAC-SHA256</pre></div></body></html>`

		case strings.Contains(sysPrompt, "OUTPUT FORMAT CONTRACT (markdown)"):
			sawWriteupMDCall.Store(true)
			content = "# Demo Sign RE Writeup\n\n## 1. Executive Summary\n\nRecovered `HMAC-SHA256` request signature in `com.demo.SignHelper.signRequest`.\n\n## 2. Artifacts\n\n- Target: `sample-sign.apk`\n"

		default:
			// Direct LLM prompt_node call.
			attempt := promptCalls.Add(1)
			if attempt == 1 {
				if strings.Contains(sysPrompt, "platform=android") &&
					strings.Contains(userPrompt, "Goal=Analyze com.demo.sign writeup") &&
					strings.Contains(userPrompt, "sample-sign.apk") &&
					strings.Contains(userPrompt, "Iter=1") &&
					strings.Contains(userPrompt, "Intent=") {
					sawIter1Vars.Store(true)
				}
				// Intentionally omit VERIFIED_OK so require_keyword triggers loop-back.
				content = "Draft analysis: found SignHelper.signRequest, still checking final salt."
			} else {
				if strings.Contains(userPrompt, "Iter=2") &&
					strings.Contains(userPrompt, "VERIFIED_OK") {
					sawIter2Feedback.Store(true)
				}
				content = "Final analysis confirmed HMAC-SHA256(body + salt_v2). Gate status: VERIFIED_OK."
			}
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "chatcmpl-prompt-writeup-test",
			"model": "mock-prompt-model",
			"choices": []map[string]any{
				{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": content}},
			},
			"usage": map[string]any{"prompt_tokens": 30, "completion_tokens": 25, "total_tokens": 55},
		})
	}))

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "wf-prompt-prof",
		Name:     "Prompt Writeup Mock",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srvURL + "/v1",
		APIKey:   "sk-secret-prompt-test",
		Model:    "mock-prompt-model",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	if err := app.SetActiveAIProfile("wf-prompt-prof"); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}

	def, err := app.SaveWorkflow(workflow.WorkflowDef{
		Name:        "Prompt Gate + RE Writeup Flow",
		Description: "Tests direct_llm prompt_node with require_keyword loop and re_writeup dual format + notes save",
		Category:    "writeup",
		Platforms:   []string{"android"},
		LoopPolicy: workflow.WorkflowLoopPolicy{
			Enabled:        true,
			MaxIterations:  3,
			TargetScore:    0.85,
			ExitCondition:  workflow.ExitCondParityPass,
			FeedbackPrompt: "Re-verify signing salt and emit VERIFIED_OK once confirmed.",
		},
		Nodes: []workflow.WorkflowNode{
			{
				ID:    "gate",
				Kind:  workflow.NodeKindIntentGate,
				Label: "Intent Gate",
				Role:  "coordinator",
				X:     60,
				Y:     140,
			},
			{
				ID:     "prompt_check",
				Kind:   workflow.NodeKindPrompt,
				Label:  "Prompt Pass Gate",
				Role:   "coordinator",
				Prompt: "Goal={{goal}}\nTarget={{target_path}}\nIter={{iteration}}\nUpstream={{prev_summary}}\nArtifacts={{artifacts}}\nFeedback={{feedback}}",
				X:      340,
				Y:      140,
				Config: map[string]any{
					"exec_mode":       "direct_llm",
					"output_format":   "markdown",
					"system_prompt":   "Analyst mode platform={{platform}}",
					"require_keyword": "VERIFIED_OK",
				},
			},
			{
				ID:     "report_out",
				Kind:   workflow.NodeKindREWriteup,
				Label:  "RE Writeup",
				Role:   "coordinator",
				Prompt: "Include explicit signing formula section for {{goal}}.",
				X:      620,
				Y:      140,
				Config: map[string]any{
					"format":           "both",
					"include_evidence": true,
					"save_to_notes":    true,
					"author":           "CAP-Test",
				},
			},
		},
		Edges: []workflow.WorkflowEdge{
			{ID: "e1", Source: "gate", Target: "prompt_check", Kind: workflow.EdgeKindForward},
			{ID: "e2", Source: "prompt_check", Target: "report_out", Kind: workflow.EdgeKindForward},
			{ID: "e3", Source: "prompt_check", Target: "prompt_check", Kind: workflow.EdgeKindLoopBack, Condition: workflow.EdgeCondOnVerifyFail},
		},
	})
	if err != nil {
		t.Fatalf("SaveWorkflow: %v", err)
	}

	started, err := app.StartWorkflowRun(workflow.StartRunRequest{
		WorkflowID: def.ID,
		Goal:       "Analyze com.demo.sign writeup",
		Platform:   "android",
		CaseID:     reCase.ID,
		TargetPath: demoTarget,
	})
	if err != nil {
		t.Fatalf("StartWorkflowRun: %v", err)
	}

	mgr, _ := app.ensureWorkflowManager()
	finalRun, done := mgr.WaitRun(started.ID, 15*time.Second)
	if !done {
		t.Fatal("timed out waiting for prompt_node + re_writeup workflow run")
	}
	if finalRun.Status != workflow.RunStatusCompleted || !finalRun.GoalAchieved {
		raw, _ := json.MarshalIndent(finalRun, "", "  ")
		t.Fatalf("expected completed run with GoalAchieved=true, got %s", string(raw))
	}
	if promptCalls.Load() != 2 {
		t.Fatalf("expected prompt_check executed 2 times (iter 1 fail -> iter 2 pass), got %d", promptCalls.Load())
	}
	if !sawIter1Vars.Load() {
		t.Fatal("expected iteration 1 prompt_node to interpolate goal, target_path, platform, prev_summary, iteration")
	}
	if !sawIter2Feedback.Load() {
		t.Fatal("expected iteration 2 prompt_node to receive loop-back feedback mentioning VERIFIED_OK")
	}
	if len(finalRun.Iterations) != 1 || finalRun.Iterations[0].TriggerNodeID != "prompt_check" || finalRun.Iterations[0].LoopBackToID != "prompt_check" {
		t.Fatalf("expected 1 self-loop iteration on prompt_check, got %+v", finalRun.Iterations)
	}
	if !sawWriteupMDCall.Load() || !sawWriteupHTMLCall.Load() {
		t.Fatalf("expected re_writeup to invoke CAP writeup engine for both md (%v) and html (%v)", sawWriteupMDCall.Load(), sawWriteupHTMLCall.Load())
	}

	reportState := finalRun.NodeStates["report_out"]
	if reportState == nil || reportState.Status != workflow.NodeStatusPassed {
		t.Fatalf("expected report_out passed, got %+v", reportState)
	}
	if len(reportState.Artifacts) != 2 {
		t.Fatalf("expected 2 generated report artifacts (.md + .html), got %v", reportState.Artifacts)
	}
	var mdPath, htmlPath string
	for _, p := range reportState.Artifacts {
		if strings.HasSuffix(p, "writeup_"+finalRun.ID+".md") {
			mdPath = p
		}
		if strings.HasSuffix(p, "writeup_"+finalRun.ID+".html") {
			htmlPath = p
		}
	}
	if mdPath == "" || htmlPath == "" {
		t.Fatalf("expected writeup_<runID>.md and writeup_<runID>.html in artifacts, got %v", reportState.Artifacts)
	}
	mdBytes, err := os.ReadFile(mdPath)
	if err != nil || !strings.Contains(string(mdBytes), "Demo Sign RE Writeup") {
		t.Fatalf("expected readable Markdown writeup at %s, err=%v content=%q", mdPath, err, string(mdBytes))
	}
	htmlBytes, err := os.ReadFile(htmlPath)
	if err != nil || !strings.Contains(strings.ToLower(string(htmlBytes)), "<!doctype html") || !strings.Contains(string(htmlBytes), "<svg") {
		t.Fatalf("expected self-contained arXiv HTML writeup with SVG at %s, err=%v", htmlPath, err)
	}

	// Verify auto-save into Case Notes persisted a Markdown note.
	updatedCase, err := app.GetRECase(reCase.ID)
	if err != nil {
		t.Fatalf("GetRECase: %v", err)
	}
	if len(updatedCase.Notes) == 0 {
		t.Fatalf("expected re_writeup with save_to_notes=true to save a note into case %s", reCase.ID)
	}
	foundWriteupNote := false
	for _, n := range updatedCase.Notes {
		if n.Module == "workflow" && strings.Contains(n.Content, mdPath) && strings.Contains(n.Content, "Demo Sign RE Writeup") {
			foundWriteupNote = true
			break
		}
	}
	if !foundWriteupNote {
		t.Fatalf("expected saved workflow writeup note referencing %s, got notes=%+v", mdPath, updatedCase.Notes)
	}
}

func TestWorkflowGUIREWriteupOfflineDeterministicFallback(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer app.Shutdown(context.Background())

	// Do NOT configure any AI profile -> tests offline deterministic Markdown + arXiv HTML fallback.
	reCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "Offline Writeup Case",
		PackageName: "com.offline.app",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}

	def, err := app.SaveWorkflow(workflow.WorkflowDef{
		Name: "Offline Writeup Flow",
		LoopPolicy: workflow.WorkflowLoopPolicy{
			Enabled:       false,
			MaxIterations: 1,
		},
		Nodes: []workflow.WorkflowNode{
			{ID: "gate", Kind: workflow.NodeKindIntentGate, Label: "Intent Gate", Role: "coordinator", X: 60, Y: 140},
			{
				ID:     "writeup",
				Kind:   workflow.NodeKindREWriteup,
				Label:  "Offline RE Writeup",
				Role:   "coordinator",
				Prompt: "Focus on <script>alert(1)</script> escaping & offline summary.",
				X:      340,
				Y:      140,
				Config: map[string]any{
					"format":           "both",
					"include_evidence": true,
					"save_to_notes":    false,
				},
			},
		},
		Edges: []workflow.WorkflowEdge{
			{ID: "e1", Source: "gate", Target: "writeup", Kind: workflow.EdgeKindForward},
		},
	})
	if err != nil {
		t.Fatalf("SaveWorkflow: %v", err)
	}

	started, err := app.StartWorkflowRun(workflow.StartRunRequest{
		WorkflowID: def.ID,
		Goal:       "Offline writeup smoke test",
		Platform:   "android",
		CaseID:     reCase.ID,
	})
	if err != nil {
		t.Fatalf("StartWorkflowRun: %v", err)
	}

	mgr, _ := app.ensureWorkflowManager()
	finalRun, done := mgr.WaitRun(started.ID, 10*time.Second)
	if !done || finalRun.Status != workflow.RunStatusCompleted {
		t.Fatalf("expected offline writeup workflow completed, done=%v run=%+v", done, finalRun)
	}

	st := finalRun.NodeStates["writeup"]
	if st == nil || st.Status != workflow.NodeStatusPassed || len(st.Artifacts) != 2 {
		t.Fatalf("expected 2 fallback artifacts from offline re_writeup, got %+v", st)
	}
	for _, p := range st.Artifacts {
		raw, rErr := os.ReadFile(p)
		if rErr != nil || len(raw) == 0 {
			t.Fatalf("expected non-empty fallback artifact at %s: err=%v", p, rErr)
		}
		if strings.HasSuffix(p, ".html") {
			s := string(raw)
			if !strings.Contains(s, "<!DOCTYPE html>") || !strings.Contains(s, "<svg") {
				t.Fatalf("expected valid self-contained HTML with inline SVG at %s", p)
			}
			if strings.Contains(s, "<script>alert(1)</script>") {
				t.Fatalf("expected raw script tag escaped in deterministic HTML fallback at %s", p)
			}
		}
	}

	// save_to_notes=false must NOT add notes to the case.
	afterCase, err := app.GetRECase(reCase.ID)
	if err != nil {
		t.Fatalf("GetRECase: %v", err)
	}
	if len(afterCase.Notes) != 0 {
		t.Fatalf("expected 0 notes when save_to_notes=false, got %d", len(afterCase.Notes))
	}
}

func TestWorkflowWriteupMarkdownHandlesNilRun(t *testing.T) {
	md := buildDeterministicWorkflowWriteupMarkdown(nil, nil, "", "", "en")
	if !strings.Contains(md, "workflow run `run`") {
		t.Fatalf("expected fallback run ID in nil-run markdown writeup, got:\n%s", md)
	}
}

func TestWorkflowGUILiveNodeLogsSwarmToolsPromptAndWriteup(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer app.Shutdown(context.Background())

	demoPE := filepath.Join(t.TempDir(), "DemoSigner.exe")
	if err := os.WriteFile(demoPE, []byte("MZ\x90\x00dummy-pe-binary"), 0o600); err != nil {
		t.Fatalf("write demo PE: %v", err)
	}

	reCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "Windows PE Live Log Case",
		PackageName: "demo-signer-win",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}

	// Mock LLM: step 1 of static_re invokes workspace_file tool; step 2 finishes with blackboard finding;
	// direct_llm prompt_node returns PASS_TOKEN; writeup engine returns Markdown.
	var staticStep atomic.Int32
	srvURL := startGUILocalMockServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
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

		role := detectSwarmRoleForGUITest(sysPrompt)
		var content string
		switch {
		case strings.Contains(sysPrompt, "OUTPUT FORMAT CONTRACT (markdown)"):
			content = "# Windows PE Signer Writeup\n\nRecovered WinHTTP signing routine in `DemoSigner.exe`.\n"
		case role == ai.SwarmRoleStatic:
			step := staticStep.Add(1)
			if step == 1 {
				raw, _ := json.Marshal(map[string]any{
					"thought":   "List workspace files before static PE inspection",
					"plan":      "Call workspace_file list",
					"action":    "call_tool",
					"tool":      "workspace_file",
					"tool_args": map[string]any{"action": "list"},
				})
				content = string(raw)
			} else {
				raw, _ := json.Marshal(map[string]any{
					"thought":      "Static PE inspection complete",
					"plan":         "Publish finding to blackboard and finish",
					"action":       "finish",
					"summary":      "Located WinHTTP sign helper in DemoSigner.exe",
					"key_findings": []string{"DemoSigner.exe uses WinHTTP HMAC-SHA256"},
					"verdict":      "confirmed",
					"confidence":   0.94,
					"blackboard": []map[string]any{
						{
							"kind":     "symbol",
							"title":    "WinHTTPSign",
							"value":    "0x140004200",
							"evidence": "PE export table",
							"verified": true,
						},
					},
				})
				content = string(raw)
			}
		default:
			content = "Summary of DemoSigner.exe WinHTTP signing. Gate token: PASS_TOKEN."
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "chatcmpl-live-logs",
			"model": "mock-log-model",
			"choices": []map[string]any{
				{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": content}},
			},
			"usage": map[string]any{"prompt_tokens": 25, "completion_tokens": 20, "total_tokens": 45},
		})
	}))

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "wf-log-prof",
		Name:     "Workflow Live Logs Mock",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srvURL + "/v1",
		APIKey:   "sk-live-log-secret",
		Model:    "mock-log-model",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	if err := app.SetActiveAIProfile("wf-log-prof"); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}

	def, err := app.SaveWorkflow(workflow.WorkflowDef{
		Name:        "Full Live Logs Pipeline",
		Description: "Exercises intent_gate, acquire_pkg, intel_search, static_re (with tool call), prompt_node, and re_writeup logs",
		Category:    "desktop",
		Platforms:   []string{"windows", "desktop"},
		LoopPolicy: workflow.WorkflowLoopPolicy{
			Enabled:       true,
			MaxIterations: 50,
		},
		Nodes: []workflow.WorkflowNode{
			{ID: "gate", Kind: workflow.NodeKindIntentGate, Label: "Intent Gate", Role: "coordinator", X: 60, Y: 140},
			{ID: "pkg", Kind: workflow.NodeKindAcquirePkg, Label: "Acquire PE", Role: ai.SwarmRoleStatic, X: 340, Y: 140},
			{ID: "intel", Kind: workflow.NodeKindIntelSearch, Label: "Intel Scout", Role: ai.SwarmRoleStatic, AllowIntel: false, X: 620, Y: 140},
			{ID: "static", Kind: workflow.NodeKindStaticRE, Label: "Static PE", Role: ai.SwarmRoleStatic, X: 900, Y: 140},
			{
				ID:     "prompt",
				Kind:   workflow.NodeKindPrompt,
				Label:  "Prompt Check",
				Role:   "coordinator",
				Prompt: "Summarize {{goal}} on {{platform}} ({{target_path}})",
				X:      1180,
				Y:      140,
				Config: map[string]any{
					"exec_mode":       "direct_llm",
					"output_format":   "markdown",
					"require_keyword": "PASS_TOKEN",
				},
			},
			{
				ID:     "writeup",
				Kind:   workflow.NodeKindREWriteup,
				Label:  "RE Writeup",
				Role:   "coordinator",
				Prompt: "Produce Windows PE writeup.",
				X:      1460,
				Y:      140,
				Config: map[string]any{
					"format":           "markdown",
					"include_evidence": true,
					"save_to_notes":    true,
				},
			},
		},
		Edges: []workflow.WorkflowEdge{
			{ID: "e1", Source: "gate", Target: "pkg", Kind: workflow.EdgeKindForward},
			{ID: "e2", Source: "pkg", Target: "intel", Kind: workflow.EdgeKindForward},
			{ID: "e3", Source: "intel", Target: "static", Kind: workflow.EdgeKindForward},
			{ID: "e4", Source: "static", Target: "prompt", Kind: workflow.EdgeKindForward},
			{ID: "e5", Source: "prompt", Target: "writeup", Kind: workflow.EdgeKindForward},
		},
	})
	if err != nil {
		t.Fatalf("SaveWorkflow: %v", err)
	}

	started, err := app.StartWorkflowRun(workflow.StartRunRequest{
		WorkflowID:    def.ID,
		Goal:          "分析 DemoSigner.exe 登录签名",
		CaseID:        reCase.ID,
		TargetPath:    demoPE,
		MaxIterations: 99, // clamped to 50
	})
	if err != nil {
		t.Fatalf("StartWorkflowRun: %v", err)
	}
	if started.MaxIterations != workflow.MaxAllowedIterations {
		t.Fatalf("started.MaxIterations = %d, want %d", started.MaxIterations, workflow.MaxAllowedIterations)
	}
	if started.Platform != "windows" {
		t.Fatalf("expected auto-inferred run.Platform=windows from DemoSigner.exe, got %q", started.Platform)
	}

	mgr, _ := app.ensureWorkflowManager()
	finalRun, done := mgr.WaitRun(started.ID, 15*time.Second)
	if !done || finalRun.Status != workflow.RunStatusCompleted {
		raw, _ := json.MarshalIndent(finalRun, "", "  ")
		t.Fatalf("expected completed run, done=%v run=%s", done, string(raw))
	}

	hasLog := func(nodeID, wantLevel, wantSourcePrefix, wantSubstr string) bool {
		st := finalRun.NodeStates[nodeID]
		if st == nil {
			return false
		}
		for _, entry := range st.Logs {
			if wantLevel != "" && entry.Level != wantLevel {
				continue
			}
			if wantSourcePrefix != "" && !strings.HasPrefix(entry.Source, wantSourcePrefix) {
				continue
			}
			if wantSubstr != "" && !strings.Contains(entry.Message, wantSubstr) {
				continue
			}
			return true
		}
		return false
	}

	// Verify EVERY executed node captured real structured logs.
	if !hasLog("gate", workflow.LogLevelInfo, "preflight", "detected_platform=windows") {
		t.Errorf("gate missing preflight detected_platform log: %+v", finalRun.NodeStates["gate"].Logs)
	}
	if !hasLog("pkg", workflow.LogLevelOK, "pkg", "[PE]") {
		t.Errorf("pkg missing PE inspection log: %+v", finalRun.NodeStates["pkg"].Logs)
	}
	if !hasLog("intel", workflow.LogLevelInfo, "intel", "skipped") {
		t.Errorf("intel missing policy skip log: %+v", finalRun.NodeStates["intel"].Logs)
	}
	if !hasLog("static", workflow.LogLevelThought, "swarm", "") {
		t.Errorf("static missing swarm thought log: %+v", finalRun.NodeStates["static"].Logs)
	}
	if !hasLog("static", workflow.LogLevelTool, "tool:workspace_file", "workspace_file") {
		t.Errorf("static missing tool:workspace_file live log: %+v", finalRun.NodeStates["static"].Logs)
	}
	if !hasLog("static", workflow.LogLevelOK, "swarm", "WinHTTPSign") {
		t.Errorf("static missing verified blackboard log: %+v", finalRun.NodeStates["static"].Logs)
	}
	if !hasLog("prompt", workflow.LogLevelInfo, "llm", "Rendered prompt preview") ||
		!hasLog("prompt", workflow.LogLevelOK, "llm", "PASS_TOKEN") {
		t.Errorf("prompt missing rendered preview or pass-gate log: %+v", finalRun.NodeStates["prompt"].Logs)
	}
	if !hasLog("writeup", workflow.LogLevelOK, "writeup", "Saved Markdown artifact") ||
		!hasLog("writeup", workflow.LogLevelOK, "writeup", "Saved writeup to Case Notes") {
		t.Errorf("writeup missing artifact or Case Notes log: %+v", finalRun.NodeStates["writeup"].Logs)
	}

	// Verify logs persist on disk and return via GetWorkflowRun.
	persisted, err := app.GetWorkflowRun(finalRun.ID)
	if err != nil {
		t.Fatalf("GetWorkflowRun: %v", err)
	}
	if len(persisted.NodeStates["static"].Logs) == 0 || len(persisted.NodeStates["writeup"].Logs) == 0 {
		t.Fatalf("expected persisted logs on static and writeup nodes")
	}

	// Verify RecommendWorkflowsForIntent supports TargetPath extension detection.
	recs, err := app.RecommendWorkflowsForIntent(workflow.RecommendRequest{
		IntentKind: "analyze_existing",
		Goal:       "还原登录签名",
		TargetPath: demoPE,
	})
	if err != nil || len(recs) == 0 {
		t.Fatalf("RecommendWorkflowsForIntent(exe): err=%v recs=%+v", err, recs)
	}
	if recs[0].WorkflowID != workflow.PresetDesktopPEASAR && recs[0].WorkflowID != def.ID {
		t.Fatalf("expected desktop workflow top for .exe target_path, got %+v", recs[0])
	}
}
