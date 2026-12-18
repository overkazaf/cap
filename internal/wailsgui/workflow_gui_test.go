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

	// 1. ListWorkflows returns all 6 built-in presets.
	list, err := app.ListWorkflows()
	if err != nil {
		t.Fatalf("ListWorkflows: %v", err)
	}
	if len(list) != 6 {
		t.Fatalf("expected 6 built-in presets, got %d", len(list))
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
