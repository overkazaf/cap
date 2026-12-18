package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode"
)

func containsGraphicalEmoji(s string) bool {
	for _, r := range s {
		switch {
		case r >= 0x1F300 && r <= 0x1FAFF:
			return true
		case r >= 0x2600 && r <= 0x27BF:
			return true
		case r == 0xFE0F || r == 0x200D:
			return true
		case unicode.Is(unicode.So, r) && r > 0x2000:
			return true
		}
	}
	return false
}

func TestBuiltinPresetsValidationAndLayout(t *testing.T) {
	presets := BuiltinPresets()
	if len(presets) != 7 {
		t.Fatalf("expected 7 built-in presets, got %d", len(presets))
	}

	expectedIDs := map[string]int{
		PresetAndroidOneShotSign:    3,
		PresetAndroidHardenedHybrid: 4,
		PresetDesktopPEASAR:         3,
		PresetIOSMachOProtocol:      3,
		PresetMiniAppWXAPKG:         3,
		PresetTrafficProtocolDirect: 3,
		PresetFullREWriteup:         3,
	}

	seenIDs := make(map[string]bool)
	for _, p := range presets {
		if seenIDs[p.ID] {
			t.Fatalf("duplicate preset ID %q", p.ID)
		}
		seenIDs[p.ID] = true

		wantMaxIter, ok := expectedIDs[p.ID]
		if !ok {
			t.Fatalf("unexpected preset ID %q", p.ID)
		}
		if !p.Builtin {
			t.Errorf("preset %q must have Builtin=true", p.ID)
		}
		if !p.LoopPolicy.Enabled || p.LoopPolicy.MaxIterations != wantMaxIter {
			t.Errorf("preset %q loop policy = %+v, want enabled with max_iterations=%d", p.ID, p.LoopPolicy, wantMaxIter)
		}
		if err := ValidateWorkflow(&p); err != nil {
			t.Errorf("preset %q failed ValidateWorkflow: %v", p.ID, err)
		}

		// Verify horizontal non-overlapping layout and zero emojis.
		if containsGraphicalEmoji(p.Name) || containsGraphicalEmoji(p.Description) || containsGraphicalEmoji(p.LoopPolicy.FeedbackPrompt) {
			t.Errorf("preset %q contains forbidden emoji/pictograph symbol", p.ID)
		}
		prevX := -1.0
		for _, n := range p.Nodes {
			if n.X <= prevX {
				t.Errorf("preset %q node %q has non-increasing X=%.1f (prev=%.1f)", p.ID, n.ID, n.X, prevX)
			}
			prevX = n.X
			if containsGraphicalEmoji(n.Label) || containsGraphicalEmoji(n.Prompt) {
				t.Errorf("preset %q node %q contains forbidden emoji/pictograph", p.ID, n.ID)
			}
		}

		loopBackCount := 0
		for _, e := range p.Edges {
			if containsGraphicalEmoji(e.Label) {
				t.Errorf("preset %q edge %q contains forbidden emoji/pictograph", p.ID, e.ID)
			}
			if e.Kind == EdgeKindLoopBack {
				loopBackCount++
			}
		}
		if loopBackCount == 0 {
			t.Errorf("preset %q must have at least one loop_back edge", p.ID)
		}

		// Verify JSON snake_case round-trip.
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatalf("marshal preset %q: %v", p.ID, err)
		}
		if !strings.Contains(string(raw), `"loop_policy"`) || !strings.Contains(string(raw), `"max_iterations"`) || !strings.Contains(string(raw), `"allow_intel"`) {
			t.Errorf("preset %q JSON missing expected snake_case keys: %s", p.ID, string(raw))
		}
		var decoded WorkflowDef
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("unmarshal preset %q: %v", p.ID, err)
		}
		if decoded.ID != p.ID || len(decoded.Nodes) != len(p.Nodes) || len(decoded.Edges) != len(p.Edges) {
			t.Errorf("preset %q JSON round-trip mismatch", p.ID)
		}
	}
}

func TestValidateWorkflowRejectsInvalidInputsAndClampsLoopPolicy(t *testing.T) {
	base := func() WorkflowDef {
		return WorkflowDef{
			ID:   "wf-custom-valid",
			Name: "Valid Flow",
			LoopPolicy: WorkflowLoopPolicy{
				Enabled:       true,
				MaxIterations: 3,
			},
			Nodes: []WorkflowNode{
				{ID: "n1", Kind: NodeKindIntentGate, Label: "Gate"},
				{ID: "n2", Kind: NodeKindVerifyParity, Label: "Verify"},
			},
			Edges: []WorkflowEdge{
				{ID: "e1", Source: "n1", Target: "n2", Kind: EdgeKindForward},
			},
		}
	}

	// Valid MaxIterations = 50 (MaxAllowedIterations) is accepted without clamping down.
	if MaxAllowedIterations != 50 || MaxLoopIterations != 50 {
		t.Fatalf("expected MaxAllowedIterations == MaxLoopIterations == 50, got %d / %d", MaxAllowedIterations, MaxLoopIterations)
	}
	d := base()
	d.LoopPolicy.MaxIterations = 50
	if err := ValidateWorkflow(&d); err != nil {
		t.Fatalf("expected MaxIterations=50 to be valid, got %v", err)
	}
	if d.LoopPolicy.MaxIterations != 50 {
		t.Fatalf("expected MaxIterations=50 preserved, got %d", d.LoopPolicy.MaxIterations)
	}

	// MaxIterations = 51 exceeds MaxAllowedIterations (50) and must be rejected.
	dOver := base()
	dOver.LoopPolicy.MaxIterations = 51
	if err := ValidateWorkflow(&dOver); err == nil {
		t.Fatalf("expected MaxIterations=51 to be rejected by ValidateWorkflow")
	}

	// Clamp negative MaxIterations to 1.
	d = base()
	d.LoopPolicy.MaxIterations = -3
	if err := ValidateWorkflow(&d); err != nil {
		t.Fatalf("expected valid def, got %v", err)
	}
	if d.LoopPolicy.MaxIterations != MinLoopIterations {
		t.Fatalf("expected MaxIterations clamped to %d, got %d", MinLoopIterations, d.LoopPolicy.MaxIterations)
	}

	cases := []struct {
		name   string
		mutate func(*WorkflowDef)
	}{
		{"empty name", func(w *WorkflowDef) { w.Name = "   " }},
		{"zero nodes", func(w *WorkflowDef) { w.Nodes = nil; w.Edges = nil }},
		{"too many nodes", func(w *WorkflowDef) {
			w.Nodes = make([]WorkflowNode, 21)
			for i := range w.Nodes {
				w.Nodes[i] = WorkflowNode{ID: "n" + string(rune('a'+i)), Kind: NodeKindStaticRE, Label: "Step"}
			}
			w.Edges = nil
		}},
		{"duplicate node ID", func(w *WorkflowDef) {
			w.Nodes[1].ID = "n1"
		}},
		{"invalid node kind", func(w *WorkflowDef) {
			w.Nodes[0].Kind = "bogus_kind"
		}},
		{"dangling edge source", func(w *WorkflowDef) {
			w.Edges[0].Source = "missing"
		}},
		{"dangling edge target", func(w *WorkflowDef) {
			w.Edges[0].Target = "missing"
		}},
		{"forward self-edge", func(w *WorkflowDef) {
			w.Edges[0].Target = w.Edges[0].Source
		}},
		{"path traversal workflow id", func(w *WorkflowDef) {
			w.ID = "../escape"
		}},
		{"slash workflow id", func(w *WorkflowDef) {
			w.ID = "sub/dir"
		}},
		{"invalid edge kind", func(w *WorkflowDef) {
			w.Edges[0].Kind = "sideways"
		}},
		{"invalid edge condition", func(w *WorkflowDef) {
			w.Edges[0].Condition = "when_moon_full"
		}},
		{"invalid exit condition", func(w *WorkflowDef) {
			w.LoopPolicy.ExitCondition = "unknown_exit"
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := base()
			tc.mutate(&w)
			if err := ValidateWorkflow(&w); err == nil {
				t.Fatalf("expected ValidateWorkflow to reject case %q", tc.name)
			}
		})
	}
}

func TestStoreCustomCRUDClonePersistenceAndOrphanRecovery(t *testing.T) {
	dir := t.TempDir()
	st, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	if got := len(st.ListDefs()); got != 7 {
		t.Fatalf("expected 7 initial builtin defs, got %d", got)
	}

	// 1. Deleting a builtin is rejected cleanly.
	if err := st.DeleteDef(PresetAndroidOneShotSign); err == nil {
		t.Fatal("expected deleting builtin preset to return an error")
	}
	if err := st.DeleteDef("../evil"); err == nil {
		t.Fatal("expected deleting path-traversal ID to return an error")
	}

	// 2. Clone a builtin preset into a custom workflow.
	cloned, err := st.CloneDef(PresetAndroidHardenedHybrid, "Custom VMP Flow")
	if err != nil {
		t.Fatalf("CloneDef: %v", err)
	}
	if cloned.Builtin || cloned.ID == PresetAndroidHardenedHybrid || cloned.Name != "Custom VMP Flow" {
		t.Fatalf("unexpected cloned def: %+v", cloned)
	}
	defFile := filepath.Join(dir, "workflows", "defs", cloned.ID+".json")
	if _, statErr := os.Stat(defFile); statErr != nil {
		t.Fatalf("expected custom def JSON on disk at %s: %v", defFile, statErr)
	}

	// 3. Edit and save the custom workflow -> version bumps cleanly.
	cloned.Description = "Updated custom description"
	saved, err := st.SaveDef(*cloned)
	if err != nil {
		t.Fatalf("SaveDef update: %v", err)
	}
	if saved.Version != 2 || saved.CreatedAt != cloned.CreatedAt {
		t.Fatalf("expected version 2 with preserved CreatedAt, got v=%d created=%q", saved.Version, saved.CreatedAt)
	}

	// 4. Editing a builtin via SaveDef creates an override copy and leaves builtin intact.
	builtinDef, err := st.GetDef(PresetDesktopPEASAR)
	if err != nil {
		t.Fatalf("GetDef builtin: %v", err)
	}
	builtinDef.Name = "My Desktop Override"
	overrideCopy, err := st.SaveDef(*builtinDef)
	if err != nil {
		t.Fatalf("SaveDef builtin override: %v", err)
	}
	if overrideCopy.ID == PresetDesktopPEASAR || overrideCopy.Builtin {
		t.Fatalf("expected override copy to have custom non-builtin ID, got %+v", overrideCopy)
	}
	stillBuiltin, err := st.GetDef(PresetDesktopPEASAR)
	if err != nil || !stillBuiltin.Builtin || stillBuiltin.Name == "My Desktop Override" {
		t.Fatalf("expected original builtin to remain immutable, got %+v err=%v", stillBuiltin, err)
	}

	// 5. Persist orphaned running & looping runs and verify reload normalizes them to cancelled.
	orphanRunning := &WorkflowRun{
		ID:         "wfr-orphan-running",
		WorkflowID: PresetAndroidOneShotSign,
		Status:     RunStatusRunning,
		NodeStates: map[string]*WorkflowNodeRunState{
			"static_re": {NodeID: "static_re", Status: NodeStatusRunning, Iteration: 1, Artifacts: []string{}},
		},
		Iterations: []WorkflowIterationLog{},
		StartedAt:  "2026-01-01T00:00:00Z",
		UpdatedAt:  "2026-01-01T00:00:05Z",
	}
	orphanLooping := &WorkflowRun{
		ID:         "wfr-orphan-looping",
		WorkflowID: PresetAndroidOneShotSign,
		Status:     RunStatusLooping,
		NodeStates: map[string]*WorkflowNodeRunState{
			"verify_parity": {NodeID: "verify_parity", Status: NodeStatusLooping, Iteration: 2, Artifacts: []string{}},
		},
		Iterations: []WorkflowIterationLog{},
		StartedAt:  "2026-01-01T00:01:00Z",
		UpdatedAt:  "2026-01-01T00:01:05Z",
	}
	if err := st.SaveRun(orphanRunning); err != nil {
		t.Fatalf("SaveRun orphanRunning: %v", err)
	}
	if err := st.SaveRun(orphanLooping); err != nil {
		t.Fatalf("SaveRun orphanLooping: %v", err)
	}

	// Reload store from disk.
	reloaded, err := NewStore(dir)
	if err != nil {
		t.Fatalf("reload NewStore: %v", err)
	}
	if got := len(reloaded.ListDefs()); got != 9 { // 7 builtins + 2 custom
		t.Fatalf("expected 9 defs after reload, got %d", got)
	}
	gotRun1, err := reloaded.GetRun("wfr-orphan-running")
	if err != nil || gotRun1.Status != RunStatusCancelled {
		t.Fatalf("expected orphanRunning normalized to cancelled, got %+v err=%v", gotRun1, err)
	}
	if gotRun1.NodeStates["static_re"].Status != NodeStatusSkipped {
		t.Fatalf("expected orphan running node normalized to skipped, got %q", gotRun1.NodeStates["static_re"].Status)
	}
	gotRun2, err := reloaded.GetRun("wfr-orphan-looping")
	if err != nil || gotRun2.Status != RunStatusCancelled {
		t.Fatalf("expected orphanLooping normalized to cancelled, got %+v err=%v", gotRun2, err)
	}

	// 6. Delete custom workflow removes JSON file.
	if err := reloaded.DeleteDef(cloned.ID); err != nil {
		t.Fatalf("DeleteDef custom: %v", err)
	}
	if _, statErr := os.Stat(defFile); !os.IsNotExist(statErr) {
		t.Fatalf("expected deleted custom workflow JSON removed from disk")
	}
}

func TestRouterAccuracyAcrossAllSixDomains(t *testing.T) {
	defs := BuiltinPresets()

	tests := []struct {
		name         string
		intentKind   string
		platform     string
		goal         string
		hasHardening bool
		wantTopID    string
	}{
		{
			name:       "android default oneshot sign",
			intentKind: "analyze_existing",
			platform:   "android",
			goal:       "Reverse the request sign parameter in this Android APK",
			wantTopID:  PresetAndroidOneShotSign,
		},
		{
			name:         "android hardened flag",
			intentKind:   "analyze_existing",
			platform:     "android",
			goal:         "Restore libsign.so algorithm",
			hasHardening: true,
			wantTopID:    PresetAndroidHardenedHybrid,
		},
		{
			name:       "android hardened keywords zh+en",
			intentKind: "analyze_existing",
			platform:   "android",
			goal:       "这个APK有VMP加固和OLLVM混淆，请用Frida hook和Unidbg还原签名",
			wantTopID:  PresetAndroidHardenedHybrid,
		},
		{
			name:       "desktop electron asar & exe",
			intentKind: "analyze_existing",
			platform:   "windows",
			goal:       "Analyze Electron app.asar and Windows PE exe signing routine",
			wantTopID:  PresetDesktopPEASAR,
		},
		{
			name:       "desktop macos cue without platform",
			intentKind: "analyze_existing",
			platform:   "",
			goal:       "Inspect macOS desktop client Electron ASAR bundle crypto",
			wantTopID:  PresetDesktopPEASAR,
		},
		{
			name:       "ios ipa mach-o",
			intentKind: "analyze_existing",
			platform:   "ios",
			goal:       "Reverse iOS IPA Mach-O ObjC signing protocol",
			wantTopID:  PresetIOSMachOProtocol,
		},
		{
			name:       "miniapp wxapkg",
			intentKind: "analyze_existing",
			platform:   "miniapp",
			goal:       "解包微信小程序wxapkg并还原JS签名算法",
			wantTopID:  PresetMiniAppWXAPKG,
		},
		{
			name:       "traffic and screenshot without binary",
			intentKind: "research_only",
			platform:   "",
			goal:       "没有安装包，只有抓包HAR流量和截图，帮我直接还原接口签名",
			wantTopID:  PresetTrafficProtocolDirect,
		},
		{
			name:       "short token boundary avoids false pe match",
			intentKind: "analyze_existing",
			platform:   "android",
			goal:       "Open type-safe API sign helper in Android APK",
			wantTopID:  PresetAndroidOneShotSign,
		},
		{
			name:       "empty cues default to android oneshot",
			intentKind: "",
			platform:   "",
			goal:       "",
			wantTopID:  PresetAndroidOneShotSign,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			recs := RecommendWorkflows(defs, tc.intentKind, tc.platform, tc.goal, tc.hasHardening)
			if len(recs) != len(defs) {
				t.Fatalf("expected %d recommendations, got %d", len(defs), len(recs))
			}
			if recs[0].WorkflowID != tc.wantTopID {
				t.Fatalf("top recommendation = %s (score=%d, reason=%q), want %s; all=%+v",
					recs[0].WorkflowID, recs[0].Score, recs[0].Reason, tc.wantTopID, recs)
			}
			if !recs[0].LoopCapable {
				t.Errorf("expected preset %s to be LoopCapable=true", recs[0].WorkflowID)
			}
		})
	}

	// Custom workflow with matching keywords surfaces to top.
	custom := BuiltinPresets()[0].Clone()
	custom.ID = "wf-custom-cloudmusic"
	custom.Name = "NetEase CloudMusic EAPI Sign"
	custom.Description = "Specialized workflow for CloudMusic EAPI AES-ECB signing"
	custom.Builtin = false
	withCustom := append(defs, custom)
	recs := RecommendWorkflows(withCustom, "analyze_existing", "android", "Reverse NetEase CloudMusic EAPI sign", false)
	if recs[0].WorkflowID != "wf-custom-cloudmusic" {
		t.Fatalf("expected custom matching workflow first, got %s (score=%d) vs custom", recs[0].WorkflowID, recs[0].Score)
	}
}

func TestRunnerMultiIterationSelfLoopConvergence(t *testing.T) {
	dir := t.TempDir()

	var evMu sync.Mutex
	var events []WorkflowRunEvent
	emit := func(ev WorkflowRunEvent) {
		evMu.Lock()
		events = append(events, ev)
		evMu.Unlock()
	}

	var execMu sync.Mutex
	var execTrace []string
	var staticDirectives []string

	executor := NodeExecutorFunc(func(ctx context.Context, run *WorkflowRun, node WorkflowNode, iteration int, feedbackDirective string) (NodeExecOutcome, error) {
		execMu.Lock()
		execTrace = append(execTrace, node.ID+"#"+string(rune('0'+iteration)))
		if node.ID == "static_re" {
			staticDirectives = append(staticDirectives, feedbackDirective)
		}
		execMu.Unlock()

		switch node.ID {
		case "intent_gate":
			return NodeExecOutcome{Passed: true, Summary: "Target APK validated", Confidence: 0.95}, nil
		case "intel_search":
			return NodeExecOutcome{Passed: true, Summary: "Found 2 GitHub leads", EvidenceCount: 2, Artifacts: []string{"https://example.com/lead"}}, nil
		case "static_re":
			if iteration == 1 {
				return NodeExecOutcome{
					Passed:        true,
					Summary:       "Initial JADX scan complete",
					EvidenceCount: 3,
					Artifacts:     []string{"static/SignV1.java"},
					SwarmLaneID:   "static-analyst",
					SessionID:     "swm-test-1",
				}, nil
			}
			return NodeExecOutcome{
				Passed:        true,
				Summary:       "Found hidden salt suffix v2 in libsign.so",
				EvidenceCount: 5,
				Artifacts:     []string{"static/libsign_salt_v2.txt"},
				SwarmLaneID:   "static-analyst",
				SessionID:     "swm-test-1",
			}, nil
		case "restore_algo":
			return NodeExecOutcome{
				Passed:        true,
				Summary:       "Generated clean-room signer",
				EvidenceCount: 2,
				Artifacts:     []string{"workspace/signer.py"},
				SwarmLaneID:   "algo-restorer",
			}, nil
		case "verify_parity":
			if iteration == 1 {
				return NodeExecOutcome{
					Passed:        false,
					GoalAchieved:  false,
					Confidence:    0.35,
					Summary:       "Parity mismatch on sample #1",
					Error:         "digest mismatch at byte 0",
					Reflection:    "Missing hidden salt suffix v2 from native JNI helper",
					EvidenceCount: 1,
					SwarmLaneID:   "algo-restorer",
				}, nil
			}
			return NodeExecOutcome{
				Passed:        true,
				GoalAchieved:  true,
				Confidence:    0.99,
				Summary:       "100% byte-for-byte parity verified",
				EvidenceCount: 4,
				Artifacts:     []string{"workspace/parity_pass.json"},
				SwarmLaneID:   "algo-restorer",
			}, nil
		case "publish_gateway":
			return NodeExecOutcome{
				Passed:       true,
				GoalAchieved: true,
				Summary:      "Published /gw/sign route",
				Artifacts:    []string{"deploy/docker-compose.yml"},
				SwarmLaneID:  "service-deployer",
			}, nil
		default:
			return NodeExecOutcome{Passed: true}, nil
		}
	})

	mgr, err := NewManager(dir, executor, emit)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Shutdown()

	started, err := mgr.StartRun(context.Background(), StartRunRequest{
		WorkflowID: PresetAndroidOneShotSign,
		Goal:       "Restore Android sign algorithm",
		Platform:   "android",
		CaseID:     "case-loop-1",
	})
	if err != nil {
		t.Fatalf("StartRun: %v", err)
	}

	finalRun, done := mgr.WaitRun(started.ID, 5*time.Second)
	if !done {
		t.Fatal("timed out waiting for self-looping workflow run")
	}

	if finalRun.Status != RunStatusCompleted {
		t.Fatalf("expected status=%s, got %s", RunStatusCompleted, finalRun.Status)
	}
	if !finalRun.GoalAchieved {
		t.Fatal("expected GoalAchieved=true after iteration 2 convergence")
	}
	if finalRun.CurrentIteration != 2 {
		t.Fatalf("expected CurrentIteration=2, got %d", finalRun.CurrentIteration)
	}
	if finalRun.SessionID != "swm-test-1" {
		t.Fatalf("expected SessionID propagated, got %q", finalRun.SessionID)
	}
	if len(finalRun.Iterations) != 1 {
		t.Fatalf("expected 1 iteration log entry, got %d", len(finalRun.Iterations))
	}
	iterLog := finalRun.Iterations[0]
	if iterLog.Iteration != 1 || iterLog.TriggerNodeID != "verify_parity" || iterLog.LoopBackToID != "static_re" {
		t.Fatalf("unexpected iteration log: %+v", iterLog)
	}
	if !strings.Contains(iterLog.FailureSummary, "Missing hidden salt suffix v2") {
		t.Fatalf("expected FailureSummary to include reflection, got %q", iterLog.FailureSummary)
	}
	if !strings.Contains(iterLog.NextDirective, "static/SignV1.java") || !strings.Contains(iterLog.NextDirective, "Parity verification failed") {
		t.Fatalf("expected NextDirective to include prior artifacts and policy guidance, got %q", iterLog.NextDirective)
	}

	// Verify intent_gate and intel_search ran once, while static_re..verify_parity ran twice, and publish_gateway ran once after convergence.
	wantTrace := []string{
		"intent_gate#1",
		"intel_search#1",
		"static_re#1",
		"restore_algo#1",
		"verify_parity#1",
		"static_re#2",
		"restore_algo#2",
		"verify_parity#2",
		"publish_gateway#2",
	}
	if strings.Join(execTrace, ",") != strings.Join(wantTrace, ",") {
		t.Fatalf("execution trace mismatch:\ngot:  %v\nwant: %v", execTrace, wantTrace)
	}
	if len(staticDirectives) != 2 || staticDirectives[0] != "" || !strings.Contains(staticDirectives[1], "Missing hidden salt suffix v2") {
		t.Fatalf("expected iteration 2 static_re directive to carry iteration 1 reflection, got %#v", staticDirectives)
	}

	// Verify event stream includes run_started, iteration_loop, run_completed.
	evMu.Lock()
	var seenStart, seenLoop, seenComplete bool
	for _, ev := range events {
		switch ev.Type {
		case EventRunStarted:
			seenStart = true
		case EventIterationLoop:
			seenLoop = true
		case EventRunCompleted:
			seenComplete = true
		}
	}
	evMu.Unlock()
	if !seenStart || !seenLoop || !seenComplete {
		t.Fatalf("missing expected lifecycle events: start=%v loop=%v complete=%v", seenStart, seenLoop, seenComplete)
	}

	// Verify persisted on disk.
	persisted, err := mgr.Store().GetRun(finalRun.ID)
	if err != nil || persisted.Status != RunStatusCompleted || !persisted.GoalAchieved {
		t.Fatalf("persisted run mismatch: %+v err=%v", persisted, err)
	}
}

func TestRunnerMaxIterationsExhaustion(t *testing.T) {
	dir := t.TempDir()
	var verifyCalls atomic.Int32
	var publishCalls atomic.Int32

	executor := NodeExecutorFunc(func(ctx context.Context, run *WorkflowRun, node WorkflowNode, iteration int, feedbackDirective string) (NodeExecOutcome, error) {
		switch node.ID {
		case "verify_parity":
			verifyCalls.Add(1)
			return NodeExecOutcome{
				Passed:       false,
				GoalAchieved: false,
				Error:        "persistent parity mismatch",
				Reflection:   "still diverging",
			}, nil
		case "publish_gateway":
			publishCalls.Add(1)
			return NodeExecOutcome{Passed: true}, nil
		default:
			return NodeExecOutcome{Passed: true, Summary: "ok"}, nil
		}
	})

	mgr, err := NewManager(dir, executor, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Shutdown()

	started, err := mgr.StartRun(context.Background(), StartRunRequest{
		WorkflowID:    PresetAndroidOneShotSign,
		Goal:          "Test max iteration cap",
		MaxIterations: 3,
	})
	if err != nil {
		t.Fatalf("StartRun: %v", err)
	}

	finalRun, done := mgr.WaitRun(started.ID, 5*time.Second)
	if !done {
		t.Fatal("timed out waiting for exhausted workflow run")
	}
	if finalRun.Status != RunStatusFailed {
		t.Fatalf("expected status=%s, got %s", RunStatusFailed, finalRun.Status)
	}
	if finalRun.GoalAchieved {
		t.Fatal("expected GoalAchieved=false when max iterations exhausted")
	}
	if verifyCalls.Load() != 3 {
		t.Fatalf("expected verify_parity called 3 times, got %d", verifyCalls.Load())
	}
	if publishCalls.Load() != 0 {
		t.Fatalf("expected publish_gateway skipped on failure, called %d times", publishCalls.Load())
	}
	if len(finalRun.Iterations) != 2 {
		t.Fatalf("expected 2 loop-back logs for 3 total iterations, got %d", len(finalRun.Iterations))
	}
	if finalRun.NodeStates["publish_gateway"].Status != NodeStatusSkipped {
		t.Fatalf("expected publish_gateway status=skipped, got %q", finalRun.NodeStates["publish_gateway"].Status)
	}
}

func TestRunnerCancellation(t *testing.T) {
	dir := t.TempDir()
	entered := make(chan struct{})

	executor := NodeExecutorFunc(func(ctx context.Context, run *WorkflowRun, node WorkflowNode, iteration int, feedbackDirective string) (NodeExecOutcome, error) {
		if node.ID == "intel_search" {
			close(entered)
			<-ctx.Done()
			return NodeExecOutcome{Passed: false, Error: ctx.Err().Error()}, ctx.Err()
		}
		return NodeExecOutcome{Passed: true, Summary: "ok"}, nil
	})

	var cancelEventSeen atomic.Bool
	mgr, err := NewManager(dir, executor, func(ev WorkflowRunEvent) {
		if ev.Type == EventRunCancelled {
			cancelEventSeen.Store(true)
		}
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Shutdown()

	started, err := mgr.StartRun(context.Background(), StartRunRequest{
		WorkflowID: PresetAndroidOneShotSign,
		Goal:       "Test cancellation",
	})
	if err != nil {
		t.Fatalf("StartRun: %v", err)
	}

	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for node to start")
	}

	if !mgr.CancelRun(started.ID) {
		t.Fatal("expected CancelRun to return true for active run")
	}

	finalRun, done := mgr.WaitRun(started.ID, 3*time.Second)
	if !done {
		t.Fatal("timed out waiting for cancelled run to exit")
	}
	if finalRun.Status != RunStatusCancelled {
		t.Fatalf("expected status=%s, got %s", RunStatusCancelled, finalRun.Status)
	}
	if !cancelEventSeen.Load() {
		t.Fatal("expected EventRunCancelled to be emitted")
	}
}

func TestRunnerSteerAndRerunFromNode(t *testing.T) {
	dir := t.TempDir()

	gateEntered := make(chan struct{})
	gateRelease := make(chan struct{})
	var mu sync.Mutex
	seenDirectives := make(map[string]string)
	var execLog []string
	var failRestoreOnce atomic.Bool
	failRestoreOnce.Store(true)

	executor := NodeExecutorFunc(func(ctx context.Context, run *WorkflowRun, node WorkflowNode, iteration int, feedbackDirective string) (NodeExecOutcome, error) {
		mu.Lock()
		execLog = append(execLog, run.ID+":"+node.ID)
		seenDirectives[run.ID+":"+node.ID] = feedbackDirective
		mu.Unlock()

		switch node.ID {
		case "intent_gate":
			select {
			case <-gateEntered:
			default:
				close(gateEntered)
			}
			select {
			case <-gateRelease:
			case <-ctx.Done():
				return NodeExecOutcome{}, ctx.Err()
			}
			return NodeExecOutcome{Passed: true, Summary: "Gate ok", Artifacts: []string{"gate.json"}}, nil
		case "intel_search":
			return NodeExecOutcome{Passed: true, Summary: "Intel ok", Artifacts: []string{"intel.json"}}, nil
		case "static_re":
			return NodeExecOutcome{Passed: true, Summary: "Static mapped JNI_OnLoad", Artifacts: []string{"static_map.json"}}, nil
		case "restore_algo":
			if failRestoreOnce.Swap(false) {
				return NodeExecOutcome{Passed: false, Error: "signer syntax error"}, errors.New("signer syntax error")
			}
			return NodeExecOutcome{Passed: true, Summary: "Restored AES-CBC signer", Artifacts: []string{"signer_aes.py"}}, nil
		case "verify_parity":
			return NodeExecOutcome{Passed: true, GoalAchieved: true, Confidence: 0.97, Summary: "Parity passed"}, nil
		case "publish_gateway":
			return NodeExecOutcome{Passed: true, GoalAchieved: true, Summary: "Gateway ready"}, nil
		default:
			return NodeExecOutcome{Passed: true}, nil
		}
	})

	mgr, err := NewManager(dir, executor, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Shutdown()

	var steerHookCalled atomic.Bool
	mgr.SetOnSteer(func(run *WorkflowRun, nodeID, directive string) {
		if nodeID == "static_re" && strings.Contains(directive, "JNI_OnLoad") {
			steerHookCalled.Store(true)
		}
	})

	// 1. Start run #1 and steer static_re mid-flight while intent_gate is executing.
	run1, err := mgr.StartRun(context.Background(), StartRunRequest{
		WorkflowID: PresetAndroidOneShotSign,
		Goal:       "Steer and rerun test",
	})
	if err != nil {
		t.Fatalf("StartRun: %v", err)
	}

	select {
	case <-gateEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for intent_gate")
	}

	if _, err := mgr.SteerNode(run1.ID, "static_re", "focus on JNI_OnLoad table"); err != nil {
		t.Fatalf("SteerNode: %v", err)
	}
	if !steerHookCalled.Load() {
		t.Fatal("expected OnSteer callback to fire")
	}

	close(gateRelease)
	final1, done1 := mgr.WaitRun(run1.ID, 5*time.Second)
	if !done1 {
		t.Fatal("timed out waiting for run1")
	}
	// restore_algo has no outgoing loop_back edge, so run1 fails at restore_algo.
	if final1.Status != RunStatusFailed {
		t.Fatalf("expected run1 to fail at restore_algo, got %s", final1.Status)
	}

	mu.Lock()
	staticDir := seenDirectives[run1.ID+":static_re"]
	mu.Unlock()
	if !strings.Contains(staticDir, "focus on JNI_OnLoad table") {
		t.Fatalf("expected static_re to receive live steer directive, got %q", staticDir)
	}

	// 2. Rerun from restore_algo -> skips intent_gate/intel_search/static_re, preserves their passed state & artifacts!
	run2, err := mgr.RerunFromNode(context.Background(), run1.ID, "restore_algo", "use AES-CBC with PKCS7")
	if err != nil {
		t.Fatalf("RerunFromNode: %v", err)
	}
	if run2.ID == run1.ID {
		t.Fatal("expected fresh run ID on RerunFromNode")
	}

	final2, done2 := mgr.WaitRun(run2.ID, 5*time.Second)
	if !done2 {
		t.Fatal("timed out waiting for rerun2")
	}
	if final2.Status != RunStatusCompleted || !final2.GoalAchieved {
		t.Fatalf("expected rerun2 completed with GoalAchieved=true, got status=%s goal=%v", final2.Status, final2.GoalAchieved)
	}
	if final2.NodeStates["static_re"].Status != NodeStatusPassed || len(final2.NodeStates["static_re"].Artifacts) == 0 {
		t.Fatalf("expected upstream static_re state & artifacts preserved, got %+v", final2.NodeStates["static_re"])
	}

	mu.Lock()
	restoreDir := seenDirectives[run2.ID+":restore_algo"]
	ranStaticInRun2 := false
	for _, entry := range execLog {
		if entry == run2.ID+":static_re" || entry == run2.ID+":intent_gate" {
			ranStaticInRun2 = true
		}
	}
	mu.Unlock()

	if ranStaticInRun2 {
		t.Fatal("expected RerunFromNode to skip upstream passed nodes")
	}
	if !strings.Contains(restoreDir, "use AES-CBC with PKCS7") || !strings.Contains(restoreDir, "static_map.json") {
		t.Fatalf("expected rerun directive to include operator directive and preserved upstream artifact, got %q", restoreDir)
	}
}

func TestTopoSortBreaksMalformedForwardCycle(t *testing.T) {
	def := WorkflowDef{
		Nodes: []WorkflowNode{
			{ID: "a", Kind: NodeKindIntentGate, Label: "A"},
			{ID: "b", Kind: NodeKindStaticRE, Label: "B"},
			{ID: "c", Kind: NodeKindVerifyParity, Label: "C"},
		},
		Edges: []WorkflowEdge{
			{ID: "e1", Source: "a", Target: "b", Kind: EdgeKindForward},
			{ID: "e2", Source: "b", Target: "a", Kind: EdgeKindForward}, // malformed cycle
			{ID: "e3", Source: "b", Target: "c", Kind: EdgeKindForward},
		},
	}
	ordered := TopoSortNodes(def)
	if len(ordered) != 3 {
		t.Fatalf("expected 3 nodes from TopoSortNodes even on cycle, got %d", len(ordered))
	}
}

func TestJSONEmptySlicesNeverSerializeAsNull(t *testing.T) {
	run := (&WorkflowRun{
		ID:         "wfr-empty-slices",
		WorkflowID: PresetAndroidOneShotSign,
		Status:     RunStatusRunning,
		NodeStates: map[string]*WorkflowNodeRunState{
			"gate": {NodeID: "gate", Status: NodeStatusPending},
		},
	}).Clone()
	rawRun, err := json.Marshal(run)
	if err != nil {
		t.Fatalf("marshal run: %v", err)
	}
	sRun := string(rawRun)
	if strings.Contains(sRun, `"iterations":null`) || strings.Contains(sRun, `"artifacts":null`) {
		t.Fatalf("expected non-null empty JSON arrays in WorkflowRun, got %s", sRun)
	}

	def := (WorkflowDef{
		ID:    "wf-custom-empty",
		Name:  "Empty Slices",
		Nodes: []WorkflowNode{{ID: "n1", Kind: NodeKindIntentGate, Label: "Gate"}},
	}).Clone()
	rawDef, err := json.Marshal(def)
	if err != nil {
		t.Fatalf("marshal def: %v", err)
	}
	sDef := string(rawDef)
	if strings.Contains(sDef, `"platforms":null`) || strings.Contains(sDef, `"intent_kinds":null`) {
		t.Fatalf("expected non-null empty JSON arrays in WorkflowDef, got %s", sDef)
	}
}

func TestRunnerLowConfidenceAndPassedWithoutGoalConvergence(t *testing.T) {
	dir := t.TempDir()
	var calls atomic.Int32

	executor := NodeExecutorFunc(func(ctx context.Context, run *WorkflowRun, node WorkflowNode, iteration int, feedbackDirective string) (NodeExecOutcome, error) {
		if node.ID == "verify" {
			calls.Add(1)
			// Structurally passed, but low confidence and GoalAchieved=false on all iterations.
			return NodeExecOutcome{
				Passed:       true,
				GoalAchieved: false,
				Confidence:   0.45,
				Summary:      "Partial match only",
				Reflection:   "Confidence below threshold",
			}, nil
		}
		return NodeExecOutcome{Passed: true, Summary: "ok"}, nil
	})

	mgr, err := NewManager(dir, executor, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Shutdown()

	def, err := mgr.SaveWorkflow(WorkflowDef{
		Name: "Confidence Gate Flow",
		LoopPolicy: WorkflowLoopPolicy{
			Enabled:        true,
			MaxIterations:  2,
			TargetScore:    0.90,
			ExitCondition:  ExitCondConfidenceThreshold,
			FeedbackPrompt: "Gather stronger evidence.",
		},
		Nodes: []WorkflowNode{
			{ID: "static", Kind: NodeKindStaticRE, Label: "Static"},
			{ID: "verify", Kind: NodeKindVerifyParity, Label: "Verify"},
		},
		Edges: []WorkflowEdge{
			{ID: "e1", Source: "static", Target: "verify", Kind: EdgeKindForward, Condition: EdgeCondAlways},
			{ID: "e2", Source: "verify", Target: "static", Kind: EdgeKindLoopBack, Condition: EdgeCondOnLowConfidence},
		},
	})
	if err != nil {
		t.Fatalf("SaveWorkflow: %v", err)
	}

	started, err := mgr.StartRun(context.Background(), StartRunRequest{
		WorkflowID: def.ID,
		Goal:       "Test confidence loop exhaustion",
	})
	if err != nil {
		t.Fatalf("StartRun: %v", err)
	}
	finalRun, done := mgr.WaitRun(started.ID, 5*time.Second)
	if !done {
		t.Fatal("timed out waiting for confidence loop run")
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 iterations of verify, got %d", calls.Load())
	}
	if finalRun.Status != RunStatusCompleted || finalRun.GoalAchieved {
		t.Fatalf("expected completed with GoalAchieved=false on exhausted partial verify, got status=%s goal=%v", finalRun.Status, finalRun.GoalAchieved)
	}
}

func TestRenderPromptTemplateAllVarsAndSafeBraces(t *testing.T) {
	vars := map[string]string{
		"goal":         "Recover X-Sign header ({{feedback}} should not recurse)",
		"target_path":  "/tmp/demo.apk",
		"platform":     "android",
		"prev_summary": "Static located Signer.compute",
		"artifacts":    "workspace/signer.py",
		"iteration":    "2",
		"feedback":     "Check HMAC salt suffix",
	}

	tmpl := `JSON={"nested":{"ok":true},"arr":[1,2]}
Goal={{goal}}
Target={{ target_path }}
Platform={{platform}}
Summary={{prev_summary}}
Artifacts={{artifacts}}
Iter={{iteration}}
Feedback={{feedback}}
KeepUnknown={{unknown_placeholder}}`

	got := RenderPromptTemplate(tmpl, vars)

	checks := []string{
		`JSON={"nested":{"ok":true},"arr":[1,2]}`,
		`Goal=Recover X-Sign header ({{feedback}} should not recurse)`,
		`Target=/tmp/demo.apk`,
		`Platform=android`,
		`Summary=Static located Signer.compute`,
		`Artifacts=workspace/signer.py`,
		`Iter=2`,
		`Feedback=Check HMAC salt suffix`,
		`KeepUnknown={{unknown_placeholder}}`,
	}
	for _, want := range checks {
		if !strings.Contains(got, want) {
			t.Errorf("RenderPromptTemplate output missing %q\ngot:\n%s", want, got)
		}
	}

	// Empty template and empty vars return original cleanly without panic.
	if RenderPromptTemplate("", vars) != "" {
		t.Fatal("expected empty template to return empty string")
	}
	rawJSON := `{"a": "{{goal}}", "b": {{{bad}}`
	if RenderPromptTemplate(rawJSON, nil) != rawJSON {
		t.Fatal("expected nil vars to return template unchanged")
	}
}

func TestPromptNodeAndREWriteupValidationAndPresetStructure(t *testing.T) {
	kinds := ValidNodeKinds()
	if len(kinds) != 12 {
		t.Fatalf("expected 12 valid node kinds, got %d", len(kinds))
	}
	if !IsValidNodeKind(NodeKindPrompt) || !IsValidNodeKind(NodeKindREWriteup) {
		t.Fatal("expected NodeKindPrompt and NodeKindREWriteup to be valid")
	}
	if !IsBuiltinPresetID(PresetFullREWriteup) {
		t.Fatal("expected PresetFullREWriteup to be recognized as built-in preset")
	}

	// Valid custom workflow using prompt_node + re_writeup.
	def := WorkflowDef{
		Name: "Prompt and Writeup Pipeline",
		LoopPolicy: WorkflowLoopPolicy{
			Enabled:       true,
			MaxIterations: 3,
		},
		Nodes: []WorkflowNode{
			{
				ID:     "custom_prompt",
				Kind:   NodeKindPrompt,
				Label:  "Analyze Prompt",
				Role:   "coordinator",
				Prompt: "Analyze {{goal}} at {{target_path}}",
				Config: map[string]any{
					"exec_mode":       "DIRECT_LLM",
					"output_format":   "JSON",
					"system_prompt":   "Respond strictly in JSON.",
					"require_keyword": " VERIFIED ",
				},
			},
			{
				ID:     "writeup",
				Kind:   NodeKindREWriteup,
				Label:  "RE Writeup",
				Role:   "coordinator",
				Prompt: "Include key signing vectors.",
				Config: map[string]any{
					"format":           "BOTH",
					"include_evidence": true,
					"save_to_notes":    true,
				},
			},
		},
		Edges: []WorkflowEdge{
			{ID: "e1", Source: "custom_prompt", Target: "writeup", Kind: EdgeKindForward},
			{ID: "e2", Source: "custom_prompt", Target: "custom_prompt", Kind: EdgeKindLoopBack, Condition: EdgeCondOnVerifyFail},
		},
	}
	if err := ValidateWorkflow(&def); err != nil {
		t.Fatalf("expected valid prompt_node + re_writeup workflow, got: %v", err)
	}
	if def.Nodes[0].Config["exec_mode"] != "direct_llm" || def.Nodes[0].Config["output_format"] != "json" || def.Nodes[0].Config["require_keyword"] != "VERIFIED" {
		t.Fatalf("expected prompt_node config normalized, got %+v", def.Nodes[0].Config)
	}
	if def.Nodes[1].Config["format"] != "both" {
		t.Fatalf("expected re_writeup format normalized to both, got %+v", def.Nodes[1].Config)
	}

	// Reject invalid config enum values cleanly.
	badExecMode := def.Clone()
	badExecMode.Nodes[0].Config["exec_mode"] = "invalid_mode"
	if err := ValidateWorkflow(&badExecMode); err == nil {
		t.Fatal("expected invalid prompt_node exec_mode to fail validation")
	}

	badOutFmt := def.Clone()
	badOutFmt.Nodes[0].Config["output_format"] = "xml"
	if err := ValidateWorkflow(&badOutFmt); err == nil {
		t.Fatal("expected invalid prompt_node output_format to fail validation")
	}

	badWriteupFmt := def.Clone()
	badWriteupFmt.Nodes[1].Config["format"] = "docx"
	if err := ValidateWorkflow(&badWriteupFmt); err == nil {
		t.Fatal("expected invalid re_writeup format to fail validation")
	}

	// Verify wf-full-re-writeup contains both prompt_node and re_writeup nodes.
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	wf, err := st.GetDef(PresetFullREWriteup)
	if err != nil {
		t.Fatalf("GetDef(%s): %v", PresetFullREWriteup, err)
	}
	var hasPrompt, hasWriteup bool
	for _, n := range wf.Nodes {
		if n.Kind == NodeKindPrompt {
			hasPrompt = true
		}
		if n.Kind == NodeKindREWriteup {
			hasWriteup = true
		}
	}
	if !hasPrompt || !hasWriteup {
		t.Fatalf("expected %s to include prompt_node and re_writeup, got nodes=%+v", PresetFullREWriteup, wf.Nodes)
	}

	// Verify ArtifactsDir enforces path traversal protection.
	if _, err := st.ArtifactsDir("../escape"); err == nil {
		t.Fatal("expected ArtifactsDir to reject path-traversal runID")
	}
	artDir, err := st.ArtifactsDir("wfr-safe-123")
	if err != nil || !strings.HasSuffix(artDir, filepath.Join("workflows", "artifacts", "wfr-safe-123")) {
		t.Fatalf("unexpected ArtifactsDir: %q err=%v", artDir, err)
	}
}

func TestRouterMatchesFullREWriteupPreset(t *testing.T) {
	defs := BuiltinPresets()
	cases := []struct {
		name     string
		intent   string
		platform string
		goal     string
	}{
		{"en writeup keyword", "analyze_existing", "android", "Reverse login sign and generate a detailed writeup"},
		{"zh report keyword", "analyze_existing", "android", "逆向分析当前 APK 签名算法并输出技术报告"},
		{"zh doc keyword", "analyze_existing", "ios", "分析 iOS Mach-O 协议并生成逆向文档"},
		{"zh paper keyword", "analyze_existing", "", "分析目标算法并输出 arXiv 风格论文"},
		{"zh summary report keyword", "research_only", "", "整理全部逆向结论并导出总结报告"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recs := RecommendWorkflows(defs, tc.intent, tc.platform, tc.goal, false)
			if len(recs) == 0 || recs[0].WorkflowID != PresetFullREWriteup {
				t.Fatalf("expected %s top recommendation for %q, got %+v", PresetFullREWriteup, tc.goal, recs)
			}
		})
	}
}

func TestWorkflowNodeLogsAppendCapThrottleAndPersistence(t *testing.T) {
	dir := t.TempDir()

	var evMu sync.Mutex
	var nodeUpdatedEvents []WorkflowRunEvent
	emit := func(ev WorkflowRunEvent) {
		if ev.Type == EventNodeUpdated {
			evMu.Lock()
			nodeUpdatedEvents = append(nodeUpdatedEvents, ev)
			evMu.Unlock()
		}
	}

	var mgr *Manager
	var err error
	longMsg := strings.Repeat("A", MaxNodeLogMessageRunes+250)

	executor := NodeExecutorFunc(func(ctx context.Context, run *WorkflowRun, node WorkflowNode, iteration int, feedbackDirective string) (NodeExecOutcome, error) {
		switch node.ID {
		case "step1":
			// Concurrent live log appends via both ReportNodeLog and mgr.AppendNodeLog.
			ReportNodeLog(ctx, LogLevelThought, "swarm", "Planning static inspection")
			ReportNodeLog(ctx, LogLevelTool, "tool:static_analyze_so", "Found JNI_OnLoad at 0x1234")
			ReportNodeLog(ctx, LogLevelInfo, "llm", longMsg)

			var wg sync.WaitGroup
			for g := 0; g < 4; g++ {
				wg.Add(1)
				go func(gid int) {
					defer wg.Done()
					for j := 0; j < 10; j++ {
						mgr.AppendNodeLog(run.ID, node.ID, WorkflowNodeLogEntry{
							Level:   LogLevelInfo,
							Source:  "worker",
							Message: "concurrent-entry",
						})
					}
				}(g)
			}
			wg.Wait()
			return NodeExecOutcome{
				Passed:        true,
				Summary:       "step1 complete",
				EvidenceCount: 2,
				Artifacts:     []string{"out/step1.txt"},
				Logs: []WorkflowNodeLogEntry{
					{Level: LogLevelOK, Source: "outcome", Message: "Direct outcome log preserved"},
				},
			}, nil

		case "step2":
			// Emit 240 logs to prove cap = 200 (first 20 + newest 180).
			for i := 1; i <= 240; i++ {
				ReportNodeLog(ctx, LogLevelInfo, "burst", "burst-line-"+itoaForTest(i))
			}
			return NodeExecOutcome{
				Passed:       true,
				GoalAchieved: true,
				Summary:      "step2 complete",
			}, nil
		default:
			return NodeExecOutcome{Passed: true}, nil
		}
	})

	mgr, err = NewManager(dir, executor, emit)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Shutdown()

	def, err := mgr.SaveWorkflow(WorkflowDef{
		Name: "Log Cap And Persistence Test",
		LoopPolicy: WorkflowLoopPolicy{
			Enabled:       true,
			MaxIterations: 50,
		},
		Nodes: []WorkflowNode{
			{ID: "step1", Kind: NodeKindStaticRE, Label: "Step One", Role: "static-analyst", X: 60, Y: 140},
			{ID: "step2", Kind: NodeKindVerifyParity, Label: "Step Two", Role: "algo-restorer", X: 340, Y: 140},
		},
		Edges: []WorkflowEdge{
			{ID: "e1", Source: "step1", Target: "step2", Kind: EdgeKindForward},
		},
	})
	if err != nil {
		t.Fatalf("SaveWorkflow(max_iter=50): %v", err)
	}
	if def.LoopPolicy.MaxIterations != 50 {
		t.Fatalf("saved def MaxIterations = %d, want 50", def.LoopPolicy.MaxIterations)
	}

	// Start with MaxIterations=75 -> clamped to 50.
	started, err := mgr.StartRun(context.Background(), StartRunRequest{
		WorkflowID:    def.ID,
		Goal:          "Verify per-node logs and 50 iteration cap",
		MaxIterations: 75,
	})
	if err != nil {
		t.Fatalf("StartRun: %v", err)
	}
	if started.MaxIterations != MaxAllowedIterations {
		t.Fatalf("started.MaxIterations = %d, want %d", started.MaxIterations, MaxAllowedIterations)
	}

	finalRun, done := mgr.WaitRun(started.ID, 5*time.Second)
	if !done || finalRun.Status != RunStatusCompleted {
		t.Fatalf("expected completed run, done=%v run=%+v", done, finalRun)
	}

	// 1. Verify step1 logs include runner start, thought, tool, truncated long message, outcome log, and runner completion.
	s1 := finalRun.NodeStates["step1"]
	if s1 == nil || len(s1.Logs) < 45 {
		t.Fatalf("expected rich logs on step1, got %d entries", len(s1.Logs))
	}
	var sawRunnerStart, sawThought, sawTool, sawTruncated, sawOutcomeLog, sawRunnerDone bool
	for _, entry := range s1.Logs {
		if containsGraphicalEmoji(entry.Message) || containsGraphicalEmoji(entry.Source) {
			t.Errorf("log entry contains forbidden emoji: %+v", entry)
		}
		if len([]rune(entry.Message)) > MaxNodeLogMessageRunes {
			t.Errorf("log entry exceeds %d runes: got %d", MaxNodeLogMessageRunes, len([]rune(entry.Message)))
		}
		if entry.Source == "runner" && strings.Contains(entry.Message, "Started node") {
			sawRunnerStart = true
		}
		if entry.Level == LogLevelThought && strings.Contains(entry.Message, "Planning static inspection") {
			sawThought = true
		}
		if entry.Level == LogLevelTool && entry.Source == "tool:static_analyze_so" {
			sawTool = true
		}
		if entry.Source == "llm" && len([]rune(entry.Message)) == MaxNodeLogMessageRunes && strings.HasSuffix(entry.Message, "...") {
			sawTruncated = true
		}
		if entry.Source == "outcome" && entry.Message == "Direct outcome log preserved" {
			sawOutcomeLog = true
		}
		if entry.Source == "runner" && entry.Level == LogLevelOK && strings.Contains(entry.Message, "Completed node") {
			sawRunnerDone = true
		}
	}
	if !sawRunnerStart || !sawThought || !sawTool || !sawTruncated || !sawOutcomeLog || !sawRunnerDone {
		t.Fatalf("missing expected log entries on step1: start=%v thought=%v tool=%v trunc=%v outcome=%v done=%v",
			sawRunnerStart, sawThought, sawTool, sawTruncated, sawOutcomeLog, sawRunnerDone)
	}

	// 2. Verify step2 log cap = 200 preserving first 20 head entries (including runner start) + newest 180 entries (including burst-line-240 and runner completion).
	s2 := finalRun.NodeStates["step2"]
	if s2 == nil || len(s2.Logs) != MaxNodeLogEntries {
		t.Fatalf("expected step2 logs capped at %d, got %d", MaxNodeLogEntries, len(s2.Logs))
	}
	if s2.Logs[0].Source != "runner" || !strings.Contains(s2.Logs[0].Message, "Started node") {
		t.Fatalf("expected head[0] to retain runner start context, got %+v", s2.Logs[0])
	}
	if s2.Logs[1].Message != "burst-line-1" || s2.Logs[MaxNodeLogHeadKeep-1].Message != "burst-line-19" {
		t.Fatalf("expected first 20 head entries preserved, got [1]=%q [%d]=%q",
			s2.Logs[1].Message, MaxNodeLogHeadKeep-1, s2.Logs[MaxNodeLogHeadKeep-1].Message)
	}
	lastLog := s2.Logs[len(s2.Logs)-1]
	prevLog := s2.Logs[len(s2.Logs)-2]
	if lastLog.Source != "runner" || lastLog.Level != LogLevelOK {
		t.Fatalf("expected newest entry to be runner completion, got %+v", lastLog)
	}
	if prevLog.Message != "burst-line-240" {
		t.Fatalf("expected newest burst line burst-line-240 preserved, got %+v", prevLog)
	}

	// 3. Verify burst logs were throttled cleanly (far fewer than 240 node_updated events emitted).
	evMu.Lock()
	evCount := len(nodeUpdatedEvents)
	evMu.Unlock()
	if evCount == 0 || evCount > 80 {
		t.Fatalf("expected throttled node_updated event count in (0, 80], got %d", evCount)
	}

	// 4. Verify AppendNodeLog on inactive persisted run + disk reload preserves logs cleanly.
	mgr.AppendNodeLog(finalRun.ID, "step1", WorkflowNodeLogEntry{
		Level:   LogLevelWarn,
		Source:  "audit",
		Message: "Post-run audit note",
	})
	reloaded, err := NewStore(dir)
	if err != nil {
		t.Fatalf("reload NewStore: %v", err)
	}
	persistedRun, err := reloaded.GetRun(finalRun.ID)
	if err != nil {
		t.Fatalf("GetRun after reload: %v", err)
	}
	if len(persistedRun.NodeStates["step2"].Logs) != MaxNodeLogEntries {
		t.Fatalf("expected %d persisted logs on step2 after reload, got %d", MaxNodeLogEntries, len(persistedRun.NodeStates["step2"].Logs))
	}
	var sawAudit bool
	for _, entry := range persistedRun.NodeStates["step1"].Logs {
		if entry.Source == "audit" && entry.Message == "Post-run audit note" {
			sawAudit = true
		}
	}
	if !sawAudit {
		t.Fatalf("expected post-run audit log persisted and reloaded cleanly")
	}
}

func TestWorkflowPlatformFirstRoutingAllSixPlatformsAndExtensions(t *testing.T) {
	defs := BuiltinPresets()

	cases := []struct {
		name         string
		intentKind   string
		platform     string
		goal         string
		targetPath   string
		hasHardening bool
		wantPlatform string
		wantTopID    string
	}{
		{
			name:         "windows zh pc端 exe",
			intentKind:   "analyze_existing",
			goal:         "分析电脑版 PC端 win64 客户端签名",
			wantPlatform: "windows",
			wantTopID:    PresetDesktopPEASAR,
		},
		{
			name:         "windows x64dbg winhttp",
			intentKind:   "analyze_existing",
			goal:         "Reverse WinHTTP request signing using x64dbg on win11",
			wantPlatform: "windows",
			wantTopID:    PresetDesktopPEASAR,
		},
		{
			name:         "windows extension fallback .exe",
			intentKind:   "analyze_existing",
			goal:         "还原登录签名算法",
			targetPath:   "/tmp/DemoClient.exe",
			wantPlatform: "windows",
			wantTopID:    PresetDesktopPEASAR,
		},
		{
			name:         "macos zh mac版 dmg",
			intentKind:   "analyze_existing",
			goal:         "分析 Mac版 客户端 otool 和 codesign 签名逻辑",
			wantPlatform: "macos",
			wantTopID:    PresetDesktopPEASAR,
		},
		{
			name:         "macos zh 苹果电脑 not shadowed by ios",
			intentKind:   "analyze_existing",
			goal:         "分析苹果电脑客户端签名",
			wantPlatform: "macos",
			wantTopID:    PresetDesktopPEASAR,
		},
		{
			name:         "macos mach-o swift precedence over ios",
			intentKind:   "analyze_existing",
			goal:         "分析 macOS Mach-O / Swift 签名",
			wantPlatform: "macos",
			wantTopID:    PresetDesktopPEASAR,
		},
		{
			name:         "macos dylib cue",
			intentKind:   "analyze_existing",
			goal:         "Reverse libsign.dylib signature routine",
			wantPlatform: "macos",
			wantTopID:    PresetDesktopPEASAR,
		},
		{
			name:         "macos extension fallback .dmg",
			intentKind:   "analyze_existing",
			goal:         "还原请求加密逻辑",
			targetPath:   "/tmp/Client.dmg",
			wantPlatform: "macos",
			wantTopID:    PresetDesktopPEASAR,
		},
		{
			name:         "desktop electron asar extension fallback",
			intentKind:   "analyze_existing",
			goal:         "还原加密参数",
			targetPath:   "/tmp/app.asar",
			wantPlatform: "desktop",
			wantTopID:    PresetDesktopPEASAR,
		},
		{
			name:         "ios zh 苹果版 swift",
			intentKind:   "analyze_existing",
			goal:         "逆向苹果版 iPhone 应用的 Swift 登录签名",
			wantPlatform: "ios",
			wantTopID:    PresetIOSMachOProtocol,
		},
		{
			name:         "ios extension fallback .ipa",
			intentKind:   "analyze_existing",
			goal:         "还原请求签名",
			targetPath:   "/tmp/App.ipa",
			wantPlatform: "ios",
			wantTopID:    PresetIOSMachOProtocol,
		},
		{
			name:         "ios with hardening cue still picks ios workflow over android hardened",
			intentKind:   "analyze_existing",
			platform:     "ios",
			goal:         "分析 iOS ipa 有混淆需要 Frida hook 还原签名",
			hasHardening: true,
			wantPlatform: "ios",
			wantTopID:    PresetIOSMachOProtocol,
		},
		{
			name:         "miniapp zh 支付宝小程序",
			intentKind:   "analyze_existing",
			goal:         "分析支付宝小程序的请求签名逻辑",
			wantPlatform: "miniapp",
			wantTopID:    PresetMiniAppWXAPKG,
		},
		{
			name:         "miniapp extension fallback .wxapkg",
			intentKind:   "analyze_existing",
			goal:         "还原接口签名",
			targetPath:   "/tmp/app.wxapkg",
			wantPlatform: "miniapp",
			wantTopID:    PresetMiniAppWXAPKG,
		},
		{
			name:         "web zh 网页版 H5 webpack js逆向",
			intentKind:   "analyze_existing",
			goal:         "分析网页版 H5 webpack js逆向 签名参数",
			wantPlatform: "web",
			wantTopID:    PresetTrafficProtocolDirect,
		},
		{
			name:         "web extension fallback .har",
			intentKind:   "analyze_existing",
			goal:         "还原请求签名",
			targetPath:   "/tmp/capture.har",
			wantPlatform: "web",
			wantTopID:    PresetTrafficProtocolDirect,
		},
		{
			name:         "web xhr fetch cookie without target",
			intentKind:   "analyze_existing",
			goal:         "Reverse xhr fetch cookie signature algorithm",
			wantPlatform: "web",
			wantTopID:    PresetTrafficProtocolDirect,
		},
		{
			name:         "android zh 安卓版 jadx",
			intentKind:   "analyze_existing",
			goal:         "分析安卓版客户端 jadx 反编译登录签名",
			wantPlatform: "android",
			wantTopID:    PresetAndroidOneShotSign,
		},
		{
			name:         "android extension fallback .so with hardening",
			intentKind:   "analyze_existing",
			goal:         "这个加固库需要 unidbg 还原签名",
			targetPath:   "/tmp/libsign.so",
			wantPlatform: "android",
			wantTopID:    PresetAndroidHardenedHybrid,
		},
		{
			name:         "goal platform overrides stale android targetPath",
			intentKind:   "analyze_existing",
			platform:     "android",
			goal:         "分析微信小程序 wxapkg 签名",
			targetPath:   "/tmp/stale.apk",
			wantPlatform: "miniapp",
			wantTopID:    PresetMiniAppWXAPKG,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotPlat := DetectPlatformHint(tc.platform, tc.goal, tc.targetPath)
			if gotPlat != tc.wantPlatform {
				t.Errorf("DetectPlatformHint(%q, %q, %q) = %q, want %q", tc.platform, tc.goal, tc.targetPath, gotPlat, tc.wantPlatform)
			}
			recs := RecommendWorkflowsWithTarget(defs, tc.intentKind, tc.platform, tc.goal, tc.targetPath, tc.hasHardening)
			if len(recs) == 0 || recs[0].WorkflowID != tc.wantTopID {
				t.Fatalf("top workflow = %+v, want %s", recs[0], tc.wantTopID)
			}
		})
	}
}

func itoaForTest(n int) string {
	if n == 0 {
		return "0"
	}
	var digits [20]byte
	i := len(digits)
	for n > 0 {
		i--
		digits[i] = byte('0' + n%10)
		n /= 10
	}
	return string(digits[i:])
}
