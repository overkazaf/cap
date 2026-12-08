package ai

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/overkazaf/cap/internal/intel"
)

type mockSwarmIntelSearcher struct {
	mu      sync.Mutex
	calls   int
	lastReq intel.SearchRequest
	resp    *intel.SearchResponse
	err     error
}

func (m *mockSwarmIntelSearcher) Search(ctx context.Context, req intel.SearchRequest) (*intel.SearchResponse, error) {
	m.mu.Lock()
	m.calls++
	m.lastReq = req
	resp := m.resp.Clone()
	err := m.err
	m.mu.Unlock()
	return resp, err
}

func TestSwarmIntelPolicyOverridesAndSources(t *testing.T) {
	// Verify execution mode alias normalization.
	for _, alias := range []string{"oneshot", "one-shot", "one_shot", "static_verify", "  ONE-SHOT  "} {
		if got := NormalizeSwarmExecMode(alias); got != SwarmExecOneShot {
			t.Errorf("NormalizeSwarmExecMode(%q) = %q, want %q", alias, got, SwarmExecOneShot)
		}
	}

	// Global enabled with per-role disable + per-role source narrowing.
	p := (&SwarmIntelPolicy{
		Enabled:        true,
		Sources:        []string{"github", "arxiv", "INVALID", "github"},
		AutoScoutFirst: true,
		RoleOverrides: map[string]bool{
			SwarmRoleDeploy: false,
		},
		RoleSources: map[string][]string{
			SwarmRoleAlgo: {"arxiv", "community", "unknown"},
		},
		MaxPerSource: 99,
	}).Normalize()

	if !reflect.DeepEqual(p.Sources, []string{intel.SourceGitHub, intel.SourceArXiv}) {
		t.Fatalf("normalized Sources = %v, want [github arxiv]", p.Sources)
	}
	if p.MaxPerSource != intel.MaxPerSourceCap {
		t.Fatalf("MaxPerSource = %d, want clamped %d", p.MaxPerSource, intel.MaxPerSourceCap)
	}
	if !p.IsRoleEnabled(SwarmRoleStatic) || !p.IsRoleEnabled(SwarmRoleAlgo) {
		t.Fatalf("expected static-analyst and algo-restorer enabled")
	}
	if p.IsRoleEnabled(SwarmRoleDeploy) {
		t.Fatalf("expected service-deployer disabled via RoleOverrides")
	}
	if got := p.SourcesForRole(SwarmRoleStatic); !reflect.DeepEqual(got, []string{intel.SourceGitHub, intel.SourceArXiv}) {
		t.Fatalf("SourcesForRole(static) = %v, want [github arxiv]", got)
	}
	if got := p.SourcesForRole(SwarmRoleAlgo); !reflect.DeepEqual(got, []string{intel.SourceArXiv, intel.SourceCommunity}) {
		t.Fatalf("SourcesForRole(algo) = %v, want [arxiv community]", got)
	}
	if got := p.SourcesForRole(SwarmRoleDeploy); len(got) != 0 {
		t.Fatalf("SourcesForRole(disabled deploy) = %v, want nil/empty", got)
	}

	// Global disabled with single-role opt-in override.
	optIn := (&SwarmIntelPolicy{
		Enabled: false,
		RoleOverrides: map[string]bool{
			SwarmRoleStatic: true,
		},
	}).Normalize()
	if !optIn.IsRoleEnabled(SwarmRoleStatic) {
		t.Fatal("expected static-analyst enabled via explicit RoleOverrides even when global Enabled=false")
	}
	if optIn.IsRoleEnabled(SwarmRoleAlgo) {
		t.Fatal("expected algo-restorer disabled when global Enabled=false and not overridden")
	}
	if got := optIn.SourcesForRole(SwarmRoleStatic); !reflect.DeepEqual(got, intel.DefaultSources()) {
		t.Fatalf("SourcesForRole(opt-in static) = %v, want default %v", got, intel.DefaultSources())
	}

	// Deep clone independence.
	cloned := p.Clone()
	cloned.Sources[0] = "mutated"
	cloned.RoleOverrides[SwarmRoleStatic] = false
	cloned.RoleSources[SwarmRoleAlgo][0] = "mutated"
	if p.Sources[0] == "mutated" || !p.IsRoleEnabled(SwarmRoleStatic) || p.RoleSources[SwarmRoleAlgo][0] == "mutated" {
		t.Fatal("SwarmIntelPolicy.Clone() aliased slices or maps")
	}
}

func TestSwarmOneShotPureStaticGateAndAutoScoutFlow(t *testing.T) {
	// 1. Unit-test EvaluateLaneGate in One-Shot mode without dynamic-debugger.
	oneShotRoles := map[string]bool{
		SwarmRoleStatic: true,
		SwarmRoleAlgo:   true,
		SwarmRoleDeploy: true,
	}
	gateSess := &SwarmSession{
		ExecutionMode: SwarmExecOneShot,
		Lanes: []SwarmAgentLane{
			{Role: SwarmRoleStatic, Phase: 1, Status: SwarmLaneStatusRunning},
			{Role: SwarmRoleAlgo, Phase: 3, Status: SwarmLaneStatusPending},
			{Role: SwarmRoleDeploy, Phase: 4, Status: SwarmLaneStatusPending},
		},
	}
	waitRes := EvaluateLaneGate(SwarmRoleAlgo, gateSess, oneShotRoles, "en")
	if waitRes.GateStatus != SwarmGateWaiting || !reflect.DeepEqual(waitRes.DependsOn, []string{SwarmRoleStatic}) {
		t.Fatalf("algo gate while static running = %+v, want waiting on [static-analyst]", waitRes)
	}

	gateSess.Lanes[0].Status = SwarmLaneStatusCompleted
	gateSess.Lanes[0].Verdict = HarnessVerdictConfirmed
	readyRes := EvaluateLaneGate(SwarmRoleAlgo, gateSess, oneShotRoles, "en")
	if readyRes.GateStatus != SwarmGateReady {
		t.Fatalf("algo gate after static completed in One-Shot = %+v, want ready", readyRes)
	}
	if !strings.Contains(readyRes.GateReason, "One-Shot") {
		t.Errorf("expected One-Shot gate reason, got %q", readyRes.GateReason)
	}

	// 2. End-to-end RunSwarm in One-Shot mode with Stage 00 Pre-Flight Auto-Scout.
	var mu sync.Mutex
	var execOrder []string
	promptsByRole := make(map[string]string)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, userPrompt, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		role := detectSwarmPromptRole(sysPrompt)
		if role == "synthesis" {
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"executive_summary": "One-Shot static analysis, clean-room verification, and packaging succeeded.",
				"phase_progress":    map[string]string{"static": "confirmed", "algo": "confirmed", "deploy": "confirmed"},
				"recovered_algo":    "HMAC-SHA256(key, canonical_query)",
				"deployment_ready":  true,
				"overall_verdict":   "confirmed",
			}), "", 45, 25)
			return
		}

		mu.Lock()
		execOrder = append(execOrder, role)
		promptsByRole[role] = userPrompt
		mu.Unlock()

		switch role {
		case SwarmRoleStatic:
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Cross-referenced GitHub lead with libsign.so static symbols.",
				"plan":         "Publish verified static symbol anchor",
				"action":       "finish",
				"summary":      "Verified libsign.so!0x4120 implements HMAC-SHA256 with salt constant.",
				"key_findings": []string{"libsign.so!0x4120: HMAC-SHA256 signer"},
				"verdict":      "confirmed",
				"confidence":   0.95,
				"blackboard": []map[string]any{
					{
						"kind":     "crypto",
						"title":    "Static HMAC-SHA256 routine",
						"value":    "libsign.so!0x4120",
						"evidence": "Verified against disassembly constants",
					},
				},
			}), "", 50, 30)
		case SwarmRoleAlgo:
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Derived clean-room Python signer and ran local vector test.",
				"plan":         "Record verified algorithm parity",
				"action":       "finish",
				"summary":      "Clean-room HMAC-SHA256 script passed deterministic vector tests.",
				"key_findings": []string{"Clean-room verification vectors passed"},
				"verdict":      "confirmed",
				"confidence":   0.94,
				"blackboard": []map[string]any{
					{
						"kind":     "parity",
						"title":    "Clean-room test vector parity",
						"value":    "100% deterministic match",
						"evidence": "workspace_run sign_test.py exit 0",
					},
				},
			}), "", 55, 32)
		case SwarmRoleDeploy:
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Packaged verified signer and OpenAPI contract.",
				"plan":         "Finalize One-Shot deployment",
				"action":       "finish",
				"summary":      "Exported clean-room signer and OpenAPI bundle.",
				"key_findings": []string{"OpenAPI contract exported"},
				"verdict":      "confirmed",
				"confidence":   0.92,
			}), "", 40, 25)
		default:
			t.Errorf("unexpected role invoked in One-Shot pure-static mode: %q", role)
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{"action": "finish", "summary": "unexpected"}), "", 10, 10)
		}
	})

	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "p-oneshot", "OneShotMock", baseURL, "mock-model", "test-key", true)

	mockIntel := &mockSwarmIntelSearcher{
		resp: &intel.SearchResponse{
			Query:   "com.demo.app libsign.so x-sign",
			Sources: []string{intel.SourceGitHub, intel.SourceArXiv},
			Items: []intel.IntelItem{
				{
					ID:        "gh-1",
					Source:    intel.SourceGitHub,
					Title:     "sec-lab/demo-xsign-notes",
					URL:       "https://github.com/sec-lab/demo-xsign-notes",
					Summary:   "Community writeup on com.demo.app X-Sign HMAC key derivation.",
					Stars:     310,
					Language:  "Python",
					Author:    "sec-lab",
					Relevance: 92,
				},
				{
					ID:        "arxiv-1",
					Source:    intel.SourceArXiv,
					Title:     "Static Recovery of Mobile Native Signers",
					URL:       "https://arxiv.org/abs/2501.00001",
					Summary:   "Methodology for clean-room cryptographic verification of native JNI signers.",
					Author:    "A. Researcher",
					Relevance: 86,
				},
			},
			SourceCounts: map[string]int{intel.SourceGitHub: 1, intel.SourceArXiv: 1},
		},
	}
	runner.SetIntelSearcher(mockIntel)

	var bbUpdatedEvents atomic.Int32
	sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:        "case-oneshot-pure-static",
		Goal:          "Reverse X-Sign algorithm from /Users/alice/secret.apk with Bearer secret_tok_99999999",
		ExecutionMode: SwarmExecOneShot,
		PackageName:   "com.demo.app",
		TargetSO:      "/Users/alice/extracted/libsign.so",
		IntelPolicy: &SwarmIntelPolicy{
			Enabled:        true,
			Sources:        []string{intel.SourceGitHub, intel.SourceArXiv},
			AutoScoutFirst: true,
			RoleOverrides: map[string]bool{
				SwarmRoleDeploy: false,
			},
			MaxPerSource: 4,
		},
	}, nil, func(ev SwarmEvent) {
		if ev.Phase == SwarmEventBlackboardUpdated && ev.Role == "intel-scout" {
			bbUpdatedEvents.Add(1)
		}
	})
	if err != nil {
		t.Fatalf("RunSwarm(OneShot) failed: %v", err)
	}

	// Verify pure-static default roles (NO dynamic-debugger!).
	gotRoles := make([]string, len(sess.Lanes))
	for i, ln := range sess.Lanes {
		gotRoles[i] = ln.Role
		if ln.Status != SwarmLaneStatusCompleted {
			t.Errorf("lane %s status = %q, want completed", ln.Role, ln.Status)
		}
	}
	wantRoles := []string{SwarmRoleStatic, SwarmRoleAlgo, SwarmRoleDeploy}
	if !reflect.DeepEqual(gotRoles, wantRoles) {
		t.Fatalf("One-Shot default roles = %v, want %v", gotRoles, wantRoles)
	}
	if !reflect.DeepEqual(execOrder, wantRoles) {
		t.Fatalf("One-Shot DAG execution order = %v, want %v", execOrder, wantRoles)
	}

	// Verify Stage 00 Auto-Scout ran once with sanitized query (no local paths or secrets!).
	mockIntel.mu.Lock()
	scoutCalls := mockIntel.calls
	scoutQuery := mockIntel.lastReq.Query
	mockIntel.mu.Unlock()
	if scoutCalls != 1 {
		t.Fatalf("expected 1 Stage 00 auto-scout search call, got %d", scoutCalls)
	}
	if strings.Contains(scoutQuery, "/Users/alice") || strings.Contains(scoutQuery, "secret_tok_99999999") {
		t.Fatalf("Stage 00 scout query leaked local path or secret: %q", scoutQuery)
	}
	if !strings.Contains(scoutQuery, "com.demo.app") || !strings.Contains(scoutQuery, "libsign.so") {
		t.Errorf("Stage 00 scout query missing key target anchors: %q", scoutQuery)
	}

	// Verify leads persisted in session.IntelLeads and Blackboard (kind=intel, source=external_intel, verified=false).
	if len(sess.IntelLeads) != 2 {
		t.Fatalf("len(sess.IntelLeads) = %d, want 2", len(sess.IntelLeads))
	}
	if bbUpdatedEvents.Load() != 1 {
		t.Fatalf("expected 1 SwarmEventBlackboardUpdated event from Stage 00 intel-scout, got %d", bbUpdatedEvents.Load())
	}
	intelBBCount := 0
	for _, entry := range sess.Blackboard {
		if entry.Kind == "intel" && entry.Source == "external_intel" {
			intelBBCount++
			if entry.Verified {
				t.Errorf("Stage 00 external intel blackboard entry must start Verified=false: %+v", entry)
			}
		}
	}
	if intelBBCount != 2 {
		t.Fatalf("expected 2 external_intel blackboard entries, got %d", intelBBCount)
	}

	// Verify lane prompts received One-Shot directive, Stage 00 leads, and per-role intel policy notices.
	staticPrompt := promptsByRole[SwarmRoleStatic]
	algoPrompt := promptsByRole[SwarmRoleAlgo]
	deployPrompt := promptsByRole[SwarmRoleDeploy]
	if !strings.Contains(staticPrompt, "ONE-SHOT PURE-STATIC + VERIFICATION DIRECTIVE") ||
		!strings.Contains(staticPrompt, "sec-lab/demo-xsign-notes") ||
		!strings.Contains(staticPrompt, "EXTERNAL INTEL TOOLS ENABLED FOR THIS STAGE") {
		t.Errorf("static-analyst prompt missing One-Shot/intel blocks:\n%s", staticPrompt)
	}
	if !strings.Contains(algoPrompt, "workspace_run") || !strings.Contains(algoPrompt, "EXTERNAL INTEL TOOLS ENABLED FOR THIS STAGE") {
		t.Errorf("algo-restorer prompt missing verification test or intel directive:\n%s", algoPrompt)
	}
	if strings.Contains(deployPrompt, "EXTERNAL INTEL TOOLS ENABLED FOR THIS STAGE") {
		t.Errorf("service-deployer prompt should NOT announce external intel tools when disabled via RoleOverrides")
	}

	// Verify SwarmSession.Clone deep-copies IntelPolicy and IntelLeads.
	cp := sess.Clone()
	cp.IntelPolicy.Enabled = false
	cp.IntelLeads[0].Title = "mutated"
	if !sess.IntelPolicy.Enabled || sess.IntelLeads[0].Title == "mutated" {
		t.Fatal("SwarmSession.Clone() aliased IntelPolicy or IntelLeads")
	}
}

func TestSwarmIntelSelectedIntelInCuratedContextAndHandoff(t *testing.T) {
	// 1. Direct FormatCuratedContextPrompt check (section heading, redaction, 8000-rune cap).
	curated := &SwarmCuratedContext{
		SourceRole: "external_intel",
		SelectedIntel: []intel.IntelItem{
			{
				ID:       "gh-sel-1",
				Source:   intel.SourceGitHub,
				Title:    "re-lab/aes-whitebox-notes",
				URL:      "https://github.com/re-lab/aes-whitebox-notes",
				Summary:  "Notes with leaked key sk-1234567890abcdef123456 and clean white-box S-box layout.",
				Stars:    250,
				Language: "C++",
				Author:   "re-lab",
			},
			{
				ID:      "arxiv-sel-2",
				Source:  intel.SourceArXiv,
				Title:   "White-Box Cryptography Analysis " + strings.Repeat("detail ", 1600),
				URL:     "https://arxiv.org/abs/2502.12345",
				Summary: strings.Repeat("Long abstract text about S-box recovery. ", 400),
			},
		},
	}

	prompt := FormatCuratedContextPrompt(curated)
	if !strings.Contains(prompt, "### Operator-Selected External References (Verify Before Relying)") {
		t.Fatalf("missing expected SelectedIntel section heading in curated prompt:\n%s", prompt)
	}
	if strings.Contains(prompt, "sk-1234567890abcdef123456") {
		t.Fatalf("secret leaked in FormatCuratedContextPrompt SelectedIntel block")
	}
	if !strings.Contains(prompt, "re-lab/aes-whitebox-notes") {
		t.Fatalf("missing selected GitHub lead in curated prompt")
	}
	if utf8.RuneCountInString(prompt) > maxCuratedContextPromptRunes {
		t.Fatalf("curated prompt rune count %d exceeded cap %d", utf8.RuneCountInString(prompt), maxCuratedContextPromptRunes)
	}

	// 2. RunSwarm with pre-selected SelectedIntel skips redundant Auto-Scout and records HandoffHistory.IntelCount.
	var mu sync.Mutex
	var capturedStaticPrompt string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, userPrompt, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		role := detectSwarmPromptRole(sysPrompt)
		if role == "synthesis" {
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"executive_summary": "Done",
				"overall_verdict":   "confirmed",
			}), "", 20, 10)
			return
		}
		if role == SwarmRoleStatic {
			mu.Lock()
			capturedStaticPrompt = userPrompt
			mu.Unlock()
		}
		writeOpenAIMockResp(w, mustJSON(t, map[string]any{
			"action":     "finish",
			"summary":    "Completed " + role,
			"verdict":    "confirmed",
			"confidence": 0.9,
		}), "", 20, 10)
	})

	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "p-sel", "SelectedIntelMock", baseURL, "mock-model", "test-key", true)

	mockIntel := &mockSwarmIntelSearcher{
		resp: &intel.SearchResponse{Items: []intel.IntelItem{{Title: "should-not-run"}}},
	}
	runner.SetIntelSearcher(mockIntel)

	sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:        "case-oneshot-preselected",
		Goal:          "Analyze white-box AES signature",
		ExecutionMode: SwarmExecOneShot,
		CuratedContext: &SwarmCuratedContext{
			SourceRole: "external_intel",
			SelectedIntel: []intel.IntelItem{
				{
					ID:      "gh-pre-1",
					Source:  intel.SourceGitHub,
					Title:   "crypto-team/wb-aes-study",
					URL:     "https://github.com/crypto-team/wb-aes-study",
					Summary: "Pre-selected operator lead from preview",
					Stars:   88,
				},
			},
		},
	}, nil, nil)
	if err != nil {
		t.Fatalf("RunSwarm with pre-selected intel failed: %v", err)
	}

	mockIntel.mu.Lock()
	calls := mockIntel.calls
	mockIntel.mu.Unlock()
	if calls != 0 {
		t.Fatalf("expected Auto-Scout to skip when SelectedIntel already supplied, got %d calls", calls)
	}
	if len(sess.HandoffHistory) != 1 || sess.HandoffHistory[0].IntelCount != 1 {
		t.Fatalf("expected HandoffHistory[0].IntelCount=1, got %+v", sess.HandoffHistory)
	}
	if len(sess.IntelLeads) != 1 || sess.IntelLeads[0].Title != "crypto-team/wb-aes-study" {
		t.Fatalf("expected SelectedIntel persisted to sess.IntelLeads, got %+v", sess.IntelLeads)
	}
	if !strings.Contains(capturedStaticPrompt, "### Operator-Selected External References (Verify Before Relying)") ||
		!strings.Contains(capturedStaticPrompt, "crypto-team/wb-aes-study") {
		t.Fatalf("expected pre-selected intel in static-analyst prompt:\n%s", capturedStaticPrompt)
	}
}
