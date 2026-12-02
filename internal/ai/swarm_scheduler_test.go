package ai

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSwarmAdaptiveColdStartDependencyOrder(t *testing.T) {
	var seq atomic.Int64
	var mu sync.Mutex
	startSeq := make(map[string]int64)
	finishSeq := make(map[string]int64)
	var inFlight atomic.Int32
	var peakInFlight atomic.Int32

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, _, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		role := detectSwarmPromptRole(sysPrompt)
		if role == "synthesis" {
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"executive_summary": "Adaptive cold-start executed in strict dependency order.",
				"phase_progress": map[string]string{
					"static":  "confirmed",
					"dynamic": "confirmed",
					"algo":    "confirmed",
					"deploy":  "confirmed",
				},
				"deployment_ready": true,
				"overall_verdict":  "confirmed",
			}), "", 40, 20)
			return
		}

		cur := inFlight.Add(1)
		for {
			prev := peakInFlight.Load()
			if cur <= prev || peakInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)

		s := seq.Add(1)
		mu.Lock()
		if _, ok := startSeq[role]; !ok {
			startSeq[role] = s
		}
		mu.Unlock()

		// Brief pause so any accidental concurrent sibling would overlap.
		time.Sleep(15 * time.Millisecond)

		var bb []map[string]any
		switch role {
		case SwarmRoleStatic:
			bb = []map[string]any{{"kind": "symbol", "title": "nativeSign", "value": "libsign.so!0x1200"}}
		case SwarmRoleDynamic:
			bb = []map[string]any{{"kind": "hook", "title": "X-Sign", "value": "X-Sign=abcd1234"}}
		case SwarmRoleAlgo:
			bb = []map[string]any{{"kind": "parity", "title": "Parity", "value": "EXACT_MATCH"}}
		case SwarmRoleDeploy:
			bb = []map[string]any{{"kind": "deploy", "title": "Dockerfile", "value": "/tmp/Dockerfile"}}
		}

		f := seq.Add(1)
		mu.Lock()
		finishSeq[role] = f
		mu.Unlock()

		writeOpenAIMockResp(w, mustJSON(t, map[string]any{
			"thought":      role + " completed",
			"plan":         "Finish " + role,
			"action":       "finish",
			"summary":      role + " finished cleanly.",
			"key_findings": []string{role + " verified"},
			"verdict":      "confirmed",
			"confidence":   0.95,
			"blackboard":   bb,
		}), "", 30, 15)
	})

	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "p-adapt", "AdaptiveModel", baseURL, "gpt-4.1", "sk-adapt-secret", true)

	var evMu sync.Mutex
	var schedEvents []SwarmEvent
	sawInitialWaiting := false

	reporterOff := false
	sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:           "case-adaptive-cold",
		Goal:             "End-to-end adaptive cold-start RE",
		ExecutionMode:    "", // default MUST normalize to SwarmExecAdaptive!
		MaxConcurrency:   4,
		MaxStepsPerAgent: 4,
		Locale:           "zh-CN",
		ReporterEnabled:  &reporterOff,
	}, nil, func(ev SwarmEvent) {
		if ev.Phase == SwarmEventScheduleDecision {
			evMu.Lock()
			schedEvents = append(schedEvents, ev)
			if ev.Session != nil {
				for _, ln := range ev.Session.Lanes {
					if ln.Role == SwarmRoleDynamic && ln.Status == SwarmLaneStatusWaitingDeps {
						sawInitialWaiting = true
					}
				}
			}
			evMu.Unlock()
		}
	})
	if err != nil {
		t.Fatalf("RunSwarm adaptive cold start failed: %v", err)
	}

	if sess.ExecutionMode != SwarmExecAdaptive {
		t.Fatalf("default ExecutionMode = %q, want %q", sess.ExecutionMode, SwarmExecAdaptive)
	}
	if sess.Status != SwarmStatusCompleted {
		t.Fatalf("sess.Status = %q, want %q", sess.Status, SwarmStatusCompleted)
	}
	if peak := peakInFlight.Load(); peak != 1 {
		t.Fatalf("cold-start adaptive should never run downstream concurrently before upstream finishes: peakInFlight=%d, want 1", peak)
	}

	mu.Lock()
	stFin := finishSeq[SwarmRoleStatic]
	dyStart, dyFin := startSeq[SwarmRoleDynamic], finishSeq[SwarmRoleDynamic]
	alStart, alFin := startSeq[SwarmRoleAlgo], finishSeq[SwarmRoleAlgo]
	dpStart := startSeq[SwarmRoleDeploy]
	mu.Unlock()

	if !(stFin > 0 && dyStart > stFin) {
		t.Fatalf("dynamic-debugger started (%d) before static-analyst finished (%d)", dyStart, stFin)
	}
	if !(dyFin > 0 && alStart > dyFin) {
		t.Fatalf("algo-restorer started (%d) before dynamic-debugger finished (%d)", alStart, dyFin)
	}
	if !(alFin > 0 && dpStart > alFin) {
		t.Fatalf("service-deployer started (%d) before algo-restorer finished (%d)", dpStart, alFin)
	}

	evMu.Lock()
	schedCount := len(schedEvents)
	initWait := sawInitialWaiting
	evMu.Unlock()
	if schedCount < 4 {
		t.Fatalf("expected >= 4 schedule_decision events, got %d", schedCount)
	}
	if !initWait {
		t.Fatal("expected initial schedule_decision snapshot to show dynamic-debugger in waiting_deps")
	}

	for _, ln := range sess.Lanes {
		if ln.GateStatus != SwarmGateSatisfied {
			t.Errorf("lane %s GateStatus = %q, want %q", ln.Role, ln.GateStatus, SwarmGateSatisfied)
		}
		if strings.TrimSpace(ln.GateReason) == "" {
			t.Errorf("lane %s missing GateReason", ln.Role)
		}
	}
}

func TestSwarmAdaptiveDynamicHardwareBlockerHoldsDownstreamAndStopsInfiniteMode(t *testing.T) {
	var staticCalls atomic.Int32
	var dynamicCalls atomic.Int32
	var algoCalls atomic.Int32
	var deployCalls atomic.Int32

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, _, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		role := detectSwarmPromptRole(sysPrompt)
		switch role {
		case "synthesis":
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"executive_summary": "Static mapped JNI; dynamic paused on ABI mismatch; algo/deploy cleanly held.",
				"overall_verdict":   "conditional",
			}), "", 30, 15)
			return

		case SwarmRoleStatic:
			staticCalls.Add(1)
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Located JNI entry",
				"plan":         "Finish static",
				"action":       "finish",
				"summary":      "Found libsign.so!0x2040 (armeabi-v7a only).",
				"key_findings": []string{"JNI nativeSign @ libsign.so!0x2040"},
				"verdict":      "confirmed",
				"confidence":   0.95,
				"blackboard": []map[string]any{
					{"kind": "symbol", "title": "nativeSign", "value": "libsign.so!0x2040"},
				},
			}), "", 40, 20)
			return

		case SwarmRoleDynamic:
			call := dynamicCalls.Add(1)
			if call == 1 {
				// Pixel 7 Pro 32-bit vs 64-bit ABI hardware blocker -> ask_user!
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought":    "INSTALL_FAILED_NO_MATCHING_ABIS on 64-bit Pixel 7 Pro",
					"plan":       "Ask operator for arm64 APK or 32-bit device",
					"action":     "ask_user",
					"summary":    "Blocked: 32-bit APK cannot install on Pixel 7 Pro (64-bit only). Please provide an arm64 APK or 32-bit device serial.",
					"verdict":    "unproven",
					"confidence": 0.2,
				}), "", 35, 20)
				return
			}
			// Run 2 after operator swaps APK/device: succeeds!
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Installed arm64 APK and hooked nativeSign",
				"plan":         "Finish dynamic",
				"action":       "finish",
				"summary":      "Captured live X-Sign=cafebabe on POST https://api.demo.test/v1/sign.",
				"key_findings": []string{"X-Sign=cafebabe"},
				"verdict":      "confirmed",
				"confidence":   0.95,
				"blackboard": []map[string]any{
					{"kind": "hook", "title": "X-Sign", "value": "X-Sign=cafebabe"},
				},
			}), "", 35, 20)
			return

		case SwarmRoleAlgo:
			algoCalls.Add(1)
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Reconstructed signer",
				"plan":         "Finish algo",
				"action":       "finish",
				"summary":      "Verified HMAC-SHA256 parity == cafebabe.",
				"key_findings": []string{"Parity matched cafebabe"},
				"verdict":      "confirmed",
				"confidence":   0.98,
				"blackboard": []map[string]any{
					{"kind": "parity", "title": "Parity", "value": "MATCH cafebabe"},
				},
			}), "", 40, 20)
			return

		case SwarmRoleDeploy:
			deployCalls.Add(1)
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Exported gateway",
				"plan":         "Finish deploy",
				"action":       "finish",
				"summary":      "Deployed /gw/sign.",
				"key_findings": []string{"/gw/sign deployed"},
				"verdict":      "confirmed",
				"confidence":   0.99,
				"blackboard": []map[string]any{
					{"kind": "deploy", "title": "Bundle", "value": "/tmp/Dockerfile"},
				},
			}), "", 30, 15)
			return
		}
	})

	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "p-blk", "BlockerModel", baseURL, "gpt-4.1", "sk-blk-secret", true)

	reporterOff := false
	sess1, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:           "case-abi-blocker",
		Goal:             "Analyze APK and deploy signer",
		ExecutionMode:    SwarmExecAdaptive,
		InfiniteMode:     true, // MUST NOT spin Round 2 when blocked on human ask_user!
		MaxRounds:        4,
		MaxConcurrency:   4,
		MaxStepsPerAgent: 4,
		TargetAPK:        "/old/arm32.apk",
		DeviceSerial:     "pixel7pro-64",
		Locale:           "zh-CN",
		ReporterEnabled:  &reporterOff,
	}, nil, nil)
	if err != nil {
		t.Fatalf("Run 1 failed: %v", err)
	}

	if sess1.Status != SwarmStatusPaused {
		t.Fatalf("Run 1 status = %q, want %q", sess1.Status, SwarmStatusPaused)
	}
	if sess1.CurrentRound != 1 {
		t.Fatalf("InfiniteMode spun useless rounds on human blocker: CurrentRound = %d, want 1", sess1.CurrentRound)
	}
	if staticCalls.Load() != 1 || dynamicCalls.Load() != 1 {
		t.Fatalf("Run 1 calls = (static=%d, dynamic=%d), want (1, 1)", staticCalls.Load(), dynamicCalls.Load())
	}
	if algoCalls.Load() != 0 || deployCalls.Load() != 0 {
		t.Fatalf("downstream lanes wasted LLM calls despite dynamic blocker: algo=%d deploy=%d, want 0/0",
			algoCalls.Load(), deployCalls.Load())
	}
	if len(sess1.PendingQuestions) != 1 || sess1.PendingQuestions[0].Role != SwarmRoleDynamic || sess1.PendingQuestions[0].Kind != "ask_user" {
		t.Fatalf("expected 1 PendingQuestion for dynamic-debugger ask_user, got %+v", sess1.PendingQuestions)
	}

	laneByRole := make(map[string]SwarmAgentLane)
	for _, ln := range sess1.Lanes {
		laneByRole[ln.Role] = ln
	}
	if laneByRole[SwarmRoleAlgo].Status != SwarmLaneStatusBlockedDeps || laneByRole[SwarmRoleAlgo].GateStatus != SwarmGateBlocked {
		t.Fatalf("algo-restorer = (status=%q gate=%q), want (blocked_deps, blocked)",
			laneByRole[SwarmRoleAlgo].Status, laneByRole[SwarmRoleAlgo].GateStatus)
	}
	if laneByRole[SwarmRoleDeploy].Status != SwarmLaneStatusBlockedDeps || laneByRole[SwarmRoleDeploy].GateStatus != SwarmGateBlocked {
		t.Fatalf("service-deployer = (status=%q gate=%q), want (blocked_deps, blocked)",
			laneByRole[SwarmRoleDeploy].Status, laneByRole[SwarmRoleDeploy].GateStatus)
	}
	if !strings.Contains(laneByRole[SwarmRoleAlgo].GateReason, "动态调试") {
		t.Errorf("algo-restorer GateReason missing zh-CN explanation: %q", laneByRole[SwarmRoleAlgo].GateReason)
	}

	// Verify sidecar reporter deterministic fallback & prompt surface blocked_deps + GateReason.
	detReport := buildDeterministicProgressReport(sess1, 1, 500, 0, SwarmReportTriggerManual, "zh-CN", "test-model", true, nil)
	if !strings.Contains(detReport.LaneDigests[SwarmRoleAlgo], "blocked_deps") {
		t.Errorf("reporter LaneDigests[algo] missing blocked_deps: %q", detReport.LaneDigests[SwarmRoleAlgo])
	}
	if !strings.Contains(detReport.OverallSummary, "门控暂缓") {
		t.Errorf("reporter OverallSummary missing gated lanes summary: %q", detReport.OverallSummary)
	}
	repPrompt := buildSwarmReporterUserPrompt(sess1, nil, 500, SwarmReportTriggerManual, true)
	if !strings.Contains(repPrompt, "gate=blocked") || !strings.Contains(repPrompt, "gate_reason:") {
		t.Errorf("reporter LLM user prompt missing gate/gate_reason:\n%s", repPrompt)
	}

	// Run 2: Operator swaps APK + device and resumes -> static preserved, dynamic succeeds -> algo & deploy unlock cleanly!
	sess2, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:          "case-abi-blocker",
		Resume:          true,
		TargetAPK:       "/new/arm64.apk",
		DeviceSerial:    "emu-32",
		Locale:          "zh-CN",
		ReporterEnabled: &reporterOff,
	}, nil, nil)
	if err != nil {
		t.Fatalf("Run 2 resume failed: %v", err)
	}
	if sess2.Status != SwarmStatusCompleted {
		t.Fatalf("Run 2 status = %q, want %q", sess2.Status, SwarmStatusCompleted)
	}
	if staticCalls.Load() != 1 {
		t.Errorf("completed static-analyst should not re-run on pure Resume: staticCalls=%d, want 1", staticCalls.Load())
	}
	if dynamicCalls.Load() != 2 || algoCalls.Load() != 1 || deployCalls.Load() != 1 {
		t.Fatalf("Run 2 expected dynamic=2 algo=1 deploy=1, got (%d, %d, %d)",
			dynamicCalls.Load(), algoCalls.Load(), deployCalls.Load())
	}
}

func TestSwarmAdaptiveAlgoUnprovenHoldsServiceDeployer(t *testing.T) {
	var deployCalls atomic.Int32

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, _, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		role := detectSwarmPromptRole(sysPrompt)
		switch role {
		case "synthesis":
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"executive_summary": "Algo unproven; service-deployer safely held to avoid stub code.",
				"overall_verdict":   "conditional",
			}), "", 20, 10)
		case SwarmRoleStatic:
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Mapped static", "plan": "Finish", "action": "finish",
				"summary": "Mapped libsign.so!0x1000.", "verdict": "confirmed",
				"blackboard": []map[string]any{{"kind": "symbol", "title": "fn", "value": "libsign.so!0x1000"}},
			}), "", 20, 10)
		case SwarmRoleDynamic:
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Captured dynamic", "plan": "Finish", "action": "finish",
				"summary": "Captured sample header.", "verdict": "confirmed",
				"blackboard": []map[string]any{{"kind": "hook", "title": "sig", "value": "sig=1234"}},
			}), "", 20, 10)
		case SwarmRoleAlgo:
			// Explicitly returns unproven WITHOUT verifying algo_reproduced or parity_verified!
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":    "Custom white-box obfuscation could not be reproduced",
				"plan":       "Report unproven",
				"action":     "finish",
				"summary":    "Unable to reproduce white-box signing routine yet.",
				"verdict":    "unproven",
				"confidence": 0.2,
			}), "", 20, 10)
		case SwarmRoleDeploy:
			deployCalls.Add(1)
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "stub", "plan": "stub", "action": "finish", "summary": "stub", "verdict": "confirmed",
			}), "", 20, 10)
		}
	})

	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "p-unp", "UnprovenModel", baseURL, "gpt-4.1", "sk-unp-secret", true)

	reporterOff := false
	sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:          "case-algo-unproven",
		Goal:            "Recover white-box signer and deploy",
		ExecutionMode:   SwarmExecAdaptive,
		Locale:          "zh-CN",
		ReporterEnabled: &reporterOff,
	}, nil, nil)
	if err != nil {
		t.Fatalf("RunSwarm failed: %v", err)
	}
	if deployCalls.Load() != 0 {
		t.Fatalf("service-deployer should NOT be invoked when algo is unproven; got %d calls", deployCalls.Load())
	}
	if sess.Status != SwarmStatusCompleted {
		t.Fatalf("expected non-fatal completed status when 3 upstream lanes ran and deploy was cleanly held, got %q", sess.Status)
	}

	var deployLane SwarmAgentLane
	for _, ln := range sess.Lanes {
		if ln.Role == SwarmRoleDeploy {
			deployLane = ln
		}
	}
	if deployLane.Status != SwarmLaneStatusBlockedDeps || deployLane.GateStatus != SwarmGateBlocked {
		t.Fatalf("service-deployer = (status=%q, gate=%q), want (blocked_deps, blocked)", deployLane.Status, deployLane.GateStatus)
	}
	if !strings.Contains(deployLane.GateReason, "算法还原") {
		t.Errorf("service-deployer GateReason = %q, expected explanation about algo verification", deployLane.GateReason)
	}
}

func TestSwarmAdaptiveRound2AndResumeSafeConcurrency(t *testing.T) {
	t.Run("round2_concurrent_when_static_anchors_verified", func(t *testing.T) {
		var (
			staticRound1Done atomic.Bool
			dynR1AfterStatic atomic.Bool
			r2InFlight       atomic.Int32
			r2PeakInFlight   atomic.Int32
			r2Arrived        atomic.Int32
			r2Barrier        = make(chan struct{})
			r2BarrierOnce    sync.Once
			staticCalls      atomic.Int32
			dynamicCalls     atomic.Int32
		)

		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, sysPrompt, userPrompt, err := decodeOpenAIRequest(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			role := detectSwarmPromptRole(sysPrompt)
			if role == "synthesis" {
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"executive_summary": "Round 1 sequential, Round 2 safely concurrent.",
					"overall_verdict":   "confirmed",
				}), "", 20, 10)
				return
			}

			isRound2 := strings.Contains(userPrompt, "Current Convergence Round: #2")
			if isRound2 {
				cur := r2InFlight.Add(1)
				for {
					prev := r2PeakInFlight.Load()
					if cur <= prev || r2PeakInFlight.CompareAndSwap(prev, cur) {
						break
					}
				}
				if r2Arrived.Add(1) >= 2 {
					r2BarrierOnce.Do(func() { close(r2Barrier) })
				}
				select {
				case <-r2Barrier:
				case <-r.Context().Done():
					r2InFlight.Add(-1)
					return
				case <-time.After(3 * time.Second):
				}
				r2InFlight.Add(-1)
			}

			switch role {
			case SwarmRoleStatic:
				c := staticCalls.Add(1)
				if c == 1 {
					time.Sleep(15 * time.Millisecond)
					staticRound1Done.Store(true)
					// Round 1 verifies static_mapped via symbol Blackboard entry, finishes conditional so Round 2 refines!
					writeOpenAIMockResp(w, mustJSON(t, map[string]any{
						"thought":    "Found primary JNI symbol; need Round 2 deep check",
						"plan":       "Publish Round 1 anchor",
						"action":     "finish",
						"summary":    "Primary JNI symbol mapped in Round 1.",
						"verdict":    "conditional",
						"confidence": 0.7,
						"blackboard": []map[string]any{
							{"kind": "symbol", "title": "nativeSign", "value": "libsign.so!0x4000"},
						},
					}), "", 25, 12)
					return
				}
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought": "Refined static constants in Round 2", "plan": "Finish", "action": "finish",
					"summary": "Confirmed static constants in Round 2.", "verdict": "confirmed", "confidence": 0.96,
				}), "", 25, 12)

			case SwarmRoleDynamic:
				c := dynamicCalls.Add(1)
				if c == 1 {
					dynR1AfterStatic.Store(staticRound1Done.Load())
					writeOpenAIMockResp(w, mustJSON(t, map[string]any{
						"thought": "Partial hook in Round 1", "plan": "Finish Round 1", "action": "finish",
						"summary": "Hooked entry in Round 1; need Round 2 extra sample.", "verdict": "conditional", "confidence": 0.65,
					}), "", 25, 12)
					return
				}
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought": "Confirmed runtime trace in Round 2", "plan": "Finish", "action": "finish",
					"summary": "Dynamic runtime confirmed in Round 2.", "verdict": "confirmed", "confidence": 0.97,
					"blackboard": []map[string]any{
						{"kind": "hook", "title": "Live Trace", "value": "X-Sign=99887766"},
					},
				}), "", 25, 12)
			}
		})

		runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
		addSwarmTestProfile(t, store, "p-r2", "Round2Model", baseURL, "gpt-4.1", "sk-r2-secret", true)

		reporterOff := false
		sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
			CaseID:           "case-adaptive-r2",
			Goal:             "Verify Round 1 sequential then Round 2 safe parallel refinement",
			ExecutionMode:    SwarmExecAdaptive,
			Roles:            []string{SwarmRoleStatic, SwarmRoleDynamic},
			MaxConcurrency:   2,
			MaxStepsPerAgent: 4,
			InfiniteMode:     true,
			MaxRounds:        3,
			Locale:           "zh-CN",
			ReporterEnabled:  &reporterOff,
		}, nil, nil)
		if err != nil {
			t.Fatalf("RunSwarm failed: %v", err)
		}
		if sess.Status != SwarmStatusCompleted || sess.CurrentRound != 2 {
			t.Fatalf("expected completed at round 2, got status=%q round=%d", sess.Status, sess.CurrentRound)
		}
		if !dynR1AfterStatic.Load() {
			t.Fatal("Round 1 dynamic-debugger started before static-analyst completed!")
		}
		if peak := r2PeakInFlight.Load(); peak < 2 {
			t.Fatalf("Round 2 adaptive mode should run static+dynamic concurrently once static anchors are verified: peak=%d, want >= 2", peak)
		}
	})

	t.Run("resume_concurrent_when_static_anchors_already_verified", func(t *testing.T) {
		var (
			resumeInFlight    atomic.Int32
			resumePeak        atomic.Int32
			resumeArrived     atomic.Int32
			resumeBarrier     = make(chan struct{})
			resumeBarrierOnce sync.Once
		)

		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, sysPrompt, userPrompt, err := decodeOpenAIRequest(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			role := detectSwarmPromptRole(sysPrompt)
			if role == "synthesis" {
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"executive_summary": "Resumed concurrently with verified static anchors.",
					"overall_verdict":   "confirmed",
				}), "", 20, 10)
				return
			}

			isFollowUp := strings.Contains(userPrompt, "Deepen both static and dynamic")
			if isFollowUp {
				cur := resumeInFlight.Add(1)
				for {
					prev := resumePeak.Load()
					if cur <= prev || resumePeak.CompareAndSwap(prev, cur) {
						break
					}
				}
				if resumeArrived.Add(1) >= 2 {
					resumeBarrierOnce.Do(func() { close(resumeBarrier) })
				}
				select {
				case <-resumeBarrier:
				case <-r.Context().Done():
					resumeInFlight.Add(-1)
					return
				case <-time.After(3 * time.Second):
				}
				resumeInFlight.Add(-1)
			}

			if role == SwarmRoleStatic {
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought": "Static OK", "plan": "Finish", "action": "finish",
					"summary": "Static symbol libsign.so!0x5000 mapped.", "verdict": "confirmed",
					"blackboard": []map[string]any{{"kind": "symbol", "title": "sign", "value": "libsign.so!0x5000"}},
				}), "", 20, 10)
				return
			}
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Dynamic OK", "plan": "Finish", "action": "finish",
				"summary": "Dynamic hook captured.", "verdict": "confirmed",
				"blackboard": []map[string]any{{"kind": "hook", "title": "hook", "value": "X-Sign=1122"}},
			}), "", 20, 10)
		})

		runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
		addSwarmTestProfile(t, store, "p-res", "ResumeModel", baseURL, "gpt-4.1", "sk-res-secret", true)

		reporterOff := false
		// Run 1: cold start establishes verified static anchors on Blackboard.
		sess1, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
			CaseID:          "case-adaptive-resume",
			Goal:            "Initial static + dynamic",
			ExecutionMode:   SwarmExecAdaptive,
			Roles:           []string{SwarmRoleStatic, SwarmRoleDynamic},
			MaxConcurrency:  2,
			ReporterEnabled: &reporterOff,
		}, nil, nil)
		if err != nil || sess1.Status != SwarmStatusCompleted {
			t.Fatalf("Run 1 failed: err=%v sess=%+v", err, sess1)
		}

		// Run 2: Resume with FollowUp running both static and dynamic -> safe parallel execution!
		sess2, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
			CaseID:          "case-adaptive-resume",
			Resume:          true,
			FollowUp:        "Deepen both static and dynamic checks",
			ExecutionMode:   SwarmExecAdaptive,
			MaxConcurrency:  2,
			ReporterEnabled: &reporterOff,
		}, nil, nil)
		if err != nil || sess2.Status != SwarmStatusCompleted {
			t.Fatalf("Run 2 resume failed: err=%v sess=%+v", err, sess2)
		}
		if peak := resumePeak.Load(); peak < 2 {
			t.Fatalf("expected Resume with verified static anchors to run static+dynamic concurrently: peak=%d, want >= 2", peak)
		}
	})
}

func TestSwarmAdaptiveOfflineStaticCryptoUnlocksAlgoWhenDynamicErrors(t *testing.T) {
	var algoCalls atomic.Int32

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, _, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		role := detectSwarmPromptRole(sysPrompt)
		switch role {
		case "synthesis":
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"executive_summary": "Static extracted full crypto constants; algo restored offline despite dynamic failure.",
				"overall_verdict":   "confirmed",
			}), "", 20, 10)
		case SwarmRoleStatic:
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Extracted full AES-128-CBC key + IV + JNI symbol",
				"plan":    "Publish rich static crypto evidence",
				"action":  "finish",
				"summary": "Extracted complete static AES-128-CBC routine and hardcoded key from .rodata.",
				"verdict": "confirmed",
				"blackboard": []map[string]any{
					{"kind": "symbol", "title": "encrypt_buf", "value": "libsec.so!0x3100"},
					{"kind": "crypto", "title": "AES-128-CBC Key", "value": "key=00112233445566778899aabbccddeeff iv=0102030405060708090a0b0c0d0e0f10"},
				},
			}), "", 30, 15)
		case SwarmRoleDynamic:
			// Simulate provider/runtime error (no USB device, no ask_user).
			http.Error(w, `{"error":{"message":"no adb device available"}}`, http.StatusBadRequest)
		case SwarmRoleAlgo:
			algoCalls.Add(1)
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Offline reconstruction from static AES constants",
				"plan":    "Finish offline algo",
				"action":  "finish",
				"summary": "Reconstructed offline AES-128-CBC script from static .rodata key.",
				"verdict": "confirmed",
				"blackboard": []map[string]any{
					{"kind": "parity", "title": "Offline test vector", "value": "MATCH"},
				},
			}), "", 30, 15)
		}
	})

	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
	runner.retryBaseDelay = 2 * time.Millisecond
	runner.retryMaxDelay = 5 * time.Millisecond
	addSwarmTestProfile(t, store, "p-off", "OfflineModel", baseURL, "gpt-4.1", "sk-off-secret", true)

	reporterOff := false
	sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:          "case-offline-crypto",
		Goal:            "Restore crypto offline if dynamic fails",
		ExecutionMode:   SwarmExecAdaptive,
		Roles:           []string{SwarmRoleStatic, SwarmRoleDynamic, SwarmRoleAlgo},
		Locale:          "zh-CN",
		ReporterEnabled: &reporterOff,
	}, nil, nil)
	if err != nil {
		t.Fatalf("RunSwarm failed: %v", err)
	}
	if algoCalls.Load() != 1 {
		t.Fatalf("expected algo-restorer to run via offline static crypto evidence, got %d calls", algoCalls.Load())
	}
	if sess.Status != SwarmStatusCompleted {
		t.Fatalf("sess.Status = %q, want %q", sess.Status, SwarmStatusCompleted)
	}
	for _, ln := range sess.Lanes {
		if ln.Role == SwarmRoleAlgo {
			if ln.GateStatus != SwarmGateSatisfied || !strings.Contains(ln.GateReason, "静态离线") {
				t.Errorf("expected offline static gate reason on algo-restorer, got status=%q reason=%q", ln.GateStatus, ln.GateReason)
			}
		}
	}
}

func TestSwarmExplicitConcurrentModeAndStagedSequentialMode(t *testing.T) {
	t.Run("explicit_concurrent_runs_all_4_lanes_together", func(t *testing.T) {
		var inFlight atomic.Int32
		var peak atomic.Int32
		var arrived atomic.Int32
		barrier := make(chan struct{})
		var once sync.Once

		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, sysPrompt, _, _ := decodeOpenAIRequest(r)
			role := detectSwarmPromptRole(sysPrompt)
			if role == "synthesis" {
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"executive_summary": "All 4 concurrent.", "overall_verdict": "confirmed",
				}), "", 15, 10)
				return
			}
			cur := inFlight.Add(1)
			for {
				prev := peak.Load()
				if cur <= prev || peak.CompareAndSwap(prev, cur) {
					break
				}
			}
			if arrived.Add(1) >= 4 {
				once.Do(func() { close(barrier) })
			}
			select {
			case <-barrier:
			case <-r.Context().Done():
				inFlight.Add(-1)
				return
			case <-time.After(3 * time.Second):
			}
			inFlight.Add(-1)
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": role, "plan": "finish", "action": "finish",
				"summary": role + " ok", "verdict": "confirmed",
			}), "", 15, 10)
		})

		runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
		addSwarmTestProfile(t, store, "p-conc", "Conc", baseURL, "gpt-4.1", "sk-conc", true)
		reporterOff := false
		sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
			CaseID:          "case-explicit-concurrent",
			Goal:            "Run all 4 concurrently",
			ExecutionMode:   SwarmExecConcurrent,
			MaxConcurrency:  4,
			ReporterEnabled: &reporterOff,
		}, nil, nil)
		if err != nil {
			t.Fatalf("RunSwarm concurrent failed: %v", err)
		}
		if sess.Status != SwarmStatusCompleted {
			t.Fatalf("status = %q, want completed", sess.Status)
		}
		if p := peak.Load(); p < 4 {
			t.Fatalf("explicit concurrent expected peak >= 4, got %d", p)
		}
	})

	t.Run("staged_mode_strictly_sequential_even_in_round2", func(t *testing.T) {
		var inFlight atomic.Int32
		var peak atomic.Int32
		var mu sync.Mutex
		var order []string
		var staticCount atomic.Int32
		var dynamicCount atomic.Int32

		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, sysPrompt, _, _ := decodeOpenAIRequest(r)
			role := detectSwarmPromptRole(sysPrompt)
			if role == "synthesis" {
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"executive_summary": "Staged strictly sequential.", "overall_verdict": "confirmed",
				}), "", 15, 10)
				return
			}
			cur := inFlight.Add(1)
			for {
				prev := peak.Load()
				if cur <= prev || peak.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer inFlight.Add(-1)

			time.Sleep(10 * time.Millisecond)

			mu.Lock()
			order = append(order, role)
			mu.Unlock()

			if role == SwarmRoleStatic {
				c := staticCount.Add(1)
				verdict := "conditional"
				if c >= 2 {
					verdict = "confirmed"
				}
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought": "static", "plan": "finish", "action": "finish",
					"summary": fmt.Sprintf("static #%d", c), "verdict": verdict,
					"blackboard": []map[string]any{{"kind": "symbol", "title": "s", "value": "0x1000"}},
				}), "", 15, 10)
				return
			}
			c := dynamicCount.Add(1)
			verdict := "conditional"
			if c >= 2 {
				verdict = "confirmed"
			}
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "dynamic", "plan": "finish", "action": "finish",
				"summary": fmt.Sprintf("dynamic #%d", c), "verdict": verdict,
				"blackboard": []map[string]any{{"kind": "hook", "title": "h", "value": "sig=ok"}},
			}), "", 15, 10)
		})

		runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
		addSwarmTestProfile(t, store, "p-stg", "Staged", baseURL, "gpt-4.1", "sk-stg", true)
		reporterOff := false
		sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
			CaseID:          "case-staged-r2",
			Goal:            "Staged sequential across rounds",
			ExecutionMode:   SwarmExecStaged,
			Roles:           []string{SwarmRoleStatic, SwarmRoleDynamic},
			MaxConcurrency:  4,
			InfiniteMode:    true,
			MaxRounds:       3,
			ReporterEnabled: &reporterOff,
		}, nil, nil)
		if err != nil {
			t.Fatalf("RunSwarm staged failed: %v", err)
		}
		if sess.Status != SwarmStatusCompleted || sess.CurrentRound != 2 {
			t.Fatalf("expected completed at round 2, got status=%q round=%d", sess.Status, sess.CurrentRound)
		}
		if p := peak.Load(); p != 1 {
			t.Fatalf("staged mode must NEVER exceed peak=1 even in Round 2; got %d", p)
		}
		mu.Lock()
		gotOrder := append([]string(nil), order...)
		mu.Unlock()
		wantOrder := []string{SwarmRoleStatic, SwarmRoleDynamic, SwarmRoleStatic, SwarmRoleDynamic}
		if len(gotOrder) != len(wantOrder) {
			t.Fatalf("order = %v, want %v", gotOrder, wantOrder)
		}
		for i := range wantOrder {
			if gotOrder[i] != wantOrder[i] {
				t.Fatalf("order[%d] = %q, want %q (full=%v)", i, gotOrder[i], wantOrder[i], gotOrder)
			}
		}
	})
}

func TestEvaluateLaneGateAndDetachedNormalization(t *testing.T) {
	allRoles := map[string]bool{
		SwarmRoleStatic:  true,
		SwarmRoleDynamic: true,
		SwarmRoleAlgo:    true,
		SwarmRoleDeploy:  true,
	}

	// 1. Cold session: static ready, others waiting.
	coldSess := &SwarmSession{
		ExecutionMode: SwarmExecAdaptive,
		CurrentRound:  1,
		Milestones:    defaultSwarmMilestones(),
		Lanes: []SwarmAgentLane{
			{Role: SwarmRoleStatic, Status: SwarmLaneStatusPending},
			{Role: SwarmRoleDynamic, Status: SwarmLaneStatusPending},
			{Role: SwarmRoleAlgo, Status: SwarmLaneStatusPending},
			{Role: SwarmRoleDeploy, Status: SwarmLaneStatusPending},
		},
	}
	if g := EvaluateLaneGate(SwarmRoleStatic, coldSess, allRoles, "en"); g.GateStatus != SwarmGateReady || len(g.DependsOn) != 0 {
		t.Fatalf("static cold gate = %+v, want ready with no deps", g)
	}
	if g := EvaluateLaneGate(SwarmRoleDynamic, coldSess, allRoles, "zh-CN"); g.GateStatus != SwarmGateWaiting || len(g.DependsOn) != 1 || g.DependsOn[0] != SwarmRoleStatic {
		t.Fatalf("dynamic cold gate = %+v, want waiting on static-analyst", g)
	}
	if g := EvaluateLaneGate(SwarmRoleAlgo, coldSess, allRoles, "en"); g.GateStatus != SwarmGateWaiting || len(g.DependsOn) != 2 {
		t.Fatalf("algo cold gate = %+v, want waiting on static+dynamic", g)
	}
	if g := EvaluateLaneGate(SwarmRoleDeploy, coldSess, allRoles, "en"); g.GateStatus != SwarmGateWaiting || len(g.DependsOn) != 1 || g.DependsOn[0] != SwarmRoleAlgo {
		t.Fatalf("deploy cold gate = %+v, want waiting on algo-restorer", g)
	}

	// 2. Clone preserves DependsOn, GateStatus, GateReason without aliasing.
	orig := SwarmAgentLane{
		Role:       SwarmRoleAlgo,
		DependsOn:  []string{SwarmRoleStatic, SwarmRoleDynamic},
		GateStatus: SwarmGateBlocked,
		GateReason: "missing runtime keys",
	}
	cloned := orig.Clone()
	cloned.DependsOn[0] = "mutated"
	if orig.DependsOn[0] != SwarmRoleStatic || cloned.GateStatus != SwarmGateBlocked || cloned.GateReason != "missing runtime keys" {
		t.Fatalf("SwarmAgentLane.Clone() failed deep copy: orig=%+v cloned=%+v", orig, cloned)
	}

	// 3. normalizeDetachedSwarmStatus converts waiting_deps -> pending and preserves blocked_deps.
	detached := &SwarmSession{
		Status: SwarmStatusRunning,
		Lanes: []SwarmAgentLane{
			{Role: SwarmRoleStatic, Status: SwarmLaneStatusCompleted},
			{Role: SwarmRoleDynamic, Status: SwarmLaneStatusRunning},
			{Role: SwarmRoleAlgo, Status: SwarmLaneStatusWaitingDeps},
			{Role: SwarmRoleDeploy, Status: SwarmLaneStatusBlockedDeps, GateStatus: SwarmGateBlocked, GateReason: "held"},
		},
	}
	normalizeDetachedSwarmStatus(detached)
	if detached.Status != SwarmStatusPaused {
		t.Fatalf("detached session status = %q, want paused", detached.Status)
	}
	if detached.Lanes[1].Status != SwarmLaneStatusPaused {
		t.Errorf("running lane -> %q, want paused", detached.Lanes[1].Status)
	}
	if detached.Lanes[2].Status != SwarmLaneStatusPending {
		t.Errorf("waiting_deps lane -> %q, want pending", detached.Lanes[2].Status)
	}
	if detached.Lanes[3].Status != SwarmLaneStatusBlockedDeps {
		t.Errorf("blocked_deps lane -> %q, want blocked_deps preserved", detached.Lanes[3].Status)
	}
}
