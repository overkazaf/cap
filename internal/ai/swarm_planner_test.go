package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSwarmRoleTasksPromptInjectionPersistenceAndSingleRoleDispatch(t *testing.T) {
	var mu sync.Mutex
	seenPrompts := make(map[string][]string)
	var staticCalls, algoCalls atomic.Int32

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

		role := detectSwarmPromptRole(sysPrompt)
		mu.Lock()
		seenPrompts[role] = append(seenPrompts[role], userPrompt)
		mu.Unlock()

		var content string
		switch role {
		case SwarmRoleStatic:
			staticCalls.Add(1)
			raw, _ := json.Marshal(map[string]any{
				"thought":      "Map RegisterNatives table in libsign.so",
				"plan":         "Finish static assignment",
				"action":       "finish",
				"summary":      "Located nativeSign at libsign.so!0x1337.",
				"key_findings": []string{"libsign.so!0x1337 RegisterNatives"},
				"verdict":      "confirmed",
				"confidence":   0.94,
				"blackboard": []map[string]any{
					{
						"kind":     "symbol",
						"title":    "nativeSign RVA",
						"value":    "libsign.so!0x1337",
						"evidence": "ELF JNI_OnLoad",
					},
				},
			})
			content = string(raw)

		case SwarmRoleAlgo:
			algoCalls.Add(1)
			raw, _ := json.Marshal(map[string]any{
				"thought":      "Reproduce HMAC-SHA256 signer for /v2/order",
				"plan":         "Finish algo assignment",
				"action":       "finish",
				"summary":      "Recovered HMAC-SHA256 signing pipeline with 100% parity.",
				"key_findings": []string{"HMAC-SHA256(canonical + salt) verified"},
				"verdict":      "confirmed",
				"confidence":   0.96,
				"blackboard": []map[string]any{
					{
						"kind":     "parity",
						"title":    "Order signature parity",
						"value":    "HMAC-SHA256 exact match",
						"evidence": "verify_parity passed",
					},
				},
			})
			content = string(raw)

		case "synthesis":
			raw, _ := json.Marshal(map[string]any{
				"executive_summary": "Role tasks executed cleanly.",
				"overall_verdict":   "confirmed",
			})
			content = string(raw)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-roletasks",
			"model":   body.Model,
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": content}}},
			"usage":   map[string]any{"prompt_tokens": 40, "completion_tokens": 25, "total_tokens": 65},
		})
	})

	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "p-master", "Master Profile", baseURL, "gpt-4.1", "sk-master-secret-999999", true)

	reporterOff := false
	// Run 1: full run with alias role key ("static") and secret inside RoleTasks to test canonicalization & redaction.
	sess1, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:           "case-roletasks",
		Goal:             "Recover /v2/order X-Sign",
		ExecutionMode:    SwarmExecStaged,
		Roles:            []string{SwarmRoleStatic, SwarmRoleAlgo},
		MaxStepsPerAgent: 3,
		ReporterEnabled:  &reporterOff,
		RoleTasks: map[string]string{
			"static":      "Inspect libsign.so JNI_OnLoad and avoid leaking Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
			SwarmRoleAlgo: "Reproduce /v2/order HMAC-SHA256 signer from static symbols",
		},
	}, nil, nil)
	if err != nil {
		t.Fatalf("RunSwarm #1: %v", err)
	}
	if sess1.Status != SwarmStatusCompleted {
		t.Fatalf("Run #1 status = %q, want completed", sess1.Status)
	}
	if staticCalls.Load() != 1 || algoCalls.Load() != 1 {
		t.Fatalf("Run #1 calls static=%d algo=%d, want 1, 1", staticCalls.Load(), algoCalls.Load())
	}

	// Verify canonicalized RoleTasks persisted & secret redacted on both session and lane.
	staticTask := sess1.RoleTasks[SwarmRoleStatic]
	if staticTask == "" || !strings.Contains(staticTask, "libsign.so JNI_OnLoad") {
		t.Fatalf("expected canonical static-analyst task, got %q (map=%+v)", staticTask, sess1.RoleTasks)
	}
	if strings.Contains(staticTask, "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9") {
		t.Fatalf("expected JWT secret to be redacted in RoleTasks, got %q", staticTask)
	}

	// Verify Clone deep-copies RoleTasks and AssignedTask.
	cloned := sess1.Clone()
	cloned.RoleTasks[SwarmRoleStatic] = "mutated"
	cloned.Lanes[0].AssignedTask = "mutated-lane"
	if sess1.RoleTasks[SwarmRoleStatic] == "mutated" || sess1.Lanes[0].AssignedTask == "mutated-lane" {
		t.Fatalf("SwarmSession.Clone() did not deep-copy RoleTasks/AssignedTask")
	}

	// Verify disk persistence via GetSession.
	persisted, err := runner.GetSession("case-roletasks")
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if persisted.RoleTasks[SwarmRoleAlgo] != "Reproduce /v2/order HMAC-SHA256 signer from static symbols" {
		t.Fatalf("persisted RoleTasks[algo] = %q", persisted.RoleTasks[SwarmRoleAlgo])
	}
	laneByRole := make(map[string]SwarmAgentLane)
	for _, ln := range persisted.Lanes {
		laneByRole[ln.Role] = ln
	}
	if laneByRole[SwarmRoleStatic].AssignedTask != staticTask {
		t.Fatalf("persisted static lane AssignedTask = %q, want %q", laneByRole[SwarmRoleStatic].AssignedTask, staticTask)
	}
	if laneByRole[SwarmRoleAlgo].AssignedTask != persisted.RoleTasks[SwarmRoleAlgo] {
		t.Fatalf("persisted algo lane AssignedTask = %q, want %q", laneByRole[SwarmRoleAlgo].AssignedTask, persisted.RoleTasks[SwarmRoleAlgo])
	}

	// Verify prompt injection marker in both roles' user prompts.
	mu.Lock()
	staticPrompt := seenPrompts[SwarmRoleStatic][0]
	algoPrompt := seenPrompts[SwarmRoleAlgo][0]
	mu.Unlock()
	const marker = "[MASTER COMMANDER ASSIGNED TASK FOR THIS SUB-MODULE]"
	if !strings.Contains(staticPrompt, marker) || !strings.Contains(staticPrompt, "libsign.so JNI_OnLoad") {
		t.Errorf("static prompt missing assigned task injection:\n%s", staticPrompt)
	}
	if !strings.Contains(algoPrompt, marker) || !strings.Contains(algoPrompt, "Reproduce /v2/order HMAC-SHA256 signer") {
		t.Errorf("algo prompt missing assigned task injection:\n%s", algoPrompt)
	}

	// Run 2: Targeted single-role dispatch WITHOUT Resume=true or FollowUp!
	// Must execute ONLY algo-restorer with updated RoleTasks while preserving static-analyst's persisted state!
	sess2, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:           "case-roletasks",
		TargetRoles:      []string{SwarmRoleAlgo},
		MaxStepsPerAgent: 3,
		ReporterEnabled:  &reporterOff,
		RoleTasks: map[string]string{
			SwarmRoleAlgo: "Verify /v2/order v2 salt rotation edge case",
		},
	}, nil, nil)
	if err != nil {
		t.Fatalf("RunSwarm #2 single-role dispatch: %v", err)
	}
	if sess2.Status != SwarmStatusCompleted {
		t.Fatalf("Run #2 status = %q, want completed", sess2.Status)
	}
	if staticCalls.Load() != 1 {
		t.Fatalf("static-analyst must NOT re-run on TargetRoles=[algo-restorer]; got staticCalls=%d", staticCalls.Load())
	}
	if algoCalls.Load() != 2 {
		t.Fatalf("expected algo-restorer to execute once more; got algoCalls=%d", algoCalls.Load())
	}

	lane2 := make(map[string]SwarmAgentLane)
	for _, ln := range sess2.Lanes {
		lane2[ln.Role] = ln
	}
	if lane2[SwarmRoleStatic].Conclusion != "Located nativeSign at libsign.so!0x1337." || lane2[SwarmRoleStatic].Status != SwarmLaneStatusCompleted {
		t.Fatalf("expected static-analyst persisted lane state preserved, got %+v", lane2[SwarmRoleStatic])
	}
	if lane2[SwarmRoleAlgo].AssignedTask != "Verify /v2/order v2 salt rotation edge case" {
		t.Fatalf("expected updated algo AssignedTask, got %q", lane2[SwarmRoleAlgo].AssignedTask)
	}
	mu.Lock()
	algoPrompt2 := seenPrompts[SwarmRoleAlgo][1]
	mu.Unlock()
	if !strings.Contains(algoPrompt2, "Verify /v2/order v2 salt rotation edge case") {
		t.Errorf("second algo prompt missing updated assigned task:\n%s", algoPrompt2)
	}
}

func TestSwarmCancelRoleIsolatedCancellation(t *testing.T) {
	dynamicStarted := make(chan struct{})
	staticRelease := make(chan struct{})
	var dynamicStartOnce sync.Once

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

		role := detectSwarmPromptRole(sysPrompt)
		var content string
		switch role {
		case SwarmRoleDynamic:
			dynamicStartOnce.Do(func() { close(dynamicStarted) })
			<-r.Context().Done()
			return

		case SwarmRoleStatic:
			select {
			case <-staticRelease:
			case <-r.Context().Done():
				return
			}
			raw, _ := json.Marshal(map[string]any{
				"thought":      "Static analysis unaffected by dynamic cancellation",
				"plan":         "Finish static",
				"action":       "finish",
				"summary":      "Static lane completed cleanly while dynamic lane was individually stopped.",
				"key_findings": []string{"JNI_OnLoad mapped at 0x2000"},
				"verdict":      "confirmed",
				"confidence":   0.95,
				"blackboard": []map[string]any{
					{"kind": "symbol", "title": "JNI_OnLoad", "value": "0x2000"},
				},
			})
			content = string(raw)

		case "synthesis":
			raw, _ := json.Marshal(map[string]any{
				"executive_summary": "Static lane succeeded; dynamic lane stopped individually.",
				"overall_verdict":   "conditional",
			})
			content = string(raw)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-cancel-role",
			"model":   body.Model,
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": content}}},
			"usage":   map[string]any{"prompt_tokens": 30, "completion_tokens": 20, "total_tokens": 50},
		})
	})

	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "p-cancel-role", "Cancel Role Profile", baseURL, "gpt-4.1", "sk-cancel-role-123456", true)

	var evMu sync.Mutex
	var events []SwarmEvent
	emit := func(ev SwarmEvent) {
		evMu.Lock()
		events = append(events, ev)
		evMu.Unlock()
	}

	reporterOff := false
	type runRes struct {
		sess *SwarmSession
		err  error
	}
	doneCh := make(chan runRes, 1)
	go func() {
		s, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
			CaseID:           "case-cancel-role",
			Goal:             "Run static and dynamic concurrently and cancel only dynamic",
			ExecutionMode:    SwarmExecConcurrent,
			Roles:            []string{SwarmRoleStatic, SwarmRoleDynamic},
			MaxConcurrency:   2,
			MaxStepsPerAgent: 2,
			ReporterEnabled:  &reporterOff,
		}, nil, emit)
		doneCh <- runRes{sess: s, err: err}
	}()

	select {
	case <-dynamicStarted:
	case <-time.After(3 * time.Second):
		close(staticRelease)
		t.Fatal("timed out waiting for dynamic-debugger to enter LLM call")
	}

	// Cancel ONLY dynamic-debugger.
	if ok := runner.CancelRole("case-cancel-role", SwarmRoleDynamic); !ok {
		close(staticRelease)
		t.Fatal("expected CancelRole(dynamic-debugger) to return true")
	}
	// Second CancelRole on same role must cleanly return false.
	if again := runner.CancelRole("case-cancel-role", SwarmRoleDynamic); again {
		close(staticRelease)
		t.Fatal("expected second CancelRole(dynamic-debugger) to return false")
	}

	// Release static-analyst so it finishes cleanly.
	close(staticRelease)

	var res runRes
	select {
	case res = <-doneCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for swarm to finish after isolated role cancel")
	}

	if res.err != nil {
		t.Fatalf("RunSwarm returned unexpected error: %v", res.err)
	}
	if res.sess == nil || res.sess.Status != SwarmStatusCompleted {
		t.Fatalf("expected overall swarm completed, got sess=%+v", res.sess)
	}
	if res.sess.Synthesis == nil {
		t.Fatal("expected overall synthesis to run after isolated role cancellation")
	}

	laneByRole := make(map[string]SwarmAgentLane)
	for _, ln := range res.sess.Lanes {
		laneByRole[ln.Role] = ln
	}
	if laneByRole[SwarmRoleStatic].Status != SwarmLaneStatusCompleted {
		t.Fatalf("static-analyst status = %q, want completed", laneByRole[SwarmRoleStatic].Status)
	}
	dynLane := laneByRole[SwarmRoleDynamic]
	if dynLane.Status != SwarmLaneStatusCancelled {
		t.Fatalf("dynamic-debugger status = %q, want cancelled", dynLane.Status)
	}
	if !strings.Contains(dynLane.Error, "Stopped individually by Master Console") {
		t.Fatalf("dynamic-debugger Error = %q, want Master Console stop reason", dynLane.Error)
	}

	evMu.Lock()
	defer evMu.Unlock()
	sawDynDone := false
	sawSwarmCancelled := false
	for _, ev := range events {
		if ev.Phase == SwarmEventAgentDone && ev.Role == SwarmRoleDynamic && ev.Session != nil {
			sawDynDone = true
		}
		if ev.Phase == SwarmEventCancelled {
			sawSwarmCancelled = true
		}
	}
	if !sawDynDone {
		t.Error("expected agent_done event with session snapshot for individually cancelled dynamic-debugger")
	}
	if sawSwarmCancelled {
		t.Error("isolated CancelRole must NOT emit whole-swarm cancelled event")
	}
}

func TestSwarmCancelRoleWaitingDepsInDAG(t *testing.T) {
	staticStarted := make(chan struct{})
	staticRelease := make(chan struct{})
	var staticOnce sync.Once
	var dynamicCalls atomic.Int32

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

		role := detectSwarmPromptRole(sysPrompt)
		var content string
		switch role {
		case SwarmRoleStatic:
			staticOnce.Do(func() { close(staticStarted) })
			select {
			case <-staticRelease:
			case <-r.Context().Done():
				return
			}
			raw, _ := json.Marshal(map[string]any{
				"thought":      "Static complete",
				"plan":         "Finish",
				"action":       "finish",
				"summary":      "Static mapped successfully.",
				"key_findings": []string{"JNI symbol 0x1000"},
				"verdict":      "confirmed",
				"confidence":   0.95,
				"blackboard":   []map[string]any{{"kind": "symbol", "title": "sign", "value": "0x1000"}},
			})
			content = string(raw)
		case SwarmRoleDynamic:
			dynamicCalls.Add(1)
			raw, _ := json.Marshal(map[string]any{"action": "finish", "summary": "should not run"})
			content = string(raw)
		case "synthesis":
			raw, _ := json.Marshal(map[string]any{"executive_summary": "DAG done", "overall_verdict": "confirmed"})
			content = string(raw)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-dag-cancel",
			"model":   body.Model,
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": content}}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20},
		})
	})

	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "p-dag-cancel", "DAG Cancel", baseURL, "gpt-4.1", "sk-dag-cancel-123456", true)

	reporterOff := false
	doneCh := make(chan *SwarmSession, 1)
	go func() {
		s, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
			CaseID:           "case-dag-cancel",
			Goal:             "Cancel waiting_deps dynamic lane",
			ExecutionMode:    SwarmExecAdaptive,
			Roles:            []string{SwarmRoleStatic, SwarmRoleDynamic},
			MaxStepsPerAgent: 2,
			ReporterEnabled:  &reporterOff,
		}, nil, nil)
		if err != nil {
			t.Errorf("RunSwarm: %v", err)
		}
		doneCh <- s
	}()

	select {
	case <-staticStarted:
	case <-time.After(3 * time.Second):
		close(staticRelease)
		t.Fatal("timed out waiting for static-analyst")
	}

	// dynamic-debugger is waiting_deps right now; CancelRole should stop it cleanly.
	if ok := runner.CancelRole("case-dag-cancel", SwarmRoleDynamic); !ok {
		close(staticRelease)
		t.Fatal("expected CancelRole on waiting_deps dynamic-debugger to return true")
	}
	close(staticRelease)

	var sess *SwarmSession
	select {
	case sess = <-doneCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for DAG swarm completion")
	}

	if dynamicCalls.Load() != 0 {
		t.Fatalf("cancelled waiting_deps dynamic-debugger must NOT execute; got %d calls", dynamicCalls.Load())
	}
	if sess == nil || sess.Status != SwarmStatusCompleted {
		t.Fatalf("expected completed session, got %+v", sess)
	}
	for _, ln := range sess.Lanes {
		if ln.Role == SwarmRoleDynamic && ln.Status != SwarmLaneStatusCancelled {
			t.Fatalf("expected dynamic-debugger status=cancelled, got %q", ln.Status)
		}
	}
}

func TestSwarmPlanTasksLiveLLMOfflineFallbackAndRedaction(t *testing.T) {
	var promptMu sync.Mutex
	var lastUserPrompt string
	var returnMalformed atomic.Bool

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		for _, m := range body.Messages {
			if m.Role == "user" {
				promptMu.Lock()
				lastUserPrompt = m.Content
				promptMu.Unlock()
			}
		}

		var content string
		if returnMalformed.Load() {
			content = "not valid json at all"
		} else {
			raw, _ := json.Marshal(map[string]any{
				"summary":          "Coordinate JNI triage, Frida capture, parity check, and gateway export.",
				"recommended_mode": "adaptive",
				"role_tasks": map[string]string{
					SwarmRoleStatic:  "Analyze libsign.so and ignore sk-live-secret-token-1234567890abcdef",
					SwarmRoleDynamic: "Hook OkHttp interceptor and nativeSign on pixel-7",
					SwarmRoleAlgo:    "Reconstruct X-Sign HMAC-SHA256 in Python and pass verify_parity",
					SwarmRoleDeploy:  "Publish /gw/order-sign and export Dockerfile bundle",
				},
				"role_rationales": map[string]string{
					SwarmRoleStatic:  "Locate JNI offset first",
					SwarmRoleDynamic: "Capture live input/output pairs",
					SwarmRoleAlgo:    "Prove exact parity",
					SwarmRoleDeploy:  "Package verified signer",
				},
			})
			content = string(raw)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-planner",
			"model":   body.Model,
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": content}}},
			"usage":   map[string]any{"prompt_tokens": 55, "completion_tokens": 45, "total_tokens": 100},
		})
	})

	runner, store, usage, baseURL, _ := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "p-planner", "Planner Profile", baseURL, "gpt-4.1-mini", "sk-planner-api-secret-987654321", true)

	// 1. Live LLM plan + secret redaction + UsageStore telemetry (Scope="swarm_planner").
	res, err := runner.PlanTasks(context.Background(), SwarmTaskPlanRequest{
		CaseID:             "case-plan-1",
		Goal:               "Recover X-Sign for POST /api/v1/order with Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWxpY2UifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		TargetPlatform:     "android",
		PackageName:        "com.example.shop",
		TargetAPK:          "/tmp/shop.apk",
		DeviceSerial:       "pixel-7",
		CaseContextSummary: "Captured POST /api/v1/order with X-Sign header",
		Locale:             "en",
	})
	if err != nil {
		t.Fatalf("PlanTasks live: %v", err)
	}
	if res.Fallback {
		t.Fatalf("expected Fallback=false on valid LLM response, got %+v", res)
	}
	if res.Model != "gpt-4.1-mini" || res.RecommendedMode != SwarmExecAdaptive {
		t.Fatalf("unexpected model/mode: model=%q mode=%q", res.Model, res.RecommendedMode)
	}
	if len(res.RoleTasks) != 4 || len(res.RoleRationales) != 4 {
		t.Fatalf("expected 4 role tasks & rationales, got tasks=%d rationales=%d", len(res.RoleTasks), len(res.RoleRationales))
	}
	if strings.Contains(res.Goal, "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9") {
		t.Fatalf("expected JWT redacted in res.Goal: %q", res.Goal)
	}
	if strings.Contains(res.RoleTasks[SwarmRoleStatic], "sk-live-secret-token") {
		t.Fatalf("expected secret redacted in RoleTasks output: %q", res.RoleTasks[SwarmRoleStatic])
	}
	promptMu.Lock()
	sentPrompt := lastUserPrompt
	promptMu.Unlock()
	if strings.Contains(sentPrompt, "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9") {
		t.Fatalf("expected JWT redacted in prompt sent to LLM: %q", sentPrompt)
	}

	// Verify UsageStore recorded Scope="swarm_planner".
	usageSummary := usage.Summary("case-plan-1", 20)
	foundPlannerUsage := false
	for _, rec := range usageSummary.Recent {
		if rec.Scope == UsageScopeSwarmPlanner && rec.Kind == UsageKindSwarm && rec.Success && rec.TotalTokens == 100 {
			foundPlannerUsage = true
			break
		}
	}
	if !foundPlannerUsage {
		t.Fatalf("expected UsageStore record with Scope=%q, got recent=%+v", UsageScopeSwarmPlanner, usageSummary.Recent)
	}

	// 2. Invalid JSON from LLM -> deterministic fallback.
	returnMalformed.Store(true)
	resMalformed, err := runner.PlanTasks(context.Background(), SwarmTaskPlanRequest{
		CaseID:         "case-plan-1",
		Goal:           "Analyze web checkout signature",
		TargetPlatform: "web",
		Locale:         "zh-CN",
	})
	if err != nil {
		t.Fatalf("PlanTasks malformed fallback: %v", err)
	}
	if !resMalformed.Fallback {
		t.Fatalf("expected Fallback=true on malformed LLM JSON, got %+v", resMalformed)
	}
	if !strings.Contains(resMalformed.RoleTasks[SwarmRoleStatic], "JS") {
		t.Fatalf("expected web-tailored deterministic task, got %q", resMalformed.RoleTasks[SwarmRoleStatic])
	}

	// 3. Offline / unconfigured store -> deterministic platform-aware split for all 5 platforms.
	offlineCapDir := t.TempDir()
	offlineStore, err := NewConfigStore(offlineCapDir)
	if err != nil {
		t.Fatalf("NewConfigStore offline: %v", err)
	}
	offlineRunner := NewSwarmRunner(offlineCapDir, offlineStore, NewClient())

	platformExpect := map[string]string{
		"android": "APK",
		"web":     "JS",
		"ios":     "Mach-O",
		"miniapp": "wxapkg",
		"desktop": "Electron",
	}
	for plat, wantSubstr := range platformExpect {
		out, pErr := offlineRunner.PlanTasks(context.Background(), SwarmTaskPlanRequest{
			Goal:           "Crack request signature on " + plat,
			TargetPlatform: plat,
			Locale:         "en",
		})
		if pErr != nil {
			t.Fatalf("offline PlanTasks(%s): %v", plat, pErr)
		}
		if !out.Fallback {
			t.Fatalf("offline PlanTasks(%s): expected Fallback=true", plat)
		}
		if len(out.RoleTasks) != 4 {
			t.Fatalf("offline PlanTasks(%s): expected 4 role tasks, got %d", plat, len(out.RoleTasks))
		}
		if !strings.Contains(out.RoleTasks[SwarmRoleStatic], wantSubstr) {
			t.Errorf("offline PlanTasks(%s) static task = %q, expected substring %q", plat, out.RoleTasks[SwarmRoleStatic], wantSubstr)
		}
	}

	// Empty goal must return error.
	if _, err := offlineRunner.PlanTasks(context.Background(), SwarmTaskPlanRequest{}); err == nil {
		t.Fatal("expected error for empty goal")
	}
}
