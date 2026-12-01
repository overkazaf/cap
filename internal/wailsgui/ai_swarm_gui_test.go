package wailsgui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/notes"
)

func detectSwarmRoleForGUITest(sysPrompt string) string {
	switch {
	case strings.Contains(sysPrompt, "Swarm Lead Synthesizer"):
		return "synthesis"
	case strings.Contains(sysPrompt, ai.SwarmRoleStatic):
		return ai.SwarmRoleStatic
	case strings.Contains(sysPrompt, ai.SwarmRoleDynamic):
		return ai.SwarmRoleDynamic
	case strings.Contains(sysPrompt, ai.SwarmRoleAlgo):
		return ai.SwarmRoleAlgo
	case strings.Contains(sysPrompt, ai.SwarmRoleDeploy):
		return ai.SwarmRoleDeploy
	default:
		return "writeup"
	}
}

func TestSwarmGUILifecycleRoleScopingAndWriteupHydration(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer func() {
		if app.aiMgr != nil {
			app.aiMgr.CancelAllSwarms()
			app.aiMgr.CancelAllAgents()
			app.aiMgr.CancelAllHarnesses()
		}
	}()

	// 1. Verify role tool provider scoping across all 4 specialist roles.
	toolCtx := newAgentToolContext(ai.AgentRunRequest{CaseID: "case-scope"})
	provider := app.makeSwarmToolProvider(toolCtx)
	roleChecks := map[string]struct {
		mustHave    string
		mustNotHave string
	}{
		ai.SwarmRoleStatic:  {mustHave: "jadx_search_source", mustNotHave: "promote_gateway"},
		ai.SwarmRoleDynamic: {mustHave: "frida_run_hook", mustNotHave: "export_deployment"},
		ai.SwarmRoleAlgo:    {mustHave: "verify_parity", mustNotHave: "device_connect"},
		ai.SwarmRoleDeploy:  {mustHave: "export_deployment", mustNotHave: "disasm_function"},
	}
	for role, chk := range roleChecks {
		specs, handler := provider(role)
		if handler == nil {
			t.Fatalf("provider(%s) returned nil handler", role)
		}
		names := make(map[string]bool, len(specs))
		for _, sp := range specs {
			names[sp.Name] = true
		}
		if !names[chk.mustHave] {
			t.Errorf("role %s missing required tool %q", role, chk.mustHave)
		}
		if names[chk.mustNotHave] {
			t.Errorf("role %s should not expose tool %q", role, chk.mustNotHave)
		}
	}

	// 2. Create an RE Case so StartAISwarm hydrates CaseName/PackageName/TargetSO.
	createdCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "Swarm SignLab Case",
		PackageName: "com.example.swarmlab",
		TargetSO:    "libswarmlab.so",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}

	// 3. Track live EventAISwarm ("ai:agent-swarm") emissions.
	var evMu sync.Mutex
	var swarmEvents []ai.SwarmEvent
	app.events.SetEmitter(func(event string, data ...interface{}) {
		if event != EventAISwarm || len(data) == 0 {
			return
		}
		if ev, ok := data[0].(ai.SwarmEvent); ok {
			evMu.Lock()
			swarmEvents = append(swarmEvents, ev)
			evMu.Unlock()
		}
	})

	// 4. Mock OpenAI-compatible server handling specialist turns, real tool call, synthesis, and writeup.
	var algoTurns atomic.Int32
	var writeupMu sync.Mutex
	var lastWriteupUserPrompt string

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
			switch m.Role {
			case "system":
				sysPrompt += m.Content + "\n"
			case "user":
				userPrompt += m.Content + "\n"
			}
		}

		role := detectSwarmRoleForGUITest(sysPrompt)
		var content string

		switch role {
		case ai.SwarmRoleStatic:
			raw, _ := json.Marshal(map[string]any{
				"thought":      "Map JNI exports in libswarmlab.so",
				"plan":         "Finish static triage",
				"action":       "finish",
				"summary":      "Located Java_com_example_Sign_compute at 0x4120.",
				"key_findings": []string{"JNI_OnLoad registers nativeSign at 0x4120"},
				"verdict":      "confirmed",
				"confidence":   0.93,
				"blackboard": []map[string]any{
					{
						"kind":     "symbol",
						"title":    "nativeSign JNI entry",
						"value":    "libswarmlab.so!0x4120",
						"evidence": "static ELF triage",
					},
				},
			})
			content = string(raw)

		case ai.SwarmRoleAlgo:
			if algoTurns.Add(1) == 1 {
				// First turn: invoke real `crypto_analyze` tool from the 19-tool expert registry.
				raw, _ := json.Marshal(map[string]any{
					"thought": "Verify SHA-256 primitive using crypto_analyze",
					"plan":    "Run SHA-256 check on sample payload",
					"action":  "tool",
					"tool":    "crypto_analyze",
					"args": map[string]any{
						"mode":          "run",
						"op":            "sha256",
						"input":         "hello-swarm",
						"input_format":  "utf8",
						"output_format": "hex",
					},
				})
				content = string(raw)
			} else {
				raw, _ := json.Marshal(map[string]any{
					"thought":      "Parity confirmed via crypto_analyze",
					"plan":         "Deliver recovered algorithm",
					"action":       "finish",
					"summary":      "Recovered SHA-256 signing formula and verified parity.",
					"key_findings": []string{"SHA-256(canonical_query + salt) matches 100%"},
					"verdict":      "confirmed",
					"confidence":   0.96,
					"blackboard": []map[string]any{
						{
							"kind":     "parity",
							"title":    "X-Sign parity verified",
							"value":    "sha256(hello-swarm)",
							"evidence": "crypto_analyze exact match",
						},
					},
				})
				content = string(raw)
			}

		case "synthesis":
			raw, _ := json.Marshal(map[string]any{
				"executive_summary":  "Static + Algo swarm confirmed libswarmlab.so!0x4120 and SHA-256 signing parity.",
				"phase_progress":     map[string]string{"static": "done", "algo": "verified"},
				"verified_endpoints": []string{"POST https://api.swarmlab.test/v1/sign"},
				"recovered_algo":     "X-Sign = hex(SHA256(canonical_query + salt))",
				"deployment_ready":   true,
				"deployment_paths":   []string{"~/.cap/deployments/swarmlab/openapi.json", "~/.cap/deployments/swarmlab/Dockerfile"},
				"remaining_gaps":     []string{},
				"recommended_next":   []string{"Deploy docker-compose bundle"},
				"overall_verdict":    "confirmed",
			})
			content = string(raw)

		default:
			writeupMu.Lock()
			lastWriteupUserPrompt = userPrompt
			writeupMu.Unlock()
			content = "# SwarmLab Reverse Engineering Writeup\n\nConfirmed `libswarmlab.so!0x4120` and `POST https://api.swarmlab.test/v1/sign`.\n"
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "chatcmpl-swarm-gui",
			"model": body.Model,
			"choices": []map[string]any{
				{"message": map[string]any{"role": "assistant", "content": content}},
			},
			"usage": map[string]any{"prompt_tokens": 80, "completion_tokens": 40, "total_tokens": 120},
		})
	}))
	defer srv.Close()

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "mock-swarm-prof",
		Name:     "Mock Swarm LLM",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srv.URL + "/v1",
		APIKey:   "sk-mock-swarm-key-123456",
		Model:    "mock-swarm-model",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	if err := app.SetActiveAIProfile("mock-swarm-prof"); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}

	// 5. StartAISwarm -> verify completion, hydration, real tool execution, blackboard, synthesis & events.
	sess, err := app.StartAISwarm(ai.SwarmRunRequest{
		CaseID:           createdCase.ID,
		Goal:             "Recover X-Sign from libswarmlab.so and verify parity",
		ExecutionMode:    ai.SwarmExecStaged,
		Roles:            []string{ai.SwarmRoleStatic, ai.SwarmRoleAlgo},
		MaxConcurrency:   2,
		MaxStepsPerAgent: 4,
	})
	if err != nil {
		t.Fatalf("StartAISwarm: %v", err)
	}
	if sess.Status != ai.SwarmStatusCompleted {
		t.Fatalf("expected status=%q, got %q (err=%q)", ai.SwarmStatusCompleted, sess.Status, sess.LastError)
	}
	if sess.CaseName != "Swarm SignLab Case" || sess.PackageName != "com.example.swarmlab" || sess.TargetSO != "libswarmlab.so" {
		t.Fatalf("expected case metadata hydration, got name=%q pkg=%q so=%q", sess.CaseName, sess.PackageName, sess.TargetSO)
	}
	if len(sess.Lanes) != 2 || len(sess.Blackboard) < 2 || sess.Synthesis == nil {
		t.Fatalf("expected 2 lanes, >=2 blackboard entries, and synthesis; got lanes=%d bb=%d syn=%v",
			len(sess.Lanes), len(sess.Blackboard), sess.Synthesis != nil)
	}

	evMu.Lock()
	evCount := len(swarmEvents)
	evMu.Unlock()
	if evCount < 4 {
		t.Fatalf("expected live EventAISwarm emissions, got %d", evCount)
	}

	// 6. GetAISwarmSession & ListAISwarmSessions.
	got, err := app.GetAISwarmSession(createdCase.ID)
	if err != nil {
		t.Fatalf("GetAISwarmSession: %v", err)
	}
	if got.CaseID != createdCase.ID || got.Synthesis == nil || !got.Synthesis.DeploymentReady {
		t.Fatalf("unexpected GetAISwarmSession snapshot: %+v", got)
	}
	list, err := app.ListAISwarmSessions()
	if err != nil {
		t.Fatalf("ListAISwarmSessions: %v", err)
	}
	if len(list) != 1 || list[0].CaseID != createdCase.ID {
		t.Fatalf("expected 1 listed swarm session for %s, got %+v", createdCase.ID, list)
	}

	// 7. GenerateREWriteup hydrates cached SwarmSession lanes, blackboard, and 4-phase synthesis!
	wup, err := app.GenerateREWriteup(ai.WriteupGenerateRequest{
		CaseID:     createdCase.ID,
		SkillID:    "reverse-writeup",
		ProfileID:  "mock-swarm-prof",
		Author:     "0xAF",
		SaveToDisk: false,
	})
	if err != nil {
		t.Fatalf("GenerateREWriteup: %v", err)
	}
	if !strings.Contains(wup.Content, "SwarmLab Reverse Engineering Writeup") {
		t.Fatalf("unexpected writeup content: %q", wup.Content)
	}
	writeupMu.Lock()
	promptSeen := lastWriteupUserPrompt
	writeupMu.Unlock()
	for _, want := range []string{
		"Concurrent 4-Phase Multi-Agent RE Swarm Evidence",
		"libswarmlab.so!0x4120",
		"POST https://api.swarmlab.test/v1/sign",
		"X-Sign = hex(SHA256(canonical_query + salt))",
		"~/.cap/deployments/swarmlab/openapi.json",
	} {
		if !strings.Contains(promptSeen, want) {
			t.Errorf("GenerateREWriteup prompt missing hydrated swarm evidence %q", want)
		}
	}

	// 8. ClearAISwarmSession removes persisted session.
	if err := app.ClearAISwarmSession(createdCase.ID); err != nil {
		t.Fatalf("ClearAISwarmSession: %v", err)
	}
	listAfter, err := app.ListAISwarmSessions()
	if err != nil {
		t.Fatalf("ListAISwarmSessions after clear: %v", err)
	}
	if len(listAfter) != 0 {
		t.Fatalf("expected 0 sessions after clear, got %d", len(listAfter))
	}
}

func TestCancelAISwarmInFlight(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer func() {
		if app.aiMgr != nil {
			app.aiMgr.CancelAllSwarms()
		}
	}()

	startedCh := make(chan struct{})
	unblockCh := make(chan struct{})
	var closeOnce sync.Once

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		closeOnce.Do(func() { close(startedCh) })
		select {
		case <-r.Context().Done():
		case <-unblockCh:
		}
	}))
	defer func() {
		close(unblockCh)
		srv.CloseClientConnections()
		srv.Close()
	}()

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "slow-swarm-prof",
		Name:     "Slow Swarm",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srv.URL + "/v1",
		APIKey:   "sk-slow-swarm-123456",
		Model:    "slow-model",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	if err := app.SetActiveAIProfile("slow-swarm-prof"); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}

	doneCh := make(chan *ai.SwarmSession, 1)
	go func() {
		sess, _ := app.StartAISwarm(ai.SwarmRunRequest{
			CaseID:           "case-cancel-swarm",
			Goal:             "Long running swarm to cancel",
			Roles:            []string{ai.SwarmRoleStatic},
			MaxStepsPerAgent: 2,
		})
		doneCh <- sess
	}()

	select {
	case <-startedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for in-flight swarm request")
	}

	cancelled, err := app.CancelAISwarm("case-cancel-swarm")
	if err != nil {
		t.Fatalf("CancelAISwarm error: %v", err)
	}
	if !cancelled {
		t.Fatal("expected CancelAISwarm to return true for active run")
	}

	select {
	case sess := <-doneCh:
		if sess != nil && sess.Status != ai.SwarmStatusCancelled {
			t.Fatalf("expected cancelled status, got %q", sess.Status)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for cancelled swarm to exit")
	}

	// Cancelling again when idle returns false, nil.
	again, err := app.CancelAISwarm("case-cancel-swarm")
	if err != nil || again {
		t.Fatalf("expected (false, nil) on idle CancelAISwarm, got (%v, %v)", again, err)
	}
}
