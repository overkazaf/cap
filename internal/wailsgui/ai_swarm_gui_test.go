package wailsgui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	sess, err := startAISwarmAndWait(t, app, ai.SwarmRunRequest{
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

	if _, err := app.StartAISwarm(ai.SwarmRunRequest{
		CaseID:           "case-cancel-swarm",
		Goal:             "Long running swarm to cancel",
		Roles:            []string{ai.SwarmRoleStatic},
		MaxStepsPerAgent: 2,
	}); err != nil {
		t.Fatalf("StartAISwarm: %v", err)
	}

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

	if !app.waitAISwarm("case-cancel-swarm", 3*time.Second) {
		t.Fatal("timed out waiting for cancelled swarm to exit")
	}
	sess, _ := app.GetAISwarmSession("case-cancel-swarm")
	if sess != nil && sess.Status != ai.SwarmStatusCancelled {
		t.Fatalf("expected cancelled status, got %q", sess.Status)
	}

	// Cancelling again when idle returns false, nil.
	again, err := app.CancelAISwarm("case-cancel-swarm")
	if err != nil || again {
		t.Fatalf("expected (false, nil) on idle CancelAISwarm, got (%v, %v)", again, err)
	}
}

func startAISwarmAndWait(t *testing.T, app *App, req ai.SwarmRunRequest) (*ai.SwarmSession, error) {
	t.Helper()
	sess, err := app.StartAISwarm(req)
	if err != nil {
		return sess, err
	}
	caseID := req.CaseID
	if sess != nil && sess.CaseID != "" {
		caseID = sess.CaseID
	}
	if !app.waitAISwarm(caseID, 30*time.Second) {
		t.Fatalf("timed out waiting for async StartAISwarm(%q) to finish", caseID)
	}
	return app.GetAISwarmSession(caseID)
}

func TestWails22ToolsSteeringAndDeployScriptBundling(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer func() {
		if app.aiMgr != nil {
			app.aiMgr.CancelAllSwarms()
			app.aiMgr.CancelAllAgents()
			app.aiMgr.CancelAllHarnesses()
		}
	}()

	// 1. Confirm 36-tool registry wiring & V2 role scoping.
	allSpecs := allExpertToolSpecs()
	if len(allSpecs) != 36 {
		t.Fatalf("allExpertToolSpecs() len = %d, want 36", len(allSpecs))
	}
	toolCtx := newAgentToolContext(ai.AgentRunRequest{CaseID: "case-deploy-bundle"})
	provider := app.makeSwarmToolProvider(toolCtx)

	algoSpecs, _ := provider(ai.SwarmRoleAlgo)
	algoTools := make(map[string]bool, len(algoSpecs))
	for _, s := range algoSpecs {
		algoTools[s.Name] = true
	}
	for _, want := range []string{"workspace_file", "workspace_run", "http_probe", "verify_parity"} {
		if !algoTools[want] {
			t.Errorf("algo-restorer missing expected V2 tool %q", want)
		}
	}

	staticSpecs, _ := provider(ai.SwarmRoleStatic)
	staticTools := make(map[string]bool, len(staticSpecs))
	for _, s := range staticSpecs {
		staticTools[s.Name] = true
	}
	if !staticTools["workspace_file"] {
		t.Errorf("static-analyst missing workspace_file")
	}
	if staticTools["http_probe"] {
		t.Errorf("static-analyst should not expose http_probe")
	}

	// 2. Write workspace script artifacts + one disallowed extension, then run export_deployment.
	handler := app.makeAllExpertToolHandler(toolCtx)
	for _, item := range []struct {
		path    string
		content string
	}{
		{"sign.py", "print('ok')\n"},
		{"sub/helper.js", "console.log('ok')\n"},
		{"config.json", "{\"v\":1}\n"},
		{"ignored.bin", "BINARY"},
	} {
		_, err := handler(context.Background(), ai.AgentToolCall{
			Tool: "workspace_file",
			Args: map[string]any{
				"action":  "write",
				"case_id": "case-deploy-bundle",
				"path":    item.path,
				"content": item.content,
			},
		})
		if err != nil {
			t.Fatalf("workspace_file write(%s): %v", item.path, err)
		}
	}

	deployOut, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "export_deployment",
		Args: map[string]any{
			"case_id": "case-deploy-bundle",
		},
	})
	if err != nil {
		t.Fatalf("export_deployment: %v", err)
	}
	var deployParsed struct {
		DeployDir   string   `json:"deploy_dir"`
		ScriptsDir  string   `json:"scripts_dir"`
		Files       []string `json:"files"`
		ScriptFiles []string `json:"script_files"`
	}
	if err := json.Unmarshal([]byte(deployOut), &deployParsed); err != nil {
		t.Fatalf("unmarshal export_deployment output: %v", err)
	}
	if len(deployParsed.ScriptFiles) != 3 {
		t.Fatalf("expected 3 bundled script files (.py, .js, .json), got %d: %v", len(deployParsed.ScriptFiles), deployParsed.ScriptFiles)
	}
	if len(deployParsed.Files) != 6 {
		t.Fatalf("expected 6 total files (3 bundle + 3 scripts), got %d: %v", len(deployParsed.Files), deployParsed.Files)
	}
	for _, rel := range []string{"sign.py", filepath.Join("sub", "helper.js"), "config.json"} {
		full := filepath.Join(deployParsed.DeployDir, "scripts", rel)
		if _, statErr := os.Stat(full); statErr != nil {
			t.Errorf("expected bundled script %s on disk: %v", full, statErr)
		}
	}
	if _, statErr := os.Stat(filepath.Join(deployParsed.DeployDir, "scripts", "ignored.bin")); !os.IsNotExist(statErr) {
		t.Errorf("expected disallowed extension ignored.bin NOT to be bundled")
	}

	// 3. Verify SteerAISwarm and SteerAIAgent Wails RPCs end-to-end.
	var sawSwarmSteer, sawAgentSteer atomic.Bool
	swarmBlocked := make(chan struct{})
	swarmRelease := make(chan struct{})
	agentBlocked := make(chan struct{})
	agentRelease := make(chan struct{})
	var swarmCalls, agentCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
				sysPrompt += m.Content
			} else if m.Role == "user" {
				userPrompt += m.Content
			}
		}

		w.Header().Set("Content-Type", "application/json")
		var content string
		if strings.Contains(sysPrompt, "Swarm Lead Synthesizer") {
			raw, _ := json.Marshal(map[string]any{
				"executive_summary": "Steered swarm complete.",
				"overall_verdict":   "confirmed",
			})
			content = string(raw)
		} else if strings.Contains(sysPrompt, ai.SwarmRoleStatic) {
			if strings.Contains(userPrompt, "Wails swarm steer check") {
				sawSwarmSteer.Store(true)
			}
			if swarmCalls.Add(1) == 1 {
				close(swarmBlocked)
				<-swarmRelease
				raw, _ := json.Marshal(map[string]any{
					"thought": "Step 1",
					"plan":    "List workspace",
					"action":  "tool",
					"tool":    "workspace_file",
					"args":    map[string]any{"action": "list"},
				})
				content = string(raw)
			} else {
				raw, _ := json.Marshal(map[string]any{
					"thought":      "Done",
					"plan":         "Finish",
					"action":       "finish",
					"summary":      "Swarm steered cleanly.",
					"key_findings": []string{"steered"},
					"verdict":      "confirmed",
					"confidence":   0.95,
				})
				content = string(raw)
			}
		} else {
			if strings.Contains(userPrompt, "Wails agent steer check") {
				sawAgentSteer.Store(true)
			}
			if agentCalls.Add(1) == 1 {
				close(agentBlocked)
				<-agentRelease
				raw, _ := json.Marshal(map[string]any{
					"thought": "Step 1",
					"plan":    "List workspace",
					"action":  "tool",
					"tool":    "workspace_file",
					"args":    map[string]any{"action": "list"},
				})
				content = string(raw)
			} else {
				raw, _ := json.Marshal(map[string]any{
					"thought": "Done",
					"plan":    "Finish",
					"action":  "finish",
					"summary": "Agent steered cleanly.",
				})
				content = string(raw)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": content}}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 8},
		})
	}))
	defer srv.Close()

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "p-wails-steer",
		Name:     "Wails Steer",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srv.URL + "/v1",
		APIKey:   "sk-wails-steer-123456",
		Model:    "gpt-4.1",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	_ = app.SetActiveAIProfile("p-wails-steer")

	// 3a. SteerAISwarm in-flight
	if _, runErr := app.StartAISwarm(ai.SwarmRunRequest{
		CaseID:           "case-wails-steer-swarm",
		Goal:             "Test Wails SteerAISwarm",
		Roles:            []string{ai.SwarmRoleStatic},
		MaxStepsPerAgent: 4,
	}); runErr != nil {
		t.Fatalf("StartAISwarm: %v", runErr)
	}
	select {
	case <-swarmBlocked:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for StartAISwarm")
	}
	okSwarm, err := app.SteerAISwarm("case-wails-steer-swarm", ai.SwarmRoleStatic, "Wails swarm steer check")
	if err != nil || !okSwarm {
		t.Fatalf("SteerAISwarm = (%v, %v), want (true, nil)", okSwarm, err)
	}
	close(swarmRelease)
	if !app.waitAISwarm("case-wails-steer-swarm", 3*time.Second) {
		t.Fatal("timed out waiting for steered swarm completion")
	}
	if !sawSwarmSteer.Load() {
		t.Fatal("expected SteerAISwarm message to reach swarm lane on next turn")
	}

	// 3b. SteerAIAgent in-flight
	agDone := make(chan *ai.AgentSession, 1)
	go func() {
		s, runErr := app.StartAIAgent(ai.AgentRunRequest{
			CaseID:   "case-wails-steer-agent",
			Goal:     "Test Wails SteerAIAgent",
			Mode:     ai.AgentModeAuto,
			MaxSteps: 4,
		})
		if runErr != nil {
			t.Errorf("StartAIAgent: %v", runErr)
		}
		agDone <- s
	}()
	select {
	case <-agentBlocked:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for StartAIAgent")
	}
	okAgent, err := app.SteerAIAgent("case-wails-steer-agent", "Wails agent steer check")
	if err != nil || !okAgent {
		t.Fatalf("SteerAIAgent = (%v, %v), want (true, nil)", okAgent, err)
	}
	close(agentRelease)
	select {
	case <-agDone:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for steered agent completion")
	}
	if !sawAgentSteer.Load() {
		t.Fatal("expected SteerAIAgent message to reach agent on next turn")
	}
}

func TestAISwarmTriggerReportRPC(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer func() {
		if app.aiMgr != nil {
			app.aiMgr.CancelAllSwarms()
			app.aiMgr.CancelAllAgents()
			app.aiMgr.CancelAllHarnesses()
		}
	}()

	var evMu sync.Mutex
	var progressEvents []ai.SwarmEvent
	app.events.SetEmitter(func(event string, data ...interface{}) {
		if event != EventAISwarm || len(data) == 0 {
			return
		}
		if ev, ok := data[0].(ai.SwarmEvent); ok && ev.Phase == ai.SwarmEventProgressReport {
			evMu.Lock()
			progressEvents = append(progressEvents, ev)
			evMu.Unlock()
		}
	})

	inFlightCh := make(chan struct{})
	releaseCh := make(chan struct{})
	var closeInFlight sync.Once
	var reporterCalls atomic.Int32
	var staticCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

		w.Header().Set("Content-Type", "application/json")
		var content string
		switch {
		case strings.Contains(sysPrompt, "Sidecar Progress Reporter Agent"):
			n := reporterCalls.Add(1)
			raw, _ := json.Marshal(map[string]any{
				"progress_pct":       30 * int(n),
				"headline":           "Wails RPC Briefing #" + string(rune('0'+n)),
				"overall_summary":    "Live Wails sidecar progress briefing.",
				"lane_digests":       map[string]string{ai.SwarmRoleStatic: "Static analysis tracked"},
				"new_breakthroughs":  []string{"Mapped target symbol"},
				"recommended_action": "Continue verification",
			})
			content = string(raw)
		case strings.Contains(sysPrompt, "Swarm Lead Synthesizer"):
			raw, _ := json.Marshal(map[string]any{
				"executive_summary": "Swarm finished with sidecar briefings.",
				"overall_verdict":   "confirmed",
			})
			content = string(raw)
		default:
			if staticCalls.Add(1) == 1 {
				closeInFlight.Do(func() { close(inFlightCh) })
				select {
				case <-releaseCh:
				case <-r.Context().Done():
					return
				}
			}
			raw, _ := json.Marshal(map[string]any{
				"thought":      "Static complete",
				"plan":         "Finish",
				"action":       "finish",
				"summary":      "Located JNI signing entry.",
				"key_findings": []string{"JNI_OnLoad @ 0x4120"},
				"verdict":      "confirmed",
				"confidence":   0.95,
			})
			content = string(raw)
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "chatcmpl-wails-reporter",
			"model": body.Model,
			"choices": []map[string]any{
				{"message": map[string]any{"role": "assistant", "content": content}},
			},
			"usage": map[string]any{"prompt_tokens": 25, "completion_tokens": 15, "total_tokens": 40},
		})
	}))
	defer srv.Close()

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "p-wails-reporter",
		Name:     "Wails Reporter Flash",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srv.URL + "/v1",
		APIKey:   "sk-wails-reporter-123456",
		Model:    "gemini-2.5-flash",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	if err := app.SetActiveAIProfile("p-wails-reporter"); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}

	const caseID = "case-wails-trigger-report"
	if _, err := app.StartAISwarm(ai.SwarmRunRequest{
		CaseID:           caseID,
		Goal:             "Test Wails TriggerAISwarmReport RPC",
		Roles:            []string{ai.SwarmRoleStatic},
		MaxStepsPerAgent: 2,
	}); err != nil {
		t.Fatalf("StartAISwarm: %v", err)
	}

	select {
	case <-inFlightCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for active swarm")
	}

	// 1. Mid-flight manual RPC trigger.
	midRep, err := app.TriggerAISwarmReport(caseID)
	if err != nil {
		t.Fatalf("TriggerAISwarmReport(mid-flight): %v", err)
	}
	if midRep == nil || midRep.Seq != 1 || midRep.Trigger != ai.SwarmReportTriggerManual || midRep.Fallback {
		t.Fatalf("unexpected mid-flight TriggerAISwarmReport result: %+v", midRep)
	}

	close(releaseCh)
	if !app.waitAISwarm(caseID, 3*time.Second) {
		t.Fatal("timed out waiting for swarm completion")
	}
	sess, _ := app.GetAISwarmSession(caseID)
	if sess == nil || sess.Status != ai.SwarmStatusCompleted {
		t.Fatalf("expected completed swarm, got %+v", sess)
	}

	// 2. Post-completion manual RPC trigger on persisted session.
	postRep, err := app.TriggerAISwarmReport(caseID)
	if err != nil {
		t.Fatalf("TriggerAISwarmReport(persisted): %v", err)
	}
	if postRep == nil || postRep.Seq != 2 || postRep.Trigger != ai.SwarmReportTriggerManual || postRep.Fallback {
		t.Fatalf("unexpected persisted TriggerAISwarmReport result: %+v", postRep)
	}

	// 3. Verify both triggers broadcast live EventAISwarm progress_report events to frontend!
	evMu.Lock()
	evCount := len(progressEvents)
	evMu.Unlock()
	if evCount != 2 {
		t.Fatalf("expected 2 live progress_report events via EventAISwarm, got %d", evCount)
	}

	got, err := app.GetAISwarmSession(caseID)
	if err != nil {
		t.Fatalf("GetAISwarmSession: %v", err)
	}
	if len(got.ProgressReports) != 2 {
		t.Fatalf("expected 2 persisted ProgressReports in session, got %d", len(got.ProgressReports))
	}
}

func TestSwarmGUIMaterialOverrideSelectiveResumeAndPickAPKFile(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer func() {
		if app.aiMgr != nil {
			app.aiMgr.CancelAllSwarms()
		}
	}()

	// PickAPKFile must fail cleanly (no panic) when headless/nil Wails context.
	if _, err := app.PickAPKFile(); err == nil {
		t.Fatal("expected PickAPKFile with nil ctx to return an error")
	}

	// Create case with an old 32-bit APK path.
	createdCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "ABI Swap Case",
		TargetAPK:   "/cached/old-armeabi.apk",
		PackageName: "com.example.abiswap",
		TargetSO:    "libsign.so",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}

	var staticCalls atomic.Int32
	var dynamicCalls atomic.Int32
	var mu sync.Mutex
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
			staticCalls.Add(1)
			raw, _ := json.Marshal(map[string]any{
				"thought":      "Static confirmed",
				"plan":         "Finish static",
				"action":       "finish",
				"summary":      "Static mapped libsign.so!0x1080.",
				"key_findings": []string{"JNI entry libsign.so!0x1080"},
				"verdict":      "confirmed",
				"confidence":   0.95,
			})
			content = string(raw)
		case ai.SwarmRoleDynamic:
			n := dynamicCalls.Add(1)
			if n == 1 {
				raw, _ := json.Marshal(map[string]any{
					"thought": "ABI mismatch on Pixel 7 Pro",
					"plan":    "Ask user for arm64 APK",
					"action":  "ask_user",
					"summary": "Need 64-bit APK or 32-bit device serial.",
					"verdict": "unproven",
				})
				content = string(raw)
			} else {
				mu.Lock()
				lastDynamicPrompt = userPrompt
				mu.Unlock()
				raw, _ := json.Marshal(map[string]any{
					"thought":    "Using newly swapped arm64 APK on emu-32",
					"plan":       "Complete dynamic",
					"action":     "finish",
					"summary":    "Hooked libsign.so successfully on /swapped/arm64-v8a.apk.",
					"verdict":    "confirmed",
					"confidence": 0.96,
				})
				content = string(raw)
			}
		default:
			raw, _ := json.Marshal(map[string]any{
				"executive_summary": "Done after APK/device swap.",
				"overall_verdict":   "confirmed",
			})
			content = string(raw)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "chatcmpl-gui-swap",
			"model": body.Model,
			"choices": []map[string]any{
				{"message": map[string]any{"role": "assistant", "content": content}},
			},
			"usage": map[string]any{"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30},
		})
	}))
	defer srv.Close()

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "p-gui-swap",
		Name:     "GUISwap",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srv.URL,
		APIKey:   "sk-gui-swap-123",
		Model:    "gpt-4.1",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	if err := app.SetActiveAIProfile("p-gui-swap"); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}

	// Run 1: hydrates old Case APK; dynamic pauses with PendingQuestion.
	reporterOff := false
	sess1, err := startAISwarmAndWait(t, app, ai.SwarmRunRequest{
		CaseID:           createdCase.ID,
		Goal:             "Analyze and hook libsign.so",
		ExecutionMode:    ai.SwarmExecConcurrent,
		Roles:            []string{ai.SwarmRoleStatic, ai.SwarmRoleDynamic},
		MaxStepsPerAgent: 4,
		ReporterEnabled:  &reporterOff,
	})
	if err != nil {
		t.Fatalf("StartAISwarm Run 1: %v", err)
	}
	if sess1.TargetAPK != "/cached/old-armeabi.apk" {
		t.Fatalf("Run 1 TargetAPK = %q, want /cached/old-armeabi.apk", sess1.TargetAPK)
	}
	if len(sess1.PendingQuestions) != 1 || sess1.PendingQuestions[0].Role != ai.SwarmRoleDynamic {
		t.Fatalf("Run 1 expected 1 PendingQuestion for dynamic-debugger, got %+v", sess1.PendingQuestions)
	}
	staticAfterRun1 := staticCalls.Load()
	dynamicAfterRun1 := dynamicCalls.Load()

	// Run 2: explicit TargetAPK + DeviceSerial MUST override cached Case APK, and TargetRoles must preserve static!
	sess2, err := startAISwarmAndWait(t, app, ai.SwarmRunRequest{
		CaseID:           createdCase.ID,
		Resume:           true,
		TargetRoles:      []string{ai.SwarmRoleDynamic},
		FollowUp:         "Here is the arm64 build and 32-bit emulator.",
		TargetAPK:        "/swapped/arm64-v8a.apk",
		DeviceSerial:     "emu-32",
		MaxStepsPerAgent: 4,
		ReporterEnabled:  &reporterOff,
	})
	if err != nil {
		t.Fatalf("StartAISwarm Run 2: %v", err)
	}
	if sess2.TargetAPK != "/swapped/arm64-v8a.apk" || sess2.DeviceSerial != "emu-32" {
		t.Fatalf("Run 2 override failed: apk=%q device=%q", sess2.TargetAPK, sess2.DeviceSerial)
	}
	if staticCalls.Load() != staticAfterRun1 || dynamicCalls.Load() <= dynamicAfterRun1 {
		t.Fatalf("expected staticCalls unchanged (%d) and dynamicCalls increased (>%d), got (%d, %d)",
			staticAfterRun1, dynamicAfterRun1, staticCalls.Load(), dynamicCalls.Load())
	}
	if len(sess2.PendingQuestions) != 0 {
		t.Fatalf("expected PendingQuestions cleared, got %+v", sess2.PendingQuestions)
	}
	mu.Lock()
	gotPrompt := lastDynamicPrompt
	mu.Unlock()
	if !strings.Contains(gotPrompt, "/swapped/arm64-v8a.apk") || !strings.Contains(gotPrompt, "emu-32") {
		t.Fatalf("expected dynamic prompt to contain swapped APK & device, got:\n%s", gotPrompt)
	}

	// Verify hydrateSwarmRequest preserves swapped session materials on a subsequent resume even when omitted in req.
	hydrated := app.hydrateSwarmRequest(ai.SwarmRunRequest{
		CaseID: createdCase.ID,
		Resume: true,
	}, sess2)
	if hydrated.TargetAPK != "/swapped/arm64-v8a.apk" || hydrated.DeviceSerial != "emu-32" {
		t.Fatalf("hydrateSwarmRequest clobbered swapped session materials: apk=%q device=%q", hydrated.TargetAPK, hydrated.DeviceSerial)
	}
}

func TestAISwarmUpdateBlackboardRPC(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer func() {
		if app.aiMgr != nil {
			app.aiMgr.CancelAllSwarms()
			app.aiMgr.CancelAllAgents()
			app.aiMgr.CancelAllHarnesses()
		}
	}()

	var evMu sync.Mutex
	var bbUpdatedEvents []ai.SwarmEvent
	app.events.SetEmitter(func(event string, data ...interface{}) {
		if event != EventAISwarm || len(data) == 0 {
			return
		}
		if ev, ok := data[0].(ai.SwarmEvent); ok && ev.Phase == ai.SwarmEventBlackboardUpdated {
			evMu.Lock()
			bbUpdatedEvents = append(bbUpdatedEvents, ev)
			evMu.Unlock()
		}
	})

	var staticCalls atomic.Int32
	var algoCalls atomic.Int32
	var validatorCalls atomic.Int32
	var promptMu sync.Mutex
	var lastAlgoPrompt string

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

		var content string
		switch {
		case strings.Contains(sysPrompt, "Blackboard Evidence Reason Validator"):
			validatorCalls.Add(1)
			if strings.Contains(userPrompt, "ungrounded") {
				raw, _ := json.Marshal(map[string]any{
					"approved":       false,
					"score":          22,
					"summary":        "Rejected: reason lacks verifiable Frida/IDA or packet evidence.",
					"issues":         []string{"No concrete reverse-engineering proof provided"},
					"impacted_roles": []string{ai.SwarmRoleAlgo},
				})
				content = string(raw)
			} else {
				raw, _ := json.Marshal(map[string]any{
					"approved":       true,
					"score":          94,
					"summary":        "Approved: IDA + Frida trace confirms true nativeSign offset is 0x4180.",
					"issues":         []string{},
					"impacted_roles": []string{ai.SwarmRoleAlgo},
				})
				content = string(raw)
			}

		case detectSwarmRoleForGUITest(sysPrompt) == ai.SwarmRoleStatic:
			staticCalls.Add(1)
			raw, _ := json.Marshal(map[string]any{
				"thought": "Mapped initial JNI export",
				"plan":    "Finish static",
				"action":  "finish",
				"summary": "Located nativeSign at libsign.so!0x4120.",
				"verdict": "confirmed",
				"blackboard": []map[string]any{
					{
						"kind":     "symbol",
						"title":    "nativeSign JNI entry",
						"value":    "libsign.so!0x4120",
						"evidence": "ELF export table",
					},
				},
			})
			content = string(raw)

		case detectSwarmRoleForGUITest(sysPrompt) == ai.SwarmRoleAlgo:
			algoCalls.Add(1)
			promptMu.Lock()
			lastAlgoPrompt = userPrompt
			promptMu.Unlock()
			raw, _ := json.Marshal(map[string]any{
				"thought": "Verify signing algorithm",
				"plan":    "Finish algo",
				"action":  "finish",
				"summary": "Reproduced signing algorithm and verified parity.",
				"verdict": "confirmed",
				"blackboard": []map[string]any{
					{
						"kind":     "parity",
						"title":    "X-Sign parity verified",
						"value":    "HMAC-SHA256 matched",
						"evidence": "verify_parity exact match",
					},
				},
			})
			content = string(raw)

		default:
			raw, _ := json.Marshal(map[string]any{
				"executive_summary": "Swarm completed cleanly.",
				"overall_verdict":   "confirmed",
			})
			content = string(raw)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "chatcmpl-wails-bb",
			"model": body.Model,
			"choices": []map[string]any{
				{"message": map[string]any{"role": "assistant", "content": content}},
			},
			"usage": map[string]any{"prompt_tokens": 55, "completion_tokens": 25, "total_tokens": 80},
		})
	}))
	defer srv.Close()

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "p-wails-bb",
		Name:     "Wails BB Flash",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srv.URL + "/v1",
		APIKey:   "sk-wails-bb-123456",
		Model:    "gemini-2.5-flash",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	if err := app.SetActiveAIProfile("p-wails-bb"); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}

	const caseID = "case-wails-bb-rpc"
	reporterOff := false
	sess1, err := startAISwarmAndWait(t, app, ai.SwarmRunRequest{
		CaseID:           caseID,
		Goal:             "Recover X-Sign from libsign.so",
		ExecutionMode:    ai.SwarmExecStaged,
		Roles:            []string{ai.SwarmRoleStatic, ai.SwarmRoleAlgo},
		MaxStepsPerAgent: 2,
		ReporterEnabled:  &reporterOff,
	})
	if err != nil {
		t.Fatalf("StartAISwarm initial: %v", err)
	}
	if sess1.Status != ai.SwarmStatusCompleted || len(sess1.Blackboard) < 1 {
		t.Fatalf("expected completed session with blackboard entries, got status=%q bb=%d", sess1.Status, len(sess1.Blackboard))
	}

	var symEntryID string
	for _, e := range sess1.Blackboard {
		if e.Title == "nativeSign JNI entry" {
			symEntryID = e.ID
			break
		}
	}
	if symEntryID == "" {
		t.Fatalf("missing static symbol entry in blackboard: %+v", sess1.Blackboard)
	}

	// 1. Layer 1 deterministic rejection (must NOT call LLM validator or mutate session).
	rejPre, err := app.UpdateAISwarmBlackboard(ai.BlackboardUpdateRequest{
		CaseID:  caseID,
		EntryID: symEntryID,
		Title:   "nativeSign JNI entry",
		Value:   "libsign.so!0x4180",
		Reason:  "更新一下",
		Locale:  "zh-CN",
	})
	if err != nil {
		t.Fatalf("UpdateAISwarmBlackboard(precheck reject): %v", err)
	}
	if rejPre.Updated || rejPre.Validation.Approved || validatorCalls.Load() != 0 {
		t.Fatalf("expected Layer 1 rejection with 0 validator calls, got res=%+v calls=%d", rejPre, validatorCalls.Load())
	}

	// 2. Layer 2 AI semantic rejection (must NOT mutate session or emit blackboard_updated).
	rejAI, err := app.UpdateAISwarmBlackboard(ai.BlackboardUpdateRequest{
		CaseID:    caseID,
		EntryID:   symEntryID,
		Title:     "nativeSign JNI entry",
		Value:     "libsign.so!0x9999",
		Reason:    "This is an ungrounded hunch without any technical proof at all",
		AutoRerun: true,
		Locale:    "en",
	})
	if err != nil {
		t.Fatalf("UpdateAISwarmBlackboard(AI reject): %v", err)
	}
	if rejAI.Updated || rejAI.Validation.Approved || rejAI.Validation.Score != 22 || validatorCalls.Load() != 1 {
		t.Fatalf("expected AI semantic rejection, got res=%+v calls=%d", rejAI, validatorCalls.Load())
	}
	evMu.Lock()
	evAfterReject := len(bbUpdatedEvents)
	evMu.Unlock()
	if evAfterReject != 0 {
		t.Fatalf("expected 0 blackboard_updated events after rejection, got %d", evAfterReject)
	}

	// 3. Layer 2 AI approval -> mutates entry, invalidates parity_verified, emits blackboard_updated, returns RerunRoles & RerunPrompt.
	okRes, err := app.UpdateAISwarmBlackboard(ai.BlackboardUpdateRequest{
		CaseID:    caseID,
		EntryID:   symEntryID,
		Kind:      "symbol",
		Title:     "nativeSign JNI entry",
		Value:     "libsign.so!0x4180",
		Evidence:  "IDA + Frida backtrace confirmed 0x4180",
		Reason:    "IDA decompilation and Frida backtrace verified real nativeSign entrypoint is 0x4180",
		AutoRerun: true,
		Locale:    "en",
	})
	if err != nil {
		t.Fatalf("UpdateAISwarmBlackboard(approve): %v", err)
	}
	if !okRes.Updated || !okRes.Validation.Approved || okRes.Validation.Score != 94 {
		t.Fatalf("expected approved blackboard update, got %+v", okRes)
	}
	if okRes.Entry == nil || okRes.Entry.Revision != 1 || okRes.Entry.PreviousValue != "libsign.so!0x4120" || okRes.Entry.Value != "libsign.so!0x4180" {
		t.Fatalf("unexpected revised entry: %+v", okRes.Entry)
	}
	if len(okRes.RerunRoles) != 1 || okRes.RerunRoles[0] != ai.SwarmRoleAlgo {
		t.Fatalf("expected RerunRoles=[algo-restorer], got %v", okRes.RerunRoles)
	}
	if !strings.Contains(okRes.RerunPrompt, "libsign.so!0x4180") {
		t.Fatalf("expected RerunPrompt to include revised value, got %q", okRes.RerunPrompt)
	}

	evMu.Lock()
	evAfterApprove := len(bbUpdatedEvents)
	evMu.Unlock()
	if evAfterApprove != 1 {
		t.Fatalf("expected 1 blackboard_updated event after approval, got %d", evAfterApprove)
	}

	// 4. Trigger targeted downstream rerun using returned RerunRoles & RerunPrompt.
	staticBeforeRerun := staticCalls.Load()
	algoBeforeRerun := algoCalls.Load()
	sess2, err := startAISwarmAndWait(t, app, ai.SwarmRunRequest{
		CaseID:           caseID,
		Resume:           true,
		TargetRoles:      okRes.RerunRoles,
		FollowUp:         okRes.RerunPrompt,
		MaxStepsPerAgent: 2,
		ReporterEnabled:  &reporterOff,
	})
	if err != nil {
		t.Fatalf("StartAISwarm(targeted rerun): %v", err)
	}
	if sess2.Status != ai.SwarmStatusCompleted {
		t.Fatalf("expected completed targeted rerun, got %q", sess2.Status)
	}
	if staticCalls.Load() != staticBeforeRerun || algoCalls.Load() <= algoBeforeRerun {
		t.Fatalf("expected staticCalls unchanged (%d) and algoCalls increased (>%d) on targeted rerun, got (%d, %d)",
			staticBeforeRerun, algoBeforeRerun, staticCalls.Load(), algoCalls.Load())
	}
	promptMu.Lock()
	gotAlgoPrompt := lastAlgoPrompt
	promptMu.Unlock()
	if !strings.Contains(gotAlgoPrompt, "[USER-VERIFIED v1") || !strings.Contains(gotAlgoPrompt, "libsign.so!0x4180") {
		t.Fatalf("expected downstream algo rerun prompt to carry [USER-VERIFIED v1] and revised value, got:\n%s", gotAlgoPrompt)
	}
}

func TestAISwarmArchiveAndVerifyRPC(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer func() {
		if app.aiMgr != nil {
			app.aiMgr.CancelAllSwarms()
			app.aiMgr.CancelAllAgents()
			app.aiMgr.CancelAllHarnesses()
		}
	}()

	const caseID = "case-wails-archive-4d"

	// 1. Path traversal must be rejected on both RPCs.
	if _, err := app.GetAISwarmArchive("../escape"); err == nil {
		t.Fatal("GetAISwarmArchive must reject path traversal")
	}
	if _, err := app.ArchiveAndVerifyAISwarm("../escape", false); err == nil {
		t.Fatal("ArchiveAndVerifyAISwarm must reject path traversal")
	}

	// 2. Unarchived valid case returns cleanly with nil Manifest.
	emptyRes, err := app.GetAISwarmArchive(caseID)
	if err != nil {
		t.Fatalf("GetAISwarmArchive(unarchived): %v", err)
	}
	if emptyRes == nil || emptyRes.Manifest != nil {
		t.Fatalf("expected non-nil empty result with nil Manifest before archival, got %+v", emptyRes)
	}

	// 3. Seed clean workspace script & deployment bundle inside app.certDir.
	wsDir := filepath.Join(app.certDir, "workspaces", caseID)
	depDir := filepath.Join(app.certDir, "deployments", caseID)
	if err := os.MkdirAll(wsDir, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}
	if err := os.MkdirAll(depDir, 0o700); err != nil {
		t.Fatalf("mkdir dep: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "signer.py"), []byte("import hashlib\ndef sign(s):\n    return hashlib.sha256(s.encode()).hexdigest()\n"), 0o600); err != nil {
		t.Fatalf("write signer.py: %v", err)
	}
	if err := os.WriteFile(filepath.Join(depDir, "openapi.json"), []byte(`{"openapi":"3.0.3","paths":{"/gw/sign":{}}}`), 0o600); err != nil {
		t.Fatalf("write openapi.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(depDir, "Dockerfile"), []byte("FROM alpine:3.20\n"), 0o600); err != nil {
		t.Fatalf("write Dockerfile: %v", err)
	}

	var criticMu sync.Mutex
	var criticModels []string
	var algoTurns atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

		var content string
		switch {
		case strings.Contains(sysPrompt, "Independent Adversarial Devil's-Advocate 4D"):
			criticMu.Lock()
			criticModels = append(criticModels, body.Model)
			criticMu.Unlock()
			raw, _ := json.Marshal(map[string]any{
				"dimensions": map[string]any{
					"reasoning_depth":     map[string]any{"score": 88, "evidence": []string{"tool-grounded parity check"}, "deficits": []string{}},
					"pattern_recognition": map[string]any{"score": 86, "evidence": []string{"SHA-256 verified"}, "deficits": []string{}},
					"noise_filtering":     map[string]any{"score": 92, "evidence": []string{"clean artifacts"}, "deficits": []string{}},
					"context_integration": map[string]any{"score": 85, "evidence": []string{"coherent synthesis"}, "deficits": []string{}},
				},
				"additional_fixation_signals": []any{},
				"falsification_actions":       []string{"Re-verify with secondary random input vector"},
				"falsification_prompt":        "Run verify_parity against a second random payload to confirm zero salt drift.",
			})
			content = string(raw)

		case detectSwarmRoleForGUITest(sysPrompt) == ai.SwarmRoleAlgo:
			if algoTurns.Add(1) == 1 {
				raw, _ := json.Marshal(map[string]any{
					"thought": "Verify SHA-256 via crypto_analyze",
					"plan":    "Run crypto_analyze",
					"action":  "tool",
					"tool":    "crypto_analyze",
					"args": map[string]any{
						"mode":          "run",
						"op":            "sha256",
						"input":         "archive-test",
						"input_format":  "utf8",
						"output_format": "hex",
					},
				})
				content = string(raw)
			} else {
				raw, _ := json.Marshal(map[string]any{
					"thought":    "Algorithm confirmed via crypto_analyze",
					"plan":       "Finish algo",
					"action":     "finish",
					"summary":    "SHA-256 verified cleanly.",
					"verdict":    "confirmed",
					"confidence": 0.96,
					"blackboard": []map[string]any{
						{"kind": "parity", "title": "SHA-256 Parity", "value": "matched", "evidence": "crypto_analyze"},
					},
				})
				content = string(raw)
			}

		default:
			raw, _ := json.Marshal(map[string]any{
				"executive_summary": "Verified SHA-256 signer and clean bundle.",
				"deployment_ready":  true,
				"overall_verdict":   "confirmed",
			})
			content = string(raw)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "chatcmpl-wails-arch",
			"model": body.Model,
			"choices": []map[string]any{
				{"message": map[string]any{"role": "assistant", "content": content}},
			},
			"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 25, "total_tokens": 75},
		})
	}))
	defer srv.Close()

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "p-arch-primary",
		Name:     "Primary Swarm Model",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srv.URL + "/v1",
		APIKey:   "sk-arch-primary-123",
		Model:    "model-primary-gui",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile primary: %v", err)
	}
	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "p-arch-critic",
		Name:     "Independent 4D Critic",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srv.URL + "/v1",
		APIKey:   "sk-arch-critic-456",
		Model:    "model-critic-4d-gui",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile critic: %v", err)
	}
	if err := app.SetActiveAIProfile("p-arch-primary"); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}

	// 4. StartAISwarm should auto-archive deterministically on completion!
	reporterOff := false
	sess, err := startAISwarmAndWait(t, app, ai.SwarmRunRequest{
		CaseID:           caseID,
		Goal:             "Recover SHA-256 signer and verify artifacts",
		ExecutionMode:    ai.SwarmExecStaged,
		Roles:            []string{ai.SwarmRoleAlgo},
		MaxStepsPerAgent: 4,
		ReporterEnabled:  &reporterOff,
	})
	if err != nil {
		t.Fatalf("StartAISwarm: %v", err)
	}
	if sess.Status != ai.SwarmStatusCompleted {
		t.Fatalf("expected completed swarm, got %q", sess.Status)
	}
	if sess.ArchivePath == "" || sess.LastAudit == nil {
		t.Fatalf("expected auto-archive after StartAISwarm, got path=%q audit=%v", sess.ArchivePath, sess.LastAudit)
	}

	// 5. Call ArchiveAndVerifyAISwarm(caseID, true) -> must use independent critic model!
	archRes, err := app.ArchiveAndVerifyAISwarm(caseID, true)
	if err != nil {
		t.Fatalf("ArchiveAndVerifyAISwarm: %v", err)
	}
	if archRes.Manifest == nil || archRes.Audit == nil {
		t.Fatalf("expected non-nil manifest & audit: %+v", archRes)
	}
	if archRes.Manifest.SchemaVersion != ai.CaseArchiveSchemaVersion {
		t.Fatalf("SchemaVersion = %q, want %q", archRes.Manifest.SchemaVersion, ai.CaseArchiveSchemaVersion)
	}
	if archRes.Audit.Fallback || archRes.Audit.AuditorModel != "model-critic-4d-gui" {
		t.Fatalf("expected independent LLM critic model-critic-4d-gui (fallback=false), got model=%q fallback=%v",
			archRes.Audit.AuditorModel, archRes.Audit.Fallback)
	}
	criticMu.Lock()
	gotCriticModels := append([]string(nil), criticModels...)
	criticMu.Unlock()
	if len(gotCriticModels) != 1 || gotCriticModels[0] != "model-critic-4d-gui" {
		t.Fatalf("expected 1 critic call on model-critic-4d-gui, got %v", gotCriticModels)
	}

	// 6. GetAISwarmArchive reloads persisted manifest & LLM-audited 4D report cleanly.
	gotArchive, err := app.GetAISwarmArchive(caseID)
	if err != nil {
		t.Fatalf("GetAISwarmArchive: %v", err)
	}
	if gotArchive.Manifest == nil || gotArchive.Audit == nil {
		t.Fatalf("GetAISwarmArchive returned nil manifest/audit: %+v", gotArchive)
	}
	if gotArchive.Manifest.TotalFiles != archRes.Manifest.TotalFiles || gotArchive.Audit.AuditorModel != "model-critic-4d-gui" {
		t.Fatalf("GetAISwarmArchive mismatch: manifest=%+v audit=%+v", gotArchive.Manifest, gotArchive.Audit)
	}

	// 7. Concurrent -race stress check on ArchiveAndVerifyAISwarm + GetAISwarmArchive.
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, rerr := app.ArchiveAndVerifyAISwarm(caseID, false); rerr != nil {
				t.Errorf("concurrent ArchiveAndVerifyAISwarm: %v", rerr)
			}
		}()
		go func() {
			defer wg.Done()
			if _, gerr := app.GetAISwarmArchive(caseID); gerr != nil {
				t.Errorf("concurrent GetAISwarmArchive: %v", gerr)
			}
		}()
	}
	wg.Wait()
}

func TestAISwarmArchiveOfflineDeterministicRPC(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer func() {
		if app.aiMgr != nil {
			app.aiMgr.CancelAllSwarms()
			app.aiMgr.CancelAllAgents()
			app.aiMgr.CancelAllHarnesses()
		}
	}()

	const caseID = "case-wails-offline-archive"

	// 1. Path traversal rejected.
	if _, err := app.ArchiveAndVerifyAISwarm("../bad", false); err == nil {
		t.Fatal("ArchiveAndVerifyAISwarm must reject path traversal")
	}
	if _, err := app.GetAISwarmArchive("../bad"); err == nil {
		t.Fatal("GetAISwarmArchive must reject path traversal")
	}

	// 2. Seed persisted SwarmSession + clean workspace + deployment bundle on disk.
	wsDir := filepath.Join(app.certDir, "workspaces", caseID)
	depDir := filepath.Join(app.certDir, "deployments", caseID)
	swarmDir := filepath.Join(app.certDir, "ai-swarm")
	for _, d := range []string{wsDir, depDir, swarmDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	if err := os.WriteFile(filepath.Join(wsDir, "signer.py"), []byte("def sign(x):\n    return x\n"), 0o600); err != nil {
		t.Fatalf("write signer.py: %v", err)
	}
	if err := os.WriteFile(filepath.Join(depDir, "openapi.json"), []byte(`{"openapi":"3.0.3","paths":{"/gw/sign":{}}}`), 0o600); err != nil {
		t.Fatalf("write openapi.json: %v", err)
	}

	seededSess := ai.SwarmSession{
		ID:       "swm-offline-1",
		CaseID:   caseID,
		CaseName: "Offline Archive Case",
		Goal:     "Verify offline archival & 4D audit",
		Status:   ai.SwarmStatusCompleted,
		Milestones: map[string]string{
			ai.SwarmMilestoneStaticMapped:    ai.MilestoneStatusVerified,
			ai.SwarmMilestoneDynamicCaptured: ai.MilestoneStatusVerified,
			ai.SwarmMilestoneAlgoReproduced:  ai.MilestoneStatusVerified,
			ai.SwarmMilestoneParityVerified:  ai.MilestoneStatusVerified,
			ai.SwarmMilestoneServiceDeployed: ai.MilestoneStatusVerified,
		},
		Lanes: []ai.SwarmAgentLane{
			{
				Role: ai.SwarmRoleAlgo, Phase: 3, Status: ai.SwarmLaneStatusCompleted,
				Verdict: ai.HarnessVerdictConfirmed, Confidence: 0.96,
				Steps: []ai.AgentStep{
					{Index: 1, Status: "done", Tool: "verify_parity", Output: `{"matched":true}`},
				},
			},
			{
				Role: ai.SwarmRoleDeploy, Phase: 4, Status: ai.SwarmLaneStatusCompleted,
				Verdict: ai.HarnessVerdictConfirmed, Confidence: 0.95,
				Steps: []ai.AgentStep{
					{Index: 1, Status: "done", Tool: "export_deployment", Output: `{"ok":true}`},
				},
			},
		},
		Blackboard: []ai.SwarmBlackboardEntry{
			{ID: "bb-1", Phase: 3, Role: ai.SwarmRoleAlgo, Kind: "parity", Title: "Parity", Value: "matched"},
			{ID: "bb-2", Phase: 4, Role: ai.SwarmRoleDeploy, Kind: "deploy", Title: "Bundle", Value: filepath.Join(depDir, "openapi.json")},
		},
		Synthesis: &ai.SwarmSynthesis{
			ExecutiveSummary: "Offline verified bundle.",
			DeploymentReady:  true,
			OverallVerdict:   ai.HarnessVerdictConfirmed,
		},
	}
	rawSess, err := json.MarshalIndent(seededSess, "", "  ")
	if err != nil {
		t.Fatalf("marshal seeded session: %v", err)
	}
	if err := os.WriteFile(filepath.Join(swarmDir, caseID+".json"), rawSess, 0o600); err != nil {
		t.Fatalf("write seeded session: %v", err)
	}

	// 3. ArchiveAndVerifyAISwarm (offline deterministic) + GetAISwarmArchive.
	res, err := app.ArchiveAndVerifyAISwarm(caseID, false)
	if err != nil {
		t.Fatalf("ArchiveAndVerifyAISwarm: %v", err)
	}
	if res.Manifest == nil || res.Audit == nil {
		t.Fatalf("expected non-nil manifest & audit: %+v", res)
	}
	if res.Manifest.SchemaVersion != ai.CaseArchiveSchemaVersion || res.Manifest.TotalFiles < 12 {
		t.Fatalf("unexpected manifest: %+v", res.Manifest)
	}
	if res.Audit.OverallVerdict != ai.AuditVerdictVerified || res.Audit.FixationRiskLevel != ai.FixationRiskLow {
		t.Fatalf("expected verified/low risk, got verdict=%q risk=%q signals=%+v",
			res.Audit.OverallVerdict, res.Audit.FixationRiskLevel, res.Audit.FixationSignals)
	}

	got, err := app.GetAISwarmArchive(caseID)
	if err != nil {
		t.Fatalf("GetAISwarmArchive: %v", err)
	}
	if got.Manifest == nil || got.Audit == nil || got.Manifest.TotalFiles != res.Manifest.TotalFiles {
		t.Fatalf("GetAISwarmArchive mismatch: %+v", got)
	}

	// 4. Introduce a hollow placeholder stub in workspace -> ArchiveAndVerifyAISwarm MUST catch artifact_claim_drift!
	if err := os.WriteFile(filepath.Join(wsDir, "signer.py"), []byte("# TODO: CONFIG 空槽位\ndef sign():\n    pass # stub\n"), 0o600); err != nil {
		t.Fatalf("write stub signer.py: %v", err)
	}
	driftRes, err := app.ArchiveAndVerifyAISwarm(caseID, false)
	if err != nil {
		t.Fatalf("ArchiveAndVerifyAISwarm(drift): %v", err)
	}
	if driftRes.Audit.OverallVerdict != ai.AuditVerdictFixationRisk {
		t.Fatalf("expected fixation_risk on placeholder stub drift, got %q (signals=%+v)",
			driftRes.Audit.OverallVerdict, driftRes.Audit.FixationSignals)
	}

	// 5. Concurrent -race stress test.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, rerr := app.ArchiveAndVerifyAISwarm(caseID, false); rerr != nil {
				t.Errorf("concurrent ArchiveAndVerifyAISwarm: %v", rerr)
			}
		}()
		go func() {
			defer wg.Done()
			if _, gerr := app.GetAISwarmArchive(caseID); gerr != nil {
				t.Errorf("concurrent GetAISwarmArchive: %v", gerr)
			}
		}()
	}
	wg.Wait()
}

func TestAISwarmPlanTasksAndCancelRoleRPCs(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer func() {
		if app.aiMgr != nil {
			app.aiMgr.CancelAllSwarms()
			app.aiMgr.CancelAllAgents()
			app.aiMgr.CancelAllHarnesses()
		}
	}()

	// 1. Create an RE Case with APK/package metadata, attach 1 connected device, and persist an active Breakthrough Dossier.
	createdCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "Master Orchestrator Case",
		PackageName: "com.example.masterapp",
		TargetAPK:   "/tmp/masterapp.apk",
		TargetSO:    "libmaster.so",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}
	app.deviceMu.Lock()
	app.connectedDevices["emu-master-5554"] = &connectedDeviceSession{}
	app.deviceMu.Unlock()

	if _, err := app.persistBreakthroughDossier(createdCase.ID, &BreakthroughDossier{
		ID:              "dos-master-1",
		CaseID:          createdCase.ID,
		FlowID:          "flow-order-sign",
		Goal:            "Recover X-Master-Sign on /api/v3/checkout",
		TargetPlatform:  "android",
		Method:          "POST",
		Host:            "api.masterapp.test",
		Path:            "/api/v3/checkout",
		URL:             "https://api.masterapp.test/api/v3/checkout",
		Status:          200,
		BusinessSummary: "Checkout submission protected by X-Master-Sign header",
		Params: []BreakthroughParam{
			{Name: "X-Master-Sign", Location: "header", Category: "signature", SuspectedAlgo: "HMAC-SHA256"},
		},
		StaticBlueprint: BreakthroughStaticBlueprint{
			SearchKeywords: []string{"/api/v3/checkout", "X-Master-Sign"},
			NativeHints:    []string{"libmaster.so"},
		},
		DynamicBlueprint: BreakthroughDynamicBlueprint{
			HookTargets: []string{"com.example.masterapp.NetSigner.sign"},
		},
		ResponseAnalysis: BreakthroughResponseAnalysis{
			SuccessOracle: "HTTP 200 with code == 0",
		},
	}); err != nil {
		t.Fatalf("persistBreakthroughDossier: %v", err)
	}

	// 2. Verify offline deterministic PlanAISwarmTasks BEFORE any AI profile is configured.
	offlinePlan, err := app.PlanAISwarmTasks(ai.SwarmTaskPlanRequest{
		CaseID: createdCase.ID,
		Locale: "zh-CN",
	})
	if err != nil {
		t.Fatalf("offline PlanAISwarmTasks: %v", err)
	}
	if !offlinePlan.Fallback || len(offlinePlan.RoleTasks) != 4 {
		t.Fatalf("expected offline fallback with 4 role tasks, got %+v", offlinePlan)
	}
	if !strings.Contains(offlinePlan.Goal, "X-Master-Sign") {
		t.Fatalf("expected goal auto-hydrated from persisted Breakthrough Dossier, got %q", offlinePlan.Goal)
	}
	if !strings.Contains(offlinePlan.RoleTasks[ai.SwarmRoleDynamic], "emu-master-5554") {
		t.Fatalf("expected connected device serial hydrated into dynamic task, got %q", offlinePlan.RoleTasks[ai.SwarmRoleDynamic])
	}

	// 3. Configure live mock LLM server to verify PlanAISwarmTasks hydration + StartAISwarm + CancelAISwarmRole.
	var plannerPromptMu sync.Mutex
	var plannerUserPrompt string
	dynInFlight := make(chan struct{})
	staticRelease := make(chan struct{})
	var dynOnce sync.Once
	var staticCalls, dynCalls atomic.Int32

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

		var content string
		switch {
		case strings.Contains(sysPrompt, "Swarm Master Commander"):
			plannerPromptMu.Lock()
			plannerUserPrompt = userPrompt
			plannerPromptMu.Unlock()
			raw, _ := json.Marshal(map[string]any{
				"summary":          "Split checkout X-Master-Sign across static JNI and dynamic OkHttp hooks.",
				"recommended_mode": "concurrent",
				"role_tasks": map[string]string{
					ai.SwarmRoleStatic:  "Locate NetSigner.sign and libmaster.so JNI offsets for X-Master-Sign",
					ai.SwarmRoleDynamic: "Hook com.example.masterapp.NetSigner.sign on emu-master-5554",
					ai.SwarmRoleAlgo:    "Reconstruct X-Master-Sign HMAC-SHA256 signer and verify parity",
					ai.SwarmRoleDeploy:  "Promote verified checkout signer to /gw/master-checkout",
				},
				"role_rationales": map[string]string{
					ai.SwarmRoleStatic:  "Maps static JNI entry",
					ai.SwarmRoleDynamic: "Captures live checkout payload",
					ai.SwarmRoleAlgo:    "Proves exact parity",
					ai.SwarmRoleDeploy:  "Publishes gateway route",
				},
			})
			content = string(raw)

		case strings.Contains(sysPrompt, "Swarm Lead Synthesizer"):
			raw, _ := json.Marshal(map[string]any{
				"executive_summary": "Static lane finished; dynamic lane handled independently.",
				"overall_verdict":   "conditional",
			})
			content = string(raw)

		case strings.Contains(sysPrompt, ai.SwarmRoleDynamic):
			if dynCalls.Add(1) == 1 {
				dynOnce.Do(func() { close(dynInFlight) })
				<-r.Context().Done()
				return
			}
			raw, _ := json.Marshal(map[string]any{
				"thought":      "Re-run dynamic lane cleanly",
				"plan":         "Finish dynamic",
				"action":       "finish",
				"summary":      "Dynamic lane completed on targeted single-role dispatch.",
				"key_findings": []string{"Captured live X-Master-Sign sample"},
				"verdict":      "confirmed",
				"confidence":   0.92,
				"blackboard":   []map[string]any{{"kind": "hook", "title": "NetSigner.sign", "value": "captured"}},
			})
			content = string(raw)

		case strings.Contains(sysPrompt, ai.SwarmRoleStatic):
			staticCalls.Add(1)
			select {
			case <-staticRelease:
			case <-r.Context().Done():
				return
			}
			raw, _ := json.Marshal(map[string]any{
				"thought":      "Finish static lane",
				"plan":         "Finish",
				"action":       "finish",
				"summary":      "Static lane located libmaster.so!0x5510.",
				"key_findings": []string{"libmaster.so!0x5510"},
				"verdict":      "confirmed",
				"confidence":   0.94,
				"blackboard":   []map[string]any{{"kind": "symbol", "title": "NetSigner", "value": "libmaster.so!0x5510"}},
			})
			content = string(raw)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-wails-master",
			"model":   body.Model,
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": content}}},
			"usage":   map[string]any{"prompt_tokens": 30, "completion_tokens": 20, "total_tokens": 50},
		})
	}))
	defer srv.Close()

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "p-wails-master",
		Name:     "Wails Master LLM",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srv.URL + "/v1",
		APIKey:   "sk-wails-master-123456",
		Model:    "gpt-4.1",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	if err := app.SetActiveAIProfile("p-wails-master"); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}

	// 4. Live PlanAISwarmTasks RPC: verify Breakthrough Dossier + Case metadata hydration!
	livePlan, err := app.PlanAISwarmTasks(ai.SwarmTaskPlanRequest{
		CaseID: createdCase.ID,
		Goal:   "Recover X-Master-Sign for POST /api/v3/checkout",
		Locale: "en",
	})
	if err != nil {
		t.Fatalf("live PlanAISwarmTasks: %v", err)
	}
	if livePlan.Fallback || livePlan.Model != "gpt-4.1" {
		t.Fatalf("expected live LLM plan, got %+v", livePlan)
	}
	plannerPromptMu.Lock()
	gotPlannerPrompt := plannerUserPrompt
	plannerPromptMu.Unlock()
	for _, want := range []string{
		"com.example.masterapp",
		"/tmp/masterapp.apk",
		"emu-master-5554",
		"Active Breakthrough Dossier Evidence",
		"https://api.masterapp.test/api/v3/checkout",
		"X-Master-Sign",
		"com.example.masterapp.NetSigner.sign",
	} {
		if !strings.Contains(gotPlannerPrompt, want) {
			t.Errorf("PlanAISwarmTasks prompt missing hydrated context %q:\n%s", want, gotPlannerPrompt)
		}
	}

	// 5. Launch StartAISwarm with RoleTasks and cancel ONLY dynamic-debugger via CancelAISwarmRole RPC.
	reporterOff := false
	if _, runErr := app.StartAISwarm(ai.SwarmRunRequest{
		CaseID:           createdCase.ID,
		Goal:             livePlan.Goal,
		ExecutionMode:    ai.SwarmExecConcurrent,
		Roles:            []string{ai.SwarmRoleStatic, ai.SwarmRoleDynamic},
		RoleTasks:        livePlan.RoleTasks,
		MaxConcurrency:   2,
		MaxStepsPerAgent: 2,
		ReporterEnabled:  &reporterOff,
	}); runErr != nil {
		close(staticRelease)
		t.Fatalf("StartAISwarm: %v", runErr)
	}

	select {
	case <-dynInFlight:
	case <-time.After(3 * time.Second):
		close(staticRelease)
		t.Fatal("timed out waiting for dynamic-debugger lane to start")
	}

	stopped, err := app.CancelAISwarmRole(createdCase.ID, ai.SwarmRoleDynamic)
	if err != nil || !stopped {
		close(staticRelease)
		t.Fatalf("CancelAISwarmRole = (%v, %v), want (true, nil)", stopped, err)
	}
	close(staticRelease)

	if !app.waitAISwarm(createdCase.ID, 5*time.Second) {
		t.Fatal("timed out waiting for StartAISwarm to finish after CancelAISwarmRole")
	}
	finishedSess, finErr := app.GetAISwarmSession(createdCase.ID)
	if finErr != nil || finishedSess == nil || finishedSess.Status != ai.SwarmStatusCompleted {
		t.Fatalf("expected completed swarm after isolated role cancel, got err=%v sess=%+v", finErr, finishedSess)
	}
	lanesByRole := make(map[string]ai.SwarmAgentLane)
	for _, ln := range finishedSess.Lanes {
		lanesByRole[ln.Role] = ln
	}
	if lanesByRole[ai.SwarmRoleStatic].Status != ai.SwarmLaneStatusCompleted {
		t.Fatalf("static-analyst status = %q, want completed", lanesByRole[ai.SwarmRoleStatic].Status)
	}
	if lanesByRole[ai.SwarmRoleDynamic].Status != ai.SwarmLaneStatusCancelled {
		t.Fatalf("dynamic-debugger status = %q, want cancelled", lanesByRole[ai.SwarmRoleDynamic].Status)
	}
	if lanesByRole[ai.SwarmRoleStatic].AssignedTask != livePlan.RoleTasks[ai.SwarmRoleStatic] {
		t.Fatalf("static AssignedTask mismatch: got %q", lanesByRole[ai.SwarmRoleStatic].AssignedTask)
	}

	// CancelAISwarmRole when idle returns (false, nil).
	idleStopped, err := app.CancelAISwarmRole(createdCase.ID, ai.SwarmRoleDynamic)
	if err != nil || idleStopped {
		t.Fatalf("idle CancelAISwarmRole = (%v, %v), want (false, nil)", idleStopped, err)
	}

	// 6. Single-role StartAISwarm dispatch with TargetRoles=[dynamic-debugger] & RoleTasks preserves static lane!
	staticBeforeRun2 := staticCalls.Load()
	dynBeforeRun2 := dynCalls.Load()
	sess2, err := startAISwarmAndWait(t, app, ai.SwarmRunRequest{
		CaseID:           createdCase.ID,
		TargetRoles:      []string{ai.SwarmRoleDynamic},
		RoleTasks:        map[string]string{ai.SwarmRoleDynamic: "Re-hook NetSigner.sign after Frida server restart"},
		MaxStepsPerAgent: 2,
		ReporterEnabled:  &reporterOff,
	})
	if err != nil {
		t.Fatalf("targeted StartAISwarm: %v", err)
	}
	if sess2.Status != ai.SwarmStatusCompleted {
		t.Fatalf("targeted StartAISwarm status = %q, want completed", sess2.Status)
	}
	if staticCalls.Load() != staticBeforeRun2 {
		t.Fatalf("static-analyst must NOT re-run on TargetRoles=[dynamic-debugger]: before=%d after=%d", staticBeforeRun2, staticCalls.Load())
	}
	if dynCalls.Load() <= dynBeforeRun2 {
		t.Fatalf("expected dynamic-debugger to execute on targeted dispatch: before=%d after=%d", dynBeforeRun2, dynCalls.Load())
	}
	lanes2 := make(map[string]ai.SwarmAgentLane)
	for _, ln := range sess2.Lanes {
		lanes2[ln.Role] = ln
	}
	if lanes2[ai.SwarmRoleStatic].Status != ai.SwarmLaneStatusCompleted || lanes2[ai.SwarmRoleStatic].Conclusion != "Static lane located libmaster.so!0x5510." {
		t.Fatalf("expected static-analyst lane preserved untouched, got %+v", lanes2[ai.SwarmRoleStatic])
	}
	if lanes2[ai.SwarmRoleDynamic].Status != ai.SwarmLaneStatusCompleted || lanes2[ai.SwarmRoleDynamic].AssignedTask != "Re-hook NetSigner.sign after Frida server restart" {
		t.Fatalf("expected dynamic-debugger completed with updated AssignedTask, got %+v", lanes2[ai.SwarmRoleDynamic])
	}
}

func TestAPKFileDialogFiltersByPlatform(t *testing.T) {
	darwinFilters := apkFileDialogFilters("darwin")
	if len(darwinFilters) != 1 {
		t.Fatalf("expected 1 APK filter on darwin without bogus '*.*' entry, got %+v", darwinFilters)
	}
	if strings.Contains(darwinFilters[0].Pattern, "*.*") {
		t.Fatalf("darwin APK filter must not include '*.*' wildcard, got %q", darwinFilters[0].Pattern)
	}
	if darwinFilters[0].Pattern != "*.apk;*.xapk;*.apks" {
		t.Fatalf("unexpected darwin APK filter pattern: %q", darwinFilters[0].Pattern)
	}

	for _, goos := range []string{"windows", "linux"} {
		filters := apkFileDialogFilters(goos)
		if len(filters) != 2 || filters[1].Pattern != "*.*" {
			t.Fatalf("expected APK + All Files filters on %s, got %+v", goos, filters)
		}
	}
}
