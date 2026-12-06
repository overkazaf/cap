package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func setupSwarmTestEnv(t *testing.T, handler http.Handler) (*SwarmRunner, *ConfigStore, *UsageStore, string, string) {
	t.Helper()
	capDir := t.TempDir()
	store, err := NewConfigStore(capDir)
	if err != nil {
		t.Fatalf("NewConfigStore failed: %v", err)
	}
	usage, err := NewUsageStore(capDir)
	if err != nil {
		t.Fatalf("NewUsageStore failed: %v", err)
	}
	baseURL, attach := startLocalHTTPTestServer(t, handler)
	client := NewClient()
	attach(client)

	runner := NewSwarmRunner(capDir, store, client)
	runner.SetUsageStore(usage)
	return runner, store, usage, baseURL, capDir
}

func addSwarmTestProfile(t *testing.T, store *ConfigStore, id, name, baseURL, model, apiKey string, setActive bool) {
	t.Helper()
	_, err := store.UpsertProfile(ProviderConfig{
		ID:       id,
		Name:     name,
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL,
		APIKey:   apiKey,
		Model:    model,
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("UpsertProfile(%s): %v", id, err)
	}
	if setActive {
		if err := store.SetActiveProfile(id); err != nil {
			t.Fatalf("SetActiveProfile(%s): %v", id, err)
		}
	}
}

func detectSwarmPromptRole(systemPrompt string) string {
	switch {
	case strings.Contains(systemPrompt, "Swarm Lead Synthesizer"):
		return "synthesis"
	case strings.Contains(systemPrompt, SwarmRoleStatic):
		return SwarmRoleStatic
	case strings.Contains(systemPrompt, SwarmRoleDynamic):
		return SwarmRoleDynamic
	case strings.Contains(systemPrompt, SwarmRoleAlgo):
		return SwarmRoleAlgo
	case strings.Contains(systemPrompt, SwarmRoleDeploy):
		return SwarmRoleDeploy
	default:
		return "unknown"
	}
}

func TestDefaultSwarmRolesAndGLMPreset(t *testing.T) {
	roles := DefaultSwarmRoles()
	if len(roles) != 4 {
		t.Fatalf("DefaultSwarmRoles() len = %d, want 4", len(roles))
	}
	wantRoles := []string{SwarmRoleStatic, SwarmRoleDynamic, SwarmRoleAlgo, SwarmRoleDeploy}
	for i, want := range wantRoles {
		if roles[i].Role != want {
			t.Errorf("roles[%d].Role = %q, want %q", i, roles[i].Role, want)
		}
		if roles[i].Phase != i+1 {
			t.Errorf("roles[%d].Phase = %d, want %d", i, roles[i].Phase, i+1)
		}
		if roles[i].TitleEN == "" || roles[i].TitleZH == "" || roles[i].GoalFocus == "" {
			t.Errorf("roles[%d] missing titles or goal_focus: %+v", i, roles[i])
		}
		if !roles[i].Enabled {
			t.Errorf("roles[%d] expected Enabled=true", i)
		}
	}

	presets := ListProviderPresets()
	foundGLM := false
	hasGLM53 := false
	for _, p := range presets {
		if p.ID == "glm" {
			foundGLM = true
			for _, m := range p.SuggestedModels {
				if m == "glm-5.3" {
					hasGLM53 = true
					break
				}
			}
		}
	}
	if !foundGLM {
		t.Fatal("ListProviderPresets() missing glm preset")
	}
	if !hasGLM53 {
		t.Fatal("glm preset missing \"glm-5.3\" in SuggestedModels")
	}
}

func TestSwarmConcurrentTrueParallelism(t *testing.T) {
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var arrived atomic.Int32
	releaseBarrier := make(chan struct{})
	var releaseOnce sync.Once

	var mu sync.Mutex
	seenModelsByRole := make(map[string]string)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		model, sysPrompt, _, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		role := detectSwarmPromptRole(sysPrompt)
		if role == "synthesis" {
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"executive_summary":  "Concurrent 3-role swarm verified static, dynamic, and algo signals.",
				"phase_progress":     map[string]string{"static": "done", "dynamic": "done", "algo": "done"},
				"verified_endpoints": []string{"POST https://api.example.com/v1/sign"},
				"recovered_algo":     "HMAC-SHA256(body, key)",
				"deployment_ready":   false,
				"remaining_gaps":     []string{"deploy phase not requested"},
				"recommended_next":   []string{"run service-deployer"},
				"overall_verdict":    "confirmed",
			}), "", 90, 45)
			return
		}

		mu.Lock()
		seenModelsByRole[role] = model
		mu.Unlock()

		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)

		// Synchronization barrier proving at least 2 (in fact 3) agents execute simultaneously.
		if arrived.Add(1) >= 3 {
			releaseOnce.Do(func() { close(releaseBarrier) })
		}
		select {
		case <-releaseBarrier:
		case <-r.Context().Done():
			return
		case <-time.After(3 * time.Second):
			// Timeout safety; assertion below will catch non-concurrent execution.
		}

		writeOpenAIMockResp(w, mustJSON(t, map[string]any{
			"thought":      fmt.Sprintf("%s reasoning in parallel", role),
			"plan":         fmt.Sprintf("Finish %s phase", role),
			"action":       "finish",
			"summary":      fmt.Sprintf("%s completed concurrently", role),
			"key_findings": []string{fmt.Sprintf("%s verified evidence", role)},
			"verdict":      "confirmed",
			"confidence":   0.92,
			"blackboard": []map[string]any{
				{
					"kind":     "finding",
					"title":    role + " discovery",
					"value":    "val-" + role,
					"evidence": "parallel-run",
				},
			},
		}), "chain-of-thought-"+role, 120, 60)
	})

	runner, store, usage, baseURL, _ := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "prof-deepseek", "DeepSeek V4", baseURL, "deepseek-v4-flash", "sk-ds-secret", true)
	addSwarmTestProfile(t, store, "prof-glm53", "GLM 5.3", baseURL, "glm-5.3", "sk-glm-secret", false)
	addSwarmTestProfile(t, store, "prof-glmflash", "GLM 5.3 Flash", baseURL, "glm-5.3-flash", "sk-glmf-secret", false)

	var eventsMu sync.Mutex
	var events []SwarmEvent
	thinkingBeforeDone := make(map[string]bool)

	sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:           "case-concurrent-1",
		CaseName:         "Concurrent Swarm Demo",
		Goal:             "Analyze app concurrently across static, dynamic, and algo specialists",
		ExecutionMode:    SwarmExecConcurrent,
		MaxConcurrency:   3,
		MaxStepsPerAgent: 4,
		Roles:            []string{SwarmRoleStatic, SwarmRoleDynamic, SwarmRoleAlgo},
		RoleModels: map[string]string{
			SwarmRoleStatic:  "prof-deepseek",
			SwarmRoleDynamic: "prof-glmflash",
			SwarmRoleAlgo:    "prof-glm53",
		},
		SynthesisProfileID: "prof-glm53",
	}, func(role string) ([]AgentToolSpec, AgentToolHandler) {
		return []AgentToolSpec{{Name: "tool_" + role, Description: "Role-specific tool"}}, func(ctx context.Context, call AgentToolCall) (string, error) {
			return "ok", nil
		}
	}, func(ev SwarmEvent) {
		eventsMu.Lock()
		events = append(events, ev)
		if ev.Phase == SwarmEventAgentThinking && ev.Role != "" {
			thinkingBeforeDone[ev.Role] = true
		}
		eventsMu.Unlock()
	})
	if err != nil {
		t.Fatalf("RunSwarm failed: %v", err)
	}

	if peak := maxInFlight.Load(); peak < 2 {
		t.Fatalf("expected true concurrency with maxInFlight >= 2, got %d", peak)
	}
	if sess.Status != SwarmStatusCompleted {
		t.Fatalf("session.Status = %q, want %q", sess.Status, SwarmStatusCompleted)
	}
	if sess.ExecutionMode != SwarmExecConcurrent {
		t.Fatalf("session.ExecutionMode = %q, want %q", sess.ExecutionMode, SwarmExecConcurrent)
	}
	if len(sess.Lanes) != 3 {
		t.Fatalf("len(sess.Lanes) = %d, want 3", len(sess.Lanes))
	}

	// Verify per-role model overrides took effect.
	if seenModelsByRole[SwarmRoleStatic] != "deepseek-v4-flash" {
		t.Errorf("static model = %q, want deepseek-v4-flash", seenModelsByRole[SwarmRoleStatic])
	}
	if seenModelsByRole[SwarmRoleDynamic] != "glm-5.3-flash" {
		t.Errorf("dynamic model = %q, want glm-5.3-flash", seenModelsByRole[SwarmRoleDynamic])
	}
	if seenModelsByRole[SwarmRoleAlgo] != "glm-5.3" {
		t.Errorf("algo model = %q, want glm-5.3", seenModelsByRole[SwarmRoleAlgo])
	}

	// Verify thinking events fired for every specialist role.
	for _, role := range []string{SwarmRoleStatic, SwarmRoleDynamic, SwarmRoleAlgo} {
		if !thinkingBeforeDone[role] {
			t.Errorf("expected SwarmEventAgentThinking event for role %s", role)
		}
	}

	// Verify UsageStore captured all 3 lane calls + 1 synthesis call under UsageKindSwarm.
	summary := usage.Summary("case-concurrent-1", 20)
	if summary.TotalCalls != 4 {
		t.Fatalf("UsageStore TotalCalls = %d, want 4 (3 lanes + 1 synthesis)", summary.TotalCalls)
	}
	expectedPrompt := 120*3 + 90
	expectedComp := 60*3 + 45
	if summary.TotalPromptTokens != expectedPrompt || summary.TotalCompletionTokens != expectedComp {
		t.Fatalf("UsageStore tokens = (%d, %d), want (%d, %d)",
			summary.TotalPromptTokens, summary.TotalCompletionTokens, expectedPrompt, expectedComp)
	}
	if len(summary.ByKind) != 1 || summary.ByKind[0].Key != UsageKindSwarm {
		t.Fatalf("UsageStore ByKind = %+v, want single key %q", summary.ByKind, UsageKindSwarm)
	}
	if sess.TotalPromptTokens != expectedPrompt || sess.TotalCompletionTokens != expectedComp || sess.TotalTokens != expectedPrompt+expectedComp {
		t.Fatalf("session tokens = (%d, %d, %d), want (%d, %d, %d)",
			sess.TotalPromptTokens, sess.TotalCompletionTokens, sess.TotalTokens,
			expectedPrompt, expectedComp, expectedPrompt+expectedComp)
	}
}

func TestSwarmStagedWavesAndBlackboardPropagation(t *testing.T) {
	var activeInFlight atomic.Int32
	var peakInFlight atomic.Int32
	var staticDone atomic.Bool
	var dynamicDone atomic.Bool
	var algoDone atomic.Bool

	var mu sync.Mutex
	roleStepCount := make(map[string]int)
	dynamicSawPrompt := ""
	algoSawPrompt := ""
	deploySawPrompt := ""
	dynamicStartedAfterStatic := false
	algoStartedAfterDynamic := false
	deployStartedAfterAlgo := false

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, userPrompt, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		role := detectSwarmPromptRole(sysPrompt)

		if role == "synthesis" {
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"executive_summary": "End-to-end 4-phase reverse engineering completed: static JNI offset, dynamic Frida hook, verified SHA-256 parity, and exported Docker gateway.",
				"phase_progress": map[string]string{
					"static":  "Recovered JNI_OnLoad @ 0x401200 in libsign.so",
					"dynamic": "Captured POST https://api.demo.test/v2/sign with X-Sign=deadbeef",
					"algo":    "Byte-for-byte parity confirmed via pure Python SHA-256 signer",
					"deploy":  "Published /gw/demo-sign and exported Dockerfile + openapi.json",
				},
				"verified_endpoints": []string{"POST https://api.demo.test/v2/sign", "/gw/demo-sign"},
				"recovered_algo":     "SHA-256(ts + body + salt_991)",
				"deployment_ready":   true,
				"deployment_paths":   []string{"/tmp/cap/deployments/case-staged/Dockerfile", "/tmp/cap/deployments/case-staged/openapi.json"},
				"remaining_gaps":     []string{},
				"recommended_next":   []string{"Run docker compose up to verify container health"},
				"overall_verdict":    "confirmed",
			}), "", 150, 90)
			return
		}

		cur := activeInFlight.Add(1)
		for {
			prev := peakInFlight.Load()
			if cur <= prev || peakInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer activeInFlight.Add(-1)

		mu.Lock()
		roleStepCount[role]++
		stepNum := roleStepCount[role]
		mu.Unlock()

		switch role {
		case SwarmRoleStatic:
			if stepNum == 1 {
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought": "Inspect JNI exports in libsign.so",
					"plan":    "Run jadx_search_source for sign entry",
					"action":  "tool",
					"tool":    "jadx_search_source",
					"args":    map[string]any{"query": "nativeSign"},
					"blackboard": []map[string]any{
						{
							"kind":     "symbol",
							"title":    "JNI nativeSign",
							"value":    "libsign.so!JNI_OnLoad @ 0x401200",
							"evidence": "RegisterNatives table entry #0",
						},
					},
				}), "", 100, 40)
				return
			}
			staticDone.Store(true)
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Static analysis complete",
				"plan":         "Publish static conclusion",
				"action":       "finish",
				"summary":      "Located nativeSign at 0x401200 using SHA-256 salt_991.",
				"key_findings": []string{"Static salt constant salt_991 found in .rodata"},
				"verdict":      "confirmed",
				"confidence":   0.95,
			}), "", 100, 40)

		case SwarmRoleDynamic:
			if stepNum == 1 {
				mu.Lock()
				dynamicSawPrompt = userPrompt
				dynamicStartedAfterStatic = staticDone.Load()
				mu.Unlock()

				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought": "Attach Frida hook to capture live X-Sign",
					"plan":    "Run frida_run_hook",
					"action":  "tool",
					"tool":    "frida_run_hook",
					"args":    map[string]any{"target": "nativeSign"},
					"blackboard": []map[string]any{
						{
							"kind":     "endpoint",
							"title":    "Target Sign Endpoint",
							"value":    "POST https://api.demo.test/v2/sign",
							"evidence": "flow #42",
						},
						{
							"kind":     "hook",
							"title":    "Captured X-Sign",
							"value":    "X-Sign=deadbeef1234",
							"evidence": "Frida onLeave",
						},
					},
				}), "", 110, 45)
				return
			}
			dynamicDone.Store(true)
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Dynamic capture complete",
				"plan":         "Publish dynamic conclusion",
				"action":       "finish",
				"summary":      "Captured live signature X-Sign=deadbeef1234 on POST https://api.demo.test/v2/sign.",
				"key_findings": []string{"Captured flow #42 with X-Sign=deadbeef1234"},
				"verdict":      "confirmed",
				"confidence":   0.93,
			}), "", 110, 45)

		case SwarmRoleAlgo:
			if stepNum == 1 {
				mu.Lock()
				algoSawPrompt = userPrompt
				algoStartedAfterDynamic = staticDone.Load() && dynamicDone.Load()
				mu.Unlock()

				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought": "Verify reproduced Python signer against captured X-Sign=deadbeef1234",
					"plan":    "Run verify_parity",
					"action":  "tool",
					"tool":    "verify_parity",
					"args":    map[string]any{"expected_sig": "deadbeef1234", "candidate_sig": "deadbeef1234"},
					"blackboard": []map[string]any{
						{
							"kind":     "parity",
							"title":    "X-Sign Byte-for-Byte Parity",
							"value":    "EXACT_MATCH SHA-256(ts+body+salt_991) == deadbeef1234",
							"evidence": "verify_parity passed",
						},
					},
				}), "", 130, 50)
				return
			}
			algoDone.Store(true)
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Algorithm parity proven",
				"plan":         "Finish algo phase",
				"action":       "finish",
				"summary":      "Reconstructed pure Python SHA-256 signer with 100% parity.",
				"key_findings": []string{"Parity verified for SHA-256(ts+body+salt_991)"},
				"verdict":      "confirmed",
				"confidence":   0.98,
			}), "", 130, 50)

		case SwarmRoleDeploy:
			if stepNum == 1 {
				mu.Lock()
				deploySawPrompt = userPrompt
				deployStartedAfterAlgo = algoDone.Load()
				mu.Unlock()

				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought": "Export production Docker and OpenAPI bundle",
					"plan":    "Run export_deployment",
					"action":  "tool",
					"tool":    "export_deployment",
					"args":    map[string]any{"case_id": "case-staged"},
					"blackboard": []map[string]any{
						{
							"kind":     "gateway",
							"title":    "Gateway Route",
							"value":    "/gw/demo-sign",
							"evidence": "promote_gateway",
						},
						{
							"kind":     "deploy",
							"title":    "Dockerfile",
							"value":    "/tmp/cap/deployments/case-staged/Dockerfile",
							"evidence": "export_deployment",
						},
					},
				}), "", 125, 55)
				return
			}
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Deployment bundle ready",
				"plan":         "Finish deploy phase",
				"action":       "finish",
				"summary":      "Promoted /gw/demo-sign and exported Docker deployment files.",
				"key_findings": []string{"Exported Dockerfile and openapi.json"},
				"verdict":      "confirmed",
				"confidence":   0.99,
			}), "", 125, 55)
		}
	})

	runner, store, _, baseURL, capDir := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "prof-main", "Main Model", baseURL, "glm-5.3", "sk-test-key-999", true)

	toolCallsByRole := make(map[string][]string)
	var toolMu sync.Mutex
	toolProvider := func(role string) ([]AgentToolSpec, AgentToolHandler) {
		var specs []AgentToolSpec
		switch role {
		case SwarmRoleStatic:
			specs = []AgentToolSpec{{Name: "jadx_search_source", Description: "Search JADX"}}
		case SwarmRoleDynamic:
			specs = []AgentToolSpec{{Name: "frida_run_hook", Description: "Run Frida hook"}}
		case SwarmRoleAlgo:
			specs = []AgentToolSpec{{Name: "verify_parity", Description: "Verify signature parity"}}
		case SwarmRoleDeploy:
			specs = []AgentToolSpec{{Name: "export_deployment", Description: "Export gateway bundle"}}
		}
		return specs, func(ctx context.Context, call AgentToolCall) (string, error) {
			toolMu.Lock()
			toolCallsByRole[role] = append(toolCallsByRole[role], call.Tool)
			toolMu.Unlock()
			return fmt.Sprintf("tool %s executed ok for %s", call.Tool, role), nil
		}
	}

	var bbEventCount atomic.Int32
	var toolStartCount atomic.Int32
	var toolDoneCount atomic.Int32

	sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:           "case-staged",
		CaseName:         "Staged Pipeline Case",
		Goal:             "Full Static -> Dynamic -> Algo Parity -> Deployable Gateway",
		ExecutionMode:    SwarmExecStaged,
		MaxConcurrency:   4,
		MaxStepsPerAgent: 6,
		TargetAPK:        "/tmp/demo.apk",
		PackageName:      "com.demo.app",
		TargetSO:         "libsign.so",
	}, toolProvider, func(ev SwarmEvent) {
		switch ev.Phase {
		case SwarmEventBlackboardAdded:
			bbEventCount.Add(1)
		case SwarmEventAgentToolStart:
			toolStartCount.Add(1)
		case SwarmEventAgentToolDone:
			toolDoneCount.Add(1)
		}
	})
	if err != nil {
		t.Fatalf("RunSwarm staged failed: %v", err)
	}

	if peak := peakInFlight.Load(); peak != 1 {
		t.Fatalf("Staged waterfall expected strict sequential execution (peakInFlight=1), got %d", peak)
	}
	if !dynamicStartedAfterStatic {
		t.Fatal("Phase 2 (dynamic-debugger) started before Phase 1 (static-analyst) completed")
	}
	if !algoStartedAfterDynamic {
		t.Fatal("Phase 3 (algo-restorer) started before Phase 1+2 completed")
	}
	if !deployStartedAfterAlgo {
		t.Fatal("Phase 4 (service-deployer) started before Phase 3 completed")
	}

	// Verify Dynamic prompt received Static Blackboard anchors!
	for _, want := range []string{
		"libsign.so!JNI_OnLoad @ 0x401200",
		"Static salt constant salt_991 found in .rodata",
	} {
		if !strings.Contains(dynamicSawPrompt, want) {
			t.Errorf("dynamic-debugger prompt missing Phase 1 Static Blackboard entry %q\nprompt:\n%s", want, dynamicSawPrompt)
		}
	}

	// Verify Algo prompt received exact Phase 1 + Phase 2 Blackboard entries!
	for _, want := range []string{
		"libsign.so!JNI_OnLoad @ 0x401200",
		"POST https://api.demo.test/v2/sign",
		"X-Sign=deadbeef1234",
		"Static salt constant salt_991 found in .rodata",
	} {
		if !strings.Contains(algoSawPrompt, want) {
			t.Errorf("algo-restorer prompt missing upstream Blackboard entry %q\nprompt:\n%s", want, algoSawPrompt)
		}
	}

	// Verify Deploy prompt received Phase 1 + Phase 2 + Phase 3 Blackboard entries!
	for _, want := range []string{
		"libsign.so!JNI_OnLoad @ 0x401200",
		"X-Sign=deadbeef1234",
		"EXACT_MATCH SHA-256(ts+body+salt_991) == deadbeef1234",
	} {
		if !strings.Contains(deploySawPrompt, want) {
			t.Errorf("service-deployer prompt missing prior Blackboard entry %q\nprompt:\n%s", want, deploySawPrompt)
		}
	}

	if sess.Status != SwarmStatusCompleted {
		t.Fatalf("sess.Status = %q, want %q", sess.Status, SwarmStatusCompleted)
	}
	if len(sess.Lanes) != 4 {
		t.Fatalf("len(sess.Lanes) = %d, want 4", len(sess.Lanes))
	}
	if bbEventCount.Load() < 5 {
		t.Fatalf("expected >= 5 SwarmEventBlackboardAdded events, got %d", bbEventCount.Load())
	}
	if toolStartCount.Load() != 4 || toolDoneCount.Load() != 4 {
		t.Fatalf("expected 4 tool_start and 4 tool_done events, got %d / %d", toolStartCount.Load(), toolDoneCount.Load())
	}
	if sess.Synthesis == nil || !sess.Synthesis.DeploymentReady || sess.Synthesis.OverallVerdict != HarnessVerdictConfirmed {
		t.Fatalf("unexpected synthesis: %+v", sess.Synthesis)
	}
	if len(sess.Synthesis.DeploymentPaths) < 2 {
		t.Fatalf("expected >= 2 DeploymentPaths, got %v", sess.Synthesis.DeploymentPaths)
	}

	// Verify atomic 0600 file and 0700 directory permissions on Unix.
	sessPath := filepath.Join(capDir, "ai-swarm", "case-staged.json")
	info, err := os.Stat(sessPath)
	if err != nil {
		t.Fatalf("expected persisted session file at %s: %v", sessPath, err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("session file perm = %o, want 0600", perm)
		}
		dirInfo, err := os.Stat(filepath.Join(capDir, "ai-swarm"))
		if err != nil {
			t.Fatalf("stat ai-swarm dir: %v", err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Errorf("ai-swarm dir perm = %o, want 0700", perm)
		}
	}
}

func TestSwarmPersistenceReloadResumeFollowUpUnlimitedAndUsage(t *testing.T) {
	var mu sync.Mutex
	staticCalls := 0
	algoCalls := 0
	followUpSeen := false

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, userPrompt, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		role := detectSwarmPromptRole(sysPrompt)
		if role == "synthesis" {
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"executive_summary": "Synthesized across resumed and follow-up turns.",
				"overall_verdict":   "confirmed",
			}), "", 40, 20)
			return
		}

		if strings.Contains(userPrompt, "Verify salt rotation edge case") {
			mu.Lock()
			followUpSeen = true
			mu.Unlock()
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Checked follow-up instruction",
				"plan":         "Finish follow-up",
				"action":       "finish",
				"summary":      "Confirmed salt rotation is epoch-aligned.",
				"key_findings": []string{"Salt rotates every 3600s"},
				"verdict":      "confirmed",
				"confidence":   0.96,
			}), "", 75, 35)
			return
		}

		switch role {
		case SwarmRoleStatic:
			mu.Lock()
			staticCalls++
			mu.Unlock()
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Found symbol immediately",
				"plan":         "Finish static",
				"action":       "finish",
				"summary":      "Static symbol sub_401000 located.",
				"key_findings": []string{"sub_401000 is the signing routine"},
				"verdict":      "confirmed",
				"confidence":   0.9,
			}), "", 50, 25)

		case SwarmRoleAlgo:
			mu.Lock()
			algoCalls++
			n := algoCalls
			mu.Unlock()

			// Step 1 (Run 1, cap=1 -> pauses after step 1);
			// Steps 2, 3, 4 (Run 2, unlimited -1 -> runs multiple tool steps then finishes on step 5).
			if n <= 4 {
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought": fmt.Sprintf("Algo iteration %d", n),
					"plan":    fmt.Sprintf("Probe crypto #%d", n),
					"action":  "tool",
					"tool":    "crypto_analyze",
					"args":    map[string]any{"iter": n},
				}), "", 60, 30)
				return
			}
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Parity matched after 4 tool iterations",
				"plan":         "Finish algo",
				"action":       "finish",
				"summary":      "Algorithm restored and parity verified.",
				"key_findings": []string{"Algo parity confirmed on iteration 5"},
				"verdict":      "confirmed",
				"confidence":   0.97,
			}), "", 65, 30)
		}
	})

	runner, store, usage, baseURL, capDir := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "p1", "Default", baseURL, "deepseek-v4-flash", "sk-key", true)

	toolProvider := func(role string) ([]AgentToolSpec, AgentToolHandler) {
		return []AgentToolSpec{{Name: "crypto_analyze", Description: "Analyze crypto"}}, func(ctx context.Context, call AgentToolCall) (string, error) {
			return fmt.Sprintf("crypto ok args=%v", call.Args), nil
		}
	}

	// Path-traversal guard check.
	if _, err := runner.GetSession("../escape"); err == nil {
		t.Fatal("expected path traversal caseID to be rejected")
	}

	// Run 1: MaxStepsPerAgent = 1 -> static finishes in 1 step, algo runs 1 tool step and pauses.
	var sawPausedEvent bool
	sess1, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:           "case-resume",
		Goal:             "Restore signer algorithm",
		ExecutionMode:    SwarmExecStaged,
		MaxStepsPerAgent: 1,
		Roles:            []string{SwarmRoleStatic, SwarmRoleAlgo},
	}, toolProvider, func(ev SwarmEvent) {
		if ev.Phase == SwarmEventPaused {
			sawPausedEvent = true
		}
	})
	if err != nil {
		t.Fatalf("Run 1 failed: %v", err)
	}
	if sess1.Status != SwarmStatusPaused || !sawPausedEvent {
		t.Fatalf("Run 1 status = %q (sawPaused=%v), want paused", sess1.Status, sawPausedEvent)
	}
	if sess1.Lanes[0].Status != SwarmLaneStatusCompleted {
		t.Fatalf("Run 1 static lane status = %q, want completed", sess1.Lanes[0].Status)
	}
	if sess1.Lanes[1].Status != SwarmLaneStatusPaused || len(sess1.Lanes[1].Steps) != 1 {
		t.Fatalf("Run 1 algo lane = (status=%q, steps=%d), want (paused, 1)", sess1.Lanes[1].Status, len(sess1.Lanes[1].Steps))
	}

	// Reload from disk with a brand-new SwarmRunner instance and verify Cached: true.
	reloadedRunner := NewSwarmRunner(capDir, store, runner.client)
	reloadedRunner.SetUsageStore(usage)

	loaded, err := reloadedRunner.GetSession("case-resume")
	if err != nil {
		t.Fatalf("GetSession reload failed: %v", err)
	}
	if loaded.ID != sess1.ID || len(loaded.Lanes) != 2 {
		t.Fatalf("reloaded session mismatch: %+v", loaded)
	}
	if !loaded.Lanes[0].Steps[0].Cached || !loaded.Lanes[1].Steps[0].Cached {
		t.Fatalf("expected reloaded steps to have Cached=true")
	}
	list, err := reloadedRunner.ListSessions()
	if err != nil || len(list) != 1 || list[0].CaseID != "case-resume" {
		t.Fatalf("ListSessions = (%d, %v), want 1 session for case-resume", len(list), err)
	}

	// Run 2: Resume with AgentMaxStepsUnlimited (-1). Static should NOT re-run; algo runs steps 2..5 and finishes!
	sess2, err := reloadedRunner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:           "case-resume",
		Resume:           true,
		MaxStepsPerAgent: AgentMaxStepsUnlimited,
	}, toolProvider, nil)
	if err != nil {
		t.Fatalf("Run 2 (Resume unlimited) failed: %v", err)
	}
	if sess2.Status != SwarmStatusCompleted {
		t.Fatalf("Run 2 status = %q, want completed", sess2.Status)
	}
	if sess2.MaxStepsPerAgent != AgentMaxStepsUnlimited {
		t.Fatalf("Run 2 MaxStepsPerAgent = %d, want %d", sess2.MaxStepsPerAgent, AgentMaxStepsUnlimited)
	}
	mu.Lock()
	scAfterResume := staticCalls
	acAfterResume := algoCalls
	mu.Unlock()
	if scAfterResume != 1 {
		t.Errorf("completed static lane should not re-run on pure Resume: staticCalls = %d, want 1", scAfterResume)
	}
	if acAfterResume != 5 {
		t.Errorf("algo lane should execute 4 additional steps in unlimited mode: algoCalls = %d, want 5", acAfterResume)
	}
	if len(sess2.Lanes[1].Steps) != 5 {
		t.Fatalf("algo lane steps len = %d, want 5", len(sess2.Lanes[1].Steps))
	}
	if !sess2.Lanes[1].Steps[0].Cached || sess2.Lanes[1].Steps[1].Cached {
		t.Errorf("expected step[0].Cached=true and step[1].Cached=false, got (%v, %v)",
			sess2.Lanes[1].Steps[0].Cached, sess2.Lanes[1].Steps[1].Cached)
	}

	// Run 3: Follow-up instruction continues from cached session and appends steps.
	sess3, err := reloadedRunner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:   "case-resume",
		FollowUp: "Verify salt rotation edge case",
		Roles:    []string{SwarmRoleAlgo},
	}, toolProvider, nil)
	if err != nil {
		t.Fatalf("Run 3 (FollowUp) failed: %v", err)
	}
	mu.Lock()
	sawFU := followUpSeen
	mu.Unlock()
	if !sawFU {
		t.Fatal("expected follow-up instruction to be delivered in specialist prompt")
	}
	if sess3.Status != SwarmStatusCompleted {
		t.Fatalf("Run 3 status = %q, want completed", sess3.Status)
	}
	if len(sess3.Lanes) != 1 || len(sess3.Lanes[0].Steps) != 6 {
		t.Fatalf("Run 3 algo steps = %d, want 6 (5 prior cached + 1 follow-up)", len(sess3.Lanes[0].Steps))
	}
	if !sess3.Lanes[0].Steps[4].Cached || sess3.Lanes[0].Steps[5].Cached {
		t.Errorf("expected prior step cached and new follow-up step uncached")
	}

	// Verify UsageStore recorded all calls across Run 1 + Run 2 + Run 3.
	uSum := usage.Summary("case-resume", 50)
	if uSum.TotalCalls < 9 {
		t.Fatalf("expected >= 9 UsageStore calls across 3 runs, got %d", uSum.TotalCalls)
	}
	if uSum.TotalTokens <= 0 {
		t.Fatalf("expected positive TotalTokens in UsageStore, got %d", uSum.TotalTokens)
	}

	// ClearSession deletes persisted file and resets GetSession to idle.
	if err := reloadedRunner.ClearSession("case-resume"); err != nil {
		t.Fatalf("ClearSession failed: %v", err)
	}
	idle, err := reloadedRunner.GetSession("case-resume")
	if err != nil {
		t.Fatalf("GetSession after ClearSession failed: %v", err)
	}
	if idle.Status != SwarmStatusIdle || len(idle.Lanes) != 0 || len(idle.Blackboard) != 0 {
		t.Fatalf("expected clean idle session after ClearSession, got %+v", idle)
	}
}

func TestSwarmCancelAndCancelAll(t *testing.T) {
	cleanupCh := make(chan struct{})
	t.Cleanup(func() { close(cleanupCh) })

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			return
		case <-cleanupCh:
			return
		case <-time.After(10 * time.Second):
			writeOpenAIMockResp(w, `{"action":"finish","summary":"late"}`, "", 10, 5)
		}
	})

	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "p1", "Slow", baseURL, "glm-5.3", "sk-secret", true)

	// 1. CancelSwarm(caseID) cancels a running swarm cleanly.
	thinkingHit := make(chan struct{})
	var thinkingOnce sync.Once
	var cancelledEvent atomic.Bool

	doneCh := make(chan *SwarmSession, 1)
	errCh := make(chan error, 1)
	go func() {
		sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
			CaseID:        "case-cancel-1",
			Goal:          "Long running analysis",
			ExecutionMode: SwarmExecConcurrent,
			Roles:         []string{SwarmRoleStatic, SwarmRoleDynamic},
		}, nil, func(ev SwarmEvent) {
			if ev.Phase == SwarmEventAgentThinking {
				thinkingOnce.Do(func() { close(thinkingHit) })
			}
			if ev.Phase == SwarmEventCancelled {
				cancelledEvent.Store(true)
			}
		})
		doneCh <- sess
		errCh <- err
	}()

	select {
	case <-thinkingHit:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SwarmEventAgentThinking before cancel")
	}

	if !runner.CancelSwarm("case-cancel-1") {
		t.Fatal("CancelSwarm returned false for active case")
	}

	var sess *SwarmSession
	select {
	case sess = <-doneCh:
		if err := <-errCh; err != nil {
			t.Fatalf("RunSwarm returned unexpected error on cancel: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for cancelled RunSwarm to return")
	}

	if sess.Status != SwarmStatusCancelled {
		t.Fatalf("cancelled session status = %q, want %q", sess.Status, SwarmStatusCancelled)
	}
	if !cancelledEvent.Load() {
		t.Fatal("expected SwarmEventCancelled to be emitted")
	}
	if runner.CancelSwarm("case-cancel-1") {
		t.Fatal("CancelSwarm should return false after run has ended")
	}

	// 2. CancelAll() stops multiple concurrent cases.
	var readyCount atomic.Int32
	allReady := make(chan struct{})
	var allReadyOnce sync.Once
	var wg sync.WaitGroup
	var statuses [2]string
	for idx, cid := range []string{"case-cancel-a", "case-cancel-b"} {
		wg.Add(1)
		go func(i int, caseID string) {
			defer wg.Done()
			var once sync.Once
			s, _ := runner.RunSwarm(context.Background(), SwarmRunRequest{
				CaseID: caseID,
				Goal:   "Run until CancelAll",
				Roles:  []string{SwarmRoleStatic},
			}, nil, func(ev SwarmEvent) {
				if ev.Phase == SwarmEventAgentThinking {
					once.Do(func() {
						if readyCount.Add(1) >= 2 {
							allReadyOnce.Do(func() { close(allReady) })
						}
					})
				}
			})
			if s != nil {
				statuses[i] = s.Status
			}
		}(idx, cid)
	}

	select {
	case <-allReady:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for both cases to start before CancelAll")
	}
	runner.CancelAll()
	wg.Wait()

	for i, st := range statuses {
		if st != SwarmStatusCancelled {
			t.Errorf("case %d status after CancelAll = %q, want %q", i, st, SwarmStatusCancelled)
		}
	}
}

func TestSwarmSynthesisFallbackAndSecretRedaction(t *testing.T) {
	const rawAPIKey = "sk-super-secret-swarm-token-1234567890"

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, _, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		role := detectSwarmPromptRole(sysPrompt)
		if role == "synthesis" {
			// Force LLM synthesis failure so deterministic fallback runs.
			http.Error(w, `{"error":{"message":"upstream timeout with `+rawAPIKey+`"}}`, http.StatusBadGateway)
			return
		}
		writeOpenAIMockResp(w, mustJSON(t, map[string]any{
			"thought":      "Found deploy artifact with leaked key " + rawAPIKey,
			"plan":         "Publish deploy path",
			"action":       "finish",
			"summary":      "Exported gateway bundle safely (raw key " + rawAPIKey + ")",
			"key_findings": []string{"Gateway route /gw/payments ready"},
			"verdict":      "confirmed",
			"confidence":   0.91,
			"blackboard": []map[string]any{
				{
					"kind":     "endpoint",
					"title":    "Payment API",
					"value":    "POST https://pay.example.test/v1/order",
					"evidence": "captured",
				},
				{
					"kind":     "deploy",
					"title":    "Docker Compose",
					"value":    "/tmp/deployments/case-fallback/docker-compose.yml",
					"evidence": "key=" + rawAPIKey,
				},
			},
		}), "", 80, 40)
	})

	runner, store, _, baseURL, capDir := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "p-secret", "Secret Profile", baseURL, "glm-5.3", rawAPIKey, true)

	sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID: "case-fallback",
		Goal:   "Verify deterministic synthesis fallback and redaction",
		Roles:  []string{SwarmRoleDeploy},
	}, nil, nil)
	if err != nil {
		t.Fatalf("RunSwarm failed: %v", err)
	}

	if sess.Synthesis == nil {
		t.Fatal("expected deterministic fallback synthesis, got nil")
	}
	if sess.Synthesis.SynthesisModel != "deterministic-fallback" {
		t.Errorf("SynthesisModel = %q, want deterministic-fallback", sess.Synthesis.SynthesisModel)
	}
	if !sess.Synthesis.DeploymentReady {
		t.Errorf("expected DeploymentReady=true from Blackboard deploy entry")
	}
	if len(sess.Synthesis.DeploymentPaths) == 0 || sess.Synthesis.DeploymentPaths[0] != "/tmp/deployments/case-fallback/docker-compose.yml" {
		t.Errorf("unexpected DeploymentPaths: %v", sess.Synthesis.DeploymentPaths)
	}
	if len(sess.Synthesis.VerifiedEndpoints) == 0 {
		t.Errorf("expected VerifiedEndpoints populated from Blackboard")
	}

	// Ensure raw API key never appears in persisted JSON on disk!
	rawDisk, err := os.ReadFile(filepath.Join(capDir, "ai-swarm", "case-fallback.json"))
	if err != nil {
		t.Fatalf("read persisted file: %v", err)
	}
	if strings.Contains(string(rawDisk), rawAPIKey) {
		t.Fatal("persisted swarm session JSON leaked raw API key!")
	}
	if !json.Valid(rawDisk) {
		t.Fatal("persisted swarm session is not valid JSON")
	}
}

func TestSwarmRollingCompactionAndTransientRetryRecovery(t *testing.T) {
	var (
		mu             sync.Mutex
		laneTurns      int
		retryInjected  bool
		compactionHits int
		lanePrompts    []string
	)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, userPrompt, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if strings.Contains(sysPrompt, "working-memory compactor") {
			mu.Lock()
			compactionHits++
			mu.Unlock()
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"summary":         "Compacted static lane findings; libcore.so JNI mapped.",
				"confirmed_facts": []string{"Java_com_app_Sign_run @ 0x3300"},
				"artifact_paths":  []string{"/tmp/libcore.so"},
			}), "", 18, 12)
			return
		}
		role := detectSwarmPromptRole(sysPrompt)
		if role == "synthesis" {
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"executive_summary": "Static lane survived 503 retry and rolling compaction.",
				"phase_progress":    map[string]string{"static": "confirmed"},
				"overall_verdict":   "confirmed",
			}), "", 30, 20)
			return
		}

		mu.Lock()
		if !retryInjected {
			retryInjected = true
			mu.Unlock()
			http.Error(w, "service temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		laneTurns++
		cur := laneTurns
		lanePrompts = append(lanePrompts, userPrompt)
		mu.Unlock()

		if cur <= 5 {
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Inspect static chunk",
				"plan":    fmt.Sprintf("Inspect chunk #%d", cur),
				"action":  "tool",
				"tool":    "jadx_search_source",
				"args":    map[string]any{"query": fmt.Sprintf("chunk_%d", cur)},
			}), "", 25, 15)
			return
		}
		writeOpenAIMockResp(w, mustJSON(t, map[string]any{
			"thought":      "All chunks mapped",
			"plan":         "Finish static lane",
			"action":       "finish",
			"summary":      "Static lane mapped libcore.so cleanly.",
			"key_findings": []string{"Java_com_app_Sign_run @ 0x3300"},
			"verdict":      "confirmed",
			"confidence":   0.95,
		}), "", 25, 15)
	})

	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
	runner.retryBaseDelay = 5 * time.Millisecond
	runner.retryMaxDelay = 20 * time.Millisecond
	runner.compactionKeepRecent = 2
	runner.compactionCharThreshold = 1500
	addSwarmTestProfile(t, store, "p-swarm-res", "Resilient", baseURL, "gpt-4.1", "sk-swarm-res-123456", true)

	provider := func(role string) ([]AgentToolSpec, AgentToolHandler) {
		return []AgentToolSpec{{Name: "jadx_search_source", Description: "Search decompiled source"}},
			func(ctx context.Context, call AgentToolCall) (string, error) {
				return "MATCH-" + strings.Repeat("A", 900), nil
			}
	}

	var retryingEvents, compactedEvents, milestoneEvents atomic.Int32
	sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:           "case-swarm-compact-retry",
		Goal:             "Verify swarm lane retry + rolling compaction",
		Roles:            []string{SwarmRoleStatic},
		MaxStepsPerAgent: 10,
	}, provider, func(ev SwarmEvent) {
		switch ev.Phase {
		case SwarmEventRetrying:
			retryingEvents.Add(1)
		case SwarmEventCompacted:
			compactedEvents.Add(1)
		case SwarmEventMilestoneUpdated:
			milestoneEvents.Add(1)
		}
	})
	if err != nil {
		t.Fatalf("RunSwarm failed: %v", err)
	}
	if sess.Status != SwarmStatusCompleted {
		t.Fatalf("Status = %q, want completed", sess.Status)
	}
	if sess.Lanes[0].RetryCount < 1 || retryingEvents.Load() < 1 {
		t.Fatalf("expected transient retry recovery, got lane.RetryCount=%d events=%d", sess.Lanes[0].RetryCount, retryingEvents.Load())
	}
	if sess.CompactionCount < 1 || sess.Lanes[0].CompactionCount < 1 || sess.WorkingMemory == nil || compactedEvents.Load() < 1 {
		t.Fatalf("expected rolling compaction in swarm lane, got sess.Compactions=%d lane.Compactions=%d events=%d",
			sess.CompactionCount, sess.Lanes[0].CompactionCount, compactedEvents.Load())
	}
	if sess.Milestones[SwarmMilestoneStaticMapped] != MilestoneStatusVerified || milestoneEvents.Load() < 1 {
		t.Fatalf("expected static_mapped milestone verified, got %+v (events=%d)", sess.Milestones, milestoneEvents.Load())
	}

	mu.Lock()
	lastPrompt := lanePrompts[len(lanePrompts)-1]
	hits := compactionHits
	mu.Unlock()
	if hits < 1 {
		t.Fatalf("expected LLM compaction call, got %d", hits)
	}
	if !strings.Contains(lastPrompt, "Working Memory") || strings.Contains(lastPrompt, "- Step #1 [") {
		t.Fatalf("expected bounded prompt with Working Memory and Step #1 omitted, got:\n%s", lastPrompt)
	}
}

func TestSwarmJSONSelfHealingAndLoopGuard(t *testing.T) {
	var (
		mu             sync.Mutex
		algoCalls      int
		sawRepair      bool
		sawLoopGuard   bool
		toolExecutions int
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
				"executive_summary": "Algo lane repaired broken JSON and pivoted after LoopGuard.",
				"overall_verdict":   "confirmed",
			}), "", 20, 15)
			return
		}

		mu.Lock()
		if strings.Contains(userPrompt, "not a valid JSON decision object") {
			sawRepair = true
		}
		if strings.Contains(userPrompt, "LoopGuard triggered") {
			sawLoopGuard = true
		}
		algoCalls++
		cur := algoCalls
		mu.Unlock()

		switch cur {
		case 1:
			// Broken truncated JSON -> must trigger repair turn!
			writeOpenAIMockResp(w, `{"thought": "running script", "action": "tool", "tool": "workspace_run", "args": {"path": "broken`, "", 10, 5)
		case 2:
			// Repaired call #1 (will fail)
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Repaired call",
				"plan":    "Run broken.py",
				"action":  "tool",
				"tool":    "workspace_run",
				"args":    map[string]any{"path": "broken.py"},
			}), "", 15, 10)
		case 3:
			// Identical failing call #2 -> triggers LoopGuard!
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Retry same call",
				"plan":    "Run broken.py again",
				"action":  "tool",
				"tool":    "workspace_run",
				"args":    map[string]any{"path": "broken.py"},
			}), "", 15, 10)
		default:
			// Pivot and finish cleanly
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Pivoted after LoopGuard warning",
				"plan":         "Finish with verified crypto formula",
				"action":       "finish",
				"summary":      "Repaired JSON and pivoted cleanly.",
				"key_findings": []string{"HMAC-SHA256 verified"},
				"verdict":      "confirmed",
				"confidence":   0.92,
			}), "", 20, 15)
		}
	})

	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
	runner.retryBaseDelay = 5 * time.Millisecond
	addSwarmTestProfile(t, store, "p-swarm-heal", "Heal", baseURL, "gpt-4.1", "sk-swarm-heal-123456", true)

	provider := func(role string) ([]AgentToolSpec, AgentToolHandler) {
		return []AgentToolSpec{{Name: "workspace_run", Description: "Run workspace script"}},
			func(ctx context.Context, call AgentToolCall) (string, error) {
				mu.Lock()
				toolExecutions++
				mu.Unlock()
				return "", fmt.Errorf("syntax error in broken.py")
			}
	}

	sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:           "case-swarm-heal-loop",
		Goal:             "Test JSON self-healing and LoopGuard in swarm",
		Roles:            []string{SwarmRoleAlgo},
		MaxStepsPerAgent: 6,
	}, provider, nil)
	if err != nil {
		t.Fatalf("RunSwarm failed: %v", err)
	}
	if sess.Status != SwarmStatusCompleted {
		t.Fatalf("Status = %q, want completed", sess.Status)
	}
	mu.Lock()
	repaired, guarded, execs := sawRepair, sawLoopGuard, toolExecutions
	mu.Unlock()
	if !repaired {
		t.Fatal("expected swarm lane to issue JSON repair turn on truncated output")
	}
	if execs != 2 {
		t.Fatalf("expected 2 tool executions after repair, got %d", execs)
	}
	if !guarded {
		t.Fatal("expected ToolLoopGuard pivot hint in swarm lane prompt after repeated failing call")
	}
}

func TestSwarmInfiniteModeMultiRoundSupervisorConvergence(t *testing.T) {
	var (
		mu               sync.Mutex
		algoTurns        int
		staticTurns      int
		sawRound2Prompt  bool
		roundsSeen       []int
		sawGapMilestone  bool
		sawVerifiedPar   bool
	)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, userPrompt, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		role := detectSwarmPromptRole(sysPrompt)
		switch role {
		case SwarmRoleStatic:
			mu.Lock()
			staticTurns++
			mu.Unlock()
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Static analysis complete",
				"plan":         "Publish symbol",
				"action":       "finish",
				"summary":      "Mapped libsign.so!0x4100.",
				"key_findings": []string{"JNI_OnLoad @ 0x4100"},
				"verdict":      "confirmed",
				"confidence":   0.95,
				"blackboard": []map[string]any{
					{"kind": "symbol", "title": "sign_fn", "value": "libsign.so!0x4100"},
				},
			}), "", 20, 15)

		case SwarmRoleAlgo:
			mu.Lock()
			algoTurns++
			cur := algoTurns
			if strings.Contains(userPrompt, "Supervisor Convergence Directive (Round #2)") {
				sawRound2Prompt = true
			}
			mu.Unlock()

			switch cur {
			case 1:
				// Round 1: finishes with conditional verdict and NO parity_verified -> triggers Round 2!
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought":      "Drafted candidate signer, parity not yet verified",
					"plan":         "Finish round 1 draft",
					"action":       "finish",
					"summary":      "Drafted HMAC candidate; parity still pending.",
					"key_findings": []string{"Candidate HMAC-SHA256 draft"},
					"verdict":      "conditional",
					"confidence":   0.6,
				}), "", 20, 15)
			case 2:
				// Round 2: runs verify_parity tool -> returns matched=true!
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought": "Verify byte-for-byte parity per Round 2 supervisor directive",
					"plan":    "Run verify_parity",
					"action":  "tool",
					"tool":    "verify_parity",
					"args":    map[string]any{"expected_sig": "deadbeef", "candidate_sig": "deadbeef"},
				}), "", 20, 15)
			default:
				// Round 2 finish: confirmed + parity blackboard entry -> converges!
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought":      "Parity matched 100%",
					"plan":         "Finish confirmed",
					"action":       "finish",
					"summary":      "Byte-for-byte parity verified in Round 2.",
					"key_findings": []string{"verify_parity matched deadbeef"},
					"verdict":      "confirmed",
					"confidence":   0.99,
					"blackboard": []map[string]any{
						{"kind": "parity", "title": "X-Sign parity", "value": "exact match deadbeef"},
					},
				}), "", 20, 15)
			}

		default: // synthesis
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"executive_summary": "Converged in Round 2 with verified parity.",
				"phase_progress":    map[string]string{"static": "verified", "algo": "parity verified"},
				"recovered_algo":    "HMAC-SHA256",
				"overall_verdict":   "confirmed",
			}), "", 25, 18)
		}
	})

	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "p-inf", "Infinite", baseURL, "gpt-4.1", "sk-inf-test-123456", true)

	provider := func(role string) ([]AgentToolSpec, AgentToolHandler) {
		return []AgentToolSpec{{Name: "verify_parity", Description: "Compare signatures"}},
			func(ctx context.Context, call AgentToolCall) (string, error) {
				return `{"matched":true,"expected_value":"deadbeef","actual_value":"deadbeef"}`, nil
			}
	}

	sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:           "case-swarm-infinite",
		Goal:             "Converge static + algo parity across rounds",
		ExecutionMode:    SwarmExecStaged,
		Roles:            []string{SwarmRoleStatic, SwarmRoleAlgo},
		MaxStepsPerAgent: 4,
		InfiniteMode:     true,
		MaxRounds:        4,
	}, provider, func(ev SwarmEvent) {
		mu.Lock()
		defer mu.Unlock()
		if ev.Phase == SwarmEventRoundStarted {
			roundsSeen = append(roundsSeen, ev.Round)
		}
		if ev.Phase == SwarmEventMilestoneUpdated && ev.Milestone == SwarmMilestoneParityVerified {
			if ev.MilestoneStatus == MilestoneStatusGap {
				sawGapMilestone = true
			}
			if ev.MilestoneStatus == MilestoneStatusVerified {
				sawVerifiedPar = true
			}
		}
	})
	if err != nil {
		t.Fatalf("RunSwarm(infinite) failed: %v", err)
	}
	if sess.Status != SwarmStatusCompleted {
		t.Fatalf("Status = %q, want completed", sess.Status)
	}
	if sess.CurrentRound != 2 {
		t.Fatalf("CurrentRound = %d, want 2 (converged on round 2)", sess.CurrentRound)
	}
	if sess.Milestones[SwarmMilestoneStaticMapped] != MilestoneStatusVerified ||
		sess.Milestones[SwarmMilestoneAlgoReproduced] != MilestoneStatusVerified ||
		sess.Milestones[SwarmMilestoneParityVerified] != MilestoneStatusVerified {
		t.Fatalf("expected static/algo/parity milestones verified, got %+v", sess.Milestones)
	}

	mu.Lock()
	stTurns, alTurns, r2Prompt, rSeen, gapSeen, verSeen := staticTurns, algoTurns, sawRound2Prompt, roundsSeen, sawGapMilestone, sawVerifiedPar
	mu.Unlock()
	if stTurns != 1 {
		t.Errorf("expected already-confirmed static-analyst not to be re-run in Round 2 (got %d turns)", stTurns)
	}
	if alTurns < 3 || !r2Prompt {
		t.Errorf("expected algo-restorer to receive Round 2 supervisor directive (turns=%d r2Prompt=%v)", alTurns, r2Prompt)
	}
	if len(rSeen) < 2 || rSeen[0] != 1 || rSeen[1] != 2 {
		t.Errorf("expected round_started events for rounds [1, 2], got %v", rSeen)
	}
	if !gapSeen || !verSeen {
		t.Errorf("expected parity_verified milestone to transition gap -> verified (gap=%v verified=%v)", gapSeen, verSeen)
	}
}

func TestSwarmLiveMidFlightSteering(t *testing.T) {
	inTool := make(chan struct{})
	releaseTool := make(chan struct{})
	var (
		mu             sync.Mutex
		calls          int
		sawSteerPrompt bool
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
				"executive_summary": "Swarm followed live mid-flight steering.",
				"overall_verdict":   "confirmed",
			}), "", 15, 10)
			return
		}

		mu.Lock()
		if strings.Contains(userPrompt, "Skip libfoo.so and inspect libsign_v2.so instead") {
			sawSteerPrompt = true
		}
		calls++
		cur := calls
		mu.Unlock()

		if cur == 1 {
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Run initial tool",
				"plan":    "Run hold_tool",
				"action":  "tool",
				"tool":    "hold_tool",
			}), "", 15, 10)
			return
		}
		writeOpenAIMockResp(w, mustJSON(t, map[string]any{
			"thought":      "Pivoted to libsign_v2.so per live steering",
			"plan":         "Finish",
			"action":       "finish",
			"summary":      "Analyzed libsign_v2.so per operator steering.",
			"key_findings": []string{"libsign_v2.so sign_v2 @ 0x5500"},
			"verdict":      "confirmed",
			"confidence":   0.94,
		}), "", 15, 10)
	})

	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "p-swm-steer", "Steer", baseURL, "gpt-4.1", "sk-swm-steer-123456", true)

	provider := func(role string) ([]AgentToolSpec, AgentToolHandler) {
		return []AgentToolSpec{{Name: "hold_tool", Description: "Blocks until steering injected"}},
			func(ctx context.Context, call AgentToolCall) (string, error) {
				close(inTool)
				<-releaseTool
				return "ok", nil
			}
	}

	var steerEvents atomic.Int32
	doneCh := make(chan *SwarmSession, 1)
	go func() {
		s, runErr := runner.RunSwarm(context.Background(), SwarmRunRequest{
			CaseID:           "case-swarm-steer",
			Goal:             "Inspect native signing library",
			Roles:            []string{SwarmRoleStatic},
			MaxStepsPerAgent: 4,
		}, provider, func(ev SwarmEvent) {
			if ev.Phase == SwarmEventSteeringInjected {
				steerEvents.Add(1)
			}
		})
		if runErr != nil {
			t.Errorf("RunSwarm error: %v", runErr)
		}
		doneCh <- s
	}()

	select {
	case <-inTool:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for swarm lane tool")
	}

	if !runner.SteerSwarm("case-swarm-steer", SwarmRoleStatic, "Skip libfoo.so and inspect libsign_v2.so instead") {
		t.Fatal("expected SteerSwarm to return true for active run")
	}
	close(releaseTool)

	var sess *SwarmSession
	select {
	case sess = <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for steered swarm")
	}

	mu.Lock()
	steered := sawSteerPrompt
	mu.Unlock()
	if !steered {
		t.Fatal("expected live steering guidance to be consumed on the next swarm lane turn")
	}
	if steerEvents.Load() < 1 {
		t.Fatal("expected SwarmEventSteeringInjected event")
	}
	if len(sess.SteeringHistory) != 1 || !sess.SteeringHistory[0].Applied {
		t.Fatalf("expected SteeringHistory[0].Applied=true, got %+v", sess.SteeringHistory)
	}
}

func TestSwarmHTTPProbeMilestoneRequiresAssertions(t *testing.T) {
	// Subtest 1: Unasserted HTTP 401 probe (even if expect_passed were true with empty assertions)
	// must NEVER mark parity_verified as verified.
	t.Run("unasserted_401_does_not_verify_parity", func(t *testing.T) {
		var calls atomic.Int32
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, sysPrompt, _, _ := decodeOpenAIRequest(r)
			if detectSwarmPromptRole(sysPrompt) == "synthesis" {
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"executive_summary": "Probe returned 401 without assertions.",
					"overall_verdict":   "conditional",
				}), "", 15, 10)
				return
			}
			if calls.Add(1) == 1 {
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought": "Probe endpoint without assertions",
					"plan":    "Run http_probe",
					"action":  "tool",
					"tool":    "http_probe",
					"args":    map[string]any{"url": "https://api.example.test/v1/unauth"},
				}), "", 15, 10)
				return
			}
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":    "Endpoint returned 401",
				"plan":       "Finish conditional",
				"action":     "finish",
				"summary":    "Received HTTP 401 from unasserted probe.",
				"verdict":    "conditional",
				"confidence": 0.4,
			}), "", 15, 10)
		})

		runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
		addSwarmTestProfile(t, store, "p-probe-unasserted", "Probe", baseURL, "gpt-4.1", "sk-probe-test-123456", true)

		provider := func(role string) ([]AgentToolSpec, AgentToolHandler) {
			return []AgentToolSpec{{Name: "http_probe", Description: "HTTP probe"}},
				func(ctx context.Context, call AgentToolCall) (string, error) {
					return `{"status_code":401,"has_assertions":false,"expect_passed":false,"assertions":[]}`, nil
				}
		}

		sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
			CaseID:           "case-probe-unasserted",
			Goal:             "Check unasserted 401 probe does not verify parity",
			Roles:            []string{SwarmRoleAlgo},
			MaxStepsPerAgent: 4,
		}, provider, nil)
		if err != nil {
			t.Fatalf("RunSwarm: %v", err)
		}
		if sess.Milestones[SwarmMilestoneParityVerified] == MilestoneStatusVerified {
			t.Fatalf("unasserted HTTP 401 probe falsely marked parity_verified=verified: %+v", sess.Milestones)
		}
		// Even legacy payload with expect_passed:true + assertions:[] must NOT verify!
		if jsonHTTPProbeAssertionsPassed(`{"status_code":401,"expect_passed":true,"assertions":[]}`) {
			t.Fatal("jsonHTTPProbeAssertionsPassed returned true for empty assertions")
		}
	})

	// Subtest 2: Asserted passing HTTP 200 probe DOES mark parity_verified as verified.
	t.Run("asserted_passing_probe_verifies_parity", func(t *testing.T) {
		var calls atomic.Int32
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, sysPrompt, _, _ := decodeOpenAIRequest(r)
			if detectSwarmPromptRole(sysPrompt) == "synthesis" {
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"executive_summary": "Asserted probe verified live parity.",
					"overall_verdict":   "confirmed",
				}), "", 15, 10)
				return
			}
			if calls.Add(1) == 1 {
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought": "Probe endpoint with strict status+body assertions",
					"plan":    "Run http_probe",
					"action":  "tool",
					"tool":    "http_probe",
					"args":    map[string]any{"url": "https://api.example.test/v1/ok", "expect_status": 200, "expect_contains": "ok"},
				}), "", 15, 10)
				return
			}
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":    "Asserted probe passed",
				"plan":       "Finish confirmed",
				"action":     "finish",
				"summary":    "Live endpoint verified via asserted http_probe.",
				"verdict":    "confirmed",
				"confidence": 0.98,
			}), "", 15, 10)
		})

		runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
		addSwarmTestProfile(t, store, "p-probe-asserted", "ProbeOK", baseURL, "gpt-4.1", "sk-probe-ok-123456", true)

		provider := func(role string) ([]AgentToolSpec, AgentToolHandler) {
			return []AgentToolSpec{{Name: "http_probe", Description: "HTTP probe"}},
				func(ctx context.Context, call AgentToolCall) (string, error) {
					return `{"status_code":200,"has_assertions":true,"expect_passed":true,"assertions":[{"type":"status","expected":200,"actual":200,"passed":true}]}`, nil
				}
		}

		sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
			CaseID:           "case-probe-asserted",
			Goal:             "Check asserted passing probe verifies parity",
			Roles:            []string{SwarmRoleAlgo},
			MaxStepsPerAgent: 4,
		}, provider, nil)
		if err != nil {
			t.Fatalf("RunSwarm: %v", err)
		}
		if sess.Milestones[SwarmMilestoneParityVerified] != MilestoneStatusVerified {
			t.Fatalf("expected asserted passing probe to verify parity_verified, got %+v", sess.Milestones)
		}
	})
}

func TestSwarmConversationalReplySelectiveResumeAndMaterialSwap(t *testing.T) {
	var staticCalls atomic.Int32
	var dynamicCalls atomic.Int32
	var mu sync.Mutex
	var dynamicResumePrompt string

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, userPrompt, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		role := detectSwarmPromptRole(sysPrompt)
		switch role {
		case "synthesis":
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"executive_summary":  "Static + Dynamic converged after arm64 APK swap.",
				"phase_progress":     map[string]string{"static": "confirmed", "dynamic": "confirmed"},
				"verified_endpoints": []string{"POST https://api.example.test/v2/auth"},
				"recovered_algo":     "HMAC-SHA256",
				"deployment_ready":   false,
				"remaining_gaps":     []string{},
				"recommended_next":   []string{},
				"overall_verdict":    "confirmed",
			}), "", 40, 20)
			return

		case SwarmRoleStatic:
			staticCalls.Add(1)
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Mapped JNI entrypoints cleanly from APK",
				"plan":         "Complete static analysis",
				"action":       "finish",
				"summary":      "Static findings confirmed: nativeSign at libsign.so!0x2040.",
				"key_findings": []string{"JNI nativeSign at libsign.so!0x2040"},
				"verdict":      "confirmed",
				"confidence":   0.95,
				"blackboard": []map[string]any{
					{
						"kind":     "symbol",
						"title":    "nativeSign",
						"value":    "libsign.so!0x2040",
						"evidence": "static elf",
					},
				},
			}), "", 50, 25)
			return

		case SwarmRoleDynamic:
			callNum := dynamicCalls.Add(1)
			if callNum == 1 {
				// Run 1: hit 32-bit APK vs 64-bit Pixel 7 Pro blocker -> ask_user
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought":    "INSTALL_FAILED_NO_MATCHING_ABIS on 64-bit Pixel 7 Pro",
					"plan":       "Ask operator for 64-bit APK or 32-bit device",
					"action":     "ask_user",
					"summary":    "Blocked: 32-bit APK cannot install on 64-bit Pixel 7 Pro. Provide a 64-bit arm64 APK path or a 32-bit device serial.",
					"verdict":    "unproven",
					"confidence": 0.2,
				}), "", 45, 25)
				return
			}
			// Run 2: record prompt and succeed after APK + device swap!
			mu.Lock()
			dynamicResumePrompt = userPrompt
			mu.Unlock()
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Installed new arm64 APK on emu-32 and hooked nativeSign",
				"plan":         "Finish dynamic capture",
				"action":       "finish",
				"summary":      "Dynamic capture confirmed on /new/arm64.apk via emu-32.",
				"key_findings": []string{"Captured live token & signature vector on emu-32"},
				"verdict":      "confirmed",
				"confidence":   0.94,
			}), "", 55, 30)
			return
		}
		writeOpenAIMockResp(w, mustJSON(t, map[string]any{
			"thought": "done", "plan": "done", "action": "finish", "summary": "ok", "verdict": "confirmed",
		}), "", 10, 10)
	})

	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "p-convo", "ConvoModel", baseURL, "gpt-4.1", "sk-convo-secret-999", true)

	provider := func(role string) ([]AgentToolSpec, AgentToolHandler) {
		return []AgentToolSpec{{Name: "apk_inspect", Description: "Inspect APK"}}, func(ctx context.Context, call AgentToolCall) (string, error) {
			return `{"ok":true}`, nil
		}
	}

	// Run 1: static finishes confirmed, dynamic pauses with ask_user hardware blocker.
	sess1, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:           "case-convo-swap",
		Goal:             "Analyze APK and hook runtime signing",
		ExecutionMode:    SwarmExecConcurrent,
		Roles:            []string{SwarmRoleStatic, SwarmRoleDynamic},
		TargetAPK:        "/old/arm32.apk",
		DeviceSerial:     "pixel7pro-64",
		MaxStepsPerAgent: 4,
	}, provider, nil)
	if err != nil {
		t.Fatalf("Run 1 failed: %v", err)
	}
	if sess1.Status != SwarmStatusPaused {
		t.Fatalf("Run 1 status = %q, want paused", sess1.Status)
	}
	if len(sess1.PendingQuestions) != 1 {
		t.Fatalf("Run 1 PendingQuestions len = %d, want 1: %+v", len(sess1.PendingQuestions), sess1.PendingQuestions)
	}
	pq := sess1.PendingQuestions[0]
	if pq.Role != SwarmRoleDynamic || pq.Kind != "ask_user" || !strings.Contains(pq.Question, "32-bit APK") {
		t.Fatalf("unexpected PendingQuestion: %+v", pq)
	}
	if len(sess1.Conversation) != 1 || sess1.Conversation[0].Sender != "agent" || sess1.Conversation[0].Role != SwarmRoleDynamic {
		t.Fatalf("expected 1 agent conversation message on blocker, got %+v", sess1.Conversation)
	}
	if staticCalls.Load() != 1 || dynamicCalls.Load() != 1 {
		t.Fatalf("Run 1 calls = (static=%d, dynamic=%d), want (1, 1)", staticCalls.Load(), dynamicCalls.Load())
	}

	// Capture static lane snapshot before selective resume to verify 100% preservation.
	var staticBefore SwarmAgentLane
	for _, ln := range sess1.Lanes {
		if ln.Role == SwarmRoleStatic {
			staticBefore = ln.Clone()
		}
	}

	// Run 2: Resume ONLY dynamic-debugger with reply + swapped APK + swapped device!
	sess2, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:           "case-convo-swap",
		Resume:           true,
		TargetRoles:      []string{SwarmRoleDynamic},
		FollowUp:         "Swapped to arm64 APK and switched to emu-32; please reinstall and hook.",
		TargetAPK:        "/new/arm64.apk",
		DeviceSerial:     "emu-32",
		MaxStepsPerAgent: 4,
	}, provider, nil)
	if err != nil {
		t.Fatalf("Run 2 (selective resume + swap) failed: %v", err)
	}
	if sess2.Status != SwarmStatusCompleted {
		t.Fatalf("Run 2 status = %q, want completed", sess2.Status)
	}
	if sess2.TargetAPK != "/new/arm64.apk" || sess2.DeviceSerial != "emu-32" {
		t.Fatalf("Run 2 materials not updated: apk=%q device=%q", sess2.TargetAPK, sess2.DeviceSerial)
	}
	if staticCalls.Load() != 1 {
		t.Fatalf("static-analyst must NOT re-run when TargetRoles=[dynamic-debugger]; got staticCalls=%d", staticCalls.Load())
	}
	if dynamicCalls.Load() != 2 {
		t.Fatalf("expected dynamic-debugger to run once more; got dynamicCalls=%d", dynamicCalls.Load())
	}
	// Verify static lane was preserved untouched.
	var staticAfter SwarmAgentLane
	for _, ln := range sess2.Lanes {
		if ln.Role == SwarmRoleStatic {
			staticAfter = ln
		}
	}
	if staticAfter.Status != SwarmLaneStatusCompleted || staticAfter.Conclusion != staticBefore.Conclusion || len(staticAfter.Steps) != len(staticBefore.Steps) {
		t.Fatalf("static-analyst lane was mutated during selective dynamic resume: before=%+v after=%+v", staticBefore, staticAfter)
	}
	// Pending question for dynamic-debugger must now be cleared.
	if len(sess2.PendingQuestions) != 0 {
		t.Fatalf("expected resolved PendingQuestions to be empty, got %+v", sess2.PendingQuestions)
	}
	// Conversation must contain both agent blocker and user reply with updated APK/device.
	if len(sess2.Conversation) < 2 {
		t.Fatalf("expected >= 2 Conversation messages, got %+v", sess2.Conversation)
	}
	userMsg := sess2.Conversation[len(sess2.Conversation)-1]
	if userMsg.Sender != "user" || userMsg.UpdatedAPK != "/new/arm64.apk" || userMsg.UpdatedDevice != "emu-32" || len(userMsg.TargetRoles) != 1 || userMsg.TargetRoles[0] != SwarmRoleDynamic {
		t.Fatalf("unexpected user Conversation message: %+v", userMsg)
	}

	// Verify woken dynamic lane's prompt received the user reply + swapped APK + swapped device.
	mu.Lock()
	gotPrompt := dynamicResumePrompt
	mu.Unlock()
	for _, want := range []string{
		"Target APK: /new/arm64.apk",
		"Device Serial: emu-32",
		"Updated Target Materials",
		"Swapped to arm64 APK and switched to emu-32",
		"Recent Human-Agent Conversation",
	} {
		if !strings.Contains(gotPrompt, want) {
			t.Errorf("resumed dynamic prompt missing %q\n--- PROMPT ---\n%s", want, gotPrompt)
		}
	}
}

func TestSwarmMilestonesRoleScopedMalformedJSONAndReasoningTokens(t *testing.T) {
	// 1. Role-scoped milestone gating + negative/pending Blackboard filter.
	runner := &SwarmRunner{}
	sess := &SwarmSession{
		ID:         "swm-role-scope",
		CaseID:     "case-role-scope",
		Milestones: defaultSwarmMilestones(),
	}
	active := &activeSwarmRun{session: sess}

	// Phase 1 (static-analyst) publishing crypto/parity/hook/gateway must NEVER falsely verify downstream milestones.
	for _, entry := range []SwarmBlackboardEntry{
		{Role: SwarmRoleStatic, Kind: "crypto", Title: "Static XOR key", Value: "cap_mini_secret_2026"},
		{Role: SwarmRoleStatic, Kind: "parity", Title: "Known-answer vector", Value: "ORD-BOOT"},
		{Role: SwarmRoleStatic, Kind: "hook", Title: "Suggested hook target", Value: "ApiSigner.signRequest"},
		{Role: SwarmRoleStatic, Kind: "gateway", Title: "Deploy hint", Value: "/api/v1/order/sign-check"},
	} {
		runner.updateMilestonesFromBlackboardEntry(active, "", entry, nil)
	}
	if sess.Milestones[SwarmMilestoneStaticMapped] != MilestoneStatusVerified {
		t.Fatalf("expected static_mapped=verified, got %+v", sess.Milestones)
	}
	for _, mKey := range []string{
		SwarmMilestoneDynamicCaptured,
		SwarmMilestoneAlgoReproduced,
		SwarmMilestoneParityVerified,
		SwarmMilestoneServiceDeployed,
	} {
		if sess.Milestones[mKey] != MilestoneStatusPending {
			t.Errorf("static-analyst falsely updated downstream milestone %q to %q", mKey, sess.Milestones[mKey])
		}
	}

	// Negative / pending parity & deploy Blackboard entries must NOT verify parity_verified / service_deployed.
	runner.updateMilestonesFromBlackboardEntry(active, "", SwarmBlackboardEntry{
		Role:  SwarmRoleAlgo,
		Kind:  "parity",
		Title: "Signer selftest currently RED (golden mismatch)",
		Value: "AssertionError mismatch",
	}, nil)
	if sess.Milestones[SwarmMilestoneParityVerified] != MilestoneStatusPending {
		t.Fatalf("negative parity entry falsely verified parity_verified: %+v", sess.Milestones)
	}
	runner.updateMilestonesFromBlackboardEntry(active, "", SwarmBlackboardEntry{
		Role:  SwarmRoleDeploy,
		Kind:  "gateway",
		Title: "Phase 4 promotion initiated",
		Value: "pending promote_gateway call",
	}, nil)
	if sess.Milestones[SwarmMilestoneServiceDeployed] != MilestoneStatusPending {
		t.Fatalf("pending deploy entry falsely verified service_deployed: %+v", sess.Milestones)
	}

	// Positive entries from owning roles DO verify their milestones.
	runner.updateMilestonesFromBlackboardEntry(active, "", SwarmBlackboardEntry{
		Role:  SwarmRoleAlgo,
		Kind:  "parity",
		Title: "flow-minisign-001 exact match",
		Value: "32-byte exact match",
	}, nil)
	if sess.Milestones[SwarmMilestoneParityVerified] != MilestoneStatusVerified || sess.Milestones[SwarmMilestoneAlgoReproduced] != MilestoneStatusVerified {
		t.Fatalf("positive algo parity entry did not verify algo/parity milestones: %+v", sess.Milestones)
	}
	runner.updateMilestonesFromBlackboardEntry(active, "", SwarmBlackboardEntry{
		Role:  SwarmRoleDeploy,
		Kind:  "deploy",
		Title: "Production bundle exported",
		Value: "openapi.json + Dockerfile + docker-compose.yml",
	}, nil)
	if sess.Milestones[SwarmMilestoneServiceDeployed] != MilestoneStatusVerified {
		t.Fatalf("positive deploy entry did not verify service_deployed: %+v", sess.Milestones)
	}

	// 2. Malformed/truncated JSON fallback must NEVER be split into bogus findings or Blackboard entries.
	brokenJSON := "{\n  \"thought\": \"Step 2 succeeded\",\n  \"plan\": \"Pin sample\",\n  \"action\": \"tool\",\n  \"tool\": \"record_finding\"\n"
	sanitized := sanitizeFindings(nil, brokenJSON, true, nil)
	if len(sanitized) != 0 {
		t.Fatalf("expected sanitizeFindings to ignore broken JSON blob, got %+v", sanitized)
	}
	drafts := findingsToBlackboardDrafts(SwarmRoleDynamic, []string{
		"{",
		`"thought": "truncated"`,
		`"action": "tool",`,
		"Captured flow-minisign-001 HTTP 200",
	})
	if len(drafts) != 1 || drafts[0].Value != "Captured flow-minisign-001 HTTP 200" {
		t.Fatalf("expected only real finding in drafts, got %+v", drafts)
	}

	// 3. Reasoning models and JSON repair turns get adequate MaxTokens floors.
	glmProf := ProviderConfig{ID: "glm-5.3", Model: "glm-5.3", MaxTokens: 4096}
	if eff := effectiveSwarmTurnProfile(glmProf, 0); eff.MaxTokens != 8192 {
		t.Fatalf("expected reasoning model floor 8192, got %d", eff.MaxTokens)
	}
	if eff := effectiveSwarmTurnProfile(glmProf, 2); eff.MaxTokens != 16384 {
		t.Fatalf("expected repairTurn=2 floor 16384, got %d", eff.MaxTokens)
	}
	plainProf := ProviderConfig{ID: "gpt", Model: "gpt-4.1", MaxTokens: 4096}
	if eff := effectiveSwarmTurnProfile(plainProf, 0); eff.MaxTokens != 4096 {
		t.Fatalf("expected non-reasoning primary turn to preserve 4096, got %d", eff.MaxTokens)
	}
	if eff := effectiveSwarmTurnProfile(plainProf, 1); eff.MaxTokens != 8192 {
		t.Fatalf("expected repairTurn=1 floor 8192, got %d", eff.MaxTokens)
	}
}

func TestSwarmCancelAllFlushesResumableCheckpoint(t *testing.T) {
	const caseID = "case-swarm-cancelall-checkpoint"
	const steeringMsg = "Focus dynamic step 3 on X-Sign header validation"

	var staticCalls atomic.Int32
	var dynamicCalls atomic.Int32
	var resumedSawSteering atomic.Bool
	var resumedSawPriorSteps atomic.Bool
	var resumedSawBlackboard atomic.Bool

	dynamicStep3Entered := make(chan struct{})
	var dynamicStep3Once sync.Once
	allowDynamicUnwind := make(chan struct{})
	var allowUnwindOnce sync.Once
	t.Cleanup(func() {
		allowUnwindOnce.Do(func() { close(allowDynamicUnwind) })
	})

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, userPrompt, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		role := detectSwarmPromptRole(sysPrompt)

		switch role {
		case "synthesis":
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"executive_summary":  "Resumed swarm completed dynamic phase without redoing static.",
				"phase_progress":     map[string]string{"static": "done", "dynamic": "done"},
				"verified_endpoints": []string{"POST https://api.checkpoint.test/v1/sign"},
				"recovered_algo":     "HMAC-SHA256",
				"deployment_ready":   false,
				"overall_verdict":    "confirmed",
			}), "", 40, 20)
			return

		case SwarmRoleStatic:
			staticCalls.Add(1)
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Static analysis located libsign.so and JNI_OnLoad",
				"plan":         "Complete static phase",
				"action":       "finish",
				"summary":      "Static confirmed JNI_OnLoad @ 0x401200 in libsign.so",
				"key_findings": []string{"JNI_OnLoad @ 0x401200 in libsign.so"},
				"verdict":      "confirmed",
				"confidence":   0.95,
				"blackboard": []map[string]any{
					{
						"kind":     "symbol",
						"title":    "JNI_OnLoad offset",
						"value":    "libsign.so+0x401200",
						"evidence": "static-disasm",
					},
				},
			}), "", 100, 50)
			return

		case SwarmRoleDynamic:
			turn := dynamicCalls.Add(1)
			switch turn {
			case 1:
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought": "Run dynamic tool step 1",
					"plan":    "Attach Frida hook to signRequest",
					"action":  "tool",
					"tool":    "frida_hook",
					"args":    map[string]any{"target": "signRequest"},
					"blackboard": []map[string]any{
						{
							"kind":     "hook",
							"title":    "Frida hook attached",
							"value":    "ApiSigner.signRequest intercepted",
							"evidence": "frida-step-1",
						},
					},
				}), "", 80, 40)
				return
			case 2:
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought": "Run dynamic tool step 2",
					"plan":    "Capture signed API request flow",
					"action":  "tool",
					"tool":    "capture_flow",
					"args":    map[string]any{"endpoint": "/v1/sign"},
					"blackboard": []map[string]any{
						{
							"kind":     "endpoint",
							"title":    "Captured sign flow",
							"value":    "POST https://api.checkpoint.test/v1/sign X-Sign=cafe1234",
							"evidence": "flow-step-2",
						},
					},
				}), "", 90, 45)
				return
			case 3:
				// Simulate abrupt app quit mid-LLM-turn right after 2 completed dynamic steps.
				dynamicStep3Once.Do(func() { close(dynamicStep3Entered) })
				select {
				case <-r.Context().Done():
				case <-allowDynamicUnwind:
				case <-time.After(5 * time.Second):
				}
				return
			default:
				// Resumed turn after simulated app restart!
				if strings.Contains(userPrompt, steeringMsg) {
					resumedSawSteering.Store(true)
				}
				if strings.Contains(userPrompt, "frida_hook") && strings.Contains(userPrompt, "capture_flow") {
					resumedSawPriorSteps.Store(true)
				}
				if strings.Contains(userPrompt, "POST https://api.checkpoint.test/v1/sign") {
					resumedSawBlackboard.Store(true)
				}
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought":      "Resumed cleanly from step 2 checkpoint with steering applied",
					"plan":         "Finish dynamic phase",
					"action":       "finish",
					"summary":      "Dynamic verified live X-Sign header after crash resume",
					"key_findings": []string{"Verified live X-Sign=cafe1234 on resume"},
					"verdict":      "confirmed",
					"confidence":   0.94,
				}), "", 70, 35)
				return
			}
		}
		http.Error(w, "unexpected role: "+role, http.StatusBadRequest)
	})

	runner, store, _, baseURL, capDir := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "p-ckpt", "CheckpointModel", baseURL, "glm-5.3", "sk-ckpt-secret", true)

	toolProvider := func(role string) ([]AgentToolSpec, AgentToolHandler) {
		return []AgentToolSpec{
				{Name: "frida_hook", Description: "Attach Frida hook"},
				{Name: "capture_flow", Description: "Capture HTTP flow"},
			}, func(ctx context.Context, call AgentToolCall) (string, error) {
				return "ok:" + call.Tool, nil
			}
	}

	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_, _ = runner.RunSwarm(context.Background(), SwarmRunRequest{
			CaseID:           caseID,
			CaseName:         "Crash Resume Guard Case",
			Goal:             "Analyze static and dynamic signing chain",
			ExecutionMode:    SwarmExecStaged,
			MaxConcurrency:   1,
			MaxStepsPerAgent: 6,
			Roles:            []string{SwarmRoleStatic, SwarmRoleDynamic},
			RoleTasks: map[string]string{
				SwarmRoleStatic:  "Map libsign.so JNI exports",
				SwarmRoleDynamic: "Hook signRequest and capture live X-Sign",
			},
			ReporterEnabled: func() *bool { b := false; return &b }(),
		}, toolProvider, nil)
	}()

	select {
	case <-dynamicStep3Entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for 02 Dynamic to enter step 3 LLM turn")
	}

	// Inject a live steering note and in-memory WorkingMemory right before simulated Cmd+Q.
	if !runner.SteerSwarm(caseID, SwarmRoleDynamic, steeringMsg) {
		t.Fatal("expected SteerSwarm to succeed on active swarm run")
	}
	runner.mu.Lock()
	if act := runner.active[caseID]; act != nil && act.session != nil {
		act.session.WorkingMemory = &WorkingMemory{
			CompactedUpToStep: 1,
			Summary:           "In-memory working memory snapshot before abrupt quit",
		}
		// Ensure elapsed time is measurable (>0ms) on fast machines.
		act.reporterRunStart = time.Now().Add(-250 * time.Millisecond)
	}
	runner.mu.Unlock()

	// Remove the prior on-disk JSON file right before CancelAll() to PROVE that
	// CancelAll() itself synchronously persists the checkpoint atomically before returning!
	sessPath, err := runner.swarmFilePath(caseID)
	if err != nil {
		t.Fatalf("swarmFilePath: %v", err)
	}
	if err := os.Remove(sessPath); err != nil {
		t.Fatalf("remove pre-existing session file: %v", err)
	}

	// Simulate App.Shutdown() on abrupt window close / Cmd+Q.
	runner.CancelAll()

	// Immediately open a brand-new SwarmRunner pointing to the exact same capDir/swarmDir
	// (simulating fresh app launch after quit) and verify the checkpoint is already on disk.
	client2 := NewClient()
	client2.httpClient = runner.client.httpClient
	freshRunner := NewSwarmRunner(capDir, store, client2)

	reloaded, err := freshRunner.GetSession(caseID)
	if err != nil {
		t.Fatalf("freshRunner.GetSession failed: %v", err)
	}
	if reloaded.Status != SwarmStatusPaused {
		t.Fatalf("reloaded.Status = %q, want %q", reloaded.Status, SwarmStatusPaused)
	}
	if reloaded.ElapsedMs <= 0 {
		t.Fatalf("expected reloaded.ElapsedMs > 0 after CancelAll flush, got %d", reloaded.ElapsedMs)
	}
	if reloaded.WorkingMemory == nil || !strings.Contains(reloaded.WorkingMemory.Summary, "before abrupt quit") {
		t.Fatalf("expected WorkingMemory preserved across CancelAll flush, got %+v", reloaded.WorkingMemory)
	}
	if reloaded.RoleTasks[SwarmRoleDynamic] != "Hook signRequest and capture live X-Sign" {
		t.Fatalf("expected RoleTasks preserved, got %+v", reloaded.RoleTasks)
	}
	if reloaded.Milestones[SwarmMilestoneStaticMapped] != MilestoneStatusVerified {
		t.Fatalf("expected static_mapped milestone verified, got %+v", reloaded.Milestones)
	}
	if len(reloaded.SteeringHistory) != 1 || reloaded.SteeringHistory[0].Message != steeringMsg || reloaded.SteeringHistory[0].Applied {
		t.Fatalf("expected unapplied steering note preserved on disk, got %+v", reloaded.SteeringHistory)
	}
	if len(reloaded.Blackboard) < 3 {
		t.Fatalf("expected >= 3 Blackboard findings preserved, got %+v", reloaded.Blackboard)
	}
	if reloaded.TotalTokens <= 0 {
		t.Fatalf("expected non-zero TotalTokens preserved, got %d", reloaded.TotalTokens)
	}

	var staticLane, dynamicLane *SwarmAgentLane
	for i := range reloaded.Lanes {
		switch reloaded.Lanes[i].Role {
		case SwarmRoleStatic:
			staticLane = &reloaded.Lanes[i]
		case SwarmRoleDynamic:
			dynamicLane = &reloaded.Lanes[i]
		}
	}
	if staticLane == nil || staticLane.Status != SwarmLaneStatusCompleted || staticLane.Verdict != HarnessVerdictConfirmed {
		t.Fatalf("01 Static lane = %+v, want completed+confirmed", staticLane)
	}
	if dynamicLane == nil || dynamicLane.Status != SwarmLaneStatusPaused {
		t.Fatalf("02 Dynamic lane = %+v, want paused", dynamicLane)
	}
	if len(dynamicLane.Steps) != 2 {
		t.Fatalf("02 Dynamic lane steps = %d, want 2 preserved steps", len(dynamicLane.Steps))
	}
	for i, st := range dynamicLane.Steps {
		if !st.Cached {
			t.Errorf("02 Dynamic reloaded step[%d].Cached = false, want true", i)
		}
	}

	// Wait for the original cancelled goroutine to finish unwinding and confirm it did NOT
	// clobber the clean "paused" checkpoint on disk.
	allowUnwindOnce.Do(func() { close(allowDynamicUnwind) })
	select {
	case <-runDone:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for cancelled RunSwarm goroutine to unwind")
	}
	afterUnwind, err := freshRunner.GetSession(caseID)
	if err != nil {
		t.Fatalf("freshRunner.GetSession after unwind: %v", err)
	}
	if afterUnwind.Status != SwarmStatusPaused {
		t.Fatalf("status after background goroutine unwind = %q, want %q (unwinding must not clobber shutdown checkpoint)", afterUnwind.Status, SwarmStatusPaused)
	}

	// Now resume on the fresh SwarmRunner: 01 Static MUST be skipped, 02 Dynamic MUST continue!
	resumed, err := freshRunner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:          caseID,
		Resume:          true,
		ExecutionMode:   SwarmExecStaged,
		MaxConcurrency:  1,
		Roles:           []string{SwarmRoleStatic, SwarmRoleDynamic},
		ReporterEnabled: func() *bool { b := false; return &b }(),
	}, toolProvider, nil)
	if err != nil {
		t.Fatalf("freshRunner.RunSwarm(Resume=true) failed: %v", err)
	}
	if resumed.Status != SwarmStatusCompleted {
		t.Fatalf("resumed.Status = %q, want %q", resumed.Status, SwarmStatusCompleted)
	}
	if got := staticCalls.Load(); got != 1 {
		t.Fatalf("01 Static LLM calls = %d, want 1 (must be skipped on resume)", got)
	}
	if got := dynamicCalls.Load(); got != 4 {
		t.Fatalf("02 Dynamic LLM calls = %d, want 4 (3 before quit + 1 resumed finish)", got)
	}
	if !resumedSawPriorSteps.Load() {
		t.Error("expected resumed 02 Dynamic prompt to include both prior steps (frida_hook + capture_flow)")
	}
	if !resumedSawBlackboard.Load() {
		t.Error("expected resumed 02 Dynamic prompt to include prior Blackboard capture finding")
	}
	if !resumedSawSteering.Load() {
		t.Error("expected resumed 02 Dynamic prompt to receive preserved live steering note")
	}
	if len(resumed.SteeringHistory) != 1 || !resumed.SteeringHistory[0].Applied {
		t.Fatalf("expected steering note marked Applied=true after resume, got %+v", resumed.SteeringHistory)
	}
}
