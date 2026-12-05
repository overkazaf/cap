package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestCopilotEnv(t *testing.T, serverURL string, apiKey string, extraHeaders map[string]string, attachClient ...func(*Client)) (*CopilotRunner, *ConfigStore, *UsageStore, string) {
	t.Helper()
	capDir := t.TempDir()
	store, err := NewConfigStore(capDir)
	if err != nil {
		t.Fatalf("NewConfigStore: %v", err)
	}
	usage, err := NewUsageStore(capDir)
	if err != nil {
		t.Fatalf("NewUsageStore: %v", err)
	}
	if serverURL != "" {
		if _, err := store.UpsertProfile(ProviderConfig{
			ID:           "copilot-prof",
			Name:         "Copilot Mock",
			Provider:     ProviderOpenAICompat,
			BaseURL:      serverURL,
			APIKey:       apiKey,
			Model:        "mock-copilot-v1",
			ExtraHeaders: extraHeaders,
			Enabled:      true,
		}); err != nil {
			t.Fatalf("UpsertProfile: %v", err)
		}
		if err := store.SetActiveProfile("copilot-prof"); err != nil {
			t.Fatalf("SetActiveProfile: %v", err)
		}
	}
	client := NewClient()
	for _, fn := range attachClient {
		if fn != nil {
			fn(client)
		}
	}
	runner := NewCopilotRunner(capDir, store, client)
	runner.SetUsageStore(usage)
	runner.retryBaseDelay = 5 * time.Millisecond
	runner.retryMaxDelay = 20 * time.Millisecond
	return runner, store, usage, capDir
}

func newTestCopilotServerEnv(t *testing.T, handler http.Handler, apiKey string, extraHeaders map[string]string) (*CopilotRunner, *ConfigStore, *UsageStore, string) {
	t.Helper()
	serverURL, attach := startLocalHTTPTestServer(t, handler)
	return newTestCopilotEnv(t, serverURL, apiKey, extraHeaders, attach)
}

func writeMockOpenAICompletion(w http.ResponseWriter, content string, promptTokens, compTokens int) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id": "chatcmpl-copilot-test",
		"choices": []map[string]any{
			{
				"index": 0,
				"message": map[string]any{
					"role":    "assistant",
					"content": content,
				},
				"finish_reason": "stop",
			},
		},
		"usage": map[string]any{
			"prompt_tokens":     promptTokens,
			"completion_tokens": compTokens,
		},
	})
}

func TestCopilotRunnerMultiTurnToolRepairAndAutoApplySafety(t *testing.T) {
	var turn atomic.Int32
	runner, _, usage, capDir := newTestCopilotServerEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := turn.Add(1)
		switch n {
		case 1:
			// Step 1: call flows_search
			writeMockOpenAICompletion(w, `{"action":"tool","thought":"Search audio playback packets first","tool":"flows_search","args":{"preset":"audio","query":"audio|m3u8|drm"}}`, 120, 40)
		case 2:
			// Step 2: intentionally emit invalid JSON to verify 1-shot strict JSON repair retry
			writeMockOpenAICompletion(w, "NOT VALID JSON AT ALL — oops", 150, 15)
		default:
			// Step 3 (repair turn): return final reply with both safe and unsafe auto_apply flags
			replyJSON := `{
				"action": "reply",
				"thought": "Found 2 audio chain flows",
				"reply": "已定位 2 条音频播放链路包：flow-a1 与 flow-a2。",
				"ui_actions": [
					{
						"kind": "filter_flows",
						"label": "筛选音频链路包",
						"description": "高亮音频播放包",
						"auto_apply": true,
						"params": {"query": "audio|m3u8", "flow_ids": ["flow-a1", "flow-a2"], "reason": "音频播放与DRM接口"}
					},
					{
						"kind": "resume_swarm",
						"label": "继续 Swarm 分析",
						"auto_apply": true,
						"params": {"target_roles": ["static-analyst"], "follow_up": "分析签名"}
					},
					{
						"kind": "run_capture_doctor",
						"label": "抓包体检",
						"auto_apply": true,
						"params": {"auto_fix": true}
					},
					{
						"kind": "invalid_dropped_action",
						"label": "Should Be Dropped",
						"auto_apply": true
					}
				],
				"next_suggestions": ["分析 flow-a1 的签名参数", "检查音频解密逻辑"]
			}`
			writeMockOpenAICompletion(w, replyJSON, 200, 90)
		}
	}), "sk-test-copilot-key-111111", nil)

	var toolCalled atomic.Int32
	tools := []AgentToolSpec{
		{Name: "flows_search", Description: "Search flows"},
	}
	execTool := func(_ context.Context, call AgentToolCall) (string, error) {
		toolCalled.Add(1)
		if call.Tool != "flows_search" {
			return "", fmt.Errorf("unexpected tool %s", call.Tool)
		}
		return `{"total_scanned":5,"total_matched":2,"flow_ids":["flow-a1","flow-a2"],"recommended_query":"audio|m3u8"}`, nil
	}

	var evMu sync.Mutex
	var phases []string
	reply, sess, err := runner.Chat(context.Background(), CopilotChatRequest{
		CaseID:  "case-audio-1",
		Module:  "flows",
		Message: "哪些是音频播放链路相关的包？",
		Locale:  "zh-CN",
	}, tools, execTool, "Recent flows table...", func(ev CopilotEvent) {
		evMu.Lock()
		phases = append(phases, ev.Phase)
		evMu.Unlock()
	})
	if err != nil {
		t.Fatalf("Chat failed: %v", err)
	}
	if toolCalled.Load() != 1 {
		t.Fatalf("expected flows_search called once, got %d", toolCalled.Load())
	}
	if turn.Load() != 3 {
		t.Fatalf("expected 3 LLM calls (tool + invalid + repair), got %d", turn.Load())
	}
	if reply.Fallback {
		t.Fatalf("expected live LLM reply, got fallback")
	}
	if len(reply.ToolSteps) != 1 || reply.ToolSteps[0].Tool != "flows_search" || reply.ToolSteps[0].Status != "done" {
		t.Fatalf("unexpected tool steps: %+v", reply.ToolSteps)
	}

	// Verify AutoApply strict safety enforcement and unknown action filtering
	if len(reply.Actions) != 3 {
		t.Fatalf("expected 3 normalized actions (invalid dropped), got %d: %+v", len(reply.Actions), reply.Actions)
	}
	for _, act := range reply.Actions {
		switch act.Kind {
		case CopilotActionFilterFlows:
			if !act.AutoApply {
				t.Errorf("expected filter_flows to preserve AutoApply=true")
			}
		case CopilotActionResumeSwarm, CopilotActionRunCaptureDoctor:
			if act.AutoApply {
				t.Errorf("SECURITY VIOLATION: %s must NEVER have AutoApply=true", act.Kind)
			}
		default:
			t.Errorf("unexpected action kind %q", act.Kind)
		}
	}

	// Verify UsageStore recorded calls under Scope="copilot"
	summary := usage.Summary("", 20)
	if summary.TotalCalls < 3 {
		t.Fatalf("expected >= 3 usage calls, got %d", summary.TotalCalls)
	}
	foundCopilotScope := false
	for _, rec := range summary.Recent {
		if rec.Scope == ScopeCopilot && rec.Kind == UsageKindCopilot {
			foundCopilotScope = true
			break
		}
	}
	if !foundCopilotScope {
		t.Fatalf("expected UsageStore records with scope=%q kind=%q, got %+v", ScopeCopilot, UsageKindCopilot, summary.Recent)
	}

	// Verify live event phases
	evMu.Lock()
	gotPhases := strings.Join(phases, ",")
	evMu.Unlock()
	for _, want := range []string{CopilotPhaseThinking, CopilotPhaseToolCall, CopilotPhaseToolDone, CopilotPhaseDone} {
		if !strings.Contains(gotPhases, want) {
			t.Errorf("missing expected event phase %q in %q", want, gotPhases)
		}
	}

	// Verify atomic persistence & 0600 file permissions + reload
	sessionPath := filepath.Join(capDir, "ai-copilot", "case-audio-1.json")
	fi, err := os.Stat(sessionPath)
	if err != nil {
		t.Fatalf("stat persisted session: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("expected 0600 file perms, got %o", fi.Mode().Perm())
	}
	reloaded, err := runner.GetSession("case-audio-1")
	if err != nil {
		t.Fatalf("GetSession reload: %v", err)
	}
	if len(reloaded.Messages) != 2 || sess.TotalPromptTokens != 470 {
		t.Fatalf("unexpected reloaded session: msgs=%d prompt_tokens=%d", len(reloaded.Messages), sess.TotalPromptTokens)
	}
}

func TestCopilotRunnerPersistence40CapPrompt12AndPathTraversal(t *testing.T) {
	var promptMu sync.Mutex
	var lastUserPrompt string

	runner, _, _, _ := newTestCopilotServerEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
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
		writeMockOpenAICompletion(w, `{"action":"reply","reply":"ack"}`, 10, 5)
	}), "sk-cap-test-999999", nil)

	// 1. Strict path-traversal rejection
	for _, bad := range []string{"", ".", "..", "../escape", "a/b", `a\b`, "foo..bar"} {
		if _, err := runner.GetSession(bad); err == nil {
			t.Errorf("GetSession(%q) expected error, got nil", bad)
		}
		if err := runner.ClearSession(bad); err == nil {
			t.Errorf("ClearSession(%q) expected error, got nil", bad)
		}
		if _, _, err := runner.Chat(context.Background(), CopilotChatRequest{CaseID: bad, Message: "hi"}, nil, nil, "", nil); err == nil {
			t.Errorf("Chat(%q) expected error, got nil", bad)
		}
	}

	// 2. Run 23 turns (46 total messages) -> persisted messages capped at 40
	for i := 1; i <= 23; i++ {
		_, _, err := runner.Chat(context.Background(), CopilotChatRequest{
			CaseID:  "case-cap-40",
			Module:  "flows",
			Message: fmt.Sprintf("turn-marker-%02d", i),
		}, nil, nil, "", nil)
		if err != nil {
			t.Fatalf("turn %d failed: %v", i, err)
		}
	}

	reloaded, err := runner.GetSession("case-cap-40")
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if len(reloaded.Messages) != copilotMaxPersistedMessages {
		t.Fatalf("expected persisted messages capped at %d, got %d", copilotMaxPersistedMessages, len(reloaded.Messages))
	}
	if reloaded.Messages[0].Content != "turn-marker-04" {
		t.Errorf("expected oldest retained message to be turn-marker-04, got %q", reloaded.Messages[0].Content)
	}

	// Verify last prompt only injected the last 12 history turns (not turn-marker-04!)
	promptMu.Lock()
	prompt := lastUserPrompt
	promptMu.Unlock()
	if strings.Contains(prompt, "turn-marker-04") {
		t.Errorf("expected prompt history capped to last 12 messages, but found old turn-marker-04")
	}
	if !strings.Contains(prompt, "turn-marker-22") {
		t.Errorf("expected recent turn-marker-22 in prompt history")
	}

	// 3. ClearSession deletes persisted file
	if err := runner.ClearSession("case-cap-40"); err != nil {
		t.Fatalf("ClearSession: %v", err)
	}
	empty, err := runner.GetSession("case-cap-40")
	if err != nil {
		t.Fatalf("GetSession after clear: %v", err)
	}
	if len(empty.Messages) != 0 {
		t.Fatalf("expected 0 messages after clear, got %d", len(empty.Messages))
	}
}

func TestCopilotRunnerSecretRedaction(t *testing.T) {
	apiSecret := "sk-copilot-top-secret-88776655"
	headerSecret := "tok-custom-header-secret-443322"

	var callCount atomic.Int32
	runner, _, _, capDir := newTestCopilotServerEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if callCount.Add(1) == 1 {
			writeMockOpenAICompletion(w, `{"action":"tool","tool":"echo_tool","args":{}}`, 20, 10)
			return
		}
		replyJSON := fmt.Sprintf(`{"action":"reply","reply":"Leaked? %s and %s","ui_actions":[{"kind":"navigate_module","label":"Go %s","params":{"target":"flows","note":"%s"}}]}`,
			apiSecret, headerSecret, apiSecret, headerSecret)
		writeMockOpenAICompletion(w, replyJSON, 25, 15)
	}), apiSecret, map[string]string{"X-Auth-Token": headerSecret})

	tools := []AgentToolSpec{{Name: "echo_tool", Description: "Echo"}}
	execTool := func(_ context.Context, _ AgentToolCall) (string, error) {
		return "tool saw " + apiSecret + " and " + headerSecret, nil
	}

	reply, _, err := runner.Chat(context.Background(), CopilotChatRequest{
		CaseID:  "case-redact",
		Module:  "flows",
		Message: "check " + apiSecret,
	}, tools, execTool, "ctx "+headerSecret, nil)
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}

	rawDisk, err := os.ReadFile(filepath.Join(capDir, "ai-copilot", "case-redact.json"))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	diskStr := string(rawDisk)
	for _, secret := range []string{apiSecret, headerSecret} {
		if strings.Contains(reply.Content, secret) {
			t.Errorf("reply.Content leaked secret %q", secret)
		}
		if len(reply.ToolSteps) > 0 && strings.Contains(reply.ToolSteps[0].Output, secret) {
			t.Errorf("tool output leaked secret %q", secret)
		}
		if strings.Contains(diskStr, secret) {
			t.Errorf("persisted JSON leaked secret %q", secret)
		}
	}
}

func TestCopilotRunnerOfflineDeterministicFallbackAndCancel(t *testing.T) {
	// 1. Offline fallback (no AI profile configured)
	runner, _, _, _ := newTestCopilotEnv(t, "", "", nil)

	tools := []AgentToolSpec{
		{Name: "flows_search", Description: "Search flows"},
		{Name: "swarm_inspect", Description: "Inspect swarm"},
		{Name: "frida_env_check", Description: "Check Frida"},
	}
	execTool := func(_ context.Context, call AgentToolCall) (string, error) {
		switch call.Tool {
		case "flows_search":
			return `{"total_scanned":6,"total_matched":2,"flow_ids":["fl-m3u8","fl-drm"],"recommended_query":"audio|m3u8|drm","matches":[{"id":"fl-m3u8","method":"GET","host":"media.example.com","path":"/api/audio/play.m3u8","status":200,"content_type":"application/vnd.apple.mpegurl"},{"id":"fl-drm","method":"POST","host":"drm.example.com","path":"/api/drm/license","status":200,"content_type":"application/json"}]}`, nil
		case "swarm_inspect":
			return `{"exists":true,"status":"paused","package_name":"com.demo.audio","lanes":[{"role":"static-analyst","status":"completed","verdict":"confirmed","conclusion":"Found HMAC-SHA256 in libaudio.so"},{"role":"dynamic-debugger","status":"paused","gate_status":"blocked","gate_reason":"frida-server not running"}],"pending_questions":[{"role":"dynamic-debugger","kind":"blocker","question":"Start frida-server"}]}`, nil
		case "frida_env_check":
			return `{"healthy":false,"likely_stuck_reason":"frida-server is NOT running","device_abi":"arm64-v8a","apk_abis":["armeabi-v7a"],"abi_mismatch":true,"issues":["frida-server is NOT running","ABI mismatch"],"recommended_fixes":["Start frida-server"],"session":{"status":"error","running":false,"pid":0,"error":"connection refused"},"server":{"running":false,"version_match":"unknown"}}`, nil
		default:
			return "{}", nil
		}
	}

	// Audio offline scenario
	audioReply, _, err := runner.Chat(context.Background(), CopilotChatRequest{
		CaseID:  "case-offline",
		Module:  "flows",
		Message: "哪些是音频播放链路相关的包，帮我筛选出来",
	}, tools, execTool, "", nil)
	if err != nil {
		t.Fatalf("offline audio chat: %v", err)
	}
	if !audioReply.Fallback {
		t.Fatalf("expected Fallback=true")
	}
	foundAutoFilter := false
	for _, a := range audioReply.Actions {
		if a.Kind == CopilotActionFilterFlows && a.AutoApply {
			foundAutoFilter = true
		}
		if a.Kind == CopilotActionResumeSwarm && a.AutoApply {
			t.Errorf("resume_swarm must NEVER be auto_apply")
		}
	}
	if !foundAutoFilter {
		t.Fatalf("expected auto_apply filter_flows action in offline audio fallback, got %+v", audioReply.Actions)
	}

	// Static + Frida offline scenario
	fridaReply, _, err := runner.Chat(context.Background(), CopilotChatRequest{
		CaseID:  "case-offline",
		Module:  "frida",
		Message: "静态分析的结论是什么，堵在哪了？动态调试卡了吗，是不是frida环境没处理好？",
	}, tools, execTool, "", nil)
	if err != nil {
		t.Fatalf("offline frida chat: %v", err)
	}
	if !strings.Contains(fridaReply.Content, "libaudio.so") || !strings.Contains(fridaReply.Content, "frida-server") {
		t.Fatalf("expected grounded static+Frida findings in offline reply, got: %s", fridaReply.Content)
	}
	hasCheckFrida := false
	hasResumeSwarm := false
	for _, a := range fridaReply.Actions {
		if a.Kind == CopilotActionCheckFrida && !a.AutoApply {
			hasCheckFrida = true
		}
		if a.Kind == CopilotActionResumeSwarm && !a.AutoApply {
			hasResumeSwarm = true
		}
	}
	if !hasCheckFrida || !hasResumeSwarm {
		t.Fatalf("expected check_frida and resume_swarm actions, got %+v", fridaReply.Actions)
	}

	// 2. Cancellation mid-flight
	started := make(chan struct{})
	blockingTool := func(ctx context.Context, _ AgentToolCall) (string, error) {
		close(started)
		<-ctx.Done()
		return "", ctx.Err()
	}
	var cancelErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _, cancelErr = runner.Chat(context.Background(), CopilotChatRequest{
			CaseID:  "case-cancel",
			Module:  "flows",
			Message: "哪些是音频播放链路相关的包？",
		}, tools, blockingTool, "", nil)
	}()
	<-started
	if !runner.Cancel("case-cancel") {
		t.Fatalf("expected Cancel(case-cancel) to return true")
	}
	wg.Wait()
	if !errors.Is(cancelErr, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", cancelErr)
	}
}

func TestCopilotRunnerFiniteConfiguredMaxStepsAboveOldCap(t *testing.T) {
	var llmCalls atomic.Int32
	runner, _, _, _ := newTestCopilotServerEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := llmCalls.Add(1)
		if n <= 6 {
			writeMockOpenAICompletion(w, fmt.Sprintf(
				`{"action":"tool","thought":"Inspect chunk %d","tool":"probe_step","args":{"step":%d}}`, n, n,
			), 30, 15)
			return
		}
		writeMockOpenAICompletion(w, `{"action":"reply","thought":"All 6 steps inspected","reply":"Completed 6-step deep analysis."}`, 40, 20)
	}), "sk-finite-steps-key", nil)
	tools := []AgentToolSpec{{Name: "probe_step", Description: "Probe step"}}
	var toolExecCount atomic.Int32
	execTool := func(_ context.Context, call AgentToolCall) (string, error) {
		c := toolExecCount.Add(1)
		return fmt.Sprintf(`{"step":%d,"ok":true}`, c), nil
	}

	reply, _, err := runner.Chat(context.Background(), CopilotChatRequest{
		CaseID:   "case-finite-6",
		Module:   "re-static",
		Message:  "Deeply inspect all 6 steps",
		MaxSteps: 6,
	}, tools, execTool, "live ctx", nil)
	if err != nil {
		t.Fatalf("Chat failed: %v", err)
	}
	if reply.Fallback {
		t.Fatalf("expected live LLM reply, got fallback")
	}
	if toolExecCount.Load() != 6 {
		t.Fatalf("expected 6 tool executions (exceeding old 4-step cap), got %d", toolExecCount.Load())
	}
	if len(reply.ToolSteps) != 6 {
		t.Fatalf("expected 6 ToolSteps, got %d", len(reply.ToolSteps))
	}
	if len(reply.ReasoningSteps) != 7 {
		t.Fatalf("expected 7 ReasoningSteps (6 tools + 1 final reply), got %d", len(reply.ReasoningSteps))
	}
	if reply.Content != "Completed 6-step deep analysis." {
		t.Fatalf("unexpected reply content: %q", reply.Content)
	}
}

func TestCopilotRunnerUnlimitedModeStreamingEventsAndRollingCompaction(t *testing.T) {
	var (
		llmCalls    atomic.Int32
		promptMu    sync.Mutex
		lastPrompt  string
	)
	const totalToolTurns = 8

	runner, _, _, _ := newTestCopilotServerEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		for _, m := range body.Messages {
			if m.Role == "user" {
				promptMu.Lock()
				lastPrompt = m.Content
				promptMu.Unlock()
			}
		}

		n := llmCalls.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)

		var contentJSON string
		if n <= totalToolTurns {
			contentJSON = fmt.Sprintf(
				`{"action":"tool","thought":"Round %d deep check","tool":"inspect_item","args":{"idx":%d}}`,
				n, n,
			)
		} else {
			contentJSON = `{"action":"reply","thought":"Synthesizing 8 rounds of evidence","reply":"Unlimited mode finished all 8 inspections."}`
		}

		// Stream reasoning_content + content via SSE to verify live thinking_delta & thought events!
		thinkChunk := fmt.Sprintf("Reasoning deeply on round %d with detailed analysis that exceeds eighty bytes so the throttled flusher emits immediately.", n)
		ev1, _ := json.Marshal(map[string]any{
			"choices": []map[string]any{{"delta": map[string]any{"reasoning_content": thinkChunk}}},
		})
		ev2, _ := json.Marshal(map[string]any{
			"choices": []map[string]any{{"delta": map[string]any{"content": contentJSON}}},
			"usage":   map[string]any{"prompt_tokens": 50, "completion_tokens": 25},
		})
		_, _ = fmt.Fprintf(w, "data: %s\n\n", ev1)
		if flusher != nil {
			flusher.Flush()
		}
		_, _ = fmt.Fprintf(w, "data: %s\n\n", ev2)
		_, _ = fmt.Fprintln(w, "data: [DONE]")
		if flusher != nil {
			flusher.Flush()
		}
	}), "sk-unlimited-stream-secret", nil)
	tools := []AgentToolSpec{{Name: "inspect_item", Description: "Inspect item"}}
	execTool := func(_ context.Context, call AgentToolCall) (string, error) {
		idx := call.Args["idx"]
		// Produce a distinctive payload > 500 bytes so we can verify compaction of early steps vs full recent steps.
		return fmt.Sprintf("ITEM_MARKER_%v_HEAD %s ITEM_MARKER_%v_TAIL", idx, strings.Repeat("payload-data-", 45), idx), nil
	}

	var (
		evMu          sync.Mutex
		thinkingDelta int
		thoughtEvents []CopilotEvent
		toolCallEvs   []CopilotEvent
	)
	reply, _, err := runner.Chat(context.Background(), CopilotChatRequest{
		CaseID:   "case-unlimited-stream",
		Module:   "flows",
		Message:  "Keep inspecting until finished",
		MaxSteps: CopilotMaxStepsUnlimited,
	}, tools, execTool, "live ctx", func(ev CopilotEvent) {
		evMu.Lock()
		defer evMu.Unlock()
		switch ev.Phase {
		case CopilotPhaseThinkingDelta:
			if ev.ThinkingDelta != "" {
				thinkingDelta++
			}
		case CopilotPhaseThought:
			thoughtEvents = append(thoughtEvents, ev)
		case CopilotPhaseToolCall:
			toolCallEvs = append(toolCallEvs, ev)
		}
	})
	if err != nil {
		t.Fatalf("Chat unlimited failed: %v", err)
	}
	if len(reply.ToolSteps) != totalToolTurns {
		t.Fatalf("expected %d tool steps in unlimited mode, got %d", totalToolTurns, len(reply.ToolSteps))
	}
	if reply.Content != "Unlimited mode finished all 8 inspections." {
		t.Fatalf("unexpected reply: %q", reply.Content)
	}

	evMu.Lock()
	gotDelta := thinkingDelta
	gotThoughts := append([]CopilotEvent(nil), thoughtEvents...)
	gotToolCalls := append([]CopilotEvent(nil), toolCallEvs...)
	evMu.Unlock()

	if gotDelta < totalToolTurns {
		t.Fatalf("expected >= %d live thinking_delta events, got %d", totalToolTurns, gotDelta)
	}
	if len(gotThoughts) < totalToolTurns+1 {
		t.Fatalf("expected >= %d live thought events, got %d", totalToolTurns+1, len(gotThoughts))
	}
	for i, tev := range gotThoughts {
		if tev.Round != i+1 || tev.MaxSteps != CopilotMaxStepsUnlimited {
			t.Errorf("thought event[%d] round=%d max_steps=%d, want round=%d max_steps=-1", i, tev.Round, tev.MaxSteps, i+1)
		}
		if tev.Thought == "" {
			t.Errorf("thought event[%d] missing Thought", i)
		}
	}
	if len(gotToolCalls) != totalToolTurns || gotToolCalls[totalToolTurns-1].Round != totalToolTurns || gotToolCalls[totalToolTurns-1].MaxSteps != CopilotMaxStepsUnlimited {
		t.Fatalf("unexpected tool_call events: count=%d", len(gotToolCalls))
	}

	// Verify rolling observation compaction on the final prompt (steps 1..2 compacted, steps 3..8 full).
	promptMu.Lock()
	finalPrompt := lastPrompt
	promptMu.Unlock()
	if !strings.Contains(finalPrompt, "Step 1 [compacted]:") || !strings.Contains(finalPrompt, "Step 2 [compacted]:") {
		t.Errorf("expected early steps 1 & 2 to be compacted in prompt, got:\n%s", finalPrompt)
	}
	if strings.Contains(finalPrompt, "ITEM_MARKER_1_TAIL") {
		t.Errorf("expected compacted Step 1 to truncate tail payload, but found ITEM_MARKER_1_TAIL")
	}
	if !strings.Contains(finalPrompt, "ITEM_MARKER_8_TAIL") || !strings.Contains(finalPrompt, "ITEM_MARKER_3_TAIL") {
		t.Errorf("expected recent 6 steps (3..8) to preserve full output including tails")
	}
}

func TestCopilotRunnerToolLoopGuardBreaksInfiniteRepetition(t *testing.T) {
	var llmCalls atomic.Int32
	runner, _, _, _ := newTestCopilotServerEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := llmCalls.Add(1)
		// Stubborn model repeats the exact same tool+args forever until forced to reply!
		if n <= 6 {
			writeMockOpenAICompletion(w, `{"action":"tool","thought":"Repeating same query","tool":"flows_search","args":{"query":"audio"}}`, 20, 10)
			return
		}
		writeMockOpenAICompletion(w, `{"action":"reply","thought":"Synthesizing after loop guard","reply":"Stopped loop cleanly and summarized findings."}`, 25, 15)
	}), "sk-loop-guard-key", nil)
	tools := []AgentToolSpec{{Name: "flows_search", Description: "Search flows"}}
	var actualExecs atomic.Int32
	execTool := func(_ context.Context, _ AgentToolCall) (string, error) {
		actualExecs.Add(1)
		return `{"total_matched":1}`, nil
	}

	reply, _, err := runner.Chat(context.Background(), CopilotChatRequest{
		CaseID:   "case-loop-guard",
		Module:   "flows",
		Message:  "Check audio flows",
		MaxSteps: CopilotMaxStepsUnlimited,
	}, tools, execTool, "", nil)
	if err != nil {
		t.Fatalf("Chat with loop guard failed: %v", err)
	}
	// Tool should only execute twice (copilotLoopGuardRepeatLimit = 2); subsequent 3 identical calls
	// are intercepted by [loop_guard], triggering forceReply on the 6th turn!
	if got := actualExecs.Load(); got != copilotLoopGuardRepeatLimit {
		t.Fatalf("expected tool executed %d times before loop guard blocked duplicates, got %d", copilotLoopGuardRepeatLimit, got)
	}
	guardHits := 0
	for _, st := range reply.ToolSteps {
		if strings.Contains(st.Output, "[loop_guard]") {
			guardHits++
		}
	}
	if guardHits != copilotLoopGuardMaxConsecutive {
		t.Fatalf("expected %d [loop_guard] observations, got %d", copilotLoopGuardMaxConsecutive, guardHits)
	}
	if llmCalls.Load() != 6 {
		t.Fatalf("expected loop to terminate at turn 6 via forceReply, got %d LLM calls", llmCalls.Load())
	}
}

func TestCopilotRunnerLiveNudgeSteeringAndWrapUpForceReply(t *testing.T) {
	var (
		llmCalls atomic.Int32
		promptMu sync.Mutex
		prompts  []string
	)
	tool1Started := make(chan struct{})
	tool1Release := make(chan struct{})
	tool2Started := make(chan struct{})
	tool2Release := make(chan struct{})

	runner, _, _, _ := newTestCopilotServerEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		for _, m := range body.Messages {
			if m.Role == "user" {
				promptMu.Lock()
				prompts = append(prompts, m.Content)
				promptMu.Unlock()
			}
		}
		n := llmCalls.Add(1)
		switch n {
		case 1:
			writeMockOpenAICompletion(w, `{"action":"tool","thought":"Initial scan","tool":"scan_tool","args":{"step":1}}`, 20, 10)
		case 2:
			writeMockOpenAICompletion(w, `{"action":"tool","thought":"Following user guidance to /v5/url","tool":"scan_tool","args":{"step":2}}`, 25, 10)
		default:
			// Even if model tries to call a tool when wrap-up forced reply, reply path is used,
			// or model returns reply cleanly.
			writeMockOpenAICompletion(w, `{"action":"reply","thought":"Wrapping up immediately per user note","reply":"Summary focused on /v5/url ready."}`, 30, 15)
		}
	}), "sk-nudge-secret-1234", nil)
	if runner.Nudge("case-nudge", "no active run") {
		t.Fatalf("expected Nudge to return false when no run is active")
	}

	tools := []AgentToolSpec{{Name: "scan_tool", Description: "Scan"}}
	execTool := func(_ context.Context, call AgentToolCall) (string, error) {
		if fmt.Sprintf("%v", call.Args["step"]) == "1" {
			close(tool1Started)
			<-tool1Release
			return `{"step":1}`, nil
		}
		close(tool2Started)
		<-tool2Release
		return `{"step":2}`, nil
	}

	var (
		evMu        sync.Mutex
		nudgeEvents []CopilotEvent
	)
	var (
		reply *CopilotMessage
		err   error
		wg    sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		reply, _, err = runner.Chat(context.Background(), CopilotChatRequest{
			CaseID:   "case-nudge",
			Module:   "flows",
			Message:  "Investigate traffic",
			Locale:   "zh-CN",
			MaxSteps: CopilotMaxStepsUnlimited,
		}, tools, execTool, "ctx", func(ev CopilotEvent) {
			if ev.Phase == CopilotPhaseNudge {
				evMu.Lock()
				nudgeEvents = append(nudgeEvents, ev)
				evMu.Unlock()
			}
		})
	}()

	// Wait for tool 1 to be running, send live steering nudge with secret to verify redaction too!
	<-tool1Started
	if !runner.Nudge("case-nudge", "重点看 /v5/url 接口 sk-nudge-secret-1234") {
		t.Fatalf("expected Nudge to return true during active run")
	}
	close(tool1Release)

	// Wait for tool 2 to be running, send wrap-up nudge -> should force reply on turn 3!
	<-tool2Started
	if !runner.Nudge("case-nudge", "直接给结论") {
		t.Fatalf("expected wrap-up Nudge to return true")
	}
	close(tool2Release)

	wg.Wait()
	if err != nil {
		t.Fatalf("Chat with nudges failed: %v", err)
	}
	if reply == nil || !strings.Contains(reply.Content, "/v5/url") {
		t.Fatalf("unexpected reply: %+v", reply)
	}
	if llmCalls.Load() != 3 {
		t.Fatalf("expected 3 LLM calls (wrap-up forced reply on turn 3), got %d", llmCalls.Load())
	}

	evMu.Lock()
	gotNudges := append([]CopilotEvent(nil), nudgeEvents...)
	evMu.Unlock()
	if len(gotNudges) != 2 {
		t.Fatalf("expected 2 CopilotPhaseNudge events, got %d: %+v", len(gotNudges), gotNudges)
	}
	if strings.Contains(gotNudges[0].Thought, "sk-nudge-secret-1234") {
		t.Fatalf("nudge event leaked API secret: %q", gotNudges[0].Thought)
	}

	promptMu.Lock()
	allPrompts := append([]string(nil), prompts...)
	promptMu.Unlock()
	if len(allPrompts) < 3 {
		t.Fatalf("expected 3 prompts, got %d", len(allPrompts))
	}
	if !strings.Contains(allPrompts[1], "[LIVE USER NOTE DURING THINKING]") || !strings.Contains(allPrompts[1], "重点看 /v5/url") {
		t.Fatalf("turn 2 prompt missing injected live nudge: %s", allPrompts[1])
	}
	if !strings.Contains(allPrompts[2], "user requested an immediate summary") {
		t.Fatalf("turn 3 prompt missing wrap-up forceReply directive: %s", allPrompts[2])
	}
}
