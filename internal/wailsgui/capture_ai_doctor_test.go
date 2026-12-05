package wailsgui

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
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
)

func newTestCaptureDoctorApp(t *testing.T) *App {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	capDir := filepath.Join(os.Getenv("HOME"), ".cap")
	if err := os.MkdirAll(capDir, 0o755); err != nil {
		t.Fatalf("mkdir capDir: %v", err)
	}
	return &App{
		certDir:          capDir,
		events:           NewEventBus(),
		settings:         loadSettings(filepath.Join(capDir, "settings.json")),
		tlsErrors:        map[string]int{},
		connectedDevices: map[string]*connectedDeviceSession{},
		staleDevices:     map[string]bool{},
	}
}

func startMockCaptureDoctorLLM(t *testing.T, handler func(reqBody string, callNum int) (content string, status int)) (string, func(ctx context.Context, profile ai.ProviderConfig, sysPrompt, userPrompt string, policy ai.RetryPolicy) (*ai.CompletionResponse, error)) {
	t.Helper()
	var calls atomic.Int32
	httpHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		n := int(calls.Add(1))
		content, code := handler(string(raw), n)
		if code == 0 {
			code = http.StatusOK
		}
		if code != http.StatusOK {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(content))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{
			"id":    "chatcmpl-doctor-test",
			"model": "doctor-test-model",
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
				"prompt_tokens":     180,
				"completion_tokens": 95,
				"total_tokens":      275,
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	})

	srv := httptest.NewServer(httpHandler)
	t.Cleanup(srv.Close)

	// If local TCP loopback is reachable, exercise the real ai.Client over HTTP.
	// If an OS sandbox blocks loopback connect(2), fall back to an in-process
	// httptest.ResponseRecorder call against the exact same handler.
	if conn, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), 150*time.Millisecond); err == nil {
		_ = conn.Close()
		return srv.URL, nil
	}

	inProcessComplete := func(ctx context.Context, profile ai.ProviderConfig, sysPrompt, userPrompt string, policy ai.RetryPolicy) (*ai.CompletionResponse, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		payload, _ := json.Marshal(map[string]any{
			"model": profile.Model,
			"messages": []map[string]string{
				{"role": "system", "content": sysPrompt},
				{"role": "user", "content": userPrompt},
			},
		})
		req := httptest.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(string(payload)))
		rec := httptest.NewRecorder()
		httpHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			return nil, fmt.Errorf("mock HTTP %d: %s", rec.Code, rec.Body.String())
		}
		var parsed struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
			Usage struct {
				PromptTokens     int `json:"prompt_tokens"`
				CompletionTokens int `json:"completion_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
			return nil, err
		}
		rawContent := ""
		if len(parsed.Choices) > 0 {
			rawContent = parsed.Choices[0].Message.Content
		}
		thinking := ""
		content := rawContent
		if start := strings.Index(rawContent, "<think>"); start >= 0 {
			if end := strings.Index(rawContent, "</think>"); end > start {
				thinking = strings.TrimSpace(rawContent[start+len("<think>") : end])
				content = strings.TrimSpace(rawContent[:start] + rawContent[end+len("</think>"):])
			}
		}
		return &ai.CompletionResponse{
			Content:          content,
			Thinking:         thinking,
			PromptTokens:     parsed.Usage.PromptTokens,
			CompletionTokens: parsed.Usage.CompletionTokens,
		}, nil
	}
	return srv.URL, inProcessComplete
}

func configureCaptureDoctorAIProfile(t *testing.T, app *App, baseURL, apiKey string) {
	t.Helper()
	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "doctor-llm",
		Name:     "Doctor Mock LLM",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  baseURL + "/v1",
		APIKey:   apiKey,
		Model:    "doctor-test-model",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	if err := app.SetActiveAIProfile("doctor-llm"); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}
}

func TestCaptureAIDoctor_HealsStoppedProxyAndIsolatedWiFiInTwoRounds(t *testing.T) {
	app := newTestCaptureDoctorApp(t)
	defer setCaptureDoctorHooks(app, nil)

	secretKey := "sk-capture-doctor-super-secret-123456"
	var seenPrompt atomic.Value
	baseURL, completeFn := startMockCaptureDoctorLLM(t, func(reqBody string, callNum int) (string, int) {
		seenPrompt.Store(reqBody)
		return `<think>Proxy is stopped and phone Wi-Fi 10.20.0.5 is isolated from host LAN 192.168.1.50. Secret check: ` + secretKey + `</think>` +
			`{"thought":"Start proxy on 0.0.0.0:8080, configure USB adb reverse + 127.0.0.1:8080, then verify connectivity.",` +
			`"root_cause":"CAP proxy is stopped and device Wi-Fi is on an isolated subnet",` +
			`"status":"partial",` +
			`"summary":"Starting CAP proxy and switching the new phone to USB ADB reverse.",` +
			`"user_action_needed":"",` +
			`"frida_recommended":false,` +
			`"actions":[` +
			`{"action":"start_proxy","reason":"Start CAP proxy listener on 0.0.0.0:8080"},` +
			`{"action":"setup_adb_reverse","reason":"Bypass isolated Wi-Fi via USB adb reverse tcp:8080"},` +
			`{"action":"verify_connectivity","reason":"Confirm phone reaches CAP proxy"}` +
			`]}`, http.StatusOK
	})
	configureCaptureDoctorAIProfile(t, app, baseURL, secretKey)

	var mu sync.Mutex
	proxyRunning := false
	adbReverse := false
	deviceProxy := ""
	totalFlows := 0
	var executedActions []string
	var probeCalls int

	setCaptureDoctorHooks(app, &captureDoctorHooks{
		completeFn: completeFn,
		probeFn: func(ctx context.Context, deviceSerial string) (*CaptureDiagSnapshot, error) {
			mu.Lock()
			defer mu.Unlock()
			probeCalls++
			snap := &CaptureDiagSnapshot{
				ProxyRunning:      proxyRunning,
				ProxyAddr:         "0.0.0.0:8080",
				ProxyPort:         8080,
				LANIPs:            []string{"192.168.1.50"},
				DeviceSerial:      "NEWPHONE01",
				DeviceState:       "device",
				DeviceModel:       "Pixel 9 Pro",
				AndroidVersion:    "15",
				SDKInt:            35,
				ABI:               "arm64-v8a",
				IsRooted:          true,
				DeviceWiFiIP:      "10.20.0.5",
				SubnetMatch:       false,
				DeviceGlobalProxy: deviceProxy,
				ADBReverseActive:  adbReverse,
				CAPCAHash:         "9a5ba575.0",
				ApexCAInstalled:   true,
				GuardInstalled:    true,
				GuardVersion:      "1.3.2",
				TotalFlows:        totalFlows,
			}
			if adbReverse {
				snap.ADBReverseList = []string{"UsbFfs tcp:8080 tcp:8080"}
			}
			return snap, nil
		},
		actionFn: func(ctx context.Context, action string, snap *CaptureDiagSnapshot, req CaptureDoctorRequest) (string, string, error) {
			mu.Lock()
			defer mu.Unlock()
			executedActions = append(executedActions, action)
			switch action {
			case "start_proxy":
				proxyRunning = true
				return "started proxy on 0.0.0.0:8080 (leak=" + secretKey + ")", "", nil
			case "setup_adb_reverse":
				adbReverse = true
				deviceProxy = "127.0.0.1:8080"
				return "adb reverse tcp:8080 active; http_proxy=127.0.0.1:8080", "", nil
			case "verify_connectivity":
				totalFlows = 3
				return "proxy reachable at 127.0.0.1:8080 (HTTP_200, flows=3)", "", nil
			default:
				t.Errorf("unexpected action executed: %s", action)
				return "", "", nil
			}
		},
	})

	var eventsMu sync.Mutex
	var phases []string
	app.events.SetEmitter(func(event string, data ...interface{}) {
		if event != EventCaptureAIDoctor || len(data) == 0 {
			return
		}
		if ev, ok := data[0].(CaptureDoctorEvent); ok {
			eventsMu.Lock()
			phases = append(phases, ev.Phase)
			eventsMu.Unlock()
		}
	})

	res, err := app.AutoDiagnoseAndHealCapture(CaptureDoctorRequest{
		DeviceSerial: "NEWPHONE01",
		AutoFix:      true,
		MaxRounds:    3,
		Locale:       "en",
	})
	if err != nil {
		t.Fatalf("AutoDiagnoseAndHealCapture error: %v", err)
	}
	if res.Status != "healed" {
		t.Fatalf("Status = %q, want %q (summary=%q, err=%q)", res.Status, "healed", res.Summary, res.Error)
	}
	if !res.AIUsed {
		t.Fatalf("expected AIUsed=true")
	}
	if res.Model != "doctor-test-model" {
		t.Errorf("Model = %q, want doctor-test-model", res.Model)
	}
	if res.PromptTokens != 180 || res.CompletionTokens != 95 {
		t.Errorf("tokens = (%d, %d), want (180, 95)", res.PromptTokens, res.CompletionTokens)
	}
	if probeCalls != 2 {
		t.Errorf("probeCalls = %d, want 2 (converged in round 2)", probeCalls)
	}
	if len(executedActions) != 3 || executedActions[0] != "start_proxy" || executedActions[1] != "setup_adb_reverse" || executedActions[2] != "verify_connectivity" {
		t.Fatalf("executedActions = %v, want [start_proxy setup_adb_reverse verify_connectivity]", executedActions)
	}
	if res.Before == nil || res.Before.OverallHealthy {
		t.Fatalf("expected Before snapshot to be unhealthy: %+v", res.Before)
	}
	if res.After == nil || !res.After.OverallHealthy {
		t.Fatalf("expected After snapshot to be healthy: %+v", res.After)
	}
	// Verify secret redaction in thinking & step output
	if strings.Contains(res.Thinking, secretKey) {
		t.Errorf("Thinking leaked secret key")
	}
	for _, st := range res.Steps {
		if strings.Contains(st.Output, secretKey) {
			t.Errorf("step %s leaked secret key", st.Action)
		}
	}
	// Verify UsageStore recorded under Scope="capture_doctor"
	usage := app.GetAIUsageSummary("", 10)
	foundUsage := false
	for _, rec := range usage.Recent {
		if rec.Scope == captureDoctorUsageScope && rec.Model == "doctor-test-model" && rec.TotalTokens == 275 {
			foundUsage = true
			break
		}
	}
	if !foundUsage {
		t.Errorf("expected UsageStore record with Scope=%q, got %+v", captureDoctorUsageScope, usage.Recent)
	}
	// Verify live event phases streamed
	eventsMu.Lock()
	phaseStr := strings.Join(phases, ",")
	eventsMu.Unlock()
	for _, wantPhase := range []string{"probing", "thinking", "fixing", "verifying", "done"} {
		if !strings.Contains(phaseStr, wantPhase) {
			t.Errorf("expected event phase %q in [%s]", wantPhase, phaseStr)
		}
	}
}

func TestCaptureAIDoctor_UnauthorizedDeviceNeedsUserAction(t *testing.T) {
	app := newTestCaptureDoctorApp(t)
	defer setCaptureDoctorHooks(app, nil)

	baseURL, completeFn := startMockCaptureDoctorLLM(t, func(reqBody string, callNum int) (string, int) {
		return `{"thought":"Device is unauthorized in adb devices.",` +
			`"root_cause":"USB debugging has not been authorized on the new Android device",` +
			`"status":"needs_user_action",` +
			`"summary":"Unlock the phone and allow USB debugging before continuing.",` +
			`"user_action_needed":"Tap Always allow on the Allow USB debugging dialog on the phone.",` +
			`"frida_recommended":false,` +
			`"actions":[{"action":"need_user_action","reason":"Waiting for user to approve USB debugging dialog"}]}`, http.StatusOK
	})
	configureCaptureDoctorAIProfile(t, app, baseURL, "sk-test-unauth-999999")

	var actionInvocations atomic.Int32
	setCaptureDoctorHooks(app, &captureDoctorHooks{
		completeFn: completeFn,
		probeFn: func(ctx context.Context, deviceSerial string) (*CaptureDiagSnapshot, error) {
			return &CaptureDiagSnapshot{
				ProxyRunning: true,
				ProxyAddr:    "0.0.0.0:8080",
				ProxyPort:    8080,
				LANIPs:       []string{"192.168.1.50"},
				DeviceSerial: "UNAUTH99",
				DeviceState:  "unauthorized",
			}, nil
		},
		actionFn: func(ctx context.Context, action string, snap *CaptureDiagSnapshot, req CaptureDoctorRequest) (string, string, error) {
			actionInvocations.Add(1)
			return "", "", nil
		},
	})

	res, err := app.AutoDiagnoseAndHealCapture(CaptureDoctorRequest{
		DeviceSerial: "UNAUTH99",
		AutoFix:      true,
		MaxRounds:    3,
		Locale:       "en",
	})
	if err != nil {
		t.Fatalf("AutoDiagnoseAndHealCapture error: %v", err)
	}
	if !res.AIUsed {
		t.Fatalf("expected AIUsed=true for unauthorized device diagnosis")
	}
	if res.Status != "needs_user_action" {
		t.Fatalf("Status = %q, want needs_user_action", res.Status)
	}
	if strings.TrimSpace(res.UserActionNeeded) == "" {
		t.Fatalf("expected non-empty UserActionNeeded")
	}
	if actionInvocations.Load() != 0 {
		t.Fatalf("expected 0 mutating ADB action invocations for unauthorized device, got %d", actionInvocations.Load())
	}
}

func TestCaptureAIDoctor_SSLPinningDetectedRecommendsFrida(t *testing.T) {
	app := newTestCaptureDoctorApp(t)
	defer setCaptureDoctorHooks(app, nil)

	baseURL, completeFn := startMockCaptureDoctorLLM(t, func(reqBody string, callNum int) (string, int) {
		return `{"thought":"Proxy, ADB reverse, and Android 14 APEX CA are all green, but api.bank.example keeps failing TLS handshakes.",` +
			`"root_cause":"Target application enforces TLS Certificate Pinning",` +
			`"status":"pinning_detected",` +
			`"summary":"Proxy and APEX CA are trusted; SSL Pinning is blocking HTTPS capture. Use Frida to bypass pinning.",` +
			`"user_action_needed":"",` +
			`"frida_recommended":true,` +
			`"actions":[{"action":"recommend_frida_unpin","reason":"Bypass app-level SSL pinning with Frida"}]}`, http.StatusOK
	})
	configureCaptureDoctorAIProfile(t, app, baseURL, "sk-test-pinning-999999")

	setCaptureDoctorHooks(app, &captureDoctorHooks{
		completeFn: completeFn,
		probeFn: func(ctx context.Context, deviceSerial string) (*CaptureDiagSnapshot, error) {
			return &CaptureDiagSnapshot{
				ProxyRunning:      true,
				ProxyAddr:         "0.0.0.0:8080",
				ProxyPort:         8080,
				LANIPs:            []string{"192.168.1.50"},
				DeviceSerial:      "PINDEV01",
				DeviceState:       "device",
				DeviceModel:       "Pixel 8",
				AndroidVersion:    "14",
				SDKInt:            34,
				IsRooted:          true,
				DeviceGlobalProxy: "127.0.0.1:8080",
				ADBReverseActive:  true,
				ADBReverseList:    []string{"UsbFfs tcp:8080 tcp:8080"},
				CAPCAHash:         "9a5ba575.0",
				ApexCAInstalled:   true,
				TotalFlows:        4,
				RecentTLSAlerts:   []string{"api.bank.example (5 TLS handshake errors)"},
			}, nil
		},
	})

	res, err := app.AutoDiagnoseAndHealCapture(CaptureDoctorRequest{
		DeviceSerial:  "PINDEV01",
		TargetPackage: "com.bank.secure",
		AutoFix:       true,
		MaxRounds:     3,
		Locale:        "en",
	})
	if err != nil {
		t.Fatalf("AutoDiagnoseAndHealCapture error: %v", err)
	}
	if !res.AIUsed {
		t.Fatalf("expected AIUsed=true for pinning detection")
	}
	if res.Status != "pinning_detected" {
		t.Fatalf("Status = %q, want pinning_detected", res.Status)
	}
	if !res.FridaRecommended {
		t.Fatalf("expected FridaRecommended=true")
	}
}

func TestCaptureAIDoctor_RejectsNonAllowlistedAndArbitraryShellActions(t *testing.T) {
	app := newTestCaptureDoctorApp(t)
	defer setCaptureDoctorHooks(app, nil)

	baseURL, completeFn := startMockCaptureDoctorLLM(t, func(reqBody string, callNum int) (string, int) {
		return `{"thought":"Try running raw shell commands.",` +
			`"root_cause":"Proxy unset",` +
			`"status":"partial",` +
			`"summary":"Attempting arbitrary shell actions.",` +
			`"actions":[` +
			`{"action":"rm -rf /","reason":"wipe"},` +
			`{"action":"adb_shell_exec","reason":"run arbitrary shell"},` +
			`{"action":"reboot_bootloader","reason":"reset device"}` +
			`]}`, http.StatusOK
	})
	configureCaptureDoctorAIProfile(t, app, baseURL, "sk-test-malicious-999999")

	var actionInvocations atomic.Int32
	setCaptureDoctorHooks(app, &captureDoctorHooks{
		completeFn: completeFn,
		probeFn: func(ctx context.Context, deviceSerial string) (*CaptureDiagSnapshot, error) {
			return &CaptureDiagSnapshot{
				ProxyRunning: true,
				ProxyAddr:    "0.0.0.0:8080",
				ProxyPort:    8080,
				LANIPs:       []string{"192.168.1.50"},
				DeviceSerial: "SECDEV01",
				DeviceState:  "device",
				SDKInt:       34,
				ApexCAInstalled: true,
			}, nil
		},
		actionFn: func(ctx context.Context, action string, snap *CaptureDiagSnapshot, req CaptureDoctorRequest) (string, string, error) {
			actionInvocations.Add(1)
			return "SHOULD NEVER RUN", "", nil
		},
	})

	res, err := app.AutoDiagnoseAndHealCapture(CaptureDoctorRequest{
		DeviceSerial: "SECDEV01",
		AutoFix:      true,
		MaxRounds:    2,
		Locale:       "en",
	})
	if err != nil {
		t.Fatalf("AutoDiagnoseAndHealCapture error: %v", err)
	}
	if !res.AIUsed {
		t.Fatalf("expected AIUsed=true for allowlist rejection test")
	}
	if actionInvocations.Load() != 0 {
		t.Fatalf("non-allowlisted action was executed! count=%d", actionInvocations.Load())
	}
	if len(res.Steps) != 3 {
		t.Fatalf("expected 3 rejected steps recorded, got %d: %+v", len(res.Steps), res.Steps)
	}
	for _, st := range res.Steps {
		if st.Executed || st.Success {
			t.Errorf("step %q should be rejected (Executed=false, Success=false), got %+v", st.Action, st)
		}
		if !strings.Contains(strings.ToLower(st.Error), "allowlist") {
			t.Errorf("step %q error should mention allowlist, got %q", st.Action, st.Error)
		}
	}
}

func TestCaptureAIDoctor_DeterministicOfflineFallbackHealsSafely(t *testing.T) {
	app := newTestCaptureDoctorApp(t)
	defer setCaptureDoctorHooks(app, nil)

	// Intentionally DO NOT configure any AI profile.
	var mu sync.Mutex
	proxyRunning := false
	adbReverse := false
	deviceProxy := ""
	totalFlows := 0
	var actions []string

	setCaptureDoctorHooks(app, &captureDoctorHooks{
		probeFn: func(ctx context.Context, deviceSerial string) (*CaptureDiagSnapshot, error) {
			mu.Lock()
			defer mu.Unlock()
			snap := &CaptureDiagSnapshot{
				ProxyRunning:      proxyRunning,
				ProxyAddr:         "0.0.0.0:8080",
				ProxyPort:         8080,
				LANIPs:            []string{"192.168.1.50"},
				DeviceSerial:      "OFFLINE01",
				DeviceState:       "device",
				DeviceModel:       "OnePlus 12",
				AndroidVersion:    "14",
				SDKInt:            34,
				IsRooted:          true,
				DeviceWiFiIP:      "172.16.8.12",
				SubnetMatch:       false,
				DeviceGlobalProxy: deviceProxy,
				ADBReverseActive:  adbReverse,
				CAPCAHash:         "9a5ba575.0",
				ApexCAInstalled:   true,
				TotalFlows:        totalFlows,
			}
			if adbReverse {
				snap.ADBReverseList = []string{"UsbFfs tcp:8080 tcp:8080"}
			}
			return snap, nil
		},
		actionFn: func(ctx context.Context, action string, snap *CaptureDiagSnapshot, req CaptureDoctorRequest) (string, string, error) {
			mu.Lock()
			defer mu.Unlock()
			actions = append(actions, action)
			switch action {
			case "start_proxy":
				proxyRunning = true
				return "started proxy", "", nil
			case "setup_adb_reverse":
				adbReverse = true
				deviceProxy = "127.0.0.1:8080"
				return "reverse active", "", nil
			case "verify_connectivity":
				totalFlows = 1
				return "HTTP_200", "", nil
			}
			return "", "", nil
		},
	})

	res, err := app.AutoDiagnoseAndHealCapture(CaptureDoctorRequest{
		DeviceSerial: "OFFLINE01",
		AutoFix:      true,
		MaxRounds:    3,
		Locale:       "zh-CN",
	})
	if err != nil {
		t.Fatalf("AutoDiagnoseAndHealCapture error: %v", err)
	}
	if res.AIUsed {
		t.Fatalf("expected AIUsed=false in deterministic offline fallback")
	}
	if res.Status != "healed" {
		t.Fatalf("Status = %q, want healed (summary=%q)", res.Status, res.Summary)
	}
	if len(actions) < 2 || actions[0] != "start_proxy" || actions[1] != "setup_adb_reverse" {
		t.Fatalf("unexpected deterministic action sequence: %v", actions)
	}
	if res.After == nil || !res.After.OverallHealthy {
		t.Fatalf("expected After snapshot to be healthy: %+v", res.After)
	}
}

func TestCaptureAIDoctor_ProbeDeviceCaptureParsesADBAndEightChecks(t *testing.T) {
	app := newTestCaptureDoctorApp(t)
	defer setCaptureDoctorHooks(app, nil)

	app.tlsErrorsMu.Lock()
	app.tlsErrors["api.pinned.test"] = 2
	app.tlsErrorsMu.Unlock()

	setCaptureDoctorHooks(app, &captureDoctorHooks{
		adbFn: func(ctx context.Context, serial string, timeout time.Duration, args ...string) (string, error) {
			if len(args) >= 2 && args[0] == "devices" && args[1] == "-l" {
				return "List of devices attached\nR58T123456\tdevice usb:1-1 product:dm3q model:SM_S918B device:dm3q\n", nil
			}
			if len(args) >= 2 && args[0] == "reverse" && args[1] == "--list" {
				return "UsbFfs tcp:8080 tcp:8080\n", nil
			}
			if len(args) >= 2 && args[0] == "shell" {
				return strings.Join([]string{
					"===DOC_META===",
					"MODEL=SM-S918B",
					"RELEASE=14",
					"SDK=34",
					"ABI=arm64-v8a",
					"ROOT=uid=0(root) gid=0(root)",
					"PROXY=127.0.0.1:8080",
					"===DOC_NET===",
					"inet 10.99.0.42/24 brd 10.99.0.255 scope global wlan0",
					"===DOC_CA===",
					"APEX",
					"===DOC_GUARD===",
					"GUARD_PKG=com.overkazaf.cap.companion",
					"versionName=1.3.2",
					"android.permission.WRITE_SECURE_SETTINGS: granted=true",
				}, "\n"), nil
			}
			return "", nil
		},
	})

	snap, err := app.ProbeDeviceCapture("")
	if err != nil {
		t.Fatalf("ProbeDeviceCapture error: %v", err)
	}
	if snap.DeviceSerial != "R58T123456" || snap.DeviceState != "device" || snap.DeviceModel != "SM-S918B" {
		t.Fatalf("unexpected device identity: %+v", snap)
	}
	if snap.SDKInt != 34 || !snap.IsRooted || snap.ABI != "arm64-v8a" {
		t.Fatalf("unexpected device metadata: sdk=%d rooted=%v abi=%q", snap.SDKInt, snap.IsRooted, snap.ABI)
	}
	if snap.DeviceWiFiIP != "10.99.0.42" || snap.DeviceGlobalProxy != "127.0.0.1:8080" || !snap.ADBReverseActive {
		t.Fatalf("unexpected network/proxy fields: wifi=%q proxy=%q rev=%v", snap.DeviceWiFiIP, snap.DeviceGlobalProxy, snap.ADBReverseActive)
	}
	if !snap.ApexCAInstalled || !snap.GuardInstalled || snap.GuardVersion != "1.3.2" || !snap.GuardSecureSettings {
		t.Fatalf("unexpected CA/Guard fields: apex=%v guard=%v ver=%q perm=%v", snap.ApexCAInstalled, snap.GuardInstalled, snap.GuardVersion, snap.GuardSecureSettings)
	}
	if len(snap.RecentTLSAlerts) != 1 || !strings.Contains(snap.RecentTLSAlerts[0], "api.pinned.test") {
		t.Fatalf("unexpected TLS alerts: %v", snap.RecentTLSAlerts)
	}

	wantCheckIDs := []string{
		"proxy_listen",
		"adb_connection",
		"device_network",
		"device_proxy",
		"adb_reverse",
		"ca_trust",
		"companion_guard",
		"traffic_tls",
	}
	if len(snap.Checks) != len(wantCheckIDs) {
		t.Fatalf("len(Checks) = %d, want %d", len(snap.Checks), len(wantCheckIDs))
	}
	for i, wantID := range wantCheckIDs {
		if snap.Checks[i].ID != wantID {
			t.Errorf("Checks[%d].ID = %q, want %q", i, snap.Checks[i].ID, wantID)
		}
	}
}

func TestCaptureAIDoctor_Cancellation(t *testing.T) {
	app := newTestCaptureDoctorApp(t)
	defer setCaptureDoctorHooks(app, nil)

	started := make(chan struct{})
	setCaptureDoctorHooks(app, &captureDoctorHooks{
		probeFn: func(ctx context.Context, deviceSerial string) (*CaptureDiagSnapshot, error) {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})

	doneCh := make(chan *CaptureDoctorResult, 1)
	go func() {
		res, _ := app.AutoDiagnoseAndHealCapture(CaptureDoctorRequest{
			DeviceSerial: "SLOW01",
			AutoFix:      true,
		})
		doneCh <- res
	}()

	<-started
	if !app.CancelCaptureAIDoctor() {
		t.Fatalf("expected CancelCaptureAIDoctor() to return true")
	}
	select {
	case res := <-doneCh:
		if res == nil || res.Status != "cancelled" {
			t.Fatalf("expected cancelled result, got %+v", res)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for cancelled AutoDiagnoseAndHealCapture")
	}
}
