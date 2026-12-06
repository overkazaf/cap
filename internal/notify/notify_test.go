package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func boolPtr(v bool) *bool { return &v }

func TestFeishuHMACAndInteractiveCard(t *testing.T) {
	const secret = "feishu-super-secret-key"
	fixedNow := time.Date(2026, 6, 15, 10, 30, 0, 0, time.UTC)

	var gotPayload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &gotPayload); err != nil {
			t.Errorf("unmarshal feishu payload: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
	}))
	defer srv.Close()

	sender := NewSender()
	sender.nowFunc = func() time.Time { return fixedNow }

	bot := BotConfig{
		ID:         "bot-feishu",
		Name:       "Feishu Ops",
		Provider:   ProviderFeishu,
		Enabled:    true,
		WebhookURL: srv.URL + "/open-apis/bot/v2/hook/test-hook",
		Secret:     secret,
	}
	ev := TaskEvent{
		Event:      EventSwarmComplete,
		Severity:   SeveritySuccess,
		Title:      "Swarm Analysis Completed",
		Summary:    "Recovered AES-128-CBC signing pipeline.",
		DurationMs: 42500,
		Fields:     map[string]string{"Case": "demo-apk"},
	}

	res := sender.Send(context.Background(), bot, ev, true)
	if res.Err != nil {
		t.Fatalf("feishu send failed: %v", res.Err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200, got %d", res.StatusCode)
	}
	if gotPayload["msg_type"] != "interactive" {
		t.Fatalf("expected msg_type=interactive, got %v", gotPayload["msg_type"])
	}

	gotTS, _ := gotPayload["timestamp"].(string)
	gotSign, _ := gotPayload["sign"].(string)
	wantTS := strconv.FormatInt(fixedNow.Unix(), 10)
	if gotTS != wantTS {
		t.Fatalf("timestamp mismatch: got %q want %q", gotTS, wantTS)
	}

	// Independent Feishu spec calculation: base64(hmac_sha256(key=timestamp+"\n"+secret, data=""))
	mac := hmac.New(sha256.New, []byte(wantTS+"\n"+secret))
	wantSign := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if gotSign != wantSign {
		t.Fatalf("feishu sign mismatch: got %q want %q", gotSign, wantSign)
	}

	card, ok := gotPayload["card"].(map[string]any)
	if !ok {
		t.Fatalf("missing card object: %#v", gotPayload)
	}
	header, _ := card["header"].(map[string]any)
	if header["template"] != "green" {
		t.Fatalf("expected green card header for success, got %v", header["template"])
	}
	titleObj, _ := header["title"].(map[string]any)
	titleText, _ := titleObj["content"].(string)
	if !strings.HasPrefix(titleText, "[OK] ") {
		t.Fatalf("expected [OK] status tag prefix in feishu card title, got %q", titleText)
	}
}

func TestDingTalkHMACQueryAndMarkdown(t *testing.T) {
	const secret = "SECdingtalktestsecret123"
	fixedNow := time.Date(2026, 6, 15, 11, 0, 0, 123000000, time.UTC)

	var gotQueryTS, gotQuerySign string
	var gotPayload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQueryTS = r.URL.Query().Get("timestamp")
		gotQuerySign = r.URL.Query().Get("sign")
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &gotPayload)
		_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
	}))
	defer srv.Close()

	sender := NewSender()
	sender.nowFunc = func() time.Time { return fixedNow }

	bot := BotConfig{
		ID:         "bot-dt",
		Name:       "DingTalk Team",
		Provider:   ProviderDingTalk,
		Enabled:    true,
		WebhookURL: srv.URL + "/robot/send?access_token=tok123",
		Secret:     secret,
	}
	res := sender.Send(context.Background(), bot, TaskEvent{
		Event:   EventCopilotComplete,
		Title:   "Copilot Task Done",
		Summary: "Decrypted token flow",
	}, true)
	if res.Err != nil {
		t.Fatalf("dingtalk send failed: %v", res.Err)
	}

	wantTS := strconv.FormatInt(fixedNow.UnixMilli(), 10)
	if gotQueryTS != wantTS {
		t.Fatalf("dingtalk timestamp mismatch: got %q want %q", gotQueryTS, wantTS)
	}
	// Independent DingTalk spec: base64(hmac_sha256(key=secret, data=timestamp+"\n"+secret))
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(wantTS + "\n" + secret))
	wantSign := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if gotQuerySign != wantSign {
		t.Fatalf("dingtalk sign mismatch: got %q want %q", gotQuerySign, wantSign)
	}
	if gotPayload["msgtype"] != "markdown" {
		t.Fatalf("expected msgtype=markdown, got %v", gotPayload["msgtype"])
	}
}

func TestWeComTelegramDiscordSlackAndGenericWebhook(t *testing.T) {
	fixedNow := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	t.Run("wecom", func(t *testing.T) {
		var bodyMap map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &bodyMap)
			_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
		}))
		defer srv.Close()

		sender := NewSender()
		sender.nowFunc = func() time.Time { return fixedNow }
		res := sender.Send(context.Background(), BotConfig{
			Provider:   ProviderWeCom,
			WebhookURL: srv.URL + "/cgi-bin/webhook/send?key=abc",
		}, TaskEvent{
			Event:   EventGatewayPublish,
			Title:   "Gateway Published",
			Summary: "Endpoint /api/sign verified",
		}, true)
		if res.Err != nil {
			t.Fatalf("wecom failed: %v", res.Err)
		}
		if bodyMap["msgtype"] != "markdown" {
			t.Fatalf("expected markdown msgtype, got %v", bodyMap["msgtype"])
		}
	})

	t.Run("telegram", func(t *testing.T) {
		const botToken = "123456789:AAH_super_secret_telegram_token"
		var gotPath string
		var payload map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &payload)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()

		sender := NewSender()
		sender.nowFunc = func() time.Time { return fixedNow }
		sender.telegramBase = srv.URL

		res := sender.Send(context.Background(), BotConfig{
			Provider: ProviderTelegram,
			Secret:   botToken,
			ChatID:   "-1001234567890",
		}, TaskEvent{
			Event:   EventFridaAlert,
			Title:   "Frida <crash> & detach",
			Summary: "Hook failed on <script>alert(1)</script>",
		}, true)
		if res.Err != nil {
			t.Fatalf("telegram failed: %v", res.Err)
		}
		if !strings.HasSuffix(gotPath, "/sendMessage") || !strings.Contains(gotPath, "/bot"+botToken+"/") {
			t.Fatalf("unexpected telegram path: %s", gotPath)
		}
		if payload["chat_id"] != "-1001234567890" || payload["parse_mode"] != "HTML" {
			t.Fatalf("unexpected telegram payload: %#v", payload)
		}
		text, _ := payload["text"].(string)
		if strings.Contains(text, "<script>") || !strings.Contains(text, "&lt;script&gt;") {
			t.Fatalf("telegram HTML escaping failed: %s", text)
		}
	})

	t.Run("discord_colors", func(t *testing.T) {
		cases := []struct {
			sev       string
			wantColor float64
			wantTag   string
		}{
			{SeveritySuccess, float64(0x10B981), "[OK] "},
			{SeverityWarning, float64(0xF59E0B), "[WARN] "},
			{SeverityError, float64(0xEF4444), "[ERROR] "},
			{SeverityInfo, float64(0x3B82F6), "[INFO] "},
		}
		for _, tc := range cases {
			var payload map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(raw, &payload)
				w.WriteHeader(http.StatusNoContent)
			}))
			sender := NewSender()
			res := sender.Send(context.Background(), BotConfig{
				Provider:   ProviderDiscord,
				WebhookURL: srv.URL,
			}, TaskEvent{
				Event:    EventDeepTraceComplete,
				Severity: tc.sev,
				Title:    "DeepTrace",
				Summary:  "Done",
			}, true)
			srv.Close()
			if res.Err != nil {
				t.Fatalf("discord %s failed: %v", tc.sev, res.Err)
			}
			embeds, _ := payload["embeds"].([]any)
			if len(embeds) != 1 {
				t.Fatalf("expected 1 embed, got %d", len(embeds))
			}
			embed, _ := embeds[0].(map[string]any)
			if embed["color"] != tc.wantColor {
				t.Fatalf("severity %s: got color %v want %v", tc.sev, embed["color"], tc.wantColor)
			}
			embedTitle, _ := embed["title"].(string)
			if !strings.HasPrefix(embedTitle, tc.wantTag) {
				t.Fatalf("severity %s: expected title prefix %q, got %q", tc.sev, tc.wantTag, embedTitle)
			}
		}
	})

	t.Run("slack", func(t *testing.T) {
		var payload map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &payload)
			_, _ = w.Write([]byte("ok"))
		}))
		defer srv.Close()

		sender := NewSender()
		res := sender.Send(context.Background(), BotConfig{
			Provider:   ProviderSlack,
			WebhookURL: srv.URL,
		}, TaskEvent{
			Event:   EventCaptureDoctor,
			Title:   "Capture Doctor Healed Proxy",
			Summary: "ADB reverse restored",
			Fields:  map[string]string{"Device": "emulator-5554"},
		}, true)
		if res.Err != nil {
			t.Fatalf("slack failed: %v", res.Err)
		}
		if payload["text"] == "" {
			t.Fatalf("expected slack fallback text")
		}
		blocks, _ := payload["blocks"].([]any)
		if len(blocks) < 3 {
			t.Fatalf("expected structured slack blocks, got %d", len(blocks))
		}
	})

	t.Run("generic_webhook_hmac_and_headers", func(t *testing.T) {
		const hookSecret = "webhook-hmac-secret-999"
		var gotBody []byte
		var gotSig, gotEvent, gotCustom string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotBody, _ = io.ReadAll(r.Body)
			gotSig = r.Header.Get("X-CAP-Signature-256")
			gotEvent = r.Header.Get("X-CAP-Event")
			gotCustom = r.Header.Get("X-Custom-Header")
			w.WriteHeader(http.StatusAccepted)
		}))
		defer srv.Close()

		sender := NewSender()
		sender.nowFunc = func() time.Time { return fixedNow }
		res := sender.Send(context.Background(), BotConfig{
			Provider:     ProviderWebhook,
			WebhookURL:   srv.URL,
			Secret:       hookSecret,
			ExtraHeaders: map[string]string{"X-Custom-Header": "cap-prod"},
		}, TaskEvent{
			Event:   EventSwarmMilestone,
			Title:   "Milestone 2/4",
			Summary: "Extracted libsigner.so key schedule",
		}, true)
		if res.Err != nil {
			t.Fatalf("generic webhook failed: %v", res.Err)
		}
		if gotEvent != EventSwarmMilestone {
			t.Fatalf("expected X-CAP-Event=%s, got %q", EventSwarmMilestone, gotEvent)
		}
		if gotCustom != "cap-prod" {
			t.Fatalf("expected custom header cap-prod, got %q", gotCustom)
		}
		mac := hmac.New(sha256.New, []byte(hookSecret))
		mac.Write(gotBody)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if gotSig != wantSig {
			t.Fatalf("signature mismatch: got %q want %q", gotSig, wantSig)
		}
		var decoded map[string]any
		if err := json.Unmarshal(gotBody, &decoded); err != nil {
			t.Fatalf("unmarshal webhook body: %v", err)
		}
		if decoded["source"] != "cap" || decoded["body"] == "" || decoded["message"] == "" {
			t.Fatalf("unexpected generic webhook payload: %#v", decoded)
		}
	})
}

func TestRedirectRefusalAndURLValidation(t *testing.T) {
	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL, http.StatusFound)
	}))
	defer redirectSrv.Close()

	sender := NewSender()
	res := sender.Send(context.Background(), BotConfig{
		Provider:   ProviderWebhook,
		WebhookURL: redirectSrv.URL,
		Secret:     "should-never-leak-across-redirect",
	}, TaskEvent{
		Event:   EventTest,
		Title:   "Redirect Test",
		Summary: "Must refuse 302",
	}, true)
	if res.Err == nil {
		t.Fatalf("expected error on 302 redirect, got nil")
	}
	if !strings.Contains(strings.ToLower(res.Err.Error()), "redirect") {
		t.Fatalf("expected redirect error message, got: %v", res.Err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target received %d hits, expected 0", targetHits.Load())
	}

	invalidURLs := []string{
		"",
		"file:///etc/passwd",
		"ftp://example.com/hook",
		"https://user:pass@example.com/hook",
		"http://example.com/hook\r\nX-Injected: 1",
		"javascript:alert(1)",
	}
	for _, u := range invalidURLs {
		if err := ValidateWebhookURL(u); err == nil {
			t.Errorf("expected ValidateWebhookURL(%q) to fail", u)
		}
	}
}

func TestSecretRedactionAndLocalPathMasking(t *testing.T) {
	rawEv := TaskEvent{
		Event:     EventSwarmComplete,
		Title:     "Done for /Users/alice/secret-client/app.apk",
		Summary:   "Found Bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456 and key sk-proj-1234567890abcdef1234",
		Details:   `Files: /home/bob/work/dump.bin and C:\Users\carol\Desktop\keys.txt; docs at https://example.com/Users/public/guide`,
		Workspace: "/Users/alice/.cap/workspaces/case-1",
		Fields: map[string]string{
			"Token": "my-literal-bot-secret",
			"Path":  `/Users/alice/private/libnative.so`,
		},
	}

	clean := SanitizeEvent(rawEv, true, "my-literal-bot-secret")

	for _, forbidden := range []string{
		"/Users/alice",
		"/home/bob",
		`C:\Users\carol`,
		"eyJhbGciOiJIUzI1NiJ9",
		"sk-proj-1234567890abcdef1234",
		"my-literal-bot-secret",
	} {
		combined := clean.Title + "\n" + clean.Summary + "\n" + clean.Details + "\n" + clean.Workspace + "\n" + clean.Fields["Token"] + "\n" + clean.Fields["Path"]
		if strings.Contains(combined, forbidden) {
			t.Fatalf("forbidden string %q leaked after SanitizeEvent:\n%s", forbidden, combined)
		}
	}
	if !strings.Contains(clean.Details, "https://example.com/Users/public/guide") {
		t.Fatalf("public https URL should be preserved, got: %s", clean.Details)
	}

	// Verify MaskLocalPaths=false keeps local paths while STILL redacting secrets.
	cleanKeepPaths := SanitizeEvent(rawEv, false, "my-literal-bot-secret")
	if !strings.Contains(cleanKeepPaths.Workspace, "/Users/alice/.cap/workspaces/case-1") {
		t.Fatalf("expected local path preserved when maskLocalPaths=false, got: %s", cleanKeepPaths.Workspace)
	}
	if strings.Contains(cleanKeepPaths.Summary, "sk-proj-1234567890abcdef1234") {
		t.Fatalf("secrets must always be redacted even when maskLocalPaths=false")
	}
}

func TestAppleScriptEscaping(t *testing.T) {
	script := BuildDarwinNotificationScript(
		`CAP "Alert"`,
		`Line1`+"\n"+`Line2`,
		`Path \test\ "quoted" $(rm -rf /)`,
	)
	if strings.Contains(script, "\n") || strings.Contains(script, "\r") {
		t.Fatalf("applescript must not contain raw newlines: %q", script)
	}
	if !strings.Contains(script, `\"Alert\"`) || !strings.Contains(script, `\\test\\`) {
		t.Fatalf("unexpected applescript escaping: %s", script)
	}
}

func TestConfigPersistenceMaskingAndSecretPreservation(t *testing.T) {
	tmpDir := t.TempDir()
	mgr, err := NewManager(tmpDir)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	defer mgr.Shutdown()

	saved, err := mgr.SaveBot(BotConfigInput{
		Name:       "My DingTalk",
		Provider:   ProviderDingTalk,
		Enabled:    true,
		WebhookURL: "https://oapi.dingtalk.com/robot/send?access_token=super_secret_token_999",
		Secret:     "SEC_my_signing_secret_12345",
		Events:     []string{EventSwarmComplete, EventSwarmError},
	})
	if err != nil {
		t.Fatalf("SaveBot failed: %v", err)
	}
	if !saved.HasSecret || strings.Contains(saved.SecretPreview, "SEC_my_signing_secret_12345") {
		t.Fatalf("secret preview leaked or missing: %+v", saved)
	}
	if !saved.HasWebhookURL || strings.Contains(saved.WebhookURLPreview, "super_secret_token_999") {
		t.Fatalf("webhook url preview leaked query token: %+v", saved)
	}

	// Verify 0600 permissions on notify.json.
	info, err := os.Stat(filepath.Join(tmpDir, "notify.json"))
	if err != nil {
		t.Fatalf("stat notify.json: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected notify.json mode 0600, got %04o", perm)
	}

	// Edit bot name & events with blank Secret and blank WebhookURL -> must preserve existing credentials!
	updated, err := mgr.SaveBot(BotConfigInput{
		ID:       saved.ID,
		Name:     "My DingTalk Renamed",
		Provider: ProviderDingTalk,
		Enabled:  true,
		Events:   []string{EventSwarmComplete},
	})
	if err != nil {
		t.Fatalf("SaveBot update failed: %v", err)
	}
	if !updated.HasSecret || !updated.HasWebhookURL {
		t.Fatalf("update dropped existing secret or url: %+v", updated)
	}

	// Reload from disk in a fresh Manager and verify stored raw secret/URL survived.
	mgr2, err := NewManager(tmpDir)
	if err != nil {
		t.Fatalf("reload NewManager failed: %v", err)
	}
	defer mgr2.Shutdown()

	rawBot, ok := mgr2.Store().GetBot(saved.ID)
	if !ok {
		t.Fatalf("reloaded bot missing")
	}
	if rawBot.Secret != "SEC_my_signing_secret_12345" {
		t.Fatalf("persisted secret lost: got %q", rawBot.Secret)
	}
	if rawBot.WebhookURL != "https://oapi.dingtalk.com/robot/send?access_token=super_secret_token_999" {
		t.Fatalf("persisted webhook URL lost: got %q", rawBot.WebhookURL)
	}

	// ClearSecret explicitly clears the stored secret.
	cleared, err := mgr2.SaveBot(BotConfigInput{
		ID:          saved.ID,
		Name:        "My DingTalk Renamed",
		Provider:    ProviderDingTalk,
		Enabled:     true,
		ClearSecret: true,
		Events:      []string{EventSwarmComplete},
	})
	if err != nil {
		t.Fatalf("SaveBot ClearSecret failed: %v", err)
	}
	if cleared.HasSecret {
		t.Fatalf("expected HasSecret=false after ClearSecret")
	}
}

func TestPerBotEventFilteringMilestonesAndRingBuffer(t *testing.T) {
	tmpDir := t.TempDir()
	mgr, err := NewManager(tmpDir)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	defer mgr.Shutdown()

	var mu sync.Mutex
	received := map[string][]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		mu.Lock()
		received[r.URL.Path] = append(received[r.URL.Path], fmt.Sprintf("%v", body["event"]))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var desktopCalls atomic.Int32
	mgr.Sender().desktopNotify = func(ctx context.Context, title, subtitle, body string) error {
		desktopCalls.Add(1)
		return nil
	}

	_, err = mgr.SaveBot(BotConfigInput{
		Name:       "Completions Bot",
		Provider:   ProviderWebhook,
		Enabled:    true,
		WebhookURL: srv.URL + "/completions",
		Events:     []string{EventSwarmComplete, EventSwarmMilestone},
	})
	if err != nil {
		t.Fatalf("save bot 1: %v", err)
	}
	_, err = mgr.SaveBot(BotConfigInput{
		Name:       "Alerts Bot",
		Provider:   ProviderWebhook,
		Enabled:    true,
		WebhookURL: srv.URL + "/alerts",
		Events:     []string{EventFridaAlert, EventSwarmError},
	})
	if err != nil {
		t.Fatalf("save bot 2: %v", err)
	}

	// Enable global OS desktop notifications.
	if _, err := mgr.UpdateSettings(SettingsUpdate{DesktopEnabled: boolPtr(true)}); err != nil {
		t.Fatalf("enable desktop: %v", err)
	}

	// Dispatch swarm_complete -> Completions Bot + Desktop, NOT Alerts Bot.
	mgr.Dispatch(TaskEvent{Event: EventSwarmComplete, Title: "Swarm Done", Summary: "OK"})
	// Dispatch frida_alert -> Alerts Bot + Desktop, NOT Completions Bot.
	mgr.Dispatch(TaskEvent{Event: EventFridaAlert, Title: "Frida Detached", Summary: "Crash"})
	// Disable milestone sync, dispatch swarm_milestone -> nobody should receive it.
	if _, err := mgr.UpdateSettings(SettingsUpdate{SyncSwarmMilestones: boolPtr(false)}); err != nil {
		t.Fatalf("disable milestones: %v", err)
	}
	mgr.Dispatch(TaskEvent{Event: EventSwarmMilestone, Title: "Milestone 1", Summary: "Muted"})
	mgr.Wait()

	mu.Lock()
	compEvents := append([]string(nil), received["/completions"]...)
	alertEvents := append([]string(nil), received["/alerts"]...)
	mu.Unlock()

	if len(compEvents) != 1 || compEvents[0] != EventSwarmComplete {
		t.Fatalf("unexpected completions bot events: %v", compEvents)
	}
	if len(alertEvents) != 1 || alertEvents[0] != EventFridaAlert {
		t.Fatalf("unexpected alerts bot events: %v", alertEvents)
	}
	if desktopCalls.Load() != 2 {
		t.Fatalf("expected 2 desktop notifications, got %d", desktopCalls.Load())
	}

	// Verify ring buffer caps at DefaultHistoryLimit (100).
	for i := 0; i < 115; i++ {
		mgr.recordHistory(DeliveryRecord{
			ID:      fmt.Sprintf("dlv-%d", i),
			BotName: "RingTest",
			Title:   fmt.Sprintf("Item %d", i),
			Success: true,
		})
	}
	hist := mgr.ListHistory(0)
	if len(hist) != DefaultHistoryLimit {
		t.Fatalf("expected %d history records, got %d", DefaultHistoryLimit, len(hist))
	}
	if hist[0].ID != "dlv-114" {
		t.Fatalf("expected newest record dlv-114 first, got %s", hist[0].ID)
	}

	mgr.ClearHistory()
	if len(mgr.ListHistory(10)) != 0 {
		t.Fatalf("expected empty history after ClearHistory")
	}
}

func TestEdgeCasesTelegramErrorRedactionDesktopDedupAndTestBot(t *testing.T) {
	tmpDir := t.TempDir()
	mgr, err := NewManager(tmpDir)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	defer mgr.Shutdown()

	// 1. Failing Telegram call must never leak raw bot token in DeliveryRecord.Error.
	const tgToken = "987654321:AAH_super_secret_tg_token_xyz"
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok":false,"description":"Unauthorized for token ` + tgToken + `"}`))
	}))
	defer failSrv.Close()

	tgBot, err := mgr.SaveBot(BotConfigInput{
		Name:       "TG Fail Test",
		Provider:   ProviderTelegram,
		Enabled:    false, // disabled bot should still be testable via TestBot
		WebhookURL: failSrv.URL,
		Secret:     tgToken,
		ChatID:     "12345",
	})
	if err != nil {
		t.Fatalf("save telegram bot: %v", err)
	}
	rec, err := mgr.TestBot(context.Background(), tgBot.ID)
	if err != nil {
		t.Fatalf("TestBot returned unexpected error: %v", err)
	}
	if rec.Success {
		t.Fatalf("expected failed delivery record for 401")
	}
	if strings.Contains(rec.Error, tgToken) {
		t.Fatalf("telegram token leaked in delivery error: %s", rec.Error)
	}

	// 2. Explicit desktop bot + global DesktopEnabled=true should deduplicate to 1 banner.
	var desktopCount atomic.Int32
	mgr.Sender().desktopNotify = func(ctx context.Context, title, subtitle, body string) error {
		desktopCount.Add(1)
		return nil
	}
	_, err = mgr.SaveBot(BotConfigInput{
		Name:     "Desktop Alerts",
		Provider: ProviderDesktop,
		Enabled:  true,
		Events:   []string{EventGatewayPublish},
	})
	if err != nil {
		t.Fatalf("save desktop bot: %v", err)
	}
	_, _ = mgr.UpdateSettings(SettingsUpdate{DesktopEnabled: boolPtr(true)})
	records := mgr.DispatchSync(context.Background(), TaskEvent{
		Event:   EventGatewayPublish,
		Title:   "API Published",
		Summary: "Verified",
	})
	if len(records) != 1 || desktopCount.Load() != 1 {
		t.Fatalf("expected deduplicated single desktop notification, got records=%d calls=%d", len(records), desktopCount.Load())
	}

	// 3. Sensitive ExtraHeaders preserved when client sends [REDACTED] back on edit.
	whBot, err := mgr.SaveBot(BotConfigInput{
		Name:       "Custom Hook",
		Provider:   ProviderWebhook,
		Enabled:    true,
		WebhookURL: failSrv.URL,
		ExtraHeaders: map[string]string{
			"Authorization": "Bearer top-secret-header-val",
			"X-Env":         "staging",
		},
	})
	if err != nil {
		t.Fatalf("save webhook bot: %v", err)
	}
	if whBot.ExtraHeaders["Authorization"] != "[REDACTED]" {
		t.Fatalf("expected masked Authorization header, got %q", whBot.ExtraHeaders["Authorization"])
	}
	_, err = mgr.SaveBot(BotConfigInput{
		ID:           whBot.ID,
		Name:         "Custom Hook Updated",
		Provider:     ProviderWebhook,
		Enabled:      true,
		ExtraHeaders: whBot.ExtraHeaders, // echoes back [REDACTED]
	})
	if err != nil {
		t.Fatalf("update webhook bot: %v", err)
	}
	rawWH, ok := mgr.Store().GetBot(whBot.ID)
	if !ok || rawWH.ExtraHeaders["Authorization"] != "Bearer top-secret-header-val" {
		t.Fatalf("sensitive extra header not preserved on edit: %+v", rawWH.ExtraHeaders)
	}
}
