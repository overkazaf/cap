package wailsgui

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/overkazaf/cap/internal/notify"
)

func TestNotifyGUIRPCsAndTaskEventDispatch(t *testing.T) {
	// Verify nil-safe NotifyTaskEvent.
	var nilApp *App
	nilApp.NotifyTaskEvent(notify.TaskEvent{Event: notify.EventSwarmComplete, Title: "noop"})

	tmpDir := t.TempDir()
	events := NewEventBus()
	var emittedMu sync.Mutex
	var emitted []string
	events.SetEmitter(func(event string, data ...interface{}) {
		emittedMu.Lock()
		emitted = append(emitted, event)
		emittedMu.Unlock()
	})

	app := &App{
		certDir: tmpDir,
		events:  events,
	}
	defer app.releaseNotifyManager()

	// 1. Presets cover all 8 providers.
	presets := app.ListNotifyPresets()
	if len(presets) != 8 {
		t.Fatalf("expected 8 notify presets, got %d", len(presets))
	}

	// 2. Default config values.
	cfg0 := app.GetNotifyConfig()
	if !cfg0.Enabled || !cfg0.MaskLocalPaths || !cfg0.SyncSwarmMilestones || cfg0.DesktopEnabled {
		t.Fatalf("unexpected default notify config: %+v", cfg0)
	}

	// 3. Local webhook test server.
	var recvMu sync.Mutex
	var recvEvents []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		recvMu.Lock()
		if ev, ok := m["event"].(string); ok {
			recvEvents = append(recvEvents, ev)
		}
		recvMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// 4. Save bot and verify masking.
	bot, err := app.SaveNotifyBot(notify.BotConfigInput{
		Name:       "Ops Webhook",
		Provider:   notify.ProviderWebhook,
		Enabled:    true,
		WebhookURL: srv.URL + "/hook?token=secret123",
		Secret:     "my-hmac-signing-key",
		Events:     []string{notify.EventSwarmComplete, notify.EventGatewayPublish},
	})
	if err != nil {
		t.Fatalf("SaveNotifyBot failed: %v", err)
	}
	if !bot.HasSecret || !bot.HasWebhookURL {
		t.Fatalf("expected secret and webhook flags set: %+v", bot)
	}

	// 5. TestNotifyBot succeeds synchronously and appends to history.
	rec, err := app.TestNotifyBot(bot.ID)
	if err != nil {
		t.Fatalf("TestNotifyBot failed: %v", err)
	}
	if !rec.Success || rec.StatusCode != http.StatusOK {
		t.Fatalf("expected successful test delivery, got %+v", rec)
	}

	// 6. UpdateNotifySettings toggles MaskLocalPaths.
	maskFalse := false
	updatedCfg, err := app.UpdateNotifySettings(notify.SettingsUpdate{
		MaskLocalPaths: &maskFalse,
	})
	if err != nil {
		t.Fatalf("UpdateNotifySettings failed: %v", err)
	}
	if updatedCfg.MaskLocalPaths {
		t.Fatalf("expected MaskLocalPaths=false after update")
	}

	// 7. NotifyTaskEvent dispatches asynchronously without blocking.
	app.NotifyTaskEvent(notify.TaskEvent{
		Event:   notify.EventGatewayPublish,
		Title:   "Gateway API Published",
		Summary: "Verified /v1/sign",
	})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		hist := app.ListNotifyHistory(10)
		if len(hist) >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	hist := app.ListNotifyHistory(10)
	if len(hist) < 2 {
		t.Fatalf("expected at least 2 history records (test + async event), got %d", len(hist))
	}

	recvMu.Lock()
	gotEvents := append([]string(nil), recvEvents...)
	recvMu.Unlock()
	if len(gotEvents) != 2 {
		t.Fatalf("expected 2 webhook deliveries, got %v", gotEvents)
	}

	emittedMu.Lock()
	emittedCount := len(emitted)
	emittedMu.Unlock()
	if emittedCount < 2 {
		t.Fatalf("expected EventNotifyDelivery emitted >= 2 times, got %d", emittedCount)
	}

	// 8. Clear history & delete bot.
	app.ClearNotifyHistory()
	if len(app.ListNotifyHistory(10)) != 0 {
		t.Fatalf("expected empty history after ClearNotifyHistory")
	}
	if err := app.DeleteNotifyBot(bot.ID); err != nil {
		t.Fatalf("DeleteNotifyBot failed: %v", err)
	}
	if len(app.GetNotifyConfig().Bots) != 0 {
		t.Fatalf("expected 0 bots after deletion")
	}
}
