package wailsgui

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/overkazaf/cap/internal/notify"
)

// EventNotifyDelivery is emitted to the frontend whenever a bot notification delivery completes.
const EventNotifyDelivery = "notify:delivery"

var (
	notifyManagersMu sync.Mutex
	notifyManagers   = map[*App]*notify.Manager{}
)

// ensureNotifyManager lazily initializes and caches a per-App notify.Manager backed by
// <a.certDir>/notify.json without requiring struct modifications in app.go.
func (a *App) ensureNotifyManager() (*notify.Manager, error) {
	if a == nil {
		return nil, errors.New("app is nil")
	}

	notifyManagersMu.Lock()
	if mgr, ok := notifyManagers[a]; ok && mgr != nil {
		notifyManagersMu.Unlock()
		return mgr, nil
	}
	notifyManagersMu.Unlock()

	a.mu.Lock()
	capDir := a.certDir
	events := a.events
	a.mu.Unlock()

	created, err := notify.NewManager(capDir)
	if err != nil {
		return nil, err
	}
	if events != nil {
		created.SetDeliveryCallback(func(rec notify.DeliveryRecord) {
			events.Emit(EventNotifyDelivery, rec)
		})
	}

	notifyManagersMu.Lock()
	if existing, ok := notifyManagers[a]; ok && existing != nil {
		notifyManagersMu.Unlock()
		created.Shutdown()
		return existing, nil
	}
	notifyManagers[a] = created
	notifyManagersMu.Unlock()
	return created, nil
}

// releaseNotifyManager shuts down and detaches the per-App notify.Manager (if initialized).
func (a *App) releaseNotifyManager() {
	if a == nil {
		return
	}
	notifyManagersMu.Lock()
	mgr := notifyManagers[a]
	delete(notifyManagers, a)
	notifyManagersMu.Unlock()
	if mgr != nil {
		mgr.Shutdown()
	}
}

// ==================== Notification Bots & Task Sync RPCs ====================

// GetNotifyConfig returns the masked public notification configuration snapshot.
func (a *App) GetNotifyConfig() notify.PublicConfig {
	mgr, err := a.ensureNotifyManager()
	if err != nil {
		return notify.PublicConfig{
			Enabled:             true,
			MaskLocalPaths:      true,
			SyncSwarmMilestones: true,
			Bots:                []notify.PublicBotConfig{},
		}
	}
	return mgr.GetPublicConfig()
}

// ListNotifyPresets returns built-in quick-add presets for all supported notification providers.
func (a *App) ListNotifyPresets() []notify.ProviderPreset {
	return notify.ListProviderPresets()
}

// SaveNotifyBot creates or updates a notification bot configuration and returns its masked view.
func (a *App) SaveNotifyBot(input notify.BotConfigInput) (*notify.PublicBotConfig, error) {
	mgr, err := a.ensureNotifyManager()
	if err != nil {
		return nil, err
	}
	return mgr.SaveBot(input)
}

// DeleteNotifyBot removes a configured notification bot by ID.
func (a *App) DeleteNotifyBot(id string) error {
	mgr, err := a.ensureNotifyManager()
	if err != nil {
		return err
	}
	return mgr.DeleteBot(id)
}

// UpdateNotifySettings applies partial updates to top-level notification settings.
func (a *App) UpdateNotifySettings(req notify.SettingsUpdate) (*notify.PublicConfig, error) {
	mgr, err := a.ensureNotifyManager()
	if err != nil {
		return nil, err
	}
	return mgr.UpdateSettings(req)
}

// TestNotifyBot synchronously sends a test notification to the specified bot ID
// and returns the DeliveryRecord with HTTP status, latency, and any error.
func (a *App) TestNotifyBot(id string) (*notify.DeliveryRecord, error) {
	mgr, err := a.ensureNotifyManager()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(a.appBaseContext(), (notify.DefaultSendTimeoutSec+3)*time.Second)
	defer cancel()
	return mgr.TestBot(ctx, id)
}

// ListNotifyHistory returns recent notification delivery records (newest first).
func (a *App) ListNotifyHistory(limit int) []notify.DeliveryRecord {
	mgr, err := a.ensureNotifyManager()
	if err != nil {
		return []notify.DeliveryRecord{}
	}
	return mgr.ListHistory(limit)
}

// ClearNotifyHistory clears the in-memory notification delivery history buffer.
func (a *App) ClearNotifyHistory() {
	mgr, err := a.ensureNotifyManager()
	if err != nil {
		return
	}
	mgr.ClearHistory()
}

// NotifyTaskEvent asynchronously dispatches a CAP task completion, milestone, or alert
// event to all subscribed bots (and OS desktop notification if enabled).
// It is non-blocking and nil-safe so task runners can invoke it in 1 line.
func (a *App) NotifyTaskEvent(ev notify.TaskEvent) {
	if a == nil {
		return
	}
	mgr, err := a.ensureNotifyManager()
	if err != nil || mgr == nil {
		return
	}
	mgr.Dispatch(ev)
}
