package notify

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const maxPendingDispatches = 64

// Manager coordinates notification bot config storage, async non-blocking event dispatch,
// per-bot testing, and a bounded delivery history ring buffer.
type Manager struct {
	store  *ConfigStore
	sender *Sender

	baseCtx    context.Context
	baseCancel context.CancelFunc
	sem        chan struct{}

	mu         sync.Mutex
	closed     bool
	pending    int
	wg         sync.WaitGroup
	onDelivery func(DeliveryRecord)

	histMu      sync.RWMutex
	history     []DeliveryRecord
	historyCap  int
	histNextIdx int
	histCount   int
}

// NewManager initializes a notification Manager backed by <capDir>/notify.json.
func NewManager(capDir string) (*Manager, error) {
	store, err := NewConfigStore(capDir)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{
		store:      store,
		sender:     NewSender(),
		baseCtx:    ctx,
		baseCancel: cancel,
		sem:        make(chan struct{}, DefaultMaxConcurrency),
		history:    make([]DeliveryRecord, DefaultHistoryLimit),
		historyCap: DefaultHistoryLimit,
	}, nil
}

// Store returns the underlying ConfigStore.
func (m *Manager) Store() *ConfigStore {
	if m == nil {
		return nil
	}
	return m.store
}

// Sender returns the underlying Sender (useful for testing overrides).
func (m *Manager) Sender() *Sender {
	if m == nil {
		return nil
	}
	return m.sender
}

// SetDeliveryCallback registers an optional hook called whenever a delivery finishes.
func (m *Manager) SetDeliveryCallback(fn func(DeliveryRecord)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.onDelivery = fn
	m.mu.Unlock()
}

// GetPublicConfig returns the secret-masked public configuration.
func (m *Manager) GetPublicConfig() PublicConfig {
	if m == nil || m.store == nil {
		return PublicConfig{
			Enabled:             true,
			MaskLocalPaths:      true,
			SyncSwarmMilestones: true,
			Bots:                []PublicBotConfig{},
		}
	}
	return m.store.GetPublicConfig()
}

// ListPresets returns built-in provider presets.
func (m *Manager) ListPresets() []ProviderPreset {
	return ListProviderPresets()
}

// SaveBot creates or updates a bot configuration and returns its masked public view.
func (m *Manager) SaveBot(input BotConfigInput) (*PublicBotConfig, error) {
	if m == nil || m.store == nil {
		return nil, errors.New("notification manager unavailable")
	}
	pub, err := m.store.SaveBot(input)
	if err != nil {
		return nil, err
	}
	return &pub, nil
}

// DeleteBot removes a configured bot by ID.
func (m *Manager) DeleteBot(id string) error {
	if m == nil || m.store == nil {
		return errors.New("notification manager unavailable")
	}
	return m.store.DeleteBot(id)
}

// UpdateSettings updates global notification settings.
func (m *Manager) UpdateSettings(req SettingsUpdate) (*PublicConfig, error) {
	if m == nil || m.store == nil {
		return nil, errors.New("notification manager unavailable")
	}
	pub, err := m.store.UpdateSettings(req)
	if err != nil {
		return nil, err
	}
	return &pub, nil
}

// TestBot synchronously delivers a test notification to the bot identified by id
// (or global OS desktop notification if id == "desktop-global"), records the result
// in delivery history, and returns the DeliveryRecord.
func (m *Manager) TestBot(ctx context.Context, id string) (*DeliveryRecord, error) {
	if m == nil || m.store == nil {
		return nil, errors.New("notification manager unavailable")
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, errors.New("bot id is required")
	}

	var (
		bot BotConfig
		ok  bool
	)
	if id == "desktop-global" {
		bot = BotConfig{
			ID:       "desktop-global",
			Name:     "OS Desktop",
			Provider: ProviderDesktop,
			Enabled:  true,
		}
		ok = true
	} else {
		bot, ok = m.store.GetBot(id)
	}
	if !ok {
		return nil, fmt.Errorf("bot %q not found", id)
	}

	cfg := m.store.Snapshot()
	if ctx == nil {
		ctx = m.baseCtx
	}
	sendCtx, cancel := context.WithTimeout(ctx, DefaultSendTimeoutSec*time.Second)
	defer cancel()

	ev := TaskEvent{
		Event:    EventTest,
		Severity: SeveritySuccess,
		Title:    "CAP Notification Test",
		Summary:  fmt.Sprintf("Test notification delivered to %s (%s).", bot.Name, bot.Provider),
		Fields: map[string]string{
			"Bot":      bot.Name,
			"Provider": bot.Provider,
		},
		Timestamp: m.sender.now().Format(time.RFC3339),
	}

	rec := m.deliverOne(sendCtx, bot, ev, cfg.MaskLocalPaths)
	return &rec, nil
}

// Dispatch asynchronously sends ev to all matching enabled bots (plus global OS desktop
// if enabled) without blocking the caller.
func (m *Manager) Dispatch(ev TaskEvent) {
	if m == nil || m.store == nil {
		return
	}
	targets, cfg, ok := m.resolveTargets(ev)
	if !ok || len(targets) == 0 {
		return
	}

	evCopy := ev.Clone()
	if evCopy.Timestamp == "" {
		evCopy.Timestamp = m.sender.now().Format(time.RFC3339)
	}
	if evCopy.Severity == "" {
		evCopy.Severity = inferSeverity(evCopy.Event)
	}

	for _, bot := range targets {
		b := bot.Clone()
		m.mu.Lock()
		if m.closed || m.pending >= maxPendingDispatches {
			m.mu.Unlock()
			continue
		}
		m.pending++
		m.wg.Add(1)
		m.mu.Unlock()

		go func() {
			defer func() {
				m.mu.Lock()
				m.pending--
				m.mu.Unlock()
				m.wg.Done()
			}()

			select {
			case m.sem <- struct{}{}:
				defer func() { <-m.sem }()
			case <-m.baseCtx.Done():
				return
			}

			sendCtx, cancel := context.WithTimeout(m.baseCtx, DefaultSendTimeoutSec*time.Second)
			defer cancel()
			_ = m.deliverOne(sendCtx, b, evCopy, cfg.MaskLocalPaths)
		}()
	}
}

// DispatchSync synchronously dispatches ev to all matching targets and returns all DeliveryRecords.
func (m *Manager) DispatchSync(ctx context.Context, ev TaskEvent) []DeliveryRecord {
	if m == nil || m.store == nil {
		return nil
	}
	targets, cfg, ok := m.resolveTargets(ev)
	if !ok || len(targets) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = m.baseCtx
	}

	evCopy := ev.Clone()
	if evCopy.Timestamp == "" {
		evCopy.Timestamp = m.sender.now().Format(time.RFC3339)
	}
	if evCopy.Severity == "" {
		evCopy.Severity = inferSeverity(evCopy.Event)
	}

	records := make([]DeliveryRecord, len(targets))
	var wg sync.WaitGroup
	for i, bot := range targets {
		wg.Add(1)
		go func(idx int, b BotConfig) {
			defer wg.Done()
			select {
			case m.sem <- struct{}{}:
				defer func() { <-m.sem }()
			case <-ctx.Done():
				return
			}
			sendCtx, cancel := context.WithTimeout(ctx, DefaultSendTimeoutSec*time.Second)
			defer cancel()
			records[idx] = m.deliverOne(sendCtx, b, evCopy, cfg.MaskLocalPaths)
		}(i, bot.Clone())
	}
	wg.Wait()
	return records
}

func (m *Manager) resolveTargets(ev TaskEvent) ([]BotConfig, Config, bool) {
	cfg := m.store.Snapshot()
	if !cfg.Enabled {
		return nil, cfg, false
	}
	eventType := strings.ToLower(strings.TrimSpace(ev.Event))
	if eventType == EventSwarmMilestone && !cfg.SyncSwarmMilestones {
		return nil, cfg, false
	}

	var targets []BotConfig
	hasDesktopTarget := false
	for _, b := range cfg.Bots {
		if !b.Enabled {
			continue
		}
		if !b.SubscribesTo(eventType) {
			continue
		}
		if b.Provider == ProviderDesktop {
			hasDesktopTarget = true
		}
		targets = append(targets, b)
	}

	if cfg.DesktopEnabled && !hasDesktopTarget {
		targets = append(targets, BotConfig{
			ID:       "desktop-global",
			Name:     "OS Desktop",
			Provider: ProviderDesktop,
			Enabled:  true,
		})
	}
	return targets, cfg, true
}

func (m *Manager) deliverOne(ctx context.Context, bot BotConfig, ev TaskEvent, maskLocalPaths bool) DeliveryRecord {
	res := m.sender.Send(ctx, bot, ev, maskLocalPaths)

	safeTitle := SanitizeEvent(ev, maskLocalPaths && bot.Provider != ProviderDesktop, bot.Secret, bot.WebhookURL).Title
	if safeTitle == "" {
		safeTitle = fallbackTitle(ev)
	}

	rec := DeliveryRecord{
		ID:         generateDeliveryID(),
		BotID:      bot.ID,
		BotName:    bot.Name,
		Provider:   bot.Provider,
		Event:      ev.Event,
		Title:      safeTitle,
		Success:    res.Err == nil,
		StatusCode: res.StatusCode,
		LatencyMs:  res.LatencyMs,
		Timestamp:  m.sender.now().Format(time.RFC3339),
	}
	if res.Err != nil {
		rec.Error = res.Err.Error()
	}

	m.recordHistory(rec)

	m.mu.Lock()
	cb := m.onDelivery
	m.mu.Unlock()
	if cb != nil {
		cb(rec)
	}
	return rec
}

func (m *Manager) recordHistory(rec DeliveryRecord) {
	m.histMu.Lock()
	defer m.histMu.Unlock()
	if m.historyCap <= 0 {
		m.historyCap = DefaultHistoryLimit
		m.history = make([]DeliveryRecord, m.historyCap)
	}
	m.history[m.histNextIdx] = rec
	m.histNextIdx = (m.histNextIdx + 1) % m.historyCap
	if m.histCount < m.historyCap {
		m.histCount++
	}
}

// ListHistory returns up to limit recent DeliveryRecords ordered newest-first.
// If limit <= 0, all buffered records (up to DefaultHistoryLimit) are returned.
func (m *Manager) ListHistory(limit int) []DeliveryRecord {
	if m == nil {
		return []DeliveryRecord{}
	}
	m.histMu.RLock()
	defer m.histMu.RUnlock()

	if m.histCount == 0 {
		return []DeliveryRecord{}
	}
	n := m.histCount
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]DeliveryRecord, 0, n)
	for i := 0; i < n; i++ {
		idx := (m.histNextIdx - 1 - i + m.historyCap) % m.historyCap
		out = append(out, m.history[idx])
	}
	return out
}

// ClearHistory empties the in-memory delivery history ring buffer.
func (m *Manager) ClearHistory() {
	if m == nil {
		return
	}
	m.histMu.Lock()
	defer m.histMu.Unlock()
	clear(m.history)
	m.histNextIdx = 0
	m.histCount = 0
}

// Wait blocks until all in-flight async Dispatch goroutines complete.
func (m *Manager) Wait() {
	if m == nil {
		return
	}
	m.wg.Wait()
}

// Shutdown cancels in-flight async deliveries and waits for them to exit cleanly.
func (m *Manager) Shutdown() {
	if m == nil {
		return
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	m.mu.Unlock()

	if m.baseCancel != nil {
		m.baseCancel()
	}
	m.wg.Wait()
}

func generateDeliveryID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("dlv-%d", time.Now().UnixNano())
	}
	return "dlv-" + hex.EncodeToString(b[:])
}
