package notify

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/overkazaf/cap/internal/fsutil"
	"github.com/overkazaf/cap/internal/redaction"
)

const configFileName = "notify.json"

// ConfigStore manages thread-safe persistence of notification bot configuration
// in <capDir>/notify.json using atomic 0600 file writes.
type ConfigStore struct {
	mu   sync.RWMutex
	path string
	cfg  Config
}

// NewConfigStore opens or initializes the notification config store under capDir.
func NewConfigStore(capDir string) (*ConfigStore, error) {
	dir := strings.TrimSpace(capDir)
	if dir == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			dir = filepath.Join(home, ".cap")
		} else {
			dir = filepath.Join(os.TempDir(), "cap")
		}
	}
	s := &ConfigStore{
		path: filepath.Join(dir, configFileName),
		cfg:  defaultConfig(),
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func defaultConfig() Config {
	return Config{
		Enabled:             true,
		DesktopEnabled:      false,
		MaskLocalPaths:      true,
		SyncSwarmMilestones: true,
		Bots:                []BotConfig{},
	}
}

// Path returns the full filesystem path to notify.json.
func (s *ConfigStore) Path() string {
	return s.path
}

func (s *ConfigStore) load() error {
	data, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read notify config: %w", err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	cfg := defaultConfig()
	if err := json.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("parse notify config: %w", err)
	}
	s.cfg = normalizeConfig(cfg)
	return nil
}

func normalizeConfig(cfg Config) Config {
	if cfg.Bots == nil {
		cfg.Bots = []BotConfig{}
	}
	seen := make(map[string]struct{}, len(cfg.Bots))
	cleaned := make([]BotConfig, 0, len(cfg.Bots))
	for _, b := range cfg.Bots {
		b = b.Clone()
		b.ID = strings.TrimSpace(b.ID)
		b.Name = strings.TrimSpace(b.Name)
		b.Provider = strings.ToLower(strings.TrimSpace(b.Provider))
		b.WebhookURL = strings.TrimSpace(b.WebhookURL)
		b.Secret = strings.TrimSpace(b.Secret)
		b.ChatID = strings.TrimSpace(b.ChatID)
		if b.ID == "" || !IsValidProvider(b.Provider) {
			continue
		}
		if _, dup := seen[b.ID]; dup {
			continue
		}
		b.Events = normalizeEvents(b.Events)
		b.ExtraHeaders = sanitizeHeaderMap(b.ExtraHeaders)
		seen[b.ID] = struct{}{}
		cleaned = append(cleaned, b)
	}
	cfg.Bots = cleaned
	return cfg
}

func normalizeEvents(events []string) []string {
	if len(events) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(events))
	out := make([]string, 0, len(events))
	for _, raw := range events {
		ev := strings.ToLower(strings.TrimSpace(raw))
		if ev == "" || ev == EventTest || !IsValidEvent(ev) {
			continue
		}
		if _, dup := seen[ev]; dup {
			continue
		}
		seen[ev] = struct{}{}
		out = append(out, ev)
	}
	return out
}

func sanitizeHeaderMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		ck := strings.TrimSpace(k)
		if ck == "" || strings.ContainsAny(ck, "\r\n:\x00") {
			continue
		}
		if strings.EqualFold(ck, "host") || strings.EqualFold(ck, "content-length") {
			continue
		}
		cv := strings.TrimSpace(v)
		if strings.ContainsAny(cv, "\r\n\x00") {
			continue
		}
		out[ck] = cv
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *ConfigStore) persistLocked() error {
	data, err := json.MarshalIndent(s.cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal notify config: %w", err)
	}
	if err := fsutil.WriteFileAtomic(s.path, data, 0o600); err != nil {
		return fmt.Errorf("write notify config: %w", err)
	}
	return nil
}

// Snapshot returns a deep copy of the full internal configuration (including raw secrets).
func (s *ConfigStore) Snapshot() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.cfg
	out.Bots = make([]BotConfig, len(s.cfg.Bots))
	for i, b := range s.cfg.Bots {
		out.Bots[i] = b.Clone()
	}
	return out
}

// GetPublicConfig returns a secret-masked public configuration snapshot.
func (s *ConfigStore) GetPublicConfig() PublicConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return toPublicConfig(s.cfg)
}

// GetBot looks up a full BotConfig by ID.
func (s *ConfigStore) GetBot(id string) (BotConfig, bool) {
	id = strings.TrimSpace(id)
	if id == "" {
		return BotConfig{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, b := range s.cfg.Bots {
		if b.ID == id {
			return b.Clone(), true
		}
	}
	return BotConfig{}, false
}

// UpdateSettings updates global notification settings and persists atomically.
func (s *ConfigStore) UpdateSettings(req SettingsUpdate) (PublicConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.cfg
	if req.Enabled != nil {
		s.cfg.Enabled = *req.Enabled
	}
	if req.DesktopEnabled != nil {
		s.cfg.DesktopEnabled = *req.DesktopEnabled
	}
	if req.MaskLocalPaths != nil {
		s.cfg.MaskLocalPaths = *req.MaskLocalPaths
	}
	if req.SyncSwarmMilestones != nil {
		s.cfg.SyncSwarmMilestones = *req.SyncSwarmMilestones
	}
	if err := s.persistLocked(); err != nil {
		s.cfg = prev
		return PublicConfig{}, err
	}
	return toPublicConfig(s.cfg), nil
}

// SaveBot creates or updates a bot configuration while preserving masked secrets/URLs on edit.
func (s *ConfigStore) SaveBot(input BotConfigInput) (PublicBotConfig, error) {
	provider := strings.ToLower(strings.TrimSpace(input.Provider))
	if !IsValidProvider(provider) {
		return PublicBotConfig{}, fmt.Errorf("unsupported notification provider: %q", input.Provider)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC().Format(time.RFC3339)
	targetID := strings.TrimSpace(input.ID)
	existingIdx := -1
	var existing BotConfig
	if targetID != "" {
		for i, b := range s.cfg.Bots {
			if b.ID == targetID {
				existingIdx = i
				existing = b.Clone()
				break
			}
		}
	}

	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = defaultBotName(provider)
	}

	// Resolve WebhookURL (preserving existing stored URL when editing without replacing it).
	webhookURL := strings.TrimSpace(input.WebhookURL)
	if existingIdx >= 0 && existing.Provider == provider {
		existingPreview := MaskWebhookURL(existing.WebhookURL)
		if webhookURL == "" || (existingPreview != "" && webhookURL == existingPreview) {
			webhookURL = existing.WebhookURL
		}
	}

	// Resolve Secret (preserving existing secret unless ClearSecret or new value provided).
	secret := strings.TrimSpace(input.Secret)
	if input.ClearSecret {
		secret = ""
	} else if existingIdx >= 0 {
		existingPreview := MaskSecret(existing.Secret)
		if secret == "" || (existingPreview != "" && secret == existingPreview) {
			secret = existing.Secret
		}
	}

	chatID := strings.TrimSpace(input.ChatID)
	if chatID == "" && existingIdx >= 0 && existing.Provider == provider && provider != ProviderTelegram {
		chatID = existing.ChatID
	}

	// Resolve ExtraHeaders (preserving existing sensitive header values if client sends [REDACTED]).
	var headers map[string]string
	if provider == ProviderWebhook {
		headers = sanitizeHeaderMap(input.ExtraHeaders)
		if existingIdx >= 0 && len(headers) > 0 && len(existing.ExtraHeaders) > 0 {
			for k, v := range headers {
				if v == redaction.Placeholder {
					if oldVal, ok := existing.ExtraHeaders[k]; ok {
						headers[k] = oldVal
					}
				}
			}
		}
	}

	// Validate provider-specific required fields.
	switch provider {
	case ProviderFeishu, ProviderDingTalk, ProviderWeCom, ProviderDiscord, ProviderSlack, ProviderWebhook:
		if err := ValidateWebhookURL(webhookURL); err != nil {
			return PublicBotConfig{}, err
		}
	case ProviderTelegram:
		if secret == "" {
			return PublicBotConfig{}, errors.New("telegram bot token (secret) is required")
		}
		if chatID == "" {
			return PublicBotConfig{}, errors.New("telegram chat_id is required")
		}
		if webhookURL != "" {
			if err := ValidateWebhookURL(webhookURL); err != nil {
				return PublicBotConfig{}, fmt.Errorf("invalid telegram api base url: %w", err)
			}
		}
	case ProviderDesktop:
		webhookURL = ""
		secret = ""
		chatID = ""
		headers = nil
	}

	events := normalizeEvents(input.Events)

	bot := BotConfig{
		ID:           targetID,
		Name:         name,
		Provider:     provider,
		Enabled:      input.Enabled,
		WebhookURL:   webhookURL,
		Secret:       secret,
		ChatID:       chatID,
		Events:       events,
		ExtraHeaders: headers,
		UpdatedAt:    now,
	}

	prevBots := slices.Clone(s.cfg.Bots)
	if existingIdx >= 0 {
		bot.CreatedAt = existing.CreatedAt
		if bot.CreatedAt == "" {
			bot.CreatedAt = now
		}
		s.cfg.Bots[existingIdx] = bot
	} else {
		if bot.ID == "" {
			bot.ID = generateBotID()
		}
		bot.CreatedAt = now
		s.cfg.Bots = append(s.cfg.Bots, bot)
	}

	if err := s.persistLocked(); err != nil {
		s.cfg.Bots = prevBots
		return PublicBotConfig{}, err
	}
	return ToPublicBotConfig(bot), nil
}

// DeleteBot removes a bot by ID and persists atomically.
func (s *ConfigStore) DeleteBot(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("bot id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	idx := -1
	for i, b := range s.cfg.Bots {
		if b.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("bot %q not found", id)
	}

	prevBots := slices.Clone(s.cfg.Bots)
	s.cfg.Bots = append(s.cfg.Bots[:idx], s.cfg.Bots[idx+1:]...)
	if err := s.persistLocked(); err != nil {
		s.cfg.Bots = prevBots
		return err
	}
	return nil
}

// ValidateWebhookURL enforces strict http/https scheme, non-empty host,
// no embedded userinfo, and no control characters.
func ValidateWebhookURL(rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return errors.New("webhook URL is required")
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return errors.New("webhook URL must not contain control characters")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid webhook URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("webhook URL must use http:// or https:// (got %q)", u.Scheme)
	}
	if strings.TrimSpace(u.Host) == "" {
		return errors.New("webhook URL host is required")
	}
	if u.User != nil {
		return errors.New("webhook URL must not contain embedded userinfo credentials")
	}
	return nil
}

// ToPublicBotConfig converts a BotConfig into a secret-masked PublicBotConfig.
func ToPublicBotConfig(b BotConfig) PublicBotConfig {
	events := slices.Clone(b.Events)
	if events == nil {
		events = []string{}
	}
	return PublicBotConfig{
		ID:                b.ID,
		Name:              b.Name,
		Provider:          b.Provider,
		Enabled:           b.Enabled,
		HasWebhookURL:     strings.TrimSpace(b.WebhookURL) != "",
		WebhookURLPreview: MaskWebhookURL(b.WebhookURL),
		HasSecret:         strings.TrimSpace(b.Secret) != "",
		SecretPreview:     MaskSecret(b.Secret),
		ChatID:            b.ChatID,
		Events:            events,
		ExtraHeaders:      MaskHeaders(b.ExtraHeaders),
		CreatedAt:         b.CreatedAt,
		UpdatedAt:         b.UpdatedAt,
	}
}

func toPublicConfig(cfg Config) PublicConfig {
	bots := make([]PublicBotConfig, len(cfg.Bots))
	for i, b := range cfg.Bots {
		bots[i] = ToPublicBotConfig(b)
	}
	return PublicConfig{
		Enabled:             cfg.Enabled,
		DesktopEnabled:      cfg.DesktopEnabled,
		MaskLocalPaths:      cfg.MaskLocalPaths,
		SyncSwarmMilestones: cfg.SyncSwarmMilestones,
		Bots:                bots,
	}
}

// MaskSecret produces a non-reversible preview of a secret/token.
func MaskSecret(secret string) string {
	s := strings.TrimSpace(secret)
	if s == "" {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= 6 {
		return "••••"
	}
	if len(runes) <= 10 {
		return string(runes[:2]) + "••••" + string(runes[len(runes)-2:])
	}
	return string(runes[:3]) + "••••" + string(runes[len(runes)-3:])
}

// MaskWebhookURL redacts sensitive query tokens and opaque webhook path tokens
// so users can identify the configured endpoint without exposing credentials.
func MaskWebhookURL(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "••••"
	}
	// Scrub any userinfo just in case.
	u.User = nil

	// Mask opaque token-like segments in path (e.g., Feishu hook UUID, Discord webhook token, Slack /services/...).
	if u.Path != "" && u.Path != "/" {
		segs := strings.Split(u.Path, "/")
		for i, seg := range segs {
			if seg == "" {
				continue
			}
			prev := ""
			if i > 0 {
				prev = strings.ToLower(segs[i-1])
			}
			isSecretSegment := prev == "hook" || prev == "hooks" || prev == "services" ||
				(i >= 2 && strings.ToLower(segs[i-2]) == "webhooks") ||
				(i >= 2 && strings.ToLower(segs[i-2]) == "services") ||
				(i >= 3 && strings.ToLower(segs[i-3]) == "services") ||
				len(seg) >= 24
			if isSecretSegment {
				segs[i] = MaskSecret(seg)
			}
		}
		u.Path = strings.Join(segs, "/")
	}

	// Redact all query parameter values (access_token, key, token, secret, etc.).
	if u.RawQuery != "" {
		q := u.Query()
		parts := make([]string, 0, len(q))
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			parts = append(parts, url.QueryEscape(k)+"=••••")
		}
		u.RawQuery = strings.Join(parts, "&")
	}

	return u.String()
}

// MaskHeaders redacts sensitive HTTP header values for safe UI display.
func MaskHeaders(headers map[string]string) map[string]string {
	if len(headers) == 0 {
		return nil
	}
	out := make(map[string]string, len(headers))
	for k, v := range headers {
		if isSensitiveHeaderName(k) {
			out[k] = redaction.Placeholder
		} else {
			out[k] = v
		}
	}
	return out
}

func isSensitiveHeaderName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "authorization", "proxy-authorization", "cookie", "set-cookie":
		return true
	}
	for _, kw := range []string{"token", "secret", "key", "auth", "pass", "credential", "signature"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func defaultBotName(provider string) string {
	for _, p := range ListProviderPresets() {
		if p.Provider == provider {
			return p.Name
		}
	}
	return provider
}

func generateBotID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("bot-%d", time.Now().UnixNano())
	}
	return "bot-" + hex.EncodeToString(b[:])
}
