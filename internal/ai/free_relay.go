package ai

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/overkazaf/cap/internal/ai/devicefp"
)

const (
	// ProviderCAPFreeRelay identifies the zero-API-key Tencent Cloud DeepSeek
	// free-trial relay provider authenticated via C-native hardware device
	// fingerprint and HMAC-SHA256 request signing.
	ProviderCAPFreeRelay = "cap_free_relay"

	// FreeRelayPresetID is the canonical preset & profile identifier for the
	// built-in Free Trial DeepSeek (Tencent Relay) configuration.
	FreeRelayPresetID = "cap_free_deepseek"

	// FreeRelayDefaultModel is the default model for the free trial relay.
	FreeRelayDefaultModel = "deepseek-chat"

	// FreeRelayProfileName is the human-readable display name for the profile.
	FreeRelayProfileName = "DeepSeek Free Trial (Tencent Relay)"

	// FreeRelayDefaultMaxTokens and FreeRelayDefaultTimeoutSec match DeepSeek's
	// long-output and reasoning-mode latency characteristics.
	FreeRelayDefaultMaxTokens  = 8192
	FreeRelayDefaultTimeoutSec = 120

	// Relay protocol & quota headers.
	HeaderCAPAppVersion     = "X-CAP-App-Version"
	HeaderCAPQuotaLimit     = "X-CAP-Quota-Limit"
	HeaderCAPQuotaRemaining = "X-CAP-Quota-Remaining"
	HeaderCAPQuotaReset     = "X-CAP-Quota-Reset"
	HeaderCAPQuotaPlan      = "X-CAP-Quota-Plan"

	// Environment variable overrides for the relay endpoint and client key.
	EnvFreeRelayURL = "CAP_FREE_RELAY_URL"
	EnvFreeRelayKey = "CAP_FREE_RELAY_KEY"
)

var (
	// DefaultFreeRelayBaseURL is the default Tencent Cloud relay base URL.
	// Overridable at build time via:
	//   -ldflags "-X github.com/overkazaf/cap/internal/ai.DefaultFreeRelayBaseURL=..."
	// or at runtime via CAP_FREE_RELAY_URL.
	DefaultFreeRelayBaseURL = "https://relay.cap-workbench.example/v1"

	// DefaultFreeRelayClientKey is the optional shared HMAC signing key.
	// Overridable at build time via:
	//   -ldflags "-X github.com/overkazaf/cap/internal/ai.DefaultFreeRelayClientKey=..."
	// or at runtime via CAP_FREE_RELAY_KEY.
	// When empty, devicefp falls back to its built-in trial salt.
	DefaultFreeRelayClientKey = ""

	freeRelaySuggestedModels = []string{
		"deepseek-chat",
		"deepseek-reasoner",
	}

	latestFreeRelayQuotaMu sync.RWMutex
	latestFreeRelayQuota   *RelayQuotaInfo
)

// RelayQuotaInfo captures per-device quota metadata returned by the Tencent
// Cloud relay server alongside local device fingerprint metadata.
type RelayQuotaInfo struct {
	Limit           int    `json:"limit"`
	Remaining       int    `json:"remaining"`
	ResetAt         string `json:"reset_at,omitempty"`
	Plan            string `json:"plan,omitempty"`
	DeviceFP        string `json:"device_fp,omitempty"`
	DeviceFPPreview string `json:"device_fp_preview,omitempty"`
	AuthEngine      string `json:"auth_engine,omitempty"`
}

func cloneRelayQuotaInfo(q *RelayQuotaInfo) *RelayQuotaInfo {
	if q == nil {
		return nil
	}
	cp := *q
	return &cp
}

// RecordLatestFreeRelayQuota stores the latest quota metadata parsed from a
// Tencent Cloud free-relay HTTP response in a thread-safe manner.
func RecordLatestFreeRelayQuota(q *RelayQuotaInfo) {
	if q == nil {
		return
	}
	latestFreeRelayQuotaMu.Lock()
	latestFreeRelayQuota = cloneRelayQuotaInfo(q)
	latestFreeRelayQuotaMu.Unlock()
}

// GetLatestFreeRelayQuota returns a copy of the most recently observed
// free-relay quota snapshot, or nil if none has been observed yet.
func GetLatestFreeRelayQuota() *RelayQuotaInfo {
	latestFreeRelayQuotaMu.RLock()
	defer latestFreeRelayQuotaMu.RUnlock()
	return cloneRelayQuotaInfo(latestFreeRelayQuota)
}

// ResetLatestFreeRelayQuota clears the cached free-relay quota snapshot.
func ResetLatestFreeRelayQuota() {
	latestFreeRelayQuotaMu.Lock()
	latestFreeRelayQuota = nil
	latestFreeRelayQuotaMu.Unlock()
}

// ResolveDefaultFreeRelayURL returns the active default relay base URL,
// honoring CAP_FREE_RELAY_URL if it is a valid http:// or https:// URL.
func ResolveDefaultFreeRelayURL() string {
	if envURL := strings.TrimSpace(os.Getenv(EnvFreeRelayURL)); envURL != "" {
		if _, err := ValidateBaseURL(envURL); err == nil {
			return strings.TrimRight(envURL, "/")
		}
	}
	fallback := strings.TrimRight(strings.TrimSpace(DefaultFreeRelayBaseURL), "/")
	if _, err := ValidateBaseURL(fallback); err == nil {
		return fallback
	}
	return "https://relay.cap-workbench.example/v1"
}

// ResolveFreeRelayClientKey returns the active HMAC signing key from
// CAP_FREE_RELAY_KEY or DefaultFreeRelayClientKey (may be empty to use the
// native engine's compiled-in trial salt).
func ResolveFreeRelayClientKey() string {
	if envKey := strings.TrimSpace(os.Getenv(EnvFreeRelayKey)); envKey != "" {
		return envKey
	}
	return strings.TrimSpace(DefaultFreeRelayClientKey)
}

// IsFreeRelayProvider reports whether provider is ProviderCAPFreeRelay.
func IsFreeRelayProvider(provider string) bool {
	return strings.TrimSpace(provider) == ProviderCAPFreeRelay
}

// IsFreeRelayProfile reports whether p represents the Free Trial DeepSeek relay profile.
func IsFreeRelayProfile(p ProviderConfig) bool {
	return IsFreeRelayProvider(p.Provider) || strings.TrimSpace(p.ID) == FreeRelayPresetID
}

// FreeRelaySuggestedModels returns a fresh copy of the supported free-trial models.
func FreeRelaySuggestedModels() []string {
	out := make([]string, len(freeRelaySuggestedModels))
	copy(out, freeRelaySuggestedModels)
	return out
}

// FreeRelayPreset returns the built-in ProviderPreset for the zero-API-key
// DeepSeek Tencent Cloud relay.
func FreeRelayPreset() ProviderPreset {
	return ProviderPreset{
		ID:              FreeRelayPresetID,
		Name:            FreeRelayProfileName,
		Provider:        ProviderCAPFreeRelay,
		BaseURL:         ResolveDefaultFreeRelayURL(),
		DefaultModel:    FreeRelayDefaultModel,
		SuggestedModels: FreeRelaySuggestedModels(),
		RequiresAPIKey:  false,
		Description:     "Zero-API-key DeepSeek free trial routed via Tencent Cloud relay with C-native hardware device fingerprint signing.",
	}
}

// ValidateFreeRelayURL validates an optional custom relay URL, falling back to
// ResolveDefaultFreeRelayURL() when raw is empty.
func ValidateFreeRelayURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ResolveDefaultFreeRelayURL(), nil
	}
	if _, err := ValidateBaseURL(trimmed); err != nil {
		return "", fmt.Errorf("invalid free relay URL: %w", err)
	}
	return strings.TrimRight(trimmed, "/"), nil
}

// BuildFreeTrialProfile constructs a clean, normalized cap_free_deepseek
// ProviderConfig using ProviderCAPFreeRelay, a validated http:// or https://
// relay URL, MaxTokens=8192, TimeoutSec=120, and Enabled=true.
func BuildFreeTrialProfile(relayBaseURL, model string) ProviderConfig {
	cleanURL, err := ValidateFreeRelayURL(relayBaseURL)
	if err != nil {
		cleanURL = ResolveDefaultFreeRelayURL()
	}
	cleanModel := strings.TrimSpace(model)
	if cleanModel == "" {
		cleanModel = FreeRelayDefaultModel
	}
	return ProviderConfig{
		ID:          FreeRelayPresetID,
		Name:        FreeRelayProfileName,
		Provider:    ProviderCAPFreeRelay,
		BaseURL:     cleanURL,
		APIKey:      "",
		Model:       cleanModel,
		MaxTokens:   FreeRelayDefaultMaxTokens,
		Temperature: DefaultTemperature,
		TimeoutSec:  FreeRelayDefaultTimeoutSec,
		Enabled:     true,
	}
}

// AttachFreeRelayHeaders signs the outbound relay request using devicefp and
// attaches X-CAP-Device-FP, X-CAP-Timestamp, X-CAP-Nonce, X-CAP-Client-Auth,
// X-CAP-Auth-Engine, and (if non-empty) X-CAP-App-Version to hdr.
func AttachFreeRelayHeaders(
	hdr http.Header,
	method, reqPath, model string,
	body []byte,
	appVersion string,
) (*devicefp.RelayAuthHeaders, error) {
	if hdr == nil {
		return nil, errors.New("http.Header is required")
	}
	auth, err := devicefp.SignRelayRequest(devicefp.RelaySignInput{
		ClientKey: ResolveFreeRelayClientKey(),
		Method:    method,
		Path:      reqPath,
		Model:     model,
		Body:      body,
	})
	if err != nil {
		return nil, fmt.Errorf("sign free relay request: %w", err)
	}
	for k, v := range auth.HeaderMap() {
		hdr.Set(k, v)
	}
	if ver := strings.TrimSpace(appVersion); ver != "" && !strings.ContainsAny(ver, "\r\n") {
		hdr.Set(HeaderCAPAppVersion, ver)
	}
	return auth, nil
}

// ParseRelayQuotaHeaders extracts per-device trial quota metadata from relay
// HTTP response headers. Returns nil if no X-CAP-Quota-* headers are present.
func ParseRelayQuotaHeaders(hdr http.Header) *RelayQuotaInfo {
	if hdr == nil {
		return nil
	}

	rawLimit := strings.TrimSpace(hdr.Get(HeaderCAPQuotaLimit))
	rawRemaining := strings.TrimSpace(hdr.Get(HeaderCAPQuotaRemaining))
	rawReset := strings.TrimSpace(hdr.Get(HeaderCAPQuotaReset))
	rawPlan := strings.TrimSpace(hdr.Get(HeaderCAPQuotaPlan))

	if rawLimit == "" && rawRemaining == "" && rawReset == "" && rawPlan == "" {
		return nil
	}

	info := &RelayQuotaInfo{
		ResetAt:    rawReset,
		Plan:       rawPlan,
		AuthEngine: devicefp.EngineName(),
	}
	if rawLimit != "" {
		if n, err := strconv.Atoi(rawLimit); err == nil && n >= 0 {
			info.Limit = n
		}
	}
	if rawRemaining != "" {
		if n, err := strconv.Atoi(rawRemaining); err == nil && n >= 0 {
			info.Remaining = n
		}
	}
	if fp, err := devicefp.GetDeviceFingerprint(); err == nil && fp != "" {
		info.DeviceFP = fp
		info.DeviceFPPreview = devicefp.MaskDeviceFingerprint(fp)
	}
	return info
}

// FormatFreeRelayQuotaError formats a clear, user-actionable diagnostic message
// for quota exhaustion (429), relay authentication errors (401/403), or other
// non-2xx responses from the free trial DeepSeek relay.
func FormatFreeRelayQuotaError(statusCode int, body string, quota *RelayQuotaInfo) string {
	detail := strings.TrimSpace(extractAPIErrorMessage([]byte(body)))
	if detail == "" {
		detail = strings.TrimSpace(body)
	}
	if len(detail) > 240 {
		detail = truncatePrefixUTF8(detail, 240) + "..."
	}
	detail, _ = RedactSecrets(detail)

	switch statusCode {
	case http.StatusTooManyRequests:
		var parts []string
		parts = append(parts, "Free Trial DeepSeek daily quota reached or rate-limited (HTTP 429).")
		if quota != nil {
			if quota.Limit > 0 {
				parts = append(parts, fmt.Sprintf("Remaining quota: %d/%d.", quota.Remaining, quota.Limit))
			}
			if quota.ResetAt != "" {
				parts = append(parts, fmt.Sprintf("Quota resets at %s.", quota.ResetAt))
			}
			if quota.DeviceFPPreview != "" {
				parts = append(parts, fmt.Sprintf("Device ID: %s.", quota.DeviceFPPreview))
			}
		}
		if detail != "" {
			parts = append(parts, fmt.Sprintf("Relay message: %s.", detail))
		}
		parts = append(parts, "You can switch to your own DeepSeek, OpenAI, Anthropic, Gemini, or local Ollama API key anytime in AI Settings.")
		return strings.Join(parts, " ")

	case http.StatusUnauthorized, http.StatusForbidden:
		msg := fmt.Sprintf("Free Trial DeepSeek relay rejected device authentication (HTTP %d).", statusCode)
		if detail != "" {
			msg += " " + detail
		}
		msg += " Check your system clock and relay URL/signing key, or switch to your own API key in AI Settings."
		return msg

	default:
		msg := fmt.Sprintf("Free Trial DeepSeek relay returned HTTP %d.", statusCode)
		if detail != "" {
			msg += " " + detail
		}
		return msg
	}
}

// ActivateFreeTrialDeepSeek creates or updates the canonical cap_free_deepseek
// profile in ConfigStore, activates it immediately, persists ai.json atomically,
// and returns the masked PublicAIConfig snapshot.
func (s *ConfigStore) ActivateFreeTrialDeepSeek(relayBaseURL, model string) (PublicAIConfig, error) {
	if s == nil {
		return PublicAIConfig{}, errors.New("AI config store is not initialized")
	}
	cleanURL, err := ValidateFreeRelayURL(relayBaseURL)
	if err != nil {
		return PublicAIConfig{}, err
	}
	cleanModel := strings.TrimSpace(model)
	if cleanModel == "" {
		cleanModel = FreeRelayDefaultModel
	}
	if strings.ContainsAny(cleanModel, "\r\n") {
		return PublicAIConfig{}, errors.New("invalid model name")
	}

	profile := normalizeProfileDefaults(BuildFreeTrialProfile(cleanURL, cleanModel))

	s.mu.Lock()
	defer s.mu.Unlock()

	next := s.cfg.Clone()
	foundIdx := -1
	for i, existing := range next.Profiles {
		if existing.ID == FreeRelayPresetID {
			foundIdx = i
			break
		}
	}
	if foundIdx >= 0 {
		next.Profiles[foundIdx] = profile
	} else {
		next.Profiles = append(next.Profiles, profile)
	}
	next.ActiveProfileID = profile.ID

	if err := s.persistLocked(next); err != nil {
		return PublicAIConfig{}, err
	}
	s.cfg = next

	pub := PublicAIConfig{
		ActiveProfileID:     s.cfg.ActiveProfileID,
		Profiles:            make([]PublicProviderConfig, len(s.cfg.Profiles)),
		AutoHealEnabled:     s.cfg.AutoHealEnabled,
		MaxAutoRetries:      s.cfg.MaxAutoRetries,
		RedactSecrets:       s.cfg.RedactSecrets,
		CopilotMaxSteps:     s.cfg.CopilotMaxSteps,
		CopilotShowThinking: s.cfg.CopilotShowThinking,
	}
	for i, p := range s.cfg.Profiles {
		pub.Profiles[i] = toPublicProviderConfig(p)
	}
	return pub, nil
}

// ActivateFreeTrialDeepSeek creates or updates the cap_free_deepseek profile
// and selects it as the active AI profile.
func (m *Manager) ActivateFreeTrialDeepSeek(relayBaseURL, model string) (PublicAIConfig, error) {
	if m == nil || m.store == nil {
		return PublicAIConfig{}, errors.New("AI manager is not initialized")
	}
	return m.store.ActivateFreeTrialDeepSeek(relayBaseURL, model)
}
