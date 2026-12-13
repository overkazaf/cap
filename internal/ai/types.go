// Package ai implements cap's multi-model AI provider client, encrypted-at-rest
// permission-hardened configuration store, secret redaction & local deterministic
// pre-diagnosis, unified diffing, patch validation, and self-healing auto-fix loop.
package ai

import (
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"strings"
)

const (
	// Supported AI provider protocols.
	ProviderOpenAICompat = "openai_compat"
	ProviderAnthropic    = "anthropic"
	ProviderGemini       = "gemini"
	ProviderOllama       = "ollama"

	// Diagnostic scopes matching cap workspaces and reverse-engineering engines.
	ScopeUnidbg    = "unidbg"
	ScopeQiling    = "qiling"
	ScopeAngr      = "angr"
	ScopeFrida     = "frida"
	ScopePlugin    = "plugin"
	ScopeSigner    = "signer"
	ScopeToolchain = "toolchain"
	ScopeRecon     = "recon"
	ScopeGeneral   = "general"

	// FixKind classifications returned by diagnosis.
	FixKindCodePatch       = "code_patch"
	FixKindConfigFix       = "config_fix"
	FixKindCommandHint     = "command_hint"
	FixKindExplanationOnly = "explanation_only"

	// Auto-heal stop reasons.
	StopReasonHealed           = "healed"
	StopReasonAlreadyOK        = "already_ok"
	StopReasonRepeatedError    = "repeated_error"
	StopReasonValidationFailed = "validation_failed"
	StopReasonNonPatchFix      = "non_patch_fix"
	StopReasonUnchangedCode    = "unchanged_code"
	StopReasonMaxRetries       = "max_retries"
	StopReasonCancelled        = "cancelled"
	StopReasonDiagnoseError    = "diagnose_error"

	// Auto-heal event phases.
	PhaseRunning    = "running"
	PhaseDiagnosing = "diagnosing"
	PhaseValidating = "validating"
	PhasePatching   = "patching"
	PhaseHealed     = "healed"
	PhaseStopped    = "stopped"

	// Configuration defaults and bounds.
	DefaultMaxAutoRetries = 3
	MinAutoRetries        = 1
	MaxAutoRetriesLimit   = 5
	DefaultMaxTokens      = 4096
	MaxTokensLimit        = 131072
	DefaultTemperature    = 0.1
	DefaultTimeoutSec     = 90
	MinTimeoutSec         = 5
	MaxTimeoutSec         = 600

	// Copilot multi-turn loop bounds.
	CopilotMaxStepsUnlimited = -1
	CopilotDefaultMaxSteps   = 16
	CopilotMinFiniteSteps    = 1
	CopilotMaxFiniteSteps    = 200

	// Multimodal screenshot/image attachment limits.
	MaxImageAttachments       = 6
	MaxImageAttachmentBytes   = 4 * 1024 * 1024  // 4 MiB decoded per image
	MaxImageTotalDecodedBytes = 12 * 1024 * 1024 // 12 MiB decoded total per request
)

// ImageAttachment carries an inline visual screenshot or reference image
// attached to a multimodal prompt (One-Shot / Swarm kickoff).
// DataBase64 stores raw base64 bytes (without data: URI prefix after
// sanitization) and must be stripped via StripImageBase64 before persisting
// session JSON or logs to disk.
type ImageAttachment struct {
	ID         string `json:"id,omitempty"`
	Name       string `json:"name,omitempty"`
	MimeType   string `json:"mime_type"`
	DataBase64 string `json:"data_base64,omitempty"`
	Path       string `json:"path,omitempty"`
	Width      int    `json:"width,omitempty"`
	Height     int    `json:"height,omitempty"`
	SizeBytes  int64  `json:"size_bytes,omitempty"`
	Note       string `json:"note,omitempty"`
}

// Message represents a single chat turn sent to an AI provider, with optional
// multimodal image attachments. When Images is empty, providers serialize
// Content as a plain string for 100% backward compatibility.
type Message struct {
	Role    string            `json:"role"`
	Content string            `json:"content"`
	Images  []ImageAttachment `json:"images,omitempty"`
}

// ProviderConfig holds the persisted configuration for one AI model profile.
// Raw APIKey is only stored locally in <capDir>/ai.json (0600) and is never
// returned in PublicProviderConfig snapshots.
type ProviderConfig struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Provider     string            `json:"provider"`
	BaseURL      string            `json:"base_url"`
	APIKey       string            `json:"api_key,omitempty"`
	ClearAPIKey  bool              `json:"clear_api_key,omitempty"`
	Model        string            `json:"model"`
	MaxTokens    int               `json:"max_tokens,omitempty"`
	Temperature  float64           `json:"temperature"`
	TimeoutSec   int               `json:"timeout_sec,omitempty"`
	ExtraHeaders map[string]string `json:"extra_headers,omitempty"`
	Enabled      bool              `json:"enabled"`
}

// Clone returns a deep copy of the ProviderConfig.
func (p ProviderConfig) Clone() ProviderConfig {
	cp := p
	if p.ExtraHeaders != nil {
		cp.ExtraHeaders = make(map[string]string, len(p.ExtraHeaders))
		maps.Copy(cp.ExtraHeaders, p.ExtraHeaders)
	}
	return cp
}

// PublicProviderConfig is the safe external representation of a ProviderConfig.
// It intentionally omits raw APIKey and exposes only HasAPIKey and APIKeyPreview.
type PublicProviderConfig struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Provider      string            `json:"provider"`
	BaseURL       string            `json:"base_url"`
	APIKeyPreview string            `json:"api_key_preview"`
	HasAPIKey     bool              `json:"has_api_key"`
	Model         string            `json:"model"`
	MaxTokens     int               `json:"max_tokens"`
	Temperature   float64           `json:"temperature"`
	TimeoutSec    int               `json:"timeout_sec"`
	ExtraHeaders  map[string]string `json:"extra_headers,omitempty"`
	Enabled       bool              `json:"enabled"`
}

// AIConfig is the persisted AI configuration stored in <capDir>/ai.json.
type AIConfig struct {
	ActiveProfileID     string           `json:"active_profile_id"`
	Profiles            []ProviderConfig `json:"profiles"`
	AutoHealEnabled     bool             `json:"auto_heal_enabled"`
	MaxAutoRetries      int              `json:"max_auto_retries"`
	RedactSecrets       bool             `json:"redact_secrets"`
	CopilotMaxSteps     int              `json:"copilot_max_steps"`
	CopilotShowThinking bool             `json:"copilot_show_thinking"`
}

// Clone returns a deep copy of AIConfig.
func (c AIConfig) Clone() AIConfig {
	cp := c
	cp.Profiles = make([]ProviderConfig, len(c.Profiles))
	for i, p := range c.Profiles {
		cp.Profiles[i] = p.Clone()
	}
	return cp
}

// PublicAIConfig is the safe snapshot of AIConfig with all API keys masked.
type PublicAIConfig struct {
	ActiveProfileID     string                 `json:"active_profile_id"`
	Profiles            []PublicProviderConfig `json:"profiles"`
	AutoHealEnabled     bool                   `json:"auto_heal_enabled"`
	MaxAutoRetries      int                    `json:"max_auto_retries"`
	RedactSecrets       bool                   `json:"redact_secrets"`
	CopilotMaxSteps     int                    `json:"copilot_max_steps"`
	CopilotShowThinking bool                   `json:"copilot_show_thinking"`
}

// AISettingsUpdate applies partial updates to top-level AI behavior settings.
type AISettingsUpdate struct {
	AutoHealEnabled     *bool `json:"auto_heal_enabled,omitempty"`
	MaxAutoRetries      *int  `json:"max_auto_retries,omitempty"`
	RedactSecrets       *bool `json:"redact_secrets,omitempty"`
	CopilotMaxSteps     *int  `json:"copilot_max_steps,omitempty"`
	CopilotShowThinking *bool `json:"copilot_show_thinking,omitempty"`
}

// ClampCopilotMaxSteps normalizes a Copilot max-steps budget:
// -1 means unlimited continuous execution; 0 or invalid non-positive values
// normalize to CopilotDefaultMaxSteps (16); finite values are clamped to [1, 200].
func ClampCopilotMaxSteps(v int) int {
	if v == CopilotMaxStepsUnlimited {
		return CopilotMaxStepsUnlimited
	}
	if v <= 0 {
		return CopilotDefaultMaxSteps
	}
	if v < CopilotMinFiniteSteps {
		return CopilotMinFiniteSteps
	}
	if v > CopilotMaxFiniteSteps {
		return CopilotMaxFiniteSteps
	}
	return v
}

// ProviderPreset describes a ready-to-use model provider template for UI/CLI setup.
type ProviderPreset struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Provider        string   `json:"provider"`
	BaseURL         string   `json:"base_url"`
	DefaultModel    string   `json:"default_model"`
	SuggestedModels []string `json:"suggested_models"`
	RequiresAPIKey  bool     `json:"requires_api_key"`
	Description     string   `json:"description"`
}

// ListProviderPresets returns built-in presets for major cloud and local LLM providers.
func ListProviderPresets() []ProviderPreset {
	return []ProviderPreset{
		FreeRelayPreset(),
		{
			ID:              "openai",
			Name:            "OpenAI",
			Provider:        ProviderOpenAICompat,
			BaseURL:         "https://api.openai.com/v1",
			DefaultModel:    "gpt-4.1",
			SuggestedModels: []string{"gpt-4.1", "gpt-4o", "o3-mini"},
			RequiresAPIKey:  true,
			Description:     "OpenAI Chat Completions API (also compatible with OpenAI-style gateways).",
		},
		{
			ID:              "deepseek",
			Name:            "DeepSeek",
			Provider:        ProviderOpenAICompat,
			BaseURL:         "https://api.deepseek.com/v1",
			DefaultModel:    "deepseek-chat",
			SuggestedModels: []string{"deepseek-chat", "deepseek-reasoner", "deepseek-v4-flash"},
			RequiresAPIKey:  true,
			Description:     "DeepSeek API via OpenAI-compatible Chat Completions protocol.",
		},
		{
			ID:              "anthropic",
			Name:            "Anthropic Claude",
			Provider:        ProviderAnthropic,
			BaseURL:         "https://api.anthropic.com",
			DefaultModel:    "claude-sonnet-4-20250514",
			SuggestedModels: []string{"claude-sonnet-4-20250514", "claude-3-7-sonnet-latest", "claude-3-5-haiku-latest"},
			RequiresAPIKey:  true,
			Description:     "Anthropic Messages API using x-api-key header authentication.",
		},
		{
			ID:              "gemini",
			Name:            "Google Gemini",
			Provider:        ProviderGemini,
			BaseURL:         "https://generativelanguage.googleapis.com",
			DefaultModel:    "gemini-2.5-pro",
			SuggestedModels: []string{"gemini-2.5-pro", "gemini-2.5-flash"},
			RequiresAPIKey:  true,
			Description:     "Google Gemini generateContent API using x-goog-api-key header authentication.",
		},
		{
			ID:              "qwen",
			Name:            "Qwen / DashScope",
			Provider:        ProviderOpenAICompat,
			BaseURL:         "https://dashscope.aliyuncs.com/compatible-mode/v1",
			DefaultModel:    "qwen-plus",
			SuggestedModels: []string{"qwen-plus", "qwen-max", "qwen-coder-plus"},
			RequiresAPIKey:  true,
			Description:     "Alibaba Cloud DashScope OpenAI-compatible endpoint for Qwen models.",
		},
		{
			ID:              "glm",
			Name:            "Zhipu GLM",
			Provider:        ProviderOpenAICompat,
			BaseURL:         "https://open.bigmodel.cn/api/paas/v4",
			DefaultModel:    "glm-5.3-flash",
			SuggestedModels: []string{"glm-5.3-flash", "glm-5.3", "glm-4-flash", "glm-4-plus"},
			RequiresAPIKey:  true,
			Description:     "Zhipu AI BigModel OpenAI-compatible endpoint for GLM models.",
		},
		{
			ID:              "ollama",
			Name:            "Local Ollama",
			Provider:        ProviderOllama,
			BaseURL:         "http://127.0.0.1:11434",
			DefaultModel:    "qwen2.5-coder:14b",
			SuggestedModels: []string{"qwen2.5-coder:14b", "deepseek-r1:14b", "llama3.1:8b"},
			RequiresAPIKey:  false,
			Description:     "Local Ollama server (/api/chat) for offline/private diagnosis.",
		},
	}
}

// HealAttemptSummary carries compact history from earlier repair iterations so
// the model avoids repeating failed patches.
type HealAttemptSummary struct {
	Attempt          int    `json:"attempt"`
	ErrorFingerprint string `json:"error_fingerprint,omitempty"`
	ErrorExcerpt     string `json:"error_excerpt"`
	RootCause        string `json:"root_cause,omitempty"`
	FixKind          string `json:"fix_kind,omitempty"`
	Outcome          string `json:"outcome"`
	UnifiedDiff      string `json:"unified_diff,omitempty"`
}

// DiagnoseRequest describes a failure context submitted for AI diagnosis and fix synthesis.
type DiagnoseRequest struct {
	Scope            string               `json:"scope"`
	Code             string               `json:"code,omitempty"`
	Language         string               `json:"language,omitempty"`
	ErrorText        string               `json:"error_text,omitempty"`
	Logs             string               `json:"logs,omitempty"`
	Metadata         map[string]string    `json:"metadata,omitempty"`
	PreviousAttempts []HealAttemptSummary `json:"previous_attempts,omitempty"`
	Locale           string               `json:"locale,omitempty"`
	ProfileID        string               `json:"profile_id,omitempty"`
}

// PatchValidation holds syntax and safety validation results for a proposed code patch.
type PatchValidation struct {
	Passed    bool     `json:"passed"`
	Validator string   `json:"validator"`
	Issues    []string `json:"issues,omitempty"`
	Warnings  []string `json:"warnings,omitempty"`
}

// DiagnoseResult holds the structured output of one AI diagnosis call.
type DiagnoseResult struct {
	RootCause        string            `json:"root_cause"`
	ErrorCategory    string            `json:"error_category"`
	Confidence       float64           `json:"confidence"`
	FixKind          string            `json:"fix_kind"`
	Explanation      string            `json:"explanation"`
	Thinking         string            `json:"thinking,omitempty"`
	PatchedCode      string            `json:"patched_code,omitempty"`
	UnifiedDiff      string            `json:"unified_diff,omitempty"`
	ConfigChanges    map[string]string `json:"config_changes,omitempty"`
	CommandHints     []string          `json:"command_hints,omitempty"`
	VerifyHint       string            `json:"verify_hint,omitempty"`
	Validation       *PatchValidation  `json:"validation,omitempty"`
	PreDiagnosis     string            `json:"pre_diagnosis,omitempty"`
	RedactedCount    int               `json:"redacted_count"`
	ProviderUsed     string            `json:"provider_used"`
	ModelUsed        string            `json:"model_used"`
	ElapsedMs        int64             `json:"elapsed_ms"`
	PromptTokens     int               `json:"prompt_tokens,omitempty"`
	CompletionTokens int               `json:"completion_tokens,omitempty"`
}

// AutoHealEvent reports real-time progress during RunAutoHealLoop.
type AutoHealEvent struct {
	Attempt    int             `json:"attempt"`
	MaxRetries int             `json:"max_retries"`
	Phase      string          `json:"phase"`
	Message    string          `json:"message"`
	ExitCode   int             `json:"exit_code"`
	Diagnosis  *DiagnoseResult `json:"diagnosis,omitempty"`
	Timestamp  string          `json:"timestamp"`
}

// AutoHealAttempt records one execution/repair cycle in RunAutoHealLoop.
type AutoHealAttempt struct {
	Attempt          int             `json:"attempt"`
	ExitCode         int             `json:"exit_code"`
	Logs             string          `json:"logs"`
	ErrorFingerprint string          `json:"error_fingerprint,omitempty"`
	Diagnosis        *DiagnoseResult `json:"diagnosis,omitempty"`
	AppliedPatch     bool            `json:"applied_patch"`
	Outcome          string          `json:"outcome"`
	ElapsedMs        int64           `json:"elapsed_ms"`
}

// AutoHealRunResult summarizes the final state of a self-healing loop execution.
type AutoHealRunResult struct {
	Healed         bool              `json:"healed"`
	StopReason     string            `json:"stop_reason"`
	FinalCode      string            `json:"final_code"`
	FinalExitCode  int               `json:"final_exit_code"`
	FinalLogs      string            `json:"final_logs"`
	Attempts       []AutoHealAttempt `json:"attempts"`
	TotalElapsedMs int64             `json:"total_elapsed_ms"`
}

// TestConnectionResult reports the outcome of probing an AI provider profile.
type TestConnectionResult struct {
	OK               bool   `json:"ok"`
	Provider         string `json:"provider"`
	Model            string `json:"model"`
	Reply            string `json:"reply,omitempty"`
	Error            string `json:"error,omitempty"`
	LatencyMs        int64  `json:"latency_ms"`
	PromptTokens     int    `json:"prompt_tokens,omitempty"`
	CompletionTokens int    `json:"completion_tokens,omitempty"`
}

// IsValidProvider reports whether p is one of the supported provider identifiers.
func IsValidProvider(p string) bool {
	switch strings.TrimSpace(p) {
	case ProviderOpenAICompat, ProviderCAPFreeRelay, ProviderAnthropic, ProviderGemini, ProviderOllama:
		return true
	default:
		return false
	}
}

// NormalizeScope maps arbitrary scope input to a canonical cap AI scope.
func NormalizeScope(scope string) string {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case ScopeUnidbg:
		return ScopeUnidbg
	case ScopeQiling:
		return ScopeQiling
	case ScopeAngr:
		return ScopeAngr
	case ScopeFrida:
		return ScopeFrida
	case ScopePlugin:
		return ScopePlugin
	case ScopeSigner:
		return ScopeSigner
	case ScopeToolchain:
		return ScopeToolchain
	case ScopeRecon:
		return ScopeRecon
	default:
		return ScopeGeneral
	}
}

// NormalizeLocale returns "zh-CN" for Chinese locales and "en" otherwise.
func NormalizeLocale(locale string) string {
	low := strings.ToLower(strings.TrimSpace(locale))
	if strings.HasPrefix(low, "zh") {
		return "zh-CN"
	}
	return "en"
}

// MaskAPIKey returns a masked preview that never exposes a usable raw API key.
func MaskAPIKey(key string) string {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return ""
	}
	runes := []rune(trimmed)
	if len(runes) <= 4 {
		return "••••"
	}
	if len(runes) <= 8 {
		return string(runes[:2]) + "••••"
	}
	return string(runes[:4]) + "••••" + string(runes[len(runes)-4:])
}

// IsMaskedAPIKey reports whether s looks like a masked placeholder rather than a fresh key.
func IsMaskedAPIKey(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return false
	}
	if strings.Contains(trimmed, "••••") || strings.Contains(trimmed, "****") {
		return true
	}
	return trimmed == "[REDACTED]"
}

func isAllowedImageMime(mimeType string) bool {
	switch mimeType {
	case "image/png", "image/jpeg", "image/webp", "image/gif":
		return true
	default:
		return false
	}
}

func imageExtForMime(mimeType string) string {
	switch mimeType {
	case "image/png":
		return "png"
	case "image/jpeg":
		return "jpg"
	case "image/webp":
		return "webp"
	case "image/gif":
		return "gif"
	default:
		return "img"
	}
}

func sanitizeImageMetaString(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	count := 0
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			if r == '\n' || r == '\r' || r == '\t' {
				r = ' '
			} else {
				continue
			}
		}
		if maxRunes > 0 && count >= maxRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}

// SanitizeImageAttachments validates and normalizes up to MaxImageAttachments (6)
// multimodal image attachments. It strips optional `data:<mime>;base64,` prefixes,
// enforces the allowed MIME allowlist (image/png, image/jpeg, image/webp, image/gif),
// verifies valid base64 encoding, and enforces per-image (4 MiB) and total (12 MiB)
// decoded size caps.
func SanitizeImageAttachments(imgs []ImageAttachment) ([]ImageAttachment, error) {
	if len(imgs) == 0 {
		return nil, nil
	}
	if len(imgs) > MaxImageAttachments {
		return nil, fmt.Errorf("too many image attachments: %d (max %d)", len(imgs), MaxImageAttachments)
	}

	maxEncodedLen := base64.StdEncoding.EncodedLen(MaxImageAttachmentBytes)
	out := make([]ImageAttachment, 0, len(imgs))
	var totalDecoded int64

	for i, raw := range imgs {
		mimeType := strings.ToLower(strings.TrimSpace(raw.MimeType))
		if semi := strings.IndexByte(mimeType, ';'); semi >= 0 {
			mimeType = strings.TrimSpace(mimeType[:semi])
		}

		b64 := strings.TrimSpace(raw.DataBase64)
		if strings.HasPrefix(strings.ToLower(b64), "data:") {
			comma := strings.IndexByte(b64, ',')
			if comma < 0 {
				return nil, fmt.Errorf("image attachment #%d has malformed data URI", i+1)
			}
			header := strings.TrimSpace(b64[len("data:"):comma])
			if !strings.HasSuffix(strings.ToLower(header), ";base64") {
				return nil, fmt.Errorf("image attachment #%d data URI must be base64 encoded", i+1)
			}
			dataMime := strings.ToLower(strings.TrimSpace(header[:len(header)-len(";base64")]))
			if semi := strings.IndexByte(dataMime, ';'); semi >= 0 {
				dataMime = strings.TrimSpace(dataMime[:semi])
			}
			if dataMime == "" || !isAllowedImageMime(dataMime) {
				return nil, fmt.Errorf("image attachment #%d has unsupported MIME type %q (allowed: image/png, image/jpeg, image/webp, image/gif)", i+1, dataMime)
			}
			if mimeType == "" {
				mimeType = dataMime
			} else if mimeType != dataMime {
				return nil, fmt.Errorf("image attachment #%d MIME type mismatch: %q vs data URI %q", i+1, mimeType, dataMime)
			}
			b64 = b64[comma+1:]
		}

		if !isAllowedImageMime(mimeType) {
			return nil, fmt.Errorf("image attachment #%d has unsupported MIME type %q (allowed: image/png, image/jpeg, image/webp, image/gif)", i+1, mimeType)
		}

		// Strip ASCII whitespace inside base64 payloads cleanly.
		if strings.ContainsAny(b64, " \t\r\n") {
			var compact strings.Builder
			compact.Grow(len(b64))
			for j := 0; j < len(b64); j++ {
				switch b64[j] {
				case ' ', '\t', '\r', '\n':
					continue
				default:
					compact.WriteByte(b64[j])
				}
			}
			b64 = compact.String()
		}
		if b64 == "" {
			return nil, fmt.Errorf("image attachment #%d: %w", i+1, errors.New("data_base64 is required"))
		}
		if len(b64) > maxEncodedLen+16 {
			return nil, fmt.Errorf("image attachment #%d exceeds maximum size of %d bytes (4 MiB)", i+1, MaxImageAttachmentBytes)
		}

		decoded, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(b64)
		}
		if err != nil {
			return nil, fmt.Errorf("image attachment #%d has invalid base64 data: %w", i+1, err)
		}
		if len(decoded) == 0 {
			return nil, fmt.Errorf("image attachment #%d decoded to empty payload", i+1)
		}
		if int64(len(decoded)) > MaxImageAttachmentBytes {
			return nil, fmt.Errorf("image attachment #%d size %d exceeds maximum %d bytes (4 MiB)", i+1, len(decoded), MaxImageAttachmentBytes)
		}
		totalDecoded += int64(len(decoded))
		if totalDecoded > MaxImageTotalDecodedBytes {
			return nil, fmt.Errorf("total image attachment size %d exceeds maximum %d bytes (12 MiB)", totalDecoded, MaxImageTotalDecodedBytes)
		}

		id := sanitizeImageMetaString(raw.ID, 64)
		if id == "" {
			id = fmt.Sprintf("img-%d", i+1)
		}
		name := sanitizeImageMetaString(raw.Name, 160)
		if name == "" {
			name = fmt.Sprintf("screenshot-%d.%s", i+1, imageExtForMime(mimeType))
		}
		width := raw.Width
		if width < 0 {
			width = 0
		}
		height := raw.Height
		if height < 0 {
			height = 0
		}

		out = append(out, ImageAttachment{
			ID:         id,
			Name:       name,
			MimeType:   mimeType,
			DataBase64: base64.StdEncoding.EncodeToString(decoded),
			Path:       sanitizeImageMetaString(raw.Path, 512),
			Width:      width,
			Height:     height,
			SizeBytes:  int64(len(decoded)),
			Note:       sanitizeImageMetaString(raw.Note, 400),
		})
	}
	return out, nil
}

// StripImageBase64 returns a shallow-cloned slice of ImageAttachment metadata
// with DataBase64 cleared so persisted session JSON and logs never bloat with
// megabytes of raw base64 data.
func StripImageBase64(imgs []ImageAttachment) []ImageAttachment {
	if len(imgs) == 0 {
		return nil
	}
	out := make([]ImageAttachment, len(imgs))
	for i, img := range imgs {
		img.DataBase64 = ""
		out[i] = img
	}
	return out
}

// CloneImageAttachments returns a copy of imgs.
func CloneImageAttachments(imgs []ImageAttachment) []ImageAttachment {
	if len(imgs) == 0 {
		return nil
	}
	out := make([]ImageAttachment, len(imgs))
	copy(out, imgs)
	return out
}
