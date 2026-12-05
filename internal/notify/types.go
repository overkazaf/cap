package notify

import (
	"maps"
	"slices"
)

// Supported notification bot provider identifiers.
const (
	ProviderFeishu   = "feishu"
	ProviderDingTalk = "dingtalk"
	ProviderWeCom    = "wecom"
	ProviderTelegram = "telegram"
	ProviderDiscord  = "discord"
	ProviderSlack    = "slack"
	ProviderWebhook  = "webhook"
	ProviderDesktop  = "desktop"
)

// Supported CAP task notification event types.
const (
	EventSwarmComplete     = "swarm_complete"
	EventSwarmMilestone    = "swarm_milestone"
	EventSwarmError        = "swarm_error"
	EventCopilotComplete   = "copilot_complete"
	EventDeepTraceComplete = "deeptrace_complete"
	EventGatewayPublish    = "gateway_publish"
	EventFridaAlert        = "frida_alert"
	EventCaptureDoctor     = "capture_doctor"
	EventTest              = "test"
)

// Notification severity levels used for provider styling (badges, colors, card headers).
const (
	SeveritySuccess = "success"
	SeverityInfo    = "info"
	SeverityWarning = "warning"
	SeverityError   = "error"
)

const (
	// DefaultHistoryLimit is the ring-buffer capacity for recent delivery records.
	DefaultHistoryLimit = 100
	// DefaultSendTimeoutSec is the per-bot HTTP/OS delivery timeout.
	DefaultSendTimeoutSec = 12
	// DefaultMaxConcurrency caps concurrent outbound webhook requests.
	DefaultMaxConcurrency = 6
)

// AllTaskEvents returns all subscribable non-test CAP task event types in canonical order.
func AllTaskEvents() []string {
	return []string{
		EventSwarmComplete,
		EventSwarmMilestone,
		EventSwarmError,
		EventCopilotComplete,
		EventDeepTraceComplete,
		EventGatewayPublish,
		EventFridaAlert,
		EventCaptureDoctor,
	}
}

// IsValidProvider reports whether provider is a supported notification provider ID.
func IsValidProvider(provider string) bool {
	switch provider {
	case ProviderFeishu,
		ProviderDingTalk,
		ProviderWeCom,
		ProviderTelegram,
		ProviderDiscord,
		ProviderSlack,
		ProviderWebhook,
		ProviderDesktop:
		return true
	default:
		return false
	}
}

// IsValidEvent reports whether ev is a known notification event type.
func IsValidEvent(ev string) bool {
	switch ev {
	case EventSwarmComplete,
		EventSwarmMilestone,
		EventSwarmError,
		EventCopilotComplete,
		EventDeepTraceComplete,
		EventGatewayPublish,
		EventFridaAlert,
		EventCaptureDoctor,
		EventTest:
		return true
	default:
		return false
	}
}

// BotConfig represents a persisted notification bot configuration (including raw secrets).
// Never expose BotConfig directly across RPC boundaries; use PublicBotConfig instead.
type BotConfig struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Provider     string            `json:"provider"`
	Enabled      bool              `json:"enabled"`
	WebhookURL   string            `json:"webhook_url,omitempty"`
	Secret       string            `json:"secret,omitempty"`
	ChatID       string            `json:"chat_id,omitempty"`
	Events       []string          `json:"events,omitempty"`
	ExtraHeaders map[string]string `json:"extra_headers,omitempty"`
	CreatedAt    string            `json:"created_at,omitempty"`
	UpdatedAt    string            `json:"updated_at,omitempty"`
}

// Clone returns a deep copy of BotConfig.
func (b BotConfig) Clone() BotConfig {
	out := b
	if b.Events != nil {
		out.Events = slices.Clone(b.Events)
	}
	if b.ExtraHeaders != nil {
		out.ExtraHeaders = maps.Clone(b.ExtraHeaders)
	}
	return out
}

// SubscribesTo reports whether this bot should receive the given event type.
// Empty Events subscribes to all standard task events.
func (b BotConfig) SubscribesTo(event string) bool {
	if event == EventTest {
		return true
	}
	if len(b.Events) == 0 {
		return true
	}
	return slices.Contains(b.Events, event)
}

// BotConfigInput is the write DTO accepted by SaveBot / SaveNotifyBot.
// When updating an existing bot (non-empty ID), leaving Secret or WebhookURL empty
// preserves the persisted values unless ClearSecret is set.
type BotConfigInput struct {
	ID           string            `json:"id,omitempty"`
	Name         string            `json:"name"`
	Provider     string            `json:"provider"`
	Enabled      bool              `json:"enabled"`
	WebhookURL   string            `json:"webhook_url,omitempty"`
	Secret       string            `json:"secret,omitempty"`
	ClearSecret  bool              `json:"clear_secret,omitempty"`
	ChatID       string            `json:"chat_id,omitempty"`
	Events       []string          `json:"events,omitempty"`
	ExtraHeaders map[string]string `json:"extra_headers,omitempty"`
}

// PublicBotConfig is the safe, secret-masked representation returned to the UI.
type PublicBotConfig struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Provider          string            `json:"provider"`
	Enabled           bool              `json:"enabled"`
	HasWebhookURL     bool              `json:"has_webhook_url"`
	WebhookURLPreview string            `json:"webhook_url_preview"`
	HasSecret         bool              `json:"has_secret"`
	SecretPreview     string            `json:"secret_preview"`
	ChatID            string            `json:"chat_id,omitempty"`
	Events            []string          `json:"events"`
	ExtraHeaders      map[string]string `json:"extra_headers,omitempty"`
	CreatedAt         string            `json:"created_at,omitempty"`
	UpdatedAt         string            `json:"updated_at,omitempty"`
}

// Config is the persisted root notification configuration stored at <capDir>/notify.json.
type Config struct {
	Enabled             bool        `json:"enabled"`
	DesktopEnabled      bool        `json:"desktop_enabled"`
	MaskLocalPaths      bool        `json:"mask_local_paths"`
	SyncSwarmMilestones bool        `json:"sync_swarm_milestones"`
	Bots                []BotConfig `json:"bots"`
}

// PublicConfig is the masked notification configuration snapshot returned to the UI.
type PublicConfig struct {
	Enabled             bool              `json:"enabled"`
	DesktopEnabled      bool              `json:"desktop_enabled"`
	MaskLocalPaths      bool              `json:"mask_local_paths"`
	SyncSwarmMilestones bool              `json:"sync_swarm_milestones"`
	Bots                []PublicBotConfig `json:"bots"`
}

// SettingsUpdate applies partial updates to top-level notification settings.
type SettingsUpdate struct {
	Enabled             *bool `json:"enabled,omitempty"`
	DesktopEnabled      *bool `json:"desktop_enabled,omitempty"`
	MaskLocalPaths      *bool `json:"mask_local_paths,omitempty"`
	SyncSwarmMilestones *bool `json:"sync_swarm_milestones,omitempty"`
}

// ProviderPreset describes a built-in bot integration template for the UI.
type ProviderPreset struct {
	Provider        string   `json:"provider"`
	Name            string   `json:"name"`
	NameZh          string   `json:"name_zh"`
	Description     string   `json:"description"`
	DescriptionZh   string   `json:"description_zh"`
	Icon            string   `json:"icon"`
	WebhookExample  string   `json:"webhook_example,omitempty"`
	NeedsWebhookURL bool     `json:"needs_webhook_url"`
	NeedsSecret     bool     `json:"needs_secret"`
	OptionalSecret  bool     `json:"optional_secret"`
	NeedsChatID     bool     `json:"needs_chat_id"`
	SupportsHeaders bool     `json:"supports_headers"`
	DefaultEvents   []string `json:"default_events"`
}

// TaskEvent represents a structured CAP task completion, milestone, or alert event.
type TaskEvent struct {
	Event      string            `json:"event"`
	Severity   string            `json:"severity,omitempty"`
	Title      string            `json:"title"`
	Summary    string            `json:"summary"`
	Details    string            `json:"details,omitempty"`
	TaskID     string            `json:"task_id,omitempty"`
	Workspace  string            `json:"workspace,omitempty"`
	DurationMs int64             `json:"duration_ms,omitempty"`
	Progress   int               `json:"progress,omitempty"`
	Fields     map[string]string `json:"fields,omitempty"`
	Timestamp  string            `json:"timestamp,omitempty"`
}

// Clone returns a deep copy of TaskEvent.
func (e TaskEvent) Clone() TaskEvent {
	out := e
	if e.Fields != nil {
		out.Fields = maps.Clone(e.Fields)
	}
	return out
}

// DeliveryRecord tracks one outbound notification attempt for audit and debugging.
type DeliveryRecord struct {
	ID         string `json:"id"`
	BotID      string `json:"bot_id"`
	BotName    string `json:"bot_name"`
	Provider   string `json:"provider"`
	Event      string `json:"event"`
	Title      string `json:"title"`
	Success    bool   `json:"success"`
	StatusCode int    `json:"status_code,omitempty"`
	LatencyMs  int64  `json:"latency_ms"`
	Error      string `json:"error,omitempty"`
	Timestamp  string `json:"timestamp"`
}

// ListProviderPresets returns built-in quick-add presets for all supported notification providers.
func ListProviderPresets() []ProviderPreset {
	allEvents := AllTaskEvents()
	return []ProviderPreset{
		{
			Provider:        ProviderFeishu,
			Name:            "Feishu / Lark",
			NameZh:          "飞书 / Lark 机器人",
			Description:     "Rich interactive cards with optional HMAC-SHA256 signature verification.",
			DescriptionZh:   "发送飞书交互式消息卡片，支持可选 HMAC-SHA256 签名校验。",
			Icon:            "send",
			WebhookExample:  "https://open.feishu.cn/open-apis/bot/v2/hook/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
			NeedsWebhookURL: true,
			OptionalSecret:  true,
			DefaultEvents:   slices.Clone(allEvents),
		},
		{
			Provider:        ProviderDingTalk,
			Name:            "DingTalk",
			NameZh:          "钉钉群机器人",
			Description:     "Markdown notifications with optional timestamp + HMAC-SHA256 query signing.",
			DescriptionZh:   "发送钉钉 Markdown 通知，支持可选加签（timestamp + HMAC-SHA256）。",
			Icon:            "zap",
			WebhookExample:  "https://oapi.dingtalk.com/robot/send?access_token=xxxxxxxxxxxxxxxx",
			NeedsWebhookURL: true,
			OptionalSecret:  true,
			DefaultEvents:   slices.Clone(allEvents),
		},
		{
			Provider:        ProviderWeCom,
			Name:            "WeCom",
			NameZh:          "企业微信群机器人",
			Description:     "Clean Markdown status cards for WeCom group bots.",
			DescriptionZh:   "向企业微信群机器人推送带状态徽章的 Markdown 任务通知。",
			Icon:            "radio",
			WebhookExample:  "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
			NeedsWebhookURL: true,
			DefaultEvents:   slices.Clone(allEvents),
		},
		{
			Provider:        ProviderTelegram,
			Name:            "Telegram Bot",
			NameZh:          "Telegram 机器人",
			Description:     "Send formatted HTML alerts via Telegram Bot API (token kept encrypted-masked).",
			DescriptionZh:   "通过 Telegram Bot API 推送格式化通知，Bot Token 仅存本地且脱敏显示。",
			Icon:            "send",
			WebhookExample:  "https://api.telegram.org",
			NeedsSecret:     true,
			NeedsChatID:     true,
			DefaultEvents:   slices.Clone(allEvents),
		},
		{
			Provider:        ProviderDiscord,
			Name:            "Discord Webhook",
			NameZh:          "Discord Webhook",
			Description:     "Color-coded rich embeds for task completions, milestones, and alerts.",
			DescriptionZh:   "向 Discord 频道发送按状态着色的富文本 Embed 通知卡片。",
			Icon:            "sparkles",
			WebhookExample:  "https://discord.com/api/webhooks/1234567890/xxxxxxxxxxxxxxxx",
			NeedsWebhookURL: true,
			DefaultEvents:   slices.Clone(allEvents),
		},
		{
			Provider:        ProviderSlack,
			Name:            "Slack Webhook",
			NameZh:          "Slack Incoming Webhook",
			Description:     "Structured Block Kit Markdown messages with fallback text.",
			DescriptionZh:   "发送结构化 Slack Block Kit Markdown 卡片消息并附带降级摘要。",
			Icon:            "layers",
			WebhookExample:  "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXX",
			NeedsWebhookURL: true,
			DefaultEvents:   slices.Clone(allEvents),
		},
		{
			Provider:        ProviderWebhook,
			Name:            "Custom Webhook",
			NameZh:          "自定义 Webhook",
			Description:     "JSON HTTP POST with custom headers and optional X-CAP-Signature-256 HMAC (Bark, Server酱, Gotify, n8n).",
			DescriptionZh:   "通用 JSON POST 推送，支持自定义请求头与可选 X-CAP-Signature-256 签名（兼容 Bark、Server酱、Gotify、n8n）。",
			Icon:            "link",
			WebhookExample:  "https://hooks.example.com/cap-notify",
			NeedsWebhookURL: true,
			OptionalSecret:  true,
			SupportsHeaders: true,
			DefaultEvents:   slices.Clone(allEvents),
		},
		{
			Provider:      ProviderDesktop,
			Name:          "OS Desktop",
			NameZh:        "系统桌面通知",
			Description:   "Native macOS / Linux desktop notification banners with per-event filtering.",
			DescriptionZh: "调用 macOS / Linux 原生系统桌面通知横幅，可按事件精细订阅。",
			Icon:          "smartphone",
			DefaultEvents: []string{
				EventSwarmComplete,
				EventSwarmError,
				EventCopilotComplete,
				EventDeepTraceComplete,
				EventGatewayPublish,
				EventFridaAlert,
				EventCaptureDoctor,
			},
		},
	}
}
