package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/overkazaf/cap/internal/ai"
)

const (
	maxResponseReadBytes = 64 * 1024
	localPathPlaceholder = "[LOCAL_PATH]"
)

var (
	unixHomePathRe    = regexp.MustCompile(`/(?:Users|home)/[^/\s"'` + "`" + `<>|),;\]]+(?:/[^\s"'` + "`" + `<>|),;\]]*)?`)
	windowsHomePathRe = regexp.MustCompile(`(?i)\b[A-Z]:[\\/]Users[\\/][^\\/\s"'` + "`" + `<>|),;\]]+(?:[\\/][^\s"'` + "`" + `<>|),;\]]*)?`)
)

// DesktopNotifyFunc abstracts OS desktop notification execution for testability.
type DesktopNotifyFunc func(ctx context.Context, title, subtitle, body string) error

// Sender executes outbound notification deliveries across all supported providers.
type Sender struct {
	httpClient    *http.Client
	nowFunc       func() time.Time
	desktopNotify DesktopNotifyFunc
	telegramBase  string
}

// NewSender creates a hardened Sender with redirects disabled and a 12s default timeout.
func NewSender() *Sender {
	return &Sender{
		httpClient: &http.Client{
			Timeout: DefaultSendTimeoutSec * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		nowFunc:       func() time.Time { return time.Now().UTC() },
		desktopNotify: sendNativeDesktopNotification,
		telegramBase:  "https://api.telegram.org",
	}
}

// SendResult captures the outcome of a single delivery attempt.
type SendResult struct {
	StatusCode int
	LatencyMs  int64
	Err        error
}

// Send dispatches a single (already normalized or raw) TaskEvent to bot.
func (s *Sender) Send(ctx context.Context, bot BotConfig, ev TaskEvent, maskLocalPaths bool, extraSecrets ...string) SendResult {
	start := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}

	secrets := make([]string, 0, len(extraSecrets)+2)
	if bot.Secret != "" {
		secrets = append(secrets, bot.Secret)
	}
	if bot.WebhookURL != "" {
		secrets = append(secrets, bot.WebhookURL)
	}
	secrets = append(secrets, extraSecrets...)

	// Sanitize event content: always redact secrets; mask local paths before external push.
	applyPathMask := maskLocalPaths && bot.Provider != ProviderDesktop
	cleanEv := SanitizeEvent(ev, applyPathMask, secrets...)
	if cleanEv.Timestamp == "" {
		cleanEv.Timestamp = s.now().Format(time.RFC3339)
	}
	if cleanEv.Severity == "" {
		cleanEv.Severity = inferSeverity(cleanEv.Event)
	}

	var (
		statusCode int
		err        error
	)

	switch bot.Provider {
	case ProviderFeishu:
		statusCode, err = s.sendFeishu(ctx, bot, cleanEv)
	case ProviderDingTalk:
		statusCode, err = s.sendDingTalk(ctx, bot, cleanEv)
	case ProviderWeCom:
		statusCode, err = s.sendWeCom(ctx, bot, cleanEv)
	case ProviderTelegram:
		statusCode, err = s.sendTelegram(ctx, bot, cleanEv)
	case ProviderDiscord:
		statusCode, err = s.sendDiscord(ctx, bot, cleanEv)
	case ProviderSlack:
		statusCode, err = s.sendSlack(ctx, bot, cleanEv)
	case ProviderWebhook:
		statusCode, err = s.sendGenericWebhook(ctx, bot, cleanEv)
	case ProviderDesktop:
		err = s.sendDesktop(ctx, cleanEv)
	default:
		err = fmt.Errorf("unsupported provider: %s", bot.Provider)
	}

	if err != nil {
		err = errors.New(redactErrMessage(err.Error(), secrets...))
	}

	return SendResult{
		StatusCode: statusCode,
		LatencyMs:  time.Since(start).Milliseconds(),
		Err:        err,
	}
}

func (s *Sender) now() time.Time {
	if s != nil && s.nowFunc != nil {
		return s.nowFunc().UTC()
	}
	return time.Now().UTC()
}

// SanitizeEvent redacts credentials/secrets and optionally strips local user home paths.
func SanitizeEvent(ev TaskEvent, maskLocalPaths bool, extraSecrets ...string) TaskEvent {
	out := ev.Clone()
	cleanStr := func(v string) string {
		if v == "" {
			return ""
		}
		v = ai.RedactLiteralSecrets(v, extraSecrets...)
		if maskLocalPaths {
			v = MaskLocalPathsInText(v)
		}
		return v
	}
	out.Title = cleanStr(strings.TrimSpace(out.Title))
	out.Summary = cleanStr(strings.TrimSpace(out.Summary))
	out.Details = cleanStr(strings.TrimSpace(out.Details))
	out.Workspace = cleanStr(strings.TrimSpace(out.Workspace))
	out.TaskID = cleanStr(strings.TrimSpace(out.TaskID))
	if len(out.Fields) > 0 {
		cleaned := make(map[string]string, len(out.Fields))
		for k, v := range out.Fields {
			ck := cleanStr(strings.TrimSpace(k))
			if ck == "" {
				continue
			}
			cleaned[ck] = cleanStr(strings.TrimSpace(v))
		}
		out.Fields = cleaned
	}
	return out
}

// MaskLocalPathsInText strips macOS (/Users/...), Linux (/home/...), and Windows (C:\Users\...)
// local user paths from text while leaving http(s) URLs untouched.
func MaskLocalPathsInText(text string) string {
	if text == "" {
		return ""
	}
	out := windowsHomePathRe.ReplaceAllString(text, localPathPlaceholder)
	// Replace Unix home paths carefully so http(s)://host/Users/... URLs are preserved.
	locs := unixHomePathRe.FindAllStringIndex(out, -1)
	if len(locs) == 0 {
		return out
	}
	var b strings.Builder
	b.Grow(len(out))
	last := 0
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		if isInsideHTTPURL(out, start) || isPrecededByHostChar(out, start) {
			continue
		}
		b.WriteString(out[last:start])
		b.WriteString(localPathPlaceholder)
		last = end
	}
	b.WriteString(out[last:])
	return b.String()
}

func isPrecededByHostChar(s string, idx int) bool {
	if idx <= 0 {
		return false
	}
	ch := s[idx-1]
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-'
}

func isInsideHTTPURL(s string, idx int) bool {
	if idx <= 0 {
		return false
	}
	start := idx
	for start > 0 {
		ch := s[start-1]
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '"' || ch == '\'' || ch == '`' || ch == '(' || ch == '[' || ch == '<' {
			break
		}
		start--
	}
	prefix := strings.ToLower(s[start:idx])
	return strings.HasPrefix(prefix, "http://") || strings.HasPrefix(prefix, "https://")
}

func redactErrMessage(msg string, secrets ...string) string {
	if msg == "" {
		return ""
	}
	return ai.RedactLiteralSecrets(msg, secrets...)
}

// ==================== Provider Signing Helpers ====================

// FeishuSign computes the Feishu/Lark Custom Bot HMAC-SHA256 signature:
// base64(hmac_sha256(key = timestamp + "\n" + secret, data = ""))
func FeishuSign(timestampSec int64, secret string) string {
	stringToSign := fmt.Sprintf("%d\n%s", timestampSec, secret)
	mac := hmac.New(sha256.New, []byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// DingTalkSign computes the DingTalk Custom Bot HMAC-SHA256 signature:
// base64(hmac_sha256(key = secret, data = timestampMs + "\n" + secret))
func DingTalkSign(timestampMs int64, secret string) string {
	stringToSign := fmt.Sprintf("%d\n%s", timestampMs, secret)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// GenericWebhookSign computes the hex-encoded HMAC-SHA256 digest of body using secret.
func GenericWebhookSign(body []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// ==================== Provider Senders ====================

func (s *Sender) sendFeishu(ctx context.Context, bot BotConfig, ev TaskEvent) (int, error) {
	if err := ValidateWebhookURL(bot.WebhookURL); err != nil {
		return 0, err
	}
	headerColor := "blue"
	switch ev.Severity {
	case SeveritySuccess:
		headerColor = "green"
	case SeverityWarning:
		headerColor = "orange"
	case SeverityError:
		headerColor = "red"
	}

	mdContent := formatMarkdownBody(ev, false)
	payload := map[string]any{
		"msg_type": "interactive",
		"card": map[string]any{
			"config": map[string]any{
				"wide_screen_mode": true,
			},
			"header": map[string]any{
				"template": headerColor,
				"title": map[string]any{
					"tag":     "plain_text",
					"content": fmt.Sprintf("%s %s", severityEmoji(ev.Severity), fallbackTitle(ev)),
				},
			},
			"elements": []any{
				map[string]any{
					"tag":     "markdown",
					"content": mdContent,
				},
				map[string]any{
					"tag": "note",
					"elements": []any{
						map[string]any{
							"tag":     "plain_text",
							"content": fmt.Sprintf("CAP • %s • %s", ev.Event, ev.Timestamp),
						},
					},
				},
			},
		},
	}

	if bot.Secret != "" {
		ts := s.now().Unix()
		payload["timestamp"] = strconv.FormatInt(ts, 10)
		payload["sign"] = FeishuSign(ts, bot.Secret)
	}

	status, body, err := s.postJSON(ctx, bot.WebhookURL, payload, nil)
	if err != nil {
		return status, err
	}
	var resp struct {
		Code          int    `json:"code"`
		Msg           string `json:"msg"`
		StatusCode    int    `json:"StatusCode"`
		StatusMessage string `json:"StatusMessage"`
	}
	if len(body) > 0 && json.Unmarshal(body, &resp) == nil {
		if resp.Code != 0 {
			return status, fmt.Errorf("feishu error %d: %s", resp.Code, strings.TrimSpace(resp.Msg))
		}
		if resp.StatusCode != 0 {
			return status, fmt.Errorf("feishu error %d: %s", resp.StatusCode, strings.TrimSpace(resp.StatusMessage))
		}
	}
	return status, nil
}

func (s *Sender) sendDingTalk(ctx context.Context, bot BotConfig, ev TaskEvent) (int, error) {
	if err := ValidateWebhookURL(bot.WebhookURL); err != nil {
		return 0, err
	}
	targetURL := bot.WebhookURL
	if bot.Secret != "" {
		u, err := url.Parse(targetURL)
		if err != nil {
			return 0, err
		}
		tsMs := s.now().UnixMilli()
		sig := DingTalkSign(tsMs, bot.Secret)
		q := u.Query()
		q.Set("timestamp", strconv.FormatInt(tsMs, 10))
		q.Set("sign", sig)
		u.RawQuery = q.Encode()
		targetURL = u.String()
	}

	title := fallbackTitle(ev)
	text := fmt.Sprintf("### %s %s\n\n%s\n\n> CAP • `%s` • %s",
		severityEmoji(ev.Severity),
		title,
		formatMarkdownBody(ev, false),
		ev.Event,
		ev.Timestamp,
	)

	payload := map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]any{
			"title": title,
			"text":  text,
		},
	}

	status, body, err := s.postJSON(ctx, targetURL, payload, nil)
	if err != nil {
		return status, err
	}
	var resp struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if len(body) > 0 && json.Unmarshal(body, &resp) == nil && resp.ErrCode != 0 {
		return status, fmt.Errorf("dingtalk error %d: %s", resp.ErrCode, strings.TrimSpace(resp.ErrMsg))
	}
	return status, nil
}

func (s *Sender) sendWeCom(ctx context.Context, bot BotConfig, ev TaskEvent) (int, error) {
	if err := ValidateWebhookURL(bot.WebhookURL); err != nil {
		return 0, err
	}

	colorTag := "info"
	switch ev.Severity {
	case SeverityWarning, SeverityError:
		colorTag = "warning"
	case SeverityInfo:
		colorTag = "comment"
	}

	content := fmt.Sprintf("## %s <font color=\"%s\">%s</font>\n%s\n> CAP • %s • %s",
		severityEmoji(ev.Severity),
		colorTag,
		fallbackTitle(ev),
		formatMarkdownBody(ev, false),
		ev.Event,
		ev.Timestamp,
	)

	payload := map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]any{
			"content": content,
		},
	}

	status, body, err := s.postJSON(ctx, bot.WebhookURL, payload, nil)
	if err != nil {
		return status, err
	}
	var resp struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if len(body) > 0 && json.Unmarshal(body, &resp) == nil && resp.ErrCode != 0 {
		return status, fmt.Errorf("wecom error %d: %s", resp.ErrCode, strings.TrimSpace(resp.ErrMsg))
	}
	return status, nil
}

func (s *Sender) sendTelegram(ctx context.Context, bot BotConfig, ev TaskEvent) (int, error) {
	if strings.TrimSpace(bot.Secret) == "" {
		return 0, errors.New("telegram bot token is missing")
	}
	if strings.TrimSpace(bot.ChatID) == "" {
		return 0, errors.New("telegram chat_id is missing")
	}

	base := strings.TrimRight(strings.TrimSpace(bot.WebhookURL), "/")
	if base == "" {
		base = strings.TrimRight(s.telegramBase, "/")
	}
	if err := ValidateWebhookURL(base); err != nil {
		return 0, fmt.Errorf("invalid telegram api url: %w", err)
	}
	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", base, url.PathEscape(bot.Secret))

	var b strings.Builder
	b.WriteString(severityEmoji(ev.Severity))
	b.WriteString(" <b>")
	b.WriteString(html.EscapeString(fallbackTitle(ev)))
	b.WriteString("</b>")
	if ev.Summary != "" {
		b.WriteString("\n")
		b.WriteString(html.EscapeString(ev.Summary))
	}
	if ev.Details != "" {
		b.WriteString("\n\n<pre>")
		b.WriteString(html.EscapeString(truncateUTF8(ev.Details, 1200)))
		b.WriteString("</pre>")
	}
	for _, kv := range sortedEventMeta(ev) {
		b.WriteString("\n• <b>")
		b.WriteString(html.EscapeString(kv[0]))
		b.WriteString(":</b> <code>")
		b.WriteString(html.EscapeString(kv[1]))
		b.WriteString("</code>")
	}
	b.WriteString("\n\n<i>CAP • ")
	b.WriteString(html.EscapeString(ev.Event))
	b.WriteString(" • ")
	b.WriteString(html.EscapeString(ev.Timestamp))
	b.WriteString("</i>")

	payload := map[string]any{
		"chat_id":                  bot.ChatID,
		"text":                     b.String(),
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}

	status, body, err := s.postJSON(ctx, endpoint, payload, nil)
	if err != nil {
		return status, err
	}
	var resp struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	if len(body) > 0 && json.Unmarshal(body, &resp) == nil && !resp.OK {
		return status, fmt.Errorf("telegram api error: %s", strings.TrimSpace(resp.Description))
	}
	return status, nil
}

func (s *Sender) sendDiscord(ctx context.Context, bot BotConfig, ev TaskEvent) (int, error) {
	if err := ValidateWebhookURL(bot.WebhookURL); err != nil {
		return 0, err
	}

	color := 0x3B82F6 // info
	switch ev.Severity {
	case SeveritySuccess:
		color = 0x10B981
	case SeverityWarning:
		color = 0xF59E0B
	case SeverityError:
		color = 0xEF4444
	}

	desc := ev.Summary
	if ev.Details != "" {
		if desc != "" {
			desc += "\n\n"
		}
		desc += truncateUTF8(ev.Details, 1800)
	}

	embedFields := make([]map[string]any, 0, len(ev.Fields)+3)
	for _, kv := range sortedEventMeta(ev) {
		embedFields = append(embedFields, map[string]any{
			"name":   truncateUTF8(kv[0], 256),
			"value":  truncateUTF8(kv[1], 1024),
			"inline": true,
		})
	}

	embed := map[string]any{
		"title":       truncateUTF8(fmt.Sprintf("%s %s", severityEmoji(ev.Severity), fallbackTitle(ev)), 256),
		"description": truncateUTF8(desc, 4000),
		"color":       color,
		"footer": map[string]any{
			"text": fmt.Sprintf("CAP • %s", ev.Event),
		},
		"timestamp": ev.Timestamp,
	}
	if len(embedFields) > 0 {
		embed["fields"] = embedFields
	}

	payload := map[string]any{
		"username": "CAP",
		"embeds":   []any{embed},
	}

	status, _, err := s.postJSON(ctx, bot.WebhookURL, payload, nil)
	return status, err
}

func (s *Sender) sendSlack(ctx context.Context, bot BotConfig, ev TaskEvent) (int, error) {
	if err := ValidateWebhookURL(bot.WebhookURL); err != nil {
		return 0, err
	}

	title := fallbackTitle(ev)
	fallback := fmt.Sprintf("[CAP] %s %s", severityEmoji(ev.Severity), title)
	if ev.Summary != "" {
		fallback += " — " + ev.Summary
	}

	blocks := []any{
		map[string]any{
			"type": "header",
			"text": map[string]any{
				"type":  "plain_text",
				"text":  truncateUTF8(fmt.Sprintf("%s %s", severityEmoji(ev.Severity), title), 150),
				"emoji": true,
			},
		},
	}

	bodyText := ev.Summary
	if ev.Details != "" {
		if bodyText != "" {
			bodyText += "\n\n"
		}
		bodyText += "```" + truncateUTF8(ev.Details, 1500) + "```"
	}
	if bodyText != "" {
		blocks = append(blocks, map[string]any{
			"type": "section",
			"text": map[string]any{
				"type": "mrkdwn",
				"text": truncateUTF8(bodyText, 2900),
			},
		})
	}

	meta := sortedEventMeta(ev)
	if len(meta) > 0 {
		slackFields := make([]any, 0, min(len(meta), 10))
		for i, kv := range meta {
			if i >= 10 {
				break
			}
			slackFields = append(slackFields, map[string]any{
				"type": "mrkdwn",
				"text": fmt.Sprintf("*%s:*\n`%s`", kv[0], kv[1]),
			})
		}
		blocks = append(blocks, map[string]any{
			"type":   "section",
			"fields": slackFields,
		})
	}

	blocks = append(blocks, map[string]any{
		"type": "context",
		"elements": []any{
			map[string]any{
				"type": "mrkdwn",
				"text": fmt.Sprintf("CAP • `%s` • %s", ev.Event, ev.Timestamp),
			},
		},
	})

	payload := map[string]any{
		"text":   fallback,
		"blocks": blocks,
	}

	status, _, err := s.postJSON(ctx, bot.WebhookURL, payload, nil)
	return status, err
}

func (s *Sender) sendGenericWebhook(ctx context.Context, bot BotConfig, ev TaskEvent) (int, error) {
	if err := ValidateWebhookURL(bot.WebhookURL); err != nil {
		return 0, err
	}

	title := fallbackTitle(ev)
	bodyText := ev.Summary
	if ev.Details != "" {
		if bodyText != "" {
			bodyText += "\n"
		}
		bodyText += ev.Details
	}

	payload := map[string]any{
		"source":      "cap",
		"event":       ev.Event,
		"severity":    ev.Severity,
		"title":       title,
		"summary":     ev.Summary,
		"message":     bodyText,
		"body":        bodyText,
		"details":     ev.Details,
		"task_id":     ev.TaskID,
		"workspace":   ev.Workspace,
		"duration_ms": ev.DurationMs,
		"progress":    ev.Progress,
		"fields":      ev.Fields,
		"timestamp":   ev.Timestamp,
	}

	rawBody, err := json.Marshal(payload)
	if err != nil {
		return 0, fmt.Errorf("marshal webhook payload: %w", err)
	}

	headers := make(map[string]string, len(bot.ExtraHeaders)+3)
	for k, v := range bot.ExtraHeaders {
		headers[k] = v
	}
	headers["X-CAP-Event"] = ev.Event
	headers["X-CAP-Timestamp"] = strconv.FormatInt(s.now().Unix(), 10)
	if bot.Secret != "" {
		headers["X-CAP-Signature-256"] = GenericWebhookSign(rawBody, bot.Secret)
	}

	status, _, err := s.postRawJSON(ctx, bot.WebhookURL, rawBody, headers)
	return status, err
}

func (s *Sender) sendDesktop(ctx context.Context, ev TaskEvent) error {
	fn := s.desktopNotify
	if fn == nil {
		fn = sendNativeDesktopNotification
	}
	title := "CAP"
	subtitle := fallbackTitle(ev)
	body := ev.Summary
	if body == "" {
		body = ev.Details
	}
	if body == "" {
		body = ev.Event
	}
	return fn(ctx, title, subtitle, truncateUTF8(body, 300))
}

// ==================== Native OS Desktop Notification ====================

// EscapeAppleScriptString safely escapes a string for inclusion inside an
// AppleScript double-quoted string literal without any shell interpolation.
func EscapeAppleScriptString(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return strings.TrimSpace(s)
}

// BuildDarwinNotificationScript constructs a safe osascript expression for macOS.
func BuildDarwinNotificationScript(title, subtitle, body string) string {
	escTitle := EscapeAppleScriptString(title)
	escSub := EscapeAppleScriptString(subtitle)
	escBody := EscapeAppleScriptString(body)
	if escSub != "" {
		return fmt.Sprintf(`display notification "%s" with title "%s" subtitle "%s"`, escBody, escTitle, escSub)
	}
	return fmt.Sprintf(`display notification "%s" with title "%s"`, escBody, escTitle)
}

func sendNativeDesktopNotification(ctx context.Context, title, subtitle, body string) error {
	switch runtime.GOOS {
	case "darwin":
		script := BuildDarwinNotificationScript(title, subtitle, body)
		cmd := exec.CommandContext(ctx, "osascript", "-e", script)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("osascript notification failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	case "linux":
		bin, err := exec.LookPath("notify-send")
		if err != nil {
			// Graceful fallback when notify-send is unavailable (e.g., headless server).
			return nil
		}
		displayTitle := title
		if subtitle != "" {
			displayTitle = title + " — " + subtitle
		}
		cmd := exec.CommandContext(ctx, bin, "--app-name=CAP", displayTitle, body)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("notify-send failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	default:
		// Graceful no-op on unsupported desktop environments.
		return nil
	}
}

// ==================== HTTP Transport Helpers ====================

func (s *Sender) postJSON(ctx context.Context, targetURL string, payload any, headers map[string]string) (int, []byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, fmt.Errorf("marshal payload: %w", err)
	}
	return s.postRawJSON(ctx, targetURL, raw, headers)
}

func (s *Sender) postRawJSON(ctx context.Context, targetURL string, rawBody []byte, headers map[string]string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(rawBody))
	if err != nil {
		return 0, nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "CAP-Notify/1.0")
	for k, v := range headers {
		ck := strings.TrimSpace(k)
		if ck == "" || strings.EqualFold(ck, "host") || strings.EqualFold(ck, "content-length") {
			continue
		}
		req.Header.Set(ck, v)
	}

	client := s.httpClient
	if client == nil {
		client = NewSender().httpClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("http request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseReadBytes))
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return resp.StatusCode, respBody, fmt.Errorf("redirect refused for webhook security (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := strings.TrimSpace(string(respBody))
		if len(snippet) > 200 {
			snippet = truncateUTF8(snippet, 200) + "..."
		}
		if snippet != "" {
			return resp.StatusCode, respBody, fmt.Errorf("webhook returned HTTP %d: %s", resp.StatusCode, snippet)
		}
		return resp.StatusCode, respBody, fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, respBody, nil
}

// ==================== Formatting Helpers ====================

func inferSeverity(event string) string {
	switch event {
	case EventSwarmError, EventFridaAlert:
		return SeverityError
	case EventSwarmMilestone:
		return SeverityInfo
	case EventSwarmComplete, EventCopilotComplete, EventDeepTraceComplete, EventGatewayPublish, EventCaptureDoctor, EventTest:
		return SeveritySuccess
	default:
		return SeverityInfo
	}
}

func severityEmoji(severity string) string {
	switch severity {
	case SeveritySuccess:
		return "[OK]"
	case SeverityWarning:
		return "[WARN]"
	case SeverityError:
		return "[ERROR]"
	default:
		return "[INFO]"
	}
}

func fallbackTitle(ev TaskEvent) string {
	if strings.TrimSpace(ev.Title) != "" {
		return ev.Title
	}
	if ev.Event != "" {
		return "CAP: " + ev.Event
	}
	return "CAP Notification"
}

func sortedEventMeta(ev TaskEvent) [][2]string {
	var items [][2]string
	if ev.TaskID != "" {
		items = append(items, [2]string{"Task ID", ev.TaskID})
	}
	if ev.Workspace != "" {
		items = append(items, [2]string{"Workspace", ev.Workspace})
	}
	if ev.Progress > 0 {
		items = append(items, [2]string{"Progress", fmt.Sprintf("%d%%", ev.Progress)})
	}
	if ev.DurationMs > 0 {
		items = append(items, [2]string{"Duration", formatDurationMs(ev.DurationMs)})
	}
	if len(ev.Fields) > 0 {
		keys := make([]string, 0, len(ev.Fields))
		for k := range ev.Fields {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if ev.Fields[k] != "" {
				items = append(items, [2]string{k, ev.Fields[k]})
			}
		}
	}
	return items
}

func formatMarkdownBody(ev TaskEvent, _ bool) string {
	var b strings.Builder
	if ev.Summary != "" {
		b.WriteString(ev.Summary)
	}
	meta := sortedEventMeta(ev)
	if len(meta) > 0 {
		if b.Len() > 0 {
			b.WriteString("\n\n")
		}
		for i, kv := range meta {
			if i > 0 {
				b.WriteString("\n")
			}
			b.WriteString(fmt.Sprintf("- **%s**: `%s`", kv[0], kv[1]))
		}
	}
	if ev.Details != "" {
		if b.Len() > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString(truncateUTF8(ev.Details, 1500))
	}
	if b.Len() == 0 {
		b.WriteString(fallbackTitle(ev))
	}
	return b.String()
}

func formatDurationMs(ms int64) string {
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	d := time.Duration(ms) * time.Millisecond
	if d < time.Minute {
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	mins := int(d.Minutes())
	secs := int(d.Seconds()) % 60
	return fmt.Sprintf("%dm%ds", mins, secs)
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
