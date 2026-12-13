package ai

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/overkazaf/cap/internal/buildinfo"
)

const (
	maxResponseBodyBytes = 4 * 1024 * 1024
	maxErrorExcerptBytes = 512
	anthropicAPIVersion  = "2023-06-01"

	// DefaultResilientAgentTimeoutSec is the per-request timeout floor applied
	// for deep reasoning and long-running reverse-engineering agent calls.
	DefaultResilientAgentTimeoutSec = 180

	defaultRetryMaxRetries = 4
	maxRetryMaxRetries     = 8
	defaultRetryBaseDelay  = 1500 * time.Millisecond
	defaultRetryMaxDelay   = 25 * time.Second
	minMaxTokensStepDown   = 4096
)

var maxTokensStepDownLadder = []int{32768, 16384, 8192, 4096}

// RetryPolicy configures automatic retry, exponential backoff, Retry-After
// handling, timeout floor, and HTTP 400 max_tokens step-down for
// Client.CompleteResilient.
type RetryPolicy struct {
	MaxRetries    int
	NoRetry       bool
	BaseDelay     time.Duration
	MaxDelay      time.Duration
	MinTimeoutSec int
	OnRetry       func(attempt int, statusCode int, reason string, wait time.Duration)
}

type providerHTTPError struct {
	Provider   string
	StatusCode int
	Message    string        // already redacted via RedactLiteralSecrets
	RetryAfter time.Duration // parsed Retry-After duration (> 0 when present)
	NoRetry    bool          // true for non-retryable quota/auth errors (e.g. free relay 429)
}

func (e *providerHTTPError) Error() string {
	if e.Provider == ProviderCAPFreeRelay && strings.TrimSpace(e.Message) != "" {
		return e.Message
	}
	return fmt.Sprintf("%s HTTP %d: %s", e.Provider, e.StatusCode, e.Message)
}

type providerTransportError struct {
	Message   string // already redacted via RedactLiteralSecrets
	Transient bool
	Timeout   bool
}

func (e *providerTransportError) Error() string {
	return e.Message
}

var thinkTagBlockRe = regexp.MustCompile(`(?is)<think\b[^>]*>(.*?)</think>`)

// StreamDeltaFunc receives incremental thinking/reasoning and content deltas
// during a streaming completion request. Either string may be empty.
type StreamDeltaFunc func(thinkingDelta, contentDelta string)

// CompletionResponse is the normalized output from any supported AI provider.
type CompletionResponse struct {
	Content          string
	Thinking         string
	PromptTokens     int
	CompletionTokens int
}

// Client invokes OpenAI-compatible, Anthropic, Gemini, and Ollama HTTP APIs
// using pure Go net/http with strict URL validation, bounded reads, and secret
// redaction on all returned error messages.
type Client struct {
	httpClient             *http.Client
	attemptTimeoutOverride time.Duration // internal test hook; 0 uses profile.TimeoutSec
}

// NewClient constructs a hardened pure-Go HTTP client for AI providers.
func NewClient() *Client {
	var transport http.RoundTripper
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = dt.Clone()
	}
	return &Client{
		httpClient: &http.Client{
			Transport: transport,
			// Never follow redirects on POST API calls to avoid leaking
			// Authorization / API key headers across hosts.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("unexpected HTTP redirect from AI provider")
			},
		},
	}
}

// ValidateBaseURL verifies that raw is a valid http:// or https:// base URL
// with a non-empty host and no embedded credentials or fragment.
func ValidateBaseURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("base_url is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("malformed URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme %q (must be http or https)", u.Scheme)
	}
	if strings.TrimSpace(u.Host) == "" || strings.TrimSpace(u.Hostname()) == "" {
		return nil, errors.New("base_url must include a host")
	}
	if u.User != nil {
		return nil, errors.New("base_url must not contain embedded user credentials")
	}
	if u.Fragment != "" {
		return nil, errors.New("base_url must not contain a fragment")
	}
	return u, nil
}

// Complete executes one non-streaming chat completion request against profile.
func (c *Client) Complete(ctx context.Context, profile ProviderConfig, systemPrompt, userPrompt string) (*CompletionResponse, error) {
	return c.CompleteWithImages(ctx, profile, systemPrompt, userPrompt, nil)
}

// CompleteWithImages executes one non-streaming chat completion request with
// optional multimodal image attachments on the user turn.
func (c *Client) CompleteWithImages(ctx context.Context, profile ProviderConfig, systemPrompt, userPrompt string, images []ImageAttachment) (*CompletionResponse, error) {
	return c.CompleteMessages(ctx, profile, buildSystemUserMessages(systemPrompt, userPrompt, images))
}

// CompleteMessages executes one non-streaming multi-message (and optional
// multimodal image) chat completion request against profile.
func (c *Client) CompleteMessages(ctx context.Context, profile ProviderConfig, messages []Message) (*CompletionResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	p := normalizeProfileDefaults(profile)
	secrets := collectProfileSecrets(p)
	baseURL, err := validateProfileForRequest(p, secrets)
	if err != nil {
		return nil, err
	}
	prepared, err := prepareMessagesForRequest(messages)
	if err != nil {
		return nil, sanitizeProviderError(err, secrets...)
	}
	return c.completeOnceMessagesStream(ctx, p, baseURL, prepared, secrets, nil)
}

// CompleteResilient executes a chat completion request with automatic retries
// on transient HTTP and network failures, Retry-After / jittered exponential
// backoff, optional per-request timeout floor, and automatic HTTP 400
// max_tokens step-down.
func (c *Client) CompleteResilient(ctx context.Context, profile ProviderConfig, systemPrompt, userPrompt string, policy RetryPolicy) (*CompletionResponse, error) {
	return c.CompleteResilientStream(ctx, profile, systemPrompt, userPrompt, policy, nil)
}

// CompleteResilientWithImages executes a resilient chat completion request with
// optional multimodal image attachments on the user turn.
func (c *Client) CompleteResilientWithImages(ctx context.Context, profile ProviderConfig, systemPrompt, userPrompt string, images []ImageAttachment, policy RetryPolicy) (*CompletionResponse, error) {
	return c.CompleteMessagesResilientStream(ctx, profile, buildSystemUserMessages(systemPrompt, userPrompt, images), policy, nil)
}

// CompleteMessagesResilient executes a resilient multi-message (and optional
// multimodal) chat completion request.
func (c *Client) CompleteMessagesResilient(ctx context.Context, profile ProviderConfig, messages []Message, policy RetryPolicy) (*CompletionResponse, error) {
	return c.CompleteMessagesResilientStream(ctx, profile, messages, policy, nil)
}

// CompleteResilientStream executes a chat completion request with SSE / NDJSON
// streaming when supported by the provider and onDelta != nil, transparently
// falling back to standard JSON parsing when the endpoint responds with
// application/json or when onDelta == nil. Full retry, backoff, timeout floor,
// max_tokens step-down, and secret-redaction semantics match CompleteResilient.
func (c *Client) CompleteResilientStream(ctx context.Context, profile ProviderConfig, systemPrompt, userPrompt string, policy RetryPolicy, onDelta StreamDeltaFunc) (*CompletionResponse, error) {
	return c.CompleteMessagesResilientStream(ctx, profile, buildSystemUserMessages(systemPrompt, userPrompt, nil), policy, onDelta)
}

// CompleteMessagesResilientStream executes a resilient, optionally streaming
// chat completion request from a structured slice of Message turns (supporting
// multimodal ImageAttachment entries on user messages).
func (c *Client) CompleteMessagesResilientStream(ctx context.Context, profile ProviderConfig, messages []Message, policy RetryPolicy, onDelta StreamDeltaFunc) (*CompletionResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	p := normalizeProfileDefaults(profile)
	pol := normalizeRetryPolicy(policy)
	if pol.MinTimeoutSec > 0 && p.TimeoutSec < pol.MinTimeoutSec {
		p.TimeoutSec = pol.MinTimeoutSec
		if p.TimeoutSec > MaxTimeoutSec {
			p.TimeoutSec = MaxTimeoutSec
		}
	}
	secrets := collectProfileSecrets(p)
	baseURL, err := validateProfileForRequest(p, secrets)
	if err != nil {
		return nil, err
	}
	prepared, err := prepareMessagesForRequest(messages)
	if err != nil {
		return nil, sanitizeProviderError(err, secrets...)
	}

	transientRetries := 0
	retryAttempt := 0
	for {
		if ctx.Err() != nil {
			return nil, sanitizeProviderError(ctx.Err(), secrets...)
		}

		resp, err := c.completeOnceMessagesStream(ctx, p, baseURL, prepared, secrets, onDelta)
		if err == nil {
			return resp, nil
		}

		// Never retry if the caller's parent context has been canceled or expired.
		if ctx.Err() != nil {
			return nil, sanitizeProviderError(err, secrets...)
		}
		if pol.NoRetry {
			return nil, err
		}

		// Automatic HTTP 400 max_tokens step-down (32768 -> 16384 -> 8192 -> 4096).
		var httpErr *providerHTTPError
		if errors.As(err, &httpErr) && isHTTPMaxTokensLimitError(httpErr) {
			if nextTokens, ok := nextMaxTokensStepDown(p.MaxTokens); ok {
				prevTokens := p.MaxTokens
				p.MaxTokens = nextTokens
				retryAttempt++
				if pol.OnRetry != nil {
					reason := RedactLiteralSecrets(
						fmt.Sprintf("HTTP 400 max_tokens limit (stepping down %d -> %d): %s", prevTokens, nextTokens, httpErr.Message),
						secrets...,
					)
					pol.OnRetry(retryAttempt, httpErr.StatusCode, reason, 0)
				}
				continue
			}
		}

		transient, statusCode := IsTransientAIError(err)
		if !transient || transientRetries >= pol.MaxRetries {
			return nil, err
		}

		transientRetries++
		retryAttempt++

		var wait time.Duration
		if httpErr != nil && httpErr.RetryAfter > 0 {
			wait = min(httpErr.RetryAfter, pol.MaxDelay)
		} else {
			wait = computeBackoffWithJitter(pol.BaseDelay, pol.MaxDelay, transientRetries)
		}

		if pol.OnRetry != nil {
			reason := RedactLiteralSecrets(err.Error(), secrets...)
			pol.OnRetry(retryAttempt, statusCode, reason, wait)
		}

		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return nil, sanitizeProviderError(ctx.Err(), secrets...)
			}
		}
	}
}

// IsTransientAIError reports whether err represents a transient AI provider
// HTTP status or transport failure that is safe to retry, along with the HTTP
// status code (or 0 for transport/non-HTTP errors).
func IsTransientAIError(err error) (transient bool, statusCode int) {
	if err == nil {
		return false, 0
	}
	if errors.Is(err, context.Canceled) {
		return false, 0
	}
	var httpErr *providerHTTPError
	if errors.As(err, &httpErr) {
		if httpErr.NoRetry {
			return false, httpErr.StatusCode
		}
		return isTransientHTTPStatus(httpErr.StatusCode), httpErr.StatusCode
	}
	var trErr *providerTransportError
	if errors.As(err, &trErr) {
		return trErr.Transient, 0
	}
	if isTransientTransportErr(err, nil) {
		return true, 0
	}
	return false, 0
}

func (c *Client) attemptTimeout(p ProviderConfig) time.Duration {
	if c != nil && c.attemptTimeoutOverride > 0 {
		return c.attemptTimeoutOverride
	}
	return time.Duration(p.TimeoutSec) * time.Second
}

func validateProfileForRequest(p ProviderConfig, secrets []string) (*url.URL, error) {
	if !IsValidProvider(p.Provider) {
		return nil, sanitizeProviderError(fmt.Errorf("unsupported AI provider %q", p.Provider), secrets...)
	}
	if p.Model == "" {
		return nil, errors.New("AI profile model is required")
	}
	baseURL, err := ValidateBaseURL(p.BaseURL)
	if err != nil {
		return nil, sanitizeProviderError(fmt.Errorf("invalid AI profile base_url: %w", err), secrets...)
	}
	return baseURL, nil
}

func normalizeRetryPolicy(policy RetryPolicy) RetryPolicy {
	if policy.NoRetry {
		policy.MaxRetries = 0
	} else {
		if policy.MaxRetries <= 0 {
			policy.MaxRetries = defaultRetryMaxRetries
		}
		if policy.MaxRetries > maxRetryMaxRetries {
			policy.MaxRetries = maxRetryMaxRetries
		}
	}
	if policy.BaseDelay <= 0 {
		policy.BaseDelay = defaultRetryBaseDelay
	}
	if policy.MaxDelay <= 0 {
		policy.MaxDelay = defaultRetryMaxDelay
	}
	if policy.BaseDelay > policy.MaxDelay {
		policy.BaseDelay = policy.MaxDelay
	}
	if policy.MinTimeoutSec > MaxTimeoutSec {
		policy.MinTimeoutSec = MaxTimeoutSec
	}
	return policy
}

func isTransientHTTPStatus(code int) bool {
	switch code {
	case http.StatusRequestTimeout, // 408
		http.StatusTooManyRequests,     // 429
		http.StatusInternalServerError, // 500
		http.StatusBadGateway,          // 502
		http.StatusServiceUnavailable,  // 503
		http.StatusGatewayTimeout,      // 504
		520, 522, 524:                  // Cloudflare / edge gateway transient statuses
		return true
	default:
		return false
	}
}

func isTransientTransportErr(err error, reqCtxErr error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(reqCtxErr, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return true
		}
		if temp, ok := any(netErr).(interface{ Temporary() bool }); ok && temp.Temporary() {
			return true
		}
	}
	low := strings.ToLower(err.Error())
	for _, needle := range []string{
		"connection reset",
		"broken pipe",
		"tls handshake timeout",
		"server closed idle connection",
		"unexpected eof",
		"i/o timeout",
		"context deadline exceeded",
	} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	if strings.HasSuffix(low, ": eof") || low == "eof" {
		return true
	}
	return false
}

func isHTTPMaxTokensLimitError(httpErr *providerHTTPError) bool {
	if httpErr == nil || httpErr.StatusCode != http.StatusBadRequest {
		return false
	}
	low := strings.ToLower(httpErr.Message)
	for _, exact := range []string{
		"max_tokens",
		"max_completion_tokens",
		"maxoutputtokens",
		"max_output_tokens",
		"num_predict",
	} {
		if strings.Contains(low, exact) {
			return true
		}
	}
	if strings.Contains(low, "token") {
		for _, kw := range []string{
			"limit",
			"exceed",
			"maximum",
			"too large",
			"too high",
			"range",
			"at most",
			"less than",
			"must be <=",
		} {
			if strings.Contains(low, kw) {
				return true
			}
		}
	}
	return false
}

func nextMaxTokensStepDown(current int) (int, bool) {
	if current <= minMaxTokensStepDown {
		return current, false
	}
	for _, rung := range maxTokensStepDownLadder {
		if rung < current {
			return rung, true
		}
	}
	return minMaxTokensStepDown, true
}

func parseRetryAfter(header string, now time.Time) time.Duration {
	trimmed := strings.TrimSpace(header)
	if trimmed == "" {
		return 0
	}
	if secs, err := strconv.Atoi(trimmed); err == nil {
		if secs > 0 {
			return time.Duration(secs) * time.Second
		}
		return 0
	}
	if ts, err := http.ParseTime(trimmed); err == nil {
		if d := ts.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

func computeBackoffWithJitter(base, maxDelay time.Duration, attempt int) time.Duration {
	if base <= 0 {
		base = defaultRetryBaseDelay
	}
	if maxDelay <= 0 {
		maxDelay = defaultRetryMaxDelay
	}
	delay := base
	for i := 1; i < attempt; i++ {
		if delay >= maxDelay/2 {
			delay = maxDelay
			break
		}
		delay *= 2
	}
	if delay > maxDelay {
		delay = maxDelay
	}
	// Apply +/-20% jitter in [0.8, 1.2).
	factor := 0.8 + rand.Float64()*0.4
	jittered := time.Duration(float64(delay) * factor)
	if jittered > maxDelay {
		jittered = maxDelay
	}
	if jittered < 0 {
		jittered = 0
	}
	return jittered
}

func buildSystemUserMessages(systemPrompt, userPrompt string, images []ImageAttachment) []Message {
	return []Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: userPrompt, Images: images},
	}
}

func prepareMessagesForRequest(messages []Message) ([]Message, error) {
	if len(messages) == 0 {
		return nil, errors.New("at least one chat message is required")
	}
	out := make([]Message, len(messages))
	totalImages := 0
	var totalBytes int64
	for i, msg := range messages {
		role := strings.ToLower(strings.TrimSpace(msg.Role))
		if role == "" {
			role = "user"
		}
		var cleanImgs []ImageAttachment
		if len(msg.Images) > 0 {
			var err error
			cleanImgs, err = SanitizeImageAttachments(msg.Images)
			if err != nil {
				return nil, err
			}
			totalImages += len(cleanImgs)
			if totalImages > MaxImageAttachments {
				return nil, fmt.Errorf("too many image attachments across messages: %d (max %d)", totalImages, MaxImageAttachments)
			}
			for _, img := range cleanImgs {
				totalBytes += img.SizeBytes
			}
			if totalBytes > MaxImageTotalDecodedBytes {
				return nil, fmt.Errorf("total image attachment size %d exceeds maximum %d bytes (12 MiB)", totalBytes, MaxImageTotalDecodedBytes)
			}
		}
		out[i] = Message{
			Role:    role,
			Content: msg.Content,
			Images:  cleanImgs,
		}
	}
	return out, nil
}

func serializeOpenAIMessages(messages []Message) []map[string]any {
	out := make([]map[string]any, 0, len(messages))
	for _, msg := range messages {
		if len(msg.Images) == 0 {
			out = append(out, map[string]any{
				"role":    msg.Role,
				"content": msg.Content,
			})
			continue
		}
		parts := make([]map[string]any, 0, 1+len(msg.Images))
		parts = append(parts, map[string]any{
			"type": "text",
			"text": msg.Content,
		})
		for _, img := range msg.Images {
			parts = append(parts, map[string]any{
				"type": "image_url",
				"image_url": map[string]string{
					"url": "data:" + img.MimeType + ";base64," + img.DataBase64,
				},
			})
		}
		out = append(out, map[string]any{
			"role":    msg.Role,
			"content": parts,
		})
	}
	return out
}

func serializeAnthropicPayload(messages []Message) (systemPrompt string, out []map[string]any) {
	var sysParts []string
	out = make([]map[string]any, 0, len(messages))
	for _, msg := range messages {
		if msg.Role == "system" {
			if strings.TrimSpace(msg.Content) != "" {
				sysParts = append(sysParts, msg.Content)
			}
			continue
		}
		role := msg.Role
		if role != "assistant" {
			role = "user"
		}
		if len(msg.Images) == 0 {
			out = append(out, map[string]any{
				"role":    role,
				"content": msg.Content,
			})
			continue
		}
		blocks := make([]map[string]any, 0, 1+len(msg.Images))
		blocks = append(blocks, map[string]any{
			"type": "text",
			"text": msg.Content,
		})
		for _, img := range msg.Images {
			blocks = append(blocks, map[string]any{
				"type": "image",
				"source": map[string]string{
					"type":       "base64",
					"media_type": img.MimeType,
					"data":       img.DataBase64,
				},
			})
		}
		out = append(out, map[string]any{
			"role":    role,
			"content": blocks,
		})
	}
	return strings.Join(sysParts, "\n\n"), out
}

func serializeGeminiPayload(messages []Message) (systemPrompt string, contents []map[string]any) {
	var sysParts []string
	contents = make([]map[string]any, 0, len(messages))
	for _, msg := range messages {
		if msg.Role == "system" {
			if strings.TrimSpace(msg.Content) != "" {
				sysParts = append(sysParts, msg.Content)
			}
			continue
		}
		role := "user"
		if msg.Role == "assistant" || msg.Role == "model" {
			role = "model"
		}
		parts := make([]map[string]any, 0, 1+len(msg.Images))
		parts = append(parts, map[string]any{
			"text": msg.Content,
		})
		for _, img := range msg.Images {
			parts = append(parts, map[string]any{
				"inlineData": map[string]string{
					"mimeType": img.MimeType,
					"data":     img.DataBase64,
				},
			})
		}
		contents = append(contents, map[string]any{
			"role":  role,
			"parts": parts,
		})
	}
	return strings.Join(sysParts, "\n\n"), contents
}

func serializeOllamaMessages(messages []Message) []map[string]any {
	out := make([]map[string]any, 0, len(messages))
	for _, msg := range messages {
		entry := map[string]any{
			"role":    msg.Role,
			"content": msg.Content,
		}
		if len(msg.Images) > 0 {
			imgs := make([]string, 0, len(msg.Images))
			for _, img := range msg.Images {
				imgs = append(imgs, img.DataBase64)
			}
			entry["images"] = imgs
		}
		out = append(out, entry)
	}
	return out
}

func (c *Client) completeOnce(ctx context.Context, p ProviderConfig, baseURL *url.URL, systemPrompt, userPrompt string, secrets []string) (*CompletionResponse, error) {
	return c.completeOnceStream(ctx, p, baseURL, systemPrompt, userPrompt, secrets, nil)
}

func (c *Client) completeOnceStream(ctx context.Context, p ProviderConfig, baseURL *url.URL, systemPrompt, userPrompt string, secrets []string, onDelta StreamDeltaFunc) (*CompletionResponse, error) {
	return c.completeOnceMessagesStream(ctx, p, baseURL, buildSystemUserMessages(systemPrompt, userPrompt, nil), secrets, onDelta)
}

func (c *Client) completeOnceMessagesStream(ctx context.Context, p ProviderConfig, baseURL *url.URL, messages []Message, secrets []string, onDelta StreamDeltaFunc) (*CompletionResponse, error) {
	timeout := c.attemptTimeout(p)
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	wantStream := onDelta != nil && (p.Provider == ProviderOpenAICompat || p.Provider == ProviderCAPFreeRelay || p.Provider == ProviderAnthropic || p.Provider == ProviderOllama)

	var (
		endpoint string
		payload  []byte
		headers  = make(map[string]string)
		err      error
	)

	switch p.Provider {
	case ProviderOpenAICompat, ProviderCAPFreeRelay:
		endpoint = joinEndpoint(baseURL, "/chat/completions")
		body := map[string]any{
			"model":       p.Model,
			"messages":    serializeOpenAIMessages(messages),
			"max_tokens":  p.MaxTokens,
			"temperature": p.Temperature,
		}
		if wantStream {
			body["stream"] = true
		}
		payload, err = json.Marshal(body)
		if p.Provider == ProviderOpenAICompat && p.APIKey != "" {
			headers["Authorization"] = "Bearer " + p.APIKey
		}

	case ProviderAnthropic:
		endpoint = joinAnthropicEndpoint(baseURL)
		systemPrompt, anthropicMsgs := serializeAnthropicPayload(messages)
		body := map[string]any{
			"model":       p.Model,
			"max_tokens":  p.MaxTokens,
			"temperature": p.Temperature,
			"messages":    anthropicMsgs,
		}
		if strings.TrimSpace(systemPrompt) != "" {
			body["system"] = systemPrompt
		}
		if wantStream {
			body["stream"] = true
		}
		payload, err = json.Marshal(body)
		headers["anthropic-version"] = anthropicAPIVersion
		if p.APIKey != "" {
			headers["x-api-key"] = p.APIKey
		}

	case ProviderGemini:
		// Ensure no API key is ever transmitted via query parameters and model
		// cannot inject path traversal or query segments.
		endpoint, err = joinGeminiEndpoint(baseURL, p.Model)
		if err != nil {
			return nil, sanitizeProviderError(err, secrets...)
		}
		systemPrompt, geminiContents := serializeGeminiPayload(messages)
		body := map[string]any{
			"contents": geminiContents,
			"generationConfig": map[string]any{
				"maxOutputTokens": p.MaxTokens,
				"temperature":     p.Temperature,
			},
		}
		if strings.TrimSpace(systemPrompt) != "" {
			body["systemInstruction"] = map[string]any{
				"parts": []map[string]string{{"text": systemPrompt}},
			}
		}
		payload, err = json.Marshal(body)
		if p.APIKey != "" {
			headers["x-goog-api-key"] = p.APIKey
		}

	case ProviderOllama:
		endpoint = joinEndpoint(baseURL, "/api/chat")
		body := map[string]any{
			"model":    p.Model,
			"stream":   wantStream,
			"messages": serializeOllamaMessages(messages),
			"options": map[string]any{
				"temperature": p.Temperature,
				"num_predict": p.MaxTokens,
			},
		}
		payload, err = json.Marshal(body)
		if p.APIKey != "" {
			headers["Authorization"] = "Bearer " + p.APIKey
		}
	}
	if err != nil {
		return nil, sanitizeProviderError(fmt.Errorf("encode %s request: %w", p.Provider, err), secrets...)
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, sanitizeProviderError(fmt.Errorf("build HTTP request: %w", err), secrets...)
	}

	// Apply custom extra headers first (ignoring dangerous/reserved headers),
	// then enforce mandatory protocol headers.
	for k, v := range p.ExtraHeaders {
		kt := strings.TrimSpace(k)
		if kt == "" || strings.ContainsAny(kt, "\r\n") || strings.ContainsAny(v, "\r\n") {
			continue
		}
		low := strings.ToLower(kt)
		if low == "host" || low == "content-length" {
			continue
		}
		req.Header.Set(kt, v)
	}
	req.Header.Set("Content-Type", "application/json")
	if wantStream {
		if p.Provider == ProviderOllama {
			req.Header.Set("Accept", "application/x-ndjson, application/json")
		} else {
			req.Header.Set("Accept", "text/event-stream, application/json")
		}
	} else {
		req.Header.Set("Accept", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if p.Provider == ProviderCAPFreeRelay {
		if _, signErr := AttachFreeRelayHeaders(req.Header, req.Method, req.URL.Path, p.Model, payload, buildinfo.Version()); signErr != nil {
			return nil, sanitizeProviderError(signErr, secrets...)
		}
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		transient := ctx.Err() == nil && isTransientTransportErr(err, reqCtx.Err())
		timedOut := errors.Is(err, context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded)
		return nil, &providerTransportError{
			Message:   RedactLiteralSecrets(fmt.Sprintf("%s request failed: %v", p.Provider, err), secrets...),
			Transient: transient,
			Timeout:   timedOut,
		}
	}
	defer resp.Body.Close()

	var relayQuota *RelayQuotaInfo
	if p.Provider == ProviderCAPFreeRelay {
		relayQuota = ParseRelayQuotaHeaders(resp.Header)
		if relayQuota != nil {
			RecordLatestFreeRelayQuota(relayQuota)
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, readErr := readBoundedBody(resp.Body, maxResponseBodyBytes)
		if readErr != nil {
			transient := ctx.Err() == nil && isTransientTransportErr(readErr, reqCtx.Err())
			timedOut := errors.Is(readErr, context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded)
			return nil, &providerTransportError{
				Message:   RedactLiteralSecrets(fmt.Sprintf("read %s error response: %v", p.Provider, readErr), secrets...),
				Transient: transient,
				Timeout:   timedOut,
			}
		}
		if p.Provider == ProviderCAPFreeRelay {
			formatted := FormatFreeRelayQuotaError(resp.StatusCode, string(respBody), relayQuota)
			redactedMsg := RedactLiteralSecrets(formatted, secrets...)
			noRetry := resp.StatusCode == http.StatusTooManyRequests ||
				resp.StatusCode == http.StatusUnauthorized ||
				resp.StatusCode == http.StatusForbidden
			return nil, &providerHTTPError{
				Provider:   p.Provider,
				StatusCode: resp.StatusCode,
				Message:    redactedMsg,
				RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()),
				NoRetry:    noRetry,
			}
		}
		msg := extractAPIErrorMessage(respBody)
		if msg == "" {
			msg = strings.TrimSpace(string(respBody))
		}
		if len(msg) > maxErrorExcerptBytes {
			msg = truncatePrefixUTF8(msg, maxErrorExcerptBytes) + "..."
		}
		redactedMsg := RedactLiteralSecrets(msg, secrets...)
		return nil, &providerHTTPError{
			Provider:   p.Provider,
			StatusCode: resp.StatusCode,
			Message:    redactedMsg,
			RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()),
		}
	}

	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	useStream := wantStream && !strings.Contains(ct, "application/json")
	if useStream {
		parsed, streamErr := readProviderStreamResponse(p.Provider, ct, resp.Body, maxResponseBodyBytes, onDelta)
		if streamErr != nil {
			if ctx.Err() == nil && isTransientTransportErr(streamErr, reqCtx.Err()) {
				timedOut := errors.Is(streamErr, context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded)
				return nil, &providerTransportError{
					Message:   RedactLiteralSecrets(fmt.Sprintf("stream %s response: %v", p.Provider, streamErr), secrets...),
					Transient: true,
					Timeout:   timedOut,
				}
			}
			return nil, sanitizeProviderError(streamErr, secrets...)
		}
		return parsed, nil
	}

	respBody, err := readBoundedBody(resp.Body, maxResponseBodyBytes)
	if err != nil {
		transient := ctx.Err() == nil && isTransientTransportErr(err, reqCtx.Err())
		timedOut := errors.Is(err, context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded)
		return nil, &providerTransportError{
			Message:   RedactLiteralSecrets(fmt.Sprintf("read %s response: %v", p.Provider, err), secrets...),
			Transient: transient,
			Timeout:   timedOut,
		}
	}

	parsed, err := parseProviderResponse(p.Provider, respBody)
	if err != nil {
		return nil, sanitizeProviderError(err, secrets...)
	}
	return parsed, nil
}

// TestConnection performs a minimal prompt round-trip against profile to verify
// reachability, authentication, and model availability.
func (c *Client) TestConnection(ctx context.Context, profile ProviderConfig) TestConnectionResult {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	p := normalizeProfileDefaults(profile)
	secrets := collectProfileSecrets(p)
	if p.TimeoutSec > 30 {
		p.TimeoutSec = 30
	}
	p.MaxTokens = 256
	p.Temperature = 0

	res := TestConnectionResult{
		Provider: p.Provider,
		Model:    p.Model,
	}
	out, err := c.Complete(ctx, p, "You are a connectivity probe.", "Reply with exactly: OK")
	res.LatencyMs = time.Since(start).Milliseconds()
	if err != nil {
		res.OK = false
		res.Error = sanitizeProviderError(err, secrets...).Error()
		return res
	}
	res.OK = true
	res.PromptTokens = out.PromptTokens
	res.CompletionTokens = out.CompletionTokens
	reply := strings.TrimSpace(out.Content)
	if len(reply) > 120 {
		reply = truncatePrefixUTF8(reply, 120) + "..."
	}
	res.Reply = reply
	return res
}

func joinEndpoint(base *url.URL, suffix string) string {
	cp := *base
	basePath := strings.TrimRight(cp.Path, "/")
	if strings.HasSuffix(basePath, suffix) {
		cp.Path = basePath
	} else {
		cp.Path = basePath + suffix
	}
	return cp.String()
}

func joinAnthropicEndpoint(base *url.URL) string {
	cp := *base
	basePath := strings.TrimRight(cp.Path, "/")
	switch {
	case strings.HasSuffix(basePath, "/v1/messages"):
		cp.Path = basePath
	case strings.HasSuffix(basePath, "/v1"):
		cp.Path = basePath + "/messages"
	default:
		cp.Path = basePath + "/v1/messages"
	}
	return cp.String()
}

func joinGeminiEndpoint(base *url.URL, model string) (string, error) {
	cleanModel := strings.TrimPrefix(strings.TrimSpace(model), "models/")
	if cleanModel == "" || strings.ContainsAny(cleanModel, "/\\?#\r\n") || strings.Contains(cleanModel, "..") {
		return "", fmt.Errorf("invalid Gemini model name %q", model)
	}
	cp := *base
	cp.RawQuery = ""
	cp.Fragment = ""
	basePath := strings.TrimRight(cp.Path, "/")
	suffix := "/models/" + cleanModel + ":generateContent"
	if strings.HasSuffix(basePath, "/v1beta") {
		cp.Path = basePath + suffix
	} else {
		cp.Path = basePath + "/v1beta" + suffix
	}
	return cp.String(), nil
}

func readBoundedBody(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response body exceeded %d bytes limit", maxBytes)
	}
	return data, nil
}

func collectProfileSecrets(p ProviderConfig) []string {
	var secrets []string
	if k := strings.TrimSpace(p.APIKey); k != "" {
		secrets = append(secrets, k)
	}
	secrets = append(secrets, sensitiveExtraHeaderValues(p.ExtraHeaders)...)
	return secrets
}

func sanitizeProviderError(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	return errors.New(RedactLiteralSecrets(err.Error(), secrets...))
}

func extractAPIErrorMessage(body []byte) string {
	var envelope struct {
		Error any `json:"error"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil || envelope.Error == nil {
		return ""
	}
	switch typed := envelope.Error.(type) {
	case string:
		return strings.TrimSpace(typed)
	case map[string]any:
		if msg, ok := typed["message"].(string); ok && strings.TrimSpace(msg) != "" {
			return strings.TrimSpace(msg)
		}
	}
	return ""
}

// extractThinkTags extracts any <think>...</think> reasoning blocks from raw
// and returns the cleaned content (with think blocks stripped) alongside the
// extracted reasoning text.
func extractThinkTags(raw string) (content string, thinking string) {
	if raw == "" || !strings.Contains(strings.ToLower(raw), "<think") {
		return raw, ""
	}
	matches := thinkTagBlockRe.FindAllStringSubmatch(raw, -1)
	if len(matches) == 0 {
		return raw, ""
	}
	parts := make([]string, 0, len(matches))
	for _, m := range matches {
		if len(m) >= 2 {
			if t := strings.TrimSpace(m[1]); t != "" {
				parts = append(parts, t)
			}
		}
	}
	stripped := strings.TrimSpace(thinkTagBlockRe.ReplaceAllString(raw, ""))
	return stripped, combineThinking(parts...)
}

// combineThinking merges multiple reasoning fragments, skipping empty or
// duplicate entries and joining them with blank lines.
func combineThinking(parts ...string) string {
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		t := strings.TrimSpace(p)
		if t == "" {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return strings.Join(out, "\n\n")
}

func parseProviderResponse(provider string, body []byte) (*CompletionResponse, error) {
	switch provider {
	case ProviderOpenAICompat, ProviderCAPFreeRelay:
		var resp struct {
			Choices []struct {
				Message struct {
					Content          string `json:"content"`
					ReasoningContent string `json:"reasoning_content"`
					Reasoning        string `json:"reasoning"`
				} `json:"message"`
			} `json:"choices"`
			Usage struct {
				PromptTokens     int `json:"prompt_tokens"`
				CompletionTokens int `json:"completion_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("decode openai_compat response: %w", err)
		}
		if len(resp.Choices) == 0 {
			return nil, errors.New("openai_compat response contained no choices")
		}
		rawContent := resp.Choices[0].Message.Content
		rawReasoning := resp.Choices[0].Message.ReasoningContent
		if strings.TrimSpace(rawReasoning) == "" {
			rawReasoning = resp.Choices[0].Message.Reasoning
		}
		reasoning := strings.TrimSpace(rawReasoning)
		content, inlineThinking := extractThinkTags(rawContent)
		thinking := combineThinking(reasoning, inlineThinking)
		if strings.TrimSpace(content) == "" {
			if reasoning != "" {
				content = rawReasoning
			} else if inlineThinking != "" {
				content = inlineThinking
			}
		}
		if strings.TrimSpace(content) == "" {
			return nil, errors.New("openai_compat response contained empty message content")
		}
		return &CompletionResponse{
			Content:          content,
			Thinking:         thinking,
			PromptTokens:     resp.Usage.PromptTokens,
			CompletionTokens: resp.Usage.CompletionTokens,
		}, nil

	case ProviderAnthropic:
		var resp struct {
			Content []struct {
				Type     string `json:"type"`
				Text     string `json:"text"`
				Thinking string `json:"thinking"`
			} `json:"content"`
			Usage struct {
				InputTokens  int `json:"input_tokens"`
				OutputTokens int `json:"output_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("decode anthropic response: %w", err)
		}
		var b strings.Builder
		var thinkParts []string
		for _, blk := range resp.Content {
			switch blk.Type {
			case "thinking":
				if t := strings.TrimSpace(blk.Thinking); t != "" {
					thinkParts = append(thinkParts, t)
				} else if t := strings.TrimSpace(blk.Text); t != "" {
					thinkParts = append(thinkParts, t)
				}
			case "text", "":
				b.WriteString(blk.Text)
			}
		}
		content, inlineThinking := extractThinkTags(b.String())
		if inlineThinking != "" {
			thinkParts = append(thinkParts, inlineThinking)
		}
		if strings.TrimSpace(content) == "" {
			return nil, errors.New("anthropic response contained no text content")
		}
		return &CompletionResponse{
			Content:          content,
			Thinking:         combineThinking(thinkParts...),
			PromptTokens:     resp.Usage.InputTokens,
			CompletionTokens: resp.Usage.OutputTokens,
		}, nil

	case ProviderGemini:
		var resp struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text    string `json:"text"`
						Thought bool   `json:"thought"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
			UsageMetadata struct {
				PromptTokenCount     int `json:"promptTokenCount"`
				CandidatesTokenCount int `json:"candidatesTokenCount"`
			} `json:"usageMetadata"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("decode gemini response: %w", err)
		}
		if len(resp.Candidates) == 0 {
			return nil, errors.New("gemini response contained no candidates")
		}
		var b strings.Builder
		var thinkParts []string
		for _, part := range resp.Candidates[0].Content.Parts {
			if part.Thought {
				if t := strings.TrimSpace(part.Text); t != "" {
					thinkParts = append(thinkParts, t)
				}
				continue
			}
			b.WriteString(part.Text)
		}
		content, inlineThinking := extractThinkTags(b.String())
		if inlineThinking != "" {
			thinkParts = append(thinkParts, inlineThinking)
		}
		if strings.TrimSpace(content) == "" {
			return nil, errors.New("gemini response contained empty candidate text")
		}
		return &CompletionResponse{
			Content:          content,
			Thinking:         combineThinking(thinkParts...),
			PromptTokens:     resp.UsageMetadata.PromptTokenCount,
			CompletionTokens: resp.UsageMetadata.CandidatesTokenCount,
		}, nil

	case ProviderOllama:
		var resp struct {
			Message struct {
				Content  string `json:"content"`
				Thinking string `json:"thinking"`
			} `json:"message"`
			PromptEvalCount int `json:"prompt_eval_count"`
			EvalCount       int `json:"eval_count"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("decode ollama response: %w", err)
		}
		rawContent := resp.Message.Content
		modelThinking := strings.TrimSpace(resp.Message.Thinking)
		content, inlineThinking := extractThinkTags(rawContent)
		thinking := combineThinking(modelThinking, inlineThinking)
		if strings.TrimSpace(content) == "" {
			if modelThinking != "" {
				content = resp.Message.Thinking
			} else if inlineThinking != "" {
				content = inlineThinking
			}
		}
		if strings.TrimSpace(content) == "" {
			return nil, errors.New("ollama response contained empty message content")
		}
		return &CompletionResponse{
			Content:          content,
			Thinking:         thinking,
			PromptTokens:     resp.PromptEvalCount,
			CompletionTokens: resp.EvalCount,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported AI provider %q", provider)
	}
}

// ==================== Streaming SSE / NDJSON Parsers ====================

// thinkStreamSplitter splits incremental content chunks into thinking vs content
// streams across arbitrary <think>...</think> tag boundaries.
type thinkStreamSplitter struct {
	inThink bool
	pending string
}

func (s *thinkStreamSplitter) Feed(chunk string) (thinkingDelta, contentDelta string) {
	if chunk == "" {
		return "", ""
	}
	s.pending += chunk
	var thinkOut, contentOut strings.Builder

	for len(s.pending) > 0 {
		low := strings.ToLower(s.pending)
		if !s.inThink {
			idx := strings.Index(low, "<think")
			if idx >= 0 {
				if idx > 0 {
					contentOut.WriteString(s.pending[:idx])
				}
				after := s.pending[idx:]
				gt := strings.IndexByte(after, '>')
				if gt < 0 {
					if len(after) > 64 {
						// Not a real <think> tag; flush as content.
						contentOut.WriteString(after)
						s.pending = ""
					} else {
						s.pending = after
					}
					break
				}
				// Verify tag name boundary: "<think>" or "<think ...>"
				if len(after) > 6 && after[6] != '>' && after[6] != ' ' && after[6] != '\t' && after[6] != '\n' && after[6] != '\r' {
					contentOut.WriteString(after[:gt+1])
					s.pending = after[gt+1:]
					continue
				}
				s.inThink = true
				s.pending = after[gt+1:]
				continue
			}
			keep := partialTagSuffixLen(low, "<think")
			if keep < len(s.pending) {
				contentOut.WriteString(s.pending[:len(s.pending)-keep])
				s.pending = s.pending[len(s.pending)-keep:]
			}
			break
		}

		// Currently inside <think>...</think>.
		idx := strings.Index(low, "</think>")
		if idx >= 0 {
			if idx > 0 {
				thinkOut.WriteString(s.pending[:idx])
			}
			s.inThink = false
			s.pending = s.pending[idx+len("</think>"):]
			continue
		}
		keep := partialTagSuffixLen(low, "</think>")
		if keep < len(s.pending) {
			thinkOut.WriteString(s.pending[:len(s.pending)-keep])
			s.pending = s.pending[len(s.pending)-keep:]
		}
		break
	}
	return thinkOut.String(), contentOut.String()
}

func (s *thinkStreamSplitter) Flush() (thinkingDelta, contentDelta string) {
	if s.pending == "" {
		return "", ""
	}
	rem := s.pending
	s.pending = ""
	if s.inThink {
		return rem, ""
	}
	return "", rem
}

func partialTagSuffixLen(low, tag string) int {
	maxCheck := min(len(low), len(tag)-1)
	for n := maxCheck; n >= 1; n-- {
		if strings.HasSuffix(low, tag[:n]) {
			return n
		}
	}
	return 0
}

type boundedStreamReader struct {
	br        *bufio.Reader
	maxBytes  int64
	readBytes int64
}

func newBoundedStreamReader(r io.Reader, maxBytes int64) *boundedStreamReader {
	return &boundedStreamReader{
		br:       bufio.NewReaderSize(r, 16*1024),
		maxBytes: maxBytes,
	}
}

func (r *boundedStreamReader) ReadLine() (string, error) {
	line, err := r.br.ReadString('\n')
	r.readBytes += int64(len(line))
	if r.readBytes > r.maxBytes {
		return "", fmt.Errorf("stream response body exceeded %d bytes limit", r.maxBytes)
	}
	return line, err
}

func (r *boundedStreamReader) ReadAllRemaining() ([]byte, error) {
	remLimit := r.maxBytes - r.readBytes
	if remLimit < 0 {
		return nil, fmt.Errorf("response body exceeded %d bytes limit", r.maxBytes)
	}
	return readBoundedBody(r.br, remLimit)
}

func peekFirstNonSpaceByte(br *bufio.Reader) (byte, error) {
	for {
		b, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		switch b {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			_ = br.UnreadByte()
			return b, nil
		}
	}
}

func readProviderStreamResponse(provider, contentType string, body io.Reader, maxBytes int64, onDelta StreamDeltaFunc) (*CompletionResponse, error) {
	sr := newBoundedStreamReader(body, maxBytes)

	// Transparent fallback for servers that omit Content-Type (or send non-SSE JSON).
	if (provider == ProviderOpenAICompat || provider == ProviderCAPFreeRelay || provider == ProviderAnthropic) && !strings.Contains(contentType, "text/event-stream") {
		first, err := peekFirstNonSpaceByte(sr.br)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("%s stream response was empty", provider)
			}
			return nil, err
		}
		if first == '{' {
			all, readErr := sr.ReadAllRemaining()
			if readErr != nil {
				return nil, readErr
			}
			return parseProviderResponse(provider, all)
		}
	}

	switch provider {
	case ProviderOpenAICompat, ProviderCAPFreeRelay:
		return parseOpenAISSEStream(sr, onDelta)
	case ProviderAnthropic:
		return parseAnthropicSSEStream(sr, onDelta)
	case ProviderOllama:
		return parseOllamaNDJSONStream(sr, onDelta)
	default:
		all, err := sr.ReadAllRemaining()
		if err != nil {
			return nil, err
		}
		return parseProviderResponse(provider, all)
	}
}

func parseOpenAISSEStream(sr *boundedStreamReader, onDelta StreamDeltaFunc) (*CompletionResponse, error) {
	var (
		contentBuf   strings.Builder
		thinkingBuf  strings.Builder
		splitter     thinkStreamSplitter
		promptTokens int
		compTokens   int
	)

	emit := func(th, ct string) {
		if th != "" {
			thinkingBuf.WriteString(th)
		}
		if ct != "" {
			contentBuf.WriteString(ct)
		}
		if onDelta != nil && (th != "" || ct != "") {
			onDelta(th, ct)
		}
	}

	for {
		line, err := sr.ReadLine()
		if line != "" {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "data:") {
				payload := strings.TrimSpace(strings.TrimPrefix(trimmed, "data:"))
				if payload == "[DONE]" {
					break
				}
				if payload != "" {
					var chunk struct {
						Choices []struct {
							Delta struct {
								Content          string `json:"content"`
								ReasoningContent string `json:"reasoning_content"`
								Reasoning        string `json:"reasoning"`
							} `json:"delta"`
							Message struct {
								Content          string `json:"content"`
								ReasoningContent string `json:"reasoning_content"`
								Reasoning        string `json:"reasoning"`
							} `json:"message"`
						} `json:"choices"`
						Usage *struct {
							PromptTokens     int `json:"prompt_tokens"`
							CompletionTokens int `json:"completion_tokens"`
						} `json:"usage"`
					}
					if json.Unmarshal([]byte(payload), &chunk) == nil {
						if chunk.Usage != nil {
							if chunk.Usage.PromptTokens > 0 {
								promptTokens = chunk.Usage.PromptTokens
							}
							if chunk.Usage.CompletionTokens > 0 {
								compTokens = chunk.Usage.CompletionTokens
							}
						}
						if len(chunk.Choices) > 0 {
							d := chunk.Choices[0].Delta
							m := chunk.Choices[0].Message
							reasonDelta := d.ReasoningContent
							if reasonDelta == "" {
								reasonDelta = d.Reasoning
							}
							if reasonDelta == "" {
								reasonDelta = m.ReasoningContent
								if reasonDelta == "" {
									reasonDelta = m.Reasoning
								}
							}
							if reasonDelta != "" {
								emit(reasonDelta, "")
							}
							rawContent := d.Content
							if rawContent == "" {
								rawContent = m.Content
							}
							if rawContent != "" {
								th, ct := splitter.Feed(rawContent)
								emit(th, ct)
							}
						}
					}
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
	}

	thRem, ctRem := splitter.Flush()
	emit(thRem, ctRem)

	content := contentBuf.String()
	thinking := strings.TrimSpace(thinkingBuf.String())
	if strings.TrimSpace(content) == "" && thinking != "" {
		content = thinking
	}
	if strings.TrimSpace(content) == "" {
		return nil, errors.New("openai_compat stream response contained empty message content")
	}
	return &CompletionResponse{
		Content:          content,
		Thinking:         thinking,
		PromptTokens:     promptTokens,
		CompletionTokens: compTokens,
	}, nil
}

func parseAnthropicSSEStream(sr *boundedStreamReader, onDelta StreamDeltaFunc) (*CompletionResponse, error) {
	var (
		contentBuf   strings.Builder
		thinkingBuf  strings.Builder
		splitter     thinkStreamSplitter
		promptTokens int
		compTokens   int
	)

	emit := func(th, ct string) {
		if th != "" {
			thinkingBuf.WriteString(th)
		}
		if ct != "" {
			contentBuf.WriteString(ct)
		}
		if onDelta != nil && (th != "" || ct != "") {
			onDelta(th, ct)
		}
	}

	for {
		line, err := sr.ReadLine()
		if line != "" {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "data:") {
				payload := strings.TrimSpace(strings.TrimPrefix(trimmed, "data:"))
				if payload != "" && payload != "[DONE]" {
					var ev struct {
						Type    string `json:"type"`
						Message *struct {
							Usage *struct {
								InputTokens  int `json:"input_tokens"`
								OutputTokens int `json:"output_tokens"`
							} `json:"usage"`
						} `json:"message"`
						Delta *struct {
							Type     string `json:"type"`
							Text     string `json:"text"`
							Thinking string `json:"thinking"`
						} `json:"delta"`
						Usage *struct {
							InputTokens  int `json:"input_tokens"`
							OutputTokens int `json:"output_tokens"`
						} `json:"usage"`
					}
					if json.Unmarshal([]byte(payload), &ev) == nil {
						switch ev.Type {
						case "message_start":
							if ev.Message != nil && ev.Message.Usage != nil {
								if ev.Message.Usage.InputTokens > 0 {
									promptTokens = ev.Message.Usage.InputTokens
								}
								if ev.Message.Usage.OutputTokens > 0 {
									compTokens = ev.Message.Usage.OutputTokens
								}
							}
						case "message_delta":
							if ev.Usage != nil {
								if ev.Usage.InputTokens > 0 {
									promptTokens = ev.Usage.InputTokens
								}
								if ev.Usage.OutputTokens > 0 {
									compTokens = ev.Usage.OutputTokens
								}
							}
						case "content_block_delta":
							if ev.Delta != nil {
								switch ev.Delta.Type {
								case "thinking_delta":
									if ev.Delta.Thinking != "" {
										emit(ev.Delta.Thinking, "")
									}
								case "text_delta":
									if ev.Delta.Text != "" {
										th, ct := splitter.Feed(ev.Delta.Text)
										emit(th, ct)
									}
								}
							}
						case "message_stop":
							err = io.EOF
						}
					}
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
	}

	thRem, ctRem := splitter.Flush()
	emit(thRem, ctRem)

	content := contentBuf.String()
	thinking := strings.TrimSpace(thinkingBuf.String())
	if strings.TrimSpace(content) == "" {
		return nil, errors.New("anthropic stream response contained no text content")
	}
	return &CompletionResponse{
		Content:          content,
		Thinking:         thinking,
		PromptTokens:     promptTokens,
		CompletionTokens: compTokens,
	}, nil
}

func parseOllamaNDJSONStream(sr *boundedStreamReader, onDelta StreamDeltaFunc) (*CompletionResponse, error) {
	var (
		contentBuf   strings.Builder
		thinkingBuf  strings.Builder
		splitter     thinkStreamSplitter
		promptTokens int
		compTokens   int
	)

	emit := func(th, ct string) {
		if th != "" {
			thinkingBuf.WriteString(th)
		}
		if ct != "" {
			contentBuf.WriteString(ct)
		}
		if onDelta != nil && (th != "" || ct != "") {
			onDelta(th, ct)
		}
	}

	for {
		line, err := sr.ReadLine()
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			var chunk struct {
				Message struct {
					Content  string `json:"content"`
					Thinking string `json:"thinking"`
				} `json:"message"`
				Done            bool `json:"done"`
				PromptEvalCount int  `json:"prompt_eval_count"`
				EvalCount       int  `json:"eval_count"`
			}
			if json.Unmarshal([]byte(trimmed), &chunk) == nil {
				if chunk.Message.Thinking != "" {
					emit(chunk.Message.Thinking, "")
				}
				if chunk.Message.Content != "" {
					th, ct := splitter.Feed(chunk.Message.Content)
					emit(th, ct)
				}
				if chunk.PromptEvalCount > 0 {
					promptTokens = chunk.PromptEvalCount
				}
				if chunk.EvalCount > 0 {
					compTokens = chunk.EvalCount
				}
				if chunk.Done {
					break
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
	}

	thRem, ctRem := splitter.Flush()
	emit(thRem, ctRem)

	content := contentBuf.String()
	thinking := strings.TrimSpace(thinkingBuf.String())
	if strings.TrimSpace(content) == "" && thinking != "" {
		content = thinking
	}
	if strings.TrimSpace(content) == "" {
		return nil, errors.New("ollama stream response contained empty message content")
	}
	return &CompletionResponse{
		Content:          content,
		Thinking:         thinking,
		PromptTokens:     promptTokens,
		CompletionTokens: compTokens,
	}, nil
}
