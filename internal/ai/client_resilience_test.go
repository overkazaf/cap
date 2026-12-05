package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeTimeoutNetErr struct {
	msg     string
	timeout bool
	temp    bool
}

func (e fakeTimeoutNetErr) Error() string   { return e.msg }
func (e fakeTimeoutNetErr) Timeout() bool   { return e.timeout }
func (e fakeTimeoutNetErr) Temporary() bool { return e.temp }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func okOpenAIJSON(content string) string {
	return fmt.Sprintf(`{"choices":[{"message":{"content":%q}}],"usage":{"prompt_tokens":12,"completion_tokens":8}}`, content)
}

func TestIsTransientAIErrorAndRetryAfterParsing(t *testing.T) {
	transientStatuses := []int{408, 429, 500, 502, 503, 504, 520, 522, 524}
	for _, code := range transientStatuses {
		err := &providerHTTPError{Provider: ProviderOpenAICompat, StatusCode: code, Message: "temporary failure"}
		tr, gotCode := IsTransientAIError(err)
		if !tr || gotCode != code {
			t.Errorf("IsTransientAIError(HTTP %d) = (%v, %d), want (true, %d)", code, tr, gotCode, code)
		}
	}

	nonTransientStatuses := []int{400, 401, 403, 404, 422}
	for _, code := range nonTransientStatuses {
		err := &providerHTTPError{Provider: ProviderOpenAICompat, StatusCode: code, Message: "client failure"}
		tr, gotCode := IsTransientAIError(err)
		if tr || gotCode != code {
			t.Errorf("IsTransientAIError(HTTP %d) = (%v, %d), want (false, %d)", code, tr, gotCode, code)
		}
	}

	transientNetErrs := []error{
		io.EOF,
		io.ErrUnexpectedEOF,
		context.DeadlineExceeded,
		fakeTimeoutNetErr{msg: "i/o timeout", timeout: true},
		fakeTimeoutNetErr{msg: "temporary dns hiccup", temp: true},
		errors.New("read tcp 127.0.0.1: connection reset by peer"),
		errors.New("write tcp: broken pipe"),
		errors.New("net/http: TLS handshake timeout"),
		errors.New("http: server closed idle connection"),
	}
	for _, err := range transientNetErrs {
		tr, code := IsTransientAIError(err)
		if !tr || code != 0 {
			t.Errorf("IsTransientAIError(%q) = (%v, %d), want (true, 0)", err, tr, code)
		}
	}

	if tr, code := IsTransientAIError(context.Canceled); tr || code != 0 {
		t.Errorf("IsTransientAIError(context.Canceled) = (%v, %d), want (false, 0)", tr, code)
	}
	if tr, code := IsTransientAIError(nil); tr || code != 0 {
		t.Errorf("IsTransientAIError(nil) = (%v, %d), want (false, 0)", tr, code)
	}

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	if d := parseRetryAfter("7", now); d != 7*time.Second {
		t.Errorf("parseRetryAfter(7) = %v, want 7s", d)
	}
	httpDate := now.Add(15 * time.Second).Format(http.TimeFormat)
	if d := parseRetryAfter(httpDate, now); d != 15*time.Second {
		t.Errorf("parseRetryAfter(HTTP-date) = %v, want 15s", d)
	}
	if d := parseRetryAfter("not-a-date", now); d != 0 {
		t.Errorf("parseRetryAfter(invalid) = %v, want 0", d)
	}
}

func TestCompleteResilient_429RetryAfter(t *testing.T) {
	var attempts atomic.Int32
	baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		switch n {
		case 1:
			w.Header().Set("Retry-After", "10") // capped by MaxDelay=30ms
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"message":"rate limit hit"}}`))
		case 2:
			future := time.Now().UTC().Add(5 * time.Second).Format(http.TimeFormat)
			w.Header().Set("Retry-After", future) // capped by MaxDelay=30ms
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"message":"rate limit hit again"}}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(okOpenAIJSON("recovered-after-429")))
		}
	}))

	client := NewClient()
	attach(client)

	var (
		mu      sync.Mutex
		retries []struct {
			attempt int
			code    int
			wait    time.Duration
		}
	)
	policy := RetryPolicy{
		MaxRetries: 4,
		BaseDelay:  5 * time.Millisecond,
		MaxDelay:   30 * time.Millisecond,
		OnRetry: func(attempt int, statusCode int, reason string, wait time.Duration) {
			mu.Lock()
			defer mu.Unlock()
			retries = append(retries, struct {
				attempt int
				code    int
				wait    time.Duration
			}{attempt: attempt, code: statusCode, wait: wait})
		},
	}

	prof := ProviderConfig{
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL + "/v1",
		APIKey:   "sk-test-429-key-1234567890",
		Model:    "gpt-4.1",
	}
	resp, err := client.CompleteResilient(context.Background(), prof, "sys", "usr", policy)
	if err != nil {
		t.Fatalf("CompleteResilient: %v", err)
	}
	if resp.Content != "recovered-after-429" {
		t.Fatalf("Content = %q, want recovered-after-429", resp.Content)
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("attempts = %d, want 3", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(retries) != 2 {
		t.Fatalf("OnRetry calls = %d, want 2", len(retries))
	}
	for i, r := range retries {
		if r.attempt != i+1 || r.code != http.StatusTooManyRequests {
			t.Errorf("retry[%d] = %+v, want attempt=%d code=429", i, r, i+1)
		}
		if r.wait != 30*time.Millisecond {
			t.Errorf("retry[%d].wait = %v, want 30ms (capped Retry-After)", i, r.wait)
		}
	}
}

func TestCompleteResilient_503BackoffRecovery(t *testing.T) {
	var attempts atomic.Int32
	baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"service temporarily unavailable"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(okOpenAIJSON("recovered-after-503")))
	}))

	client := NewClient()
	attach(client)

	var waits []time.Duration
	policy := RetryPolicy{
		MaxRetries: 3,
		BaseDelay:  15 * time.Millisecond,
		MaxDelay:   200 * time.Millisecond,
		OnRetry: func(attempt int, statusCode int, reason string, wait time.Duration) {
			if statusCode != http.StatusServiceUnavailable {
				t.Errorf("unexpected statusCode %d", statusCode)
			}
			waits = append(waits, wait)
		},
	}

	prof := ProviderConfig{
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL + "/v1",
		APIKey:   "sk-test-503-key-1234567890",
		Model:    "gpt-4.1",
	}
	resp, err := client.CompleteResilient(context.Background(), prof, "sys", "usr", policy)
	if err != nil {
		t.Fatalf("CompleteResilient: %v", err)
	}
	if resp.Content != "recovered-after-503" {
		t.Fatalf("Content = %q, want recovered-after-503", resp.Content)
	}
	if len(waits) != 2 {
		t.Fatalf("len(waits) = %d, want 2", len(waits))
	}
	// Attempt 1 base = 15ms (±20% => 12ms..18ms); Attempt 2 base = 30ms (±20% => 24ms..36ms).
	if waits[0] < 10*time.Millisecond || waits[0] > 20*time.Millisecond {
		t.Errorf("waits[0] = %v, outside expected jittered window around 15ms", waits[0])
	}
	if waits[1] < 22*time.Millisecond || waits[1] > 40*time.Millisecond {
		t.Errorf("waits[1] = %v, outside expected jittered window around 30ms", waits[1])
	}
}

func TestCompleteResilient_NonRetryable401FastFail(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
		t.Run(fmt.Sprintf("HTTP_%d", status), func(t *testing.T) {
			var attempts atomic.Int32
			baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"error":{"message":"auth or missing endpoint"}}`))
			}))

			client := NewClient()
			attach(client)

			retryCalled := false
			prof := ProviderConfig{
				Provider: ProviderOpenAICompat,
				BaseURL:  baseURL + "/v1",
				APIKey:   "sk-bad-key-1234567890",
				Model:    "gpt-4.1",
			}
			_, err := client.CompleteResilient(context.Background(), prof, "sys", "usr", RetryPolicy{
				MaxRetries: 4,
				BaseDelay:  5 * time.Millisecond,
				MaxDelay:   20 * time.Millisecond,
				OnRetry: func(int, int, string, time.Duration) {
					retryCalled = true
				},
			})
			if err == nil {
				t.Fatalf("expected error for HTTP %d", status)
			}
			if attempts.Load() != 1 {
				t.Fatalf("attempts = %d, want 1 (fast-fail without retry)", attempts.Load())
			}
			if retryCalled {
				t.Fatalf("OnRetry should not be invoked on HTTP %d", status)
			}
			if tr, code := IsTransientAIError(err); tr || code != status {
				t.Fatalf("IsTransientAIError = (%v, %d), want (false, %d)", tr, code, status)
			}
		})
	}

	// Verify NoRetry disables retries even on HTTP 503.
	var noRetryAttempts atomic.Int32
	baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		noRetryAttempts.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"message":"down"}}`))
	}))
	client := NewClient()
	attach(client)
	_, err := client.CompleteResilient(context.Background(), ProviderConfig{
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL + "/v1",
		Model:    "gpt-4.1",
	}, "sys", "usr", RetryPolicy{NoRetry: true})
	if err == nil {
		t.Fatalf("expected error with NoRetry=true")
	}
	if noRetryAttempts.Load() != 1 {
		t.Fatalf("NoRetry attempts = %d, want 1", noRetryAttempts.Load())
	}
}

func TestCompleteResilient_HTTP400MaxTokensStepDown(t *testing.T) {
	var (
		mu         sync.Mutex
		seenTokens []int
	)
	baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			MaxTokens int `json:"max_tokens"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request body: %v", err)
		}
		mu.Lock()
		seenTokens = append(seenTokens, body.MaxTokens)
		mu.Unlock()

		if body.MaxTokens > 8192 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"invalid max_tokens: exceeds model limit of 8192"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(okOpenAIJSON("stepped-down-ok")))
	}))

	client := NewClient()
	attach(client)

	var retryReasons []string
	prof := ProviderConfig{
		Provider:  ProviderOpenAICompat,
		BaseURL:   baseURL + "/v1",
		APIKey:    "sk-stepdown-key-1234567890",
		Model:     "gpt-4.1",
		MaxTokens: 32768,
	}
	resp, err := client.CompleteResilient(context.Background(), prof, "sys", "usr", RetryPolicy{
		MaxRetries: 2,
		BaseDelay:  5 * time.Millisecond,
		MaxDelay:   20 * time.Millisecond,
		OnRetry: func(attempt int, statusCode int, reason string, wait time.Duration) {
			if statusCode != http.StatusBadRequest {
				t.Errorf("expected statusCode 400 on step-down, got %d", statusCode)
			}
			retryReasons = append(retryReasons, reason)
		},
	})
	if err != nil {
		t.Fatalf("CompleteResilient: %v", err)
	}
	if resp.Content != "stepped-down-ok" {
		t.Fatalf("Content = %q, want stepped-down-ok", resp.Content)
	}

	mu.Lock()
	gotTokens := append([]int(nil), seenTokens...)
	mu.Unlock()
	wantTokens := []int{32768, 16384, 8192}
	if len(gotTokens) != len(wantTokens) {
		t.Fatalf("seen max_tokens = %v, want %v", gotTokens, wantTokens)
	}
	for i := range wantTokens {
		if gotTokens[i] != wantTokens[i] {
			t.Fatalf("seen max_tokens[%d] = %d, want %d (all=%v)", i, gotTokens[i], wantTokens[i], gotTokens)
		}
	}
	if len(retryReasons) != 2 {
		t.Fatalf("expected 2 OnRetry callbacks for step-down, got %d", len(retryReasons))
	}

	// Non-token HTTP 400 must NOT retry.
	var nonTokenAttempts atomic.Int32
	nonTokenURL, attachNonToken := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonTokenAttempts.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"message":"invalid model name"}}`))
	}))
	client2 := NewClient()
	attachNonToken(client2)
	_, err = client2.CompleteResilient(context.Background(), ProviderConfig{
		Provider:  ProviderOpenAICompat,
		BaseURL:   nonTokenURL + "/v1",
		Model:     "bad-model",
		MaxTokens: 32768,
	}, "sys", "usr", RetryPolicy{MaxRetries: 3, BaseDelay: 5 * time.Millisecond})
	if err == nil {
		t.Fatalf("expected error for non-token HTTP 400")
	}
	if nonTokenAttempts.Load() != 1 {
		t.Fatalf("non-token HTTP 400 attempts = %d, want 1", nonTokenAttempts.Load())
	}
}

func TestCompleteResilient_PerAttemptTimeoutRetryAndParentCancel(t *testing.T) {
	t.Run("per_attempt_timeout_recovers", func(t *testing.T) {
		var attempts atomic.Int32
		baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			if n == 1 {
				select {
				case <-time.After(250 * time.Millisecond):
				case <-r.Context().Done():
					return
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(okOpenAIJSON("recovered-after-timeout")))
		}))

		client := NewClient()
		attach(client)
		client.attemptTimeoutOverride = 45 * time.Millisecond

		var retryCount atomic.Int32
		prof := ProviderConfig{
			Provider:   ProviderOpenAICompat,
			BaseURL:    baseURL + "/v1",
			Model:      "gpt-4.1",
			TimeoutSec: 30,
		}
		resp, err := client.CompleteResilient(context.Background(), prof, "sys", "usr", RetryPolicy{
			MaxRetries:    2,
			BaseDelay:     10 * time.Millisecond,
			MaxDelay:      30 * time.Millisecond,
			MinTimeoutSec: DefaultResilientAgentTimeoutSec,
			OnRetry: func(attempt int, statusCode int, reason string, wait time.Duration) {
				retryCount.Add(1)
			},
		})
		if err != nil {
			t.Fatalf("CompleteResilient: %v", err)
		}
		if resp.Content != "recovered-after-timeout" {
			t.Fatalf("Content = %q, want recovered-after-timeout", resp.Content)
		}
		if attempts.Load() != 2 || retryCount.Load() != 1 {
			t.Fatalf("attempts=%d retryCount=%d, want 2 and 1", attempts.Load(), retryCount.Load())
		}
	})

	t.Run("parent_ctx_cancel_aborts_backoff", func(t *testing.T) {
		var attempts atomic.Int32
		baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"overloaded"}}`))
		}))

		client := NewClient()
		attach(client)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		start := time.Now()
		_, err := client.CompleteResilient(ctx, ProviderConfig{
			Provider: ProviderOpenAICompat,
			BaseURL:  baseURL + "/v1",
			Model:    "gpt-4.1",
		}, "sys", "usr", RetryPolicy{
			MaxRetries: 4,
			BaseDelay:  5 * time.Second,
			MaxDelay:   10 * time.Second,
			OnRetry: func(int, int, string, time.Duration) {
				cancel()
			},
		})
		elapsed := time.Since(start)
		if err == nil {
			t.Fatalf("expected cancellation error")
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("cancellation waited too long (%v); backoff should abort immediately", elapsed)
		}
		if attempts.Load() != 1 {
			t.Fatalf("attempts = %d, want 1 after parent cancel", attempts.Load())
		}
	})

	t.Run("min_timeout_floor_applied", func(t *testing.T) {
		p := normalizeProfileDefaults(ProviderConfig{TimeoutSec: 30})
		pol := normalizeRetryPolicy(RetryPolicy{MinTimeoutSec: DefaultResilientAgentTimeoutSec})
		if pol.MinTimeoutSec != 180 {
			t.Fatalf("MinTimeoutSec = %d, want 180", pol.MinTimeoutSec)
		}
		if p.TimeoutSec >= pol.MinTimeoutSec {
			t.Fatalf("expected baseline profile timeout %d < %d", p.TimeoutSec, pol.MinTimeoutSec)
		}
	})
}

func TestCompleteResilient_TransientNetworkErrorsRetry(t *testing.T) {
	var attempts atomic.Int32
	client := NewClient()
	client.httpClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		n := attempts.Add(1)
		switch n {
		case 1:
			return nil, io.ErrUnexpectedEOF
		case 2:
			return nil, errors.New("read tcp 10.0.0.1: connection reset by peer")
		default:
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewBufferString(okOpenAIJSON("recovered-net-err"))),
			}, nil
		}
	})

	resp, err := client.CompleteResilient(context.Background(), ProviderConfig{
		Provider: ProviderOpenAICompat,
		BaseURL:  "https://api.example.invalid/v1",
		Model:    "gpt-4.1",
	}, "sys", "usr", RetryPolicy{
		MaxRetries: 4,
		BaseDelay:  5 * time.Millisecond,
		MaxDelay:   20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("CompleteResilient: %v", err)
	}
	if resp.Content != "recovered-net-err" {
		t.Fatalf("Content = %q, want recovered-net-err", resp.Content)
	}
	if attempts.Load() != 3 {
		t.Fatalf("attempts = %d, want 3", attempts.Load())
	}
}

func TestCompleteResilient_SecretRedactionAndRace(t *testing.T) {
	const (
		apiSecret    = "sk-resilient-supersecret-999999"
		headerSecret = "custom-header-secret-token-777777"
	)

	var attempts atomic.Int32
	baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = fmt.Fprintf(w, `{"error":{"message":"transient leak %s and %s"}}`, apiSecret, headerSecret)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprintf(w, `{"error":{"message":"unauthorized leak %s and %s"}}`, apiSecret, headerSecret)
	}))

	client := NewClient()
	attach(client)

	var retryReasons []string
	prof := ProviderConfig{
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL + "/v1",
		APIKey:   apiSecret,
		Model:    "gpt-4.1",
		ExtraHeaders: map[string]string{
			"X-Api-Key": headerSecret,
		},
	}
	_, err := client.CompleteResilient(context.Background(), prof, "sys", "usr", RetryPolicy{
		MaxRetries: 3,
		BaseDelay:  5 * time.Millisecond,
		MaxDelay:   15 * time.Millisecond,
		OnRetry: func(attempt int, statusCode int, reason string, wait time.Duration) {
			retryReasons = append(retryReasons, reason)
		},
	})
	if err == nil {
		t.Fatalf("expected error")
	}
	if strings.Contains(err.Error(), apiSecret) || strings.Contains(err.Error(), headerSecret) {
		t.Fatalf("final error leaked secret: %q", err.Error())
	}
	if len(retryReasons) != 1 {
		t.Fatalf("expected 1 retry reason, got %d", len(retryReasons))
	}
	if strings.Contains(retryReasons[0], apiSecret) || strings.Contains(retryReasons[0], headerSecret) {
		t.Fatalf("OnRetry reason leaked secret: %q", retryReasons[0])
	}

	// Concurrent safety check under -race.
	okURL, attachOK := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(okOpenAIJSON("ok")))
	}))
	raceClient := NewClient()
	attachOK(raceClient)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := raceClient.CompleteResilient(context.Background(), ProviderConfig{
				Provider: ProviderOpenAICompat,
				BaseURL:  okURL + "/v1",
				Model:    "gpt-4.1",
			}, "sys", "usr", RetryPolicy{BaseDelay: 2 * time.Millisecond, MaxDelay: 10 * time.Millisecond})
			if err != nil || r.Content != "ok" {
				t.Errorf("concurrent CompleteResilient failed: resp=%v err=%v", r, err)
			}
		}()
	}
	wg.Wait()
}

func TestCompleteResilientStream_SSEAndJSONFallback(t *testing.T) {
	t.Run("openai_sse_reasoning_content_and_think_tags_split", func(t *testing.T) {
		var sawStreamTrue atomic.Bool
		baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if st, ok := body["stream"].(bool); ok && st {
				sawStreamTrue.Store(true)
			}
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			chunks := []string{
				`data: {"choices":[{"delta":{"reasoning_content":"Inspecting "}}]}`,
				`data: {"choices":[{"delta":{"reasoning":"audio flows. "}}]}`,
				`data: {"choices":[{"delta":{"content":"<thi"}}]}`,
				`data: {"choices":[{"delta":{"content":"nk>Check m3u8</th"}}]}`,
				`data: {"choices":[{"delta":{"content":"ink>{\"action\":\"reply\",\"reply\":\"done\"}"}}],"usage":{"prompt_tokens":44,"completion_tokens":19}}`,
				`data: [DONE]`,
			}
			for _, line := range chunks {
				_, _ = fmt.Fprintln(w, line)
				_, _ = fmt.Fprintln(w)
				if flusher != nil {
					flusher.Flush()
				}
			}
		}))

		client := NewClient()
		attach(client)

		var gotThink, gotContent strings.Builder
		var deltaCalls int
		resp, err := client.CompleteResilientStream(context.Background(), ProviderConfig{
			Provider: ProviderOpenAICompat,
			BaseURL:  baseURL + "/v1",
			APIKey:   "sk-stream-test-key",
			Model:    "deepseek-reasoner",
		}, "sys", "usr", RetryPolicy{NoRetry: true}, func(th, ct string) {
			deltaCalls++
			gotThink.WriteString(th)
			gotContent.WriteString(ct)
		})
		if err != nil {
			t.Fatalf("CompleteResilientStream: %v", err)
		}
		if !sawStreamTrue.Load() {
			t.Fatalf("expected request body stream=true")
		}
		if deltaCalls < 3 {
			t.Fatalf("expected incremental delta callbacks, got %d", deltaCalls)
		}
		wantThink := "Inspecting audio flows. Check m3u8"
		if resp.Thinking != wantThink || gotThink.String() != wantThink {
			t.Fatalf("thinking mismatch: resp=%q streamed=%q want=%q", resp.Thinking, gotThink.String(), wantThink)
		}
		wantContent := `{"action":"reply","reply":"done"}`
		if resp.Content != wantContent || gotContent.String() != wantContent {
			t.Fatalf("content mismatch: resp=%q streamed=%q want=%q", resp.Content, gotContent.String(), wantContent)
		}
		if resp.PromptTokens != 44 || resp.CompletionTokens != 19 {
			t.Fatalf("usage mismatch: prompt=%d comp=%d", resp.PromptTokens, resp.CompletionTokens)
		}
	})

	t.Run("openai_transparent_json_fallback", func(t *testing.T) {
		baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"plain-json-reply","reasoning_content":"json-thought"}}],"usage":{"prompt_tokens":15,"completion_tokens":7}}`))
		}))

		client := NewClient()
		attach(client)

		resp, err := client.CompleteResilientStream(context.Background(), ProviderConfig{
			Provider: ProviderOpenAICompat,
			BaseURL:  baseURL + "/v1",
			Model:    "gpt-4.1",
		}, "sys", "usr", RetryPolicy{NoRetry: true}, func(string, string) {})
		if err != nil {
			t.Fatalf("CompleteResilientStream JSON fallback: %v", err)
		}
		if resp.Content != "plain-json-reply" || resp.Thinking != "json-thought" {
			t.Fatalf("unexpected fallback response: %+v", resp)
		}
	})

	t.Run("anthropic_sse_thinking_and_text", func(t *testing.T) {
		baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			lines := []string{
				`event: message_start`,
				`data: {"type":"message_start","message":{"usage":{"input_tokens":31}}}`,
				`event: content_block_delta`,
				`data: {"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"Step A -> "}}`,
				`data: {"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"Step B"}}`,
				`data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"final-anthropic"}}`,
				`data: {"type":"message_delta","usage":{"output_tokens":11}}`,
				`data: {"type":"message_stop"}`,
			}
			for _, ln := range lines {
				_, _ = fmt.Fprintln(w, ln)
			}
		}))

		client := NewClient()
		attach(client)

		var streamedThink strings.Builder
		resp, err := client.CompleteResilientStream(context.Background(), ProviderConfig{
			Provider: ProviderAnthropic,
			BaseURL:  baseURL,
			APIKey:   "sk-ant-test",
			Model:    "claude-sonnet-4-20250514",
		}, "sys", "usr", RetryPolicy{NoRetry: true}, func(th, _ string) {
			streamedThink.WriteString(th)
		})
		if err != nil {
			t.Fatalf("Anthropic SSE failed: %v", err)
		}
		if resp.Thinking != "Step A -> Step B" || streamedThink.String() != "Step A -> Step B" {
			t.Fatalf("anthropic thinking = %q / %q", resp.Thinking, streamedThink.String())
		}
		if resp.Content != "final-anthropic" || resp.PromptTokens != 31 || resp.CompletionTokens != 11 {
			t.Fatalf("anthropic resp = %+v", resp)
		}
	})

	t.Run("ollama_ndjson_thinking_and_content", func(t *testing.T) {
		baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-ndjson")
			lines := []string{
				`{"message":{"thinking":"local "},"done":false}`,
				`{"message":{"thinking":"reason"},"done":false}`,
				`{"message":{"content":"ollama-ok"},"done":true,"prompt_eval_count":21,"eval_count":9}`,
			}
			for _, ln := range lines {
				_, _ = fmt.Fprintln(w, ln)
			}
		}))

		client := NewClient()
		attach(client)

		var streamedThink strings.Builder
		resp, err := client.CompleteResilientStream(context.Background(), ProviderConfig{
			Provider: ProviderOllama,
			BaseURL:  baseURL,
			Model:    "deepseek-r1:14b",
		}, "sys", "usr", RetryPolicy{NoRetry: true}, func(th, _ string) {
			streamedThink.WriteString(th)
		})
		if err != nil {
			t.Fatalf("Ollama NDJSON failed: %v", err)
		}
		if resp.Thinking != "local reason" || streamedThink.String() != "local reason" {
			t.Fatalf("ollama thinking = %q / %q", resp.Thinking, streamedThink.String())
		}
		if resp.Content != "ollama-ok" || resp.PromptTokens != 21 || resp.CompletionTokens != 9 {
			t.Fatalf("ollama resp = %+v", resp)
		}
	})
}
