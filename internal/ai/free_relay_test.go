package ai

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/overkazaf/cap/internal/ai/devicefp"
	"github.com/overkazaf/cap/internal/buildinfo"
)

func TestFreeRelayPresetAndEnvOverrides(t *testing.T) {
	t.Setenv(EnvFreeRelayURL, "https://tencent-relay.example.cn/v1/")
	t.Setenv(EnvFreeRelayKey, "relay-secret-key-01")

	preset := FreeRelayPreset()
	if preset.ID != FreeRelayPresetID {
		t.Fatalf("preset.ID = %q, want %q", preset.ID, FreeRelayPresetID)
	}
	if preset.Provider != ProviderCAPFreeRelay {
		t.Fatalf("preset.Provider = %q, want %q", preset.Provider, ProviderCAPFreeRelay)
	}
	if preset.RequiresAPIKey {
		t.Fatalf("expected RequiresAPIKey == false")
	}
	if preset.DefaultModel != "deepseek-chat" {
		t.Fatalf("preset.DefaultModel = %q, want deepseek-chat", preset.DefaultModel)
	}
	if preset.BaseURL != "https://tencent-relay.example.cn/v1" {
		t.Fatalf("preset.BaseURL = %q, want trailing slash trimmed", preset.BaseURL)
	}
	if len(preset.SuggestedModels) != 2 || preset.SuggestedModels[0] != "deepseek-chat" || preset.SuggestedModels[1] != "deepseek-reasoner" {
		t.Fatalf("unexpected SuggestedModels: %+v", preset.SuggestedModels)
	}
	if got := ResolveFreeRelayClientKey(); got != "relay-secret-key-01" {
		t.Fatalf("ResolveFreeRelayClientKey() = %q, want relay-secret-key-01", got)
	}
}

func TestAttachFreeRelayHeadersAndSignatureVerification(t *testing.T) {
	const testKey = "tencent-cloud-relay-test-key"
	t.Setenv(EnvFreeRelayKey, testKey)

	body := []byte(`{"model":"deepseek-chat","messages":[{"role":"user","content":"analyze signature"}]}`)
	hdr := make(http.Header)

	auth, err := AttachFreeRelayHeaders(hdr, "post", "/v1/chat/completions", "deepseek-chat", body, "1.5.0")
	if err != nil {
		t.Fatalf("AttachFreeRelayHeaders() error: %v", err)
	}

	if got := hdr.Get(devicefp.HeaderAuthEngine); got != devicefp.EngineName() {
		t.Fatalf("X-CAP-Auth-Engine = %q, want %q", got, devicefp.EngineName())
	}
	if got := hdr.Get(HeaderCAPAppVersion); got != "1.5.0" {
		t.Fatalf("X-CAP-App-Version = %q, want 1.5.0", got)
	}

	// Verify C/native HMAC matches Go stdlib byte-for-byte.
	bodySum := sha256.Sum256(body)
	canonical := devicefp.CanonicalRelaySigningString(
		hdr.Get(devicefp.HeaderDeviceFP),
		hdr.Get(devicefp.HeaderTimestamp),
		hdr.Get(devicefp.HeaderNonce),
		"POST",
		"/v1/chat/completions",
		"deepseek-chat",
		hex.EncodeToString(bodySum[:]),
	)
	mac := hmac.New(sha256.New, []byte(testKey))
	_, _ = mac.Write([]byte(canonical))
	wantSig := hex.EncodeToString(mac.Sum(nil))

	if gotSig := hdr.Get(devicefp.HeaderClientAuth); gotSig != wantSig {
		t.Fatalf("signature mismatch:\n got  %s\n want %s", gotSig, wantSig)
	}
	if auth.Signature != wantSig {
		t.Fatalf("auth.Signature = %q, want %q", auth.Signature, wantSig)
	}
}

func TestParseRelayQuotaHeaders(t *testing.T) {
	if got := ParseRelayQuotaHeaders(nil); got != nil {
		t.Fatalf("expected nil for nil header, got %+v", got)
	}
	if got := ParseRelayQuotaHeaders(http.Header{}); got != nil {
		t.Fatalf("expected nil for empty header, got %+v", got)
	}

	hdr := http.Header{}
	hdr.Set(HeaderCAPQuotaLimit, "30")
	hdr.Set(HeaderCAPQuotaRemaining, "0")
	hdr.Set(HeaderCAPQuotaReset, "2026-12-06T00:00:00Z")
	hdr.Set(HeaderCAPQuotaPlan, "free-trial")

	q := ParseRelayQuotaHeaders(hdr)
	if q == nil {
		t.Fatalf("expected non-nil RelayQuotaInfo")
	}
	if q.Limit != 30 || q.Remaining != 0 || q.ResetAt != "2026-12-06T00:00:00Z" || q.Plan != "free-trial" {
		t.Fatalf("unexpected RelayQuotaInfo: %+v", q)
	}
	if q.AuthEngine != devicefp.EngineName() {
		t.Fatalf("AuthEngine = %q, want %q", q.AuthEngine, devicefp.EngineName())
	}
	if q.DeviceFP == "" || !strings.Contains(q.DeviceFPPreview, "••••") {
		t.Fatalf("expected populated masked device FP, got fp=%q preview=%q", q.DeviceFP, q.DeviceFPPreview)
	}
}

func TestBuildFreeTrialProfile(t *testing.T) {
	p := BuildFreeTrialProfile("https://relay.tencent.example/v1/", "deepseek-reasoner")
	if p.ID != FreeRelayPresetID || p.Provider != ProviderCAPFreeRelay {
		t.Fatalf("unexpected identity: %+v", p)
	}
	if p.BaseURL != "https://relay.tencent.example/v1" {
		t.Fatalf("BaseURL = %q", p.BaseURL)
	}
	if p.Model != "deepseek-reasoner" {
		t.Fatalf("Model = %q", p.Model)
	}
	if p.MaxTokens != 8192 || p.TimeoutSec != 120 || !p.Enabled {
		t.Fatalf("unexpected defaults: max_tokens=%d timeout=%d enabled=%v", p.MaxTokens, p.TimeoutSec, p.Enabled)
	}

	// Invalid URL falls back safely to default valid http(s) URL.
	fallback := BuildFreeTrialProfile("javascript:alert(1)", "")
	if fallback.BaseURL != ResolveDefaultFreeRelayURL() {
		t.Fatalf("invalid URL did not fall back: got %q", fallback.BaseURL)
	}
	if fallback.Model != FreeRelayDefaultModel {
		t.Fatalf("empty model did not default: got %q", fallback.Model)
	}
}

func TestFormatFreeRelayQuotaError(t *testing.T) {
	q := &RelayQuotaInfo{
		Limit:           25,
		Remaining:       0,
		ResetAt:         "2026-12-06T00:00:00Z",
		Plan:            "free-trial",
		DeviceFPPreview: "a1b2c3d4••••9f0e",
	}
	msg := FormatFreeRelayQuotaError(429, `{"error":{"message":"daily limit reached"}}`, q)
	for _, needle := range []string{"HTTP 429", "0/25", "2026-12-06T00:00:00Z", "a1b2c3d4••••9f0e", "daily limit reached", "own DeepSeek"} {
		if !strings.Contains(msg, needle) {
			t.Fatalf("expected %q in error message, got: %s", needle, msg)
		}
	}

	authMsg := FormatFreeRelayQuotaError(401, `{"error":{"message":"signature expired"}}`, nil)
	if !strings.Contains(authMsg, "HTTP 401") || !strings.Contains(authMsg, "signature expired") {
		t.Fatalf("unexpected 401 message: %s", authMsg)
	}
}

func TestStoreActivateFreeTrialDeepSeekPersistenceAndRace(t *testing.T) {
	dir := t.TempDir()
	store, err := NewConfigStore(dir)
	if err != nil {
		t.Fatalf("NewConfigStore() error: %v", err)
	}

	// Invalid URL must be rejected cleanly.
	if _, err := store.ActivateFreeTrialDeepSeek("ftp://bad.example/v1", "deepseek-chat"); err == nil {
		t.Fatalf("expected error for non-http(s) relay URL")
	}

	pub, err := store.ActivateFreeTrialDeepSeek("https://relay.my-tencent.cn/v1", "deepseek-chat")
	if err != nil {
		t.Fatalf("ActivateFreeTrialDeepSeek() error: %v", err)
	}
	if pub.ActiveProfileID != FreeRelayPresetID {
		t.Fatalf("ActiveProfileID = %q, want %q", pub.ActiveProfileID, FreeRelayPresetID)
	}
	if len(pub.Profiles) != 1 || pub.Profiles[0].Provider != ProviderCAPFreeRelay || pub.Profiles[0].Model != "deepseek-chat" {
		t.Fatalf("unexpected profiles: %+v", pub.Profiles)
	}

	// Update existing profile in place (no duplicate profiles).
	pub2, err := store.ActivateFreeTrialDeepSeek("https://relay2.my-tencent.cn/v1/", "deepseek-reasoner")
	if err != nil {
		t.Fatalf("second ActivateFreeTrialDeepSeek() error: %v", err)
	}
	if len(pub2.Profiles) != 1 || pub2.Profiles[0].Model != "deepseek-reasoner" || pub2.Profiles[0].BaseURL != "https://relay2.my-tencent.cn/v1" {
		t.Fatalf("expected in-place update, got: %+v", pub2.Profiles)
	}

	// Reload from disk and verify persistence.
	reloaded, err := NewConfigStore(dir)
	if err != nil {
		t.Fatalf("reload ConfigStore() error: %v", err)
	}
	active, ok := reloaded.GetActiveProfile()
	if !ok || active.ID != FreeRelayPresetID || active.Provider != ProviderCAPFreeRelay || active.Model != "deepseek-reasoner" {
		t.Fatalf("reloaded active profile mismatch: ok=%v profile=%+v", ok, active)
	}

	// Concurrent header signing + config activation under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h := make(http.Header)
			if _, err := AttachFreeRelayHeaders(h, "POST", "/v1/chat/completions", "deepseek-chat", []byte(`{}`), "1.0"); err != nil {
				t.Errorf("concurrent AttachFreeRelayHeaders failed: %v", err)
			}
			if _, err := store.ActivateFreeTrialDeepSeek("https://relay2.my-tencent.cn/v1", "deepseek-chat"); err != nil {
				t.Errorf("concurrent ActivateFreeTrialDeepSeek failed: %v", err)
			}
		}()
	}
	wg.Wait()
}

func TestClientFreeRelayCompleteStreamQuotaAnd429NoRetry(t *testing.T) {
	const testKey = "tencent-relay-integration-secret"
	t.Setenv(EnvFreeRelayKey, testKey)
	ResetLatestFreeRelayQuota()
	t.Cleanup(ResetLatestFreeRelayQuota)

	verifySignedRequest := func(t *testing.T, r *http.Request, body []byte, wantModel string) {
		t.Helper()
		fp := r.Header.Get(devicefp.HeaderDeviceFP)
		ts := r.Header.Get(devicefp.HeaderTimestamp)
		nonce := r.Header.Get(devicefp.HeaderNonce)
		sig := r.Header.Get(devicefp.HeaderClientAuth)
		engine := r.Header.Get(devicefp.HeaderAuthEngine)
		appVer := r.Header.Get(HeaderCAPAppVersion)

		if fp == "" || ts == "" || nonce == "" || sig == "" {
			t.Errorf("missing free relay auth headers: fp=%q ts=%q nonce=%q sig=%q", fp, ts, nonce, sig)
			return
		}
		if engine != devicefp.EngineName() {
			t.Errorf("X-CAP-Auth-Engine = %q, want %q", engine, devicefp.EngineName())
		}
		if appVer != buildinfo.Version() {
			t.Errorf("X-CAP-App-Version = %q, want %q", appVer, buildinfo.Version())
		}
		if r.Header.Get("Authorization") != "" {
			t.Errorf("expected no Authorization header for zero-API-key free relay, got %q", r.Header.Get("Authorization"))
		}

		bodySum := sha256.Sum256(body)
		canonical := devicefp.CanonicalRelaySigningString(
			fp,
			ts,
			nonce,
			r.Method,
			r.URL.Path,
			wantModel,
			hex.EncodeToString(bodySum[:]),
		)
		mac := hmac.New(sha256.New, []byte(testKey))
		_, _ = mac.Write([]byte(canonical))
		wantSig := hex.EncodeToString(mac.Sum(nil))
		if sig != wantSig {
			t.Errorf("HMAC mismatch:\n got  %s\n want %s", sig, wantSig)
		}
	}

	var mode atomic.Int32 // 0 = JSON Complete, 1 = SSE Stream, 2 = HTTP 429 Quota Exhausted
	var hits atomic.Int32

	srvURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		verifySignedRequest(t, r, body, "deepseek-chat")

		switch mode.Load() {
		case 0:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set(HeaderCAPQuotaLimit, "50")
			w.Header().Set(HeaderCAPQuotaRemaining, "49")
			w.Header().Set(HeaderCAPQuotaReset, "2026-12-06T00:00:00Z")
			w.Header().Set(HeaderCAPQuotaPlan, "free-trial")
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"OK from Tencent Relay","reasoning_content":"verified devicefp"}}],"usage":{"prompt_tokens":12,"completion_tokens":5}}`))

		case 1:
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set(HeaderCAPQuotaLimit, "50")
			w.Header().Set(HeaderCAPQuotaRemaining, "48")
			w.Header().Set(HeaderCAPQuotaReset, "2026-12-06T00:00:00Z")
			w.Header().Set(HeaderCAPQuotaPlan, "free-trial")
			_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"step1 \"}}]}\n\n"))
			_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"Hello \"}}]}\n\n"))
			_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"Relay\"}}]}\n\n"))
			_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"!\"}}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":4}}\n\n"))
			_, _ = w.Write([]byte("data: [DONE]\n\n"))

		case 2:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set(HeaderCAPQuotaLimit, "50")
			w.Header().Set(HeaderCAPQuotaRemaining, "0")
			w.Header().Set(HeaderCAPQuotaReset, "2026-12-06T00:00:00Z")
			w.Header().Set(HeaderCAPQuotaPlan, "free-trial")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"message":"daily free-trial limit reached"}}`))
		}
	}))

	client := NewClient()
	attach(client)
	profile := BuildFreeTrialProfile(srvURL+"/v1", "deepseek-chat")

	// 1. Non-streaming Client.Complete
	mode.Store(0)
	resp, err := client.Complete(context.Background(), profile, "sys", "hello")
	if err != nil {
		t.Fatalf("Client.Complete() error: %v", err)
	}
	if resp.Content != "OK from Tencent Relay" || resp.Thinking != "verified devicefp" {
		t.Fatalf("unexpected Complete response: %+v", resp)
	}
	q1 := GetLatestFreeRelayQuota()
	if q1 == nil || q1.Limit != 50 || q1.Remaining != 49 || q1.Plan != "free-trial" {
		t.Fatalf("unexpected quota snapshot after Complete: %+v", q1)
	}

	// 2. Streaming Client.CompleteResilientStream
	mode.Store(1)
	var streamedThink, streamedContent strings.Builder
	streamResp, err := client.CompleteResilientStream(
		context.Background(),
		profile,
		"sys",
		"stream hello",
		RetryPolicy{MaxRetries: 2, BaseDelay: 5 * time.Millisecond, MaxDelay: 20 * time.Millisecond},
		func(th, ct string) {
			streamedThink.WriteString(th)
			streamedContent.WriteString(ct)
		},
	)
	if err != nil {
		t.Fatalf("Client.CompleteResilientStream() error: %v", err)
	}
	if streamResp.Content != "Hello Relay!" || !strings.Contains(streamedThink.String(), "step1") || streamedContent.String() != "Hello Relay!" {
		t.Fatalf("unexpected stream output: resp=%+v think=%q content=%q", streamResp, streamedThink.String(), streamedContent.String())
	}
	q2 := GetLatestFreeRelayQuota()
	if q2 == nil || q2.Remaining != 48 {
		t.Fatalf("unexpected quota snapshot after stream: %+v", q2)
	}

	// 3. HTTP 429 quota exhausted -> formatted cleanly AND NoRetry (must hit server exactly once!)
	mode.Store(2)
	hitsBefore := hits.Load()
	retriesCalled := 0
	_, err = client.CompleteResilient(
		context.Background(),
		profile,
		"sys",
		"over quota",
		RetryPolicy{
			MaxRetries: 3,
			BaseDelay:  5 * time.Millisecond,
			MaxDelay:   20 * time.Millisecond,
			OnRetry: func(int, int, string, time.Duration) {
				retriesCalled++
			},
		},
	)
	if err == nil {
		t.Fatalf("expected error on HTTP 429 quota exhaustion")
	}
	if gotHits := hits.Load() - hitsBefore; gotHits != 1 {
		t.Fatalf("expected exactly 1 request on HTTP 429 (NoRetry), got %d hits", gotHits)
	}
	if retriesCalled != 0 {
		t.Fatalf("expected 0 retries on free-relay HTTP 429, got %d", retriesCalled)
	}
	if transient, code := IsTransientAIError(err); transient || code != http.StatusTooManyRequests {
		t.Fatalf("IsTransientAIError(429 free relay) = (%v, %d), want (false, 429)", transient, code)
	}
	for _, needle := range []string{"HTTP 429", "0/50", "2026-12-06T00:00:00Z", "daily free-trial limit reached", "AI Settings"} {
		if !strings.Contains(err.Error(), needle) {
			t.Errorf("expected %q in formatted 429 error, got: %s", needle, err.Error())
		}
	}
	q3 := GetLatestFreeRelayQuota()
	if q3 == nil || q3.Remaining != 0 || q3.Limit != 50 {
		t.Fatalf("expected quota snapshot updated on 429, got %+v", q3)
	}
}
