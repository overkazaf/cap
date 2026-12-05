package ai

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/overkazaf/cap/internal/ai/devicefp"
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
