package devicefp

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"sync"
	"testing"
)

var hex64Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
var hex32Re = regexp.MustCompile(`^[0-9a-f]{32}$`)

func TestDeviceFingerprintDeterministicAndConcurrent(t *testing.T) {
	first, err := GetDeviceFingerprint()
	if err != nil {
		t.Fatalf("GetDeviceFingerprint() error: %v", err)
	}
	if !hex64Re.MatchString(first) {
		t.Fatalf("expected 64-char lowercase hex fingerprint, got %q", first)
	}

	// Verify repeated calls and concurrent access under -race return the exact same value.
	const workers = 32
	var wg sync.WaitGroup
	results := make([]string, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = GetDeviceFingerprint()
		}(i)
	}
	wg.Wait()

	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("goroutine %d GetDeviceFingerprint() error: %v", i, errs[i])
		}
		if results[i] != first {
			t.Fatalf("goroutine %d fingerprint mismatch: got %q, want %q", i, results[i], first)
		}
	}
}

func TestSignRelayRequestMatchesGoStdlibHMAC(t *testing.T) {
	fp, err := GetDeviceFingerprint()
	if err != nil {
		t.Fatalf("GetDeviceFingerprint() error: %v", err)
	}

	longKey := strings.Repeat("k", 96) // > 64 bytes exercises RFC 2104 key hashing branch
	largeBody := []byte(`{"model":"deepseek-chat","messages":[{"role":"user","content":"` + strings.Repeat("hello-cap-", 160) + `"}]}`)

	cases := []struct {
		name      string
		clientKey string
		method    string
		path      string
		model     string
		body      []byte
		ts        string
		nonce     string
	}{
		{
			name:      "explicit_short_key",
			clientKey: "tencent-relay-prod-secret-2026",
			method:    "post",
			path:      "/v1/chat/completions",
			model:     "deepseek-chat",
			body:      []byte(`{"model":"deepseek-chat","messages":[{"role":"user","content":"ping"}]}`),
			ts:        "1765000000",
			nonce:     "0123456789abcdef0123456789abcdef",
		},
		{
			name:      "default_fallback_key",
			clientKey: "",
			method:    "POST",
			path:      "/v1/chat/completions",
			model:     "deepseek-reasoner",
			body:      []byte{},
			ts:        "1765000123",
			nonce:     "fedcba9876543210fedcba9876543210",
		},
		{
			name:      "long_key_and_large_body",
			clientKey: longKey,
			method:    "POST",
			path:      "/v1/chat/completions",
			model:     "deepseek-chat",
			body:      largeBody,
			ts:        "1765009999",
			nonce:     "aabbccddeeff00112233445566778899",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			auth, err := SignRelayRequest(RelaySignInput{
				ClientKey: tc.clientKey,
				Method:    tc.method,
				Path:      tc.path,
				Model:     tc.model,
				Body:      tc.body,
				Timestamp: tc.ts,
				Nonce:     tc.nonce,
			})
			if err != nil {
				t.Fatalf("SignRelayRequest() error: %v", err)
			}

			bodySum := sha256.Sum256(tc.body)
			wantBodyHash := hex.EncodeToString(bodySum[:])
			if auth.BodySHA256 != wantBodyHash {
				t.Fatalf("BodySHA256 = %q, want %q", auth.BodySHA256, wantBodyHash)
			}

			effectiveKey := tc.clientKey
			if effectiveKey == "" {
				effectiveKey = DefaultClientKeyFromEngine()
			}
			canonical := CanonicalRelaySigningString(
				fp,
				tc.ts,
				tc.nonce,
				strings.ToUpper(tc.method),
				tc.path,
				tc.model,
				wantBodyHash,
			)
			mac := hmac.New(sha256.New, []byte(effectiveKey))
			_, _ = mac.Write([]byte(canonical))
			wantSig := hex.EncodeToString(mac.Sum(nil))

			if auth.Signature != wantSig {
				t.Fatalf("HMAC mismatch:\n got  %s\n want %s\n canonical=%q", auth.Signature, wantSig, canonical)
			}
			if auth.DeviceFP != fp {
				t.Fatalf("DeviceFP = %q, want %q", auth.DeviceFP, fp)
			}
			if auth.Engine != EngineName() {
				t.Fatalf("Engine = %q, want %q", auth.Engine, EngineName())
			}

			hdrs := auth.HeaderMap()
			if hdrs[HeaderDeviceFP] != fp ||
				hdrs[HeaderTimestamp] != tc.ts ||
				hdrs[HeaderNonce] != tc.nonce ||
				hdrs[HeaderClientAuth] != wantSig ||
				hdrs[HeaderAuthEngine] != EngineName() {
				t.Fatalf("unexpected HeaderMap: %+v", hdrs)
			}
		})
	}
}

func TestSignRelayRequestAutoNonceAndConcurrency(t *testing.T) {
	const workers = 16
	var wg sync.WaitGroup
	nonces := make([]string, workers)
	errs := make([]error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			auth, err := SignRelayRequest(RelaySignInput{
				Method: "POST",
				Path:   "/v1/chat/completions",
				Model:  "deepseek-chat",
				Body:   []byte(`{"ping":true}`),
			})
			if err != nil {
				errs[idx] = err
				return
			}
			if !hex32Re.MatchString(auth.Nonce) {
				t.Errorf("invalid auto nonce: %q", auth.Nonce)
			}
			if !hex64Re.MatchString(auth.Signature) {
				t.Errorf("invalid signature: %q", auth.Signature)
			}
			nonces[idx] = auth.Nonce
		}(i)
	}
	wg.Wait()

	seen := make(map[string]struct{}, workers)
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d failed: %v", i, errs[i])
		}
		if _, dup := seen[nonces[i]]; dup {
			t.Fatalf("duplicate CSPRNG nonce generated: %q", nonces[i])
		}
		seen[nonces[i]] = struct{}{}
	}
}

func TestMaskDeviceFingerprint(t *testing.T) {
	got := MaskDeviceFingerprint("a1b2c3d4556677889900aabbccddeeff00112233445566778899aabbccdd9f0e")
	want := "a1b2c3d4••••9f0e"
	if got != want {
		t.Fatalf("MaskDeviceFingerprint() = %q, want %q", got, want)
	}
	if MaskDeviceFingerprint("") != "" {
		t.Fatalf("expected empty string for empty input")
	}
	if MaskDeviceFingerprint("short") != "••••" {
		t.Fatalf("expected masked dots for short input")
	}
}
