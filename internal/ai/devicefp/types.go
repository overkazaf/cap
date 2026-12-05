// Package devicefp provides hardware-bound, irreversible device fingerprinting
// and HMAC-SHA256 request signing for cap's Free Trial DeepSeek Tencent Cloud
// relay server. When CGo is enabled, fingerprinting and signing execute in the
// compiled C99 native engine ("c-native-v1"); when CGo is disabled, a wire-
// compatible pure-Go fallback ("go-fallback-v1") is used automatically.
package devicefp

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// Wire protocol HTTP headers attached to relay requests.
	HeaderDeviceFP   = "X-CAP-Device-FP"
	HeaderTimestamp  = "X-CAP-Timestamp"
	HeaderNonce      = "X-CAP-Nonce"
	HeaderClientAuth = "X-CAP-Client-Auth"
	HeaderAuthEngine = "X-CAP-Auth-Engine"

	// DefaultTrialClientKey matches the built-in C fallback trial salt
	// (CAP_RELAY_CLIENT_KEY) used when no explicit runtime or build-time key is
	// configured.
	DefaultTrialClientKey = "cap-trial-relay-v1-hmac-salt"

	fingerprintDomainPrefix = "cap-hw-fp-v1|"
)

// RelaySignInput describes a relay HTTP request to authenticate.
type RelaySignInput struct {
	ClientKey  string // optional; empty falls back to DefaultTrialClientKey / C compile-time key
	Method     string // HTTP method, e.g. "POST" (normalized to uppercase)
	Path       string // request path, e.g. "/v1/chat/completions"
	Model      string // model identifier, e.g. "deepseek-chat"
	Body       []byte // raw request body (hashed with SHA-256 when BodySHA256 is empty)
	BodySHA256 string // optional precomputed lowercase hex SHA-256 of Body
	Timestamp  string // optional Unix epoch seconds string; empty uses current UTC Unix time
	Nonce      string // optional 32-char lowercase hex nonce; empty uses 16 CSPRNG bytes
	DeviceFP   string // optional override (testing); empty uses GetDeviceFingerprint()
}

// RelayAuthHeaders holds the signed authentication fields for one relay request.
type RelayAuthHeaders struct {
	DeviceFP   string `json:"device_fp"`
	Timestamp  string `json:"timestamp"`
	Nonce      string `json:"nonce"`
	Signature  string `json:"signature"`
	Engine     string `json:"engine"`
	BodySHA256 string `json:"body_sha256"`
}

// HeaderMap returns the canonical HTTP headers to attach to the outbound request.
func (h *RelayAuthHeaders) HeaderMap() map[string]string {
	if h == nil {
		return map[string]string{}
	}
	return map[string]string{
		HeaderDeviceFP:   h.DeviceFP,
		HeaderTimestamp:  h.Timestamp,
		HeaderNonce:      h.Nonce,
		HeaderClientAuth: h.Signature,
		HeaderAuthEngine: h.Engine,
	}
}

var (
	fpOnce  sync.Once
	fpValue string
	fpErr   error
)

// GetDeviceFingerprint returns the deterministic, irreversible 64-character
// lowercase hex hardware device fingerprint, cached thread-safely via sync.Once.
func GetDeviceFingerprint() (string, error) {
	fpOnce.Do(func() {
		fpValue, fpErr = computeDeviceFingerprint()
	})
	if fpErr != nil {
		return "", fpErr
	}
	return fpValue, nil
}

// SignRelayRequest generates a fresh 16-byte CSPRNG nonce and Unix timestamp
// (unless explicitly provided), hashes the request body with SHA-256, and signs
// the canonical relay payload via HMAC-SHA256 in the active engine.
func SignRelayRequest(req RelaySignInput) (*RelayAuthHeaders, error) {
	fp := strings.TrimSpace(req.DeviceFP)
	if fp == "" {
		var err error
		fp, err = GetDeviceFingerprint()
		if err != nil {
			return nil, fmt.Errorf("device fingerprint: %w", err)
		}
	}

	ts := strings.TrimSpace(req.Timestamp)
	if ts == "" {
		ts = strconv.FormatInt(time.Now().UTC().Unix(), 10)
	}

	nonce := strings.TrimSpace(req.Nonce)
	if nonce == "" {
		var err error
		nonce, err = generateNonceHex(16)
		if err != nil {
			return nil, fmt.Errorf("generate nonce: %w", err)
		}
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = "POST"
	}

	path := strings.TrimSpace(req.Path)
	if path == "" {
		path = "/v1/chat/completions"
	}

	model := strings.TrimSpace(req.Model)

	bodyHash := strings.ToLower(strings.TrimSpace(req.BodySHA256))
	if bodyHash == "" {
		sum := sha256.Sum256(req.Body)
		bodyHash = hex.EncodeToString(sum[:])
	}

	sig, err := signRelayRequestImpl(
		req.ClientKey,
		fp,
		ts,
		nonce,
		method,
		path,
		model,
		bodyHash,
	)
	if err != nil {
		return nil, err
	}

	return &RelayAuthHeaders{
		DeviceFP:   fp,
		Timestamp:  ts,
		Nonce:      nonce,
		Signature:  sig,
		Engine:     EngineName(),
		BodySHA256: bodyHash,
	}, nil
}

// CanonicalRelaySigningString builds the exact v1 canonical signing string
// shared between client engines and relay servers.
func CanonicalRelaySigningString(deviceFP, timestamp, nonce, method, path, model, bodySHA256 string) string {
	return "v1|" + deviceFP + "|" + timestamp + "|" + nonce + "|" + method + "|" + path + "|" + model + "|" + bodySHA256
}

// MaskDeviceFingerprint returns a UI-safe masked preview (e.g. "a1b2c3d4••••9f0e")
// that never reveals the complete fingerprint token on screen.
func MaskDeviceFingerprint(fp string) string {
	clean := strings.TrimSpace(fp)
	if clean == "" {
		return ""
	}
	runes := []rune(clean)
	if len(runes) <= 8 {
		return "••••"
	}
	if len(runes) <= 12 {
		return string(runes[:4]) + "••••"
	}
	return string(runes[:8]) + "••••" + string(runes[len(runes)-4:])
}

func generateNonceHex(numBytes int) (string, error) {
	if numBytes <= 0 {
		return "", errors.New("nonce length must be positive")
	}
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
