# cap Free Trial Relay Protocol Specification (`v1`)

This document specifies the HTTP authentication, replay protection, and per-device quota protocol between **cap** desktop clients (`internal/ai/devicefp/`) and a **Tencent Cloud DeepSeek Relay Server** exposing an OpenAI-compatible `/v1/chat/completions` endpoint.

---

## 1. Security Model

- **Zero API Key on Client**: Trial users never hold the upstream DeepSeek API key. The Tencent Cloud relay injects the real `Authorization: Bearer <DEEPSEEK_API_KEY>` upstream only after authenticating the client and checking its daily quota.
- **Irreversible Hardware Device Fingerprint**:
  - Computed inside the compiled C99 engine (`c-native-v1`) as:
    ```text
    device_fp = lowercase_hex(SHA256("cap-hw-fp-v1|" + platform_hw_signals))
    ```
  - Platform hardware signals:
    - **macOS**: IOKit `IOPlatformUUID` + `sysctl(hw.model)` + `sysctl(hw.ncpu)`
    - **Linux**: `/etc/machine-id` (fallback `/var/lib/dbus/machine-id`) + `/sys/class/dmi/id/product_uuid` + `uname`
    - **Windows**: `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` + `GetSystemInfo`
  - Raw hardware identifiers and hostnames are never transmitted and are zeroed in memory immediately after hashing.
- **Request Integrity & Replay Protection**: Every request is signed with `HMAC-SHA256` over the device fingerprint, Unix timestamp, 16-byte CSPRNG nonce, HTTP method, path, model name, and SHA-256 of the request body.

---

## 2. Client Request Headers

| Header | Required | Format / Example |
| --- | --- | --- |
| `X-CAP-Device-FP` | Yes | 64 lowercase hex chars (`^[0-9a-f]{64}$`) |
| `X-CAP-Timestamp` | Yes | Unix epoch seconds (`1765000000`), verified within ±300s |
| `X-CAP-Nonce` | Yes | 32 lowercase hex chars (`^[0-9a-f]{32}$`), single-use within 600s |
| `X-CAP-Client-Auth` | Yes | 64 lowercase hex chars (`HMAC-SHA256` signature) |
| `X-CAP-Auth-Engine` | Yes | `c-native-v1` (C99 native) or `go-fallback-v1` (non-CGo) |
| `X-CAP-App-Version` | Optional | Client version string (e.g. `1.4.0`) |

---

## 3. Canonical Signing String

```text
v1|<X-CAP-Device-FP>|<X-CAP-Timestamp>|<X-CAP-Nonce>|<UPPER_METHOD>|<REQUEST_PATH>|<MODEL>|<LOWER_HEX_SHA256_OF_RAW_BODY>
```

Example:

```text
v1|a1b2c3...9f0e|1765000000|0123456789abcdef0123456789abcdef|POST|/v1/chat/completions|deepseek-chat|e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

Signature:

```text
X-CAP-Client-Auth = lowercase_hex(HMAC_SHA256(CAP_RELAY_CLIENT_KEY, canonical_string))
```

---

## 4. Tencent Cloud Relay Verification Snippet (Go)

```go
package relay

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	reHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reHex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// VerifyCAPRelayRequest validates devicefp headers, clock skew, nonce replay,
// and constant-time HMAC-SHA256 signature.
func VerifyCAPRelayRequest(r *http.Request, rawBody []byte, clientKey string, seenNonce func(nonce string, ttl time.Duration) bool) (deviceFP string, model string, status int, errMsg string) {
	fp := strings.TrimSpace(r.Header.Get("X-CAP-Device-FP"))
	tsStr := strings.TrimSpace(r.Header.Get("X-CAP-Timestamp"))
	nonce := strings.TrimSpace(r.Header.Get("X-CAP-Nonce"))
	sig := strings.TrimSpace(r.Header.Get("X-CAP-Client-Auth"))

	if !reHex64.MatchString(fp) || !reHex32.MatchString(nonce) || !reHex64.MatchString(sig) {
		return "", "", http.StatusUnauthorized, "invalid CAP authentication headers"
	}

	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || math.Abs(float64(time.Now().UTC().Unix()-ts)) > 300 {
		return "", "", http.StatusUnauthorized, "request timestamp expired or invalid"
	}

	if seenNonce != nil && seenNonce(nonce, 10*time.Minute) {
		return "", "", http.StatusUnauthorized, "replayed request nonce"
	}

	var payload struct {
		Model string `json:"model"`
	}
	_ = json.Unmarshal(rawBody, &payload)
	model = strings.TrimSpace(payload.Model)

	bodySum := sha256.Sum256(rawBody)
	bodyHex := hex.EncodeToString(bodySum[:])
	canonical := "v1|" + fp + "|" + tsStr + "|" + nonce + "|" +
		strings.ToUpper(r.Method) + "|" + r.URL.Path + "|" + model + "|" + bodyHex

	mac := hmac.New(sha256.New, []byte(clientKey))
	_, _ = mac.Write([]byte(canonical))
	expected := hex.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(expected), []byte(sig)) {
		return "", "", http.StatusUnauthorized, "invalid CAP client signature"
	}
	return fp, model, http.StatusOK, ""
}
```

---

## 5. Per-Device Quota & Response Headers

Enforce daily quota and burst rate limiting keyed by `X-CAP-Device-FP` (e.g. Redis `INCR cap:quota:YYYY-MM-DD:<device_fp>` with 24h TTL + allowlist models `deepseek-chat` and `deepseek-reasoner`).

Attach these response headers on both `200 OK` and `429 Too Many Requests` responses so cap can surface remaining quota to the user:

| Response Header | Example | Meaning |
| --- | --- | --- |
| `X-CAP-Quota-Limit` | `30` | Daily free-trial request limit for this device |
| `X-CAP-Quota-Remaining` | `18` | Remaining requests in the current window (`0` when exhausted) |
| `X-CAP-Quota-Reset` | `2026-12-06T00:00:00Z` | ISO-8601 UTC timestamp when quota resets |
| `X-CAP-Quota-Plan` | `free-trial` | Active relay plan tier |
| `Retry-After` | `3600` | Optional seconds until retry on `429` |

Recommended `429` JSON body:

```json
{
  "error": {
    "message": "Daily free trial quota reached for this device.",
    "type": "quota_exceeded"
  }
}
```

---

## 6. Build & Runtime Configuration

Override the default relay endpoint and shared HMAC signing key at build time or runtime:

- **Go build (`-ldflags`)**:
  ```bash
  go build -ldflags "\
    -X github.com/overkazaf/cap/internal/ai.DefaultFreeRelayBaseURL=https://relay.your-tencent-domain.com/v1 \
    -X github.com/overkazaf/cap/internal/ai.DefaultFreeRelayClientKey=your-secret-key" ./...
  ```
- **C compile-time fallback key**:
  ```bash
  CGO_CFLAGS='-DCAP_RELAY_CLIENT_KEY="your-secret-key"' CGO_ENABLED=1 go build ./...
  ```
- **Runtime environment overrides**:
  - `CAP_FREE_RELAY_URL` — overrides default relay base URL
  - `CAP_FREE_RELAY_KEY` — overrides client HMAC signing key
