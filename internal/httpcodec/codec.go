// Package httpcodec provides pure-Go HTTP Content-Encoding decoding helpers
// shared across cap's replay, sequence, gateway, and inspection engines.
package httpcodec

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"net/http"
	"strings"
)

// MaxDecodedBytes bounds decompressed HTTP payloads to 16 MiB to guard against
// zip bombs and pathological streams.
const MaxDecodedBytes = 16 * 1024 * 1024

var errDecompressedTooLarge = errors.New("httpcodec: decompressed payload exceeds limit")

// DecodeBody decodes raw HTTP payload bytes according to the Content-Encoding
// header in headers (matched case-insensitively).
//
// Supported encodings:
//   - gzip / x-gzip (compress/gzip)
//   - deflate (compress/zlib with raw RFC 1951 compress/flate fallback)
//   - chained encodings (comma-separated, decoded right-to-left per RFC 9110)
//
// Unknown encodings (e.g. br, zstd), empty payloads, corrupt streams, or
// payloads that exceed MaxDecodedBytes fall back cleanly to raw with
// changed=false while still returning the normalized encoding name.
func DecodeBody(headers map[string]string, raw []byte) (decoded []byte, encoding string, changed bool) {
	ce := lookupHeaderCI(headers, "Content-Encoding")
	return DecodeBodyWithEncoding(ce, raw)
}

// DecodeBodyFromHTTPHeader is a convenience wrapper over DecodeBody for
// standard net/http.Header maps.
func DecodeBodyFromHTTPHeader(h http.Header, raw []byte) (decoded []byte, encoding string, changed bool) {
	if len(h) == 0 {
		return raw, "", false
	}
	vals := h.Values("Content-Encoding")
	if len(vals) == 0 {
		// Handle non-canonical keys inserted directly into the map.
		for k, v := range h {
			if strings.EqualFold(k, "Content-Encoding") && len(v) > 0 {
				vals = append(vals, v...)
			}
		}
	}
	return DecodeBodyWithEncoding(strings.Join(vals, ", "), raw)
}

// DecodeBodyWithEncoding decodes raw using an explicit Content-Encoding header
// value (e.g. "gzip", "deflate", "br").
func DecodeBodyWithEncoding(contentEncoding string, raw []byte) (decoded []byte, encoding string, changed bool) {
	tokens := parseEncodingTokens(contentEncoding)
	if len(tokens) == 0 {
		return raw, "", false
	}
	normEncoding := strings.Join(tokens, ", ")
	if len(raw) == 0 {
		return raw, normEncoding, false
	}

	cur := raw
	didChange := false
	// RFC 9110 §8.4: encodings are listed in the order applied, so decode in reverse.
	for i := len(tokens) - 1; i >= 0; i-- {
		enc := tokens[i]
		switch enc {
		case "", "identity":
			continue
		case "gzip", "x-gzip":
			out, err := decodeGzip(cur, MaxDecodedBytes)
			if err != nil {
				return raw, normEncoding, false
			}
			cur = out
			didChange = true
		case "deflate":
			out, err := decodeDeflate(cur, MaxDecodedBytes)
			if err != nil {
				return raw, normEncoding, false
			}
			cur = out
			didChange = true
		default:
			// Unknown/unsupported encoding (e.g. br, zstd): pass through untouched.
			return raw, normEncoding, false
		}
	}

	if !didChange {
		return raw, normEncoding, false
	}
	return cur, normEncoding, true
}

func lookupHeaderCI(headers map[string]string, target string) string {
	for k, v := range headers {
		if strings.EqualFold(strings.TrimSpace(k), target) {
			return v
		}
	}
	return ""
}

func parseEncodingTokens(headerVal string) []string {
	if strings.TrimSpace(headerVal) == "" {
		return nil
	}
	parts := strings.Split(headerVal, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		tok := strings.ToLower(strings.TrimSpace(p))
		if tok != "" {
			out = append(out, tok)
		}
	}
	return out
}

func decodeGzip(raw []byte, limit int64) ([]byte, error) {
	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer gr.Close()
	return readBounded(gr, limit)
}

func decodeDeflate(raw []byte, limit int64) ([]byte, error) {
	// Standard RFC 1950 zlib wrapper first.
	if zr, err := zlib.NewReader(bytes.NewReader(raw)); err == nil {
		out, readErr := readBounded(zr, limit)
		_ = zr.Close()
		if readErr == nil {
			return out, nil
		}
		if errors.Is(readErr, errDecompressedTooLarge) {
			return nil, readErr
		}
	}
	// Fallback to raw RFC 1951 deflate stream (common HTTP quirk).
	fr := flate.NewReader(bytes.NewReader(raw))
	defer fr.Close()
	return readBounded(fr, limit)
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	out, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > limit {
		return nil, errDecompressedTooLarge
	}
	return out, nil
}
