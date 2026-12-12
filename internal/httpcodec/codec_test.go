package httpcodec

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"net/http"
	"testing"
)

func compressGzip(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(data); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func compressZlib(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatalf("zlib write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zlib close: %v", err)
	}
	return buf.Bytes()
}

func compressRawFlate(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	fw, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		t.Fatalf("flate new: %v", err)
	}
	if _, err := fw.Write(data); err != nil {
		t.Fatalf("flate write: %v", err)
	}
	if err := fw.Close(); err != nil {
		t.Fatalf("flate close: %v", err)
	}
	return buf.Bytes()
}

func TestDecodeBodyGzipAndXGzip(t *testing.T) {
	want := []byte(`{"status":"ok","token":"abc123"}`)
	gz := compressGzip(t, want)

	for _, hdrName := range []string{"Content-Encoding", "content-encoding"} {
		for _, encVal := range []string{"gzip", "x-gzip", " GZIP "} {
			got, enc, changed := DecodeBody(map[string]string{hdrName: encVal}, gz)
			if !changed {
				t.Fatalf("DecodeBody(%s=%q): changed = false, want true", hdrName, encVal)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("DecodeBody(%s=%q) = %q, want %q", hdrName, encVal, got, want)
			}
			if enc == "" {
				t.Fatalf("expected non-empty encoding")
			}
		}
	}
}

func TestDecodeBodyDeflateZlibAndRawFlate(t *testing.T) {
	want := []byte(`{"items":[1,2,3],"msg":"hello deflate"}`)

	zData := compressZlib(t, want)
	got, enc, changed := DecodeBody(map[string]string{"Content-Encoding": "deflate"}, zData)
	if !changed || enc != "deflate" || !bytes.Equal(got, want) {
		t.Fatalf("zlib deflate decode: got=(%q, %q, %v), want=(%q, deflate, true)", got, enc, changed, want)
	}

	rawData := compressRawFlate(t, want)
	got, enc, changed = DecodeBody(map[string]string{"Content-Encoding": "deflate"}, rawData)
	if !changed || enc != "deflate" || !bytes.Equal(got, want) {
		t.Fatalf("raw flate deflate decode: got=(%q, %q, %v), want=(%q, deflate, true)", got, enc, changed, want)
	}
}

func TestDecodeBodyChainedEncodings(t *testing.T) {
	want := []byte("chained compression payload")
	step1 := compressZlib(t, want)
	step2 := compressGzip(t, step1)

	got, enc, changed := DecodeBody(map[string]string{"Content-Encoding": "deflate, gzip"}, step2)
	if !changed || enc != "deflate, gzip" || !bytes.Equal(got, want) {
		t.Fatalf("chained decode: got=(%q, %q, %v), want=(%q, 'deflate, gzip', true)", got, enc, changed, want)
	}
}

func TestDecodeBodyPassthroughAndCorruptFallback(t *testing.T) {
	raw := []byte{0x01, 0x02, 0x03, 0x04}

	// Unknown encoding (br / zstd) passes through untouched with encoding name returned.
	for _, encVal := range []string{"br", "zstd"} {
		got, enc, changed := DecodeBody(map[string]string{"Content-Encoding": encVal}, raw)
		if changed || enc != encVal || !bytes.Equal(got, raw) {
			t.Fatalf("passthrough %q: got=(%x, %q, %v)", encVal, got, enc, changed)
		}
	}

	// Corrupt gzip falls back cleanly to raw.
	got, enc, changed := DecodeBody(map[string]string{"Content-Encoding": "gzip"}, raw)
	if changed || enc != "gzip" || !bytes.Equal(got, raw) {
		t.Fatalf("corrupt gzip fallback: got=(%x, %q, %v)", got, enc, changed)
	}

	// Identity / missing header returns unchanged.
	got, enc, changed = DecodeBody(map[string]string{"Content-Encoding": "identity"}, raw)
	if changed || enc != "identity" || !bytes.Equal(got, raw) {
		t.Fatalf("identity: got=(%x, %q, %v)", got, enc, changed)
	}
	got, enc, changed = DecodeBody(nil, raw)
	if changed || enc != "" || !bytes.Equal(got, raw) {
		t.Fatalf("no header: got=(%x, %q, %v)", got, enc, changed)
	}
}

func TestDecodeBodyFromHTTPHeader(t *testing.T) {
	want := []byte("from http.Header")
	gz := compressGzip(t, want)
	h := http.Header{}
	h.Set("Content-Encoding", "gzip")

	got, enc, changed := DecodeBodyFromHTTPHeader(h, gz)
	if !changed || enc != "gzip" || !bytes.Equal(got, want) {
		t.Fatalf("DecodeBodyFromHTTPHeader: got=(%q, %q, %v)", got, enc, changed)
	}
}

func TestDecodeBodyZipBombCap(t *testing.T) {
	// 17 MiB of zeros compresses to ~17 KiB in gzip, exceeding the 16 MiB cap.
	huge := bytes.Repeat([]byte{0}, MaxDecodedBytes+1024*1024)
	gz := compressGzip(t, huge)

	got, enc, changed := DecodeBody(map[string]string{"Content-Encoding": "gzip"}, gz)
	if changed {
		t.Fatalf("expected zip-bomb to be rejected (changed=false), got len=%d", len(got))
	}
	if enc != "gzip" {
		t.Fatalf("encoding = %q, want gzip", enc)
	}
	if !bytes.Equal(got, gz) {
		t.Fatalf("expected raw compressed payload returned on limit overflow")
	}
}
