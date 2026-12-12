package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"math/bits"
	"net"
	"net/http"
	"strings"
	"testing"
)

func TestDecodeNetworkPort(t *testing.T) {
	// Simulate Linux kernel writing network-byte-order (big-endian) sin_port
	// into memory, then Go reading syscall.RawSockaddrInet4.Port in native endian.
	ports := []uint16{1, 80, 443, 8080, 8443, 65535}
	for _, want := range ports {
		var mem [2]byte
		binary.BigEndian.PutUint16(mem[:], want)
		rawField := binary.NativeEndian.Uint16(mem[:])

		got := decodeNetworkPort(rawField)
		if got != want {
			t.Errorf("decodeNetworkPort(raw=0x%04x for port %d) = %d, want %d", rawField, want, got, want)
		}
		// Sanity-check little-endian hosts match bits.ReverseBytes16.
		if binary.NativeEndian.Uint16([]byte{0x01, 0x00}) == 1 {
			if rev := bits.ReverseBytes16(rawField); rev != want {
				t.Errorf("bits.ReverseBytes16 sanity mismatch for port %d: got %d", want, rev)
			}
		}
	}
}

func TestDetectPlainHTTPVsTLS(t *testing.T) {
	cases := []struct {
		name      string
		payload   []byte
		wantPlain bool
	}{
		{"tls_client_hello", []byte{0x16, 0x03, 0x01, 0x00, 0x20, 0x01}, false},
		{"http_get", []byte("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"), true},
		{"http_post", []byte("POST /api/login HTTP/1.1\r\nHost: example.com\r\n\r\n"), true},
		{"http_delete", []byte("DELETE /item/1 HTTP/1.1\r\nHost: example.com\r\n\r\n"), true},
		{"http_options", []byte("OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n"), true},
		{"opaque_binary", []byte{0x00, 0x01, 0x02, 0x03, 0x04}, false},
		{"non_http_ascii", []byte("HELLO WORLD\r\n"), false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			br := bufio.NewReader(bytes.NewReader(tc.payload))
			got, err := detectPlainHTTP(nil, br)
			if err != nil {
				t.Fatalf("detectPlainHTTP: %v", err)
			}
			if got != tc.wantPlain {
				t.Fatalf("detectPlainHTTP(%q) = %v, want %v", tc.name, got, tc.wantPlain)
			}
			rest, err := io.ReadAll(br)
			if err != nil {
				t.Fatalf("ReadAll after peek: %v", err)
			}
			if !bytes.Equal(rest, tc.payload) {
				t.Fatalf("peek consumed bytes: got %x, want %x", rest, tc.payload)
			}
		})
	}
}

func TestForwardPlainHTTPRewritesAbsoluteURL(t *testing.T) {
	clientSide, redirClient := net.Pipe()
	redirProxy, proxySide := net.Pipe()
	defer clientSide.Close()
	defer proxySide.Close()

	// Mock explicit HTTP proxy side.
	proxyErrCh := make(chan error, 1)
	var seenRequestLine string
	var seenHost string
	var seenBody string
	go func() {
		defer proxySide.Close()
		br := bufio.NewReader(proxySide)
		line, err := br.ReadString('\n')
		if err != nil {
			proxyErrCh <- err
			return
		}
		seenRequestLine = strings.TrimSpace(line)
		// Reconstruct reader with first line so http.ReadRequest parses cleanly.
		full := io.MultiReader(strings.NewReader(line), br)
		req, err := http.ReadRequest(bufio.NewReader(full))
		if err != nil {
			proxyErrCh <- err
			return
		}
		seenHost = req.Host
		b, _ := io.ReadAll(req.Body)
		_ = req.Body.Close()
		seenBody = string(b)

		resp := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong"
		_, err = proxySide.Write([]byte(resp))
		proxyErrCh <- err
	}()

	// Redir goroutine.
	redirDone := make(chan error, 1)
	go func() {
		defer redirClient.Close()
		defer redirProxy.Close()
		br := bufio.NewReader(redirClient)
		isPlain, err := detectPlainHTTP(redirClient, br)
		if err != nil {
			redirDone <- err
			return
		}
		if !isPlain {
			redirDone <- io.ErrUnexpectedEOF
			return
		}
		redirDone <- forwardPlainHTTP(br, redirClient, redirProxy, "93.184.216.34:80")
	}()

	// Client sends origin-form HTTP POST over port 80.
	rawReq := "POST /v1/ping?a=1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
	if _, err := clientSide.Write([]byte(rawReq)); err != nil {
		t.Fatalf("client write: %v", err)
	}
	respBytes, err := io.ReadAll(clientSide)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}

	if err := <-proxyErrCh; err != nil {
		t.Fatalf("proxy side error: %v", err)
	}
	if err := <-redirDone; err != nil {
		t.Fatalf("forwardPlainHTTP error: %v", err)
	}

	if seenRequestLine != "POST http://api.example.com/v1/ping?a=1 HTTP/1.1" {
		t.Fatalf("proxy saw request line %q, want absolute-form proxy request", seenRequestLine)
	}
	if seenHost != "api.example.com" || seenBody != "hello" {
		t.Fatalf("proxy saw host=%q body=%q", seenHost, seenBody)
	}
	if !strings.Contains(string(respBytes), "200 OK") || !strings.HasSuffix(string(respBytes), "pong") {
		t.Fatalf("unexpected client response: %q", string(respBytes))
	}
}

func TestForwardCONNECTTunnelsTLSClientHello(t *testing.T) {
	clientSide, redirClient := net.Pipe()
	redirProxy, proxySide := net.Pipe()
	defer clientSide.Close()
	defer proxySide.Close()

	tlsHello := []byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05}
	serverHello := []byte{0x16, 0x03, 0x03, 0x00, 0x02, 0xaa, 0xbb}

	proxyErrCh := make(chan error, 1)
	var seenConnectLine string
	var seenTunnelBytes []byte
	go func() {
		defer proxySide.Close()
		br := bufio.NewReader(proxySide)
		req, err := http.ReadRequest(br)
		if err != nil {
			proxyErrCh <- err
			return
		}
		seenConnectLine = req.Method + " " + req.Host
		if _, err := proxySide.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			proxyErrCh <- err
			return
		}
		buf := make([]byte, len(tlsHello))
		if _, err := io.ReadFull(br, buf); err != nil {
			proxyErrCh <- err
			return
		}
		seenTunnelBytes = buf
		_, err = proxySide.Write(serverHello)
		proxyErrCh <- err
	}()

	redirDone := make(chan error, 1)
	go func() {
		defer redirClient.Close()
		defer redirProxy.Close()
		br := bufio.NewReader(redirClient)
		isPlain, err := detectPlainHTTP(redirClient, br)
		if err != nil {
			redirDone <- err
			return
		}
		if isPlain {
			redirDone <- io.ErrUnexpectedEOF
			return
		}
		redirDone <- forwardCONNECT(br, redirClient, redirProxy, "93.184.216.34:443")
	}()

	if _, err := clientSide.Write(tlsHello); err != nil {
		t.Fatalf("client write TLS hello: %v", err)
	}
	gotServer := make([]byte, len(serverHello))
	if _, err := io.ReadFull(clientSide, gotServer); err != nil {
		t.Fatalf("client read server hello: %v", err)
	}
	_ = clientSide.Close()

	if err := <-proxyErrCh; err != nil {
		t.Fatalf("proxy side error: %v", err)
	}
	if err := <-redirDone; err != nil {
		t.Fatalf("forwardCONNECT error: %v", err)
	}

	if seenConnectLine != "CONNECT 93.184.216.34:443" {
		t.Fatalf("proxy saw %q, want CONNECT 93.184.216.34:443", seenConnectLine)
	}
	if !bytes.Equal(seenTunnelBytes, tlsHello) {
		t.Fatalf("tunneled TLS ClientHello mismatch: got %x, want %x", seenTunnelBytes, tlsHello)
	}
	if !bytes.Equal(gotServer, serverHello) {
		t.Fatalf("server response mismatch: got %x, want %x", gotServer, serverHello)
	}
}
