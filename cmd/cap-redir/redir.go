package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	tlsHandshakeRecordType = 0x16
	peekProtoTimeout       = 2 * time.Second
)

// decodeNetworkPort converts a uint16 holding a network-byte-order (big-endian)
// port in host memory (as written by Linux getsockopt SO_ORIGINAL_DST into
// syscall.RawSockaddrInet{4,6}.Port) into a host-order TCP port number.
func decodeNetworkPort(raw uint16) uint16 {
	var b [2]byte
	binary.NativeEndian.PutUint16(b[:], raw)
	return binary.BigEndian.Uint16(b[:])
}

// isPlainHTTPPrefix reports whether the initial client bytes look like a
// plaintext HTTP/1.x request method rather than TLS (0x16) or binary traffic.
func isPlainHTTPPrefix(prefix []byte) bool {
	if len(prefix) == 0 || prefix[0] == tlsHandshakeRecordType {
		return false
	}
	s := string(prefix)
	for _, verb := range []string{
		"GET ",
		"POST ",
		"PUT ",
		"DELETE ",
		"HEAD ",
		"OPTIONS ",
		"PATCH ",
		"TRACE ",
	} {
		if len(s) >= len(verb) {
			if strings.HasPrefix(s, verb) {
				return true
			}
		} else if strings.HasPrefix(verb, s) && len(s) >= 4 {
			return true
		}
	}
	return false
}

// detectPlainHTTP peeks the initial bytes from br to distinguish TLS
// ClientHello (0x16) / opaque TCP from plaintext HTTP/1.x requests.
func detectPlainHTTP(client net.Conn, br *bufio.Reader) (plainHTTP bool, err error) {
	if client != nil {
		_ = client.SetReadDeadline(time.Now().Add(peekProtoTimeout))
		defer func() { _ = client.SetReadDeadline(time.Time{}) }()
	}

	first, err := br.Peek(1)
	if err != nil {
		if os.IsTimeout(err) {
			// Server-speaks-first protocol: fall back to CONNECT tunnel.
			return false, nil
		}
		return false, err
	}
	if first[0] == tlsHandshakeRecordType {
		return false, nil
	}
	switch first[0] {
	case 'G', 'P', 'D', 'H', 'O', 'T':
	default:
		return false, nil
	}

	n := br.Buffered()
	if n < 4 {
		n = 4
	}
	if n > 8 {
		n = 8
	}
	prefix, peekErr := br.Peek(n)
	if peekErr != nil {
		if len(prefix) > 0 {
			return isPlainHTTPPrefix(prefix), nil
		}
		if os.IsTimeout(peekErr) {
			return false, nil
		}
		return false, peekErr
	}
	return isPlainHTTPPrefix(prefix), nil
}

// forwardRedirected inspects the first client byte(s) and forwards plaintext
// HTTP requests directly to the explicit HTTP proxy (preserving origin Host &
// rewriting origin-form request targets to absolute-form), while tunneling TLS
// (0x16 ClientHello) and non-HTTP traffic via HTTP CONNECT.
func forwardRedirected(client net.Conn, proxyAddr, origDst string) {
	defer client.Close()

	br := bufio.NewReaderSize(client, 8192)
	isPlainHTTP, err := detectPlainHTTP(client, br)
	if err != nil {
		if err != io.EOF {
			log.Printf("peek protocol for %s: %v", origDst, err)
		}
		return
	}

	proxyConn, err := net.DialTimeout("tcp", proxyAddr, 10*time.Second)
	if err != nil {
		log.Printf("dial proxy %s: %v", proxyAddr, err)
		return
	}
	defer proxyConn.Close()

	if isPlainHTTP {
		if err := forwardPlainHTTP(br, client, proxyConn, origDst); err != nil && err != io.EOF {
			log.Printf("forward plain HTTP %s: %v", origDst, err)
		}
		return
	}

	if err := forwardCONNECT(br, client, proxyConn, origDst); err != nil && err != io.EOF {
		log.Printf("forward CONNECT %s: %v", origDst, err)
	}
}

func forwardCONNECT(clientBR *bufio.Reader, client, proxyConn net.Conn, origDst string) error {
	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", origDst, origDst)
	if _, err := proxyConn.Write([]byte(connectReq)); err != nil {
		return fmt.Errorf("write CONNECT: %w", err)
	}

	proxyBR := bufio.NewReaderSize(proxyConn, 8192)
	resp, err := http.ReadResponse(proxyBR, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return fmt.Errorf("read CONNECT response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("CONNECT %s failed: %s", origDst, resp.Status)
	}

	relayBuffered(clientBR, client, proxyBR, proxyConn)
	return nil
}

func forwardPlainHTTP(clientBR *bufio.Reader, client, proxyConn net.Conn, origDst string) error {
	respDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(client, proxyConn)
		close(respDone)
	}()

	for {
		req, err := http.ReadRequest(clientBR)
		if err != nil {
			if err == io.EOF {
				break
			}
			return err
		}

		host := strings.TrimSpace(req.Host)
		if host == "" {
			host = origDst
		}
		if req.URL.Scheme == "" {
			req.URL.Scheme = "http"
		}
		if req.URL.Host == "" {
			req.URL.Host = host
		}
		if req.Host == "" {
			req.Host = host
		}
		if _, hasUA := req.Header["User-Agent"]; !hasUA {
			req.Header["User-Agent"] = []string{}
		}

		isUpgrade := strings.TrimSpace(req.Header.Get("Upgrade")) != ""
		closeAfter := req.Close

		writeErr := req.WriteProxy(proxyConn)
		_ = req.Body.Close()
		if writeErr != nil {
			return writeErr
		}

		if isUpgrade {
			_, _ = io.Copy(proxyConn, clientBR)
			break
		}
		if closeAfter {
			break
		}
	}

	if tc, ok := proxyConn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	<-respDone
	return nil
}

func relayBuffered(clientBR *bufio.Reader, client net.Conn, proxyBR *bufio.Reader, proxyConn net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(proxyConn, clientBR)
		if tc, ok := proxyConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, proxyBR)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
}
