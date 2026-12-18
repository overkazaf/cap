package pkgvault

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"
)

type resolvedProxyCtxKey struct{}

// safeOutboundTransportConfig configures newSafeOutboundTransportWithConfig.
type safeOutboundTransportConfig struct {
	AllowLoopback         bool
	ProxyURL              string
	ProxyURLFunc          func() string
	SelfProxyAddrs        []string
	SelfProxyAddrsFunc    func() []string
	ConnectTimeout        time.Duration
	IdleConnTimeout       time.Duration
	TLSHandshakeTimeout   time.Duration
	ExpectContinueTimeout time.Duration
	ResponseHeaderTimeout time.Duration
	DialContext           func(ctx context.Context, network, addr string) (net.Conn, error)
}

type safeOutboundRoundTripper struct {
	allowLoopback      bool
	explicitProxy      string
	explicitProxyFunc  func() string
	selfProxyAddrs     []string
	selfProxyAddrsFunc func() []string
	directTransport    *http.Transport
	proxiedTransport   *http.Transport
}

// newSafeOutboundTransport builds an SSRF-safe http.RoundTripper that supports
// explicit or environment-configured outbound proxies (HTTP_PROXY, HTTPS_PROXY,
// ALL_PROXY, NO_PROXY) while enforcing destination URL SSRF checks on every
// request and redirect, blocking self-proxy loops back into CAP's own MITM
// listener, and preserving strict DNS-validated safeDialContext on direct hops.
func newSafeOutboundTransport(
	allowLoopback bool,
	proxyURL string,
	customDial func(ctx context.Context, network, addr string) (net.Conn, error),
) (http.RoundTripper, func()) {
	return newSafeOutboundTransportWithConfig(safeOutboundTransportConfig{
		AllowLoopback: allowLoopback,
		ProxyURL:      proxyURL,
		DialContext:   customDial,
	})
}

func newSafeOutboundTransportWithConfig(cfg safeOutboundTransportConfig) (*safeOutboundRoundTripper, func()) {
	connectTimeout := cfg.ConnectTimeout
	if connectTimeout <= 0 {
		connectTimeout = 10 * time.Second
	}
	idleConnTimeout := cfg.IdleConnTimeout
	if idleConnTimeout <= 0 {
		idleConnTimeout = 30 * time.Second
	}
	tlsHandshakeTimeout := cfg.TLSHandshakeTimeout
	if tlsHandshakeTimeout <= 0 {
		tlsHandshakeTimeout = connectTimeout
	}
	expectContinueTimeout := cfg.ExpectContinueTimeout
	if expectContinueTimeout <= 0 {
		expectContinueTimeout = 2 * time.Second
	}
	responseHeaderTimeout := cfg.ResponseHeaderTimeout
	if responseHeaderTimeout <= 0 {
		responseHeaderTimeout = 30 * time.Second
	}

	dialer := &net.Dialer{
		Timeout:   connectTimeout,
		KeepAlive: 30 * time.Second,
	}

	dialTarget := func(ctx context.Context, network, target string) (net.Conn, error) {
		if cfg.DialContext != nil {
			return cfg.DialContext(ctx, network, target)
		}
		return dialer.DialContext(ctx, network, target)
	}

	safeDialContext := buildSafeDialContext(cfg.AllowLoopback, dialTarget)

	directTransport := &http.Transport{
		DialContext:           safeDialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		IdleConnTimeout:       idleConnTimeout,
		TLSHandshakeTimeout:   tlsHandshakeTimeout,
		ExpectContinueTimeout: expectContinueTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
		Proxy:                 nil,
	}

	proxiedTransport := &http.Transport{
		// When proxiedTransport is invoked, RoundTrip has already validated the
		// destination URL against SSRF rules AND resolved a non-nil outbound proxy.
		// Using dialTarget here permits dialing a user's local Clash/Surge/corporate
		// proxy (e.g. 127.0.0.1:7890) without relaxing destination SSRF validation.
		DialContext:           dialTarget,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		IdleConnTimeout:       idleConnTimeout,
		TLSHandshakeTimeout:   tlsHandshakeTimeout,
		ExpectContinueTimeout: expectContinueTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
		Proxy: func(req *http.Request) (*url.URL, error) {
			if req != nil {
				if u, ok := req.Context().Value(resolvedProxyCtxKey{}).(*url.URL); ok && u != nil {
					return u, nil
				}
			}
			return nil, errors.New("pkgvault: missing resolved outbound proxy")
		},
	}

	rt := &safeOutboundRoundTripper{
		allowLoopback:      cfg.AllowLoopback,
		explicitProxy:      strings.TrimSpace(cfg.ProxyURL),
		explicitProxyFunc:  cfg.ProxyURLFunc,
		selfProxyAddrs:     append([]string(nil), cfg.SelfProxyAddrs...),
		selfProxyAddrsFunc: cfg.SelfProxyAddrsFunc,
		directTransport:    directTransport,
		proxiedTransport:   proxiedTransport,
	}

	closeIdle := func() {
		directTransport.CloseIdleConnections()
		proxiedTransport.CloseIdleConnections()
	}
	return rt, closeIdle
}

func (rt *safeOutboundRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("pkgvault: invalid http request")
	}

	// ALWAYS enforce destination URL SSRF validation BEFORE consulting any proxy.
	if err := validateDownloadParsedURL(req.URL, rt.allowLoopback); err != nil {
		return nil, err
	}

	proxyURL, err := rt.resolveProxy(req)
	if err != nil {
		return nil, err
	}
	if proxyURL != nil {
		proxiedReq := req.WithContext(context.WithValue(req.Context(), resolvedProxyCtxKey{}, proxyURL))
		return rt.proxiedTransport.RoundTrip(proxiedReq)
	}
	return rt.directTransport.RoundTrip(req)
}

func (rt *safeOutboundRoundTripper) resolveProxy(req *http.Request) (*url.URL, error) {
	if req == nil || req.URL == nil {
		return nil, nil
	}

	// Never route loopback destinations (only reachable when allowLoopback=true)
	// through an external outbound proxy.
	if isLoopbackURLHost(req.URL.Hostname()) {
		return nil, nil
	}

	noProxy := lookupEnvCase("NO_PROXY", "no_proxy")
	if matchesNoProxy(req.URL, noProxy) {
		return nil, nil
	}

	selfAddrs := rt.collectSelfProxyAddrs()

	explicit := rt.explicitProxy
	if rt.explicitProxyFunc != nil {
		explicit = strings.TrimSpace(rt.explicitProxyFunc())
	}
	if explicit != "" {
		if strings.EqualFold(explicit, "direct") || strings.EqualFold(explicit, "none") {
			return nil, nil
		}
		parsed, err := parseOutboundProxyURL(explicit)
		if err != nil {
			return nil, err
		}
		if parsed != nil && !isSelfMITMProxy(parsed, selfAddrs) {
			return parsed, nil
		}
		// If explicit proxy points back to CAP's own MITM listener, ignore it
		// and fall through to check non-self environment proxies or direct dial.
	}

	for _, rawEnv := range envProxyCandidatesForScheme(req.URL.Scheme) {
		parsed, err := parseOutboundProxyURL(rawEnv)
		if err != nil {
			return nil, err
		}
		if parsed == nil {
			continue
		}
		if isSelfMITMProxy(parsed, selfAddrs) {
			continue
		}
		return parsed, nil
	}

	return nil, nil
}

func (rt *safeOutboundRoundTripper) collectSelfProxyAddrs() []string {
	var out []string
	for _, a := range rt.selfProxyAddrs {
		if trimmed := strings.TrimSpace(a); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if rt.selfProxyAddrsFunc != nil {
		for _, a := range rt.selfProxyAddrsFunc() {
			if trimmed := strings.TrimSpace(a); trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	return out
}

func buildSafeDialContext(
	allowLoopback bool,
	dialTarget func(ctx context.Context, network, target string) (net.Conn, error),
) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("pkgvault: invalid dial address %q: %w", addr, err)
		}
		if parsedAddr, parseErr := netip.ParseAddr(host); parseErr == nil {
			cleanAddr := parsedAddr.WithZone("").Unmap()
			if !(allowLoopback && cleanAddr.IsLoopback() && parsedAddr.Zone() == "") {
				if !isAllowedDownloadPublicAddr(cleanAddr) {
					return nil, fmt.Errorf("pkgvault: blocked SSRF dial to non-public IP %q", host)
				}
			}
			return dialTarget(ctx, network, net.JoinHostPort(cleanAddr.String(), port))
		}

		if !(allowLoopback && strings.EqualFold(host, "localhost")) {
			if isBlockedDownloadHostname(host) {
				return nil, fmt.Errorf("pkgvault: blocked SSRF hostname %q", host)
			}
		}

		ips, lookupErr := net.DefaultResolver.LookupIPAddr(ctx, host)
		if lookupErr != nil {
			return nil, fmt.Errorf("pkgvault: resolve host %q: %w", host, lookupErr)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("pkgvault: no IP addresses resolved for %q", host)
		}
		for _, ipAddr := range ips {
			if allowLoopback && ipAddr.IP.IsLoopback() {
				continue
			}
			if !isAllowedDownloadPublicIP(ipAddr.IP) {
				return nil, fmt.Errorf("pkgvault: blocked SSRF resolved non-public IP %s for host %q", ipAddr.IP.String(), host)
			}
		}

		var lastErr error
		for _, ipAddr := range ips {
			conn, dialErr := dialTarget(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

func parseOutboundProxyURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "direct") || strings.EqualFold(trimmed, "none") {
		return nil, nil
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return nil, errors.New("pkgvault: invalid outbound proxy containing control characters")
		}
	}
	candidate := trimmed
	if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}
	parsed, err := url.Parse(candidate)
	if err != nil {
		return nil, fmt.Errorf("pkgvault: invalid outbound proxy: %w", err)
	}
	scheme := strings.ToLower(strings.TrimSpace(parsed.Scheme))
	switch scheme {
	case "http", "https", "socks5", "socks5h":
		parsed.Scheme = scheme
	default:
		return nil, fmt.Errorf("pkgvault: unsupported outbound proxy scheme %q", parsed.Scheme)
	}
	host := strings.TrimSpace(parsed.Hostname())
	if host == "" {
		return nil, errors.New("pkgvault: invalid outbound proxy: host is required")
	}
	return parsed, nil
}

func envProxyCandidatesForScheme(scheme string) []string {
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		for _, existing := range out {
			if existing == v {
				return
			}
		}
		out = append(out, v)
	}

	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "https":
		add(lookupEnvCase("HTTPS_PROXY", "https_proxy"))
	case "http":
		add(lookupEnvCase("HTTP_PROXY", "http_proxy"))
	}
	add(lookupEnvCase("ALL_PROXY", "all_proxy"))
	return out
}

func lookupEnvCase(upperKey, lowerKey string) string {
	if v, ok := os.LookupEnv(upperKey); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv(lowerKey); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return ""
}

func effectiveURLPort(u *url.URL) string {
	if u == nil {
		return ""
	}
	if p := strings.TrimSpace(u.Port()); p != "" {
		return p
	}
	switch strings.ToLower(strings.TrimSpace(u.Scheme)) {
	case "https":
		return "443"
	case "socks5", "socks5h":
		return "1080"
	default:
		return "80"
	}
}

func isLoopbackURLHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "localhost" {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.WithZone("").Unmap().IsLoopback()
	}
	return false
}

func isSelfMITMProxy(proxyURL *url.URL, selfAddrs []string) bool {
	if proxyURL == nil || len(selfAddrs) == 0 {
		return false
	}
	proxyHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(proxyURL.Hostname()), "."))
	proxyPort := effectiveURLPort(proxyURL)
	if proxyHost == "" || proxyPort == "" {
		return false
	}

	var localIPs map[netip.Addr]struct{}
	ensureLocalIPs := func() map[netip.Addr]struct{} {
		if localIPs != nil {
			return localIPs
		}
		localIPs = make(map[netip.Addr]struct{})
		if addrs, err := net.InterfaceAddrs(); err == nil {
			for _, a := range addrs {
				if ipNet, ok := a.(*net.IPNet); ok && ipNet != nil && ipNet.IP != nil {
					if addr, ok := netip.AddrFromSlice(ipNet.IP); ok {
						localIPs[addr.WithZone("").Unmap()] = struct{}{}
					}
				}
			}
		}
		return localIPs
	}

	proxyAddr, proxyIsIP := parseUnmappedAddr(proxyHost)
	proxyIsLoopback := proxyHost == "localhost" || (proxyIsIP && (proxyAddr.IsLoopback() || proxyAddr.IsUnspecified()))

	for _, rawSelf := range selfAddrs {
		selfHost, selfPort := parseSelfListenHostPort(rawSelf)
		if selfPort == "" || selfPort != proxyPort {
			continue
		}
		if strings.EqualFold(selfHost, proxyHost) {
			return true
		}
		selfAddr, selfIsIP := parseUnmappedAddr(selfHost)
		selfIsWildcard := selfHost == "" || selfHost == "*" || (selfIsIP && selfAddr.IsUnspecified())
		selfIsLoopback := selfHost == "localhost" || (selfIsIP && selfAddr.IsLoopback())

		if selfIsWildcard {
			if proxyIsLoopback {
				return true
			}
			if proxyIsIP {
				if _, ok := ensureLocalIPs()[proxyAddr]; ok {
					return true
				}
			}
		}
		if selfIsLoopback && proxyIsLoopback {
			return true
		}
		if selfIsIP && proxyIsIP && selfAddr == proxyAddr {
			return true
		}
	}
	return false
}

func parseUnmappedAddr(host string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.WithZone("").Unmap(), true
}

func parseSelfListenHostPort(raw string) (host, port string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ""
	}
	if strings.Contains(trimmed, "://") {
		if u, err := url.Parse(trimmed); err == nil {
			return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), ".")), effectiveURLPort(u)
		}
	}
	if h, p, err := net.SplitHostPort(trimmed); err == nil {
		return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), ".")), strings.TrimSpace(p)
	}
	// Bare port number (e.g. "8080") represents wildcard bind on that port.
	allDigits := true
	for _, r := range trimmed {
		if r < '0' || r > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "0.0.0.0", trimmed
	}
	return "", ""
}

func matchesNoProxy(target *url.URL, noProxy string) bool {
	if target == nil || strings.TrimSpace(noProxy) == "" {
		return false
	}
	targetHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target.Hostname()), "."))
	if targetHost == "" {
		return false
	}
	targetPort := effectiveURLPort(target)
	targetAddr, targetIsIP := parseUnmappedAddr(targetHost)

	for _, rawEntry := range strings.Split(noProxy, ",") {
		entry := strings.ToLower(strings.TrimSpace(rawEntry))
		if entry == "" {
			continue
		}
		if entry == "*" {
			return true
		}
		if pfx, err := netip.ParsePrefix(entry); err == nil {
			if targetIsIP && pfx.Contains(targetAddr) {
				return true
			}
			continue
		}

		entryHost := entry
		entryPort := ""
		if h, p, err := net.SplitHostPort(entry); err == nil {
			entryHost = strings.Trim(h, "[]")
			entryPort = strings.TrimSpace(p)
		}
		entryHost = strings.TrimSuffix(strings.TrimSpace(entryHost), ".")
		if entryHost == "" {
			continue
		}
		if entryPort != "" && entryPort != targetPort {
			continue
		}

		if entryAddr, ok := parseUnmappedAddr(entryHost); ok {
			if targetIsIP && targetAddr == entryAddr {
				return true
			}
			continue
		}

		domain := strings.TrimPrefix(entryHost, ".")
		if domain == "" {
			continue
		}
		if targetHost == domain || strings.HasSuffix(targetHost, "."+domain) {
			return true
		}
	}
	return false
}
