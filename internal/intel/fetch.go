package intel

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxFetchDocBytes = 256 * 1024 // 256 KiB hard response read cap
	maxFetchRedirects = 5
	defaultFetchTimeout = 12 * time.Second
)

var (
	reHTMLComment   = regexp.MustCompile(`(?s)<!--.*?-->`)
	reHTMLHead      = regexp.MustCompile(`(?is)<head\b[^>]*>.*?</head>`)
	reHTMLScript    = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script>`)
	reHTMLStyle     = regexp.MustCompile(`(?is)<style\b[^>]*>.*?</style>`)
	reHTMLNoScript  = regexp.MustCompile(`(?is)<noscript\b[^>]*>.*?</noscript>`)
	reHTMLSVG       = regexp.MustCompile(`(?is)<svg\b[^>]*>.*?</svg>`)
	reHTMLTitle     = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title>`)
	reHTMLBlockTag  = regexp.MustCompile(`(?i)</?(?:p|div|br|hr|li|ul|ol|h[1-6]|tr|table|section|article|header|footer|main|nav|pre|blockquote)\b[^>]*>`)
	reHTMLAnyTag    = regexp.MustCompile(`<[^>]+>`)
	reMultiBlankLn  = regexp.MustCompile(`\n{3,}`)

	// Non-public special-purpose IP prefixes that must never be dialed by FetchSafeDocument.
	blockedSpecialPrefixes = mustParsePrefixes(
		"0.0.0.0/8",       // "This" network (RFC 1122)
		"10.0.0.0/8",      // RFC 1918 private
		"100.64.0.0/10",   // CGNAT / Shared Address Space (RFC 6598, includes 100.100.100.200 metadata)
		"127.0.0.0/8",     // Loopback
		"169.254.0.0/16",  // Link-local & cloud metadata (AWS/GCP/Azure 169.254.169.254)
		"172.16.0.0/12",   // RFC 1918 private
		"192.0.0.0/24",    // IETF Protocol Assignments
		"192.0.2.0/24",    // TEST-NET-1
		"192.88.99.0/24",  // 6to4 Relay Anycast
		"192.168.0.0/16",  // RFC 1918 private
		"198.18.0.0/15",   // Benchmarking
		"198.51.100.0/24", // TEST-NET-2
		"203.0.113.0/24",  // TEST-NET-3
		"224.0.0.0/4",     // Multicast
		"240.0.0.0/4",     // Reserved / Broadcast (255.255.255.255/32)
		"::/128",          // Unspecified
		"::1/128",         // Loopback
		"64:ff9b::/96",    // NAT64 well-known
		"64:ff9b:1::/48",  // NAT64 local-use
		"100::/64",        // Discard-Only
		"2001::/32",       // Teredo
		"2001:db8::/32",   // Documentation
		"2002::/16",       // 6to4
		"fc00::/7",        // Unique Local Address (ULA, includes fd00:ec2::254)
		"fe80::/10",       // Link-local unicast
		"ff00::/8",        // Multicast
	)
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, s := range cidrs {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// isAllowedPublicIP verifies that ip is a valid, globally routable public
// unicast IP address. IPv4-mapped IPv6 addresses are unmapped before checks.
func isAllowedPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() {
		return false
	}
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		!addr.IsGlobalUnicast() {
		return false
	}
	for _, pfx := range blockedSpecialPrefixes {
		if pfx.Contains(addr) {
			return false
		}
	}
	return true
}

func isBlockedHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return true
	}
	if h == "localhost" ||
		h == "metadata" ||
		h == "metadata.google.internal" ||
		h == "metadata.goog" ||
		strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".local") ||
		strings.HasSuffix(h, ".internal") ||
		strings.HasSuffix(h, ".localdomain") {
		return true
	}
	return false
}

func (c *Client) validateFetchURL(u *url.URL) error {
	if u == nil {
		return errors.New("invalid URL")
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "https" {
		if !(c != nil && c.allowTestHTTP && scheme == "http") {
			return fmt.Errorf("blocked URL scheme %q: only https:// is allowed", u.Scheme)
		}
	}
	if u.User != nil {
		return errors.New("blocked URL: embedded credentials are not allowed")
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return errors.New("blocked URL: missing hostname")
	}
	for _, r := range host {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return errors.New("blocked URL: invalid characters in hostname")
		}
	}

	if ip := net.ParseIP(host); ip != nil {
		if !(c != nil && c.allowTestLoopback && ip.IsLoopback()) {
			if !isAllowedPublicIP(ip) {
				return fmt.Errorf("blocked SSRF target IP %q", host)
			}
		}
		return nil
	}

	if !(c != nil && c.allowTestLoopback && strings.EqualFold(host, "localhost")) {
		if isBlockedHostname(host) {
			return fmt.Errorf("blocked SSRF hostname %q", host)
		}
	}
	return nil
}

// FetchSafeDocument fetches an external HTTPS document with airtight SSRF
// protection (HTTPS-only, DNS resolution + global-unicast validation on EVERY
// resolved IP, direct dial to validated IP, identical validation on every
// redirect target, bounded 256 KiB read, clean HTML-to-text extraction).
func FetchSafeDocument(ctx context.Context, rawURL string) (*FetchDocResponse, error) {
	return NewClient().FetchSafeDocument(ctx, rawURL)
}

// FetchSafeDocument fetches an external HTTPS document using SSRF-hardened
// transport and bounded 256 KiB extraction.
func (c *Client) FetchSafeDocument(ctx context.Context, rawURL string) (*FetchDocResponse, error) {
	if c == nil {
		c = NewClient()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, errors.New("url is required")
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return nil, errors.New("blocked URL: control characters are not allowed")
		}
	}

	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("parse url: %w", err)
	}
	if err := c.validateFetchURL(parsed); err != nil {
		return nil, err
	}

	timeout := c.searchTimeout
	if timeout <= 0 {
		timeout = defaultFetchTimeout
	}
	fetchCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := &net.Dialer{
		Timeout:   8 * time.Second,
		KeepAlive: 15 * time.Second,
	}

	safeDialContext := func(dctx context.Context, network, addr string) (net.Conn, error) {
		host, port, splitErr := net.SplitHostPort(addr)
		if splitErr != nil {
			return nil, fmt.Errorf("invalid dial address %q: %w", addr, splitErr)
		}
		if ip := net.ParseIP(host); ip != nil {
			if !(c.allowTestLoopback && ip.IsLoopback()) {
				if !isAllowedPublicIP(ip) {
					return nil, fmt.Errorf("blocked SSRF dial to non-public IP %q", host)
				}
			}
			if c.testDialAddr != nil {
				return c.testDialAddr(dctx, network, net.JoinHostPort(ip.String(), port))
			}
			return dialer.DialContext(dctx, network, net.JoinHostPort(ip.String(), port))
		}

		if !(c.allowTestLoopback && strings.EqualFold(host, "localhost")) {
			if isBlockedHostname(host) {
				return nil, fmt.Errorf("blocked SSRF hostname %q", host)
			}
		}

		var ips []net.IPAddr
		var lookupErr error
		if c.testResolveIPs != nil {
			ips, lookupErr = c.testResolveIPs(dctx, host)
		} else {
			ips, lookupErr = net.DefaultResolver.LookupIPAddr(dctx, host)
		}
		if lookupErr != nil {
			return nil, fmt.Errorf("resolve host %q: %w", host, lookupErr)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", host)
		}

		// Validate EVERY resolved IP before dialing any of them so split-horizon /
		// dual-record DNS responses containing an internal address are rejected.
		for _, ipAddr := range ips {
			if c.allowTestLoopback && ipAddr.IP.IsLoopback() {
				continue
			}
			if !isAllowedPublicIP(ipAddr.IP) {
				return nil, fmt.Errorf("blocked SSRF resolved non-public IP %s for host %q", ipAddr.IP.String(), host)
			}
		}

		var lastDialErr error
		for _, ipAddr := range ips {
			target := net.JoinHostPort(ipAddr.IP.String(), port)
			var conn net.Conn
			if c.testDialAddr != nil {
				conn, lastDialErr = c.testDialAddr(dctx, network, target)
			} else {
				conn, lastDialErr = dialer.DialContext(dctx, network, target)
			}
			if lastDialErr == nil {
				return conn, nil
			}
		}
		return nil, lastDialErr
	}

	transport := &http.Transport{
		DialContext:           safeDialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       15 * time.Second,
		TLSHandshakeTimeout:   8 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		// Explicitly disable environment proxy bypass so SSRF checks cannot be circumvented.
		Proxy: nil,
	}
	if c.testTLSConfig != nil {
		transport.TLSClientConfig = c.testTLSConfig.Clone()
	}
	defer transport.CloseIdleConnections()

	httpClient := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxFetchRedirects {
				return fmt.Errorf("stopped after %d redirects", maxFetchRedirects)
			}
			if err := c.validateFetchURL(req.URL); err != nil {
				return fmt.Errorf("redirect blocked: %w", err)
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", intelUserAgent)
	req.Header.Set("Accept", "text/html, text/plain, text/markdown, application/json;q=0.8, */*;q=0.5")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch document: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("fetch document failed: HTTP %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxFetchDocBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read document body: %w", err)
	}
	truncated := false
	if len(raw) > maxFetchDocBytes {
		truncated = true
		raw = raw[:maxFetchDocBytes]
	}
	bytesRead := len(raw)

	rawCT := strings.TrimSpace(resp.Header.Get("Content-Type"))
	mediaType := rawCT
	if mt, _, perr := mime.ParseMediaType(rawCT); perr == nil && mt != "" {
		mediaType = mt
	}
	if mediaType == "" {
		mediaType = http.DetectContentType(raw)
	}

	// Ensure valid UTF-8 after bounded truncation.
	textBody := sanitizeUTF8Text(raw)
	finalURL := parsed.String()
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	title := ""
	content := ""
	lowMT := strings.ToLower(mediaType)
	if strings.Contains(lowMT, "html") || strings.Contains(lowMT, "xhtml") || looksLikeHTML(textBody) {
		title = extractHTMLTitle(textBody)
		content = extractReadableHTMLText(textBody)
	} else {
		content = cleanPlainText(textBody)
	}

	if title == "" {
		title = deriveFallbackTitleFromURL(finalURL, content)
	}

	return &FetchDocResponse{
		URL:         finalURL,
		Title:       title,
		Content:     content,
		ContentType: mediaType,
		Truncated:   truncated,
		BytesRead:   bytesRead,
		FetchedAt:   c.now().UTC().Format(time.RFC3339),
	}, nil
}

func sanitizeUTF8Text(raw []byte) string {
	if utf8.Valid(raw) {
		return string(raw)
	}
	// Strip up to 3 trailing bytes in case bounded read split a multi-byte rune.
	trimmed := raw
	for i := 0; i < 3 && len(trimmed) > 0; i++ {
		trimmed = trimmed[:len(trimmed)-1]
		if utf8.Valid(trimmed) {
			return string(trimmed)
		}
	}
	return strings.ToValidUTF8(string(raw), "")
}

func looksLikeHTML(s string) bool {
	sample := strings.ToLower(strings.TrimSpace(truncateRunes(s, 512)))
	return strings.HasPrefix(sample, "<!doctype html") ||
		strings.HasPrefix(sample, "<html") ||
		strings.Contains(sample, "<head>") ||
		strings.Contains(sample, "<body")
}

func extractHTMLTitle(raw string) string {
	m := reHTMLTitle.FindStringSubmatch(raw)
	if len(m) < 2 {
		return ""
	}
	t := reHTMLAnyTag.ReplaceAllString(m[1], " ")
	t = html.UnescapeString(t)
	return truncateRunes(collapseWhitespace(t), 200)
}

func extractReadableHTMLText(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	s := reHTMLComment.ReplaceAllString(raw, " ")
	s = reHTMLHead.ReplaceAllString(s, " ")
	s = reHTMLScript.ReplaceAllString(s, " ")
	s = reHTMLStyle.ReplaceAllString(s, " ")
	s = reHTMLNoScript.ReplaceAllString(s, " ")
	s = reHTMLSVG.ReplaceAllString(s, " ")
	s = reHTMLBlockTag.ReplaceAllString(s, "\n")
	s = reHTMLAnyTag.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	return cleanPlainText(s)
}

func cleanPlainText(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		cleaned := collapseWhitespace(ln)
		if cleaned == "" {
			if len(out) > 0 && out[len(out)-1] != "" {
				out = append(out, "")
			}
			continue
		}
		out = append(out, cleaned)
	}
	res := strings.TrimSpace(strings.Join(out, "\n"))
	res = reMultiBlankLn.ReplaceAllString(res, "\n\n")
	return res
}

func deriveFallbackTitleFromURL(rawURL, content string) string {
	for _, ln := range strings.Split(content, "\n") {
		ln = strings.TrimSpace(strings.TrimLeft(ln, "#*- "))
		if len(ln) >= 4 {
			return truncateRunes(ln, 140)
		}
	}
	if u, err := url.Parse(rawURL); err == nil {
		if p := strings.Trim(u.Path, "/"); p != "" {
			return truncateRunes(u.Host+"/"+p, 140)
		}
		if u.Host != "" {
			return u.Host
		}
	}
	return "External Document"
}
