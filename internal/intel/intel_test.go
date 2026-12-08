package intel

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/overkazaf/cap/internal/unpin"
)

func TestSearchProvidersAndCache(t *testing.T) {
	var ghHits int32
	var arxivHits int32
	var commHits int32

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/search/repositories"):
			atomic.AddInt32(&ghHits, 1)
			if got := r.Header.Get("Authorization"); got != "Bearer ghp_testtoken1234567890" {
				t.Errorf("expected GITHUB_TOKEN Authorization header, got %q", got)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"id":               101,
						"name":             "xsign-re",
						"full_name":        "sec-lab/xsign-re",
						"html_url":         "https://github.com/sec-lab/xsign-re",
						"description":      "Clean-room study of Android X-Sign native HMAC-SHA256 algorithm",
						"stargazers_count": 420,
						"language":         "Python",
						"topics":           []string{"android", "x-sign", "crypto"},
						"updated_at":       "2026-01-15T10:00:00Z",
						"owner":            map[string]any{"login": "sec-lab"},
					},
				},
			})
		case r.URL.Path == "/repos/sec-lab/xsign-re/readme":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte("# xsign-re\n\nDerives X-Sign via HMAC-SHA256 over canonical query params."))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghSrv.Close()

	arxivSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&arxivHits, 1)
		w.Header().Set("Content-Type", "application/atom+xml")
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom" xmlns:arxiv="http://arxiv.org/schemas/atom">
  <entry>
    <id>http://arxiv.org/abs/2501.01234v1</id>
    <published>2025-01-12T00:00:00Z</published>
    <title>Static Recovery of Native Android   Signature
      Algorithms</title>
    <summary>We analyze JNI native libraries and white-box cryptographic constants for clean-room verification.</summary>
    <author><name>Alice Zhang</name></author>
    <author><name>Bob Chen</name></author>
    <arxiv:primary_category term="cs.CR"/>
    <category term="cs.CR"/>
    <category term="cs.SE"/>
    <link rel="alternate" type="text/html" href="http://arxiv.org/abs/2501.01234v1"/>
  </entry>
</feed>`))
	}))
	defer arxivSrv.Close()

	commSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&commHits, 1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"hits": []map[string]any{
				{
					"objectID":     "987654",
					"title":        "Reverse Engineering Mobile X-Sign Without a Device",
					"url":          "",
					"story_text":   "<p>Detailed notes on <b>static analysis</b> of native signers.</p>",
					"author":       "re_researcher",
					"points":       185,
					"num_comments": 42,
					"created_at":   "2026-02-01T12:00:00Z",
					"_tags":        []string{"story", "author_re_researcher", "show_hn"},
				},
			},
		})
	}))
	defer commSrv.Close()

	t.Setenv("GITHUB_TOKEN", "ghp_testtoken1234567890")

	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	client := NewClientWithConfig(ClientConfig{
		GitHubAPIBase:    ghSrv.URL,
		ArXivAPIBase:     arxivSrv.URL,
		CommunityAPIBase: commSrv.URL,
		CodeShareSearch: func(ctx context.Context, query string) ([]unpin.CodeShareEntry, error) {
			return []unpin.CodeShareEntry{
				{
					Slug:        "/@researcher/android-xsign-trace/",
					Title:       "Android X-Sign Trace Helper",
					Author:      "@researcher",
					Description: "Traces JNI native signing inputs and outputs.",
					Likes:       "1.2K",
					URL:         "https://codeshare.frida.re/@researcher/android-xsign-trace/",
				},
			}, nil
		},
		CacheTTL: 10 * time.Minute,
	})
	client.nowFn = func() time.Time { return now }

	req := SearchRequest{
		Query:      "android x-sign native algorithm",
		Sources:    []string{"github", "arxiv", "codeshare", "community"},
		MaxPerSrc:  4,
		TargetHint: "libsign.so",
	}

	resp, err := client.Search(context.Background(), req)
	if err != nil {
		t.Fatalf("Search failed: %v", err)
	}
	if resp.Cached {
		t.Fatalf("first Search call should not be cached")
	}
	if len(resp.Warnings) != 0 {
		t.Fatalf("expected 0 warnings, got %v", resp.Warnings)
	}
	if len(resp.Items) != 4 {
		t.Fatalf("expected 4 items across 4 sources, got %d", len(resp.Items))
	}
	for _, src := range []string{SourceGitHub, SourceArXiv, SourceCodeShare, SourceCommunity} {
		if resp.SourceCounts[src] != 1 {
			t.Errorf("source_counts[%s] = %d, want 1", src, resp.SourceCounts[src])
		}
	}

	bySource := make(map[string]IntelItem)
	for _, it := range resp.Items {
		bySource[it.Source] = it
		if it.Relevance < 0 || it.Relevance > 100 {
			t.Errorf("relevance out of range for %s: %d", it.ID, it.Relevance)
		}
	}

	gh := bySource[SourceGitHub]
	if gh.Stars != 420 || gh.Language != "Python" || !strings.Contains(gh.Snippet, "HMAC-SHA256") {
		t.Errorf("unexpected github item: %+v", gh)
	}
	arx := bySource[SourceArXiv]
	if arx.URL != "https://arxiv.org/abs/2501.01234v1" || arx.Author != "Alice Zhang, Bob Chen" || len(arx.Tags) < 2 {
		t.Errorf("unexpected arxiv item: %+v", arx)
	}
	if strings.Contains(arx.Title, "\n") || strings.Contains(arx.Title, "  ") {
		t.Errorf("arxiv title whitespace not collapsed: %q", arx.Title)
	}
	cs := bySource[SourceCodeShare]
	if cs.Stars != 1200 || cs.Language != "JavaScript" {
		t.Errorf("unexpected codeshare item: %+v", cs)
	}
	comm := bySource[SourceCommunity]
	if comm.URL != "https://news.ycombinator.com/item?id=987654" || strings.Contains(comm.Summary, "<p>") || !strings.Contains(comm.Summary, "static analysis") {
		t.Errorf("unexpected community item: %+v", comm)
	}

	// Second call within TTL must hit cache without calling upstream servers again.
	resp2, err := client.Search(context.Background(), req)
	if err != nil {
		t.Fatalf("cached Search failed: %v", err)
	}
	if !resp2.Cached {
		t.Fatalf("expected second Search to return Cached=true")
	}
	if atomic.LoadInt32(&ghHits) != 1 || atomic.LoadInt32(&arxivHits) != 1 || atomic.LoadInt32(&commHits) != 1 {
		t.Fatalf("expected upstream hit counts to remain 1, got gh=%d arxiv=%d comm=%d", ghHits, arxivHits, commHits)
	}

	// Advance clock past TTL -> must re-fetch.
	now = now.Add(11 * time.Minute)
	resp3, err := client.Search(context.Background(), req)
	if err != nil {
		t.Fatalf("post-TTL Search failed: %v", err)
	}
	if resp3.Cached {
		t.Fatalf("expected expired cache entry to re-fetch")
	}
	if atomic.LoadInt32(&ghHits) != 2 {
		t.Fatalf("expected ghHits=2 after TTL expiration, got %d", ghHits)
	}
}

func TestSearchPartialFailureResilienceAndNoTokenLeak(t *testing.T) {
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rate limit exceeded", http.StatusForbidden)
	}))
	defer ghSrv.Close()

	arxivSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/atom+xml")
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>https://arxiv.org/abs/2402.09999v1</id>
    <title>Binary Protocol Verification</title>
    <summary>Clean-room verification of mobile API signatures.</summary>
  </entry>
</feed>`))
	}))
	defer arxivSrv.Close()

	t.Setenv("GITHUB_TOKEN", "ghp_supersecret_never_leak_999999")

	client := NewClientWithConfig(ClientConfig{
		GitHubAPIBase: ghSrv.URL,
		ArXivAPIBase:  arxivSrv.URL,
		CodeShareSearch: func(ctx context.Context, query string) ([]unpin.CodeShareEntry, error) {
			return nil, context.DeadlineExceeded
		},
	})

	resp, err := client.Search(context.Background(), SearchRequest{
		Query:   "binary protocol verification",
		Sources: []string{SourceGitHub, SourceArXiv, SourceCodeShare},
	})
	if err != nil {
		t.Fatalf("partial failure must not fail overall Search, got err: %v", err)
	}
	if len(resp.Items) != 1 || resp.Items[0].Source != SourceArXiv {
		t.Fatalf("expected 1 arxiv item despite github/codeshare errors, got %+v", resp.Items)
	}
	if resp.SourceCounts[SourceArXiv] != 1 || resp.SourceCounts[SourceGitHub] != 0 || resp.SourceCounts[SourceCodeShare] != 0 {
		t.Fatalf("unexpected source counts: %+v", resp.SourceCounts)
	}
	if len(resp.Warnings) != 2 {
		t.Fatalf("expected 2 warnings for github+codeshare failures, got %v", resp.Warnings)
	}
	for _, w := range resp.Warnings {
		if strings.Contains(w, "ghp_supersecret") {
			t.Fatalf("GITHUB_TOKEN leaked into warning: %q", w)
		}
	}
}

func TestSearchCacheMaxCapEviction(t *testing.T) {
	arxivSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/atom+xml")
		_, _ = w.Write([]byte(`<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><entry><id>https://arxiv.org/abs/1</id><title>T</title><summary>S</summary></entry></feed>`))
	}))
	defer arxivSrv.Close()

	client := NewClientWithConfig(ClientConfig{
		ArXivAPIBase:    arxivSrv.URL,
		CacheMaxEntries: 4,
	})
	for i := 0; i < 10; i++ {
		_, err := client.Search(context.Background(), SearchRequest{
			Query:   "query-" + string(rune('a'+i)),
			Sources: []string{SourceArXiv},
		})
		if err != nil {
			t.Fatalf("Search #%d failed: %v", i, err)
		}
	}
	client.cacheMu.Lock()
	n := len(client.cache)
	client.cacheMu.Unlock()
	if n > 4 {
		t.Fatalf("cache size %d exceeded max 4", n)
	}
}

func TestSanitizeQueryStripsLocalPathsAndSecrets(t *testing.T) {
	raw := "analyze /Users/alice/Downloads/secret.apk C:\\Users\\bob\\app.so Bearer eyJhbGciOiJIUzI1NiJ9.abcdefg sk-1234567890abcdef X-Sign HMAC"
	clean := SanitizeQuery(raw)
	for _, forbidden := range []string{"/Users/alice", "C:\\Users\\bob", "eyJhbGciOiJIUzI1NiJ9", "sk-1234567890abcdef"} {
		if strings.Contains(clean, forbidden) {
			t.Errorf("SanitizeQuery failed to strip %q: got %q", forbidden, clean)
		}
	}
	if !strings.Contains(clean, "X-Sign") || !strings.Contains(clean, "HMAC") {
		t.Errorf("SanitizeQuery removed legitimate RE terms: %q", clean)
	}
}

func TestFetchSafeDocumentSSRFBlocking(t *testing.T) {
	client := NewClient()

	blockedURLs := []string{
		"http://example.com/readme",
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379/_INFO",
		"ftp://example.com/pub/file",
		"https://user:pass@example.com/doc",
		"https://127.0.0.1/admin",
		"https://127.0.0.2:8443/internal",
		"https://[::1]/secret",
		"https://[::ffff:127.0.0.1]/mapped",
		"https://10.0.0.1/private",
		"https://172.16.10.5/private",
		"https://192.168.1.1/router",
		"https://100.64.0.1/cgnat",
		"https://100.100.100.200/latest/meta-data/",
		"https://169.254.169.254/latest/meta-data/iam/security-credentials/",
		"https://[fe80::1]/link-local",
		"https://[fd00:ec2::254]/latest/meta-data/",
		"https://0.0.0.0/zero",
		"https://localhost/local",
		"https://api.localhost/sub",
		"https://metadata.google.internal/computeMetadata/v1/",
		"https://printer.local/status",
	}

	for _, rawURL := range blockedURLs {
		resp, err := client.FetchSafeDocument(context.Background(), rawURL)
		if err == nil {
			t.Errorf("expected SSRF block for %q, but succeeded: %+v", rawURL, resp)
		}
	}
}

func TestFetchSafeDocumentBlocksRedirectToLoopbackAndDNSRebind(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect-loopback":
			http.Redirect(w, r, "https://127.0.0.1:8443/secret", http.StatusFound)
		case "/redirect-downgrade":
			http.Redirect(w, r, "http://docs.example.com/plain", http.StatusFound)
		case "/redirect-rebind":
			http.Redirect(w, r, "https://rebind.example.com/meta", http.StatusFound)
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<html><head><title>Safe Doc</title></head><body>OK</body></html>"))
		}
	}))
	defer tlsSrv.Close()

	srvAddr := tlsSrv.Listener.Addr().String()
	newProductionLikeClient := func() *Client {
		c := NewClient()
		// Keep allowTestHTTP=false and allowTestLoopback=false to test the REAL SSRF guard!
		c.testTLSConfig = &tls.Config{InsecureSkipVerify: true}
		c.testResolveIPs = func(ctx context.Context, host string) ([]net.IPAddr, error) {
			switch host {
			case "docs.example.com":
				return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
			case "rebind.example.com":
				return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
			case "dual.example.com":
				// Dual-record DNS containing both public and private IP must be rejected!
				return []net.IPAddr{
					{IP: net.ParseIP("93.184.216.34")},
					{IP: net.ParseIP("10.0.0.5")},
				}, nil
			default:
				return nil, &net.DNSError{Err: "no such host", Name: host}
			}
		}
		c.testDialAddr = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "93.184.216.34:") {
				return (&net.Dialer{}).DialContext(ctx, network, srvAddr)
			}
			t.Fatalf("SSRF guard failed: attempted dial to unexpected address %q", addr)
			return nil, context.Canceled
		}
		return c
	}

	c := newProductionLikeClient()

	if _, err := c.FetchSafeDocument(context.Background(), "https://docs.example.com/redirect-loopback"); err == nil {
		t.Fatal("expected redirect to loopback 127.0.0.1 to be blocked")
	}
	if _, err := c.FetchSafeDocument(context.Background(), "https://docs.example.com/redirect-downgrade"); err == nil {
		t.Fatal("expected HTTPS->HTTP redirect downgrade to be blocked")
	}
	if _, err := c.FetchSafeDocument(context.Background(), "https://docs.example.com/redirect-rebind"); err == nil {
		t.Fatal("expected redirect resolving to 169.254.169.254 metadata IP to be blocked")
	}
	if _, err := c.FetchSafeDocument(context.Background(), "https://dual.example.com/page"); err == nil {
		t.Fatal("expected dual-record DNS containing private IP 10.0.0.5 to be blocked")
	}

	// Positive control: public IP HTTPS document succeeds cleanly.
	doc, err := c.FetchSafeDocument(context.Background(), "https://docs.example.com/ok")
	if err != nil {
		t.Fatalf("expected valid public HTTPS doc to succeed, got: %v", err)
	}
	if doc.Title != "Safe Doc" || doc.Content != "OK" {
		t.Fatalf("unexpected doc response: %+v", doc)
	}
}

func TestFetchSafeDocumentHTMLStrippingAndBoundedCap(t *testing.T) {
	bigPayload := strings.Repeat("A", maxFetchDocBytes+8192)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html>
<html>
<head>
  <title>X-Sign &amp; HMAC Reference</title>
  <style>body { color: red; }</style>
  <script>alert("xss");</script>
</head>
<body>
  <!-- hidden comment -->
  <h1>Algorithm Notes</h1>
  <p>Step 1: Sort   query   keys.</p>
  <svg><path d="M0 0"/></svg>
  <p>Step 2: Compute HMAC-SHA256.</p>
</body>
</html>`))
		case "/huge":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte(bigPayload))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewClient()
	c.allowTestHTTP = true
	c.allowTestLoopback = true

	doc, err := c.FetchSafeDocument(context.Background(), srv.URL+"/html")
	if err != nil {
		t.Fatalf("FetchSafeDocument HTML failed: %v", err)
	}
	if doc.Title != "X-Sign & HMAC Reference" {
		t.Errorf("unexpected HTML title: %q", doc.Title)
	}
	if strings.Contains(doc.Content, "alert(") || strings.Contains(doc.Content, "color: red") || strings.Contains(doc.Content, "hidden comment") || strings.Contains(doc.Content, "<p>") {
		t.Errorf("HTML tags/scripts/styles/comments not stripped cleanly: %q", doc.Content)
	}
	if !strings.Contains(doc.Content, "Step 1: Sort query keys.") || !strings.Contains(doc.Content, "Step 2: Compute HMAC-SHA256.") {
		t.Errorf("readable text missing from extracted HTML: %q", doc.Content)
	}
	if doc.Truncated {
		t.Errorf("small HTML document should not be truncated")
	}

	bigDoc, err := c.FetchSafeDocument(context.Background(), srv.URL+"/huge")
	if err != nil {
		t.Fatalf("FetchSafeDocument huge failed: %v", err)
	}
	if !bigDoc.Truncated {
		t.Fatalf("expected huge response to set Truncated=true")
	}
	if bigDoc.BytesRead != maxFetchDocBytes {
		t.Fatalf("BytesRead = %d, want %d", bigDoc.BytesRead, maxFetchDocBytes)
	}
	if len(bigDoc.Content) > maxFetchDocBytes {
		t.Fatalf("Content length %d exceeded cap %d", len(bigDoc.Content), maxFetchDocBytes)
	}
}
