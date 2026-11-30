package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestProbeSite_ExtractDownloadLinksAndDeduplication(t *testing.T) {
	const pageHTML = `<!doctype html>
<html>
<head><title>Frame Cinema Download</title></head>
<body>
  <!-- QR appears BEFORE direct href to verify priority upgrade qr_param -> href -->
  <img src="https://api.qrserver.com/v1/create-qr-code/?size=200x200&amp;data=https%3A%2F%2Fcdn.example.com%2Fupgraded.apk" />
  <a href="https://cdn.example.com/upgraded.apk">Download Upgraded APK</a>

  <!-- Direct href appears BEFORE duplicate QR code to verify href wins -->
  <a href="https://cdn.example.com/app.apk">Download App</a>
  <img src="https://api.qrserver.com/v1/create-qr-code/?size=200x200&amp;data=https%3A%2F%2Fcdn.example.com%2Fapp.apk" />

  <!-- QR-only encoded APK link -->
  <img src="https://api.qrserver.com/v1/create-qr-code/?size=220x220&amp;data=https%3A%2F%2Fcdn.example.com%2Fzreal_public_latest.apk" />

  <!-- Relative IPA link, HTML &amp; unescaping, and data-url XAPK -->
  <a href="/dl/client.ipa">iOS Build</a>
  <a href="https://cdn.example.com/release.AAB?token=abc&amp;v=2">AAB Build</a>
  <button data-url="/pkg/bundle.xapk?channel=beta&amp;lang=en">XAPK Build</button>

  <!-- Plain inline URL -->
  <p>Mirror URL: https://mirror.example.com/client.apk.</p>

  <!-- Script JSON-escaped URL -->
  <script>
    window.__DL__ = {
      apk: "https:\/\/cdn.example.com\/script-build.apk"
    };
  </script>

  <!-- Unsafe schemes must be rejected -->
  <a href="javascript:download('evil.apk')">Bad JS</a>
  <a href="JAVASCRIPT:void(0)/evil2.apk">Bad JS Upper</a>
  <a href="data:application/vnd.android.package-archive;base64,AAAA/evil.apk">Bad Data</a>
  <a href="mailto:test@example.com/evil.apk">Bad Mailto</a>
</body>
</html>`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(pageHTML))
	}))
	defer srv.Close()

	prof, err := ProbeSite(context.Background(), srv.URL+"/frame-cinema", SiteProbeOptions{
		SkipDiscovery: true,
	})
	if err != nil {
		t.Fatalf("ProbeSite failed: %v", err)
	}

	byURL := make(map[string]DiscoveredAsset, len(prof.DownloadLinks))
	for _, dl := range prof.DownloadLinks {
		if _, dup := byURL[dl.URL]; dup {
			t.Fatalf("duplicate download URL in profile: %s", dl.URL)
		}
		byURL[dl.URL] = dl
	}

	want := map[string]DiscoveredAsset{
		"https://cdn.example.com/app.apk": {
			URL:      "https://cdn.example.com/app.apk",
			Kind:     "apk",
			Filename: "app.apk",
			Source:   "href",
		},
		"https://cdn.example.com/upgraded.apk": {
			URL:      "https://cdn.example.com/upgraded.apk",
			Kind:     "apk",
			Filename: "upgraded.apk",
			Source:   "href",
		},
		"https://cdn.example.com/zreal_public_latest.apk": {
			URL:      "https://cdn.example.com/zreal_public_latest.apk",
			Kind:     "apk",
			Filename: "zreal_public_latest.apk",
			Source:   "qr_param",
		},
		srv.URL + "/dl/client.ipa": {
			URL:      srv.URL + "/dl/client.ipa",
			Kind:     "ipa",
			Filename: "client.ipa",
			Source:   "href",
		},
		"https://cdn.example.com/release.AAB?token=abc&v=2": {
			URL:      "https://cdn.example.com/release.AAB?token=abc&v=2",
			Kind:     "aab",
			Filename: "release.AAB",
			Source:   "href",
		},
		srv.URL + "/pkg/bundle.xapk?channel=beta&lang=en": {
			URL:      srv.URL + "/pkg/bundle.xapk?channel=beta&lang=en",
			Kind:     "xapk",
			Filename: "bundle.xapk",
			Source:   "href",
		},
		"https://mirror.example.com/client.apk": {
			URL:      "https://mirror.example.com/client.apk",
			Kind:     "apk",
			Filename: "client.apk",
			Source:   "inline",
		},
		"https://cdn.example.com/script-build.apk": {
			URL:      "https://cdn.example.com/script-build.apk",
			Kind:     "apk",
			Filename: "script-build.apk",
			Source:   "script",
		},
	}

	if len(byURL) != len(want) {
		t.Fatalf("got %d download links, want %d:\ngot:  %+v", len(byURL), len(want), prof.DownloadLinks)
	}
	for u, w := range want {
		got, ok := byURL[u]
		if !ok {
			t.Errorf("missing expected download link %q", u)
			continue
		}
		if got != w {
			t.Errorf("download link mismatch for %q:\n got: %+v\nwant: %+v", u, got, w)
		}
	}

	// Verify snake_case JSON serialization and round-trip.
	rawJSON, err := json.Marshal(prof)
	if err != nil {
		t.Fatalf("json.Marshal(SiteProfile) failed: %v", err)
	}
	if !strings.Contains(string(rawJSON), `"download_links"`) {
		t.Fatalf("expected snake_case download_links in JSON: %s", string(rawJSON))
	}
	var roundTrip SiteProfile
	if err := json.Unmarshal(rawJSON, &roundTrip); err != nil {
		t.Fatalf("json.Unmarshal(SiteProfile) failed: %v", err)
	}
	if len(roundTrip.DownloadLinks) != len(prof.DownloadLinks) {
		t.Fatalf("round-trip download_links count mismatch: %d vs %d", len(roundTrip.DownloadLinks), len(prof.DownloadLinks))
	}
}

func TestProbeSite_ExtractDiscoveredAPIsAndStaticFiltering(t *testing.T) {
	const pageHTML = `<!doctype html>
<html>
<head><title>SPA App</title></head>
<body>
  <div data-endpoint="/rest/devices"></div>
  <script>
    fetch('/api/v1/orders');
    fetch('/api/v1/orders'); // duplicate
    axios.post("https://api.example.com/v2/sign", { ts: 1 });
    axios.get('/v3/profile');
    fetch(` + "`${API_BASE}/api/v1/checkout`" + `);
    const gql = "/graphql";
    const gw = "/gw/session";
    const mtop = "/mtop/sys.getTime";
    const direct = "https://gw.example.com/mtop/user.info?v=1";

    // Static assets & binaries must be filtered out.
    fetch('/api/v1/avatar.png');
    fetch('/v1/style.css?v=9');
    const noise = [
      "/v1/photo.jpg",
      "/v1/photo.jpeg",
      "/v1/anim.gif",
      "/v1/icon.svg",
      "/v1/hero.webp",
      "/v1/favicon.ico",
      "/v1/font.woff",
      "/v1/font.woff2",
      "/v1/font.ttf",
      "/v1/bundle.js.map",
      "/v1/app.apk"
    ];

    // Non-HTTP schemes must be rejected.
    fetch("javascript:alert(1)");
    fetch("data:application/json,{}");
  </script>
</body>
</html>`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(pageHTML))
	}))
	defer srv.Close()

	prof, err := ProbeSite(context.Background(), srv.URL, SiteProbeOptions{
		SkipDiscovery: true,
	})
	if err != nil {
		t.Fatalf("ProbeSite failed: %v", err)
	}

	wantAPIs := []string{
		srv.URL + "/api/v1/checkout",
		srv.URL + "/api/v1/orders",
		srv.URL + "/graphql",
		srv.URL + "/gw/session",
		srv.URL + "/mtop/sys.getTime",
		srv.URL + "/rest/devices",
		srv.URL + "/v3/profile",
		"https://api.example.com/v2/sign",
		"https://gw.example.com/mtop/user.info?v=1",
	}
	slices.Sort(wantAPIs)

	if !slices.Equal(prof.DiscoveredAPIs, wantAPIs) {
		t.Fatalf("DiscoveredAPIs mismatch:\n got: %v\nwant: %v", prof.DiscoveredAPIs, wantAPIs)
	}

	// Ensure static asset extensions and unsafe schemes are never present.
	for _, api := range prof.DiscoveredAPIs {
		for _, bad := range []string{".png", ".css", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".ttf", ".map", ".apk", "javascript:", "data:"} {
			if strings.Contains(strings.ToLower(api), bad) {
				t.Errorf("unexpected filtered/unsafe token %q in DiscoveredAPIs entry %q", bad, api)
			}
		}
	}
}

func TestExtractDownloadLinksAndAPIs_BoundsCapAndSchemeRejection(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>")
	// Add unsafe schemes first.
	b.WriteString(`<a href="javascript:alert('x.apk')">js</a>`)
	b.WriteString(`<a href="data:text/plain,x.apk">data</a>`)
	// Add 45 distinct APK links (cap must enforce MaxDownloadLinks=30).
	for i := 0; i < 45; i++ {
		fmt.Fprintf(&b, `<a href="https://cdn.example.com/app-%02d.apk">App %d</a>`, i, i)
	}
	// Add 70 distinct API paths (cap must enforce MaxDiscoveredAPIs=50).
	b.WriteString("<script>")
	for i := 0; i < 70; i++ {
		fmt.Fprintf(&b, `fetch("/api/v1/endpoint-%02d");`, i)
	}
	b.WriteString("</script></body></html>")

	base, _ := url.Parse("https://example.com/page")
	links := extractDownloadLinks(b.String(), base)
	if len(links) != MaxDownloadLinks {
		t.Fatalf("expected download links capped at %d, got %d", MaxDownloadLinks, len(links))
	}
	for _, dl := range links {
		if !strings.HasPrefix(dl.URL, "http://") && !strings.HasPrefix(dl.URL, "https://") {
			t.Fatalf("non-http(s) URL leaked into download links: %+v", dl)
		}
	}

	apis := extractDiscoveredAPIs(b.String(), base)
	if len(apis) != MaxDiscoveredAPIs {
		t.Fatalf("expected discovered APIs capped at %d, got %d", MaxDiscoveredAPIs, len(apis))
	}
	if !slices.IsSorted(apis) {
		t.Fatalf("expected discovered APIs to be deterministically sorted")
	}

	// Deterministic across repeated invocations.
	apis2 := extractDiscoveredAPIs(b.String(), base)
	if !slices.Equal(apis, apis2) {
		t.Fatalf("extractDiscoveredAPIs not deterministic across calls")
	}
}

func TestProbeSite_CustomUserAgent(t *testing.T) {
	const wantUA = "CustomReconBrowser/2.0"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != wantUA {
			http.Error(w, "forbidden user-agent", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><title>UA Protected</title></head><body><a href="/files/protected.apk">APK</a></body></html>`))
	}))
	defer srv.Close()

	// Without custom UA -> 403 and no download links.
	blocked, err := ProbeSite(context.Background(), srv.URL, SiteProbeOptions{SkipDiscovery: true})
	if err != nil {
		t.Fatalf("ProbeSite default UA error: %v", err)
	}
	if blocked.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for default UA, got %d", blocked.StatusCode)
	}

	// With custom UA -> 200 and extracted APK link.
	okProf, err := ProbeSite(context.Background(), srv.URL, SiteProbeOptions{
		SkipDiscovery: true,
		UserAgent:     wantUA,
	})
	if err != nil {
		t.Fatalf("ProbeSite custom UA error: %v", err)
	}
	if okProf.StatusCode != http.StatusOK || len(okProf.DownloadLinks) != 1 {
		t.Fatalf("expected 200 and 1 download link with custom UA, got status=%d links=%+v", okProf.StatusCode, okProf.DownloadLinks)
	}
	if okProf.DownloadLinks[0].Filename != "protected.apk" {
		t.Fatalf("unexpected filename: %+v", okProf.DownloadLinks[0])
	}
}
