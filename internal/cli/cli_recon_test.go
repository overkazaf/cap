package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/overkazaf/cap/internal/recon"
)

func TestCLIReconSite_DownloadLinksAPIsAndUAFlag(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	const customUA = "CapTestBrowser/9.9"
	var body strings.Builder
	body.WriteString(`<!doctype html><html><head><title>Cinema Portal</title></head><body>`)
	body.WriteString(`<a href="https://cdn.example.com/zreal_public_latest.apk">Android APK</a>`)
	body.WriteString(`<img src="https://api.qrserver.com/v1/create-qr-code/?size=200x200&amp;data=https%3A%2F%2Fcdn.example.com%2Fqr_only.apk" />`)
	body.WriteString(`<a href="/dl/client.ipa">iOS IPA</a>`)
	body.WriteString(`<script>`)
	for i := 1; i <= 12; i++ {
		fmt.Fprintf(&body, `fetch('/api/v1/item-%02d');`, i)
	}
	body.WriteString(`</script></body></html>`)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != customUA {
			http.Error(w, "ua mismatch", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(body.String()))
	}))
	defer srv.Close()

	// 1. JSON output with --ua
	outJSON, err := execCLI(t, "", "recon", "site", srv.URL, "--no-discovery", "--ua", customUA, "--json")
	if err != nil {
		t.Fatalf("cap recon site --ua --json failed: %v\n%s", err, outJSON)
	}
	var prof recon.SiteProfile
	if err := json.Unmarshal([]byte(outJSON), &prof); err != nil {
		t.Fatalf("unmarshal SiteProfile: %v\n%s", err, outJSON)
	}
	if prof.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with --ua, got %d", prof.StatusCode)
	}
	if len(prof.DownloadLinks) != 3 {
		t.Fatalf("expected 3 download links, got %d: %+v", len(prof.DownloadLinks), prof.DownloadLinks)
	}
	if len(prof.DiscoveredAPIs) < 12 {
		t.Fatalf("expected at least 12 discovered APIs, got %d: %v", len(prof.DiscoveredAPIs), prof.DiscoveredAPIs)
	}

	// 2. Human-readable output with --ua
	outText, err := execCLI(t, "", "recon", "site", srv.URL, "--no-discovery", "--ua", customUA)
	if err != nil {
		t.Fatalf("cap recon site --ua text failed: %v\n%s", err, outText)
	}
	for _, want := range []string{
		"Download Links (3):",
		"[APK] https://cdn.example.com/zreal_public_latest.apk (href)",
		"[APK] https://cdn.example.com/qr_only.apk (qr_param)",
		"[IPA] " + srv.URL + "/dl/client.ipa (href)",
		"Tip: run 'cap pipeline run <downloaded.apk>' to analyze discovered APKs",
		"Discovered APIs (",
		"more (use --json to view all)",
	} {
		if !strings.Contains(outText, want) {
			t.Errorf("expected text output to contain %q:\n%s", want, outText)
		}
	}
}
