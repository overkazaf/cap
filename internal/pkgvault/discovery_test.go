package pkgvault

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func boolPtr(v bool) *bool { return &v }

func multiHostDialer(routes map[string]func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	hasCustom := false
	for _, fn := range routes {
		if fn != nil {
			hasCustom = true
			break
		}
	}
	if !hasCustom {
		return nil
	}
	return func(ctx context.Context, network, target string) (net.Conn, error) {
		if fn, ok := routes[target]; ok && fn != nil {
			return fn(ctx, network, target)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, target)
	}
}

func TestDiscoverPackageSources_ADBDeviceFuzzyBrandMatches(t *testing.T) {
	installed := []DeviceAppEntry{
		{PackageName: "com.netease.cloudmusic", AppName: "NetEase CloudMusic", APKPath: "/data/app/netease/base.apk", SplitCount: 2},
		{PackageName: "com.youku.phone", APKPath: "/data/app/youku/base.apk", SplitCount: 1},
		{PackageName: "com.tencent.mm", APKPath: "/data/app/wechat/base.apk", SplitCount: 1},
		{PackageName: "com.ss.android.ugc.aweme", APKPath: "/data/app/douyin/base.apk", SplitCount: 1},
		{PackageName: "com.taobao.taobao", APKPath: "/data/app/taobao/base.apk", SplitCount: 1},
		{PackageName: "com.sankuai.meituan", APKPath: "/data/app/meituan/base.apk", SplitCount: 1},
		{PackageName: "com.xingin.xhs", APKPath: "/data/app/xhs/base.apk", SplitCount: 1},
		{PackageName: "com.sina.weibo", APKPath: "/data/app/weibo/base.apk", SplitCount: 1},
		{PackageName: "tv.danmaku.bili", APKPath: "/data/app/bili/base.apk", SplitCount: 1},
		{PackageName: "com.jingdong.app.mall", APKPath: "/data/app/jd/base.apk", SplitCount: 1},
		{PackageName: "com.xunmeng.pinduoduo", APKPath: "/data/app/pdd/base.apk", SplitCount: 1},
		{PackageName: "com.eg.android.AlipayGphone", APKPath: "/data/app/alipay/base.apk", SplitCount: 1},
		{PackageName: "com.coolapk.market", APKPath: "/data/app/coolapk/base.apk", SplitCount: 1},
		{PackageName: "com.android.settings", APKPath: "/system/priv-app/Settings.apk", IsSystem: true, SplitCount: 1},
	}

	opts := SourceDiscoveryOptions{
		DevicePackagesFn: func(ctx context.Context, serial string) (string, string, []DeviceAppEntry, error) {
			return "R5CR123456A", "Pixel 7 Pro", installed, nil
		},
	}

	brandCases := []struct {
		query   string
		targets []string
		wantPkg string
		minSc   int
	}{
		{query: "下载网易云音乐最新的apk包并分析它的音频下载接口", targets: []string{"网易云音乐"}, wantPkg: "com.netease.cloudmusic", minSc: 95},
		{query: "优酷", wantPkg: "com.youku.phone", minSc: 95},
		{query: "微信", wantPkg: "com.tencent.mm", minSc: 95},
		{query: "抖音", wantPkg: "com.ss.android.ugc.aweme", minSc: 95},
		{query: "淘宝", wantPkg: "com.taobao.taobao", minSc: 95},
		{query: "美团", wantPkg: "com.sankuai.meituan", minSc: 95},
		{query: "小红书", wantPkg: "com.xingin.xhs", minSc: 95},
		{query: "微博", wantPkg: "com.sina.weibo", minSc: 95},
		{query: "新浪", wantPkg: "com.sina.weibo", minSc: 95},
		{query: "b站", wantPkg: "tv.danmaku.bili", minSc: 95},
		{query: "哔哩哔哩", wantPkg: "tv.danmaku.bili", minSc: 95},
		{query: "京东", wantPkg: "com.jingdong.app.mall", minSc: 95},
		{query: "拼多多", wantPkg: "com.xunmeng.pinduoduo", minSc: 95},
		{query: "支付宝", wantPkg: "com.eg.android.AlipayGphone", minSc: 95},
		{query: "com.coolapk.market", wantPkg: "com.coolapk.market", minSc: 100},
		{query: "coolapk", wantPkg: "com.coolapk.market", minSc: 95},
	}

	for _, tc := range brandCases {
		t.Run(tc.query, func(t *testing.T) {
			res, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
				Query:         tc.query,
				Targets:       tc.targets,
				Platform:      "android",
				IncludeGitHub: boolPtr(false),
				IncludeFDroid: boolPtr(false),
				IncludeDevice: boolPtr(true),
			}, opts)
			if err != nil {
				t.Fatalf("DiscoverPackageSources: %v", err)
			}
			if len(res.Candidates) == 0 {
				t.Fatalf("expected ADB device match for %q, got 0 candidates", tc.query)
			}
			top := res.Candidates[0]
			if top.PackageName != tc.wantPkg {
				t.Fatalf("top PackageName = %q, want %q (all=%+v)", top.PackageName, tc.wantPkg, res.Candidates)
			}
			if top.SourceKind != DiscoverySourceADBDevice || top.TrustTier != DiscoveryTrustDevice {
				t.Fatalf("unexpected source/trust: %+v", top)
			}
			if top.DeviceSerial != "R5CR123456A" || !strings.Contains(top.SourceLabel, "Pixel 7 Pro") {
				t.Fatalf("unexpected device metadata: %+v", top)
			}
			if top.Score < tc.minSc || top.Score > 100 {
				t.Fatalf("Score = %d, want [%d, 100]", top.Score, tc.minSc)
			}
		})
	}

	// Generic prompt with no app identity must NOT falsely match arbitrary installed apps.
	resGeneric, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		Query:         "download latest android apk",
		Platform:      "android",
		IncludeGitHub: boolPtr(false),
		IncludeFDroid: boolPtr(false),
		IncludeDevice: boolPtr(true),
	}, opts)
	if err != nil {
		t.Fatalf("DiscoverPackageSources(generic): %v", err)
	}
	if len(resGeneric.Candidates) != 0 {
		t.Fatalf("expected 0 candidates for generic prompt, got %+v", resGeneric.Candidates)
	}

	// Non-Android platform skips ADB device provider.
	resWin, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		Query:         "网易云音乐",
		Platform:      "windows",
		IncludeGitHub: boolPtr(false),
		IncludeFDroid: boolPtr(false),
		IncludeDevice: boolPtr(true),
	}, opts)
	if err != nil {
		t.Fatalf("DiscoverPackageSources(windows): %v", err)
	}
	if len(resWin.Candidates) != 0 || len(resWin.SourcesChecked) != 0 {
		t.Fatalf("expected ADB skipped on windows, got cands=%+v checked=%v", resWin.Candidates, resWin.SourcesChecked)
	}
}

func TestDiscoverPackageSources_GitHubReleasesAPI(t *testing.T) {
	const testSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	var gotAuth atomic.Value
	var rateLimitMode atomic.Bool

	mux := http.NewServeMux()
	var baseURL string
	mux.HandleFunc("/search/repositories", func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		if rateLimitMode.Load() {
			w.Header().Set("X-RateLimit-Remaining", "0")
			http.Error(w, `{"message":"API rate limit exceeded"}`, http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{
				{
					"full_name":        "acme/termux-app",
					"name":             "termux-app",
					"description":      "Terminal emulator and Linux environment",
					"html_url":         "https://github.com/acme/termux-app",
					"stargazers_count": 32000,
				},
				{
					"full_name":        "acme/no-releases",
					"name":             "no-releases",
					"description":      "Repo without releases",
					"html_url":         "https://github.com/acme/no-releases",
					"stargazers_count": 10,
				},
			},
		})
	})
	mux.HandleFunc("/repos/acme/termux-app/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v0.118.1",
			"name":     "Termux v0.118.1",
			"html_url": "https://github.com/acme/termux-app/releases/tag/v0.118.1",
			"assets": []map[string]any{
				{
					"name":                 "termux-app_v0.118.1+github-debug_arm64-v8a.apk",
					"size":                 24576000,
					"browser_download_url": baseURL + "/dl/termux-app_v0.118.1_arm64-v8a.apk",
					"digest":               "sha256:" + testSHA,
				},
				{
					"name":                 "termux-app_v0.118.1_universal.apk",
					"size":                 41000000,
					"browser_download_url": baseURL + "/dl/termux-app_v0.118.1_universal.apk",
				},
				{
					"name":                 "termux-desktop-0.118.1-win64.exe",
					"size":                 18000000,
					"browser_download_url": baseURL + "/dl/termux-desktop-0.118.1-win64.exe",
				},
				{
					"name":                 "termux-desktop-0.118.1-arm64.dmg",
					"size":                 22000000,
					"browser_download_url": baseURL + "/dl/termux-desktop-0.118.1-arm64.dmg",
				},
				{
					"name":                 "termux-app_v0.118.1_checksums.sha256",
					"size":                 256,
					"browser_download_url": baseURL + "/dl/termux-app_v0.118.1_checksums.sha256",
				},
				{
					"name":                 "termux-app-source.zip",
					"size":                 100000,
					"browser_download_url": baseURL + "/dl/termux-app-source.zip",
				},
			},
		})
	})
	mux.HandleFunc("/repos/acme/no-releases/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})

	srvURL, dialFn := startLocalDownloadTestServer(t, mux)
	baseURL = srvURL

	opts := SourceDiscoveryOptions{
		GitHubAPIBase: srvURL,
		GitHubToken:   "test-gh-token",
		AllowLoopback: true,
		DialContext:   dialFn,
	}

	// 1. Android filter returns only .apk assets with parsed SHA256, arch, version, size.
	res, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		Query:         "termux-app",
		Platform:      "android",
		IncludeGitHub: boolPtr(true),
		IncludeFDroid: boolPtr(false),
		IncludeDevice: boolPtr(false),
	}, opts)
	if err != nil {
		t.Fatalf("DiscoverPackageSources(gh android): %v", err)
	}
	if auth, _ := gotAuth.Load().(string); auth != "Bearer test-gh-token" {
		t.Errorf("Authorization header = %q, want Bearer test-gh-token", auth)
	}
	if len(res.Candidates) != 2 {
		t.Fatalf("expected 2 android APK candidates, got %d: %+v", len(res.Candidates), res.Candidates)
	}
	foundArm64 := false
	for _, c := range res.Candidates {
		if c.SourceKind != DiscoverySourceGitHubRelease || c.TrustTier != DiscoveryTrustOfficialRepo {
			t.Errorf("unexpected source/trust: %+v", c)
		}
		if c.Platform != "android" || c.Version != "0.118.1" {
			t.Errorf("unexpected platform/version: %+v", c)
		}
		if c.Arch == "arm64" {
			foundArm64 = true
			if c.SHA256 != testSHA || c.SizeBytes != 24576000 {
				t.Errorf("arm64 asset missing sha256/size: %+v", c)
			}
		}
	}
	if !foundArm64 {
		t.Errorf("expected arm64 asset in %+v", res.Candidates)
	}

	// 2. Windows filter returns ONLY .exe asset.
	resWin, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		Query:         "acme/termux-app",
		Platform:      "windows",
		IncludeGitHub: boolPtr(true),
		IncludeFDroid: boolPtr(false),
		IncludeDevice: boolPtr(false),
	}, opts)
	if err != nil {
		t.Fatalf("DiscoverPackageSources(gh windows): %v", err)
	}
	if len(resWin.Candidates) != 1 || resWin.Candidates[0].Platform != "windows" || resWin.Candidates[0].Arch != "x64" {
		t.Fatalf("expected single windows x64 candidate, got %+v", resWin.Candidates)
	}

	// 3. macOS filter returns ONLY .dmg asset.
	resMac, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		Query:         "termux-app",
		Platform:      "macos",
		IncludeGitHub: boolPtr(true),
		IncludeFDroid: boolPtr(false),
		IncludeDevice: boolPtr(false),
	}, opts)
	if err != nil {
		t.Fatalf("DiscoverPackageSources(gh macos): %v", err)
	}
	if len(resMac.Candidates) != 1 || resMac.Candidates[0].Platform != "macos" || resMac.Candidates[0].Arch != "arm64" {
		t.Fatalf("expected single macos arm64 candidate, got %+v", resMac.Candidates)
	}

	// 4. Rate limit returns graceful warning, no error.
	rateLimitMode.Store(true)
	resRL, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		Query:         "termux",
		Platform:      "android",
		IncludeGitHub: boolPtr(true),
		IncludeFDroid: boolPtr(false),
		IncludeDevice: boolPtr(false),
	}, opts)
	if err != nil {
		t.Fatalf("DiscoverPackageSources(rate limited): %v", err)
	}
	if len(resRL.Warnings) == 0 || !strings.Contains(strings.ToLower(resRL.Warnings[0]), "rate limit") {
		t.Fatalf("expected rate limit warning, got %v", resRL.Warnings)
	}
}

func TestDiscoverPackageSources_FDroidIndex(t *testing.T) {
	var fetchedPkgs sync.Map
	mux := http.NewServeMux()
	mux.HandleFunc("/api/search_apps", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"apps": []map[string]any{
				{"name": "Termux", "summary": "Terminal emulator with packages", "url": "https://f-droid.org/en/packages/com.termux/"},
				{"name": "NewPipe", "summary": "Lightweight video player", "url": "https://f-droid.org/packages/org.schabi.newpipe/"},
				{"name": "F-Droid", "summary": "FOSS app repository", "url": "https://f-droid.org/zh_Hans/packages/org.fdroid.fdroid/"},
				{"name": "ShouldBeCapped", "summary": "4th app beyond cap", "url": "https://f-droid.org/packages/org.example.fourth/"},
			},
		})
	})
	mux.HandleFunc("/api/v1/packages/", func(w http.ResponseWriter, r *http.Request) {
		pkg := strings.TrimPrefix(r.URL.Path, "/api/v1/packages/")
		fetchedPkgs.Store(pkg, true)
		w.Header().Set("Content-Type", "application/json")
		switch pkg {
		case "org.videolan.vlc":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"packageName":          "org.videolan.vlc",
				"suggestedVersionCode": 13050408,
				"packages": []map[string]any{
					{"versionName": "3.5.4", "versionCode": 13050408},
				},
			})
		case "com.termux":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"packageName":          "com.termux",
				"suggestedVersionCode": 118,
				"packages": []map[string]any{
					{"versionName": "0.118.0", "versionCode": 118},
				},
			})
		case "org.schabi.newpipe":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"packageName":          "org.schabi.newpipe",
				"suggestedVersionCode": 995,
				"packages": []map[string]any{
					{"versionName": "0.27.0", "versionCode": 995},
				},
			})
		case "org.fdroid.fdroid":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"packageName":          "org.fdroid.fdroid",
				"suggestedVersionCode": 1020050,
				"packages": []map[string]any{
					{"versionName": "1.20.0", "versionCode": 1020050},
				},
			})
		default:
			http.NotFound(w, r)
		}
	})

	srvURL, dialFn := startLocalDownloadTestServer(t, mux)
	opts := SourceDiscoveryOptions{
		FDroidAPIBase:    srvURL,
		FDroidSearchBase: srvURL,
		AllowLoopback:    true,
		DialContext:      dialFn,
	}

	// 1. Direct reverse-DNS package lookup + search fan-out (capped at 3 search results).
	res, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		Query:         "org.videolan.vlc",
		Platform:      "android",
		IncludeGitHub: boolPtr(false),
		IncludeFDroid: boolPtr(true),
		IncludeDevice: boolPtr(false),
	}, opts)
	if err != nil {
		t.Fatalf("DiscoverPackageSources(fdroid): %v", err)
	}
	if len(res.Candidates) != 4 {
		t.Fatalf("expected 4 F-Droid candidates (1 direct + top 3 search), got %d: %+v", len(res.Candidates), res.Candidates)
	}
	if _, fetched4th := fetchedPkgs.Load("org.example.fourth"); fetched4th {
		t.Fatalf("F-Droid search fan-out should be capped at 3 apps, but 4th package was fetched")
	}
	top := res.Candidates[0]
	wantURL := srvURL + "/repo/org.videolan.vlc_13050408.apk"
	if top.PackageName != "org.videolan.vlc" || top.DownloadURL != wantURL || top.Version != "3.5.4" || top.SourceKind != DiscoverySourceFDroid || top.TrustTier != DiscoveryTrustOfficialRepo {
		t.Fatalf("unexpected direct F-Droid candidate: %+v (want url=%q)", top, wantURL)
	}

	// 2. F-Droid skipped on non-Android platforms.
	resIOS, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		Query:         "termux",
		Platform:      "ios",
		IncludeGitHub: boolPtr(false),
		IncludeFDroid: boolPtr(true),
		IncludeDevice: boolPtr(false),
	}, opts)
	if err != nil {
		t.Fatalf("DiscoverPackageSources(fdroid ios): %v", err)
	}
	if len(resIOS.Candidates) != 0 || len(resIOS.SourcesChecked) != 0 {
		t.Fatalf("expected F-Droid skipped for iOS, got cands=%+v checked=%v", resIOS.Candidates, resIOS.SourcesChecked)
	}
}

func TestDiscoverPackageSources_DirectURLAndLandingPageExtractor(t *testing.T) {
	var directHitCount atomic.Int32
	var srvURL string

	mux := http.NewServeMux()
	mux.HandleFunc("/direct/DemoApp-2.4.0-arm64.apk", func(w http.ResponseWriter, r *http.Request) {
		directHitCount.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/downloads/index.html", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		escapedURL := strings.ReplaceAll(srvURL+"/cdn/DemoApp-3.1.0-universal.apk", "/", `\/`)
		_, _ = fmt.Fprintf(w, `<!doctype html>
<html><body>
  <a href="/files/DemoApp-3.0.0-arm64-v8a.apk">Download Android APK (arm64)</a>
  <a href="../win/DemoApp-3.0.0-x64.exe">Windows Installer</a>
  <a href="%s/mac/DemoApp-3.0.0-universal.dmg">macOS Universal DMG</a>
  <a href="/dl/DemoApp-3.0.0.apk?channel=official&amp;ref=home">Official APK Mirror</a>
  <button data-href="/files/DemoApp-3.0.0-setup.msi">Windows MSI</button>
  <a href="http://169.254.169.254/metadata-leak.apk">Evil SSRF Link</a>
  <a href="/files/DemoApp-3.0.0.apk.sha256">Checksum</a>
  <a href="javascript:void(0)">Ignore JS</a>
  <script>window.__RELEASE__ = {"androidUrl":"%s"};</script>
</body></html>`, srvURL, escapedURL)
	})
	mux.HandleFunc("/oversized", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<html><body><a href="/files/EarlyApp-1.0.0.apk">Early APK</a>`)
		padding := strings.Repeat("A", 64*1024)
		for i := 0; i < 36; i++ { // > 2.25 MiB
			_, _ = fmt.Fprint(w, padding)
		}
		_, _ = fmt.Fprint(w, `<a href="/files/TooLateApp-9.9.9.apk">Too Late</a></body></html>`)
	})
	mux.HandleFunc("/challenge", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<html><head><title>Just a moment...</title></head><body><div class="cf-browser-verification">Verify you are human</div></body></html>`)
	})

	urlStr, dialFn := startLocalDownloadTestServer(t, mux)
	srvURL = urlStr
	opts := SourceDiscoveryOptions{
		AllowLoopback: true,
		DialContext:   dialFn,
	}

	// 1. Direct binary URL emits immediately without fetching server body.
	directRes, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		PageURL:       srvURL + "/direct/DemoApp-2.4.0-arm64.apk",
		Platform:      "android",
		IncludeGitHub: boolPtr(false),
		IncludeFDroid: boolPtr(false),
		IncludeDevice: boolPtr(false),
	}, opts)
	if err != nil {
		t.Fatalf("DiscoverPackageSources(direct): %v", err)
	}
	if directHitCount.Load() != 0 {
		t.Fatalf("direct binary URL should NOT trigger HTTP GET; hits=%d", directHitCount.Load())
	}
	if len(directRes.Candidates) != 1 {
		t.Fatalf("expected 1 direct_url candidate, got %+v", directRes.Candidates)
	}
	dc := directRes.Candidates[0]
	if dc.SourceKind != DiscoverySourceDirectURL || dc.Platform != "android" || dc.Arch != "arm64" || dc.Version != "2.4.0" {
		t.Fatalf("unexpected direct_url candidate: %+v", dc)
	}

	// 2. HTML + JSON landing page extracts relative, absolute, data-href, and JSON-escaped links,
	//    filters SSRF & checksum links, and ranks matching platform highest.
	pageRes, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		Query:         "DemoApp",
		PageURL:       srvURL + "/downloads/index.html",
		Platform:      "android",
		IncludeGitHub: boolPtr(false),
		IncludeFDroid: boolPtr(false),
		IncludeDevice: boolPtr(false),
	}, opts)
	if err != nil {
		t.Fatalf("DiscoverPackageSources(landing): %v", err)
	}
	if len(pageRes.Candidates) < 5 {
		t.Fatalf("expected >=5 extracted links (3 apk + exe + dmg + msi), got %d: %+v", len(pageRes.Candidates), pageRes.Candidates)
	}
	if pageRes.Candidates[0].Platform != "android" {
		t.Fatalf("expected Android candidate ranked #1 when platform=android, got %+v", pageRes.Candidates[0])
	}
	seenJSONURL := false
	seenRelativeEXE := false
	seenDataHrefMSI := false
	for _, c := range pageRes.Candidates {
		if strings.Contains(c.DownloadURL, "169.254.169.254") {
			t.Fatalf("SSRF link inside HTML was NOT filtered out: %+v", c)
		}
		if strings.HasSuffix(c.DownloadURL, ".sha256") {
			t.Fatalf("checksum file was NOT filtered out: %+v", c)
		}
		if strings.HasSuffix(c.DownloadURL, "/cdn/DemoApp-3.1.0-universal.apk") {
			seenJSONURL = true
		}
		if strings.HasSuffix(c.DownloadURL, "/win/DemoApp-3.0.0-x64.exe") {
			seenRelativeEXE = true
		}
		if strings.HasSuffix(c.DownloadURL, "/files/DemoApp-3.0.0-setup.msi") {
			seenDataHrefMSI = true
		}
	}
	if !seenJSONURL || !seenRelativeEXE || !seenDataHrefMSI {
		t.Fatalf("missing expected extracted links: json=%v relExe=%v dataMSI=%v; all=%+v",
			seenJSONURL, seenRelativeEXE, seenDataHrefMSI, pageRes.Candidates)
	}

	// 3. Requesting macOS ranks the .dmg candidate #1!
	macPageRes, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		PageURL:       srvURL + "/downloads/index.html",
		Platform:      "macos",
		IncludeGitHub: boolPtr(false),
		IncludeFDroid: boolPtr(false),
		IncludeDevice: boolPtr(false),
	}, opts)
	if err != nil {
		t.Fatalf("DiscoverPackageSources(landing macos): %v", err)
	}
	if len(macPageRes.Candidates) == 0 || macPageRes.Candidates[0].Platform != "macos" {
		t.Fatalf("expected macos .dmg candidate ranked #1, got %+v", macPageRes.Candidates)
	}

	// 4. 2 MiB body cap stops reading before TooLateApp-9.9.9.apk and records warning.
	bigRes, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		PageURL:       srvURL + "/oversized",
		IncludeGitHub: boolPtr(false),
		IncludeFDroid: boolPtr(false),
		IncludeDevice: boolPtr(false),
	}, opts)
	if err != nil {
		t.Fatalf("DiscoverPackageSources(oversized): %v", err)
	}
	if len(bigRes.Candidates) != 1 || bigRes.Candidates[0].FileName != "EarlyApp-1.0.0.apk" {
		t.Fatalf("expected only EarlyApp-1.0.0.apk within 2 MiB cap, got %+v", bigRes.Candidates)
	}
	if len(bigRes.Warnings) == 0 || !strings.Contains(bigRes.Warnings[0], "2 MiB") {
		t.Fatalf("expected 2 MiB truncation warning, got %v", bigRes.Warnings)
	}

	// 5. Anti-bot / CAPTCHA challenge page returns clean warning and 0 candidates (no bypass!).
	chalRes, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		PageURL:       srvURL + "/challenge",
		IncludeGitHub: boolPtr(false),
		IncludeFDroid: boolPtr(false),
		IncludeDevice: boolPtr(false),
	}, opts)
	if err != nil {
		t.Fatalf("DiscoverPackageSources(challenge): %v", err)
	}
	if len(chalRes.Candidates) != 0 || len(chalRes.Warnings) == 0 {
		t.Fatalf("expected 0 candidates + warning on verification page, got cands=%+v warnings=%v", chalRes.Candidates, chalRes.Warnings)
	}

	// 6. Cross-origin redirect strips Authorization header and binary response headers avoid body download.
	var targetAuth atomic.Value
	targetMux := http.NewServeMux()
	targetMux.HandleFunc("/latest-binary", func(w http.ResponseWriter, r *http.Request) {
		targetAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/vnd.android.package-archive")
		w.Header().Set("Content-Disposition", `attachment; filename="RedirectedApp-4.2.0-arm64.apk"`)
		w.Header().Set("Content-Length", "9876543")
		w.WriteHeader(http.StatusOK)
	})
	targetURL, targetDial := startLocalDownloadTestServer(t, targetMux)
	targetHost := strings.TrimPrefix(targetURL, "http://")

	originMux := http.NewServeMux()
	originMux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetURL+"/latest-binary", http.StatusFound)
	})
	originURL, originDial := startLocalDownloadTestServer(t, originMux)
	originHost := strings.TrimPrefix(originURL, "http://")

	combinedDial := multiHostDialer(map[string]func(context.Context, string, string) (net.Conn, error){
		originHost: originDial,
		targetHost: targetDial,
	})
	binRes, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		PageURL:       originURL + "/go",
		IncludeGitHub: boolPtr(false),
		IncludeFDroid: boolPtr(false),
		IncludeDevice: boolPtr(false),
	}, SourceDiscoveryOptions{
		AllowLoopback: true,
		DialContext:   combinedDial,
	})
	if err != nil {
		t.Fatalf("DiscoverPackageSources(binary redirect): %v", err)
	}
	if len(binRes.Candidates) != 1 || binRes.Candidates[0].SourceKind != DiscoverySourceDirectURL ||
		binRes.Candidates[0].FileName != "RedirectedApp-4.2.0-arm64.apk" || binRes.Candidates[0].SizeBytes != 9876543 {
		t.Fatalf("unexpected binary redirect candidate: %+v", binRes.Candidates)
	}
	if leaked, _ := targetAuth.Load().(string); leaked != "" {
		t.Fatalf("Authorization leaked across origin redirect: %q", leaked)
	}
}

func TestDiscoverPackageSources_SSRFRejectionWhenAllowLoopbackFalse(t *testing.T) {
	clearProxyEnvForTest(t)
	var hits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	srvURL, dialFn := startLocalDownloadTestServer(t, mux)

	blockedURLs := []string{
		srvURL + "/downloads",
		srvURL + "/evil.apk",
		"http://127.0.0.1:9999/internal.apk",
		"http://localhost:8080/internal.apk",
		"http://169.254.169.254/latest/meta-data/app.apk",
		"http://10.0.0.5/internal.apk",
		"http://192.168.1.10/router.dmg",
		"file:///etc/passwd.apk",
		"https://user:secret@example.com/app.apk",
	}

	for _, rawURL := range blockedURLs {
		res, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
			PageURL:       rawURL,
			IncludeGitHub: boolPtr(false),
			IncludeFDroid: boolPtr(false),
			IncludeDevice: boolPtr(false),
		}, SourceDiscoveryOptions{
			AllowLoopback: false,
			DialContext:   dialFn,
		})
		if err != nil {
			t.Fatalf("DiscoverPackageSources(%q): unexpected err %v", rawURL, err)
		}
		if len(res.Candidates) != 0 {
			t.Fatalf("SSRF URL %q produced candidates: %+v", rawURL, res.Candidates)
		}
		if len(res.Warnings) == 0 {
			t.Fatalf("SSRF URL %q expected warning, got none", rawURL)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("loopback test server received %d requests while AllowLoopback=false", hits.Load())
	}

	// Redirect from allowed server to cloud metadata IP must be blocked by CheckRedirect!
	redirMux := http.NewServeMux()
	redirMux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/secret.apk", http.StatusFound)
	})
	redirURL, redirDial := startLocalDownloadTestServer(t, redirMux)

	redirRes, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		PageURL:       redirURL + "/start",
		IncludeGitHub: boolPtr(false),
		IncludeFDroid: boolPtr(false),
		IncludeDevice: boolPtr(false),
	}, SourceDiscoveryOptions{
		AllowLoopback: true,
		DialContext:   redirDial,
	})
	if err != nil {
		t.Fatalf("DiscoverPackageSources(ssrf redirect): %v", err)
	}
	if len(redirRes.Candidates) != 0 || len(redirRes.Warnings) == 0 {
		t.Fatalf("expected SSRF redirect blocked with warning, got cands=%+v warnings=%v", redirRes.Candidates, redirRes.Warnings)
	}
}

func TestDiscoverPackageSources_ConcurrencyDedupRankingCapAndJSON(t *testing.T) {
	const dupSHA = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	var srvURL string

	mux := http.NewServeMux()
	// Landing page lists the same APK URL as GitHub release + 12 extra APKs to test cap=15.
	mux.HandleFunc("/landing", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<html><body><a href="%s/releases/Termux-1.0.0-arm64.apk">Shared APK</a>`, srvURL)
		for i := 1; i <= 14; i++ {
			_, _ = fmt.Fprintf(w, `<a href="/extra/Termux-extra-%02d.apk">Extra %02d</a>`, i, i)
		}
		_, _ = fmt.Fprint(w, `</body></html>`)
	})
	mux.HandleFunc("/search/repositories", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{
				{
					"full_name":        "termux/termux-app",
					"name":             "termux",
					"description":      "Android terminal",
					"html_url":         "https://github.com/termux/termux-app",
					"stargazers_count": 35000,
				},
			},
		})
	})
	mux.HandleFunc("/repos/termux/termux-app/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v1.0.0",
			"html_url": "https://github.com/termux/termux-app/releases/tag/v1.0.0",
			"assets": []map[string]any{
				{
					"name":                 "Termux-1.0.0-arm64.apk",
					"size":                 12345678,
					"browser_download_url": srvURL + "/releases/Termux-1.0.0-arm64.apk",
					"digest":               "sha256:" + dupSHA,
				},
			},
		})
	})
	mux.HandleFunc("/api/search_apps", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"apps": []map[string]any{
				{"name": "Termux", "summary": "Terminal emulator", "url": "https://f-droid.org/en/packages/com.termux/"},
			},
		})
	})
	mux.HandleFunc("/api/v1/packages/com.termux", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"packageName":          "com.termux",
			"suggestedVersionCode": 118,
			"packages":             []map[string]any{{"versionName": "0.118.0", "versionCode": 118}},
		})
	})

	urlStr, dialFn := startLocalDownloadTestServer(t, mux)
	srvURL = urlStr

	res, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		Query:    "termux",
		Targets:  []string{"termux"},
		Platform: "android",
		PageURL:  srvURL + "/landing",
	}, SourceDiscoveryOptions{
		GitHubAPIBase:    srvURL,
		FDroidAPIBase:    srvURL,
		FDroidSearchBase: srvURL,
		AllowLoopback:    true,
		DialContext:      dialFn,
		Timeout:          5 * time.Second,
		DevicePackagesFn: func(ctx context.Context, serial string) (string, string, []DeviceAppEntry, error) {
			return "emulator-5554", "Pixel 8", []DeviceAppEntry{
				{PackageName: "com.termux", AppName: "Termux", APKPath: "/data/app/termux/base.apk", SplitCount: 1},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("DiscoverPackageSources(all 4 providers): %v", err)
	}

	if len(res.SourcesChecked) != 4 {
		t.Fatalf("SourcesChecked = %v, want 4 providers checked", res.SourcesChecked)
	}
	if len(res.Candidates) != maxDiscoveryCandidates {
		t.Fatalf("Candidates len = %d, want capped at %d", len(res.Candidates), maxDiscoveryCandidates)
	}

	// #1 must be the local ADB device candidate (highest score + device trust).
	if res.Candidates[0].SourceKind != DiscoverySourceADBDevice || res.Candidates[0].PackageName != "com.termux" {
		t.Fatalf("expected ADB device match ranked #1, got %+v", res.Candidates[0])
	}

	// Verify strictly descending score order and dedup of shared URL with merged SHA256/SizeBytes.
	sharedURL := srvURL + "/releases/Termux-1.0.0-arm64.apk"
	sharedCount := 0
	for i, c := range res.Candidates {
		if i > 0 && c.Score > res.Candidates[i-1].Score {
			t.Fatalf("candidates not sorted desc at index %d: %d > %d", i, c.Score, res.Candidates[i-1].Score)
		}
		if c.DownloadURL == sharedURL {
			sharedCount++
			if c.SHA256 != dupSHA || c.SizeBytes != 12345678 {
				t.Fatalf("deduplicated candidate lost SHA256/SizeBytes metadata: %+v", c)
			}
		}
	}
	if sharedCount != 1 {
		t.Fatalf("expected shared URL deduplicated to 1 entry, got %d", sharedCount)
	}

	// Verify JSON DTO contract.
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	for _, key := range []string{"query", "platform", "candidates", "sources_checked", "duration_ms"} {
		if _, ok := obj[key]; !ok {
			t.Errorf("missing JSON key %q in %s", key, string(raw))
		}
	}
	if strings.Contains(string(raw), `"candidates":null`) || strings.Contains(string(raw), `"sources_checked":null`) {
		t.Errorf("JSON arrays should not serialize as null: %s", string(raw))
	}
}

func TestManagerSnapshotDeviceAppsForDiscovery(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	mgr.SetADBRunner(func(ctx context.Context, args ...string) (string, error) {
		joined := strings.Join(args, " ")
		switch joined {
		case "devices -l":
			return "List of devices attached\n192.168.1.9:5555 offline\nR5CR999 device usb:1-1 product:cheetah model:Pixel_7_Pro device:cheetah transport_id:2\n", nil
		case "-s R5CR999 shell pm list packages -f":
			return "package:/data/app/~~abc==/com.netease.cloudmusic-xyz==/base.apk=com.netease.cloudmusic\n" +
				"package:/data/app/~~abc==/com.netease.cloudmusic-xyz==/split_config.arm64_v8a.apk=com.netease.cloudmusic\n" +
				"package:/system/app/YouTube/YouTube.apk=com.google.android.youtube\n", nil
		default:
			return "", fmt.Errorf("unexpected adb args: %v", args)
		}
	})

	serial, model, pkgs, err := mgr.SnapshotDeviceAppsForDiscovery(context.Background(), "")
	if err != nil {
		t.Fatalf("SnapshotDeviceAppsForDiscovery: %v", err)
	}
	if serial != "R5CR999" || model != "Pixel 7 Pro" {
		t.Fatalf("got serial=%q model=%q, want R5CR999 / Pixel 7 Pro", serial, model)
	}
	if len(pkgs) != 2 {
		t.Fatalf("expected 2 packages, got %+v", pkgs)
	}
	for _, p := range pkgs {
		if p.PackageName == "com.netease.cloudmusic" {
			if p.SplitCount != 2 || p.IsSystem || p.AppName != "NetEase CloudMusic" {
				t.Errorf("unexpected netease entry: %+v", p)
			}
		}
		if p.PackageName == "com.google.android.youtube" && !p.IsSystem {
			t.Errorf("expected youtube marked IsSystem: %+v", p)
		}
	}

	// No devices connected returns empty cleanly without error.
	mgr.SetADBRunner(func(ctx context.Context, args ...string) (string, error) {
		return "List of devices attached\n\n", nil
	})
	s2, m2, p2, err := mgr.SnapshotDeviceAppsForDiscovery(context.Background(), "")
	if err != nil || s2 != "" || m2 != "" || len(p2) != 0 {
		t.Fatalf("expected empty clean result when no device connected, got s=%q m=%q p=%+v err=%v", s2, m2, p2, err)
	}

	// Invalid serial rejected.
	if _, _, _, err := mgr.SnapshotDeviceAppsForDiscovery(context.Background(), "-bad;serial"); err == nil {
		t.Fatalf("expected error for invalid serial")
	}
}

func TestFDroidRejectsInvalidPackageNameInAPIResponse(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<a href="/en/packages/com.legit.sample/">Sample App</a>`))
	})
	mux.HandleFunc("/api/v1/packages/com.legit.sample", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"packageName":          "../../etc/passwd",
			"suggestedVersionCode": 42,
			"packages":             []map[string]any{{"versionName": "1.0", "versionCode": 42}},
		})
	})

	srvURL, dialFn := startLocalDownloadTestServer(t, mux)
	res, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		Query:    "com.legit.sample",
		Platform: "android",
	}, SourceDiscoveryOptions{
		FDroidAPIBase:    srvURL,
		FDroidSearchBase: srvURL,
		AllowLoopback:    true,
		DialContext:      dialFn,
		Timeout:          5 * time.Second,
	})
	if err != nil {
		t.Fatalf("DiscoverPackageSources: %v", err)
	}
	for _, c := range res.Candidates {
		if c.SourceKind == DiscoverySourceFDroid {
			t.Fatalf("expected invalid F-Droid packageName to be rejected, got candidate: %+v", c)
		}
	}
}

func TestFriendlyDiscoveryNetErr_NeverLeaksRawIPOrSocketDump(t *testing.T) {
	cases := []struct {
		name      string
		provider  string
		errText   string
		wantSub   string
		forbidSub []string
	}{
		{
			name:      "exact live China TCP RST dump",
			provider:  "F-Droid",
			errText:   `Get "https://search.f-droid.org/api/search_apps?q=%E4%BA%91%E9%9F%B3%E4%B9%90": read tcp 10.221.71.30:62436->37.218.242.152:443: read: connection reset by peer`,
			wantSub:   "connection reset",
			forbidSub: []string{"10.221.71.30", "37.218.242.152", "62436", "read tcp", "->", "search.f-droid.org"},
		},
		{
			name:      "EOF reset",
			provider:  "F-Droid",
			errText:   `Get "https://search.f-droid.org/api/search_apps?q=termux": EOF`,
			wantSub:   "HTTPS_PROXY",
			forbidSub: []string{"search.f-droid.org", "Get \""},
		},
		{
			name:      "i/o timeout",
			provider:  "GitHub Releases",
			errText:   `Get "https://api.github.com/search/repositories?q=test": dial tcp 140.82.112.6:443: i/o timeout`,
			wantSub:   "timed out",
			forbidSub: []string{"140.82.112.6", "dial tcp", "api.github.com"},
		},
		{
			name:      "TLS handshake timeout",
			provider:  "F-Droid",
			errText:   `Get "https://f-droid.org/api/v1/packages/com.termux": net/http: TLS handshake timeout`,
			wantSub:   "TLS handshake",
			forbidSub: []string{"f-droid.org", "net/http:"},
		},
		{
			name:      "DNS no such host",
			provider:  "GitHub Releases",
			errText:   `Get "https://api.github.com/search/repositories": lookup api.github.com on 10.221.0.1:53: no such host`,
			wantSub:   "DNS lookup failed",
			forbidSub: []string{"10.221.0.1", "api.github.com"},
		},
		{
			name:      "proxy connect error",
			provider:  "F-Droid",
			errText:   `Get "https://search.f-droid.org/api/search_apps": proxyconnect tcp: dial tcp 127.0.0.1:7890: connect: connection refused`,
			wantSub:   "configured proxy",
			forbidSub: []string{"127.0.0.1:7890", "proxyconnect tcp", "dial tcp"},
		},
		{
			name:      "SSRF block preserved cleanly",
			provider:  "Landing page (example.test)",
			errText:   `Get "http://169.254.169.254/meta": pkgvault: unsafe redirect target: pkgvault: blocked SSRF target IP "169.254.169.254"`,
			wantSub:   "SSRF",
			forbidSub: []string{"169.254.169.254"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := friendlyDiscoveryNetErr(tc.provider, fmt.Errorf("%s", tc.errText))
			if !strings.Contains(strings.ToLower(msg), strings.ToLower(tc.wantSub)) {
				t.Errorf("friendlyDiscoveryNetErr = %q, want substring %q", msg, tc.wantSub)
			}
			for _, bad := range tc.forbidSub {
				if strings.Contains(msg, bad) {
					t.Errorf("friendlyDiscoveryNetErr leaked forbidden raw detail %q in %q", bad, msg)
				}
			}
		})
	}
}

func TestDiscoverPackageSources_OutboundProxyRoutingAndSSRFGuard(t *testing.T) {
	clearProxyEnvForTest(t)

	var proxyHits atomic.Int32
	proxyMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Host == "api.github.test" && r.URL.Path == "/search/repositories":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"full_name":        "termux/termux-app",
						"name":             "termux-app",
						"description":      "Android terminal emulator",
						"html_url":         "https://github.com/termux/termux-app",
						"stargazers_count": 40000,
					},
				},
			})
		case r.Host == "api.github.test" && r.URL.Path == "/repos/termux/termux-app/releases/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v0.118.1",
				"html_url": "https://github.com/termux/termux-app/releases/tag/v0.118.1",
				"assets": []map[string]any{
					{
						"name":                 "termux-v0.118.1-arm64-v8a.apk",
						"size":                 20000000,
						"browser_download_url": "https://github.com/termux/termux-app/releases/download/v0.118.1/termux-v0.118.1-arm64-v8a.apk",
					},
				},
			})
		case r.Host == "search.f-droid.test" && r.URL.Path == "/api/search_apps":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"apps": []map[string]any{
					{"name": "Termux", "summary": "Terminal emulator", "url": "https://f-droid.org/en/packages/com.termux/"},
				},
			})
		case r.Host == "f-droid.test" && r.URL.Path == "/api/v1/packages/com.termux":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"packageName":          "com.termux",
				"suggestedVersionCode": 118,
				"packages":             []map[string]any{{"versionName": "0.118.0", "versionCode": 118}},
			})
		case r.Host == "landing.example.test" && r.URL.Path == "/redir-ssrf":
			http.Redirect(w, r, "http://127.0.0.1:8080/internal.apk", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	})

	proxyURL, proxyDial := startLocalDownloadTestServer(t, proxyMux)

	// 1. Production AllowLoopback=false with local ProxyURL discovers GitHub + F-Droid cleanly.
	res, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		Query:         "termux",
		Platform:      "android",
		IncludeGitHub: boolPtr(true),
		IncludeFDroid: boolPtr(true),
		IncludeDevice: boolPtr(false),
	}, SourceDiscoveryOptions{
		GitHubAPIBase:    "http://api.github.test",
		FDroidAPIBase:    "http://f-droid.test",
		FDroidSearchBase: "http://search.f-droid.test",
		ProxyURL:         proxyURL,
		AllowLoopback:    false,
		DialContext:      proxyDial,
	})
	if err != nil {
		t.Fatalf("DiscoverPackageSources(via proxy): %v", err)
	}
	if proxyHits.Load() < 4 {
		t.Fatalf("expected proxy to handle GitHub + F-Droid requests, got hits=%d", proxyHits.Load())
	}
	if len(res.Candidates) != 2 {
		t.Fatalf("expected 2 candidates (GitHub + F-Droid) via proxy, got %d: %+v (warnings=%v)", len(res.Candidates), res.Candidates, res.Warnings)
	}

	// 2. Destination loopback/private SSRF MUST STILL be rejected even with ProxyURL configured!
	hitsBefore := proxyHits.Load()
	ssrfRes, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		PageURL:       "http://127.0.0.1:8080/secret.apk",
		IncludeGitHub: boolPtr(false),
		IncludeFDroid: boolPtr(false),
		IncludeDevice: boolPtr(false),
	}, SourceDiscoveryOptions{
		ProxyURL:      proxyURL,
		AllowLoopback: false,
		DialContext:   proxyDial,
	})
	if err != nil {
		t.Fatalf("DiscoverPackageSources(ssrf with proxy): %v", err)
	}
	if len(ssrfRes.Candidates) != 0 || len(ssrfRes.Warnings) == 0 {
		t.Fatalf("expected SSRF destination rejected with warning even when proxy is set, got cands=%+v warns=%v", ssrfRes.Candidates, ssrfRes.Warnings)
	}
	if proxyHits.Load() != hitsBefore {
		t.Fatalf("loopback destination leaked to outbound proxy: hits %d -> %d", hitsBefore, proxyHits.Load())
	}

	// 3. Redirect from public landing page to 127.0.0.1 MUST STILL be rejected over proxy!
	redirRes, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		PageURL:       "http://landing.example.test/redir-ssrf",
		IncludeGitHub: boolPtr(false),
		IncludeFDroid: boolPtr(false),
		IncludeDevice: boolPtr(false),
	}, SourceDiscoveryOptions{
		ProxyURL:      proxyURL,
		AllowLoopback: false,
		DialContext:   proxyDial,
	})
	if err != nil {
		t.Fatalf("DiscoverPackageSources(ssrf redirect with proxy): %v", err)
	}
	if len(redirRes.Candidates) != 0 || len(redirRes.Warnings) == 0 || !strings.Contains(strings.ToLower(redirRes.Warnings[0]), "ssrf") {
		t.Fatalf("expected SSRF redirect blocked cleanly over proxy, got cands=%+v warns=%v", redirRes.Candidates, redirRes.Warnings)
	}
}

func TestDiscoverPackageSources_ShortChineseAliasesCommercialSuppressionAndMirrorFallback(t *testing.T) {
	clearProxyEnvForTest(t)

	// 1. Short Chinese aliases match connected ADB device apps immediately.
	installed := []DeviceAppEntry{
		{PackageName: "com.netease.cloudmusic", APKPath: "/data/app/netease/base.apk", SplitCount: 1},
		{PackageName: "com.xingin.xhs", APKPath: "/data/app/xhs/base.apk", SplitCount: 1},
		{PackageName: "tv.danmaku.bili", APKPath: "/data/app/bili/base.apk", SplitCount: 1},
		{PackageName: "com.zhihu.android", APKPath: "/data/app/zhihu/base.apk", SplitCount: 1},
		{PackageName: "com.tencent.mobileqq", APKPath: "/data/app/qq/base.apk", SplitCount: 1},
		{PackageName: "com.tencent.qqmusic", APKPath: "/data/app/qqmusic/base.apk", SplitCount: 1},
		{PackageName: "com.tencent.wework", APKPath: "/data/app/wework/base.apk", SplitCount: 1},
	}

	aliasCases := []struct {
		query   string
		wantPkg string
	}{
		{query: "云音乐", wantPkg: "com.netease.cloudmusic"},
		{query: "网易云", wantPkg: "com.netease.cloudmusic"},
		{query: "小红书", wantPkg: "com.xingin.xhs"},
		{query: "红薯", wantPkg: "com.xingin.xhs"},
		{query: "b站", wantPkg: "tv.danmaku.bili"},
		{query: "知乎", wantPkg: "com.zhihu.android"},
		{query: "QQ", wantPkg: "com.tencent.mobileqq"},
		{query: "QQ音乐", wantPkg: "com.tencent.qqmusic"},
		{query: "Q音", wantPkg: "com.tencent.qqmusic"},
		{query: "企微", wantPkg: "com.tencent.wework"},
	}

	for _, tc := range aliasCases {
		t.Run("alias_"+tc.query, func(t *testing.T) {
			matches := MatchDeviceApps(tc.query, nil, "DEV-ALIAS", "Pixel 9", installed)
			if len(matches) == 0 || matches[0].PackageName != tc.wantPkg || matches[0].Score < 95 {
				t.Fatalf("MatchDeviceApps(%q) = %+v, want top %q (score >= 95)", tc.query, matches, tc.wantPkg)
			}
		})
	}

	// 2. Commercial-app F-Droid suppression when F-Droid resets TCP connection!
	resetDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, fmt.Errorf("read tcp 10.221.71.30:62436->37.218.242.152:443: read: connection reset by peer")
	}

	for _, commercialQuery := range []string{"云音乐", "网易云音乐", "微信", "抖音", "QQ"} {
		res, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
			Query:         commercialQuery,
			Platform:      "android",
			IncludeGitHub: boolPtr(false),
			IncludeFDroid: boolPtr(true),
			IncludeDevice: boolPtr(false),
		}, SourceDiscoveryOptions{
			FDroidAPIBase:    "http://127.0.0.1:49152",
			FDroidSearchBase: "http://127.0.0.1:49152",
			AllowLoopback:    true,
			DialContext:      resetDial,
		})
		if err != nil {
			t.Fatalf("DiscoverPackageSources(%q): %v", commercialQuery, err)
		}
		if len(res.Warnings) != 1 || res.Warnings[0] != commercialAppFDroidNote {
			t.Fatalf("DiscoverPackageSources(%q) warnings = %v, want [%q]", commercialQuery, res.Warnings, commercialAppFDroidNote)
		}
		if strings.Contains(res.Warnings[0], "10.221") || strings.Contains(res.Warnings[0], "37.218") {
			t.Fatalf("warning leaked raw IP: %q", res.Warnings[0])
		}
	}

	// Non-commercial open-source app against the same failing F-Droid returns clean friendly network error (no raw IPs!).
	fossRes, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		Query:         "termux",
		Platform:      "android",
		IncludeGitHub: boolPtr(false),
		IncludeFDroid: boolPtr(true),
		IncludeDevice: boolPtr(false),
	}, SourceDiscoveryOptions{
		FDroidAPIBase:    "http://127.0.0.1:49152",
		FDroidSearchBase: "http://127.0.0.1:49152",
		AllowLoopback:    true,
		DialContext:      resetDial,
	})
	if err != nil {
		t.Fatalf("DiscoverPackageSources(termux reset): %v", err)
	}
	if len(fossRes.Warnings) != 1 || !strings.Contains(fossRes.Warnings[0], "HTTPS_PROXY") {
		t.Fatalf("expected friendly proxy guidance for FOSS app on TCP reset, got %v", fossRes.Warnings)
	}
	if strings.Contains(fossRes.Warnings[0], "10.221") || strings.Contains(fossRes.Warnings[0], "37.218") || strings.Contains(fossRes.Warnings[0], "read tcp") {
		t.Fatalf("FOSS warning leaked raw socket info: %q", fossRes.Warnings[0])
	}

	// 3. F-Droid mirror fallback succeeds cleanly when primary F-Droid search resets TCP!
	mirrorMux := http.NewServeMux()
	mirrorMux.HandleFunc("/api/search_apps", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"apps": []map[string]any{
				{"name": "Termux", "summary": "Terminal emulator", "url": "https://f-droid.org/en/packages/com.termux/"},
			},
		})
	})
	mirrorMux.HandleFunc("/api/v1/packages/com.termux", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"packageName":          "com.termux",
			"suggestedVersionCode": 118,
			"packages":             []map[string]any{{"versionName": "0.118.0", "versionCode": 118}},
		})
	})
	mirrorURL, mirrorDial := startLocalDownloadTestServer(t, mirrorMux)
	mirrorHost := strings.TrimPrefix(mirrorURL, "http://")

	fallbackDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "127.0.0.1:49152" {
			return nil, fmt.Errorf("read tcp 10.221.71.30:62436->37.218.242.152:443: read: connection reset by peer")
		}
		if addr == mirrorHost && mirrorDial != nil {
			return mirrorDial(ctx, network, addr)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}

	mirrorRes, err := DiscoverPackageSources(context.Background(), SourceDiscoveryRequest{
		Query:         "termux",
		Platform:      "android",
		IncludeGitHub: boolPtr(false),
		IncludeFDroid: boolPtr(true),
		IncludeDevice: boolPtr(false),
	}, SourceDiscoveryOptions{
		FDroidAPIBase:    "http://127.0.0.1:49152",
		FDroidSearchBase: "http://127.0.0.1:49152",
		FDroidMirrorBase: mirrorURL,
		AllowLoopback:    true,
		DialContext:      fallbackDial,
	})
	if err != nil {
		t.Fatalf("DiscoverPackageSources(fdroid mirror): %v", err)
	}
	if len(mirrorRes.Candidates) != 1 || mirrorRes.Candidates[0].PackageName != "com.termux" || !strings.HasPrefix(mirrorRes.Candidates[0].DownloadURL, mirrorURL+"/repo/") {
		t.Fatalf("expected candidate from F-Droid mirror %s, got cands=%+v warnings=%v", mirrorURL, mirrorRes.Candidates, mirrorRes.Warnings)
	}
	if len(mirrorRes.Warnings) != 0 {
		t.Fatalf("expected 0 warnings after clean F-Droid mirror fallback, got %v", mirrorRes.Warnings)
	}
}
