package pkgvault

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Canonical source_kind values returned by Package Source Discovery.
const (
	DiscoverySourceADBDevice     = "adb_device"
	DiscoverySourceGitHubRelease = "github_release"
	DiscoverySourceFDroid        = "fdroid"
	DiscoverySourceLandingPage   = "landing_page"
	DiscoverySourceDirectURL     = "direct_url"
)

// Canonical trust_tier values returned by Package Source Discovery.
const (
	DiscoveryTrustDevice       = "device"
	DiscoveryTrustOfficialRepo = "official_repo"
	DiscoveryTrustVerifiedPage = "verified_page"
	DiscoveryTrustUnverified   = "unverified"
)

const (
	defaultDiscoveryGitHubAPIBase    = "https://api.github.com"
	defaultDiscoveryFDroidAPIBase    = "https://f-droid.org"
	defaultDiscoveryFDroidSearchBase = "https://search.f-droid.org"

	defaultDiscoveryTotalTimeout    = 10 * time.Second
	defaultDiscoveryProviderTimeout = 6 * time.Second
	discoveryConnectTimeout         = 4 * time.Second
	maxDiscoveryResponseBytes       = 2 << 20 // 2 MiB hard body cap
	maxDiscoveryCandidates          = 15
	maxDiscoveryRedirects           = 8
	maxDiscoveryGitHubRepos         = 5
	maxDiscoveryFDroidSearchApps    = 3
	discoveryUserAgent              = "CAP-PackageSourceDiscovery/1.0"
)

// SourceDiscoveryRequest configures DiscoverPackageSources.
type SourceDiscoveryRequest struct {
	Query         string   `json:"query"`
	Targets       []string `json:"targets,omitempty"`
	Platform      string   `json:"platform,omitempty"` // "", "android", "windows", "macos", "ios", "desktop", "miniapp"
	PageURL       string   `json:"page_url,omitempty"`
	DeviceSerial  string   `json:"device_serial,omitempty"`
	IncludeGitHub *bool    `json:"include_github,omitempty"`
	IncludeFDroid *bool    `json:"include_fdroid,omitempty"`
	IncludeDevice *bool    `json:"include_device,omitempty"`
}

// PackageSourceCandidate describes a single discovered package acquisition candidate
// presented for explicit user confirmation (never silently downloaded).
type PackageSourceCandidate struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	FileName      string `json:"file_name,omitempty"`
	PackageName   string `json:"package_name,omitempty"`
	Platform      string `json:"platform"`
	Arch          string `json:"arch,omitempty"`
	Version       string `json:"version,omitempty"`
	SizeBytes     int64  `json:"size_bytes,omitempty"`
	DownloadURL   string `json:"download_url,omitempty"`
	SourcePageURL string `json:"source_page_url,omitempty"`
	SourceKind    string `json:"source_kind"` // "adb_device" | "github_release" | "fdroid" | "landing_page" | "direct_url"
	SourceLabel   string `json:"source_label"`
	Host          string `json:"host,omitempty"`
	TrustTier     string `json:"trust_tier"` // "device" | "official_repo" | "verified_page" | "unverified"
	SHA256        string `json:"sha256,omitempty"`
	DeviceSerial  string `json:"device_serial,omitempty"`
	Description   string `json:"description,omitempty"`
	Score         int    `json:"score"`
}

// SourceDiscoveryResult is returned by DiscoverPackageSources.
type SourceDiscoveryResult struct {
	Query          string                   `json:"query"`
	Platform       string                   `json:"platform,omitempty"`
	Candidates     []PackageSourceCandidate `json:"candidates"`
	SourcesChecked []string                 `json:"sources_checked"`
	Warnings       []string                 `json:"warnings,omitempty"`
	DurationMS     int64                    `json:"duration_ms"`
}

// DeviceAppEntry represents an installed application on a connected Android device.
type DeviceAppEntry struct {
	PackageName string `json:"package_name"`
	AppName     string `json:"app_name,omitempty"`
	APKPath     string `json:"apk_path,omitempty"`
	IsSystem    bool   `json:"is_system,omitempty"`
	SplitCount  int    `json:"split_count,omitempty"`
	Serial      string `json:"serial,omitempty"`
}

// DeviceAppMatch represents a scored match between a user query/targets and an
// installed Android application on a connected ADB device.
type DeviceAppMatch struct {
	DeviceSerial string `json:"device_serial"`
	DeviceModel  string `json:"device_model,omitempty"`
	PackageName  string `json:"package_name"`
	AppName      string `json:"app_name,omitempty"`
	SplitCount   int    `json:"split_count,omitempty"`
	IsSystem     bool   `json:"is_system,omitempty"`
	Score        int    `json:"score"`
}

// SourceDiscoveryOptions configures injectable endpoints, security flags,
// timeouts, proxy settings, and device hooks for DiscoverPackageSources.
type SourceDiscoveryOptions struct {
	GitHubAPIBase    string
	GitHubToken      string
	FDroidAPIBase    string
	FDroidSearchBase string
	FDroidMirrorBase string
	ProxyURL         string
	SelfProxyAddrs   []string
	AllowLoopback    bool
	DevicePackagesFn func(ctx context.Context, serial string) (deviceSerial string, deviceModel string, pkgs []DeviceAppEntry, err error)
	Timeout          time.Duration
	ProviderTimeout  time.Duration
	DialContext      func(ctx context.Context, network, addr string) (net.Conn, error)
}

type discoveryBrandAlias struct {
	Canonical              string
	DisplayName            string
	Aliases                []string
	PackageIDs             []string // exact or prefix package identifiers (lowercased)
	ClosedSourceCommercial bool
}

// discoveryBrandAliases maps well-known Chinese/English app brands to canonical
// names and Android package identifiers for deterministic cross-language matching.
var discoveryBrandAliases = []discoveryBrandAlias{
	{
		Canonical:              "netease-cloudmusic",
		DisplayName:            "NetEase CloudMusic",
		Aliases:                []string{"网易云音乐", "网易云", "云音乐", "netease cloudmusic", "netease music", "netease", "cloudmusic", "163music", "com.netease.cloudmusic", "netease.cloudmusic"},
		PackageIDs:             []string{"com.netease.cloudmusic"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "youku",
		DisplayName:            "Youku",
		Aliases:                []string{"优酷", "优酷视频", "youku", "com.youku", "com.youku.phone"},
		PackageIDs:             []string{"com.youku.phone", "com.youku"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "wechat",
		DisplayName:            "WeChat",
		Aliases:                []string{"微信", "wechat", "weixin", "com.tencent.mm"},
		PackageIDs:             []string{"com.tencent.mm"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "wecom",
		DisplayName:            "WeCom",
		Aliases:                []string{"企业微信", "企微", "wecom", "wework", "com.tencent.wework"},
		PackageIDs:             []string{"com.tencent.wework"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "qqmusic",
		DisplayName:            "QQ Music",
		Aliases:                []string{"qq音乐", "q音", "qqmusic", "com.tencent.qqmusic"},
		PackageIDs:             []string{"com.tencent.qqmusic"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "qq",
		DisplayName:            "QQ",
		Aliases:                []string{"手机qq", "腾讯qq", "qq客户端", "qq", "mobileqq", "com.tencent.mobileqq"},
		PackageIDs:             []string{"com.tencent.mobileqq"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "douyin",
		DisplayName:            "Douyin",
		Aliases:                []string{"抖音", "抖音极速版", "douyin", "aweme", "tiktok", "musically", "com.ss.android.ugc.aweme", "com.ss.android.ugc.aweme.lite"},
		PackageIDs:             []string{"com.ss.android.ugc.aweme", "com.zhiliaoapp.musically", "com.ss.android.ugc.trill"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "kuaishou",
		DisplayName:            "Kuaishou",
		Aliases:                []string{"快手", "快手极速版", "kuaishou", "kwai", "gifmaker", "com.smile.gifmaker", "com.kuaishou.nebula"},
		PackageIDs:             []string{"com.smile.gifmaker", "com.kuaishou.nebula"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "iqiyi",
		DisplayName:            "iQIYI",
		Aliases:                []string{"爱奇艺", "奇艺", "iqiyi", "qiyi", "com.qiyi.video"},
		PackageIDs:             []string{"com.qiyi.video"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "tencent-video",
		DisplayName:            "Tencent Video",
		Aliases:                []string{"腾讯视频", "qqlive", "com.tencent.qqlive"},
		PackageIDs:             []string{"com.tencent.qqlive"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "taobao",
		DisplayName:            "Taobao",
		Aliases:                []string{"淘宝", "手淘", "taobao", "com.taobao.taobao"},
		PackageIDs:             []string{"com.taobao.taobao"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "tmall",
		DisplayName:            "Tmall",
		Aliases:                []string{"天猫", "tmall", "com.tmall.wireless"},
		PackageIDs:             []string{"com.tmall.wireless"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "meituan",
		DisplayName:            "Meituan",
		Aliases:                []string{"美团外卖", "美团", "meituan", "com.sankuai.meituan"},
		PackageIDs:             []string{"com.sankuai.meituan", "com.sankuai.meituan.takeoutnew"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "dianping",
		DisplayName:            "Dianping",
		Aliases:                []string{"大众点评", "点评", "dianping", "com.dianping.v1"},
		PackageIDs:             []string{"com.dianping.v1"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "xiaohongshu",
		DisplayName:            "Xiaohongshu",
		Aliases:                []string{"小红书", "红薯", "xiaohongshu", "xhs", "rednote", "com.xingin.xhs", "xingin.xhs"},
		PackageIDs:             []string{"com.xingin.xhs"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "sina-weibo",
		DisplayName:            "Sina Weibo",
		Aliases:                []string{"新浪微博", "微博", "新浪", "weibo", "sina", "com.sina", "com.sina.weibo"},
		PackageIDs:             []string{"com.sina.weibo", "com.sina"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "bilibili",
		DisplayName:            "Bilibili",
		Aliases:                []string{"哔哩哔哩", "b站", "小破站", "bilibili", "bili", "tv.danmaku.bili", "danmaku.bili", "com.bilibili.app.in"},
		PackageIDs:             []string{"tv.danmaku.bili", "com.bilibili.app.in"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "jd",
		DisplayName:            "JD",
		Aliases:                []string{"京东", "jingdong", "jd", "jd.com", "com.jingdong.app.mall"},
		PackageIDs:             []string{"com.jingdong.app.mall"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "pinduoduo",
		DisplayName:            "Pinduoduo",
		Aliases:                []string{"拼多多", "拼夕夕", "pinduoduo", "pdd", "com.xunmeng.pinduoduo", "xunmeng.pinduoduo"},
		PackageIDs:             []string{"com.xunmeng.pinduoduo"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "alipay",
		DisplayName:            "Alipay",
		Aliases:                []string{"支付宝", "zfb", "alipay", "com.eg.android.alipaygphone", "eg.android.alipaygphone"},
		PackageIDs:             []string{"com.eg.android.alipaygphone"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "zhihu",
		DisplayName:            "Zhihu",
		Aliases:                []string{"知乎", "zhihu", "com.zhihu.android"},
		PackageIDs:             []string{"com.zhihu.android"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "baidu",
		DisplayName:            "Baidu",
		Aliases:                []string{"百度", "baidu", "com.baidu.searchbox"},
		PackageIDs:             []string{"com.baidu.searchbox"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "amap",
		DisplayName:            "Amap",
		Aliases:                []string{"高德地图", "高德", "amap", "autonavi", "com.autonavi.minimap"},
		PackageIDs:             []string{"com.autonavi.minimap"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "kugou",
		DisplayName:            "Kugou Music",
		Aliases:                []string{"酷狗音乐", "酷狗", "kugou", "com.kugou.android"},
		PackageIDs:             []string{"com.kugou.android"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "kuwo",
		DisplayName:            "Kuwo Music",
		Aliases:                []string{"酷我音乐", "酷我", "kuwo", "cn.kuwo.player"},
		PackageIDs:             []string{"cn.kuwo.player"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "ximalaya",
		DisplayName:            "Ximalaya",
		Aliases:                []string{"喜马拉雅", "喜马", "ximalaya", "com.ximalaya.ting.android"},
		PackageIDs:             []string{"com.ximalaya.ting.android"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "xianyu",
		DisplayName:            "Xianyu",
		Aliases:                []string{"闲鱼", "xianyu", "idlefish", "com.taobao.idlefish"},
		PackageIDs:             []string{"com.taobao.idlefish"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "dewu",
		DisplayName:            "Dewu",
		Aliases:                []string{"得物", "毒app", "dewu", "poizon", "com.shizhuang.duapp"},
		PackageIDs:             []string{"com.shizhuang.duapp"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "feishu",
		DisplayName:            "Feishu",
		Aliases:                []string{"飞书", "feishu", "lark", "com.ss.android.lark"},
		PackageIDs:             []string{"com.ss.android.lark"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "dingtalk",
		DisplayName:            "DingTalk",
		Aliases:                []string{"钉钉", "dingtalk", "com.alibaba.android.rimet"},
		PackageIDs:             []string{"com.alibaba.android.rimet"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "eleme",
		DisplayName:            "Ele.me",
		Aliases:                []string{"饿了么", "eleme", "me.ele"},
		PackageIDs:             []string{"me.ele"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "didi",
		DisplayName:            "DiDi",
		Aliases:                []string{"滴滴出行", "滴滴", "didi", "com.sdu.didi.psnger"},
		PackageIDs:             []string{"com.sdu.didi.psnger"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "ctrip",
		DisplayName:            "Ctrip",
		Aliases:                []string{"携程", "ctrip", "ctrip.android.view"},
		PackageIDs:             []string{"ctrip.android.view"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "toutiao",
		DisplayName:            "Toutiao",
		Aliases:                []string{"今日头条", "头条", "toutiao", "com.ss.android.article.news"},
		PackageIDs:             []string{"com.ss.android.article.news"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "douban",
		DisplayName:            "Douban",
		Aliases:                []string{"豆瓣", "douban", "com.douban.frodo"},
		PackageIDs:             []string{"com.douban.frodo"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "quark",
		DisplayName:            "Quark",
		Aliases:                []string{"夸克", "夸克浏览器", "quark", "com.quark.browser"},
		PackageIDs:             []string{"com.quark.browser"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "spotify",
		DisplayName:            "Spotify",
		Aliases:                []string{"spotify", "com.spotify.music"},
		PackageIDs:             []string{"com.spotify.music"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:   "telegram",
		DisplayName: "Telegram",
		Aliases:     []string{"telegram", "电报", "org.telegram.messenger"},
		PackageIDs:  []string{"org.telegram.messenger"},
	},
	{
		Canonical:              "instagram",
		DisplayName:            "Instagram",
		Aliases:                []string{"instagram", "com.instagram.android"},
		PackageIDs:             []string{"com.instagram.android"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "twitter",
		DisplayName:            "X / Twitter",
		Aliases:                []string{"twitter", "com.twitter.android"},
		PackageIDs:             []string{"com.twitter.android"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:              "youtube",
		DisplayName:            "YouTube",
		Aliases:                []string{"youtube", "com.google.android.youtube"},
		PackageIDs:             []string{"com.google.android.youtube"},
		ClosedSourceCommercial: true,
	},
	{
		Canonical:   "termux",
		DisplayName: "Termux",
		Aliases:     []string{"termux", "com.termux"},
		PackageIDs:  []string{"com.termux"},
	},
	{
		Canonical:   "vlc",
		DisplayName: "VLC",
		Aliases:     []string{"vlc", "org.videolan.vlc"},
		PackageIDs:  []string{"org.videolan.vlc"},
	},
	{
		Canonical:   "uncrackable",
		DisplayName: "OWASP UnCrackable",
		Aliases:     []string{"uncrackable", "uncrackable1", "uncrackable2", "uncrackable3", "owasp.mstg.uncrackable"},
		PackageIDs:  []string{"owasp.mstg.uncrackable"},
	},
	{
		Canonical:   "capsignlab",
		DisplayName: "CapSignLab",
		Aliases:     []string{"capsignlab", "capsignlabdemo", "cap sign lab", "com.cap.signlab"},
		PackageIDs:  []string{"com.cap.signlab"},
	},
}

var (
	discoveryURLRe        = regexp.MustCompile(`https?://[^\s<>'"` + "`" + `\)\]\},;，。！？、）】》」』]+`)
	discoveryPkgIDRe      = regexp.MustCompile(`\b(?:com|org|net|cn|io|me|tv|cc|app|owasp|gov|edu|de|jp|kr|uk|fr|ru|in|sg|hk|tw)\.[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\b`)
	discoveryGitHubRepoRe = regexp.MustCompile(`^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$`)
	discoveryGitHubURLRe  = regexp.MustCompile(`(?i)^https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(?:/|$)`)
	discoveryAnchorTagRe  = regexp.MustCompile(`(?is)<a\b([^>]*)>(.*?)</a>`)
	discoveryAttrHrefRe   = regexp.MustCompile(`(?i)\b(?:href|data-href|data-url|data-download|data-download-url)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'<>]+))`)
	discoveryAttrTitleRe  = regexp.MustCompile(`(?i)\b(?:title|aria-label|download)\s*=\s*(?:"([^"]+)"|'([^']+)')`)
	discoveryDataAttrRe   = regexp.MustCompile(`(?i)\b(?:data-href|data-url|data-download|data-download-url)\s*=\s*(?:"([^"]+)"|'([^']+)')`)
	discoveryJSONPkgURLRe = regexp.MustCompile(`(?i)["']((?:https?://|/)[^"'<>\s\\]{3,512}\.(?:apk|xapk|apks|exe|msi|dmg|pkg|ipa|asar|wxapkg|appimage|deb|rpm|zip|tar\.gz|tgz)(?:\?[^"'<>\s\\]{0,256})?)["']`)
	discoveryHTMLTagStrip = regexp.MustCompile(`(?s)<[^>]*>`)
	discoverySemverRe     = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])v?(\d+\.\d+(?:\.\d+){0,2}(?:[-._](?:beta|rc|alpha|rel|release|build)\d*)?)(?:$|[^a-z0-9])`)
	discoveryArchArm64Re  = regexp.MustCompile(`(?i)(?:arm64-v8a|arm64|aarch64|apple[-_ ]?silicon|v8a)`)
	discoveryArchArm32Re  = regexp.MustCompile(`(?i)(?:armeabi-v7a|armv7a?|armhf)`)
	discoveryArchX64Re    = regexp.MustCompile(`(?i)(?:x86_64|amd64|win64|x64|64[-_ ]?bit)`)
	discoveryArchX86Re    = regexp.MustCompile(`(?i)(?:x86|i386|i686|ia32|win32|32[-_ ]?bit)`)
	discoveryArchUnivRe   = regexp.MustCompile(`(?i)(?:universal|all[-_ ]?abi|fat|noarch)`)

	discoveryDirectBinaryExts = map[string]string{
		".apk":      "android",
		".xapk":     "android",
		".apks":     "android",
		".exe":      "windows",
		".msi":      "windows",
		".dmg":      "macos",
		".pkg":      "macos",
		".ipa":      "ios",
		".asar":     "desktop",
		".wxapkg":   "miniapp",
		".appimage": "desktop",
		".deb":      "desktop",
		".rpm":      "desktop",
	}

	discoveryIgnoredExts = map[string]struct{}{
		".sha256": {}, ".sha512": {}, ".md5": {}, ".sha1": {}, ".sig": {}, ".asc": {},
		".txt": {}, ".md": {}, ".json": {}, ".xml": {}, ".yml": {}, ".yaml": {},
		".blockmap": {}, ".png": {}, ".jpg": {}, ".jpeg": {}, ".gif": {}, ".svg": {},
		".webp": {}, ".ico": {}, ".css": {}, ".js": {}, ".mjs": {}, ".map": {},
		".pdf": {}, ".html": {}, ".htm": {}, ".php": {}, ".asp": {}, ".jsp": {},
		".woff": {}, ".woff2": {}, ".ttf": {}, ".eot": {},
	}

	discoveryGenericTokens = map[string]struct{}{
		"com": {}, "org": {}, "net": {}, "cn": {}, "io": {}, "me": {}, "tv": {}, "cc": {},
		"app": {}, "apps": {}, "android": {}, "ios": {}, "windows": {}, "win": {}, "win32": {}, "win64": {},
		"mac": {}, "macos": {}, "darwin": {}, "osx": {}, "linux": {}, "desktop": {}, "miniapp": {}, "mobile": {},
		"phone": {}, "client": {}, "official": {}, "latest": {}, "newest": {}, "new": {}, "old": {},
		"download": {}, "downloads": {}, "fetch": {}, "pull": {}, "get": {}, "grab": {}, "install": {}, "installer": {},
		"package": {}, "packages": {}, "pkg": {}, "apk": {}, "xapk": {}, "apks": {}, "ipa": {},
		"exe": {}, "msi": {}, "dmg": {}, "asar": {}, "wxapkg": {}, "zip": {}, "tar": {}, "gz": {},
		"release": {}, "releases": {}, "version": {}, "update": {}, "setup": {}, "bin": {}, "binary": {},
		"arm64": {}, "armeabi": {}, "v7a": {}, "v8a": {}, "x86": {}, "x64": {}, "amd64": {}, "universal": {},
		"analyze": {}, "analyse": {}, "reverse": {}, "decompile": {}, "inspect": {}, "crack": {}, "debug": {},
		"api": {}, "apis": {}, "sign": {}, "signature": {}, "login": {}, "audio": {}, "video": {}, "music": {},
		"the": {}, "and": {}, "for": {}, "with": {}, "from": {}, "this": {}, "that": {}, "its": {},
		"http": {}, "https": {}, "www": {}, "github": {}, "fdroid": {},
		"下载": {}, "最新": {}, "最新版": {}, "官方": {}, "官方版": {}, "安装包": {}, "应用": {}, "软件": {},
		"程序": {}, "客户端": {}, "手机": {}, "设备": {}, "拉取": {}, "获取": {}, "分析": {}, "逆向": {},
		"接口": {}, "签名": {}, "算法": {}, "加密": {}, "解密": {}, "协议": {}, "音频": {}, "视频": {},
		"安卓": {}, "苹果": {}, "桌面": {}, "电脑版": {}, "小程序": {}, "版本": {}, "包": {},
	}
)

// SnapshotDeviceAppsForDiscovery queries connected ADB devices via the Manager's
// configured ADB runner (respecting ctx deadline) and returns the ready device's
// serial, model, and installed applications for discovery matching.
func (m *Manager) SnapshotDeviceAppsForDiscovery(ctx context.Context, preferredSerial string) (deviceSerial string, deviceModel string, pkgs []DeviceAppEntry, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cleanSerial, err := validateSerial(preferredSerial)
	if err != nil {
		return "", "", nil, err
	}

	runner := m.getADBRunner()
	devOut, devErr := runner(ctx, "devices", "-l")
	if devErr != nil {
		if devOut != "" {
			return "", "", nil, fmt.Errorf("pkgvault: adb devices failed: %s (%w)", devOut, devErr)
		}
		return "", "", nil, fmt.Errorf("pkgvault: adb devices failed: %w", devErr)
	}

	devices := parseADBDevicesLongOutput(devOut)
	if len(devices) == 0 {
		return "", "", nil, nil
	}

	var chosen *adbDeviceLongEntry
	if cleanSerial != "" {
		for i := range devices {
			if devices[i].Serial == cleanSerial {
				if devices[i].State != "device" {
					return "", "", nil, fmt.Errorf("pkgvault: device %s is %s, not ready", devices[i].Serial, devices[i].State)
				}
				chosen = &devices[i]
				break
			}
		}
		if chosen == nil {
			return "", "", nil, fmt.Errorf("pkgvault: device %q not found", cleanSerial)
		}
	} else {
		for i := range devices {
			if devices[i].State == "device" {
				chosen = &devices[i]
				break
			}
		}
		if chosen == nil {
			return "", "", nil, nil
		}
	}

	appInfos, listErr := m.ListDevicePackages(ctx, chosen.Serial, false)
	if listErr != nil {
		return chosen.Serial, chosen.Model, nil, listErr
	}

	entries := make([]DeviceAppEntry, 0, len(appInfos))
	for _, info := range appInfos {
		entries = append(entries, DeviceAppEntry{
			PackageName: info.PackageName,
			AppName:     displayNameForKnownPackage(info.PackageName),
			APKPath:     info.APKPath,
			IsSystem:    info.IsSystem,
			SplitCount:  info.SplitCount,
			Serial:      chosen.Serial,
		})
	}
	return chosen.Serial, chosen.Model, entries, nil
}

type adbDeviceLongEntry struct {
	Serial string
	State  string
	Model  string
}

func parseADBDevicesLongOutput(out string) []adbDeviceLongEntry {
	var devices []adbDeviceLongEntry
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "List of") || strings.HasPrefix(line, "*") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		entry := adbDeviceLongEntry{
			Serial: fields[0],
			State:  fields[1],
		}
		for _, tok := range fields[2:] {
			if strings.HasPrefix(tok, "model:") {
				model := strings.TrimSpace(strings.TrimPrefix(tok, "model:"))
				entry.Model = strings.ReplaceAll(model, "_", " ")
				break
			}
		}
		devices = append(devices, entry)
	}
	return devices
}

func displayNameForKnownPackage(pkgName string) string {
	low := strings.ToLower(strings.TrimSpace(pkgName))
	if low == "" {
		return ""
	}
	for _, entry := range discoveryBrandAliases {
		for _, pid := range entry.PackageIDs {
			if low == pid || strings.HasPrefix(low, pid+".") {
				return entry.DisplayName
			}
		}
	}
	return ""
}

// MatchDeviceApps matches query and target strings against installed Android
// apps on a connected device using exact reverse-DNS IDs, curated ZH/EN brand
// aliases, and non-generic token overlap.
func MatchDeviceApps(query string, targets []string, deviceSerial, deviceModel string, pkgs []DeviceAppEntry) []DeviceAppMatch {
	if len(pkgs) == 0 {
		return nil
	}

	qProfile := buildDiscoveryQueryProfile(query, targets)
	if len(qProfile.ExactPkg) == 0 && len(qProfile.AliasGroups) == 0 && len(qProfile.Tokens) == 0 {
		return nil
	}

	matches := make([]DeviceAppMatch, 0, 4)
	for _, pkg := range pkgs {
		pkgName := strings.TrimSpace(pkg.PackageName)
		if pkgName == "" {
			continue
		}
		lowPkg := strings.ToLower(pkgName)
		lowApp := strings.ToLower(strings.TrimSpace(pkg.AppName))

		score := scoreDeviceAppMatch(qProfile, lowPkg, lowApp)
		if score <= 0 {
			continue
		}
		if !pkg.IsSystem && score < 100 {
			score++
		}
		if score > 100 {
			score = 100
		}

		appName := strings.TrimSpace(pkg.AppName)
		if appName == "" {
			appName = displayNameForKnownPackage(pkgName)
		}
		serial := strings.TrimSpace(pkg.Serial)
		if serial == "" {
			serial = strings.TrimSpace(deviceSerial)
		}

		matches = append(matches, DeviceAppMatch{
			DeviceSerial: serial,
			DeviceModel:  strings.TrimSpace(deviceModel),
			PackageName:  pkgName,
			AppName:      appName,
			SplitCount:   pkg.SplitCount,
			IsSystem:     pkg.IsSystem,
			Score:        score,
		})
	}

	sort.SliceStable(matches, func(i, j int) bool {
		if matches[i].Score != matches[j].Score {
			return matches[i].Score > matches[j].Score
		}
		if matches[i].IsSystem != matches[j].IsSystem {
			return !matches[i].IsSystem
		}
		return matches[i].PackageName < matches[j].PackageName
	})

	if len(matches) > 8 {
		matches = matches[:8]
	}
	return matches
}

type discoveryQueryProfile struct {
	ExactPkg     map[string]struct{}
	AliasGroups  map[string]discoveryBrandAlias
	Tokens       map[string]struct{}
	RawInputsLow []string
}

func buildDiscoveryQueryProfile(query string, targets []string) discoveryQueryProfile {
	prof := discoveryQueryProfile{
		ExactPkg:    make(map[string]struct{}),
		AliasGroups: make(map[string]discoveryBrandAlias),
		Tokens:      make(map[string]struct{}),
	}

	inputs := make([]string, 0, len(targets)+1)
	for _, t := range targets {
		if trimmed := strings.TrimSpace(t); trimmed != "" {
			inputs = append(inputs, trimmed)
		}
	}
	if q := strings.TrimSpace(stripDiscoveryURLs(query)); q != "" {
		inputs = append(inputs, q)
	}

	for _, raw := range inputs {
		low := strings.ToLower(raw)
		prof.RawInputsLow = append(prof.RawInputsLow, low)

		// Extract reverse-DNS package identifiers.
		for _, pid := range discoveryPkgIDRe.FindAllString(low, -1) {
			prof.ExactPkg[pid] = struct{}{}
		}
		if IsValidAndroidPackageName(raw) {
			prof.ExactPkg[low] = struct{}{}
		}

		// Match curated ZH/EN brand aliases.
		for _, entry := range discoveryBrandAliases {
			for _, alias := range entry.Aliases {
				if matchDiscoveryAliasInLowerText(low, alias) {
					prof.AliasGroups[entry.Canonical] = entry
					break
				}
			}
		}

		// Extract non-generic tokens.
		for _, tok := range tokenizeDiscoveryText(low) {
			if isDiscoveryGenericToken(tok) {
				continue
			}
			if discoveryContainsHan(tok) {
				if utf8.RuneCountInString(tok) >= 2 {
					prof.Tokens[tok] = struct{}{}
				}
			} else if len(tok) >= 3 && !isDiscoveryAllDigits(tok) {
				prof.Tokens[tok] = struct{}{}
			}
		}
	}

	return prof
}

func scoreDeviceAppMatch(prof discoveryQueryProfile, lowPkg, lowApp string) int {
	// 1. Exact reverse-DNS match.
	if _, exact := prof.ExactPkg[lowPkg]; exact {
		return 100
	}
	for pid := range prof.ExactPkg {
		if strings.HasPrefix(lowPkg, pid+".") || strings.HasPrefix(pid, lowPkg+".") {
			return 97
		}
	}

	// 2. Curated ZH/EN brand alias match.
	bestAlias := 0
	for _, entry := range prof.AliasGroups {
		for _, expectedPkg := range entry.PackageIDs {
			if lowPkg == expectedPkg {
				if bestAlias < 98 {
					bestAlias = 98
				}
			} else if strings.HasPrefix(lowPkg, expectedPkg+".") {
				if bestAlias < 96 {
					bestAlias = 96
				}
			}
		}
		if lowApp != "" {
			for _, alias := range entry.Aliases {
				if matchDiscoveryAliasInLowerText(lowApp, alias) {
					if bestAlias < 95 {
						bestAlias = 95
					}
					break
				}
			}
		}
	}
	if bestAlias > 0 {
		return bestAlias
	}

	// 3. Token overlap against package name segments and app label.
	pkgTokens := make(map[string]struct{})
	for _, tok := range tokenizeDiscoveryText(lowPkg) {
		if !isDiscoveryGenericToken(tok) && len(tok) >= 3 {
			pkgTokens[tok] = struct{}{}
		}
	}
	appTokens := make(map[string]struct{})
	if lowApp != "" {
		for _, tok := range tokenizeDiscoveryText(lowApp) {
			if !isDiscoveryGenericToken(tok) {
				appTokens[tok] = struct{}{}
			}
		}
	}

	bestToken := 0
	for qTok := range prof.Tokens {
		if _, ok := pkgTokens[qTok]; ok {
			if bestToken < 95 {
				bestToken = 95
			}
			continue
		}
		if _, ok := appTokens[qTok]; ok {
			if bestToken < 95 {
				bestToken = 95
			}
			continue
		}
		// Substantial substring match inside package segments or app name.
		if isSubstantialDiscoveryToken(qTok) {
			for pTok := range pkgTokens {
				if isSubstantialDiscoveryToken(pTok) && (strings.Contains(pTok, qTok) || strings.Contains(qTok, pTok)) {
					if bestToken < 90 {
						bestToken = 90
					}
				}
			}
			if lowApp != "" && strings.Contains(lowApp, qTok) {
				if bestToken < 90 {
					bestToken = 90
				}
			}
		}
	}

	return bestToken
}

// DiscoverPackageSources orchestrates up to 4 concurrent, safe, read-only
// package source providers (connected ADB device matcher, direct URL / public
// landing-page link extractor, GitHub Releases API, and F-Droid index) and
// returns ranked, deduplicated candidates for explicit user confirmation.
// It NEVER performs silent package downloads or bypasses CAPTCHAs/logins.
func DiscoverPackageSources(ctx context.Context, req SourceDiscoveryRequest, opts SourceDiscoveryOptions) (*SourceDiscoveryResult, error) {
	start := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}

	reqQuery := strings.TrimSpace(req.Query)
	reqPageURL := strings.TrimSpace(req.PageURL)
	reqPlatform := normalizeDiscoveryPlatform(req.Platform)
	cleanTargets := normalizeStringSlice(req.Targets)

	result := &SourceDiscoveryResult{
		Query:          reqQuery,
		Platform:       reqPlatform,
		Candidates:     []PackageSourceCandidate{},
		SourcesChecked: []string{},
	}

	if reqQuery == "" && len(cleanTargets) == 0 && reqPageURL == "" {
		result.Warnings = []string{"provide a package name, search query, or download page URL"}
		result.DurationMS = time.Since(start).Milliseconds()
		return result, nil
	}

	totalTimeout := opts.Timeout
	if totalTimeout <= 0 {
		totalTimeout = defaultDiscoveryTotalTimeout
	}
	providerTimeout := opts.ProviderTimeout
	if providerTimeout <= 0 {
		providerTimeout = defaultDiscoveryProviderTimeout
	}
	if providerTimeout > totalTimeout {
		providerTimeout = totalTimeout
	}

	ghAPIBase := strings.TrimRight(strings.TrimSpace(opts.GitHubAPIBase), "/")
	if ghAPIBase == "" {
		ghAPIBase = defaultDiscoveryGitHubAPIBase
	}
	ghToken := strings.TrimSpace(opts.GitHubToken)
	if ghToken == "" {
		ghToken = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	}
	fdroidAPIBase := strings.TrimRight(strings.TrimSpace(opts.FDroidAPIBase), "/")
	if fdroidAPIBase == "" {
		fdroidAPIBase = defaultDiscoveryFDroidAPIBase
	}
	fdroidSearchBase := strings.TrimRight(strings.TrimSpace(opts.FDroidSearchBase), "/")
	if fdroidSearchBase == "" {
		fdroidSearchBase = defaultDiscoveryFDroidSearchBase
	}
	fdroidMirrorBase := strings.TrimRight(strings.TrimSpace(opts.FDroidMirrorBase), "/")
	if fdroidMirrorBase == "" {
		fdroidMirrorBase = strings.TrimRight(strings.TrimSpace(os.Getenv("CAP_FDROID_MIRROR")), "/")
	}

	includeDevice := req.IncludeDevice == nil || *req.IncludeDevice
	includeGitHub := req.IncludeGitHub == nil || *req.IncludeGitHub
	includeFDroid := req.IncludeFDroid == nil || *req.IncludeFDroid

	totalCtx, cancelTotal := context.WithTimeout(ctx, totalTimeout)
	defer cancelTotal()

	httpClient, closeIdle := buildDiscoveryHTTPClient(opts.AllowLoopback, opts.ProxyURL, opts.SelfProxyAddrs, opts.DialContext)
	defer closeIdle()

	// Collect candidate URLs from PageURL and Query.
	candidateURLs := collectDiscoveryInputURLs(reqPageURL, reqQuery)
	searchTerm := deriveDiscoverySearchTerm(reqQuery, cleanTargets)
	directGHRepos := extractGitHubOwnerRepos(reqQuery, reqPageURL, cleanTargets)
	isCommercialApp := isCommercialClosedSourceQuery(reqQuery, cleanTargets)

	var (
		mu         sync.Mutex
		wg         sync.WaitGroup
		candidates []PackageSourceCandidate
		checkedMap = make(map[string]struct{})
		warnings   []string
	)

	addChecked := func(source string) {
		mu.Lock()
		checkedMap[source] = struct{}{}
		mu.Unlock()
	}
	addCandidates := func(list []PackageSourceCandidate) {
		if len(list) == 0 {
			return
		}
		mu.Lock()
		candidates = append(candidates, list...)
		mu.Unlock()
	}
	addWarning := func(msg string) {
		trimmed := strings.TrimSpace(msg)
		if trimmed == "" {
			return
		}
		mu.Lock()
		warnings = append(warnings, trimmed)
		mu.Unlock()
	}

	// Provider 1: Connected ADB Device Matcher (Android or unspecified platform).
	if includeDevice && opts.DevicePackagesFn != nil && (reqPlatform == "" || reqPlatform == "android") {
		wg.Add(1)
		go func() {
			defer wg.Done()
			addChecked(DiscoverySourceADBDevice)
			pCtx, cancel := context.WithTimeout(totalCtx, providerTimeout)
			defer cancel()

			serial, model, pkgs, err := opts.DevicePackagesFn(pCtx, strings.TrimSpace(req.DeviceSerial))
			if err != nil {
				addWarning(fmt.Sprintf("device lookup skipped: %v", err))
				return
			}
			if len(pkgs) == 0 {
				return
			}
			matched := MatchDeviceApps(reqQuery, cleanTargets, serial, model, pkgs)
			out := make([]PackageSourceCandidate, 0, len(matched))
			for _, m := range matched {
				label := "ADB Device"
				if m.DeviceModel != "" {
					label = fmt.Sprintf("ADB Device (%s)", m.DeviceModel)
				}
				ext := ".apk"
				desc := "Installed on connected Android device"
				if m.DeviceModel != "" {
					desc = fmt.Sprintf("Installed on %s (%s)", m.DeviceModel, m.DeviceSerial)
				} else if m.DeviceSerial != "" {
					desc = fmt.Sprintf("Installed on device %s", m.DeviceSerial)
				}
				if m.SplitCount > 1 {
					ext = ".apks"
					desc += fmt.Sprintf(" (%d split APKs)", m.SplitCount)
				}
				name := m.AppName
				if name == "" {
					name = m.PackageName
				}
				out = append(out, PackageSourceCandidate{
					ID:           makeDiscoveryCandidateID("adb", m.DeviceSerial, m.PackageName),
					Name:         name,
					FileName:     m.PackageName + ext,
					PackageName:  m.PackageName,
					Platform:     "android",
					SourceKind:   DiscoverySourceADBDevice,
					SourceLabel:  label,
					Host:         m.DeviceSerial,
					TrustTier:    DiscoveryTrustDevice,
					DeviceSerial: m.DeviceSerial,
					Description:  desc,
					Score:        m.Score,
				})
			}
			addCandidates(out)
		}()
	}

	// Provider 2: Direct URL / Public Landing-Page Link Extractor.
	if len(candidateURLs) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pCtx, cancel := context.WithTimeout(totalCtx, providerTimeout)
			defer cancel()

			for _, rawURL := range candidateURLs {
				parsed, err := ValidateDownloadURL(rawURL, opts.AllowLoopback)
				if err != nil {
					addChecked(DiscoverySourceLandingPage)
					addWarning(fmt.Sprintf("blocked unsafe URL %q: %v", rawURL, err))
					continue
				}

				if directPlat, ok := detectDirectBinaryURL(parsed); ok {
					addChecked(DiscoverySourceDirectURL)
					cand := buildDirectURLCandidate(parsed, directPlat, reqPlatform, parsed.String(), 0, "")
					addCandidates([]PackageSourceCandidate{cand})
					continue
				}

				addChecked(DiscoverySourceLandingPage)
				extracted, warns := discoverFromLandingPage(pCtx, httpClient, parsed, reqPlatform, searchTerm, cleanTargets, opts.AllowLoopback)
				for _, w := range warns {
					addWarning(w)
				}
				addCandidates(extracted)
			}
		}()
	}

	// Provider 3: GitHub Releases API.
	if includeGitHub && (searchTerm != "" || len(directGHRepos) > 0) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			addChecked(DiscoverySourceGitHubRelease)
			pCtx, cancel := context.WithTimeout(totalCtx, providerTimeout)
			defer cancel()

			ghCands, warns := discoverFromGitHubReleases(
				pCtx, httpClient, ghAPIBase, ghToken,
				searchTerm, directGHRepos, cleanTargets, reqPlatform, opts.AllowLoopback,
			)
			for _, w := range warns {
				addWarning(w)
			}
			addCandidates(ghCands)
		}()
	}

	// Provider 4: F-Droid Open-Source Index (Android or unspecified platform only).
	if includeFDroid && (reqPlatform == "" || reqPlatform == "android") && (searchTerm != "" || len(extractReverseDNSPackages(reqQuery, cleanTargets)) > 0) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			addChecked(DiscoverySourceFDroid)
			pCtx, cancel := context.WithTimeout(totalCtx, providerTimeout)
			defer cancel()

			fdCands, warns := discoverFromFDroid(
				pCtx, httpClient, fdroidAPIBase, fdroidSearchBase, fdroidMirrorBase,
				searchTerm, extractReverseDNSPackages(reqQuery, cleanTargets), cleanTargets,
				isCommercialApp, opts.AllowLoopback,
			)
			for _, w := range warns {
				addWarning(w)
			}
			addCandidates(fdCands)
		}()
	}

	wg.Wait()

	result.Candidates = deduplicateAndRankCandidates(candidates, maxDiscoveryCandidates)
	result.SourcesChecked = orderedSourcesChecked(checkedMap)
	result.Warnings = dedupeStringsPreserveOrder(warnings)
	result.DurationMS = time.Since(start).Milliseconds()
	return result, nil
}

// --- SSRF-Hardened HTTP Client & Friendly Error Classification --------------

const commercialAppFDroidNote = "Commercial app detected (not hosted on open-source F-Droid) — use Connected ADB Device Pull or paste the official download URL."

func buildDiscoveryHTTPClient(
	allowLoopback bool,
	proxyURL string,
	selfProxyAddrs []string,
	customDial func(ctx context.Context, network, addr string) (net.Conn, error),
) (*http.Client, func()) {
	transport, closeIdle := newSafeOutboundTransportWithConfig(safeOutboundTransportConfig{
		AllowLoopback:         allowLoopback,
		ProxyURL:              proxyURL,
		SelfProxyAddrs:        selfProxyAddrs,
		ConnectTimeout:        discoveryConnectTimeout,
		IdleConnTimeout:       15 * time.Second,
		TLSHandshakeTimeout:   discoveryConnectTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: defaultDiscoveryProviderTimeout,
		DialContext:           customDial,
	})

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxDiscoveryRedirects {
				return fmt.Errorf("pkgvault: stopped after %d redirects", maxDiscoveryRedirects)
			}
			if err := validateDownloadParsedURL(req.URL, allowLoopback); err != nil {
				return fmt.Errorf("pkgvault: unsafe redirect target: %w", err)
			}
			if len(via) > 0 && !sameDownloadOrigin(via[0].URL, req.URL) {
				req.Header.Del("Authorization")
			}
			if req.Header.Get("User-Agent") == "" {
				req.Header.Set("User-Agent", discoveryUserAgent)
			}
			return nil
		},
	}
	return client, closeIdle
}

func isSSRFBlockError(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "blocked ssrf") ||
		strings.Contains(low, "unsafe redirect") ||
		strings.Contains(low, "unsupported url scheme") ||
		strings.Contains(low, "embedded credentials")
}

// friendlyDiscoveryNetErr translates raw Go transport/socket/TLS/DNS stack traces
// into clean, actionable messages without leaking local LAN IPs, remote IPs,
// port numbers, or raw TCP socket dumps.
func friendlyDiscoveryNetErr(provider string, err error) string {
	name := strings.TrimSpace(provider)
	if name == "" {
		name = "Source provider"
	}
	if err == nil {
		return fmt.Sprintf("%s unreachable (set HTTPS_PROXY or configure Outbound Proxy in Settings)", name)
	}

	low := strings.ToLower(err.Error())

	if isSSRFBlockError(err) {
		return fmt.Sprintf("%s blocked unsafe target or redirect (SSRF protection)", name)
	}
	if strings.Contains(low, "exceeded 2 mib") {
		return fmt.Sprintf("%s response exceeded 2 MiB size cap", name)
	}
	if strings.Contains(low, "proxyconnect") ||
		strings.Contains(low, "invalid outbound proxy") ||
		strings.Contains(low, "unsupported outbound proxy") ||
		strings.Contains(low, "missing resolved outbound proxy") ||
		strings.Contains(low, "bad proxy") {
		return fmt.Sprintf("%s unreachable via configured proxy (check HTTPS_PROXY or Outbound Proxy in Settings)", name)
	}
	if strings.Contains(low, "tls handshake timeout") {
		return fmt.Sprintf("%s timed out during TLS handshake (set HTTPS_PROXY or configure Outbound Proxy in Settings)", name)
	}
	if strings.Contains(low, "connection reset by peer") ||
		strings.Contains(low, "connection reset") ||
		strings.Contains(low, "wsarecv") ||
		strings.Contains(low, "broken pipe") ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		strings.Contains(low, ": eof") ||
		strings.HasSuffix(low, " eof") ||
		low == "eof" {
		return fmt.Sprintf("%s unreachable (connection reset by network; set HTTPS_PROXY or configure Outbound Proxy in Settings)", name)
	}
	if strings.Contains(low, "connection refused") {
		return fmt.Sprintf("%s connection refused (check network or configure Outbound Proxy in Settings)", name)
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) ||
		strings.Contains(low, "no such host") ||
		strings.Contains(low, "server misbehaving") ||
		strings.Contains(low, "resolve host") {
		return fmt.Sprintf("%s DNS lookup failed (check internet connectivity or configure Outbound Proxy in Settings)", name)
	}

	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &netErr) && netErr.Timeout()) ||
		strings.Contains(low, "i/o timeout") ||
		strings.Contains(low, "client.timeout") ||
		strings.Contains(low, "deadline exceeded") {
		return fmt.Sprintf("%s request timed out (network slow or blocked; set HTTPS_PROXY or configure Outbound Proxy in Settings)", name)
	}

	if strings.Contains(low, "x509:") ||
		strings.Contains(low, "tls:") ||
		strings.Contains(low, "certificate") ||
		strings.Contains(low, "remote error:") {
		return fmt.Sprintf("%s TLS handshake failed (check certificates or configure Outbound Proxy in Settings)", name)
	}

	if strings.Contains(low, "network is unreachable") ||
		strings.Contains(low, "no route to host") ||
		strings.Contains(low, "operation not permitted") ||
		strings.Contains(low, "host is down") {
		return fmt.Sprintf("%s unreachable from current network (set HTTPS_PROXY or configure Outbound Proxy in Settings)", name)
	}

	if errors.Is(err, context.Canceled) {
		return fmt.Sprintf("%s lookup canceled", name)
	}

	return fmt.Sprintf("%s unreachable due to a network error (set HTTPS_PROXY or configure Outbound Proxy in Settings)", name)
}

func isCommercialClosedSourceQuery(query string, targets []string) bool {
	prof := buildDiscoveryQueryProfile(query, targets)
	for _, entry := range prof.AliasGroups {
		if entry.ClosedSourceCommercial {
			return true
		}
	}
	for pid := range prof.ExactPkg {
		for _, entry := range discoveryBrandAliases {
			if !entry.ClosedSourceCommercial {
				continue
			}
			for _, knownPID := range entry.PackageIDs {
				if pid == knownPID || strings.HasPrefix(pid, knownPID+".") {
					return true
				}
			}
		}
	}
	return false
}

func readDiscoveryBodyCapped(r io.Reader, limit int64) ([]byte, bool, error) {
	if limit <= 0 {
		limit = maxDiscoveryResponseBytes
	}
	lr := io.LimitReader(r, limit+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > limit {
		return data[:limit], true, nil
	}
	return data, false, nil
}

// --- Provider 2: Direct URL & Public Landing-Page Link Extractor ------------

func discoverFromLandingPage(
	ctx context.Context,
	client *http.Client,
	pageURL *url.URL,
	reqPlatform string,
	searchTerm string,
	targets []string,
	allowLoopback bool,
) ([]PackageSourceCandidate, []string) {
	var warnings []string

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL.String(), nil)
	if err != nil {
		return nil, []string{fmt.Sprintf("landing page request error: %v", err)}
	}
	httpReq.Header.Set("User-Agent", discoveryUserAgent)
	httpReq.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.5")

	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, []string{friendlyDiscoveryNetErr(fmt.Sprintf("Landing page (%s)", pageURL.Hostname()), err)}
	}
	defer resp.Body.Close()

	finalURL := pageURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL
	}

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden ||
		resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
		return nil, []string{fmt.Sprintf("landing page %s returned HTTP %d (access restricted or verification required); open it manually in a browser to obtain the download URL", finalURL.Hostname(), resp.StatusCode)}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, []string{fmt.Sprintf("landing page %s returned HTTP %d", finalURL.Hostname(), resp.StatusCode)}
	}

	// Check if redirect or response headers already point directly to a binary package.
	if plat, isDirect := detectBinaryResponseHeaders(resp, finalURL); isDirect {
		fn := extractDownloadFilename(resp, finalURL)
		size := resp.ContentLength
		if size < 0 {
			size = 0
		}
		cand := buildDirectURLCandidate(finalURL, plat, reqPlatform, pageURL.String(), size, fn)
		return []PackageSourceCandidate{cand}, nil
	}

	body, truncated, err := readDiscoveryBodyCapped(resp.Body, maxDiscoveryResponseBytes)
	if err != nil {
		return nil, []string{friendlyDiscoveryNetErr(fmt.Sprintf("Landing page (%s)", finalURL.Hostname()), err)}
	}
	if truncated {
		warnings = append(warnings, fmt.Sprintf("landing page %s exceeded 2 MiB; inspected the first 2 MiB only", finalURL.Hostname()))
	}

	content := string(body)
	isChallengePage := looksLikeAntiBotChallenge(content)

	rawLinks := extractRawLinksFromContent(content)
	if len(rawLinks) == 0 {
		if isChallengePage {
			warnings = append(warnings, fmt.Sprintf("landing page %s appears to require human verification; open it manually in a browser", finalURL.Hostname()))
		}
		return nil, warnings
	}

	qTokens := collectMatchTokens(searchTerm, targets)
	out := make([]PackageSourceCandidate, 0, len(rawLinks))
	for _, rl := range rawLinks {
		resolved, ok := resolveAndValidateExtractedLink(finalURL, rl.Href, allowLoopback)
		if !ok {
			continue
		}

		candPlat, isPkg := classifyCandidatePackageLink(resolved, rl.Context)
		if !isPkg {
			continue
		}

		fileName := filenameFromURLPath(resolved.Path)
		arch := inferArchFromText(fileName + " " + rl.Context)
		version := inferVersionFromText(fileName + " " + rl.Context)
		displayName := buildPackageDisplayName(fileName, rl.Context)

		score := 76
		if reqPlatform != "" {
			if discoveryPlatformMatches(reqPlatform, candPlat) {
				score += 14
			} else if candPlat != "" {
				score -= 22
			}
		}
		if hasAnyTokenInText(qTokens, fileName+" "+rl.Context+" "+resolved.Path) {
			score += 6
		}
		if strings.EqualFold(resolved.Scheme, "https") {
			score += 2
		}
		if arch == "arm64" || arch == "x64" || arch == "universal" {
			score++
		}
		if score < 20 {
			score = 20
		}
		if score > 93 {
			score = 93
		}

		trust := trustTierForLandingLink(finalURL, resolved)
		desc := fmt.Sprintf("Extracted from %s", finalURL.Hostname())
		if rl.Context != "" {
			cleanCtx := truncateRunes(rl.Context, 72)
			desc = fmt.Sprintf("%s (%s)", cleanCtx, finalURL.Hostname())
		}

		out = append(out, PackageSourceCandidate{
			ID:            makeDiscoveryCandidateID("page", resolved.String(), ""),
			Name:          displayName,
			FileName:      fileName,
			Platform:      candPlat,
			Arch:          arch,
			Version:       version,
			DownloadURL:   resolved.String(),
			SourcePageURL: finalURL.String(),
			SourceKind:    DiscoverySourceLandingPage,
			SourceLabel:   "Landing Page",
			Host:          resolved.Hostname(),
			TrustTier:     trust,
			Description:   desc,
			Score:         score,
		})
	}

	if len(out) == 0 && isChallengePage {
		warnings = append(warnings, fmt.Sprintf("landing page %s appears to require human verification; open it manually in a browser", finalURL.Hostname()))
	}
	return out, warnings
}

type extractedRawLink struct {
	Href    string
	Context string
}

func extractRawLinksFromContent(content string) []extractedRawLink {
	var links []extractedRawLink
	seen := make(map[string]struct{})
	add := func(href, ctx string) {
		h := strings.TrimSpace(html.UnescapeString(href))
		h = strings.Trim(h, "\"'` ")
		if h == "" || strings.HasPrefix(h, "#") {
			return
		}
		lowH := strings.ToLower(h)
		if strings.HasPrefix(lowH, "javascript:") || strings.HasPrefix(lowH, "mailto:") ||
			strings.HasPrefix(lowH, "tel:") || strings.HasPrefix(lowH, "data:") {
			return
		}
		cleanCtx := collapseWhitespace(html.UnescapeString(ctx))
		key := h + "\x00" + cleanCtx
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		links = append(links, extractedRawLink{Href: h, Context: cleanCtx})
	}

	// 1. Anchor tags <a ... href="..." ...>text</a> (also inspecting data-href/title/aria-label).
	for _, m := range discoveryAnchorTagRe.FindAllStringSubmatch(content, -1) {
		if len(m) < 3 {
			continue
		}
		attrs := m[1]
		innerText := collapseWhitespace(discoveryHTMLTagStrip.ReplaceAllString(m[2], " "))
		titleCtx := ""
		if tm := discoveryAttrTitleRe.FindStringSubmatch(attrs); len(tm) >= 3 {
			titleCtx = firstNonEmptyStr(tm[1], tm[2])
		}
		ctxText := strings.TrimSpace(strings.Join([]string{innerText, titleCtx}, " "))
		for _, hm := range discoveryAttrHrefRe.FindAllStringSubmatch(attrs, -1) {
			if len(hm) < 4 {
				continue
			}
			href := firstNonEmptyStr(hm[1], hm[2], hm[3])
			add(href, ctxText)
		}
	}

	// 2. Non-anchor elements with data-href / data-url / data-download / data-download-url.
	for _, m := range discoveryDataAttrRe.FindAllStringSubmatch(content, -1) {
		if len(m) < 3 {
			continue
		}
		add(firstNonEmptyStr(m[1], m[2]), "")
	}

	// 3. JSON / inline-script embedded package URLs (unescaping \/ and \u002F first).
	unescapedJSON := strings.ReplaceAll(content, `\/`, `/`)
	unescapedJSON = strings.ReplaceAll(unescapedJSON, `\u002f`, `/`)
	unescapedJSON = strings.ReplaceAll(unescapedJSON, `\u002F`, `/`)
	for _, m := range discoveryJSONPkgURLRe.FindAllStringSubmatch(unescapedJSON, -1) {
		if len(m) < 2 {
			continue
		}
		add(m[1], "")
	}

	return links
}

func resolveAndValidateExtractedLink(baseURL *url.URL, rawHref string, allowLoopback bool) (*url.URL, bool) {
	parsedHref, err := url.Parse(strings.TrimSpace(rawHref))
	if err != nil {
		return nil, false
	}
	resolved := baseURL.ResolveReference(parsedHref)
	resolved.Fragment = ""
	if _, err := ValidateDownloadURL(resolved.String(), allowLoopback); err != nil {
		return nil, false
	}
	return resolved, true
}

func detectBinaryResponseHeaders(resp *http.Response, finalURL *url.URL) (string, bool) {
	if plat, ok := detectDirectBinaryURL(finalURL); ok {
		return plat, true
	}
	if resp == nil {
		return "", false
	}
	if cd := strings.TrimSpace(resp.Header.Get("Content-Disposition")); cd != "" {
		if _, params, err := mime.ParseMediaType(cd); err == nil {
			if fn := strings.TrimSpace(params["filename"]); fn != "" {
				if plat, ok := detectBinaryExtension(fn); ok {
					return plat, true
				}
			}
		}
	}
	if ct := strings.TrimSpace(resp.Header.Get("Content-Type")); ct != "" {
		mediaType, _, _ := mime.ParseMediaType(ct)
		switch strings.ToLower(mediaType) {
		case "application/vnd.android.package-archive":
			return "android", true
		case "application/x-apple-diskimage":
			return "macos", true
		case "application/x-msdownload", "application/x-msi", "application/vnd.microsoft.portable-executable":
			return "windows", true
		}
	}
	return "", false
}

func looksLikeAntiBotChallenge(content string) bool {
	low := strings.ToLower(content)
	if len(low) > 64*1024 {
		low = low[:64*1024]
	}
	markers := []string{
		"cf-browser-verification",
		"cdn-cgi/challenge-platform",
		"challenges.cloudflare.com/turnstile",
		"just a moment...",
		"verify you are human",
		"g-recaptcha",
		"h-captcha",
	}
	for _, m := range markers {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

func buildDirectURLCandidate(u *url.URL, candPlat, reqPlatform, sourcePage string, sizeBytes int64, overrideFilename string) PackageSourceCandidate {
	fileName := strings.TrimSpace(overrideFilename)
	if fileName == "" {
		fileName = filenameFromURLPath(u.Path)
	}
	arch := inferArchFromText(fileName)
	version := inferVersionFromText(fileName)
	score := 91
	if reqPlatform != "" {
		if discoveryPlatformMatches(reqPlatform, candPlat) {
			score = 94
		} else if candPlat != "" {
			score = 72
		}
	}
	return PackageSourceCandidate{
		ID:            makeDiscoveryCandidateID("direct", u.String(), ""),
		Name:          buildPackageDisplayName(fileName, ""),
		FileName:      fileName,
		Platform:      candPlat,
		Arch:          arch,
		Version:       version,
		SizeBytes:     sizeBytes,
		DownloadURL:   u.String(),
		SourcePageURL: sourcePage,
		SourceKind:    DiscoverySourceDirectURL,
		SourceLabel:   "Direct URL",
		Host:          u.Hostname(),
		TrustTier:     trustTierForURL(u),
		Description:   fmt.Sprintf("Direct package link on %s", u.Hostname()),
		Score:         score,
	}
}

// --- Provider 3: GitHub Releases API ----------------------------------------

type ghSearchReposResponse struct {
	Items []ghRepoSummary `json:"items"`
}

type ghRepoSummary struct {
	FullName        string `json:"full_name"`
	Name            string `json:"name"`
	Description     string `json:"description"`
	HTMLURL         string `json:"html_url"`
	StargazersCount int    `json:"stargazers_count"`
}

type ghReleaseResponse struct {
	TagName string           `json:"tag_name"`
	Name    string           `json:"name"`
	HTMLURL string           `json:"html_url"`
	Assets  []ghReleaseAsset `json:"assets"`
}

type ghReleaseAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Digest             string `json:"digest"`
	ContentType        string `json:"content_type"`
}

func discoverFromGitHubReleases(
	ctx context.Context,
	client *http.Client,
	apiBase string,
	token string,
	searchTerm string,
	directRepos []string,
	targets []string,
	reqPlatform string,
	allowLoopback bool,
) ([]PackageSourceCandidate, []string) {
	var (
		warnings []string
		repos    []ghRepoSummary
		seenRepo = make(map[string]struct{})
	)

	addRepo := func(r ghRepoSummary) {
		key := strings.ToLower(strings.TrimSpace(r.FullName))
		if key == "" {
			return
		}
		if _, dup := seenRepo[key]; dup {
			return
		}
		seenRepo[key] = struct{}{}
		repos = append(repos, r)
	}

	for _, fullName := range directRepos {
		parts := strings.SplitN(fullName, "/", 2)
		name := fullName
		if len(parts) == 2 {
			name = parts[1]
		}
		addRepo(ghRepoSummary{
			FullName: fullName,
			Name:     name,
			HTMLURL:  "https://github.com/" + fullName,
		})
	}

	if searchTerm != "" && len(repos) < maxDiscoveryGitHubRepos {
		searchURL := fmt.Sprintf("%s/search/repositories?q=%s&sort=stars&per_page=%d",
			apiBase, url.QueryEscape(searchTerm), maxDiscoveryGitHubRepos)
		if _, err := ValidateDownloadURL(searchURL, allowLoopback); err != nil {
			warnings = append(warnings, fmt.Sprintf("GitHub API URL rejected: %v", err))
		} else {
			status, body, rateLimited, err := doGitHubGET(ctx, client, searchURL, token)
			if err != nil {
				warnings = append(warnings, friendlyDiscoveryNetErr("GitHub Releases", err))
			} else if rateLimited {
				warnings = append(warnings, "GitHub API rate limit reached; set GITHUB_TOKEN or settings.github_token to increase quota")
			} else if status >= 200 && status < 300 {
				var parsed ghSearchReposResponse
				if jerr := json.Unmarshal(body, &parsed); jerr != nil {
					warnings = append(warnings, fmt.Sprintf("GitHub search decode failed: %v", jerr))
				} else {
					for _, item := range parsed.Items {
						if len(repos) >= maxDiscoveryGitHubRepos {
							break
						}
						addRepo(item)
					}
				}
			} else {
				warnings = append(warnings, fmt.Sprintf("GitHub search returned HTTP %d", status))
			}
		}
	}

	if len(repos) == 0 {
		return nil, warnings
	}

	qTokens := collectMatchTokens(searchTerm, targets)
	var (
		mu          sync.Mutex
		wg          sync.WaitGroup
		candidates  []PackageSourceCandidate
		rateWarned  bool
		firstNetErr error
	)

	for _, repo := range repos {
		repo := repo
		wg.Add(1)
		go func() {
			defer wg.Done()
			relURL := fmt.Sprintf("%s/repos/%s/releases/latest", apiBase, repo.FullName)
			if _, err := ValidateDownloadURL(relURL, allowLoopback); err != nil {
				return
			}
			status, body, rateLimited, err := doGitHubGET(ctx, client, relURL, token)
			if err != nil {
				mu.Lock()
				if firstNetErr == nil {
					firstNetErr = err
				}
				mu.Unlock()
				return
			}
			if rateLimited {
				mu.Lock()
				if !rateWarned {
					rateWarned = true
					warnings = append(warnings, "GitHub API rate limit reached while fetching latest releases")
				}
				mu.Unlock()
				return
			}
			if status == http.StatusNotFound || status < 200 || status >= 300 {
				return
			}
			var rel ghReleaseResponse
			if jerr := json.Unmarshal(body, &rel); jerr != nil {
				return
			}

			version := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(rel.TagName), "v"), "V"))
			if version == "" {
				version = strings.TrimSpace(rel.TagName)
			}

			repoScoreBonus := scoreGitHubRepoMatch(repo, searchTerm, targets, qTokens)
			localCands := make([]PackageSourceCandidate, 0, len(rel.Assets))

			for _, asset := range rel.Assets {
				assetURL, uerr := ValidateDownloadURL(asset.BrowserDownloadURL, allowLoopback)
				if uerr != nil {
					continue
				}
				assetPlat, isPkg := classifyGitHubAsset(asset.Name, reqPlatform)
				if !isPkg {
					continue
				}
				if reqPlatform != "" && !discoveryPlatformMatches(reqPlatform, assetPlat) {
					continue
				}

				arch := inferArchFromText(asset.Name)
				sha := parseGitHubDigestSHA256(asset.Digest)

				score := 65 + repoScoreBonus
				if reqPlatform != "" && discoveryPlatformMatches(reqPlatform, assetPlat) {
					score += 6
				}
				if hasAnyTokenInText(qTokens, asset.Name) {
					score += 4
				}
				if arch == "arm64" || arch == "x64" || arch == "universal" {
					score += 2
				}
				if score > 94 {
					score = 94
				}

				desc := repo.FullName
				if repo.StargazersCount > 0 {
					desc = fmt.Sprintf("%s (%d stars)", repo.FullName, repo.StargazersCount)
				}
				if d := strings.TrimSpace(repo.Description); d != "" {
					desc += " - " + truncateRunes(d, 90)
				}

				sourcePage := strings.TrimSpace(rel.HTMLURL)
				if sourcePage == "" {
					sourcePage = repo.HTMLURL
				}

				localCands = append(localCands, PackageSourceCandidate{
					ID:            makeDiscoveryCandidateID("gh", repo.FullName, asset.Name),
					Name:          firstNonEmptyStr(strings.TrimSpace(repo.Name), repo.FullName),
					FileName:      strings.TrimSpace(asset.Name),
					Platform:      assetPlat,
					Arch:          arch,
					Version:       version,
					SizeBytes:     asset.Size,
					DownloadURL:   assetURL.String(),
					SourcePageURL: sourcePage,
					SourceKind:    DiscoverySourceGitHubRelease,
					SourceLabel:   "GitHub Releases",
					Host:          assetURL.Hostname(),
					TrustTier:     DiscoveryTrustOfficialRepo,
					SHA256:        sha,
					Description:   desc,
					Score:         score,
				})
			}

			if len(localCands) > 0 {
				mu.Lock()
				candidates = append(candidates, localCands...)
				mu.Unlock()
			}
		}()
	}

	wg.Wait()
	if len(candidates) == 0 && firstNetErr != nil && len(warnings) == 0 {
		warnings = append(warnings, friendlyDiscoveryNetErr("GitHub Releases", firstNetErr))
	}
	return candidates, warnings
}

func doGitHubGET(ctx context.Context, client *http.Client, targetURL, token string) (status int, body []byte, rateLimited bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, nil, false, err
	}
	req.Header.Set("User-Agent", discoveryUserAgent)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusTooManyRequests ||
		(resp.StatusCode == http.StatusForbidden && strings.TrimSpace(resp.Header.Get("X-RateLimit-Remaining")) == "0") {
		return resp.StatusCode, nil, true, nil
	}

	data, truncated, rerr := readDiscoveryBodyCapped(resp.Body, maxDiscoveryResponseBytes)
	if rerr != nil {
		return resp.StatusCode, nil, false, rerr
	}
	if truncated {
		return resp.StatusCode, nil, false, errors.New("GitHub API response exceeded 2 MiB cap")
	}
	if resp.StatusCode == http.StatusForbidden && strings.Contains(strings.ToLower(string(data)), "rate limit") {
		return resp.StatusCode, nil, true, nil
	}
	return resp.StatusCode, data, false, nil
}

func scoreGitHubRepoMatch(repo ghRepoSummary, searchTerm string, targets []string, qTokens []string) int {
	score := 0
	lowFull := strings.ToLower(repo.FullName)
	lowName := strings.ToLower(repo.Name)
	lowSearch := strings.ToLower(strings.TrimSpace(searchTerm))

	if lowSearch != "" && (lowName == lowSearch || lowFull == lowSearch) {
		score += 18
	} else {
		matchedTarget := false
		for _, t := range targets {
			lt := strings.ToLower(strings.TrimSpace(t))
			if lt != "" && (lowName == lt || lowFull == lt) {
				score += 18
				matchedTarget = true
				break
			}
		}
		if !matchedTarget && hasAnyTokenInText(qTokens, lowFull+" "+strings.ToLower(repo.Description)) {
			score += 10
		}
	}

	if repo.StargazersCount > 0 {
		starBonus := int(math.Log10(float64(repo.StargazersCount+1)) * 2.5)
		if starBonus > 10 {
			starBonus = 10
		}
		score += starBonus
	}
	return score
}

func parseGitHubDigestSHA256(digest string) string {
	d := strings.TrimSpace(digest)
	if d == "" {
		return ""
	}
	low := strings.ToLower(d)
	if strings.HasPrefix(low, "sha256:") {
		cand := strings.TrimSpace(low[len("sha256:"):])
		if validated, err := validateExpectedSHA256(cand); err == nil {
			return validated
		}
	}
	return ""
}

// --- Provider 4: F-Droid Open-Source Index ----------------------------------

type fdroidPackageAPIResponse struct {
	PackageName          string `json:"packageName"`
	SuggestedVersionCode int64  `json:"suggestedVersionCode"`
	Packages             []struct {
		VersionName string `json:"versionName"`
		VersionCode int64  `json:"versionCode"`
	} `json:"packages"`
}

type fdroidSearchAPIResponse struct {
	Apps []struct {
		Name    string `json:"name"`
		Summary string `json:"summary"`
		URL     string `json:"url"`
		Icon    string `json:"icon"`
	} `json:"apps"`
}

func discoverFromFDroid(
	ctx context.Context,
	client *http.Client,
	apiBase string,
	searchBase string,
	mirrorBase string,
	searchTerm string,
	directPkgIDs []string,
	targets []string,
	isCommercialApp bool,
	allowLoopback bool,
) ([]PackageSourceCandidate, []string) {
	type fdroidMeta struct {
		pkgID       string
		displayName string
		summary     string
		directHit   bool
	}

	var (
		warnings  []string
		queue     []fdroidMeta
		seenPkgID = make(map[string]struct{})
	)

	enqueue := func(m fdroidMeta) {
		key := strings.ToLower(strings.TrimSpace(m.pkgID))
		if key == "" || !IsValidAndroidPackageName(m.pkgID) {
			return
		}
		if _, dup := seenPkgID[key]; dup {
			return
		}
		seenPkgID[key] = struct{}{}
		queue = append(queue, m)
	}

	for _, pkgID := range directPkgIDs {
		enqueue(fdroidMeta{pkgID: pkgID, directHit: true})
	}

	effectiveAPIBase := apiBase
	cleanMirrorBase := strings.TrimRight(strings.TrimSpace(mirrorBase), "/")

	if searchTerm != "" {
		searchBases := []string{searchBase}
		if cleanMirrorBase != "" && cleanMirrorBase != searchBase {
			searchBases = append(searchBases, cleanMirrorBase)
		}

		var (
			searchOK       bool
			searchStatus   int
			searchBody     []byte
			lastSearchErr  error
			usedMirrorBase bool
		)
		for idx, base := range searchBases {
			searchURL := fmt.Sprintf("%s/api/search_apps?q=%s", base, url.QueryEscape(searchTerm))
			if _, err := ValidateDownloadURL(searchURL, allowLoopback); err != nil {
				if idx == 0 {
					warnings = append(warnings, fmt.Sprintf("F-Droid search URL rejected: %v", err))
				}
				continue
			}
			status, body, err := doJSONGET(ctx, client, searchURL)
			if err != nil {
				lastSearchErr = err
				// For known closed-source commercial apps, avoid wasting time retrying
				// F-Droid mirrors after a primary network failure.
				if isCommercialApp && !isSSRFBlockError(err) {
					break
				}
				continue
			}
			searchOK = true
			searchStatus = status
			searchBody = body
			if idx > 0 {
				usedMirrorBase = true
			}
			break
		}

		if usedMirrorBase && cleanMirrorBase != "" {
			effectiveAPIBase = cleanMirrorBase
		}

		if !searchOK {
			if lastSearchErr != nil {
				if isCommercialApp && !isSSRFBlockError(lastSearchErr) {
					warnings = append(warnings, commercialAppFDroidNote)
				} else {
					warnings = append(warnings, friendlyDiscoveryNetErr("F-Droid", lastSearchErr))
				}
			}
		} else if searchStatus >= 200 && searchStatus < 300 {
			var parsed fdroidSearchAPIResponse
			if jerr := json.Unmarshal(searchBody, &parsed); jerr != nil {
				warnings = append(warnings, "F-Droid search returned an unreadable response")
			} else {
				limit := len(parsed.Apps)
				if limit > maxDiscoveryFDroidSearchApps {
					limit = maxDiscoveryFDroidSearchApps
				}
				for i := 0; i < limit; i++ {
					app := parsed.Apps[i]
					pkgID := extractFDroidPackageFromURL(app.URL)
					if pkgID == "" {
						continue
					}
					enqueue(fdroidMeta{
						pkgID:       pkgID,
						displayName: strings.TrimSpace(app.Name),
						summary:     strings.TrimSpace(app.Summary),
						directHit:   false,
					})
				}
				if len(queue) == 0 && isCommercialApp {
					warnings = append(warnings, commercialAppFDroidNote)
				}
			}
		} else if searchStatus != http.StatusNotFound {
			if isCommercialApp {
				warnings = append(warnings, commercialAppFDroidNote)
			} else {
				warnings = append(warnings, fmt.Sprintf("F-Droid search returned HTTP %d", searchStatus))
			}
		} else if len(queue) == 0 && isCommercialApp {
			warnings = append(warnings, commercialAppFDroidNote)
		}
	}

	if len(queue) == 0 {
		return nil, warnings
	}

	qTokens := collectMatchTokens(searchTerm, targets)
	var (
		mu          sync.Mutex
		wg          sync.WaitGroup
		candidates  []PackageSourceCandidate
		firstPkgErr error
	)

	apiBases := []string{effectiveAPIBase}
	if cleanMirrorBase != "" && cleanMirrorBase != effectiveAPIBase {
		apiBases = append(apiBases, cleanMirrorBase)
	}

	for _, item := range queue {
		item := item
		wg.Add(1)
		go func() {
			defer wg.Done()
			var (
				status      int
				body        []byte
				err         error
				resolvedAPI string
			)
			for _, base := range apiBases {
				pkgURL := fmt.Sprintf("%s/api/v1/packages/%s", base, url.PathEscape(item.pkgID))
				if _, uerr := ValidateDownloadURL(pkgURL, allowLoopback); uerr != nil {
					continue
				}
				status, body, err = doJSONGET(ctx, client, pkgURL)
				if err == nil && status >= 200 && status < 300 {
					resolvedAPI = base
					break
				}
				if err != nil {
					mu.Lock()
					if firstPkgErr == nil {
						firstPkgErr = err
					}
					mu.Unlock()
				}
			}
			if resolvedAPI == "" {
				return
			}
			var info fdroidPackageAPIResponse
			if jerr := json.Unmarshal(body, &info); jerr != nil {
				return
			}
			pkgName := strings.TrimSpace(info.PackageName)
			if pkgName == "" {
				pkgName = item.pkgID
			}
			if !IsValidAndroidPackageName(pkgName) {
				return
			}
			verCode := info.SuggestedVersionCode
			verName := ""
			for _, p := range info.Packages {
				if verCode > 0 && p.VersionCode == verCode {
					verName = strings.TrimSpace(p.VersionName)
					break
				}
			}
			if verCode <= 0 && len(info.Packages) > 0 {
				verCode = info.Packages[0].VersionCode
				verName = strings.TrimSpace(info.Packages[0].VersionName)
			}
			if verCode <= 0 {
				return
			}
			if verName == "" {
				verName = strconv.FormatInt(verCode, 10)
			}

			fileName := fmt.Sprintf("%s_%d.apk", pkgName, verCode)
			rawDownloadURL := fmt.Sprintf("%s/repo/%s", resolvedAPI, fileName)
			dlURL, uerr := ValidateDownloadURL(rawDownloadURL, allowLoopback)
			if uerr != nil {
				return
			}

			score := 80
			if item.directHit {
				score = 92
			} else if hasAnyTokenInText(qTokens, pkgName+" "+item.displayName) {
				score = 86
			}
			if strings.EqualFold(item.displayName, searchTerm) {
				score = 90
			}

			name := firstNonEmptyStr(item.displayName, displayNameForKnownPackage(pkgName), pkgName)
			desc := item.summary
			if desc == "" {
				desc = fmt.Sprintf("F-Droid official open-source APK (%s)", pkgName)
			}

			mu.Lock()
			candidates = append(candidates, PackageSourceCandidate{
				ID:            makeDiscoveryCandidateID("fdroid", pkgName, strconv.FormatInt(verCode, 10)),
				Name:          name,
				FileName:      fileName,
				PackageName:   pkgName,
				Platform:      "android",
				Version:       verName,
				DownloadURL:   dlURL.String(),
				SourcePageURL: fmt.Sprintf("%s/packages/%s/", resolvedAPI, pkgName),
				SourceKind:    DiscoverySourceFDroid,
				SourceLabel:   "F-Droid",
				Host:          dlURL.Hostname(),
				TrustTier:     DiscoveryTrustOfficialRepo,
				Description:   truncateRunes(desc, 120),
				Score:         score,
			})
			mu.Unlock()
		}()
	}

	wg.Wait()
	if len(candidates) == 0 && firstPkgErr != nil && len(warnings) == 0 {
		if isCommercialApp && !isSSRFBlockError(firstPkgErr) {
			warnings = append(warnings, commercialAppFDroidNote)
		} else {
			warnings = append(warnings, friendlyDiscoveryNetErr("F-Droid", firstPkgErr))
		}
	}
	return candidates, warnings
}

func doJSONGET(ctx context.Context, client *http.Client, targetURL string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", discoveryUserAgent)
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	data, truncated, rerr := readDiscoveryBodyCapped(resp.Body, maxDiscoveryResponseBytes)
	if rerr != nil {
		return resp.StatusCode, nil, rerr
	}
	if truncated {
		return resp.StatusCode, nil, errors.New("API response exceeded 2 MiB cap")
	}
	return resp.StatusCode, data, nil
}

func extractFDroidPackageFromURL(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	for i := 0; i < len(parts)-1; i++ {
		if strings.EqualFold(parts[i], "packages") {
			cand := strings.TrimSpace(parts[i+1])
			if IsValidAndroidPackageName(cand) {
				return cand
			}
		}
	}
	if len(parts) > 0 {
		last := strings.TrimSpace(parts[len(parts)-1])
		if IsValidAndroidPackageName(last) {
			return last
		}
	}
	return ""
}

// --- Platform, Extension, Arch, Version & Ranking Helpers -------------------

func normalizeDiscoveryPlatform(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "android", "apk":
		return "android"
	case "windows", "win", "win32", "win64":
		return "windows"
	case "macos", "mac", "darwin", "osx":
		return "macos"
	case "ios", "ipa":
		return "ios"
	case "desktop", "electron", "native", "linux":
		return "desktop"
	case "miniapp", "mini-app", "miniprogram", "wxapkg":
		return "miniapp"
	default:
		return ""
	}
}

func discoveryPlatformMatches(requested, candidate string) bool {
	if requested == "" || candidate == "" {
		return true
	}
	if requested == candidate {
		return true
	}
	if requested == "desktop" && (candidate == "windows" || candidate == "macos" || candidate == "desktop") {
		return true
	}
	if (requested == "windows" || requested == "macos") && candidate == "desktop" {
		return true
	}
	return false
}

func detectDirectBinaryURL(u *url.URL) (string, bool) {
	if u == nil {
		return "", false
	}
	return detectBinaryExtension(u.Path)
}

func detectBinaryExtension(nameOrPath string) (string, bool) {
	base := strings.ToLower(path.Base(strings.TrimSpace(nameOrPath)))
	if base == "" || base == "." || base == "/" {
		return "", false
	}
	ext := strings.ToLower(path.Ext(base))
	if plat, ok := discoveryDirectBinaryExts[ext]; ok {
		return plat, true
	}
	return "", false
}

func classifyCandidatePackageLink(u *url.URL, anchorCtx string) (string, bool) {
	if u == nil {
		return "", false
	}
	base := strings.ToLower(path.Base(strings.TrimSpace(u.Path)))
	if base == "" || base == "." || base == "/" {
		return "", false
	}
	ext := strings.ToLower(path.Ext(base))
	if _, ignored := discoveryIgnoredExts[ext]; ignored {
		return "", false
	}
	if plat, ok := discoveryDirectBinaryExts[ext]; ok {
		return plat, true
	}
	if isArchiveFileName(base) {
		if looksLikeSourceArchive(base) {
			return "", false
		}
		if plat := inferPlatformFromHintText(base + " " + anchorCtx); plat != "" {
			return plat, true
		}
	}
	return "", false
}

func classifyGitHubAsset(assetName, reqPlatform string) (string, bool) {
	low := strings.ToLower(strings.TrimSpace(assetName))
	if low == "" {
		return "", false
	}
	ext := strings.ToLower(path.Ext(low))
	if _, ignored := discoveryIgnoredExts[ext]; ignored {
		return "", false
	}
	if plat, ok := discoveryDirectBinaryExts[ext]; ok {
		return plat, true
	}
	if isArchiveFileName(low) {
		if looksLikeSourceArchive(low) {
			return "", false
		}
		if plat := inferPlatformFromHintText(low); plat != "" {
			return plat, true
		}
		// Only accept untagged .zip archives when desktop/windows/macos was explicitly requested.
		if reqPlatform == "windows" || reqPlatform == "macos" || reqPlatform == "desktop" {
			return reqPlatform, true
		}
	}
	return "", false
}

func isArchiveFileName(low string) bool {
	return strings.HasSuffix(low, ".zip") ||
		strings.HasSuffix(low, ".tar.gz") ||
		strings.HasSuffix(low, ".tgz") ||
		strings.HasSuffix(low, ".tar.xz") ||
		strings.HasSuffix(low, ".7z")
}

func looksLikeSourceArchive(low string) bool {
	for _, marker := range []string{"source", "-src.", "_src.", "symbols", "debuginfo", "dsym", "javadoc", "docs"} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

func inferPlatformFromHintText(text string) string {
	low := strings.ToLower(text)
	switch {
	case strings.Contains(low, "android") || strings.Contains(low, ".apk") || strings.Contains(low, "apk"):
		return "android"
	case strings.Contains(low, "ios") || strings.Contains(low, "iphone") || strings.Contains(low, "ipad") || strings.Contains(low, ".ipa"):
		return "ios"
	case strings.Contains(low, "windows") || strings.Contains(low, "win64") || strings.Contains(low, "win32") ||
		strings.Contains(low, "-win-") || strings.Contains(low, "_win_") || strings.Contains(low, "-win.") || strings.Contains(low, "_win."):
		return "windows"
	case strings.Contains(low, "macos") || strings.Contains(low, "darwin") || strings.Contains(low, "osx") ||
		strings.Contains(low, "-mac-") || strings.Contains(low, "_mac_") || strings.Contains(low, "-mac.") || strings.Contains(low, "_mac.") ||
		strings.Contains(low, "apple silicon"):
		return "macos"
	case strings.Contains(low, "linux") || strings.Contains(low, "desktop") || strings.Contains(low, "electron") || strings.Contains(low, "portable"):
		return "desktop"
	case strings.Contains(low, "wxapkg") || strings.Contains(low, "miniapp"):
		return "miniapp"
	default:
		return ""
	}
}

func inferArchFromText(text string) string {
	switch {
	case discoveryArchUnivRe.MatchString(text):
		return "universal"
	case discoveryArchArm64Re.MatchString(text):
		return "arm64"
	case discoveryArchArm32Re.MatchString(text):
		return "armeabi-v7a"
	case discoveryArchX64Re.MatchString(text):
		return "x64"
	case discoveryArchX86Re.MatchString(text):
		return "x86"
	default:
		return ""
	}
}

func inferVersionFromText(text string) string {
	cleaned := discoveryArchArm64Re.ReplaceAllString(text, " ")
	cleaned = discoveryArchArm32Re.ReplaceAllString(cleaned, " ")
	cleaned = discoveryArchX64Re.ReplaceAllString(cleaned, " ")
	cleaned = discoveryArchX86Re.ReplaceAllString(cleaned, " ")
	m := discoverySemverRe.FindStringSubmatch(cleaned)
	if len(m) >= 2 {
		return strings.Trim(m[1], "._-")
	}
	return ""
}

func buildPackageDisplayName(fileName, anchorCtx string) string {
	ctx := strings.TrimSpace(anchorCtx)
	if ctx != "" && utf8.RuneCountInString(ctx) <= 64 {
		low := strings.ToLower(ctx)
		if low != "download" && low != "click here" && low != "下载" && low != "立即下载" && low != "点击下载" {
			return ctx
		}
	}
	base := strings.TrimSpace(fileName)
	if base == "" {
		return "Package"
	}
	return base
}

func trustTierForURL(u *url.URL) string {
	if u == nil {
		return DiscoveryTrustUnverified
	}
	host := strings.ToLower(u.Hostname())
	if isOfficialRepoHost(host) {
		return DiscoveryTrustOfficialRepo
	}
	if strings.EqualFold(u.Scheme, "https") {
		return DiscoveryTrustVerifiedPage
	}
	return DiscoveryTrustUnverified
}

func trustTierForLandingLink(pageURL, linkURL *url.URL) string {
	if linkURL == nil {
		return DiscoveryTrustUnverified
	}
	if isOfficialRepoHost(strings.ToLower(linkURL.Hostname())) {
		return DiscoveryTrustOfficialRepo
	}
	if strings.EqualFold(linkURL.Scheme, "https") {
		if pageURL != nil && sameRegistrableDomain(pageURL.Hostname(), linkURL.Hostname()) {
			return DiscoveryTrustVerifiedPage
		}
		if pageURL != nil && strings.EqualFold(pageURL.Scheme, "https") {
			return DiscoveryTrustVerifiedPage
		}
	}
	return DiscoveryTrustUnverified
}

func isOfficialRepoHost(host string) bool {
	return host == "github.com" ||
		strings.HasSuffix(host, ".githubusercontent.com") ||
		host == "f-droid.org" ||
		strings.HasSuffix(host, ".f-droid.org")
}

func sameRegistrableDomain(h1, h2 string) bool {
	a := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h1), "."))
	b := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h2), "."))
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	if len(pa) >= 2 && len(pb) >= 2 {
		return pa[len(pa)-1] == pb[len(pb)-1] && pa[len(pa)-2] == pb[len(pb)-2]
	}
	return false
}

func deduplicateAndRankCandidates(raw []PackageSourceCandidate, maxCount int) []PackageSourceCandidate {
	if len(raw) == 0 {
		return []PackageSourceCandidate{}
	}
	byKey := make(map[string]PackageSourceCandidate, len(raw))
	for _, c := range raw {
		key := candidateDedupKey(c)
		if key == "" {
			continue
		}
		if existing, exists := byKey[key]; exists {
			winner, loser := existing, c
			if compareCandidatesBetter(c, existing) {
				winner, loser = c, existing
			}
			// Merge rich metadata from loser if winner lacks it.
			if winner.SHA256 == "" && loser.SHA256 != "" {
				winner.SHA256 = loser.SHA256
			}
			if winner.SizeBytes <= 0 && loser.SizeBytes > 0 {
				winner.SizeBytes = loser.SizeBytes
			}
			if winner.Version == "" && loser.Version != "" {
				winner.Version = loser.Version
			}
			if winner.Arch == "" && loser.Arch != "" {
				winner.Arch = loser.Arch
			}
			if winner.PackageName == "" && loser.PackageName != "" {
				winner.PackageName = loser.PackageName
			}
			byKey[key] = winner
		} else {
			byKey[key] = c
		}
	}

	out := make([]PackageSourceCandidate, 0, len(byKey))
	for _, c := range byKey {
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return compareCandidatesBetter(out[i], out[j])
	})
	if maxCount > 0 && len(out) > maxCount {
		out = out[:maxCount]
	}
	return out
}

func candidateDedupKey(c PackageSourceCandidate) string {
	if c.SourceKind == DiscoverySourceADBDevice {
		if c.PackageName == "" {
			return ""
		}
		return "adb:" + strings.ToLower(strings.TrimSpace(c.DeviceSerial)) + ":" + strings.ToLower(strings.TrimSpace(c.PackageName))
	}
	dl := strings.TrimSpace(c.DownloadURL)
	if dl == "" {
		return ""
	}
	return "url:" + normalizeDedupURL(dl)
}

func normalizeDedupURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return strings.ToLower(strings.TrimSpace(raw))
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Fragment = ""
	return u.String()
}

func compareCandidatesBetter(a, b PackageSourceCandidate) bool {
	if a.Score != b.Score {
		return a.Score > b.Score
	}
	ta, tb := trustTierRank(a.TrustTier), trustTierRank(b.TrustTier)
	if ta != tb {
		return ta > tb
	}
	if a.DownloadURL != b.DownloadURL {
		return a.DownloadURL < b.DownloadURL
	}
	if a.PackageName != b.PackageName {
		return a.PackageName < b.PackageName
	}
	return a.ID < b.ID
}

func trustTierRank(tier string) int {
	switch tier {
	case DiscoveryTrustDevice:
		return 4
	case DiscoveryTrustOfficialRepo:
		return 3
	case DiscoveryTrustVerifiedPage:
		return 2
	default:
		return 1
	}
}

func orderedSourcesChecked(checked map[string]struct{}) []string {
	order := []string{
		DiscoverySourceADBDevice,
		DiscoverySourceDirectURL,
		DiscoverySourceLandingPage,
		DiscoverySourceGitHubRelease,
		DiscoverySourceFDroid,
	}
	out := make([]string, 0, len(checked))
	for _, s := range order {
		if _, ok := checked[s]; ok {
			out = append(out, s)
		}
	}
	return out
}

// --- Input & Token Utilities ------------------------------------------------

func collectDiscoveryInputURLs(pageURL, query string) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(raw string) {
		clean := strings.TrimRight(strings.TrimSpace(raw), ".,;:!?)]}>\"'")
		if clean == "" {
			return
		}
		if _, dup := seen[clean]; dup {
			return
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	if pageURL != "" {
		add(pageURL)
	}
	for _, u := range discoveryURLRe.FindAllString(query, 2) {
		add(u)
	}
	return out
}

func stripDiscoveryURLs(s string) string {
	return strings.TrimSpace(discoveryURLRe.ReplaceAllString(s, " "))
}

func deriveDiscoverySearchTerm(query string, targets []string) string {
	for _, t := range targets {
		cleaned := strings.TrimSpace(stripDiscoveryURLs(t))
		if cleaned != "" {
			return cleaned
		}
	}
	cleaned := strings.TrimSpace(stripDiscoveryURLs(query))
	if cleaned == "" {
		return ""
	}
	return truncateRunes(cleaned, 80)
}

func extractGitHubOwnerRepos(query, pageURL string, targets []string) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(owner, repo string) {
		owner = strings.TrimSpace(owner)
		repo = strings.TrimSuffix(strings.TrimSpace(repo), ".git")
		if owner == "" || repo == "" || strings.EqualFold(owner, "orgs") || strings.EqualFold(owner, "topics") || strings.EqualFold(owner, "search") {
			return
		}
		full := owner + "/" + repo
		key := strings.ToLower(full)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, full)
	}

	inspectURL := func(raw string) {
		if m := discoveryGitHubURLRe.FindStringSubmatch(strings.TrimSpace(raw)); len(m) >= 3 {
			add(m[1], m[2])
		}
	}
	inspectURL(pageURL)
	for _, u := range discoveryURLRe.FindAllString(query, 2) {
		inspectURL(u)
	}

	checkSlug := func(s string) {
		if m := discoveryGitHubRepoRe.FindStringSubmatch(strings.TrimSpace(s)); len(m) >= 3 {
			if _, isBin := detectBinaryExtension(m[2]); isBin {
				return
			}
			add(m[1], m[2])
		}
	}
	checkSlug(query)
	for _, t := range targets {
		checkSlug(t)
	}
	return out
}

func extractReverseDNSPackages(query string, targets []string) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(s string) {
		for _, pid := range discoveryPkgIDRe.FindAllString(s, -1) {
			low := strings.ToLower(pid)
			if _, dup := seen[low]; dup {
				continue
			}
			seen[low] = struct{}{}
			out = append(out, pid)
		}
	}
	for _, t := range targets {
		add(t)
	}
	add(stripDiscoveryURLs(query))
	return out
}

func collectMatchTokens(searchTerm string, targets []string) []string {
	seen := make(map[string]struct{})
	var out []string
	addFrom := func(s string) {
		for _, tok := range tokenizeDiscoveryText(strings.ToLower(s)) {
			if isDiscoveryGenericToken(tok) {
				continue
			}
			if !discoveryContainsHan(tok) && len(tok) < 3 {
				continue
			}
			if _, dup := seen[tok]; dup {
				continue
			}
			seen[tok] = struct{}{}
			out = append(out, tok)
		}
	}
	for _, t := range targets {
		addFrom(t)
	}
	addFrom(searchTerm)
	return out
}

func hasAnyTokenInText(tokens []string, text string) bool {
	if len(tokens) == 0 || text == "" {
		return false
	}
	low := strings.ToLower(text)
	for _, tok := range tokens {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

func matchDiscoveryAliasInLowerText(lowText, alias string) bool {
	if alias == "" || lowText == "" {
		return false
	}
	if discoveryContainsHan(alias) {
		idx := strings.Index(lowText, alias)
		if idx < 0 {
			return false
		}
		firstRune, _ := utf8.DecodeRuneInString(alias)
		if isDiscoveryASCIIAlphaNum(firstRune) && idx > 0 {
			prevRune, _ := utf8.DecodeLastRuneInString(lowText[:idx])
			if isDiscoveryASCIIAlphaNum(prevRune) {
				return false
			}
		}
		return true
	}

	if len(alias) >= 6 && !strings.ContainsAny(alias, " .") {
		return strings.Contains(lowText, alias)
	}

	offset := 0
	for offset < len(lowText) {
		idx := strings.Index(lowText[offset:], alias)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(alias)
		offset = start + 1

		leftOK := start == 0 || !isDiscoveryASCIIAlphaNumByte(lowText[start-1])
		rightOK := end == len(lowText) || !isDiscoveryASCIIAlphaNumByte(lowText[end])
		if leftOK && rightOK {
			if alias == "qq" && hasQQCompoundProductSuffix(lowText[end:]) {
				continue
			}
			return true
		}
	}
	return false
}

func hasQQCompoundProductSuffix(tail string) bool {
	for _, suf := range []string{"音乐", "浏览器", "邮箱", "空间", "阅读", "安全", "同步", "输入法"} {
		if strings.HasPrefix(tail, suf) {
			return true
		}
	}
	return false
}

func tokenizeDiscoveryText(s string) []string {
	var tokens []string
	seen := make(map[string]struct{})
	add := func(t string) {
		t = strings.TrimSpace(t)
		if t == "" {
			return
		}
		if _, dup := seen[t]; dup {
			return
		}
		seen[t] = struct{}{}
		tokens = append(tokens, t)
	}

	var cur strings.Builder
	curKind := 0
	flush := func() {
		if cur.Len() > 0 {
			add(cur.String())
			cur.Reset()
		}
		curKind = 0
	}
	for _, r := range s {
		switch {
		case unicode.Is(unicode.Han, r):
			if curKind != 2 {
				flush()
				curKind = 2
			}
			cur.WriteRune(r)
		case isDiscoveryASCIIAlphaNum(r):
			if curKind != 1 {
				flush()
				curKind = 1
			}
			cur.WriteRune(unicode.ToLower(r))
		default:
			flush()
		}
	}
	flush()
	return tokens
}

func isDiscoveryGenericToken(tok string) bool {
	_, ok := discoveryGenericTokens[strings.ToLower(strings.TrimSpace(tok))]
	return ok
}

func isSubstantialDiscoveryToken(tok string) bool {
	if discoveryContainsHan(tok) {
		return utf8.RuneCountInString(tok) >= 2
	}
	return len(tok) >= 4
}

func discoveryContainsHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func isDiscoveryASCIIAlphaNum(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

func isDiscoveryASCIIAlphaNumByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isDiscoveryAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func makeDiscoveryCandidateID(prefix, primary, secondary string) string {
	sum := sha256.Sum256([]byte(prefix + "\x00" + primary + "\x00" + secondary))
	return prefix + "-" + hex.EncodeToString(sum[:6])
}

func collapseWhitespace(s string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
}

func truncateRunes(s string, maxRunes int) string {
	trimmed := strings.TrimSpace(s)
	if maxRunes <= 0 || utf8.RuneCountInString(trimmed) <= maxRunes {
		return trimmed
	}
	count := 0
	for i := range trimmed {
		if count == maxRunes {
			return strings.TrimSpace(trimmed[:i]) + "..."
		}
		count++
	}
	return trimmed
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func dedupeStringsPreserveOrder(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}
