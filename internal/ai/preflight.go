package ai

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Canonical pre-flight check statuses.
const (
	PreflightStatusReady              = "ready"
	PreflightStatusNeedsClarification = "needs_clarification"
)

// Canonical pre-flight issue codes.
const (
	PreflightIssueTargetMissingOnDisk = "target_missing_on_disk"
	PreflightIssueTargetMismatch      = "target_mismatch"
	PreflightIssueAcquireNewPackage   = "acquire_new_package"
	PreflightIssuePlatformMismatch    = "platform_mismatch"
	PreflightIssueNoTargetBound       = "no_target_bound"
)

// Canonical pre-flight issue severities.
const (
	PreflightSeverityError   = "error"
	PreflightSeverityWarning = "warning"
)

// Canonical pre-flight intent kinds.
const (
	PreflightIntentAcquireAndAnalyze = "acquire_and_analyze"
	PreflightIntentAnalyzeExisting   = "analyze_existing"
	PreflightIntentResearchOnly      = "research_only"
	PreflightIntentCaptureLive       = "capture_live"
)

// Canonical pre-flight suggested action IDs.
const (
	PreflightActionSelectVaultMatch  = "select_vault_match"
	PreflightActionPullDeviceMatch   = "pull_device_match"
	PreflightActionDownloadPackage   = "download_package"
	PreflightActionPullDevice        = "pull_device"
	PreflightActionPickLocalFile     = "pick_local_file"
	PreflightActionFreshCaseResearch = "fresh_case_research"
	PreflightActionUnbindAndContinue = "unbind_and_continue"
	PreflightActionContinueBound     = "continue_bound"
)

const maxPreflightVaultMatches = 5

// PreflightLaunchRequest captures the operator's goal and currently bound
// target/case metadata before launching an AI Swarm or One-Shot Reverse run.
type PreflightLaunchRequest struct {
	Goal              string `json:"goal"`
	TargetAPK         string `json:"target_apk,omitempty"`
	TargetPath        string `json:"target_path,omitempty"`
	PackageID         string `json:"package_id,omitempty"`
	TargetPlatform    string `json:"target_platform,omitempty"`
	CaseID            string `json:"case_id,omitempty"`
	CaseName          string `json:"case_name,omitempty"`
	CasePackageName   string `json:"case_package_name,omitempty"`
	ExecutionMode     string `json:"execution_mode,omitempty"`
	ContextImageCount int    `json:"context_image_count,omitempty"`
	UnbindStaleTarget bool   `json:"unbind_stale_target,omitempty"`
}

// PreflightVaultItem is a lightweight projection of a Package Vault entry
// passed from wailsgui into EvaluateSwarmPreflight (avoiding cyclic imports).
type PreflightVaultItem struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	FileName     string `json:"file_name"`
	FilePath     string `json:"file_path"`
	PackageName  string `json:"package_name,omitempty"`
	Platform     string `json:"platform,omitempty"`
	Version      string `json:"version,omitempty"`
	FileSize     int64  `json:"file_size"`
	ExistsOnDisk bool   `json:"exists_on_disk"`
}

// PreflightIssue describes a single deterministic alignment or readiness finding.
type PreflightIssue struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
}

// PreflightIntent captures the deterministic intent parsed from the operator's goal.
type PreflightIntent struct {
	Kind                    string   `json:"kind"`
	WantsDownload           bool     `json:"wants_download"`
	WantsNewCase            bool     `json:"wants_new_case"`
	RequestedPlatform       string   `json:"requested_platform"`
	DetectedPlatform        string   `json:"detected_platform,omitempty"`
	RecommendedWorkflowID   string   `json:"recommended_workflow_id,omitempty"`
	RecommendedWorkflowName string   `json:"recommended_workflow_name,omitempty"`
	ExtractedTargets        []string `json:"extracted_targets"`
	DownloadURLs            []string `json:"download_urls"`
}

// PreflightBoundTarget describes the currently bound Case and target artifact.
type PreflightBoundTarget struct {
	CaseID          string `json:"case_id"`
	CaseName        string `json:"case_name"`
	CasePackageName string `json:"case_package_name"`
	PackageID       string `json:"package_id"`
	FilePath        string `json:"file_path"`
	FileName        string `json:"file_name"`
	Platform        string `json:"platform"`
	ExistsOnDisk    bool   `json:"exists_on_disk"`
	FileSize        int64  `json:"file_size"`
}

// PreflightDeviceMatch represents a matching installed application discovered
// on a connected Android device via ADB during pre-flight evaluation.
type PreflightDeviceMatch struct {
	DeviceSerial string `json:"device_serial"`
	DeviceModel  string `json:"device_model,omitempty"`
	PackageName  string `json:"package_name"`
	AppName      string `json:"app_name,omitempty"`
	Score        int    `json:"score"`
}

// PreflightAction describes a recommended or available remediation action.
type PreflightAction struct {
	ID           string `json:"id"`
	LabelKey     string `json:"label_key"`
	Recommended  bool   `json:"recommended"`
	PackageID    string `json:"package_id,omitempty"`
	PackageName  string `json:"package_name,omitempty"`
	DeviceSerial string `json:"device_serial,omitempty"`
	DownloadURL  string `json:"download_url,omitempty"`
	Platform     string `json:"platform,omitempty"`
}

// PreflightCheckResult is the deterministic output returned by EvaluateSwarmPreflight
// and the Wails PreflightSwarmLaunch RPC.
type PreflightCheckResult struct {
	Status            string                 `json:"status"`
	Blocking          bool                   `json:"blocking"`
	Summary           string                 `json:"summary"`
	Intent            PreflightIntent        `json:"intent"`
	BoundTarget       PreflightBoundTarget   `json:"bound_target"`
	Issues            []PreflightIssue       `json:"issues"`
	VaultMatches      []PreflightVaultItem   `json:"vault_matches"`
	DeviceMatches     []PreflightDeviceMatch `json:"device_matches,omitempty"`
	SuggestedActions  []PreflightAction      `json:"suggested_actions"`
	SuggestedCaseName string                 `json:"suggested_case_name"`
}

type preflightAppAlias struct {
	Canonical string
	Aliases   []string
}

// knownAppAliases maps well-known Chinese/English app brands and reverse-DNS
// package identifiers onto canonical slugs for cross-language matching.
var knownAppAliases = []preflightAppAlias{
	{
		Canonical: "netease-cloudmusic",
		Aliases:   []string{"网易云音乐", "网易云", "云音乐", "netease cloudmusic", "netease music", "netease", "cloudmusic", "com.netease.cloudmusic", "netease.cloudmusic", "163music"},
	},
	{
		Canonical: "wechat",
		Aliases:   []string{"微信", "wechat", "weixin", "com.tencent.mm", "tencent.mm"},
	},
	{
		Canonical: "wecom",
		Aliases:   []string{"企业微信", "企微", "wecom", "wework", "com.tencent.wework"},
	},
	{
		Canonical: "qqmusic",
		Aliases:   []string{"qq音乐", "q音", "qqmusic", "com.tencent.qqmusic"},
	},
	{
		Canonical: "qq",
		Aliases:   []string{"手机qq", "腾讯qq", "qq客户端", "qq", "mobileqq", "com.tencent.mobileqq"},
	},
	{
		Canonical: "douyin",
		Aliases:   []string{"抖音", "抖音极速版", "douyin", "aweme", "com.ss.android.ugc.aweme", "com.ss.android.ugc.aweme.lite", "tiktok", "musically"},
	},
	{
		Canonical: "kuaishou",
		Aliases:   []string{"快手", "快手极速版", "kuaishou", "kwai", "gifmaker", "com.smile.gifmaker", "com.kuaishou.nebula"},
	},
	{
		Canonical: "youku",
		Aliases:   []string{"优酷", "优酷视频", "youku", "com.youku.phone"},
	},
	{
		Canonical: "iqiyi",
		Aliases:   []string{"爱奇艺", "奇艺", "iqiyi", "qiyi", "com.qiyi.video"},
	},
	{
		Canonical: "tencent-video",
		Aliases:   []string{"腾讯视频", "qqlive", "com.tencent.qqlive"},
	},
	{
		Canonical: "taobao",
		Aliases:   []string{"淘宝", "手淘", "taobao", "com.taobao.taobao"},
	},
	{
		Canonical: "tmall",
		Aliases:   []string{"天猫", "tmall", "com.tmall.wireless"},
	},
	{
		Canonical: "meituan",
		Aliases:   []string{"美团外卖", "美团", "meituan", "com.sankuai.meituan", "sankuai.meituan"},
	},
	{
		Canonical: "dianping",
		Aliases:   []string{"大众点评", "点评", "dianping", "com.dianping.v1"},
	},
	{
		Canonical: "xiaohongshu",
		Aliases:   []string{"小红书", "红薯", "xiaohongshu", "xhs", "rednote", "com.xingin.xhs", "xingin.xhs"},
	},
	{
		Canonical: "sina-weibo",
		Aliases:   []string{"新浪微博", "微博", "新浪", "weibo", "sina", "com.sina.weibo"},
	},
	{
		Canonical: "bilibili",
		Aliases:   []string{"哔哩哔哩", "b站", "小破站", "bilibili", "bili", "tv.danmaku.bili", "danmaku.bili", "com.bilibili.app.in"},
	},
	{
		Canonical: "jd",
		Aliases:   []string{"京东", "jingdong", "jd", "jd.com", "com.jingdong.app.mall"},
	},
	{
		Canonical: "pinduoduo",
		Aliases:   []string{"拼多多", "拼夕夕", "pinduoduo", "pdd", "com.xunmeng.pinduoduo", "xunmeng.pinduoduo"},
	},
	{
		Canonical: "alipay",
		Aliases:   []string{"支付宝", "zfb", "alipay", "com.eg.android.alipaygphone", "eg.android.alipaygphone"},
	},
	{
		Canonical: "zhihu",
		Aliases:   []string{"知乎", "zhihu", "com.zhihu.android"},
	},
	{
		Canonical: "baidu",
		Aliases:   []string{"百度", "baidu", "com.baidu.searchbox"},
	},
	{
		Canonical: "amap",
		Aliases:   []string{"高德地图", "高德", "amap", "autonavi", "com.autonavi.minimap"},
	},
	{
		Canonical: "kugou",
		Aliases:   []string{"酷狗音乐", "酷狗", "kugou", "com.kugou.android"},
	},
	{
		Canonical: "kuwo",
		Aliases:   []string{"酷我音乐", "酷我", "kuwo", "cn.kuwo.player"},
	},
	{
		Canonical: "ximalaya",
		Aliases:   []string{"喜马拉雅", "喜马", "ximalaya", "com.ximalaya.ting.android"},
	},
	{
		Canonical: "xianyu",
		Aliases:   []string{"闲鱼", "xianyu", "idlefish", "com.taobao.idlefish"},
	},
	{
		Canonical: "dewu",
		Aliases:   []string{"得物", "毒app", "dewu", "poizon", "com.shizhuang.duapp"},
	},
	{
		Canonical: "feishu",
		Aliases:   []string{"飞书", "feishu", "lark", "com.ss.android.lark"},
	},
	{
		Canonical: "dingtalk",
		Aliases:   []string{"钉钉", "dingtalk", "com.alibaba.android.rimet"},
	},
	{
		Canonical: "eleme",
		Aliases:   []string{"饿了么", "eleme", "me.ele"},
	},
	{
		Canonical: "didi",
		Aliases:   []string{"滴滴出行", "滴滴", "didi", "com.sdu.didi.psnger"},
	},
	{
		Canonical: "ctrip",
		Aliases:   []string{"携程", "ctrip", "ctrip.android.view"},
	},
	{
		Canonical: "toutiao",
		Aliases:   []string{"今日头条", "头条", "toutiao", "com.ss.android.article.news"},
	},
	{
		Canonical: "douban",
		Aliases:   []string{"豆瓣", "douban", "com.douban.frodo"},
	},
	{
		Canonical: "quark",
		Aliases:   []string{"夸克", "夸克浏览器", "quark", "com.quark.browser"},
	},
	{
		Canonical: "spotify",
		Aliases:   []string{"spotify", "com.spotify.music"},
	},
	{
		Canonical: "telegram",
		Aliases:   []string{"telegram", "电报", "org.telegram.messenger"},
	},
	{
		Canonical: "instagram",
		Aliases:   []string{"instagram", "com.instagram.android"},
	},
	{
		Canonical: "twitter",
		Aliases:   []string{"twitter", "com.twitter.android"},
	},
	{
		Canonical: "youtube",
		Aliases:   []string{"youtube", "com.google.android.youtube"},
	},
	{
		Canonical: "uncrackable",
		Aliases:   []string{"uncrackable", "uncrackable1", "uncrackable2", "uncrackable3", "owasp.mstg.uncrackable"},
	},
	{
		Canonical: "capsignlab",
		Aliases:   []string{"capsignlab", "capsignlabdemo", "cap sign lab", "com.cap.signlab"},
	},
}

var (
	preflightURLRe = regexp.MustCompile(`https?://[^\s<>'"` + "`" + `\)\]\},;，。！？、）】》」』]+`)

	// Reverse-DNS package IDs such as com.netease.cloudmusic, owasp.mstg.uncrackable2, tv.danmaku.bili.
	preflightPkgIDRe = regexp.MustCompile(`\b(?:com|org|net|cn|io|me|tv|cc|app|owasp|gov|edu|de|jp|kr|uk|fr|ru|in|sg|hk|tw)\.[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\b`)

	// Package and binary filenames such as UnCrackable-Level2.apk, client.exe, app.asar.
	preflightFilenameRe = regexp.MustCompile(`(?i)\b([A-Za-z0-9_][A-Za-z0-9_.\-]*\.(?:apk|xapk|apks|ipa|exe|dll|dmg|app|asar|wxapkg|msi|pkg|deb|rpm))\b`)

	// HTTP header style tokens such as X-Sign, X-Bogus, X-Gorgon, Content-Type.
	preflightHeaderTokenRe = regexp.MustCompile(`^(?:[Xx]-[A-Za-z0-9\-]+|Content-Type|User-Agent|Authorization|Accept-Encoding|Accept-Language|Cache-Control|Cookie|Set-Cookie)$`)

	// English acquisition patterns (strictly avoiding noun-modifiers like "audio download API").
	preflightENAcquirePkgRe    = regexp.MustCompile(`(?i)\b(?:download|fetch|pull|grab|obtain|acquire|get)\s+(?:the\s+)?(?:latest\s+|newest\s+|official\s+|new\s+)?(?:[A-Za-z0-9_.\-]+\s+){0,3}(?:apk|xapk|apks|ipa|exe|msi|dmg|installer|package|binary|client|app|bundle|wxapkg|asar)\b`)
	preflightENAcquireLatestRe = regexp.MustCompile(`(?i)\b(?:download|fetch|get|grab|pull)\s+(?:the\s+)?(?:latest|newest)\b`)
	preflightENPullDeviceRe    = regexp.MustCompile(`(?i)\bpull\s+(?:[A-Za-z0-9_.\-]+\s+)?(?:from\s+)?(?:device|phone|adb|android|ios)\b`)
	preflightENAcquireURLRe    = regexp.MustCompile(`(?i)\b(?:download|fetch|get|grab)\s+https?://`)
	preflightENAcquirePkgIDRe  = regexp.MustCompile(`(?i)\b(?:download|fetch|pull|grab)\s+(?:com|org|net|cn|io|me|tv|cc|app|owasp)\.[A-Za-z0-9_.]+\b`)
	preflightENAcquireActRe    = regexp.MustCompile(`(?i)\b(?:download|fetch|pull|grab)\s+([A-Za-z][A-Za-z0-9_.\-]{2,})\s+(?:and|then|to)\s+(?:analyze|analyse|reverse|decompile|inspect|crack|hook|debug)\b`)

	// English verb-guided target extraction.
	preflightENVerbTargetRe = regexp.MustCompile(`(?i)\b(?:download|fetch|pull|grab|analyze|analyse|reverse|decompile|inspect|unpack|crack|debug|hook)\s+(?:the\s+)?(?:latest\s+|newest\s+|official\s+|current\s+)?([A-Za-z][A-Za-z0-9_.\-]{1,48})(?:\s+(apk|xapk|apks|ipa|exe|dmg|installer|app|client|package|binary))?`)

	// Platform inference patterns (EN & ZH across windows, macos, desktop, ios, android, miniapp, web; matched against lowercased input).
	preflightPlatMiniAppRe      = regexp.MustCompile(`(?:\.(?:wxapkg|ttapkg|qapkg)\b|\b(?:wxapkg|miniapp|mini-app|miniprogram|wxapp|v1mmwx|wechat\s+mini)\b|微信小程序|支付宝小程序|抖音小程序|小程序|微信小游戏)`)
	preflightPlatIOSRe          = regexp.MustCompile(`(?:\.(?:ipa|mobileconfig|plist|xcarchive)\b|\b(?:ipa|ios|iphone|ipad|mach-o|macho|objc|objective-c|swift|simctl|mobileconfig|plist|fairplay|class-dump)\b|苹果客户端|苹果app|苹果包|苹果版|苹果端|苹果手机|ios端|ios版|ios包)`)
	preflightPlatWindowsRe      = regexp.MustCompile(`(?:\.(?:exe|dll|msi|sys|ocx)\b|\b(?:windows|win32|win64|win10|win11|pe32|pe64|winhttp|wininet|x64dbg|exe|dll|msi)\b|pc端|pc版|电脑版|电脑客户端|windows客户端|windows版|windows端|pe文件|可执行程序)`)
	preflightPlatMacOSRe        = regexp.MustCompile(`(?:\.(?:dmg|pkg|dylib)\b|\b(?:macos|mac\s*os|osx|darwin|dmg|dylib|codesign|otool)\b|mac版|mac端|mac客户端|苹果电脑)`)
	preflightPlatDesktopRe      = regexp.MustCompile(`(?:\.(?:asar|appimage|deb|rpm)\b|\b(?:desktop|electron|asar|tauri|cef)\b|桌面端|桌面版|桌面客户端|pc客户端)`)
	preflightPlatMacAppRe       = regexp.MustCompile(`(?i)(?:^|[\s/\\'"(\[])([A-Za-z0-9_\-]+\.app)(?:$|[\s'"\)\],.;，。！？])`)
	preflightPlatAndroidRe      = regexp.MustCompile(`(?:\.(?:apk|xapk|apks|dex|so|aar)\b|\b(?:apk|xapk|apks|android|dex|smali|jadx|jni|unidbg|adb)\b|安卓版|安卓端|安卓|apk包)`)
	preflightPlatWebRe          = regexp.MustCompile(`(?:\.(?:har|wasm)\b|\b(?:web|webapp|web\s+app|web\s+client|h5|browser\s+js|webpack|wasm|xhr|har|frontend\s+js)\b|网页版|网页端|网页|web端|h5页面|浏览器端|浏览器|前端js|前端|js逆向|网站|抓包流量|纯流量)`)
	preflightPlatWebSoftRe      = regexp.MustCompile(`(?i)\b(?:cookie|fetch)\b`)
	preflightENFetchAcquireRe   = regexp.MustCompile(`(?i)\bfetch\s+(?:the\s+)?(?:latest|newest|official|new|https?://|(?:[A-Za-z0-9_.\-]+\s+){0,3}(?:apk|xapk|apks|ipa|exe|msi|dmg|installer|package|binary|client|app|bundle|wxapkg|asar)|(?:com|org|net|cn|io|me|tv|cc|app|owasp)\.[A-Za-z0-9_.]+)`)

	// Live capture and pure research hints.
	preflightCaptureLiveRe  = regexp.MustCompile(`(?i)(?:实时抓包|开始抓包|抓包监控|代理抓包|\b(?:capture\s+live|live\s+capture|intercept\s+traffic|sniff\s+traffic|mitm\s+capture)\b)`)
	preflightStaticVerbRe   = regexp.MustCompile(`(?i)(?:反编译|静态分析|逆向|还原|拆解|脱壳|\b(?:decompile|static|disasm|unpack|reverse|binary|apk|ipa|exe|dex|so)\b)`)
	preflightResearchOnlyRe = regexp.MustCompile(`(?i)(?:调研|研究一下|原理是什么|什么是|对比一下|总结一下|搜索开源|\b(?:research|survey|explain\s+how|what\s+is|compare\s+methods|overview\s+of)\b)`)

	// Chinese trigger verbs sorted longest-first for deterministic prefix scanning.
	preflightZHTriggerVerbs = []string{
		"下载一下", "下载一个", "拉取一下", "获取最新", "分析一下", "逆向一下",
		"下载", "拉取", "获取", "下一个", "下个",
		"分析", "逆向", "抓包", "还原", "拆解", "反编译", "破解", "脱壳", "测试", "调试",
	}

	// Chinese prefixes that indicate "下载" is an API/resource noun modifier, NOT package acquisition.
	preflightZHDownloadNounPrefixes = []string{
		"音频", "视频", "图片", "歌曲", "音乐", "文件", "资源", "数据", "离线", "批量", "断点", "分片", "流媒体", "语音", "附件",
	}

	// Chinese suffixes that indicate "下载" refers to an API endpoint/feature rather than acquiring a package.
	preflightZHDownloadNounSuffixes = []string{
		"接口", "api", "地址", "链接", "url", "参数", "签名", "算法", "协议", "逻辑", "流程", "功能",
		"请求", "响应", "权限", "校验", "加密", "解密", "速度", "方式", "列表", "任务", "队列", "记录",
		"状态", "进度", "目录", "路径", "缓存", "管理", "模块", "按钮", "页面",
	}

	// Chinese package/target nouns confirming package acquisition intent.
	preflightZHAcquirePackageHints = []string{
		"apk", "xapk", "apks", "ipa", "exe", "dmg", "msi", "asar", "wxapkg",
		"安装包", "应用包", "程序包", "客户端", "软件", "应用", "程序", "最新", "官方版", "新版", "包",
	}

	// Leading Chinese modifiers stripped before reading a target app name.
	preflightZHLeadingModifiers = []string{
		"手机里的", "手机上的", "设备里的", "设备上的", "本地的",
		"最新的", "最新版", "官方的", "官方版", "当前的", "这个", "一下", "一个",
		"最新", "官方", "当前", "本地", "新的", "该", "新",
	}

	// Chinese boundary words marking the end of an app name inside a clause.
	preflightZHBoundaryWords = []string{
		"最新的", "最新版", "最新", "官方版", "官方", "安装包", "客户端", "小程序", "版本",
		"接口", "签名", "算法", "加密", "解密", "协议", "登录", "注册", "支付", "下单",
		"音频", "视频", "图片", "文件", "下载", "上传", "播放", "请求", "响应", "参数",
		"流程", "逻辑", "功能", "流量", "数据", "抓包", "脱壳", "逆向", "分析", "反编译",
		"应用", "程序", "软件", "里面", "以及", "然后", "怎么", "如何", "是否",
		"的", "并", "和", "与", "来", "去", "中", "里", "上", "包", "版", "端",
		"xapk", "apks", "wxapkg", "asar", "apk", "ipa", "exe", "dll", "dmg", "app",
	}

	preflightIgnoredPkgPrefixes = []string{
		"com.squareup.",
		"com.google.gson",
		"org.json.",
		"org.apache.",
		"org.bouncycastle.",
		"com.android.okhttp",
		"com.sun.",
	}

	preflightGenericCaseNames = map[string]struct{}{
		"quick scratchpad": {},
		"scratchpad":       {},
		"default":          {},
		"untitled":         {},
		"new case":         {},
		"one-shot reverse": {},
		"默认案件":             {},
		"临时笔记":             {},
	}

	preflightStopwords = map[string]struct{}{
		// English technical / generic words.
		"the": {}, "this": {}, "that": {}, "these": {}, "those": {}, "its": {}, "their": {}, "our": {}, "my": {}, "your": {},
		"current": {}, "bound": {}, "active": {}, "existing": {}, "local": {}, "target": {}, "latest": {}, "newest": {}, "official": {}, "new": {}, "old": {}, "all": {},
		"app": {}, "application": {}, "package": {}, "pkg": {}, "apk": {}, "xapk": {}, "apks": {}, "ipa": {}, "exe": {}, "dll": {}, "dmg": {}, "msi": {}, "asar": {}, "wxapkg": {},
		"binary": {}, "file": {}, "client": {}, "server": {}, "service": {}, "api": {}, "apis": {}, "endpoint": {}, "endpoints": {}, "interface": {},
		"request": {}, "response": {}, "header": {}, "headers": {}, "param": {}, "params": {}, "parameter": {}, "parameters": {}, "body": {}, "payload": {},
		"sign": {}, "signature": {}, "signing": {}, "crypto": {}, "cipher": {}, "algorithm": {}, "algo": {}, "hash": {}, "hmac": {}, "aes": {}, "rsa": {}, "md5": {}, "sha": {}, "sha256": {},
		"token": {}, "auth": {}, "login": {}, "oauth": {}, "session": {}, "cookie": {}, "jwt": {}, "key": {}, "keys": {}, "secret": {}, "secrets": {},
		"download": {}, "upload": {}, "audio": {}, "video": {}, "music": {}, "image": {}, "media": {}, "data": {}, "traffic": {}, "flow": {}, "flows": {}, "packet": {}, "packets": {},
		"http": {}, "https": {}, "ssl": {}, "tls": {}, "pinning": {}, "jni": {}, "native": {}, "so": {}, "lib": {}, "dex": {}, "smali": {}, "frida": {}, "hook": {}, "script": {}, "code": {}, "source": {},
		"function": {}, "method": {}, "class": {}, "symbol": {}, "symbols": {}, "protocol": {}, "logic": {}, "process": {}, "network": {},
		"windows": {}, "win32": {}, "win64": {}, "win10": {}, "win11": {}, "macos": {}, "mac": {}, "osx": {}, "darwin": {}, "linux": {}, "android": {}, "ios": {}, "iphone": {}, "ipad": {}, "desktop": {}, "mobile": {}, "web": {}, "miniapp": {}, "miniprogram": {}, "wxapp": {}, "v1mmwx": {}, "h5": {},
		"swift": {}, "objc": {}, "objective-c": {}, "simctl": {}, "mobileconfig": {}, "plist": {}, "pe32": {}, "pe64": {}, "winhttp": {}, "wininet": {}, "x64dbg": {}, "codesign": {}, "otool": {}, "unidbg": {}, "webpack": {}, "wasm": {}, "xhr": {}, "fetch": {}, "har": {}, "pc": {}, "browser": {}, "frontend": {}, "website": {},
		"from": {}, "for": {}, "with": {}, "and": {}, "or": {}, "in": {}, "on": {}, "of": {}, "to": {}, "into": {}, "how": {}, "what": {}, "why": {}, "where": {}, "when": {},
		"check": {}, "verify": {}, "test": {}, "demo": {}, "sample": {}, "example": {}, "device": {}, "phone": {}, "adb": {}, "installer": {}, "bundle": {},
		"reverse": {}, "analyze": {}, "analyse": {}, "decompile": {}, "inspect": {}, "crack": {}, "debug": {},
		// Chinese technical / generic words.
		"当前": {}, "当前包": {}, "这个": {}, "这个包": {}, "该": {}, "该包": {}, "该应用": {}, "该程序": {},
		"目标": {}, "目标包": {}, "目标应用": {}, "它": {}, "它的": {}, "其": {}, "此": {}, "本地": {}, "已有": {}, "已绑定": {}, "绑定": {},
		"最新": {}, "最新版": {}, "官方": {}, "官方版": {}, "一下": {}, "一个": {}, "全部": {}, "所有": {}, "常见": {}, "开源": {},
		"登录": {}, "注册": {}, "支付": {}, "下单": {}, "搜索": {}, "推荐": {}, "首页": {}, "详情": {}, "列表": {}, "评论": {}, "分享": {},
		"音频": {}, "视频": {}, "图片": {}, "文件": {}, "数据": {}, "流量": {}, "接口": {}, "请求": {}, "响应": {}, "参数": {},
		"签名": {}, "算法": {}, "加密": {}, "解密": {}, "混淆": {}, "壳": {}, "反调试": {}, "证书": {}, "校验": {}, "抓包": {}, "代理": {},
		"协议": {}, "逻辑": {}, "流程": {}, "功能": {}, "模块": {}, "函数": {}, "方法": {}, "类": {}, "符号": {}, "源码": {}, "代码": {}, "脚本": {},
		"安卓": {}, "安卓版": {}, "安卓端": {}, "苹果": {}, "苹果版": {}, "苹果端": {}, "桌面": {}, "桌面端": {}, "桌面版": {}, "电脑": {}, "电脑版": {}, "pc端": {}, "pc版": {}, "mac版": {}, "mac端": {}, "网页": {}, "网页版": {}, "网页端": {}, "浏览器": {}, "网站": {}, "前端": {}, "后端": {}, "服务端": {}, "客户端": {}, "小程序": {}, "js逆向": {}, "抓包流量": {}, "纯流量": {},
		"包": {}, "安装包": {}, "应用": {}, "程序": {}, "软件": {}, "版本": {}, "手机": {}, "设备": {}, "模拟器": {}, "系统": {}, "环境": {}, "网络": {}, "地址": {}, "链接": {},
		"方案": {}, "思路": {}, "原理": {}, "机制": {}, "策略": {}, "技术": {}, "手段": {}, "问题": {}, "错误": {}, "异常": {}, "报错": {}, "日志": {}, "结果": {}, "原因": {}, "细节": {}, "结构": {}, "字段": {}, "内容": {}, "信息": {}, "配置": {}, "规则": {}, "框架": {}, "工具": {}, "插件": {}, "绕过": {},
		"下载": {}, "上传": {}, "播放": {}, "拉取": {}, "获取": {}, "分析": {}, "逆向": {}, "抓": {},
	}

	// Generic structural tokens excluded from target-identity overlap matching so two
	// unrelated packages (e.g. com.netease.cloudmusic vs com.tencent.qqmusic) never collide
	// on "com", "android", "music", "app", "v1", etc.
	preflightGenericMatchTokens = map[string]struct{}{
		"com": {}, "org": {}, "net": {}, "cn": {}, "io": {}, "me": {}, "tv": {}, "cc": {}, "gov": {}, "edu": {},
		"app": {}, "android": {}, "ios": {}, "mobile": {}, "phone": {}, "client": {}, "mall": {}, "video": {}, "music": {}, "live": {}, "game": {},
		"pro": {}, "lite": {}, "hd": {}, "beta": {}, "alpha": {}, "release": {}, "debug": {}, "signed": {}, "unsigned": {}, "aligned": {},
		"universal": {}, "arm64": {}, "armeabi": {}, "v7a": {}, "v8a": {}, "x86": {}, "x64": {}, "win": {}, "win32": {}, "win64": {}, "mac": {}, "macos": {}, "linux": {},
		"latest": {}, "new": {}, "v1": {}, "v2": {}, "v3": {}, "demo": {}, "test": {}, "sample": {}, "example": {}, "base": {}, "main": {},
		"pkg": {}, "apk": {}, "xapk": {}, "apks": {}, "ipa": {}, "exe": {}, "dll": {}, "dmg": {}, "asar": {}, "wxapkg": {}, "msi": {}, "zip": {}, "tar": {}, "gz": {}, "bin": {},
		"setup": {}, "installer": {}, "update": {}, "official": {}, "zh": {}, "en": {}, "api": {}, "web": {}, "desktop": {}, "miniapp": {},
		"tmp": {}, "var": {}, "usr": {}, "home": {}, "users": {}, "downloads": {}, "packages": {}, "cap": {},
	}

	preflightPackageURLExts = map[string]struct{}{
		".apk": {}, ".xapk": {}, ".apks": {}, ".ipa": {}, ".exe": {}, ".msi": {}, ".dmg": {},
		".pkg": {}, ".appimage": {}, ".asar": {}, ".wxapkg": {}, ".zip": {}, ".7z": {}, ".deb": {}, ".rpm": {},
	}
)

// EvaluateSwarmPreflight runs deterministic, sub-5ms, zero-token intent recognition
// and target alignment checks before launching a Swarm or One-Shot Reverse campaign.
func EvaluateSwarmPreflight(req PreflightLaunchRequest, vaultItems []PreflightVaultItem) *PreflightCheckResult {
	return EvaluateSwarmPreflightWithDevices(req, vaultItems, nil)
}

// EvaluateSwarmPreflightWithDevices runs deterministic intent recognition and
// target alignment checks while also incorporating matching installed apps
// discovered on a connected Android device.
func EvaluateSwarmPreflightWithDevices(req PreflightLaunchRequest, vaultItems []PreflightVaultItem, deviceMatches []PreflightDeviceMatch) *PreflightCheckResult {
	goal := strings.TrimSpace(req.Goal)
	bound := buildPreflightBoundTarget(req)

	downloadURLs := extractPreflightURLs(goal)
	goalWithoutURLs := stripPreflightURLs(goal)

	hasPkgURL := false
	for _, rawURL := range downloadURLs {
		if isPackageDownloadURL(rawURL) {
			hasPkgURL = true
			break
		}
	}

	wantsDownload := hasPkgURL || detectPreflightDownloadIntent(goal, goalWithoutURLs)
	requestedPlatform, mentionedPlatforms, softWeb := inferPreflightPlatforms(goal, goalWithoutURLs, downloadURLs)
	extractedTargets := extractPreflightTargets(goal, goalWithoutURLs, downloadURLs)

	hasFilePath := bound.FilePath != ""
	hasBoundIdentity := hasBoundAppIdentity(bound)

	if requestedPlatform == "" && softWeb && !hasFilePath && !hasBoundIdentity {
		requestedPlatform = "web"
	}
	detectedPlatform := requestedPlatform
	if detectedPlatform == "" {
		if bound.FilePath != "" {
			detectedPlatform = inferPlatformFromPath(bound.FilePath)
		}
		if detectedPlatform == "" {
			detectedPlatform = bound.Platform
		}
		if detectedPlatform == "" && softWeb {
			detectedPlatform = "web"
		}
	}

	intent := PreflightIntent{
		Kind:              classifyPreflightIntentKind(goal, wantsDownload, extractedTargets),
		WantsDownload:     wantsDownload,
		WantsNewCase:      false,
		RequestedPlatform: requestedPlatform,
		DetectedPlatform:  detectedPlatform,
		ExtractedTargets:  extractedTargets,
		DownloadURLs:      downloadURLs,
	}

	issues := make([]PreflightIssue, 0, 4)

	hasMissingOnDisk := hasFilePath && !bound.ExistsOnDisk
	if hasMissingOnDisk {
		issues = append(issues, PreflightIssue{
			Code:     PreflightIssueTargetMissingOnDisk,
			Severity: PreflightSeverityError,
			Title:    "Bound target file does not exist on disk",
			Detail:   fmt.Sprintf("Bound path %q could not be found on disk. Select an existing package from Vault, pick a local file, or unbind this stale target.", bound.FilePath),
		})
	}

	boundProfile := buildBoundIdentityProfile(bound)
	extractedProfile := buildTargetsIdentityProfile(extractedTargets)

	hasTargetMismatch := false
	targetMatchesBound := false
	if hasBoundIdentity && len(extractedTargets) > 0 {
		if profilesOverlap(extractedProfile, boundProfile) {
			targetMatchesBound = true
		} else {
			hasTargetMismatch = true
			intent.WantsNewCase = true
			issues = append(issues, PreflightIssue{
				Code:     PreflightIssueTargetMismatch,
				Severity: PreflightSeverityError,
				Title:    "Goal targets a different app than the bound case",
				Detail:   fmt.Sprintf("Goal references %s, which does not match the currently bound target (%s). Switch to a matching package or start a fresh case.", strings.Join(extractedTargets, ", "), describeBoundTarget(bound)),
			})
		}
	}

	hasPlatformMismatch := false
	if (hasFilePath || hasBoundIdentity) && bound.Platform != "" && len(mentionedPlatforms) > 0 && !preflightMentionedMatchesBound(mentionedPlatforms, bound.Platform) {
		hasPlatformMismatch = true
		intent.WantsNewCase = true
		issues = append(issues, PreflightIssue{
			Code:     PreflightIssuePlatformMismatch,
			Severity: PreflightSeverityError,
			Title:    "Goal platform conflicts with bound target platform",
			Detail:   fmt.Sprintf("Goal specifies %s target, but the bound artifact (%s) is %s. Bind a %s artifact or start a fresh case.", requestedPlatform, describeBoundTarget(bound), bound.Platform, requestedPlatform),
		})
	}

	hasMatchingLocalBound := hasBoundIdentity && (!hasFilePath || bound.ExistsOnDisk) && !hasTargetMismatch && !hasPlatformMismatch && (len(extractedTargets) == 0 || targetMatchesBound)
	if hasBoundIdentity && !hasFilePath && bound.CasePackageName != "" && !hasTargetMismatch && !hasPlatformMismatch {
		// Case only has a package name with no local file bound: cannot satisfy a download request locally.
		hasMatchingLocalBound = false
	}

	if wantsDownload {
		if !hasMatchingLocalBound {
			if !hasBoundIdentity || hasTargetMismatch || hasPlatformMismatch || hasMissingOnDisk {
				intent.WantsNewCase = true
			}
			issues = append(issues, PreflightIssue{
				Code:     PreflightIssueAcquireNewPackage,
				Severity: PreflightSeverityError,
				Title:    "Goal requests acquiring a new package before analysis",
				Detail:   "Your prompt asks to download or pull a package, and no matching local artifact is currently bound. Select a match from Package Vault, download the package, or pull it from a connected device first.",
			})
		} else {
			issues = append(issues, PreflightIssue{
				Code:     PreflightIssueAcquireNewPackage,
				Severity: PreflightSeverityWarning,
				Title:    "Goal requests downloading the latest package",
				Detail:   fmt.Sprintf("A matching local artifact (%s) is already bound on disk. Confirm whether to analyze the bound copy or download a newer package first.", describeBoundTarget(bound)),
			})
		}
	}

	noTargetBound := !hasBoundIdentity && !hasFilePath
	if noTargetBound && !wantsDownload && intent.Kind == PreflightIntentAnalyzeExisting && req.ContextImageCount <= 0 {
		if len(extractedTargets) > 0 {
			intent.WantsNewCase = true
		}
		issues = append(issues, PreflightIssue{
			Code:     PreflightIssueNoTargetBound,
			Severity: PreflightSeverityWarning,
			Title:    "No target package is bound to this workspace",
			Detail:   "Bind an existing artifact from Package Vault, pick a local file, or continue in fresh-case research mode.",
		})
	}

	vaultMatches := matchPreflightVaultItems(vaultItems, extractedProfile, boundProfile, requestedPlatform, hasMissingOnDisk, hasPlatformMismatch, noTargetBound)
	normalizedDevices := normalizePreflightDeviceMatches(deviceMatches)

	blocking := false
	for _, iss := range issues {
		if iss.Severity == PreflightSeverityError {
			blocking = true
			break
		}
	}

	status := PreflightStatusReady
	if len(issues) > 0 {
		status = PreflightStatusNeedsClarification
	}

	suggestedCaseName := ""
	if intent.WantsNewCase {
		suggestedCaseName = suggestPreflightCaseName(intent, goal)
	}

	suggestedActions := buildPreflightSuggestedActions(
		status,
		intent,
		bound,
		vaultMatches,
		normalizedDevices,
		hasBoundIdentity,
		hasMissingOnDisk,
		hasTargetMismatch,
		hasPlatformMismatch,
		noTargetBound,
	)

	summary := buildPreflightSummary(status, blocking, bound, issues)

	return &PreflightCheckResult{
		Status:            status,
		Blocking:          blocking,
		Summary:           summary,
		Intent:            intent,
		BoundTarget:       bound,
		Issues:            issues,
		VaultMatches:      vaultMatches,
		DeviceMatches:     normalizedDevices,
		SuggestedActions:  suggestedActions,
		SuggestedCaseName: suggestedCaseName,
	}
}

// SuggestPreflightCaseName derives a clean slug/case name from a mission goal.
func SuggestPreflightCaseName(goal string) string {
	trimmed := strings.TrimSpace(goal)
	if trimmed == "" {
		return ""
	}
	urls := extractPreflightURLs(trimmed)
	stripped := stripPreflightURLs(trimmed)
	reqPlat, _, softWeb := inferPreflightPlatforms(trimmed, stripped, urls)
	if reqPlat == "" && softWeb {
		reqPlat = "web"
	}
	targets := extractPreflightTargets(trimmed, stripped, urls)
	return suggestPreflightCaseName(PreflightIntent{
		WantsNewCase:      true,
		RequestedPlatform: reqPlat,
		DetectedPlatform:  reqPlat,
		ExtractedTargets:  targets,
		DownloadURLs:      urls,
	}, trimmed)
}

func buildPreflightBoundTarget(req PreflightLaunchRequest) PreflightBoundTarget {
	rawPath := strings.TrimSpace(req.TargetPath)
	if rawPath == "" {
		rawPath = strings.TrimSpace(req.TargetAPK)
	}
	filePath := ""
	fileName := ""
	existsOnDisk := false
	var fileSize int64

	if rawPath != "" {
		expanded := expandPreflightHome(rawPath)
		filePath = filepath.Clean(expanded)
		fileName = filepath.Base(filePath)
		if fi, err := os.Stat(filePath); err == nil {
			existsOnDisk = true
			if !fi.IsDir() {
				fileSize = fi.Size()
			}
		}
	}

	platform := normalizePreflightPlatform(req.TargetPlatform)
	if filePath != "" {
		if pathPlat := inferPlatformFromPath(filePath); pathPlat != "" {
			if platform == "" || (platform == "desktop" && (pathPlat == "windows" || pathPlat == "macos")) {
				platform = pathPlat
			}
		}
	}
	if platform == "" && strings.TrimSpace(req.TargetAPK) != "" {
		platform = "android"
	}

	return PreflightBoundTarget{
		CaseID:          strings.TrimSpace(req.CaseID),
		CaseName:        strings.TrimSpace(req.CaseName),
		CasePackageName: strings.TrimSpace(req.CasePackageName),
		PackageID:       strings.TrimSpace(req.PackageID),
		FilePath:        filePath,
		FileName:        fileName,
		Platform:        platform,
		ExistsOnDisk:    existsOnDisk,
		FileSize:        fileSize,
	}
}

func expandPreflightHome(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "~" || strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			if trimmed == "~" {
				return home
			}
			return filepath.Join(home, trimmed[2:])
		}
	}
	return trimmed
}

func normalizePreflightPlatform(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "android", "apk", "xapk", "apks":
		return "android"
	case "ios", "ipa", "iphone", "ipad":
		return "ios"
	case "windows", "win", "win32", "win64", "win10", "win11", "pe", "pe32", "pe64", "exe", "dll", "msi":
		return "windows"
	case "macos", "mac", "mac os", "osx", "darwin", "dmg", "pkg":
		return "macos"
	case "desktop", "electron", "asar", "linux", "native", "pc":
		return "desktop"
	case "miniapp", "mini-app", "miniprogram", "wxapkg", "wxapp":
		return "miniapp"
	case "web", "h5", "browser", "js", "traffic", "har":
		return "web"
	default:
		return ""
	}
}

func inferPlatformFromPath(filePath string) string {
	ext := strings.ToLower(strings.TrimSpace(filepath.Ext(filePath)))
	switch ext {
	case ".apk", ".xapk", ".apks", ".dex", ".aar", ".so":
		return "android"
	case ".ipa", ".xcarchive":
		return "ios"
	case ".exe", ".dll", ".msi", ".sys", ".ocx":
		return "windows"
	case ".app", ".dmg", ".pkg", ".dylib":
		return "macos"
	case ".asar", ".appimage", ".deb", ".rpm":
		return "desktop"
	case ".wxapkg", ".ttapkg", ".qapkg":
		return "miniapp"
	case ".har", ".js", ".mjs", ".cjs", ".wasm", ".html", ".htm":
		return "web"
	default:
		return ""
	}
}

func preflightPlatformsCompatible(p1, p2 string) bool {
	if p1 == "" || p2 == "" {
		return true
	}
	if p1 == p2 {
		return true
	}
	if p1 == "desktop" && (p2 == "windows" || p2 == "macos") {
		return true
	}
	if p2 == "desktop" && (p1 == "windows" || p1 == "macos") {
		return true
	}
	return false
}

func preflightMentionedMatchesBound(mentioned []string, boundPlat string) bool {
	for _, m := range mentioned {
		if preflightPlatformsCompatible(m, boundPlat) {
			return true
		}
	}
	return false
}

func isGenericCaseName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return true
	}
	_, ok := preflightGenericCaseNames[low]
	return ok
}

func hasBoundAppIdentity(bound PreflightBoundTarget) bool {
	if bound.FilePath != "" || bound.PackageID != "" || bound.CasePackageName != "" {
		return true
	}
	return bound.CaseName != "" && !isGenericCaseName(bound.CaseName)
}

func describeBoundTarget(bound PreflightBoundTarget) string {
	switch {
	case bound.FileName != "" && bound.CasePackageName != "":
		return fmt.Sprintf("%s / %s", bound.CasePackageName, bound.FileName)
	case bound.FileName != "":
		return bound.FileName
	case bound.CasePackageName != "":
		return bound.CasePackageName
	case bound.CaseName != "":
		return bound.CaseName
	case bound.PackageID != "":
		return bound.PackageID
	default:
		return "unbound"
	}
}

func extractPreflightURLs(goal string) []string {
	if !strings.Contains(goal, "://") {
		return []string{}
	}
	matches := preflightURLRe.FindAllString(goal, -1)
	if len(matches) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(matches))
	out := make([]string, 0, len(matches))
	for _, raw := range matches {
		clean := strings.TrimRight(raw, ".,;:!?)]}>\"'")
		if clean == "" {
			continue
		}
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	return out
}

func stripPreflightURLs(goal string) string {
	if !strings.Contains(goal, "://") {
		return goal
	}
	return preflightURLRe.ReplaceAllString(goal, " ")
}

func isPackageDownloadURL(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	pathLow := strings.ToLower(strings.TrimSpace(parsed.Path))
	if pathLow == "" {
		return false
	}
	ext := strings.ToLower(filepath.Ext(pathLow))
	if _, ok := preflightPackageURLExts[ext]; ok {
		return true
	}
	if strings.HasSuffix(pathLow, ".tar.gz") || strings.HasSuffix(pathLow, ".tar.xz") {
		return true
	}
	for _, hint := range []string{"/releases/download/", "/apkdownload", "/android/download", "/ios/download", "/dl/apk", "/download/apk", "/download/app"} {
		if strings.Contains(pathLow, hint) {
			return true
		}
	}
	return false
}

func detectPreflightDownloadIntent(goal, goalNoURL string) bool {
	if goal == "" {
		return false
	}

	low := strings.ToLower(goalNoURL)

	// English explicit acquisition patterns (fast-guarded by ASCII verb presence to avoid unnecessary regex scans on pure ZH goals).
	if preflightContainsAny(low, []string{"download", "fetch", "pull", "grab", "obtain", "acquire", "get"}) {
		if preflightENAcquirePkgRe.MatchString(goalNoURL) ||
			preflightENAcquireLatestRe.MatchString(goalNoURL) ||
			preflightENPullDeviceRe.MatchString(goalNoURL) ||
			preflightENAcquireURLRe.MatchString(goal) ||
			preflightENAcquirePkgIDRe.MatchString(goalNoURL) {
			return true
		}
		if m := preflightENAcquireActRe.FindStringSubmatch(goalNoURL); len(m) > 1 {
			candidate := strings.ToLower(strings.TrimSpace(m[1]))
			if _, stop := preflightStopwords[candidate]; !stop {
				return true
			}
		}
	}

	// Chinese explicit acquisition patterns.
	if detectZHAcquireVerb(low) {
		return true
	}
	return false
}

func detectZHAcquireVerb(low string) bool {
	// Direct high-confidence phrases.
	for _, phrase := range []string{
		"获取最新", "拉取apk", "拉取安装包", "拉取应用", "拉取包", "拉取ipa", "拉取手机", "拉取设备", "从设备拉取", "从手机拉取", "adb拉取",
		"下个apk", "下个安装包", "下个最新", "下一个apk", "下一个安装包", "下载一个", "下载最新", "重新下载",
	} {
		if strings.Contains(low, phrase) {
			return true
		}
	}

	// Scan every occurrence of "下载", "拉取", "下个", "获取" with local context guards
	// so API nouns like "音频下载接口" or "文件下载逻辑" never trigger false positives.
	for _, verb := range []string{"下载", "拉取", "下个"} {
		offset := 0
		for offset < len(low) {
			idx := strings.Index(low[offset:], verb)
			if idx < 0 {
				break
			}
			pos := offset + idx
			before := low[:pos]
			after := strings.TrimSpace(low[pos+len(verb):])
			offset = pos + len(verb)

			if verb == "下载" {
				if preflightHasAnySuffix(before, preflightZHDownloadNounPrefixes) {
					continue
				}
				if preflightHasAnyPrefix(after, preflightZHDownloadNounSuffixes) {
					continue
				}
			}

			// Inspect the current clause after the verb (up to conjunction/punctuation).
			clause := cutToZHClauseBoundary(after)
			if clause == "" {
				continue
			}
			if preflightHasAnyPrefix(clause, preflightZHDownloadNounSuffixes) {
				continue
			}
			// Confirmed if the clause mentions a package/app noun, a known app, a reverse-DNS ID,
			// or a non-stopword target name (e.g. "下载酷安并分析接口").
			if preflightContainsAny(clause, preflightZHAcquirePackageHints) ||
				len(matchKnownAliasesInText(clause)) > 0 ||
				preflightPkgIDRe.MatchString(clause) ||
				scanZHTargetCandidate(clause) != "" {
				return true
			}
		}
	}
	return false
}

func cutToZHClauseBoundary(s string) string {
	for i, r := range s {
		switch r {
		case '，', '。', '；', '！', '？', ',', ';', '!', '?', '\n', '\r':
			return strings.TrimSpace(s[:i])
		}
		if strings.HasPrefix(s[i:], "并") || strings.HasPrefix(s[i:], "然后") || strings.HasPrefix(s[i:], "再去") {
			return strings.TrimSpace(s[:i])
		}
	}
	return strings.TrimSpace(s)
}

func stripPreflightNegatedBinaryPhrases(s string) string {
	out := s
	for _, neg := range []string{
		"没有安装包", "无安装包", "不提供安装包", "没有apk", "无apk", "不分析apk", "不拆包",
		"没有ipa", "无ipa", "没有exe", "无exe",
		"without apk", "no apk", "without binary", "no binary", "without package", "no package",
		"binary-free", "binary free",
	} {
		out = strings.ReplaceAll(out, neg, " ")
	}
	return out
}

func inferPreflightPlatforms(goal, goalWithoutURLs string, downloadURLs []string) (string, []string, bool) {
	if strings.TrimSpace(goal) == "" {
		return "", nil, false
	}
	lowScan := stripPreflightNegatedBinaryPhrases(strings.ToLower(goalWithoutURLs))

	var mentioned []string
	add := func(p string) {
		if p != "" && !preflightContainsString(mentioned, p) {
			mentioned = append(mentioned, p)
		}
	}

	// Priority order: miniapp -> macos -> windows -> ios -> desktop -> android -> web.
	if preflightPlatMiniAppRe.MatchString(lowScan) {
		add("miniapp")
	}
	if preflightPlatMacOSRe.MatchString(lowScan) || (strings.Contains(lowScan, ".app") && hasNonReverseDNSMacApp(stripPreflightNegatedBinaryPhrases(goalWithoutURLs))) {
		add("macos")
	}
	// Strip "苹果电脑" before testing generic Chinese "电脑版"/"电脑客户端" cues so macOS prompts never match windows.
	winLowScan := strings.ReplaceAll(lowScan, "苹果电脑", " ")
	if preflightPlatWindowsRe.MatchString(winLowScan) {
		add("windows")
	}
	if preflightPlatIOSRe.MatchString(lowScan) {
		add("ios")
	}
	if preflightPlatDesktopRe.MatchString(lowScan) {
		add("desktop")
	}
	if preflightPlatAndroidRe.MatchString(lowScan) {
		add("android")
	}
	if preflightPlatWebRe.MatchString(lowScan) {
		add("web")
	}

	// Also inspect package download URLs for file extensions (e.g. .apk, .ipa, .exe, .dmg, .wxapkg).
	for _, rawURL := range downloadURLs {
		if parsed, err := url.Parse(rawURL); err == nil && parsed != nil {
			if urlPlat := inferPlatformFromPath(parsed.Path); urlPlat != "" {
				add(urlPlat)
			}
		}
	}

	softWeb := false
	if strings.Contains(lowScan, "cookie") || strings.Contains(lowScan, "fetch") {
		strippedFetchAcquire := preflightENFetchAcquireRe.ReplaceAllString(stripPreflightNegatedBinaryPhrases(goalWithoutURLs), " ")
		softWeb = preflightPlatWebSoftRe.MatchString(strippedFetchAcquire)
	}

	if len(mentioned) == 0 {
		return "", nil, softWeb
	}
	return mentioned[0], mentioned, softWeb
}

func hasNonReverseDNSMacApp(goal string) bool {
	matches := preflightPlatMacAppRe.FindAllStringSubmatch(goal, -1)
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		tok := strings.TrimSpace(m[1])
		if preflightPkgIDRe.MatchString(tok) {
			continue
		}
		return true
	}
	return false
}

func classifyPreflightIntentKind(goal string, wantsDownload bool, extractedTargets []string) string {
	if wantsDownload {
		return PreflightIntentAcquireAndAnalyze
	}
	if preflightCaptureLiveRe.MatchString(goal) && !preflightStaticVerbRe.MatchString(goal) {
		return PreflightIntentCaptureLive
	}
	if preflightResearchOnlyRe.MatchString(goal) && len(extractedTargets) == 0 && !preflightStaticVerbRe.MatchString(goal) {
		return PreflightIntentResearchOnly
	}
	return PreflightIntentAnalyzeExisting
}

func extractPreflightTargets(goal, goalNoURL string, downloadURLs []string) []string {
	if goal == "" {
		return []string{}
	}
	out := make([]string, 0, 4)
	seenNorm := make(map[string]struct{}, 8)
	addTarget := func(raw string) {
		cleaned := strings.TrimSpace(raw)
		if cleaned == "" {
			return
		}
		norm := strings.ToLower(cleaned)
		if _, dup := seenNorm[norm]; dup {
			return
		}
		seenNorm[norm] = struct{}{}
		out = append(out, cleaned)
	}

	// 1. Reverse-DNS package identifiers (e.g. com.netease.cloudmusic, owasp.mstg.uncrackable2).
	if strings.ContainsRune(goalNoURL, '.') {
		for _, pkgID := range preflightPkgIDRe.FindAllString(goalNoURL, -1) {
			low := strings.ToLower(pkgID)
			if preflightHasAnyPrefix(low, preflightIgnoredPkgPrefixes) {
				continue
			}
			addTarget(pkgID)
		}
	}

	// 2. Explicit package/binary filenames in goal and inside package download URLs.
	extractFilenamesFrom := func(s string) {
		if !strings.ContainsRune(s, '.') {
			return
		}
		for _, m := range preflightFilenameRe.FindAllStringSubmatch(s, -1) {
			if len(m) < 2 {
				continue
			}
			fn := strings.TrimSpace(m[1])
			// Do not misclassify reverse-DNS package IDs ending in ".app" (e.g. com.foo.app) as macOS .app filenames.
			if strings.HasSuffix(strings.ToLower(fn), ".app") && preflightPkgIDRe.MatchString(fn) {
				continue
			}
			stem := strings.TrimSuffix(fn, filepath.Ext(fn))
			if isStopwordToken(stem) {
				continue
			}
			addTarget(fn)
		}
	}
	extractFilenamesFrom(goalNoURL)
	for _, rawURL := range downloadURLs {
		if parsed, err := url.Parse(rawURL); err == nil {
			base := filepath.Base(parsed.Path)
			if base != "" && base != "." && base != "/" {
				extractFilenamesFrom(base)
			}
		}
	}

	// 3. Curated Chinese/English brand & app alias table.
	for _, hit := range matchKnownAliasesInText(goalNoURL) {
		addTarget(hit)
	}

	// 4. General verb-guided target extraction (handles arbitrary apps outside the alias table).
	for _, cand := range extractVerbGuidedTargetsZH(goalNoURL) {
		if !alreadyCoveredByExisting(cand, out) {
			addTarget(cand)
		}
	}
	for _, cand := range extractVerbGuidedTargetsEN(goalNoURL) {
		if !alreadyCoveredByExisting(cand, out) {
			addTarget(cand)
		}
	}

	return out
}

func alreadyCoveredByExisting(cand string, existing []string) bool {
	candLow := strings.ToLower(strings.TrimSpace(cand))
	if candLow == "" {
		return true
	}
	candGroups := aliasGroupsForText(candLow)
	for _, ex := range existing {
		exLow := strings.ToLower(strings.TrimSpace(ex))
		if exLow == candLow || strings.Contains(exLow, candLow) || strings.Contains(candLow, exLow) {
			return true
		}
		if len(candGroups) > 0 {
			for g := range aliasGroupsForText(exLow) {
				if _, ok := candGroups[g]; ok {
					return true
				}
			}
		}
	}
	return false
}

func matchKnownAliasesInText(text string) []string {
	if text == "" {
		return nil
	}
	low := strings.ToLower(text)
	var hits []string
	seenCanonical := make(map[string]struct{})
	for _, entry := range knownAppAliases {
		if _, done := seenCanonical[entry.Canonical]; done {
			continue
		}
		for _, alias := range entry.Aliases {
			if matchAliasInLowerText(low, alias) {
				seenCanonical[entry.Canonical] = struct{}{}
				hits = append(hits, alias)
				break
			}
		}
	}
	return hits
}

func matchAliasInLowerText(lowText, alias string) bool {
	if alias == "" || lowText == "" {
		return false
	}
	if containsHan(alias) {
		idx := strings.Index(lowText, alias)
		if idx < 0 {
			return false
		}
		// If alias starts with an ASCII letter/digit (e.g. "b站", "qq音乐"), ensure it is not
		// glued to a preceding ASCII alphanumeric character (e.g. "ab站").
		firstRune, _ := utf8.DecodeRuneInString(alias)
		if isASCIIAlphaNum(firstRune) && idx > 0 {
			prevRune, _ := utf8.DecodeLastRuneInString(lowText[:idx])
			if isASCIIAlphaNum(prevRune) {
				return false
			}
		}
		return true
	}

	// Distinctive >=6-char ASCII brand names (e.g. "cloudmusic", "uncrackable", "capsignlab")
	// may safely match inside compound filenames such as "NetEaseCloudMusic_9.1.apk".
	if len(alias) >= 6 && !strings.ContainsAny(alias, " .") {
		return strings.Contains(lowText, alias)
	}

	// Shorter or multi-word ASCII aliases require ASCII alphanumeric word boundaries on both sides
	// so short aliases like "bili", "jd", "sina", "xhs" never match "capability" or "objdump".
	offset := 0
	for offset < len(lowText) {
		idx := strings.Index(lowText[offset:], alias)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(alias)
		offset = start + 1

		leftOK := start == 0 || !isASCIIAlphaNumByte(lowText[start-1])
		rightOK := end == len(lowText) || !isASCIIAlphaNumByte(lowText[end])
		if leftOK && rightOK {
			if alias == "qq" && hasPreflightQQCompoundSuffix(lowText[end:]) {
				continue
			}
			return true
		}
	}
	return false
}

func hasPreflightQQCompoundSuffix(tail string) bool {
	for _, suf := range []string{"音乐", "浏览器", "邮箱", "空间", "阅读", "安全", "同步", "输入法"} {
		if strings.HasPrefix(tail, suf) {
			return true
		}
	}
	return false
}

func extractVerbGuidedTargetsZH(text string) []string {
	var out []string
	offset := 0
	for offset < len(text) {
		bestPos := -1
		bestVerb := ""
		for _, verb := range preflightZHTriggerVerbs {
			idx := strings.Index(text[offset:], verb)
			if idx < 0 {
				continue
			}
			pos := offset + idx
			if bestPos == -1 || pos < bestPos || (pos == bestPos && len(verb) > len(bestVerb)) {
				bestPos = pos
				bestVerb = verb
			}
		}
		if bestPos < 0 {
			break
		}
		before := strings.ToLower(text[:bestPos])
		after := text[bestPos+len(bestVerb):]
		offset = bestPos + len(bestVerb)

		if bestVerb == "下载" && preflightHasAnySuffix(before, preflightZHDownloadNounPrefixes) {
			continue
		}
		if bestVerb == "调试" && strings.HasSuffix(before, "反") {
			continue
		}

		cand := scanZHTargetCandidate(after)
		if cand == "" {
			continue
		}
		// For pure-ASCII candidates after Chinese analysis verbs (e.g. "分析 capability 接口"),
		// require ProperCase / identifier separators unless preceded by an acquisition verb or
		// followed by a package noun, so ordinary lowercase English API/field words never false-trigger.
		isAcquireVerb := bestVerb == "下载" || bestVerb == "下载一下" || bestVerb == "下载一个" ||
			bestVerb == "拉取" || bestVerb == "拉取一下" || bestVerb == "下个" || bestVerb == "下一个" || bestVerb == "获取最新"
		if !containsHan(cand) && !isAcquireVerb && !looksLikeProperIdentifier(cand) {
			if idx := strings.Index(strings.ToLower(after), strings.ToLower(cand)); idx >= 0 {
				tail := strings.TrimSpace(strings.ToLower(after[idx+len(cand):]))
				if !preflightHasAnyPrefix(tail, []string{"apk", "xapk", "apks", "ipa", "exe", "dmg", "app", "客户端", "安装包", "应用", "包"}) {
					continue
				}
			}
		}
		out = append(out, cand)
	}
	return out
}

func scanZHTargetCandidate(rest string) string {
	s := strings.TrimLeft(rest, " \t:：\"'「《【(")
	if s == "" {
		return ""
	}
	// Strip leading generic modifiers (e.g., "最新的", "当前", "手机里的").
	for {
		stripped := false
		lowS := strings.ToLower(s)
		for _, mod := range preflightZHLeadingModifiers {
			if strings.HasPrefix(lowS, mod) {
				s = strings.TrimLeft(s[len(mod):], " \t:：\"'「《【(")
				stripped = true
				break
			}
		}
		if !stripped || s == "" {
			break
		}
	}
	if s == "" {
		return ""
	}

	// Scan character-by-character until a punctuation/whitespace/boundary word is reached.
	var b strings.Builder
	i := 0
	prevWasASCII := false
	for i < len(s) {
		r, size := utf8.DecodeRuneInString(s[i:])
		if unicode.IsSpace(r) || strings.ContainsRune(",，。、;；!！?？()（）[]【】{}<>《》「」\"'\\/\n\r\t:：", r) {
			break
		}
		remLow := strings.ToLower(s[i:])
		if hitBoundaryWord(remLow, prevWasASCII) {
			break
		}
		b.WriteRune(r)
		prevWasASCII = isASCIIAlphaNum(r)
		i += size
	}

	cand := strings.Trim(b.String(), "._- ")
	if !isValidExtractedTarget(cand) {
		return ""
	}
	return cand
}

func hitBoundaryWord(remLow string, prevWasASCII bool) bool {
	for _, bw := range preflightZHBoundaryWords {
		if !strings.HasPrefix(remLow, bw) {
			continue
		}
		// For ASCII boundary words (like "apk", "app", "exe"), never slice inside an ASCII
		// identifier such as "MyCoolApp" or "AppleMusic".
		if !containsHan(bw) {
			if prevWasASCII {
				continue
			}
			afterIdx := len(bw)
			if afterIdx < len(remLow) && isASCIIAlphaNumByte(remLow[afterIdx]) {
				continue
			}
			return true
		}
		return true
	}
	return false
}

func extractVerbGuidedTargetsEN(text string) []string {
	if !strings.ContainsAny(text, " \t\n\r") {
		return nil
	}
	var out []string
	matches := preflightENVerbTargetRe.FindAllStringSubmatch(text, -1)
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		cand := strings.Trim(strings.TrimSpace(m[1]), ".,;:!?\"'()")
		hasPkgSuffix := len(m) > 2 && strings.TrimSpace(m[2]) != ""
		if !isValidExtractedTarget(cand) {
			continue
		}
		// Without an explicit app/pkg suffix noun (like "apk", "client"), require either
		// CamelCase/PascalCase/mixed-case, hyphen/underscore/dot, or capitalized proper noun
		// so regular English verbs/nouns don't trigger false positives.
		if !hasPkgSuffix && !looksLikeProperIdentifier(cand) {
			continue
		}
		out = append(out, cand)
	}
	return out
}

func looksLikeProperIdentifier(s string) bool {
	if strings.ContainsAny(s, "._-") {
		return true
	}
	hasUpper := false
	hasLower := false
	for _, r := range s {
		if unicode.IsUpper(r) {
			hasUpper = true
		}
		if unicode.IsLower(r) {
			hasLower = true
		}
	}
	return hasUpper && hasLower
}

func isValidExtractedTarget(cand string) bool {
	trimmed := strings.TrimSpace(cand)
	if trimmed == "" {
		return false
	}
	if preflightHeaderTokenRe.MatchString(trimmed) {
		return false
	}
	if isStopwordToken(trimmed) {
		return false
	}
	if containsHan(trimmed) {
		// Require at least 2 runes for Chinese app names (single Han character is too noisy).
		return utf8.RuneCountInString(trimmed) >= 2
	}
	// Pure ASCII: require >= 2 chars and at least one letter (reject pure numbers like "2026").
	if len(trimmed) < 2 {
		return false
	}
	hasLetter := false
	for _, r := range trimmed {
		if unicode.IsLetter(r) {
			hasLetter = true
			break
		}
	}
	return hasLetter
}

func isStopwordToken(raw string) bool {
	low := strings.ToLower(strings.TrimSpace(raw))
	if low == "" {
		return true
	}
	if _, ok := preflightStopwords[low]; ok {
		return true
	}
	if _, ok := preflightGenericMatchTokens[low]; ok {
		return true
	}
	return false
}

type identityProfile struct {
	Groups   map[string]struct{}
	ExactPkg map[string]struct{}
	Tokens   map[string]struct{}
}

func newIdentityProfile() identityProfile {
	return identityProfile{
		Groups:   make(map[string]struct{}),
		ExactPkg: make(map[string]struct{}),
		Tokens:   make(map[string]struct{}),
	}
}

func (p identityProfile) addText(raw string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return
	}
	low := strings.ToLower(trimmed)

	// Record reverse-DNS package IDs if present.
	for _, pkg := range preflightPkgIDRe.FindAllString(low, -1) {
		p.ExactPkg[pkg] = struct{}{}
	}
	if preflightPkgIDRe.MatchString(low) && !strings.ContainsAny(low, " \t/\\") {
		p.ExactPkg[low] = struct{}{}
	}

	// Record canonical alias groups.
	for g := range aliasGroupsForText(low) {
		p.Groups[g] = struct{}{}
	}

	// Strip file extension if it looks like a filename.
	ext := strings.ToLower(filepath.Ext(low))
	stem := low
	if ext != "" && len(ext) <= 8 && (inferPlatformFromPath(low) != "" || ext == ".so" || ext == ".zip") {
		stem = strings.TrimSuffix(low, ext)
	}

	// Tokenize into normalized alphanumeric/CJK segments.
	for _, tok := range tokenizeIdentity(stem) {
		if _, generic := preflightGenericMatchTokens[tok]; generic {
			continue
		}
		if _, stop := preflightStopwords[tok]; stop {
			continue
		}
		if containsHan(tok) {
			if utf8.RuneCountInString(tok) >= 2 {
				p.Tokens[tok] = struct{}{}
			}
		} else if len(tok) >= 2 && !isAllDigits(tok) {
			p.Tokens[tok] = struct{}{}
		}
	}
}

func buildBoundIdentityProfile(bound PreflightBoundTarget) identityProfile {
	p := newIdentityProfile()
	if !isGenericCaseName(bound.CaseName) {
		p.addText(bound.CaseName)
	}
	p.addText(bound.CasePackageName)
	p.addText(bound.FileName)
	if bound.FilePath != "" {
		// Only inspect the basename (avoid matching parent directories like /tmp/cap-demo/).
		p.addText(filepath.Base(bound.FilePath))
	}
	return p
}

func buildTargetsIdentityProfile(targets []string) identityProfile {
	p := newIdentityProfile()
	for _, t := range targets {
		p.addText(t)
	}
	return p
}

func buildVaultItemIdentityProfile(item PreflightVaultItem) identityProfile {
	p := newIdentityProfile()
	p.addText(item.Name)
	p.addText(item.FileName)
	p.addText(item.PackageName)
	if item.FilePath != "" {
		p.addText(filepath.Base(item.FilePath))
	}
	return p
}

func aliasGroupsForText(low string) map[string]struct{} {
	groups := make(map[string]struct{})
	if low == "" {
		return groups
	}
	for _, entry := range knownAppAliases {
		for _, alias := range entry.Aliases {
			if matchAliasInLowerText(low, alias) {
				groups[entry.Canonical] = struct{}{}
				break
			}
		}
	}
	return groups
}

func tokenizeIdentity(s string) []string {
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
	curKind := 0 // 0=none, 1=ascii-alnum, 2=han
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
		case isASCIIAlphaNum(r):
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

	// Also add compact joined ASCII stem (e.g. "uncrackable-level2" -> "uncrackablelevel2")
	// when the input consists of multiple non-generic ASCII parts.
	var joined strings.Builder
	partCount := 0
	for _, tok := range tokens {
		if !containsHan(tok) && !isAllDigits(tok) {
			if _, generic := preflightGenericMatchTokens[tok]; !generic {
				joined.WriteString(tok)
				partCount++
			}
		}
	}
	if partCount >= 2 && joined.Len() >= 4 {
		add(joined.String())
	}
	return tokens
}

func profileOverlapScore(a, b identityProfile) int {
	score := 0
	for pkg := range a.ExactPkg {
		if _, ok := b.ExactPkg[pkg]; ok {
			score += 120
		}
	}
	for g := range a.Groups {
		if _, ok := b.Groups[g]; ok {
			score += 100
		}
	}
	matchedExact := make(map[string]struct{})
	for tok := range a.Tokens {
		if _, ok := b.Tokens[tok]; ok {
			score += 60
			matchedExact[tok] = struct{}{}
		}
	}
	// Substring containment for versioned/abbreviated names (e.g. "capsignlab" vs "capsignlabdemo").
	for ta := range a.Tokens {
		if _, already := matchedExact[ta]; already {
			continue
		}
		if !isSubstantialToken(ta) {
			continue
		}
		for tb := range b.Tokens {
			if !isSubstantialToken(tb) {
				continue
			}
			if strings.Contains(ta, tb) || strings.Contains(tb, ta) {
				score += 30
				break
			}
		}
	}
	return score
}

func profilesOverlap(a, b identityProfile) bool {
	return profileOverlapScore(a, b) > 0
}

func isSubstantialToken(tok string) bool {
	if containsHan(tok) {
		return utf8.RuneCountInString(tok) >= 2
	}
	return len(tok) >= 4
}

func matchPreflightVaultItems(
	vaultItems []PreflightVaultItem,
	extractedProfile identityProfile,
	boundProfile identityProfile,
	requestedPlatform string,
	hasMissingOnDisk bool,
	hasPlatformMismatch bool,
	noTargetBound bool,
) []PreflightVaultItem {
	if len(vaultItems) == 0 {
		return []PreflightVaultItem{}
	}

	hasExtracted := len(extractedProfile.Groups) > 0 || len(extractedProfile.ExactPkg) > 0 || len(extractedProfile.Tokens) > 0
	hasBoundTokens := len(boundProfile.Groups) > 0 || len(boundProfile.ExactPkg) > 0 || len(boundProfile.Tokens) > 0

	type scoredItem struct {
		item  PreflightVaultItem
		score int
	}
	scored := make([]scoredItem, 0, len(vaultItems))

	for _, item := range vaultItems {
		if !item.ExistsOnDisk {
			continue
		}
		itemPlat := normalizePreflightPlatform(item.Platform)
		if itemPlat == "" && item.FilePath != "" {
			itemPlat = inferPlatformFromPath(item.FilePath)
		}
		itemProf := buildVaultItemIdentityProfile(item)

		score := 0
		switch {
		case hasExtracted:
			targetScore := profileOverlapScore(extractedProfile, itemProf)
			if targetScore <= 0 {
				continue
			}
			score += targetScore
			if requestedPlatform != "" && itemPlat != "" {
				if preflightPlatformsCompatible(itemPlat, requestedPlatform) {
					score += 25
				} else {
					score -= 40
				}
			}
		case hasPlatformMismatch && requestedPlatform != "":
			if !preflightPlatformsCompatible(itemPlat, requestedPlatform) {
				continue
			}
			score = 30
			if hasBoundTokens {
				score += profileOverlapScore(boundProfile, itemProf)
			}
		case hasMissingOnDisk && hasBoundTokens:
			targetScore := profileOverlapScore(boundProfile, itemProf)
			if targetScore <= 0 {
				continue
			}
			score += targetScore
		case noTargetBound && requestedPlatform != "":
			if !preflightPlatformsCompatible(itemPlat, requestedPlatform) {
				continue
			}
			score = 20
		default:
			continue
		}

		if score > 0 {
			scored = append(scored, scoredItem{item: item, score: score})
		}
	}

	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		if scored[i].item.FileSize != scored[j].item.FileSize {
			return scored[i].item.FileSize > scored[j].item.FileSize
		}
		return scored[i].item.ID < scored[j].item.ID
	})

	limit := len(scored)
	if limit > maxPreflightVaultMatches {
		limit = maxPreflightVaultMatches
	}
	out := make([]PreflightVaultItem, 0, limit)
	for i := 0; i < limit; i++ {
		out = append(out, scored[i].item)
	}
	return out
}

func normalizePreflightDeviceMatches(raw []PreflightDeviceMatch) []PreflightDeviceMatch {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]PreflightDeviceMatch, 0, len(raw))
	for _, m := range raw {
		pkg := strings.TrimSpace(m.PackageName)
		if pkg == "" {
			continue
		}
		serial := strings.TrimSpace(m.DeviceSerial)
		key := strings.ToLower(serial) + "\x00" + strings.ToLower(pkg)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, PreflightDeviceMatch{
			DeviceSerial: serial,
			DeviceModel:  strings.TrimSpace(m.DeviceModel),
			PackageName:  pkg,
			AppName:      strings.TrimSpace(m.AppName),
			Score:        m.Score,
		})
	}
	if len(out) == 0 {
		return nil
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].PackageName != out[j].PackageName {
			return out[i].PackageName < out[j].PackageName
		}
		return out[i].DeviceSerial < out[j].DeviceSerial
	})
	if len(out) > maxPreflightVaultMatches {
		out = out[:maxPreflightVaultMatches]
	}
	return out
}

func buildPreflightSuggestedActions(
	status string,
	intent PreflightIntent,
	bound PreflightBoundTarget,
	vaultMatches []PreflightVaultItem,
	deviceMatches []PreflightDeviceMatch,
	hasBoundIdentity bool,
	hasMissingOnDisk bool,
	hasTargetMismatch bool,
	hasPlatformMismatch bool,
	noTargetBound bool,
) []PreflightAction {
	effectivePlatform := intent.DetectedPlatform
	if effectivePlatform == "" {
		effectivePlatform = intent.RequestedPlatform
	}
	if effectivePlatform == "" {
		effectivePlatform = bound.Platform
	}

	if status == PreflightStatusReady {
		if hasBoundIdentity {
			return []PreflightAction{
				{
					ID:          PreflightActionContinueBound,
					LabelKey:    "preflight.actions.continueBoundBtn",
					Recommended: true,
					PackageID:   bound.PackageID,
					Platform:    bound.Platform,
				},
			}
		}
		return []PreflightAction{
			{
				ID:          PreflightActionFreshCaseResearch,
				LabelKey:    "preflight.actions.researchBtn",
				Recommended: true,
				Platform:    effectivePlatform,
			},
		}
	}

	actions := make([]PreflightAction, 0, 7)
	recommendedSet := false
	claimRecommended := func() bool {
		if recommendedSet {
			return false
		}
		recommendedSet = true
		return true
	}

	if len(vaultMatches) > 0 {
		top := vaultMatches[0]
		plat := normalizePreflightPlatform(top.Platform)
		if plat == "" {
			plat = effectivePlatform
		}
		actions = append(actions, PreflightAction{
			ID:          PreflightActionSelectVaultMatch,
			LabelKey:    "preflight.actions.vaultUseBtn",
			Recommended: claimRecommended(),
			PackageID:   top.ID,
			Platform:    plat,
		})
	}

	if len(deviceMatches) > 0 {
		top := deviceMatches[0]
		rec := len(vaultMatches) == 0 && claimRecommended()
		actions = append(actions, PreflightAction{
			ID:           PreflightActionPullDeviceMatch,
			LabelKey:     "preflight.actions.pullDeviceMatch",
			Recommended:  rec,
			PackageName:  top.PackageName,
			DeviceSerial: top.DeviceSerial,
			Platform:     "android",
		})
	}

	if intent.WantsDownload {
		dlURL := firstPreferredDownloadURL(intent.DownloadURLs)
		actions = append(actions, PreflightAction{
			ID:          PreflightActionDownloadPackage,
			LabelKey:    "preflight.actions.downloadEnqueueBtn",
			Recommended: claimRecommended(),
			DownloadURL: dlURL,
			Platform:    effectivePlatform,
		})
	}

	if effectivePlatform == "" || effectivePlatform == "android" || effectivePlatform == "ios" {
		actions = append(actions, PreflightAction{
			ID:          PreflightActionPullDevice,
			LabelKey:    "preflight.actions.pullDeviceBtn",
			Recommended: false,
			Platform:    effectivePlatform,
		})
	}

	actions = append(actions, PreflightAction{
		ID:          PreflightActionPickLocalFile,
		LabelKey:    "preflight.actions.pickLocalBtn",
		Recommended: claimRecommended(),
		Platform:    effectivePlatform,
	})

	if intent.WantsNewCase || hasTargetMismatch || hasPlatformMismatch || noTargetBound {
		actions = append(actions, PreflightAction{
			ID:          PreflightActionFreshCaseResearch,
			LabelKey:    "preflight.actions.researchBtn",
			Recommended: claimRecommended(),
			Platform:    effectivePlatform,
		})
	}

	if hasMissingOnDisk || hasTargetMismatch || hasPlatformMismatch {
		actions = append(actions, PreflightAction{
			ID:          PreflightActionUnbindAndContinue,
			LabelKey:    "preflight.actions.researchBtn",
			Recommended: false,
			Platform:    effectivePlatform,
		})
	}

	if hasBoundIdentity && !hasMissingOnDisk {
		actions = append(actions, PreflightAction{
			ID:          PreflightActionContinueBound,
			LabelKey:    "preflight.actions.continueBoundBtn",
			Recommended: claimRecommended(),
			PackageID:   bound.PackageID,
			Platform:    bound.Platform,
		})
	}

	return actions
}

func firstPreferredDownloadURL(urls []string) string {
	for _, u := range urls {
		if isPackageDownloadURL(u) {
			return u
		}
	}
	if len(urls) > 0 {
		return urls[0]
	}
	return ""
}

func suggestPreflightCaseName(intent PreflightIntent, goal string) string {
	// 1. Prefer canonical alias slug (e.g. "网易云音乐" -> "netease-cloudmusic").
	for _, t := range intent.ExtractedTargets {
		low := strings.ToLower(strings.TrimSpace(t))
		for _, entry := range knownAppAliases {
			for _, alias := range entry.Aliases {
				if matchAliasInLowerText(low, alias) {
					return entry.Canonical
				}
			}
		}
	}

	// 2. Fallback to cleaned slug from the first extracted target.
	for _, t := range intent.ExtractedTargets {
		slug := slugifyCaseTarget(t)
		if slug != "" {
			return slug
		}
	}

	// 3. Fallback to requested platform slug when only platform changed.
	if intent.RequestedPlatform != "" {
		return intent.RequestedPlatform + "-re-case"
	}

	// 4. Final fallback: bounded clean goal excerpt.
	cleanGoal := strings.Join(strings.Fields(strings.TrimSpace(goal)), " ")
	if utf8.RuneCountInString(cleanGoal) > 36 {
		count := 0
		for i := range cleanGoal {
			if count == 36 {
				cleanGoal = cleanGoal[:i]
				break
			}
			count++
		}
	}
	return strings.TrimSpace(cleanGoal)
}

func slugifyCaseTarget(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	// Strip known package file extension.
	ext := strings.ToLower(filepath.Ext(trimmed))
	if ext != "" && inferPlatformFromPath(trimmed) != "" {
		trimmed = strings.TrimSuffix(trimmed, filepath.Ext(trimmed))
	}

	// If reverse-DNS (e.g. com.acme.wallet), drop leading generic root segments.
	if strings.Contains(trimmed, ".") && !containsHan(trimmed) {
		parts := strings.Split(strings.ToLower(trimmed), ".")
		kept := make([]string, 0, len(parts))
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if len(kept) == 0 {
				if _, generic := preflightGenericMatchTokens[part]; generic {
					continue
				}
			}
			kept = append(kept, part)
		}
		if len(kept) > 0 {
			trimmed = strings.Join(kept, "-")
		}
	}

	var b strings.Builder
	lastDash := false
	for _, r := range trimmed {
		switch {
		case unicode.Is(unicode.Han, r):
			b.WriteRune(r)
			lastDash = false
		case isASCIIAlphaNum(r):
			b.WriteRune(unicode.ToLower(r))
			lastDash = false
		default:
			if b.Len() > 0 && !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

func buildPreflightSummary(status string, blocking bool, bound PreflightBoundTarget, issues []PreflightIssue) string {
	if status == PreflightStatusReady {
		if bound.FileName != "" {
			return fmt.Sprintf("Target %s is verified on disk and aligned with your goal.", bound.FileName)
		}
		return "Pre-flight check passed; ready to launch."
	}
	titles := make([]string, 0, len(issues))
	for _, iss := range issues {
		if t := strings.TrimSpace(iss.Title); t != "" {
			titles = append(titles, t)
		}
	}
	prefix := "Pre-flight clarification needed: "
	if blocking {
		prefix = "Pre-flight blocked: "
	}
	if len(titles) == 0 {
		return strings.TrimSpace(prefix)
	}
	return prefix + strings.Join(titles, "; ") + "."
}

func containsHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func isASCIIAlphaNum(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

func isASCIIAlphaNumByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isAllDigits(s string) bool {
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

func preflightContainsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func preflightHasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func preflightHasAnySuffix(s string, suffixes []string) bool {
	for _, suf := range suffixes {
		if strings.HasSuffix(s, suf) {
			return true
		}
	}
	return false
}

func preflightContainsAny(s string, substrs []string) bool {
	for _, sub := range substrs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
