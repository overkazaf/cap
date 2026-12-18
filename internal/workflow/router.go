package workflow

import (
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"
)

var (
	routerURLRe             = regexp.MustCompile(`https?://[^\s<>'"` + "`" + `\)\]\},;，。！？、）】》」』]+`)
	routerReverseDNSPkgRe   = regexp.MustCompile(`\b(?:com|org|net|cn|io|me|tv|cc|app|owasp|gov|edu|de|jp|kr|uk|fr|ru|in|sg|hk|tw)\.[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\b`)
	routerMacAppRe          = regexp.MustCompile(`(?i)(?:^|[\s/\\'"(\[])([A-Za-z0-9_\-]+\.app)(?:$|[\s'"\)\],.;，。！？])`)
	routerENFetchAcquireRe  = regexp.MustCompile(`(?i)\bfetch\s+(?:the\s+)?(?:latest|newest|official|new|https?://|(?:[A-Za-z0-9_.\-]+\s+){0,3}(?:apk|xapk|apks|ipa|exe|msi|dmg|installer|package|binary|client|app|bundle|wxapkg|asar)|(?:com|org|net|cn|io|me|tv|cc|app|owasp)\.[A-Za-z0-9_.]+)`)
	routerPlatMiniAppRe     = regexp.MustCompile(`(?:\.(?:wxapkg|ttapkg|qapkg)\b|\b(?:wxapkg|miniapp|mini-app|miniprogram|wxapp|v1mmwx)\b|微信小程序|支付宝小程序|抖音小程序|小程序|微信小游戏|app-service\.js)`)
	routerPlatIOSRe         = regexp.MustCompile(`(?:\.(?:ipa|mobileconfig|plist|xcarchive)\b|\b(?:ipa|ios|iphone|ipad|mach-o|macho|objc|objective-c|swift|simctl|mobileconfig|plist|fairplay|class-dump)\b|苹果客户端|苹果app|苹果包|苹果版|苹果端|苹果手机|ios端|ios版|ios包|info\.plist)`)
	routerPlatWindowsRe     = regexp.MustCompile(`(?:\.(?:exe|dll|msi|sys|ocx)\b|\b(?:windows|win32|win64|win10|win11|pe32|pe64|winhttp|wininet|x64dbg|exe|dll|msi)\b|pc端|pc版|电脑版|电脑客户端|windows客户端|windows版|windows端|pe文件|可执行程序)`)
	routerPlatMacOSRe       = regexp.MustCompile(`(?:\.(?:dmg|pkg|dylib)\b|\b(?:macos|mac\s*os|osx|darwin|dmg|dylib|codesign|otool)\b|mac版|mac端|mac客户端|苹果电脑)`)
	routerPlatDesktopRe     = regexp.MustCompile(`(?:\.(?:asar|appimage|deb|rpm)\b|\b(?:desktop|electron|asar|tauri|cef)\b|桌面端|桌面版|桌面客户端|桌面|pc客户端)`)
	routerPlatAndroidRe     = regexp.MustCompile(`(?:\.(?:apk|xapk|apks|dex|so|aar)\b|\b(?:apk|xapk|apks|android|dex|smali|jadx|jni|unidbg|adb)\b|安卓版|安卓端|安卓|apk包)`)
	routerPlatWebStrongRe   = regexp.MustCompile(`(?:\.(?:har|wasm)\b|\b(?:web|webapp|web\s+app|web\s+client|h5|browser\s+js|webpack|wasm|xhr|har|frontend\s+js)\b|网页版|网页端|网页|web端|h5页面|浏览器端|浏览器|前端js|前端|js逆向|网站|抓包流量|纯流量)`)
	routerPlatWebSoftWordRe = regexp.MustCompile(`(?i)\b(?:cookie|fetch|traffic|pcap|charles|mitm|burp|curl|screenshot|screenshots)\b`)
)

// DetectPlatformHint deterministically resolves the target platform across
// explicit goal cues (EN & ZH), explicit platform input, and targetPath file extensions.
// Returns one of "windows", "macos", "desktop", "ios", "android", "miniapp", "web", or "".
func DetectPlatformHint(platform, goal, targetPath string) string {
	normPlat := normalizeRouterPlatform(platform)
	if normPlat == "auto" {
		normPlat = ""
	}
	if normPlat == "traffic" {
		normPlat = "web"
	}

	// 1. Explicit strong platform cues in goal text (or package download URLs in goal).
	if goalPlat, _ := detectStrongPlatformFromGoal(goal); goalPlat != "" {
		return goalPlat
	}

	// 2. Explicit platform argument (refine generic "desktop" via targetPath extension if possible).
	extPlat := inferRouterPlatformFromPath(targetPath)
	if normPlat != "" {
		if normPlat == "desktop" && (extPlat == "windows" || extPlat == "macos") {
			return extPlat
		}
		return normPlat
	}

	// 3. Target file path extension fallback.
	if extPlat != "" {
		return extPlat
	}

	// 4. Soft web/traffic cues in goal when no explicit native platform or binary path is present.
	if hasSoftWebGoalCue(goal) {
		return "web"
	}

	return ""
}

// RecommendWorkflows ranks matching built-in and custom workflows based on
// intent kind, target platform, free-text goal cues, and binary hardening hints.
func RecommendWorkflows(defs []WorkflowDef, intentKind, platform, goal string, hasHardening bool) []WorkflowRecommendation {
	return RecommendWorkflowsWithTarget(defs, intentKind, platform, goal, "", hasHardening)
}

// RecommendWorkflowsWithTarget ranks matching built-in and custom workflows using
// intent kind, platform, free-text goal, optional targetPath extension cues, and hardening hints.
// Platform alignment is the dominant #1 ranking factor so cross-platform workflows never
// outrank the matched platform's dedicated workflow.
func RecommendWorkflowsWithTarget(defs []WorkflowDef, intentKind, platform, goal, targetPath string, hasHardening bool) []WorkflowRecommendation {
	if len(defs) == 0 {
		return []WorkflowRecommendation{}
	}

	normIntent := strings.ToLower(strings.TrimSpace(intentKind))
	detectedPlatform := DetectPlatformHint(platform, goal, targetPath)
	lowGoal := strings.ToLower(strings.TrimSpace(goal))
	asciiTokens := extractASCIITokens(lowGoal)

	// Extract domain cues carefully (ASCII short keywords use exact token match to avoid false positives).
	writeupCue := containsAnySubstring(lowGoal, "报告", "文档", "论文", "总结报告", "技术报告", "分析报告", "逆向报告") ||
		containsAnyToken(asciiTokens, "writeup", "write-up", "report", "paper", "arxiv", "documentation")

	hardeningCue := hasHardening ||
		containsAnySubstring(lowGoal, "加固", "脱壳", "反调试", "动态调试", "注入", "混淆", "壳") ||
		containsAnyToken(asciiTokens, "vmp", "ollvm", "frida", "unidbg", "qiling", "hook", "hooking", "jiagu", "secneo", "bangcle", "ijiami", "dexguard", "packed", "hardened", "anti-debug", "antidebug")

	goalWithoutNegatedBinary := stripNegatedBinaryPhrases(lowGoal)
	binaryTokens := extractASCIITokens(goalWithoutNegatedBinary)
	binaryCue := containsAnySubstring(goalWithoutNegatedBinary, "安装包", "客户端", "反编译", "二进制", ".apk", ".xapk", ".apks", ".dex", ".so", ".ipa", ".exe", ".dll", ".asar", ".dmg", ".msi", ".wxapkg") ||
		containsAnyToken(binaryTokens, "apk", "xapk", "apks", "dex", "elf", "so", "jadx", "smali", "ipa", "mach-o", "macho", "exe", "pe", "dll", "asar", "dmg", "msi", "wxapkg")

	explicitTrafficCue := detectedPlatform == "web" ||
		containsAnySubstring(lowGoal, "流量", "截图", "抓包", "请求包", "数据包", "无包", "没有安装包", "无安装包", "只有流量", "只有截图", "纯流量", "抓包流量") ||
		containsAnyToken(asciiTokens, "har", "pcap", "charles", "mitm", "burp", "curl", "traffic", "screenshot", "screenshots")

	trafficWithoutBinaryCue := (explicitTrafficCue || normIntent == "research_only") &&
		!binaryCue &&
		!isDesktopPlatform(detectedPlatform) &&
		detectedPlatform != "ios" &&
		detectedPlatform != "miniapp" &&
		detectedPlatform != "android" &&
		!hardeningCue

	type scoredRec struct {
		rec      WorkflowRecommendation
		rawScore int
	}

	scored := make([]scoredRec, 0, len(defs))
	for _, def := range defs {
		score := 15
		var reasons []string

		loopCapable := def.LoopPolicy.Enabled && hasLoopBackEdge(def)
		if loopCapable {
			score += 5
		}

		// 1. Platform alignment (dominant #1 ranking factor).
		if detectedPlatform != "" {
			primary, supported := matchWorkflowPlatform(def, detectedPlatform)
			switch {
			case primary:
				score += 60
				reasons = append(reasons, "Matches target platform "+detectedPlatform)
			case supported:
				if def.Category == "writeup" {
					score += 20
					reasons = append(reasons, "Supports target platform "+detectedPlatform)
				} else if def.Category == "traffic" && trafficWithoutBinaryCue {
					score += 55
					reasons = append(reasons, "Supports binary-free traffic analysis for "+detectedPlatform)
				} else {
					score += 5
				}
			default:
				score -= 45
			}
		}

		// 2. Intent alignment.
		if normIntent != "" && slices.Contains(def.IntentKinds, normIntent) {
			score += 15
			reasons = append(reasons, "Fits "+normIntent+" intent")
		}

		// 3. Domain-specific signal boosts.
		switch {
		case writeupCue:
			if def.ID == PresetFullREWriteup || def.Category == "writeup" || hasNodeKind(def, NodeKindREWriteup) {
				score += 75
				reasons = append(reasons, "Includes end-to-end RE analysis and automated RE Writeup generation")
			}
		case isDesktopPlatform(detectedPlatform):
			if def.ID == PresetDesktopPEASAR || def.Category == "desktop" ||
				(def.Category != "writeup" && def.Category != "traffic" && hasAnyPlatform(def.Platforms, "windows", "macos", "desktop")) {
				score += 25
				reasons = append(reasons, "Tailored for Desktop PE / macOS / Electron ASAR reverse engineering")
			}
		case detectedPlatform == "ios":
			if def.ID == PresetIOSMachOProtocol || def.Category == "ios" ||
				(def.Category != "writeup" && def.Category != "traffic" && slices.Contains(def.Platforms, "ios")) {
				score += 25
				reasons = append(reasons, "Tailored for iOS IPA / Mach-O and ObjC-Swift protocol recovery")
			}
		case detectedPlatform == "miniapp":
			if def.ID == PresetMiniAppWXAPKG || def.Category == "miniapp" ||
				(def.Category != "writeup" && def.Category != "traffic" && slices.Contains(def.Platforms, "miniapp")) {
				score += 25
				reasons = append(reasons, "Tailored for WXAPKG unpack and MiniApp JS sign recovery")
			}
		case detectedPlatform == "web" || trafficWithoutBinaryCue:
			if def.ID == PresetTrafficProtocolDirect || def.Category == "traffic" {
				score += 30
				reasons = append(reasons, "Tailored for Web / H5 / traffic-direct protocol and signature restoration")
			} else if hasNodeKind(def, NodeKindStaticRE) || hasNodeKind(def, NodeKindAcquirePkg) {
				score -= 10
			}
		case hardeningCue:
			if def.ID == PresetAndroidHardenedHybrid || hasNodeKinds(def, NodeKindDynamicHook, NodeKindEmulate) {
				score += 38
				reasons = append(reasons, "Includes Frida dynamic hooking and native emulation for hardened targets")
			} else if def.ID == PresetAndroidOneShotSign {
				score -= 8
			}
		default:
			// Default Android or general sign-recovery path.
			if detectedPlatform == "android" || detectedPlatform == "" {
				if def.ID == PresetAndroidOneShotSign {
					score += 25
					reasons = append(reasons, "Default Android static analysis, algorithm restore, and parity loop")
				} else if def.Category == "android" && def.ID != PresetAndroidHardenedHybrid {
					score += 15
				}
			}
		}

		// 4. Custom workflow lexical match so user-tailored workflows surface cleanly (within matching platform).
		if !def.Builtin && lowGoal != "" {
			matches := countGoalMatches(lowGoal, asciiTokens, def.Name+" "+def.Description+" "+def.Category)
			if matches > 0 {
				boost := matches * 12
				if boost > 30 {
					boost = 30
				}
				score += boost
				reasons = append(reasons, "Custom workflow matches mission keywords")
			}
		}

		rawScore := score
		clamped := clampInt(score, 0, 100)
		reason := "General reverse engineering workflow"
		if len(reasons) > 0 {
			reason = strings.Join(reasons, "; ")
		}

		platforms := []string{}
		if len(def.Platforms) > 0 {
			platforms = append([]string(nil), def.Platforms...)
		}

		scored = append(scored, scoredRec{
			rawScore: rawScore,
			rec: WorkflowRecommendation{
				WorkflowID:   def.ID,
				WorkflowName: def.Name,
				Description:  def.Description,
				Reason:       reason,
				Score:        clamped,
				LoopCapable:  loopCapable,
				NodeCount:    len(def.Nodes),
				Platforms:    platforms,
				Builtin:      def.Builtin,
			},
		})
	}

	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].rawScore != scored[j].rawScore {
			return scored[i].rawScore > scored[j].rawScore
		}
		if scored[i].rec.Builtin != scored[j].rec.Builtin {
			return scored[i].rec.Builtin
		}
		return scored[i].rec.WorkflowID < scored[j].rec.WorkflowID
	})

	recs := make([]WorkflowRecommendation, len(scored))
	for i, s := range scored {
		recs[i] = s.rec
	}
	return recs
}

func matchWorkflowPlatform(def WorkflowDef, detectedPlatform string) (primary bool, supported bool) {
	if detectedPlatform == "" || len(def.Platforms) == 0 {
		return false, false
	}

	exact := slices.Contains(def.Platforms, detectedPlatform)
	desktopMatch := isDesktopPlatform(detectedPlatform) && hasAnyPlatform(def.Platforms, "windows", "macos", "desktop")
	webTrafficMatch := (detectedPlatform == "web" || detectedPlatform == "traffic") && hasAnyPlatform(def.Platforms, "web", "traffic")
	if !exact && !desktopMatch && !webTrafficMatch {
		return false, false
	}

	// Primary match: dedicated single/family platform workflow OR first-listed canonical platform.
	if len(def.Platforms) <= 3 {
		return true, true
	}
	if def.Platforms[0] == detectedPlatform {
		return true, true
	}
	if (detectedPlatform == "web" || detectedPlatform == "traffic") && (def.Platforms[0] == "web" || def.Platforms[0] == "traffic" || def.Category == "traffic") {
		return true, true
	}
	if isDesktopPlatform(detectedPlatform) && def.Category == "desktop" {
		return true, true
	}
	return false, true
}

func detectStrongPlatformFromGoal(goal string) (string, []string) {
	trimmed := strings.TrimSpace(goal)
	if trimmed == "" {
		return "", nil
	}

	// Inspect download URLs for package file extensions separately so URL hostnames like
	// "https://web.example.com/app.apk" do not cause false web cues.
	urls := routerURLRe.FindAllString(trimmed, -1)
	noURLs := routerURLRe.ReplaceAllString(trimmed, " ")
	cleanText := stripNegatedBinaryPhrases(strings.ToLower(noURLs))
	rawNoURLs := stripNegatedBinaryPhrases(noURLs)

	var found []string
	add := func(p string) {
		if p != "" && !slices.Contains(found, p) {
			found = append(found, p)
		}
	}

	// Priority order: miniapp -> macos -> windows -> ios -> desktop -> android -> web.
	if routerPlatMiniAppRe.MatchString(cleanText) {
		add("miniapp")
	}
	if routerPlatMacOSRe.MatchString(cleanText) || (strings.Contains(cleanText, ".app") && hasRouterNonReverseDNSMacApp(rawNoURLs)) {
		add("macos")
	}
	// Strip "苹果电脑" before testing generic Chinese "电脑版"/"电脑客户端" cues so macOS prompts never match windows.
	winCleanText := strings.ReplaceAll(cleanText, "苹果电脑", " ")
	if routerPlatWindowsRe.MatchString(winCleanText) {
		add("windows")
	}
	if routerPlatIOSRe.MatchString(cleanText) {
		add("ios")
	}
	if routerPlatDesktopRe.MatchString(cleanText) {
		add("desktop")
	}
	if routerPlatAndroidRe.MatchString(cleanText) {
		add("android")
	}
	if routerPlatWebStrongRe.MatchString(cleanText) {
		add("web")
	}

	// Check URLs for package file extensions.
	for _, rawURL := range urls {
		if parsed, err := url.Parse(strings.TrimRight(rawURL, ".,;:!?)]}>\"'")); err == nil && parsed != nil {
			if extPlat := inferRouterPlatformFromPath(parsed.Path); extPlat != "" {
				add(extPlat)
			}
		}
	}

	if len(found) == 0 {
		return "", nil
	}
	return found[0], found
}

func hasSoftWebGoalCue(goal string) bool {
	trimmed := strings.TrimSpace(goal)
	if trimmed == "" {
		return false
	}
	noURLs := routerURLRe.ReplaceAllString(trimmed, " ")
	low := strings.ToLower(noURLs)
	if containsAnySubstring(low, "流量", "抓包", "截图", "请求包", "数据包", "无包", "没有安装包", "无安装包", "只有流量", "只有截图") {
		return true
	}
	strippedFetchAcquire := routerENFetchAcquireRe.ReplaceAllString(noURLs, " ")
	return routerPlatWebSoftWordRe.MatchString(strippedFetchAcquire)
}

func hasRouterNonReverseDNSMacApp(text string) bool {
	matches := routerMacAppRe.FindAllStringSubmatch(text, -1)
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		tok := strings.TrimSpace(m[1])
		if routerReverseDNSPkgRe.MatchString(tok) {
			continue
		}
		return true
	}
	return false
}

func inferRouterPlatformFromPath(targetPath string) string {
	trimmed := strings.TrimSpace(targetPath)
	if trimmed == "" {
		return ""
	}
	ext := strings.ToLower(strings.TrimSpace(filepath.Ext(trimmed)))
	switch ext {
	case ".exe", ".dll", ".msi", ".sys", ".ocx":
		return "windows"
	case ".app", ".dmg", ".pkg", ".dylib":
		return "macos"
	case ".asar", ".appimage", ".deb", ".rpm":
		return "desktop"
	case ".ipa", ".xcarchive":
		return "ios"
	case ".wxapkg", ".ttapkg", ".qapkg":
		return "miniapp"
	case ".har", ".wasm", ".html", ".htm", ".js", ".mjs", ".cjs":
		return "web"
	case ".apk", ".xapk", ".apks", ".so", ".dex", ".aar":
		return "android"
	default:
		return ""
	}
}

func stripNegatedBinaryPhrases(lowGoal string) string {
	negations := []string{
		"没有安装包", "无安装包", "不提供安装包", "没有apk", "无apk", "不分析apk", "不拆包",
		"没有ipa", "无ipa", "没有exe", "无exe",
		"without apk", "no apk", "without binary", "no binary", "without package", "no package",
		"binary-free", "binary free",
	}
	out := lowGoal
	for _, neg := range negations {
		out = strings.ReplaceAll(out, neg, " ")
	}
	return out
}

func normalizeRouterPlatform(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "android", "apk", "xapk", "apks":
		return "android"
	case "win", "win32", "win64", "win10", "win11", "windows", "pe", "pe32", "pe64", "exe", "dll", "msi":
		return "windows"
	case "mac", "macos", "mac os", "osx", "darwin", "dmg", "pkg":
		return "macos"
	case "desktop", "electron", "asar", "pc", "linux":
		return "desktop"
	case "ios", "ipa", "iphone", "ipad", "macho", "mach-o":
		return "ios"
	case "miniapp", "mini-app", "miniprogram", "wxapkg", "wxapp", "wechat-miniapp":
		return "miniapp"
	case "web", "h5", "http", "https", "browser", "js", "traffic", "har", "pcap", "protocol":
		return "web"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func isDesktopPlatform(p string) bool {
	return p == "windows" || p == "macos" || p == "desktop"
}

func hasAnyPlatform(platforms []string, targets ...string) bool {
	for _, t := range targets {
		if slices.Contains(platforms, t) {
			return true
		}
	}
	return false
}

func hasLoopBackEdge(def WorkflowDef) bool {
	for _, e := range def.Edges {
		if e.Kind == EdgeKindLoopBack {
			return true
		}
	}
	return false
}

func hasNodeKind(def WorkflowDef, kind WorkflowNodeKind) bool {
	for _, n := range def.Nodes {
		if n.Kind == kind {
			return true
		}
	}
	return false
}

func hasNodeKinds(def WorkflowDef, kinds ...WorkflowNodeKind) bool {
	for _, k := range kinds {
		if !hasNodeKind(def, k) {
			return false
		}
	}
	return true
}

func extractASCIITokens(s string) map[string]struct{} {
	tokens := make(map[string]struct{})
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tok := strings.Trim(cur.String(), "-")
			if tok != "" {
				tokens[tok] = struct{}{}
			}
			cur.Reset()
		}
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return tokens
}

func containsAnyToken(tokens map[string]struct{}, keys ...string) bool {
	for _, k := range keys {
		if _, ok := tokens[k]; ok {
			return true
		}
	}
	return false
}

func containsAnySubstring(s string, subs ...string) bool {
	for _, sub := range subs {
		if sub != "" && strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func countGoalMatches(lowGoal string, goalTokens map[string]struct{}, haystack string) int {
	lowHay := strings.ToLower(haystack)
	hayTokens := extractASCIITokens(lowHay)
	stopWords := map[string]struct{}{
		"the": {}, "and": {}, "for": {}, "with": {}, "from": {}, "this": {}, "that": {},
		"app": {}, "api": {}, "sign": {}, "workflow": {}, "custom": {}, "copy": {}, "reverse": {},
	}
	matched := 0
	for tok := range hayTokens {
		if len(tok) < 3 {
			continue
		}
		if _, stop := stopWords[tok]; stop {
			continue
		}
		if _, ok := goalTokens[tok]; ok {
			matched++
		}
	}
	// Also match CJK terms of length >= 2.
	var cjk strings.Builder
	checkCJK := func() {
		term := cjk.String()
		if len([]rune(term)) >= 2 && strings.Contains(lowGoal, term) {
			matched++
		}
		cjk.Reset()
	}
	for _, r := range lowHay {
		if unicode.Is(unicode.Han, r) {
			cjk.WriteRune(r)
		} else {
			checkCJK()
		}
	}
	checkCJK()
	return matched
}
