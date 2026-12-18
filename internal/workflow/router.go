package workflow

import (
	"slices"
	"sort"
	"strings"
	"unicode"
)

// RecommendWorkflows ranks matching built-in and custom workflows based on
// intent kind, target platform, free-text goal cues, and binary hardening hints.
func RecommendWorkflows(defs []WorkflowDef, intentKind, platform, goal string, hasHardening bool) []WorkflowRecommendation {
	if len(defs) == 0 {
		return []WorkflowRecommendation{}
	}

	normIntent := strings.ToLower(strings.TrimSpace(intentKind))
	normPlatform := normalizeRouterPlatform(platform)
	lowGoal := strings.ToLower(strings.TrimSpace(goal))
	asciiTokens := extractASCIITokens(lowGoal)

	// Extract domain cues carefully (ASCII short keywords use exact token match to avoid false positives).
	writeupCue := containsAnySubstring(lowGoal, "报告", "文档", "论文", "总结报告", "技术报告", "分析报告", "逆向报告") ||
		containsAnyToken(asciiTokens, "writeup", "write-up", "report", "paper", "arxiv", "documentation")

	hardeningCue := hasHardening ||
		containsAnySubstring(lowGoal, "加固", "脱壳", "反调试", "动态调试", "注入", "混淆", "壳") ||
		containsAnyToken(asciiTokens, "vmp", "ollvm", "frida", "unidbg", "qiling", "hook", "hooking", "jiagu", "secneo", "bangcle", "ijiami", "dexguard", "packed", "hardened", "anti-debug", "antidebug")

	desktopCue := normPlatform == "windows" || normPlatform == "macos" || normPlatform == "desktop" ||
		containsAnySubstring(lowGoal, "桌面", "pc端", "pc客户端", "windows端", "mac端", "pe文件", ".exe", ".dll", ".asar", ".dmg", ".msi") ||
		containsAnyToken(asciiTokens, "exe", "pe", "asar", "electron", "windows", "win32", "win64", "macos", "darwin", "dmg", "msi", "dll", "desktop", "tauri", "cef")

	iosCue := normPlatform == "ios" ||
		containsAnySubstring(lowGoal, "苹果", ".ipa", "mach-o", "objective-c", "info.plist") ||
		containsAnyToken(asciiTokens, "ipa", "ios", "mach-o", "macho", "objc", "swift", "plist", "iphone", "ipad", "dylib")

	miniappCue := normPlatform == "miniapp" ||
		containsAnySubstring(lowGoal, "小程序", "微信小游戏", ".wxapkg", "app-service.js") ||
		containsAnyToken(asciiTokens, "wxapkg", "miniapp", "mini-app", "miniprogram", "wx")

	goalWithoutNegatedBinary := stripNegatedBinaryPhrases(lowGoal)
	binaryTokens := extractASCIITokens(goalWithoutNegatedBinary)
	binaryCue := containsAnySubstring(goalWithoutNegatedBinary, "安装包", "客户端", "反编译", "二进制", ".apk", ".xapk", ".apks", ".dex", ".so", ".ipa", ".exe", ".dll", ".asar", ".dmg", ".msi", ".wxapkg") ||
		containsAnyToken(binaryTokens, "apk", "xapk", "apks", "dex", "elf", "so", "jadx", "smali", "ipa", "mach-o", "macho", "exe", "pe", "dll", "asar", "dmg", "msi", "wxapkg")

	explicitTrafficCue := normPlatform == "web" || normPlatform == "traffic" ||
		containsAnySubstring(lowGoal, "流量", "截图", "抓包", "请求包", "数据包", "无包", "没有安装包", "无安装包", "只有流量", "只有截图") ||
		containsAnyToken(asciiTokens, "har", "pcap", "charles", "mitm", "burp", "curl", "traffic", "screenshot", "screenshots")

	trafficWithoutBinaryCue := (explicitTrafficCue || normIntent == "research_only") &&
		!binaryCue && !desktopCue && !iosCue && !miniappCue && !hardeningCue && normPlatform != "android"

	androidCue := normPlatform == "android" ||
		containsAnySubstring(goalWithoutNegatedBinary, "安卓", ".apk", ".xapk", ".apks", ".so", "jni") ||
		containsAnyToken(binaryTokens, "android", "apk", "xapk", "apks", "dex", "jadx", "smali", "jni", "adb")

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

		// 1. Platform alignment.
		if normPlatform != "" {
			if slices.Contains(def.Platforms, normPlatform) {
				score += 25
				reasons = append(reasons, "Matches target platform "+normPlatform)
			} else if isDesktopPlatform(normPlatform) && hasAnyPlatform(def.Platforms, "windows", "macos", "desktop") {
				score += 22
				reasons = append(reasons, "Matches desktop platform family")
			} else if !(trafficWithoutBinaryCue && def.Category == "traffic") {
				score -= 15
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
				score += 45
				reasons = append(reasons, "Includes end-to-end RE analysis and automated RE Writeup generation")
			}
		case desktopCue && !iosCue && !miniappCue:
			if def.ID == PresetDesktopPEASAR || def.Category == "desktop" ||
				(def.Category != "writeup" && def.Category != "traffic" && hasAnyPlatform(def.Platforms, "windows", "macos", "desktop")) {
				score += 35
				reasons = append(reasons, "Tailored for Desktop PE / Electron ASAR reverse engineering")
			}
		case iosCue && !desktopCue && !miniappCue:
			if def.ID == PresetIOSMachOProtocol || def.Category == "ios" ||
				(def.Category != "writeup" && def.Category != "traffic" && slices.Contains(def.Platforms, "ios")) {
				score += 35
				reasons = append(reasons, "Tailored for iOS IPA / Mach-O and ObjC-Swift protocol recovery")
			}
		case miniappCue:
			if def.ID == PresetMiniAppWXAPKG || def.Category == "miniapp" ||
				(def.Category != "writeup" && def.Category != "traffic" && slices.Contains(def.Platforms, "miniapp")) {
				score += 35
				reasons = append(reasons, "Tailored for WXAPKG unpack and MiniApp JS sign recovery")
			}
		case hardeningCue:
			if def.ID == PresetAndroidHardenedHybrid || hasNodeKinds(def, NodeKindDynamicHook, NodeKindEmulate) {
				score += 38
				reasons = append(reasons, "Includes Frida dynamic hooking and native emulation for hardened targets")
			} else if def.ID == PresetAndroidOneShotSign {
				score -= 8
			}
		case trafficWithoutBinaryCue:
			if def.ID == PresetTrafficProtocolDirect || def.Category == "traffic" {
				score += 40
				reasons = append(reasons, "Binary-free traffic/screenshot CryptoLab restoration and live parity loop")
			} else if hasNodeKind(def, NodeKindStaticRE) || hasNodeKind(def, NodeKindAcquirePkg) {
				score -= 10
			}
		default:
			// Default Android or general sign-recovery path.
			if androidCue || normPlatform == "" {
				if def.ID == PresetAndroidOneShotSign {
					score += 25
					reasons = append(reasons, "Default Android static analysis, algorithm restore, and parity loop")
				} else if def.Category == "android" && def.ID != PresetAndroidHardenedHybrid {
					score += 15
				}
			}
		}

		// 4. Custom workflow lexical match so user-tailored workflows surface cleanly.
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

func stripNegatedBinaryPhrases(lowGoal string) string {
	negations := []string{
		"没有安装包", "无安装包", "不提供安装包", "没有apk", "无apk", "不分析apk", "不拆包",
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
	case "win", "win32", "win64", "windows", "pe", "exe":
		return "windows"
	case "mac", "macos", "osx", "darwin", "dmg":
		return "macos"
	case "desktop", "electron", "asar", "pc":
		return "desktop"
	case "ios", "ipa", "iphone", "ipad", "macho", "mach-o":
		return "ios"
	case "miniapp", "mini-app", "miniprogram", "wxapkg", "wechat-miniapp":
		return "miniapp"
	case "web", "http", "https":
		return "web"
	case "traffic", "har", "pcap", "protocol":
		return "traffic"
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
