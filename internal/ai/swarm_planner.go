package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// UsageScopeSwarmPlanner identifies Master AI task decomposition calls in UsageStore telemetry.
	UsageScopeSwarmPlanner = "swarm_planner"

	maxSwarmPlannerContextBytes = 12 * 1024
)

// SwarmTaskPlanRequest describes the operator's mission goal and hydrated Case context
// used by the Master Commander to decompose work across specialist swarm lanes.
type SwarmTaskPlanRequest struct {
	CaseID             string   `json:"case_id,omitempty"`
	Goal               string   `json:"goal"`
	TargetPlatform     string   `json:"target_platform,omitempty"` // android | web | ios | miniapp | desktop
	Roles              []string `json:"roles,omitempty"`
	CaseContextSummary string   `json:"case_context_summary,omitempty"`
	TargetAPK          string   `json:"target_apk,omitempty"`
	PackageName        string   `json:"package_name,omitempty"`
	DeviceSerial       string   `json:"device_serial,omitempty"`
	Locale             string   `json:"locale,omitempty"`
}

// SwarmTaskPlanResult holds the structured per-module task split produced by
// Master Commander planning (either LLM-generated or deterministic platform fallback).
type SwarmTaskPlanResult struct {
	Goal            string            `json:"goal"`
	Summary         string            `json:"summary"`
	RecommendedMode string            `json:"recommended_mode"` // "adaptive" | "staged" | "concurrent"
	RoleTasks       map[string]string `json:"role_tasks"`
	RoleRationales  map[string]string `json:"role_rationales"`
	Model           string            `json:"model,omitempty"`
	Fallback        bool              `json:"fallback"`
	LatencyMs       int64             `json:"latency_ms"`
}

// PlanTasks decomposes a high-level reverse engineering objective into concrete,
// role-scoped sub-module assignments for the Swarm Master Console. When an active
// AI profile is configured and reachable, it invokes CompleteResilient and records
// UsageStore telemetry under Scope="swarm_planner"; when offline, unconfigured, or
// if the LLM response is malformed, it returns a deterministic platform-aware split.
func (r *SwarmRunner) PlanTasks(ctx context.Context, req SwarmTaskPlanRequest) (*SwarmTaskPlanResult, error) {
	if r == nil {
		return nil, errors.New("swarm runner is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	start := time.Now()
	cfg := r.getConfigSafe()
	redact := cfg.RedactSecrets

	goal := strings.TrimSpace(req.Goal)
	if goal == "" {
		return nil, errors.New("goal is required")
	}
	if redact {
		goal, _ = RedactSecrets(goal)
	}

	locale := NormalizeLocale(req.Locale)
	platform := normalizePlannerPlatform(req.TargetPlatform, goal, req.CaseContextSummary, req.TargetAPK, req.PackageName, req.DeviceSerial)
	roleSpecs := resolvePlannerRoleSpecs(req.Roles)

	det := buildDeterministicSwarmTaskPlan(goal, platform, roleSpecs, req, locale, redact)

	profile, pErr := r.resolveSingleProfile("")
	if pErr != nil || r.client == nil {
		det.LatencyMs = time.Since(start).Milliseconds()
		return det, nil
	}

	profileSecrets := collectProfileSecrets(profile)
	sysPrompt := buildSwarmPlannerSystemPrompt(roleSpecs, locale)
	userPrompt := buildSwarmPlannerUserPrompt(goal, platform, roleSpecs, req, redact)

	llmStart := time.Now()
	comp, err := r.client.CompleteResilient(ctx, effectiveSwarmTurnProfile(profile, 0), sysPrompt, userPrompt, RetryPolicy{
		MaxRetries:    2,
		BaseDelay:     r.retryBaseDelay,
		MaxDelay:      r.retryMaxDelay,
		MinTimeoutSec: 45,
	})
	llmLatencyMs := time.Since(llmStart).Milliseconds()

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	if err != nil {
		r.recordUsage(UsageRecord{
			Kind:      UsageKindSwarm,
			ProfileID: profile.ID,
			Provider:  profile.Provider,
			Model:     profile.Model,
			CaseID:    strings.TrimSpace(req.CaseID),
			Scope:     UsageScopeSwarmPlanner,
			Label:     "swarm master task planner",
			LatencyMs: llmLatencyMs,
			Success:   false,
		})
		det.LatencyMs = time.Since(start).Milliseconds()
		return det, nil
	}

	r.recordUsage(UsageRecord{
		Kind:             UsageKindSwarm,
		ProfileID:        profile.ID,
		Provider:         profile.Provider,
		Model:            profile.Model,
		CaseID:           strings.TrimSpace(req.CaseID),
		Scope:            UsageScopeSwarmPlanner,
		Label:            "swarm master task planner",
		PromptTokens:     comp.PromptTokens,
		CompletionTokens: comp.CompletionTokens,
		TotalTokens:      comp.PromptTokens + comp.CompletionTokens,
		LatencyMs:        llmLatencyMs,
		Success:          true,
	})

	parsed, parseErr := parseSwarmTaskPlanJSON(comp.Content, roleSpecs, redact, profileSecrets)
	if parseErr != nil {
		det.LatencyMs = time.Since(start).Milliseconds()
		return det, nil
	}

	// Ensure every requested role has a concrete task and rationale (backfill any omission from deterministic split).
	for _, spec := range roleSpecs {
		if strings.TrimSpace(parsed.RoleTasks[spec.Role]) == "" {
			parsed.RoleTasks[spec.Role] = det.RoleTasks[spec.Role]
		}
		if strings.TrimSpace(parsed.RoleRationales[spec.Role]) == "" {
			parsed.RoleRationales[spec.Role] = det.RoleRationales[spec.Role]
		}
	}
	if strings.TrimSpace(parsed.Summary) == "" {
		parsed.Summary = det.Summary
	}
	parsed.Goal = goal
	parsed.RecommendedMode = normalizeSwarmExecMode(parsed.RecommendedMode)
	parsed.Model = profile.Model
	parsed.Fallback = false
	parsed.LatencyMs = time.Since(start).Milliseconds()
	return parsed, nil
}

func resolvePlannerRoleSpecs(requested []string) []SwarmRoleSpec {
	defaults := DefaultSwarmRoles()
	if len(requested) == 0 {
		return defaults
	}
	byRole := make(map[string]SwarmRoleSpec, len(defaults))
	for _, sp := range defaults {
		byRole[sp.Role] = sp
	}
	want := make(map[string]bool, len(requested))
	for _, raw := range requested {
		if c := canonicalizeSwarmRole(raw); c != "" {
			want[c] = true
		}
	}
	if len(want) == 0 {
		return defaults
	}
	out := make([]SwarmRoleSpec, 0, len(want))
	for _, sp := range defaults {
		if want[sp.Role] {
			out = append(out, sp)
		}
	}
	return out
}

func normalizePlannerPlatform(rawPlatform, goal, ctxSummary, targetAPK, packageName, deviceSerial string) string {
	switch strings.ToLower(strings.TrimSpace(rawPlatform)) {
	case "android", "apk":
		return "android"
	case "web", "browser", "h5":
		return "web"
	case "ios", "ipa", "iphone":
		return "ios"
	case "miniapp", "miniprogram", "wechat", "wxapkg":
		return "miniapp"
	case "desktop", "windows", "macos", "linux", "electron":
		return "desktop"
	}

	if strings.TrimSpace(targetAPK) != "" || strings.TrimSpace(packageName) != "" || strings.TrimSpace(deviceSerial) != "" {
		return "android"
	}

	combined := strings.ToLower(goal + " " + ctxSummary)
	switch {
	case strings.Contains(combined, "wxapkg") || strings.Contains(combined, "miniapp") || strings.Contains(combined, "miniprogram") || strings.Contains(combined, "小程序"):
		return "miniapp"
	case strings.Contains(combined, ".ipa") || strings.Contains(combined, "nsurlsession") || strings.Contains(combined, "objc") || strings.Contains(combined, "mach-o") || strings.Contains(combined, "ios"):
		return "ios"
	case strings.Contains(combined, "electron") || strings.Contains(combined, ".exe") || strings.Contains(combined, ".dll") || strings.Contains(combined, "desktop"):
		return "desktop"
	case strings.Contains(combined, "webpack") || strings.Contains(combined, "xhr") || strings.Contains(combined, "fetch(") || strings.Contains(combined, "browser") || strings.Contains(combined, "h5") || strings.Contains(combined, "web "):
		return "web"
	default:
		return "android"
	}
}

func buildSwarmPlannerSystemPrompt(roleSpecs []SwarmRoleSpec, locale string) string {
	var b strings.Builder
	b.WriteString("You are CAP's Swarm Master Commander responsible for decomposing a reverse engineering mission into concrete, non-overlapping sub-module assignments for specialist agents.\n")
	if NormalizeLocale(locale) == "zh-CN" {
		b.WriteString("Language requirement: Write summary, role_tasks values, and role_rationales values in concise, actionable Simplified Chinese (简体中文). Keep JSON keys, role IDs, recommended_mode values, endpoints, symbols, and identifiers exact. Do not use any graphical emojis.\n\n")
	} else {
		b.WriteString("Language requirement: Write summary, role_tasks values, and role_rationales values in concise, actionable English. Keep JSON keys, role IDs, recommended_mode values, endpoints, symbols, and identifiers exact. Do not use any graphical emojis.\n\n")
	}

	b.WriteString("Target specialist roles to assign:\n")
	for _, sp := range roleSpecs {
		fmt.Fprintf(&b, "- %s (Phase %d, %s): %s\n", sp.Role, sp.Phase, sp.TitleEN, sp.GoalFocus)
	}

	b.WriteString(`
STRICT OUTPUT CONTRACT:
Respond with ONLY a single valid JSON object (no markdown fences or commentary outside JSON):
{
  "summary": "concise 1-2 sentence orchestration plan explaining how the sub-modules cooperate",
  "recommended_mode": "adaptive | staged | concurrent",
  "role_tasks": {
    "static-analyst": "concrete static analysis deliverable grounded in the case context and goal",
    "dynamic-debugger": "concrete runtime hook / capture deliverable grounded in the case context and goal",
    "algo-restorer": "concrete algorithm reconstruction & parity verification deliverable",
    "service-deployer": "concrete CAP Gateway / OpenAPI / container deployment deliverable"
  },
  "role_rationales": {
    "static-analyst": "brief reason why this module owns this slice",
    "dynamic-debugger": "brief reason why this module owns this slice",
    "algo-restorer": "brief reason why this module owns this slice",
    "service-deployer": "brief reason why this module owns this slice"
  }
}

Planning Rules:
- Only include keys in role_tasks and role_rationales for the requested target specialist roles.
- Ground each sub-task in real endpoints, parameters, packages, libraries, or hook targets present in the Case Context Summary when available.
- Keep each role strictly within its phase boundary so lanes never duplicate work.
- Choose "adaptive" by default (evidence-gated DAG), "staged" when strict sequential waterfall is needed, or "concurrent" only when all lanes can act independently on existing evidence.
- Never include graphical emojis or placeholder filler text.`)
	return b.String()
}

func buildSwarmPlannerUserPrompt(
	goal string,
	platform string,
	roleSpecs []SwarmRoleSpec,
	req SwarmTaskPlanRequest,
	redact bool,
) string {
	clean := func(s string) string {
		t := strings.TrimSpace(s)
		if !redact || t == "" {
			return t
		}
		out, _ := RedactSecrets(t)
		return out
	}

	var b strings.Builder
	if cid := strings.TrimSpace(req.CaseID); cid != "" {
		fmt.Fprintf(&b, "Case ID: %s\n", cid)
	}
	fmt.Fprintf(&b, "Target Platform: %s\n", platform)
	fmt.Fprintf(&b, "Mission Goal: %s\n", goal)

	roleIDs := make([]string, 0, len(roleSpecs))
	for _, sp := range roleSpecs {
		roleIDs = append(roleIDs, sp.Role)
	}
	fmt.Fprintf(&b, "Selected Roles: %s\n", strings.Join(roleIDs, ", "))

	if apk := clean(req.TargetAPK); apk != "" {
		fmt.Fprintf(&b, "Target APK: %s\n", apk)
	}
	if pkg := clean(req.PackageName); pkg != "" {
		fmt.Fprintf(&b, "Package Name: %s\n", pkg)
	}
	if dev := clean(req.DeviceSerial); dev != "" {
		fmt.Fprintf(&b, "Device Serial: %s\n", dev)
	}

	if ctxSum := clean(req.CaseContextSummary); ctxSum != "" {
		if len(ctxSum) > maxSwarmPlannerContextBytes {
			ctxSum = truncatePrefixUTF8(ctxSum, maxSwarmPlannerContextBytes) + "\n... [case context truncated]"
		}
		fmt.Fprintf(&b, "\nCase Context Summary:\n%s\n", ctxSum)
	}

	b.WriteString("\nDecompose the mission into strict JSON per-role assignments now.")
	return b.String()
}

type rawSwarmTaskPlan struct {
	Summary         string            `json:"summary"`
	RecommendedMode string            `json:"recommended_mode"`
	RoleTasks       map[string]string `json:"role_tasks"`
	RoleRationales  map[string]string `json:"role_rationales"`
}

func parseSwarmTaskPlanJSON(
	raw string,
	roleSpecs []SwarmRoleSpec,
	redact bool,
	profileSecrets []string,
) (*SwarmTaskPlanResult, error) {
	cleaned := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if cleaned == "" {
		return nil, errors.New("empty swarm planner response")
	}

	allowedRoles := make(map[string]bool, len(roleSpecs))
	for _, sp := range roleSpecs {
		allowedRoles[sp.Role] = true
	}

	cleanText := func(s string, maxBytes int) string {
		t := strings.TrimSpace(s)
		if t == "" {
			return ""
		}
		if redact {
			t = RedactLiteralSecrets(t, profileSecrets...)
			t, _ = RedactSecrets(t)
		} else {
			t = RedactLiteralSecrets(t, profileSecrets...)
		}
		if maxBytes > 0 && len(t) > maxBytes {
			t = truncatePrefixUTF8(t, maxBytes) + "..."
		}
		return t
	}

	for _, cand := range collectJSONCandidates(cleaned) {
		var probe map[string]json.RawMessage
		if err := json.Unmarshal([]byte(cand), &probe); err != nil || len(probe) == 0 {
			continue
		}
		if _, ok := probe["role_tasks"]; !ok {
			continue
		}

		var parsed rawSwarmTaskPlan
		if err := json.Unmarshal([]byte(cand), &parsed); err != nil {
			continue
		}

		roleTasks := make(map[string]string, len(roleSpecs))
		for k, v := range parsed.RoleTasks {
			role := canonicalizeSwarmRole(k)
			if role == "" || !allowedRoles[role] {
				continue
			}
			if val := cleanText(v, maxSwarmRoleTaskBytes); val != "" {
				roleTasks[role] = val
			}
		}
		if len(roleTasks) == 0 {
			continue
		}

		roleRationales := make(map[string]string, len(roleSpecs))
		for k, v := range parsed.RoleRationales {
			role := canonicalizeSwarmRole(k)
			if role == "" || !allowedRoles[role] {
				continue
			}
			if val := cleanText(v, 1024); val != "" {
				roleRationales[role] = val
			}
		}

		return &SwarmTaskPlanResult{
			Summary:         cleanText(parsed.Summary, 1024),
			RecommendedMode: normalizeSwarmExecMode(parsed.RecommendedMode),
			RoleTasks:       roleTasks,
			RoleRationales:  roleRationales,
		}, nil
	}

	return nil, errors.New("no valid swarm task plan JSON found")
}

func inferDeterministicPlannerMode(goal string) string {
	low := strings.ToLower(goal)
	switch {
	case strings.Contains(low, "concurrent") || strings.Contains(low, "parallel") || strings.Contains(low, "全并发") || strings.Contains(low, "并行"):
		return SwarmExecConcurrent
	case strings.Contains(low, "staged") || strings.Contains(low, "sequential") || strings.Contains(low, "waterfall") || strings.Contains(low, "串行") || strings.Contains(low, "分阶段"):
		return SwarmExecStaged
	default:
		return SwarmExecAdaptive
	}
}

func buildDeterministicSwarmTaskPlan(
	goal string,
	platform string,
	roleSpecs []SwarmRoleSpec,
	req SwarmTaskPlanRequest,
	locale string,
	redact bool,
) *SwarmTaskPlanResult {
	isZH := NormalizeLocale(locale) == "zh-CN"
	clean := func(s string) string {
		t := strings.TrimSpace(s)
		if !redact || t == "" {
			return t
		}
		out, _ := RedactSecrets(t)
		return out
	}

	pkg := clean(req.PackageName)
	apk := clean(req.TargetAPK)
	dev := clean(req.DeviceSerial)

	targetTag := ""
	switch {
	case pkg != "" && apk != "":
		targetTag = fmt.Sprintf("%s (%s)", pkg, apk)
	case pkg != "":
		targetTag = pkg
	case apk != "":
		targetTag = apk
	}
	deviceHintZH := ""
	deviceHintEN := ""
	if dev != "" {
		deviceHintZH = fmt.Sprintf("（目标设备：%s）", dev)
		deviceHintEN = fmt.Sprintf(" (device: %s)", dev)
	}

	roleTasks := make(map[string]string, len(roleSpecs))
	roleRationales := make(map[string]string, len(roleSpecs))

	for _, sp := range roleSpecs {
		task, rationale := deterministicRoleSlice(sp.Role, platform, goal, targetTag, deviceHintZH, deviceHintEN, isZH)
		if redact {
			task, _ = RedactSecrets(task)
			rationale, _ = RedactSecrets(rationale)
		}
		roleTasks[sp.Role] = task
		roleRationales[sp.Role] = rationale
	}

	mode := inferDeterministicPlannerMode(goal)
	var summary string
	if isZH {
		summary = fmt.Sprintf("针对 %s 平台目标「%s」已按 %d 个专职子模块完成任务拆解，建议采用 %s 调度模式按证据门控协同推进。", platform, truncatePrefixUTF8(goal, 120), len(roleSpecs), mode)
	} else {
		summary = fmt.Sprintf("Decomposed %s mission %q across %d specialist sub-modules; recommended execution mode is %s with evidence-driven handoffs.", platform, truncatePrefixUTF8(goal, 120), len(roleSpecs), mode)
	}
	if redact {
		summary, _ = RedactSecrets(summary)
	}

	return &SwarmTaskPlanResult{
		Goal:            goal,
		Summary:         summary,
		RecommendedMode: mode,
		RoleTasks:       roleTasks,
		RoleRationales:  roleRationales,
		Fallback:        true,
	}
}

func deterministicRoleSlice(role, platform, goal, targetTag, deviceHintZH, deviceHintEN string, isZH bool) (string, string) {
	goalBrief := truncatePrefixUTF8(strings.TrimSpace(goal), 180)
	targetSuffixZH := ""
	targetSuffixEN := ""
	if targetTag != "" {
		targetSuffixZH = fmt.Sprintf("（目标包/样本：%s）", targetTag)
		targetSuffixEN = fmt.Sprintf(" (target: %s)", targetTag)
	}

	switch role {
	case SwarmRoleStatic:
		switch platform {
		case "web":
			if isZH {
				return fmt.Sprintf("围绕「%s」检索已捕获的前端 JS/WASM 资源与打包分块，定位签名、令牌或加解密入口函数及常量，并将关键函数与参数来源写入共享黑板。", goalBrief),
					"Web 场景优先从静态 JS/WASM 代码定位加密入口与混淆结构，为动态断点与算法还原提供锚点。"
			}
			return fmt.Sprintf("Inspect captured JS/WASM bundles and webpack chunks for %q, locate signing/token/crypto entrypoints and constants, and publish exact symbol/endpoint anchors to the Shared Blackboard.", goalBrief),
				"Static bundle analysis establishes code anchors before runtime JS hooking or algorithm reconstruction."
		case "ios":
			if isZH {
				return fmt.Sprintf("围绕「%s」分析 IPA/Mach-O 二进制%s，检索 ObjC 类/Selector、Swift 符号及 CommonCrypto/SecKey 调用链，输出关键符号偏移与 Hook 锚点至共享黑板。", goalBrief, targetSuffixZH),
					"iOS 逆向需先完成 Mach-O 与 ObjC/Swift 符号映射，避免动态 Hook 盲目试探。"
			}
			return fmt.Sprintf("Analyze the IPA/Mach-O binary%s for %q, map ObjC classes/selectors, Swift symbols, and CommonCrypto/SecKey call chains, and publish verified static anchors to the Shared Blackboard.", targetSuffixEN, goalBrief),
				"Mach-O and ObjC/Swift static mapping supplies exact selectors and RVAs for iOS runtime hooking."
		case "miniapp":
			if isZH {
				return fmt.Sprintf("围绕「%s」解包并分析小程序 wxapkg 分包与 app-service.js，定位 wx.request 拦截器、签名组装函数及固定盐值/密钥常量，写入共享黑板。", goalBrief),
					"小程序核心逻辑集中在分包 JS 中，静态定位请求拦截器与签名函数可大幅缩短动态验证周期。"
			}
			return fmt.Sprintf("Inspect unpacked wxapkg/miniapp subpackages and app-service.js for %q, locate wx.request interceptors, signing routines, and static salts/keys, and publish findings to the Shared Blackboard.", goalBrief),
				"Unpacked miniapp JS analysis directly surfaces request interceptors and signing constants."
		case "desktop":
			if isZH {
				return fmt.Sprintf("围绕「%s」分析桌面端二进制（PE/Mach-O/ELF 或 Electron ASAR）%s，定位网络请求、TLS 及签名/加密导出符号与常量，并将关键地址写入共享黑板。", goalBrief, targetSuffixZH),
					"桌面端静态符号与常量提取为后续动态追踪和离线算法复现提供精确入口。"
			}
			return fmt.Sprintf("Inspect the desktop binary (PE/Mach-O/ELF or Electron ASAR)%s for %q, locate networking, TLS, and signing/crypto exports and constants, and record exact anchors on the Shared Blackboard.", targetSuffixEN, goalBrief),
				"Static binary triage provides exact function addresses and crypto constants for desktop targets."
		default: // android
			if isZH {
				return fmt.Sprintf("围绕「%s」反编译分析 APK/DEX 与原生 ELF/SO%s，定位 JNI_OnLoad/RegisterNatives、关键签名/加密类与常量/S-Box，并将精确符号与偏移写入共享黑板。", goalBrief, targetSuffixZH),
					"Android 阶段 01 负责建立 Java/JNI/SO 静态锚点，指导后续 Frida Hook 与算法还原。"
			}
			return fmt.Sprintf("Decompile and inspect APK/DEX and native ELF/SO libraries%s for %q, map JNI_OnLoad/RegisterNatives, target signing/crypto classes, and crypto constants, and publish exact symbols to the Shared Blackboard.", targetSuffixEN, goalBrief),
				"Phase 01 static triage establishes Java/JNI/ELF anchors required by dynamic hooking and algorithm recovery."
		}

	case SwarmRoleDynamic:
		switch platform {
		case "web":
			if isZH {
				return fmt.Sprintf("围绕「%s」检查浏览器 XHR/Fetch 抓包流量，在关键签名与请求头拼装函数处注入 JS Hook/调试断点，采集真实明文入参、时间戳/Nonce 及输出签名样本并写入共享黑板。", goalBrief),
					"Web 动态追踪可捕获真实运行态明文与签名对照样本，用于后续一致性校验。"
			}
			return fmt.Sprintf("Inspect captured browser XHR/Fetch flows for %q, instrument signing and header-assembly JS functions, and publish live plaintext-input and signature pairs to the Shared Blackboard.", goalBrief),
				"Runtime JS instrumentation captures ground-truth input/output vectors required for parity testing."
		case "ios":
			if isZH {
				return fmt.Sprintf("围绕「%s」连接目标 iOS 设备%s，挂载 Frida ObjC/Swift Hook 至 NSURLSession、CCCrypt 与目标签名 Selector，捕获真实请求与运行态密钥/签名样本写入共享黑板。", goalBrief, deviceHintZH),
					"iOS 动态调试负责提取真实运行态参数、会话票据与加密入参样本。"
			}
			return fmt.Sprintf("Attach Frida ObjC/Swift hooks to NSURLSession, CCCrypt, and target signing selectors%s for %q, capture live API requests and runtime key/signature vectors, and publish them to the Shared Blackboard.", deviceHintEN, goalBrief),
				"Runtime ObjC/Swift tracing captures real session tokens, keys, and signed request samples."
		case "miniapp":
			if isZH {
				return fmt.Sprintf("围绕「%s」捕获小程序真实 HTTPS 流量与请求链路，结合 JS 拦截器日志提取动态会话码、Nonce、明文参数及最终签名对照样本，写入共享黑板。", goalBrief),
					"小程序动态抓包与运行态参数采集为算法还原提供真实输入输出基准。"
			}
			return fmt.Sprintf("Capture live miniapp HTTPS flows and JS interceptor traces for %q, extracting dynamic session codes, nonces, plaintext parameters, and signed outputs onto the Shared Blackboard.", goalBrief),
				"Live miniapp traffic and runtime traces establish ground-truth request/signature vectors."
		case "desktop":
			if isZH {
				return fmt.Sprintf("围绕「%s」捕获桌面进程网络流量并挂载运行时 Hook，追踪签名、序列化与加密函数的实时入参、密钥及返回值，将完整样本写入共享黑板。", goalBrief),
					"桌面端动态调试负责获取实时密钥与请求对照样本，支撑字节级一致性校验。"
			}
			return fmt.Sprintf("Capture desktop process network traffic and attach runtime hooks for %q to trace live inputs, keys, and outputs of signing/serialization functions, recording samples on the Shared Blackboard.", goalBrief),
				"Dynamic tracing captures live key material and request/response pairs for parity verification."
		default: // android
			if isZH {
				return fmt.Sprintf("围绕「%s」通过 ADB/Frida 挂载目标应用%s%s，Hook OkHttp/JNI/加密入口并结合抓包流量提取真实明文入参、动态密钥与签名样本，及时写入共享黑板。", goalBrief, targetSuffixZH, deviceHintZH),
					"Android 阶段 02 负责捕获运行态密钥与真实请求签名样本，为算法一致性验证提供真值。"
			}
			return fmt.Sprintf("Attach ADB/Frida hooks to OkHttp, JNI, and crypto entrypoints%s%s for %q, correlate live MITM flows, and publish ground-truth plaintext inputs, runtime keys, and signatures to the Shared Blackboard.", targetSuffixEN, deviceHintEN, goalBrief),
				"Phase 02 dynamic debugging collects live runtime keys and request/signature truth vectors."
		}

	case SwarmRoleAlgo:
		if isZH {
			return fmt.Sprintf("围绕「%s」关联共享黑板中的静态符号与动态抓包/Hook 样本，还原独立可运行的加密与签名实现（Python/Node 或模拟执行），并通过 verify_parity 或 http_probe 证明字节级 100%% 一致性。", goalBrief),
				"阶段 03 负责将静态逻辑与动态真值样本闭环为可独立复现且通过一致性校验的算法实现。"
		}
		return fmt.Sprintf("Correlate static symbols and dynamic captured samples from the Shared Blackboard for %q, implement a standalone Python/Node or emulated signer, and prove byte-for-byte parity via verify_parity or http_probe.", goalBrief),
			"Phase 03 closes the loop by reproducing the algorithm standalone and proving exact parity."

	case SwarmRoleDeploy:
		if isZH {
			return fmt.Sprintf("围绕「%s」将通过一致性校验的签名/协议实现提升为 CAP Gateway /gw/<slug> 路由，完成端到端冒烟验证，并导出可直接部署的 OpenAPI、Dockerfile 与 docker-compose.yml 交付包。", goalBrief),
				"阶段 04 负责将已验证算法服务化封装并产出标准化部署交付产物。"
		}
		return fmt.Sprintf("Promote the parity-verified signer for %q into a CAP Gateway /gw/<slug> route, smoke-test live signing end-to-end, and export production OpenAPI, Dockerfile, and docker-compose.yml artifacts.", goalBrief),
			"Phase 04 packages the verified implementation into a deployable gateway service bundle."

	default:
		if isZH {
			return fmt.Sprintf("围绕「%s」执行本模块专职逆向任务，并将结构化证据写入共享黑板。", goalBrief),
				"按模块职责边界协作推进整体任务。"
		}
		return fmt.Sprintf("Execute specialist reverse engineering tasks for %q and publish structured evidence to the Shared Blackboard.", goalBrief),
			"Executes this module's scoped reverse engineering objective."
	}
}
