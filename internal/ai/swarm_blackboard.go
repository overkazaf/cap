package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	BlackboardVerdictApproved = "approved"
	BlackboardVerdictRejected = "rejected"

	maxBlackboardRevisionHistory     = 10
	minBlackboardReasonRunes         = 8
	minBlackboardFallbackReasonRunes = 12
	maxBlackboardNearbyEntries       = 12
	maxBlackboardReasonBytes         = 1024
	maxBlackboardSummaryBytes        = 400
	blackboardCancelWaitTimeout      = 2 * time.Second
	blackboardCancelPollInterval     = 20 * time.Millisecond
)

// BlackboardUpdateRequest describes an operator-requested revision to a single
// Shared Blackboard entry along with a mandatory rationale and optional rerun plan.
type BlackboardUpdateRequest struct {
	CaseID     string   `json:"case_id"`
	EntryID    string   `json:"entry_id"`
	Kind       string   `json:"kind,omitempty"`
	Title      string   `json:"title"`
	Value      string   `json:"value"`
	Evidence   string   `json:"evidence,omitempty"`
	Reason     string   `json:"reason"`
	AutoRerun  bool     `json:"auto_rerun"`
	RerunRoles []string `json:"rerun_roles,omitempty"`
	ProfileID  string   `json:"profile_id,omitempty"`
	Locale     string   `json:"locale,omitempty"`
}

// BlackboardValidationResult reports the outcome of the 2-layer reason validation
// engine (Layer 1 deterministic structural pre-checks + Layer 2 AI semantic
// verifier with deterministic offline fallback).
type BlackboardValidationResult struct {
	Approved         bool     `json:"approved"`
	Score            int      `json:"score"`   // 0..100
	Verdict          string   `json:"verdict"` // "approved" | "rejected"
	Summary          string   `json:"summary"`
	Issues           []string `json:"issues,omitempty"`
	ImpactedRoles    []string `json:"impacted_roles,omitempty"`
	ValidatorModel   string   `json:"validator_model,omitempty"`
	Fallback         bool     `json:"fallback,omitempty"`
	PromptTokens     int      `json:"prompt_tokens,omitempty"`
	CompletionTokens int      `json:"completion_tokens,omitempty"`
}

// BlackboardUpdateResult is returned by UpdateSwarmBlackboard and the Wails
// UpdateAISwarmBlackboard RPC. When Validation.Approved is false, Updated is
// false and the session Blackboard and any active swarm run remain untouched.
type BlackboardUpdateResult struct {
	Updated     bool                       `json:"updated"`
	Cancelled   bool                       `json:"cancelled,omitempty"`
	Entry       *SwarmBlackboardEntry      `json:"entry,omitempty"`
	Validation  BlackboardValidationResult `json:"validation"`
	Session     *SwarmSession              `json:"session,omitempty"`
	RerunRoles  []string                   `json:"rerun_roles,omitempty"`
	RerunPrompt string                     `json:"rerun_prompt,omitempty"`
}

// BlackboardAddRequest describes an operator-submitted human-verified evidence
// card to be pinned directly onto a Case's Shared Evidence Blackboard (from
// Frida Studio or the 3D Evidence Blackboard), even before an AI Swarm has run.
type BlackboardAddRequest struct {
	CaseID       string `json:"case_id"`
	Phase        string `json:"phase"`                   // "traffic" | "static" | "dynamic" | "emulate" | "synthesis"
	Kind         string `json:"kind"`                    // e.g. "hook_finding", "crypto_key", "signature_algo", "endpoint", "symbol", "script_artifact", "note"
	Title        string `json:"title"`
	Value        string `json:"value"`
	Detail       string `json:"detail,omitempty"`
	Source       string `json:"source,omitempty"`        // e.g. "operator_frida" | "operator_blackboard"
	ArtifactPath string `json:"artifact_path,omitempty"`
}

// BlackboardAddResult is returned by AddSwarmBlackboardEntry and the Wails
// AddAISwarmBlackboardEntry RPC.
type BlackboardAddResult struct {
	Entry                 SwarmBlackboardEntry `json:"entry"`
	RecommendedRerunRoles []string             `json:"recommended_rerun_roles,omitempty"`
	Session               *SwarmSession        `json:"session,omitempty"`
}

type normalizedBlackboardProposal struct {
	Kind     string
	Title    string
	Value    string
	Evidence string
	Reason   string
}

var (
	blackboardFillerExact = map[string]struct{}{
		"test": {}, "testing": {}, "test123": {}, "test1234": {}, "testupdate": {}, "testreason": {},
		"justatest": {}, "justtesting": {}, "ok": {}, "okay": {}, "yes": {}, "no": {}, "none": {},
		"na": {}, "null": {}, "nil": {}, "todo": {}, "tbd": {}, "update": {}, "updated": {},
		"updateit": {}, "updateevidence": {}, "change": {}, "changed": {}, "changeit": {},
		"modify": {}, "modified": {}, "edit": {}, "edited": {}, "fix": {}, "fixed": {}, "fixit": {},
		"justupdate": {}, "random": {}, "whatever": {}, "because": {}, "reason": {}, "noreason": {},
		"becauseisaidso": {}, "justbecause": {}, "helloworld": {}, "foobar": {},
		"asdf": {}, "asdfgh": {}, "asdfghj": {}, "asdfghjk": {}, "asdfghjkl": {},
		"qwerty": {}, "qwertyu": {}, "qwertyui": {}, "qwertyuiop": {}, "zxcvbnm": {}, "zxcvbn": {},
		"abcdef": {}, "abcdefg": {}, "abcdefgh": {}, "abcdefghi": {}, "abcdefghij": {},
		"123": {}, "1234": {}, "12345": {}, "123456": {}, "1234567": {}, "12345678": {}, "123456789": {}, "1234567890": {},
		"改一下": {}, "更新一下": {}, "修改一下": {}, "改改": {}, "随便改改": {}, "随便改一下": {}, "随便改": {},
		"修改证据": {}, "更新证据": {}, "改个值": {}, "改一下值": {}, "改错了": {}, "不对": {}, "改一下试试": {},
		"测试": {}, "测试一下": {}, "测试更新": {}, "测试理由": {}, "测试修改": {}, "试试": {}, "试一下": {},
		"没啥": {}, "没什么": {}, "没理由": {}, "无理由": {}, "无": {}, "略": {}, "同上": {},
		"就是不对": {}, "感觉不对": {}, "我觉得不对": {}, "好像不对": {}, "不知道": {}, "先改了": {},
		"更新": {}, "修改": {}, "调整": {}, "调整一下": {}, "优化一下": {}, "重新跑": {}, "重跑一下": {},
		"请更新一下证据": {}, "请修改一下证据": {}, "更新一下证据吧": {}, "修改一下证据吧": {},
	}

	blackboardTechSubstrings = []string{
		// English unambiguous technical & verification markers
		"frida", "jadx", "ghidra", "unidbg", "qiling", "radare", "objection",
		"mitm", "burp", "charles", "wireshark", "logcat",
		"hook", "parity", "http", "apk", "dex", "jni", "elf", "rva",
		"mismatch", "verified", "confirmed", "offset", "cipher", "payload",
		"endpoint", "trace", "header", "token", "0x", "sha256", "sha1",
		"hmac", "aes", "rsa", "md5", "sub_", "java_", "registernatives",
		"hexdump", "capture", "decompile", "disasm", "symbol", "signature",
		"encrypt", "decrypt", "signing", "runtime", "stacktrace", "backtrace",
		"so库", "so文件", "so层", "so偏移", "so符号", "so函数",
		// zh-CN concrete technical & verification markers
		"抓包", "实测", "验证", "反编译", "偏移", "密钥", "签名", "接口",
		"版本", "错误", "遗漏", "确认", "改为", "实际", "应为",
		"对比", "定位", "调试", "日志", "函数", "符号", "加密", "解密",
		"算法", "回放", "堆栈", "源码", "汇编", "参数", "返回值", "地址",
		"寄存器", "报文", "请求", "响应", "字段", "网关", "脚本", "真机", "模拟器",
	}

	blackboardTechWordRe = regexp.MustCompile(`(?i)\b(ida|r2|log|logs|key|keys|iv|salt|flow|flows|adb|dump|diff|api|url|sig|sign|hex|abi|arm64|armv7|x86)\b`)
	blackboardSOLibRe    = regexp.MustCompile(`(?i)(?:\.so\b|lib[a-z0-9_.-]*\.so)`)
	blackboardUpperSORe  = regexp.MustCompile(`(?:^|[^A-Za-z])SO(?:[^A-Za-z]|$)`)
)

func localizedBBText(locale, zh, en string) string {
	if NormalizeLocale(locale) == "zh-CN" {
		return zh
	}
	return en
}

func resolveBlackboardEntryPhase(entry SwarmBlackboardEntry) int {
	if entry.Phase >= 1 && entry.Phase <= 4 {
		return entry.Phase
	}
	switch strings.ToLower(strings.TrimSpace(entry.Role)) {
	case SwarmRoleStatic:
		return 1
	case SwarmRoleDynamic:
		return 2
	case SwarmRoleAlgo:
		return 3
	case SwarmRoleDeploy:
		return 4
	default:
		return 1
	}
}

func swarmRolePhaseOrder(role string) int {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case SwarmRoleStatic:
		return 1
	case SwarmRoleDynamic:
		return 2
	case SwarmRoleAlgo:
		return 3
	case SwarmRoleDeploy:
		return 4
	default:
		return 99
	}
}

// ComputeImpactedRolesForPhase returns the ordered list of specialist roles
// impacted by an evidence edit in phase (1..4), constrained to valid roles
// present in sessionLanes (or all 4 canonical roles if sessionLanes is empty).
// When explicitRoles is provided and contains valid roles in the session, those
// roles are honored in canonical phase order.
func ComputeImpactedRolesForPhase(phase int, sessionLanes []SwarmAgentLane, explicitRoles []string) []string {
	available := make(map[string]bool, 4)
	if len(sessionLanes) > 0 {
		for _, ln := range sessionLanes {
			role := strings.ToLower(strings.TrimSpace(ln.Role))
			if role != "" {
				available[role] = true
			}
		}
	} else {
		for _, spec := range DefaultSwarmRoles() {
			available[spec.Role] = true
		}
	}

	filterAndOrder := func(candidates []string) []string {
		seen := make(map[string]bool, len(candidates))
		out := make([]string, 0, len(candidates))
		for _, r := range normalizeSwarmTargetRoles(candidates) {
			if available[r] && !seen[r] {
				seen[r] = true
				out = append(out, r)
			}
		}
		sort.Slice(out, func(i, j int) bool {
			return swarmRolePhaseOrder(out[i]) < swarmRolePhaseOrder(out[j])
		})
		return out
	}

	if len(explicitRoles) > 0 {
		if chosen := filterAndOrder(explicitRoles); len(chosen) > 0 {
			return chosen
		}
	}

	switch phase {
	case 1:
		if downstream := filterAndOrder([]string{SwarmRoleDynamic, SwarmRoleAlgo, SwarmRoleDeploy}); len(downstream) > 0 {
			return downstream
		}
		return filterAndOrder([]string{SwarmRoleStatic})
	case 2:
		if downstream := filterAndOrder([]string{SwarmRoleAlgo, SwarmRoleDeploy}); len(downstream) > 0 {
			return downstream
		}
		return filterAndOrder([]string{SwarmRoleDynamic})
	case 3:
		return filterAndOrder([]string{SwarmRoleAlgo, SwarmRoleDeploy})
	case 4:
		return filterAndOrder([]string{SwarmRoleDeploy})
	default:
		return filterAndOrder([]string{SwarmRoleStatic, SwarmRoleDynamic, SwarmRoleAlgo, SwarmRoleDeploy})
	}
}

func cleanBlackboardField(s string, maxBytes int, redact bool, profileSecrets []string) string {
	t := strings.TrimSpace(s)
	if t == "" {
		return ""
	}
	if redact {
		t = RedactLiteralSecrets(t, profileSecrets...)
		t, _ = RedactSecrets(t)
	} else if len(profileSecrets) > 0 {
		for _, sec := range profileSecrets {
			if st := strings.TrimSpace(sec); st != "" {
				t = strings.ReplaceAll(t, st, "[REDACTED]")
			}
		}
	}
	if maxBytes > 0 && len(t) > maxBytes {
		t = truncatePrefixUTF8(t, maxBytes) + "..."
	}
	return t
}

func normalizeBlackboardProposal(orig SwarmBlackboardEntry, req BlackboardUpdateRequest, redact bool) normalizedBlackboardProposal {
	title := cleanBlackboardField(req.Title, 180, redact, nil)
	value := cleanBlackboardField(req.Value, 1024, redact, nil)
	evidence := cleanBlackboardField(req.Evidence, 512, redact, nil)
	reason := cleanBlackboardField(req.Reason, maxBlackboardReasonBytes, redact, nil)

	kind := orig.Kind
	if rawKind := strings.TrimSpace(req.Kind); rawKind != "" {
		kind = normalizeBlackboardKind(rawKind, orig.Role, title+" "+value)
	}
	if kind == "" {
		kind = normalizeBlackboardKind("", orig.Role, title+" "+value)
	}

	return normalizedBlackboardProposal{
		Kind:     kind,
		Title:    title,
		Value:    value,
		Evidence: evidence,
		Reason:   reason,
	}
}

func countNonWhitespaceRunes(s string) int {
	n := 0
	for _, r := range s {
		if !unicode.IsSpace(r) {
			n++
		}
	}
	return n
}

func compactReasonForFillerCheck(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if unicode.IsSpace(r) || unicode.IsPunct(r) || unicode.IsSymbol(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isRepeatedRunePattern(runes []rune) bool {
	n := len(runes)
	if n < 4 {
		return false
	}
	for p := 1; p <= 4 && p <= n/2; p++ {
		if n%p != 0 && n < p*3 {
			continue
		}
		matched := true
		for i := p; i < n; i++ {
			if runes[i] != runes[i%p] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func isSequentialASCII(runes []rune) bool {
	if len(runes) < 6 {
		return false
	}
	inc, dec := true, true
	for i := 1; i < len(runes); i++ {
		if runes[i] != runes[i-1]+1 {
			inc = false
		}
		if runes[i] != runes[i-1]-1 {
			dec = false
		}
	}
	return inc || dec
}

func isFillerOrGibberishReason(reason string) bool {
	compact := compactReasonForFillerCheck(reason)
	if compact == "" {
		return true
	}
	if _, exact := blackboardFillerExact[compact]; exact {
		return true
	}

	runes := []rune(compact)
	if len(runes) == 0 {
		return true
	}

	hasLetterOrCJK := false
	allDigits := true
	uniq := make(map[rune]struct{}, len(runes))
	for _, r := range runes {
		uniq[r] = struct{}{}
		if unicode.IsLetter(r) || unicode.Is(unicode.Han, r) {
			hasLetterOrCJK = true
		}
		if !unicode.IsDigit(r) {
			allDigits = false
		}
	}
	if allDigits || !hasLetterOrCJK {
		return true
	}
	if len(runes) >= 6 && len(uniq) <= 2 {
		return true
	}
	if isRepeatedRunePattern(runes) {
		return true
	}
	if isSequentialASCII(runes) {
		return true
	}
	return false
}

func countConcreteVerificationCues(reason string) int {
	if strings.TrimSpace(reason) == "" {
		return 0
	}
	low := strings.ToLower(reason)
	cues := 0
	for _, kw := range blackboardTechSubstrings {
		if strings.Contains(low, kw) {
			cues++
		}
	}
	if matches := blackboardTechWordRe.FindAllString(reason, -1); len(matches) > 0 {
		seen := make(map[string]struct{}, len(matches))
		for _, m := range matches {
			seen[strings.ToLower(m)] = struct{}{}
		}
		cues += len(seen)
	}
	if blackboardSOLibRe.MatchString(reason) || blackboardUpperSORe.MatchString(reason) {
		cues++
	}
	return cues
}

func findBlackboardEntryIndex(entries []SwarmBlackboardEntry, entryID string) int {
	target := strings.TrimSpace(entryID)
	if target == "" {
		return -1
	}
	for i := range entries {
		if strings.TrimSpace(entries[i].ID) == target {
			return i
		}
	}
	return -1
}

func runBlackboardStructuralPreChecks(
	sess *SwarmSession,
	req BlackboardUpdateRequest,
	redact bool,
	locale string,
) (orig SwarmBlackboardEntry, origIdx int, proposal normalizedBlackboardProposal, rejected *BlackboardValidationResult) {
	entryID := strings.TrimSpace(req.EntryID)
	if sess == nil || entryID == "" {
		return SwarmBlackboardEntry{}, -1, normalizedBlackboardProposal{}, &BlackboardValidationResult{
			Approved:       false,
			Score:          0,
			Verdict:        BlackboardVerdictRejected,
			Summary:        localizedBBText(locale, "未指定有效的黑板条目 ID，无法更新证据。", "Missing or invalid Blackboard entry_id."),
			Issues:         []string{localizedBBText(locale, "entry_id 不能为空", "entry_id is required")},
			ValidatorModel: "structural-precheck",
		}
	}

	idx := findBlackboardEntryIndex(sess.Blackboard, entryID)
	if idx < 0 {
		return SwarmBlackboardEntry{}, -1, normalizedBlackboardProposal{}, &BlackboardValidationResult{
			Approved: false,
			Score:    0,
			Verdict:  BlackboardVerdictRejected,
			Summary: localizedBBText(
				locale,
				fmt.Sprintf("黑板中未找到条目 %q，无法执行修订。", entryID),
				fmt.Sprintf("Blackboard entry %q was not found in this session.", entryID),
			),
			Issues: []string{localizedBBText(
				locale,
				fmt.Sprintf("未找到 ID 为 %q 的黑板证据条目", entryID),
				fmt.Sprintf("Blackboard entry %q does not exist", entryID),
			)},
			ValidatorModel: "structural-precheck",
		}
	}

	orig = sess.Blackboard[idx].Clone()
	proposal = normalizeBlackboardProposal(orig, req, redact)

	var issues []string
	if proposal.Title == "" {
		issues = append(issues, localizedBBText(locale, "证据标题（title）不能为空", "Proposed title must not be empty"))
	}
	if proposal.Value == "" {
		issues = append(issues, localizedBBText(locale, "证据内容/值（value）不能为空", "Proposed value must not be empty"))
	}
	if proposal.Title != "" && proposal.Value != "" &&
		proposal.Kind == orig.Kind &&
		proposal.Title == orig.Title &&
		proposal.Value == orig.Value &&
		proposal.Evidence == orig.Evidence {
		issues = append(issues, localizedBBText(
			locale,
			"未检测到任何实际变更（类型、标题、值与支撑依据均与原条目完全一致）",
			"No actual change detected (kind, title, value, and evidence are identical to the existing entry)",
		))
	}

	reasonRunes := countNonWhitespaceRunes(proposal.Reason)
	if proposal.Reason == "" {
		issues = append(issues, localizedBBText(
			locale,
			"必须提供明确的修正理由（reason），说明原证据问题或新值验证依据",
			"A concrete update reason is required explaining why the prior evidence is wrong/stale or how the new value was verified",
		))
	} else if reasonRunes < minBlackboardReasonRunes {
		issues = append(issues, localizedBBText(
			locale,
			fmt.Sprintf("修正理由过于简短（仅 %d 个有效字符，至少需要 %d 个字符并说明具体技术依据）", reasonRunes, minBlackboardReasonRunes),
			fmt.Sprintf("Update reason is too short (%d non-whitespace characters; at least %d characters with concrete justification required)", reasonRunes, minBlackboardReasonRunes),
		))
	} else if isFillerOrGibberishReason(proposal.Reason) {
		issues = append(issues, localizedBBText(
			locale,
			"修正理由属于无意义占位符、敷衍文本或重复字符，请提供可核验的逆向/实测依据（如 Frida 实测、IDA 偏移、抓包对比）",
			"Update reason looks like filler or placeholder text; provide a concrete, verifiable technical justification (e.g. Frida trace, IDA offset, packet capture)",
		))
	}

	if len(issues) > 0 {
		phase := resolveBlackboardEntryPhase(orig)
		return orig, idx, proposal, &BlackboardValidationResult{
			Approved:       false,
			Score:          0,
			Verdict:        BlackboardVerdictRejected,
			Summary:        issues[0],
			Issues:         issues,
			ImpactedRoles:  ComputeImpactedRolesForPhase(phase, sess.Lanes, req.RerunRoles),
			ValidatorModel: "structural-precheck",
		}
	}

	return orig, idx, proposal, nil
}

func (r *SwarmRunner) resolveBlackboardValidatorProfile(
	reqProfileID string,
	sessionReporterProfileID string,
	sessionSynthProfileID string,
) (ProviderConfig, bool) {
	if r == nil {
		return ProviderConfig{}, false
	}

	if id := strings.TrimSpace(reqProfileID); id != "" {
		if p, err := r.resolveSingleProfile(id); err == nil {
			return p, true
		}
	}
	if id := strings.TrimSpace(sessionReporterProfileID); id != "" {
		if p, err := r.resolveSingleProfile(id); err == nil {
			return p, true
		}
	}

	if r.store != nil {
		cfg := r.store.GetConfig()
		var best ProviderConfig
		bestTier := 0
		for _, p := range cfg.Profiles {
			if !p.Enabled {
				continue
			}
			if strings.TrimSpace(p.Model) == "" || strings.TrimSpace(p.BaseURL) == "" {
				continue
			}
			tier := profileFastTierScore(p)
			if tier > 0 && (bestTier == 0 || tier < bestTier) {
				best = p.Clone()
				bestTier = tier
			}
		}
		if bestTier > 0 {
			return best, true
		}
	}

	if p, err := r.resolveSingleProfile(""); err == nil {
		return p, true
	}
	if id := strings.TrimSpace(sessionSynthProfileID); id != "" {
		if p, err := r.resolveSingleProfile(id); err == nil {
			return p, true
		}
	}
	return ProviderConfig{}, false
}

func selectNearbyBlackboardEntries(entries []SwarmBlackboardEntry, targetIdx int, maxEntries int) []SwarmBlackboardEntry {
	if len(entries) <= 1 || maxEntries <= 0 {
		return nil
	}
	targetPhase := 0
	if targetIdx >= 0 && targetIdx < len(entries) {
		targetPhase = resolveBlackboardEntryPhase(entries[targetIdx])
	}

	type candidate struct {
		idx       int
		samePhase bool
		dist      int
	}
	cands := make([]candidate, 0, len(entries)-1)
	for i := range entries {
		if i == targetIdx {
			continue
		}
		dist := i - targetIdx
		if dist < 0 {
			dist = -dist
		}
		cands = append(cands, candidate{
			idx:       i,
			samePhase: resolveBlackboardEntryPhase(entries[i]) == targetPhase,
			dist:      dist,
		})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].samePhase != cands[j].samePhase {
			return cands[i].samePhase
		}
		if cands[i].dist != cands[j].dist {
			return cands[i].dist < cands[j].dist
		}
		return cands[i].idx < cands[j].idx
	})
	if len(cands) > maxEntries {
		cands = cands[:maxEntries]
	}
	sort.Slice(cands, func(i, j int) bool {
		return cands[i].idx < cands[j].idx
	})
	out := make([]SwarmBlackboardEntry, len(cands))
	for i, c := range cands {
		out[i] = entries[c.idx]
	}
	return out
}

func buildBlackboardValidatorSystemPrompt(locale string) string {
	var b strings.Builder
	b.WriteString("You are CAP's Blackboard Evidence Reason Validator for a 4-phase Reverse Engineering Swarm.\n")
	if NormalizeLocale(locale) == "zh-CN" {
		b.WriteString("Language requirement: Write \"summary\" and every item in \"issues\" in clear, concise Simplified Chinese (简体中文). Keep JSON keys and \"impacted_roles\" exact.\n\n")
	} else {
		b.WriteString("Language requirement: Write \"summary\" and every item in \"issues\" in clear, concise English. Keep JSON keys and \"impacted_roles\" exact.\n\n")
	}
	b.WriteString(`Your job is to rigorously review an operator's proposed revision to an existing Shared Blackboard evidence entry BEFORE the Blackboard is mutated or downstream agents are re-run.

APPROVAL RUBRIC:
- APPROVE (approved=true, score 70..100) ONLY IF the user's reason concretely explains WHY the original evidence is wrong, stale, or incomplete OR HOW the corrected value was verified (e.g. Frida trace, IDA/JADX offset, packet capture, parity mismatch, APK/device version change, runtime log) AND aligns logically with the proposed diff and surrounding Blackboard entries.
- REJECT (approved=false, score 0..59) if the reason is vague, unsupported, hand-wavy, off-topic, circular ("just update it", "seems wrong"), or contradicts the proposed diff or verified evidence without explanation.

STRICT OUTPUT CONTRACT:
Respond with ONLY a single valid JSON object (no markdown fences or extra prose):
{
  "approved": true,
  "score": 90,
  "summary": "one concise sentence explaining the verdict",
  "issues": ["specific issue if rejected, otherwise empty array"],
  "impacted_roles": ["dynamic-debugger", "algo-restorer", "service-deployer"]
}
Allowed values for "impacted_roles": "static-analyst", "dynamic-debugger", "algo-restorer", "service-deployer".`)
	return b.String()
}

func buildBlackboardValidatorUserPrompt(
	sess *SwarmSession,
	orig SwarmBlackboardEntry,
	origIdx int,
	proposal normalizedBlackboardProposal,
	redact bool,
) string {
	clean := func(s string) string {
		if !redact || s == "" {
			return s
		}
		out, _ := RedactSecrets(s)
		return out
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Swarm Goal: %s\n", clean(strings.TrimSpace(sess.Goal)))
	if sess.PackageName != "" || sess.TargetSO != "" {
		fmt.Fprintf(&b, "Target Metadata: package=%s, target_so=%s\n", clean(sess.PackageName), clean(sess.TargetSO))
	}

	b.WriteString("\n=== Original Blackboard Entry ===\n")
	fmt.Fprintf(&b, "- ID: %s\n", orig.ID)
	fmt.Fprintf(&b, "- Phase: %d | Role: %s | Revision: v%d\n", resolveBlackboardEntryPhase(orig), orig.Role, orig.Revision)
	fmt.Fprintf(&b, "- Kind: %s\n", orig.Kind)
	fmt.Fprintf(&b, "- Title: %s\n", clean(orig.Title))
	fmt.Fprintf(&b, "- Value: %s\n", clean(orig.Value))
	if orig.Evidence != "" {
		fmt.Fprintf(&b, "- Evidence: %s\n", clean(orig.Evidence))
	} else {
		b.WriteString("- Evidence: (none)\n")
	}

	b.WriteString("\n=== Proposed Revision ===\n")
	fmt.Fprintf(&b, "- Kind: %s\n", proposal.Kind)
	fmt.Fprintf(&b, "- Title: %s\n", proposal.Title)
	fmt.Fprintf(&b, "- Value: %s\n", proposal.Value)
	if proposal.Evidence != "" {
		fmt.Fprintf(&b, "- Evidence: %s\n", proposal.Evidence)
	} else {
		b.WriteString("- Evidence: (none)\n")
	}

	b.WriteString("\n=== Field Changes ===\n")
	if proposal.Kind != orig.Kind {
		fmt.Fprintf(&b, "- kind: %q -> %q\n", orig.Kind, proposal.Kind)
	}
	if proposal.Title != orig.Title {
		fmt.Fprintf(&b, "- title: %q -> %q\n", clean(orig.Title), proposal.Title)
	}
	if proposal.Value != orig.Value {
		fmt.Fprintf(&b, "- value: %q -> %q\n", clean(orig.Value), proposal.Value)
	}
	if proposal.Evidence != orig.Evidence {
		fmt.Fprintf(&b, "- evidence: %q -> %q\n", clean(orig.Evidence), proposal.Evidence)
	}

	b.WriteString("\n=== Operator's Reason ===\n")
	b.WriteString(proposal.Reason)
	b.WriteByte('\n')

	nearby := selectNearbyBlackboardEntries(sess.Blackboard, origIdx, maxBlackboardNearbyEntries)
	if len(nearby) > 0 {
		fmt.Fprintf(&b, "\n=== Nearby Blackboard Context (%d entries) ===\n", len(nearby))
		for _, e := range nearby {
			fmt.Fprintf(&b, "- [Phase %d | %s | %s] %s: %s", resolveBlackboardEntryPhase(e), e.Role, e.Kind, clean(e.Title), clean(e.Value))
			if e.Evidence != "" {
				fmt.Fprintf(&b, " (evidence: %s)", clean(e.Evidence))
			}
			b.WriteByte('\n')
		}
	}

	b.WriteString("\nEvaluate the operator's reason and return ONLY the strict JSON object.")
	return b.String()
}

type blackboardValidatorLLMOutput struct {
	Approved      *bool    `json:"approved"`
	Score         *int     `json:"score"`
	Summary       string   `json:"summary"`
	Issues        []string `json:"issues"`
	ImpactedRoles []string `json:"impacted_roles"`
}

func parseBlackboardValidationJSON(
	raw string,
	redact bool,
	profileSecrets []string,
	locale string,
	fallbackImpacted []string,
) (BlackboardValidationResult, error) {
	cand, ok := ExtractStrictJSONObject(raw)
	if !ok {
		return BlackboardValidationResult{}, errors.New("no strict JSON object found in blackboard validator output")
	}

	var parsed blackboardValidatorLLMOutput
	if err := json.Unmarshal([]byte(cand), &parsed); err != nil {
		return BlackboardValidationResult{}, fmt.Errorf("unmarshal blackboard validator JSON: %w", err)
	}
	if parsed.Approved == nil {
		return BlackboardValidationResult{}, errors.New("blackboard validator JSON missing required boolean field \"approved\"")
	}

	approved := *parsed.Approved
	score := 0
	if parsed.Score != nil {
		score = *parsed.Score
	} else if approved {
		score = 82
	} else {
		score = 25
	}
	if score < 0 {
		score = 0
	} else if score > 100 {
		score = 100
	}

	summary := cleanBlackboardField(parsed.Summary, maxBlackboardSummaryBytes, redact, profileSecrets)
	var issues []string
	if len(parsed.Issues) > 0 {
		seen := make(map[string]struct{}, len(parsed.Issues))
		for _, item := range parsed.Issues {
			c := cleanBlackboardField(item, 240, redact, profileSecrets)
			if c == "" {
				continue
			}
			if _, dup := seen[c]; dup {
				continue
			}
			seen[c] = struct{}{}
			issues = append(issues, c)
			if len(issues) >= 6 {
				break
			}
		}
	}

	verdict := BlackboardVerdictRejected
	if approved {
		verdict = BlackboardVerdictApproved
		if summary == "" {
			summary = localizedBBText(locale, "修正理由具备明确技术依据且与变更一致，校验通过。", "Update reason is technically grounded and consistent with the proposed diff.")
		}
	} else {
		if summary == "" {
			if len(issues) > 0 {
				summary = issues[0]
			} else {
				summary = localizedBBText(locale, "修正理由依据不足或与变更内容不匹配，校验未通过。", "Update reason lacks sufficient technical justification or does not align with the proposed change.")
			}
		}
		if len(issues) == 0 {
			issues = []string{summary}
		}
	}

	impacted := normalizeSwarmTargetRoles(parsed.ImpactedRoles)
	if len(impacted) == 0 {
		impacted = append([]string(nil), fallbackImpacted...)
	}

	return BlackboardValidationResult{
		Approved:      approved,
		Score:         score,
		Verdict:       verdict,
		Summary:       summary,
		Issues:        issues,
		ImpactedRoles: impacted,
		Fallback:      false,
	}, nil
}

func validateBlackboardReasonDeterministicFallback(
	proposal normalizedBlackboardProposal,
	locale string,
	modelLabel string,
	impactedRoles []string,
) BlackboardValidationResult {
	if strings.TrimSpace(modelLabel) == "" {
		modelLabel = "deterministic-fallback"
	}

	reasonRunes := countNonWhitespaceRunes(proposal.Reason)
	isFiller := isFillerOrGibberishReason(proposal.Reason)
	cues := countConcreteVerificationCues(proposal.Reason)

	if reasonRunes >= minBlackboardFallbackReasonRunes && !isFiller && cues > 0 {
		score := 72 + min(cues*3, 13) // 75..85
		return BlackboardValidationResult{
			Approved:       true,
			Score:          score,
			Verdict:        BlackboardVerdictApproved,
			Summary:        localizedBBText(locale, "离线确定性校验通过：理由包含明确的技术/实测依据，允许修订黑板证据。", "Offline deterministic validation passed: rationale contains concrete technical/verification justification."),
			ImpactedRoles:  append([]string(nil), impactedRoles...),
			ValidatorModel: modelLabel,
			Fallback:       true,
		}
	}

	var issues []string
	score := 25
	if reasonRunes < minBlackboardFallbackReasonRunes {
		score = 15
		issues = append(issues, localizedBBText(
			locale,
			fmt.Sprintf("离线校验要求修正理由至少包含 %d 个有效字符（当前 %d 个）", minBlackboardFallbackReasonRunes, reasonRunes),
			fmt.Sprintf("Offline validation requires at least %d non-whitespace characters (got %d)", minBlackboardFallbackReasonRunes, reasonRunes),
		))
	}
	if isFiller {
		score = 10
		issues = append(issues, localizedBBText(
			locale,
			"理由为占位或敷衍文本，无法通过校验",
			"Reason appears to be filler or non-substantive text",
		))
	}
	if cues == 0 {
		issues = append(issues, localizedBBText(
			locale,
			"缺少具体的技术或验证依据关键词（如 Frida、IDA/JADX、偏移、抓包、实测、密钥、签名、parity 等）",
			"Missing concrete technical or verification evidence terms (e.g. Frida, IDA/JADX, offset, capture, verified, parity, key, endpoint, 0x...)",
		))
	}
	summary := localizedBBText(
		locale,
		"离线确定性校验未通过：请补充具体的逆向/抓包/实测依据后再提交修订。",
		"Offline deterministic validation rejected: please provide concrete reverse-engineering, capture, or verification evidence.",
	)
	return BlackboardValidationResult{
		Approved:       false,
		Score:          score,
		Verdict:        BlackboardVerdictRejected,
		Summary:        summary,
		Issues:         issues,
		ImpactedRoles:  append([]string(nil), impactedRoles...),
		ValidatorModel: modelLabel,
		Fallback:       true,
	}
}

// ValidateBlackboardUpdate runs the 2-layer reason validation engine against a
// snapshot of sess without mutating sess or cancelling any active run.
func (r *SwarmRunner) ValidateBlackboardUpdate(
	ctx context.Context,
	sess *SwarmSession,
	req BlackboardUpdateRequest,
) (BlackboardValidationResult, error) {
	val, _, _, _, err := r.validateBlackboardUpdateInternal(ctx, sess, req)
	return val, err
}

func (r *SwarmRunner) validateBlackboardUpdateInternal(
	ctx context.Context,
	sess *SwarmSession,
	req BlackboardUpdateRequest,
) (BlackboardValidationResult, SwarmBlackboardEntry, normalizedBlackboardProposal, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	locale := NormalizeLocale(req.Locale)
	cfg := defaultAIConfig()
	if r != nil {
		cfg = r.getConfigSafe()
	}

	// Layer 1: Instant deterministic structural pre-checks (always before any LLM call).
	orig, origIdx, proposal, precheckReject := runBlackboardStructuralPreChecks(sess, req, cfg.RedactSecrets, locale)
	if precheckReject != nil {
		return *precheckReject, orig, proposal, false, nil
	}

	phase := resolveBlackboardEntryPhase(orig)
	defaultImpacted := ComputeImpactedRolesForPhase(phase, sess.Lanes, req.RerunRoles)

	// Layer 2: AI semantic reason verifier (with deterministic fallback).
	var (
		profile    ProviderConfig
		hasProfile bool
	)
	if r != nil && r.client != nil {
		profile, hasProfile = r.resolveBlackboardValidatorProfile(req.ProfileID, sess.ReporterProfileID, sess.SynthesisProfileID)
	}

	if !hasProfile || r == nil || r.client == nil {
		det := validateBlackboardReasonDeterministicFallback(proposal, locale, "deterministic-fallback", defaultImpacted)
		return det, orig, proposal, true, nil
	}

	if ctx.Err() != nil {
		return BlackboardValidationResult{}, orig, proposal, false, ctx.Err()
	}

	profileSecrets := collectProfileSecrets(profile)
	sysPrompt := buildBlackboardValidatorSystemPrompt(locale)
	userPrompt := buildBlackboardValidatorUserPrompt(sess, orig, origIdx, proposal, cfg.RedactSecrets)

	start := time.Now()
	comp, err := r.client.CompleteResilient(ctx, profile, sysPrompt, userPrompt, RetryPolicy{
		MaxRetries:    1,
		BaseDelay:     r.retryBaseDelay,
		MaxDelay:      r.retryMaxDelay,
		MinTimeoutSec: 45,
	})
	latencyMs := time.Since(start).Milliseconds()

	if ctx.Err() != nil {
		return BlackboardValidationResult{}, orig, proposal, false, ctx.Err()
	}

	if err != nil {
		r.recordUsage(UsageRecord{
			Kind:      UsageKindSwarm,
			ProfileID: profile.ID,
			Provider:  profile.Provider,
			Model:     profile.Model,
			CaseID:    sess.CaseID,
			Scope:     "blackboard_validator",
			Label:     fmt.Sprintf("blackboard validate %s", orig.ID),
			LatencyMs: latencyMs,
			Success:   false,
		})
		det := validateBlackboardReasonDeterministicFallback(proposal, locale, profile.Model, defaultImpacted)
		return det, orig, proposal, true, nil
	}

	r.recordUsage(UsageRecord{
		Kind:             UsageKindSwarm,
		ProfileID:        profile.ID,
		Provider:         profile.Provider,
		Model:            profile.Model,
		CaseID:           sess.CaseID,
		Scope:            "blackboard_validator",
		Label:            fmt.Sprintf("blackboard validate %s", orig.ID),
		PromptTokens:     comp.PromptTokens,
		CompletionTokens: comp.CompletionTokens,
		TotalTokens:      comp.PromptTokens + comp.CompletionTokens,
		LatencyMs:        latencyMs,
		Success:          true,
	})

	parsed, parseErr := parseBlackboardValidationJSON(comp.Content, cfg.RedactSecrets, profileSecrets, locale, defaultImpacted)
	if parseErr != nil {
		det := validateBlackboardReasonDeterministicFallback(proposal, locale, profile.Model, defaultImpacted)
		det.PromptTokens = comp.PromptTokens
		det.CompletionTokens = comp.CompletionTokens
		return det, orig, proposal, true, nil
	}

	parsed.ValidatorModel = profile.Model
	parsed.PromptTokens = comp.PromptTokens
	parsed.CompletionTokens = comp.CompletionTokens
	if len(parsed.ImpactedRoles) > 0 {
		parsed.ImpactedRoles = ComputeImpactedRolesForPhase(phase, sess.Lanes, parsed.ImpactedRoles)
	}
	return parsed, orig, proposal, true, nil
}

func invalidateMilestonesForBlackboardPhase(milestones map[string]string, phase int) []string {
	if milestones == nil {
		return nil
	}
	var targets []string
	switch phase {
	case 1, 2, 3:
		targets = []string{SwarmMilestoneParityVerified, SwarmMilestoneServiceDeployed}
	case 4:
		targets = []string{SwarmMilestoneServiceDeployed}
	default:
		targets = []string{SwarmMilestoneParityVerified, SwarmMilestoneServiceDeployed}
	}
	var invalidated []string
	for _, key := range targets {
		if normalizeMilestoneValue(milestones[key]) == MilestoneStatusVerified {
			milestones[key] = MilestoneStatusGap
			invalidated = append(invalidated, key)
		}
	}
	return invalidated
}

func buildBlackboardRerunPrompt(
	locale string,
	phase int,
	oldEntry SwarmBlackboardEntry,
	newEntry SwarmBlackboardEntry,
	reason string,
) string {
	isZH := NormalizeLocale(locale) == "zh-CN"
	if isZH {
		var msg string
		if oldEntry.Value != newEntry.Value {
			msg = fmt.Sprintf(
				"【人工校正证据已校验通过】Phase %d 黑板条目 `%s` 已从 `%s` 修订为 `%s`（理由：%s）。请严格以修订后的证据为准重新验证并更新本阶段与下游结论，禁止沿用已废弃旧值。",
				phase, newEntry.Title, oldEntry.Value, newEntry.Value, reason,
			)
		} else {
			msg = fmt.Sprintf(
				"【人工校正证据已校验通过】Phase %d 黑板条目 `%s`（值：`%s`）已修订元信息/支撑依据（理由：%s）。请严格以修订后的证据为准重新验证并更新本阶段与下游结论，禁止沿用已废弃旧结论。",
				phase, newEntry.Title, newEntry.Value, reason,
			)
		}
		if newEntry.Evidence != "" && newEntry.Evidence != oldEntry.Evidence {
			msg += fmt.Sprintf(" 最新支撑依据：%s。", newEntry.Evidence)
		}
		return msg
	}

	var msg string
	if oldEntry.Value != newEntry.Value {
		msg = fmt.Sprintf(
			"[Human-Corrected Evidence Validated] Phase %d Blackboard entry `%s` has been revised from `%s` to `%s` (reason: %s). Strictly use this validated evidence to re-verify and update this phase and downstream conclusions; do NOT reuse the deprecated old value.",
			phase, newEntry.Title, oldEntry.Value, newEntry.Value, reason,
		)
	} else {
		msg = fmt.Sprintf(
			"[Human-Corrected Evidence Validated] Phase %d Blackboard entry `%s` (value: `%s`) metadata/supporting evidence has been revised (reason: %s). Strictly use this validated evidence to re-verify and update this phase and downstream conclusions.",
			phase, newEntry.Title, newEntry.Value, reason,
		)
	}
	if newEntry.Evidence != "" && newEntry.Evidence != oldEntry.Evidence {
		msg += fmt.Sprintf(" Updated supporting evidence: %s.", newEntry.Evidence)
	}
	return msg
}

func buildBlackboardAuditConversationMessage(
	locale string,
	phase int,
	oldEntry SwarmBlackboardEntry,
	newEntry SwarmBlackboardEntry,
	reason string,
	val BlackboardValidationResult,
) string {
	if NormalizeLocale(locale) == "zh-CN" {
		if oldEntry.Value != newEntry.Value {
			return fmt.Sprintf(
				"【黑板证据已校验修订 v%d · %d/100】Phase %d「%s」：`%s` → `%s`（理由：%s）",
				newEntry.Revision, val.Score, phase, newEntry.Title, oldEntry.Value, newEntry.Value, reason,
			)
		}
		return fmt.Sprintf(
			"【黑板证据已校验修订 v%d · %d/100】Phase %d「%s」已更新元信息/依据（理由：%s）",
			newEntry.Revision, val.Score, phase, newEntry.Title, reason,
		)
	}
	if oldEntry.Value != newEntry.Value {
		return fmt.Sprintf(
			"[Blackboard Evidence Validated v%d · %d/100] Phase %d %q: `%s` -> `%s` (reason: %s)",
			newEntry.Revision, val.Score, phase, newEntry.Title, oldEntry.Value, newEntry.Value, reason,
		)
	}
	return fmt.Sprintf(
		"[Blackboard Evidence Validated v%d · %d/100] Phase %d %q metadata/evidence updated (reason: %s)",
		newEntry.Revision, val.Score, phase, newEntry.Title, reason,
	)
}

func applyBlackboardMutationLocked(
	sess *SwarmSession,
	entryID string,
	proposal normalizedBlackboardProposal,
	val BlackboardValidationResult,
	autoRerun bool,
	explicitRerunRoles []string,
	locale string,
	now string,
) (updatedEntry SwarmBlackboardEntry, oldEntry SwarmBlackboardEntry, rerunRoles []string, rerunPrompt string, err error) {
	idx := findBlackboardEntryIndex(sess.Blackboard, entryID)
	if idx < 0 {
		return SwarmBlackboardEntry{}, SwarmBlackboardEntry{}, nil, "", fmt.Errorf("blackboard entry %q no longer exists", entryID)
	}

	oldEntry = sess.Blackboard[idx].Clone()
	phase := resolveBlackboardEntryPhase(oldEntry)
	rerunRoles = ComputeImpactedRolesForPhase(phase, sess.Lanes, explicitRerunRoles)

	entry := &sess.Blackboard[idx]
	revRecord := SwarmBlackboardRevision{
		Revision:          oldEntry.Revision,
		Title:             oldEntry.Title,
		Kind:              oldEntry.Kind,
		Value:             oldEntry.Value,
		Evidence:          oldEntry.Evidence,
		Reason:            proposal.Reason,
		ValidationSummary: val.Summary,
		ValidationScore:   val.Score,
		UpdatedBy:         "user",
		Timestamp:         now,
	}
	entry.History = append(entry.History, revRecord)
	if len(entry.History) > maxBlackboardRevisionHistory {
		trimmed := make([]SwarmBlackboardRevision, maxBlackboardRevisionHistory)
		copy(trimmed, entry.History[len(entry.History)-maxBlackboardRevisionHistory:])
		entry.History = trimmed
	}

	entry.PreviousValue = oldEntry.Value
	entry.Revision = oldEntry.Revision + 1
	entry.Kind = proposal.Kind
	entry.Title = proposal.Title
	entry.Value = proposal.Value
	entry.Evidence = proposal.Evidence
	entry.UpdatedAt = now
	entry.UpdatedBy = "user"
	entry.UpdateReason = proposal.Reason
	entry.ValidationSummary = val.Summary

	if sess.Milestones == nil {
		sess.Milestones = defaultSwarmMilestones()
	}
	invalidateMilestonesForBlackboardPhase(sess.Milestones, phase)

	if autoRerun {
		sess.Synthesis = nil
	}

	updatedEntry = entry.Clone()
	rerunPrompt = buildBlackboardRerunPrompt(locale, phase, oldEntry, updatedEntry, proposal.Reason)

	round := sess.CurrentRound
	if round < 1 {
		round = 1
	}
	appendSwarmConversationLocked(sess, SwarmChatMessage{
		ID:          generateHarnessID("msg"),
		Sender:      "user",
		Role:        updatedEntry.Role,
		TargetRoles: append([]string(nil), rerunRoles...),
		Content:     buildBlackboardAuditConversationMessage(locale, phase, oldEntry, updatedEntry, proposal.Reason, val),
		Round:       round,
		Timestamp:   now,
	})

	return updatedEntry, oldEntry, rerunRoles, rerunPrompt, nil
}

func (r *SwarmRunner) isRunActive(caseID string) bool {
	if r == nil || caseID == "" {
		return false
	}
	r.mu.Lock()
	act, ok := r.active[caseID]
	active := ok && act != nil && !act.finished
	r.mu.Unlock()
	return active
}

func (r *SwarmRunner) waitForRunInactive(ctx context.Context, caseID string, timeout time.Duration) bool {
	if !r.isRunActive(caseID) {
		return true
	}
	if timeout <= 0 {
		return false
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(blackboardCancelPollInterval)
	defer ticker.Stop()

	for {
		if !r.isRunActive(caseID) {
			return true
		}
		select {
		case <-ctx.Done():
			return !r.isRunActive(caseID)
		case <-deadline.C:
			return !r.isRunActive(caseID)
		case <-ticker.C:
		}
	}
}

func (r *SwarmRunner) loadSessionSnapshotForBlackboard(caseID, path string) (*SwarmSession, error) {
	r.fileMu.Lock()
	defer r.fileMu.Unlock()

	r.mu.Lock()
	if act, ok := r.active[caseID]; ok && act != nil && !act.discard && act.session != nil {
		snap := act.session.Clone()
		r.mu.Unlock()
		return snap, nil
	}
	r.mu.Unlock()

	sess, exists, loadErr := readSwarmSessionFile(path)
	if loadErr != nil {
		return nil, loadErr
	}
	if !exists || sess == nil {
		return nil, fmt.Errorf("no swarm session found for case %q", caseID)
	}
	markSwarmSessionCached(sess)
	normalizeDetachedSwarmStatus(sess)
	return sess, nil
}

// UpdateSwarmBlackboard validates the user's rationale via the 2-layer reason
// validation engine and, ONLY when Validation.Approved is true, atomically
// updates the Blackboard entry in-place with revision history, invalidates
// stale downstream milestones, optionally cancels an active run for targeted
// rerun, records an audited conversation message, persists with 0600 atomic
// writes, and emits SwarmEventBlackboardUpdated.
func (r *SwarmRunner) UpdateSwarmBlackboard(
	ctx context.Context,
	req BlackboardUpdateRequest,
	emit func(SwarmEvent),
) (*BlackboardUpdateResult, error) {
	if r == nil {
		return nil, errors.New("swarm runner is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	caseID := strings.TrimSpace(req.CaseID)
	path, err := r.swarmFilePath(caseID)
	if err != nil {
		return nil, err
	}
	locale := NormalizeLocale(req.Locale)

	// Step 1: Capture read-only session snapshot under strict lock order (fileMu -> mu).
	snap, err := r.loadSessionSnapshotForBlackboard(caseID, path)
	if err != nil {
		return nil, err
	}

	// Step 2: Run 2-layer reason validation WITHOUT holding any lock and WITHOUT
	// mutating the Blackboard or cancelling any running swarm.
	val, orig, proposal, _, err := r.validateBlackboardUpdateInternal(ctx, snap, req)
	if err != nil {
		return nil, err
	}
	if !val.Approved {
		var origPtr *SwarmBlackboardEntry
		if strings.TrimSpace(orig.ID) != "" {
			cp := orig.Clone()
			origPtr = &cp
		}
		return &BlackboardUpdateResult{
			Updated:    false,
			Cancelled:  false,
			Entry:      origPtr,
			Validation: val,
		}, nil
	}

	// Step 3: Approved! If AutoRerun is requested and a swarm is currently running,
	// cancel it cleanly and wait briefly for slot release so immediate StartAISwarm succeeds.
	cancelled := false
	if req.AutoRerun && r.isRunActive(caseID) {
		if r.CancelSwarm(caseID) {
			cancelled = true
			r.waitForRunInactive(ctx, caseID, blackboardCancelWaitTimeout)
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	// Step 4: Atomically mutate & persist under strict lock order (fileMu -> mu).
	now := time.Now().UTC().Format(time.RFC3339Nano)
	entryID := strings.TrimSpace(req.EntryID)

	var (
		updatedEntry  SwarmBlackboardEntry
		rerunRoles    []string
		rerunPrompt   string
		persistedSnap *SwarmSession
		activeForEmit *activeSwarmRun
		effectiveEmit func(SwarmEvent)
	)

	r.fileMu.Lock()
	r.mu.Lock()
	act, isActive := r.active[caseID]
	if isActive && act != nil && !act.discard && act.session != nil {
		var applyErr error
		updatedEntry, _, rerunRoles, rerunPrompt, applyErr = applyBlackboardMutationLocked(
			act.session, entryID, proposal, val, req.AutoRerun, req.RerunRoles, locale, now,
		)
		if applyErr != nil {
			r.mu.Unlock()
			r.fileMu.Unlock()
			return nil, applyErr
		}
		act.session.UpdatedAt = now
		if act.session.CreatedAt == "" {
			act.session.CreatedAt = now
		}
		persistedSnap = act.session.Clone()
		activeForEmit = act
		effectiveEmit = emit
		if effectiveEmit == nil {
			effectiveEmit = act.emitFn
		}
		r.mu.Unlock()

		writeErr := r.writeSwarmSessionFileLocked(path, persistedSnap)
		r.fileMu.Unlock()
		if writeErr != nil {
			return nil, writeErr
		}
	} else {
		r.mu.Unlock()
		latest, exists, loadErr := readSwarmSessionFile(path)
		if loadErr != nil {
			r.fileMu.Unlock()
			return nil, loadErr
		}
		if !exists || latest == nil {
			r.fileMu.Unlock()
			return nil, fmt.Errorf("no swarm session found for case %q", caseID)
		}
		markSwarmSessionCached(latest)
		normalizeDetachedSwarmStatus(latest)

		var applyErr error
		updatedEntry, _, rerunRoles, rerunPrompt, applyErr = applyBlackboardMutationLocked(
			latest, entryID, proposal, val, req.AutoRerun, req.RerunRoles, locale, now,
		)
		if applyErr != nil {
			r.fileMu.Unlock()
			return nil, applyErr
		}
		latest.UpdatedAt = now
		if latest.CreatedAt == "" {
			latest.CreatedAt = now
		}
		persistedSnap = latest.Clone()
		effectiveEmit = emit
		writeErr := r.writeSwarmSessionFileLocked(path, persistedSnap)
		r.fileMu.Unlock()
		if writeErr != nil {
			return nil, writeErr
		}
	}

	if len(val.ImpactedRoles) == 0 {
		val.ImpactedRoles = append([]string(nil), rerunRoles...)
	}

	entryCopy := updatedEntry.Clone()
	evMsg := fmt.Sprintf("[%s] %s (v%d)", entryCopy.Kind, entryCopy.Title, entryCopy.Revision)
	if !utf8.ValidString(evMsg) {
		evMsg = strings.ToValidUTF8(evMsg, "")
	}
	ev := SwarmEvent{
		SessionID:  persistedSnap.ID,
		CaseID:     persistedSnap.CaseID,
		Phase:      SwarmEventBlackboardUpdated,
		Role:       entryCopy.Role,
		Round:      persistedSnap.CurrentRound,
		Milestones: cloneMilestones(persistedSnap.Milestones),
		Message:    evMsg,
		Entry:      &entryCopy,
		Session:    persistedSnap.Clone(),
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
	}
	if activeForEmit != nil {
		activeForEmit.emit(effectiveEmit, ev)
	} else if effectiveEmit != nil {
		effectiveEmit(ev)
	}

	resEntry := updatedEntry.Clone()
	return &BlackboardUpdateResult{
		Updated:     true,
		Cancelled:   cancelled,
		Entry:       &resEntry,
		Validation:  val,
		Session:     persistedSnap,
		RerunRoles:  rerunRoles,
		RerunPrompt: rerunPrompt,
	}, nil
}

func resolveBlackboardAddPhase(rawPhase, rawKind, source string) (phase int, role string, isTraffic bool) {
	p := strings.ToLower(strings.TrimSpace(rawPhase))
	switch p {
	case "traffic", "capture", "recon", "flows", "0":
		return 1, SwarmRoleStatic, true
	case "static", "1", SwarmRoleStatic:
		return 1, SwarmRoleStatic, false
	case "dynamic", "frida", "hook", "2", SwarmRoleDynamic:
		return 2, SwarmRoleDynamic, false
	case "emulate", "algo", "algorithm", "crypto", "parity", "3", SwarmRoleAlgo:
		return 3, SwarmRoleAlgo, false
	case "synthesis", "deploy", "deliver", "gateway", "4", SwarmRoleDeploy:
		return 4, SwarmRoleDeploy, false
	}

	if strings.Contains(strings.ToLower(strings.TrimSpace(source)), "frida") {
		return 2, SwarmRoleDynamic, false
	}
	normKind := normalizeBlackboardKind(rawKind, "", "")
	switch normKind {
	case "hook":
		return 2, SwarmRoleDynamic, false
	case "crypto", "parity":
		return 3, SwarmRoleAlgo, false
	case "gateway", "deploy":
		return 4, SwarmRoleDeploy, false
	default:
		return 1, SwarmRoleStatic, false
	}
}

func computeRecommendedRerunRolesForAdd(phase int, isTraffic bool, sessionLanes []SwarmAgentLane) []string {
	if isTraffic {
		return ComputeImpactedRolesForPhase(0, sessionLanes, nil)
	}
	return ComputeImpactedRolesForPhase(phase, sessionLanes, nil)
}

func (r *SwarmRunner) collectAllStoreSecrets() []string {
	if r == nil || r.store == nil {
		return nil
	}
	cfg := r.store.GetConfig()
	seen := make(map[string]struct{})
	var out []string
	for _, p := range cfg.Profiles {
		for _, sec := range collectProfileSecrets(p) {
			if _, dup := seen[sec]; dup {
				continue
			}
			seen[sec] = struct{}{}
			out = append(out, sec)
		}
	}
	return out
}

func newIdleSwarmSessionShell(caseID, now string) *SwarmSession {
	return &SwarmSession{
		ID:               generateHarnessID("swm"),
		CaseID:           caseID,
		ExecutionMode:    SwarmExecAdaptive,
		MaxConcurrency:   defaultSwarmMaxConcurrency,
		MaxStepsPerAgent: defaultSwarmMaxSteps,
		CurrentRound:     0,
		MaxRounds:        1,
		Milestones:       defaultSwarmMilestones(),
		Conversation:     []SwarmChatMessage{},
		PendingQuestions: []SwarmPendingQuestion{},
		Status:           SwarmStatusIdle,
		Lanes:            []SwarmAgentLane{},
		Blackboard:       []SwarmBlackboardEntry{},
		ProgressReports:  []SwarmProgressReport{},
		CreatedAt:        now,
		UpdatedAt:        now,
	}
}

func appendOperatorBlackboardEntryLocked(sess *SwarmSession, entry SwarmBlackboardEntry) {
	if sess.Blackboard == nil {
		sess.Blackboard = []SwarmBlackboardEntry{}
	}
	if len(sess.Blackboard) >= maxSwarmBlackboardEntries {
		keep := maxSwarmBlackboardEntries - 1
		trimmed := make([]SwarmBlackboardEntry, keep, maxSwarmBlackboardEntries)
		copy(trimmed, sess.Blackboard[len(sess.Blackboard)-keep:])
		sess.Blackboard = trimmed
	}
	sess.Blackboard = append(sess.Blackboard, entry)
	if sess.Milestones == nil {
		sess.Milestones = defaultSwarmMilestones()
	}
}

// AddSwarmBlackboardEntry pins a new human-verified evidence entry directly onto
// a Case's Shared Evidence Blackboard. If no persisted Swarm session exists yet
// for the case, it creates a clean initialized idle SwarmSession shell so
// operators can build up verified evidence before launching AI Swarm.
func (r *SwarmRunner) AddSwarmBlackboardEntry(
	ctx context.Context,
	req BlackboardAddRequest,
	emit func(SwarmEvent),
) (*BlackboardAddResult, error) {
	if r == nil {
		return nil, errors.New("swarm runner is not initialized")
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	caseID := strings.TrimSpace(req.CaseID)
	path, err := r.swarmFilePath(caseID)
	if err != nil {
		return nil, err
	}

	cfg := r.getConfigSafe()
	profileSecrets := r.collectAllStoreSecrets()

	title := cleanBlackboardField(req.Title, 180, cfg.RedactSecrets, profileSecrets)
	value := cleanBlackboardField(req.Value, 2048, cfg.RedactSecrets, profileSecrets)
	if title == "" {
		return nil, errors.New("blackboard entry title is required")
	}
	if value == "" {
		return nil, errors.New("blackboard entry value is required")
	}

	detail := cleanBlackboardField(req.Detail, 1024, cfg.RedactSecrets, profileSecrets)
	artifactPath := cleanBlackboardField(req.ArtifactPath, 512, cfg.RedactSecrets, profileSecrets)
	source := strings.TrimSpace(req.Source)
	if source == "" {
		source = "operator_blackboard"
	} else if len(source) > 64 {
		source = truncatePrefixUTF8(source, 64)
	}

	phase, role, isTraffic := resolveBlackboardAddPhase(req.Phase, req.Kind, source)
	kind := normalizeBlackboardKind(req.Kind, role, title+" "+value)

	var evParts []string
	if detail != "" {
		evParts = append(evParts, detail)
	}
	if artifactPath != "" {
		evParts = append(evParts, "artifact: "+artifactPath)
	}
	if len(evParts) == 0 {
		evParts = append(evParts, source)
	}
	evidence := cleanBlackboardField(strings.Join(evParts, " | "), 512, cfg.RedactSecrets, profileSecrets)

	now := time.Now().UTC().Format(time.RFC3339Nano)
	entry := SwarmBlackboardEntry{
		ID:           generateHarnessID("bb"),
		Role:         role,
		Phase:        phase,
		Kind:         kind,
		Title:        title,
		Value:        value,
		Evidence:     evidence,
		Detail:       detail,
		Source:       source,
		ArtifactPath: artifactPath,
		Verified:     true,
		Timestamp:    now,
	}

	var (
		persistedSnap *SwarmSession
		rerunRoles    []string
		activeForEmit *activeSwarmRun
		effectiveEmit func(SwarmEvent)
	)

	// Strictly maintain lock ordering: fileMu -> mu.
	r.fileMu.Lock()
	r.mu.Lock()
	act, isActive := r.active[caseID]
	if isActive && act != nil && !act.discard && act.session != nil {
		appendOperatorBlackboardEntryLocked(act.session, entry)
		act.session.UpdatedAt = now
		if act.session.CreatedAt == "" {
			act.session.CreatedAt = now
		}
		rerunRoles = computeRecommendedRerunRolesForAdd(phase, isTraffic, act.session.Lanes)
		persistedSnap = act.session.Clone()
		activeForEmit = act
		effectiveEmit = emit
		if effectiveEmit == nil {
			effectiveEmit = act.emitFn
		}
		r.mu.Unlock()

		writeErr := r.writeSwarmSessionFileLocked(path, persistedSnap)
		r.fileMu.Unlock()
		if writeErr != nil {
			return nil, writeErr
		}
	} else {
		r.mu.Unlock()
		latest, exists, loadErr := readSwarmSessionFile(path)
		if loadErr != nil {
			r.fileMu.Unlock()
			return nil, loadErr
		}
		if !exists || latest == nil {
			latest = newIdleSwarmSessionShell(caseID, now)
		} else {
			markSwarmSessionCached(latest)
			normalizeDetachedSwarmStatus(latest)
		}

		appendOperatorBlackboardEntryLocked(latest, entry)
		latest.UpdatedAt = now
		if latest.CreatedAt == "" {
			latest.CreatedAt = now
		}
		rerunRoles = computeRecommendedRerunRolesForAdd(phase, isTraffic, latest.Lanes)
		persistedSnap = latest.Clone()
		effectiveEmit = emit
		writeErr := r.writeSwarmSessionFileLocked(path, persistedSnap)
		r.fileMu.Unlock()
		if writeErr != nil {
			return nil, writeErr
		}
	}

	entryCopy := entry.Clone()
	evMsg := fmt.Sprintf("[%s] %s (%s)", entryCopy.Kind, entryCopy.Title, entryCopy.Source)
	if !utf8.ValidString(evMsg) {
		evMsg = strings.ToValidUTF8(evMsg, "")
	}
	ev := SwarmEvent{
		SessionID:  persistedSnap.ID,
		CaseID:     persistedSnap.CaseID,
		Phase:      SwarmEventBlackboardUpdated,
		Role:       entryCopy.Role,
		Round:      persistedSnap.CurrentRound,
		Milestones: cloneMilestones(persistedSnap.Milestones),
		Message:    evMsg,
		Entry:      &entryCopy,
		Session:    persistedSnap.Clone(),
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
	}
	if activeForEmit != nil {
		activeForEmit.emit(effectiveEmit, ev)
	} else if effectiveEmit != nil {
		effectiveEmit(ev)
	}

	return &BlackboardAddResult{
		Entry:                 entry.Clone(),
		RecommendedRerunRoles: rerunRoles,
		Session:               persistedSnap,
	}, nil
}
