package ai

import (
	"context"
	"fmt"
	"strings"
	"time"
)

const (
	// Dependency gate lifecycle states on SwarmAgentLane.GateStatus.
	SwarmGateReady     = "ready"
	SwarmGateWaiting   = "waiting"
	SwarmGateSatisfied = "satisfied"
	SwarmGateBlocked   = "blocked"
)

// SwarmLaneGateResult describes the live dependency & evidence precondition
// evaluation for a single specialist lane.
type SwarmLaneGateResult struct {
	Role       string   `json:"role"`
	DependsOn  []string `json:"depends_on,omitempty"`
	GateStatus string   `json:"gate_status"` // "ready" | "waiting" | "satisfied" | "blocked"
	GateReason string   `json:"gate_reason,omitempty"`
	BlockedBy  []string `json:"blocked_by,omitempty"`
}

// DependenciesForRole returns the ordered upstream specialist roles that role
// depends on, filtered strictly to roles present in activeRoleSet.
func DependenciesForRole(role string, activeRoleSet map[string]bool) []string {
	has := func(r string) bool {
		return activeRoleSet != nil && activeRoleSet[r]
	}
	var deps []string
	switch strings.ToLower(strings.TrimSpace(role)) {
	case SwarmRoleStatic:
		return nil
	case SwarmRoleDynamic:
		if has(SwarmRoleStatic) {
			deps = append(deps, SwarmRoleStatic)
		}
	case SwarmRoleAlgo:
		if has(SwarmRoleStatic) {
			deps = append(deps, SwarmRoleStatic)
		}
		if has(SwarmRoleDynamic) {
			deps = append(deps, SwarmRoleDynamic)
		}
	case SwarmRoleDeploy:
		if has(SwarmRoleAlgo) {
			deps = append(deps, SwarmRoleAlgo)
		} else {
			if has(SwarmRoleDynamic) {
				deps = append(deps, SwarmRoleDynamic)
			}
			if has(SwarmRoleStatic) {
				deps = append(deps, SwarmRoleStatic)
			}
		}
	}
	return deps
}

// HasStaticAnchorEvidence reports whether the shared Blackboard already carries
// at least one concrete static anchor (symbol, endpoint, or static crypto/finding).
func HasStaticAnchorEvidence(sess *SwarmSession) bool {
	if sess == nil || len(sess.Blackboard) == 0 {
		return false
	}
	for _, entry := range sess.Blackboard {
		kind := strings.ToLower(strings.TrimSpace(entry.Kind))
		if kind == "symbol" || kind == "endpoint" {
			return true
		}
		if entry.Role == SwarmRoleStatic && (kind == "crypto" || kind == "finding") {
			return true
		}
	}
	return false
}

// HasSufficientStaticCryptoEvidence reports whether static analysis already
// verified static_mapped AND published concrete crypto/disassembly evidence
// strong enough to support offline static algorithm reconstruction when dynamic
// instrumentation is unavailable.
func HasSufficientStaticCryptoEvidence(sess *SwarmSession) bool {
	if sess == nil || milestoneOf(sess, SwarmMilestoneStaticMapped) != MilestoneStatusVerified {
		return false
	}
	hasCrypto := false
	hasAnchor := false
	for _, entry := range sess.Blackboard {
		kind := strings.ToLower(strings.TrimSpace(entry.Kind))
		if kind == "crypto" || kind == "parity" {
			hasCrypto = true
		}
		if kind == "symbol" || kind == "endpoint" {
			hasAnchor = true
		}
	}
	return hasCrypto && hasAnchor
}

func hasStaticCryptoAndEndpointEvidence(sess *SwarmSession) bool {
	if sess == nil || milestoneOf(sess, SwarmMilestoneStaticMapped) != MilestoneStatusVerified {
		return false
	}
	hasCrypto := false
	hasEndpoint := false
	for _, entry := range sess.Blackboard {
		kind := strings.ToLower(strings.TrimSpace(entry.Kind))
		if kind == "crypto" || kind == "parity" {
			hasCrypto = true
		}
		if kind == "endpoint" || kind == "hook" {
			hasEndpoint = true
		}
	}
	return hasCrypto && hasEndpoint
}

func milestoneOf(sess *SwarmSession, key string) string {
	if sess == nil || sess.Milestones == nil {
		return MilestoneStatusPending
	}
	return normalizeMilestoneValue(sess.Milestones[key])
}

func isLaneUnfinishedStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "", SwarmLaneStatusPending, SwarmLaneStatusWaitingDeps, SwarmLaneStatusRunning:
		return true
	default:
		return false
	}
}

func hasAnyCachedStep(steps []AgentStep) bool {
	for _, st := range steps {
		if st.Cached {
			return true
		}
	}
	return false
}

// hasPriorVerifiedStaticAnchors returns true when static_mapped was ALREADY
// verified in an earlier round or prior persisted run (with concrete Blackboard
// static anchors), allowing adaptive mode to safely run dynamic-debugger
// concurrently with static-analyst refinement.
func hasPriorVerifiedStaticAnchors(sess *SwarmSession, staticLane SwarmAgentLane, hasStatic bool) bool {
	if sess == nil {
		return false
	}
	if milestoneOf(sess, SwarmMilestoneStaticMapped) != MilestoneStatusVerified {
		return false
	}
	if !HasStaticAnchorEvidence(sess) {
		return false
	}
	if sess.CurrentRound > 1 {
		return true
	}
	if hasStatic && (strings.TrimSpace(staticLane.CompletedAt) != "" || hasAnyCachedStep(staticLane.Steps) || strings.TrimSpace(staticLane.Conclusion) != "") {
		return true
	}
	return false
}

func hasPendingQuestionForRole(sess *SwarmSession, role string) bool {
	if sess == nil || len(sess.PendingQuestions) == 0 {
		return false
	}
	for _, pq := range sess.PendingQuestions {
		if pq.Role == role {
			return true
		}
	}
	return false
}

func hasPendingAskUserForRole(sess *SwarmSession, role string) bool {
	if sess == nil || len(sess.PendingQuestions) == 0 {
		return false
	}
	for _, pq := range sess.PendingQuestions {
		if pq.Role == role && (pq.Kind == "ask_user" || pq.Kind == "blocker") {
			return true
		}
	}
	return false
}

func hasPausedOrHumanBlockedLane(sess *SwarmSession) bool {
	if sess == nil {
		return false
	}
	for _, ln := range sess.Lanes {
		if ln.Status == SwarmLaneStatusPaused {
			return true
		}
	}
	hasAskUser := false
	for _, pq := range sess.PendingQuestions {
		if pq.Kind == "ask_user" {
			hasAskUser = true
			break
		}
	}
	if hasAskUser {
		for _, ln := range sess.Lanes {
			if ln.Status == SwarmLaneStatusBlockedDeps {
				return true
			}
		}
	}
	return false
}

func localizedGateText(locale, zh, en string) string {
	if NormalizeLocale(locale) == "zh-CN" {
		return zh
	}
	return en
}

// EvaluateLaneGate evaluates whether a specialist role's upstream dependencies
// and live evidence preconditions are satisfied, waiting, or blocked.
func EvaluateLaneGate(
	role string,
	sess *SwarmSession,
	activeRoleSet map[string]bool,
	locale string,
) SwarmLaneGateResult {
	normRole := strings.ToLower(strings.TrimSpace(role))

	roleSet := activeRoleSet
	if roleSet == nil {
		roleSet = make(map[string]bool)
		if sess != nil {
			for _, ln := range sess.Lanes {
				roleSet[ln.Role] = true
			}
		}
	}

	laneByRole := make(map[string]SwarmAgentLane)
	if sess != nil {
		for _, ln := range sess.Lanes {
			laneByRole[ln.Role] = ln
		}
	}

	execMode := SwarmExecAdaptive
	if sess != nil && strings.TrimSpace(sess.ExecutionMode) != "" {
		execMode = normalizeSwarmExecMode(sess.ExecutionMode)
	}

	deps := DependenciesForRole(normRole, roleSet)
	res := SwarmLaneGateResult{
		Role:      normRole,
		DependsOn: deps,
	}

	// Operator-curated upstream context carrying verified evidence, artifacts, or
	// an explicit conclusion excerpt satisfies upstream preconditions so the
	// operator can purposefully advance or re-run downstream stages.
	if normRole != SwarmRoleStatic && len(deps) > 0 {
		if curLane, ok := laneByRole[normRole]; ok && hasCuratedContextGateSatisfaction(curLane) {
			srcPhase := curLane.InjectedContext.SourcePhase
			if srcPhase <= 0 {
				srcPhase = swarmRolePhaseOrder(curLane.InjectedContext.SourceRole)
				if srcPhase == 99 {
					srcPhase = 0
				}
			}
			waitingIntermediate := false
			for _, dep := range deps {
				depPhase := swarmRolePhaseOrder(dep)
				if srcPhase > 0 && depPhase > srcPhase {
					if depLane, hasDep := laneByRole[dep]; !hasDep || isLaneUnfinishedStatus(depLane.Status) {
						waitingIntermediate = true
						break
					}
				}
			}
			if !waitingIntermediate {
				srcLabel := strings.TrimSpace(curLane.InjectedContext.SourceRole)
				if srcLabel == "" {
					srcLabel = "upstream"
				}
				res.GateStatus = SwarmGateReady
				res.GateReason = localizedGateText(locale,
					fmt.Sprintf("已注入人工筛选的上游上下文（来源：%s），前置依赖已满足", srcLabel),
					fmt.Sprintf("Operator-curated upstream context from %s satisfies lane preconditions", srcLabel))
				return res
			}
		}
	}

	switch normRole {
	case SwarmRoleStatic:
		res.GateStatus = SwarmGateReady
		res.GateReason = localizedGateText(locale,
			"无上游前置依赖，01 静态分析可立即启动",
			"No upstream dependencies; 01 Static Analyst ready to start immediately")
		return res

	case SwarmRoleDynamic:
		if !roleSet[SwarmRoleStatic] {
			res.GateStatus = SwarmGateReady
			res.GateReason = localizedGateText(locale,
				"当前未启用 01 静态分析，02 动态调试可立即启动",
				"01 Static Analyst not selected; 02 Dynamic Debugger ready to start immediately")
			return res
		}
		staticLane, hasStatic := laneByRole[SwarmRoleStatic]
		if !hasStatic || isLaneUnfinishedStatus(staticLane.Status) {
			if execMode == SwarmExecAdaptive && hasPriorVerifiedStaticAnchors(sess, staticLane, hasStatic) {
				res.GateStatus = SwarmGateReady
				res.GateReason = localizedGateText(locale,
					"第 1 轮静态锚点已确认，满足条件可与静态补查并行执行",
					"Round 1 static anchors verified; safe to run concurrently with static refinement")
				return res
			}
			res.GateStatus = SwarmGateWaiting
			res.GateReason = localizedGateText(locale,
				"等待 01 静态分析输出目标包名、ABI、关键函数与 Hook 锚点后自动启动",
				"Waiting for 01 Static Analyst to produce package/ABI, key symbols, and hook anchors")
			return res
		}

		if staticLane.Status == SwarmLaneStatusCompleted {
			v := normalizeVerdict(staticLane.Verdict, staticLane.Conclusion)
			if v == HarnessVerdictUnproven &&
				!HasStaticAnchorEvidence(sess) &&
				milestoneOf(sess, SwarmMilestoneStaticMapped) != MilestoneStatusVerified {
				res.GateStatus = SwarmGateBlocked
				res.BlockedBy = []string{SwarmRoleStatic}
				res.GateReason = localizedGateText(locale,
					"01 静态分析未产出有效定位结论，暂缓动态调试以免盲目 Hook",
					"01 Static Analyst did not produce valid target anchors; holding Dynamic Debugger to avoid blind hooking")
				return res
			}
			res.GateStatus = SwarmGateReady
			res.GateReason = localizedGateText(locale,
				"01 静态分析结论已就绪，满足动态调试前置条件",
				"01 Static Analyst findings are ready; Dynamic Debugger preconditions satisfied")
			return res
		}

		// staticLane finished with error / cancelled / paused / blocked_deps
		if (!HasStaticAnchorEvidence(sess) && milestoneOf(sess, SwarmMilestoneStaticMapped) != MilestoneStatusVerified) ||
			(staticLane.Status == SwarmLaneStatusPaused && hasPendingAskUserForRole(sess, SwarmRoleStatic) && !HasStaticAnchorEvidence(sess)) {
			res.GateStatus = SwarmGateBlocked
			res.BlockedBy = []string{SwarmRoleStatic}
			res.GateReason = localizedGateText(locale,
				"01 静态分析未产出有效定位结论，暂缓动态调试以免盲目 Hook",
				"01 Static Analyst did not produce valid target anchors; holding Dynamic Debugger to avoid blind hooking")
			return res
		}
		res.GateStatus = SwarmGateReady
		res.GateReason = localizedGateText(locale,
			"01 静态分析结论已就绪，满足动态调试前置条件",
			"01 Static Analyst findings are ready; Dynamic Debugger preconditions satisfied")
		return res

	case SwarmRoleAlgo:
		if len(deps) == 0 {
			res.GateStatus = SwarmGateReady
			res.GateReason = localizedGateText(locale,
				"无上游前置依赖，03 算法还原可立即启动",
				"No upstream dependencies; 03 Algo Restorer ready to start immediately")
			return res
		}

		staticLane, hasStatic := laneByRole[SwarmRoleStatic]
		dynamicLane, hasDynamic := laneByRole[SwarmRoleDynamic]

		staticWaiting := roleSet[SwarmRoleStatic] && (!hasStatic || isLaneUnfinishedStatus(staticLane.Status))
		dynamicWaiting := roleSet[SwarmRoleDynamic] && (!hasDynamic || isLaneUnfinishedStatus(dynamicLane.Status))

		adaptivePriorVerified := execMode == SwarmExecAdaptive &&
			sess != nil &&
			sess.CurrentRound > 1 &&
			(!roleSet[SwarmRoleStatic] || milestoneOf(sess, SwarmMilestoneStaticMapped) == MilestoneStatusVerified) &&
			(!roleSet[SwarmRoleDynamic] || milestoneOf(sess, SwarmMilestoneDynamicCaptured) == MilestoneStatusVerified)

		if (staticWaiting || dynamicWaiting) && !adaptivePriorVerified {
			res.GateStatus = SwarmGateWaiting
			switch {
			case staticWaiting && dynamicWaiting:
				res.GateReason = localizedGateText(locale,
					"等待 01 静态分析与 02 动态调试产出关键符号及运行态密钥/抓包样本",
					"Waiting for 01 Static Analyst and 02 Dynamic Debugger to produce symbols and runtime samples")
			case dynamicWaiting:
				res.GateReason = localizedGateText(locale,
					"等待 02 动态调试捕获真实运行态密钥/入参与抓包样本",
					"Waiting for 02 Dynamic Debugger to capture live runtime keys, inputs, and traffic samples")
			default:
				res.GateReason = localizedGateText(locale,
					"等待 01 静态分析输出关键函数、加密常量与反编译定位",
					"Waiting for 01 Static Analyst to produce key symbols, crypto constants, and disassembly")
			}
			return res
		}

		// Evaluate finished dynamic-debugger gate first when present in session.
		if roleSet[SwarmRoleDynamic] && hasDynamic && !dynamicWaiting {
			switch dynamicLane.Status {
			case SwarmLaneStatusBlockedDeps:
				res.GateStatus = SwarmGateBlocked
				res.BlockedBy = []string{SwarmRoleDynamic}
				res.GateReason = localizedGateText(locale,
					"02 动态调试因前置阻塞未运行（缺少运行态密钥/抓包样本），暂缓算法还原避免盲猜",
					"02 Dynamic Debugger was blocked by upstream dependencies; holding Algo Restorer to avoid guessing")
				return res

			case SwarmLaneStatusPaused:
				if hasPendingQuestionForRole(sess, SwarmRoleDynamic) && !hasStaticCryptoAndEndpointEvidence(sess) {
					res.GateStatus = SwarmGateBlocked
					res.BlockedBy = []string{SwarmRoleDynamic}
					res.GateReason = localizedGateText(locale,
						"02 动态调试阻塞等待人工补充物料（缺少运行态密钥/抓包样本），暂缓算法还原避免盲猜",
						"02 Dynamic Debugger is paused awaiting operator materials (missing runtime keys/traffic samples); holding Algo Restorer to avoid guessing")
					return res
				}
				if !HasSufficientStaticCryptoEvidence(sess) {
					res.GateStatus = SwarmGateBlocked
					res.BlockedBy = []string{SwarmRoleDynamic}
					res.GateReason = localizedGateText(locale,
						"02 动态调试阻塞等待人工补充物料（缺少运行态密钥/抓包样本），暂缓算法还原避免盲猜",
						"02 Dynamic Debugger is paused awaiting operator materials (missing runtime keys/traffic samples); holding Algo Restorer to avoid guessing")
					return res
				}
				res.GateStatus = SwarmGateReady
				res.GateReason = localizedGateText(locale,
					"02 动态调试已暂停，但 01 静态分析已提取完整加密与接口线索，启用静态离线算法还原",
					"02 Dynamic Debugger paused, but 01 Static Analyst extracted rich crypto/disassembly evidence; proceeding with offline static reconstruction")
				return res

			case SwarmLaneStatusError, SwarmLaneStatusCancelled:
				if HasSufficientStaticCryptoEvidence(sess) && !hasPendingAskUserForRole(sess, SwarmRoleDynamic) {
					res.GateStatus = SwarmGateReady
					res.GateReason = localizedGateText(locale,
						"02 动态调试离线不可用，但 01 静态分析已提取充分加密与反编译证据，启用静态离线算法还原",
						"02 Dynamic Debugger unavailable, but 01 Static Analyst extracted concrete crypto/disassembly evidence; proceeding with offline static reconstruction")
					return res
				}
				res.GateStatus = SwarmGateBlocked
				res.BlockedBy = []string{SwarmRoleDynamic}
				res.GateReason = localizedGateText(locale,
					"02 动态调试未产出运行态密钥/抓包样本且静态加密证据不足，暂缓算法还原避免盲猜",
					"02 Dynamic Debugger failed without runtime samples or sufficient static crypto evidence; holding Algo Restorer to avoid guessing")
				return res
			}
		}

		// Evaluate finished static-analyst gate when present in session.
		if roleSet[SwarmRoleStatic] && hasStatic && !staticWaiting {
			staticFailed := staticLane.Status == SwarmLaneStatusError ||
				staticLane.Status == SwarmLaneStatusCancelled ||
				staticLane.Status == SwarmLaneStatusBlockedDeps ||
				(staticLane.Status == SwarmLaneStatusPaused && !HasStaticAnchorEvidence(sess) && milestoneOf(sess, SwarmMilestoneStaticMapped) != MilestoneStatusVerified)
			dynamicSucceeded := roleSet[SwarmRoleDynamic] && hasDynamic && dynamicLane.Status == SwarmLaneStatusCompleted && milestoneOf(sess, SwarmMilestoneDynamicCaptured) == MilestoneStatusVerified
			if staticFailed && !dynamicSucceeded {
				res.GateStatus = SwarmGateBlocked
				res.BlockedBy = []string{SwarmRoleStatic}
				res.GateReason = localizedGateText(locale,
					"01 静态分析未产出有效定位结论，暂缓算法还原避免盲猜",
					"01 Static Analyst did not produce valid findings; holding Algo Restorer")
				return res
			}
		}

		res.GateStatus = SwarmGateReady
		if adaptivePriorVerified && (staticWaiting || dynamicWaiting) {
			res.GateReason = localizedGateText(locale,
				"前置轮次静态与动态证据均已验证，03 算法还原可并行精炼",
				"Prior-round static and dynamic milestones verified; 03 Algo Restorer ready for parallel refinement")
		} else if execMode == SwarmExecOneShot && !roleSet[SwarmRoleDynamic] {
			res.GateReason = localizedGateText(locale,
				"One-Shot 纯静态模式：01 静态分析证据已就绪（无需 02 动态真机），03 算法还原开始离线推导与验证测试",
				"One-Shot pure-static mode: 01 Static Analyst evidence ready (no 02 Dynamic Debugger required); 03 Algo Restorer proceeding to clean-room derivation and local verification tests")
		} else if roleSet[SwarmRoleStatic] && roleSet[SwarmRoleDynamic] {
			res.GateReason = localizedGateText(locale,
				"01 静态分析与 02 动态调试证据均已就绪，满足算法还原前置条件",
				"01 Static Analyst and 02 Dynamic Debugger evidence are ready; Algo Restorer preconditions satisfied")
		} else {
			res.GateReason = localizedGateText(locale,
				"上游分析证据已就绪，满足算法还原前置条件",
				"Upstream analysis evidence is ready; Algo Restorer preconditions satisfied")
		}
		return res

	case SwarmRoleDeploy:
		if len(deps) == 0 {
			res.GateStatus = SwarmGateReady
			res.GateReason = localizedGateText(locale,
				"无上游前置依赖，04 服务部署可立即启动",
				"No upstream dependencies; 04 Service Deployer ready to start immediately")
			return res
		}

		if roleSet[SwarmRoleAlgo] {
			algoLane, hasAlgo := laneByRole[SwarmRoleAlgo]
			if !hasAlgo || isLaneUnfinishedStatus(algoLane.Status) {
				res.GateStatus = SwarmGateWaiting
				res.GateReason = localizedGateText(locale,
					"等待 03 算法还原产出可运行脚本与一致性验证结果",
					"Waiting for 03 Algo Restorer to produce runnable implementation and parity verification")
				return res
			}
			if algoLane.Status != SwarmLaneStatusCompleted {
				res.GateStatus = SwarmGateBlocked
				res.BlockedBy = []string{SwarmRoleAlgo}
				res.GateReason = localizedGateText(locale,
					"03 算法还原尚未验证通过（避免生成空壳服务代码），暂缓服务部署",
					"03 Algo Restorer has not completed verification; holding Service Deployer to avoid generating stub service code")
				return res
			}
			v := normalizeVerdict(algoLane.Verdict, algoLane.Conclusion)
			if v == HarnessVerdictUnproven &&
				milestoneOf(sess, SwarmMilestoneAlgoReproduced) != MilestoneStatusVerified &&
				milestoneOf(sess, SwarmMilestoneParityVerified) != MilestoneStatusVerified {
				res.GateStatus = SwarmGateBlocked
				res.BlockedBy = []string{SwarmRoleAlgo}
				res.GateReason = localizedGateText(locale,
					"03 算法还原尚未验证通过（避免生成空壳服务代码），暂缓服务部署",
					"03 Algo Restorer is unproven and unverified; holding Service Deployer to avoid generating stub service code")
				return res
			}
			res.GateStatus = SwarmGateReady
			res.GateReason = localizedGateText(locale,
				"03 算法还原已产出可用实现，满足服务化部署条件",
				"03 Algo Restorer produced a usable implementation; Service Deployer preconditions satisfied")
			return res
		}

		// Fallback when algo-restorer is not part of the session: depend on dynamic/static.
		var waitingDeps []string
		var blockedDeps []string
		completedDeps := 0
		for _, dep := range deps {
			ln, ok := laneByRole[dep]
			if !ok || isLaneUnfinishedStatus(ln.Status) {
				waitingDeps = append(waitingDeps, dep)
			} else if ln.Status == SwarmLaneStatusCompleted {
				completedDeps++
			} else {
				blockedDeps = append(blockedDeps, dep)
			}
		}
		if len(waitingDeps) > 0 {
			res.GateStatus = SwarmGateWaiting
			res.GateReason = localizedGateText(locale,
				fmt.Sprintf("等待上游阶段完成：%s", strings.Join(waitingDeps, ", ")),
				fmt.Sprintf("Waiting for upstream phase(s): %s", strings.Join(waitingDeps, ", ")))
			return res
		}
		if completedDeps == 0 && len(blockedDeps) > 0 {
			res.GateStatus = SwarmGateBlocked
			res.BlockedBy = blockedDeps
			res.GateReason = localizedGateText(locale,
				fmt.Sprintf("上游阶段未完成（%s），暂缓服务部署", strings.Join(blockedDeps, ", ")),
				fmt.Sprintf("Upstream phase(s) failed or paused (%s); holding Service Deployer", strings.Join(blockedDeps, ", ")))
			return res
		}
		res.GateStatus = SwarmGateReady
		res.GateReason = localizedGateText(locale,
			"上游证据已就绪，满足服务化部署条件",
			"Upstream evidence is ready; Service Deployer preconditions satisfied")
		return res

	default:
		res.GateStatus = SwarmGateReady
		return res
	}
}

type scheduleDecisionItem struct {
	idx    int
	role   string
	status string
	reason string
}

func formatInitialScheduleSummary(
	execMode string,
	round int,
	readyRoles, waitingRoles, blockedRoles []string,
	locale string,
) string {
	isZH := NormalizeLocale(locale) == "zh-CN"
	var parts []string
	if isZH {
		if len(readyRoles) > 0 {
			parts = append(parts, fmt.Sprintf("立即启动 [%s]", strings.Join(readyRoles, ", ")))
		}
		if len(waitingRoles) > 0 {
			parts = append(parts, fmt.Sprintf("等待前置 [%s]", strings.Join(waitingRoles, ", ")))
		}
		if len(blockedRoles) > 0 {
			parts = append(parts, fmt.Sprintf("门控暂缓 [%s]", strings.Join(blockedRoles, ", ")))
		}
		if len(parts) == 0 {
			return fmt.Sprintf("调度器 [%s] 第 %d 轮：无可调度子代理", execMode, max(1, round))
		}
		return fmt.Sprintf("调度器 [%s] 第 %d 轮：%s", execMode, max(1, round), strings.Join(parts, "；"))
	}
	if len(readyRoles) > 0 {
		parts = append(parts, fmt.Sprintf("unlocked [%s]", strings.Join(readyRoles, ", ")))
	}
	if len(waitingRoles) > 0 {
		parts = append(parts, fmt.Sprintf("waiting_deps [%s]", strings.Join(waitingRoles, ", ")))
	}
	if len(blockedRoles) > 0 {
		parts = append(parts, fmt.Sprintf("blocked_deps [%s]", strings.Join(blockedRoles, ", ")))
	}
	if len(parts) == 0 {
		return fmt.Sprintf("Scheduler [%s] round #%d: no runnable lanes", execMode, max(1, round))
	}
	return fmt.Sprintf("Scheduler [%s] round #%d: %s", execMode, max(1, round), strings.Join(parts, "; "))
}

func formatScheduleDecisionEventMsg(role, gateStatus, reason, locale string) string {
	isZH := NormalizeLocale(locale) == "zh-CN"
	switch gateStatus {
	case SwarmGateBlocked:
		if isZH {
			return fmt.Sprintf("已暂缓 (blocked_deps) · %s", reason)
		}
		return fmt.Sprintf("Held (blocked_deps) · %s", reason)
	case SwarmGateSatisfied, SwarmGateReady:
		if isZH {
			return fmt.Sprintf("前置已满足，解锁启动 · %s", reason)
		}
		return fmt.Sprintf("Preconditions satisfied, unlocked · %s", reason)
	case SwarmGateWaiting:
		if isZH {
			return fmt.Sprintf("等待上游前置 · %s", reason)
		}
		return fmt.Sprintf("Waiting for upstream deps · %s", reason)
	default:
		return reason
	}
}

// runRoundDAG executes a single swarm round using the event-driven dependency
// DAG & precondition gate dispatcher (used by SwarmExecAdaptive and SwarmExecStaged).
func (r *SwarmRunner) runRoundDAG(
	runCtx context.Context,
	active *activeSwarmRun,
	path string,
	round int,
	execMode string,
	roundIndices []int,
	activeRoleSet map[string]bool,
	gateRoleSet map[string]bool,
	maxConcurrency int,
	sem chan struct{},
	roundDirectives map[string]string,
	roleSpecMap map[string]SwarmRoleSpec,
	roleProfiles map[string]ProviderConfig,
	req SwarmRunRequest,
	followUp string,
	updatedAPK string,
	updatedDevice string,
	activeSkills []RESkill,
	locale string,
	toolProvider SwarmToolProvider,
	emit func(SwarmEvent),
) {
	if len(roundIndices) == 0 {
		return
	}
	if gateRoleSet == nil {
		gateRoleSet = activeRoleSet
	}

	maxInFlight := maxConcurrency
	if maxInFlight < 1 {
		maxInFlight = 1
	}
	if execMode == SwarmExecStaged {
		maxInFlight = 1
	}

	remaining := make(map[int]bool, len(roundIndices))
	for _, idx := range roundIndices {
		remaining[idx] = true
	}

	// Step 1: Initialize DependsOn for all lanes and evaluate initial gates for this round.
	var (
		sessionID    string
		caseID       string
		readyRoles   []string
		waitingRoles []string
		blockedRoles []string
		initBlocked  []scheduleDecisionItem
	)
	r.mu.Lock()
	sessionID = active.session.ID
	caseID = active.session.CaseID
	for i := range active.session.Lanes {
		ln := &active.session.Lanes[i]
		ln.DependsOn = DependenciesForRole(ln.Role, activeRoleSet)
		if remaining[i] {
			if active.isRoleCancelledLocked(ln.Role) {
				delete(remaining, i)
				continue
			}
			ln.Status = SwarmLaneStatusPending
			ln.Error = ""
			ln.GateStatus = ""
			ln.GateReason = ""
		}
	}
	// Fixed-point evaluation so any immediately-blocked lanes cascade cleanly.
	for {
		changed := false
		for _, idx := range roundIndices {
			if !remaining[idx] {
				continue
			}
			ln := &active.session.Lanes[idx]
			res := EvaluateLaneGate(ln.Role, active.session, gateRoleSet, locale)
			ln.DependsOn = DependenciesForRole(ln.Role, activeRoleSet)
			ln.GateStatus = res.GateStatus
			ln.GateReason = res.GateReason
			switch res.GateStatus {
			case SwarmGateWaiting:
				ln.Status = SwarmLaneStatusWaitingDeps
			case SwarmGateBlocked:
				ln.Status = SwarmLaneStatusBlockedDeps
				ln.CompletedAt = time.Now().UTC().Format(time.RFC3339Nano)
				delete(remaining, idx)
				initBlocked = append(initBlocked, scheduleDecisionItem{
					idx:    idx,
					role:   ln.Role,
					status: SwarmGateBlocked,
					reason: res.GateReason,
				})
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	for _, idx := range roundIndices {
		ln := active.session.Lanes[idx]
		switch ln.GateStatus {
		case SwarmGateReady:
			readyRoles = append(readyRoles, ln.Role)
		case SwarmGateWaiting:
			waitingRoles = append(waitingRoles, ln.Role)
		case SwarmGateBlocked:
			blockedRoles = append(blockedRoles, ln.Role)
		}
	}
	r.mu.Unlock()

	_ = r.persistSession(active, path)
	active.emit(emit, SwarmEvent{
		SessionID: sessionID,
		CaseID:    caseID,
		Phase:     SwarmEventScheduleDecision,
		Round:     round,
		Message:   formatInitialScheduleSummary(execMode, round, readyRoles, waitingRoles, blockedRoles, locale),
		Session:   r.snapshotActive(active),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
	for _, item := range initBlocked {
		active.emit(emit, SwarmEvent{
			SessionID: sessionID,
			CaseID:    caseID,
			Phase:     SwarmEventScheduleDecision,
			Role:      item.role,
			Round:     round,
			Message:   formatScheduleDecisionEventMsg(item.role, item.status, item.reason, locale),
			Session:   r.snapshotActive(active),
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
	}

	doneCh := make(chan int, len(roundIndices))
	inFlight := 0
	isFirstDispatch := true

	for {
		if runCtx.Err() != nil {
			for inFlight > 0 {
				<-doneCh
				inFlight--
			}
			r.markPendingLanesCancelled(active)
			return
		}

		// Re-evaluate gates for all remaining lanes (fixed-point for cascading blocks).
		var newlyReady []int
		var newlyBlocked []scheduleDecisionItem
		var newlyUnlocked []scheduleDecisionItem

		r.mu.Lock()
		for {
			blockedChanged := false
			for _, idx := range roundIndices {
				if !remaining[idx] {
					continue
				}
				ln := &active.session.Lanes[idx]
				if active.isRoleCancelledLocked(ln.Role) {
					delete(remaining, idx)
					blockedChanged = true
					continue
				}
				res := EvaluateLaneGate(ln.Role, active.session, gateRoleSet, locale)
				ln.DependsOn = DependenciesForRole(ln.Role, activeRoleSet)
				ln.GateStatus = res.GateStatus
				ln.GateReason = res.GateReason
				switch res.GateStatus {
				case SwarmGateBlocked:
					ln.Status = SwarmLaneStatusBlockedDeps
					ln.CompletedAt = time.Now().UTC().Format(time.RFC3339Nano)
					delete(remaining, idx)
					newlyBlocked = append(newlyBlocked, scheduleDecisionItem{
						idx:    idx,
						role:   ln.Role,
						status: SwarmGateBlocked,
						reason: res.GateReason,
					})
					blockedChanged = true
				case SwarmGateWaiting:
					ln.Status = SwarmLaneStatusWaitingDeps
				}
			}
			if !blockedChanged {
				break
			}
		}

		for _, idx := range roundIndices {
			if !remaining[idx] {
				continue
			}
			if inFlight+len(newlyReady) >= maxInFlight {
				break
			}
			ln := &active.session.Lanes[idx]
			if ln.GateStatus == SwarmGateReady {
				ln.GateStatus = SwarmGateSatisfied
				ln.Status = SwarmLaneStatusPending
				delete(remaining, idx)
				newlyReady = append(newlyReady, idx)
				if !isFirstDispatch || len(ln.DependsOn) > 0 {
					newlyUnlocked = append(newlyUnlocked, scheduleDecisionItem{
						idx:    idx,
						role:   ln.Role,
						status: SwarmGateSatisfied,
						reason: ln.GateReason,
					})
				}
			}
		}
		r.mu.Unlock()
		isFirstDispatch = false

		if len(newlyBlocked) > 0 || len(newlyUnlocked) > 0 {
			_ = r.persistSession(active, path)
		}
		for _, item := range newlyBlocked {
			active.emit(emit, SwarmEvent{
				SessionID: sessionID,
				CaseID:    caseID,
				Phase:     SwarmEventScheduleDecision,
				Role:      item.role,
				Round:     round,
				Message:   formatScheduleDecisionEventMsg(item.role, item.status, item.reason, locale),
				Session:   r.snapshotActive(active),
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			})
		}
		for _, item := range newlyUnlocked {
			active.emit(emit, SwarmEvent{
				SessionID: sessionID,
				CaseID:    caseID,
				Phase:     SwarmEventScheduleDecision,
				Role:      item.role,
				Round:     round,
				Message:   formatScheduleDecisionEventMsg(item.role, item.status, item.reason, locale),
				Session:   r.snapshotActive(active),
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			})
		}

		for _, laneIdx := range newlyReady {
			r.mu.Lock()
			roleName := active.session.Lanes[laneIdx].Role
			if active.isRoleCancelledLocked(roleName) {
				r.mu.Unlock()
				continue
			}
			r.mu.Unlock()
			inFlight++
			go func(idx int, role string) {
				defer func() { doneCh <- idx }()
				laneCtx, cleanupLane := r.startLaneContext(runCtx, active, role)
				defer cleanupLane()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-laneCtx.Done():
					r.handleQueuedLaneCancelled(runCtx, active, path, idx, round, role, emit)
					return
				}
				spec := roleSpecMap[role]
				prof := roleProfiles[role]
				directive := ""
				if roundDirectives != nil {
					directive = roundDirectives[role]
				}
				r.executeLane(runCtx, laneCtx, active, path, idx, round, directive, spec, prof, req, followUp, updatedAPK, updatedDevice, activeSkills, locale, toolProvider, emit)
			}(laneIdx, roleName)
		}

		if inFlight == 0 {
			// Safety guard: if any waiting lane cannot become ready with zero in-flight lanes,
			// cleanly mark it blocked_deps so the scheduler never stalls.
			if len(remaining) > 0 {
				var stalled []scheduleDecisionItem
				now := time.Now().UTC().Format(time.RFC3339Nano)
				r.mu.Lock()
				for _, idx := range roundIndices {
					if !remaining[idx] {
						continue
					}
					ln := &active.session.Lanes[idx]
					ln.Status = SwarmLaneStatusBlockedDeps
					ln.GateStatus = SwarmGateBlocked
					if strings.TrimSpace(ln.GateReason) == "" {
						ln.GateReason = localizedGateText(locale,
							"上游依赖未满足执行前提，已自动暂缓",
							"Upstream dependencies did not satisfy preconditions; lane held")
					}
					ln.CompletedAt = now
					delete(remaining, idx)
					stalled = append(stalled, scheduleDecisionItem{
						idx:    idx,
						role:   ln.Role,
						status: SwarmGateBlocked,
						reason: ln.GateReason,
					})
				}
				r.mu.Unlock()
				_ = r.persistSession(active, path)
				for _, item := range stalled {
					active.emit(emit, SwarmEvent{
						SessionID: sessionID,
						CaseID:    caseID,
						Phase:     SwarmEventScheduleDecision,
						Role:      item.role,
						Round:     round,
						Message:   formatScheduleDecisionEventMsg(item.role, item.status, item.reason, locale),
						Session:   r.snapshotActive(active),
						Timestamp: time.Now().UTC().Format(time.RFC3339),
					})
				}
			}
			return
		}

		select {
		case <-doneCh:
			inFlight--
		case <-runCtx.Done():
			for inFlight > 0 {
				<-doneCh
				inFlight--
			}
			r.markPendingLanesCancelled(active)
			return
		}
	}
}
