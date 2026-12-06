/**
 * Pure, deterministic Phase Progression & Stage-Gate Engine for the 4-stage RE Swarm pipeline.
 *
 * Clearly distinguishes:
 *  - Stage-Paused / Held states (`paused_awaiting_input`, `paused_manual`, `paused_unproven`, `paused_blocked`)
 *  - Gate-Passed / Ready-to-Advance states (`gate_passed_advance`, `gate_passed_handed_off`, `gate_passed_complete`, `ready_to_start`)
 *  - Active (`running`), Waiting (`waiting_upstream`), Error (`error`), and Idle (`standby`) states
 */

export const SWARM_PIPELINE_ORDER = [
  'static-analyst',
  'dynamic-debugger',
  'algo-restorer',
  'service-deployer',
]

const PIPELINE_SET = new Set(SWARM_PIPELINE_ORDER)

const ROLE_LOCALE_SEGMENT = {
  'static-analyst': 'staticAnalyst',
  'dynamic-debugger': 'dynamicDebugger',
  'algo-restorer': 'algoRestorer',
  'service-deployer': 'serviceDeployer',
}

function toLaneMap(lanes) {
  if (lanes instanceof Map) return lanes
  const map = new Map()
  if (Array.isArray(lanes)) {
    for (const lane of lanes) {
      if (lane && typeof lane === 'object' && lane.role) {
        map.set(String(lane.role).trim(), lane)
      }
    }
  }
  return map
}

function normalizeLaneStatus(lane) {
  const raw = String(lane?.status || '').trim().toLowerCase()
  if (raw === 'done') return 'completed'
  if (raw === 'failed') return 'error'
  if (raw === 'stopped') return 'cancelled'
  if (raw === 'queued') return 'pending'
  return raw
}

function normalizeVerdict(lane) {
  return String(lane?.verdict || '').trim().toLowerCase()
}

function normalizeGateStatus(lane) {
  return String(lane?.gate_status || '').trim().toLowerCase()
}

function isLanePassed(lane) {
  if (!lane) return false
  return normalizeLaneStatus(lane) === 'completed' && normalizeVerdict(lane) !== 'unproven'
}

function isLaneUnproven(lane) {
  if (!lane) return false
  return normalizeLaneStatus(lane) === 'completed' && normalizeVerdict(lane) === 'unproven'
}

function isLaneDirectlyPausedOrErrored(lane) {
  if (!lane) return false
  const st = normalizeLaneStatus(lane)
  if (st === 'paused' || st === 'cancelled' || st === 'blocked_deps' || st === 'error') {
    return true
  }
  if (isLaneUnproven(lane)) {
    return true
  }
  if (normalizeGateStatus(lane) === 'blocked' && st !== 'running' && !isLanePassed(lane)) {
    return true
  }
  return false
}

function hasUnresolvedPendingQuestion(roleId, laneStatus, session) {
  const list = Array.isArray(session?.pending_questions) ? session.pending_questions : []
  if (list.length === 0) return false
  return list.some((q) => {
    if (!q || typeof q !== 'object') return false
    if (q.resolved === true) return false
    const qStatus = String(q.status || '').trim().toLowerCase()
    if (qStatus === 'resolved' || qStatus === 'answered' || qStatus === 'closed') return false
    const qRole = String(q.role || '').trim()
    if (qRole === roleId) return true
    if (Array.isArray(q.target_roles) && q.target_roles.includes(roleId)) return true
    if (qRole === 'all' && (laneStatus === 'paused' || laneStatus === 'blocked_deps')) {
      return true
    }
    return false
  })
}

function resolveUpstreamRoles(roleId, lane) {
  const idx = SWARM_PIPELINE_ORDER.indexOf(roleId)
  const explicitDeps = Array.isArray(lane?.depends_on)
    ? lane.depends_on
        .map((d) => String(d || '').trim())
        .filter((d) => d && d !== roleId && PIPELINE_SET.has(d))
    : []
  if (explicitDeps.length > 0) {
    return explicitDeps
  }
  if (idx > 0) {
    return [SWARM_PIPELINE_ORDER[idx - 1]]
  }
  return []
}

function hasActiveMissionReady(session) {
  if (!session || typeof session !== 'object') return false
  const sessStatus = String(session.status || '').trim().toLowerCase()
  if (sessStatus === 'completed') return false
  return Boolean(String(session.goal || '').trim())
}

function buildPhaseResult(fields) {
  return {
    roleId: fields.roleId || '',
    state: fields.state || 'standby',
    category: fields.category || 'idle',
    tone: fields.tone || 'neutral',
    icon: fields.icon || 'circle',
    badgeKey: fields.badgeKey || 'swarmMaster.phaseState.badge.standby',
    handoffKey: fields.handoffKey || 'swarmMaster.phaseState.handoff.standby',
    nextRoleId: fields.nextRoleId || '',
    handedOffRoleId: fields.handedOffRoleId || '',
    readyFromRoleId: fields.readyFromRoleId || '',
    blockingRoleId: fields.blockingRoleId || '',
    canAdvanceNext: Boolean(fields.canAdvanceNext),
    canStartNow: Boolean(fields.canStartNow),
    isStagePaused: Boolean(fields.isStagePaused),
    isFinalPassed: Boolean(fields.isFinalPassed),
    isPipelineComplete: Boolean(fields.isPipelineComplete),
    steps: Number.isFinite(Number(fields.steps)) ? Math.max(0, Math.round(Number(fields.steps))) : 0,
  }
}

/**
 * Resolve the deterministic phase progression & stage-gate state for a single Swarm specialist role.
 *
 * @param {string} roleId
 * @param {Array<object>|Map<string, object>|null|undefined} lanes
 * @param {object|null|undefined} session
 */
export function resolveModulePhaseState(roleId, lanes = [], session = null) {
  const cleanRole = String(roleId || '').trim()
  const laneMap = toLaneMap(lanes)
  const lane = laneMap.get(cleanRole) || null
  const status = normalizeLaneStatus(lane)
  const gateStatus = normalizeGateStatus(lane)
  const steps = Array.isArray(lane?.steps) ? lane.steps.length : 0
  const idx = SWARM_PIPELINE_ORDER.indexOf(cleanRole)
  const nextCandidate =
    idx >= 0 && idx < SWARM_PIPELINE_ORDER.length - 1 ? SWARM_PIPELINE_ORDER[idx + 1] : ''

  // 1. Actively executing
  if (status === 'running') {
    return buildPhaseResult({
      roleId: cleanRole,
      state: 'running',
      category: 'active',
      tone: 'accent',
      icon: 'activity',
      badgeKey: 'swarmMaster.phaseState.badge.running',
      handoffKey: 'swarmMaster.phaseState.handoff.running',
      steps,
    })
  }

  // 2. Stage-paused waiting for user confirmation / answer
  if (
    status === 'paused' ||
    (!isLanePassed(lane) &&
      status !== 'error' &&
      status !== 'cancelled' &&
      hasUnresolvedPendingQuestion(cleanRole, status, session))
  ) {
    return buildPhaseResult({
      roleId: cleanRole,
      state: 'paused_awaiting_input',
      category: 'paused',
      tone: 'warning',
      icon: 'pause',
      badgeKey: 'swarmMaster.phaseState.badge.paused_awaiting_input',
      handoffKey: 'swarmMaster.phaseState.handoff.paused_awaiting_input',
      isStagePaused: true,
      steps,
    })
  }

  // 3. Manually paused / stopped mid-stage (resumable anytime)
  if (status === 'cancelled') {
    return buildPhaseResult({
      roleId: cleanRole,
      state: 'paused_manual',
      category: 'paused',
      tone: 'warning',
      icon: 'pause',
      badgeKey: 'swarmMaster.phaseState.badge.paused_manual',
      handoffKey: 'swarmMaster.phaseState.handoff.paused_manual',
      isStagePaused: true,
      steps,
    })
  }

  // 4. Execution error
  if (status === 'error') {
    return buildPhaseResult({
      roleId: cleanRole,
      state: 'error',
      category: 'error',
      tone: 'danger',
      icon: 'alert-circle',
      badgeKey: 'swarmMaster.phaseState.badge.error',
      handoffKey: 'swarmMaster.phaseState.handoff.error',
      steps,
    })
  }

  // 5. Completed with unproven verdict -> Stage-paused (cannot safely advance downstream!)
  if (isLaneUnproven(lane)) {
    return buildPhaseResult({
      roleId: cleanRole,
      state: 'paused_unproven',
      category: 'paused',
      tone: 'warning',
      icon: 'alert-triangle',
      badgeKey: 'swarmMaster.phaseState.badge.paused_unproven',
      handoffKey: 'swarmMaster.phaseState.handoff.paused_unproven',
      isStagePaused: true,
      steps,
    })
  }

  // 6. Gate passed (completed && verdict !== 'unproven')
  if (isLanePassed(lane)) {
    // 6a. Final stage in pipeline (service-deployer)
    if (!nextCandidate) {
      return buildPhaseResult({
        roleId: cleanRole,
        state: 'gate_passed_complete',
        category: 'advance',
        tone: 'success',
        icon: 'check-circle',
        badgeKey: 'swarmMaster.phaseState.badge.gate_passed_complete',
        handoffKey: 'swarmMaster.phaseState.handoff.gate_passed_complete',
        canAdvanceNext: false,
        isFinalPassed: true,
        isPipelineComplete: true,
        steps,
      })
    }

    const nextLane = laneMap.get(nextCandidate) || null
    const nextStatus = normalizeLaneStatus(nextLane)
    const nextAlreadyEngaged = nextStatus === 'running' || nextStatus === 'completed'

    // 6b. Next downstream module has already started or finished
    if (nextAlreadyEngaged) {
      return buildPhaseResult({
        roleId: cleanRole,
        state: 'gate_passed_handed_off',
        category: 'advance',
        tone: 'success',
        icon: 'check-circle',
        badgeKey: 'swarmMaster.phaseState.badge.gate_passed_handed_off',
        handoffKey: 'swarmMaster.phaseState.handoff.gate_passed_handed_off',
        handedOffRoleId: nextCandidate,
        canAdvanceNext: false,
        steps,
      })
    }

    // 6c. Gate passed & ready to advance to the next downstream module!
    return buildPhaseResult({
      roleId: cleanRole,
      state: 'gate_passed_advance',
      category: 'advance',
      tone: 'success',
      icon: 'arrow-right',
      badgeKey: 'swarmMaster.phaseState.badge.gate_passed_advance',
      handoffKey: 'swarmMaster.phaseState.handoff.gate_passed_advance',
      nextRoleId: nextCandidate,
      canAdvanceNext: true,
      steps,
    })
  }

  // 7. Not yet started / waiting / blocked — evaluate upstream preconditions
  const upstreamRoles = resolveUpstreamRoles(cleanRole, lane)

  const blockedUpstream = upstreamRoles.find((upId) => {
    const upLane = laneMap.get(upId) || null
    if (isLaneDirectlyPausedOrErrored(upLane)) return true
    const upStatus = normalizeLaneStatus(upLane)
    if (hasUnresolvedPendingQuestion(upId, upStatus, session) && !isLanePassed(upLane)) {
      return true
    }
    return false
  })

  if (status === 'blocked_deps' || gateStatus === 'blocked' || blockedUpstream) {
    const firstUnpassedUpstream =
      blockedUpstream ||
      upstreamRoles.find((upId) => !isLanePassed(laneMap.get(upId))) ||
      upstreamRoles[0] ||
      ''
    return buildPhaseResult({
      roleId: cleanRole,
      state: 'paused_blocked',
      category: 'paused',
      tone: 'warning',
      icon: 'pause',
      badgeKey: 'swarmMaster.phaseState.badge.paused_blocked',
      handoffKey: firstUnpassedUpstream
        ? 'swarmMaster.phaseState.handoff.paused_blocked'
        : 'swarmMaster.phaseState.handoff.paused_blocked_generic',
      blockingRoleId: firstUnpassedUpstream,
      isStagePaused: true,
      steps,
    })
  }

  const runningUpstream = upstreamRoles.find(
    (upId) => normalizeLaneStatus(laneMap.get(upId)) === 'running',
  )
  if (runningUpstream) {
    return buildPhaseResult({
      roleId: cleanRole,
      state: 'waiting_upstream',
      category: 'waiting',
      tone: 'info',
      icon: 'clock',
      badgeKey: 'swarmMaster.phaseState.badge.waiting_upstream',
      handoffKey: 'swarmMaster.phaseState.handoff.waiting_upstream',
      blockingRoleId: runningUpstream,
      steps,
    })
  }

  // 8. Upstream prerequisites satisfied OR explicitly marked ready OR entry stage with active mission
  const allUpstreamPassed =
    upstreamRoles.length > 0 && upstreamRoles.every((upId) => isLanePassed(laneMap.get(upId)))
  const explicitGateReady = gateStatus === 'ready' || gateStatus === 'satisfied'
  const entryReady = cleanRole === SWARM_PIPELINE_ORDER[0] && hasActiveMissionReady(session)

  if (allUpstreamPassed || explicitGateReady || entryReady) {
    const readyFromRoleId =
      upstreamRoles.length > 0 ? upstreamRoles[upstreamRoles.length - 1] : ''
    return buildPhaseResult({
      roleId: cleanRole,
      state: 'ready_to_start',
      category: 'advance',
      tone: 'success',
      icon: 'play',
      badgeKey: 'swarmMaster.phaseState.badge.ready_to_start',
      handoffKey: readyFromRoleId
        ? 'swarmMaster.phaseState.handoff.ready_to_start'
        : 'swarmMaster.phaseState.handoff.ready_to_start_entry',
      readyFromRoleId,
      canStartNow: true,
      steps,
    })
  }

  // 9. Scheduled lane explicitly waiting for unstarted upstream deps
  if (status === 'waiting_deps') {
    const firstPendingUpstream =
      upstreamRoles.find((upId) => !isLanePassed(laneMap.get(upId))) || upstreamRoles[0] || ''
    return buildPhaseResult({
      roleId: cleanRole,
      state: 'waiting_upstream',
      category: 'waiting',
      tone: 'info',
      icon: 'clock',
      badgeKey: 'swarmMaster.phaseState.badge.waiting_upstream',
      handoffKey: firstPendingUpstream
        ? 'swarmMaster.phaseState.handoff.waiting_upstream'
        : 'swarmMaster.phaseState.handoff.standby',
      blockingRoleId: firstPendingUpstream,
      steps,
    })
  }

  // 10. Fresh standby
  const directUpstream = upstreamRoles[0] || ''
  return buildPhaseResult({
    roleId: cleanRole,
    state: 'standby',
    category: 'idle',
    tone: 'neutral',
    icon: 'circle',
    badgeKey: 'swarmMaster.phaseState.badge.standby',
    handoffKey: directUpstream
      ? 'swarmMaster.phaseState.handoff.standby_downstream'
      : 'swarmMaster.phaseState.handoff.standby',
    blockingRoleId: directUpstream,
    steps,
  })
}

/**
 * Resolve the 3 horizontal stage handoff connectors (01->02, 02->03, 03->04).
 *
 * @param {Array<object>|Map<string, object>|null|undefined} lanes
 * @param {object|null|undefined} session
 * @returns {Array<{fromRole: string, toRole: string, status: 'unlocked'|'paused'|'running'|'locked'}>}
 */
export function resolvePipelineConnectors(lanes = [], session = null) {
  const laneMap = toLaneMap(lanes)
  const phases = new Map(
    SWARM_PIPELINE_ORDER.map((roleId) => [roleId, resolveModulePhaseState(roleId, laneMap, session)]),
  )

  const connectors = []
  for (let i = 0; i < SWARM_PIPELINE_ORDER.length - 1; i += 1) {
    const fromRole = SWARM_PIPELINE_ORDER[i]
    const toRole = SWARM_PIPELINE_ORDER[i + 1]
    const fromPhase = phases.get(fromRole)
    const toPhase = phases.get(toRole)

    const fromGatePassed =
      fromPhase.state === 'gate_passed_advance' ||
      fromPhase.state === 'gate_passed_handed_off' ||
      fromPhase.state === 'gate_passed_complete'
    const fromDirectlyPaused =
      fromPhase.state === 'paused_awaiting_input' ||
      fromPhase.state === 'paused_manual' ||
      fromPhase.state === 'paused_unproven' ||
      fromPhase.state === 'error'

    let status = 'locked'
    if (fromPhase.state === 'running') {
      status = 'running'
    } else if (fromDirectlyPaused || (fromGatePassed && toPhase.state === 'paused_blocked')) {
      status = 'paused'
    } else if (fromGatePassed || toPhase.state === 'ready_to_start') {
      status = 'unlocked'
    }

    connectors.push({ fromRole, toRole, status })
  }

  return connectors
}

const RESUMABLE_LANE_STATUSES = new Set(['completed', 'paused', 'cancelled', 'blocked_deps'])

/**
 * Determine whether a Swarm session holds saved progress worth preserving on relaunch
 * (completed/paused/cancelled/blocked lanes, recorded steps/conclusions, shared blackboard,
 * or non-pending milestones).
 *
 * @param {object|null|undefined} session
 * @returns {boolean}
 */
export function hasResumableSwarmProgress(session) {
  if (!session || typeof session !== 'object') return false

  if (Array.isArray(session.lanes)) {
    for (const lane of session.lanes) {
      if (!lane || typeof lane !== 'object') continue
      if (Array.isArray(lane.steps) && lane.steps.length > 0) return true
      if (String(lane.conclusion || '').trim()) return true
      if (RESUMABLE_LANE_STATUSES.has(normalizeLaneStatus(lane))) return true
    }
  }

  if (Array.isArray(session.blackboard) && session.blackboard.length > 0) {
    return true
  }

  if (session.milestones && typeof session.milestones === 'object') {
    for (const val of Object.values(session.milestones)) {
      const clean = String(val || '').trim().toLowerCase()
      if (clean && clean !== 'pending') return true
    }
  }

  return false
}

/**
 * Summarize saved checkpoint status for the Master Console resume badge.
 *
 * @param {object|null|undefined} session
 * @param {Array<object>|Map<string, object>|null|undefined} lanes
 */
export function summarizeSwarmCheckpoint(session, lanes = null) {
  const effectiveSession =
    session && typeof session === 'object'
      ? session
      : Array.isArray(lanes) && lanes.length > 0
        ? { lanes }
        : null
  const resumable = hasResumableSwarmProgress(effectiveSession)
  const laneMap = toLaneMap(lanes ?? effectiveSession?.lanes ?? [])
  let passedCount = 0
  let pausedCount = 0

  for (const roleId of SWARM_PIPELINE_ORDER) {
    const lane = laneMap.get(roleId)
    if (isLanePassed(lane)) {
      passedCount += 1
    } else if (resumable) {
      const phase = resolveModulePhaseState(roleId, laneMap, effectiveSession)
      if (phase.isStagePaused) pausedCount += 1
    }
  }

  return {
    resumable,
    passedCount,
    totalCount: SWARM_PIPELINE_ORDER.length,
    pausedCount,
  }
}

/**
 * Format the localized primary badge label for a resolved phase state.
 */
export function formatModulePhaseBadge(phase, tr) {
  if (!phase || typeof tr !== 'function') return ''
  if (phase.state === 'running') {
    return tr(phase.badgeKey, { steps: phase.steps || 0 })
  }
  return tr(phase.badgeKey)
}

/**
 * Format the localized 1-line handoff / next-step cue for a resolved phase state.
 */
export function formatModulePhaseHandoff(phase, tr, roleLabelFn = null) {
  if (!phase || typeof tr !== 'function') return ''
  const resolveLabel = (roleId) => {
    if (!roleId) return ''
    if (typeof roleLabelFn === 'function') return roleLabelFn(roleId)
    const seg = ROLE_LOCALE_SEGMENT[roleId]
    return seg ? tr(`swarmMaster.roles.${seg}.title`) : roleId
  }
  return tr(phase.handoffKey, {
    next: resolveLabel(phase.nextRoleId || phase.handedOffRoleId),
    upstream: resolveLabel(phase.readyFromRoleId || phase.blockingRoleId),
    steps: phase.steps || 0,
  })
}
