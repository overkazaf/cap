import test from 'node:test'
import assert from 'node:assert/strict'
import {
  SWARM_PIPELINE_ORDER,
  resolveModulePhaseState,
  resolvePipelineConnectors,
  hasResumableSwarmProgress,
  summarizeSwarmCheckpoint,
  formatModulePhaseBadge,
  formatModulePhaseHandoff,
} from './swarmPhaseState.js'

test('SWARM_PIPELINE_ORDER defines canonical 4-stage pipeline order', () => {
  assert.deepEqual(SWARM_PIPELINE_ORDER, [
    'static-analyst',
    'dynamic-debugger',
    'algo-restorer',
    'service-deployer',
  ])
})

test('fresh standby without session or goal leaves all 4 modules in standby and connectors locked', () => {
  for (const roleId of SWARM_PIPELINE_ORDER) {
    const phase = resolveModulePhaseState(roleId, [], null)
    assert.equal(phase.state, 'standby')
    assert.equal(phase.category, 'idle')
    assert.equal(phase.tone, 'neutral')
    assert.equal(phase.canAdvanceNext, false)
    assert.equal(phase.canStartNow, false)
    assert.equal(phase.isStagePaused, false)
  }

  const connectors = resolvePipelineConnectors([], null)
  assert.deepEqual(connectors, [
    { fromRole: 'static-analyst', toRole: 'dynamic-debugger', status: 'locked' },
    { fromRole: 'dynamic-debugger', toRole: 'algo-restorer', status: 'locked' },
    { fromRole: 'algo-restorer', toRole: 'service-deployer', status: 'locked' },
  ])
})

test('active mission goal makes 01 Static Analyst ready_to_start while connectors stay locked', () => {
  const session = { goal: 'Recover X-Sign from libnative.so', status: 'idle' }
  const p1 = resolveModulePhaseState('static-analyst', [], session)
  assert.equal(p1.state, 'ready_to_start')
  assert.equal(p1.category, 'advance')
  assert.equal(p1.tone, 'success')
  assert.equal(p1.canStartNow, true)
  assert.equal(p1.isStagePaused, false)
  assert.equal(p1.handoffKey, 'swarmMaster.phaseState.handoff.ready_to_start_entry')

  const p2 = resolveModulePhaseState('dynamic-debugger', [], session)
  assert.equal(p2.state, 'standby')
  assert.equal(p2.canStartNow, false)

  const connectors = resolvePipelineConnectors([], session)
  assert.equal(connectors[0].status, 'locked')
})

test('01 running puts 01 in running, 02 in waiting_upstream, 03/04 in standby, and 01->02 connector running', () => {
  const lanes = [
    {
      role: 'static-analyst',
      status: 'running',
      steps: [{ index: 1 }, { index: 2 }, { index: 3 }],
    },
    {
      role: 'dynamic-debugger',
      status: 'waiting_deps',
    },
  ]

  const p1 = resolveModulePhaseState('static-analyst', lanes, { status: 'running' })
  assert.equal(p1.state, 'running')
  assert.equal(p1.category, 'active')
  assert.equal(p1.tone, 'accent')
  assert.equal(p1.steps, 3)
  assert.equal(p1.isStagePaused, false)

  const p2 = resolveModulePhaseState('dynamic-debugger', lanes, { status: 'running' })
  assert.equal(p2.state, 'waiting_upstream')
  assert.equal(p2.category, 'waiting')
  assert.equal(p2.tone, 'info')
  assert.equal(p2.blockingRoleId, 'static-analyst')
  assert.equal(p2.canStartNow, false)
  assert.equal(p2.isStagePaused, false)

  const p3 = resolveModulePhaseState('algo-restorer', lanes, { status: 'running' })
  assert.equal(p3.state, 'standby')

  const connectors = resolvePipelineConnectors(lanes, { status: 'running' })
  assert.deepEqual(connectors, [
    { fromRole: 'static-analyst', toRole: 'dynamic-debugger', status: 'running' },
    { fromRole: 'dynamic-debugger', toRole: 'algo-restorer', status: 'locked' },
    { fromRole: 'algo-restorer', toRole: 'service-deployer', status: 'locked' },
  ])
})

test('01 completed+confirmed unlocks 01 as gate_passed_advance and 02 as ready_to_start', () => {
  const lanes = [
    {
      role: 'static-analyst',
      status: 'completed',
      verdict: 'confirmed',
      steps: [{ index: 1 }, { index: 2 }],
    },
    {
      role: 'dynamic-debugger',
      status: 'pending',
    },
  ]

  const p1 = resolveModulePhaseState('static-analyst', lanes, { status: 'paused' })
  assert.equal(p1.state, 'gate_passed_advance')
  assert.equal(p1.category, 'advance')
  assert.equal(p1.tone, 'success')
  assert.equal(p1.canAdvanceNext, true)
  assert.equal(p1.nextRoleId, 'dynamic-debugger')
  assert.equal(p1.isStagePaused, false)

  const p2 = resolveModulePhaseState('dynamic-debugger', lanes, { status: 'paused' })
  assert.equal(p2.state, 'ready_to_start')
  assert.equal(p2.category, 'advance')
  assert.equal(p2.tone, 'success')
  assert.equal(p2.canStartNow, true)
  assert.equal(p2.readyFromRoleId, 'static-analyst')
  assert.equal(p2.isStagePaused, false)

  // Even when 02 lane object does not exist yet in lanes array
  const p2MissingLane = resolveModulePhaseState('dynamic-debugger', [lanes[0]], null)
  assert.equal(p2MissingLane.state, 'ready_to_start')
  assert.equal(p2MissingLane.canStartNow, true)
  assert.equal(p2MissingLane.readyFromRoleId, 'static-analyst')

  const connectors = resolvePipelineConnectors(lanes, null)
  assert.deepEqual(connectors, [
    { fromRole: 'static-analyst', toRole: 'dynamic-debugger', status: 'unlocked' },
    { fromRole: 'dynamic-debugger', toRole: 'algo-restorer', status: 'locked' },
    { fromRole: 'algo-restorer', toRole: 'service-deployer', status: 'locked' },
  ])
})

test('01 completed+unproven marks 01 as paused_unproven and holds 02 as paused_blocked (NOT ready_to_start)', () => {
  const lanes = [
    {
      role: 'static-analyst',
      status: 'completed',
      verdict: 'unproven',
      steps: [{ index: 1 }],
    },
    {
      role: 'dynamic-debugger',
      status: 'pending',
    },
  ]

  const p1 = resolveModulePhaseState('static-analyst', lanes, null)
  assert.equal(p1.state, 'paused_unproven')
  assert.equal(p1.category, 'paused')
  assert.equal(p1.tone, 'warning')
  assert.equal(p1.isStagePaused, true)
  assert.equal(p1.canAdvanceNext, false)
  assert.equal(p1.nextRoleId, '')

  const p2 = resolveModulePhaseState('dynamic-debugger', lanes, null)
  assert.equal(p2.state, 'paused_blocked')
  assert.equal(p2.category, 'paused')
  assert.equal(p2.tone, 'warning')
  assert.equal(p2.isStagePaused, true)
  assert.equal(p2.canStartNow, false)
  assert.equal(p2.blockingRoleId, 'static-analyst')

  const connectors = resolvePipelineConnectors(lanes, null)
  assert.deepEqual(connectors, [
    { fromRole: 'static-analyst', toRole: 'dynamic-debugger', status: 'paused' },
    { fromRole: 'dynamic-debugger', toRole: 'algo-restorer', status: 'locked' },
    { fromRole: 'algo-restorer', toRole: 'service-deployer', status: 'locked' },
  ])
})

test('01 passed and 02 running transitions 01 to gate_passed_handed_off and 03 to waiting_upstream', () => {
  const lanes = [
    { role: 'static-analyst', status: 'completed', verdict: 'confirmed' },
    { role: 'dynamic-debugger', status: 'running', steps: [{ index: 1 }] },
    { role: 'algo-restorer', status: 'waiting_deps' },
  ]

  const p1 = resolveModulePhaseState('static-analyst', lanes, { status: 'running' })
  assert.equal(p1.state, 'gate_passed_handed_off')
  assert.equal(p1.category, 'advance')
  assert.equal(p1.tone, 'success')
  assert.equal(p1.canAdvanceNext, false)
  assert.equal(p1.nextRoleId, '')
  assert.equal(p1.handedOffRoleId, 'dynamic-debugger')

  const p2 = resolveModulePhaseState('dynamic-debugger', lanes, { status: 'running' })
  assert.equal(p2.state, 'running')

  const p3 = resolveModulePhaseState('algo-restorer', lanes, { status: 'running' })
  assert.equal(p3.state, 'waiting_upstream')
  assert.equal(p3.blockingRoleId, 'dynamic-debugger')

  const connectors = resolvePipelineConnectors(lanes, { status: 'running' })
  assert.deepEqual(connectors, [
    { fromRole: 'static-analyst', toRole: 'dynamic-debugger', status: 'unlocked' },
    { fromRole: 'dynamic-debugger', toRole: 'algo-restorer', status: 'running' },
    { fromRole: 'algo-restorer', toRole: 'service-deployer', status: 'locked' },
  ])
})

test('02 paused with pending_question resolves to paused_awaiting_input and blocks 03', () => {
  const lanes = [
    { role: 'static-analyst', status: 'completed', verdict: 'confirmed' },
    { role: 'dynamic-debugger', status: 'paused', steps: [{ index: 1 }, { index: 2 }] },
    { role: 'algo-restorer', status: 'waiting_deps' },
  ]
  const session = {
    status: 'paused',
    pending_questions: [
      { role: 'dynamic-debugger', question: 'Please connect arm64 device or attach Frida.' },
    ],
  }

  const p2 = resolveModulePhaseState('dynamic-debugger', lanes, session)
  assert.equal(p2.state, 'paused_awaiting_input')
  assert.equal(p2.category, 'paused')
  assert.equal(p2.tone, 'warning')
  assert.equal(p2.isStagePaused, true)
  assert.equal(p2.canAdvanceNext, false)

  const p3 = resolveModulePhaseState('algo-restorer', lanes, session)
  assert.equal(p3.state, 'paused_blocked')
  assert.equal(p3.isStagePaused, true)
  assert.equal(p3.blockingRoleId, 'dynamic-debugger')

  const connectors = resolvePipelineConnectors(lanes, session)
  assert.deepEqual(connectors, [
    { fromRole: 'static-analyst', toRole: 'dynamic-debugger', status: 'unlocked' },
    { fromRole: 'dynamic-debugger', toRole: 'algo-restorer', status: 'paused' },
    { fromRole: 'algo-restorer', toRole: 'service-deployer', status: 'locked' },
  ])
})

test('pending_questions targeting role or "all" triggers paused_awaiting_input unless resolved', () => {
  const lanes = [
    { role: 'static-analyst', status: 'completed', verdict: 'confirmed' },
    { role: 'dynamic-debugger', status: 'blocked_deps' },
  ]

  const unresolvedAll = {
    pending_questions: [{ role: 'all', question: 'Confirm target APK build' }],
  }
  const p2Unresolved = resolveModulePhaseState('dynamic-debugger', lanes, unresolvedAll)
  assert.equal(p2Unresolved.state, 'paused_awaiting_input')
  assert.equal(p2Unresolved.isStagePaused, true)

  const resolvedAll = {
    pending_questions: [{ role: 'all', question: 'Confirm target APK build', resolved: true }],
  }
  const p2Resolved = resolveModulePhaseState('dynamic-debugger', lanes, resolvedAll)
  assert.equal(p2Resolved.state, 'paused_blocked')
})

test('02 cancelled / stopped resolves to paused_manual (resumable) and holds 03 as paused_blocked', () => {
  const lanes = [
    { role: 'static-analyst', status: 'completed', verdict: 'confirmed' },
    { role: 'dynamic-debugger', status: 'cancelled', steps: [{ index: 1 }] },
    { role: 'algo-restorer', status: 'pending' },
  ]

  const p2 = resolveModulePhaseState('dynamic-debugger', lanes, null)
  assert.equal(p2.state, 'paused_manual')
  assert.equal(p2.category, 'paused')
  assert.equal(p2.tone, 'warning')
  assert.equal(p2.isStagePaused, true)

  const p3 = resolveModulePhaseState('algo-restorer', lanes, null)
  assert.equal(p3.state, 'paused_blocked')
  assert.equal(p3.blockingRoleId, 'dynamic-debugger')

  // Alias 'stopped' also resolves to paused_manual
  const p2Stopped = resolveModulePhaseState(
    'dynamic-debugger',
    [{ role: 'dynamic-debugger', status: 'stopped' }],
    null,
  )
  assert.equal(p2Stopped.state, 'paused_manual')
})

test('execution error resolves to error and blocks downstream connector', () => {
  const lanes = [
    { role: 'static-analyst', status: 'completed', verdict: 'confirmed' },
    { role: 'dynamic-debugger', status: 'error', error: 'ADB disconnected' },
    { role: 'algo-restorer', status: 'pending' },
  ]

  const p2 = resolveModulePhaseState('dynamic-debugger', lanes, null)
  assert.equal(p2.state, 'error')
  assert.equal(p2.category, 'error')
  assert.equal(p2.tone, 'danger')
  assert.equal(p2.isStagePaused, false)
  assert.equal(p2.canAdvanceNext, false)

  const p3 = resolveModulePhaseState('algo-restorer', lanes, null)
  assert.equal(p3.state, 'paused_blocked')
  assert.equal(p3.blockingRoleId, 'dynamic-debugger')

  const connectors = resolvePipelineConnectors(lanes, null)
  assert.equal(connectors[1].status, 'paused')
})

test('04 Service Deployer completed+confirmed resolves to gate_passed_complete', () => {
  const lanes = [
    { role: 'static-analyst', status: 'completed', verdict: 'confirmed' },
    { role: 'dynamic-debugger', status: 'completed', verdict: 'confirmed' },
    { role: 'algo-restorer', status: 'completed', verdict: 'conditional' },
    { role: 'service-deployer', status: 'completed', verdict: 'confirmed' },
  ]

  const p4 = resolveModulePhaseState('service-deployer', lanes, { status: 'completed' })
  assert.equal(p4.state, 'gate_passed_complete')
  assert.equal(p4.category, 'advance')
  assert.equal(p4.tone, 'success')
  assert.equal(p4.canAdvanceNext, false)
  assert.equal(p4.isFinalPassed, true)
  assert.equal(p4.isPipelineComplete, true)
  assert.equal(p4.nextRoleId, '')

  const connectors = resolvePipelineConnectors(lanes, { status: 'completed' })
  assert.deepEqual(connectors, [
    { fromRole: 'static-analyst', toRole: 'dynamic-debugger', status: 'unlocked' },
    { fromRole: 'dynamic-debugger', toRole: 'algo-restorer', status: 'unlocked' },
    { fromRole: 'algo-restorer', toRole: 'service-deployer', status: 'unlocked' },
  ])
})

test('explicit gate_status ready/satisfied marks downstream lane as ready_to_start', () => {
  const lanes = [
    { role: 'algo-restorer', status: 'pending', gate_status: 'satisfied' },
  ]

  const p3 = resolveModulePhaseState('algo-restorer', lanes, null)
  assert.equal(p3.state, 'ready_to_start')
  assert.equal(p3.canStartNow, true)
})

test('formatModulePhaseBadge and formatModulePhaseHandoff interpolate steps and role labels', () => {
  const dict = {
    'swarmMaster.phaseState.badge.running': 'Running · {steps} steps',
    'swarmMaster.phaseState.handoff.gate_passed_advance': 'Passed · Advance to {next}',
    'swarmMaster.phaseState.handoff.ready_to_start': 'Upstream {upstream} passed · Start now',
    'swarmMaster.roles.staticAnalyst.title': 'Static Analyst',
    'swarmMaster.roles.dynamicDebugger.title': 'Dynamic Debugger',
  }
  const tr = (key, vars = {}) => {
    let str = dict[key] || key
    for (const [k, v] of Object.entries(vars)) {
      str = str.replaceAll(`{${k}}`, String(v))
    }
    return str
  }

  const runningPhase = resolveModulePhaseState(
    'static-analyst',
    [{ role: 'static-analyst', status: 'running', steps: [{}, {}, {}, {}] }],
    null,
  )
  assert.equal(formatModulePhaseBadge(runningPhase, tr), 'Running · 4 steps')

  const lanes = [{ role: 'static-analyst', status: 'completed', verdict: 'confirmed' }]
  const p1 = resolveModulePhaseState('static-analyst', lanes, null)
  const p2 = resolveModulePhaseState('dynamic-debugger', lanes, null)

  assert.equal(formatModulePhaseHandoff(p1, tr), 'Passed · Advance to Dynamic Debugger')
  assert.equal(formatModulePhaseHandoff(p2, tr), 'Upstream Static Analyst passed · Start now')
})

test('hasResumableSwarmProgress detects saved lane steps, conclusions, statuses, blackboard, and milestones', () => {
  assert.equal(hasResumableSwarmProgress(null), false)
  assert.equal(hasResumableSwarmProgress({}), false)
  assert.equal(
    hasResumableSwarmProgress({
      status: 'idle',
      lanes: [{ role: 'static-analyst', status: 'pending', steps: [] }],
      blackboard: [],
      milestones: { static_mapped: 'pending', dynamic_captured: 'pending' },
    }),
    false,
  )

  // Saved steps
  assert.equal(
    hasResumableSwarmProgress({
      lanes: [{ role: 'dynamic-debugger', status: 'running', steps: [{ index: 1 }] }],
    }),
    true,
  )

  // Saved conclusion
  assert.equal(
    hasResumableSwarmProgress({
      lanes: [{ role: 'static-analyst', status: 'pending', conclusion: 'Found JNI_OnLoad' }],
    }),
    true,
  )

  // Resumable lane statuses
  for (const st of ['completed', 'paused', 'cancelled', 'stopped', 'blocked_deps']) {
    assert.equal(
      hasResumableSwarmProgress({
        lanes: [{ role: 'static-analyst', status: st }],
      }),
      true,
      `expected status=${st} to be resumable`,
    )
  }

  // Shared blackboard entries
  assert.equal(
    hasResumableSwarmProgress({
      lanes: [],
      blackboard: [{ id: 'bb-1', title: 'X-Sign key', value: '0xdeadbeef' }],
    }),
    true,
  )

  // Non-pending milestone
  assert.equal(
    hasResumableSwarmProgress({
      lanes: [],
      blackboard: [],
      milestones: { static_mapped: 'verified', dynamic_captured: 'pending' },
    }),
    true,
  )
})

test('summarizeSwarmCheckpoint counts passed gates excluding unproven lanes', () => {
  const sess = {
    status: 'paused',
    lanes: [
      { role: 'static-analyst', status: 'completed', verdict: 'confirmed', steps: [{ index: 1 }] },
      { role: 'dynamic-debugger', status: 'completed', verdict: 'unproven', steps: [{ index: 1 }] },
      { role: 'algo-restorer', status: 'paused', steps: [{ index: 1 }] },
    ],
  }
  const summary = summarizeSwarmCheckpoint(sess)
  assert.equal(summary.resumable, true)
  assert.equal(summary.passedCount, 1)
  assert.equal(summary.totalCount, 4)
  assert.equal(summary.pausedCount, 3)
})
