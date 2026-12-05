import test from 'node:test'
import assert from 'node:assert/strict'
import {
  BLACKBOARD_STAGES,
  BLACKBOARD_STAGE_IDS,
  CAMERA_PRESETS,
  MAX_BLACKBOARD_EDGES,
  normalizeSwarmRoleId,
  getDownstreamRolesForPhase,
  getDownstreamStageIds,
  projectPoint3D,
  createCameraProjector,
  buildBlackboard3DGraph,
  buildStageGridGeometry,
} from './blackboard3d.js'

test('BLACKBOARD_STAGES defines 5 canonical reverse-engineering planes in order', () => {
  assert.deepEqual(BLACKBOARD_STAGE_IDS, ['traffic', 'static', 'dynamic', 'emulate', 'synthesis'])
  assert.equal(BLACKBOARD_STAGES.length, 5)
  for (let i = 1; i < BLACKBOARD_STAGES.length; i++) {
    assert.ok(BLACKBOARD_STAGES[i].x > BLACKBOARD_STAGES[i - 1].x, 'stage X coordinates must strictly increase')
  }
})

test('getDownstreamRolesForPhase and normalizeSwarmRoleId return canonical Swarm role IDs', () => {
  assert.deepEqual(getDownstreamRolesForPhase('traffic'), [
    'static-analyst',
    'dynamic-debugger',
    'algo-restorer',
    'service-deployer',
  ])
  assert.deepEqual(getDownstreamRolesForPhase('static'), [
    'dynamic-debugger',
    'algo-restorer',
    'service-deployer',
  ])
  assert.deepEqual(getDownstreamRolesForPhase('dynamic'), [
    'algo-restorer',
    'service-deployer',
  ])
  assert.deepEqual(getDownstreamRolesForPhase('emulate'), ['service-deployer'])
  assert.deepEqual(getDownstreamRolesForPhase('synthesis'), ['service-deployer'])

  assert.equal(normalizeSwarmRoleId('static_analyst'), 'static-analyst')
  assert.equal(normalizeSwarmRoleId('dynamic_debugger'), 'dynamic-debugger')
  assert.equal(normalizeSwarmRoleId('emulator_re'), 'algo-restorer')
  assert.equal(normalizeSwarmRoleId('protocol_synthesizer'), 'service-deployer')

  assert.deepEqual(getDownstreamStageIds('traffic'), ['static', 'dynamic', 'emulate', 'synthesis'])
  assert.deepEqual(getDownstreamStageIds('dynamic'), ['emulate', 'synthesis'])
  assert.deepEqual(getDownstreamStageIds('synthesis'), [])
})

test('buildBlackboard3DGraph unifies blackboard, artifacts, and notes with deterministic non-overlapping 3D coords', () => {
  const input = {
    blackboard: [
      {
        id: 'bb-1',
        phase: 'traffic',
        kind: 'endpoint',
        title: 'POST /api/v2/sign',
        value: 'Requires X-Sign and X-Timestamp headers',
        verified: true,
      },
      {
        id: 'bb-2',
        role: 'static-analyst',
        phase: 1,
        kind: 'symbol',
        title: 'Java_com_demo_Signer_nativeSign',
        value: 'libsign.so+0x1a40 invokes HMAC-SHA256',
      },
      {
        id: 'bb-3',
        phase: 'dynamic',
        kind: 'hook_finding',
        source: 'operator_frida',
        title: 'Frida Hook Key Capture',
        value: 'Interceptor.attach libsign.so+0x1a40 key=cafebabe01234567',
        verified: true,
      },
      {
        id: 'bb-4',
        role: 'algo-restorer',
        phase: 3,
        kind: 'crypto',
        title: 'HMAC-SHA256 Parity Script',
        value: '100% byte-for-byte parity verified on libsign.so',
      },
      {
        id: 'bb-5',
        role: 'service-deployer',
        phase: 4,
        kind: 'gateway',
        title: 'OpenAPI /sign Gateway Route',
        value: 'Deployed local signing gateway on :8899',
      },
    ],
    artifacts: [
      {
        id: 'art-1',
        kind: 'hook',
        label: 'frida-sign-hook.js',
        value: 'scripts/frida-sign-hook.js',
        module: 'frida',
        pinned: true,
      },
      {
        id: 'art-2',
        kind: 'key',
        label: 'AES-CBC IV',
        value: '00112233445566778899aabbccddeeff',
        module: 're-crypto',
        pinned: true,
      },
    ],
    notes: [
      {
        id: 'note-1',
        title: 'MITM Capture Summary',
        category: 'observation',
        module: 'flows',
        tags: ['mitm', 'traffic'],
        content: 'Captured /api/v2/sign replay flow with TLS bypass',
        pinned: false,
      },
      {
        id: 'note-2',
        title: 'Frida Dynamic Log Transcript',
        category: 'snippet',
        module: 'frida',
        tags: ['frida', 'hook'],
        content: 'Interceptor.attach on Java_com_demo_Signer_nativeSign returned valid token',
        pinned: true,
      },
    ],
    revisedIds: ['bb-3'],
  }

  const g1 = buildBlackboard3DGraph(input)
  const g2 = buildBlackboard3DGraph(input)

  // Deterministic coordinates & structure
  assert.deepEqual(g1, g2)
  assert.equal(g1.stats.total, 9)
  assert.equal(g1.stats.blackboard, 5)
  assert.equal(g1.stats.artifacts, 2)
  assert.equal(g1.stats.notes, 2)

  // Stage placement check
  const byRawId = new Map(g1.cards.map((c) => [c.rawId, c]))
  assert.equal(byRawId.get('bb-1').stageId, 'traffic')
  assert.equal(byRawId.get('bb-2').stageId, 'static')
  assert.equal(byRawId.get('bb-3').stageId, 'dynamic')
  assert.equal(byRawId.get('bb-3').isFridaEvidence, true)
  assert.equal(byRawId.get('art-1').stageId, 'dynamic')
  assert.equal(byRawId.get('art-1').isFridaEvidence, true)
  assert.equal(byRawId.get('art-2').stageId, 'emulate')
  assert.equal(byRawId.get('note-1').stageId, 'traffic')
  assert.equal(byRawId.get('note-2').stageId, 'dynamic')
  assert.equal(byRawId.get('bb-5').stageId, 'synthesis')

  // Downstream impact propagation from revised dynamic card `bb-3`
  assert.equal(byRawId.get('bb-3').justRevised, true)
  assert.equal(byRawId.get('bb-1').impacted, false)
  assert.equal(byRawId.get('bb-2').impacted, false)
  assert.equal(byRawId.get('bb-4').impacted, true)
  assert.equal(byRawId.get('art-2').impacted, true)
  assert.equal(byRawId.get('bb-5').impacted, true)
  assert.deepEqual(g1.impactedStageIds, ['emulate', 'synthesis'])
  assert.deepEqual(g1.recommendedRerunRoles, ['algo-restorer', 'service-deployer'])

  // Causal edges exist and impacted downstream edges are flagged
  assert.ok(g1.edges.length >= 4, 'expected causal edges across populated stages')
  assert.ok(g1.edges.some((e) => e.fromId === 'bb:bb-3' && e.impacted === true))

  // Non-overlapping 3D positions for all pairs of cards
  for (let i = 0; i < g1.cards.length; i++) {
    for (let j = i + 1; j < g1.cards.length; j++) {
      const a = g1.cards[i]
      const b = g1.cards[j]
      const dist = Math.hypot(a.x - b.x, a.y - b.y, a.z - b.z)
      assert.ok(dist >= 40, `cards ${a.id} and ${b.id} overlap too closely (dist=${dist})`)
    }
  }
})

test('buildBlackboard3DGraph maintains non-overlapping 3D layout under dense stage load (10 cards in one stage)', () => {
  const denseDynamic = Array.from({ length: 10 }, (_, idx) => ({
    id: `dyn-${idx}`,
    phase: 'dynamic',
    kind: 'hook_finding',
    title: `Dynamic finding #${idx}`,
    value: `Captured output payload ${idx}`,
  }))
  const g = buildBlackboard3DGraph({ blackboard: denseDynamic })
  assert.equal(g.cards.length, 10)
  for (let i = 0; i < g.cards.length; i++) {
    for (let j = i + 1; j < g.cards.length; j++) {
      const a = g.cards[i]
      const b = g.cards[j]
      const dist = Math.hypot(a.x - b.x, a.y - b.y, a.z - b.z)
      assert.ok(dist >= 80, `dense cards ${a.id} and ${b.id} too close (dist=${dist})`)
    }
  }
})

test('projectPoint3D and CAMERA_PRESETS always yield finite screen coordinates, positive scale, and valid depth ordering', () => {
  const vp = { width: 1200, height: 680 }
  const presets = [
    CAMERA_PRESETS.isometric,
    CAMERA_PRESETS.flat,
    CAMERA_PRESETS.side,
    CAMERA_PRESETS.focusStage(0),
    CAMERA_PRESETS.focusStage(2),
    CAMERA_PRESETS.focusStage('synthesis'),
    { rotX: 999, rotY: -999, panX: 0, panY: 0, zoom: 10, fov: 10 },
    { rotX: NaN, rotY: undefined, panX: null, panY: NaN, zoom: -5, fov: 0 },
  ]

  for (const cam of presets) {
    for (const pt of [
      { x: -560, y: -200, z: -80 },
      { x: 0, y: 0, z: 0 },
      { x: 560, y: 200, z: 120 },
      { x: 0, y: 0, z: 5000 }, // Extreme z closer than camera must still clamp denominator
    ]) {
      const res = projectPoint3D(pt, cam, vp)
      assert.ok(Number.isFinite(res.sx), 'sx must be finite')
      assert.ok(Number.isFinite(res.sy), 'sy must be finite')
      assert.ok(Number.isFinite(res.scale) && res.scale > 0, 'scale must be finite and positive')
      assert.ok(Number.isFinite(res.depth), 'depth must be finite')
    }
  }

  // Flat view: closer Z has larger scale and larger depth
  const farPt = projectPoint3D({ x: 0, y: 0, z: -100 }, CAMERA_PRESETS.flat, vp)
  const nearPt = projectPoint3D({ x: 0, y: 0, z: 100 }, CAMERA_PRESETS.flat, vp)
  assert.ok(nearPt.depth > farPt.depth)
  assert.ok(nearPt.scale > farPt.scale)

  // Stage grid geometry projects cleanly
  const grid = buildStageGridGeometry()
  assert.equal(grid.stageRails.length, 5)
  assert.ok(grid.gridLines.length >= 10)
  for (const line of grid.gridLines) {
    const p1 = projectPoint3D(line.a, CAMERA_PRESETS.isometric, vp)
    const p2 = projectPoint3D(line.b, CAMERA_PRESETS.isometric, vp)
    assert.ok(Number.isFinite(p1.sx) && Number.isFinite(p2.sy))
  }
})

test('createCameraProjector matches projectPoint3D bit-for-bit across presets and out-buffer reuse', () => {
  const vp = { width: 1280, height: 720 }
  const cameras = [
    CAMERA_PRESETS.isometric,
    CAMERA_PRESETS.flat,
    CAMERA_PRESETS.side,
    CAMERA_PRESETS.focusStage('traffic'),
    CAMERA_PRESETS.focusStage('dynamic'),
    CAMERA_PRESETS.focusStage('synthesis'),
    { rotX: -41.5, rotY: 53.25, panX: -120, panY: 44, zoom: 1.65, fov: 1050 },
    { rotX: 999, rotY: -999, panX: 0, panY: 0, zoom: 10, fov: 10 },
    { rotX: NaN, rotY: undefined, panX: null, panY: NaN, zoom: -5, fov: 0 },
  ]
  const points = [
    { x: -560, y: -232, z: -90 },
    { x: -280, y: 0, z: 42 },
    { x: 0, y: 122, z: 0 },
    { x: 280, y: -122, z: -52 },
    { x: 560, y: 250, z: 120 },
    { x: 0, y: 0, z: 5000 },
  ]

  const outBuf = { sx: 0, sy: 0, scale: 1, depth: 0 }
  for (const cam of cameras) {
    const proj = createCameraProjector(cam, vp)
    for (const pt of points) {
      const ref = projectPoint3D(pt, cam, vp)
      const fast = proj(pt)
      assert.deepEqual(fast, ref)

      const reused = proj(pt, outBuf)
      assert.equal(reused, outBuf)
      assert.deepEqual(reused, ref)
    }
  }
})

test('buildBlackboard3DGraph & createCameraProjector handle 100 dense cards + 50KB logs in < 50ms', () => {
  const stages = BLACKBOARD_STAGE_IDS
  const bigFridaLog = `Interceptor.attach(Module.findExportByName("libsign.so", "Java_com_demo_Signer_nativeSign"), { onEnter() {} });\n` +
    '0x1a40 HMAC_SHA256 /api/v2/sign payload_chunk=0123456789abcdef '.repeat(820) // > 50KB
  assert.ok(bigFridaLog.length >= 50000)

  const blackboard = []
  const artifacts = []
  const notes = []
  for (let i = 0; i < 60; i++) {
    blackboard.push({
      id: `dense-bb-${i}`,
      phase: stages[i % stages.length],
      kind: i % 3 === 0 ? 'hook_finding' : 'finding',
      title: `Dense Evidence Card #${i} Java_com_demo_Signer_nativeSign`,
      value: i % 5 === 0 ? bigFridaLog : `libsign.so+0x${(0x1000 + i * 16).toString(16)} token_${i}`,
      evidence: i % 4 === 0 ? bigFridaLog : `Captured in stage ${stages[i % stages.length]}`,
      revision: i % 15 === 0 ? 1 : 0,
    })
  }
  for (let i = 0; i < 20; i++) {
    artifacts.push({
      id: `dense-art-${i}`,
      kind: 'hook',
      label: `Artifact #${i}`,
      value: i % 4 === 0 ? bigFridaLog : `scripts/hook_${i}.js`,
      note: i % 3 === 0 ? bigFridaLog : 'pinned',
      module: i % 2 === 0 ? 'frida' : 're-static',
      pinned: true,
    })
  }
  for (let i = 0; i < 20; i++) {
    notes.push({
      id: `dense-note-${i}`,
      title: `Transcript Note #${i}`,
      category: 'snippet',
      module: i % 2 === 0 ? 'frida' : 're-emulate',
      tags: ['frida', 'trace'],
      content: i % 2 === 0 ? bigFridaLog : `Short analysis note ${i}`,
    })
  }

  const t0 = performance.now()
  const graph = buildBlackboard3DGraph({
    blackboard,
    artifacts,
    notes,
    revisedIds: ['dense-bb-0', 'dense-bb-15'],
  })
  const buildMs = performance.now() - t0

  assert.equal(graph.stats.total, 100)
  assert.ok(graph.edges.length > 0 && graph.edges.length <= MAX_BLACKBOARD_EDGES, `edges (${graph.edges.length}) must be capped at ${MAX_BLACKBOARD_EDGES}`)
  assert.ok(buildMs < 50, `buildBlackboard3DGraph for 100 dense cards + 50KB logs took ${buildMs.toFixed(2)}ms (must be < 50ms)`)

  // Also benchmark 60 full projection frames of all 100 cards + grid + edges
  const vp = { width: 1280, height: 720 }
  const grid = buildStageGridGeometry()
  const scratch = { sx: 0, sy: 0, scale: 1, depth: 0 }
  const p0 = performance.now()
  for (let f = 0; f < 60; f++) {
    const proj = createCameraProjector({ ...CAMERA_PRESETS.isometric, rotY: -30 + f }, vp)
    for (let i = 0; i < grid.gridLines.length; i++) {
      proj(grid.gridLines[i].a, scratch)
      proj(grid.gridLines[i].b, scratch)
    }
    for (let i = 0; i < graph.edges.length; i++) {
      proj(graph.edges[i].from, scratch)
      proj(graph.edges[i].to, scratch)
    }
    for (let i = 0; i < graph.cards.length; i++) {
      proj(graph.cards[i], scratch)
    }
  }
  const projMs = performance.now() - p0
  assert.ok(projMs < 50, `60 frames of projecting 100 cards + edges + grid took ${projMs.toFixed(2)}ms (must be < 50ms)`)
})
