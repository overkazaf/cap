import './locales/preflight.js'
import {
  BUILTIN_WORKFLOW_PRESETS,
  detectPlatformFromIntent,
  normalizeDetectedPlatform,
  recommendWorkflowsFallback,
} from './workflowState.js'

export const PREFLIGHT_STATUS_READY = 'ready'
export const PREFLIGHT_STATUS_NEEDS_CLARIFICATION = 'needs_clarification'

export const PREFLIGHT_ISSUE_CODES = Object.freeze([
  'target_missing_on_disk',
  'target_mismatch',
  'acquire_new_package',
  'platform_mismatch',
  'no_target_bound',
])

export const PREFLIGHT_ACTION_IDS = Object.freeze([
  'select_vault_match',
  'pull_device_match',
  'download_completed_pkg',
  'download_package',
  'pull_device',
  'pick_local_file',
  'fresh_case_research',
  'unbind_and_continue',
  'continue_bound',
])

export const PREFLIGHT_PACKAGE_EXTS = Object.freeze([
  'apk',
  'xapk',
  'apks',
  'aab',
  'ipa',
  'exe',
  'msi',
  'dll',
  'dmg',
  'pkg',
  'app',
  'asar',
  'wxapkg',
  'so',
  'dylib',
  'zip',
])

export const PREFLIGHT_TARGET_ALIASES = Object.freeze([
  { slug: 'netease-cloudmusic', terms: ['网易云音乐', '网易云', 'cloudmusic', 'netease', 'com.netease.cloudmusic'] },
  { slug: 'wechat', terms: ['微信', 'wechat', 'weixin', 'com.tencent.mm'] },
  { slug: 'douyin', terms: ['抖音', 'douyin', 'aweme', 'tiktok', 'com.ss.android.ugc.aweme'] },
  { slug: 'youku', terms: ['优酷', 'youku', 'com.youku.phone'] },
  { slug: 'taobao', terms: ['淘宝', 'taobao', 'com.taobao.taobao'] },
  { slug: 'meituan', terms: ['美团', 'meituan', 'com.sankuai.meituan'] },
  { slug: 'xiaohongshu', terms: ['小红书', 'xiaohongshu', 'xhs', 'com.xingin.xhs'] },
  { slug: 'weibo', terms: ['微博', '新浪微博', '新浪', 'weibo', 'sina', 'com.sina.weibo'] },
  { slug: 'bilibili', terms: ['哔哩哔哩', 'b站', 'bilibili', 'tv.danmaku.bili'] },
  { slug: 'jingdong', terms: ['京东', 'jingdong', 'jd', 'com.jingdong.app.mall'] },
  { slug: 'pinduoduo', terms: ['拼多多', 'pinduoduo', 'pdd', 'com.xunmeng.pinduoduo'] },
  { slug: 'alipay', terms: ['支付宝', 'alipay', 'com.eg.android.alipaygphone'] },
  { slug: 'kuaishou', terms: ['快手', 'kuaishou', 'kwai', 'com.smile.gifmaker'] },
  { slug: 'qqmusic', terms: ['qq音乐', 'qqmusic', 'com.tencent.qqmusic'] },
  { slug: 'kugou', terms: ['酷狗音乐', '酷狗', 'kugou', 'com.kugou.android'] },
  { slug: 'zhihu', terms: ['知乎', 'zhihu', 'com.zhihu.android'] },
  { slug: 'baidu', terms: ['百度', 'baidu', 'com.baidu.searchbox'] },
  { slug: 'amap', terms: ['高德地图', '高德', 'amap', 'autonavi', 'com.autonavi.minimap'] },
  { slug: 'didi', terms: ['滴滴出行', '滴滴', 'didi', 'com.sdu.didi.psnger'] },
  { slug: 'spotify', terms: ['spotify', 'com.spotify.music'] },
  { slug: 'telegram', terms: ['telegram', 'org.telegram.messenger'] },
  { slug: 'whatsapp', terms: ['whatsapp', 'com.whatsapp'] },
  { slug: 'instagram', terms: ['instagram', 'com.instagram.android'] },
  { slug: 'youtube', terms: ['youtube', 'com.google.android.youtube'] },
])

const VALID_PLATFORMS = new Set(['android', 'ios', 'desktop', 'miniapp', 'web'])
const VALID_INTENT_KINDS = new Set([
  'acquire_and_analyze',
  'analyze_existing',
  'research_only',
  'capture_live',
])
const ISSUE_CODE_SET = new Set(PREFLIGHT_ISSUE_CODES)
const ACTION_ID_SET = new Set(PREFLIGHT_ACTION_IDS)

const GENERIC_ZH_STOP = new Set([
  '当前包',
  '当前',
  '当前应用',
  '当前目标',
  '当前案例',
  '这个包',
  '这个应用',
  '该应用',
  '该包',
  '目标包',
  '目标应用',
  '目标',
  '应用',
  '安装包',
  '客户端',
  '软件',
  '程序',
  '本地',
  '本地包',
  '登录接口',
  '接口',
  '签名算法',
  '签名',
  '加密算法',
  '算法',
  '协议',
  '音频',
  '音频下载',
  '下载接口',
  '请求',
  '流量',
  '网络请求',
  '最新',
  '最新的',
  '一下',
  '它的',
  '它的音频',
])

const GENERIC_EN_STOP = new Set([
  'the',
  'this',
  'that',
  'current',
  'bound',
  'target',
  'app',
  'application',
  'apk',
  'ipa',
  'exe',
  'dmg',
  'pkg',
  'package',
  'installer',
  'binary',
  'file',
  'client',
  'latest',
  'new',
  'official',
  'android',
  'ios',
  'windows',
  'macos',
  'mac',
  'desktop',
  'miniapp',
  'web',
  'login',
  'auth',
  'sign',
  'signature',
  'crypto',
  'algorithm',
  'api',
  'endpoint',
  'endpoints',
  'interface',
  'protocol',
  'traffic',
  'request',
  'requests',
  'audio',
  'download',
  'upload',
  'token',
  'header',
  'headers',
  'x-sign',
  'x-token',
  'native',
  'lib',
  'so',
  'jni',
  'frida',
  'unidbg',
  'hook',
  'hooks',
  'static',
  'dynamic',
  'reverse',
  'restore',
  'verify',
  'verification',
  'parity',
  'gateway',
  'service',
  'github',
  'arxiv',
  'docs',
  'community',
  'research',
  'intel',
  'and',
  'for',
  'from',
  'with',
  'into',
  'its',
])

function appApi(apiOverride = null) {
  if (apiOverride && typeof apiOverride === 'object') return apiOverride
  if (typeof globalThis?.window === 'undefined') return null
  return globalThis.window?.go?.wailsgui?.App || null
}

function baseFileName(rawPath) {
  const clean = String(rawPath || '').trim()
  if (!clean) return ''
  const parts = clean.replace(/\\/g, '/').split('/').filter(Boolean)
  return parts[parts.length - 1] || clean
}

function normalizePlatformCode(raw) {
  const clean = String(raw || '').trim().toLowerCase()
  if (!clean) return ''
  if (clean === 'android' || clean === 'apk') return 'android'
  if (clean === 'ios' || clean === 'ipa' || clean === 'iphone') return 'ios'
  if (
    clean === 'desktop' ||
    clean === 'windows' ||
    clean === 'win' ||
    clean === 'macos' ||
    clean === 'mac' ||
    clean === 'darwin' ||
    clean === 'linux' ||
    clean === 'electron' ||
    clean === 'pc'
  ) {
    return 'desktop'
  }
  if (clean === 'miniapp' || clean === 'miniprogram' || clean === 'wxapkg') return 'miniapp'
  if (clean === 'web' || clean === 'h5' || clean === 'har') return 'web'
  return VALID_PLATFORMS.has(clean) ? clean : ''
}

export function inferPlatformFromFilePath(filePath = '') {
  const clean = String(filePath || '').trim().toLowerCase()
  if (!clean) return ''
  if (/\.(?:apk|xapk|apks|aab)(?:$|[?#])/.test(clean)) return 'android'
  if (/\.(?:ipa|app\.zip)(?:$|[?#])/.test(clean)) return 'ios'
  if (/\.(?:exe|msi|dll|dmg|pkg|app|asar|appimage|deb|rpm|dylib)(?:$|[?#])/.test(clean)) return 'desktop'
  if (/\.wxapkg(?:$|[?#])/.test(clean)) return 'miniapp'
  if (/\.har(?:$|[?#])/.test(clean)) return 'web'
  return ''
}

export function isAndroidFilePath(filePath = '', platform = '') {
  const cleanPlat = normalizePlatformCode(platform)
  const inferred = inferPlatformFromFilePath(filePath)
  if (inferred) return inferred === 'android'
  return cleanPlat === 'android'
}

export function hasPreflightRpc(apiOverride = null) {
  const api = appApi(apiOverride)
  return typeof api?.PreflightSwarmLaunch === 'function'
}

function dedupeStrings(list, cap = 16) {
  if (!Array.isArray(list)) return []
  const seen = new Set()
  const out = []
  for (const raw of list) {
    const clean = String(raw || '').trim()
    if (!clean) continue
    const key = clean.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    out.push(clean)
    if (out.length >= cap) break
  }
  return out
}

function nonNegInt(raw) {
  const n = Number(raw)
  if (!Number.isFinite(n) || n <= 0) return 0
  return Math.floor(n)
}

function slugifyCaseName(raw) {
  const clean = String(raw || '').trim()
  if (!clean) return ''
  const lower = clean.toLowerCase()
  for (const entry of PREFLIGHT_TARGET_ALIASES) {
    if (entry.terms.some((t) => lower === t.toLowerCase() || lower.includes(t.toLowerCase()))) {
      return entry.slug
    }
  }
  const stripped = lower
    .replace(/\.(?:apk|xapk|apks|aab|ipa|exe|msi|dll|dmg|pkg|app|asar|wxapkg)$/i, '')
    .replace(/[^a-z0-9\u4e00-\u9fff._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48)
  return stripped
}

function expandTargetTokens(targets = []) {
  const tokenSet = new Set()
  for (const raw of targets) {
    const clean = String(raw || '').trim().toLowerCase()
    if (!clean) continue
    tokenSet.add(clean)
    const strippedExt = clean.replace(/\.(?:apk|xapk|apks|aab|ipa|exe|msi|dll|dmg|pkg|app|asar|wxapkg)$/i, '')
    if (strippedExt && strippedExt.length >= 2) {
      tokenSet.add(strippedExt)
    }
    for (const part of strippedExt.split(/[^a-z0-9\u4e00-\u9fff]+/)) {
      if (part.length >= 2 && !GENERIC_EN_STOP.has(part) && !GENERIC_ZH_STOP.has(part)) {
        tokenSet.add(part)
      }
    }
    for (const alias of PREFLIGHT_TARGET_ALIASES) {
      if (alias.terms.some((term) => clean.includes(term.toLowerCase()) || term.toLowerCase().includes(clean))) {
        tokenSet.add(alias.slug)
        for (const term of alias.terms) {
          tokenSet.add(term.toLowerCase())
        }
      }
    }
  }
  return tokenSet
}

function buildHaystackTokens(parts = []) {
  const combined = parts.map((p) => String(p || '').trim().toLowerCase()).filter(Boolean).join(' ')
  if (!combined) return { combined: '', tokens: new Set() }
  const tokens = new Set()
  for (const seg of combined.split(/[^a-z0-9\u4e00-\u9fff]+/)) {
    if (seg.length >= 2) tokens.add(seg)
  }
  for (const alias of PREFLIGHT_TARGET_ALIASES) {
    if (alias.terms.some((term) => combined.includes(term.toLowerCase()))) {
      tokens.add(alias.slug)
      for (const term of alias.terms) tokens.add(term.toLowerCase())
    }
  }
  return { combined, tokens }
}

function hasTokenOverlap(targetTokens, haystack) {
  if (!targetTokens || targetTokens.size === 0 || !haystack?.combined) return false
  for (const tok of targetTokens) {
    if (tok.length < 2) continue
    if (haystack.tokens.has(tok)) return true
    if (tok.length >= 3 && haystack.combined.includes(tok)) return true
  }
  return false
}

/**
 * Pure-JS heuristic extractor used as an instant client-side fallback when Wails
 * `PreflightSwarmLaunch` RPC is unavailable (dev previews, headless tests).
 */
export function extractQuickTargetsFallback(rawGoal = '') {
  const goal = String(rawGoal || '').trim()
  const lower = goal.toLowerCase()

  // 1. Direct URLs in goal
  const downloadUrls = []
  for (const match of goal.matchAll(/https?:\/\/[^\s"'<>)\]]+/gi)) {
    const cleanUrl = match[0].replace(/[.,;!?]+$/, '')
    if (cleanUrl && !downloadUrls.includes(cleanUrl)) {
      downloadUrls.push(cleanUrl)
    }
  }

  // 2. Download / acquisition intent
  const hasZhAcquire = /(?:下载|拉取|获取最新|下个|抓个|抓取最新|安装包下载)/.test(goal)
  const hasEnAcquire = /\b(?:download|fetch\s+latest|pull\s+(?:apk|ipa|package|app)|get\s+latest)\b/i.test(goal)
  const hasPkgUrl = downloadUrls.some((u) =>
    /\.(?:apk|xapk|apks|aab|ipa|exe|msi|dmg|pkg|asar|wxapkg)(?:$|[?#])/i.test(u),
  )
  const wantsDownload = Boolean(hasZhAcquire || hasEnAcquire || hasPkgUrl)

  // 3. Requested platform inference
  let requestedPlatform = ''
  if (
    /\.(?:exe|msi|dll|dmg|pkg|asar)\b/i.test(lower) ||
    /\b(?:windows|win32|win64|macos|darwin|electron|desktop)\b/i.test(lower) ||
    /(?:桌面端|电脑端|mac客户端|windows客户端|win版)/i.test(goal)
  ) {
    requestedPlatform = 'desktop'
  } else if (
    /\.ipa\b/i.test(lower) ||
    /\b(?:ios|iphone|ipad|ipa|mach-o)\b/i.test(lower) ||
    /(?:苹果端|苹果版)/.test(goal)
  ) {
    requestedPlatform = 'ios'
  } else if (/\.wxapkg\b/i.test(lower) || /\b(?:miniapp|miniprogram|wxapkg)\b/i.test(lower) || /小程序/.test(goal)) {
    requestedPlatform = 'miniapp'
  } else if (
    /\.(?:apk|xapk|apks|aab)\b/i.test(lower) ||
    /\b(?:android|apk|xapk|aab)\b/i.test(lower) ||
    /(?:安卓|apk包)/i.test(goal)
  ) {
    requestedPlatform = 'android'
  } else if (/\b(?:web|h5|browser|har)\b/i.test(lower) || /(?:网页版|网页端)/.test(goal)) {
    requestedPlatform = 'web'
  }
  if (!requestedPlatform && downloadUrls.length > 0) {
    requestedPlatform = inferPlatformFromFilePath(downloadUrls[0])
  }

  // 4. Target extraction
  const extracted = []
  const pushTarget = (candidate) => {
    const clean = String(candidate || '').trim()
    if (!clean || clean.length < 2) return
    const lc = clean.toLowerCase()
    if (GENERIC_EN_STOP.has(lc) || GENERIC_ZH_STOP.has(clean)) return
    if (!extracted.some((item) => item.toLowerCase() === lc)) {
      extracted.push(clean)
    }
  }

  // 4a. Reverse-DNS package IDs
  for (const m of goal.matchAll(/\b(?:com|org|cn|net|io|tv|me|owasp)\.[a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+){1,5}\b/g)) {
    pushTarget(m[0])
  }

  // 4b. Explicit package filenames
  for (const m of goal.matchAll(
    /(?:^|[\s"'`(/\\])([A-Za-z0-9._-]{2,64}\.(?:apk|xapk|apks|aab|ipa|exe|msi|dll|dmg|pkg|app|asar|wxapkg))\b/gi,
  )) {
    pushTarget(m[1])
  }

  // 4c. Known Chinese & English app brand aliases
  for (const entry of PREFLIGHT_TARGET_ALIASES) {
    for (const term of entry.terms) {
      if (term.includes('.')) continue
      if (/[\u4e00-\u9fff]/.test(term)) {
        if (goal.includes(term)) {
          pushTarget(term)
          break
        }
      } else {
        const re = new RegExp(`\\b${term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i')
        if (re.test(goal)) {
          pushTarget(term)
          break
        }
      }
    }
  }

  // 4d. Chinese verb-prefixed app name extraction (e.g. "下载某应用最新的apk包并分析...")
  const zhGoalNoUrls = goal.replace(/https?:\/\/\S+/gi, ' ')
  const zhVerbRe =
    /(?:下载|拉取|获取|分析|逆向|抓包|还原|拆解|反编译|测试)(?:一下|一个|最新(?:版|的)?|官方)?\s*([\u4e00-\u9fffA-Za-z0-9._-]{2,18}?)(?=(?:最新|官方|客户端|软件|应用|安装包|的|并|和|中|里|apk|ipa|exe|dmg|wxapkg|\s|$))/gi
  for (const m of zhVerbRe[Symbol.matchAll](zhGoalNoUrls)) {
    const raw = String(m[1] || '')
      .replace(/(?:最新(?:版|的)?|官方|客户端|软件|应用|安装包|的)$/g, '')
      .trim()
    if (!raw || raw.length < 2) continue
    if (/^[a-z0-9._-]+$/i.test(raw) && GENERIC_EN_STOP.has(raw.toLowerCase())) continue
    if (GENERIC_ZH_STOP.has(raw)) continue
    if (/^(?:登录|支付|音频|视频|加密|签名|接口|算法|协议|请求|流量|证书)/.test(raw)) continue
    pushTarget(raw)
  }

  // 4e. English CamelCase / distinctive app name after action verbs (e.g. "Analyze CapSignLabDemo sign algorithm")
  const enVerbRe =
    /\b(?:download|fetch|pull|get|analyze|reverse|decompile|inspect|unpack)\s+(?:the\s+|latest\s+)?([A-Z][A-Za-z0-9._-]{2,32})\b/g
  for (const m of enVerbRe[Symbol.matchAll](zhGoalNoUrls)) {
    pushTarget(m[1])
  }

  // 5. Intent kind
  let kind = 'analyze_existing'
  if (wantsDownload) {
    kind = 'acquire_and_analyze'
  } else if (/(?:抓包|mitm|intercept|capture\s+live|live\s+traffic)/i.test(goal)) {
    kind = 'capture_live'
  } else if (/(?:github|arxiv|调研|资料|公开文档|writeup|research\s+only)/i.test(goal) && extracted.length === 0) {
    kind = 'research_only'
  }

  const suggestedCaseName = extracted.length > 0 ? slugifyCaseName(extracted[0]) : ''

  return {
    kind,
    wants_download: wantsDownload,
    requested_platform: requestedPlatform,
    extracted_targets: extracted,
    download_urls: downloadUrls,
    suggested_case_name: suggestedCaseName,
  }
}

export function normalizePreflightResult(raw, source = 'rpc') {
  const src = raw && typeof raw === 'object' ? raw : {}
  const rawIntent = src.intent && typeof src.intent === 'object' ? src.intent : {}
  const rawBound = src.bound_target && typeof src.bound_target === 'object' ? src.bound_target : {}

  const status =
    src.status === PREFLIGHT_STATUS_NEEDS_CLARIFICATION
      ? PREFLIGHT_STATUS_NEEDS_CLARIFICATION
      : PREFLIGHT_STATUS_READY

  const issues = Array.isArray(src.issues)
    ? src.issues
        .filter((it) => it && typeof it === 'object')
        .map((it) => {
          const code = ISSUE_CODE_SET.has(String(it.code || '').trim())
            ? String(it.code).trim()
            : 'target_mismatch'
          const severity = String(it.severity || '').trim().toLowerCase() === 'warning' ? 'warning' : 'error'
          return {
            code,
            severity,
            title: String(it.title || '').trim(),
            detail: String(it.detail || '').trim(),
          }
        })
    : []

  const vaultMatches = Array.isArray(src.vault_matches)
    ? src.vault_matches
        .filter((v) => v && typeof v === 'object')
        .map((v) => ({
          id: String(v.id || '').trim(),
          name: String(v.name || v.file_name || v.package_name || '').trim(),
          file_name: String(v.file_name || baseFileName(v.file_path || '')).trim(),
          file_path: String(v.file_path || '').trim(),
          package_name: String(v.package_name || '').trim(),
          platform: normalizePlatformCode(v.platform || inferPlatformFromFilePath(v.file_path || '')) || 'android',
          version: String(v.version || '').trim(),
          file_size: nonNegInt(v.file_size),
          exists_on_disk: v.exists_on_disk === undefined ? true : Boolean(v.exists_on_disk),
        }))
        .filter((v) => v.id || v.file_path)
    : []

  const deviceMatches = Array.isArray(src.device_matches)
    ? src.device_matches
        .filter((d) => d && typeof d === 'object')
        .map((d) => ({
          device_serial: String(d.device_serial || d.serial || '').trim(),
          device_model: String(d.device_model || d.model || '').trim(),
          package_name: String(d.package_name || '').trim(),
          app_name: String(d.app_name || d.name || d.package_name || '').trim(),
          score: Number.isFinite(Number(d.score)) ? Number(d.score) : 0,
        }))
        .filter((d) => Boolean(d.package_name))
    : []

  const suggestedActions = Array.isArray(src.suggested_actions)
    ? src.suggested_actions
        .filter((a) => a && typeof a === 'object')
        .map((a) => {
          const id = String(a.id || '').trim()
          return {
            id: ACTION_ID_SET.has(id) ? id : 'unbind_and_continue',
            label_key: String(a.label_key || '').trim(),
            recommended: Boolean(a.recommended),
            package_id: String(a.package_id || '').trim(),
            package_name: String(a.package_name || '').trim(),
            device_serial: String(a.device_serial || '').trim(),
            download_url: String(a.download_url || '').trim(),
            platform: normalizePlatformCode(a.platform || ''),
          }
        })
    : []

  const rawFilePath = String(rawBound.file_path || '').trim()
  const rawFileName = String(rawBound.file_name || baseFileName(rawFilePath)).trim()
  const hasBoundFile = Boolean(rawFilePath || rawFileName)

  const boundTarget = {
    case_id: String(rawBound.case_id || '').trim(),
    case_name: String(rawBound.case_name || '').trim(),
    case_package_name: String(rawBound.case_package_name || '').trim(),
    package_id: String(rawBound.package_id || '').trim(),
    file_path: rawFilePath,
    file_name: rawFileName,
    platform: normalizePlatformCode(rawBound.platform || inferPlatformFromFilePath(rawFilePath)),
    exists_on_disk:
      rawBound.exists_on_disk === undefined ? hasBoundFile : Boolean(rawBound.exists_on_disk),
    file_size: nonNegInt(rawBound.file_size),
  }

  const intentKind = VALID_INTENT_KINDS.has(String(rawIntent.kind || '').trim())
    ? String(rawIntent.kind).trim()
    : rawIntent.wants_download
      ? 'acquire_and_analyze'
      : 'analyze_existing'

  const detectedPlatform =
    normalizeDetectedPlatform(rawIntent.detected_platform ?? rawIntent.detectedPlatform ?? '') ||
    normalizeDetectedPlatform(rawIntent.requested_platform ?? rawIntent.requestedPlatform ?? '')

  const intent = {
    kind: intentKind,
    wants_download: Boolean(rawIntent.wants_download),
    wants_new_case: Boolean(rawIntent.wants_new_case),
    requested_platform: normalizePlatformCode(rawIntent.requested_platform || ''),
    detected_platform: detectedPlatform,
    recommended_workflow_id: String(
      rawIntent.recommended_workflow_id ?? rawIntent.recommendedWorkflowId ?? '',
    ).trim(),
    recommended_workflow_name: String(
      rawIntent.recommended_workflow_name ?? rawIntent.recommendedWorkflowName ?? '',
    ).trim(),
    extracted_targets: dedupeStrings(rawIntent.extracted_targets, 12),
    download_urls: dedupeStrings(rawIntent.download_urls, 8),
  }

  const blocking =
    src.blocking !== undefined
      ? Boolean(src.blocking)
      : status === PREFLIGHT_STATUS_NEEDS_CLARIFICATION && issues.some((it) => it.severity === 'error')

  return {
    status,
    blocking,
    summary: String(src.summary || '').trim(),
    intent,
    bound_target: boundTarget,
    issues,
    vault_matches: vaultMatches,
    device_matches: deviceMatches,
    suggested_actions: suggestedActions,
    suggested_case_name: String(src.suggested_case_name || '').trim(),
    source,
  }
}

export function hasBlockingPreflight(res) {
  if (!res || typeof res !== 'object') return false
  return res.status === PREFLIGHT_STATUS_NEEDS_CLARIFICATION || res.blocking === true
}

/**
 * Pure-JS deterministic Pre-Flight evaluator matching Go's `EvaluateSwarmPreflight`
 * rules so tests and non-Wails previews behave identically to the native backend.
 */
export function evaluatePreflightFallback(req = {}, vaultItems = []) {
  const goal = String(req.goal || '').trim()
  const unbindStale = Boolean(req.unbind_stale_target)
  const rawPath = String(req.target_path || req.target_apk || '').trim()
  const packageId = String(req.package_id || '').trim()
  const effectiveUnbind = unbindStale && !rawPath && !packageId
  const fileName = effectiveUnbind ? '' : baseFileName(rawPath)
  const caseId = effectiveUnbind ? '' : String(req.case_id || '').trim()
  const caseName = effectiveUnbind ? '' : String(req.case_name || '').trim()
  const casePackageName = effectiveUnbind ? '' : String(req.case_package_name || '').trim()
  const boundPlatform = effectiveUnbind
    ? ''
    : inferPlatformFromFilePath(rawPath) || normalizePlatformCode(req.target_platform || '')

  const hasBoundFile = Boolean(!effectiveUnbind && rawPath)
  const hasBoundIdentity = Boolean(!effectiveUnbind && (rawPath || caseName || casePackageName || packageId))
  const existsOnDisk =
    effectiveUnbind
      ? false
      : req.bound_exists_on_disk !== undefined
        ? Boolean(req.bound_exists_on_disk)
        : hasBoundFile

  const quick = extractQuickTargetsFallback(goal)
  const targetTokens = expandTargetTokens(quick.extracted_targets)
  const boundHaystack = buildHaystackTokens([caseName, casePackageName, fileName, rawPath])

  const issues = []
  let wantsNewCase = false

  // 1. Bound file missing on disk
  if (hasBoundFile && !existsOnDisk) {
    issues.push({
      code: 'target_missing_on_disk',
      severity: 'error',
      title: 'Bound package file is missing on disk',
      detail: `File does not exist on disk: ${fileName || rawPath}`,
    })
  }

  // 2. Target brand / package mismatch
  const targetMatchesBound = hasTokenOverlap(targetTokens, boundHaystack)
  if (hasBoundIdentity && quick.extracted_targets.length > 0 && !targetMatchesBound) {
    wantsNewCase = true
    issues.push({
      code: 'target_mismatch',
      severity: 'error',
      title: 'Mission goal targets a different application than the bound package',
      detail: `Goal mentions ${quick.extracted_targets.join(', ')}, while the active target is ${fileName || caseName || casePackageName}.`,
    })
  }

  // 3. Acquire / download new package intent
  const alreadyBoundMatchingFile = Boolean(
    hasBoundFile && existsOnDisk && (quick.extracted_targets.length === 0 || targetMatchesBound),
  )
  if (quick.wants_download && (!alreadyBoundMatchingFile || quick.download_urls.length > 0)) {
    wantsNewCase = wantsNewCase || !targetMatchesBound
    issues.push({
      code: 'acquire_new_package',
      severity: 'error',
      title: 'Goal requests downloading or acquiring a new package',
      detail: 'Acquire the target package via URL download, local file picker, or ADB pull before static analysis.',
    })
  }

  // 4. Platform mismatch (explicit requested platform vs bound package file format)
  const fileInferredPlatform = inferPlatformFromFilePath(rawPath)
  if (
    quick.requested_platform &&
    fileInferredPlatform &&
    quick.requested_platform !== fileInferredPlatform
  ) {
    wantsNewCase = true
    issues.push({
      code: 'platform_mismatch',
      severity: 'error',
      title: 'Requested platform conflicts with the bound target package',
      detail: `Goal asks for ${quick.requested_platform}, while bound package ${fileName} is ${fileInferredPlatform}.`,
    })
  }

  // 5. Fuzzy Vault matching (on-disk packages only)
  const rankedVault = []
  if (Array.isArray(vaultItems) && vaultItems.length > 0 && targetTokens.size > 0) {
    for (const item of vaultItems) {
      if (!item || typeof item !== 'object') continue
      if (item.exists_on_disk === false) continue
      const itemPath = String(item.file_path || '').trim()
      const itemFile = String(item.file_name || baseFileName(itemPath)).trim()
      const itemPlat = normalizePlatformCode(item.platform || inferPlatformFromFilePath(itemPath))
      const hay = buildHaystackTokens([item.name, item.package_name, itemFile, itemPath])
      let score = 0
      for (const tok of targetTokens) {
        if (tok.length < 2) continue
        if (hay.tokens.has(tok)) score += 3
        else if (tok.length >= 3 && hay.combined.includes(tok)) score += 2
      }
      if (score <= 0) continue
      if (quick.requested_platform && itemPlat && itemPlat === quick.requested_platform) {
        score += 2
      }
      rankedVault.push({
        score,
        item: {
          id: String(item.id || '').trim(),
          name: String(item.name || itemFile || item.package_name || '').trim(),
          file_name: itemFile,
          file_path: itemPath,
          package_name: String(item.package_name || '').trim(),
          platform: itemPlat || 'android',
          version: String(item.version || '').trim(),
          file_size: nonNegInt(item.file_size),
          exists_on_disk: true,
        },
      })
    }
    rankedVault.sort((a, b) => b.score - a.score)
  }
  const vaultMatches = rankedVault.slice(0, 5).map((r) => r.item)

  const blocking = issues.some((it) => it.severity === 'error')
  const status = issues.length > 0 ? PREFLIGHT_STATUS_NEEDS_CLARIFICATION : PREFLIGHT_STATUS_READY

  const suggestedActions = []
  if (status === PREFLIGHT_STATUS_NEEDS_CLARIFICATION) {
    const hasVault = vaultMatches.length > 0
    if (hasVault) {
      suggestedActions.push({
        id: 'select_vault_match',
        label_key: 'preflight.actions.vaultUseBtn',
        recommended: true,
        package_id: vaultMatches[0].id,
        download_url: '',
        platform: vaultMatches[0].platform,
      })
    }
    suggestedActions.push({
      id: 'download_package',
      label_key: 'preflight.actions.downloadEnqueueBtn',
      recommended: !hasVault && quick.wants_download,
      package_id: '',
      download_url: quick.download_urls[0] || '',
      platform: quick.requested_platform || '',
    })
    suggestedActions.push({
      id: 'pick_local_file',
      label_key: 'preflight.actions.pickLocalBtn',
      recommended: !hasVault && !quick.wants_download,
      package_id: '',
      download_url: '',
      platform: quick.requested_platform || '',
    })
    if (!quick.requested_platform || quick.requested_platform === 'android') {
      suggestedActions.push({
        id: 'pull_device',
        label_key: 'preflight.actions.pullDeviceBtn',
        recommended: false,
        package_id: '',
        download_url: '',
        platform: 'android',
      })
    }
    suggestedActions.push({
      id: wantsNewCase ? 'fresh_case_research' : 'unbind_and_continue',
      label_key: 'preflight.actions.researchBtn',
      recommended: false,
      package_id: '',
      download_url: '',
      platform: quick.requested_platform || '',
    })
    if (hasBoundFile && existsOnDisk) {
      suggestedActions.push({
        id: 'continue_bound',
        label_key: 'preflight.actions.continueBoundBtn',
        recommended: false,
        package_id: packageId,
        download_url: '',
        platform: boundPlatform,
      })
    }
  }

  const effectiveTargetPath = effectiveUnbind ? '' : rawPath
  const fallbackPlat = effectiveUnbind ? '' : String(req.target_platform || '').trim()
  const detectedPlatform = detectPlatformFromIntent(goal, effectiveTargetPath, fallbackPlat)
  const fallbackTopRec =
    recommendWorkflowsFallback(BUILTIN_WORKFLOW_PRESETS, {
      intent_kind: quick.kind,
      platform: detectedPlatform,
      target_path: effectiveTargetPath,
      goal,
    })[0] || null

  return normalizePreflightResult(
    {
      status,
      blocking,
      summary: issues[0]?.title || '',
      intent: {
        kind: quick.kind,
        wants_download: quick.wants_download,
        wants_new_case: wantsNewCase,
        requested_platform: quick.requested_platform,
        detected_platform: detectedPlatform,
        recommended_workflow_id: fallbackTopRec?.workflow_id || '',
        recommended_workflow_name: fallbackTopRec?.workflow_name || '',
        extracted_targets: quick.extracted_targets,
        download_urls: quick.download_urls,
      },
      bound_target: {
        case_id: caseId,
        case_name: caseName,
        case_package_name: casePackageName,
        package_id: packageId,
        file_path: rawPath,
        file_name: fileName,
        platform: boundPlatform,
        exists_on_disk: existsOnDisk,
        file_size: nonNegInt(req.file_size),
      },
      issues,
      vault_matches: vaultMatches,
      device_matches: Array.isArray(req.device_matches) ? req.device_matches : [],
      suggested_actions: suggestedActions,
      suggested_case_name: quick.suggested_case_name,
    },
    'fallback',
  )
}

/**
 * Execute Pre-Flight Intent Recognition & Target Alignment check via Wails RPC
 * `PreflightSwarmLaunch(req)` when available, falling back cleanly to the pure-JS
 * heuristic evaluator in browser previews or unit tests.
 */
export async function runLaunchPreflight(req = {}, opts = {}) {
  const api = appApi(opts?.apiOverride || null)
  const payload = {
    goal: String(req.goal || '').trim(),
    target_apk: String(req.target_apk || '').trim(),
    target_path: String(req.target_path || '').trim(),
    package_id: String(req.package_id || '').trim(),
    target_platform: String(req.target_platform || '').trim(),
    case_id: String(req.case_id || '').trim(),
    case_name: String(req.case_name || '').trim(),
    case_package_name: String(req.case_package_name || '').trim(),
    execution_mode: String(req.execution_mode || '').trim(),
    context_image_count: nonNegInt(req.context_image_count),
    unbind_stale_target: Boolean(req.unbind_stale_target),
  }

  if (typeof api?.PreflightSwarmLaunch === 'function') {
    try {
      const raw = await api.PreflightSwarmLaunch(payload)
      if (raw && typeof raw === 'object') {
        return normalizePreflightResult(raw, 'rpc')
      }
    } catch (_) {
      // Fall through cleanly to local heuristic evaluator
    }
  }

  return evaluatePreflightFallback(req, opts?.vaultItems || [])
}

/**
 * Pure helper translating a chosen Pre-Flight modal resolution action into an
 * explicit launch/navigation patch (`package_id`, `target_apk`, `target_path`,
 * `target_platform`, `unbind_stale_target`, `create_fresh_case`, `fresh_case_name`).
 */
export function buildPreflightResolutionPatch(action, res = null, opts = {}) {
  const actionObj = typeof action === 'string' ? { id: action } : action && typeof action === 'object' ? action : {}
  const actionId = String(actionObj.id || '').trim()
  const normRes = res ? normalizePreflightResult(res, res.source || 'rpc') : normalizePreflightResult(null, 'fallback')
  const bound = normRes.bound_target
  const intent = normRes.intent

  const requestedCreateFresh =
    opts.createFreshCase !== undefined ? Boolean(opts.createFreshCase) : Boolean(intent.wants_new_case)
  const rawFreshName = String(
    opts.freshCaseName !== undefined ? opts.freshCaseName : normRes.suggested_case_name || '',
  ).trim()

  const base = {
    action_id: actionId,
    should_launch: false,
    blocked_missing_disk: false,
    navigate_to: '',
    open_download_manager: false,
    download_url: '',
    download_platform: '',
    package_id: '',
    target_apk: '',
    target_path: '',
    package_name: '',
    target_so: '',
    target_platform: '',
    device_serial: '',
    unbind_stale_target: false,
    create_fresh_case: false,
    fresh_case_name: '',
    selected_vault_item: null,
  }

  if (actionId === 'pull_device_match') {
    const pkg =
      (opts.pulledPackage && typeof opts.pulledPackage === 'object' ? opts.pulledPackage : null) ||
      (opts.vaultItem && typeof opts.vaultItem === 'object' ? opts.vaultItem : null)
    const pkgId = String(opts.packageId || pkg?.id || actionObj.package_id || '').trim()
    const filePath = String(opts.targetPath || opts.filePath || pkg?.file_path || '').trim()
    const pkgName = String(opts.packageName || pkg?.package_name || actionObj.package_name || '').trim()
    const deviceSerial = String(opts.deviceSerial || actionObj.device_serial || '').trim()
    if (!pkgId && !filePath) return base
    const platform =
      normalizePlatformCode(
        opts.platform ||
          pkg?.platform ||
          inferPlatformFromFilePath(filePath) ||
          actionObj.platform ||
          intent.requested_platform,
      ) || 'android'
    const isAndroid = isAndroidFilePath(filePath, platform)
    return {
      ...base,
      should_launch: true,
      package_id: pkgId,
      target_path: filePath,
      target_apk: isAndroid ? filePath : '',
      package_name: pkgName,
      target_platform: platform,
      device_serial: deviceSerial,
      unbind_stale_target: false,
      create_fresh_case: requestedCreateFresh,
      fresh_case_name: requestedCreateFresh
        ? rawFreshName || slugifyCaseName(pkg?.name || pkgName || baseFileName(filePath))
        : '',
      selected_vault_item: pkg || null,
    }
  }

  if (actionId === 'download_completed_pkg') {
    const task =
      (opts.downloadTask && typeof opts.downloadTask === 'object' ? opts.downloadTask : null) ||
      (opts.task && typeof opts.task === 'object' ? opts.task : null)
    const pkg = opts.vaultItem && typeof opts.vaultItem === 'object' ? opts.vaultItem : null
    const pkgId = String(opts.packageId || task?.package_id || pkg?.id || actionObj.package_id || '').trim()
    const filePath = String(opts.targetPath || opts.filePath || task?.file_path || pkg?.file_path || '').trim()
    const pkgName = String(opts.packageName || pkg?.package_name || '').trim()
    if (!pkgId && !filePath) return base
    const platform =
      normalizePlatformCode(
        opts.platform ||
          task?.platform ||
          pkg?.platform ||
          inferPlatformFromFilePath(filePath || task?.filename || '') ||
          actionObj.platform ||
          intent.requested_platform,
      ) || 'android'
    const isAndroid = isAndroidFilePath(filePath, platform)
    const labelHint = pkg?.name || task?.filename || baseFileName(filePath)
    return {
      ...base,
      should_launch: true,
      package_id: pkgId,
      target_path: filePath,
      target_apk: isAndroid ? filePath : '',
      package_name: pkgName,
      target_platform: platform,
      unbind_stale_target: false,
      create_fresh_case: requestedCreateFresh,
      fresh_case_name: requestedCreateFresh ? rawFreshName || slugifyCaseName(labelHint) : '',
      selected_vault_item:
        pkg ||
        (task
          ? {
              id: pkgId,
              name: labelHint,
              file_name: task.filename || baseFileName(filePath),
              file_path: filePath,
              platform,
            }
          : null),
    }
  }

  if (actionId === 'select_vault_match') {
    const pkgId = String(opts.packageId || opts.vaultItem?.id || actionObj.package_id || '').trim()
    const match =
      (opts.vaultItem && typeof opts.vaultItem === 'object' ? opts.vaultItem : null) ||
      normRes.vault_matches.find((v) => v.id === pkgId) ||
      normRes.vault_matches[0] ||
      null
    if (!match) return base
    const filePath = String(match.file_path || '').trim()
    const platform =
      normalizePlatformCode(match.platform || inferPlatformFromFilePath(filePath) || intent.requested_platform) ||
      'android'
    const isAndroid = isAndroidFilePath(filePath, platform)
    return {
      ...base,
      should_launch: true,
      package_id: String(match.id || '').trim(),
      target_path: filePath,
      target_apk: isAndroid ? filePath : '',
      package_name: String(match.package_name || '').trim(),
      target_platform: platform,
      unbind_stale_target: true,
      create_fresh_case: requestedCreateFresh,
      fresh_case_name: requestedCreateFresh ? rawFreshName || slugifyCaseName(match.name || match.package_name) : '',
      selected_vault_item: match,
    }
  }

  if (actionId === 'pick_local_file') {
    const filePath = String(opts.filePath || '').trim()
    if (!filePath) return base
    const platform =
      normalizePlatformCode(opts.platform || inferPlatformFromFilePath(filePath) || intent.requested_platform) ||
      'android'
    const isAndroid = isAndroidFilePath(filePath, platform)
    return {
      ...base,
      should_launch: true,
      target_path: filePath,
      target_apk: isAndroid ? filePath : '',
      target_platform: platform,
      unbind_stale_target: true,
      create_fresh_case: requestedCreateFresh,
      fresh_case_name: requestedCreateFresh ? rawFreshName || slugifyCaseName(baseFileName(filePath)) : '',
    }
  }

  if (actionId === 'download_package') {
    const downloadUrl = String(
      opts.downloadUrl !== undefined ? opts.downloadUrl : actionObj.download_url || intent.download_urls[0] || '',
    ).trim()
    const dlPlatform =
      normalizePlatformCode(opts.platform || actionObj.platform || intent.requested_platform) || 'auto'
    return {
      ...base,
      should_launch: false,
      open_download_manager: true,
      download_url: downloadUrl,
      download_platform: dlPlatform,
      unbind_stale_target: true,
      create_fresh_case: requestedCreateFresh,
      fresh_case_name: requestedCreateFresh ? rawFreshName : '',
    }
  }

  if (actionId === 'pull_device') {
    return {
      ...base,
      should_launch: false,
      navigate_to: 'packages',
      create_fresh_case: requestedCreateFresh,
      fresh_case_name: requestedCreateFresh ? rawFreshName : '',
    }
  }

  if (actionId === 'fresh_case_research' || actionId === 'unbind_and_continue') {
    const makeFresh =
      opts.createFreshCase !== undefined
        ? Boolean(opts.createFreshCase)
        : actionId === 'fresh_case_research'
          ? true
          : Boolean(intent.wants_new_case)
    return {
      ...base,
      should_launch: true,
      target_platform: normalizePlatformCode(opts.platform || intent.requested_platform || ''),
      unbind_stale_target: true,
      create_fresh_case: makeFresh,
      fresh_case_name: makeFresh ? rawFreshName : '',
    }
  }

  if (actionId === 'continue_bound') {
    const hasBoundFile = Boolean(bound.file_path || bound.file_name)
    if (hasBoundFile && bound.exists_on_disk === false) {
      return {
        ...base,
        should_launch: false,
        blocked_missing_disk: true,
      }
    }
    const platform = bound.platform || inferPlatformFromFilePath(bound.file_path) || ''
    const isAndroid = isAndroidFilePath(bound.file_path, platform)
    return {
      ...base,
      should_launch: true,
      package_id: bound.package_id,
      target_path: bound.file_path,
      target_apk: isAndroid ? bound.file_path : '',
      package_name: bound.case_package_name,
      target_platform: platform,
      unbind_stale_target: false,
      create_fresh_case: false,
      fresh_case_name: '',
    }
  }

  return base
}

export function resolveInitialPreflightWorkflowId({
  workflowsList = [],
  selectedWorkflowId = '',
  workflowUserSelected = false,
  manualOverridePlatform = '',
  detectedPlatform = '',
  intentRecommendedId = '',
  topForDetectedPlatform = '',
  recommendedWorkflowId = '',
} = {}) {
  const list = Array.isArray(workflowsList) ? workflowsList : []
  const hasWorkflow = (id) => Boolean(id && list.some((w) => w?.id === id))
  const cleanSelected = String(selectedWorkflowId || '').trim()
  const validSelected = hasWorkflow(cleanSelected) ? cleanSelected : ''
  const normManualPlat = String(manualOverridePlatform || '').trim().toLowerCase()
  const normDetectedPlat = String(detectedPlatform || '').trim().toLowerCase()
  const cleanIntentRec = String(intentRecommendedId || '').trim()
  const validIntentRecId = hasWorkflow(cleanIntentRec) ? cleanIntentRec : ''
  const cleanTopForPlat = String(topForDetectedPlatform || '').trim()
  const cleanRecId = String(recommendedWorkflowId || '').trim()

  const preserveManualOverride = Boolean(
    workflowUserSelected &&
      validSelected &&
      (!normDetectedPlat || !normManualPlat || normManualPlat === normDetectedPlat),
  )

  return String(
    (preserveManualOverride ? validSelected : '') ||
      validIntentRecId ||
      cleanTopForPlat ||
      cleanSelected ||
      cleanRecId ||
      list[0]?.id ||
      '',
  ).trim()
}

/**
 * Derive a compact UI health badge for the Master Console / War-Room target APK chip.
 * Returns null when healthy or no target is bound.
 */
export function deriveTargetChipHealth(preflightRes = null) {
  if (!preflightRes || typeof preflightRes !== 'object') return null
  const issues = Array.isArray(preflightRes.issues) ? preflightRes.issues : []
  const missingIssue = issues.find((it) => it?.code === 'target_missing_on_disk')
  if (missingIssue || (preflightRes.bound_target?.file_path && preflightRes.bound_target?.exists_on_disk === false)) {
    return {
      status: 'missing',
      tone: 'danger',
      icon: 'x-circle',
      title: missingIssue?.title || '',
      detail: missingIssue?.detail || '',
    }
  }
  const mismatchIssue = issues.find((it) => it?.code === 'target_mismatch')
  if (mismatchIssue) {
    return {
      status: 'mismatch',
      tone: 'warning',
      icon: 'alert-triangle',
      title: mismatchIssue.title || '',
      detail: mismatchIssue.detail || '',
    }
  }
  const platformIssue = issues.find((it) => it?.code === 'platform_mismatch')
  if (platformIssue) {
    return {
      status: 'platform_mismatch',
      tone: 'warning',
      icon: 'alert-triangle',
      title: platformIssue.title || '',
      detail: platformIssue.detail || '',
    }
  }
  return null
}
