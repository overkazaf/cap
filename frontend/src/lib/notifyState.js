import { writable, derived, get } from 'svelte/store'

export const NOTIFY_EVENTS = [
  'swarm_complete',
  'swarm_milestone',
  'swarm_error',
  'copilot_complete',
  'deeptrace_complete',
  'gateway_publish',
  'frida_alert',
  'capture_doctor',
]

export const NOTIFY_COMPLETION_EVENTS = [
  'swarm_complete',
  'copilot_complete',
  'deeptrace_complete',
  'gateway_publish',
  'capture_doctor',
]

export const NOTIFY_ALERT_EVENTS = [
  'swarm_error',
  'frida_alert',
  'capture_doctor',
]

export const FALLBACK_NOTIFY_PRESETS = [
  {
    provider: 'feishu',
    name: 'Feishu / Lark',
    name_zh: '飞书 / Lark 机器人',
    icon: 'send',
    webhook_example: 'https://open.feishu.cn/open-apis/bot/v2/hook/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx',
    needs_webhook_url: true,
    needs_secret: false,
    optional_secret: true,
    needs_chat_id: false,
    supports_headers: false,
    default_events: [...NOTIFY_EVENTS],
  },
  {
    provider: 'dingtalk',
    name: 'DingTalk',
    name_zh: '钉钉群机器人',
    icon: 'zap',
    webhook_example: 'https://oapi.dingtalk.com/robot/send?access_token=xxxxxxxxxxxxxxxx',
    needs_webhook_url: true,
    needs_secret: false,
    optional_secret: true,
    needs_chat_id: false,
    supports_headers: false,
    default_events: [...NOTIFY_EVENTS],
  },
  {
    provider: 'wecom',
    name: 'WeCom',
    name_zh: '企业微信群机器人',
    icon: 'radio',
    webhook_example: 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx',
    needs_webhook_url: true,
    needs_secret: false,
    optional_secret: false,
    needs_chat_id: false,
    supports_headers: false,
    default_events: [...NOTIFY_EVENTS],
  },
  {
    provider: 'telegram',
    name: 'Telegram Bot',
    name_zh: 'Telegram 机器人',
    icon: 'send',
    webhook_example: 'https://api.telegram.org',
    needs_webhook_url: false,
    needs_secret: true,
    optional_secret: false,
    needs_chat_id: true,
    supports_headers: false,
    default_events: [...NOTIFY_EVENTS],
  },
  {
    provider: 'discord',
    name: 'Discord Webhook',
    name_zh: 'Discord Webhook',
    icon: 'sparkles',
    webhook_example: 'https://discord.com/api/webhooks/1234567890/xxxxxxxxxxxxxxxx',
    needs_webhook_url: true,
    needs_secret: false,
    optional_secret: false,
    needs_chat_id: false,
    supports_headers: false,
    default_events: [...NOTIFY_EVENTS],
  },
  {
    provider: 'slack',
    name: 'Slack Webhook',
    name_zh: 'Slack Incoming Webhook',
    icon: 'layers',
    webhook_example: 'https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXX',
    needs_webhook_url: true,
    needs_secret: false,
    optional_secret: false,
    needs_chat_id: false,
    supports_headers: false,
    default_events: [...NOTIFY_EVENTS],
  },
  {
    provider: 'webhook',
    name: 'Custom Webhook',
    name_zh: '自定义 Webhook',
    icon: 'link',
    webhook_example: 'https://hooks.example.com/cap-notify',
    needs_webhook_url: true,
    needs_secret: false,
    optional_secret: true,
    needs_chat_id: false,
    supports_headers: true,
    default_events: [...NOTIFY_EVENTS],
  },
  {
    provider: 'desktop',
    name: 'OS Desktop',
    name_zh: '系统桌面通知',
    icon: 'smartphone',
    webhook_example: '',
    needs_webhook_url: false,
    needs_secret: false,
    optional_secret: false,
    needs_chat_id: false,
    supports_headers: false,
    default_events: NOTIFY_EVENTS.filter((ev) => ev !== 'swarm_milestone'),
  },
]

export const DEFAULT_NOTIFY_CONFIG = {
  enabled: true,
  desktop_enabled: false,
  mask_local_paths: true,
  sync_swarm_milestones: true,
  bots: [],
}

function appApi() {
  return window?.go?.wailsgui?.App
}

export function normalizeNotifyConfig(raw) {
  if (!raw || typeof raw !== 'object') {
    return { ...DEFAULT_NOTIFY_CONFIG, bots: [] }
  }
  return {
    enabled: typeof raw.enabled === 'boolean' ? raw.enabled : true,
    desktop_enabled: Boolean(raw.desktop_enabled),
    mask_local_paths: typeof raw.mask_local_paths === 'boolean' ? raw.mask_local_paths : true,
    sync_swarm_milestones: typeof raw.sync_swarm_milestones === 'boolean' ? raw.sync_swarm_milestones : true,
    bots: Array.isArray(raw.bots) ? raw.bots : [],
  }
}

export const notifyConfig = writable({ ...DEFAULT_NOTIFY_CONFIG, bots: [] })
export const notifyPresets = writable([...FALLBACK_NOTIFY_PRESETS])
export const notifyHistory = writable([])
export const notifyLoading = writable(false)
export const notifySettingsFocusRequest = writable(0)

export const notifyEnabledBotCount = derived(notifyConfig, ($cfg) => {
  if (!$cfg || !Array.isArray($cfg.bots)) return 0
  return $cfg.bots.filter((b) => b && b.enabled).length
})

export async function refreshNotifyConfig() {
  const api = appApi()
  if (!api?.GetNotifyConfig) {
    return get(notifyConfig)
  }
  const raw = await api.GetNotifyConfig()
  const normalized = normalizeNotifyConfig(raw)
  notifyConfig.set(normalized)
  return normalized
}

export async function refreshNotifyPresets() {
  const api = appApi()
  if (!api?.ListNotifyPresets) {
    return get(notifyPresets)
  }
  try {
    const list = await api.ListNotifyPresets()
    if (Array.isArray(list) && list.length > 0) {
      notifyPresets.set(list)
      return list
    }
  } catch (_) {}
  return get(notifyPresets)
}

export async function refreshNotifyHistory(limit = 50) {
  const api = appApi()
  if (!api?.ListNotifyHistory) {
    return get(notifyHistory)
  }
  const list = await api.ListNotifyHistory(limit)
  const normalized = Array.isArray(list) ? list : []
  notifyHistory.set(normalized)
  return normalized
}

export async function loadNotifyAll(historyLimit = 50) {
  notifyLoading.set(true)
  try {
    await Promise.all([
      refreshNotifyConfig().catch(() => null),
      refreshNotifyPresets().catch(() => null),
      refreshNotifyHistory(historyLimit).catch(() => null),
    ])
  } finally {
    notifyLoading.set(false)
  }
}

export async function updateNotifySettings(patch) {
  const api = appApi()
  if (!api?.UpdateNotifySettings) {
    const merged = normalizeNotifyConfig({ ...get(notifyConfig), ...patch })
    notifyConfig.set(merged)
    return merged
  }
  const updated = await api.UpdateNotifySettings(patch)
  const normalized = normalizeNotifyConfig(updated)
  notifyConfig.set(normalized)
  return normalized
}

export async function saveNotifyBot(input) {
  const api = appApi()
  if (!api?.SaveNotifyBot) {
    throw new Error('Notification backend unavailable')
  }
  const saved = await api.SaveNotifyBot(input)
  await refreshNotifyConfig().catch(() => null)
  return saved
}

export async function deleteNotifyBot(id) {
  const api = appApi()
  if (!api?.DeleteNotifyBot) {
    throw new Error('Notification backend unavailable')
  }
  await api.DeleteNotifyBot(id)
  await refreshNotifyConfig().catch(() => null)
}

export async function testNotifyBot(id) {
  const api = appApi()
  if (!api?.TestNotifyBot) {
    throw new Error('Notification backend unavailable')
  }
  const rec = await api.TestNotifyBot(id)
  await refreshNotifyHistory().catch(() => null)
  return rec
}

export async function clearNotifyHistory() {
  const api = appApi()
  if (api?.ClearNotifyHistory) {
    await api.ClearNotifyHistory()
  }
  notifyHistory.set([])
}

export function prependDeliveryRecord(rec) {
  if (!rec || typeof rec !== 'object') return
  notifyHistory.update((list) => {
    const filtered = list.filter((item) => item && item.id !== rec.id)
    return [rec, ...filtered].slice(0, 100)
  })
}
