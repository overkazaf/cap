import { registerMessages } from '../i18n.js'

registerMessages('privacy', {
  en: {
    topbar: {
      badgeOn: 'Privacy',
      tooltipOff: 'Screen-Recording Path Masking: OFF (Click to mask local directories)',
      tooltipOn: 'Screen-Recording Path Masking: ON ({style}) — Click to disable',
      ariaToggle: 'Toggle screen-recording local path masking',
    },
    palette: {
      toggle: 'Toggle Screen-Recording Path Masking',
      switchStyle: 'Privacy Mask Style: {style}',
      badgeOn: 'ON · {style}',
      badgeOff: 'OFF',
    },
    styles: {
      redact: {
        label: 'Character Redact',
        short: 'Redact',
        desc: 'Replace local folder names with •••• while keeping filenames & [workspace] subdirs readable.',
      },
      blur: {
        label: 'Gaussian Blur',
        short: 'Blur',
        desc: 'Visually blur local path pills on screen and redact tooltips & logs so hovering never leaks.',
      },
      strict: {
        label: 'Strict Full Mask',
        short: 'Strict',
        desc: 'Replace all directories with [LOCAL DIR] and mask filename stems, keeping only extensions.',
      },
    },
    settings: {
      cardTitle: 'Screen-Recording Privacy & Path Masking',
      cardDesc: 'Hide local directory and folder names across workspaces, terminal, AI Copilot, Swarm logs, and toasts while recording your screen.',
      statusOn: 'Masking On',
      statusOff: 'Off',
      enableTitle: 'Mask Local Directory Paths',
      enableDesc: 'Real execution, file opening, and terminal commands stay unaffected — only on-screen display and tooltips are masked.',
      styleTitle: 'Masking Style',
      styleDesc: 'Choose how local directories and file paths are rendered when privacy mode is active.',
      extraTermsTitle: 'Extra Sensitive Keywords / Folder Names',
      extraTermsDesc: 'Optional comma or newline-separated custom names (company, client, project folder) to always redact as ••••.',
      extraTermsPlaceholder: 'e.g. secret-client, acme-corp, internal-app',
      extraTermsHint: 'Minimum 2 characters per term; matched case-insensitively across paths, logs, and Copilot replies.',
      previewTitle: 'Live Preview',
      previewDirLabel: 'Sample Directory',
      previewFileLabel: 'Sample File',
      previewModeOffHint: 'Enable masking above to preview redaction or blur.',
    },
    toast: {
      enabled: 'Screen-recording path masking enabled ({style})',
      disabled: 'Screen-recording path masking disabled',
      styleUpdated: 'Privacy masking style switched to {style}',
      extraTermsSaved: 'Sensitive keywords saved',
    },
  },
  'zh-CN': {
    topbar: {
      badgeOn: '打码中',
      tooltipOff: '录屏路径打码：已关闭（点击开启本地目录打码）',
      tooltipOn: '录屏路径打码：已开启（{style}）— 点击关闭',
      ariaToggle: '切换录屏本地路径打码',
    },
    palette: {
      toggle: '切换录屏路径打码',
      switchStyle: '录屏打码样式：{style}',
      badgeOn: '已开启 · {style}',
      badgeOff: '已关闭',
    },
    styles: {
      redact: {
        label: '字符脱敏',
        short: '脱敏',
        desc: '将本地目录与文件夹名替换为 ••••，保留文件名与 [workspace] 标准子目录便于操作。',
      },
      blur: {
        label: '高斯模糊打码',
        short: '模糊',
        desc: '对界面路径施加高斯模糊（悬停不解密），同时对 Tooltip 与日志文本自动字符脱敏。',
      },
      strict: {
        label: '严格全打码',
        short: '严格',
        desc: '所有目录统一显示为 [LOCAL DIR]，文件路径隐藏全部目录及文件名主体，仅保留后缀。',
      },
    },
    settings: {
      cardTitle: '录屏隐私与路径打码',
      cardDesc: '录屏演示时自动隐藏工作区、终端、AI 随行助手、蜂群日志与全局提示中的本地目录与文件夹名称。',
      statusOn: '打码中',
      statusOff: '未开启',
      enableTitle: '开启本地目录路径打码',
      enableDesc: '仅对屏幕展示与悬停提示脱敏，不影响终端执行、文件打开与真实工作区读写。',
      styleTitle: '打码样式',
      styleDesc: '选择录屏隐私模式开启时，本地目录与文件路径的脱敏呈现方式。',
      extraTermsTitle: '自定义敏感关键词 / 目录名',
      extraTermsDesc: '可选，使用逗号或换行分隔需要额外打码的公司名、客户代号或自定义文件夹名，统一替换为 ••••。',
      extraTermsPlaceholder: '例如：secret-client, acme-corp, internal-app',
      extraTermsHint: '每个关键词至少 2 个字符，不区分大小写，应用于路径、终端输出与 AI 回复。',
      previewTitle: '实时预览',
      previewDirLabel: '示例目录',
      previewFileLabel: '示例文件',
      previewModeOffHint: '开启上方打码开关即可实时预览脱敏或模糊效果。',
    },
    toast: {
      enabled: '已开启录屏路径打码（{style}）',
      disabled: '已关闭录屏路径打码',
      styleUpdated: '录屏打码样式已切换为：{style}',
      extraTermsSaved: '敏感关键词已保存',
    },
  },
})
