import { registerMessages } from '../i18n.js'

registerMessages('marketplace', {
  en: {
    badge: {
      preview: 'Preview · Coming Soon',
      comingSoon: 'Coming Soon',
      anonymized: 'Strictly Anonymized',
      verified: 'Verified Workflow',
    },
    header: {
      title: 'Expert Case Marketplace',
      subtitle:
        'Preview strictly anonymized end-to-end reverse engineering case studies and upcoming 1-on-1 paid expert consultations. No active billing is enabled yet.',
      publishCta: 'Publish My Case & Consult (Coming Soon)',
      publishCtaTooltip: 'Expert onboarding and case publishing are coming soon. Join Discord for early access.',
      statsCases: '{count} Showcase Cases',
      statsPlatforms: '4 Platforms Covered',
      statsCompliance: '100% Desensitized',
    },
    waitlist: {
      badge: 'Community Waitlist',
      title: 'Join the Official CAP Discord for Expert Beta & Early Access',
      desc: 'Discuss complex mobile/web protocol challenges, propose case categories, or apply as a verified reverse-engineering specialist before the marketplace launches.',
      discordCta: 'Join Discord Community',
      copyInvite: 'Copy Invite',
      copiedInvite: 'Discord invite link copied',
      copyFailed: 'Failed to copy invite link',
    },
    filters: {
      platformLabel: 'Platform',
      domainLabel: 'Domain',
      searchPlaceholder: 'Search anonymized cases, OLLVM, VMP, Cronet, expert handle…',
      clearSearch: 'Clear search',
      resetAll: 'Reset Filters',
      showingCount: 'Showing {shown} of {total} anonymized cases',
      platforms: {
        all: 'All',
        android: 'Android',
        web: 'Web',
        ios: 'iOS',
        miniprogram: 'Mini-Program',
      },
      domains: {
        all: 'All Domains',
        media: 'Video & Audio',
        commerce: 'E-Commerce',
        social: 'Social Community',
        mobility: 'Local & Mobility',
        ticketing: 'Ticketing & Risk',
      },
    },
    card: {
      difficultyPrefix: 'Tier',
      highlightsLabel: 'Technical Challenges',
      deliverablesLabel: 'Verified Deliverables',
      expertLabel: 'Specialist',
      slaLabel: 'Response SLA',
      tierLabel: 'Consultation Tier',
      toggleBrief: 'Workflow Preview',
      hideBrief: 'Hide Preview',
      briefTitle: 'Anonymized 4-Stage Restoration Outline',
      bookCta: 'Book Expert Consultation (Coming Soon)',
      bookCtaTooltip: 'Paid expert consultation booking is currently disabled during preview.',
      deliverables: {
        captureChain: 'Captured Call Chain',
        localScript: 'Local Restored Signer',
        gatewayVerified: 'Gateway Verified',
        auditReport: '4D Audit Report',
      },
    },
    empty: {
      title: 'No matching anonymized cases',
      desc: 'Try clearing the search query or switching platform and domain filters.',
    },
    footer: {
      noticeTitle: 'Anonymization & Preview Notice',
      noticeBody:
        'All showcased entries are strictly desensitized architectural previews with zero raw brand names or proprietary binaries. Booking, escrow, and publishing flows are intentionally disabled until public launch.',
    },
    cases: {
      shortVideo: {
        title: 'Leading Short-Video App (Tier-1)',
        summary:
          'Full protocol chain restoration for high-frequency feed & interaction endpoints protected by native OLLVM obfuscation, Cronet TLS pinning, and multi-header signature coupling.',
        highlights: {
          h1: 'OLLVM + Unidbg Signature Restoration',
          h2: 'Cronet Mutual TLS + Protobuf',
          h3: 'Device Context & Risk Header Parity',
        },
        sla: '< 4h',
        tier: 'Tier-S+ · 1v1 Deep-Dive (TBD)',
        brief: {
          s1: 'Capture: Bypass custom Cronet certificate verification and record structured Protobuf feed flows.',
          s2: 'Reverse: Trace native JNI entry points and isolate OLLVM-flattened digest routines.',
          s3: 'Emulate: Package deterministic ARM64 Unidbg harness with clean virtualized environment.',
          s4: 'Publish: Expose local HTTP gateway signer route and validate 4D parity checks.',
        },
      },
      musicStream: {
        title: 'Tier-1 Music Streaming App (Major Audio)',
        summary:
          'End-to-end restoration of versioned audio playback licensing and catalog search APIs featuring rotating salted HMAC signatures and AES-GCM payload encryption.',
        highlights: {
          h1: 'Audio Playback V5 Chain & Signing',
          h2: 'Rotating-Salt HMAC + AES-GCM',
          h3: 'Lossless Stream Auth Header Replay',
        },
        sla: '< 6h',
        tier: 'Tier-S · Guided Walkthrough (TBD)',
        brief: {
          s1: 'Capture: Isolate V5 playback handshake, CDN token lease, and key-exchange frames.',
          s2: 'Reverse: Locate Java/Native crypto bridge and recover dynamic salt derivation table.',
          s3: 'Emulate: Export standalone Python/Node signer reproducing deterministic V5 headers.',
          s4: 'Publish: Register gateway route with automated token refresh and latency benchmark.',
        },
      },
      ecommerce: {
        title: 'Leading E-Commerce Platform (Tier-1 Retail)',
        summary:
          'Browser-side JavaScript virtual machine (JS-VMP) deobfuscation and risk-token restoration for catalog search, pricing telemetry, and anti-bot challenge flows.',
        highlights: {
          h1: 'JS-VMP + AST Deobfuscation',
          h2: 'Browser Fingerprint Env Patching',
          h3: 'Headless Local Risk-Token Signer',
        },
        sla: '< 4h',
        tier: 'Tier-S+ · 1v1 Deep-Dive (TBD)',
        brief: {
          s1: 'Capture: Correlate XHR/Fetch waterfalls with anti-bot cookie and signed query params.',
          s2: 'Reverse: Apply AST constant folding and opcode tracing across the JS-VMP dispatcher.',
          s3: 'Emulate: Run isolated Node VM sandbox with minimal DOM/Canvas fingerprint shims.',
          s4: 'Publish: Bind reusable signer pool to CAP Publish Gateway with parity verification.',
        },
      },
      socialCommunity: {
        title: 'Mainstream Lifestyle & Discovery Community',
        summary:
          'iOS Mach-O ARM64 static and dynamic analysis of hybrid Objective-C/Swift signing libraries, custom pinning checks, and nested Protobuf feed serialization.',
        highlights: {
          h1: 'iOS ARM64 Mach-O Control-Flow Analysis',
          h2: 'ObjC/Swift Hybrid Signer Recovery',
          h3: 'TLS Pinning Bypass & Protobuf Schema',
        },
        sla: '< 8h',
        tier: 'Tier-S · Architecture Review (TBD)',
        brief: {
          s1: 'Capture: Establish non-intrusive iOS TLS inspection and map GraphQL/Protobuf endpoints.',
          s2: 'Reverse: Symbolicate Mach-O signing helpers and hook ObjC message dispatch via Frida.',
          s3: 'Emulate: Re-implement pure signing pipeline locally without requiring an attached handset.',
          s4: 'Publish: Verify request/response parity and export a complete 4D audit dossier.',
        },
      },
      localMobility: {
        title: 'Tier-1 Local Services & Mobility Platform',
        summary:
          'Native white-box cryptographic analysis and Cronet mutual-TLS session restoration for geo-fenced search, dispatch estimation, and high-trust API endpoints.',
        highlights: {
          h1: 'Cronet Mutual TLS + Protobuf',
          h2: 'Native SO White-Box & JNI Tracing',
          h3: 'Geo-Param Local Gateway Signing',
        },
        sla: '< 6h',
        tier: 'Tier-S · Guided Walkthrough (TBD)',
        brief: {
          s1: 'Capture: Decode multiplexed Cronet streams and extract signed coordinate headers.',
          s2: 'Reverse: Trace JNI bridge arguments and isolate white-box lookup tables in native SO.',
          s3: 'Emulate: Wrap native signing call inside lightweight Unidbg worker with thread pooling.',
          s4: 'Publish: Expose unified REST endpoint on CAP Gateway with health & drift alerts.',
        },
      },
      crossBorderLive: {
        title: 'Cross-Border Live Streaming & RTC App',
        summary:
          'Real-time binary WebSocket bullet-chat protocol decoding, custom QUIC handshake analysis, and room-join token restoration for global live-streaming workloads.',
        highlights: {
          h1: 'Binary WebSocket & Frame Decoding',
          h2: 'Custom QUIC / Encrypted Handshake',
          h3: 'Live Room Auth Token Local Signer',
        },
        sla: '< 6h',
        tier: 'Tier-S+ · 1v1 Deep-Dive (TBD)',
        brief: {
          s1: 'Capture: Capture upgrade negotiation and binary WebSocket heartbeat/danmaku frames.',
          s2: 'Reverse: Dissect custom framing codec, zlib/zstd compression flags, and session keys.',
          s3: 'Emulate: Build deterministic local token generator and frame codec script.',
          s4: 'Publish: Validate end-to-end room handshake parity and archive 4D report.',
        },
      },
      ticketingMini: {
        title: 'Tier-1 Ticketing Mini-Program & H5 Risk Engine',
        summary:
          'Mini-program package unpacking, WXS/H5 obfuscated signature recovery, and anti-replay timestamp token restoration for event inventory and queue APIs.',
        highlights: {
          h1: 'Mini-Program Package & WXS Tracing',
          h2: 'H5 Obfuscated Sign & Anti-Replay',
          h3: 'High-Concurrency Queue Protocol Parity',
        },
        sla: '< 12h',
        tier: 'Tier-A · Case Consultation (TBD)',
        brief: {
          s1: 'Capture: Record mini-program WebView/H5 traffic and map nonce/timestamp dependencies.',
          s2: 'Reverse: Decompile WXS modules and recover salted H5 request signature pipeline.',
          s3: 'Emulate: Generate clean standalone Node/Python signer with skew-safe clock sync.',
          s4: 'Publish: Verify gateway route responses and attach reproducible test vectors.',
        },
      },
    },
  },

  'zh-CN': {
    badge: {
      preview: '预览占位 · Coming Soon',
      comingSoon: '即将开放',
      anonymized: '严格脱敏展示',
      verified: '完整链路验证',
    },
    header: {
      title: '专家还原案例市场',
      subtitle:
        '浏览严格脱敏的端到端逆向还原示范案例，预览即将上线的专家 1v1 付费咨询与案例发布市场（当前仅作架构占位展示，未开启计费与交易）。',
      publishCta: '发布我的案例接单（即将开放）',
      publishCtaTooltip: '专家入驻与案例发布功能即将上线，欢迎加入官方 Discord 参与内测讨论。',
      statsCases: '{count} 个脱敏示范案例',
      statsPlatforms: '覆盖 4 大主流端',
      statsCompliance: '100% 脱敏合规预览',
    },
    waitlist: {
      badge: '社区候补与内测',
      title: '加入 CAP 官方 Discord 社区，抢先获取专家市场内测资格',
      desc: '交流移动端与 Web 协议逆向难题、提议你最关心的脱敏案例方向，或在市场正式开放前申请成为认证逆向专家。',
      discordCta: '加入 Discord 社区',
      copyInvite: '复制邀请链接',
      copiedInvite: '已复制 Discord 社区邀请链接',
      copyFailed: '复制邀请链接失败',
    },
    filters: {
      platformLabel: '目标平台',
      domainLabel: '业务领域',
      searchPlaceholder: '搜索脱敏案例、OLLVM、JS-VMP、Cronet、专家编号…',
      clearSearch: '清空搜索',
      resetAll: '重置筛选',
      showingCount: '当前展示 {shown} / {total} 个脱敏案例',
      platforms: {
        all: '全部',
        android: 'Android',
        web: 'Web',
        ios: 'iOS',
        miniprogram: '小程序',
      },
      domains: {
        all: '全部领域',
        media: '音视频与直播',
        commerce: '综合电商',
        social: '社交种草',
        mobility: '本地生活与出行',
        ticketing: '票务与风控',
      },
    },
    card: {
      difficultyPrefix: '难度',
      highlightsLabel: '核心难点亮点',
      deliverablesLabel: '已验证交付物',
      expertLabel: '认证专家',
      slaLabel: '响应 SLA',
      tierLabel: '咨询档位占位',
      toggleBrief: '脱敏链路预览',
      hideBrief: '收起预览',
      briefTitle: '脱敏四阶段还原大纲（CAP 标准链路）',
      bookCta: '预约专家付费咨询（即将开放）',
      bookCtaTooltip: '预览占位阶段暂不开放付费预约，后续上线后可一键发起专家咨询。',
      deliverables: {
        captureChain: '抓包调用链',
        localScript: '本地化还原脚本',
        gatewayVerified: '网关验证',
        auditReport: '4D 审计报告',
      },
    },
    empty: {
      title: '没有匹配的脱敏示范案例',
      desc: '请尝试清空搜索关键词，或切换目标平台与业务领域筛选条件。',
    },
    footer: {
      noticeTitle: '脱敏合规与预览说明',
      noticeBody:
        '本页面所有案例均为严格脱敏后的架构示范占位，不含任何真实商标名称、原始安装包或商业机密。预约咨询、托管结算与案例发布入口当前均处于禁用状态。',
    },
    cases: {
      shortVideo: {
        title: '头部短视频平台 (某音类)',
        summary:
          '面向高频信息流与互动接口的全链路还原示范，涵盖 Native 层 OLLVM 混淆签名、Cronet 双向 TLS 校验以及多头耦合风控参数对齐。',
        highlights: {
          h1: 'OLLVM + Unidbg 签名还原',
          h2: 'Cronet 双向 TLS + Protobuf',
          h3: '设备指纹与风控上下文补齐',
        },
        sla: '< 4 小时',
        tier: 'Tier-S+ · 1v1 深度拆解（待定）',
        brief: {
          s1: '抓包：绕过定制 Cronet 证书校验，录制结构化 Protobuf 核心请求链。',
          s2: '逆向：定位 JNI 签名入口，剥离 OLLVM 控制流平坦化摘要逻辑。',
          s3: '模拟：封装确定性 ARM64 Unidbg 还原脚本并补齐虚拟运行环境。',
          s4: '发布：接入本地 HTTP 签名网关并通过 4D 协议一致性校验。',
        },
      },
      musicStream: {
        title: '头部流媒体音乐 App (某狗/某云类)',
        summary:
          '完整还原多版本音频播放鉴权与曲库检索链路，包含动态盐值 HMAC 签名、AES-GCM 报文解密与无损音频直链凭证复现。',
        highlights: {
          h1: '音频播放 V5 链路 & 签名',
          h2: '动态盐值 HMAC + AES-GCM',
          h3: '无损音质鉴权头本地复现',
        },
        sla: '< 6 小时',
        tier: 'Tier-S · 专家带练拆解（待定）',
        brief: {
          s1: '抓包：分离 V5 播放握手、CDN 令牌租约与密钥协商报文。',
          s2: '逆向：追踪 Java/Native 加密桥接层并还原动态盐值派生表。',
          s3: '模拟：导出独立 Python/Node 本地签名器，精准复现 V5 鉴权头。',
          s4: '发布：注册网关路由并完成令牌自动刷新与延迟压测验证。',
        },
      },
      ecommerce: {
        title: '头部综合电商平台 (某宝/某东类)',
        summary:
          '覆盖 Web 端 JS-VMP 虚拟机指令反混淆、浏览器环境指纹补齐及风控令牌本地无头签发，稳定复现商品检索与比价协议链路。',
        highlights: {
          h1: 'JS-VMP + AST 反混淆',
          h2: '浏览器环境指纹与轨迹补齐',
          h3: '风控令牌本地无头签发',
        },
        sla: '< 4 小时',
        tier: 'Tier-S+ · 1v1 深度拆解（待定）',
        brief: {
          s1: '抓包：关联 XHR/Fetch 调用瀑布流、风控 Cookie 与签名查询参数。',
          s2: '逆向：基于 AST 常量折叠与指令轨迹追踪还原 JS-VMP 分发核心。',
          s3: '模拟：在隔离 Node VM 沙箱内注入精简 DOM/Canvas 指纹垫片。',
          s4: '发布：将本地签名器池接入 CAP 发布网关并完成一致性核验。',
        },
      },
      socialCommunity: {
        title: '主流社交种草社区 (某书类)',
        summary:
          '针对 iOS 端 Mach-O ARM64 二进制与 ObjC/Swift 混编签名库进行静态+动态联合分析，还原自定义证书绑定与嵌套 Protobuf 社区流协议。',
        highlights: {
          h1: 'iOS ARM64 Mach-O 控制流还原',
          h2: 'ObjC/Swift 混编签名算法定位',
          h3: '证书绑定绕过与 Protobuf 解析',
        },
        sla: '< 8 小时',
        tier: 'Tier-S · 架构诊断咨询（待定）',
        brief: {
          s1: '抓包：建立非侵入式 iOS TLS 抓包链路并梳理 GraphQL/Protobuf 接口。',
          s2: '逆向：恢复 Mach-O 关键签名符号，通过 Frida 追踪 ObjC 消息分发。',
          s3: '模拟：脱离真机依赖实现纯本地签名管线与请求构造脚本。',
          s4: '发布：完成请求/响应双端一致性校验并归档 4D 审计报告。',
        },
      },
      localMobility: {
        title: '头部本地生活与出行平台 (某团/某滴类)',
        summary:
          '深入解析 Native SO 白盒加密与 Cronet 双向 TLS 会话机制，实现地理围栏检索与调度估价接口的本地化签名网关还原。',
        highlights: {
          h1: 'Cronet 双向 TLS + Protobuf',
          h2: 'Native SO 白盒加密与 JNI 追踪',
          h3: '地理围栏签名参数本地化网关',
        },
        sla: '< 6 小时',
        tier: 'Tier-S · 专家带练拆解（待定）',
        brief: {
          s1: '抓包：解复用 Cronet 加密通道并提取坐标相关签名请求头。',
          s2: '逆向：追踪 JNI 传参链路，分离 Native SO 白盒查表变换逻辑。',
          s3: '模拟：将 Native 签名调用封装为轻量级 Unidbg 并发工作池。',
          s4: '发布：在 CAP 网关暴露统一 REST 接口并接入健康漂移监测。',
        },
      },
      crossBorderLive: {
        title: '跨境直播与音视频平台 (出海直播类)',
        summary:
          '还原出海直播场景下的 WebSocket 二进制弹幕帧协议、自定义 QUIC 加密握手与房间鉴权令牌，构建稳定可观测的本地签名工具链。',
        highlights: {
          h1: 'WebSocket 二进制弹幕协议还原',
          h2: 'QUIC / 自定义加密握手分析',
          h3: '实时房间鉴权 Token 本地签名器',
        },
        sla: '< 6 小时',
        tier: 'Tier-S+ · 1v1 深度拆解（待定）',
        brief: {
          s1: '抓包：捕获协议升级握手以及二进制 WebSocket 心跳与弹幕帧。',
          s2: '逆向：拆解自定义帧编解码结构、压缩标记位与会话密钥派生。',
          s3: '模拟：编写确定性房间鉴权 Token 生成器与双向帧编解码脚本。',
          s4: '发布：完成进房握手端到端验证并沉淀完整 4D 审计档案。',
        },
      },
      ticketingMini: {
        title: '头部票务小程序与 H5 风控 (某麦类)',
        summary:
          '覆盖小程序分包解包、WXS 与 H5 混淆签名逻辑追踪以及时间戳防重放校验还原，输出高并发排队接口的协议级本地复现方案。',
        highlights: {
          h1: '小程序包解包与 WXS 逻辑追踪',
          h2: 'H5 混淆签名与时间戳防重放还原',
          h3: '高并发排队接口协议级复现',
        },
        sla: '< 12 小时',
        tier: 'Tier-A · 案例答疑咨询（待定）',
        brief: {
          s1: '抓包：录制小程序 WebView/H5 交互请求并梳理 Nonce 与时间戳依赖。',
          s2: '逆向：反编译 WXS 模块并还原加盐 H5 请求签名构造流程。',
          s3: '模拟：产出具备时钟偏移保护的轻量级 Node/Python 本地签名脚本。',
          s4: '发布：通过 CAP 网关回放校验并附带可复现测试向量集。',
        },
      },
    },
  },
})
