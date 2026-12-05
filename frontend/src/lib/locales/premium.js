import { registerMessages } from '../i18n.js'

registerMessages('premium', {
  en: {
    badge: {
      proComingSoon: 'CAP Pro · Coming Soon',
      architecturePreview: 'Early Access',
      planned: 'CAP Pro',
      noBilling: 'Coming Soon · Early Access',
    },
    actions: {
      unlockCta: 'Unlock CAP Pro (Coming Soon)',
      unlockTooltip: 'CAP Pro subscriptions are opening soon. Join our Discord community for early access.',
      discordCta: 'Join Discord for Early Access',
      copyDiscord: 'Copy Discord Link',
      copiedDiscord: 'Discord community invite copied',
      copyFailed: 'Failed to copy invite link',
    },
    sections: {
      capabilitiesTitle: 'Core Capabilities',
      capabilitiesSubtitle: 'Built for high-complexity reverse engineering and team-scale workflows.',
      pipelineTitle: 'Workflow Integration',
      communityTitle: 'Get Early Access to CAP Pro',
      communityDesc:
        'All core capture, reverse engineering, local emulation, and gateway publishing workflows remain free in CAP. Join our official Discord community for CAP Pro early access and launch updates.',
    },
    modules: {
      'pro-deobf': {
        eyebrow: 'CAP PRO · STATIC & DYNAMIC LIFTER',
        title: 'Pro Deobfuscation & VMP Lifter',
        subtitle:
          'Automated control-flow recovery, trace-guided bytecode devirtualization, symbolic constraint solving, and one-click clean local signer export built natively into CAP.',
        metrics: {
          m1Label: 'Targets',
          m1Value: 'OLLVM · JS-VMP · Dex-VMP · ARM64',
          m2Label: 'Output',
          m2Value: 'Clean IR, Pseudocode & Local Signer',
          m3Label: 'Status',
          m3Value: 'Coming Soon',
        },
        capabilities: {
          c1Tag: 'Native & LLVM',
          c1Title: 'Control-Flow Flattening (CFF) & OLLVM Auto-Deobfuscator',
          c1Desc:
            'Automatically detect dispatcher state machines, prune bogus control-flow predicates, reconstruct original basic blocks, and lift clean CFGs directly from ARM64/x86 binaries.',
          c2Tag: 'Virtual Machines',
          c2Title: 'JS-VMP / Dex-VMP / ARM64 Native Trace-Guided Devirtualizer',
          c2Desc:
            'Combine dynamic execution traces with opcode semantic lifting to collapse custom bytecode interpreters across browser JS-VMP, Android Dex-VMP, and native VMP protections.',
          c3Tag: 'Symbolic Engine',
          c3Title: 'Symbolic Constraint Solver & Automated Anti-Tamper Patcher',
          c3Desc:
            'Solve opaque predicates, integrity checksum branches, and multi-stage anti-debug traps using guided SMT solving, emitting reproducible non-destructive binary patches.',
          c4Tag: 'Local Export',
          c4Title: 'One-Click Clean Pseudocode & Local Signer Export',
          c4Desc:
            'Transform lifted digest and encryption routines into readable TypeScript, Python, or Go local signers ready to mount straight into CAP Publish Gateway.',
        },
        pipeline: {
          s1Label: '01 · Ingest',
          s1Title: 'Obfuscated Binary / JS',
          s2Label: '02 · Trace & Lift',
          s2Title: 'CFG + VMP IR Recovery',
          s3Label: '03 · Solve & Patch',
          s3Title: 'SMT Anti-Tamper Strip',
          s4Label: '04 · Export',
          s4Title: 'Clean Local Signer',
        },
      },
      'pro-cluster': {
        eyebrow: 'CAP PRO · TEAM VAULT & ELASTIC RUNTIME',
        title: 'Team Encrypted Vault & Elastic Signer Cluster',
        subtitle:
          'Zero-knowledge encrypted team collaboration, auto-scaling multi-node Unidbg/Frida/Node signer farms, physical device rack scheduling, and enterprise-grade observability.',
        metrics: {
          m1Label: 'Security',
          m1Value: 'E2E Encrypted Sync & Granular RBAC',
          m2Label: 'Runtime',
          m2Value: 'Unidbg · Frida · Node Signer Farm',
          m3Label: 'Status',
          m3Value: 'Coming Soon',
        },
        capabilities: {
          c1Tag: 'Zero-Knowledge Sync',
          c1Title: 'E2E Encrypted Team Workspace Sync (Shared Cases, Signers, Gateway Routes & RBAC)',
          c1Desc:
            'Synchronize case notebooks, verified signers, and gateway route tables across researchers with client-side key envelopes, version history, and role-based access control.',
          c2Tag: 'Elastic Compute',
          c2Title: 'Elastic Multi-Node Unidbg / Frida / Node Signer Farm Auto-Scaling',
          c2Desc:
            'Distribute signing throughput horizontally across containerized Unidbg, Frida, and Node workers with warm instance pooling, backpressure queuing, and burst scaling.',
          c3Tag: 'Device & Network',
          c3Title: 'Physical Device Rack Scheduler & Sticky Residential Proxy Orchestration',
          c3Desc:
            'Schedule USB/ADB/iOS hardware racks alongside session-pinned residential proxy pools with automatic device health recovery and per-case isolation.',
          c4Tag: 'Observability',
          c4Title: 'Enterprise Audit Trail, SLA Failover & Prometheus Telemetry',
          c4Desc:
            'Track every signing request and workspace change with immutable audit logs, multi-region active-passive SLA failover, and native Prometheus / OpenTelemetry metrics.',
        },
        pipeline: {
          s1Label: '01 · Vault',
          s1Title: 'E2E Encrypted Workspace',
          s2Label: '02 · Schedule',
          s2Title: 'Device Rack & Proxy Pool',
          s3Label: '03 · Scale',
          s3Title: 'Elastic Signer Cluster',
          s4Label: '04 · Observe',
          s4Title: 'Audit & Prometheus SLA',
        },
      },
    },
  },

  'zh-CN': {
    badge: {
      proComingSoon: 'CAP Pro · 即将推出',
      architecturePreview: '抢先体验',
      planned: 'Pro 专属',
      noBilling: '即将推出 · 开放抢先体验',
    },
    actions: {
      unlockCta: '解锁 CAP Pro（即将推出）',
      unlockTooltip: 'CAP Pro 即将开放订阅，欢迎加入 Discord 社区获取抢先体验资格。',
      discordCta: '加入 Discord 获取抢先体验',
      copyDiscord: '复制社区链接',
      copiedDiscord: '已复制 Discord 社区邀请链接',
      copyFailed: '复制邀请链接失败',
    },
    sections: {
      capabilitiesTitle: '核心能力',
      capabilitiesSubtitle: '面向复杂协议逆向与团队级协同场景打造。',
      pipelineTitle: '工作台深度集成',
      communityTitle: '抢先体验 CAP Pro',
      communityDesc:
        'CAP 核心抓包、逆向分析、本地模拟与网关发布能力将持续免费开放。欢迎加入官方 Discord 社区，第一时间获取 CAP Pro 抢先体验资格与发布动态。',
    },
    modules: {
      'pro-deobf': {
        eyebrow: 'CAP PRO · 高级静态与动态还原引擎',
        title: '高级反混淆与 VMP / OLLVM 自动还原引擎',
        subtitle:
          '深度集成于 CAP 工作台的自动化控制流恢复、轨迹引导字节码去虚拟化、符号约束求解与一键洁净本地签名器导出引擎。',
        metrics: {
          m1Label: '覆盖保护',
          m1Value: 'OLLVM · JS-VMP · Dex-VMP · ARM64',
          m2Label: '输出产物',
          m2Value: '洁净 IR、可读伪代码与本地签名器',
          m3Label: '当前状态',
          m3Value: '即将推出',
        },
        capabilities: {
          c1Tag: 'Native 与 LLVM',
          c1Title: '控制流平坦化 (CFF) 与 OLLVM 自动去混淆',
          c1Desc:
            '自动识别分发器状态机、剪除虚假控制流谓词并重构原始基本块，直接从 ARM64/x86 原生二进制中恢复清晰控制流图。',
          c2Tag: '虚拟机保护',
          c2Title: 'JS-VMP / Dex-VMP / ARM64 原生轨迹引导去虚拟化',
          c2Desc:
            '结合动态执行轨迹与操作码语义提升，自动折叠 Web 端 JS-VMP、Android Dex-VMP 及 Native 自定义字节码虚拟机解释器。',
          c3Tag: '符号执行引擎',
          c3Title: '符号执行约束求解与自动化反篡改补丁',
          c3Desc:
            '基于引导式 SMT 求解破解不透明谓词、完整性校验分支与多阶段反调试陷阱，生成可复现的非破坏性二进制补丁。',
          c4Tag: '一键本地导出',
          c4Title: '一键导出可读伪代码与本地签名器',
          c4Desc:
            '将还原后的摘要与加密例程转换为结构清晰的 TypeScript、Python 或 Go 本地签名器，一键挂载至 CAP 发布网关。',
        },
        pipeline: {
          s1Label: '01 · 载入',
          s1Title: '混淆二进制 / JS 样本',
          s2Label: '02 · 轨迹提升',
          s2Title: 'CFG + VMP IR 恢复',
          s3Label: '03 · 求解修补',
          s3Title: 'SMT 反篡改剥离',
          s4Label: '04 · 导出',
          s4Title: '洁净本地签名器',
        },
      },
      'pro-cluster': {
        eyebrow: 'CAP PRO · 团队加密空间与弹性集群',
        title: '团队加密工作区同步与高并发签名集群',
        subtitle:
          '面向研发与安全团队的端到端加密协作空间、多节点弹性 Unidbg/Frida/Node 签名集群、真机机柜调度及企业级可观测体系。',
        metrics: {
          m1Label: '安全协作',
          m1Value: '端到端加密同步与细粒度 RBAC',
          m2Label: '集群运行时',
          m2Value: 'Unidbg · Frida · Node 弹性签名池',
          m3Label: '当前状态',
          m3Value: '即将推出',
        },
        capabilities: {
          c1Tag: '零知识同步',
          c1Title: '端到端加密团队工作区同步（共享案例、签名器、网关路由与 RBAC）',
          c1Desc:
            '基于客户端密钥信封安全同步团队案例笔记、已验证签名器与网关路由表，支持版本审计与基于角色的细粒度权限隔离。',
          c2Tag: '弹性算力',
          c2Title: '弹性多节点 Unidbg / Frida / Node 签名集群自动扩缩容',
          c2Desc:
            '将签名吞吐水平分发至容器化 Unidbg、Frida 与 Node 节点池，支持热实例预留、背压排队与高峰自动弹性扩缩。',
          c3Tag: '真机与代理',
          c3Title: '真机机柜调度器与粘性住宅代理编排',
          c3Desc:
            '统一编排 USB/ADB/iOS 物理机柜与会话粘性住宅代理池，支持设备健康自愈与按案例维度的环境资源隔离。',
          c4Tag: '企业可观测',
          c4Title: '企业级审计日志、SLA 故障转移与 Prometheus 监控遥测',
          c4Desc:
            '提供不可篡改的签名与变更审计轨迹、多可用区主备 SLA 自动故障转移，以及原生 Prometheus / OpenTelemetry 指标导出。',
        },
        pipeline: {
          s1Label: '01 · 加密空间',
          s1Title: '团队 E2E 同步工作区',
          s2Label: '02 · 资源编排',
          s2Title: '真机机柜与粘性代理',
          s3Label: '03 · 弹性扩容',
          s3Title: '多节点签名集群',
          s4Label: '04 · 监控审计',
          s4Title: 'SLA 容灾与遥测',
        },
      },
    },
  },
})
