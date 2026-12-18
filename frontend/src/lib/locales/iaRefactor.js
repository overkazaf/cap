export const iaRefactor = {
  en: {
    stages: {
      start: {
        num: '01',
        label: 'Start',
        full: '01 Start',
        desc: 'Mission launch, package vault & case workspaces',
      },
      capture: {
        num: '02',
        label: 'Capture',
        full: '02 Capture',
        desc: 'Device & proxy setup, live traffic inspector & interception',
      },
      analyze: {
        num: '03',
        label: 'Analyze',
        full: '03 Analyze',
        desc: 'Static analysis, dynamic Frida studio & algorithm restoration',
      },
      publish: {
        num: '04',
        label: 'Publish',
        full: '04 Publish',
        desc: 'API gateway, signers & parity verification, workbench shell',
      },
      explore: {
        num: 'EXT',
        label: 'Explore',
        full: 'Explore & Pro',
        desc: 'Community case marketplace & enterprise architecture previews',
      },
    },
    pillars: {
      launch: {
        label: 'Launch',
        desc: 'Start a mission or attach a target package',
      },
      packages: {
        label: 'Packages',
        desc: 'Multi-platform package vault & download manager',
      },
      cases: {
        label: 'Cases',
        desc: 'Workspaces, case notebook & multi-model harness',
      },
      connect: {
        label: 'Connect',
        desc: 'Guided proxy & device setup for Android, iOS & Desktop',
      },
      traffic: {
        label: 'Traffic',
        desc: 'Inspect, filter, dissect & replay HTTP(S) flows',
      },
      intercept: {
        label: 'Intercept',
        desc: 'Breakpoints & mocks, site recon & traffic plugins',
      },
      static: {
        label: 'Static',
        desc: 'Auto-triage, binary/JADX decompile, call trace & defense audit',
      },
      dynamic: {
        label: 'Dynamic',
        desc: 'Frida Studio: attach, RPC/eval & live tracing',
      },
      restore: {
        label: 'Restore',
        desc: 'Offline emulation (Unidbg/Qiling/angr) & CryptoLab',
      },
      gateway: {
        label: 'API Gateway',
        desc: 'Published routes, managed signers, parity verifier & ops',
      },
      terminal: {
        label: 'Terminal',
        desc: 'Workbench shell for CLI, ADB & reverse-engineering tools',
      },
    },
    deep: {
      workspaces: {
        label: 'Workspaces',
        desc: 'Local project directories, file tree & artifacts',
      },
      notebook: {
        label: 'Notebook',
        desc: 'Case evidence board, 3D spatial blackboard & notes',
      },
      workflows: {
        label: 'Workflows',
        desc: 'Iterative self-looping RE workflows & visual graph studio',
      },
      harness: {
        label: 'AI Harness',
        desc: 'Multi-model consensus & reproducible writeup studio',
      },
      rules: {
        label: 'Breakpoints & Mocks',
        desc: 'Intercept breakpoints, mocks & request/response rewrites',
      },
      recon: {
        label: 'Site Recon',
        desc: 'Domain intel, TLS audit, subdomains & port scanner',
      },
      plugins: {
        label: 'Traffic Plugins',
        desc: 'Scriptable flow analyzers & custom traffic hooks',
      },
      staticBinary: {
        label: 'Binary & Triage',
        desc: 'Auto-triage, ELF/PE/Mach-O/ASAR analysis & radare2 symbols',
      },
      staticJadx: {
        label: 'JADX Decompile',
        desc: 'Java decompilation & Java-to-JNI native cross-links',
      },
      trace: {
        label: 'DeepTrace',
        desc: 'Flow-to-code call chain correlation & static provenance',
      },
      reDefense: {
        label: 'Defense & TLS',
        desc: 'Packer/OLLVM/VMP audit, stealth scripts & TLS compatibility',
      },
      reEmulate: {
        label: 'Emulate & Trace',
        desc: 'Unidbg/Qiling/angr offline emulation & ExecTrace taint',
      },
      reCrypto: {
        label: 'CryptoLab & Proto',
        desc: 'Cipher pipeline, SM4, Protobuf wire & white-box AES DFA',
      },
      routes: {
        label: 'Routes',
        desc: 'Published HTTP API routes & request templates',
      },
      signers: {
        label: 'Signers & Parity',
        desc: 'Managed signer pools & signature parity verification',
      },
      parity: {
        label: 'Parity Verifier',
        desc: 'Verify reproduced signatures byte-for-byte against captured flows',
      },
      operations: {
        label: 'Operations',
        desc: 'Proxy pools, device fingerprints, accounts, logs & export',
      },
      marketplace: {
        label: 'Marketplace',
        desc: 'Anonymized RE case deliverables & community showcase',
      },
      proDeobf: {
        label: 'VMP & Deobf Pro',
        desc: 'Enterprise LLVM/VMP lifting & automated deobfuscation preview',
      },
      proCluster: {
        label: 'Cluster & Team Pro',
        desc: 'Multi-node signer cluster, device farm & RBAC preview',
      },
    },
    progressive: {
      quickStart: 'Quick Start',
      deepTools: 'Deep Tools',
      deepInspect: 'Deep Inspect',
      advancedPolicies: 'Advanced Policies',
      advancedOptions: 'Advanced Options',
      exploreMore: 'Explore & Pro',
      step1: 'Step 1',
      step2: 'Step 2',
      step3: 'Step 3',
      backToOverview: 'Back to Overview',
      backToStart: 'Back to Start',
      autoTriage: 'Auto-Triage',
      specialistViews: 'Specialist views',
      breadcrumbAria: 'Current navigation path',
      moreTools: 'More Tools',
      showDetails: 'Show Details',
      hideDetails: 'Hide Details',
      proPreviewBadge: 'PRO',
      previewBadge: 'Preview',
      quickSetup: 'Quick Setup',
      overview: 'Overview',
      request: 'Request',
      response: 'Response',
      attach: 'Attach',
      rpcEval: 'RPC & Eval',
      stalkerTrace: 'Stalker & Trace',
      paletteDeepCategory: 'Specialist Views',
      paletteExploreCategory: 'Explore & Previews',
    },
  },
  'zh-CN': {
    stages: {
      start: {
        num: '01',
        label: '开始',
        full: '01 开始',
        desc: '任务启动、安装包仓库与案例工作区',
      },
      capture: {
        num: '02',
        label: '抓包',
        full: '02 抓包',
        desc: '设备与代理接入、实时流量检查与拦截改写',
      },
      analyze: {
        num: '03',
        label: '分析',
        full: '03 分析',
        desc: '静态逆向、Frida 动态调试与算法离线还原',
      },
      publish: {
        num: '04',
        label: '发布',
        full: '04 发布',
        desc: 'API 网关、签名器与一致性校验、工作台终端',
      },
      explore: {
        num: 'EXT',
        label: '探索',
        full: '探索与 Pro',
        desc: '社区案例市场与企业级能力架构预览',
      },
    },
    pillars: {
      launch: {
        label: '启动',
        desc: '发起一键逆向任务或载入目标安装包',
      },
      packages: {
        label: '安装包',
        desc: '跨平台安装包仓库与下载管理器',
      },
      cases: {
        label: '案例',
        desc: '本地工作区、案例笔记与多模型协同报告',
      },
      connect: {
        label: '接入',
        desc: 'Android / iOS / 桌面端代理与设备接入向导',
      },
      traffic: {
        label: '流量',
        desc: '检索、筛选、解剖与重放 HTTP(S) 请求流',
      },
      intercept: {
        label: '拦截',
        desc: '断点改写规则、站点资产侦察与分析插件',
      },
      static: {
        label: '静态',
        desc: '自动初筛、二进制与 JADX 反编译、调用链追踪与加固对抗',
      },
      dynamic: {
        label: '动态',
        desc: 'Frida 动态工作室：进程注入、RPC 调用与实时追踪',
      },
      restore: {
        label: '还原',
        desc: '离线算法仿真（Unidbg/Qiling/angr）与密码还原实验室',
      },
      gateway: {
        label: 'API 网关',
        desc: '开放接口路由、托管签名器、一致性校验与运维管理',
      },
      terminal: {
        label: '终端',
        desc: '工作台终端：执行 CLI、ADB 与逆向诊断命令',
      },
    },
    deep: {
      workspaces: {
        label: '工作区',
        desc: '本地项目目录、文件树与逆向产物管理',
      },
      notebook: {
        label: '笔记与证据',
        desc: '案例证据板、3D 空间黑板与调查记录',
      },
      workflows: {
        label: '工作流',
        desc: '自循环迭代逆向工作流与可视化编排画布',
      },
      harness: {
        label: '多模型报告',
        desc: '多模型对比共识与可复现逆向报告工作室',
      },
      rules: {
        label: '规则与断点',
        desc: '断点挂起、Mock 响应与请求/响应实时改写',
      },
      recon: {
        label: '站点侦察',
        desc: '域名情报、TLS 证书审计、子域名枚举与端口扫描',
      },
      plugins: {
        label: '流量插件',
        desc: '可编程流量分析脚本与自定义 Hook 插件',
      },
      staticBinary: {
        label: '二进制与初筛',
        desc: '自动初筛、ELF/PE/Mach-O/ASAR 分析与 radare2 符号',
      },
      staticJadx: {
        label: 'JADX 反编译',
        desc: 'Java 源码反编译与 Java/JNI 原生交叉关联',
      },
      trace: {
        label: '调用链追踪',
        desc: '请求流到代码的调用链溯源与静态定位',
      },
      reDefense: {
        label: '加固对抗与 TLS',
        desc: '加固/OLLVM/VMP 审计、反调试脱壳与 TLS 兼容诊断',
      },
      reEmulate: {
        label: '仿真与指令追踪',
        desc: 'Unidbg/Qiling/angr 离线仿真与 ExecTrace 污点追踪',
      },
      reCrypto: {
        label: '密码学与 Protobuf',
        desc: '编解码与加密流水线、SM4、Protobuf 解析与白盒 DFA',
      },
      routes: {
        label: '路由',
        desc: '已发布 HTTP 接口路由与请求模板管理',
      },
      signers: {
        label: '签名器与校验',
        desc: '托管签名器池与签名一致性校验',
      },
      parity: {
        label: '签名一致性校验',
        desc: '将还原签名输出与真实抓包流量逐字节比对校验',
      },
      operations: {
        label: '运维与池管理',
        desc: '代理池、设备指纹池、账号池、调用日志与导出部署',
      },
      marketplace: {
        label: '案例市场',
        desc: '脱敏逆向案例交付件预览与社区展示',
      },
      proDeobf: {
        label: 'VMP 反混淆 Pro',
        desc: '企业级 LLVM/VMP 指令提升与自动反混淆架构预览',
      },
      proCluster: {
        label: '集群与团队 Pro',
        desc: '多节点签名集群、真机群控与 RBAC 协作架构预览',
      },
    },
    progressive: {
      quickStart: '快速开始',
      deepTools: '深度工具',
      deepInspect: '深度解剖',
      advancedPolicies: '高级策略',
      advancedOptions: '高级选项',
      exploreMore: '探索与 Pro',
      step1: '第 1 步',
      step2: '第 2 步',
      step3: '第 3 步',
      backToOverview: '返回总览',
      backToStart: '返回开始页',
      autoTriage: '自动初筛',
      specialistViews: '专业视图',
      breadcrumbAria: '当前导航路径',
      moreTools: '更多工具',
      showDetails: '展开详情',
      hideDetails: '收起详情',
      proPreviewBadge: 'PRO',
      previewBadge: '预览',
      quickSetup: '快速配置',
      overview: '概览',
      request: '请求',
      response: '响应',
      attach: '附加注入',
      rpcEval: 'RPC 与求值',
      stalkerTrace: '指令追踪',
      paletteDeepCategory: '专业视图与工具',
      paletteExploreCategory: '探索与预览',
    },
  },
}
