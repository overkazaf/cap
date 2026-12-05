import { registerMessages } from '../i18n.js'

registerMessages('platform', {
  en: {
    header: {
      eyebrow: 'Multi-Platform Reverse Workflow',
      title: 'Target Terminal Pipeline',
      selectorLabel: 'Select target terminal',
      metaTls: 'TLS · {profile}',
      metaSigner: 'Signer · {engine}',
      metaIntake: 'Intake · {intake}',
      noAdbBadge: 'No ADB Needed',
      adbBadge: 'ADB / Device',
    },
    actions: {
      enterModule: 'Open Module',
      askCipher: 'Ask Cipher',
      askCipherTooltip: 'Ask Cipher about {platform} · {stage}',
      stageStepLabel: 'Stage {num}',
      quickJumpTooltip: 'Jump directly to {target}',
    },
    stages: {
      capture: '01 Capture & Traffic',
      static: '02 Static Analysis',
      dynamic: '03 Dynamic Debug',
      restore: '04 Local Restoration',
      gateway: '05 Publish Gateway',
    },
    intakeTypes: {
      apk: 'APK / Package',
      web_url: 'Web URL / Bundle',
      ipa: 'IPA / Mach-O',
      wxapkg: 'wxapkg / MiniApp',
      binary_or_api: 'Binary / Protocol',
    },
    signerEngines: {
      unidbg_http: 'Unidbg HTTP',
      script: 'Local Script',
      http: 'HTTP / Script',
    },
    terminals: {
      android: {
        label: 'Android',
        shortLabel: 'Android',
        tagline: 'APK / SO full-chain workflow with MITM, JADX, Frida & Unidbg',
        hint: 'Android full-chain — capture via MITM/AVD proxy, locate Java/SO entry points with JADX + r2, trace dynamically with Frida & DeepTrace, restore locally via Unidbg/CryptoLab, and publish with okhttp_android TLS.',
        stages: {
          capture: {
            title: 'MITM / AVD Capture',
            summary: 'Capture target app requests via USB ADB, AVD emulator, or Wi-Fi MITM proxy and isolate signed endpoints.',
            copilotPrompt: 'We are reversing an Android target in Stage 01 (Capture & Traffic). Inspect recent flows or device capture setup, verify MITM/ADB/CA readiness, and pinpoint candidate signed API endpoints.',
          },
          static: {
            title: 'JADX & r2 ELF Analysis',
            summary: 'Decompile DEX classes with JADX, inspect JNI bridges, and disassemble native .so libraries with r2.',
            copilotPrompt: 'We are reversing an Android target in Stage 02 (Static Analysis). Map the target signature/encryption call path from Java/Kotlin layers down to JNI native .so symbols using JADX and r2.',
          },
          dynamic: {
            title: 'Frida & DeepTrace Hook',
            summary: 'Attach with Frida launch_attach, bypass SSL pinning/anti-debug, and trace crypto inputs & outputs live.',
            copilotPrompt: 'We are reversing an Android target in Stage 03 (Dynamic Debug). Propose a safe Frida hook / DeepTrace strategy (and SSL unpinning or Defense bypass if needed) to dump exact plaintext, keys, and signatures.',
          },
          restore: {
            title: 'Unidbg / Qiling & CryptoLab',
            summary: 'Emulate native signing routines with Unidbg or Qiling, verify algorithms in CryptoLab, and pass parity checks.',
            copilotPrompt: 'We are reversing an Android target in Stage 04 (Local Restoration). Help restore the signing/encryption algorithm locally via Unidbg/Qiling emulation or pure script + CryptoLab and verify byte-level parity against live traffic.',
          },
          gateway: {
            title: 'Restored Gateway Signer',
            summary: 'Bind the restored signer worker with okhttp_android TLS fingerprint and expose a production Open API route.',
            copilotPrompt: 'We are publishing an Android target in Stage 05 (Publish Gateway). Verify restored signer readiness, configure okhttp_android TLS profile, and check route contract parity before going live.',
          },
        },
      },
      web: {
        label: 'Web / H5',
        shortLabel: 'Web / H5',
        tagline: 'Browser proxy, Web Recon, JS Hook injection & Node.js/WASM restoration',
        hint: 'Web targets need zero ADB/Frida — use Browser Proxy + Web Recon to locate JS/WASM signers, inject response JS hooks via Rules, restore locally in Node.js/QuickJS, and publish with chrome_131 TLS.',
        stages: {
          capture: {
            title: 'Browser Proxy & Web Recon',
            summary: 'Capture XHR/Fetch/WS traffic through CAP proxy and crawl frontend pages, API routes, and JS assets in Web Recon.',
            copilotPrompt: 'We are reversing a Web / H5 target in Stage 01 (Capture & Traffic). No ADB/APK is involved — inspect captured XHR/Fetch flows and Web Recon assets to locate signed API requests and header/query tokens.',
          },
          static: {
            title: 'JS Bundle, AST & WASM Static',
            summary: 'Inspect webpack/vite bundles, SourceMaps, obfuscated JS ASTs, and embedded WASM modules to locate signing logic.',
            copilotPrompt: 'We are reversing a Web / H5 target in Stage 02 (Static Analysis). Guide JS bundle/SourceMap/AST deobfuscation and WASM inspection to locate where request signatures, nonces, or encrypted payloads are generated.',
          },
          dynamic: {
            title: 'Rules JS Hook & DevTools',
            summary: 'Inject response JS hooks via CAP Rules/Plugins or browser DevTools to capture live arguments, keys, and stack traces.',
            copilotPrompt: 'We are reversing a Web / H5 target in Stage 03 (Dynamic Debug). Design a CAP Rules response JS hook injection (or DevTools breakpoint script) to log signing inputs, crypto keys, and outputs without needing Frida/ADB.',
          },
          restore: {
            title: 'Node.js / QuickJS & WASM Parity',
            summary: 'Extract and run the signing routine locally in Node.js, QuickJS, or WASM, cross-check CryptoLab, and verify parity.',
            copilotPrompt: 'We are reversing a Web / H5 target in Stage 04 (Local Restoration). Help package the extracted JS/WASM algorithm into a clean local Node.js/QuickJS script with minimal browser DOM stubs and verify parity against captured flows.',
          },
          gateway: {
            title: 'Node Signer & Chrome TLS Gateway',
            summary: 'Attach the local Node.js signer provider with chrome_131 TLS profile and publish a stable Open API gateway route.',
            copilotPrompt: 'We are publishing a Web / H5 target in Stage 05 (Publish Gateway). Configure the Node.js script signer, chrome_131 TLS fingerprint, and cookie/session headers, then validate end-to-end gateway replay.',
          },
        },
      },
      ios: {
        label: 'iOS',
        shortLabel: 'iOS',
        tagline: 'iOS proxy capture, Mach-O/ObjC/Swift RE, Frida ObjC & CFNetwork gateway',
        hint: 'iOS targets need no ADB — route traffic through CAP iOS Proxy + CA profile, analyze IPA/Mach-O/ObjC/Swift in RELab, hook ObjC & SSL unpin with Frida, restore in CryptoLab, and publish with ios_cfnetwork TLS.',
        stages: {
          capture: {
            title: 'iOS Proxy, CA & Flows',
            summary: 'Configure Wi-Fi HTTP proxy and trust CAP CA profile on iOS to inspect HTTPS flows and identify signed endpoints.',
            copilotPrompt: 'We are reversing an iOS target in Stage 01 (Capture & Traffic). Verify iOS Wi-Fi proxy + CA profile trust, inspect captured HTTPS flows, and identify endpoints carrying custom signatures or encrypted bodies.',
          },
          static: {
            title: 'Mach-O / ObjC / Swift Analyzer',
            summary: 'Inspect decrypted IPA Mach-O binaries, Objective-C selectors, Swift symbols, and cross-references in RELab Static.',
            copilotPrompt: 'We are reversing an iOS target in Stage 02 (Static Analysis). Use RELab iOS/Mach-O/ObjC/Swift analysis to trace NSURLRequest signing delegates, CommonCrypto calls, and custom security classes.',
          },
          dynamic: {
            title: 'Frida ObjC Hook & SSL Unpin',
            summary: 'Attach Frida to the iOS process to bypass SecTrust/AFNetworking pinning and trace Objective-C/C signing methods.',
            copilotPrompt: 'We are reversing an iOS target in Stage 03 (Dynamic Debug). Craft Frida iOS Objective-C hooks and SSL pinning bypasses to capture exact signing parameters, keys, and intermediate buffers.',
          },
          restore: {
            title: 'CryptoLab & Local Script / Emulation',
            summary: 'Reproduce the iOS signature in CryptoLab or local script/emulation harness and confirm exact output parity.',
            copilotPrompt: 'We are reversing an iOS target in Stage 04 (Local Restoration). Reconstruct the Objective-C/CommonCrypto or native C signing logic in CryptoLab or a local script/emulator and validate parity against live iOS traffic.',
          },
          gateway: {
            title: 'Gateway & ios_cfnetwork TLS',
            summary: 'Publish the restored signer behind CAP Open API Gateway using the ios_cfnetwork TLS fingerprint profile.',
            copilotPrompt: 'We are publishing an iOS target in Stage 05 (Publish Gateway). Wire the restored signer with the ios_cfnetwork TLS profile and iOS header template, then verify live gateway responses.',
          },
        },
      },
      miniapp: {
        label: 'MiniApp',
        shortLabel: 'MiniApp',
        tagline: 'wxapkg unpack, JS hook injection, wx.* env stub & session-pool gateway',
        hint: 'MiniApp targets — capture via PC/mobile proxy, unpack wxapkg JS bundles with Web Recon, debug with Rules JS injection or Frida, stub wx.* APIs in Node.js for local signing, and publish with Account/Session pools.',
        stages: {
          capture: {
            title: 'PC / Mobile Proxy & Flows',
            summary: 'Capture MiniApp HTTPS requests from desktop client or mobile proxy and filter auth, session, and signed API flows.',
            copilotPrompt: 'We are reversing a MiniApp (小程序) target in Stage 01 (Capture & Traffic). Inspect captured flows from PC/mobile proxy to map login session exchange, token refresh, and signed business endpoints.',
          },
          static: {
            title: 'wxapkg Unpack & JS Recon',
            summary: 'Unpack wxapkg subpackages, beautify app-service.js bundles, and locate request interceptors and signing helpers.',
            copilotPrompt: 'We are reversing a MiniApp (小程序) target in Stage 02 (Static Analysis). Locate wx.request wrappers, signature builders, and crypto modules inside unpacked wxapkg JS bundles.',
          },
          dynamic: {
            title: 'Rules JS Inject / Frida Hook',
            summary: 'Inject instrumentation via CAP Rules or attach Frida to desktop MiniApp runtime to capture runtime keys and payloads.',
            copilotPrompt: 'We are reversing a MiniApp (小程序) target in Stage 03 (Dynamic Debug). Recommend Rules JS injection or Frida runtime hooks to log wx.request pre-sign payloads, session keys, and final headers.',
          },
          restore: {
            title: 'Node.js wx.* Stub & Sign Restore',
            summary: 'Run the MiniApp signer locally in Node.js with minimal wx.* runtime stubs and verify output parity in CryptoLab.',
            copilotPrompt: 'We are reversing a MiniApp (小程序) target in Stage 04 (Local Restoration). Build a clean Node.js local signer with minimal wx.* environment stubs and verify exact signature parity against captured flows.',
          },
          gateway: {
            title: 'Node Signer & Session Pool Gateway',
            summary: 'Deploy the Node.js signer together with CAP Account/Session Pool rotation and expose a reliable Open API route.',
            copilotPrompt: 'We are publishing a MiniApp (小程序) target in Stage 05 (Publish Gateway). Configure the Node.js script signer, Account/Session Pool rotation, and chrome_131 TLS profile for stable gateway execution.',
          },
        },
      },
      desktop: {
        label: 'Desktop / Protocol',
        shortLabel: 'Desktop / API',
        tagline: 'System proxy, ELF/PE/Mach-O or Electron asar RE, local hooks & API gateway',
        hint: 'Desktop & Protocol targets — capture via System/Transparent proxy, analyze native binaries or Electron asar with r2, hook locally with Frida/Rules, restore with Python/Node/HTTP signer, and publish with telemetry.',
        stages: {
          capture: {
            title: 'System / Transparent Proxy',
            summary: 'Capture desktop client or CLI API traffic via system/transparent MITM proxy and isolate protocol auth & signing.',
            copilotPrompt: 'We are reversing a Desktop / Protocol target in Stage 01 (Capture & Traffic). Inspect captured system/transparent proxy flows to identify protocol framing, auth headers, and signature fields.',
          },
          static: {
            title: 'r2 Binary / Electron asar',
            summary: 'Disassemble ELF/PE/Mach-O binaries with r2 or unpack Electron app.asar bundles to find protocol & signing routines.',
            copilotPrompt: 'We are reversing a Desktop / Protocol target in Stage 02 (Static Analysis). Guide binary analysis (r2 ELF/PE/Mach-O) or Electron app.asar unpacking to pinpoint protocol serialization and signing functions.',
          },
          dynamic: {
            title: 'Local Frida & Rules Rewrite',
            summary: 'Attach Frida to the local desktop process or rewrite live responses via CAP Rules to observe runtime crypto state.',
            copilotPrompt: 'We are reversing a Desktop / Protocol target in Stage 03 (Dynamic Debug). Design a local process Frida hook or CAP Rules intercept to dump live signing inputs, derived keys, and protocol frames.',
          },
          restore: {
            title: 'Python / Node / HTTP Signer',
            summary: 'Rebuild the protocol signer in Python, Node.js, or an HTTP signer service and verify vectors in CryptoLab.',
            copilotPrompt: 'We are reversing a Desktop / Protocol target in Stage 04 (Local Restoration). Help implement a standalone Python/Node/HTTP signer and validate exact cryptographic parity via CryptoLab and Workbench Terminal.',
          },
          gateway: {
            title: 'Gateway Route & Telemetry',
            summary: 'Expose the restored protocol as an Open API Gateway route with rate limiting, circuit breaker, and live telemetry.',
            copilotPrompt: 'We are publishing a Desktop / Protocol target in Stage 05 (Publish Gateway). Configure the HTTP/script signer provider, gateway route policies, and telemetry verification.',
          },
        },
      },
    },
    copilotHint: {
      header: 'Active Target Terminal: {platform} ({id})',
      profileLine: 'Intake: {intake} | Default TLS: {tls} | Recommended Signer: {signer}',
      guidanceLabel: 'Platform Guidance: {hint}',
      pipelineLabel: '5-Stage Pipeline:',
      stageLine: '{order} {title} [{module}] — {tools}',
      focusStage: 'Current Focus Stage: {order} {title} — {prompt}',
    },
  },

  'zh-CN': {
    header: {
      eyebrow: '多端逆向工作流',
      title: '目标端自适应流水线',
      selectorLabel: '选择目标端类型',
      metaTls: 'TLS · {profile}',
      metaSigner: '签名引擎 · {engine}',
      metaIntake: '入口 · {intake}',
      noAdbBadge: '无需 ADB',
      adbBadge: '真机 / AVD',
    },
    actions: {
      enterModule: '进入模块',
      askCipher: '问 Cipher',
      askCipherTooltip: '召唤 Cipher 协助：{platform} · {stage}',
      stageStepLabel: '阶段 {num}',
      quickJumpTooltip: '跳转至 {target}',
    },
    stages: {
      capture: '01 抓包 / 流量分析',
      static: '02 静态分析',
      dynamic: '03 动态调试',
      restore: '04 本地还原',
      gateway: '05 发布网关',
    },
    intakeTypes: {
      apk: 'APK / 应用包',
      web_url: '网页 URL / JS 资源',
      ipa: 'IPA / Mach-O',
      wxapkg: 'wxapkg 小程序包',
      binary_or_api: '二进制 / 协议接口',
    },
    signerEngines: {
      unidbg_http: 'Unidbg HTTP',
      script: '本地脚本',
      http: 'HTTP / 脚本',
    },
    terminals: {
      android: {
        label: 'Android',
        shortLabel: 'Android',
        tagline: 'APK / SO 全链路：MITM 抓包 → JADX + r2 → Frida / DeepTrace → Unidbg 还原发布',
        hint: 'Android 端全链路 — 通过 MITM / AVD 抓包定位签名接口，JADX + r2 定位 Java/SO 入口，Frida 与 DeepTrace 动态取证，Unidbg / CryptoLab 本地还原并以 okhttp_android 指纹发布网关。',
        stages: {
          capture: {
            title: 'MITM / AVD 抓包分析',
            summary: '通过 USB ADB、AVD 模拟器或 Wi-Fi 代理抓取 App 流量，快速筛选含签名与加密参数的接口。',
            copilotPrompt: '当前目标端为 Android，处于「01 抓包/流量分析」阶段。请协助检查抓包链路（MITM/ADB/CA）并分析近期流量，定位需要逆向的签名或加密接口。',
          },
          static: {
            title: 'JADX 与 r2 ELF 静态分析',
            summary: '使用 JADX 反编译 DEX 定位签名入口与 JNI 桥接，并借助 r2 分析目标 Native .so 符号与指令。',
            copilotPrompt: '当前目标端为 Android，处于「02 静态分析」阶段。请协助串联 JADX Java 层调用链与 r2 ELF .so 符号，锁定签名/加密核心函数。',
          },
          dynamic: {
            title: 'Frida 与 DeepTrace 动态调试',
            summary: '使用 Frida launch_attach 注入脚本、绕过 SSL Pinning/反调试，并配合 DeepTrace 捕获明文与密钥。',
            copilotPrompt: '当前目标端为 Android，处于「03 动态调试」阶段。请给出安全的 Frida Hook / DeepTrace 方案（必要时结合 SSL 绕过与防检测），提取签名明文、密钥与返回值。',
          },
          restore: {
            title: 'Unidbg / Qiling 与 CryptoLab 还原',
            summary: '在 Unidbg 或 Qiling 中模拟执行 Native 签名函数，配合 CryptoLab 校验算法并完成一致性比对。',
            copilotPrompt: '当前目标端为 Android，处于「04 本地还原」阶段。请协助通过 Unidbg/Qiling 模拟或纯脚本 + CryptoLab 本地复现签名算法，并与实抓流量做一致性验证。',
          },
          gateway: {
            title: '还原签名器发布网关',
            summary: '绑定已还原签名 Worker 与 okhttp_android TLS 指纹，一键发布可调用的 Open API 网关路由。',
            copilotPrompt: '当前目标端为 Android，处于「05 发布网关」阶段。请检查还原签名器状态、配置 okhttp_android TLS 指纹并完成网关路由上线前契约校验。',
          },
        },
      },
      web: {
        label: 'Web / H5',
        shortLabel: 'Web / H5',
        tagline: '浏览器代理 + Web Recon → JS/AST/WASM 分析 → 规则注入 Hook → Node.js 还原发布',
        hint: 'Web 端无需 ADB / Frida — 使用浏览器代理抓包 + Web Recon 定位 JS/WASM，通过规则响应注入 JS Hook 动态取证，使用 Node.js / QuickJS 本地还原并以 chrome_131 发布网关。',
        stages: {
          capture: {
            title: '浏览器代理与 Web Recon',
            summary: '通过代理捕获 XHR / Fetch / WS 流量，并在 Web Recon 中梳理页面路由、接口清单与前端 JS 资源。',
            copilotPrompt: '当前目标端为 Web / H5，处于「01 抓包/流量分析」阶段（无需 ADB/APK）。请协助分析抓取的 XHR/Fetch 流量与 Web Recon 资源，定位签名或加密接口及关键请求头。',
          },
          static: {
            title: 'JS Bundle / AST / WASM 静态分析',
            summary: '解析 Webpack/Vite 打包脚本、SourceMap、混淆 JS AST 与 WASM 模块，锁定前端签名生成逻辑。',
            copilotPrompt: '当前目标端为 Web / H5，处于「02 静态分析」阶段。请协助针对 JS Bundle / SourceMap / 混淆 AST 或 WASM 模块定位签名参数、nonce 与加解密入口。',
          },
          dynamic: {
            title: '规则 JS Hook 注入与 DevTools',
            summary: '通过 CAP Rules 响应改写注入 JS Hook 或配合浏览器 DevTools 断点，直接捕获明文、密钥与调用栈。',
            copilotPrompt: '当前目标端为 Web / H5，处于「03 动态调试」阶段。请设计 CAP Rules 响应 JS Hook 注入或 DevTools 调试方案（无需 Frida/ADB），实时打印签名入参、密钥与结果。',
          },
          restore: {
            title: 'Node.js / QuickJS 与 WASM 本地还原',
            summary: '扣取核心 JS/WASM 算法在 Node.js 或 QuickJS 中独立运行，配合 CryptoLab 校验并完成一致性验证。',
            copilotPrompt: '当前目标端为 Web / H5，处于「04 本地还原」阶段。请协助将提取的 JS/WASM 签名逻辑封装为最小补环境的 Node.js/QuickJS 脚本，并与实抓流量做一致性比对。',
          },
          gateway: {
            title: 'Node 签名器与 Chrome TLS 网关',
            summary: '接入本地 Node 签名 Provider 并绑定 chrome_131 浏览器 TLS 指纹，发布高可用 Open API 网关。',
            copilotPrompt: '当前目标端为 Web / H5，处于「05 发布网关」阶段。请协助配置 Node.js 脚本签名器、chrome_131 TLS 指纹与 Cookie/请求头模板，并验证端到端网关回放。',
          },
        },
      },
      ios: {
        label: 'iOS',
        shortLabel: 'iOS',
        tagline: 'iOS 代理抓包 → Mach-O / ObjC / Swift 分析 → Frida ObjC 绕过 → CFNetwork 网关',
        hint: 'iOS 端无需 ADB — 使用代理与描述文件 CA 抓包，在 RELab 分析 IPA/Mach-O/ObjC/Swift，用 Frida ObjC Hook 绕过 SSL 校验，经 CryptoLab 还原后以 ios_cfnetwork 指纹发布网关。',
        stages: {
          capture: {
            title: 'iOS 代理、CA 与流量分析',
            summary: '在 iOS 设备配置代理并信任 CAP 根证书，捕获 HTTPS 业务流量并识别自定义签名接口。',
            copilotPrompt: '当前目标端为 iOS，处于「01 抓包/流量分析」阶段。请协助确认 iOS 代理与 CA 描述文件信任状态，并从 HTTPS 流量中筛选携带签名或加密载荷的目标接口。',
          },
          static: {
            title: 'RELab iOS / Mach-O / ObjC / Swift',
            summary: '解析脱壳 IPA 中的 Mach-O 二进制、ObjC Selector、Swift 符号与交叉引用，定位签名实现类。',
            copilotPrompt: '当前目标端为 iOS，处于「02 静态分析」阶段。请借助 RELab iOS/Mach-O/ObjC/Swift 分析能力，追踪网络请求签名委托、CommonCrypto 调用与核心安全类。',
          },
          dynamic: {
            title: 'Frida iOS ObjC Hook 与 SSL 绕过',
            summary: '通过 Frida 附加 iOS 进程，绕过 SecTrust/AFNetworking 证书绑定并 Hook ObjC/C 签名方法。',
            copilotPrompt: '当前目标端为 iOS，处于「03 动态调试」阶段。请编写 Frida iOS ObjC Hook 与 SSL Pinning 绕过脚本，提取签名入参、密钥与中间缓冲区数据。',
          },
          restore: {
            title: 'CryptoLab 与本地脚本 / 模拟还原',
            summary: '结合 CryptoLab 与本地脚本或模拟执行复现 iOS 签名算法，验证与真机请求的一致性。',
            copilotPrompt: '当前目标端为 iOS，处于「04 本地还原」阶段。请协助在 CryptoLab 或本地脚本/模拟器中还原 ObjC/CommonCrypto/C 签名逻辑，并对比实抓流量验证一致性。',
          },
          gateway: {
            title: '发布网关（ios_cfnetwork TLS）',
            summary: '将还原签名器接入 Open API 网关并启用 ios_cfnetwork TLS 指纹，还原真实 iOS 客户端特征。',
            copilotPrompt: '当前目标端为 iOS，处于「05 发布网关」阶段。请协助绑定还原签名器与 ios_cfnetwork TLS 指纹及 iOS 请求头模板，并完成上线验证。',
          },
        },
      },
      miniapp: {
        label: '小程序',
        shortLabel: '小程序',
        tagline: '代理抓包 → wxapkg 解包侦察 → 规则 JS 注入 / Frida → wx.* 补环境与会话池网关',
        hint: '小程序端 — 通过 PC / 移动端代理抓包，解包 wxapkg 并用 Web Recon 分析 JS Bundle，使用规则 JS 注入或 Frida 调试，在 Node.js 补 wx.* 环境还原签名后接入账号/会话池网关。',
        stages: {
          capture: {
            title: 'PC / 移动端代理抓包',
            summary: '通过桌面端或手机代理捕获小程序 HTTPS 流量，梳理登录换票、会话态与签名业务接口。',
            copilotPrompt: '当前目标端为小程序（MiniApp），处于「01 抓包/流量分析」阶段。请协助分析 PC/移动端代理抓取的小程序流量，梳理登录会话、Token 刷新与签名接口。',
          },
          static: {
            title: 'wxapkg 解包与 JS Bundle 侦察',
            summary: '解包 wxapkg 主包/分包，格式化 app-service.js 并通过 Web Recon 定位 wx.request 封装与签名函数。',
            copilotPrompt: '当前目标端为小程序（MiniApp），处于「02 静态分析」阶段。请协助在解包后的 wxapkg JS Bundle 中定位 wx.request 拦截器、签名生成器与加解密模块。',
          },
          dynamic: {
            title: '规则 JS 注入 / Frida 调试',
            summary: '使用 CAP Rules 注入调试代码或通过 Frida Hook 桌面小程序宿主，实时捕获运行期签名参数。',
            copilotPrompt: '当前目标端为小程序（MiniApp），处于「03 动态调试」阶段。请提供 Rules JS 注入或 Frida 调试方案，拦截 wx.request 签名前明文、会话密钥与最终请求头。',
          },
          restore: {
            title: 'Node.js 补 wx.* 环境还原签名',
            summary: '在 Node.js 中构建轻量 wx.* 环境桩并独立运行签名算法，配合 CryptoLab 核验输出结果。',
            copilotPrompt: '当前目标端为小程序（MiniApp），处于「04 本地还原」阶段。请协助使用 Node.js 补齐最小 wx.* 环境并还原签名逻辑，结合实抓样本完成一致性验证。',
          },
          gateway: {
            title: 'Node 签名器与账号/会话池网关',
            summary: '将 Node 签名器与 CAP 账号/会话池轮转结合，对外发布高稳定性的 Open API 网关服务。',
            copilotPrompt: '当前目标端为小程序（MiniApp），处于「05 发布网关」阶段。请协助配置 Node.js 签名器、账号/会话池轮转策略与网关路由并验证回放。',
          },
        },
      },
      desktop: {
        label: '桌面 / 协议',
        shortLabel: '桌面 / 协议',
        tagline: '系统/透明代理 → r2 二进制 / Electron asar → 本地 Frida/规则 → Python/Node 签名网关',
        hint: '桌面 / 协议端 — 使用系统或透明代理抓包，用 r2 分析 ELF/PE/Mach-O 或解包 Electron asar，本地进程 Frida 或规则改写取证，使用 Python/Node/HTTP 签名器与遥测网关发布。',
        stages: {
          capture: {
            title: '系统 / 透明代理抓包',
            summary: '通过系统代理或透明 MITM 捕获桌面端、Electron 或 CLI 协议流量，识别鉴权与签名字段。',
            copilotPrompt: '当前目标端为桌面 / 协议（Desktop/Protocol），处于「01 抓包/流量分析」阶段。请协助分析系统/透明代理捕获的流量，梳理协议结构、鉴权头与签名字段。',
          },
          static: {
            title: 'r2 二进制 / Electron asar 分析',
            summary: '使用 r2 逆向 ELF/PE/Mach-O 本地二进制或解包 Electron app.asar，定位协议编解码与签名函数。',
            copilotPrompt: '当前目标端为桌面 / 协议（Desktop/Protocol），处于「02 静态分析」阶段。请协助通过 r2 分析本地二进制（ELF/PE/Mach-O）或 Electron asar，定位签名与协议序列化实现。',
          },
          dynamic: {
            title: '本地进程 Frida 与规则改写',
            summary: '直接附加本地进程运行 Frida 脚本或使用 CAP Rules 改写响应，捕获运行期密钥与协议帧。',
            copilotPrompt: '当前目标端为桌面 / 协议（Desktop/Protocol），处于「03 动态调试」阶段。请设计本地进程 Frida Hook 或 CAP Rules 拦截方案，获取签名前入参、派生密钥与明文载荷。',
          },
          restore: {
            title: 'Python / Node / HTTP 签名器还原',
            summary: '使用 Python、Node.js 或独立 HTTP 签名服务复现协议签名，并在 CryptoLab 与终端完成一致性测试。',
            copilotPrompt: '当前目标端为桌面 / 协议（Desktop/Protocol），处于「04 本地还原」阶段。请协助将协议签名还原为 Python/Node/HTTP 签名器，并通过 CryptoLab 与终端验证一致性。',
          },
          gateway: {
            title: '网关路由与实时遥测发布',
            summary: '发布 Open API 网关路由，配置限流、熔断与实时调用遥测监控，实现协议服务化交付。',
            copilotPrompt: '当前目标端为桌面 / 协议（Desktop/Protocol），处于「05 发布网关」阶段。请协助绑定 HTTP/脚本签名器、配置网关限流熔断策略并核验遥测指标。',
          },
        },
      },
    },
    copilotHint: {
      header: '当前目标端：{platform} ({id})',
      profileLine: '入口类型：{intake} | 默认 TLS 指纹：{tls} | 推荐签名引擎：{signer}',
      guidanceLabel: '端侧指引：{hint}',
      pipelineLabel: '五阶段工作流：',
      stageLine: '{order} {title} [{module}] — {tools}',
      focusStage: '当前聚焦阶段：{order} {title} — {prompt}',
    },
  },
})
