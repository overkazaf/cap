# cap

<p align="center">
  <strong>商业级 HTTP(S) MITM 抓包与移动逆向工程工作台</strong><br>
  原生桌面 GUI · 全屏交互式 TUI · Android 守护伴侣 APK · 中英双语 · LLM 友好输出
</p>

<p align="center">
  <a href="README.md">English</a> ·
  <a href="https://overkazaf.github.io/cap/">文档与预览站</a> ·
  <a href="#产品界面预览">界面预览</a> ·
  <a href="#安装与构建">安装与构建</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#命令参考">CLI / TUI 命令参考</a>
</p>

---

## 产品界面预览

> 以下界面展示采用内置 **Nordic Aurora（北欧极光）** 暗色主题与原生 **简体中文**（支持 `EN ↔ 简体中文` 与 4 套主题实时热切换）。所有演示数据均采用脱敏合成靶标（`com.novapay.client` / `api.novapay.dev` / `libnovasign.so`）。

### 桌面端逆向分析、算法仿真与 AI 自愈工作台（`cap gui`）

<p align="center">
  <img src="docs/screenshots/deeptrace-callgraph.png" alt="DeepTrace 6 泳道交互式调用图谱与节点证据检查器" width="100%">
  <br>
  <strong>DeepTrace 深度调用追踪 —— HTTP → Java → JNI → Native 全链路交互图谱</strong><br>
  <em>8 阶段实时可取消流水线，结合纯 Go DEX 字节码 XRef、6 泳道交互式 SVG 调用图（<code>入口/UI → 业务模块 → 网络/API → 加密/签名 → Native JNI → HTTP 请求</code>）、模块架构图与调用时序图；点击任意节点即可在右侧 <strong>节点证据检查器</strong> 查看符号地址、命中关键词与上下游调用链，并一键跳转 Frida Hook、仿真执行或加固审计。</em>
</p>

<p align="center">
  <img src="docs/screenshots/re-emulate-ai-heal.png" alt="Unidbg / Qiling / angr 算法仿真与多模型 AI 自动自愈闭环" width="100%">
  <br>
  <strong>算法仿真（Unidbg / Qiling / angr）+ 多模型 AI 诊断与自动自愈闭环</strong><br>
  <em>支持 ARM64/ARM/x86_64 原生算法仿真，自动匹配 JDK / Maven 缓存与独立 Qiling/angr 虚拟环境，内置 Unidbg 自动补环境助手与 Frida 运行时快照。仿真或脚本报错时，全局 <strong>AI 诊断与自愈抽屉</strong>（OpenAI / Anthropic Claude / Gemini / DeepSeek / 通义千问 / 本地 Ollama）自动完成客户端敏感信息脱敏、<code>javac</code>/AST 安全校验、Unified Diff 补丁对比及有界 ≤5 轮自愈重跑。</em>
</p>

<table>
  <tr>
    <td width="50%" valign="top" align="center">
      <img src="docs/screenshots/recon-workbench.png" alt="站点探测与 Nmap 端口扫描" width="100%"><br>
      <strong>站点探测与 Nmap 端口扫描</strong><br>
      <sub>面向授权目标的 DNS / WHOIS / 实时 TLS 1.3 证书链与 SAN 审计、45+ 技术栈与 CDN/WAF 指纹识别、<code>0–100</code> 七项安全响应头仪表盘、泛解析过滤子域名枚举（<code>subfinder</code> + CT 日志）、白名单 Nmap XML + 纯 Go 并发 TCP/Banner 扫描，以及 <em>请求流 → 一键站点探测</em>。</sub>
    </td>
    <td width="50%" valign="top" align="center">
      <img src="docs/screenshots/re-static-pro.png" alt="静态逆向分析：radare2、ELF/Mach-O/IPA、JADX Java-JNI 与符号桥接" width="100%"><br>
      <strong>静态逆向分析（radare2 · JADX↔JNI · iOS · 符号桥接）</strong><br>
      <sub>集成 <code>radare2</code> + 纯 Go ELF/Mach-O 反汇编、伪 C（<code>pdg</code>/<code>pdc</code>）与交互式只读 <code>r2&gt;</code> 控制台；支持缓存 JADX APK/DEX 工作区、静态导出与动态 <code>RegisterNatives</code> Java↔JNI 交叉关联、iOS Mach-O/IPA FairPlay <code>cryptid</code> 审计，以及 IDA Pro / Ghidra Python 符号桥接导出。</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top" align="center">
      <img src="docs/screenshots/re-exectrace-taint.png" alt="ExecTrace 执行追踪与寄存器+内存双向污点分析" width="100%"><br>
      <strong>ExecTrace 执行追踪与污点分析</strong><br>
      <sub>多格式动态指令轨迹解析（Unidbg、Frida Stalker、Qiling、Java/JNI、JSONL、Tenet），支持前向/后向寄存器与内存双向污点切片、加密常量与热点轮循环自动识别、ASLR 归一化双轨迹 Diff，以及 Tenet / JSONL / Markdown 导出。</sub>
    </td>
    <td width="50%" valign="top" align="center">
      <img src="docs/screenshots/re-defense-vmp.png" alt="加固对抗、OLLVM、VMP 与现代 TLS/mTLS 诊断" width="100%"><br>
      <strong>对抗与脱壳（OLLVM / VMP）及 TLS / mTLS 诊断</strong><br>
      <sub>纯 Go 多层加固审计，覆盖 13+ 商业加固壳、OLLVM 控制流平坦化/虚假控制流、Native/DEX VMP 解释器与 ARM64 内联 <code>SVC #0</code> 检测；按审计结果合成 Frida 反调试隐身 / 内存 DEX 脱壳 / angr 去平坦化 / VMP Stalker 脚本；内置 6 套 TLS/JA3 指纹、APK 证书与 Pin 扫描、mTLS 校验及 Flutter/Cronet 代理诊断脚本。</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top" align="center">
      <img src="docs/screenshots/re-crypto-dfa.png" alt="算法实验室与白盒 AES-128 第 9 轮 DFA 主密钥求解器" width="100%"><br>
      <strong>算法实验室与白盒 AES-128 DFA 求解</strong><br>
      <sub>34+ CyberChef 风格可编排编解码与加解密管线（自定义码表 Base64、魔改 IV MD5/SHA、纯 Go SM4 / AES / ChaCha20 / RC4）、无 Schema Protobuf 二进制 AST 解码与无损重编码，以及亚毫秒级（<code>0.31ms</code>）<strong>白盒 AES-128 第 9 轮 DFA</strong> 主密钥还原引擎与 Unidbg/Qiling 故障注入脚本生成。</sub>
    </td>
    <td width="50%" valign="top" align="center">
      <img src="docs/screenshots/gateway-pro.png" alt="生产级服务化网关 Open API 中心" width="100%"><br>
      <strong>生产级服务化网关（Open API 中心）</strong><br>
      <sub>抓包流量一键发布为标准化 <code>/gw/&lt;slug&gt;</code> REST 接口，内置代理 IP 池故障切换、虚拟/ADB 设备指纹池、多账号池（单飞 <code>401/403</code> 自动续期）、托管签名 Worker 进程池（<code>1..8</code> Unidbg/Qiling/脚本实例）、路由级 LRU 缓存、熔断器、6 套 TLS/JA3 指纹 + mTLS、Prometheus 指标、OpenAPI 3.0.3 与 Docker/Compose 一键部署导出。</sub>
    </td>
  </tr>
</table>

### 手机端 Cap 代理守护伴侣 APK（`v1.3.2`）—— 断网守护与端内实时抓包

<table>
  <tr>
    <td width="33.3%" valign="top" align="center">
      <img src="docs/screenshots/android-companion-guard.png" alt="Cap 代理守护 APK v1.3.2 守护总览页" width="100%"><br>
      <strong>守护看门狗与 CA 信任审计</strong><br>
      <sub>支持免 Root <code>WRITE_SECURE_SETTINGS</code> 与 Root VPN/iptables 双路径断网自动清理，兼容 USB <code>adb reverse</code> + <code>127.0.0.1</code> 回环兜底、一键连通性预检重连代理，以及零 Root <code>AndroidCAStore</code> + Android 14+ APEX Conscrypt 证书校验。</sub>
    </td>
    <td width="33.3%" valign="top" align="center">
      <img src="docs/screenshots/android-companion-traffic.png" alt="Cap 代理守护 APK v1.3.2 实时流量页" width="100%"><br>
      <strong>手机端实时流量查看器</strong><br>
      <sub>通过 <code>X-Cap-Token</code> 鉴权直连桌面代理回环接口，在手机端直接查看实时 <code>总流量 / Req/s / 流量大小</code> 指标、暂停/清空/配置端点，支持关键词检索与 <code>全部 / GET / POST / 4xx/5xx / HTTPS</code> 快速筛选。</sub>
    </td>
    <td width="33.3%" valign="top" align="center">
      <img src="docs/screenshots/android-companion-detail.png" alt="Cap 代理守护 APK v1.3.2 流量详情弹窗" width="100%"><br>
      <strong>三栏结构化请求详情弹窗</strong><br>
      <sub>内置 <code>概览 / 请求 / 响应</code> 三段式检查器，支持完整请求/响应头查看、Pretty JSON 高亮排版、二进制与截断标识，以及一键 <strong>复制 URL</strong> 与 <strong>复制 cURL</strong>。</sub>
    </td>
  </tr>
</table>

<details>
<summary><strong>更多界面预览 —— 抓包控制中心、Flows + 插件单页联调、多标签终端与陶瓷浅色主题</strong></summary>
<br>
<p align="center">
  <img src="docs/screenshots/flows-detail.png" alt="cap 请求流与插件单页联调工作台（Obsidian 暗黑主题）" width="100%">
  <br>
  <em>请求流 + 插件单页联调工作台 —— 左侧实时浏览抓包请求，右侧内嵌 <code>PluginWorkbench</code> 即时查看解析后的 <code>query_params</code> 变量、匹配状态并按 <code>⌘Enter</code> 运行 Python 3 / Node / Shell 脚本草稿。</em>
</p>
<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/capture-tab.png" alt="抓包控制中心" width="100%"><br>
      <strong>抓包控制中心</strong> —— 实时 KPI 看板、4 步 Android APEX 证书与代理守护看门狗
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/flows-tab.png" alt="流量检查器" width="100%"><br>
      <strong>Flows 流量检查器</strong> —— 可拖拽分屏、JSON/XML/Protobuf/Hex 与签名参数自动识别
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/terminal-tab.png" alt="多标签内嵌终端" width="100%"><br>
      <strong>工作台多标签终端</strong> —— 结构化诊断命令块，无缝执行 ADB、Frida 与 CLI 工具
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/light-zh-preview.png" alt="Porcelain 陶瓷浅色主题 + 简体中文" width="100%"><br>
      <strong>Porcelain 陶瓷浅色主题 + 原生简体中文</strong> —— 4 套主题与中英双语零延迟热切换
    </td>
  </tr>
</table>
</details>

---

## 为什么选择 cap？

现有抓包工具（Burp Suite、mitmproxy、HTTP Toolkit）大多面向 Web 安全测试，而非**移动端 App 逆向工程**。`cap` 将高性能 Go MITM 代理内核、原生 Wails 桌面工作台、无闪烁全屏 TUI 与断网自愈 Android 守护伴侣 APK 打包为单一二进制：

| 能力 | Burp Suite | mitmproxy | HTTP Toolkit | **cap** |
|------|:----------:|:---------:|:------------:|:-------:|
| CLI 自动化 | ✗ 纯 GUI | ✓ mitmdump | ✗ 纯 GUI | **✓ 彩色 CLI + `--json`** |
| 全屏交互式 TUI | ✗ | ✓ mitmproxy | ✗ | **✓ 分屏交互 (`cap tui`)** |
| 原生桌面 GUI | ✗ Java/Swing | △ mitmweb (简陋) | ✓ Electron (重) | **✓ Wails v2 + Svelte 4** |
| 全栈双语 (`EN` / `简体中文`) | ✗ | ✗ | ✗ | **✓ GUI + TUI + CLI + APK** |
| LLM/Agent 友好输出 | ✗ XML/HAR | △ HAR (冗余) | △ HAR | **✓ 精简 JSONL** |
| 多语言代码生成 | ✗ | △ curl + Python | ✗ | **✓ 5 种语言** |
| 签名参数自动识别 | ✗ | ✗ | ✗ | **✓** |
| 签名算法推理 | ✗ | ✗ | ✗ | **✓ MD5/SHA/HMAC** |
| 站点探测与 Nmap 端口扫描 | ✗ | ✗ | ✗ | **✓ DNS/WHOIS/TLS/指纹/子域名/Nmap + 原生 TCP** |
| 逆向笔记本与 APK 六步逆向引导 | ✗ | ✗ | ✗ | **✓ APK 快速体检 / 关键证据板 / `⌘J` 抽屉 / 脱敏 MD 报告** |
| 六阶段逆向与服务还原流水线 | ✗ | ✗ | ✗ | **✓ 一键 APK 自动初筛 / 5 阶段可视化 DAG / 签名一致性校验 / 仿真一键晋升网关** |
| 多模型 AI 诊断与自动自愈闭环 | ✗ | ✗ | ✗ | **✓ OpenAI/Claude/Gemini/Ollama + 隐私脱敏 + Diff + ≤5 轮自愈** |
| 静态分析与 DeepTrace | ✗ | ✗ | ✗ | **✓ 8 阶段实时 jadx / DEX / 调用图** |
| Frida 工作室与实时 Hook | ✗ | ✗ | ✗ | **✓ 服务端一键部署 / 在线热重载 / 追踪生成 Hook** |
| 原生逆向与算法仿真 (r2/Unidbg/Qiling/angr) | ✗ | ✗ | ✗ | **✓ r2/ELF/iOS Mach-O / 自动补环境 / JADX↔JNI / 符号桥接** |
| 反混淆、反调试与 VMP 逆向 | ✗ | ✗ | ✗ | **✓ 13 种加固 / OLLVM / 内联 SVC / VMP 追踪** |
| 执行追踪与污点分析 | ✗ | ✗ | ✗ | **✓ 多格式解析 / 寄存器+内存污点 / ASLR Diff / Tenet** |
| 密码学工坊与白盒 AES DFA | ✗ | ✗ | ✗ | **✓ 编解码与加密流水线 (SM4/AES/ChaCha20) / Protobuf / 第 9 轮 DFA** |
| 现代 TLS / mTLS 与证书诊断 | ✗ | △ 基础 | △ 基础 | **✓ 6 套 TLS/JA3 指纹 / APK 证书与 Pin 扫描 / mTLS / Flutter & Cronet** |
| 生产级服务化网关 (Open API) | ✗ | ✗ | ✗ | **✓ 代理/设备/账号池 / 托管 Worker 池 / 缓存 / 熔断 / Prom 与 Docker** |
| 一键连接 Android | ✗ | ✗ | △ 需装 App | **✓ ADB 直连 + 守护 APK** |
| 拔线/断网自动恢复代理 | ✗ | ✗ | △ 依赖 App | **✓ Companion 看门狗（免 Root）** |
| 证书注入 (Android 7–15) | ✗ 手动 | ✗ 手动 | ✓ | **✓ APEX Conscrypt / mount --bind / Magisk / KeyChain** |
| SSL Unpinning 脱钉 | △ 手动 | ✗ | ✗ | **✓ Frida / patch / Magisk / CodeShare** |
| 拦截规则与断点 | ✓ | ✓ 插件 | ✓ Pro | **✓ 规则改写 + 实时断点放行** |
| 请求重放 + Diff | ✓ Repeater | ✗ | ✗ | **✓ 改参重放 + 并排 Diff** |
| API 自动分组与序列回放 | ✗ | ✗ | ✗ | **✓ 路径聚类 + Token 传递** |
| 流量仪表盘 | ✗ | ✗ | ✗ | **✓ P95 / 时间线 / TLS 告警** |
| 内嵌终端 | ✗ | ✗ | ✗ | **✓ 多 Tab PTY** |
| HAR / Charles 导入 | ✓ | ✓ | ✓ | **✓** |
| WebSocket 抓取 | ✓ | ✓ | ✓ | **⧗ 实验性** |
| SSE 流抓取 | ✗ | △ | ✗ | **⧗ 实验性** |
| Protobuf 无 Schema 解码 | ✗ 插件 | △ 插件 | ✗ | **✓ 无 Schema AST 解码与无损重编码** |
| 插件系统 | ✓ BApp | ✓ addon | ✗ | **✓ 单页联调 Python/Node/Sh 工作台** |
| 单文件分发 | ✗ JVM | ✗ Python | ✗ Electron | **✓ Go 单二进制** |
| 开源免费 | ✗ ($449/年) | ✓ | △ 核心开源 | **✓ MIT** |

### 成熟度标识

- **稳定**：已有自动化测试覆盖，适合日常使用。
- **实验性**：功能已实现并具备基础测试，但协议与设备组合验证尚未全面覆盖，暂不做绝对声明。

对比表中的 `⧗ 实验性` 为保守标识，如实反映当前工程进度。

---

## 系统架构

### 系统总览

```mermaid
flowchart TB
    subgraph 客户端["客户端与国际化层 (EN / 简体中文)"]
        CLI["cap CLI<br/>(cobra + i18n)"]
        TUI["cap TUI<br/>(双缓冲全屏 ANSI)"]
        GUI["cap GUI<br/>(Wails v2 + Svelte 4)"]
        TTY["内嵌终端<br/>(多 Tab PTY)"]
    end

    subgraph 核心引擎["核心引擎"]
        PROXY["MITM 代理<br/>(goproxy + 规则/断点)"]
        STORE["Flow 存储<br/>(SQLite WAL)"]
        REPLAY["请求重放<br/>+ Diff 与序列回放"]
    end

    subgraph 分析层["分析与逆向层"]
        RECON["站点探测与端口扫描<br/>(DNS / WHOIS / TLS / 子域名 / Nmap)"]
        AI["多模型 AI 助手与自动自愈<br/>(OpenAI / Claude / Gemini / Ollama · Diff · 闭环)"]
        SIGN["签名推理<br/>(MD5/SHA/HMAC)"]
        TRACE["DeepTrace 与源码映射<br/>(jadx / DEX / 调用图)"]
        DETECT["参数检测<br/>(sign / ts / nonce)"]
        RELAB["逆向实验室与 Pro 套件<br/>(r2 / Unidbg / Qiling / angr / JADX↔JNI / iOS)"]
        CRYPTOLAB["CryptoLab 与 DFA<br/>(编解码 / SM4 / Protobuf / AES-128 DFA)"]
        TLSKIT["TLS / mTLS 诊断套件<br/>(6 套 JA3 / APK 证书 / Flutter / Cronet)"]
        DEOBF["反混淆与 VMP 引擎<br/>(加固 / OLLVM / SVC / VMP)"]
        EXECTRACE["执行追踪与污点<br/>(多格式 / 污点切片 / Diff)"]
    end

    subgraph 服务层["服务化网关与集成中心"]
        GW["Open API HTTP 网关<br/>(:9090 / 缓存 / 熔断 / Prom / Docker)"]
        POOLS["代理 / 设备 / 账号池<br/>(单飞自动续期 / TLS+mTLS)"]
        SIGNERS["可插拔签名器与托管 Worker 池<br/>(HMAC / 脚本 / HTTP / 1-8 托管实例 / Frida)"]
    end

    subgraph 导出层["导出层"]
        CODEGEN["代码生成<br/>(curl/py/go/java/js)"]
        AGENT["Agent 导出<br/>(精简 JSONL)"]
    end

    subgraph 抓取层["流式协议层 (实验性)"]
        WS["WebSocket<br/>帧解析"]
        SSE["SSE 流<br/>解析"]
    end

    subgraph 设备层["Android 设备与守护层"]
        ADB["Android ADB<br/>(代理 + 三策略证书)"]
        GUARD["Cap 代理守护 APK<br/>(ProxyGuardService 看门狗)"]
    end

    subgraph 脱钉层["Frida 工作室与 SSL Unpinning"]
        FRIDA["Frida 工作室与 Bridge<br/>(服务端部署 / 热重载 / 动态 Hook)"]
        PATCH["APK 补丁<br/>(NSConfig)"]
        CODESHARE["CodeShare<br/>(指纹 → 脚本)"]
    end

    CLI --> PROXY
    TUI --> PROXY
    TUI --> STORE
    GUI --> PROXY
    GUI --> TTY
    PROXY --> STORE
    PROXY --> WS
    PROXY --> SSE
    WS --> STORE
    SSE --> STORE
    STORE --> CODEGEN
    STORE --> AGENT
    STORE --> SIGN
    STORE --> REPLAY
    STORE --> GW
    STORE --> RECON
    AI --> RELAB
    AI --> FRIDA
    TRACE --> STORE
    TRACE --> FRIDA
    TRACE --> RELAB
    TRACE --> DEOBF
    RELAB --> EXECTRACE
    RELAB --> CRYPTOLAB
    DEOBF --> FRIDA
    DEOBF --> TLSKIT
    GW --> POOLS
    GW --> SIGNERS
    GW --> TLSKIT
    SIGNERS --> RELAB
    SIGNERS --> FRIDA
    DETECT --> STORE
    ADB --> PROXY
    ADB --> GUARD
    ADB --> FRIDA
    ADB --> PATCH
    ADB --> POOLS
    CODESHARE --> FRIDA

    style 客户端 fill:#1e3a5f,color:#fff
    style 核心引擎 fill:#14532d,color:#fff
    style 分析层 fill:#7c2d12,color:#fff
    style 服务层 fill:#1e40af,color:#fff
    style 导出层 fill:#581c87,color:#fff
    style 抓取层 fill:#7f1d1d,color:#fff
    style 设备层 fill:#164e63,color:#fff
    style 脱钉层 fill:#713f12,color:#fff
```

### 数据流

```mermaid
sequenceDiagram
    participant 手机 as Android 设备 + Cap 代理守护 APK
    participant 代理 as cap MITM 代理
    participant 存储 as SQLite (WAL)
    participant 检测 as 参数检测器
    participant 推理 as 签名推理
    participant 视图 as GUI / TUI / 导出器

    手机->>代理: HTTP/HTTPS 请求（看门狗每 3 秒心跳探测）
    代理->>代理: 规则/断点拦截与 MITM 解密
    代理->>存储: 保存 Flow
    代理->>手机: 转发上游并返回响应
    代理-->>存储: 更新 Flow（响应体与耗时）

    存储->>检测: 分析参数
    检测-->>存储: 标记 sign_params

    存储->>推理: 跨请求分析签名值
    推理-->>存储: 推测算法并暴力校验

    存储->>视图: 实时推送 / cap tui / cap export
    视图-->>视图: 桌面检查器 / cURL / Python / JSONL
```

---

## 核心功能

### 商业级原生桌面 GUI（`cap gui`）

基于 Wails v2 + Svelte 4 构建的单文件原生桌面工作台（无 Electron 内存开销）：

- **桌面工作台外壳与体验**：
  - **4 套精致主题**：**Obsidian 曜石暗黑**（默认）、**Porcelain 陶瓷浅色**、**Mocha** (Catppuccin) 与 **Nord**，配合 1px 精细描边、语义层级表面色与等宽 `tabular-nums` 指标排版。
  - **全局命令面板（`⌘K` / `Ctrl+K`）与快速笔记抽屉（`⌘J` / `Ctrl+J`）**：一键跳转 15 大聚焦工作区、任意逆向子视图、启停/暂停代理、切换主题以及实时热切换 `EN ↔ 简体中文`，在任意工作区随时按 `⌘J` 滑出 **快速逆向笔记与证据抽屉**。
  - **可折叠左侧导航栏（`⌘B`）**：按 **流量抓包 / 逆向分析 / 服务集成 / 系统工具** 4 大分组组织，支持 `⌘1–9` / `⌘0` / `⌘,` 快捷键直达工作区，实时展示代理、站点探测扫描、Frida 注入、仿真任务与服务网关活跃标识，顶部集成 **快速笔记与当前案例胶囊**、实时代理状态胶囊与 `EN / 中文` 切换按钮，内置全局 **AI 智能诊断与自愈抽屉**，底部配备 IDE 风格状态栏。
- **15 大聚焦工作区（告别超级标签页与双层嵌套 Tab）**：
  - **流量抓包**：
    1. **Capture 抓包控制（`⌘1`）**：4 指标 KPI 实时看板（`req/s` + 吞吐带宽、总流量/字节数、活跃主机 + 平均/P95 延迟、错误率 + TLS 告警）、4 步向导式 Android 接入卡片（`ADB 设备` → `CA 证书` → `Cap 代理守护` → `代理路由`）、域名作用域过滤、Frida 服务端快捷启停与一键跳转 Frida 工作室，以及活动日志 / 活跃主机 / TLS 告警多标签控制台。
    2. **Flows 请求流（`⌘2`）**：多维过滤工具栏（`/` 聚焦、主机自动补全、方法/状态码/内容类型胶囊、平铺与 API 分组视图）、可拖拽横向/纵向 `SplitPane`、键盘导航（`↑/↓`/`j/k`、`Esc`）、多标签详情检查器（`Params`、`Req/Resp Headers`、`Req/Resp Body` 支持 JSON / XML / Protobuf / Hex 及内联搜索、`Raw`、`Timing`、`Export` 一键生成 cURL/Python/Go/Java/JS/Agent JSONL）、改参重放、并排 Flow Diff、签名分析、**一键发布到服务网关**、**一键站点探测** 与 **一键记入笔记**、HAR/Charles 导入、原生回环 **MJPEG 设备投屏**（`Fast` / `scrcpy`，实时 FPS 与拖拽滑动），以及右侧内置 **插件调试（`PluginWorkbench`）** 模式实现单页无缝联调。
    3. **Rules 拦截规则（`⌘3`）**：分屏规则管理 + 实时**挂起断点队列**（支持编辑后放行 / Mock 返回 / 丢弃 403），涵盖 6 类动作、优先级排序及正则/路径校验。
    4. **Plugins 分析插件（`⌘4`）**：可脚本化分析插件工作台与单页联调器（本地 `~/.cap/plugins/*.json` 自动热重载），支持 `python3` / `node` / `sh` / `builtin` 运行时、实时解析 `query_params` 与流变量检查器（点击即插代码片段）、实时 `stdin JSON` 预览、`命中当前请求` 实时匹配指示（支持查询字符串与通配符 `*`）、`⌘Enter` 免保存即刻运行草稿、草稿报错一键 **AI 修复**、实时流量自动触发及实时执行日志面板。
  - **逆向分析**：
    5. **RE Notebook 案例与笔记（侧边栏 / `⌘K` · 抽屉 `⌘J`）**：面向**“只有一个 APK 怎么上手”**的逆向案例工作台与 **6 步 APK 实战路线图**，内置纯 Go APK 快速体检（SHA-256、DEX 数量、ABI 架构、原生 `.so` 识别与二进制 AXML 包名提取），支持一键联动跳转并自动带入目标 APK / `.so` / 包名 / 域名到对抗与脱壳、静态分析、深度追踪、Frida、仿真与追踪及服务网关；集成 **关键证据板**（`address` / `symbol` / `api` / `key` / `secret` / `hook` / `ioc`）、Markdown **调查笔记**、跨工作区一键 **记入笔记** 以及 **自动脱敏 Markdown 调查报告导出**（`~/.cap/reports/<case>.md`）。
    6. **Site Recon 站点探测（侧边栏 / `⌘K`）**：合规授权的站点信息探测与资产盘点工作台，内置 5 个单层标签页 —— **域名分析**（纯 Go DNS 记录、CDN/WAF 识别、WHOIS、实时 TLS 证书链与 SAN 校验）、**站点指纹**（HTTP 重定向链、45+ 技术栈/CDN/WAF 指纹、`0–100` 七项安全响应头审计、`/robots.txt` · `/sitemap.xml` · `/.well-known/*` · Favicon SHA-256）、**子域名**（`subfinder` + 被动 CT 日志 + 泛解析过滤 DNS）、**端口扫描**（白名单 Nmap XML 包装器 + 内置纯 Go 并发 TCP/Banner 扫描器，带 `/24` CIDR 护栏与实时日志控制台）及 **扫描历史**（`~/.cap/recon-history/*.json`），同时支持已抓包主机快选、一键 **记入笔记** 与报错 **AI 诊断**。
    7. **DeepTrace 深度追踪（`⌘5`）**：8 阶段实时可取消追踪流水线，支持纯 Go DEX 字节码交叉引用（XRefs）、3 视角交互式 SVG 调用图、一键 **填入当前案例 APK** 与 APK/JADX 缓存复用，并支持从综合报告、模块卡片与 Native `.so` 符号**一键跳转 Frida Hook、仿真与追踪、加固保护审计或记入笔记**。
    8. **Static RE 静态分析（`⌘6`）**：单层顶部栏聚焦 **Native / r2 · iOS**（radare2 + 纯 Go ELF 兜底、iOS Mach-O/IPA FairPlay `cryptid` 与 ObjC 审计、Unidbg iOS 模板、iOS Stealth 及 **IDA Pro / Ghidra / JSON 符号桥接**）与 **JADX · Java↔JNI**（缓存 APK/DEX 反编译工作区、全文检索与静态/动态 `RegisterNatives` 交叉关联）。
    9. **Frida 动态（`⌘7`）**：全流程 Frida 逆向工作台，覆盖 `frida-server` 全生命周期（自动识别设备 ABI、GitHub Release 一键下载或本地 `.xz` 推送、防检测重命名、自定义端口与 `adb forward`、宿主与设备版本一致性校验）、零额外 CGO 的内置 Python Frida Bridge（自动降级 `frida-cli`）、可搜索进程/应用选择器、`Spawn (-f)` / `Attach` 注入、**无需重启 App 的在线脚本热重载（`⌘R`）**、报错一键 **AI 修复脚本**、结构化 `send()` JSON 事件卡片与 JSONL 导出、7 套内置实战模板 + `~/.cap/frida-scripts/` 磁盘热重载、CodeShare 与应用指纹检索，以及 **DeepTrace 一键合成 Hook**。
    10. **Emulate & Trace 仿真与追踪（`⌘8`）**：聚焦算法仿真与动态执行追踪，整合 **Unidbg · Qiling · angr**（内置 **Unidbg 自动补环境助手**、**Frida 环境快照**、**一键 AI 诊断修复与有界 ≤3 轮 AI 自动自愈闭环**、实时日志流、`~/.cap/re-projects/*.json` 持久化、JDK 优先匹配 / Maven Classpath 缓存与 Qiling/angr 独立 Python 虚拟环境）与 **ExecTrace · 污点**（多格式轨迹解析、寄存器与内存双向污点切片、加密常量识别、ASLR 归一化差分与 Tenet 导出）。
    11. **Deobf & TLS 对抗与脱壳（侧边栏 / `⌘K`）**：单层顶部栏直达 **保护审计**（13 种商业加固、OLLVM、VMP、ARM64 内联 `SVC #0`）、**对抗脚本**（反调试/脱壳/反混淆生成器）、**VMP 追踪分析** 与 **TLS · 证书 · 代理对抗**（APK 证书与 Pin 扫描、mTLS 校验、6 套 JA3 指纹、Flutter/Cronet/mTLS 兼容诊断脚本）。
    12. **Crypto & DFA 算法实验室（侧边栏 / `⌘K`）**：单层顶部栏直达 **编解码与加密管线**（CyberChef 风格 Base64/SM4/AES/ChaCha20/RC4/XOR 组合管线 + 自动识别）、**Protobuf Wire 解析**（无 Schema AST 解码与无损重编码）与 **白盒 AES-128 DFA 还原**（第 9 轮主密钥求解器 + Unidbg/Qiling 故障注入脚本生成）。
  - **服务集成**：
    13. **Gateway 服务网关（`⌘9`）**：生产级 Open API HTTP 服务化网关（默认 `:9090`），将逆向完成的移动端接口一键封装为高可用 REST 服务 —— 支持抓包流量一键发布、实时路由测试器、API Key 鉴权、路由级限流、**路由级 TTL 缓存**、**熔断器（Circuit Breaker）**、**6 套 TLS/HTTP2 指纹 + JA3 + mTLS 校验**、OpenAPI 3.0.3 导出、**代理 IP 池**、**设备指纹池**（虚拟预设 + ADB 同步）、**多账号 / 会话池**（单飞 401/403 自动续期）、**托管签名 Worker 进程池**（`1..8` 实例健康探活与自动重启）、**可插拔签名器**（测试失败一键 **AI 修复**）、**Prometheus `/metrics/prometheus`** 指标面板、**Docker / Compose** 无头部署导出及实时调用日志。
  - **系统工具**：
    14. **Terminal 终端（`⌘0`）**：多 Tab 暗色 PTY 终端（`⌘T` / `⌘W` / `Ctrl+Tab` / `Ctrl+L`），内置 `adb`、`frida`、`curl` 常用诊断快捷指令。
    15. **Settings 偏好设置（`⌘,`）**：分栏配置外观与显示语言（`English` / `简体中文`）、代理与证书、Android / Frida 运行环境、逆向工具链路径（`r2`、`java`、`mvn`、`unidbg`、`python3`、独立的 `qiling` / `angr` Python 虚拟环境与 `qiling rootfs`）、**站点探测工具链（`nmap`、`subfinder`、`whois`、`dig`）** 与默认网关地址、**AI 助手**（多模型预设、`0600` 本地密钥隔离、隐私脱敏与自愈护栏）、导出与存储、快捷键速查及关于/诊断信息。

| 快捷键 | 工作区 | 分组 |
|--------|--------|------|
| `⌘1` / `⌘2` / `⌘3` / `⌘4` | 抓包控制 · 请求流 · 拦截规则 · 分析插件 | 流量抓包 |
| `⌘5` / `⌘6` / `⌘7` / `⌘8` | 深度追踪 · 静态分析 · Frida 动态 · 仿真与追踪 | 逆向分析 |
| 侧边栏 / `⌘K` | 案例与笔记 · 站点探测 · 对抗与脱壳 · 算法实验室 | 逆向分析 |
| `⌘9` | 服务网关 | 服务集成 |
| `⌘0` / `⌘,` | 终端 · 偏好设置 | 系统工具 |
| `⌘K` / `⌘J` / `⌘B` | 全局命令面板 · 快速笔记抽屉 · 折叠/展开侧边栏 | 外壳导航 |

### 全屏交互式 TUI 与命令行体验（`cap tui` / `cap start --tui`）

无闪烁双缓冲全屏 ANSI 终端界面（基于 DEC 同步输出 + 备用屏幕 + 退出安全还原终端状态），自适应宽屏（`≥110` 列）与上下分屏布局：

```bash
cap start --tui                      # 在交互式 TUI 内启动实时 MITM 代理
cap tui                              # 交互式浏览与检查已保存的 SQLite 流量
cap tui --live -a 0.0.0.0:8080       # 监听全网卡并实时流式展示
cap tui -f 'm:POST s:4xx' --light    # 带初始过滤条件 + Porcelain 浅色主题启动
cap tui --lang zh                    # 直接以简体中文界面启动
```

| 快捷键 | 功能说明 |
|--------|----------|
| `↑` / `↓` 或 `j` / `k` | 切换流量列表项或滚动右侧详情 |
| `Tab` / `Shift+Tab` | 在流量列表与详情面板之间切换焦点 |
| `1` – `6` | 切换详情标签：`1` 概览 · `2` 请求 · `3` 响应 · `4` 请求头 · `5` 耗时 · `6` cURL/代码 |
| `l` | 在标签 `6` 中循环切换导出语言（`curl` / `python` / `go` / `java` / `js`） |
| `/` | 打开实时过滤栏（支持 `m:POST s:4xx h:api.example.com !static`） |
| `m` / `e` / `c` | 循环筛选 HTTP 方法 / 仅看错误（`4xx`/`5xx`）/ 清空过滤 |
| `f` / `p` | 开关自动跟随最新请求 / 暂停实时流 |
| `z` | 最大化当前焦点面板 |
| `r` | 异步重放当前选中请求 |
| `y` / `x` | 复制 cURL 到剪贴板 / 导出流量到文件 |
| `R` / `d` | 重载 SQLite 数据库 / 删除当前流量 |
| `t` | 即时切换 **Obsidian 暗黑** ↔ **Porcelain 浅色** 主题 |
| `L` | 即时热切换 **`EN` ↔ `简体中文`**（严格对齐双宽 CJK 表格边框） |
| `?` / `q` / `Ctrl+C` | 打开快捷键帮助弹窗 / 干净退出 |

**机器可读输出保证**：`--json`、`--format json`、`cap export`、`cap unpin script`、`NO_COLOR=1` 及非 TTY 管道输出始终保持纯净无 ANSI 颜色转义，方便直接接入脚本与 AI 工作流。

### 全链路多语言支持（`EN` / `简体中文`）

- **桌面 GUI**：可通过顶部栏 `EN / 中文` 切换胶囊、底部状态栏、`⌘K` 命令面板或“设置 → 语言”实时热切换，无需重启并自动持久化。
- **交互式 TUI 与 CLI**：自动按 `CAP_LANG` > `LC_ALL` > `LC_MESSAGES` > `LANG` 检测系统语言，可通过全局持久化参数 `--lang en|zh` 覆盖，或在 TUI 内按 `L` 一键切换。
  - *注*：`cap export` 命令上的 `-l` / `--lang` 参数用于指定生成代码的编程语言（`curl`、`python`、`go`、`java`、`js`、`all`）。
- **Android 守护伴侣 APK**：内置 Android 原生双语资源（`Cap Guard` / `Cap 代理守护`），自动跟随手机系统语言显示。

### 强化版 Android 抓包与 Cap 代理守护伴侣 APK（`v1.3.2`）

让抓包后的手机**永不因为拔掉数据线、切 Wi-Fi 或桌面端意外退出而断网**。

`cap` 将一个轻量、零第三方依赖、纯 Android SDK 离线编译签名的守护伴侣 APK（`com.overkazaf.cap.companion`，`v1.3.2`，`minSdk=24`，`targetSdk=34`）直接嵌入 Go 二进制（`internal/android/bin/cap-companion.apk`）：

- **无感自动部署与 USB `adb reverse` 回环兜底**：执行 `cap android connect`（可用 `--no-companion` 跳过）或在 GUI 点击连接时自动安装并拉起守护服务；同时支持 Wi-Fi 局域网代理与 USB `adb reverse`（`127.0.0.1:8080`）本地回环隧道，隔离网络环境下也能稳定抓包。
- **免 Root 自主清理代理与一键预检重连**：连接时通过 ADB 自动授予 `WRITE_SECURE_SETTINGS` 与后台/电池白名单 —— **无需 Root 权限**即可由手机端自主还原系统代理；内置「重试连接代理」按钮，写入系统代理前自动探测桌面端连通性，防止误配导致断网。
- **前台心跳看门狗（`ProxyGuardService`）**：每 3 秒主动探测 `proxy_host:proxy_port` 连通性。连续失败 3 次、拔掉 USB（`ACTION_POWER_DISCONNECTED`）、设备重启（`BootReceiver`）或点击通知栏**「恢复网络」**按钮时，自动清除全局 `http_proxy`（在 Root `--vpn` 模式下同时清理 `cap-redir` 与 iptables 规则），并弹出「代理已自动清理，网络已恢复」通知。
- **零 Root `AndroidCAStore` 与 Android 14+ APEX 证书审计**：
  - **Root 设备**：支持 HTTP Toolkit 方案的 Android 14+ APEX Conscrypt 命名空间注入（`mount --bind` + `TRUST_STORE_CHANGED` 实时重载信任库）、Android 10–13 `mount --bind`、Magisk 持久化模块与 Android 9 及以下 `/system` 重挂，并提供 `cap android cert --check` 验证与 `--remove` 移除。
  - **非 Root 设备**：内置 `CertInspector` 免 Root 校验 `AndroidCAStore` 与 APEX Conscrypt 信任状态及 SHA-256 指纹，并通过 `MainActivity` 一键调起系统 `KeyChain` 安装 `/sdcard/Download/cap-ca.crt`。
- **手机端 Token 鉴权实时流量查看器与三栏详情弹窗**：原生双标签工作台（`守护 | 流量`）通过自动同步的 `X-Cap-Token` 直连桌面代理回环接口，实时展示 `总流量 / Req/s / 流量大小` 指标，支持暂停/清空/自定义端点、关键词检索与 `全部 / GET / POST / 4xx/5xx / HTTPS` 筛选；点击任意请求即可打开 `概览 / 请求 / 响应` 三栏详情弹窗，支持 Pretty JSON 排版、完整 Header 检查及一键**复制 URL** / **复制 cURL**。
- **桌面端自动收尾**：`cap start --auto-disconnect`、`cap tui --live --auto-disconnect` 以及桌面 GUI 的 `StopProxy()` / `App.Shutdown()` 都会在停止代理前自动断开并恢复已追踪的 Android 设备。

### Frida 动态逆向工作室（`cap frida` 与桌面端 `⌘7`）

零额外 CGO 依赖的端到端 Android Frida 动态插桩工作流，打通服务端部署、实时热重载与 DeepTrace 动态验证闭环：

```bash
cap frida status                                           # 检测宿主机 Python Bridge / frida CLI 与设备 frida-server 状态
cap frida deploy --start --name hluda-srv                  # 自动下载匹配 ABI/版本、防检测重命名并启动
cap frida ps                                               # 枚举设备应用与运行中 PID（Bridge → frida-ps → ADB）
cap frida scripts                                          # 查看 7 套内置实战模板与 ~/.cap/frida-scripts/ 自定义脚本
cap frida run --pkg com.example.app --spawn \
  --script builtin:crypto-sign-tracer                      # 实时流式输出结构化 send() Hook 事件
```

- **Server 全生命周期与防检测部署**：单次批量 ADB 探针自动识别 CPU ABI（`arm64`/`arm`/`x86_64`/`x86`）、Root 权限、运行 PID/端口与宿主/设备版本一致性（`match` / `minor_diff` / `major_mismatch`）；支持从 GitHub Releases 自动下载缓存（`~/.cap/frida-cache/`）或推送本地 `.xz`/二进制文件，支持防检测重命名与自动 `adb forward`。
- **内置 Python Frida Bridge + CLI 自动降级**：自动探测本机 Python 3 / venv / conda / pipx 环境（也可在 Frida 工作室或偏好设置中自定义路径），支持结构化 `send()` JSON 事件卡片、二进制 Hex 预览、Spawn 暂停/继续与**在线脚本热重载（`⌘R`）**，无 Python `frida` 模块时自动降级兼容 `frida` CLI。
- **内置实战脚本库与 CodeShare**：预置 7 套常用模板（14+ 通用 SSL Unpin、防 Root/防 Frida 隐身绕过、OkHttp3/URLConnection 追踪、MD5/SHA/HMAC/AES 签名加解密追踪、JNI `RegisterNatives` & `dlopen` 追踪、SharedPreferences/SQLite 监控、动态类浏览器），支持 `~/.cap/frida-scripts/*.json` 磁盘热重载、CodeShare 社区检索与应用特征指纹推荐。
- **DeepTrace → Frida 闭环联动**：在 DeepTrace 报告页、模块卡片或 Native `.so` 列表点击「一键 Frida Hook」，自动合成含安全 Overload 包装与 `dlopen` 延迟注入的 JS 脚本并直达 Frida Studio 运行验证。

### 静态分析与算法仿真（`cap re` 与桌面端 `⌘6` / `⌘8`）

无需切换多个外部工具，在 `cap` 内一站式完成 `.so`/ELF/Mach-O 静态分析与跨平台算法仿真：

```bash
cap re status                                              # 探测 r2、JDK/Maven/Unidbg 及独立 Qiling/angr 虚拟环境
cap re run -e unidbg -f ./SignerHarness.java --apk app.apk # 直接从 CLI 运行 Unidbg/Qiling/angr/r2 任务
cap re analyze ./libsign.so --func Java_com_app_sign       # 静态分析 + 指定函数反汇编 / 伪 C / 交叉引用
cap re r2 ./libsign.so "iI;iEj"                            # 安全执行只读 radare2 命令
cap re gen -e unidbg --apk app.apk --so libsign.so \
  --class com/app/Signer --method sign --http-server       # 一键生成 Unidbg 仿真工程（可选内置 HTTP 签名服务模式）
```

- **宿主工具链自动发现与缓存**：支持 JDK 优先协同匹配（自动配对同目录 `java` / `javac` / `JAVA_HOME`）、Unidbg Maven Classpath 本地缓存与 `~/.m2` 离线回退，以及 Qiling（`--qiling-python`）与 angr（`--angr-python`）独立 Python 虚拟环境隔离探测，避免依赖冲突。
- **radare2 静态分析 + 纯 Go ELF 自动兜底**：解析架构、安全缓解措施（`PIE` / `NX` / `Canary` / `RELRO`）、函数列表、动态导入导出、字符串、交叉引用、反汇编与伪 C（`pdg`/`pdc`）；未安装 `r2` 时自动降级至纯 Go `debug/elf` 扫描引擎。
- **Unidbg · Qiling · angr 算法仿真与符号执行**：内置实战起步模板、参数化生成器与 `cap re run` 命令行/桌面端可取消实时任务流，支持 `~/.cap/re-projects/*.json` 持久化。
- **DeepTrace → RE Lab 联动闭环**：在 DeepTrace 报告页或 Native `.so` 卡片点击「在逆向实验室仿真」，自动携带 APK、`.so`、JNI 符号与样本入参合成可运行脚本。

### RE Pro 套件 — 自动补环境、JADX↔JNI、符号桥接与 iOS（`cap repro` 与桌面端 `⌘6` / `⌘8`）

面向 Android 与 iOS 原生逆向的商业级效率扩展套件：

```bash
cap repro autostub --file ./unidbg.log -o AutoStubs.java   # 解析 Unidbg 报错日志 → 生成 Java AbstractJni/IOResolver/SysProp 补丁
cap repro env-snapshot --pkg com.acme.app -o snapshot.js   # 生成 Frida Android 运行时环境快照脚本供 Unidbg 复用
cap repro jadx ./target.apk --link-so ./libsign.so --json  # 反编译 APK/DEX 工作区并自动关联 Java <-> JNI 符号
cap repro symbols --in ./symbols.json -f ida -o apply.py   # 将 SymbolBundle 导出为 IDAPython、Ghidra Python 或 JSON
cap repro ios ./Target.ipa --json                          # 纯 Go 静态审计 Mach-O / Fat Mach-O / IPA 与 FairPlay 加密
cap repro ios-harness --binary ./Target --objc-class Signer --objc-selector sign:
cap repro ios-stealth --bundle-id com.acme.ios -o ios_stealth.js
```

- **Unidbg 自动补环境助手与 Frida 环境快照**：自动解析 Unidbg 日志中缺失的 JNI 回调、Java 类、文件路径、系统属性与依赖库，一键合成可粘贴的 Java `AbstractJni` / `IOResolver` / `SystemPropertyHook` 代码片段及配套 Frida 环境快照采集脚本。
- **JADX 反编译工作区与 Java↔JNI 交叉关联**：本地缓存反编译结果（`~/.cap/jadx-cache`），支持类树浏览、源码查看、不区分大小写全文检索，并结合静态 `.so` 导出与 Frida `RegisterNatives` 动态日志解析 Java 与 Native 方法映射。
- **IDA Pro / Ghidra / JSON 符号桥接**：支持导入校验 `SymbolBundle` JSON 注释/符号包，并导出确定性的 IDAPython 或 Ghidra Python 脚本。
- **iOS Mach-O / IPA 静态分析与脚本生成**：纯 Go 解析单架构/通用 Fat Mach-O 与 `.ipa` 归档，审计 `Info.plist`/ATS 配置、FairPlay `cryptid` 加密状态、PIE/NX/ARC/Canary 缓解措施、动态库/Framework 依赖及 ObjC 类与选择器，并支持生成 Unidbg `DarwinEmulatorBuilder` iOS 仿真模板与 Frida iOS 隐身诊断脚本。

### CryptoLab 密码学工坊与白盒 AES-128 DFA（`cap crypto` 与桌面端 算法实验室）

内置 CyberChef 风格可编排编解码/加解密流水线、无 Schema Protobuf 编辑器与白盒 AES-128 第 9 轮差分故障分析（DFA）求解器：

```bash
cap crypto ops --json                                      # 列出全部可编排编解码、哈希、加解密与 Protobuf 算子
cap crypto identify "SGVsbG8gV29ybGQ=" --json              # 自动识别编码格式、魔数头、JWT 声明、信息熵并推荐配方
cap crypto run --op sm4_encrypt -p mode=ecb -p key=<32-hex> -i "hello" --output-format hex
cap crypto protobuf --decode "08 96 01 12 05 68 65 6c 6c 6f"
cap crypto dfa --valid <32-hex> --fault-file ./faults.txt --plaintext <32-hex>
cap crypto dfa-script -e unidbg --binary ./libwb.so --hook-addr 0x12a40 -o WhiteboxDFA.java
```

- **可编排加密与编解码流水线**：支持 Base64（含自定义 64 字符魔改码表）、Base32、Hex、URL、Gzip/Zlib/Deflate、XOR 与单字节 XOR 爆破、自定义 IV 的 MD5/SHA-256、HMAC，以及纯 Go 实现的 **SM4**、**AES**（ECB/CBC/CTR/GCM）、**ChaCha20** 与 **RC4**，提供逐步骤中间态查看与负载自动识别。
- **无 Schema Protobuf 二进制检查器**：无需 `.proto` 定义即可将 Hex/Base64 Protobuf 线缆数据解码为可编辑嵌套 AST，并支持无损重编码回 Hex/Base64。
- **白盒 AES-128 第 9 轮 DFA 求解器**：从第 9 轮单字节故障密文中还原第 10 轮子密钥并逆推 AES-128 主密钥（可选明文校验），同时支持生成 Unidbg（Java）与 Qiling（Python）故障注入脚本。

### 现代 TLS / mTLS 与本地代理兼容诊断（`cap tls` 与桌面端 对抗与脱壳 / `⌘9`）

纯 Go TLS 指纹档案库、APK 证书与 Pin 审计、mTLS 密钥对校验及本地代理诊断脚本生成：

```bash
cap tls profiles                                           # 列出 6 套精选 TLS/HTTP2 指纹档案与 JA3 哈希
cap tls ja3 chrome_131 --json                              # 计算指定 TLS 档案的确定性 JA3 摘要
cap tls scan-apk ./target.apk --json                       # 纯 Go 扫描 APK 内的 X.509 证书、密钥库与 Pin 配置
cap tls validate-mtls --cert ./client.pem --key ./client.key
cap tls flutter --offset 0x5a1230 --proxy 127.0.0.1:8080 -o flutter_debug.js
cap tls cronet --pkg com.acme.app -o cronet_h2.js          # 生成 Cronet QUIC→HTTP/2 与 OkHttp 代理兼容脚本
cap tls mtls-observer --pkg com.acme.app -o mtls_obs.js    # 生成只读 KeyStore/SSLContext 元数据观察脚本
cap tls curl-impersonate --json                            # 探测宿主机 PATH 中的 curl-impersonate 二进制
```

- **6 套精选 TLS / HTTP2 指纹档案**：内置 `go_default`、`chrome_131`、`safari_17`、`firefox_132`、`okhttp_android` 与 `ios_cfnetwork`，提供确定性 JA3 摘要、`curl-impersonate` 宿主机探测并与服务网关路由无缝打通。
- **APK 证书 / Pin 扫描器与 mTLS 校验**：支持解析纯文本及二进制 AXML 格式 `network_security_config.xml`，扫描 APK 内嵌 PEM/DER 证书、BKS/JKS/PKCS12 密钥库与公钥 Pin，并校验 PEM 客户端证书与私钥对（匹配性、证书链长度、ClientAuth EKU、有效期）。
- **本地代理兼容诊断模板**：一键生成 Flutter 本地代理调试、Cronet QUIC 回退 HTTP/2 及严格只读的 mTLS KeyStore/SSLContext 观察 Frida 脚本。

### 反混淆、反调试与 VMP 逆向套件（`cap deobf` 与桌面端 对抗与脱壳）

自动化识别移动端加固与反调试保护，并按扫描结果合成可组合绕过与反混淆脚本：

```bash
cap deobf scan ./target.apk                                # 审计 13 种加固壳、OLLVM、VMP 与 ARM64 内联 SVC #0
cap deobf stealth --scan ./target.apk --pkg com.app -o stealth.js
cap deobf unpack --pkg com.app -o unpack.js                # 生成 Frida 内存脱壳 DEX Dump 脚本
cap deobf ollvm --so ./libsec.so --addr 0x1a400            # 生成 angr OLLVM 控制流平坦化还原与补丁脚本
cap deobf vmp --mode stalker --so libvmp.so --entry JNI_OnLoad
cap deobf vmp-trace ./vmp.log --base 0x7000000000          # 分析 VMP 执行轨迹：分发器、Handler 与外部调用
```

- **APK / ELF 保护审计扫描器**：纯 Go 静态扫描引擎，覆盖 **13 种商业加固壳**（360 加固、腾讯乐固、梆梆、爱加密、百度、阿里、顶象、娜迦、几维、Virbox 等）、**OLLVM** 控制流平坦化（CFF）/ 虚假控制流（BCF）/ 指令替换（SUB）、**VMP** 解释器特征、反调试符号与 **ARM64 内联 `SVC #0`** 系统调用扫描。
- **可组合隐身与脱壳生成器**：支持按扫描报告自动定制 Frida 反调试/反 Frida 隐身脚本（`TracerPid` / `/proc/self/maps`、`ptrace` / 信号屏蔽、内联 ARM64 `SVC` 补丁及 dry-run 模式、时序 / `inotify`、Java 调试检测）、内存 DEX 脱壳、OLLVM CFF 还原（`angr`）、字符串解密（Qiling / Unidbg）与 Java 反混淆脚本，并支持一键推送至 Frida Studio 或逆向实验室执行。
- **VMP 动态追踪与分析**：一键生成 Frida Stalker、`RegisterNatives` 与 Unidbg VMP 采集脚本，并对原始轨迹日志执行分发器（Dispatcher）、Handler 分布、热点基本块与外部 API 调用聚合分析。

### 动态执行追踪与污点分析引擎（`cap exectrace` 与桌面端 `⌘8`）

面向 Native 与 JNI 算法还原的多格式执行轨迹解析、污点切片与差分分析引擎：

```bash
cap exectrace import ./sign.trace --format auto --base 0x7000000000
cap exectrace taint --session <id> --direction backward --seq 4200 --reg x0
cap exectrace diff <sessionA> <sessionB> --max-divergences 25
cap exectrace collect --kind stalker --module libsign.so --symbol Java_com_app_sign
cap exectrace export <sessionID> -f tenet -o trace.tenet.txt
```

- **多格式自动识别解析**：统一解析 **Unidbg**、**Frida Stalker**、**Qiling**、**Java/JNI 调用链**、**JSONL** 与 **Tenet** 轨迹文件。
- **前向 / 后向寄存器与内存污点切片**：支持 ARM64 移位/扩展寻址、x86 比例变址、常量覆写清除及按线程隔离的热循环分析，可从最终签名值反向溯源至输入明文与密钥，或从输入前向追踪扩散路径。
- **加密算法识别、ASLR 差分对比与导出**：内置 AES S-Box、MD5/SHA/CRC32/ChaCha/SM4/RC4 等加密常量、热循环与调用树识别；支持 ASLR 基址归一化的双轨迹差分对比（Diff）；内置 Stalker / Java / Unidbg / Qiling 采集器生成，并支持导出为 **Tenet**、**JSONL** 与 **Markdown**。

### 服务化网关与集成中心（`cap gateway` 与桌面端 `⌘9`）

将逆向还原后的移动端接口一键封装为生产级、可观测、带容错与鉴权的标准化 HTTP Open API 服务：

```bash
cap gateway publish --flow f1 --slug search-feed           # 将抓包请求流一键发布为 Open API 路由
cap gateway proxies --add socks5://user:pass@1.2.3.4:1080 --check
cap gateway devices --from-preset pixel-8-pro              # 创建虚拟 Android 指纹（或 --sync-adb 同步真机）
cap gateway accounts --add "VIP-1" --token "tok_abc" --tags vip
cap gateway workers --add "Unidbg-Pool" --kind unidbg_http --cmd java --base-port 18900 --instances 4
cap gateway signers --test <signerID> --url https://api.example.com/v1/feed
cap gateway circuits --reset search-feed --clear-cache all
cap gateway serve -a 0.0.0.0:9090 --require-auth --api-key sk-live-demo
cap gateway prometheus -o metrics.prom                     # 导出 Prometheus 文本指标
cap gateway export-docker -a 0.0.0.0:9090 -o ./deploy      # 导出生产级 Dockerfile 与 docker-compose.yml
cap gateway openapi -o openapi.json                        # 导出 OpenAPI 3.0.3 接口规范
```

- **Open API HTTP 网关（`:9090`）与无头 `serve` 模式**：支持从抓包 Flow 一键发布 `POST /gw/<slug>` 路由，内置模板变量渲染（`{{input.*}}`、`{{device.*}}`、`{{account.*}}`、`{{timestamp}}`、`{{nonce}}`）、API Key 鉴权、路由级限流、失败自动重试、原始透传、**路由级 TTL 缓存**（LRU + `X-Cap-No-Cache` 旁路）、**熔断器**（闭合/熔断/半开快速失败与手动重置）、路由级 **TLS/HTTP2 指纹档案与 mTLS**、**Prometheus `/metrics/prometheus`** 暴露、**OpenAPI 3.0.3** 导出，以及支持 `CAP_GW_LISTEN_ADDR` 与自动拉起托管 Worker 的 **`cap gateway serve`** 和 **Dockerfile / `docker-compose.yml` 导出**。
- **多账号 / 会话池与单飞自动续期**：管理多账号 Token、Cookie、标签与设备粘性绑定，支持 `round_robin` / `least_used` / `sticky_device` 策略、401/403 或响应体匹配触发的单飞（Singleflight）防递归自动续期以及风控挑战 Webhook 告警。
- **托管签名 Worker 进程池（`1..8` 实例）**：统一托管本地 `unidbg_http`、`qiling_http`、`script_http` 或 `custom` 签名服务多实例（顺序回环端口），提供周期 `/health` 探活、轮询负载均衡、stderr 尾部日志捕获、崩溃退避自动重启与进程组安全回收。
- **代理 IP 池、设备池与可插拔签名器**：管理 `HTTP`/`HTTPS`/`SOCKS5` 代理节点（批量导入、动态提取源、健康测速与轮询/设备粘性）、Android 虚拟指纹预设与 ADB 真机同步，以及 **内置 HMAC/Hash**、**本地脚本**、**外部 HTTP**、**Unidbg HTTP / 托管 Worker 池** 与 **Frida RPC** 签名提供者。

### 站点探测与 Nmap 端口扫描（`cap recon` 与桌面端 站点探测）

面向授权场景的一站式站点信息探测、资产指纹识别、安全响应头审计、实时 TLS 证书检测、子域名枚举与白名单 Nmap / 纯 Go TCP 端口扫描：

```bash
cap recon status --json                                    # 检测宿主机 nmap、subfinder、whois、dig 工具链状态
cap recon domain example.com                               # 解析 DNS 记录、CDN/WAF 识别、WHOIS 信息与实时 TLS
cap recon site https://example.com --json                  # HTTP 重定向链、45+ 技术栈指纹、0-100 安全头审计与发现端点
cap recon tls example.com --port 443                       # 实时 TLS 握手、加密套件、SANs 与 X.509 证书链校验
cap recon subdomains example.com --no-subfinder            # 被动 CT 日志 + subfinder + 防泛解析常见子域名枚举
cap recon ports 127.0.0.1 --engine auto --preset web       # 白名单 Nmap XML 或内置纯 Go 并发 TCP/Banner 扫描
cap recon history --json                                   # 浏览、查看或清空 ~/.cap/recon-history 持久化扫描历史
```

- **域名情报与实时 TLS 检查器**：纯 Go DNS 全记录解析、CDN/WAF 基础设施识别、有界直连 WHOIS 查询与实时 TLS 证书链验证（严格校验主机名与 IP SAN、加密套件、有效期预警）。
- **站点指纹与安全头评分**：追踪重定向链路（上限 10 跳，1 MiB 有界读取），识别 45+ 服务器/框架/CDN/WAF 指纹，提供 7 项安全响应头确定性评分（`0–100`），并探测 `/robots.txt`、`/sitemap.xml`、`/.well-known/*` 与 `/favicon.ico` SHA-256 指纹。
- **子域名发现与白名单 Nmap / 原生 TCP 扫描**：融合 `subfinder`、被动 CT 日志与泛解析检测过滤；严格校验扫描目标（拦截参数注入、Shell 元字符、IPv6 CIDR、宽于 `/24` 的网段与 >4096 端口），以白名单参数（`-sT -T4`）调用 Nmap XML 输出，无 Nmap 时自动回退内置纯 Go TCP/Banner 扫描，并支持 **Flows → 站点探测** 一键联动。

### 多模型 AI 助手与自愈修复闭环（`cap ai` 与桌面端 AI 助手）

专为移动逆向、脚本调试与算法仿真打造的云端/本地多模型 AI 诊断引擎，集成客户端隐私脱敏与有界自动修复闭环：

```bash
cap ai status                                              # 查看当前生效 AI 模型、自愈护栏与隐私脱敏状态
cap ai presets --json                                      # 列出内置 OpenAI、Anthropic、Gemini、DeepSeek、通义千问与 Ollama 预设
cap ai profiles --add --provider deepseek --api-key-env DEEPSEEK_API_KEY
cap ai profiles --add "Local Ollama" --provider ollama --model qwen2.5-coder:14b
cap ai test                                                # 测试当前或指定 AI 模型连通性与延迟
cap ai diagnose --scope qiling --file ./emulate.py --log-file ./run.log
cap ai fix --scope frida --file ./hook.js --error "has more than one overload" --apply
```

- **4 套原生协议与 `0600` 本地密钥隔离**：零外部依赖 `net/http` 客户端原生支持 **OpenAI 兼容接口**（OpenAI、DeepSeek、Qwen/DashScope、OpenRouter、自定义端点）、**Anthropic Claude**、**Google Gemini** 与 **本地 Ollama**；API Key 仅以 `0600` 权限落盘于 `~/.cap/ai.json`，前端永不明文回显。
- **确定性本地预诊断与全链路隐私脱敏**：在压缩日志（头尾保留 ≤24 KiB）*之前*自动脱敏 Bearer/Basic 令牌、API 密钥（`sk-`/`AIza`/`ghp_`/`AKIA`）、Cookie、PEM 私钥与代理密码，并自动注入本地确定性预诊断结论（复用 `repro.AnalyzeUnidbgLog` 及 Frida/Qiling/工具链启发式规则）。
- **经校验的代码补丁与有界自愈闭环（`1..5` 轮）**：所有建议补丁均经过危险命令拦截与语法校验（`node --check`、`python3 -m py_compile`、Java 结构校验），在纯 Svelte Unified Diff 抽屉中支持一键 **应用到编辑器**、**应用并重新运行** 与按作用域 **撤销**；在 **仿真与追踪** 中支持 **运行 → 诊断 → 校验 → 打补丁 → 重跑** 有界自愈循环（含重复错误熔断、无变更早停、实时 `ai:heal` 时间线与随时取消），并在 **Frida**、**分析插件**、**网关签名器** 与 **站点探测** 提供一键 **AI 修复 / 诊断**。

### SSL Unpinning 脱钉

四种策略绕过 App 证书固定：

```bash
cap unpin frida --pkg com.example.app --spawn   # Frida：运行时 hook 14+ 种 pinning 实现
cap unpin patch --apk ./target.apk              # 补丁：重写 network_security_config.xml
cap unpin magisk                                # Magisk：系统级用户证书提权模块
cap unpin codeshare --pkg com.example.app       # CodeShare：自动指纹识别 → 搜索社区脚本
cap unpin script                                # 输出原始 Frida 脱钉脚本到 stdout
```

覆盖 TrustManagerImpl、OkHttp3 CertificatePinner、SSLContext、WebViewClient、Conscrypt、Flutter BoringSSL、Apache HTTP、TrustKit、Cordova、NetworkSecurityConfig 等常见实现。

### 逆向分析与导出套件

- **5 种语言代码生成**：任意请求一键导出可运行的 `curl`、`python`（`requests`）、`go`（`net/http`）、`java`（`OkHttp3`）、`js`（`fetch`）或 `all`。
- **LLM/Agent 友好 JSONL（`cap export -f agent`）**：每行一条精简 JSON，自动剥离噪声头、标记 `sign_params`、JSON body 内联对象化、大响应体截断并附带 SHA-256 哈希。
- **签名算法推理**：结合长度/编码特征、跨请求一致性与排序参数 MD5/SHA1/SHA256/HMAC 暴力校验，快速定位签名逻辑。
- **API 自动分组、并排 Diff 与序列回放**：按主机与路径前缀自动聚合接口树；双请求并排对比差异；录制并回放多步请求链并自动传递 Token/Cookie。
- **HAR / Charles 导入**：零门槛导入已有抓包归档。

---

## 安装与构建

### 环境要求

- **Go** `1.27+`（与 `go.mod` 保持一致）
- **Node.js** `18+`（构建 Svelte 4 前端资源）
- **macOS**：Xcode 命令行工具（`xcode-select --install`）
- **Linux**（桌面 GUI 需安装）：`libgtk-3-dev libwebkit2gtk-4.0-dev`
- **Android** *（可选）*：连接手机需安装 `adb`；仅当需要从源码重新编译 `android-companion/` 时才需 Android SDK `build-tools`（仓库已内置签好名的预构建 APK）

### 推荐完整构建（桌面 GUI + 全屏 TUI + CLI + 内置守护 APK）

```bash
git clone https://github.com/overkazaf/cap.git
cd cap

# 构建并同步 Svelte 前端资源、校验 SHA-256，编译带 Wails 桌面运行时的单文件二进制
make assets && make build

# 运行
./dist/cap gui                     # 启动原生桌面 GUI
./dist/cap tui --live              # 启动内置实时代理的全屏交互式 TUI
./dist/cap --help                  # 查看 CLI 帮助
```

> `make build` 会自动传入 Wails v2 所需的 `-tags 'desktop,production'`，并在 macOS 上自动链接 `-framework UniformTypeIdentifiers`。

### 仅构建 CLI 与 TUI（跳过桌面 GUI 前端）

```bash
git clone https://github.com/overkazaf/cap.git
cd cap
go build -o dist/cap ./cmd/cap
./dist/cap tui
```

### 运行测试与校验

```bash
make test     # 运行无网络依赖的单元测试套件
make check    # 运行单元测试 + 前端构建 + 内嵌资源 SHA-256 校验
```

### 从源码重编 Android 守护伴侣 APK *（可选）*

`internal/android/bin/cap-companion.apk` 已随仓库提供并通过 `go:embed` 内嵌。如需自行离线重编：

```bash
ANDROID_HOME=~/Library/Android/sdk ./android-companion/build.sh
```

---

## 快速开始

```bash
# 1. 在全屏交互式 TUI 中启动 MITM 代理
./dist/cap start --tui -a 0.0.0.0:8080

# 2. 一键连接 Android 手机（配置代理 + 安装 CA 证书 + 拉起 Cap 代理守护看门狗）
./dist/cap android connect

# 3. 查看手机代理、CA 证书与守护看门狗状态
./dist/cap android status

# 4. 在 CLI 查询或用 TUI 过滤浏览抓到的流量
./dist/cap flows --host api.example.com --method POST -n 20
./dist/cap tui --filter 'm:POST s:4xx'

# 5. 导出可运行代码或 LLM 友好 JSONL
./dist/cap export --flow f1 -l python
./dist/cap export -f agent | pbcopy

# 6. 断开手机（即使直接拔线或关闭 cap，守护 APK 也会自动恢复手机网络）
./dist/cap android disconnect

# 7. 或直接启动原生桌面 GUI 工作台
./dist/cap gui
```

---

## 命令参考

| 命令 | 说明 |
|------|------|
| `cap gui [-d db]` | 启动 Wails 原生桌面 GUI |
| `cap start [--tui] [-a addr] [-d db] [--auto-disconnect]` | 启动 MITM 代理（彩色终端流或 `--tui` 全屏模式） |
| `cap tui [--live] [-a addr] [-f filter] [--light] [--no-color]` | 启动全屏交互式 TUI（离线查看库或 `--live` 实时抓包） |
| `cap flows [--host] [--method] [--tag] [-s search] [-n limit] [--json]` | 查询并过滤已捕获的流量（`table` 或 `json`） |
| `cap export --flow <id> [-l curl\|python\|go\|java\|js\|all] [-f code\|agent]` | 导出为 5 种语言代码或 Agent 精简 JSONL |
| `cap android connect [--vpn] [--no-cert] [--no-companion] [-p port] [-s serial]` | 一键连接 Android：设代理、装证书并部署守护看门狗 |
| `cap android status [--json] [-s serial]` | 查看设备信息、代理配置、CA 证书及守护服务状态 |
| `cap android cert [--check\|--remove] [-s serial]` | 安装、校验或移除设备上的 cap CA 证书 |
| `cap android disconnect [-s serial]` | 清理系统代理、VPN 转发并停止守护看门狗 |
| `cap frida status [-s serial] [-p port] [--json]` | 检测宿主机 Python/Frida 工具链与设备 `frida-server` 状态 |
| `cap frida deploy [--version v] [--binary path] [--name stealth] [--start]` | 自动下载或推送匹配 ABI/版本的 `frida-server`（支持防检测改名） |
| `cap frida start\|stop [-s serial] [-p port]` | 启动或停止设备端 `frida-server` 并配置 `adb forward` |
| `cap frida ps [-s serial] [--json]` | 列出设备上已安装应用与运行中进程 PID |
| `cap frida scripts [--show <id>] [--json]` | 列出内置与自定义 Frida 脚本或输出指定脚本源码 |
| `cap frida run --pkg <pkg> [--spawn] [--script <id\|file>]` | 冷启动或附加目标应用并实时流式输出结构化 Hook 日志 |
| `cap unpin frida --pkg <pkg> [--spawn]` | Frida 运行时 hook 绕过 SSL pinning（14+ 实现） |
| `cap unpin patch --apk <file>` | 补丁 APK `network_security_config.xml` 信任用户证书 |
| `cap unpin magisk` | 部署系统级 Magisk 证书提权模块 |
| `cap unpin codeshare [--pkg <pkg>\|--query <q>]` | 指纹识别目标 APK 并搜索 Frida CodeShare 脚本 |
| `cap unpin script` | 输出原始 Frida 脱钉脚本至 stdout |
| `cap re status [--r2\|--java\|--mvn\|--unidbg-dir\|--python\|--qiling-python\|--angr-python\|--rootfs] [--json]` | 检测宿主机逆向工具链（`r2`、JDK/Maven/Unidbg、独立 Qiling/angr 虚拟环境） |
| `cap re run [-e unidbg\|qiling\|angr\|radare2] (-f <file>\|-p <id>) [--binary\|--apk\|--rootfs] [--timeout n] [--arg a] [--json]` | 运行 Unidbg、Qiling、angr 或 radare2 任务并流式输出 `[CAP_RE]` 结果 |
| `cap re analyze <file> [--r2 path] [--func <name\|addr>] [--json]` | 静态分析 ELF/Mach-O 二进制及指定函数反汇编/伪 C/交叉引用 |
| `cap re r2 <file> <cmd> [--r2 path] [--json]` | 对目标二进制安全执行只读 radare2 命令 |
| `cap re projects [-e engine] [--show <id>] [--json]` | 列出内置与已保存逆向工程或查看仿真代码 |
| `cap re gen -e <unidbg\|qiling\|angr\|radare2> [--apk\|--so\|--binary\|--http-server] [-o file]` | 合成 Unidbg、Qiling、angr 或 radare2 仿真/分析脚本 |
| `cap repro autostub [file] [-f <log>\|--stdin] [-o stub.java] [--json]` | 诊断 Unidbg 日志并生成 Java `AbstractJni`/`IOResolver`/SysProp 补环境代码 |
| `cap repro env-snapshot [--pkg <pkg>] [-o snapshot.js] [--json]` | 生成供 Unidbg 使用的 Frida Android 运行时环境快照脚本 |
| `cap repro jadx [apk] [--detect\|--filter q\|--search q\|--class c\|--link-so .so\|--register-natives json] [--json]` | 反编译 APK/DEX 工作区、搜索/查看 Java 源码并交叉关联 Java↔JNI |
| `cap repro symbols --in <bundle.json\|-> [-f ida\|ghidra\|json] [-o file]` | 校验并导出 `SymbolBundle` JSON 为 IDAPython、Ghidra Python 或 JSON |
| `cap repro ios <macho-or-ipa> [--json]` | 静态分析 Mach-O、通用 Fat Mach-O 或 `.ipa` 归档与 FairPlay 加密 |
| `cap repro ios-harness [--binary\|--ipa] [--bundle-id id] [--symbol\|--objc-class --objc-selector\|--offset] [-o file]` | 生成 Unidbg `DarwinEmulatorBuilder` iOS Java 仿真模板 |
| `cap repro ios-stealth [--bundle-id id] [--binary name] [--ptrace\|--sysctl\|--getppid\|--dyld\|--jailbreak] [-o file]` | 生成 Frida iOS 反调试与越狱检测诊断脚本 |
| `cap crypto ops [--category codec\|compression\|xor\|hash\|hmac\|cipher\|protobuf] [--json]` | 列出可编排 CryptoLab 算子与参数定义 |
| `cap crypto identify [input\|-] [-f file] [--json]` | 自动识别负载编码、魔数头、JWT 声明、信息熵并推荐配方 |
| `cap crypto run (--op <name> [-p k=v]\|--pipeline-json <json\|file>) (-i <in>\|-f <file>) [--input-format\|--output-format] [--json]` | 执行单个加密/编解码算子或多步骤 JSON 流水线 |
| `cap crypto protobuf (--decode <hex\|b64\|->\|--encode-json <json\|file\|->) [--json]` | 无 Schema Protobuf 线缆解码器与 JSON AST 无损重编码器 |
| `cap crypto dfa --valid <hex> (--fault <hex>\|--fault-file <file>) [--plaintext <hex>] [--json]` | 通过第 9 轮 DFA 还原 AES-128 第 10 轮子密钥与主密钥 |
| `cap crypto dfa-script [-e unidbg\|qiling] [--binary path] [--apk path] [--hook-addr hex] [--reg r\|--state-addr hex] [--xor 0x01] [-o file]` | 生成 Unidbg（Java）或 Qiling（Python）第 9 轮 DFA 故障注入脚本 |
| `cap tls profiles [--json]` | 列出 6 套精选 TLS / HTTP2 客户端指纹档案及 JA3 哈希 |
| `cap tls ja3 [profile] [--json]` | 计算指定 TLS 档案的确定性 JA3 指纹摘要 |
| `cap tls scan-apk <apk> [--json]` | 纯 Go 扫描 APK 内的 X.509 证书、密钥库与 `network_security_config` Pin |
| `cap tls validate-mtls --cert <pem> --key <key> [--json]` | 校验双向认证（mTLS）PEM 客户端证书与私钥对 |
| `cap tls flutter [--offset hex] [--proxy host:port] [--platform android\|ios] [--pkg id] [-o file]` | 生成 Flutter 本地代理调试 Frida 脚本 |
| `cap tls cronet [--pkg id] [--disable-quic] [--okhttp] [--log-alt-svc] [--proxy-hint addr] [-o file]` | 生成 Cronet QUIC→HTTP/2 与 OkHttp 本地代理兼容 Frida 脚本 |
| `cap tls mtls-observer [--pkg id] [--keystore\|--keymanager\|--sslcontext\|--certs] [-o file]` | 生成严格只读的 mTLS KeyStore/SSLContext 观察 Frida 脚本 |
| `cap tls curl-impersonate [--json]` | 检测宿主机 `PATH` 中可用的 `curl-impersonate` 二进制 |
| `cap deobf scan <apk\|so> [--json]` | 审计 APK/ELF 的 13 种加固壳、OLLVM、VMP、反调试与内联 `SVC #0` |
| `cap deobf stealth [--scan <path>] [--pkg <pkg>] [--patch-svc] [-o file]` | 生成可组合 Frida 反调试 / 反 Frida 隐身脚本 |
| `cap deobf unpack [--pkg <pkg>] [-o file]` | 生成 Frida 内存 DEX 脱壳脚本 |
| `cap deobf ollvm --so <path> --addr <hex> [--arch arm64] [-o file]` | 生成 angr OLLVM 控制流平坦化还原与二进制修补脚本 |
| `cap deobf vmp [--mode stalker\|jni\|unidbg] [--so <lib>] [-o file]` | 生成 VMP 追踪脚本（Stalker、`RegisterNatives` 或 Unidbg） |
| `cap deobf vmp-trace <file> [--base <hex>] [--json]` | 分析原始 VMP 轨迹，提取分发器、Handler 与外部调用 |
| `cap exectrace import <file> [--format auto\|unidbg\|stalker\|qiling\|tenet]` | 导入并分析动态执行轨迹（加密常量、热循环、调用树） |
| `cap exectrace list [--show <id>\|--delete <id>] [--json]` | 查看、导出详情或删除已保存的执行轨迹会话 |
| `cap exectrace taint --session <id> --direction <forward\|backward> --seq <n>` | 对指定轨迹执行前向/后向寄存器与内存污点分析 |
| `cap exectrace diff <sessionA> <sessionB> [--max-divergences 25]` | 对两条执行轨迹进行 ASLR 归一化差分对比 |
| `cap exectrace collect --kind <stalker\|java_call\|unidbg\|qiling> [-o file]` | 生成即用型执行轨迹采集脚本 |
| `cap exectrace export <sessionID> [-f tenet\|jsonl\|markdown] [-o file]` | 将执行轨迹导出为 Tenet、JSONL 或 Markdown 格式 |
| `cap gateway start [-a 127.0.0.1:9090] [--require-auth] [--api-key <k>]` | 启动内置 Open API HTTP 服务化网关 |
| `cap gateway serve [-a 0.0.0.0:9090] [--require-auth] [--api-key <k>] [--start-workers]` | 以生产无头模式启动网关（支持 `CAP_GW_LISTEN_ADDR` 与自动拉起托管 Worker） |
| `cap gateway status [--json]` | 查看网关运行状态、路由、缓存/熔断与各类资源池统计 |
| `cap gateway publish --flow <id> [--slug <slug>] [--name <name>]` | 将已捕获请求流一键发布为网关服务路由 |
| `cap gateway routes [--test <slug> --input k=v] [--body s] [--raw] [--delete <id>] [--json]` | 列出、测试调用或删除已发布的网关路由 |
| `cap gateway proxies [--add <url>\|--import <file>\|--fetch <url>\|--check]` | 管理代理 IP 池（HTTP/HTTPS/SOCKS5、动态拉取与健康检测） |
| `cap gateway devices [--presets\|--from-preset <id>\|--sync-adb]` | 管理虚拟 Android 设备指纹池及 ADB 真机同步 |
| `cap gateway signers [--test <id> --url <url>] [--delete <id>] [--json]` | 列出、测试或删除可插拔签名提供者 |
| `cap gateway accounts [--add <name> --token <t> --cookie <c>\|--strategy <s>\|--mark-healthy <id>\|--delete <id>] [--json]` | 管理多账号 / 会话池与调度轮换策略 |
| `cap gateway workers [--add <name> --kind <k> --cmd <bin> --base-port <p> --instances <1..8>\|--start\|--stop\|--restart\|--status\|--delete <id>] [--json]` | 管理本地托管签名 Worker 进程池 |
| `cap gateway circuits [--reset <slug\|all>] [--clear-cache <slug\|all>] [--json]` | 查看/重置路由级熔断器并清理路由 TTL 缓存 |
| `cap gateway prometheus [-o metrics.prom]` | 导出 Prometheus 文本格式网关遥测指标 |
| `cap gateway export-docker [-a 0.0.0.0:9090] [-o ./deploy] [--json]` | 生成面向 `cap gateway serve` 的 `Dockerfile` 与 `docker-compose.yml` |
| `cap gateway openapi [-o openapi.json]` | 导出已启用网关路由的 OpenAPI 3.0.3 JSON 规范 |
| `cap recon status [--nmap\|--subfinder\|--whois\|--dig] [--json]` | 检测宿主机站点探测工具链状态（`nmap`、`subfinder`、`whois`、`dig`） |
| `cap recon domain <target> [--json]` | 解析 DNS 记录、CDN/WAF 特征、WHOIS 元数据与实时 TLS |
| `cap recon site <url> [--no-discovery] [--no-redirects] [--insecure] [--json]` | 识别 HTTP 技术栈、审计安全响应头（`0–100`）并探测常见发现端点 |
| `cap recon tls <host> [--port 443] [--json]` | 检查实时 TLS 握手、加密套件、SANs 与 X.509 证书链 |
| `cap recon subdomains <domain> [--no-subfinder] [--no-ct] [--no-common] [--json]` | 通过 CT 日志、`subfinder` 与防泛解析常见 DNS 枚举子域名 |
| `cap recon ports <target> [--engine auto\|nmap\|native] [--preset quick\|top100\|web\|service\|custom] [--ports spec] [-sV] [--json]` | 执行带 CIDR/端口护栏的授权 TCP/Nmap 端口与服务版本扫描 |
| `cap recon history [--show <id>\|--delete <id>\|--clear] [--json]` | 浏览、查看、删除或清空 `~/.cap/recon-history` 持久化扫描历史 |
| `cap ai status [--json]` | 查看当前生效 AI 模型、自愈护栏与脱敏配置摘要 |
| `cap ai presets [--json]` | 列出内置云端与本地 LLM 提供商预设模板 |
| `cap ai profiles [--add [name] --provider p --model m --api-key-env ENV\|--activate id\|--delete id] [--json]` | 管理保存于 `~/.cap/ai.json`（`0600`）的多模型配置 |
| `cap ai test [--profile <id>] [--json]` | 探测当前或指定 AI 模型接口连通性与响应延迟 |
| `cap ai diagnose --scope <s> [--file path] [--error msg] [--log-file path] [--json]` | 执行隐私脱敏后的本地预诊断与 AI 根因分析 |
| `cap ai fix --scope <s> --file <path> [--error msg] [--log-file path] [--apply] [--json]` | 生成经校验的修复补丁、输出 Unified Diff 并可选安全落盘应用 |
| `cap notes inspect <apk> [--json]` | 纯 Go 快速体检 APK（提取 SHA-256、DEX 数量、ABI 架构、原生 `.so` 与包名） |
| `cap notes cases [list\|create [name] --apk p\|use <id>\|delete <id>] [--json]` | 列出、新建、切换或删除逆向案例（持久化于 `~/.cap/notes/store.json`） |
| `cap notes add [title] [--case id] [--category c] [--module m] [--tags t] [--content txt\|--file f] [--pin] [--json]` | 向当前或指定案例添加 Markdown 逆向调查笔记 |
| `cap notes pin [label] [value] [--case id] [--kind k] [--module m] [--note txt] [--json]` | 钉入结构化关键证据（`address`/`symbol`/`api`/`key`/`secret`/`hook`/`ioc`） |
| `cap notes search [query] [--case id] [--category c] [--module m] [--json]` | 在当前或指定案例中检索笔记与关键证据 |
| `cap notes export [--case id] [--redact] [--out path] [--json]` | 导出案例 Markdown 调查报告（支持敏感凭证与本机路径自动脱敏） |
| `cap pipeline run <apk> [--case id] [--skip-jadx] [--skip-r2] [--json]` | 一键执行 6 步 APK 自动初筛（Manifest、TLS 证书/Pinning、脱壳/VMP 审计、JADX↔JNI、r2 导出符号并自动沉淀案例证据） |
| `cap pipeline status [--case id] [--json]` | 查看 5 阶段流水线 DAG 状态、起手模式（`apk-only` / `live-device`）与智能下一步建议 |
| `cap pipeline parity --expected <sig> --actual <sig> [--case id] [--field name] [--case-insensitive] [--json]` | 对照抓包真值或已注册网关签名器进行逐字节签名一致性校验 |
| `cap pipeline demo [--reset] [--mode apk-only\|live-device] [--json]` | 一键创建或重置内置零配置 **SignLab** 沙盒演练案例（含 6 项证据、2 条笔记与确定性 SHA-256 示例签名器） |

### 案例驱动的六阶段流水线与交互式新手引导

`cap gui` 将全部 15 个逆向与服务化工具收束为**六阶段侧边栏流水线**（`⌘1–⌘6` 阶段直达，且 `⌘K` 命令面板保留全部 15 个子工具一键跳转），并内置**三层交互式新手引导**（随时可通过顶部栏 **新手引导** 按钮或 `⌘K` 打开）与一键 **SignLab 沙盒演练案例**（`cap pipeline demo`）：

- **第 1 层 — 起手场景选择向导**：仅在首次使用且尚无案例时自动弹出（老用户不打扰），按手头条件选择「纯 APK 静态起手」「真机全链路」或「内置 Demo 沙盒」。
- **第 2 层 — 交互式聚光灯导览与阶段速查指引条**：6 步聚光灯实战导览直指真实控件，并在每个阶段顶栏提供默认折叠的 `?` 阶段速查条（输入 / 核心动作 / 产出 / 避坑提示）。
- **第 3 层 — 悬浮实时进度清单**：自动感知案例创建、初筛完成、证据钉选、签名一致与网关晋升状态。

1. **流水线总控（`⌘1`）** — 5 阶段可视化 DAG（支持「纯 APK 静态起手」与「真机全链路」双模式切换）、**一键 APK 自动初筛**、双语智能执行建议、内嵌**案例向导与笔记**、**签名一致性校验器**以及 **阶段 04 → 05 一键晋升网关签名器**。
2. **阶段 01 · 侦察与准备（`⌘2`）** — 抓包控制中心与站点探测。
3. **阶段 02 · 流量与协议（`⌘3`）** — 请求流检查器（内置一键**签名校验**跳转）、拦截规则与分析插件。
4. **阶段 03 · 源码与动态（`⌘4`）** — DeepTrace 调用链、静态分析（`r2`/JADX/iOS）、Frida 动态工作室与加固/TLS 对抗。
5. **阶段 04 · 仿真与算法（`⌘5`）** — Unidbg/Qiling/angr 算法仿真（内置一键**晋升为网关签名器**按钮）、ExecTrace 污点分析与算法实验室/白盒 DFA。
6. **阶段 05 · 服务还原（`⌘6`）** — Open API 服务化网关、代理/设备/账号池与托管签名器。

**全局参数**：`--lang en|zh`（默认按 `CAP_LANG` > `LC_ALL` > `LC_MESSAGES` > `LANG` 自动识别）。

---

## 项目结构

```text
android-companion/      纯 Android SDK 守护伴侣 APK 源码与离线构建脚本 build.sh
cmd/cap/                主入口与内嵌的 frontend/dist 前端构建产物
frontend/
├── src/App.svelte      桌面工作台外壳（6 阶段流水线导航栏、顶栏、底栏、⌘K 命令面板、⌘J 快速笔记抽屉）
├── src/components/     Icon、Badge、Button、SplitPane、StageShell、CommandPalette、ToastHost、Kbd、EmptyState、AIHealDrawer、AISettingsPanel、NoteDrawer
├── src/lib/            tokens.css、theme.js（4 套主题）、i18n.js、{pipeline,frida,reLab,gateway,recon,ai,notebook}State.js、locales/{common,core,pipeline,frida,reLab,gateway,recon,ai,notebook,tools}.js
└── src/pages/          PipelineHub、Capture、Flows、Rules、Notebook、Recon、DeepTrace、Frida、RELab、Plugins、Gateway、Terminal、Settings
internal/
├── ai/                 多模型 AI 客户端（OpenAI/Claude/Gemini/Ollama）、0600 密钥存储、隐私脱敏、校验器、LCS Diff 与有界自愈循环
├── android/            ADB 工具、三策略证书安装/校验、companion.go、bin/cap-companion.apk
├── buildinfo/          版本构建信息注入
├── capture/            WebSocket 帧解析、SSE 流解析（实验性）
├── cli/                Cobra 命令集（start、tui、gui、flows、export、android、frida、unpin、pipeline、notes、re、repro、crypto、tls、deobf、exectrace、gateway、recon、ai）
├── compare/            并排流量对比与结构化 Diff
├── config/             共享默认路径配置（~/.cap）
├── context/            jadx 扫描器、Retrofit/OkHttp 解析与 URL 源码映射
├── cryptolab/          CyberChef 风格编解码/加密流水线（SM4/AES/ChaCha20/RC4）、无 Schema Protobuf AST 与 AES-128 第 9 轮 DFA 求解器
├── deobf/              APK/ELF 保护扫描器（13 种加固、OLLVM、VMP、内联 SVC）、隐身/脱壳/反混淆生成与 VMP 分析
├── exectrace/          多格式执行轨迹解析、前向/后向污点切片、加密常量/热循环检测、ASLR 差分对比与 Tenet 导出
├── export/             codegen/（5 种语言）与 agent/（精简 JSONL）
├── frida/              Frida 工具链探测、服务端部署/启停、Python Bridge、脚本库与 DeepTrace→Hook 生成器
├── gateway/            Open API HTTP 网关、代理/设备/账号池、单飞续期、托管 Worker 池、TTL 缓存、熔断器、Prometheus 与 Docker 导出
├── grouping/           按域名与路径前缀自动分组 API
├── i18n/               零依赖 TUI / CLI 中英双语本地化词库
├── importer/           HAR 与 Charles XML 导入
├── notes/              纯 Go 逆向案例与笔记本引擎、二进制 AXML APK 快速体检、原子 JSON 存储与自动脱敏 Markdown 报告导出
├── pipeline/           案例驱动 5 阶段逆向编排引擎：6 步 APK 自动初筛、签名一致性校验器与网关签名器一键晋升
├── plugin/             内置分析器插件引擎（实验性）
├── proto/              无 Schema Protobuf 二进制解码器
├── proxy/              goproxy MITM 核心、ECDSA CA 生成与流式抓包
├── recon/              站点探测引擎（DNS/WHOIS/TLS、HTTP 指纹与安全头审计、子域名、白名单 Nmap + 纯 Go TCP 扫描与历史）
├── replay/             HTTP 重放、改参重发与响应 Diff
├── repro/              RE Pro 扩展：Unidbg 自动补环境、Frida 环境快照、JADX↔JNI 交叉关联、IDA/Ghidra 符号桥接与 iOS Mach-O/IPA
├── retools/            原生逆向与算法仿真引擎（JDK 优先/Maven 缓存 Unidbg、Qiling/angr 独立 venv、r2 + 纯 Go ELF 与任务管理）
├── rules/              拦截规则、Mock 与挂起断点引擎及持久化
├── screen/             Android 设备屏幕镜像（screencap + scrcpy）
├── sequence/           多步请求序列录制/回放与变量传递
├── sign/               签名参数检测、启发式分析与暴力算法验证
├── stats/              流量遥测统计（P95 延迟、错误率、时间线）
├── store/sqlite/       SQLite WAL 持久化、多条件过滤与 JSON 编解码
├── terminal/           桌面 GUI 多 Tab PTY 终端后端
├── tlskit/             精选 TLS/HTTP2 指纹与 JA3、APK 证书/Pin 扫描器、mTLS 校验、curl-impersonate 探测与 Flutter/Cronet 兼容脚本
├── trace/              DeepTrace：DEX 搜索、jadx、调用图与 Native 分析
├── tui/                无闪烁双缓冲全屏 ANSI TUI 引擎
├── types/              Flow、WSFrame、SSEEvent 核心数据结构
├── unpin/              SSL Unpinning：Frida、APK 补丁、Magisk、CodeShare
└── wailsgui/           Wails v2 桌面绑定、实时事件推送与退出自动清理
docs/                   GitHub Pages 官网（Obsidian/Porcelain 双主题 + 实时中英切换）
```

---

## 参与贡献

欢迎提交 Issue 与 Pull Request，开发环境搭建、测试与安全审查规范请见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 作者与开源协议

© 2026 [0xaf (@overkazaf)](https://github.com/overkazaf) · MIT 协议（见 [LICENSE](LICENSE)） · [GitHub](https://github.com/overkazaf/cap) · [文档站](https://overkazaf.github.io/cap/)
