<div align="center">

# cap

**Capture · Analyze · Publish — 面向逆向工程的 HTTP(S) MITM 抓包与自主多智能体工作台**

Go + Wails v2 + Svelte 4 原生桌面 GUI · 无闪烁全屏分栏 TUI & 22 命令 CLI · LLM 就绪紧凑 JSONL 上下文导出 · 请求签名算法自动推断 · 5 语言可运行代码生成 · 热重载 Py/Node/Sh 插件引擎 · 4 专家 AI 逆向蜂群与服务化网关

**[English](./README.md) | [简体中文](./README_CN.md)** · **[🌐 在线官网与文档](https://overkazaf.github.io/cap/)** · **[完整 CLI 与模块手册](./docs/features-reference_CN.md)** · **[Discord 社区](https://discord.gg/yz6QDy4WCK)**

[![CI](https://github.com/overkazaf/cap/actions/workflows/ci.yml/badge.svg)](https://github.com/overkazaf/cap/actions/workflows/ci.yml)
[![Stars](https://img.shields.io/github/stars/overkazaf/cap?style=flat-square&color=88c0d0)](https://github.com/overkazaf/cap/stargazers)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![GUI](https://img.shields.io/badge/桌面端-Wails_v2_%2B_Svelte_4-FF3E00?style=flat-square&logo=svelte&logoColor=white)](#4-阶段桌面工作台全屏-tui-与-cli)
[![Codegen](https://img.shields.io/badge/导出引擎-5_语言代码生成_%2B_LLM_JSONL-a3be8c?style=flat-square)](#llm-就绪导出签名算法自动推断与-5-语言代码生成)
[![AI Swarm](https://img.shields.io/badge/AI_逆向蜂群-4_专家_%C2%B7_22_原生工具-b48ead?style=flat-square)](#workflow-studio4-专家-ai-蜂群与四维审计库)
[![License](https://img.shields.io/badge/开源协议-MIT-2ea043?style=flat-square)](./LICENSE)

<br>

<img src="docs/screenshots/pipeline-hub.png" alt="cap 01 启动中枢、多平台自适应逆向流水线与统一工作区" width="960">

</div>

---

## 为什么选择 `cap`

> **`cap` = `C`apture（采集）→ `A`nalyze（分析）→ `P`ublish（发布）→ 递归闭环。**

通用抓包代理（`mitmproxy`、`Proxyman`、`Reqable`、`Burp Suite`）擅长 Web 调试，但在**协议与客户端逆向工程**真正的核心环节往往戛然而止：如何剔除海量无效头将流量喂给大模型？如何快速推断 `X-Sign` / `signature` 摘要由哪些字段拼接并采用何种算法生成？如何把抓到的接口一键关联回 `JADX` 反编译代码或 `.so` / `PE` / `Mach-O` 原生函数？又如何在逐字节一致性校验通过后将其直接发布为高可用 API 服务？

`cap` 编译为**单一 Go 可执行文件**，在同一套 SQLite 逆向底座上同步提供 **Wails + Svelte 原生桌面 GUI**、**全屏交互式 TUI** 与 **可脚本化 CLI** 三种界面：

- **专为逆向打造的 MITM 抓包底座：** 实时拦截 HTTP/HTTPS/WebSocket/SSE（`internal/proxy`），内置 **8 项 AI 抓包医生**、一键**预置可 Root Android 13–15 AVD 管理器**、**Android 代理守护伴侣 APK `v1.3.3`**（断网自动恢复看门狗 + 手机端实时看包）、iOS `.mobileconfig` 工具箱，以及 macOS Keychain / Windows WinINET 根证书引导。
- **LLM 就绪结构化上下文导出（`cap export -f agent`）：** 将嘈杂流量压缩为高信噪比 **Agent JSONL**（`internal/export/agent`），自动标注签名/时间戳/随机数/AppKey 参数，并与反编译 JADX 调用点自动关联（`internal/context`）。
- **请求签名算法自动推断（`internal/sign`）：** 自动提取 `sign`/`hash`/`hmac`/`token`/`digest` 参数并按长度与编码（`hex` / `base64`）建立指纹，主动重算验证 `MD5(sorted_params)`、`SHA1(sorted_params)`、`SHA256(sorted_params)` 等常见配方，收敛 `HMAC-MD5/SHA1/SHA256/SHA512` 候选算法，推断输入拼接公式（如 `sorted_params + ts + nonce + secret`），并设置**逐字节签名一致性门禁（Parity Gate）**。
- **5 语言可运行请求代码生成（`cap export -l ...`）：** 一键输出零样板、可直接管道运行的 **`curl`**、**`python`**、**`go`**、**`java`** 与 **`js`** 客户端代码（`--lang all` 并排输出全部 5 种语言）。
- **重放对比、实时断点与多运行时插件架构：** 支持一键重放、改包重放与结构化响应 Diff（`internal/replay`）；优先级拦截/Mock 规则与挂起断点队列（`internal/rules`）；以及基于 `~/.cap/plugins/*.json` 热重载的 **`builtin`** / **`python3`** / **`node`** / **`sh`** 四运行时插件引擎（支持 `request_filter`、`response_modifier`、`analyzer`）。
- **自主 4 专家 AI 逆向蜂群与服务网关 Gateway Pro：** 内置可视化 **Workflow Studio**（12 类标准逆向节点、最高 50 轮自循环迭代）、**4 专家蜂群**（`Static → Dynamic → Algo → Deploy`、22 个原生逆向工具、**60fps 3D 证据黑板**与**四维防固着 SHA-256 保险库**），以及**先还原后发布 Gateway Pro**（`/gw/<slug>` 开放接口、工作进程/账号/代理池、Prometheus、OpenAPI 3.0.3 与 Docker 导出）。

---

## 系统架构全景

```mermaid
flowchart LR
    subgraph Targets["全平台采集目标"]
        AND["Android 7-15 (8 项抓包医生 · 守护 APK v1.3.3 · 预置 AVD)"]
        IOS["iOS (.mobileconfig · Mach-O / IPA 工具箱)"]
        DESK["桌面与 Web (macOS · Windows PE · Electron ASAR)"]
    end

    subgraph Capture["01-02 · 抓包与流量内核 (Go)"]
        MITM["HTTP/HTTPS/WS/SSE MITM 代理 + 6 套 JA3/TLS 指纹"]
        RULES["拦截规则 · 实时挂起断点 · 改包重放与响应 Diff"]
        PLUG["热重载多语言插件引擎 (Python3 · Node · Sh · Builtin)"]
        DB[("SQLite 存储 (~/.cap/flows.db) + 本地目录逆向工作区")]
    end

    subgraph Analyze["03 · 动静态逆向与 AI 智能分析"]
        EXPORT["LLM 就绪 Agent JSONL + 5 语言代码生成 (curl/py/go/java/js)"]
        SIGN["签名算法自动推断 (MD5/SHA/HMAC) + JADX 源码关联"]
        RE["纯 Go PE/Mach-O/ELF/AXML · r2 · Frida · Unidbg/Qiling/angr · AES DFA"]
        SWARM["4 专家 AI 逆向蜂群 (22 工具) + 3D 证据黑板 + 四维 SHA-256 审计"]
    end

    subgraph Publish["04 · 服务化发布与递归闭环"]
        PARITY["逐字节签名一致性校验门禁 (Parity Gate)"]
        GW["Service Gateway Pro (/gw/<slug> · 号池/算力池 · 熔断 · Docker)"]
        DOC["Markdown 与 arXiv 学术单文件 HTML 报告工坊"]
    end

    AND --> MITM
    IOS --> MITM
    DESK --> MITM
    MITM --> RULES
    RULES --> PLUG
    PLUG --> DB
    DB --> EXPORT
    DB --> SIGN
    DB --> SWARM
    SIGN --> RE
    RE --> SWARM
    SWARM --> PARITY
    PARITY --> GW
    SWARM --> DOC
    GW -. "宏观递归闭环 (盐值轮换 / 版本升级重验)" .-> MITM
```

<details>
<summary>展开查看：高清系统总览与四维验证闭环图</summary>

<p align="center">
  <img src="docs/screenshots/architecture-zh.png" alt="cap 系统总览架构" width="100%">
</p>
<p align="center">
  <img src="docs/screenshots/data-verification-flow-zh.png" alt="cap 数据与四维防叙事固着验证闭环" width="100%">
</p>

</details>

---

## 横向对比矩阵

| 能力维度 | **cap** | mitmproxy | Proxyman | Reqable | Burp Suite |
|---|---|---|---|---|---|
| **开源协议与分发形态** | ✅ **MIT · 单一 Go 二进制** | ✅ MIT · Python | ❌ 闭源商业 (macOS) | ❌ 闭源商业 | ❌ 闭源商业 (JVM) |
| **桌面 GUI + TUI + CLI 三位一体** | ✅ **Wails+Svelte 桌面端 + 分栏 TUI + CLI** | ✅ TUI + CLI + Web | ◐ 原生 GUI + 基础 CLI | ◐ GUI + 基础 CLI | ◐ Java GUI |
| **全栈双语（`EN` / `简体中文`）** | ✅ **GUI + TUI + CLI + 手机守护 APK** | ❌ | ❌ | ✅ | ❌ |
| **LLM / 智能体就绪上下文导出** | ✅ **紧凑 JSONL（`cap export -f agent`）** | ❌ 冗长 HAR | ❌ HAR / cURL | ❌ HAR / cURL | ❌ XML / HAR |
| **请求签名算法自动推断** | ✅ **MD5/SHA/HMAC 配方验证 + 拼接推断 + Parity** | ❌ | ❌ | ❌ | ❌ |
| **多语言可运行代码生成** | ✅ **5 种语言（`curl`/`python`/`go`/`java`/`js`）** | ◐ 插件或基础导出 | ✅ 内置 | ✅ 内置 | ◐ 需扩展插件 |
| **改包重放、挂起断点与响应 Diff** | ✅ **重放、改包重放、挂起断点与并排 Diff** | ✅ | ✅ | ✅ | ✅ |
| **多运行时可编程插件体系** | ✅ **热重载 `python3` / `node` / `sh` / `builtin`** | ✅ Python 插件 | ✅ JS 脚本 | ✅ Python 脚本 | ✅ Java/Python BApp |
| **无 Schema Protobuf AST 与密码学** | ✅ **无损 Protobuf AST 解码重编 + 34+ 算法流水线** | ◐ 基础解码 | ✅ Protobuf 视图 | ◐ 需 `.proto` | ◐ 需扩展 |
| **Android 一键配置与防断网守护** | ✅ **8 项 AI 医生 + APEX CA + 守护 APK `v1.3.3` + AVD** | ❌ 纯手动配置 | ◐ 证书助手 | ◐ 证书助手 | ❌ 纯手动配置 |
| **二进制 / APK 动静态逆向与仿真** | ✅ **AXML/ELF/PE/Mach-O/ASAR + Frida + Unidbg/Qiling/angr + DFA** | ❌ | ❌ | ❌ | ❌ |
| **自主多智能体逆向蜂群** | ✅ **4 专家协同 · 22 工具 · 3D 证据黑板 · 四维审计** | ❌ | ❌ | ❌ | ❌ |
| **流量一键转生产级 API 网关** | ✅ **Gateway Pro（`/gw/<slug>`、号池/算力池、Docker）** | ❌ | ❌ | ❌ | ❌ |

---

## LLM 就绪导出、签名算法自动推断与 5 语言代码生成

### 1. 高信噪比 Agent JSONL 与 JADX 源码上下文关联（`internal/export/agent` + `internal/context`）

传统 HAR 动辄数万行静态资源与冗余头。`cap export --format agent` 输出零 ANSI 污染的紧凑 JSONL，可直接通过管道喂给 Claude Code、Codex、`0xAF-Re` 或剪贴板，自动高亮签名相关字段并将请求路径精准匹配至反编译 JADX Java/Kotlin 代码位置：

```bash
# 导出全部流量（或通过 --flow f12 指定单条）为 LLM 友好的紧凑 JSONL
cap export --format agent | pbcopy
cap export --format agent --flow f12
```

### 2. 5 语言可运行客户端代码生成（`internal/export/codegen`）

针对任意抓包 Flow ID 一键生成可直接运行或管道执行的请求代码（支持 `curl`、`python`、`go`、`java`、`js` 及 `all`）：

```bash
cap flows --host api.novapay.dev --method POST -n 20
cap export --flow f12 -l python        # 输出纯净可运行的 Python requests 脚本
cap export --flow f12 -l go            # 输出纯净可运行的 Go net/http 客户端代码
cap export --flow f12 -l all           # 并排渲染 curl、Python、Go、Java、JS 全部 5 种代码
```

### 3. 请求签名算法自动推断与一致性门禁（`internal/sign`）

- **启发式签名字段与伴随参数识别：** 自动定位 `sign`、`signature`、`hash`、`hmac`、`token`、`digest` 等摘要字段，以及 `timestamp`/`ts`/`_t`、`nonce`、`appkey` 等参与签名的伴随入参。
- **主动配方验算与密钥搜索：** 基于长度（`24`/`28`/`32`/`40`/`44`/`64`/`88`/`128`）与编码（`hex`/`base64`）指纹，主动重算校验 `MD5(sorted_params)`、`SHA1(sorted_params)`、`SHA256(sorted_params)` 等高频约定，缩小 `HMAC-MD5/SHA1/SHA256/SHA512` 范围，并通过 `cap pipeline parity` 在发布网关前完成逐字节比对。

### 4. 热重载多语言插件架构（`internal/plugin`）

将 JSON 插件清单放入 `~/.cap/plugins/*.json`（或在桌面端单页 `PluginWorkbench` 中配合 `FlowSearchPicker` 按 `⌘Enter` 免保存试跑草稿并支持一键 **AI Fix**）：

- **3 类生命周期钩子：** `request_filter`（请求过滤改写）、`response_modifier`（响应改写）与 `analyzer`（自定义流量分析器）
- **4 种脚本运行时：** `builtin`、`python3`、`node` 与 `sh`（均运行在独立 Unix 进程组中，支持 `1..60s` 超时控制、`HostPattern` / `PathPattern` 通配或正则过滤及有界执行日志）。

---

## 4 阶段桌面工作台、全屏 TUI 与 CLI

| 阶段 | 快捷键 | 核心工作区能力 |
|---|:---:|---|
| **01 · 启动（Start）** | `⌘1` | **统一本地目录逆向工作区**（`cap workspace`）、带 **Launch Preflight 校准门禁** 的**一键多模态发起**、**Workflow Studio 可视化编排**（12 类逆向节点、7 套预设、最高 50 轮自循环）、**安全包仓库（Package Vault）** 与 **外部情报检索**。 |
| **02 · 抓包（Capture）** | `⌘2` | **HTTP/HTTPS/WS/SSE MITM 代理**、**流量检视器与 AI 靶点突破**、**8 项 AI 抓包医生**、**预置 Android 13–15 AVD 管理器**、**守护伴侣 APK `v1.3.3`**、**桌面端/iOS 证书引导**、**拦截规则与挂起断点**、**插件工坊** 与 **站点探测/Nmap**。 |
| **03 · 分析（Analyze）** | `⌘3` | **4 专家 AI 逆向蜂群（`⌘I`）**、**60fps 3D 证据黑板**、**交互式调用链图谱**、**Cipher 模块副驾驶（`⌘/`）**、**Frida AI 工作室**、**DeepTrace 6 泳道调用图**、**纯 Go PE/Mach-O/ELF/AXML/ASAR 分析**、**Unidbg/Qiling/angr + AI 自愈**、**CryptoLab 与 0.31ms 白盒 AES-128 DFA**、**反混淆/VMP** 及 **ExecTrace 污点切片**。 |
| **04 · 发布（Publish）** | `⌘4` | **先还原后发布 Service Gateway Pro**（`/gw/<slug>` 开放接口、代理/设备/账号/签名算力池、LRU 缓存、熔断器、Prometheus、OpenAPI 3.0.3 与 Docker 导出）、**跨切页持久多标签 PTY 终端**、**四维 SHA-256 归档保险库** 与 **Markdown / arXiv HTML 论文工坊**。 |

### Workflow Studio、4 专家 AI 蜂群与四维审计库

| | |
|---|---|
| <img src="docs/screenshots/ai-swarm-warroom.png" alt="4 专家 AI 逆向蜂群总控台" width="460"><br><sub><strong>4 专家 AI 逆向蜂群（<code>⌘I</code>）</strong> —— 静态、动态、算法还原与服务部署四角色独立绑模、自适应 DAG 与崩溃检查点续跑。</sub> | <img src="docs/screenshots/blackboard-3d.png" alt="60fps 交互式 3D 证据黑板" width="460"><br><sub><strong>60fps 3D 证据黑板</strong> —— 单 Canvas 2D 精灵空间引擎（空闲 0% GPU），跨 5 层逆向平面与案例笔记实时联动。</sub> |
| <img src="docs/screenshots/capture-doctor-avd.png" alt="8 项 AI 抓包医生与预置 RE AVD 管理器" width="460"><br><sub><strong>8 项 AI 抓包医生与预置 AVD（<code>⌘2</code>）</strong> —— 自动自愈 ADB / APEX 系统证书 / 守护 APK v1.3.3，一键拉起可 Root Pixel 模拟器。</sub> | <img src="docs/screenshots/gateway-pro.png" alt="先还原后发布 Service Gateway Pro" width="460"><br><sub><strong>Service Gateway Pro（<code>⌘4</code>）</strong> —— 将通过一致性门禁的签名器一键发布为 <code>/gw/&lt;slug&gt;</code> 高可用 API 并导出 Docker。</sub> |
| <img src="docs/screenshots/re-crypto-dfa.png" alt="CryptoLab 与白盒 AES-128 第 9 轮 DFA 求解器" width="460"><br><sub><strong>CryptoLab 与白盒 AES-128 DFA（<code>⌘3</code>）</strong> —— 34+ 密码/编解码算子（含国密 SM4）、无 Schema Protobuf AST 与 0.31ms DFA 密钥恢复。</sub> | <img src="docs/screenshots/ai-4d-audit-archive.png" alt="四维防叙事固着验证与 SHA-256 保险库" width="460"><br><sub><strong>四维防固着审计与 SHA-256 保险库</strong> —— 显式假设账本、魔鬼代言人独立审查员与防篡改哈希清单。</sub> |

> 查看全部 24+ 张高清界面截图（DeepTrace 调用图、Frida 工作室、ExecTrace 污点分析、站点探测、手机端伴侣 APK、arXiv 报告工坊），请参阅 [`docs/features-reference_CN.md`](./docs/features-reference_CN.md#产品界面预览) 或访问 [**在线交互展示站**](https://overkazaf.github.io/cap/)。

---

## 快速上手与安装

### 环境依赖

- **Go `1.27+`** 与 **Node.js `22+`**（用于编译内嵌的 Svelte 4 桌面前端资源）
- **macOS 桌面 GUI：** Xcode Command Line Tools（默认 `CGO_ENABLED=1`）
- **Linux：** 默认免系统库依赖编出纯 CLI + 全屏 TUI（`CGO_ENABLED=0`）；如需开启 Linux Wails 桌面 GUI，请安装 `libgtk-3-dev`、`libwebkit2gtk-4.1-dev` 与 `pkg-config`

### 从源码构建

```bash
git clone https://github.com/overkazaf/cap.git
cd cap

# 构建 Svelte 4 前端、校验嵌入资源 SHA-256 并编译输出 dist/cap
make assets
make build

# 可选（Ubuntu 24.04）：编译带 Wails v2 原生桌面 GUI 的 Linux 版本
BUILD_CGO_ENABLED=1 WAILS_TAGS="desktop,production,webkit2_41" make build

# 运行离线 Go 单测 + 嵌入资源一致性检查 + 前端单测套件
make check
node --test frontend/src/lib/*.test.mjs
```

### 60 秒核心工作流体验

```bash
# 1. 启动 4 阶段原生桌面工作台（启动 ⌘1 · 抓包 ⌘2 · 分析 ⌘3 · 发布 ⌘4）
./dist/cap gui

# 2. 一键初始化零配置 SignLab 沙盒案例，离线走通 抓包 -> 一致性校验 -> 网关发布全闭环
./dist/cap pipeline demo

# 3. 在全屏分栏交互式 TUI 中启动 MITM 代理并连接 Android 守护伴侣 v1.3.3
./dist/cap start --tui -a 0.0.0.0:8080 --auto-disconnect
./dist/cap android connect

# 4. 筛选流量、导出 LLM 就绪 Agent JSONL，或一键生成 5 语言可运行请求代码
./dist/cap flows --method POST -n 20
./dist/cap export --format agent | pbcopy
./dist/cap export --flow f1 -l all

# 5. 执行 1-Click 6 步 APK 自动初筛，并启动 4 专家自主逆向蜂群与四维归档校验
./dist/cap pipeline run target.apk
./dist/cap ai swarm --apk target.apk --goal "还原 X-Sign 请求签名算法" --mode adaptive
./dist/cap ai archive --verify
```

---

## CLI 命令全景与配置目录参考

全部 22 个一级子命令均支持全局 `--lang en|zh` 双语切换（自动读取 `CAP_LANG` / `LANG`）与结构化 `--json` 输出：

| 命令分组 | 子命令列表 | 核心职责 |
|---|---|---|
| **抓包与代码/上下文导出** | `cap start` · `cap tui` · `cap gui` · `cap flows` · `cap export` | 启动 HTTP(S) MITM 代理、全屏分栏 TUI、Wails 原生桌面 GUI、检索 SQLite 流量，以及导出 5 语言代码或 LLM Agent JSONL |
| **真机接入与动态插桩** | `cap android` · `cap frida` · `cap unpin` | 一键配置 Android 代理/APEX 证书/守护 APK `v1.3.3`、Frida 隐匿部署与脚本注入、4 策略 SSL Unpinning |
| **工作区、流水线与笔记** | `cap workspace` · `cap pipeline` · `cap pkg` · `cap notes` | 本地目录逆向工作区、6 步 APK 初筛与 SignLab 沙盒、防 SSRF 安全包仓库、案例证据笔记与脱敏报告导出 |
| **二进制、密码学与 TLS 逆向** | `cap re` · `cap repro` · `cap crypto` · `cap tls` · `cap deobf` · `cap exectrace` | `r2`/ELF/PE/Mach-O/IPA 静态分析、Unidbg/Qiling/angr 仿真与自动补桩、34+ 算法与白盒 AES DFA、6 套 JA3/mTLS 指纹、13 壳/OLLVM/VMP 检测与污点追踪 |
| **AI 蜂群、侦察与服务网关** | `cap ai` · `cap gateway` · `cap recon` · `cap intel` | 4 专家 AI 逆向蜂群、四维 SHA-256 归档审计、多模型评测与 arXiv 论文工坊、`/gw/<slug>` 服务网关、授权站点探测/Nmap 与外部情报 |

### 本地存储与配置目录（`~/.cap/`）

| 路径 | 用途说明 |
|---|---|
| `~/.cap/flows.db` | 默认 SQLite 抓包流量与事件流数据库（可通过 `-d` / `--db` 指定） |
| `~/.cap/ca-cert.pem` & `ca-key.pem` | 自动生成的本地 MITM 根证书与私钥（可通过 `--cert-dir` 指定） |
| `~/.cap/plugins/*.json` | 热重载 `python3` / `node` / `sh` / `builtin` 流量过滤与分析插件目录 |
| `~/.cap/cases/<case_id>/` | 由 SHA-256 `manifest.json` 封存的防篡改逆向案例归档保险库 |
| `~/.cap/ai-usage.json` | 持久化的按模型 Token 消耗与调用审计账本（`cap ai usage`） |

---

## 相关生态项目（Related Ecosystem）

探索 [@overkazaf](https://github.com/overkazaf) 打造的逆向智能体与开发者工具矩阵：

| 项目 | 简介 |
|---|---|
| [**`re-agent` (`0xAF-Re`)**](https://github.com/overkazaf/re-agent) | **可验证逆向工程与 CTF 智能体工作台** —— 支持 `planner`/`executor`/`researcher`/`auditor` 多角色路由、五道宿主防线、34 个内置纯 Go 二进制/逆向工具、30 项嵌入式技能与 3D WebGL 取证剧场。 |
| [**`rift`**](https://github.com/overkazaf/rift) | **GPU 优先 AI 赛博朋克终端工作台** —— 基于 Rust 与 `wgpu` 构建，内置 14 款编程智能体总控台、纯 Rust `russh` SSH、16 MiB 结构共享 TimeWarp 与 32 项非阻塞开发工具。 |
| [**`VulnHunter4Ghidra`**](https://github.com/overkazaf/VulnHunter4Ghidra) | 融合 Ghidra High P-Code SSA 与 `angr` VEX/Z3 的二进制漏洞挖掘与污点分析工作台（支持 GUI 与无头 SARIF 扫描）。 |
| [**`D810G`**](https://github.com/overkazaf/D810G) | 基于 96 条混合布尔算术（MBA）规则与 Z3 等价性证明的 Ghidra OLLVM 反混淆优化插件。 |

---

## 参与贡献与合规授权声明

欢迎提交 Issue 与 PR！新提交的 Issue 会由 [`.github/workflows/agy-issue-triage.yml`](./.github/workflows/agy-issue-triage.yml) 自动执行只读根因分诊（详见 [`docs/agy-issue-automation.md`](./docs/agy-issue-automation.md) 与 [`CONTRIBUTING.md`](./CONTRIBUTING.md)）。

> **合规与授权声明：** `cap` 仅面向经合法授权的安全研究、协议调试与互操作性分析场景。请仅对你拥有所有权或已获明确书面授权的设备、应用和网络流量进行抓包与测试。

## 开源协议

© 2026 [0xaf (@overkazaf)](https://github.com/overkazaf) · 基于 [MIT License](./LICENSE) 开源。
