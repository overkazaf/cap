<div align="center">

[![CI](https://github.com/overkazaf/cap/actions/workflows/ci.yml/badge.svg)](https://github.com/overkazaf/cap/actions/workflows/ci.yml)
![Stars](https://img.shields.io/github/stars/overkazaf/cap?style=flat-square&color=58a6ff)
![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go&logoColor=white)
![Svelte](https://img.shields.io/badge/Svelte-4+-FF3E00?style=flat-square&logo=svelte&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-2ea043?style=flat-square)

</div>

# cap

<p align="center">
  <strong>Capture · Analyze · Publish — 自主多智能体全平台逆向工程与 HTTP(S) MITM 工作台</strong><br>
  4 阶段渐进披露原生桌面 GUI · 自循环逆向工作流编排器 · 4 专家 AI 逆向蜂群与 3D 证据黑板 · 全平台支持（Android / iOS / Windows / macOS / Electron / Web） · 全屏 TUI &amp; CLI · 中英双语
</p>

<p align="center">
  <a href="README.md">English</a> ·
  <a href="https://overkazaf.github.io/cap/">在线文档与预览</a> ·
  <a href="docs/features-reference_CN.md">完整功能与 CLI 手册</a> ·
  <a href="docs/agy-issue-automation.md">AGY Issue 自动化</a> ·
  <a href="https://discord.gg/yz6QDy4WCK">Discord 社区</a>
</p>

---

## 设计理念：Capture · Analyze · Publish

> **`cap` = `C`apture（采集）→ `A`nalyze（分析）→ `P`ublish（发布）→ 递归闭环。**
> 逆向分析不该止步于脆弱的一次性脚本。`cap` 将实时抓包、动静态逆向、算法一致性校验与 API 服务化发布收束进同一套**可复现、可审计的工程闭环**。

| 阶段 | 快捷键 | 核心支柱与能力 |
| :--- | :---: | :--- |
| **01 · 启动（Start）** | `⌘1` | **统一本地目录工作区**、带 **Launch Preflight 意图校准门禁** 的**多模态一键发起（One-Shot）**、**Workflow Studio 可视化迭代工作流**、**安全包仓库与源发现（Package Vault）**、以及 **External Intel 外部情报检索**。 |
| **02 · 抓包（Capture）** | `⌘2` | 实时 **HTTP/HTTPS/WebSocket/SSE MITM 代理**、**Android 抓包**（8 项抓包医生、预置 RE AVD、守护伴侣 APK `v1.3.3`）、**iOS 伴侣工具箱**、**桌面端抓包**（macOS Keychain/`networksetup` 与 Windows WinINET/CA 信任自动探测）、**拦截/Mock 规则** 与 **站点探测/Nmap**。 |
| **03 · 分析（Analyze）** | `⌘3` | **自主 4 专家 AI 逆向蜂群**（`⌘I`）、**60fps 3D 证据黑板**、**交互式调用链图谱**、**Cipher 模块副驾驶**（`⌘/`）、**Frida AI 工作室**、**Unidbg / Qiling / angr + AI 自愈**、**纯 Go PE / Mach-O / ELF / ASAR 静态分析**、**CryptoLab &amp; AES-128 DFA**、**反混淆/VMP** 与 **ExecTrace 污点追踪**。 |
| **04 · 发布（Publish）** | `⌘4` | **先还原后发布 Gateway Pro**（`/gw/<slug>` 开放 API、代理/设备/账号池、熔断器、Prometheus 与 Docker 导出）、内置 **签名一致性校验器（Parity Verifier）**、**四维防固着 SHA-256 归档保险库**、**多模型横向评测台** 与 **Markdown / arXiv HTML 论文工坊**。 |

> 全局效率快捷键：**`⌘K`** 命令面板 · **`Ctrl+\``** 底部 Quick Shell 终端抽屉 · **`⌘⇧T`** 完整 PTY 终端 · **`⌘I`** AI 蜂群总控台 · **`⌘/`** Cipher 副驾驶 · **`EN` / `简体中文`** 实时切换。

---

## 核心亮点

### 1. Workflow Studio 与自循环逆向工作流引擎
- 内置于 `01 Start → Workflows` 的**交互式可视化 DAG 画布**，提供 **12 种标准逆向节点**（含自定义推理节点 `prompt_node` 与报告生成节点 `re_writeup`）及 **7 套开箱预设**（含端到端 `wf-full-re-writeup`）。
- 支持**最高 50 轮自循环迭代执行**、运行中人工实时干预/取消、**可点击逐节点实时日志查看**，以及面向 Android / iOS / Windows / macOS / Electron / Web 六大平台的**平台优先路由**。

### 2. 自主 AI 逆向蜂群、启动前校准门禁与四维审计保险库
- **Launch Preflight 门禁与多模态一键发起**：在消耗大额 Token 前完成确定性意图识别、ADB 设备快速匹配、靶标对齐、截图上下文附带与外部情报（GitHub / arXiv / Web）预查。
- **4 专家自适应蜂群（`Static → Dynamic → Algo → Deploy`）**：支持按角色绑定不同模型、崩溃可续跑检查点、22 个原生逆向工具、**60fps 3D 证据黑板**，以及可一键导出零 CDN 交互 HTML 的**调用链图谱**。
- **四维防叙事固着校验与归档保险库**：围绕 *推理深度、模式识别、噪声过滤、上下文融合* 四个维度评分，结合独立魔鬼代言人 LLM 审查员，为 `~/.cap/cases/<id>/` 全部产物生成 SHA-256 `manifest.json`。

### 3. 全平台抓包与纯 Go 静态逆向
- **Android**：8 项 AI 抓包医生、预置 RE AVD 管理、多模式 SSL Unpinning（Frida / APK 补丁 / Magisk），以及内置 **Cap 代理守护伴侣 APK `v1.3.3`**（断网守护 + 端内实时流量查看）。
- **Windows & macOS 桌面端**：纯 Go **Windows PE32/PE32+**、**macOS `.app`/Mach-O** 与 **Electron ASAR** 静态解包与分析；本机 CA 信任与系统代理自动探测（macOS Keychain/`networksetup`；Windows 用户/机器 Root 证书库与 WinINET 注册表状态探测）。
- **iOS**：iOS 伴侣工具箱、`.mobileconfig` 描述文件生成、真机/模拟器管理与 Mach-O Objective-C/Swift 元数据解析。
- **安全包仓库与源发现（Package Vault）**：内置防 SSRF 出站代理、官方包源安全发现（如 F-Droid / 官方发布页）、SHA-256 校验与支持断点续传及确认后自动恢复的下载管理器。

### 4. 动态逆向、算法仿真、密码学工坊与服务化网关
- **Frida 工作室**：AI 脚本协同编写、一键将脚本与日志收录到案例笔记与 3D 黑板，以及 Android 14–15 稳定性顾问。
- **算法仿真与静态 Pro**：Unidbg 自动补环境、Qiling、angr、`r2` / `JADX↔JNI` 交叉关联、IDA/Ghidra 符号桥接与 AI 自动自愈闭环。
- **CryptoLab、TLS、反混淆与执行追踪**：CyberChef 风格编解码与加解密流水线（AES/SM4/ChaCha20/RC4）、白盒 AES-128 DFA 求解器、无 Schema Protobuf 解码、JA3/TLS/mTLS 工具箱、13+ 加固/OLLVM/VMP 检测与污点切片分析。
- **Gateway Pro**：将通过一致性校验的本地/远程签名器一键发布为 `/gw/<slug>` HTTP 开放服务，支持账号轮换、单飞续期、TTL 缓存、熔断与 Docker 导出。

---

## 核心界面预览

<p align="center">
  <img src="docs/screenshots/pipeline-hub.png" alt="01 启动中枢与多平台自适应逆向流水线" width="100%">
  <br>
  <em><strong>01 启动工作区</strong> — 全局工作区切换、录屏防泄漏路径脱敏、多平台自适应逆向流水线与一键 APK 初筛。</em>
</p>

<p align="center">
  <img src="docs/screenshots/ai-swarm-warroom.png" alt="自主 4 专家 AI 逆向蜂群总控台" width="100%">
  <br>
  <em><strong>自主 4 专家 AI 逆向蜂群</strong> — 自适应 DAG 调度、分角色独立模型绑定、工具调用遥测与检查点续跑。</em>
</p>

<p align="center">
  <img src="docs/screenshots/blackboard-3d.png" alt="60fps 交互式 3D 证据黑板" width="100%">
  <br>
  <em><strong>60fps 3D 证据黑板</strong> — 跨 5 层逆向平面的空间证据图谱，与案例笔记及归档工件实时同步。</em>
</p>

<p align="center">
  <img src="docs/screenshots/ai-4d-audit-archive.png" alt="四维防叙事固着验证与 SHA-256 归档保险库" width="100%">
  <br>
  <em><strong>四维防固着审计与 SHA-256 保险库</strong> — 显式假设账本、魔鬼代言人审查员与防篡改清单校验。</em>
</p>

<p align="center">
  <img src="docs/screenshots/capture-doctor-avd.png" alt="8 项 AI 抓包医生与预置 RE AVD 管理器" width="100%">
  <br>
  <em><strong>02 抓包工作区</strong> — 8 项 AI 抓包医生、预置 RE AVD、Android 守护伴侣 APK v1.3.3 与桌面端/iOS 引导配置。</em>
</p>

<p align="center">
  <img src="docs/screenshots/gateway-pro.png" alt="先还原后发布 Gateway Pro 与一致性校验器" width="100%">
  <br>
  <em><strong>04 发布工作区</strong> — 先还原后发布 Gateway Pro、实时签名一致性校验、代理/账号池与开放 API 导出。</em>
</p>

> 想查看全部 20+ 张完整功能截图（调用链图谱、Frida 工作室、CryptoLab DFA、ExecTrace、手机端伴侣 APK、站点探测、多模型评测与 arXiv 论文工坊）？请参阅 **[完整功能参考与截图画廊](docs/features-reference_CN.md#产品界面预览)**。

---

## 系统架构

<p align="center">
  <img src="docs/screenshots/architecture-zh.png" alt="cap 系统总览架构" width="100%">
</p>

<details>
<summary>展开查看：数据与验证闭环图</summary>
<p align="center">
  <img src="docs/screenshots/data-verification-flow-zh.png" alt="cap 数据与验证闭环" width="100%">
</p>
</details>

---

## 安装与构建

### 环境要求
- **Go `1.27+`** 与 **Node.js `22+`**（用于构建内嵌的 Svelte 4 前端）
- **macOS 桌面 GUI**：Xcode Command Line Tools（默认 `CGO_ENABLED=1`）
- **Linux 桌面 GUI** *（可选）*：`libgtk-3-dev`、`libwebkit2gtk-4.1-dev`、`pkg-config`（Linux 默认按 `CGO_ENABLED=0` 构建纯 CLI/TUI，无桌面库依赖）
- **可选逆向工具链**：`adb`、`frida`、`jadx`、`radare2`、`nmap`、Python 3（`qiling` / `angr`）

### 从源码构建

```bash
git clone https://github.com/overkazaf/cap.git
cd cap

# 构建并同步 Svelte 前端嵌入资源，输出二进制至 dist/cap
# - macOS：默认编出完整 Wails 桌面 GUI + TUI + CLI（CGO_ENABLED=1，tags: desktop,production）
# - Linux：默认编出独立 TUI + CLI（CGO_ENABLED=0）
make assets
make build

# 可选：在 Ubuntu 24.04（WebKit2GTK 4.1）上编译 Linux 桌面 GUI 版
BUILD_CGO_ENABLED=1 WAILS_TAGS="desktop,production,webkit2_41" make build
```

### 运行测试与资源校验

```bash
# 运行离线安全 Go 测试 + 嵌入静态资源 SHA-256 一致性校验
make check

# 运行前端单元测试（Svelte 编译零告警检查、状态库、双语词库与规范审计）
node --test frontend/src/lib/*.test.mjs

# 运行桌面/工作流/包仓库/GUI 扩展测试
go test ./internal/desktop ./internal/workflow ./internal/pkgvault ./internal/wailsgui
```

---

## 快速开始

### 路径 A —— 桌面工作台与 Workflow Studio（推荐）

```bash
# 启动 4 阶段原生桌面 GUI（启动 ⌘1 · 抓包 ⌘2 · 分析 ⌘3 · 发布 ⌘4）
./dist/cap gui
```

1. 进入 **`01 启动`**，通过带 Preflight 校准门禁的**一键多模态发起**下达逆向目标，或在 **Workflow Studio** 编排多轮自循环逆向工作流。
2. 也可以一键初始化内置零配置 **SignLab 沙盒案例**，离线体验 抓包 → 逆向 → 一致性校验 → 网关发布全闭环：
   ```bash
   ./dist/cap pipeline demo
   ```

### 路径 B —— 自主 AI 蜂群与一键 APK 初筛（CLI）

```bash
# 对目标 APK 执行 1-Click 6 步自动初筛（Manifest、TLS Pinning、加固/VMP、JADX↔JNI、ELF 主 .so 排序）
./dist/cap pipeline run target.apk

# 启动 4 专家自主逆向蜂群，并执行四维防固着归档校验
./dist/cap ai swarm --apk target.apk --goal "还原 X-Sign 请求签名算法" --mode adaptive
./dist/cap ai archive --verify
```

### 路径 C —— 真机实时抓包（全屏 TUI / Android）

```bash
# 在全屏交互式 TUI 中启动 MITM 代理
./dist/cap start --tui

# 一键连接 Android 手机（配置代理 + 安装 CA 证书 + 拉起 Cap 代理守护看门狗）
./dist/cap android connect
./dist/cap android status
```

---

## 深入文档索引

| 文档 | 内容说明 |
| :--- | :--- |
| [docs/features-reference_CN.md](docs/features-reference_CN.md) | 完整模块深潜说明、20+ 全套截图画廊、完整 CLI/TUI 命令参考与项目目录结构 |
| [docs/features-reference.md](docs/features-reference.md) | Complete module guide, full screenshot gallery, CLI/TUI reference, and repository layout (English) |
| [docs/agy-issue-automation.md](docs/agy-issue-automation.md) | 基于 Google Antigravity CLI（`agy`）的 GitHub Issue 自动分诊与人工门禁自动修复提 PR 指南 |
| [CONTRIBUTING.md](CONTRIBUTING.md) | 开发环境、测试规范与安全审查准则 |
| [在线文档站](https://overkazaf.github.io/cap/) | GitHub Pages 产品展示与文档站（双主题 + 中英切换） |

---

## 参与贡献与自动化 Issue 处理

欢迎提交 Issue、PR 或加入 [Discord 社区](https://discord.gg/yz6QDy4WCK) 交流：

- **自动化分诊与修复 PR（`agy`）**：新提交的 Issue 会由 [`.github/workflows/agy-issue-triage.yml`](.github/workflows/agy-issue-triage.yml) 进行只读根因分诊；维护者评论 `/ai-fix` 或添加 `ai-fix` 标签后，[`.github/workflows/agy-issue-autofix.yml`](.github/workflows/agy-issue-autofix.yml) 会自动修复代码、跑单测并提交 PR，**等待人工 Review 后合并**（详见 [docs/agy-issue-automation.md](docs/agy-issue-automation.md)）。
- 开发与提交规范请参阅 [CONTRIBUTING.md](CONTRIBUTING.md)。

> **合规与授权声明**：`cap` 仅面向经授权的安全研究、调试分析与互操作性验证场景。请仅对你拥有所有权或已获明确授权的设备、应用和网络流量进行抓包与分析。

## 开源协议

© 2026 [0xaf (@overkazaf)](https://github.com/overkazaf) · 基于 [MIT License](LICENSE) 开源。
