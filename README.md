<div align="center">

[![CI](https://github.com/overkazaf/cap/actions/workflows/ci.yml/badge.svg)](https://github.com/overkazaf/cap/actions/workflows/ci.yml)
![Stars](https://img.shields.io/github/stars/overkazaf/cap?style=flat-square&color=58a6ff)
![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go&logoColor=white)
![Svelte](https://img.shields.io/badge/Svelte-4+-FF3E00?style=flat-square&logo=svelte&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-2ea043?style=flat-square)

</div>

# cap

<p align="center">
  <strong>Capture · Analyze · Publish — an autonomous multi-agent reverse-engineering &amp; HTTP(S) MITM workbench</strong><br>
  4-Stage Progressive-Disclosure Desktop GUI · Iterative Workflow Studio · 4-Specialist AI RE Swarm &amp; 3D Evidence Blackboard · Multi-Platform (Android / iOS / Windows / macOS / Electron / Web) · Full-Screen TUI &amp; CLI · EN / 简体中文
</p>

<p align="center">
  <a href="README_CN.md">简体中文</a> ·
  <a href="https://overkazaf.github.io/cap/">Live Docs &amp; Preview</a> ·
  <a href="docs/features-reference.md">Full Reference &amp; CLI Guide</a> ·
  <a href="docs/agy-issue-automation.md">AGY Issue Automation</a> ·
  <a href="https://discord.gg/yz6QDy4WCK">Discord</a>
</p>

---

## Philosophy: Capture · Analyze · Publish

> **`cap` = `C`apture → `A`nalyze → `P`ublish (→ repeat).**
> Reverse engineering shouldn't end as a brittle one-off script. `cap` turns live traffic capture, static/dynamic analysis, algorithm parity verification, and API gateway publishing into a single **reproducible, closed-loop workbench**.

| Stage | Shortcut | Pillars & Core Capabilities |
| :--- | :---: | :--- |
| **01 · Start** | `⌘1` | **Unified Local Workspaces**, **Multimodal One-Shot Launch** with **Launch Preflight Gate** (intent recognition, fast ADB device matching & target alignment), **Workflow Studio** (visual iterative DAG), **Package Vault** (safe source discovery & resumable downloads), and **External Intel**. |
| **02 · Capture** | `⌘2` | Live **HTTP/HTTPS/WebSocket/SSE MITM Proxy**, **Android Capture** (8-Point AI Capture Doctor, Preset RE AVD Manager, Guard APK `v1.3.3`), **iOS Companion Toolkit**, **Desktop Capture** (macOS Keychain/`networksetup` & Windows WinINET/CA trust), **Intercept/Mock Rules**, and **Site Recon & Nmap**. |
| **03 · Analyze** | `⌘3` | **Autonomous 4-Specialist AI RE Swarm** (`⌘I`), **60fps 3D Evidence Blackboard**, **Interactive Call-Chain Graph**, **Cipher Copilot** (`⌘/`), **Frida Studio**, **Unidbg / Qiling / angr + AI Auto-Heal**, **Pure-Go PE / Mach-O / ELF / ASAR Static RE**, **CryptoLab & AES-128 DFA**, **Deobf/VMP**, and **ExecTrace**. |
| **04 · Publish** | `⌘4` | **Restored-First Gateway Pro** (`/gw/<slug>` Open API, proxy/device/account pools, circuit breaker, Prometheus & Docker export), embedded **Signature Parity Verifier**, **4D Anti-Fixation SHA-256 Archive Vault**, **Multi-Model Harness**, and **Markdown / arXiv HTML Writeup Studio**. |

> Global productivity shortcuts: **`⌘K`** Command Palette · **`Ctrl+\``** Quick Shell Drawer · **`⌘⇧T`** Full PTY Terminal · **`⌘I`** AI Swarm Console · **`⌘/`** Cipher Copilot · **`EN` / `简体中文`** instant UI switch.

---

## Key Capabilities

### 1. Workflow Studio & Iterative Self-Looping RE Engine
- **Visual Interactive DAG Canvas** mounted in `01 Start → Workflows` with **12 canonical RE node kinds** (including `prompt_node` for custom reasoning steps and `re_writeup` for automated writeup synthesis) and **7 built-in domain presets** (including `wf-full-re-writeup`).
- **Self-Looping Execution (up to 50 iterations)** with live mid-run node steering, cancellation, **clickable per-node live logs**, and **platform-first routing** across Android, iOS, Windows, macOS, Electron, and Web/MiniApp.

### 2. Autonomous AI RE Swarm, Preflight Gate & 4D Audit Vault
- **Launch Preflight Gate & Multimodal One-Shot**: Deterministic intent parsing, fast ADB device matching, screenshot context attachment, and External Intel (GitHub / arXiv / web) lookup before burning tokens.
- **4-Specialist Swarm (`Static → Dynamic → Algo → Deploy`)**: Adaptive DAG orchestration with per-role model binding, crash-safe checkpoint resume, 22 native tools, **60fps 3D Evidence Blackboard**, and interactive **Call-Chain Graph** exportable to standalone zero-CDN HTML.
- **4D Anti-Narrative-Fixation Audit & Archive Vault**: Scores *Reasoning Depth*, *Pattern Recognition*, *Noise Filtering*, and *Context Integration*, runs an independent Devil's-Advocate critic, and seals `~/.cap/cases/<id>/` with a SHA-256 `manifest.json`.

### 3. Multi-Platform Capture & Pure-Go Static Analysis
- **Android**: 8-Point AI Capture Doctor, Preset RE AVD Manager, SSL Unpinning (Frida / APK patch / Magisk), and **Cap Companion Guard APK `v1.3.3`** (disconnect watchdog + on-device traffic viewer).
- **Windows & macOS Desktop**: Pure-Go **Windows PE32/PE32+**, **macOS `.app`/Mach-O**, and **Electron ASAR** inspection, plus host CA trust & system proxy onboarding (macOS Keychain/`networksetup`, Windows Current User/Machine Root store & WinINET registry detection).
- **iOS**: iOS Companion Toolkit, `.mobileconfig` generator, simulator/device management, and Mach-O Objective-C/Swift metadata extraction.
- **Safe Package Vault & Source Discovery**: SSRF-hardened outbound proxy, official package source discovery (e.g. F-Droid / release endpoints), SHA-256 verification, and resumable download manager with confirm-to-download auto-resume.

### 4. Dynamic RE, Emulation, Cryptography & Gateway Publishing
- **Frida Studio**: AI Script Co-Writer, 1-click capture to Case Notes & 3D Blackboard, and Android 14–15 stability advisor.
- **Emulation & Static Pro**: Unidbg (auto-env patching), Qiling, angr, `r2` / `JADX↔JNI`, IDA/Ghidra symbol bridge, and AI Auto-Heal retry loop.
- **CryptoLab, TLS, Deobf & ExecTrace**: CyberChef-style cipher pipelines (AES/SM4/ChaCha20/RC4), White-Box AES-128 DFA solver, schema-less Protobuf decoder, JA3/TLS fingerprint & mTLS kit, 13+ packer/OLLVM/VMP detectors, and taint-sliced execution traces.
- **Gateway Pro**: Promote verified local/remote signers into production-ready `/gw/<slug>` HTTP endpoints with live parity verification, account rotation, singleflight token refresh, and Docker export.

---

## Visual Tour

<p align="center">
  <img src="docs/screenshots/pipeline-hub.png" alt="01 Start Overview Hub & Multi-Platform Adaptive RE Pipeline" width="100%">
  <br>
  <em><strong>01 Start Workbench</strong> — Workspace switcher, local path masking for screen recordings, multi-platform adaptive pipeline, and 1-click APK intake.</em>
</p>

<p align="center">
  <img src="docs/screenshots/ai-swarm-warroom.png" alt="Autonomous 4-Specialist AI RE Swarm Master Console" width="100%">
  <br>
  <em><strong>Autonomous 4-Specialist AI Swarm</strong> — Adaptive DAG, per-role model binding, live tool telemetry, and checkpoint resume.</em>
</p>

<p align="center">
  <img src="docs/screenshots/blackboard-3d.png" alt="60fps Interactive 3D Evidence Blackboard" width="100%">
  <br>
  <em><strong>60fps 3D Evidence Blackboard</strong> — Spatial evidence graph across 5 reverse-engineering planes synchronized with Case Notes and artifacts.</em>
</p>

<p align="center">
  <img src="docs/screenshots/ai-4d-audit-archive.png" alt="4D Anti-Narrative-Fixation Verification & SHA-256 Case Archive Vault" width="100%">
  <br>
  <em><strong>4D Anti-Fixation Verification &amp; SHA-256 Archive Vault</strong> — Explicit hypothesis ledger, Devil's-Advocate critic, and tamper-evident manifests.</em>
</p>

<p align="center">
  <img src="docs/screenshots/capture-doctor-avd.png" alt="8-Point AI Capture Doctor & Preset RE AVD Manager" width="100%">
  <br>
  <em><strong>Capture Workbench</strong> — 8-Point AI Capture Doctor, Preset RE AVD Manager, Android Guard APK v1.3.3, and Desktop/iOS capture onboarding.</em>
</p>

<p align="center">
  <img src="docs/screenshots/gateway-pro.png" alt="Restored-First Gateway Pro & Parity Verifier" width="100%">
  <br>
  <em><strong>Publish Workbench</strong> — Restored-First Gateway Pro, live signature parity verification, proxy/account pools, and Open API export.</em>
</p>

> Looking for all 20+ screenshots (Call-Chain Graph, Frida Studio, CryptoLab DFA, ExecTrace, Android Companion APK, Recon, Harness/arXiv Writeup)? See the **[Full Feature Reference & Screenshot Gallery](docs/features-reference.md#screenshots)**.

---

## Architecture

<p align="center">
  <img src="docs/screenshots/architecture-en.png" alt="cap System Architecture" width="100%">
</p>

<details>
<summary>Data &amp; Verification Loop Diagram</summary>
<p align="center">
  <img src="docs/screenshots/data-verification-flow-en.png" alt="cap Data and Verification Loop" width="100%">
</p>
</details>

---

## Install & Build

### Prerequisites
- **Go `1.27+`** and **Node.js `22+`** (for building the embedded Svelte 4 frontend)
- **macOS Desktop GUI**: Xcode Command Line Tools (`CGO_ENABLED=1`)
- **Linux Desktop GUI** *(optional)*: `libgtk-3-dev`, `libwebkit2gtk-4.1-dev`, `pkg-config` (Linux CLI builds default to `CGO_ENABLED=0` with no GUI system dependencies)
- **Optional RE toolchains**: `adb`, `frida`, `jadx`, `radare2`, `nmap`, Python 3 (`qiling` / `angr`)

### Build from Source

```bash
git clone https://github.com/overkazaf/cap.git
cd cap

# Build frontend, sync embedded assets, and compile binary into dist/cap
# - macOS: builds full Wails Desktop GUI + TUI + CLI (CGO_ENABLED=1, tags: desktop,production)
# - Linux: builds standalone TUI + CLI (CGO_ENABLED=0)
make assets
make build

# Optional: build Linux binary with Wails Desktop GUI (Ubuntu 24.04 / WebKit2GTK 4.1)
BUILD_CGO_ENABLED=1 WAILS_TAGS="desktop,production,webkit2_41" make build
```

### Run Tests & Asset Verification

```bash
# Network-safe Go tests + embedded frontend asset SHA-256 sync check
make check

# Frontend unit tests (Svelte compiler checks, state stores, locales, hygiene audits)
node --test frontend/src/lib/*.test.mjs

# Extra packages (desktop, workflow, pkgvault, wailsgui)
go test ./internal/desktop ./internal/workflow ./internal/pkgvault ./internal/wailsgui
```

---

## Quick Start

### Path A — Desktop Workbench & Workflow Studio (Recommended)

```bash
# Launch the 4-Stage Native Desktop GUI (Start ⌘1 · Capture ⌘2 · Analyze ⌘3 · Publish ⌘4)
./dist/cap gui
```

1. Open **`01 Start`** to run a **Multimodal One-Shot** goal (guided by the Launch Preflight Gate) or mount an iterative graph in **Workflow Studio**.
2. Or seed the built-in zero-setup **SignLab** sandbox case to explore the full Capture → Analyze → Parity → Gateway loop offline:
   ```bash
   ./dist/cap pipeline demo
   ```

### Path B — Autonomous AI Swarm & 1-Click APK Intake (CLI)

```bash
# 1-click 6-step APK static intake (manifest, TLS pinning, deobf/VMP, JADX↔JNI, ELF .so ranking)
./dist/cap pipeline run target.apk

# Launch the 4-specialist autonomous RE swarm with per-role model binding & 4D archive verification
./dist/cap ai swarm --apk target.apk --goal "Recover X-Sign header generation" --mode adaptive
./dist/cap ai archive --verify
```

### Path C — Live Traffic Capture (Full-Screen TUI / Android)

```bash
# Start MITM proxy inside the interactive full-screen TUI
./dist/cap start --tui

# Connect an Android device (configures proxy, installs CA cert, launches Companion Guard watchdog)
./dist/cap android connect
./dist/cap android status
```

---

## Documentation Map

| Document | Contents |
| :--- | :--- |
| [docs/features-reference.md](docs/features-reference.md) | Complete module deep-dive, full 20+ screenshot gallery, complete CLI/TUI command reference, and repository layout |
| [docs/features-reference_CN.md](docs/features-reference_CN.md) | 完整模块详述、全套 20+ 界面截图、完整 CLI/TUI 命令手册与目录结构（中文） |
| [docs/agy-issue-automation.md](docs/agy-issue-automation.md) | Automated GitHub Issue triage & maintainer-gated auto-fix PR workflow powered by Google Antigravity CLI (`agy`) |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development workflow, testing rules, and security/safety review guidelines |
| [Online Docs Site](https://overkazaf.github.io/cap/) | Interactive GitHub Pages showcase (dual theme + EN/中文 toggle) |

---

## Contributing & Automated Issue Workflow

Contributions, bug reports, and feature ideas are welcome!

- **Automated Triage & Fix PRs (`agy`)**: New issues receive automated read-only root-cause triage via [`.github/workflows/agy-issue-triage.yml`](.github/workflows/agy-issue-triage.yml). Maintainers can trigger verified fix PRs by commenting `/ai-fix` or applying the `ai-fix` label via [`.github/workflows/agy-issue-autofix.yml`](.github/workflows/agy-issue-autofix.yml) (all PRs require human review before merge). See [docs/agy-issue-automation.md](docs/agy-issue-automation.md).
- Read [CONTRIBUTING.md](CONTRIBUTING.md) or join our [Discord community](https://discord.gg/yz6QDy4WCK).

> **Research & Authorized Use Notice**: `cap` is built for authorized security research, debugging, and interoperability analysis. Only inspect traffic, applications, and devices you own or have explicit authorization to test.

## License

© 2026 [0xaf (@overkazaf)](https://github.com/overkazaf) · Released under the [MIT License](LICENSE).
