<div align="center">

# cap

**Capture · Analyze · Publish — The Reverse-Engineering MITM Proxy & Autonomous Multi-Agent Workbench**

Go + Wails v2 + Svelte 4 Native Desktop GUI · Full-Screen Split TUI & 22-Command CLI · LLM-Ready Compact JSONL Context · Automatic Signature Algorithm Inference · 5-Language Request Codegen · Hot-Reloading Py/Node/Sh Plugins · 4-Specialist AI RE Swarm & Gateway Pro

**[English](./README.md) | [简体中文](./README_CN.md)** · **[🌐 Live Website & Docs](https://overkazaf.github.io/cap/)** · **[Full CLI & Module Reference](./docs/features-reference.md)** · **[Discord](https://discord.gg/yz6QDy4WCK)**

[![CI](https://github.com/overkazaf/cap/actions/workflows/ci.yml/badge.svg)](https://github.com/overkazaf/cap/actions/workflows/ci.yml)
[![Stars](https://img.shields.io/github/stars/overkazaf/cap?style=flat-square&color=88c0d0)](https://github.com/overkazaf/cap/stargazers)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![GUI](https://img.shields.io/badge/GUI-Wails_v2_%2B_Svelte_4-FF3E00?style=flat-square&logo=svelte&logoColor=white)](#4-stage-desktop-workbench--tui--cli)
[![Codegen](https://img.shields.io/badge/Codegen-5_Languages_%2B_LLM_JSONL-a3be8c?style=flat-square)](#llm-ready-export-signature-inference--5-language-codegen)
[![AI Swarm](https://img.shields.io/badge/AI_RE_Swarm-4_Specialists_%C2%B7_22_Tools-b48ead?style=flat-square)](#workflow-studio-4-specialist-ai-swarm--4d-audit-vault)
[![License](https://img.shields.io/badge/License-MIT-2ea043?style=flat-square)](./LICENSE)

<br>

<img src="docs/screenshots/pipeline-hub.png" alt="cap 01 Start Overview Hub, Multi-Platform Adaptive RE Pipeline, and Unified Workspaces" width="960">

</div>

---

## Why `cap`

> **`cap` = `C`apture → `A`nalyze → `P`ublish (→ repeat).**

General-purpose HTTP proxies (`mitmproxy`, `Proxyman`, `Reqable`, `Burp Suite`) excel at web debugging, yet stop short where **protocol & mobile reverse engineering** actually begins: stripping telemetry noise for LLMs, inferring how `X-Sign` / `signature` digests were computed, correlating endpoints back to decompiled `JADX` / native `.so` / `PE` / `Mach-O` code, verifying byte-for-byte parity, and publishing reconstructed signers as resilient APIs.

`cap` compiles into a **single Go binary** uniting three synchronized surfaces (**Wails + Svelte Native GUI**, **Flicker-Free Full-Screen TUI**, and **Scriptable CLI**) over one SQLite-backed reverse-engineering engine:

- **MITM Traffic Capture Built for RE:** Live HTTP/HTTPS/WebSocket/SSE interception (`internal/proxy`), **8-Point AI Capture Doctor**, 1-click **Preset Rootable Android 13–15 AVD Manager**, **Android Companion Guard APK `v1.3.3`** (auto-restore watchdog + on-device traffic viewer), iOS `.mobileconfig` kit, and macOS Keychain / Windows WinINET CA onboarding.
- **LLM-Ready Context Export (`cap export -f agent`):** Compresses noisy flows into token-efficient **Agent JSONL** (`internal/export/agent`), automatically flagging signature/timestamp/nonce/appkey fields and correlating endpoints with decompiled JADX classes (`internal/context`).
- **Automatic Signature Algorithm Inference (`internal/sign`):** Fingerprints `sign`/`hash`/`hmac`/`token`/`digest` parameters by length & encoding (`hex` / `base64`), actively verifies recipes like `MD5(sorted_params)`, `SHA1(sorted_params)`, `SHA256(sorted_params)`, narrows `HMAC-MD5/SHA1/SHA256/SHA512`, guesses input concatenation formulas (`sorted_params + ts + nonce + secret`), and enforces a **Byte-for-Byte Signature Parity Gate**.
- **5-Language Runnable Codegen (`cap export -l ...`):** Generates zero-boilerplate, pipe-ready request code in **`curl`**, **`python`**, **`go`**, **`java`**, and **`js`** (`--lang all` renders all 5 side-by-side).
- **Replay, Live Breakpoints & Multi-Runtime Plugins:** 1-click Replay, Modify-Replay, and structured Response Diff (`internal/replay`); priority Intercept/Mock Rules & Held Breakpoints (`internal/rules`); and hot-reloading `~/.cap/plugins/*.json` plugins across **`builtin`**, **`python3`**, **`node`**, and **`sh`** runtimes (`request_filter`, `response_modifier`, `analyzer`).
- **Autonomous 4-Specialist AI Swarm & Service Gateway Pro:** Visual **Workflow Studio** (12 RE node kinds, up to 50 self-looping iterations), **4-Specialist Swarm** (`Static → Dynamic → Algo → Deploy` with 22 tools, **60fps 3D Evidence Blackboard**, and **4D Anti-Fixation SHA-256 Vault**), and **Restored-First Gateway Pro** (`/gw/<slug>` Open API with worker/account/proxy pools, Prometheus, OpenAPI 3.0.3 & Docker export).

---

## System Architecture

```mermaid
flowchart LR
    subgraph Targets["Multi-Platform Targets"]
        AND["Android 7-15 (8-Pt Doctor · Guard APK v1.3.3 · AVD)"]
        IOS["iOS (.mobileconfig · Mach-O / IPA Kit)"]
        DESK["Desktop & Web (macOS · Windows PE · Electron ASAR)"]
    end

    subgraph Capture["01-02 · Capture & Traffic Core (Go)"]
        MITM["HTTP/HTTPS/WS/SSE MITM Proxy + 6 JA3/TLS Profiles"]
        RULES["Intercept Rules · Held Breakpoints · Replay & Diff"]
        PLUG["Hot-Reload Plugin Engine (Python3 · Node · Sh · Builtin)"]
        DB[("SQLite Store (~/.cap/flows.db) + Local RE Workspaces")]
    end

    subgraph Analyze["03 · Reverse Analysis & AI Intelligence"]
        EXPORT["LLM-Ready Agent JSONL + 5-Lang Codegen (curl/py/go/java/js)"]
        SIGN["Sign Algorithm Inference (MD5/SHA/HMAC) + JADX Correlation"]
        RE["Pure-Go PE/Mach-O/ELF/AXML · r2 · Frida · Unidbg/Qiling/angr · AES DFA"]
        SWARM["4-Specialist AI Swarm (22 Tools) + 3D Blackboard + 4D SHA-256 Audit"]
    end

    subgraph Publish["04 · Publish & Recursive Loop"]
        PARITY["Byte-for-Byte Signature Parity Verifier"]
        GW["Service Gateway Pro (/gw/<slug> · Pools · Circuit · Docker)"]
        DOC["Markdown & Academic arXiv HTML Writeup Studio"]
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
    GW -. "Macro-Recursion (Salt / Version Drift)" .-> MITM
```

<details>
<summary>Expand High-Resolution System &amp; Verification Architecture Diagrams</summary>

<p align="center">
  <img src="docs/screenshots/architecture-en.png" alt="cap System Architecture" width="100%">
</p>
<p align="center">
  <img src="docs/screenshots/data-verification-flow-en.png" alt="cap Data and 4D Anti-Fixation Verification Loop" width="100%">
</p>

</details>

---

## Feature Comparison

| Capability | **cap** | mitmproxy | Proxyman | Reqable | Burp Suite |
|---|---|---|---|---|---|
| **Open Source & Distribution** | ✅ **MIT · Single Go Binary** | ✅ MIT · Python | ❌ Proprietary (macOS) | ❌ Proprietary | ❌ Proprietary (JVM) |
| **Desktop GUI + TUI + CLI** | ✅ **Wails+Svelte GUI + Split TUI + CLI** | ✅ TUI + CLI + Web | ◐ Native GUI + basic CLI | ◐ GUI + basic CLI | ◐ Java GUI |
| **Bilingual UI (`EN` / `简体中文`)** | ✅ **GUI + TUI + CLI + Guard APK** | ❌ | ❌ | ✅ | ❌ |
| **LLM / Agent-Ready Context Export** | ✅ **Compact JSONL (`cap export -f agent`)** | ❌ Verbose HAR | ❌ HAR / cURL | ❌ HAR / cURL | ❌ XML / HAR |
| **Automatic Signature Inference** | ✅ **MD5/SHA/HMAC recipe + input guess + Parity** | ❌ | ❌ | ❌ | ❌ |
| **Multi-Language Request Codegen** | ✅ **5 languages (`curl`/`python`/`go`/`java`/`js`)** | ◐ Addon / basic | ✅ Built-in | ✅ Built-in | ◐ Extensions |
| **Replay, Breakpoints & Diff** | ✅ **Replay, Modify-Replay, Held BP & Side-by-Side Diff** | ✅ | ✅ | ✅ | ✅ |
| **Scriptable Plugin Runtimes** | ✅ **Hot-reload `python3` / `node` / `sh` / `builtin`** | ✅ Python addons | ✅ JS scripts | ✅ Python scripts | ✅ Java/Python BApps |
| **Schema-Less Protobuf Wire AST** | ✅ **Lossless AST decode & re-encode + 34+ CryptoLab ops** | ◐ Basic decode | ✅ Protobuf viewer | ◐ With `.proto` | ◐ Extension |
| **Android One-Cmd Setup & Watchdog** | ✅ **8-Pt AI Doctor + APEX CA + Guard APK `v1.3.3` + AVDs** | ❌ Manual | ◐ Cert helper | ◐ Cert helper | ❌ Manual |
| **Static/Dynamic Binary & APK RE** | ✅ **AXML/ELF/PE/Mach-O/ASAR + Frida + Unidbg/Qiling/angr + DFA** | ❌ | ❌ | ❌ | ❌ |
| **Autonomous Multi-Agent RE Swarm** | ✅ **4 Specialists · 22 Tools · 3D Blackboard · 4D Audit** | ❌ | ❌ | ❌ | ❌ |
| **Flow-to-Production API Gateway** | ✅ **Gateway Pro (`/gw/<slug>`, Worker/Account Pools, Docker)** | ❌ | ❌ | ❌ | ❌ |

---

## LLM-Ready Export, Signature Inference & 5-Language Codegen

### 1. Compact LLM/Agent JSONL & JADX Context (`internal/export/agent` + `internal/context`)

Raw HAR dumps waste thousands of tokens on static cookies and asset headers. `cap export --format agent` emits clean, uncolored JSONL ready to pipe straight into Claude Code, Codex, `0xAF-Re`, or clipboard — automatically annotating signature-related parameters and matching URL paths to decompiled JADX Java/Kotlin call sites:

```bash
# Export all captured flows (or --flow f12) as compact LLM-ready JSONL
cap export --format agent | pbcopy
cap export --format agent --flow f12
```

### 2. Multi-Language Request Code Generation (`internal/export/codegen`)

Generate standalone, runnable client snippets from any captured flow ID (`curl`, `python`, `go`, `java`, `js`, or `all`):

```bash
cap flows --host api.novapay.dev --method POST -n 20
cap export --flow f12 -l python        # Raw runnable Python requests script
cap export --flow f12 -l go            # Raw runnable Go net/http client
cap export --flow f12 -l all           # Side-by-side curl, Python, Go, Java & JS
```

### 3. Automatic Signature Algorithm Inference & Parity Gate (`internal/sign`)

- **Heuristic Parameter & Companion Detection:** Automatically isolates signature-bearing keys (`sign`, `signature`, `hash`, `hmac`, `token`, `digest`) alongside companion inputs (`timestamp`/`ts`/`_t`, `nonce`, `appkey`).
- **Active Recipe Verification & Secret Search:** Fingerprints character length (`24`/`28`/`32`/`40`/`44`/`64`/`88`/`128`) and encoding (`hex`/`base64`), actively recomputes parameter-sorted recipes (`MD5(sorted_params)`, `SHA1(sorted_params)`, `SHA256(sorted_params)`), ranks `HMAC-MD5/SHA1/SHA256/SHA512` candidates, and verifies recovered signers via `cap pipeline parity` before gateway promotion.

### 4. Hot-Reloading Multi-Runtime Plugins (`internal/plugin`)

Drop JSON plugin manifests into `~/.cap/plugins/*.json` (or author and test unsaved drafts live in the single-page GUI `PluginWorkbench` with `FlowSearchPicker` and `⌘Enter`):

- **3 Hook Types:** `request_filter`, `response_modifier`, and `analyzer`
- **4 Runtimes:** `builtin`, `python3`, `node`, and `sh` (executed in isolated Unix process groups with `1..60s` timeouts, `HostPattern` / `PathPattern` glob or `/regex/` filters, and bounded execution logs).

---

## 4-Stage Desktop Workbench, TUI & CLI

| Stage | Shortcut | Core Workbenches |
|---|:---:|---|
| **01 · Start** | `⌘1` | **Unified Local Workspaces** (`cap workspace`), **Multimodal One-Shot Launch** with **Preflight Gate**, **Workflow Studio** (12 RE node kinds, 7 presets, up to 50 self-looping iterations), **Safe Package Vault**, and **External Intel**. |
| **02 · Capture** | `⌘2` | **HTTP/HTTPS/WS/SSE MITM Proxy**, **Flows Inspector & AI Target Breakthrough**, **8-Point AI Capture Doctor**, **Preset Android 13–15 AVD Manager**, **Guard APK `v1.3.3`**, **Desktop/iOS Onboarding**, **Rules & Held Breakpoints**, **Plugins**, and **Site Recon & Nmap**. |
| **03 · Analyze** | `⌘3` | **4-Specialist AI RE Swarm (`⌘I`)**, **60fps 3D Evidence Blackboard**, **Interactive Call-Chain Graph**, **Cipher Copilot (`⌘/`)**, **Frida Studio**, **DeepTrace 6-Swimlane Graph**, **Pure-Go PE/Mach-O/ELF/AXML/ASAR**, **Unidbg/Qiling/angr + AI Auto-Heal**, **CryptoLab & 0.31ms AES-128 Round-9 DFA**, **Deobf/VMP**, and **ExecTrace Taint**. |
| **04 · Publish** | `⌘4` | **Restored-First Service Gateway Pro** (`/gw/<slug>` Open API, proxy/device/account/worker pools, LRU cache, circuit breaker, Prometheus, OpenAPI 3.0.3 & Docker export), **Persistent Multi-Tab PTY Terminal**, **4D SHA-256 Archive Vault**, and **Markdown / arXiv HTML Writeup Studio**. |

### Workflow Studio, 4-Specialist AI Swarm & 4D Audit Vault

| | |
|---|---|
| <img src="docs/screenshots/ai-swarm-warroom.png" alt="4-Specialist AI RE Swarm Master Console" width="460"><br><sub><strong>4-Specialist AI RE Swarm (<code>⌘I</code>)</strong> — Adaptive DAG across Static, Dynamic, Algo &amp; Deploy with per-role model binding and crash-safe checkpoints.</sub> | <img src="docs/screenshots/blackboard-3d.png" alt="60fps Interactive 3D Evidence Blackboard" width="460"><br><sub><strong>60fps 3D Evidence Blackboard</strong> — Single-canvas 2D sprite spatial graph across 5 RE planes (0% idle GPU) synced with Case Notes.</sub> |
| <img src="docs/screenshots/capture-doctor-avd.png" alt="8-Point AI Capture Doctor & Preset RE AVD Manager" width="460"><br><sub><strong>8-Point AI Capture Doctor &amp; AVD Manager (<code>⌘2</code>)</strong> — Automated ADB/APEX CA/Guard v1.3.3 self-healing + rootable Pixel AVDs.</sub> | <img src="docs/screenshots/gateway-pro.png" alt="Restored-First Service Gateway Pro" width="460"><br><sub><strong>Service Gateway Pro (<code>⌘4</code>)</strong> — Promote parity-verified signers to <code>/gw/&lt;slug&gt;</code> Open APIs with worker pools &amp; Docker export.</sub> |
| <img src="docs/screenshots/re-crypto-dfa.png" alt="CryptoLab & White-Box AES-128 Round-9 DFA" width="460"><br><sub><strong>CryptoLab &amp; AES-128 DFA (<code>⌘3</code>)</strong> — 34+ cipher/codec ops (SM4/AES/ChaCha20), schema-less Protobuf AST, and 0.31ms Round-9 DFA.</sub> | <img src="docs/screenshots/ai-4d-audit-archive.png" alt="4D Anti-Narrative-Fixation Verification & SHA-256 Vault" width="460"><br><sub><strong>4D Anti-Fixation Audit &amp; SHA-256 Vault</strong> — Explicit Hypothesis Ledger, Devil's-Advocate critic, and tamper-evident case manifests.</sub> |

> Browse all 24+ Retina screenshots (DeepTrace, Frida Studio, ExecTrace Taint, Recon, Android Companion APK, Writeup Studio) in [`docs/features-reference.md`](./docs/features-reference.md#screenshots) or on the [**Interactive Showcase Website**](https://overkazaf.github.io/cap/).

---

## Quickstart & Installation

### Prerequisites

- **Go `1.27+`** and **Node.js `22+`** (builds embedded Svelte 4 frontend assets)
- **macOS Desktop GUI:** Xcode Command Line Tools (`CGO_ENABLED=1`)
- **Linux:** Builds standalone TUI + CLI (`CGO_ENABLED=0`) out of the box; optional Wails Desktop GUI requires `libgtk-3-dev`, `libwebkit2gtk-4.1-dev`, and `pkg-config`

### Build from Source

```bash
git clone https://github.com/overkazaf/cap.git
cd cap

# Build Svelte 4 frontend, verify embedded SHA-256 assets, and compile dist/cap
make assets
make build

# Optional on Ubuntu 24.04: enable Wails v2 Desktop GUI on Linux (WebKit2GTK 4.1)
BUILD_CGO_ENABLED=1 WAILS_TAGS="desktop,production,webkit2_41" make build

# Run offline Go + embedded asset checks & Svelte frontend unit suites
make check
node --test frontend/src/lib/*.test.mjs
```

### 60-Second Workflows

```bash
# 1. Launch the 4-Stage Native Desktop GUI (Start ⌘1 · Capture ⌘2 · Analyze ⌘3 · Publish ⌘4)
./dist/cap gui

# 2. Seed the zero-setup SignLab sandbox to experience Capture -> Parity -> Gateway offline
./dist/cap pipeline demo

# 3. Start live MITM capture in the full-screen split-pane TUI & connect Android Guard v1.3.3
./dist/cap start --tui -a 0.0.0.0:8080 --auto-disconnect
./dist/cap android connect

# 4. Query flows, export LLM-ready Agent JSONL, or generate 5-language request code
./dist/cap flows --method POST -n 20
./dist/cap export --format agent | pbcopy
./dist/cap export --flow f1 -l all

# 5. Run 1-click 6-step APK intake & launch the 4-specialist autonomous AI RE swarm
./dist/cap pipeline run target.apk
./dist/cap ai swarm --apk target.apk --goal "Recover X-Sign header generation" --mode adaptive
./dist/cap ai archive --verify
```

---

## CLI & Configuration Reference

All 22 subcommands accept `--lang en|zh` (auto-detected from `CAP_LANG` / `LANG`) and support machine-readable `--json` outputs where applicable:

| Group | Subcommands | Purpose |
|---|---|---|
| **Capture & Export** | `cap start` · `cap tui` · `cap gui` · `cap flows` · `cap export` | Run HTTP(S) MITM proxy, split-pane TUI, Wails Desktop GUI, filter SQLite flows, and export 5-lang code or LLM Agent JSONL |
| **Device & Instrumentation** | `cap android` · `cap frida` · `cap unpin` | One-command Android proxy/APEX CA/Guard `v1.3.3` setup, Frida stealth server & hook runner, 4-strategy SSL unpinning |
| **Workspaces & Intake** | `cap workspace` · `cap pipeline` · `cap pkg` · `cap notes` | Local-directory RE workspaces, 6-step APK intake & SignLab demo, SSRF-safe Package Vault, Case Notebook & redacted reports |
| **Binary, Crypto & TLS RE** | `cap re` · `cap repro` · `cap crypto` · `cap tls` · `cap deobf` · `cap exectrace` | Static `r2`/ELF/PE/Mach-O/IPA, Unidbg/Qiling/angr + Auto-Stub, 34+ CryptoLab ops & AES-128 DFA, 6 JA3/mTLS profiles, 13-packer/OLLVM/VMP & taint slicing |
| **AI Swarm, Recon & Gateway** | `cap ai` · `cap gateway` · `cap recon` · `cap intel` | 4-specialist AI RE Swarm, 4D SHA-256 Archive Vault, Multi-Model Harness/Writeup, `/gw/<slug>` Gateway Pro, authorized Recon/Nmap & External Intel |

### Storage & Configuration Layout (`~/.cap/`)

| Path | Role |
|---|---|
| `~/.cap/flows.db` | Default SQLite traffic & stream store (override via `-d` / `--db`) |
| `~/.cap/ca-cert.pem` & `ca-key.pem` | Auto-generated local MITM root CA certificate & private key (`--cert-dir`) |
| `~/.cap/plugins/*.json` | Hot-reloaded `python3` / `node` / `sh` / `builtin` traffic & analyzer plugins |
| `~/.cap/cases/<case_id>/` | Tamper-evident case archive vault sealed by SHA-256 `manifest.json` |
| `~/.cap/ai-usage.json` | Persistent per-model token consumption & cost ledger (`cap ai usage`) |

---

## Related Ecosystem

Explore sibling reverse-engineering agents and developer tools by [@overkazaf](https://github.com/overkazaf):

| Project | Description |
|---|---|
| [**`re-agent` (`0xAF-Re`)**](https://github.com/overkazaf/re-agent) | **Verifiable Reverse-Engineering & CTF Agent** — Multi-role `planner`/`executor`/`researcher`/`auditor` routing, 5 Defenses, 34 pure-Go binary/RE tools, 30 embedded RE skills, and a 3D WebGL Forensic Theater. |
| [**`rift`**](https://github.com/overkazaf/rift) | **GPU-First AI Cyberpunk Terminal Workbench** — Built in Rust (`wgpu`), featuring 14 coding-agent Mission Control, pure-Rust `russh` SSH, 16 MiB structural-sharing TimeWarp, and 32 async developer tools. |
| [**`VulnHunter4Ghidra`**](https://github.com/overkazaf/VulnHunter4Ghidra) | Hybrid Ghidra Decompiler High P-Code SSA & `angr` VEX/Z3 vulnerability detection and taint analysis workbench + headless SARIF scanner. |
| [**`D810G`**](https://github.com/overkazaf/D810G) | Ghidra MBA & OLLVM deobfuscation optimizer backed by 96 Mixed Boolean-Arithmetic rules and Z3 equivalence proofs. |

---

## Contributing & Authorized Use Notice

Contributions, bug reports, and feature ideas are welcome! New issues receive automated read-only triage via [`.github/workflows/agy-issue-triage.yml`](./.github/workflows/agy-issue-triage.yml) (see [`docs/agy-issue-automation.md`](./docs/agy-issue-automation.md) and [`CONTRIBUTING.md`](./CONTRIBUTING.md)).

> **Authorized Research Only:** `cap` is built strictly for authorized security research, protocol debugging, and interoperability analysis. Only capture traffic and analyze applications or devices that you own or have explicit permission to test.

## License

© 2026 [0xaf (@overkazaf)](https://github.com/overkazaf) · Released under the [MIT License](./LICENSE).
