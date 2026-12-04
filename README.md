<div align="center">

![Stars](https://img.shields.io/github/stars/overkazaf/cap?style=flat-square&color=58a6ff)
![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go&logoColor=white)
![Svelte](https://img.shields.io/badge/Svelte-4+-FF3E00?style=flat-square&logo=svelte&logoColor=white)
![Last Commit](https://img.shields.io/github/last-commit/overkazaf/cap?style=flat-square&color=58a6ff)

</div>

# cap

<p align="center">
  <strong>Capture · Analyze · Publish — an autonomous multi-agent mobile reverse-engineering &amp; HTTP(S) MITM workbench</strong><br>
  4-Workspace Native Desktop GUI · 4-Specialist AI RE Swarm (22 Tools) · 4D Anti-Fixation Audit Vault · Full-Screen TUI · Android Guard APK v1.3.2 · EN / 简体中文
</p>

<p align="center">
  <a href="README_CN.md">中文文档</a> ·
  <a href="https://overkazaf.github.io/cap/">Documentation &amp; Preview</a> ·
  <a href="#philosophy">Philosophy</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#install--build">Install &amp; Build</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#command-reference">CLI &amp; TUI Reference</a>
</p>

---

<a id="philosophy"></a>
## Philosophy: Capture · Analyze · Publish (The Recursive Loop)

> **`cap` = `C`apture → `A`nalyze → `P`ublish (→ repeat).**
> Mobile reverse engineering shouldn't end as a brittle one-off script — it is a **recursive engineering loop** where every verified artifact, parity check, and published endpoint feeds the next cycle of observation and refinement.

| Phase | Workbench Scope | Role in the Loop |
| :--- | :--- | :--- |
| **C · Capture** | `Overview (⌘1)` · `Capture (⌘2)` | Collect raw ground truth — live HTTPS flows (`MITM Proxy` + `Android Guard APK v1.3.2`), static APKs/binaries (`1-Click APK Auto-Intake` with ELF-verified primary `.so` ranking & pure-Go `PT_DYNAMIC` recovery), and authorized asset intelligence (`Site Recon & Nmap`). |
| **A · Analyze** | `Reverse (⌘3)` · `AI Swarm (⌘I)` | Turn black-box captures into empirically verified white-box logic — **Autonomous 4-Specialist RE Swarm** (22 tools, Adaptive DAG, Interactive Call-Chain Graph, **4D Anti-Narrative-Fixation Audit**), `DeepTrace`, `r2` / `JADX↔JNI`, `Frida Studio`, `Unidbg / Qiling / angr`, `CryptoLab / DFA`, and byte-for-byte `Signature Parity`. |
| **P · Publish** | `Publish (⌘4)` · `Archive Vault` | Deliver durable, reproducible outputs — promote verified signers into production `/gw/<slug>` Open API services (`Service Gateway Pro` with Proxy/Device/Account/Worker pools, OpenAPI 3.0.3 & Docker/Compose), seal SHA-256 forensic case archives (`~/.cap/cases/<id>/`), and publish Markdown or single-file academic `arXiv HTML` technical writeups. |

**Why Recursive?**
- **Macro-recursion (`P ↺ C` across target versions)**: Protocols evolve — when an upstream app rotates salts, upgrades a native signer, or triggers `401/403` challenges, the **Published** Gateway's telemetry and fresh captures loop directly back into **Capture**, drive differential **Analysis** (`Signature Parity`, `ExecTrace Diff`, **Reason-Validated Blackboard** updates + auto-rerun, `AI Auto-Heal`), and hot-swap the **Published** signer without breaking downstream callers.
- **Micro-recursion (fractal loops inside stages)**: The same `C → A → P` rhythm recurses inside every investigation — `Capture flow → Analyze trace → Publish Frida hook → Capture runtime I/O`, `Hypothesize → Test & Falsify → Backtrack via 4D Audit → Re-verify`, and `Run harness → Capture failure → AI Diagnose → Patch → Re-Run` (bounded `≤5`-round `AI Auto-Heal` or unbounded **Infinite-Session Swarm** with rolling context compaction).

---

## Screenshots

> Captured at `@2x` Retina resolution in the built-in **Nordic Aurora (`nord`)** dark theme with live `EN ↔ 简体中文` hot-switching. All targets use synthetic demo data (`com.novapay.client` / `novapay-release.apk` / `api.novapay.dev` / `libnovasign.so`).

### Autonomous Multi-Agent RE Swarm, Interactive Call-Chain Graph, 4D Audit Vault & Writeup Studio

<p align="center">
  <img src="docs/screenshots/ai-swarm-warroom.png" alt="Fullscreen Multi-Agent RE Swarm War-Room — 4 Specialist Lanes, Adaptive DAG, 3D Sidecar Briefing & Live Steering" width="100%">
  <br>
  <strong>Multi-Agent RE Swarm War-Room (<code>⌘I</code>) — 4 Specialist Lanes, Adaptive DAG &amp; 3D Sidecar Briefing</strong><br>
  <em>Fullscreen War-Room running all 4 specialist agents side-by-side (<code>01 Static Analyst</code>, <code>02 Dynamic Debugger</code>, <code>03 Algo Restorer</code>, <code>04 Service Deployer</code>) with per-role model binding (e.g., <code>glm-5.3</code>, <code>deepseek-v4-flash</code>, <code>glm-5.3-flash</code>), dependency-gated <strong>Adaptive DAG</strong> scheduling, 5/5 Verified Milestones, automatic rolling <strong>Memory Compaction</strong>, a non-blocking <strong>3D Sidecar Progress Briefing</strong> rail, and unified mid-flight <strong>Live Steering</strong> / Reply-to-Continue with inline <code>Swap APK</code> &amp; <code>Switch Device</code>.</em>
</p>

<p align="center">
  <img src="docs/screenshots/ai-callchain-graph.png" alt="Interactive RE Call-Chain & Service-Restoration Graph with Expandable Accordion Evidence Inspector" width="100%">
  <br>
  <strong>Interactive Call-Chain &amp; Service-Restoration Graph (<code>AISwarmCallGraph</code>)</strong><br>
  <em>4-tier animated cubic Bézier SVG DAG (<code>01 STATIC → 02 DYNAMIC → 03 ALGO &amp; PARITY → 04 DEPLOY</code>) with WKWebView-safe lazy pointer capture pan/zoom, step-by-step <code>▶ Replay Chain</code>, clickable nodes/edges opening an <strong>Expandable Accordion Evidence Inspector</strong> (untruncated evidence, <code>Revised v2</code> audit tags, formatted JSON tool records, search &amp; kind filters, wide reading mode), and <strong>1-click standalone zero-CDN interactive HTML brief export</strong>.</em>
</p>

<p align="center">
  <img src="docs/screenshots/ai-4d-audit-archive.png" alt="4D Anti-Narrative-Fixation Verification Scorecard, Explicit Hypothesis Ledger & SHA-256 Case Archive Vault" width="100%">
  <br>
  <strong>4D Anti-Narrative-Fixation Verification &amp; SHA-256 Case Archive Vault</strong><br>
  <em>Grounded in the <a href="https://overkazaf.github.io/blogs/posts/llm-deobfuscation-quarkslab-four-dimensional-framework/">Quarkslab / overkazaf Four-Dimensional Framework</a>: scores <code>Reasoning Depth</code>, <code>Pattern Recognition</code>, <code>Noise Filtering</code>, and <code>Context Integration</code>, tracks an <strong>Explicit Hypothesis Ledger</strong> (falsified <code>H1</code> → backtracked verified <code>H2</code>), runs 5 Narrative Fixation Detectors + independent Devil's-Advocate LLM Critic + hard disk syntax checks, and seals every file under <code>~/.cap/cases/&lt;case_id&gt;/</code> with a SHA-256 <code>manifest.json</code>.</em>
</p>

<p align="center">
  <img src="docs/screenshots/ai-harness-writeup.png" alt="Multi-Model RE Harness Comparison & Reverse Writeup / arXiv Academic HTML Paper Studio" width="100%">
  <br>
  <strong>Multi-Model RE Harness &amp; Reverse Writeup / arXiv Paper Studio (<code>Overview → AI Harness &amp; Writeup</code>)</strong><br>
  <em>Compare multiple LLM profiles side-by-side (e.g., <code>deepseek-v4-flash</code> vs. <code>glm-5.3</code> vs. <code>glm-5.3-flash</code>) with token telemetry, injectable RE Skills, cross-model consensus, and 1-click publication-grade <code>reverse-writeup</code> (Markdown + Mermaid + tables) or single-file academic <code>arxiv-writeup</code> HTML preprints with sandboxed preview, Format PASS validation, and safe 2-step deletion.</em>
</p>

### Ultra-Clean 4-Workspace Workbench, 1-Click Auto-Intake & Interactive Onboarding

<p align="center">
  <img src="docs/screenshots/pipeline-hub.png" alt="Overview Hub (⌘1) — Ultra-Clean 4-Workspace Sidebar, 5-Stage Visual DAG & 1-Click APK Auto-Intake" width="100%">
  <br>
  <strong>Overview Hub (<code>⌘1</code>) — Ultra-Clean 4-Workspace Architecture, 5-Stage DAG &amp; 1-Click APK Auto-Intake</strong><br>
  <em>Streamlined 4-workspace sidebar (<code>Overview ⌘1</code> · <code>Capture ⌘2</code> · <code>Reverse ⌘3</code> · <code>Publish ⌘4</code> + minimal footer <code>Settings ⌘,</code> &amp; <code>Collapse ⌘B</code>) paired with a decluttered 4-control topbar (<code>AI Agent ⌘I</code>, 1-click Proxy, Quick Note <code>⌘J</code>, <code>⋮</code> popover). Orchestrates the 5-stage visual DAG, 1-click 6-step APK Auto-Intake (with ELF-verified primary <code>.so</code> ranking &amp; pure-Go <code>PT_DYNAMIC</code> recovery), Case Notebook, Signature Parity Verifier, and actionable next-step cards.</em>
</p>

<p align="center">
  <img src="docs/screenshots/onboarding-guide.png" alt="Upgraded 3-Layer Onboarding Wizard — AI Multi-Agent Full-Auto APK RE, APK-Only, Live Device & SignLab Sandbox" width="100%">
  <br>
  <strong>3-Layer Interactive Onboarding &amp; 5-Step APK Playbook</strong><br>
  <em>Scenario Setup Wizard highlighting the recommended <strong>AI Multi-Agent Full-Auto APK RE</strong> (<code>∞ Infinite Session</code>) path alongside APK-Only Static, Live Android Device, and the zero-setup <strong>SignLab Demo Sandbox</strong> (<code>cap pipeline demo</code>), plus a dedicated <strong>APK Playbook</strong> tab, Spotlight Tour, per-stage <code>?</code> Quick-Guide Strip, and Live Progress Checklist.</em>
</p>

### Specialized Reverse-Engineering, Emulation, CryptoLab & Service Gateway Workbenches

<table>
  <tr>
    <td width="50%" valign="top" align="center">
      <img src="docs/screenshots/deeptrace-callgraph.png" alt="DeepTrace Interactive 6-Swimlane Call Graph & Node Evidence Inspector" width="100%"><br>
      <strong>DeepTrace 6-Swimlane Call Graph (<code>Reverse · ⌘3</code>)</strong><br>
      <sub>8-stage cancellable trace pipeline with pure-Go DEX bytecode XRefs, 6-swimlane SVG call graph (<code>Entry/UI → Business → Network/API → Crypto/Sign → Native JNI → HTTP</code>), Module &amp; UML Sequence views, real-time Node Evidence Inspector, SVG/Mermaid export, and 1-click Frida/Emulation/Defense handoffs.</sub>
    </td>
    <td width="50%" valign="top" align="center">
      <img src="docs/screenshots/re-emulate-ai-heal.png" alt="Unidbg / Qiling / angr Algorithm Emulation & Multi-Model AI Auto-Heal Drawer" width="100%"><br>
      <strong>Emulation (Unidbg / Qiling / angr) + AI Auto-Heal (<code>Reverse · ⌘3</code>)</strong><br>
      <sub>ARM64/ARM/x86_64 emulation with JDK-first discovery, Maven classpath caching, isolated Qiling/angr venvs, Unidbg Auto-Stub Assistant, and Frida Env Snapshots — backed by the global <strong>AI Diagnose &amp; Auto-Heal Drawer</strong> with secret redaction, syntax validation, Unified Diffs, and bounded ≤5-round self-healing.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top" align="center">
      <img src="docs/screenshots/recon-workbench.png" alt="Site Recon & Nmap Port Scanner" width="100%"><br>
      <strong>Site Recon &amp; Nmap Scanner (<code>Capture · ⌘2</code>)</strong><br>
      <sub>Authorized DNS / WHOIS / live TLS 1.3 SAN &amp; chain audit, 45+ tech/CDN/WAF fingerprints, <code>0–100</code> 7-header security score gauge, wildcard-aware subdomain enumeration (<code>subfinder</code> + CT logs), allowlisted Nmap XML + pure-Go TCP/banner scanner, and 1-click <em>Flows → Site Recon</em>.</sub>
    </td>
    <td width="50%" valign="top" align="center">
      <img src="docs/screenshots/re-static-pro.png" alt="Static RE: radare2, ELF/Mach-O/IPA, JADX Java-JNI & Symbol Bridge" width="100%"><br>
      <strong>Static RE (radare2 · JADX↔JNI · iOS · Symbol Bridge · <code>⌘3</code>)</strong><br>
      <sub><code>radare2</code> + pure-Go ELF/Mach-O static disassembly (including section-stripped <code>PT_DYNAMIC</code> recovery), pseudo-C (<code>pdg</code>/<code>pdc</code>), read-only <code>r2&gt;</code> console, cached JADX APK/DEX workspace with static &amp; <code>RegisterNatives</code> Java↔JNI cross-linking, iOS FairPlay <code>cryptid</code> audit, and IDA/Ghidra Python Symbol Bridge.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top" align="center">
      <img src="docs/screenshots/re-exectrace-taint.png" alt="ExecTrace & Forward/Backward Register+Memory Taint Analysis" width="100%"><br>
      <strong>ExecTrace &amp; Taint Analysis (<code>Reverse · ⌘3</code>)</strong><br>
      <sub>Multi-format dynamic trace parser (Unidbg, Frida Stalker, Qiling, Java/JNI, JSONL, Tenet), forward &amp; backward register + concrete memory taint slicing, crypto constant &amp; hot-loop detection, ASLR-normalized dual-trace Diff, and Tenet / JSONL / Markdown export.</sub>
    </td>
    <td width="50%" valign="top" align="center">
      <img src="docs/screenshots/re-defense-vmp.png" alt="Deobfuscation, OLLVM, VMP & Modern TLS/mTLS Diagnostics" width="100%"><br>
      <strong>Deobf, OLLVM / VMP &amp; TLS / mTLS Diagnostics (<code>Reverse · ⌘3</code>)</strong><br>
      <sub>Pure-Go hardening audit covering 13+ commercial packers, OLLVM CFF/BCF/SUB, VMP interpreters, and ARM64 inline <code>SVC #0</code> syscalls; composable Frida Stealth / DEX Unpack / angr OLLVM / VMP Stalker generators; plus 6 TLS/JA3 profiles, APK cert/pinning scanner, mTLS validator, and Flutter/Cronet proxy scripts.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top" align="center">
      <img src="docs/screenshots/re-crypto-dfa.png" alt="CryptoLab & White-Box AES-128 Round-9 DFA Solver" width="100%"><br>
      <strong>CryptoLab &amp; White-Box AES-128 DFA (<code>Reverse · ⌘3</code>)</strong><br>
      <sub>34+ CyberChef-style composable codec &amp; cipher ops (custom-alphabet Base64, custom-IV MD5/SHA, pure-Go SM4 / AES / ChaCha20 / RC4), schema-less Protobuf wire AST decode &amp; lossless re-encode, and a sub-millisecond (<code>0.31ms</code>) <strong>White-Box AES-128 Round-9 DFA</strong> master-key solver with Unidbg/Qiling fault-injection script generators.</sub>
    </td>
    <td width="50%" valign="top" align="center">
      <img src="docs/screenshots/gateway-pro.png" alt="Service Gateway Pro Open API Hub" width="100%"><br>
      <strong>Service Gateway Pro (<code>Publish · ⌘4</code>)</strong><br>
      <sub>1-click Flow-to-Open-API publishing (<code>/gw/&lt;slug&gt;</code>) backed by Proxy IP failover pools, virtual &amp; ADB Device Fingerprints, Multi-Account pools with singleflight <code>401/403</code> auto-refresh, Managed Signer Worker Pools (<code>1..8</code> Unidbg/Qiling/Script instances), per-route LRU TTL cache, Circuit Breaker, 6 TLS/JA3 profiles + mTLS, Prometheus metrics, OpenAPI 3.0.3, and Docker/Compose export.</sub>
    </td>
  </tr>
</table>

### Android Companion Guard APK (`v1.3.2`) — Mobile Watchdog & In-App Live Traffic Viewer

<table>
  <tr>
    <td width="33.3%" valign="top" align="center">
      <img src="docs/screenshots/android-companion-guard.png" alt="Cap Guard APK v1.3.2 Guard Tab" width="100%"><br>
      <strong>Guard &amp; CA Trust Inspector</strong><br>
      <sub>Rootless <code>WRITE_SECURE_SETTINGS</code> &amp; Root VPN/iptables auto-cleanup watchdog, USB <code>adb reverse</code> + <code>127.0.0.1</code> loopback fallback, 1-tap Reconnect Proxy with reachability pre-check, and zero-root <code>AndroidCAStore</code> + Android 14+ APEX Conscrypt CA verification.</sub>
    </td>
    <td width="33.3%" valign="top" align="center">
      <img src="docs/screenshots/android-companion-traffic.png" alt="Cap Guard APK v1.3.2 Live Traffic Viewer" width="100%"><br>
      <strong>In-App Live Traffic Viewer</strong><br>
      <sub>Token-authenticated (<code>X-Cap-Token</code>) live mobile flow stream directly over the proxy loopback — real-time <code>Flows / Req/s / Volume</code> KPIs, Pause/Clear/Config controls, instant search, and method/status/HTTPS filter chips.</sub>
    </td>
    <td width="33.3%" valign="top" align="center">
      <img src="docs/screenshots/android-companion-detail.png" alt="Cap Guard APK v1.3.2 Flow Detail Sheet" width="100%"><br>
      <strong>On-Device Flow Detail Sheet</strong><br>
      <sub>3-pane segmented inspector (<code>Overview / Request / Response</code>) with full headers, syntax-formatted pretty JSON bodies, binary/truncation badges, and 1-tap <strong>Copy URL</strong> &amp; <strong>Copy cURL</strong>.</sub>
    </td>
  </tr>
</table>

---

## Why cap?

Most HTTP proxies (Burp Suite, mitmproxy, HTTP Toolkit) are designed for web security testing rather than **autonomous mobile app reverse engineering and API reconstruction**. `cap` unites a fast Go MITM core, a 4-workspace native Wails desktop workbench, a 4-specialist Multi-Agent RE Swarm with 4D anti-fixation verification, a flicker-free full-screen TUI, and a self-healing Android Companion Guard APK into a single binary:

| Capability | Burp Suite | mitmproxy | HTTP Toolkit | **cap** |
|------------|:----------:|:---------:|:------------:|:-------:|
| Autonomous Multi-Agent RE Swarm & Infinite Session | ✗ | ✗ | ✗ | **✓ 4 Specialists · 22 Tools · Adaptive DAG · 3D Reporter · Live Steering** |
| Interactive Call-Chain Graph & 4D Anti-Fixation Audit | ✗ | ✗ | ✗ | **✓ 4-Tier SVG DAG + HTML Brief · SHA-256 Vault · 4D Scorecard & Critic** |
| RE Skill Registry, Multi-Model Harness & Writeup Studio | ✗ | ✗ | ✗ | **✓ 9 Built-in + `SKILL.md` Import · Multi-Model Eval · Markdown & arXiv HTML** |
| 4-Workspace Workbench & 5-Stage Visual Pipeline | ✗ | ✗ | ✗ | **✓ `⌘1–⌘4` Hubs · ELF-Verified Auto-Intake · Parity · Promote Signer** |
| Multi-Model AI Auto-Heal Loop | ✗ | ✗ | ✗ | **✓ 7 Presets (OpenAI/Claude/Gemini/DeepSeek/GLM/Qwen/Ollama) · ≤5x Loop** |
| CLI-first automation | ✗ GUI only | ✓ mitmdump | ✗ GUI only | **✓ ANSI CLI + `--json`** |
| Full-screen interactive TUI | ✗ | ✓ mitmproxy | ✗ | **✓ split-pane (`cap tui`)** |
| Native desktop GUI | ✗ Java/Swing | △ mitmweb (basic) | ✓ Electron | **✓ Wails v2 + Svelte 4** |
| Multi-language (`EN` / `简体中文`) | ✗ | ✗ | ✗ | **✓ GUI + TUI + CLI + APK** |
| LLM/Agent-ready output | ✗ XML/HAR | △ HAR (verbose) | △ HAR | **✓ compact JSONL** |
| Multi-language codegen | ✗ | △ curl + Python | ✗ | **✓ 5 languages** |
| Sign param auto-detect & inference | ✗ | ✗ | ✗ | **✓ MD5/SHA/HMAC + Parity Gate** |
| Site Recon & Nmap Port Scanner | ✗ | ✗ | ✗ | **✓ DNS/WHOIS/TLS/Tech/Subdomains/Nmap + Native TCP** |
| RE Notebook & Redacted Reports | △ Notes | ✗ | ✗ | **✓ Cases / Evidence Board / `⌘J` Drawer / Redacted MD Export** |
| Interactive Onboarding & Sandbox Demo | ✗ | ✗ | △ Docs | **✓ 3-Layer Wizard / 5-Step APK Playbook / Live Checklist + SignLab** |
| Static analysis & DeepTrace | ✗ | ✗ | ✗ | **✓ 8-stage live jadx / DEX / 6-Swimlane Call Graph** |
| Frida Studio & live hooking | ✗ | ✗ | ✗ | **✓ Server deploy / live hot-reload / Trace→Hook** |
| Native RE & Emulation (r2/Unidbg/Qiling/angr) | ✗ | ✗ | ✗ | **✓ Static r2/ELF (`PT_DYNAMIC`)/iOS Mach-O / Auto-Stub / JADX↔JNI / Symbol Bridge** |
| Anti-Obfuscation, Anti-Debug & VMP | ✗ | ✗ | ✗ | **✓ 13 packers / OLLVM / Inline SVC / VMP trace** |
| Execution Trace & Taint Analysis | ✗ | ✗ | ✗ | **✓ Multi-format / Reg+Mem Taint / ASLR Diff / Tenet** |
| CryptoLab & White-Box AES DFA | ✗ | ✗ | ✗ | **✓ 34+ Ops (SM4/AES/ChaCha20) / Protobuf AST / R9 DFA** |
| Modern TLS / mTLS & Cert Diagnostics | ✗ | △ basic | △ basic | **✓ 6 TLS/JA3 Profiles / APK Cert+Pin Scan / mTLS / Flutter & Cronet** |
| Service Gateway (Production Open API) | ✗ | ✗ | ✗ | **✓ Proxy/Device/Account Pools / Managed Workers / Cache / Circuit / Prom & Docker** |
| One-cmd Android setup & auto network restore | ✗ | ✗ | △ app-based | **✓ ADB direct + Rootless Guard APK v1.3.2 Watchdog** |
| Cert inject (Android 7–15) & SSL unpinning | △ manual | ✗ manual | ✓ cert only | **✓ APEX Conscrypt / Magisk / KeyChain + 4x Unpin** |
| Intercept rules, breakpoints & replay diff | ✓ | ✓ addon | ✓ Pro | **✓ rules + held breakpoints + side-by-side diff** |
| Persistent embedded terminal | ✗ | ✗ | ✗ | **✓ Persistent multi-tab PTY (survives tab/page switches)** |
| HAR / Charles import | ✓ | ✓ | ✓ | **✓** |
| WebSocket / SSE stream capture | ✓ WS | ✓ WS / △ SSE | ✓ WS | **⧗ experimental** |
| Protobuf auto-decode | ✗ addon | △ addon | ✗ | **✓ Schema-less AST decode & lossless re-encode** |
| Plugin system | ✓ BApp | ✓ addon | ✗ | **✓ single-page Python/Node/Sh workbench** |
| Single binary & open source | ✗ JVM ($449/yr) | ✓ Python (MIT) | ✗ Electron (partial) | **✓ Go single binary · MIT** |

### Maturity Labels

- **Stable**: covered by automated tests and suitable for daily use.
- **Experimental**: implemented and tested, but not yet validated across enough protocol/device combinations for unconditional claims.

The comparison table uses `⧗ experimental` where `cap`'s support exists but is not yet release-hardened. These labels are deliberately conservative.

---

## Architecture

### System Overview

<p align="center">
  <img src="docs/screenshots/architecture-en.png" alt="cap System Architecture — 4-Workspace Mobile RE Workbench, Multi-Agent Swarm & Service-Reconstruction Pipeline" width="100%">
</p>

### Data & Verification Flow

<p align="center">
  <img src="docs/screenshots/data-verification-flow-en.png" alt="cap Data &amp; Verification Flow — Target Ingestion, Dependency-Gated 4-Specialist Swarm, 4D Anti-Fixation Audit, SHA-256 Vault &amp; Recursive P ↺ C Macro-Loop" width="100%">
  <br>
  <strong>Closed-Loop Data, Evidence &amp; 4D Anti-Narrative-Fixation Verification Flow</strong><br>
  <em>End-to-end evidence lifecycle: raw APK (<code>AXML</code> / ELF-verified <code>.so</code> / stripped <code>PT_DYNAMIC</code>) &amp; live HTTPS (<code>flows.db</code> + <code>Guard APK v1.3.2</code>) → dependency-gated 4-specialist swarm (<code>01 Static → 02 Dynamic → 03 Algo &amp; Parity → 04 Deploy</code>, <code>∞ Infinite Session</code>, 3D Sidecar Reporter &amp; 2-layer reason-validated Blackboard) → Quarkslab / overkazaf 4D Audit (Explicit Hypothesis Ledger, 5 Fixation Detectors, disk syntax checks &amp; Devil's-Advocate Critic with falsification backtrack) → SHA-256 Case Archive Vault (<code>~/.cap/cases/&lt;id&gt;/</code>), Call-Chain Graph, Service Gateway Pro, and Writeup Studio feeding the recursive <code>P ↺ C</code> macro-loop.</em>
</p>

---

## Features

### Ultra-Clean 4-Workspace Desktop GUI (`cap gui` · `⌘1–⌘4`)

Native Wails v2 + Svelte 4 desktop workbench compiled into a single binary (no Electron overhead), consolidating all 15 reverse-engineering and service-reconstruction tools into **4 distraction-free primary workspaces** (`⌘1–⌘4`) with a minimal footer (`Settings ⌘,` + `Collapse ⌘B`) and a decluttered 4-control topbar (`✨ AI Agent ⌘I`, 1-click Proxy toggle, Quick Note `⌘J`, and `⋮` Language / Theme / Guide popover):

- **Workbench Shell & Navigation**:
  - **4 Built-in Themes**: **Obsidian Dark**, **Porcelain Light**, **Mocha** (Catppuccin), and **Nordic Aurora (`nord`)** with crisp 1px borders, semantic elevation tokens, and `tabular-nums` monospace telemetry.
  - **Command Palette (`⌘K` / `Ctrl+K`)**: 1-keystroke direct jump to all 15 individual sub-tools (plus AI Swarm War-Room, proxy controls, theme switching, live `EN ↔ 简体中文` hot-toggle, and onboarding).
  - **Global Slide-Over Drawers**: Open the **AI Multi-Agent War-Room & Assistant (`⌘I`)** or the **Quick Note & Evidence Drawer (`⌘J`)** from any workspace without losing state.
- **4 Primary Workspaces (All 15 Tools)**:
  1. **`Overview (⌘1)`** (`PipelineHub`):
     - **Case Command Center & 5-Stage Visual DAG**: Switches seamlessly between `apk-only` static fast-path and `live-device` full capture with prioritized bilingual next-step recommendations.
     - **1-Click 6-Step APK Auto-Intake**: Pure-Go binary AXML manifest inspection, TLS certificate/pinning scan, 13-packer/OLLVM/VMP audit, JADX↔JNI linking, and `r2` + **ELF-verified primary `.so` ranking** with **pure-Go `PT_DYNAMIC` recovery on section-stripped ELFs**.
     - **AI Harness & Writeup Studio**: Multi-model side-by-side RE evaluation, configurable RE Skill Registry, and Markdown / academic `arXiv HTML` report generator.
     - **Case Notebook & Signature Parity Verifier**: Structured evidence pins, Markdown investigation notes, byte-for-byte parity checker, and 1-click Stage 4 → 5 Promote-to-Gateway-Signer.
  2. **`Capture (⌘2)`** (`capture-hub`):
     - **Flows Inspector**: Multi-facet filter toolbar (`/` focus, Flat vs API Groups), draggable `SplitPane`, JSON / XML / Protobuf / Hex inspector, Replay & Modify-Replay, Side-by-Side Flow Diff, Sign Analysis, native loopback **MJPEG Device Monitor**, HAR/Charles import, inline `PluginWorkbench`, and 1-click Parity / DeepTrace / Site Recon / Publish / Pin handoffs.
     - **MITM Capture & Device Setup**: 4-KPI telemetry strip (`req/s`, flows/bytes, active hosts + avg/P95 latency, error rate + TLS alerts), guided 4-step Android APEX CA & Guard v1.3.2 setup, domain scope filters, and Frida quick controls.
     - **Intercept Rules & Breakpoints**: Split-pane rules engine + live **Held Breakpoints** queue (Forward Edited / Mock / Drop 403), 6 action types, and priority ordering.
     - **Site Recon & Nmap Scanner**: Authorized DNS/WHOIS/live TLS 1.3 SAN & chain audit, 45+ tech/CDN/WAF fingerprints, `0–100` 7-header security gauge, subdomains, and allowlisted Nmap XML + pure-Go TCP/banner scanner.
     - **Scriptable Analyzer Plugins**: Single-page workbench (`~/.cap/plugins/*.json` hot-reload) for `python3`, `node`, `sh`, and `builtin` runtimes with live `query_params`, `stdin JSON` preview, `⌘Enter` unsaved draft run, and 1-click **AI Fix**.
  3. **`Reverse (⌘3)`** (`reverse-hub`):
     - **Static RE**: `radare2` + pure-Go ELF/Mach-O disassembly & pseudo-C (`pdg`/`pdc`), `PT_DYNAMIC` recovery on stripped `.so` files, cached **JADX↔JNI** cross-linker (static + `RegisterNatives`), **iOS Mach-O/IPA** FairPlay `cryptid` & ObjC audit, and **IDA Pro / Ghidra / JSON Symbol Bridge**.
     - **Frida Studio**: Full `frida-server` lifecycle (ABI auto-detect, stealth rename, `adb forward`), Python Frida Bridge + CLI fallback, `Spawn`/`Attach`, **live script hot-reload (`⌘R`)**, 1-click **AI Fix**, 7 built-in templates, CodeShare, and **From Trace** hooks.
     - **DeepTrace Call Graph**: 8-stage cancellable trace pipeline with pure-Go DEX bytecode XRefs, 6-swimlane interactive SVG Call Graph, Module & UML Sequence views, and Node Evidence Inspector.
     - **Emulation & ExecTrace**: Unidbg / Qiling / angr harnesses (JDK-first, Maven-cached, isolated venvs, **Auto-Stub Assistant**, **Frida Env Snapshot**, **Bounded ≤5-Round AI Auto-Heal**, **1-Click Promote to Gateway Signer**) + multi-format **ExecTrace & Bidirectional Register/Memory Taint** + ASLR Diff + Tenet export.
     - **CryptoLab & White-Box AES-128 DFA**: 34+ CyberChef-style codec/cipher ops (SM4, AES, ChaCha20, RC4, custom Base64/IV), schema-less **Protobuf Wire AST**, and sub-millisecond (`0.31ms`) Round-9 AES-128 DFA solver.
     - **Deobf & TLS/mTLS Diagnostics**: 13 commercial packers, OLLVM, VMP, ARM64 inline `SVC #0` audit, composable Stealth / DEX Unpack / VMP Trace scripts, 6 TLS/JA3 profiles, APK cert/pin scan, mTLS validator, and Flutter/Cronet compat scripts.
  4. **`Publish (⌘4)`** (`publish-hub`):
     - **Service Gateway Pro**: Production Open API HTTP Gateway (`:9090`, `/gw/<slug>`) with Proxy IP, Device, Multi-Account (singleflight `401/403` auto-refresh), and `1..8` Managed Signer Worker pools, per-route LRU TTL Cache, Circuit Breaker, 6 TLS/JA3 + mTLS, Prometheus, OpenAPI 3.0.3, and Docker/Compose export.
     - **Persistent Multi-Tab Workbench Terminal**: Embedded multi-tab PTY console (`⌘T` / `⌘W` / `Ctrl+Tab` / `Ctrl+L`) that **preserves all tabs, command history, scrollback outputs, and in-flight running commands seamlessly across tab and page switches**, with quick diagnostic presets for `adb`, `frida`, and `curl`.
- **3-Layer Interactive Onboarding & 5-Step APK Playbook** *(reopen anytime via `⋮` → Guide or `⌘K`, or CLI `cap pipeline demo`)*:
  - **Layer 1 — Scenario Setup Wizard & APK Playbook**: 2×2 launch grid featuring the recommended **AI Multi-Agent Full-Auto APK RE** (`∞ Infinite Session`), APK-Only Static, Live Android Device, and the zero-setup **SignLab Demo Sandbox**, plus an interactive **5-Step Zero-to-Deploy APK Playbook** tab.
  - **Layer 2 — Interactive Spotlight Tour & Stage `?` Quick-Guide Strip**: Anchored walkthrough across real UI controls + collapsible per-workspace `?` quick-guide strip.
  - **Layer 3 — Floating Live Progress Checklist**: Auto-detecting milestone tracker synced to your active case.

| Shortcut | Workspace / Action |
|----------|--------------------|
| `⌘1` | **Overview** (`Pipeline Hub` · 5-Stage DAG · 1-Click Auto-Intake · AI Harness & Writeup · Case Notebook · Parity) |
| `⌘2` | **Capture** (`Flows` · `MITM Capture & Devices` · `Rules` · `Site Recon` · `Plugins`) |
| `⌘3` | **Reverse** (`Static RE` · `Frida Studio` · `DeepTrace` · `Emulate & ExecTrace` · `Crypto & DFA` · `Deobf & TLS`) |
| `⌘4` | **Publish** (`Service Gateway Pro` · `Persistent Multi-Tab Terminal`) |
| `⌘I` | **AI Multi-Agent Swarm War-Room & Assistant Drawer** |
| `⌘K` | **Command Palette** (1-keystroke jump to all 15 sub-tools, AI Swarm, themes, `EN/中文` & Onboarding) |
| `⌘J` | **Quick Note & Evidence Drawer** (pin artifacts & Markdown notes from any workspace) |
| `⌘,` / `⌘B` | **Settings** (Appearance, Toolchains, AI Keys & Skills) · **Toggle Sidebar Collapse** |

---

### Autonomous Multi-Agent RE Swarm & Infinite-Session Architecture v2 (`cap ai swarm` · `⌘I`)

A production-grade concurrent multi-agent reverse-engineering engine that drives an entire target APK from raw binary to verified signer, live HTTP 200 parity, and deployable Open API bundle — with human-in-the-loop steering and strict zero-hallucination verification:

```bash
# Run a full 4-specialist Adaptive DAG infinite-session swarm with per-role model binding
cap ai swarm \
  --apk ./novapay-release.apk \
  --goal "Recover X-Nova-Sig, verify 100% byte parity against live traffic, and publish /gw/novapay-order-sign" \
  --mode adaptive --infinite \
  --role-model static-analyst=glm-5.3 \
  --role-model dynamic-debugger=deepseek-v4-flash \
  --role-model algo-restorer=glm-5.3 \
  --role-model service-deployer=glm-5.3-flash \
  --reporter --reporter-interval 45

# Resume an existing persisted swarm session with live follow-up guidance
cap ai swarm --case case-novapay-01 --resume --follow-up "Re-verify header nonce salt against fresh POST /v2/order/sign"

# Inspect persistent token consumption & per-model call history (~/.cap/ai-usage.json)
cap ai usage --case case-novapay-01
```

- **4 Specialist Roles with Per-Role Model Binding**:
  - `01 Static Analyst` (`static-analyst`), `02 Dynamic Debugger` (`dynamic-debugger`), `03 Algo Restorer` (`algo-restorer`), and `04 Service Deployer` (`service-deployer`).
  - Bind different LLM profiles per role (e.g., high-reasoning models like `glm-5.3` / `claude-sonnet` / `gpt-4.1` for static & crypto restoration, fast/economical models like `deepseek-v4-flash` / `glm-5.3-flash` for dynamic triage & deployment, or local **Ollama**).
  - Supports 4 native zero-dependency HTTP protocols (**OpenAI-compatible**, **Anthropic Claude**, **Google Gemini**, **Ollama**) with 7 built-in presets (`openai`, `deepseek`, `anthropic`, `gemini`, `qwen`, `glm`, `ollama`) and a persistent **Token Usage Ledger** (`~/.cap/ai-usage.json`, `cap ai usage`).
- **22 Full-Lifecycle Expert Tools**:
  - **Static & Triage (5)**: `apk_intake`, `static_analyze_so`, `deobf_scan`, `jadx_search_source`, `disasm_function` (plus `apk_inspect` in CLI swarm).
  - **Dynamic, Device & Traffic (8)**: `device_status`, `device_connect`, `device_install_launch`, `frida_status`, `frida_run_hook`, `flows_inspect`, `flow_detail`, `shell_probe` — serialized around ADB/Frida via thread-safe USB mutex (`deviceOpMu`).
  - **Algorithm, Workspace & Parity Verification (6)**: `crypto_analyze`, `workspace_file`, `workspace_run`, `emulate_run`, `verify_parity`, `http_probe`.
  - **Service Deployment & Case Evidence (3)**: `promote_gateway`, `export_deployment`, `record_finding`.
- **Adaptive Dependency-Gated DAG Scheduler (`adaptive` default | `staged` | `concurrent`)**:
  - Evaluates real evidence preconditions before dispatching each specialist — never launches Dynamic before Static concludes, cleanly holds downstream lanes (`blocked_deps`) when hardware/ABI blockers or `unproven` outputs occur (zero wasted tokens, zero hollow stub signers), and automatically parallelizes lanes only when prerequisites are satisfied.
- **Infinite-Session Runtime**:
  - **`CompleteResilient`**: Exponential backoff on `429` / `5xx` / `EOF` with `Retry-After` honoring, 180s reasoning timeout floor, and automatic HTTP `400` `max_tokens` step-down.
  - **Automatic Rolling Context Compaction (`WorkingMemory`)**: Distills older turns into structured semantic checkpoints for unbounded `500+`-step longevity without hitting context limits.
  - **JSON Self-Healing Repair Turns, Deterministic `ToolLoopGuard`, & Multi-Round Supervisor Convergence**: Breaks unproductive tool loops deterministically, auto-repairs malformed tool JSON, and tracks 5-Stage Live Milestones (`01 Static → 02 Dynamic → 03 Algo → 04 Parity → 05 Deploy`).
- **Fullscreen Multi-Agent War-Room & Human-in-the-Loop Controls**:
  - **Flexible Layouts + 1-Click Fullscreen Zoom**: Switch cleanly between `2×2 Grid`, `4 Columns`, `Focus`, and `Call Graph`, zoom any of the 7 sub-blocks fullscreen in 1 click with layered `Esc` restore.
  - **Mid-Flight Live Steering & Conversational Reply-to-Continue**: Inject live corrections mid-run (`SteerAISwarm` / `SteerAIAgent`), or reply after completion with inline **`Swap APK`** and **`Switch Device`** chips plus selective `TargetRoles` resume.
  - **Non-Blocking 3D Sidecar Progress Reporter Agent**: Delivers periodic delta-aware executive briefings (`30s–120s`) with SHA-256 fingerprint anti-spam deduplication and on-demand **`Brief Now`** trigger.
  - **Phase-Filtered Shared Evidence Blackboard + 2-Layer Reason-Validated Evidence Correction**: Filter/group findings by Phase `01–04`; human edits to any clue must pass both structural and AI semantic reason validation, writing an audited `[USER-VERIFIED vN]` revision trail and automatically rerunning impacted downstream phases.

---

### Interactive Call-Chain & Service-Restoration Graph (`AISwarmCallGraph`)

A commercial-grade visual provenance layer that turns raw multi-agent logs into a verifiable, shareable execution graph:

- **4-Tier Animated Cubic Bézier SVG DAG**: Visualizes the entire chain from `01 STATIC` (Target APK, JNI Entrypoints, Native Crypto Constants) → `02 DYNAMIC` (Captured Live APIs, Frida Runtime Hooks) → `03 ALGO & PARITY` (Clean-Room Scripts, Byte-for-Byte Parity Gate, Live HTTP 200 Probe) → `04 DEPLOY` (OpenAPI Gateway Routes, Docker Delivery Bundle).
- **WKWebView-Safe Interaction & Trace Replay**: Smooth pan/zoom with lazy pointer capture (preventing click swallowing in macOS WKWebView), phase filters, and animated **`▶ Replay Chain`** step-by-step execution playback.
- **Expandable Accordion Evidence Inspector**: Click any node or edge to inspect untruncated evidence entries, `[USER-VERIFIED vN]` revision banners, formatted JSON tool call inputs/outputs & reasoning blocks, live search + kind filter chips, **`Expand All`**, and **`Widen`** reading mode.
- **1-Click Standalone Zero-CDN Interactive HTML Export**: Exports a completely self-contained, offline-playable interactive call-chain HTML brief to share with teammates or attach to security reports.

---

### SHA-256 Case Archive Vault & 4D Anti-Narrative-Fixation Verification (`cap ai archive`)

Prevents LLM reverse-engineering runs from falling into "plausible-sounding hallucination loops" by grounding every claim on disk artifacts, cryptographic hashes, and adversarial falsification:

```bash
# Archive all case artifacts with SHA-256 manifest.json and run full 4D audit (with Devil's-Advocate LLM critic)
cap ai archive --case case-novapay-01

# Fast offline deterministic 4D verification without LLM calls
cap ai archive --case case-novapay-01 --no-llm --json
```

- **Structured SHA-256 Case Archive Vault**: Materializes every case cleanly under `~/.cap/cases/<case_id>/` with a deterministic `manifest.json` recording the SHA-256 checksum of every artifact across `01-static/`, `02-dynamic/`, `03-algorithm/workspace/`, `04-deployment/bundle/`, `verification/`, and `reports/writeups/`.
- **Four-Dimensional Verification Scorecard**: Grounded in the [Quarkslab / overkazaf Four-Dimensional Framework](https://overkazaf.github.io/blogs/posts/llm-deobfuscation-quarkslab-four-dimensional-framework/), independently scoring:
  1. **Reasoning Depth** (multi-step causal derivation backed by disassembly/runtime traces),
  2. **Pattern Recognition** (accurate identification of crypto primitives, JNI bridges, and protocol fields),
  3. **Noise Filtering** (separating real signing logic from SDK/packer/telemetry chatter), and
  4. **Context Integration** (correlating static offsets, live captures, parity proofs, and deployment contracts).
- **Explicit Hypothesis Ledger & 5 Narrative Fixation Detectors**:
  - Tracks every hypothesis through `Pending → Verified | Falsified` with explicit backtracking links.
  - Runs 5 deterministic anti-fixation detectors: `confidence_inflation`, `contradiction_blindness`, `echo_chamber`, `premature_lockin`, and `artifact_claim_drift` — paired with a **Runtime Metacognitive Backtrack Watchdog** during live execution.
- **Hard Disk Syntax Checks, Independent Devil's-Advocate Critic & 1-Click Falsification Rerun**: Verifies actual files on disk for syntax validity and placeholder/stub markers (`TODO`/`mock`/`fake`), optionally invokes an independent Devil's-Advocate LLM Critic to challenge conclusions, and provides 1-click **Falsification Rerun** to test contested claims directly.

---

### Configurable RE Skill Registry, Multi-Model RE Harness & Writeup Studio (`cap ai skills` · `harness` · `writeup`)

```bash
# List all 9 built-in RE skills, discover local agent skills, or import a custom SKILL.md
cap ai skills
cap ai skills --discover
cap ai skills --import ~/.claude/skills/my-obf-skill/SKILL.md --category static --role agent

# Run a parallel multi-model RE harness comparison with consensus & auto-generated arXiv paper
cap ai harness \
  --apk ./novapay-release.apk \
  --goal "Identify and verify X-Nova-Sig signing pipeline" \
  --models deepseek-v4-flash,glm-5.3,glm-5.3-flash \
  --skills radare2-static-elf,crypto-dfa-analysis \
  --parallel --writeup arxiv-writeup

# Generate, list, or delete publication-grade Markdown or single-file academic arXiv HTML reports
cap ai writeup --case case-novapay-01 --skill arxiv-writeup --author "0xAF" --out ./novapay-paper.html
cap ai writeup --case case-novapay-01 --list
```

- **9 Built-In RE Skills + Local `SKILL.md` Importer**: Ships curated domain prompts (`re-planner`, `radare2-static-elf`, `frida-dynamic-tracer`, `android-api-protocol`, `android-emulation-restore`, `crypto-dfa-analysis`, `hardening-defense-audit`, `reverse-writeup`, `arxiv-writeup`) and automatically discovers/imports local `SKILL.md` skills from `~/.claude/skills/`, `~/.gemini/skills/`, `~/.codex/skills/`, and `~/.agents/skills/`.
- **Side-by-Side Multi-Model RE Harness**: Runs identical goals across multiple LLM profiles sequentially or in parallel, comparing step count, latency, token usage, verdicts, thinking traces, and cross-model consensus.
- **Publication-Grade Writeup Studio**: Synthesizes verified case evidence, swarm consensus, and archive artifacts into either structured **`reverse-writeup`** (Markdown + Mermaid diagrams + evidence tables) or single-file academic **`arxiv-writeup`** (self-contained HTML + house academic typography + inline SVGs), complete with sandboxed preview (JS disabled), automated Format PASS checks, copy/download/save-to-case-note, and safe 2-step Confirm Delete.

---

### Full-Screen Interactive TUI (`cap tui` & `cap start --tui`)

A flicker-free, double-buffered full-screen ANSI terminal UI (using DEC Synchronized Output + alternate screen + guaranteed terminal restore) with responsive wide (`≥110` cols) and stacked split-pane layouts:

```bash
cap start --tui                      # Live MITM proxy inside the interactive TUI
cap tui                              # Browse & inspect saved SQLite flows
cap tui --live -a 0.0.0.0:8080       # Live capture on all interfaces
cap tui -f 'm:POST s:4xx' --light    # Initial filter + Porcelain Light theme
cap tui --lang zh                    # Launch directly in Simplified Chinese
```

| Key | Action |
|-----|--------|
| `↑` / `↓` or `j` / `k` | Navigate flow list or scroll detail pane |
| `Tab` / `Shift+Tab` | Switch focus between flow list and inspector pane |
| `1` – `6` | Switch inspector tab: `1` Overview · `2` Request · `3` Response · `4` Headers · `5` Timing · `6` cURL/Code |
| `l` | Cycle codegen language on tab `6` (`curl`, `python`, `go`, `java`, `js`) |
| `/` | Open live filter bar (`m:POST s:4xx h:api.example.com !static`) |
| `m` / `e` / `c` | Cycle method filter / toggle errors-only (`4xx`/`5xx`) / clear filters |
| `f` / `p` | Toggle auto-follow newest flows / pause live stream |
| `z` | Zoom focused pane full-width |
| `r` | Async replay selected request |
| `y` / `x` | Copy cURL snippet to clipboard / export flow to file |
| `R` / `d` | Reload SQLite store / delete selected flow |
| `t` | Toggle **Obsidian Dark** ↔ **Porcelain Light** theme |
| `L` | Live hot-switch **`EN` ↔ `简体中文`** (with full CJK double-width alignment) |
| `?` / `q` / `Ctrl+C` | Toggle Help overlay / quit cleanly |

**Machine-readable CLI guarantee**: `--json`, `--format json`, `cap export`, `cap unpin script`, `NO_COLOR=1`, and non-TTY piped stdout always emit pure, uncolored output suitable for scripts and pipelines.

### Multi-Language Support (`EN` / `简体中文`)

Full bilingual localization across every surface of `cap`:

- **Desktop GUI**: Instant hot-switch via the topbar `⋮` popover, bottom status bar, Command Palette (`⌘K`), or Settings → Language. Persisted automatically and synced with system locale on first launch.
- **Interactive TUI & CLI**: Auto-detected from `CAP_LANG` > `LC_ALL` > `LC_MESSAGES` > `LANG`, overridable via the persistent `--lang en|zh` flag on any command, or hot-toggled inside the TUI with `L`.
  - *Note*: On `cap export`, `-l` / `--lang` selects the generated code language (`curl`, `python`, `go`, `java`, `js`, `all`).
- **Android Companion Guard APK**: Native Android bilingual resources (`Cap Guard` / `Cap 代理守护`) adapting automatically to the device system language.

### Hardened Android Capture & Cap Companion Guard APK (`v1.3.2`)

Connecting a phone to a proxy should **never** leave the device stranded without internet when you unplug USB, switch Wi-Fi, or close the proxy.

`cap` embeds a signed, lightweight, zero-dependency pure Android SDK APK (`com.overkazaf.cap.companion`, `v1.3.2`, `minSdk=24`, `targetSdk=34`) directly inside the `cap` binary (`internal/android/bin/cap-companion.apk`):

- **Zero-Touch Deployment & USB `adb reverse` Loopback Fallback**: Automatically installed and started on `cap android connect` (skip with `--no-companion`) and GUI Connect, supporting both Wi-Fi LAN proxy and USB `adb reverse` (`127.0.0.1:8080`) loopback tunneling across isolated corporate/campus networks.
- **Rootless Autonomous Proxy Cleanup & 1-Tap Reconnect**: `cap` grants `WRITE_SECURE_SETTINGS` and battery/background whitelisting over ADB on connect — **no root required** for autonomous Wi-Fi proxy restoration. Includes a 1-tap **Reconnect Proxy** action with pre-flight reachability verification before writing system proxy settings.
- **Active Heartbeat Watchdog (`ProxyGuardService`)**: Foreground service probes `proxy_host:proxy_port` every 3 seconds. After 3 consecutive misses — or on `ACTION_POWER_DISCONNECTED`, reboot (`BootReceiver`), or tapping **Restore Network / 恢复网络** directly in the notification — the APK autonomously clears `http_proxy` (and kills `cap-redir` / iptables rules in `--vpn` root mode) and posts a confirmation notification.
- **Zero-Root `AndroidCAStore` & Android 14+ APEX CA Inspector**:
  - **Rooted devices**: HTTP Toolkit-style Android 14+ APEX Conscrypt namespace injection (`mount --bind` + `TRUST_STORE_CHANGED` live trust reload), Android 10–13 `mount --bind`, persistent Magisk module, or legacy `/system` remount — plus `cap android cert --check` / `--remove`.
  - **Non-rooted devices**: Built-in `CertInspector` verifies trust directly via `AndroidCAStore` + APEX Conscrypt status, and `MainActivity` launches Android's `KeyChain` CA installer directly for `/sdcard/Download/cap-ca.crt` with SHA-256 fingerprint inspection.
- **Token-Authenticated In-App Live Traffic Viewer & Flow Detail Sheet**: Dual-tab mobile workbench (`Guard | Traffic`) authenticated via auto-synced `X-Cap-Token` over the proxy loopback — inspect live `Flows / Req/s / Volume` metrics, Pause/Clear/Configure endpoints, filter by search or `All / GET / POST / 4xx/5xx / HTTPS` chips, and tap any flow to open the 3-pane (`Overview / Request / Response`) detail sheet with pretty-printed JSON, full headers, and 1-tap **Copy URL** / **Copy cURL**.
- **Desktop Auto-Teardown**: `cap start --auto-disconnect`, `cap tui --live --auto-disconnect`, and Desktop GUI `StopProxy()` / `App.Shutdown()` automatically tear down tracked Android devices before stopping the proxy.

### Frida Dynamic Instrumentation Studio (`cap frida` · `Reverse · ⌘3`)

End-to-end Android dynamic instrumentation without CGO bloat or external Frida GUI tools:

```bash
cap frida status                                           # Check Python Bridge / frida CLI & device frida-server
cap frida deploy --start --name hluda-srv                  # Auto-download matching ABI/ver, stealth rename & start
cap frida ps                                               # List apps & running PIDs (Bridge → frida-ps → ADB)
cap frida scripts                                          # List 7 built-in RE templates + ~/.cap/frida-scripts/
cap frida run --pkg com.example.app --spawn \
  --script builtin:crypto-sign-tracer                      # Stream structured send() hook events live
```

- **Server Lifecycle & Stealth Deploy**: Batched ADB probe detects CPU ABI (`arm64`/`arm`/`x86_64`/`x86`), root, running PID/port, and host-vs-device version compatibility (`match` / `minor_diff` / `major_mismatch`). Deploys from GitHub Releases (cached in `~/.cap/frida-cache/`) or local `.xz`/raw binaries with optional stealth renaming and `adb forward`.
- **Embedded Python Frida Bridge + CLI Fallback**: Auto-discovers working Python 3 / venv / conda / pipx runtimes for structured `send()` JSON cards, binary hex previews, Spawn pause/resume, and **live hot-reload (`⌘R`)** without restarting the target app — gracefully falling back to `frida` CLI when needed.
- **Built-in Script Library & CodeShare**: Ships 7 curated scripts (14+ Universal SSL Unpin, Anti-Root & Anti-Frida Stealth, OkHttp3/URLConnection Tracer, Crypto/Sign Tracer for MD5/SHA/HMAC/AES, JNI `RegisterNatives` & `dlopen` Tracer, SharedPreferences/SQLite Watcher, Dynamic Class Explorer), persistent custom scripts (`~/.cap/frida-scripts/*.json` with disk hot-reload), and integrated CodeShare search + app fingerprinting.
- **DeepTrace → Frida Closed Loop**: Generate runnable Java, DEX XRef, and delayed `dlopen` Native `.so` hooks directly from any DeepTrace report, module card, or native export in one click.

### Static RE & Algorithm Emulation (`cap re` · `Reverse · ⌘3`)

Full native `.so`/ELF/Mach-O reverse-engineering and algorithm emulation pipeline without leaving `cap`:

```bash
cap re status                                              # Probe r2, JDK/Maven/Unidbg, independent Qiling/angr venvs
cap re run -e unidbg -f ./SignerHarness.java --apk app.apk # Run Unidbg/Qiling/angr/r2 job directly from CLI
cap re analyze ./libsign.so --func Java_com_app_sign       # Static ELF/r2 analysis + disassembly/pseudo-C/xrefs
cap re r2 ./libsign.so "iI;iEj"                            # Sanitized read-only radare2 command execution
cap re gen -e unidbg --apk app.apk --so libsign.so \
  --class com/app/Signer --method sign --http-server       # Synthesize Unidbg harness (with optional HTTP signer mode)
```

- **Host Toolchain Auto-Discovery & Caching**: Automatically co-matches `java` + `javac` + `JAVA_HOME` (JDK-first discovery across Homebrew/JVM paths), caches resolved Unidbg Maven classpaths (with offline `~/.m2` repository fallback), and resolves independent Python virtualenvs for `qiling` (`--qiling-python`) and `angr` (`--angr-python`) so conflicting dependencies never collide.
- **radare2 + Pure-Go ELF & `PT_DYNAMIC` Fallback**: Extracts architecture, mitigations (`PIE`, `NX`, `Canary`, `RELRO`), functions, dynamic exports/imports (including pure-Go `PT_DYNAMIC` recovery on section-stripped ELFs), strings, xrefs, disassembly, and pseudo-C (`pdg`/`pdc`), falling back seamlessly when `r2` is absent.
- **Unidbg · Qiling · angr Emulation & Symbolic Execution**: Ships curated starter templates, parameterized harness generators, and `cap re run` CLI/GUI job execution with live cancellable streaming and `~/.cap/re-projects/*.json` persistence.
- **DeepTrace → RE Lab Closed Loop**: Click **Emulate in RE Lab** from any DeepTrace report or Native `.so` finding to synthesize a tailored Unidbg/Qiling/angr harness pre-filled with APK, `.so`, JNI symbols, and captured request inputs.

### RE Pro Suite — Auto-Stub, JADX↔JNI, Symbol Bridge & iOS (`cap repro` · `Reverse · ⌘3`)

Commercial-grade productivity extensions for Android & iOS native reverse engineering:

```bash
cap repro autostub --file ./unidbg.log -o AutoStubs.java   # Diagnose Unidbg logs → Java AbstractJni/IOResolver/SysProp stubs
cap repro env-snapshot --pkg com.acme.app -o snapshot.js   # Generate Frida Android runtime env snapshot for Unidbg
cap repro jadx ./target.apk --link-so ./libsign.so --json  # Decompile APK/DEX workspace & cross-link Java <-> JNI symbols
cap repro symbols --in ./symbols.json -f ida -o apply.py   # Export SymbolBundle to IDAPython, Ghidra Python, or JSON
cap repro ios ./Target.ipa --json                          # Static Mach-O / Fat Mach-O / IPA inspector & FairPlay audit
cap repro ios-harness --binary ./Target --objc-class Signer --objc-selector sign:
cap repro ios-stealth --bundle-id com.acme.ios -o ios_stealth.js
```

- **Unidbg Auto-Stub Assistant & Frida Env Snapshot**: Parses Unidbg runtime exceptions for missing JNI callbacks, classes, files, system properties, and libraries, synthesizing paste-ready Java `AbstractJni` / `IOResolver` / `SystemPropertyHook` stubs alongside a Frida environment snapshot collector.
- **JADX Decompiler & Java↔JNI Cross-Linker**: Caches decompiled APK/DEX workspaces (`~/.cap/jadx-cache`), supports fast class listing, source viewing, case-insensitive full-text search, and automated static + Frida `RegisterNatives` dynamic Java↔JNI native symbol resolution.
- **IDA Pro / Ghidra / JSON Symbol Bridge**: Imports/validates `SymbolBundle` JSON annotations (function names, comments, struct tags) and exports deterministic IDAPython or Ghidra Python scripts.
- **iOS Mach-O / IPA Static Inspector & Harnesses**: Pure-Go parser for thin/universal Mach-O and `.ipa` archives covering `Info.plist`/ATS audit, FairPlay encryption (`cryptid`), PIE/NX/ARC/Canary mitigations, linked dylibs/frameworks, Objective-C classes & selectors, plus Unidbg `DarwinEmulatorBuilder` iOS harness and Frida iOS stealth generators.

### CryptoLab & White-Box AES-128 DFA (`cap crypto` · `Reverse · ⌘3`)

Built-in CyberChef-style cryptographic workbench, schema-less Protobuf inspector, and White-Box AES-128 Round-9 Differential Fault Analysis (DFA) solver:

```bash
cap crypto ops --json                                      # List all composable codec, hash, cipher & protobuf operations
cap crypto identify "SGVsbG8gV29ybGQ=" --json              # Auto-detect encoding, magic bytes, JWT claims, entropy & recipes
cap crypto run --op sm4_encrypt -p mode=ecb -p key=<32-hex> -i "hello" --output-format hex
cap crypto protobuf --decode "08 96 01 12 05 68 65 6c 6c 6f"
cap crypto dfa --valid <32-hex> --fault-file ./faults.txt --plaintext <32-hex>
cap crypto dfa-script -e unidbg --binary ./libwb.so --hook-addr 0x12a40 -o WhiteboxDFA.java
```

- **Composable Crypto/Codec Pipeline**: Chains Base64 (including custom 64-char alphabets), Base32, Hex, URL, Gzip/Zlib/Deflate, XOR & single-byte XOR bruteforce, custom-IV MD5/SHA-256, HMAC, and pure-Go **SM4**, **AES** (ECB/CBC/CTR/GCM), **ChaCha20**, and **RC4** with step-by-step intermediate inspection and automatic payload identification.
- **Schema-less Protobuf Wire Inspector**: Decodes raw hex/Base64 Protobuf wire payloads into an editable nested AST without `.proto` definitions and losslessly re-encodes modified fields back to hex/Base64.
- **White-Box AES-128 Round-9 DFA Solver**: Recovers the Round-10 subkey and inverted AES-128 Master Key directly from Round-9 single-byte faulty ciphertexts (with optional plaintext verification), and generates Unidbg (Java) or Qiling (Python) fault-injection scripts.

### Modern TLS / mTLS & Proxy Compatibility Diagnostics (`cap tls` · `Reverse · ⌘3` / `Publish · ⌘4`)

Pure-Go TLS fingerprint profiling, APK certificate auditing, mTLS validation, and local-proxy compatibility templates:

```bash
cap tls profiles                                           # List 6 curated TLS/HTTP2 profiles + JA3 hashes
cap tls ja3 chrome_131 --json                              # Compute deterministic JA3 fingerprint summary
cap tls scan-apk ./target.apk --json                       # Scan APK for X.509 certs, BKS/JKS/PKCS12 keystores & pins
cap tls validate-mtls --cert ./client.pem --key ./client.key
cap tls flutter --offset 0x5a1230 --proxy 127.0.0.1:8080 -o flutter_debug.js
cap tls cronet --pkg com.acme.app -o cronet_h2.js          # Cronet QUIC→HTTP/2 & OkHttp local-proxy compat script
cap tls mtls-observer --pkg com.acme.app -o mtls_obs.js    # Read-only KeyStore/SSLContext metadata observer
cap tls curl-impersonate --json                            # Detect host curl-impersonate binaries on PATH
```

- **6 Curated TLS / HTTP2 Fingerprint Profiles**: `go_default`, `chrome_131`, `safari_17`, `firefox_132`, `okhttp_android`, and `ios_cfnetwork` with deterministic JA3 hashes, `curl-impersonate` host discovery, and direct integration into Service Gateway routes.
- **APK Certificate / Pin Scanner & mTLS Validator**: Scans APKs (including binary AXML & plain `network_security_config.xml`) for embedded PEM/DER certificates, keystores, and public-key pins, and validates PEM client cert/key pairs (key match, chain length, ClientAuth EKU, expiry).
- **Local-Proxy Diagnostic Templates**: Generates sanitized Frida scripts for Flutter local-proxy debugging, Cronet QUIC-to-HTTP/2 fallback, and strictly read-only mTLS KeyStore/SSLContext observation.

### Anti-Obfuscation, Anti-Debug & VMP Analysis (`cap deobf` · `Reverse · ⌘3`)

Automated mobile hardening audit and composable bypass/deobfuscation script generation:

```bash
cap deobf scan ./target.apk                                # Audit 13 packers, OLLVM, VMP & ARM64 inline SVC #0
cap deobf stealth --scan ./target.apk --pkg com.app -o stealth.js
cap deobf unpack --pkg com.app -o unpack.js                # In-memory Frida DEX unpacker
cap deobf ollvm --so ./libsec.so --addr 0x1a400            # angr OLLVM CFF de-flattening & binary patcher
cap deobf vmp --mode stalker --so libvmp.so --entry JNI_OnLoad
cap deobf vmp-trace ./vmp.log --base 0x7000000000          # Identify VMP dispatchers, handlers & external calls
```

- **Protection & Hardening Scanner**: Pure-Go APK/ELF scanner detecting **13 commercial packers** (Qihoo 360, Tencent Legu, Bangcle, Ijiami, Baidu, Ali, Dingxiang, Najia, SecNeo, Virbox, Jiagu, Naga, etc.), **OLLVM** Control-Flow Flattening / Bogus Control Flow / Instruction Substitution, **VMP** interpreters, anti-debug symbols, and raw **ARM64 inline `SVC #0`** syscalls.
- **Composable Stealth & Unpacking Generators**: Auto-tailors Frida Anti-Debug / Anti-Frida stealth scripts (`TracerPid` / `/proc/self/maps`, `ptrace` / signal traps, inline ARM64 `SVC` patching with dry-run mode, timing / `inotify`, Java debug checks), in-memory DEX unpackers, OLLVM CFF de-flattening (`angr`), string decryption (Qiling / Unidbg), and Java deobfuscation scripts — with 1-click handoff to Frida Studio or Emulation.
- **VMP Tracing & Analysis**: Generates Frida Stalker, `RegisterNatives`, and Unidbg VMP collectors, and analyzes captured VMP instruction traces to recover dispatcher PCs, handler tables, hot blocks, and external API calls.

### Execution Trace & Taint Analysis (`cap exectrace` · `Reverse · ⌘3`)

Multi-engine dynamic instruction trace inspection, taint slicing, and differential analysis:

```bash
cap exectrace import ./sign.trace --format auto --base 0x7000000000
cap exectrace taint --session <id> --direction backward --seq 4200 --reg x0
cap exectrace diff <sessionA> <sessionB> --max-divergences 25
cap exectrace collect --kind stalker --module libsign.so --symbol Java_com_app_sign
cap exectrace export <sessionID> -f tenet -o trace.tenet.txt
```

- **Multi-Format Parser**: Auto-detects and normalizes traces from **Unidbg**, **Frida Stalker**, **Qiling**, **Java/JNI calls**, **JSONL**, and **Tenet**.
- **Forward & Backward Register + Memory Taint**: Tracks register and concrete memory propagation (ARM64 shifted/extended addressing, x86 scaled indexing, constant kills, and per-thread hot loops) to slice from output signatures back to key inputs or vice versa.
- **Crypto Detection, ASLR Diff & Export**: Automatically detects standard crypto constants (AES S-Box, MD5/SHA/CRC32/ChaCha/SM4/RC4), hot loops, and call trees; computes ASLR-normalized trace diffs across runs; generates ready-to-run Stalker / Java / Unidbg / Qiling collectors; and exports to **Tenet**, **JSONL**, or **Markdown**.

### Service Gateway Pro & Integration Hub (`cap gateway` · `Publish · ⌘4`)

Turn reverse-engineered mobile APIs into production-grade, observable, authenticated HTTP endpoints backed by proxy, device, account, and supervised signer worker pools:

```bash
cap gateway publish --flow f1 --slug search-feed           # Publish a captured flow as an Open API route
cap gateway proxies --add socks5://user:pass@1.2.3.4:1080 --check
cap gateway devices --from-preset pixel-8-pro              # Create virtual fingerprint (or --sync-adb)
cap gateway accounts --add "VIP-1" --token "tok_abc" --tags vip
cap gateway workers --add "Unidbg-Pool" --kind unidbg_http --cmd java --base-port 18900 --instances 4
cap gateway signers --test <signerID> --url https://api.example.com/v1/feed
cap gateway circuits --reset search-feed --clear-cache all
cap gateway serve -a 0.0.0.0:9090 --require-auth --api-key sk-live-demo
cap gateway prometheus -o metrics.prom                     # Export Prometheus exposition metrics
cap gateway export-docker -a 0.0.0.0:9090 -o ./deploy      # Generate Dockerfile + docker-compose.yml
cap gateway openapi -o openapi.json                        # Export OpenAPI 3.0.3 spec
```

- **Open API HTTP Gateway (`:9090`) & Headless `serve` Mode**: Publishes captured flows into reusable `POST /gw/<slug>` routes with template substitution (`{{input.*}}`, `{{device.*}}`, `{{account.*}}`, `{{timestamp}}`, `{{nonce}}`), API Key auth (`X-API-Key` / `Bearer`), per-route rate limiting, retries/failover, raw passthrough, **Per-Route TTL Cache** (LRU + `X-Cap-No-Cache` bypass), **Circuit Breaker** (closed/open/half-open fast-fail & manual reset), per-route **TLS/HTTP2 Fingerprint Profiles + mTLS**, **Prometheus `/metrics/prometheus`** telemetry, **OpenAPI 3.0.3** export, and headless **`cap gateway serve`** (`CAP_GW_LISTEN_ADDR` + auto-started Managed Workers) with **Dockerfile & `docker-compose.yml` export**.
- **Multi-Account / Session Pool & Singleflight Auto-Refresh**: Manages multi-account tokens, cookies, tags, sticky-device bindings, and `round_robin` / `least_used` / `sticky_device` policies, with singleflight 401/403/body-match auto-refresh (recursion-guarded) and challenge webhook notifications.
- **Managed Signer Worker Pools (`1..8` Instances)**: Supervises local `unidbg_http`, `qiling_http`, `script_http`, or `custom` signer processes across sequential loopback ports with periodic `/health` probing, round-robin load balancing, stderr tail capture, auto-restart backoff, and clean process-group teardown.
- **Proxy IP Pool, Device Pool & Pluggable Signers**: Manages `HTTP`/`HTTPS`/`SOCKS5` proxies (bulk import, dynamic provider fetch, health/latency checks, rotation/sticky-device), realistic Android fingerprint presets + ADB sync, and pluggable **Built-in HMAC/Hash**, **Local Script**, **External HTTP**, **Unidbg HTTP / Managed Worker**, and **Frida RPC** signers.

### Site Recon & Nmap Port Scanner (`cap recon` · `Capture · ⌘2`)

Authorized site reconnaissance, asset discovery, security header auditing, live TLS inspection, subdomain enumeration, and allowlisted Nmap / pure-Go TCP port scanning:

```bash
cap recon status --json                                    # Check host nmap, subfinder, whois & dig readiness
cap recon domain example.com                               # DNS (A/AAAA/CNAME/MX/NS/TXT/PTR), CDN/WAF, WHOIS & TLS
cap recon site https://example.com --json                  # HTTP redirect chain, 45+ tech fingerprints, 0-100 header audit & discovery
cap recon tls example.com --port 443                       # Live TLS handshake, cipher suite, SANs & X.509 cert chain
cap recon subdomains example.com --no-subfinder            # Passive CT logs + subfinder + wildcard-guarded common DNS
cap recon ports 127.0.0.1 --engine auto --preset web       # Allowlisted Nmap XML or built-in concurrent Go TCP/banner scan
cap recon history --json                                   # List, inspect, or clear persisted ~/.cap/recon-history scans
```

- **Domain Intelligence & Live TLS Inspector**: Pure-Go DNS record enumeration, CDN/WAF infrastructure heuristics, direct-exec bounded WHOIS lookups, and live TLS certificate verification (enforcing hostname & IP SAN checks, cipher suite, expiry warnings, and chain inspection).
- **Site Fingerprinting & Security Header Audit**: Probes HTTP/HTTPS redirect chains (capped at 10 hops) with 1 MiB bounded reads, detects 45+ web server/framework/CDN/WAF fingerprints, scores 7 security headers (`0–100`), and inspects `/robots.txt`, `/sitemap.xml`, `/.well-known/*`, and `/favicon.ico` SHA-256 hashes.
- **Subdomain Discovery & Allowlisted Nmap / Pure-Go Port Scanner**: Combines `subfinder`, passive CT logs, and wildcard-filtered common DNS resolution; validates scan targets strictly (rejecting flag injection, shell metacharacters, IPv6 CIDRs, and IPv4 CIDRs wider than `/24` or >4096 ports) with allowlisted Nmap XML output (`-sT -T4`) and automatic pure-Go TCP/banner fallback, plus 1-click **Flows → Site Recon** handoff.

### Multi-Model AI Provider & Self-Healing Auto-Fix Loop (`cap ai` & AI Auto-Heal Drawer)

Plug-in cloud or local LLM assistant engineered for script debugging and bounded self-healing repair loops with client-side secret redaction:

```bash
cap ai status                                              # Inspect active AI profile, auto-heal guardrails & redaction state
cap ai presets --json                                      # List 7 built-in OpenAI, DeepSeek, Anthropic, Gemini, Qwen, GLM & Ollama presets
cap ai profiles --add --provider glm --model glm-5.3 --api-key-env ZHIPU_API_KEY
cap ai profiles --add "Local Ollama" --provider ollama --model qwen2.5-coder:14b
cap ai test                                                # Probe connectivity & measure model latency
cap ai diagnose --scope qiling --file ./emulate.py --log-file ./run.log
cap ai fix --scope frida --file ./hook.js --error "has more than one overload" --apply
```

- **4 Native Protocols & Isolated `0600` Credential Store**: Zero-dependency `net/http` clients for **OpenAI-compatible** (OpenAI, DeepSeek, Zhipu GLM, Qwen/DashScope, OpenRouter, custom), **Anthropic Claude**, **Google Gemini**, and **local Ollama**; keys are stored locally in `~/.cap/ai.json` (`0600`) and never echoed back in plaintext to the frontend.
- **Deterministic Pre-Diagnosis & Client-Side Secret Redaction**: Redacts Bearer/Basic tokens, API keys (`sk-`/`AIza`/`ghp_`/`AKIA`), cookies, PEM private keys, and proxy credentials *before* compressing head/tail logs (`≤24 KiB`), while enriching prompts with local deterministic pre-diagnosis (`repro.AnalyzeUnidbgLog` + Frida/Qiling/toolchain hints).
- **Validated Diffs & Bounded Auto-Heal Loop (`1..5` Rounds)**: Verifies every proposed patch for destructive commands and syntax (`node --check`, `python3 -m py_compile`, Java structural checks), renders pure-Svelte Unified Diffs with 1-click **Apply**, **Apply & Re-Run**, and per-scope **Undo**, and executes bounded **Run → Diagnose → Validate → Patch → Re-Run** loops in **Emulate & Trace** plus 1-click **AI Fix** across **Frida**, **Plugins**, **Gateway Signers**, and **Site Recon**.

### SSL Unpinning

Four strategies to bypass app-level certificate pinning:

```bash
cap unpin frida --pkg com.example.app --spawn   # Frida: hooks 14+ pinning implementations
cap unpin patch --apk ./target.apk              # Patch: rewrite network_security_config.xml
cap unpin magisk                                # Magisk: promote user certs to system store
cap unpin codeshare --pkg com.example.app       # CodeShare: auto-fingerprint → matching scripts
cap unpin script                                # Print raw Frida unpinning JS to stdout
```

Covers TrustManagerImpl, OkHttp3 CertificatePinner, SSLContext, WebViewClient, Conscrypt, Flutter BoringSSL, Apache HTTP, TrustKit, Cordova, NetworkSecurityConfig, and more.

### Reverse-Engineering & Export Suite

- **Multi-Language Codegen**: Export any captured flow to runnable `curl`, `python` (`requests`), `go` (`net/http`), `java` (`OkHttp3`), `js` (`fetch`), or `all`.
- **LLM/Agent-Ready JSONL (`cap export -f agent`)**: Compact one-line-per-flow JSONL with noise headers stripped, `sign_params` auto-tagged, inline JSON bodies, and SHA-256 hashes for truncated large bodies.
- **Signature Algorithm Inference**: Length/encoding heuristics, cross-request consistency checks, and MD5/SHA1/SHA256/HMAC brute-force verification on sorted parameters.
- **API Auto-Grouping, Flow Compare & Sequence Replay**: Group endpoints by host/path prefix, diff any two flows side-by-side, and replay multi-step sequences with automatic token/cookie propagation.
- **HAR / Charles Import**: Import existing `.har` or Charles XML captures with zero friction.

---

## Install & Build

### Prerequisites

- **Go** `1.27+` (matches `go.mod`)
- **Node.js** `18+` (for building the Svelte 4 frontend)
- **macOS**: Xcode Command Line Tools (`xcode-select --install`)
- **Linux** (for Desktop GUI): `libgtk-3-dev libwebkit2gtk-4.0-dev`
- **Android** *(optional)*: `adb` in `PATH` for device capture; Android SDK `build-tools` only if rebuilding `android-companion/` from source (a prebuilt signed APK is already embedded)

### Recommended Full Build (Desktop GUI + TUI + CLI + Embedded Companion APK)

```bash
git clone https://github.com/overkazaf/cap.git
cd cap

# Build & sync Svelte frontend assets, verify SHA-256 match, and compile Wails desktop binary
make assets && make build

# Run
./dist/cap gui                     # Launch native 4-Workspace Desktop GUI
./dist/cap tui --live              # Launch full-screen interactive TUI with live MITM proxy
./dist/cap --help                  # View CLI commands
```

> `make build` automatically sets `-tags 'desktop,production'` for Wails v2 and adds `-framework UniformTypeIdentifiers` on macOS.

### CLI & TUI Only (Fast Build without GUI)

```bash
git clone https://github.com/overkazaf/cap.git
cd cap
go build -o dist/cap ./cmd/cap
./dist/cap tui
```

### Verification & Tests

```bash
make test     # Run network-safe unit test suite
make check    # Run tests + frontend build + embedded asset SHA-256 check
```

### Rebuilding the Android Companion Guard APK *(Optional)*

`internal/android/bin/cap-companion.apk` is already checked in and embedded via `go:embed`. To rebuild it offline from source:

```bash
ANDROID_HOME=~/Library/Android/sdk ./android-companion/build.sh
```

---

## Quick Start

### Path A — Autonomous Multi-Agent RE Swarm or Zero-Setup SignLab Sandbox

No physical Android phone required — launch a full 4-specialist AI RE Swarm on any APK, run 1-click 6-step static auto-intake, or explore the built-in **SignLab** training sandbox:

```bash
# Option 1: Seed the built-in zero-setup SignLab demo sandbox (artifacts, notes & SHA-256 signer)
./dist/cap pipeline demo

# Option 2: Run 1-click 6-step APK auto-intake (with ELF primary .so ranking & PT_DYNAMIC recovery)
./dist/cap pipeline run ./target.apk

# Option 3: Launch the Autonomous 4-Specialist Multi-Agent RE Swarm + 4D Archive Verification
./dist/cap ai swarm --apk ./target.apk --mode adaptive --infinite --goal "Recover request signature & verify parity"
./dist/cap ai archive --verify
./dist/cap ai writeup --skill arxiv-writeup --out ./report.html

# Launch the 4-Workspace Desktop GUI workbench (Overview ⌘1 · AI Swarm ⌘I)
./dist/cap gui
```

### Path B — Live Android Device Capture

```bash
# 1. Start live MITM proxy inside the interactive full-screen TUI
./dist/cap start --tui -a 0.0.0.0:8080

# 2. Connect an Android device (sets proxy, installs CA cert, starts Cap Companion Guard watchdog)
./dist/cap android connect

# 3. Check Android proxy, CA cert, and Companion Guard watchdog status
./dist/cap android status

# 4. Query saved flows from CLI or browse in TUI
./dist/cap flows --host api.example.com --method POST -n 20
./dist/cap tui --filter 'm:POST s:4xx'

# 5. Export runnable code or compact LLM-ready JSONL
./dist/cap export --flow f1 -l python
./dist/cap export -f agent | pbcopy

# 6. Disconnect cleanly (or just close cap / unplug USB — Companion Guard auto-restores!)
./dist/cap android disconnect
```

---

## Command Reference

| Command | Description |
|---------|-------------|
| `cap gui [-d db]` | Launch the native 4-workspace Wails desktop GUI |
| `cap start [--tui] [-a addr] [-d db] [--auto-disconnect]` | Start MITM proxy (ANSI stream or `--tui` full-screen mode) |
| `cap tui [--live] [-a addr] [-f filter] [--light] [--no-color]` | Open interactive full-screen TUI for stored or live flows |
| `cap flows [--host] [--method] [--tag] [-s search] [-n limit] [--json]` | List and filter captured flows (`table` or `json`) |
| `cap export --flow <id> [-l curl\|python\|go\|java\|js\|all] [-f code\|agent]` | Export flow as runnable code or compact Agent JSONL |
| `cap android connect [--vpn] [--no-cert] [--no-companion] [-p port] [-s serial]` | Configure Android proxy, CA cert, and Companion Guard watchdog |
| `cap android status [--json] [-s serial]` | Inspect device identity, proxy, CA cert, and Companion Guard state |
| `cap android cert [--check\|--remove] [-s serial]` | Install, verify, or remove cap's CA certificate on device |
| `cap android disconnect [-s serial]` | Clear proxy, VPN redirect, and stop Companion Guard cleanly |
| `cap frida status [-s serial] [-p port] [--json]` | Inspect host Python/Frida toolchain & device `frida-server` status |
| `cap frida deploy [--version v] [--binary path] [--name stealth] [--start]` | Download or push `frida-server` matching device ABI & version |
| `cap frida start\|stop [-s serial] [-p port]` | Start or stop `frida-server` on device with optional `adb forward` |
| `cap frida ps [-s serial] [--json]` | List installed apps and running PIDs on Android device |
| `cap frida scripts [--show <id>] [--json]` | List built-in & custom Frida scripts or print script source |
| `cap frida run --pkg <pkg> [--spawn] [--script <id\|file>]` | Spawn or attach with live structured `send()` hook output |
| `cap unpin frida --pkg <pkg> [--spawn]` | Runtime SSL pinning bypass via Frida (14+ hooks) |
| `cap unpin patch --apk <file>` | Patch APK `network_security_config.xml` to trust user CA |
| `cap unpin magisk` | Deploy system-wide Magisk CA cert promotion module |
| `cap unpin codeshare [--pkg <pkg>\|--query <q>]` | Fingerprint APK & search Frida CodeShare scripts |
| `cap unpin script` | Print raw Frida unpinning script to stdout |
| `cap re status [--r2\|--java\|--mvn\|--unidbg-dir\|--python\|--qiling-python\|--angr-python\|--rootfs] [--json]` | Probe host RE toolchain (`r2`, JDK/Maven/Unidbg, independent Qiling/angr venvs) |
| `cap re run [-e unidbg\|qiling\|angr\|radare2] (-f <file>\|-p <id>) [--binary\|--apk\|--rootfs] [--timeout n] [--arg a] [--json]` | Execute a Unidbg, Qiling, angr, or radare2 harness with live output & `[CAP_RE]` results |
| `cap re analyze <file> [--r2 path] [--func <name\|addr>] [--json]` | Static ELF/Mach-O analysis (`PT_DYNAMIC` fallback) & function disassembly/pseudo-C/xrefs |
| `cap re r2 <file> <cmd> [--r2 path] [--json]` | Run a sanitized read-only radare2 command on a binary |
| `cap re projects [-e engine] [--show <id>] [--json]` | List built-in & saved RE projects or print harness source |
| `cap re gen -e <unidbg\|qiling\|angr\|radare2> [--apk\|--so\|--binary\|--http-server] [-o file]` | Synthesize an emulation, symbolic execution, or r2 harness |
| `cap repro autostub [file] [-f <log>\|--stdin] [-o stub.java] [--json]` | Diagnose Unidbg logs & generate Java `AbstractJni`/`IOResolver`/SysProp stubs |
| `cap repro env-snapshot [--pkg <pkg>] [-o snapshot.js] [--json]` | Generate Frida Android runtime environment snapshot script for Unidbg |
| `cap repro jadx [apk] [--detect\|--filter q\|--search q\|--class c\|--link-so .so\|--register-natives json] [--json]` | Decompile APK/DEX workspace, search/read Java classes & cross-link Java↔JNI |
| `cap repro symbols --in <bundle.json\|-> [-f ida\|ghidra\|json] [-o file]` | Validate & export `SymbolBundle` JSON to IDAPython, Ghidra Python, or JSON |
| `cap repro ios <macho-or-ipa> [--json]` | Static Mach-O / Universal Fat Mach-O / `.ipa` inspection & FairPlay audit |
| `cap repro ios-harness [--binary\|--ipa] [--bundle-id id] [--symbol\|--objc-class --objc-selector\|--offset] [-o file]` | Generate Unidbg `DarwinEmulatorBuilder` iOS Java emulation harness |
| `cap repro ios-stealth [--bundle-id id] [--binary name] [--ptrace\|--sysctl\|--getppid\|--dyld\|--jailbreak] [-o file]` | Generate Frida iOS anti-debug & jailbreak-check diagnostic script |
| `cap crypto ops [--category codec\|compression\|xor\|hash\|hmac\|cipher\|protobuf] [--json]` | List composable CryptoLab pipeline operations & parameters |
| `cap crypto identify [input\|-] [-f file] [--json]` | Auto-identify payload encodings, magic bytes, JWT claims, entropy & recipes |
| `cap crypto run (--op <name> [-p k=v]\|--pipeline-json <json\|file>) (-i <in>\|-f <file>) [--input-format\|--output-format] [--json]` | Execute single operation or multi-step CryptoLab pipeline |
| `cap crypto protobuf (--decode <hex\|b64\|->\|--encode-json <json\|file\|->) [--json]` | Schema-less Protobuf wire decoder and lossless JSON AST re-encoder |
| `cap crypto dfa --valid <hex> (--fault <hex>\|--fault-file <file>) [--plaintext <hex>] [--json]` | Recover AES-128 Round-10 subkey & Master Key via Round-9 DFA |
| `cap crypto dfa-script [-e unidbg\|qiling] [--binary path] [--apk path] [--hook-addr hex] [--reg r\|--state-addr hex] [--xor 0x01] [-o file]` | Generate Unidbg (Java) or Qiling (Python) Round-9 DFA fault-injection script |
| `cap tls profiles [--json]` | List 6 curated TLS / HTTP2 client fingerprint profiles & JA3 hashes |
| `cap tls ja3 [profile] [--json]` | Compute deterministic JA3 fingerprint summary for a TLS profile |
| `cap tls scan-apk <apk> [--json]` | Pure-Go APK scan for X.509 certs, keystores & `network_security_config` pins |
| `cap tls validate-mtls --cert <pem> --key <key> [--json]` | Validate PEM client certificate & private key pair for mutual TLS |
| `cap tls flutter [--offset hex] [--proxy host:port] [--platform android\|ios] [--pkg id] [-o file]` | Generate local-proxy Flutter diagnostic Frida script |
| `cap tls cronet [--pkg id] [--disable-quic] [--okhttp] [--log-alt-svc] [--proxy-hint addr] [-o file]` | Generate Cronet QUIC→HTTP/2 & OkHttp local-proxy compat Frida script |
| `cap tls mtls-observer [--pkg id] [--keystore\|--keymanager\|--sslcontext\|--certs] [-o file]` | Generate read-only mTLS KeyStore/SSLContext observer Frida script |
| `cap tls curl-impersonate [--json]` | Detect optional `curl-impersonate` binaries installed on `PATH` |
| `cap deobf scan <apk\|so> [--json]` | Audit APK/ELF for 13 packers, OLLVM, VMP, anti-debug & inline `SVC #0` |
| `cap deobf stealth [--scan <path>] [--pkg <pkg>] [--patch-svc] [-o file]` | Generate composable Frida Anti-Debug / Anti-Frida stealth script |
| `cap deobf unpack [--pkg <pkg>] [-o file]` | Generate Frida in-memory DEX unpacker script |
| `cap deobf ollvm --so <path> --addr <hex> [--arch arm64] [-o file]` | Generate angr OLLVM CFF de-flattening & patching script |
| `cap deobf vmp [--mode stalker\|jni\|unidbg] [--so <lib>] [-o file]` | Generate VMP tracing collector (Stalker, `RegisterNatives`, Unidbg) |
| `cap deobf vmp-trace <file> [--base <hex>] [--json]` | Analyze raw VMP trace for dispatchers, handlers & external calls |
| `cap exectrace import <file> [--format auto\|unidbg\|stalker\|qiling\|tenet]` | Import & analyze dynamic execution trace (crypto, loops, call tree) |
| `cap exectrace list [--show <id>\|--delete <id>] [--json]` | List, inspect, or delete stored execution trace sessions |
| `cap exectrace taint --session <id> --direction <forward\|backward> --seq <n>` | Run forward/backward register & memory taint analysis |
| `cap exectrace diff <sessionA> <sessionB> [--max-divergences 25]` | Compute ASLR-normalized differential comparison between two traces |
| `cap exectrace collect --kind <stalker\|java_call\|unidbg\|qiling> [-o file]` | Generate ready-to-run execution trace collector script |
| `cap exectrace export <sessionID> [-f tenet\|jsonl\|markdown] [-o file]` | Export trace session to Tenet, JSONL, or Markdown |
| `cap gateway start [-a 127.0.0.1:9090] [--require-auth] [--api-key <k>]` | Start embedded Open API HTTP Service Gateway |
| `cap gateway serve [-a 0.0.0.0:9090] [--require-auth] [--api-key <k>] [--start-workers]` | Run headless production Gateway server (`CAP_GW_LISTEN_ADDR` + Managed Workers) |
| `cap gateway status [--json]` | Inspect gateway listener status, routes, cache/circuits & pool counts |
| `cap gateway publish --flow <id> [--slug <slug>] [--name <name>]` | Publish a captured flow as an Open API Gateway route |
| `cap gateway routes [--test <slug> --input k=v] [--body s] [--raw] [--delete <id>] [--json]` | List, test-invoke, or delete published service routes |
| `cap gateway proxies [--add <url>\|--import <file>\|--fetch <url>\|--check]` | Manage Proxy IP Pool (HTTP/HTTPS/SOCKS5, dynamic fetch, health check) |
| `cap gateway devices [--presets\|--from-preset <id>\|--sync-adb]` | Manage virtual Android device fingerprints & ADB device sync |
| `cap gateway signers [--test <id> --url <url>] [--delete <id>] [--json]` | List, test, or delete pluggable Signer Providers |
| `cap gateway accounts [--add <name> --token <t> --cookie <c>\|--strategy <s>\|--mark-healthy <id>\|--delete <id>] [--json]` | Manage multi-account / session pool & rotation strategy |
| `cap gateway workers [--add <name> --kind <k> --cmd <bin> --base-port <p> --instances <1..8>\|--start\|--stop\|--restart\|--status\|--delete <id>] [--json]` | Manage supervised local Signer Worker Process Pools |
| `cap gateway circuits [--reset <slug\|all>] [--clear-cache <slug\|all>] [--json]` | Inspect/reset per-route circuit breakers & clear route TTL caches |
| `cap gateway prometheus [-o metrics.prom]` | Export live gateway telemetry in Prometheus text exposition format |
| `cap gateway export-docker [-a 0.0.0.0:9090] [-o ./deploy] [--json]` | Export production `Dockerfile` & `docker-compose.yml` for `cap gateway serve` |
| `cap gateway openapi [-o openapi.json]` | Export OpenAPI 3.0.3 JSON specification for enabled routes |
| `cap recon status [--nmap\|--subfinder\|--whois\|--dig] [--json]` | Inspect host recon toolchain readiness (`nmap`, `subfinder`, `whois`, `dig`) |
| `cap recon domain <target> [--json]` | Resolve DNS records, CDN/WAF hints, WHOIS metadata & live TLS |
| `cap recon site <url> [--no-discovery] [--no-redirects] [--insecure] [--json]` | Fingerprint HTTP stack, score security headers (`0–100`) & probe discovery paths |
| `cap recon tls <host> [--port 443] [--json]` | Inspect live TLS handshake, cipher suite, SANs & X.509 cert chain |
| `cap recon subdomains <domain> [--no-subfinder] [--no-ct] [--no-common] [--json]` | Discover subdomains via CT logs, `subfinder` & wildcard-guarded common DNS |
| `cap recon ports <target> [--engine auto\|nmap\|native] [--preset quick\|top100\|web\|service\|custom] [--ports spec] [-sV] [--json]` | Run authorized TCP/Nmap port & service scan with CIDR/port guardrails |
| `cap recon history [--show <id>\|--delete <id>\|--clear] [--json]` | List, inspect, delete, or clear persisted `~/.cap/recon-history` scans |
| `cap ai status [--json]` | Show active AI profile, auto-heal settings & masked profile summary |
| `cap ai presets [--json]` | List 7 built-in cloud & local LLM provider presets (OpenAI, DeepSeek, Claude, Gemini, Qwen, GLM, Ollama) |
| `cap ai profiles [--add [name] --provider p --model m --api-key-env ENV\|--activate id\|--delete id] [--json]` | Manage multi-model AI profiles stored in `~/.cap/ai.json` (`0600`) |
| `cap ai test [--profile <id>] [--json]` | Probe connectivity & latency against active or specified AI profile |
| `cap ai diagnose --scope <s> [--file path] [--error msg] [--log-file path] [--json]` | Run secret-redacted pre-diagnosis & AI root-cause analysis |
| `cap ai fix --scope <s> --file <path> [--error msg] [--log-file path] [--apply] [--json]` | Synthesize validated patch, print unified diff & optionally apply safely |
| `cap ai swarm [--apk path] [--goal txt] [--mode adaptive\|staged\|concurrent] [--infinite] [--role-model role=prof] [--reporter] [--resume] [--follow-up txt] [--json]` | Run a concurrent 4-specialist multi-agent RE swarm (`Static → Dynamic → Algo → Deploy`) with Adaptive DAG, Infinite Session, and 3D Sidecar Reporter |
| `cap ai archive [--case id] [--verify] [--no-llm] [--locale en\|zh-CN] [--json]` | Seal structured SHA-256 Case Archive Vault (`~/.cap/cases/<id>/`) & run 4D Anti-Narrative-Fixation verification + Devil's-Advocate Critic |
| `cap ai skills [--discover] [--import path] [--show id] [--json]` | List 9 built-in RE skills, discover local agent skill folders, or import custom `SKILL.md` prompts |
| `cap ai harness --goal txt [--models a,b,c] [--skills s1,s2] [--apk path] [--parallel] [--writeup reverse-writeup\|arxiv-writeup] [--json]` | Execute side-by-side multi-model RE harness comparison with cross-model consensus |
| `cap ai writeup [--skill reverse-writeup\|arxiv-writeup] [--case id] [--author name] [--out path] [--list\|--delete id] [--json]` | Generate, list, or delete Markdown technical writeups and single-file academic `arXiv HTML` papers |
| `cap ai usage [--case id] [--limit 20] [--clear] [--json]` | Inspect or clear persistent token usage ledger & call history (`~/.cap/ai-usage.json`) |
| `cap notes inspect <apk> [--json]` | Pure-Go quick APK inspection (SHA-256, DEX count, ABIs, native `.so` & package name) |
| `cap notes cases [list\|create [name] --apk p\|use <id>\|delete <id>] [--json]` | List, create, activate, or delete RE Notebook investigation cases (`~/.cap/notes/store.json`) |
| `cap notes add [title] [--case id] [--category c] [--module m] [--tags t] [--content txt\|--file f] [--pin] [--json]` | Add a Markdown investigation note to the active or specified case |
| `cap notes pin [label] [value] [--case id] [--kind k] [--module m] [--note txt] [--json]` | Pin a structured key evidence artifact (`address`/`symbol`/`api`/`key`/`secret`/`hook`/`ioc`) |
| `cap notes search [query] [--case id] [--category c] [--module m] [--json]` | Search notes and key artifacts in the active or specified case |
| `cap notes export [--case id] [--redact] [--out path] [--json]` | Export a case investigation report as Markdown (with optional secret & path redaction) |
| `cap pipeline run <apk> [--case id] [--skip-jadx] [--skip-r2] [--json]` | Run 1-click 6-step APK auto-intake (manifest, TLS pinning, deobf/VMP, JADX↔JNI, ELF-verified `.so` ranking + `r2` exports & auto-recorded evidence) |
| `cap pipeline status [--case id] [--json]` | Show 5-stage visual pipeline DAG progress, entry mode (`apk-only` / `live-device`) & prioritized next-step recommendations |
| `cap pipeline parity --expected <sig> --actual <sig> [--case id] [--field name] [--case-insensitive] [--json]` | Verify byte-for-byte signature parity against ground-truth traffic or a registered Gateway signer |
| `cap pipeline demo [--reset] [--mode apk-only\|live-device] [--json]` | Seed or reset the built-in zero-setup **SignLab** sandbox training case with artifacts, notes, and deterministic SHA-256 signer |

**Global Flag**: `--lang en|zh` (auto-detected from `CAP_LANG` > `LC_ALL` > `LC_MESSAGES` > `LANG`).

---

## Project Structure

```text
android-companion/      Pure-SDK Android Companion Guard APK source & offline build.sh
cmd/cap/                Main entrypoint & embedded frontend/dist assets
frontend/
├── src/App.svelte      4-Workspace workbench shell (Overview/Capture/Reverse/Publish, topbar, status bar, ⌘I, ⌘K, ⌘J)
├── src/components/     AIAgentDrawer, AISwarmPanel, AISwarmCallGraph, AISwarmAuditArchive, AISwarmSynthesisCard, REHarnessPanel, RESkillsPanel, AIHealDrawer, AISettingsPanel, NoteDrawer, StageShell, CommandPalette, OnboardingWelcomeModal, OnboardingTour, OnboardingChecklist, TraceGraph, PluginWorkbench, SplitPane, CodeEditor, Icon, Badge, Button, ToastHost, Kbd, EmptyState
├── src/lib/            tokens.css, theme.js (4 themes), i18n.js, navigation.js (4-workspace routing), onboardingState.js, {pipeline,frida,reLab,gateway,recon,ai,notebook,terminal}State.js, locales/*.js
└── src/pages/          PipelineHub, Capture, Flows, Rules, Notebook, Recon, DeepTrace, Frida, RELab, Plugins, Gateway, Terminal, Settings
internal/
├── ai/                 Multi-Agent RE Swarm (swarm_agent, swarm_scheduler, swarm_reporter, swarm_blackboard), Infinite-Session WorkingMemory compaction, 4D Anti-Fixation Verification (verification_4d), SHA-256 Case Archive Vault (case_archive), RE Skills Registry (skills), Multi-Model Harness & Writeup Studio (harness), Token Usage Ledger (usage), 4-protocol resilient LLM client (client), secret redaction, validator, LCS diff & bounded auto-heal loop
├── android/            ADB helpers, 3-strategy cert install/verify, companion.go, bin/cap-companion.apk
├── buildinfo/          Version injection metadata
├── capture/            WebSocket frame parser, SSE stream parser (experimental)
├── cli/                Cobra commands (start, tui, gui, flows, export, android, frida, unpin, pipeline, notes, re, repro, crypto, tls, deobf, exectrace, gateway, recon, ai)
├── compare/            Side-by-side flow comparison with structured diff
├── config/             Shared path defaults (~/.cap)
├── context/            jadx scanner, Retrofit/OkHttp parser, URL-to-source mapper
├── cryptolab/          CyberChef-style codec/cipher pipeline (SM4/AES/ChaCha20/RC4), schema-less Protobuf AST & AES-128 Round-9 DFA solver
├── deobf/              APK/ELF protection scanner (13 packers, OLLVM, VMP, inline SVC), stealth/unpack/deobf generators & VMP analyzer
├── exectrace/          Multi-format execution trace parser, forward/backward taint slicer, crypto/loop detector, ASLR diff & Tenet export
├── export/             codegen/ (5 languages) & agent/ (compact JSONL)
├── frida/              Frida toolchain probe, server deploy/lifecycle, Python Bridge, script store & Trace→Hook codegen
├── gateway/            Open API HTTP gateway, Proxy/Device/Account pools, singleflight refresh, Managed Workers, TTL cache, circuit breaker, Prometheus & Docker export
├── grouping/           API auto-grouping by host + path prefix
├── i18n/               Zero-dependency EN / zh-CN localization catalog for TUI & CLI
├── importer/           HAR and Charles proxy XML import
├── notes/              Pure-Go RE Case/Notebook engine, binary AXML APK quick inspection, atomic JSON store & redacted Markdown report exporter
├── pipeline/           Case-driven 5-stage RE orchestration engine: 6-step APK auto-intake (ELF-verified primary .so ranking), Signature Parity Verifier, Gateway Signer Promoter & SignLab sandbox
├── plugin/             Built-in analyzer plugin engine (experimental)
├── proto/              Schema-less protobuf wire format decoder
├── proxy/              goproxy MITM core, ECDSA CA cert gen, stream capture
├── recon/              Site reconnaissance engine (DNS/WHOIS/TLS, HTTP tech & header audit, subdomains, allowlisted Nmap + pure-Go TCP scanner & history)
├── replay/             HTTP replay, request modification, response diff
├── repro/              RE Pro extensions: Unidbg Auto-Stub, Frida Env Snapshot, JADX↔JNI Cross-Linker, IDA/Ghidra Symbol Bridge & iOS Mach-O/IPA
├── retools/            Native RE & emulation engine (JDK-first/Maven-cached Unidbg, per-engine Python venvs for Qiling/angr, r2 + pure-Go ELF/PT_DYNAMIC & job runner)
├── rules/              Intercept rules, mocks, and held breakpoints persistence & engine
├── screen/             Android device screen mirror (screencap + scrcpy)
├── sequence/           Request sequence record/replay with variable propagation
├── sign/               Signature parameter detection, heuristics, brute-force verification
├── stats/              Traffic telemetry (P95 latency, error rate, timeline)
├── store/sqlite/       SQLite WAL persistence, filtering, JSON codec
├── terminal/           Persistent multi-tab PTY backend for GUI Terminal
├── tlskit/             Curated TLS/HTTP2 profiles + JA3, APK cert/pin scanner, mTLS validator, curl-impersonate probe & Flutter/Cronet compat scripts
├── trace/              DeepTrace: DEX search, jadx, call-graph & native analysis
├── tui/                Flicker-free double-buffered ANSI full-screen TUI
├── types/              Flow, WSFrame, SSEEvent models
├── unpin/              SSL unpinning: Frida hooks, APK patch, Magisk, CodeShare
└── wailsgui/           Wails v2 desktop bindings, 22 AI agent tools (thread-safe USB mutex), live events & graceful device teardown
docs/                   GitHub Pages site (Nordic Aurora/Porcelain themes + EN/中文 switcher)
```

---

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, testing, and security review guidelines.

## Author & License

© 2026 [0xaf (@overkazaf)](https://github.com/overkazaf) · MIT License (see [LICENSE](LICENSE)) · [GitHub](https://github.com/overkazaf/cap) · [Docs](https://overkazaf.github.io/cap/)
