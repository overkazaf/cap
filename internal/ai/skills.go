package ai

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/overkazaf/cap/internal/fsutil"
)

const (
	SkillCategoryStrategy  = "strategy"
	SkillCategoryStatic    = "static"
	SkillCategoryDynamic   = "dynamic"
	SkillCategoryEmulation = "emulation"
	SkillCategoryProtocol  = "protocol"
	SkillCategoryWriteup   = "writeup"

	SkillRoleAgent   = "agent"
	SkillRoleWriteup = "writeup"
	SkillRoleBoth    = "both"

	WriteupFormatMarkdown  = "markdown"
	WriteupFormatHTMLArxiv = "html_arxiv"

	skillsDirName            = "ai-skills"
	maxSkillIDLength         = 80
	maxSkillPromptBytes      = 256 * 1024
	maxSkillImportFileBytes  = 512 * 1024
	maxDiscoverLocalSkills   = 500
	maxAgentPromptTotalRunes = 20000
	maxAgentPromptPerSkill   = 4500
)

// RESkill defines a configurable reverse-engineering skill that can guide the
// ReAct RE agent, govern writeup generation, or both.
type RESkill struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Category     string   `json:"category"`
	Role         string   `json:"role"`
	OutputFormat string   `json:"output_format,omitempty"` // "markdown" | "html_arxiv"
	Description  string   `json:"description"`
	Tags         []string `json:"tags,omitempty"`
	PromptBody   string   `json:"prompt_body"`
	Enabled      bool     `json:"enabled"`
	Builtin      bool     `json:"builtin"`
	Customized   bool     `json:"customized,omitempty"`
	SourcePath   string   `json:"source_path,omitempty"`
	UpdatedAt    string   `json:"updated_at,omitempty"`
}

// Clone returns a deep copy of RESkill.
func (s RESkill) Clone() RESkill {
	cp := s
	if len(s.Tags) > 0 {
		cp.Tags = make([]string, len(s.Tags))
		copy(cp.Tags, s.Tags)
	} else {
		cp.Tags = nil
	}
	return cp
}

// LocalSkillCandidate describes a SKILL.md discovered in a user's local agent
// skill directories (e.g. ~/.claude/skills, ~/.gemini/skills).
type LocalSkillCandidate struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Description     string `json:"description"`
	SourceDir       string `json:"source_dir"` // e.g. "~/.claude/skills"
	Path            string `json:"path"`       // absolute path to SKILL.md
	AlreadyImported bool   `json:"already_imported"`
}

var skillCategoryOrder = map[string]int{
	SkillCategoryStrategy:  0,
	SkillCategoryStatic:    1,
	SkillCategoryDynamic:   2,
	SkillCategoryEmulation: 3,
	SkillCategoryProtocol:  4,
	SkillCategoryWriteup:   5,
}

type localSkillRoot struct {
	rel     string
	display string
}

var localSkillSearchRoots = []localSkillRoot{
	{rel: filepath.Join(".claude", "skills"), display: "~/.claude/skills"},
	{rel: filepath.Join(".gemini", "skills"), display: "~/.gemini/skills"},
	{rel: filepath.Join(".codex", "skills"), display: "~/.codex/skills"},
	{rel: filepath.Join(".agents", "skills"), display: "~/.agents/skills"},
}

// BuiltinRESkills returns CAP's 9 built-in reverse-engineering skills with
// fresh copies safe for mutation by callers.
func BuiltinRESkills() []RESkill {
	skills := []RESkill{
		{
			ID:           "reverse-writeup",
			Name:         "Reverse Engineering Writeup (Markdown)",
			Category:     SkillCategoryWriteup,
			Role:         SkillRoleWriteup,
			OutputFormat: WriteupFormatMarkdown,
			Description:  "Structured Markdown reverse-engineering technical report with target metadata, static/dynamic evidence, reconstructed algorithms, confidence matrix, responsible key masking, and hardening recommendations.",
			Tags:         []string{"writeup", "markdown", "report", "evidence", "mobile-re"},
			Enabled:      true,
			Builtin:      true,
			PromptBody: strings.ReplaceAll(`You are authoring a high-signal Reverse Engineering Technical Writeup in clean, publication-ready GitHub-Flavored Markdown.

### Required Document Structure
1. **Title & Target Information Table**
   Include a compact metadata table at the very top:
   | Field | Observed Value |
   | --- | --- |
   | Target / Package | '<package_name or binary name>' |
   | Version / Build | '<versionName (versionCode) or build tag>' |
   | ABI / Architecture | '<arm64-v8a / armeabi-v7a / x86_64 / universal>' |
   | SHA-256 | '<artifact sha256 or "not collected">' |
   | Signing Cert / Entitlements | '<cert digest / entitlements if observed>' |
   | Scope & Environment | '<authorized scope, OS/device/emulator, toolchain>' |

2. **TL;DR (Executive Summary)**
   - 3–5 concise bullets stating the core finding, the exact security/protocol boundary verified, and what remains unproven.
   - Never overclaim beyond tool-observed evidence.

3. **Initial Triage & Protection Assessment**
   - Summarize APK/IPA/ELF layout, exported entrypoints, native '.so' inventory, packer/shell detection, OLLVM/VMP/obfuscation traits, anti-debug/anti-Frida/root checks, and TLS pinning posture.

4. **Static Analysis**
   - Provide a **Key Functions & Addresses Table** ('Module | Symbol / VA / RVA | Responsibility | Evidence / Confidence').
   - Include concise reconstructed pseudocode or control-flow notes for critical signing, crypto, or protocol routines.
   - Cite exact strings, JNI signatures, 'PT_DYNAMIC' exports, or crypto constants (S-boxes, IVs, magic values) observed in disassembly/decompilation.

5. **Dynamic Analysis & Instrumentation**
   - Document Frida ('spawn'/'attach') hook points, anti-tamper bypass ordering, observed runtime parameters/return values, and backtrace confirmation.
   - Include compact, redacted log snippets that directly substantiate claims.

6. **Algorithm & Protocol Findings**
   - Document the wire transport (HTTP/HTTP2/Protobuf/custom), parameter classification (static metadata vs session vs nonce/timestamp vs signature), canonicalization/sorting order, and exact cryptographic pipeline (encoding -> padding -> cipher/mode -> MAC).
   - Explicitly note replayability constraints and server-side validation observations.

7. **Verification & Evidence-Confidence Table**
   - Include a matrix: 'Claim | Verification Method & Artifact | Verdict (Confirmed / Conditional / Unproven) | Confidence (High / Medium / Low)'.
   - **Responsible Key & Secret Masking**: NEVER publish live bearer tokens, cookies, session keys, private keys, PII, or full production signing secrets. Mask sensitive byte/string material with short prefix/suffix hints (e.g., 'ab12...ef89') or '[REDACTED]', and state the redaction rule explicitly.

8. **Hardening & Remediation Recommendations**
   - Provide actionable, prioritized engineering mitigations ('P0' immediate / 'P1' near-term / 'P2' architectural) distinguishing client-side resilience from server-side trust enforcement.`, "'", "`"),
		},
		{
			ID:           "arxiv-writeup",
			Name:         "arXiv Academic Paper Writeup (HTML)",
			Category:     SkillCategoryWriteup,
			Role:         SkillRoleWriteup,
			OutputFormat: WriteupFormatHTMLArxiv,
			Description:  "Self-contained academic arXiv-style HTML research paper with print-to-PDF serif CSS, RQ1-RQ3 methodology, three-verdict taxonomy, two-scale protection comparison, and five-layer P0/P1/P2 hardening roadmap.",
			Tags:         []string{"writeup", "arxiv", "html", "academic", "print-pdf"},
			Enabled:      true,
			Builtin:      true,
			PromptBody: `You are authoring an academic arXiv-paper-style Reverse Engineering & Security Assessment report as a **SINGLE self-contained HTML document** (` + "`<!DOCTYPE html>`" + `).

### Strict Rendering & Typography Rules
- Output **ONLY** valid, standalone HTML with all CSS embedded inside ` + "`<style>`" + `. **NO external JavaScript**, **NO inline ` + "`<script>`" + `**, **NO external CDN fonts or stylesheets**.
- Use refined academic serif typography (` + "`'Noto Serif SC', 'Songti SC', 'Source Han Serif SC', Georgia, 'Times New Roman', serif`" + `) for body text and clean monospace (` + "`'JetBrains Mono', 'SFMono-Regular', Menlo, Consolas, monospace`" + `) for addresses, symbols, hashes, and byline metadata.
- Set ` + "`b { font-weight: 400; }`" + ` in CSS so raw bold tags never create visual heaviness; use semantic typography, muted borders, and disciplined spacing instead.
- Include ` + "`@media print`" + ` rules for crisp A4 PDF export (` + "`@page { size: A4; margin: 18mm 16mm; }`" + `, ` + "`break-inside: avoid`" + ` on tables, figures, and callouts).
- Use **decimal star ratings** (e.g., ` + "`3.5★`" + `, ` + "`4.0★`" + `) for empirical ratings—never ambiguous half-star glyphs.
- Place **ALL table captions and figure captions BELOW** their ` + "`<table>`" + ` or ` + "`<figure>`" + ` elements (` + "`<div class=\"caption\">Table 1: ...</div>`" + ` / ` + "`<figcaption>Figure 1: ...</figcaption>`" + `).
- Centered paper header: main title, concise subtitle, and a **single-line monospace byline** (` + "`Author · YYYY-MM-DD`" + `).

### Required Paper Structure (Sections 1–9 + Backmatter)
- **Abstract**: Hedged, evidence-bounded academic abstract (explicitly scoped to the analyzed build, ABI, and observation window), immediately followed by:
  - A highlighted **` + "`核心结论`" + ` (Key Findings) callout box** summarizing verified outcomes without hype.
  - **Keywords** line (5–8 technical terms).
- **1. Introduction**: Problem framing, motivation, scope boundary, and explicit research questions **RQ1**, **RQ2**, and **RQ3**.
- **2. Background & Target Architecture**: Target binary/APK/IPA metadata, ABI/module layout, protocol entrypoint overview, and threat model assumptions.
- **3. Methodology**:
  - **Verifiable-Questions Table** mapping each RQ/sub-question to verification method, artifact, and strict **three-verdict taxonomy**: ` + "`已验证`" + ` (Verified) / ` + "`条件可行`" + ` (Conditionally Feasible) / ` + "`未证明`" + ` (Unproven).
  - **Evidence-Confidence Table** linking concrete VAs, symbols, Frida captures, emulation parity runs, or HTTP traces to confidence tiers.
- **4. Core Architecture & Algorithm / Protocol Analysis**:
  - Deep technical walk-through of call chains, native/JNI transitions, serialization/crypto pipelines, and key/parameter provenance (optional static inline ` + "`<svg>`" + ` block diagram with caption below).
  - Visually distinguish confirmed facts from open hypotheses using two dedicated callout styles:
    - **Green ` + "`已确认`" + ` callout box** (border/tint green) for tool-verified facts.
    - **Amber ` + "`未证明`" + ` callout box** (border/tint amber) for unverified inferences, server-side unknowns, or untested branches.
- **5. Empirical Verification & Operational Boundaries**:
  - Reproducible verification matrix (inputs, observed outputs, parity checks, failure modes).
  - Mandatory cautious boundary callout emphasizing: **` + "`请求成功 ≠ 隐蔽 ≠ 被授权`" + `** (observing a 200 OK or deterministic replay does NOT prove evasion of server-side risk scoring nor imply authorization).
- **6. Two-Scale Protection Comparison**:
  - Explicitly separate **① Meta API / Client Armor** (anti-debug, OLLVM/VMP, request signing, device telemetry, TLS pinning) from **② Content / DRM / Server Trust** (entitlement validation, key exchange, media/content decryption, backend risk control).
  - Strictly separate **A-layer objective static metrics** (binary size, stripped sections, obfuscation density, exported JNI count, native ABI) from **B-layer empirical dynamic results** (hook survival, bypass effort, replay parity, decimal star ratings ` + "`3.5★`" + `).
- **7. Limitations, Ethics & Responsible Disclosure**:
  - Methodological limits, non-inspected server internals, temporal validity.
  - Explicit **key-material masking footnote** documenting that all live tokens, session secrets, private keys, and PII have been masked or redacted (` + "`ab12...ef89`" + ` / ` + "`[REDACTED]`" + `).
- **8. Five-Layer Hardening Roadmap (P0 / P1 / P2)**:
  - Structured defense table across five layers: (1) Binary & Code Integrity, (2) Runtime & Device Attestation, (3) Transport & Channel Binding, (4) Cryptographic & Protocol Design, (5) Server-Side Risk & Authorization—each item tagged ` + "`P0`" + `, ` + "`P1`" + `, or ` + "`P2`" + `.
- **9. Conclusion**: Concise synthesis tying answers back to RQ1–RQ3.
- **Glossary**: Brief definitions of domain/target terms used in the paper.
- **References**: Numbered academic reference list (` + "`[1]`" + `, ` + "`[2]`" + `...) citing analyzed artifacts, OWASP MASVS, relevant RFCs, and tool outputs.`,
		},
		{
			ID:          "re-planner",
			Name:        "Hypothesis-Driven Mobile RE Planner",
			Category:    SkillCategoryStrategy,
			Role:        SkillRoleAgent,
			Description: "5-stage hypothesis-driven reverse-engineering workflow: intake fingerprinting, protection/transport classification, call-chain narrowing, minimal reproducible proof, and evidence recording.",
			Tags:        []string{"planning", "triage", "workflow", "hypothesis", "mobile-re"},
			Enabled:     true,
			Builtin:     true,
			PromptBody: `Execute mobile and binary reverse engineering using a disciplined 5-stage hypothesis-driven loop. Never wander aimlessly across giant binaries or decompiled trees.

### Stage 1: APK / IPA / ELF Intake & Fingerprinting
- Collect exact artifact identity first: package/bundle ID, version, ABI (` + "`arm64-v8a`" + `, ` + "`armeabi-v7a`" + `), SHA-256, signing certificate fingerprint, manifest/entitlements, and native ` + "`.so`" + `/framework inventory.
- Separate app-owned code from third-party SDK noise (ads, analytics, crash reporters) before investing deep analysis time.

### Stage 2: Protection & Transport Classification
- Identify the defensive stack early: commercial packer/DEX shell, OLLVM/VMP native obfuscation, anti-debug/anti-Frida/root/emulator checks, and TLS pinning implementation (OkHttp CertificatePinner, Cronet, BoringSSL, Conscrypt, custom native).
- Classify the network/protocol layer: HTTP/1.1, HTTP/2, QUIC/Cronet, gRPC/Protobuf, WebSocket, or custom framed TCP/TLS.

### Stage 3: Call-Chain Narrowing
- Anchor on high-signal observable sinks: target HTTP header/query parameter names (e.g., ` + "`sign`" + `, ` + "`x-sig`" + `, ` + "`token`" + `), error strings, ` + "`JNI_OnLoad`" + ` / ` + "`RegisterNatives`" + ` tables, crypto constants, or Frida stack backtraces.
- Before every tool call, state a **falsifiable hypothesis** ("If ` + "`libfoo.so+0x1a420`" + ` generates ` + "`x-sig`" + `, hooking it during login will capture the exact plaintext input buffer") and define what result confirms or refutes it.

### Stage 4: Minimal Reproducible Proof
- Build the smallest verifiable proof possible: a scoped Frida hook, a targeted radare2 disassembly slice, a deterministic offline emulation check, or a single-parameter replay differential test.
- Avoid speculative large scripts; iterate from minimal working instrumentation upward.

### Stage 5: Structured Evidence Recording
- Record every verified fact with concrete coordinates: file/module name, VA/RVA or class/method signature, exact command/hook, observed output excerpt (secrets redacted), and verdict (` + "`confirmed`" + ` / ` + "`conditional`" + ` / ` + "`unproven`" + `).
- Explicitly separate confirmed runtime evidence from static hypotheses so downstream synthesis and writeups stay accurate.`,
		},
		{
			ID:          "radare2-static-elf",
			Name:        "radare2 & PT_DYNAMIC Static ELF/Mach-O Analysis",
			Category:    SkillCategoryStatic,
			Role:        SkillRoleAgent,
			Description: "Static native binary analysis workflow with radare2: handling section-stripped/tampered Android .so files via PT_DYNAMIC, locating JNI_OnLoad/RegisterNatives, and cross-referencing crypto constants.",
			Tags:        []string{"radare2", "r2", "elf", "mach-o", "pt-dynamic", "jni", "static"},
			Enabled:     true,
			Builtin:     true,
			PromptBody: `Apply resilient static analysis discipline when inspecting native Android ELF (` + "`.so`" + `) and iOS Mach-O binaries with ` + "`radare2`" + ` and ELF inspection utilities.

### 1. Surviving Section-Stripped & Tampered ELF Binaries
- Hardened Android ` + "`.so`" + ` libraries frequently strip ` + "`.symtab`" + `, zero out section headers (` + "`e_shoff=0`" + `), or inject overlapping fake section entries.
- Treat **Program Headers (` + "`PT_LOAD`" + `, ` + "`PT_DYNAMIC`" + `)** as the source of truth rather than section headers (` + "`iH`" + `, ` + "`iS`" + `, ` + "`iD`" + `, ` + "`dm`" + `).
- Inspect dynamic tags directly: ` + "`DT_SYMTAB`" + `, ` + "`DT_STRTAB`" + `, ` + "`DT_GNU_HASH`" + `/` + "`DT_HASH`" + `, ` + "`DT_INIT_ARRAY`" + ` (early anti-debug/unpack constructors), ` + "`DT_FINI_ARRAY`" + `, ` + "`DT_NEEDED`" + `, and ` + "`DT_RELA`" + `/` + "`DT_JMPREL`" + `.

### 2. Locating JNI Entrypoints & Dynamic Registration
- Check statically exported JNI symbols first (` + "`iE~Java_`" + `, ` + "`iE~JNI_OnLoad`" + `).
- When ` + "`Java_*`" + ` symbols are absent, inspect ` + "`JNI_OnLoad`" + ` and ` + "`.init_array`" + ` functions for ` + "`(*env)->RegisterNatives(env, clazz, methods, nMethods)`" + `:
  - ` + "`RegisterNatives`" + ` sits at index ` + "`215`" + ` in ` + "`JNINativeInterface`" + ` (` + "`0x6b8`" + ` on AArch64 / 64-bit, ` + "`0x35c`" + ` on ARM32).
  - Search for JNI method descriptor strings (` + "`iz~(Ljava/lang/String;`" + `, ` + "`iz~([B)`" + `) and follow cross-references (` + "`axt @ <str_addr>`" + `) to recover ` + "`JNINativeMethod {name, signature, fnPtr}`" + ` tables.

### 3. Scoped Analysis on Obfuscated Binaries
- Avoid running unbounded ` + "`aaa`" + ` on multi-megabyte OLLVM/VMP binaries until scoped triage finishes; prefer ` + "`aa`" + `, ` + "`aac`" + `, targeted ` + "`af @ <addr>`" + `, ` + "`afl~<pattern>`" + `, ` + "`pdf @ <addr>`" + `, ` + "`pdc @ <addr>`" + `, and ` + "`axt @ <addr>`" + `.
- Recognize OLLVM signatures early: state-variable dispatcher loops (FLA), opaque predicates (BCF), and inflated arithmetic (SUB). Focus on inputs/outputs at block boundaries rather than hand-simulating flattened dispatchers.

### 4. Strings, Imports & Crypto Constant Cross-Referencing
- Inspect ` + "`ii`" + ` (imports: ` + "`dlopen`" + `, ` + "`dlsym`" + `, ` + "`mprotect`" + `, ` + "`ptrace`" + `, ` + "`syscall`" + `, ` + "`SSL_write`" + `) and ` + "`izz`" + ` (raw binary strings when sections are stripped).
- Search binary bytes (` + "`/x`" + `) for cryptographic signatures: AES S-box (` + "`637c777b`" + `), SM4 S-box (` + "`d690e9fe`" + `), SHA-256 IV (` + "`67e6096a`" + `), MD5/CRC32 tables, ChaCha20 constant (` + "`657870616e64203332`" + `), and custom Base64 alphabets.
- Always report exact virtual addresses (VA/RVA), ABI, and relocation context for every finding.`,
		},
		{
			ID:          "frida-dynamic-tracer",
			Name:        "Frida Spawn-First Dynamic Tracer",
			Category:    SkillCategoryDynamic,
			Role:        SkillRoleAgent,
			Description: "Frida dynamic instrumentation playbook: spawn-first stealth ordering before native .so init, Java/OkHttp/Cronet/JNI hooking, pointer safety, and structured send() evidence logging.",
			Tags:        []string{"frida", "dynamic", "spawn", "stealth", "jni", "okhttp", "hook"},
			Enabled:     true,
			Builtin:     true,
			PromptBody: `Design Frida instrumentation scripts to be deterministic, crash-safe, stealth-aware, and evidence-rich.

### 1. Spawn-First Timing & Anti-Debug Stealth Ordering
- Prefer **spawn-first** mode when targeting initialization code, ` + "`JNI_OnLoad`" + `, ` + "`.init_array`" + ` protectors, or early TLS pinning setup.
- Hook ` + "`android_dlopen_ext`" + ` / ` + "`dlopen`" + ` (or ` + "`Linker`" + ` callbacks) to detect the exact instant the target ` + "`.so`" + ` maps into memory, then attach native hooks immediately on ` + "`onLeave`" + ` before business calls execute.
- When anti-Frida or anti-debug protections are present, neutralize detection vectors (` + "`/proc/self/maps`" + `, ` + "`/proc/self/status`" + ` TracerPid, ` + "`strstr`" + ` checks for ` + "`frida`/`gum-js`/`linjector`" + `, ` + "`ptrace`" + ` self-attach) **before** the protected native library initializes.
- Keep hooks minimal and surgical—avoid global Stalker or hooking high-frequency libc functions unconditionally, which triggers timing checks and stalls the app.

### 2. Java & Network Layer Hooking Discipline
- Always wrap Java instrumentation in ` + "`Java.perform(() => { ... })`" + `.
- Explicitly disambiguate overloaded methods with ` + "`.overload(...)`" + ` so hooks never fail on ambiguous signatures; search secondary ` + "`DexClassLoader`" + ` instances via ` + "`Java.enumerateClassLoaders`" + ` when a packed class is missing from the default loader.
- For mobile network capture, hook high-signal boundaries: OkHttp (` + "`RealCall`" + `, ` + "`Interceptor`" + `, ` + "`Headers$Builder`" + `, ` + "`CertificatePinner`" + `), Cronet (` + "`UrlRequest$Builder`" + `), ` + "`HttpURLConnection`" + `, and native ` + "`SSL_write`/`SSL_read`" + `.

### 3. Native & JNI Safety Rules
- Always null-check ` + "`Module.findBaseAddress(name)`" + ` and ` + "`Module.findExportByName(mod, sym)`" + ` before calling ` + "`Interceptor.attach`" + `.
- Guard pointer reads (` + "`!ptr.isNull()`" + `), bound byte lengths before ` + "`Memory.readByteArray`" + ` / ` + "`Memory.readCString`" + ` / ` + "`hexdump`" + `, and wrap hook bodies in ` + "`try { ... } catch (e)`" + ` so an unexpected buffer never crashes the target process.
- Capture caller context using ` + "`Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress)`" + ` to link native calls directly to Java/native callers.

### 4. Structured ` + "`send()`" + ` Evidence Logging
- Emit compact structured JSON payloads via ` + "`send({ event, module, fn, offset, tid, args, ret, backtrace, ts })`" + ` rather than free-form ` + "`console.log`" + ` dumps.
- Truncate large binary buffers to hex previews (e.g., first 128 bytes + total length) and mask live session tokens/secrets before persisting evidence.`,
		},
		{
			ID:          "android-api-protocol",
			Name:        "Mobile API & Protocol Surface Mapper",
			Category:    SkillCategoryProtocol,
			Role:        SkillRoleAgent,
			Description: "Systematic mobile API & protocol reverse engineering: transport classification (HTTP/HTTP2/Protobuf/custom), signing/nonce/timestamp isolation, and anonymous vs authenticated differential profiling.",
			Tags:        []string{"protocol", "api", "http2", "protobuf", "signing", "differential"},
			Enabled:     true,
			Builtin:     true,
			PromptBody: `Map mobile client-server APIs systematically so every header, parameter, encoding layer, and trust check is backed by reproducible differential tests.

### 1. Transport & Envelope Classification
- Identify the wire stack first: HTTP/1.1, HTTP/2 (` + "`h2`" + `), QUIC/HTTP3 (Cronet), WebSocket, gRPC/Protobuf, MessagePack, or custom length-prefixed binary framing.
- Separate outer transport encoding (` + "`gzip`" + `, ` + "`br`" + `, ` + "`zstd`" + `, chunked transfer) from application-layer payload wrapping (Base64/hex envelopes, AES/SM4 ciphertext blobs, Protobuf wire messages).

### 2. Request Parameter & Header Taxonomy
Classify every observed header, query parameter, cookie, and body field into one of five buckets:
1. **Static / Client Metadata**: ` + "`app_version`" + `, ` + "`os_version`" + `, ` + "`channel`" + `, ` + "`device_model`" + `, ` + "`locale`" + `.
2. **Identity & Session State**: ` + "`Authorization`" + `, ` + "`Cookie`" + `, ` + "`uid`" + `, ` + "`device_id`" + `, ` + "`install_id`" + `.
3. **Freshness & Anti-Replay**: ` + "`timestamp`" + ` (seconds vs ms), ` + "`nonce`" + `, ` + "`request_id`" + `, ` + "`seq`" + `.
4. **Integrity & Signature**: ` + "`sign`" + `, ` + "`x-sig`" + `, ` + "`x-bogus`" + `, ` + "`x-gorgon`" + `, body SHA-256/MD5 digest.
5. **Telemetry / Risk Signals**: encrypted environment blobs, sensor/fingerprint payloads, attestation tokens.

### 3. Single-Variable Differential & Baseline Profiling
- Capture both **anonymous baseline** (fresh cold start, no user login) and **authenticated baseline** requests to distinguish public bootstrap endpoints from identity-gated APIs.
- Perform controlled **single-parameter mutation experiments** (keep all other fields constant while mutating 1 query param, 1 header, 1 body byte, or shifting timestamp by +/- 600s) to prove:
  - Which exact fields are covered by the signature input.
  - Whether timestamp drift or nonce reuse is enforced server-side.
  - Which headers are ignored vs strictly validated.

### 4. Schema & Canonicalization Recovery
- For Protobuf payloads, decode wire tags (` + "`field_number`" + `, ` + "`wire_type`" + `) and correlate them against decompiled Java/Kotlin message classes or ` + "`.proto`" + ` descriptors.
- Document exact canonicalization rules: URL-encoding case (` + "`%2F`" + ` vs ` + "`%2f`" + `), lexicographical key sorting, empty-value handling, UTF-8 normalization, and secret/salt concatenation order.`,
		},
		{
			ID:          "android-emulation-restore",
			Name:        "Offline Emulation & Auto-Stub Restoration",
			Category:    SkillCategoryEmulation,
			Role:        SkillRoleAgent,
			Description: "Unidbg / Qiling / angr offline native emulation workflow: diagnosing missing JNI/IOResolver/SystemProperty stubs, capturing Frida runtime snapshots, and proving byte-for-byte parity.",
			Tags:        []string{"emulation", "unidbg", "qiling", "angr", "auto-stub", "jni"},
			Enabled:     true,
			Builtin:     true,
			PromptBody: `Restore native signing, decryption, or protocol routines into a deterministic offline emulator (Unidbg, Qiling, or targeted angr) with verifiable parity against a live device.

### 1. Minimal Harness Bootstrapping
- Match the exact binary ABI (` + "`arm64-v8a`" + ` vs ` + "`armeabi-v7a`" + `) and load required dependent ` + "`.so`" + ` libraries in dependency order (` + "`DT_NEEDED`" + `).
- Configure package identity and APK signature metadata accurately (` + "`AndroidEmulatorBuilder`" + ` / ` + "`DalvikModule`" + ` in Unidbg; rootfs layout in Qiling) before invoking ` + "`JNI_OnLoad`" + ` or target exports.

### 2. Systematic Missing-Stub Triage (Auto-Stub Discipline)
Work through runtime faults methodically rather than guessing:
- **Unidbg JNI Callbacks**: implement missing ` + "`AbstractJni`" + ` methods (` + "`resolveClass`" + `, ` + "`callObjectMethodV`" + `, ` + "`callStaticObjectMethodV`" + `, ` + "`getObjectField`" + `, ` + "`getStaticObjectField`" + `, ` + "`getIntField`" + `, ` + "`newObjectV`" + `) with realistic, deterministic return values matching the target class signature.
- **Virtual Filesystem (` + "`IOResolver<AndroidFileIO>`" + `)**: supply clean virtual files for ` + "`/proc/self/cmdline`" + `, ` + "`/proc/self/maps`" + `, ` + "`/proc/self/status`" + ` (` + "`TracerPid:\t0`" + `), ` + "`/proc/cpuinfo`" + `, ` + "`/system/build.prop`" + `, and the APK path when native checks open them.
- **System Properties (` + "`SystemPropertyHook`" + `)**: provide consistent ` + "`ro.build.*`" + `, ` + "`ro.product.*`" + `, ` + "`ro.serialno`" + `, and ` + "`persist.*`" + ` values.
- **Qiling / Unicorn Faults**: diagnose ` + "`UC_ERR_READ_UNMAPPED`" + ` / ` + "`UC_ERR_WRITE_PROT`" + ` / ` + "`UC_ERR_FETCH_UNMAPPED`" + ` via register dump + instruction address, then map missing regions or hook unsupported syscalls cleanly.

### 3. Frida Runtime Environment Snapshots
- When a native routine queries opaque Java objects, device fingerprints, or dynamic keys, capture an exact **runtime snapshot** from the live device using Frida (function inputs, ` + "`JNIEnv`" + ` return objects, fixed timestamp/RNG outputs, file reads) and feed those exact values into the offline harness.

### 4. Byte-for-Byte Parity & Targeted Symbolic Execution
- Pin all non-deterministic inputs (` + "`gettimeofday`" + `, ` + "`clock_gettime`" + `, ` + "`/dev/urandom`" + `, ` + "`arc4random`" + `, nonce/timestamp) in both Frida and the emulator.
- Do not declare emulation restored until offline output matches live device output **byte-for-byte** across at least two distinct input vectors.
- Reserve ` + "`angr`" + ` (` + "`auto_load_libs=False`" + `) for compact, localized problems such as solving opaque predicates, branch constraints, or short key-derivation blocks.`,
		},
		{
			ID:          "crypto-dfa-analysis",
			Name:        "Cryptographic Primitive & White-Box DFA Analysis",
			Category:    SkillCategoryStatic,
			Role:        SkillRoleAgent,
			Description: "Cryptographic reverse engineering: S-box/IV/magic constant identification, custom Base64/SM4/AES/HMAC pipeline reconstruction, white-box table recognition, and Round-9 DFA principles.",
			Tags:        []string{"crypto", "whitebox", "dfa", "aes", "sm4", "hmac", "sbox"},
			Enabled:     true,
			Builtin:     true,
			PromptBody: `Analyze cryptographic routines in mobile and native binaries with mathematical precision and verifiable test vectors.

### 1. Constant, Table & Primitive Fingerprinting
- Scan binary data sections and initialized arrays for canonical or lightly mutated constants:
  - **AES**: forward S-box (` + "`63 7c 77 7b f2 6b 6f c5`" + `), inverse S-box (` + "`52 09 6a d5`" + `), ` + "`Rcon`" + ` (` + "`01 02 04 08 10 20 40 80 1b 36`" + `), Te0–Te3 T-tables.
  - **SM4**: S-box (` + "`d6 90 e9 fe cc e1 3d b7`" + `), system parameters ` + "`FK`" + ` (` + "`a3b1bac6 56aa3350 677d9197 b27022dc`" + `) and ` + "`CK`" + `.
  - **Hashes & MACs**: MD5 (` + "`67452301 efcdab89`" + `), SHA-1, SHA-256 (` + "`6a09e667 bb67ae85`" + `), SM3 (` + "`7380166f 4914b2b9`" + `), HMAC ` + "`0x36`" + `/` + "`0x5c`" + ` ipad/opad XOR loops.
  - **Stream / Encodings**: ChaCha20/Salsa20 (` + "`expand 32-byte k`" + `), RC4 256-byte identity KSA initialization, custom Base64 64-char alphabets, and non-standard XOR/bit-rotation whitening layers.

### 2. End-to-End Pipeline Reconstruction
- Trace data transformations completely from plaintext to wire representation:
  ` + "`canonicalization -> compression -> padding (PKCS#7 / Zero / ISO) -> cipher & mode (ECB / CBC / CTR / GCM) -> MAC / HMAC -> custom Base64 / hex encoding`" + `.
- Verify key & IV provenance: hardcoded literal, obfuscated stack construction, XOR/split-array reassembly, APK cert digest derivation, HKDF/PBKDF2, or server-provisioned session key.
- Check for subtle non-standard twists: swapped endianness, custom IV derivation, modified S-box permutation, truncated digest length, or post-cipher byte shuffling.

### 3. White-Box Cryptography & Round-9 DFA Principles
- Distinguish **white-box AES/SM4** (large lookup tables encoding key + SubBytes + MixColumns + external encodings, e.g., ` + "`T-boxes`" + `, ` + "`Ty-boxes`" + `, ` + "`XOR`" + ` tables, typically 100 KB–several MB of static tables) from standard table-driven AES.
- When evaluating **Differential Fault Analysis (DFA)** applicability in an offline emulator (Unidbg/Qiling):
  - Identify the state buffer memory address written between **Round 8 and Round 9 MixColumns** (for AES-128) or the final 4 rounds (for SM4).
  - Verify preconditions: deterministic plaintext execution, ability to inject single-byte faults into the intermediate state without external output encodings (or characterize external encodings first), and collection of faulted vs clean ciphertext pairs.
  - Always verify any recovered round key by inverting the key schedule back to the master key and validating standard decryption against an independent captured ciphertext.

### 4. Verification & Responsible Masking
- Validate every reconstructed algorithm against at least two captured real input/output test vectors.
- Mask live production key material in all persisted notes and reports.`,
		},
		{
			ID:          "hardening-defense-audit",
			Name:        "Packer, Obfuscation & OWASP MASVS Hardening Audit",
			Category:    SkillCategoryStrategy,
			Role:        SkillRoleAgent,
			Description: "Protection depth audit: commercial packer/OLLVM/VMP/inline SVC/TLS pinning evaluation separating A-layer static metrics from effective security lower bound and OWASP MASVS five-layer P0/P1/P2 hardening.",
			Tags:        []string{"hardening", "defense", "ollvm", "vmp", "svc", "masvs", "audit"},
			Enabled:     true,
			Builtin:     true,
			PromptBody: `Assess mobile application hardening objectively by separating visible obfuscation complexity from actual defense-in-depth effectiveness.

### 1. Protection Surface Inventory
Audit and document concrete evidence across every client protection layer:
- **Code & Packing**: commercial DEX packer/shell, dynamic native decryption, stripped ELF sections, OLLVM passes (FLA control-flow flattening, BCF bogus control flow, SUB instruction substitution, string encryption), and custom VMP bytecode interpreters.
- **Runtime Integrity & Anti-Tamper**: inline ` + "`SVC`" + ` direct syscalls (bypassing libc hooks), ` + "`ptrace`" + ` / ` + "`TracerPid`" + ` checks, ` + "`/proc/self/maps`" + ` & port scans for Frida/Xposed/Magisk, root/bootloader/emulator checks, and APK signature/CRC self-verification.
- **Transport & Channel Security**: TLS certificate or SPKI pinning (Java TrustManager, OkHttp CertificatePinner, BoringSSL/Cronet native pinning), mTLS, and cleartext traffic policy (` + "`network_security_config.xml`" + `).

### 2. A-Layer Static Complexity vs Effective Security Lower Bound
- **A-Layer (Objective Static Metrics)**: report measurable facts—native binary size, stripped symbol ratio, OLLVM/VMP coverage of critical functions vs peripheral code, inline ` + "`SVC`" + ` count, and pinning scope.
- **B-Layer (Effective Security Lower Bound)**: evaluate how strong the **weakest bypassable link** actually is. Heavy VMP around a client signing function provides low real-world assurance if:
  - The unpacked DEX or decrypted key is trivially observable in memory after ` + "`JNI_OnLoad`" + `;
  - The native ` + "`.so`" + ` can be invoked directly as an oracle in Unidbg/Qiling without server device attestation; or
  - The server accepts replayed requests, ignores signature tampering, or enforces authorization only on the client.
- Never equate high obfuscation bloat with high architectural security.

### 3. OWASP MASVS Five-Layer Hardening Matrix (P0 / P1 / P2)
Deliver prioritized, engineering-actionable remediation across five defense layers:
1. **Layer 1 — Binary & Code Resilience (MASVS-RESILIENCE)**: target obfuscation and integrity checks onto genuine high-value native paths; avoid security-by-obscurity for secrets.
2. **Layer 2 — Runtime & Device Attestation (MASVS-RESILIENCE / STORAGE)**: pair tamper detection with hardware-backed Keystore/Play Integrity/App Attest signals verified server-side.
3. **Layer 3 — Transport & Channel Binding (MASVS-NETWORK)**: enforce TLS 1.3, SPKI pinning with rotation backup pins, and disable cleartext/user-CA trust in release builds.
4. **Layer 4 — Cryptographic & Protocol Hygiene (MASVS-CRYPTO)**: remove hardcoded symmetric secrets from clients; use authenticated encryption (AEAD), ephemeral per-session keys, monotonic nonces, and tight timestamp windows.
5. **Layer 5 — Server-Side Risk & Authorization (MASVS-AUTH)**: enforce entitlements, rate limits, replay windows, and behavioral risk scoring strictly on the backend so client compromise cannot bypass business authorization.

Tag each recommendation **P0** (immediate/critical trust-boundary fix), **P1** (near-term hardening), or **P2** (defense-in-depth architectural upgrade).`,
		},
	}

	out := make([]RESkill, len(skills))
	for i, s := range skills {
		out[i] = s.Clone()
	}
	return out
}

// SkillStore manages thread-safe access and atomic per-skill JSON persistence
// under <capDir>/ai-skills/ (0700 dir, 0600 files).
type SkillStore struct {
	mu           sync.RWMutex
	dir          string
	builtins     map[string]RESkill
	builtinOrder map[string]int
	custom       map[string]RESkill
}

// NewSkillStore initializes the skill registry and loads any persisted custom
// skills or built-in overrides from <capDir>/ai-skills/.
func NewSkillStore(capDir string) (*SkillStore, error) {
	base := strings.TrimSpace(capDir)
	if base == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			base = filepath.Join(home, ".cap")
		} else {
			base = filepath.Join(os.TempDir(), "cap")
		}
	}
	dir := filepath.Join(base, skillsDirName)

	builtinList := BuiltinRESkills()
	builtins := make(map[string]RESkill, len(builtinList))
	builtinOrder := make(map[string]int, len(builtinList))
	for i, b := range builtinList {
		builtins[b.ID] = b.Clone()
		builtinOrder[b.ID] = i
	}

	store := &SkillStore{
		dir:          dir,
		builtins:     builtins,
		builtinOrder: builtinOrder,
		custom:       make(map[string]RESkill),
	}
	if err := store.load(); err != nil {
		return nil, err
	}
	return store, nil
}

// Dir returns the directory storing persisted skill JSON files.
func (s *SkillStore) Dir() string {
	return s.dir
}

func (s *SkillStore) load() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read skills directory: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(strings.ToLower(name), ".json") {
			continue
		}
		fullPath := filepath.Join(s.dir, name)
		info, statErr := entry.Info()
		if statErr != nil || info.Size() > maxSkillImportFileBytes+64*1024 {
			continue
		}
		data, readErr := os.ReadFile(fullPath)
		if readErr != nil || len(strings.TrimSpace(string(data))) == 0 {
			continue
		}
		var sk RESkill
		if err := json.Unmarshal(data, &sk); err != nil {
			continue
		}
		if strings.TrimSpace(sk.ID) == "" {
			sk.ID = strings.TrimSuffix(name, filepath.Ext(name))
		}
		normID, idErr := ValidateSkillID(sk.ID)
		if idErr != nil {
			continue
		}
		sk.ID = normID
		sk = sanitizeSkillFields(sk)
		if strings.TrimSpace(sk.PromptBody) == "" || len(sk.PromptBody) > maxSkillPromptBytes {
			continue
		}
		if _, isBuiltin := s.builtins[sk.ID]; isBuiltin {
			sk.Builtin = true
			sk.Customized = true
		} else {
			sk.Builtin = false
			sk.Customized = false
		}
		s.custom[sk.ID] = sk.Clone()
	}
	return nil
}

// List returns all built-in skills (with any saved overrides applied) merged
// with user-created and imported skills in a deterministic order.
func (s *SkillStore) List() []RESkill {
	s.mu.RLock()
	defer s.mu.RUnlock()

	merged := make([]RESkill, 0, len(s.builtins)+len(s.custom))
	for id, b := range s.builtins {
		if override, ok := s.custom[id]; ok {
			merged = append(merged, override.Clone())
		} else {
			merged = append(merged, b.Clone())
		}
	}
	for id, c := range s.custom {
		if _, isBuiltin := s.builtins[id]; isBuiltin {
			continue
		}
		merged = append(merged, c.Clone())
	}

	sort.Slice(merged, func(i, j int) bool {
		ci, okI := skillCategoryOrder[merged[i].Category]
		if !okI {
			ci = 99
		}
		cj, okJ := skillCategoryOrder[merged[j].Category]
		if !okJ {
			cj = 99
		}
		if ci != cj {
			return ci < cj
		}
		if merged[i].Builtin != merged[j].Builtin {
			return merged[i].Builtin
		}
		if merged[i].Builtin && merged[j].Builtin {
			oi, hasI := s.builtinOrder[merged[i].ID]
			oj, hasJ := s.builtinOrder[merged[j].ID]
			if hasI && hasJ && oi != oj {
				return oi < oj
			}
		}
		return merged[i].ID < merged[j].ID
	})

	return merged
}

// Get retrieves a skill by ID (case-insensitive) and returns a deep copy.
func (s *SkillStore) Get(id string) (RESkill, bool) {
	key := strings.ToLower(strings.TrimSpace(id))
	if key == "" {
		return RESkill{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	if c, ok := s.custom[key]; ok {
		return c.Clone(), true
	}
	if b, ok := s.builtins[key]; ok {
		return b.Clone(), true
	}
	return RESkill{}, false
}

// ResolveEnabled resolves enabled skills matching the requested role (if
// non-empty). When ids is provided, each entry is matched by ID or
// case-insensitive Name, preserving caller order and deduplicating results.
// When ids is empty, all enabled skills matching role are returned cleanly.
func (s *SkillStore) ResolveEnabled(ids []string, role string) []RESkill {
	normRole := normalizeRequestedRole(role)
	all := s.List()

	if len(ids) == 0 {
		out := make([]RESkill, 0, len(all))
		for _, sk := range all {
			if sk.Enabled && skillMatchesRole(sk.Role, normRole) {
				out = append(out, sk)
			}
		}
		return out
	}

	byID := make(map[string]RESkill, len(all))
	byName := make(map[string]RESkill, len(all))
	for _, sk := range all {
		byID[strings.ToLower(sk.ID)] = sk
		nameKey := strings.ToLower(strings.TrimSpace(sk.Name))
		if nameKey != "" {
			if _, exists := byName[nameKey]; !exists {
				byName[nameKey] = sk
			}
		}
	}

	seen := make(map[string]struct{}, len(ids))
	resolved := make([]RESkill, 0, len(ids))
	for _, raw := range ids {
		q := strings.ToLower(strings.TrimSpace(raw))
		if q == "" {
			continue
		}
		sk, ok := byID[q]
		if !ok {
			sk, ok = byName[q]
		}
		if !ok || !sk.Enabled || !skillMatchesRole(sk.Role, normRole) {
			continue
		}
		if _, dup := seen[sk.ID]; dup {
			continue
		}
		seen[sk.ID] = struct{}{}
		resolved = append(resolved, sk)
	}
	return resolved
}

// Upsert validates, sanitizes, and atomically persists a custom skill or
// built-in skill customization to <capDir>/ai-skills/<id>.json (0600).
func (s *SkillStore) Upsert(input RESkill) (RESkill, error) {
	sk := input.Clone()
	rawID := strings.TrimSpace(sk.ID)
	if rawID == "" {
		derived := slugifySkillID(sk.Name)
		if derived == "" {
			return RESkill{}, errors.New("skill id is required")
		}
		rawID = derived
	}
	validID, err := ValidateSkillID(rawID)
	if err != nil {
		return RESkill{}, err
	}
	sk.ID = validID

	sk.PromptBody = strings.TrimSpace(sk.PromptBody)
	if sk.PromptBody == "" {
		return RESkill{}, errors.New("skill prompt_body is required")
	}
	if len(sk.PromptBody) > maxSkillPromptBytes {
		return RESkill{}, fmt.Errorf("skill prompt_body exceeds %d bytes limit (%d bytes)", maxSkillPromptBytes, len(sk.PromptBody))
	}

	sk = sanitizeSkillFields(sk)
	sk.UpdatedAt = time.Now().UTC().Format(time.RFC3339)

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, isBuiltin := s.builtins[sk.ID]; isBuiltin {
		sk.Builtin = true
		sk.Customized = true
	} else {
		sk.Builtin = false
		sk.Customized = false
	}

	targetPath, err := s.skillFilePath(sk.ID)
	if err != nil {
		return RESkill{}, err
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return RESkill{}, fmt.Errorf("create skills directory: %w", err)
	}
	data, err := json.MarshalIndent(sk, "", "  ")
	if err != nil {
		return RESkill{}, fmt.Errorf("marshal skill %q: %w", sk.ID, err)
	}
	data = append(data, '\n')
	if err := fsutil.WriteFileAtomic(targetPath, data, 0o600); err != nil {
		return RESkill{}, fmt.Errorf("persist skill %q: %w", sk.ID, err)
	}

	s.custom[sk.ID] = sk.Clone()
	return sk.Clone(), nil
}

// Delete removes a persisted custom skill file. If id refers to a built-in
// skill, any custom override is deleted and the built-in default is restored.
func (s *SkillStore) Delete(id string) error {
	validID, err := ValidateSkillID(id)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	_, isBuiltin := s.builtins[validID]
	_, hasCustom := s.custom[validID]
	if !isBuiltin && !hasCustom {
		return fmt.Errorf("skill %q not found", validID)
	}

	targetPath, err := s.skillFilePath(validID)
	if err != nil {
		return err
	}
	if err := os.Remove(targetPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove skill %q: %w", validID, err)
	}
	delete(s.custom, validID)
	return nil
}

func (s *SkillStore) skillFilePath(validID string) (string, error) {
	if _, err := ValidateSkillID(validID); err != nil {
		return "", err
	}
	cleanDir := filepath.Clean(s.dir)
	target := filepath.Join(cleanDir, validID+".json")
	if filepath.Dir(target) != cleanDir || filepath.Base(target) != validID+".json" {
		return "", fmt.Errorf("unsafe skill path for id %q", validID)
	}
	return target, nil
}

// ImportFromMarkdownFile reads a local .md / SKILL.md file (<= 512 KiB),
// parses optional YAML frontmatter, infers category/role/output_format when
// unspecified, and persists the imported skill via Upsert.
func (s *SkillStore) ImportFromMarkdownFile(path, category, role string) (RESkill, error) {
	rawPath := strings.TrimSpace(path)
	if rawPath == "" {
		return RESkill{}, errors.New("skill markdown path is required")
	}
	expanded, err := expandUserPath(rawPath)
	if err != nil {
		return RESkill{}, err
	}
	absPath, err := filepath.Abs(expanded)
	if err != nil {
		return RESkill{}, fmt.Errorf("resolve skill path: %w", err)
	}
	if !strings.EqualFold(filepath.Ext(absPath), ".md") {
		return RESkill{}, fmt.Errorf("skill file must have .md extension: %q", absPath)
	}

	info, err := os.Stat(absPath)
	if err != nil {
		return RESkill{}, fmt.Errorf("stat skill file: %w", err)
	}
	if info.IsDir() {
		return RESkill{}, fmt.Errorf("skill path is a directory: %q", absPath)
	}
	if info.Size() > maxSkillImportFileBytes {
		return RESkill{}, fmt.Errorf("skill file exceeds %d bytes limit (%d bytes)", maxSkillImportFileBytes, info.Size())
	}

	f, err := os.Open(absPath)
	if err != nil {
		return RESkill{}, fmt.Errorf("open skill file: %w", err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxSkillImportFileBytes+1))
	if err != nil {
		return RESkill{}, fmt.Errorf("read skill file: %w", err)
	}
	if len(data) > maxSkillImportFileBytes {
		return RESkill{}, fmt.Errorf("skill file exceeds %d bytes limit", maxSkillImportFileBytes)
	}

	fallbackID := deriveFallbackIDFromPath(absPath)
	name, description, body := ParseSkillMarkdown(string(data), fallbackID)
	if strings.TrimSpace(body) == "" {
		return RESkill{}, fmt.Errorf("skill file %q has empty prompt body", absPath)
	}

	id := slugifySkillID(fallbackID)
	if id == "" {
		id = slugifySkillID(name)
	}
	if id == "" {
		return RESkill{}, fmt.Errorf("could not derive valid skill id from %q", absPath)
	}

	inferredCat, inferredRole, inferredFmt := inferSkillMetadata(id, name, description, body, category, role)
	tags := []string{"imported"}
	if inferredFmt == WriteupFormatHTMLArxiv {
		tags = append(tags, "arxiv", "html")
	} else if inferredCat == SkillCategoryWriteup {
		tags = append(tags, "writeup")
	}

	skill := RESkill{
		ID:           id,
		Name:         name,
		Category:     inferredCat,
		Role:         inferredRole,
		OutputFormat: inferredFmt,
		Description:  description,
		Tags:         tags,
		PromptBody:   body,
		Enabled:      true,
		SourcePath:   absPath,
	}
	return s.Upsert(skill)
}

// DiscoverLocalSkills scans standard local agent skill directories under
// homeDir (~/.claude/skills, ~/.gemini/skills, ~/.codex/skills,
// ~/.agents/skills) in read-only mode (bounded to 500 candidates) and flags
// skills already imported into the store.
func (s *SkillStore) DiscoverLocalSkills(homeDir string) []LocalSkillCandidate {
	home := strings.TrimSpace(homeDir)
	if home == "" {
		var err error
		home, err = os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			return []LocalSkillCandidate{}
		}
	}
	absHome, err := filepath.Abs(home)
	if err == nil {
		home = absHome
	}

	importedIDs := make(map[string]struct{})
	importedPaths := make(map[string]struct{})
	s.mu.RLock()
	for id, sk := range s.custom {
		importedIDs[strings.ToLower(id)] = struct{}{}
		if sp := strings.TrimSpace(sk.SourcePath); sp != "" {
			if absSP, err := filepath.Abs(sp); err == nil {
				importedPaths[filepath.Clean(absSP)] = struct{}{}
			} else {
				importedPaths[filepath.Clean(sp)] = struct{}{}
			}
		}
	}
	s.mu.RUnlock()

	candidates := make([]LocalSkillCandidate, 0)
	seenPaths := make(map[string]struct{})

	for _, root := range localSkillSearchRoots {
		if len(candidates) >= maxDiscoverLocalSkills {
			break
		}
		rootDir := filepath.Join(home, root.rel)
		entries, readErr := os.ReadDir(rootDir)
		if readErr != nil {
			continue
		}
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Name() < entries[j].Name()
		})

		for _, entry := range entries {
			if len(candidates) >= maxDiscoverLocalSkills {
				break
			}
			entryName := entry.Name()
			if strings.HasPrefix(entryName, ".") {
				continue
			}
			subDir := filepath.Join(rootDir, entryName)
			// Follow symlinks via os.Stat to support symlinked skill folders safely.
			subInfo, statErr := os.Stat(subDir)
			if statErr != nil || !subInfo.IsDir() {
				continue
			}

			skillPath, ok := findSkillMarkdownInDir(subDir)
			if !ok {
				continue
			}
			absSkillPath, absErr := filepath.Abs(skillPath)
			if absErr != nil {
				absSkillPath = filepath.Clean(skillPath)
			}
			cleanPath := filepath.Clean(absSkillPath)
			if _, dup := seenPaths[cleanPath]; dup {
				continue
			}
			seenPaths[cleanPath] = struct{}{}

			fileInfo, fiErr := os.Stat(cleanPath)
			if fiErr != nil || fileInfo.IsDir() || fileInfo.Size() > maxSkillImportFileBytes {
				continue
			}
			f, openErr := os.Open(cleanPath)
			if openErr != nil {
				continue
			}
			rawBytes, readFileErr := io.ReadAll(io.LimitReader(f, maxSkillImportFileBytes+1))
			_ = f.Close()
			if readFileErr != nil || len(rawBytes) > maxSkillImportFileBytes {
				continue
			}

			name, desc, body := ParseSkillMarkdown(string(rawBytes), entryName)
			if strings.TrimSpace(body) == "" {
				continue
			}
			candID := slugifySkillID(entryName)
			if candID == "" {
				candID = slugifySkillID(name)
			}
			if candID == "" {
				continue
			}

			_, idMatch := importedIDs[strings.ToLower(candID)]
			_, pathMatch := importedPaths[cleanPath]
			candidates = append(candidates, LocalSkillCandidate{
				ID:              candID,
				Name:            name,
				Description:     desc,
				SourceDir:       root.display,
				Path:            cleanPath,
				AlreadyImported: idMatch || pathMatch,
			})
		}
	}

	return candidates
}

// ParseSkillMarkdown parses a SKILL.md document with optional YAML frontmatter
// (`---` ... `---`) using zero external dependencies. It extracts `name`,
// `description`, and the remaining Markdown prompt body.
func ParseSkillMarkdown(raw string, fallbackID string) (name, description, body string) {
	text := strings.TrimPrefix(raw, "\uFEFF")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")

	lines := strings.Split(text, "\n")
	bodyText := text

	if len(lines) >= 2 && strings.TrimSpace(lines[0]) == "---" {
		endIdx := -1
		for i := 1; i < len(lines); i++ {
			trimmed := strings.TrimSpace(lines[i])
			if trimmed == "---" || trimmed == "..." {
				endIdx = i
				break
			}
		}
		if endIdx > 0 {
			fmName, fmDesc := parseSimpleYAMLFrontmatter(lines[1:endIdx])
			name = fmName
			description = fmDesc
			bodyText = strings.Join(lines[endIdx+1:], "\n")
		}
	}

	body = strings.TrimSpace(bodyText)

	if name == "" {
		name = extractFirstMarkdownHeading(body)
	}
	if name == "" {
		name = humanizeFallbackID(fallbackID)
	}
	if name == "" {
		name = "Custom RE Skill"
	}

	if description == "" {
		description = extractFirstMarkdownSummary(body)
	}

	return strings.TrimSpace(name), strings.TrimSpace(description), body
}

// FormatSkillsForAgentPrompt builds a concise, token-bounded skill guidance
// block ready to be injected into an AI Agent system prompt.
func FormatSkillsForAgentPrompt(skills []RESkill) string {
	active := make([]RESkill, 0, len(skills))
	for _, sk := range skills {
		if !sk.Enabled || strings.TrimSpace(sk.PromptBody) == "" {
			continue
		}
		active = append(active, sk)
	}
	if len(active) == 0 {
		return ""
	}

	var b strings.Builder
	b.WriteString("## Active Reverse-Engineering Skills\n")
	b.WriteString("Apply the workflows, safety boundaries, and verification standards below during this investigation.\n")

	totalRunes := utf8.RuneCountInString(b.String())
	perSkillBudget := maxAgentPromptPerSkill
	if len(active) == 1 {
		perSkillBudget = maxAgentPromptTotalRunes - totalRunes - 256
	} else {
		fairShare := (maxAgentPromptTotalRunes - totalRunes) / len(active)
		if fairShare > 1200 && fairShare < perSkillBudget {
			perSkillBudget = fairShare
		}
	}

	included := 0
	for i, sk := range active {
		remaining := maxAgentPromptTotalRunes - totalRunes
		if remaining < 300 {
			fmt.Fprintf(&b, "\n...[%d additional skill(s) omitted due to prompt budget]\n", len(active)-i)
			break
		}

		var entry strings.Builder
		fmt.Fprintf(&entry, "\n### %s (`%s` | %s)\n", strings.TrimSpace(sk.Name), sk.ID, sk.Category)
		if desc := strings.TrimSpace(sk.Description); desc != "" {
			fmt.Fprintf(&entry, "Summary: %s\n\n", truncateRunes(desc, 260))
		}

		headerRunes := utf8.RuneCountInString(entry.String())
		bodyBudget := min(perSkillBudget, remaining-headerRunes-64)
		if bodyBudget < 120 {
			fmt.Fprintf(&b, "\n...[%d additional skill(s) omitted due to prompt budget]\n", len(active)-i)
			break
		}

		body := strings.TrimSpace(sk.PromptBody)
		if utf8.RuneCountInString(body) > bodyBudget {
			body = truncateRunes(body, bodyBudget) + "\n...[truncated to fit prompt budget]"
		}
		entry.WriteString(body)
		entry.WriteByte('\n')

		block := entry.String()
		b.WriteString(block)
		totalRunes += utf8.RuneCountInString(block)
		included++
	}

	if included == 0 {
		return ""
	}
	return strings.TrimSpace(b.String())
}

// ValidateSkillID checks that id is a safe, path-traversal-proof lowercase
// slug matching ^[a-z0-9][a-z0-9_-]{0,79}$ and returns the normalized ID.
func ValidateSkillID(id string) (string, error) {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return "", errors.New("skill id is required")
	}
	if strings.Contains(trimmed, "..") || strings.ContainsAny(trimmed, `/\:`+"\x00") {
		return "", fmt.Errorf("invalid skill id %q: path separators and traversal sequences are forbidden", id)
	}
	norm := strings.ToLower(trimmed)
	if len(norm) > maxSkillIDLength {
		return "", fmt.Errorf("invalid skill id %q: exceeds %d characters", id, maxSkillIDLength)
	}
	for i := 0; i < len(norm); i++ {
		ch := norm[i]
		isLower := ch >= 'a' && ch <= 'z'
		isDigit := ch >= '0' && ch <= '9'
		if i == 0 && !isLower && !isDigit {
			return "", fmt.Errorf("invalid skill id %q: must start with an ASCII letter or digit", id)
		}
		if !isLower && !isDigit && ch != '-' && ch != '_' {
			return "", fmt.Errorf("invalid skill id %q: only lowercase letters, digits, '-' and '_' are allowed", id)
		}
	}
	return norm, nil
}

func slugifySkillID(raw string) string {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	prevDash := false
	for _, r := range trimmed {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevDash = false
		case r == '_' || r == '-':
			if b.Len() > 0 && !prevDash {
				b.WriteRune(r)
				prevDash = r == '-'
			}
		default:
			if b.Len() > 0 && !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
		}
		if b.Len() >= maxSkillIDLength {
			break
		}
	}
	out := strings.Trim(b.String(), "-_")
	if len(out) > maxSkillIDLength {
		out = strings.TrimRight(out[:maxSkillIDLength], "-_")
	}
	if _, err := ValidateSkillID(out); err != nil {
		return ""
	}
	return out
}

func sanitizeSkillFields(sk RESkill) RESkill {
	sk.Name = strings.TrimSpace(sk.Name)
	if sk.Name == "" {
		sk.Name = humanizeFallbackID(sk.ID)
	}
	sk.Description = strings.TrimSpace(sk.Description)
	sk.SourcePath = strings.TrimSpace(sk.SourcePath)

	cat := normalizeSkillCategory(sk.Category)
	role := normalizeSkillRole(sk.Role)
	outFmt := normalizeWriteupFormat(sk.OutputFormat)

	if cat == "" {
		if role == SkillRoleWriteup || outFmt != "" {
			cat = SkillCategoryWriteup
		} else {
			cat = SkillCategoryStrategy
		}
	}
	if role == "" {
		if cat == SkillCategoryWriteup || outFmt != "" {
			role = SkillRoleWriteup
		} else {
			role = SkillRoleAgent
		}
	}
	if role == SkillRoleWriteup || role == SkillRoleBoth || cat == SkillCategoryWriteup {
		if outFmt == "" {
			outFmt = WriteupFormatMarkdown
		}
	} else {
		// Keep explicit format only if valid; pure agent skills omit output_format.
		if outFmt != WriteupFormatMarkdown && outFmt != WriteupFormatHTMLArxiv {
			outFmt = ""
		}
	}

	sk.Category = cat
	sk.Role = role
	sk.OutputFormat = outFmt
	sk.Tags = cleanSkillTags(sk.Tags)
	return sk
}

func normalizeSkillCategory(cat string) string {
	switch strings.ToLower(strings.TrimSpace(cat)) {
	case SkillCategoryStrategy:
		return SkillCategoryStrategy
	case SkillCategoryStatic:
		return SkillCategoryStatic
	case SkillCategoryDynamic:
		return SkillCategoryDynamic
	case SkillCategoryEmulation:
		return SkillCategoryEmulation
	case SkillCategoryProtocol:
		return SkillCategoryProtocol
	case SkillCategoryWriteup:
		return SkillCategoryWriteup
	default:
		return ""
	}
}

func normalizeSkillRole(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case SkillRoleAgent:
		return SkillRoleAgent
	case SkillRoleWriteup:
		return SkillRoleWriteup
	case SkillRoleBoth:
		return SkillRoleBoth
	default:
		return ""
	}
}

func normalizeRequestedRole(role string) string {
	return normalizeSkillRole(role)
}

func normalizeWriteupFormat(format string) string {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case WriteupFormatMarkdown, "md":
		return WriteupFormatMarkdown
	case WriteupFormatHTMLArxiv, "arxiv", "html":
		return WriteupFormatHTMLArxiv
	default:
		return ""
	}
}

func skillMatchesRole(skillRole, requestedRole string) bool {
	if requestedRole == "" {
		return true
	}
	if skillRole == SkillRoleBoth {
		return true
	}
	return skillRole == requestedRole
}

func cleanSkillTags(tags []string) []string {
	if len(tags) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(tags))
	cleaned := make([]string, 0, len(tags))
	for _, t := range tags {
		norm := strings.ToLower(strings.TrimSpace(t))
		if norm == "" {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		cleaned = append(cleaned, norm)
	}
	if len(cleaned) == 0 {
		return nil
	}
	return cleaned
}

func inferSkillMetadata(id, name, desc, body, explicitCategory, explicitRole string) (category, role, outputFormat string) {
	category = normalizeSkillCategory(explicitCategory)
	role = normalizeSkillRole(explicitRole)

	idLow := strings.ToLower(id)
	nameLow := strings.ToLower(name)
	metaLow := strings.ToLower(id + " " + name + " " + desc)
	bodyLow := strings.ToLower(body)

	isArxiv := strings.Contains(nameLow, "arxiv") ||
		strings.Contains(idLow, "arxiv") ||
		strings.Contains(bodyLow, "arxiv")
	isWriteup := isArxiv ||
		strings.Contains(nameLow, "writeup") ||
		strings.Contains(idLow, "writeup") ||
		strings.Contains(nameLow, "write-up") ||
		strings.Contains(idLow, "write-up")

	if isArxiv {
		outputFormat = WriteupFormatHTMLArxiv
	} else if isWriteup || category == SkillCategoryWriteup || role == SkillRoleWriteup || role == SkillRoleBoth {
		outputFormat = WriteupFormatMarkdown
	}

	if category == "" {
		switch {
		case isWriteup || role == SkillRoleWriteup:
			category = SkillCategoryWriteup
		case containsAny(metaLow, "frida", "dynamic", "hook", "trace", "instrument"):
			category = SkillCategoryDynamic
		case containsAny(metaLow, "unidbg", "qiling", "angr", "emulat", "unicorn", "stub"):
			category = SkillCategoryEmulation
		case containsAny(metaLow, "protocol", "protobuf", "http2", "grpc", "api", "replay", "sign"):
			category = SkillCategoryProtocol
		case containsAny(metaLow, "radare", "r2", "elf", "mach-o", "ghidra", "ida", "static", "crypto", "dfa", "whitebox", "s-box"):
			category = SkillCategoryStatic
		default:
			category = SkillCategoryStrategy
		}
	}

	if role == "" {
		if category == SkillCategoryWriteup || isWriteup {
			role = SkillRoleWriteup
		} else {
			role = SkillRoleAgent
		}
	}

	if (role == SkillRoleWriteup || role == SkillRoleBoth || category == SkillCategoryWriteup) && outputFormat == "" {
		if isArxiv {
			outputFormat = WriteupFormatHTMLArxiv
		} else {
			outputFormat = WriteupFormatMarkdown
		}
	}
	return category, role, outputFormat
}

func containsAny(haystack string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

func expandUserPath(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return "", fmt.Errorf("resolve home directory for %q: %w", p, err)
		}
		if p == "~" {
			return home, nil
		}
		return filepath.Join(home, p[2:]), nil
	}
	return p, nil
}

func deriveFallbackIDFromPath(absPath string) string {
	base := filepath.Base(absPath)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	if strings.EqualFold(stem, "SKILL") || strings.EqualFold(stem, "README") {
		parent := filepath.Base(filepath.Dir(absPath))
		if parent != "" && parent != "." && parent != string(filepath.Separator) {
			return parent
		}
	}
	return stem
}

func findSkillMarkdownInDir(dir string) (string, bool) {
	for _, candidate := range []string{"SKILL.md", "skill.md"} {
		p := filepath.Join(dir, candidate)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p, true
		}
	}
	return "", false
}

func parseSimpleYAMLFrontmatter(lines []string) (name, description string) {
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		// Only parse top-level (non-indented) keys.
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
			continue
		}
		colonIdx := strings.IndexByte(line, ':')
		if colonIdx <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:colonIdx]))
		if key != "name" && key != "description" {
			continue
		}
		valPart := strings.TrimSpace(line[colonIdx+1:])

		var value string
		if valPart == "|" || valPart == "|-" || valPart == "|+" || valPart == ">" || valPart == ">-" || valPart == ">+" {
			folded := strings.HasPrefix(valPart, ">")
			blockVal, nextIdx := collectYAMLBlockScalar(lines, i+1, folded)
			value = blockVal
			i = nextIdx - 1
		} else if valPart == "" {
			// Indented scalar on following lines.
			blockVal, nextIdx := collectYAMLBlockScalar(lines, i+1, true)
			value = blockVal
			i = nextIdx - 1
		} else {
			value = unquoteYAMLScalar(valPart)
			// Collect plain indented continuation lines when not explicitly quoted.
			if !isQuotedYAMLScalar(valPart) {
				var cont []string
				cont = append(cont, value)
				j := i + 1
				for j < len(lines) {
					nextLine := lines[j]
					if strings.TrimSpace(nextLine) == "" {
						break
					}
					if nextLine[0] != ' ' && nextLine[0] != '\t' {
						break
					}
					cont = append(cont, strings.TrimSpace(nextLine))
					j++
				}
				if len(cont) > 1 {
					value = strings.Join(cont, " ")
					i = j - 1
				}
			}
		}

		switch key {
		case "name":
			name = strings.TrimSpace(value)
		case "description":
			description = strings.TrimSpace(value)
		}
	}
	return name, description
}

func collectYAMLBlockScalar(lines []string, start int, folded bool) (string, int) {
	baseIndent := -1
	var rawLines []string
	i := start
	for i < len(lines) {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			rawLines = append(rawLines, "")
			i++
			continue
		}
		indent := leadingIndentWidth(line)
		if indent == 0 {
			break
		}
		if baseIndent < 0 {
			baseIndent = indent
		}
		if indent < baseIndent {
			break
		}
		rawLines = append(rawLines, stripLeadingIndent(line, baseIndent))
		i++
	}

	// Trim trailing blank lines.
	for len(rawLines) > 0 && strings.TrimSpace(rawLines[len(rawLines)-1]) == "" {
		rawLines = rawLines[:len(rawLines)-1]
	}
	if len(rawLines) == 0 {
		return "", i
	}
	if !folded {
		return strings.TrimSpace(strings.Join(rawLines, "\n")), i
	}

	// YAML folded block semantics: single newlines fold to spaces; blank lines become paragraph breaks.
	var paragraphs []string
	var cur []string
	for _, rl := range rawLines {
		if strings.TrimSpace(rl) == "" {
			if len(cur) > 0 {
				paragraphs = append(paragraphs, strings.Join(cur, " "))
				cur = nil
			}
			continue
		}
		cur = append(cur, strings.TrimSpace(rl))
	}
	if len(cur) > 0 {
		paragraphs = append(paragraphs, strings.Join(cur, " "))
	}
	return strings.TrimSpace(strings.Join(paragraphs, "\n\n")), i
}

func leadingIndentWidth(line string) int {
	n := 0
	for _, r := range line {
		if r == ' ' {
			n++
		} else if r == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func stripLeadingIndent(line string, width int) string {
	removed := 0
	idx := 0
	for idx < len(line) && removed < width {
		if line[idx] == ' ' {
			removed++
			idx++
		} else if line[idx] == '\t' {
			removed += 2
			idx++
		} else {
			break
		}
	}
	return line[idx:]
}

func isQuotedYAMLScalar(s string) bool {
	if len(s) < 2 {
		return false
	}
	return (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')
}

func unquoteYAMLScalar(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		inner := s[1 : len(s)-1]
		replacer := strings.NewReplacer(
			`\"`, `"`,
			`\\`, `\`,
			`\n`, "\n",
			`\t`, "\t",
		)
		return replacer.Replace(inner)
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	return s
}

func extractFirstMarkdownHeading(body string) string {
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			heading := strings.TrimSpace(strings.TrimLeft(trimmed, "#"))
			if heading != "" {
				return heading
			}
		}
		break
	}
	return ""
}

func extractFirstMarkdownSummary(body string) string {
	inFence := false
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			inFence = !inFence
			continue
		}
		if inFence || trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "---") {
			continue
		}
		trimmed = strings.TrimLeft(trimmed, ">-* ")
		trimmed = strings.TrimSpace(trimmed)
		if trimmed != "" {
			return truncateRunes(trimmed, 240)
		}
	}
	return ""
}

func humanizeFallbackID(id string) string {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return ""
	}
	parts := strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == '-' || r == '_' || unicode.IsSpace(r)
	})
	if len(parts) == 0 {
		return trimmed
	}
	for i, p := range parts {
		runes := []rune(p)
		if len(runes) > 0 {
			runes[0] = unicode.ToUpper(runes[0])
			parts[i] = string(runes)
		}
	}
	return strings.Join(parts, " ")
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return strings.TrimSpace(string(runes[:maxRunes]))
}
