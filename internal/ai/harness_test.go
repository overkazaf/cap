package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func setupHarnessTestEnv(t *testing.T, handler http.Handler) (*HarnessRunner, *ConfigStore, *UsageStore, string) {
	t.Helper()
	capDir := t.TempDir()
	store, err := NewConfigStore(capDir)
	if err != nil {
		t.Fatalf("NewConfigStore failed: %v", err)
	}
	usage, err := NewUsageStore(capDir)
	if err != nil {
		t.Fatalf("NewUsageStore failed: %v", err)
	}
	baseURL, attach := startLocalHTTPTestServer(t, handler)
	client := NewClient()
	attach(client)

	runner := NewHarnessRunner(store, client, capDir)
	runner.SetUsageStore(usage)
	return runner, store, usage, baseURL
}

func writeOpenAIMockResp(w http.ResponseWriter, content, reasoning string, promptTok, compTok int) {
	w.Header().Set("Content-Type", "application/json")
	msg := map[string]any{
		"role":    "assistant",
		"content": content,
	}
	if reasoning != "" {
		msg["reasoning_content"] = reasoning
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"choices": []map[string]any{{"message": msg}},
		"usage": map[string]any{
			"prompt_tokens":     promptTok,
			"completion_tokens": compTok,
		},
	})
}

func decodeOpenAIRequest(r *http.Request) (model, systemPrompt, userPrompt string, err error) {
	model, systemPrompt, userPrompt, _, err = decodeOpenAIRequestWithBudget(r)
	return model, systemPrompt, userPrompt, err
}

func decodeOpenAIRequestWithBudget(r *http.Request) (model, systemPrompt, userPrompt string, maxTokens int, err error) {
	var body struct {
		Model     string `json:"model"`
		MaxTokens int    `json:"max_tokens"`
		Messages  []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return "", "", "", 0, err
	}
	for _, m := range body.Messages {
		switch m.Role {
		case "system":
			systemPrompt = m.Content
		case "user":
			userPrompt = m.Content
		}
	}
	return body.Model, systemPrompt, userPrompt, body.MaxTokens, nil
}

func makeCompliantMarkdownWriteup(title, extraBody string) string {
	return fmt.Sprintf(`# %s

| Field | Observed Value |
| --- | --- |
| Target / Package | com.demo.app / libsign.so |
| Version / Build | 5.2.0 (5201) |
| ABI / Architecture | arm64-v8a |
| SHA-256 | deadbeef00112233445566778899aabbccddeeff |

## TL;DR & Executive Summary

Confirmed AES-256-CBC request signing at sub_401200 inside libsign.so via static radare2 disassembly and dynamic Frida instrumentation.
> Operational boundary: HTTP 200 request success does not imply stealth or authorization (请求成功 ≠ 隐蔽 ≠ 被授权).

%s

## Architecture & Initial Triage

The APK ships an unencrypted DEX entrypoint bridging via JNI_OnLoad into libsign.so. Standard ELF PT_LOAD and PT_DYNAMIC headers remain intact while local symbol tables are stripped.

`+"```mermaid"+`
flowchart LR
  A[Java Signer] --> B[JNI_OnLoad]
  B --> C[sub_401200 AES-256-CBC]
  C --> D[HTTPS Request]
`+"```"+`

## Static Analysis

| Module | Symbol / VA / RVA | Responsibility | Evidence / Confidence |
| --- | --- | --- | --- |
| libsign.so | JNI_OnLoad (0x401000) | RegisterNatives table init | radare2 export / High |
| libsign.so | sub_401200 | AES-256-CBC key schedule | S-box & Te0 xref / High |

`+"```c"+`
int native_sign(const uint8_t *in, size_t len, uint8_t *out) {
    // Reconstructed AES-256-CBC signing routine at 0x401200
    return aes256_cbc_encrypt(in, len, out);
}
`+"```"+`

## Dynamic Analysis & Instrumentation

`+"```mermaid"+`
sequenceDiagram
  participant App
  participant Frida
  participant Native
  App->>Frida: call nativeSign(payload)
  Frida->>Native: Interceptor.attach sub_401200
  Native-->>App: signed digest
`+"```"+`

`+"```text"+`
$ frida -U -f com.demo.app -l trace_sign.js
[hook] sub_401200 len=128 iv=0102...0e0f out=9f8e...1a2b
`+"```"+`

## Verification & Evidence-Confidence Matrix

| Claim | Verification Method & Artifact | Verdict | Confidence |
| --- | --- | --- | --- |
| AES-256-CBC at sub_401200 | r2 disassembly + Frida hook | Confirmed (已验证) | High |
| .init_array XOR decoder | Unidbg pending | Conditional (条件可行) | Medium |

## Five-Layer Hardening Roadmap

| Defense Layer | Priority | Observed Gap | Recommended Implementation | Reference |
| --- | --- | --- | --- | --- |
| Protocol Layer | P0 | Static symmetric signing | Ephemeral HPKE + AEAD | OWASP MASVS-CRYPTO |
| Server Layer | P0 | Replay window unverified | Nonce + timestamp binding | OWASP MASVS-AUTH |

## Conclusion & Limitations

All live secrets are masked (e.g., ab12...ef89 / [REDACTED]). Server-side risk engines were not directly inspected and remain out of scope for claims of stealth or authorization.`, title, extraBody)
}

func makeCompliantArxivHTMLWriteup(title, extraBody string) string {
	filler := strings.Repeat("本节结合静态反编译与动态插桩输出对关键调用路径、参数规范化流程、对称/非对称加密原语以及服务端验收边界进行了逐项交叉核验。", 12)
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>%s</title>
<style>
%s
</style>
</head>
<body>
<div class="paper">
<div class="title">%s</div>
<div class="subtitle">—— 基于静态与动态证据链的安全评估报告</div>
<div style="text-align:center;margin-top:1.2rem;font-size:.95rem;color:#333;line-height:1.6">Author:&nbsp;<strong style="font-family:'SF Mono',Menlo,Consolas,monospace;font-size:1.05rem">0xAF</strong>&nbsp;&nbsp;·&nbsp;&nbsp;Date:&nbsp;2026-01-01</div>
<hr class="rule">
<div class="abstract"><span class="lab">摘要——</span> 本文针对目标样本的核心签名与保护机制开展严谨的静态与动态分析，在明确实验边界的前提下给出可验证结论。%s</div>
<div class="callout"><strong>核心结论。</strong>已确认核心原生模块位于 <code>libsign.so</code> 的 <code>sub_401200</code>，采用 AES-256-CBC；服务端风控与隐蔽性未被证明。</div>
<div class="keywords"><span class="lab">关键词：</span>移动逆向；AES-256-CBC；JNI；威胁模型；分级加固</div>
<hr class="rule">

<h2>1 引言</h2>
<p>研究问题包括 RQ1（安全属性）、RQ2（攻击者能力边界）与 RQ3（最小复现路径）。%s</p>

<h2>2 背景与目标架构</h2>
<table>
<tr><th>属性</th><th>观测值</th></tr>
<tr><td>包名 / 模块</td><td><code>com.demo.app</code> / <code>libsign.so</code></td></tr>
<tr><td>ABI / SHA-256</td><td><code>arm64-v8a</code> / <code>deadbeef...</code></td></tr>
<caption><span class="fl">表 1.</span> 目标样本指纹与分析环境表。</caption>
</table>

<h2>3 方法论与证据矩阵</h2>
<table>
<tr><th>研究问题</th><th>可验收判定条件</th><th>三级裁决</th></tr>
<tr><td>RQ1 核心加密原语</td><td>r2 反汇编 + Frida 运行时输入输出一致</td><td><span class="evidence">已验证</span></td></tr>
<tr><td>RQ2 服务端风控绕过</td><td>无服务端日志对照</td><td><span class="evidence">未证明</span></td></tr>
<caption><span class="fl">表 2.</span> RQ1–RQ3 可验收问题与三级裁决表。</caption>
</table>
<table>
<tr><th>来源</th><th>回答的问题</th><th>符号/地址摘录</th><th>置信度</th></tr>
<tr><td>radare2</td><td>定位 JNI 入口</td><td><code>JNI_OnLoad @ 0x401000</code></td><td>高</td></tr>
<caption><span class="fl">表 3.</span> 证据来源与置信度矩阵。</caption>
</table>

<h2>4 核心架构与协议分析</h2>
<figure>
<div class="dg"><svg viewBox="0 0 760 160" xmlns="http://www.w3.org/2000/svg" font-family="Georgia,'Songti SC',serif"><rect x="20" y="30" width="200" height="80" rx="5" fill="#f0f9ff" stroke="#0891b2"/><text x="120" y="75" text-anchor="middle" font-size="12">① Java / Protocol</text><rect x="280" y="30" width="200" height="80" rx="5" fill="#ecfdf5" stroke="#059669"/><text x="380" y="75" text-anchor="middle" font-size="12">② Native AES-256-CBC</text><rect x="540" y="30" width="200" height="80" rx="5" fill="#fffbeb" stroke="#d97706"/><text x="640" y="75" text-anchor="middle" font-size="12">③ Wire &amp; Verdict</text></svg></div>
<figcaption><span class="fl">图 1.</span> 全链路架构与逆向分析流图。</figcaption>
</figure>
<figure>
<div class="dg"><svg viewBox="0 0 760 160" xmlns="http://www.w3.org/2000/svg" font-family="Georgia,'Songti SC',serif"><rect x="20" y="30" width="320" height="80" rx="5" fill="#ede9fe" stroke="#7c3aed"/><text x="180" y="75" text-anchor="middle" font-size="12">JNI_OnLoad -&gt; RegisterNatives</text><rect x="400" y="30" width="340" height="80" rx="5" fill="#fef2f2" stroke="#e11d48"/><text x="570" y="75" text-anchor="middle" font-size="12">sub_401200 Cipher Pipeline</text></svg></div>
<figcaption><span class="fl">图 2.</span> 核心调用链与字节结构图。</figcaption>
</figure>
<pre class="term">$ rabin2 -E libsign.so <span class="c"># JNI exports</span>
<span class="t">JNI_OnLoad</span> 0x401000
<span class="k">sub_401200</span> AES_set_encrypt_key</pre>
<div class="callout"><strong>已确认的改进。</strong><ul><li>原生符号裁剪与动态 JNI 注册已启用。</li></ul></div>
<div class="callout warn"><strong>风控结论边界。</strong>请求成功 ≠ 隐蔽 ≠ 被授权。%s</div>

<h2>5 双维度防护评估与对标</h2>
<table>
<tr><th>刻度</th><th>A 层静态指标</th><th>B 层实测评分</th></tr>
<tr><td>① Meta API / 客户端装甲</td><td>ELF stripped + JNI 动态注册</td><td><span class="metric">3.5★</span></td></tr>
<tr><td>② 内容 / DRM 保护</td><td>未观测硬件 TEE DRM 绑定</td><td><span class="metric">2.0★</span></td></tr>
<caption><span class="fl">表 4.</span> A 层客观静态指标与 B 层双刻度防护评分表（静态封装分 ≠ 抗逆向难度 ≠ 安全下界）。</caption>
</table>
<figure>
<div class="dg"><svg viewBox="0 0 760 160" xmlns="http://www.w3.org/2000/svg" font-family="Georgia,'Songti SC',serif"><rect x="20" y="30" width="720" height="90" rx="5" fill="#f1f5f9" stroke="#94a3b8"/><text x="380" y="80" text-anchor="middle" font-size="12">名义强度 3.5★ vs 有效下界 2.0★</text></svg></div>
<figcaption><span class="fl">图 3.</span> 双维度防护强度对比图。</figcaption>
</figure>

<h2>6 五层分级加固与结论</h2>
<table>
<tr><th>层级</th><th>优先级</th><th>当前缺口</th><th>建议实现</th><th>标准参照</th></tr>
<tr><td>协议层</td><td>P0</td><td>缺少完整报文认证</td><td>AEAD + 临时会话密钥</td><td>OWASP MASVS</td></tr>
<tr><td>服务端层</td><td>P0</td><td>重放窗口待收敛</td><td>Nonce + 时间窗校验</td><td>OWASP MASVS</td></tr>
<caption><span class="fl">表 5.</span> 五层分级加固路线图。</caption>
</table>
<p>综上，RQ1 已获确认，RQ2 服务端隐蔽性未证明，RQ3 最小复现路径明确。%s</p>
<ol class="refs"><li>OWASP Mobile Application Security Verification Standard (MASVS).</li></ol>
<div class="footnotes"><p><sup class="fnref">1</sup> 密钥脱敏说明：所有真实密钥与令牌均已掩码处理（如 e82c**********n8 / [REDACTED]）。</p></div>
</div>
</body>
</html>`, title, arxivHouseCSS, title, extraBody, filler, extraBody, filler)
}

func TestHarnessRunSequentialAndParallelConsensus(t *testing.T) {
	for _, parallel := range []bool{false, true} {
		modeName := "sequential"
		if parallel {
			modeName = "parallel"
		}
		t.Run(modeName, func(t *testing.T) {
			var alphaCalls atomic.Int32
			var betaCalls atomic.Int32
			var synthCalls atomic.Int32
			var skillInjected atomic.Bool
			var ctxInjected atomic.Bool

			// In parallel mode, verify both trials overlap in flight using a barrier with timeout.
			var inFlight atomic.Int32
			var maxOverlap atomic.Int32
			bothStarted := make(chan struct{})
			var closeOnce sync.Once

			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				model, sysPrompt, usrPrompt, err := decodeOpenAIRequest(r)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}

				switch model {
				case "model-alpha":
					step := alphaCalls.Add(1)
					if strings.Contains(sysPrompt, "Verify every crypto constant against ELF disassembly") {
						skillInjected.Store(true)
					}
					if strings.Contains(usrPrompt, "Pre-hydrated artifact: libsign.so SHA256=deadbeef") {
						ctxInjected.Store(true)
					}
					if parallel && step == 1 {
						cur := inFlight.Add(1)
						for {
							prev := maxOverlap.Load()
							if cur <= prev || maxOverlap.CompareAndSwap(prev, cur) {
								break
							}
						}
						if cur >= 2 {
							closeOnce.Do(func() { close(bothStarted) })
						}
						select {
						case <-bothStarted:
						case <-time.After(1500 * time.Millisecond):
						}
						inFlight.Add(-1)
					}
					if step == 1 {
						writeOpenAIMockResp(w, `{
							"thought": "Inspect ELF exports first",
							"plan": "Inspect libsign.so exports",
							"action": "tool",
							"tool": "inspect_elf",
							"args": {"binary": "libsign.so"}
						}`, "Checking ELF symbol table", 120, 45)
						return
					}
					writeOpenAIMockResp(w, `{
						"thought": "Exports confirm AES-256-CBC and nativeSign",
						"plan": "Conclude native signer analysis",
						"action": "finish",
						"summary": "libsign.so implements nativeSign using AES-256-CBC at 0x401200 with JNI_OnLoad dynamic registration.",
						"key_findings": [
							"AES-256-CBC key schedule located at sub_401200",
							"JNI_OnLoad registers com.demo.Signer.nativeSign"
						],
						"verdict": "confirmed",
						"confidence": 0.92
					}`, "", 180, 70)

				case "model-beta":
					step := betaCalls.Add(1)
					if parallel && step == 1 {
						cur := inFlight.Add(1)
						for {
							prev := maxOverlap.Load()
							if cur <= prev || maxOverlap.CompareAndSwap(prev, cur) {
								break
							}
						}
						if cur >= 2 {
							closeOnce.Do(func() { close(bothStarted) })
						}
						select {
						case <-bothStarted:
						case <-time.After(1500 * time.Millisecond):
						}
						inFlight.Add(-1)
					}
					if step == 1 {
						writeOpenAIMockResp(w, `{
							"thought": "Dump strings to detect obfuscation",
							"plan": "Dump strings from libsign.so",
							"action": "tool",
							"tool": "dump_strings",
							"args": {"binary": "libsign.so"}
						}`, "", 110, 40)
						return
					}
					writeOpenAIMockResp(w, `{
						"thought": "Strings show AES constants and possible XOR init table",
						"plan": "Conclude strings & obfuscation analysis",
						"action": "finish",
						"summary": "libsign.so uses AES-256-CBC at sub_401200 and may decode an XOR table in .init_array.",
						"key_findings": [
							"AES-256-CBC key schedule located at sub_401200",
							"Suspected XOR string decoder in .init_array"
						],
						"verdict": "conditional",
						"confidence": 0.74
					}`, "", 160, 65)

				case "model-synth":
					synthCalls.Add(1)
					if !strings.Contains(usrPrompt, "model-alpha") || !strings.Contains(usrPrompt, "model-beta") {
						http.Error(w, "missing trial summaries in synthesis prompt", http.StatusBadRequest)
						return
					}
					writeOpenAIMockResp(w, `{
						"executive_summary": "Both models confirmed AES-256-CBC signing at sub_401200 in libsign.so, while model-beta additionally flagged a potential .init_array XOR string decoder.",
						"agreed_findings": [
							"AES-256-CBC key schedule located at sub_401200"
						],
						"divergences": [
							"model-beta flagged a suspected XOR string decoder in .init_array that model-alpha did not inspect"
						],
						"recommended_next": [
							"Emulate .init_array constructors in Unidbg to confirm XOR string decoding"
						],
						"model_comparison": {
							"model-alpha": "Strong JNI symbol verification with high confidence",
							"model-beta": "Broad string/obfuscation scan identifying .init_array lead"
						},
						"overall_verdict": "confirmed"
					}`, "", 250, 110)

				default:
					http.Error(w, "unexpected model "+model, http.StatusBadRequest)
				}
			})

			runner, store, usage, baseURL := setupHarnessTestEnv(t, handler)

			// Capture usage callback invocations in addition to UsageStore.
			var cbMu sync.Mutex
			var cbRecords []UsageRecord
			runner.SetUsageCallback(func(rec UsageRecord) {
				cbMu.Lock()
				cbRecords = append(cbRecords, rec)
				cbMu.Unlock()
			})

			for _, prof := range []ProviderConfig{
				{ID: "prof-alpha", Name: "Alpha", Provider: ProviderOpenAICompat, BaseURL: baseURL + "/v1", APIKey: "sk-alpha-secret-key-123456", Model: "model-alpha", Enabled: true},
				{ID: "prof-beta", Name: "Beta", Provider: ProviderOpenAICompat, BaseURL: baseURL + "/v1", APIKey: "sk-beta-secret-key-654321", Model: "model-beta", Enabled: true},
				{ID: "prof-synth", Name: "Synth", Provider: ProviderOpenAICompat, BaseURL: baseURL + "/v1", APIKey: "sk-synth-secret-key-999999", Model: "model-synth", Enabled: true},
			} {
				if _, err := store.UpsertProfile(prof); err != nil {
					t.Fatalf("UpsertProfile(%s) failed: %v", prof.ID, err)
				}
			}

			tools := []AgentToolSpec{
				{Name: "inspect_elf", Description: "Inspect ELF exports", ArgsHint: `{"binary":"path"}`},
				{Name: "dump_strings", Description: "Dump binary strings", ArgsHint: `{"binary":"path"}`},
			}
			execTool := func(ctx context.Context, call AgentToolCall) (string, error) {
				switch call.Tool {
				case "inspect_elf":
					return "EXPORT JNI_OnLoad 0x401000\nEXPORT sub_401200 (AES_set_encrypt_key)", nil
				case "dump_strings":
					return "com/demo/Signer\nAES256_CBC\n.init_array xor_tbl", nil
				default:
					return "", fmt.Errorf("unexpected tool %s", call.Tool)
				}
			}
			skills := []HarnessSkillContext{
				{
					ID:         "native-crypto-audit",
					Name:       "Native Crypto Audit",
					Category:   "reverse-engineering",
					PromptBody: "Verify every crypto constant against ELF disassembly.",
				},
			}

			var events []HarnessEvent
			caseID := "case-harness-" + modeName
			run, err := runner.RunHarness(
				context.Background(),
				HarnessRunRequest{
					CaseID:             caseID,
					CaseName:           "Demo Signer Case",
					Goal:               "Analyze libsign.so signing algorithm and obfuscation",
					TargetSO:           "libsign.so",
					PackageName:        "com.demo.app",
					ProfileIDs:         []string{"prof-alpha", "prof-beta"},
					SynthesisProfileID: "prof-synth",
					MaxStepsPerModel:   4,
					Parallel:           parallel,
					Locale:             "en",
					CaseContextSummary: "Pre-hydrated artifact: libsign.so SHA256=deadbeef",
				},
				skills,
				nil,
				tools,
				execTool,
				func(ev HarnessEvent) {
					// Intentionally non-locked append: HarnessRunner must serialize emit calls.
					events = append(events, ev)
				},
			)
			if err != nil {
				t.Fatalf("RunHarness(%s) failed: %v", modeName, err)
			}

			if parallel && maxOverlap.Load() < 2 {
				t.Fatalf("expected parallel trials to overlap concurrently, maxOverlap=%d", maxOverlap.Load())
			}
			if !skillInjected.Load() {
				t.Fatalf("expected agent skill prompt body to be injected into trial system prompt")
			}
			if !ctxInjected.Load() {
				t.Fatalf("expected CaseContextSummary to be injected into trial user prompt")
			}
			if run.Status != HarnessStatusCompleted {
				t.Fatalf("run.Status = %q, want %q", run.Status, HarnessStatusCompleted)
			}
			if len(run.Trials) != 2 {
				t.Fatalf("len(run.Trials) = %d, want 2", len(run.Trials))
			}
			for _, tr := range run.Trials {
				if tr.Status != HarnessTrialStatusCompleted {
					t.Fatalf("trial %s status = %q, want completed", tr.Model, tr.Status)
				}
				if len(tr.Steps) != 2 {
					t.Fatalf("trial %s steps = %d, want 2", tr.Model, len(tr.Steps))
				}
				if tr.TotalTokens != tr.PromptTokens+tr.CompletionTokens {
					t.Fatalf("trial %s TotalTokens=%d != %d+%d", tr.Model, tr.TotalTokens, tr.PromptTokens, tr.CompletionTokens)
				}
			}

			// Verify exact token sums:
			// Alpha: 120+180 = 300 prompt, 45+70 = 115 completion
			// Beta:  110+160 = 270 prompt, 40+65 = 105 completion
			// Synth: 250 prompt, 110 completion
			wantPrompt := 300 + 270 + 250
			wantComp := 115 + 105 + 110
			if run.TotalPromptTokens != wantPrompt || run.TotalCompletionTokens != wantComp || run.TotalTokens != wantPrompt+wantComp {
				t.Fatalf("token totals = (%d, %d, %d), want (%d, %d, %d)",
					run.TotalPromptTokens, run.TotalCompletionTokens, run.TotalTokens,
					wantPrompt, wantComp, wantPrompt+wantComp)
			}

			if synthCalls.Load() != 1 {
				t.Fatalf("synthCalls = %d, want 1", synthCalls.Load())
			}
			if run.Consensus == nil {
				t.Fatalf("expected non-nil Consensus")
			}
			if run.Consensus.OverallVerdict != HarnessVerdictConfirmed {
				t.Fatalf("Consensus.OverallVerdict = %q, want confirmed", run.Consensus.OverallVerdict)
			}
			if len(run.Consensus.AgreedFindings) == 0 || len(run.Consensus.Divergences) == 0 {
				t.Fatalf("expected both agreed_findings and divergences, got %+v", run.Consensus)
			}

			// Verify usage callback and UsageStore recorded all 5 LLM calls.
			cbMu.Lock()
			gotCBCount := len(cbRecords)
			cbMu.Unlock()
			if gotCBCount != 5 {
				t.Fatalf("onUsage callback received %d records, want 5", gotCBCount)
			}
			summary := usage.Summary(caseID, 20)
			if summary.TotalCalls != 5 || summary.TotalTokens != wantPrompt+wantComp {
				t.Fatalf("UsageStore summary = (calls=%d, tokens=%d), want (5, %d)",
					summary.TotalCalls, summary.TotalTokens, wantPrompt+wantComp)
			}

			// Verify emitted lifecycle phases.
			phases := make(map[string]int)
			for _, ev := range events {
				phases[ev.Phase]++
			}
			for _, reqPhase := range []string{
				HarnessEventStarted,
				HarnessEventTrialStarted,
				HarnessEventTrialStep,
				HarnessEventTrialDone,
				HarnessEventSynthesizing,
				HarnessEventCompleted,
			} {
				if phases[reqPhase] == 0 {
					t.Fatalf("missing HarnessEvent phase %q in emitted events: %+v", reqPhase, phases)
				}
			}

			// Verify atomic 0600 file on disk and clean reload from a fresh HarnessRunner.
			diskPath := filepath.Join(runner.HarnessDir(), caseID+".json")
			fi, err := os.Stat(diskPath)
			if err != nil {
				t.Fatalf("stat persisted harness file failed: %v", err)
			}
			if runtime.GOOS != "windows" {
				if perm := fi.Mode().Perm(); perm != 0o600 {
					t.Fatalf("harness JSON perm = %o, want 0600", perm)
				}
				dirInfo, err := os.Stat(runner.HarnessDir())
				if err != nil {
					t.Fatalf("stat harness dir failed: %v", err)
				}
				if perm := dirInfo.Mode().Perm(); perm != 0o700 {
					t.Fatalf("harness dir perm = %o, want 0700", perm)
				}
			}

			reloadedRunner := NewHarnessRunner(store, NewClient(), filepath.Dir(runner.HarnessDir()))
			reloaded, err := reloadedRunner.GetRun(caseID)
			if err != nil {
				t.Fatalf("reloaded GetRun failed: %v", err)
			}
			if reloaded.ID != run.ID || reloaded.TotalTokens != run.TotalTokens || len(reloaded.Trials) != 2 || reloaded.Consensus == nil {
				t.Fatalf("reloaded run mismatch: got %+v, want ID=%s tokens=%d", reloaded, run.ID, run.TotalTokens)
			}
			list, err := reloadedRunner.ListRuns()
			if err != nil || len(list) != 1 || list[0].CaseID != caseID {
				t.Fatalf("ListRuns = (%v, %v), want 1 entry for %s", list, err, caseID)
			}
		})
	}
}

func TestHarnessConsensusDeterministicFallback(t *testing.T) {
	t.Run("malformed_synthesis_json_falls_back_gracefully", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			model, _, _, _ := decodeOpenAIRequest(r)
			switch model {
			case "m1":
				writeOpenAIMockResp(w, `{"action":"finish","summary":"Found HMAC-SHA256","key_findings":["HMAC-SHA256 in libnet.so","Static salt in .rodata"],"verdict":"confirmed","confidence":0.9}`, "", 50, 30)
			case "m2":
				writeOpenAIMockResp(w, `{"action":"finish","summary":"Confirmed HMAC-SHA256","key_findings":["HMAC-SHA256 in libnet.so","Custom base64 alphabet"],"verdict":"confirmed","confidence":0.85}`, "", 55, 35)
			case "m-synth":
				writeOpenAIMockResp(w, `Sorry, I cannot output JSON right now! Here is plain prose.`, "", 90, 20)
			}
		})

		runner, store, _, baseURL := setupHarnessTestEnv(t, handler)
		for _, p := range []ProviderConfig{
			{ID: "p1", Name: "M1", Provider: ProviderOpenAICompat, BaseURL: baseURL + "/v1", Model: "m1", Enabled: true},
			{ID: "p2", Name: "M2", Provider: ProviderOpenAICompat, BaseURL: baseURL + "/v1", Model: "m2", Enabled: true},
			{ID: "ps", Name: "Synth", Provider: ProviderOpenAICompat, BaseURL: baseURL + "/v1", Model: "m-synth", Enabled: true},
		} {
			if _, err := store.UpsertProfile(p); err != nil {
				t.Fatalf("UpsertProfile failed: %v", err)
			}
		}

		run, err := runner.RunHarness(context.Background(), HarnessRunRequest{
			CaseID:             "case-fallback-json",
			Goal:               "Analyze libnet.so",
			ProfileIDs:         []string{"p1", "p2"},
			SynthesisProfileID: "ps",
		}, nil, nil, nil, nil, nil)
		if err != nil {
			t.Fatalf("RunHarness failed: %v", err)
		}
		if run.Status != HarnessStatusCompleted || run.Consensus == nil {
			t.Fatalf("expected completed run with fallback consensus, got status=%q consensus=%+v", run.Status, run.Consensus)
		}
		if run.Consensus.OverallVerdict != HarnessVerdictConfirmed {
			t.Fatalf("OverallVerdict = %q, want confirmed", run.Consensus.OverallVerdict)
		}
		if len(run.Consensus.AgreedFindings) != 1 || run.Consensus.AgreedFindings[0] != "HMAC-SHA256 in libnet.so" {
			t.Fatalf("AgreedFindings = %v, want [HMAC-SHA256 in libnet.so]", run.Consensus.AgreedFindings)
		}
		if len(run.Consensus.Divergences) != 2 {
			t.Fatalf("expected 2 single-model divergences, got %v", run.Consensus.Divergences)
		}
	})

	t.Run("one_trial_error_one_succeeds_uses_deterministic_fallback", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			model, _, _, _ := decodeOpenAIRequest(r)
			switch model {
			case "m-ok":
				writeOpenAIMockResp(w, `{"action":"finish","summary":"Found TLS pinning bypass","key_findings":["CertificatePinner in OkHttp"],"verdict":"confirmed"}`, "", 40, 20)
			case "m-err":
				http.Error(w, `{"error":{"message":"upstream quota exceeded"}}`, http.StatusTooManyRequests)
			}
		})

		runner, store, _, baseURL := setupHarnessTestEnv(t, handler)
		_, _ = store.UpsertProfile(ProviderConfig{ID: "p-ok", Name: "OK", Provider: ProviderOpenAICompat, BaseURL: baseURL + "/v1", Model: "m-ok", Enabled: true})
		_, _ = store.UpsertProfile(ProviderConfig{ID: "p-err", Name: "ERR", Provider: ProviderOpenAICompat, BaseURL: baseURL + "/v1", Model: "m-err", Enabled: true})

		run, err := runner.RunHarness(context.Background(), HarnessRunRequest{
			CaseID:     "case-partial-error",
			Goal:       "Check TLS pinning",
			ProfileIDs: []string{"p-ok", "p-err"},
			Parallel:   true,
		}, nil, nil, nil, nil, nil)
		if err != nil {
			t.Fatalf("expected partial success, got error: %v", err)
		}
		if run.Status != HarnessStatusCompleted || run.Consensus == nil {
			t.Fatalf("expected completed run with consensus, got status=%q consensus=%+v", run.Status, run.Consensus)
		}
		if run.Consensus.SynthesisModel != "deterministic-fallback" {
			t.Fatalf("SynthesisModel = %q, want deterministic-fallback", run.Consensus.SynthesisModel)
		}
		if len(run.Consensus.Divergences) == 0 || !strings.Contains(run.Consensus.Divergences[0], "m-err") {
			t.Fatalf("expected failed model recorded in divergences, got %v", run.Consensus.Divergences)
		}
	})
}

func TestGenerateWriteupMarkdownAndHTMLArxiv(t *testing.T) {
	const leakedPromptSecret = "sk-promptsecret1234567890abcdef"
	const leakedOutputKey = "sk-outputsecret9876543210fedcba"
	const leakedBearer = "Bearer superSecretBearerToken998877"

	var sawRawPromptSecret atomic.Bool
	var mode atomic.Value
	mode.Store("markdown")

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _, usrPrompt, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if strings.Contains(usrPrompt, leakedPromptSecret) {
			sawRawPromptSecret.Store(true)
		}

		switch mode.Load().(string) {
		case "markdown":
			md := "```markdown\n" + makeCompliantMarkdownWriteup("LibSign Reverse Engineering Writeup", "Leaked key: "+leakedOutputKey+"\nAuth: "+leakedBearer) + "\n```"
			writeOpenAIMockResp(w, md, "", 200, 140)
		case "html_fenced":
			rawHTML := "Here is the complete arXiv HTML paper:\n```html\n" + makeCompliantArxivHTMLWriteup("Cryptographic Analysis of LibSign", "Token: "+leakedOutputKey) + "\n```\nDone!"
			writeOpenAIMockResp(w, rawHTML, "", 310, 260)
		case "html_partial":
			partial := "<body><section><h2>1. Abstract</h2><p>Emulated nativeSign via Unidbg.</p></section></body>"
			writeOpenAIMockResp(w, partial, "", 180, 95)
		}
	})

	runner, store, usage, baseURL := setupHarnessTestEnv(t, handler)
	_, err := store.UpsertProfile(ProviderConfig{
		ID:       "prof-writer",
		Name:     "Writer",
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL + "/v1",
		APIKey:   "sk-provider-internal-key-1122334455",
		Model:    "writer-model",
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("UpsertProfile failed: %v", err)
	}
	_ = store.SetActiveProfile("prof-writer")

	caseID := "case-writeup-test"

	// 1. Markdown writeup with redaction + SaveToDisk.
	mdSkill := HarnessSkillContext{
		ID:           "reverse-writeup",
		Name:         "Reverse Engineering Writeup",
		OutputFormat: WriteupFormatMarkdown,
		PromptBody:   "Produce a structured reverse-engineering writeup.",
	}
	mdWriteup, err := runner.GenerateWriteup(context.Background(), WriteupGenerateRequest{
		CaseID:             caseID,
		CaseName:           "LibSign Audit",
		SkillID:            "reverse-writeup",
		ProfileID:          "prof-writer",
		Locale:             "en",
		CaseContextSummary: "Captured header key=" + leakedPromptSecret,
		AdditionalNotes:    "Focus on AES key schedule.",
		SaveToDisk:         true,
		RedactSecrets:      true,
	}, mdSkill, nil)
	if err != nil {
		t.Fatalf("GenerateWriteup(markdown) failed: %v", err)
	}
	if sawRawPromptSecret.Load() {
		t.Fatalf("raw secret leaked into LLM user prompt despite RedactSecrets=true")
	}
	if mdWriteup.Format != WriteupFormatMarkdown {
		t.Fatalf("Format = %q, want markdown", mdWriteup.Format)
	}
	if mdWriteup.Title != "LibSign Reverse Engineering Writeup" {
		t.Fatalf("Title = %q, want %q", mdWriteup.Title, "LibSign Reverse Engineering Writeup")
	}
	if strings.HasPrefix(mdWriteup.Content, "```") {
		t.Fatalf("expected outer markdown code fence to be unwrapped, got %q", mdWriteup.Content)
	}
	if strings.Contains(mdWriteup.Content, leakedOutputKey) || strings.Contains(mdWriteup.Content, "superSecretBearerToken998877") {
		t.Fatalf("expected secrets to be redacted in generated markdown writeup, got:\n%s", mdWriteup.Content)
	}
	if !strings.HasSuffix(mdWriteup.SavedPath, ".md") || !strings.HasPrefix(mdWriteup.SavedPath, runner.ReportsDir()+string(os.PathSeparator)) {
		t.Fatalf("unexpected SavedPath = %q (reportsDir=%q)", mdWriteup.SavedPath, runner.ReportsDir())
	}
	mdBytes, err := os.ReadFile(mdWriteup.SavedPath)
	if err != nil {
		t.Fatalf("read saved markdown file failed: %v", err)
	}
	if strings.Contains(string(mdBytes), leakedOutputKey) {
		t.Fatalf("saved markdown file leaked secret")
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(mdWriteup.SavedPath)
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("saved markdown perm = %o, want 0600", fi.Mode().Perm())
		}
	}

	// 2. arXiv HTML writeup with fenced output + secret redaction + SaveToDisk.
	mode.Store("html_fenced")
	arxivSkill := HarnessSkillContext{
		ID:           "arxiv-writeup",
		Name:         "arXiv Research Paper",
		OutputFormat: WriteupFormatHTMLArxiv,
		PromptBody:   "Produce a publication-grade arXiv HTML paper.",
	}
	htmlWriteup, err := runner.GenerateWriteup(context.Background(), WriteupGenerateRequest{
		CaseID:        caseID,
		CaseName:      "LibSign Audit",
		SkillID:       "arxiv-writeup",
		Author:        "0xAF",
		SaveToDisk:    true,
		RedactSecrets: true,
	}, arxivSkill, nil)
	if err != nil {
		t.Fatalf("GenerateWriteup(html_arxiv fenced) failed: %v", err)
	}
	if htmlWriteup.Format != WriteupFormatHTMLArxiv {
		t.Fatalf("Format = %q, want html_arxiv", htmlWriteup.Format)
	}
	if htmlWriteup.Title != "Cryptographic Analysis of LibSign" {
		t.Fatalf("Title = %q, want %q", htmlWriteup.Title, "Cryptographic Analysis of LibSign")
	}
	if !strings.HasPrefix(htmlWriteup.Content, "<!DOCTYPE html>") || strings.Contains(htmlWriteup.Content, "```") {
		t.Fatalf("expected clean <!DOCTYPE html> with fences stripped, got:\n%s", htmlWriteup.Content)
	}
	if strings.Contains(htmlWriteup.Content, leakedOutputKey) {
		t.Fatalf("expected secret redacted in HTML writeup")
	}
	if !strings.HasSuffix(htmlWriteup.SavedPath, ".html") {
		t.Fatalf("SavedPath = %q, want .html suffix", htmlWriteup.SavedPath)
	}
	htmlBytes, err := os.ReadFile(htmlWriteup.SavedPath)
	if err != nil {
		t.Fatalf("read saved html file failed: %v", err)
	}
	if !strings.HasPrefix(string(htmlBytes), "<!DOCTYPE html>") {
		t.Fatalf("saved HTML file missing <!DOCTYPE html>")
	}

	// 3. Partial HTML body fragment must be cleanly wrapped into a self-contained HTML5 document.
	mode.Store("html_partial")
	partialWriteup, err := runner.GenerateWriteup(context.Background(), WriteupGenerateRequest{
		CaseID:     caseID,
		CaseName:   "LibSign Audit",
		SkillID:    "arxiv-writeup",
		Author:     "0xAF",
		SaveToDisk: false,
	}, arxivSkill, nil)
	if err != nil {
		t.Fatalf("GenerateWriteup(html_arxiv partial) failed: %v", err)
	}
	if !strings.HasPrefix(partialWriteup.Content, "<!DOCTYPE html>") || !strings.Contains(partialWriteup.Content, "<style>") {
		t.Fatalf("expected wrapped self-contained HTML5 document, got:\n%s", partialWriteup.Content)
	}
	if !strings.Contains(partialWriteup.Content, "0xAF") {
		t.Fatalf("expected author byline 0xAF in wrapped HTML document")
	}
	if strings.Count(strings.ToLower(partialWriteup.Content), "<body") != 1 {
		t.Fatalf("expected single <body> tag (outer fragment body stripped), got:\n%s", partialWriteup.Content)
	}
	if partialWriteup.SavedPath != "" {
		t.Fatalf("expected empty SavedPath when SaveToDisk=false, got %q", partialWriteup.SavedPath)
	}

	// Verify run.Writeups persisted on disk with all 3 writeups.
	reloaded, err := runner.GetRun(caseID)
	if err != nil {
		t.Fatalf("GetRun failed: %v", err)
	}
	if len(reloaded.Writeups) != 3 {
		t.Fatalf("len(reloaded.Writeups) = %d, want 3", len(reloaded.Writeups))
	}

	// Verify writeup usage records reached UsageStore (1 markdown + 1 html_fenced + 2 html_partial with expansion pass).
	uSum := usage.Summary(caseID, 20)
	if uSum.TotalCalls != 4 {
		t.Fatalf("UsageStore writeup calls = %d, want 4", uSum.TotalCalls)
	}
	if mdWriteup.Quality == nil || !mdWriteup.Quality.Passed {
		t.Fatalf("expected compliant markdown writeup quality Passed=true, got %+v", mdWriteup.Quality)
	}
	if htmlWriteup.Quality == nil || !htmlWriteup.Quality.Passed {
		t.Fatalf("expected compliant html_arxiv writeup quality Passed=true, got %+v", htmlWriteup.Quality)
	}
	if partialWriteup.Quality == nil || !partialWriteup.Quality.HasHouseCSS || partialWriteup.Quality.Figures < 1 {
		t.Fatalf("expected partial HTML safety net to inject house CSS and fallback SVG, got %+v", partialWriteup.Quality)
	}

	// 4. Verify writeup retention cap (maxHarnessWriteups = 10).
	mode.Store("html_fenced")
	for i := 0; i < 9; i++ {
		if _, err := runner.GenerateWriteup(context.Background(), WriteupGenerateRequest{
			CaseID:  caseID,
			SkillID: "arxiv-writeup",
		}, arxivSkill, nil); err != nil {
			t.Fatalf("cap loop GenerateWriteup #%d failed: %v", i, err)
		}
	}
	reloaded, err = runner.GetRun(caseID)
	if err != nil {
		t.Fatalf("GetRun after cap loop failed: %v", err)
	}
	if len(reloaded.Writeups) != maxHarnessWriteups {
		t.Fatalf("len(reloaded.Writeups) = %d, want cap %d", len(reloaded.Writeups), maxHarnessWriteups)
	}
}

func TestHarnessAutoWriteupEndToEnd(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, _, _ := decodeOpenAIRequest(r)
		if strings.Contains(sysPrompt, "OUTPUT FORMAT CONTRACT (html_arxiv)") {
			writeOpenAIMockResp(w, "```html\n"+makeCompliantArxivHTMLWriteup("Auto ArXiv Report", "RSA-2048 PSS verified.")+"\n```", "", 150, 90)
			return
		}
		writeOpenAIMockResp(w, `{"action":"finish","summary":"Confirmed signer logic","key_findings":["RSA-2048 PSS verified"],"verdict":"confirmed","confidence":0.95}`, "", 100, 50)
	})

	runner, store, _, baseURL := setupHarnessTestEnv(t, handler)
	_, _ = store.UpsertProfile(ProviderConfig{ID: "p-main", Name: "Main", Provider: ProviderOpenAICompat, BaseURL: baseURL + "/v1", Model: "main-model", Enabled: true})
	_ = store.SetActiveProfile("p-main")

	writeupSkill := &HarnessSkillContext{
		ID:           "arxiv-writeup",
		Name:         "arXiv Paper",
		OutputFormat: WriteupFormatHTMLArxiv,
		PromptBody:   "Generate an arXiv-style HTML paper.",
	}

	var sawWriting bool
	run, err := runner.RunHarness(
		context.Background(),
		HarnessRunRequest{
			CaseID:      "case-auto-writeup",
			CaseName:    "Auto Case",
			Goal:        "Audit RSA signature routine",
			AutoWriteup: true,
		},
		nil,
		writeupSkill,
		nil,
		nil,
		func(ev HarnessEvent) {
			if ev.Phase == HarnessEventWriting {
				sawWriting = true
			}
		},
	)
	if err != nil {
		t.Fatalf("RunHarness(AutoWriteup) failed: %v", err)
	}
	if !sawWriting {
		t.Fatalf("expected HarnessEventWriting to be emitted")
	}
	if run.Status != HarnessStatusCompleted {
		t.Fatalf("run.Status = %q, want completed", run.Status)
	}
	if len(run.Writeups) != 1 || run.Writeups[0].Format != WriteupFormatHTMLArxiv || run.Writeups[0].SavedPath == "" {
		t.Fatalf("expected 1 saved HTML writeup, got %+v", run.Writeups)
	}
	if run.TotalPromptTokens != 250 || run.TotalCompletionTokens != 140 || run.TotalTokens != 390 {
		t.Fatalf("unexpected token totals (%d, %d, %d), want (250, 140, 390)",
			run.TotalPromptTokens, run.TotalCompletionTokens, run.TotalTokens)
	}
}

func TestHarnessCancelMidRun(t *testing.T) {
	reqStarted := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(reqStarted) })
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})

	runner, store, _, baseURL := setupHarnessTestEnv(t, handler)
	defer close(release)
	_, _ = store.UpsertProfile(ProviderConfig{ID: "p1", Name: "M1", Provider: ProviderOpenAICompat, BaseURL: baseURL + "/v1", Model: "m1", Enabled: true})
	_, _ = store.UpsertProfile(ProviderConfig{ID: "p2", Name: "M2", Provider: ProviderOpenAICompat, BaseURL: baseURL + "/v1", Model: "m2", Enabled: true})

	const caseID = "case-cancel-mid"
	var sawCancelled atomic.Bool

	doneCh := make(chan struct{})
	var run *HarnessRun
	var runErr error
	go func() {
		defer close(doneCh)
		run, runErr = runner.RunHarness(
			context.Background(),
			HarnessRunRequest{
				CaseID:     caseID,
				Goal:       "Long running binary analysis",
				ProfileIDs: []string{"p1", "p2"},
				Parallel:   true,
			},
			nil,
			nil,
			nil,
			nil,
			func(ev HarnessEvent) {
				if ev.Phase == HarnessEventCancelled {
					sawCancelled.Store(true)
				}
			},
		)
	}()

	select {
	case <-reqStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for mock LLM request to start")
	}

	if !runner.CancelRun(caseID) {
		t.Fatalf("CancelRun(%q) returned false while run was active", caseID)
	}

	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for cancelled RunHarness to return")
	}

	if runErr != nil {
		t.Fatalf("expected nil error on graceful cancellation, got %v", runErr)
	}
	if run == nil || run.Status != HarnessStatusCancelled {
		t.Fatalf("expected cancelled run, got %+v", run)
	}
	if !sawCancelled.Load() {
		t.Fatalf("expected HarnessEventCancelled event")
	}
	if runner.CancelRun(caseID) {
		t.Fatalf("expected CancelRun to return false after run completed")
	}

	// ClearRun should delete the persisted harness JSON file cleanly.
	if err := runner.ClearRun(caseID); err != nil {
		t.Fatalf("ClearRun failed: %v", err)
	}
	idle, err := runner.GetRun(caseID)
	if err != nil {
		t.Fatalf("GetRun after ClearRun failed: %v", err)
	}
	if idle.Status != HarnessStatusIdle || len(idle.Trials) != 0 {
		t.Fatalf("expected idle run after ClearRun, got %+v", idle)
	}
}

func TestHarnessPathTraversalAndValidation(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeOpenAIMockResp(w, `{"action":"finish","summary":"ok"}`, "", 10, 5)
	})
	runner, store, _, baseURL := setupHarnessTestEnv(t, handler)

	for _, badID := range []string{"", "   ", ".", "..", "../escape", "foo/bar", `foo\bar`, "a..b"} {
		if _, err := runner.GetRun(badID); err == nil {
			t.Fatalf("GetRun(%q) expected error, got nil", badID)
		}
		if err := runner.ClearRun(badID); err == nil {
			t.Fatalf("ClearRun(%q) expected error, got nil", badID)
		}
	}

	// Missing goal.
	if _, err := runner.RunHarness(context.Background(), HarnessRunRequest{CaseID: "valid-case"}, nil, nil, nil, nil, nil); err == nil {
		t.Fatalf("expected error for empty goal")
	}

	// Too many profiles (> 6).
	ids := make([]string, 0, 7)
	for i := 0; i < 7; i++ {
		id := fmt.Sprintf("prof-%d", i)
		ids = append(ids, id)
		_, _ = store.UpsertProfile(ProviderConfig{ID: id, Name: id, Provider: ProviderOpenAICompat, BaseURL: baseURL + "/v1", Model: "m", Enabled: true})
	}
	_, err := runner.RunHarness(context.Background(), HarnessRunRequest{
		CaseID:     "too-many-profiles",
		Goal:       "Test cap",
		ProfileIDs: ids,
	}, nil, nil, nil, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "maximum 6") {
		t.Fatalf("expected maximum 6 profiles error, got %v", err)
	}

	// Tool error recovery: trial sees error step and adapts to finish.
	var stepCount atomic.Int32
	adaptHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if stepCount.Add(1) == 1 {
			writeOpenAIMockResp(w, `{"action":"tool","tool":"flaky_tool","args":{}}`, "", 20, 10)
			return
		}
		writeOpenAIMockResp(w, `{"action":"finish","summary":"Recovered from tool error","verdict":"conditional"}`, "", 25, 15)
	})
	adaptRunner, adaptStore, _, adaptURL := setupHarnessTestEnv(t, adaptHandler)
	_, _ = adaptStore.UpsertProfile(ProviderConfig{ID: "p-adapt", Name: "Adapt", Provider: ProviderOpenAICompat, BaseURL: adaptURL + "/v1", Model: "m-adapt", Enabled: true})
	_ = adaptStore.SetActiveProfile("p-adapt")

	run, err := adaptRunner.RunHarness(
		context.Background(),
		HarnessRunRequest{CaseID: "case-tool-err", Goal: "Test recovery", MaxStepsPerModel: AgentMaxStepsUnlimited},
		nil,
		nil,
		[]AgentToolSpec{{Name: "flaky_tool", Description: "Fails once"}},
		func(ctx context.Context, call AgentToolCall) (string, error) {
			return "partial output", errors.New("adb device offline")
		},
		nil,
	)
	if err != nil {
		t.Fatalf("RunHarness tool recovery failed: %v", err)
	}
	if run.MaxStepsPerModel != AgentMaxStepsUnlimited {
		t.Fatalf("MaxStepsPerModel = %d, want %d", run.MaxStepsPerModel, AgentMaxStepsUnlimited)
	}
	if run.Status != HarnessStatusCompleted || len(run.Trials) != 1 || len(run.Trials[0].Steps) != 2 {
		t.Fatalf("unexpected recovery run state: %+v", run)
	}
	if run.Trials[0].Steps[0].Status != "error" || !strings.Contains(run.Trials[0].Steps[0].Error, "adb device offline") {
		t.Fatalf("expected step 1 error recorded, got %+v", run.Trials[0].Steps[0])
	}
}

func TestEvaluateWriteupQuality(t *testing.T) {
	t.Run("brief_html_fails_all_checks", func(t *testing.T) {
		brief := `<!DOCTYPE html><html><head><title>Short</title></head><body><h2>Intro</h2><p>Tiny draft.</p></body></html>`
		q := EvaluateWriteupQuality(brief, WriteupFormatHTMLArxiv)
		if q.Passed {
			t.Fatalf("expected brief HTML draft to fail quality audit, got %+v", q)
		}
		if q.Sections != 1 || q.Tables != 0 || q.Figures != 0 || q.CodeBlocks != 0 || q.HasHouseCSS {
			t.Fatalf("unexpected brief HTML metrics: %+v", q)
		}
		if len(q.Missing) < 5 {
			t.Fatalf("expected detailed Missing gaps for brief HTML, got %v", q.Missing)
		}
	})

	t.Run("full_arxiv_html_passes", func(t *testing.T) {
		full := makeCompliantArxivHTMLWriteup("Full arXiv Assessment", "Detailed verification data.")
		q := EvaluateWriteupQuality(full, WriteupFormatHTMLArxiv)
		if !q.Passed || len(q.Missing) != 0 {
			t.Fatalf("expected full arXiv HTML to pass quality audit, got %+v", q)
		}
		if q.Sections < 6 || q.Tables < 4 || q.Figures < 3 || q.CodeBlocks < 1 || !q.HasHouseCSS || q.CharCount < 3500 {
			t.Fatalf("unexpected full arXiv HTML metrics: %+v", q)
		}
	})

	t.Run("brief_markdown_fails_checks", func(t *testing.T) {
		briefMD := "# Tiny Writeup\n\n## Summary\nFound AES.\n"
		q := EvaluateWriteupQuality(briefMD, WriteupFormatMarkdown)
		if q.Passed {
			t.Fatalf("expected brief Markdown draft to fail quality audit, got %+v", q)
		}
		if q.Sections != 1 || q.Tables != 0 || q.Figures != 0 || q.CodeBlocks != 0 {
			t.Fatalf("unexpected brief Markdown metrics: %+v", q)
		}
		if len(q.Missing) != 5 {
			t.Fatalf("expected 5 Missing gaps for brief Markdown, got %v", q.Missing)
		}
	})

	t.Run("full_markdown_passes", func(t *testing.T) {
		fullMD := makeCompliantMarkdownWriteup("Complete Native RE Writeup", "Additional verified analysis context.")
		q := EvaluateWriteupQuality(fullMD, WriteupFormatMarkdown)
		if !q.Passed || len(q.Missing) != 0 {
			t.Fatalf("expected full Markdown writeup to pass quality audit, got %+v", q)
		}
		if q.Sections < 5 || q.Tables < 4 || q.Figures != 2 || q.CodeBlocks != 2 || q.CharCount < 1800 {
			t.Fatalf("unexpected full Markdown metrics: %+v", q)
		}
	})
}

func TestGenerateWriteupQualityExpansionAndTokenBudget(t *testing.T) {
	t.Run("html_arxiv_brief_triggers_expansion_and_boosts_max_tokens", func(t *testing.T) {
		var calls atomic.Int32
		var sawFullSkillBody atomic.Bool
		var sawLongStepOutput atomic.Bool
		var sawStepArgs atomic.Bool
		var sawThinking atomic.Bool
		var sawExpansionPrompt atomic.Bool
		var minRequestedMaxTokens atomic.Int64
		minRequestedMaxTokens.Store(1 << 30)

		longSkillTail := "UNIQUE_SKILL_TAIL_MARKER_48K_UNTRUNCATED"
		longStepTail := "UNIQUE_STEP_OUTPUT_TAIL_2400B"

		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, sysPrompt, usrPrompt, maxTok, err := decodeOpenAIRequestWithBudget(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			for {
				cur := minRequestedMaxTokens.Load()
				if int64(maxTok) >= cur || minRequestedMaxTokens.CompareAndSwap(cur, int64(maxTok)) {
					break
				}
			}
			if strings.Contains(sysPrompt, longSkillTail) {
				sawFullSkillBody.Store(true)
			}
			if strings.Contains(usrPrompt, longStepTail) {
				sawLongStepOutput.Store(true)
			}
			if strings.Contains(usrPrompt, `"binary":"libsign.so"`) {
				sawStepArgs.Store(true)
			}
			if strings.Contains(usrPrompt, "Inspecting PT_DYNAMIC exports") {
				sawThinking.Store(true)
			}

			n := calls.Add(1)
			if n == 1 {
				// First draft intentionally too brief and missing figures/tables/CSS.
				writeOpenAIMockResp(w, "<!DOCTYPE html><html><head><title>Brief Draft</title></head><body><h2>1 Intro</h2><p>Short outline only.</p></body></html>", "", 400, 120)
				return
			}
			if strings.Contains(usrPrompt, "MISSING / FAILED REQUIREMENTS") {
				sawExpansionPrompt.Store(true)
			}
			fullHTML := makeCompliantArxivHTMLWriteup("Expanded arXiv Security Assessment", "Expanded with full SVGs and tables.")
			writeOpenAIMockResp(w, fullHTML, "", 900, 1800)
		})

		runner, store, usage, baseURL := setupHarnessTestEnv(t, handler)
		_, err := store.UpsertProfile(ProviderConfig{
			ID:         "prof-low-budget",
			Name:       "Low Budget Writer",
			Provider:   ProviderOpenAICompat,
			BaseURL:    baseURL + "/v1",
			Model:      "writer-pro",
			MaxTokens:  2048, // Deliberately low; writeup engine must boost to >= 16384.
			TimeoutSec: 30,   // Deliberately low; writeup engine must boost to >= 180.
			Enabled:    true,
		})
		if err != nil {
			t.Fatalf("UpsertProfile failed: %v", err)
		}

		// Pre-seed a persisted harness run with rich step output (>1200 bytes) to verify prompt detail expansion.
		caseID := "case-expansion-arxiv"
		seedPath, err := runner.harnessFilePath(caseID)
		if err != nil {
			t.Fatalf("harnessFilePath failed: %v", err)
		}
		longStepOut := strings.Repeat("A", 2000) + "\n" + longStepTail
		seedRun := &HarnessRun{
			ID:          "hrn-seed",
			CaseID:      caseID,
			CaseName:    "Expansion Test Case",
			Goal:        "Reverse engineer libsign.so",
			PackageName: "com.demo.expand",
			TargetSO:    "libsign.so",
			Status:      HarnessStatusCompleted,
			ProfileIDs:  []string{"prof-low-budget"},
			Trials: []HarnessTrial{{
				ProfileID:  "prof-low-budget",
				Model:      "writer-pro",
				Status:     HarnessTrialStatusCompleted,
				Verdict:    HarnessVerdictConfirmed,
				Conclusion: "Confirmed AES-256-CBC at 0x401200.",
				Steps: []AgentStep{{
					Index:    1,
					Status:   "done",
					Tool:     "inspect_elf",
					ToolArgs: map[string]any{"binary": "libsign.so"},
					Thinking: "Inspecting PT_DYNAMIC exports before disassembly",
					Plan:     "Dump JNI exports",
					Output:   longStepOut,
				}},
			}},
		}
		seedAct := &activeHarnessRun{run: seedRun}
		if err := runner.persistRun(seedAct, seedPath); err != nil {
			t.Fatalf("persist seed run failed: %v", err)
		}

		// Build a 16 KiB writeup skill body (> old 12 KiB limit, < new 48 KiB limit).
		bigSkillBody := strings.Repeat("Detailed house rule line.\n", 620) + longSkillTail
		skill := HarnessSkillContext{
			ID:           "arxiv-writeup",
			Name:         "arXiv Paper",
			OutputFormat: WriteupFormatHTMLArxiv,
			PromptBody:   bigSkillBody,
		}

		var sawExpansionEvent atomic.Bool
		writeup, err := runner.GenerateWriteup(context.Background(), WriteupGenerateRequest{
			CaseID:    caseID,
			SkillID:   "arxiv-writeup",
			ProfileID: "prof-low-budget",
			Author:    "0xAF",
			Locale:    "zh-CN",
		}, skill, func(ev HarnessEvent) {
			if ev.Phase == HarnessEventWriting && strings.Contains(ev.Message, "strict expansion pass") {
				sawExpansionEvent.Store(true)
			}
		})
		if err != nil {
			t.Fatalf("GenerateWriteup failed: %v", err)
		}

		if calls.Load() != 2 {
			t.Fatalf("expected exactly 2 LLM calls (initial + 1 expansion pass), got %d", calls.Load())
		}
		if minRequestedMaxTokens.Load() < minWriteupMaxTokens {
			t.Fatalf("requested max_tokens = %d, want >= %d", minRequestedMaxTokens.Load(), minWriteupMaxTokens)
		}
		if !sawFullSkillBody.Load() {
			t.Fatal("writeup skill body >12 KiB was truncated prematurely")
		}
		if !sawLongStepOutput.Load() || !sawStepArgs.Load() || !sawThinking.Load() {
			t.Fatalf("expanded evidence missing in user prompt: longOut=%v args=%v thinking=%v",
				sawLongStepOutput.Load(), sawStepArgs.Load(), sawThinking.Load())
		}
		if !sawExpansionPrompt.Load() {
			t.Fatal("expected expansion pass prompt to include MISSING / FAILED REQUIREMENTS")
		}
		if !sawExpansionEvent.Load() {
			t.Fatal("expected HarnessEventWriting expansion status event")
		}
		if writeup.Quality == nil || !writeup.Quality.Passed {
			t.Fatalf("expected final writeup.Quality.Passed=true, got %+v", writeup.Quality)
		}
		if writeup.PromptTokens != 1300 || writeup.CompletionTokens != 1920 {
			t.Fatalf("writeup token sum = (%d, %d), want (1300, 1920)", writeup.PromptTokens, writeup.CompletionTokens)
		}

		// Verify BOTH calls were recorded in UsageStore.
		uSum := usage.Summary(caseID, 20)
		if uSum.TotalCalls != 2 || uSum.TotalPromptTokens != 1300 || uSum.TotalCompletionTokens != 1920 {
			t.Fatalf("UsageStore summary = (calls=%d, prompt=%d, comp=%d), want (2, 1300, 1920)",
				uSum.TotalCalls, uSum.TotalPromptTokens, uSum.TotalCompletionTokens)
		}
	})

	t.Run("expansion_never_degrades_quality", func(t *testing.T) {
		var calls atomic.Int32
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				// Partial but richer draft (has 3 headings + 2 tables + 1 mermaid, still misses target).
				writeOpenAIMockResp(w, "# Better First Draft\n\n## Sec 1\n| A | B |\n| --- | --- |\n| 1 | 2 |\n\n## Sec 2\n| C | D |\n| --- | --- |\n| 3 | 4 |\n\n## Sec 3\n```mermaid\nflowchart LR\n  A-->B\n```\n", "", 200, 100)
				return
			}
			// Second pass returns an inferior stub; engine must keep the higher-scoring first draft!
			writeOpenAIMockResp(w, "# Worse Stub\n\nToo short.", "", 300, 20)
		})

		runner, store, _, baseURL := setupHarnessTestEnv(t, handler)
		_, _ = store.UpsertProfile(ProviderConfig{ID: "p1", Name: "P1", Provider: ProviderOpenAICompat, BaseURL: baseURL + "/v1", Model: "m1", Enabled: true})

		writeup, err := runner.GenerateWriteup(context.Background(), WriteupGenerateRequest{
			CaseID:    "case-no-degrade",
			SkillID:   "reverse-writeup",
			ProfileID: "p1",
		}, HarnessSkillContext{ID: "reverse-writeup", OutputFormat: WriteupFormatMarkdown, PromptBody: "Write report."}, nil)
		if err != nil {
			t.Fatalf("GenerateWriteup failed: %v", err)
		}
		if calls.Load() != 2 {
			t.Fatalf("expected 2 LLM calls, got %d", calls.Load())
		}
		if !strings.Contains(writeup.Content, "Better First Draft") {
			t.Fatalf("expansion pass degraded quality instead of keeping better draft; got:\n%s", writeup.Content)
		}
	})
}

func TestWriteupDeterministicCSSAndSVGSafetyNet(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Stub model omits house CSS, omits inline <svg> figures, and emits ugly ½ glyphs on every pass.
		stubHTML := `<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>Stub Unstyled Paper</title></head>
<body>
<div class="paper">
<h2>1 引言</h2>
<p>当前客户端装甲评分为 3½★，附加模块评分为 ½★。</p>
<h2>2 结论</h2>
<p>验证完成。</p>
</div>
</body>
</html>`
		writeOpenAIMockResp(w, stubHTML, "", 150, 90)
	})

	runner, store, _, baseURL := setupHarnessTestEnv(t, handler)
	_, _ = store.UpsertProfile(ProviderConfig{ID: "p-stub", Name: "Stub", Provider: ProviderOpenAICompat, BaseURL: baseURL + "/v1", Model: "stub-model", Enabled: true})

	caseID := "case-safety-net"
	seedPath, err := runner.harnessFilePath(caseID)
	if err != nil {
		t.Fatalf("harnessFilePath failed: %v", err)
	}
	seedRun := &HarnessRun{
		ID:          "hrn-safe",
		CaseID:      caseID,
		CaseName:    "SafetyNet Case",
		PackageName: "com.target.wallet",
		TargetSO:    "libvault.so",
		Status:      HarnessStatusCompleted,
		Trials: []HarnessTrial{{
			Model:  "model-x",
			Status: HarnessTrialStatusCompleted,
			Steps:  []AgentStep{{Index: 1, Tool: "r2_disasm", Status: "done"}},
		}},
		Consensus: &HarnessConsensus{
			OverallVerdict: HarnessVerdictConfirmed,
			AgreedFindings: []string{"AES-GCM verified"},
		},
	}
	if err := runner.persistRun(&activeHarnessRun{run: seedRun}, seedPath); err != nil {
		t.Fatalf("persist seed run failed: %v", err)
	}

	writeup, err := runner.GenerateWriteup(context.Background(), WriteupGenerateRequest{
		CaseID:    caseID,
		SkillID:   "arxiv-writeup",
		ProfileID: "p-stub",
		Author:    "0xAF",
		Locale:    "zh-CN",
	}, HarnessSkillContext{
		ID:           "arxiv-writeup",
		Name:         "arXiv Paper",
		OutputFormat: WriteupFormatHTMLArxiv,
		PromptBody:   "Generate arXiv paper.",
	}, nil)
	if err != nil {
		t.Fatalf("GenerateWriteup failed: %v", err)
	}

	// Verify exact house CSS was deterministically injected into <head>.
	for _, cssMarker := range []string{".paper{", "caption-side:bottom", ".callout{", ".evidence{", "b{font-weight:400"} {
		if !strings.Contains(writeup.Content, cssMarker) {
			t.Errorf("expected injected house CSS marker %q in output", cssMarker)
		}
	}

	// Verify ½ half-star glyph was cleanly replaced.
	if strings.Contains(writeup.Content, "½") {
		t.Fatal("expected all ½ glyphs to be replaced cleanly")
	}
	if !strings.Contains(writeup.Content, "3.5★") || !strings.Contains(writeup.Content, "0.5★") {
		t.Fatalf("expected 3½★ -> 3.5★ and ½★ -> 0.5★ in output, got:\n%s", writeup.Content)
	}

	// Verify deterministic fallback inline <svg> figure populated with real HarnessRun metadata.
	for _, svgNeedle := range []string{
		"<svg viewBox=\"0 0 760 240\"",
		"图 1.</span> CAP 案例分析架构与证据流转图",
		"libvault.so",
		"com.target.wallet",
		"已验证 (Confirmed)",
	} {
		if !strings.Contains(writeup.Content, svgNeedle) {
			t.Errorf("expected deterministic fallback SVG content %q in output", svgNeedle)
		}
	}

	if writeup.Quality == nil {
		t.Fatal("expected non-nil writeup.Quality")
	}
	if !writeup.Quality.HasHouseCSS {
		t.Fatalf("expected Quality.HasHouseCSS=true after CSS injection, got %+v", writeup.Quality)
	}
	if writeup.Quality.Figures < 1 {
		t.Fatalf("expected Quality.Figures >= 1 after fallback SVG injection, got %+v", writeup.Quality)
	}
}

func TestWriteupTokenFallbackOnHTTP400(t *testing.T) {
	var seenMaxTokens []int
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MaxTokens int `json:"max_tokens"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		seenMaxTokens = append(seenMaxTokens, req.MaxTokens)
		if req.MaxTokens > 16384 {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]any{
					"message": "Invalid max_tokens: must be <= 16384",
				},
			})
			return
		}
		md := strings.Join([]string{
			"# SignLab Reverse Engineering Writeup",
			"",
			"## 1. Target Information",
			"| Field | Value |",
			"| --- | --- |",
			"| Package | com.cap.demo.signlab |",
			"",
			"## 2. Architecture",
			"```mermaid",
			"flowchart LR",
			"  A[Java] --> B[JNI]",
			"```",
			"",
			"## 3. Static Analysis",
			"| Module | Symbol |",
			"| --- | --- |",
			"| libsignlab.so | Java_com_cap_demo_SignLab_signRequest |",
			"```c",
			"int signRequest() { return 0; }",
			"```",
			"",
			"## 4. Dynamic Analysis",
			"```mermaid",
			"sequenceDiagram",
			"  App->>Native: signRequest()",
			"```",
			"```text",
			"frida hook trace output",
			"```",
			"",
			"## 5. Verification Matrix & Hardening Roadmap",
			"| Claim | Verdict |",
			"| --- | --- |",
			"| SHA-256 parity | Confirmed |",
			strings.Repeat("Detailed technical analysis grounding every symbol, virtual address, and runtime observation. ", 25),
		}, "\n")
		writeOpenAIMockResp(w, md, "", 200, 800)
	})

	runner, store, _, baseURL := setupHarnessTestEnv(t, handler)
	if _, err := store.UpsertProfile(ProviderConfig{
		ID:         "p-capped",
		Name:       "Capped Model",
		Provider:   ProviderOpenAICompat,
		BaseURL:    baseURL + "/v1",
		APIKey:     "sk-test-1234",
		Model:      "capped-16k",
		MaxTokens:  4096,
		TimeoutSec: 30,
		Enabled:    true,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}

	writeup, err := runner.GenerateWriteup(context.Background(), WriteupGenerateRequest{
		CaseID:    "case-fallback",
		CaseName:  "Fallback Test",
		SkillID:   "reverse-writeup",
		ProfileID: "p-capped",
		Author:    "0xAF",
	}, HarnessSkillContext{
		ID:           "reverse-writeup",
		Name:         "Reverse Engineering Writeup",
		OutputFormat: WriteupFormatMarkdown,
		PromptBody:   "Generate writeup.",
	}, nil)
	if err != nil {
		t.Fatalf("GenerateWriteup failed: %v", err)
	}
	if len(seenMaxTokens) < 2 || seenMaxTokens[0] != minWriteupMaxTokens || seenMaxTokens[1] != 16384 {
		t.Fatalf("expected max_tokens fallback sequence [%d, 16384], got %v", minWriteupMaxTokens, seenMaxTokens)
	}
	if writeup.Quality == nil || !writeup.Quality.Passed {
		t.Fatalf("expected passing quality after token fallback, got %+v", writeup.Quality)
	}
}

func TestEnsureSelfContainedHTMLDocument_TruncatedPlacesSVGInsideBody(t *testing.T) {
	truncated := `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><style>.paper{}.callout{}.evidence{}</style></head>
<body>
<div class="paper">
<h2>1 Intro</h2>
<table><tr><td>truncated cell</`

	doc := ensureSelfContainedHTMLDocument(truncated, "SignLab Paper", "0xAF", "en", nil)
	if strings.Contains(doc, "<td>truncated cell</") {
		t.Fatalf("expected incomplete trailing tag to be trimmed, got:\n%s", doc)
	}
	figIdx := strings.Index(doc, "<figure>")
	bodyCloseIdx := strings.Index(strings.ToLower(doc), "</body>")
	htmlCloseIdx := strings.Index(strings.ToLower(doc), "</html>")
	if figIdx < 0 || bodyCloseIdx < 0 || htmlCloseIdx < 0 {
		t.Fatalf("expected <figure>, </body>, and </html> in output, got:\n%s", doc)
	}
	if !(figIdx < bodyCloseIdx && bodyCloseIdx < htmlCloseIdx) {
		t.Fatalf("expected <figure> (%d) before </body> (%d) before </html> (%d)", figIdx, bodyCloseIdx, htmlCloseIdx)
	}
}

func TestDeleteWriteupAndPathConfinement(t *testing.T) {
	var mode atomic.Value
	mode.Store("markdown")

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load().(string) {
		case "markdown":
			writeOpenAIMockResp(w, makeCompliantMarkdownWriteup("Delete Test Markdown", "Details"), "", 120, 80)
		default:
			writeOpenAIMockResp(w, makeCompliantArxivHTMLWriteup("Delete Test arXiv", "Details"), "", 150, 90)
		}
	})

	runner, store, _, baseURL := setupHarnessTestEnv(t, handler)
	if _, err := store.UpsertProfile(ProviderConfig{
		ID:       "prof-del",
		Name:     "Delete Writer",
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL + "/v1",
		APIKey:   "sk-delete-test-1234",
		Model:    "del-model",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	_ = store.SetActiveProfile("prof-del")

	caseID := "case-delete-writeup"
	mdSkill := HarnessSkillContext{
		ID:           "reverse-writeup",
		Name:         "Reverse Writeup",
		OutputFormat: WriteupFormatMarkdown,
		PromptBody:   "Generate markdown writeup.",
	}
	arxivSkill := HarnessSkillContext{
		ID:           "arxiv-writeup",
		Name:         "arXiv Paper",
		OutputFormat: WriteupFormatHTMLArxiv,
		PromptBody:   "Generate arXiv paper.",
	}

	mdW, err := runner.GenerateWriteup(context.Background(), WriteupGenerateRequest{
		CaseID:     caseID,
		SkillID:    "reverse-writeup",
		SaveToDisk: true,
	}, mdSkill, nil)
	if err != nil {
		t.Fatalf("GenerateWriteup(markdown): %v", err)
	}
	mode.Store("arxiv")
	htmlW, err := runner.GenerateWriteup(context.Background(), WriteupGenerateRequest{
		CaseID:     caseID,
		SkillID:    "arxiv-writeup",
		SaveToDisk: true,
	}, arxivSkill, nil)
	if err != nil {
		t.Fatalf("GenerateWriteup(arxiv): %v", err)
	}

	// Both files must exist before deletion.
	if _, err := os.Stat(mdW.SavedPath); err != nil {
		t.Fatalf("expected markdown report on disk: %v", err)
	}
	if _, err := os.Stat(htmlW.SavedPath); err != nil {
		t.Fatalf("expected html report on disk: %v", err)
	}

	// 1. Validation errors.
	if _, err := runner.DeleteWriteup(caseID, ""); err == nil {
		t.Fatal("expected error for empty writeupID")
	}
	if _, err := runner.DeleteWriteup("../escape", mdW.ID); err == nil {
		t.Fatal("expected error for invalid caseID")
	}
	if _, err := runner.DeleteWriteup(caseID, "wrp-does-not-exist"); err == nil {
		t.Fatal("expected error for unknown writeupID")
	}

	// 2. Delete Markdown writeup: removes entry and managed .md file, preserves .html.
	updated, err := runner.DeleteWriteup(caseID, mdW.ID)
	if err != nil {
		t.Fatalf("DeleteWriteup(md): %v", err)
	}
	if len(updated.Writeups) != 1 || updated.Writeups[0].ID != htmlW.ID {
		t.Fatalf("expected only html writeup remaining, got %+v", updated.Writeups)
	}
	if _, err := os.Stat(mdW.SavedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected deleted markdown report to be removed from disk, stat err=%v", err)
	}
	if _, err := os.Stat(htmlW.SavedPath); err != nil {
		t.Fatalf("expected remaining html report to still exist: %v", err)
	}

	// Verify persisted file has 0600 permissions and only 1 writeup.
	runPath, err := runner.harnessFilePath(caseID)
	if err != nil {
		t.Fatalf("harnessFilePath: %v", err)
	}
	if runtime.GOOS != "windows" {
		if fi, statErr := os.Stat(runPath); statErr != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 persisted run JSON, statErr=%v perm=%o", statErr, fi.Mode().Perm())
		}
	}
	reloaded, err := runner.GetRun(caseID)
	if err != nil || len(reloaded.Writeups) != 1 || reloaded.Writeups[0].ID != htmlW.ID {
		t.Fatalf("reloaded GetRun mismatch: err=%v writeups=%+v", err, reloaded.Writeups)
	}

	// 3. Delete writeup whose on-disk file was already deleted (os.ErrNotExist ignored).
	if err := os.Remove(htmlW.SavedPath); err != nil {
		t.Fatalf("pre-remove html report: %v", err)
	}
	updated2, err := runner.DeleteWriteup(caseID, htmlW.ID)
	if err != nil {
		t.Fatalf("DeleteWriteup(already-missing file): %v", err)
	}
	if len(updated2.Writeups) != 0 {
		t.Fatalf("expected 0 writeups remaining, got %d", len(updated2.Writeups))
	}

	// 4. Path confinement: tampered SavedPath entries must NEVER delete files outside reportsDir.
	outsideDir := t.TempDir()
	outsideDirect := filepath.Join(outsideDir, "direct-secret.txt")
	if err := os.WriteFile(outsideDirect, []byte("keep-direct"), 0o600); err != nil {
		t.Fatalf("write outsideDirect: %v", err)
	}
	outsideSymlinkTarget := filepath.Join(outsideDir, "symlink-secret.txt")
	if err := os.WriteFile(outsideSymlinkTarget, []byte("keep-symlink"), 0o600); err != nil {
		t.Fatalf("write outsideSymlinkTarget: %v", err)
	}
	capDirEscape := filepath.Join(filepath.Dir(runner.ReportsDir()), "escape-sentinel.txt")
	if err := os.WriteFile(capDirEscape, []byte("keep-capdir"), 0o600); err != nil {
		t.Fatalf("write capDirEscape: %v", err)
	}

	symDir := filepath.Join(runner.ReportsDir(), "sym-escape-dir")
	symFile := filepath.Join(runner.ReportsDir(), "sym-escape-file.md")
	symlinksSupported := runtime.GOOS != "windows"
	if symlinksSupported {
		if err := os.Symlink(outsideDir, symDir); err != nil {
			t.Fatalf("symlink dir: %v", err)
		}
		if err := os.Symlink(outsideSymlinkTarget, symFile); err != nil {
			t.Fatalf("symlink file: %v", err)
		}
	}

	tamperedRun := &HarnessRun{
		ID:         "hrn-tampered",
		CaseID:     caseID,
		ProfileIDs: []string{},
		Status:     HarnessStatusCompleted,
		Trials:     []HarnessTrial{},
		Writeups: []GeneratedWriteup{
			{ID: "wrp-outside", SkillID: "reverse-writeup", Format: WriteupFormatMarkdown, Title: "Outside", SavedPath: outsideDirect},
			{ID: "wrp-dotdot", SkillID: "reverse-writeup", Format: WriteupFormatMarkdown, Title: "DotDot", SavedPath: filepath.Join(runner.ReportsDir(), "..", "escape-sentinel.txt")},
			{ID: "wrp-symdir", SkillID: "reverse-writeup", Format: WriteupFormatMarkdown, Title: "SymDir", SavedPath: filepath.Join(symDir, "direct-secret.txt")},
			{ID: "wrp-symfile", SkillID: "reverse-writeup", Format: WriteupFormatMarkdown, Title: "SymFile", SavedPath: symFile},
		},
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	rawTampered, err := json.MarshalIndent(tamperedRun, "", "  ")
	if err != nil {
		t.Fatalf("marshal tampered run: %v", err)
	}
	if err := os.WriteFile(runPath, rawTampered, 0o600); err != nil {
		t.Fatalf("write tampered run: %v", err)
	}

	for _, wid := range []string{"wrp-outside", "wrp-dotdot", "wrp-symdir", "wrp-symfile"} {
		if _, err := runner.DeleteWriteup(caseID, wid); err != nil {
			t.Fatalf("DeleteWriteup(%s): %v", wid, err)
		}
	}

	for _, protected := range []string{outsideDirect, outsideSymlinkTarget, capDirEscape} {
		if _, err := os.Stat(protected); err != nil {
			t.Fatalf("path confinement breach: protected file %s was removed or inaccessible: %v", protected, err)
		}
	}
	if symlinksSupported {
		if _, err := os.Lstat(symFile); err != nil {
			t.Fatalf("expected symlink file inside reportsDir to be skipped (non-regular): %v", err)
		}
	}

	// 5. Concurrent DeleteWriteup + GetRun against an active in-memory run (-race coverage).
	managedFile := filepath.Join(runner.ReportsDir(), "active-managed.md")
	if err := os.WriteFile(managedFile, []byte("# Active Managed\n"), 0o600); err != nil {
		t.Fatalf("write managedFile: %v", err)
	}
	act := &activeHarnessRun{
		run: &HarnessRun{
			ID:         "hrn-active",
			CaseID:     caseID,
			ProfileIDs: []string{},
			Status:     HarnessStatusRunning,
			Trials:     []HarnessTrial{},
			Writeups: []GeneratedWriteup{
				{ID: "wrp-act-1", Format: WriteupFormatMarkdown, Title: "Act 1", SavedPath: managedFile, PromptTokens: 10, CompletionTokens: 5},
				{ID: "wrp-act-2", Format: WriteupFormatHTMLArxiv, Title: "Act 2", PromptTokens: 20, CompletionTokens: 10},
			},
			TotalPromptTokens:     30,
			TotalCompletionTokens: 15,
			TotalTokens:           45,
		},
	}
	if err := runner.registerActiveRun(caseID, act); err != nil {
		t.Fatalf("registerActiveRun: %v", err)
	}
	defer runner.unregisterActiveRun(caseID, act, nil)

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				_, _ = runner.GetRun(caseID)
			}
		}()
	}
	afterActDel, err := runner.DeleteWriteup(caseID, "wrp-act-1")
	wg.Wait()
	if err != nil {
		t.Fatalf("DeleteWriteup(active): %v", err)
	}
	if len(afterActDel.Writeups) != 1 || afterActDel.Writeups[0].ID != "wrp-act-2" {
		t.Fatalf("unexpected active run writeups after delete: %+v", afterActDel.Writeups)
	}
	if afterActDel.TotalTokens != 30 {
		t.Fatalf("expected recomputed TotalTokens=30, got %d", afterActDel.TotalTokens)
	}
	if _, err := os.Stat(managedFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected active managed file to be removed, stat err=%v", err)
	}
}
