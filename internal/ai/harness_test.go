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
	var body struct {
		Model    string `json:"model"`
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return "", "", "", err
	}
	for _, m := range body.Messages {
		switch m.Role {
		case "system":
			systemPrompt = m.Content
		case "user":
			userPrompt = m.Content
		}
	}
	return body.Model, systemPrompt, userPrompt, nil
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
			md := "```markdown\n# LibSign Reverse Engineering Writeup\n\n## Summary\nConfirmed AES-256-CBC.\nLeaked key: " + leakedOutputKey + "\nAuth: " + leakedBearer + "\n```"
			writeOpenAIMockResp(w, md, "", 200, 140)
		case "html_fenced":
			rawHTML := "Here is the complete arXiv HTML paper:\n```html\n<!DOCTYPE html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>Cryptographic Analysis of LibSign</title></head>\n<body><h1>Cryptographic Analysis of LibSign</h1><p>Token: " + leakedOutputKey + "</p></body>\n</html>\n```\nDone!"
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

	// Verify writeup usage records reached UsageStore.
	uSum := usage.Summary(caseID, 20)
	if uSum.TotalCalls != 3 {
		t.Fatalf("UsageStore writeup calls = %d, want 3", uSum.TotalCalls)
	}

	// 4. Verify writeup retention cap (maxHarnessWriteups = 10).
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
			writeOpenAIMockResp(w, "```html\n<!DOCTYPE html><html><head><title>Auto ArXiv Report</title></head><body><h1>Auto ArXiv Report</h1><p>Done</p></body></html>\n```", "", 150, 90)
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
