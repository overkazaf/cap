package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

func TestWorkingMemoryCloneMergeFormatAndJSON(t *testing.T) {
	var nilMem *WorkingMemory
	if nilMem.Clone() != nil {
		t.Fatalf("nil WorkingMemory.Clone() should return nil")
	}
	if got := nilMem.FormatForPrompt(1000); got != "" {
		t.Fatalf("nil WorkingMemory.FormatForPrompt() = %q, want empty", got)
	}

	m1 := &WorkingMemory{
		Summary:            "Located JNI_OnLoad in libnative.so",
		ConfirmedFacts:     []string{"JNI_OnLoad at 0x1234", "AES-128-CBC used"},
		RejectedHypotheses: []string{"Not RC4"},
		ArtifactPaths:      []string{"/work/lib/arm64-v8a/libnative.so"},
		OpenQuestions:      []string{"Where is IV derived?"},
		CompactedUpToStep:  4,
		CompactionCount:    1,
		UpdatedAt:          "2026-06-01T00:00:00Z",
	}

	// Verify exact JSON tags.
	rawJSON, err := json.Marshal(m1)
	if err != nil {
		t.Fatalf("json.Marshal WorkingMemory: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(rawJSON, &fields); err != nil {
		t.Fatalf("json.Unmarshal map: %v", err)
	}
	for _, key := range []string{
		"summary",
		"confirmed_facts",
		"rejected_hypotheses",
		"artifact_paths",
		"open_questions",
		"compacted_up_to_step",
		"compaction_count",
		"updated_at",
	} {
		if _, ok := fields[key]; !ok {
			t.Errorf("missing expected JSON tag %q in %s", key, string(rawJSON))
		}
	}

	// Clone isolation.
	cp := m1.Clone()
	cp.ConfirmedFacts[0] = "mutated"
	if m1.ConfirmedFacts[0] == "mutated" {
		t.Fatalf("Clone did not deep copy ConfirmedFacts")
	}

	// Merge case-insensitive deduplication and caps.
	m2 := &WorkingMemory{
		Summary:            "Extracted static key table from .rodata",
		ConfirmedFacts:     []string{"jni_onload at 0x1234", "Key table at 0x8900"},
		RejectedHypotheses: []string{"not rc4", "Frida attach failed on hardened process"},
		ArtifactPaths:      []string{"/WORK/LIB/ARM64-V8A/LIBNATIVE.SO", "/work/out/unidbg_harness.java"},
		OpenQuestions:      []string{"where is iv derived?", "Check anti-tamper CRC"},
		CompactedUpToStep:  9,
		CompactionCount:    2,
		UpdatedAt:          "2026-06-01T00:05:00Z",
	}
	m1.Merge(m2)

	if len(m1.ConfirmedFacts) != 3 {
		t.Fatalf("ConfirmedFacts = %v, want 3 deduplicated items", m1.ConfirmedFacts)
	}
	if len(m1.RejectedHypotheses) != 2 {
		t.Fatalf("RejectedHypotheses = %v, want 2 deduplicated items", m1.RejectedHypotheses)
	}
	if len(m1.ArtifactPaths) != 2 {
		t.Fatalf("ArtifactPaths = %v, want 2 deduplicated items", m1.ArtifactPaths)
	}
	if len(m1.OpenQuestions) != 2 {
		t.Fatalf("OpenQuestions = %v, want 2 deduplicated items", m1.OpenQuestions)
	}
	if m1.CompactedUpToStep != 9 || m1.CompactionCount != 2 {
		t.Fatalf("step/count = (%d, %d), want (9, 2)", m1.CompactedUpToStep, m1.CompactionCount)
	}
	if !strings.Contains(m1.Summary, "JNI_OnLoad") || !strings.Contains(m1.Summary, ".rodata") {
		t.Fatalf("merged Summary lost content: %q", m1.Summary)
	}

	// Cap enforcement: >30 facts, >30 artifacts, >15 rejected, >15 open questions.
	big := &WorkingMemory{}
	for i := 0; i < 40; i++ {
		big.ConfirmedFacts = append(big.ConfirmedFacts, fmt.Sprintf("fact-%02d", i))
		big.ArtifactPaths = append(big.ArtifactPaths, fmt.Sprintf("/work/file-%02d.so", i))
		big.RejectedHypotheses = append(big.RejectedHypotheses, fmt.Sprintf("rej-%02d", i))
		big.OpenQuestions = append(big.OpenQuestions, fmt.Sprintf("q-%02d", i))
	}
	m1.Merge(big)
	if len(m1.ConfirmedFacts) > 30 || len(m1.ArtifactPaths) > 30 ||
		len(m1.RejectedHypotheses) > 15 || len(m1.OpenQuestions) > 15 {
		t.Fatalf("caps violated: facts=%d artifacts=%d rej=%d q=%d",
			len(m1.ConfirmedFacts), len(m1.ArtifactPaths),
			len(m1.RejectedHypotheses), len(m1.OpenQuestions))
	}

	// FormatForPrompt bounded & valid UTF-8.
	formatted := m1.FormatForPrompt(400)
	if formatted == "" {
		t.Fatalf("expected non-empty formatted prompt")
	}
	if len(formatted) > 400 {
		t.Fatalf("FormatForPrompt exceeded maxBytes: len=%d > 400", len(formatted))
	}
	if !utf8.ValidString(formatted) {
		t.Fatalf("FormatForPrompt produced invalid UTF-8")
	}
	if !strings.Contains(formatted, "## Working Memory") {
		t.Fatalf("missing Working Memory header: %q", formatted)
	}
}

func TestNeedsCompactionAndDeterministicCompaction(t *testing.T) {
	// 4 steps (== DefaultKeepRecentSteps) with huge output should NOT compact (nothing beyond keepRecent).
	fourBig := make([]AgentStep, 4)
	for i := range fourBig {
		fourBig[i] = AgentStep{
			Index:  i + 1,
			Status: "done",
			Output: strings.Repeat("A", 10000),
		}
	}
	if got := EstimateStepHistoryChars(fourBig); got < 40000 {
		t.Fatalf("EstimateStepHistoryChars = %d, want >= 40000", got)
	}
	if NeedsCompaction(fourBig, 0, DefaultKeepRecentSteps, DefaultCompactionCharThreshold) {
		t.Fatalf("NeedsCompaction should be false when len(steps) <= keepRecent")
	}

	// 5 steps exceeding DefaultCompactionCharThreshold -> true.
	fiveBig := append(fourBig, AgentStep{Index: 5, Status: "done", Output: "ok"})
	if !NeedsCompaction(fiveBig, 0, DefaultKeepRecentSteps, DefaultCompactionCharThreshold) {
		t.Fatalf("NeedsCompaction should be true when uncompacted > keepRecent and chars > threshold")
	}

	// 10 small steps (== keepRecent + 6) -> true even below char threshold.
	tenSmall := make([]AgentStep, 10)
	for i := range tenSmall {
		st := AgentStep{
			Index:  i + 1,
			Status: "done",
			Plan:   fmt.Sprintf("Inspect symbol #%d", i+1),
			Tool:   "read_file",
			ToolArgs: map[string]any{
				"path": fmt.Sprintf("/workspace/src/mod_%d.c", i+1),
			},
			Output: fmt.Sprintf("Found function sign_%d in /workspace/out/libsign_%d.so (ref https://example.com/docs)", i+1, i+1),
		}
		if i == 2 {
			st.Status = "error"
			st.Tool = "run_unidbg"
			st.ToolArgs = map[string]any{"script": "/workspace/harness/bad.java"}
			st.Output = ""
			st.Error = "UnsatisfiedLinkError: missing JNI stub"
		}
		tenSmall[i] = st
	}
	if !NeedsCompaction(tenSmall, 0, 4, DefaultCompactionCharThreshold) {
		t.Fatalf("NeedsCompaction should be true for 10 uncompacted steps with keepRecent=4")
	}
	if NeedsCompaction(tenSmall, 6, 4, DefaultCompactionCharThreshold) {
		t.Fatalf("NeedsCompaction should be false once compactedUpTo=6 leaves only 4 steps")
	}

	// Compact deterministically.
	mem, recent, did := CompactStepsDeterministic(nil, tenSmall, 4, 2048)
	if !did {
		t.Fatalf("expected didCompact=true")
	}
	if len(recent) != 4 || recent[0].Index != 7 || recent[3].Index != 10 {
		t.Fatalf("unexpected recent steps: len=%d first=%d last=%d", len(recent), recent[0].Index, recent[len(recent)-1].Index)
	}
	if mem.CompactedUpToStep != 6 || mem.CompactionCount != 1 {
		t.Fatalf("CompactedUpToStep=%d CompactionCount=%d, want 6 and 1", mem.CompactedUpToStep, mem.CompactionCount)
	}
	if len(mem.ConfirmedFacts) == 0 {
		t.Fatalf("expected ConfirmedFacts to be populated")
	}
	if len(mem.RejectedHypotheses) == 0 || !strings.Contains(mem.RejectedHypotheses[0], "UnsatisfiedLinkError") {
		t.Fatalf("expected RejectedHypotheses to capture step 3 error, got %v", mem.RejectedHypotheses)
	}
	foundSO := false
	for _, p := range mem.ArtifactPaths {
		if strings.Contains(p, "https://") {
			t.Errorf("URL leaked into ArtifactPaths: %q", p)
		}
		if strings.Contains(p, "/workspace/out/libsign_1.so") {
			foundSO = true
		}
	}
	if !foundSO {
		t.Fatalf("expected /workspace/out/libsign_1.so in ArtifactPaths, got %v", mem.ArtifactPaths)
	}

	// Idempotent re-call on same steps must not re-compact.
	mem2, recent2, did2 := CompactStepsDeterministic(mem, tenSmall, 4, 2048)
	if did2 {
		t.Fatalf("expected didCompact=false on already-compacted steps")
	}
	if mem2.CompactionCount != 1 || len(recent2) != 4 {
		t.Fatalf("unexpected state after idempotent call: count=%d recent=%d", mem2.CompactionCount, len(recent2))
	}
}

func TestCompactStepsWithLLM_SuccessAndFallback(t *testing.T) {
	steps := make([]AgentStep, 7)
	for i := range steps {
		steps[i] = AgentStep{
			Index:  i + 1,
			Status: "done",
			Plan:   fmt.Sprintf("Step %d analysis", i+1),
			Tool:   "inspect_elf",
			ToolArgs: map[string]any{
				"path": fmt.Sprintf("/work/bin/part_%d.so", i+1),
			},
			Output: fmt.Sprintf("Verified export func_%d", i+1),
		}
	}

	t.Run("llm_success_merges_and_redacts", func(t *testing.T) {
		const secret = "sk-compactor-secret-9876543210"
		baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			llmBody := map[string]any{
				"summary":             "Analyzed parts 1..3 and found key routine (leaked " + secret + ")",
				"confirmed_facts":     []string{"Export func_1 is signer entry"},
				"rejected_hypotheses": []string{"Static string search missed obfuscated table"},
				"artifact_paths":      []string{"/work/bin/part_1.so"},
				"open_questions":      []string{"Verify dynamic key schedule"},
			}
			b, _ := json.Marshal(llmBody)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(okOpenAIJSON(string(b))))
		}))

		client := NewClient()
		attach(client)
		prof := ProviderConfig{
			Provider: ProviderOpenAICompat,
			BaseURL:  baseURL + "/v1",
			APIKey:   secret,
			Model:    "gpt-4.1",
		}
		prior := &WorkingMemory{
			ConfirmedFacts: []string{"Prior fact preserved"},
		}
		mem, recent, pTok, cTok, did := CompactStepsWithLLM(context.Background(), client, prof, prior, steps, 4, "en", true)
		if !did {
			t.Fatalf("expected didCompact=true")
		}
		if len(recent) != 4 || recent[0].Index != 4 {
			t.Fatalf("unexpected recent steps: len=%d first=%d", len(recent), recent[0].Index)
		}
		if pTok != 12 || cTok != 8 {
			t.Fatalf("tokens = (%d, %d), want (12, 8)", pTok, cTok)
		}
		if mem.CompactedUpToStep != 3 || mem.CompactionCount != 1 {
			t.Fatalf("CompactedUpToStep=%d CompactionCount=%d, want 3 and 1", mem.CompactedUpToStep, mem.CompactionCount)
		}
		if strings.Contains(mem.Summary, secret) {
			t.Fatalf("WorkingMemory summary leaked secret: %q", mem.Summary)
		}
		if len(mem.ConfirmedFacts) != 2 {
			t.Fatalf("expected prior + new confirmed facts merged, got %v", mem.ConfirmedFacts)
		}
		if len(mem.OpenQuestions) != 1 || mem.OpenQuestions[0] != "Verify dynamic key schedule" {
			t.Fatalf("unexpected OpenQuestions: %v", mem.OpenQuestions)
		}
	})

	t.Run("fallback_on_invalid_json", func(t *testing.T) {
		baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(okOpenAIJSON("Sorry, I could not format JSON right now.")))
		}))

		client := NewClient()
		attach(client)
		prof := ProviderConfig{
			Provider: ProviderOpenAICompat,
			BaseURL:  baseURL + "/v1",
			Model:    "gpt-4.1",
		}
		mem, recent, pTok, cTok, did := CompactStepsWithLLM(context.Background(), client, prof, nil, steps, 4, "zh-CN", true)
		if !did {
			t.Fatalf("expected deterministic fallback to compact with didCompact=true")
		}
		if len(recent) != 4 || mem.CompactedUpToStep != 3 || mem.CompactionCount != 1 {
			t.Fatalf("unexpected fallback state: recent=%d upTo=%d count=%d", len(recent), mem.CompactedUpToStep, mem.CompactionCount)
		}
		if pTok != 12 || cTok != 8 {
			t.Fatalf("expected token accounting preserved on invalid JSON fallback, got (%d, %d)", pTok, cTok)
		}
		if len(mem.ConfirmedFacts) == 0 {
			t.Fatalf("expected deterministic fallback to populate ConfirmedFacts")
		}
	})

	t.Run("fallback_on_http_error", func(t *testing.T) {
		baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"bad key"}}`))
		}))

		client := NewClient()
		attach(client)
		prof := ProviderConfig{
			Provider: ProviderOpenAICompat,
			BaseURL:  baseURL + "/v1",
			Model:    "gpt-4.1",
		}
		mem, recent, _, _, did := CompactStepsWithLLM(context.Background(), client, prof, nil, steps, 4, "en", true)
		if !did || len(recent) != 4 || mem.CompactedUpToStep != 3 {
			t.Fatalf("expected deterministic fallback on HTTP error: did=%v recent=%d upTo=%d", did, len(recent), mem.CompactedUpToStep)
		}
	})
}

func TestToolLoopGuard_DetectionResetAndRace(t *testing.T) {
	g := NewToolLoopGuard()

	// 1. Exact duplicate detection (map key order canonicalized).
	stuck, hint := g.Record("read_file", map[string]any{"b": 2, "a": "/tmp/foo"}, false, "")
	if stuck || hint != "" {
		t.Fatalf("first call should not be stuck: stuck=%v hint=%q", stuck, hint)
	}
	stuck, hint = g.Record("read_file", map[string]any{"a": "/tmp/foo", "b": 2}, false, "")
	if !stuck || !strings.Contains(hint, "read_file") {
		t.Fatalf("second identical call should trigger stuck: stuck=%v hint=%q", stuck, hint)
	}

	// nil vs empty args canonicalize identically.
	stuck, _ = g.Record("list_devices", nil, false, "")
	if stuck {
		t.Fatalf("first list_devices call should not be stuck")
	}
	stuck, _ = g.Record("list_devices", map[string]any{}, false, "")
	if !stuck {
		t.Fatalf("nil and empty map args should match as identical repeat")
	}

	// 2. Same tool failing 3 times in a row with different args.
	g.Reset()
	for i := 1; i <= 2; i++ {
		stuck, _ = g.Record("run_frida", map[string]any{"try": i}, true, "device offline")
		if stuck {
			t.Fatalf("failure #%d should not trigger per-tool 3x streak yet", i)
		}
	}
	stuck, hint = g.Record("run_frida", map[string]any{"try": 3}, true, "device offline")
	if !stuck || !strings.Contains(hint, "3 times in a row") {
		t.Fatalf("3rd consecutive same-tool failure should trigger stuck: stuck=%v hint=%q", stuck, hint)
	}

	// Success resets error streaks.
	stuck, _ = g.Record("inspect_apk", map[string]any{"ok": true}, false, "")
	if stuck {
		t.Fatalf("distinct successful call should not be stuck")
	}

	// 3. Global 4 consecutive failures across distinct tools.
	for i, tool := range []string{"tool_a", "tool_b", "tool_c"} {
		stuck, _ = g.Record(tool, map[string]any{"i": i}, true, "err")
		if stuck {
			t.Fatalf("global failure #%d should not trigger 4x streak yet", i+1)
		}
	}
	stuck, hint = g.Record("tool_d", map[string]any{"i": 3}, true, "err")
	if !stuck || !strings.Contains(hint, "4 consecutive tool failures") {
		t.Fatalf("4th consecutive global failure should trigger stuck: stuck=%v hint=%q", stuck, hint)
	}

	// Snapshot isolation.
	snap := g.SnapshotCounts()
	if len(snap) == 0 {
		t.Fatalf("expected non-empty SnapshotCounts")
	}
	snap["injected"] = 999
	if _, exists := g.SnapshotCounts()["injected"]; exists {
		t.Fatalf("SnapshotCounts returned shared map")
	}

	// Concurrent -race safety.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			g.Record("concurrent_tool", map[string]any{"id": id % 4}, id%2 == 0, "boom")
			_ = g.SnapshotCounts()
		}(i)
	}
	wg.Wait()
}

func TestExtractStrictJSONObjectAndRepairPrompt(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		wantOK   bool
		wantTool string
	}{
		{
			name:     "valid_plain_json",
			raw:      `{"thought":"ok","action":"tool","tool":"read_file","args":{"path":"/a"}}`,
			wantOK:   true,
			wantTool: "read_file",
		},
		{
			name:     "bom_and_think_block_and_fenced_json",
			raw:      "\uFEFF<think>Draft {\"action\":\"wrong\",\"tool\":\"wrong_tool\"}</think>\nSure, here is the decision:\n```json\n{\"action\":\"tool\",\"tool\":\"inspect_so\",\"args\":{\"path\":\"/x.so\"}}\n```",
			wantOK:   true,
			wantTool: "inspect_so",
		},
		{
			name:     "trailing_commas_outside_strings_only",
			raw:      "```json\n{\n  \"thought\": \"keep ,} inside string\",\n  \"action\": \"tool\",\n  \"tool\": \"run_cmd\",\n  \"args\": {\"flags\": [\"-a\", \"-b\",],},\n}\n```",
			wantOK:   true,
			wantTool: "run_cmd",
		},
		{
			name:     "unescaped_control_chars_in_string",
			raw:      "{\"thought\":\"line1\nline2\ttabbed\",\"action\":\"tool\",\"tool\":\"grep_code\",\"args\":{}}",
			wantOK:   true,
			wantTool: "grep_code",
		},
		{
			name:   "truncated_outer_object_with_valid_inner_args_rejected",
			raw:    `{"thought":"analyzing","action":"tool","tool":"read_file","args":{"path":"/etc/hosts"},"summary":"cut off mid-way`,
			wantOK: false,
		},
		{
			name:   "truncated_prose_prefixed_object_rejected",
			raw:    "Here is my JSON:\n{\"action\":\"tool\",\"args\":{\"k\":\"v\"},\"thought\":\"unfinished",
			wantOK: false,
		},
		{
			name:   "unclosed_think_block_rejected",
			raw:    `<think>thinking about {"action":"finish","summary":"not final"}`,
			wantOK: false,
		},
		{
			name:   "plain_prose_rejected",
			raw:    "I finished inspecting the APK and found no issues.",
			wantOK: false,
		},
		{
			name:   "empty_rejected",
			raw:    "   \n\t  ",
			wantOK: false,
		},
		{
			name:   "json_array_of_numbers_rejected",
			raw:    `[1, 2, 3]`,
			wantOK: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cand, ok := ExtractStrictJSONObject(tc.raw)
			if ok != tc.wantOK {
				t.Fatalf("ExtractStrictJSONObject() ok=%v (cand=%q), want ok=%v", ok, cand, tc.wantOK)
			}
			if !ok {
				if cand != "" {
					t.Fatalf("expected empty candidate when ok=false, got %q", cand)
				}
				return
			}
			if !json.Valid([]byte(cand)) {
				t.Fatalf("returned candidate is not json.Valid: %q", cand)
			}
			var parsed struct {
				Thought string `json:"thought"`
				Tool    string `json:"tool"`
			}
			if err := json.Unmarshal([]byte(cand), &parsed); err != nil {
				t.Fatalf("json.Unmarshal candidate: %v", err)
			}
			if tc.wantTool != "" && parsed.Tool != tc.wantTool {
				t.Fatalf("parsed.Tool = %q, want %q (cand=%q)", parsed.Tool, tc.wantTool, cand)
			}
			if tc.name == "trailing_commas_outside_strings_only" && parsed.Thought != "keep ,} inside string" {
				t.Fatalf("string literal corrupted by trailing-comma repair: got %q", parsed.Thought)
			}
		})
	}

	enPrompt := BuildJSONRepairPrompt("truncated {bad", "en")
	if !strings.Contains(enPrompt, "valid JSON") || !strings.Contains(enPrompt, "truncated {bad") {
		t.Fatalf("unexpected EN repair prompt: %q", enPrompt)
	}
	zhPrompt := BuildJSONRepairPrompt("truncated {bad", "zh-CN")
	if !strings.Contains(zhPrompt, "JSON") || !strings.Contains(zhPrompt, "只输出一个") {
		t.Fatalf("unexpected ZH repair prompt: %q", zhPrompt)
	}
}
