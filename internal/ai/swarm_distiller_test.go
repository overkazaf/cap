package ai

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

func assertNoGraphicalEmojis(t *testing.T, label, s string) {
	t.Helper()
	for _, r := range s {
		if isGraphicalEmojiRune(r) {
			t.Fatalf("%s contains graphical emoji rune U+%04X in %q", label, r, s)
		}
	}
}

func seedDistillTestSession(t *testing.T, runner *SwarmRunner, sess *SwarmSession) {
	t.Helper()
	path, err := runner.swarmFilePath(sess.CaseID)
	if err != nil {
		t.Fatalf("swarmFilePath(%q): %v", sess.CaseID, err)
	}
	runner.fileMu.Lock()
	writeErr := runner.writeSwarmSessionFileLocked(path, sess)
	runner.fileMu.Unlock()
	if writeErr != nil {
		t.Fatalf("writeSwarmSessionFileLocked: %v", writeErr)
	}
}

func TestDistillBriefingHardCapAndSanitizationWithMockLLM(t *testing.T) {
	var (
		mu          sync.Mutex
		calledModel string
		calledCount int
	)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		model, sysPrompt, _, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if !strings.Contains(sysPrompt, "Sidecar Briefing Distiller") {
			http.Error(w, "unexpected system prompt", http.StatusBadRequest)
			return
		}
		mu.Lock()
		calledModel = model
		calledCount++
		mu.Unlock()

		// Intentionally return 10 noisy conclusions with emojis, bullets, duplicates,
		// secrets, over-long text, and varied categories to verify hard normalization.
		longSuffix := strings.Repeat("extra-detail ", 20)
		writeOpenAIMockResp(w, mustJSON(t, map[string]any{
			"verdict": "🚀🔥 Round 2 at 60% with verified JNI key derivation and one remaining Frida hook blocker using sk-flash-secret-999999",
			"conclusions": []map[string]any{
				{
					"rank":         1,
					"category":     "verified",
					"point":        "✅ **Confirmed** HMAC-SHA256 signing in libsec.so+0x14a80 with key sk-flash-secret-999999",
					"evidence_ref": "libsec.so+0x14a80",
				},
				{
					"rank":         2,
					"category":     "verified",
					"point":        "- Confirmed HMAC-SHA256 signing in libsec.so+0x14a80 with key sk-flash-secret-999999 (tick #4)",
					"evidence_ref": "libsec.so+0x14a80",
				},
				{
					"rank":         3,
					"category":     "discovery",
					"point":        "⚡ Captured live /v5/url token exchange payload on arm64 device " + longSuffix,
					"evidence_ref": "/v5/url",
				},
				{
					"rank":         4,
					"category":     "error",
					"point":        "🚨 dynamic-debugger blocked by root check in libanti.so+0x8820",
					"evidence_ref": "libanti.so+0x8820",
				},
				{
					"rank":         5,
					"category":     "breakthrough",
					"point":        "1. Pure Python signer reproduces nonce header on 3 sample requests",
					"evidence_ref": "algo-restorer",
				},
				{
					"rank":         6,
					"category":     "recommendation",
					"point":        "🎯 Patch libanti.so+0x8820 bypass before re-running dynamic parity verification",
					"evidence_ref": "dynamic-debugger",
				},
				{
					"rank":         7,
					"category":     "breakthrough",
					"point":        "Extra conclusion 7 that MUST be dropped by hard cap",
					"evidence_ref": "extra-7",
				},
				{
					"rank":         8,
					"category":     "breakthrough",
					"point":        "Extra conclusion 8 that MUST be dropped by hard cap",
					"evidence_ref": "extra-8",
				},
				{
					"rank":         9,
					"category":     "breakthrough",
					"point":        "Extra conclusion 9 that MUST be dropped by hard cap",
					"evidence_ref": "extra-9",
				},
				{
					"rank":         10,
					"category":     "breakthrough",
					"point":        "Extra conclusion 10 that MUST be dropped by hard cap",
					"evidence_ref": "extra-10",
				},
			},
			"top_next_action": "👉 Inject Frida bypass at libanti.so+0x8820 and capture fresh /v5/url parity vector.",
		}), "", 180, 95)
	})

	runner, store, usage, baseURL, _ := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "p-deep", "Deep Model", baseURL, "gpt-4.1", "sk-deep-secret-111111", true)
	addSwarmTestProfile(t, store, "p-flash", "Fast Flash", baseURL, "gemini-2.5-flash", "sk-flash-secret-999999", false)

	sess := &SwarmSession{
		ID:           "swm-cap-test",
		CaseID:       "case-distill-cap",
		CaseName:     "SignLab Cap Case",
		Goal:         "Recover native /v5/url signature algorithm",
		Status:       SwarmStatusPaused,
		CurrentRound: 2,
		Milestones: map[string]string{
			SwarmMilestoneStaticMapped:    MilestoneStatusVerified,
			SwarmMilestoneDynamicCaptured: MilestoneStatusVerified,
			SwarmMilestoneAlgoReproduced:  MilestoneStatusVerified,
			SwarmMilestoneParityVerified:  MilestoneStatusGap,
			SwarmMilestoneServiceDeployed: MilestoneStatusPending,
		},
		Blackboard: []SwarmBlackboardEntry{
			{ID: "bb-1", Role: SwarmRoleStatic, Kind: "symbol", Title: "JNI sign entry", Value: "libsec.so+0x14a80", Verified: true},
		},
		ProgressReports: []SwarmProgressReport{
			{ID: "rpt-1", Seq: 1, Round: 1, Headline: "Static lane mapped libsec.so+0x14a80"},
			{ID: "rpt-2", Seq: 2, Round: 2, Headline: "Dynamic lane hit root check in libanti.so+0x8820"},
		},
	}
	seedDistillTestSession(t, runner, sess)

	digest, err := runner.DistillBriefing(context.Background(), sess.CaseID, "en")
	if err != nil {
		t.Fatalf("DistillBriefing() error: %v", err)
	}
	if digest == nil {
		t.Fatal("DistillBriefing() returned nil digest")
	}

	mu.Lock()
	gotModel := calledModel
	gotCalls := calledCount
	mu.Unlock()
	if gotCalls != 1 {
		t.Fatalf("expected 1 distiller LLM call, got %d", gotCalls)
	}
	if gotModel != "gemini-2.5-flash" {
		t.Fatalf("expected fast reporter model gemini-2.5-flash, got %q", gotModel)
	}
	if digest.Fallback {
		t.Fatalf("expected AI distillation path (Fallback=false), got Fallback=true")
	}
	if len(digest.Conclusions) != MaxDistilledConclusions {
		t.Fatalf("expected hard-capped %d conclusions after deduping 10 items, got %d: %+v",
			MaxDistilledConclusions, len(digest.Conclusions), digest.Conclusions)
	}
	if digest.SourceReportCount != 2 || digest.SourceBlackboardCount != 1 {
		t.Fatalf("unexpected source counts: reports=%d bb=%d", digest.SourceReportCount, digest.SourceBlackboardCount)
	}
	if digest.ProgressPct != 60 {
		t.Fatalf("ProgressPct = %d, want 60", digest.ProgressPct)
	}

	assertNoGraphicalEmojis(t, "Verdict", digest.Verdict)
	assertNoGraphicalEmojis(t, "TopNextAction", digest.TopNextAction)
	if strings.Contains(digest.Verdict, "sk-flash-secret-999999") {
		t.Fatalf("secret leaked in Verdict: %q", digest.Verdict)
	}
	if utf8.RuneCountInString(digest.Verdict) > maxDistilledVerdictRunes {
		t.Fatalf("Verdict exceeded %d runes: %d", maxDistilledVerdictRunes, utf8.RuneCountInString(digest.Verdict))
	}

	wantCats := []string{
		DistilledCategoryVerified,
		DistilledCategoryBreakthrough,
		DistilledCategoryBlocker,
		DistilledCategoryBreakthrough,
		DistilledCategoryNextAction,
	}
	for i, pt := range digest.Conclusions {
		if pt.Rank != i+1 {
			t.Fatalf("conclusion[%d].Rank = %d, want %d", i, pt.Rank, i+1)
		}
		if pt.Category != wantCats[i] {
			t.Fatalf("conclusion[%d].Category = %q, want %q", i, pt.Category, wantCats[i])
		}
		if utf8.RuneCountInString(pt.Point) > maxDistilledPointRunes {
			t.Fatalf("conclusion[%d].Point exceeded %d runes: %d", i, maxDistilledPointRunes, utf8.RuneCountInString(pt.Point))
		}
		if strings.Contains(pt.Point, "sk-flash-secret-999999") {
			t.Fatalf("secret leaked in conclusion[%d]: %q", i, pt.Point)
		}
		if strings.Contains(pt.Point, "**") {
			t.Fatalf("markdown bold marker not stripped in conclusion[%d]: %q", i, pt.Point)
		}
		assertNoGraphicalEmojis(t, fmt.Sprintf("conclusion[%d].Point", i), pt.Point)
	}

	// Verify usage telemetry recorded scope="distiller".
	summary := usage.Summary(sess.CaseID, 20)
	foundUsage := false
	for _, rec := range summary.Recent {
		if rec.Scope == "distiller" && rec.CaseID == sess.CaseID && rec.Success {
			foundUsage = true
			break
		}
	}
	if !foundUsage {
		t.Fatalf("expected successful usage record with scope=distiller, got %+v", summary.Recent)
	}
}

func TestExecutiveDigestNoisyTicksAndBlackboardDedupOfflineFallback(t *testing.T) {
	// Construct 15 noisy repetitive ticks + 20 overlapping Blackboard entries +
	// secrets + emojis to verify deterministic offline fallback produces crisp <= 5 points.
	reports := make([]SwarmProgressReport, 0, 15)
	for i := 1; i <= 15; i++ {
		reports = append(reports, SwarmProgressReport{
			ID:                fmt.Sprintf("rpt-%d", i),
			Seq:               i,
			Round:             2,
			ProgressPct:       40,
			Headline:          fmt.Sprintf("🔥 Briefing #%d: static-analyst mapped libsec.so+0x14a80 AES-GCM routine", i),
			NewBreakthroughs:  []string{fmt.Sprintf("⚡ [tick #%d] Found /v5/url signature header X-Sig-V5 in com.demo.NetClient", i)},
			Blockers:          []string{fmt.Sprintf("🚨 [tick #%d] dynamic-debugger stalled on SSL pinning in libcronet.so", i)},
			RecommendedAction: "Inject Frida SSL unpinning script targeting libcronet.so and re-capture /v5/url.",
		})
	}

	bb := make([]SwarmBlackboardEntry, 0, 20)
	for i := 1; i <= 6; i++ {
		bb = append(bb, SwarmBlackboardEntry{
			ID:       fmt.Sprintf("bb-dup-sym-%d", i),
			Role:     SwarmRoleStatic,
			Phase:    1,
			Kind:     "symbol",
			Title:    "Native Signer Entry",
			Value:    fmt.Sprintf("libsec.so+0x14a80 HMAC-SHA256 signer (tick #%d)", i),
			Evidence: "libsec.so+0x14a80",
			Verified: i == 6,
		})
	}
	for i := 1; i <= 5; i++ {
		bb = append(bb, SwarmBlackboardEntry{
			ID:       fmt.Sprintf("bb-dup-crypto-%d", i),
			Role:     SwarmRoleAlgo,
			Phase:    3,
			Kind:     "crypto",
			Title:    "Derived Signing Key",
			Value:    "PBKDF2-HMAC-SHA256 salt=v5_prod bearer=sk-live-secret-abcdef123456789012",
			Evidence: "scripts/reproduce_sign.py",
			Verified: i == 5,
		})
	}
	for i := 1; i <= 5; i++ {
		bb = append(bb, SwarmBlackboardEntry{
			ID:       fmt.Sprintf("bb-dup-ep-%d", i),
			Role:     SwarmRoleDynamic,
			Phase:    2,
			Kind:     "endpoint",
			Title:    "Target Signing Endpoint",
			Value:    fmt.Sprintf("POST /v5/url requires X-Sig-V5 and X-Nonce headers (check #%d)", i),
			Evidence: "/v5/url",
		})
	}
	for i := 1; i <= 4; i++ {
		bb = append(bb, SwarmBlackboardEntry{
			ID:       fmt.Sprintf("bb-dup-parity-%d", i),
			Role:     SwarmRoleAlgo,
			Phase:    3,
			Kind:     "parity",
			Title:    "Byte-for-Byte Parity Check",
			Value:    "Python signer matches live Frida capture on 5/5 vectors",
			Evidence: "parity_report.json",
			Verified: true,
			Revision: 1,
		})
	}

	sess := &SwarmSession{
		ID:           "swm-noisy",
		CaseID:       "case-noisy-offline",
		Goal:         "End-to-end recovery of /v5/url request signing",
		Status:       SwarmStatusRunning,
		CurrentRound: 2,
		Milestones: map[string]string{
			SwarmMilestoneStaticMapped:    MilestoneStatusVerified,
			SwarmMilestoneDynamicCaptured: MilestoneStatusRunning,
			SwarmMilestoneAlgoReproduced:  MilestoneStatusVerified,
			SwarmMilestoneParityVerified:  MilestoneStatusPending,
			SwarmMilestoneServiceDeployed: MilestoneStatusPending,
		},
		Lanes: []SwarmAgentLane{
			{Role: SwarmRoleStatic, Status: SwarmLaneStatusCompleted, Verdict: "confirmed", Conclusion: "Mapped libsec.so+0x14a80 JNI entry cleanly."},
			{Role: SwarmRoleDynamic, Status: SwarmLaneStatusError, Error: "SSL pinning blocked live traffic in libcronet.so with token sk-live-secret-abcdef123456789012"},
			{Role: SwarmRoleAlgo, Status: SwarmLaneStatusRunning},
		},
		Blackboard:      bb,
		ProgressReports: reports,
	}

	for _, loc := range []string{"en", "zh-CN"} {
		digest := DistillSwarmSnapshot(
			context.Background(),
			nil, // offline: no HTTP client
			ProviderConfig{},
			sess,
			loc,
			true,
			[]string{"sk-live-secret-abcdef123456789012"},
		)
		if digest == nil {
			t.Fatalf("locale=%s: DistillSwarmSnapshot returned nil", loc)
		}
		if !digest.Fallback {
			t.Fatalf("locale=%s: expected Fallback=true in offline mode", loc)
		}
		if len(digest.Conclusions) < 1 || len(digest.Conclusions) > MaxDistilledConclusions {
			t.Fatalf("locale=%s: expected 1..%d conclusions, got %d", loc, MaxDistilledConclusions, len(digest.Conclusions))
		}
		if digest.SourceReportCount != 15 || digest.SourceBlackboardCount != 20 {
			t.Fatalf("locale=%s: unexpected source counts: reports=%d bb=%d", loc, digest.SourceReportCount, digest.SourceBlackboardCount)
		}
		if digest.Verdict == "" {
			t.Fatalf("locale=%s: empty Verdict", loc)
		}
		assertNoGraphicalEmojis(t, "Verdict("+loc+")", digest.Verdict)
		assertNoGraphicalEmojis(t, "TopNextAction("+loc+")", digest.TopNextAction)

		seenKeys := make(map[string]bool)
		hasBlocker := false
		hasVerified := false
		for i, pt := range digest.Conclusions {
			if pt.Rank != i+1 {
				t.Fatalf("locale=%s: conclusion[%d].Rank = %d, want %d", loc, i, pt.Rank, i+1)
			}
			if strings.Contains(pt.Point, "sk-live-secret-abcdef123456789012") {
				t.Fatalf("locale=%s: secret leaked in conclusion[%d]: %q", loc, i, pt.Point)
			}
			assertNoGraphicalEmojis(t, fmt.Sprintf("conclusion[%d](%s)", i, loc), pt.Point)
			k := canonicalDedupKey(pt.Point)
			if seenKeys[k] {
				t.Fatalf("locale=%s: duplicate conclusion key %q in %+v", loc, k, digest.Conclusions)
			}
			seenKeys[k] = true
			if pt.Category == DistilledCategoryBlocker {
				hasBlocker = true
			}
			if pt.Category == DistilledCategoryVerified {
				hasVerified = true
			}
		}
		if !hasVerified {
			t.Fatalf("locale=%s: expected at least one verified conclusion from verified Blackboard facts: %+v", loc, digest.Conclusions)
		}
		if !hasBlocker {
			t.Fatalf("locale=%s: expected real lane error blocker preserved in top 5: %+v", loc, digest.Conclusions)
		}
	}
}

func TestDistillBriefingAtomicPersistenceAndReloadRoundtrip(t *testing.T) {
	capDir := t.TempDir()
	store, err := NewConfigStore(capDir)
	if err != nil {
		t.Fatalf("NewConfigStore: %v", err)
	}
	runner := NewSwarmRunner(capDir, store, NewClient())

	caseID := "case-persist-digest"
	// Before any distillation, GetSavedBriefingDigest returns (nil, nil).
	initial, err := runner.GetSavedBriefingDigest(caseID)
	if err != nil {
		t.Fatalf("initial GetSavedBriefingDigest error: %v", err)
	}
	if initial != nil {
		t.Fatalf("expected nil digest before distillation, got %+v", initial)
	}

	sess := &SwarmSession{
		ID:           "swm-persist",
		CaseID:       caseID,
		Goal:         "Verify atomic digest persistence",
		Status:       SwarmStatusCompleted,
		CurrentRound: 3,
		Milestones: map[string]string{
			SwarmMilestoneStaticMapped:    MilestoneStatusVerified,
			SwarmMilestoneDynamicCaptured: MilestoneStatusVerified,
			SwarmMilestoneAlgoReproduced:  MilestoneStatusVerified,
			SwarmMilestoneParityVerified:  MilestoneStatusVerified,
			SwarmMilestoneServiceDeployed: MilestoneStatusVerified,
		},
		Blackboard: []SwarmBlackboardEntry{
			{ID: "bb-1", Role: SwarmRoleStatic, Kind: "symbol", Title: "Sign func", Value: "libcore.so+0x2200", Verified: true},
			{ID: "bb-2", Role: SwarmRoleDeploy, Kind: "deploy", Title: "Gateway route", Value: "/gw/sign-v5 live and verified", Verified: true},
		},
	}
	seedDistillTestSession(t, runner, sess)

	// Offline deterministic distillation (no profiles configured).
	saved, err := runner.DistillBriefing(context.Background(), caseID, "zh-CN")
	if err != nil {
		t.Fatalf("DistillBriefing error: %v", err)
	}
	if saved == nil || len(saved.Conclusions) == 0 || len(saved.Conclusions) > MaxDistilledConclusions {
		t.Fatalf("unexpected distilled digest: %+v", saved)
	}

	// Verify file location and strict 0600 permissions.
	safeName, err := safeCaseIDFilename(caseID)
	if err != nil {
		t.Fatalf("safeCaseIDFilename: %v", err)
	}
	digestPath := filepath.Join(capDir, "ai-swarm", safeName+".digest.json")
	info, err := os.Stat(digestPath)
	if err != nil {
		t.Fatalf("stat persisted digest %s: %v", digestPath, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("persisted digest file permissions = %04o, want 0600", perm)
	}

	// Reload via fresh SwarmRunner instance (simulating process restart).
	runner2 := NewSwarmRunner(capDir, store, NewClient())
	reloaded, err := runner2.GetSavedBriefingDigest(caseID)
	if err != nil {
		t.Fatalf("reloaded GetSavedBriefingDigest error: %v", err)
	}
	if reloaded == nil {
		t.Fatal("expected non-nil reloaded digest")
	}
	if reloaded.ID != saved.ID || reloaded.CaseID != saved.CaseID || reloaded.Verdict != saved.Verdict {
		t.Fatalf("reloaded digest mismatch: got %+v, want %+v", reloaded, saved)
	}
	if len(reloaded.Conclusions) != len(saved.Conclusions) {
		t.Fatalf("reloaded conclusions len = %d, want %d", len(reloaded.Conclusions), len(saved.Conclusions))
	}

	// Verify Clone() returns an independent deep copy.
	cloned := reloaded.Clone()
	cloned.Conclusions[0].Point = "mutated"
	if reloaded.Conclusions[0].Point == "mutated" {
		t.Fatal("Clone() did not deep-copy Conclusions slice")
	}
}

func TestExecutiveDigestNormalizeHardCapAndCJKDedup(t *testing.T) {
	raw := &SwarmExecutiveDigest{
		CaseID:      "case-cjk",
		Round:       0,
		ProgressPct: 140,
		Verdict:     "🔥 综合进展正常",
		Conclusions: []SwarmDistilledPoint{
			{Category: "verified", Point: "已完成 libsec.so 签名函数定位与密钥提取"},
			{Category: "verified", Point: "已完成 libsec.so 签名函数定位与密钥提取（第2轮汇报）"},
			{Category: "breakthrough", Point: "动态抓包捕获 /v5/url 请求头参数"},
			{Category: "blocker", Point: "Frida 附加时触发反调试检测导致断开"},
			{Category: "next_action", Point: "注入反调试绕过脚本后复测签名一致性"},
			{Category: "breakthrough", Point: "纯 Python 算法脚本已完成本地单测"},
			{Category: "breakthrough", Point: "网关路由 /gw/v5 待部署验证"},
		},
	}

	norm := normalizeExecutiveDigest(raw, true, nil)
	if norm.Round != 1 {
		t.Fatalf("Round = %d, want 1", norm.Round)
	}
	if norm.ProgressPct != 100 {
		t.Fatalf("ProgressPct = %d, want 100", norm.ProgressPct)
	}
	if len(norm.Conclusions) != MaxDistilledConclusions {
		t.Fatalf("expected %d conclusions after CJK dedup + cap, got %d: %+v",
			MaxDistilledConclusions, len(norm.Conclusions), norm.Conclusions)
	}
	assertNoGraphicalEmojis(t, "CJK Verdict", norm.Verdict)
	if strings.Contains(norm.Conclusions[1].Point, "第2轮") {
		t.Fatalf("expected duplicate CJK point to be removed, got %+v", norm.Conclusions)
	}
}
