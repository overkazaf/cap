package wailsgui

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/pkgvault"
	"github.com/overkazaf/cap/internal/types"
	"github.com/overkazaf/cap/internal/workflow"
)

func TestPreflightSwarmLaunchHydratesActiveCaseAndMatchesVault(t *testing.T) {
	app := newTestAIAgentApp(t)

	// 1. Create an active stale Case matching the real-world UnCrackable bug.
	missingAPK := filepath.Join(t.TempDir(), "cap-weekend-demo", "UnCrackable-Level2.apk")
	staleCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "owasp.mstg.uncrackable2",
		PackageName: "owasp.mstg.uncrackable2",
		TargetAPK:   missingAPK,
		TargetSO:    "libfoo.so",
	})
	if err != nil {
		t.Fatalf("UpsertRECase(stale): %v", err)
	}
	if err := app.SetActiveRECase(staleCase.ID); err != nil {
		t.Fatalf("SetActiveRECase: %v", err)
	}

	// 2. Populate Package Vault: on-disk NetEase APK, off-disk dead NetEase APK, and unrelated WeChat APK.
	tmpDir := t.TempDir()
	neteaseSrc := filepath.Join(tmpDir, "NetEaseCloudMusic_9.1.apk")
	writePkgVaultTestAPK(t, neteaseSrc, "com.netease.cloudmusic", "NetEase CloudMusic")
	neteaseVault, err := app.ImportPackage(pkgvault.ImportRequest{
		FilePath:      neteaseSrc,
		Name:          "NetEase CloudMusic",
		Platform:      pkgvault.PlatformAndroid,
		CopyIntoVault: true,
	})
	if err != nil {
		t.Fatalf("ImportPackage(netease): %v", err)
	}

	deadNeteaseSrc := filepath.Join(tmpDir, "NetEaseCloudMusic_old.apk")
	writePkgVaultTestAPK(t, deadNeteaseSrc, "com.netease.cloudmusic", "NetEase CloudMusic Old")
	if _, err := app.ImportPackage(pkgvault.ImportRequest{
		FilePath:      deadNeteaseSrc,
		Name:          "NetEase CloudMusic Dead",
		Platform:      pkgvault.PlatformAndroid,
		CopyIntoVault: false,
	}); err != nil {
		t.Fatalf("ImportPackage(dead netease): %v", err)
	}
	if err := os.Remove(deadNeteaseSrc); err != nil {
		t.Fatalf("remove dead netease file: %v", err)
	}

	wechatSrc := filepath.Join(tmpDir, "WeChat_8.0.50.apk")
	writePkgVaultTestAPK(t, wechatSrc, "com.tencent.mm", "WeChat")
	if _, err := app.ImportPackage(pkgvault.ImportRequest{
		FilePath:      wechatSrc,
		Name:          "WeChat",
		Platform:      pkgvault.PlatformAndroid,
		CopyIntoVault: true,
	}); err != nil {
		t.Fatalf("ImportPackage(wechat): %v", err)
	}

	// 3. Call PreflightSwarmLaunch with empty CaseID/TargetAPK: must hydrate active Case + match Vault.
	res, err := app.PreflightSwarmLaunch(ai.PreflightLaunchRequest{
		Goal: "下载网易云音乐最新的apk包并分析它的音频下载接口",
	})
	if err != nil {
		t.Fatalf("PreflightSwarmLaunch: %v", err)
	}
	if res.Status != ai.PreflightStatusNeedsClarification || !res.Blocking {
		t.Fatalf("expected blocking needs_clarification, got status=%q blocking=%v issues=%+v", res.Status, res.Blocking, res.Issues)
	}
	if res.BoundTarget.CaseID != staleCase.ID || res.BoundTarget.ExistsOnDisk {
		t.Fatalf("unexpected BoundTarget: %+v", res.BoundTarget)
	}
	if res.SuggestedCaseName != "netease-cloudmusic" {
		t.Errorf("SuggestedCaseName = %q, want netease-cloudmusic", res.SuggestedCaseName)
	}

	issueCodes := make(map[string]string, len(res.Issues))
	for _, iss := range res.Issues {
		issueCodes[iss.Code] = iss.Severity
	}
	for _, want := range []string{
		ai.PreflightIssueTargetMissingOnDisk,
		ai.PreflightIssueTargetMismatch,
		ai.PreflightIssueAcquireNewPackage,
	} {
		if issueCodes[want] != ai.PreflightSeverityError {
			t.Errorf("missing error issue %q; got %+v", want, res.Issues)
		}
	}

	if len(res.VaultMatches) != 1 || res.VaultMatches[0].ID != neteaseVault.ID {
		t.Fatalf("VaultMatches = %+v, want single on-disk match %q", res.VaultMatches, neteaseVault.ID)
	}
	if len(res.SuggestedActions) == 0 || res.SuggestedActions[0].ID != ai.PreflightActionSelectVaultMatch ||
		!res.SuggestedActions[0].Recommended || res.SuggestedActions[0].PackageID != neteaseVault.ID {
		t.Fatalf("expected recommended select_vault_match for %q, got %+v", neteaseVault.ID, res.SuggestedActions)
	}

	// 4. Call PreflightSwarmLaunch selecting the matched Vault PackageID -> ready, non-blocking!
	readyRes, err := app.PreflightSwarmLaunch(ai.PreflightLaunchRequest{
		Goal:      "分析网易云音乐的音频下载接口",
		PackageID: neteaseVault.ID,
	})
	if err != nil {
		t.Fatalf("PreflightSwarmLaunch(selected vault pkg): %v", err)
	}
	if readyRes.Status != ai.PreflightStatusReady || readyRes.Blocking || len(readyRes.Issues) != 0 {
		t.Fatalf("expected ready with selected Vault package, got status=%q blocking=%v issues=%+v",
			readyRes.Status, readyRes.Blocking, readyRes.Issues)
	}
	if !readyRes.BoundTarget.ExistsOnDisk || readyRes.BoundTarget.PackageID != neteaseVault.ID {
		t.Fatalf("expected verified bound target for %q, got %+v", neteaseVault.ID, readyRes.BoundTarget)
	}
}

func TestPreflightSwarmLaunch_UnbindStaleTargetDoesNotRehydrate(t *testing.T) {
	app := newTestAIAgentApp(t)

	// 1. Create an active stale Case pointing at a missing APK on disk.
	missingAPK := filepath.Join(t.TempDir(), "cap-weekend-demo", "UnCrackable-Level2.apk")
	staleCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "owasp.mstg.uncrackable2",
		PackageName: "owasp.mstg.uncrackable2",
		TargetAPK:   missingAPK,
		TargetSO:    "libfoo.so",
	})
	if err != nil {
		t.Fatalf("UpsertRECase(stale): %v", err)
	}
	if err := app.SetActiveRECase(staleCase.ID); err != nil {
		t.Fatalf("SetActiveRECase: %v", err)
	}

	// Seed an on-disk NetEase APK in Package Vault.
	neteaseSrc := filepath.Join(t.TempDir(), "NetEaseCloudMusic_9.1.apk")
	writePkgVaultTestAPK(t, neteaseSrc, "com.netease.cloudmusic", "NetEase CloudMusic")
	neteaseVault, err := app.ImportPackage(pkgvault.ImportRequest{
		FilePath:      neteaseSrc,
		Name:          "NetEase CloudMusic",
		Platform:      pkgvault.PlatformAndroid,
		CopyIntoVault: true,
	})
	if err != nil {
		t.Fatalf("ImportPackage(netease): %v", err)
	}

	// 2. Explicit UnbindStaleTarget=true with pure research goal: must NOT re-hydrate stale APK/case
	//    and must pass as ready/non-blocking with zero issues.
	researchRes, err := app.PreflightSwarmLaunch(ai.PreflightLaunchRequest{
		Goal:              "调研常见音频加密和反调试方案",
		UnbindStaleTarget: true,
	})
	if err != nil {
		t.Fatalf("PreflightSwarmLaunch(unbind research): %v", err)
	}
	if researchRes.Status != ai.PreflightStatusReady || researchRes.Blocking || len(researchRes.Issues) != 0 {
		t.Fatalf("expected ready/non-blocking/0 issues after explicit unbind, got status=%q blocking=%v issues=%+v",
			researchRes.Status, researchRes.Blocking, researchRes.Issues)
	}
	if researchRes.BoundTarget.FilePath != "" || researchRes.BoundTarget.CaseID != "" ||
		researchRes.BoundTarget.CaseName != "" || researchRes.BoundTarget.CasePackageName != "" {
		t.Fatalf("expected empty BoundTarget after explicit unbind, got %+v", researchRes.BoundTarget)
	}

	// 3. Explicit UnbindStaleTarget=true even if caller leaves stale CaseID/Name/PackageName
	//    on the request while asking to analyze another app: must NOT trigger target_missing_on_disk
	//    or target_mismatch, and should still surface on-disk VaultMatches cleanly.
	unboundAnalyzeRes, err := app.PreflightSwarmLaunch(ai.PreflightLaunchRequest{
		Goal:              "分析网易云音乐的音频下载接口",
		CaseID:            staleCase.ID,
		CaseName:          staleCase.Name,
		CasePackageName:   staleCase.PackageName,
		TargetPlatform:    "android",
		UnbindStaleTarget: true,
	})
	if err != nil {
		t.Fatalf("PreflightSwarmLaunch(unbind analyze): %v", err)
	}
	if unboundAnalyzeRes.Blocking {
		t.Fatalf("explicitly unbound analysis should NOT block on stale case issues; got issues=%+v", unboundAnalyzeRes.Issues)
	}
	if unboundAnalyzeRes.BoundTarget.FilePath != "" || unboundAnalyzeRes.BoundTarget.CaseID != "" ||
		unboundAnalyzeRes.BoundTarget.CaseName != "" || unboundAnalyzeRes.BoundTarget.CasePackageName != "" {
		t.Fatalf("stale case fields leaked back into BoundTarget: %+v", unboundAnalyzeRes.BoundTarget)
	}
	for _, iss := range unboundAnalyzeRes.Issues {
		if iss.Code == ai.PreflightIssueTargetMissingOnDisk || iss.Code == ai.PreflightIssueTargetMismatch || iss.Code == ai.PreflightIssuePlatformMismatch {
			t.Fatalf("unexpected stale issue %q after explicit unbind: %+v", iss.Code, unboundAnalyzeRes.Issues)
		}
	}
	if len(unboundAnalyzeRes.VaultMatches) != 1 || unboundAnalyzeRes.VaultMatches[0].ID != neteaseVault.ID {
		t.Fatalf("expected NetEase VaultMatch %q after unbind, got %+v", neteaseVault.ID, unboundAnalyzeRes.VaultMatches)
	}

	// 4. Unbound cross-platform research goal with default toolbar TargetPlatform="android"
	//    must NOT emit a phantom platform_mismatch error.
	crossPlatRes, err := app.PreflightSwarmLaunch(ai.PreflightLaunchRequest{
		Goal:              "调研 iOS ipa 常见签名与反调试方案",
		TargetPlatform:    "android",
		UnbindStaleTarget: true,
	})
	if err != nil {
		t.Fatalf("PreflightSwarmLaunch(unbind cross-platform): %v", err)
	}
	if crossPlatRes.Blocking {
		t.Fatalf("unbound cross-platform research should not block; issues=%+v", crossPlatRes.Issues)
	}
	for _, iss := range crossPlatRes.Issues {
		if iss.Code == ai.PreflightIssuePlatformMismatch {
			t.Fatalf("phantom platform_mismatch emitted when no target is bound: %+v", crossPlatRes.Issues)
		}
	}
}

func newPreflightMockLLMServer(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var prompts []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var combined strings.Builder
		sysPrompt := ""
		for _, m := range body.Messages {
			if m.Role == "system" && sysPrompt == "" {
				sysPrompt = m.Content
			}
			combined.WriteString(m.Content)
			combined.WriteByte('\n')
		}
		mu.Lock()
		prompts = append(prompts, combined.String())
		mu.Unlock()

		role := detectSwarmRoleForGUITest(sysPrompt)
		writeResp := func(payload map[string]any) {
			raw, _ := json.Marshal(payload)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "chatcmpl-preflight-test",
				"choices": []map[string]any{
					{"index": 0, "message": map[string]any{"role": "assistant", "content": string(raw)}, "finish_reason": "stop"},
				},
				"usage": map[string]any{"prompt_tokens": 20, "completion_tokens": 15, "total_tokens": 35},
			})
		}

		if role == "synthesis" {
			writeResp(map[string]any{
				"executive_summary": "Pre-flight isolated run completed cleanly.",
				"phase_progress":    map[string]string{"static": "confirmed"},
				"overall_verdict":   "confirmed",
			})
			return
		}
		writeResp(map[string]any{
			"thought":      "Completed isolated analysis cleanly.",
			"plan":         "Finish",
			"action":       "finish",
			"summary":      "Clean isolated run.",
			"key_findings": []string{"clean run"},
			"verdict":      "confirmed",
			"confidence":   0.9,
		})
	}))

	getPrompts := func() []string {
		mu.Lock()
		defer mu.Unlock()
		cp := make([]string, len(prompts))
		copy(cp, prompts)
		return cp
	}
	return srv, getPrompts
}

func TestStartOneShotReverse_UnbindStaleTargetAndCreateFreshCase(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer func() {
		if app.aiMgr != nil {
			app.aiMgr.CancelAllSwarms()
		}
	}()

	intelClient, cleanupIntel := newOfflineTestIntelServers(t)
	defer cleanupIntel()
	app.SetIntelClient(intelClient)

	mockLLM, getPrompts := newPreflightMockLLMServer(t)
	defer mockLLM.Close()

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "p-preflight-oneshot",
		Name:     "PreflightOneShotMock",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  mockLLM.URL,
		APIKey:   "test-key",
		Model:    "mock-model",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	if err := app.SetActiveAIProfile("p-preflight-oneshot"); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}

	// Create old unrelated stale Case with missing UnCrackable APK and a distinctive artifact.
	staleAPK := filepath.Join(t.TempDir(), "cap-weekend-demo", "UnCrackable-Level2.apk")
	staleCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "owasp.mstg.uncrackable2",
		PackageName: "owasp.mstg.uncrackable2",
		TargetAPK:   staleAPK,
		TargetSO:    "libfoo.so",
	})
	if err != nil {
		t.Fatalf("UpsertRECase(stale): %v", err)
	}
	if _, err := app.UpsertREArtifact(staleCase.ID, notes.UpsertArtifactRequest{
		Kind:  notes.ArtifactKindSecret,
		Label: "stale-secret",
		Value: "UNCRACKABLE_OLD_SECRET_MARKER",
	}); err != nil {
		t.Fatalf("UpsertREArtifact: %v", err)
	}
	if err := app.SetActiveRECase(staleCase.ID); err != nil {
		t.Fatalf("SetActiveRECase: %v", err)
	}
	// Seed a stale captured HTTP flow belonging to the old case to verify defense-in-depth FlowID isolation.
	if app.store != nil {
		if err := app.store.SaveFlow(&types.Flow{
			ID:     "stale-flow-uncrackable",
			Method: "POST",
			Host:   "stale-uncrackable.example",
			Path:   "/v1/old-secret",
			URL:    "https://stale-uncrackable.example/v1/old-secret",
			Status: 200,
		}); err != nil {
			t.Fatalf("SaveFlow(stale): %v", err)
		}
	}

	// A. CreateFreshCase + UnbindStaleTarget while stale fields (including stale FlowID) are still passed on request.
	started, err := app.StartOneShotReverse(ai.OneShotReverseRequest{
		CaseID:            staleCase.ID,
		Goal:              "分析网易云音乐的音频下载接口",
		TargetAPK:         staleAPK,
		PackageName:       "owasp.mstg.uncrackable2",
		TargetSO:          "libfoo.so",
		FlowID:            "stale-flow-uncrackable",
		UnbindStaleTarget: true,
		CreateFreshCase:   true,
		FreshCaseName:     "netease-cloudmusic",
		IntelPolicy:       &ai.SwarmIntelPolicy{Enabled: false},
	})
	if err != nil {
		t.Fatalf("StartOneShotReverse(fresh+unbind): %v", err)
	}
	if !app.waitAISwarm(started.CaseID, 15*time.Second) {
		t.Fatalf("timed out waiting for fresh One-Shot run %q", started.CaseID)
	}
	if started.CaseID == staleCase.ID {
		t.Fatalf("expected brand-new CaseID != staleCase.ID (%q)", staleCase.ID)
	}
	if started.TargetAPK != "" || started.PackageName != "" || started.TargetSO != "" {
		t.Fatalf("expected stale target fields cleared on fresh session, got apk=%q pkg=%q so=%q",
			started.TargetAPK, started.PackageName, started.TargetSO)
	}

	freshCase, err := app.GetRECase(started.CaseID)
	if err != nil {
		t.Fatalf("GetRECase(fresh): %v", err)
	}
	if freshCase.Name != "netease-cloudmusic" || freshCase.TargetAPK != "" || freshCase.PackageName != "" {
		t.Fatalf("unexpected fresh case metadata: %+v", freshCase)
	}

	// Verify old Case remained completely untouched!
	oldAfter, err := app.GetRECase(staleCase.ID)
	if err != nil {
		t.Fatalf("GetRECase(stale): %v", err)
	}
	if oldAfter.TargetAPK != staleAPK || oldAfter.PackageName != "owasp.mstg.uncrackable2" {
		t.Fatalf("old case was unexpectedly mutated: %+v", oldAfter)
	}

	// Verify ZERO stale strings ever reached any LLM prompt!
	freshPrompts := getPrompts()
	if len(freshPrompts) == 0 {
		t.Fatal("expected mock LLM server to receive prompts for fresh One-Shot run")
	}
	for _, p := range freshPrompts {
		for _, forbidden := range []string{"UnCrackable-Level2.apk", "owasp.mstg.uncrackable2", "UNCRACKABLE_OLD_SECRET_MARKER", "stale-uncrackable.example", "stale-flow-uncrackable"} {
			if strings.Contains(p, forbidden) {
				t.Fatalf("stale marker %q leaked into LLM prompt!", forbidden)
			}
		}
	}

	// B. CreateFreshCase + UnbindStaleTarget with a brand-new verified Vault PackageID.
	if err := app.SetActiveRECase(staleCase.ID); err != nil {
		t.Fatalf("SetActiveRECase(stale): %v", err)
	}
	neteaseSrc := filepath.Join(t.TempDir(), "NetEaseCloudMusic_9.1.apk")
	writePkgVaultTestAPK(t, neteaseSrc, "com.netease.cloudmusic", "NetEase CloudMusic")
	neteaseVault, err := app.ImportPackage(pkgvault.ImportRequest{
		FilePath:      neteaseSrc,
		Name:          "NetEase CloudMusic",
		Platform:      pkgvault.PlatformAndroid,
		CopyIntoVault: true,
	})
	if err != nil {
		t.Fatalf("ImportPackage(netease): %v", err)
	}

	startedWithNewPkg, err := app.StartOneShotReverse(ai.OneShotReverseRequest{
		CaseID:            staleCase.ID,
		Goal:              "分析网易云音乐的音频下载接口",
		PackageID:         neteaseVault.ID,
		UnbindStaleTarget: true,
		CreateFreshCase:   true,
		IntelPolicy:       &ai.SwarmIntelPolicy{Enabled: false},
	})
	if err != nil {
		t.Fatalf("StartOneShotReverse(fresh+new pkg): %v", err)
	}
	if !app.waitAISwarm(startedWithNewPkg.CaseID, 15*time.Second) {
		t.Fatalf("timed out waiting for fresh+newPkg run %q", startedWithNewPkg.CaseID)
	}
	if startedWithNewPkg.CaseID == staleCase.ID || startedWithNewPkg.CaseID == started.CaseID {
		t.Fatalf("expected another distinct fresh CaseID, got %q", startedWithNewPkg.CaseID)
	}
	if startedWithNewPkg.TargetAPK != neteaseVault.FilePath {
		t.Fatalf("expected verified replacement TargetAPK %q, got %q", neteaseVault.FilePath, startedWithNewPkg.TargetAPK)
	}
	if startedWithNewPkg.PackageName != "com.netease.cloudmusic" {
		t.Fatalf("expected PackageName com.netease.cloudmusic, got %q", startedWithNewPkg.PackageName)
	}

	// C. UnbindStaleTarget WITHOUT CreateFreshCase on the stale Case: must NOT re-hydrate stale target/context/flow!
	beforePrompts := len(getPrompts())
	startedUnbindOnly, err := app.StartOneShotReverse(ai.OneShotReverseRequest{
		CaseID:            staleCase.ID,
		Goal:              "调研音频加密常见方案",
		TargetAPK:         staleAPK,
		FlowID:            "stale-flow-uncrackable",
		UnbindStaleTarget: true,
		CreateFreshCase:   false,
		IntelPolicy:       &ai.SwarmIntelPolicy{Enabled: false},
	})
	if err != nil {
		t.Fatalf("StartOneShotReverse(unbind only): %v", err)
	}
	if !app.waitAISwarm(startedUnbindOnly.CaseID, 15*time.Second) {
		t.Fatalf("timed out waiting for unbind-only run")
	}
	if startedUnbindOnly.TargetAPK != "" || startedUnbindOnly.PackageName != "" {
		t.Fatalf("unbind-only session inherited stale target: apk=%q pkg=%q",
			startedUnbindOnly.TargetAPK, startedUnbindOnly.PackageName)
	}
	unbindPrompts := getPrompts()[beforePrompts:]
	if len(unbindPrompts) == 0 {
		t.Fatal("expected mock LLM server to receive prompts for unbind-only One-Shot run")
	}
	for _, p := range unbindPrompts {
		for _, forbidden := range []string{"UnCrackable-Level2.apk", "owasp.mstg.uncrackable2", "UNCRACKABLE_OLD_SECRET_MARKER", "stale-uncrackable.example", "stale-flow-uncrackable"} {
			if strings.Contains(p, forbidden) {
				t.Fatalf("stale marker %q leaked into unbind-only LLM prompt!", forbidden)
			}
		}
	}
}

func TestStartAISwarm_UnbindStaleTargetAndCreateFreshCase(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer func() {
		if app.aiMgr != nil {
			app.aiMgr.CancelAllSwarms()
		}
	}()

	mockLLM, getPrompts := newPreflightMockLLMServer(t)
	defer mockLLM.Close()

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "p-preflight-swarm",
		Name:     "PreflightSwarmMock",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  mockLLM.URL,
		APIKey:   "test-key",
		Model:    "mock-model",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	if err := app.SetActiveAIProfile("p-preflight-swarm"); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}

	staleAPK := filepath.Join(t.TempDir(), "cap-weekend-demo", "UnCrackable-Level2.apk")
	staleCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "owasp.mstg.uncrackable2",
		PackageName: "owasp.mstg.uncrackable2",
		TargetAPK:   staleAPK,
		TargetSO:    "libfoo.so",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}
	if err := app.SetActiveRECase(staleCase.ID); err != nil {
		t.Fatalf("SetActiveRECase: %v", err)
	}

	// 1. StartAISwarm with CreateFreshCase + UnbindStaleTarget.
	sess, err := app.StartAISwarm(ai.SwarmRunRequest{
		CaseID:            staleCase.ID,
		Goal:              "分析网易云音乐接口协议",
		Roles:             []string{ai.SwarmRoleStatic},
		TargetAPK:         staleAPK,
		PackageName:       "owasp.mstg.uncrackable2",
		TargetSO:          "libfoo.so",
		UnbindStaleTarget: true,
		CreateFreshCase:   true,
		FreshCaseName:     "fresh-swarm-case",
	})
	if err != nil {
		t.Fatalf("StartAISwarm(fresh+unbind): %v", err)
	}
	if !app.waitAISwarm(sess.CaseID, 15*time.Second) {
		t.Fatalf("timed out waiting for StartAISwarm(fresh+unbind)")
	}
	if sess.CaseID == staleCase.ID {
		t.Fatalf("expected new CaseID != %q", staleCase.ID)
	}
	if sess.CaseName != "fresh-swarm-case" || sess.TargetAPK != "" || sess.PackageName != "" || sess.TargetSO != "" {
		t.Fatalf("unexpected fresh swarm session bindings: caseName=%q apk=%q pkg=%q so=%q",
			sess.CaseName, sess.TargetAPK, sess.PackageName, sess.TargetSO)
	}
	freshSwarmPrompts := getPrompts()
	if len(freshSwarmPrompts) == 0 {
		t.Fatal("expected mock LLM server to receive prompts for fresh StartAISwarm run")
	}
	for _, p := range freshSwarmPrompts {
		if strings.Contains(p, "UnCrackable-Level2.apk") || strings.Contains(p, "owasp.mstg.uncrackable2") {
			t.Fatalf("stale target leaked into StartAISwarm prompt!")
		}
	}

	// 2. StartAISwarm with UnbindStaleTarget=true and CreateFreshCase=false against staleCase.
	before := len(getPrompts())
	sess2, err := app.StartAISwarm(ai.SwarmRunRequest{
		CaseID:            staleCase.ID,
		Goal:              "研究常见签名算法",
		Roles:             []string{ai.SwarmRoleStatic},
		UnbindStaleTarget: true,
	})
	if err != nil {
		t.Fatalf("StartAISwarm(unbind only): %v", err)
	}
	if !app.waitAISwarm(sess2.CaseID, 15*time.Second) {
		t.Fatalf("timed out waiting for StartAISwarm(unbind only)")
	}
	if sess2.TargetAPK != "" || sess2.PackageName != "" || sess2.TargetSO != "" {
		t.Fatalf("expected empty target fields on unbind-only StartAISwarm, got apk=%q pkg=%q so=%q",
			sess2.TargetAPK, sess2.PackageName, sess2.TargetSO)
	}
	unbindSwarmPrompts := getPrompts()[before:]
	if len(unbindSwarmPrompts) == 0 {
		t.Fatal("expected mock LLM server to receive prompts for unbind-only StartAISwarm run")
	}
	for _, p := range unbindSwarmPrompts {
		if strings.Contains(p, "UnCrackable-Level2.apk") || strings.Contains(p, "owasp.mstg.uncrackable2") {
			t.Fatalf("stale target leaked into unbind-only StartAISwarm prompt!")
		}
	}

	// 3. StartAISwarm with PackageID + CreateFreshCase + UnbindStaleTarget resolves Vault package cleanly.
	neteaseSrc := filepath.Join(t.TempDir(), "NetEaseSwarm_9.2.apk")
	writePkgVaultTestAPK(t, neteaseSrc, "com.netease.cloudmusic", "NetEase CloudMusic")
	neteaseVault, err := app.ImportPackage(pkgvault.ImportRequest{
		FilePath:      neteaseSrc,
		Name:          "NetEase CloudMusic",
		Platform:      pkgvault.PlatformAndroid,
		CopyIntoVault: true,
	})
	if err != nil {
		t.Fatalf("ImportPackage(netease): %v", err)
	}
	sess3, err := app.StartAISwarm(ai.SwarmRunRequest{
		CaseID:            staleCase.ID,
		Goal:              "分析网易云音乐的音频下载接口",
		Roles:             []string{ai.SwarmRoleStatic},
		PackageID:         neteaseVault.ID,
		UnbindStaleTarget: true,
		CreateFreshCase:   true,
		FreshCaseName:     "netease-swarm-vault",
	})
	if err != nil {
		t.Fatalf("StartAISwarm(vault pkg + fresh): %v", err)
	}
	if !app.waitAISwarm(sess3.CaseID, 15*time.Second) {
		t.Fatalf("timed out waiting for StartAISwarm(vault pkg + fresh)")
	}
	if sess3.CaseID == staleCase.ID || sess3.CaseName != "netease-swarm-vault" {
		t.Fatalf("expected fresh case netease-swarm-vault, got id=%q name=%q", sess3.CaseID, sess3.CaseName)
	}
	if sess3.TargetAPK != neteaseVault.FilePath || sess3.PackageName != "com.netease.cloudmusic" {
		t.Fatalf("expected resolved vault package on StartAISwarm, got apk=%q pkg=%q", sess3.TargetAPK, sess3.PackageName)
	}
}

func startLocalPreflightDiscoveryServer(t *testing.T, handler http.Handler) (string, func(context.Context, string, string) (net.Conn, error)) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	addr := srv.Listener.Addr().String()
	probe, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
	if err == nil {
		_ = probe.Close()
		return srv.URL, nil
	}

	// Fallback in-memory pipe listener when OS sandbox blocks loopback connect(2).
	connCh := make(chan net.Conn, 16)
	closedCh := make(chan struct{})
	var closeOnce sync.Once
	pl := &preflightPipeListener{ch: connCh, closed: closedCh, once: &closeOnce, addr: srv.Listener.Addr()}
	pipeSrv := &http.Server{Handler: handler}
	go func() { _ = pipeSrv.Serve(pl) }()
	t.Cleanup(func() {
		_ = pipeSrv.Close()
		_ = pl.Close()
	})
	return srv.URL, func(ctx context.Context, _, target string) (net.Conn, error) {
		if target != addr {
			return nil, fmt.Errorf("unexpected dial target %q (want %q)", target, addr)
		}
		return pl.DialContext(ctx)
	}
}

type preflightPipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   *sync.Once
	addr   net.Addr
}

func (l *preflightPipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *preflightPipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *preflightPipeListener) Addr() net.Addr { return l.addr }

func (l *preflightPipeListener) DialContext(ctx context.Context) (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case l.ch <- c2:
		return c1, nil
	case <-l.closed:
		_ = c1.Close()
		_ = c2.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = c1.Close()
		_ = c2.Close()
		return nil, ctx.Err()
	}
}

func TestPreflightSwarmLaunch_FastADBDeviceMatchAndTimeoutIsolation(t *testing.T) {
	app := newTestAIAgentApp(t)
	mgr, err := app.ensurePkgVault()
	if err != nil {
		t.Fatalf("ensurePkgVault: %v", err)
	}

	// 1. Mock connected ADB device with NetEase CloudMusic installed (and empty Vault).
	var adbCalls atomic.Int32
	mgr.SetADBRunner(func(ctx context.Context, args ...string) (string, error) {
		adbCalls.Add(1)
		joined := strings.Join(args, " ")
		switch joined {
		case "devices -l":
			return "List of devices attached\nemulator-5554 device product:sdk_gphone64_arm64 model:Pixel_8_Pro device:emu64a transport_id:1\n", nil
		case "-s emulator-5554 shell pm list packages -f":
			return "package:/data/app/~~abc==/com.netease.cloudmusic-xyz==/base.apk=com.netease.cloudmusic\n" +
				"package:/data/app/~~abc==/com.tencent.mm-xyz==/base.apk=com.tencent.mm\n", nil
		default:
			return "", fmt.Errorf("unexpected adb command: %v", args)
		}
	})

	res, err := app.PreflightSwarmLaunch(ai.PreflightLaunchRequest{
		Goal: "下载网易云音乐最新的apk包并分析它的音频下载接口",
	})
	if err != nil {
		t.Fatalf("PreflightSwarmLaunch(device match): %v", err)
	}
	if res.Status != ai.PreflightStatusNeedsClarification {
		t.Fatalf("Status = %q, want needs_clarification", res.Status)
	}
	if len(res.DeviceMatches) != 1 {
		t.Fatalf("expected 1 device match, got %+v", res.DeviceMatches)
	}
	dm := res.DeviceMatches[0]
	if dm.DeviceSerial != "emulator-5554" || dm.DeviceModel != "Pixel 8 Pro" || dm.PackageName != "com.netease.cloudmusic" || dm.Score < 95 {
		t.Fatalf("unexpected DeviceMatch: %+v", dm)
	}
	foundPull := false
	for _, act := range res.SuggestedActions {
		if act.ID == ai.PreflightActionPullDeviceMatch {
			foundPull = true
			if !act.Recommended || act.LabelKey != "preflight.actions.pullDeviceMatch" ||
				act.PackageName != "com.netease.cloudmusic" || act.DeviceSerial != "emulator-5554" || act.Platform != "android" {
				t.Fatalf("unexpected pull_device_match action: %+v", act)
			}
		}
	}
	if !foundPull {
		t.Fatalf("expected pull_device_match in SuggestedActions: %+v", res.SuggestedActions)
	}

	// 2. Non-Android platform (iOS) must skip ADB device check completely.
	beforeCalls := adbCalls.Load()
	resIOS, err := app.PreflightSwarmLaunch(ai.PreflightLaunchRequest{
		Goal: "下载网易云音乐最新的 iOS ipa 包并分析音频接口",
	})
	if err != nil {
		t.Fatalf("PreflightSwarmLaunch(ios): %v", err)
	}
	if adbCalls.Load() != beforeCalls {
		t.Fatalf("expected ADB lookup skipped for iOS request, calls went %d -> %d", beforeCalls, adbCalls.Load())
	}
	if len(resIOS.DeviceMatches) != 0 {
		t.Fatalf("expected 0 device matches for iOS request, got %+v", resIOS.DeviceMatches)
	}

	// 3. Stalled ADB command must respect strict bounded timeout without stalling or erroring.
	preflightTestHooksMu.Lock()
	origTimeout := preflightADBMatchTimeout
	preflightADBMatchTimeout = 120 * time.Millisecond
	preflightTestHooksMu.Unlock()
	defer func() {
		preflightTestHooksMu.Lock()
		preflightADBMatchTimeout = origTimeout
		preflightTestHooksMu.Unlock()
	}()

	mgr.SetADBRunner(func(ctx context.Context, args ...string) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	})

	start := time.Now()
	resTimeout, err := app.PreflightSwarmLaunch(ai.PreflightLaunchRequest{
		Goal: "下载网易云音乐最新的apk包并分析它的音频下载接口",
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("PreflightSwarmLaunch(stalled adb) returned error: %v", err)
	}
	if elapsed > 1*time.Second {
		t.Fatalf("PreflightSwarmLaunch stalled for %v on hung ADB", elapsed)
	}
	if len(resTimeout.DeviceMatches) != 0 {
		t.Fatalf("expected 0 device matches on timeout, got %+v", resTimeout.DeviceMatches)
	}
}

func TestDiscoverPackageSourcesRPC_WiringAndSSRFDefault(t *testing.T) {
	app := newTestAIAgentApp(t)
	mgr, err := app.ensurePkgVault()
	if err != nil {
		t.Fatalf("ensurePkgVault: %v", err)
	}

	// 1. Default AllowLoopback=false must block loopback URLs in DiscoverPackageSources RPC!
	ssrfRes, err := app.DiscoverPackageSources(pkgvault.SourceDiscoveryRequest{
		PageURL:       "http://127.0.0.1:8080/internal-secret.apk",
		IncludeGitHub: boolPtrGUI(false),
		IncludeFDroid: boolPtrGUI(false),
		IncludeDevice: boolPtrGUI(false),
	})
	if err != nil {
		t.Fatalf("DiscoverPackageSources(ssrf default): %v", err)
	}
	if len(ssrfRes.Candidates) != 0 || len(ssrfRes.Warnings) == 0 {
		t.Fatalf("expected loopback URL blocked by default, got cands=%+v warnings=%v", ssrfRes.Candidates, ssrfRes.Warnings)
	}

	// 2. Wire settings["github_token"] + mock ADB device + local mock GitHub/F-Droid/landing server.
	app.mu.Lock()
	if app.settings == nil {
		app.settings = map[string]string{}
	}
	app.settings["github_token"] = "gui-settings-token"
	app.mu.Unlock()

	mgr.SetADBRunner(func(ctx context.Context, args ...string) (string, error) {
		switch strings.Join(args, " ") {
		case "devices -l":
			return "List of devices attached\nR5CR-GUI device model:Pixel_9 transport_id:1\n", nil
		case "-s R5CR-GUI shell pm list packages -f":
			return "package:/data/app/com.termux/base.apk=com.termux\n", nil
		default:
			return "", fmt.Errorf("unexpected adb args: %v", args)
		}
	})

	var sawAuthHeader atomic.Value
	var srvURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/search/repositories", func(w http.ResponseWriter, r *http.Request) {
		sawAuthHeader.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{
				{
					"full_name":        "termux/termux-app",
					"name":             "termux",
					"description":      "Android terminal",
					"html_url":         "https://github.com/termux/termux-app",
					"stargazers_count": 30000,
				},
			},
		})
	})
	mux.HandleFunc("/repos/termux/termux-app/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v0.118.1",
			"html_url": "https://github.com/termux/termux-app/releases/tag/v0.118.1",
			"assets": []map[string]any{
				{
					"name":                 "termux-v0.118.1-arm64-v8a.apk",
					"size":                 20480000,
					"browser_download_url": srvURL + "/dl/termux-v0.118.1-arm64-v8a.apk",
				},
			},
		})
	})
	mux.HandleFunc("/api/search_apps", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"apps": []map[string]any{
				{"name": "Termux", "summary": "Terminal emulator", "url": "https://f-droid.org/en/packages/com.termux/"},
			},
		})
	})
	mux.HandleFunc("/api/v1/packages/com.termux", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"packageName":          "com.termux",
			"suggestedVersionCode": 118,
			"packages":             []map[string]any{{"versionName": "0.118.0", "versionCode": 118}},
		})
	})

	urlStr, dialFn := startLocalPreflightDiscoveryServer(t, mux)
	srvURL = urlStr

	preflightTestHooksMu.Lock()
	origOverride := discoverPackageSourcesOptsFn
	discoverPackageSourcesOptsFn = func(_ *App, base pkgvault.SourceDiscoveryOptions) pkgvault.SourceDiscoveryOptions {
		base.GitHubAPIBase = srvURL
		base.FDroidAPIBase = srvURL
		base.FDroidSearchBase = srvURL
		base.AllowLoopback = true
		base.DialContext = dialFn
		return base
	}
	preflightTestHooksMu.Unlock()
	defer func() {
		preflightTestHooksMu.Lock()
		discoverPackageSourcesOptsFn = origOverride
		preflightTestHooksMu.Unlock()
	}()

	res, err := app.DiscoverPackageSources(pkgvault.SourceDiscoveryRequest{
		Query:    "termux",
		Targets:  []string{"termux"},
		Platform: "android",
	})
	if err != nil {
		t.Fatalf("DiscoverPackageSources: %v", err)
	}
	if auth, _ := sawAuthHeader.Load().(string); auth != "Bearer gui-settings-token" {
		t.Errorf("GitHub Authorization header = %q, want Bearer gui-settings-token", auth)
	}
	if len(res.Candidates) != 3 {
		t.Fatalf("expected 3 candidates (adb_device + github_release + fdroid), got %d: %+v", len(res.Candidates), res.Candidates)
	}
	if res.Candidates[0].SourceKind != pkgvault.DiscoverySourceADBDevice || res.Candidates[0].DeviceSerial != "R5CR-GUI" {
		t.Fatalf("expected ADB device candidate #1, got %+v", res.Candidates[0])
	}
	kinds := map[string]bool{}
	for _, c := range res.Candidates {
		kinds[c.SourceKind] = true
	}
	for _, want := range []string{pkgvault.DiscoverySourceADBDevice, pkgvault.DiscoverySourceGitHubRelease, pkgvault.DiscoverySourceFDroid} {
		if !kinds[want] {
			t.Errorf("missing expected source_kind %q in %+v", want, res.Candidates)
		}
	}
}

func TestDiscoverPackageSourcesRPC_WiresSettingsOutboundProxyAndFDroidMirror(t *testing.T) {
	app := newTestAIAgentApp(t)
	app.mu.Lock()
	if app.settings == nil {
		app.settings = map[string]string{}
	}
	app.settings["ai_proxy"] = "http://127.0.0.1:1080"
	app.mu.Unlock()
	if got := app.configuredOutboundProxyURL(); got != "http://127.0.0.1:1080" {
		t.Fatalf("configuredOutboundProxyURL(ai_proxy) = %q, want http://127.0.0.1:1080", got)
	}

	app.mu.Lock()
	app.settings["upstream_proxy"] = "http://127.0.0.1:7891"
	app.mu.Unlock()
	if got := app.configuredOutboundProxyURL(); got != "http://127.0.0.1:7891" {
		t.Fatalf("configuredOutboundProxyURL(upstream_proxy) = %q, want http://127.0.0.1:7891", got)
	}

	app.mu.Lock()
	app.settings["outbound_proxy"] = "http://127.0.0.1:7890"
	app.settings["fdroid_mirror"] = "https://mirrors.example.test/fdroid"
	app.mu.Unlock()
	if got := app.configuredOutboundProxyURL(); got != "http://127.0.0.1:7890" {
		t.Fatalf("configuredOutboundProxyURL(outbound_proxy) = %q, want http://127.0.0.1:7890", got)
	}

	var capturedOpts pkgvault.SourceDiscoveryOptions
	preflightTestHooksMu.Lock()
	origOverride := discoverPackageSourcesOptsFn
	discoverPackageSourcesOptsFn = func(_ *App, base pkgvault.SourceDiscoveryOptions) pkgvault.SourceDiscoveryOptions {
		capturedOpts = base
		return base
	}
	preflightTestHooksMu.Unlock()
	defer func() {
		preflightTestHooksMu.Lock()
		discoverPackageSourcesOptsFn = origOverride
		preflightTestHooksMu.Unlock()
	}()

	_, err := app.DiscoverPackageSources(pkgvault.SourceDiscoveryRequest{
		Query:         "",
		IncludeGitHub: boolPtrGUI(false),
		IncludeFDroid: boolPtrGUI(false),
		IncludeDevice: boolPtrGUI(false),
	})
	if err != nil {
		t.Fatalf("DiscoverPackageSources: %v", err)
	}
	if capturedOpts.ProxyURL != "http://127.0.0.1:7890" {
		t.Errorf("SourceDiscoveryOptions.ProxyURL = %q, want http://127.0.0.1:7890", capturedOpts.ProxyURL)
	}
	if capturedOpts.FDroidMirrorBase != "https://mirrors.example.test/fdroid" {
		t.Errorf("SourceDiscoveryOptions.FDroidMirrorBase = %q, want https://mirrors.example.test/fdroid", capturedOpts.FDroidMirrorBase)
	}
	if capturedOpts.AllowLoopback {
		t.Errorf("SourceDiscoveryOptions.AllowLoopback = true, want false")
	}
}

func boolPtrGUI(v bool) *bool { return &v }

func TestPreflightSwarmLaunchDetectedPlatformAndRecommendedWorkflow(t *testing.T) {
	app := newTestAIAgentApp(t)
	tmpDir := t.TempDir()

	makeFile := func(name string) string {
		p := filepath.Join(tmpDir, name)
		if err := os.WriteFile(p, []byte("dummy-binary"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}

	winExe := makeFile("ClientWin.exe")
	macDmg := makeFile("ClientMac.dmg")
	iosIpa := makeFile("ClientIOS.ipa")
	miniPkg := makeFile("mini.wxapkg")
	webHar := makeFile("capture.har")
	andApk := makeFile("app.apk")

	cases := []struct {
		name         string
		req          ai.PreflightLaunchRequest
		wantPlatform string
		wantWFID     string
	}{
		{
			name: "windows goal cue",
			req: ai.PreflightLaunchRequest{
				Goal:              "分析 Windows PC端 exe 客户端登录签名",
				UnbindStaleTarget: true,
			},
			wantPlatform: "windows",
			wantWFID:     workflow.PresetDesktopPEASAR,
		},
		{
			name: "windows bound exe fallback",
			req: ai.PreflightLaunchRequest{
				Goal:       "分析登录签名算法",
				TargetPath: winExe,
			},
			wantPlatform: "windows",
			wantWFID:     workflow.PresetDesktopPEASAR,
		},
		{
			name: "macos bound dmg fallback",
			req: ai.PreflightLaunchRequest{
				Goal:       "还原请求加密逻辑",
				TargetPath: macDmg,
			},
			wantPlatform: "macos",
			wantWFID:     workflow.PresetDesktopPEASAR,
		},
		{
			name: "macos zh 苹果电脑客户端签名",
			req: ai.PreflightLaunchRequest{
				Goal:              "分析苹果电脑客户端签名",
				UnbindStaleTarget: true,
			},
			wantPlatform: "macos",
			wantWFID:     workflow.PresetDesktopPEASAR,
		},
		{
			name: "macos mach-o swift goal cue",
			req: ai.PreflightLaunchRequest{
				Goal:              "分析 macOS Mach-O / Swift 签名",
				UnbindStaleTarget: true,
			},
			wantPlatform: "macos",
			wantWFID:     workflow.PresetDesktopPEASAR,
		},
		{
			name: "ios goal cue",
			req: ai.PreflightLaunchRequest{
				Goal:              "逆向苹果版 iOS Swift 接口签名",
				UnbindStaleTarget: true,
			},
			wantPlatform: "ios",
			wantWFID:     workflow.PresetIOSMachOProtocol,
		},
		{
			name: "ios bound ipa fallback",
			req: ai.PreflightLaunchRequest{
				Goal:       "还原登录接口协议",
				TargetPath: iosIpa,
			},
			wantPlatform: "ios",
			wantWFID:     workflow.PresetIOSMachOProtocol,
		},
		{
			name: "miniapp goal cue",
			req: ai.PreflightLaunchRequest{
				Goal:              "解包微信小程序 wxapkg 还原签名",
				UnbindStaleTarget: true,
			},
			wantPlatform: "miniapp",
			wantWFID:     workflow.PresetMiniAppWXAPKG,
		},
		{
			name: "miniapp bound wxapkg fallback",
			req: ai.PreflightLaunchRequest{
				Goal:       "分析接口参数加密",
				TargetPath: miniPkg,
			},
			wantPlatform: "miniapp",
			wantWFID:     workflow.PresetMiniAppWXAPKG,
		},
		{
			name: "web goal cue",
			req: ai.PreflightLaunchRequest{
				Goal:              "分析网页版 H5 webpack js逆向 签名",
				UnbindStaleTarget: true,
			},
			wantPlatform: "web",
			wantWFID:     workflow.PresetTrafficProtocolDirect,
		},
		{
			name: "web bound har fallback",
			req: ai.PreflightLaunchRequest{
				Goal:       "分析接口签名算法",
				TargetPath: webHar,
			},
			wantPlatform: "web",
			wantWFID:     workflow.PresetTrafficProtocolDirect,
		},
		{
			name: "android bound apk fallback",
			req: ai.PreflightLaunchRequest{
				Goal:       "还原登录签名参数",
				TargetPath: andApk,
			},
			wantPlatform: "android",
			wantWFID:     workflow.PresetAndroidOneShotSign,
		},
		{
			name: "android hardened goal cue",
			req: ai.PreflightLaunchRequest{
				Goal:       "这个安卓 APK 有 VMP 加固，需要 Frida hook 和 Unidbg 还原签名",
				TargetPath: andApk,
			},
			wantPlatform: "android",
			wantWFID:     workflow.PresetAndroidHardenedHybrid,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := app.PreflightSwarmLaunch(tc.req)
			if err != nil {
				t.Fatalf("PreflightSwarmLaunch: %v", err)
			}
			if res.Intent.DetectedPlatform != tc.wantPlatform {
				t.Errorf("DetectedPlatform = %q, want %q", res.Intent.DetectedPlatform, tc.wantPlatform)
			}
			if res.Intent.RecommendedWorkflowID != tc.wantWFID {
				t.Errorf("RecommendedWorkflowID = %q, want %q", res.Intent.RecommendedWorkflowID, tc.wantWFID)
			}
			if strings.TrimSpace(res.Intent.RecommendedWorkflowName) == "" {
				t.Errorf("expected non-empty RecommendedWorkflowName")
			}
		})
	}
}
