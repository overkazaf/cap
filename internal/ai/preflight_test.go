package ai

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func hasIssueCode(issues []PreflightIssue, code, wantSeverity string) bool {
	for _, iss := range issues {
		if iss.Code == code {
			if wantSeverity == "" || iss.Severity == wantSeverity {
				return true
			}
		}
	}
	return false
}

func findPreflightAction(actions []PreflightAction, id string) (PreflightAction, bool) {
	for _, act := range actions {
		if act.ID == id {
			return act, true
		}
	}
	return PreflightAction{}, false
}

func TestPreflightExactScreenshotBug_MissingStaleAPKAndDownloadNewApp(t *testing.T) {
	missingPath := filepath.Join(t.TempDir(), "cap-weekend-demo", "UnCrackable-Level2.apk")

	res := EvaluateSwarmPreflight(PreflightLaunchRequest{
		Goal:            "下载网易云音乐最新的apk包并分析它的音频下载接口",
		TargetAPK:       missingPath,
		CaseID:          "case-uncrackable2",
		CaseName:        "owasp.mstg.uncrackable2",
		CasePackageName: "owasp.mstg.uncrackable2",
		ExecutionMode:   SwarmExecOneShot,
	}, nil)

	if res.Status != PreflightStatusNeedsClarification {
		t.Fatalf("Status = %q, want %q", res.Status, PreflightStatusNeedsClarification)
	}
	if !res.Blocking {
		t.Fatalf("Blocking = false, want true")
	}
	if res.BoundTarget.ExistsOnDisk {
		t.Fatalf("BoundTarget.ExistsOnDisk = true, want false for missing path %q", missingPath)
	}
	if res.BoundTarget.FileName != "UnCrackable-Level2.apk" {
		t.Fatalf("BoundTarget.FileName = %q, want UnCrackable-Level2.apk", res.BoundTarget.FileName)
	}
	if res.Intent.Kind != PreflightIntentAcquireAndAnalyze {
		t.Fatalf("Intent.Kind = %q, want %q", res.Intent.Kind, PreflightIntentAcquireAndAnalyze)
	}
	if !res.Intent.WantsDownload {
		t.Fatalf("Intent.WantsDownload = false, want true")
	}
	if !res.Intent.WantsNewCase {
		t.Fatalf("Intent.WantsNewCase = false, want true")
	}
	if res.Intent.RequestedPlatform != "android" {
		t.Fatalf("Intent.RequestedPlatform = %q, want android", res.Intent.RequestedPlatform)
	}
	if !preflightContainsString(res.Intent.ExtractedTargets, "网易云音乐") {
		t.Fatalf("Intent.ExtractedTargets = %v, expected 网易云音乐", res.Intent.ExtractedTargets)
	}
	if res.SuggestedCaseName != "netease-cloudmusic" {
		t.Fatalf("SuggestedCaseName = %q, want netease-cloudmusic", res.SuggestedCaseName)
	}

	for _, wantCode := range []string{
		PreflightIssueTargetMissingOnDisk,
		PreflightIssueTargetMismatch,
		PreflightIssueAcquireNewPackage,
	} {
		if !hasIssueCode(res.Issues, wantCode, PreflightSeverityError) {
			t.Errorf("missing error issue %q; got issues=%+v", wantCode, res.Issues)
		}
	}

	dlAct, ok := findPreflightAction(res.SuggestedActions, PreflightActionDownloadPackage)
	if !ok || !dlAct.Recommended {
		t.Errorf("expected recommended download_package action, got %+v", res.SuggestedActions)
	}
	if _, hasContinue := findPreflightAction(res.SuggestedActions, PreflightActionContinueBound); hasContinue {
		t.Errorf("did not expect continue_bound when bound file is missing on disk; actions=%+v", res.SuggestedActions)
	}
	if _, hasUnbind := findPreflightAction(res.SuggestedActions, PreflightActionUnbindAndContinue); !hasUnbind {
		t.Errorf("expected unbind_and_continue action, got %+v", res.SuggestedActions)
	}
}

func TestPreflightBoundExistingWrongAPKStillBlocks(t *testing.T) {
	tmpDir := t.TempDir()
	existingAPK := filepath.Join(tmpDir, "UnCrackable-Level2.apk")
	if err := os.WriteFile(existingAPK, []byte("PK\x03\x04dummy-apk-payload"), 0o600); err != nil {
		t.Fatalf("write dummy apk: %v", err)
	}

	res := EvaluateSwarmPreflight(PreflightLaunchRequest{
		Goal:            "下载网易云音乐最新的apk包并分析它的音频下载接口",
		TargetAPK:       existingAPK,
		CaseID:          "case-uncrackable2",
		CaseName:        "owasp.mstg.uncrackable2",
		CasePackageName: "owasp.mstg.uncrackable2",
	}, nil)

	if res.Status != PreflightStatusNeedsClarification || !res.Blocking {
		t.Fatalf("expected blocking needs_clarification, got status=%q blocking=%v", res.Status, res.Blocking)
	}
	if !res.BoundTarget.ExistsOnDisk || res.BoundTarget.FileSize <= 0 {
		t.Fatalf("expected existing bound target on disk, got %+v", res.BoundTarget)
	}
	if hasIssueCode(res.Issues, PreflightIssueTargetMissingOnDisk, "") {
		t.Errorf("should NOT emit target_missing_on_disk when file exists; issues=%+v", res.Issues)
	}
	if !hasIssueCode(res.Issues, PreflightIssueTargetMismatch, PreflightSeverityError) {
		t.Errorf("expected target_mismatch error; issues=%+v", res.Issues)
	}
	if !hasIssueCode(res.Issues, PreflightIssueAcquireNewPackage, PreflightSeverityError) {
		t.Errorf("expected acquire_new_package error; issues=%+v", res.Issues)
	}
	if !res.Intent.WantsDownload || !res.Intent.WantsNewCase {
		t.Errorf("expected wants_download=true & wants_new_case=true; intent=%+v", res.Intent)
	}
}

func TestPreflightVaultFuzzyMatchPromotesSelectVaultMatch(t *testing.T) {
	tmpDir := t.TempDir()
	missingOld := filepath.Join(tmpDir, "UnCrackable-Level2.apk")

	vaultItems := []PreflightVaultItem{
		{
			ID:           "pkg-netease-dead",
			Name:         "NetEase CloudMusic Dead",
			FileName:     "com.netease.cloudmusic_old.apk",
			FilePath:     filepath.Join(tmpDir, "missing-old.apk"),
			PackageName:  "com.netease.cloudmusic",
			Platform:     "android",
			Version:      "8.0.0",
			FileSize:     1000,
			ExistsOnDisk: false,
		},
		{
			ID:           "pkg-wechat",
			Name:         "WeChat",
			FileName:     "WeChat-8.0.50.apk",
			FilePath:     filepath.Join(tmpDir, "WeChat-8.0.50.apk"),
			PackageName:  "com.tencent.mm",
			Platform:     "android",
			Version:      "8.0.50",
			FileSize:     2000,
			ExistsOnDisk: true,
		},
		{
			ID:           "pkg-netease-ios",
			Name:         "NetEase CloudMusic iOS",
			FileName:     "NetEaseCloudMusic.ipa",
			FilePath:     filepath.Join(tmpDir, "NetEaseCloudMusic.ipa"),
			PackageName:  "com.netease.cloudmusic",
			Platform:     "ios",
			Version:      "9.1.0",
			FileSize:     3000,
			ExistsOnDisk: true,
		},
		{
			ID:           "pkg-netease-android",
			Name:         "NetEase CloudMusic",
			FileName:     "NetEaseCloudMusic_9.1.apk",
			FilePath:     filepath.Join(tmpDir, "NetEaseCloudMusic_9.1.apk"),
			PackageName:  "com.netease.cloudmusic",
			Platform:     "android",
			Version:      "9.1.0",
			FileSize:     4000,
			ExistsOnDisk: true,
		},
	}

	res := EvaluateSwarmPreflight(PreflightLaunchRequest{
		Goal:            "下载网易云音乐最新的apk包并分析它的音频下载接口",
		TargetAPK:       missingOld,
		CasePackageName: "owasp.mstg.uncrackable2",
	}, vaultItems)

	if len(res.VaultMatches) == 0 {
		t.Fatalf("expected matching vault items, got empty")
	}
	if res.VaultMatches[0].ID != "pkg-netease-android" {
		t.Fatalf("top VaultMatch = %q, want pkg-netease-android; all=%+v", res.VaultMatches[0].ID, res.VaultMatches)
	}
	for _, m := range res.VaultMatches {
		if m.ID == "pkg-netease-dead" {
			t.Errorf("off-disk vault item pkg-netease-dead must NOT appear in VaultMatches")
		}
		if m.ID == "pkg-wechat" {
			t.Errorf("unrelated vault item pkg-wechat must NOT appear in VaultMatches")
		}
	}

	if len(res.SuggestedActions) == 0 || res.SuggestedActions[0].ID != PreflightActionSelectVaultMatch ||
		!res.SuggestedActions[0].Recommended || res.SuggestedActions[0].PackageID != "pkg-netease-android" {
		t.Fatalf("expected select_vault_match recommended for pkg-netease-android, got %+v", res.SuggestedActions)
	}
}

func TestPreflightValidBoundTargetNoFalsePositives(t *testing.T) {
	tmpDir := t.TempDir()
	capAPK := filepath.Join(tmpDir, "CapSignLabDemo.apk")
	if err := os.WriteFile(capAPK, []byte("PK\x03\x04capsignlab"), 0o600); err != nil {
		t.Fatalf("write CapSignLabDemo.apk: %v", err)
	}

	readyGoals := []string{
		"分析 CapSignLabDemo 签名算法",
		"分析登录接口 X-Sign",
		"分析当前包的签名算法",
		"分析音频下载接口的加密参数",
		"analyze the audio download API X-Sign header",
		"分析 https://api.capsignlab.example/v1/login 接口的 X-Sign 签名",
		"分析 com.cap.signlab 的登录签名",
		"分析 capability 接口和 objdump 符号，不要处理 business 逻辑",
	}

	for _, goal := range readyGoals {
		res := EvaluateSwarmPreflight(PreflightLaunchRequest{
			Goal:            goal,
			TargetAPK:       capAPK,
			CaseID:          "case-capsignlab",
			CaseName:        "CapSignLabDemo",
			CasePackageName: "com.cap.signlab",
		}, nil)

		if res.Status != PreflightStatusReady || res.Blocking || len(res.Issues) != 0 {
			t.Errorf("goal %q: got status=%q blocking=%v issues=%+v extracted=%v wantsDownload=%v; want ready/non-blocking/0 issues",
				goal, res.Status, res.Blocking, res.Issues, res.Intent.ExtractedTargets, res.Intent.WantsDownload)
		}
		if res.Intent.WantsDownload {
			t.Errorf("goal %q: WantsDownload = true, want false", goal)
		}
		if res.Intent.WantsNewCase {
			t.Errorf("goal %q: WantsNewCase = true, want false", goal)
		}
	}

	// Bound NetEase APK + Chinese analysis goal (with "音频下载接口", NO package download verb) -> ready!
	neteaseAPK := filepath.Join(tmpDir, "NetEaseCloudMusic_9.1.apk")
	if err := os.WriteFile(neteaseAPK, []byte("PK\x03\x04netease"), 0o600); err != nil {
		t.Fatalf("write netease apk: %v", err)
	}
	resNetease := EvaluateSwarmPreflight(PreflightLaunchRequest{
		Goal:            "分析网易云音乐的音频下载接口和加密参数",
		TargetAPK:       neteaseAPK,
		CaseID:          "case-netease",
		CaseName:        "netease-cloudmusic",
		CasePackageName: "com.netease.cloudmusic",
	}, nil)
	if resNetease.Status != PreflightStatusReady || resNetease.Blocking || len(resNetease.Issues) != 0 {
		t.Fatalf("matching netease analysis goal should be ready, got status=%q blocking=%v issues=%+v wantsDownload=%v",
			resNetease.Status, resNetease.Blocking, resNetease.Issues, resNetease.Intent.WantsDownload)
	}
}

func TestPreflightPlatformMismatch(t *testing.T) {
	tmpDir := t.TempDir()
	capAPK := filepath.Join(tmpDir, "CapSignLabDemo.apk")
	if err := os.WriteFile(capAPK, []byte("PK\x03\x04apk"), 0o600); err != nil {
		t.Fatalf("write apk: %v", err)
	}
	winEXE := filepath.Join(tmpDir, "DemoClient.exe")
	if err := os.WriteFile(winEXE, []byte("MZdummyexe"), 0o600); err != nil {
		t.Fatalf("write exe: %v", err)
	}

	cases := []struct {
		name           string
		targetPath     string
		targetPlatform string
		goal           string
		wantReqPlat    string
	}{
		{
			name:        "apk vs windows exe",
			targetPath:  capAPK,
			goal:        "分析 windows exe 客户端接口",
			wantReqPlat: "windows",
		},
		{
			name:        "apk vs ios ipa",
			targetPath:  capAPK,
			goal:        "逆向 iOS ipa 登录签名",
			wantReqPlat: "ios",
		},
		{
			name:        "apk vs miniapp wxapkg",
			targetPath:  capAPK,
			goal:        "分析微信小程序 wxapkg 的加密逻辑",
			wantReqPlat: "miniapp",
		},
		{
			name:        "apk vs macOS .app",
			targetPath:  capAPK,
			goal:        "分析 MyDesktopClient.app 的本地协议",
			wantReqPlat: "macos",
		},
		{
			name:           "exe vs android apk",
			targetPath:     winEXE,
			targetPlatform: "desktop",
			goal:           "分析安卓 apk 的签名接口",
			wantReqPlat:    "android",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := EvaluateSwarmPreflight(PreflightLaunchRequest{
				Goal:           tc.goal,
				TargetPath:     tc.targetPath,
				TargetPlatform: tc.targetPlatform,
			}, nil)
			if res.Status != PreflightStatusNeedsClarification || !res.Blocking {
				t.Fatalf("expected blocking needs_clarification, got status=%q blocking=%v issues=%+v", res.Status, res.Blocking, res.Issues)
			}
			if res.Intent.RequestedPlatform != tc.wantReqPlat {
				t.Errorf("RequestedPlatform = %q, want %q", res.Intent.RequestedPlatform, tc.wantReqPlat)
			}
			if res.Intent.DetectedPlatform != tc.wantReqPlat {
				t.Errorf("DetectedPlatform = %q, want %q", res.Intent.DetectedPlatform, tc.wantReqPlat)
			}
			if !res.Intent.WantsNewCase {
				t.Errorf("WantsNewCase = false, want true")
			}
			if !hasIssueCode(res.Issues, PreflightIssuePlatformMismatch, PreflightSeverityError) {
				t.Errorf("expected platform_mismatch error, got issues=%+v", res.Issues)
			}
		})
	}

	// Desktop family consistency: windows matches desktop/windows without platform_mismatch.
	resWinDesktop := EvaluateSwarmPreflight(PreflightLaunchRequest{
		Goal:           "分析 Windows exe 登录签名",
		TargetPath:     winEXE,
		TargetPlatform: "desktop",
	}, nil)
	if hasIssueCode(resWinDesktop.Issues, PreflightIssuePlatformMismatch, "") {
		t.Fatalf("expected windows goal to match bound desktop/windows exe cleanly, got issues=%+v", resWinDesktop.Issues)
	}
	resDesktopGoalOnExe := EvaluateSwarmPreflight(PreflightLaunchRequest{
		Goal:       "分析桌面端 Electron 协议签名",
		TargetPath: winEXE,
	}, nil)
	if hasIssueCode(resDesktopGoalOnExe.Issues, PreflightIssuePlatformMismatch, "") {
		t.Fatalf("expected desktop goal to match bound windows exe cleanly, got issues=%+v", resDesktopGoalOnExe.Issues)
	}
}

func TestPreflightDirectPackageURLAndArbitraryUnknownApp(t *testing.T) {
	tmpDir := t.TempDir()
	capAPK := filepath.Join(tmpDir, "CapSignLabDemo.apk")
	if err := os.WriteFile(capAPK, []byte("PK\x03\x04apk"), 0o600); err != nil {
		t.Fatalf("write apk: %v", err)
	}

	// 1. Direct package download URL in goal.
	rawURL := "https://dl.example.com/releases/WeChat-8.0.50.apk"
	resURL := EvaluateSwarmPreflight(PreflightLaunchRequest{
		Goal: "分析 " + rawURL + " 的登录协议",
	}, nil)
	if !resURL.Intent.WantsDownload || resURL.Intent.Kind != PreflightIntentAcquireAndAnalyze {
		t.Fatalf("expected WantsDownload=true for direct apk URL, got %+v", resURL.Intent)
	}
	if !preflightContainsString(resURL.Intent.DownloadURLs, rawURL) {
		t.Fatalf("DownloadURLs = %v, want %q", resURL.Intent.DownloadURLs, rawURL)
	}
	if !hasIssueCode(resURL.Issues, PreflightIssueAcquireNewPackage, PreflightSeverityError) {
		t.Fatalf("expected acquire_new_package error, got %+v", resURL.Issues)
	}
	dlAct, ok := findPreflightAction(resURL.SuggestedActions, PreflightActionDownloadPackage)
	if !ok || dlAct.DownloadURL != rawURL {
		t.Fatalf("expected download_package with DownloadURL=%q, got %+v", rawURL, resURL.SuggestedActions)
	}

	// 2. Arbitrary unknown Chinese app (not in curated alias table).
	resUnknown := EvaluateSwarmPreflight(PreflightLaunchRequest{
		Goal:            "下载酷安最新的apk并分析推荐接口",
		TargetAPK:       capAPK,
		CasePackageName: "com.cap.signlab",
	}, nil)
	if !resUnknown.Blocking || !hasIssueCode(resUnknown.Issues, PreflightIssueTargetMismatch, PreflightSeverityError) ||
		!hasIssueCode(resUnknown.Issues, PreflightIssueAcquireNewPackage, PreflightSeverityError) {
		t.Fatalf("expected target_mismatch + acquire_new_package for unknown app, got %+v", resUnknown.Issues)
	}
	if !preflightContainsString(resUnknown.Intent.ExtractedTargets, "酷安") {
		t.Errorf("ExtractedTargets = %v, expected 酷安", resUnknown.Intent.ExtractedTargets)
	}
	if resUnknown.SuggestedCaseName != "酷安" {
		t.Errorf("SuggestedCaseName = %q, want 酷安", resUnknown.SuggestedCaseName)
	}

	// 3. English download + alias matching.
	resEN := EvaluateSwarmPreflight(PreflightLaunchRequest{
		Goal:            "download latest douyin apk and reverse X-Bogus signature",
		TargetAPK:       capAPK,
		CasePackageName: "com.cap.signlab",
	}, nil)
	if !resEN.Blocking || !resEN.Intent.WantsDownload || !resEN.Intent.WantsNewCase {
		t.Fatalf("expected English download mismatch to block, got %+v", resEN)
	}
	if resEN.SuggestedCaseName != "douyin" {
		t.Errorf("SuggestedCaseName = %q, want douyin", resEN.SuggestedCaseName)
	}
}

func TestPreflightResearchCaptureAndNoTargetBound(t *testing.T) {
	// Pure research with no bound target -> ready.
	resResearch := EvaluateSwarmPreflight(PreflightLaunchRequest{
		Goal: "调研常见反调试方案和绕过思路",
	}, nil)
	if resResearch.Intent.Kind != PreflightIntentResearchOnly || resResearch.Status != PreflightStatusReady || resResearch.Blocking {
		t.Fatalf("expected ready research_only, got kind=%q status=%q blocking=%v issues=%+v",
			resResearch.Intent.Kind, resResearch.Status, resResearch.Blocking, resResearch.Issues)
	}

	// Live traffic capture with no bound target -> ready.
	resLive := EvaluateSwarmPreflight(PreflightLaunchRequest{
		Goal: "实时抓包监控登录流量",
	}, nil)
	if resLive.Intent.Kind != PreflightIntentCaptureLive || resLive.Status != PreflightStatusReady || resLive.Blocking {
		t.Fatalf("expected ready capture_live, got kind=%q status=%q blocking=%v issues=%+v",
			resLive.Intent.Kind, resLive.Status, resLive.Blocking, resLive.Issues)
	}

	// Multimodal screenshot context with no bound binary -> ready.
	resImg := EvaluateSwarmPreflight(PreflightLaunchRequest{
		Goal:              "分析截图里这个接口的签名算法",
		ContextImageCount: 1,
	}, nil)
	if resImg.Status != PreflightStatusReady || resImg.Blocking {
		t.Fatalf("expected ready when context images provided, got status=%q blocking=%v issues=%+v",
			resImg.Status, resImg.Blocking, resImg.Issues)
	}

	// Generic Scratchpad case with NO file/package bound + specific app analysis -> no_target_bound (warning) + Vault match.
	resUnbound := EvaluateSwarmPreflight(PreflightLaunchRequest{
		Goal:     "分析网易云音乐的音频下载接口",
		CaseID:   "scratch",
		CaseName: "Quick Scratchpad",
	}, []PreflightVaultItem{
		{
			ID:           "pkg-netease",
			Name:         "NetEase CloudMusic",
			FileName:     "cloudmusic.apk",
			FilePath:     "/vault/cloudmusic.apk",
			PackageName:  "com.netease.cloudmusic",
			Platform:     "android",
			FileSize:     12345,
			ExistsOnDisk: true,
		},
	})
	if resUnbound.Status != PreflightStatusNeedsClarification || resUnbound.Blocking {
		t.Fatalf("expected non-blocking needs_clarification for unbound analysis, got status=%q blocking=%v",
			resUnbound.Status, resUnbound.Blocking)
	}
	if !hasIssueCode(resUnbound.Issues, PreflightIssueNoTargetBound, PreflightSeverityWarning) {
		t.Errorf("expected no_target_bound warning, got %+v", resUnbound.Issues)
	}
	if hasIssueCode(resUnbound.Issues, PreflightIssueTargetMismatch, "") {
		t.Errorf("Quick Scratchpad without bound target must NOT trigger target_mismatch; issues=%+v", resUnbound.Issues)
	}
	if len(resUnbound.VaultMatches) != 1 || resUnbound.VaultMatches[0].ID != "pkg-netease" {
		t.Errorf("expected VaultMatches=[pkg-netease], got %+v", resUnbound.VaultMatches)
	}
	if len(resUnbound.SuggestedActions) == 0 || resUnbound.SuggestedActions[0].ID != PreflightActionSelectVaultMatch || !resUnbound.SuggestedActions[0].Recommended {
		t.Errorf("expected recommended select_vault_match, got %+v", resUnbound.SuggestedActions)
	}
}

func TestPreflightJSONSchemaAndSub5msLatency(t *testing.T) {
	tmpDir := t.TempDir()
	capAPK := filepath.Join(tmpDir, "CapSignLabDemo.apk")
	if err := os.WriteFile(capAPK, []byte("PK\x03\x04apk"), 0o600); err != nil {
		t.Fatalf("write apk: %v", err)
	}

	req := PreflightLaunchRequest{
		Goal:            "分析登录接口 X-Sign",
		TargetAPK:       capAPK,
		CaseID:          "case-1",
		CaseName:        "CapSignLabDemo",
		CasePackageName: "com.cap.signlab",
	}

	// Verify JSON serialization produces clean snake_case keys and non-null empty arrays.
	res := EvaluateSwarmPreflight(req, nil)
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	for _, key := range []string{
		"status", "blocking", "summary", "intent", "bound_target",
		"issues", "vault_matches", "suggested_actions", "suggested_case_name",
	} {
		if _, ok := obj[key]; !ok {
			t.Errorf("JSON output missing required key %q: %s", key, string(raw))
		}
	}
	if strings.Contains(string(raw), `"issues":null`) || strings.Contains(string(raw), `"vault_matches":null`) ||
		strings.Contains(string(raw), `"extracted_targets":null`) || strings.Contains(string(raw), `"download_urls":null`) {
		t.Errorf("JSON arrays should serialize as [] rather than null: %s", string(raw))
	}

	// Verify deterministic sub-5ms execution speed across 50 iterations.
	start := time.Now()
	for i := 0; i < 50; i++ {
		_ = EvaluateSwarmPreflight(PreflightLaunchRequest{
			Goal:            "下载网易云音乐最新的apk包并分析它的音频下载接口",
			TargetAPK:       filepath.Join(tmpDir, "missing.apk"),
			CasePackageName: "owasp.mstg.uncrackable2",
		}, nil)
	}
	avg := time.Since(start) / 50
	if avg >= 5*time.Millisecond {
		t.Errorf("average EvaluateSwarmPreflight latency = %v, want < 5ms", avg)
	}
}

func TestPreflightSuggestedActionLabelKeysMatchFrontendLocales(t *testing.T) {
	wantByID := map[string]string{
		PreflightActionSelectVaultMatch:  "preflight.actions.vaultUseBtn",
		PreflightActionDownloadPackage:   "preflight.actions.downloadEnqueueBtn",
		PreflightActionPullDevice:        "preflight.actions.pullDeviceBtn",
		PreflightActionPickLocalFile:     "preflight.actions.pickLocalBtn",
		PreflightActionFreshCaseResearch: "preflight.actions.researchBtn",
		PreflightActionUnbindAndContinue: "preflight.actions.researchBtn",
		PreflightActionContinueBound:     "preflight.actions.continueBoundBtn",
	}

	tmpDir := t.TempDir()
	existingAPK := filepath.Join(tmpDir, "UnCrackable-Level2.apk")
	if err := os.WriteFile(existingAPK, []byte("PK\x03\x04apk"), 0o600); err != nil {
		t.Fatalf("write apk: %v", err)
	}

	res := EvaluateSwarmPreflight(PreflightLaunchRequest{
		Goal:            "下载网易云音乐最新的apk包并分析它的音频下载接口",
		TargetAPK:       existingAPK,
		CasePackageName: "owasp.mstg.uncrackable2",
	}, []PreflightVaultItem{
		{
			ID:           "pkg-netease",
			Name:         "NetEase CloudMusic",
			FileName:     "cloudmusic.apk",
			FilePath:     filepath.Join(tmpDir, "cloudmusic.apk"),
			PackageName:  "com.netease.cloudmusic",
			Platform:     "android",
			FileSize:     2048,
			ExistsOnDisk: true,
		},
	})

	seen := map[string]bool{}
	for _, act := range res.SuggestedActions {
		want, ok := wantByID[act.ID]
		if !ok {
			t.Errorf("unexpected action ID %q", act.ID)
			continue
		}
		if act.LabelKey != want {
			t.Errorf("action %q LabelKey = %q, want %q", act.ID, act.LabelKey, want)
		}
		seen[act.ID] = true
	}
	for id := range wantByID {
		if !seen[id] {
			t.Errorf("expected action %q to be exercised in SuggestedActions: %+v", id, res.SuggestedActions)
		}
	}
}

func TestPreflightEvaluateWithDevices_PullDeviceMatchAndRecommendation(t *testing.T) {
	tmpDir := t.TempDir()
	missingAPK := filepath.Join(tmpDir, "UnCrackable-Level2.apk")

	devices := []PreflightDeviceMatch{
		{
			DeviceSerial: "emulator-5554",
			DeviceModel:  "Pixel 7 Pro",
			PackageName:  "com.netease.cloudmusic.lite",
			AppName:      "NetEase Lite",
			Score:        92,
		},
		{
			DeviceSerial: "emulator-5554",
			DeviceModel:  "Pixel 7 Pro",
			PackageName:  "com.netease.cloudmusic",
			AppName:      "NetEase CloudMusic",
			Score:        99,
		},
		{
			// Duplicate entry should be deduplicated cleanly.
			DeviceSerial: "emulator-5554",
			DeviceModel:  "Pixel 7 Pro",
			PackageName:  "com.netease.cloudmusic",
			AppName:      "NetEase CloudMusic",
			Score:        99,
		},
		{
			// Blank package name should be dropped.
			DeviceSerial: "emulator-5554",
			PackageName:  "",
			Score:        100,
		},
	}

	// 1. No Vault matches + connected ADB device matches -> pull_device_match is RECOMMENDED.
	resNoVault := EvaluateSwarmPreflightWithDevices(PreflightLaunchRequest{
		Goal:            "下载网易云音乐最新的apk包并分析它的音频下载接口",
		TargetAPK:       missingAPK,
		CasePackageName: "owasp.mstg.uncrackable2",
	}, nil, devices)

	if resNoVault.Status != PreflightStatusNeedsClarification {
		t.Fatalf("Status = %q, want needs_clarification", resNoVault.Status)
	}
	if len(resNoVault.DeviceMatches) != 2 {
		t.Fatalf("DeviceMatches len = %d, want 2 deduplicated matches: %+v", len(resNoVault.DeviceMatches), resNoVault.DeviceMatches)
	}
	if resNoVault.DeviceMatches[0].PackageName != "com.netease.cloudmusic" || resNoVault.DeviceMatches[0].Score != 99 {
		t.Fatalf("top DeviceMatch = %+v, want com.netease.cloudmusic (99)", resNoVault.DeviceMatches[0])
	}

	pullAct, ok := findPreflightAction(resNoVault.SuggestedActions, PreflightActionPullDeviceMatch)
	if !ok {
		t.Fatalf("expected %q action in %+v", PreflightActionPullDeviceMatch, resNoVault.SuggestedActions)
	}
	if !pullAct.Recommended || pullAct.LabelKey != "preflight.actions.pullDeviceMatch" ||
		pullAct.PackageName != "com.netease.cloudmusic" || pullAct.DeviceSerial != "emulator-5554" || pullAct.Platform != "android" {
		t.Fatalf("unexpected pull_device_match action: %+v", pullAct)
	}
	if dlAct, hasDL := findPreflightAction(resNoVault.SuggestedActions, PreflightActionDownloadPackage); hasDL && dlAct.Recommended {
		t.Fatalf("download_package should not also be recommended when pull_device_match claimed recommendation: %+v", resNoVault.SuggestedActions)
	}

	// Verify JSON schema for device_matches and pull_device_match action.
	raw, err := json.Marshal(resNoVault)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	for _, needle := range []string{
		`"device_matches"`,
		`"device_serial":"emulator-5554"`,
		`"device_model":"Pixel 7 Pro"`,
		`"package_name":"com.netease.cloudmusic"`,
		`"pull_device_match"`,
		`"preflight.actions.pullDeviceMatch"`,
	} {
		if !strings.Contains(string(raw), needle) {
			t.Errorf("JSON missing %s: %s", needle, string(raw))
		}
	}

	// 2. With Vault match present -> select_vault_match stays Recommended, pull_device_match has Recommended=false.
	resWithVault := EvaluateSwarmPreflightWithDevices(PreflightLaunchRequest{
		Goal:            "下载网易云音乐最新的apk包并分析它的音频下载接口",
		TargetAPK:       missingAPK,
		CasePackageName: "owasp.mstg.uncrackable2",
	}, []PreflightVaultItem{
		{
			ID:           "pkg-netease",
			Name:         "NetEase CloudMusic",
			FileName:     "cloudmusic.apk",
			FilePath:     filepath.Join(tmpDir, "cloudmusic.apk"),
			PackageName:  "com.netease.cloudmusic",
			Platform:     "android",
			FileSize:     4096,
			ExistsOnDisk: true,
		},
	}, devices)

	vaultAct, okV := findPreflightAction(resWithVault.SuggestedActions, PreflightActionSelectVaultMatch)
	pullAct2, okP := findPreflightAction(resWithVault.SuggestedActions, PreflightActionPullDeviceMatch)
	if !okV || !vaultAct.Recommended {
		t.Fatalf("expected select_vault_match recommended when Vault match exists: %+v", resWithVault.SuggestedActions)
	}
	if !okP || pullAct2.Recommended {
		t.Fatalf("expected pull_device_match present with Recommended=false when Vault match exists: %+v", pullAct2)
	}
}

func TestPreflightShortChineseAliasesMatchVaultAndCanonicalCase(t *testing.T) {
	tmpDir := t.TempDir()
	missingOld := filepath.Join(tmpDir, "UnCrackable-Level2.apk")

	vaultItems := []PreflightVaultItem{
		{
			ID:           "pkg-netease",
			Name:         "NetEase CloudMusic",
			FileName:     "cloudmusic_9.1.apk",
			FilePath:     filepath.Join(tmpDir, "cloudmusic_9.1.apk"),
			PackageName:  "com.netease.cloudmusic",
			Platform:     "android",
			FileSize:     4096,
			ExistsOnDisk: true,
		},
		{
			ID:           "pkg-xhs",
			Name:         "Xiaohongshu",
			FileName:     "xhs.apk",
			FilePath:     filepath.Join(tmpDir, "xhs.apk"),
			PackageName:  "com.xingin.xhs",
			Platform:     "android",
			FileSize:     4096,
			ExistsOnDisk: true,
		},
		{
			ID:           "pkg-bili",
			Name:         "Bilibili",
			FileName:     "bili.apk",
			FilePath:     filepath.Join(tmpDir, "bili.apk"),
			PackageName:  "tv.danmaku.bili",
			Platform:     "android",
			FileSize:     4096,
			ExistsOnDisk: true,
		},
		{
			ID:           "pkg-zhihu",
			Name:         "Zhihu",
			FileName:     "zhihu.apk",
			FilePath:     filepath.Join(tmpDir, "zhihu.apk"),
			PackageName:  "com.zhihu.android",
			Platform:     "android",
			FileSize:     4096,
			ExistsOnDisk: true,
		},
		{
			ID:           "pkg-qq",
			Name:         "QQ",
			FileName:     "mobileqq.apk",
			FilePath:     filepath.Join(tmpDir, "mobileqq.apk"),
			PackageName:  "com.tencent.mobileqq",
			Platform:     "android",
			FileSize:     4096,
			ExistsOnDisk: true,
		},
		{
			ID:           "pkg-qqmusic",
			Name:         "QQ Music",
			FileName:     "qqmusic.apk",
			FilePath:     filepath.Join(tmpDir, "qqmusic.apk"),
			PackageName:  "com.tencent.qqmusic",
			Platform:     "android",
			FileSize:     4096,
			ExistsOnDisk: true,
		},
	}

	cases := []struct {
		goal         string
		wantVaultID  string
		wantCaseName string
	}{
		{goal: "下载云音乐最新的apk包并分析它的音频下载接口", wantVaultID: "pkg-netease", wantCaseName: "netease-cloudmusic"},
		{goal: "下载小红书最新的apk并分析签名", wantVaultID: "pkg-xhs", wantCaseName: "xiaohongshu"},
		{goal: "下载b站最新的apk并分析接口", wantVaultID: "pkg-bili", wantCaseName: "bilibili"},
		{goal: "下载知乎最新的apk并分析接口", wantVaultID: "pkg-zhihu", wantCaseName: "zhihu"},
		{goal: "下载QQ最新的apk并分析协议", wantVaultID: "pkg-qq", wantCaseName: "qq"},
		{goal: "下载QQ音乐最新的apk并分析音频接口", wantVaultID: "pkg-qqmusic", wantCaseName: "qqmusic"},
	}

	for _, tc := range cases {
		t.Run(tc.wantVaultID, func(t *testing.T) {
			res := EvaluateSwarmPreflight(PreflightLaunchRequest{
				Goal:            tc.goal,
				TargetAPK:       missingOld,
				CasePackageName: "owasp.mstg.uncrackable2",
			}, vaultItems)
			if len(res.VaultMatches) == 0 || res.VaultMatches[0].ID != tc.wantVaultID {
				t.Fatalf("goal %q: VaultMatches = %+v, want top %q", tc.goal, res.VaultMatches, tc.wantVaultID)
			}
			if res.SuggestedCaseName != tc.wantCaseName {
				t.Errorf("goal %q: SuggestedCaseName = %q, want %q", tc.goal, res.SuggestedCaseName, tc.wantCaseName)
			}
		})
	}

	// Bound com.netease.cloudmusic + short nickname "云音乐" analysis goal -> ready!
	neteaseAPK := filepath.Join(tmpDir, "NetEaseCloudMusic_9.1.apk")
	if err := os.WriteFile(neteaseAPK, []byte("PK\x03\x04netease"), 0o600); err != nil {
		t.Fatalf("write netease apk: %v", err)
	}
	readyRes := EvaluateSwarmPreflight(PreflightLaunchRequest{
		Goal:            "分析云音乐的音频下载接口",
		TargetAPK:       neteaseAPK,
		CasePackageName: "com.netease.cloudmusic",
	}, nil)
	if readyRes.Status != PreflightStatusReady || readyRes.Blocking || len(readyRes.Issues) != 0 {
		t.Fatalf("expected ready when bound com.netease.cloudmusic matches 云音乐, got status=%q blocking=%v issues=%+v",
			readyRes.Status, readyRes.Blocking, readyRes.Issues)
	}
}

func TestPreflightPlatformDetectionAllPlatformsAndExtensionFallback(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Explicit EN & ZH platform cues across all 7 platform categories.
	goalCases := []struct {
		name     string
		goal     string
		wantPlat string
	}{
		{"windows pc端", "分析电脑版 PC端 win11 登录签名", "windows"},
		{"windows x64dbg winhttp", "使用 x64dbg 分析 WinHTTP PE32 签名", "windows"},
		{"windows dll msi", "分析 client.dll 和 installer.msi 接口", "windows"},
		{"macos mac版", "分析 Mac版 客户端 otool 符号", "macos"},
		{"macos codesign dmg", "Inspect darwin osx codesign and app.dmg", "macos"},
		{"macos 苹果电脑客户端", "分析苹果电脑客户端签名", "macos"},
		{"macos mach-o swift", "分析 macOS Mach-O / Swift 签名", "macos"},
		{"macos dylib", "Reverse libsign.dylib signature routine", "macos"},
		{"desktop electron asar", "分析桌面端 Electron app.asar 加密", "desktop"},
		{"desktop pc客户端", "逆向桌面版 PC客户端 协议", "desktop"},
		{"ios 苹果版 swift", "分析苹果版 iPhone Swift 登录接口", "ios"},
		{"ios objc simctl plist", "Inspect Objective-C simctl mobileconfig plist", "ios"},
		{"android 安卓版 unidbg", "分析安卓端 libsign.so 使用 unidbg 还原", "android"},
		{"android smali jadx jni", "Decompile dex with jadx and trace JNI smali", "android"},
		{"miniapp 微信小程序", "分析微信小程序 wxapkg 解包签名", "miniapp"},
		{"miniapp 支付宝小程序 v1mmwx", "解密支付宝小程序 v1mmwx wxapp 协议", "miniapp"},
		{"web 网页版 webpack js逆向", "分析网页版 H5 webpack js逆向 签名", "web"},
		{"web 纯流量 har", "分析纯流量抓包流量 session.har 请求签名", "web"},
		{"web xhr fetch cookie", "Analyze browser xhr fetch cookie signing", "web"},
	}

	for _, tc := range goalCases {
		t.Run("goal_"+tc.name, func(t *testing.T) {
			res := EvaluateSwarmPreflight(PreflightLaunchRequest{
				Goal: tc.goal,
			}, nil)
			if res.Intent.DetectedPlatform != tc.wantPlat {
				t.Errorf("goal %q: DetectedPlatform = %q, want %q", tc.goal, res.Intent.DetectedPlatform, tc.wantPlat)
			}
			if res.Intent.RequestedPlatform != tc.wantPlat {
				t.Errorf("goal %q: RequestedPlatform = %q, want %q", tc.goal, res.Intent.RequestedPlatform, tc.wantPlat)
			}
		})
	}

	// 2. File-extension fallback when goal does NOT mention any platform.
	extCases := []struct {
		fileName string
		wantPlat string
	}{
		{"Client.exe", "windows"},
		{"SignCore.dll", "windows"},
		{"Setup.msi", "windows"},
		{"Desktop.dmg", "macos"},
		{"MyTool.app", "macos"},
		{"Installer.pkg", "macos"},
		{"app.asar", "desktop"},
		{"Target.ipa", "ios"},
		{"mini.wxapkg", "miniapp"},
		{"traffic.har", "web"},
		{"target.apk", "android"},
		{"libsign.so", "android"},
		{"classes.dex", "android"},
	}

	for _, tc := range extCases {
		t.Run("ext_"+tc.fileName, func(t *testing.T) {
			fpath := filepath.Join(tmpDir, tc.fileName)
			if err := os.WriteFile(fpath, []byte("dummy-target"), 0o600); err != nil {
				t.Fatalf("write %s: %v", tc.fileName, err)
			}
			res := EvaluateSwarmPreflight(PreflightLaunchRequest{
				Goal:       "分析登录接口的 X-Sign 签名算法",
				TargetPath: fpath,
			}, nil)
			if res.Intent.DetectedPlatform != tc.wantPlat {
				t.Errorf("file %s: DetectedPlatform = %q, want %q (bound=%+v)", tc.fileName, res.Intent.DetectedPlatform, tc.wantPlat, res.BoundTarget)
			}
			if res.Intent.RequestedPlatform != "" {
				t.Errorf("file %s: expected empty RequestedPlatform when goal omits platform, got %q", tc.fileName, res.Intent.RequestedPlatform)
			}
		})
	}
}
