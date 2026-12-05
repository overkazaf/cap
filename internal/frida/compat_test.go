package frida

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestParseServerProbeOutputExtendedMarkers(t *testing.T) {
	raw := `
ABI=arm64-v8a
MODEL=Pixel 7 Pro
DEVICE=cheetah
SOC=GS201
SDK=34
RELEASE=14
SELINUX=Enforcing
USAP=true|null
ROOT=uid=0(root) gid=0(root)
ROOT_FW=Magisk 27.0:MAGISK
ZYGISK_MODS_START
zygisk_lsposed
shamiko
playintegrityfix
unrelated_font_pack
zygisk-frida
ZYGISK_MODS_END
STALE_TMP=/data/local/tmp/re.frida.server
PS_START
PS_END
BINS_START
/data/local/tmp/frida-server
BINS_END
PORT_CHECK=
`
	st := parseServerProbeOutput("2A141FDH300123", raw, DefaultPort, "16.5.9")
	if st.DeviceModel != "Pixel 7 Pro" {
		t.Errorf("DeviceModel = %q, want Pixel 7 Pro", st.DeviceModel)
	}
	if st.DeviceCodename != "cheetah" {
		t.Errorf("DeviceCodename = %q, want cheetah", st.DeviceCodename)
	}
	if st.SoC != "GS201" {
		t.Errorf("SoC = %q, want GS201", st.SoC)
	}
	if st.AndroidSDK != 34 || st.AndroidRelease != "14" {
		t.Errorf("Android = %q / API %d, want 14 / 34", st.AndroidRelease, st.AndroidSDK)
	}
	if st.SELinuxMode != "Enforcing" {
		t.Errorf("SELinuxMode = %q, want Enforcing", st.SELinuxMode)
	}
	if st.USAPEnabled != "true" {
		t.Errorf("USAPEnabled = %q, want true", st.USAPEnabled)
	}
	if !st.Rooted || st.RootFramework != "Magisk 27.0:MAGISK" {
		t.Errorf("Root = %v / %q", st.Rooted, st.RootFramework)
	}
	if !st.StaleTempFound {
		t.Errorf("expected StaleTempFound=true")
	}
	// Should filter out unrelated_font_pack while keeping zygisk/shamiko/playintegrity/frida
	if len(st.ZygiskModules) != 4 {
		t.Fatalf("expected 4 relevant Zygisk modules, got %d: %v", len(st.ZygiskModules), st.ZygiskModules)
	}
	for _, m := range st.ZygiskModules {
		if m == "unrelated_font_pack" {
			t.Errorf("unrelated module should have been filtered out")
		}
	}
}

func TestParseUSAPProbeValue(t *testing.T) {
	cases := map[string]string{
		"true|null":   "true",
		"|true":       "true",
		"false|null":  "false",
		"false|false": "false",
		"|false":      "false",
		"|":           "unknown",
		"null|null":   "unknown",
		"":            "unknown",
	}
	for in, want := range cases {
		if got := parseUSAPProbeValue(in); got != want {
			t.Errorf("parseUSAPProbeValue(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAssessCompatibilityPixel7ProAndroid14And15(t *testing.T) {
	// Case 1: Pixel 7 Pro (cheetah / GS201) Android 14 + Frida 16.5.9
	st14 := &ServerStatus{
		Serial:         "pixel7pro-a14",
		Connected:      true,
		Rooted:         true,
		DeviceModel:    "Pixel 7 Pro",
		DeviceCodename: "cheetah",
		SoC:            "GS201",
		AndroidRelease: "14",
		AndroidSDK:     34,
		SELinuxMode:    "Enforcing",
		USAPEnabled:    "true",
		RootFramework:  "Magisk 27.0",
		ZygiskModules:  []string{"shamiko", "zygisk_lsposed"},
		StaleTempFound: true,
		Running:        false,
		ServerVersion:  "16.5.9",
		HostVersion:    "16.5.9",
		VersionMatch:   VersionMatchExact,
	}

	rep14 := AssessCompatibility(st14, "")
	if !rep14.IsPixelTensor {
		t.Fatalf("expected IsPixelTensor=true for Pixel 7 Pro cheetah/GS201")
	}
	if rep14.RiskLevel != RiskHigh {
		t.Errorf("RiskLevel = %q, want %q", rep14.RiskLevel, RiskHigh)
	}
	if !rep14.RecommendLaunchAttach {
		t.Errorf("expected RecommendLaunchAttach=true on Pixel 7 Pro Android 14")
	}
	if len(rep14.RecommendedVersions) < 3 || rep14.RecommendedVersions[0].Version != "16.4.10" || !rep14.RecommendedVersions[0].Primary {
		t.Errorf("expected primary recommended version 16.4.10 on Pixel A14, got %+v", rep14.RecommendedVersions)
	}

	issueIDs := make(map[string]CompatibilityIssue)
	for _, iss := range rep14.Issues {
		issueIDs[iss.ID] = iss
	}
	if iss, ok := issueIDs["frida_16_5_instability"]; !ok || iss.Severity != "critical" {
		t.Errorf("expected critical frida_16_5_instability issue, got %+v", rep14.Issues)
	}
	if iss, ok := issueIDs["usap_pool_enabled"]; !ok || iss.FixAction != FixActionDisableUSAP {
		t.Errorf("expected usap_pool_enabled with FixAction=%s, got %+v", FixActionDisableUSAP, iss)
	}
	if iss, ok := issueIDs["selinux_enforcing"]; !ok || iss.FixAction != FixActionSELinuxPermissive {
		t.Errorf("expected selinux_enforcing with FixAction=%s, got %+v", FixActionSELinuxPermissive, iss)
	}
	if iss, ok := issueIDs["stale_frida_temp"]; !ok || iss.FixAction != FixActionCleanTemp {
		t.Errorf("expected stale_frida_temp with FixAction=%s, got %+v", FixActionCleanTemp, iss)
	}
	if _, ok := issueIDs["zygisk_module_conflict"]; !ok {
		t.Errorf("expected zygisk_module_conflict warning")
	}

	// Case 2: Pixel 7 Pro Android 15 (SDK 35) + targetVersion 16.5.6
	st15 := &ServerStatus{
		Serial:         "pixel7pro-a15",
		Connected:      true,
		Rooted:         true,
		DeviceModel:    "Pixel 7 Pro",
		DeviceCodename: "cheetah",
		SoC:            "GS201",
		AndroidRelease: "15",
		AndroidSDK:     35,
		SELinuxMode:    "Permissive",
		USAPEnabled:    "false",
		ServerVersion:  "16.6.6",
		HostVersion:    "16.6.6",
		VersionMatch:   VersionMatchExact,
	}
	rep15 := AssessCompatibility(st15, "16.5.6")
	if rep15.RiskLevel != RiskHigh {
		t.Errorf("Android 15 + target 16.5.6 RiskLevel = %q, want high", rep15.RiskLevel)
	}
	if len(rep15.RecommendedVersions) < 2 || rep15.RecommendedVersions[0].Version != "16.6.6" || !rep15.RecommendedVersions[0].Primary {
		t.Errorf("expected primary recommended version 16.6.6 on Android 15, got %+v", rep15.RecommendedVersions)
	}
	if !strings.Contains(rep15.HostSyncCommand, "frida==16.5.6") {
		t.Errorf("expected HostSyncCommand for version drift, got %q", rep15.HostSyncCommand)
	}

	// Case 3: Pixel 7 Pro Android 15 cleanly configured with 16.6.6
	rep15Clean := AssessCompatibility(st15, "16.6.6")
	if rep15Clean.RiskLevel != RiskSafe || len(rep15Clean.Issues) != 0 {
		t.Errorf("expected clean Android 15 + 16.6.6 to be safe with 0 issues, got risk=%q issues=%+v", rep15Clean.RiskLevel, rep15Clean.Issues)
	}
}

func TestAssessCompatibilityVersionMismatchesAndOlderSDK(t *testing.T) {
	st := &ServerStatus{
		Serial:         "old-dev",
		Connected:      true,
		Rooted:         true,
		DeviceModel:    "OnePlus 7",
		DeviceCodename: "guacamole",
		SoC:            "SM8150",
		AndroidRelease: "12",
		AndroidSDK:     31,
		SELinuxMode:    "Permissive",
		USAPEnabled:    "false",
		ServerVersion:  "15.2.2",
		HostVersion:    "16.4.10",
		VersionMatch:   VersionMatchMajor,
	}
	rep := AssessCompatibility(st, "")
	if rep.IsPixelTensor || rep.RecommendLaunchAttach {
		t.Errorf("expected non-Pixel SDK 31 to have IsPixelTensor=false, RecommendLaunchAttach=false")
	}
	if rep.RiskLevel != RiskHigh {
		t.Errorf("major mismatch should produce high risk, got %q", rep.RiskLevel)
	}
	if rep.RecommendedVersions[0].Version != "16.2.1" {
		t.Errorf("SDK 31 primary recommendation = %q, want 16.2.1", rep.RecommendedVersions[0].Version)
	}
	if !strings.Contains(rep.HostSyncCommand, "pip install --upgrade frida==15.2.2") {
		t.Errorf("unexpected HostSyncCommand: %q", rep.HostSyncCommand)
	}
}

func TestBuildGracefulStopCommand(t *testing.T) {
	cmd := buildGracefulStopCommand([]string{"frida-server", "hluda-srv", "bad;rm -rf /"})
	termIdx := strings.Index(cmd, "-TERM")
	killIdx := strings.Index(cmd, "kill -9")
	if termIdx < 0 {
		t.Fatalf("expected SIGTERM (-TERM) in graceful stop command: %s", cmd)
	}
	if killIdx < 0 {
		t.Fatalf("expected fallback kill -9 in graceful stop command: %s", cmd)
	}
	if termIdx >= killIdx {
		t.Errorf("SIGTERM (%d) must precede SIGKILL (%d): %s", termIdx, killIdx, cmd)
	}
	if !strings.Contains(cmd, "sleep 0.25") {
		t.Errorf("expected polling grace wait in stop command: %s", cmd)
	}
	if !strings.Contains(cmd, "rm -rf /data/local/tmp/re.frida.server*") {
		t.Errorf("expected stale temp cleanup in stop command: %s", cmd)
	}
	if !strings.Contains(cmd, "'hluda-srv'") {
		t.Errorf("expected stealth binary name included: %s", cmd)
	}
	if strings.Contains(cmd, "bad;rm") {
		t.Errorf("unsafe binary name must be rejected: %s", cmd)
	}
}

func TestBuildSafeStartCommand(t *testing.T) {
	cmdDefault := buildSafeStartCommand("/data/local/tmp/frida-server", "", DefaultPort, true)
	if !strings.Contains(cmdDefault, "-l 127.0.0.1:27042") {
		t.Errorf("expected default loopback listen 127.0.0.1:27042, got: %s", cmdDefault)
	}
	if strings.Contains(cmdDefault, " -D") {
		t.Errorf("must not double-daemonize with -D flag: %s", cmdDefault)
	}
	if !strings.Contains(cmdDefault, serverStartLogPath) {
		t.Errorf("expected startup log capture %s: %s", serverStartLogPath, cmdDefault)
	}
	if !strings.Contains(cmdDefault, "rm -rf /data/local/tmp/re.frida.server*") {
		t.Errorf("expected pre-start stale cache cleanup: %s", cmdDefault)
	}
	if !strings.Contains(cmdDefault, "usap_pool_enabled false") {
		t.Errorf("expected USAP disable command when disableUSAP=true: %s", cmdDefault)
	}
	if !strings.Contains(cmdDefault, "setsid") || !strings.Contains(cmdDefault, "nohup") {
		t.Errorf("expected setsid with nohup fallback: %s", cmdDefault)
	}

	cmdOverride := buildSafeStartCommand("/data/local/tmp/hluda", "0.0.0.0", 27043, false)
	if !strings.Contains(cmdOverride, "-l 0.0.0.0:27043") {
		t.Errorf("expected explicit listen host override 0.0.0.0:27043: %s", cmdOverride)
	}
	if strings.Contains(cmdOverride, "usap_pool_enabled") {
		t.Errorf("should not disable USAP when disableUSAP=false: %s", cmdOverride)
	}
}

func TestStrictValidationGuards(t *testing.T) {
	// SyncHostFridaVersion rejects malformed / injection version strings before executing anything
	badVersions := []string{
		"",
		"16.5",
		"16.5.9-beta",
		"16.5.9; rm -rf /",
		"16.5.9 && id",
		"--index-url=http://evil",
		"$(whoami)",
		"v16.4.10",
	}
	for _, bv := range badVersions {
		if _, err := SyncHostFridaVersion(context.Background(), "/usr/bin/python3", bv); err == nil {
			t.Errorf("SyncHostFridaVersion(%q) should have failed validation", bv)
		}
	}
	if v, err := ValidateSemverStrict(" 16.4.10 "); err != nil || v != "16.4.10" {
		t.Errorf("ValidateSemverStrict valid input = (%q, %v)", v, err)
	}

	// ApplyStabilityFix rejects non-allowlisted actions before touching ADB
	badActions := []string{
		"",
		"reboot",
		"disable_usap; id",
		"rm -rf /",
		"setenforce 0",
	}
	for _, ba := range badActions {
		if _, err := ApplyStabilityFix("emulator-5554", ba, DefaultPort, "16.4.10"); err == nil {
			t.Errorf("ApplyStabilityFix(%q) should have rejected unknown action", ba)
		}
	}
	for _, okAction := range []string{FixActionDisableUSAP, FixActionCleanTemp, FixActionSELinuxPermissive, FixActionGracefulRestart} {
		if err := ValidateStabilityFixAction(okAction); err != nil {
			t.Errorf("ValidateStabilityFixAction(%q) unexpected error: %v", okAction, err)
		}
	}

	// ValidatePackageName rejects unsafe package names
	badPkgs := []string{
		"",
		"com.app; id",
		"com.app && ls",
		"../etc/passwd",
		"-p com.app",
		"com.app space",
		"com.app$(id)",
	}
	for _, bp := range badPkgs {
		if err := ValidatePackageName(bp); err == nil {
			t.Errorf("ValidatePackageName(%q) should have failed", bp)
		}
	}
	for _, okPkg := range []string{"com.example.app", "org.demo_1.client-v2"} {
		if err := ValidatePackageName(okPkg); err != nil {
			t.Errorf("ValidatePackageName(%q) unexpected error: %v", okPkg, err)
		}
	}
}

func TestDiagnoseDetachReasonAndLaunchAttachSession(t *testing.T) {
	if h := diagnoseDetachReason("device-lost", ModeSpawn); !strings.Contains(h, "Launch-then-Attach") || !strings.Contains(h, "16.4.10") {
		t.Errorf("unexpected device-lost hint: %q", h)
	}
	if h := diagnoseDetachReason("server-terminated", ModeAttach); !strings.Contains(h, "re.frida.server") {
		t.Errorf("unexpected server-terminated hint: %q", h)
	}
	if h := diagnoseDetachReason("process-terminated", ModeSpawn); !strings.Contains(h, "Launch-then-Attach") {
		t.Errorf("unexpected spawn process-terminated hint: %q", h)
	}
	if h := diagnoseDetachReason("application-requested", ModeAttach); h != "" {
		t.Errorf("expected empty hint for application-requested, got %q", h)
	}

	if runtime.GOOS == "windows" {
		t.Skip("shell mock python requires unix")
	}

	// Verify ModeLaunchAttach with numeric PID runs driver in attach mode (zero spawn)
	// and enriches unexpected device-lost detach into StatusError with actionable hint.
	dir := t.TempDir()
	mockPy := filepath.Join(dir, "mock-python3")
	mockScript := `#!/bin/sh
if [ "$1" = "-c" ]; then
  echo "PY=3.11.8"
  echo "FRIDA=16.4.10"
  exit 0
fi
# Check bridge config json mode is "attach" (never "spawn")
if grep -q '"mode":"spawn"' "$3" || grep -q '"mode": "spawn"' "$3"; then
  echo '{"type":"error","description":"unexpected spawn mode"}'
  exit 1
fi
echo '{"type":"lifecycle","event":"attached","pid":9876,"target":"9876","paused":false}'
echo '{"type":"lifecycle","event":"loaded","pid":9876}'
sleep 0.1
echo '{"type":"lifecycle","event":"detached","reason":"device-lost"}'
exit 0
`
	if err := os.WriteFile(mockPy, []byte(mockScript), 0755); err != nil {
		t.Fatal(err)
	}

	mgr, err := NewManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetToolchainConfig(ToolchainConfig{PythonPath: mockPy})

	st, err := mgr.StartSession(SessionConfig{
		Serial:     "pixel7pro",
		Target:     "9876",
		Mode:       ModeLaunchAttach,
		ScriptCode: "console.log('ok');",
		NoPause:    true,
	})
	if err != nil {
		t.Fatalf("StartSession(launch_attach) failed: %v", err)
	}
	if st.Mode != ModeLaunchAttach || st.PID != 9876 {
		t.Errorf("expected mode=%s pid=9876, got mode=%q pid=%d", ModeLaunchAttach, st.Mode, st.PID)
	}

	// Wait for unexpected device-lost detach to complete
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		snap := mgr.GetSessionState()
		if !snap.Running {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	finalSnap := mgr.GetSessionState()
	if finalSnap.Status != StatusError {
		t.Errorf("expected StatusError on unexpected device-lost detach, got %q (err=%q)", finalSnap.Status, finalSnap.Error)
	}
	if !strings.Contains(finalSnap.Error, "Launch-then-Attach") {
		t.Errorf("expected actionable stability hint in session error, got %q", finalSnap.Error)
	}
}
