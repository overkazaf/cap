package android

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestPreferredABIForArch(t *testing.T) {
	tests := []struct {
		goarch string
		want   string
	}{
		{"arm64", "arm64-v8a"},
		{"aarch64", "arm64-v8a"},
		{"amd64", "x86_64"},
		{"x86_64", "x86_64"},
		{"386", "x86"},
		{"arm", "armeabi-v7a"},
		{"unknown", "x86_64"},
	}
	for _, tt := range tests {
		if got := PreferredABIForArch(tt.goarch); got != tt.want {
			t.Errorf("PreferredABIForArch(%q) = %q, want %q", tt.goarch, got, tt.want)
		}
	}
}

func TestListAVDPresetsNativeABIAndStatusCorrelation(t *testing.T) {
	for _, abi := range []string{"arm64-v8a", "x86_64"} {
		t.Run(abi, func(t *testing.T) {
			installed := []string{
				"system-images;android-34;google_apis;" + abi,
				"system-images;android-32;default;" + abi,
			}
			existing := []LocalAVD{
				{
					Name:    "cap_re_pixel7_a14",
					Running: true,
					Serial:  "emulator-5554",
				},
				{
					Name:    "cap_re_aosp_a12l",
					Running: false,
				},
			}

			presets := ListAVDPresets(abi, installed, existing)
			if len(presets) != 5 {
				t.Fatalf("len(presets) = %d, want 5", len(presets))
			}

			wantIDs := []string{
				"cap_re_pixel7_a14",
				"cap_re_pixel6_a13",
				"cap_re_pixel4_a11",
				"cap_re_pixel8_a15",
				"cap_re_aosp_a12l",
			}
			for i, wantID := range wantIDs {
				p := presets[i]
				if p.ID != wantID {
					t.Errorf("preset[%d].ID = %q, want %q", i, p.ID, wantID)
				}
				if p.ABI != abi {
					t.Errorf("preset %s ABI = %q, want %q", p.ID, p.ABI, abi)
				}
				if !strings.HasSuffix(p.SystemImage, ";"+abi) {
					t.Errorf("preset %s SystemImage = %q, want suffix ;%s", p.ID, p.SystemImage, abi)
				}
				if err := ValidateAVDName(p.AVDName); err != nil {
					t.Errorf("preset %s has invalid AVDName: %v", p.ID, err)
				}
				if err := ValidateSystemImage(p.SystemImage); err != nil {
					t.Errorf("preset %s has invalid SystemImage: %v", p.ID, err)
				}
				if !p.Rootable {
					t.Errorf("preset %s expected Rootable=true", p.ID)
				}
				if p.RecommendedFrida == "" {
					t.Errorf("preset %s missing RecommendedFrida", p.ID)
				}
			}

			// Verify status correlation
			if !presets[0].ImageInstalled || !presets[0].AVDCreated || !presets[0].Running || presets[0].Serial != "emulator-5554" {
				t.Errorf("preset[0] correlation mismatch: %+v", presets[0])
			}
			if presets[1].ImageInstalled || presets[1].AVDCreated || presets[1].Running {
				t.Errorf("preset[1] should not be installed/created/running: %+v", presets[1])
			}
			if !presets[4].ImageInstalled || !presets[4].AVDCreated || presets[4].Running {
				t.Errorf("preset[4] correlation mismatch: %+v", presets[4])
			}
		})
	}
}

func TestScanInstalledSystemImagesAndToolchainDetection(t *testing.T) {
	sdkRoot := t.TempDir()

	// Create valid system images & one invalid directory that should be ignored.
	validDirs := []string{
		filepath.Join(sdkRoot, "system-images", "android-34", "google_apis", "arm64-v8a"),
		filepath.Join(sdkRoot, "system-images", "android-33", "google_apis", "x86_64"),
		filepath.Join(sdkRoot, "system-images", "android-32", "default", "arm64-v8a"),
	}
	for _, d := range validDirs {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	// Invalid ABI dir & non-android dir must be skipped.
	if err := os.MkdirAll(filepath.Join(sdkRoot, "system-images", "android-34", "google_apis", "mips64"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(sdkRoot, "system-images", "other-dir", "google_apis", "arm64-v8a"), 0755); err != nil {
		t.Fatal(err)
	}

	gotImages := ScanInstalledSystemImages(sdkRoot)
	wantImages := []string{
		"system-images;android-32;default;arm64-v8a",
		"system-images;android-33;google_apis;x86_64",
		"system-images;android-34;google_apis;arm64-v8a",
	}
	if !reflect.DeepEqual(gotImages, wantImages) {
		t.Fatalf("ScanInstalledSystemImages() = %v, want %v", gotImages, wantImages)
	}

	// Create fake SDK tool binaries under cmdline-tools/12.0/bin, emulator/, platform-tools/
	toolFiles := []string{
		filepath.Join(sdkRoot, "emulator", "emulator"),
		filepath.Join(sdkRoot, "cmdline-tools", "12.0", "bin", "avdmanager"),
		filepath.Join(sdkRoot, "cmdline-tools", "12.0", "bin", "sdkmanager"),
		filepath.Join(sdkRoot, "platform-tools", "adb"),
	}
	for _, f := range toolFiles {
		if err := os.MkdirAll(filepath.Dir(f), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("#!/bin/sh\n"), 0755); err != nil {
			t.Fatal(err)
		}
	}

	getenv := func(key string) string {
		if key == "ANDROID_HOME" {
			return sdkRoot
		}
		return ""
	}
	noLookPath := func(string) (string, error) { return "", errors.New("not found") }

	tc := detectAVDToolchainWithEnv("darwin", "arm64", getenv, t.TempDir(), noLookPath)
	if tc.SDKRoot != sdkRoot {
		t.Fatalf("SDKRoot = %q, want %q", tc.SDKRoot, sdkRoot)
	}
	if tc.PreferredABI != "arm64-v8a" {
		t.Errorf("PreferredABI = %q, want arm64-v8a", tc.PreferredABI)
	}
	if !tc.Ready {
		t.Errorf("expected tc.Ready=true, missing=%v", tc.MissingTools)
	}
	if tc.EmulatorPath != toolFiles[0] || tc.AVDManagerPath != toolFiles[1] || tc.SDKManagerPath != toolFiles[2] || tc.ADBPath != toolFiles[3] {
		t.Errorf("unexpected tool paths: %+v", tc)
	}
	if !reflect.DeepEqual(tc.InstalledImages, wantImages) {
		t.Errorf("tc.InstalledImages = %v, want %v", tc.InstalledImages, wantImages)
	}
}

func TestParseAVDConfigINIAndDiscoverAVDs(t *testing.T) {
	rootableCfg := `
# Sample AVD config
abi.type=arm64-v8a
hw.cpu.arch=arm64
hw.device.name=pixel_7
hw.ramSize=4096
disk.dataPartition.size=6144M
image.sysdir.1=system-images/android-34/google_apis/arm64-v8a/
PlayStore.enabled=false
`
	parsed := parseAVDConfigINI(rootableCfg)
	if parsed.ABI != "arm64-v8a" || parsed.DeviceName != "pixel_7" || parsed.RAMMB != 4096 || parsed.APILevel != 34 || parsed.Variant != "google_apis" {
		t.Fatalf("unexpected parsed rootable config: %+v", parsed)
	}
	if parsed.PlayStore || !parsed.Rootable {
		t.Errorf("expected PlayStore=false Rootable=true, got %+v", parsed)
	}

	playCfg := `
hw.cpu.arch=x86_64
hw.device.name=pixel_8
hw.ramSize=4G
image.sysdir.1=system-images\android-35\google_apis_playstore\x86_64\
PlayStore.enabled=true
`
	parsedPlay := parseAVDConfigINI(playCfg)
	if parsedPlay.ABI != "x86_64" || parsedPlay.RAMMB != 4096 || parsedPlay.APILevel != 35 || parsedPlay.Variant != "google_apis_playstore" {
		t.Fatalf("unexpected parsed playstore config: %+v", parsedPlay)
	}
	if !parsedPlay.PlayStore || parsedPlay.Rootable {
		t.Errorf("expected PlayStore=true Rootable=false, got %+v", parsedPlay)
	}

	// Test full directory discovery
	avdHome := t.TempDir()
	avdDir := filepath.Join(avdHome, "cap_re_pixel7_a14.avd")
	if err := os.MkdirAll(avdDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(avdDir, "config.ini"), []byte(rootableCfg), 0644); err != nil {
		t.Fatal(err)
	}
	iniContent := "avd.ini.encoding=UTF-8\npath=" + avdDir + "\ntarget=android-34\n"
	if err := os.WriteFile(filepath.Join(avdHome, "cap_re_pixel7_a14.ini"), []byte(iniContent), 0644); err != nil {
		t.Fatal(err)
	}

	avds := discoverAVDsInDir(avdHome)
	if len(avds) != 1 {
		t.Fatalf("len(avds) = %d, want 1", len(avds))
	}
	if avds[0].Name != "cap_re_pixel7_a14" || avds[0].APILevel != 34 || avds[0].ABI != "arm64-v8a" || avds[0].RAMMB != 4096 {
		t.Errorf("unexpected discovered AVD: %+v", avds[0])
	}
}

func TestTuneAVDConfigINI(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.ini")
	orig := "abi.type=arm64-v8a\nhw.ramSize=1536\nhw.keyboard=no\n"
	if err := os.WriteFile(cfgPath, []byte(orig), 0644); err != nil {
		t.Fatal(err)
	}
	if err := tuneAVDConfigINI(cfgPath, 4096, 6144); err != nil {
		t.Fatalf("tuneAVDConfigINI failed: %v", err)
	}
	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	kv := parseKeyValueINI(string(after))
	if kv["hw.ramSize"] != "4096" || kv["hw.keyboard"] != "yes" || kv["hw.gpu.enabled"] != "yes" || kv["hw.gpu.mode"] != "auto" || kv["disk.dataPartition.size"] != "6144M" {
		t.Fatalf("unexpected tuned config: %+v", kv)
	}
	if kv["abi.type"] != "arm64-v8a" {
		t.Errorf("existing key abi.type lost: %+v", kv)
	}
}

func TestStrictAVDValidationRejectsInjections(t *testing.T) {
	badNames := []string{
		"",
		".",
		"..",
		"../evil",
		"avd/nested",
		"avd;rm -rf /",
		"avd$(whoami)",
		"avd`id`",
		"avd name with spaces",
		"avd|cat",
		strings.Repeat("a", 65),
	}
	for _, name := range badNames {
		if err := ValidateAVDName(name); err == nil {
			t.Errorf("ValidateAVDName(%q) = nil, want error", name)
		}
	}

	goodNames := []string{"cap_re_pixel7_a14", "Pixel-7.API_34", "a", strings.Repeat("a", 64)}
	for _, name := range goodNames {
		if err := ValidateAVDName(name); err != nil {
			t.Errorf("ValidateAVDName(%q) unexpected error: %v", name, err)
		}
	}

	badImages := []string{
		"",
		"system-images;android-34;google_apis;arm64-v8a;rm -rf /",
		"system-images;android-34;google_apis;arm64-v8a && echo pwn",
		"system-images;android-34;../evil;arm64-v8a",
		"system-images;android-34;google_apis;mips64",
		"platforms;android-34",
		"system-images;android-abc;google_apis;x86_64",
	}
	for _, img := range badImages {
		if err := ValidateSystemImage(img); err == nil {
			t.Errorf("ValidateSystemImage(%q) = nil, want error", img)
		}
	}

	goodImages := []string{
		"system-images;android-34;google_apis;arm64-v8a",
		"system-images;android-33;google_apis;x86_64",
		"system-images;android-32;default;arm64-v8a",
		"system-images;android-30;google_apis;x86",
		"system-images;android-29;default;armeabi-v7a",
	}
	for _, img := range goodImages {
		if err := ValidateSystemImage(img); err != nil {
			t.Errorf("ValidateSystemImage(%q) unexpected error: %v", img, err)
		}
	}

	badSerials := []string{"", "192.168.1.10:5555", "emulator-5554;id", "emulator-abc", "R58M123456"}
	for _, s := range badSerials {
		if err := ValidateEmulatorSerial(s); err == nil {
			t.Errorf("ValidateEmulatorSerial(%q) = nil, want error", s)
		}
	}
	if err := ValidateEmulatorSerial("emulator-5554"); err != nil {
		t.Errorf("ValidateEmulatorSerial(emulator-5554) unexpected error: %v", err)
	}
}

func TestBuildEmulatorArgsFlagCombinations(t *testing.T) {
	t.Run("all flags enabled", func(t *testing.T) {
		args, err := buildEmulatorArgs(LaunchAVDRequest{
			AVDName:        "cap_re_pixel7_a14",
			WritableSystem: true,
			UseProxy:       true,
			ProxyPort:      8888,
			ColdBoot:       true,
			Headless:       true,
		})
		if err != nil {
			t.Fatalf("buildEmulatorArgs failed: %v", err)
		}
		want := []string{
			"-avd", "cap_re_pixel7_a14",
			"-no-boot-anim",
			"-writable-system",
			"-http-proxy", "127.0.0.1:8888",
			"-no-snapshot-load",
			"-no-window",
			"-dns-server", "8.8.8.8",
		}
		if !reflect.DeepEqual(args, want) {
			t.Fatalf("args = %v, want %v", args, want)
		}
	})

	t.Run("minimal defaults", func(t *testing.T) {
		args, err := buildEmulatorArgs(LaunchAVDRequest{
			AVDName:   "cap_re_aosp_a12l",
			DNSServer: "1.1.1.1",
		})
		if err != nil {
			t.Fatalf("buildEmulatorArgs failed: %v", err)
		}
		want := []string{
			"-avd", "cap_re_aosp_a12l",
			"-no-boot-anim",
			"-dns-server", "1.1.1.1",
		}
		if !reflect.DeepEqual(args, want) {
			t.Fatalf("args = %v, want %v", args, want)
		}
	})

	t.Run("default proxy port when UseProxy and ProxyPort=0", func(t *testing.T) {
		args, err := buildEmulatorArgs(LaunchAVDRequest{
			AVDName:  "cap_re_pixel6_a13",
			UseProxy: true,
		})
		if err != nil {
			t.Fatalf("buildEmulatorArgs failed: %v", err)
		}
		joined := strings.Join(args, " ")
		if !strings.Contains(joined, "-http-proxy 127.0.0.1:8080") {
			t.Fatalf("expected default -http-proxy 127.0.0.1:8080, got %v", args)
		}
	})

	t.Run("invalid inputs rejected", func(t *testing.T) {
		if _, err := buildEmulatorArgs(LaunchAVDRequest{AVDName: "../bad"}); err == nil {
			t.Error("expected error for invalid AVD name")
		}
		if _, err := buildEmulatorArgs(LaunchAVDRequest{AVDName: "valid", UseProxy: true, ProxyPort: 70000}); err == nil {
			t.Error("expected error for out-of-range proxy port")
		}
		if _, err := buildEmulatorArgs(LaunchAVDRequest{AVDName: "valid", DNSServer: "8.8.8.8;id"}); err == nil {
			t.Error("expected error for invalid DNS IP")
		}
	})
}

func writeTestSelfSignedCA(t *testing.T) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "CAP Test CA"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(t.TempDir(), "cap-ca.crt")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, pemBytes, 0644); err != nil {
		t.Fatal(err)
	}
	return certPath
}

func TestBootstrapAVDForCAPSuccessAndGuardrails(t *testing.T) {
	if _, err := BootstrapAVDForCAP(context.Background(), "not-an-emulator", "/tmp/ca.crt", 8080); err == nil {
		t.Fatal("expected invalid serial error")
	}

	certPath := writeTestSelfSignedCA(t)

	origAdb := adbExecFunc
	origPoll := avdPollInterval
	defer func() {
		adbExecFunc = origAdb
		avdPollInterval = origPoll
	}()
	avdPollInterval = 10 * time.Millisecond

	certInjected := false
	adbExecFunc = func(args ...string) (string, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "devices"):
			return "List of devices attached\nemulator-5554\tdevice\n", nil
		case strings.Contains(joined, "getprop sys.boot_completed"):
			return "1", nil
		case strings.HasSuffix(joined, " root"):
			return "restarting adbd as root", nil
		case strings.Contains(joined, "wait-for-device"):
			return "", nil
		case strings.HasSuffix(joined, "shell id"):
			return "uid=0(root) gid=0(root)", nil
		case strings.Contains(joined, "push "):
			return "1 file pushed", nil
		case strings.Contains(joined, "mount -t tmpfs"):
			certInjected = true
			return "OK", nil
		case strings.Contains(joined, "HAS_APEX_DIR"):
			if certInjected {
				return "HAS_APEX_DIR\nAPEX\n", nil
			}
			return "HAS_APEX_DIR\n", nil
		case strings.Contains(joined, "reverse tcp:8080 tcp:8080"):
			return "8080", nil
		case strings.Contains(joined, "settings put global http_proxy 127.0.0.1:8080"):
			return "", nil
		default:
			return "", nil
		}
	}

	res, err := BootstrapAVDForCAP(context.Background(), "emulator-5554", certPath, 8080)
	if err != nil {
		t.Fatalf("BootstrapAVDForCAP failed: %v", err)
	}
	if !res.Success || !res.BootOK || !res.RootOK || !res.CertOK || !res.ProxyOK {
		t.Fatalf("expected full bootstrap success, got: %+v", res)
	}
	if len(res.Steps) != 4 {
		t.Fatalf("len(res.Steps) = %d, want 4", len(res.Steps))
	}
}
