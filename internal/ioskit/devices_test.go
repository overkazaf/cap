package ioskit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestValidateUDIDAndBundleID(t *testing.T) {
	validUDIDs := []string{
		"A1B2C3D4-E5F6-4789-ABCD-0123456789AB",
		"00008120-001A2B3C4D5E6F7A",
		"0123456789abcdef0123456789abcdef01234567",
		"12345678",
	}
	for _, u := range validUDIDs {
		if err := ValidateUDID(u); err != nil {
			t.Errorf("expected UDID %q to be valid, got %v", u, err)
		}
	}

	invalidUDIDs := []string{
		"",
		"short",
		"-u",
		"--help-flag",
		"A1B2C3D4;rm -rf /",
		"A1B2C3D4/../../etc",
		"A1B2C3D4 E5F6",
		strings.Repeat("A", 65),
	}
	for _, u := range invalidUDIDs {
		if err := ValidateUDID(u); err == nil {
			t.Errorf("expected UDID %q to be rejected", u)
		}
	}

	validBundles := []string{
		"com.example.demo",
		"com.apple.mobilesafari",
		"org.cap-lab.test_app1",
	}
	for _, b := range validBundles {
		if err := ValidateBundleID(b); err != nil {
			t.Errorf("expected bundleID %q to be valid, got %v", b, err)
		}
	}

	invalidBundles := []string{
		"",
		"-flag",
		"com.example..evil",
		"com.example/app",
		"com.example;id",
		"com.example app",
	}
	for _, b := range invalidBundles {
		if err := ValidateBundleID(b); err == nil {
			t.Errorf("expected bundleID %q to be rejected", b)
		}
	}
}

func TestParseSimctlDevicesJSON(t *testing.T) {
	raw := `{
		"devices": {
			"com.apple.CoreSimulator.SimRuntime.iOS-17-5": [
				{
					"udid": "11111111-2222-3333-4444-555555555555",
					"name": "iPhone 15 Pro",
					"state": "Booted",
					"isAvailable": true,
					"deviceTypeIdentifier": "com.apple.CoreSimulator.SimDeviceType.iPhone-15-Pro"
				},
				{
					"udid": "22222222-3333-4444-5555-666666666666",
					"name": "iPhone 14",
					"state": "Shutdown",
					"isAvailable": true,
					"deviceTypeIdentifier": "com.apple.CoreSimulator.SimDeviceType.iPhone-14"
				},
				{
					"udid": "33333333-4444-5555-6666-777777777777",
					"name": "Unavailable Phone",
					"state": "Shutdown",
					"isAvailable": false
				}
			],
			"com.apple.CoreSimulator.SimRuntime.watchOS-10-4": [
				{
					"udid": "44444444-5555-6666-7777-888888888888",
					"name": "Apple Watch Series 9",
					"state": "Shutdown",
					"isAvailable": true
				}
			]
		}
	}`

	devs, err := parseSimctlDevicesJSON([]byte(raw), "amd64")
	if err != nil {
		t.Fatalf("parseSimctlDevicesJSON: %v", err)
	}
	if len(devs) != 3 {
		t.Fatalf("expected 3 available simulators, got %d: %+v", len(devs), devs)
	}
	sorted := dedupAndSortIOSDevices(devs)
	if sorted[0].Name != "iPhone 15 Pro" || sorted[0].State != "Booted" || sorted[0].IOSVersion != "17.5" || !sorted[0].IsSimulator || sorted[0].Kind != DeviceKindSimulator || sorted[0].Arch != "x86_64" {
		t.Errorf("unexpected first simulator: %+v", sorted[0])
	}
}

func TestParseDevicectlAndIDeviceInfoAndDedupSort(t *testing.T) {
	devctlJSON := `{
		"result": {
			"devices": [
				{
					"identifier": "CORE-DEV-1",
					"connectionProperties": {
						"transportType": "wired",
						"tunnelState": "connected",
						"pairingState": "paired"
					},
					"deviceProperties": {
						"name": "Lab iPhone 15",
						"osVersionNumber": "17.6.1"
					},
					"hardwareProperties": {
						"udid": "00008120-001A2B3C4D5E6F7A",
						"productType": "iPhone16,1",
						"cpuType": { "name": "arm64e" }
					}
				},
				{
					"identifier": "CORE-DEV-2",
					"connectionProperties": {
						"transportType": "localNetwork",
						"tunnelState": "disconnected",
						"pairingState": "paired"
					},
					"deviceProperties": {
						"name": "WiFi iPad",
						"osVersionNumber": "17.4"
					},
					"hardwareProperties": {
						"udid": "00008103-000123456789ABCD",
						"productType": "iPad13,4"
					}
				}
			]
		}
	}`

	dcDevs, err := parseDevicectlDevicesJSON([]byte(devctlJSON))
	if err != nil {
		t.Fatalf("parseDevicectlDevicesJSON: %v", err)
	}
	if len(dcDevs) != 2 {
		t.Fatalf("expected 2 devicectl devices, got %d", len(dcDevs))
	}

	infoOut := `
DeviceName: Lab iPhone 15
ProductVersion: 17.6.1
ProductType: iPhone16,1
CPUArchitecture: arm64e
WiFiAddress: aa:bb:cc:dd:ee:ff
`
	kv := parseIDeviceInfo(infoOut)
	if kv["DeviceName"] != "Lab iPhone 15" || kv["ProductVersion"] != "17.6.1" || kv["ProductType"] != "iPhone16,1" || kv["CPUArchitecture"] != "arm64e" || kv["WiFiAddress"] != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("unexpected ideviceinfo map: %+v", kv)
	}

	combined := []IOSDeviceInfo{
		{UDID: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", Name: "Shutdown Sim", Kind: DeviceKindSimulator, State: DeviceStateShutdown, IsSimulator: true},
		{UDID: "11111111-2222-3333-4444-555555555555", Name: "Booted Sim", Kind: DeviceKindSimulator, State: DeviceStateBooted, IsSimulator: true},
		dcDevs[1],
		dcDevs[0],
		// Duplicate UDID from idevice_id (lowercase) to verify dedup & merge:
		{UDID: "00008120-001a2b3c4d5e6f7a", Name: "iOS Device", Kind: DeviceKindUSB, State: DeviceStateConnected, IsSimulator: false, Connection: ConnectionUSB},
	}

	sorted := dedupAndSortIOSDevices(combined)
	if len(sorted) != 4 {
		t.Fatalf("expected 4 deduplicated devices, got %d: %+v", len(sorted), sorted)
	}
	if sorted[0].UDID != "00008120-001A2B3C4D5E6F7A" || sorted[0].State != DeviceStateConnected || sorted[0].Name != "Lab iPhone 15" {
		t.Errorf("expected Connected USB device first, got %+v", sorted[0])
	}
	if sorted[1].Name != "Booted Sim" || sorted[1].State != DeviceStateBooted {
		t.Errorf("expected Booted Simulator second, got %+v", sorted[1])
	}
	if sorted[2].Name != "Shutdown Sim" {
		t.Errorf("expected Shutdown Sim third, got %+v", sorted[2])
	}
	if sorted[3].Name != "WiFi iPad" {
		t.Errorf("expected Disconnected WiFi iPad last, got %+v", sorted[3])
	}
}

func TestListIOSDevices_GracefulWhenToolsAbsent(t *testing.T) {
	emptyRunner := &fakeRunner{}
	devs, err := listIOSDevicesWith(context.Background(), "linux", "amd64", emptyRunner)
	if err != nil {
		t.Fatalf("expected nil error when no iOS tools installed, got %v", err)
	}
	if devs == nil || len(devs) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", devs)
	}
}

func TestListIOSDevices_CombinedSources(t *testing.T) {
	r := &fakeRunner{
		paths: map[string]string{
			"xcrun":       "/usr/bin/xcrun",
			"idevice_id":  "/opt/homebrew/bin/idevice_id",
			"ideviceinfo": "/opt/homebrew/bin/ideviceinfo",
		},
		runs: map[string]fakeRunResp{
			"/usr/bin/xcrun simctl list devices available -j": {
				stdout: `{"devices":{"com.apple.CoreSimulator.SimRuntime.iOS-18-0":[{"udid":"AAAAAAAA-1111-2222-3333-444444444444","name":"iPhone 16","state":"Booted","isAvailable":true}]}}`,
			},
			"/opt/homebrew/bin/idevice_id -l": {
				stdout: "00008120-001A2B3C4D5E6F7A\n",
			},
			"/opt/homebrew/bin/ideviceinfo -u 00008120-001A2B3C4D5E6F7A": {
				stdout: "DeviceName: Test iPhone\nProductVersion: 17.5\nProductType: iPhone15,2\nCPUArchitecture: arm64e\n",
			},
		},
	}

	devs, err := listIOSDevicesWith(context.Background(), "darwin", "arm64", r)
	if err != nil {
		t.Fatalf("listIOSDevicesWith: %v", err)
	}
	if len(devs) != 2 {
		t.Fatalf("expected 2 devices, got %d: %+v", len(devs), devs)
	}
	if devs[0].Kind != DeviceKindUSB || devs[0].Name != "Test iPhone" || devs[0].IOSVersion != "17.5" {
		t.Errorf("unexpected first device: %+v", devs[0])
	}
	if devs[1].Kind != DeviceKindSimulator || devs[1].Name != "iPhone 16" || devs[1].Arch != "arm64" {
		t.Errorf("unexpected second device: %+v", devs[1])
	}
}

func TestParseIDeviceInstallerListAndSimctlApps(t *testing.T) {
	csvOut := `CFBundleIdentifier, CFBundleVersion, CFBundleDisplayName
com.apple.mobilesafari, "17.5", "Safari"
com.example.shop, "2.3.1", "Shop Demo"
com.acme.wallet, "1.0.0", "Acme Wallet"
`
	apps := sortIOSApps(parseIDeviceInstallerList(csvOut))
	if len(apps) != 3 {
		t.Fatalf("expected 3 apps, got %d: %+v", len(apps), apps)
	}
	// User apps must sort before com.apple.* system apps.
	if apps[0].BundleID != "com.acme.wallet" || apps[0].IsSystem {
		t.Errorf("expected Acme Wallet first (user app), got %+v", apps[0])
	}
	if apps[1].BundleID != "com.example.shop" || apps[1].Version != "2.3.1" || apps[1].IsSystem {
		t.Errorf("expected Shop Demo second, got %+v", apps[1])
	}
	if apps[2].BundleID != "com.apple.mobilesafari" || !apps[2].IsSystem {
		t.Errorf("expected Safari last (system app), got %+v", apps[2])
	}

	legacyOut := `Total: 2 apps
com.example.legacy - Legacy Client 4.2.0
com.apple.Preferences - Settings 1.0
`
	legacyApps := sortIOSApps(parseIDeviceInstallerList(legacyOut))
	if len(legacyApps) != 2 || legacyApps[0].BundleID != "com.example.legacy" || legacyApps[0].Version != "4.2.0" || legacyApps[0].Name != "Legacy Client" {
		t.Errorf("unexpected legacy parse result: %+v", legacyApps)
	}

	openStep := `{
    "com.apple.mobilesafari" = {
        ApplicationType = System;
        CFBundleDisplayName = Safari;
        CFBundleIdentifier = "com.apple.mobilesafari";
        CFBundleShortVersionString = "17.5";
        Path = "/Applications/MobileSafari.app";
    };
    "com.example.demo" = {
        ApplicationType = User;
        CFBundleDisplayName = "Demo App";
        CFBundleIdentifier = "com.example.demo";
        CFBundleShortVersionString = "3.1.4";
        Path = "/Users/dev/Demo.app";
    };
}`
	simApps := sortIOSApps(parseOpenStepAppsFallback(openStep))
	if len(simApps) != 2 {
		t.Fatalf("expected 2 simulator apps, got %d: %+v", len(simApps), simApps)
	}
	if simApps[0].BundleID != "com.example.demo" || simApps[0].IsSystem || simApps[0].Version != "3.1.4" || simApps[0].Path != "/Users/dev/Demo.app" {
		t.Errorf("unexpected first simulator app: %+v", simApps[0])
	}
	if simApps[1].BundleID != "com.apple.mobilesafari" || !simApps[1].IsSystem {
		t.Errorf("unexpected second simulator app: %+v", simApps[1])
	}
}

func TestSimulatorActionsValidationAndErrors(t *testing.T) {
	tmp := t.TempDir()
	certFile := filepath.Join(tmp, "cap-ca.pem")
	if err := os.WriteFile(certFile, []byte("dummy"), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}

	r := &fakeRunner{
		paths: map[string]string{"xcrun": "/usr/bin/xcrun"},
		runs: map[string]fakeRunResp{
			"/usr/bin/xcrun simctl keychain AAAAAAAA-1111-2222-3333-444444444444 add-root-cert " + certFile: {},
			"/usr/bin/xcrun simctl boot AAAAAAAA-1111-2222-3333-444444444444": {
				stderr: "Unable to boot device in current state: Booted",
				err:    errors.New("exit status 149"),
			},
			"/usr/bin/xcrun simctl launch AAAAAAAA-1111-2222-3333-444444444444 com.example.demo": {
				stdout: "com.example.demo: 12345\n",
			},
		},
	}

	// Non-darwin rejected cleanly.
	if err := installSimulatorCACertWith(context.Background(), "AAAAAAAA-1111-2222-3333-444444444444", certFile, "linux", r); err == nil {
		t.Error("expected non-darwin CA trust to fail")
	}
	// Missing cert file rejected.
	if err := installSimulatorCACertWith(context.Background(), "AAAAAAAA-1111-2222-3333-444444444444", filepath.Join(tmp, "missing.pem"), "darwin", r); err == nil {
		t.Error("expected missing CA file to fail")
	}
	// Valid darwin CA trust succeeds.
	if err := installSimulatorCACertWith(context.Background(), "AAAAAAAA-1111-2222-3333-444444444444", certFile, "darwin", r); err != nil {
		t.Errorf("expected simulator CA trust success, got %v", err)
	}
	// BootSimulator treats already-booted as idempotent success.
	if err := bootSimulatorWith(context.Background(), "AAAAAAAA-1111-2222-3333-444444444444", "darwin", r); err != nil {
		t.Errorf("expected already-booted simulator to succeed idempotently, got %v", err)
	}
	// LaunchSimulatorApp validates bundleID and succeeds.
	if err := launchSimulatorAppWith(context.Background(), "AAAAAAAA-1111-2222-3333-444444444444", "com.example.demo", "darwin", r); err != nil {
		t.Errorf("expected simulator launch success, got %v", err)
	}
	if err := launchSimulatorAppWith(context.Background(), "AAAAAAAA-1111-2222-3333-444444444444", "com.evil;rm -rf /", "darwin", r); err == nil {
		t.Error("expected invalid bundleID to be rejected")
	}
}

func TestListIOSApps_USBFallbackToPyMobileDevice3(t *testing.T) {
	udid := "00008120-001A2B3C4D5E6F7A"
	r := &fakeRunner{
		paths: map[string]string{
			"pymobiledevice3": "/opt/homebrew/bin/pymobiledevice3",
		},
		runs: map[string]fakeRunResp{
			"/opt/homebrew/bin/pymobiledevice3 apps list --udid " + udid: {
				stdout: `{"com.example.pay":{"CFBundleDisplayName":"PayApp","CFBundleShortVersionString":"4.1","ApplicationType":"User","Path":"/private/var/containers/PayApp.app"}}`,
			},
		},
	}

	apps, err := listIOSAppsWith(context.Background(), udid, false, "darwin", r)
	if err != nil {
		t.Fatalf("listIOSAppsWith USB fallback: %v", err)
	}
	if len(apps) != 1 || apps[0].BundleID != "com.example.pay" || apps[0].Name != "PayApp" || apps[0].Version != "4.1" || apps[0].IsSystem {
		t.Fatalf("unexpected USB apps: %+v", apps)
	}
}

func TestRunBoundedLogStream_MaxLinesAndTimeoutNeverHangs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test skipped on Windows")
	}

	tmp := t.TempDir()
	// 1. High-volume stream script that would emit 5000 lines unless stopped early.
	floodScript := filepath.Join(tmp, "flood.sh")
	if err := os.WriteFile(floodScript, []byte("#!/bin/sh\ni=0\nwhile [ $i -lt 5000 ]; do\n  echo \"line-$i AuthSigner request\"\n  i=$((i+1))\ndone\nsleep 30\n"), 0o755); err != nil {
		t.Fatalf("write flood script: %v", err)
	}

	start := time.Now()
	lines, truncated, err := runBoundedLogStream(context.Background(), 5*time.Second, "authsigner", 10, true, floodScript)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("runBoundedLogStream(flood): %v", err)
	}
	if len(lines) != 10 || !truncated {
		t.Fatalf("expected 10 truncated lines, got len=%d truncated=%v", len(lines), truncated)
	}
	if elapsed > 2*time.Second {
		t.Errorf("expected early termination on maxLines without waiting for sleep, took %v", elapsed)
	}

	// 2. Slow live stream script that emits 2 lines then sleeps forever — must stop at timeout.
	slowScript := filepath.Join(tmp, "slow.sh")
	if err := os.WriteFile(slowScript, []byte("#!/bin/sh\necho \"first match\"\necho \"ignored line\"\necho \"second match\"\nsleep 30\n"), 0o755); err != nil {
		t.Fatalf("write slow script: %v", err)
	}

	start = time.Now()
	lines2, truncated2, err := runBoundedLogStream(context.Background(), 400*time.Millisecond, "MATCH", 50, true, slowScript)
	elapsed = time.Since(start)
	if err != nil {
		t.Fatalf("runBoundedLogStream(slow): %v", err)
	}
	if len(lines2) != 2 || !truncated2 {
		t.Fatalf("expected 2 filtered lines with truncated=true on deadline, got len=%d truncated=%v lines=%v", len(lines2), truncated2, lines2)
	}
	if elapsed > 2*time.Second {
		t.Errorf("expected live stream to terminate promptly at deadline, took %v", elapsed)
	}
}
