package android

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmulatorAdbRootDirectShellAndSystemCAInstall(t *testing.T) {
	certPath := filepath.Join("testdata", "test-ca.crt")
	if _, err := os.Stat(certPath); err != nil {
		t.Skip("testdata/test-ca.crt not available")
	}

	origExec := adbExecFunc
	t.Cleanup(func() { adbExecFunc = origExec })

	adbdRoot := false
	certInjected := false
	adbRootCalled := false
	usedSuForBindMount := false
	launchedKeyChain := false

	adbExecFunc = func(args ...string) (string, error) {
		if len(args) == 1 && args[0] == "devices" {
			return "List of devices attached\nemulator-5554\tdevice\n", nil
		}
		cmdArgs := args
		if len(cmdArgs) >= 2 && cmdArgs[0] == "-s" {
			cmdArgs = cmdArgs[2:]
		}
		if len(cmdArgs) == 0 {
			return "", nil
		}

		switch cmdArgs[0] {
		case "root":
			adbRootCalled = true
			adbdRoot = true
			return "restarting adbd as root", nil
		case "wait-for-device":
			return "", nil
		case "push":
			return "1 file pushed", nil
		case "shell":
			sh := strings.Join(cmdArgs[1:], " ")
			switch {
			case sh == "id":
				if adbdRoot {
					return "uid=0(root) gid=0(root) context=u:r:su:s0", nil
				}
				return "uid=2000(shell) gid=2000(shell)", nil
			case sh == "su -c id" || sh == "su 0 id":
				return "/system/bin/sh: su: inaccessible or not found", os.ErrNotExist
			case strings.Contains(sh, "echo HAS_APEX_DIR"):
				if certInjected {
					return "HAS_APEX_DIR\nAPEX\nSYSTEM\n", nil
				}
				return "HAS_APEX_DIR\n", nil
			case strings.Contains(sh, "mount -t tmpfs"):
				if strings.HasPrefix(sh, "su ") {
					usedSuForBindMount = true
					return "/system/bin/sh: su: inaccessible or not found", os.ErrNotExist
				}
				certInjected = true
				return "OK", nil
			case strings.Contains(sh, "echo DIRECT_OK"):
				if strings.HasPrefix(sh, "su ") {
					return "/system/bin/sh: su: inaccessible or not found", os.ErrNotExist
				}
				return "DIRECT_OK", nil
			case strings.Contains(sh, "--ez install_cert true"):
				launchedKeyChain = true
				return "Starting: Intent", nil
			default:
				return "", nil
			}
		}
		return "", nil
	}

	// Step 1: IsRooted must auto-enable adb root on emulator-5554 even without su.
	if !IsRooted("emulator-5554") {
		t.Fatalf("expected IsRooted(emulator-5554) = true via adb root")
	}
	if !adbRootCalled {
		t.Fatalf("expected adb root to be invoked for emulator-5554")
	}

	// Step 2: SuShell & SuShellMountMaster must run directly without su wrapper.
	out, err := SuShell("emulator-5554", "echo DIRECT_OK")
	if err != nil || out != "DIRECT_OK" {
		t.Fatalf("SuShell direct execution failed: out=%q err=%v", out, err)
	}
	out, err = SuShellMountMaster("emulator-5554", "echo DIRECT_OK")
	if err != nil || out != "DIRECT_OK" {
		t.Fatalf("SuShellMountMaster direct execution failed: out=%q err=%v", out, err)
	}

	// Step 3: InstallCACert must inject straight into System/APEX trust store via bind_mount.
	res, err := InstallCACert("emulator-5554", certPath)
	if err != nil {
		t.Fatalf("InstallCACert(emulator-5554) failed: %v", err)
	}
	if !res.Success || res.Store != "system" || res.Method != "bind_mount" || res.NeedsManual {
		t.Fatalf("expected zero-click system bind_mount result, got: %+v", res)
	}
	if usedSuForBindMount {
		t.Errorf("expected BuildBindMountScript to run directly on adb-root emulator without su wrapper")
	}
	if launchedKeyChain {
		t.Errorf("must not launch KeyChain installer on rooted emulator")
	}
}

func TestAOSPSuZeroFallback(t *testing.T) {
	origExec := adbExecFunc
	t.Cleanup(func() { adbExecFunc = origExec })

	var sawSuZeroID, sawSuZeroCmd bool
	adbExecFunc = func(args ...string) (string, error) {
		cmdArgs := args
		if len(cmdArgs) >= 2 && cmdArgs[0] == "-s" {
			cmdArgs = cmdArgs[2:]
		}
		if len(cmdArgs) > 0 && cmdArgs[0] == "shell" {
			sh := strings.Join(cmdArgs[1:], " ")
			switch {
			case sh == "id":
				return "uid=2000(shell) gid=2000(shell)", nil
			case sh == "su -c id":
				return "su: invalid uid/gid '-c'", errors.New("exit status 1")
			case sh == "su 0 id":
				sawSuZeroID = true
				return "uid=0(root) gid=0(root)", nil
			case strings.HasPrefix(sh, "su --mount-master -c "):
				return "su: invalid uid/gid '--mount-master'", errors.New("exit status 1")
			case strings.HasPrefix(sh, "su -c "):
				return "su: invalid uid/gid '-c'", errors.New("exit status 1")
			case strings.HasPrefix(sh, "su 0 sh -c "):
				sawSuZeroCmd = true
				return "AOSP_OK", nil
			}
		}
		return "", nil
	}

	if !IsRooted("AOSP_DEV") {
		t.Fatalf("expected IsRooted to succeed via AOSP `su 0 id`")
	}
	if !sawSuZeroID {
		t.Fatalf("expected `su 0 id` probe to be called")
	}

	out, err := SuShellMountMaster("AOSP_DEV", "echo AOSP_OK")
	if err != nil || out != "AOSP_OK" || !sawSuZeroCmd {
		t.Fatalf("expected SuShellMountMaster -> SuShell -> `su 0 sh -c` fallback, got out=%q err=%v sawSuZeroCmd=%v", out, err, sawSuZeroCmd)
	}
}

func TestInstallCACertAndroid14NonRootedOpensSettingsDirectly(t *testing.T) {
	certPath := filepath.Join("testdata", "test-ca.crt")
	if _, err := os.Stat(certPath); err != nil {
		t.Skip("testdata/test-ca.crt not available")
	}

	t.Run("direct InstallCaCertificateWarning", func(t *testing.T) {
		origExec := adbExecFunc
		t.Cleanup(func() { adbExecFunc = origExec })

		pushedDownload := false
		mediaScanned := false
		syncedCompanion := false
		launchedKeyChain := false
		launchedCaWarning := false

		adbExecFunc = func(args ...string) (string, error) {
			if len(args) == 1 && args[0] == "devices" {
				return "List of devices attached\nPIXEL14_NONROOT\tdevice\n", nil
			}
			cmdArgs := args
			if len(cmdArgs) >= 2 && cmdArgs[0] == "-s" {
				cmdArgs = cmdArgs[2:]
			}
			switch cmdArgs[0] {
			case "push":
				if len(cmdArgs) >= 3 && cmdArgs[2] == CompanionCertPath {
					pushedDownload = true
				}
				return "1 file pushed", nil
			case "shell":
				sh := strings.Join(cmdArgs[1:], " ")
				switch {
				case sh == "id":
					return "uid=2000(shell) gid=2000(shell)", nil
				case sh == "su -c id" || sh == "su 0 id":
					return "su: not found", os.ErrNotExist
				case sh == "getprop ro.build.version.sdk":
					return "34", nil
				case strings.Contains(sh, "MEDIA_SCANNER_SCAN_FILE"):
					mediaScanned = true
					return "Broadcast completed: result=0", nil
				case strings.Contains(sh, companionActionSyncCert):
					syncedCompanion = true
					return "Broadcast completed: result=-1", nil
				case strings.Contains(sh, "--ez install_cert true"):
					launchedKeyChain = true
					return "Starting: Intent", nil
				case strings.Contains(sh, "com.android.settings/.security.InstallCaCertificateWarning"):
					launchedCaWarning = true
					return "Starting: Intent { cmp=com.android.settings/.security.InstallCaCertificateWarning }", nil
				}
			}
			return "", nil
		}

		res, err := InstallCACert("PIXEL14_NONROOT", certPath)
		if err != nil {
			t.Fatalf("InstallCACert failed: %v", err)
		}
		if !res.Success || res.Store != "user" || res.Method != "settings_ca_installer" || !res.NeedsManual {
			t.Fatalf("unexpected Android 14 non-root result: %+v", res)
		}
		if !pushedDownload || !mediaScanned || !syncedCompanion || !launchedCaWarning {
			t.Errorf("missing expected steps: push=%v scan=%v sync=%v caWarning=%v",
				pushedDownload, mediaScanned, syncedCompanion, launchedCaWarning)
		}
		if launchedKeyChain {
			t.Errorf("must NOT call EXTRA_INSTALL_CERT=true (KeyChain.createInstallIntent) on Android 11+ (SDK 34)")
		}
		if !strings.Contains(res.Message, "Download/cap-ca.crt") {
			t.Errorf("expected Download/cap-ca.crt guidance in message, got %q", res.Message)
		}
	})

	t.Run("fallback to EncryptionAndCredentialActivity and SECURITY_SETTINGS", func(t *testing.T) {
		origExec := adbExecFunc
		t.Cleanup(func() { adbExecFunc = origExec })

		var attempts []string
		adbExecFunc = func(args ...string) (string, error) {
			if len(args) == 1 && args[0] == "devices" {
				return "List of devices attached\nOEM14\tdevice\n", nil
			}
			cmdArgs := args
			if len(cmdArgs) >= 2 && cmdArgs[0] == "-s" {
				cmdArgs = cmdArgs[2:]
			}
			switch cmdArgs[0] {
			case "push":
				return "1 file pushed", nil
			case "shell":
				sh := strings.Join(cmdArgs[1:], " ")
				switch {
				case sh == "id":
					return "uid=2000(shell)", nil
				case sh == "su -c id" || sh == "su 0 id":
					return "su: not found", os.ErrNotExist
				case sh == "getprop ro.build.version.sdk":
					return "34", nil
				case strings.Contains(sh, "InstallCaCertificateWarning"):
					attempts = append(attempts, "warning")
					return "Error type 3\nError: Activity class does not exist.", errors.New("exit status 1")
				case strings.Contains(sh, "EncryptionAndCredentialActivity"):
					attempts = append(attempts, "encryption")
					return "java.lang.SecurityException: Permission Denial", errors.New("exit status 1")
				case strings.Contains(sh, "android.settings.SECURITY_SETTINGS"):
					attempts = append(attempts, "security")
					return "Starting: Intent { act=android.settings.SECURITY_SETTINGS }", nil
				}
			}
			return "", nil
		}

		res, err := InstallCACert("OEM14", certPath)
		if err != nil {
			t.Fatalf("InstallCACert failed: %v", err)
		}
		if !res.Success || res.Method != "settings_ca_installer" {
			t.Fatalf("unexpected result: %+v", res)
		}
		if strings.Join(attempts, ",") != "warning,encryption,security" {
			t.Errorf("expected full fallback chain warning,encryption,security; got %v", attempts)
		}
	})
}

func TestInstallCACertPlayStoreProdEmulatorRecommendsRootableAVD(t *testing.T) {
	certPath := filepath.Join("testdata", "test-ca.crt")
	if _, err := os.Stat(certPath); err != nil {
		t.Skip("testdata/test-ca.crt not available")
	}

	origExec := adbExecFunc
	t.Cleanup(func() { adbExecFunc = origExec })

	launchedKeyChain := false
	launchedSettings := false

	adbExecFunc = func(args ...string) (string, error) {
		if len(args) == 1 && args[0] == "devices" {
			return "List of devices attached\nemulator-5556\tdevice\n", nil
		}
		cmdArgs := args
		if len(cmdArgs) >= 2 && cmdArgs[0] == "-s" {
			cmdArgs = cmdArgs[2:]
		}
		switch cmdArgs[0] {
		case "root":
			return "adbd cannot run as root in production builds", nil
		case "push":
			return "1 file pushed", nil
		case "shell":
			sh := strings.Join(cmdArgs[1:], " ")
			switch {
			case sh == "id":
				return "uid=2000(shell) gid=2000(shell)", nil
			case sh == "su -c id" || sh == "su 0 id":
				return "/system/bin/sh: su: inaccessible or not found", os.ErrNotExist
			case sh == "getprop ro.build.version.sdk":
				return "34", nil
			case strings.Contains(sh, "--ez install_cert true"):
				launchedKeyChain = true
				return "Starting: Intent", nil
			case strings.Contains(sh, "InstallCaCertificateWarning"):
				launchedSettings = true
				return "Starting: Intent", nil
			}
		}
		return "", nil
	}

	enabled, prodBuild := TryEnableAdbRoot("emulator-5556")
	if enabled || !prodBuild {
		t.Fatalf("TryEnableAdbRoot(prod emulator) = (%v, %v), want (false, true)", enabled, prodBuild)
	}

	res, err := InstallCACert("emulator-5556", certPath)
	if err != nil {
		t.Fatalf("InstallCACert(prod emulator) failed: %v", err)
	}
	if !res.Success || res.Store != "user" || res.Method != "settings_ca_installer" || !res.NeedsManual {
		t.Fatalf("unexpected prod emulator result: %+v", res)
	}
	if launchedKeyChain {
		t.Errorf("must not invoke KeyChain on Android 14 Play Store emulator")
	}
	if !launchedSettings {
		t.Errorf("expected Settings CA installer to open on Play Store emulator")
	}
	if !strings.Contains(res.Message, "google_apis") || !strings.Contains(res.Message, "Play Store") {
		t.Errorf("expected google_apis Rootable AVD recommendation in message, got: %q", res.Message)
	}
}
