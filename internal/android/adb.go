// Package android implements one-command Android device setup for HTTP(S)
// traffic capture: discovering connected ADB devices, pointing the
// device-wide Wi-Fi proxy at cap, installing cap's CA certificate into
// the device's trust store, and deploying the Cap Guard companion APK for
// autonomous disconnect proxy cleanup.
//
// All device interaction goes through the `adb` binary via os/exec — there
// is no direct ADB protocol implementation here.
package android

import (
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Device is a single entry reported by `adb devices`.
type Device struct {
	Serial string `json:"serial"`
	State  string `json:"state"` // "device", "unauthorized", "offline"
}

// SetupOptions configures Setup and SetupDetailed.
type SetupOptions struct {
	ProxyHost     string // host IP the device connects to (auto-detect if empty)
	ProxyPort     string // cap's proxy port (default "8080")
	Serial        string // specific device serial (empty = auto-detect first)
	CACertPath    string // path to CA cert file
	InstallCert   bool   // whether to push & install CA cert
	VPN           bool   // use iptables + cap-redir instead of system proxy
	RedirBinary   string // path to cross-compiled cap-redir binary (optional)
	RedirPort     string // local port for cap-redir on device (default "9999")
	NoCompanion   bool   // disable installing/starting Companion Guard APK (enabled by default)
	HeartbeatMs   int    // companion watchdog heartbeat interval ms (default 3000)
	MissThreshold int    // companion consecutive misses before auto-cleanup (default 3)
}

// adbExecFunc executes `adb args...`. Replaced in unit tests to verify ADB
// command sequences without requiring a physical device.
var adbExecFunc = func(args ...string) (string, error) {
	out, err := exec.Command("adb", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// ParseDeviceList parses the output of `adb devices`. The banner line
// ("List of devices attached"), blank lines, and ADB server/daemon status
// lines (which start with "*", e.g. "* daemon started successfully") are
// ignored. Every remaining well-formed "<serial>\t<state>" line is
// returned regardless of state, so callers can tell a ready "device" apart
// from "unauthorized" or "offline" entries.
func ParseDeviceList(output string) []Device {
	var devices []Device
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "List of") || strings.HasPrefix(line, "*") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		devices = append(devices, Device{Serial: fields[0], State: fields[1]})
	}
	return devices
}

// ParseProxySetting parses the value returned by
// `adb shell settings get global http_proxy`. Android reports an unset
// proxy as the literal string "null", and cap itself clears the proxy by
// writing ":0" (see Teardown); an empty string is also treated as unset.
// Any other value is expected to be "host:port".
func ParseProxySetting(setting string) (host, port string) {
	setting = strings.TrimSpace(setting)
	if setting == "" || strings.EqualFold(setting, "null") || setting == ":0" || setting == ":" {
		return "", ""
	}
	idx := strings.LastIndex(setting, ":")
	switch {
	case idx < 0:
		return setting, ""
	case idx == len(setting)-1:
		return setting[:idx], ""
	default:
		return setting[:idx], setting[idx+1:]
	}
}

// ListDevices runs `adb devices` and parses the result.
func ListDevices() ([]Device, error) {
	out, err := AdbCmd("", "devices")
	if err != nil {
		return nil, fmt.Errorf("adb devices: %w", err)
	}
	return ParseDeviceList(out), nil
}

// GetDeviceSerial resolves which device to operate on. If preferred is
// non-empty, it must match a connected device, and that device must be in
// "device" state. Otherwise the first connected device in "device" state
// is used. A device present but unauthorized/offline produces a clear,
// actionable error rather than being silently skipped when explicitly
// requested.
func GetDeviceSerial(preferred string) (string, error) {
	devices, err := ListDevices()
	if err != nil {
		return "", err
	}
	if len(devices) == 0 {
		return "", fmt.Errorf("no Android device connected (check `adb devices`)")
	}

	if preferred != "" {
		for _, d := range devices {
			if d.Serial != preferred {
				continue
			}
			if d.State != "device" {
				return "", fmt.Errorf("device %s is %s, not ready (check `adb devices`)", d.Serial, d.State)
			}
			return d.Serial, nil
		}
		return "", fmt.Errorf("device %q not found (check `adb devices`)", preferred)
	}

	for _, d := range devices {
		if d.State == "device" {
			return d.Serial, nil
		}
	}
	return "", fmt.Errorf("no ready device found, connected: %+v", devices)
}

// AdbCmd runs `adb [-s serial] args...` and returns combined stdout+stderr,
// trimmed of surrounding whitespace. serial may be empty to omit -s.
func AdbCmd(serial string, args ...string) (string, error) {
	full := make([]string, 0, len(args)+2)
	if serial != "" {
		full = append(full, "-s", serial)
	}
	full = append(full, args...)
	return adbExecFunc(full...)
}

// AdbShell runs `adb [-s serial] shell cmd`.
func AdbShell(serial, cmd string) (string, error) {
	return AdbCmd(serial, "shell", cmd)
}

// adbRootWaitTimeout and adbRootPollInterval bound how long TryEnableAdbRoot
// waits for adbd to restart as uid=0. Overridden in unit tests when needed.
var (
	adbRootWaitTimeout  = 3 * time.Second
	adbRootPollInterval = 250 * time.Millisecond
)

// isEmulatorSerial reports whether serial refers to a local Android Emulator
// instance (`emulator-<port>`).
func isEmulatorSerial(serial string) bool {
	return strings.HasPrefix(strings.TrimSpace(serial), "emulator-")
}

// IsAdbRoot reports whether `adb shell` itself already runs as uid=0(root)
// (e.g. rootable Android Emulators or userdebug builds after `adb root`).
func IsAdbRoot(serial string) bool {
	out, err := AdbShell(serial, "id")
	return err == nil && strings.Contains(out, "uid=0")
}

// TryEnableAdbRoot runs `adb root` on the target device and waits briefly for
// `adb shell id` to report uid=0. If the device is a production/Play Store
// build that refuses `adb root`, prodBuild is returned as true.
func TryEnableAdbRoot(serial string) (enabled bool, prodBuild bool) {
	if IsAdbRoot(serial) {
		return true, false
	}
	out, err := AdbCmd(serial, "root")
	lower := strings.ToLower(out)
	if strings.Contains(lower, "cannot run as root in production") {
		return false, true
	}
	if err != nil && !strings.Contains(lower, "already running as root") {
		return false, false
	}
	// Fast check first so unit tests and already-elevated adbd return immediately.
	if IsAdbRoot(serial) {
		return true, false
	}
	_, _ = AdbCmd(serial, "wait-for-device")
	deadline := time.Now().Add(adbRootWaitTimeout)
	for {
		if IsAdbRoot(serial) {
			return true, false
		}
		if time.Now().After(deadline) {
			return false, false
		}
		time.Sleep(adbRootPollInterval)
	}
}

func isSuSyntaxError(out string) bool {
	lower := strings.ToLower(out)
	return strings.Contains(lower, "unknown option") ||
		strings.Contains(lower, "invalid option") ||
		strings.Contains(lower, "unrecognized option") ||
		strings.Contains(lower, "invalid uid/gid") ||
		strings.Contains(lower, "usage:")
}

func isSuMissingError(out string) bool {
	lower := strings.ToLower(out)
	return strings.Contains(lower, "su: inaccessible") ||
		strings.Contains(lower, "su: not found") ||
		strings.Contains(lower, "su: no such file") ||
		(strings.Contains(lower, "inaccessible or not found") && strings.Contains(lower, "su"))
}

// SuShell runs a command as root on the device. It executes directly when
// `adb shell` is already uid=0 (e.g. `adb root` emulators), otherwise runs
// `su -c '...'` with automatic fallback to AOSP `su 0 sh -c '...'` and
// emulator `adb root` elevation.
func SuShell(serial, cmd string) (string, error) {
	if IsAdbRoot(serial) {
		return AdbShell(serial, cmd)
	}
	escaped := strings.ReplaceAll(cmd, "'", "'\\''")
	out, err := AdbShell(serial, fmt.Sprintf("su -c '%s'", escaped))
	if err == nil {
		return out, nil
	}
	if isSuSyntaxError(out) {
		out2, err2 := AdbShell(serial, fmt.Sprintf("su 0 sh -c '%s'", escaped))
		if err2 == nil {
			return out2, nil
		}
		if isEmulatorSerial(serial) {
			if enabled, _ := TryEnableAdbRoot(serial); enabled {
				return AdbShell(serial, cmd)
			}
		}
		return out2, err2
	}
	if isSuMissingError(out) && isEmulatorSerial(serial) {
		if enabled, _ := TryEnableAdbRoot(serial); enabled {
			return AdbShell(serial, cmd)
		}
	}
	return out, err
}

// SuShellMountMaster runs a command in the global mount namespace: directly
// when `adb shell` is already uid=0 (`adb root` emulators), otherwise via
// Magisk's `su --mount-master -c` with automatic fallback to SuShell when
// `--mount-master` or `su` syntax isn't supported.
func SuShellMountMaster(serial, cmd string) (string, error) {
	if IsAdbRoot(serial) {
		return AdbShell(serial, cmd)
	}
	escaped := strings.ReplaceAll(cmd, "'", "'\\''")
	out, err := AdbShell(serial, fmt.Sprintf("su --mount-master -c '%s'", escaped))
	if err != nil {
		if isSuSyntaxError(out) || isSuMissingError(out) {
			return SuShell(serial, cmd)
		}
	}
	return out, err
}

// ensureRootAccess verifies root availability via direct `adb root` (uid=0),
// standard `su -c id`, AOSP `su 0 id`, or (for emulators) `adb root`.
// When an emulator rejects `adb root` as a production Play Store build,
// emulatorProdBuild is returned as true.
func ensureRootAccess(serial string) (rooted bool, emulatorProdBuild bool) {
	if IsAdbRoot(serial) {
		return true, false
	}
	if out, err := AdbShell(serial, "su -c id"); err == nil && strings.Contains(out, "uid=0") {
		return true, false
	}
	if out, err := AdbShell(serial, "su 0 id"); err == nil && strings.Contains(out, "uid=0") {
		return true, false
	}
	if isEmulatorSerial(serial) {
		return TryEnableAdbRoot(serial)
	}
	return false, false
}

// IsRooted checks whether the device has a working root shell via `adb root`
// (uid=0), `su -c id`, AOSP `su 0 id`, or automatic `adb root` on rootable
// Android Emulators.
func IsRooted(serial string) bool {
	rooted, _ := ensureRootAccess(serial)
	return rooted
}

// HasMagisk checks whether Magisk is installed on the device.
func HasMagisk(serial string) bool {
	out, _ := SuShell(serial, "ls /data/adb/magisk 2>/dev/null && echo YES")
	return strings.Contains(out, "YES")
}
