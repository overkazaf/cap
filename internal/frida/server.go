package frida

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/overkazaf/cap/internal/android"
	"github.com/overkazaf/cap/internal/config"
)

const (
	githubLatestReleaseURL = "https://api.github.com/repos/frida/frida/releases/latest"
	githubDownloadBaseURL  = "https://github.com/frida/frida/releases/download"
	defaultListenHost      = "127.0.0.1"
	serverStartLogPath     = "/data/local/tmp/.cap-frida-start.log"
)

var (
	safeRemoteNameRe  = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	safeListenHostRe  = regexp.MustCompile(`^[a-zA-Z0-9.:-]+$`)
	zygiskKeywords    = []string{"zygisk", "frida", "florida", "shamiko", "lsposed", "hide", "playintegrity", "tricky", "rezygisk", "neozygisk", "riru", "susfs"}
)

// MapABIToFridaArch translates Android `ro.product.cpu.abi` to Frida's release arch token.
func MapABIToFridaArch(abi string) string {
	switch strings.ToLower(strings.TrimSpace(abi)) {
	case "arm64-v8a", "arm64", "aarch64":
		return "arm64"
	case "armeabi-v7a", "armeabi", "arm":
		return "arm"
	case "x86_64", "amd64":
		return "x86_64"
	case "x86", "i386", "i686":
		return "x86"
	default:
		return ""
	}
}

// SanitizeRemoteName validates and normalizes a device binary name (e.g. "frida-server" or stealth "hluda-srv").
func SanitizeRemoteName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return DefaultRemoteName, nil
	}
	name = filepath.Base(name)
	if !safeRemoteNameRe.MatchString(name) || name == "." || name == ".." {
		return "", fmt.Errorf("invalid remote binary name %q (allowed: a-z, A-Z, 0-9, ., _, -)", name)
	}
	return name, nil
}

// CheckServer probes an Android device in a single batched ADB shell roundtrip
// for ABI, root access, installed frida-server binaries, running PID/version,
// and port forwarding status.
func CheckServer(serial string, port int, hostVersion string) (*ServerStatus, error) {
	if port <= 0 || port > 65535 {
		port = DefaultPort
	}
	resolved, err := android.GetDeviceSerial(serial)
	if err != nil {
		return &ServerStatus{
			Serial:       serial,
			Connected:    false,
			Port:         port,
			HostVersion:  hostVersion,
			VersionMatch: VersionMatchUnknown,
			Error:        err.Error(),
		}, nil
	}

	probeScript := strings.Join([]string{
		`echo "ABI=$(getprop ro.product.cpu.abi)"`,
		`echo "MODEL=$(getprop ro.product.model)"`,
		`echo "DEVICE=$(getprop ro.product.device)"`,
		`_SOC=$(getprop ro.soc.model 2>/dev/null); [ -n "$_SOC" ] || _SOC=$(getprop ro.hardware 2>/dev/null); echo "SOC=$_SOC"`,
		`echo "SDK=$(getprop ro.build.version.sdk)"`,
		`echo "RELEASE=$(getprop ro.build.version.release)"`,
		`echo "SELINUX=$(getenforce 2>/dev/null || true)"`,
		`echo "USAP=$(getprop persist.device_config.runtime_native.usap_pool_enabled 2>/dev/null)|$(device_config get runtime_native usap_pool_enabled 2>/dev/null || true)"`,
		`_ID=$(id 2>/dev/null || true); case "$_ID" in *uid=0*) echo "ROOT=$_ID" ;; *) echo "ROOT=$(su -c id 2>/dev/null || su 0 id 2>/dev/null || true)" ;; esac`,
		`echo "ROOT_FW=$(su -c 'o=""; if command -v magisk >/dev/null 2>&1; then o="Magisk $(magisk -v 2>/dev/null | head -n 1)"; fi; if [ -e /data/adb/ksud ]; then o="${o:+$o, }KernelSU"; fi; if [ -e /data/adb/apd ]; then o="${o:+$o, }APatch"; fi; echo "$o"' 2>/dev/null || (command -v magisk >/dev/null 2>&1 && echo "Magisk $(magisk -v 2>/dev/null | head -n 1)") || true)"`,
		`echo "ZYGISK_MODS_START"`,
		`su -c 'ls -1 /data/adb/modules 2>/dev/null' 2>/dev/null || true`,
		`echo "ZYGISK_MODS_END"`,
		`echo "STALE_TMP=$( (ls -d /data/local/tmp/re.frida.server* 2>/dev/null || su -c 'ls -d /data/local/tmp/re.frida.server* 2>/dev/null' 2>/dev/null || true) | tr '\n' ' ' )"`,
		`echo "PS_START"`,
		`ps -A -o PID,NAME,ARGS 2>/dev/null | grep -E "frida|hluda|florida" | grep -v grep || ps 2>/dev/null | grep -E "frida|hluda|florida" | grep -v grep || true`,
		`echo "PS_END"`,
		`echo "BINS_START"`,
		`ls -1 /data/local/tmp/frida-server* /data/local/tmp/hluda* /data/local/tmp/cap-frida* 2>/dev/null || true`,
		`echo "BINS_END"`,
		fmt.Sprintf(`echo "PORT_CHECK=$(ss -tlnp 2>/dev/null | grep ':%d ' || netstat -tlnp 2>/dev/null | grep ':%d ' || true)"`, port, port),
	}, "; ")

	out, shellErr := android.AdbShell(resolved, probeScript)
	if shellErr != nil && strings.TrimSpace(out) == "" {
		return nil, fmt.Errorf("probe device %s: %w", resolved, shellErr)
	}

	st := parseServerProbeOutput(resolved, out, port, hostVersion)

	// Probe binary version if we found a binary on device
	if st.BinaryPath != "" {
		verOut, _ := android.AdbShell(resolved, fmt.Sprintf("%s --version 2>/dev/null || true", shellSingleQuote(st.BinaryPath)))
		if v := extractVersionString(verOut); v != "" {
			st.ServerVersion = v
		}
	}

	// Check adb forward --list for port
	fwdOut, _ := android.AdbCmd(resolved, "forward", "--list")
	if strings.Contains(fwdOut, fmt.Sprintf("tcp:%d", port)) {
		st.Forwarded = true
		st.RemoteEndpoint = fmt.Sprintf("127.0.0.1:%d", port)
	}

	st.VersionMatch = CompareVersions(hostVersion, st.ServerVersion)
	return st, nil
}

func parseServerProbeOutput(serial, out string, port int, hostVersion string) *ServerStatus {
	st := &ServerStatus{
		Serial:       serial,
		Connected:    true,
		Port:         port,
		HostVersion:  hostVersion,
		VersionMatch: VersionMatchUnknown,
		USAPEnabled:  "unknown",
	}

	seenZygisk := make(map[string]bool)
	addZygiskMod := func(raw string) {
		mod := strings.TrimSpace(raw)
		if mod == "" || strings.Contains(mod, "No such") || strings.Contains(mod, "Permission denied") {
			return
		}
		if !isRelevantZygiskModule(mod) {
			return
		}
		if !seenZygisk[mod] {
			seenZygisk[mod] = true
			st.ZygiskModules = append(st.ZygiskModules, mod)
		}
	}

	section := ""
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "ABI="):
			st.DeviceABI = strings.TrimSpace(strings.TrimPrefix(line, "ABI="))
			st.FridaArch = MapABIToFridaArch(st.DeviceABI)
		case strings.HasPrefix(line, "MODEL="):
			st.DeviceModel = strings.TrimSpace(strings.TrimPrefix(line, "MODEL="))
		case strings.HasPrefix(line, "DEVICE="):
			st.DeviceCodename = strings.TrimSpace(strings.TrimPrefix(line, "DEVICE="))
		case strings.HasPrefix(line, "SOC="):
			st.SoC = strings.TrimSpace(strings.TrimPrefix(line, "SOC="))
		case strings.HasPrefix(line, "SDK="):
			if sdk, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "SDK="))); err == nil && sdk > 0 {
				st.AndroidSDK = sdk
			}
		case strings.HasPrefix(line, "RELEASE="):
			st.AndroidRelease = strings.TrimSpace(strings.TrimPrefix(line, "RELEASE="))
		case strings.HasPrefix(line, "SELINUX="):
			st.SELinuxMode = normalizeSELinuxMode(strings.TrimPrefix(line, "SELINUX="))
		case strings.HasPrefix(line, "USAP="):
			st.USAPEnabled = parseUSAPProbeValue(strings.TrimPrefix(line, "USAP="))
		case strings.HasPrefix(line, "ROOT="):
			st.Rooted = strings.Contains(line, "uid=0")
		case strings.HasPrefix(line, "ROOT_FW="):
			st.RootFramework = strings.TrimSpace(strings.TrimPrefix(line, "ROOT_FW="))
		case strings.HasPrefix(line, "ZYGISK_MODS="):
			val := strings.TrimSpace(strings.TrimPrefix(line, "ZYGISK_MODS="))
			for _, part := range strings.FieldsFunc(val, func(r rune) bool {
				return r == ',' || r == ';' || r == ' ' || r == '\t'
			}) {
				addZygiskMod(part)
			}
		case line == "ZYGISK_MODS_START":
			section = "zygisk_mods"
		case line == "ZYGISK_MODS_END":
			section = ""
		case strings.HasPrefix(line, "STALE_TMP="):
			val := strings.TrimSpace(strings.TrimPrefix(line, "STALE_TMP="))
			if val != "" && strings.Contains(val, "re.frida.server") && !strings.Contains(val, "No such") {
				st.StaleTempFound = true
			}
		case line == "PS_START":
			section = "ps"
		case line == "PS_END":
			section = ""
		case line == "BINS_START":
			section = "bins"
		case line == "BINS_END":
			section = ""
		case strings.HasPrefix(line, "PORT_CHECK="):
			val := strings.TrimSpace(strings.TrimPrefix(line, "PORT_CHECK="))
			if val != "" && !st.Running {
				// A server (possibly custom-named) is listening on the target port
				st.Running = true
				st.ListenAddr = fmt.Sprintf("127.0.0.1:%d", port)
			}
		case section == "zygisk_mods":
			addZygiskMod(line)
		case section == "ps":
			if strings.Contains(line, "grep") || strings.Contains(line, "sh -c") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && !st.Running {
				// `ps -A -o PID,NAME,ARGS` has PID at [0]; legacy `ps` has USER at [0], PID at [1]
				pidIdx := 0
				if _, err := strconv.Atoi(fields[0]); err != nil && len(fields) >= 2 {
					pidIdx = 1
				}
				if _, err := strconv.Atoi(fields[pidIdx]); err == nil {
					st.Running = true
					st.PID = fields[pidIdx]
					if pidIdx+1 < len(fields) {
						st.ProcessName = fields[pidIdx+1]
					}
					// Extract listen address if `-l host:port` was passed
					for i := 0; i < len(fields)-1; i++ {
						if fields[i] == "-l" || fields[i] == "--listen" {
							st.ListenAddr = fields[i+1]
							if idx := strings.LastIndex(st.ListenAddr, ":"); idx >= 0 {
								if p, pErr := strconv.Atoi(st.ListenAddr[idx+1:]); pErr == nil && p > 0 {
									st.Port = p
								}
							}
						}
					}
				}
			}
		case section == "bins":
			if strings.Contains(line, "No such") || !strings.HasPrefix(line, "/") {
				continue
			}
			st.AllBinaries = append(st.AllBinaries, line)
		}
	}

	if len(st.AllBinaries) > 0 {
		// Prefer exact /data/local/tmp/frida-server, otherwise first discovered binary
		chosen := st.AllBinaries[0]
		for _, b := range st.AllBinaries {
			if filepath.Base(b) == DefaultRemoteName {
				chosen = b
				break
			}
		}
		st.BinaryPath = chosen
		st.BinaryName = filepath.Base(chosen)
	}
	if st.Running && st.ListenAddr == "" {
		st.ListenAddr = fmt.Sprintf("127.0.0.1:%d", st.Port)
	}
	return st
}

func isRelevantZygiskModule(mod string) bool {
	low := strings.ToLower(strings.TrimSpace(mod))
	if low == "" {
		return false
	}
	for _, kw := range zygiskKeywords {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func normalizeSELinuxMode(raw string) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(low, "enforcing"):
		return "Enforcing"
	case strings.Contains(low, "permissive"):
		return "Permissive"
	case strings.Contains(low, "disabled"):
		return "Disabled"
	default:
		return strings.TrimSpace(raw)
	}
}

func parseUSAPProbeValue(raw string) string {
	parts := strings.Split(raw, "|")
	norm := func(s string) string {
		v := strings.ToLower(strings.TrimSpace(s))
		switch v {
		case "true", "1", "on", "yes":
			return "true"
		case "false", "0", "off", "no":
			return "false"
		default:
			return ""
		}
	}
	propVal := ""
	dcVal := ""
	if len(parts) >= 1 {
		propVal = norm(parts[0])
	}
	if len(parts) >= 2 {
		dcVal = norm(parts[1])
	}
	if propVal == "false" && dcVal != "true" {
		return "false"
	}
	if dcVal == "false" && propVal != "true" {
		return "false"
	}
	if propVal == "true" || dcVal == "true" {
		return "true"
	}
	return "unknown"
}

// buildGracefulStopCommand constructs a shell script that sends SIGTERM first,
// polls up to 1.5s for clean zygote64 detach before escalating to SIGKILL, and
// removes stale /data/local/tmp/re.frida.server* agent cache directories.
func buildGracefulStopCommand(names []string) string {
	var quoted []string
	seen := make(map[string]bool)
	for _, n := range names {
		clean, err := SanitizeRemoteName(n)
		if err != nil || clean == "" || seen[clean] {
			continue
		}
		seen[clean] = true
		quoted = append(quoted, shellSingleQuote(clean))
	}
	if len(quoted) == 0 {
		quoted = []string{shellSingleQuote(DefaultRemoteName)}
	}
	list := strings.Join(quoted, " ")
	return strings.Join([]string{
		fmt.Sprintf(`for _n in %s; do pkill -TERM -x "$_n" 2>/dev/null || pkill -TERM -f "/$_n" 2>/dev/null || killall -TERM "$_n" 2>/dev/null || true; for _p in $(pidof "$_n" 2>/dev/null); do kill -TERM "$_p" 2>/dev/null || true; done; done`, list),
		`_i=0`,
		fmt.Sprintf(`while [ $_i -lt 6 ]; do _alive=""; for _n in %s; do _pids=$(pidof "$_n" 2>/dev/null || pgrep -x "$_n" 2>/dev/null || true); [ -n "$_pids" ] && _alive="$_alive $_pids"; done; [ -z "$_alive" ] && break; sleep 0.25 2>/dev/null || sleep 1; _i=$((_i + 1)); done`, list),
		fmt.Sprintf(`for _n in %s; do _pids=$(pidof "$_n" 2>/dev/null || pgrep -x "$_n" 2>/dev/null || true); for _p in $_pids; do kill -9 "$_p" 2>/dev/null || true; done; done`, list),
		`rm -rf /data/local/tmp/re.frida.server* 2>/dev/null || true`,
	}, "; ")
}

// buildSafeStartCommand constructs a single-daemon startup command bound to
// listenHost:port (default 127.0.0.1), without double-daemon `-D`, capturing
// stdout/stderr to /data/local/tmp/.cap-frida-start.log and cleaning stale cache.
func buildSafeStartCommand(binPath, listenHost string, port int, disableUSAP bool) string {
	host := strings.TrimSpace(listenHost)
	if host == "" || !safeListenHostRe.MatchString(host) {
		host = defaultListenHost
	}
	if port <= 0 || port > 65535 {
		port = DefaultPort
	}
	qBin := shellSingleQuote(binPath)
	qLog := shellSingleQuote(serverStartLogPath)
	listenSpec := fmt.Sprintf("%s:%d", host, port)

	var steps []string
	if disableUSAP {
		steps = append(steps,
			`setprop persist.device_config.runtime_native.usap_pool_enabled false 2>/dev/null || true`,
			`device_config put runtime_native usap_pool_enabled false 2>/dev/null || true`,
		)
	}
	steps = append(steps,
		fmt.Sprintf(`rm -rf /data/local/tmp/re.frida.server* %s 2>/dev/null || true`, qLog),
		fmt.Sprintf(
			`chmod 755 %s && if command -v setsid >/dev/null 2>&1; then setsid %s -l %s </dev/null >%s 2>&1 & else nohup %s -l %s </dev/null >%s 2>&1 & fi`,
			qBin, qBin, listenSpec, qLog, qBin, listenSpec, qLog,
		),
	)
	return strings.Join(steps, "; ")
}

func collectStartupCrashDiagnostics(serial string) string {
	script := fmt.Sprintf(
		`echo "=== STARTUP_LOG ==="; cat %s 2>/dev/null | tail -n 40 || true; echo "=== LOGCAT_CRASH ==="; logcat -b crash -d -t 25 2>/dev/null | grep -iE "frida|zygote|signal|fatal|backtrace|abort|selinux|avc" | tail -n 25 || true`,
		shellSingleQuote(serverStartLogPath),
	)
	out, _ := android.SuShell(serial, script)
	cleaned := strings.TrimSpace(out)
	if len(cleaned) > 3000 {
		cleaned = cleaned[len(cleaned)-3000:]
	}
	return cleaned
}

// StartServer launches frida-server on a rooted Android device with safe loopback
// binding (default 127.0.0.1 + adb forward), stale cache cleanup, optional USAP
// disabling, single-daemon startup log capture, and 2-stage stability verification.
func StartServer(opts StartServerOptions) (*ServerStatus, error) {
	resolved, err := android.GetDeviceSerial(opts.Serial)
	if err != nil {
		return nil, err
	}
	port := opts.Port
	if port <= 0 || port > 65535 {
		port = DefaultPort
	}
	listenHost := strings.TrimSpace(opts.ListenHost)
	if listenHost == "" {
		listenHost = defaultListenHost
	}
	if !safeListenHostRe.MatchString(listenHost) {
		return nil, fmt.Errorf("invalid listen host %q", listenHost)
	}

	var preStatus *ServerStatus
	binPath := strings.TrimSpace(opts.BinaryPath)
	if binPath == "" || opts.SafeMode {
		preStatus, _ = CheckServer(resolved, port, opts.HostVersion)
		if binPath == "" {
			if preStatus != nil && preStatus.BinaryPath != "" {
				binPath = preStatus.BinaryPath
			} else {
				binPath = DefaultRemoteDir + "/" + DefaultRemoteName
			}
		}
	}

	// Verify binary exists on device
	checkOut, _ := android.AdbShell(resolved, fmt.Sprintf("test -f %s && echo OK", shellSingleQuote(binPath)))
	if !strings.Contains(checkOut, "OK") {
		return nil, fmt.Errorf("frida-server binary not found on device at %s — deploy it first", binPath)
	}

	disableUSAP := opts.DisableUSAP
	if opts.SafeMode && preStatus != nil && preStatus.AndroidSDK >= 33 {
		disableUSAP = true
	}

	cmd := buildSafeStartCommand(binPath, listenHost, port, disableUSAP)
	if _, err := android.SuShell(resolved, cmd); err != nil {
		return nil, fmt.Errorf("start frida-server via su: %w", err)
	}

	if opts.ForwardPort || port != DefaultPort || listenHost == defaultListenHost {
		_, _ = android.AdbCmd(resolved, "forward", fmt.Sprintf("tcp:%d", port), fmt.Sprintf("tcp:%d", port))
	}

	// 2-stage stability verification to catch immediate crash-on-boot
	time.Sleep(400 * time.Millisecond)
	st, checkErr := CheckServer(resolved, port, opts.HostVersion)
	if checkErr == nil && st != nil && st.Running {
		time.Sleep(800 * time.Millisecond)
		st, checkErr = CheckServer(resolved, port, opts.HostVersion)
	}
	if checkErr != nil {
		return st, checkErr
	}
	if st == nil || !st.Running {
		diag := collectStartupCrashDiagnostics(resolved)
		if st != nil {
			st.StartupLog = diag
		}
		summary := "process exited immediately after launch"
		if diag != "" {
			// Extract first meaningful non-header line for concise error summary
			for _, ln := range strings.Split(diag, "\n") {
				t := strings.TrimSpace(ln)
				if t != "" && !strings.HasPrefix(t, "===") {
					summary = t
					break
				}
			}
		}
		return st, fmt.Errorf("frida-server failed to stay running on %s: %s", resolved, summary)
	}
	return st, nil
}

// StopServer gracefully terminates any running frida-server (SIGTERM first,
// waiting up to 1.5s for clean zygote64 detach before SIGKILL fallback) and
// cleans stale /data/local/tmp/re.frida.server* cache.
func StopServer(serial, binaryName string, port int, hostVersion string) (*ServerStatus, error) {
	resolved, err := android.GetDeviceSerial(serial)
	if err != nil {
		return nil, err
	}
	if port <= 0 || port > 65535 {
		port = DefaultPort
	}

	names := []string{DefaultRemoteName}
	if clean, err := SanitizeRemoteName(binaryName); err == nil && clean != "" && clean != DefaultRemoteName {
		names = append(names, clean)
	}

	_, _ = android.SuShell(resolved, buildGracefulStopCommand(names))

	// Clean up port forwarding for non-default or forwarded port
	_, _ = android.AdbCmd(resolved, "forward", "--remove", fmt.Sprintf("tcp:%d", port))

	time.Sleep(250 * time.Millisecond)
	return CheckServer(resolved, port, hostVersion)
}

// DeployServer pushes a local frida-server binary (raw or .xz) or downloads the
// matching GitHub Release for the device's CPU ABI, installs it to /data/local/tmp,
// sets permissions, and optionally starts it.
func DeployServer(ctx context.Context, opts DeployOptions) (*DeployResult, error) {
	emit := func(stage, detail string, pct int) {
		if opts.OnProgress != nil {
			opts.OnProgress(DeployProgressEvent{
				Serial:  opts.Serial,
				Stage:   stage,
				Detail:  detail,
				Percent: pct,
			})
		}
	}

	resolved, err := android.GetDeviceSerial(opts.Serial)
	if err != nil {
		emit("error", err.Error(), 0)
		return nil, err
	}
	opts.Serial = resolved

	remoteName, err := SanitizeRemoteName(opts.RemoteName)
	if err != nil {
		emit("error", err.Error(), 0)
		return nil, err
	}
	remoteDir := strings.TrimSpace(opts.RemoteDir)
	if remoteDir == "" {
		remoteDir = DefaultRemoteDir
	}
	remotePath := strings.TrimRight(remoteDir, "/") + "/" + remoteName

	port := opts.Port
	if port <= 0 || port > 65535 {
		port = DefaultPort
	}

	emit("resolve", fmt.Sprintf("Probing device %s architecture...", resolved), 10)
	arch := strings.TrimSpace(opts.Arch)
	if arch == "" {
		abiOut, abiErr := android.AdbShell(resolved, "getprop ro.product.cpu.abi")
		if abiErr != nil {
			emit("error", "failed to detect device ABI: "+abiErr.Error(), 10)
			return nil, fmt.Errorf("detect device ABI: %w", abiErr)
		}
		arch = MapABIToFridaArch(abiOut)
		if arch == "" {
			err := fmt.Errorf("unsupported Android CPU ABI: %q", strings.TrimSpace(abiOut))
			emit("error", err.Error(), 10)
			return nil, err
		}
	}

	cacheDir := opts.CacheDir
	if cacheDir == "" {
		cacheDir = filepath.Join(config.DefaultDir(), "frida-cache")
	}
	if err := os.MkdirAll(cacheDir, 0755); err != nil {
		return nil, fmt.Errorf("create frida cache dir: %w", err)
	}

	var localBinary string
	var version string
	fromCache := false

	if strings.TrimSpace(opts.LocalBinaryPath) != "" {
		src := strings.TrimSpace(opts.LocalBinaryPath)
		if _, statErr := os.Stat(src); statErr != nil {
			emit("error", statErr.Error(), 15)
			return nil, fmt.Errorf("local binary not found: %w", statErr)
		}
		version = extractVersionString(filepath.Base(src))
		if strings.HasSuffix(strings.ToLower(src), ".xz") {
			emit("extract", "Decompressing local .xz archive...", 45)
			dst := filepath.Join(cacheDir, strings.TrimSuffix(filepath.Base(src), ".xz"))
			if err := decompressXZFile(ctx, src, dst); err != nil {
				emit("error", err.Error(), 45)
				return nil, err
			}
			localBinary = dst
		} else {
			localBinary = src
		}
	} else {
		version = extractVersionString(opts.Version)
		if version == "" {
			emit("resolve", "Fetching latest Frida release version from GitHub...", 18)
			latest, relErr := FetchLatestFridaVersion(ctx)
			if relErr != nil {
				emit("error", relErr.Error(), 18)
				return nil, relErr
			}
			version = latest
		}

		cachedBin := filepath.Join(cacheDir, fmt.Sprintf("frida-server-%s-android-%s", version, arch))
		if fi, statErr := os.Stat(cachedBin); statErr == nil && fi.Size() > 1024*1024 {
			localBinary = cachedBin
			fromCache = true
			emit("download", fmt.Sprintf("Using cached frida-server %s (%s)", version, arch), 65)
		} else {
			xzPath := cachedBin + ".xz"
			dlURL := fmt.Sprintf("%s/%s/frida-server-%s-android-%s.xz", githubDownloadBaseURL, version, version, arch)
			emit("download", fmt.Sprintf("Downloading frida-server %s (%s)...", version, arch), 25)
			if err := downloadFileWithProgress(ctx, dlURL, xzPath, func(pct int) {
				mapped := 25 + (pct*35)/100
				emit("download", fmt.Sprintf("Downloading frida-server %s (%s)... %d%%", version, arch, pct), mapped)
			}); err != nil {
				emit("error", err.Error(), 25)
				return nil, err
			}
			emit("extract", "Decompressing frida-server .xz archive...", 65)
			if err := decompressXZFile(ctx, xzPath, cachedBin); err != nil {
				_ = os.Remove(xzPath)
				emit("error", err.Error(), 65)
				return nil, err
			}
			_ = os.Remove(xzPath)
			localBinary = cachedBin
		}
	}

	// Gracefully stop existing running instance and clean stale agent cache before overwriting binary
	emit("push", fmt.Sprintf("Stopping old server & pushing binary to %s...", remotePath), 75)
	stopNames := []string{DefaultRemoteName}
	if remoteName != DefaultRemoteName {
		stopNames = append(stopNames, remoteName)
	}
	_, _ = android.SuShell(resolved, buildGracefulStopCommand(stopNames))
	if _, err := android.AdbCmd(resolved, "push", localBinary, remotePath); err != nil {
		emit("error", err.Error(), 75)
		return nil, fmt.Errorf("adb push %s -> %s: %w", localBinary, remotePath, err)
	}
	if _, err := android.AdbShell(resolved, fmt.Sprintf("chmod 755 %s", shellSingleQuote(remotePath))); err != nil {
		emit("error", err.Error(), 85)
		return nil, fmt.Errorf("chmod 755 %s: %w", remotePath, err)
	}

	res := &DeployResult{
		Serial:        resolved,
		Version:       version,
		Arch:          arch,
		RemotePath:    remotePath,
		FromCache:     fromCache,
		LocalFilePath: localBinary,
	}

	if opts.AutoStart {
		emit("start", fmt.Sprintf("Starting %s on port %d...", remoteName, port), 90)
		st, startErr := StartServer(StartServerOptions{
			Serial:      resolved,
			BinaryPath:  remotePath,
			Port:        port,
			ListenHost:  defaultListenHost,
			ForwardPort: opts.ForwardPort,
			HostVersion: version,
			SafeMode:    opts.SafeMode,
		})
		if startErr != nil {
			res.Status = st
			res.Message = fmt.Sprintf("Deployed to %s, but failed to start: %v", remotePath, startErr)
			emit("done", res.Message, 100)
			return res, nil
		}
		res.Started = st.Running
		res.Status = st
		res.Message = fmt.Sprintf("Deployed & started %s (%s) on %s", remotePath, arch, resolved)
	} else {
		st, _ := CheckServer(resolved, port, version)
		res.Status = st
		res.Message = fmt.Sprintf("Deployed frida-server (%s) to %s", arch, remotePath)
	}

	emit("done", res.Message, 100)
	return res, nil
}

// FetchLatestFridaVersion queries GitHub Releases API for the newest Frida tag.
func FetchLatestFridaVersion(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, githubLatestReleaseURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "cap-frida-deployer")
	req.Header.Set("Accept", "application/vnd.github+json")

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("query latest Frida release: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub release query returned HTTP %d", resp.StatusCode)
	}
	var rel struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return "", fmt.Errorf("decode GitHub release: %w", err)
	}
	ver := extractVersionString(rel.TagName)
	if ver == "" {
		return "", fmt.Errorf("unexpected release tag: %q", rel.TagName)
	}
	return ver, nil
}

func downloadFileWithProgress(ctx context.Context, rawURL, dstPath string, onPct func(int)) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "cap-frida-deployer")

	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download %s: %w", rawURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: HTTP %d", rawURL, resp.StatusCode)
	}

	tmpPath := dstPath + ".tmp"
	f, err := os.Create(tmpPath)
	if err != nil {
		return err
	}
	defer func() {
		f.Close()
		_ = os.Remove(tmpPath)
	}()

	total := resp.ContentLength
	var written int64
	lastPct := -1
	buf := make([]byte, 32*1024)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if _, wErr := f.Write(buf[:n]); wErr != nil {
				return wErr
			}
			written += int64(n)
			if total > 0 && onPct != nil {
				pct := int((written * 100) / total)
				if pct > 100 {
					pct = 100
				}
				if pct != lastPct && (pct-lastPct >= 5 || pct == 100) {
					lastPct = pct
					onPct(pct)
				}
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, dstPath)
}

func decompressXZFile(ctx context.Context, srcXZ, dstPath string) error {
	// Strategy 1: native `xz` binary if available
	if xzBin, err := exec.LookPath("xz"); err == nil {
		cmd := exec.CommandContext(ctx, xzBin, "-d", "-c", srcXZ)
		outFile, err := os.Create(dstPath)
		if err != nil {
			return err
		}
		cmd.Stdout = outFile
		var errBuf strings.Builder
		cmd.Stderr = &errBuf
		runErr := cmd.Run()
		closeErr := outFile.Close()
		if runErr == nil && closeErr == nil {
			return os.Chmod(dstPath, 0755)
		}
		_ = os.Remove(dstPath)
	}

	// Strategy 2: Python 3 stdlib `lzma` (available across macOS/Linux/Windows)
	if pyBin, err := exec.LookPath("python3"); err == nil {
		script := `import lzma, shutil, sys
with lzma.open(sys.argv[1], "rb") as src, open(sys.argv[2], "wb") as dst:
    shutil.copyfileobj(src, dst)
`
		cmd := exec.CommandContext(ctx, pyBin, "-c", script, srcXZ, dstPath)
		if out, err := cmd.CombinedOutput(); err == nil {
			return os.Chmod(dstPath, 0755)
		} else {
			_ = os.Remove(dstPath)
			return fmt.Errorf("decompress .xz via python3 lzma: %v (%s)", err, strings.TrimSpace(string(out)))
		}
	}

	return fmt.Errorf("cannot decompress %s: neither `xz` nor `python3` found in PATH", filepath.Base(srcXZ))
}

// ListProcesses enumerates applications and running processes on the device
// (or on the local host when serial is "local").
// It prefers the Python Frida bridge (gives exact running PID + package identifier),
// falls back to `frida-ps -ai`, and for non-local targets falls back to `adb shell pm/ps`.
func ListProcesses(ctx context.Context, serial, remoteHost string, tc ToolchainInfo) ([]ProcessEntry, error) {
	isLocal := strings.EqualFold(strings.TrimSpace(serial), "local")
	if isLocal {
		serial = "local"
	} else {
		resolved, err := android.GetDeviceSerial(serial)
		if err != nil && remoteHost == "" {
			return nil, err
		}
		if resolved != "" {
			serial = resolved
		}
	}

	// Strategy 1: Python Frida bridge --ps
	if tc.FridaModuleOK && tc.PythonPath != "" {
		if entries, err := listProcessesViaPythonBridge(ctx, tc.PythonPath, serial, remoteHost); err == nil && len(entries) > 0 {
			sortProcessEntries(entries)
			return entries, nil
		}
	}

	// Strategy 2: frida-ps CLI
	if tc.FridaPSPath != "" {
		if entries, err := listProcessesViaFridaPS(ctx, tc.FridaPSPath, serial, remoteHost); err == nil && len(entries) > 0 {
			sortProcessEntries(entries)
			return entries, nil
		}
	}

	// Strategy 3: ADB fallback (Android devices only — bypass for local desktop target)
	if isLocal {
		return nil, fmt.Errorf("frida: local process listing unavailable via python bridge or frida-ps")
	}
	entries, err := listProcessesViaADB(serial)
	if err != nil {
		return nil, err
	}
	sortProcessEntries(entries)
	return entries, nil
}

func listProcessesViaPythonBridge(ctx context.Context, pythonPath, serial, remoteHost string) ([]ProcessEntry, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, pythonPath, "-c", pythonBridgeScript, "--ps", serial, remoteHost)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var entries []ProcessEntry
	if err := json.Unmarshal(out, &entries); err != nil {
		return nil, err
	}
	return entries, nil
}

func buildFridaPSArgs(serial, remoteHost string) []string {
	args := []string{"-ai"}
	if remoteHost != "" {
		args = append(args, "-H", remoteHost)
	} else if strings.EqualFold(strings.TrimSpace(serial), "local") {
		// Local host target: omit -D/-U so frida-ps enumerates local processes directly.
	} else if serial != "" {
		args = append(args, "-D", serial)
	} else {
		args = append(args, "-U")
	}
	return args
}

func listProcessesViaFridaPS(ctx context.Context, fridaPSPath, serial, remoteHost string) ([]ProcessEntry, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	args := buildFridaPSArgs(serial, remoteHost)
	cmd := exec.CommandContext(ctx, fridaPSPath, args...)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return parseFridaPSOutput(string(out)), nil
}

func parseFridaPSOutput(out string) []ProcessEntry {
	var entries []ProcessEntry
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "PID") || strings.HasPrefix(line, "---") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		pid := 0
		if fields[0] != "-" {
			pid, _ = strconv.Atoi(fields[0])
		}
		ident := fields[len(fields)-1]
		name := strings.Join(fields[1:len(fields)-1], " ")
		entries = append(entries, ProcessEntry{
			PID:        pid,
			Name:       name,
			Identifier: ident,
			Running:    pid > 0,
			Source:     "frida",
		})
	}
	return entries
}

func listProcessesViaADB(serial string) ([]ProcessEntry, error) {
	script := `echo "PKGS_START"; pm list packages -3 2>/dev/null || true; echo "PKGS_END"; echo "PS_START"; ps -A -o PID,NAME 2>/dev/null || ps 2>/dev/null || true; echo "PS_END"`
	out, err := android.AdbShell(serial, script)
	if err != nil && strings.TrimSpace(out) == "" {
		return nil, err
	}

	runningPIDs := make(map[string]int)
	var pkgs []string
	section := ""
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		switch {
		case line == "PKGS_START":
			section = "pkgs"
		case line == "PKGS_END":
			section = ""
		case line == "PS_START":
			section = "ps"
		case line == "PS_END":
			section = ""
		case section == "pkgs":
			if strings.HasPrefix(line, "package:") {
				pkgs = append(pkgs, strings.TrimSpace(strings.TrimPrefix(line, "package:")))
			}
		case section == "ps":
			fields := strings.Fields(line)
			if len(fields) < 2 || fields[0] == "PID" || fields[0] == "USER" {
				continue
			}
			pid, err := strconv.Atoi(fields[0])
			name := fields[len(fields)-1]
			if err != nil && len(fields) >= 3 {
				pid, err = strconv.Atoi(fields[1])
			}
			if err == nil && pid > 0 && name != "" {
				runningPIDs[name] = pid
			}
		}
	}

	entries := make([]ProcessEntry, 0, len(pkgs))
	for _, pkg := range pkgs {
		pid := runningPIDs[pkg]
		entries = append(entries, ProcessEntry{
			PID:        pid,
			Name:       pkg,
			Identifier: pkg,
			Running:    pid > 0,
			Source:     "adb",
		})
	}
	return entries, nil
}

func sortProcessEntries(entries []ProcessEntry) {
	sort.SliceStable(entries, func(i, j int) bool {
		// Running apps with identifiers first, then stopped apps, then bare native processes
		iHasID := entries[i].Identifier != ""
		jHasID := entries[j].Identifier != ""
		if entries[i].Running != entries[j].Running {
			return entries[i].Running
		}
		if iHasID != jHasID {
			return iHasID
		}
		a := strings.ToLower(entries[i].Identifier + entries[i].Name)
		b := strings.ToLower(entries[j].Identifier + entries[j].Name)
		return a < b
	})
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}
