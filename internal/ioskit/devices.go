package ioskit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/overkazaf/cap/internal/repro"
)

const (
	deviceListTimeout     = 5 * time.Second
	deviceInfoTimeout     = 3 * time.Second
	simctlActionTimeout   = 15 * time.Second
	listAppsTimeout       = 8 * time.Second
	defaultSyslogMaxLines = 200
	maxSyslogLinesCap     = 1000
	defaultSyslogTimeoutS = 4
	maxSyslogTimeoutS     = 10
)

var (
	udidAllowlistRe     = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)
	bundleIDAllowlistRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// ValidateUDID verifies that udid matches the strict iOS UDID/UUID allowlist
// (`^[A-Za-z0-9-]{8,64}$`, never starting with `-`) to prevent CLI flag or
// argument injection.
func ValidateUDID(udid string) error {
	if udid == "" {
		return errors.New("iOS device UDID is required")
	}
	if strings.HasPrefix(udid, "-") {
		return fmt.Errorf("invalid iOS device UDID %q: leading hyphen is not allowed", udid)
	}
	if !udidAllowlistRe.MatchString(udid) {
		return fmt.Errorf("invalid iOS device UDID %q: must match ^[A-Za-z0-9-]{8,64}$", udid)
	}
	return nil
}

// ValidateBundleID verifies that bundleID matches `^[A-Za-z0-9._-]+$` and does
// not start with a hyphen or contain path traversal sequences.
func ValidateBundleID(bundleID string) error {
	if bundleID == "" {
		return errors.New("iOS bundle ID is required")
	}
	if len(bundleID) > 256 {
		return fmt.Errorf("iOS bundle ID exceeds 256 characters")
	}
	if strings.HasPrefix(bundleID, "-") || strings.Contains(bundleID, "..") {
		return fmt.Errorf("invalid iOS bundle ID %q", bundleID)
	}
	if !bundleIDAllowlistRe.MatchString(bundleID) {
		return fmt.Errorf("invalid iOS bundle ID %q: must match ^[A-Za-z0-9._-]+$", bundleID)
	}
	return nil
}

// ListIOSDevices discovers available iOS Simulators (macOS via `xcrun simctl`),
// CoreDevice devices (macOS Xcode 15+ via `xcrun devicectl`), and USB devices
// (cross-platform via `libimobiledevice` `idevice_id` + `ideviceinfo`).
//
// Results are deduplicated by UDID and sorted with Connected/Booted devices
// first. When Xcode or libimobiledevice are not installed, an empty slice and
// nil error are returned cleanly.
func ListIOSDevices(ctx context.Context) ([]IOSDeviceInfo, error) {
	return listIOSDevicesWith(ctx, runtime.GOOS, runtime.GOARCH, osCommandRunner{})
}

func listIOSDevicesWith(
	ctx context.Context,
	hostOS string,
	hostArch string,
	r commandRunner,
) ([]IOSDeviceInfo, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	var discovered []IOSDeviceInfo

	// 1. macOS Xcode Simulators & CoreDevice devices.
	if hostOS == "darwin" {
		if xcrunPath, err := r.lookPath("xcrun"); err == nil {
			// 1a. Simulators via `xcrun simctl list devices available -j`.
			simCtx, simCancel := context.WithTimeout(ctx, deviceListTimeout)
			simOut, _, simErr := r.run(simCtx, xcrunPath, "simctl", "list", "devices", "available", "-j")
			simCancel()
			if simErr == nil && strings.TrimSpace(simOut) != "" {
				if sims, perr := parseSimctlDevicesJSON([]byte(simOut), hostArch); perr == nil {
					discovered = append(discovered, sims...)
				}
			}

			// 1b. Xcode 15+ CoreDevice physical devices via `xcrun devicectl`.
			if devOut, derr := runDevicectlListJSON(ctx, r, xcrunPath); derr == nil && len(devOut) > 0 {
				if devs, perr := parseDevicectlDevicesJSON(devOut); perr == nil {
					discovered = append(discovered, devs...)
				}
			}
		}
	}

	// 2. Cross-platform USB devices via `idevice_id -l` + `ideviceinfo -u <udid>`.
	if idPath, err := r.lookPath("idevice_id"); err == nil {
		idCtx, idCancel := context.WithTimeout(ctx, deviceListTimeout)
		idOut, _, idErr := r.run(idCtx, idPath, "-l")
		idCancel()
		if idErr == nil {
			infoPath, _ := r.lookPath("ideviceinfo")
			for _, udid := range parseIDeviceIDList(idOut) {
				dev := IOSDeviceInfo{
					UDID:        udid,
					Name:        "iOS Device",
					Kind:        DeviceKindUSB,
					State:       DeviceStateConnected,
					IsSimulator: false,
					Connection:  ConnectionUSB,
				}
				if infoPath != "" {
					infoCtx, infoCancel := context.WithTimeout(ctx, deviceInfoTimeout)
					infoOut, _, infoErr := r.run(infoCtx, infoPath, "-u", udid)
					infoCancel()
					if infoErr == nil {
						kv := parseIDeviceInfo(infoOut)
						if v := kv["DeviceName"]; v != "" {
							dev.Name = v
						}
						if v := kv["ProductVersion"]; v != "" {
							dev.IOSVersion = v
						}
						if v := kv["ProductType"]; v != "" {
							dev.ProductType = v
						}
						if v := kv["CPUArchitecture"]; v != "" {
							dev.Arch = v
						}
					}
				}
				discovered = append(discovered, dev)
			}
		}
	}

	return dedupAndSortIOSDevices(discovered), nil
}

func runDevicectlListJSON(ctx context.Context, r commandRunner, xcrunPath string) ([]byte, error) {
	tmpFile, err := os.CreateTemp("", "cap-devicectl-*.json")
	if err != nil {
		return nil, err
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	defer os.Remove(tmpPath)

	dctx, cancel := context.WithTimeout(ctx, deviceListTimeout)
	defer cancel()
	_, _, runErr := r.run(dctx, xcrunPath, "devicectl", "list", "devices", "--json-output", tmpPath)
	if runErr != nil {
		return nil, runErr
	}
	return os.ReadFile(tmpPath)
}

type simctlListPayload struct {
	Devices map[string][]simctlDeviceRecord `json:"devices"`
}

type simctlDeviceRecord struct {
	UDID                 string `json:"udid"`
	Name                 string `json:"name"`
	State                string `json:"state"`
	IsAvailable          *bool  `json:"isAvailable"`
	DeviceTypeIdentifier string `json:"deviceTypeIdentifier"`
}

func parseSimctlDevicesJSON(data []byte, hostArch string) ([]IOSDeviceInfo, error) {
	var payload simctlListPayload
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("parse simctl devices JSON: %w", err)
	}

	simArch := mapHostArchToDarwin(hostArch)
	out := make([]IOSDeviceInfo, 0)
	for runtimeKey, recs := range payload.Devices {
		osVer := parseSimctlRuntimeVersion(runtimeKey)
		for _, rec := range recs {
			if rec.IsAvailable != nil && !*rec.IsAvailable {
				continue
			}
			udid := strings.TrimSpace(rec.UDID)
			if ValidateUDID(udid) != nil {
				continue
			}
			name := strings.TrimSpace(rec.Name)
			if name == "" {
				name = udid
			}
			state := strings.TrimSpace(rec.State)
			if state == "" {
				state = DeviceStateShutdown
			}
			out = append(out, IOSDeviceInfo{
				UDID:        udid,
				Name:        name,
				Kind:        DeviceKindSimulator,
				State:       state,
				IOSVersion:  osVer,
				ProductType: parseSimctlDeviceType(rec.DeviceTypeIdentifier),
				Arch:        simArch,
				IsSimulator: true,
				Connection:  ConnectionSimulator,
			})
		}
	}
	return out, nil
}

func parseSimctlRuntimeVersion(runtimeKey string) string {
	// Example: "com.apple.CoreSimulator.SimRuntime.iOS-17-5" -> "17.5"
	// Example: "com.apple.CoreSimulator.SimRuntime.watchOS-10-4" -> "watchOS 10.4"
	const prefix = "com.apple.CoreSimulator.SimRuntime."
	trimmed := strings.TrimPrefix(strings.TrimSpace(runtimeKey), prefix)
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(trimmed, "-")
	if len(parts) < 2 {
		return trimmed
	}
	platform := parts[0]
	ver := strings.Join(parts[1:], ".")
	if strings.EqualFold(platform, "iOS") {
		return ver
	}
	return platform + " " + ver
}

func parseSimctlDeviceType(ident string) string {
	const prefix = "com.apple.CoreSimulator.SimDeviceType."
	trimmed := strings.TrimPrefix(strings.TrimSpace(ident), prefix)
	if trimmed == "" {
		return ""
	}
	return strings.ReplaceAll(trimmed, "-", " ")
}

func mapHostArchToDarwin(goarch string) string {
	switch strings.ToLower(strings.TrimSpace(goarch)) {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "arm64"
	default:
		return goarch
	}
}

type devicectlListPayload struct {
	Result struct {
		Devices []struct {
			Identifier           string `json:"identifier"`
			ConnectionProperties struct {
				TransportType string `json:"transportType"`
				TunnelState   string `json:"tunnelState"`
				PairingState  string `json:"pairingState"`
			} `json:"connectionProperties"`
			DeviceProperties struct {
				Name            string `json:"name"`
				OSVersionNumber string `json:"osVersionNumber"`
			} `json:"deviceProperties"`
			HardwareProperties struct {
				UDID        string `json:"udid"`
				ProductType string `json:"productType"`
				Platform    string `json:"platform"`
				CPUType     struct {
					Name string `json:"name"`
				} `json:"cpuType"`
			} `json:"hardwareProperties"`
		} `json:"devices"`
	} `json:"result"`
}

func parseDevicectlDevicesJSON(data []byte) ([]IOSDeviceInfo, error) {
	var payload devicectlListPayload
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("parse devicectl devices JSON: %w", err)
	}
	out := make([]IOSDeviceInfo, 0, len(payload.Result.Devices))
	for _, d := range payload.Result.Devices {
		udid := strings.TrimSpace(d.HardwareProperties.UDID)
		if udid == "" {
			udid = strings.TrimSpace(d.Identifier)
		}
		if ValidateUDID(udid) != nil {
			continue
		}
		name := strings.TrimSpace(d.DeviceProperties.Name)
		if name == "" {
			name = "iOS Device"
		}
		conn := ConnectionUSB
		if strings.EqualFold(d.ConnectionProperties.TransportType, "localNetwork") {
			conn = ConnectionNetwork
		}
		state := "Paired"
		if strings.EqualFold(d.ConnectionProperties.TransportType, "wired") ||
			strings.EqualFold(d.ConnectionProperties.TunnelState, "connected") {
			state = DeviceStateConnected
		} else if strings.EqualFold(d.ConnectionProperties.TunnelState, "unavailable") ||
			strings.EqualFold(d.ConnectionProperties.TunnelState, "disconnected") {
			state = "Disconnected"
		}
		out = append(out, IOSDeviceInfo{
			UDID:        udid,
			Name:        name,
			Kind:        DeviceKindUSB,
			State:       state,
			IOSVersion:  strings.TrimSpace(d.DeviceProperties.OSVersionNumber),
			ProductType: strings.TrimSpace(d.HardwareProperties.ProductType),
			Arch:        strings.TrimSpace(d.HardwareProperties.CPUType.Name),
			IsSimulator: false,
			Connection:  conn,
		})
	}
	return out, nil
}

func parseIDeviceIDList(output string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		// Some versions append "(USB)" or "(Network)" after the UDID.
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		udid := fields[0]
		if ValidateUDID(udid) != nil {
			continue
		}
		key := strings.ToUpper(udid)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, udid)
	}
	return out
}

func parseIDeviceInfo(output string) map[string]string {
	kv := make(map[string]string)
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		if k != "" && v != "" {
			if _, exists := kv[k]; !exists {
				kv[k] = v
			}
		}
	}
	return kv
}

func deviceStateRank(d IOSDeviceInfo) int {
	switch {
	case strings.EqualFold(d.State, DeviceStateConnected):
		return 0
	case strings.EqualFold(d.State, DeviceStateBooted):
		return 1
	case !d.IsSimulator && strings.EqualFold(d.State, "Paired"):
		return 2
	case strings.EqualFold(d.State, DeviceStateShutdown):
		return 3
	default:
		return 4
	}
}

func dedupAndSortIOSDevices(devices []IOSDeviceInfo) []IOSDeviceInfo {
	if len(devices) == 0 {
		return []IOSDeviceInfo{}
	}
	byKey := make(map[string]IOSDeviceInfo, len(devices))
	for _, d := range devices {
		key := strings.ToUpper(strings.TrimSpace(d.UDID))
		if key == "" {
			continue
		}
		existing, ok := byKey[key]
		if !ok {
			byKey[key] = d
			continue
		}
		// Merge metadata while preferring the healthier/more active state.
		merged := existing
		if deviceStateRank(d) < deviceStateRank(existing) {
			merged.State = d.State
			if d.Connection != "" {
				merged.Connection = d.Connection
			}
		}
		if (merged.Name == "" || merged.Name == "iOS Device" || merged.Name == merged.UDID) && d.Name != "" {
			merged.Name = d.Name
		}
		if merged.IOSVersion == "" && d.IOSVersion != "" {
			merged.IOSVersion = d.IOSVersion
		}
		if merged.ProductType == "" && d.ProductType != "" {
			merged.ProductType = d.ProductType
		}
		if merged.Arch == "" && d.Arch != "" {
			merged.Arch = d.Arch
		}
		if merged.Connection == "" && d.Connection != "" {
			merged.Connection = d.Connection
		}
		byKey[key] = merged
	}

	out := make([]IOSDeviceInfo, 0, len(byKey))
	for _, d := range byKey {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := deviceStateRank(out[i]), deviceStateRank(out[j])
		if ri != rj {
			return ri < rj
		}
		if out[i].IsSimulator != out[j].IsSimulator {
			return !out[i].IsSimulator
		}
		ni, nj := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if ni != nj {
			return ni < nj
		}
		return out[i].UDID < out[j].UDID
	})
	return out
}

// InstallSimulatorCACert installs a Root CA certificate into a booted macOS
// iOS Simulator's trust store via `xcrun simctl keychain <udid> add-root-cert`.
func InstallSimulatorCACert(ctx context.Context, udid, caCertPath string) error {
	return installSimulatorCACertWith(ctx, udid, caCertPath, runtime.GOOS, osCommandRunner{})
}

func installSimulatorCACertWith(
	ctx context.Context,
	udid, caCertPath string,
	hostOS string,
	r commandRunner,
) error {
	if hostOS != "darwin" {
		return errors.New("iOS Simulator CA trust is only supported on macOS (darwin)")
	}
	if err := ValidateUDID(udid); err != nil {
		return err
	}
	caCertPath = strings.TrimSpace(caCertPath)
	if caCertPath == "" {
		return errors.New("CA certificate path is required")
	}
	st, err := os.Stat(caCertPath)
	if err != nil {
		return fmt.Errorf("stat CA certificate %q: %w", caCertPath, err)
	}
	if st.IsDir() {
		return fmt.Errorf("CA certificate path %q is a directory", caCertPath)
	}

	if ctx == nil {
		ctx = context.Background()
	}
	xcrunPath, err := r.lookPath("xcrun")
	if err != nil {
		return errors.New("xcrun not found; install Xcode command line tools (xcode-select --install)")
	}

	actCtx, cancel := context.WithTimeout(ctx, simctlActionTimeout)
	defer cancel()
	stdout, stderr, runErr := r.run(actCtx, xcrunPath, "simctl", "keychain", udid, "add-root-cert", caCertPath)
	if runErr != nil {
		detail := strings.TrimSpace(stderr)
		if detail == "" {
			detail = strings.TrimSpace(stdout)
		}
		low := strings.ToLower(detail)
		if strings.Contains(low, "invalid device state") || strings.Contains(low, "must be booted") || strings.Contains(low, "shutdown") {
			return fmt.Errorf("simulator %s is not booted; boot the simulator before trusting the CA certificate (%s)", udid, detail)
		}
		if detail != "" {
			return fmt.Errorf("simctl add-root-cert failed for %s: %s", udid, detail)
		}
		return fmt.Errorf("simctl add-root-cert failed for %s: %w", udid, runErr)
	}
	return nil
}

// ListIOSApps lists installed applications on an iOS Simulator (`xcrun simctl
// listapps`) or physical USB device (`ideviceinstaller -l`, with fallback to
// `pymobiledevice3 apps list`). User applications are sorted ahead of system
// applications.
func ListIOSApps(ctx context.Context, udid string, isSimulator bool) ([]IOSInstalledApp, error) {
	return listIOSAppsWith(ctx, udid, isSimulator, runtime.GOOS, osCommandRunner{})
}

func listIOSAppsWith(
	ctx context.Context,
	udid string,
	isSimulator bool,
	hostOS string,
	r commandRunner,
) ([]IOSInstalledApp, error) {
	if err := ValidateUDID(udid); err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if isSimulator {
		if hostOS != "darwin" {
			return nil, errors.New("listing iOS Simulator apps is only supported on macOS (darwin)")
		}
		xcrunPath, err := r.lookPath("xcrun")
		if err != nil {
			return nil, errors.New("xcrun not found; install Xcode to inspect iOS Simulator apps")
		}
		cmdCtx, cancel := context.WithTimeout(ctx, listAppsTimeout)
		stdout, stderr, runErr := r.run(cmdCtx, xcrunPath, "simctl", "listapps", udid)
		cancel()
		if runErr != nil {
			detail := strings.TrimSpace(stderr)
			if detail == "" {
				detail = runErr.Error()
			}
			return nil, fmt.Errorf("simctl listapps %s: %s", udid, detail)
		}
		apps, err := parseSimctlListApps(ctx, []byte(stdout))
		if err != nil {
			return nil, err
		}
		return sortIOSApps(apps), nil
	}

	// USB physical device: try ideviceinstaller first, then pymobiledevice3.
	if instPath, err := r.lookPath("ideviceinstaller"); err == nil {
		cmdCtx, cancel := context.WithTimeout(ctx, listAppsTimeout)
		stdout, stderr, runErr := r.run(cmdCtx, instPath, "-u", udid, "-l")
		cancel()
		if runErr == nil {
			return sortIOSApps(parseIDeviceInstallerList(stdout)), nil
		}
		// Fall through to pymobiledevice3 if installed, otherwise return error.
		if _, pyErr := r.lookPath("pymobiledevice3"); pyErr != nil {
			detail := strings.TrimSpace(stderr)
			if detail == "" {
				detail = runErr.Error()
			}
			return nil, fmt.Errorf("ideviceinstaller -u %s -l: %s", udid, detail)
		}
	}

	if pyPath, err := r.lookPath("pymobiledevice3"); err == nil {
		cmdCtx, cancel := context.WithTimeout(ctx, listAppsTimeout)
		stdout, stderr, runErr := r.run(cmdCtx, pyPath, "apps", "list", "--udid", udid)
		cancel()
		if runErr != nil {
			detail := strings.TrimSpace(stderr)
			if detail == "" {
				detail = runErr.Error()
			}
			return nil, fmt.Errorf("pymobiledevice3 apps list --udid %s: %s", udid, detail)
		}
		apps, perr := parseAppDictJSON([]byte(stdout))
		if perr != nil {
			return nil, perr
		}
		return sortIOSApps(apps), nil
	}

	return nil, errors.New("neither ideviceinstaller nor pymobiledevice3 found; install via 'brew install ideviceinstaller' or 'pip install pymobiledevice3'")
}

func parseSimctlListApps(ctx context.Context, raw []byte) ([]IOSInstalledApp, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return []IOSInstalledApp{}, nil
	}

	// 1. Binary plist (bplist00) via pure-Go parser in internal/repro.
	if bytes.HasPrefix(trimmed, []byte("bplist")) {
		dict, err := repro.ParseBinaryPlist(trimmed)
		if err != nil {
			return nil, fmt.Errorf("parse binary plist from simctl listapps: %w", err)
		}
		return extractAppsFromMap(dict), nil
	}

	// 2. Direct JSON (already converted or mock test input).
	if apps, err := parseAppDictJSON(trimmed); err == nil {
		return apps, nil
	}

	// 3. XML plist.
	if bytes.HasPrefix(trimmed, []byte("<?xml")) || bytes.HasPrefix(trimmed, []byte("<plist")) {
		if dict, err := parseXMLPlistDictRoot(trimmed); err == nil {
			return extractAppsFromMap(dict), nil
		}
	}

	// 4. OpenStep ASCII plist (standard `xcrun simctl listapps` output on macOS).
	// Convert cleanly with macOS `plutil -convert json -o - -- -` when available.
	if plutilPath, err := exec.LookPath("plutil"); err == nil {
		pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		cmd := exec.CommandContext(pctx, plutilPath, "-convert", "json", "-o", "-", "--", "-")
		cmd.Stdin = bytes.NewReader(trimmed)
		var outBuf bytes.Buffer
		cmd.Stdout = &outBuf
		runErr := cmd.Run()
		cancel()
		if runErr == nil && outBuf.Len() > 0 {
			if apps, jerr := parseAppDictJSON(outBuf.Bytes()); jerr == nil {
				return apps, nil
			}
		}
	}

	// 5. Pure-Go OpenStep ASCII plist fallback parser (cross-platform / hermetic).
	return parseOpenStepAppsFallback(string(trimmed)), nil
}

func parseAppDictJSON(data []byte) ([]IOSInstalledApp, error) {
	var rawMap map[string]any
	if err := json.Unmarshal(data, &rawMap); err != nil {
		return nil, err
	}
	return extractAppsFromMap(rawMap), nil
}

func extractAppsFromMap(raw map[string]any) []IOSInstalledApp {
	out := make([]IOSInstalledApp, 0, len(raw))
	for key, v := range raw {
		entry, ok := v.(map[string]any)
		if !ok {
			continue
		}
		bundleID := firstNonEmptyString(
			anyToString(entry["CFBundleIdentifier"]),
			strings.TrimSpace(key),
		)
		if bundleID == "" {
			continue
		}
		name := firstNonEmptyString(
			anyToString(entry["CFBundleDisplayName"]),
			anyToString(entry["CFBundleName"]),
			bundleID,
		)
		version := firstNonEmptyString(
			anyToString(entry["CFBundleShortVersionString"]),
			anyToString(entry["CFBundleVersion"]),
		)
		appPath := firstNonEmptyString(
			anyToString(entry["Path"]),
			anyToString(entry["Bundle"]),
		)
		appPath = strings.TrimPrefix(appPath, "file://")
		appType := anyToString(entry["ApplicationType"])
		isSystem := strings.EqualFold(appType, "System") ||
			strings.EqualFold(appType, "Internal") ||
			(appType == "" && strings.HasPrefix(bundleID, "com.apple."))
		out = append(out, IOSInstalledApp{
			BundleID: bundleID,
			Name:     name,
			Version:  version,
			Path:     appPath,
			IsSystem: isSystem,
		})
	}
	return out
}

func parseOpenStepAppsFallback(src string) []IOSInstalledApp {
	// Extracts top-level `"bundle.id" = { Key = Value; ... };` entries emitted by
	// `xcrun simctl listapps` without relying on external plutil.
	var out []IOSInstalledApp
	var cur *IOSInstalledApp
	depth := 0
	for _, rawLine := range strings.Split(src, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if depth == 1 && strings.Contains(line, "= {") {
			left := strings.TrimSpace(strings.SplitN(line, "=", 2)[0])
			bid := strings.Trim(left, `"`)
			if bid != "" {
				cur = &IOSInstalledApp{BundleID: bid, Name: bid}
			}
		}
		if cur != nil && depth == 2 && strings.Contains(line, "=") && !strings.HasSuffix(line, "{") {
			parts := strings.SplitN(line, "=", 2)
			k := strings.Trim(strings.TrimSpace(parts[0]), `"`)
			v := strings.Trim(strings.TrimSuffix(strings.TrimSpace(parts[1]), ";"), `"`)
			switch k {
			case "CFBundleIdentifier":
				if v != "" {
					cur.BundleID = v
				}
			case "CFBundleDisplayName":
				if v != "" {
					cur.Name = v
				}
			case "CFBundleName":
				if cur.Name == "" || cur.Name == cur.BundleID {
					cur.Name = v
				}
			case "CFBundleShortVersionString":
				if v != "" {
					cur.Version = v
				}
			case "CFBundleVersion":
				if cur.Version == "" {
					cur.Version = v
				}
			case "Path", "Bundle":
				if cur.Path == "" && v != "" {
					cur.Path = strings.TrimPrefix(v, "file://")
				}
			case "ApplicationType":
				cur.IsSystem = strings.EqualFold(v, "System") || strings.EqualFold(v, "Internal")
			}
		}
		depth += strings.Count(line, "{") - strings.Count(line, "}")
		if depth < 0 {
			depth = 0
		}
		if cur != nil && depth <= 1 && strings.HasPrefix(line, "}") {
			if !cur.IsSystem && strings.HasPrefix(cur.BundleID, "com.apple.") {
				cur.IsSystem = true
			}
			out = append(out, *cur)
			cur = nil
		}
	}
	return out
}

func parseXMLPlistDictRoot(data []byte) (map[string]any, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "dict" {
			return parseXMLDict(dec, 1)
		}
	}
}

func parseXMLDict(dec *xml.Decoder, depth int) (map[string]any, error) {
	if depth > 32 {
		return nil, errors.New("plist nesting too deep")
	}
	out := make(map[string]any)
	var key string
	for {
		tok, err := dec.Token()
		if err != nil {
			return out, err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local == "dict" {
				return out, nil
			}
		case xml.StartElement:
			if t.Name.Local == "key" {
				var k string
				if err := dec.DecodeElement(&k, &t); err != nil {
					return out, err
				}
				key = strings.TrimSpace(k)
			} else {
				var val any
				switch t.Name.Local {
				case "dict":
					val, err = parseXMLDict(dec, depth+1)
				case "true":
					_ = dec.Skip()
					val = true
				case "false":
					_ = dec.Skip()
					val = false
				case "string", "integer", "real", "date":
					var s string
					err = dec.DecodeElement(&s, &t)
					val = strings.TrimSpace(s)
				default:
					_ = dec.Skip()
				}
				if err != nil {
					return out, err
				}
				if key != "" {
					out[key] = val
					key = ""
				}
			}
		}
	}
}

func parseIDeviceInstallerList(output string) []IOSInstalledApp {
	var out []IOSInstalledApp
	seen := make(map[string]bool)

	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "CFBundleIdentifier") || strings.HasPrefix(line, "Total:") {
			continue
		}

		var bid, version, name string
		if strings.Contains(line, ",") {
			// Standard ideviceinstaller v1.1.1+ CSV:
			// com.example.app, "1.2.3", "Example App"
			cr := csv.NewReader(strings.NewReader(line))
			cr.LazyQuotes = true
			cr.TrimLeadingSpace = true
			fields, err := cr.Read()
			if err == nil && len(fields) >= 1 {
				bid = strings.TrimSpace(fields[0])
				if len(fields) >= 2 {
					version = strings.TrimSpace(fields[1])
				}
				if len(fields) >= 3 {
					name = strings.TrimSpace(fields[2])
				}
			}
		} else if parts := strings.SplitN(line, " - ", 2); len(parts) == 2 {
			// Legacy ideviceinstaller format: "com.example.app - Example App 1.2.3"
			bid = strings.TrimSpace(parts[0])
			rest := strings.TrimSpace(parts[1])
			name = rest
			if idx := strings.LastIndexByte(rest, ' '); idx > 0 {
				tail := strings.TrimSpace(rest[idx+1:])
				if len(tail) > 0 && tail[0] >= '0' && tail[0] <= '9' {
					name = strings.TrimSpace(rest[:idx])
					version = tail
				}
			}
		}

		if bid == "" || seen[bid] {
			continue
		}
		seen[bid] = true
		if name == "" {
			name = bid
		}
		out = append(out, IOSInstalledApp{
			BundleID: bid,
			Name:     name,
			Version:  version,
			IsSystem: strings.HasPrefix(bid, "com.apple."),
		})
	}
	return out
}

func sortIOSApps(apps []IOSInstalledApp) []IOSInstalledApp {
	if len(apps) == 0 {
		return []IOSInstalledApp{}
	}
	sort.Slice(apps, func(i, j int) bool {
		if apps[i].IsSystem != apps[j].IsSystem {
			return !apps[i].IsSystem
		}
		ni, nj := strings.ToLower(apps[i].Name), strings.ToLower(apps[j].Name)
		if ni != nj {
			return ni < nj
		}
		return apps[i].BundleID < apps[j].BundleID
	})
	return apps
}

func anyToString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		return fmt.Sprintf("%g", x)
	case int64:
		return fmt.Sprintf("%d", x)
	default:
		return ""
	}
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

// BootSimulator boots an Xcode iOS Simulator by UDID (`xcrun simctl boot`).
// Calling BootSimulator on an already-booted simulator succeeds idempotently.
func BootSimulator(ctx context.Context, udid string) error {
	return bootSimulatorWith(ctx, udid, runtime.GOOS, osCommandRunner{})
}

func bootSimulatorWith(ctx context.Context, udid, hostOS string, r commandRunner) error {
	if hostOS != "darwin" {
		return errors.New("booting an iOS Simulator is only supported on macOS (darwin)")
	}
	if err := ValidateUDID(udid); err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	xcrunPath, err := r.lookPath("xcrun")
	if err != nil {
		return errors.New("xcrun not found; install Xcode to manage iOS Simulators")
	}

	actCtx, cancel := context.WithTimeout(ctx, simctlActionTimeout)
	defer cancel()
	stdout, stderr, runErr := r.run(actCtx, xcrunPath, "simctl", "boot", udid)
	if runErr != nil {
		combined := strings.ToLower(stdout + "\n" + stderr)
		if strings.Contains(combined, "current state: booted") || strings.Contains(combined, "already booted") {
			return nil
		}
		detail := strings.TrimSpace(stderr)
		if detail == "" {
			detail = runErr.Error()
		}
		return fmt.Errorf("simctl boot %s: %s", udid, detail)
	}
	return nil
}

// LaunchSimulatorApp launches an installed app on a booted iOS Simulator
// (`xcrun simctl launch <udid> <bundleID>`).
func LaunchSimulatorApp(ctx context.Context, udid, bundleID string) error {
	return launchSimulatorAppWith(ctx, udid, bundleID, runtime.GOOS, osCommandRunner{})
}

func launchSimulatorAppWith(ctx context.Context, udid, bundleID, hostOS string, r commandRunner) error {
	if hostOS != "darwin" {
		return errors.New("launching an iOS Simulator app is only supported on macOS (darwin)")
	}
	if err := ValidateUDID(udid); err != nil {
		return err
	}
	if err := ValidateBundleID(bundleID); err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	xcrunPath, err := r.lookPath("xcrun")
	if err != nil {
		return errors.New("xcrun not found; install Xcode to launch iOS Simulator apps")
	}

	actCtx, cancel := context.WithTimeout(ctx, simctlActionTimeout)
	defer cancel()
	_, stderr, runErr := r.run(actCtx, xcrunPath, "simctl", "launch", udid, bundleID)
	if runErr != nil {
		detail := strings.TrimSpace(stderr)
		if detail == "" {
			detail = runErr.Error()
		}
		return fmt.Errorf("simctl launch %s %s: %s", udid, bundleID, detail)
	}
	return nil
}

// CaptureIOSSyslog captures a bounded, optionally filtered snapshot of iOS
// system logs from either an Xcode Simulator (`xcrun simctl spawn <udid> log
// show --last 2m --style compact`) or a physical USB device (`idevicesyslog`
// with fallback to `pymobiledevice3 syslog live`).
//
// maxLines defaults to 200 (capped at 1000). timeoutSec defaults to 4 (capped
// at 10). Streaming commands are strictly bounded and terminated as soon as
// maxLines matching lines are captured or the deadline expires.
func CaptureIOSSyslog(
	ctx context.Context,
	udid string,
	isSimulator bool,
	filter string,
	maxLines int,
	timeoutSec int,
) (*IOSSyslogResult, error) {
	if err := ValidateUDID(udid); err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	maxLines, timeoutSec = clampSyslogBounds(maxLines, timeoutSec)
	filter = strings.TrimSpace(filter)
	timeout := time.Duration(timeoutSec) * time.Second

	runner := osCommandRunner{}
	if isSimulator {
		if runtime.GOOS != "darwin" {
			return nil, errors.New("capturing iOS Simulator syslog is only supported on macOS (darwin)")
		}
		xcrunPath, err := runner.lookPath("xcrun")
		if err != nil {
			return nil, errors.New("xcrun not found; install Xcode to inspect Simulator logs")
		}
		lines, truncated, err := runBoundedLogStream(
			ctx,
			timeout,
			filter,
			maxLines,
			false,
			xcrunPath,
			"simctl", "spawn", udid, "log", "show", "--last", "2m", "--style", "compact",
		)
		if err != nil {
			return nil, err
		}
		return &IOSSyslogResult{
			UDID:      udid,
			Lines:     lines,
			Raw:       strings.Join(lines, "\n"),
			Truncated: truncated,
			Source:    SyslogSourceSimctl,
		}, nil
	}

	// Physical USB device: prefer idevicesyslog, fallback to pymobiledevice3.
	if syslogPath, err := runner.lookPath("idevicesyslog"); err == nil {
		lines, truncated, runErr := runBoundedLogStream(
			ctx,
			timeout,
			filter,
			maxLines,
			true,
			syslogPath,
			"-u", udid,
		)
		if runErr != nil {
			return nil, runErr
		}
		return &IOSSyslogResult{
			UDID:      udid,
			Lines:     lines,
			Raw:       strings.Join(lines, "\n"),
			Truncated: truncated,
			Source:    SyslogSourceIDeviceSyslog,
		}, nil
	}

	if pyPath, err := runner.lookPath("pymobiledevice3"); err == nil {
		lines, truncated, runErr := runBoundedLogStream(
			ctx,
			timeout,
			filter,
			maxLines,
			true,
			pyPath,
			"syslog", "live", "--udid", udid,
		)
		if runErr != nil {
			return nil, runErr
		}
		return &IOSSyslogResult{
			UDID:      udid,
			Lines:     lines,
			Raw:       strings.Join(lines, "\n"),
			Truncated: truncated,
			Source:    SyslogSourcePyMobileDevice3,
		}, nil
	}

	return nil, errors.New("neither idevicesyslog nor pymobiledevice3 found; install via 'brew install libimobiledevice' or 'pip install pymobiledevice3'")
}

func clampSyslogBounds(maxLines, timeoutSec int) (int, int) {
	if maxLines <= 0 {
		maxLines = defaultSyslogMaxLines
	} else if maxLines > maxSyslogLinesCap {
		maxLines = maxSyslogLinesCap
	}
	if timeoutSec <= 0 {
		timeoutSec = defaultSyslogTimeoutS
	} else if timeoutSec > maxSyslogTimeoutS {
		timeoutSec = maxSyslogTimeoutS
	}
	return maxLines, timeoutSec
}

func runBoundedLogStream(
	ctx context.Context,
	timeout time.Duration,
	filter string,
	maxLines int,
	isLiveStream bool,
	bin string,
	args ...string,
) ([]string, bool, error) {
	subCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(subCtx, bin, args...)
	cmd.WaitDelay = 500 * time.Millisecond

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, false, fmt.Errorf("create syslog stdout pipe: %w", err)
	}
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf

	if err := cmd.Start(); err != nil {
		return nil, false, fmt.Errorf("start %s: %w", bin, err)
	}

	lines, truncated := scanBoundedLines(stdoutPipe, filter, maxLines)
	if truncated {
		cancel()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}

	waitErr := cmd.Wait()
	if waitErr != nil {
		// Expected termination when we stopped at maxLines or hit the live-stream timeout.
		if truncated || errors.Is(subCtx.Err(), context.DeadlineExceeded) {
			if isLiveStream && errors.Is(subCtx.Err(), context.DeadlineExceeded) {
				truncated = true
			}
			return lines, truncated, nil
		}
		if len(lines) > 0 {
			return lines, truncated, nil
		}
		detail := strings.TrimSpace(errBuf.String())
		if detail != "" {
			return nil, false, fmt.Errorf("%s failed: %s", bin, detail)
		}
		return nil, false, fmt.Errorf("%s failed: %w", bin, waitErr)
	}

	return lines, truncated, nil
}

func scanBoundedLines(r io.Reader, filter string, maxLines int) ([]string, bool) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lowFilter := strings.ToLower(strings.TrimSpace(filter))

	lines := make([]string, 0, minInt(maxLines, 64))
	truncated := false
	for scanner.Scan() {
		line := scanner.Text()
		if lowFilter != "" && !strings.Contains(strings.ToLower(line), lowFilter) {
			continue
		}
		lines = append(lines, line)
		if len(lines) >= maxLines {
			truncated = true
			break
		}
	}
	return lines, truncated
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
