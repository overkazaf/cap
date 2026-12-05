package frida

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/overkazaf/cap/internal/android"
)

const (
	FixActionDisableUSAP       = "disable_usap"
	FixActionCleanTemp         = "clean_temp"
	FixActionSELinuxPermissive = "selinux_permissive"
	FixActionGracefulRestart   = "graceful_restart"

	RiskSafe    = "safe"
	RiskCaution = "caution"
	RiskHigh    = "high"

	hostSyncTimeout = 120 * time.Second
)

var (
	strictSemverRe = regexp.MustCompile(`^\d+\.\d+\.\d+$`)

	pixelTensorCodenames = map[string]bool{
		"oriole":    true, // Pixel 6
		"raven":     true, // Pixel 6 Pro
		"bluejay":   true, // Pixel 6a
		"panther":   true, // Pixel 7
		"cheetah":   true, // Pixel 7 Pro
		"lynx":      true, // Pixel 7a
		"felix":     true, // Pixel Fold
		"tangorpro": true, // Pixel Tablet
		"shiba":     true, // Pixel 8
		"husky":     true, // Pixel 8 Pro
		"akita":     true, // Pixel 8a
		"tokay":     true, // Pixel 9
		"caiman":    true, // Pixel 9 Pro
		"komodo":    true, // Pixel 9 Pro XL
		"comet":     true, // Pixel 9 Pro Fold
	}

	pixelTensorModelTokens = []string{"pixel 6", "pixel 7", "pixel 8", "pixel 9", "pixel fold", "pixel tablet"}
	pixelTensorSoCTokens   = []string{"tensor", "gs101", "gs201", "zuma"}
)

// CompatibilityIssue describes one detected stability or version risk on the device/host.
type CompatibilityIssue struct {
	ID                  string   `json:"id"`
	Severity            string   `json:"severity"` // "critical" | "warning" | "info"
	Title               string   `json:"title"`
	Detail              string   `json:"detail"`
	FixAction           string   `json:"fix_action,omitempty"`
	RecommendedVersions []string `json:"recommended_versions,omitempty"`
}

// RecommendedVersion is a curated stable Frida version tailored to the device's Android SDK / SoC.
type RecommendedVersion struct {
	Version string `json:"version"`
	Label   string `json:"label"`
	Note    string `json:"note"`
	Primary bool   `json:"primary"`
}

// CompatibilityReport summarizes device/host Frida stability risks and actionable fixes.
type CompatibilityReport struct {
	Serial                string               `json:"serial"`
	DeviceSummary         string               `json:"device_summary"`
	DeviceModel           string               `json:"device_model,omitempty"`
	DeviceCodename        string               `json:"device_codename,omitempty"`
	SoC                   string               `json:"soc,omitempty"`
	AndroidSDK            int                  `json:"android_sdk"`
	AndroidRelease        string               `json:"android_release,omitempty"`
	SELinuxMode           string               `json:"selinux_mode,omitempty"`
	USAPEnabled           string               `json:"usap_enabled,omitempty"`
	RootFramework         string               `json:"root_framework,omitempty"`
	ZygiskModules         []string             `json:"zygisk_modules,omitempty"`
	StaleTempFound        bool                 `json:"stale_temp_found,omitempty"`
	StartupLog            string               `json:"startup_log,omitempty"`
	IsPixelTensor         bool                 `json:"is_pixel_tensor"`
	CurrentServerVersion  string               `json:"current_server_version,omitempty"`
	TargetVersion         string               `json:"target_version,omitempty"`
	HostVersion           string               `json:"host_version,omitempty"`
	VersionMatch          string               `json:"version_match"`
	RiskLevel             string               `json:"risk_level"` // "safe" | "caution" | "high"
	Issues                []CompatibilityIssue `json:"issues"`
	RecommendedVersions   []RecommendedVersion `json:"recommended_versions"`
	RecommendLaunchAttach bool                 `json:"recommend_launch_attach"`
	HostSyncCommand       string               `json:"host_sync_command,omitempty"`
}

// StabilityFixResult reports the outcome of applying an allowlisted device stability fix.
type StabilityFixResult struct {
	Serial  string        `json:"serial"`
	Action  string        `json:"action"`
	Applied bool          `json:"applied"`
	Message string        `json:"message"`
	Output  string        `json:"output,omitempty"`
	Status  *ServerStatus `json:"status,omitempty"`
}

// HostSyncResult reports the outcome of syncing the host Python `frida` package version.
type HostSyncResult struct {
	RequestedVersion string        `json:"requested_version"`
	InstalledVersion string        `json:"installed_version"`
	PythonPath       string        `json:"python_path"`
	Success          bool          `json:"success"`
	Output           string        `json:"output,omitempty"`
	Toolchain        ToolchainInfo `json:"toolchain"`
}

// ValidateSemverStrict checks that version strictly matches MAJOR.MINOR.PATCH (e.g. "16.4.10").
func ValidateSemverStrict(version string) (string, error) {
	v := strings.TrimSpace(version)
	if !strictSemverRe.MatchString(v) {
		return "", fmt.Errorf("invalid Frida version %q: must strictly match X.Y.Z (e.g. 16.4.10)", version)
	}
	return v, nil
}

// ValidateStabilityFixAction enforces the strict allowlist of permitted stability fix actions.
func ValidateStabilityFixAction(action string) error {
	switch strings.TrimSpace(action) {
	case FixActionDisableUSAP, FixActionCleanTemp, FixActionSELinuxPermissive, FixActionGracefulRestart:
		return nil
	default:
		return fmt.Errorf("unsupported stability fix action %q (allowed: %s, %s, %s, %s)",
			action, FixActionDisableUSAP, FixActionCleanTemp, FixActionSELinuxPermissive, FixActionGracefulRestart)
	}
}

func isPixelTensorDevice(model, codename, soc string) bool {
	codeLow := strings.ToLower(strings.TrimSpace(codename))
	if codeLow != "" && pixelTensorCodenames[codeLow] {
		return true
	}
	modelLow := strings.ToLower(strings.TrimSpace(model))
	for _, tok := range pixelTensorModelTokens {
		if strings.Contains(modelLow, tok) {
			return true
		}
	}
	socLow := strings.ToLower(strings.TrimSpace(soc))
	for _, tok := range pixelTensorSoCTokens {
		if strings.Contains(socLow, tok) {
			return true
		}
	}
	return false
}

func isAffected165Version(ver string) bool {
	maj, min, pat, ok := parseSemver(ver)
	return ok && maj == 16 && min == 5 && pat >= 0 && pat <= 9
}

func recommendedVersionsForDevice(sdk int, isPixelTensor bool) []RecommendedVersion {
	switch {
	case sdk >= 35:
		return []RecommendedVersion{
			{
				Version: "16.6.6",
				Label:   "Android 15 Recommended",
				Note:    "Fixes Android 15 ART/Zygote64 & USAP crashes seen in 16.5.x",
				Primary: true,
			},
			{
				Version: "16.7.19",
				Label:   "Latest 16.7 Stable",
				Note:    "Updated Android 15 compatibility; keep host frida==16.7.19 in sync",
				Primary: false,
			},
			{
				Version: "16.5.9",
				Label:   "Legacy 16.5 (USAP Off)",
				Note:    "Only use with USAP pool disabled and Launch-then-Attach mode",
				Primary: false,
			},
		}
	case sdk == 34:
		primaryLabel := "Android 14 Recommended"
		if isPixelTensor {
			primaryLabel = "Pixel Tensor A14 Stable"
		}
		return []RecommendedVersion{
			{
				Version: "16.4.10",
				Label:   primaryLabel,
				Note:    "Avoids Frida 16.5.x Zygote64 soft-reboot & app crash regressions on Android 14",
				Primary: true,
			},
			{
				Version: "16.6.6",
				Label:   "Modern 16.6 Stable",
				Note:    "Includes Android 14–15 ART & Zygisk stability fixes",
				Primary: false,
			},
			{
				Version: "16.7.19",
				Label:   "Latest 16.7 Stable",
				Note:    "Newer 16.7 branch; sync host Python frida==16.7.19",
				Primary: false,
			},
		}
	case sdk == 33:
		return []RecommendedVersion{
			{
				Version: "16.4.10",
				Label:   "Android 13 Recommended",
				Note:    "Battle-tested stability on Android 13 ART & Magisk/Zygisk",
				Primary: true,
			},
			{
				Version: "16.2.1",
				Label:   "Classic 16.2 LTS",
				Note:    "Lightweight fallback for older Android 13 / Magisk setups",
				Primary: false,
			},
			{
				Version: "16.6.6",
				Label:   "Modern 16.6 Stable",
				Note:    "Compatible option when host already runs 16.6.x",
				Primary: false,
			},
		}
	case sdk > 0 && sdk <= 32:
		return []RecommendedVersion{
			{
				Version: "16.2.1",
				Label:   "Android <=12 Recommended",
				Note:    "Proven stability across Android 8–12",
				Primary: true,
			},
			{
				Version: "16.4.10",
				Label:   "Modern 16.4 Stable",
				Note:    "Good alternative if host Python uses 16.4.x",
				Primary: false,
			},
		}
	default:
		return []RecommendedVersion{
			{
				Version: "16.6.6",
				Label:   "General Recommended",
				Note:    "Broad Android 13–15 stability",
				Primary: true,
			},
			{
				Version: "16.4.10",
				Label:   "Android 13–14 Stable",
				Note:    "Most stable choice for Pixel Tensor on Android 14",
				Primary: false,
			},
			{
				Version: "16.7.19",
				Label:   "Latest 16.7 Stable",
				Note:    "Latest 16.7 branch; sync host Python frida==16.7.19",
				Primary: false,
			},
		}
	}
}

func buildDeviceSummary(st *ServerStatus) string {
	if st == nil {
		return "No device"
	}
	var hwParts []string
	if st.DeviceModel != "" {
		hwParts = append(hwParts, st.DeviceModel)
	}
	var subParts []string
	if st.DeviceCodename != "" {
		subParts = append(subParts, st.DeviceCodename)
	}
	if st.SoC != "" && !strings.EqualFold(st.SoC, st.DeviceCodename) {
		subParts = append(subParts, st.SoC)
	}
	if len(subParts) > 0 {
		if len(hwParts) > 0 {
			hwParts[0] = fmt.Sprintf("%s (%s)", hwParts[0], strings.Join(subParts, " · "))
		} else {
			hwParts = append(hwParts, strings.Join(subParts, " · "))
		}
	}
	if st.AndroidRelease != "" && st.AndroidSDK > 0 {
		hwParts = append(hwParts, fmt.Sprintf("Android %s (API %d)", st.AndroidRelease, st.AndroidSDK))
	} else if st.AndroidSDK > 0 {
		hwParts = append(hwParts, fmt.Sprintf("API %d", st.AndroidSDK))
	} else if st.AndroidRelease != "" {
		hwParts = append(hwParts, "Android "+st.AndroidRelease)
	}
	if len(hwParts) == 0 {
		if st.Serial != "" {
			return st.Serial
		}
		return "Android Device"
	}
	return strings.Join(hwParts, " · ")
}

// AssessCompatibility evaluates Frida version, device SoC/Android SDK, USAP pool,
// SELinux, stale agent cache, and Magisk/Zygisk modules for stability & reboot risks.
func AssessCompatibility(st *ServerStatus, targetVersion string) *CompatibilityReport {
	if st == nil {
		return &CompatibilityReport{
			DeviceSummary:       "No device connected",
			VersionMatch:        VersionMatchUnknown,
			RiskLevel:           RiskSafe,
			Issues:              []CompatibilityIssue{},
			RecommendedVersions: recommendedVersionsForDevice(0, false),
		}
	}

	isPixel := isPixelTensorDevice(st.DeviceModel, st.DeviceCodename, st.SoC)
	recs := recommendedVersionsForDevice(st.AndroidSDK, isPixel)
	recList := make([]string, 0, len(recs))
	primaryVer := ""
	for _, r := range recs {
		recList = append(recList, r.Version)
		if r.Primary && primaryVer == "" {
			primaryVer = r.Version
		}
	}

	targetVer := extractVersionString(targetVersion)
	serverVer := extractVersionString(st.ServerVersion)
	hostVer := extractVersionString(st.HostVersion)

	effectiveVer := targetVer
	if effectiveVer == "" {
		effectiveVer = serverVer
	}
	if effectiveVer == "" {
		effectiveVer = hostVer
	}

	verMatch := st.VersionMatch
	if targetVer != "" && hostVer != "" {
		verMatch = CompareVersions(hostVer, targetVer)
	} else if verMatch == "" || verMatch == VersionMatchUnknown {
		verMatch = CompareVersions(hostVer, serverVer)
	}

	report := &CompatibilityReport{
		Serial:                st.Serial,
		DeviceSummary:         buildDeviceSummary(st),
		DeviceModel:           st.DeviceModel,
		DeviceCodename:        st.DeviceCodename,
		SoC:                   st.SoC,
		AndroidSDK:            st.AndroidSDK,
		AndroidRelease:        st.AndroidRelease,
		SELinuxMode:           st.SELinuxMode,
		USAPEnabled:           st.USAPEnabled,
		RootFramework:         st.RootFramework,
		ZygiskModules:         append([]string(nil), st.ZygiskModules...),
		StaleTempFound:        st.StaleTempFound,
		StartupLog:            st.StartupLog,
		IsPixelTensor:         isPixel,
		CurrentServerVersion:  serverVer,
		TargetVersion:         targetVer,
		HostVersion:           hostVer,
		VersionMatch:          verMatch,
		RiskLevel:             RiskSafe,
		Issues:                []CompatibilityIssue{},
		RecommendedVersions:   recs,
		RecommendLaunchAttach: isPixel || st.AndroidSDK >= 34,
	}

	// 1. Frida 16.5.0–16.5.9 instability on Android 14/15 or Pixel Tensor
	if isAffected165Version(effectiveVer) && (st.AndroidSDK >= 34 || isPixel) {
		deviceCtx := "Android 14/15"
		if isPixel {
			deviceCtx = "Pixel Tensor"
			if st.AndroidRelease != "" {
				deviceCtx = fmt.Sprintf("Pixel Tensor (Android %s)", st.AndroidRelease)
			}
		} else if st.AndroidRelease != "" {
			deviceCtx = fmt.Sprintf("Android %s (API %d)", st.AndroidRelease, st.AndroidSDK)
		}
		report.Issues = append(report.Issues, CompatibilityIssue{
			ID:       "frida_16_5_instability",
			Severity: "critical",
			Title:    fmt.Sprintf("Frida %s has high reboot & crash risk on %s", effectiveVer, deviceCtx),
			Detail: fmt.Sprintf(
				"Frida 16.5.0–16.5.9 has known Zygote64 / USAP / ART & Magisk+Zygisk regressions on %s that cause app SIGSEGV and Watchdog device reboots. Switch to %s (or %s), keep host & server versions identical, and use Launch-then-Attach mode.",
				deviceCtx, primaryVer, strings.Join(recList, " / "),
			),
			RecommendedVersions: recList,
		})
	}

	// 2. Host <-> Server version mismatch
	syncVer := targetVer
	if syncVer == "" {
		syncVer = serverVer
	}
	if verMatch == VersionMatchMajor && syncVer != "" {
		cmd := fmt.Sprintf("pip install --upgrade frida==%s", syncVer)
		report.HostSyncCommand = cmd
		report.Issues = append(report.Issues, CompatibilityIssue{
			ID:       "version_major_mismatch",
			Severity: "critical",
			Title:    fmt.Sprintf("Major version mismatch: host %s vs device %s", hostVer, syncVer),
			Detail:   fmt.Sprintf("Frida requires matching major versions between host and frida-server. Run `%s` or deploy a matching frida-server.", cmd),
		})
	} else if verMatch == VersionMatchMinor && syncVer != "" {
		cmd := fmt.Sprintf("pip install --upgrade frida==%s", syncVer)
		report.HostSyncCommand = cmd
		report.Issues = append(report.Issues, CompatibilityIssue{
			ID:       "version_minor_diff",
			Severity: "warning",
			Title:    fmt.Sprintf("Version drift: host %s vs device %s", hostVer, syncVer),
			Detail:   fmt.Sprintf("Minor/patch drift between host Python frida and frida-server can trigger protocol glitches or crashes on Android 14+. Sync host with `%s`.", cmd),
		})
	}
	if report.HostSyncCommand == "" {
		preferredSync := primaryVer
		if targetVer != "" && !isAffected165Version(targetVer) {
			preferredSync = targetVer
		}
		if preferredSync != "" && preferredSync != hostVer {
			report.HostSyncCommand = fmt.Sprintf("pip install --upgrade frida==%s", preferredSync)
		}
	}

	// 3. Android 13+ USAP pool active
	if st.AndroidSDK >= 33 && st.USAPEnabled != "false" {
		sev := "warning"
		detail := "Android 13–15 USAP (Unspecialized App Process) pre-forks zygote64 processes, which conflicts with Frida spawn/trampolines and triggers soft reboots. Disable USAP pool before hooking."
		if st.USAPEnabled != "true" && !isPixel && st.AndroidSDK < 34 {
			sev = "info"
		}
		title := "Android USAP pool is active (Zygote64 conflict)"
		if st.USAPEnabled != "true" {
			title = "Android 13+ USAP pool not explicitly disabled"
		}
		report.Issues = append(report.Issues, CompatibilityIssue{
			ID:        "usap_pool_enabled",
			Severity:  sev,
			Title:     title,
			Detail:    detail,
			FixAction: FixActionDisableUSAP,
		})
	}

	// 4. SELinux Enforcing on rooted device
	if st.Rooted && strings.EqualFold(strings.TrimSpace(st.SELinuxMode), "Enforcing") {
		report.Issues = append(report.Issues, CompatibilityIssue{
			ID:        "selinux_enforcing",
			Severity:  "warning",
			Title:     "SELinux is Enforcing",
			Detail:    "SELinux Enforcing can block frida-agent injection into app processes or cause immediate app crashes on Android 13–15. Temporarily switching to Permissive (`setenforce 0`) resolves injection denials.",
			FixAction: FixActionSELinuxPermissive,
		})
	}

	// 5. Stale /data/local/tmp/re.frida.server* cache
	if st.StaleTempFound && (!st.Running || verMatch == VersionMatchMajor || verMatch == VersionMatchMinor) {
		report.Issues = append(report.Issues, CompatibilityIssue{
			ID:        "stale_frida_temp",
			Severity:  "warning",
			Title:     "Stale /data/local/tmp/re.frida.server* agent cache detected",
			Detail:    "Leftover frida-agent-64.so files from a previous version or crash cause instant app SIGSEGV or Zygote crashes. Clean the cache before starting frida-server.",
			FixAction: FixActionCleanTemp,
		})
	}

	// 6. Zygisk / Magisk / Shamiko / LSPosed / Florida conflicts
	if len(st.ZygiskModules) > 0 {
		var fridaMods []string
		for _, m := range st.ZygiskModules {
			low := strings.ToLower(m)
			if strings.Contains(low, "frida") || strings.Contains(low, "florida") {
				fridaMods = append(fridaMods, m)
			}
		}
		if len(fridaMods) > 0 {
			report.Issues = append(report.Issues, CompatibilityIssue{
				ID:       "zygisk_module_conflict",
				Severity: "warning",
				Title:    fmt.Sprintf("Conflicting Zygisk Frida module detected (%s)", strings.Join(fridaMods, ", ")),
				Detail:   "Running standalone frida-server alongside a Zygisk/Florida Frida module causes double-injection crashes & Zygote instability. Disable the conflicting module or use Launch-then-Attach mode.",
			})
		} else {
			report.Issues = append(report.Issues, CompatibilityIssue{
				ID:       "zygisk_module_conflict",
				Severity: "warning",
				Title:    fmt.Sprintf("Zygisk / hiding modules active (%s)", strings.Join(st.ZygiskModules, ", ")),
				Detail:   "Zygisk, Shamiko, LSPosed, or PlayIntegrity hiding modules hook Zygote64 alongside Frida. Prefer Launch-then-Attach mode instead of Spawn (-f) to avoid Zygote deadlocks and device reboots.",
			})
		}
	}

	// Compute overall risk level
	for _, iss := range report.Issues {
		if iss.Severity == "critical" {
			report.RiskLevel = RiskHigh
			break
		}
		if iss.Severity == "warning" && report.RiskLevel != RiskHigh {
			report.RiskLevel = RiskCaution
		}
	}

	return report
}

// ApplyStabilityFix executes one strictly allowlisted remediation command on the device.
func ApplyStabilityFix(serial, action string, port int, hostVersion string) (*StabilityFixResult, error) {
	action = strings.TrimSpace(action)
	if err := ValidateStabilityFixAction(action); err != nil {
		return nil, err
	}
	resolved, err := android.GetDeviceSerial(serial)
	if err != nil {
		return nil, err
	}
	if port <= 0 || port > 65535 {
		port = DefaultPort
	}

	res := &StabilityFixResult{
		Serial: resolved,
		Action: action,
	}

	switch action {
	case FixActionDisableUSAP:
		cmd := `setprop persist.device_config.runtime_native.usap_pool_enabled false && (device_config put runtime_native usap_pool_enabled false 2>/dev/null || true)`
		out, err := android.SuShell(resolved, cmd)
		if err != nil {
			return nil, fmt.Errorf("disable USAP pool: %w (%s)", err, out)
		}
		res.Applied = true
		res.Output = out
		res.Message = "Disabled Android USAP pool (persist.device_config.runtime_native.usap_pool_enabled=false)"

	case FixActionCleanTemp:
		cmd := `rm -rf /data/local/tmp/re.frida.server* /data/local/tmp/.cap-frida-start.log 2>/dev/null || true`
		out, err := android.SuShell(resolved, cmd)
		if err != nil {
			return nil, fmt.Errorf("clean stale frida temp cache: %w (%s)", err, out)
		}
		res.Applied = true
		res.Output = out
		res.Message = "Cleaned /data/local/tmp/re.frida.server* agent cache"

	case FixActionSELinuxPermissive:
		out, err := android.SuShell(resolved, "setenforce 0")
		if err != nil {
			return nil, fmt.Errorf("set SELinux permissive: %w (%s)", err, out)
		}
		res.Applied = true
		res.Output = out
		res.Message = "Set SELinux mode to Permissive (setenforce 0)"

	case FixActionGracefulRestart:
		pre, _ := CheckServer(resolved, port, hostVersion)
		binName := DefaultRemoteName
		binPath := ""
		if pre != nil {
			if pre.BinaryName != "" {
				binName = pre.BinaryName
			}
			binPath = pre.BinaryPath
		}
		if _, err := StopServer(resolved, binName, port, hostVersion); err != nil {
			return nil, fmt.Errorf("graceful stop before restart: %w", err)
		}
		st, err := StartServer(StartServerOptions{
			Serial:      resolved,
			BinaryPath:  binPath,
			Port:        port,
			ListenHost:  defaultListenHost,
			ForwardPort: true,
			HostVersion: hostVersion,
			SafeMode:    true,
		})
		res.Status = st
		if err != nil {
			return res, err
		}
		res.Applied = st != nil && st.Running
		res.Message = fmt.Sprintf("Gracefully restarted %s on 127.0.0.1:%d", binName, port)
		return res, nil
	}

	st, _ := CheckServer(resolved, port, hostVersion)
	res.Status = st
	return res, nil
}

// SyncHostFridaVersion installs the exact requested `frida==X.Y.Z` wheel into the
// host Python environment directly via exec.CommandContext (no shell interpolation).
func SyncHostFridaVersion(ctx context.Context, pythonPath, version string) (*HostSyncResult, error) {
	cleanVer, err := ValidateSemverStrict(version)
	if err != nil {
		return nil, err
	}
	py := strings.TrimSpace(pythonPath)
	if py == "" {
		return nil, fmt.Errorf("no Python 3 interpreter detected — configure Python path in Host Runtime settings first")
	}

	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, hostSyncTimeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, py, "-m", "pip", "install", "--upgrade", "frida=="+cleanVer)
	rawOut, runErr := cmd.CombinedOutput()
	outStr := strings.TrimSpace(string(rawOut))
	if len(outStr) > 2000 {
		outStr = outStr[len(outStr)-2000:]
	}

	tc := DetectToolchain(ToolchainConfig{PythonPath: py})
	installed := tc.FridaVersion
	res := &HostSyncResult{
		RequestedVersion: cleanVer,
		InstalledVersion: installed,
		PythonPath:       py,
		Success:          runErr == nil && installed == cleanVer,
		Output:           outStr,
		Toolchain:        tc,
	}
	if runErr != nil {
		return res, fmt.Errorf("pip install frida==%s failed: %w\n%s", cleanVer, runErr, outStr)
	}
	return res, nil
}
