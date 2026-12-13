package wailsgui

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/overkazaf/cap/internal/ioskit"
	"github.com/overkazaf/cap/internal/proxy"
)

// ==================== iOS Companion Toolkit RPCs ====================

func (a *App) iosToolchainOverrides() map[string]string {
	a.mu.Lock()
	defer a.mu.Unlock()
	overrides := make(map[string]string)
	if len(a.settings) == 0 {
		return overrides
	}
	if v := strings.TrimSpace(a.settings["re_r2_path"]); v != "" {
		overrides["r2"] = v
	}
	if v := strings.TrimSpace(a.settings["frida_cli_path"]); v != "" {
		overrides["frida"] = v
	}
	for k, v := range a.settings {
		val := strings.TrimSpace(v)
		if val == "" {
			continue
		}
		if strings.HasPrefix(k, "ios_") && strings.HasSuffix(k, "_path") {
			toolName := strings.TrimSuffix(strings.TrimPrefix(k, "ios_"), "_path")
			if toolName != "" {
				overrides[toolName] = val
			}
		}
	}
	return overrides
}

// ProbeIOSToolchain probes host iOS developer, Simulator, USB, Mach-O, and
// Frida tools in parallel using configured path overrides.
func (a *App) ProbeIOSToolchain() ioskit.IOSToolchainStatus {
	st := ioskit.ProbeIOSToolchain(a.appBaseContext(), a.iosToolchainOverrides())
	if st.Tools == nil {
		st.Tools = []ioskit.IOSToolProbe{}
	}
	if st.InstallHints == nil {
		st.InstallHints = []string{}
	}
	return st
}

// ListIOSDevices discovers physical iOS USB devices and Xcode iOS Simulators.
func (a *App) ListIOSDevices() ([]ioskit.IOSDeviceInfo, error) {
	devs, err := ioskit.ListIOSDevices(a.appBaseContext())
	if err != nil {
		return nil, err
	}
	if devs == nil {
		return []ioskit.IOSDeviceInfo{}, nil
	}
	return devs, nil
}

// ListIOSApps lists installed applications on an iOS Simulator or USB device.
func (a *App) ListIOSApps(udid string, isSimulator bool) ([]ioskit.IOSInstalledApp, error) {
	apps, err := ioskit.ListIOSApps(a.appBaseContext(), strings.TrimSpace(udid), isSimulator)
	if err != nil {
		return nil, err
	}
	if apps == nil {
		return []ioskit.IOSInstalledApp{}, nil
	}
	return apps, nil
}

// InstallIOSSimulatorCA ensures the local CAP Root CA exists and installs it
// into the target Xcode iOS Simulator trust store.
func (a *App) InstallIOSSimulatorCA(udid string) (map[string]any, error) {
	cleanUDID := strings.TrimSpace(udid)
	certPath, _, err := proxy.EnsureCA(a.capBaseDir())
	if err != nil {
		return nil, fmt.Errorf("ios: ensure CAP Root CA: %w", err)
	}
	if err := ioskit.InstallSimulatorCACert(a.appBaseContext(), cleanUDID, certPath); err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":      true,
		"message": fmt.Sprintf("CAP Root CA trusted on iOS Simulator %s", cleanUDID),
	}, nil
}

// GenerateIOSMobileConfig synthesizes a pure-Go Apple .mobileconfig profile
// embedding CAP's Root CA certificate and optional managed Wi-Fi HTTP proxy.
func (a *App) GenerateIOSMobileConfig(wifiSSID string, includeProxy bool) (*ioskit.MobileConfigResult, error) {
	pemStr, err := a.GetCACertPEM()
	if err != nil {
		return nil, fmt.Errorf("ios: load CAP Root CA PEM: %w", err)
	}

	opts := ioskit.MobileConfigOptions{
		CACertPEM: []byte(pemStr),
	}

	if includeProxy {
		cleanSSID := strings.TrimSpace(wifiSSID)
		host, portStr := a.expectedProxyHostPort()
		if strings.TrimSpace(host) == "" {
			host = "127.0.0.1"
		}
		portNum := 8080
		if p, pErr := strconv.Atoi(strings.TrimSpace(portStr)); pErr == nil && p >= 1 && p <= 65535 {
			portNum = p
		}
		opts.WiFiSSID = cleanSSID
		opts.ProxyHost = strings.TrimSpace(host)
		opts.ProxyPort = portNum
	}

	return ioskit.GenerateMobileConfig(opts)
}

// LaunchIOSSimulatorApp launches bundleID on a booted Xcode iOS Simulator.
func (a *App) LaunchIOSSimulatorApp(udid string, bundleID string) error {
	return ioskit.LaunchSimulatorApp(a.appBaseContext(), strings.TrimSpace(udid), strings.TrimSpace(bundleID))
}

// CaptureIOSSyslog captures a strictly bounded syslog snapshot from an iOS
// Simulator or USB device.
func (a *App) CaptureIOSSyslog(udid string, isSimulator bool, filter string, maxLines int) (*ioskit.IOSSyslogResult, error) {
	res, err := ioskit.CaptureIOSSyslog(a.appBaseContext(), strings.TrimSpace(udid), isSimulator, filter, maxLines, 0)
	if err != nil {
		return nil, err
	}
	if res != nil && res.Lines == nil {
		res.Lines = []string{}
	}
	return res, nil
}
