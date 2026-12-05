package wailsgui

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/overkazaf/cap/internal/android"
	"github.com/overkazaf/cap/internal/config"
	"github.com/overkazaf/cap/internal/proxy"
)

func (a *App) avdContext() context.Context {
	if a == nil {
		return context.Background()
	}
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

func (a *App) avdDataDir() string {
	if a != nil {
		a.mu.Lock()
		dir := a.certDir
		a.mu.Unlock()
		if strings.TrimSpace(dir) != "" {
			return dir
		}
	}
	return config.DefaultDir()
}

func (a *App) avdResolvedProxyPort(requested int) (int, error) {
	if requested < 0 || requested > 65535 {
		return 0, fmt.Errorf("invalid proxy port %d: must be 1-65535", requested)
	}
	if requested > 0 {
		return requested, nil
	}
	if a != nil {
		return parsePortOrDefault(a.expectedProxyPort(), 8080), nil
	}
	return 8080, nil
}

// GetAVDOverview inspects the local Android SDK toolchain, discovers existing
// AVDs (correlating running emulators), and returns the 5 curated RE presets
// tailored to the host's native CPU ABI.
func (a *App) GetAVDOverview() (*android.AVDOverview, error) {
	tc := android.DetectAVDToolchain()
	avds, err := android.ListAVDs(tc)
	if err != nil {
		avds = []android.LocalAVD{}
	}
	presets := android.ListAVDPresets(tc.PreferredABI, tc.InstalledImages, avds)
	port, _ := a.avdResolvedProxyPort(0)
	return &android.AVDOverview{
		Toolchain: tc,
		AVDs:      avds,
		Presets:   presets,
		ProxyPort: port,
	}, nil
}

// CreatePresetAVD creates a curated RE preset AVD (or validated custom AVD),
// optionally auto-installing the required system image via sdkmanager.
func (a *App) CreatePresetAVD(req android.CreateAVDRequest) (*android.AVDActionResult, error) {
	if strings.TrimSpace(req.AVDName) != "" {
		if err := android.ValidateAVDName(req.AVDName); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(req.SystemImage) != "" {
		if err := android.ValidateSystemImage(req.SystemImage); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(req.DeviceProfile) != "" {
		if err := android.ValidateDeviceProfile(req.DeviceProfile); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(req.PresetID) == "" {
		if err := android.ValidateAVDName(req.AVDName); err != nil {
			return nil, err
		}
		if err := android.ValidateSystemImage(req.SystemImage); err != nil {
			return nil, err
		}
	}

	tc := android.DetectAVDToolchain()
	return android.CreatePresetAVD(a.avdContext(), tc, req)
}

// LaunchAVD starts a local AVD with RE-friendly emulator flags and logs output
// under `<capDir>/avd-logs/<avdName>.log`.
func (a *App) LaunchAVD(req android.LaunchAVDRequest) (*android.AVDActionResult, error) {
	if err := android.ValidateAVDName(req.AVDName); err != nil {
		return nil, err
	}
	if req.UseProxy {
		port, err := a.avdResolvedProxyPort(req.ProxyPort)
		if err != nil {
			return nil, err
		}
		req.ProxyPort = port
	} else if req.ProxyPort < 0 || req.ProxyPort > 65535 {
		return nil, fmt.Errorf("invalid proxy port %d: must be 1-65535", req.ProxyPort)
	}

	tc := android.DetectAVDToolchain()
	logDir := filepath.Join(a.avdDataDir(), "avd-logs")
	return android.LaunchAVD(a.avdContext(), tc, logDir, req)
}

// StopAVD gracefully stops a running Android emulator identified by `emulator-<port>`.
func (a *App) StopAVD(serial string) error {
	if err := android.ValidateEmulatorSerial(serial); err != nil {
		return err
	}
	return android.StopAVD(serial)
}

// DeleteAVD deletes a stopped local AVD via avdmanager.
func (a *App) DeleteAVD(name string) error {
	if err := android.ValidateAVDName(name); err != nil {
		return err
	}
	tc := android.DetectAVDToolchain()
	return android.DeleteAVD(a.avdContext(), tc, name)
}

// BootstrapAVDForCAP performs 1-click post-boot CAP RE initialization on a
// running emulator: wait for boot, adb root, CAP system CA cert, and ADB
// reverse + loopback proxy configuration.
func (a *App) BootstrapAVDForCAP(serial string, proxyPort int) (*android.AVDBootstrapResult, error) {
	if err := android.ValidateEmulatorSerial(serial); err != nil {
		return nil, err
	}
	port, err := a.avdResolvedProxyPort(proxyPort)
	if err != nil {
		return nil, err
	}
	certPath, _, err := proxy.EnsureCA(a.avdDataDir())
	if err != nil {
		return nil, fmt.Errorf("ensure CAP CA certificate: %w", err)
	}
	return android.BootstrapAVDForCAP(a.avdContext(), serial, certPath, port)
}
