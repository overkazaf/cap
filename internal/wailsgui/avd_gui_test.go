package wailsgui

import (
	"testing"

	"github.com/overkazaf/cap/internal/android"
)

func newTestAVDApp(t *testing.T) *App {
	t.Helper()
	return &App{
		certDir:          t.TempDir(),
		events:           NewEventBus(),
		settings:         map[string]string{},
		tlsErrors:        map[string]int{},
		connectedDevices: map[string]*connectedDeviceSession{},
		staleDevices:     map[string]bool{},
	}
}

func TestAVDGuiValidationGuards(t *testing.T) {
	app := newTestAVDApp(t)

	t.Run("GetAVDOverview returns 5 presets", func(t *testing.T) {
		ov, err := app.GetAVDOverview()
		if err != nil {
			t.Fatalf("GetAVDOverview failed: %v", err)
		}
		if len(ov.Presets) != 5 {
			t.Fatalf("len(ov.Presets) = %d, want 5", len(ov.Presets))
		}
		if ov.Toolchain.PreferredABI != "arm64-v8a" && ov.Toolchain.PreferredABI != "x86_64" {
			t.Errorf("unexpected PreferredABI: %q", ov.Toolchain.PreferredABI)
		}
		if ov.ProxyPort <= 0 || ov.ProxyPort > 65535 {
			t.Errorf("unexpected ProxyPort: %d", ov.ProxyPort)
		}
	})

	t.Run("CreatePresetAVD rejects invalid names and system images", func(t *testing.T) {
		badReqs := []android.CreateAVDRequest{
			{AVDName: "../traversal", SystemImage: "system-images;android-34;google_apis;arm64-v8a"},
			{AVDName: "good_name", SystemImage: "system-images;android-34;google_apis;arm64-v8a;rm -rf /"},
			{AVDName: "good;id", SystemImage: "system-images;android-34;google_apis;arm64-v8a"},
			{PresetID: "cap_re_pixel7_a14", AVDName: "bad$(cmd)"},
			{PresetID: "cap_re_pixel7_a14", SystemImage: "platforms;android-34"},
			{PresetID: "cap_re_pixel7_a14", DeviceProfile: "-badflag"},
			{},
		}
		for i, req := range badReqs {
			if _, err := app.CreatePresetAVD(req); err == nil {
				t.Errorf("case %d: expected CreatePresetAVD(%+v) error, got nil", i, req)
			}
		}
	})

	t.Run("LaunchAVD rejects invalid names and ports", func(t *testing.T) {
		badReqs := []android.LaunchAVDRequest{
			{AVDName: ""},
			{AVDName: "../escape"},
			{AVDName: "avd;whoami"},
			{AVDName: "valid_avd", UseProxy: true, ProxyPort: 70000},
			{AVDName: "valid_avd", UseProxy: true, ProxyPort: -1},
		}
		for i, req := range badReqs {
			if _, err := app.LaunchAVD(req); err == nil {
				t.Errorf("case %d: expected LaunchAVD(%+v) error, got nil", i, req)
			}
		}
	})

	t.Run("StopAVD rejects invalid serials", func(t *testing.T) {
		for _, bad := range []string{"", "emulator-abc", "emulator-5554;id", "192.168.1.5:5555", "R58M12345"} {
			if err := app.StopAVD(bad); err == nil {
				t.Errorf("expected StopAVD(%q) error, got nil", bad)
			}
		}
	})

	t.Run("DeleteAVD rejects invalid names", func(t *testing.T) {
		for _, bad := range []string{"", "..", "../foo", "avd$(id)", "has space"} {
			if err := app.DeleteAVD(bad); err == nil {
				t.Errorf("expected DeleteAVD(%q) error, got nil", bad)
			}
		}
	})

	t.Run("BootstrapAVDForCAP rejects invalid serials and ports", func(t *testing.T) {
		if _, err := app.BootstrapAVDForCAP("not-emulator", 8080); err == nil {
			t.Error("expected error for invalid serial")
		}
		if _, err := app.BootstrapAVDForCAP("emulator-5554;id", 8080); err == nil {
			t.Error("expected error for injected serial")
		}
		if _, err := app.BootstrapAVDForCAP("emulator-5554", 70000); err == nil {
			t.Error("expected error for invalid proxy port")
		}
		if _, err := app.BootstrapAVDForCAP("emulator-5554", -5); err == nil {
			t.Error("expected error for negative proxy port")
		}
	})
}
