package android

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// AVDToolchain describes the discovered local Android SDK emulator toolchain.
type AVDToolchain struct {
	SDKRoot         string   `json:"sdk_root"`
	EmulatorPath    string   `json:"emulator_path"`
	AVDManagerPath  string   `json:"avdmanager_path"`
	SDKManagerPath  string   `json:"sdkmanager_path"`
	ADBPath         string   `json:"adb_path"`
	HostOS          string   `json:"host_os"`
	HostArch        string   `json:"host_arch"`
	PreferredABI    string   `json:"preferred_abi"`
	InstalledImages []string `json:"installed_images"`
	Ready           bool     `json:"ready"`
	MissingTools    []string `json:"missing_tools,omitempty"`
}

// AVDPreset describes a curated RE-friendly Android Virtual Device profile.
type AVDPreset struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	AVDName          string   `json:"avd_name"`
	DeviceProfile    string   `json:"device_profile"`
	APILevel         int      `json:"api_level"`
	AndroidRelease   string   `json:"android_release"`
	Variant          string   `json:"variant"`
	ABI              string   `json:"abi"`
	SystemImage      string   `json:"system_image"`
	RecommendedFrida string   `json:"recommended_frida"`
	RAMMB            int      `json:"ram_mb"`
	DiskMB           int      `json:"disk_mb"`
	Tags             []string `json:"tags"`
	Summary          string   `json:"summary"`
	Rootable         bool     `json:"rootable"`
	ImageInstalled   bool     `json:"image_installed"`
	AVDCreated       bool     `json:"avd_created"`
	Running          bool     `json:"running"`
	Serial           string   `json:"serial,omitempty"`
}

// LocalAVD represents an Android Virtual Device discovered on the host machine.
type LocalAVD struct {
	Name           string `json:"name"`
	Path           string `json:"path,omitempty"`
	ConfigPath     string `json:"config_path,omitempty"`
	DeviceName     string `json:"device_name,omitempty"`
	Target         string `json:"target,omitempty"`
	APILevel       int    `json:"api_level,omitempty"`
	ABI            string `json:"abi,omitempty"`
	Variant        string `json:"variant,omitempty"`
	SystemImageDir string `json:"system_image_dir,omitempty"`
	RAMMB          int    `json:"ram_mb,omitempty"`
	DiskSize       string `json:"disk_size,omitempty"`
	PlayStore      bool   `json:"play_store"`
	Rootable       bool   `json:"rootable"`
	Running        bool   `json:"running"`
	Serial         string `json:"serial,omitempty"`
	PresetID       string `json:"preset_id,omitempty"`
}

// AVDOverview aggregates SDK toolchain status, local AVDs, and curated presets.
type AVDOverview struct {
	Toolchain AVDToolchain `json:"toolchain"`
	AVDs      []LocalAVD   `json:"avds"`
	Presets   []AVDPreset  `json:"presets"`
	ProxyPort int          `json:"proxy_port"`
}

// CreateAVDRequest configures creating a curated preset or custom AVD.
type CreateAVDRequest struct {
	PresetID         string `json:"preset_id"`
	AVDName          string `json:"avd_name,omitempty"`
	SystemImage      string `json:"system_image,omitempty"`
	DeviceProfile    string `json:"device_profile,omitempty"`
	RAMMB            int    `json:"ram_mb,omitempty"`
	DiskMB           int    `json:"disk_mb,omitempty"`
	AutoInstallImage bool   `json:"auto_install_image"`
	Force            bool   `json:"force"`
}

// LaunchAVDRequest configures starting an AVD with RE-friendly emulator flags.
type LaunchAVDRequest struct {
	AVDName        string `json:"avd_name"`
	WritableSystem bool   `json:"writable_system"`
	UseProxy       bool   `json:"use_proxy"`
	ProxyPort      int    `json:"proxy_port"`
	ColdBoot       bool   `json:"cold_boot"`
	Headless       bool   `json:"headless"`
	DNSServer      string `json:"dns_server,omitempty"`
}

// AVDActionResult captures structured output from AVD lifecycle operations.
type AVDActionResult struct {
	Success        bool   `json:"success"`
	AVDName        string `json:"avd_name"`
	Serial         string `json:"serial,omitempty"`
	PID            int    `json:"pid,omitempty"`
	Message        string `json:"message"`
	LogPath        string `json:"log_path,omitempty"`
	Output         string `json:"output,omitempty"`
	InstallCommand string `json:"install_command,omitempty"`
}

// BootstrapStep records the outcome of a single step during CAP AVD bootstrap.
type BootstrapStep struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}

// AVDBootstrapResult summarizes post-boot RE environment initialization on an emulator.
type AVDBootstrapResult struct {
	Serial  string          `json:"serial"`
	Success bool            `json:"success"`
	BootOK  bool            `json:"boot_ok"`
	RootOK  bool            `json:"root_ok"`
	CertOK  bool            `json:"cert_ok"`
	ProxyOK bool            `json:"proxy_ok"`
	Steps   []BootstrapStep `json:"steps"`
}

var (
	avdNamePattern        = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	systemImagePattern    = regexp.MustCompile(`^system-images;android-[0-9]+;[a-zA-Z0-9_-]+;(arm64-v8a|x86_64|x86|armeabi-v7a)$`)
	deviceProfilePattern  = regexp.MustCompile(`^[a-zA-Z0-9._ -]{1,64}$`)
	emulatorSerialPattern = regexp.MustCompile(`^emulator-[0-9]+$`)
	apiLevelPattern       = regexp.MustCompile(`android-([0-9]+)`)
)

// PreferredABIForArch maps a Go runtime GOARCH to the native Android emulator ABI.
func PreferredABIForArch(goarch string) string {
	switch strings.ToLower(strings.TrimSpace(goarch)) {
	case "arm64", "aarch64":
		return "arm64-v8a"
	case "amd64", "x86_64":
		return "x86_64"
	case "386", "x86":
		return "x86"
	case "arm":
		return "armeabi-v7a"
	default:
		return "x86_64"
	}
}

// ValidateAVDName enforces a strict safe character set for AVD names,
// rejecting path traversal and shell metacharacters.
func ValidateAVDName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("AVD name is required")
	}
	if strings.Contains(name, "..") || name == "." {
		return fmt.Errorf("invalid AVD name %q: path traversal sequences are not allowed", name)
	}
	if !avdNamePattern.MatchString(name) {
		return fmt.Errorf("invalid AVD name %q: must match ^[a-zA-Z0-9._-]{1,64}$", name)
	}
	return nil
}

// ValidateSystemImage enforces Android SDK system-image package ID syntax.
func ValidateSystemImage(pkg string) error {
	pkg = strings.TrimSpace(pkg)
	if pkg == "" {
		return errors.New("system image package is required")
	}
	if !systemImagePattern.MatchString(pkg) {
		return fmt.Errorf("invalid system image package %q: expected system-images;android-<api>;<variant>;<abi>", pkg)
	}
	return nil
}

// ValidateDeviceProfile validates an optional avdmanager device profile identifier.
func ValidateDeviceProfile(profile string) error {
	profile = strings.TrimSpace(profile)
	if profile == "" {
		return nil
	}
	if strings.HasPrefix(profile, "-") || strings.Contains(profile, "..") {
		return fmt.Errorf("invalid device profile %q", profile)
	}
	if !deviceProfilePattern.MatchString(profile) {
		return fmt.Errorf("invalid device profile %q", profile)
	}
	return nil
}

// ValidateEmulatorSerial enforces the `emulator-<port>` ADB serial format.
func ValidateEmulatorSerial(serial string) error {
	serial = strings.TrimSpace(serial)
	if !emulatorSerialPattern.MatchString(serial) {
		return fmt.Errorf("invalid emulator serial %q: expected emulator-<port>", serial)
	}
	return nil
}

// DetectAVDToolchain discovers Android SDK root, emulator/avdmanager/sdkmanager/adb
// binaries, host architecture, and installed system images.
func DetectAVDToolchain() AVDToolchain {
	homeDir, _ := os.UserHomeDir()
	return detectAVDToolchainWithEnv(runtime.GOOS, runtime.GOARCH, os.Getenv, homeDir, exec.LookPath)
}

func detectAVDToolchainWithEnv(
	goos, goarch string,
	getenv func(string) string,
	homeDir string,
	lookPath func(string) (string, error),
) AVDToolchain {
	tc := AVDToolchain{
		HostOS:          goos,
		HostArch:        goarch,
		PreferredABI:    PreferredABIForArch(goarch),
		InstalledImages: []string{},
	}

	candidates := make([]string, 0, 6)
	if v := strings.TrimSpace(getenv("ANDROID_HOME")); v != "" {
		candidates = append(candidates, v)
	}
	if v := strings.TrimSpace(getenv("ANDROID_SDK_ROOT")); v != "" {
		candidates = append(candidates, v)
	}
	if homeDir != "" {
		candidates = append(candidates,
			filepath.Join(homeDir, "Library", "Android", "sdk"),
			filepath.Join(homeDir, "Android", "Sdk"),
		)
	}
	if localAppData := strings.TrimSpace(getenv("LOCALAPPDATA")); localAppData != "" {
		candidates = append(candidates, filepath.Join(localAppData, "Android", "Sdk"))
	}

	for _, dir := range candidates {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			tc.SDKRoot = dir
			break
		}
	}

	// Fallback: infer SDK root from emulator or adb on PATH.
	if tc.SDKRoot == "" && lookPath != nil {
		if emuBin, err := lookPath("emulator"); err == nil && emuBin != "" {
			parent := filepath.Dir(filepath.Dir(emuBin))
			if info, err := os.Stat(parent); err == nil && info.IsDir() {
				tc.SDKRoot = parent
			}
		}
		if tc.SDKRoot == "" {
			if adbBin, err := lookPath("adb"); err == nil && adbBin != "" {
				parent := filepath.Dir(filepath.Dir(adbBin))
				if filepath.Base(filepath.Dir(adbBin)) == "platform-tools" {
					if info, err := os.Stat(parent); err == nil && info.IsDir() {
						tc.SDKRoot = parent
					}
				}
			}
		}
	}

	tc.EmulatorPath = locateSDKTool(tc.SDKRoot, goos, lookPath, "emulator", []string{
		filepath.Join("emulator", "emulator"),
	})
	tc.AVDManagerPath = locateCmdlineTool(tc.SDKRoot, goos, lookPath, "avdmanager")
	tc.SDKManagerPath = locateCmdlineTool(tc.SDKRoot, goos, lookPath, "sdkmanager")
	tc.ADBPath = locateSDKTool(tc.SDKRoot, goos, lookPath, "adb", []string{
		filepath.Join("platform-tools", "adb"),
	})

	if tc.SDKRoot != "" {
		tc.InstalledImages = ScanInstalledSystemImages(tc.SDKRoot)
	}

	if tc.EmulatorPath == "" {
		tc.MissingTools = append(tc.MissingTools, "emulator")
	}
	if tc.AVDManagerPath == "" {
		tc.MissingTools = append(tc.MissingTools, "avdmanager")
	}
	if tc.SDKManagerPath == "" {
		tc.MissingTools = append(tc.MissingTools, "sdkmanager")
	}
	if tc.ADBPath == "" {
		tc.MissingTools = append(tc.MissingTools, "adb")
	}
	tc.Ready = tc.EmulatorPath != "" && tc.AVDManagerPath != ""
	return tc
}

func locateSDKTool(sdkRoot, goos string, lookPath func(string) (string, error), name string, relPaths []string) string {
	exts := executableSuffixes(goos, false)
	if sdkRoot != "" {
		for _, rel := range relPaths {
			for _, ext := range exts {
				full := filepath.Join(sdkRoot, rel+ext)
				if isRegularFile(full) {
					return full
				}
			}
		}
	}
	if lookPath != nil {
		if p, err := lookPath(name); err == nil && p != "" {
			return p
		}
	}
	return ""
}

func locateCmdlineTool(sdkRoot, goos string, lookPath func(string) (string, error), name string) string {
	exts := executableSuffixes(goos, true)
	if sdkRoot != "" {
		// 1. cmdline-tools/latest/bin/<tool>
		for _, ext := range exts {
			latest := filepath.Join(sdkRoot, "cmdline-tools", "latest", "bin", name+ext)
			if isRegularFile(latest) {
				return latest
			}
		}
		// 2. cmdline-tools/*/bin/<tool> (prefer newest version lexicographically)
		cmdlineRoot := filepath.Join(sdkRoot, "cmdline-tools")
		if entries, err := os.ReadDir(cmdlineRoot); err == nil {
			versionDirs := make([]string, 0, len(entries))
			for _, e := range entries {
				if e.IsDir() && e.Name() != "latest" {
					versionDirs = append(versionDirs, e.Name())
				}
			}
			sort.Sort(sort.Reverse(sort.StringSlice(versionDirs)))
			for _, ver := range versionDirs {
				for _, ext := range exts {
					cand := filepath.Join(cmdlineRoot, ver, "bin", name+ext)
					if isRegularFile(cand) {
						return cand
					}
				}
			}
		}
		// 3. legacy tools/bin/<tool>
		for _, ext := range exts {
			legacy := filepath.Join(sdkRoot, "tools", "bin", name+ext)
			if isRegularFile(legacy) {
				return legacy
			}
		}
	}
	if lookPath != nil {
		if p, err := lookPath(name); err == nil && p != "" {
			return p
		}
	}
	return ""
}

func executableSuffixes(goos string, isScript bool) []string {
	if goos == "windows" {
		if isScript {
			return []string{".bat", ".exe", ""}
		}
		return []string{".exe", ".bat", ""}
	}
	return []string{""}
}

func isRegularFile(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

// ScanInstalledSystemImages walks `<sdkRoot>/system-images/android-*/<variant>/<abi>`
// directly on the filesystem so detection is instant without spawning sdkmanager.
func ScanInstalledSystemImages(sdkRoot string) []string {
	if strings.TrimSpace(sdkRoot) == "" {
		return []string{}
	}
	base := filepath.Join(sdkRoot, "system-images")
	apiEntries, err := os.ReadDir(base)
	if err != nil {
		return []string{}
	}

	seen := make(map[string]struct{})
	images := make([]string, 0, 8)
	for _, apiEntry := range apiEntries {
		if !apiEntry.IsDir() || !strings.HasPrefix(apiEntry.Name(), "android-") {
			continue
		}
		apiName := apiEntry.Name()
		variantEntries, err := os.ReadDir(filepath.Join(base, apiName))
		if err != nil {
			continue
		}
		for _, varEntry := range variantEntries {
			if !varEntry.IsDir() {
				continue
			}
			variantName := varEntry.Name()
			abiEntries, err := os.ReadDir(filepath.Join(base, apiName, variantName))
			if err != nil {
				continue
			}
			for _, abiEntry := range abiEntries {
				if !abiEntry.IsDir() {
					continue
				}
				pkg := fmt.Sprintf("system-images;%s;%s;%s", apiName, variantName, abiEntry.Name())
				if ValidateSystemImage(pkg) != nil {
					continue
				}
				if _, ok := seen[pkg]; !ok {
					seen[pkg] = struct{}{}
					images = append(images, pkg)
				}
			}
		}
	}
	sort.Strings(images)
	return images
}

// ListAVDPresets returns the 5 curated RE-friendly AVD presets tailored to the
// requested host ABI, annotated with local image installation and AVD state.
func ListAVDPresets(abi string, installedImages []string, existingAVDs []LocalAVD) []AVDPreset {
	abi = strings.TrimSpace(abi)
	if abi == "" {
		abi = PreferredABIForArch(runtime.GOARCH)
	}

	installedSet := make(map[string]bool, len(installedImages))
	for _, img := range installedImages {
		installedSet[strings.TrimSpace(img)] = true
	}

	avdMap := make(map[string]LocalAVD, len(existingAVDs))
	for _, a := range existingAVDs {
		avdMap[a.Name] = a
	}

	presets := []AVDPreset{
		{
			ID:               "cap_re_pixel7_a14",
			Name:             "Pixel 7 · Android 14 (API 34 · Rootable Google APIs)",
			AVDName:          "cap_re_pixel7_a14",
			DeviceProfile:    "pixel_7",
			APILevel:         34,
			AndroidRelease:   "14",
			Variant:          "google_apis",
			ABI:              abi,
			SystemImage:      fmt.Sprintf("system-images;android-34;google_apis;%s", abi),
			RecommendedFrida: "16.4.10 / 16.6.6",
			RAMMB:            4096,
			DiskMB:           6144,
			Tags:             []string{"recommended", "rootable", "apex-ca", "google-apis"},
			Summary:          "Recommended modern RE target — google_apis (no Play Store) enables adb root & -writable-system out-of-the-box.",
			Rootable:         true,
		},
		{
			ID:               "cap_re_pixel6_a13",
			Name:             "Pixel 6 · Android 13 (API 33 · Ultra-Stable RE)",
			AVDName:          "cap_re_pixel6_a13",
			DeviceProfile:    "pixel_6",
			APILevel:         33,
			AndroidRelease:   "13",
			Variant:          "google_apis",
			ABI:              abi,
			SystemImage:      fmt.Sprintf("system-images;android-33;google_apis;%s", abi),
			RecommendedFrida: "16.4.10",
			RAMMB:            4096,
			DiskMB:           6144,
			Tags:             []string{"ultra-stable", "rootable", "google-apis"},
			Summary:          "Zero Android 14/15 Zygote/USAP quirks — rock-solid Frida hooking and classic system CA trust.",
			Rootable:         true,
		},
		{
			ID:               "cap_re_pixel4_a11",
			Name:             "Pixel 4 · Android 11 (API 30 · Legacy 32/64-bit Compat)",
			AVDName:          "cap_re_pixel4_a11",
			DeviceProfile:    "pixel_4",
			APILevel:         30,
			AndroidRelease:   "11",
			Variant:          "google_apis",
			ABI:              abi,
			SystemImage:      fmt.Sprintf("system-images;android-30;google_apis;%s", abi),
			RecommendedFrida: "16.2.1 / 16.4.10",
			RAMMB:            3072,
			DiskMB:           4096,
			Tags:             []string{"legacy", "32-64bit", "rootable"},
			Summary:          "Great for older protected apps, 32-bit .so targets, and legacy packers with wide Frida compatibility.",
			Rootable:         true,
		},
		{
			ID:               "cap_re_pixel8_a15",
			Name:             "Pixel 8 · Android 15 (API 35 · Latest Target)",
			AVDName:          "cap_re_pixel8_a15",
			DeviceProfile:    "pixel_8",
			APILevel:         35,
			AndroidRelease:   "15",
			Variant:          "google_apis",
			ABI:              abi,
			SystemImage:      fmt.Sprintf("system-images;android-35;google_apis;%s", abi),
			RecommendedFrida: "16.6.6 / 16.7.19",
			RAMMB:            4096,
			DiskMB:           6144,
			Tags:             []string{"latest", "rootable", "apex-ca"},
			Summary:          "Latest Android 15 verification target for newest SDK behaviors and modern TLS stacks.",
			Rootable:         true,
		},
		{
			ID:               "cap_re_aosp_a12l",
			Name:             "AOSP Clean · Android 12L (API 32 · Lightweight 2GB)",
			AVDName:          "cap_re_aosp_a12l",
			DeviceProfile:    "pixel_5",
			APILevel:         32,
			AndroidRelease:   "12L",
			Variant:          "default",
			ABI:              abi,
			SystemImage:      fmt.Sprintf("system-images;android-32;default;%s", abi),
			RecommendedFrida: "16.4.10",
			RAMMB:            2048,
			DiskMB:           3072,
			Tags:             []string{"lightweight", "fast-boot", "aosp", "rootable"},
			Summary:          "Fast cold-boot minimal AOSP image (2 GB RAM) for quick traffic capture and unpacking.",
			Rootable:         true,
		},
	}

	for i := range presets {
		presets[i].ImageInstalled = installedSet[presets[i].SystemImage]
		if existing, ok := avdMap[presets[i].AVDName]; ok {
			presets[i].AVDCreated = true
			presets[i].Running = existing.Running
			presets[i].Serial = existing.Serial
		}
	}
	return presets
}

// FindAVDPreset looks up a curated preset by ID for the given ABI.
func FindAVDPreset(id, abi string) (AVDPreset, bool) {
	id = strings.TrimSpace(id)
	for _, p := range ListAVDPresets(abi, nil, nil) {
		if p.ID == id {
			return p, true
		}
	}
	return AVDPreset{}, false
}

// defaultAVDHome returns the Android AVD home directory (`ANDROID_AVD_HOME` or `~/.android/avd`).
func defaultAVDHome() string {
	if v := strings.TrimSpace(os.Getenv("ANDROID_AVD_HOME")); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("ANDROID_SDK_HOME")); v != "" {
		return filepath.Join(v, ".android", "avd")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".android", "avd")
	}
	return ""
}

// ListAVDs discovers local AVDs from `~/.android/avd/*.ini` (falling back to
// `emulator -list-avds`), parses each `<avd>.avd/config.ini`, and correlates
// running `emulator-*` ADB devices via `adb -s <serial> emu avd name`.
func ListAVDs(tc AVDToolchain) ([]LocalAVD, error) {
	avdHome := defaultAVDHome()
	avds := discoverAVDsInDir(avdHome)

	// Fallback to `emulator -list-avds` when no .ini files were found directly.
	if len(avds) == 0 && tc.EmulatorPath != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, tc.EmulatorPath, "-list-avds")
		if out, err := cmd.Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				name := strings.TrimSpace(line)
				if name == "" || ValidateAVDName(name) != nil {
					continue
				}
				avds = append(avds, LocalAVD{
					Name:     name,
					Rootable: true,
				})
			}
		}
	}

	// Correlate running `emulator-*` instances with short per-device timeout.
	runningByName := detectRunningEmulatorAVDs(tc.ADBPath)
	presetIDs := make(map[string]string, 5)
	for _, p := range ListAVDPresets(tc.PreferredABI, nil, nil) {
		presetIDs[p.AVDName] = p.ID
	}

	seen := make(map[string]bool, len(avds))
	for i := range avds {
		seen[avds[i].Name] = true
		if pid, ok := presetIDs[avds[i].Name]; ok {
			avds[i].PresetID = pid
		}
		if serial, ok := runningByName[avds[i].Name]; ok {
			avds[i].Running = true
			avds[i].Serial = serial
		}
	}

	// Include any running emulator AVD not found in the local AVD directory.
	for avdName, serial := range runningByName {
		if !seen[avdName] {
			avds = append(avds, LocalAVD{
				Name:     avdName,
				Running:  true,
				Serial:   serial,
				Rootable: true,
				PresetID: presetIDs[avdName],
			})
		}
	}

	sort.Slice(avds, func(i, j int) bool {
		if avds[i].Running != avds[j].Running {
			return avds[i].Running
		}
		return avds[i].Name < avds[j].Name
	})

	return avds, nil
}

func discoverAVDsInDir(avdHome string) []LocalAVD {
	if avdHome == "" {
		return []LocalAVD{}
	}
	entries, err := os.ReadDir(avdHome)
	if err != nil {
		return []LocalAVD{}
	}

	avds := make([]LocalAVD, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".ini") {
			continue
		}
		name := strings.TrimSuffix(entry.Name(), ".ini")
		if ValidateAVDName(name) != nil {
			continue
		}

		iniPath := filepath.Join(avdHome, entry.Name())
		iniData, err := os.ReadFile(iniPath)
		if err != nil {
			continue
		}
		iniKV := parseKeyValueINI(string(iniData))

		avdPath := strings.TrimSpace(iniKV["path"])
		if avdPath == "" {
			if rel := strings.TrimSpace(iniKV["path.rel"]); rel != "" {
				avdPath = filepath.Join(filepath.Dir(avdHome), rel)
			} else {
				avdPath = filepath.Join(avdHome, name+".avd")
			}
		}

		avd := LocalAVD{
			Name:       name,
			Path:       avdPath,
			ConfigPath: filepath.Join(avdPath, "config.ini"),
			Target:     strings.TrimSpace(iniKV["target"]),
			Rootable:   true,
		}
		if api := extractAPILevel(avd.Target); api > 0 {
			avd.APILevel = api
		}

		if cfgBytes, err := os.ReadFile(avd.ConfigPath); err == nil {
			parsed := parseAVDConfigINI(string(cfgBytes))
			mergeLocalAVDConfig(&avd, parsed)
		}
		avds = append(avds, avd)
	}
	return avds
}

func parseKeyValueINI(content string) map[string]string {
	kv := make(map[string]string)
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		kv[key] = val
	}
	return kv
}

// parseAVDConfigINI parses an AVD's `config.ini` into structured metadata.
func parseAVDConfigINI(content string) LocalAVD {
	kv := parseKeyValueINI(content)
	meta := LocalAVD{
		DeviceName:     kv["hw.device.name"],
		ABI:            kv["abi.type"],
		SystemImageDir: kv["image.sysdir.1"],
		DiskSize:       kv["disk.dataPartition.size"],
		Rootable:       true,
	}

	if meta.ABI == "" {
		switch strings.ToLower(strings.TrimSpace(kv["hw.cpu.arch"])) {
		case "arm64":
			meta.ABI = "arm64-v8a"
		case "x86_64":
			meta.ABI = "x86_64"
		case "x86":
			meta.ABI = "x86"
		case "arm":
			meta.ABI = "armeabi-v7a"
		}
	}

	if ramStr := kv["hw.ramSize"]; ramStr != "" {
		meta.RAMMB = parseRAMMB(ramStr)
	}

	if meta.SystemImageDir != "" {
		api, variant, abi := parseSystemImageDir(meta.SystemImageDir)
		if api > 0 {
			meta.APILevel = api
			meta.Target = fmt.Sprintf("android-%d", api)
		}
		if variant != "" {
			meta.Variant = variant
		}
		if meta.ABI == "" && abi != "" {
			meta.ABI = abi
		}
	}

	if tag := strings.TrimSpace(kv["tag.id"]); tag != "" && meta.Variant == "" {
		meta.Variant = tag
	}

	playEnabled := strings.ToLower(strings.TrimSpace(kv["PlayStore.enabled"]))
	if playEnabled == "true" || playEnabled == "yes" || playEnabled == "1" || meta.Variant == "google_apis_playstore" {
		meta.PlayStore = true
		meta.Rootable = false
	}

	return meta
}

func mergeLocalAVDConfig(dst *LocalAVD, src LocalAVD) {
	if src.DeviceName != "" {
		dst.DeviceName = src.DeviceName
	}
	if src.ABI != "" {
		dst.ABI = src.ABI
	}
	if src.Variant != "" {
		dst.Variant = src.Variant
	}
	if src.SystemImageDir != "" {
		dst.SystemImageDir = src.SystemImageDir
	}
	if src.APILevel > 0 {
		dst.APILevel = src.APILevel
	}
	if dst.Target == "" && src.Target != "" {
		dst.Target = src.Target
	}
	if src.RAMMB > 0 {
		dst.RAMMB = src.RAMMB
	}
	if src.DiskSize != "" {
		dst.DiskSize = src.DiskSize
	}
	dst.PlayStore = src.PlayStore
	dst.Rootable = src.Rootable
}

func parseRAMMB(raw string) int {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if s == "" {
		return 0
	}
	mult := 1
	switch {
	case strings.HasSuffix(s, "GB"):
		mult = 1024
		s = strings.TrimSuffix(s, "GB")
	case strings.HasSuffix(s, "G"):
		mult = 1024
		s = strings.TrimSuffix(s, "G")
	case strings.HasSuffix(s, "MB"):
		s = strings.TrimSuffix(s, "MB")
	case strings.HasSuffix(s, "M"):
		s = strings.TrimSuffix(s, "M")
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 0 {
		return 0
	}
	return n * mult
}

func parseSystemImageDir(sysdir string) (apiLevel int, variant, abi string) {
	normalized := strings.ReplaceAll(strings.TrimSpace(sysdir), "\\", "/")
	normalized = strings.Trim(normalized, "/")
	parts := strings.Split(normalized, "/")
	for i, p := range parts {
		if strings.HasPrefix(p, "android-") {
			apiLevel = extractAPILevel(p)
			if i+1 < len(parts) {
				variant = parts[i+1]
			}
			if i+2 < len(parts) {
				abi = parts[i+2]
			}
			break
		}
	}
	return apiLevel, variant, abi
}

func extractAPILevel(s string) int {
	m := apiLevelPattern.FindStringSubmatch(s)
	if len(m) < 2 {
		return 0
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0
	}
	return n
}

func detectRunningEmulatorAVDs(adbPath string) map[string]string {
	result := make(map[string]string)
	adbBin := strings.TrimSpace(adbPath)
	if adbBin == "" {
		adbBin = "adb"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, adbBin, "devices").CombinedOutput()
	if err != nil {
		return result
	}

	devices := ParseDeviceList(string(out))
	for _, dev := range devices {
		if dev.State != "device" || ValidateEmulatorSerial(dev.Serial) != nil {
			continue
		}
		emuCtx, emuCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		nameOut, err := exec.CommandContext(emuCtx, adbBin, "-s", dev.Serial, "emu", "avd", "name").CombinedOutput()
		emuCancel()
		if err != nil {
			continue
		}
		if avdName := parseEmuAVDName(string(nameOut)); avdName != "" {
			result[avdName] = dev.Serial
		}
	}
	return result
}

func parseEmuAVDName(output string) string {
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.EqualFold(line, "OK") {
			continue
		}
		if strings.HasPrefix(line, "KO:") {
			return ""
		}
		return line
	}
	return ""
}

// CreatePresetAVD creates a curated preset (or validated custom) AVD. If the
// required system image is missing and req.AutoInstallImage is true, it runs
// `sdkmanager --install <systemImage>` directly without shell interpolation.
func CreatePresetAVD(ctx context.Context, tc AVDToolchain, req CreateAVDRequest) (*AVDActionResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	avdName := strings.TrimSpace(req.AVDName)
	systemImage := strings.TrimSpace(req.SystemImage)
	deviceProfile := strings.TrimSpace(req.DeviceProfile)
	ramMB := req.RAMMB
	diskMB := req.DiskMB

	if presetID := strings.TrimSpace(req.PresetID); presetID != "" {
		preset, ok := FindAVDPreset(presetID, tc.PreferredABI)
		if !ok {
			return nil, fmt.Errorf("unknown AVD preset %q", presetID)
		}
		if avdName == "" {
			avdName = preset.AVDName
		}
		if systemImage == "" {
			systemImage = preset.SystemImage
		}
		if deviceProfile == "" {
			deviceProfile = preset.DeviceProfile
		}
		if ramMB <= 0 {
			ramMB = preset.RAMMB
		}
		if diskMB <= 0 {
			diskMB = preset.DiskMB
		}
	}

	if err := ValidateAVDName(avdName); err != nil {
		return nil, err
	}
	if err := ValidateSystemImage(systemImage); err != nil {
		return nil, err
	}
	if err := ValidateDeviceProfile(deviceProfile); err != nil {
		return nil, err
	}
	if ramMB <= 0 {
		ramMB = 4096
	}
	if diskMB <= 0 {
		diskMB = 6144
	}

	if strings.TrimSpace(tc.AVDManagerPath) == "" {
		return nil, errors.New("avdmanager not found: install Android SDK Command-line Tools and configure ANDROID_HOME")
	}

	// Refresh installed image list if SDKRoot is known.
	installedImages := tc.InstalledImages
	if tc.SDKRoot != "" && len(installedImages) == 0 {
		installedImages = ScanInstalledSystemImages(tc.SDKRoot)
	}
	imageInstalled := false
	for _, img := range installedImages {
		if img == systemImage {
			imageInstalled = true
			break
		}
	}

	installCmd := fmt.Sprintf("sdkmanager --install %q", systemImage)
	if tc.SDKManagerPath != "" {
		installCmd = fmt.Sprintf("%s --install %q", tc.SDKManagerPath, systemImage)
	}

	var combinedOut strings.Builder
	if !imageInstalled {
		if !req.AutoInstallImage {
			return &AVDActionResult{
					Success:        false,
					AVDName:        avdName,
					Message:        fmt.Sprintf("system image %q is not installed", systemImage),
					InstallCommand: installCmd,
				}, fmt.Errorf(
					"system image %q is not installed; enable auto-install or run: %s",
					systemImage, installCmd,
				)
		}
		if strings.TrimSpace(tc.SDKManagerPath) == "" {
			return nil, fmt.Errorf("sdkmanager not found to install %q; install Android SDK Command-line Tools", systemImage)
		}

		installCtx, cancel := context.WithTimeout(ctx, 20*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(installCtx, tc.SDKManagerPath, "--install", systemImage)
		cmd.Env = sdkCommandEnv(tc)
		cmd.Stdin = strings.NewReader(strings.Repeat("y\n", 32))
		out, err := cmd.CombinedOutput()
		combinedOut.WriteString(strings.TrimSpace(string(out)))
		if err != nil {
			return &AVDActionResult{
				Success:        false,
				AVDName:        avdName,
				Message:        fmt.Sprintf("failed to install system image %s", systemImage),
				Output:         truncateOutput(combinedOut.String(), 2000),
				InstallCommand: installCmd,
			}, fmt.Errorf("sdkmanager --install %q failed: %w (%s)", systemImage, err, truncateOutput(string(out), 400))
		}
	}

	createCtx, cancelCreate := context.WithTimeout(ctx, 2*time.Minute)
	defer cancelCreate()

	args := []string{"create", "avd", "--force", "-n", avdName, "-k", systemImage}
	if deviceProfile != "" {
		args = append(args, "-d", deviceProfile)
	}
	cmd := exec.CommandContext(createCtx, tc.AVDManagerPath, args...)
	cmd.Env = sdkCommandEnv(tc)
	cmd.Stdin = strings.NewReader("no\n")
	out, err := cmd.CombinedOutput()
	if err != nil && deviceProfile != "" {
		// Retry without -d if the SDK's avdmanager doesn't know this device profile.
		lower := strings.ToLower(string(out))
		if strings.Contains(lower, "invalid --device") || strings.Contains(lower, "does not exist") || strings.Contains(lower, "valid device") {
			fallbackArgs := []string{"create", "avd", "--force", "-n", avdName, "-k", systemImage}
			cmd2 := exec.CommandContext(createCtx, tc.AVDManagerPath, fallbackArgs...)
			cmd2.Env = sdkCommandEnv(tc)
			cmd2.Stdin = strings.NewReader("no\n")
			out2, err2 := cmd2.CombinedOutput()
			out, err = out2, err2
		}
	}
	if combinedOut.Len() > 0 && len(out) > 0 {
		combinedOut.WriteString("\n")
	}
	combinedOut.WriteString(strings.TrimSpace(string(out)))
	if err != nil {
		return &AVDActionResult{
			Success: false,
			AVDName: avdName,
			Message: fmt.Sprintf("failed to create AVD %s", avdName),
			Output:  truncateOutput(combinedOut.String(), 2000),
		}, fmt.Errorf("avdmanager create avd failed: %w (%s)", err, truncateOutput(string(out), 400))
	}

	// Tune config.ini with RE-friendly hardware settings.
	if avdHome := defaultAVDHome(); avdHome != "" {
		cfgPath := filepath.Join(avdHome, avdName+".avd", "config.ini")
		if isRegularFile(cfgPath) {
			_ = tuneAVDConfigINI(cfgPath, ramMB, diskMB)
		}
	}

	return &AVDActionResult{
		Success: true,
		AVDName: avdName,
		Message: fmt.Sprintf("AVD %s created (%s, %d MB RAM)", avdName, systemImage, ramMB),
		Output:  truncateOutput(combinedOut.String(), 2000),
	}, nil
}

// tuneAVDConfigINI updates or appends RE-friendly hardware settings in an AVD's config.ini.
func tuneAVDConfigINI(configPath string, ramMB, diskMB int) error {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	updates := map[string]string{
		"hw.ramSize":              strconv.Itoa(ramMB),
		"hw.keyboard":             "yes",
		"hw.gpu.enabled":          "yes",
		"hw.gpu.mode":             "auto",
		"disk.dataPartition.size": fmt.Sprintf("%dM", diskMB),
	}
	updated := applyINIUpdates(string(data), updates)
	return os.WriteFile(configPath, []byte(updated), 0644)
}

func applyINIUpdates(content string, updates map[string]string) string {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	applied := make(map[string]bool, len(updates))
	out := make([]string, 0, len(lines)+len(updates))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if idx := strings.IndexByte(trimmed, '='); idx > 0 && !strings.HasPrefix(trimmed, "#") {
			key := strings.TrimSpace(trimmed[:idx])
			if newVal, ok := updates[key]; ok {
				out = append(out, key+"="+newVal)
				applied[key] = true
				continue
			}
		}
		out = append(out, line)
	}

	// Append any missing keys in deterministic sorted order.
	missingKeys := make([]string, 0, len(updates))
	for k := range updates {
		if !applied[k] {
			missingKeys = append(missingKeys, k)
		}
	}
	sort.Strings(missingKeys)
	// Avoid piling trailing blank lines before appended entries.
	for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
		out = out[:len(out)-1]
	}
	for _, k := range missingKeys {
		out = append(out, k+"="+updates[k])
	}
	return strings.Join(out, "\n") + "\n"
}

// buildEmulatorArgs validates LaunchAVDRequest and constructs direct argv flags
// for the `emulator` binary (zero shell interpolation).
func buildEmulatorArgs(req LaunchAVDRequest) ([]string, error) {
	if err := ValidateAVDName(req.AVDName); err != nil {
		return nil, err
	}

	args := []string{"-avd", strings.TrimSpace(req.AVDName), "-no-boot-anim"}

	if req.WritableSystem {
		args = append(args, "-writable-system")
	}

	if req.UseProxy {
		port := req.ProxyPort
		if port == 0 {
			port = 8080
		}
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid proxy port %d: must be 1-65535", port)
		}
		args = append(args, "-http-proxy", fmt.Sprintf("127.0.0.1:%d", port))
	}

	if req.ColdBoot {
		args = append(args, "-no-snapshot-load")
	}

	if req.Headless {
		args = append(args, "-no-window")
	}

	dns := strings.TrimSpace(req.DNSServer)
	if dns == "" {
		dns = "8.8.8.8"
	}
	if net.ParseIP(dns) == nil {
		return nil, fmt.Errorf("invalid DNS server IP %q", dns)
	}
	args = append(args, "-dns-server", dns)

	return args, nil
}

// LaunchAVD starts an existing local AVD in the background with stdout/stderr
// logged to `<logDir>/<avdName>.log`. It waits briefly (~1.2s) to catch immediate
// launch failures and return a helpful log excerpt.
func LaunchAVD(ctx context.Context, tc AVDToolchain, logDir string, req LaunchAVDRequest) (*AVDActionResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	args, err := buildEmulatorArgs(req)
	if err != nil {
		return nil, err
	}
	avdName := strings.TrimSpace(req.AVDName)

	if strings.TrimSpace(tc.EmulatorPath) == "" {
		return nil, errors.New("Android emulator binary not found: install Android SDK Emulator and configure ANDROID_HOME")
	}

	// Verify the AVD exists locally.
	avds, _ := ListAVDs(tc)
	found := false
	for _, a := range avds {
		if a.Name == avdName {
			found = true
			if a.Running {
				return &AVDActionResult{
					Success: true,
					AVDName: avdName,
					Serial:  a.Serial,
					Message: fmt.Sprintf("AVD %s is already running (%s)", avdName, a.Serial),
				}, nil
			}
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("AVD %q not found locally", avdName)
	}

	if strings.TrimSpace(logDir) == "" {
		logDir = filepath.Join(os.TempDir(), "cap-avd-logs")
	}
	if err := os.MkdirAll(logDir, 0755); err != nil {
		return nil, fmt.Errorf("create AVD log directory: %w", err)
	}
	logPath := filepath.Join(logDir, avdName+".log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return nil, fmt.Errorf("open AVD log file: %w", err)
	}

	// Intentionally NOT CommandContext so the emulator continues running after RPC returns.
	cmd := exec.Command(tc.EmulatorPath, args...)
	cmd.Env = sdkCommandEnv(tc)
	cmd.Stdout = logFile
	cmd.Stderr = logFile

	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return nil, fmt.Errorf("start emulator %s: %w", avdName, err)
	}
	pid := cmd.Process.Pid

	// Reap in background and check whether the emulator crashes immediately.
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	timer := time.NewTimer(1200 * time.Millisecond)
	defer timer.Stop()

	select {
	case exitErr := <-waitCh:
		_ = logFile.Close()
		excerpt := readLogTail(logPath, 1500)
		return &AVDActionResult{
			Success: false,
			AVDName: avdName,
			PID:     pid,
			LogPath: logPath,
			Output:  excerpt,
			Message: fmt.Sprintf("emulator exited immediately (%v)", exitErr),
		}, fmt.Errorf("emulator %q exited immediately: %v\n%s", avdName, exitErr, excerpt)
	case <-timer.C:
		// Child holds its own inherited FD; close parent handle cleanly.
		_ = logFile.Close()
		return &AVDActionResult{
			Success: true,
			AVDName: avdName,
			PID:     pid,
			LogPath: logPath,
			Message: fmt.Sprintf("AVD %s launched (PID %d)", avdName, pid),
		}, nil
	case <-ctx.Done():
		_ = logFile.Close()
		return &AVDActionResult{
			Success: true,
			AVDName: avdName,
			PID:     pid,
			LogPath: logPath,
			Message: fmt.Sprintf("AVD %s launched (PID %d)", avdName, pid),
		}, nil
	}
}

// StopAVD gracefully shuts down a running emulator via `adb -s <serial> emu kill`.
func StopAVD(serial string) error {
	if err := ValidateEmulatorSerial(serial); err != nil {
		return err
	}
	out, err := AdbCmd(strings.TrimSpace(serial), "emu", "kill")
	if err != nil {
		return fmt.Errorf("stop emulator %s: %w (%s)", serial, err, out)
	}
	return nil
}

// DeleteAVD removes an existing stopped AVD via `avdmanager delete avd -n <name>`.
func DeleteAVD(ctx context.Context, tc AVDToolchain, name string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ValidateAVDName(name); err != nil {
		return err
	}
	name = strings.TrimSpace(name)

	if strings.TrimSpace(tc.AVDManagerPath) == "" {
		return errors.New("avdmanager not found: install Android SDK Command-line Tools")
	}

	avds, _ := ListAVDs(tc)
	for _, a := range avds {
		if a.Name == name && a.Running {
			return fmt.Errorf("cannot delete AVD %q while it is running (%s); stop it first", name, a.Serial)
		}
	}

	delCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(delCtx, tc.AVDManagerPath, "delete", "avd", "-n", name)
	cmd.Env = sdkCommandEnv(tc)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("delete AVD %q failed: %w (%s)", name, err, truncateOutput(string(out), 400))
	}
	return nil
}

// BootstrapAVDForCAP performs 1-click post-boot CAP RE initialization on a
// running emulator:
//  1. Wait for sys.boot_completed=1 (bounded timeout)
//  2. Enable adb root & confirm uid=0
//  3. Install CAP CA certificate into the active system / APEX trust store
//  4. Configure adb reverse tcp:<proxyPort> + global http_proxy 127.0.0.1:<proxyPort>
func BootstrapAVDForCAP(ctx context.Context, serial, certPath string, proxyPort int) (*AVDBootstrapResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ValidateEmulatorSerial(serial); err != nil {
		return nil, err
	}
	serial = strings.TrimSpace(serial)

	if proxyPort == 0 {
		proxyPort = 8080
	}
	if proxyPort < 1 || proxyPort > 65535 {
		return nil, fmt.Errorf("invalid proxy port %d: must be 1-65535", proxyPort)
	}

	res := &AVDBootstrapResult{
		Serial: serial,
		Steps:  make([]BootstrapStep, 0, 4),
	}

	// Step 1: Wait for boot completion (bounded to 60s or ctx deadline).
	bootCtx, cancelBoot := context.WithTimeout(ctx, 60*time.Second)
	defer cancelBoot()
	booted := waitForBootCompleted(bootCtx, serial)
	if booted {
		res.BootOK = true
		res.Steps = append(res.Steps, BootstrapStep{
			ID:      "wait_boot",
			Name:    "Boot Completed",
			OK:      true,
			Message: "sys.boot_completed=1",
		})
	} else {
		res.Steps = append(res.Steps, BootstrapStep{
			ID:      "wait_boot",
			Name:    "Boot Completed",
			OK:      false,
			Message: "timed out waiting for sys.boot_completed=1",
		})
		return res, fmt.Errorf("emulator %s did not finish booting in time", serial)
	}

	// Step 2: adb root
	rootOK, adbdIsRoot, rootMsg := enableEmulatorRoot(ctx, serial)
	res.RootOK = rootOK
	res.Steps = append(res.Steps, BootstrapStep{
		ID:      "adb_root",
		Name:    "ADB Root",
		OK:      rootOK,
		Message: rootMsg,
	})

	// Step 3: System CA certificate installation (reusing cert.go logic)
	certOK, certMsg := installEmulatorCACert(serial, certPath, adbdIsRoot)
	res.CertOK = certOK
	res.Steps = append(res.Steps, BootstrapStep{
		ID:      "system_ca",
		Name:    "System CA Certificate",
		OK:      certOK,
		Message: certMsg,
	})

	// Step 4: ADB reverse + loopback proxy configuration
	proxyOK, proxyMsg := configureEmulatorProxy(serial, proxyPort)
	res.ProxyOK = proxyOK
	res.Steps = append(res.Steps, BootstrapStep{
		ID:      "proxy_config",
		Name:    "Proxy Reverse & Config",
		OK:      proxyOK,
		Message: proxyMsg,
	})

	res.Success = res.BootOK && res.RootOK && res.CertOK && res.ProxyOK
	return res, nil
}

var avdPollInterval = 1500 * time.Millisecond

func waitForBootCompleted(ctx context.Context, serial string) bool {
	for {
		out, err := AdbShell(serial, "getprop sys.boot_completed")
		if err == nil && strings.TrimSpace(out) == "1" {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(avdPollInterval):
		}
	}
}

func enableEmulatorRoot(ctx context.Context, serial string) (rootOK bool, adbdIsRoot bool, msg string) {
	out, err := AdbCmd(serial, "root")
	lower := strings.ToLower(out)
	if strings.Contains(lower, "cannot run as root in production") {
		return false, false, "production Play Store build cannot run adb root — use a google_apis RE preset"
	}
	if err != nil && !strings.Contains(lower, "already running as root") {
		if IsRooted(serial) {
			return true, false, "su root available (adb root returned: " + truncateOutput(out, 120) + ")"
		}
		return false, false, fmt.Sprintf("adb root failed: %v (%s)", err, truncateOutput(out, 160))
	}

	// Wait briefly for adbd to restart as uid=0.
	_, _ = AdbCmd(serial, "wait-for-device")
	deadline := time.Now().Add(8 * time.Second)
	for {
		idOut, idErr := AdbShell(serial, "id")
		if idErr == nil && strings.Contains(idOut, "uid=0") {
			return true, true, "adbd running as root (uid=0)"
		}
		if IsRooted(serial) {
			return true, false, "root shell verified via su (uid=0)"
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
			return false, false, "cancelled waiting for adb root"
		case <-time.After(300 * time.Millisecond):
		}
	}
	return false, false, "adb root did not yield uid=0 shell"
}

func installEmulatorCACert(serial, certPath string, adbdIsRoot bool) (bool, string) {
	if strings.TrimSpace(certPath) == "" {
		return false, "local CA certificate path is empty"
	}
	hashName := CertHashFilename(certPath)
	if hashName == "" {
		return false, fmt.Sprintf("could not compute trust-store hash for %s", certPath)
	}

	existing := CheckCertStatus(serial, certPath)
	if existing.Installed && existing.Store == "system" {
		return true, fmt.Sprintf("already installed in system store (%s, %s)", existing.Method, hashName)
	}

	// When adbd itself is uid=0 (standard google_apis emulator after `adb root`),
	// run cert.go's BuildBindMountScript directly via adb shell so AOSP `su` flag
	// differences never block APEX/system trust injection.
	if adbdIsRoot {
		remotePath := "/data/local/tmp/" + hashName
		if _, err := AdbCmd(serial, "push", certPath, remotePath); err == nil {
			script := BuildBindMountScript(hashName, remotePath)
			out, err := AdbShell(serial, script)
			if err == nil && strings.Contains(out, "OK") {
				verified := CheckCertStatus(serial, certPath)
				if verified.Installed && verified.Store == "system" {
					return true, fmt.Sprintf("installed in system trust store via %s (%s)", verified.Method, hashName)
				}
			}
		}
	}

	// Fallback to standard InstallCACert (handles Magisk, su, legacy remount, user store).
	certRes, err := InstallCACert(serial, certPath)
	if err != nil {
		return false, fmt.Sprintf("CA install failed: %v", err)
	}
	if certRes.Success && certRes.Store == "system" {
		return true, fmt.Sprintf("%s (%s)", certRes.Message, certRes.Hash)
	}
	if certRes.Message != "" {
		return false, fmt.Sprintf("%s (%s/%s)", certRes.Message, certRes.Store, certRes.Method)
	}
	return false, fmt.Sprintf("CA installed to %s store (%s) — system trust requires root", certRes.Store, certRes.Method)
}

func configureEmulatorProxy(serial string, proxyPort int) (bool, string) {
	portStr := strconv.Itoa(proxyPort)
	if err := SetupADBReverse(serial, portStr); err != nil {
		return false, fmt.Sprintf("adb reverse tcp:%s failed: %v", portStr, err)
	}
	_, _ = AdbShell(serial, "settings delete global global_http_proxy_host 2>/dev/null; settings delete global global_http_proxy_port 2>/dev/null; settings delete global global_http_proxy_exclusion_list 2>/dev/null; true")
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", proxyPort)
	if out, err := AdbShell(serial, "settings put global http_proxy "+proxyAddr); err != nil {
		return false, fmt.Sprintf("settings put global http_proxy failed: %v (%s)", err, out)
	}
	return true, fmt.Sprintf("adb reverse tcp:%s + global http_proxy=%s", portStr, proxyAddr)
}

func sdkCommandEnv(tc AVDToolchain) []string {
	env := os.Environ()
	if tc.SDKRoot != "" {
		env = append(env, "ANDROID_HOME="+tc.SDKRoot, "ANDROID_SDK_ROOT="+tc.SDKRoot)
	}
	return env
}

func truncateOutput(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxBytes || maxBytes <= 0 {
		return s
	}
	return s[:maxBytes] + "..."
}

func readLogTail(path string, maxBytes int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return ""
	}
	start := int64(0)
	if info.Size() > maxBytes {
		start = info.Size() - maxBytes
	}
	if start > 0 {
		_, _ = f.Seek(start, io.SeekStart)
	}
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, io.LimitReader(f, maxBytes))
	return strings.TrimSpace(buf.String())
}
