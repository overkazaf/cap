package ioskit

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

const toolProbeTimeout = 3 * time.Second

var (
	versionTokenRe = regexp.MustCompile(`(?i)(?:version\s+|v)?(\d+\.\d+(?:\.\d+)?(?:[-._][A-Za-z0-9]+)?)`)
)

// commandRunner abstracts PATH lookup and bounded command execution so
// toolchain probing and device discovery can be tested hermetically.
type commandRunner interface {
	lookPath(name string) (string, error)
	run(ctx context.Context, name string, args ...string) (stdout, stderr string, err error)
}

type osCommandRunner struct{}

func (osCommandRunner) lookPath(name string) (string, error) {
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	// GUI-launched macOS/Linux processes often inherit a minimal PATH.
	if runtime.GOOS != "windows" && !strings.Contains(name, string(os.PathSeparator)) {
		dirs := []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			dirs = append(dirs, filepath.Join(home, ".local", "bin"))
		}
		for _, dir := range dirs {
			cand := filepath.Join(dir, name)
			if isExecutableFile(cand) {
				return cand, nil
			}
		}
	}
	return "", exec.ErrNotFound
}

func (osCommandRunner) run(ctx context.Context, name string, args ...string) (string, string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

func isExecutableFile(path string) bool {
	st, err := os.Stat(path)
	if err != nil || st.IsDir() {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	return (st.Mode() & 0o111) != 0
}

type iosToolSpec struct {
	name        string
	category    string
	darwinOnly  bool
	installHint string
	probe       func(ctx context.Context, r commandRunner, hostOS string, overrides map[string]string) IOSToolProbe
}

// ProbeIOSToolchain probes host availability of Xcode iOS tools (xcrun,
// simctl, devicectl), libimobiledevice utilities, pymobiledevice3, Mach-O
// inspection tools, Frida, and radare2 with a strict 3-second timeout per tool.
// Optional overrides map tool names (e.g. "xcrun", "idevice_id", "frida") to
// explicit executable paths.
func ProbeIOSToolchain(ctx context.Context, overrides map[string]string) IOSToolchainStatus {
	return probeIOSToolchainWith(ctx, overrides, runtime.GOOS, runtime.GOARCH, osCommandRunner{})
}

func probeIOSToolchainWith(
	ctx context.Context,
	overrides map[string]string,
	hostOS string,
	hostArch string,
	runner commandRunner,
) IOSToolchainStatus {
	if ctx == nil {
		ctx = context.Background()
	}

	specs := []iosToolSpec{
		{
			name:        "xcrun",
			category:    "xcode",
			darwinOnly:  true,
			installHint: "xcode-select --install",
			probe: func(ctx context.Context, r commandRunner, osName string, ov map[string]string) IOSToolProbe {
				return probeStandardBinary(ctx, r, "xcrun", "xcode", "xcode-select --install", true, osName, ov, [][]string{{"--version"}})
			},
		},
		{
			name:        "simctl",
			category:    "simulator",
			darwinOnly:  true,
			installHint: "xcode-select --install",
			probe:       probeSimctl,
		},
		{
			name:        "devicectl",
			category:    "usb",
			darwinOnly:  true,
			installHint: "xcode-select --install",
			probe:       probeDevicectl,
		},
		{
			name:        "idevice_id",
			category:    "usb",
			installHint: "brew install libimobiledevice",
			probe: func(ctx context.Context, r commandRunner, osName string, ov map[string]string) IOSToolProbe {
				return probeStandardBinary(ctx, r, "idevice_id", "usb", "brew install libimobiledevice", false, osName, ov, [][]string{{"--version"}, {"-v"}})
			},
		},
		{
			name:        "ideviceinfo",
			category:    "usb",
			installHint: "brew install libimobiledevice",
			probe: func(ctx context.Context, r commandRunner, osName string, ov map[string]string) IOSToolProbe {
				return probeStandardBinary(ctx, r, "ideviceinfo", "usb", "brew install libimobiledevice", false, osName, ov, [][]string{{"--version"}, {"-v"}})
			},
		},
		{
			name:        "ideviceinstaller",
			category:    "usb",
			installHint: "brew install ideviceinstaller",
			probe: func(ctx context.Context, r commandRunner, osName string, ov map[string]string) IOSToolProbe {
				return probeStandardBinary(ctx, r, "ideviceinstaller", "usb", "brew install ideviceinstaller", false, osName, ov, [][]string{{"--version"}, {"-v"}})
			},
		},
		{
			name:        "idevicesyslog",
			category:    "usb",
			installHint: "brew install libimobiledevice",
			probe: func(ctx context.Context, r commandRunner, osName string, ov map[string]string) IOSToolProbe {
				return probeStandardBinary(ctx, r, "idevicesyslog", "usb", "brew install libimobiledevice", false, osName, ov, [][]string{{"--version"}, {"-v"}})
			},
		},
		{
			name:        "pymobiledevice3",
			category:    "usb",
			installHint: "pip install pymobiledevice3",
			probe: func(ctx context.Context, r commandRunner, osName string, ov map[string]string) IOSToolProbe {
				return probeStandardBinary(ctx, r, "pymobiledevice3", "usb", "pip install pymobiledevice3", false, osName, ov, [][]string{{"version"}, {"--version"}})
			},
		},
		{
			name:        "otool",
			category:    "macho",
			installHint: "xcode-select --install",
			probe: func(ctx context.Context, r commandRunner, osName string, ov map[string]string) IOSToolProbe {
				return probeStandardBinary(ctx, r, "otool", "macho", "xcode-select --install", false, osName, ov, [][]string{{"--version"}})
			},
		},
		{
			name:        "nm",
			category:    "macho",
			installHint: "xcode-select --install",
			probe: func(ctx context.Context, r commandRunner, osName string, ov map[string]string) IOSToolProbe {
				return probeStandardBinary(ctx, r, "nm", "macho", "xcode-select --install", false, osName, ov, [][]string{{"-V"}, {"--version"}})
			},
		},
		{
			name:        "codesign",
			category:    "macho",
			darwinOnly:  true,
			installHint: "xcode-select --install",
			probe: func(ctx context.Context, r commandRunner, osName string, ov map[string]string) IOSToolProbe {
				return probeUsageBinary(ctx, r, "codesign", "macho", "xcode-select --install", true, osName, ov, []string{"-h"}, "codesign")
			},
		},
		{
			name:        "lipo",
			category:    "macho",
			installHint: "xcode-select --install",
			probe: func(ctx context.Context, r commandRunner, osName string, ov map[string]string) IOSToolProbe {
				return probeUsageBinary(ctx, r, "lipo", "macho", "xcode-select --install", false, osName, ov, nil, "lipo")
			},
		},
		{
			name:        "dsdump",
			category:    "macho",
			installHint: "brew install dsdump",
			probe: func(ctx context.Context, r commandRunner, osName string, ov map[string]string) IOSToolProbe {
				return probeUsageOrVersionBinary(ctx, r, "dsdump", "macho", "brew install dsdump", osName, ov, [][]string{{"--version"}, {"-h"}}, "dsdump")
			},
		},
		{
			name:        "class-dump",
			category:    "macho",
			installHint: "brew install class-dump",
			probe: func(ctx context.Context, r commandRunner, osName string, ov map[string]string) IOSToolProbe {
				return probeUsageOrVersionBinary(ctx, r, "class-dump", "macho", "brew install class-dump", osName, ov, [][]string{{"--version"}, {"-h"}}, "class-dump")
			},
		},
		{
			name:        "frida",
			category:    "dynamic",
			installHint: "pip install frida-tools",
			probe: func(ctx context.Context, r commandRunner, osName string, ov map[string]string) IOSToolProbe {
				return probeStandardBinary(ctx, r, "frida", "dynamic", "pip install frida-tools", false, osName, ov, [][]string{{"--version"}})
			},
		},
		{
			name:        "r2",
			category:    "reverse",
			installHint: "brew install radare2",
			probe: func(ctx context.Context, r commandRunner, osName string, ov map[string]string) IOSToolProbe {
				return probeStandardBinary(ctx, r, "r2", "reverse", "brew install radare2", false, osName, ov, [][]string{{"-v"}, {"-version"}})
			},
		},
	}

	tools := make([]IOSToolProbe, len(specs))
	var wg sync.WaitGroup
	for i, spec := range specs {
		wg.Add(1)
		go func(idx int, sp iosToolSpec) {
			defer wg.Done()
			tctx, cancel := context.WithTimeout(ctx, toolProbeTimeout)
			defer cancel()
			tools[idx] = sp.probe(tctx, runner, hostOS, overrides)
		}(i, spec)
	}
	wg.Wait()

	byName := make(map[string]IOSToolProbe, len(tools))
	readyCount := 0
	for _, tp := range tools {
		byName[tp.Name] = tp
		if tp.Found {
			readyCount++
		}
	}

	usbReady := byName["idevice_id"].Found || byName["devicectl"].Found || byName["pymobiledevice3"].Found
	simReady := hostOS == "darwin" && byName["simctl"].Found
	fridaReady := byName["frida"].Found

	hints := buildIOSInstallHints(hostOS, byName)

	return IOSToolchainStatus{
		HostOS:       hostOS,
		HostArch:     hostArch,
		Tools:        tools,
		USBReady:     usbReady,
		SimReady:     simReady,
		MachOReady:   true, // Built-in pure-Go Mach-O analyzer is always available.
		FridaReady:   fridaReady,
		ReadyCount:   readyCount,
		TotalCount:   len(tools),
		InstallHints: hints,
		CheckedAt:    nowRFC3339(),
	}
}

func resolveToolBinary(r commandRunner, name string, overrides map[string]string) (binPath string, overridden bool, err error) {
	if overrides != nil {
		if ov := strings.TrimSpace(overrides[name]); ov != "" {
			return ov, true, nil
		}
	}
	p, err := r.lookPath(name)
	if err != nil {
		return "", false, err
	}
	return p, false, nil
}

func probeStandardBinary(
	ctx context.Context,
	r commandRunner,
	name, category, installHint string,
	darwinOnly bool,
	hostOS string,
	overrides map[string]string,
	argSets [][]string,
) IOSToolProbe {
	probe := IOSToolProbe{
		Name:        name,
		Category:    category,
		InstallHint: installHint,
	}

	overridePath := ""
	if overrides != nil {
		overridePath = strings.TrimSpace(overrides[name])
	}
	if darwinOnly && hostOS != "darwin" && overridePath == "" {
		probe.Issue = fmt.Sprintf("%s requires macOS (darwin)", name)
		return probe
	}

	binPath, _, err := resolveToolBinary(r, name, overrides)
	if err != nil {
		probe.Issue = fmt.Sprintf("%s not found in PATH", name)
		return probe
	}
	probe.Path = binPath

	var lastErr error
	for _, args := range argSets {
		stdout, stderr, runErr := r.run(ctx, binPath, args...)
		if runErr == nil {
			combined := strings.TrimSpace(stdout)
			if combined == "" {
				combined = strings.TrimSpace(stderr)
			}
			if isXcodeBrokenStub(combined) || isXcodeBrokenStub(stderr) {
				probe.Issue = "Xcode command line tools not configured"
				return probe
			}
			probe.Found = true
			probe.Version = extractToolVersion(stdout, stderr)
			return probe
		}
		lastErr = runErr
	}

	if lastErr != nil {
		probe.Issue = fmt.Sprintf("%s probe failed: %v", name, lastErr)
	}
	return probe
}

func probeUsageBinary(
	ctx context.Context,
	r commandRunner,
	name, category, installHint string,
	darwinOnly bool,
	hostOS string,
	overrides map[string]string,
	args []string,
	expectToken string,
) IOSToolProbe {
	probe := IOSToolProbe{
		Name:        name,
		Category:    category,
		InstallHint: installHint,
	}

	overridePath := ""
	if overrides != nil {
		overridePath = strings.TrimSpace(overrides[name])
	}
	if darwinOnly && hostOS != "darwin" && overridePath == "" {
		probe.Issue = fmt.Sprintf("%s requires macOS (darwin)", name)
		return probe
	}

	binPath, _, err := resolveToolBinary(r, name, overrides)
	if err != nil {
		probe.Issue = fmt.Sprintf("%s not found in PATH", name)
		return probe
	}
	probe.Path = binPath

	stdout, stderr, runErr := r.run(ctx, binPath, args...)
	combined := stdout + "\n" + stderr
	if isXcodeBrokenStub(combined) {
		probe.Issue = "Xcode command line tools not configured"
		return probe
	}
	if runErr == nil || strings.Contains(strings.ToLower(combined), strings.ToLower(expectToken)) {
		probe.Found = true
		probe.Version = extractToolVersion(stdout, stderr)
		if probe.Version == "" {
			probe.Version = "system"
		}
		return probe
	}

	probe.Issue = fmt.Sprintf("%s probe failed: %v", name, runErr)
	return probe
}

func probeUsageOrVersionBinary(
	ctx context.Context,
	r commandRunner,
	name, category, installHint string,
	hostOS string,
	overrides map[string]string,
	argSets [][]string,
	expectToken string,
) IOSToolProbe {
	probe := IOSToolProbe{
		Name:        name,
		Category:    category,
		InstallHint: installHint,
	}

	binPath, _, err := resolveToolBinary(r, name, overrides)
	if err != nil {
		probe.Issue = fmt.Sprintf("%s not found in PATH", name)
		return probe
	}
	probe.Path = binPath

	var lastErr error
	for _, args := range argSets {
		stdout, stderr, runErr := r.run(ctx, binPath, args...)
		combined := stdout + "\n" + stderr
		if isXcodeBrokenStub(combined) {
			probe.Issue = "Xcode command line tools not configured"
			return probe
		}
		if runErr == nil || (expectToken != "" && strings.Contains(strings.ToLower(combined), strings.ToLower(expectToken))) {
			probe.Found = true
			probe.Version = extractToolVersion(stdout, stderr)
			return probe
		}
		lastErr = runErr
	}

	if lastErr != nil {
		probe.Issue = fmt.Sprintf("%s probe failed: %v", name, lastErr)
	}
	return probe
}

func probeSimctl(ctx context.Context, r commandRunner, hostOS string, overrides map[string]string) IOSToolProbe {
	probe := IOSToolProbe{
		Name:        "simctl",
		Category:    "simulator",
		InstallHint: "xcode-select --install",
	}

	if overrides != nil {
		if ov := strings.TrimSpace(overrides["simctl"]); ov != "" {
			probe.Path = ov
			stdout, stderr, err := r.run(ctx, ov, "help")
			if err == nil && !isXcodeBrokenStub(stdout+stderr) {
				probe.Found = true
				probe.Version = extractToolVersion(stdout, stderr)
				if probe.Version == "" {
					probe.Version = "simctl"
				}
				return probe
			}
			probe.Issue = fmt.Sprintf("simctl override failed: %v", err)
			return probe
		}
	}

	if hostOS != "darwin" {
		probe.Issue = "simctl requires macOS with Xcode installed"
		return probe
	}

	xcrunPath, _, err := resolveToolBinary(r, "xcrun", overrides)
	if err != nil {
		probe.Issue = "xcrun not found; install Xcode command line tools"
		return probe
	}

	stdout, stderr, err := r.run(ctx, xcrunPath, "--find", "simctl")
	if err != nil || isXcodeBrokenStub(stdout+stderr) {
		probe.Issue = "simctl not available via xcrun (requires full Xcode)"
		return probe
	}
	simctlPath := firstNonEmptyLine(stdout)
	if simctlPath == "" {
		simctlPath = xcrunPath + " simctl"
	}
	probe.Path = simctlPath
	probe.Found = true

	// Attach xcrun version as a concise informational label when available.
	if vOut, _, verr := r.run(ctx, xcrunPath, "--version"); verr == nil {
		probe.Version = extractToolVersion(vOut, "")
	}
	return probe
}

func probeDevicectl(ctx context.Context, r commandRunner, hostOS string, overrides map[string]string) IOSToolProbe {
	probe := IOSToolProbe{
		Name:        "devicectl",
		Category:    "usb",
		InstallHint: "xcode-select --install",
	}

	if overrides != nil {
		if ov := strings.TrimSpace(overrides["devicectl"]); ov != "" {
			probe.Path = ov
			stdout, stderr, err := r.run(ctx, ov, "--version")
			if err == nil && !isXcodeBrokenStub(stdout+stderr) {
				probe.Found = true
				probe.Version = extractToolVersion(stdout, stderr)
				return probe
			}
			probe.Issue = fmt.Sprintf("devicectl override failed: %v", err)
			return probe
		}
	}

	if hostOS != "darwin" {
		probe.Issue = "devicectl requires macOS with Xcode 15+"
		return probe
	}

	xcrunPath, _, err := resolveToolBinary(r, "xcrun", overrides)
	if err != nil {
		probe.Issue = "xcrun not found; install Xcode 15+"
		return probe
	}

	findOut, findErr, err := r.run(ctx, xcrunPath, "--find", "devicectl")
	if err != nil || isXcodeBrokenStub(findOut+findErr) {
		probe.Issue = "devicectl not available via xcrun (requires Xcode 15+)"
		return probe
	}
	probe.Path = firstNonEmptyLine(findOut)
	if probe.Path == "" {
		probe.Path = xcrunPath + " devicectl"
	}
	probe.Found = true

	// Prefer clean stdout line because CoreDevice XPC warnings may appear on stderr.
	if verOut, _, verr := r.run(ctx, xcrunPath, "devicectl", "--version"); verr == nil {
		probe.Version = extractToolVersion(verOut, "")
	}
	return probe
}

func isXcodeBrokenStub(output string) bool {
	low := strings.ToLower(output)
	return strings.Contains(low, "invalid active developer path") ||
		strings.Contains(low, "unable to find utility") ||
		strings.Contains(low, "no developer tools were found")
}

func extractToolVersion(stdout, stderr string) string {
	// Prefer stdout over stderr to avoid stderr XPC/log warnings.
	for _, src := range []string{stdout, stderr} {
		lines := strings.Split(src, "\n")
		for _, raw := range lines {
			line := strings.TrimSpace(raw)
			if line == "" {
				continue
			}
			low := strings.ToLower(line)
			if strings.HasPrefix(low, "failed to ") || strings.HasPrefix(low, "warning:") || strings.HasPrefix(low, "usage:") {
				continue
			}
			if m := versionTokenRe.FindStringSubmatch(line); len(m) >= 2 {
				return m[1]
			}
		}
	}
	// Fallback to first clean short line of stdout (e.g. "xcrun version 72.").
	if line := firstNonEmptyLine(stdout); line != "" {
		if len(line) > 64 {
			line = line[:64]
		}
		return strings.TrimRight(line, ".")
	}
	return ""
}

func firstNonEmptyLine(s string) string {
	for _, raw := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(raw); t != "" {
			return t
		}
	}
	return ""
}

func buildIOSInstallHints(hostOS string, byName map[string]IOSToolProbe) []string {
	hints := make([]string, 0, 5)
	seen := make(map[string]bool)
	addHint := func(h string) {
		if h != "" && !seen[h] {
			seen[h] = true
			hints = append(hints, h)
		}
	}

	if hostOS == "darwin" {
		if !byName["xcrun"].Found || !byName["simctl"].Found || !byName["otool"].Found {
			addHint("xcode-select --install")
		}
	}
	if !byName["idevice_id"].Found || !byName["ideviceinfo"].Found || !byName["idevicesyslog"].Found {
		addHint("brew install libimobiledevice")
	}
	if !byName["ideviceinstaller"].Found {
		addHint("brew install ideviceinstaller")
	}
	if !byName["pymobiledevice3"].Found {
		addHint("pip install pymobiledevice3")
	}
	if !byName["frida"].Found {
		addHint("pip install frida-tools")
	}
	return hints
}
