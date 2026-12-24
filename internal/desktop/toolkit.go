package desktop

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/x509"
	"encoding/csv"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	desktopToolProbeTimeout = 3 * time.Second
	desktopProcListTimeout  = 5 * time.Second
	maxDesktopProcesses     = 250
	maxMacProbeServices     = 8
)

var (
	proxyHostAllowRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$`)

	// Test hooks for hermetic cross-platform unit testing.
	desktopHostOS       = runtime.GOOS
	desktopCmdRunner    = defaultDesktopCmdRunner
	desktopLookPath     = exec.LookPath
	desktopFallbackDirs = []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/usr/sbin"}
)

func defaultDesktopCmdRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, name, args...)
	return cmd.CombinedOutput()
}

type desktopToolSpec struct {
	name        string
	category    string
	candidates  []string
	versionArgs []string
	installHint string
}

func toolSpecsForOS(goos string) []desktopToolSpec {
	switch goos {
	case "darwin":
		return []desktopToolSpec{
			{name: "otool", category: "binary", candidates: []string{"otool"}, versionArgs: []string{"--version"}, installHint: "xcode-select --install"},
			{name: "nm", category: "binary", candidates: []string{"nm"}, versionArgs: []string{"--version"}, installHint: "xcode-select --install"},
			{name: "lipo", category: "binary", candidates: []string{"lipo"}, installHint: "xcode-select --install"},
			{name: "codesign", category: "system", candidates: []string{"codesign"}, installHint: "Included with macOS Command Line Tools (xcode-select --install)"},
			{name: "lldb", category: "debugger", candidates: []string{"lldb"}, versionArgs: []string{"--version"}, installHint: "xcode-select --install"},
			{name: "strings", category: "binary", candidates: []string{"strings"}, installHint: "xcode-select --install"},
			{name: "networksetup", category: "system", candidates: []string{"networksetup"}, installHint: "Built-in macOS utility (/usr/sbin/networksetup)"},
			{name: "security", category: "system", candidates: []string{"security"}, installHint: "Built-in macOS Keychain utility (/usr/bin/security)"},
			{name: "r2", category: "binary", candidates: []string{"r2", "radare2"}, versionArgs: []string{"-v"}, installHint: "brew install radare2"},
			{name: "ghidra", category: "binary", candidates: []string{"ghidraRun", "analyzeHeadless", "ghidra"}, installHint: "brew install --cask ghidra"},
			{name: "frida", category: "debugger", candidates: []string{"frida"}, versionArgs: []string{"--version"}, installHint: "pip3 install frida-tools"},
			{name: "python3", category: "runtime", candidates: []string{"python3"}, versionArgs: []string{"--version"}, installHint: "brew install python@3.12"},
			{name: "node", category: "runtime", candidates: []string{"node"}, versionArgs: []string{"--version"}, installHint: "brew install node"},
		}
	case "windows":
		return []desktopToolSpec{
			{name: "dumpbin", category: "binary", candidates: []string{"dumpbin.exe", "dumpbin"}, installHint: "Install Visual Studio Build Tools (MSVC C++ toolset)"},
			{name: "signtool", category: "system", candidates: []string{"signtool.exe", "signtool"}, installHint: "Install Windows SDK (winget install Microsoft.WindowsSDK)"},
			{name: "certutil", category: "system", candidates: []string{"certutil.exe", "certutil"}, installHint: "Built-in Windows certificate utility (System32)"},
			{name: "pwsh", category: "system", candidates: []string{"pwsh.exe", "pwsh", "powershell.exe"}, versionArgs: []string{"--version"}, installHint: "winget install Microsoft.PowerShell"},
			{name: "cdb", category: "debugger", candidates: []string{"cdb.exe", "cdb"}, installHint: "Install Debugging Tools for Windows (WinDbg / Windows SDK)"},
			{name: "ilspycmd", category: "binary", candidates: []string{"ilspycmd.exe", "ilspycmd"}, versionArgs: []string{"--version"}, installHint: "dotnet tool install -g ilspycmd"},
			{name: "r2", category: "binary", candidates: []string{"r2.exe", "r2", "radare2.exe"}, versionArgs: []string{"-v"}, installHint: "winget install Radare.Radare2 or https://github.com/radareorg/radare2/releases"},
			{name: "ghidra", category: "binary", candidates: []string{"ghidraRun.bat", "analyzeHeadless.bat", "ghidra"}, installHint: "choco install ghidra or https://ghidra-sre.org"},
			{name: "frida", category: "debugger", candidates: []string{"frida.exe", "frida"}, versionArgs: []string{"--version"}, installHint: "pip install frida-tools"},
			{name: "python3", category: "runtime", candidates: []string{"python3.exe", "python.exe", "python3"}, versionArgs: []string{"--version"}, installHint: "winget install Python.Python.3.12"},
			{name: "node", category: "runtime", candidates: []string{"node.exe", "node"}, versionArgs: []string{"--version"}, installHint: "winget install OpenJS.NodeJS.LTS"},
		}
	default:
		return []desktopToolSpec{
			{name: "readelf", category: "binary", candidates: []string{"readelf"}, versionArgs: []string{"--version"}, installHint: "sudo apt install binutils"},
			{name: "objdump", category: "binary", candidates: []string{"objdump"}, versionArgs: []string{"--version"}, installHint: "sudo apt install binutils"},
			{name: "nm", category: "binary", candidates: []string{"nm"}, versionArgs: []string{"--version"}, installHint: "sudo apt install binutils"},
			{name: "gdb", category: "debugger", candidates: []string{"gdb"}, versionArgs: []string{"--version"}, installHint: "sudo apt install gdb"},
			{name: "strings", category: "binary", candidates: []string{"strings"}, versionArgs: []string{"--version"}, installHint: "sudo apt install binutils"},
			{name: "r2", category: "binary", candidates: []string{"r2", "radare2"}, versionArgs: []string{"-v"}, installHint: "https://github.com/radareorg/radare2"},
			{name: "frida", category: "debugger", candidates: []string{"frida"}, versionArgs: []string{"--version"}, installHint: "pip3 install frida-tools"},
			{name: "python3", category: "runtime", candidates: []string{"python3"}, versionArgs: []string{"--version"}, installHint: "sudo apt install python3"},
			{name: "node", category: "runtime", candidates: []string{"node"}, versionArgs: []string{"--version"}, installHint: "https://nodejs.org or nvm install --lts"},
		}
	}
}

// ProbeDesktopToolchain probes host-relevant reverse engineering, binary
// inspection, debugger, and runtime tools in parallel with a 3-second timeout
// per tool. Custom executable paths in overrides take precedence over PATH.
func ProbeDesktopToolchain(ctx context.Context, overrides map[string]string) DesktopToolchainStatus {
	return probeDesktopToolchainForOS(ctx, desktopHostOS, runtime.GOARCH, overrides)
}

func probeDesktopToolchainForOS(ctx context.Context, goos, goarch string, overrides map[string]string) DesktopToolchainStatus {
	if ctx == nil {
		ctx = context.Background()
	}
	specs := toolSpecsForOS(goos)
	results := make([]DesktopToolInfo, len(specs))

	var wg sync.WaitGroup
	for i, spec := range specs {
		i, spec := i, spec
		wg.Add(1)
		go func() {
			defer wg.Done()
			var ov string
			if overrides != nil {
				ov = strings.TrimSpace(overrides[spec.name])
			}
			results[i] = probeSingleDesktopTool(ctx, goos, spec, ov)
		}()
	}
	wg.Wait()

	ready := 0
	for _, r := range results {
		if r.Found {
			ready++
		}
	}

	return DesktopToolchainStatus{
		HostOS:     goos,
		HostArch:   goarch,
		Tools:      results,
		ReadyCount: ready,
		TotalCount: len(results),
		CheckedAt:  time.Now().UTC().Format(time.RFC3339),
	}
}

func probeSingleDesktopTool(ctx context.Context, goos string, spec desktopToolSpec, override string) DesktopToolInfo {
	info := DesktopToolInfo{
		Name:        spec.name,
		Category:    spec.category,
		InstallHint: spec.installHint,
	}

	binPath := resolveToolBinary(goos, spec, override)
	if binPath == "" {
		return info
	}
	info.Path = binPath

	if len(spec.versionArgs) == 0 {
		info.Found = true
		return info
	}

	tCtx, cancel := context.WithTimeout(ctx, desktopToolProbeTimeout)
	defer cancel()

	out, err := desktopCmdRunner(tCtx, binPath, spec.versionArgs...)
	text := strings.TrimSpace(string(out))
	low := strings.ToLower(text)

	// Detect macOS unconfigured Xcode developer stub error.
	if strings.Contains(low, "invalid active developer path") ||
		strings.Contains(low, "requires the command line developer tools") {
		info.Found = false
		return info
	}

	if err == nil {
		info.Found = true
		info.Version = firstMeaningfulLine(text)
		return info
	}

	// Some tools print version or usage on non-zero exit when given --version;
	// if binary exists on disk and didn't time out, treat presence as found unless override failed execution.
	if !errors.Is(tCtx.Err(), context.DeadlineExceeded) && !errors.Is(tCtx.Err(), context.Canceled) {
		if first := firstMeaningfulLine(text); first != "" && !strings.Contains(low, "no such file") && !strings.Contains(low, "permission denied") {
			info.Found = true
			if !strings.Contains(low, "unknown flag") && !strings.Contains(low, "usage:") {
				info.Version = first
			}
		}
	}
	return info
}

func resolveToolBinary(goos string, spec desktopToolSpec, override string) string {
	if override != "" {
		if isRunnableFile(override) {
			return override
		}
		if lp, err := desktopLookPath(override); err == nil {
			return lp
		}
		return ""
	}

	for _, cand := range spec.candidates {
		if lp, err := desktopLookPath(cand); err == nil {
			return lp
		}
	}

	// Common fallback directories on macOS/Unix where GUI apps may not inherit full shell PATH.
	if (goos == "darwin" || goos == "linux") && len(desktopFallbackDirs) > 0 {
		for _, dir := range desktopFallbackDirs {
			for _, cand := range spec.candidates {
				p := filepath.Join(dir, cand)
				if isRunnableFile(p) {
					return p
				}
			}
		}
		if spec.name == "ghidra" && goos == "darwin" {
			if matches, err := filepath.Glob("/Applications/ghidra*/support/analyzeHeadless"); err == nil && len(matches) > 0 {
				sort.Strings(matches)
				if isRunnableFile(matches[len(matches)-1]) {
					return matches[len(matches)-1]
				}
			}
		}
	}
	return ""
}

func isRunnableFile(path string) bool {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	if desktopHostOS == "windows" {
		return true
	}
	return st.Mode().Perm()&0o111 != 0
}

func firstMeaningfulLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			if len(line) > 120 {
				return line[:120]
			}
			return line
		}
	}
	return ""
}

// ListLocalProcesses enumerates running local processes using OS-native tools
// (`ps -axo pid=,user=,comm=` on Unix, `tasklist /FO CSV /NH` on Windows),
// optionally filtered by a case-insensitive substring and capped at 250 rows.
func ListLocalProcesses(ctx context.Context, filter string) ([]DesktopProcessInfo, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	tCtx, cancel := context.WithTimeout(ctx, desktopProcListTimeout)
	defer cancel()

	if desktopHostOS == "windows" {
		out, err := desktopCmdRunner(tCtx, "tasklist", "/FO", "CSV", "/NH")
		if err != nil {
			return nil, fmt.Errorf("desktop: list processes via tasklist: %w", err)
		}
		return parseWindowsTasklistCSV(string(out), filter, maxDesktopProcesses), nil
	}

	out, err := desktopCmdRunner(tCtx, "ps", "-axo", "pid=,user=,comm=")
	if err != nil {
		return nil, fmt.Errorf("desktop: list processes via ps: %w", err)
	}
	return parseUnixPSOutput(string(out), filter, maxDesktopProcesses), nil
}

func parseUnixPSOutput(raw, filter string, limit int) []DesktopProcessInfo {
	if limit <= 0 {
		limit = maxDesktopProcesses
	}
	wantFilter := strings.ToLower(strings.TrimSpace(filter))
	rows := make([]DesktopProcessInfo, 0, 64)

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 0 {
			continue
		}
		user := fields[1]
		// Preserve spaces inside executable paths (common in macOS .app bundles).
		rest := strings.TrimSpace(strings.TrimPrefix(line, fields[0]))
		cmdStr := strings.TrimSpace(strings.TrimPrefix(rest, user))
		name := filepath.Base(cmdStr)
		if name == "." || name == "/" || name == "" {
			name = cmdStr
		}

		proc := DesktopProcessInfo{
			PID:  pid,
			Name: name,
			Path: cmdStr,
			User: user,
			Arch: runtime.GOARCH,
		}
		if !matchesProcessFilter(proc, wantFilter) {
			continue
		}
		rows = append(rows, proc)
	}

	sort.Slice(rows, func(i, j int) bool {
		return rows[i].PID < rows[j].PID
	})
	if len(rows) > limit {
		rows = rows[:limit]
	}
	return rows
}

func parseWindowsTasklistCSV(raw, filter string, limit int) []DesktopProcessInfo {
	if limit <= 0 {
		limit = maxDesktopProcesses
	}
	wantFilter := strings.ToLower(strings.TrimSpace(filter))
	rows := make([]DesktopProcessInfo, 0, 64)

	r := csv.NewReader(bytes.NewBufferString(raw))
	r.FieldsPerRecord = -1
	records, err := r.ReadAll()
	if err != nil {
		return rows
	}

	for _, rec := range records {
		if len(rec) < 2 {
			continue
		}
		imageName := strings.TrimSpace(rec[0])
		pid, err := strconv.Atoi(strings.TrimSpace(rec[1]))
		if err != nil || pid <= 0 || imageName == "" {
			continue
		}
		proc := DesktopProcessInfo{
			PID:  pid,
			Name: imageName,
			Path: imageName,
			Arch: runtime.GOARCH,
		}
		if !matchesProcessFilter(proc, wantFilter) {
			continue
		}
		rows = append(rows, proc)
	}

	sort.Slice(rows, func(i, j int) bool {
		return rows[i].PID < rows[j].PID
	})
	if len(rows) > limit {
		rows = rows[:limit]
	}
	return rows
}

func matchesProcessFilter(p DesktopProcessInfo, lowFilter string) bool {
	if lowFilter == "" {
		return true
	}
	if strings.Contains(strings.ToLower(p.Name), lowFilter) ||
		strings.Contains(strings.ToLower(p.Path), lowFilter) ||
		strings.Contains(strings.ToLower(p.User), lowFilter) ||
		strings.Contains(strconv.Itoa(p.PID), lowFilter) {
		return true
	}
	return false
}

// GetDesktopProxySetup returns host proxy/CA status (probing Keychain &
// networksetup safely on darwin) and clean copyable developer onboarding
// commands for macOS, Windows, or Linux.
func GetDesktopProxySetup(ctx context.Context, platform, proxyAddr, caCertPath string) DesktopProxySetupInfo {
	if ctx == nil {
		ctx = context.Background()
	}
	plat := normalizeDesktopProxyPlatform(platform, desktopHostOS)
	host, port := parseProxyHostPort(proxyAddr)
	normProxy := net.JoinHostPort(host, strconv.Itoa(port))

	certPath := sanitizeSingleLine(caCertPath)
	if certPath == "" {
		if plat == "windows" {
			certPath = `%USERPROFILE%\.cap\ca.crt`
		} else {
			certPath = "~/.cap/ca.crt"
		}
	}

	info := DesktopProxySetupInfo{
		Platform:       plat,
		ProxyAddr:      normProxy,
		CACertPath:     certPath,
		ActiveServices: []MacNetworkServiceProxy{},
		Commands:       []DesktopProxyCommand{},
		Notes:          []string{},
		CheckedAt:      time.Now().UTC().Format(time.RFC3339),
	}

	switch plat {
	case "macos":
		if desktopHostOS == "darwin" {
			info.CATrusted, info.CADetail = probeMacKeychainCATrust(ctx)
			info.ActiveServices = probeMacNetworkServices(ctx)
		} else {
			info.CADetail = "Keychain probe only runs on a macOS host"
		}
		primarySvc := "Wi-Fi"
		if len(info.ActiveServices) > 0 {
			primarySvc = info.ActiveServices[0].Service
			info.SystemProxyService = primarySvc
			for _, svc := range info.ActiveServices {
				if svc.HTTPEnabled || svc.HTTPSEnabled {
					info.SystemProxyEnabled = true
					info.SystemProxyService = svc.Service
					break
				}
			}
		} else {
			info.SystemProxyService = primarySvc
		}
		info.Commands = buildMacOSProxyCommands(primarySvc, host, port, certPath)
		info.Notes = []string{
			"Trusting the CAP Root CA in System.keychain enables HTTPS inspection for URLSession, Safari, and Chromium-based apps.",
			"Electron and Node.js apps ignore the macOS Keychain by default; launch them with NODE_EXTRA_CA_CERTS and --proxy-server.",
			"Always disable the system web proxy once your capture session ends.",
		}

	case "windows":
		if desktopHostOS == "windows" {
			info.CATrusted, info.CADetail = probeWindowsCATrust(ctx, certPath)
			winProxyOn, winProxyServer := probeWindowsSystemProxy(ctx)
			info.SystemProxyEnabled = winProxyOn
			if winProxyOn {
				if winProxyServer != "" {
					info.SystemProxyService = fmt.Sprintf("WinINET (%s)", winProxyServer)
				} else {
					info.SystemProxyService = "WinINET"
				}
			}
		} else {
			info.CADetail = "Windows CA and WinINET probe only runs on a Windows host"
		}
		info.Commands = buildWindowsProxyCommands(host, port, certPath)
		info.Notes = []string{
			"certutil -user -addstore Root installs the CAP Root CA for the current Windows user without requiring UAC elevation.",
			"WinINET system proxy governs Chrome, Edge, and most Windows desktop apps; netsh winhttp only affects Windows services and WinHTTP clients.",
			"Electron and Node.js apps require NODE_EXTRA_CA_CERTS alongside --proxy-server or HTTPS_PROXY.",
		}

	default:
		info.CADetail = "Inspect /etc/ssl/certs or set SSL_CERT_FILE for per-process CA trust"
		info.Commands = buildLinuxProxyCommands(host, port, certPath)
		info.Notes = []string{
			"Set HTTP_PROXY, HTTPS_PROXY, NODE_EXTRA_CA_CERTS, and SSL_CERT_FILE in the target shell before launching the app.",
		}
	}

	return info
}

func normalizeDesktopProxyPlatform(platform, hostOS string) string {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "macos", "darwin", "osx", "mac":
		return "macos"
	case "windows", "win", "win32", "win64":
		return "windows"
	case "linux":
		return "linux"
	case "":
		switch hostOS {
		case "darwin":
			return "macos"
		case "windows":
			return "windows"
		default:
			return "linux"
		}
	default:
		return strings.ToLower(strings.TrimSpace(platform))
	}
}

func parseProxyHostPort(addr string) (string, int) {
	addr = sanitizeSingleLine(addr)
	if addr == "" {
		return "127.0.0.1", 8080
	}
	addr = strings.TrimPrefix(strings.TrimPrefix(addr, "http://"), "https://")
	if idx := strings.IndexByte(addr, '/'); idx >= 0 {
		addr = addr[:idx]
	}
	h, pStr, err := net.SplitHostPort(addr)
	if err != nil {
		if strings.HasPrefix(addr, ":") {
			if p, perr := strconv.Atoi(strings.TrimPrefix(addr, ":")); perr == nil && p >= 1 && p <= 65535 {
				return "127.0.0.1", p
			}
		}
		if proxyHostAllowRe.MatchString(addr) {
			return addr, 8080
		}
		return "127.0.0.1", 8080
	}
	h = strings.TrimSpace(h)
	if h == "" || !proxyHostAllowRe.MatchString(h) {
		h = "127.0.0.1"
	}
	p, err := strconv.Atoi(strings.TrimSpace(pStr))
	if err != nil || p < 1 || p > 65535 {
		p = 8080
	}
	return h, p
}

func sanitizeSingleLine(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\x00", "")
	return s
}

func probeMacKeychainCATrust(ctx context.Context) (bool, string) {
	tCtx, cancel := context.WithTimeout(ctx, desktopToolProbeTimeout)
	defer cancel()

	out, err := desktopCmdRunner(tCtx, "security", "find-certificate", "-c", "CAP")
	text := strings.TrimSpace(string(out))
	if err == nil && text != "" {
		return true, "CAP certificate found in macOS Keychain"
	}
	if text != "" && strings.Contains(strings.ToLower(text), "could not be found") {
		return false, "CAP Root CA not found in macOS Keychain"
	}
	return false, "CAP Root CA not detected in macOS Keychain"
}

const windowsInternetSettingsRegKey = `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`

func certSHA1Thumbprint(certPath string) (string, bool) {
	if certPath == "" || strings.Contains(certPath, "%") {
		return "", false
	}
	raw, err := os.ReadFile(certPath)
	if err != nil || len(raw) == 0 {
		return "", false
	}
	block, _ := pem.Decode(raw)
	der := raw
	if block != nil && len(block.Bytes) > 0 {
		der = block.Bytes
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || len(cert.Raw) == 0 {
		return "", false
	}
	sum := sha1.Sum(cert.Raw)
	return fmt.Sprintf("%x", sum), true
}

func windowsCertVerifyOutputUntrusted(raw string) bool {
	low := strings.ToLower(raw)
	for _, marker := range []string{
		"cert_trust_is_untrusted_root",
		"0x800b0109",
		"crypt_e_not_found",
		"0x80092004",
		"error_file_not_found",
		"0x80070002",
		"cert_trust_is_not_time_valid",
		"0x800b0101",
	} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

func probeWindowsCATrust(ctx context.Context, certPath string) (bool, string) {
	// 1. Exact SHA-1 thumbprint lookup in Current User and Local Machine Root stores
	// (locale-independent and purely local, no CRL/AIA network calls).
	if thumbprint, ok := certSHA1Thumbprint(certPath); ok {
		tCtx1, c1 := context.WithTimeout(ctx, desktopToolProbeTimeout)
		out1, err1 := desktopCmdRunner(tCtx1, "certutil", "-user", "-store", "Root", thumbprint)
		c1()
		if err1 == nil && strings.TrimSpace(string(out1)) != "" {
			return true, "CAP Root CA trusted in Windows Current User Root store"
		}

		tCtx2, c2 := context.WithTimeout(ctx, desktopToolProbeTimeout)
		out2, err2 := desktopCmdRunner(tCtx2, "certutil", "-store", "Root", thumbprint)
		c2()
		if err2 == nil && strings.TrimSpace(string(out2)) != "" {
			return true, "CAP Root CA trusted in Windows Local Machine Root store"
		}
	}

	// 2. Direct CryptoAPI chain verification against the cert file path.
	if certPath != "" && !strings.Contains(certPath, "%") {
		tCtx3, c3 := context.WithTimeout(ctx, desktopToolProbeTimeout)
		out3, err3 := desktopCmdRunner(tCtx3, "certutil", "-user", "-verify", certPath)
		c3()
		if err3 == nil && !windowsCertVerifyOutputUntrusted(string(out3)) {
			return true, "CAP Root CA verified in Windows certificate store"
		}
	}

	// 3. Fallback store lookup by CAP's canonical CommonName.
	for _, store := range []struct {
		args   []string
		detail string
	}{
		{[]string{"-user", "-store", "Root", "Cap MITM CA"}, "CAP Root CA found in Windows Current User Root store"},
		{[]string{"-store", "Root", "Cap MITM CA"}, "CAP Root CA found in Windows Local Machine Root store"},
	} {
		tCtx, cancel := context.WithTimeout(ctx, desktopToolProbeTimeout)
		out, err := desktopCmdRunner(tCtx, "certutil", store.args...)
		cancel()
		if err == nil && strings.Contains(strings.ToLower(string(out)), "cap mitm ca") {
			return true, store.detail
		}
	}

	return false, "CAP Root CA not detected in Windows Trusted Root store"
}

func probeWindowsSystemProxy(ctx context.Context) (bool, string) {
	tCtx, cancel := context.WithTimeout(ctx, desktopToolProbeTimeout)
	defer cancel()

	out, err := desktopCmdRunner(tCtx, "reg", "query", windowsInternetSettingsRegKey)
	if err != nil {
		return false, ""
	}
	enabled, server := parseWindowsRegInternetSettings(string(out))
	if !enabled || server == "" {
		return false, ""
	}
	return true, server
}

func parseWindowsRegInternetSettings(raw string) (enabled bool, server string) {
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 3 {
			continue
		}
		name := fields[0]
		regType := fields[1]
		switch {
		case strings.EqualFold(name, "ProxyEnable"):
			if v, err := strconv.ParseInt(strings.TrimSpace(fields[2]), 0, 64); err == nil {
				enabled = v != 0
			}
		case strings.EqualFold(name, "ProxyServer"):
			if idx := strings.Index(trimmed, regType); idx >= 0 {
				server = strings.TrimSpace(trimmed[idx+len(regType):])
			} else {
				server = strings.TrimSpace(strings.Join(fields[2:], " "))
			}
		}
	}
	return enabled, server
}

func listMacNetworkServices(ctx context.Context) ([]string, error) {
	tCtx, cancel := context.WithTimeout(ctx, desktopToolProbeTimeout)
	defer cancel()

	out, err := desktopCmdRunner(tCtx, "networksetup", "-listallnetworkservices")
	if err != nil {
		return nil, fmt.Errorf("desktop: networksetup -listallnetworkservices: %w", err)
	}
	return parseMacNetworkServicesOutput(string(out)), nil
}

func parseMacNetworkServicesOutput(raw string) []string {
	var services []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "An asterisk") {
			continue
		}
		if strings.HasPrefix(line, "*") {
			continue // disabled service
		}
		services = append(services, line)
	}
	return services
}

func probeMacNetworkServices(ctx context.Context) []MacNetworkServiceProxy {
	services, err := listMacNetworkServices(ctx)
	if err != nil || len(services) == 0 {
		return []MacNetworkServiceProxy{}
	}

	// Prioritize Wi-Fi and Ethernet interfaces first, capped at maxMacProbeServices.
	sort.SliceStable(services, func(i, j int) bool {
		return macServicePriority(services[i]) < macServicePriority(services[j])
	})
	if len(services) > maxMacProbeServices {
		services = services[:maxMacProbeServices]
	}

	out := make([]MacNetworkServiceProxy, 0, len(services))
	for _, svc := range services {
		st := MacNetworkServiceProxy{Service: svc}

		tCtx1, c1 := context.WithTimeout(ctx, desktopToolProbeTimeout)
		httpOut, herr := desktopCmdRunner(tCtx1, "networksetup", "-getwebproxy", svc)
		c1()
		if herr == nil {
			st.HTTPEnabled, st.HTTPServer, st.HTTPPort = parseMacGetProxyOutput(string(httpOut))
		}

		tCtx2, c2 := context.WithTimeout(ctx, desktopToolProbeTimeout)
		httpsOut, serr := desktopCmdRunner(tCtx2, "networksetup", "-getsecurewebproxy", svc)
		c2()
		if serr == nil {
			st.HTTPSEnabled, st.HTTPSServer, st.HTTPSPort = parseMacGetProxyOutput(string(httpsOut))
		}

		out = append(out, st)
	}
	return out
}

func macServicePriority(name string) int {
	low := strings.ToLower(name)
	switch {
	case strings.Contains(low, "wi-fi") || strings.Contains(low, "wifi"):
		return 0
	case strings.Contains(low, "ethernet") || strings.Contains(low, "lan"):
		return 1
	case strings.Contains(low, "thunderbolt") || strings.Contains(low, "usb"):
		return 2
	default:
		return 3
	}
}

func parseMacGetProxyOutput(raw string) (enabled bool, server string, port int) {
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch k {
		case "enabled":
			enabled = strings.EqualFold(v, "yes")
		case "server":
			server = v
		case "port":
			if p, err := strconv.Atoi(v); err == nil && p > 0 {
				port = p
			}
		}
	}
	return enabled, server, port
}

func buildMacOSProxyCommands(service, host string, port int, certPath string) []DesktopProxyCommand {
	svc := sanitizeSingleLine(service)
	if svc == "" {
		svc = "Wi-Fi"
	}
	proxyURL := fmt.Sprintf("http://%s:%d", host, port)
	return []DesktopProxyCommand{
		{
			ID:          "macos_ca_system",
			Title:       "Trust CAP Root CA (System Keychain)",
			Category:    "ca",
			Command:     fmt.Sprintf(`sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain %q`, certPath),
			Description: "Install and trust CAP Root CA system-wide on macOS.",
			Shell:       "zsh",
		},
		{
			ID:          "macos_ca_login",
			Title:       "Trust CAP Root CA (Login Keychain)",
			Category:    "ca",
			Command:     fmt.Sprintf(`security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db %q`, certPath),
			Description: "Install CAP Root CA for the current user without sudo.",
			Shell:       "zsh",
		},
		{
			ID:          "macos_proxy_on",
			Title:       fmt.Sprintf("Enable macOS HTTP/HTTPS Proxy (%s)", svc),
			Category:    "system_proxy",
			Command:     fmt.Sprintf(`networksetup -setwebproxy %q %s %d && networksetup -setsecurewebproxy %q %s %d`, svc, host, port, svc, host, port),
			Description: "Route macOS system HTTP and HTTPS traffic through CAP.",
			Shell:       "zsh",
		},
		{
			ID:          "macos_proxy_off",
			Title:       fmt.Sprintf("Disable macOS Proxy (%s)", svc),
			Category:    "reset",
			Command:     fmt.Sprintf(`networksetup -setwebproxystate %q off && networksetup -setsecurewebproxystate %q off`, svc, svc),
			Description: "Turn off HTTP and HTTPS proxy on this network service.",
			Shell:       "zsh",
		},
		{
			ID:          "macos_electron",
			Title:       "Launch Electron / Chromium App via Proxy",
			Category:    "electron",
			Command:     fmt.Sprintf(`NODE_EXTRA_CA_CERTS=%q open -a "TargetApp" --args --proxy-server=%q --ignore-certificate-errors`, certPath, proxyURL),
			Description: "Start an Electron or Chromium desktop app routed through CAP with dev TLS flags.",
			Shell:       "zsh",
		},
		{
			ID:          "macos_env",
			Title:       "Export Node / Python / CLI Proxy Env Vars",
			Category:    "env",
			Command:     fmt.Sprintf(`export HTTP_PROXY=%q HTTPS_PROXY=%q NODE_EXTRA_CA_CERTS=%q SSL_CERT_FILE=%q REQUESTS_CA_BUNDLE=%q`, proxyURL, proxyURL, certPath, certPath, certPath),
			Description: "Configure proxy and root CA trust for Node.js, Python, curl, and Go CLI processes.",
			Shell:       "zsh",
		},
	}
}

func buildWindowsProxyCommands(host string, port int, certPath string) []DesktopProxyCommand {
	hostPort := fmt.Sprintf("%s:%d", host, port)
	proxyURL := fmt.Sprintf("http://%s:%d", host, port)
	return []DesktopProxyCommand{
		{
			ID:          "win_ca_user",
			Title:       "Trust CAP Root CA (Current User)",
			Category:    "ca",
			Command:     fmt.Sprintf(`certutil -user -addstore Root "%s"`, certPath),
			Description: "Import CAP Root CA into Current User Trusted Root Certification Authorities.",
			Shell:       "powershell",
		},
		{
			ID:          "win_wininet_on",
			Title:       "Enable System Proxy (WinINET)",
			Category:    "system_proxy",
			Command:     fmt.Sprintf(`Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Name ProxyEnable -Value 1; Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Name ProxyServer -Value '%s'`, hostPort),
			Description: "Recommended: enable current-user WinINET system proxy for Chrome, Edge, and Windows desktop apps.",
			Shell:       "powershell",
		},
		{
			ID:          "win_wininet_off",
			Title:       "Disable System Proxy (WinINET)",
			Category:    "reset",
			Command:     `Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Name ProxyEnable -Value 0`,
			Description: "Disable current-user WinINET system proxy.",
			Shell:       "powershell",
		},
		{
			ID:          "win_electron",
			Title:       "Launch Electron / Chromium App",
			Category:    "electron",
			Command:     fmt.Sprintf(`$env:NODE_EXTRA_CA_CERTS="%s"; & "C:\Path\To\TargetApp.exe" --proxy-server="%s" --ignore-certificate-errors`, certPath, proxyURL),
			Description: "Start a Windows Electron or Chromium app through CAP.",
			Shell:       "powershell",
		},
		{
			ID:          "win_env",
			Title:       "Set CLI / Node / Python Env Vars",
			Category:    "env",
			Command:     fmt.Sprintf(`$env:HTTP_PROXY="%s"; $env:HTTPS_PROXY="%s"; $env:NODE_EXTRA_CA_CERTS="%s"; $env:SSL_CERT_FILE="%s"; $env:REQUESTS_CA_BUNDLE="%s"`, proxyURL, proxyURL, certPath, certPath, certPath),
			Description: "Configure proxy and root CA environment variables in the current PowerShell session.",
			Shell:       "powershell",
		},
		{
			ID:          "win_winhttp_on",
			Title:       "WinHTTP Proxy (Services Only · netsh)",
			Category:    "system_proxy",
			Command:     fmt.Sprintf(`netsh winhttp set proxy proxy-server="%s" bypass-list="localhost;127.0.0.1"`, hostPort),
			Description: "Advanced (services only): configure WinHTTP proxy in an elevated terminal for Windows services and WinHTTP clients. Does not affect browsers or most desktop apps.",
			Shell:       "powershell",
		},
		{
			ID:          "win_winhttp_off",
			Title:       "Reset WinHTTP Proxy (Services Only)",
			Category:    "reset",
			Command:     `netsh winhttp reset proxy`,
			Description: "Advanced (services only): restore direct WinHTTP connectivity.",
			Shell:       "powershell",
		},
	}
}

func buildLinuxProxyCommands(host string, port int, certPath string) []DesktopProxyCommand {
	proxyURL := fmt.Sprintf("http://%s:%d", host, port)
	return []DesktopProxyCommand{
		{
			ID:          "linux_ca",
			Title:       "Install CAP Root CA (Debian/Ubuntu)",
			Category:    "ca",
			Command:     fmt.Sprintf(`sudo cp %q /usr/local/share/ca-certificates/cap-root-ca.crt && sudo update-ca-certificates`, certPath),
			Description: "Trust CAP Root CA system-wide via update-ca-certificates.",
			Shell:       "bash",
		},
		{
			ID:          "linux_electron",
			Title:       "Launch Electron / Chromium App via Proxy",
			Category:    "electron",
			Command:     fmt.Sprintf(`NODE_EXTRA_CA_CERTS=%q ./target-app --proxy-server=%q --ignore-certificate-errors`, certPath, proxyURL),
			Description: "Start a Linux Electron or Chromium desktop app through CAP.",
			Shell:       "bash",
		},
		{
			ID:          "linux_env",
			Title:       "Export Node / Python / CLI Proxy Env Vars",
			Category:    "env",
			Command:     fmt.Sprintf(`export HTTP_PROXY=%q HTTPS_PROXY=%q NODE_EXTRA_CA_CERTS=%q SSL_CERT_FILE=%q REQUESTS_CA_BUNDLE=%q`, proxyURL, proxyURL, certPath, certPath, certPath),
			Description: "Configure proxy and CA bundle environment variables in bash/zsh.",
			Shell:       "bash",
		},
	}
}

// ToggleMacOSProxy safely enables or disables HTTP and HTTPS web proxies on a
// validated macOS network service using networksetup (darwin-only, zero shell
// execution). It verifies that service appears verbatim in
// `networksetup -listallnetworkservices` before applying changes.
func ToggleMacOSProxy(ctx context.Context, service, host string, port int, enable bool) error {
	if desktopHostOS != "darwin" {
		return errors.New("desktop: ToggleMacOSProxy is only supported on macOS (darwin)")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	service = strings.TrimSpace(service)
	if service == "" || strings.ContainsAny(service, "\r\n\x00") || strings.HasPrefix(service, "-") {
		return errors.New("desktop: invalid macOS network service name")
	}

	services, err := listMacNetworkServices(ctx)
	if err != nil {
		return err
	}
	found := false
	for _, s := range services {
		if s == service {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("desktop: network service %q not found in active macOS services", service)
	}

	runNS := func(args ...string) error {
		tCtx, cancel := context.WithTimeout(ctx, desktopToolProbeTimeout)
		defer cancel()
		out, err := desktopCmdRunner(tCtx, "networksetup", args...)
		if err != nil {
			msg := strings.TrimSpace(string(out))
			if msg != "" {
				return fmt.Errorf("desktop: networksetup %s failed: %s (%w)", args[0], msg, err)
			}
			return fmt.Errorf("desktop: networksetup %s failed: %w", args[0], err)
		}
		return nil
	}

	if enable {
		host = strings.TrimSpace(host)
		if !proxyHostAllowRe.MatchString(host) {
			return fmt.Errorf("desktop: invalid proxy host %q", host)
		}
		if port < 1 || port > 65535 {
			return fmt.Errorf("desktop: invalid proxy port %d (expected 1-65535)", port)
		}
		portStr := strconv.Itoa(port)
		if err := runNS("-setwebproxy", service, host, portStr); err != nil {
			return err
		}
		if err := runNS("-setsecurewebproxy", service, host, portStr); err != nil {
			return err
		}
		if err := runNS("-setwebproxystate", service, "on"); err != nil {
			return err
		}
		if err := runNS("-setsecurewebproxystate", service, "on"); err != nil {
			return err
		}
		return nil
	}

	if err := runNS("-setwebproxystate", service, "off"); err != nil {
		return err
	}
	if err := runNS("-setsecurewebproxystate", service, "off"); err != nil {
		return err
	}
	return nil
}
