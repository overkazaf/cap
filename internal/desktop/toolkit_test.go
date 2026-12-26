package desktop

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestProbeDesktopToolchainAllPlatforms(t *testing.T) {
	tmp := t.TempDir()
	fakeR2 := filepath.Join(tmp, "r2")
	if err := os.WriteFile(fakeR2, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write fake r2: %v", err)
	}

	origOS := desktopHostOS
	origRunner := desktopCmdRunner
	origLookPath := desktopLookPath
	origFallbackDirs := desktopFallbackDirs
	desktopFallbackDirs = nil
	defer func() {
		desktopHostOS = origOS
		desktopCmdRunner = origRunner
		desktopLookPath = origLookPath
		desktopFallbackDirs = origFallbackDirs
	}()

	desktopLookPath = func(file string) (string, error) {
		switch file {
		case "otool", "nm", "lipo", "codesign", "lldb", "strings", "networksetup", "security", "python3", "node",
			"dumpbin.exe", "certutil.exe", "pwsh.exe", "readelf", "gdb":
			return "/mock/bin/" + file, nil
		default:
			return "", errors.New("not found")
		}
	}
	desktopCmdRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		base := filepath.Base(name)
		switch base {
		case "r2":
			return []byte("radare2 5.9.2 0 @ darwin-x86-64"), nil
		case "otool":
			return []byte("llvm-otool(1): Apple Inc. version cctools-1040"), nil
		case "lldb":
			return []byte("xcrun: error: invalid active developer path (/Library/Developer/CommandLineTools)"), errors.New("exit 1")
		case "python3":
			return []byte("Python 3.12.4"), nil
		case "node":
			return []byte("v22.5.0"), nil
		default:
			return []byte(base + " 1.0.0"), nil
		}
	}

	// 1. macOS toolchain matrix
	desktopHostOS = "darwin"
	macStatus := ProbeDesktopToolchain(context.Background(), map[string]string{
		"r2": fakeR2,
	})
	if macStatus.HostOS != "darwin" || macStatus.TotalCount != 13 {
		t.Fatalf("unexpected mac toolchain header: host=%q total=%d", macStatus.HostOS, macStatus.TotalCount)
	}
	byName := map[string]DesktopToolInfo{}
	for _, tool := range macStatus.Tools {
		byName[tool.Name] = tool
		if tool.InstallHint == "" {
			t.Errorf("tool %q missing install_hint", tool.Name)
		}
	}
	for _, want := range []string{"otool", "nm", "lipo", "codesign", "lldb", "strings", "networksetup", "security", "r2", "ghidra", "frida", "python3", "node"} {
		if _, ok := byName[want]; !ok {
			t.Errorf("missing macOS tool %q in probe output", want)
		}
	}
	if !byName["r2"].Found || byName["r2"].Path != fakeR2 || !strings.Contains(byName["r2"].Version, "radare2 5.9.2") {
		t.Errorf("expected r2 override ready with version, got %+v", byName["r2"])
	}
	if byName["lldb"].Found {
		t.Errorf("expected unconfigured Xcode lldb stub to report Found=false, got %+v", byName["lldb"])
	}
	if byName["frida"].Found {
		t.Errorf("expected missing frida to report Found=false, got %+v", byName["frida"])
	}

	// 2. Windows toolchain matrix
	desktopHostOS = "windows"
	winStatus := probeDesktopToolchainForOS(context.Background(), "windows", "amd64", nil)
	if winStatus.TotalCount != 11 {
		t.Fatalf("expected 11 windows tools, got %d", winStatus.TotalCount)
	}
	winNames := make([]string, 0, len(winStatus.Tools))
	for _, tool := range winStatus.Tools {
		winNames = append(winNames, tool.Name)
	}
	for _, want := range []string{"dumpbin", "signtool", "certutil", "pwsh", "cdb", "ilspycmd", "r2", "ghidra", "frida", "python3", "node"} {
		if !slices.Contains(winNames, want) {
			t.Errorf("missing Windows tool %q in %v", want, winNames)
		}
	}

	// 3. Linux fallback toolchain matrix
	linuxStatus := probeDesktopToolchainForOS(context.Background(), "linux", "amd64", nil)
	if linuxStatus.TotalCount != 9 {
		t.Fatalf("expected 9 linux tools, got %d", linuxStatus.TotalCount)
	}
	linuxNames := make([]string, 0, len(linuxStatus.Tools))
	for _, tool := range linuxStatus.Tools {
		linuxNames = append(linuxNames, tool.Name)
	}
	for _, want := range []string{"readelf", "objdump", "nm", "gdb", "strings", "r2", "frida", "python3", "node"} {
		if !slices.Contains(linuxNames, want) {
			t.Errorf("missing Linux tool %q in %v", want, linuxNames)
		}
	}
}

func TestListLocalProcessesUnixWindowsAndCap(t *testing.T) {
	origOS := desktopHostOS
	origRunner := desktopCmdRunner
	defer func() {
		desktopHostOS = origOS
		desktopCmdRunner = origRunner
	}()

	// 1. Unix ps output (including spaces inside macOS .app path)
	desktopHostOS = "darwin"
	desktopCmdRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name != "ps" {
			return nil, fmt.Errorf("unexpected cmd: %s", name)
		}
		return []byte(`  512 alice /Applications/Visual Studio Code.app/Contents/MacOS/Electron
  101 root  /sbin/launchd
  890 alice /usr/local/bin/node
`), nil
	}

	allProcs, err := ListLocalProcesses(context.Background(), "")
	if err != nil {
		t.Fatalf("ListLocalProcesses(unix): %v", err)
	}
	if len(allProcs) != 3 || allProcs[0].PID != 101 || allProcs[1].PID != 512 || allProcs[1].Name != "Electron" {
		t.Fatalf("unexpected unix processes: %+v", allProcs)
	}
	if !strings.Contains(allProcs[1].Path, "Visual Studio Code.app") {
		t.Errorf("expected full path with spaces preserved, got %q", allProcs[1].Path)
	}

	filtered, err := ListLocalProcesses(context.Background(), "ELECTRON")
	if err != nil || len(filtered) != 1 || filtered[0].PID != 512 {
		t.Fatalf("unexpected filtered unix processes: %+v err=%v", filtered, err)
	}

	// 2. Windows tasklist CSV output
	desktopHostOS = "windows"
	desktopCmdRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name != "tasklist" {
			return nil, fmt.Errorf("unexpected cmd: %s", name)
		}
		return []byte(`"System Idle Process","0","Services","0","8 K"
"WeChat.exe","4420","Console","1","210,120 K"
"CapDesktop.exe","1200","Console","1","95,000 K"
`), nil
	}
	winProcs, err := ListLocalProcesses(context.Background(), "wechat")
	if err != nil || len(winProcs) != 1 || winProcs[0].PID != 4420 || winProcs[0].Name != "WeChat.exe" {
		t.Fatalf("unexpected windows filtered processes: %+v err=%v", winProcs, err)
	}

	// 3. 250-row cap enforcement
	var bigPS strings.Builder
	for i := 1; i <= 310; i++ {
		fmt.Fprintf(&bigPS, "%d user /usr/bin/worker_%d\n", i, i)
	}
	capped := parseUnixPSOutput(bigPS.String(), "", maxDesktopProcesses)
	if len(capped) != maxDesktopProcesses {
		t.Fatalf("expected process list capped at %d, got %d", maxDesktopProcesses, len(capped))
	}
}

func TestGetDesktopProxySetupMacOSAndWindows(t *testing.T) {
	origOS := desktopHostOS
	origRunner := desktopCmdRunner
	defer func() {
		desktopHostOS = origOS
		desktopCmdRunner = origRunner
	}()

	desktopHostOS = "darwin"
	desktopCmdRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		switch name {
		case "security":
			return []byte(`keychain: "/Library/Keychains/System.keychain"` + "\n" + `class: "cert"`), nil
		case "networksetup":
			if len(args) > 0 && args[0] == "-listallnetworkservices" {
				return []byte("An asterisk (*) denotes that a network service is disabled.\n*Thunderbolt Bridge\nUSB 10/100/1000 LAN\nWi-Fi\n"), nil
			}
			if len(args) == 2 && args[0] == "-getwebproxy" && args[1] == "Wi-Fi" {
				return []byte("Enabled: Yes\nServer: 127.0.0.1\nPort: 8888\nAuthenticated Proxy Enabled: 0\n"), nil
			}
			if len(args) == 2 && args[0] == "-getsecurewebproxy" && args[1] == "Wi-Fi" {
				return []byte("Enabled: No\nServer: \nPort: 0\n"), nil
			}
			return []byte("Enabled: No\nServer: \nPort: 0\n"), nil
		default:
			return nil, errors.New("unexpected command")
		}
	}

	macInfo := GetDesktopProxySetup(context.Background(), "", "127.0.0.1:8888", "/tmp/cap-ca.crt")
	if macInfo.Platform != "macos" || macInfo.ProxyAddr != "127.0.0.1:8888" || !macInfo.CATrusted || !macInfo.SystemProxyEnabled || macInfo.SystemProxyService != "Wi-Fi" {
		t.Fatalf("unexpected macOS proxy setup info: %+v", macInfo)
	}
	if len(macInfo.ActiveServices) != 2 || macInfo.ActiveServices[0].Service != "Wi-Fi" || !macInfo.ActiveServices[0].HTTPEnabled || macInfo.ActiveServices[0].HTTPPort != 8888 {
		t.Fatalf("expected Wi-Fi prioritized with active HTTP proxy on 8888, got %+v", macInfo.ActiveServices)
	}
	joinedMacCmds := joinCommands(macInfo.Commands)
	for _, want := range []string{"networksetup", "security add-trusted-cert", "--proxy-server", "NODE_EXTRA_CA_CERTS", "HTTPS_PROXY", "SSL_CERT_FILE"} {
		if !strings.Contains(joinedMacCmds, want) {
			t.Errorf("expected %q in macOS proxy setup commands:\n%s", want, joinedMacCmds)
		}
	}

	// Windows proxy setup commands (works from any host OS).
	winInfo := GetDesktopProxySetup(context.Background(), "windows", "127.0.0.1:9090", `C:\Users\dev\.cap\ca.crt`)
	if winInfo.Platform != "windows" || winInfo.ProxyAddr != "127.0.0.1:9090" {
		t.Fatalf("unexpected windows proxy setup info: %+v", winInfo)
	}
	joinedWinCmds := joinCommands(winInfo.Commands)
	for _, want := range []string{"certutil -user -addstore Root", "netsh winhttp set proxy", "netsh winhttp reset proxy", "Internet Settings", "--proxy-server", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE"} {
		if !strings.Contains(joinedWinCmds, want) {
			t.Errorf("expected %q in Windows proxy setup commands:\n%s", want, joinedWinCmds)
		}
	}
}

func TestToggleMacOSProxyValidationAndCommands(t *testing.T) {
	origOS := desktopHostOS
	origRunner := desktopCmdRunner
	defer func() {
		desktopHostOS = origOS
		desktopCmdRunner = origRunner
	}()

	var mu sync.Mutex
	var calls [][]string
	desktopCmdRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		mu.Lock()
		calls = append(calls, append([]string{name}, args...))
		mu.Unlock()
		if name == "networksetup" && len(args) > 0 && args[0] == "-listallnetworkservices" {
			return []byte("An asterisk (*) denotes that a network service is disabled.\nWi-Fi\nEthernet\n*DisabledVPN\n"), nil
		}
		return []byte(""), nil
	}

	// 1. Non-darwin must be rejected cleanly.
	desktopHostOS = "linux"
	if err := ToggleMacOSProxy(context.Background(), "Wi-Fi", "127.0.0.1", 8080, true); err == nil {
		t.Fatal("expected non-darwin ToggleMacOSProxy error")
	}

	desktopHostOS = "darwin"

	// 2. Unknown / disabled / injection service names MUST be rejected.
	for _, badSvc := range []string{"", "-setwebproxy", "Wi-Fi; rm -rf /", "DisabledVPN", "NonExistent"} {
		if err := ToggleMacOSProxy(context.Background(), badSvc, "127.0.0.1", 8080, true); err == nil {
			t.Errorf("expected service %q to be rejected", badSvc)
		}
	}

	// 3. Invalid host/port MUST be rejected.
	if err := ToggleMacOSProxy(context.Background(), "Wi-Fi", "127.0.0.1;whoami", 8080, true); err == nil {
		t.Fatal("expected shell metachar host to be rejected")
	}
	if err := ToggleMacOSProxy(context.Background(), "Wi-Fi", "127.0.0.1", 70000, true); err == nil {
		t.Fatal("expected out-of-range port to be rejected")
	}

	// 4. Enable on valid service issues exact argv sequence.
	calls = nil
	if err := ToggleMacOSProxy(context.Background(), "Wi-Fi", "127.0.0.1", 8080, true); err != nil {
		t.Fatalf("ToggleMacOSProxy(enable): %v", err)
	}
	if len(calls) != 5 {
		t.Fatalf("expected 5 networksetup calls (list + 4 setters), got %d: %v", len(calls), calls)
	}
	if strings.Join(calls[1], " ") != "networksetup -setwebproxy Wi-Fi 127.0.0.1 8080" ||
		strings.Join(calls[2], " ") != "networksetup -setsecurewebproxy Wi-Fi 127.0.0.1 8080" {
		t.Errorf("unexpected enable commands: %v", calls)
	}

	// 5. Disable on valid service turns both HTTP and HTTPS proxies off.
	calls = nil
	if err := ToggleMacOSProxy(context.Background(), "Wi-Fi", "", 0, false); err != nil {
		t.Fatalf("ToggleMacOSProxy(disable): %v", err)
	}
	if len(calls) != 3 ||
		strings.Join(calls[1], " ") != "networksetup -setwebproxystate Wi-Fi off" ||
		strings.Join(calls[2], " ") != "networksetup -setsecurewebproxystate Wi-Fi off" {
		t.Errorf("unexpected disable commands: %v", calls)
	}
}

func joinCommands(cmds []DesktopProxyCommand) string {
	var b strings.Builder
	for _, c := range cmds {
		b.WriteString(c.Command)
		b.WriteByte('\n')
	}
	return b.String()
}

func writeTestSelfSignedCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "Cap MITM CA",
			Organization: []string{"cap"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPath := filepath.Join(t.TempDir(), "cap-ca.crt")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, pemBytes, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	return certPath
}

func TestGetDesktopProxySetupWindowsProbesAndCommandPriority(t *testing.T) {
	origOS := desktopHostOS
	origRunner := desktopCmdRunner
	defer func() {
		desktopHostOS = origOS
		desktopCmdRunner = origRunner
	}()

	desktopHostOS = "windows"
	certPath := writeTestSelfSignedCA(t)
	thumbprint, ok := certSHA1Thumbprint(certPath)
	if !ok || len(thumbprint) != 40 {
		t.Fatalf("expected 40-char SHA-1 thumbprint, got %q (ok=%v)", thumbprint, ok)
	}

	// 1. CA trusted in Current User Root store (via thumbprint) + WinINET ProxyEnable=1.
	desktopCmdRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		switch name {
		case "certutil":
			if len(args) == 4 && args[0] == "-user" && args[1] == "-store" && args[2] == "Root" && args[3] == thumbprint {
				return []byte("Root\n================ Certificate 0 ================\nCert Hash(sha1): " + thumbprint + "\n"), nil
			}
			return nil, errors.New("not found")
		case "reg":
			return []byte("\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n" +
				"    ProxyEnable    REG_DWORD    0x1\r\n" +
				"    ProxyServer    REG_SZ    127.0.0.1:8080\r\n" +
				"    ProxyOverride    REG_SZ    localhost;127.0.0.1;<local>\r\n"), nil
		default:
			return nil, errors.New("unexpected command: " + name)
		}
	}

	winInfo := GetDesktopProxySetup(context.Background(), "", "127.0.0.1:8080", certPath)
	if winInfo.Platform != "windows" {
		t.Fatalf("Platform = %q, want windows", winInfo.Platform)
	}
	if !winInfo.CATrusted {
		t.Fatalf("expected CATrusted=true on Windows when thumbprint is in Root store, detail=%q", winInfo.CADetail)
	}
	if !winInfo.SystemProxyEnabled {
		t.Fatalf("expected SystemProxyEnabled=true when WinINET ProxyEnable=0x1 and ProxyServer=127.0.0.1:8080")
	}
	if !strings.Contains(winInfo.SystemProxyService, "WinINET") || !strings.Contains(winInfo.SystemProxyService, "127.0.0.1:8080") {
		t.Fatalf("unexpected SystemProxyService = %q", winInfo.SystemProxyService)
	}

	// Verify command ordering: CA first, WinINET primary before WinHTTP, WinHTTP clearly labeled services-only.
	if len(winInfo.Commands) < 7 {
		t.Fatalf("expected at least 7 Windows commands, got %d", len(winInfo.Commands))
	}
	if winInfo.Commands[0].ID != "win_ca_user" {
		t.Errorf("expected first command to be win_ca_user, got %q", winInfo.Commands[0].ID)
	}
	if winInfo.Commands[1].ID != "win_wininet_on" {
		t.Errorf("expected second (primary proxy) command to be win_wininet_on, got %q", winInfo.Commands[1].ID)
	}
	idxWinINET, idxWinHTTP := -1, -1
	for i, c := range winInfo.Commands {
		if c.ID == "win_wininet_on" {
			idxWinINET = i
		}
		if c.ID == "win_winhttp_on" {
			idxWinHTTP = i
			if !strings.Contains(strings.ToLower(c.Title), "services only") {
				t.Errorf("expected WinHTTP title to clearly say 'Services Only', got %q", c.Title)
			}
		}
	}
	if idxWinINET < 0 || idxWinHTTP < 0 || idxWinINET >= idxWinHTTP {
		t.Fatalf("expected win_wininet_on (%d) before win_winhttp_on (%d)", idxWinINET, idxWinHTTP)
	}

	// 2. Fallback to `certutil -user -verify` exiting 0 + WinINET ProxyEnable=0.
	desktopCmdRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		switch name {
		case "certutil":
			if len(args) == 3 && args[0] == "-user" && args[1] == "-verify" && args[2] == certPath {
				return []byte("Verified Issuance Policies: None\nCertUtil: -verify command completed successfully.\n"), nil
			}
			return nil, errors.New("not in store")
		case "reg":
			return []byte("    ProxyEnable    REG_DWORD    0x0\r\n    ProxyServer    REG_SZ    127.0.0.1:8080\r\n"), nil
		default:
			return nil, errors.New("unexpected command")
		}
	}

	winVerifyInfo := GetDesktopProxySetup(context.Background(), "windows", "127.0.0.1:8080", certPath)
	if !winVerifyInfo.CATrusted {
		t.Fatalf("expected CATrusted=true when certutil -user -verify exits 0 cleanly, detail=%q", winVerifyInfo.CADetail)
	}
	if winVerifyInfo.SystemProxyEnabled {
		t.Fatalf("expected SystemProxyEnabled=false when ProxyEnable=0x0")
	}

	// 3. Untrusted root marker in certutil -verify output must NOT report trusted even if exit code is 0.
	desktopCmdRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		switch name {
		case "certutil":
			if len(args) == 3 && args[0] == "-user" && args[1] == "-verify" {
				return []byte("dwErrorStatus=10000: CERT_TRUST_IS_UNTRUSTED_ROOT (0x800b0109)\n"), nil
			}
			return nil, errors.New("not found")
		case "reg":
			return nil, errors.New("key missing")
		default:
			return nil, errors.New("unexpected command")
		}
	}

	winUntrusted := GetDesktopProxySetup(context.Background(), "windows", "127.0.0.1:8080", certPath)
	if winUntrusted.CATrusted {
		t.Fatalf("expected CATrusted=false when verify reports CERT_TRUST_IS_UNTRUSTED_ROOT")
	}
	if winUntrusted.SystemProxyEnabled {
		t.Fatalf("expected SystemProxyEnabled=false when reg query fails")
	}
}
