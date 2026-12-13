package wailsgui

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/overkazaf/cap/internal/desktop"
	"github.com/overkazaf/cap/internal/proxy"
)

// ==================== Multi-Platform Desktop (Windows & macOS) Toolkit RPCs ====================

const defaultASARReadLimit = 256 * 1024

func (a *App) desktopToolchainOverrides() map[string]string {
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
	if v := strings.TrimSpace(a.settings["re_python_path"]); v != "" {
		overrides["python3"] = v
	} else if v := strings.TrimSpace(a.settings["frida_python_path"]); v != "" {
		overrides["python3"] = v
	}
	for k, v := range a.settings {
		val := strings.TrimSpace(v)
		if val == "" {
			continue
		}
		if strings.HasPrefix(k, "desktop_") && strings.HasSuffix(k, "_path") {
			toolName := strings.TrimSuffix(strings.TrimPrefix(k, "desktop_"), "_path")
			if toolName != "" {
				overrides[toolName] = val
			}
		}
	}
	return overrides
}

func (a *App) resolveDesktopLocalProxyHostPort() (host string, port int, addr string) {
	port = 8080
	if p, err := strconv.Atoi(strings.TrimSpace(a.expectedProxyPort())); err == nil && p >= 1 && p <= 65535 {
		port = p
	}

	rawAddr := strings.TrimSpace(a.ProxyAddr())
	if rawAddr == "" {
		a.mu.Lock()
		rawAddr = strings.TrimSpace(a.settings["proxy_addr"])
		a.mu.Unlock()
	}

	if rawAddr != "" {
		trimmed := strings.TrimPrefix(strings.TrimPrefix(rawAddr, "http://"), "https://")
		if idx := strings.IndexByte(trimmed, '/'); idx >= 0 {
			trimmed = trimmed[:idx]
		}
		if h, pStr, err := net.SplitHostPort(trimmed); err == nil {
			host = strings.Trim(strings.TrimSpace(h), "[]")
			if p, pErr := strconv.Atoi(strings.TrimSpace(pStr)); pErr == nil && p >= 1 && p <= 65535 {
				port = p
			}
		}
	}

	switch strings.ToLower(strings.TrimSpace(host)) {
	case "", "0.0.0.0", "::", "*":
		host = "127.0.0.1"
	}
	return host, port, net.JoinHostPort(host, strconv.Itoa(port))
}

func validateDesktopPathInput(raw string) (string, error) {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return "", errors.New("desktop: file path is required")
	}
	for _, r := range clean {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("desktop: path contains invalid control characters")
		}
	}
	return clean, nil
}

func (a *App) resolveDesktopTargetPath(pkgIDOrPath string, allowDir bool) (string, error) {
	raw, err := validateDesktopPathInput(pkgIDOrPath)
	if err != nil {
		return "", err
	}

	if mgr, mErr := a.ensurePkgVault(); mErr == nil && mgr != nil {
		if item, gErr := mgr.Get(raw); gErr == nil && item != nil && strings.TrimSpace(item.FilePath) != "" {
			fp := filepath.Clean(strings.TrimSpace(item.FilePath))
			fi, sErr := os.Stat(fp)
			if sErr != nil {
				return "", fmt.Errorf("desktop: vaulted package file unavailable: %w", sErr)
			}
			if !allowDir && fi.IsDir() {
				return "", fmt.Errorf("desktop: %q is a directory, expected a binary file", fp)
			}
			return fp, nil
		}
	}

	expanded := expandLeadingTilde(raw)
	clean := filepath.Clean(expanded)
	fi, sErr := os.Stat(clean)
	if sErr != nil {
		return "", fmt.Errorf("desktop: target %q not found: %w", raw, sErr)
	}
	if !allowDir && fi.IsDir() {
		return "", fmt.Errorf("desktop: %q is a directory, expected a binary file", raw)
	}
	return clean, nil
}

func findASARInDir(dir string) string {
	candidates := []string{
		filepath.Join(dir, "Contents", "Resources", "app.asar"),
		filepath.Join(dir, "resources", "app.asar"),
		filepath.Join(dir, "Resources", "app.asar"),
		filepath.Join(dir, "app.asar"),
	}
	for _, cand := range candidates {
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			return cand
		}
	}
	return ""
}

func (a *App) resolveASARTarget(pkgIDOrPath string) (asarPath string, safeID string, err error) {
	raw, err := validateDesktopPathInput(pkgIDOrPath)
	if err != nil {
		return "", "", err
	}

	var resolved string
	if mgr, mErr := a.ensurePkgVault(); mErr == nil && mgr != nil {
		if item, gErr := mgr.Get(raw); gErr == nil && item != nil && strings.TrimSpace(item.FilePath) != "" {
			resolved = filepath.Clean(strings.TrimSpace(item.FilePath))
			safeID = sanitizeWxapkgDirID(item.ID)
		}
	}
	if resolved == "" {
		resolved = filepath.Clean(expandLeadingTilde(raw))
	}

	fi, sErr := os.Stat(resolved)
	if sErr != nil {
		return "", "", fmt.Errorf("desktop: ASAR target %q not found: %w", raw, sErr)
	}

	asarPath = resolved
	if fi.IsDir() {
		found := findASARInDir(resolved)
		if found == "" {
			return "", "", fmt.Errorf("desktop: no app.asar archive found inside %q", raw)
		}
		asarPath = found
	}

	if safeID == "" {
		sum := sha256.Sum256([]byte(asarPath))
		base := strings.TrimSuffix(filepath.Base(resolved), filepath.Ext(resolved))
		safeID = sanitizeWxapkgDirID(base + "-asar-" + hex.EncodeToString(sum[:4]))
	}
	return asarPath, safeID, nil
}

// ProbeDesktopToolchain probes host desktop binary analysis, debugger, and
// runtime tools in parallel using configured settings overrides.
func (a *App) ProbeDesktopToolchain() desktop.DesktopToolchainStatus {
	st := desktop.ProbeDesktopToolchain(a.appBaseContext(), a.desktopToolchainOverrides())
	if st.Tools == nil {
		st.Tools = []desktop.DesktopToolInfo{}
	}
	return st
}

// AnalyzePEBinary runs pure-Go static analysis on a Windows PE32/PE32+ binary
// (.exe, .dll, .sys, .ocx) specified by local path or Package Vault ID.
func (a *App) AnalyzePEBinary(path string) (*desktop.PEAnalysisReport, error) {
	resolved, err := a.resolveDesktopTargetPath(path, false)
	if err != nil {
		return nil, err
	}
	return desktop.AnalyzePE(resolved)
}

// AnalyzeMacAppBundle runs pure-Go static analysis (with macOS codesign
// enrichment on darwin) on a macOS .app bundle or thin/Universal Mach-O binary.
func (a *App) AnalyzeMacAppBundle(path string) (*desktop.MacAppReport, error) {
	resolved, err := a.resolveDesktopTargetPath(path, true)
	if err != nil {
		return nil, err
	}
	return desktop.AnalyzeMacApp(resolved)
}

// ListASARFiles lists entries inside an Electron .asar archive, resolving a
// Package Vault ID, direct .asar file path, or macOS/Electron .app bundle path.
func (a *App) ListASARFiles(path string) ([]desktop.ASARFileEntry, error) {
	asarPath, _, err := a.resolveASARTarget(path)
	if err != nil {
		return nil, err
	}
	entries, err := desktop.ListASARFiles(asarPath)
	if err != nil {
		return nil, err
	}
	if entries == nil {
		return []desktop.ASARFileEntry{}, nil
	}
	return entries, nil
}

// ReadASAREntry reads a single text/JS/JSON entry from an Electron .asar
// archive (bounded to 256 KiB), resolving a Package Vault ID or local path.
func (a *App) ReadASAREntry(path string, entryPath string) (string, error) {
	asarPath, _, err := a.resolveASARTarget(path)
	if err != nil {
		return "", err
	}
	cleanEntry := strings.TrimSpace(entryPath)
	if cleanEntry == "" {
		return "", errors.New("desktop: ASAR entry path is required")
	}
	return desktop.ReadASAREntry(asarPath, cleanEntry, defaultASARReadLimit)
}

// UnpackASAR safely extracts an Electron .asar archive into
// ~/.cap/pkgvault/unpacked/<safeID>/.
func (a *App) UnpackASAR(path string) (*desktop.ASARUnpackResult, error) {
	asarPath, safeID, err := a.resolveASARTarget(path)
	if err != nil {
		return nil, err
	}
	outDir := filepath.Join(a.capBaseDir(), "pkgvault", "unpacked", safeID)
	return desktop.UnpackASAR(asarPath, outDir)
}

// ListLocalProcesses enumerates running local desktop host processes filtered
// by an optional case-insensitive substring.
func (a *App) ListLocalProcesses(filter string) ([]desktop.DesktopProcessInfo, error) {
	procs, err := desktop.ListLocalProcesses(a.appBaseContext(), filter)
	if err != nil {
		return nil, err
	}
	if procs == nil {
		return []desktop.DesktopProcessInfo{}, nil
	}
	return procs, nil
}

// GetDesktopProxySetup returns host CA trust status, macOS system proxy state,
// and copyable onboarding commands using CAP's actual proxy address and CA path.
func (a *App) GetDesktopProxySetup(platform string) (desktop.DesktopProxySetupInfo, error) {
	_, _, proxyAddr := a.resolveDesktopLocalProxyHostPort()
	certPath, _, err := proxy.EnsureCA(a.capBaseDir())
	if err != nil || strings.TrimSpace(certPath) == "" {
		certPath = filepath.Join(a.capBaseDir(), "cap-ca.crt")
	}
	info := desktop.GetDesktopProxySetup(a.appBaseContext(), platform, proxyAddr, certPath)
	if info.ActiveServices == nil {
		info.ActiveServices = []desktop.MacNetworkServiceProxy{}
	}
	if info.Commands == nil {
		info.Commands = []desktop.DesktopProxyCommand{}
	}
	if info.Notes == nil {
		info.Notes = []string{}
	}
	return info, nil
}

// ToggleMacOSProxy enables or disables the macOS system HTTP/HTTPS proxy on the
// specified network service using CAP's configured proxy host and port.
func (a *App) ToggleMacOSProxy(service string, enable bool) (map[string]any, error) {
	host, port, _ := a.resolveDesktopLocalProxyHostPort()
	svc := strings.TrimSpace(service)
	if svc == "" {
		if setup, err := a.GetDesktopProxySetup("macos"); err == nil && strings.TrimSpace(setup.SystemProxyService) != "" {
			svc = strings.TrimSpace(setup.SystemProxyService)
		}
		if svc == "" {
			svc = "Wi-Fi"
		}
	}
	if err := desktop.ToggleMacOSProxy(a.appBaseContext(), svc, host, port, enable); err != nil {
		return nil, err
	}
	msg := fmt.Sprintf("macOS proxy disabled on %s", svc)
	if enable {
		msg = fmt.Sprintf("macOS proxy enabled on %s (%s:%d)", svc, host, port)
	}
	return map[string]any{
		"ok":      true,
		"enabled": enable,
		"service": svc,
		"message": msg,
	}, nil
}
