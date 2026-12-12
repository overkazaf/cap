package wailsgui

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/overkazaf/cap/internal/android"
	"github.com/overkazaf/cap/internal/notify"
	"github.com/overkazaf/cap/internal/proxy"
	"github.com/overkazaf/cap/internal/screen"
	captrace "github.com/overkazaf/cap/internal/trace"
)

// ==================== Android ====================

const (
	EventDeviceStatus       = "device:status"
	EventDeviceDisconnected = "device:disconnected"
)

type DeviceInfo struct {
	Serial string `json:"serial"`
	State  string `json:"state"`
}

type DeviceConnectionStatus struct {
	Serial           string                  `json:"serial"`
	ADBState         string                  `json:"adb_state"` // "device", "offline", "unauthorized", "disconnected"
	Connected        bool                    `json:"connected"`
	ProxyAddress     string                  `json:"proxy_address"`
	ProxyMismatch    bool                    `json:"proxy_mismatch,omitempty"`
	ExpectedProxy    string                  `json:"expected_proxy,omitempty"`
	VPNActive        bool                    `json:"vpn_active"`
	Mode             string                  `json:"mode"` // "proxy", "vpn", "none"
	Rooted           bool                    `json:"rooted"`
	Model            string                  `json:"model"`
	AndroidVersion   string                  `json:"android_version"`
	CertStatus       android.CertStatus      `json:"cert_status"`
	Companion        android.CompanionStatus `json:"companion"`
	CompanionWarning string                  `json:"companion_warning,omitempty"`
}

type ScreenStreamInfo struct {
	URL             string `json:"url"`
	Engine          string `json:"engine"`           // "scrcpy" | "fast"
	RequestedEngine string `json:"requested_engine"` // "auto" | "scrcpy" | "fast"
	Width           int    `json:"width"`
	Height          int    `json:"height"`
	ScrcpyReady     bool   `json:"scrcpy_ready"`
	FallbackReason  string `json:"fallback_reason,omitempty"`
}

type ScreenStreamStats struct {
	Active    bool    `json:"active"`
	Engine    string  `json:"engine"`
	Serial    string  `json:"serial"`
	FPS       float64 `json:"fps"`
	LatencyMs int64   `json:"latency_ms"`
	Frames    uint64  `json:"frames"`
	Errors    uint64  `json:"errors"`
	Width     int     `json:"width"`
	Height    int     `json:"height"`
}

type DeviceDisconnectedEvent struct {
	Serial          string `json:"serial"`
	Reason          string `json:"reason"` // "adb_disconnected", "proxy_stopped", "user_disconnect", "app_shutdown", "reconnect_cleanup"
	CompanionActive bool   `json:"companion_active"`
	ProxyCleaned    bool   `json:"proxy_cleaned"`
	Message         string `json:"message"`
}

type CACertInfo struct {
	Path        string `json:"path"`
	Hash        string `json:"hash"`
	Exists      bool   `json:"exists"`
	Fingerprint string `json:"fingerprint"`
	Subject     string `json:"subject,omitempty"`
}

type connectedDeviceSession struct {
	Serial          string
	ProxyAddress    string
	Mode            string
	CompanionActive bool
	ConnectedAt     time.Time
}

func (a *App) ListDevices() ([]DeviceInfo, error) {
	devs, err := android.ListDevices()
	if err != nil {
		return nil, err
	}
	result := make([]DeviceInfo, len(devs))
	for i, d := range devs {
		result[i] = DeviceInfo{Serial: d.Serial, State: d.State}
	}
	return result, nil
}

// ConnectDevice preserves the legacy Wails signature and delegates to
// ConnectDeviceAdvanced with Wi-Fi proxy mode and Companion Guard enabled.
func (a *App) ConnectDevice(serial, port string, installCert bool) error {
	_, err := a.ConnectDeviceAdvanced(serial, port, installCert, false, true)
	return err
}

// ConnectDeviceAdvanced connects an Android device with full control over CA
// certificate installation, VPN/iptables vs Wi-Fi proxy mode, and the Cap Guard
// Companion APK watchdog, returning live connection status.
// If cap's MITM proxy is not running yet, it automatically starts the proxy on
// 0.0.0.0:<port> BEFORE configuring the device so traffic and Companion Guard's
// heartbeat succeed immediately.
func (a *App) ConnectDeviceAdvanced(serial, port string, installCert, vpnMode, installCompanion bool) (*DeviceConnectionStatus, error) {
	if port == "" {
		port = a.expectedProxyPort()
	}

	if !a.IsProxyRunning() {
		if err := a.StartProxy("0.0.0.0:" + port); err != nil {
			return nil, fmt.Errorf("auto-start proxy on :%s: %w", port, err)
		}
	}

	certPath, _, err := proxy.EnsureCA(a.certDir)
	if err != nil && installCert {
		return nil, err
	}

	res, err := android.SetupDetailed(android.SetupOptions{
		ProxyPort:   port,
		Serial:      serial,
		CACertPath:  certPath,
		InstallCert: installCert,
		VPN:         vpnMode,
		NoCompanion: !installCompanion,
	})
	if err != nil {
		return nil, err
	}

	proxyAddr := res.ProxyHost + ":" + res.ProxyPort
	companionActive := res.CompanionStatus.Installed && res.CompanionStatus.WatchdogRunning

	a.deviceMu.Lock()
	if a.connectedDevices == nil {
		a.connectedDevices = make(map[string]*connectedDeviceSession)
	}
	if a.staleDevices == nil {
		a.staleDevices = make(map[string]bool)
	}
	delete(a.staleDevices, res.Serial)
	a.connectedDevices[res.Serial] = &connectedDeviceSession{
		Serial:          res.Serial,
		ProxyAddress:    proxyAddr,
		Mode:            res.Mode,
		CompanionActive: companionActive,
		ConnectedAt:     time.Now(),
	}
	a.deviceMu.Unlock()
	a.ensureDeviceMonitor()

	status, stErr := a.GetDeviceConnectionStatus(res.Serial)
	if stErr != nil {
		status = &DeviceConnectionStatus{
			Serial:           res.Serial,
			ADBState:         "device",
			Connected:        true,
			ProxyAddress:     proxyAddr,
			ExpectedProxy:    proxyAddr,
			VPNActive:        res.Mode == "vpn",
			Mode:             res.Mode,
			Rooted:           res.Rooted,
			CertStatus:       res.CertStatus,
			Companion:        res.CompanionStatus,
			CompanionWarning: res.CompanionWarning,
		}
	} else if res.CompanionWarning != "" {
		status.CompanionWarning = res.CompanionWarning
	}

	a.events.Emit(EventDeviceStatus, status)
	return status, nil
}

func (a *App) DisconnectDevice(serial string) error {
	resolved := serial
	if r, err := android.GetDeviceSerial(serial); err == nil {
		resolved = r
	}

	var companionActive bool
	a.deviceMu.Lock()
	if sess, ok := a.connectedDevices[resolved]; ok {
		companionActive = sess.CompanionActive
		delete(a.connectedDevices, resolved)
	}
	delete(a.staleDevices, resolved)
	a.deviceMu.Unlock()

	err := android.Teardown(resolved)
	cleaned := err == nil
	a.events.Emit(EventDeviceDisconnected, DeviceDisconnectedEvent{
		Serial:          resolved,
		Reason:          "user_disconnect",
		CompanionActive: companionActive,
		ProxyCleaned:    cleaned,
		Message:         "Device disconnected and proxy cleared",
	})
	if st, stErr := a.GetDeviceConnectionStatus(resolved); stErr == nil {
		a.events.Emit(EventDeviceStatus, st)
	}
	return err
}

// GetDeviceConnectionStatus inspects the device's live ADB state, proxy/VPN
// routing, CA certificate store status, and Companion Guard watchdog status.
func (a *App) GetDeviceConnectionStatus(serial string) (*DeviceConnectionStatus, error) {
	devices, err := android.ListDevices()
	if err != nil {
		return nil, err
	}

	targetSerial := serial
	adbState := "disconnected"
	if targetSerial == "" {
		for _, d := range devices {
			if d.State == "device" {
				targetSerial = d.Serial
				adbState = d.State
				break
			}
		}
		if targetSerial == "" && len(devices) > 0 {
			targetSerial = devices[0].Serial
			adbState = devices[0].State
		}
	} else {
		for _, d := range devices {
			if d.Serial == targetSerial {
				adbState = d.State
				break
			}
		}
	}

	if targetSerial == "" || adbState != "device" {
		return &DeviceConnectionStatus{
			Serial:    targetSerial,
			ADBState:  adbState,
			Connected: false,
			Mode:      "none",
			CertStatus: android.CertStatus{
				Store: "none",
			},
		}, nil
	}

	certPath := filepath.Join(a.certDir, "cap-ca.crt")
	if _, statErr := os.Stat(certPath); statErr != nil {
		certPath, _, _ = proxy.EnsureCA(a.certDir)
	}

	st, err := android.GetDeviceStatus(targetSerial, certPath)
	if err != nil {
		return nil, err
	}

	expectedHost, expectedPort := a.expectedProxyHostPort()
	expectedProxy := ""
	if expectedHost != "" && expectedPort != "" {
		expectedProxy = expectedHost + ":" + expectedPort
	} else if expectedPort != "" {
		expectedProxy = ":" + expectedPort
	}

	mode := "none"
	connected := false
	proxyMismatch := false
	if st.VPNActive {
		mode = "vpn"
		connected = true
	} else if st.ProxyAddress != "" {
		localIPs := android.LocalHostIPv4s()
		if expectedHost != "" {
			localIPs = append(localIPs, expectedHost)
		}
		hasReverse := false
		if st.ProxyHost == "127.0.0.1" || strings.EqualFold(st.ProxyHost, "localhost") {
			revOut, _ := android.AdbCmd(targetSerial, "reverse", "--list")
			hasReverse = strings.Contains(revOut, "tcp:"+expectedPort)
		}
		if proxyMatchesCap(st.ProxyAddress, localIPs, expectedPort, hasReverse) {
			mode = "proxy"
			connected = true
		} else {
			proxyMismatch = true
		}
	}

	return &DeviceConnectionStatus{
		Serial:         st.Serial,
		ADBState:       st.State,
		Connected:      connected,
		ProxyAddress:   st.ProxyAddress,
		ProxyMismatch:  proxyMismatch,
		ExpectedProxy:  expectedProxy,
		VPNActive:      st.VPNActive,
		Mode:           mode,
		Rooted:         st.Rooted,
		Model:          st.Model,
		AndroidVersion: st.AndroidVersion,
		CertStatus:     st.CertStatus,
		Companion:      st.CompanionStatus,
	}, nil
}

func (a *App) expectedProxyPort() string {
	if liveAddr := a.ProxyAddr(); liveAddr != "" {
		if idx := strings.LastIndex(liveAddr, ":"); idx >= 0 && idx+1 < len(liveAddr) {
			return liveAddr[idx+1:]
		}
	}
	a.mu.Lock()
	port := a.settings["proxy_port"]
	if port == "" {
		if addr := a.settings["proxy_addr"]; addr != "" {
			if idx := strings.LastIndex(addr, ":"); idx >= 0 && idx+1 < len(addr) {
				port = addr[idx+1:]
			}
		}
	}
	a.mu.Unlock()
	if port == "" {
		return "8080"
	}
	return port
}

func (a *App) expectedProxyHostPort() (host, port string) {
	port = a.expectedProxyPort()
	if liveAddr := a.ProxyAddr(); liveAddr != "" {
		if idx := strings.LastIndex(liveAddr, ":"); idx > 0 {
			h := strings.Trim(liveAddr[:idx], "[]")
			if h != "" && h != "0.0.0.0" && h != "::" && h != "127.0.0.1" {
				host = h
			}
		}
	}
	if host == "" {
		if detected, err := android.DetectHostIP(); err == nil {
			host = detected
		}
	}
	return host, port
}

// proxyMatchesCap reports whether a device's http_proxy value actually points
// at cap's expected port on one of this host's LAN IPs (or 127.0.0.1 when an
// active `adb reverse` tunnel is present for expectedPort).
func proxyMatchesCap(proxyAddr string, localIPs []string, expectedPort string, hasADBReverse bool) bool {
	host, port := android.ParseProxySetting(proxyAddr)
	if host == "" || port == "" || expectedPort == "" || port != expectedPort {
		return false
	}
	if host == "127.0.0.1" || strings.EqualFold(host, "localhost") {
		return hasADBReverse
	}
	for _, ip := range localIPs {
		if ip != "" && host == ip {
			return true
		}
	}
	return false
}

// InstallDeviceCert installs cap's CA certificate on the selected Android
// device and returns the structured installation result.
func (a *App) InstallDeviceCert(serial string) (*android.CertInstallResult, error) {
	certPath, _, err := proxy.EnsureCA(a.certDir)
	if err != nil {
		return nil, err
	}
	res, err := android.InstallCACert(serial, certPath)
	if err != nil {
		return &res, err
	}
	if st, stErr := a.GetDeviceConnectionStatus(serial); stErr == nil {
		a.events.Emit(EventDeviceStatus, st)
	}
	return &res, nil
}

// InstallCompanionAPK installs (or upgrades) the embedded Cap Guard Companion
// APK on the selected device and grants required permissions.
func (a *App) InstallCompanionAPK(serial string) (*android.CompanionStatus, error) {
	resolved, err := android.GetDeviceSerial(serial)
	if err != nil {
		return nil, err
	}
	if err := android.InstallCompanion(resolved); err != nil {
		st := android.GetCompanionStatus(resolved)
		st.Error = err.Error()
		return &st, err
	}
	if certPath, _, caErr := proxy.EnsureCA(a.certDir); caErr == nil && certPath != "" {
		_ = android.SyncCompanionCert(resolved, certPath)
	}
	st := android.GetCompanionStatus(resolved)
	if connSt, stErr := a.GetDeviceConnectionStatus(resolved); stErr == nil {
		a.events.Emit(EventDeviceStatus, connSt)
	}
	return &st, nil
}

// GetCACertInfo returns local CA certificate metadata (path, Android hash
// filename, existence, SHA-256 fingerprint, and subject).
func (a *App) GetCACertInfo() (*CACertInfo, error) {
	certPath, _, err := proxy.EnsureCA(a.certDir)
	if err != nil {
		p := filepath.Join(a.certDir, "cap-ca.crt")
		return &CACertInfo{Path: p, Exists: false}, err
	}
	_, statErr := os.Stat(certPath)
	exists := statErr == nil
	info := &CACertInfo{
		Path:   certPath,
		Exists: exists,
	}
	if exists {
		info.Hash = android.CertHashFilename(certPath)
		info.Fingerprint = android.CertSHA256Fingerprint(certPath)
		info.Subject = android.CertSubject(certPath)
	}
	return info, nil
}

// GetCACertPEM returns the PEM-encoded local MITM CA certificate contents for
// direct export/copy without requiring ADB.
func (a *App) GetCACertPEM() (string, error) {
	certPath, _, err := proxy.EnsureCA(a.capBaseDir())
	if err != nil {
		return "", fmt.Errorf("ensure CA cert: %w", err)
	}
	data, err := os.ReadFile(certPath)
	if err != nil {
		return "", fmt.Errorf("read CA cert %s: %w", certPath, err)
	}
	return string(data), nil
}

// teardownTrackedDevices cleans up all devices actively tracked by App (e.g.
// when StopProxy is called) so no phone is left pointing at a stopped proxy.
func (a *App) teardownTrackedDevices(reason string) {
	a.deviceMu.Lock()
	sessions := make([]*connectedDeviceSession, 0, len(a.connectedDevices))
	for serial, sess := range a.connectedDevices {
		sessions = append(sessions, sess)
		delete(a.connectedDevices, serial)
	}
	a.deviceMu.Unlock()

	for _, sess := range sessions {
		err := android.Teardown(sess.Serial)
		cleaned := err == nil
		if !cleaned {
			// Device may currently be unplugged; mark stale so reconnect auto-cleans it.
			a.deviceMu.Lock()
			if a.staleDevices == nil {
				a.staleDevices = make(map[string]bool)
			}
			a.staleDevices[sess.Serial] = true
			a.deviceMu.Unlock()
			a.ensureDeviceMonitor()
		}
		a.events.Emit(EventDeviceDisconnected, DeviceDisconnectedEvent{
			Serial:          sess.Serial,
			Reason:          reason,
			CompanionActive: sess.CompanionActive,
			ProxyCleaned:    cleaned,
			Message:         "Proxy stopped — device proxy cleared",
		})
		if st, stErr := a.GetDeviceConnectionStatus(sess.Serial); stErr == nil {
			a.events.Emit(EventDeviceStatus, st)
		}
	}
}

// teardownAllDevices tears down all tracked devices plus any currently attached
// ADB devices during App.Shutdown.
func (a *App) teardownAllDevices(reason string) {
	seen := make(map[string]bool)

	a.deviceMu.Lock()
	tracked := make([]string, 0, len(a.connectedDevices))
	for serial := range a.connectedDevices {
		tracked = append(tracked, serial)
		seen[serial] = true
		delete(a.connectedDevices, serial)
	}
	a.staleDevices = make(map[string]bool)
	a.deviceMu.Unlock()

	for _, serial := range tracked {
		_ = android.Teardown(serial)
	}

	devices, _ := android.ListDevices()
	for _, d := range devices {
		if d.State != "device" || seen[d.Serial] {
			continue
		}
		_ = android.Teardown(d.Serial)
	}
	_ = reason
}

func (a *App) ensureDeviceMonitor() {
	a.deviceMu.Lock()
	if a.monitorRunning {
		a.deviceMu.Unlock()
		return
	}
	stopCh := make(chan struct{})
	a.monitorStop = stopCh
	a.monitorRunning = true
	a.deviceMu.Unlock()

	go func() {
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				if !a.pollConnectedDevices() {
					a.deviceMu.Lock()
					if a.monitorStop == stopCh {
						a.monitorRunning = false
						a.monitorStop = nil
					}
					a.deviceMu.Unlock()
					return
				}
			}
		}
	}()
}

func (a *App) stopDeviceMonitor() {
	a.deviceMu.Lock()
	stopCh := a.monitorStop
	a.monitorStop = nil
	a.monitorRunning = false
	a.deviceMu.Unlock()
	if stopCh != nil {
		close(stopCh)
	}
}

// pollConnectedDevices checks ADB presence for tracked/stale devices and returns
// false when there is nothing left to monitor.
func (a *App) pollConnectedDevices() bool {
	a.deviceMu.Lock()
	if len(a.connectedDevices) == 0 && len(a.staleDevices) == 0 {
		a.deviceMu.Unlock()
		return false
	}
	connectedCopy := make(map[string]*connectedDeviceSession, len(a.connectedDevices))
	for k, v := range a.connectedDevices {
		connectedCopy[k] = v
	}
	staleCopy := make([]string, 0, len(a.staleDevices))
	for k := range a.staleDevices {
		staleCopy = append(staleCopy, k)
	}
	a.deviceMu.Unlock()

	devices, err := android.ListDevices()
	if err != nil {
		return true
	}
	stateBySerial := make(map[string]string, len(devices))
	for _, d := range devices {
		stateBySerial[d.Serial] = d.State
	}

	// Detect unexpected ADB disconnects for active sessions
	for serial, sess := range connectedCopy {
		st, present := stateBySerial[serial]
		if !present || st != "device" {
			adbState := "disconnected"
			if present {
				adbState = st
			}
			a.deviceMu.Lock()
			delete(a.connectedDevices, serial)
			if a.staleDevices == nil {
				a.staleDevices = make(map[string]bool)
			}
			a.staleDevices[serial] = true
			a.deviceMu.Unlock()

			msg := "Android device disconnected over ADB"
			if sess.CompanionActive {
				msg = "Android device disconnected — Cap Guard on device will automatically clear proxy and restore network"
			}
			a.events.Emit(EventDeviceDisconnected, DeviceDisconnectedEvent{
				Serial:          serial,
				Reason:          "adb_disconnected",
				CompanionActive: sess.CompanionActive,
				ProxyCleaned:    false,
				Message:         msg,
			})
			a.events.Emit(EventDeviceStatus, &DeviceConnectionStatus{
				Serial:    serial,
				ADBState:  adbState,
				Connected: false,
				Mode:      "none",
				CertStatus: android.CertStatus{
					Store: "none",
				},
			})
		}
	}

	// Auto-clean stale proxy if a previously disconnected device reconnects while proxy is stopped
	for _, serial := range staleCopy {
		if stateBySerial[serial] != "device" {
			continue
		}
		a.deviceMu.Lock()
		delete(a.staleDevices, serial)
		a.deviceMu.Unlock()

		if a.IsProxyRunning() {
			continue
		}
		proxySetting, _ := android.AdbShell(serial, "settings get global http_proxy")
		host, _ := android.ParseProxySetting(proxySetting)
		psOut, _ := android.AdbShell(serial, "pidof cap-redir 2>/dev/null || true")
		if host != "" || strings.TrimSpace(psOut) != "" {
			if err := android.Teardown(serial); err == nil {
				a.events.Emit(EventDeviceDisconnected, DeviceDisconnectedEvent{
					Serial:       serial,
					Reason:       "reconnect_cleanup",
					ProxyCleaned: true,
					Message:      "Stale proxy detected on reconnected device and cleared automatically",
				})
				if connSt, stErr := a.GetDeviceConnectionStatus(serial); stErr == nil {
					a.events.Emit(EventDeviceStatus, connSt)
				}
			}
		}
	}

	a.deviceMu.Lock()
	keepRunning := len(a.connectedDevices) > 0 || len(a.staleDevices) > 0
	a.deviceMu.Unlock()
	return keepRunning
}

func (a *App) ConnectWiFiADB(ipPort string) (string, error) {
	if ipPort == "" {
		return "", fmt.Errorf("IP:PORT required")
	}
	return android.AdbCmd("", "connect", ipPort)
}

func (a *App) DisconnectWiFiADB(ipPort string) (string, error) {
	return android.AdbCmd("", "disconnect", ipPort)
}

type AppInfo struct {
	Package string `json:"package"`
	Name    string `json:"name"`
}

func (a *App) ListApps(serial string) ([]AppInfo, error) {
	out, err := android.AdbShell(serial, "pm list packages -3")
	if err != nil {
		return nil, err
	}
	var apps []AppInfo
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "package:") {
			pkg := strings.TrimPrefix(line, "package:")
			apps = append(apps, AppInfo{Package: pkg, Name: pkg})
		}
	}
	return apps, nil
}

func (a *App) LaunchApp(serial, packageName string) error {
	_, err := android.AdbShell(serial, fmt.Sprintf("monkey -p %s -c android.intent.category.LAUNCHER 1", packageName))
	return err
}

// ==================== Device Environment ====================

type DeviceEnv struct {
	Model       string `json:"model"`
	Brand       string `json:"brand"`
	Android     string `json:"android"`
	SDK         string `json:"sdk"`
	CPU         string `json:"cpu"`
	RAM         string `json:"ram"`
	Screen      string `json:"screen"`
	Kernel      string `json:"kernel"`
	Battery     string `json:"battery"`
	Rooted      bool   `json:"rooted"`
	RootMethod  string `json:"root_method"`
	Magisk      string `json:"magisk"`
	MagiskVer   string `json:"magisk_ver"`
	KernelSU    bool   `json:"kernelsu"`
	KernelSUVer string `json:"kernelsu_ver"`
	Zygisk      bool   `json:"zygisk"`
	LSPosed     bool   `json:"lsposed"`
	LSPosedVer  string `json:"lsposed_ver"`
	SELinux     string `json:"selinux"`
	Integrity   string `json:"integrity"`
	Fingerprint string `json:"fingerprint"`
}

func (a *App) GetDeviceEnv(serial string) (*DeviceEnv, error) {
	baseScript := strings.Join([]string{
		`echo "MODEL=$(getprop ro.product.model)"`,
		`echo "BRAND=$(getprop ro.product.brand)"`,
		`echo "ANDROID=$(getprop ro.build.version.release)"`,
		`echo "SDK=$(getprop ro.build.version.sdk)"`,
		`echo "CPU=$(getprop ro.product.cpu.abi)"`,
		`echo "KERNEL=$(uname -r)"`,
		`echo "FINGERPRINT=$(getprop ro.build.fingerprint)"`,
		`echo "WM_SIZE=$(wm size 2>/dev/null | tail -n 1)"`,
		`echo "MEMTOTAL=$(head -n 1 /proc/meminfo 2>/dev/null)"`,
		`echo "BATTERY=$(dumpsys battery 2>/dev/null | grep -m1 level)"`,
		`_ID=$(id 2>/dev/null || true); case "$_ID" in *uid=0*) echo "ROOT=$_ID" ;; *) echo "ROOT=$(su -c id 2>/dev/null || su 0 id 2>/dev/null || true)" ;; esac`,
		`echo "KSUD=$(ksud --version 2>/dev/null || true)"`,
		`echo "KSU_MOD=$(ls /data/adb/modules/.kernelsu 2>/dev/null || true)"`,
		`echo "ZYGISK_PROP=$(getprop persist.magisk.zygisk)"`,
		`echo "LSPD_PKG=$(pm list packages 2>/dev/null | grep -m1 lspd || true)"`,
		`echo "SELINUX=$(getenforce 2>/dev/null || true)"`,
		`echo "GMS=$(dumpsys package com.google.android.gms 2>/dev/null | grep -m1 versionName || true)"`,
		`echo "VBOOT=$(getprop ro.boot.verifiedbootstate)"`,
	}, "; ")

	baseOut, err := android.AdbShell(serial, baseScript)
	if err != nil && strings.TrimSpace(baseOut) == "" {
		return nil, err
	}

	rootOut := ""
	if strings.Contains(baseOut, "uid=0") {
		rootScript := strings.Join([]string{
			`echo "MAGISK_V=$(magisk -v 2>/dev/null || true)"`,
			`echo "MAGISK_DIR=$(ls /data/adb/magisk/ 2>/dev/null | head -n 1 || true)"`,
			`echo "KSU_DIR=$(ls /data/adb/ksu/ 2>/dev/null | head -n 1 || true)"`,
			`echo "ZYGISK_MOD=$(ls /data/adb/modules/zygisksu /data/adb/modules/zygisk* 2>/dev/null | head -n 1 || true)"`,
			`echo "LSPD_DIR=$(ls /data/adb/lspd/ /data/adb/modules/lsposed* 2>/dev/null | head -n 1 || true)"`,
			`echo "LSPD_VER=$(cat /data/adb/lspd/manager/version 2>/dev/null || true)"`,
		}, "; ")
		rootOut, _ = android.SuShell(serial, rootScript)
	}

	return parseDeviceEnvOutput(baseOut, rootOut), nil
}

func parseDeviceEnvOutput(baseOut, rootOut string) *DeviceEnv {
	kv := make(map[string]string, 24)
	for _, block := range []string{baseOut, rootOut} {
		for _, line := range strings.Split(block, "\n") {
			line = strings.TrimSpace(line)
			if idx := strings.IndexByte(line, '='); idx > 0 {
				kv[line[:idx]] = strings.TrimSpace(line[idx+1:])
			}
		}
	}

	env := &DeviceEnv{
		Model:       kv["MODEL"],
		Brand:       kv["BRAND"],
		Android:     kv["ANDROID"],
		SDK:         kv["SDK"],
		CPU:         kv["CPU"],
		Kernel:      kv["KERNEL"],
		Fingerprint: kv["FINGERPRINT"],
		SELinux:     kv["SELINUX"],
		Magisk:      "not found",
	}

	// Screen
	screenStr := kv["WM_SIZE"]
	if idx := strings.Index(screenStr, ": "); idx >= 0 {
		screenStr = strings.TrimSpace(screenStr[idx+2:])
	}
	env.Screen = screenStr

	// RAM
	memInfo := kv["MEMTOTAL"]
	if strings.Contains(memInfo, "MemTotal") {
		parts := strings.Fields(memInfo)
		if len(parts) >= 2 {
			kb := 0
			fmt.Sscanf(parts[1], "%d", &kb)
			env.RAM = fmt.Sprintf("%.1f GB", float64(kb)/1048576.0)
		}
	}

	// Battery
	battInfo := kv["BATTERY"]
	if strings.Contains(battInfo, "level") {
		parts := strings.Split(battInfo, ":")
		if len(parts) >= 2 {
			env.Battery = strings.TrimSpace(parts[1]) + "%"
		}
	}

	// Root check
	env.Rooted = strings.Contains(kv["ROOT"], "uid=0")
	if env.Rooted {
		env.RootMethod = "su"
	}

	// Magisk
	magiskVer := kv["MAGISK_V"]
	if magiskVer != "" && !strings.Contains(magiskVer, "not found") && !strings.Contains(magiskVer, "error") {
		env.Magisk = "installed"
		env.MagiskVer = magiskVer
		env.RootMethod = "Magisk"
	} else if dir := kv["MAGISK_DIR"]; dir != "" && !strings.Contains(dir, "No such") {
		env.Magisk = "installed"
		env.RootMethod = "Magisk"
	}

	// KernelSU
	if ksuVer := kv["KSUD"]; ksuVer != "" && !strings.Contains(ksuVer, "not found") {
		env.KernelSU = true
		env.KernelSUVer = ksuVer
		if env.RootMethod == "su" {
			env.RootMethod = "KernelSU"
		}
	} else if dir := kv["KSU_DIR"]; dir != "" && !strings.Contains(dir, "No such") {
		env.KernelSU = true
		env.RootMethod = "KernelSU"
	} else if mod := kv["KSU_MOD"]; mod != "" && !strings.Contains(mod, "No such") {
		env.KernelSU = true
	}

	// Zygisk
	if kv["ZYGISK_PROP"] == "1" {
		env.Zygisk = true
	} else if mod := kv["ZYGISK_MOD"]; mod != "" && !strings.Contains(mod, "No such") {
		env.Zygisk = true
	}

	// LSPosed
	if strings.Contains(kv["LSPD_PKG"], "lspd") {
		env.LSPosed = true
	} else if dir := kv["LSPD_DIR"]; dir != "" && !strings.Contains(dir, "No such") {
		env.LSPosed = true
	}
	if env.LSPosed {
		env.LSPosedVer = kv["LSPD_VER"]
	}

	// Google Play Integrity (basic check)
	if gmsVer := kv["GMS"]; strings.Contains(gmsVer, "versionName") {
		parts := strings.Split(gmsVer, "=")
		if len(parts) >= 2 {
			env.Integrity = "GMS " + strings.TrimSpace(parts[1])
		}
	}
	if vboot := kv["VBOOT"]; vboot != "" {
		env.Integrity += " | boot=" + vboot
	}

	return env
}

// ==================== RE Tools ====================

type AppDetail struct {
	Package     string   `json:"package"`
	Version     string   `json:"version"`
	TargetSDK   string   `json:"target_sdk"`
	MinSDK      string   `json:"min_sdk"`
	Permissions []string `json:"permissions"`
	Activities  []string `json:"activities"`
	Services    []string `json:"services"`
	Receivers   []string `json:"receivers"`
	NativeLibs  []string `json:"native_libs"`
	APKPath     string   `json:"apk_path"`
	DataDir     string   `json:"data_dir"`
	UID         string   `json:"uid"`
	Debuggable  bool     `json:"debuggable"`
}

func (a *App) InspectApp(serial, pkg string) (*AppDetail, error) {
	shell := func(cmd string) string {
		out, _ := android.AdbShell(serial, cmd)
		return out
	}

	dump := shell(fmt.Sprintf("dumpsys package %s", pkg))
	detail := &AppDetail{Package: pkg}

	for _, line := range strings.Split(dump, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "versionName=") {
			detail.Version = strings.TrimPrefix(line, "versionName=")
		} else if strings.HasPrefix(line, "targetSdk=") {
			detail.TargetSDK = strings.TrimPrefix(line, "targetSdk=")
		} else if strings.HasPrefix(line, "minSdk=") {
			detail.MinSDK = strings.TrimPrefix(line, "minSdk=")
		} else if strings.HasPrefix(line, "codePath=") {
			detail.APKPath = strings.TrimPrefix(line, "codePath=")
		} else if strings.HasPrefix(line, "dataDir=") {
			detail.DataDir = strings.TrimPrefix(line, "dataDir=")
		} else if strings.HasPrefix(line, "userId=") {
			detail.UID = strings.TrimPrefix(line, "userId=")
		} else if strings.Contains(line, "android.permission.") {
			perm := line
			if idx := strings.Index(perm, "android.permission."); idx >= 0 {
				perm = perm[idx:]
				if spIdx := strings.IndexAny(perm, " :"); spIdx > 0 {
					perm = perm[:spIdx]
				}
				detail.Permissions = append(detail.Permissions, perm)
			}
		} else if strings.Contains(line, "flags=") && strings.Contains(line, "DEBUGGABLE") {
			detail.Debuggable = true
		}
	}

	// Activities
	actDump := shell(fmt.Sprintf("cmd package query-activities --brief %s 2>/dev/null || dumpsys package %s | grep -A1 'Activity Resolver'", pkg, pkg))
	for _, line := range strings.Split(actDump, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, pkg) && strings.Contains(line, "/") {
			detail.Activities = append(detail.Activities, line)
		}
	}

	// Services
	svcDump := shell(fmt.Sprintf("dumpsys package %s | grep '%s' | grep -i service", pkg, pkg))
	for _, line := range strings.Split(svcDump, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, pkg) && len(line) > 5 {
			detail.Services = append(detail.Services, line)
		}
	}

	// Native libs
	libDump := shell(fmt.Sprintf("ls %s/lib/arm64/ 2>/dev/null || ls %s/lib/arm/ 2>/dev/null", detail.APKPath, detail.APKPath))
	for _, line := range strings.Split(libDump, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasSuffix(line, ".so") {
			detail.NativeLibs = append(detail.NativeLibs, line)
		}
	}

	return detail, nil
}

type ProcessInfo struct {
	PID  string `json:"pid"`
	Name string `json:"name"`
	User string `json:"user"`
}

func (a *App) ListProcesses(serial string) ([]ProcessInfo, error) {
	out, err := android.AdbShell(serial, "ps -A -o PID,USER,NAME 2>/dev/null || ps")
	if err != nil {
		return nil, err
	}
	var procs []ProcessInfo
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 3 && fields[0] != "PID" {
			procs = append(procs, ProcessInfo{PID: fields[0], User: fields[1], Name: fields[2]})
		}
	}
	return procs, nil
}

func (a *App) PullAPK(serial, pkg string) (string, error) {
	pathOut, _ := android.AdbShell(serial, fmt.Sprintf("pm path %s", pkg))
	apkPath := ""
	for _, line := range strings.Split(pathOut, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "package:") {
			apkPath = strings.TrimPrefix(strings.TrimSpace(line), "package:")
			break
		}
	}
	if apkPath == "" {
		return "", fmt.Errorf("package %s not found", pkg)
	}

	localDir := filepath.Join(a.certDir, "apks")
	os.MkdirAll(localDir, 0755)
	localPath := filepath.Join(localDir, pkg+".apk")

	if _, err := android.AdbCmd(serial, "pull", apkPath, localPath); err != nil {
		return "", err
	}
	return localPath, nil
}

func (a *App) RunLogcat(serial, filter string, lines int) (string, error) {
	if lines <= 0 {
		lines = 100
	}
	cmd := fmt.Sprintf("logcat -d -t %d", lines)
	if filter != "" {
		cmd += " -s " + filter
	}
	return android.AdbShell(serial, cmd)
}

// ==================== Deep Trace ====================

const maxTraceLogEntries = 300

type TraceStageState struct {
	Stage      string `json:"stage"`
	StageIndex int    `json:"stage_index"`
	Status     string `json:"status"` // "pending" | "running" | "ok" | "skip" | "error" | "cancelled"
	Detail     string `json:"detail"`
	DurationMs int64  `json:"duration_ms"`
}

type TraceLogEntry struct {
	TimestampMs int64  `json:"timestamp_ms"`
	ElapsedMs   int64  `json:"elapsed_ms"`
	Stage       string `json:"stage"`
	Status      string `json:"status"`
	Percent     int    `json:"percent"`
	Detail      string `json:"detail"`
}

type TraceMatchCounts struct {
	DexMatches    int `json:"dex_matches"`
	JavaMatches   int `json:"java_matches"`
	NativeMatches int `json:"native_matches"`
	GraphEdges    int `json:"graph_edges"`
}

type DeepTraceState struct {
	Running      bool                  `json:"running"`
	RunID        string                `json:"run_id"`
	FlowID       string                `json:"flow_id"`
	Package      string                `json:"package"`
	APKPath      string                `json:"apk_path,omitempty"`
	ForceRefresh bool                  `json:"force_refresh"`
	Status       string                `json:"status"` // "idle" | "running" | "done" | "error" | "cancelled"
	Percent      int                   `json:"percent"`
	CurrentStage string                `json:"current_stage"`
	StageIndex   int                   `json:"stage_index"`
	TotalStages  int                   `json:"total_stages"`
	Detail       string                `json:"detail"`
	Stages       []TraceStageState     `json:"stages"`
	Logs         []TraceLogEntry       `json:"logs"`
	Counts       TraceMatchCounts      `json:"counts"`
	Result       *captrace.TraceResult `json:"result,omitempty"`
	Error        string                `json:"error,omitempty"`
	StartedAtMs  int64                 `json:"started_at_ms"`
	ElapsedMs    int64                 `json:"elapsed_ms"`
}

type TraceProgressPayload struct {
	RunID         string               `json:"run_id"`
	FlowID        string               `json:"flow_id"`
	Package       string               `json:"package"`
	Stage         string               `json:"stage"`
	StageIndex    int                  `json:"stage_index"`
	TotalStages   int                  `json:"total_stages"`
	Percent       int                  `json:"percent"`
	Status        string               `json:"status"`
	Detail        string               `json:"detail"`
	DurationMs    int64                `json:"duration_ms"`
	ElapsedMs     int64                `json:"elapsed_ms"`
	DexMatches    int                  `json:"dex_matches"`
	JavaMatches   int                  `json:"java_matches"`
	NativeMatches int                  `json:"native_matches"`
	GraphEdges    int                  `json:"graph_edges"`
	Step          *captrace.StepResult `json:"step,omitempty"`
}

type TraceDonePayload struct {
	RunID     string                `json:"run_id"`
	FlowID    string                `json:"flow_id"`
	Package   string                `json:"package"`
	ElapsedMs int64                 `json:"elapsed_ms"`
	Counts    TraceMatchCounts      `json:"counts"`
	Result    *captrace.TraceResult `json:"result"`
}

type TraceErrorPayload struct {
	RunID     string `json:"run_id"`
	FlowID    string `json:"flow_id"`
	Package   string `json:"package"`
	Cancelled bool   `json:"cancelled"`
	ElapsedMs int64  `json:"elapsed_ms"`
	Error     string `json:"error"`
}

func defaultTraceStages() []TraceStageState {
	order := []string{
		captrace.StagePreflight,
		captrace.StageAPKPull,
		captrace.StageAPKInspect,
		captrace.StageDEXSearch,
		captrace.StageJadxDecompile,
		captrace.StageJavaSearch,
		captrace.StageNative,
		captrace.StageGraphBuild,
	}
	stages := make([]TraceStageState, len(order))
	for i, name := range order {
		stages[i] = TraceStageState{
			Stage:      name,
			StageIndex: i + 1,
			Status:     "pending",
		}
	}
	return stages
}

func cloneDeepTraceState(st *DeepTraceState) *DeepTraceState {
	if st == nil {
		return &DeepTraceState{
			Status:      "idle",
			TotalStages: captrace.TotalPipelineStages,
			Stages:      defaultTraceStages(),
			Logs:        []TraceLogEntry{},
		}
	}
	cp := *st
	cp.Stages = make([]TraceStageState, len(st.Stages))
	copy(cp.Stages, st.Stages)
	cp.Logs = make([]TraceLogEntry, len(st.Logs))
	copy(cp.Logs, st.Logs)
	if cp.Running && cp.StartedAtMs > 0 {
		cp.ElapsedMs = time.Now().UnixMilli() - cp.StartedAtMs
		if cp.ElapsedMs < 0 {
			cp.ElapsedMs = 0
		}
	}
	return &cp
}

func (a *App) applyTraceProgress(runID string, ev captrace.ProgressEvent) (TraceProgressPayload, bool) {
	nowMs := time.Now().UnixMilli()

	a.traceMu.Lock()
	defer a.traceMu.Unlock()

	if a.traceState == nil || a.traceState.RunID != runID {
		return TraceProgressPayload{}, false
	}

	st := a.traceState
	elapsed := nowMs - st.StartedAtMs
	if elapsed < 0 {
		elapsed = 0
	}
	st.ElapsedMs = elapsed
	if ev.Percent >= st.Percent || ev.Status == "error" || ev.Status == "cancelled" {
		st.Percent = ev.Percent
	}
	if ev.Stage != "" {
		st.CurrentStage = ev.Stage
	}
	if ev.StageIndex > 0 {
		st.StageIndex = ev.StageIndex
	}
	if ev.TotalStages > 0 {
		st.TotalStages = ev.TotalStages
	}
	if ev.Detail != "" {
		st.Detail = ev.Detail
	}

	for i := range st.Stages {
		if st.Stages[i].Stage == ev.Stage {
			if ev.Status != "" {
				st.Stages[i].Status = ev.Status
			}
			if ev.Detail != "" {
				st.Stages[i].Detail = ev.Detail
			}
			if ev.DurationMs > 0 {
				st.Stages[i].DurationMs = ev.DurationMs
			}
			break
		}
	}

	if ev.DexMatches > st.Counts.DexMatches {
		st.Counts.DexMatches = ev.DexMatches
	}
	if ev.JavaMatches > st.Counts.JavaMatches {
		st.Counts.JavaMatches = ev.JavaMatches
	}
	if ev.NativeMatches > st.Counts.NativeMatches {
		st.Counts.NativeMatches = ev.NativeMatches
	}
	if ev.GraphEdges > st.Counts.GraphEdges {
		st.Counts.GraphEdges = ev.GraphEdges
	}

	if ev.Detail != "" {
		st.Logs = append(st.Logs, TraceLogEntry{
			TimestampMs: nowMs,
			ElapsedMs:   elapsed,
			Stage:       ev.Stage,
			Status:      ev.Status,
			Percent:     st.Percent,
			Detail:      ev.Detail,
		})
		if len(st.Logs) > maxTraceLogEntries {
			st.Logs = st.Logs[len(st.Logs)-maxTraceLogEntries:]
		}
	}

	payload := TraceProgressPayload{
		RunID:         runID,
		FlowID:        st.FlowID,
		Package:       st.Package,
		Stage:         ev.Stage,
		StageIndex:    ev.StageIndex,
		TotalStages:   st.TotalStages,
		Percent:       st.Percent,
		Status:        ev.Status,
		Detail:        ev.Detail,
		DurationMs:    ev.DurationMs,
		ElapsedMs:     elapsed,
		DexMatches:    st.Counts.DexMatches,
		JavaMatches:   st.Counts.JavaMatches,
		NativeMatches: st.Counts.NativeMatches,
		GraphEdges:    st.Counts.GraphEdges,
		Step:          ev.Step,
	}
	return payload, true
}

func (a *App) buildTraceOptions(packageName, apkPath string, forceRefresh bool) captrace.Options {
	apkPath = strings.TrimSpace(apkPath)
	packageName = strings.TrimSpace(packageName)

	serial := ""
	if apkPath == "" {
		devices, _ := android.ListDevices()
		for _, d := range devices {
			if d.State == "device" {
				serial = d.Serial
				break
			}
		}
		if serial == "" && len(devices) > 0 {
			serial = devices[0].Serial
		}
	}

	dirKey := packageName
	if dirKey == "" && apkPath != "" {
		dirKey = strings.TrimSuffix(filepath.Base(apkPath), filepath.Ext(apkPath))
	}
	if dirKey == "" {
		dirKey = "default"
	}

	return captrace.Options{
		Serial:       serial,
		APKPath:      apkPath,
		OutputDir:    filepath.Join(a.certDir, "trace", dirKey),
		Package:      packageName,
		ForceRefresh: forceRefresh,
	}
}

// StartDeepTrace begins an asynchronous, cancellable DeepTrace run and emits
// live `trace:progress`, `trace:done`, and `trace:error` Wails events while
// persisting state on App so switching tabs never loses progress or results.
func (a *App) StartDeepTrace(flowID, packageName, apkPath string, forceRefresh bool) (string, error) {
	flowID = strings.TrimSpace(flowID)
	packageName = strings.TrimSpace(packageName)
	apkPath = strings.TrimSpace(apkPath)

	if flowID == "" {
		return "", fmt.Errorf("flow ID is required")
	}
	if packageName == "" && apkPath == "" {
		return "", fmt.Errorf("package name or local APK path is required")
	}
	if a.store == nil {
		return "", fmt.Errorf("flow store unavailable")
	}
	f, err := a.store.GetFlow(flowID)
	if err != nil {
		return "", err
	}

	runID := fmt.Sprintf("trace-%d", time.Now().UnixNano())
	startedAt := time.Now().UnixMilli()
	ctx, cancel := context.WithCancel(context.Background())

	a.traceMu.Lock()
	if a.traceState != nil && a.traceState.Running {
		a.traceMu.Unlock()
		cancel()
		return "", fmt.Errorf("a DeepTrace run (%s) is already in progress", a.traceState.RunID)
	}
	a.traceCancel = cancel
	a.traceState = &DeepTraceState{
		Running:      true,
		RunID:        runID,
		FlowID:       flowID,
		Package:      packageName,
		APKPath:      apkPath,
		ForceRefresh: forceRefresh,
		Status:       "running",
		Percent:      0,
		CurrentStage: captrace.StagePreflight,
		StageIndex:   1,
		TotalStages:  captrace.TotalPipelineStages,
		Detail:       "Starting DeepTrace...",
		Stages:       defaultTraceStages(),
		Logs:         make([]TraceLogEntry, 0, 64),
		StartedAtMs:  startedAt,
	}
	a.traceMu.Unlock()

	go func() {
		defer cancel()
		opts := a.buildTraceOptions(packageName, apkPath, forceRefresh)
		result, traceErr := captrace.TraceContext(ctx, f, opts, func(ev captrace.ProgressEvent) {
			if payload, ok := a.applyTraceProgress(runID, ev); ok {
				a.events.Emit(EventTraceProgress, payload)
			}
		})

		finishedMs := time.Now().UnixMilli()
		cancelled := ctx.Err() != nil || errors.Is(traceErr, context.Canceled)

		a.traceMu.Lock()
		st := a.traceState
		active := st != nil && st.RunID == runID
		var elapsed int64
		var counts TraceMatchCounts
		if active {
			st.Running = false
			elapsed = finishedMs - st.StartedAtMs
			if elapsed < 0 {
				elapsed = 0
			}
			st.ElapsedMs = elapsed
			a.traceCancel = nil

			if cancelled {
				st.Status = "cancelled"
				st.Error = "trace cancelled"
				st.Detail = "Trace cancelled"
				for i := range st.Stages {
					if st.Stages[i].Status == "running" {
						st.Stages[i].Status = "cancelled"
					}
				}
			} else if traceErr != nil {
				st.Status = "error"
				st.Error = traceErr.Error()
				st.Detail = traceErr.Error()
				for i := range st.Stages {
					if st.Stages[i].Status == "running" {
						st.Stages[i].Status = "error"
					}
				}
			} else {
				st.Status = "done"
				st.Percent = 100
				st.CurrentStage = captrace.StageDone
				st.StageIndex = st.TotalStages
				st.Result = result
				if result != nil {
					if len(result.DexStrings) > st.Counts.DexMatches {
						st.Counts.DexMatches = len(result.DexStrings)
					}
					if len(result.JavaTrace) > st.Counts.JavaMatches {
						st.Counts.JavaMatches = len(result.JavaTrace)
					}
					if len(result.NativeTrace) > st.Counts.NativeMatches {
						st.Counts.NativeMatches = len(result.NativeTrace)
					}
					if len(result.CallGraph) > st.Counts.GraphEdges {
						st.Counts.GraphEdges = len(result.CallGraph)
					}
				}
				counts = st.Counts
			}
		}
		a.traceMu.Unlock()

		if !active {
			return
		}
		if cancelled {
			a.events.Emit(EventTraceError, TraceErrorPayload{
				RunID:     runID,
				FlowID:    flowID,
				Package:   packageName,
				Cancelled: true,
				ElapsedMs: elapsed,
				Error:     "trace cancelled",
			})
			return
		}
		if traceErr != nil {
			a.events.Emit(EventTraceError, TraceErrorPayload{
				RunID:     runID,
				FlowID:    flowID,
				Package:   packageName,
				Cancelled: false,
				ElapsedMs: elapsed,
				Error:     traceErr.Error(),
			})
			a.NotifyTaskEvent(notify.TaskEvent{
				Event:      notify.EventDeepTraceComplete,
				Severity:   notify.SeverityError,
				Title:      fmt.Sprintf("DeepTrace Failed: %s", packageName),
				Summary:    traceErr.Error(),
				TaskID:     runID,
				DurationMs: elapsed,
				Fields: map[string]string{
					"package": packageName,
					"flow_id": flowID,
				},
			})
			return
		}
		a.events.Emit(EventTraceDone, TraceDonePayload{
			RunID:     runID,
			FlowID:    flowID,
			Package:   packageName,
			ElapsedMs: elapsed,
			Counts:    counts,
			Result:    result,
		})
		a.NotifyTaskEvent(notify.TaskEvent{
			Event:      notify.EventDeepTraceComplete,
			Severity:   notify.SeveritySuccess,
			Title:      fmt.Sprintf("DeepTrace Complete: %s", packageName),
			Summary:    fmt.Sprintf("Matched %d DEX strings, %d Java methods, %d native symbols, %d graph edges.", counts.DexMatches, counts.JavaMatches, counts.NativeMatches, counts.GraphEdges),
			TaskID:     runID,
			DurationMs: elapsed,
			Progress:   100,
			Fields: map[string]string{
				"package": packageName,
				"flow_id": flowID,
			},
		})
	}()

	return runID, nil
}

// CancelDeepTrace immediately cancels any running DeepTrace job (killing
// in-flight adb pull / jadx / r2 subprocesses). Safe to call when idle.
func (a *App) CancelDeepTrace() error {
	a.traceMu.Lock()
	cancel := a.traceCancel
	a.traceMu.Unlock()
	if cancel != nil {
		cancel()
	}
	return nil
}

// GetDeepTraceState returns a thread-safe snapshot of the current or most
// recent DeepTrace run so switching GUI tabs restores live progress or results.
func (a *App) GetDeepTraceState() *DeepTraceState {
	a.traceMu.Lock()
	defer a.traceMu.Unlock()
	return cloneDeepTraceState(a.traceState)
}

// GetTraceToolsStatus probes local availability & versions of adb, jadx, and r2.
func (a *App) GetTraceToolsStatus() captrace.ToolsStatus {
	return captrace.CheckTools(captrace.Options{})
}

func (a *App) DeepTrace(flowID, packageName string) (*captrace.TraceResult, error) {
	f, err := a.store.GetFlow(flowID)
	if err != nil {
		return nil, err
	}

	runID := fmt.Sprintf("trace-sync-%d", time.Now().UnixNano())
	startedAt := time.Now().UnixMilli()
	opts := a.buildTraceOptions(packageName, "", false)

	return captrace.TraceContext(context.Background(), f, opts, func(ev captrace.ProgressEvent) {
		elapsed := time.Now().UnixMilli() - startedAt
		if elapsed < 0 {
			elapsed = 0
		}
		a.events.Emit(EventTraceProgress, TraceProgressPayload{
			RunID:         runID,
			FlowID:        flowID,
			Package:       packageName,
			Stage:         ev.Stage,
			StageIndex:    ev.StageIndex,
			TotalStages:   ev.TotalStages,
			Percent:       ev.Percent,
			Status:        ev.Status,
			Detail:        ev.Detail,
			DurationMs:    ev.DurationMs,
			ElapsedMs:     elapsed,
			DexMatches:    ev.DexMatches,
			JavaMatches:   ev.JavaMatches,
			NativeMatches: ev.NativeMatches,
			GraphEdges:    ev.GraphEdges,
			Step:          ev.Step,
		})
	})
}

func (a *App) GetTraceMermaid(flowID, packageName string) (string, error) {
	cleanFlowID := strings.TrimSpace(flowID)
	cleanPkg := strings.TrimSpace(packageName)

	// Reuse cached DeepTrace result when available instead of blindly
	// re-running synchronous DeepTrace() on every Mermaid export click.
	a.traceMu.Lock()
	if st := a.traceState; st != nil && st.Result != nil && strings.TrimSpace(st.Result.Mermaid) != "" {
		flowMatches := cleanFlowID == "" || strings.EqualFold(strings.TrimSpace(st.FlowID), cleanFlowID)
		pkgMatches := cleanPkg == "" ||
			strings.EqualFold(strings.TrimSpace(st.Package), cleanPkg) ||
			strings.EqualFold(strings.TrimSpace(st.Result.Package), cleanPkg)
		if flowMatches && pkgMatches {
			mermaid := st.Result.Mermaid
			a.traceMu.Unlock()
			return mermaid, nil
		}
	}
	a.traceMu.Unlock()

	result, err := a.DeepTrace(cleanFlowID, cleanPkg)
	if err != nil {
		return "", err
	}
	if result != nil {
		a.traceMu.Lock()
		if a.traceState == nil || !a.traceState.Running {
			a.traceState = &DeepTraceState{
				RunID:       fmt.Sprintf("trace-cached-%d", time.Now().UnixNano()),
				FlowID:      cleanFlowID,
				Package:     firstNonEmpty(cleanPkg, result.Package),
				Status:      "done",
				Running:     false,
				Percent:     100,
				StartedAtMs: time.Now().UnixMilli(),
				Result:      result,
			}
		}
		a.traceMu.Unlock()
		return result.Mermaid, nil
	}
	return "", nil
}

// ==================== Device Screen ====================

func qualityToMaxSize(quality int) int {
	if quality <= 0 {
		quality = screen.DefaultQuality
	}
	switch {
	case quality > 80:
		return 720
	case quality > 60:
		return 540
	case quality > 40:
		return 400
	default:
		return 320
	}
}

// StartScreenStream starts a zero-jank loopback MJPEG HTTP stream for the
// selected Android device. engine accepts "auto" (default: prefers scrcpy when
// deployed + ffmpeg available, else fast), "scrcpy", or "fast". Any previously
// active stream is cleanly stopped before starting the new session.
func (a *App) StartScreenStream(serial, engine string, quality, fps int) (*ScreenStreamInfo, error) {
	resolved, err := android.GetDeviceSerial(serial)
	if err != nil {
		return nil, err
	}
	serial = resolved

	// Stop any prior stream cleanly before opening a new one.
	_ = a.StopScreenStream()

	if quality <= 0 {
		quality = screen.DefaultQuality
	}
	maxSize := qualityToMaxSize(quality)

	srv, err := screen.StartMJPEGServer(screen.MJPEGConfig{
		Serial:  serial,
		Engine:  engine,
		MaxSize: maxSize,
		Quality: quality,
		FPS:     fps,
	})
	if err != nil {
		return nil, err
	}

	// Fetch native display dimensions so frontend touch/swipe coordinates map
	// accurately onto `input tap` / `input swipe`.
	nativeW, nativeH := 0, 0
	if dims, dimErr := a.GetScreenSize(serial); dimErr == nil && len(dims) == 2 {
		nativeW, nativeH = dims[0], dims[1]
		srv.SetDimensions(nativeW, nativeH)
	}

	a.screenMu.Lock()
	old := a.screenStream
	a.screenStream = srv
	a.screenMu.Unlock()
	if old != nil && old != srv {
		old.Stop()
	}

	info := srv.Info()
	w, h := info.Width, info.Height
	if nativeW > 0 && nativeH > 0 {
		w, h = nativeW, nativeH
	}

	return &ScreenStreamInfo{
		URL:             info.URL,
		Engine:          info.Engine,
		RequestedEngine: info.RequestedEngine,
		Width:           w,
		Height:          h,
		ScrcpyReady:     info.ScrcpyReady,
		FallbackReason:  info.FallbackReason,
	}, nil
}

// StopScreenStream immediately shuts down any active loopback MJPEG stream
// and tears down its underlying capture engine (scrcpy/ffmpeg or FastStream).
func (a *App) StopScreenStream() error {
	a.screenMu.Lock()
	srv := a.screenStream
	a.screenStream = nil
	a.screenMu.Unlock()

	if srv != nil {
		srv.Stop()
	}
	screen.StopScrcpy()
	return nil
}

// GetScreenStreamStats returns live rolling FPS, capture latency, frame count,
// error count, and dimensions for the active screen stream.
func (a *App) GetScreenStreamStats() *ScreenStreamStats {
	a.screenMu.Lock()
	srv := a.screenStream
	a.screenMu.Unlock()

	if srv == nil {
		return &ScreenStreamStats{Active: false}
	}
	st := srv.Stats()
	return &ScreenStreamStats{
		Active:    st.Active,
		Engine:    st.Engine,
		Serial:    st.Serial,
		FPS:       st.FPS,
		LatencyMs: st.LatencyMs,
		Frames:    st.Frames,
		Errors:    st.Errors,
		Width:     st.Width,
		Height:    st.Height,
	}
}

// DeviceKeyEvent sends an arbitrary Android keyevent code (e.g. 187 Recent,
// 26 Power, 4 Back, 3 Home) to the target device.
func (a *App) DeviceKeyEvent(serial string, keycode int) error {
	_, err := android.AdbShell(serial, fmt.Sprintf("input keyevent %d", keycode))
	return err
}

func (a *App) CaptureScreen(serial string) (string, error) {
	return a.CaptureScreenScaled(serial, 50)
}

func (a *App) CaptureScrcpy(serial string) (string, error) {
	data, err := screen.Capture(screen.Options{
		Serial:  serial,
		Engine:  screen.EngineScrcpy,
		MaxSize: 540,
		Quality: 70,
	})
	if err != nil {
		return "", err
	}
	return "data:image/jpeg;base64," + base64Encode(data), nil
}

func (a *App) DeployScrcpy(serial string) (string, error) {
	cacheDir, _ := screen.DefaultCacheDir()
	if err := screen.DeployScrcpyServer(serial, cacheDir); err != nil {
		return "", err
	}
	return "scrcpy-server deployed", nil
}

func (a *App) IsScrcpyReady(serial string) bool {
	if _, err := exec.LookPath("ffmpeg"); err != nil {
		return false
	}
	return screen.IsScrcpyDeployed(serial)
}

func (a *App) CaptureScreenScaled(serial string, quality int) (string, error) {
	maxSize := 540
	if quality > 80 {
		maxSize = 720
	} else if quality > 60 {
		maxSize = 540
	} else if quality > 40 {
		maxSize = 400
	} else {
		maxSize = 320
	}

	jpegData, err := screen.FastCapture(serial, maxSize, quality)
	if err != nil {
		out, fallbackErr := android.AdbCmd(serial, "exec-out", "screencap", "-p")
		if fallbackErr != nil {
			return "", fmt.Errorf("screencap: %w (fast: %v)", fallbackErr, err)
		}
		return "data:image/png;base64," + base64Encode([]byte(out)), nil
	}

	return "data:image/jpeg;base64," + base64Encode(jpegData), nil
}

func (a *App) DeviceTap(serial string, x, y int) error {
	_, err := android.AdbShell(serial, fmt.Sprintf("input tap %d %d", x, y))
	return err
}

func (a *App) DeviceSwipe(serial string, x1, y1, x2, y2, duration int) error {
	_, err := android.AdbShell(serial, fmt.Sprintf("input swipe %d %d %d %d %d", x1, y1, x2, y2, duration))
	return err
}

func (a *App) DeviceBack(serial string) error {
	_, err := android.AdbShell(serial, "input keyevent 4")
	return err
}

func (a *App) DeviceHome(serial string) error {
	_, err := android.AdbShell(serial, "input keyevent 3")
	return err
}

func (a *App) GetScreenSize(serial string) ([]int, error) {
	out, err := android.AdbShell(serial, "wm size")
	if err != nil {
		return nil, err
	}
	s := out
	parts := strings.Split(s, ": ")
	if len(parts) < 2 {
		return []int{1080, 2400}, nil
	}
	dims := strings.Split(parts[len(parts)-1], "x")
	if len(dims) < 2 {
		return []int{1080, 2400}, nil
	}
	w := 1080
	h := 2400
	fmt.Sscanf(dims[0], "%d", &w)
	fmt.Sscanf(dims[1], "%d", &h)
	return []int{w, h}, nil
}

func base64Encode(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}
