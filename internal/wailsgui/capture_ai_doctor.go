package wailsgui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/android"
	"github.com/overkazaf/cap/internal/notify"
	"github.com/overkazaf/cap/internal/proxy"
	"github.com/overkazaf/cap/internal/types"
)

// EventCaptureAIDoctor is emitted to the frontend during live 8-point capture
// probing and closed-loop AI auto-diagnosis / self-healing.
const EventCaptureAIDoctor = "capture:ai-doctor"

const (
	captureDoctorADBTimeout        = 6 * time.Second
	captureDoctorMaxRoundsDefault  = 3
	captureDoctorMaxRoundsLimit    = 4
	captureDoctorMaxActionsPerStep = 3
	captureDoctorMaxOutputBytes    = 4096
	captureDoctorUsageScope        = "capture_doctor"
)

// CaptureDiagCheck represents a single live diagnostic check in the 8-point probe.
type CaptureDiagCheck struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Status  string `json:"status"` // "pass" | "warn" | "fail" | "skip"
	Summary string `json:"summary"`
	Detail  string `json:"detail,omitempty"`
}

// CaptureDiagSnapshot captures the complete live state of CAP's proxy, host LAN,
// attached Android device, routing, CA trust stores, Companion Guard, and TLS alerts.
type CaptureDiagSnapshot struct {
	Timestamp           string             `json:"timestamp"`
	ProxyRunning        bool               `json:"proxy_running"`
	ProxyPaused         bool               `json:"proxy_paused"`
	ProxyAddr           string             `json:"proxy_addr"`
	ProxyPort           int                `json:"proxy_port"`
	LANIPs              []string           `json:"lan_ips"`
	DeviceSerial        string             `json:"device_serial"`
	DeviceState         string             `json:"device_state"` // "device" | "unauthorized" | "offline" | "none"
	DeviceModel         string             `json:"device_model"`
	AndroidVersion      string             `json:"android_version"`
	SDKInt              int                `json:"sdk_int"`
	ABI                 string             `json:"abi"`
	IsRooted            bool               `json:"is_rooted"`
	DeviceWiFiIP        string             `json:"device_wifi_ip"`
	SubnetMatch         bool               `json:"subnet_match"`
	DeviceGlobalProxy   string             `json:"device_global_proxy"`
	ADBReverseActive    bool               `json:"adb_reverse_active"`
	ADBReverseList      []string           `json:"adb_reverse_list"`
	CAPCAHash           string             `json:"cap_ca_hash"`
	SystemCAInstalled   bool               `json:"system_ca_installed"`
	ApexCAInstalled     bool               `json:"apex_ca_installed"`
	UserCAInstalled     bool               `json:"user_ca_installed"`
	GuardInstalled      bool               `json:"guard_installed"`
	GuardVersion        string             `json:"guard_version"`
	GuardSecureSettings bool               `json:"guard_secure_settings"`
	TotalFlows          int                `json:"total_flows"`
	RecentTLSAlerts     []string           `json:"recent_tls_alerts"`
	Checks              []CaptureDiagCheck `json:"checks"`
	OverallHealthy      bool               `json:"overall_healthy"`
}

// CaptureFixStep records one planned or executed remediation step.
type CaptureFixStep struct {
	Round      int    `json:"round"`
	Action     string `json:"action"`
	Reason     string `json:"reason"`
	Executed   bool   `json:"executed"`
	Success    bool   `json:"success"`
	Output     string `json:"output,omitempty"`
	Error      string `json:"error,omitempty"`
	DurationMs int64  `json:"duration_ms"`
	Timestamp  string `json:"timestamp"`
}

// CaptureDoctorRequest configures an AI capture diagnosis / self-heal run.
type CaptureDoctorRequest struct {
	DeviceSerial  string `json:"device_serial"`
	TargetPackage string `json:"target_package"`
	AutoFix       bool   `json:"auto_fix"`
	MaxRounds     int    `json:"max_rounds"`
	Locale        string `json:"locale"`
}

// CaptureDoctorResult is the final structured report returned by AutoDiagnoseAndHealCapture.
type CaptureDoctorResult struct {
	Status           string               `json:"status"` // "healthy" | "healed" | "needs_user_action" | "pinning_detected" | "partial" | "error" | "cancelled"
	AIUsed           bool                 `json:"ai_used"`
	Model            string               `json:"model,omitempty"`
	Thinking         string               `json:"thinking,omitempty"`
	RootCause        string               `json:"root_cause"`
	Summary          string               `json:"summary"`
	UserActionNeeded string               `json:"user_action_needed,omitempty"`
	FridaRecommended bool                 `json:"frida_recommended"`
	Before           *CaptureDiagSnapshot `json:"before,omitempty"`
	After            *CaptureDiagSnapshot `json:"after,omitempty"`
	Steps            []CaptureFixStep     `json:"steps"`
	PromptTokens     int                  `json:"prompt_tokens"`
	CompletionTokens int                  `json:"completion_tokens"`
	ElapsedMs        int64                `json:"elapsed_ms"`
	Error            string               `json:"error,omitempty"`
}

// CaptureDoctorEvent is streamed via EventCaptureAIDoctor to update the UI live.
type CaptureDoctorEvent struct {
	Phase     string               `json:"phase"` // "probing" | "thinking" | "fixing" | "verifying" | "done" | "error"
	Round     int                  `json:"round"`
	Action    string               `json:"action,omitempty"`
	Message   string               `json:"message"`
	Thinking  string               `json:"thinking,omitempty"`
	Snapshot  *CaptureDiagSnapshot `json:"snapshot,omitempty"`
	Step      *CaptureFixStep      `json:"step,omitempty"`
	Result    *CaptureDoctorResult `json:"result,omitempty"`
	Timestamp string               `json:"timestamp"`
}

// allowedCaptureFixActions defines the strict allowlist of safe, reversible
// capture remediation actions that the AI doctor is permitted to execute.
// Arbitrary shell commands or unlisted action names are always rejected.
var allowedCaptureFixActions = map[string]struct{}{
	"start_proxy":            {},
	"setup_adb_reverse":      {},
	"set_lan_proxy":          {},
	"clear_stale_proxy":      {},
	"install_or_start_guard": {},
	"install_system_ca":      {},
	"verify_connectivity":    {},
	"recommend_frida_unpin":  {},
	"need_user_action":       {},
}

type captureDoctorRun struct {
	cancel context.CancelFunc
	done   chan struct{}
	seq    uint64
}

type captureDoctorHooks struct {
	probeFn    func(ctx context.Context, deviceSerial string) (*CaptureDiagSnapshot, error)
	actionFn   func(ctx context.Context, action string, snap *CaptureDiagSnapshot, req CaptureDoctorRequest) (output string, userAction string, err error)
	adbFn      func(ctx context.Context, serial string, timeout time.Duration, args ...string) (string, error)
	completeFn func(ctx context.Context, profile ai.ProviderConfig, sysPrompt, userPrompt string, policy ai.RetryPolicy) (*ai.CompletionResponse, error)
}

var (
	captureDoctorStateMu  sync.Mutex
	captureDoctorRuns     = map[*App]*captureDoctorRun{}
	captureDoctorHooksMap = map[*App]*captureDoctorHooks{}
	captureDoctorSeq      uint64

	reIPv4Inet   = regexp.MustCompile(`\binet\s+(\d{1,3}(?:\.\d{1,3}){3})\b`)
	reIPv4Src    = regexp.MustCompile(`\bsrc\s+(\d{1,3}(?:\.\d{1,3}){3})\b`)
	reGuardVer   = regexp.MustCompile(`versionName=([^\s]+)`)
	reDeviceMod  = regexp.MustCompile(`\bmodel:([^\s]+)`)
	reSafePortNo = regexp.MustCompile(`^\d{1,5}$`)
)

func setCaptureDoctorHooks(a *App, h *captureDoctorHooks) {
	captureDoctorStateMu.Lock()
	defer captureDoctorStateMu.Unlock()
	if h == nil {
		delete(captureDoctorHooksMap, a)
		return
	}
	captureDoctorHooksMap[a] = h
}

func getCaptureDoctorHooks(a *App) *captureDoctorHooks {
	captureDoctorStateMu.Lock()
	defer captureDoctorStateMu.Unlock()
	return captureDoctorHooksMap[a]
}

// CancelCaptureAIDoctor cancels any currently running AI capture diagnosis loop
// on this App instance and returns true if an active run was signalled.
func (a *App) CancelCaptureAIDoctor() bool {
	captureDoctorStateMu.Lock()
	run := captureDoctorRuns[a]
	var cancel context.CancelFunc
	var done chan struct{}
	if run != nil {
		cancel = run.cancel
		done = run.done
		run.cancel = nil
	}
	captureDoctorStateMu.Unlock()

	if cancel == nil {
		return false
	}
	cancel()
	if done != nil {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
	return true
}

func (a *App) runDoctorADB(ctx context.Context, serial string, args ...string) (string, error) {
	if hooks := getCaptureDoctorHooks(a); hooks != nil && hooks.adbFn != nil {
		return hooks.adbFn(ctx, serial, captureDoctorADBTimeout, args...)
	}
	return withDeviceLock(ctx, func() (string, error) {
		return runADBDirect(ctx, serial, captureDoctorADBTimeout, args...)
	})
}

func (a *App) emitCaptureDoctorEvent(ev CaptureDoctorEvent) {
	if a == nil || a.events == nil {
		return
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	a.events.Emit(EventCaptureAIDoctor, ev)
}

// ProbeDeviceCapture executes the live 8-point capture readiness probe for
// deviceSerial (or the auto-selected attached Android device when empty).
func (a *App) ProbeDeviceCapture(deviceSerial string) (*CaptureDiagSnapshot, error) {
	return a.probeDeviceCaptureCtx(a.appBaseContext(), deviceSerial)
}

func (a *App) probeDeviceCaptureCtx(ctx context.Context, deviceSerial string) (*CaptureDiagSnapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if hooks := getCaptureDoctorHooks(a); hooks != nil && hooks.probeFn != nil {
		snap, err := hooks.probeFn(ctx, deviceSerial)
		if err != nil {
			return nil, err
		}
		if snap != nil {
			normalizeCaptureSnapshot(snap)
			if len(snap.Checks) == 0 {
				evaluateCaptureChecks(snap)
			}
		}
		return snap, nil
	}

	snap := &CaptureDiagSnapshot{
		Timestamp:       time.Now().UTC().Format(time.RFC3339),
		ProxyRunning:    a.IsProxyRunning(),
		ProxyPaused:     a.IsPaused(),
		ProxyAddr:       a.ProxyAddr(),
		ProxyPort:       parsePortOrDefault(a.expectedProxyPort(), 8080),
		LANIPs:          []string{},
		DeviceState:     "none",
		ADBReverseList:  []string{},
		RecentTLSAlerts: []string{},
		Checks:          []CaptureDiagCheck{},
	}

	// 1. Host LAN interfaces & subnets
	lanIPs, lanNets := collectHostLANInterfaces()
	snap.LANIPs = lanIPs

	// 2. Local CAP CA hash
	if caInfo, err := a.GetCACertInfo(); err == nil && caInfo != nil && caInfo.Exists {
		snap.CAPCAHash = caInfo.Hash
	}

	// 3. Flow count & recent TLS alerts
	snap.TotalFlows = a.captureDoctorFlowCount()
	snap.RecentTLSAlerts = a.captureDoctorTLSAlerts()

	// 4. ADB device discovery (bounded 6s under device lock)
	requestedSerial := strings.TrimSpace(deviceSerial)
	adbOut, adbErr := a.runDoctorADB(ctx, "", "devices", "-l")
	if adbErr == nil || strings.TrimSpace(adbOut) != "" {
		entries := parseADBDevicesLong(adbOut)
		chosen, found := selectDoctorDevice(entries, requestedSerial)
		if found {
			snap.DeviceSerial = chosen.Serial
			snap.DeviceState = chosen.State
			snap.DeviceModel = chosen.Model
		} else if requestedSerial != "" {
			snap.DeviceSerial = requestedSerial
			snap.DeviceState = "none"
		}
	} else if requestedSerial != "" {
		snap.DeviceSerial = requestedSerial
		snap.DeviceState = "none"
	}

	// 5. If device is online ("device"), run bounded batched shell probe + reverse list
	if snap.DeviceState == "device" && snap.DeviceSerial != "" {
		probeCmd := buildCaptureDoctorShellProbe(snap.CAPCAHash)
		shellOut, _ := a.runDoctorADB(ctx, snap.DeviceSerial, "shell", probeCmd)
		parseCaptureDoctorShellProbe(snap, shellOut)

		// Root mount-master fallback for Android 14+ APEX Conscrypt & user cacerts
		if snap.CAPCAHash != "" && snap.IsRooted && !snap.ApexCAInstalled && !snap.UserCAInstalled {
			suCmd := fmt.Sprintf(
				`su --mount-master -c '[ -f /apex/com.android.conscrypt/cacerts/%s ] && echo APEX; `+
					`for ZP in $(pidof zygote64 zygote 2>/dev/null); do nsenter --mount="/proc/$ZP/ns/mnt" -- test -f /apex/com.android.conscrypt/cacerts/%s 2>/dev/null && echo APEX && break; done; `+
					`[ -f /system/etc/security/cacerts/%s ] && echo SYSTEM; `+
					`for UDIR in /data/misc/user/*/cacerts-added; do [ -f "$UDIR/%s" ] && echo USER && break; done; true'`,
				snap.CAPCAHash, snap.CAPCAHash, snap.CAPCAHash, snap.CAPCAHash,
			)
			if suOut, suErr := a.runDoctorADB(ctx, snap.DeviceSerial, "shell", suCmd); suErr == nil && strings.TrimSpace(suOut) != "" {
				for _, line := range strings.Split(suOut, "\n") {
					switch strings.TrimSpace(line) {
					case "APEX":
						snap.ApexCAInstalled = true
					case "SYSTEM":
						snap.SystemCAInstalled = true
					case "USER":
						snap.UserCAInstalled = true
					}
				}
			}
		}

		// Subnet match against host LAN interfaces
		snap.SubnetMatch = checkDeviceSubnetMatch(snap.DeviceWiFiIP, lanIPs, lanNets)

		// ADB reverse list
		revOut, revErr := a.runDoctorADB(ctx, snap.DeviceSerial, "reverse", "--list")
		if revErr == nil || strings.TrimSpace(revOut) != "" {
			portNeedle := fmt.Sprintf("tcp:%d", snap.ProxyPort)
			for _, line := range strings.Split(revOut, "\n") {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				snap.ADBReverseList = append(snap.ADBReverseList, line)
				if strings.Contains(line, portNeedle) {
					snap.ADBReverseActive = true
				}
			}
		}
	}

	normalizeCaptureSnapshot(snap)
	evaluateCaptureChecks(snap)
	return snap, nil
}

type adbLongDevice struct {
	Serial string
	State  string
	Model  string
}

func parseADBDevicesLong(output string) []adbLongDevice {
	var out []adbLongDevice
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "List of") || strings.HasPrefix(line, "*") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		entry := adbLongDevice{
			Serial: fields[0],
			State:  fields[1],
		}
		if m := reDeviceMod.FindStringSubmatch(line); len(m) == 2 {
			entry.Model = strings.ReplaceAll(m[1], "_", " ")
		}
		out = append(out, entry)
	}
	return out
}

func selectDoctorDevice(entries []adbLongDevice, requested string) (adbLongDevice, bool) {
	if len(entries) == 0 {
		return adbLongDevice{}, false
	}
	if requested != "" {
		for _, e := range entries {
			if e.Serial == requested {
				return e, true
			}
		}
		return adbLongDevice{}, false
	}
	for _, e := range entries {
		if e.State == "device" {
			return e, true
		}
	}
	return entries[0], true
}

func buildCaptureDoctorShellProbe(caHash string) string {
	var b strings.Builder
	b.WriteString(`echo "===DOC_META==="; `)
	b.WriteString(`echo "MODEL=$(getprop ro.product.model 2>/dev/null)"; `)
	b.WriteString(`echo "RELEASE=$(getprop ro.build.version.release 2>/dev/null)"; `)
	b.WriteString(`echo "SDK=$(getprop ro.build.version.sdk 2>/dev/null)"; `)
	b.WriteString(`echo "ABI=$(getprop ro.product.cpu.abi 2>/dev/null)"; `)
	b.WriteString(`_ID=$(id 2>/dev/null || true); case "$_ID" in *uid=0*) echo "ROOT=$_ID" ;; *) echo "ROOT=$(su -c id 2>/dev/null || su 0 id 2>/dev/null || true)" ;; esac; `)
	b.WriteString(`echo "PROXY=$(settings get global http_proxy 2>/dev/null)"; `)
	b.WriteString(`echo "===DOC_NET==="; `)
	b.WriteString(`ip -4 addr show wlan0 2>/dev/null || ip addr show wlan0 2>/dev/null || true; `)
	b.WriteString(`ip route 2>/dev/null | head -n 5 || true; `)
	b.WriteString(`echo "===DOC_CA==="; `)
	if caHash != "" {
		fmt.Fprintf(&b,
			`[ -f /system/etc/security/cacerts/%s ] && echo SYSTEM; `+
				`[ -f /apex/com.android.conscrypt/cacerts/%s ] && echo APEX; `+
				`[ -f /data/misc/user/0/cacerts-added/%s ] && echo USER; `,
			caHash, caHash, caHash,
		)
	}
	b.WriteString(`echo "===DOC_GUARD==="; `)
	fmt.Fprintf(&b,
		`if pm path %s >/dev/null 2>&1; then echo "GUARD_PKG=%s"; dumpsys package %s 2>/dev/null | grep -E "versionName=|WRITE_SECURE_SETTINGS"; `+
			`elif pm path com.overkazaf.capguard >/dev/null 2>&1; then echo "GUARD_PKG=com.overkazaf.capguard"; dumpsys package com.overkazaf.capguard 2>/dev/null | grep -E "versionName=|WRITE_SECURE_SETTINGS"; fi; true`,
		android.CompanionPackage, android.CompanionPackage, android.CompanionPackage,
	)
	return b.String()
}

func parseCaptureDoctorShellProbe(snap *CaptureDiagSnapshot, output string) {
	if snap == nil || strings.TrimSpace(output) == "" {
		return
	}
	metaSec := extractDoctorSection(output, "===DOC_META===", "===DOC_NET===")
	netSec := extractDoctorSection(output, "===DOC_NET===", "===DOC_CA===")
	caSec := extractDoctorSection(output, "===DOC_CA===", "===DOC_GUARD===")
	guardSec := extractDoctorSection(output, "===DOC_GUARD===", "")

	for _, line := range strings.Split(metaSec, "\n") {
		line = strings.TrimSpace(line)
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		k := line[:idx]
		v := strings.TrimSpace(line[idx+1:])
		switch k {
		case "MODEL":
			if v != "" {
				snap.DeviceModel = v
			}
		case "RELEASE":
			snap.AndroidVersion = v
		case "SDK":
			if n, err := strconv.Atoi(v); err == nil {
				snap.SDKInt = n
			}
		case "ABI":
			snap.ABI = v
		case "ROOT":
			if strings.Contains(v, "uid=0") {
				snap.IsRooted = true
			}
		case "PROXY":
			host, port := android.ParseProxySetting(v)
			if host != "" {
				if port != "" {
					snap.DeviceGlobalProxy = host + ":" + port
				} else {
					snap.DeviceGlobalProxy = host
				}
			}
		}
	}

	if ip := parseDeviceWiFiIP(netSec); ip != "" {
		snap.DeviceWiFiIP = ip
	}

	for _, line := range strings.Split(caSec, "\n") {
		switch strings.TrimSpace(line) {
		case "SYSTEM":
			snap.SystemCAInstalled = true
		case "APEX":
			snap.ApexCAInstalled = true
		case "USER":
			snap.UserCAInstalled = true
		}
	}

	if strings.Contains(guardSec, "GUARD_PKG=") || strings.Contains(guardSec, "versionName=") {
		snap.GuardInstalled = true
		if m := reGuardVer.FindStringSubmatch(guardSec); len(m) == 2 {
			snap.GuardVersion = strings.TrimSpace(m[1])
		}
		if strings.Contains(guardSec, "WRITE_SECURE_SETTINGS") && strings.Contains(guardSec, "granted=true") {
			snap.GuardSecureSettings = true
		}
	}
}

func extractDoctorSection(output, startMarker, endMarker string) string {
	start := strings.Index(output, startMarker)
	if start < 0 {
		return ""
	}
	rest := output[start+len(startMarker):]
	if endMarker != "" {
		if end := strings.Index(rest, endMarker); end >= 0 {
			return rest[:end]
		}
	}
	return rest
}

func parseDeviceWiFiIP(netOutput string) string {
	for _, re := range []*regexp.Regexp{reIPv4Inet, reIPv4Src} {
		for _, m := range re.FindAllStringSubmatch(netOutput, -1) {
			if len(m) != 2 {
				continue
			}
			ip := net.ParseIP(m[1]).To4()
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			return ip.String()
		}
	}
	return ""
}

func collectHostLANInterfaces() ([]string, []*net.IPNet) {
	ifaces, err := net.Interfaces()
	if err != nil {
		ips := android.LocalHostIPv4s()
		if ips == nil {
			ips = []string{}
		}
		return ips, nil
	}
	var ips []string
	var nets []*net.IPNet
	seen := make(map[string]bool)
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		lowerName := strings.ToLower(iface.Name)
		if strings.HasPrefix(lowerName, "utun") ||
			strings.HasPrefix(lowerName, "awdl") ||
			strings.HasPrefix(lowerName, "llw") ||
			strings.HasPrefix(lowerName, "bridge") ||
			strings.HasPrefix(lowerName, "docker") ||
			strings.HasPrefix(lowerName, "veth") ||
			strings.HasPrefix(lowerName, "tun") ||
			strings.HasPrefix(lowerName, "tap") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipnet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
				continue
			}
			if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
				continue
			}
			s := ip4.String()
			if !seen[s] {
				seen[s] = true
				ips = append(ips, s)
				nets = append(nets, ipnet)
			}
		}
	}
	if len(ips) == 0 {
		for _, ip := range android.LocalHostIPv4s() {
			if !seen[ip] {
				seen[ip] = true
				ips = append(ips, ip)
			}
		}
	}
	if ips == nil {
		ips = []string{}
	}
	return ips, nets
}

func checkDeviceSubnetMatch(deviceIP string, hostIPs []string, hostNets []*net.IPNet) bool {
	dev := net.ParseIP(strings.TrimSpace(deviceIP)).To4()
	if dev == nil {
		return false
	}
	for _, n := range hostNets {
		if n != nil && n.Contains(dev) {
			return true
		}
	}
	for _, h := range hostIPs {
		hip := net.ParseIP(strings.TrimSpace(h)).To4()
		if hip != nil && hip[0] == dev[0] && hip[1] == dev[1] && hip[2] == dev[2] {
			return true
		}
	}
	return false
}

func selectMatchingLANIP(deviceIP string, hostIPs []string) string {
	dev := net.ParseIP(strings.TrimSpace(deviceIP)).To4()
	if dev != nil {
		for _, h := range hostIPs {
			hip := net.ParseIP(strings.TrimSpace(h)).To4()
			if hip != nil && hip[0] == dev[0] && hip[1] == dev[1] && hip[2] == dev[2] {
				return hip.String()
			}
		}
	}
	if len(hostIPs) > 0 {
		return hostIPs[0]
	}
	if detected, err := android.DetectHostIP(); err == nil && detected != "" {
		return detected
	}
	return ""
}

func (a *App) captureDoctorFlowCount() int {
	if a.store != nil {
		if flows, err := a.store.ListFlows(types.FlowFilter{Limit: 10000}); err == nil {
			return len(flows)
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.flows) > 0 {
		return len(a.flows)
	}
	return int(a.reqCount)
}

func (a *App) captureDoctorTLSAlerts() []string {
	errs := a.GetTLSErrors()
	if len(errs) == 0 {
		return []string{}
	}
	sort.Slice(errs, func(i, j int) bool {
		if errs[i].Count != errs[j].Count {
			return errs[i].Count > errs[j].Count
		}
		return errs[i].Host < errs[j].Host
	})
	limit := len(errs)
	if limit > 10 {
		limit = 10
	}
	out := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		out = append(out, fmt.Sprintf("%s (%d TLS handshake errors)", errs[i].Host, errs[i].Count))
	}
	return out
}

func parsePortOrDefault(raw string, def int) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def
	}
	if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 65535 {
		return n
	}
	return def
}

func isLoopbackBindAddr(addr string) bool {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return false
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func normalizeCaptureSnapshot(snap *CaptureDiagSnapshot) {
	if snap == nil {
		return
	}
	if snap.Timestamp == "" {
		snap.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	if snap.ProxyPort <= 0 {
		snap.ProxyPort = 8080
	}
	if snap.LANIPs == nil {
		snap.LANIPs = []string{}
	}
	if snap.ADBReverseList == nil {
		snap.ADBReverseList = []string{}
	}
	if snap.RecentTLSAlerts == nil {
		snap.RecentTLSAlerts = []string{}
	}
	if snap.Checks == nil {
		snap.Checks = []CaptureDiagCheck{}
	}
	if snap.DeviceState == "" {
		snap.DeviceState = "none"
	}
}

// evaluateCaptureChecks builds the 8 canonical checks and updates OverallHealthy.
func evaluateCaptureChecks(snap *CaptureDiagSnapshot) {
	if snap == nil {
		return
	}
	portStr := strconv.Itoa(snap.ProxyPort)
	loopbackOnly := snap.ProxyRunning && isLoopbackBindAddr(snap.ProxyAddr)

	// 1. proxy_listen
	proxyCheck := CaptureDiagCheck{
		ID:    "proxy_listen",
		Title: "Proxy Listener",
	}
	switch {
	case !snap.ProxyRunning:
		proxyCheck.Status = "fail"
		proxyCheck.Summary = "CAP proxy is stopped"
		proxyCheck.Detail = fmt.Sprintf("Expected listener on 0.0.0.0:%d", snap.ProxyPort)
	case snap.ProxyPaused:
		proxyCheck.Status = "warn"
		proxyCheck.Summary = "Proxy running but capture is paused"
		proxyCheck.Detail = snap.ProxyAddr
	case loopbackOnly && !snap.ADBReverseActive:
		proxyCheck.Status = "warn"
		proxyCheck.Summary = "Bound to loopback only without ADB reverse"
		proxyCheck.Detail = fmt.Sprintf("Listening on %s; Wi-Fi devices cannot reach 127.0.0.1 without adb reverse or 0.0.0.0 bind", snap.ProxyAddr)
	default:
		proxyCheck.Status = "pass"
		addr := snap.ProxyAddr
		if addr == "" {
			addr = fmt.Sprintf("0.0.0.0:%d", snap.ProxyPort)
		}
		proxyCheck.Summary = fmt.Sprintf("Listening on %s", addr)
	}

	// 2. adb_connection
	adbCheck := CaptureDiagCheck{
		ID:    "adb_connection",
		Title: "ADB Connection",
	}
	switch snap.DeviceState {
	case "device":
		adbCheck.Status = "pass"
		model := snap.DeviceModel
		if model == "" {
			model = snap.DeviceSerial
		}
		adbCheck.Summary = fmt.Sprintf("%s (Android %s, SDK %d)", model, firstNonEmpty(snap.AndroidVersion, "?"), snap.SDKInt)
		adbCheck.Detail = fmt.Sprintf("serial=%s abi=%s rooted=%v", snap.DeviceSerial, snap.ABI, snap.IsRooted)
	case "unauthorized":
		adbCheck.Status = "fail"
		adbCheck.Summary = "USB debugging unauthorized on device"
		adbCheck.Detail = fmt.Sprintf("Device %s is unauthorized. Unlock phone and tap Allow USB debugging.", snap.DeviceSerial)
	case "offline":
		adbCheck.Status = "fail"
		adbCheck.Summary = "ADB device is offline"
		adbCheck.Detail = fmt.Sprintf("Device %s is offline. Reconnect USB cable or toggle USB debugging.", snap.DeviceSerial)
	default:
		adbCheck.Status = "fail"
		adbCheck.Summary = "No Android device detected over ADB"
		adbCheck.Detail = "Connect the Android phone via USB and enable USB debugging in Developer Options."
	}

	// 3. device_network
	netCheck := CaptureDiagCheck{
		ID:    "device_network",
		Title: "Device Network",
	}
	if snap.DeviceState != "device" {
		netCheck.Status = "skip"
		netCheck.Summary = "Waiting for online ADB device"
	} else if snap.SubnetMatch {
		netCheck.Status = "pass"
		netCheck.Summary = fmt.Sprintf("Wi-Fi %s matches host LAN", snap.DeviceWiFiIP)
		netCheck.Detail = fmt.Sprintf("host LAN IPs: %s", strings.Join(snap.LANIPs, ", "))
	} else if snap.ADBReverseActive {
		netCheck.Status = "pass"
		netCheck.Summary = "USB ADB reverse bypasses Wi-Fi isolation"
		netCheck.Detail = fmt.Sprintf("device Wi-Fi=%s host LAN=%s", firstNonEmpty(snap.DeviceWiFiIP, "none"), strings.Join(snap.LANIPs, ", "))
	} else if snap.DeviceWiFiIP == "" {
		netCheck.Status = "warn"
		netCheck.Summary = "No device Wi-Fi IP; use ADB reverse"
		netCheck.Detail = "Enable USB adb reverse tcp:" + portStr + " to route traffic reliably over USB."
	} else {
		netCheck.Status = "warn"
		netCheck.Summary = fmt.Sprintf("Subnet mismatch (%s vs host LAN)", snap.DeviceWiFiIP)
		netCheck.Detail = fmt.Sprintf("Device Wi-Fi %s is isolated from host LAN [%s]; adb reverse is recommended.", snap.DeviceWiFiIP, strings.Join(snap.LANIPs, ", "))
	}

	// 4. device_proxy
	devProxyCheck := CaptureDiagCheck{
		ID:    "device_proxy",
		Title: "Device Proxy",
	}
	proxyMatched := false
	if snap.DeviceState != "device" {
		devProxyCheck.Status = "skip"
		devProxyCheck.Summary = "Waiting for online ADB device"
	} else {
		proxyMatched = proxyMatchesCap(snap.DeviceGlobalProxy, snap.LANIPs, portStr, snap.ADBReverseActive)
		switch {
		case proxyMatched:
			devProxyCheck.Status = "pass"
			devProxyCheck.Summary = fmt.Sprintf("global http_proxy → %s", snap.DeviceGlobalProxy)
		case snap.DeviceGlobalProxy == "":
			devProxyCheck.Status = "fail"
			devProxyCheck.Summary = "Device global http_proxy is unset"
			devProxyCheck.Detail = fmt.Sprintf("Set http_proxy to 127.0.0.1:%d (with adb reverse) or <hostLAN>:%d.", snap.ProxyPort, snap.ProxyPort)
		default:
			devProxyCheck.Status = "fail"
			devProxyCheck.Summary = fmt.Sprintf("Proxy mismatch: %s", snap.DeviceGlobalProxy)
			devProxyCheck.Detail = fmt.Sprintf("Current http_proxy=%s does not route to CAP port %d (adb_reverse=%v).", snap.DeviceGlobalProxy, snap.ProxyPort, snap.ADBReverseActive)
		}
	}

	// 5. adb_reverse
	revCheck := CaptureDiagCheck{
		ID:    "adb_reverse",
		Title: "ADB Reverse",
	}
	if snap.DeviceState != "device" {
		revCheck.Status = "skip"
		revCheck.Summary = "Waiting for online ADB device"
	} else if snap.ADBReverseActive {
		revCheck.Status = "pass"
		revCheck.Summary = fmt.Sprintf("tcp:%d tunnel active", snap.ProxyPort)
		revCheck.Detail = strings.Join(snap.ADBReverseList, "; ")
	} else {
		pHost, _ := android.ParseProxySetting(snap.DeviceGlobalProxy)
		needsReverse := pHost == "127.0.0.1" || strings.EqualFold(pHost, "localhost") || !snap.SubnetMatch || loopbackOnly
		if needsReverse {
			revCheck.Status = "fail"
			revCheck.Summary = fmt.Sprintf("tcp:%d reverse tunnel missing", snap.ProxyPort)
			revCheck.Detail = fmt.Sprintf("Run adb -s %s reverse tcp:%d tcp:%d for reliable USB tunneling.", snap.DeviceSerial, snap.ProxyPort, snap.ProxyPort)
		} else {
			revCheck.Status = "warn"
			revCheck.Summary = fmt.Sprintf("tcp:%d not configured (optional on LAN)", snap.ProxyPort)
		}
	}

	// 6. ca_trust
	caCheck := CaptureDiagCheck{
		ID:    "ca_trust",
		Title: "CA Trust Store",
	}
	if snap.DeviceState != "device" {
		caCheck.Status = "skip"
		caCheck.Summary = "Waiting for online ADB device"
	} else if snap.SDKInt >= 34 {
		switch {
		case snap.ApexCAInstalled:
			caCheck.Status = "pass"
			caCheck.Summary = "Installed in Android 14+ APEX Conscrypt"
			caCheck.Detail = snap.CAPCAHash
		case snap.UserCAInstalled:
			caCheck.Status = "warn"
			caCheck.Summary = "User CA only (Android 14+ apps may distrust)"
			caCheck.Detail = "Rooted devices should mount CA into /apex/com.android.conscrypt/cacerts; non-rooted apps may need Frida unpinning."
		case snap.SystemCAInstalled:
			caCheck.Status = "fail"
			caCheck.Summary = "Legacy /system CA only — missing from APEX"
			caCheck.Detail = "Android 14+ Conscrypt ignores /system/etc/security/cacerts unless mounted into /apex/com.android.conscrypt/cacerts."
		default:
			caCheck.Status = "fail"
			caCheck.Summary = "CAP CA certificate not installed"
			caCheck.Detail = fmt.Sprintf("Hash %s not found in APEX or User CA store.", snap.CAPCAHash)
		}
	} else {
		switch {
		case snap.SystemCAInstalled || snap.ApexCAInstalled:
			caCheck.Status = "pass"
			caCheck.Summary = "Installed in System CA store"
			caCheck.Detail = snap.CAPCAHash
		case snap.UserCAInstalled:
			caCheck.Status = "warn"
			caCheck.Summary = "Installed in User CA store"
			caCheck.Detail = "Browser & debuggable apps trust User CA; Android 7+ release apps may require System CA or Frida."
		default:
			caCheck.Status = "fail"
			caCheck.Summary = "CAP CA certificate not installed"
			caCheck.Detail = fmt.Sprintf("Hash %s not found in System or User CA store.", snap.CAPCAHash)
		}
	}

	// 7. companion_guard
	guardCheck := CaptureDiagCheck{
		ID:    "companion_guard",
		Title: "Cap Guard",
	}
	if snap.DeviceState != "device" {
		guardCheck.Status = "skip"
		guardCheck.Summary = "Waiting for online ADB device"
	} else if snap.GuardInstalled && snap.GuardSecureSettings {
		guardCheck.Status = "pass"
		guardCheck.Summary = fmt.Sprintf("Installed %s (auto-clean ready)", firstNonEmpty(snap.GuardVersion, ""))
	} else if snap.GuardInstalled {
		guardCheck.Status = "warn"
		guardCheck.Summary = "Installed, missing WRITE_SECURE_SETTINGS"
		guardCheck.Detail = "Grant WRITE_SECURE_SETTINGS so Cap Guard can clean proxy settings automatically on unplug."
	} else {
		guardCheck.Status = "warn"
		guardCheck.Summary = "Cap Guard APK not installed"
		guardCheck.Detail = "Optional safety watchdog that auto-clears http_proxy when USB disconnects."
	}

	// 8. traffic_tls
	tlsCheck := CaptureDiagCheck{
		ID:    "traffic_tls",
		Title: "Traffic & TLS",
	}
	switch {
	case len(snap.RecentTLSAlerts) > 0:
		tlsCheck.Status = "fail"
		tlsCheck.Summary = fmt.Sprintf("%d TLS handshake alert(s) detected", len(snap.RecentTLSAlerts))
		tlsCheck.Detail = strings.Join(snap.RecentTLSAlerts, "; ")
	case snap.TotalFlows > 0:
		tlsCheck.Status = "pass"
		tlsCheck.Summary = fmt.Sprintf("%d flow(s) captured, 0 TLS errors", snap.TotalFlows)
	default:
		tlsCheck.Status = "warn"
		tlsCheck.Summary = "0 flows captured yet"
		tlsCheck.Detail = "Open an app or browser on the device (or run verify_connectivity) to confirm live traffic."
	}

	snap.Checks = []CaptureDiagCheck{
		proxyCheck,
		adbCheck,
		netCheck,
		devProxyCheck,
		revCheck,
		caCheck,
		guardCheck,
		tlsCheck,
	}

	caReady := caCheck.Status == "pass" || (!snap.IsRooted && snap.UserCAInstalled && len(snap.RecentTLSAlerts) == 0)
	snap.OverallHealthy = snap.ProxyRunning &&
		!snap.ProxyPaused &&
		snap.DeviceState == "device" &&
		proxyCheck.Status == "pass" &&
		adbCheck.Status == "pass" &&
		netCheck.Status != "fail" &&
		devProxyCheck.Status == "pass" &&
		revCheck.Status != "fail" &&
		caReady &&
		len(snap.RecentTLSAlerts) == 0
}

type captureDoctorAIAction struct {
	Action string `json:"action"`
	Reason string `json:"reason"`
}

type captureDoctorAIDecision struct {
	Thought          string                  `json:"thought"`
	RootCause        string                  `json:"root_cause"`
	Status           string                  `json:"status"`
	Summary          string                  `json:"summary"`
	UserActionNeeded string                  `json:"user_action_needed"`
	FridaRecommended bool                    `json:"frida_recommended"`
	Actions          []captureDoctorAIAction `json:"actions"`
}

// AutoDiagnoseAndHealCapture runs a bounded closed-loop live probe + AI (or
// deterministic offline fallback) diagnosis & safe self-heal workflow for
// connecting a new Android device to CAP's MITM proxy.
func (a *App) AutoDiagnoseAndHealCapture(req CaptureDoctorRequest) (*CaptureDoctorResult, error) {
	startedAt := time.Now()
	maxRounds := req.MaxRounds
	if maxRounds <= 0 {
		maxRounds = captureDoctorMaxRoundsDefault
	}
	if maxRounds > captureDoctorMaxRoundsLimit {
		maxRounds = captureDoctorMaxRoundsLimit
	}
	locale := strings.TrimSpace(req.Locale)
	if locale == "" {
		locale = a.GetSetting("locale")
	}
	isZH := strings.HasPrefix(strings.ToLower(locale), "zh")

	// Serialize cancel-previous + register-new for this App.
	ctx, cancel := context.WithCancel(a.appBaseContext())
	myDone := make(chan struct{})

	captureDoctorStateMu.Lock()
	prev := captureDoctorRuns[a]
	var prevCancel context.CancelFunc
	var prevDone chan struct{}
	if prev != nil {
		prevCancel = prev.cancel
		prevDone = prev.done
		prev.cancel = nil
	}
	captureDoctorStateMu.Unlock()

	if prevCancel != nil {
		prevCancel()
	}
	if prevDone != nil {
		select {
		case <-prevDone:
		case <-time.After(3 * time.Second):
		}
	}

	captureDoctorStateMu.Lock()
	captureDoctorSeq++
	mySeq := captureDoctorSeq
	captureDoctorRuns[a] = &captureDoctorRun{
		cancel: cancel,
		done:   myDone,
		seq:    mySeq,
	}
	captureDoctorStateMu.Unlock()

	defer func() {
		cancel()
		captureDoctorStateMu.Lock()
		if cur := captureDoctorRuns[a]; cur != nil && cur.seq == mySeq {
			delete(captureDoctorRuns, a)
		}
		captureDoctorStateMu.Unlock()
		close(myDone)
	}()

	res := &CaptureDoctorResult{
		Status: "partial",
		Steps:  []CaptureFixStep{},
	}

	aiMgr, _ := a.ensureAIManager()
	var activeProfile ai.ProviderConfig
	hasAI := false
	if aiMgr != nil && aiMgr.Store() != nil {
		if p, ok := aiMgr.Store().GetActiveProfile(); ok && p.Enabled {
			activeProfile = p
			hasAI = true
		}
	}
	secrets := a.collectActiveAISecrets()
	aiClient := ai.NewClient()

	failedActions := map[string]bool{}
	executedAnySuccess := false
	var lastThinkingParts []string

	finish := func(status string) (*CaptureDoctorResult, error) {
		res.Status = status
		res.ElapsedMs = time.Since(startedAt).Milliseconds()
		if len(lastThinkingParts) > 0 {
			res.Thinking = redactDoctorText(strings.Join(lastThinkingParts, "\n\n"), secrets)
		}
		res.RootCause = redactDoctorText(res.RootCause, secrets)
		res.Summary = redactDoctorText(res.Summary, secrets)
		res.UserActionNeeded = redactDoctorText(res.UserActionNeeded, secrets)
		res.Error = redactDoctorText(res.Error, secrets)
		a.emitCaptureDoctorEvent(CaptureDoctorEvent{
			Phase:    "done",
			Round:    maxRounds,
			Message:  res.Summary,
			Thinking: res.Thinking,
			Snapshot: res.After,
			Result:   res,
		})
		if status != "cancelled" {
			sev := notify.SeverityInfo
			switch status {
			case "healed", "already_healthy":
				sev = notify.SeveritySuccess
			case "needs_user_action", "pinning_detected", "partial":
				sev = notify.SeverityWarning
			case "error":
				sev = notify.SeverityError
			}
			a.NotifyTaskEvent(notify.TaskEvent{
				Event:      notify.EventCaptureDoctor,
				Severity:   sev,
				Title:      fmt.Sprintf("Capture AI Doctor: %s", status),
				Summary:    firstNonEmpty(res.Summary, res.Error, status),
				DurationMs: res.ElapsedMs,
				Fields: map[string]string{
					"status": status,
					"serial": req.DeviceSerial,
					"steps":  strconv.Itoa(len(res.Steps)),
				},
			})
		}
		return res, nil
	}

	for round := 1; round <= maxRounds; round++ {
		if err := ctx.Err(); err != nil {
			res.Summary = doctorText(isZH, "已取消真机抓包诊断。", "Capture diagnosis cancelled.")
			return finish("cancelled")
		}

		a.emitCaptureDoctorEvent(CaptureDoctorEvent{
			Phase:   "probing",
			Round:   round,
			Message: doctorText(isZH, fmt.Sprintf("第 %d 轮：正在执行 8 项真机抓包实时探针...", round), fmt.Sprintf("Round %d: running 8-point live capture probe...", round)),
		})

		snap, err := a.probeDeviceCaptureCtx(ctx, req.DeviceSerial)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				res.Summary = doctorText(isZH, "已取消真机抓包诊断。", "Capture diagnosis cancelled.")
				return finish("cancelled")
			}
			res.Error = redactDoctorText(err.Error(), secrets)
			res.RootCause = res.Error
			res.Summary = doctorText(isZH, "实时探测失败："+res.Error, "Live probe failed: "+res.Error)
			a.emitCaptureDoctorEvent(CaptureDoctorEvent{
				Phase:   "error",
				Round:   round,
				Message: res.Summary,
				Result:  res,
			})
			res.Status = "error"
			res.ElapsedMs = time.Since(startedAt).Milliseconds()
			return res, nil
		}

		if round == 1 {
			res.Before = snap
		}
		res.After = snap

		// Convergence check
		if snap.OverallHealthy {
			if round > 1 || executedAnySuccess {
				if res.RootCause == "" {
					res.RootCause = doctorText(isZH, "已修复真机抓包链路配置异常。", "Resolved capture chain configuration issues.")
				}
				res.Summary = doctorText(isZH,
					fmt.Sprintf("已自动修复并验证通过（共 %d 轮），真机抓包链路就绪。", round),
					fmt.Sprintf("Auto-healed and verified healthy in %d round(s). Capture chain is ready.", round),
				)
				return finish("healed")
			}
			res.RootCause = doctorText(isZH, "未发现阻塞性异常。", "No blocking issues detected.")
			res.Summary = doctorText(isZH, "代理、ADB 连接、手机代理路由与 CA 信任均正常。", "Proxy, ADB connection, device proxy route, and CA trust are all healthy.")
			return finish("healthy")
		}

		var decision *captureDoctorAIDecision
		if hasAI {
			a.emitCaptureDoctorEvent(CaptureDoctorEvent{
				Phase:    "thinking",
				Round:    round,
				Snapshot: snap,
				Message:  doctorText(isZH, fmt.Sprintf("第 %d 轮：AI（%s）正在分析抓包故障原因...", round, activeProfile.Model), fmt.Sprintf("Round %d: AI (%s) analyzing capture failure...", round, activeProfile.Model)),
			})

			dec, comp, aiErr := a.askCaptureDoctorAI(ctx, aiClient, aiMgr, activeProfile, snap, req, res.Steps, round, maxRounds, isZH, secrets)
			if aiErr == nil && dec != nil {
				res.AIUsed = true
				res.Model = activeProfile.Model
				if comp != nil {
					res.PromptTokens += comp.PromptTokens
					res.CompletionTokens += comp.CompletionTokens
					if th := strings.TrimSpace(comp.Thinking); th != "" {
						lastThinkingParts = append(lastThinkingParts, fmt.Sprintf("[Round %d] %s", round, th))
					}
				}
				if th := strings.TrimSpace(dec.Thought); th != "" {
					lastThinkingParts = append(lastThinkingParts, fmt.Sprintf("[Round %d] %s", round, th))
				}
				decision = dec
			} else if errors.Is(ctx.Err(), context.Canceled) {
				res.Summary = doctorText(isZH, "已取消真机抓包诊断。", "Capture diagnosis cancelled.")
				return finish("cancelled")
			}
		}

		if decision == nil {
			decision = buildDeterministicCapturePlan(snap, req, failedActions, isZH)
		}

		if strings.TrimSpace(decision.RootCause) != "" {
			res.RootCause = strings.TrimSpace(decision.RootCause)
		}
		if strings.TrimSpace(decision.Summary) != "" {
			res.Summary = strings.TrimSpace(decision.Summary)
		}
		if strings.TrimSpace(decision.UserActionNeeded) != "" {
			res.UserActionNeeded = strings.TrimSpace(decision.UserActionNeeded)
		}
		if decision.FridaRecommended {
			res.FridaRecommended = true
		}

		normStatus := strings.ToLower(strings.TrimSpace(decision.Status))
		if normStatus == "healthy" && snap.OverallHealthy {
			if executedAnySuccess {
				return finish("healed")
			}
			return finish("healthy")
		}

		// When AutoFix is disabled, report diagnosis without executing actions.
		if !req.AutoFix {
			for _, act := range decision.Actions {
				actionName := strings.ToLower(strings.TrimSpace(act.Action))
				if actionName == "" {
					continue
				}
				step := CaptureFixStep{
					Round:     round,
					Action:    actionName,
					Reason:    redactDoctorText(act.Reason, secrets),
					Executed:  false,
					Success:   false,
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				}
				if _, ok := allowedCaptureFixActions[actionName]; !ok {
					step.Error = fmt.Sprintf("rejected: action %q is not in capture doctor safe allowlist", actionName)
				}
				res.Steps = append(res.Steps, step)
			}
			switch normStatus {
			case "needs_user_action":
				return finish("needs_user_action")
			case "pinning_detected":
				res.FridaRecommended = true
				return finish("pinning_detected")
			default:
				if res.UserActionNeeded != "" && len(decision.Actions) == 0 {
					return finish("needs_user_action")
				}
				if res.FridaRecommended && len(snap.RecentTLSAlerts) > 0 {
					return finish("pinning_detected")
				}
				return finish("partial")
			}
		}

		// Early stop when AI/deterministic explicitly says user action or pinning with no executable fix actions.
		if normStatus == "needs_user_action" && !hasExecutableRemediation(decision.Actions) {
			if res.UserActionNeeded == "" {
				res.UserActionNeeded = defaultUserActionForSnapshot(snap, isZH)
			}
			return finish("needs_user_action")
		}
		if normStatus == "pinning_detected" && !hasExecutableRemediation(decision.Actions) {
			res.FridaRecommended = true
			return finish("pinning_detected")
		}

		// Execute allowlisted actions (max 3 per round)
		executedInRound := 0
		stopWithUserAction := false
		stopWithPinning := false

		for _, act := range decision.Actions {
			if executedInRound >= captureDoctorMaxActionsPerStep {
				break
			}
			if err := ctx.Err(); err != nil {
				res.Summary = doctorText(isZH, "已取消真机抓包诊断。", "Capture diagnosis cancelled.")
				return finish("cancelled")
			}

			rawAction := strings.TrimSpace(act.Action)
			actionName := strings.ToLower(rawAction)
			if actionName == "" {
				continue
			}

			// Strict security allowlist enforcement!
			if _, allowed := allowedCaptureFixActions[actionName]; !allowed {
				rejected := CaptureFixStep{
					Round:     round,
					Action:    redactDoctorText(rawAction, secrets),
					Reason:    redactDoctorText(act.Reason, secrets),
					Executed:  false,
					Success:   false,
					Error:     fmt.Sprintf("rejected: action %q is not in capture doctor safe allowlist", rawAction),
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				}
				res.Steps = append(res.Steps, rejected)
				a.emitCaptureDoctorEvent(CaptureDoctorEvent{
					Phase:   "fixing",
					Round:   round,
					Action:  rejected.Action,
					Message: rejected.Error,
					Step:    &rejected,
				})
				continue
			}

			if failedActions[actionName] {
				continue
			}

			if actionName == "need_user_action" {
				step := CaptureFixStep{
					Round:     round,
					Action:    actionName,
					Reason:    redactDoctorText(act.Reason, secrets),
					Executed:  true,
					Success:   true,
					Output:    redactDoctorText(firstNonEmpty(res.UserActionNeeded, act.Reason, defaultUserActionForSnapshot(snap, isZH)), secrets),
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				}
				if res.UserActionNeeded == "" {
					res.UserActionNeeded = step.Output
				}
				res.Steps = append(res.Steps, step)
				a.emitCaptureDoctorEvent(CaptureDoctorEvent{
					Phase:   "fixing",
					Round:   round,
					Action:  actionName,
					Message: step.Output,
					Step:    &step,
				})
				stopWithUserAction = true
				break
			}

			if actionName == "recommend_frida_unpin" {
				res.FridaRecommended = true
				step := CaptureFixStep{
					Round:     round,
					Action:    actionName,
					Reason:    redactDoctorText(act.Reason, secrets),
					Executed:  true,
					Success:   true,
					Output:    doctorText(isZH, "已标记建议前往 Frida 绕过 SSL Pinning。", "Recommended switching to Frida SSL Pinning bypass."),
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				}
				res.Steps = append(res.Steps, step)
				a.emitCaptureDoctorEvent(CaptureDoctorEvent{
					Phase:   "fixing",
					Round:   round,
					Action:  actionName,
					Message: step.Output,
					Step:    &step,
				})
				stopWithPinning = true
				continue
			}

			a.emitCaptureDoctorEvent(CaptureDoctorEvent{
				Phase:   "fixing",
				Round:   round,
				Action:  actionName,
				Message: doctorText(isZH, fmt.Sprintf("正在执行安全修复：%s", actionName), fmt.Sprintf("Executing safe fix: %s", actionName)),
			})

			stepStart := time.Now()
			out, userActionHint, execErr := a.executeCaptureFixAction(ctx, actionName, snap, req, isZH)
			step := CaptureFixStep{
				Round:      round,
				Action:     actionName,
				Reason:     redactDoctorText(act.Reason, secrets),
				Executed:   true,
				Success:    execErr == nil,
				Output:     redactDoctorText(truncateDoctorOutput(out), secrets),
				DurationMs: time.Since(stepStart).Milliseconds(),
				Timestamp:  time.Now().UTC().Format(time.RFC3339),
			}
			if execErr != nil {
				step.Error = redactDoctorText(execErr.Error(), secrets)
				failedActions[actionName] = true
			} else {
				executedAnySuccess = true
			}
			res.Steps = append(res.Steps, step)
			executedInRound++

			a.emitCaptureDoctorEvent(CaptureDoctorEvent{
				Phase:   "fixing",
				Round:   round,
				Action:  actionName,
				Message: firstNonEmpty(step.Error, step.Output, actionName),
				Step:    &step,
			})

			if strings.TrimSpace(userActionHint) != "" {
				res.UserActionNeeded = strings.TrimSpace(userActionHint)
				stopWithUserAction = true
				break
			}
		}

		if stopWithUserAction {
			if reSnap, rErr := a.probeDeviceCaptureCtx(ctx, req.DeviceSerial); rErr == nil && reSnap != nil {
				res.After = reSnap
			}
			return finish("needs_user_action")
		}
		if stopWithPinning {
			return finish("pinning_detected")
		}
		if executedInRound == 0 {
			break
		}

		a.emitCaptureDoctorEvent(CaptureDoctorEvent{
			Phase:   "verifying",
			Round:   round,
			Message: doctorText(isZH, fmt.Sprintf("第 %d 轮修复已执行，准备复检...", round), fmt.Sprintf("Round %d fixes applied, verifying...", round)),
		})
	}

	// Final verification probe if we executed fixes in the last round.
	if executedAnySuccess && ctx.Err() == nil {
		if finalSnap, err := a.probeDeviceCaptureCtx(ctx, req.DeviceSerial); err == nil && finalSnap != nil {
			res.After = finalSnap
			if finalSnap.OverallHealthy {
				res.Summary = doctorText(isZH, "自动修复完成并验证通过，真机抓包已恢复正常。", "Auto-heal completed and verified healthy.")
				return finish("healed")
			}
		}
	}

	if res.UserActionNeeded != "" {
		return finish("needs_user_action")
	}
	if res.FridaRecommended {
		return finish("pinning_detected")
	}
	if res.Summary == "" {
		res.Summary = doctorText(isZH, "已完成诊断与部分修复，但仍存在未解决项，请查看上方检测详情。", "Diagnosis and partial remediation completed; remaining issues require attention.")
	}
	return finish("partial")
}

func hasExecutableRemediation(actions []captureDoctorAIAction) bool {
	for _, a := range actions {
		name := strings.ToLower(strings.TrimSpace(a.Action))
		if name == "" || name == "need_user_action" || name == "recommend_frida_unpin" {
			continue
		}
		if _, ok := allowedCaptureFixActions[name]; ok {
			return true
		}
	}
	return false
}

func (a *App) askCaptureDoctorAI(
	ctx context.Context,
	client *ai.Client,
	mgr *ai.Manager,
	profile ai.ProviderConfig,
	snap *CaptureDiagSnapshot,
	req CaptureDoctorRequest,
	priorSteps []CaptureFixStep,
	round int,
	maxRounds int,
	isZH bool,
	secrets []string,
) (*captureDoctorAIDecision, *ai.CompletionResponse, error) {
	langInstruction := "Write root_cause, summary, user_action_needed, and action reasons in concise English."
	if isZH {
		langInstruction = "Write root_cause, summary, user_action_needed, and action reasons in concise Simplified Chinese (简体中文)."
	}

	sysPrompt := strings.Join([]string{
		"You are CAP's Mobile Capture Diagnostics & Self-Healing Engine for Android HTTPS MITM proxying.",
		"Analyze the live 8-point diagnostic snapshot and return ONLY a single strict JSON object (no markdown fences, no prose outside JSON).",
		langInstruction,
		"Allowed safe actions (you MUST ONLY choose from this exact list, NEVER invent shell commands):",
		"- start_proxy: start CAP proxy on 0.0.0.0:<port> (or resume/rebind if loopback-only).",
		"- setup_adb_reverse: run `adb reverse tcp:<port> tcp:<port>` and set `settings put global http_proxy 127.0.0.1:<port>` (best fix for new phones on isolated Wi-Fi / macOS firewall).",
		"- set_lan_proxy: set `settings put global http_proxy <hostLAN>:<port>` when device and host share the same Wi-Fi subnet.",
		"- clear_stale_proxy: reset stale global http_proxy (:0) and re-apply a clean proxy route.",
		"- install_or_start_guard: install/upgrade Cap Guard APK and grant WRITE_SECURE_SETTINGS.",
		"- install_system_ca: install CAP CA into System/Android 14+ APEX Conscrypt trust store (rooted) or prompt manual User CA install (non-rooted).",
		"- verify_connectivity: test proxy reachability from the device.",
		"- recommend_frida_unpin: recommend Frida SSL Pinning bypass when proxy + CA are healthy yet TLS handshake alerts persist.",
		"- need_user_action: stop auto-fix and instruct the user on a physical phone tap (e.g. Allow USB debugging, unlock screen, manual User CA install).",
		`JSON schema: {"thought":"short reasoning","root_cause":"single concise root cause","status":"healthy|needs_user_action|pinning_detected|partial","summary":"1-2 sentence summary","user_action_needed":"only when physical phone tap needed, else empty","frida_recommended":false,"actions":[{"action":"one_of_allowed_names","reason":"why"}]}`,
	}, "\n")

	payload := map[string]any{
		"round":          round,
		"max_rounds":     maxRounds,
		"auto_fix":       req.AutoFix,
		"target_package": strings.TrimSpace(req.TargetPackage),
		"snapshot":       snap,
		"previous_steps": priorSteps,
	}
	rawPayload, _ := json.Marshal(payload)
	userPrompt := redactDoctorText("Live capture diagnostic payload:\n"+string(rawPayload), secrets)

	callStart := time.Now()
	policy := ai.RetryPolicy{
		MaxRetries:    2,
		MinTimeoutSec: 60,
	}
	var comp *ai.CompletionResponse
	var err error
	if hooks := getCaptureDoctorHooks(a); hooks != nil && hooks.completeFn != nil {
		comp, err = hooks.completeFn(ctx, profile, sysPrompt, userPrompt, policy)
	} else {
		comp, err = client.CompleteResilient(ctx, profile, sysPrompt, userPrompt, policy)
	}
	latencyMs := time.Since(callStart).Milliseconds()

	if mgr != nil && mgr.Usage() != nil {
		rec := ai.UsageRecord{
			Kind:      ai.UsageKindDiagnose,
			ProfileID: profile.ID,
			Provider:  profile.Provider,
			Model:     profile.Model,
			Scope:     captureDoctorUsageScope,
			Label:     fmt.Sprintf("capture-doctor-r%d", round),
			LatencyMs: latencyMs,
			Success:   err == nil,
		}
		if comp != nil {
			rec.PromptTokens = comp.PromptTokens
			rec.CompletionTokens = comp.CompletionTokens
			rec.TotalTokens = comp.PromptTokens + comp.CompletionTokens
		}
		_ = mgr.Usage().Record(rec)
	}

	if err != nil {
		return nil, comp, err
	}

	cleanedContent := redactDoctorText(comp.Content, secrets)
	cand, ok := ai.ExtractStrictJSONObject(cleanedContent)
	if !ok {
		return nil, comp, errors.New("AI response did not contain a valid JSON object")
	}
	var dec captureDoctorAIDecision
	if uErr := json.Unmarshal([]byte(cand), &dec); uErr != nil {
		return nil, comp, fmt.Errorf("parse AI doctor JSON: %w", uErr)
	}
	return &dec, comp, nil
}

func buildDeterministicCapturePlan(snap *CaptureDiagSnapshot, req CaptureDoctorRequest, failed map[string]bool, isZH bool) *captureDoctorAIDecision {
	dec := &captureDoctorAIDecision{
		Status:  "partial",
		Actions: []captureDoctorAIAction{},
	}
	if snap == nil {
		dec.RootCause = doctorText(isZH, "未获取到设备探针快照。", "No diagnostic snapshot available.")
		dec.Summary = dec.RootCause
		return dec
	}

	if snap.OverallHealthy {
		dec.Status = "healthy"
		dec.RootCause = doctorText(isZH, "抓包链路所有关键项均已就绪。", "All critical capture checks passed.")
		dec.Summary = dec.RootCause
		return dec
	}

	// Device connection blockers requiring user physical interaction
	switch snap.DeviceState {
	case "unauthorized":
		dec.Status = "needs_user_action"
		dec.RootCause = doctorText(isZH, "新手机尚未在弹窗中授权 USB 调试（unauthorized）。", "Android device has not authorized USB debugging (unauthorized).")
		dec.UserActionNeeded = doctorText(isZH, "请解锁手机屏幕，在“允许 USB 调试吗？”弹窗中勾选“一律允许”并点击确定，然后点击继续复检。", "Unlock the phone, check 'Always allow' on the 'Allow USB debugging?' dialog, tap OK, then re-check.")
		dec.Summary = dec.RootCause
		dec.Actions = append(dec.Actions, captureDoctorAIAction{Action: "need_user_action", Reason: dec.UserActionNeeded})
		return dec
	case "offline":
		dec.Status = "needs_user_action"
		dec.RootCause = doctorText(isZH, "ADB 设备处于 offline 状态，通信中断。", "ADB device is offline.")
		dec.UserActionNeeded = doctorText(isZH, "请重新插拔数据线，或关闭再打开手机的“USB 调试”开关后继续复检。", "Reconnect the USB cable or toggle USB debugging off and back on, then re-check.")
		dec.Summary = dec.RootCause
		dec.Actions = append(dec.Actions, captureDoctorAIAction{Action: "need_user_action", Reason: dec.UserActionNeeded})
		return dec
	case "none":
		if !snap.ProxyRunning && !failed["start_proxy"] {
			dec.Actions = append(dec.Actions, captureDoctorAIAction{
				Action: "start_proxy",
				Reason: doctorText(isZH, "先启动本地 MITM 代理监听。", "Start local MITM proxy listener first."),
			})
		}
		dec.Status = "needs_user_action"
		dec.RootCause = doctorText(isZH, "未检测到已连接的 Android 设备。", "No Android device detected over ADB.")
		dec.UserActionNeeded = doctorText(isZH, "请使用支持数据传输的 USB 线连接新手机，并在开发者选项中开启“USB 调试”后点击继续复检。", "Connect the new phone via a data-capable USB cable, enable USB debugging in Developer Options, then re-check.")
		dec.Summary = dec.RootCause
		return dec
	}

	var causes []string

	// 1. Proxy stopped or paused or loopback-only without reverse
	if (!snap.ProxyRunning || snap.ProxyPaused) && !failed["start_proxy"] {
		causes = append(causes, doctorText(isZH, "CAP 代理未启动或处于暂停状态", "CAP proxy is stopped or paused"))
		dec.Actions = append(dec.Actions, captureDoctorAIAction{
			Action: "start_proxy",
			Reason: doctorText(isZH, "启动/恢复 CAP 代理监听 0.0.0.0", "Start or resume CAP proxy on 0.0.0.0"),
		})
	}

	// 2. Proxy route / ADB reverse / Wi-Fi isolation
	portStr := strconv.Itoa(snap.ProxyPort)
	proxyOK := proxyMatchesCap(snap.DeviceGlobalProxy, snap.LANIPs, portStr, snap.ADBReverseActive)
	if !proxyOK || (!snap.SubnetMatch && !snap.ADBReverseActive) {
		if !snap.SubnetMatch {
			causes = append(causes, doctorText(isZH, "手机与电脑不在同一局域网/Wi-Fi 隔离，需启用 USB ADB Reverse", "Phone Wi-Fi is isolated from host LAN; USB ADB reverse is needed"))
		} else if snap.DeviceGlobalProxy == "" {
			causes = append(causes, doctorText(isZH, "手机全局代理未配置", "Device global http_proxy is unset"))
		} else {
			causes = append(causes, doctorText(isZH, fmt.Sprintf("手机当前代理（%s）未指向 CAP", snap.DeviceGlobalProxy), fmt.Sprintf("Device proxy (%s) does not point to CAP", snap.DeviceGlobalProxy)))
		}
		if !failed["setup_adb_reverse"] {
			dec.Actions = append(dec.Actions, captureDoctorAIAction{
				Action: "setup_adb_reverse",
				Reason: doctorText(isZH, "建立 USB adb reverse 隧道并将手机代理指向 127.0.0.1:"+portStr, "Configure USB adb reverse tunnel and set device proxy to 127.0.0.1:"+portStr),
			})
		} else if snap.SubnetMatch && !failed["set_lan_proxy"] {
			dec.Actions = append(dec.Actions, captureDoctorAIAction{
				Action: "set_lan_proxy",
				Reason: doctorText(isZH, "将手机全局代理设置为宿主机局域网 IP", "Set device global proxy to matching host LAN IP"),
			})
		}
	}

	// 3. CA certificate trust
	caMissing := (snap.SDKInt >= 34 && !snap.ApexCAInstalled) || (snap.SDKInt < 34 && !snap.SystemCAInstalled && !snap.ApexCAInstalled && !snap.UserCAInstalled)
	if caMissing {
		if snap.IsRooted {
			causes = append(causes, doctorText(isZH, "CAP 根证书未安装到系统/APEX 信任库", "CAP CA certificate is missing from System/APEX trust store"))
			if !failed["install_system_ca"] {
				dec.Actions = append(dec.Actions, captureDoctorAIAction{
					Action: "install_system_ca",
					Reason: doctorText(isZH, "以 Root 权限将 CAP CA 挂载至系统/APEX 信任库", "Install CAP CA into System/Android 14+ APEX trust store via root"),
				})
			}
		} else if !snap.UserCAInstalled {
			causes = append(causes, doctorText(isZH, "未 Root 设备缺少用户 CA 证书，需在手机上手动确认安装", "Non-rooted device needs manual User CA installation"))
			dec.UserActionNeeded = doctorText(isZH, "非 Root 手机需手动安装证书：打开 设置 → 安全/更多安全设置 → 加密与凭据 → 安装证书 → CA 证书，选择 Download/cap-ca.crt 后点击继续复检。", "On non-rooted Android: open Settings → Security → Encryption & credentials → Install a certificate → CA certificate, select cap-ca.crt, then re-check.")
			if len(dec.Actions) == 0 {
				dec.Status = "needs_user_action"
			}
		}
	}

	// 4. SSL Pinning detection: proxy & CA look good yet TLS alerts persist
	if len(snap.RecentTLSAlerts) > 0 && proxyOK && !caMissing {
		dec.Status = "pinning_detected"
		dec.FridaRecommended = true
		causes = append(causes, doctorText(isZH, "代理与证书已就绪，但仍持续出现 TLS 握手失败，疑似目标 App 启用了 SSL Pinning", "Proxy and CA are trusted yet TLS handshake alerts persist — likely SSL Pinning"))
		dec.Actions = append(dec.Actions, captureDoctorAIAction{
			Action: "recommend_frida_unpin",
			Reason: doctorText(isZH, "建议使用 Frida 一键绕过 SSL Pinning", "Recommend Frida SSL Pinning bypass"),
		})
	}

	// 5. Connectivity verification after remediation actions
	if len(dec.Actions) > 0 && len(dec.Actions) < captureDoctorMaxActionsPerStep && !failed["verify_connectivity"] && dec.Status != "pinning_detected" {
		dec.Actions = append(dec.Actions, captureDoctorAIAction{
			Action: "verify_connectivity",
			Reason: doctorText(isZH, "验证手机端到 CAP 代理的连通性", "Verify proxy reachability from the Android device"),
		})
	}

	if len(causes) == 0 {
		causes = append(causes, doctorText(isZH, "检测到抓包配置未完全就绪", "Capture setup is not fully ready"))
	}
	dec.RootCause = strings.Join(causes, "；")
	if !isZH {
		dec.RootCause = strings.Join(causes, "; ")
	}
	dec.Summary = dec.RootCause
	_ = req
	return dec
}

func (a *App) executeCaptureFixAction(
	ctx context.Context,
	action string,
	snap *CaptureDiagSnapshot,
	req CaptureDoctorRequest,
	isZH bool,
) (output string, userAction string, err error) {
	if hooks := getCaptureDoctorHooks(a); hooks != nil && hooks.actionFn != nil {
		return hooks.actionFn(ctx, action, snap, req)
	}

	port := 8080
	if snap != nil && snap.ProxyPort > 0 {
		port = snap.ProxyPort
	} else {
		port = parsePortOrDefault(a.expectedProxyPort(), 8080)
	}
	portStr := strconv.Itoa(port)
	serial := ""
	if snap != nil {
		serial = strings.TrimSpace(snap.DeviceSerial)
	}
	if serial == "" {
		serial = strings.TrimSpace(req.DeviceSerial)
	}

	switch action {
	case "start_proxy":
		if a.IsProxyRunning() {
			if a.IsPaused() {
				a.ResumeCapture()
				return "resumed paused capture on " + a.ProxyAddr(), "", nil
			}
			if isLoopbackBindAddr(a.ProxyAddr()) && (snap == nil || !snap.ADBReverseActive) {
				_ = a.StopProxy()
				if err := a.StartProxy("0.0.0.0:" + portStr); err != nil {
					return "", "", err
				}
				return "rebound proxy from loopback to 0.0.0.0:" + portStr, "", nil
			}
			return "proxy already listening on " + a.ProxyAddr(), "", nil
		}
		if err := a.StartProxy("0.0.0.0:" + portStr); err != nil {
			return "", "", err
		}
		return "started CAP proxy on 0.0.0.0:" + portStr, "", nil

	case "setup_adb_reverse":
		if serial == "" || (snap != nil && snap.DeviceState != "device") {
			return "", defaultUserActionForSnapshot(snap, isZH), errors.New("no online ADB device for adb reverse")
		}
		if !reSafePortNo.MatchString(portStr) {
			return "", "", fmt.Errorf("invalid proxy port: %s", portStr)
		}
		revSpec := "tcp:" + portStr
		revOut, err := a.runDoctorADB(ctx, serial, "reverse", revSpec, revSpec)
		if err != nil {
			return revOut, "", fmt.Errorf("adb reverse %s failed: %w", revSpec, err)
		}
		proxyCmd := fmt.Sprintf(
			"settings delete global global_http_proxy_host 2>/dev/null; settings delete global global_http_proxy_port 2>/dev/null; settings delete global global_http_proxy_exclusion_list 2>/dev/null; settings put global http_proxy 127.0.0.1:%s",
			portStr,
		)
		setOut, err := a.runDoctorADB(ctx, serial, "shell", proxyCmd)
		if err != nil {
			return setOut, "", fmt.Errorf("set global http_proxy to 127.0.0.1:%s failed: %w", portStr, err)
		}
		return fmt.Sprintf("adb reverse %s active; http_proxy set to 127.0.0.1:%s", revSpec, portStr), "", nil

	case "set_lan_proxy":
		if serial == "" || (snap != nil && snap.DeviceState != "device") {
			return "", defaultUserActionForSnapshot(snap, isZH), errors.New("no online ADB device for LAN proxy")
		}
		var lanIPs []string
		devWiFi := ""
		if snap != nil {
			lanIPs = snap.LANIPs
			devWiFi = snap.DeviceWiFiIP
		}
		lanIP := selectMatchingLANIP(devWiFi, lanIPs)
		if lanIP == "" {
			return "", "", errors.New("no reachable host LAN IPv4 found; use setup_adb_reverse instead")
		}
		proxyCmd := fmt.Sprintf(
			"settings delete global global_http_proxy_host 2>/dev/null; settings delete global global_http_proxy_port 2>/dev/null; settings delete global global_http_proxy_exclusion_list 2>/dev/null; settings put global http_proxy %s:%s",
			lanIP, portStr,
		)
		setOut, err := a.runDoctorADB(ctx, serial, "shell", proxyCmd)
		if err != nil {
			return setOut, "", fmt.Errorf("set LAN proxy %s:%s failed: %w", lanIP, portStr, err)
		}
		return fmt.Sprintf("device http_proxy set to %s:%s", lanIP, portStr), "", nil

	case "clear_stale_proxy":
		if serial == "" || (snap != nil && snap.DeviceState != "device") {
			return "", defaultUserActionForSnapshot(snap, isZH), errors.New("no online ADB device to clear proxy")
		}
		clearCmd := "settings put global http_proxy :0; settings delete global global_http_proxy_host 2>/dev/null; settings delete global global_http_proxy_port 2>/dev/null; settings delete global global_http_proxy_exclusion_list 2>/dev/null; settings delete global http_proxy 2>/dev/null; true"
		if out, err := a.runDoctorADB(ctx, serial, "shell", clearCmd); err != nil {
			return out, "", fmt.Errorf("clear stale proxy failed: %w", err)
		}
		// Re-apply clean USB reverse proxy route when proxy is running.
		if a.IsProxyRunning() {
			revSpec := "tcp:" + portStr
			_, _ = a.runDoctorADB(ctx, serial, "reverse", revSpec, revSpec)
			_, _ = a.runDoctorADB(ctx, serial, "shell", "settings put global http_proxy 127.0.0.1:"+portStr)
			return fmt.Sprintf("cleared stale proxy and re-applied 127.0.0.1:%s with adb reverse", portStr), "", nil
		}
		return "cleared stale device proxy settings", "", nil

	case "install_or_start_guard":
		if serial == "" || (snap != nil && snap.DeviceState != "device") {
			return "", defaultUserActionForSnapshot(snap, isZH), errors.New("no online ADB device for Cap Guard")
		}
		if snap != nil && snap.GuardInstalled && !snap.GuardSecureSettings {
			out, err := a.runDoctorADB(ctx, serial, "shell", "pm grant "+android.CompanionPackage+" android.permission.WRITE_SECURE_SETTINGS")
			if err != nil {
				return out, "", fmt.Errorf("grant WRITE_SECURE_SETTINGS failed: %w", err)
			}
			return "granted WRITE_SECURE_SETTINGS to Cap Guard", "", nil
		}
		var status *android.CompanionStatus
		_, err := withDeviceLock(ctx, func() (string, error) {
			st, iErr := a.InstallCompanionAPK(serial)
			status = st
			if iErr != nil {
				return "", iErr
			}
			host := "127.0.0.1"
			if snap != nil && !snap.ADBReverseActive && snap.SubnetMatch {
				if h := selectMatchingLANIP(snap.DeviceWiFiIP, snap.LANIPs); h != "" {
					host = h
				}
			}
			_ = android.StartCompanionGuard(serial, host, portStr, "proxy", "9999")
			return "installed", nil
		})
		if err != nil {
			return "", "", err
		}
		ver := ""
		if status != nil {
			ver = status.Version
		}
		return fmt.Sprintf("Cap Guard ready (version=%s)", firstNonEmpty(ver, android.CompanionVersionName)), "", nil

	case "install_system_ca":
		if serial == "" || (snap != nil && snap.DeviceState != "device") {
			return "", defaultUserActionForSnapshot(snap, isZH), errors.New("no online ADB device for CA install")
		}
		if snap != nil && !snap.IsRooted {
			// Best-effort push CA cert to /sdcard/Download/cap-ca.crt so the user can install it in 2 taps.
			if certPath, _, caErr := proxy.EnsureCA(a.certDir); caErr == nil && certPath != "" {
				_, _ = a.runDoctorADB(ctx, serial, "push", certPath, android.CompanionCertPath)
			}
			hint := doctorText(isZH,
				"设备未 Root，已将 CAP CA 证书推送至手机 Download/cap-ca.crt。请在手机上打开 设置 → 安全 → 加密与凭据 → 安装证书 → CA 证书，选择 cap-ca.crt 完成信任后点击继续复检。",
				"Device is not rooted; pushed CAP CA to /sdcard/Download/cap-ca.crt. On the phone, open Settings → Security → Encryption & credentials → Install a certificate → CA certificate, choose cap-ca.crt, then re-check.",
			)
			return "pushed CA cert to device storage (manual user confirmation required)", hint, nil
		}
		var certRes *android.CertInstallResult
		_, err := withDeviceLock(ctx, func() (string, error) {
			r, iErr := a.InstallDeviceCert(serial)
			certRes = r
			return "", iErr
		})
		if err != nil {
			return "", "", err
		}
		if certRes != nil && certRes.NeedsManual {
			return certRes.Message, certRes.Message, nil
		}
		if certRes != nil && certRes.NeedsReboot {
			hint := doctorText(isZH,
				"已通过 Magisk 模块写入系统 CA，请重启手机使证书生效后再点击继续复检。",
				"System CA staged via Magisk module. Reboot the device to activate it, then re-check.",
			)
			return certRes.Message, hint, nil
		}
		msg := "installed CAP CA into system trust store"
		if certRes != nil && certRes.Message != "" {
			msg = fmt.Sprintf("%s (%s/%s)", certRes.Message, certRes.Store, certRes.Method)
		}
		return msg, "", nil

	case "verify_connectivity":
		if !a.IsProxyRunning() {
			return "", "", errors.New("CAP proxy is not running")
		}
		if serial == "" || (snap != nil && snap.DeviceState != "device") {
			return "", defaultUserActionForSnapshot(snap, isZH), errors.New("no online ADB device to verify")
		}
		targetHost := "127.0.0.1"
		if snap != nil && !snap.ADBReverseActive {
			if pHost, _ := android.ParseProxySetting(snap.DeviceGlobalProxy); pHost != "" && pHost != "127.0.0.1" {
				targetHost = pHost
			} else if h := selectMatchingLANIP(snap.DeviceWiFiIP, snap.LANIPs); h != "" {
				targetHost = h
			}
		}
		checkCmd := fmt.Sprintf(
			`if command -v curl >/dev/null 2>&1; then curl -sS -m 4 -o /dev/null -w "HTTP_%%{http_code}" http://%s:%s/_cap/companion/health 2>/dev/null || echo UNREACHABLE; `+
				`elif command -v toybox >/dev/null 2>&1; then (toybox nc -z -w 3 %s %s >/dev/null 2>&1 && echo TCP_OK) || echo UNREACHABLE; `+
				`else echo NO_PROBE_BIN; fi`,
			targetHost, portStr, targetHost, portStr,
		)
		out, err := a.runDoctorADB(ctx, serial, "shell", checkCmd)
		out = strings.TrimSpace(out)
		if err != nil {
			return out, "", fmt.Errorf("connectivity check failed: %w", err)
		}
		if strings.Contains(out, "UNREACHABLE") {
			return out, "", fmt.Errorf("device cannot reach CAP proxy at %s:%s", targetHost, portStr)
		}
		return fmt.Sprintf("proxy reachable at %s:%s (%s, flows=%d)", targetHost, portStr, firstNonEmpty(out, "OK"), a.captureDoctorFlowCount()), "", nil

	default:
		return "", "", fmt.Errorf("unsupported capture fix action: %s", action)
	}
}

func defaultUserActionForSnapshot(snap *CaptureDiagSnapshot, isZH bool) string {
	if snap == nil {
		return doctorText(isZH, "请检查手机 USB 连接并点击继续复检。", "Check the phone USB connection and re-check.")
	}
	switch snap.DeviceState {
	case "unauthorized":
		return doctorText(isZH, "请在手机弹窗中勾选“一律允许”并点击允许 USB 调试，然后点击继续复检。", "Tap 'Always allow' on the phone's USB debugging prompt, then re-check.")
	case "offline":
		return doctorText(isZH, "设备离线，请重新插拔 USB 数据线或重开 USB 调试后点击继续复检。", "Device is offline; reconnect USB cable or toggle USB debugging, then re-check.")
	case "none":
		return doctorText(isZH, "请连接 Android 手机并开启开发者选项中的“USB 调试”，然后点击继续复检。", "Connect your Android phone with USB debugging enabled, then re-check.")
	default:
		return doctorText(isZH, "请在手机端完成所需确认操作后点击继续复检。", "Complete the required confirmation on the phone, then re-check.")
	}
}

func doctorText(isZH bool, zh, en string) string {
	if isZH {
		return zh
	}
	return en
}

func redactDoctorText(text string, secrets []string) string {
	if strings.TrimSpace(text) == "" {
		return text
	}
	out := ai.RedactLiteralSecrets(text, secrets...)
	out, _ = ai.RedactSecrets(out)
	return out
}

func truncateDoctorOutput(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= captureDoctorMaxOutputBytes {
		return s
	}
	return s[:captureDoctorMaxOutputBytes] + "\n...[truncated]"
}
