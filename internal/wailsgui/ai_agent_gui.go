package wailsgui

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/frida"
	"github.com/overkazaf/cap/internal/fsutil"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/pipeline"
	"github.com/overkazaf/cap/internal/retools"
)

// ==================== Autonomous Goal-Driven AI Agent & Diagnostic Command Runner ====================

const (
	defaultScratchpadCaseID = "scratchpad"
	maxAgentExtractedSO     = 128 << 20 // 128 MiB cap on extracted .so files
	defaultFridaHookSec     = 8
	maxFridaHookSec         = 20
	minFridaHookSec         = 2
	maxAgentADBOutBytes     = 16 * 1024
)

var (
	reValidAndroidPkg = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$`)
	reValidSerial     = regexp.MustCompile(`^[A-Za-z0-9._:@-]+$`)
)

// collectActiveAISecrets gathers raw API keys and sensitive extra header values
// from configured AI profiles so diagnostic command outputs never leak them.
func (a *App) collectActiveAISecrets() []string {
	mgr, err := a.ensureAIManager()
	if err != nil || mgr == nil || mgr.Store() == nil {
		return nil
	}
	cfg := mgr.Store().GetConfig()
	seen := make(map[string]struct{})
	var secrets []string
	add := func(s string) {
		v := strings.TrimSpace(s)
		if len(v) < 6 {
			return
		}
		if _, dup := seen[v]; dup {
			return
		}
		seen[v] = struct{}{}
		secrets = append(secrets, v)
	}
	for _, p := range cfg.Profiles {
		add(p.APIKey)
		for _, hv := range p.ExtraHeaders {
			add(hv)
		}
	}
	return secrets
}

func (a *App) emitAgentEvent(ev ai.AgentEvent) {
	a.mu.Lock()
	events := a.events
	a.mu.Unlock()
	if events != nil {
		events.Emit(EventAIAgent, ev)
	}
}

func (a *App) resolveAgentCaseID(caseID string) string {
	clean := strings.TrimSpace(caseID)
	if clean != "" {
		return clean
	}
	if notesMgr, err := a.ensureNotesManager(); err == nil && notesMgr != nil {
		if active := notesMgr.GetActiveCase(); active != nil && strings.TrimSpace(active.ID) != "" {
			return strings.TrimSpace(active.ID)
		}
	}
	return defaultScratchpadCaseID
}

func (a *App) hydrateAgentRequest(req ai.AgentRunRequest) ai.AgentRunRequest {
	req.CaseID = a.resolveAgentCaseID(req.CaseID)
	if strings.TrimSpace(req.Locale) == "" {
		req.Locale = a.GetSetting("locale")
	}

	notesMgr, err := a.ensureNotesManager()
	if err == nil && notesMgr != nil {
		var c *notes.Case
		if req.CaseID != "" && req.CaseID != defaultScratchpadCaseID {
			if loaded, getErr := notesMgr.GetCase(req.CaseID); getErr == nil {
				c = loaded
			}
		}
		if c == nil && req.CaseID == defaultScratchpadCaseID {
			if active := notesMgr.GetActiveCase(); active != nil {
				c = active
			}
		}
		if c != nil {
			if strings.TrimSpace(req.CaseName) == "" {
				req.CaseName = c.Name
			}
			if strings.TrimSpace(req.TargetAPK) == "" {
				req.TargetAPK = c.TargetAPK
			}
			if strings.TrimSpace(req.PackageName) == "" {
				req.PackageName = c.PackageName
			}
			if strings.TrimSpace(req.TargetSO) == "" {
				req.TargetSO = c.TargetSO
			}
		}
	}
	return req
}

// RunAIDiagnosticCommand executes a single strictly allowlisted diagnostic command
// (adb / frida-ps / frida-ls-devices / cap / tool versions) with a 25s timeout
// and secret redaction. Never invokes a shell.
func (a *App) RunAIDiagnosticCommand(cmd string) ai.CommandExecResult {
	secrets := a.collectActiveAISecrets()
	return ai.RunDiagnosticCommand(a.appBaseContext(), cmd, 25*time.Second, secrets)
}

// GetAIAgentSession returns the persisted (or live active) AI Agent session for caseID.
func (a *App) GetAIAgentSession(caseID string) (*ai.AgentSession, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	return mgr.GetAgentSession(a.resolveAgentCaseID(caseID))
}

// ListAIAgentSessions lists all cached and active AI Agent sessions sorted by UpdatedAt desc.
func (a *App) ListAIAgentSessions() ([]*ai.AgentSession, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	list, err := mgr.ListAgentSessions()
	if err != nil {
		return nil, err
	}
	if list == nil {
		return []*ai.AgentSession{}, nil
	}
	return list, nil
}

// StartAIAgent starts, resumes, or continues a goal-driven ReAct AI Agent loop
// for the given case, streaming live EventAIAgent ("ai:agent") updates.
func (a *App) StartAIAgent(req ai.AgentRunRequest) (*ai.AgentSession, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	req = a.hydrateAgentRequest(req)
	toolCtx := newAgentToolContext(req)
	specs := allExpertToolSpecs()
	handler := a.makeAllExpertToolHandler(toolCtx)
	return mgr.RunAgent(a.appBaseContext(), req, specs, handler, a.emitAgentEvent)
}

// ApproveAIAgentStep approves or skips a pending Step-by-Step tool execution and
// resumes the persisted agent loop using the full 22-tool CAP expert registry.
func (a *App) ApproveAIAgentStep(caseID string, approve bool) (*ai.AgentSession, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	resolvedID := a.resolveAgentCaseID(caseID)
	req := ai.AgentRunRequest{CaseID: resolvedID}
	if existing, getErr := mgr.GetAgentSession(resolvedID); getErr == nil && existing != nil {
		req.CaseName = existing.CaseName
		req.TargetAPK = existing.TargetAPK
		req.PackageName = existing.PackageName
		req.TargetSO = existing.TargetSO
		req.DeviceSerial = existing.DeviceSerial
	}
	req = a.hydrateAgentRequest(req)
	toolCtx := newAgentToolContext(req)
	specs := allExpertToolSpecs()
	handler := a.makeAllExpertToolHandler(toolCtx)
	return mgr.ApproveAgentStep(a.appBaseContext(), resolvedID, approve, specs, handler, a.emitAgentEvent)
}

// SteerAIAgent injects a live mid-flight operator guidance note into the active
// (or paused) single-agent session for caseID.
func (a *App) SteerAIAgent(caseID, message string) (bool, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return false, err
	}
	return mgr.SteerAgent(a.resolveAgentCaseID(caseID), message), nil
}

// SetAIAgentMode switches the persisted (or active) AI Agent session's execution
// mode ("auto" | "step") and returns the updated session snapshot.
func (a *App) SetAIAgentMode(caseID, mode string) (*ai.AgentSession, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	resolvedID := a.resolveAgentCaseID(caseID)
	if err := mgr.SwitchAgentMode(resolvedID, mode); err != nil {
		return nil, err
	}
	return mgr.GetAgentSession(resolvedID)
}

// CancelAIAgent cancels an active AI Agent run for caseID.
func (a *App) CancelAIAgent(caseID string) bool {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return false
	}
	return mgr.CancelAgent(a.resolveAgentCaseID(caseID))
}

// ClearAIAgentSession cancels any active run and deletes the persisted cache for caseID.
func (a *App) ClearAIAgentSession(caseID string) error {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return err
	}
	return mgr.ClearAgentSession(a.resolveAgentCaseID(caseID))
}

// ==================== CAP Tool Registry for AI Agent ====================

type agentToolContext struct {
	mu              sync.RWMutex
	caseID          string
	caseName        string
	targetAPK       string
	packageName     string
	targetSO        string
	extractedSOPath string
	deviceSerial    string
}

func newAgentToolContext(req ai.AgentRunRequest) *agentToolContext {
	return &agentToolContext{
		caseID:       strings.TrimSpace(req.CaseID),
		caseName:     strings.TrimSpace(req.CaseName),
		targetAPK:    strings.TrimSpace(req.TargetAPK),
		packageName:  strings.TrimSpace(req.PackageName),
		targetSO:     strings.TrimSpace(req.TargetSO),
		deviceSerial: strings.TrimSpace(req.DeviceSerial),
	}
}

func (c *agentToolContext) snapshot() (caseID, apk, pkg, targetSO, extractedSO, serial string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.caseID, c.targetAPK, c.packageName, c.targetSO, c.extractedSOPath, c.deviceSerial
}

func (c *agentToolContext) updateFromIntake(res *pipeline.IntakeRunResult) {
	if res == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if res.CaseID != "" && (c.caseID == "" || c.caseID == defaultScratchpadCaseID) {
		c.caseID = res.CaseID
	}
	if res.APKInfo != nil {
		if res.APKInfo.PackageName != "" && c.packageName == "" {
			c.packageName = res.APKInfo.PackageName
		}
		if res.APKInfo.SuggestedSO != "" && c.targetSO == "" {
			c.targetSO = res.APKInfo.SuggestedSO
		}
	}
	if res.ExtractedSOPath != "" {
		c.extractedSOPath = res.ExtractedSOPath
	}
}

func (c *agentToolContext) setExtractedSO(path string) {
	if strings.TrimSpace(path) == "" {
		return
	}
	c.mu.Lock()
	c.extractedSOPath = path
	c.mu.Unlock()
}

func (c *agentToolContext) setDeviceSerial(serial string) {
	if strings.TrimSpace(serial) == "" {
		return
	}
	c.mu.Lock()
	if c.deviceSerial == "" {
		c.deviceSerial = strings.TrimSpace(serial)
	}
	c.mu.Unlock()
}

func agentToolSpecs() []ai.AgentToolSpec {
	return []ai.AgentToolSpec{
		{
			Name:        "apk_intake",
			Description: "Run CAP's 6-step automated APK triage pipeline (manifest/SHA-256, TLS cert/pinning scan, packer/obfuscation/VMP audit, JADX JNI mapping, radare2/ELF .so exports, and case artifact pinning).",
			ArgsHint:    `{"apk_path": "/path/to/app.apk", "case_id": "optional", "target_so": "optional-lib.so", "skip_jadx": false, "skip_r2": false}`,
		},
		{
			Name:        "device_status",
			Description: "List connected Android ADB devices and inspect proxy, CA certificate, root, and Companion Guard status.",
			ArgsHint:    `{"serial": "optional-device-serial"}`,
		},
		{
			Name:        "device_connect",
			Description: "Configure a connected Android device with CAP's MITM proxy, CA certificate, and Companion Guard.",
			ArgsHint:    `{"serial": "optional-device-serial", "install_cert": true, "vpn_mode": false, "install_companion": true}`,
		},
		{
			Name:        "device_install_launch",
			Description: "Check whether an APK package is installed on the Android device, optionally install it via adb install -r, check pidof, and launch the app.",
			ArgsHint:    `{"serial": "optional", "apk_path": "optional", "package_name": "com.example.app", "install": false, "launch": true}`,
		},
		{
			Name:        "frida_status",
			Description: "Check Frida toolchain readiness, Android frida-server running state/version match, and running processes on the device.",
			ArgsHint:    `{"serial": "optional", "port": 27042, "remote_host": ""}`,
		},
		{
			Name:        "frida_run_hook",
			Description: "Run a built-in or inline Frida JavaScript hook against a target package for a bounded capture window (default 8s, max 20s) and return captured hook events and logs. Supports spawn, attach, and launch_attach modes.",
			ArgsHint:    `{"serial": "optional", "target": "com.example.app", "mode": "spawn|attach|launch_attach", "script_id": "optional-builtin-id", "script_code": "optional-inline-js", "timeout_sec": 8}`,
		},
		{
			Name:        "flows_inspect",
			Description: "Query recently captured HTTP/HTTPS traffic flows from CAP's store and summarize endpoints, status codes, and detected signing parameters.",
			ArgsHint:    `{"host": "", "method": "", "search": "", "limit": 20}`,
		},
		{
			Name:        "static_analyze_so",
			Description: "Run static ELF/radare2 binary analysis on a native .so library (auto-extracting it from the active APK if given a .so basename) and return architecture, security mitigations, top JNI/native exports, imports, and strings.",
			ArgsHint:    `{"binary_path": "/path/to/libfoo.so or libfoo.so", "apk_path": "optional"}`,
		},
		{
			Name:        "deobf_scan",
			Description: "Audit an APK or native .so ELF binary for commercial packers, OLLVM/obfuscation, VMP indicators, and anti-debug/anti-Frida checks.",
			ArgsHint:    `{"target_path": "/path/to/app.apk or /path/to/libfoo.so"}`,
		},
		{
			Name:        "record_finding",
			Description: "Pin a structured key artifact (address/symbol/api/key/secret/hook/ioc) or save a Markdown investigation note into the active RE Case notebook.",
			ArgsHint:    `{"type": "artifact|note", "case_id": "optional", "kind": "symbol|address|api|key|hook|ioc", "label": "...", "value": "...", "title": "...", "category": "finding|observation|hypothesis|snippet|todo", "content": "...", "module": "ai-agent", "pinned": true}`,
		},
		{
			Name:        "shell_probe",
			Description: "Execute a strictly allowlisted read-only diagnostic command (adb devices -l, adb shell pidof ..., frida-ps -U, cap ai status, cap frida status, cap android status, etc.) with timeout and secret redaction.",
			ArgsHint:    `{"command": "adb devices -l"}`,
		},
	}
}

func (a *App) makeAgentToolHandler(toolCtx *agentToolContext) ai.AgentToolHandler {
	return func(ctx context.Context, call ai.AgentToolCall) (string, error) {
		toolName := strings.TrimSpace(call.Tool)
		args := call.Args
		if args == nil {
			args = map[string]any{}
		}

		switch toolName {
		case "apk_intake":
			return a.toolAPKIntake(ctx, toolCtx, args)
		case "device_status":
			return a.toolDeviceStatus(ctx, toolCtx, args)
		case "device_connect":
			return a.toolDeviceConnect(ctx, toolCtx, args)
		case "device_install_launch":
			return a.toolDeviceInstallLaunch(ctx, toolCtx, args)
		case "frida_status":
			return a.toolFridaStatus(ctx, toolCtx, args)
		case "frida_run_hook":
			return a.toolFridaRunHook(ctx, toolCtx, args)
		case "flows_inspect":
			return a.toolFlowsInspect(ctx, args)
		case "static_analyze_so":
			return a.toolStaticAnalyzeSO(ctx, toolCtx, args)
		case "deobf_scan":
			return a.toolDeobfScan(ctx, toolCtx, args)
		case "record_finding":
			return a.toolRecordFinding(ctx, toolCtx, args)
		case "shell_probe":
			return a.toolShellProbe(ctx, args)
		default:
			return "", fmt.Errorf("unknown CAP agent tool %q", toolName)
		}
	}
}

// --- Tool 1: apk_intake ---

func (a *App) toolAPKIntake(ctx context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	pipelineMgr, err := a.ensurePipelineManager()
	if err != nil {
		return "", err
	}
	caseID, defaultAPK, _, defaultSO, _, _ := toolCtx.snapshot()
	apkPath := firstNonEmpty(argString(args, "apk_path"), defaultAPK)
	if apkPath == "" {
		return "", errors.New("apk_path is required (provide apk_path or attach an APK to the active case)")
	}
	reqCaseID := firstNonEmpty(argString(args, "case_id"), caseID)
	if reqCaseID == defaultScratchpadCaseID {
		reqCaseID = ""
	}
	targetSO := firstNonEmpty(argString(args, "target_so"), defaultSO)

	a.mu.Lock()
	events := a.events
	a.mu.Unlock()

	res, err := pipelineMgr.RunAPKIntake(ctx, pipeline.PipelineRunRequest{
		CaseID:   reqCaseID,
		APKPath:  apkPath,
		TargetSO: targetSO,
		SkipJADX: argBool(args, "skip_jadx", false),
		SkipR2:   argBool(args, "skip_r2", false),
	}, func(ev pipeline.StageProgressEvent) {
		if events != nil {
			events.Emit(EventPipelineProgress, ev)
		}
	})
	if err != nil {
		return "", err
	}
	toolCtx.updateFromIntake(res)

	out := map[string]any{
		"case_id":           res.CaseID,
		"case_name":         res.CaseName,
		"extracted_so_path": res.ExtractedSOPath,
		"artifacts_added":   res.ArtifactsAdded,
		"notes_added":       res.NotesAdded,
		"elapsed_ms":        res.ElapsedMs,
	}
	if res.APKInfo != nil {
		out["package_name"] = res.APKInfo.PackageName
		out["suggested_so"] = res.APKInfo.SuggestedSO
		out["sha256"] = res.APKInfo.SHA256
		out["dex_count"] = res.APKInfo.DEXCount
		out["abis"] = res.APKInfo.ABIs
		out["native_libs"] = capStrings(res.APKInfo.NativeLibs, 15)
	}
	if res.TLSSummary != nil {
		out["tls_summary"] = res.TLSSummary
	}
	if res.DeobfSummary != nil {
		out["deobf_summary"] = res.DeobfSummary
	}
	if res.JADXJNISummary != nil {
		jni := *res.JADXJNISummary
		if len(jni.TopBindings) > 8 {
			jni.TopBindings = jni.TopBindings[:8]
		}
		out["jadx_jni_summary"] = jni
	}
	if res.R2Summary != nil {
		r2 := *res.R2Summary
		r2.TopExports = capStrings(r2.TopExports, 15)
		out["r2_summary"] = r2
	}
	return compactJSON(out), nil
}

// --- Tool 2: device_status ---

func (a *App) toolDeviceStatus(_ context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	requestedSerial := argString(args, "serial")
	devices, listErr := a.ListDevices()
	if listErr != nil && requestedSerial == "" {
		return compactJSON(map[string]any{
			"devices":       []any{},
			"proxy_running": a.IsProxyRunning(),
			"proxy_addr":    a.ProxyAddr(),
			"error":         listErr.Error(),
		}), nil
	}

	var serials []string
	if requestedSerial != "" {
		serials = []string{requestedSerial}
	} else {
		for _, d := range devices {
			if strings.TrimSpace(d.Serial) != "" {
				serials = append(serials, d.Serial)
				if d.State == "device" {
					toolCtx.setDeviceSerial(d.Serial)
				}
			}
		}
	}

	details := make([]map[string]any, 0, len(serials))
	for i, s := range serials {
		if i >= 5 {
			break
		}
		entry := map[string]any{"serial": s}
		if st, err := a.GetDeviceConnectionStatus(s); err == nil && st != nil {
			entry["adb_state"] = st.ADBState
			entry["connected"] = st.Connected
			entry["model"] = st.Model
			entry["android_version"] = st.AndroidVersion
			entry["rooted"] = st.Rooted
			entry["mode"] = st.Mode
			entry["proxy_address"] = st.ProxyAddress
			entry["proxy_mismatch"] = st.ProxyMismatch
			entry["cert_status"] = st.CertStatus
			entry["companion"] = st.Companion
		} else if err != nil {
			entry["status_error"] = err.Error()
		}
		details = append(details, entry)
	}

	return compactJSON(map[string]any{
		"device_count":  len(devices),
		"devices":       devices,
		"statuses":      details,
		"proxy_running": a.IsProxyRunning(),
		"proxy_addr":    a.ProxyAddr(),
	}), nil
}

// --- Tool 3: device_connect ---

func (a *App) toolDeviceConnect(_ context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	serial, err := a.resolveDeviceSerial(toolCtx, argString(args, "serial"))
	if err != nil {
		return "", err
	}
	port := strings.TrimSpace(argString(args, "port"))
	if port == "" {
		port = a.expectedProxyPort()
	}
	installCert := argBool(args, "install_cert", true)
	vpnMode := argBool(args, "vpn_mode", false)
	installCompanion := argBool(args, "install_companion", true)

	st, err := a.ConnectDeviceAdvanced(serial, port, installCert, vpnMode, installCompanion)
	if err != nil {
		return "", err
	}
	toolCtx.setDeviceSerial(serial)
	return compactJSON(st), nil
}

// --- Tool 4: device_install_launch ---

func (a *App) toolDeviceInstallLaunch(ctx context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	_, defaultAPK, defaultPkg, _, _, _ := toolCtx.snapshot()
	serial, err := a.resolveDeviceSerial(toolCtx, argString(args, "serial"))
	if err != nil {
		return "", err
	}
	if !reValidSerial.MatchString(serial) || strings.HasPrefix(serial, "-") {
		return "", fmt.Errorf("invalid device serial %q", serial)
	}
	pkg := firstNonEmpty(argString(args, "package_name"), defaultPkg)
	apkPath := firstNonEmpty(argString(args, "apk_path"), defaultAPK)
	doInstall := argBool(args, "install", false)
	doLaunch := argBool(args, "launch", true)

	if pkg != "" && !reValidAndroidPkg.MatchString(pkg) {
		return "", fmt.Errorf("invalid Android package name %q", pkg)
	}
	if pkg == "" && apkPath == "" {
		return "", errors.New("package_name or apk_path is required")
	}

	out := map[string]any{
		"serial":       serial,
		"package_name": pkg,
	}

	// 1. Check whether package is currently installed via `adb -s <serial> shell pm path <pkg>`.
	installed := false
	if pkg != "" {
		pmOut, pmErr := runADBDirect(ctx, serial, 12*time.Second, "shell", "pm", "path", pkg)
		out["pm_path"] = strings.TrimSpace(pmOut)
		if pmErr == nil && strings.Contains(pmOut, "package:") {
			installed = true
		}
		out["already_installed"] = installed
	}

	// 2. Install APK if requested or not yet installed and apk_path was provided.
	if (doInstall || !installed) && apkPath != "" {
		resolvedAPK, pathErr := resolveRegularFilePath(apkPath)
		if pathErr != nil {
			return "", fmt.Errorf("invalid apk_path: %w", pathErr)
		}
		instOut, instErr := runADBDirect(ctx, serial, 60*time.Second, "install", "-r", resolvedAPK)
		out["install_attempted"] = true
		out["install_output"] = strings.TrimSpace(instOut)
		if instErr != nil {
			out["install_error"] = instErr.Error()
			return compactJSON(out), fmt.Errorf("adb install failed: %w", instErr)
		}
		installed = true
	}
	out["installed"] = installed

	// 3. Check current pidof.
	if pkg != "" {
		pidOut, _ := runADBDirect(ctx, serial, 8*time.Second, "shell", "pidof", pkg)
		pidStr := strings.TrimSpace(pidOut)
		out["pid_before_launch"] = pidStr

		// 4. Launch app via monkey if requested.
		if doLaunch {
			launchOut, launchErr := runADBDirect(ctx, serial, 15*time.Second,
				"shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1")
			out["launch_output"] = strings.TrimSpace(launchOut)
			if launchErr != nil {
				out["launch_error"] = launchErr.Error()
			} else {
				out["launched"] = true
			}
			// Brief settle before checking pidof.
			select {
			case <-ctx.Done():
			case <-time.After(800 * time.Millisecond):
			}
			pidAfter, _ := runADBDirect(ctx, serial, 8*time.Second, "shell", "pidof", pkg)
			out["pid"] = strings.TrimSpace(pidAfter)
		} else {
			out["pid"] = pidStr
		}
	}

	toolCtx.setDeviceSerial(serial)
	return compactJSON(out), nil
}

// --- Tool 5: frida_status ---

func (a *App) toolFridaStatus(_ context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	serial, err := a.resolveDeviceSerial(toolCtx, argString(args, "serial"))
	if err != nil {
		// Still report host toolchain readiness even if no device is attached.
		tc := a.GetFridaToolchain(false)
		return compactJSON(map[string]any{
			"toolchain": tc,
			"error":     err.Error(),
		}), nil
	}
	port := argInt(args, "port", a.defaultFridaPort())
	remoteHost := argString(args, "remote_host")

	tc := a.GetFridaToolchain(false)
	serverStatus, statusErr := a.GetFridaServerStatus(serial, port)
	procs, procErr := a.ListFridaProcesses(serial, remoteHost)

	runningProcs := make([]frida.ProcessEntry, 0, 30)
	for _, p := range procs {
		if p.Running || p.PID > 0 {
			runningProcs = append(runningProcs, p)
			if len(runningProcs) >= 30 {
				break
			}
		}
	}

	out := map[string]any{
		"serial":            serial,
		"toolchain_ready":   tc.Ready,
		"toolchain_driver":  tc.Driver,
		"frida_version":     tc.FridaVersion,
		"server_status":     serverStatus,
		"process_count":     len(procs),
		"running_processes": runningProcs,
	}
	if statusErr != nil {
		out["server_status_error"] = statusErr.Error()
	}
	if procErr != nil {
		out["processes_error"] = procErr.Error()
	}
	return compactJSON(out), nil
}

// --- Tool 6: frida_run_hook ---

func (a *App) toolFridaRunHook(ctx context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	_, _, defaultPkg, _, _, _ := toolCtx.snapshot()
	serial, err := a.resolveDeviceSerial(toolCtx, argString(args, "serial"))
	if err != nil {
		return "", err
	}
	target := firstNonEmpty(argString(args, "target"), argString(args, "package_name"), defaultPkg)
	if target == "" {
		return "", errors.New("target package or process name is required")
	}

	scriptID := argString(args, "script_id")
	scriptCode := argString(args, "script_code")
	scriptName := argString(args, "script_name")

	if strings.TrimSpace(scriptCode) == "" && scriptID != "" {
		scripts := a.ListFridaScripts()
		for _, sc := range scripts {
			if strings.EqualFold(sc.ID, scriptID) || strings.EqualFold(sc.Name, scriptID) {
				scriptCode = sc.Code
				scriptID = sc.ID
				if scriptName == "" {
					scriptName = sc.Name
				}
				break
			}
		}
		if strings.TrimSpace(scriptCode) == "" {
			avail := make([]string, 0, len(scripts))
			for _, sc := range scripts {
				avail = append(avail, sc.ID)
			}
			return "", fmt.Errorf("frida script_id %q not found; available: %s", scriptID, strings.Join(capStrings(avail, 12), ", "))
		}
	}
	if strings.TrimSpace(scriptCode) == "" {
		// Default safe lightweight runtime probe script when neither script_id nor script_code was provided.
		scriptName = "agent-runtime-probe"
		scriptCode = `
Java.perform(function () {
  send({ category: "lifecycle", message: "Java runtime ready", pkg: Java.androidVersion });
  var mods = Process.enumerateModules().slice(0, 20).map(function (m) { return m.name + "@" + m.base; });
  send({ category: "native", message: "Loaded modules sample", modules: mods });
});
`
	}

	port := argInt(args, "port", a.defaultFridaPort())
	remoteHost := argString(args, "remote_host")

	mode := strings.ToLower(strings.TrimSpace(argString(args, "mode")))
	if mode != frida.ModeSpawn && mode != frida.ModeAttach && mode != frida.ModeLaunchAttach {
		// Default to "spawn" when the target process is not running, otherwise "attach".
		mode = frida.ModeSpawn
		if procs, listErr := a.ListFridaProcesses(serial, remoteHost); listErr == nil {
			for _, p := range procs {
				if p.Running && (strings.EqualFold(p.Identifier, target) || strings.EqualFold(p.Name, target)) {
					mode = frida.ModeAttach
					break
				}
			}
		}
	}

	timeoutSec := argInt(args, "timeout_sec", defaultFridaHookSec)
	if timeoutSec < minFridaHookSec {
		timeoutSec = minFridaHookSec
	} else if timeoutSec > maxFridaHookSec {
		timeoutSec = maxFridaHookSec
	}

	cfg := frida.SessionConfig{
		Serial:     serial,
		Target:     target,
		Mode:       mode,
		ScriptCode: scriptCode,
		ScriptID:   scriptID,
		ScriptName: firstNonEmpty(scriptName, "ai-agent-hook"),
		RemoteHost: remoteHost,
		Port:       port,
		NoPause:    true,
	}

	if _, err := a.StartFridaSession(cfg); err != nil {
		return "", err
	}
	defer func() {
		_ = a.StopFridaSession()
	}()

	deadline := time.NewTimer(time.Duration(timeoutSec) * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()

waitLoop:
	for {
		select {
		case <-ctx.Done():
			break waitLoop
		case <-deadline.C:
			break waitLoop
		case <-ticker.C:
			st := a.GetFridaSessionState()
			if st != nil && !st.Running && (st.Status == frida.StatusStopped || st.Status == frida.StatusError) {
				break waitLoop
			}
		}
	}

	st := a.GetFridaSessionState()
	if st == nil {
		return compactJSON(map[string]any{
			"target": target,
			"mode":   mode,
			"status": "stopped",
			"events": []any{},
		}), nil
	}

	events := st.Events
	if len(events) > 40 {
		events = events[len(events)-40:]
	}
	return compactJSON(map[string]any{
		"target":      target,
		"mode":        mode,
		"status":      st.Status,
		"pid":         st.PID,
		"elapsed_ms":  st.ElapsedMs,
		"event_count": st.EventCount,
		"hook_count":  st.HookCount,
		"error_count": st.ErrorCount,
		"error":       st.Error,
		"events":      events,
	}), nil
}

// --- Tool 7: flows_inspect ---

func (a *App) toolFlowsInspect(_ context.Context, args map[string]any) (string, error) {
	if a.store == nil {
		return compactJSON(map[string]any{
			"total_returned": 0,
			"flows":          []any{},
			"note":           "flow store is not initialized",
		}), nil
	}
	host := argString(args, "host")
	method := argString(args, "method")
	search := argString(args, "search")
	limit := argInt(args, "limit", 20)
	if limit <= 0 {
		limit = 20
	} else if limit > 50 {
		limit = 50
	}

	flows := a.GetFlows(host, method, search, limit)
	if len(flows) == 0 && host != "" && !strings.Contains(host, ":") {
		// Match host:port flows (e.g. host="127.0.0.1" matching "127.0.0.1:58720") when exact host query is empty.
		candidates := a.GetFlows("", method, search, 200)
		hostLower := strings.ToLower(strings.TrimSpace(host))
		hostPrefix := hostLower + ":"
		for _, f := range candidates {
			fh := strings.ToLower(strings.TrimSpace(f.Host))
			if fh == hostLower || strings.HasPrefix(fh, hostPrefix) {
				flows = append(flows, f)
				if len(flows) >= limit {
					break
				}
			}
		}
	}
	hostCounts := make(map[string]int)
	summaries := make([]map[string]any, 0, len(flows))
	for i, f := range flows {
		hostCounts[f.Host]++
		item := map[string]any{
			"id":         f.ID,
			"method":     f.Method,
			"host":       f.Host,
			"path":       f.Path,
			"status":     f.Status,
			"latency_ms": f.Latency,
			"body_type":  f.BodyType,
			"time":       f.Time,
		}
		if i < 15 {
			if detail, err := a.GetFlowDetail(f.ID); err == nil && detail != nil {
				if len(detail.SignParams) > 0 {
					item["sign_params"] = detail.SignParams
				}
				if len(detail.Tags) > 0 {
					item["tags"] = detail.Tags
				}
			}
		}
		summaries = append(summaries, item)
	}

	return compactJSON(map[string]any{
		"total_returned": len(summaries),
		"hosts":          hostCounts,
		"flows":          summaries,
	}), nil
}

// --- Tool 8: static_analyze_so ---

func (a *App) toolStaticAnalyzeSO(ctx context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	retoolsMgr, err := a.ensureRetoolsManager()
	if err != nil {
		return "", err
	}
	caseID, defaultAPK, _, defaultSO, extractedSO, _ := toolCtx.snapshot()
	binaryPath := firstNonEmpty(argString(args, "binary_path"), argString(args, "so_path"), defaultSO, extractedSO)
	apkPath := firstNonEmpty(argString(args, "apk_path"), defaultAPK)

	if binaryPath == "" && apkPath == "" {
		return "", errors.New("binary_path (or active case target_so / target_apk) is required")
	}

	resolvedPath := ""
	if binaryPath != "" {
		if p, ok := resolveExistingRegularFile(binaryPath); ok {
			resolvedPath = p
		}
	}
	if resolvedPath == "" && extractedSO != "" {
		if binaryPath == "" || strings.EqualFold(filepath.Base(extractedSO), filepath.Base(binaryPath)) {
			if p, ok := resolveExistingRegularFile(extractedSO); ok {
				resolvedPath = p
			}
		}
	}
	if resolvedPath == "" && apkPath != "" {
		extracted, extErr := a.extractSOFromAPKForAgent(apkPath, caseID, binaryPath)
		if extErr != nil {
			return "", extErr
		}
		resolvedPath = extracted
		toolCtx.setExtractedSO(extracted)
	}
	if resolvedPath == "" {
		return "", fmt.Errorf("native binary %q not found on disk and no APK path available to extract it", binaryPath)
	}

	analysis, err := retoolsMgr.AnalyzeBinary(ctx, resolvedPath)
	if err != nil {
		return "", err
	}

	exports := make([]retools.BinarySymbol, len(analysis.Exports))
	copy(exports, analysis.Exports)
	sort.SliceStable(exports, func(i, j int) bool {
		return agentExportRank(exports[i]) > agentExportRank(exports[j])
	})
	topExports := make([]string, 0, min(len(exports), 30))
	for i := 0; i < len(exports) && i < 30; i++ {
		if exports[i].Addr != "" {
			topExports = append(topExports, fmt.Sprintf("%s@%s", exports[i].Name, exports[i].Addr))
		} else {
			topExports = append(topExports, exports[i].Name)
		}
	}

	topImports := make([]string, 0, min(len(analysis.Imports), 25))
	for i := 0; i < len(analysis.Imports) && i < 25; i++ {
		topImports = append(topImports, analysis.Imports[i].Name)
	}

	sampleStrings := make([]string, 0, min(len(analysis.Strings), 30))
	for i := 0; i < len(analysis.Strings) && i < 30; i++ {
		val := strings.TrimSpace(analysis.Strings[i].Value)
		if val == "" {
			continue
		}
		if len(val) > 120 {
			val = val[:120] + "..."
		}
		sampleStrings = append(sampleStrings, val)
	}

	return compactJSON(map[string]any{
		"file_path":      analysis.FilePath,
		"file_name":      analysis.FileName,
		"file_size":      analysis.FileSize,
		"format":         analysis.Format,
		"arch":           analysis.Arch,
		"bits":           analysis.Bits,
		"engine":         analysis.Engine,
		"mitigations":    analysis.Mitigations,
		"function_count": len(analysis.Functions),
		"export_count":   len(analysis.Exports),
		"import_count":   len(analysis.Imports),
		"string_count":   len(analysis.Strings),
		"top_exports":    topExports,
		"top_imports":    topImports,
		"sample_strings": sampleStrings,
		"warnings":       analysis.Warnings,
	}), nil
}

// --- Tool 9: deobf_scan ---

func (a *App) toolDeobfScan(_ context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	_, defaultAPK, _, defaultSO, extractedSO, _ := toolCtx.snapshot()
	targetPath := firstNonEmpty(argString(args, "target_path"), argString(args, "apk_path"), defaultAPK, extractedSO, defaultSO)
	if targetPath == "" {
		return "", errors.New("target_path is required (APK or ELF .so path)")
	}
	resolved, err := resolveRegularFilePath(targetPath)
	if err != nil {
		return "", err
	}

	rep, err := a.ScanProtection(resolved)
	if err != nil {
		return "", err
	}

	obf := rep.Obfuscation
	if len(obf) > 15 {
		obf = obf[:15]
	}
	vmp := rep.VMPIndicators
	if len(vmp) > 15 {
		vmp = vmp[:15]
	}
	antiDbg := rep.AntiDebugFindings
	if len(antiDbg) > 20 {
		antiDbg = antiDbg[:20]
	}
	audits := rep.SOAudits
	if len(audits) > 10 {
		audits = audits[:10]
	}

	return compactJSON(map[string]any{
		"target_path":         rep.TargetPath,
		"target_kind":         rep.TargetKind,
		"risk_score":          rep.RiskScore,
		"hardening_level":     rep.HardeningLevel,
		"packers":             rep.Packers,
		"obfuscation":         obf,
		"vmp_indicators":      vmp,
		"anti_debug_findings": antiDbg,
		"so_audits":           audits,
		"recommendations":     capStrings(rep.Recommendations, 12),
		"summary":             rep.Summary,
	}), nil
}

// --- Tool 10: record_finding ---

func (a *App) toolRecordFinding(_ context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	notesMgr, err := a.ensureNotesManager()
	if err != nil {
		return "", err
	}
	caseID, _, _, _, _, _ := toolCtx.snapshot()
	targetCaseID := firstNonEmpty(argString(args, "case_id"), caseID)
	if targetCaseID == defaultScratchpadCaseID {
		// Pass empty so notesMgr targets the active case or creates a scratchpad case automatically.
		targetCaseID = ""
	}

	recType := strings.ToLower(strings.TrimSpace(argString(args, "type")))
	title := argString(args, "title")
	content := argString(args, "content")
	label := argString(args, "label")
	value := argString(args, "value")
	module := firstNonEmpty(argString(args, "module"), "ai-agent")
	pinned := argBool(args, "pinned", true)

	isNote := recType == "note" || (recType != "artifact" && content != "" && value == "")
	if isNote {
		if title == "" {
			title = firstNonEmpty(label, "AI Agent Finding")
		}
		if content == "" {
			content = value
		}
		if content == "" {
			return "", errors.New("content is required when recording a note")
		}
		category := firstNonEmpty(argString(args, "category"), notes.NoteCategoryFinding)
		entry, err := notesMgr.UpsertNote(targetCaseID, notes.UpsertNoteRequest{
			Title:    title,
			Category: category,
			Module:   module,
			Content:  content,
			Pinned:   pinned,
		})
		if err != nil {
			return "", err
		}
		return compactJSON(map[string]any{
			"recorded": "note",
			"id":       entry.ID,
			"title":    entry.Title,
			"category": entry.Category,
			"pinned":   entry.Pinned,
		}), nil
	}

	if label == "" {
		label = firstNonEmpty(title, "AI Finding")
	}
	if value == "" {
		value = content
	}
	if value == "" {
		return "", errors.New("value is required when recording an artifact")
	}
	kind := firstNonEmpty(argString(args, "kind"), notes.ArtifactKindSymbol)
	art, err := notesMgr.UpsertArtifact(targetCaseID, notes.UpsertArtifactRequest{
		Kind:   kind,
		Label:  label,
		Value:  value,
		Module: module,
		Note:   argString(args, "note"),
		Pinned: pinned,
	})
	if err != nil {
		return "", err
	}
	return compactJSON(map[string]any{
		"recorded": "artifact",
		"id":       art.ID,
		"kind":     art.Kind,
		"label":    art.Label,
		"value":    art.Value,
		"pinned":   art.Pinned,
	}), nil
}

// --- Tool 11: shell_probe ---

func (a *App) toolShellProbe(ctx context.Context, args map[string]any) (string, error) {
	cmd := firstNonEmpty(argString(args, "command"), argString(args, "cmd"))
	if cmd == "" {
		return "", errors.New("command is required")
	}
	secrets := a.collectActiveAISecrets()
	res := ai.RunDiagnosticCommand(ctx, cmd, 25*time.Second, secrets)
	return compactJSON(res), nil
}

// ==================== Tool Helpers ====================

func (a *App) resolveDeviceSerial(toolCtx *agentToolContext, explicit string) (string, error) {
	if s := strings.TrimSpace(explicit); s != "" {
		return s, nil
	}
	if toolCtx != nil {
		_, _, _, _, _, saved := toolCtx.snapshot()
		if saved != "" {
			return saved, nil
		}
	}
	devices, err := a.ListDevices()
	if err != nil {
		return "", fmt.Errorf("list Android devices: %w", err)
	}
	for _, d := range devices {
		if d.State == "device" && strings.TrimSpace(d.Serial) != "" {
			return strings.TrimSpace(d.Serial), nil
		}
	}
	if len(devices) > 0 && strings.TrimSpace(devices[0].Serial) != "" {
		return strings.TrimSpace(devices[0].Serial), nil
	}
	return "", errors.New("no connected Android device found via ADB")
}

func runADBDirect(ctx context.Context, serial string, timeout time.Duration, adbArgs ...string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	fullArgs := make([]string, 0, len(adbArgs)+2)
	if strings.TrimSpace(serial) != "" {
		fullArgs = append(fullArgs, "-s", strings.TrimSpace(serial))
	}
	fullArgs = append(fullArgs, adbArgs...)

	cmd := exec.CommandContext(runCtx, "adb", fullArgs...)
	var outBuf bytes.Buffer
	w := &cappedWriter{buf: &outBuf, max: maxAgentADBOutBytes}
	cmd.Stdout = w
	cmd.Stderr = w
	err := cmd.Run()
	return w.String(), err
}

type cappedWriter struct {
	mu  sync.Mutex
	buf *bytes.Buffer
	max int
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	remain := w.max - w.buf.Len()
	if remain > 0 {
		if len(p) > remain {
			_, _ = w.buf.Write(p[:remain])
		} else {
			_, _ = w.buf.Write(p)
		}
	}
	return len(p), nil
}

func (w *cappedWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func (a *App) extractSOFromAPKForAgent(apkPath, caseID, desiredSO string) (string, error) {
	resolvedAPK, err := resolveRegularFilePath(apkPath)
	if err != nil {
		return "", fmt.Errorf("resolve apk_path: %w", err)
	}
	zr, err := zip.OpenReader(resolvedAPK)
	if err != nil {
		return "", fmt.Errorf("open APK zip: %w", err)
	}
	defer zr.Close()

	desiredClean := strings.ToLower(strings.TrimSpace(filepath.Base(filepath.ToSlash(desiredSO))))
	var best *zip.File
	bestScore := -1
	for _, f := range zr.File {
		norm := strings.TrimPrefix(filepath.ToSlash(f.Name), "./")
		lower := strings.ToLower(norm)
		if !strings.HasPrefix(lower, "lib/") || !strings.HasSuffix(lower, ".so") {
			continue
		}
		baseLower := strings.ToLower(filepath.Base(norm))
		if desiredClean != "" {
			if baseLower != desiredClean && !strings.Contains(baseLower, desiredClean) {
				continue
			}
		}
		score := abiPreferenceRank(lower)
		if desiredClean != "" && baseLower == desiredClean {
			score += 100
		}
		if score > bestScore {
			bestScore = score
			best = f
		}
	}
	if best == nil {
		return "", fmt.Errorf("native library %q not found inside APK %q", desiredSO, filepath.Base(resolvedAPK))
	}
	if best.UncompressedSize64 > maxAgentExtractedSO {
		return "", fmt.Errorf("native library %q exceeds 128 MiB extraction cap", filepath.Base(best.Name))
	}

	safeCase := sanitizeAgentDirSegment(caseID)
	safeBase := sanitizeAgentDirSegment(filepath.Base(filepath.ToSlash(best.Name)))
	if !strings.HasSuffix(strings.ToLower(safeBase), ".so") {
		safeBase += ".so"
	}

	a.mu.Lock()
	capDir := a.certDir
	a.mu.Unlock()
	if strings.TrimSpace(capDir) == "" {
		capDir = os.TempDir()
	}

	extractDir := filepath.Join(capDir, "pipeline", "extracted", safeCase)
	if err := os.MkdirAll(extractDir, 0o700); err != nil {
		return "", fmt.Errorf("create extract dir: %w", err)
	}
	dstPath := filepath.Clean(filepath.Join(extractDir, safeBase))
	if !strings.HasPrefix(dstPath, filepath.Clean(extractDir)+string(os.PathSeparator)) {
		return "", errors.New("extracted .so path escapes extract directory")
	}

	rc, err := best.Open()
	if err != nil {
		return "", fmt.Errorf("open APK entry %q: %w", best.Name, err)
	}
	defer rc.Close()

	data, err := io.ReadAll(io.LimitReader(rc, maxAgentExtractedSO+1))
	if err != nil {
		return "", fmt.Errorf("read APK entry %q: %w", best.Name, err)
	}
	if int64(len(data)) > maxAgentExtractedSO {
		return "", fmt.Errorf("native library %q exceeds 128 MiB extraction cap", safeBase)
	}
	if err := fsutil.WriteFileAtomic(dstPath, data, 0o600); err != nil {
		return "", fmt.Errorf("write extracted .so: %w", err)
	}
	return dstPath, nil
}

func abiPreferenceRank(entryLower string) int {
	switch {
	case strings.Contains(entryLower, "/arm64-v8a/"):
		return 50
	case strings.Contains(entryLower, "/armeabi-v7a/"):
		return 40
	case strings.Contains(entryLower, "/armeabi/"):
		return 30
	case strings.Contains(entryLower, "/x86_64/"):
		return 20
	case strings.Contains(entryLower, "/x86/"):
		return 10
	default:
		return 5
	}
}

func agentExportRank(sym retools.BinarySymbol) int {
	name := sym.Name
	switch {
	case name == "JNI_OnLoad":
		return 100
	case sym.IsJNI || strings.HasPrefix(name, "Java_"):
		return 80
	case strings.Contains(strings.ToLower(name), "sign") || strings.Contains(strings.ToLower(name), "encrypt") || strings.Contains(strings.ToLower(name), "crypto"):
		return 60
	default:
		return 10
	}
}

func sanitizeAgentDirSegment(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "default"
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.TrimLeft(b.String(), ".")
	if out == "" {
		return "default"
	}
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

func resolveExistingRegularFile(raw string) (string, bool) {
	p, err := resolveRegularFilePath(raw)
	if err != nil {
		return "", false
	}
	return p, true
}

func resolveRegularFilePath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("file path is empty")
	}
	if strings.HasPrefix(trimmed, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			trimmed = filepath.Join(home, trimmed[2:])
		}
	}
	abs, err := filepath.Abs(filepath.Clean(trimmed))
	if err != nil {
		return "", err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return "", err
	}
	if st.IsDir() || !st.Mode().IsRegular() {
		return "", fmt.Errorf("%q is not a regular file", abs)
	}
	return abs, nil
}

func argString(args map[string]any, key string) string {
	v, ok := args[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case fmt.Stringer:
		return strings.TrimSpace(x.String())
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case bool:
		return strconv.FormatBool(x)
	default:
		return strings.TrimSpace(fmt.Sprintf("%v", v))
	}
}

func argBool(args map[string]any, key string, def bool) bool {
	v, ok := args[key]
	if !ok || v == nil {
		return def
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		b, err := strconv.ParseBool(strings.TrimSpace(x))
		if err == nil {
			return b
		}
		return def
	case float64:
		return x != 0
	default:
		return def
	}
}

func argInt(args map[string]any, key string, def int) int {
	v, ok := args[key]
	if !ok || v == nil {
		return def
	}
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(x)); err == nil {
			return n
		}
		return def
	default:
		return def
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func capStrings(in []string, maxLen int) []string {
	if len(in) <= maxLen {
		return in
	}
	return in[:maxLen]
}

func compactJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf(`{"marshal_error":%q}`, err.Error())
	}
	return string(b)
}
