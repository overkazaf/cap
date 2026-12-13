package wailsgui

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/export/agent"
	"github.com/overkazaf/cap/internal/frida"
	"github.com/overkazaf/cap/internal/httpcodec"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/notify"
	"github.com/overkazaf/cap/internal/types"
)

const (
	copilotContextMaxFlows      = 40
	copilotContextMaxBlackboard = 12
	copilotADBProbeTimeout      = 4 * time.Second
	copilotMaxFlowsSearchLimit  = 100
	copilotDefaultSearchLimit   = 30
)

type copilotTestHooks struct {
	adbFn         func(ctx context.Context, serial string, timeout time.Duration, args ...string) (string, error)
	fridaServerFn func(serial string, port int) (*frida.ServerStatus, error)
	fridaStateFn  func() *frida.SessionState
	fridaToolFn   func() frida.ToolchainInfo
}

var (
	copilotRunnersMu sync.Mutex
	copilotRunners   = map[*App]*ai.CopilotRunner{}

	copilotHooksMu  sync.Mutex
	copilotHooksMap = map[*App]*copilotTestHooks{}

	audioMediaKeywords = []string{
		"audio", "m3u8", ".mp3", ".aac", ".m4a", ".flac", ".ogg", ".wav", ".opus", ".ts",
		"mpegurl", "dash+xml", ".mpd", "hls", "stream", "/play", "play-url", "playurl", "player", "playback",
		"drm", "widevine", "fairplay", "license", "media", "song", "music", "voice", "podcast", "sound",
	}
)

func setCopilotTestHooks(a *App, h *copilotTestHooks) {
	copilotHooksMu.Lock()
	defer copilotHooksMu.Unlock()
	if h == nil {
		delete(copilotHooksMap, a)
		return
	}
	copilotHooksMap[a] = h
}

func getCopilotTestHooks(a *App) *copilotTestHooks {
	copilotHooksMu.Lock()
	defer copilotHooksMu.Unlock()
	return copilotHooksMap[a]
}

// ensureCopilotRunner returns the Manager-owned ai.CopilotRunner (or lazily creates
// a fallback per-App runner backed by <capDir>/ai-copilot/) sharing ConfigStore & UsageStore.
func (a *App) ensureCopilotRunner() (*ai.CopilotRunner, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	if runner := mgr.Copilot(); runner != nil {
		return runner, nil
	}

	copilotRunnersMu.Lock()
	defer copilotRunnersMu.Unlock()
	if existing := copilotRunners[a]; existing != nil {
		return existing, nil
	}
	capDir := a.capBaseDir()
	runner := ai.NewCopilotRunner(capDir, mgr.Store(), ai.NewClient())
	if mgr.Usage() != nil {
		runner.SetUsageStore(mgr.Usage())
	}
	copilotRunners[a] = runner
	return runner, nil
}

// cancelAllCopilotRuns cancels any in-flight Copilot requests on this App instance.
func (a *App) cancelAllCopilotRuns() {
	a.mu.Lock()
	aiMgr := a.aiMgr
	a.mu.Unlock()
	if aiMgr != nil {
		aiMgr.CancelAllCopilots()
	}

	copilotRunnersMu.Lock()
	runner := copilotRunners[a]
	copilotRunnersMu.Unlock()
	if runner != nil {
		runner.CancelAll()
	}
}

// releaseCopilotRunner cancels active runs and removes the per-App CopilotRunner entry.
func (a *App) releaseCopilotRunner() {
	a.mu.Lock()
	aiMgr := a.aiMgr
	a.mu.Unlock()
	if aiMgr != nil {
		aiMgr.CancelAllCopilots()
	}

	copilotRunnersMu.Lock()
	runner := copilotRunners[a]
	delete(copilotRunners, a)
	copilotRunnersMu.Unlock()
	if runner != nil {
		runner.CancelAll()
	}
}

func (a *App) emitCopilotEvent(ev ai.CopilotEvent) {
	a.mu.Lock()
	events := a.events
	a.mu.Unlock()
	if events != nil {
		events.Emit(EventAICopilot, ev)
	}
}

func (a *App) resolveCopilotCaseID(caseID string) string {
	if trimmed := strings.TrimSpace(caseID); trimmed != "" {
		// Preserve non-empty caller-supplied caseID verbatim so CopilotRunner
		// can strictly reject path-traversal attempts (e.g. "../escape").
		return trimmed
	}
	return a.resolveAgentCaseID("")
}

// ==================== Wails Copilot RPCs ====================

// GetAICopilotSession returns the persisted Copilot conversation history for caseID.
func (a *App) GetAICopilotSession(caseID string) (*ai.CopilotSession, error) {
	runner, err := a.ensureCopilotRunner()
	if err != nil {
		return nil, err
	}
	return runner.GetSession(a.resolveCopilotCaseID(caseID))
}

// SendAICopilotMessage sends one conversational message to the module-aware CAP
// Copilot, hydrating live workspace/flow/swarm/Frida/gateway context, executing
// read-only inspection tools up to the configured max_steps budget (or unlimited),
// and streaming live EventAICopilot reasoning & tool updates.
func (a *App) SendAICopilotMessage(req ai.CopilotChatRequest) (*ai.CopilotMessage, error) {
	runner, err := a.ensureCopilotRunner()
	if err != nil {
		return nil, err
	}
	req.CaseID = a.resolveCopilotCaseID(req.CaseID)
	if strings.TrimSpace(req.Locale) == "" {
		req.Locale = a.GetSetting("locale")
	}
	if strings.TrimSpace(req.DeviceSerial) == "" {
		a.deviceMu.Lock()
		if len(a.connectedDevices) == 1 {
			for serial := range a.connectedDevices {
				req.DeviceSerial = strings.TrimSpace(serial)
			}
		}
		a.deviceMu.Unlock()
	}

	c := a.lookupCaseForHarness(req.CaseID)
	toolCtx := newAgentToolContext(ai.AgentRunRequest{
		CaseID:       req.CaseID,
		DeviceSerial: req.DeviceSerial,
	})
	if c != nil {
		toolCtx = newAgentToolContext(ai.AgentRunRequest{
			CaseID:       req.CaseID,
			CaseName:     c.Name,
			TargetAPK:    c.TargetAPK,
			PackageName:  c.PackageName,
			TargetSO:     c.TargetSO,
			DeviceSerial: req.DeviceSerial,
		})
	}

	liveContext := a.buildCopilotLiveContext(req, c)
	specs := copilotToolSpecs()
	handler := a.makeCopilotToolHandler(toolCtx, req)

	reply, _, err := runner.Chat(a.appBaseContext(), req, specs, handler, liveContext, a.emitCopilotEvent)
	if err != nil {
		return nil, err
	}
	if reply != nil && !reply.Fallback {
		summary := truncateCopilotUTF8(strings.TrimSpace(reply.Content), 240)
		if summary == "" {
			summary = "Cipher finished responding."
		}
		a.NotifyTaskEvent(notify.TaskEvent{
			Event:      notify.EventCopilotComplete,
			Severity:   notify.SeveritySuccess,
			Title:      fmt.Sprintf("Cipher Copilot Completed (%s)", firstNonEmpty(strings.TrimSpace(req.Module), "general")),
			Summary:    summary,
			Workspace:  req.CaseID,
			DurationMs: reply.LatencyMs,
			Fields: map[string]string{
				"module":     firstNonEmpty(strings.TrimSpace(req.Module), "general"),
				"model":      reply.Model,
				"tool_steps": fmt.Sprintf("%d", len(reply.ToolSteps)),
			},
		})
	}
	return reply, nil
}

// CancelAICopilot cancels an in-flight Copilot turn for caseID.
func (a *App) CancelAICopilot(caseID string) (bool, error) {
	runner, err := a.ensureCopilotRunner()
	if err != nil {
		return false, err
	}
	return runner.Cancel(a.resolveCopilotCaseID(caseID)), nil
}

// NudgeAICopilot queues a live mid-run steering note for an active Copilot turn
// on caseID, reporting whether an active run accepted the note.
func (a *App) NudgeAICopilot(caseID, note string) bool {
	runner, err := a.ensureCopilotRunner()
	if err != nil {
		return false
	}
	return runner.Nudge(a.resolveCopilotCaseID(caseID), note)
}

// ClearAICopilotSession cancels any active Copilot turn and deletes the persisted session for caseID.
func (a *App) ClearAICopilotSession(caseID string) error {
	runner, err := a.ensureCopilotRunner()
	if err != nil {
		return err
	}
	return runner.ClearSession(a.resolveCopilotCaseID(caseID))
}

// ==================== Live Module Context Hydrator ====================

func (a *App) buildCopilotLiveContext(req ai.CopilotChatRequest, c *notes.Case) string {
	var b strings.Builder

	// 1. Active Workspace / Case metadata
	b.WriteString("### Active Workspace & Case\n")
	fmt.Fprintf(&b, "- case_id: %s\n", req.CaseID)
	fmt.Fprintf(&b, "- active_module: %s\n", firstNonEmpty(strings.TrimSpace(req.Module), "general"))
	if tp := ai.FormatCopilotTargetPlatform(req.TargetPlatform); tp != "" {
		fmt.Fprintf(&b, "- Target Platform: %s\n", tp)
	}
	if c != nil {
		fmt.Fprintf(&b, "- name: %s\n", c.Name)
		if c.PackageName != "" {
			fmt.Fprintf(&b, "- package_name: %s\n", c.PackageName)
		}
		if c.TargetAPK != "" {
			fmt.Fprintf(&b, "- target_apk: %s\n", c.TargetAPK)
		}
		if c.TargetSO != "" {
			fmt.Fprintf(&b, "- target_so: %s\n", c.TargetSO)
		}
		if wsDir, err := a.resolveWorkspaceDir(c.ID); err == nil && wsDir != "" {
			fmt.Fprintf(&b, "- workspace_dir: %s\n", wsDir)
		}
		if len(c.ScopedDomains) > 0 {
			fmt.Fprintf(&b, "- scoped_domains: %s\n", strings.Join(c.ScopedDomains, ", "))
		}
	}

	// 2. Proxy & Recent Flows compact table (up to 40)
	a.mu.Lock()
	proxyRunning := a.isRunning
	proxyPaused := a.isPaused
	proxyAddr := ""
	if a.proxy != nil {
		proxyAddr = a.proxy.Addr()
	}
	a.mu.Unlock()

	a.tlsErrorsMu.Lock()
	tlsErrCount := 0
	for _, n := range a.tlsErrors {
		tlsErrCount += n
	}
	a.tlsErrorsMu.Unlock()

	flows := a.loadRecentCopilotFlows(copilotContextMaxFlows)
	b.WriteString("\n### Proxy & Captured Flows\n")
	fmt.Fprintf(&b, "- proxy_running: %v, paused: %v, addr: %s, recent_flows: %d, tls_errors: %d\n",
		proxyRunning, proxyPaused, firstNonEmpty(proxyAddr, "-"), len(flows), tlsErrCount)

	if strings.TrimSpace(req.SelectedFlowID) != "" {
		fmt.Fprintf(&b, "- selected_flow_id: %s\n", strings.TrimSpace(req.SelectedFlowID))
	}

	if len(flows) > 0 {
		b.WriteString("Recent Flows (id | method | host | path | status | content_type | sign_params):\n")
		for _, f := range flows {
			ct := extractFlowContentType(f)
			signParams := f.SignParams
			if len(signParams) == 0 {
				signParams = agent.DetectSignParams(f)
			}
			signStr := "-"
			if len(signParams) > 0 {
				signStr = strings.Join(signParams, ",")
			}
			fmt.Fprintf(&b, "- %s | %s | %s | %s | %d | %s | %s\n",
				f.ID, f.Method, f.Host, f.Path, f.Status, firstNonEmpty(ct, f.RespBodyType, "-"), signStr)
		}
	}

	// 3. SwarmSession Status Summary
	b.WriteString("\n### Multi-Agent Swarm Status\n")
	if mgr, err := a.ensureAIManager(); err == nil && mgr != nil {
		if sw, swErr := mgr.GetSwarmSession(req.CaseID); swErr == nil && sw != nil && (sw.Status != "" && sw.Status != ai.SwarmStatusIdle || len(sw.Lanes) > 0 || len(sw.Blackboard) > 0) {
			fmt.Fprintf(&b, "- status: %s, round: %d", sw.Status, sw.CurrentRound)
			if sw.Goal != "" {
				fmt.Fprintf(&b, ", goal: %s", truncateCopilotUTF8(sw.Goal, 180))
			}
			b.WriteByte('\n')
			if sw.LastError != "" {
				fmt.Fprintf(&b, "- last_error: %s\n", truncateCopilotUTF8(sw.LastError, 240))
			}
			if len(sw.Milestones) > 0 {
				keys := make([]string, 0, len(sw.Milestones))
				for k := range sw.Milestones {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				parts := make([]string, 0, len(keys))
				for _, k := range keys {
					parts = append(parts, fmt.Sprintf("%s=%s", k, sw.Milestones[k]))
				}
				fmt.Fprintf(&b, "- milestones: %s\n", strings.Join(parts, ", "))
			}
			if len(sw.Lanes) > 0 {
				b.WriteString("- lanes:\n")
				for _, lane := range sw.Lanes {
					fmt.Fprintf(&b, "  * %s (phase=%d, status=%s, gate=%s, verdict=%s, steps=%d)",
						lane.Role, lane.Phase, lane.Status, firstNonEmpty(lane.GateStatus, "-"), firstNonEmpty(lane.Verdict, "-"), len(lane.Steps))
					if lane.GateReason != "" {
						fmt.Fprintf(&b, " gate_reason=%q", truncateCopilotUTF8(lane.GateReason, 160))
					}
					if lane.Error != "" {
						fmt.Fprintf(&b, " error=%q", truncateCopilotUTF8(lane.Error, 160))
					}
					if lane.Conclusion != "" {
						fmt.Fprintf(&b, " conclusion=%q", truncateCopilotUTF8(lane.Conclusion, 220))
					}
					b.WriteByte('\n')
				}
			}
			if len(sw.PendingQuestions) > 0 {
				b.WriteString("- pending_questions:\n")
				for _, pq := range sw.PendingQuestions {
					fmt.Fprintf(&b, "  * [%s/%s] %s\n", pq.Role, pq.Kind, truncateCopilotUTF8(pq.Question, 220))
				}
			}
			if sw.LastAudit != nil {
				fmt.Fprintf(&b, "- audit_4d: score=%d, verdict=%s, fixation_risk=%s (%d)\n",
					sw.LastAudit.OverallScore, sw.LastAudit.OverallVerdict, sw.LastAudit.FixationRiskLevel, sw.LastAudit.FixationRiskScore)
			}
			if len(sw.Blackboard) > 0 {
				start := 0
				if len(sw.Blackboard) > copilotContextMaxBlackboard {
					start = len(sw.Blackboard) - copilotContextMaxBlackboard
				}
				b.WriteString("- blackboard_latest:\n")
				for _, entry := range sw.Blackboard[start:] {
					fmt.Fprintf(&b, "  * [%s|p%d|%s|%s] %s = %s\n",
						entry.ID, entry.Phase, entry.Role, entry.Kind, entry.Title, truncateCopilotUTF8(entry.Value, 160))
				}
			}
		} else {
			b.WriteString("- idle (no active or persisted swarm findings yet)\n")
		}
	}

	// 4. Live Frida Session State
	b.WriteString("\n### Live Frida Session\n")
	fridaState := a.getCopilotFridaSessionState()
	if fridaState != nil {
		fmt.Fprintf(&b, "- status: %s, running: %v, paused: %v, attached_pid: %d, mode: %s, target: %s, hooks: %d, errors: %d\n",
			firstNonEmpty(fridaState.Status, "idle"), fridaState.Running, fridaState.Paused,
			fridaState.PID, firstNonEmpty(fridaState.Mode, "-"), firstNonEmpty(fridaState.Target, "-"),
			fridaState.HookCount, fridaState.ErrorCount)
		if fridaState.Error != "" {
			fmt.Fprintf(&b, "- last_error: %s\n", truncateCopilotUTF8(fridaState.Error, 240))
		}
		if len(fridaState.Events) > 0 {
			start := 0
			if len(fridaState.Events) > 5 {
				start = len(fridaState.Events) - 5
			}
			b.WriteString("- recent_logs:\n")
			for _, ev := range fridaState.Events[start:] {
				fmt.Fprintf(&b, "  * [%s/%s] %s\n", ev.Level, ev.Category, truncateCopilotUTF8(ev.Message, 160))
			}
		}
	}

	// 5. Connected ADB Devices
	b.WriteString("\n### Connected ADB Devices\n")
	a.deviceMu.Lock()
	devSerials := make([]string, 0, len(a.connectedDevices))
	for s := range a.connectedDevices {
		devSerials = append(devSerials, s)
	}
	a.deviceMu.Unlock()
	sort.Strings(devSerials)
	if len(devSerials) > 0 {
		fmt.Fprintf(&b, "- tracked_devices: %s\n", strings.Join(devSerials, ", "))
	} else if strings.TrimSpace(req.DeviceSerial) != "" {
		fmt.Fprintf(&b, "- requested_device: %s\n", strings.TrimSpace(req.DeviceSerial))
	} else {
		b.WriteString("- tracked_devices: none\n")
	}

	// 6. Gateway Routes & Status
	b.WriteString("\n### Open API Gateway\n")
	gwStats := a.GetGatewayStatus()
	fmt.Fprintf(&b, "- running: %v, listen_addr: %s, routes: %d (enabled=%d), proxies: %d (healthy=%d), devices: %d, signers: %d\n",
		gwStats.Running, firstNonEmpty(gwStats.ListenAddr, "-"),
		gwStats.RouteTotal, gwStats.RouteEnabled, gwStats.ProxyTotal, gwStats.ProxyHealthy,
		gwStats.DeviceTotal, gwStats.SignerTotal)
	routes := a.ListGatewayRoutes()
	if len(routes) > 0 {
		limit := min(len(routes), 12)
		for i := 0; i < limit; i++ {
			rt := routes[i]
			fmt.Fprintf(&b, "  * /gw/%s (%s -> %s, enabled=%v)\n", rt.Slug, rt.UpstreamMethod, rt.UpstreamURL, rt.Enabled)
		}
	}

	return ai.RedactLiteralSecrets(b.String(), a.collectActiveAISecrets()...)
}

// ==================== 9 Fast Safe Copilot Tools ====================

func copilotToolSpecs() []ai.AgentToolSpec {
	return []ai.AgentToolSpec{
		{
			Name:        "flows_search",
			Description: "Search captured HTTP/HTTPS flows in CAP storage by keyword/regex, host, method, content_type, or preset (audio|media|drm|sign|auth), returning matching flow_ids and compact redacted summaries.",
			ArgsHint:    `{"query": "audio|m3u8|play|drm", "host": "optional", "method": "optional", "content_type": "optional", "preset": "optional audio|media|drm|sign|auth", "limit": 30}`,
		},
		{
			Name:        "flow_detail",
			Description: "Inspect full redacted request/response headers, query params, body excerpts, and detected signature parameters for a specific captured flow_id.",
			ArgsHint:    `{"flow_id": "flow-123"}`,
		},
		{
			Name:        "swarm_inspect",
			Description: "Inspect the current case's 4-phase Multi-Agent Swarm session: all 4 lanes (static-analyst, dynamic-debugger, algo-restorer, service-deployer), gate_status, gate_reason, conclusions, errors, steps, pending_questions, Blackboard entries by phase, and 4D audit report.",
			ArgsHint:    `{"case_id": "optional", "role": "optional lane role", "phase": 0, "include_steps": true, "max_steps": 8}`,
		},
		{
			Name:        "frida_env_check",
			Description: "Inspect live Frida dynamic debugging environment: active Frida session state & errors, host toolchain, connected ADB devices, device ABI vs APK ABI mismatch, frida-server running status & version match, /data/local/tmp/frida* binaries, and adb forward ports.",
			ArgsHint:    `{"serial": "optional device serial", "package_name": "optional", "apk_path": "optional", "port": 27042}`,
		},
		{
			Name:        "probe_capture",
			Description: "Run CAP's real 8-point live device capture probe (proxy, LAN IP, ADB state, reverse forwarding, global proxy, system/user CA trust, Companion Guard, recent TLS alerts).",
			ArgsHint:    `{"device_serial": "optional"}`,
		},
		{
			Name:        "list_workspace_files",
			Description: "List files in the active case Workspace directory (scripts/, archive/, deploy/, reports/, evidence/).",
			ArgsHint:    `{"case_id": "optional", "path": "optional relative dir"}`,
		},
		{
			Name:        "read_workspace_file",
			Description: "Read a text file from the active case Workspace directory safely with pagination and secret redaction.",
			ArgsHint:    `{"case_id": "optional", "path": "scripts/hook.js", "offset_line": 1, "max_lines": 120}`,
		},
		{
			Name:        "read_case_notes",
			Description: "Read Case Notebook investigation notes, pinned artifacts/evidence, and guided APK workflow step status.",
			ArgsHint:    `{"case_id": "optional", "query": "optional", "category": "optional", "module": "optional"}`,
		},
		{
			Name:        "gateway_status",
			Description: "Inspect CAP Open API Gateway running state, configured service routes, proxy pool health, device profiles, and signer backends.",
			ArgsHint:    `{"include_routes": true}`,
		},
		{
			Name:        "pkgvault_inspect",
			Description: "List or inspect target packages (APK, IPA, wxapkg, HAR, native binaries) indexed in CAP's Package Vault.",
			ArgsHint:    `{"action": "list|get", "id": "optional", "platform": "optional", "search": "optional", "limit": 20}`,
		},
		{
			Name:        "wxapkg_read",
			Description: "List or read WeChat MiniApp .wxapkg archive entries (bounded preview).",
			ArgsHint:    `{"action": "list|read", "target": "pkg ID or path", "entry_path": "optional", "wxid": "optional"}`,
		},
		{
			Name:        "deep_trace",
			Description: "Query pure-Go DEX bytecode call graph, native declarations, and string XRefs for an APK or cached trace.",
			ArgsHint:    `{"apk_path": "optional", "flow_id": "optional", "query": "optional keywords"}`,
		},
		{
			Name:        "exec_trace_query",
			Description: "List or query imported dynamic execution trace sessions, hot functions, crypto hits, and instruction events.",
			ArgsHint:    `{"action": "list|summary|events", "session_id": "optional", "limit": 40}`,
		},
		{
			Name:        "tls_scan_apk",
			Description: "Scan an APK archive for embedded certificates, keystores, network_security_config pins, and mTLS indicators.",
			ArgsHint:    `{"apk_path": "optional"}`,
		},
		{
			Name:        "ios_analyze",
			Description: "Statically inspect an iOS .ipa or Mach-O binary (Info.plist, entitlements, URL schemes, ATS, ObjC).",
			ArgsHint:    `{"file_path": "path to .ipa or Mach-O"}`,
		},
		{
			Name:        "unidbg_autostub",
			Description: "Diagnose Unidbg JNI/file/sysprop/library error logs and generate Java stub snippets.",
			ArgsHint:    `{"raw_log": "optional log text", "from_last_job": true}`,
		},
		{
			Name:        "flow_streams",
			Description: "Query captured WebSocket frames and Server-Sent Events (SSE) for a captured flow_id.",
			ArgsHint:    `{"flow_id": "flow ID", "kind": "all|ws|sse", "limit": 50}`,
		},
		{
			Name:        "pe_analyze",
			Description: "Statically inspect a Windows .exe/.dll PE32/PE32+ binary (sections, mitigations, imports, exports, packers, endpoints).",
			ArgsHint:    `{"file_path": "path to .exe/.dll or Package Vault ID"}`,
		},
		{
			Name:        "macos_app_analyze",
			Description: "Statically inspect a macOS .app bundle or Mach-O binary (Info.plist, codesign, entitlements, dylibs, Electron ASAR).",
			ArgsHint:    `{"file_path": "path to .app bundle, Mach-O binary, or Package Vault ID"}`,
		},
		{
			Name:        "asar_read",
			Description: "List or read JS/JSON entries inside an Electron app.asar archive (read-only, bounded preview).",
			ArgsHint:    `{"action": "list|read", "target": "pkg ID, .asar path, or .app path", "entry_path": "optional", "filter": "optional"}`,
		},
		{
			Name:        "ios_devices",
			Description: "List connected iOS USB devices and Xcode Simulators alongside host iOS toolchain readiness summary.",
			ArgsHint:    `{"include_toolchain": true}`,
		},
		{
			Name:        "ios_apps",
			Description: "List installed applications on an iOS USB device or Xcode Simulator by UDID.",
			ArgsHint:    `{"udid": "device/simulator UDID", "is_simulator": false, "filter": "optional", "limit": 80}`,
		},
	}
}

func (a *App) makeCopilotToolHandler(toolCtx *agentToolContext, req ai.CopilotChatRequest) ai.AgentToolHandler {
	return func(ctx context.Context, call ai.AgentToolCall) (string, error) {
		args := call.Args
		if args == nil {
			args = map[string]any{}
		}
		var (
			out string
			err error
		)
		switch strings.TrimSpace(call.Tool) {
		case "flows_search":
			out, err = a.copilotToolFlowsSearch(ctx, args)
		case "flow_detail":
			out, err = a.toolFlowDetail(ctx, args)
		case "swarm_inspect":
			out, err = a.copilotToolSwarmInspect(ctx, req.CaseID, args)
		case "frida_env_check":
			out, err = a.copilotToolFridaEnvCheck(ctx, toolCtx, req, args)
		case "probe_capture":
			out, err = a.copilotToolProbeCapture(ctx, req.DeviceSerial, args)
		case "list_workspace_files":
			out, err = a.copilotToolListWorkspaceFiles(ctx, toolCtx, args)
		case "read_workspace_file":
			out, err = a.copilotToolReadWorkspaceFile(ctx, toolCtx, args)
		case "read_case_notes":
			out, err = a.copilotToolReadCaseNotes(ctx, req.CaseID, args)
		case "gateway_status":
			out, err = a.copilotToolGatewayStatus(ctx, args)
		case "pkgvault_inspect":
			out, err = a.toolPkgVaultInspect(ctx, args)
		case "wxapkg_read":
			// Restrict Copilot to read-only list/read on wxapkg archives.
			if strings.EqualFold(strings.TrimSpace(argString(args, "action")), "unpack") {
				return "", errors.New("wxapkg_read action=unpack is not allowed in read-only Copilot mode (use list or read)")
			}
			out, err = a.toolWxapkgRead(ctx, args)
		case "deep_trace":
			out, err = a.toolDeepTrace(ctx, toolCtx, args)
		case "exec_trace_query":
			out, err = a.toolExecTraceQuery(ctx, args)
		case "tls_scan_apk":
			out, err = a.toolTLSScanAPK(ctx, toolCtx, args)
		case "ios_analyze":
			out, err = a.toolIOSAnalyze(ctx, toolCtx, args)
		case "unidbg_autostub":
			out, err = a.toolUnidbgAutoStub(ctx, args)
		case "flow_streams":
			out, err = a.toolFlowStreams(ctx, args)
		case "pe_analyze":
			out, err = a.toolPEAnalyze(ctx, args)
		case "macos_app_analyze":
			out, err = a.toolMacOSAppAnalyze(ctx, args)
		case "asar_read":
			out, err = a.toolASARRead(ctx, args)
		case "ios_devices":
			out, err = a.toolIOSDevices(ctx, args)
		case "ios_apps":
			out, err = a.toolIOSApps(ctx, args)
		default:
			return "", fmt.Errorf("unknown copilot tool %q", call.Tool)
		}
		if err != nil {
			return "", errors.New(ai.RedactLiteralSecrets(err.Error(), a.collectActiveAISecrets()...))
		}
		return ai.RedactLiteralSecrets(out, a.collectActiveAISecrets()...), nil
	}
}

// --- Tool 1: flows_search ---

func (a *App) copilotToolFlowsSearch(_ context.Context, args map[string]any) (string, error) {
	query := strings.TrimSpace(argString(args, "query"))
	hostFilter := strings.ToLower(strings.TrimSpace(argString(args, "host")))
	methodFilter := strings.ToUpper(strings.TrimSpace(argString(args, "method")))
	ctFilter := strings.ToLower(strings.TrimSpace(argString(args, "content_type")))
	preset := strings.ToLower(strings.TrimSpace(argString(args, "preset")))
	limit := argInt(args, "limit", copilotDefaultSearchLimit)
	if limit <= 0 {
		limit = copilotDefaultSearchLimit
	} else if limit > copilotMaxFlowsSearchLimit {
		limit = copilotMaxFlowsSearchLimit
	}

	allFlows := a.loadRecentCopilotFlows(500)
	if len(allFlows) == 0 {
		return compactJSON(map[string]any{
			"total_scanned":     0,
			"total_matched":     0,
			"flow_ids":          []string{},
			"recommended_query": query,
			"matches":           []any{},
		}), nil
	}

	// Build keyword / regex matcher
	isAudioPreset := preset == "audio" || preset == "media" || preset == "playback"
	if !isAudioPreset && query != "" {
		lowQ := strings.ToLower(query)
		if strings.Contains(lowQ, "音频") || strings.Contains(lowQ, "播放") || strings.Contains(lowQ, "audio") || strings.Contains(lowQ, "m3u8") {
			isAudioPreset = true
		}
	}

	var reMatcher *regexp.Regexp
	var tokens []string
	if query != "" {
		if compiled, err := regexp.Compile("(?i)" + query); err == nil {
			reMatcher = compiled
		}
		for _, part := range strings.FieldsFunc(query, func(r rune) bool {
			return r == '|' || r == ',' || r == ' ' || r == '\t'
		}) {
			p := strings.ToLower(strings.TrimSpace(part))
			if p != "" {
				tokens = append(tokens, p)
			}
		}
	}

	type matchedFlow struct {
		ID           string   `json:"id"`
		Method       string   `json:"method"`
		Host         string   `json:"host"`
		Path         string   `json:"path"`
		Status       int      `json:"status"`
		ContentType  string   `json:"content_type,omitempty"`
		BodyType     string   `json:"body_type,omitempty"`
		RespBytes    int      `json:"resp_bytes"`
		SignParams   []string `json:"sign_params,omitempty"`
		MatchReasons []string `json:"match_reasons,omitempty"`
	}

	matches := make([]matchedFlow, 0, min(len(allFlows), limit))
	flowIDs := make([]string, 0, min(len(allFlows), limit))
	hostCounts := make(map[string]int)

	for _, f := range allFlows {
		if f == nil {
			continue
		}
		if hostFilter != "" && !strings.Contains(strings.ToLower(f.Host), hostFilter) {
			continue
		}
		if methodFilter != "" && !strings.EqualFold(f.Method, methodFilter) {
			continue
		}
		ct := extractFlowContentType(f)
		ctLower := strings.ToLower(ct + " " + f.RespBodyType)
		if ctFilter != "" && !strings.Contains(ctLower, ctFilter) {
			continue
		}

		signParams := f.SignParams
		if len(signParams) == 0 {
			signParams = agent.DetectSignParams(f)
		}

		// Build searchable text haystack (URL, host, path, content-type, tags, sign params, text body excerpt).
		var hay strings.Builder
		hay.WriteString(f.Method)
		hay.WriteByte(' ')
		hay.WriteString(f.Host)
		hay.WriteByte(' ')
		hay.WriteString(f.Path)
		hay.WriteByte(' ')
		hay.WriteString(f.URL)
		hay.WriteByte(' ')
		hay.WriteString(ct)
		hay.WriteByte(' ')
		hay.WriteString(f.RespBodyType)
		hay.WriteByte(' ')
		hay.WriteString(strings.Join(f.Tags, " "))
		hay.WriteByte(' ')
		hay.WriteString(strings.Join(signParams, " "))
		if len(f.ReqBody) > 0 {
			reqDec, _, _ := httpcodec.DecodeBody(f.ReqHeaders, f.ReqBody)
			if len(reqDec) > 0 && utf8.Valid(reqDec) {
				hay.WriteByte(' ')
				hay.WriteString(truncateCopilotUTF8(string(reqDec), 1024))
			}
		}
		if len(f.RespBody) > 0 {
			respDec, _, _ := httpcodec.DecodeBody(f.RespHeaders, f.RespBody)
			if len(respDec) > 0 && utf8.Valid(respDec) {
				hay.WriteByte(' ')
				hay.WriteString(truncateCopilotUTF8(string(respDec), 1024))
			}
		}
		hayStr := hay.String()
		hayLower := strings.ToLower(hayStr)

		var reasons []string
		matched := false

		switch preset {
		case "sign":
			if len(signParams) > 0 {
				matched = true
				reasons = append(reasons, "sign_params:"+strings.Join(signParams, ","))
			}
		case "auth":
			if containsAnyWord(hayLower, "login", "token", "auth", "oauth", "session", "refresh", "passport") {
				matched = true
				reasons = append(reasons, "auth_endpoint")
			}
		case "drm":
			if containsAnyWord(hayLower, "drm", "license", "widevine", "fairplay", "decrypt", "key") {
				matched = true
				reasons = append(reasons, "drm_keyword")
			}
		}

		if isAudioPreset {
			if strings.Contains(ctLower, "audio/") || strings.Contains(ctLower, "mpegurl") || strings.Contains(ctLower, "dash+xml") {
				matched = true
				reasons = append(reasons, "content_type:"+firstNonEmpty(ct, f.RespBodyType))
			}
			for _, kw := range audioMediaKeywords {
				if strings.Contains(hayLower, kw) {
					matched = true
					reasons = append(reasons, "keyword:"+kw)
					if len(reasons) >= 3 {
						break
					}
				}
			}
		}

		if !matched && query != "" {
			if reMatcher != nil && reMatcher.MatchString(hayStr) {
				matched = true
				reasons = append(reasons, "regex_match")
			} else {
				for _, tok := range tokens {
					if strings.Contains(hayLower, tok) {
						matched = true
						reasons = append(reasons, "token:"+tok)
						break
					}
				}
			}
		}

		// If no query and no preset were supplied, return all flows matching host/method/content_type.
		if query == "" && preset == "" {
			matched = true
		}

		if !matched {
			continue
		}

		hostCounts[f.Host]++
		flowIDs = append(flowIDs, f.ID)
		matches = append(matches, matchedFlow{
			ID:           f.ID,
			Method:       f.Method,
			Host:         f.Host,
			Path:         f.Path,
			Status:       f.Status,
			ContentType:  ct,
			BodyType:     f.RespBodyType,
			RespBytes:    len(f.RespBody),
			SignParams:   signParams,
			MatchReasons: reasons,
		})
		if len(matches) >= limit {
			break
		}
	}

	recQuery := query
	if recQuery == "" && isAudioPreset {
		recQuery = "audio|m3u8|drm|play"
	}

	return compactJSON(map[string]any{
		"total_scanned":     len(allFlows),
		"total_matched":     len(matches),
		"flow_ids":          flowIDs,
		"recommended_query": recQuery,
		"hosts":             hostCounts,
		"matches":           matches,
	}), nil
}

// --- Tool 3: swarm_inspect ---

func (a *App) copilotToolSwarmInspect(_ context.Context, defaultCaseID string, args map[string]any) (string, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return "", err
	}
	caseID := firstNonEmpty(argString(args, "case_id"), defaultCaseID)
	roleFilter := strings.ToLower(strings.TrimSpace(argString(args, "role")))
	phaseFilter := argInt(args, "phase", 0)
	includeSteps := argBool(args, "include_steps", true)
	maxSteps := argInt(args, "max_steps", 8)
	if maxSteps <= 0 {
		maxSteps = 8
	} else if maxSteps > 20 {
		maxSteps = 20
	}

	sess, err := mgr.GetSwarmSession(caseID)
	if err != nil {
		return "", err
	}
	if sess == nil || (len(sess.Lanes) == 0 && len(sess.Blackboard) == 0 && sess.Status == ai.SwarmStatusIdle) {
		return compactJSON(map[string]any{
			"exists":  false,
			"case_id": caseID,
			"status":  ai.SwarmStatusIdle,
			"note":    "No active or persisted Swarm session for this case yet.",
		}), nil
	}

	lanesOut := make([]map[string]any, 0, len(sess.Lanes))
	for _, lane := range sess.Lanes {
		if roleFilter != "" && !strings.EqualFold(lane.Role, roleFilter) {
			continue
		}
		item := map[string]any{
			"role":         lane.Role,
			"phase":        lane.Phase,
			"status":       lane.Status,
			"gate_status":  lane.GateStatus,
			"gate_reason":  lane.GateReason,
			"verdict":      lane.Verdict,
			"confidence":   lane.Confidence,
			"conclusion":   lane.Conclusion,
			"key_findings": lane.KeyFindings,
			"error":        lane.Error,
			"step_count":   len(lane.Steps),
			"model":        lane.Model,
		}
		if includeSteps && len(lane.Steps) > 0 {
			start := 0
			if len(lane.Steps) > maxSteps {
				start = len(lane.Steps) - maxSteps
			}
			stepsOut := make([]map[string]any, 0, len(lane.Steps)-start)
			for _, st := range lane.Steps[start:] {
				stepsOut = append(stepsOut, map[string]any{
					"index":  st.Index,
					"status": st.Status,
					"tool":   st.Tool,
					"plan":   truncateCopilotUTF8(st.Plan, 180),
					"error":  truncateCopilotUTF8(st.Error, 240),
					"output": truncateCopilotUTF8(st.Output, 320),
				})
			}
			item["recent_steps"] = stepsOut
		}
		lanesOut = append(lanesOut, item)
	}

	bbOut := make([]map[string]any, 0, len(sess.Blackboard))
	for _, entry := range sess.Blackboard {
		if phaseFilter > 0 && entry.Phase != phaseFilter {
			continue
		}
		bbOut = append(bbOut, map[string]any{
			"id":       entry.ID,
			"role":     entry.Role,
			"phase":    entry.Phase,
			"kind":     entry.Kind,
			"title":    entry.Title,
			"value":    truncateCopilotUTF8(entry.Value, 260),
			"evidence": truncateCopilotUTF8(entry.Evidence, 220),
		})
	}
	if len(bbOut) > 30 {
		bbOut = bbOut[len(bbOut)-30:]
	}

	out := map[string]any{
		"exists":            true,
		"case_id":           sess.CaseID,
		"status":            sess.Status,
		"goal":              sess.Goal,
		"package_name":      sess.PackageName,
		"target_apk":        sess.TargetAPK,
		"target_so":         sess.TargetSO,
		"device_serial":     sess.DeviceSerial,
		"current_round":     sess.CurrentRound,
		"milestones":        sess.Milestones,
		"pending_questions": sess.PendingQuestions,
		"lanes":             lanesOut,
		"blackboard":        bbOut,
		"last_error":        sess.LastError,
		"updated_at":        sess.UpdatedAt,
	}
	if sess.LastAudit != nil {
		out["last_audit"] = map[string]any{
			"overall_verdict":       sess.LastAudit.OverallVerdict,
			"overall_score":         sess.LastAudit.OverallScore,
			"fixation_risk_score":   sess.LastAudit.FixationRiskScore,
			"fixation_risk_level":   sess.LastAudit.FixationRiskLevel,
			"falsification_actions": sess.LastAudit.FalsificationActions,
		}
	}
	if sess.Synthesis != nil {
		out["synthesis"] = map[string]any{
			"overall_verdict":    sess.Synthesis.OverallVerdict,
			"executive_summary":  truncateCopilotUTF8(sess.Synthesis.ExecutiveSummary, 500),
			"verified_endpoints": sess.Synthesis.VerifiedEndpoints,
			"remaining_gaps":     sess.Synthesis.RemainingGaps,
			"recommended_next":   sess.Synthesis.RecommendedNext,
		}
	}
	return compactJSON(out), nil
}

// --- Tool 4: frida_env_check ---

func (a *App) copilotToolFridaEnvCheck(ctx context.Context, toolCtx *agentToolContext, req ai.CopilotChatRequest, args map[string]any) (string, error) {
	_, defaultAPK, defaultPkg, _, _, defaultSerial := toolCtx.snapshot()
	serial := firstNonEmpty(argString(args, "serial"), req.DeviceSerial, defaultSerial)
	pkgName := firstNonEmpty(argString(args, "package_name"), defaultPkg)
	apkPath := firstNonEmpty(argString(args, "apk_path"), defaultAPK)
	port := argInt(args, "port", a.defaultFridaPort())

	sessState := a.getCopilotFridaSessionState()
	tc := a.getCopilotFridaToolchain()

	issues := make([]string, 0, 6)
	fixes := make([]string, 0, 6)
	likelyStuck := ""

	if !tc.Ready {
		issues = append(issues, fmt.Sprintf("Host Frida toolchain not ready (driver=%s, issues=%s)", tc.Driver, strings.Join(tc.Issues, "; ")))
		fixes = append(fixes, "Install/configure frida-tools or Python frida module in Settings / Frida Studio.")
	}
	if sessState != nil && (sessState.Status == frida.StatusError || sessState.Error != "" || sessState.ErrorCount > 0) {
		msg := fmt.Sprintf("Live Frida session error (status=%s, error_count=%d): %s", sessState.Status, sessState.ErrorCount, sessState.Error)
		issues = append(issues, msg)
		if likelyStuck == "" {
			likelyStuck = msg
		}
	}

	// Probe ADB devices list
	adbDevicesOut, adbListErr := a.runCopilotADB(ctx, "", "devices", "-l")
	devices := parseCopilotADBDevices(adbDevicesOut)
	if serial == "" {
		for _, d := range devices {
			if d.State == "device" {
				serial = d.Serial
				break
			}
		}
	}

	deviceABI := ""
	deviceABIList := []string{}
	fridaBinaries := []string{}
	fridaProcs := ""
	adbForwards := []string{}
	var serverStatus *frida.ServerStatus
	var serverErrStr string

	if len(devices) == 0 && serial == "" {
		msg := "No Android device detected via adb devices"
		if adbListErr != nil {
			msg = fmt.Sprintf("adb devices check failed: %v", adbListErr)
		}
		issues = append(issues, msg)
		fixes = append(fixes, "Connect an Android device with USB debugging enabled and verify `adb devices`.")
		if likelyStuck == "" {
			likelyStuck = msg
		}
	} else {
		// Check device state if present in devices list
		for _, d := range devices {
			if d.Serial == serial && d.State != "device" {
				msg := fmt.Sprintf("Device %s is in state %q (expected \"device\")", serial, d.State)
				issues = append(issues, msg)
				fixes = append(fixes, "Accept the USB debugging authorization prompt on the device or reconnect USB.")
				if likelyStuck == "" {
					likelyStuck = msg
				}
			}
		}

		if abiOut, err := a.runCopilotADB(ctx, serial, "shell", "getprop", "ro.product.cpu.abi"); err == nil {
			deviceABI = strings.TrimSpace(abiOut)
		}
		if abiListOut, err := a.runCopilotADB(ctx, serial, "shell", "getprop", "ro.product.cpu.abilist"); err == nil {
			for _, p := range strings.Split(strings.TrimSpace(abiListOut), ",") {
				if trimmed := strings.TrimSpace(p); trimmed != "" {
					deviceABIList = append(deviceABIList, trimmed)
				}
			}
		}
		if psOut, err := a.runCopilotADB(ctx, serial, "shell", "ps -A 2>/dev/null | grep -i frida || ps 2>/dev/null | grep -i frida || true"); err == nil {
			fridaProcs = strings.TrimSpace(psOut)
		}
		if lsOut, err := a.runCopilotADB(ctx, serial, "shell", "ls -1 /data/local/tmp/frida* 2>/dev/null || true"); err == nil {
			for _, line := range strings.Split(lsOut, "\n") {
				line = strings.TrimSpace(line)
				if line != "" && !strings.Contains(strings.ToLower(line), "no such file") {
					fridaBinaries = append(fridaBinaries, line)
				}
			}
		}
		if fwdOut, err := a.runCopilotADB(ctx, serial, "forward", "--list"); err == nil {
			for _, line := range strings.Split(fwdOut, "\n") {
				if t := strings.TrimSpace(line); t != "" {
					adbForwards = append(adbForwards, t)
				}
			}
		}

		st, sErr := a.getCopilotFridaServerStatus(serial, port)
		serverStatus = st
		if sErr != nil {
			serverErrStr = sErr.Error()
		}
		if serverStatus != nil {
			if deviceABI == "" && serverStatus.DeviceABI != "" {
				deviceABI = serverStatus.DeviceABI
			}
			if !serverStatus.Running {
				msg := fmt.Sprintf("frida-server is NOT running on device %s (port %d)", serial, port)
				issues = append(issues, msg)
				fixes = append(fixes, "Start or deploy frida-server on the device from Frida Studio (`StartFridaServer` / `DeployFridaServer`).")
				if likelyStuck == "" {
					likelyStuck = msg
				}
			}
			if serverStatus.VersionMatch == frida.VersionMatchMajor {
				msg := fmt.Sprintf("Frida major version mismatch: host=%s vs device frida-server=%s", serverStatus.HostVersion, serverStatus.ServerVersion)
				issues = append(issues, msg)
				fixes = append(fixes, "Deploy a frida-server binary matching the host Frida major version.")
				if likelyStuck == "" {
					likelyStuck = msg
				}
			}
			if serverStatus.Running && !serverStatus.Forwarded && len(adbForwards) == 0 {
				issues = append(issues, fmt.Sprintf("No adb tcp:%d port forward detected for frida-server", port))
				fixes = append(fixes, fmt.Sprintf("Run `adb -s %s forward tcp:%d tcp:%d` or re-enable port forwarding in Frida Studio.", serial, port, port))
			}
		} else if fridaProcs == "" {
			msg := fmt.Sprintf("No running frida-server process detected on device %s", serial)
			issues = append(issues, msg)
			fixes = append(fixes, "Deploy and start frida-server matching device ABI ("+firstNonEmpty(deviceABI, "arm64-v8a")+").")
			if likelyStuck == "" {
				likelyStuck = msg
			}
		}
	}

	// Compare Device ABI vs APK native ABIs (detect 32-bit vs 64-bit mismatch!)
	apkABIs := inspectAPKABIs(apkPath)
	abiMismatch := false
	if deviceABI != "" && len(apkABIs) > 0 {
		supportedSet := map[string]bool{deviceABI: true}
		for _, a := range deviceABIList {
			supportedSet[a] = true
		}
		anyMatch := false
		for _, apkABI := range apkABIs {
			if supportedSet[apkABI] {
				anyMatch = true
				break
			}
		}
		if !anyMatch {
			abiMismatch = true
			msg := fmt.Sprintf("ABI mismatch: device supports %v (primary %s) but APK only bundles %v", deviceABIList, deviceABI, apkABIs)
			issues = append(issues, msg)
			fixes = append(fixes, "Install an APK matching the device ABI (e.g. arm64-v8a) or switch to a compatible device/emulator.")
			if likelyStuck == "" {
				likelyStuck = msg
			}
		} else if !containsString(apkABIs, deviceABI) {
			// Primary device ABI (e.g. arm64-v8a) differs from APK's only ABI (e.g. armeabi-v7a) — common Frida spawn/ptrace gotcha!
			abiMismatch = true
			msg := fmt.Sprintf("Primary ABI mismatch: device primary ABI is %s while APK bundles %v (32-bit vs 64-bit Frida hook mismatch risk)", deviceABI, apkABIs)
			issues = append(issues, msg)
			fixes = append(fixes, "Verify frida-server arch matches device and consider swapping to a matching-ABI APK or using attach mode.")
			if likelyStuck == "" {
				likelyStuck = msg
			}
		}
	}

	var compatSummary map[string]any
	if serverStatus != nil {
		if compat := frida.AssessCompatibility(serverStatus, ""); compat != nil {
			recVers := make([]string, 0, len(compat.RecommendedVersions))
			for _, rv := range compat.RecommendedVersions {
				if rv.Version != "" {
					recVers = append(recVers, rv.Version)
				}
			}
			compatIssues := make([]map[string]any, 0, len(compat.Issues))
			for _, ci := range compat.Issues {
				compatIssues = append(compatIssues, map[string]any{
					"id":                   ci.ID,
					"severity":             ci.Severity,
					"title":                ci.Title,
					"detail":               ci.Detail,
					"fix_action":           ci.FixAction,
					"recommended_versions": ci.RecommendedVersions,
				})
				if ci.Severity == "critical" {
					msg := fmt.Sprintf("[Frida Compat/%s] %s: %s", ci.ID, ci.Title, ci.Detail)
					issues = append(issues, msg)
					if likelyStuck == "" {
						likelyStuck = msg
					}
				}
			}
			if compat.RecommendLaunchAttach {
				fixes = append(fixes, "Use Launch-then-Attach (`launch_attach`) mode instead of raw Zygote `spawn` to avoid Android 14/15 + Pixel Tensor crashes.")
			}
			if compat.HostSyncCommand != "" {
				fixes = append(fixes, fmt.Sprintf("Sync host Frida client to match server: `%s`", compat.HostSyncCommand))
			}
			compatSummary = map[string]any{
				"device_summary":          compat.DeviceSummary,
				"device_model":            compat.DeviceModel,
				"device_codename":         compat.DeviceCodename,
				"soc":                     compat.SoC,
				"android_sdk":             compat.AndroidSDK,
				"android_release":         compat.AndroidRelease,
				"is_pixel_tensor":         compat.IsPixelTensor,
				"risk_level":              compat.RiskLevel,
				"selinux_mode":            compat.SELinuxMode,
				"usap_enabled":            compat.USAPEnabled,
				"root_framework":          compat.RootFramework,
				"zygisk_modules":          compat.ZygiskModules,
				"issues":                  compatIssues,
				"recommended_versions":    recVers,
				"recommend_launch_attach": compat.RecommendLaunchAttach,
				"host_sync_command":       compat.HostSyncCommand,
			}
		}
	}

	healthy := len(issues) == 0

	out := map[string]any{
		"healthy":             healthy,
		"serial":              serial,
		"package_name":        pkgName,
		"device_abi":          deviceABI,
		"device_abilist":      deviceABIList,
		"apk_abis":            apkABIs,
		"abi_mismatch":        abiMismatch,
		"adb_devices":         devices,
		"frida_binaries":      fridaBinaries,
		"frida_processes":     fridaProcs,
		"adb_forwards":        adbForwards,
		"toolchain":           tc,
		"session":             compactFridaSessionState(sessState),
		"server":              serverStatus,
		"server_error":        serverErrStr,
		"compatibility":       compatSummary,
		"likely_stuck_reason": likelyStuck,
		"issues":              issues,
		"recommended_fixes":   fixes,
	}
	return compactJSON(out), nil
}

// --- Tool 5: probe_capture ---

func (a *App) copilotToolProbeCapture(_ context.Context, defaultSerial string, args map[string]any) (string, error) {
	serial := firstNonEmpty(argString(args, "device_serial"), argString(args, "serial"), defaultSerial)
	snap, err := a.ProbeDeviceCapture(serial)
	if err != nil {
		return "", err
	}
	return compactJSON(snap), nil
}

// --- Tool 6: list_workspace_files ---

func (a *App) copilotToolListWorkspaceFiles(ctx context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	forwarded := map[string]any{
		"action": "list",
		"path":   argRawString(args, "path"),
	}
	if cid := argRawString(args, "case_id"); cid != "" {
		forwarded["case_id"] = cid
	}
	return a.toolWorkspaceFile(ctx, toolCtx, forwarded)
}

// --- Tool 7: read_workspace_file ---

func (a *App) copilotToolReadWorkspaceFile(ctx context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	p := argRawString(args, "path")
	if strings.TrimSpace(p) == "" {
		return "", errors.New("path is required")
	}
	forwarded := map[string]any{
		"action":      "read",
		"path":        p,
		"offset_line": argInt(args, "offset_line", 1),
		"max_lines":   argInt(args, "max_lines", 120),
	}
	if cid := argRawString(args, "case_id"); cid != "" {
		forwarded["case_id"] = cid
	}
	return a.toolWorkspaceFile(ctx, toolCtx, forwarded)
}

// --- Tool 8: read_case_notes ---

func (a *App) copilotToolReadCaseNotes(_ context.Context, defaultCaseID string, args map[string]any) (string, error) {
	notesMgr, err := a.ensureNotesManager()
	if err != nil {
		return "", err
	}
	caseID := firstNonEmpty(argString(args, "case_id"), defaultCaseID)
	query := argString(args, "query")
	category := argString(args, "category")
	module := argString(args, "module")

	if query != "" || category != "" || module != "" {
		res, sErr := notesMgr.Search(caseID, query, category, module)
		if sErr != nil {
			return "", sErr
		}
		return compactJSON(res), nil
	}

	c, err := notesMgr.GetCase(caseID)
	if err != nil {
		if active := notesMgr.GetActiveCase(); active != nil {
			c = active
		} else {
			return compactJSON(map[string]any{
				"exists":  false,
				"case_id": caseID,
				"notes":   []any{},
			}), nil
		}
	}

	stepsOut := make([]map[string]any, 0, len(c.Steps))
	for _, st := range c.Steps {
		stepsOut = append(stepsOut, map[string]any{
			"id":       st.ID,
			"title_zh": st.TitleZH,
			"title_en": st.TitleEN,
			"done":     st.Done,
		})
	}
	notesOut := make([]map[string]any, 0, len(c.Notes))
	for i, n := range c.Notes {
		if i >= 25 {
			break
		}
		notesOut = append(notesOut, map[string]any{
			"id":       n.ID,
			"title":    n.Title,
			"category": n.Category,
			"module":   n.Module,
			"pinned":   n.Pinned,
			"content":  truncateCopilotUTF8(n.Content, 600),
		})
	}
	artifactsOut := make([]map[string]any, 0, len(c.Artifacts))
	for i, art := range c.Artifacts {
		if i >= 30 {
			break
		}
		artifactsOut = append(artifactsOut, map[string]any{
			"id":     art.ID,
			"kind":   art.Kind,
			"label":  art.Label,
			"value":  truncateCopilotUTF8(art.Value, 300),
			"module": art.Module,
			"pinned": art.Pinned,
		})
	}
	return compactJSON(map[string]any{
		"exists":       true,
		"case_id":      c.ID,
		"name":         c.Name,
		"package_name": c.PackageName,
		"target_apk":   c.TargetAPK,
		"target_so":    c.TargetSO,
		"steps":        stepsOut,
		"artifacts":    artifactsOut,
		"notes":        notesOut,
	}), nil
}

// --- Tool 9: gateway_status ---

func (a *App) copilotToolGatewayStatus(_ context.Context, args map[string]any) (string, error) {
	stats := a.GetGatewayStatus()
	includeRoutes := argBool(args, "include_routes", true)
	out := map[string]any{
		"running":          stats.Running,
		"listen_addr":      stats.ListenAddr,
		"total_requests":   stats.TotalRequests,
		"success_requests": stats.SuccessRequests,
		"error_requests":   stats.ErrorRequests,
		"route_total":      stats.RouteTotal,
		"route_enabled":    stats.RouteEnabled,
		"proxy_total":      stats.ProxyTotal,
		"proxy_healthy":    stats.ProxyHealthy,
		"device_total":     stats.DeviceTotal,
		"device_enabled":   stats.DeviceEnabled,
		"signer_total":     stats.SignerTotal,
		"open_circuits":    stats.OpenCircuits,
	}
	if includeRoutes {
		routes := a.ListGatewayRoutes()
		rtOut := make([]map[string]any, 0, min(len(routes), 25))
		for i, rt := range routes {
			if i >= 25 {
				break
			}
			rtOut = append(rtOut, map[string]any{
				"id":              rt.ID,
				"slug":            rt.Slug,
				"name":            rt.Name,
				"enabled":         rt.Enabled,
				"upstream_method": rt.UpstreamMethod,
				"upstream_url":    rt.UpstreamURL,
				"signer_id":       rt.SignerID,
				"require_proxy":   rt.RequireProxy,
				"require_device":  rt.RequireDevice,
			})
		}
		out["routes"] = rtOut
	}
	return compactJSON(out), nil
}

// ==================== Internal Support Helpers ====================

func (a *App) loadRecentCopilotFlows(limit int) []*types.Flow {
	if limit <= 0 {
		limit = copilotContextMaxFlows
	}
	if a.store != nil {
		if list, err := a.store.ListFlows(types.FlowFilter{Limit: limit}); err == nil && len(list) > 0 {
			return list
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.flows) == 0 {
		return nil
	}
	n := min(len(a.flows), limit)
	cp := make([]*types.Flow, n)
	copy(cp, a.flows[:n])
	return cp
}

func extractFlowContentType(f *types.Flow) string {
	if f == nil {
		return ""
	}
	for k, v := range f.RespHeaders {
		if strings.EqualFold(strings.TrimSpace(k), "content-type") {
			if semi := strings.IndexByte(v, ';'); semi >= 0 {
				return strings.TrimSpace(v[:semi])
			}
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func (a *App) getCopilotFridaSessionState() *frida.SessionState {
	if h := getCopilotTestHooks(a); h != nil && h.fridaStateFn != nil {
		return h.fridaStateFn()
	}
	return a.GetFridaSessionState()
}

func (a *App) getCopilotFridaToolchain() frida.ToolchainInfo {
	if h := getCopilotTestHooks(a); h != nil && h.fridaToolFn != nil {
		return h.fridaToolFn()
	}
	return a.GetFridaToolchain(false)
}

func (a *App) getCopilotFridaServerStatus(serial string, port int) (*frida.ServerStatus, error) {
	if h := getCopilotTestHooks(a); h != nil && h.fridaServerFn != nil {
		return h.fridaServerFn(serial, port)
	}
	return a.GetFridaServerStatus(serial, port)
}

func (a *App) runCopilotADB(ctx context.Context, serial string, args ...string) (string, error) {
	if h := getCopilotTestHooks(a); h != nil && h.adbFn != nil {
		return h.adbFn(ctx, serial, copilotADBProbeTimeout, args...)
	}
	return runADBDirect(ctx, serial, copilotADBProbeTimeout, args...)
}

type copilotADBDevice struct {
	Serial string `json:"serial"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

func parseCopilotADBDevices(raw string) []copilotADBDevice {
	var out []copilotADBDevice
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "List of devices") || strings.HasPrefix(line, "*") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		dev := copilotADBDevice{
			Serial: fields[0],
			State:  fields[1],
		}
		if len(fields) > 2 {
			dev.Detail = strings.Join(fields[2:], " ")
		}
		out = append(out, dev)
	}
	return out
}

func inspectAPKABIs(apkPath string) []string {
	clean := strings.TrimSpace(apkPath)
	if clean == "" {
		return nil
	}
	zr, err := zip.OpenReader(clean)
	if err != nil {
		return nil
	}
	defer zr.Close()

	seen := make(map[string]struct{})
	for _, f := range zr.File {
		name := filepath.ToSlash(f.Name)
		if !strings.HasPrefix(name, "lib/") || !strings.HasSuffix(name, ".so") {
			continue
		}
		parts := strings.Split(name, "/")
		if len(parts) >= 3 && parts[1] != "" {
			seen[parts[1]] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	abis := make([]string, 0, len(seen))
	for abi := range seen {
		abis = append(abis, abi)
	}
	sort.Strings(abis)
	return abis
}

func compactFridaSessionState(st *frida.SessionState) map[string]any {
	if st == nil {
		return map[string]any{"status": "idle", "running": false}
	}
	recentLogs := make([]string, 0, 5)
	if len(st.Events) > 0 {
		start := 0
		if len(st.Events) > 5 {
			start = len(st.Events) - 5
		}
		for _, ev := range st.Events[start:] {
			recentLogs = append(recentLogs, fmt.Sprintf("[%s/%s] %s", ev.Level, ev.Category, truncateCopilotUTF8(ev.Message, 160)))
		}
	}
	return map[string]any{
		"status":      st.Status,
		"running":     st.Running,
		"paused":      st.Paused,
		"pid":         st.PID,
		"mode":        st.Mode,
		"target":      st.Target,
		"driver":      st.Driver,
		"hook_count":  st.HookCount,
		"error_count": st.ErrorCount,
		"error":       st.Error,
		"recent_logs": recentLogs,
	}
}

func containsAnyWord(haystack string, words ...string) bool {
	for _, w := range words {
		if strings.Contains(haystack, w) {
			return true
		}
	}
	return false
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func truncateCopilotUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
