package wailsgui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/exectrace"
	"github.com/overkazaf/cap/internal/pkgvault"
	"github.com/overkazaf/cap/internal/repro"
	"github.com/overkazaf/cap/internal/tlskit"
	captrace "github.com/overkazaf/cap/internal/trace"
)

const (
	maxREToolOutputBytes   = 16 * 1024
	maxWxapkgPreviewBytes  = 16 * 1024
	maxFlowStreamItems     = 100
	defaultFlowStreamLimit = 50
)

// reExtExpertToolSpecs returns the 9 bounded domain-expert RE tools covering
// Package Vault, MiniApp .wxapkg, pure-Go DEX DeepTrace, ExecTrace queries,
// APK TLS/pinning scanning, iOS IPA/Mach-O inspection, live Frida RPC/eval,
// Unidbg auto-stubbing, and WebSocket/SSE flow stream inspection.
func reExtExpertToolSpecs() []ai.AgentToolSpec {
	return []ai.AgentToolSpec{
		{
			Name:        "pkgvault_inspect",
			Description: "List or inspect target packages (APK, XAPK, IPA, wxapkg, HAR, native binaries) indexed in CAP's Package Vault, returning platform, version, ABIs, native_libs, SHA-256, URL schemes, and case bindings (bounded <=16 KiB).",
			ArgsHint:    `{"action": "list|get", "id": "optional pkg ID for action=get", "platform": "optional android|ios|miniapp|web|desktop", "search": "optional filter", "limit": 20}`,
		},
		{
			Name:        "wxapkg_read",
			Description: "List, read, or unpack WeChat MiniApp .wxapkg archive entries (with optional V1MMWX wxid decryption) from a Package Vault ID or local path (bounded <=16 KiB preview, path-traversal safe).",
			ArgsHint:    `{"action": "list|read|unpack", "target": "pkg ID or .wxapkg file path", "entry_path": "for action=read (e.g. /app-service.js)", "wxid": "optional wx... AppID", "filter": "optional substring for list", "limit": 100}`,
		},
		{
			Name:        "deep_trace",
			Description: "Query pure-Go DEX bytecode call graph, native method declarations, System.loadLibrary calls, and string/parameter cross-references for an APK (or cached DeepTrace run) without requiring jadx.",
			ArgsHint:    `{"apk_path": "optional .apk path", "flow_id": "optional cached trace flow ID", "query": "optional comma-separated search strings (e.g. X-Sign,sign)", "param_terms": "optional comma-separated param names", "max_refs": 40}`,
		},
		{
			Name:        "exec_trace_query",
			Description: "List imported dynamic execution trace sessions (Frida Stalker, Unidbg, Qiling, Tenet), inspect hot functions/crypto hits, query filtered instruction events, or run forward/backward register taint slices.",
			ArgsHint:    `{"action": "list|summary|events|taint", "session_id": "optional trace ID", "offset": 0, "limit": 40, "kind": "optional", "module": "optional", "addr_hex": "optional 0x...", "search": "optional", "register": "for taint (e.g. x0)", "direction": "forward|backward", "start_seq": 0}`,
		},
		{
			Name:        "tls_scan_apk",
			Description: "Scan an APK archive in pure Go for embedded X.509 certificates, PKCS#12/BKS/JKS keystores, network_security_config.xml trust anchors/pins, and certificate pinning or mTLS indicators.",
			ArgsHint:    `{"apk_path": "optional .apk path (defaults to active case TargetAPK)"}`,
		},
		{
			Name:        "ios_analyze",
			Description: "Statically analyze an iOS .ipa archive or Mach-O / Fat Mach-O binary in pure Go, extracting architectures, binary Info.plist (bundle ID, URL schemes, ATS), embedded.mobileprovision entitlements, frameworks, ObjC classes/selectors, and security mitigations.",
			ArgsHint:    `{"file_path": "path to .ipa or Mach-O binary"}`,
		},
		{
			Name:        "frida_rpc_call",
			Description: "Inspect rpc.exports names, invoke an exported RPC function with JSON arguments, or evaluate an interactive JavaScript snippet inside the active live Frida session.",
			ArgsHint:    `{"action": "list|call|eval", "session_id": "optional active session ID", "method": "for action=call", "args_json": "JSON array string for action=call (e.g. [\"hello\"])", "code": "JS expression for action=eval"}`,
		},
		{
			Name:        "unidbg_autostub",
			Description: "Diagnose Unidbg JNI/syscall/missing-file/missing-sysprop/missing-library failure logs and generate ready-to-compile AbstractJni / IOResolver / SystemPropertyHook Java stub snippets.",
			ArgsHint:    `{"raw_log": "Unidbg console/error log text", "from_last_job": false}`,
		},
		{
			Name:        "flow_streams",
			Description: "Query captured WebSocket frames and Server-Sent Events (SSE) recorded in SQLite for a specific HTTP flow ID (bounded, secret-redacted).",
			ArgsHint:    `{"flow_id": "captured flow ID", "kind": "all|ws|sse", "direction": "optional client|server", "limit": 50}`,
		},
	}
}

func (a *App) dispatchREExtExpertTool(ctx context.Context, toolCtx *agentToolContext, toolName string, args map[string]any) (string, bool, error) {
	switch toolName {
	case "pkgvault_inspect":
		out, err := a.toolPkgVaultInspect(ctx, args)
		return out, true, err
	case "wxapkg_read":
		out, err := a.toolWxapkgRead(ctx, args)
		return out, true, err
	case "deep_trace":
		out, err := a.toolDeepTrace(ctx, toolCtx, args)
		return out, true, err
	case "exec_trace_query":
		out, err := a.toolExecTraceQuery(ctx, args)
		return out, true, err
	case "tls_scan_apk":
		out, err := a.toolTLSScanAPK(ctx, toolCtx, args)
		return out, true, err
	case "ios_analyze":
		out, err := a.toolIOSAnalyze(ctx, toolCtx, args)
		return out, true, err
	case "frida_rpc_call":
		out, err := withDeviceLock(ctx, func() (string, error) {
			return a.toolFridaRPCCall(ctx, args)
		})
		return out, true, err
	case "unidbg_autostub":
		out, err := a.toolUnidbgAutoStub(ctx, args)
		return out, true, err
	case "flow_streams":
		out, err := a.toolFlowStreams(ctx, args)
		return out, true, err
	default:
		return "", false, nil
	}
}

// --- Extended Expert Tool 1: pkgvault_inspect ---

func (a *App) toolPkgVaultInspect(_ context.Context, args map[string]any) (string, error) {
	mgr, err := a.ensurePkgVault()
	if err != nil {
		return "", err
	}
	action := strings.ToLower(strings.TrimSpace(argString(args, "action")))
	id := strings.TrimSpace(firstNonEmpty(argString(args, "id"), argString(args, "pkg_id")))
	if action == "" {
		if id != "" {
			action = "get"
		} else {
			action = "list"
		}
	}

	switch action {
	case "get", "inspect":
		if id == "" {
			return "", errors.New("id is required for pkgvault_inspect action=get")
		}
		item, err := mgr.Get(id)
		if err != nil {
			return "", err
		}
		out := map[string]any{
			"action":  "get",
			"package": item,
		}
		return boundJSONMap(out, maxREToolOutputBytes), nil

	case "list":
		limit := argInt(args, "limit", 20)
		if limit <= 0 {
			limit = 20
		} else if limit > 50 {
			limit = 50
		}
		resp, err := mgr.List(pkgvault.ListFilter{
			Platform: argString(args, "platform"),
			Category: argString(args, "category"),
			Search:   firstNonEmpty(argString(args, "search"), argString(args, "query")),
		})
		if err != nil {
			return "", err
		}
		items := resp.Packages
		truncated := false
		if len(items) > limit {
			items = items[:limit]
			truncated = true
		}
		summaries := make([]map[string]any, 0, len(items))
		for _, it := range items {
			summaries = append(summaries, map[string]any{
				"id":           it.ID,
				"name":         it.Name,
				"file_name":    it.FileName,
				"file_path":    it.FilePath,
				"platform":     it.Platform,
				"format":       it.Format,
				"package_name": it.PackageName,
				"version_name": it.VersionName,
				"size_bytes":   it.SizeBytes,
				"primary_so":   it.PrimarySO,
				"abis":         capStrings(it.ABIs, 6),
				"native_libs":  capStrings(it.NativeLibs, 12),
				"case_id":      it.CaseID,
			})
		}
		out := map[string]any{
			"action":          "list",
			"vault_dir":       resp.VaultDir,
			"total":           resp.Total,
			"platform_counts": resp.PlatformCounts,
			"truncated":       truncated,
			"items":           summaries,
		}
		return boundJSONMap(out, maxREToolOutputBytes), nil

	default:
		return "", fmt.Errorf("unsupported pkgvault_inspect action %q (expected list or get)", action)
	}
}

// --- Extended Expert Tool 2: wxapkg_read ---

func (a *App) toolWxapkgRead(_ context.Context, args map[string]any) (string, error) {
	action := strings.ToLower(strings.TrimSpace(argString(args, "action")))
	target := firstNonEmpty(argString(args, "target"), argString(args, "pkg_id"), argString(args, "path"))
	if target == "" {
		return "", errors.New("target (pkg ID or .wxapkg path) is required for wxapkg_read")
	}
	entryPath := argString(args, "entry_path")
	wxid := argString(args, "wxid")
	if action == "" {
		if entryPath != "" {
			action = "read"
		} else {
			action = "list"
		}
	}

	switch action {
	case "list":
		filePath, _, wxidHint, err := a.resolveWxapkgTarget(target)
		if err != nil {
			return "", err
		}
		effWxid := firstNonEmpty(wxid, wxidHint)
		var entries []pkgvault.WxapkgFileEntry
		if effWxid != "" {
			entries, err = pkgvault.ListWxapkgFilesWithKey(filePath, effWxid)
		} else {
			entries, err = pkgvault.ListWxapkgFiles(filePath)
		}
		if err != nil {
			return "", err
		}

		filter := strings.ToLower(strings.TrimSpace(firstNonEmpty(argString(args, "filter"), argString(args, "query"))))
		limit := argInt(args, "limit", 100)
		if limit <= 0 {
			limit = 100
		} else if limit > 200 {
			limit = 200
		}

		filtered := make([]pkgvault.WxapkgFileEntry, 0, min(len(entries), limit))
		for _, e := range entries {
			if filter != "" && !strings.Contains(strings.ToLower(e.Path), filter) {
				continue
			}
			filtered = append(filtered, e)
			if len(filtered) >= limit {
				break
			}
		}
		out := map[string]any{
			"action":      "list",
			"target":      target,
			"total_files": len(entries),
			"returned":    len(filtered),
			"entries":     filtered,
		}
		return boundJSONMap(out, maxREToolOutputBytes), nil

	case "read":
		if entryPath == "" {
			return "", errors.New("entry_path is required for wxapkg_read action=read")
		}
		filePath, _, wxidHint, err := a.resolveWxapkgTarget(target)
		if err != nil {
			return "", err
		}
		effWxid := firstNonEmpty(wxid, wxidHint)
		var content string
		if effWxid != "" {
			content, err = pkgvault.ReadWxapkgEntryWithKey(filePath, entryPath, effWxid, defaultWxapkgReadLimit)
		} else {
			content, err = pkgvault.ReadWxapkgEntry(filePath, entryPath, defaultWxapkgReadLimit)
		}
		if err != nil {
			return "", err
		}
		secrets := a.collectActiveAISecrets()
		cleaned, redacted := ai.RedactSecrets(content)
		cleaned = redactLiteralSecrets(cleaned, secrets)
		preview, truncated := truncateUTF8Bytes(cleaned, maxWxapkgPreviewBytes)
		out := map[string]any{
			"action":         "read",
			"target":         target,
			"entry_path":     entryPath,
			"byte_len":       len(content),
			"truncated":      truncated,
			"redacted_count": redacted,
			"content":        preview,
		}
		return compactJSON(out), nil

	case "unpack":
		res, err := a.UnpackWxapkg(target, wxid)
		if err != nil {
			return "", err
		}
		return compactJSON(map[string]any{
			"action":       "unpack",
			"out_dir":      res.OutDir,
			"file_count":   res.FileCount,
			"decrypted":    res.Decrypted,
			"sample_files": capStrings(res.SampleFiles, 30),
		}), nil

	default:
		return "", fmt.Errorf("unsupported wxapkg_read action %q (expected list, read, or unpack)", action)
	}
}

// --- Extended Expert Tool 3: deep_trace ---

func (a *App) toolDeepTrace(ctx context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	_, defaultAPK, defaultPkg, _, _, _ := toolCtx.snapshot()
	apkPath := firstNonEmpty(argString(args, "apk_path"), defaultAPK)
	flowID := argString(args, "flow_id")
	pkgName := firstNonEmpty(argString(args, "package_name"), defaultPkg)
	queryRaw := firstNonEmpty(argString(args, "query"), argString(args, "search_terms"))
	paramRaw := argString(args, "param_terms")
	maxRefs := argInt(args, "max_refs", 40)
	if maxRefs <= 0 {
		maxRefs = 40
	} else if maxRefs > 100 {
		maxRefs = 100
	}

	// If no explicit search query and cached DeepTrace matches flow/package, return cached summary immediately.
	if queryRaw == "" && paramRaw == "" {
		a.traceMu.Lock()
		st := a.traceState
		var cached *captrace.TraceResult
		var cachedFlow, cachedPkg string
		if st != nil && st.Result != nil {
			cached = st.Result
			cachedFlow = st.FlowID
			cachedPkg = st.Package
		}
		a.traceMu.Unlock()

		if cached != nil && (flowID == "" || strings.EqualFold(cachedFlow, flowID)) &&
			(pkgName == "" || strings.EqualFold(cachedPkg, pkgName) || strings.EqualFold(cached.Package, pkgName)) &&
			apkPath == "" {
			dexHits := cached.DexStrings
			if len(dexHits) > maxRefs {
				dexHits = dexHits[:maxRefs]
			}
			javaHits := cached.JavaTrace
			if len(javaHits) > maxRefs {
				javaHits = javaHits[:maxRefs]
			}
			nativeHits := cached.NativeTrace
			if len(nativeHits) > maxRefs {
				nativeHits = nativeHits[:maxRefs]
			}
			edges := cached.CallGraph
			if len(edges) > maxRefs {
				edges = edges[:maxRefs]
			}
			mermaid, _ := truncateUTF8Bytes(cached.Mermaid, 4*1024)
			return boundJSONMap(map[string]any{
				"source":       "cached_trace",
				"flow_id":      cachedFlow,
				"package":      firstNonEmpty(cachedPkg, cached.Package),
				"dex_matches":  dexHits,
				"java_trace":   javaHits,
				"native_trace": nativeHits,
				"call_graph":   edges,
				"mermaid":      mermaid,
			}, maxREToolOutputBytes), nil
		}
	}

	if apkPath == "" {
		return "", errors.New("apk_path is required for deep_trace (or attach an APK to the active case)")
	}
	resolvedAPK, err := resolveRegularFilePath(apkPath)
	if err != nil {
		return "", fmt.Errorf("resolve apk_path: %w", err)
	}

	searchTerms := splitCommaTerms(queryRaw)
	paramTerms := splitCommaTerms(paramRaw)
	if len(searchTerms) == 0 && len(paramTerms) == 0 {
		if flowID != "" && a.store != nil {
			if fl, fErr := a.store.GetFlow(flowID); fErr == nil && fl != nil {
				if fl.Path != "" {
					searchTerms = append(searchTerms, fl.Path)
				}
				paramTerms = append(paramTerms, fl.SignParams...)
			}
		}
		if len(searchTerms) == 0 && len(paramTerms) == 0 {
			searchTerms = []string{"sign", "Signature", "HMAC", "AES", "RegisterNatives"}
		}
	}

	traceCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	res, err := captrace.AnalyzeDexXRefsContext(traceCtx, resolvedAPK, searchTerms, paramTerms, maxRefs)
	if err != nil {
		return "", fmt.Errorf("deep_trace dex xref analysis: %w", err)
	}

	methods := res.Methods
	if len(methods) > maxRefs {
		methods = methods[:maxRefs]
	}
	nativeClasses := res.NativeClasses
	if len(nativeClasses) > 30 {
		nativeClasses = nativeClasses[:30]
	}
	out := map[string]any{
		"source":         "pure_go_dex",
		"apk_path":       resolvedAPK,
		"search_terms":   searchTerms,
		"param_terms":    paramTerms,
		"total_classes":  res.TotalClasses,
		"total_methods":  res.TotalMethods,
		"load_libraries": capStrings(res.LoadLibraries, 30),
		"native_classes": nativeClasses,
		"methods":        methods,
	}
	return boundJSONMap(out, maxREToolOutputBytes), nil
}

func splitCommaTerms(raw string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n'
	}) {
		t := strings.TrimSpace(part)
		if t == "" {
			continue
		}
		low := strings.ToLower(t)
		if _, dup := seen[low]; dup {
			continue
		}
		seen[low] = struct{}{}
		out = append(out, t)
	}
	return out
}

// --- Extended Expert Tool 4: exec_trace_query ---

func (a *App) toolExecTraceQuery(_ context.Context, args map[string]any) (string, error) {
	mgr, err := a.ensureExecTraceManager()
	if err != nil {
		return "", err
	}
	action := strings.ToLower(strings.TrimSpace(argString(args, "action")))
	sessionID := argString(args, "session_id")
	if action == "" {
		if sessionID == "" {
			action = "list"
		} else {
			action = "summary"
		}
	}

	switch action {
	case "list":
		sessions := mgr.ListSessions()
		summaries := make([]map[string]any, 0, len(sessions))
		for _, s := range sessions {
			summaries = append(summaries, map[string]any{
				"id":            s.ID,
				"name":          s.Name,
				"source":        s.Source,
				"arch":          s.Arch,
				"target_module": s.TargetModule,
				"total_events":  s.TotalEvents,
				"insn_count":    s.InsnCount,
				"mem_op_count":  s.MemOpCount,
				"call_count":    s.CallCount,
				"unique_pcs":    s.UniquePCs,
				"created_at":    s.CreatedAt,
			})
		}
		return boundJSONMap(map[string]any{
			"action":   "list",
			"count":    len(summaries),
			"sessions": summaries,
		}, maxREToolOutputBytes), nil

	case "summary":
		if sessionID == "" {
			sessions := mgr.ListSessions()
			if len(sessions) == 0 {
				return "", errors.New("no execution trace sessions imported yet")
			}
			sessionID = sessions[0].ID
		}
		sess, ok := mgr.GetSession(sessionID)
		if !ok || sess == nil {
			return "", fmt.Errorf("execution trace session %q not found", sessionID)
		}
		out := map[string]any{
			"action":        "summary",
			"id":            sess.ID,
			"name":          sess.Name,
			"source":        sess.Source,
			"arch":          sess.Arch,
			"target_module": sess.TargetModule,
			"module_base":   fmt.Sprintf("0x%x", sess.ModuleBase),
			"total_events":  sess.TotalEvents,
			"insn_count":    sess.InsnCount,
			"mem_op_count":  sess.MemOpCount,
			"call_count":    sess.CallCount,
			"unique_pcs":    sess.UniquePCs,
			"summary":       sess.Summary,
		}
		return boundJSONMap(out, maxREToolOutputBytes), nil

	case "events":
		if sessionID == "" {
			return "", errors.New("session_id is required for exec_trace_query action=events")
		}
		limit := argInt(args, "limit", 40)
		if limit <= 0 {
			limit = 40
		} else if limit > 80 {
			limit = 80
		}
		addr, err := parseHexUint64(argString(args, "addr_hex"))
		if err != nil {
			return "", err
		}
		page, err := mgr.QueryEvents(sessionID, exectrace.EventFilter{
			Offset:  argInt(args, "offset", 0),
			Limit:   limit,
			Kind:    argString(args, "kind"),
			Module:  argString(args, "module"),
			Address: addr,
			Search:  firstNonEmpty(argString(args, "search"), argString(args, "query")),
		})
		if err != nil {
			return "", err
		}
		return boundJSONMap(map[string]any{
			"action":     "events",
			"session_id": sessionID,
			"page":       page,
		}, maxREToolOutputBytes), nil

	case "taint":
		if sessionID == "" {
			return "", errors.New("session_id is required for exec_trace_query action=taint")
		}
		memAddr, err := parseHexUint64(argString(args, "mem_addr_hex"))
		if err != nil {
			return "", err
		}
		direction := strings.ToLower(firstNonEmpty(argString(args, "direction"), "forward"))
		res, err := mgr.RunTaint(exectrace.TaintRequest{
			SessionID:    sessionID,
			Direction:    direction,
			StartSeq:     argInt(args, "start_seq", 0),
			SeedReg:      firstNonEmpty(argString(args, "register"), argString(args, "seed_reg")),
			SeedMemAddr:  memAddr,
			SeedValueHex: argString(args, "seed_value_hex"),
			MaxSteps:     argInt(args, "max_steps", 60),
		})
		if err != nil {
			return "", err
		}
		return boundJSONMap(map[string]any{
			"action":     "taint",
			"session_id": sessionID,
			"result":     res,
		}, maxREToolOutputBytes), nil

	default:
		return "", fmt.Errorf("unsupported exec_trace_query action %q (expected list, summary, events, or taint)", action)
	}
}

// --- Extended Expert Tool 5: tls_scan_apk ---

func (a *App) toolTLSScanAPK(_ context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	_, defaultAPK, _, _, _, _ := toolCtx.snapshot()
	apkPath := firstNonEmpty(argString(args, "apk_path"), defaultAPK)
	if apkPath == "" {
		return "", errors.New("apk_path is required for tls_scan_apk")
	}
	resolvedAPK, err := resolveRegularFilePath(apkPath)
	if err != nil {
		return "", fmt.Errorf("resolve apk_path: %w", err)
	}
	report, err := tlskit.ScanAPKForCertificates(resolvedAPK)
	if err != nil {
		return "", err
	}
	return boundJSONMap(map[string]any{
		"apk_path":                 report.APKPath,
		"entries_scanned":          report.EntriesScanned,
		"has_pinning":              report.HasPinning,
		"has_mtls_indicators":      report.HasMTLSIndicators,
		"cert_count":               len(report.Certificates),
		"certificates":             report.Certificates,
		"keystores":                report.Keystores,
		"network_security_configs": report.NetworkSecurityConfigs,
		"pins":                     report.Pins,
		"warnings":                 capStrings(report.Warnings, 10),
	}, maxREToolOutputBytes), nil
}

// --- Extended Expert Tool 6: ios_analyze ---

func (a *App) toolIOSAnalyze(_ context.Context, _ *agentToolContext, args map[string]any) (string, error) {
	filePath := firstNonEmpty(argString(args, "file_path"), argString(args, "ipa_path"), argString(args, "binary_path"))
	if filePath == "" {
		return "", errors.New("file_path (.ipa or Mach-O binary) is required for ios_analyze")
	}
	resolvedPath, err := resolveRegularFilePath(filePath)
	if err != nil {
		return "", fmt.Errorf("resolve file_path: %w", err)
	}
	report, err := repro.AnalyzeIOSBinary(resolvedPath)
	if err != nil {
		return "", err
	}
	return boundJSONMap(map[string]any{
		"file_path":          report.FilePath,
		"file_name":          report.FileName,
		"file_kind":          report.FileKind,
		"file_size":          report.FileSize,
		"main_binary_name":   report.MainBinaryName,
		"is_universal":       report.IsUniversal,
		"architectures":      report.Architectures,
		"pie":                report.PIE,
		"nx":                 report.NX,
		"arc":                report.ARC,
		"stack_canary":       report.StackCanary,
		"fairplay_encrypted": report.FairPlayEncrypted,
		"min_os":             report.MinOS,
		"info_plist":         report.InfoPlist,
		"entitlements":       report.Entitlements,
		"frameworks":         capStrings(report.Frameworks, 40),
		"linked_dylibs":      capStrings(report.LinkedDylibs, 40),
		"objc_classes":       capStrings(report.ObjCClasses, 60),
		"objc_selectors":     capStrings(report.ObjCSelectors, 60),
		"exported_symbols":   capStrings(report.ExportedSymbols, 60),
		"warnings":           capStrings(report.Warnings, 10),
		"summary":            report.Summary,
	}, maxREToolOutputBytes), nil
}

// --- Extended Expert Tool 7: frida_rpc_call ---

func (a *App) toolFridaRPCCall(ctx context.Context, args map[string]any) (string, error) {
	action := strings.ToLower(strings.TrimSpace(argString(args, "action")))
	sessionID := argString(args, "session_id")
	method := argString(args, "method")
	code := argRawString(args, "code")
	if action == "" {
		switch {
		case strings.TrimSpace(code) != "":
			action = "eval"
		case method != "":
			action = "call"
		default:
			action = "list"
		}
	}

	fridaMgr, err := a.ensureFridaManager()
	if err != nil {
		return "", err
	}
	callCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	secrets := a.collectActiveAISecrets()

	switch action {
	case "list":
		exports, err := fridaMgr.ListRPCExports(callCtx, sessionID)
		if err != nil {
			return "", err
		}
		if exports == nil {
			exports = []string{}
		}
		return compactJSON(map[string]any{
			"action":     "list",
			"session_id": sessionID,
			"exports":    exports,
		}), nil

	case "call":
		if method == "" {
			return "", errors.New("method is required for frida_rpc_call action=call")
		}
		argsJSON := argRawString(args, "args_json")
		if strings.TrimSpace(argsJSON) == "" {
			if rawArgs, ok := args["args"]; ok && rawArgs != nil {
				if b, mErr := json.Marshal(rawArgs); mErr == nil {
					argsJSON = string(b)
				}
			}
		}
		res, err := fridaMgr.CallRPC(callCtx, sessionID, method, argsJSON)
		if err != nil {
			return "", err
		}
		rawOut := boundJSONMap(map[string]any{
			"action":     "call",
			"session_id": sessionID,
			"method":     method,
			"response":   res,
		}, maxREToolOutputBytes)
		cleaned, _ := ai.RedactSecrets(rawOut)
		return redactLiteralSecrets(cleaned, secrets), nil

	case "eval":
		if strings.TrimSpace(code) == "" {
			return "", errors.New("code is required for frida_rpc_call action=eval")
		}
		res, err := fridaMgr.EvalJS(callCtx, sessionID, code)
		if err != nil {
			return "", err
		}
		rawOut := boundJSONMap(map[string]any{
			"action":     "eval",
			"session_id": sessionID,
			"response":   res,
		}, maxREToolOutputBytes)
		cleaned, _ := ai.RedactSecrets(rawOut)
		return redactLiteralSecrets(cleaned, secrets), nil

	default:
		return "", fmt.Errorf("unsupported frida_rpc_call action %q (expected list, call, or eval)", action)
	}
}

// --- Extended Expert Tool 8: unidbg_autostub ---

func (a *App) toolUnidbgAutoStub(_ context.Context, args map[string]any) (string, error) {
	rawLog := argRawString(args, "raw_log")
	if strings.TrimSpace(rawLog) == "" && argBool(args, "from_last_job", true) {
		st := a.GetREJobState()
		if st != nil {
			rawLog = collectREJobLogs(st)
		}
	}
	if strings.TrimSpace(rawLog) == "" {
		return "", errors.New("raw_log is required for unidbg_autostub (or run a Unidbg job first)")
	}
	diag := repro.AnalyzeUnidbgLog(rawLog)
	snippet, snTrunc := truncateUTF8Bytes(diag.CombinedJavaSnippet, 8*1024)
	out := map[string]any{
		"total_errors":      diag.TotalErrors,
		"missing_jni":       diag.MissingJNI,
		"missing_classes":   diag.MissingClasses,
		"missing_files":     diag.MissingFiles,
		"missing_sys_props": diag.MissingSysProps,
		"missing_libraries": diag.MissingLibraries,
		"java_snippet":      snippet,
		"snippet_truncated": snTrunc,
		"summary":           diag.Summary,
	}
	return boundJSONMap(out, maxREToolOutputBytes), nil
}

// --- Extended Expert Tool 9: flow_streams ---

func (a *App) toolFlowStreams(_ context.Context, args map[string]any) (string, error) {
	flowID := firstNonEmpty(argString(args, "flow_id"), argString(args, "id"))
	if flowID == "" {
		return "", errors.New("flow_id is required for flow_streams")
	}
	kind := strings.ToLower(firstNonEmpty(argString(args, "kind"), "all"))
	direction := strings.ToLower(strings.TrimSpace(argString(args, "direction")))
	limit := argInt(args, "limit", defaultFlowStreamLimit)
	if limit <= 0 {
		limit = defaultFlowStreamLimit
	} else if limit > maxFlowStreamItems {
		limit = maxFlowStreamItems
	}

	secrets := a.collectActiveAISecrets()
	redactedTotal := 0
	redactPayload := func(s string) string {
		c, n := ai.RedactSecrets(s)
		redactedTotal += n
		c = redactLiteralSecrets(c, secrets)
		cut, _ := truncateUTF8Bytes(c, 1024)
		return cut
	}

	out := map[string]any{
		"flow_id": flowID,
		"kind":    kind,
	}

	if kind == "all" || kind == "ws" || kind == "websocket" {
		frames, err := a.GetFlowWSFrames(flowID)
		if err != nil {
			return "", err
		}
		items := make([]map[string]any, 0, min(len(frames), limit))
		for _, f := range frames {
			if f == nil {
				continue
			}
			if direction != "" && !strings.EqualFold(f.Direction, direction) {
				continue
			}
			items = append(items, map[string]any{
				"id":        f.ID,
				"direction": f.Direction,
				"opcode":    f.OpcodeName,
				"size":      f.Size,
				"payload":   redactPayload(f.Payload),
				"timestamp": f.Timestamp.UTC().Format(time.RFC3339),
			})
			if len(items) >= limit {
				break
			}
		}
		out["ws_total"] = len(frames)
		out["ws_frames"] = items
	}

	if kind == "all" || kind == "sse" {
		events, err := a.GetFlowSSEEvents(flowID)
		if err != nil {
			return "", err
		}
		items := make([]map[string]any, 0, min(len(events), limit))
		for _, ev := range events {
			if ev == nil {
				continue
			}
			items = append(items, map[string]any{
				"id":        ev.ID,
				"event":     ev.Event,
				"event_id":  ev.EventID,
				"retry":     ev.Retry,
				"data":      redactPayload(ev.Data),
				"timestamp": ev.Timestamp.UTC().Format(time.RFC3339),
			})
			if len(items) >= limit {
				break
			}
		}
		out["sse_total"] = len(events)
		out["sse_events"] = items
	}

	out["redacted_count"] = redactedTotal
	return boundJSONMap(out, maxREToolOutputBytes), nil
}
