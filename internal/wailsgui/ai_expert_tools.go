package wailsgui

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/config"
	"github.com/overkazaf/cap/internal/cryptolab"
	"github.com/overkazaf/cap/internal/export/agent"
	"github.com/overkazaf/cap/internal/fsutil"
	"github.com/overkazaf/cap/internal/gateway"
	"github.com/overkazaf/cap/internal/httpcodec"
	"github.com/overkazaf/cap/internal/pipeline"
	"github.com/overkazaf/cap/internal/redaction"
	"github.com/overkazaf/cap/internal/repro"
	"github.com/overkazaf/cap/internal/retools"
)

// ==================== Full-Lifecycle Expert RE & Deployment Tools ====================

const (
	maxExpertJADXOutputBytes    = 16 * 1024
	maxExpertDisasmOutputBytes  = 16 * 1024
	maxExpertFlowBodyBytes      = 6 * 1024
	maxExpertEmulateOutputBytes = 32 * 1024
	defaultEmulateTimeoutSec    = 30
	maxEmulateTimeoutSec        = 45
	minEmulateTimeoutSec        = 1
)

var (
	// deviceOpMu guards initialization of deviceOpSem and provides package-level
	// serialization for USB ADB / Frida operations when multiple specialist agents
	// run concurrently.
	deviceOpMu  sync.Mutex
	deviceOpSem chan struct{}

	// retoolsJobMu serializes stateful single-slot retools.Manager jobs
	// (unidbg / qiling / angr) while python / node emulations run 100% in parallel.
	retoolsJobMu sync.Mutex

	reSafeDeploySubdir = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

func getDeviceOpSem() chan struct{} {
	deviceOpMu.Lock()
	defer deviceOpMu.Unlock()
	if deviceOpSem == nil {
		deviceOpSem = make(chan struct{}, 1)
	}
	return deviceOpSem
}

// withDeviceLock serializes USB ADB and Frida tool calls across concurrent
// specialist agents while honoring context cancellation.
func withDeviceLock(ctx context.Context, fn func() (string, error)) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	sem := getDeviceOpSem()
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return fn()
}

func isDeviceLockedTool(toolName string) bool {
	switch toolName {
	case "device_connect", "device_install_launch", "frida_run_hook", "frida_status", "frida_rpc_call":
		return true
	default:
		return false
	}
}

// extraExpertToolSpecs returns the 8 full-lifecycle expert RE, crypto,
// emulation, parity verification, gateway promotion, and deployment tools.
func extraExpertToolSpecs() []ai.AgentToolSpec {
	return []ai.AgentToolSpec{
		{
			Name:        "jadx_search_source",
			Description: "Decompile an APK with JADX (or pure-Go DEX fallback) and search Java source, read a full class source, or cross-link Java native methods against a .so binary (bounded ≤16 KiB output).",
			ArgsHint:    `{"apk_path": "optional", "query": "search keyword (e.g. sign / OkHttp / native)", "class_name": "optional full Java class to read source", "link_so": "optional .so path for Java<->JNI cross-link", "limit": 20}`,
		},
		{
			Name:        "disasm_function",
			Description: "Inspect a native .so function by symbol name or hex address using radare2 (with pure-Go fallback), returning bounded disassembly, pseudo-C, and cross-references.",
			ArgsHint:    `{"binary_path": "optional .so path", "func": "symbol name or hex address (e.g. JNI_OnLoad or 0xe1cd)", "max_lines": 120}`,
		},
		{
			Name:        "flow_detail",
			Description: "Inspect a single captured HTTP/HTTPS flow by ID, returning method, URL, status, query params, redacted headers, decoded body excerpt (≤6 KiB, secret-redacted), and detected sign_params.",
			ArgsHint:    `{"flow_id": "captured flow ID"}`,
		},
		{
			Name:        "crypto_analyze",
			Description: "Identify unknown encodings/ciphers, execute CryptoLab transforms (sha256, hmac_sha256, aes_decrypt, base64_decode, etc.), or decode schema-less Protobuf wire payloads.",
			ArgsHint:    `{"mode": "identify | run | protobuf_decode", "input": "hex/base64/text payload", "op": "optional single op name (e.g. sha256, hmac_sha256, aes_decrypt, base64_decode)", "params": {"key": "..."}, "input_format": "utf8|hex|base64", "output_format": "hex|utf8|base64"}`,
		},
		{
			Name:        "emulate_run",
			Description: "Execute a standalone Python/Node signer script (with optional stdin JSON) or run a Unidbg/Qiling/angr native emulation harness with bounded timeout and output capture.",
			ArgsHint:    `{"engine": "python | node | unidbg | qiling | angr", "code": "script/harness source", "input_json": "optional JSON passed via stdin for python/node signers", "binary_path": "optional .so", "apk_path": "optional .apk", "timeout_sec": 30}`,
		},
		{
			Name:        "verify_parity",
			Description: "Byte-compare a reproduced signature candidate (or registered gateway signer) against an expected signature or captured flow field and record verified parity in the active case.",
			ArgsHint:    `{"case_id": "optional", "flow_id": "optional captured flow ID", "field_name": "header or query param name (e.g. X-Sign)", "expected_sig": "optional expected signature", "candidate_sig": "reproduced signature value", "signer_id": "optional gateway signer ID", "case_insensitive": false}`,
		},
		{
			Name:        "promote_gateway",
			Description: "Promote a verified signer script/endpoint into CAP's Open API Gateway and optionally publish a captured flow as a /gw/<slug> route. Prefer passing workspace_path (relative path inside the case workspace, e.g. \"minisign_signer.py\") instead of inlining large script_code. For python/node/shell engines, the script receives Gateway SignerInput JSON on stdin ({\"method\",\"url\",\"path\",\"query\",\"headers\",\"body\",\"timestamp\",\"nonce\"}) and prints JSON ({\"sign\":\"...\",\"headers\":{...}}) to stdout.",
			ArgsHint:    `{"case_id": "optional", "signer_name": "name", "engine": "python|node|shell|unidbg|qiling|http", "workspace_path": "preferred: relative script path in case workspace (e.g. signer.py)", "script_code": "optional inline script if workspace_path is omitted", "flow_id": "optional flow ID to publish as /gw/<slug>", "route_slug": "optional slug", "target_header": "optional header name (e.g. X-Sign)", "require_proxy": false, "require_device": false}`,
		},
		{
			Name:        "export_deployment",
			Description: "Export production OpenAPI 3.0.3 spec, Dockerfile, and docker-compose.yml for the Open API Gateway under ~/.cap/deployments/<safeCaseID>/.",
			ArgsHint:    `{"case_id": "optional", "listen_addr": "0.0.0.0:9090", "out_dir": "optional subdir name under ~/.cap/deployments/"}`,
		},
	}
}

// expertToolSpecs returns the full 19-tool CAP AI expert registry
// (11 existing agent tools + 8 new full-lifecycle expert RE & deployment tools).
func expertToolSpecs() []ai.AgentToolSpec {
	base := agentToolSpecs()
	extra := extraExpertToolSpecs()
	out := make([]ai.AgentToolSpec, 0, len(base)+len(extra))
	out = append(out, base...)
	out = append(out, extra...)
	return out
}

// ExpertToolSpecs returns the full 19-tool CAP AI expert registry for use by
// single-model and multi-agent Swarm orchestrators.
func ExpertToolSpecs() []ai.AgentToolSpec {
	return expertToolSpecs()
}

var expertRoleToolAllowlist = map[string]map[string]struct{}{
	"static-analyst": {
		"apk_intake":         {},
		"deobf_scan":         {},
		"jadx_search_source": {},
		"static_analyze_so":  {},
		"disasm_function":    {},
		"crypto_analyze":     {},
		"record_finding":     {},
		"shell_probe":        {},
	},
	"dynamic-debugger": {
		"device_status":         {},
		"device_connect":        {},
		"device_install_launch": {},
		"frida_status":          {},
		"frida_run_hook":        {},
		"flows_inspect":         {},
		"flow_detail":           {},
		"record_finding":        {},
		"shell_probe":           {},
	},
	"algo-restorer": {
		"jadx_search_source": {},
		"disasm_function":    {},
		"static_analyze_so":  {},
		"flow_detail":        {},
		"flows_inspect":      {},
		"crypto_analyze":     {},
		"emulate_run":        {},
		"verify_parity":      {},
		"record_finding":     {},
	},
	"service-deployer": {
		"flows_inspect":     {},
		"flow_detail":       {},
		"verify_parity":     {},
		"promote_gateway":   {},
		"export_deployment": {},
		"record_finding":    {},
	},
}

// filterToolsForRole returns the subset of tools permitted for a specialist
// Swarm role. Unknown or empty roles receive a copy of all tools.
func filterToolsForRole(role string, all []ai.AgentToolSpec) []ai.AgentToolSpec {
	norm := strings.ToLower(strings.TrimSpace(role))
	allowed, known := expertRoleToolAllowlist[norm]
	if !known {
		cp := make([]ai.AgentToolSpec, len(all))
		copy(cp, all)
		return cp
	}
	filtered := make([]ai.AgentToolSpec, 0, len(allowed))
	for _, spec := range all {
		if _, ok := allowed[spec.Name]; ok {
			filtered = append(filtered, spec)
		}
	}
	return filtered
}

// makeExpertToolHandler wraps a.makeAgentToolHandler(toolCtx) with a concurrent
// USB device serialization guard and dispatches the 8 full-lifecycle expert tools.
func (a *App) makeExpertToolHandler(toolCtx *agentToolContext) ai.AgentToolHandler {
	if toolCtx == nil {
		toolCtx = newAgentToolContext(ai.AgentRunRequest{})
	}
	base := a.makeAgentToolHandler(toolCtx)

	return func(ctx context.Context, call ai.AgentToolCall) (string, error) {
		if ctx == nil {
			ctx = context.Background()
		}
		toolName := strings.TrimSpace(call.Tool)
		args := call.Args
		if args == nil {
			args = map[string]any{}
		}

		switch toolName {
		case "jadx_search_source":
			return a.toolJADXSearchSource(ctx, toolCtx, args)
		case "disasm_function":
			return a.toolDisasmFunction(ctx, toolCtx, args)
		case "flow_detail":
			return a.toolFlowDetail(ctx, args)
		case "crypto_analyze":
			return a.toolCryptoAnalyze(ctx, args)
		case "emulate_run":
			return a.toolEmulateRun(ctx, toolCtx, args)
		case "verify_parity":
			return a.toolVerifyParity(ctx, toolCtx, args)
		case "promote_gateway":
			return a.toolPromoteGateway(ctx, toolCtx, args)
		case "export_deployment":
			return a.toolExportDeployment(ctx, toolCtx, args)
		default:
			if isDeviceLockedTool(toolName) {
				return withDeviceLock(ctx, func() (string, error) {
					return base(ctx, call)
				})
			}
			return base(ctx, call)
		}
	}
}

// --- Expert Tool 1: jadx_search_source ---

func (a *App) toolJADXSearchSource(ctx context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	caseID, defaultAPK, _, _, _, _ := toolCtx.snapshot()
	apkPath := firstNonEmpty(argString(args, "apk_path"), defaultAPK)
	if apkPath == "" {
		return "", errors.New("apk_path is required (provide apk_path or attach an APK to the active case)")
	}
	resolvedAPK, err := resolveRegularFilePath(apkPath)
	if err != nil {
		return "", fmt.Errorf("resolve apk_path: %w", err)
	}

	capDir, jadxPath := a.expertCapDirAndJadx()
	cacheDir := filepath.Join(capDir, "jadx-cache")

	decompCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	ws, err := repro.DecompileAPK(decompCtx, resolvedAPK, jadxPath, cacheDir, 0)
	if err != nil {
		return "", fmt.Errorf("decompile APK: %w", err)
	}

	query := argString(args, "query")
	className := argString(args, "class_name")
	linkSO := argString(args, "link_so")
	registerNativesJSON := argRawString(args, "register_natives_json")
	limit := argInt(args, "limit", 20)
	if limit <= 0 {
		limit = 20
	} else if limit > 50 {
		limit = 50
	}

	out := map[string]any{
		"apk_path":           ws.APKPath,
		"workspace_dir":      ws.WorkspaceDir,
		"mode":               ws.Mode,
		"cache_hit":          ws.CacheHit,
		"class_count":        ws.ClassCount,
		"native_class_count": ws.NativeClassCount,
	}
	if len(ws.Warnings) > 0 {
		out["warnings"] = capStrings(ws.Warnings, 5)
	}

	truncated := false

	if className != "" {
		cls, readErr := repro.ReadClassSource(ws.WorkspaceDir, className)
		if readErr != nil {
			return "", fmt.Errorf("read JADX class %q: %w", className, readErr)
		}
		src, wasCut := truncateUTF8Bytes(cls.Source, 10*1024)
		if wasCut {
			truncated = true
		}
		nativeMethods := cls.NativeMethods
		if len(nativeMethods) > 25 {
			nativeMethods = nativeMethods[:25]
			truncated = true
		}
		out["class_source"] = map[string]any{
			"class_name":     cls.ClassName,
			"rel_path":       cls.RelPath,
			"line_count":     cls.LineCount,
			"has_native":     cls.HasNative,
			"native_methods": nativeMethods,
			"source":         src,
			"truncated":      wasCut,
		}
	}

	if query != "" {
		hits, searchErr := repro.SearchSource(ws.WorkspaceDir, query, limit)
		if searchErr != nil {
			return "", fmt.Errorf("search JADX source for %q: %w", query, searchErr)
		}
		trimmedHits := make([]repro.JadxSearchHit, 0, len(hits))
		for _, h := range hits {
			snip, cut := truncateUTF8Bytes(h.Snippet, 220)
			if cut {
				truncated = true
				snip += "..."
			}
			h.Snippet = snip
			trimmedHits = append(trimmedHits, h)
		}
		out["query"] = query
		out["search_hit_count"] = len(trimmedHits)
		out["search_hits"] = trimmedHits
	}

	if linkSO != "" {
		resolvedSO, ok := resolveExistingRegularFile(linkSO)
		if !ok {
			extracted, extErr := a.extractSOFromAPKForAgent(resolvedAPK, caseID, linkSO)
			if extErr != nil {
				return "", fmt.Errorf("resolve link_so %q: %w", linkSO, extErr)
			}
			resolvedSO = extracted
			toolCtx.setExtractedSO(extracted)
		}
		report, linkErr := repro.LinkJavaToNative(ws.WorkspaceDir, resolvedSO, registerNativesJSON)
		if linkErr != nil {
			return "", fmt.Errorf("link Java to native %q: %w", linkSO, linkErr)
		}
		bindings := report.Bindings
		maxBindings := min(limit, 30)
		if len(bindings) > maxBindings {
			bindings = bindings[:maxBindings]
			truncated = true
		}
		orphans := capStrings(report.OrphanExports, 20)
		if len(report.OrphanExports) > len(orphans) {
			truncated = true
		}
		out["jni_link"] = map[string]any{
			"so_name":              report.SOName,
			"so_arch":              report.SOArch,
			"total_native_methods": report.TotalNativeMethods,
			"static_count":         report.StaticCount,
			"dynamic_count":        report.DynamicCount,
			"unresolved_count":     report.UnresolvedCount,
			"bindings":             bindings,
			"orphan_exports":       orphans,
			"summary":              report.Summary,
		}
	}

	if query == "" && className == "" && linkSO == "" {
		classes, listErr := repro.ListClasses(ws.WorkspaceDir, "", limit)
		if listErr != nil {
			return "", fmt.Errorf("list JADX classes: %w", listErr)
		}
		out["classes"] = classes
	}

	if truncated {
		out["truncated"] = true
	}

	return boundJSONMap(out, maxExpertJADXOutputBytes), nil
}

// --- Expert Tool 2: disasm_function ---

func (a *App) toolDisasmFunction(ctx context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	retoolsMgr, err := a.ensureRetoolsManager()
	if err != nil {
		return "", err
	}

	funcTarget := firstNonEmpty(argString(args, "func"), argString(args, "symbol"), argString(args, "addr"))
	if funcTarget == "" {
		return "", errors.New("func (symbol name or hex address) is required")
	}

	resolvedPath, err := a.resolveBinaryForExpert(toolCtx, args)
	if err != nil {
		return "", err
	}

	maxLines := argInt(args, "max_lines", 120)
	if maxLines < 10 {
		maxLines = 10
	} else if maxLines > 400 {
		maxLines = 400
	}

	detail, err := retoolsMgr.InspectFunction(ctx, resolvedPath, funcTarget)
	if err != nil {
		return "", fmt.Errorf("inspect function %q in %s: %w", funcTarget, filepath.Base(resolvedPath), err)
	}

	disasmText := detail.Disasm
	totalDisasmLines := len(detail.DisasmLines)
	disasmTruncated := false

	if len(detail.DisasmLines) > 0 {
		lines := detail.DisasmLines
		if len(lines) > maxLines {
			lines = lines[:maxLines]
			disasmTruncated = true
		}
		var b strings.Builder
		for i, ln := range lines {
			if i > 0 {
				b.WriteByte('\n')
			}
			if ln.Addr != "" {
				b.WriteString(ln.Addr)
				b.WriteString("  ")
			}
			b.WriteString(ln.Disasm)
			if ln.Comment != "" {
				b.WriteString(" ; ")
				b.WriteString(ln.Comment)
			}
		}
		disasmText = b.String()
	} else if disasmText != "" {
		rawLines := strings.Split(disasmText, "\n")
		totalDisasmLines = len(rawLines)
		if len(rawLines) > maxLines {
			disasmText = strings.Join(rawLines[:maxLines], "\n")
			disasmTruncated = true
		}
	}

	disasmText, cutDisasm := truncateUTF8Bytes(disasmText, 8*1024)
	if cutDisasm {
		disasmTruncated = true
	}

	pseudoC, pseudoTruncated := truncateUTF8Bytes(detail.PseudoC, 5*1024)

	xrefsTo := detail.XRefsTo
	if len(xrefsTo) > 20 {
		xrefsTo = xrefsTo[:20]
	}
	xrefsFrom := detail.XRefsFrom
	if len(xrefsFrom) > 20 {
		xrefsFrom = xrefsFrom[:20]
	}

	out := map[string]any{
		"binary_path":        resolvedPath,
		"name":               detail.Name,
		"addr":               detail.Addr,
		"size":               detail.Size,
		"engine":             detail.Engine,
		"pseudo_c_engine":    detail.PseudoCEngine,
		"disasm_line_count":  totalDisasmLines,
		"disasm_truncated":   disasmTruncated,
		"disasm":             disasmText,
		"pseudo_c":           pseudoC,
		"pseudo_c_truncated": pseudoTruncated,
		"xrefs_to":           xrefsTo,
		"xrefs_from":         xrefsFrom,
		"warnings":           capStrings(detail.Warnings, 8),
	}
	return boundJSONMap(out, maxExpertDisasmOutputBytes), nil
}

// --- Expert Tool 3: flow_detail ---

func (a *App) toolFlowDetail(_ context.Context, args map[string]any) (string, error) {
	if a.store == nil {
		return "", errors.New("flow store is not initialized")
	}
	flowID := firstNonEmpty(argString(args, "flow_id"), argString(args, "id"))
	if flowID == "" {
		return "", errors.New("flow_id is required")
	}

	f, err := a.store.GetFlow(flowID)
	if err != nil {
		return "", fmt.Errorf("load flow %q: %w", flowID, err)
	}
	if f == nil {
		return "", fmt.Errorf("flow %q not found", flowID)
	}

	redactedTotal := 0
	redactVal := func(s string) string {
		cleaned, n := ai.RedactSecrets(s)
		redactedTotal += n
		return cleaned
	}

	reqHeaders := redactFlowHeaders(f.ReqHeaders, &redactedTotal)
	respHeaders := redactFlowHeaders(f.RespHeaders, &redactedTotal)

	queryParams := make(map[string]string)
	if parsed, parseErr := url.Parse(f.URL); parseErr == nil {
		for k, vals := range parsed.Query() {
			if len(vals) == 0 {
				continue
			}
			val := vals[0]
			if isCredentialQueryParam(k) {
				queryParams[k] = redaction.Placeholder
				redactedTotal++
			} else {
				queryParams[k] = redactVal(val)
			}
		}
	}

	reqDecoded, _, _ := httpcodec.DecodeBody(f.ReqHeaders, f.ReqBody)
	respDecoded, _, _ := httpcodec.DecodeBody(f.RespHeaders, f.RespBody)
	reqBodyExcerpt, reqBodyBinary, reqBodyTruncated := formatRedactedBodyExcerpt(reqDecoded, maxExpertFlowBodyBytes, &redactedTotal)
	respBodyExcerpt, respBodyBinary, respBodyTruncated := formatRedactedBodyExcerpt(respDecoded, maxExpertFlowBodyBytes, &redactedTotal)

	signParams := f.SignParams
	if len(signParams) == 0 {
		signParams = agent.DetectSignParams(f)
	}
	if signParams == nil {
		signParams = []string{}
	}

	out := map[string]any{
		"id":                  f.ID,
		"method":              f.Method,
		"url":                 redactCredentialQueryInURL(f.URL, &redactedTotal),
		"host":                f.Host,
		"path":                f.Path,
		"status":              f.Status,
		"latency_ms":          f.LatencyMs,
		"query_params":        queryParams,
		"req_headers":         reqHeaders,
		"req_body_type":       f.ReqBodyType,
		"req_body_len":        len(f.ReqBody),
		"req_body_binary":     reqBodyBinary,
		"req_body_truncated":  reqBodyTruncated,
		"req_body":            reqBodyExcerpt,
		"resp_headers":        respHeaders,
		"resp_body_type":      f.RespBodyType,
		"resp_body_len":       len(f.RespBody),
		"resp_body_binary":    respBodyBinary,
		"resp_body_truncated": respBodyTruncated,
		"resp_body":           respBodyExcerpt,
		"sign_params":         signParams,
		"tags":                f.Tags,
		"source_ref":          f.SourceRef,
		"redacted_count":      redactedTotal,
	}
	return compactJSON(out), nil
}

// --- Expert Tool 4: crypto_analyze ---

func (a *App) toolCryptoAnalyze(_ context.Context, args map[string]any) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(argString(args, "mode")))
	op := strings.ToLower(strings.TrimSpace(argString(args, "op")))
	_, hasSteps := args["steps"]

	if mode == "" {
		if op != "" || hasSteps {
			mode = "run"
		} else {
			mode = "identify"
		}
	}

	input := argRawString(args, "input")

	switch mode {
	case "identify":
		if strings.TrimSpace(input) == "" {
			return "", errors.New("input is required for crypto_analyze mode=identify")
		}
		res := cryptolab.IdentifyPayload(input)
		return compactJSON(map[string]any{
			"mode":              "identify",
			"input_len":         res.InputLen,
			"decoded_byte_len":  res.DecodedByteLen,
			"entropy":           res.Entropy,
			"entropy_class":     res.EntropyClass,
			"is_printable_utf8": res.IsPrintableUTF8,
			"candidates":        res.Candidates,
			"jwt":               res.JWT,
			"recipes":           res.Recipes,
		}), nil

	case "protobuf_decode":
		if strings.TrimSpace(input) == "" {
			return "", errors.New("input is required for crypto_analyze mode=protobuf_decode")
		}
		node, err := a.DecodeProtobufRawHex(input)
		if err != nil {
			return "", fmt.Errorf("protobuf_decode: %w", err)
		}
		return compactJSON(map[string]any{
			"mode":        "protobuf_decode",
			"field_count": len(node.Fields),
			"byte_len":    node.ByteLen,
			"truncated":   node.Truncated,
			"warnings":    node.Warnings,
			"message":     node,
		}), nil

	case "run":
		inputFormat := strings.ToLower(firstNonEmpty(argString(args, "input_format"), argString(args, "input_encoding"), "utf8"))
		outputFormat := strings.ToLower(firstNonEmpty(argString(args, "output_format"), argString(args, "output_encoding")))

		steps, err := parseCryptoSteps(args, op, outputFormat)
		if err != nil {
			return "", err
		}

		res := cryptolab.RunPipeline(cryptolab.PipelineRequest{
			Input:         input,
			InputEncoding: inputFormat,
			Steps:         steps,
		})
		if !res.Success {
			return "", fmt.Errorf("crypto_analyze run failed: %s", res.Error)
		}

		lastOp := ""
		if len(steps) > 0 {
			lastOp = strings.ToLower(strings.TrimSpace(steps[len(steps)-1].Op))
		}
		selectedOutput := selectCryptoOutput(res, lastOp, outputFormat)
		outUTF8, cutUTF8 := truncateUTF8Bytes(res.OutputUTF8, 12*1024)
		outHex, _ := truncateUTF8Bytes(res.OutputHex, 12*1024)
		outB64, _ := truncateUTF8Bytes(res.OutputBase64, 12*1024)
		selectedOutput, _ = truncateUTF8Bytes(selectedOutput, 12*1024)

		return compactJSON(map[string]any{
			"mode":             "run",
			"op":               lastOp,
			"success":          res.Success,
			"output":           selectedOutput,
			"output_format":    firstNonEmpty(outputFormat, defaultCryptoOutputFormat(lastOp)),
			"output_utf8":      outUTF8,
			"output_hex":       outHex,
			"output_base64":    outB64,
			"byte_len":         res.ByteLen,
			"total_elapsed_us": res.TotalElapsedUS,
			"truncated":        cutUTF8,
		}), nil

	default:
		return "", fmt.Errorf("unsupported crypto_analyze mode %q (expected identify, run, or protobuf_decode)", mode)
	}
}

// --- Expert Tool 5: emulate_run ---

func (a *App) toolEmulateRun(ctx context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	rawEngine := strings.ToLower(strings.TrimSpace(argString(args, "engine")))
	engine := normalizeEmulateEngine(rawEngine)
	if engine == "" {
		return "", fmt.Errorf("unsupported emulate_run engine %q (expected python, node, unidbg, qiling, or angr)", rawEngine)
	}

	code := argRawString(args, "code")
	if strings.TrimSpace(code) == "" {
		return "", errors.New("code is required for emulate_run")
	}

	timeoutSec := argInt(args, "timeout_sec", defaultEmulateTimeoutSec)
	if timeoutSec < minEmulateTimeoutSec {
		timeoutSec = defaultEmulateTimeoutSec
	} else if timeoutSec > maxEmulateTimeoutSec {
		timeoutSec = maxEmulateTimeoutSec
	}

	switch engine {
	case "python", "node":
		return a.runDirectScriptEmulation(ctx, toolCtx, engine, code, args, timeoutSec)
	case retools.EngineUnidbg, retools.EngineQiling, retools.EngineAngr:
		return a.runRetoolsEmulation(ctx, toolCtx, engine, code, args, timeoutSec)
	default:
		return "", fmt.Errorf("unsupported emulate_run engine %q", rawEngine)
	}
}

func (a *App) runDirectScriptEmulation(
	ctx context.Context,
	toolCtx *agentToolContext,
	engine, code string,
	args map[string]any,
	timeoutSec int,
) (string, error) {
	binPath, err := a.resolveScriptRuntimeBinary(engine)
	if err != nil {
		return "", err
	}

	tmpDir, err := os.MkdirTemp("", "cap-expert-emu-*")
	if err != nil {
		return "", fmt.Errorf("create emulation temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	_ = os.Chmod(tmpDir, 0o700)

	ext := ".py"
	if engine == "node" {
		ext = ".js"
	}
	scriptPath := filepath.Join(tmpDir, "signer"+ext)
	if err := fsutil.WriteFileAtomic(scriptPath, []byte(code), 0o600); err != nil {
		return "", fmt.Errorf("write emulation script: %w", err)
	}

	stdinBytes, err := extractEmulateStdin(args)
	if err != nil {
		return "", err
	}

	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	// Execute interpreter directly without a shell.
	cmd := exec.CommandContext(runCtx, binPath, scriptPath)
	cmd.Dir = tmpDir

	env := os.Environ()
	_, defaultAPK, _, defaultSO, extractedSO, _ := toolCtx.snapshot()
	if bp := firstNonEmpty(argString(args, "binary_path"), extractedSO, defaultSO); bp != "" {
		env = append(env, "CAP_BINARY_PATH="+bp)
	}
	if ap := firstNonEmpty(argString(args, "apk_path"), defaultAPK); ap != "" {
		env = append(env, "CAP_APK_PATH="+ap)
	}
	cmd.Env = env

	if len(stdinBytes) > 0 {
		cmd.Stdin = bytes.NewReader(stdinBytes)
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	stdoutWriter := &cappedWriter{buf: &stdoutBuf, max: maxExpertEmulateOutputBytes}
	stderrWriter := &cappedWriter{buf: &stderrBuf, max: maxExpertEmulateOutputBytes / 2}
	cmd.Stdout = stdoutWriter
	cmd.Stderr = stderrWriter

	start := time.Now()
	runErr := cmd.Run()
	elapsedMs := time.Since(start).Milliseconds()

	exitCode := 0
	timedOut := errors.Is(runCtx.Err(), context.DeadlineExceeded)
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}

	secrets := a.collectActiveAISecrets()
	stdoutStr := redactLiteralSecrets(stdoutWriter.String(), secrets)
	stderrStr := redactLiteralSecrets(stderrWriter.String(), secrets)

	parsedJSON, extractedSign := parseEmulateOutputJSON(stdoutStr)

	out := map[string]any{
		"engine":     engine,
		"exit_code":  exitCode,
		"timed_out":  timedOut,
		"elapsed_ms": elapsedMs,
		"stdout":     stdoutStr,
		"stderr":     stderrStr,
	}
	if parsedJSON != nil {
		out["parsed_json"] = parsedJSON
	}
	if extractedSign != "" {
		out["sign"] = extractedSign
	}
	if runErr != nil && exitCode != 0 {
		out["error"] = runErr.Error()
	}
	return compactJSON(out), nil
}

func (a *App) runRetoolsEmulation(
	ctx context.Context,
	toolCtx *agentToolContext,
	engine, code string,
	args map[string]any,
	timeoutSec int,
) (string, error) {
	retoolsMgr, err := a.ensureRetoolsManager()
	if err != nil {
		return "", err
	}

	_, defaultAPK, _, _, _, _ := toolCtx.snapshot()
	apkPath := firstNonEmpty(argString(args, "apk_path"), defaultAPK)
	binaryPath, _ := a.resolveBinaryForExpert(toolCtx, args)

	req := retools.RunJobRequest{
		Engine:       engine,
		ProjectName:  firstNonEmpty(argString(args, "project_name"), "AI Expert "+strings.ToUpper(engine)),
		Code:         code,
		BinaryPath:   binaryPath,
		APKPath:      apkPath,
		RootFS:       argString(args, "rootfs"),
		TargetSymbol: argString(args, "target_symbol"),
		TargetAddr:   argString(args, "target_addr"),
		FindAddr:     argString(args, "find_addr"),
		AvoidAddr:    argString(args, "avoid_addr"),
		TimeoutSec:   timeoutSec,
	}

	retoolsJobMu.Lock()
	defer retoolsJobMu.Unlock()

	if _, err := retoolsMgr.StartJob(req); err != nil {
		return "", fmt.Errorf("start %s emulation job: %w", engine, err)
	}

	waitCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec+5)*time.Second)
	defer cancel()

	st, waitErr := retoolsMgr.WaitJob(waitCtx)
	if waitErr != nil {
		_ = retoolsMgr.CancelJob()
		if st == nil {
			st = retoolsMgr.GetJobState()
		}
	}

	rawLogs := collectREJobLogs(st)
	secrets := a.collectActiveAISecrets()
	rawLogs = redactLiteralSecrets(rawLogs, secrets)
	boundedLogs, truncated := truncateUTF8Bytes(rawLogs, maxExpertEmulateOutputBytes)

	out := map[string]any{
		"engine":    engine,
		"output":    boundedLogs,
		"truncated": truncated,
	}
	if st != nil {
		out["job_id"] = st.ID
		out["status"] = st.Status
		out["exit_code"] = st.ExitCode
		out["elapsed_ms"] = st.ElapsedMs
		out["error"] = st.Error
		out["results"] = st.Results
	}
	if waitErr != nil && out["error"] == "" {
		out["error"] = waitErr.Error()
	}
	return compactJSON(out), nil
}

// --- Expert Tool 6: verify_parity ---

func (a *App) toolVerifyParity(ctx context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	pipelineMgr, err := a.ensurePipelineManager()
	if err != nil {
		return "", err
	}

	ctxCaseID, _, _, _, _, _ := toolCtx.snapshot()
	caseID := firstNonEmpty(argString(args, "case_id"), ctxCaseID)
	if caseID == defaultScratchpadCaseID {
		caseID = ""
	}

	req := pipeline.ParityVerifyRequest{
		CaseID:          caseID,
		FlowID:          argString(args, "flow_id"),
		ExpectedField:   firstNonEmpty(argString(args, "field_name"), argString(args, "expected_field")),
		ExpectedValue:   firstNonEmpty(argString(args, "expected_sig"), argString(args, "expected_value")),
		CandidateValue:  firstNonEmpty(argString(args, "candidate_sig"), argString(args, "candidate_value")),
		SignerID:        argString(args, "signer_id"),
		CaseInsensitive: argBool(args, "case_insensitive", false),
	}
	if tp, ok := args["test_payload"].(map[string]any); ok && len(tp) > 0 {
		req.TestPayload = tp
	}

	res, err := pipelineMgr.VerifyParity(ctx, req)
	if err != nil && res == nil {
		return "", err
	}

	out := map[string]any{
		"case_id":          caseID,
		"matched":          res.Matched,
		"match_mode":       res.MatchMode,
		"expected_field":   res.ExpectedField,
		"expected_value":   res.ExpectedValue,
		"actual_value":     res.ActualValue,
		"diff_summary":     res.DiffSummary,
		"latency_ms":       res.LatencyMs,
		"verified_at":      res.VerifiedAt,
		"recorded_in_case": res.Matched && caseID != "",
	}
	if res.Error != "" {
		out["error"] = res.Error
	}
	if err != nil {
		return compactJSON(out), err
	}
	return compactJSON(out), nil
}

// --- Expert Tool 7: promote_gateway ---

func (a *App) toolPromoteGateway(ctx context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	pipelineMgr, err := a.ensurePipelineManager()
	if err != nil {
		return "", err
	}

	ctxCaseID, _, _, _, _, _ := toolCtx.snapshot()
	caseID := firstNonEmpty(argString(args, "case_id"), ctxCaseID)
	if caseID == defaultScratchpadCaseID {
		caseID = ""
	}

	engine := argString(args, "engine")
	scriptCode := argRawString(args, "script_code")
	rawWorkspacePath := firstNonEmpty(argRawString(args, "workspace_path"), argRawString(args, "script_path"))
	loadedWorkspaceRel := ""
	if strings.TrimSpace(scriptCode) == "" && strings.TrimSpace(rawWorkspacePath) != "" {
		wsCaseID := firstNonEmpty(argRawString(args, "case_id"), ctxCaseID, defaultScratchpadCaseID)
		wsDir, wsErr := a.workspaceDirForCase(wsCaseID)
		if wsErr != nil {
			return "", fmt.Errorf("resolve case workspace for promote_gateway: %w", wsErr)
		}
		relCandidate := normalizeWorkspaceRelHint(rawWorkspacePath, wsDir, wsCaseID)
		absPath, relSlash, resErr := resolveWorkspacePath(wsDir, relCandidate, false)
		if resErr != nil {
			return "", fmt.Errorf("resolve workspace_path %q: %w", rawWorkspacePath, resErr)
		}
		fi, statErr := os.Stat(absPath)
		if statErr != nil {
			return "", fmt.Errorf("stat workspace_path %q: %w", relSlash, statErr)
		}
		if fi.IsDir() || !fi.Mode().IsRegular() {
			return "", fmt.Errorf("workspace_path %q is not a regular file", relSlash)
		}
		rawBytes, truncated, readErr := readBoundedFile(absPath, maxWorkspaceWriteBytes)
		if readErr != nil {
			return "", fmt.Errorf("read workspace_path %q: %w", relSlash, readErr)
		}
		if truncated {
			return "", fmt.Errorf("workspace_path %q exceeds %d-byte script cap", relSlash, maxWorkspaceWriteBytes)
		}
		scriptCode = string(rawBytes)
		loadedWorkspaceRel = relSlash
		if strings.TrimSpace(engine) == "" {
			switch strings.ToLower(filepath.Ext(absPath)) {
			case ".py":
				engine = pipeline.EnginePython
			case ".js", ".mjs", ".cjs":
				engine = pipeline.EngineNode
			case ".sh":
				engine = pipeline.EngineShell
			}
		}
	}

	req := pipeline.PromoteSignerRequest{
		CaseID:        caseID,
		SignerName:    argString(args, "signer_name"),
		Engine:        engine,
		ScriptCode:    scriptCode,
		Command:       argString(args, "command"),
		EndpointURL:   argString(args, "endpoint_url"),
		TimeoutSec:    argInt(args, "timeout_sec", 0),
		PoolSize:      argInt(args, "pool_size", 0),
		BindFlowID:    firstNonEmpty(argString(args, "flow_id"), argString(args, "bind_flow_id")),
		RouteSlug:     argString(args, "route_slug"),
		RouteName:     argString(args, "route_name"),
		TargetHeader:  argString(args, "target_header"),
		RequireProxy:  argBool(args, "require_proxy", false),
		RequireDevice: argBool(args, "require_device", false),
	}

	res, err := pipelineMgr.PromoteToSigner(ctx, req)
	if err != nil {
		return "", err
	}

	routeURL := ""
	gatewayRunning := false
	gatewayListenAddr := gateway.DefaultListenAddr
	var hostCandidates []string
	if gwMgr, gwErr := a.ensureGatewayManager(); gwErr == nil && gwMgr != nil {
		gatewayRunning = gwMgr.IsRunning()
		if addr := strings.TrimSpace(gwMgr.ListenAddr()); addr != "" {
			gatewayListenAddr = addr
		}
		for _, r := range gwMgr.ListRoutes() {
			if (res.RouteID != "" && r.ID == res.RouteID) || (res.RouteSlug != "" && r.Slug == res.RouteSlug) {
				if strings.TrimSpace(r.UpstreamURL) != "" {
					hostCandidates = append(hostCandidates, r.UpstreamURL)
				}
				break
			}
		}
	}
	if req.BindFlowID != "" && a.store != nil {
		if f, ferr := a.store.GetFlow(req.BindFlowID); ferr == nil && f != nil {
			if strings.TrimSpace(f.Host) != "" {
				hostCandidates = append(hostCandidates, f.Host)
			} else if strings.TrimSpace(f.URL) != "" {
				hostCandidates = append(hostCandidates, f.URL)
			}
		}
	}
	if strings.TrimSpace(req.EndpointURL) != "" {
		hostCandidates = append(hostCandidates, req.EndpointURL)
	}
	if notesMgr, nerr := a.ensureNotesManager(); nerr == nil && notesMgr != nil {
		routeKey := firstNonEmpty(strings.TrimSpace(res.RouteSlug), strings.TrimSpace(res.RouteID))
		if routeKey != "" {
			if updated, lerr := notesMgr.LinkCaseGatewayRoute(caseID, routeKey); lerr == nil && updated != nil {
				a.syncWorkspaceManifestIfExists(updated)
			}
		}
		if len(hostCandidates) > 0 {
			if updated, derr := notesMgr.AddCaseScopedDomains(caseID, hostCandidates...); derr == nil && updated != nil {
				a.syncWorkspaceManifestIfExists(updated)
			}
		}
	}
	if res.EndpointPath != "" {
		listenAddr := gatewayListenAddr
		if strings.HasPrefix(listenAddr, "0.0.0.0:") {
			listenAddr = "127.0.0.1:" + strings.TrimPrefix(listenAddr, "0.0.0.0:")
		} else if strings.HasPrefix(listenAddr, ":") {
			listenAddr = "127.0.0.1" + listenAddr
		}
		routeURL = "http://" + listenAddr + res.EndpointPath
	}

	out := map[string]any{
		"signer_id":           res.SignerID,
		"signer_name":         res.SignerName,
		"script_path":         res.ScriptPath,
		"route_id":            res.RouteID,
		"route_slug":          res.RouteSlug,
		"endpoint_path":       res.EndpointPath,
		"route_url":           routeURL,
		"gateway_running":     gatewayRunning,
		"gateway_listen_addr": gatewayListenAddr,
		"bound":               res.Bound,
		"message":             res.Message,
	}
	if loadedWorkspaceRel != "" {
		out["workspace_path"] = loadedWorkspaceRel
	}
	if !gatewayRunning && routeURL != "" {
		out["next_step_hint"] = "CAP Gateway HTTP server is currently stopped so route_url is not listening yet. Verify the promoted signer directly with verify_parity(signer_id, flow_id) and run export_deployment to generate the production OpenAPI/Dockerfile/docker-compose bundle."
	}
	return compactJSON(out), nil
}

// normalizeWorkspaceRelHint trims an optional case workspace prefix (such as
// "<wsDir>/file.py" or "~/.cap/workspaces/<caseID>/file.py") so callers that
// echo a displayed workspace path still resolve safely through resolveWorkspacePath.
func normalizeWorkspaceRelHint(rawPath, wsDir, caseID string) string {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return ""
	}
	slashPath := filepath.ToSlash(trimmed)
	slashWS := strings.TrimRight(filepath.ToSlash(filepath.Clean(wsDir)), "/")
	if slashWS != "" && strings.HasPrefix(slashPath, slashWS+"/") {
		return strings.TrimPrefix(slashPath, slashWS+"/")
	}
	if safeID, err := validateSafeWorkspaceCaseID(caseID); err == nil {
		marker := "/workspaces/" + safeID + "/"
		if idx := strings.Index(slashPath, marker); idx >= 0 {
			prefix := slashPath[:idx]
			if prefix == "~" || prefix == "~/.cap" || strings.HasSuffix(prefix, "/.cap") {
				return slashPath[idx+len(marker):]
			}
		}
	}
	return trimmed
}

// --- Expert Tool 8: export_deployment ---

func (a *App) toolExportDeployment(_ context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	gwMgr, err := a.ensureGatewayManager()
	if err != nil {
		return "", err
	}

	capDir, _ := a.expertCapDirAndJadx()
	ctxCaseID, _, _, _, _, _ := toolCtx.snapshot()

	rawOutDir := argString(args, "out_dir")
	rawCaseID := argString(args, "case_id")

	var safeSubdir string
	switch {
	case rawOutDir != "":
		safeSubdir, err = validateSafeDeploySubdir(rawOutDir)
		if err != nil {
			return "", err
		}
	case rawCaseID != "":
		safeSubdir, err = validateSafeDeploySubdir(rawCaseID)
		if err != nil {
			return "", err
		}
	case ctxCaseID != "":
		safeSubdir = sanitizeAgentDirSegment(ctxCaseID)
		if _, vErr := validateSafeDeploySubdir(safeSubdir); vErr != nil {
			safeSubdir = "default"
		}
	default:
		safeSubdir = "default"
	}

	wsCaseID := firstNonEmpty(rawCaseID, ctxCaseID)
	deployDir := ""
	if rawOutDir == "" && wsCaseID != "" {
		if wsDir, wsErr := a.resolveWorkspaceDir(wsCaseID); wsErr == nil && strings.TrimSpace(wsDir) != "" {
			cleanWS, absErr := filepath.Abs(filepath.Clean(wsDir))
			if absErr == nil {
				candidateDeploy := filepath.Clean(filepath.Join(cleanWS, "deploy"))
				if subErr := ensureStrictSubpath(cleanWS, candidateDeploy); subErr == nil {
					if fi, lerr := os.Lstat(cleanWS); lerr != nil && !os.IsNotExist(lerr) {
						return "", fmt.Errorf("stat workspace dir: %w", lerr)
					} else if lerr == nil && (fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir()) {
						return "", fmt.Errorf("workspace dir %q is invalid or symlink", cleanWS)
					}
					if fi, lerr := os.Lstat(candidateDeploy); lerr != nil && !os.IsNotExist(lerr) {
						return "", fmt.Errorf("stat workspace deploy dir: %w", lerr)
					} else if lerr == nil && (fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir()) {
						return "", fmt.Errorf("workspace deploy path %q is invalid or symlink", candidateDeploy)
					}
					if err := os.MkdirAll(candidateDeploy, 0o700); err != nil {
						return "", fmt.Errorf("create workspace deployment dir: %w", err)
					}
					realWS, rErr1 := filepath.EvalSymlinks(cleanWS)
					realDeploy, rErr2 := filepath.EvalSymlinks(candidateDeploy)
					if rErr1 != nil || rErr2 != nil {
						return "", fmt.Errorf("resolve workspace deployment symlinks")
					}
					if err := ensureStrictSubpath(realWS, realDeploy); err != nil {
						return "", err
					}
					deployDir = candidateDeploy
				}
			}
		}
	}

	if deployDir == "" {
		deploymentsBase, err := filepath.Abs(filepath.Clean(filepath.Join(capDir, "deployments")))
		if err != nil {
			return "", fmt.Errorf("resolve deployments base dir: %w", err)
		}
		deployDir, err = filepath.Abs(filepath.Clean(filepath.Join(deploymentsBase, safeSubdir)))
		if err != nil {
			return "", fmt.Errorf("resolve deployment target dir: %w", err)
		}
		if err := ensureStrictSubpath(deploymentsBase, deployDir); err != nil {
			return "", err
		}
		if err := os.MkdirAll(deployDir, 0o700); err != nil {
			return "", fmt.Errorf("create deployment dir: %w", err)
		}
	}

	listenAddr := firstNonEmpty(argString(args, "listen_addr"), gwMgr.GetConfig().ListenAddr, "0.0.0.0:9090")
	openAPIBytes, err := gwMgr.OpenAPISpecJSON()
	if err != nil {
		return "", fmt.Errorf("generate OpenAPI spec: %w", err)
	}
	dockerBundle := gwMgr.ExportDockerBundle(listenAddr)

	openAPIPath := filepath.Join(deployDir, "openapi.json")
	dockerfilePath := filepath.Join(deployDir, "Dockerfile")
	composePath := filepath.Join(deployDir, "docker-compose.yml")

	for _, p := range []string{openAPIPath, dockerfilePath, composePath} {
		if err := ensureStrictSubpath(deployDir, p); err != nil {
			return "", err
		}
	}

	if err := fsutil.WriteFileAtomic(openAPIPath, openAPIBytes, 0o600); err != nil {
		return "", fmt.Errorf("write openapi.json: %w", err)
	}
	if err := fsutil.WriteFileAtomic(dockerfilePath, []byte(dockerBundle.Dockerfile), 0o600); err != nil {
		return "", fmt.Errorf("write Dockerfile: %w", err)
	}
	if err := fsutil.WriteFileAtomic(composePath, []byte(dockerBundle.DockerCompose), 0o600); err != nil {
		return "", fmt.Errorf("write docker-compose.yml: %w", err)
	}

	files := []string{openAPIPath, dockerfilePath, composePath}
	var scriptFiles []string
	if wsCaseID != "" {
		if bundled, bundleErr := a.bundleWorkspaceScriptsForDeployment(wsCaseID, deployDir); bundleErr == nil && len(bundled) > 0 {
			scriptFiles = bundled
			files = append(files, bundled...)
		}
	}

	routes := gwMgr.ListRoutes()
	signers := gwMgr.ListSigners()
	routeSummary := make([]map[string]any, 0, len(routes))
	for _, r := range routes {
		routeSummary = append(routeSummary, map[string]any{
			"id":            r.ID,
			"slug":          r.Slug,
			"name":          r.Name,
			"method":        r.UpstreamMethod,
			"endpoint_path": "/gw/" + r.Slug,
			"signer_id":     r.SignerID,
			"enabled":       r.Enabled,
		})
	}

	out := map[string]any{
		"deploy_dir":          deployDir,
		"subdir":              safeSubdir,
		"listen_addr":         dockerBundle.ListenAddr,
		"openapi_path":        openAPIPath,
		"dockerfile_path":     dockerfilePath,
		"docker_compose_path": composePath,
		"files":               files,
		"route_count":         len(routes),
		"signer_count":        len(signers),
		"routes":              routeSummary,
	}
	if len(scriptFiles) > 0 {
		out["scripts_dir"] = filepath.Join(deployDir, "scripts")
		out["script_files"] = scriptFiles
	}
	return compactJSON(out), nil
}

const (
	maxDeployBundledScripts    = 50
	maxDeployBundledTotalBytes = 4 * 1024 * 1024
)

var allowedDeployScriptExts = map[string]struct{}{
	".py":   {},
	".js":   {},
	".mjs":  {},
	".sh":   {},
	".json": {},
	".yaml": {},
}

func (a *App) bundleWorkspaceScriptsForDeployment(caseID, deployDir string) ([]string, error) {
	if _, err := validateSafeWorkspaceCaseID(caseID); err != nil {
		return nil, err
	}
	candidateDir, err := a.resolveWorkspaceDir(caseID)
	if err != nil {
		return nil, err
	}
	fi, statErr := os.Lstat(candidateDir)
	if statErr != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return nil, nil
	}
	wsDir, err := a.workspaceDirForCase(caseID)
	if err != nil {
		return nil, err
	}
	realWSRoot, err := filepath.EvalSymlinks(wsDir)
	if err != nil {
		return nil, err
	}

	scriptsOutDir := filepath.Join(deployDir, "scripts")
	if err := ensureStrictSubpath(deployDir, scriptsOutDir); err != nil {
		return nil, err
	}

	type candidate struct {
		srcPath string
		relPath string
		size    int64
	}
	var candidates []candidate
	var totalBytes int64

	cleanDeployDir := filepath.Clean(deployDir)
	_ = filepath.WalkDir(wsDir, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil || path == wsDir {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if filepath.Clean(path) == cleanDeployDir {
				return filepath.SkipDir
			}
			switch d.Name() {
			case "deploy", "archive", "reports", "evidence", ".git", "node_modules", "__pycache__":
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "workspace.json" && filepath.Dir(path) == wsDir {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if _, ok := allowedDeployScriptExts[ext]; !ok {
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil || !info.Mode().IsRegular() {
			return nil
		}
		if info.Size() > maxWorkspaceWriteBytes {
			return nil
		}
		resolved, evalErr := filepath.EvalSymlinks(path)
		if evalErr != nil || ensureStrictSubpath(realWSRoot, resolved) != nil {
			return nil
		}
		rel, relErr := filepath.Rel(wsDir, path)
		if relErr != nil || rel == "." || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			return nil
		}
		if len(candidates) >= maxDeployBundledScripts || totalBytes+info.Size() > maxDeployBundledTotalBytes {
			return fs.SkipAll
		}
		totalBytes += info.Size()
		candidates = append(candidates, candidate{
			srcPath: path,
			relPath: rel,
			size:    info.Size(),
		})
		return nil
	})

	if len(candidates) == 0 {
		return nil, nil
	}

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].relPath < candidates[j].relPath
	})

	if err := os.MkdirAll(scriptsOutDir, 0o700); err != nil {
		return nil, err
	}

	copied := make([]string, 0, len(candidates))
	for _, item := range candidates {
		dstPath := filepath.Clean(filepath.Join(scriptsOutDir, item.relPath))
		if err := ensureStrictSubpath(scriptsOutDir, dstPath); err != nil {
			continue
		}
		raw, truncated, readErr := readBoundedFile(item.srcPath, maxWorkspaceWriteBytes)
		if readErr != nil || truncated {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
			continue
		}
		if err := fsutil.WriteFileAtomic(dstPath, raw, 0o600); err != nil {
			continue
		}
		copied = append(copied, dstPath)
	}
	return copied, nil
}

// ==================== Expert Tool Helpers ====================

func (a *App) expertCapDirAndJadx() (capDir, jadxPath string) {
	a.mu.Lock()
	capDir = strings.TrimSpace(a.certDir)
	if a.settings != nil {
		jadxPath = strings.TrimSpace(a.settings["re_jadx_path"])
	}
	a.mu.Unlock()
	if capDir == "" {
		capDir = config.DefaultDir()
	}
	return capDir, jadxPath
}

func (a *App) resolveBinaryForExpert(toolCtx *agentToolContext, args map[string]any) (string, error) {
	caseID, defaultAPK, _, defaultSO, extractedSO, _ := toolCtx.snapshot()
	binaryPath := firstNonEmpty(argString(args, "binary_path"), argString(args, "so_path"), defaultSO, extractedSO)
	apkPath := firstNonEmpty(argString(args, "apk_path"), defaultAPK)

	if binaryPath == "" && apkPath == "" {
		return "", errors.New("binary_path (or active case target_so / target_apk) is required")
	}

	if binaryPath != "" {
		if p, ok := resolveExistingRegularFile(binaryPath); ok {
			return p, nil
		}
	}
	if extractedSO != "" {
		if binaryPath == "" || strings.EqualFold(filepath.Base(extractedSO), filepath.Base(binaryPath)) {
			if p, ok := resolveExistingRegularFile(extractedSO); ok {
				return p, nil
			}
		}
	}
	if apkPath != "" {
		extracted, err := a.extractSOFromAPKForAgent(apkPath, caseID, binaryPath)
		if err != nil {
			return "", err
		}
		toolCtx.setExtractedSO(extracted)
		return extracted, nil
	}
	return "", fmt.Errorf("native binary %q not found on disk and no APK path available to extract it", binaryPath)
}

func (a *App) resolveScriptRuntimeBinary(engine string) (string, error) {
	switch engine {
	case "python":
		if custom := strings.TrimSpace(a.GetSetting("re_python_path")); custom != "" {
			if resolved, err := exec.LookPath(custom); err == nil {
				return resolved, nil
			}
		}
		if p, err := exec.LookPath("python3"); err == nil {
			return p, nil
		}
		if p, err := exec.LookPath("python"); err == nil {
			return p, nil
		}
		return "", errors.New("python3 interpreter not found in PATH")
	case "node":
		if p, err := exec.LookPath("node"); err == nil {
			return p, nil
		}
		return "", errors.New("node interpreter not found in PATH")
	default:
		return "", fmt.Errorf("unsupported script engine %q", engine)
	}
}

func normalizeEmulateEngine(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "python", "python3", "py":
		return "python"
	case "node", "nodejs", "js", "javascript":
		return "node"
	case retools.EngineUnidbg:
		return retools.EngineUnidbg
	case retools.EngineQiling:
		return retools.EngineQiling
	case retools.EngineAngr:
		return retools.EngineAngr
	default:
		return ""
	}
}

func extractEmulateStdin(args map[string]any) ([]byte, error) {
	v, ok := args["input_json"]
	if !ok || v == nil {
		v, ok = args["input"]
	}
	if !ok || v == nil {
		return nil, nil
	}
	switch x := v.(type) {
	case string:
		return []byte(x), nil
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return nil, fmt.Errorf("marshal input_json: %w", err)
		}
		return b, nil
	}
}

func parseEmulateOutputJSON(stdout string) (map[string]any, string) {
	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" {
		return nil, ""
	}
	tryParse := func(candidate string) (map[string]any, string) {
		var obj map[string]any
		if err := json.Unmarshal([]byte(candidate), &obj); err != nil || len(obj) == 0 {
			return nil, ""
		}
		sign := ""
		for _, k := range []string{"sign", "signature", "X-Sign", "x-sign"} {
			if v, ok := obj[k]; ok && v != nil {
				if s, isStr := v.(string); isStr && strings.TrimSpace(s) != "" {
					sign = strings.TrimSpace(s)
					break
				}
			}
		}
		return obj, sign
	}

	if obj, sign := tryParse(trimmed); obj != nil {
		return obj, sign
	}
	lines := strings.Split(trimmed, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "{") && strings.HasSuffix(line, "}") {
			if obj, sign := tryParse(line); obj != nil {
				return obj, sign
			}
		}
	}
	return nil, ""
}

func parseCryptoSteps(args map[string]any, singleOp, outputFormat string) ([]cryptolab.PipelineStep, error) {
	if rawSteps, ok := args["steps"].([]any); ok && len(rawSteps) > 0 {
		steps := make([]cryptolab.PipelineStep, 0, len(rawSteps))
		for i, item := range rawSteps {
			m, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("steps[%d] must be an object with op and optional params", i)
			}
			stepOp := strings.ToLower(strings.TrimSpace(argString(m, "op")))
			if stepOp == "" {
				return nil, fmt.Errorf("steps[%d].op is required", i)
			}
			params := argStringMap(m, "params")
			steps = append(steps, cryptolab.PipelineStep{
				Op:       stepOp,
				Params:   params,
				Disabled: argBool(m, "disabled", false),
			})
		}
		if len(steps) > 0 && outputFormat != "" {
			last := &steps[len(steps)-1]
			if isDigestCryptoOp(last.Op) {
				if last.Params == nil {
					last.Params = map[string]string{}
				}
				if last.Params["output_encoding"] == "" {
					last.Params["output_encoding"] = normalizeDigestOutputFormat(outputFormat)
				}
			}
		}
		return steps, nil
	}

	if singleOp == "" {
		ops := cryptolab.ListOperations()
		names := make([]string, 0, len(ops))
		for _, o := range ops {
			names = append(names, o.Name)
		}
		return nil, fmt.Errorf("op is required for crypto_analyze mode=run; available: %s", strings.Join(capStrings(names, 20), ", "))
	}

	params := argStringMap(args, "params")
	if isDigestCryptoOp(singleOp) && outputFormat != "" {
		if params == nil {
			params = map[string]string{}
		}
		if params["output_encoding"] == "" {
			params["output_encoding"] = normalizeDigestOutputFormat(outputFormat)
		}
	}
	return []cryptolab.PipelineStep{
		{
			Op:     singleOp,
			Params: params,
		},
	}, nil
}

func isDigestCryptoOp(op string) bool {
	switch strings.ToLower(strings.TrimSpace(op)) {
	case "md5", "sha1", "sha256", "sha512", "hmac_md5", "hmac_sha1", "hmac_sha256", "hmac_sha512", "crc32":
		return true
	default:
		return false
	}
}

func normalizeDigestOutputFormat(f string) string {
	switch strings.ToLower(strings.TrimSpace(f)) {
	case "hex", "hex_upper", "base64", "raw":
		return strings.ToLower(strings.TrimSpace(f))
	case "b64":
		return "base64"
	default:
		return "hex"
	}
}

func defaultCryptoOutputFormat(op string) string {
	if isDigestCryptoOp(op) {
		return "hex"
	}
	return "utf8"
}

func selectCryptoOutput(res *cryptolab.PipelineResult, lastOp, outputFormat string) string {
	if isDigestCryptoOp(lastOp) {
		if outputFormat == "raw" {
			return res.OutputHex
		}
		return res.OutputUTF8
	}
	switch outputFormat {
	case "hex":
		return res.OutputHex
	case "base64", "b64":
		return res.OutputBase64
	default:
		return res.OutputUTF8
	}
}

func redactFlowHeaders(headers map[string]string, redactedTotal *int) map[string]string {
	if len(headers) == 0 {
		return map[string]string{}
	}
	out := make(map[string]string, len(headers))
	for k, v := range headers {
		if redaction.IsSensitiveHeader(k) {
			out[k] = redaction.Placeholder
			*redactedTotal++
			continue
		}
		cleaned, n := ai.RedactSecrets(v)
		*redactedTotal += n
		out[k] = cleaned
	}
	return out
}

func isCredentialQueryParam(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "access_token", "api_key", "apikey", "auth", "authorization",
		"client_secret", "password", "passwd", "secret", "session_id",
		"sessionid", "token":
		return true
	default:
		return false
	}
}

func redactCredentialQueryInURL(rawURL string, redactedTotal *int) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		cleaned, n := ai.RedactSecrets(rawURL)
		*redactedTotal += n
		return cleaned
	}
	if parsed.User != nil {
		parsed.User = url.UserPassword(redaction.Placeholder, redaction.Placeholder)
		*redactedTotal++
	}
	q := parsed.Query()
	changed := false
	for k, vals := range q {
		if isCredentialQueryParam(k) {
			for i := range vals {
				vals[i] = redaction.Placeholder
			}
			changed = true
			*redactedTotal++
			continue
		}
		for i, val := range vals {
			cleaned, n := ai.RedactSecrets(val)
			if n > 0 {
				vals[i] = cleaned
				changed = true
				*redactedTotal += n
			}
		}
	}
	if changed {
		parsed.RawQuery = q.Encode()
	}
	return parsed.String()
}

func formatRedactedBodyExcerpt(body []byte, maxBytes int, redactedTotal *int) (excerpt string, isBinary bool, truncated bool) {
	if len(body) == 0 {
		return "", false, false
	}
	if !looksPrintableUTF8(body) {
		rawHex := hex.EncodeToString(body)
		cut, wasCut := truncateUTF8Bytes(rawHex, maxBytes)
		return cut, true, wasCut
	}
	cleaned, n := ai.RedactSecrets(string(body))
	*redactedTotal += n
	cut, wasCut := truncateUTF8Bytes(cleaned, maxBytes)
	return cut, false, wasCut
}

func looksPrintableUTF8(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	sample := data
	if len(sample) > 1024 {
		sample = sample[:1024]
		for len(sample) > 0 && !utf8.Valid(sample) {
			sample = sample[:len(sample)-1]
		}
	}
	total, printable := 0, 0
	for _, r := range string(sample) {
		total++
		if unicode.IsPrint(r) || r == '\n' || r == '\r' || r == '\t' {
			printable++
		}
	}
	return total > 0 && float64(printable)/float64(total) >= 0.85
}

func validateSafeDeploySubdir(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("deployment subdirectory name is empty")
	}
	if filepath.IsAbs(s) || strings.Contains(s, "..") || strings.ContainsAny(s, "/\\\x00") {
		return "", fmt.Errorf("unsafe deployment out_dir %q: path traversal is not allowed", raw)
	}
	if !reSafeDeploySubdir.MatchString(s) {
		return "", fmt.Errorf("invalid deployment out_dir %q: only alphanumeric, '.', '_', '-' are allowed", raw)
	}
	return s, nil
}

func ensureStrictSubpath(baseDir, targetPath string) error {
	cleanBase := filepath.Clean(baseDir)
	cleanTarget := filepath.Clean(targetPath)
	rel, err := filepath.Rel(cleanBase, cleanTarget)
	if err != nil {
		return fmt.Errorf("resolve relative path: %w", err)
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("target path %q escapes base directory %q", cleanTarget, cleanBase)
	}
	if !strings.HasPrefix(cleanTarget, cleanBase+string(os.PathSeparator)) {
		return fmt.Errorf("target path %q escapes base directory %q", cleanTarget, cleanBase)
	}
	return nil
}

func argRawString(args map[string]any, key string) string {
	v, ok := args[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return argString(args, key)
}

func argStringMap(args map[string]any, key string) map[string]string {
	raw, ok := args[key]
	if !ok || raw == nil {
		return nil
	}
	switch m := raw.(type) {
	case map[string]string:
		cp := make(map[string]string, len(m))
		for k, v := range m {
			cp[k] = v
		}
		return cp
	case map[string]any:
		out := make(map[string]string, len(m))
		for k, v := range m {
			if v == nil {
				continue
			}
			if s, ok := v.(string); ok {
				out[k] = s
			} else {
				out[k] = fmt.Sprintf("%v", v)
			}
		}
		return out
	default:
		return nil
	}
}

func truncateUTF8Bytes(s string, maxBytes int) (string, bool) {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s, false
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

func redactLiteralSecrets(text string, secrets []string) string {
	if text == "" || len(secrets) == 0 {
		return text
	}
	out := text
	for _, sec := range secrets {
		if len(sec) >= 6 && strings.Contains(out, sec) {
			out = strings.ReplaceAll(out, sec, redaction.Placeholder)
		}
	}
	return out
}

func boundJSONMap(m map[string]any, maxBytes int) string {
	encoded := compactJSON(m)
	if len(encoded) <= maxBytes {
		return encoded
	}

	// Trim large fields gracefully to stay strictly within maxBytes while keeping valid JSON.
	if cs, ok := m["class_source"].(map[string]any); ok {
		if src, ok := cs["source"].(string); ok && len(src) > 2048 {
			cut, _ := truncateUTF8Bytes(src, len(src)/2)
			cs["source"] = cut
			cs["truncated"] = true
			m["truncated"] = true
			if s := compactJSON(m); len(s) <= maxBytes {
				return s
			}
			cut, _ = truncateUTF8Bytes(src, 2048)
			cs["source"] = cut
			if s := compactJSON(m); len(s) <= maxBytes {
				return s
			}
		}
	}
	if d, ok := m["disasm"].(string); ok && len(d) > 2048 {
		cut, _ := truncateUTF8Bytes(d, 2048)
		m["disasm"] = cut
		m["disasm_truncated"] = true
		if s := compactJSON(m); len(s) <= maxBytes {
			return s
		}
	}
	if pc, ok := m["pseudo_c"].(string); ok && len(pc) > 1024 {
		cut, _ := truncateUTF8Bytes(pc, 1024)
		m["pseudo_c"] = cut
		m["pseudo_c_truncated"] = true
		if s := compactJSON(m); len(s) <= maxBytes {
			return s
		}
	}
	if hits, ok := m["search_hits"].([]repro.JadxSearchHit); ok && len(hits) > 5 {
		for len(hits) > 1 {
			hits = hits[:len(hits)/2]
			m["search_hits"] = hits
			m["truncated"] = true
			if s := compactJSON(m); len(s) <= maxBytes {
				return s
			}
		}
	}

	fallback := map[string]any{
		"truncated": true,
		"preview":   func() string { p, _ := truncateUTF8Bytes(encoded, maxBytes-128); return p }(),
	}
	return compactJSON(fallback)
}
