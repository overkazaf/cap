package wailsgui

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/fsutil"
	"github.com/overkazaf/cap/internal/httpcodec"
	"github.com/overkazaf/cap/internal/intel"
	"github.com/overkazaf/cap/internal/redaction"
)

// ==================== Workspace & Live Endpoint Probe Tools (#20-#22) ====================

const (
	maxWorkspaceWriteBytes     = 256 * 1024 // 256 KiB hard write cap
	maxWorkspaceReadBytes      = 32 * 1024  // 32 KiB bounded read preview cap
	maxWorkspaceReadFileBytes  = 1024 * 1024
	maxWorkspaceListEntries    = 200
	maxWorkspaceRunOutputBytes = 32 * 1024 // 32 KiB combined stdout+stderr cap
	defaultWorkspaceRunTimeout = 20
	maxWorkspaceRunTimeout     = 60
	minWorkspaceRunTimeout     = 1
	maxWorkspaceRunArgs        = 32

	maxHTTPProbeReqBodyBytes    = 256 * 1024 // 256 KiB request body cap
	maxHTTPProbePreviewBytes    = 16 * 1024  // 16 KiB response body preview cap
	maxHTTPProbeAssertReadBytes = 64 * 1024  // 64 KiB bounded read for assertions
	maxHTTPProbeDrainBytes      = 4 << 20    // 4 MiB max drain to report body_bytes safely
	defaultHTTPProbeTimeout     = 15
	maxHTTPProbeTimeout         = 30
	minHTTPProbeTimeout         = 1
	maxHTTPProbeRedirects       = 3
)

var (
	reSafeWorkspaceCaseID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

	allowedHTTPProbeMethods = map[string]struct{}{
		http.MethodGet:     {},
		http.MethodPost:    {},
		http.MethodPut:     {},
		http.MethodPatch:   {},
		http.MethodHead:    {},
		http.MethodOptions: {},
	}

	extraProbeSensitiveHeaders = map[string]struct{}{
		"token":         {},
		"x-token":       {},
		"api-key":       {},
		"apikey":        {},
		"access-token":  {},
		"refresh-token": {},
		"x-secret":      {},
		"x-api-secret":  {},
	}
)

// workspaceToolSpecs returns the 3 autonomous RE workspace and live verification
// tools (#20 workspace_file, #21 workspace_run, #22 http_probe).
func workspaceToolSpecs() []ai.AgentToolSpec {
	return []ai.AgentToolSpec{
		{
			Name:        "workspace_file",
			Description: "Manage persistent per-case RE scripts, Frida hooks, notes, and verification artifacts inside the unified workspace directory (<WorkspaceDir>/, storing scripts under scripts/ or explicit relative paths; actions: list, read, write, append, patch, delete; atomic 0600 writes <=256 KiB; paginated read <=32 KiB).",
			ArgsHint:    `{"action": "list|read|write|append|patch|delete", "path": "scripts/sign.py", "case_id": "optional", "content": "for write/append", "target": "exact unique string for patch", "replacement": "replacement string for patch", "offset_line": 1, "max_lines": 120}`,
		},
		{
			Name:        "workspace_run",
			Description: "Execute a persisted Python or Node.js script from the active case workspace (auto-detects runtime from .py/.js/.mjs) with optional CLI args, stdin JSON, strict timeout (default 20s, max 60s), and bounded stdout/stderr capture (<=32 KiB).",
			ArgsHint:    `{"path": "sign.py", "runtime": "optional python|node", "args": ["--test"], "input_json": "optional stdin string or JSON object", "timeout_sec": 20, "case_id": "optional"}`,
		},
		{
			Name:        "http_probe",
			Description: "Send a controlled HTTP/HTTPS probe request to test reconstructed API signatures or local gateway endpoints (with optional proxy_url, automatic gzip/deflate decompression, status/substring assertions, bounded 16 KiB response preview, and automatic header/secret redaction).",
			ArgsHint:    `{"method": "GET|POST|PUT|PATCH|HEAD|OPTIONS", "url": "https://api.example.com/v1/test", "headers": {"X-Sign": "..."}, "body": "optional string <=256 KiB", "proxy_url": "optional http(s)://host:port", "timeout_sec": 15, "follow_redirects": false, "insecure_tls": false, "expect_status": 200, "expect_contains": "optional substring"}`,
		},
	}
}

// allExpertToolSpecs returns the full 36-tool CAP AI expert registry
// (19 existing expert tools + 3 workspace & HTTP probe tools + 14 RE domain tools).
func allExpertToolSpecs() []ai.AgentToolSpec {
	base := expertToolSpecs()
	ws := workspaceToolSpecs()
	reExt := reExtExpertToolSpecs()
	out := make([]ai.AgentToolSpec, 0, len(base)+len(ws)+len(reExt))
	out = append(out, base...)
	out = append(out, ws...)
	out = append(out, reExt...)
	return out
}

// AllExpertToolSpecs returns the full 36-tool CAP AI expert registry for
// single-agent and multi-agent Swarm orchestrators.
func AllExpertToolSpecs() []ai.AgentToolSpec {
	return allExpertToolSpecs()
}

var expertRoleToolAllowlistV2 = map[string]map[string]struct{}{
	"static-analyst": {
		"apk_intake":         {},
		"deobf_scan":         {},
		"jadx_search_source": {},
		"static_analyze_so":  {},
		"disasm_function":    {},
		"crypto_analyze":     {},
		"record_finding":     {},
		"shell_probe":        {},
		"workspace_file":     {},
		"pkgvault_inspect":   {},
		"wxapkg_read":        {},
		"deep_trace":         {},
		"tls_scan_apk":       {},
		"ios_analyze":        {},
		"pe_analyze":         {},
		"macos_app_analyze":  {},
		"asar_read":          {},
	},
	"dynamic-debugger": {
		"device_status":         {},
		"device_connect":        {},
		"device_install_launch": {},
		"frida_status":          {},
		"frida_run_hook":        {},
		"frida_rpc_call":        {},
		"flows_inspect":         {},
		"flow_detail":           {},
		"flow_streams":          {},
		"exec_trace_query":      {},
		"pkgvault_inspect":      {},
		"record_finding":        {},
		"shell_probe":           {},
		"workspace_file":        {},
		"ios_devices":           {},
		"ios_apps":              {},
	},
	"algo-restorer": {
		"jadx_search_source": {},
		"disasm_function":    {},
		"static_analyze_so":  {},
		"flow_detail":        {},
		"flows_inspect":      {},
		"flow_streams":       {},
		"crypto_analyze":     {},
		"emulate_run":        {},
		"verify_parity":      {},
		"record_finding":     {},
		"workspace_file":     {},
		"workspace_run":      {},
		"http_probe":         {},
		"wxapkg_read":        {},
		"deep_trace":         {},
		"exec_trace_query":   {},
		"ios_analyze":        {},
		"pe_analyze":         {},
		"macos_app_analyze":  {},
		"asar_read":          {},
		"frida_rpc_call":     {},
		"unidbg_autostub":    {},
	},
	"service-deployer": {
		"flows_inspect":     {},
		"flow_detail":       {},
		"flow_streams":      {},
		"pkgvault_inspect":  {},
		"verify_parity":     {},
		"promote_gateway":   {},
		"export_deployment": {},
		"record_finding":    {},
		"workspace_file":    {},
		"workspace_run":     {},
		"http_probe":        {},
	},
}

// filterToolsForRoleV2 returns the scoped subset of tools permitted for a
// specialist Swarm role under the 36-tool registry. Unknown or empty roles
// receive a copy of all tools.
func filterToolsForRoleV2(role string, all []ai.AgentToolSpec) []ai.AgentToolSpec {
	norm := strings.ToLower(strings.TrimSpace(role))
	allowed, known := expertRoleToolAllowlistV2[norm]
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

// makeAllExpertToolHandler dispatches the 3 workspace/probe tools
// (workspace_file, workspace_run, http_probe) and delegates all other 19 tools
// to makeExpertToolHandler(toolCtx).
func (a *App) makeAllExpertToolHandler(toolCtx *agentToolContext) ai.AgentToolHandler {
	if toolCtx == nil {
		toolCtx = newAgentToolContext(ai.AgentRunRequest{})
	}
	base := a.makeExpertToolHandler(toolCtx)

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
		case "workspace_file":
			return a.toolWorkspaceFile(ctx, toolCtx, args)
		case "workspace_run":
			return a.toolWorkspaceRun(ctx, toolCtx, args)
		case "http_probe":
			return a.toolHTTPProbe(ctx, args)
		default:
			if out, handled, err := a.dispatchREExtExpertTool(ctx, toolCtx, toolName, args); handled {
				return out, err
			}
			return base(ctx, call)
		}
	}
}

// workspaceDirForCase resolves, validates, and ensures the unified per-case
// workspace directory (either custom WorkspaceDir or <capDir>/workspaces/<safeCaseID>)
// with 0700 permissions and strict symlink protection.
func (a *App) workspaceDirForCase(caseID string) (string, error) {
	safeCaseID, err := validateSafeWorkspaceCaseID(caseID)
	if err != nil {
		return "", err
	}

	resolved, err := a.resolveWorkspaceDir(safeCaseID)
	if err != nil {
		return "", err
	}
	wsDir, err := filepath.Abs(filepath.Clean(resolved))
	if err != nil {
		return "", fmt.Errorf("resolve case workspace dir: %w", err)
	}

	parentDir := filepath.Dir(wsDir)
	if err := os.MkdirAll(parentDir, 0o700); err != nil {
		return "", fmt.Errorf("create workspaces parent dir: %w", err)
	}

	if fi, lerr := os.Lstat(wsDir); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("workspace directory %q must not be a symlink", safeCaseID)
		}
		if !fi.IsDir() {
			return "", fmt.Errorf("workspace path %q exists and is not a directory", safeCaseID)
		}
	} else if !os.IsNotExist(lerr) {
		return "", fmt.Errorf("stat workspace dir: %w", lerr)
	} else {
		if err := os.Mkdir(wsDir, 0o700); err != nil && !os.IsExist(err) {
			return "", fmt.Errorf("create case workspace dir: %w", err)
		}
	}
	if err := os.Chmod(wsDir, 0o700); err != nil {
		return "", fmt.Errorf("chmod case workspace dir: %w", err)
	}

	realParent, err := filepath.EvalSymlinks(parentDir)
	if err != nil {
		return "", fmt.Errorf("resolve workspace parent symlinks: %w", err)
	}
	realWS, err := filepath.EvalSymlinks(wsDir)
	if err != nil {
		return "", fmt.Errorf("resolve case workspace symlinks: %w", err)
	}
	if err := ensureStrictSubpath(realParent, realWS); err != nil {
		return "", err
	}
	return wsDir, nil
}

// --- Tool #20: workspace_file ---

func (a *App) toolWorkspaceFile(_ context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	action := strings.ToLower(strings.TrimSpace(argString(args, "action")))
	if action == "" {
		return "", errors.New("action is required (expected list, read, write, append, patch, or delete)")
	}

	ctxCaseID := ""
	if toolCtx != nil {
		ctxCaseID, _, _, _, _, _ = toolCtx.snapshot()
	}
	rawCaseID := argRawString(args, "case_id")
	if rawCaseID == "" {
		rawCaseID = firstNonEmpty(ctxCaseID, defaultScratchpadCaseID)
	}
	wsDir, err := a.workspaceDirForCase(rawCaseID)
	if err != nil {
		return "", err
	}

	rawPath := argRawString(args, "path")

	switch action {
	case "list":
		return workspaceFileList(wsDir, rawPath)
	case "read":
		return workspaceFileRead(wsDir, rawPath, args)
	case "write":
		return workspaceFileWrite(wsDir, rawPath, args)
	case "append":
		return workspaceFileAppend(wsDir, rawPath, args)
	case "patch":
		return workspaceFilePatch(wsDir, rawPath, args)
	case "delete":
		return workspaceFileDelete(wsDir, rawPath)
	default:
		return "", fmt.Errorf("unsupported workspace_file action %q (expected list, read, write, append, patch, or delete)", action)
	}
}

type workspaceFileEntry struct {
	Path    string `json:"path"`
	Bytes   int64  `json:"bytes"`
	ModTime string `json:"mod_time"`
}

func workspaceFileList(wsDir, rawPath string) (string, error) {
	targetDir, relSlash, err := resolveWorkspacePath(wsDir, rawPath, true)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(targetDir)
	if err != nil {
		return "", fmt.Errorf("list workspace path %q: %w", relSlash, err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("workspace path %q is not a directory", relSlash)
	}

	realRoot, err := filepath.EvalSymlinks(wsDir)
	if err != nil {
		return "", fmt.Errorf("resolve workspace root: %w", err)
	}

	entries := make([]workspaceFileEntry, 0, 16)
	var totalBytes int64
	truncated := false

	walkErr := filepath.WalkDir(targetDir, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if path == targetDir {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			resolved, evalErr := filepath.EvalSymlinks(path)
			if evalErr != nil || ensureStrictSubpath(realRoot, resolved) != nil {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			// Never recurse into directory symlinks.
			info, statErr := os.Stat(resolved)
			if statErr != nil || info.IsDir() {
				return nil
			}
		}
		if d.IsDir() {
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil || !info.Mode().IsRegular() {
			return nil
		}
		rel, relErr := filepath.Rel(wsDir, path)
		if relErr != nil {
			return nil
		}
		if len(entries) >= maxWorkspaceListEntries {
			truncated = true
			return fs.SkipAll
		}
		totalBytes += info.Size()
		entries = append(entries, workspaceFileEntry{
			Path:    filepath.ToSlash(rel),
			Bytes:   info.Size(),
			ModTime: info.ModTime().UTC().Format(time.RFC3339),
		})
		return nil
	})
	if walkErr != nil {
		return "", fmt.Errorf("walk workspace dir: %w", walkErr)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})

	out := map[string]any{
		"workspace_dir": wsDir,
		"path":          relSlash,
		"action":        "list",
		"bytes":         totalBytes,
		"lines":         len(entries),
		"count":         len(entries),
		"truncated":     truncated,
		"files":         entries,
	}
	return compactJSON(out), nil
}

func workspaceFileRead(wsDir, rawPath string, args map[string]any) (string, error) {
	absPath, relSlash, err := resolveWorkspacePath(wsDir, rawPath, false)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(absPath)
	if err != nil {
		return "", fmt.Errorf("read workspace file %q: %w", relSlash, err)
	}
	if fi.IsDir() || !fi.Mode().IsRegular() {
		return "", fmt.Errorf("workspace path %q is not a regular file", relSlash)
	}

	raw, readTruncated, err := readBoundedFile(absPath, maxWorkspaceReadFileBytes)
	if err != nil {
		return "", fmt.Errorf("read workspace file %q: %w", relSlash, err)
	}

	text := string(raw)
	allLines := splitWorkspaceLines(text)
	totalLines := len(allLines)

	offsetLine := argInt(args, "offset_line", 1)
	if offsetLine < 1 {
		offsetLine = 1
	}
	maxLines := argInt(args, "max_lines", 0)
	if maxLines < 0 {
		maxLines = 0
	}

	var sliceLines []string
	truncated := readTruncated
	startIdx := offsetLine - 1
	if startIdx < totalLines {
		endIdx := totalLines
		if maxLines > 0 && startIdx+maxLines < endIdx {
			endIdx = startIdx + maxLines
			truncated = true
		}
		sliceLines = allLines[startIdx:endIdx]
	}

	preview := strings.Join(sliceLines, "\n")
	preview, byteCut := truncateUTF8Bytes(preview, maxWorkspaceReadBytes)
	if byteCut {
		truncated = true
	}

	return compactJSON(map[string]any{
		"workspace_dir":  wsDir,
		"path":           relSlash,
		"action":         "read",
		"bytes":          fi.Size(),
		"lines":          totalLines,
		"offset_line":    offsetLine,
		"returned_lines": len(sliceLines),
		"truncated":      truncated,
		"content":        preview,
	}), nil
}

func workspaceFileWrite(wsDir, rawPath string, args map[string]any) (string, error) {
	if _, ok := args["content"]; !ok {
		return "", errors.New("content is required for workspace_file action=write")
	}
	content := argRawString(args, "content")
	if len(content) > maxWorkspaceWriteBytes {
		return "", fmt.Errorf("content size %d bytes exceeds %d-byte workspace write cap", len(content), maxWorkspaceWriteBytes)
	}

	absPath, relSlash, err := resolveWorkspacePath(wsDir, rawPath, false)
	if err != nil {
		return "", err
	}
	if err := ensureNotDirectory(absPath, relSlash); err != nil {
		return "", err
	}
	if err := mkdirAllWorkspaceSecure(wsDir, filepath.Dir(absPath)); err != nil {
		return "", err
	}
	if err := fsutil.WriteFileAtomic(absPath, []byte(content), 0o600); err != nil {
		return "", fmt.Errorf("write workspace file %q: %w", relSlash, err)
	}

	return compactJSON(map[string]any{
		"workspace_dir": wsDir,
		"path":          relSlash,
		"action":        "write",
		"bytes":         len(content),
		"lines":         countWorkspaceLines(content),
	}), nil
}

func workspaceFileAppend(wsDir, rawPath string, args map[string]any) (string, error) {
	if _, ok := args["content"]; !ok {
		return "", errors.New("content is required for workspace_file action=append")
	}
	addition := argRawString(args, "content")
	if len(addition) > maxWorkspaceWriteBytes {
		return "", fmt.Errorf("content size %d bytes exceeds %d-byte workspace write cap", len(addition), maxWorkspaceWriteBytes)
	}

	absPath, relSlash, err := resolveWorkspacePath(wsDir, rawPath, false)
	if err != nil {
		return "", err
	}

	var existing []byte
	if fi, statErr := os.Stat(absPath); statErr == nil {
		if fi.IsDir() || !fi.Mode().IsRegular() {
			return "", fmt.Errorf("workspace path %q is not a regular file", relSlash)
		}
		if fi.Size()+int64(len(addition)) > maxWorkspaceWriteBytes {
			return "", fmt.Errorf("appended file size %d bytes exceeds %d-byte workspace write cap", fi.Size()+int64(len(addition)), maxWorkspaceWriteBytes)
		}
		existing, _, err = readBoundedFile(absPath, maxWorkspaceWriteBytes)
		if err != nil {
			return "", fmt.Errorf("read existing workspace file %q: %w", relSlash, err)
		}
	} else if !os.IsNotExist(statErr) {
		return "", fmt.Errorf("stat workspace file %q: %w", relSlash, statErr)
	}

	combinedLen := len(existing) + len(addition)
	if combinedLen > maxWorkspaceWriteBytes {
		return "", fmt.Errorf("appended file size %d bytes exceeds %d-byte workspace write cap", combinedLen, maxWorkspaceWriteBytes)
	}

	if err := mkdirAllWorkspaceSecure(wsDir, filepath.Dir(absPath)); err != nil {
		return "", err
	}

	combined := make([]byte, 0, combinedLen)
	combined = append(combined, existing...)
	combined = append(combined, addition...)

	if err := fsutil.WriteFileAtomic(absPath, combined, 0o600); err != nil {
		return "", fmt.Errorf("append workspace file %q: %w", relSlash, err)
	}

	combinedStr := string(combined)
	return compactJSON(map[string]any{
		"workspace_dir":  wsDir,
		"path":           relSlash,
		"action":         "append",
		"bytes":          len(combined),
		"appended_bytes": len(addition),
		"lines":          countWorkspaceLines(combinedStr),
	}), nil
}

func workspaceFilePatch(wsDir, rawPath string, args map[string]any) (string, error) {
	target := argRawString(args, "target")
	if target == "" {
		return "", errors.New("target is required for workspace_file action=patch")
	}
	if _, ok := args["replacement"]; !ok {
		return "", errors.New("replacement is required for workspace_file action=patch")
	}
	replacement := argRawString(args, "replacement")

	absPath, relSlash, err := resolveWorkspacePath(wsDir, rawPath, false)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(absPath)
	if err != nil {
		return "", fmt.Errorf("patch workspace file %q: %w", relSlash, err)
	}
	if fi.IsDir() || !fi.Mode().IsRegular() {
		return "", fmt.Errorf("workspace path %q is not a regular file", relSlash)
	}
	if fi.Size() > maxWorkspaceWriteBytes {
		return "", fmt.Errorf("workspace file %q (%d bytes) exceeds %d-byte patch cap", relSlash, fi.Size(), maxWorkspaceWriteBytes)
	}

	raw, _, err := readBoundedFile(absPath, maxWorkspaceWriteBytes)
	if err != nil {
		return "", fmt.Errorf("read workspace file %q: %w", relSlash, err)
	}

	existing := string(raw)
	matches := strings.Count(existing, target)
	if matches == 0 {
		return "", fmt.Errorf("patch target not found in %q", relSlash)
	}
	if matches > 1 {
		return "", fmt.Errorf("patch target matched %d times in %q; provide a unique single-target string", matches, relSlash)
	}

	updated := strings.Replace(existing, target, replacement, 1)
	if len(updated) > maxWorkspaceWriteBytes {
		return "", fmt.Errorf("patched file size %d bytes exceeds %d-byte workspace write cap", len(updated), maxWorkspaceWriteBytes)
	}

	if err := fsutil.WriteFileAtomic(absPath, []byte(updated), 0o600); err != nil {
		return "", fmt.Errorf("write patched workspace file %q: %w", relSlash, err)
	}

	return compactJSON(map[string]any{
		"workspace_dir": wsDir,
		"path":          relSlash,
		"action":        "patch",
		"bytes":         len(updated),
		"lines":         countWorkspaceLines(updated),
		"replaced":      true,
	}), nil
}

func workspaceFileDelete(wsDir, rawPath string) (string, error) {
	absPath, relSlash, err := resolveWorkspacePath(wsDir, rawPath, false)
	if err != nil {
		return "", err
	}
	fi, err := os.Lstat(absPath)
	if err != nil {
		return "", fmt.Errorf("delete workspace file %q: %w", relSlash, err)
	}
	if fi.IsDir() {
		return "", fmt.Errorf("cannot delete directory %q; delete individual files instead", relSlash)
	}
	if err := os.Remove(absPath); err != nil {
		return "", fmt.Errorf("delete workspace file %q: %w", relSlash, err)
	}
	return compactJSON(map[string]any{
		"workspace_dir": wsDir,
		"path":          relSlash,
		"action":        "delete",
		"bytes":         0,
		"lines":         0,
		"deleted":       true,
	}), nil
}

// --- Tool #21: workspace_run ---

func (a *App) toolWorkspaceRun(ctx context.Context, toolCtx *agentToolContext, args map[string]any) (string, error) {
	ctxCaseID := ""
	defaultAPK, defaultSO, extractedSO := "", "", ""
	if toolCtx != nil {
		ctxCaseID, defaultAPK, _, defaultSO, extractedSO, _ = toolCtx.snapshot()
	}

	rawCaseID := argRawString(args, "case_id")
	if rawCaseID == "" {
		rawCaseID = firstNonEmpty(ctxCaseID, defaultScratchpadCaseID)
	}
	wsDir, err := a.workspaceDirForCase(rawCaseID)
	if err != nil {
		return "", err
	}

	rawPath := argRawString(args, "path")
	absPath, relSlash, err := resolveWorkspacePath(wsDir, rawPath, false)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(absPath)
	if err != nil {
		return "", fmt.Errorf("workspace script %q not found: %w", relSlash, err)
	}
	if fi.IsDir() || !fi.Mode().IsRegular() {
		return "", fmt.Errorf("workspace script %q is not a regular file", relSlash)
	}

	runtimeName, err := resolveWorkspaceRuntime(argString(args, "runtime"), absPath)
	if err != nil {
		return "", err
	}
	binPath, err := a.resolveScriptRuntimeBinary(runtimeName)
	if err != nil {
		return "", err
	}

	cliArgs, err := argStringSlice(args, "args", maxWorkspaceRunArgs)
	if err != nil {
		return "", err
	}
	stdinBytes, err := extractEmulateStdin(args)
	if err != nil {
		return "", err
	}

	timeoutSec := argInt(args, "timeout_sec", defaultWorkspaceRunTimeout)
	if timeoutSec < minWorkspaceRunTimeout {
		timeoutSec = defaultWorkspaceRunTimeout
	} else if timeoutSec > maxWorkspaceRunTimeout {
		timeoutSec = maxWorkspaceRunTimeout
	}

	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	cmdArgs := make([]string, 0, 1+len(cliArgs))
	cmdArgs = append(cmdArgs, absPath)
	cmdArgs = append(cmdArgs, cliArgs...)

	// Execute interpreter directly without a shell.
	cmd := exec.CommandContext(runCtx, binPath, cmdArgs...)
	cmd.Dir = wsDir
	cmd.WaitDelay = 2 * time.Second

	env := append(os.Environ(), "CAP_WORKSPACE_DIR="+wsDir)
	if bp := firstNonEmpty(extractedSO, defaultSO); bp != "" {
		env = append(env, "CAP_BINARY_PATH="+bp)
	}
	if defaultAPK != "" {
		env = append(env, "CAP_APK_PATH="+defaultAPK)
	}
	cmd.Env = env

	if len(stdinBytes) > 0 {
		cmd.Stdin = bytes.NewReader(stdinBytes)
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	stdoutWriter := &cappedWriter{buf: &stdoutBuf, max: maxWorkspaceRunOutputBytes}
	stderrWriter := &cappedWriter{buf: &stderrBuf, max: maxWorkspaceRunOutputBytes}
	cmd.Stdout = stdoutWriter
	cmd.Stderr = stderrWriter

	start := time.Now()
	runErr := cmd.Run()
	durationMs := time.Since(start).Milliseconds()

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

	// Enforce combined stdout+stderr <= 32 KiB cap.
	truncated := false
	if len(stdoutStr) >= maxWorkspaceRunOutputBytes {
		stdoutStr, _ = truncateUTF8Bytes(stdoutStr, maxWorkspaceRunOutputBytes)
		stderrStr = ""
		truncated = true
	} else if len(stdoutStr)+len(stderrStr) > maxWorkspaceRunOutputBytes {
		remain := maxWorkspaceRunOutputBytes - len(stdoutStr)
		stderrStr, _ = truncateUTF8Bytes(stderrStr, remain)
		truncated = true
	}

	out := map[string]any{
		"runtime":     runtimeName,
		"path":        relSlash,
		"exit_code":   exitCode,
		"timed_out":   timedOut,
		"duration_ms": durationMs,
		"stdout":      stdoutStr,
		"stderr":      stderrStr,
	}
	if truncated {
		out["truncated"] = true
	}
	if parsedJSON, extractedSign := parseEmulateOutputJSON(stdoutStr); parsedJSON != nil {
		out["parsed_json"] = parsedJSON
		if extractedSign != "" {
			out["sign"] = extractedSign
		}
	}
	if runErr != nil && exitCode != 0 {
		out["error"] = runErr.Error()
	}
	return compactJSON(out), nil
}

// --- Tool #22: http_probe ---

type httpProbeAssertion struct {
	Type     string `json:"type"`
	Expected any    `json:"expected"`
	Actual   any    `json:"actual,omitempty"`
	Passed   bool   `json:"passed"`
}

func (a *App) toolHTTPProbe(ctx context.Context, args map[string]any) (string, error) {
	method := strings.ToUpper(strings.TrimSpace(argString(args, "method")))
	if method == "" {
		method = http.MethodGet
	}
	if _, ok := allowedHTTPProbeMethods[method]; !ok {
		return "", fmt.Errorf("unsupported http_probe method %q (allowed: GET, POST, PUT, PATCH, HEAD, OPTIONS)", method)
	}

	rawURL := strings.TrimSpace(argRawString(args, "url"))
	if rawURL == "" {
		return "", errors.New("url is required for http_probe")
	}
	parsedURL, err := validateHTTPProbeURL(rawURL)
	if err != nil {
		return "", err
	}

	reqHeaders := argStringMap(args, "headers")
	if err := validateHTTPProbeHeaders(reqHeaders); err != nil {
		return "", err
	}

	reqBody, err := extractHTTPProbeBody(args)
	if err != nil {
		return "", err
	}

	timeoutSec := argInt(args, "timeout_sec", defaultHTTPProbeTimeout)
	if timeoutSec < minHTTPProbeTimeout {
		timeoutSec = defaultHTTPProbeTimeout
	} else if timeoutSec > maxHTTPProbeTimeout {
		timeoutSec = maxHTTPProbeTimeout
	}

	followRedirects := argBool(args, "follow_redirects", false)
	insecureTLS := argBool(args, "insecure_tls", false)
	rawProxyURL := strings.TrimSpace(argRawString(args, "proxy_url"))
	var proxyFunc func(*http.Request) (*url.URL, error)
	if rawProxyURL != "" {
		if containsControlChar(rawProxyURL) {
			return "", errors.New("invalid proxy_url: control characters are not allowed")
		}
		parsedProxy, pErr := url.Parse(rawProxyURL)
		if pErr != nil || parsedProxy == nil || strings.TrimSpace(parsedProxy.Host) == "" {
			return "", fmt.Errorf("invalid proxy_url %q", redactProbeURLForErr(rawProxyURL))
		}
		switch strings.ToLower(strings.TrimSpace(parsedProxy.Scheme)) {
		case "http", "https", "socks5", "socks5h":
		default:
			return "", fmt.Errorf("unsupported proxy_url scheme %q (expected http, https, socks5, or socks5h)", parsedProxy.Scheme)
		}
		proxyFunc = http.ProxyURL(parsedProxy)
	}

	expectStatus := 0
	hasExpectStatus := false
	if _, ok := args["expect_status"]; ok && args["expect_status"] != nil {
		expectStatus = argInt(args, "expect_status", 0)
		if expectStatus > 0 {
			hasExpectStatus = true
		}
	}
	expectContains := argRawString(args, "expect_contains")

	transport := &http.Transport{
		Proxy: proxyFunc,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: insecureTLS, //nolint:gosec // Explicitly requested for local MITM/self-signed staging probes.
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   time.Duration(timeoutSec) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !followRedirects {
				return http.ErrUseLastResponse
			}
			if len(via) > maxHTTPProbeRedirects {
				return fmt.Errorf("stopped after %d redirects", maxHTTPProbeRedirects)
			}
			scheme := strings.ToLower(strings.TrimSpace(req.URL.Scheme))
			if scheme != "http" && scheme != "https" {
				return fmt.Errorf("redirect to disallowed scheme %q", req.URL.Scheme)
			}
			if len(via) > 0 {
				orig := via[0].URL
				prev := via[len(via)-1].URL
				crossHost := !strings.EqualFold(req.URL.Host, orig.Host) || !strings.EqualFold(req.URL.Host, prev.Host)
				downgrade := strings.EqualFold(orig.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https")
				if crossHost || downgrade {
					stripSensitiveRedirectHeaders(req.Header)
				}
			}
			return nil
		},
	}

	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	var bodyReader io.Reader
	if len(reqBody) > 0 {
		bodyReader = bytes.NewReader(reqBody)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, parsedURL.String(), bodyReader)
	if err != nil {
		return "", fmt.Errorf("build http_probe request: %w", err)
	}
	for k, v := range reqHeaders {
		req.Header.Set(k, v)
	}

	start := time.Now()
	resp, err := client.Do(req)
	durationMs := time.Since(start).Milliseconds()
	if err != nil {
		var uErr *url.Error
		if errors.As(err, &uErr) {
			uErr.URL = redactProbeURLForErr(uErr.URL)
		}
		cleanErr, _ := ai.RedactSecrets(err.Error())
		return "", fmt.Errorf("http_probe %s %s failed: %s", method, redactProbeURLForErr(parsedURL.String()), cleanErr)
	}
	defer resp.Body.Close()

	// Read bounded response body for assertions/preview, then safely drain up to 4 MiB to count total length.
	captured, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPProbeAssertReadBytes))
	if err != nil {
		return "", fmt.Errorf("read http_probe response body: %w", err)
	}
	drained, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, maxHTTPProbeDrainBytes))
	totalBodyBytes := int64(len(captured)) + drained

	redactedTotal := 0
	activeSecrets := a.collectActiveAISecrets()

	redactedReqHeaders := redactProbeHeaderMap(reqHeaders, activeSecrets, &redactedTotal)
	redactedRespHeaders := redactHTTPResponseHeaders(resp.Header, activeSecrets, &redactedTotal)

	decodedCaptured, contentEncoding, _ := httpcodec.DecodeBodyFromHTTPHeader(resp.Header, captured)
	bodyForAssert, bodyPreview, isBinary, bodyTruncated := formatProbeResponseBody(
		decodedCaptured, totalBodyBytes, activeSecrets, &redactedTotal,
	)

	assertions := make([]httpProbeAssertion, 0, 2)
	allAssertionsPassed := true
	if hasExpectStatus {
		passed := resp.StatusCode == expectStatus
		if !passed {
			allAssertionsPassed = false
		}
		assertions = append(assertions, httpProbeAssertion{
			Type:     "status",
			Expected: expectStatus,
			Actual:   resp.StatusCode,
			Passed:   passed,
		})
	}
	if expectContains != "" {
		passed := strings.Contains(bodyForAssert, expectContains)
		if !passed {
			allAssertionsPassed = false
		}
		safeExpected, n := ai.RedactSecrets(expectContains)
		redactedTotal += n
		safeExpected = redactLiteralSecrets(safeExpected, activeSecrets)
		assertions = append(assertions, httpProbeAssertion{
			Type:     "contains",
			Expected: safeExpected,
			Passed:   passed,
		})
	}
	hasAssertions := len(assertions) > 0
	expectPassed := hasAssertions && allAssertionsPassed

	finalURL := parsedURL.String()
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	safeURL := redactCredentialQueryInURL(finalURL, &redactedTotal)

	out := map[string]any{
		"method":           method,
		"url":              safeURL,
		"status_code":      resp.StatusCode,
		"duration_ms":      durationMs,
		"content_type":     strings.TrimSpace(resp.Header.Get("Content-Type")),
		"content_encoding": contentEncoding,
		"body_bytes":       totalBodyBytes,
		"body_binary":      isBinary,
		"body_truncated":   bodyTruncated,
		"body_preview":     bodyPreview,
		"request_headers":  redactedReqHeaders,
		"response_headers": redactedRespHeaders,
		"has_assertions":   hasAssertions,
		"expect_passed":    expectPassed,
		"assertions":       assertions,
		"redacted_count":   redactedTotal,
	}
	return compactJSON(out), nil
}

// ==================== Workspace & Probe Validation Helpers ====================

func validateSafeWorkspaceCaseID(raw string) (string, error) {
	if raw == "" {
		return defaultScratchpadCaseID, nil
	}
	if containsControlChar(raw) {
		return "", fmt.Errorf("invalid case_id %q: control characters are not allowed", raw)
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("invalid case_id: value is blank")
	}
	if s == "." || s == ".." || filepath.IsAbs(s) || strings.Contains(s, "..") || strings.ContainsAny(s, "/\\") {
		return "", fmt.Errorf("unsafe case_id %q: path traversal is not allowed", raw)
	}
	if !reSafeWorkspaceCaseID.MatchString(s) {
		return "", fmt.Errorf("invalid case_id %q: only alphanumeric, '.', '_', '-' starting with alphanumeric are allowed", raw)
	}
	return s, nil
}

func resolveWorkspacePath(wsDir, rawRel string, allowRoot bool) (absPath, relSlash string, err error) {
	if containsControlChar(rawRel) {
		return "", "", fmt.Errorf("invalid workspace path %q: control characters are not allowed", rawRel)
	}
	trimmed := strings.TrimSpace(rawRel)
	if trimmed == "" || trimmed == "." {
		if allowRoot {
			return wsDir, ".", nil
		}
		return "", "", errors.New("path is required")
	}
	if strings.Contains(trimmed, "\\") {
		return "", "", fmt.Errorf("unsafe workspace path %q: backslashes are not allowed", rawRel)
	}
	if filepath.IsAbs(trimmed) || strings.HasPrefix(trimmed, "/") || isWindowsDrivePath(trimmed) {
		return "", "", fmt.Errorf("unsafe workspace path %q: absolute paths are not allowed", rawRel)
	}

	rawSegments := strings.Split(trimmed, "/")
	for _, seg := range rawSegments {
		if seg == ".." {
			return "", "", fmt.Errorf("unsafe workspace path %q: path traversal is not allowed", rawRel)
		}
	}

	cleanRel := filepath.Clean(filepath.FromSlash(trimmed))
	if cleanRel == "." {
		if allowRoot {
			return wsDir, ".", nil
		}
		return "", "", errors.New("path must reference a file inside the workspace")
	}
	if cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(os.PathSeparator)) || filepath.IsAbs(cleanRel) {
		return "", "", fmt.Errorf("unsafe workspace path %q: path traversal is not allowed", rawRel)
	}

	candidate, err := filepath.Abs(filepath.Clean(filepath.Join(wsDir, cleanRel)))
	if err != nil {
		return "", "", fmt.Errorf("resolve workspace path: %w", err)
	}
	if err := ensureStrictSubpath(wsDir, candidate); err != nil {
		return "", "", err
	}

	realRoot, err := filepath.EvalSymlinks(wsDir)
	if err != nil {
		return "", "", fmt.Errorf("resolve workspace root symlinks: %w", err)
	}

	// Walk every existing path segment from wsDir down to candidate so neither
	// intermediate directory symlinks nor leaf symlinks (including dangling ones)
	// can escape the workspace root.
	cur := wsDir
	for _, seg := range strings.Split(filepath.ToSlash(cleanRel), "/") {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		fi, lerr := os.Lstat(cur)
		if os.IsNotExist(lerr) {
			break
		}
		if lerr != nil {
			return "", "", fmt.Errorf("inspect workspace path %q: %w", rawRel, lerr)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			resolved, evalErr := filepath.EvalSymlinks(cur)
			if evalErr != nil {
				return "", "", fmt.Errorf("unsafe symlink %q in workspace: %w", rawRel, evalErr)
			}
			if err := ensureStrictSubpath(realRoot, resolved); err != nil {
				return "", "", fmt.Errorf("symlink %q escapes workspace root", rawRel)
			}
		}
	}

	if _, lerr := os.Lstat(candidate); lerr == nil {
		resolvedCand, evalErr := filepath.EvalSymlinks(candidate)
		if evalErr != nil {
			return "", "", fmt.Errorf("resolve workspace path %q: %w", rawRel, evalErr)
		}
		if err := ensureStrictSubpath(realRoot, resolvedCand); err != nil {
			return "", "", fmt.Errorf("path %q escapes workspace root", rawRel)
		}
	}

	return candidate, filepath.ToSlash(cleanRel), nil
}

func mkdirAllWorkspaceSecure(wsDir, targetDir string) error {
	cleanWS := filepath.Clean(wsDir)
	cleanTarget := filepath.Clean(targetDir)
	if cleanTarget == cleanWS {
		return nil
	}
	if err := ensureStrictSubpath(cleanWS, cleanTarget); err != nil {
		return err
	}
	rel, err := filepath.Rel(cleanWS, cleanTarget)
	if err != nil {
		return err
	}
	cur := cleanWS
	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		if fi, lerr := os.Lstat(cur); lerr == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				return fmt.Errorf("workspace parent %q is not a regular directory", seg)
			}
			continue
		}
		if err := os.Mkdir(cur, 0o700); err != nil && !os.IsExist(err) {
			return fmt.Errorf("create workspace subdir: %w", err)
		}
		_ = os.Chmod(cur, 0o700)
	}
	return nil
}

func ensureNotDirectory(absPath, relSlash string) error {
	fi, err := os.Lstat(absPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("stat workspace path %q: %w", relSlash, err)
	}
	if fi.IsDir() {
		return fmt.Errorf("workspace path %q is a directory", relSlash)
	}
	return nil
}

func readBoundedFile(path string, maxBytes int64) ([]byte, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > maxBytes {
		return data[:maxBytes], true, nil
	}
	return data, false, nil
}

func splitWorkspaceLines(s string) []string {
	if s == "" {
		return nil
	}
	trimmed := strings.TrimSuffix(s, "\n")
	return strings.Split(trimmed, "\n")
}

func countWorkspaceLines(s string) int {
	return len(splitWorkspaceLines(s))
}

func resolveWorkspaceRuntime(rawRuntime, scriptPath string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(rawRuntime))
	if norm == "" {
		switch strings.ToLower(filepath.Ext(scriptPath)) {
		case ".py":
			return "python", nil
		case ".js", ".mjs", ".cjs":
			return "node", nil
		default:
			return "", fmt.Errorf("cannot auto-detect runtime for %q (supported extensions: .py, .js, .mjs; or specify runtime: python|node)", filepath.Base(scriptPath))
		}
	}
	switch norm {
	case "python", "python3", "py":
		return "python", nil
	case "node", "nodejs", "js", "mjs", "javascript":
		return "node", nil
	default:
		return "", fmt.Errorf("unsupported workspace_run runtime %q (expected python or node)", rawRuntime)
	}
}

func argStringSlice(args map[string]any, key string, maxItems int) ([]string, error) {
	raw, ok := args[key]
	if !ok || raw == nil {
		return nil, nil
	}
	var out []string
	switch v := raw.(type) {
	case []string:
		out = append(out, v...)
	case []any:
		out = make([]string, 0, len(v))
		for _, item := range v {
			if item == nil {
				continue
			}
			if s, isStr := item.(string); isStr {
				out = append(out, s)
			} else {
				out = append(out, fmt.Sprintf("%v", item))
			}
		}
	default:
		return nil, fmt.Errorf("%s must be an array of strings", key)
	}
	if len(out) > maxItems {
		return nil, fmt.Errorf("%s has %d items, exceeding max %d", key, len(out), maxItems)
	}
	for _, s := range out {
		if strings.ContainsRune(s, '\x00') {
			return nil, fmt.Errorf("%s must not contain NUL bytes", key)
		}
	}
	return out, nil
}

func validateHTTPProbeURL(rawURL string) (*url.URL, error) {
	if containsControlChar(rawURL) {
		return nil, errors.New("invalid url: control characters are not allowed")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid url: %w", err)
	}
	scheme := strings.ToLower(strings.TrimSpace(parsed.Scheme))
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported url scheme %q (only http and https are allowed)", parsed.Scheme)
	}
	if strings.TrimSpace(parsed.Host) == "" || strings.TrimSpace(parsed.Hostname()) == "" {
		return nil, errors.New("invalid url: host is required")
	}
	return parsed, nil
}

func validateHTTPProbeHeaders(headers map[string]string) error {
	for k, v := range headers {
		if strings.TrimSpace(k) == "" {
			return errors.New("invalid header: header name must not be empty")
		}
		if strings.ContainsAny(k, "\r\n\x00 :") || containsControlChar(k) {
			return fmt.Errorf("invalid header name %q: CRLF, spaces, colons, and control characters are not allowed", k)
		}
		if strings.ContainsAny(v, "\r\n\x00") {
			return fmt.Errorf("invalid header value for %q: CRLF and NUL characters are not allowed", k)
		}
	}
	return nil
}

func extractHTTPProbeBody(args map[string]any) ([]byte, error) {
	v, ok := args["body"]
	if !ok || v == nil {
		return nil, nil
	}
	var data []byte
	switch x := v.(type) {
	case string:
		data = []byte(x)
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return nil, fmt.Errorf("marshal http_probe body: %w", err)
		}
		data = b
	}
	if len(data) > maxHTTPProbeReqBodyBytes {
		return nil, fmt.Errorf("http_probe body size %d bytes exceeds %d-byte cap", len(data), maxHTTPProbeReqBodyBytes)
	}
	return data, nil
}

func isProbeSensitiveHeader(key string) bool {
	if redaction.IsSensitiveHeader(key) {
		return true
	}
	_, ok := extraProbeSensitiveHeaders[strings.ToLower(strings.TrimSpace(key))]
	return ok
}

func stripSensitiveRedirectHeaders(h http.Header) {
	for k := range h {
		if isProbeSensitiveHeader(k) {
			h.Del(k)
		}
	}
}

func redactProbeHeaderMap(headers map[string]string, activeSecrets []string, redactedTotal *int) map[string]string {
	if len(headers) == 0 {
		return map[string]string{}
	}
	out := make(map[string]string, len(headers))
	for k, v := range headers {
		if isProbeSensitiveHeader(k) {
			out[k] = redaction.Placeholder
			*redactedTotal++
			continue
		}
		cleaned, n := ai.RedactSecrets(v)
		*redactedTotal += n
		cleaned = redactLiteralSecrets(cleaned, activeSecrets)
		out[k] = cleaned
	}
	return out
}

func redactHTTPResponseHeaders(h http.Header, activeSecrets []string, redactedTotal *int) map[string]string {
	if len(h) == 0 {
		return map[string]string{}
	}
	out := make(map[string]string, len(h))
	for k, vals := range h {
		if isProbeSensitiveHeader(k) {
			out[k] = redaction.Placeholder
			*redactedTotal += max(len(vals), 1)
			continue
		}
		joined := strings.Join(vals, ", ")
		cleaned, n := ai.RedactSecrets(joined)
		*redactedTotal += n
		cleaned = redactLiteralSecrets(cleaned, activeSecrets)
		out[k] = cleaned
	}
	return out
}

func formatProbeResponseBody(captured []byte, totalBytes int64, activeSecrets []string, redactedTotal *int) (forAssert, preview string, isBinary, truncated bool) {
	if len(captured) == 0 {
		return "", "", false, totalBytes > 0
	}
	if !looksPrintableUTF8(captured) {
		rawHex := hex.EncodeToString(captured)
		cut, wasCut := truncateUTF8Bytes(rawHex, maxHTTPProbePreviewBytes)
		return rawHex, cut, true, wasCut || totalBytes > int64(len(captured))
	}
	cleaned, n := ai.RedactSecrets(string(captured))
	*redactedTotal += n
	cleaned = redactLiteralSecrets(cleaned, activeSecrets)
	cut, wasCut := truncateUTF8Bytes(cleaned, maxHTTPProbePreviewBytes)
	return cleaned, cut, false, wasCut || totalBytes > int64(len(captured))
}

func redactProbeURLForErr(rawURL string) string {
	n := 0
	return redactCredentialQueryInURL(rawURL, &n)
}

func containsControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && unicode.IsControl(r)) {
			return true
		}
	}
	return false
}

func isWindowsDrivePath(s string) bool {
	return len(s) >= 2 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':'
}

// ==================== Dynamic Per-Stage External Intel Tools (Opt-In Policy) ====================

// intelExpertToolSpecs returns the 2 policy-gated external intelligence tools
// (intel_search, intel_fetch) injected dynamically ONLY for specialist roles
// permitted by the active SwarmIntelPolicy. Core allExpertToolSpecs() stays at 22 tools.
func intelExpertToolSpecs() []ai.AgentToolSpec {
	return []ai.AgentToolSpec{
		{
			Name:        "intel_search",
			Description: "Search external public RE knowledge sources (GitHub repositories, arXiv papers, Frida CodeShare scripts, community technical writeups) strictly within this stage's allowed intel sources. Treat all external leads strictly as unverified hypotheses until corroborated by local static/verification tools.",
			ArgsHint:    `{"query": "android x-sign native algorithm", "sources": ["github", "arxiv", "codeshare"], "max_per_src": 4, "target_hint": "optional package or .so hint"}`,
		},
		{
			Name:        "intel_fetch",
			Description: "Safely fetch and extract bounded plain text (<=256 KiB, HTTPS-only, SSRF-hardened) from an external documentation page, GitHub README, arXiv abstract, or technical article URL.",
			ArgsHint:    `{"url": "https://arxiv.org/abs/2501.00001"}`,
		},
	}
}

func parseIntelSourcesArg(args map[string]any) []string {
	raw, ok := args["sources"]
	if !ok || raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case string:
		parts := strings.Split(v, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if t := strings.TrimSpace(p); t != "" {
				out = append(out, t)
			}
		}
		return out
	case []string:
		return append([]string(nil), v...)
	case []any:
		out := make([]string, 0, len(v))
		for _, elem := range v {
			if s, ok := elem.(string); ok {
				if t := strings.TrimSpace(s); t != "" {
					out = append(out, t)
				}
			}
		}
		return out
	default:
		return nil
	}
}

func (a *App) toolIntelSearch(ctx context.Context, args map[string]any, allowedSources []string, maxPerSrcCap int) (string, error) {
	query := strings.TrimSpace(argString(args, "query"))
	if query == "" {
		return "", errors.New("query is required")
	}
	reqSources := parseIntelSourcesArg(args)
	effectiveSources := intel.IntersectSources(reqSources, allowedSources)
	if len(effectiveSources) == 0 {
		return "", fmt.Errorf("requested intel sources %v are not permitted by stage policy (allowed: %v)", reqSources, allowedSources)
	}
	maxPerSrc := argInt(args, "max_per_src", maxPerSrcCap)
	if maxPerSrc <= 0 {
		maxPerSrc = intel.DefaultMaxPerSource
	}
	if maxPerSrcCap > 0 && maxPerSrc > maxPerSrcCap {
		maxPerSrc = maxPerSrcCap
	}
	targetHint := strings.TrimSpace(argString(args, "target_hint"))

	resp, err := a.ensureIntelClient().Search(ctx, intel.SearchRequest{
		Query:      query,
		Sources:    effectiveSources,
		MaxPerSrc:  maxPerSrc,
		TargetHint: targetHint,
	})
	if err != nil {
		return "", err
	}
	raw := compactJSON(resp)
	redacted, _ := ai.RedactSecrets(raw)
	return redacted, nil
}

func (a *App) toolIntelFetch(ctx context.Context, args map[string]any) (string, error) {
	rawURL := strings.TrimSpace(argString(args, "url"))
	if rawURL == "" {
		return "", errors.New("url is required")
	}
	doc, err := a.ensureIntelClient().FetchSafeDocument(ctx, rawURL)
	if err != nil {
		return "", err
	}
	raw := compactJSON(doc)
	redacted, _ := ai.RedactSecrets(raw)
	return redacted, nil
}
