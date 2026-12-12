package wailsgui

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/overkazaf/cap/internal/fsutil"
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

const (
	defaultTerminalExecTimeout = 120 * time.Second
	maxTerminalOutputBytes     = 512 * 1024
	toolchainProbeTimeout      = 3 * time.Second
)

// TerminalExecResult captures structured output, exit code, lifecycle flags,
// and final working directory for a cancellable workbench terminal execution.
type TerminalExecResult struct {
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Output    string `json:"output"`
	ExitCode  int    `json:"exit_code"`
	TimedOut  bool   `json:"timed_out"`
	Cancelled bool   `json:"cancelled"`
	Cwd       string `json:"cwd"`
}

type activeTerminalRun struct {
	cancel    context.CancelFunc
	cancelled atomic.Bool
}

func (r *activeTerminalRun) kill() {
	r.cancelled.Store(true)
	if r.cancel != nil {
		r.cancel()
	}
}

// Overridable hooks for deterministic unit tests.
var (
	terminalExecTimeout = defaultTerminalExecTimeout

	openFileInSystemFn = launchOpenFileInSystem

	saveTextDialogFn = func(ctx context.Context, opts wailsruntime.SaveDialogOptions) (string, error) {
		return wailsruntime.SaveFileDialog(ctx, opts)
	}

	openFileDialogFn = func(ctx context.Context, opts wailsruntime.OpenDialogOptions) (string, error) {
		return wailsruntime.OpenFileDialog(ctx, opts)
	}

	openDirectoryDialogFn = func(ctx context.Context, opts wailsruntime.OpenDialogOptions) (string, error) {
		return wailsruntime.OpenDirectoryDialog(ctx, opts)
	}
)

// ==================== System File Open & Native Dialogs ====================

// OpenFileInSystem validates that path is a safe, existing local filesystem
// path (rejecting empty inputs, control characters, URLs, and missing paths)
// and opens it with the host OS default handler.
func (a *App) OpenFileInSystem(path string) error {
	cleanPath, err := validateLocalSystemPath(path)
	if err != nil {
		return err
	}
	return openFileInSystemFn(cleanPath)
}

func validateLocalSystemPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("path is required")
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("path contains invalid control characters")
		}
	}
	low := strings.ToLower(trimmed)
	if strings.Contains(trimmed, "://") ||
		strings.HasPrefix(low, "javascript:") ||
		strings.HasPrefix(low, "mailto:") ||
		strings.HasPrefix(low, "data:") {
		return "", fmt.Errorf("refusing to open non-local URI %q", trimmed)
	}

	expanded := expandLeadingTilde(trimmed)
	cleanPath := filepath.Clean(expanded)
	absPath, err := filepath.Abs(cleanPath)
	if err != nil {
		return "", fmt.Errorf("resolve absolute path: %w", err)
	}
	if _, err := os.Stat(absPath); err != nil {
		return "", fmt.Errorf("path does not exist: %w", err)
	}
	if realPath, err := filepath.EvalSymlinks(absPath); err == nil {
		if realAbs, err := filepath.Abs(realPath); err == nil {
			return realAbs, nil
		}
		return realPath, nil
	}
	return absPath, nil
}

func expandLeadingTilde(p string) string {
	if p == "~" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return home
		}
		return p
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func launchOpenFileInSystem(target string) error {
	var cmd *exec.Cmd
	switch goruntime.GOOS {
	case "darwin":
		cmd = exec.Command("open", "--", target)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", target)
	default:
		cmd = exec.Command("xdg-open", target)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		_ = cmd.Wait()
	}()
	return nil
}

// buildNativeSaveFileFilters returns darwin-safe SaveFileDialog filters.
// On macOS, Wails v2 translates "*.*" to a bogus literal ".*" UTType that
// crashes NSOpenPanel/NSSavePanel on macOS 26 Tahoe; returning nil on darwin
// keeps the native save dialog unrestricted and crash-free.
func buildNativeSaveFileFilters(goos, filename string) []wailsruntime.FileFilter {
	if goos == "darwin" {
		return nil
	}
	ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(strings.TrimSpace(filename))), ".")
	if ext == "" || ext == "*" {
		return nil
	}
	return []wailsruntime.FileFilter{
		{
			DisplayName: fmt.Sprintf("%s Files (*.%s)", strings.ToUpper(ext), ext),
			Pattern:     "*." + ext,
		},
		{
			DisplayName: "All Files (*.*)",
			Pattern:     "*.*",
		},
	}
}

// SaveTextWithDialog prompts the user with a native OS save dialog and writes
// content atomically to the selected path. Returns ("", nil) if cancelled.
func (a *App) SaveTextWithDialog(defaultFilename string, content string) (string, error) {
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx == nil {
		return "", errors.New("desktop save dialog unavailable")
	}

	cleanName := strings.TrimSpace(defaultFilename)
	if cleanName != "" {
		cleanName = filepath.Base(cleanName)
	}
	if cleanName == "" || cleanName == "." || cleanName == string(os.PathSeparator) {
		cleanName = "export.txt"
	}

	opts := wailsruntime.SaveDialogOptions{
		Title:           "Save File",
		DefaultFilename: cleanName,
		Filters:         buildNativeSaveFileFilters(goruntime.GOOS, cleanName),
	}
	selected, err := saveTextDialogFn(ctx, opts)
	if err != nil {
		return "", err
	}
	selected = strings.TrimSpace(selected)
	if selected == "" {
		return "", nil
	}
	if err := fsutil.WriteFileAtomic(selected, []byte(content), 0o644); err != nil {
		return "", fmt.Errorf("write file %s: %w", selected, err)
	}
	return selected, nil
}

// normalizeFileDialogExtensions accepts either a slice of extension strings
// (e.g. ["pem", "crt"] or ["*.apk"]) or a delimited string (e.g. "*.har;*.json"),
// returning deduplicated lowercase bare extensions without leading dots/wildcards.
func normalizeFileDialogExtensions(raw any) []string {
	var rawTokens []string
	switch v := raw.(type) {
	case nil:
		return nil
	case string:
		rawTokens = append(rawTokens, v)
	case []string:
		rawTokens = append(rawTokens, v...)
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				rawTokens = append(rawTokens, s)
			}
		}
	default:
		rawTokens = append(rawTokens, fmt.Sprintf("%v", v))
	}

	seen := make(map[string]struct{})
	var out []string
	for _, tok := range rawTokens {
		parts := strings.FieldsFunc(tok, func(r rune) bool {
			return r == ';' || r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
		})
		for _, part := range parts {
			p := strings.ToLower(strings.TrimSpace(part))
			p = strings.TrimPrefix(p, "*")
			p = strings.TrimPrefix(p, ".")
			if p == "" || p == "*" || strings.ContainsAny(p, "*/\\:?\"<>|") {
				continue
			}
			if _, dup := seen[p]; dup {
				continue
			}
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	return out
}

// buildNativeOpenFileFilters returns darwin-safe OpenFileDialog filters.
// On darwin, wildcard "*.*" is never emitted to prevent UTType crashes.
func buildNativeOpenFileFilters(goos string, exts []string) []wailsruntime.FileFilter {
	if len(exts) == 0 {
		return nil
	}
	patterns := make([]string, len(exts))
	for i, e := range exts {
		patterns[i] = "*." + e
	}
	filters := []wailsruntime.FileFilter{
		{
			DisplayName: fmt.Sprintf("Supported Files (%s)", strings.Join(patterns, ", ")),
			Pattern:     strings.Join(patterns, ";"),
		},
	}
	if goos != "darwin" {
		filters = append(filters, wailsruntime.FileFilter{
			DisplayName: "All Files (*.*)",
			Pattern:     "*.*",
		})
	}
	return filters
}

// OpenFileDialog opens a darwin-safe native OS file chooser. The exts parameter
// accepts either a string ("*.apk;*.so;*.dex") or a string array (["pem","crt"]).
func (a *App) OpenFileDialog(title string, exts any) (string, error) {
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx == nil {
		return "", errors.New("desktop file picker unavailable")
	}

	cleanTitle := strings.TrimSpace(title)
	if cleanTitle == "" {
		cleanTitle = "Select File"
	}
	normExts := normalizeFileDialogExtensions(exts)
	selected, err := openFileDialogFn(ctx, wailsruntime.OpenDialogOptions{
		Title:   cleanTitle,
		Filters: buildNativeOpenFileFilters(goruntime.GOOS, normExts),
	})
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(selected), nil
}

// OpenDirectoryDialog opens a native OS directory chooser.
func (a *App) OpenDirectoryDialog(title string) (string, error) {
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx == nil {
		return "", errors.New("desktop directory picker unavailable")
	}

	cleanTitle := strings.TrimSpace(title)
	if cleanTitle == "" {
		cleanTitle = "Select Directory"
	}
	selected, err := openDirectoryDialogFn(ctx, wailsruntime.OpenDialogOptions{
		Title: cleanTitle,
	})
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(selected), nil
}

// ==================== Cancellable Multi-Tab Terminal ====================

func randomSentinelHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func resolveTerminalInitialCwd(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed != "" {
		expanded := expandLeadingTilde(trimmed)
		clean := filepath.Clean(expanded)
		if fi, err := os.Stat(clean); err == nil && fi.IsDir() {
			if abs, absErr := filepath.Abs(clean); absErr == nil {
				return abs
			}
			return clean
		}
	}
	if wd, err := os.Getwd(); err == nil && wd != "" {
		return wd
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return home
	}
	return ""
}

func selectPOSIXTerminalShell() string {
	shell := strings.TrimSpace(os.Getenv("SHELL"))
	if shell != "" {
		base := strings.ToLower(filepath.Base(shell))
		switch base {
		case "sh", "bash", "zsh", "dash", "ksh", "ash":
			if fi, err := os.Stat(shell); err == nil && !fi.IsDir() {
				return shell
			}
		}
	}
	if p, err := exec.LookPath("sh"); err == nil {
		return p
	}
	return "/bin/sh"
}

func buildTerminalShellCommand(ctx context.Context, userCmd, startMarker, endMarker string) *exec.Cmd {
	if goruntime.GOOS == "windows" {
		if ps, err := exec.LookPath("powershell"); err == nil && ps != "" {
			script := fmt.Sprintf(
				"%s\n$__cap_rc = if ($LASTEXITCODE -ne $null) { $LASTEXITCODE } elseif ($?) { 0 } else { 1 }\nWrite-Output ('%s' + (Get-Location).Path + '%s')\nexit $__cap_rc\n",
				userCmd, startMarker, endMarker,
			)
			return exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-Command", script)
		}
		script := fmt.Sprintf(
			"%s & set \"__cap_rc=%%ERRORLEVEL%%\" & echo %s%%CD%%%s & exit /b %%__cap_rc%%",
			userCmd, startMarker, endMarker,
		)
		return exec.CommandContext(ctx, "cmd", "/c", script)
	}

	shell := selectPOSIXTerminalShell()
	script := fmt.Sprintf(
		"%s\n__cap_rc=$?\nprintf '\\n%s%%s%s\\n' \"$(pwd -P)\"\nexit $__cap_rc\n",
		userCmd, startMarker, endMarker,
	)
	return exec.CommandContext(ctx, shell, "-c", script)
}

func extractTerminalCwdSentinel(stdout, startMarker, endMarker, fallbackCwd string) (cleanStdout string, nextCwd string) {
	nextCwd = fallbackCwd
	startIdx := strings.LastIndex(stdout, startMarker)
	if startIdx < 0 {
		return stdout, nextCwd
	}
	afterStart := startIdx + len(startMarker)
	endRel := strings.Index(stdout[afterStart:], endMarker)
	if endRel < 0 {
		return stdout, nextCwd
	}
	extracted := strings.TrimSpace(stdout[afterStart : afterStart+endRel])
	if extracted != "" {
		nextCwd = extracted
	}

	before := stdout[:startIdx]
	after := stdout[afterStart+endRel+len(endMarker):]
	// Trim the single sentinel separator newline(s) we injected around the marker.
	before = strings.TrimSuffix(before, "\r\n")
	before = strings.TrimSuffix(before, "\n")
	after = strings.TrimPrefix(after, "\r\n")
	after = strings.TrimPrefix(after, "\n")
	if after != "" && before != "" {
		cleanStdout = before + "\n" + after
	} else {
		cleanStdout = before + after
	}
	return cleanStdout, nextCwd
}

func combineTerminalOutput(stdout, stderr string) string {
	switch {
	case stdout != "" && stderr != "":
		if strings.HasSuffix(stdout, "\n") {
			return stdout + stderr
		}
		return stdout + "\n" + stderr
	case stdout != "":
		return stdout
	default:
		return stderr
	}
}

// ExecTerminalCommand runs cmd for tabID inside cwd with persistent working
// directory tracking across `cd`, per-tab process-group cancellation via
// KillTerminalCommand, a 120s safety timeout, and accurate non-zero exit codes.
func (a *App) ExecTerminalCommand(tabID string, cmd string, cwd string) (TerminalExecResult, error) {
	effectiveCwd := resolveTerminalInitialCwd(cwd)
	trimmedCmd := strings.TrimSpace(cmd)
	if trimmedCmd == "" {
		return TerminalExecResult{
			ExitCode: 0,
			Cwd:      effectiveCwd,
		}, nil
	}

	cleanTabID := strings.TrimSpace(tabID)
	if cleanTabID == "" {
		cleanTabID = "default-" + randomSentinelHex(4)
	}

	timeout := terminalExecTimeout
	if timeout <= 0 {
		timeout = defaultTerminalExecTimeout
	}

	runCtx, cancel := context.WithTimeout(a.appBaseContext(), timeout)
	run := &activeTerminalRun{cancel: cancel}

	a.termMu.Lock()
	if a.termRuns == nil {
		a.termRuns = make(map[string]*activeTerminalRun)
	}
	prev := a.termRuns[cleanTabID]
	a.termRuns[cleanTabID] = run
	a.termMu.Unlock()

	if prev != nil {
		prev.kill()
	}

	defer func() {
		cancel()
		a.termMu.Lock()
		if a.termRuns[cleanTabID] == run {
			delete(a.termRuns, cleanTabID)
		}
		a.termMu.Unlock()
	}()

	tok := randomSentinelHex(8)
	startMarker := "__CAP_CWD_" + tok + "__"
	endMarker := "__CAP_CWD_END_" + tok + "__"

	execCmd := buildTerminalShellCommand(runCtx, trimmedCmd, startMarker, endMarker)
	execCmd.Env = os.Environ()
	if effectiveCwd != "" {
		execCmd.Dir = effectiveCwd
	}
	configureTerminalCmdProc(execCmd)

	var stdoutBuf, stderrBuf bytes.Buffer
	stdoutWriter := &cappedWriter{buf: &stdoutBuf, max: maxTerminalOutputBytes}
	stderrWriter := &cappedWriter{buf: &stderrBuf, max: maxTerminalOutputBytes}
	execCmd.Stdout = stdoutWriter
	execCmd.Stderr = stderrWriter

	runErr := execCmd.Run()

	cleanStdout, nextCwd := extractTerminalCwdSentinel(stdoutWriter.String(), startMarker, endMarker, effectiveCwd)
	cleanStderr := stderrWriter.String()

	cancelled := run.cancelled.Load()
	timedOut := !cancelled && errors.Is(runCtx.Err(), context.DeadlineExceeded)
	exitCode := 0

	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else if cancelled {
			exitCode = 130
		} else if timedOut {
			exitCode = 124
		} else {
			exitCode = 1
			if cleanStderr == "" {
				cleanStderr = runErr.Error()
			}
		}
	}
	if cancelled && exitCode == 0 {
		exitCode = 130
	}
	if timedOut && exitCode == 0 {
		exitCode = 124
	}

	return TerminalExecResult{
		Stdout:    cleanStdout,
		Stderr:    cleanStderr,
		Output:    combineTerminalOutput(cleanStdout, cleanStderr),
		ExitCode:  exitCode,
		TimedOut:  timedOut,
		Cancelled: cancelled,
		Cwd:       nextCwd,
	}, nil
}

// KillTerminalCommand terminates any running command (and its process group)
// associated with tabID, returning true if an active command was cancelled.
func (a *App) KillTerminalCommand(tabID string) bool {
	cleanTabID := strings.TrimSpace(tabID)
	if cleanTabID == "" {
		return false
	}
	a.termMu.Lock()
	run := a.termRuns[cleanTabID]
	a.termMu.Unlock()
	if run == nil {
		return false
	}
	run.kill()
	return true
}

func (a *App) killAllTerminalCommands() {
	a.termMu.Lock()
	runs := make([]*activeTerminalRun, 0, len(a.termRuns))
	for _, r := range a.termRuns {
		runs = append(runs, r)
	}
	a.termRuns = make(map[string]*activeTerminalRun)
	a.termMu.Unlock()
	for _, r := range runs {
		if r != nil {
			r.kill()
		}
	}
}

// ==================== Toolchain Binary Probe ====================

// ProbeToolchainBinary resolves a configured binary path (or searches PATH for
// name) and safely probes its version with a 3-second timeout.
func (a *App) ProbeToolchainBinary(name string, path string) map[string]any {
	cleanName := strings.TrimSpace(name)
	cleanPath := strings.TrimSpace(path)

	result := map[string]any{
		"ok":            false,
		"found":         false,
		"version":       "",
		"resolved_path": "",
		"error":         "",
	}

	if cleanName == "" && cleanPath == "" {
		result["error"] = "binary name or path is required"
		return result
	}

	var resolved string
	if cleanPath != "" {
		expanded := expandLeadingTilde(cleanPath)
		if filepath.IsAbs(expanded) || strings.ContainsRune(expanded, os.PathSeparator) || strings.Contains(expanded, "/") {
			fi, err := os.Stat(expanded)
			if err != nil {
				result["error"] = fmt.Sprintf("configured path not found: %v", err)
				return result
			}
			absPath, _ := filepath.Abs(expanded)
			if absPath == "" {
				absPath = expanded
			}
			if fi.IsDir() {
				result["ok"] = true
				result["found"] = true
				result["version"] = "directory"
				result["resolved_path"] = absPath
				return result
			}
			if goruntime.GOOS != "windows" && fi.Mode().Perm()&0o111 == 0 {
				result["found"] = true
				result["resolved_path"] = absPath
				result["error"] = "configured path is not executable"
				return result
			}
			resolved = absPath
		} else {
			lp, err := exec.LookPath(expanded)
			if err != nil {
				result["error"] = fmt.Sprintf("binary %q not found in PATH", expanded)
				return result
			}
			resolved = lp
		}
	} else {
		lp, err := exec.LookPath(cleanName)
		if err != nil {
			result["error"] = fmt.Sprintf("binary %q not found in PATH", cleanName)
			return result
		}
		resolved = lp
	}

	result["found"] = true
	result["resolved_path"] = resolved

	flagCandidates := toolchainVersionFlags(cleanName, filepath.Base(resolved))
	var lastErr string
	for _, args := range flagCandidates {
		ctx, cancel := context.WithTimeout(context.Background(), toolchainProbeTimeout)
		cmd := exec.CommandContext(ctx, resolved, args...)
		out, err := cmd.CombinedOutput()
		cancel()

		line := firstMeaningfulProbeLine(string(out))
		if err == nil {
			if line == "" {
				line = "available"
			}
			result["ok"] = true
			result["version"] = line
			result["error"] = ""
			return result
		}
		// Some binaries (e.g. BSD whois, certain java/dig builds) exit non-zero
		// on version flags while still printing a version or usage banner.
		if line != "" && looksLikeVersionBanner(line) {
			result["ok"] = true
			result["version"] = line
			result["error"] = ""
			return result
		}
		lastErr = err.Error()
		if line != "" {
			lastErr = line
		}
	}

	// Special case: BSD whois (macOS /usr/bin/whois) has no --version flag at all.
	if strings.EqualFold(cleanName, "whois") || strings.EqualFold(filepath.Base(resolved), "whois") {
		result["ok"] = true
		result["version"] = "installed"
		result["error"] = ""
		return result
	}

	result["error"] = lastErr
	return result
}

func toolchainVersionFlags(name, base string) [][]string {
	key := strings.ToLower(strings.TrimSuffix(firstNonEmpty(name, base), ".exe"))
	switch key {
	case "java", "javac":
		return [][]string{{"-version"}, {"--version"}}
	case "adb":
		return [][]string{{"version"}, {"--version"}}
	case "r2", "radare2", "dig":
		return [][]string{{"-v"}, {"--version"}}
	case "subfinder":
		return [][]string{{"-version"}, {"--version"}}
	case "apktool":
		return [][]string{{"--version"}, {"-version"}}
	default:
		return [][]string{{"--version"}, {"-version"}, {"version"}}
	}
}

func firstMeaningfulProbeLine(raw string) string {
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if len(t) > 160 {
			t = t[:160] + "..."
		}
		return t
	}
	return ""
}

func looksLikeVersionBanner(line string) bool {
	low := strings.ToLower(line)
	return strings.Contains(low, "version") ||
		strings.Contains(low, "openjdk") ||
		strings.Contains(low, "python") ||
		strings.Contains(low, "radare2") ||
		strings.Contains(low, "frida") ||
		strings.Contains(low, "nmap") ||
		strings.Contains(low, "dig ")
}
