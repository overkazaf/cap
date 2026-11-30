package ai

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	defaultDiagCmdTimeout = 20 * time.Second
	maxDiagCmdTimeout     = 60 * time.Second
	maxDiagCmdOutBytes    = 64 * 1024
)

// CommandExecResult captures the validation decision and bounded, redacted
// output of running one allowlisted diagnostic command.
type CommandExecResult struct {
	Command       string `json:"command"`
	Allowed       bool   `json:"allowed"`
	BlockedReason string `json:"blocked_reason,omitempty"`
	ExitCode      int    `json:"exit_code"`
	Stdout        string `json:"stdout"`
	Stderr        string `json:"stderr"`
	ElapsedMs     int64  `json:"elapsed_ms"`
}

// ValidateDiagnosticCommand parses raw without invoking a shell and validates
// the command and arguments against CAP's strict diagnostic allowlist.
func ValidateDiagnosticCommand(raw string) (argv []string, allowed bool, reason string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, false, "command is empty"
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return nil, false, "command contains forbidden newline or NUL byte"
	}
	if name, destructive := matchDestructivePattern(trimmed); destructive {
		return nil, false, fmt.Sprintf("blocked destructive pattern: %s", name)
	}

	parsed, err := splitShellWordsSafe(trimmed)
	if err != nil {
		return nil, false, err.Error()
	}
	if len(parsed) == 0 {
		return nil, false, "command is empty"
	}

	bin := parsed[0]
	args := parsed[1:]

	switch bin {
	case "adb":
		return validateAdbCommand(parsed)
	case "frida-ls-devices":
		if ok, why := validateFridaLsDevicesArgs(args); !ok {
			return nil, false, why
		}
		return parsed, true, ""
	case "frida-ps":
		if ok, why := validateFridaPsArgs(args); !ok {
			return nil, false, why
		}
		return parsed, true, ""
	case "frida":
		if len(args) == 1 && args[0] == "--version" {
			return parsed, true, ""
		}
		return nil, false, "direct frida CLI only allows --version; use CAP's Frida tool for hooks"
	case "cap", "./dist/cap":
		if ok, why := validateCapCommandArgs(args); !ok {
			return nil, false, why
		}
		return parsed, true, ""
	case "python3":
		if len(args) == 1 && args[0] == "--version" {
			return parsed, true, ""
		}
		return nil, false, "python3 diagnostic check only allows --version"
	case "java":
		if len(args) == 1 && args[0] == "-version" {
			return parsed, true, ""
		}
		return nil, false, "java diagnostic check only allows -version"
	case "javac":
		if len(args) == 1 && args[0] == "-version" {
			return parsed, true, ""
		}
		return nil, false, "javac diagnostic check only allows -version"
	case "r2":
		if len(args) == 1 && args[0] == "-v" {
			return parsed, true, ""
		}
		return nil, false, "r2 diagnostic check only allows -v"
	case "jadx":
		if len(args) == 1 && args[0] == "--version" {
			return parsed, true, ""
		}
		return nil, false, "jadx diagnostic check only allows --version"
	default:
		return nil, false, fmt.Sprintf("command %q is not in the diagnostic allowlist", bin)
	}
}

// RunDiagnosticCommand validates and executes an allowlisted diagnostic command
// directly via exec.CommandContext (never sh -c), enforcing timeout, 64 KiB
// output bounds, and secret redaction on stdout and stderr.
func RunDiagnosticCommand(ctx context.Context, raw string, timeout time.Duration, redactSecrets []string) CommandExecResult {
	trimmed := strings.TrimSpace(raw)
	argv, allowed, reason := ValidateDiagnosticCommand(trimmed)
	if !allowed {
		return CommandExecResult{
			Command:       trimmed,
			Allowed:       false,
			BlockedReason: reason,
			ExitCode:      -1,
		}
	}

	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = defaultDiagCmdTimeout
	} else if timeout > maxDiagCmdTimeout {
		timeout = maxDiagCmdTimeout
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	stdoutBuf := &limitedBuffer{max: maxDiagCmdOutBytes}
	stderrBuf := &limitedBuffer{max: maxDiagCmdOutBytes}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	err := cmd.Run()
	elapsedMs := time.Since(start).Milliseconds()

	exitCode := 0
	stderrStr := sanitizeUTF8Output(stderrBuf.String())
	stdoutStr := sanitizeUTF8Output(stdoutBuf.String())
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
			if strings.TrimSpace(stderrStr) == "" {
				stderrStr = err.Error()
			}
		}
	}

	stdoutStr = RedactLiteralSecrets(stdoutStr, redactSecrets...)
	stderrStr = RedactLiteralSecrets(stderrStr, redactSecrets...)

	return CommandExecResult{
		Command:   trimmed,
		Allowed:   true,
		ExitCode:  exitCode,
		Stdout:    stdoutStr,
		Stderr:    stderrStr,
		ElapsedMs: elapsedMs,
	}
}

func sanitizeUTF8Output(s string) string {
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// splitShellWordsSafe tokenizes raw into argv supporting single and double
// quotes while rejecting shell control operators, redirections, command
// substitutions, newlines, and unterminated quotes.
func splitShellWordsSafe(raw string) ([]string, error) {
	var (
		args     []string
		cur      strings.Builder
		hasToken bool
		inSingle bool
		inDouble bool
		escaped  bool
	)

	n := len(raw)
	for i := 0; i < n; i++ {
		ch := raw[i]

		if ch == '\n' || ch == '\r' || ch == '\x00' {
			return nil, errors.New("shell metacharacter rejected: newline or NUL")
		}

		if inSingle {
			if ch == '\'' {
				inSingle = false
				continue
			}
			// Reject backticks or $( command substitution even inside quotes.
			if ch == '`' {
				return nil, errors.New("shell metacharacter rejected: backtick")
			}
			if ch == '$' && i+1 < n && raw[i+1] == '(' {
				return nil, errors.New("shell metacharacter rejected: command substitution $()")
			}
			cur.WriteByte(ch)
			hasToken = true
			continue
		}

		if inDouble {
			if escaped {
				cur.WriteByte(ch)
				hasToken = true
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inDouble = false
				continue
			}
			if ch == '`' {
				return nil, errors.New("shell metacharacter rejected: backtick")
			}
			if ch == '$' && i+1 < n && raw[i+1] == '(' {
				return nil, errors.New("shell metacharacter rejected: command substitution $()")
			}
			cur.WriteByte(ch)
			hasToken = true
			continue
		}

		// Outside quotes.
		if escaped {
			cur.WriteByte(ch)
			hasToken = true
			escaped = false
			continue
		}

		switch ch {
		case ' ', '\t':
			if hasToken {
				args = append(args, cur.String())
				cur.Reset()
				hasToken = false
			}
		case '\'':
			inSingle = true
			hasToken = true
		case '"':
			inDouble = true
			hasToken = true
		case '\\':
			escaped = true
			hasToken = true
		case ';':
			return nil, errors.New("shell metacharacter rejected: ';'")
		case '|':
			if i+1 < n && raw[i+1] == '|' {
				return nil, errors.New("shell metacharacter rejected: '||'")
			}
			return nil, errors.New("shell metacharacter rejected: '|'")
		case '&':
			if i+1 < n && raw[i+1] == '&' {
				return nil, errors.New("shell metacharacter rejected: '&&'")
			}
			return nil, errors.New("shell metacharacter rejected: '&'")
		case '`':
			return nil, errors.New("shell metacharacter rejected: backtick")
		case '>', '<':
			return nil, fmt.Errorf("shell metacharacter rejected: %q", string(ch))
		case '$':
			if i+1 < n && raw[i+1] == '(' {
				return nil, errors.New("shell metacharacter rejected: command substitution $()")
			}
			cur.WriteByte(ch)
			hasToken = true
		default:
			cur.WriteByte(ch)
			hasToken = true
		}
	}

	if inSingle || inDouble {
		return nil, errors.New("unterminated quote in command")
	}
	if escaped {
		return nil, errors.New("dangling backslash escape in command")
	}
	if hasToken {
		args = append(args, cur.String())
	}
	return args, nil
}

func validateAdbCommand(argv []string) ([]string, bool, string) {
	if len(argv) < 2 {
		return nil, false, "adb requires a subcommand"
	}

	idx := 1
	// Allow optional device selector flags before subcommand: -s <serial>, -d, -e.
	for idx < len(argv) {
		switch argv[idx] {
		case "-d", "-e":
			idx++
		case "-s":
			if idx+1 >= len(argv) {
				return nil, false, "adb -s requires a device serial"
			}
			serial := argv[idx+1]
			if !isSafeAdbToken(serial) || strings.HasPrefix(serial, "-") {
				return nil, false, fmt.Sprintf("invalid adb device serial %q", serial)
			}
			idx += 2
		default:
			goto subcmd
		}
	}

subcmd:
	if idx >= len(argv) {
		return nil, false, "adb requires a subcommand"
	}
	sub := argv[idx]
	rest := argv[idx+1:]

	switch sub {
	case "devices":
		if len(rest) == 0 || (len(rest) == 1 && rest[0] == "-l") {
			return argv, true, ""
		}
		return nil, false, "adb devices only allows optional -l flag"

	case "version":
		if len(rest) == 0 {
			return argv, true, ""
		}
		return nil, false, "adb version does not accept extra arguments"

	case "forward", "reverse":
		if ok, why := validateAdbForwardArgs(sub, rest); !ok {
			return nil, false, why
		}
		return argv, true, ""

	case "install":
		if ok, why := validateAdbInstallArgs(rest); !ok {
			return nil, false, why
		}
		return argv, true, ""

	case "shell":
		inner, ok, why := validateAdbShellArgs(rest)
		if !ok {
			return nil, false, why
		}
		out := make([]string, 0, idx+1+len(inner))
		out = append(out, argv[:idx+1]...)
		out = append(out, inner...)
		return out, true, ""

	default:
		return nil, false, fmt.Sprintf("adb subcommand %q is not allowlisted", sub)
	}
}

func isSafeAdbToken(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == ':' || c == '/' {
			continue
		}
		return false
	}
	return true
}

func validateAdbForwardArgs(sub string, args []string) (bool, string) {
	if len(args) == 0 {
		return false, fmt.Sprintf("adb %s requires arguments", sub)
	}
	if len(args) == 1 && (args[0] == "--list" || args[0] == "--remove-all") {
		return true, ""
	}
	if len(args) == 2 && args[0] == "--remove" && isSafeAdbForwardSpec(args[1]) {
		return true, ""
	}
	pos := 0
	if args[0] == "--no-rebind" {
		pos = 1
	}
	if len(args)-pos == 2 && isSafeAdbForwardSpec(args[pos]) && isSafeAdbForwardSpec(args[pos+1]) {
		return true, ""
	}
	return false, fmt.Sprintf("adb %s arguments are not allowlisted", sub)
}

func isSafeAdbForwardSpec(spec string) bool {
	if !isSafeAdbToken(spec) {
		return false
	}
	for _, prefix := range []string{"tcp:", "localabstract:", "localreserved:", "localfilesystem:", "jdwp:", "vsock:"} {
		if strings.HasPrefix(spec, prefix) && len(spec) > len(prefix) {
			return true
		}
	}
	return false
}

func validateAdbInstallArgs(args []string) (bool, string) {
	if len(args) == 0 {
		return false, "adb install requires an .apk path"
	}
	var apkPath string
	for _, a := range args {
		if a == "" {
			return false, "adb install contains an empty argument"
		}
		if strings.HasPrefix(a, "-") {
			if apkPath != "" {
				return false, "adb install flags must precede the .apk path"
			}
			switch a {
			case "-r", "-t", "-d", "-g":
				continue
			default:
				return false, fmt.Sprintf("adb install flag %q is not allowlisted", a)
			}
		}
		if apkPath != "" {
			return false, "adb install accepts only a single .apk path"
		}
		apkPath = a
	}
	if apkPath == "" {
		return false, "adb install requires an .apk path"
	}
	if hasPathTraversal(apkPath) {
		return false, "adb install path must not contain '..' traversal"
	}
	if !strings.HasSuffix(strings.ToLower(apkPath), ".apk") {
		return false, "adb install path must end with .apk"
	}
	return true, ""
}

func hasPathTraversal(p string) bool {
	normalized := strings.ReplaceAll(p, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return true
		}
	}
	clean := filepath.Clean(p)
	return clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator))
}

func containsShellMeta(s string) bool {
	if strings.ContainsAny(s, ";|&`><\n\r\x00()\\") {
		return true
	}
	if strings.Contains(s, "$(") || strings.Contains(s, "${") {
		return true
	}
	return false
}

func validateAdbShellArgs(args []string) ([]string, bool, string) {
	if len(args) == 0 {
		return nil, false, "adb shell requires a safe inner subcommand"
	}
	for _, a := range args {
		if containsShellMeta(a) {
			return nil, false, "adb shell command contains forbidden shell metacharacters"
		}
	}

	var inner []string
	if len(args) == 1 {
		parsed, err := splitShellWordsSafe(args[0])
		if err != nil {
			return nil, false, "invalid adb shell command: " + err.Error()
		}
		inner = parsed
	} else {
		inner = args
	}
	if len(inner) == 0 {
		return nil, false, "adb shell requires a safe inner subcommand"
	}
	for _, tok := range inner {
		if containsShellMeta(tok) {
			return nil, false, "adb shell inner command contains forbidden shell metacharacters"
		}
	}

	switch inner[0] {
	case "pidof":
		if len(inner) < 2 {
			return nil, false, "adb shell pidof requires a process/package name"
		}
		return inner, true, ""
	case "ps", "getprop", "monkey", "ls", "id", "uname", "which":
		return inner, true, ""
	case "pm":
		if len(inner) >= 2 && (inner[1] == "list" || inner[1] == "path") {
			return inner, true, ""
		}
		return nil, false, "adb shell pm only allows 'pm list' and 'pm path'"
	case "am":
		if len(inner) >= 2 && inner[1] == "start" {
			return inner, true, ""
		}
		return nil, false, "adb shell am only allows 'am start'"
	case "dumpsys":
		if len(inner) >= 2 && inner[1] == "window" {
			return inner, true, ""
		}
		return nil, false, "adb shell dumpsys only allows 'dumpsys window'"
	default:
		return nil, false, fmt.Sprintf("adb shell subcommand %q is not allowlisted", inner[0])
	}
}

func validateFridaLsDevicesArgs(args []string) (bool, string) {
	for _, a := range args {
		switch a {
		case "--version", "-h", "--help":
			continue
		default:
			return false, fmt.Sprintf("frida-ls-devices argument %q is not allowlisted", a)
		}
	}
	return true, ""
}

func validateFridaPsArgs(args []string) (bool, string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "-U", "-R", "-a", "-i", "-e", "-j",
			"--usb", "--remote", "--applications", "--installed", "--json", "--version", "-h", "--help":
			continue
		case "-D", "-H", "--device", "--host":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" || strings.HasPrefix(args[i+1], "-") {
				return false, fmt.Sprintf("frida-ps %s requires a value", a)
			}
			i++
			continue
		default:
			// Allow combined short flags composed solely of U, R, a, i, e, j (e.g. -Ua, -Uai).
			if len(a) > 2 && a[0] == '-' && a[1] != '-' && isFridaPsShortFlagBundle(a[1:]) {
				continue
			}
			return false, fmt.Sprintf("frida-ps argument %q is not allowlisted", a)
		}
	}
	return true, ""
}

func isFridaPsShortFlagBundle(flags string) bool {
	for i := 0; i < len(flags); i++ {
		switch flags[i] {
		case 'U', 'R', 'a', 'i', 'e', 'j':
		default:
			return false
		}
	}
	return true
}

func validateCapCommandArgs(args []string) (bool, string) {
	if len(args) == 0 {
		return false, "cap requires a subcommand"
	}
	sub := args[0]
	switch sub {
	case "recon", "pipeline", "notes", "deobf", "tls", "re", "repro":
		return true, ""
	case "frida":
		if len(args) >= 2 && (args[1] == "status" || args[1] == "ps" || args[1] == "scripts") {
			return true, ""
		}
		return false, "cap frida only allows status, ps, or scripts"
	case "android":
		if len(args) >= 2 && (args[1] == "status" || args[1] == "connect") {
			return true, ""
		}
		return false, "cap android only allows status or connect"
	case "ai":
		if len(args) >= 2 && args[1] == "status" {
			return true, ""
		}
		return false, "cap ai only allows status"
	default:
		return false, fmt.Sprintf("cap subcommand %q is not allowlisted", sub)
	}
}
