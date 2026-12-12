package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	minSignerTimeoutSec = 1
	maxSignerTimeoutSec = 60
	maxSignerOutputSize = 256 * 1024
)

// limitedBuffer caps captured stdout/stderr bytes from external signer processes.
type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	origLen := len(p)
	if l.limit <= 0 {
		return origLen, nil
	}
	rem := l.limit - l.buf.Len()
	if rem <= 0 {
		l.truncated = true
		return origLen, nil
	}
	if len(p) > rem {
		l.buf.Write(p[:rem])
		l.truncated = true
		return origLen, nil
	}
	l.buf.Write(p)
	return origLen, nil
}

func (l *limitedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func clampSignerTimeout(sec int) time.Duration {
	if sec <= 0 {
		return time.Duration(DefaultSignerTimeoutSec) * time.Second
	}
	if sec < minSignerTimeoutSec {
		sec = minSignerTimeoutSec
	}
	if sec > maxSignerTimeoutSec {
		sec = maxSignerTimeoutSec
	}
	return time.Duration(sec) * time.Second
}

// ValidateSigner validates required configuration fields for a SignerProvider.
func ValidateSigner(p *SignerProvider) error {
	if p == nil {
		return errors.New("signer provider is nil")
	}
	if strings.TrimSpace(p.Name) == "" {
		return errors.New("signer name is required")
	}
	switch strings.ToLower(strings.TrimSpace(p.Kind)) {
	case SignerKindBuiltinHMAC:
		algo := strings.ToLower(strings.TrimSpace(p.HMACAlgorithm))
		switch algo {
		case "", "md5", "sha1", "sha256", "sha512", "hmac-md5", "hmac-sha1", "hmac-sha256", "hmac-sha512":
			return nil
		default:
			return fmt.Errorf("unsupported hmac_algorithm %q", p.HMACAlgorithm)
		}
	case SignerKindScript:
		if strings.TrimSpace(p.ScriptCode) == "" {
			return errors.New("script_code is required for script signer")
		}
		if _, _, err := signerRuntimeSpec(p.Runtime); err != nil {
			return err
		}
		return nil
	case SignerKindHTTP, SignerKindUnidbgHTTP:
		raw := strings.TrimSpace(p.EndpointURL)
		poolID := strings.TrimSpace(p.WorkerPoolID)
		if raw == "" && poolID == "" {
			return fmt.Errorf("endpoint_url or worker_pool_id is required for %s signer", p.Kind)
		}
		if raw != "" {
			u, err := url.Parse(raw)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return fmt.Errorf("invalid endpoint_url %q", raw)
			}
		}
		return nil
	case SignerKindFridaRPC:
		if strings.TrimSpace(p.FridaPackage) == "" {
			return errors.New("frida_package is required for frida_rpc signer")
		}
		if strings.TrimSpace(p.FridaExport) == "" {
			return errors.New("frida_export is required for frida_rpc signer")
		}
		return nil
	default:
		return fmt.Errorf("unsupported signer kind %q", p.Kind)
	}
}

// SignerExecutor runs SignerProviders with optional Managed WorkerPool routing
// for HTTP / Unidbg HTTP signers and reusable persistent worker processes for
// Frida RPC signers.
type SignerExecutor struct {
	Workers *WorkerPool

	fridaMu      sync.Mutex
	fridaWorkers map[string]*persistentFridaWorker
}

// NewSignerExecutor constructs a SignerExecutor optionally backed by a WorkerPool.
func NewSignerExecutor(workers *WorkerPool) *SignerExecutor {
	return &SignerExecutor{
		Workers:      workers,
		fridaWorkers: make(map[string]*persistentFridaWorker),
	}
}

// Close shuts down all persistent Frida RPC signer workers managed by this executor.
func (e *SignerExecutor) Close() {
	if e == nil {
		return
	}
	e.fridaMu.Lock()
	workers := make([]*persistentFridaWorker, 0, len(e.fridaWorkers))
	for k, w := range e.fridaWorkers {
		workers = append(workers, w)
		delete(e.fridaWorkers, k)
	}
	e.fridaMu.Unlock()
	for _, w := range workers {
		w.close()
	}
}

// CloseFridaSigner terminates any persistent Frida RPC worker associated with signerID.
func (e *SignerExecutor) CloseFridaSigner(signerID string) {
	if e == nil {
		return
	}
	id := strings.TrimSpace(signerID)
	e.fridaMu.Lock()
	var toClose []*persistentFridaWorker
	for k, w := range e.fridaWorkers {
		if k == id || (id != "" && w.signerID == id) {
			toClose = append(toClose, w)
			delete(e.fridaWorkers, k)
		}
	}
	e.fridaMu.Unlock()
	for _, w := range toClose {
		w.close()
	}
}

// Execute runs a configured SignerProvider against input, dynamically routing
// HTTP/Unidbg HTTP signers across healthy instances when WorkerPoolID is set.
func (e *SignerExecutor) Execute(ctx context.Context, p *SignerProvider, input SignerInput) (*SignerOutput, error) {
	if p == nil {
		return nil, errors.New("signer provider is nil")
	}
	if !p.Enabled {
		return nil, fmt.Errorf("signer %q is disabled", p.Name)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if input.Query == nil {
		input.Query = map[string]string{}
	}
	if input.Headers == nil {
		input.Headers = map[string]string{}
	}
	if input.Timestamp == 0 {
		input.Timestamp = time.Now().Unix()
	}
	if input.Nonce == "" {
		input.Nonce = randomHex(8)
	}

	start := time.Now()
	var (
		out *SignerOutput
		err error
	)

	switch strings.ToLower(strings.TrimSpace(p.Kind)) {
	case SignerKindBuiltinHMAC:
		out, err = runBuiltinHMAC(p, input)
	case SignerKindScript:
		out, err = runScriptSigner(ctx, p, input)
	case SignerKindHTTP, SignerKindUnidbgHTTP:
		endpoint := strings.TrimSpace(p.EndpointURL)
		var release func()
		if poolID := strings.TrimSpace(p.WorkerPoolID); poolID != "" {
			if e == nil || e.Workers == nil {
				return nil, fmt.Errorf("worker pool %q unavailable for signer %q", poolID, p.Name)
			}
			ep, rel, epErr := e.Workers.AcquireHealthyEndpoint(poolID)
			if epErr != nil {
				return nil, fmt.Errorf("resolve worker pool %q for signer %q: %w", poolID, p.Name, epErr)
			}
			endpoint = ep
			release = rel
		}
		if release != nil {
			defer release()
		}
		out, err = runHTTPSignerEndpoint(ctx, p, endpoint, input)
	case SignerKindFridaRPC:
		out, err = e.runFridaRPCSigner(ctx, p, input)
	default:
		return nil, fmt.Errorf("unsupported signer kind %q", p.Kind)
	}
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = &SignerOutput{}
	}
	out.LatencyMs = time.Since(start).Milliseconds()
	return out, nil
}

// ExecuteSigner runs a configured SignerProvider against input and returns the
// computed SignerOutput (plus measured latency).
func ExecuteSigner(ctx context.Context, p *SignerProvider, input SignerInput) (*SignerOutput, error) {
	exec := NewSignerExecutor(nil)
	defer exec.Close()
	return exec.Execute(ctx, p, input)
}

// runBuiltinHMAC computes a deterministic MD5 / SHA1 / SHA256 / HMAC-SHA256
// digest over sorted query + body parameters combined with HMACSecret.
func runBuiltinHMAC(p *SignerProvider, input SignerInput) (*SignerOutput, error) {
	params := make(map[string]string, len(input.Query))
	for k, v := range input.Query {
		params[k] = v
	}

	bodyTrim := strings.TrimSpace(input.Body)
	if bodyTrim != "" {
		if strings.HasPrefix(bodyTrim, "{") {
			var bodyObj map[string]any
			if json.Unmarshal([]byte(bodyTrim), &bodyObj) == nil {
				for k, v := range bodyObj {
					params[k] = stringifyScalar(v)
				}
			} else {
				params["_body"] = bodyTrim
			}
		} else if parsed, err := url.ParseQuery(bodyTrim); err == nil && strings.Contains(bodyTrim, "=") {
			for k, vals := range parsed {
				if len(vals) > 0 {
					params[k] = vals[0]
				}
			}
		} else {
			params["_body"] = bodyTrim
		}
	}

	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var sb strings.Builder
	for i, k := range keys {
		if i > 0 {
			sb.WriteByte('&')
		}
		sb.WriteString(k)
		sb.WriteByte('=')
		sb.WriteString(params[k])
	}
	canonical := sb.String()
	secret := p.HMACSecret

	algo := strings.ToLower(strings.TrimSpace(p.HMACAlgorithm))
	if algo == "" {
		algo = "hmac-sha256"
	}

	var digest string
	switch algo {
	case "md5":
		sum := md5.Sum([]byte(canonical + secret))
		digest = hex.EncodeToString(sum[:])
	case "sha1":
		sum := sha1.Sum([]byte(canonical + secret))
		digest = hex.EncodeToString(sum[:])
	case "sha256":
		sum := sha256.Sum256([]byte(canonical + secret))
		digest = hex.EncodeToString(sum[:])
	case "sha512":
		sum := sha512.Sum512([]byte(canonical + secret))
		digest = hex.EncodeToString(sum[:])
	case "hmac-md5":
		digest = computeHMAC(md5.New, []byte(secret), []byte(canonical))
	case "hmac-sha1":
		digest = computeHMAC(sha1.New, []byte(secret), []byte(canonical))
	case "hmac-sha256":
		digest = computeHMAC(sha256.New, []byte(secret), []byte(canonical))
	case "hmac-sha512":
		digest = computeHMAC(sha512.New, []byte(secret), []byte(canonical))
	default:
		return nil, fmt.Errorf("unsupported hmac algorithm %q", p.HMACAlgorithm)
	}

	return &SignerOutput{
		Sign: digest,
		Raw: map[string]any{
			"sign":      digest,
			"algorithm": algo,
			"canonical": canonical,
		},
	}, nil
}

func computeHMAC(newHash func() hash.Hash, key, data []byte) string {
	mac := hmac.New(newHash, key)
	_, _ = mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}

func signerRuntimeSpec(rt string) (interp string, ext string, err error) {
	switch strings.ToLower(strings.TrimSpace(rt)) {
	case "", "python3", "python":
		return "python3", ".py", nil
	case "node", "nodejs", "js", "javascript":
		return "node", ".js", nil
	case "sh", "bash", "shell":
		return "sh", ".sh", nil
	default:
		return "", "", fmt.Errorf("unsupported signer script runtime %q", rt)
	}
}

// runScriptSigner runs an external script (python3/node/sh) passing JSON
// SignerInput on stdin and parsing JSON `{sign, params, headers, body_fields}`
// (or plain text signature fallback) from stdout.
func runScriptSigner(ctx context.Context, p *SignerProvider, input SignerInput) (*SignerOutput, error) {
	interp, ext, err := signerRuntimeSpec(p.Runtime)
	if err != nil {
		return nil, err
	}
	interpPath, err := exec.LookPath(interp)
	if err != nil {
		return nil, fmt.Errorf("signer runtime %q not found on PATH: %w", interp, err)
	}

	tmpFile, err := os.CreateTemp("", "cap-gw-signer-*"+ext)
	if err != nil {
		return nil, fmt.Errorf("create temp signer script: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if err := tmpFile.Chmod(0o600); err != nil {
		tmpFile.Close()
		return nil, fmt.Errorf("chmod temp signer script: %w", err)
	}
	if _, err := tmpFile.WriteString(p.ScriptCode); err != nil {
		tmpFile.Close()
		return nil, fmt.Errorf("write temp signer script: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return nil, fmt.Errorf("close temp signer script: %w", err)
	}

	return execSubprocessSigner(ctx, interpPath, []string{tmpPath}, p.TimeoutSec, input)
}

func execSubprocessSigner(ctx context.Context, binPath string, args []string, timeoutSec int, input SignerInput) (*SignerOutput, error) {
	stdinBytes, err := json.Marshal(input)
	if err != nil {
		return nil, fmt.Errorf("marshal signer input: %w", err)
	}

	timeout := clampSignerTimeout(timeoutSec)
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, binPath, args...)
	configureProcGroup(cmd)
	cmd.Stdin = bytes.NewReader(stdinBytes)

	stdout := &limitedBuffer{limit: maxSignerOutputSize}
	stderr := &limitedBuffer{limit: maxSignerOutputSize}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	runErr := cmd.Run()
	outStr := strings.TrimSpace(stdout.String())
	errStr := strings.TrimSpace(stderr.String())

	if runErr != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			msg := fmt.Sprintf("signer script timed out after %s", timeout)
			if errStr != "" {
				msg += ": " + errStr
			}
			return nil, errors.New(msg)
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("signer script cancelled: %w", ctx.Err())
		}
		if errStr != "" {
			return nil, fmt.Errorf("signer script failed: %s (%w)", errStr, runErr)
		}
		return nil, fmt.Errorf("signer script failed: %w", runErr)
	}

	return parseSignerResponseBytes([]byte(outStr))
}

// runHTTPSigner invokes an HTTP or Unidbg HTTP signing microservice with the
// normalized SignerInput payload and decodes the returned signature fields.
func runHTTPSigner(ctx context.Context, p *SignerProvider, input SignerInput) (*SignerOutput, error) {
	return runHTTPSignerEndpoint(ctx, p, p.EndpointURL, input)
}

func runHTTPSignerEndpoint(ctx context.Context, p *SignerProvider, rawEndpoint string, input SignerInput) (*SignerOutput, error) {
	endpoint := strings.TrimSpace(rawEndpoint)
	if endpoint == "" {
		return nil, errors.New("signer endpoint_url is required")
	}
	method := strings.ToUpper(strings.TrimSpace(p.HTTPMethod))
	if method == "" {
		method = http.MethodPost
	}

	timeout := clampSignerTimeout(p.TimeoutSec)
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		reqBody io.Reader
		reqURL  = endpoint
	)
	if method == http.MethodGet || method == http.MethodHead {
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, fmt.Errorf("invalid signer endpoint URL: %w", err)
		}
		q := u.Query()
		q.Set("method", input.Method)
		q.Set("url", input.URL)
		q.Set("path", input.Path)
		q.Set("timestamp", strconv.FormatInt(input.Timestamp, 10))
		q.Set("nonce", input.Nonce)
		for k, v := range input.Query {
			if q.Get(k) == "" {
				q.Set(k, v)
			}
		}
		u.RawQuery = q.Encode()
		reqURL = u.String()
	} else {
		payload, err := json.Marshal(input)
		if err != nil {
			return nil, fmt.Errorf("marshal signer payload: %w", err)
		}
		reqBody = bytes.NewReader(payload)
	}

	req, err := http.NewRequestWithContext(runCtx, method, reqURL, reqBody)
	if err != nil {
		return nil, fmt.Errorf("build signer request: %w", err)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range p.Headers {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}

	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("call http signer %s: %s", redactURLString(endpoint), redactSecrets(err.Error()))
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxSignerOutputSize))
	if err != nil {
		return nil, fmt.Errorf("read http signer response: %s", redactSecrets(err.Error()))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http signer returned status %d: %s", resp.StatusCode, redactSecrets(strings.TrimSpace(string(bodyBytes))))
	}

	return parseSignerResponseBytes(bodyBytes)
}

// ResolveFridaPythonPath locates the Python interpreter to use for Frida RPC
// signers, checking in priority order:
//  1. Explicit configured path (SignerProvider.FridaPythonPath)
//  2. CAP_FRIDA_PYTHON environment variable
//  3. ~/.cap/venv/bin/python or ~/.cap/venv/bin/python3
//  4. python3 or python on PATH
func ResolveFridaPythonPath(configured string) (string, error) {
	candidates := make([]string, 0, 6)
	if c := expandTildePath(strings.TrimSpace(configured)); c != "" {
		candidates = append(candidates, c)
	}
	if env := expandTildePath(strings.TrimSpace(os.Getenv("CAP_FRIDA_PYTHON"))); env != "" {
		candidates = append(candidates, env)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".cap", "venv", "bin", "python"),
			filepath.Join(home, ".cap", "venv", "bin", "python3"),
		)
	}
	for _, c := range candidates {
		if isExecutableFile(c) {
			return c, nil
		}
		if !strings.ContainsAny(c, "/\\") {
			if found, err := exec.LookPath(c); err == nil {
				return found, nil
			}
		}
	}
	for _, name := range []string{"python3", "python"} {
		if found, err := exec.LookPath(name); err == nil {
			return found, nil
		}
	}
	return "", errors.New("python interpreter not found (checked FridaPythonPath, CAP_FRIDA_PYTHON, ~/.cap/venv/bin/python, python3)")
}

func expandTildePath(p string) string {
	if p == "" {
		return ""
	}
	if p == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			return home
		}
		return p
	}
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func isExecutableFile(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	return info.Mode()&0o111 != 0
}

func effectiveFridaRemoteHost(p *SignerProvider) string {
	if p == nil {
		return ""
	}
	host := strings.TrimSpace(p.FridaRemoteHost)
	port := p.FridaPort
	if host != "" {
		if !strings.Contains(host, ":") && port > 0 {
			return fmt.Sprintf("%s:%d", host, port)
		}
		return host
	}
	if port > 0 && port != 27042 {
		return fmt.Sprintf("127.0.0.1:%d", port)
	}
	return ""
}

func fridaSignerFingerprint(p *SignerProvider, pythonPath string) string {
	h := sha256.New()
	writePart := func(s string) {
		_, _ = h.Write([]byte(s))
		_, _ = h.Write([]byte{0})
	}
	writePart(strings.TrimSpace(p.ID))
	writePart(pythonPath)
	writePart(strings.TrimSpace(p.FridaSerial))
	writePart(effectiveFridaRemoteHost(p))
	writePart(strings.TrimSpace(p.FridaPackage))
	writePart(strings.TrimSpace(p.FridaExport))
	writePart(strings.TrimSpace(p.ScriptCode))
	return hex.EncodeToString(h.Sum(nil))
}

type fridaLineMsg struct {
	line []byte
	err  error
}

type errFridaWorkerBroken struct {
	cause error
}

func (e errFridaWorkerBroken) Error() string {
	if e.cause == nil {
		return "frida rpc worker disconnected"
	}
	return e.cause.Error()
}

func (e errFridaWorkerBroken) Unwrap() error { return e.cause }

type persistentFridaWorker struct {
	signerID    string
	fingerprint string
	scriptPath  string
	cancel      context.CancelFunc
	cmd         *exec.Cmd
	stdin       io.WriteCloser
	stderr      *limitedBuffer
	lines       chan fridaLineMsg
	done        chan struct{}

	callMu sync.Mutex
	reqSeq atomic.Int64

	closeOnce sync.Once
	dead      atomic.Bool
}

func startPersistentFridaWorker(ctx context.Context, p *SignerProvider, pythonPath, fingerprint string, startupTimeout time.Duration) (*persistentFridaWorker, error) {
	pyCode := buildFridaRPCDriverScript(p)
	tmpFile, err := os.CreateTemp("", "cap-gw-frida-rpc-*.py")
	if err != nil {
		return nil, fmt.Errorf("create temp frida rpc script: %w", err)
	}
	tmpPath := tmpFile.Name()
	if err := tmpFile.Chmod(0o600); err != nil {
		tmpFile.Close()
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if _, err := tmpFile.WriteString(pyCode); err != nil {
		tmpFile.Close()
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}

	workerCtx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(workerCtx, pythonPath, "-u", tmpPath)
	configureProcGroup(cmd)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("frida rpc stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		cancel()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("frida rpc stdout pipe: %w", err)
	}
	stderrBuf := &limitedBuffer{limit: maxSignerOutputSize}
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		cancel()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("start frida rpc worker (%s): %w", pythonPath, err)
	}

	w := &persistentFridaWorker{
		signerID:    strings.TrimSpace(p.ID),
		fingerprint: fingerprint,
		scriptPath:  tmpPath,
		cancel:      cancel,
		cmd:         cmd,
		stdin:       stdin,
		stderr:      stderrBuf,
		lines:       make(chan fridaLineMsg, 32),
		done:        make(chan struct{}),
	}

	go func() {
		defer func() {
			_ = stdout.Close()
			_ = cmd.Wait()
			w.dead.Store(true)
			close(w.done)
		}()
		defer close(w.lines)
		reader := bufio.NewReaderSize(stdout, 64*1024)
		for {
			line, rErr := reader.ReadBytes('\n')
			if len(line) > 0 {
				select {
				case w.lines <- fridaLineMsg{line: line}:
				case <-workerCtx.Done():
					return
				}
			}
			if rErr != nil {
				select {
				case w.lines <- fridaLineMsg{err: rErr}:
				case <-workerCtx.Done():
				}
				return
			}
		}
	}()

	if err := w.waitReady(ctx, startupTimeout); err != nil {
		w.close()
		return nil, err
	}
	return w, nil
}

func (w *persistentFridaWorker) waitReady(ctx context.Context, timeout time.Duration) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("frida rpc worker startup cancelled: %w", ctx.Err())
		case <-timer.C:
			return fmt.Errorf("frida rpc worker startup timed out after %s%s", timeout, w.stderrSuffix())
		case msg, ok := <-w.lines:
			if !ok || msg.err != nil {
				return fmt.Errorf("frida rpc worker exited during startup%s", w.stderrSuffix())
			}
			trimmed := bytes.TrimSpace(msg.line)
			if len(trimmed) == 0 || trimmed[0] != '{' {
				continue
			}
			var ready struct {
				Ready *bool  `json:"__cap_rpc_ready"`
				Error string `json:"error"`
			}
			if json.Unmarshal(trimmed, &ready) != nil || ready.Ready == nil {
				continue
			}
			if !*ready.Ready {
				errText := strings.TrimSpace(ready.Error)
				if errText == "" {
					errText = "frida attach/load failed"
				}
				return fmt.Errorf("frida rpc worker init failed: %s%s", errText, w.stderrSuffix())
			}
			return nil
		}
	}
}

func (w *persistentFridaWorker) stderrSuffix() string {
	// Briefly yield if process already exited so stderr finishes flushing.
	select {
	case <-w.done:
	default:
	}
	s := strings.TrimSpace(w.stderr.String())
	if s == "" {
		return ""
	}
	return ": " + s
}

func (w *persistentFridaWorker) call(ctx context.Context, timeout time.Duration, input SignerInput) (*SignerOutput, error) {
	w.callMu.Lock()
	defer w.callMu.Unlock()

	if w.dead.Load() {
		return nil, errFridaWorkerBroken{cause: io.EOF}
	}

	reqID := w.reqSeq.Add(1)
	reqLine, err := json.Marshal(struct {
		ID      int64       `json:"id"`
		Payload SignerInput `json:"payload"`
	}{
		ID:      reqID,
		Payload: input,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal frida rpc request: %w", err)
	}
	reqLine = append(reqLine, '\n')

	if _, err := w.stdin.Write(reqLine); err != nil {
		w.dead.Store(true)
		return nil, errFridaWorkerBroken{cause: fmt.Errorf("write frida rpc stdin: %w", err)}
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			w.close()
			return nil, fmt.Errorf("frida rpc signer cancelled: %w", ctx.Err())
		case <-timer.C:
			w.close()
			return nil, fmt.Errorf("frida rpc signer timed out after %s%s", timeout, w.stderrSuffix())
		case msg, ok := <-w.lines:
			if !ok || msg.err != nil {
				w.dead.Store(true)
				cause := msg.err
				if cause == nil {
					cause = io.EOF
				}
				return nil, errFridaWorkerBroken{cause: fmt.Errorf("frida rpc worker closed: %w%s", cause, w.stderrSuffix())}
			}
			trimmed := bytes.TrimSpace(msg.line)
			if len(trimmed) == 0 || trimmed[0] != '{' {
				continue
			}
			var env struct {
				IsResp   bool            `json:"__cap_rpc_resp"`
				ID       int64           `json:"id"`
				OK       bool            `json:"ok"`
				Result   json.RawMessage `json:"result"`
				Error    string          `json:"error"`
				Detached bool            `json:"detached"`
			}
			if json.Unmarshal(trimmed, &env) != nil || !env.IsResp {
				continue
			}
			if env.ID != reqID {
				continue
			}
			if !env.OK {
				errMsg := strings.TrimSpace(env.Error)
				if errMsg == "" {
					errMsg = "frida rpc invocation failed"
				}
				if env.Detached {
					w.dead.Store(true)
					return nil, errFridaWorkerBroken{cause: errors.New(errMsg)}
				}
				return nil, fmt.Errorf("frida rpc signer failed: %s", errMsg)
			}
			return parseFridaRPCResult(env.Result)
		}
	}
}

func parseFridaRPCResult(raw json.RawMessage) (*SignerOutput, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, errors.New("frida rpc signer returned empty result")
	}
	if trimmed[0] == '{' {
		return parseSignerResponseBytes(trimmed)
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err == nil {
			return parseSignerResponseBytes([]byte(s))
		}
	}
	return parseSignerResponseBytes(trimmed)
}

func (w *persistentFridaWorker) close() {
	if w == nil {
		return
	}
	w.closeOnce.Do(func() {
		w.dead.Store(true)
		if w.stdin != nil {
			_ = w.stdin.Close()
		}
		if w.cancel != nil {
			w.cancel()
		}
		_ = killProcGroup(w.cmd)
		select {
		case <-w.done:
		case <-time.After(1 * time.Second):
		}
		if w.scriptPath != "" {
			_ = os.Remove(w.scriptPath)
		}
	})
}

func (e *SignerExecutor) getOrSpawnFridaWorker(ctx context.Context, p *SignerProvider, pythonPath, fingerprint string, startupTimeout time.Duration, forceRespawn bool) (*persistentFridaWorker, error) {
	mapKey := strings.TrimSpace(p.ID)
	if mapKey == "" {
		mapKey = fingerprint
	}

	e.fridaMu.Lock()
	if e.fridaWorkers == nil {
		e.fridaWorkers = make(map[string]*persistentFridaWorker)
	}
	existing := e.fridaWorkers[mapKey]
	if existing != nil && !forceRespawn && !existing.dead.Load() && existing.fingerprint == fingerprint {
		e.fridaMu.Unlock()
		return existing, nil
	}
	if existing != nil {
		delete(e.fridaWorkers, mapKey)
	}
	e.fridaMu.Unlock()

	if existing != nil {
		existing.close()
	}

	worker, err := startPersistentFridaWorker(ctx, p, pythonPath, fingerprint, startupTimeout)
	if err != nil {
		return nil, err
	}

	e.fridaMu.Lock()
	if prev := e.fridaWorkers[mapKey]; prev != nil {
		// Another goroutine raced and spawned a fresh worker for the same key.
		if !prev.dead.Load() && prev.fingerprint == fingerprint {
			e.fridaMu.Unlock()
			worker.close()
			return prev, nil
		}
		delete(e.fridaWorkers, mapKey)
		e.fridaWorkers[mapKey] = worker
		e.fridaMu.Unlock()
		prev.close()
		return worker, nil
	}
	e.fridaWorkers[mapKey] = worker
	e.fridaMu.Unlock()
	return worker, nil
}

func (e *SignerExecutor) evictFridaWorker(p *SignerProvider, fingerprint string, target *persistentFridaWorker) {
	mapKey := strings.TrimSpace(p.ID)
	if mapKey == "" {
		mapKey = fingerprint
	}
	e.fridaMu.Lock()
	if cur, ok := e.fridaWorkers[mapKey]; ok && cur == target {
		delete(e.fridaWorkers, mapKey)
	}
	e.fridaMu.Unlock()
	target.close()
}

// runFridaRPCSigner invokes a Frida RPC export (`script.exports_sync.<export>`)
// over a reusable, mutex-guarded persistent Python worker process that resolves
// Android package IDs via enumerate_applications() and auto-respawns on EOF.
func (e *SignerExecutor) runFridaRPCSigner(ctx context.Context, p *SignerProvider, input SignerInput) (*SignerOutput, error) {
	if strings.TrimSpace(p.FridaPackage) == "" || strings.TrimSpace(p.FridaExport) == "" {
		return nil, errors.New("frida_rpc signer requires frida_package and frida_export")
	}
	pythonPath, err := ResolveFridaPythonPath(p.FridaPythonPath)
	if err != nil {
		return nil, fmt.Errorf("frida_rpc signer: %w", err)
	}

	timeout := clampSignerTimeout(p.TimeoutSec)
	fingerprint := fridaSignerFingerprint(p, pythonPath)

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		worker, spawnErr := e.getOrSpawnFridaWorker(ctx, p, pythonPath, fingerprint, timeout, attempt > 0)
		if spawnErr != nil {
			return nil, spawnErr
		}
		out, callErr := worker.call(ctx, timeout, input)
		if callErr == nil {
			return out, nil
		}
		lastErr = callErr
		var broken errFridaWorkerBroken
		if errors.As(callErr, &broken) {
			e.evictFridaWorker(p, fingerprint, worker)
			continue
		}
		return nil, callErr
	}
	return nil, lastErr
}

func buildFridaRPCDriverScript(p *SignerProvider) string {
	jsCode := strings.TrimSpace(p.ScriptCode)
	if jsCode == "" {
		jsCode = fmt.Sprintf("rpc.exports = { %s: function(payload) { throw new Error(%s); } };",
			jsonStringLiteral(p.FridaExport),
			jsonStringLiteral("script_code not configured for export "+p.FridaExport),
		)
	}
	return fmt.Sprintf(`import json, os, re, sys
import frida

serial = %s
remote_host = %s
package = %s
export_name = %s
js_code = %s


def emit(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def get_device(dev_serial, dev_remote):
    if dev_remote:
        dm = frida.get_device_manager()
        return dm.add_remote_device(dev_remote)
    if dev_serial:
        try:
            return frida.get_device(dev_serial, timeout=5)
        except Exception:
            for d in frida.enumerate_devices():
                if d.id == dev_serial:
                    return d
            raise
    return frida.get_usb_device(timeout=5)


def resolve_attach_target(device, target):
    t = str(target).strip()
    if t.isdigit():
        return int(t)
    try:
        for app in device.enumerate_applications():
            if getattr(app, "identifier", "") == t or getattr(app, "name", "") == t:
                pid = getattr(app, "pid", 0)
                if pid and pid > 0:
                    return pid
    except Exception:
        pass
    try:
        for proc in device.enumerate_processes():
            if getattr(proc, "name", "") == t:
                return proc.pid
    except Exception:
        pass
    return t


def resolve_export_fn(exports_obj, name):
    fn = getattr(exports_obj, name, None)
    if fn is not None:
        return fn
    snake = re.sub(r"([A-Z])", r"_\1", name).lower().lstrip("_")
    fn = getattr(exports_obj, snake, None)
    if fn is not None:
        return fn
    raise AttributeError("Frida RPC export not found: " + name)


def main():
    session = None
    script = None
    detached_flag = {"detached": False, "reason": ""}

    try:
        device = get_device(serial, remote_host)
        target = resolve_attach_target(device, package)
        session = device.attach(target)

        def on_detached(reason, crash=None):
            detached_flag["detached"] = True
            detached_flag["reason"] = str(reason)

        if hasattr(session, "on"):
            session.on("detached", on_detached)

        script = session.create_script(js_code)
        script.load()
        emit({"__cap_rpc_ready": True, "pid": os.getpid()})
    except Exception as e:
        emit({"__cap_rpc_ready": False, "error": str(e), "pid": os.getpid()})
        sys.exit(1)

    try:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            req_id = 0
            try:
                req = json.loads(line)
                req_id = req.get("id", 0)
                payload = req.get("payload", {})
            except Exception as e:
                emit({"__cap_rpc_resp": True, "id": req_id, "ok": False, "error": "invalid json request: " + str(e)})
                continue

            if detached_flag["detached"]:
                emit({
                    "__cap_rpc_resp": True,
                    "id": req_id,
                    "ok": False,
                    "detached": True,
                    "error": "frida session detached: " + detached_flag["reason"],
                })
                break

            try:
                fn = resolve_export_fn(script.exports_sync, export_name)
                result = fn(payload)
                if isinstance(result, (dict, list)):
                    out_val = result
                else:
                    out_val = {"sign": "" if result is None else str(result)}
                emit({"__cap_rpc_resp": True, "id": req_id, "ok": True, "result": out_val, "pid": os.getpid()})
            except Exception as e:
                is_det = detached_flag["detached"] or ("destroyed" in str(e).lower()) or ("detached" in str(e).lower())
                emit({
                    "__cap_rpc_resp": True,
                    "id": req_id,
                    "ok": False,
                    "detached": is_det,
                    "error": str(e),
                })
                if is_det:
                    break
    finally:
        if script is not None:
            try:
                script.unload()
            except Exception:
                pass
        if session is not None:
            try:
                session.detach()
            except Exception:
                pass


if __name__ == "__main__":
    main()
`,
		jsonStringLiteral(strings.TrimSpace(p.FridaSerial)),
		jsonStringLiteral(effectiveFridaRemoteHost(p)),
		jsonStringLiteral(strings.TrimSpace(p.FridaPackage)),
		jsonStringLiteral(strings.TrimSpace(p.FridaExport)),
		jsonStringLiteral(jsCode),
	)
}

// parseSignerResponseBytes decodes JSON `{sign, params, headers, body_fields}`
// (including optional Unidbg-style `{"data": {...}}` wrappers) or treats plain
// text output as a raw signature string.
func parseSignerResponseBytes(raw []byte) (*SignerOutput, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, errors.New("signer returned empty output")
	}

	out := &SignerOutput{
		Params:     map[string]string{},
		Headers:    map[string]string{},
		BodyFields: map[string]any{},
		Raw:        map[string]any{},
	}

	if !strings.HasPrefix(trimmed, "{") {
		out.Sign = trimmed
		out.Raw["sign"] = trimmed
		return out, nil
	}

	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		// Fall back to treating raw stdout as signature text.
		out.Sign = trimmed
		out.Raw["sign"] = trimmed
		return out, nil
	}

	// Copy top-level fields into Raw for OutputMapping access.
	for k, v := range obj {
		out.Raw[k] = v
	}

	// Unwrap Unidbg/remote microservice `{"code": 0, "data": {...}}` envelopes if present.
	source := obj
	if inner, ok := obj["data"].(map[string]any); ok {
		for k, v := range inner {
			if _, exists := out.Raw[k]; !exists {
				out.Raw[k] = v
			}
		}
		if _, hasTopSign := obj["sign"]; !hasTopSign {
			if _, hasTopParams := obj["params"]; !hasTopParams {
				if _, hasTopHeaders := obj["headers"]; !hasTopHeaders {
					source = inner
				}
			}
		}
	}

	for _, key := range []string{"sign", "signature", "sig"} {
		if v, ok := source[key]; ok && v != nil {
			if s := stringifyScalar(v); s != "" {
				out.Sign = s
				break
			}
		}
	}

	if pm, ok := source["params"].(map[string]any); ok {
		for k, v := range pm {
			out.Params[k] = stringifyScalar(v)
		}
	}
	if pm, ok := source["query"].(map[string]any); ok {
		for k, v := range pm {
			out.Params[k] = stringifyScalar(v)
		}
	}
	if hm, ok := source["headers"].(map[string]any); ok {
		for k, v := range hm {
			out.Headers[k] = stringifyScalar(v)
		}
	}
	if bm, ok := source["body_fields"].(map[string]any); ok {
		for k, v := range bm {
			out.BodyFields[k] = v
		}
	}
	if bm, ok := source["body"].(map[string]any); ok {
		for k, v := range bm {
			out.BodyFields[k] = v
		}
	}

	if len(out.Params) == 0 {
		out.Params = nil
	}
	if len(out.Headers) == 0 {
		out.Headers = nil
	}
	if len(out.BodyFields) == 0 {
		out.BodyFields = nil
	}
	return out, nil
}

// ApplySignature injects a SignerOutput into the outgoing request URL, headers,
// and/or JSON body according to SignerProvider's InjectTarget, InjectField, and
// OutputMapping rules.
func ApplySignature(p *SignerProvider, out *SignerOutput, targetURL *url.URL, headers map[string]string, body string) (*url.URL, map[string]string, string, error) {
	if targetURL == nil {
		return nil, headers, body, errors.New("target URL is nil")
	}
	if out == nil {
		return targetURL, headers, body, nil
	}

	uCopy := *targetURL
	q := uCopy.Query()
	hdrs := cloneStringMap(headers)
	if hdrs == nil {
		hdrs = make(map[string]string)
	}
	bodyFields := make(map[string]any)

	// 1. Apply explicit Params / Headers / BodyFields returned by signer.
	for k, v := range out.Params {
		q.Set(k, v)
	}
	for k, v := range out.Headers {
		setHeaderFold(hdrs, k, v)
	}
	for k, v := range out.BodyFields {
		bodyFields[k] = v
	}

	defaultTarget := InjectTargetQuery
	defaultField := "sign"
	if p != nil {
		if t := strings.ToLower(strings.TrimSpace(p.InjectTarget)); t != "" {
			defaultTarget = t
		}
		if f := strings.TrimSpace(p.InjectField); f != "" {
			defaultField = f
		} else if defaultTarget == InjectTargetHeader {
			defaultField = "X-Sign"
		}
	}

	// 2. Apply OutputMapping rules (e.g. {"x_gorgon": "header:X-Gorgon", "sig": "query:sign"}).
	mappedSign := false
	if p != nil && len(p.OutputMapping) > 0 {
		for srcKey, destSpec := range p.OutputMapping {
			val, found := lookupSignerRawValue(out, srcKey)
			if !found {
				continue
			}
			if strings.EqualFold(srcKey, "sign") {
				mappedSign = true
			}
			target, field := parseOutputMappingTarget(destSpec, defaultTarget)
			if field == "" {
				continue
			}
			switch target {
			case InjectTargetHeader:
				setHeaderFold(hdrs, field, stringifyScalar(val))
			case InjectTargetBodyJSON:
				bodyFields[field] = val
			default:
				q.Set(field, stringifyScalar(val))
			}
		}
	}

	// 3. Inject primary Sign field unless already explicitly mapped.
	if out.Sign != "" && !mappedSign {
		switch defaultTarget {
		case InjectTargetHeader:
			setHeaderFold(hdrs, defaultField, out.Sign)
		case InjectTargetBodyJSON:
			bodyFields[defaultField] = out.Sign
		default:
			q.Set(defaultField, out.Sign)
		}
	}

	uCopy.RawQuery = q.Encode()

	// 4. Merge any body_json fields into JSON body.
	updatedBody := body
	if len(bodyFields) > 0 {
		bodyMap := make(map[string]any)
		trimmed := strings.TrimSpace(body)
		if trimmed != "" {
			if err := json.Unmarshal([]byte(trimmed), &bodyMap); err != nil {
				return nil, nil, "", fmt.Errorf("inject signature into body_json: existing body is not a JSON object: %w", err)
			}
		}
		for k, v := range bodyFields {
			bodyMap[k] = v
		}
		encoded, err := json.Marshal(bodyMap)
		if err != nil {
			return nil, nil, "", fmt.Errorf("marshal signed JSON body: %w", err)
		}
		updatedBody = string(encoded)
		if lookupMapFold(hdrs, "Content-Type") == "" {
			setHeaderFold(hdrs, "Content-Type", "application/json")
		}
	}

	return &uCopy, hdrs, updatedBody, nil
}

func lookupSignerRawValue(out *SignerOutput, key string) (any, bool) {
	if out == nil {
		return nil, false
	}
	if out.Raw != nil {
		if v, ok := out.Raw[key]; ok {
			return v, true
		}
	}
	if strings.EqualFold(key, "sign") && out.Sign != "" {
		return out.Sign, true
	}
	if out.Params != nil {
		if v, ok := out.Params[key]; ok {
			return v, true
		}
	}
	if out.Headers != nil {
		if v, ok := out.Headers[key]; ok {
			return v, true
		}
	}
	return nil, false
}

func parseOutputMappingTarget(spec, defaultTarget string) (target, field string) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return defaultTarget, ""
	}
	if prefix, rest, ok := strings.Cut(spec, ":"); ok {
		switch strings.ToLower(strings.TrimSpace(prefix)) {
		case InjectTargetQuery, "param":
			return InjectTargetQuery, strings.TrimSpace(rest)
		case InjectTargetHeader, "hdr":
			return InjectTargetHeader, strings.TrimSpace(rest)
		case InjectTargetBodyJSON, "body", "json":
			return InjectTargetBodyJSON, strings.TrimSpace(rest)
		}
	}
	return defaultTarget, spec
}

func stringifyScalar(v any) string {
	switch tv := v.(type) {
	case nil:
		return ""
	case string:
		return tv
	case bool:
		return strconv.FormatBool(tv)
	case float64:
		return strconv.FormatFloat(tv, 'f', -1, 64)
	case int:
		return strconv.Itoa(tv)
	case int64:
		return strconv.FormatInt(tv, 10)
	case json.Number:
		return tv.String()
	default:
		b, err := json.Marshal(tv)
		if err != nil {
			return fmt.Sprint(tv)
		}
		return string(b)
	}
}
