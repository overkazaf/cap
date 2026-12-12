package pipeline

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/overkazaf/cap/internal/fsutil"
	"github.com/overkazaf/cap/internal/gateway"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/retools"
)

var (
	validPromoteSlugRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	slugFallbackRe     = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)
	javaPublicClassRe  = regexp.MustCompile(`(?m)^\s*public\s+(?:final\s+)?class\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
)

// PromoteToSigner validates and registers a signer in the Open API Gateway
// (persisting script engines atomically with 0600 permissions under
// <gatewayDir>/scripts/), optionally publishes and binds a captured flow as a
// /gw/<slug> ServiceRoute, records promotion state, pins the API artifact to
// the Case, and marks step-6-deliver done.
func (m *Manager) PromoteToSigner(ctx context.Context, req PromoteSignerRequest) (*PromoteSignerResult, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}

	notesMgr, gwMgr, retoolsMgr, flowLookup := m.getDeps()
	if gwMgr == nil {
		return nil, errors.New("pipeline: gateway manager is not configured")
	}

	signerName := strings.TrimSpace(req.SignerName)
	if signerName == "" {
		return nil, errors.New("pipeline: signer_name is required")
	}

	engine := strings.ToLower(strings.TrimSpace(req.Engine))
	if !isAllowedPromoteEngine(engine) {
		return nil, fmt.Errorf("pipeline: unsupported engine %q (allowed: python, node, shell, unidbg, qiling, http)", req.Engine)
	}

	// Strict slug validation (rejects path traversal and unsafe characters).
	var routeSlug string
	if strings.TrimSpace(req.RouteSlug) != "" {
		var err error
		routeSlug, err = validateSafeSlug(req.RouteSlug)
		if err != nil {
			return nil, err
		}
	}

	scriptCode := req.ScriptCode
	command := strings.TrimSpace(req.Command)
	endpointURL := strings.TrimSpace(req.EndpointURL)

	// Validate engine-specific required payload.
	switch engine {
	case EngineHTTP:
		if endpointURL == "" {
			return nil, errors.New("pipeline: endpoint_url is required for http engine")
		}
		if err := validateHTTPURL(endpointURL); err != nil {
			return nil, err
		}
	case EnginePython, EngineNode, EngineShell:
		if strings.TrimSpace(scriptCode) == "" && command == "" {
			return nil, fmt.Errorf("pipeline: script_code or command is required for %s engine", engine)
		}
	case EngineUnidbg, EngineQiling:
		if strings.TrimSpace(scriptCode) == "" && command == "" && endpointURL == "" {
			return nil, fmt.Errorf("pipeline: script_code, command, or endpoint_url is required for %s engine", engine)
		}
		if endpointURL != "" {
			if err := validateHTTPURL(endpointURL); err != nil {
				return nil, err
			}
		}
	}

	// Derive a safe script filename slug and atomically persist script code for script engines.
	var (
		scriptPath    string
		scriptSlug    string
		unidbgMainCls string
	)
	if engine != EngineHTTP && strings.TrimSpace(scriptCode) != "" {
		scriptSlug = routeSlug
		if scriptSlug == "" {
			scriptSlug = deriveSafeSlug(signerName, "signer")
		}
		if _, err := validateSafeSlug(scriptSlug); err != nil {
			return nil, err
		}
		scriptsDir := filepath.Join(gwMgr.Dir(), "scripts")
		if err := os.MkdirAll(scriptsDir, 0o700); err != nil {
			return nil, fmt.Errorf("pipeline: create gateway scripts dir: %w", err)
		}

		if engine == EngineUnidbg {
			unidbgMainCls = extractJavaPublicClass(scriptCode, "UnidbgHarness")
			harnessDir := filepath.Join(scriptsDir, scriptSlug)
			if err := ensureWithinDir(scriptsDir, harnessDir); err != nil {
				return nil, err
			}
			if err := os.MkdirAll(harnessDir, 0o700); err != nil {
				return nil, fmt.Errorf("pipeline: create unidbg harness dir: %w", err)
			}
			candidatePath := filepath.Join(harnessDir, unidbgMainCls+".java")
			if err := ensureWithinDir(harnessDir, candidatePath); err != nil {
				return nil, err
			}
			if err := fsutil.WriteFileAtomic(candidatePath, []byte(scriptCode), 0o600); err != nil {
				return nil, fmt.Errorf("pipeline: write unidbg harness: %w", err)
			}
			scriptPath = candidatePath
		} else {
			fileName := scriptSlug + engineScriptExt(engine)
			candidatePath := filepath.Join(scriptsDir, fileName)
			if err := ensureWithinDir(scriptsDir, candidatePath); err != nil {
				return nil, err
			}
			if err := fsutil.WriteFileAtomic(candidatePath, []byte(scriptCode), 0o600); err != nil {
				return nil, fmt.Errorf("pipeline: write signer script: %w", err)
			}
			scriptPath = candidatePath
		}
	}

	var workerPoolID string
	if engine == EngineUnidbg && endpointURL == "" && command == "" {
		if scriptSlug == "" {
			scriptSlug = routeSlug
			if scriptSlug == "" {
				scriptSlug = deriveSafeSlug(signerName, "unidbg")
			}
		}
		savedWorker, wErr := provisionUnidbgManagedWorker(gwMgr, retoolsMgr, req, signerName, scriptSlug, scriptPath, unidbgMainCls)
		if wErr != nil {
			return nil, fmt.Errorf("pipeline: provision unidbg managed worker: %w", wErr)
		}
		workerPoolID = savedWorker.ID
	}

	provider := buildGatewaySignerProvider(gwMgr, req, signerName, engine, scriptCode, command, endpointURL, scriptPath, workerPoolID)
	savedSigner, err := gwMgr.SaveSigner(provider)
	if err != nil {
		return nil, fmt.Errorf("pipeline: save gateway signer: %w", err)
	}

	res := &PromoteSignerResult{
		SignerID:   savedSigner.ID,
		SignerName: savedSigner.Name,
		ScriptPath: scriptPath,
		Message:    fmt.Sprintf("Promoted signer %q (%s) to Open API Gateway", savedSigner.Name, savedSigner.ID),
	}

	// Optionally publish captured flow as a Gateway route and bind the promoted signer.
	if flowID := strings.TrimSpace(req.BindFlowID); flowID != "" {
		if flowLookup == nil {
			return nil, errors.New("pipeline: flow lookup is not configured")
		}
		flow, err := flowLookup(flowID)
		if err != nil {
			return nil, fmt.Errorf("pipeline: lookup flow %q: %w", flowID, err)
		}
		if flow == nil {
			return nil, fmt.Errorf("pipeline: flow %q not found", flowID)
		}

		var route *gateway.ServiceRoute
		if routeSlug != "" {
			if existing, ok := gwMgr.GetRouteBySlug(routeSlug); ok {
				existing.SignerID = savedSigner.ID
				existing.RequireProxy = req.RequireProxy
				existing.RequireDevice = req.RequireDevice
				existing.SourceFlowID = flow.ID
				existing.Enabled = true
				if strings.TrimSpace(req.RouteName) != "" {
					existing.Name = strings.TrimSpace(req.RouteName)
				}
				route, err = gwMgr.SaveRoute(*existing)
				if err != nil {
					return nil, fmt.Errorf("pipeline: update gateway route %q: %w", routeSlug, err)
				}
			}
		}
		if route == nil {
			published, err := gwMgr.PublishFlowAsRoute(flow, routeSlug, strings.TrimSpace(req.RouteName))
			if err != nil {
				return nil, fmt.Errorf("pipeline: publish flow as gateway route: %w", err)
			}
			published.SignerID = savedSigner.ID
			published.RequireProxy = req.RequireProxy
			published.RequireDevice = req.RequireDevice
			published.Enabled = true
			route, err = gwMgr.SaveRoute(*published)
			if err != nil {
				return nil, fmt.Errorf("pipeline: bind signer to route: %w", err)
			}
		}

		res.RouteID = route.ID
		res.RouteSlug = route.Slug
		res.EndpointPath = "/gw/" + route.Slug
		res.Bound = true
		res.Message = fmt.Sprintf("Promoted signer %q and published route %s", savedSigner.Name, res.EndpointPath)
	}

	// Update pipeline state + Case artifacts/checklist if a case exists.
	if c, err := m.resolveOptionalCase(req.CaseID); err == nil && c != nil {
		m.mu.Lock()
		st := m.ensureCaseStateLocked(c.ID)
		st.PromotedSignerID = res.SignerID
		if res.RouteID != "" {
			st.PromotedRouteID = res.RouteID
			st.PromotedRouteSlug = res.RouteSlug
		}
		st.UpdatedAt = nowRFC3339()
		_ = m.persistStateLocked()
		m.mu.Unlock()

		if notesMgr != nil {
			pinPromotedArtifact(notesMgr, c, res)
			_, _ = notesMgr.ToggleStep(c.ID, notes.StepIDDeliver, true)
		}
	}

	return res, nil
}

func buildGatewaySignerProvider(
	gwMgr *gateway.Manager,
	req PromoteSignerRequest,
	signerName, engine, scriptCode, command, endpointURL, scriptPath, workerPoolID string,
) gateway.SignerProvider {
	p := gateway.SignerProvider{
		Name:        signerName,
		Enabled:     true,
		Description: fmt.Sprintf("Promoted from pipeline (%s engine)", engine),
		TimeoutSec:  req.TimeoutSec,
	}

	// Reuse existing signer ID if promoting with the same name.
	for _, existing := range gwMgr.ListSigners() {
		if strings.EqualFold(existing.Name, signerName) {
			p.ID = existing.ID
			break
		}
	}

	if hdr := strings.TrimSpace(req.TargetHeader); hdr != "" {
		p.InjectTarget = gateway.InjectTargetHeader
		p.InjectField = hdr
	} else {
		p.InjectTarget = gateway.InjectTargetQuery
		p.InjectField = "sign"
	}

	switch engine {
	case EngineHTTP:
		p.Kind = gateway.SignerKindHTTP
		p.EndpointURL = endpointURL
	case EnginePython:
		p.Kind = gateway.SignerKindScript
		p.Runtime = "python3"
		p.ScriptCode = fallbackScriptCode(scriptCode, command)
	case EngineNode:
		p.Kind = gateway.SignerKindScript
		p.Runtime = "node"
		p.ScriptCode = fallbackScriptCode(scriptCode, command)
	case EngineShell:
		p.Kind = gateway.SignerKindScript
		p.Runtime = "sh"
		p.ScriptCode = fallbackScriptCode(scriptCode, command)
	case EngineUnidbg:
		if endpointURL != "" {
			p.Kind = gateway.SignerKindUnidbgHTTP
			p.EndpointURL = endpointURL
		} else if workerPoolID != "" {
			p.Kind = gateway.SignerKindUnidbgHTTP
			p.WorkerPoolID = workerPoolID
		} else {
			p.Kind = gateway.SignerKindScript
			p.Runtime = "sh"
			p.ScriptCode = "#!/bin/sh\n" + command + "\n"
		}
	case EngineQiling:
		if endpointURL != "" {
			p.Kind = gateway.SignerKindHTTP
			p.EndpointURL = endpointURL
		} else if strings.TrimSpace(scriptCode) != "" {
			p.Kind = gateway.SignerKindScript
			p.Runtime = "python3"
			p.ScriptCode = scriptCode
		} else {
			p.Kind = gateway.SignerKindScript
			p.Runtime = "sh"
			p.ScriptCode = "#!/bin/sh\n" + command + "\n"
		}
	}

	if workerPoolID != "" {
		p.Description += " | worker_pool=" + workerPoolID
	}
	if scriptPath != "" {
		p.Description += " | script=" + scriptPath
	}
	if req.PoolSize > 0 {
		p.Description += fmt.Sprintf(" | pool_size=%d", req.PoolSize)
	}
	return p
}

func extractJavaPublicClass(code, fallback string) string {
	if m := javaPublicClassRe.FindStringSubmatch(code); len(m) == 2 && m[1] != "" {
		return m[1]
	}
	return fallback
}

func provisionUnidbgManagedWorker(
	gwMgr *gateway.Manager,
	retoolsMgr *retools.Manager,
	req PromoteSignerRequest,
	signerName, scriptSlug, javaPath, mainClass string,
) (*gateway.ManagedWorkerSpec, error) {
	replicas := req.PoolSize
	if replicas < 1 {
		replicas = 1
	}
	if replicas > 8 {
		replicas = 8
	}
	if mainClass == "" {
		mainClass = "UnidbgHarness"
	}

	scriptsDir := filepath.Join(gwMgr.Dir(), "scripts")
	if err := os.MkdirAll(scriptsDir, 0o700); err != nil {
		return nil, fmt.Errorf("create scripts dir: %w", err)
	}
	workDir := filepath.Dir(javaPath)
	if strings.TrimSpace(javaPath) == "" {
		workDir = filepath.Join(scriptsDir, scriptSlug)
		_ = os.MkdirAll(workDir, 0o700)
	}

	launcherPath := filepath.Join(scriptsDir, scriptSlug+"-unidbg-worker.sh")
	if err := ensureWithinDir(scriptsDir, launcherPath); err != nil {
		return nil, err
	}

	launcherScript := buildUnidbgWorkerLauncherScript(workDir, javaPath, mainClass)
	if err := fsutil.WriteFileAtomic(launcherPath, []byte(launcherScript), 0o700); err != nil {
		return nil, fmt.Errorf("write unidbg worker launcher: %w", err)
	}

	workerEnv := map[string]string{
		"CAP_UNIDBG_MAIN_CLASS": mainClass,
		"CAP_UNIDBG_JAVA_FILE":  javaPath,
	}
	if retoolsMgr != nil {
		tc := retoolsMgr.GetToolchain(false)
		if tc.Java.Path != "" {
			workerEnv["JAVA_BIN"] = tc.Java.Path
		}
		if tc.JavacPath != "" {
			workerEnv["JAVAC_BIN"] = tc.JavacPath
		}
		if tc.JavaHome != "" {
			workerEnv["JAVA_HOME"] = tc.JavaHome
		}
		if cp := resolveUnidbgWorkerClasspath(tc); cp != "" {
			workerEnv["CAP_UNIDBG_CLASSPATH"] = cp
		}
	}

	workerName := signerName + " (Unidbg Worker)"
	var existingID string
	var existingBasePort int
	existingWorkers := gwMgr.ListWorkers()
	for _, w := range existingWorkers {
		if strings.EqualFold(w.Name, workerName) {
			existingID = w.ID
			existingBasePort = w.BasePort
			break
		}
	}

	basePort := allocateWorkerBasePort(existingWorkers, existingID, existingBasePort, replicas)
	spec := gateway.ManagedWorkerSpec{
		ID:          existingID,
		Name:        workerName,
		Kind:        gateway.WorkerKindUnidbgHTTP,
		Command:     launcherPath,
		WorkDir:     workDir,
		Env:         workerEnv,
		BasePort:    basePort,
		Instances:   replicas,
		HealthPath:  "/health",
		SignPath:    "/sign",
		AutoRestart: true,
		Enabled:     true,
		Description: fmt.Sprintf("Managed Unidbg HTTP signer pool for %s (%d replicas)", signerName, replicas),
	}
	return gwMgr.SaveWorker(spec)
}

func resolveUnidbgWorkerClasspath(tc retools.ToolchainInfo) string {
	var jars []string
	if tc.UnidbgMode == retools.UnidbgModeM2Cache && tc.Unidbg.Path != "" {
		m2Repo := filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(tc.Unidbg.Path))))
		if resolved, err := retools.ResolveM2ClasspathOffline(m2Repo, tc.Unidbg.Path, tc.Unidbg.Version); err == nil && len(resolved) > 0 {
			jars = resolved
		}
	}
	if len(jars) == 0 && len(tc.UnidbgJars) > 0 {
		jars = tc.UnidbgJars
	}
	return strings.Join(jars, string(os.PathListSeparator))
}

func allocateWorkerBasePort(existing []gateway.ManagedWorkerSpec, excludeID string, preferredBase, instances int) int {
	overlaps := func(base int) bool {
		end := base + instances - 1
		for _, w := range existing {
			if excludeID != "" && w.ID == excludeID {
				continue
			}
			wInst := w.Instances
			if wInst < 1 {
				wInst = 1
			}
			wStart := w.BasePort
			wEnd := wStart + wInst - 1
			if base <= wEnd && end >= wStart {
				return true
			}
		}
		return false
	}

	if preferredBase >= 1024 && preferredBase+instances-1 <= 65535 && !overlaps(preferredBase) {
		return preferredBase
	}
	port := 18899
	for port+instances-1 <= 65535 {
		if !overlaps(port) {
			return port
		}
		port += instances
	}
	return 18899
}

func posixSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func buildUnidbgWorkerLauncherScript(workDir, javaPath, mainClass string) string {
	return fmt.Sprintf(`#!/bin/sh
set -eu

WORK_DIR=%s
JAVA_FILE=%s
MAIN_CLASS=%s
JAVA_BIN="${JAVA_BIN:-java}"
JAVAC_BIN="${JAVAC_BIN:-javac}"
BUILD_DIR="$WORK_DIR/classes-${CAP_WORKER_INDEX:-0}"

mkdir -p "$BUILD_DIR"

CP="$BUILD_DIR"
if [ -n "${CAP_UNIDBG_CLASSPATH:-}" ]; then
    CP="$CP:$CAP_UNIDBG_CLASSPATH"
fi

if [ -n "$JAVA_FILE" ] && [ -f "$JAVA_FILE" ]; then
    if [ ! -f "$BUILD_DIR/$MAIN_CLASS.class" ] || [ "$JAVA_FILE" -nt "$BUILD_DIR/$MAIN_CLASS.class" ]; then
        if [ -n "${CAP_UNIDBG_CLASSPATH:-}" ]; then
            "$JAVAC_BIN" -encoding UTF-8 -cp "$CAP_UNIDBG_CLASSPATH" -d "$BUILD_DIR" "$JAVA_FILE"
        else
            "$JAVAC_BIN" -encoding UTF-8 -d "$BUILD_DIR" "$JAVA_FILE"
        fi
    fi
fi

exec "$JAVA_BIN" -cp "$CP" "$MAIN_CLASS"
`, posixSingleQuote(workDir), posixSingleQuote(javaPath), posixSingleQuote(mainClass))
}

func fallbackScriptCode(scriptCode, command string) string {
	if strings.TrimSpace(scriptCode) != "" {
		return scriptCode
	}
	return command
}

func pinPromotedArtifact(notesMgr *notes.Manager, c *notes.Case, res *PromoteSignerResult) {
	if notesMgr == nil || c == nil || res == nil {
		return
	}
	label := "Gateway Signer: " + res.SignerName
	value := res.SignerID
	note := "Promoted signer (" + res.SignerID + ")"
	if res.EndpointPath != "" {
		label = "Gateway Endpoint: " + res.RouteSlug
		value = res.EndpointPath
		note = fmt.Sprintf("Signer: %s (%s), Route: %s", res.SignerName, res.SignerID, res.RouteID)
	}

	for _, existing := range c.Artifacts {
		if strings.EqualFold(existing.Kind, notes.ArtifactKindAPI) && strings.TrimSpace(existing.Value) == value {
			return
		}
	}
	_, _ = notesMgr.UpsertArtifact(c.ID, notes.UpsertArtifactRequest{
		Kind:   notes.ArtifactKindAPI,
		Label:  label,
		Value:  value,
		Module: "gateway",
		Note:   note,
		Pinned: true,
	})
}

func isAllowedPromoteEngine(engine string) bool {
	switch engine {
	case EnginePython, EngineNode, EngineShell, EngineUnidbg, EngineQiling, EngineHTTP:
		return true
	default:
		return false
	}
}

func engineScriptExt(engine string) string {
	switch engine {
	case EnginePython, EngineQiling:
		return ".py"
	case EngineNode:
		return ".js"
	case EngineShell:
		return ".sh"
	case EngineUnidbg:
		return ".java"
	default:
		return ".txt"
	}
}

func validateSafeSlug(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("pipeline: slug is required")
	}
	if strings.Contains(s, "..") || strings.ContainsAny(s, "/\\\x00") {
		return "", fmt.Errorf("pipeline: unsafe slug %q (path traversal not allowed)", raw)
	}
	if !validPromoteSlugRe.MatchString(s) {
		return "", fmt.Errorf("pipeline: invalid slug %q (allowed: alphanumeric, '.', '_', '-')", raw)
	}
	return strings.ToLower(s), nil
}

func deriveSafeSlug(raw, fallback string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = slugFallbackRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-._")
	for strings.Contains(s, "..") {
		s = strings.ReplaceAll(s, "..", "-")
	}
	if len(s) > 60 {
		s = strings.Trim(s[:60], "-._")
	}
	if s == "" {
		return fallback
	}
	return s
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("pipeline: invalid endpoint_url %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return fmt.Errorf("pipeline: invalid endpoint_url %q (must be http:// or https:// with host)", raw)
	}
	return nil
}
