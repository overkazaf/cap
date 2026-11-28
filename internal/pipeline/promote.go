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
)

var (
	validPromoteSlugRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	slugFallbackRe     = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)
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

	notesMgr, gwMgr, _, flowLookup := m.getDeps()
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
	var scriptPath string
	if engine != EngineHTTP && strings.TrimSpace(scriptCode) != "" {
		scriptSlug := routeSlug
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

	provider := buildGatewaySignerProvider(gwMgr, req, signerName, engine, scriptCode, command, endpointURL, scriptPath)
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
	signerName, engine, scriptCode, command, endpointURL, scriptPath string,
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
		} else {
			p.Kind = gateway.SignerKindScript
			p.Runtime = "sh"
			if command != "" {
				p.ScriptCode = "#!/bin/sh\n" + command + "\n"
			} else {
				p.ScriptCode = fmt.Sprintf("#!/bin/sh\n# Unidbg harness saved at: %s\nprintf '{\"sign\":\"\"}\\n'\n", scriptPath)
			}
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

	if scriptPath != "" {
		p.Description += " · script: " + scriptPath
	}
	if req.PoolSize > 0 {
		p.Description += fmt.Sprintf(" · pool_size=%d", req.PoolSize)
	}
	return p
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
