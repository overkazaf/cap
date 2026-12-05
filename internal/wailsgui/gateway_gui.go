package wailsgui

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/overkazaf/cap/internal/export/agent"
	"github.com/overkazaf/cap/internal/gateway"
	"github.com/overkazaf/cap/internal/notify"
	"github.com/overkazaf/cap/internal/pipeline"
	"github.com/overkazaf/cap/internal/sign"
	"github.com/overkazaf/cap/internal/types"
)

// ==================== Open API Gateway ====================

func (a *App) ensureGatewayManager() (*gateway.Manager, error) {
	a.mu.Lock()
	mgr := a.gatewayMgr
	capDir := a.certDir
	a.mu.Unlock()

	if mgr != nil {
		return mgr, nil
	}
	created, err := gateway.NewManager(capDir)
	if err != nil {
		return nil, err
	}
	if a.events != nil {
		created.SetCallbacks(
			func(rec gateway.InvocationRecord) {
				a.events.Emit(EventGatewayInvoke, rec)
			},
			func(st gateway.GatewayStatus) {
				a.events.Emit(EventGatewayStatus, st)
			},
		)
	}
	a.mu.Lock()
	if a.gatewayMgr == nil {
		a.gatewayMgr = created
	}
	mgr = a.gatewayMgr
	a.mu.Unlock()
	return mgr, nil
}

// GetGatewayStatus returns live gateway server state, traffic telemetry, and pool counts.
func (a *App) GetGatewayStatus() gateway.GatewayStats {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return gateway.GatewayStats{}
	}
	return mgr.Stats()
}

// GetGatewayConfig returns the current Open API Gateway runtime configuration.
func (a *App) GetGatewayConfig() gateway.GatewayConfig {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return gateway.GatewayConfig{ListenAddr: gateway.DefaultListenAddr}
	}
	return mgr.GetConfig()
}

// UpdateGatewayConfig persists updated Open API Gateway settings.
func (a *App) UpdateGatewayConfig(cfg gateway.GatewayConfig) (gateway.GatewayConfig, error) {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return gateway.GatewayConfig{}, err
	}
	if err := mgr.UpdateConfig(cfg); err != nil {
		return mgr.GetConfig(), err
	}
	updated := mgr.GetConfig()
	if updated.ListenAddr != "" {
		a.mu.Lock()
		if a.settings == nil {
			a.settings = make(map[string]string)
		}
		a.settings["gateway_addr"] = updated.ListenAddr
		certDir := a.certDir
		snapshot := make(map[string]string, len(a.settings))
		for k, v := range a.settings {
			snapshot[k] = v
		}
		a.mu.Unlock()
		if certDir != "" {
			_ = saveSettings(filepath.Join(certDir, "settings.json"), snapshot)
		}
	}
	return updated, nil
}

// StartGateway starts the embedded Open API Gateway HTTP server on listenAddr
// (defaulting to configured listen address if empty).
func (a *App) StartGateway(listenAddr string) (gateway.GatewayStats, error) {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return gateway.GatewayStats{}, err
	}
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		addr = strings.TrimSpace(mgr.GetConfig().ListenAddr)
	}
	if addr == "" {
		addr = strings.TrimSpace(a.GetSetting("gateway_addr"))
	}
	if err := mgr.Start(addr); err != nil {
		return mgr.Stats(), err
	}
	return mgr.Stats(), nil
}

// StopGateway gracefully stops the embedded Open API Gateway HTTP server.
func (a *App) StopGateway() (gateway.GatewayStats, error) {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return gateway.GatewayStats{}, err
	}
	stopErr := mgr.Stop()
	return mgr.Stats(), stopErr
}

// GetGatewayOpenAPI returns the pretty-printed OpenAPI 3.0.3 JSON spec for enabled routes.
func (a *App) GetGatewayOpenAPI() (string, error) {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return "", err
	}
	raw, err := mgr.OpenAPISpecJSON()
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// ==================== Proxy IP Pool ====================

// ListGatewayProxies returns all configured proxy pool nodes.
func (a *App) ListGatewayProxies() []gateway.ProxyNode {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return []gateway.ProxyNode{}
	}
	return mgr.ListProxies()
}

// GetProxyPoolConfig returns the current proxy pool rotation and provider config.
func (a *App) GetProxyPoolConfig() gateway.ProxyPoolConfig {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return gateway.ProxyPoolConfig{Strategy: gateway.StrategyRoundRobin}
	}
	return mgr.GetProxyConfig()
}

// UpdateProxyPoolConfig updates and persists proxy pool configuration.
func (a *App) UpdateProxyPoolConfig(cfg gateway.ProxyPoolConfig) error {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return err
	}
	return mgr.UpdateProxyConfig(cfg)
}

// SaveGatewayProxy creates or updates a proxy node in the pool.
func (a *App) SaveGatewayProxy(node gateway.ProxyNode) (*gateway.ProxyNode, error) {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return nil, err
	}
	return mgr.SaveProxy(node)
}

// BulkImportGatewayProxies parses newline/comma/semicolon-separated proxy lines,
// applies optional defaultScheme, region, and tags, and saves them into the proxy pool.
func (a *App) BulkImportGatewayProxies(rawLines, defaultScheme, region string, tags []string) (int, error) {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return 0, err
	}
	scheme := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(defaultScheme), "://"))
	if scheme != "" {
		switch scheme {
		case "http", "https", "socks5", "socks5h":
		default:
			return 0, fmt.Errorf("unsupported default proxy scheme %q (expected http, https, socks5, or socks5h)", defaultScheme)
		}
	}
	region = strings.TrimSpace(region)

	// Parse token-by-token so we know whether each entry explicitly specified a scheme.
	lines := strings.FieldsFunc(rawLines, func(r rune) bool {
		return r == '\n' || r == '\r'
	})
	imported := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		var entries []string
		if strings.Contains(line, "://") {
			entries = []string{line}
		} else {
			entries = strings.FieldsFunc(line, func(r rune) bool {
				return r == ',' || r == ';'
			})
		}
		for _, entry := range entries {
			tok := strings.TrimSpace(entry)
			if tok == "" {
				continue
			}
			parsed := gateway.ParseProxyLines(tok)
			for _, node := range parsed {
				if scheme != "" && !strings.Contains(tok, "://") && strings.HasPrefix(node.URL, "http://") {
					node.URL = scheme + "://" + strings.TrimPrefix(node.URL, "http://")
				}
				if region != "" && node.Region == "" {
					node.Region = region
				}
				if len(tags) > 0 {
					node.Tags = append(node.Tags, tags...)
				}
				node.Enabled = true
				if _, saveErr := mgr.SaveProxy(node); saveErr != nil {
					return imported, saveErr
				}
				imported++
			}
		}
	}
	return imported, nil
}

// DeleteGatewayProxy deletes a proxy node from the pool by ID.
func (a *App) DeleteGatewayProxy(id string) error {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return err
	}
	return mgr.DeleteProxy(id)
}

// CheckGatewayProxies probes all enabled proxies concurrently and returns updated node states.
func (a *App) CheckGatewayProxies() []gateway.ProxyNode {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return []gateway.ProxyNode{}
	}
	return mgr.CheckAllProxies(context.Background(), "")
}

// FetchGatewayProxiesFromProvider fetches proxy nodes from an external HTTP provider API
// and persists them into the pool, returning the number of newly added proxies.
func (a *App) FetchGatewayProxiesFromProvider(providerURL, format, jsonPath string) (int, error) {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return 0, err
	}
	providerURL = strings.TrimSpace(providerURL)
	format = strings.TrimSpace(format)
	jsonPath = strings.TrimSpace(jsonPath)
	if providerURL != "" {
		added, _, err := mgr.ProxyPool().FetchFromProviderURL(context.Background(), providerURL, format, jsonPath)
		if err != nil {
			return 0, err
		}
		cfg := mgr.GetProxyConfig()
		cfg.ProviderURL = providerURL
		cfg.ProviderFormat = format
		cfg.ProviderJSONPath = jsonPath
		_ = mgr.UpdateProxyConfig(cfg)
		return added, nil
	}
	added, _, err := mgr.FetchProxiesFromProvider(context.Background())
	return added, err
}

// ==================== Device Pool ====================

// ListGatewayDevices returns all virtual and physical device profiles.
func (a *App) ListGatewayDevices() []gateway.DeviceProfile {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return []gateway.DeviceProfile{}
	}
	return mgr.ListDevices()
}

// ListGatewayDevicePresets returns curated virtual Android device presets.
func (a *App) ListGatewayDevicePresets() []gateway.DevicePreset {
	return gateway.BuiltinDevicePresets()
}

// CreateGatewayDeviceFromPreset instantiates and persists a virtual device from presetID.
func (a *App) CreateGatewayDeviceFromPreset(presetID, customName string) (*gateway.DeviceProfile, error) {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return nil, err
	}
	return mgr.CreateDeviceFromPreset(presetID, customName, nil)
}

// SyncGatewayADBDevices discovers connected physical ADB devices and upserts them into the pool.
func (a *App) SyncGatewayADBDevices() ([]gateway.DeviceProfile, error) {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return nil, err
	}
	return mgr.SyncADBDevices(context.Background())
}

// SaveGatewayDevice creates or updates a device profile.
func (a *App) SaveGatewayDevice(dev gateway.DeviceProfile) (*gateway.DeviceProfile, error) {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return nil, err
	}
	return mgr.SaveDevice(dev)
}

// DeleteGatewayDevice removes a device profile by ID.
func (a *App) DeleteGatewayDevice(id string) error {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return err
	}
	return mgr.DeleteDevice(id)
}

// ==================== Signer Providers ====================

// ListGatewaySigners returns all configured signer providers.
func (a *App) ListGatewaySigners() []gateway.SignerProvider {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return []gateway.SignerProvider{}
	}
	return mgr.ListSigners()
}

// SaveGatewaySigner validates and persists a signer provider.
func (a *App) SaveGatewaySigner(s gateway.SignerProvider) (*gateway.SignerProvider, error) {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return nil, err
	}
	return mgr.SaveSigner(s)
}

// DeleteGatewaySigner removes a signer provider by ID.
func (a *App) DeleteGatewaySigner(id string) error {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return err
	}
	return mgr.DeleteSigner(id)
}

// TestGatewaySigner validates and executes a signer provider (including unsaved/disabled drafts)
// against sampleInput.
func (a *App) TestGatewaySigner(s gateway.SignerProvider, sampleInput gateway.SignerInput) (*gateway.SignerOutput, error) {
	if err := gateway.ValidateSigner(&s); err != nil {
		return nil, err
	}
	s.Enabled = true
	if mgr, err := a.ensureGatewayManager(); err == nil && mgr.SignerExecutor() != nil {
		return mgr.SignerExecutor().Execute(context.Background(), &s, sampleInput)
	}
	return gateway.ExecuteSigner(context.Background(), &s, sampleInput)
}

// ==================== Service Routes & Telemetry ====================

// ListGatewayRoutes returns all configured service routes.
func (a *App) ListGatewayRoutes() []gateway.ServiceRoute {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return []gateway.ServiceRoute{}
	}
	return mgr.ListRoutes()
}

// SaveGatewayRoute validates and persists a service route.
func (a *App) SaveGatewayRoute(r gateway.ServiceRoute) (*gateway.ServiceRoute, error) {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return nil, err
	}
	return mgr.SaveRoute(r)
}

// DeleteGatewayRoute removes a service route by ID.
func (a *App) DeleteGatewayRoute(id string) error {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return err
	}
	return mgr.DeleteRoute(id)
}

// PublishFlowToGateway loads a captured flow from the store and publishes it as a ServiceRoute.
func (a *App) PublishFlowToGateway(flowID, slug, name string) (*gateway.ServiceRoute, error) {
	if a.store == nil {
		return nil, fmt.Errorf("flow store unavailable")
	}
	flowID = strings.TrimSpace(flowID)
	if flowID == "" {
		return nil, fmt.Errorf("flow ID is required")
	}
	f, err := a.store.GetFlow(flowID)
	if err != nil {
		return nil, err
	}
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return nil, err
	}
	return mgr.PublishFlowAsRoute(f, slug, name)
}

// ==================== Guided Restoration-First Gateway Publishing ====================

// GatewayDetectedSigParam describes a signature, anti-replay, or crypto parameter
// detected on a captured flow before publishing to the Open API Gateway.
type GatewayDetectedSigParam struct {
	Name     string `json:"name"`
	Location string `json:"location"` // "query" | "header" | "body"
	Sample   string `json:"sample"`
	Reason   string `json:"reason"`
}

// GatewaySuggestedDynamicParam describes a candidate business parameter on a
// captured flow that can be parameterized as {{input.<name>}}.
type GatewaySuggestedDynamicParam struct {
	Name            string `json:"name"`
	Location        string `json:"location"` // "query" | "body"
	Sample          string `json:"sample"`
	SelectedDefault bool   `json:"selected_default"`
}

// GatewaySignerSummary is a concise view of an existing gateway SignerProvider.
type GatewaySignerSummary struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Kind         string `json:"kind"`
	Runtime      string `json:"runtime,omitempty"`
	InjectTarget string `json:"inject_target,omitempty"`
	TargetField  string `json:"target_field,omitempty"`
	Enabled      bool   `json:"enabled"`
}

// GatewayWorkspaceScript describes a candidate local signer script discovered
// under the active workspace's scripts/ or deploy/ subdirectories.
type GatewayWorkspaceScript struct {
	RelPath string `json:"rel_path"`
	Name    string `json:"name"`
	Engine  string `json:"engine"` // "python" | "node" | "shell"
	Size    int64  `json:"size"`
}

// GatewayPublishAssessment summarizes a captured flow's signature requirements,
// dynamic input parameterization candidates, available signers, and workspace scripts.
type GatewayPublishAssessment struct {
	FlowID                 string                         `json:"flow_id"`
	CaseID                 string                         `json:"case_id,omitempty"`
	Method                 string                         `json:"method"`
	URL                    string                         `json:"url"`
	Host                   string                         `json:"host"`
	Path                   string                         `json:"path"`
	Status                 int                            `json:"status"`
	RequiresRestoration    bool                           `json:"requires_restoration"`
	DetectedSigParams      []GatewayDetectedSigParam      `json:"detected_sig_params"`
	SuggestedDynamicParams []GatewaySuggestedDynamicParam `json:"suggested_dynamic_params"`
	ExistingSigners        []GatewaySignerSummary         `json:"existing_signers"`
	WorkspaceScripts       []GatewayWorkspaceScript       `json:"workspace_scripts"`
	SuggestedSlug          string                         `json:"suggested_slug"`
	SuggestedName          string                         `json:"suggested_name"`
	HasActiveAI            bool                           `json:"has_active_ai"`
	GatewayRunning         bool                           `json:"gateway_running"`
	GatewayListenAddr      string                         `json:"gateway_listen_addr"`
	ExistingRouteID        string                         `json:"existing_route_id,omitempty"`
	ExistingRouteSlug      string                         `json:"existing_route_slug,omitempty"`
}

// RestoredGatewayPublishRequest orchestrates local restoration binding,
// dynamic input parameterization, gateway startup, and live replay verification.
type RestoredGatewayPublishRequest struct {
	FlowID               string            `json:"flow_id"`
	CaseID               string            `json:"case_id,omitempty"`
	Slug                 string            `json:"slug,omitempty"`
	Name                 string            `json:"name,omitempty"`
	DynamicParams        []string          `json:"dynamic_params,omitempty"`
	RestorationMode      string            `json:"restoration_mode,omitempty"` // "bind_existing_signer" | "promote_local_script" | "direct_nosig" | "draft_unrestored"
	SignerID             string            `json:"signer_id,omitempty"`
	ScriptEngine         string            `json:"script_engine,omitempty"` // "python" | "node" | "shell" | "unidbg" | "http"
	WorkspaceScriptPath  string            `json:"workspace_script_path,omitempty"`
	ScriptCode           string            `json:"script_code,omitempty"`
	EndpointURL          string            `json:"endpoint_url,omitempty"`
	SignerName           string            `json:"signer_name,omitempty"`
	TargetField          string            `json:"target_field,omitempty"`
	InjectTarget         string            `json:"inject_target,omitempty"` // "query" | "header" | "body_json"
	AllowUnrestoredDraft bool              `json:"allow_unrestored_draft,omitempty"`
	VerifyBeforePublish  bool              `json:"verify_before_publish,omitempty"`
	VerifyInputs         map[string]string `json:"verify_inputs,omitempty"`
	AutoStartGateway     bool              `json:"auto_start_gateway,omitempty"`
}

// RestoredGatewayPublishResult returns the published callable & monitorable
// route, bound signer, live verification evidence, and a runnable cURL example.
type RestoredGatewayPublishResult struct {
	Route          *gateway.ServiceRoute     `json:"route"`
	Signer         *gateway.SignerProvider   `json:"signer,omitempty"`
	EndpointURL    string                    `json:"endpoint_url"`
	GatewayRunning bool                      `json:"gateway_running"`
	VerifyResult   *gateway.TestInvokeResult `json:"verify_result,omitempty"`
	CurlExample    string                    `json:"curl_example"`
	DetectedSigCnt int                       `json:"detected_sig_count"`
}

var (
	gwSigHeaderRe = regexp.MustCompile(`(?i)^(x-)?(sign(ature)?|gorgon|argus|ladon|khronos|ss-stub|mini-wua|sgext|s-common|hmac|digest|nonce|timestamp)$|^x-[st]$`)
	gwSlugCleanRe = regexp.MustCompile(`[^a-z0-9._-]+`)
	gwStrongSigRe = regexp.MustCompile(`(?i)^(x-)?(sign(ature)?|hmac|digest|gorgon|argus|ladon|ss-stub|mini-wua|sgext|s-common)$`)
	gwTsParamRe   = regexp.MustCompile(`(?i)^(time_?stamp|ts|_t|x-khronos|x-t|clienttime)$`)
	gwNonceRe     = regexp.MustCompile(`(?i)^(x-)?nonce$`)
	gwAuthParamRe = regexp.MustCompile(`(?i)^(token|app_?key|secret)$`)
)

var gwFixedNoiseParamNames = map[string]struct{}{
	"format":    {},
	"json":      {},
	"ver":       {},
	"version":   {},
	"appid":     {},
	"srcappid":  {},
	"clientver": {},
	"platid":    {},
	"platform":  {},
	"lang":      {},
	"locale":    {},
	"os":        {},
	"osversion": {},
	"dfid":      {},
	"mid":       {},
	"uuid":      {},
	"viptype":   {},
	"vip_type":  {},
	"behavior":  {},
	"cmd":       {},
	"module":    {},
	"channel":   {},
	"from":      {},
	"source":    {},
	"callback":  {},
	"jsonp":     {},
}

// AssessFlowForGatewayPublish inspects a captured flow to determine whether it
// carries signature/anti-replay parameters that should be restored locally
// before publishing to the Open API Gateway, suggests dynamic business inputs,
// and lists available signers and local workspace scripts.
func (a *App) AssessFlowForGatewayPublish(flowID, caseID string) (*GatewayPublishAssessment, error) {
	if a.store == nil {
		return nil, fmt.Errorf("flow store unavailable")
	}
	flowID = strings.TrimSpace(flowID)
	if flowID == "" {
		return nil, fmt.Errorf("flow ID is required")
	}
	flow, err := a.store.GetFlow(flowID)
	if err != nil {
		return nil, fmt.Errorf("flow %q not found: %w", flowID, err)
	}
	if flow == nil {
		return nil, fmt.Errorf("flow %q not found", flowID)
	}
	gwMgr, err := a.ensureGatewayManager()
	if err != nil {
		return nil, err
	}

	resolvedCaseID := a.resolveGatewayCaseID(caseID)
	detectedSigs := detectGatewayFlowSigParams(flow)
	suggestedDyn := suggestGatewayDynamicParams(flow, detectedSigs)

	rawSigners := gwMgr.ListSigners()
	existingSigners := make([]GatewaySignerSummary, 0, len(rawSigners))
	for _, s := range rawSigners {
		existingSigners = append(existingSigners, GatewaySignerSummary{
			ID:           s.ID,
			Name:         s.Name,
			Kind:         s.Kind,
			Runtime:      s.Runtime,
			InjectTarget: s.InjectTarget,
			TargetField:  s.InjectField,
			Enabled:      s.Enabled,
		})
	}

	workspaceScripts := a.listGatewayWorkspaceScripts(resolvedCaseID)
	suggestedSlug, suggestedName := deriveGatewayFlowIdentity(flow)

	existingRouteID := ""
	existingRouteSlug := ""
	for _, r := range gwMgr.ListRoutes() {
		if r.SourceFlowID == flow.ID {
			existingRouteID = r.ID
			existingRouteSlug = r.Slug
			if r.Slug != "" {
				suggestedSlug = r.Slug
			}
			if r.Name != "" {
				suggestedName = r.Name
			}
			break
		}
	}

	method := strings.ToUpper(strings.TrimSpace(flow.Method))
	if method == "" {
		method = http.MethodGet
	}

	listenAddr := strings.TrimSpace(gwMgr.ListenAddr())
	if listenAddr == "" {
		listenAddr = gateway.DefaultListenAddr
	}

	return &GatewayPublishAssessment{
		FlowID:                 flow.ID,
		CaseID:                 resolvedCaseID,
		Method:                 method,
		URL:                    flow.URL,
		Host:                   flow.Host,
		Path:                   flow.Path,
		Status:                 flow.Status,
		RequiresRestoration:    len(detectedSigs) > 0,
		DetectedSigParams:      detectedSigs,
		SuggestedDynamicParams: suggestedDyn,
		ExistingSigners:        existingSigners,
		WorkspaceScripts:       workspaceScripts,
		SuggestedSlug:          suggestedSlug,
		SuggestedName:          suggestedName,
		HasActiveAI:            a.hasActiveAIProfile(),
		GatewayRunning:         gwMgr.IsRunning(),
		GatewayListenAddr:      listenAddr,
		ExistingRouteID:        existingRouteID,
		ExistingRouteSlug:      existingRouteSlug,
	}, nil
}

// PublishRestoredFlowToGateway enforces restoration-first publishing:
// binds an existing signer or promotes a local script/HTTP/Unidbg signer,
// parameterizes dynamic business inputs ({{input.<name>}}), attaches the route
// to the active workspace, optionally starts the gateway server, and executes
// live replay verification against the upstream endpoint.
func (a *App) PublishRestoredFlowToGateway(req RestoredGatewayPublishRequest) (*RestoredGatewayPublishResult, error) {
	if a.store == nil {
		return nil, fmt.Errorf("flow store unavailable")
	}
	flowID := strings.TrimSpace(req.FlowID)
	if flowID == "" {
		return nil, fmt.Errorf("flow_id is required")
	}
	flow, err := a.store.GetFlow(flowID)
	if err != nil {
		return nil, fmt.Errorf("flow %q not found: %w", flowID, err)
	}
	if flow == nil {
		return nil, fmt.Errorf("flow %q not found", flowID)
	}

	gwMgr, err := a.ensureGatewayManager()
	if err != nil {
		return nil, err
	}

	resolvedCaseID := a.resolveGatewayCaseID(req.CaseID)
	detectedSigs := detectGatewayFlowSigParams(flow)
	detectedSigNames := make([]string, 0, len(detectedSigs))
	for _, s := range detectedSigs {
		detectedSigNames = append(detectedSigNames, s.Name)
	}

	mode := strings.ToLower(strings.TrimSpace(req.RestorationMode))
	if mode == "" {
		switch {
		case strings.TrimSpace(req.SignerID) != "":
			mode = "bind_existing_signer"
		case strings.TrimSpace(req.WorkspaceScriptPath) != "" ||
			strings.TrimSpace(req.ScriptCode) != "" ||
			strings.TrimSpace(req.EndpointURL) != "":
			mode = "promote_local_script"
		case len(detectedSigs) == 0:
			mode = gateway.RestorationModeDirectNoSig
		default:
			mode = gateway.RestorationModeDraftUnrestored
		}
	}

	// Safety guard: never silently publish an unrestored signed flow unless
	// the caller explicitly acknowledges draft mode.
	if len(detectedSigs) > 0 && mode != "bind_existing_signer" && mode != "promote_local_script" {
		if !req.AllowUnrestoredDraft {
			return nil, fmt.Errorf(
				"detected %d signature parameter(s) (%s): restore the signature algorithm locally (bind an existing signer or promote a local script/Unidbg/HTTP signer) before publishing, or set allow_unrestored_draft=true to save a static draft route",
				len(detectedSigNames),
				strings.Join(detectedSigNames, ", "),
			)
		}
		mode = gateway.RestorationModeDraftUnrestored
	}

	var (
		boundSigner     *gateway.SignerProvider
		routeMode       string
		suggestedSlug, _ = deriveGatewayFlowIdentity(flow)
	)
	targetSlug := strings.TrimSpace(req.Slug)
	if targetSlug == "" {
		targetSlug = suggestedSlug
	}

	switch mode {
	case "bind_existing_signer":
		signerID := strings.TrimSpace(req.SignerID)
		if signerID == "" {
			return nil, fmt.Errorf("signer_id is required when restoration_mode is bind_existing_signer")
		}
		existing, ok := gwMgr.GetSigner(signerID)
		if !ok || existing == nil {
			return nil, fmt.Errorf("signer %q not found", signerID)
		}
		boundSigner = existing
		routeMode = gateway.RestorationModeRestoredSigner

	case "promote_local_script":
		promoted, pErr := a.promoteLocalSignerForPublish(resolvedCaseID, targetSlug, req, detectedSigs, gwMgr)
		if pErr != nil {
			return nil, pErr
		}
		boundSigner = promoted
		routeMode = gateway.RestorationModeRestoredSigner

	case gateway.RestorationModeDirectNoSig:
		routeMode = gateway.RestorationModeDirectNoSig

	case gateway.RestorationModeDraftUnrestored:
		routeMode = gateway.RestorationModeDraftUnrestored

	default:
		return nil, fmt.Errorf("unsupported restoration_mode %q", req.RestorationMode)
	}

	signerID := ""
	if boundSigner != nil {
		signerID = boundSigner.ID
	}

	route, err := gwMgr.PublishFlowAsRouteWithOptions(flow, gateway.PublishFlowOptions{
		Slug:              targetSlug,
		Name:              strings.TrimSpace(req.Name),
		SignerID:          signerID,
		DynamicParams:     req.DynamicParams,
		DetectedSigParams: detectedSigNames,
		RestorationMode:   routeMode,
		OverwriteBySlug:   true,
	})
	if err != nil {
		return nil, fmt.Errorf("publish route: %w", err)
	}

	// Attach route & domain to the active workspace (when a workspace resolves).
	if resolvedCaseID != "" {
		if notesMgr, nErr := a.ensureNotesManager(); nErr == nil && notesMgr != nil {
			if updated, lErr := notesMgr.LinkCaseGatewayRoute(resolvedCaseID, route.Slug); lErr == nil && updated != nil {
				a.syncWorkspaceManifestIfExists(updated)
			}
			host := strings.TrimSpace(flow.Host)
			if host == "" {
				host = strings.TrimSpace(flow.URL)
			}
			if host != "" {
				if updated, dErr := notesMgr.AddCaseScopedDomains(resolvedCaseID, host); dErr == nil && updated != nil {
					a.syncWorkspaceManifestIfExists(updated)
				}
			}
		}
	}

	// Auto-start embedded gateway server so /gw/<slug> is immediately callable.
	if req.AutoStartGateway && !gwMgr.IsRunning() {
		addr := strings.TrimSpace(gwMgr.GetConfig().ListenAddr)
		if addr == "" {
			addr = strings.TrimSpace(a.GetSetting("gateway_addr"))
		}
		if startErr := gwMgr.Start(addr); startErr != nil {
			return nil, fmt.Errorf("auto-start gateway: %w", startErr)
		}
	}

	// Build verification input defaulting missing dynamic params to captured flow samples.
	verifyInputs := collectFlowParamSamples(flow)
	for k, v := range req.VerifyInputs {
		if cleanKey := strings.TrimSpace(k); cleanKey != "" {
			verifyInputs[cleanKey] = v
		}
	}
	effectiveInputs := make(map[string]string)
	for _, dp := range route.DynamicParams {
		if v, ok := verifyInputs[dp]; ok {
			effectiveInputs[dp] = v
		}
	}
	for k, v := range req.VerifyInputs {
		if cleanKey := strings.TrimSpace(k); cleanKey != "" {
			effectiveInputs[cleanKey] = v
		}
	}

	var verifyResult *gateway.TestInvokeResult
	if req.VerifyBeforePublish {
		res, _ := gwMgr.InvokeRoute(context.Background(), route.Slug, gateway.TestInvokeRequest{
			RouteSlug:   route.Slug,
			Input:       effectiveInputs,
			BypassCache: true,
		})
		verifyResult = res
		if res != nil && res.Status >= 200 && res.Status < 300 {
			route.VerifiedAt = time.Now().UTC().Format(time.RFC3339)
			route.VerifiedStatus = res.Status
			if saved, sErr := gwMgr.SaveRoute(*route); sErr == nil && saved != nil {
				route = saved
			}
		}
	}

	endpointURL := formatGatewayEndpointURL(gwMgr.ListenAddr(), route.Slug)
	curlExample := buildGatewayCurlExample(route, endpointURL, effectiveInputs, gwMgr.GetConfig().RequireAuth)

	verifyStatus := "skipped"
	pubSeverity := notify.SeveritySuccess
	if verifyResult != nil {
		if verifyResult.Status >= 200 && verifyResult.Status < 300 {
			verifyStatus = fmt.Sprintf("passed (HTTP %d)", verifyResult.Status)
		} else if verifyResult.Error != "" {
			verifyStatus = fmt.Sprintf("failed (%s)", verifyResult.Error)
			pubSeverity = notify.SeverityWarning
		} else {
			verifyStatus = fmt.Sprintf("HTTP %d", verifyResult.Status)
			pubSeverity = notify.SeverityWarning
		}
	}
	a.NotifyTaskEvent(notify.TaskEvent{
		Event:     notify.EventGatewayPublish,
		Severity:  pubSeverity,
		Title:     fmt.Sprintf("Gateway Route Published: /gw/%s", route.Slug),
		Summary:   fmt.Sprintf("Endpoint %s is published (%s, verify: %s).", endpointURL, route.RestorationMode, verifyStatus),
		Workspace: resolvedCaseID,
		Fields: map[string]string{
			"slug":         route.Slug,
			"endpoint":     endpointURL,
			"verification": verifyStatus,
			"mode":         route.RestorationMode,
		},
	})

	return &RestoredGatewayPublishResult{
		Route:          route,
		Signer:         boundSigner,
		EndpointURL:    endpointURL,
		GatewayRunning: gwMgr.IsRunning(),
		VerifyResult:   verifyResult,
		CurlExample:    curlExample,
		DetectedSigCnt: len(detectedSigs),
	}, nil
}

func (a *App) promoteLocalSignerForPublish(
	caseID, targetSlug string,
	req RestoredGatewayPublishRequest,
	detectedSigs []GatewayDetectedSigParam,
	gwMgr *gateway.Manager,
) (*gateway.SignerProvider, error) {
	engine := strings.ToLower(strings.TrimSpace(req.ScriptEngine))
	scriptCode := req.ScriptCode
	endpointURL := strings.TrimSpace(req.EndpointURL)
	wsRelPath := strings.TrimSpace(req.WorkspaceScriptPath)

	if strings.TrimSpace(scriptCode) == "" && wsRelPath != "" {
		if caseID == "" {
			return nil, fmt.Errorf("workspace_script_path requires an active workspace (case_id)")
		}
		wsDir, wsErr := a.workspaceDirForCase(caseID)
		if wsErr != nil {
			return nil, fmt.Errorf("resolve workspace for script: %w", wsErr)
		}
		relCandidate := normalizeWorkspaceRelHint(wsRelPath, wsDir, caseID)
		absPath, relSlash, resErr := resolveWorkspacePath(wsDir, relCandidate, false)
		if resErr != nil {
			return nil, fmt.Errorf("invalid workspace_script_path %q: %w", wsRelPath, resErr)
		}
		fi, statErr := os.Lstat(absPath)
		if statErr != nil {
			return nil, fmt.Errorf("stat workspace script %q: %w", relSlash, statErr)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("workspace script %q must not be a symlink", relSlash)
		}
		if fi.IsDir() || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("workspace script %q is not a regular file", relSlash)
		}
		rawBytes, truncated, readErr := readBoundedFile(absPath, maxWorkspaceWriteBytes)
		if readErr != nil {
			return nil, fmt.Errorf("read workspace script %q: %w", relSlash, readErr)
		}
		if truncated {
			return nil, fmt.Errorf("workspace script %q exceeds %d-byte cap", relSlash, maxWorkspaceWriteBytes)
		}
		scriptCode = string(rawBytes)
		if engine == "" {
			engine = scriptEngineFromExt(filepath.Ext(absPath))
		}
	}

	if engine == "" {
		if endpointURL != "" {
			engine = pipeline.EngineHTTP
		} else {
			engine = pipeline.EnginePython
		}
	}

	injectTarget := strings.ToLower(strings.TrimSpace(req.InjectTarget))
	if injectTarget == "" {
		if len(detectedSigs) > 0 {
			switch detectedSigs[0].Location {
			case "header":
				injectTarget = gateway.InjectTargetHeader
			case "body":
				injectTarget = gateway.InjectTargetBodyJSON
			default:
				injectTarget = gateway.InjectTargetQuery
			}
		} else {
			injectTarget = gateway.InjectTargetQuery
		}
	}
	switch injectTarget {
	case gateway.InjectTargetQuery, gateway.InjectTargetHeader, gateway.InjectTargetBodyJSON:
	default:
		return nil, fmt.Errorf("unsupported inject_target %q (expected query, header, or body_json)", req.InjectTarget)
	}

	targetField := strings.TrimSpace(req.TargetField)
	if targetField == "" {
		if len(detectedSigs) > 0 {
			targetField = detectedSigs[0].Name
		} else if injectTarget == gateway.InjectTargetHeader {
			targetField = "X-Sign"
		} else {
			targetField = "sign"
		}
	}

	signerName := strings.TrimSpace(req.SignerName)
	if signerName == "" {
		base := strings.TrimSpace(targetSlug)
		if base == "" {
			base = "restored"
		}
		signerName = base + "-signer"
	}

	// Register via pipelineMgr.PromoteToSigner so scripts persist atomically
	// under <gatewayDir>/scripts/ (0600) and pipeline/case state stays synced.
	if pipelineMgr, pErr := a.ensurePipelineManager(); pErr == nil && pipelineMgr != nil {
		promoteReq := pipeline.PromoteSignerRequest{
			CaseID:      caseID,
			SignerName:  signerName,
			Engine:      engine,
			ScriptCode:  scriptCode,
			EndpointURL: endpointURL,
		}
		if injectTarget == gateway.InjectTargetHeader {
			promoteReq.TargetHeader = targetField
		}
		promoteRes, err := pipelineMgr.PromoteToSigner(context.Background(), promoteReq)
		if err != nil {
			return nil, err
		}
		saved, ok := gwMgr.GetSigner(promoteRes.SignerID)
		if !ok || saved == nil {
			return nil, fmt.Errorf("promoted signer %q not found after save", promoteRes.SignerID)
		}
		if saved.InjectTarget != injectTarget || saved.InjectField != targetField {
			saved.InjectTarget = injectTarget
			saved.InjectField = targetField
			updated, sErr := gwMgr.SaveSigner(*saved)
			if sErr != nil {
				return nil, fmt.Errorf("update signer inject target: %w", sErr)
			}
			return updated, nil
		}
		return saved, nil
	}

	// Direct fallback when pipeline manager is unavailable.
	provider := gateway.SignerProvider{
		Name:         signerName,
		Enabled:      true,
		InjectTarget: injectTarget,
		InjectField:  targetField,
	}
	for _, existing := range gwMgr.ListSigners() {
		if strings.EqualFold(existing.Name, signerName) {
			provider.ID = existing.ID
			break
		}
	}
	switch engine {
	case pipeline.EngineHTTP:
		provider.Kind = gateway.SignerKindHTTP
		provider.EndpointURL = endpointURL
	case pipeline.EngineUnidbg:
		if endpointURL != "" {
			provider.Kind = gateway.SignerKindUnidbgHTTP
			provider.EndpointURL = endpointURL
		} else {
			provider.Kind = gateway.SignerKindScript
			provider.Runtime = "sh"
			provider.ScriptCode = scriptCode
		}
	case pipeline.EngineNode:
		provider.Kind = gateway.SignerKindScript
		provider.Runtime = "node"
		provider.ScriptCode = scriptCode
	case pipeline.EngineShell:
		provider.Kind = gateway.SignerKindScript
		provider.Runtime = "sh"
		provider.ScriptCode = scriptCode
	default:
		provider.Kind = gateway.SignerKindScript
		provider.Runtime = "python3"
		provider.ScriptCode = scriptCode
	}
	return gwMgr.SaveSigner(provider)
}

func (a *App) resolveGatewayCaseID(caseID string) string {
	clean := strings.TrimSpace(caseID)
	if clean != "" {
		return clean
	}
	if notesMgr, err := a.ensureNotesManager(); err == nil && notesMgr != nil {
		if active := notesMgr.GetActiveCase(); active != nil {
			return strings.TrimSpace(active.ID)
		}
	}
	return ""
}

func (a *App) hasActiveAIProfile() bool {
	aiMgr, err := a.ensureAIManager()
	if err != nil || aiMgr == nil {
		return false
	}
	cfg := aiMgr.GetPublicConfig()
	if strings.TrimSpace(cfg.ActiveProfileID) == "" {
		return false
	}
	for _, p := range cfg.Profiles {
		if p.ID == cfg.ActiveProfileID && p.Enabled {
			return true
		}
	}
	return false
}

func (a *App) listGatewayWorkspaceScripts(caseID string) []GatewayWorkspaceScript {
	out := []GatewayWorkspaceScript{}
	cleanID := strings.TrimSpace(caseID)
	if cleanID == "" {
		return out
	}
	wsDir, err := a.workspaceDirForCase(cleanID)
	if err != nil {
		return out
	}
	realRoot, err := filepath.EvalSymlinks(wsDir)
	if err != nil {
		return out
	}

	const (
		maxDepth = 3
		maxFiles = 64
	)

	seen := make(map[string]struct{})
	for _, sub := range []string{"scripts", "deploy"} {
		subDir := filepath.Join(realRoot, sub)
		fi, lerr := os.Lstat(subDir)
		if lerr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			continue
		}
		_ = filepath.WalkDir(subDir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if len(out) >= maxFiles {
				return fs.SkipAll
			}
			if d.Type()&os.ModeSymlink != 0 {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			relFromSub, rErr := filepath.Rel(subDir, path)
			if rErr != nil {
				return nil
			}
			depth := 0
			if relFromSub != "." {
				depth = strings.Count(filepath.ToSlash(relFromSub), "/") + 1
			}
			if d.IsDir() {
				if depth > maxDepth {
					return filepath.SkipDir
				}
				return nil
			}
			if depth > maxDepth {
				return nil
			}
			engine := scriptEngineFromExt(filepath.Ext(d.Name()))
			if engine == "" {
				return nil
			}
			realPath, eErr := filepath.EvalSymlinks(path)
			if eErr != nil || ensureStrictSubpath(realRoot, realPath) != nil {
				return nil
			}
			relFromRoot, relErr := filepath.Rel(realRoot, realPath)
			if relErr != nil {
				return nil
			}
			relSlash := filepath.ToSlash(relFromRoot)
			if strings.HasPrefix(relSlash, "..") || filepath.IsAbs(relSlash) {
				return nil
			}
			if _, dup := seen[relSlash]; dup {
				return nil
			}
			seen[relSlash] = struct{}{}
			var size int64
			if info, iErr := d.Info(); iErr == nil {
				size = info.Size()
			}
			out = append(out, GatewayWorkspaceScript{
				RelPath: relSlash,
				Name:    d.Name(),
				Engine:  engine,
				Size:    size,
			})
			return nil
		})
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].RelPath < out[j].RelPath
	})
	return out
}

func scriptEngineFromExt(ext string) string {
	switch strings.ToLower(strings.TrimSpace(ext)) {
	case ".py":
		return pipeline.EnginePython
	case ".js", ".mjs", ".cjs":
		return pipeline.EngineNode
	case ".sh":
		return pipeline.EngineShell
	default:
		return ""
	}
}

func detectGatewayFlowSigParams(flow *types.Flow) []GatewayDetectedSigParam {
	if flow == nil {
		return []GatewayDetectedSigParam{}
	}

	queryParams := make(map[string]string)
	if u, err := url.Parse(strings.TrimSpace(flow.URL)); err == nil {
		for k, vals := range u.Query() {
			if len(vals) > 0 {
				queryParams[k] = vals[0]
			} else {
				queryParams[k] = ""
			}
		}
	}
	bodyParams := extractFlowBodyScalarParams(flow.ReqBody)

	analysisByName := make(map[string]sign.Analysis)
	for _, an := range sign.AnalyzeSingle(flow) {
		analysisByName[strings.ToLower(an.ParamName)] = an
	}

	// Collect candidate names from agent.DetectSignParams + flow.SignParams.
	candNames := make([]string, 0)
	candSeen := make(map[string]struct{})
	addCand := func(name string) {
		n := strings.TrimSpace(name)
		if n == "" {
			return
		}
		low := strings.ToLower(n)
		if _, ok := candSeen[low]; ok {
			return
		}
		candSeen[low] = struct{}{}
		candNames = append(candNames, n)
	}
	for _, n := range agent.DetectSignParams(flow) {
		addCand(n)
	}
	for _, n := range flow.SignParams {
		addCand(n)
	}

	results := make([]GatewayDetectedSigParam, 0, len(candNames))
	seenLocKey := make(map[string]struct{})
	appendSig := func(item GatewayDetectedSigParam) {
		key := item.Location + ":" + strings.ToLower(item.Name)
		if _, exists := seenLocKey[key]; exists {
			return
		}
		seenLocKey[key] = struct{}{}
		results = append(results, item)
	}

	for _, name := range candNames {
		loc := "query"
		sample := ""
		if v, ok := queryParams[name]; ok {
			loc = "query"
			sample = v
		} else if v, ok := bodyParams[name]; ok {
			loc = "body"
			sample = v
		} else if hk, hv, ok := findHeaderCaseInsensitive(flow.ReqHeaders, name); ok {
			loc = "header"
			name = hk
			sample = hv
		}
		appendSig(GatewayDetectedSigParam{
			Name:     name,
			Location: loc,
			Sample:   truncateSampleValue(sample, 160),
			Reason:   describeSigParamReason(name, analysisByName[strings.ToLower(name)]),
		})
	}

	// Also detect well-known signature/anti-replay headers.
	for hk, hv := range flow.ReqHeaders {
		if gwSigHeaderRe.MatchString(strings.TrimSpace(hk)) {
			appendSig(GatewayDetectedSigParam{
				Name:     hk,
				Location: "header",
				Sample:   truncateSampleValue(hv, 160),
				Reason:   describeSigParamReason(hk, analysisByName[strings.ToLower(hk)]),
			})
		}
	}

	locRank := func(loc string) int {
		switch loc {
		case "query":
			return 0
		case "header":
			return 1
		default:
			return 2
		}
	}
	sort.Slice(results, func(i, j int) bool {
		ri, rj := locRank(results[i].Location), locRank(results[j].Location)
		if ri != rj {
			return ri < rj
		}
		return strings.ToLower(results[i].Name) < strings.ToLower(results[j].Name)
	})
	return results
}

func describeSigParamReason(name string, an sign.Analysis) string {
	if an.ParamName != "" && (len(an.PossibleAlgs) > 0 || an.InputGuess != "") {
		parts := []string{}
		if an.Encoding != "" && an.Encoding != "unknown" && an.Length > 0 {
			parts = append(parts, fmt.Sprintf("%s(%d)", an.Encoding, an.Length))
		}
		if len(an.PossibleAlgs) > 0 {
			parts = append(parts, strings.Join(an.PossibleAlgs, "/"))
		}
		if len(parts) > 0 {
			return strings.Join(parts, " · ")
		}
	}
	switch {
	case gwTsParamRe.MatchString(name):
		return "timestamp / anti-replay"
	case gwNonceRe.MatchString(name):
		return "nonce / anti-replay"
	case gwAuthParamRe.MatchString(name):
		return "auth token / app key"
	default:
		return "signature / digest parameter"
	}
}

func suggestGatewayDynamicParams(flow *types.Flow, detectedSigs []GatewayDetectedSigParam) []GatewaySuggestedDynamicParam {
	if flow == nil {
		return []GatewaySuggestedDynamicParam{}
	}

	sigSet := make(map[string]struct{}, len(detectedSigs))
	hasStrongSig := false
	for _, s := range detectedSigs {
		low := strings.ToLower(strings.TrimSpace(s.Name))
		sigSet[low] = struct{}{}
		if gwStrongSigRe.MatchString(low) {
			hasStrongSig = true
		}
	}

	isExcludedSig := func(name string) bool {
		low := strings.ToLower(strings.TrimSpace(name))
		if _, isSig := sigSet[low]; !isSig {
			return false
		}
		// Allow resource identifier params like "hash" to be suggested as dynamic
		// inputs when a dedicated signature param (e.g. "signature"/"sign") is also present.
		if low == "hash" && hasStrongSig {
			return false
		}
		return true
	}

	suggestions := make([]GatewaySuggestedDynamicParam, 0)
	seen := make(map[string]struct{})
	addParam := func(name, loc, sample string) {
		clean := strings.TrimSpace(name)
		if clean == "" || isExcludedSig(clean) {
			return
		}
		key := loc + ":" + clean
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		_, isNoise := gwFixedNoiseParamNames[strings.ToLower(clean)]
		suggestions = append(suggestions, GatewaySuggestedDynamicParam{
			Name:            clean,
			Location:        loc,
			Sample:          truncateSampleValue(sample, 160),
			SelectedDefault: !isNoise,
		})
	}

	if u, err := url.Parse(strings.TrimSpace(flow.URL)); err == nil {
		q := u.Query()
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			val := ""
			if vals := q[k]; len(vals) > 0 {
				val = vals[0]
			}
			addParam(k, "query", val)
		}
	}

	bodyScalars := extractFlowJSONScalarParams(flow.ReqBody)
	if len(bodyScalars) > 0 {
		keys := make([]string, 0, len(bodyScalars))
		for k := range bodyScalars {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			addParam(k, "body", bodyScalars[k])
		}
	}

	return suggestions
}

func extractFlowBodyScalarParams(body []byte) map[string]string {
	if out := extractFlowJSONScalarParams(body); len(out) > 0 {
		return out
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" || !strings.Contains(trimmed, "=") {
		return nil
	}
	vals, err := url.ParseQuery(trimmed)
	if err != nil || len(vals) == 0 {
		return nil
	}
	out := make(map[string]string, len(vals))
	for k, list := range vals {
		if len(list) > 0 {
			out[k] = list[0]
		}
	}
	return out
}

func extractFlowJSONScalarParams(body []byte) map[string]string {
	trimmed := strings.TrimSpace(string(body))
	if !strings.HasPrefix(trimmed, "{") || !strings.HasSuffix(trimmed, "}") {
		return nil
	}
	var obj map[string]any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil || len(obj) == 0 {
		return nil
	}
	out := make(map[string]string)
	for k, v := range obj {
		switch tv := v.(type) {
		case string:
			out[k] = tv
		case json.Number:
			out[k] = tv.String()
		case bool:
			out[k] = strconv.FormatBool(tv)
		}
	}
	return out
}

func collectFlowParamSamples(flow *types.Flow) map[string]string {
	out := make(map[string]string)
	if flow == nil {
		return out
	}
	if u, err := url.Parse(strings.TrimSpace(flow.URL)); err == nil {
		for k, vals := range u.Query() {
			if len(vals) > 0 {
				out[k] = vals[0]
			}
		}
	}
	for k, v := range extractFlowJSONScalarParams(flow.ReqBody) {
		if _, exists := out[k]; !exists {
			out[k] = v
		}
	}
	return out
}

func findHeaderCaseInsensitive(headers map[string]string, target string) (string, string, bool) {
	for k, v := range headers {
		if strings.EqualFold(k, target) {
			return k, v, true
		}
	}
	return "", "", false
}

func truncateSampleValue(s string, maxLen int) string {
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "…"
}

func deriveGatewayFlowIdentity(flow *types.Flow) (slug, name string) {
	method := strings.ToUpper(strings.TrimSpace(flow.Method))
	if method == "" {
		method = http.MethodGet
	}
	pathStr := strings.TrimSpace(flow.Path)
	hostStr := strings.TrimSpace(flow.Host)
	if u, err := url.Parse(strings.TrimSpace(flow.URL)); err == nil {
		if u.Path != "" {
			pathStr = u.Path
		}
		if u.Hostname() != "" {
			hostStr = u.Hostname()
		}
	}
	if pathStr == "" {
		pathStr = "/"
	}
	pathClean := strings.Trim(pathStr, "/")
	base := pathClean
	if base != "" {
		base = strings.ReplaceAll(base, "/", "-")
	} else {
		base = hostStr
	}
	slug = strings.ToLower(strings.TrimSpace(base))
	slug = gwSlugCleanRe.ReplaceAllString(slug, "-")
	slug = strings.Trim(slug, "-._")
	if slug == "" {
		slug = "api-route"
	}
	name = fmt.Sprintf("%s %s", method, pathStr)
	return slug, name
}

func formatGatewayEndpointURL(listenAddr, slug string) string {
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		addr = gateway.DefaultListenAddr
	}
	scheme := "http"
	if strings.HasPrefix(addr, "https://") {
		scheme = "https"
		addr = strings.TrimPrefix(addr, "https://")
	} else if strings.HasPrefix(addr, "http://") {
		addr = strings.TrimPrefix(addr, "http://")
	}
	if strings.HasPrefix(addr, "0.0.0.0:") {
		addr = "127.0.0.1:" + strings.TrimPrefix(addr, "0.0.0.0:")
	} else if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	} else if strings.HasPrefix(addr, "[::]:") {
		addr = "127.0.0.1:" + strings.TrimPrefix(addr, "[::]:")
	}
	return fmt.Sprintf("%s://%s/gw/%s", scheme, addr, strings.TrimPrefix(slug, "/"))
}

func buildGatewayCurlExample(route *gateway.ServiceRoute, endpointURL string, sampleInputs map[string]string, requireAuth bool) string {
	if route == nil {
		return ""
	}
	method := strings.ToUpper(strings.TrimSpace(route.UpstreamMethod))
	if method == "" {
		method = http.MethodGet
	}

	parts := []string{"curl"}
	if method != http.MethodGet {
		parts = append(parts, "-X", method)
	}
	if requireAuth {
		parts = append(parts, "-H", "'X-API-Key: <YOUR_API_KEY>'")
	}

	dynKeys := route.DynamicParams
	hasBody := strings.TrimSpace(route.BodyTemplate) != "" && (method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch)

	queryVals := url.Values{}
	bodyPayload := make(map[string]string)
	for _, k := range dynKeys {
		val := sampleInputs[k]
		if val == "" {
			val = "<" + k + ">"
		}
		if _, inQuery := route.StaticQuery[k]; inQuery || !hasBody {
			queryVals.Set(k, val)
		} else {
			bodyPayload[k] = val
		}
	}

	targetURL := endpointURL
	if len(queryVals) > 0 {
		targetURL = endpointURL + "?" + queryVals.Encode()
	}

	if hasBody && len(bodyPayload) > 0 {
		parts = append(parts, "-H", "'Content-Type: application/json'")
		rawJSON, _ := json.Marshal(bodyPayload)
		escaped := strings.ReplaceAll(string(rawJSON), "'", `'\''`)
		parts = append(parts, "-d", "'"+escaped+"'")
	}

	escapedURL := strings.ReplaceAll(targetURL, "'", `'\''`)
	parts = append(parts, "'"+escapedURL+"'")
	return strings.Join(parts, " ")
}

// TestGatewayRoute invokes a published route directly in-process and returns its envelope.
func (a *App) TestGatewayRoute(slug string, req gateway.TestInvokeRequest) (*gateway.TestInvokeResult, error) {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return nil, err
	}
	return mgr.InvokeRoute(context.Background(), slug, req)
}

// ListGatewayLogs returns recent gateway invocation records newest-first.
func (a *App) ListGatewayLogs(limit int) []gateway.InvocationRecord {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return []gateway.InvocationRecord{}
	}
	return mgr.ListLogs(limit)
}

// ClearGatewayLogs clears the in-memory gateway invocation log buffer.
func (a *App) ClearGatewayLogs() {
	if mgr, err := a.ensureGatewayManager(); err == nil {
		mgr.ClearLogs()
	}
}

// ==================== Account / Session Pool ====================

// ListGatewayAccounts returns all configured account profiles in the gateway Account Pool.
func (a *App) ListGatewayAccounts() []gateway.AccountProfile {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return []gateway.AccountProfile{}
	}
	return mgr.ListAccounts()
}

// SaveGatewayAccount validates, normalizes, and persists an AccountProfile.
func (a *App) SaveGatewayAccount(acc gateway.AccountProfile) (*gateway.AccountProfile, error) {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return nil, err
	}
	return mgr.SaveAccount(acc)
}

// DeleteGatewayAccount removes an AccountProfile by ID.
func (a *App) DeleteGatewayAccount(id string) error {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return err
	}
	return mgr.DeleteAccount(id)
}

// GetAccountPoolConfig returns the current AccountPoolConfig.
func (a *App) GetAccountPoolConfig() gateway.AccountPoolConfig {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return gateway.AccountPoolConfig{Strategy: gateway.StrategyRoundRobin}
	}
	return mgr.GetAccountConfig()
}

// UpdateAccountPoolConfig updates and persists AccountPoolConfig.
func (a *App) UpdateAccountPoolConfig(cfg gateway.AccountPoolConfig) error {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return err
	}
	return mgr.UpdateAccountConfig(cfg)
}

// MarkGatewayAccountHealthy marks an account profile active and clears prior errors/expiry.
func (a *App) MarkGatewayAccountHealthy(id string) error {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return err
	}
	return mgr.AccountPool().MarkHealthy(id)
}

// ==================== Managed Signer Worker Pool ====================

// ListGatewayWorkers returns all configured ManagedWorkerSpecs.
func (a *App) ListGatewayWorkers() []gateway.ManagedWorkerSpec {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return []gateway.ManagedWorkerSpec{}
	}
	return mgr.ListWorkers()
}

// ListGatewayWorkerStatuses returns live runtime health snapshots for all worker pools.
func (a *App) ListGatewayWorkerStatuses() []gateway.ManagedWorkerStatus {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return []gateway.ManagedWorkerStatus{}
	}
	return mgr.ListWorkerStatuses()
}

// SaveGatewayWorker validates and persists a ManagedWorkerSpec.
func (a *App) SaveGatewayWorker(spec gateway.ManagedWorkerSpec) (*gateway.ManagedWorkerSpec, error) {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return nil, err
	}
	return mgr.SaveWorker(spec)
}

// DeleteGatewayWorker stops and deletes a ManagedWorkerSpec by ID.
func (a *App) DeleteGatewayWorker(id string) error {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return err
	}
	return mgr.DeleteWorker(id)
}

// StartGatewayWorker spawns all configured instances for worker ID.
func (a *App) StartGatewayWorker(id string) error {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return err
	}
	return mgr.StartWorker(id)
}

// StopGatewayWorker cleanly stops all running instances for worker ID.
func (a *App) StopGatewayWorker(id string) error {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return err
	}
	return mgr.StopWorker(id)
}

// RestartGatewayWorker stops and restarts worker ID with its latest spec.
func (a *App) RestartGatewayWorker(id string) error {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return err
	}
	return mgr.RestartWorker(id)
}

// ==================== Resilience, Prometheus & Docker Export ====================

// GetGatewayCircuitStates returns live per-route circuit breaker snapshots.
func (a *App) GetGatewayCircuitStates() map[string]gateway.CircuitSnapshot {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return map[string]gateway.CircuitSnapshot{}
	}
	return mgr.CircuitStates()
}

// ResetGatewayCircuit resets circuit breaker state for slug (or all routes if empty).
func (a *App) ResetGatewayCircuit(slug string) error {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return err
	}
	mgr.ResetCircuit(slug)
	return nil
}

// ClearGatewayRouteCache evicts cached responses for slug (or all routes if empty).
func (a *App) ClearGatewayRouteCache(slug string) error {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return err
	}
	mgr.ClearRouteCache(slug)
	return nil
}

// GetGatewayPrometheusMetrics renders gateway telemetry in Prometheus text exposition format.
func (a *App) GetGatewayPrometheusMetrics() string {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		return ""
	}
	return mgr.PrometheusMetrics()
}

// ExportGatewayDockerBundle generates Dockerfile and docker-compose.yml artifacts for
// headless `cap gateway serve` deployment.
func (a *App) ExportGatewayDockerBundle(listenAddr string) gateway.DockerDeployBundle {
	mgr, err := a.ensureGatewayManager()
	if err != nil {
		addr := strings.TrimSpace(listenAddr)
		if addr == "" {
			addr = gateway.DefaultListenAddr
		}
		return gateway.DockerDeployBundle{
			ListenAddr:    addr,
			Dockerfile:    gateway.GenerateDockerfile(addr),
			DockerCompose: gateway.GenerateDockerCompose(addr),
		}
	}
	return mgr.ExportDockerBundle(listenAddr)
}
