package ai

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/overkazaf/cap/internal/intel"
)

var (
	ansiEscapeRe   = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
	isoTimestampRe = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b`)
	hmsTimestampRe = regexp.MustCompile(`\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b`)
	pidTidRe       = regexp.MustCompile(`(?i)\b(pid|tid)\s*[:=]\s*\d+\b`)
	durationRe     = regexp.MustCompile(`\b\d+(?:\.\d+)?\s*(?:ns|us|µs|ms|s)\b`)
	tempPathRe     = regexp.MustCompile(`(?:/tmp|/var/folders/[^\s/]+/[^\s/]+/T)/[^\s:'"]+`)
	multiSpaceRe   = regexp.MustCompile(`[ \t]+`)
	errorLineCueRe = regexp.MustCompile(`(?i)(error|exception|traceback|failed|fatal|panic|uc_err_|syntaxerror|typeerror|referenceerror|unsupportedoperationexception|classnotfoundexception|filenotfoundexception|undefined)`)
)

// Manager coordinates AI profile storage, provider calls, single-shot diagnosis,
// the bounded self-healing auto-fix loop, persistent usage tracking, configurable
// RE skills, the persistent ReAct agent runner, the multi-model RE harness,
// the concurrent 4-phase multi-agent RE swarm, and the context-aware module Copilot.
type Manager struct {
	store   *ConfigStore
	usage   *UsageStore
	client  *Client
	skills  *SkillStore
	agent   *AgentRunner
	harness *HarnessRunner
	swarm   *SwarmRunner
	copilot *CopilotRunner
}

// NewManager initializes a Manager backed by <capDir>/ai.json, <capDir>/ai-usage.json,
// <capDir>/ai-skills/, <capDir>/ai-agent/, <capDir>/ai-harness/, <capDir>/ai-swarm/,
// <capDir>/ai-copilot/, and a pure-Go HTTP client.
func NewManager(capDir string) (*Manager, error) {
	store, err := NewConfigStore(capDir)
	if err != nil {
		return nil, err
	}
	baseDir := filepath.Dir(store.Path())
	usage, err := NewUsageStore(baseDir)
	if err != nil {
		return nil, err
	}
	skills, err := NewSkillStore(baseDir)
	if err != nil {
		return nil, err
	}
	client := NewClient()
	agentDir := filepath.Join(baseDir, "ai-agent")
	agent := NewAgentRunner(store, client, agentDir)
	agent.SetUsageStore(usage)
	agent.SetSkillStore(skills)
	harness := NewHarnessRunner(store, client, baseDir)
	harness.SetUsageStore(usage)
	swarm := NewSwarmRunner(baseDir, store, client)
	swarm.SetUsageStore(usage)
	swarm.SetSkillStore(skills)
	copilot := NewCopilotRunner(baseDir, store, client)
	copilot.SetUsageStore(usage)
	return &Manager{
		store:   store,
		usage:   usage,
		client:  client,
		skills:  skills,
		agent:   agent,
		harness: harness,
		swarm:   swarm,
		copilot: copilot,
	}, nil
}

// Store returns the underlying thread-safe ConfigStore.
func (m *Manager) Store() *ConfigStore {
	if m == nil {
		return nil
	}
	return m.store
}

// Client returns the underlying resilient HTTP AI client.
func (m *Manager) Client() *Client {
	if m == nil {
		return nil
	}
	return m.client
}

// ResolveProfile returns the enabled provider configuration for overrideID (or
// the active profile when overrideID is empty).
func (m *Manager) ResolveProfile(overrideID string) (ProviderConfig, error) {
	if m == nil || m.store == nil {
		return ProviderConfig{}, errors.New("AI manager is not initialized")
	}
	return m.resolveProfile(overrideID)
}

// RecordUsage appends a usage ledger entry to the manager's persistent UsageStore.
func (m *Manager) RecordUsage(rec UsageRecord) {
	if m == nil {
		return
	}
	m.recordUsage(rec)
}

// Usage returns the underlying persistent UsageStore.
func (m *Manager) Usage() *UsageStore {
	return m.usage
}

// Skills returns the underlying configurable RE SkillStore.
func (m *Manager) Skills() *SkillStore {
	return m.skills
}

// Harness returns the underlying multi-model RE HarnessRunner.
func (m *Manager) Harness() *HarnessRunner {
	return m.harness
}

// Swarm returns the underlying 4-phase concurrent multi-agent SwarmRunner.
func (m *Manager) Swarm() *SwarmRunner {
	if m == nil {
		return nil
	}
	return m.swarm
}

// Copilot returns the underlying context-aware module CopilotRunner.
func (m *Manager) Copilot() *CopilotRunner {
	if m == nil {
		return nil
	}
	return m.copilot
}

// CancelAllCopilots cancels all in-flight Copilot turns gracefully.
func (m *Manager) CancelAllCopilots() {
	if m == nil || m.copilot == nil {
		return
	}
	m.copilot.CancelAll()
}

// SetWorkspaceDirResolver attaches an optional pluggable resolver mapping a
// caseID to its unified local workspace root directory, forwarding cleanly to
// both SwarmRunner (archive vault & 4D artifact checks) and HarnessRunner
// (writeup output & confined deletion). Passing nil restores legacy <capDir>
// routing.
func (m *Manager) SetWorkspaceDirResolver(fn WorkspaceDirResolver) {
	if m == nil {
		return
	}
	if m.swarm != nil {
		m.swarm.SetWorkspaceDirResolver(fn)
	}
	if m.harness != nil {
		m.harness.SetWorkspaceDirResolver(fn)
	}
}

// SetIntelClient attaches an external intelligence client to the manager's SwarmRunner
// for Stage 00 Pre-Flight Community Intel Scouting.
func (m *Manager) SetIntelClient(c *intel.Client) {
	if m == nil || m.swarm == nil {
		return
	}
	m.swarm.SetIntelClient(c)
}

// SetIntelSearcher attaches a custom SwarmIntelSearcher to the manager's SwarmRunner.
func (m *Manager) SetIntelSearcher(s SwarmIntelSearcher) {
	if m == nil || m.swarm == nil {
		return
	}
	m.swarm.SetIntelSearcher(s)
}

// GetSwarmSession loads the persisted or live active swarm session for caseID.
func (m *Manager) GetSwarmSession(caseID string) (*SwarmSession, error) {
	if m == nil || m.swarm == nil {
		return nil, errors.New("swarm runner is not initialized")
	}
	return m.swarm.GetSession(caseID)
}

// ListSwarmSessions lists all persisted and active swarm sessions sorted by UpdatedAt desc.
func (m *Manager) ListSwarmSessions() ([]SwarmSession, error) {
	if m == nil || m.swarm == nil {
		return nil, errors.New("swarm runner is not initialized")
	}
	ptrs, err := m.swarm.ListSessions()
	if err != nil {
		return nil, err
	}
	out := make([]SwarmSession, 0, len(ptrs))
	for _, s := range ptrs {
		if s != nil {
			out = append(out, *s)
		}
	}
	return out, nil
}

// ClearSwarmSession cancels any active swarm run for caseID and deletes its persisted JSON file.
func (m *Manager) ClearSwarmSession(caseID string) error {
	if m == nil || m.swarm == nil {
		return errors.New("swarm runner is not initialized")
	}
	return m.swarm.ClearSession(caseID)
}

// CancelSwarm cancels an active swarm run for caseID, reporting whether one was running.
func (m *Manager) CancelSwarm(caseID string) bool {
	if m == nil || m.swarm == nil {
		return false
	}
	return m.swarm.CancelSwarm(caseID)
}

// CancelRole cancels a single specialist role lane within an active swarm run for caseID
// without stopping sibling lanes or overall swarm synthesis.
func (m *Manager) CancelRole(caseID, role string) bool {
	if m == nil || m.swarm == nil {
		return false
	}
	return m.swarm.CancelRole(caseID, role)
}

// CancelAllSwarms cancels all active multi-agent swarm runs.
func (m *Manager) CancelAllSwarms() {
	if m == nil || m.swarm == nil {
		return
	}
	m.swarm.CancelAll()
}

// PlanSwarmTasks decomposes a high-level reverse engineering goal into concrete per-role
// sub-module assignments using the active AI profile with a deterministic platform fallback.
func (m *Manager) PlanSwarmTasks(ctx context.Context, req SwarmTaskPlanRequest) (*SwarmTaskPlanResult, error) {
	if m == nil || m.swarm == nil {
		return nil, errors.New("swarm runner is not initialized")
	}
	return m.swarm.PlanTasks(ctx, req)
}

// RunSwarm executes a 4-phase concurrent multi-agent RE swarm campaign.
func (m *Manager) RunSwarm(
	ctx context.Context,
	req SwarmRunRequest,
	provider SwarmToolProvider,
	emit func(SwarmEvent),
) (*SwarmSession, error) {
	if m == nil || m.swarm == nil {
		return nil, errors.New("swarm runner is not initialized")
	}
	return m.swarm.RunSwarm(ctx, req, provider, emit)
}

// SteerSwarm injects a live mid-flight operator guidance note into an active
// (or paused) multi-agent RE swarm session for caseID.
func (m *Manager) SteerSwarm(caseID, role, message string) bool {
	if m == nil || m.swarm == nil {
		return false
	}
	return m.swarm.SteerSwarm(caseID, role, message)
}

// TriggerSwarmReport generates an immediate on-demand sidecar progress briefing
// for caseID (active mid-flight swarm or persisted paused/completed session).
func (m *Manager) TriggerSwarmReport(ctx context.Context, caseID string) (*SwarmProgressReport, error) {
	if m == nil || m.swarm == nil {
		return nil, errors.New("swarm runner is not initialized")
	}
	return m.swarm.TriggerSwarmReport(ctx, caseID)
}

// TriggerSwarmReportStream is like TriggerSwarmReport and emits the resulting
// SwarmEventProgressReport through emit for live UI broadcast.
func (m *Manager) TriggerSwarmReportStream(ctx context.Context, caseID string, emit func(SwarmEvent)) (*SwarmProgressReport, error) {
	if m == nil || m.swarm == nil {
		return nil, errors.New("swarm runner is not initialized")
	}
	return m.swarm.TriggerSwarmReportWithEmit(ctx, caseID, emit)
}

// UpdateSwarmBlackboard validates the operator's rationale for modifying a
// Blackboard entry (Layer 1 structural pre-checks + Layer 2 AI semantic
// verifier with deterministic fallback) and, only when approved, persists the
// revision atomically, invalidates stale downstream milestones, emits
// SwarmEventBlackboardUpdated, and returns targeted rerun roles and prompt.
func (m *Manager) UpdateSwarmBlackboard(
	ctx context.Context,
	req BlackboardUpdateRequest,
	emit func(SwarmEvent),
) (*BlackboardUpdateResult, error) {
	if m == nil || m.swarm == nil {
		return nil, errors.New("swarm runner is not initialized")
	}
	return m.swarm.UpdateSwarmBlackboard(ctx, req, emit)
}

// AddSwarmBlackboardEntry appends a human-verified evidence entry directly onto
// a Case's Shared Evidence Blackboard, creating a clean idle SwarmSession shell
// if no Swarm has run yet for that case, persisting atomically, emitting
// SwarmEventBlackboardUpdated, and returning recommended downstream rerun roles.
func (m *Manager) AddSwarmBlackboardEntry(
	ctx context.Context,
	req BlackboardAddRequest,
	emit func(SwarmEvent),
) (*BlackboardAddResult, error) {
	if m == nil || m.swarm == nil {
		return nil, errors.New("swarm runner is not initialized")
	}
	return m.swarm.AddSwarmBlackboardEntry(ctx, req, emit)
}

// ArchiveAndVerifyCase runs the 4D Anti-Narrative-Fixation audit (with optional
// independent Devil's-Advocate LLM critique) and archives all phase evidence,
// workspace scripts, deployment bundles, writeups, and SHA-256 manifest into
// <capDir>/cases/<safeCaseID>/.
func (m *Manager) ArchiveAndVerifyCase(
	ctx context.Context,
	caseID string,
	runLLMCritic bool,
	locale string,
) (*ArchiveCaseResult, error) {
	if m == nil || m.swarm == nil {
		return nil, errors.New("swarm runner is not initialized")
	}
	return m.swarm.ArchiveAndVerifyCase(ctx, caseID, runLLMCritic, locale)
}

// GetCaseArchive loads the persisted structured archive manifest and 4D audit
// report for caseID from <capDir>/cases/<safeCaseID>/.
func (m *Manager) GetCaseArchive(caseID string) (*ArchiveCaseResult, error) {
	if m == nil || m.swarm == nil {
		return nil, errors.New("swarm runner is not initialized")
	}
	return m.swarm.GetCaseArchive(caseID)
}

// SteerAgent injects a live mid-flight operator guidance note into an active
// (or paused) single-agent ReAct session for caseID.
func (m *Manager) SteerAgent(caseID, message string) bool {
	if m == nil || m.agent == nil {
		return false
	}
	return m.agent.SteerAgent(caseID, message)
}

// ListSkills returns all built-in (with overrides) and custom RE skills.
func (m *Manager) ListSkills() []RESkill {
	if m == nil || m.skills == nil {
		return []RESkill{}
	}
	return m.skills.List()
}

// UpsertSkill validates and persists a custom skill or built-in skill customization.
func (m *Manager) UpsertSkill(s RESkill) (RESkill, error) {
	if m == nil || m.skills == nil {
		return RESkill{}, errors.New("skill store is not initialized")
	}
	return m.skills.Upsert(s)
}

// DeleteSkill deletes a custom skill or resets a customized built-in skill to defaults.
func (m *Manager) DeleteSkill(id string) error {
	if m == nil || m.skills == nil {
		return errors.New("skill store is not initialized")
	}
	return m.skills.Delete(id)
}

// DiscoverLocalSkills scans standard local agent skill directories (e.g. ~/.claude/skills).
func (m *Manager) DiscoverLocalSkills() []LocalSkillCandidate {
	if m == nil || m.skills == nil {
		return []LocalSkillCandidate{}
	}
	return m.skills.DiscoverLocalSkills("")
}

// ImportLocalSkill imports a local SKILL.md file into the persistent skill registry.
func (m *Manager) ImportLocalSkill(path, category, role string) (RESkill, error) {
	if m == nil || m.skills == nil {
		return RESkill{}, errors.New("skill store is not initialized")
	}
	return m.skills.ImportFromMarkdownFile(path, category, role)
}

// GetHarnessRun loads the persisted or active multi-model harness run for caseID.
func (m *Manager) GetHarnessRun(caseID string) (*HarnessRun, error) {
	if m == nil || m.harness == nil {
		return nil, errors.New("harness runner is not initialized")
	}
	return m.harness.GetRun(caseID)
}

// ListHarnessRuns lists all persisted and active harness runs sorted by UpdatedAt desc.
func (m *Manager) ListHarnessRuns() ([]*HarnessRun, error) {
	if m == nil || m.harness == nil {
		return nil, errors.New("harness runner is not initialized")
	}
	return m.harness.ListRuns()
}

// ClearHarnessRun cancels any active harness run for caseID and removes its cache file.
func (m *Manager) ClearHarnessRun(caseID string) error {
	if m == nil || m.harness == nil {
		return errors.New("harness runner is not initialized")
	}
	return m.harness.ClearRun(caseID)
}

// CancelHarness cancels an active harness run for caseID, reporting whether one was running.
func (m *Manager) CancelHarness(caseID string) bool {
	if m == nil || m.harness == nil {
		return false
	}
	return m.harness.CancelRun(caseID)
}

// CancelAllHarnesses cancels all active multi-model harness runs.
func (m *Manager) CancelAllHarnesses() {
	if m == nil || m.harness == nil {
		return
	}
	m.harness.CancelAll()
}

func skillToHarnessContext(sk RESkill) HarnessSkillContext {
	return HarnessSkillContext{
		ID:           sk.ID,
		Name:         sk.Name,
		Category:     sk.Category,
		Role:         sk.Role,
		OutputFormat: sk.OutputFormat,
		PromptBody:   sk.PromptBody,
	}
}

// RunHarness resolves requested agent/writeup skills from SkillStore and executes
// the multi-model RE harness campaign.
func (m *Manager) RunHarness(
	ctx context.Context,
	req HarnessRunRequest,
	tools []AgentToolSpec,
	execTool AgentToolHandler,
	emit func(HarnessEvent),
) (*HarnessRun, error) {
	if m == nil || m.harness == nil {
		return nil, errors.New("harness runner is not initialized")
	}
	var agentSkills []HarnessSkillContext
	if m.skills != nil && len(req.SkillIDs) > 0 {
		resolved := m.skills.ResolveEnabled(req.SkillIDs, SkillRoleAgent)
		agentSkills = make([]HarnessSkillContext, 0, len(resolved))
		for _, sk := range resolved {
			agentSkills = append(agentSkills, skillToHarnessContext(sk))
		}
	}

	var writeupSkill *HarnessSkillContext
	wsID := strings.TrimSpace(req.WriteupSkillID)
	if wsID == "" && req.AutoWriteup {
		wsID = "reverse-writeup"
		req.WriteupSkillID = wsID
	}
	if wsID != "" && m.skills != nil {
		if sk, ok := m.skills.Get(wsID); ok {
			hc := skillToHarnessContext(sk)
			writeupSkill = &hc
		} else if req.AutoWriteup {
			return nil, fmt.Errorf("writeup skill %q not found", wsID)
		}
	}

	return m.harness.RunHarness(ctx, req, agentSkills, writeupSkill, tools, execTool, emit)
}

// GenerateWriteup resolves req.SkillID from SkillStore and generates a Markdown or
// arXiv HTML writeup for the target case.
func (m *Manager) GenerateWriteup(ctx context.Context, req WriteupGenerateRequest) (*GeneratedWriteup, error) {
	return m.GenerateWriteupStream(ctx, req, nil)
}

// GenerateWriteupStream is like GenerateWriteup and forwards live HarnessEvent updates to emit.
func (m *Manager) GenerateWriteupStream(
	ctx context.Context,
	req WriteupGenerateRequest,
	emit func(HarnessEvent),
) (*GeneratedWriteup, error) {
	if m == nil || m.harness == nil {
		return nil, errors.New("harness runner is not initialized")
	}
	if m.skills == nil {
		return nil, errors.New("skill store is not initialized")
	}
	skillID := strings.TrimSpace(req.SkillID)
	if skillID == "" {
		skillID = "reverse-writeup"
		req.SkillID = skillID
	}
	sk, ok := m.skills.Get(skillID)
	if !ok {
		return nil, fmt.Errorf("writeup skill %q not found", skillID)
	}
	return m.harness.GenerateWriteup(ctx, req, skillToHarnessContext(sk), emit)
}

// DeleteWriteup deletes a single generated writeup from the active or persisted
// HarnessRun for caseID, safely removing its managed on-disk report file if present.
func (m *Manager) DeleteWriteup(caseID, writeupID string) (*HarnessRun, error) {
	if m == nil || m.harness == nil {
		return nil, errors.New("harness runner is not initialized")
	}
	return m.harness.DeleteWriteup(caseID, writeupID)
}

// GetUsageSummary returns aggregated AI token usage statistics and recent calls.
func (m *Manager) GetUsageSummary(caseID string, limit int) *UsageSummary {
	if m == nil || m.usage == nil {
		return EmptyUsageSummary()
	}
	return m.usage.Summary(caseID, limit)
}

// ClearUsageHistory removes persisted AI usage records globally (when caseID is empty)
// or for a single case.
func (m *Manager) ClearUsageHistory(caseID string) error {
	if m == nil || m.usage == nil {
		return nil
	}
	return m.usage.Clear(caseID)
}

func (m *Manager) recordUsage(rec UsageRecord) {
	if m == nil || m.usage == nil {
		return
	}
	_ = m.usage.Record(rec)
}

// GetPublicConfig returns the masked public AI configuration snapshot.
func (m *Manager) GetPublicConfig() PublicAIConfig {
	return m.store.GetPublicConfig()
}

// UpsertProfile saves a provider profile with atomic 0600 persistence and masked-key preservation.
func (m *Manager) UpsertProfile(p ProviderConfig) (PublicProviderConfig, error) {
	return m.store.UpsertProfile(p)
}

// DeleteProfile deletes a provider profile by ID.
func (m *Manager) DeleteProfile(id string) error {
	return m.store.DeleteProfile(id)
}

// SetActiveProfile selects the active provider profile ID.
func (m *Manager) SetActiveProfile(id string) error {
	return m.store.SetActiveProfile(id)
}

// UpdateSettings updates top-level auto-heal and redaction settings.
func (m *Manager) UpdateSettings(update AISettingsUpdate) error {
	return m.store.UpdateSettings(update)
}

// ListPresets returns the built-in provider presets.
func (m *Manager) ListPresets() []ProviderPreset {
	return ListProviderPresets()
}

// TestConnection tests connectivity for profile. If profile.ID references a
// saved profile and profile.APIKey or sensitive ExtraHeaders are empty or
// redacted, the stored credentials are reused so frontends never need to handle
// raw secrets.
func (m *Manager) TestConnection(ctx context.Context, profile ProviderConfig) TestConnectionResult {
	if ctx == nil {
		ctx = context.Background()
	}
	resolved := profile.Clone()
	if id := strings.TrimSpace(resolved.ID); id != "" {
		if existing, ok := m.store.GetProfile(id); ok {
			if !resolved.ClearAPIKey {
				incomingKey := strings.TrimSpace(resolved.APIKey)
				if incomingKey == "" || IsMaskedAPIKey(incomingKey) || (existing.APIKey != "" && incomingKey == MaskAPIKey(existing.APIKey)) {
					resolved.APIKey = existing.APIKey
				}
			}
			resolved.ExtraHeaders = restoreRedactedExtraHeaders(resolved.ExtraHeaders, existing.ExtraHeaders)
		}
	}
	res := m.client.TestConnection(ctx, resolved)
	m.recordUsage(UsageRecord{
		Kind:             UsageKindTest,
		ProfileID:        resolved.ID,
		Provider:         res.Provider,
		Model:            res.Model,
		Label:            strings.TrimSpace(resolved.Name),
		PromptTokens:     res.PromptTokens,
		CompletionTokens: res.CompletionTokens,
		LatencyMs:        res.LatencyMs,
		Success:          res.OK,
	})
	return res
}

// TestProfileByID tests a saved provider profile by ID.
func (m *Manager) TestProfileByID(ctx context.Context, profileID string) TestConnectionResult {
	if ctx == nil {
		ctx = context.Background()
	}
	profile, ok := m.store.GetProfile(profileID)
	if !ok {
		return TestConnectionResult{
			OK:    false,
			Error: fmt.Sprintf("AI profile %q not found", profileID),
		}
	}
	res := m.client.TestConnection(ctx, profile)
	m.recordUsage(UsageRecord{
		Kind:             UsageKindTest,
		ProfileID:        profile.ID,
		Provider:         res.Provider,
		Model:            res.Model,
		Label:            strings.TrimSpace(profile.Name),
		PromptTokens:     res.PromptTokens,
		CompletionTokens: res.CompletionTokens,
		LatencyMs:        res.LatencyMs,
		Success:          res.OK,
	})
	return res
}

func inferLanguageFromScope(scope, explicitLang string) string {
	if lang := strings.TrimSpace(explicitLang); lang != "" {
		return lang
	}
	switch NormalizeScope(scope) {
	case ScopeUnidbg:
		return "java"
	case ScopeQiling, ScopeAngr:
		return "python"
	case ScopeFrida:
		return "javascript"
	default:
		return ""
	}
}

// DiagnoseAndFix runs local deterministic pre-diagnosis, optional secret
// redaction, LLM completion, JSON extraction, unified diffing, and patch validation.
func (m *Manager) DiagnoseAndFix(ctx context.Context, req DiagnoseRequest) (*DiagnoseResult, error) {
	return m.diagnoseAndFixWithKind(ctx, req, UsageKindDiagnose)
}

func diagnoseUsageMetadata(req DiagnoseRequest, scope string) (caseID, label string) {
	if len(req.Metadata) > 0 {
		caseID = strings.TrimSpace(req.Metadata["case_id"])
		for _, k := range []string{"project_name", "file", "target_symbol", "engine"} {
			if v := strings.TrimSpace(req.Metadata[k]); v != "" {
				label = v
				break
			}
		}
	}
	if label == "" {
		label = scope
	}
	return caseID, label
}

func (m *Manager) diagnoseAndFixWithKind(ctx context.Context, req DiagnoseRequest, usageKind string) (*DiagnoseResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	profile, err := m.resolveProfile(req.ProfileID)
	if err != nil {
		return nil, err
	}

	cfg := m.store.GetConfig()
	scope := NormalizeScope(req.Scope)
	locale := NormalizeLocale(req.Locale)
	effectiveLang := inferLanguageFromScope(scope, req.Language)
	caseID, usageLabel := diagnoseUsageMetadata(req, scope)

	// Run deterministic local pre-diagnosis on original logs before redacting
	// so parsers see exact JNI signatures / paths / Unicorn addresses, then
	// redact the resulting summary as well when RedactSecrets is enabled.
	preDiag := BuildPreDiagnosis(req)

	sanitizedReq := req
	sanitizedReq.Scope = scope
	sanitizedReq.Locale = locale
	sanitizedReq.Language = effectiveLang
	compressedLogs, redactedCount := RedactAndCompressLogs(req.Logs, cfg.RedactSecrets)

	if cfg.RedactSecrets {
		var n int
		sanitizedReq.Code, n = RedactSecrets(req.Code)
		redactedCount += n
		sanitizedReq.ErrorText, n = RedactSecrets(req.ErrorText)
		redactedCount += n
		preDiag, n = RedactSecrets(preDiag)
		redactedCount += n
		if len(req.Metadata) > 0 {
			meta := make(map[string]string, len(req.Metadata))
			for k, v := range req.Metadata {
				rv, mn := RedactSecrets(v)
				redactedCount += mn
				meta[k] = rv
			}
			sanitizedReq.Metadata = meta
		}
		if len(req.PreviousAttempts) > 0 {
			prevs := make([]HealAttemptSummary, len(req.PreviousAttempts))
			for i, prev := range req.PreviousAttempts {
				prev.ErrorExcerpt, n = RedactSecrets(prev.ErrorExcerpt)
				redactedCount += n
				prev.RootCause, n = RedactSecrets(prev.RootCause)
				redactedCount += n
				prev.UnifiedDiff, n = RedactSecrets(prev.UnifiedDiff)
				redactedCount += n
				prevs[i] = prev
			}
			sanitizedReq.PreviousAttempts = prevs
		}
	}

	systemPrompt := BuildSystemPrompt(scope, locale)
	userPrompt := BuildUserPrompt(sanitizedReq, preDiag, compressedLogs)

	comp, err := m.client.Complete(ctx, profile, systemPrompt, userPrompt)
	if err != nil {
		m.recordUsage(UsageRecord{
			Kind:      usageKind,
			ProfileID: profile.ID,
			Provider:  profile.Provider,
			Model:     profile.Model,
			CaseID:    caseID,
			Scope:     scope,
			Label:     usageLabel,
			LatencyMs: time.Since(start).Milliseconds(),
			Success:   false,
		})
		return nil, err
	}

	res, err := ParseDiagnoseJSON(comp.Content)
	if err != nil {
		m.recordUsage(UsageRecord{
			Kind:             usageKind,
			ProfileID:        profile.ID,
			Provider:         profile.Provider,
			Model:            profile.Model,
			CaseID:           caseID,
			Scope:            scope,
			Label:            usageLabel,
			PromptTokens:     comp.PromptTokens,
			CompletionTokens: comp.CompletionTokens,
			LatencyMs:        time.Since(start).Milliseconds(),
			Success:          false,
		})
		return nil, err
	}

	res.ConfigChanges = SanitizeConfigChanges(res.ConfigChanges)
	if res.FixKind == FixKindCodePatch {
		res.UnifiedDiff = ComputeUnifiedDiff(req.Code, res.PatchedCode)
		val := ValidatePatchedCode(effectiveLang, req.Code, res.PatchedCode)
		res.Validation = &val
	}

	res.PreDiagnosis = preDiag
	res.RedactedCount = redactedCount
	if thinking := strings.TrimSpace(comp.Thinking); thinking != "" {
		res.Thinking = RedactLiteralSecrets(thinking, collectProfileSecrets(profile)...)
	}
	res.ProviderUsed = profile.Provider
	res.ModelUsed = profile.Model
	res.ElapsedMs = time.Since(start).Milliseconds()
	res.PromptTokens = comp.PromptTokens
	res.CompletionTokens = comp.CompletionTokens
	m.recordUsage(UsageRecord{
		Kind:             usageKind,
		ProfileID:        profile.ID,
		Provider:         profile.Provider,
		Model:            profile.Model,
		CaseID:           caseID,
		Scope:            scope,
		Label:            usageLabel,
		PromptTokens:     comp.PromptTokens,
		CompletionTokens: comp.CompletionTokens,
		LatencyMs:        res.ElapsedMs,
		Success:          true,
	})
	return res, nil
}

func (m *Manager) resolveProfile(overrideID string) (ProviderConfig, error) {
	if id := strings.TrimSpace(overrideID); id != "" {
		p, ok := m.store.GetProfile(id)
		if !ok {
			return ProviderConfig{}, fmt.Errorf("AI profile %q not found", id)
		}
		if !p.Enabled {
			return ProviderConfig{}, fmt.Errorf("AI profile %q is disabled", p.ID)
		}
		return p, nil
	}
	p, ok := m.store.GetActiveProfile()
	if !ok {
		return ProviderConfig{}, errors.New("no active AI profile configured")
	}
	if !p.Enabled {
		return ProviderConfig{}, fmt.Errorf("active AI profile %q is disabled", p.ID)
	}
	return p, nil
}

// RunAutoHealLoop executes req.Code via runner, and on failure iteratively
// diagnoses, validates, patches, and re-runs up to maxRetries (1..5) while
// guarding against unchanged patches, validation failures, repeated error
// fingerprints, and context cancellation.
func (m *Manager) RunAutoHealLoop(
	ctx context.Context,
	req DiagnoseRequest,
	maxRetries int,
	runner func(ctx context.Context, code string) (exitCode int, logs string, err error),
	onEvent func(AutoHealEvent),
) (*AutoHealRunResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if runner == nil {
		return nil, errors.New("auto-heal runner callback is required")
	}
	if maxRetries <= 0 {
		maxRetries = m.store.GetConfig().MaxAutoRetries
	}
	maxRetries = normalizeMaxAutoRetries(maxRetries)

	totalStart := time.Now()
	emit := func(attempt int, phase, msg string, exitCode int, diag *DiagnoseResult) {
		if onEvent == nil {
			return
		}
		onEvent(AutoHealEvent{
			Attempt:    attempt,
			MaxRetries: maxRetries,
			Phase:      phase,
			Message:    msg,
			ExitCode:   exitCode,
			Diagnosis:  diag,
			Timestamp:  time.Now().UTC().Format(time.RFC3339),
		})
	}

	res := &AutoHealRunResult{
		FinalCode: req.Code,
		Attempts:  make([]AutoHealAttempt, 0, maxRetries+1),
	}
	finish := func(healed bool, stopReason string, code string, exitCode int, logs string) (*AutoHealRunResult, error) {
		res.Healed = healed
		res.StopReason = stopReason
		res.FinalCode = code
		res.FinalExitCode = exitCode
		res.FinalLogs = logs
		res.TotalElapsedMs = time.Since(totalStart).Milliseconds()
		return res, nil
	}

	if ctx.Err() != nil {
		emit(0, PhaseStopped, "Auto-heal cancelled before start.", -1, nil)
		return finish(false, StopReasonCancelled, req.Code, -1, "")
	}

	// Step 1: Initial execution before invoking AI.
	currentCode := req.Code
	emit(0, PhaseRunning, "Running initial execution...", 0, nil)
	initStart := time.Now()
	exitCode, logs, runErr := runner(ctx, currentCode)
	initElapsed := time.Since(initStart).Milliseconds()

	if ctx.Err() != nil {
		res.Attempts = append(res.Attempts, AutoHealAttempt{
			Attempt:   0,
			ExitCode:  exitCode,
			Logs:      logs,
			Outcome:   StopReasonCancelled,
			ElapsedMs: initElapsed,
		})
		emit(0, PhaseStopped, "Auto-heal cancelled during initial execution.", exitCode, nil)
		return finish(false, StopReasonCancelled, currentCode, exitCode, logs)
	}

	if exitCode == 0 && runErr == nil {
		res.Attempts = append(res.Attempts, AutoHealAttempt{
			Attempt:   0,
			ExitCode:  0,
			Logs:      logs,
			Outcome:   StopReasonAlreadyOK,
			ElapsedMs: initElapsed,
		})
		emit(0, PhaseHealed, "Initial execution succeeded; no repair needed.", 0, nil)
		return finish(true, StopReasonAlreadyOK, currentCode, 0, logs)
	}

	initialFallback := ""
	if runErr == nil && strings.TrimSpace(logs) == "" {
		initialFallback = req.ErrorText
	}
	errText := combineRunError(initialFallback, runErr, exitCode)
	fp := ComputeErrorFingerprint(errText, logs)
	seenFingerprints := map[string]struct{}{fp: {}}

	res.Attempts = append(res.Attempts, AutoHealAttempt{
		Attempt:          0,
		ExitCode:         exitCode,
		Logs:             logs,
		ErrorFingerprint: fp,
		Outcome:          "failed",
		ElapsedMs:        initElapsed,
	})

	previousAttempts := append([]HealAttemptSummary(nil), req.PreviousAttempts...)

	// Step 2: Bounded repair iterations (1..maxRetries).
	for retry := 1; retry <= maxRetries; retry++ {
		if ctx.Err() != nil {
			emit(retry, PhaseStopped, "Auto-heal cancelled.", exitCode, nil)
			return finish(false, StopReasonCancelled, currentCode, exitCode, logs)
		}

		attemptStart := time.Now()
		emit(retry, PhaseDiagnosing, fmt.Sprintf("Diagnosing failure (attempt %d/%d)...", retry, maxRetries), exitCode, nil)

		diagReq := req
		diagReq.Code = currentCode
		diagReq.ErrorText = errText
		diagReq.Logs = logs
		diagReq.PreviousAttempts = previousAttempts

		diag, diagErr := m.diagnoseAndFixWithKind(ctx, diagReq, UsageKindAutoHeal)
		if ctx.Err() != nil {
			res.Attempts = append(res.Attempts, AutoHealAttempt{
				Attempt:          retry,
				ExitCode:         exitCode,
				Logs:             logs,
				ErrorFingerprint: fp,
				Outcome:          StopReasonCancelled,
				ElapsedMs:        time.Since(attemptStart).Milliseconds(),
			})
			emit(retry, PhaseStopped, "Auto-heal cancelled during AI diagnosis.", exitCode, nil)
			return finish(false, StopReasonCancelled, currentCode, exitCode, logs)
		}
		if diagErr != nil {
			res.Attempts = append(res.Attempts, AutoHealAttempt{
				Attempt:          retry,
				ExitCode:         exitCode,
				Logs:             logs,
				ErrorFingerprint: fp,
				Outcome:          StopReasonDiagnoseError,
				ElapsedMs:        time.Since(attemptStart).Milliseconds(),
			})
			emit(retry, PhaseStopped, "AI diagnosis failed: "+diagErr.Error(), exitCode, nil)
			return finish(false, StopReasonDiagnoseError, currentCode, exitCode, logs)
		}

		if diag.FixKind != FixKindCodePatch {
			res.Attempts = append(res.Attempts, AutoHealAttempt{
				Attempt:          retry,
				ExitCode:         exitCode,
				Logs:             logs,
				ErrorFingerprint: fp,
				Diagnosis:        diag,
				Outcome:          StopReasonNonPatchFix,
				ElapsedMs:        time.Since(attemptStart).Milliseconds(),
			})
			emit(retry, PhaseStopped, fmt.Sprintf("AI suggested %s instead of an automatic code patch.", diag.FixKind), exitCode, diag)
			return finish(false, StopReasonNonPatchFix, currentCode, exitCode, logs)
		}

		emit(retry, PhaseValidating, "Validating proposed code patch...", exitCode, diag)
		if diag.Validation == nil || !diag.Validation.Passed {
			res.Attempts = append(res.Attempts, AutoHealAttempt{
				Attempt:          retry,
				ExitCode:         exitCode,
				Logs:             logs,
				ErrorFingerprint: fp,
				Diagnosis:        diag,
				Outcome:          StopReasonValidationFailed,
				ElapsedMs:        time.Since(attemptStart).Milliseconds(),
			})
			emit(retry, PhaseStopped, "Proposed patch failed validation; aborting auto-heal.", exitCode, diag)
			return finish(false, StopReasonValidationFailed, currentCode, exitCode, logs)
		}

		if normalizeCodeForCompare(diag.PatchedCode) == normalizeCodeForCompare(currentCode) {
			res.Attempts = append(res.Attempts, AutoHealAttempt{
				Attempt:          retry,
				ExitCode:         exitCode,
				Logs:             logs,
				ErrorFingerprint: fp,
				Diagnosis:        diag,
				Outcome:          StopReasonUnchangedCode,
				ElapsedMs:        time.Since(attemptStart).Milliseconds(),
			})
			emit(retry, PhaseStopped, "AI returned unchanged code; stopping auto-heal.", exitCode, diag)
			return finish(false, StopReasonUnchangedCode, currentCode, exitCode, logs)
		}

		// Apply validated patch and re-run.
		currentCode = diag.PatchedCode
		emit(retry, PhasePatching, fmt.Sprintf("Applying validated patch and re-running (attempt %d/%d)...", retry, maxRetries), exitCode, diag)
		emit(retry, PhaseRunning, fmt.Sprintf("Re-running patched code (attempt %d/%d)...", retry, maxRetries), 0, diag)

		nextExitCode, nextLogs, nextErr := runner(ctx, currentCode)
		attemptElapsed := time.Since(attemptStart).Milliseconds()

		if ctx.Err() != nil {
			res.Attempts = append(res.Attempts, AutoHealAttempt{
				Attempt:      retry,
				ExitCode:     nextExitCode,
				Logs:         nextLogs,
				Diagnosis:    diag,
				AppliedPatch: true,
				Outcome:      StopReasonCancelled,
				ElapsedMs:    attemptElapsed,
			})
			emit(retry, PhaseStopped, "Auto-heal cancelled during re-execution.", nextExitCode, diag)
			return finish(false, StopReasonCancelled, currentCode, nextExitCode, nextLogs)
		}

		if nextExitCode == 0 && nextErr == nil {
			res.Attempts = append(res.Attempts, AutoHealAttempt{
				Attempt:      retry,
				ExitCode:     0,
				Logs:         nextLogs,
				Diagnosis:    diag,
				AppliedPatch: true,
				Outcome:      StopReasonHealed,
				ElapsedMs:    attemptElapsed,
			})
			emit(retry, PhaseHealed, fmt.Sprintf("Auto-heal succeeded on attempt %d.", retry), 0, diag)
			return finish(true, StopReasonHealed, currentCode, 0, nextLogs)
		}

		nextErrText := combineRunError("", nextErr, nextExitCode)
		nextFP := ComputeErrorFingerprint(nextErrText, nextLogs)

		if _, repeated := seenFingerprints[nextFP]; repeated {
			res.Attempts = append(res.Attempts, AutoHealAttempt{
				Attempt:          retry,
				ExitCode:         nextExitCode,
				Logs:             nextLogs,
				ErrorFingerprint: nextFP,
				Diagnosis:        diag,
				AppliedPatch:     true,
				Outcome:          StopReasonRepeatedError,
				ElapsedMs:        attemptElapsed,
			})
			emit(retry, PhaseStopped, "Repeated identical error fingerprint after patch; stopping to avoid retry loop.", nextExitCode, diag)
			return finish(false, StopReasonRepeatedError, currentCode, nextExitCode, nextLogs)
		}

		seenFingerprints[nextFP] = struct{}{}
		res.Attempts = append(res.Attempts, AutoHealAttempt{
			Attempt:          retry,
			ExitCode:         nextExitCode,
			Logs:             nextLogs,
			ErrorFingerprint: nextFP,
			Diagnosis:        diag,
			AppliedPatch:     true,
			Outcome:          "failed",
			ElapsedMs:        attemptElapsed,
		})
		previousAttempts = append(previousAttempts, HealAttemptSummary{
			Attempt:          retry,
			ErrorFingerprint: nextFP,
			ErrorExcerpt:     extractErrorExcerpt(nextErrText, nextLogs),
			RootCause:        diag.RootCause,
			FixKind:          diag.FixKind,
			Outcome:          "failed",
			UnifiedDiff:      diag.UnifiedDiff,
		})

		exitCode = nextExitCode
		logs = nextLogs
		errText = nextErrText
		fp = nextFP
	}

	emit(maxRetries, PhaseStopped, fmt.Sprintf("Reached max auto-heal retries (%d).", maxRetries), exitCode, nil)
	return finish(false, StopReasonMaxRetries, currentCode, exitCode, logs)
}

func combineRunError(initialErrText string, runErr error, exitCode int) string {
	var parts []string
	if t := strings.TrimSpace(initialErrText); t != "" {
		parts = append(parts, t)
	}
	if runErr != nil {
		if t := strings.TrimSpace(runErr.Error()); t != "" {
			parts = append(parts, t)
		}
	}
	if len(parts) == 0 && exitCode != 0 {
		parts = append(parts, fmt.Sprintf("process exited with status %d", exitCode))
	}
	return strings.Join(parts, "\n")
}

// ComputeErrorFingerprint returns a stable 16-hex-char fingerprint for an error
// + log pair after stripping volatile timestamps, ANSI escapes, PIDs, durations,
// and temp-directory names while preserving meaningful error messages and symbols.
func ComputeErrorFingerprint(errText, logs string) string {
	excerpt := extractErrorExcerpt(errText, logs)
	normalized := ansiEscapeRe.ReplaceAllString(excerpt, "")
	normalized = isoTimestampRe.ReplaceAllString(normalized, "<ts>")
	normalized = hmsTimestampRe.ReplaceAllString(normalized, "<ts>")
	normalized = pidTidRe.ReplaceAllString(normalized, "$1=<n>")
	normalized = durationRe.ReplaceAllString(normalized, "<dur>")
	normalized = tempPathRe.ReplaceAllString(normalized, "<tmp>")
	normalized = multiSpaceRe.ReplaceAllString(normalized, " ")

	lines := strings.Split(strings.ReplaceAll(normalized, "\r\n", "\n"), "\n")
	kept := make([]string, 0, len(lines))
	for _, l := range lines {
		if t := strings.TrimSpace(l); t != "" {
			kept = append(kept, strings.ToLower(t))
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(kept, "\n")))
	return hex.EncodeToString(sum[:8])
}

func extractErrorExcerpt(errText, logs string) string {
	var selected []string
	if t := strings.TrimSpace(errText); t != "" {
		selected = append(selected, t)
	}
	normLogs := strings.ReplaceAll(logs, "\r\n", "\n")
	lines := strings.Split(normLogs, "\n")
	var cueLines []string
	var nonEmpty []string
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		nonEmpty = append(nonEmpty, t)
		if errorLineCueRe.MatchString(t) {
			cueLines = append(cueLines, t)
		}
	}
	if len(cueLines) > 0 {
		if len(cueLines) > 12 {
			cueLines = cueLines[len(cueLines)-12:]
		}
		selected = append(selected, cueLines...)
	} else if len(nonEmpty) > 0 {
		start := 0
		if len(nonEmpty) > 10 {
			start = len(nonEmpty) - 10
		}
		selected = append(selected, nonEmpty[start:]...)
	}
	out := strings.Join(selected, "\n")
	if len(out) > 1024 {
		out = truncatePrefixUTF8(out, 1024)
	}
	return out
}
