package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// 4 Expert Specialist Roles forming the complete Static -> Dynamic -> Algorithm/Parity -> Deployable Gateway lifecycle.
	SwarmRoleStatic  = "static-analyst"
	SwarmRoleDynamic = "dynamic-debugger"
	SwarmRoleAlgo    = "algo-restorer"
	SwarmRoleDeploy  = "service-deployer"

	// Swarm execution modes.
	SwarmExecStaged     = "staged"     // Wave 1: static + dynamic concurrently -> Wave 2: algo-restorer -> Wave 3: service-deployer
	SwarmExecConcurrent = "concurrent" // All selected specialist roles run concurrently sharing the live Blackboard

	// Swarm session lifecycle statuses.
	SwarmStatusIdle         = "idle"
	SwarmStatusRunning      = "running"
	SwarmStatusSynthesizing = "synthesizing"
	SwarmStatusPaused       = "paused"
	SwarmStatusCompleted    = "completed"
	SwarmStatusCancelled    = "cancelled"
	SwarmStatusError        = "error"

	// Per-lane lifecycle statuses.
	SwarmLaneStatusPending   = "pending"
	SwarmLaneStatusRunning   = "running"
	SwarmLaneStatusCompleted = "completed"
	SwarmLaneStatusPaused    = "paused"
	SwarmLaneStatusError     = "error"
	SwarmLaneStatusCancelled = "cancelled"

	// Live event phases emitted during RunSwarm.
	SwarmEventStarted         = "started"
	SwarmEventAgentStarted    = "agent_started"
	SwarmEventAgentThinking   = "agent_thinking"
	SwarmEventAgentToolStart  = "agent_tool_start"
	SwarmEventAgentToolDone   = "agent_tool_done"
	SwarmEventBlackboardAdded = "blackboard_added"
	SwarmEventAgentDone       = "agent_done"
	SwarmEventSynthesizing    = "synthesizing"
	SwarmEventCompleted       = "completed"
	SwarmEventPaused          = "paused"
	SwarmEventCancelled       = "cancelled"
	SwarmEventError           = "error"

	// Usage ledger kind emitted by the multi-agent RE swarm orchestrator.
	UsageKindSwarm = "swarm"

	defaultSwarmMaxConcurrency = 4
	minSwarmMaxConcurrency     = 1
	maxSwarmMaxConcurrency     = 6
	defaultSwarmMaxSteps       = 12
	minSwarmMaxSteps           = 1
	maxSwarmMaxSteps           = maxAgentMaxSteps
	maxSwarmBlackboardEntries  = 200
	maxSwarmBlackboardInPrompt = 48
	maxSwarmContextBytes       = 24 * 1024
	maxSwarmPromptStepBytes    = 4096
)

// SwarmRoleSpec describes one specialist agent role in the 4-phase RE swarm.
type SwarmRoleSpec struct {
	Role      string `json:"role"`
	Phase     int    `json:"phase"` // 1..4
	TitleEN   string `json:"title_en"`
	TitleZH   string `json:"title_zh"`
	GoalFocus string `json:"goal_focus"`
	ProfileID string `json:"profile_id,omitempty"` // optional per-role model override
	Enabled   bool   `json:"enabled"`
}

// SwarmBlackboardEntry records one structured discovery shared live across all swarm lanes.
type SwarmBlackboardEntry struct {
	ID        string `json:"id"`
	Role      string `json:"role"`
	Model     string `json:"model,omitempty"`
	Phase     int    `json:"phase"`
	Kind      string `json:"kind"` // "symbol" | "endpoint" | "crypto" | "hook" | "parity" | "gateway" | "deploy" | "finding"
	Title     string `json:"title"`
	Value     string `json:"value"`
	Evidence  string `json:"evidence,omitempty"`
	Timestamp string `json:"timestamp"`
}

// SwarmAgentLane holds the execution state, reasoning steps, and findings of one specialist role.
type SwarmAgentLane struct {
	Role             string      `json:"role"`
	Phase            int         `json:"phase"`
	TitleEN          string      `json:"title_en"`
	TitleZH          string      `json:"title_zh"`
	ProfileID        string      `json:"profile_id"`
	ProfileName      string      `json:"profile_name,omitempty"`
	Provider         string      `json:"provider,omitempty"`
	Model            string      `json:"model"`
	Status           string      `json:"status"` // pending | running | completed | paused | error | cancelled
	Steps            []AgentStep `json:"steps"`
	Conclusion       string      `json:"conclusion,omitempty"`
	KeyFindings      []string    `json:"key_findings,omitempty"`
	Verdict          string      `json:"verdict,omitempty"` // confirmed | conditional | unproven
	Confidence       float64     `json:"confidence,omitempty"`
	PromptTokens     int         `json:"prompt_tokens"`
	CompletionTokens int         `json:"completion_tokens"`
	TotalTokens      int         `json:"total_tokens"`
	ElapsedMs        int64       `json:"elapsed_ms"`
	Error            string      `json:"error,omitempty"`
	StartedAt        string      `json:"started_at,omitempty"`
	CompletedAt      string      `json:"completed_at,omitempty"`
}

// Clone returns a deep copy of SwarmAgentLane.
func (l SwarmAgentLane) Clone() SwarmAgentLane {
	cp := l
	cp.Steps = cloneAgentSteps(l.Steps)
	if l.KeyFindings != nil {
		cp.KeyFindings = append([]string(nil), l.KeyFindings...)
	}
	return cp
}

// SwarmSynthesis consolidates the 4-phase swarm findings, verified endpoints,
// recovered algorithm, deployment readiness, and remaining gaps.
type SwarmSynthesis struct {
	ExecutiveSummary  string            `json:"executive_summary"`
	PhaseProgress     map[string]string `json:"phase_progress,omitempty"` // static/dynamic/algo/deploy -> concise status
	VerifiedEndpoints []string          `json:"verified_endpoints,omitempty"`
	RecoveredAlgo     string            `json:"recovered_algo,omitempty"`
	DeploymentReady   bool              `json:"deployment_ready"`
	DeploymentPaths   []string          `json:"deployment_paths,omitempty"`
	RemainingGaps     []string          `json:"remaining_gaps,omitempty"`
	RecommendedNext   []string          `json:"recommended_next,omitempty"`
	OverallVerdict    string            `json:"overall_verdict"`
	SynthesisModel    string            `json:"synthesis_model,omitempty"`
	PromptTokens      int               `json:"prompt_tokens,omitempty"`
	CompletionTokens  int               `json:"completion_tokens,omitempty"`
	GeneratedAt       string            `json:"generated_at,omitempty"`
}

// Clone returns a deep copy of SwarmSynthesis.
func (s *SwarmSynthesis) Clone() *SwarmSynthesis {
	if s == nil {
		return nil
	}
	cp := *s
	if s.PhaseProgress != nil {
		cp.PhaseProgress = make(map[string]string, len(s.PhaseProgress))
		for k, v := range s.PhaseProgress {
			cp.PhaseProgress[k] = v
		}
	}
	if s.VerifiedEndpoints != nil {
		cp.VerifiedEndpoints = append([]string(nil), s.VerifiedEndpoints...)
	}
	if s.DeploymentPaths != nil {
		cp.DeploymentPaths = append([]string(nil), s.DeploymentPaths...)
	}
	if s.RemainingGaps != nil {
		cp.RemainingGaps = append([]string(nil), s.RemainingGaps...)
	}
	if s.RecommendedNext != nil {
		cp.RecommendedNext = append([]string(nil), s.RecommendedNext...)
	}
	return &cp
}

// SwarmSession holds the full persisted state of a case-scoped 4-phase RE swarm.
type SwarmSession struct {
	ID                    string                 `json:"id"`
	CaseID                string                 `json:"case_id"`
	CaseName              string                 `json:"case_name,omitempty"`
	Goal                  string                 `json:"goal"`
	ExecutionMode         string                 `json:"execution_mode"`      // "staged" | "concurrent"
	MaxConcurrency        int                    `json:"max_concurrency"`     // 1..6 (default 4)
	MaxStepsPerAgent      int                    `json:"max_steps_per_agent"` // 1..200 or -1 (unlimited)
	TargetAPK             string                 `json:"target_apk,omitempty"`
	PackageName           string                 `json:"package_name,omitempty"`
	TargetSO              string                 `json:"target_so,omitempty"`
	DeviceSerial          string                 `json:"device_serial,omitempty"`
	SkillIDs              []string               `json:"skill_ids,omitempty"`
	SynthesisProfileID    string                 `json:"synthesis_profile_id,omitempty"`
	Status                string                 `json:"status"`
	Lanes                 []SwarmAgentLane       `json:"lanes"`
	Blackboard            []SwarmBlackboardEntry `json:"blackboard"`
	Synthesis             *SwarmSynthesis        `json:"synthesis,omitempty"`
	TotalPromptTokens     int                    `json:"total_prompt_tokens"`
	TotalCompletionTokens int                    `json:"total_completion_tokens"`
	TotalTokens           int                    `json:"total_tokens"`
	ElapsedMs             int64                  `json:"elapsed_ms"`
	LastError             string                 `json:"last_error,omitempty"`
	CreatedAt             string                 `json:"created_at"`
	UpdatedAt             string                 `json:"updated_at"`
}

// Clone returns a deep copy of SwarmSession.
func (s *SwarmSession) Clone() *SwarmSession {
	if s == nil {
		return nil
	}
	cp := *s
	if s.SkillIDs != nil {
		cp.SkillIDs = append([]string(nil), s.SkillIDs...)
	}
	cp.Lanes = make([]SwarmAgentLane, len(s.Lanes))
	for i, lane := range s.Lanes {
		cp.Lanes[i] = lane.Clone()
	}
	cp.Blackboard = make([]SwarmBlackboardEntry, len(s.Blackboard))
	copy(cp.Blackboard, s.Blackboard)
	cp.Synthesis = s.Synthesis.Clone()
	return &cp
}

// SwarmRunRequest specifies parameters for launching, resuming, or sending a follow-up to a RE swarm.
type SwarmRunRequest struct {
	CaseID             string            `json:"case_id"`
	CaseName           string            `json:"case_name,omitempty"`
	Goal               string            `json:"goal"`
	FollowUp           string            `json:"follow_up,omitempty"`
	ExecutionMode      string            `json:"execution_mode,omitempty"`      // "staged" (default) | "concurrent"
	MaxConcurrency     int               `json:"max_concurrency,omitempty"`     // 1..6
	MaxStepsPerAgent   int               `json:"max_steps_per_agent,omitempty"` // 1..200 or -1
	Roles              []string          `json:"roles,omitempty"`               // subset of 4 roles (defaults to all 4)
	RoleModels         map[string]string `json:"role_models,omitempty"`         // role -> profileID override
	SynthesisProfileID string            `json:"synthesis_profile_id,omitempty"`
	SkillIDs           []string          `json:"skill_ids,omitempty"`
	TargetAPK          string            `json:"target_apk,omitempty"`
	PackageName        string            `json:"package_name,omitempty"`
	TargetSO           string            `json:"target_so,omitempty"`
	DeviceSerial       string            `json:"device_serial,omitempty"`
	CaseContextSummary string            `json:"case_context_summary,omitempty"`
	Locale             string            `json:"locale,omitempty"`
	Resume             bool              `json:"resume,omitempty"`
}

// SwarmEvent reports live progress transitions during RunSwarm.
type SwarmEvent struct {
	SessionID string                `json:"session_id"`
	CaseID    string                `json:"case_id"`
	Phase     string                `json:"phase"`
	Role      string                `json:"role,omitempty"`
	Model     string                `json:"model,omitempty"`
	StepIndex int                   `json:"step_index,omitempty"`
	Message   string                `json:"message,omitempty"`
	Step      *AgentStep            `json:"step,omitempty"`
	Entry     *SwarmBlackboardEntry `json:"entry,omitempty"`
	Session   *SwarmSession         `json:"session,omitempty"`
	Timestamp string                `json:"timestamp"`
}

// SwarmToolProvider returns the phase-tailored tool specifications and tool handler for a specialist role.
type SwarmToolProvider func(role string) ([]AgentToolSpec, AgentToolHandler)

// DefaultSwarmRoles returns the 4 curated specialist roles covering the full
// Static -> Dynamic -> Algorithm/Parity -> Deployable Gateway RE lifecycle.
func DefaultSwarmRoles() []SwarmRoleSpec {
	return []SwarmRoleSpec{
		{
			Role:      SwarmRoleStatic,
			Phase:     1,
			TitleEN:   "Static Analyst",
			TitleZH:   "静态逆向分析",
			GoalFocus: "Decompile APK/DEX via JADX, inspect ELF/JNI exports & RegisterNatives tables, scan obfuscation, disassemble native functions, and identify crypto constants/S-boxes.",
			Enabled:   true,
		},
		{
			Role:      SwarmRoleDynamic,
			Phase:     2,
			TitleEN:   "Dynamic Debugger",
			TitleZH:   "动态调试与抓包",
			GoalFocus: "Connect USB/ADB target device, launch the app, attach Frida hooks to runtime JNI/crypto/HTTP entrypoints, capture API traffic flows, and extract live request/signature samples.",
			Enabled:   true,
		},
		{
			Role:      SwarmRoleAlgo,
			Phase:     3,
			TitleEN:   "Algo Restorer",
			TitleZH:   "算法还原与验证",
			GoalFocus: "Correlate static symbols and dynamic captured flows from the Blackboard, identify crypto primitives, reconstruct pure Python/Node or Unidbg/Qiling signers, and prove byte-for-byte parity.",
			Enabled:   true,
		},
		{
			Role:      SwarmRoleDeploy,
			Phase:     4,
			TitleEN:   "Service Deployer",
			TitleZH:   "网关部署与服务化",
			GoalFocus: "Promote parity-verified signers into CAP Gateway /gw/<slug> routes, verify end-to-end signing, and export production OpenAPI, Dockerfile, and docker-compose.yml bundles.",
			Enabled:   true,
		},
	}
}

type activeSwarmRun struct {
	cancel  context.CancelFunc
	session *SwarmSession
	discard bool
	emitMu  sync.Mutex
}

func (a *activeSwarmRun) emit(fn func(SwarmEvent), ev SwarmEvent) {
	if fn == nil {
		return
	}
	if a == nil {
		fn(ev)
		return
	}
	a.emitMu.Lock()
	defer a.emitMu.Unlock()
	fn(ev)
}

// SwarmRunner orchestrates CAP's 4-phase concurrent multi-agent RE swarm with
// a live shared Blackboard, staged or full-concurrent scheduling, atomic 0600
// per-case persistence under <capDir>/ai-swarm/<safeCaseID>.json, and UsageStore telemetry.
type SwarmRunner struct {
	capDir   string
	swarmDir string
	store    *ConfigStore
	client   *Client

	fileMu     sync.Mutex // lock order: always acquire fileMu before mu
	mu         sync.Mutex
	usage      *UsageStore
	skillStore *SkillStore
	onUsage    func(UsageRecord)
	active     map[string]*activeSwarmRun
}

// NewSwarmRunner constructs a SwarmRunner persisting per-case swarm sessions under <capDir>/ai-swarm/.
func NewSwarmRunner(capDir string, store *ConfigStore, client *Client) *SwarmRunner {
	dir := strings.TrimSpace(capDir)
	if dir == "" && store != nil {
		dir = filepath.Dir(store.Path())
	}
	if dir == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			dir = filepath.Join(home, ".cap")
		} else {
			dir = filepath.Join(os.TempDir(), "cap")
		}
	}
	if client == nil {
		client = NewClient()
	}
	return &SwarmRunner{
		capDir:   dir,
		swarmDir: filepath.Join(dir, "ai-swarm"),
		store:    store,
		client:   client,
		active:   make(map[string]*activeSwarmRun),
	}
}

// SwarmDir returns the directory where per-case swarm session JSON files are stored.
func (r *SwarmRunner) SwarmDir() string {
	if r == nil {
		return ""
	}
	return r.swarmDir
}

// SetUsageStore attaches a UsageStore so every swarm agent turn and synthesis call is recorded.
func (r *SwarmRunner) SetUsageStore(u *UsageStore) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.usage = u
	r.mu.Unlock()
}

// SetUsageCallback attaches an optional callback invoked for every LLM completion in the swarm.
func (r *SwarmRunner) SetUsageCallback(fn func(UsageRecord)) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.onUsage = fn
	r.mu.Unlock()
}

// SetSkillStore attaches an optional SkillStore so requested RE skills can be injected into specialist prompts.
func (r *SwarmRunner) SetSkillStore(s *SkillStore) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.skillStore = s
	r.mu.Unlock()
}

func (r *SwarmRunner) resolveSwarmSkills(ids []string) []RESkill {
	if r == nil || len(ids) == 0 {
		return nil
	}
	r.mu.Lock()
	ss := r.skillStore
	r.mu.Unlock()
	if ss == nil {
		return nil
	}
	return ss.ResolveEnabled(ids, SkillRoleAgent)
}

func (r *SwarmRunner) recordUsage(rec UsageRecord) {
	if r == nil {
		return
	}
	if rec.TotalTokens <= 0 {
		rec.TotalTokens = rec.PromptTokens + rec.CompletionTokens
	}
	r.mu.Lock()
	u := r.usage
	cb := r.onUsage
	r.mu.Unlock()

	if u != nil {
		_ = u.Record(rec)
	}
	if cb != nil {
		cb(rec)
	}
}

// --- Session Lifecycle & Persistence ---

// GetSession returns the live active or persisted SwarmSession for caseID.
// Loaded disk steps are marked Cached: true. If no session exists yet, an idle
// SwarmSession with non-nil slices is returned.
func (r *SwarmRunner) GetSession(caseID string) (*SwarmSession, error) {
	cleanID := strings.TrimSpace(caseID)
	path, err := r.swarmFilePath(cleanID)
	if err != nil {
		return nil, err
	}

	r.fileMu.Lock()
	defer r.fileMu.Unlock()

	r.mu.Lock()
	if act, ok := r.active[cleanID]; ok && act != nil && !act.discard && act.session != nil {
		snap := act.session.Clone()
		r.mu.Unlock()
		return snap, nil
	}
	r.mu.Unlock()

	sess, exists, err := readSwarmSessionFile(path)
	if err != nil {
		return nil, err
	}
	if !exists {
		return newIdleSwarmSession(cleanID), nil
	}
	markSwarmSessionCached(sess)
	normalizeDetachedSwarmStatus(sess)
	return sess, nil
}

// ListSessions returns all persisted and active swarm sessions sorted by UpdatedAt descending.
func (r *SwarmRunner) ListSessions() ([]*SwarmSession, error) {
	r.fileMu.Lock()
	defer r.fileMu.Unlock()

	byID := make(map[string]*SwarmSession)

	entries, err := os.ReadDir(r.swarmDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read swarm session directory: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		sess, exists, readErr := readSwarmSessionFile(filepath.Join(r.swarmDir, name))
		if readErr != nil || !exists || strings.TrimSpace(sess.CaseID) == "" {
			continue
		}
		markSwarmSessionCached(sess)
		normalizeDetachedSwarmStatus(sess)
		byID[sess.CaseID] = sess
	}

	r.mu.Lock()
	for id, act := range r.active {
		if act != nil && !act.discard && act.session != nil {
			byID[id] = act.session.Clone()
		}
	}
	r.mu.Unlock()

	list := make([]*SwarmSession, 0, len(byID))
	for _, sess := range byID {
		list = append(list, sess)
	}
	sort.Slice(list, func(i, j int) bool {
		ti, okI := parseTimestamp(list[i].UpdatedAt)
		tj, okJ := parseTimestamp(list[j].UpdatedAt)
		if okI && okJ && !ti.Equal(tj) {
			return ti.After(tj)
		}
		if list[i].UpdatedAt != list[j].UpdatedAt {
			return list[i].UpdatedAt > list[j].UpdatedAt
		}
		return list[i].CaseID < list[j].CaseID
	})
	return list, nil
}

// ClearSession cancels any active swarm run for caseID and deletes its persisted JSON file.
func (r *SwarmRunner) ClearSession(caseID string) error {
	cleanID := strings.TrimSpace(caseID)
	path, err := r.swarmFilePath(cleanID)
	if err != nil {
		return err
	}

	var cancel context.CancelFunc
	r.mu.Lock()
	if act, ok := r.active[cleanID]; ok && act != nil {
		act.discard = true
		cancel = act.cancel
		delete(r.active, cleanID)
	}
	r.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	r.fileMu.Lock()
	defer r.fileMu.Unlock()
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove swarm session %q: %w", cleanID, err)
	}
	return nil
}

// CancelSwarm cancels the currently running swarm for caseID, reporting whether one was active.
func (r *SwarmRunner) CancelSwarm(caseID string) bool {
	cleanID := strings.TrimSpace(caseID)
	if cleanID == "" {
		return false
	}
	r.mu.Lock()
	act, ok := r.active[cleanID]
	var cancel context.CancelFunc
	if ok && act != nil {
		cancel = act.cancel
	}
	r.mu.Unlock()

	if cancel != nil {
		cancel()
		return true
	}
	return false
}

// CancelAll cancels all currently active swarm runs across all cases.
func (r *SwarmRunner) CancelAll() {
	r.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(r.active))
	for _, act := range r.active {
		if act != nil && act.cancel != nil {
			cancels = append(cancels, act.cancel)
		}
	}
	r.mu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
}

// --- Core Multi-Agent RE Swarm Execution ---

// RunSwarm orchestrates the 4-phase concurrent RE swarm in either "staged" or
// "concurrent" mode, sharing discoveries via a live thread-safe Blackboard,
// synthesizing a 4-phase summary, and persisting state atomically per case.
func (r *SwarmRunner) RunSwarm(
	ctx context.Context,
	req SwarmRunRequest,
	toolProvider SwarmToolProvider,
	emit func(SwarmEvent),
) (*SwarmSession, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	caseID := strings.TrimSpace(req.CaseID)
	path, err := r.swarmFilePath(caseID)
	if err != nil {
		return nil, err
	}

	goal := strings.TrimSpace(req.Goal)
	followUp := strings.TrimSpace(req.FollowUp)
	if !req.Resume && followUp == "" && goal == "" {
		return nil, errors.New("goal is required")
	}

	// Register active slot early so concurrent launches for the same case are rejected cleanly.
	runCtx, cancel := context.WithCancel(ctx)
	active := &activeSwarmRun{cancel: cancel}
	if err := r.registerActiveRun(caseID, active); err != nil {
		cancel()
		return nil, err
	}
	defer r.unregisterActiveRun(caseID, active, cancel)

	// Load existing session when resuming or sending a follow-up.
	var existing *SwarmSession
	if req.Resume || followUp != "" {
		r.fileMu.Lock()
		loaded, exists, loadErr := readSwarmSessionFile(path)
		r.fileMu.Unlock()
		if loadErr != nil {
			return nil, loadErr
		}
		if exists && loaded != nil {
			markSwarmSessionCached(loaded)
			normalizeDetachedSwarmStatus(loaded)
			existing = loaded
		}
	}

	// Determine effective role list.
	requestedRoles := req.Roles
	if len(requestedRoles) == 0 && existing != nil && len(existing.Lanes) > 0 {
		requestedRoles = make([]string, 0, len(existing.Lanes))
		for _, lane := range existing.Lanes {
			requestedRoles = append(requestedRoles, lane.Role)
		}
	}
	roleSpecs, err := resolveSwarmRoleSpecs(requestedRoles)
	if err != nil {
		return nil, err
	}

	// Resolve per-role profiles and synthesis profile.
	existingProfileByRole := make(map[string]string)
	if existing != nil {
		for _, lane := range existing.Lanes {
			if strings.TrimSpace(lane.ProfileID) != "" {
				existingProfileByRole[lane.Role] = strings.TrimSpace(lane.ProfileID)
			}
		}
	}

	roleProfiles := make(map[string]ProviderConfig, len(roleSpecs))
	var firstProfile ProviderConfig
	for i, spec := range roleSpecs {
		overrideID := ""
		if req.RoleModels != nil {
			overrideID = strings.TrimSpace(req.RoleModels[spec.Role])
		}
		if overrideID == "" && existing != nil {
			// On resume/follow-up, prefer previously bound profile if it still exists and is enabled.
			if prevID := existingProfileByRole[spec.Role]; prevID != "" {
				if p, pErr := r.resolveSingleProfile(prevID); pErr == nil {
					roleProfiles[spec.Role] = p
					if i == 0 {
						firstProfile = p
					}
					continue
				}
			}
		}
		p, pErr := r.resolveSingleProfile(overrideID)
		if pErr != nil {
			return nil, fmt.Errorf("resolve model for role %s: %w", spec.Role, pErr)
		}
		roleProfiles[spec.Role] = p
		if i == 0 {
			firstProfile = p
		}
	}

	synthOverride := strings.TrimSpace(req.SynthesisProfileID)
	if synthOverride == "" && existing != nil && strings.TrimSpace(existing.SynthesisProfileID) != "" {
		if _, pErr := r.resolveSingleProfile(existing.SynthesisProfileID); pErr == nil {
			synthOverride = strings.TrimSpace(existing.SynthesisProfileID)
		}
	}
	synthProfile, err := r.resolveSynthesisProfile(synthOverride, firstProfile)
	if err != nil {
		return nil, fmt.Errorf("resolve synthesis model: %w", err)
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	locale := NormalizeLocale(req.Locale)
	runStart := time.Now()
	priorElapsedMs := int64(0)

	var session *SwarmSession
	if existing != nil {
		session = existing
		priorElapsedMs = session.ElapsedMs
		if strings.TrimSpace(req.CaseName) != "" {
			session.CaseName = strings.TrimSpace(req.CaseName)
		}
		if goal != "" && strings.TrimSpace(session.Goal) == "" {
			session.Goal = goal
		}
		if strings.TrimSpace(req.ExecutionMode) != "" {
			session.ExecutionMode = normalizeSwarmExecMode(req.ExecutionMode)
		} else {
			session.ExecutionMode = normalizeSwarmExecMode(session.ExecutionMode)
		}
		if req.MaxConcurrency > 0 {
			session.MaxConcurrency = normalizeSwarmConcurrency(req.MaxConcurrency)
		} else {
			session.MaxConcurrency = normalizeSwarmConcurrency(session.MaxConcurrency)
		}
		if req.MaxStepsPerAgent != 0 {
			session.MaxStepsPerAgent = normalizeSwarmMaxSteps(req.MaxStepsPerAgent)
		} else {
			session.MaxStepsPerAgent = normalizeSwarmMaxSteps(session.MaxStepsPerAgent)
		}
		if strings.TrimSpace(req.TargetAPK) != "" {
			session.TargetAPK = strings.TrimSpace(req.TargetAPK)
		}
		if strings.TrimSpace(req.PackageName) != "" {
			session.PackageName = strings.TrimSpace(req.PackageName)
		}
		if strings.TrimSpace(req.TargetSO) != "" {
			session.TargetSO = strings.TrimSpace(req.TargetSO)
		}
		if strings.TrimSpace(req.DeviceSerial) != "" {
			session.DeviceSerial = strings.TrimSpace(req.DeviceSerial)
		}
		if len(req.SkillIDs) > 0 {
			session.SkillIDs = dedupeStrings(req.SkillIDs)
		}
		session.SynthesisProfileID = synthProfile.ID
		if session.ID == "" {
			session.ID = generateHarnessID("swm")
		}
		if session.CreatedAt == "" {
			session.CreatedAt = now
		}
		if session.Blackboard == nil {
			session.Blackboard = []SwarmBlackboardEntry{}
		}

		// Reconcile existing lanes with resolved roleSpecs.
		existingByRole := make(map[string]SwarmAgentLane, len(session.Lanes))
		for _, lane := range session.Lanes {
			existingByRole[lane.Role] = lane
		}
		reconciled := make([]SwarmAgentLane, 0, len(roleSpecs))
		for _, spec := range roleSpecs {
			prof := roleProfiles[spec.Role]
			if prev, ok := existingByRole[spec.Role]; ok {
				prev.Phase = spec.Phase
				prev.TitleEN = spec.TitleEN
				prev.TitleZH = spec.TitleZH
				prev.ProfileID = prof.ID
				prev.ProfileName = prof.Name
				prev.Provider = prof.Provider
				prev.Model = prof.Model
				if prev.Steps == nil {
					prev.Steps = []AgentStep{}
				}
				reconciled = append(reconciled, prev)
			} else {
				reconciled = append(reconciled, newPendingSwarmLane(spec, prof))
			}
		}
		session.Lanes = reconciled
	} else {
		effectiveGoal := goal
		if effectiveGoal == "" {
			effectiveGoal = followUp
		}
		if effectiveGoal == "" {
			return nil, errors.New("goal is required")
		}
		lanes := make([]SwarmAgentLane, 0, len(roleSpecs))
		for _, spec := range roleSpecs {
			lanes = append(lanes, newPendingSwarmLane(spec, roleProfiles[spec.Role]))
		}
		session = &SwarmSession{
			ID:                 generateHarnessID("swm"),
			CaseID:             caseID,
			CaseName:           strings.TrimSpace(req.CaseName),
			Goal:               effectiveGoal,
			ExecutionMode:      normalizeSwarmExecMode(req.ExecutionMode),
			MaxConcurrency:     normalizeSwarmConcurrency(req.MaxConcurrency),
			MaxStepsPerAgent:   normalizeSwarmMaxSteps(req.MaxStepsPerAgent),
			TargetAPK:          strings.TrimSpace(req.TargetAPK),
			PackageName:        strings.TrimSpace(req.PackageName),
			TargetSO:           strings.TrimSpace(req.TargetSO),
			DeviceSerial:       strings.TrimSpace(req.DeviceSerial),
			SkillIDs:           dedupeStrings(req.SkillIDs),
			SynthesisProfileID: synthProfile.ID,
			Status:             SwarmStatusRunning,
			Lanes:              lanes,
			Blackboard:         []SwarmBlackboardEntry{},
			CreatedAt:          now,
			UpdatedAt:          now,
		}
	}

	session.Status = SwarmStatusRunning
	session.LastError = ""
	recomputeSwarmTotalsLocked(session)

	r.mu.Lock()
	active.session = session
	r.mu.Unlock()

	if err := r.persistSession(active, path); err != nil {
		return nil, err
	}

	active.emit(emit, SwarmEvent{
		SessionID: session.ID,
		CaseID:    caseID,
		Phase:     SwarmEventStarted,
		Message:   fmt.Sprintf("Swarm started (%s mode, %d specialist lane(s), concurrency=%d).", session.ExecutionMode, len(session.Lanes), session.MaxConcurrency),
		Session:   r.snapshotActive(active),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})

	// Resolve skills once for the run.
	activeSkills := r.resolveSwarmSkills(session.SkillIDs)

	// Decide which lane indices should execute in this invocation.
	runnable := make([]bool, len(session.Lanes))
	for i, lane := range session.Lanes {
		if followUp != "" {
			runnable[i] = true
			continue
		}
		if req.Resume && existing != nil && lane.Status == SwarmLaneStatusCompleted {
			runnable[i] = false
			continue
		}
		runnable[i] = true
	}

	// Build waves according to ExecutionMode.
	var waves [][]int
	if session.ExecutionMode == SwarmExecConcurrent {
		all := make([]int, 0, len(session.Lanes))
		for i := range session.Lanes {
			if runnable[i] {
				all = append(all, i)
			}
		}
		if len(all) > 0 {
			waves = append(waves, all)
		}
	} else {
		// Staged: Wave 1 (phase 1 & 2 concurrently) -> Wave 2 (phase 3) -> Wave 3 (phase 4)
		var wave1, wave2, wave3 []int
		for i, lane := range session.Lanes {
			if !runnable[i] {
				continue
			}
			switch {
			case lane.Phase <= 2:
				wave1 = append(wave1, i)
			case lane.Phase == 3:
				wave2 = append(wave2, i)
			default:
				wave3 = append(wave3, i)
			}
		}
		if len(wave1) > 0 {
			waves = append(waves, wave1)
		}
		if len(wave2) > 0 {
			waves = append(waves, wave2)
		}
		if len(wave3) > 0 {
			waves = append(waves, wave3)
		}
	}

	roleSpecMap := make(map[string]SwarmRoleSpec, len(roleSpecs))
	for _, spec := range roleSpecs {
		roleSpecMap[spec.Role] = spec
	}

	sem := make(chan struct{}, session.MaxConcurrency)
	for _, wave := range waves {
		if runCtx.Err() != nil {
			r.markPendingLanesCancelled(active)
			break
		}
		var wg sync.WaitGroup
		for _, laneIdx := range wave {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-runCtx.Done():
					r.markLaneCancelled(active, idx)
					return
				}
				r.mu.Lock()
				roleName := active.session.Lanes[idx].Role
				r.mu.Unlock()
				spec := roleSpecMap[roleName]
				prof := roleProfiles[roleName]
				r.executeLane(runCtx, active, path, idx, spec, prof, req, followUp, activeSkills, locale, toolProvider, emit)
			}(laneIdx)
		}
		wg.Wait()
	}

	// Handle cancellation cleanly.
	if runCtx.Err() != nil {
		r.mu.Lock()
		for i := range active.session.Lanes {
			st := active.session.Lanes[i].Status
			if st == SwarmLaneStatusPending || st == SwarmLaneStatusRunning {
				active.session.Lanes[i].Status = SwarmLaneStatusCancelled
				active.session.Lanes[i].CompletedAt = time.Now().UTC().Format(time.RFC3339Nano)
			}
		}
		active.session.Status = SwarmStatusCancelled
		active.session.ElapsedMs = priorElapsedMs + time.Since(runStart).Milliseconds()
		recomputeSwarmTotalsLocked(active.session)
		r.mu.Unlock()

		_ = r.persistSession(active, path)
		snap := r.snapshotActive(active)
		active.emit(emit, SwarmEvent{
			SessionID: snap.ID,
			CaseID:    caseID,
			Phase:     SwarmEventCancelled,
			Message:   "Swarm cancelled.",
			Session:   snap,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
		return snap, nil
	}

	// Tally lane outcomes.
	r.mu.Lock()
	usableCount := 0
	pausedCount := 0
	var firstLaneErr string
	for _, lane := range active.session.Lanes {
		switch lane.Status {
		case SwarmLaneStatusCompleted:
			usableCount++
		case SwarmLaneStatusPaused:
			pausedCount++
			if len(lane.Steps) > 0 || strings.TrimSpace(lane.Conclusion) != "" {
				usableCount++
			}
		case SwarmLaneStatusError:
			if firstLaneErr == "" && strings.TrimSpace(lane.Error) != "" {
				firstLaneErr = fmt.Sprintf("%s: %s", lane.Role, lane.Error)
			}
		}
	}
	r.mu.Unlock()

	if usableCount == 0 {
		errMsg := "all specialist swarm lanes failed"
		if firstLaneErr != "" {
			errMsg = fmt.Sprintf("all specialist swarm lanes failed (%s)", firstLaneErr)
		}
		r.mu.Lock()
		active.session.Status = SwarmStatusError
		active.session.LastError = errMsg
		active.session.ElapsedMs = priorElapsedMs + time.Since(runStart).Milliseconds()
		recomputeSwarmTotalsLocked(active.session)
		r.mu.Unlock()

		_ = r.persistSession(active, path)
		snap := r.snapshotActive(active)
		active.emit(emit, SwarmEvent{
			SessionID: snap.ID,
			CaseID:    caseID,
			Phase:     SwarmEventError,
			Message:   errMsg,
			Session:   snap,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
		return snap, errors.New(errMsg)
	}

	// Synthesize 4-phase lead report.
	r.mu.Lock()
	active.session.Status = SwarmStatusSynthesizing
	r.mu.Unlock()
	_ = r.persistSession(active, path)

	active.emit(emit, SwarmEvent{
		SessionID: session.ID,
		CaseID:    caseID,
		Phase:     SwarmEventSynthesizing,
		Model:     synthProfile.Model,
		Message:   fmt.Sprintf("Synthesizing 4-phase swarm findings across %d lane(s)...", len(session.Lanes)),
		Session:   r.snapshotActive(active),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})

	snapForSynth := r.snapshotActive(active)
	synthesis, synthCancelled := r.synthesizeSwarm(runCtx, snapForSynth, synthProfile, locale)
	if synthCancelled || runCtx.Err() != nil {
		r.mu.Lock()
		active.session.Status = SwarmStatusCancelled
		active.session.ElapsedMs = priorElapsedMs + time.Since(runStart).Milliseconds()
		recomputeSwarmTotalsLocked(active.session)
		r.mu.Unlock()

		_ = r.persistSession(active, path)
		snap := r.snapshotActive(active)
		active.emit(emit, SwarmEvent{
			SessionID: snap.ID,
			CaseID:    caseID,
			Phase:     SwarmEventCancelled,
			Message:   "Swarm cancelled during 4-phase synthesis.",
			Session:   snap,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
		return snap, nil
	}

	finalStatus := SwarmStatusCompleted
	finalPhase := SwarmEventCompleted
	finalMsg := "Swarm completed."
	if pausedCount > 0 {
		finalStatus = SwarmStatusPaused
		finalPhase = SwarmEventPaused
		finalMsg = fmt.Sprintf("Swarm paused (%d lane(s) awaiting continuation).", pausedCount)
	}

	r.mu.Lock()
	active.session.Synthesis = synthesis
	active.session.Status = finalStatus
	active.session.ElapsedMs = priorElapsedMs + time.Since(runStart).Milliseconds()
	recomputeSwarmTotalsLocked(active.session)
	r.mu.Unlock()

	if err := r.persistSession(active, path); err != nil {
		return nil, err
	}
	finalSnap := r.snapshotActive(active)
	active.emit(emit, SwarmEvent{
		SessionID: finalSnap.ID,
		CaseID:    caseID,
		Phase:     finalPhase,
		Message:   finalMsg,
		Session:   finalSnap,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
	return finalSnap, nil
}

// executeLane runs one specialist agent ReAct loop and updates active.session.Lanes[laneIdx].
func (r *SwarmRunner) executeLane(
	ctx context.Context,
	active *activeSwarmRun,
	path string,
	laneIdx int,
	spec SwarmRoleSpec,
	profile ProviderConfig,
	req SwarmRunRequest,
	followUp string,
	skills []RESkill,
	locale string,
	toolProvider SwarmToolProvider,
	emit func(SwarmEvent),
) {
	cfg := r.getConfigSafe()
	profileSecrets := collectProfileSecrets(profile)
	laneStart := time.Now()
	startedAt := laneStart.UTC().Format(time.RFC3339Nano)

	var tools []AgentToolSpec
	var execTool AgentToolHandler
	if toolProvider != nil {
		tools, execTool = toolProvider(spec.Role)
	}
	toolMap := make(map[string]AgentToolSpec, len(tools))
	for _, t := range tools {
		if name := strings.TrimSpace(t.Name); name != "" {
			toolMap[name] = t
		}
	}

	r.mu.Lock()
	sessionID := active.session.ID
	caseID := active.session.CaseID
	maxSteps := active.session.MaxStepsPerAgent
	lane := &active.session.Lanes[laneIdx]
	lane.Status = SwarmLaneStatusRunning
	lane.Error = ""
	if lane.StartedAt == "" {
		lane.StartedAt = startedAt
	}
	steps := cloneAgentSteps(lane.Steps)
	promptTokens := lane.PromptTokens
	completionTokens := lane.CompletionTokens
	priorLaneElapsedMs := lane.ElapsedMs
	r.mu.Unlock()

	followUpStartIdx := len(steps)

	_ = r.persistSession(active, path)
	active.emit(emit, SwarmEvent{
		SessionID: sessionID,
		CaseID:    caseID,
		Phase:     SwarmEventAgentStarted,
		Role:      spec.Role,
		Model:     profile.Model,
		StepIndex: len(steps),
		Message:   fmt.Sprintf("Started specialist lane %s (%s)", spec.TitleEN, profile.Model),
		Session:   r.snapshotActive(active),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})

	systemPrompt := buildSwarmLaneSystemPrompt(spec, tools, locale, skills)

	finishLane := func(status, conclusion string, findings []string, verdict string, confidence float64, errMsg string, lastStep *AgentStep) {
		completedAt := time.Now().UTC().Format(time.RFC3339Nano)
		elapsedMs := priorLaneElapsedMs + time.Since(laneStart).Milliseconds()

		r.mu.Lock()
		ln := &active.session.Lanes[laneIdx]
		ln.Status = status
		ln.Steps = cloneAgentSteps(steps)
		if conclusion != "" || status != SwarmLaneStatusCancelled {
			ln.Conclusion = conclusion
		}
		if len(findings) > 0 {
			ln.KeyFindings = mergeUniqueStrings(ln.KeyFindings, findings)
		}
		if verdict != "" {
			ln.Verdict = verdict
		}
		if confidence > 0 {
			ln.Confidence = confidence
		}
		ln.PromptTokens = promptTokens
		ln.CompletionTokens = completionTokens
		ln.TotalTokens = promptTokens + completionTokens
		ln.ElapsedMs = elapsedMs
		ln.Error = errMsg
		ln.CompletedAt = completedAt
		recomputeSwarmTotalsLocked(active.session)
		r.mu.Unlock()

		_ = r.persistSession(active, path)
		msg := fmt.Sprintf("Specialist %s finished (%s)", spec.Role, status)
		if errMsg != "" {
			msg = fmt.Sprintf("Specialist %s failed: %s", spec.Role, errMsg)
		}
		var stepCopy *AgentStep
		if lastStep != nil {
			stepCopy = stepPtr(lastStep.Clone())
		}
		active.emit(emit, SwarmEvent{
			SessionID: sessionID,
			CaseID:    caseID,
			Phase:     SwarmEventAgentDone,
			Role:      spec.Role,
			Model:     profile.Model,
			StepIndex: len(steps),
			Message:   msg,
			Step:      stepCopy,
			Session:   r.snapshotActive(active),
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
	}

	stepBudget := maxSteps
	for iter := 0; stepBudget < 0 || iter < stepBudget; iter++ {
		if ctx.Err() != nil {
			finishLane(SwarmLaneStatusCancelled, "", nil, "", 0, "", nil)
			return
		}

		stepIdx := len(steps) + 1
		stepStart := time.Now()

		// Capture live Blackboard + peer lane summaries before each LLM turn.
		sessSnap := r.snapshotActive(active)
		userPrompt := buildSwarmLaneUserPrompt(sessSnap, spec, req.CaseContextSummary, steps, followUp, followUpStartIdx, iter+1, stepBudget, cfg.RedactSecrets)

		// Emit agent_thinking BEFORE the LLM call so the UI immediately reflects live reasoning.
		active.emit(emit, SwarmEvent{
			SessionID: sessionID,
			CaseID:    caseID,
			Phase:     SwarmEventAgentThinking,
			Role:      spec.Role,
			Model:     profile.Model,
			StepIndex: stepIdx,
			Message:   fmt.Sprintf("Step %d: thinking...", stepIdx),
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})

		llmStart := time.Now()
		comp, err := r.client.Complete(ctx, profile, systemPrompt, userPrompt)
		llmLatencyMs := time.Since(llmStart).Milliseconds()

		if ctx.Err() != nil {
			finishLane(SwarmLaneStatusCancelled, "", nil, "", 0, "", nil)
			return
		}
		if err != nil {
			r.recordUsage(UsageRecord{
				Kind:      UsageKindSwarm,
				ProfileID: profile.ID,
				Provider:  profile.Provider,
				Model:     profile.Model,
				CaseID:    caseID,
				Scope:     spec.Role,
				Label:     fmt.Sprintf("swarm %s step #%d", spec.Role, stepIdx),
				LatencyMs: llmLatencyMs,
				Success:   false,
			})
			errMsg := RedactLiteralSecrets(err.Error(), profileSecrets...)
			finishLane(SwarmLaneStatusError, "", nil, HarnessVerdictUnproven, 0, errMsg, nil)
			return
		}

		decision := parseSwarmAgentDecision(comp.Content)
		usageLabel := fmt.Sprintf("swarm %s step #%d", spec.Role, stepIdx)
		switch decision.Action {
		case "tool":
			if decision.Tool != "" {
				usageLabel = fmt.Sprintf("swarm %s step #%d · %s", spec.Role, stepIdx, decision.Tool)
			}
		case "finish", "ask_user":
			usageLabel = fmt.Sprintf("swarm %s step #%d · %s", spec.Role, stepIdx, decision.Action)
		}
		r.recordUsage(UsageRecord{
			Kind:             UsageKindSwarm,
			ProfileID:        profile.ID,
			Provider:         profile.Provider,
			Model:            profile.Model,
			CaseID:           caseID,
			Scope:            spec.Role,
			Label:            usageLabel,
			PromptTokens:     comp.PromptTokens,
			CompletionTokens: comp.CompletionTokens,
			TotalTokens:      comp.PromptTokens + comp.CompletionTokens,
			LatencyMs:        llmLatencyMs,
			Success:          true,
		})

		promptTokens += comp.PromptTokens
		completionTokens += comp.CompletionTokens

		combinedThinking := combineThinking(comp.Thinking, decision.Thought)
		if combinedThinking != "" {
			combinedThinking = RedactLiteralSecrets(combinedThinking, profileSecrets...)
		}

		step := AgentStep{
			Index:            stepIdx,
			Timestamp:        time.Now().UTC().Format(time.RFC3339),
			Status:           "thinking",
			Thinking:         combinedThinking,
			Plan:             RedactLiteralSecrets(strings.TrimSpace(decision.Plan), profileSecrets...),
			PromptTokens:     comp.PromptTokens,
			CompletionTokens: comp.CompletionTokens,
		}

		// Publish any explicit Blackboard entries immediately so peer lanes can observe them live!
		if len(decision.Blackboard) > 0 {
			r.publishBlackboardEntries(active, path, spec, profile.Model, decision.Blackboard, cfg.RedactSecrets, profileSecrets, emit)
		}

		if decision.Action == "finish" || decision.Action == "ask_user" {
			summary := strings.TrimSpace(decision.Summary)
			if summary == "" {
				summary = strings.TrimSpace(decision.Plan)
			}
			if summary == "" {
				summary = strings.TrimSpace(comp.Content)
			}
			summary = sanitizeAgentOutput(summary, cfg.RedactSecrets, profileSecrets)

			step.Status = "done"
			step.Output = summary
			step.DurationMs = time.Since(stepStart).Milliseconds()
			steps = append(steps, step)

			findings := sanitizeFindings(decision.KeyFindings, summary, cfg.RedactSecrets, profileSecrets)
			verdict := normalizeVerdict(decision.Verdict, summary)
			confidence := normalizeConfidence(decision.Confidence, verdict)

			// Automatically publish completed key_findings to the shared Blackboard.
			if len(findings) > 0 {
				autoEntries := findingsToBlackboardDrafts(spec.Role, findings)
				r.publishBlackboardEntries(active, path, spec, profile.Model, autoEntries, cfg.RedactSecrets, profileSecrets, emit)
			}

			laneStatus := SwarmLaneStatusCompleted
			if decision.Action == "ask_user" {
				laneStatus = SwarmLaneStatusPaused
			}
			finishLane(laneStatus, summary, findings, verdict, confidence, "", &step)
			return
		}

		// Tool invocation step.
		toolName := strings.TrimSpace(decision.Tool)
		step.Tool = toolName
		step.ToolArgs = cloneAnyMap(decision.Args)

		if len(toolMap) > 0 {
			if _, known := toolMap[toolName]; !known {
				step.Status = "error"
				step.Error = fmt.Sprintf("unknown tool %q for role %s", toolName, spec.Role)
				step.DurationMs = time.Since(stepStart).Milliseconds()
				steps = append(steps, step)

				r.syncLaneStepsLocked(active, laneIdx, steps, promptTokens, completionTokens)
				_ = r.persistSession(active, path)
				active.emit(emit, SwarmEvent{
					SessionID: sessionID,
					CaseID:    caseID,
					Phase:     SwarmEventAgentToolDone,
					Role:      spec.Role,
					Model:     profile.Model,
					StepIndex: step.Index,
					Message:   step.Error,
					Step:      stepPtr(step.Clone()),
					Session:   r.snapshotActive(active),
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				})
				continue
			}
		}

		step.Status = "running"
		active.emit(emit, SwarmEvent{
			SessionID: sessionID,
			CaseID:    caseID,
			Phase:     SwarmEventAgentToolStart,
			Role:      spec.Role,
			Model:     profile.Model,
			StepIndex: step.Index,
			Message:   fmt.Sprintf("Running tool %s", step.Tool),
			Step:      stepPtr(step.Clone()),
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})

		toolOut, toolErr := invokeAgentTool(ctx, execTool, AgentToolCall{
			Tool: step.Tool,
			Args: cloneAnyMap(step.ToolArgs),
		})
		step.DurationMs = time.Since(stepStart).Milliseconds()

		if ctx.Err() != nil {
			step.Status = "skipped"
			step.Error = "cancelled during tool execution"
			steps = append(steps, step)
			finishLane(SwarmLaneStatusCancelled, "", nil, "", 0, "", &step)
			return
		}

		cleanOut := sanitizeAgentOutput(toolOut, cfg.RedactSecrets, profileSecrets)
		if toolErr != nil {
			step.Status = "error"
			step.Output = cleanOut
			step.Error = RedactLiteralSecrets(toolErr.Error(), profileSecrets...)
		} else {
			step.Status = "done"
			step.Output = cleanOut
		}
		steps = append(steps, step)

		r.syncLaneStepsLocked(active, laneIdx, steps, promptTokens, completionTokens)
		_ = r.persistSession(active, path)
		active.emit(emit, SwarmEvent{
			SessionID: sessionID,
			CaseID:    caseID,
			Phase:     SwarmEventAgentToolDone,
			Role:      spec.Role,
			Model:     profile.Model,
			StepIndex: step.Index,
			Message:   fmt.Sprintf("Tool %s finished (%s)", step.Tool, step.Status),
			Step:      stepPtr(step.Clone()),
			Session:   r.snapshotActive(active),
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
	}

	// Exhausted finite step budget without explicit finish.
	partialConclusion := buildPartialConclusionFromSteps(steps)
	findings := sanitizeFindings(nil, partialConclusion, cfg.RedactSecrets, profileSecrets)
	verdict := HarnessVerdictConditional
	if partialConclusion == "" {
		verdict = HarnessVerdictUnproven
	}
	if len(findings) > 0 {
		autoEntries := findingsToBlackboardDrafts(spec.Role, findings)
		r.publishBlackboardEntries(active, path, spec, profile.Model, autoEntries, cfg.RedactSecrets, profileSecrets, emit)
	}
	var lastStep *AgentStep
	if len(steps) > 0 {
		lastStep = &steps[len(steps)-1]
	}
	finishLane(SwarmLaneStatusPaused, partialConclusion, findings, verdict, normalizeConfidence(0, verdict), "", lastStep)
}

func (r *SwarmRunner) syncLaneStepsLocked(
	active *activeSwarmRun,
	laneIdx int,
	steps []AgentStep,
	promptTokens, completionTokens int,
) {
	r.mu.Lock()
	ln := &active.session.Lanes[laneIdx]
	ln.Steps = cloneAgentSteps(steps)
	ln.PromptTokens = promptTokens
	ln.CompletionTokens = completionTokens
	ln.TotalTokens = promptTokens + completionTokens
	recomputeSwarmTotalsLocked(active.session)
	r.mu.Unlock()
}

func (r *SwarmRunner) markLaneCancelled(active *activeSwarmRun, laneIdx int) {
	r.mu.Lock()
	if active != nil && active.session != nil && laneIdx >= 0 && laneIdx < len(active.session.Lanes) {
		st := active.session.Lanes[laneIdx].Status
		if st == SwarmLaneStatusPending || st == SwarmLaneStatusRunning {
			active.session.Lanes[laneIdx].Status = SwarmLaneStatusCancelled
			active.session.Lanes[laneIdx].CompletedAt = time.Now().UTC().Format(time.RFC3339Nano)
		}
	}
	r.mu.Unlock()
}

func (r *SwarmRunner) markPendingLanesCancelled(active *activeSwarmRun) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	r.mu.Lock()
	if active != nil && active.session != nil {
		for i := range active.session.Lanes {
			if active.session.Lanes[i].Status == SwarmLaneStatusPending {
				active.session.Lanes[i].Status = SwarmLaneStatusCancelled
				active.session.Lanes[i].CompletedAt = now
			}
		}
	}
	r.mu.Unlock()
}

// --- Live Shared Blackboard ---

type swarmBlackboardDraft struct {
	Kind     string `json:"kind"`
	Title    string `json:"title"`
	Value    string `json:"value"`
	Evidence string `json:"evidence,omitempty"`
}

func (r *SwarmRunner) publishBlackboardEntries(
	active *activeSwarmRun,
	path string,
	spec SwarmRoleSpec,
	model string,
	drafts []swarmBlackboardDraft,
	redact bool,
	profileSecrets []string,
	emit func(SwarmEvent),
) {
	if active == nil || len(drafts) == 0 {
		return
	}

	cleanField := func(s string, maxBytes int) string {
		t := strings.TrimSpace(s)
		if t == "" {
			return ""
		}
		if redact {
			t = RedactLiteralSecrets(t, profileSecrets...)
		} else {
			for _, sec := range profileSecrets {
				if st := strings.TrimSpace(sec); st != "" {
					t = strings.ReplaceAll(t, st, "[REDACTED]")
				}
			}
		}
		if len(t) > maxBytes {
			t = truncatePrefixUTF8(t, maxBytes) + "..."
		}
		return t
	}

	added := make([]SwarmBlackboardEntry, 0, len(drafts))

	r.mu.Lock()
	if active.session == nil {
		r.mu.Unlock()
		return
	}
	existingKeys := make(map[string]struct{}, len(active.session.Blackboard))
	for _, ex := range active.session.Blackboard {
		existingKeys[blackboardDedupKey(ex.Kind, ex.Title, ex.Value)] = struct{}{}
	}
	sessionID := active.session.ID
	caseID := active.session.CaseID

	for _, d := range drafts {
		if len(active.session.Blackboard) >= maxSwarmBlackboardEntries {
			break
		}
		title := cleanField(d.Title, 180)
		value := cleanField(d.Value, 1024)
		evidence := cleanField(d.Evidence, 512)
		if title == "" && value == "" {
			continue
		}
		if title == "" {
			title = truncatePrefixUTF8(value, 80)
		}
		if value == "" {
			value = title
		}
		kind := normalizeBlackboardKind(d.Kind, spec.Role, title+" "+value)
		key := blackboardDedupKey(kind, title, value)
		if _, dup := existingKeys[key]; dup {
			continue
		}
		existingKeys[key] = struct{}{}

		entry := SwarmBlackboardEntry{
			ID:        generateHarnessID("bb"),
			Role:      spec.Role,
			Model:     model,
			Phase:     spec.Phase,
			Kind:      kind,
			Title:     title,
			Value:     value,
			Evidence:  evidence,
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		}
		active.session.Blackboard = append(active.session.Blackboard, entry)
		added = append(added, entry)
	}
	r.mu.Unlock()

	if len(added) == 0 {
		return
	}
	_ = r.persistSession(active, path)
	snap := r.snapshotActive(active)
	for _, entry := range added {
		e := entry
		active.emit(emit, SwarmEvent{
			SessionID: sessionID,
			CaseID:    caseID,
			Phase:     SwarmEventBlackboardAdded,
			Role:      spec.Role,
			Model:     model,
			Message:   fmt.Sprintf("[%s] %s", e.Kind, e.Title),
			Entry:     &e,
			Session:   snap,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
	}
}

func blackboardDedupKey(kind, title, value string) string {
	return strings.ToLower(strings.TrimSpace(kind)) + "|" +
		strings.ToLower(strings.TrimSpace(title)) + "|" +
		strings.ToLower(strings.TrimSpace(value))
}

func normalizeBlackboardKind(rawKind, role, text string) string {
	switch strings.ToLower(strings.TrimSpace(rawKind)) {
	case "symbol", "jni", "func", "function", "rva", "offset":
		return "symbol"
	case "endpoint", "api", "url", "flow", "http":
		return "endpoint"
	case "crypto", "cipher", "sign", "signature", "hash", "hmac", "aes", "algo", "algorithm":
		return "crypto"
	case "hook", "frida", "trace", "runtime":
		return "hook"
	case "parity", "verify", "verified", "match", "emulate":
		return "parity"
	case "gateway", "route", "signer":
		return "gateway"
	case "deploy", "deployment", "docker", "openapi":
		return "deploy"
	case "finding", "note":
		return "finding"
	}

	low := strings.ToLower(text)
	switch {
	case strings.Contains(low, "dockerfile") || strings.Contains(low, "docker-compose") || strings.Contains(low, "openapi"):
		return "deploy"
	case strings.Contains(low, "/gw/") || strings.Contains(low, "gateway"):
		return "gateway"
	case strings.Contains(low, "parity") || strings.Contains(low, "byte-for-byte") || strings.Contains(low, "exact match"):
		return "parity"
	case strings.Contains(low, "http://") || strings.Contains(low, "https://") || strings.Contains(low, "post /") || strings.Contains(low, "get /"):
		return "endpoint"
	case strings.Contains(low, "frida") || strings.Contains(low, "interceptor") || strings.Contains(low, "hook"):
		return "hook"
	case strings.Contains(low, "aes") || strings.Contains(low, "sha256") || strings.Contains(low, "hmac") || strings.Contains(low, "s-box") || strings.Contains(low, "x-sign"):
		return "crypto"
	case strings.Contains(low, "jni_onload") || strings.Contains(low, "0x") || strings.Contains(low, "sub_") || strings.Contains(low, "registernatives"):
		return "symbol"
	}

	switch role {
	case SwarmRoleStatic:
		return "symbol"
	case SwarmRoleDynamic:
		return "hook"
	case SwarmRoleAlgo:
		return "crypto"
	case SwarmRoleDeploy:
		return "deploy"
	default:
		return "finding"
	}
}

func findingsToBlackboardDrafts(role string, findings []string) []swarmBlackboardDraft {
	drafts := make([]swarmBlackboardDraft, 0, len(findings))
	for _, f := range findings {
		t := strings.TrimSpace(f)
		if t == "" {
			continue
		}
		title := t
		if idx := strings.IndexAny(t, ":\n"); idx > 0 && idx <= 80 {
			title = strings.TrimSpace(t[:idx])
		} else if len(title) > 80 {
			title = truncatePrefixUTF8(title, 80)
		}
		drafts = append(drafts, swarmBlackboardDraft{
			Kind:  normalizeBlackboardKind("", role, t),
			Title: title,
			Value: t,
		})
	}
	return drafts
}

// --- 4-Phase Lead Synthesis ---

func (r *SwarmRunner) synthesizeSwarm(
	ctx context.Context,
	sessSnap *SwarmSession,
	synthProfile ProviderConfig,
	locale string,
) (*SwarmSynthesis, bool) {
	if ctx.Err() != nil {
		return nil, true
	}

	cfg := r.getConfigSafe()
	profileSecrets := collectProfileSecrets(synthProfile)
	systemPrompt := buildSwarmSynthesisSystemPrompt(locale)
	userPrompt := buildSwarmSynthesisUserPrompt(sessSnap, cfg.RedactSecrets)

	start := time.Now()
	comp, err := r.client.Complete(ctx, synthProfile, systemPrompt, userPrompt)
	latencyMs := time.Since(start).Milliseconds()

	if ctx.Err() != nil {
		return nil, true
	}
	if err != nil {
		r.recordUsage(UsageRecord{
			Kind:      UsageKindSwarm,
			ProfileID: synthProfile.ID,
			Provider:  synthProfile.Provider,
			Model:     synthProfile.Model,
			CaseID:    sessSnap.CaseID,
			Scope:     "synthesis",
			Label:     "swarm 4-phase synthesis",
			LatencyMs: latencyMs,
			Success:   false,
		})
		return buildDeterministicSwarmSynthesis(sessSnap), false
	}

	r.recordUsage(UsageRecord{
		Kind:             UsageKindSwarm,
		ProfileID:        synthProfile.ID,
		Provider:         synthProfile.Provider,
		Model:            synthProfile.Model,
		CaseID:           sessSnap.CaseID,
		Scope:            "synthesis",
		Label:            "swarm 4-phase synthesis",
		PromptTokens:     comp.PromptTokens,
		CompletionTokens: comp.CompletionTokens,
		TotalTokens:      comp.PromptTokens + comp.CompletionTokens,
		LatencyMs:        latencyMs,
		Success:          true,
	})

	parsed, parseErr := parseSwarmSynthesisJSON(comp.Content, cfg.RedactSecrets, profileSecrets)
	if parseErr != nil {
		fallback := buildDeterministicSwarmSynthesis(sessSnap)
		fallback.SynthesisModel = synthProfile.Model + " (fallback)"
		fallback.PromptTokens = comp.PromptTokens
		fallback.CompletionTokens = comp.CompletionTokens
		return fallback, false
	}

	// Merge deterministic Blackboard/lane metadata for any empty structured fields.
	det := buildDeterministicSwarmSynthesis(sessSnap)
	if len(parsed.PhaseProgress) == 0 {
		parsed.PhaseProgress = det.PhaseProgress
	}
	if len(parsed.VerifiedEndpoints) == 0 && len(det.VerifiedEndpoints) > 0 {
		parsed.VerifiedEndpoints = det.VerifiedEndpoints
	}
	if strings.TrimSpace(parsed.RecoveredAlgo) == "" && det.RecoveredAlgo != "" {
		parsed.RecoveredAlgo = det.RecoveredAlgo
	}
	if len(parsed.DeploymentPaths) == 0 && len(det.DeploymentPaths) > 0 {
		parsed.DeploymentPaths = det.DeploymentPaths
	}
	if !parsed.DeploymentReady && det.DeploymentReady {
		parsed.DeploymentReady = true
	}
	if len(parsed.RecommendedNext) == 0 {
		parsed.RecommendedNext = det.RecommendedNext
	}
	if len(parsed.RemainingGaps) == 0 && len(det.RemainingGaps) > 0 {
		parsed.RemainingGaps = det.RemainingGaps
	}

	parsed.SynthesisModel = synthProfile.Model
	parsed.PromptTokens = comp.PromptTokens
	parsed.CompletionTokens = comp.CompletionTokens
	parsed.GeneratedAt = time.Now().UTC().Format(time.RFC3339Nano)
	return parsed, false
}

func parseSwarmSynthesisJSON(raw string, redact bool, profileSecrets []string) (*SwarmSynthesis, error) {
	cleaned := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if cleaned == "" {
		return nil, errors.New("empty swarm synthesis response")
	}

	cleanText := func(s string) string {
		t := strings.TrimSpace(s)
		if t == "" {
			return ""
		}
		if redact {
			return RedactLiteralSecrets(t, profileSecrets...)
		}
		for _, sec := range profileSecrets {
			if st := strings.TrimSpace(sec); st != "" {
				t = strings.ReplaceAll(t, st, "[REDACTED]")
			}
		}
		return t
	}
	cleanSlice := func(in []string) []string {
		if len(in) == 0 {
			return nil
		}
		out := make([]string, 0, len(in))
		seen := make(map[string]struct{}, len(in))
		for _, item := range in {
			c := cleanText(item)
			if c == "" {
				continue
			}
			if _, dup := seen[c]; dup {
				continue
			}
			seen[c] = struct{}{}
			out = append(out, c)
		}
		return out
	}

	for _, cand := range collectJSONCandidates(cleaned) {
		var probe map[string]json.RawMessage
		if err := json.Unmarshal([]byte(cand), &probe); err != nil || len(probe) == 0 {
			continue
		}
		recognized := false
		for _, k := range []string{
			"executive_summary", "phase_progress", "verified_endpoints",
			"recovered_algo", "deployment_ready", "deployment_paths",
			"remaining_gaps", "recommended_next", "overall_verdict",
		} {
			if _, ok := probe[k]; ok {
				recognized = true
				break
			}
		}
		if !recognized {
			continue
		}

		var syn SwarmSynthesis
		if err := json.Unmarshal([]byte(cand), &syn); err != nil {
			continue
		}
		syn.ExecutiveSummary = cleanText(syn.ExecutiveSummary)
		syn.RecoveredAlgo = cleanText(syn.RecoveredAlgo)
		syn.VerifiedEndpoints = cleanSlice(syn.VerifiedEndpoints)
		syn.DeploymentPaths = cleanSlice(syn.DeploymentPaths)
		syn.RemainingGaps = cleanSlice(syn.RemainingGaps)
		syn.RecommendedNext = cleanSlice(syn.RecommendedNext)
		if len(syn.PhaseProgress) > 0 {
			cleanMap := make(map[string]string, len(syn.PhaseProgress))
			for k, v := range syn.PhaseProgress {
				ck := strings.TrimSpace(k)
				cv := cleanText(v)
				if ck != "" && cv != "" {
					cleanMap[ck] = cv
				}
			}
			syn.PhaseProgress = cleanMap
		}
		syn.OverallVerdict = normalizeVerdict(syn.OverallVerdict, syn.ExecutiveSummary)
		if syn.ExecutiveSummary == "" && syn.RecoveredAlgo == "" && len(syn.VerifiedEndpoints) == 0 && len(syn.DeploymentPaths) == 0 {
			continue
		}
		return &syn, nil
	}
	return nil, errors.New("no valid swarm synthesis JSON found")
}

func buildDeterministicSwarmSynthesis(sess *SwarmSession) *SwarmSynthesis {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	out := &SwarmSynthesis{
		PhaseProgress:  map[string]string{},
		OverallVerdict: HarnessVerdictUnproven,
		SynthesisModel: "deterministic-fallback",
		GeneratedAt:    now,
	}
	if sess == nil || len(sess.Lanes) == 0 {
		out.ExecutiveSummary = "No specialist swarm lanes available for synthesis."
		return out
	}

	var summaryParts []string
	verdicts := make(map[string]int)
	usable := 0
	var algoParts []string

	for _, lane := range sess.Lanes {
		phaseKey := phaseShortKey(lane.Role)
		switch lane.Status {
		case SwarmLaneStatusCompleted, SwarmLaneStatusPaused:
			usable++
			v := normalizeVerdict(lane.Verdict, lane.Conclusion)
			verdicts[v]++
			note := fmt.Sprintf("%s (%s, %d steps)", lane.Status, v, len(lane.Steps))
			out.PhaseProgress[phaseKey] = note
			if lane.Conclusion != "" {
				excerpt := lane.Conclusion
				if len(excerpt) > 180 {
					excerpt = truncatePrefixUTF8(excerpt, 180) + "..."
				}
				summaryParts = append(summaryParts, fmt.Sprintf("[%s] %s", lane.Role, excerpt))
			}
			if lane.Role == SwarmRoleAlgo && lane.Conclusion != "" {
				algoParts = append(algoParts, lane.Conclusion)
			}
			if lane.Status == SwarmLaneStatusPaused {
				out.RemainingGaps = append(out.RemainingGaps, fmt.Sprintf("%s paused after %d step(s); resume to complete.", lane.Role, len(lane.Steps)))
			}
		case SwarmLaneStatusError:
			out.PhaseProgress[phaseKey] = fmt.Sprintf("error: %s", lane.Error)
			out.RemainingGaps = append(out.RemainingGaps, fmt.Sprintf("%s failed: %s", lane.Role, lane.Error))
		case SwarmLaneStatusCancelled:
			out.PhaseProgress[phaseKey] = "cancelled"
			out.RemainingGaps = append(out.RemainingGaps, fmt.Sprintf("%s was cancelled.", lane.Role))
		default:
			out.PhaseProgress[phaseKey] = lane.Status
		}
	}

	// Harvest structured artifacts from the shared Blackboard.
	for _, entry := range sess.Blackboard {
		switch entry.Kind {
		case "endpoint", "gateway":
			out.VerifiedEndpoints = mergeUniqueStrings(out.VerifiedEndpoints, []string{entry.Value})
		case "deploy":
			out.DeploymentPaths = mergeUniqueStrings(out.DeploymentPaths, []string{entry.Value})
			out.DeploymentReady = true
		case "crypto", "parity":
			if len(algoParts) < 3 {
				algoParts = append(algoParts, fmt.Sprintf("%s: %s", entry.Title, entry.Value))
			}
		}
	}

	if len(algoParts) > 0 {
		out.RecoveredAlgo = strings.Join(dedupeStrings(algoParts), " | ")
	}
	if len(summaryParts) > 0 {
		out.ExecutiveSummary = strings.Join(summaryParts, "\n")
	} else {
		out.ExecutiveSummary = "Swarm finished without a consolidated textual conclusion."
	}

	switch {
	case usable == 0:
		out.OverallVerdict = HarnessVerdictUnproven
	case verdicts[HarnessVerdictConfirmed] == usable:
		out.OverallVerdict = HarnessVerdictConfirmed
	case verdicts[HarnessVerdictConfirmed] > 0 || verdicts[HarnessVerdictConditional] > 0:
		out.OverallVerdict = HarnessVerdictConditional
	default:
		out.OverallVerdict = HarnessVerdictUnproven
	}

	if len(out.RemainingGaps) > 0 {
		out.RecommendedNext = append(out.RecommendedNext, "Resume incomplete specialist lanes or provide a targeted follow-up instruction.")
	}
	if !out.DeploymentReady {
		out.RecommendedNext = append(out.RecommendedNext, "Verify signature parity and promote the recovered signer to a deployable CAP Gateway bundle.")
	} else {
		out.RecommendedNext = append(out.RecommendedNext, "Archive verified findings into a Markdown or arXiv HTML technical writeup and smoke-test the exported deployment bundle.")
	}
	return out
}

func phaseShortKey(role string) string {
	switch role {
	case SwarmRoleStatic:
		return "static"
	case SwarmRoleDynamic:
		return "dynamic"
	case SwarmRoleAlgo:
		return "algo"
	case SwarmRoleDeploy:
		return "deploy"
	default:
		return role
	}
}

// --- Prompt Builders & Decision Parsing ---

type swarmAgentDecision struct {
	Thought     string                 `json:"thought"`
	Plan        string                 `json:"plan"`
	Action      string                 `json:"action"`
	Tool        string                 `json:"tool"`
	Args        map[string]any         `json:"args"`
	Summary     string                 `json:"summary"`
	KeyFindings []string               `json:"key_findings"`
	Verdict     string                 `json:"verdict"`
	Confidence  float64                `json:"confidence"`
	Blackboard  []swarmBlackboardDraft `json:"blackboard"`
}

func parseSwarmAgentDecision(raw string) swarmAgentDecision {
	cleaned := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if cleaned == "" {
		return swarmAgentDecision{Action: "finish"}
	}

	for _, cand := range collectJSONCandidates(cleaned) {
		var probe map[string]json.RawMessage
		if err := json.Unmarshal([]byte(cand), &probe); err != nil || len(probe) == 0 {
			continue
		}
		recognized := false
		for _, k := range []string{"action", "tool", "thought", "plan", "summary", "key_findings", "verdict", "blackboard"} {
			if _, ok := probe[k]; ok {
				recognized = true
				break
			}
		}
		if !recognized {
			continue
		}

		var d swarmAgentDecision
		if err := json.Unmarshal([]byte(cand), &d); err != nil {
			continue
		}
		d.Thought = strings.TrimSpace(d.Thought)
		d.Plan = strings.TrimSpace(d.Plan)
		d.Tool = strings.TrimSpace(d.Tool)
		d.Summary = strings.TrimSpace(d.Summary)
		d.Verdict = strings.TrimSpace(d.Verdict)

		switch strings.ToLower(strings.TrimSpace(d.Action)) {
		case "tool", "call_tool", "use_tool":
			d.Action = "tool"
		case "ask_user", "ask", "question", "clarify":
			d.Action = "ask_user"
		case "finish", "final", "done", "complete":
			d.Action = "finish"
		case "":
			if d.Tool != "" {
				d.Action = "tool"
			} else {
				d.Action = "finish"
			}
		default:
			if d.Tool != "" {
				d.Action = "tool"
			} else {
				d.Action = "finish"
			}
		}

		if d.Action == "tool" && d.Tool == "" {
			d.Action = "finish"
			if d.Summary == "" {
				d.Summary = d.Plan
			}
			if d.Summary == "" {
				d.Summary = d.Thought
			}
		}
		return d
	}

	// Plain-text fallback: treat response as final conclusion.
	return swarmAgentDecision{
		Action:  "finish",
		Summary: cleaned,
	}
}

func buildSwarmLaneSystemPrompt(spec SwarmRoleSpec, tools []AgentToolSpec, locale string, skills []RESkill) string {
	var b strings.Builder
	fmt.Fprintf(&b, "You are CAP's Phase %d Specialist Agent (%s / %s) in a 4-Phase Concurrent Multi-Agent Reverse Engineering Swarm.\n", spec.Phase, spec.TitleEN, spec.Role)
	fmt.Fprintf(&b, "Role Focus: %s\n", spec.GoalFocus)
	if NormalizeLocale(locale) == "zh-CN" {
		b.WriteString("Language requirement: Write thought, plan, summary, key_findings, and blackboard titles in clear, concise Simplified Chinese (简体中文). Keep JSON keys, action/verdict/kind values, tool names, arguments, file paths, and technical identifiers exact.\n\n")
	} else {
		b.WriteString("Language requirement: Write thought, plan, summary, key_findings, and blackboard titles in clear, concise English.\n\n")
	}

	b.WriteString("Available tools for your specialist role:\n")
	if len(tools) == 0 {
		b.WriteString("- (no tools available; synthesize your specialist findings directly from the shared Blackboard and context)\n")
	} else {
		for _, t := range tools {
			fmt.Fprintf(&b, "- %s: %s", strings.TrimSpace(t.Name), strings.TrimSpace(t.Description))
			if hint := strings.TrimSpace(t.ArgsHint); hint != "" {
				fmt.Fprintf(&b, " | args: %s", hint)
			}
			b.WriteByte('\n')
		}
	}

	b.WriteString(`
STRICT OUTPUT CONTRACT:
Respond with ONLY a single valid JSON object (no extra prose outside JSON):
{
  "thought": "concise step-by-step technical reasoning grounded in tool observations and the shared Blackboard",
  "plan": "short one-line summary of what this step does",
  "action": "tool | finish | ask_user",
  "tool": "exact tool name from Available tools when action is tool, otherwise empty string",
  "args": {"key": "value"},
  "summary": "concise specialist conclusion when action is finish, or question when action is ask_user",
  "key_findings": ["concise evidence-backed finding #1", "finding #2"],
  "verdict": "confirmed | conditional | unproven",
  "confidence": 0.85,
  "blackboard": [
    {
      "kind": "symbol | endpoint | crypto | hook | parity | gateway | deploy | finding",
      "title": "short label",
      "value": "exact symbol, RVA, endpoint URL, algorithm spec, verified signature, or exported deployment path",
      "evidence": "tool output or offset supporting this entry"
    }
  ]
}

Swarm Coordination Rules:
- Always check the Shared Live Blackboard first so you build directly on peer specialists' discoveries without duplicating work.
- Emit concrete discoveries into "blackboard" as soon as you find them (even on "tool" steps) so concurrent and downstream lanes can consume them immediately.
- Only invoke tools listed in Available tools with valid arguments, and never repeat an identical failing tool call.
- Once your phase objective is satisfied with evidence, set action to "finish" with concise summary, key_findings, verdict, and confidence.`)

	if skillSection := strings.TrimSpace(FormatSkillsForAgentPrompt(skills)); skillSection != "" {
		b.WriteString("\n\n")
		b.WriteString(skillSection)
	}

	return b.String()
}

func buildSwarmLaneUserPrompt(
	sess *SwarmSession,
	spec SwarmRoleSpec,
	caseContextSummary string,
	steps []AgentStep,
	followUp string,
	followUpStartIdx int,
	currentIter int,
	stepBudget int,
	redact bool,
) string {
	clean := func(s string) string {
		if !redact || s == "" {
			return s
		}
		out, _ := RedactSecrets(s)
		return out
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Case ID: %s\n", sess.CaseID)
	if sess.CaseName != "" {
		fmt.Fprintf(&b, "Case Name: %s\n", clean(sess.CaseName))
	}
	fmt.Fprintf(&b, "Swarm Goal: %s\n", clean(sess.Goal))
	fmt.Fprintf(&b, "Your Specialist Role: Phase %d — %s (%s)\n", spec.Phase, spec.TitleEN, spec.Role)
	fmt.Fprintf(&b, "Execution Mode: %s\n", sess.ExecutionMode)
	if sess.TargetAPK != "" {
		fmt.Fprintf(&b, "Target APK: %s\n", clean(sess.TargetAPK))
	}
	if sess.PackageName != "" {
		fmt.Fprintf(&b, "Package Name: %s\n", clean(sess.PackageName))
	}
	if sess.TargetSO != "" {
		fmt.Fprintf(&b, "Target SO: %s\n", clean(sess.TargetSO))
	}
	if sess.DeviceSerial != "" {
		fmt.Fprintf(&b, "Device Serial: %s\n", clean(sess.DeviceSerial))
	}
	if stepBudget < 0 || sess.MaxStepsPerAgent < 0 {
		fmt.Fprintf(&b, "Step Budget: %d of unlimited in current run\n", currentIter)
	} else {
		fmt.Fprintf(&b, "Step Budget: %d of %d in current run\n", currentIter, stepBudget)
	}

	if ctxSum := strings.TrimSpace(caseContextSummary); ctxSum != "" {
		c := clean(ctxSum)
		if len(c) > maxSwarmContextBytes {
			c = truncatePrefixUTF8(c, maxSwarmContextBytes) + "\n... [case context truncated]"
		}
		fmt.Fprintf(&b, "\nCase Context Summary:\n%s\n", c)
	}

	// Render live Shared Blackboard snapshot so downstream & concurrent lanes immediately see peer findings.
	b.WriteString("\nShared Live Blackboard:\n")
	if len(sess.Blackboard) == 0 {
		b.WriteString("- (empty so far — publish your discoveries using the \"blackboard\" JSON field)\n")
	} else {
		startIdx := 0
		if len(sess.Blackboard) > maxSwarmBlackboardInPrompt {
			startIdx = len(sess.Blackboard) - maxSwarmBlackboardInPrompt
			fmt.Fprintf(&b, "- (%d earlier entries omitted; showing latest %d)\n", startIdx, maxSwarmBlackboardInPrompt)
		}
		for _, entry := range sess.Blackboard[startIdx:] {
			fmt.Fprintf(&b, "- [Phase %d | %s | %s] %s: %s", entry.Phase, entry.Role, entry.Kind, clean(entry.Title), clean(entry.Value))
			if entry.Evidence != "" {
				fmt.Fprintf(&b, " (evidence: %s)", clean(entry.Evidence))
			}
			b.WriteByte('\n')
		}
	}

	// Include concise conclusions from peer lanes that have already completed.
	var peerLines []string
	for _, peer := range sess.Lanes {
		if peer.Role == spec.Role {
			continue
		}
		if peer.Status == SwarmLaneStatusCompleted && strings.TrimSpace(peer.Conclusion) != "" {
			excerpt := clean(peer.Conclusion)
			if len(excerpt) > 400 {
				excerpt = truncatePrefixUTF8(excerpt, 400) + "..."
			}
			peerLines = append(peerLines, fmt.Sprintf("- Phase %d %s (%s, verdict=%s): %s", peer.Phase, peer.Role, peer.Model, peer.Verdict, excerpt))
		}
	}
	if len(peerLines) > 0 {
		b.WriteString("\nCompleted Peer Specialist Conclusions:\n")
		for _, line := range peerLines {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}

	if len(steps) > 0 {
		b.WriteString("\nYour Previous Steps:\n")
		for i, st := range steps {
			if followUp != "" && i == followUpStartIdx {
				fmt.Fprintf(&b, "\n--- Follow-up Instruction ---\n%s\n---\n", clean(followUp))
			}
			fmt.Fprintf(&b, "- Step #%d [status=%s", st.Index, st.Status)
			if st.Tool != "" {
				fmt.Fprintf(&b, ", tool=%s", st.Tool)
			}
			if st.Cached {
				b.WriteString(", cached=true")
			}
			b.WriteString("]:\n")
			if st.Plan != "" {
				fmt.Fprintf(&b, "  Plan: %s\n", clean(st.Plan))
			}
			if len(st.ToolArgs) > 0 {
				if rawArgs, err := json.Marshal(st.ToolArgs); err == nil {
					fmt.Fprintf(&b, "  Args: %s\n", clean(string(rawArgs)))
				}
			}
			if st.Output != "" {
				out := clean(st.Output)
				if len(out) > maxSwarmPromptStepBytes {
					out = truncatePrefixUTF8(out, maxSwarmPromptStepBytes) + "\n... [truncated]"
				}
				fmt.Fprintf(&b, "  Output:\n%s\n", out)
			}
			if st.Error != "" {
				fmt.Fprintf(&b, "  Error: %s\n", clean(st.Error))
			}
		}
	}

	if followUp != "" && len(steps) <= followUpStartIdx {
		fmt.Fprintf(&b, "\nFollow-up Instruction:\n%s\n", clean(followUp))
	}

	b.WriteString("\nDecide your next specialist action and return ONLY the strict JSON object.")
	return b.String()
}

func buildSwarmSynthesisSystemPrompt(locale string) string {
	var b strings.Builder
	b.WriteString("You are CAP's 4-Phase RE Swarm Lead Synthesizer.\n")
	if NormalizeLocale(locale) == "zh-CN" {
		b.WriteString("Language requirement: Write executive_summary, phase_progress values, recovered_algo, remaining_gaps, and recommended_next in clear, concise Simplified Chinese (简体中文). Keep JSON keys, verdict values, endpoint URLs, and file paths exact.\n\n")
	} else {
		b.WriteString("Language requirement: Write executive_summary, phase_progress values, recovered_algo, remaining_gaps, and recommended_next in clear, concise English.\n\n")
	}
	b.WriteString(`Consolidate findings from the 4 specialist lanes (Static Analyst, Dynamic Debugger, Algo Restorer, Service Deployer) and the Shared Blackboard into a single actionable engineering report.

STRICT OUTPUT CONTRACT:
Respond with ONLY a single valid JSON object:
{
  "executive_summary": "concise multi-sentence summary across all executed phases",
  "phase_progress": {
    "static": "concise status and key static outcome",
    "dynamic": "concise status and key dynamic/hook outcome",
    "algo": "concise status and parity verification outcome",
    "deploy": "concise status and gateway/deployment outcome"
  },
  "verified_endpoints": ["POST https://... or /gw/<slug>"],
  "recovered_algo": "concise description of the recovered signing/crypto algorithm",
  "deployment_ready": true,
  "deployment_paths": ["/path/to/Dockerfile", "/path/to/docker-compose.yml", "/path/to/openapi.json"],
  "remaining_gaps": ["unverified gap or failed step, if any"],
  "recommended_next": ["concrete next action #1"],
  "overall_verdict": "confirmed | conditional | unproven"
}`)
	return b.String()
}

func buildSwarmSynthesisUserPrompt(sess *SwarmSession, redact bool) string {
	clean := func(s string) string {
		if !redact || s == "" {
			return s
		}
		out, _ := RedactSecrets(s)
		return out
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Case ID: %s\n", sess.CaseID)
	if sess.CaseName != "" {
		fmt.Fprintf(&b, "Case Name: %s\n", clean(sess.CaseName))
	}
	fmt.Fprintf(&b, "Swarm Goal: %s\n", clean(sess.Goal))
	fmt.Fprintf(&b, "Execution Mode: %s\n\n", sess.ExecutionMode)

	b.WriteString("=== Specialist Lanes ===\n")
	for _, lane := range sess.Lanes {
		fmt.Fprintf(&b, "\n[Phase %d | %s | model=%s | status=%s | verdict=%s | steps=%d]\n",
			lane.Phase, lane.Role, lane.Model, lane.Status, lane.Verdict, len(lane.Steps))
		if lane.Conclusion != "" {
			fmt.Fprintf(&b, "Conclusion: %s\n", clean(lane.Conclusion))
		}
		if len(lane.KeyFindings) > 0 {
			b.WriteString("Key Findings:\n")
			for _, f := range lane.KeyFindings {
				fmt.Fprintf(&b, "- %s\n", clean(f))
			}
		}
		if lane.Error != "" {
			fmt.Fprintf(&b, "Error: %s\n", clean(lane.Error))
		}
	}

	b.WriteString("\n=== Shared Blackboard ===\n")
	if len(sess.Blackboard) == 0 {
		b.WriteString("(no entries)\n")
	} else {
		for _, entry := range sess.Blackboard {
			fmt.Fprintf(&b, "- [Phase %d | %s | %s] %s: %s", entry.Phase, entry.Role, entry.Kind, clean(entry.Title), clean(entry.Value))
			if entry.Evidence != "" {
				fmt.Fprintf(&b, " (evidence: %s)", clean(entry.Evidence))
			}
			b.WriteByte('\n')
		}
	}

	b.WriteString("\nSynthesize the 4-phase report and return ONLY the strict JSON object.")
	return b.String()
}

// --- Profile, Locking, Persistence & Normalization Helpers ---

func (r *SwarmRunner) getConfigSafe() AIConfig {
	if r.store == nil {
		return defaultAIConfig()
	}
	return r.store.GetConfig()
}

func (r *SwarmRunner) resolveSingleProfile(overrideID string) (ProviderConfig, error) {
	if r.store == nil {
		return ProviderConfig{}, errors.New("AI config store is not initialized")
	}
	if id := strings.TrimSpace(overrideID); id != "" {
		p, ok := r.store.GetProfile(id)
		if !ok {
			return ProviderConfig{}, fmt.Errorf("AI profile %q not found", id)
		}
		if !p.Enabled {
			return ProviderConfig{}, fmt.Errorf("AI profile %q is disabled", p.ID)
		}
		return p, nil
	}
	p, ok := r.store.GetActiveProfile()
	if !ok {
		return ProviderConfig{}, errors.New("no active AI profile configured")
	}
	if !p.Enabled {
		return ProviderConfig{}, fmt.Errorf("active AI profile %q is disabled", p.ID)
	}
	return p, nil
}

func (r *SwarmRunner) resolveSynthesisProfile(overrideID string, fallback ProviderConfig) (ProviderConfig, error) {
	if id := strings.TrimSpace(overrideID); id != "" {
		return r.resolveSingleProfile(id)
	}
	if strings.TrimSpace(fallback.ID) != "" {
		return fallback, nil
	}
	return r.resolveSingleProfile("")
}

func (r *SwarmRunner) registerActiveRun(caseID string, act *activeSwarmRun) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.active[caseID]; exists {
		return fmt.Errorf("swarm is already running for case %q", caseID)
	}
	r.active[caseID] = act
	return nil
}

func (r *SwarmRunner) unregisterActiveRun(caseID string, act *activeSwarmRun, cancel context.CancelFunc) {
	if cancel != nil {
		cancel()
	}
	r.mu.Lock()
	if cur, ok := r.active[caseID]; ok && cur == act {
		delete(r.active, caseID)
	}
	r.mu.Unlock()
}

func (r *SwarmRunner) snapshotActive(act *activeSwarmRun) *SwarmSession {
	if act == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return act.session.Clone()
}

func (r *SwarmRunner) persistSession(act *activeSwarmRun, path string) error {
	r.fileMu.Lock()
	defer r.fileMu.Unlock()

	r.mu.Lock()
	if act != nil && act.discard {
		r.mu.Unlock()
		return nil
	}
	if act == nil || act.session == nil {
		r.mu.Unlock()
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	act.session.UpdatedAt = now
	if act.session.CreatedAt == "" {
		act.session.CreatedAt = now
	}
	snap := act.session.Clone()
	r.mu.Unlock()

	if err := os.MkdirAll(r.swarmDir, 0o700); err != nil {
		return fmt.Errorf("create swarm directory: %w", err)
	}
	_ = os.Chmod(r.swarmDir, 0o700)

	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal swarm session: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomicPrivate(path, data)
}

func (r *SwarmRunner) swarmFilePath(caseID string) (string, error) {
	if strings.TrimSpace(r.swarmDir) == "" {
		return "", errors.New("swarm directory is not configured")
	}
	safeName, err := safeCaseIDFilename(caseID)
	if err != nil {
		return "", err
	}
	cleanDir := filepath.Clean(r.swarmDir)
	full := filepath.Clean(filepath.Join(cleanDir, safeName+".json"))
	prefix := cleanDir + string(os.PathSeparator)
	if !strings.HasPrefix(full, prefix) {
		return "", fmt.Errorf("invalid case_id %q: path escapes swarm directory", caseID)
	}
	return full, nil
}

func readSwarmSessionFile(path string) (*SwarmSession, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("read swarm session: %w", err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, false, nil
	}
	var sess SwarmSession
	if err := json.Unmarshal(data, &sess); err != nil {
		return nil, false, fmt.Errorf("parse swarm session: %w", err)
	}
	if sess.Lanes == nil {
		sess.Lanes = []SwarmAgentLane{}
	}
	for i := range sess.Lanes {
		if sess.Lanes[i].Steps == nil {
			sess.Lanes[i].Steps = []AgentStep{}
		}
	}
	if sess.Blackboard == nil {
		sess.Blackboard = []SwarmBlackboardEntry{}
	}
	sess.ExecutionMode = normalizeSwarmExecMode(sess.ExecutionMode)
	sess.MaxConcurrency = normalizeSwarmConcurrency(sess.MaxConcurrency)
	sess.MaxStepsPerAgent = normalizeSwarmMaxSteps(sess.MaxStepsPerAgent)
	return &sess, true, nil
}

func newIdleSwarmSession(caseID string) *SwarmSession {
	return &SwarmSession{
		CaseID:           caseID,
		ExecutionMode:    SwarmExecStaged,
		MaxConcurrency:   defaultSwarmMaxConcurrency,
		MaxStepsPerAgent: defaultSwarmMaxSteps,
		Status:           SwarmStatusIdle,
		Lanes:            []SwarmAgentLane{},
		Blackboard:       []SwarmBlackboardEntry{},
	}
}

func newPendingSwarmLane(spec SwarmRoleSpec, profile ProviderConfig) SwarmAgentLane {
	return SwarmAgentLane{
		Role:        spec.Role,
		Phase:       spec.Phase,
		TitleEN:     spec.TitleEN,
		TitleZH:     spec.TitleZH,
		ProfileID:   profile.ID,
		ProfileName: profile.Name,
		Provider:    profile.Provider,
		Model:       profile.Model,
		Status:      SwarmLaneStatusPending,
		Steps:       []AgentStep{},
	}
}

func markSwarmSessionCached(sess *SwarmSession) {
	if sess == nil {
		return
	}
	for i := range sess.Lanes {
		for j := range sess.Lanes[i].Steps {
			sess.Lanes[i].Steps[j].Cached = true
		}
	}
}

func normalizeDetachedSwarmStatus(sess *SwarmSession) {
	if sess == nil {
		return
	}
	switch sess.Status {
	case SwarmStatusRunning, SwarmStatusSynthesizing:
		sess.Status = SwarmStatusPaused
	}
	for i := range sess.Lanes {
		if sess.Lanes[i].Status == SwarmLaneStatusRunning || sess.Lanes[i].Status == SwarmLaneStatusPending {
			sess.Lanes[i].Status = SwarmLaneStatusPaused
		}
	}
}

func recomputeSwarmTotalsLocked(sess *SwarmSession) {
	if sess == nil {
		return
	}
	var promptTok, compTok int
	for i := range sess.Lanes {
		ln := &sess.Lanes[i]
		ln.TotalTokens = ln.PromptTokens + ln.CompletionTokens
		promptTok += ln.PromptTokens
		compTok += ln.CompletionTokens
	}
	if sess.Synthesis != nil {
		promptTok += sess.Synthesis.PromptTokens
		compTok += sess.Synthesis.CompletionTokens
	}
	sess.TotalPromptTokens = promptTok
	sess.TotalCompletionTokens = compTok
	sess.TotalTokens = promptTok + compTok
}

func resolveSwarmRoleSpecs(requested []string) ([]SwarmRoleSpec, error) {
	defaults := DefaultSwarmRoles()
	byRole := make(map[string]SwarmRoleSpec, len(defaults))
	for _, spec := range defaults {
		byRole[spec.Role] = spec
	}
	cleaned := dedupeStrings(requested)
	if len(cleaned) == 0 {
		return defaults, nil
	}
	out := make([]SwarmRoleSpec, 0, len(cleaned))
	for _, raw := range cleaned {
		role := strings.ToLower(strings.TrimSpace(raw))
		spec, ok := byRole[role]
		if !ok {
			return nil, fmt.Errorf("unknown swarm role %q", raw)
		}
		out = append(out, spec)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Phase < out[j].Phase
	})
	return out, nil
}

func normalizeSwarmExecMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case SwarmExecConcurrent, "parallel", "all":
		return SwarmExecConcurrent
	default:
		return SwarmExecStaged
	}
}

func normalizeSwarmConcurrency(n int) int {
	if n <= 0 {
		return defaultSwarmMaxConcurrency
	}
	if n < minSwarmMaxConcurrency {
		return minSwarmMaxConcurrency
	}
	if n > maxSwarmMaxConcurrency {
		return maxSwarmMaxConcurrency
	}
	return n
}

func normalizeSwarmMaxSteps(n int) int {
	if n < 0 {
		return AgentMaxStepsUnlimited
	}
	if n == 0 {
		return defaultSwarmMaxSteps
	}
	if n < minSwarmMaxSteps {
		return minSwarmMaxSteps
	}
	if n > maxSwarmMaxSteps {
		return maxSwarmMaxSteps
	}
	return n
}

func mergeUniqueStrings(base, extra []string) []string {
	seen := make(map[string]struct{}, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, s := range base {
		t := strings.TrimSpace(s)
		if t == "" {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	for _, s := range extra {
		t := strings.TrimSpace(s)
		if t == "" {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}
