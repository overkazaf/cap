package ai

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	AgentModeAuto = "auto"
	AgentModeStep = "step"

	AgentStatusIdle             = "idle"
	AgentStatusRunning          = "running"
	AgentStatusAwaitingApproval = "awaiting_approval"
	AgentStatusPaused           = "paused"
	AgentStatusCompleted        = "completed"
	AgentStatusError            = "error"

	AgentEventStarted          = "started"
	AgentEventThinking         = "thinking"
	AgentEventToolStart        = "tool_start"
	AgentEventToolDone         = "tool_done"
	AgentEventAwaitingApproval = "awaiting_approval"
	AgentEventStepSaved        = "step_saved"
	AgentEventCompleted        = "completed"
	AgentEventPaused           = "paused"
	AgentEventError            = "error"

	// AgentMaxStepsUnlimited runs the agent loop without a finite step cap until
	// the model finishes, asks the user, hits an approval gate, or is cancelled.
	AgentMaxStepsUnlimited = -1

	defaultAgentMaxSteps    = 8
	minAgentMaxSteps        = 1
	maxAgentMaxSteps        = 200
	maxAgentStepOutputBytes = 32 * 1024
	maxAgentPromptStepBytes = 4096
)

// AgentToolSpec describes one callable tool exposed to the ReAct agent.
type AgentToolSpec struct {
	Name             string `json:"name"`
	Description      string `json:"description"`
	ArgsHint         string `json:"args_hint,omitempty"`
	RequiresApproval bool   `json:"requires_approval,omitempty"`
}

// AgentToolCall is passed to AgentToolHandler when the agent invokes a tool.
type AgentToolCall struct {
	Tool string         `json:"tool"`
	Args map[string]any `json:"args,omitempty"`
}

// AgentStep records one reasoning + action/observation cycle in an AgentSession.
type AgentStep struct {
	Index            int            `json:"index"`
	Timestamp        string         `json:"timestamp"`
	Status           string         `json:"status"` // thinking | running | awaiting_approval | done | error | skipped
	Thinking         string         `json:"thinking,omitempty"`
	Plan             string         `json:"plan,omitempty"`
	Tool             string         `json:"tool,omitempty"`
	ToolArgs         map[string]any `json:"tool_args,omitempty"`
	Output           string         `json:"output,omitempty"`
	Error            string         `json:"error,omitempty"`
	DurationMs       int64          `json:"duration_ms,omitempty"`
	PromptTokens     int            `json:"prompt_tokens,omitempty"`
	CompletionTokens int            `json:"completion_tokens,omitempty"`
	Cached           bool           `json:"cached,omitempty"`
}

// Clone returns a deep copy of AgentStep.
func (s AgentStep) Clone() AgentStep {
	cp := s
	cp.ToolArgs = cloneAnyMap(s.ToolArgs)
	return cp
}

// AgentSession holds the complete persisted state of a case-scoped ReAct agent.
type AgentSession struct {
	CaseID                string      `json:"case_id"`
	CaseName              string      `json:"case_name,omitempty"`
	Goal                  string      `json:"goal"`
	Mode                  string      `json:"mode"` // "auto" | "step"
	Status                string      `json:"status"`
	ProfileID             string      `json:"profile_id,omitempty"`
	Model                 string      `json:"model,omitempty"`
	TargetAPK             string      `json:"target_apk,omitempty"`
	PackageName           string      `json:"package_name,omitempty"`
	TargetSO              string      `json:"target_so,omitempty"`
	DeviceSerial          string      `json:"device_serial,omitempty"`
	SkillIDs              []string    `json:"skill_ids,omitempty"`
	MaxSteps              int         `json:"max_steps"`
	Steps                 []AgentStep `json:"steps"`
	FinalSummary          string      `json:"final_summary,omitempty"`
	PendingApproval       *AgentStep  `json:"pending_approval,omitempty"`
	TotalPromptTokens     int         `json:"total_prompt_tokens"`
	TotalCompletionTokens int         `json:"total_completion_tokens"`
	LastError             string      `json:"last_error,omitempty"`
	CreatedAt             string      `json:"created_at"`
	UpdatedAt             string      `json:"updated_at"`
}

// Clone returns a deep copy of AgentSession.
func (s *AgentSession) Clone() *AgentSession {
	if s == nil {
		return nil
	}
	cp := *s
	if s.SkillIDs != nil {
		cp.SkillIDs = append([]string(nil), s.SkillIDs...)
	}
	cp.Steps = make([]AgentStep, len(s.Steps))
	for i, step := range s.Steps {
		cp.Steps[i] = step.Clone()
	}
	if s.PendingApproval != nil {
		p := s.PendingApproval.Clone()
		cp.PendingApproval = &p
	}
	return &cp
}

// AgentRunRequest specifies parameters for starting, resuming, or sending a
// follow-up to a case-scoped agent session.
type AgentRunRequest struct {
	CaseID       string `json:"case_id"`
	CaseName     string `json:"case_name,omitempty"`
	Goal         string `json:"goal"`
	FollowUp     string `json:"follow_up,omitempty"`
	Mode         string `json:"mode,omitempty"` // "auto" | "step"
	ProfileID    string `json:"profile_id,omitempty"`
	Locale       string `json:"locale,omitempty"`
	MaxSteps     int    `json:"max_steps,omitempty"`
	TargetAPK    string `json:"target_apk,omitempty"`
	PackageName  string `json:"package_name,omitempty"`
	TargetSO     string   `json:"target_so,omitempty"`
	DeviceSerial string   `json:"device_serial,omitempty"`
	SkillIDs     []string `json:"skill_ids,omitempty"`
	Resume       bool     `json:"resume,omitempty"`
}

// AgentEvent reports live progress transitions during RunAgent and ApproveAgentStep.
type AgentEvent struct {
	CaseID    string        `json:"case_id"`
	Phase     string        `json:"phase"`
	StepIndex int           `json:"step_index"`
	Message   string        `json:"message,omitempty"`
	Step      *AgentStep    `json:"step,omitempty"`
	Session   *AgentSession `json:"session,omitempty"`
	Timestamp string        `json:"timestamp"`
}

// AgentToolHandler executes a single tool call selected by the ReAct agent.
type AgentToolHandler func(ctx context.Context, call AgentToolCall) (string, error)

type activeAgentRun struct {
	cancel  context.CancelFunc
	session *AgentSession
	discard bool
}

// AgentRunner executes and persists case-scoped goal-driven ReAct agent sessions
// in <capDir>/ai-agent/<safeCaseID>.json with atomic 0600 file writes.
type AgentRunner struct {
	store      *ConfigStore
	usage      *UsageStore
	skillStore *SkillStore
	client     *Client
	agentDir   string

	fileMu  sync.Mutex // lock order: always acquire fileMu before mu
	mu      sync.Mutex
	active  map[string]*activeAgentRun
	locales map[string]string
}

// NewAgentRunner constructs an AgentRunner persisting case sessions under agentDir.
func NewAgentRunner(store *ConfigStore, client *Client, agentDir string) *AgentRunner {
	return &AgentRunner{
		store:    store,
		client:   client,
		agentDir: strings.TrimSpace(agentDir),
		active:   make(map[string]*activeAgentRun),
		locales:  make(map[string]string),
	}
}

// SetUsageStore attaches a persistent UsageStore so every agent LLM turn is recorded.
func (r *AgentRunner) SetUsageStore(u *UsageStore) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.usage = u
	r.mu.Unlock()
}

// SetSkillStore attaches an optional SkillStore so requested RE skills can be
// injected into the ReAct agent system prompt.
func (r *AgentRunner) SetSkillStore(s *SkillStore) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.skillStore = s
	r.mu.Unlock()
}

func (r *AgentRunner) resolveAgentSkills(ids []string) []RESkill {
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

func (r *AgentRunner) recordUsage(rec UsageRecord) {
	if r == nil {
		return
	}
	r.mu.Lock()
	u := r.usage
	r.mu.Unlock()
	if u != nil {
		_ = u.Record(rec)
	}
}

// AgentDir returns the directory where per-case agent JSON sessions are persisted.
func (r *AgentRunner) AgentDir() string {
	return r.agentDir
}

// --- Manager convenience forwarding methods ---

// Agent returns the underlying AgentRunner attached to Manager.
func (m *Manager) Agent() *AgentRunner {
	return m.agent
}

// AgentDir returns the directory where Manager persists per-case agent sessions.
func (m *Manager) AgentDir() string {
	if m.agent == nil {
		return ""
	}
	return m.agent.AgentDir()
}

// GetAgentSession loads the persisted (or live active) agent session for caseID.
func (m *Manager) GetAgentSession(caseID string) (*AgentSession, error) {
	return m.agent.GetAgentSession(caseID)
}

// ListAgentSessions lists all persisted agent sessions sorted by UpdatedAt desc.
func (m *Manager) ListAgentSessions() ([]*AgentSession, error) {
	return m.agent.ListAgentSessions()
}

// ClearAgentSession cancels any running agent for caseID and deletes its cached JSON file.
func (m *Manager) ClearAgentSession(caseID string) error {
	return m.agent.ClearAgentSession(caseID)
}

// CancelAgent cancels an active agent run for caseID, reporting whether one was running.
func (m *Manager) CancelAgent(caseID string) bool {
	return m.agent.CancelAgent(caseID)
}

// CancelAllAgents cancels all active agent runs across all cases.
func (m *Manager) CancelAllAgents() {
	m.agent.CancelAllAgents()
}

// RunAgent starts, resumes, or continues a case-scoped ReAct agent loop.
func (m *Manager) RunAgent(
	ctx context.Context,
	req AgentRunRequest,
	tools []AgentToolSpec,
	execTool AgentToolHandler,
	emit func(AgentEvent),
) (*AgentSession, error) {
	return m.agent.RunAgent(ctx, req, tools, execTool, emit)
}

// ApproveAgentStep approves or skips a pending approval step and resumes the loop.
func (m *Manager) ApproveAgentStep(
	ctx context.Context,
	caseID string,
	approve bool,
	tools []AgentToolSpec,
	execTool AgentToolHandler,
	emit func(AgentEvent),
) (*AgentSession, error) {
	return m.agent.ApproveAgentStep(ctx, caseID, approve, tools, execTool, emit)
}

// SwitchAgentMode updates the execution mode ("auto" | "step") for caseID.
func (m *Manager) SwitchAgentMode(caseID, mode string) error {
	return m.agent.SwitchAgentMode(caseID, mode)
}

// --- AgentRunner session management ---

// GetAgentSession loads the agent session for caseID from memory (if active) or
// disk cache (marking loaded steps with Cached: true). If no session exists yet,
// it returns an idle session with an empty Steps slice.
func (r *AgentRunner) GetAgentSession(caseID string) (*AgentSession, error) {
	cleanID := strings.TrimSpace(caseID)
	path, err := r.sessionFilePath(cleanID)
	if err != nil {
		return nil, err
	}

	r.fileMu.Lock()
	defer r.fileMu.Unlock()

	r.mu.Lock()
	if run, ok := r.active[cleanID]; ok && run.session != nil && !run.discard {
		snap := run.session.Clone()
		r.mu.Unlock()
		return snap, nil
	}
	r.mu.Unlock()

	sess, exists, err := readAgentSessionFile(path)
	if err != nil {
		return nil, err
	}
	if !exists {
		return newIdleAgentSession(cleanID), nil
	}
	markSessionCached(sess)
	if sess.Status == AgentStatusRunning {
		sess.Status = AgentStatusPaused
	}
	return sess, nil
}

// ListAgentSessions returns all saved and active agent sessions sorted by UpdatedAt descending.
func (r *AgentRunner) ListAgentSessions() ([]*AgentSession, error) {
	r.fileMu.Lock()
	defer r.fileMu.Unlock()

	byID := make(map[string]*AgentSession)

	entries, err := os.ReadDir(r.agentDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read agent session directory: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		sess, exists, readErr := readAgentSessionFile(filepath.Join(r.agentDir, name))
		if readErr != nil || !exists || strings.TrimSpace(sess.CaseID) == "" {
			continue
		}
		markSessionCached(sess)
		if sess.Status == AgentStatusRunning {
			sess.Status = AgentStatusPaused
		}
		byID[sess.CaseID] = sess
	}

	r.mu.Lock()
	for id, run := range r.active {
		if run != nil && !run.discard && run.session != nil {
			byID[id] = run.session.Clone()
		}
	}
	r.mu.Unlock()

	list := make([]*AgentSession, 0, len(byID))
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

// ClearAgentSession cancels any active run for caseID and deletes its persisted JSON file.
func (r *AgentRunner) ClearAgentSession(caseID string) error {
	cleanID := strings.TrimSpace(caseID)
	path, err := r.sessionFilePath(cleanID)
	if err != nil {
		return err
	}

	var cancel context.CancelFunc
	r.mu.Lock()
	if run, ok := r.active[cleanID]; ok {
		run.discard = true
		cancel = run.cancel
		delete(r.active, cleanID)
	}
	delete(r.locales, cleanID)
	r.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	r.fileMu.Lock()
	defer r.fileMu.Unlock()
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove agent session %q: %w", cleanID, err)
	}
	return nil
}

// CancelAgent cancels the currently running agent for caseID, if any.
func (r *AgentRunner) CancelAgent(caseID string) bool {
	cleanID := strings.TrimSpace(caseID)
	if cleanID == "" {
		return false
	}
	r.mu.Lock()
	run, ok := r.active[cleanID]
	var cancel context.CancelFunc
	if ok && run != nil {
		cancel = run.cancel
	}
	r.mu.Unlock()

	if cancel != nil {
		cancel()
		return true
	}
	return false
}

// CancelAllAgents cancels all currently active agent runs.
func (r *AgentRunner) CancelAllAgents() {
	r.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(r.active))
	for _, run := range r.active {
		if run != nil && run.cancel != nil {
			cancels = append(cancels, run.cancel)
		}
	}
	r.mu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
}

// SwitchAgentMode updates the execution mode ("auto" | "step") on the persisted
// (and any active in-memory) session for caseID.
func (r *AgentRunner) SwitchAgentMode(caseID, mode string) error {
	cleanID := strings.TrimSpace(caseID)
	path, err := r.sessionFilePath(cleanID)
	if err != nil {
		return err
	}
	normalized := normalizeAgentMode(mode)

	r.fileMu.Lock()
	defer r.fileMu.Unlock()

	var target *AgentSession
	r.mu.Lock()
	if run, ok := r.active[cleanID]; ok && run != nil && !run.discard && run.session != nil {
		snap := run.session.Clone()
		snap.Mode = normalized
		run.session = snap
		target = snap.Clone()
	}
	r.mu.Unlock()

	if target == nil {
		sess, exists, loadErr := readAgentSessionFile(path)
		if loadErr != nil {
			return loadErr
		}
		if !exists || sess == nil {
			return nil
		}
		sess.Mode = normalized
		target = sess
	}

	target.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if target.CreatedAt == "" {
		target.CreatedAt = target.UpdatedAt
	}
	if err := os.MkdirAll(r.agentDir, 0o700); err != nil {
		return fmt.Errorf("create agent directory: %w", err)
	}
	_ = os.Chmod(r.agentDir, 0o700)

	data, err := json.MarshalIndent(target, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal agent session: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomicPrivate(path, data)
}

// --- Core ReAct Loop ---

// RunAgent starts a new case-scoped ReAct agent loop or resumes/follows up an
// existing cached session for req.CaseID.
func (r *AgentRunner) RunAgent(
	ctx context.Context,
	req AgentRunRequest,
	tools []AgentToolSpec,
	execTool AgentToolHandler,
	emit func(AgentEvent),
) (*AgentSession, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	caseID := strings.TrimSpace(req.CaseID)
	path, err := r.sessionFilePath(caseID)
	if err != nil {
		return nil, err
	}

	followUp := strings.TrimSpace(req.FollowUp)
	goal := strings.TrimSpace(req.Goal)
	if !req.Resume && followUp == "" && goal == "" {
		return nil, errors.New("goal is required")
	}

	profile, err := r.resolveProfile(req.ProfileID)
	if err != nil {
		return nil, err
	}

	runCtx, cancel := context.WithCancel(ctx)
	run := &activeAgentRun{cancel: cancel}
	if err := r.registerActiveRun(caseID, run, req.Locale); err != nil {
		cancel()
		return nil, err
	}
	defer r.unregisterActiveRun(caseID, run, cancel)

	// Load existing session when resuming or sending a follow-up.
	var existing *AgentSession
	if req.Resume || followUp != "" {
		r.fileMu.Lock()
		loaded, exists, loadErr := readAgentSessionFile(path)
		r.fileMu.Unlock()
		if loadErr != nil {
			return nil, loadErr
		}
		if exists {
			markSessionCached(loaded)
			existing = loaded
		}
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	var session *AgentSession
	if existing != nil {
		session = existing
		if strings.TrimSpace(req.CaseName) != "" {
			session.CaseName = strings.TrimSpace(req.CaseName)
		}
		if goal != "" && strings.TrimSpace(session.Goal) == "" {
			session.Goal = goal
		}
		if strings.TrimSpace(req.Mode) != "" {
			session.Mode = normalizeAgentMode(req.Mode)
		} else {
			session.Mode = normalizeAgentMode(session.Mode)
		}
		if req.MaxSteps != 0 {
			session.MaxSteps = normalizeAgentMaxSteps(req.MaxSteps)
		} else {
			session.MaxSteps = normalizeAgentMaxSteps(session.MaxSteps)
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
		if session.CreatedAt == "" {
			session.CreatedAt = now
		}
	} else {
		effectiveGoal := goal
		if effectiveGoal == "" {
			effectiveGoal = followUp
		}
		if effectiveGoal == "" {
			return nil, errors.New("goal is required")
		}
		session = &AgentSession{
			CaseID:       caseID,
			CaseName:     strings.TrimSpace(req.CaseName),
			Goal:         effectiveGoal,
			Mode:         normalizeAgentMode(req.Mode),
			Status:       AgentStatusRunning,
			TargetAPK:    strings.TrimSpace(req.TargetAPK),
			PackageName:  strings.TrimSpace(req.PackageName),
			TargetSO:     strings.TrimSpace(req.TargetSO),
			DeviceSerial: strings.TrimSpace(req.DeviceSerial),
			SkillIDs:     dedupeStrings(req.SkillIDs),
			MaxSteps:     normalizeAgentMaxSteps(req.MaxSteps),
			Steps:        []AgentStep{},
			CreatedAt:    now,
			UpdatedAt:    now,
		}
	}

	session.ProfileID = profile.ID
	session.Model = profile.Model
	session.Status = AgentStatusRunning
	session.LastError = ""
	session.PendingApproval = nil
	if session.Steps == nil {
		session.Steps = []AgentStep{}
	}

	var stepBudget int
	if session.MaxSteps == AgentMaxStepsUnlimited {
		stepBudget = AgentMaxStepsUnlimited
	} else if req.Resume && followUp == "" && existing != nil {
		if rem := session.MaxSteps - len(session.Steps); rem > 0 {
			stepBudget = rem
		} else {
			batch := session.MaxSteps
			if req.MaxSteps > 0 {
				batch = normalizeAgentMaxSteps(req.MaxSteps)
			}
			if batch < minAgentMaxSteps {
				batch = defaultAgentMaxSteps
			}
			stepBudget = batch
			if expanded := len(session.Steps) + stepBudget; expanded > session.MaxSteps {
				if expanded > maxAgentMaxSteps {
					session.MaxSteps = maxAgentMaxSteps
				} else {
					session.MaxSteps = expanded
				}
			}
		}
	} else {
		stepBudget = session.MaxSteps
	}

	if err := r.persistSession(run, path, session); err != nil {
		return nil, err
	}

	locale := NormalizeLocale(req.Locale)
	emitAgentEvent(emit, AgentEvent{
		CaseID:    caseID,
		Phase:     AgentEventStarted,
		StepIndex: len(session.Steps),
		Message:   "Agent session started.",
		Session:   session.Clone(),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})

	return r.executeLoop(runCtx, run, path, session, profile, locale, followUp, stepBudget, tools, execTool, emit)
}

// ApproveAgentStep approves (executes) or skips the pending approval step on
// caseID and then continues the ReAct loop.
func (r *AgentRunner) ApproveAgentStep(
	ctx context.Context,
	caseID string,
	approve bool,
	tools []AgentToolSpec,
	execTool AgentToolHandler,
	emit func(AgentEvent),
) (*AgentSession, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cleanID := strings.TrimSpace(caseID)
	path, err := r.sessionFilePath(cleanID)
	if err != nil {
		return nil, err
	}

	r.mu.Lock()
	savedLocale := r.locales[cleanID]
	r.mu.Unlock()

	runCtx, cancel := context.WithCancel(ctx)
	run := &activeAgentRun{cancel: cancel}
	if err := r.registerActiveRun(cleanID, run, savedLocale); err != nil {
		cancel()
		return nil, err
	}
	defer r.unregisterActiveRun(cleanID, run, cancel)

	r.fileMu.Lock()
	session, exists, loadErr := readAgentSessionFile(path)
	r.fileMu.Unlock()
	if loadErr != nil {
		return nil, loadErr
	}
	if !exists || session == nil || session.PendingApproval == nil || session.Status != AgentStatusAwaitingApproval {
		return nil, fmt.Errorf("no pending approval step for case %q", cleanID)
	}

	profile, err := r.resolveProfile(session.ProfileID)
	if err != nil {
		return nil, err
	}

	cfg := r.store.GetConfig()
	profileSecrets := collectProfileSecrets(profile)

	step := session.PendingApproval.Clone()
	step.Cached = false
	session.PendingApproval = nil
	session.Status = AgentStatusRunning
	session.LastError = ""
	session.ProfileID = profile.ID
	session.Model = profile.Model

	if err := r.persistSession(run, path, session); err != nil {
		return nil, err
	}

	if approve {
		stepStart := time.Now()
		step.Status = "running"
		emitAgentEvent(emit, AgentEvent{
			CaseID:    cleanID,
			Phase:     AgentEventToolStart,
			StepIndex: step.Index,
			Message:   fmt.Sprintf("Executing approved tool %s", step.Tool),
			Step:      stepPtr(step.Clone()),
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})

		toolOut, toolErr := invokeAgentTool(runCtx, execTool, AgentToolCall{
			Tool: step.Tool,
			Args: cloneAnyMap(step.ToolArgs),
		})
		step.DurationMs += time.Since(stepStart).Milliseconds()

		if runCtx.Err() != nil {
			step.Status = "skipped"
			step.Error = "cancelled during tool execution"
			session.Steps = append(session.Steps, step)
			session.Status = AgentStatusPaused
			_ = r.persistSession(run, path, session)
			emitAgentEvent(emit, AgentEvent{
				CaseID:    cleanID,
				Phase:     AgentEventPaused,
				StepIndex: step.Index,
				Message:   "Agent cancelled during tool execution.",
				Step:      stepPtr(step.Clone()),
				Session:   session.Clone(),
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			})
			return session.Clone(), nil
		}

		cleanOut := sanitizeAgentOutput(toolOut, cfg.RedactSecrets, profileSecrets)
		if toolErr != nil {
			step.Status = "error"
			step.Output = cleanOut
			step.Error = RedactLiteralSecrets(toolErr.Error(), profileSecrets...)
		} else {
			step.Status = "done"
			step.Output = cleanOut
			step.Error = ""
		}

		emitAgentEvent(emit, AgentEvent{
			CaseID:    cleanID,
			Phase:     AgentEventToolDone,
			StepIndex: step.Index,
			Message:   fmt.Sprintf("Tool %s finished (%s)", step.Tool, step.Status),
			Step:      stepPtr(step.Clone()),
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
	} else {
		step.Status = "skipped"
		step.Output = "Skipped by user."
		step.Error = ""
	}

	session.Steps = append(session.Steps, step)
	if err := r.persistSession(run, path, session); err != nil {
		return nil, err
	}
	emitAgentEvent(emit, AgentEvent{
		CaseID:    cleanID,
		Phase:     AgentEventStepSaved,
		StepIndex: step.Index,
		Message:   fmt.Sprintf("Step %d saved (%s)", step.Index, step.Status),
		Step:      stepPtr(step.Clone()),
		Session:   session.Clone(),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})

	var stepBudget int
	if session.MaxSteps == AgentMaxStepsUnlimited {
		stepBudget = AgentMaxStepsUnlimited
	} else {
		remaining := session.MaxSteps - len(session.Steps)
		if remaining < 1 {
			remaining = 1
		}
		stepBudget = remaining
	}
	locale := NormalizeLocale(savedLocale)
	return r.executeLoop(runCtx, run, path, session, profile, locale, "", stepBudget, tools, execTool, emit)
}

func (r *AgentRunner) executeLoop(
	ctx context.Context,
	run *activeAgentRun,
	path string,
	session *AgentSession,
	profile ProviderConfig,
	locale string,
	followUp string,
	stepBudget int,
	tools []AgentToolSpec,
	execTool AgentToolHandler,
	emit func(AgentEvent),
) (*AgentSession, error) {
	cfg := r.store.GetConfig()
	profileSecrets := collectProfileSecrets(profile)
	toolMap := make(map[string]AgentToolSpec, len(tools))
	for _, spec := range tools {
		name := strings.TrimSpace(spec.Name)
		if name != "" {
			toolMap[name] = spec
		}
	}

	activeSkills := r.resolveAgentSkills(session.SkillIDs)
	systemPrompt := buildAgentSystemPrompt(tools, locale, activeSkills...)
	followUpStartIdx := len(session.Steps)

	for iter := 0; stepBudget < 0 || iter < stepBudget; iter++ {
		if ctx.Err() != nil {
			session.Status = AgentStatusPaused
			_ = r.persistSession(run, path, session)
			emitAgentEvent(emit, AgentEvent{
				CaseID:    session.CaseID,
				Phase:     AgentEventPaused,
				StepIndex: len(session.Steps),
				Message:   "Agent paused by cancellation.",
				Session:   session.Clone(),
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			})
			return session.Clone(), nil
		}

		stepIdx := len(session.Steps) + 1
		stepStart := time.Now()
		userPrompt := buildAgentUserPrompt(session, followUp, followUpStartIdx, iter+1, stepBudget, cfg.RedactSecrets)

		emitAgentEvent(emit, AgentEvent{
			CaseID:    session.CaseID,
			Phase:     AgentEventThinking,
			StepIndex: stepIdx,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})

		llmStart := time.Now()
		comp, err := r.client.Complete(ctx, profile, systemPrompt, userPrompt)
		llmLatencyMs := time.Since(llmStart).Milliseconds()
		if ctx.Err() != nil {
			session.Status = AgentStatusPaused
			_ = r.persistSession(run, path, session)
			emitAgentEvent(emit, AgentEvent{
				CaseID:    session.CaseID,
				Phase:     AgentEventPaused,
				StepIndex: stepIdx,
				Message:   "Agent paused by cancellation.",
				Session:   session.Clone(),
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			})
			return session.Clone(), nil
		}
		if err != nil {
			r.recordUsage(UsageRecord{
				Kind:      UsageKindAgent,
				ProfileID: profile.ID,
				Provider:  profile.Provider,
				Model:     profile.Model,
				CaseID:    session.CaseID,
				Scope:     UsageKindAgent,
				Label:     fmt.Sprintf("step #%d", stepIdx),
				LatencyMs: llmLatencyMs,
				Success:   false,
			})
			errMsg := RedactLiteralSecrets(err.Error(), profileSecrets...)
			session.Status = AgentStatusError
			session.LastError = errMsg
			_ = r.persistSession(run, path, session)
			emitAgentEvent(emit, AgentEvent{
				CaseID:    session.CaseID,
				Phase:     AgentEventError,
				StepIndex: stepIdx,
				Message:   errMsg,
				Session:   session.Clone(),
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			})
			return session.Clone(), errors.New(errMsg)
		}

		decision := parseAgentDecision(comp.Content)
		usageLabel := fmt.Sprintf("step #%d", stepIdx)
		switch decision.Action {
		case "tool":
			if toolName := strings.TrimSpace(decision.Tool); toolName != "" {
				usageLabel = fmt.Sprintf("step #%d · %s", stepIdx, toolName)
			}
		case "finish", "ask_user":
			usageLabel = fmt.Sprintf("step #%d · %s", stepIdx, decision.Action)
		}
		r.recordUsage(UsageRecord{
			Kind:             UsageKindAgent,
			ProfileID:        profile.ID,
			Provider:         profile.Provider,
			Model:            profile.Model,
			CaseID:           session.CaseID,
			Scope:            UsageKindAgent,
			Label:            usageLabel,
			PromptTokens:     comp.PromptTokens,
			CompletionTokens: comp.CompletionTokens,
			LatencyMs:        llmLatencyMs,
			Success:          true,
		})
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
		session.TotalPromptTokens += comp.PromptTokens
		session.TotalCompletionTokens += comp.CompletionTokens

		emitAgentEvent(emit, AgentEvent{
			CaseID:    session.CaseID,
			Phase:     AgentEventThinking,
			StepIndex: step.Index,
			Message:   step.Plan,
			Step:      stepPtr(step.Clone()),
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})

		switch decision.Action {
		case "finish":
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
			session.Steps = append(session.Steps, step)
			session.FinalSummary = summary
			session.Status = AgentStatusCompleted
			session.PendingApproval = nil
			session.LastError = ""

			if err := r.persistSession(run, path, session); err != nil {
				return nil, err
			}
			emitAgentEvent(emit, AgentEvent{
				CaseID:    session.CaseID,
				Phase:     AgentEventStepSaved,
				StepIndex: step.Index,
				Message:   fmt.Sprintf("Step %d completed.", step.Index),
				Step:      stepPtr(step.Clone()),
				Session:   session.Clone(),
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			})
			emitAgentEvent(emit, AgentEvent{
				CaseID:    session.CaseID,
				Phase:     AgentEventCompleted,
				StepIndex: step.Index,
				Message:   summary,
				Step:      stepPtr(step.Clone()),
				Session:   session.Clone(),
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			})
			return session.Clone(), nil

		case "ask_user":
			question := strings.TrimSpace(decision.Summary)
			if question == "" {
				question = strings.TrimSpace(decision.Plan)
			}
			question = sanitizeAgentOutput(question, cfg.RedactSecrets, profileSecrets)

			step.Status = "done"
			step.Output = question
			step.DurationMs = time.Since(stepStart).Milliseconds()
			session.Steps = append(session.Steps, step)
			session.Status = AgentStatusPaused
			session.PendingApproval = nil

			if err := r.persistSession(run, path, session); err != nil {
				return nil, err
			}
			emitAgentEvent(emit, AgentEvent{
				CaseID:    session.CaseID,
				Phase:     AgentEventStepSaved,
				StepIndex: step.Index,
				Message:   question,
				Step:      stepPtr(step.Clone()),
				Session:   session.Clone(),
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			})
			emitAgentEvent(emit, AgentEvent{
				CaseID:    session.CaseID,
				Phase:     AgentEventPaused,
				StepIndex: step.Index,
				Message:   question,
				Step:      stepPtr(step.Clone()),
				Session:   session.Clone(),
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			})
			return session.Clone(), nil

		default: // "tool"
			toolName := strings.TrimSpace(decision.Tool)
			step.Tool = toolName
			step.ToolArgs = cloneAnyMap(decision.Args)

			spec, known := toolMap[toolName]
			if len(toolMap) > 0 && !known {
				step.Status = "error"
				step.Error = fmt.Sprintf("unknown tool %q", toolName)
				step.DurationMs = time.Since(stepStart).Milliseconds()
				session.Steps = append(session.Steps, step)
				if err := r.persistSession(run, path, session); err != nil {
					return nil, err
				}
				emitAgentEvent(emit, AgentEvent{
					CaseID:    session.CaseID,
					Phase:     AgentEventStepSaved,
					StepIndex: step.Index,
					Message:   step.Error,
					Step:      stepPtr(step.Clone()),
					Session:   session.Clone(),
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				})
				continue
			}

			needsApproval := session.Mode == AgentModeStep || spec.RequiresApproval
			if needsApproval {
				step.Status = AgentStatusAwaitingApproval
				step.DurationMs = time.Since(stepStart).Milliseconds()
				pending := step.Clone()
				session.PendingApproval = &pending
				session.Status = AgentStatusAwaitingApproval

				if err := r.persistSession(run, path, session); err != nil {
					return nil, err
				}
				emitAgentEvent(emit, AgentEvent{
					CaseID:    session.CaseID,
					Phase:     AgentEventAwaitingApproval,
					StepIndex: step.Index,
					Message:   fmt.Sprintf("Awaiting approval to run tool %s", step.Tool),
					Step:      stepPtr(pending.Clone()),
					Session:   session.Clone(),
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				})
				return session.Clone(), nil
			}

			step.Status = "running"
			emitAgentEvent(emit, AgentEvent{
				CaseID:    session.CaseID,
				Phase:     AgentEventToolStart,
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
				session.Steps = append(session.Steps, step)
				session.Status = AgentStatusPaused
				_ = r.persistSession(run, path, session)
				emitAgentEvent(emit, AgentEvent{
					CaseID:    session.CaseID,
					Phase:     AgentEventPaused,
					StepIndex: step.Index,
					Message:   "Agent cancelled during tool execution.",
					Step:      stepPtr(step.Clone()),
					Session:   session.Clone(),
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				})
				return session.Clone(), nil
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

			emitAgentEvent(emit, AgentEvent{
				CaseID:    session.CaseID,
				Phase:     AgentEventToolDone,
				StepIndex: step.Index,
				Message:   fmt.Sprintf("Tool %s finished (%s)", step.Tool, step.Status),
				Step:      stepPtr(step.Clone()),
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			})

			session.Steps = append(session.Steps, step)
			if err := r.persistSession(run, path, session); err != nil {
				return nil, err
			}
			emitAgentEvent(emit, AgentEvent{
				CaseID:    session.CaseID,
				Phase:     AgentEventStepSaved,
				StepIndex: step.Index,
				Message:   fmt.Sprintf("Step %d saved (%s)", step.Index, step.Status),
				Step:      stepPtr(step.Clone()),
				Session:   session.Clone(),
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			})
		}
	}

	// Reached finite step budget without explicit finish.
	session.Status = AgentStatusPaused
	session.PendingApproval = nil
	if err := r.persistSession(run, path, session); err != nil {
		return nil, err
	}
	emitAgentEvent(emit, AgentEvent{
		CaseID:    session.CaseID,
		Phase:     AgentEventPaused,
		StepIndex: len(session.Steps),
		Message:   fmt.Sprintf("Reached step limit (%d steps). Click Continue or switch to Unlimited to keep going.", len(session.Steps)),
		Session:   session.Clone(),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
	return session.Clone(), nil
}

// --- Internal Helpers ---

type agentDecision struct {
	Thought string         `json:"thought"`
	Plan    string         `json:"plan"`
	Action  string         `json:"action"`
	Tool    string         `json:"tool"`
	Args    map[string]any `json:"args"`
	Summary string         `json:"summary"`
}

func parseAgentDecision(raw string) agentDecision {
	cleaned := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if cleaned == "" {
		return agentDecision{Action: "finish", Summary: ""}
	}

	candidates := collectJSONCandidates(cleaned)
	for _, cand := range candidates {
		var probe map[string]json.RawMessage
		if err := json.Unmarshal([]byte(cand), &probe); err != nil || len(probe) == 0 {
			continue
		}
		recognized := false
		for _, k := range []string{"action", "tool", "thought", "plan", "summary"} {
			if _, ok := probe[k]; ok {
				recognized = true
				break
			}
		}
		if !recognized {
			continue
		}
		var d agentDecision
		if err := json.Unmarshal([]byte(cand), &d); err != nil {
			continue
		}
		d.Thought = strings.TrimSpace(d.Thought)
		d.Plan = strings.TrimSpace(d.Plan)
		d.Tool = strings.TrimSpace(d.Tool)
		d.Summary = strings.TrimSpace(d.Summary)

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

	// Plain-text fallback: treat model reply as final summary.
	return agentDecision{
		Action:  "finish",
		Summary: cleaned,
	}
}

func buildAgentSystemPrompt(tools []AgentToolSpec, locale string, skills ...RESkill) string {
	var b strings.Builder
	b.WriteString("You are CAP's Case-Scoped Autonomous Reverse Engineering & Security Analysis ReAct Agent.\n")
	if NormalizeLocale(locale) == "zh-CN" {
		b.WriteString("Language requirement: Write thought, plan, and summary in clear, concise Simplified Chinese (简体中文). Keep JSON keys, action values, tool names, arguments, and technical identifiers exact.\n\n")
	} else {
		b.WriteString("Language requirement: Write thought, plan, and summary in clear, concise English.\n\n")
	}

	b.WriteString("Available tools:\n")
	if len(tools) == 0 {
		b.WriteString("- (no tools available; finish directly using available context)\n")
	} else {
		for _, t := range tools {
			fmt.Fprintf(&b, "- %s: %s", strings.TrimSpace(t.Name), strings.TrimSpace(t.Description))
			if hint := strings.TrimSpace(t.ArgsHint); hint != "" {
				fmt.Fprintf(&b, " | args: %s", hint)
			}
			if t.RequiresApproval {
				b.WriteString(" [requires user approval]")
			}
			b.WriteByte('\n')
		}
	}

	b.WriteString(`
STRICT OUTPUT CONTRACT:
Respond with ONLY a single valid JSON object (no extra prose outside JSON):
{
  "thought": "concise step-by-step reasoning based on observations so far",
  "plan": "short one-line summary of what this step does",
  "action": "tool | finish | ask_user",
  "tool": "exact tool name from Available tools when action is tool, otherwise empty string",
  "args": {"key": "value"},
  "summary": "final concise findings/answer when action is finish, or question when action is ask_user"
}

Rules:
- Only invoke tools listed in Available tools with valid arguments.
- Never repeat an identical failing tool call with the same arguments.
- Once you have enough evidence to satisfy the goal (or follow-up), set action to "finish" and provide a clear summary.
- If blocked on user decision or missing input, set action to "ask_user".`)

	if skillSection := strings.TrimSpace(FormatSkillsForAgentPrompt(skills)); skillSection != "" {
		b.WriteString("\n\n")
		b.WriteString(skillSection)
	}

	return b.String()
}

func buildAgentUserPrompt(
	session *AgentSession,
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
	fmt.Fprintf(&b, "Case ID: %s\n", session.CaseID)
	if session.CaseName != "" {
		fmt.Fprintf(&b, "Case Name: %s\n", clean(session.CaseName))
	}
	fmt.Fprintf(&b, "Goal: %s\n", clean(session.Goal))
	if session.TargetAPK != "" {
		fmt.Fprintf(&b, "Target APK: %s\n", clean(session.TargetAPK))
	}
	if session.PackageName != "" {
		fmt.Fprintf(&b, "Package Name: %s\n", clean(session.PackageName))
	}
	if session.TargetSO != "" {
		fmt.Fprintf(&b, "Target SO: %s\n", clean(session.TargetSO))
	}
	if session.DeviceSerial != "" {
		fmt.Fprintf(&b, "Device Serial: %s\n", clean(session.DeviceSerial))
	}
	if stepBudget < 0 || session.MaxSteps < 0 {
		fmt.Fprintf(&b, "Step Budget: %d of unlimited in current run\n", currentIter)
	} else {
		fmt.Fprintf(&b, "Step Budget: %d of %d in current run\n", currentIter, stepBudget)
	}

	if len(session.Steps) > 0 {
		b.WriteString("\nPrevious Steps:\n")
		for i, st := range session.Steps {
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
				if len(out) > maxAgentPromptStepBytes {
					out = truncatePrefixUTF8(out, maxAgentPromptStepBytes) + "\n... [truncated]"
				}
				fmt.Fprintf(&b, "  Output:\n%s\n", out)
			}
			if st.Error != "" {
				fmt.Fprintf(&b, "  Error: %s\n", clean(st.Error))
			}
		}
	}

	if followUp != "" && len(session.Steps) <= followUpStartIdx {
		fmt.Fprintf(&b, "\nFollow-up Instruction:\n%s\n", clean(followUp))
	}

	b.WriteString("\nDecide the next action and return ONLY the strict JSON object.")
	return b.String()
}

func (r *AgentRunner) resolveProfile(overrideID string) (ProviderConfig, error) {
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

func (r *AgentRunner) registerActiveRun(caseID string, run *activeAgentRun, locale string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.active[caseID]; exists {
		return fmt.Errorf("agent is already running for case %q", caseID)
	}
	r.active[caseID] = run
	if strings.TrimSpace(locale) != "" {
		r.locales[caseID] = NormalizeLocale(locale)
	}
	return nil
}

func (r *AgentRunner) unregisterActiveRun(caseID string, run *activeAgentRun, cancel context.CancelFunc) {
	if cancel != nil {
		cancel()
	}
	r.mu.Lock()
	if cur, ok := r.active[caseID]; ok && cur == run {
		delete(r.active, caseID)
	}
	r.mu.Unlock()
}

func (r *AgentRunner) persistSession(run *activeAgentRun, path string, session *AgentSession) error {
	r.fileMu.Lock()
	defer r.fileMu.Unlock()

	session.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if session.CreatedAt == "" {
		session.CreatedAt = session.UpdatedAt
	}

	r.mu.Lock()
	if run != nil && run.discard {
		r.mu.Unlock()
		return nil
	}
	if run != nil {
		run.session = session.Clone()
	}
	r.mu.Unlock()

	if err := os.MkdirAll(r.agentDir, 0o700); err != nil {
		return fmt.Errorf("create agent directory: %w", err)
	}
	_ = os.Chmod(r.agentDir, 0o700)

	data, err := json.MarshalIndent(session, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal agent session: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomicPrivate(path, data)
}

func (r *AgentRunner) sessionFilePath(caseID string) (string, error) {
	if strings.TrimSpace(r.agentDir) == "" {
		return "", errors.New("agent session directory is not configured")
	}
	safeName, err := safeCaseIDFilename(caseID)
	if err != nil {
		return "", err
	}
	cleanDir := filepath.Clean(r.agentDir)
	full := filepath.Clean(filepath.Join(cleanDir, safeName+".json"))
	prefix := cleanDir + string(os.PathSeparator)
	if !strings.HasPrefix(full, prefix) {
		return "", fmt.Errorf("invalid case_id %q: path escapes agent directory", caseID)
	}
	return full, nil
}

func safeCaseIDFilename(caseID string) (string, error) {
	id := strings.TrimSpace(caseID)
	if id == "" {
		return "", errors.New("case_id is required")
	}
	if id == "." || id == ".." || strings.Contains(id, "..") || strings.ContainsAny(id, "/\\\x00") {
		return "", fmt.Errorf("invalid case_id %q: contains forbidden path characters", caseID)
	}
	var b strings.Builder
	modified := false
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
			modified = true
		}
	}
	out := b.String()
	if out == "" || strings.HasPrefix(out, ".") {
		out = "case_" + out
		modified = true
	}
	if len(out) > 96 {
		out = out[:96]
		modified = true
	}
	if modified {
		sum := sha256.Sum256([]byte(id))
		out = out + "-" + hex.EncodeToString(sum[:4])
	}
	return out, nil
}

func readAgentSessionFile(path string) (*AgentSession, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("read agent session: %w", err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, false, nil
	}
	var sess AgentSession
	if err := json.Unmarshal(data, &sess); err != nil {
		return nil, false, fmt.Errorf("parse agent session: %w", err)
	}
	if sess.Steps == nil {
		sess.Steps = []AgentStep{}
	}
	sess.Mode = normalizeAgentMode(sess.Mode)
	sess.MaxSteps = normalizeAgentMaxSteps(sess.MaxSteps)
	return &sess, true, nil
}

func newIdleAgentSession(caseID string) *AgentSession {
	return &AgentSession{
		CaseID:   caseID,
		Mode:     AgentModeAuto,
		Status:   AgentStatusIdle,
		MaxSteps: defaultAgentMaxSteps,
		Steps:    []AgentStep{},
	}
}

func markSessionCached(sess *AgentSession) {
	if sess == nil {
		return
	}
	for i := range sess.Steps {
		sess.Steps[i].Cached = true
	}
	if sess.PendingApproval != nil {
		sess.PendingApproval.Cached = true
	}
}

func normalizeAgentMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case AgentModeStep:
		return AgentModeStep
	default:
		return AgentModeAuto
	}
}

func normalizeAgentMaxSteps(n int) int {
	if n < 0 {
		return AgentMaxStepsUnlimited
	}
	if n == 0 {
		return defaultAgentMaxSteps
	}
	if n > maxAgentMaxSteps {
		return maxAgentMaxSteps
	}
	return n
}

func invokeAgentTool(ctx context.Context, execTool AgentToolHandler, call AgentToolCall) (string, error) {
	if execTool == nil {
		return "", errors.New("no tool handler configured")
	}
	return execTool(ctx, call)
}

func sanitizeAgentOutput(raw string, redact bool, profileSecrets []string) string {
	out := raw
	if redact {
		out = RedactLiteralSecrets(out, profileSecrets...)
	} else {
		for _, sec := range profileSecrets {
			if t := strings.TrimSpace(sec); t != "" {
				out = strings.ReplaceAll(out, t, "[REDACTED]")
			}
		}
	}
	if len(out) > maxAgentStepOutputBytes {
		out = truncatePrefixUTF8(out, maxAgentStepOutputBytes) + "\n... [output truncated]"
	}
	return out
}

func emitAgentEvent(emit func(AgentEvent), ev AgentEvent) {
	if emit == nil {
		return
	}
	emit(ev)
}

func stepPtr(s AgentStep) *AgentStep {
	return &s
}

func cloneAnyMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = cloneAnyValue(v)
	}
	return out
}

func cloneAnyValue(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		return cloneAnyMap(typed)
	case []any:
		cp := make([]any, len(typed))
		for i, item := range typed {
			cp[i] = cloneAnyValue(item)
		}
		return cp
	default:
		return v
	}
}

func parseTimestamp(raw string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err == nil {
		return t, true
	}
	t, err = time.Parse(time.RFC3339, raw)
	if err == nil {
		return t, true
	}
	return time.Time{}, false
}
