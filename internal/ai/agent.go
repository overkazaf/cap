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
	AgentEventCompacted        = "compacted"
	AgentEventRetrying         = "retrying"
	AgentEventSteeringInjected = "steering_injected"
	AgentEventCompleted        = "completed"
	AgentEventPaused           = "paused"
	AgentEventError            = "error"

	// AgentMaxStepsUnlimited runs the agent loop without a finite step cap until
	// the model finishes, asks the user, hits an approval gate, or is cancelled.
	AgentMaxStepsUnlimited = -1

	defaultAgentMaxSteps             = 8
	minAgentMaxSteps                 = 1
	maxAgentMaxSteps                 = 200
	maxAgentStepOutputBytes          = 32 * 1024
	maxAgentPromptStepBytes          = 4096
	maxAgentWorkingMemoryPromptBytes = 10000
	maxAgentJSONRepairTurns          = 2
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
	CaseID                string              `json:"case_id"`
	CaseName              string              `json:"case_name,omitempty"`
	Goal                  string              `json:"goal"`
	Mode                  string              `json:"mode"` // "auto" | "step"
	Status                string              `json:"status"`
	ProfileID             string              `json:"profile_id,omitempty"`
	Model                 string              `json:"model,omitempty"`
	TargetAPK             string              `json:"target_apk,omitempty"`
	PackageName           string              `json:"package_name,omitempty"`
	TargetSO              string              `json:"target_so,omitempty"`
	DeviceSerial          string              `json:"device_serial,omitempty"`
	SkillIDs              []string            `json:"skill_ids,omitempty"`
	MaxSteps              int                 `json:"max_steps"`
	CompactionCount       int                 `json:"compaction_count,omitempty"`
	WorkingMemory         *WorkingMemory      `json:"working_memory,omitempty"`
	RetryCount            int                 `json:"retry_count,omitempty"`
	SteeringHistory       []SwarmSteeringNote `json:"steering_history,omitempty"`
	Steps                 []AgentStep         `json:"steps"`
	FinalSummary          string              `json:"final_summary,omitempty"`
	PendingApproval       *AgentStep          `json:"pending_approval,omitempty"`
	TotalPromptTokens     int                 `json:"total_prompt_tokens"`
	TotalCompletionTokens int                 `json:"total_completion_tokens"`
	LastError             string              `json:"last_error,omitempty"`
	CreatedAt             string              `json:"created_at"`
	UpdatedAt             string              `json:"updated_at"`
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
	cp.WorkingMemory = s.WorkingMemory.Clone()
	cp.SteeringHistory = cloneSteeringNotes(s.SteeringHistory)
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
	CaseID          string             `json:"case_id"`
	Phase           string             `json:"phase"`
	StepIndex       int                `json:"step_index"`
	Attempt         int                `json:"attempt,omitempty"`
	CompactionCount int                `json:"compaction_count,omitempty"`
	Message         string             `json:"message,omitempty"`
	Step            *AgentStep         `json:"step,omitempty"`
	Steering        *SwarmSteeringNote `json:"steering,omitempty"`
	Session         *AgentSession      `json:"session,omitempty"`
	Timestamp       string             `json:"timestamp"`
}

// AgentToolHandler executes a single tool call selected by the ReAct agent.
type AgentToolHandler func(ctx context.Context, call AgentToolCall) (string, error)

type activeAgentRun struct {
	cancel            context.CancelFunc
	path              string
	session           *AgentSession
	discard           bool
	checkpointFlushed bool // set by CancelAllAgents after flushing shutdown checkpoint; protected by AgentRunner.mu
	emit              func(AgentEvent)
	steeringMu        sync.Mutex
	steering          []SwarmSteeringNote
}

func (a *activeAgentRun) enqueueSteering(note SwarmSteeringNote) {
	if a == nil {
		return
	}
	a.steeringMu.Lock()
	a.steering = append(a.steering, note)
	a.steeringMu.Unlock()
}

func (a *activeAgentRun) peekSteering() []SwarmSteeringNote {
	if a == nil {
		return nil
	}
	a.steeringMu.Lock()
	if len(a.steering) == 0 {
		a.steeringMu.Unlock()
		return nil
	}
	cp := append([]SwarmSteeringNote(nil), a.steering...)
	a.steeringMu.Unlock()
	return cp
}

func (a *activeAgentRun) drainSteering() []SwarmSteeringNote {
	if a == nil {
		return nil
	}
	a.steeringMu.Lock()
	if len(a.steering) == 0 {
		a.steeringMu.Unlock()
		return nil
	}
	drained := append([]SwarmSteeringNote(nil), a.steering...)
	a.steering = nil
	a.steeringMu.Unlock()
	return drained
}

// AgentRunner executes and persists case-scoped goal-driven ReAct agent sessions
// in <capDir>/ai-agent/<safeCaseID>.json with atomic 0600 file writes.
type AgentRunner struct {
	store      *ConfigStore
	usage      *UsageStore
	skillStore *SkillStore
	client     *Client
	agentDir   string

	// Optional overrides for deterministic unit tests (0 = production defaults).
	retryBaseDelay          time.Duration
	retryMaxDelay           time.Duration
	compactionCharThreshold int
	compactionKeepRecent    int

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
	normalizeDetachedAgentStatus(sess)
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
		normalizeDetachedAgentStatus(sess)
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

// CancelAllAgents cancels all currently active agent runs and synchronously
// flushes a clean resumable "paused" checkpoint for each active session to
// disk before returning so abrupt app shutdown (Cmd+Q / window close) never
// loses in-progress steps, token totals, WorkingMemory, or queued steering notes.
func (r *AgentRunner) CancelAllAgents() {
	if r == nil {
		return
	}

	type activeEntry struct {
		caseID string
		run    *activeAgentRun
		cancel context.CancelFunc
	}
	type flushedPayload struct {
		path string
		snap *AgentSession
	}

	// Lock order strictly matches persistSession: fileMu -> mu (-> steeringMu).
	r.fileMu.Lock()
	r.mu.Lock()
	entries := make([]activeEntry, 0, len(r.active))
	for caseID, run := range r.active {
		if run == nil {
			continue
		}
		entries = append(entries, activeEntry{
			caseID: caseID,
			run:    run,
			cancel: run.cancel,
		})
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	flushes := make([]flushedPayload, 0, len(entries))
	for _, item := range entries {
		run := item.run
		if run == nil || run.discard || run.session == nil {
			continue
		}
		persistPath := run.path
		if persistPath == "" {
			if resolved, err := r.sessionFilePath(item.caseID); err == nil {
				persistPath = resolved
			}
		}
		if persistPath == "" {
			continue
		}
		snap := run.session.Clone()
		mergeUnrecordedSteeringNotes(snap, run.peekSteering())
		snap.UpdatedAt = now
		if snap.CreatedAt == "" {
			snap.CreatedAt = now
		}
		normalizeDetachedAgentStatus(snap)
		run.checkpointFlushed = true
		flushes = append(flushes, flushedPayload{path: persistPath, snap: snap})
	}
	r.mu.Unlock()

	for _, f := range flushes {
		dir := filepath.Dir(f.path)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			continue
		}
		_ = os.Chmod(dir, 0o700)
		data, err := json.MarshalIndent(f.snap, "", "  ")
		if err != nil {
			continue
		}
		data = append(data, '\n')
		_ = writeFileAtomicPrivate(f.path, data)
	}
	r.fileMu.Unlock()

	for _, item := range entries {
		if item.cancel != nil {
			item.cancel()
		}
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

// SteerAgent injects a live operator guidance message into an active single-agent
// run (delivered on the very next LLM turn) or appends it to a persisted paused/idle
// session so it is consumed automatically on the next resume.
func (r *AgentRunner) SteerAgent(caseID, message string) bool {
	if r == nil {
		return false
	}
	cleanID := strings.TrimSpace(caseID)
	cleanMsg := strings.TrimSpace(message)
	if cleanID == "" || cleanMsg == "" {
		return false
	}
	path, err := r.sessionFilePath(cleanID)
	if err != nil {
		return false
	}

	note := SwarmSteeringNote{
		ID:        generateHarnessID("steer"),
		Message:   cleanMsg,
		Round:     1,
		Applied:   false,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	}

	r.mu.Lock()
	if run, ok := r.active[cleanID]; ok && run != nil && !run.discard {
		run.enqueueSteering(note)
		var stepIdx int
		var snap *AgentSession
		if run.session != nil {
			cp := run.session.Clone()
			cp.SteeringHistory = append(cp.SteeringHistory, note)
			run.session = cp
			stepIdx = len(cp.Steps)
			snap = cp.Clone()
		}
		emitFn := run.emit
		r.mu.Unlock()

		noteCopy := note
		emitAgentEvent(emitFn, AgentEvent{
			CaseID:    cleanID,
			Phase:     AgentEventSteeringInjected,
			StepIndex: stepIdx,
			Message:   "Live steering injected.",
			Steering:  &noteCopy,
			Session:   snap,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
		return true
	}
	r.mu.Unlock()

	r.fileMu.Lock()
	defer r.fileMu.Unlock()

	sess, exists, loadErr := readAgentSessionFile(path)
	if loadErr != nil || !exists || sess == nil {
		return false
	}
	sess.SteeringHistory = append(sess.SteeringHistory, note)
	sess.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if sess.CreatedAt == "" {
		sess.CreatedAt = sess.UpdatedAt
	}
	if err := os.MkdirAll(r.agentDir, 0o700); err != nil {
		return false
	}
	_ = os.Chmod(r.agentDir, 0o700)
	data, err := json.MarshalIndent(sess, "", "  ")
	if err != nil {
		return false
	}
	data = append(data, '\n')
	if err := writeFileAtomicPrivate(path, data); err != nil {
		return false
	}
	return true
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
	run := &activeAgentRun{cancel: cancel, path: path, emit: emit}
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
			normalizeDetachedAgentStatus(loaded)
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
	run := &activeAgentRun{cancel: cancel, path: path, emit: emit}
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
	loopGuard := NewToolLoopGuard()
	var loopGuardHint string

	keepRecent := r.compactionKeepRecent
	if keepRecent <= 0 {
		keepRecent = DefaultKeepRecentSteps
	}
	charThreshold := r.compactionCharThreshold
	if charThreshold <= 0 {
		charThreshold = DefaultCompactionCharThreshold
	}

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

		// 1. Automatic Rolling Context Compaction so prompt length stays strictly bounded across 500+ steps.
		compactedUpTo := 0
		if session.WorkingMemory != nil {
			compactedUpTo = session.WorkingMemory.CompactedUpToStep
		}
		if NeedsCompaction(session.Steps, compactedUpTo, keepRecent, charThreshold) {
			newMem, _, cPromptTok, cCompTok, didCompact := CompactStepsWithLLM(
				ctx, r.client, profile, session.WorkingMemory, session.Steps, keepRecent, locale, cfg.RedactSecrets,
			)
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
			if didCompact && newMem != nil {
				session.WorkingMemory = newMem
				session.CompactionCount = newMem.CompactionCount
				session.TotalPromptTokens += cPromptTok
				session.TotalCompletionTokens += cCompTok
				if cPromptTok > 0 || cCompTok > 0 {
					r.recordUsage(UsageRecord{
						Kind:             UsageKindAgent,
						ProfileID:        profile.ID,
						Provider:         profile.Provider,
						Model:            profile.Model,
						CaseID:           session.CaseID,
						Scope:            UsageKindAgent,
						Label:            fmt.Sprintf("compaction #%d", session.CompactionCount),
						PromptTokens:     cPromptTok,
						CompletionTokens: cCompTok,
						TotalTokens:      cPromptTok + cCompTok,
						Success:          true,
					})
				}
				_ = r.persistSession(run, path, session)
				emitAgentEvent(emit, AgentEvent{
					CaseID:          session.CaseID,
					Phase:           AgentEventCompacted,
					StepIndex:       len(session.Steps),
					CompactionCount: session.CompactionCount,
					Message:         fmt.Sprintf("Context auto-compacted (#%d, up to step #%d).", session.CompactionCount, newMem.CompactedUpToStep),
					Session:         session.Clone(),
					Timestamp:       time.Now().UTC().Format(time.RFC3339),
				})
			}
		}

		// 2. Drain live mid-flight steering notes + any unapplied persisted steering notes.
		steeringMessages := consumeAgentSteeringNotes(session, run.drainSteering())
		if len(steeringMessages) > 0 {
			_ = r.persistSession(run, path, session)
		}

		stepIdx := len(session.Steps) + 1
		stepStart := time.Now()
		currentHint := loopGuardHint
		loopGuardHint = ""
		userPrompt := buildAgentUserPrompt(
			session, followUp, followUpStartIdx, iter+1, stepBudget, cfg.RedactSecrets,
			steeringMessages, currentHint,
		)

		emitAgentEvent(emit, AgentEvent{
			CaseID:    session.CaseID,
			Phase:     AgentEventThinking,
			StepIndex: stepIdx,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})

		retryPolicy := RetryPolicy{
			MaxRetries:    4,
			BaseDelay:     r.retryBaseDelay,
			MaxDelay:      r.retryMaxDelay,
			MinTimeoutSec: DefaultResilientAgentTimeoutSec,
			OnRetry: func(attempt int, statusCode int, reason string, wait time.Duration) {
				session.RetryCount++
				r.mu.Lock()
				if run != nil && !run.discard && run.session != nil {
					cp := run.session.Clone()
					cp.RetryCount = session.RetryCount
					run.session = cp
				}
				r.mu.Unlock()
				retryMsg := fmt.Sprintf("Transient provider retry #%d", attempt)
				if statusCode > 0 {
					retryMsg = fmt.Sprintf("Transient provider retry #%d (HTTP %d, backoff %s): %s", attempt, statusCode, wait.Round(time.Millisecond), reason)
				} else if reason != "" {
					retryMsg = fmt.Sprintf("Transient provider retry #%d (backoff %s): %s", attempt, wait.Round(time.Millisecond), reason)
				}
				emitAgentEvent(emit, AgentEvent{
					CaseID:    session.CaseID,
					Phase:     AgentEventRetrying,
					StepIndex: stepIdx,
					Attempt:   attempt,
					Message:   retryMsg,
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				})
			},
		}

		llmStart := time.Now()
		comp, err := r.client.CompleteResilient(ctx, profile, systemPrompt, userPrompt, retryPolicy)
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

		// 3. Strict JSON parsing with up to 2 Self-Healing Repair Turns on malformed/truncated output.
		totalPromptTok := comp.PromptTokens
		totalCompTok := comp.CompletionTokens
		combinedRawThinking := comp.Thinking
		lastRawContent := comp.Content
		decision, parsedOK := parseAgentDecisionStrict(lastRawContent)
		if !parsedOK && (len(tools) > 0 || looksLikeMalformedJSON(lastRawContent)) {
			for repairTurn := 1; repairTurn <= maxAgentJSONRepairTurns; repairTurn++ {
				if ctx.Err() != nil {
					break
				}
				repairPrompt := userPrompt + "\n\n" + BuildJSONRepairPrompt(lastRawContent, locale)
				repairStart := time.Now()
				repairComp, repairErr := r.client.CompleteResilient(ctx, profile, systemPrompt, repairPrompt, retryPolicy)
				llmLatencyMs += time.Since(repairStart).Milliseconds()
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
				if repairErr != nil {
					break
				}
				totalPromptTok += repairComp.PromptTokens
				totalCompTok += repairComp.CompletionTokens
				if repairComp.Thinking != "" {
					combinedRawThinking = combineThinking(combinedRawThinking, repairComp.Thinking)
				}
				lastRawContent = repairComp.Content
				if d, ok := parseAgentDecisionStrict(lastRawContent); ok {
					decision = d
					parsedOK = true
					break
				}
			}
		}
		if !parsedOK {
			decision = parseAgentDecision(lastRawContent)
		}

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
			PromptTokens:     totalPromptTok,
			CompletionTokens: totalCompTok,
			LatencyMs:        llmLatencyMs,
			Success:          true,
		})
		combinedThinking := combineThinking(combinedRawThinking, decision.Thought)
		if combinedThinking != "" {
			combinedThinking = RedactLiteralSecrets(combinedThinking, profileSecrets...)
		}

		step := AgentStep{
			Index:            stepIdx,
			Timestamp:        time.Now().UTC().Format(time.RFC3339),
			Status:           "thinking",
			Thinking:         combinedThinking,
			Plan:             RedactLiteralSecrets(strings.TrimSpace(decision.Plan), profileSecrets...),
			PromptTokens:     totalPromptTok,
			CompletionTokens: totalCompTok,
		}
		session.TotalPromptTokens += totalPromptTok
		session.TotalCompletionTokens += totalCompTok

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
				summary = strings.TrimSpace(lastRawContent)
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
				if stuck, hint := loopGuard.Record(step.Tool, step.ToolArgs, true, step.Error); stuck {
					loopGuardHint = hint
				}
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
			if stuck, hint := loopGuard.Record(step.Tool, step.ToolArgs, step.Status == "error", step.Error); stuck {
				loopGuardHint = hint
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

func mergeUnrecordedSteeringNotes(session *AgentSession, pending []SwarmSteeringNote) {
	if session == nil || len(pending) == 0 {
		return
	}
	seenIDs := make(map[string]struct{}, len(session.SteeringHistory))
	for _, n := range session.SteeringHistory {
		if n.ID != "" {
			seenIDs[n.ID] = struct{}{}
		}
	}
	for _, note := range pending {
		if note.ID != "" {
			if _, exists := seenIDs[note.ID]; exists {
				continue
			}
			seenIDs[note.ID] = struct{}{}
		}
		note.Applied = false
		session.SteeringHistory = append(session.SteeringHistory, note)
	}
}

func consumeAgentSteeringNotes(session *AgentSession, drained []SwarmSteeringNote) []string {
	if session == nil {
		return nil
	}
	mergeUnrecordedSteeringNotes(session, drained)
	var messages []string
	for i := range session.SteeringHistory {
		if !session.SteeringHistory[i].Applied && strings.TrimSpace(session.SteeringHistory[i].Message) != "" {
			session.SteeringHistory[i].Applied = true
			messages = append(messages, strings.TrimSpace(session.SteeringHistory[i].Message))
		}
	}
	return messages
}

func looksLikeMalformedJSON(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return true
	}
	low := strings.ToLower(trimmed)
	return strings.ContainsAny(trimmed, "{}") ||
		strings.Contains(trimmed, "```") ||
		strings.Contains(low, "<think")
}

type agentDecision struct {
	Thought string         `json:"thought"`
	Plan    string         `json:"plan"`
	Action  string         `json:"action"`
	Tool    string         `json:"tool"`
	Args    map[string]any `json:"args"`
	Summary string         `json:"summary"`
}

func parseAgentDecisionFromJSON(cand string) (agentDecision, bool) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal([]byte(cand), &probe); err != nil || len(probe) == 0 {
		return agentDecision{}, false
	}
	recognized := false
	for _, k := range []string{"action", "tool", "thought", "plan", "summary"} {
		if _, ok := probe[k]; ok {
			recognized = true
			break
		}
	}
	if !recognized {
		return agentDecision{}, false
	}
	var d agentDecision
	if err := json.Unmarshal([]byte(cand), &d); err != nil {
		return agentDecision{}, false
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
	return d, true
}

func parseAgentDecisionStrict(raw string) (agentDecision, bool) {
	cand, ok := ExtractStrictJSONObject(raw)
	if !ok {
		return agentDecision{}, false
	}
	return parseAgentDecisionFromJSON(cand)
}

func parseAgentDecision(raw string) agentDecision {
	cleaned := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if cleaned == "" {
		return agentDecision{Action: "finish", Summary: ""}
	}
	if d, ok := parseAgentDecisionStrict(cleaned); ok {
		return d
	}

	candidates := collectJSONCandidates(cleaned)
	for _, cand := range candidates {
		if d, ok := parseAgentDecisionFromJSON(cand); ok {
			return d
		}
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
	steeringMessages []string,
	loopGuardHint string,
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

	compactedUpTo := 0
	if session.WorkingMemory != nil {
		compactedUpTo = session.WorkingMemory.CompactedUpToStep
		if wmText := session.WorkingMemory.FormatForPrompt(maxAgentWorkingMemoryPromptBytes); wmText != "" {
			b.WriteByte('\n')
			b.WriteString(clean(wmText))
			b.WriteByte('\n')
		}
	}

	visibleSteps, startOffset := uncompactedStepsWithOffset(session.Steps, compactedUpTo)
	followUpRendered := false
	if len(visibleSteps) > 0 {
		if compactedUpTo > 0 {
			fmt.Fprintf(&b, "\nRecent Steps (after compacted step #%d):\n", compactedUpTo)
		} else {
			b.WriteString("\nPrevious Steps:\n")
		}
		for i, st := range visibleSteps {
			absIdx := startOffset + i
			if followUp != "" && absIdx == followUpStartIdx {
				fmt.Fprintf(&b, "\n--- Follow-up Instruction ---\n%s\n---\n", clean(followUp))
				followUpRendered = true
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

	if followUp != "" && !followUpRendered {
		fmt.Fprintf(&b, "\nFollow-up Instruction:\n%s\n", clean(followUp))
	}

	if len(steeringMessages) > 0 {
		b.WriteString("\n## Live Operator Steering (PRIORITY — incorporate immediately):\n")
		for _, msg := range steeringMessages {
			fmt.Fprintf(&b, "- %s\n", clean(msg))
		}
	}

	if hint := strings.TrimSpace(loopGuardHint); hint != "" {
		fmt.Fprintf(&b, "\n## Loop Guard Warning (MANDATORY PIVOT):\n%s\n", clean(hint))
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
	if run != nil && (run.discard || run.checkpointFlushed) {
		r.mu.Unlock()
		return nil
	}
	if run != nil {
		// Preserve any live mid-flight steering notes queued while this step was
		// running so they are never lost on cancel/pause/approval/error/finish.
		mergeUnrecordedSteeringNotes(session, run.peekSteering())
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

func normalizeDetachedAgentStatus(sess *AgentSession) {
	if sess == nil {
		return
	}
	if sess.Status == AgentStatusRunning {
		sess.Status = AgentStatusPaused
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
