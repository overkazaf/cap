package ai

import (
	"context"
	"crypto/rand"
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
	"unicode"
)

const (
	// ScopeCopilot and UsageKindCopilot tag Copilot LLM telemetry in UsageStore.
	ScopeCopilot     = "copilot"
	UsageKindCopilot = "copilot"

	// Supported CopilotUIAction kinds shared between backend and frontend.
	CopilotActionFilterFlows      = "filter_flows"
	CopilotActionSelectFlow       = "select_flow"
	CopilotActionNavigateModule   = "navigate_module"
	CopilotActionRunCaptureDoctor = "run_capture_doctor"
	CopilotActionCheckFrida       = "check_frida"
	CopilotActionSteerSwarm       = "steer_swarm"
	CopilotActionResumeSwarm      = "resume_swarm"
	CopilotActionOpenSwarmPane    = "open_swarm_pane"
	CopilotActionRunArchive4D     = "run_archive_4d"

	// CopilotEvent phases.
	CopilotPhaseThinking      = "thinking"
	CopilotPhaseThinkingDelta = "thinking_delta"
	CopilotPhaseThought       = "thought"
	CopilotPhaseNudge         = "nudge"
	CopilotPhaseToolCall      = "tool_call"
	CopilotPhaseToolDone      = "tool_done"
	CopilotPhaseDone          = "done"
	CopilotPhaseError         = "error"
	CopilotPhaseCancelled     = "cancelled"

	copilotMaxPersistedMessages    = 40
	copilotMaxPromptMessages       = 12
	copilotFallbackMaxToolSteps    = 4
	copilotMaxJSONRepairTurns      = 1
	copilotMaxToolOutputBytes      = 24 * 1024
	copilotMaxLiveContextBytes     = 24 * 1024
	copilotMaxPromptToolBytes      = 6 * 1024
	copilotRecentFullToolSteps     = 6
	copilotCompactToolSummaryBytes = 320
	copilotLoopGuardRepeatLimit    = 2
	copilotLoopGuardMaxConsecutive = 3
	copilotThinkingFlushInterval   = 120 * time.Millisecond
	copilotThinkingFlushMinBytes   = 80
	copilotMinTimeoutSec           = 90
	copilotMaxRetries              = 2
)

var allowedCopilotActionKinds = map[string]bool{
	CopilotActionFilterFlows:      true,
	CopilotActionSelectFlow:       true,
	CopilotActionNavigateModule:   true,
	CopilotActionRunCaptureDoctor: true,
	CopilotActionCheckFrida:       true,
	CopilotActionSteerSwarm:       true,
	CopilotActionResumeSwarm:      true,
	CopilotActionOpenSwarmPane:    true,
	CopilotActionRunArchive4D:     true,
}

var safeAutoApplyCopilotActionKinds = map[string]bool{
	CopilotActionFilterFlows: true,
	CopilotActionSelectFlow:  true,
}

// CopilotToolStep records one fast read-only inspection tool invocation during a Copilot turn.
type CopilotToolStep struct {
	Tool       string         `json:"tool"`
	Args       map[string]any `json:"args,omitempty"`
	Status     string         `json:"status"` // "running" | "done" | "error"
	Summary    string         `json:"summary,omitempty"`
	Output     string         `json:"output,omitempty"`
	DurationMs int64          `json:"duration_ms,omitempty"`
}

// Clone returns a deep copy of CopilotToolStep.
func (s CopilotToolStep) Clone() CopilotToolStep {
	cp := s
	cp.Args = cloneAnyMap(s.Args)
	return cp
}

// CopilotUIAction describes a structured UI action suggested (or safely auto-applied)
// by Copilot so the operator can continue directly in the relevant module.
type CopilotUIAction struct {
	ID          string         `json:"id"`
	Kind        string         `json:"kind"`
	Label       string         `json:"label"`
	Description string         `json:"description,omitempty"`
	AutoApply   bool           `json:"auto_apply,omitempty"` // true ONLY for safe non-destructive view actions like filter_flows!
	Params      map[string]any `json:"params,omitempty"`
}

// Clone returns a deep copy of CopilotUIAction.
func (a CopilotUIAction) Clone() CopilotUIAction {
	cp := a
	cp.Params = cloneAnyMap(a.Params)
	return cp
}

// CopilotReasoningStep records one round's thought/reasoning and optional tool execution trace.
type CopilotReasoningStep struct {
	Round         int    `json:"round"`
	Thought       string `json:"thought,omitempty"`
	Thinking      string `json:"thinking,omitempty"`
	Tool          string `json:"tool,omitempty"`
	ArgsSummary   string `json:"args_summary,omitempty"`
	ResultSummary string `json:"result_summary,omitempty"`
	Status        string `json:"status,omitempty"`
	DurationMs    int64  `json:"duration_ms,omitempty"`
}

// CopilotMessage represents one user or assistant message in a case-scoped Copilot session.
type CopilotMessage struct {
	ID               string                 `json:"id"`
	Role             string                 `json:"role"` // "user" | "assistant"
	Module           string                 `json:"module,omitempty"`
	Content          string                 `json:"content"`
	Thinking         string                 `json:"thinking,omitempty"`
	ReasoningSteps   []CopilotReasoningStep `json:"reasoning_steps,omitempty"`
	ToolSteps        []CopilotToolStep      `json:"tool_steps,omitempty"`
	Actions          []CopilotUIAction      `json:"actions,omitempty"`
	NextSuggestions  []string               `json:"next_suggestions,omitempty"`
	Model            string                 `json:"model,omitempty"`
	Fallback         bool                   `json:"fallback,omitempty"`
	PromptTokens     int                    `json:"prompt_tokens,omitempty"`
	CompletionTokens int                    `json:"completion_tokens,omitempty"`
	LatencyMs        int64                  `json:"latency_ms,omitempty"`
	Timestamp        string                 `json:"timestamp"`
}

// Clone returns a deep copy of CopilotMessage.
func (m CopilotMessage) Clone() CopilotMessage {
	cp := m
	if m.ReasoningSteps != nil {
		cp.ReasoningSteps = append([]CopilotReasoningStep(nil), m.ReasoningSteps...)
	}
	if m.ToolSteps != nil {
		cp.ToolSteps = make([]CopilotToolStep, len(m.ToolSteps))
		for i, st := range m.ToolSteps {
			cp.ToolSteps[i] = st.Clone()
		}
	}
	if m.Actions != nil {
		cp.Actions = make([]CopilotUIAction, len(m.Actions))
		for i, act := range m.Actions {
			cp.Actions[i] = act.Clone()
		}
	}
	if m.NextSuggestions != nil {
		cp.NextSuggestions = append([]string(nil), m.NextSuggestions...)
	}
	return cp
}

// CopilotSession persists the conversation history and token totals for one case.
type CopilotSession struct {
	CaseID                string           `json:"case_id"`
	UpdatedAt             string           `json:"updated_at"`
	Messages              []CopilotMessage `json:"messages"`
	TotalPromptTokens     int              `json:"total_prompt_tokens"`
	TotalCompletionTokens int              `json:"total_completion_tokens"`
}

// Clone returns a deep copy of CopilotSession.
func (s *CopilotSession) Clone() *CopilotSession {
	if s == nil {
		return nil
	}
	cp := *s
	cp.Messages = make([]CopilotMessage, len(s.Messages))
	for i, msg := range s.Messages {
		cp.Messages[i] = msg.Clone()
	}
	return &cp
}

// CopilotChatRequest specifies one conversational Copilot request from any CAP module.
type CopilotChatRequest struct {
	CaseID         string `json:"case_id"`
	Module         string `json:"module"` // active module: flows | capture | re-static | frida | trace | re-emulate | re-crypto | re-defense | gateway | terminal | pipeline
	Message        string `json:"message"`
	TargetPlatform string `json:"target_platform,omitempty"` // optional active target platform: android | web | ios | miniapp | desktop
	SelectedFlowID string `json:"selected_flow_id,omitempty"`
	DeviceSerial   string `json:"device_serial,omitempty"`
	ProfileID      string `json:"profile_id,omitempty"`
	Locale         string `json:"locale,omitempty"`
	MaxSteps       int    `json:"max_steps,omitempty"` // -1 = unlimited, 1..200 = finite cap, 0 = persisted store default
}

// FormatCopilotTargetPlatform formats a normalized target platform identifier
// into a concise human-readable label for Copilot prompt context.
func FormatCopilotTargetPlatform(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return ""
	case "android", "apk", "mobile_android":
		return "android (Android APK / Native)"
	case "web", "h5", "web/h5", "browser", "js":
		return "web (Web/H5)"
	case "ios", "ipa", "iphone", "ipad", "apple":
		return "ios (iOS/IPA)"
	case "miniapp", "miniprogram", "mini-app", "mini-program", "wxapkg", "wechat":
		return "miniapp (Mini Program / wxapkg)"
	case "desktop", "protocol", "desktop/protocol", "electron", "pc", "api":
		return "desktop (Desktop/Protocol)"
	default:
		return strings.TrimSpace(raw)
	}
}

// CopilotEvent streams live progress updates during a Copilot turn.
type CopilotEvent struct {
	CaseID        string           `json:"case_id"`
	Phase         string           `json:"phase"` // "thinking" | "thinking_delta" | "thought" | "tool_call" | "tool_done" | "done" | "error" | "cancelled"
	Round         int              `json:"round,omitempty"`
	MaxSteps      int              `json:"max_steps,omitempty"` // -1 = unlimited
	Message       string           `json:"message,omitempty"`
	Thought       string           `json:"thought,omitempty"`
	ThinkingDelta string           `json:"thinking_delta,omitempty"`
	ToolStep      *CopilotToolStep `json:"tool_step,omitempty"`
	Reply         *CopilotMessage  `json:"reply,omitempty"`
	Session       *CopilotSession  `json:"session,omitempty"`
	Timestamp     string           `json:"timestamp"`
}

type activeCopilotRun struct {
	cancel  context.CancelFunc
	discard bool
	nudges  []string
}

// CopilotRunner executes bounded multi-turn tool-using Copilot chats and persists
// per-case history atomically (0600) under <capDir>/ai-copilot/<safeCaseID>.json.
type CopilotRunner struct {
	store      *ConfigStore
	usage      *UsageStore
	client     *Client
	copilotDir string

	// Optional overrides for deterministic unit tests (0 = production defaults).
	retryBaseDelay time.Duration
	retryMaxDelay  time.Duration

	fileMu sync.Mutex // strict lock order: always acquire fileMu before mu; never hold during LLM/tool I/O
	mu     sync.Mutex
	active map[string]*activeCopilotRun
}

// NewCopilotRunner constructs a CopilotRunner persisting sessions under <capDir>/ai-copilot/.
func NewCopilotRunner(capDir string, store *ConfigStore, client *Client) *CopilotRunner {
	baseDir := strings.TrimSpace(capDir)
	if baseDir == "" && store != nil && strings.TrimSpace(store.Path()) != "" {
		baseDir = filepath.Dir(store.Path())
	}
	if baseDir == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			baseDir = filepath.Join(home, ".cap")
		} else {
			baseDir = filepath.Join(os.TempDir(), "cap")
		}
	}
	if client == nil {
		client = NewClient()
	}
	return &CopilotRunner{
		store:      store,
		client:     client,
		copilotDir: filepath.Join(baseDir, "ai-copilot"),
		active:     make(map[string]*activeCopilotRun),
	}
}

// SetUsageStore attaches an optional persistent UsageStore for Copilot token tracking.
func (r *CopilotRunner) SetUsageStore(u *UsageStore) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.usage = u
	r.mu.Unlock()
}

// CopilotDir returns the directory where per-case Copilot JSON files are stored.
func (r *CopilotRunner) CopilotDir() string {
	if r == nil {
		return ""
	}
	return r.copilotDir
}

// GetSession loads the persisted CopilotSession for caseID (or an empty initialized
// session if none exists yet). Rejects invalid/path-traversal caseIDs.
func (r *CopilotRunner) GetSession(caseID string) (*CopilotSession, error) {
	if r == nil {
		return nil, errors.New("copilot runner is not initialized")
	}
	cleanID := strings.TrimSpace(caseID)
	path, err := r.sessionFilePath(cleanID)
	if err != nil {
		return nil, err
	}

	r.fileMu.Lock()
	sess, exists, readErr := readCopilotSessionFile(path)
	r.fileMu.Unlock()
	if readErr != nil {
		return nil, readErr
	}
	if !exists || sess == nil {
		return newEmptyCopilotSession(cleanID), nil
	}
	if strings.TrimSpace(sess.CaseID) == "" {
		sess.CaseID = cleanID
	}
	return sess.Clone(), nil
}

// Cancel cancels an in-flight Copilot turn for caseID, reporting whether one was active.
func (r *CopilotRunner) Cancel(caseID string) bool {
	if r == nil {
		return false
	}
	cleanID := strings.TrimSpace(caseID)
	if cleanID == "" {
		return false
	}
	r.mu.Lock()
	run := r.active[cleanID]
	var cancel context.CancelFunc
	if run != nil {
		cancel = run.cancel
	}
	r.mu.Unlock()

	if cancel != nil {
		cancel()
		return true
	}
	return false
}

// Nudge appends a live mid-run steering note to an active Copilot turn for
// caseID, reporting whether an active run accepted the note.
func (r *CopilotRunner) Nudge(caseID, note string) bool {
	if r == nil {
		return false
	}
	cleanID := strings.TrimSpace(caseID)
	cleanNote := strings.TrimSpace(note)
	if cleanID == "" || cleanNote == "" {
		return false
	}
	r.mu.Lock()
	run := r.active[cleanID]
	if run == nil {
		r.mu.Unlock()
		return false
	}
	run.nudges = append(run.nudges, cleanNote)
	r.mu.Unlock()
	return true
}

func (r *CopilotRunner) drainRunNudges(run *activeCopilotRun) []string {
	if r == nil || run == nil {
		return nil
	}
	r.mu.Lock()
	if len(run.nudges) == 0 {
		r.mu.Unlock()
		return nil
	}
	out := append([]string(nil), run.nudges...)
	run.nudges = nil
	r.mu.Unlock()
	return out
}

// CancelAll cancels all in-flight Copilot turns across all cases.
func (r *CopilotRunner) CancelAll() {
	if r == nil {
		return
	}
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

// ClearSession cancels any active Copilot turn for caseID and deletes its persisted JSON file.
func (r *CopilotRunner) ClearSession(caseID string) error {
	if r == nil {
		return errors.New("copilot runner is not initialized")
	}
	cleanID := strings.TrimSpace(caseID)
	path, err := r.sessionFilePath(cleanID)
	if err != nil {
		return err
	}

	// Strict lock order: fileMu -> mu.
	r.fileMu.Lock()
	var cancel context.CancelFunc
	r.mu.Lock()
	if run, ok := r.active[cleanID]; ok {
		if run != nil {
			run.discard = true
			cancel = run.cancel
		}
		delete(r.active, cleanID)
	}
	r.mu.Unlock()

	rmErr := os.Remove(path)
	r.fileMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		return fmt.Errorf("remove copilot session %q: %w", cleanID, rmErr)
	}
	return nil
}

// Chat executes one bounded multi-turn tool-using Copilot conversation turn for
// req, streaming live CopilotEvent updates and persisting the updated session.
func (r *CopilotRunner) Chat(
	ctx context.Context,
	req CopilotChatRequest,
	tools []AgentToolSpec,
	execTool AgentToolHandler,
	liveContext string,
	emit func(CopilotEvent),
) (*CopilotMessage, *CopilotSession, error) {
	if r == nil {
		return nil, nil, errors.New("copilot runner is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	caseID := strings.TrimSpace(req.CaseID)
	path, err := r.sessionFilePath(caseID)
	if err != nil {
		return nil, nil, err
	}
	rawMessage := strings.TrimSpace(req.Message)
	if rawMessage == "" {
		return nil, nil, errors.New("message is required")
	}

	module := strings.TrimSpace(req.Module)
	if module == "" {
		module = "general"
	}
	locale := resolveCopilotLocale(req.Locale, rawMessage)

	runCtx, cancel := context.WithCancel(ctx)
	run := &activeCopilotRun{cancel: cancel}
	if err := r.registerActiveRun(caseID, run); err != nil {
		cancel()
		return nil, nil, err
	}
	defer r.unregisterActiveRun(caseID, run, cancel)

	// Load existing session safely under fileMu.
	r.fileMu.Lock()
	existing, exists, readErr := readCopilotSessionFile(path)
	r.fileMu.Unlock()
	if readErr != nil {
		return nil, nil, readErr
	}
	var sess *CopilotSession
	if exists && existing != nil {
		sess = existing.Clone()
		if strings.TrimSpace(sess.CaseID) == "" {
			sess.CaseID = caseID
		}
	} else {
		sess = newEmptyCopilotSession(caseID)
	}

	// Collect secrets from all configured AI profiles to prevent leaks anywhere.
	redactEnabled, profileSecrets := r.collectStoreRedactionPolicy()

	safeUserMessage := sanitizeCopilotText(rawMessage, redactEnabled, profileSecrets)
	safeLiveContext := sanitizeCopilotText(liveContext, redactEnabled, profileSecrets)
	if len(safeLiveContext) > copilotMaxLiveContextBytes {
		safeLiveContext = truncatePrefixUTF8(safeLiveContext, copilotMaxLiveContextBytes) + "\n... [context truncated]"
	}

	userMsg := CopilotMessage{
		ID:        generateCopilotID("msg"),
		Role:      "user",
		Module:    module,
		Content:   safeUserMessage,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}

	startedAt := time.Now()
	maxSteps := r.resolveMaxSteps(req.MaxSteps)
	emitCopilotEvent(emit, CopilotEvent{
		CaseID:    caseID,
		Phase:     CopilotPhaseThinking,
		Round:     1,
		MaxSteps:  maxSteps,
		Message:   copilotLocalizedText(locale, "正在分析当前模块上下文…", "Analyzing current module context..."),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})

	profile, profErr := r.resolveProfile(req.ProfileID)
	if profErr == nil {
		profileSecrets = mergeUniqueSecrets(profileSecrets, collectProfileSecrets(profile))
	}

	var assistantMsg CopilotMessage
	if profErr != nil {
		// No active/enabled AI profile -> smart deterministic offline fallback!
		fbMsg, fbErr := r.runDeterministicFallback(
			runCtx, caseID, module, locale, req, safeUserMessage, safeLiveContext,
			tools, execTool, nil, profErr.Error(), redactEnabled, profileSecrets, emit,
		)
		if fbErr != nil {
			if errors.Is(fbErr, context.Canceled) || runCtx.Err() != nil {
				emitCopilotEvent(emit, CopilotEvent{
					CaseID:    caseID,
					Phase:     CopilotPhaseCancelled,
					Round:     1,
					MaxSteps:  maxSteps,
					Message:   copilotLocalizedText(locale, "已取消助手请求", "Copilot request cancelled"),
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				})
				if errors.Is(runCtx.Err(), context.Canceled) || errors.Is(fbErr, context.Canceled) {
					return nil, nil, context.Canceled
				}
				return nil, nil, runCtx.Err()
			}
			errMsg := sanitizeCopilotText(fbErr.Error(), redactEnabled, profileSecrets)
			emitCopilotEvent(emit, CopilotEvent{
				CaseID:    caseID,
				Phase:     CopilotPhaseError,
				Round:     1,
				MaxSteps:  maxSteps,
				Message:   errMsg,
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			})
			return nil, nil, errors.New(errMsg)
		}
		assistantMsg = fbMsg
	} else {
		msg, lastRound, loopErr := r.runLLMLoop(
			runCtx, run, caseID, module, locale, req, maxSteps, profile, sess.Messages,
			safeUserMessage, safeLiveContext, tools, execTool,
			redactEnabled, profileSecrets, emit,
		)
		if loopErr != nil {
			if errors.Is(loopErr, context.Canceled) || runCtx.Err() != nil {
				cancelMsg := copilotLocalizedText(locale, "已取消助手请求", "Copilot request cancelled")
				if lastRound > 0 {
					cancelMsg = copilotLocalizedText(
						locale,
						fmt.Sprintf("已在第 %d 轮停止", lastRound),
						fmt.Sprintf("Stopped at round %d", lastRound),
					)
				}
				emitCopilotEvent(emit, CopilotEvent{
					CaseID:    caseID,
					Phase:     CopilotPhaseCancelled,
					Round:     lastRound,
					MaxSteps:  maxSteps,
					Message:   cancelMsg,
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				})
				if errors.Is(runCtx.Err(), context.Canceled) || errors.Is(loopErr, context.Canceled) {
					return nil, nil, context.Canceled
				}
				return nil, nil, runCtx.Err()
			}
			errMsg := sanitizeCopilotText(loopErr.Error(), redactEnabled, profileSecrets)
			emitCopilotEvent(emit, CopilotEvent{
				CaseID:    caseID,
				Phase:     CopilotPhaseError,
				Round:     lastRound,
				MaxSteps:  maxSteps,
				Message:   errMsg,
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			})
			return nil, nil, errors.New(errMsg)
		}
		assistantMsg = msg
	}

	assistantMsg.ID = generateCopilotID("msg")
	assistantMsg.Role = "assistant"
	assistantMsg.Module = module
	assistantMsg.LatencyMs = time.Since(startedAt).Milliseconds()
	if assistantMsg.Timestamp == "" {
		assistantMsg.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	assistantMsg.Content = sanitizeCopilotText(assistantMsg.Content, redactEnabled, profileSecrets)
	assistantMsg.Thinking = sanitizeCopilotText(assistantMsg.Thinking, redactEnabled, profileSecrets)
	assistantMsg.ReasoningSteps = sanitizeReasoningSteps(assistantMsg.ReasoningSteps, redactEnabled, profileSecrets)
	assistantMsg.Actions = normalizeCopilotUIActions(assistantMsg.Actions, redactEnabled, profileSecrets)
	assistantMsg.NextSuggestions = sanitizeStringSlice(assistantMsg.NextSuggestions, 4, redactEnabled, profileSecrets)

	// Persist updated session atomically while respecting ClearSession discard flag
	// and maintaining strict fileMu -> mu lock ordering.
	sess.Messages = append(sess.Messages, userMsg, assistantMsg)
	if len(sess.Messages) > copilotMaxPersistedMessages {
		sess.Messages = append([]CopilotMessage(nil), sess.Messages[len(sess.Messages)-copilotMaxPersistedMessages:]...)
	}
	sess.TotalPromptTokens += assistantMsg.PromptTokens
	sess.TotalCompletionTokens += assistantMsg.CompletionTokens
	sess.UpdatedAt = assistantMsg.Timestamp

	var saveErr error
	r.fileMu.Lock()
	r.mu.Lock()
	discarded := run.discard
	r.mu.Unlock()
	if !discarded {
		saveErr = r.saveSessionLocked(path, sess)
	}
	r.fileMu.Unlock()
	if saveErr != nil {
		return nil, nil, saveErr
	}

	replyCopy := assistantMsg.Clone()
	sessCopy := sess.Clone()
	emitCopilotEvent(emit, CopilotEvent{
		CaseID:    caseID,
		Phase:     CopilotPhaseDone,
		Reply:     &replyCopy,
		Session:   sessCopy,
		Timestamp: assistantMsg.Timestamp,
	})
	return &replyCopy, sessCopy, nil
}

type copilotLLMDecision struct {
	Action          string            `json:"action"` // "tool" | "reply"
	Thought         string            `json:"thought,omitempty"`
	Tool            string            `json:"tool,omitempty"`
	Args            map[string]any    `json:"args,omitempty"`
	Reply           string            `json:"reply,omitempty"`
	UIActions       []CopilotUIAction `json:"ui_actions,omitempty"`
	NextSuggestions []string          `json:"next_suggestions,omitempty"`
}

func (r *CopilotRunner) resolveMaxSteps(reqMaxSteps int) int {
	if reqMaxSteps == CopilotMaxStepsUnlimited {
		return CopilotMaxStepsUnlimited
	}
	if reqMaxSteps > 0 {
		return ClampCopilotMaxSteps(reqMaxSteps)
	}
	if r != nil && r.store != nil {
		return ClampCopilotMaxSteps(r.store.GetConfig().CopilotMaxSteps)
	}
	return CopilotDefaultMaxSteps
}

type thinkingDeltaFlusher struct {
	caseID         string
	round          int
	maxSteps       int
	redactEnabled  bool
	profileSecrets []string
	emit           func(CopilotEvent)

	buf        strings.Builder
	lastFlush  time.Time
	emittedAny bool
}

func newThinkingDeltaFlusher(caseID string, round, maxSteps int, redactEnabled bool, secrets []string, emit func(CopilotEvent)) *thinkingDeltaFlusher {
	return &thinkingDeltaFlusher{
		caseID:         caseID,
		round:          round,
		maxSteps:       maxSteps,
		redactEnabled:  redactEnabled,
		profileSecrets: secrets,
		emit:           emit,
		lastFlush:      time.Now(),
	}
}

func (f *thinkingDeltaFlusher) OnDelta(thinkingDelta, _ string) {
	if thinkingDelta == "" {
		return
	}
	f.buf.WriteString(thinkingDelta)
	if f.buf.Len() >= copilotThinkingFlushMinBytes || time.Since(f.lastFlush) >= copilotThinkingFlushInterval {
		f.Flush()
	}
}

func (f *thinkingDeltaFlusher) Flush() {
	if f.buf.Len() == 0 {
		return
	}
	raw := f.buf.String()
	f.buf.Reset()
	clean := sanitizeCopilotText(raw, f.redactEnabled, f.profileSecrets)
	if clean == "" {
		return
	}
	f.emittedAny = true
	f.lastFlush = time.Now()
	emitCopilotEvent(f.emit, CopilotEvent{
		CaseID:        f.caseID,
		Phase:         CopilotPhaseThinkingDelta,
		Round:         f.round,
		MaxSteps:      f.maxSteps,
		ThinkingDelta: clean,
		Timestamp:     time.Now().UTC().Format(time.RFC3339),
	})
}

func (r *CopilotRunner) runLLMLoop(
	ctx context.Context,
	run *activeCopilotRun,
	caseID string,
	module string,
	locale string,
	req CopilotChatRequest,
	maxSteps int,
	profile ProviderConfig,
	history []CopilotMessage,
	userMessage string,
	liveContext string,
	tools []AgentToolSpec,
	execTool AgentToolHandler,
	redactEnabled bool,
	profileSecrets []string,
	emit func(CopilotEvent),
) (CopilotMessage, int, error) {
	toolMap := make(map[string]AgentToolSpec, len(tools))
	for _, sp := range tools {
		name := strings.TrimSpace(sp.Name)
		if name != "" {
			toolMap[name] = sp
		}
	}

	isUnlimited := maxSteps == CopilotMaxStepsUnlimited
	sysPrompt := buildCopilotSystemPrompt(module, locale, tools, maxSteps)
	policy := RetryPolicy{
		MaxRetries:    copilotMaxRetries,
		MinTimeoutSec: copilotMinTimeoutSec,
		BaseDelay:     r.retryBaseDelay,
		MaxDelay:      r.retryMaxDelay,
	}

	var toolSteps []CopilotToolStep
	var reasoningSteps []CopilotReasoningStep
	var thinkingParts []string
	var activeNudges []string
	callCounts := make(map[string]int)
	consecutiveLoopGuardHits := 0
	forceReplyNext := false
	totalPromptTokens := 0
	totalCompletionTokens := 0
	lastRound := 0

	drainAndApplyNudges := func(round int) {
		pending := r.drainRunNudges(run)
		if len(pending) == 0 {
			return
		}
		for _, rawNote := range pending {
			cleanNote := strings.TrimSpace(sanitizeCopilotText(rawNote, redactEnabled, profileSecrets))
			if cleanNote == "" {
				continue
			}
			activeNudges = append(activeNudges, cleanNote)
			wrapUp := isWrapUpNudge(cleanNote)
			if wrapUp {
				forceReplyNext = true
			}
			ackMsg := copilotLocalizedText(
				locale,
				"收到你的补充，Cipher 正在按新方向调整…",
				"Got your note — Cipher is adjusting focus...",
			)
			if wrapUp {
				ackMsg = copilotLocalizedText(
					locale,
					"收到，Cipher 马上基于现有线索整理结论…",
					"Got it — Cipher is wrapping up with current findings...",
				)
			}
			emitCopilotEvent(emit, CopilotEvent{
				CaseID:    caseID,
				Phase:     CopilotPhaseNudge,
				Round:     round,
				MaxSteps:  maxSteps,
				Message:   ackMsg,
				Thought:   cleanNote,
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			})
		}
	}

	for turn := 0; ; turn++ {
		if ctx.Err() != nil {
			return CopilotMessage{}, lastRound, ctx.Err()
		}
		round := turn + 1
		lastRound = round

		// Drain any live user nudges queued before this turn starts.
		drainAndApplyNudges(round)
		forceReply := forceReplyNext || (!isUnlimited && len(toolSteps) >= maxSteps)

		emitCopilotEvent(emit, CopilotEvent{
			CaseID:    caseID,
			Phase:     CopilotPhaseThinking,
			Round:     round,
			MaxSteps:  maxSteps,
			Message:   formatCopilotRoundThinkingMsg(locale, round, maxSteps),
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})

		userPrompt := buildCopilotUserPrompt(module, req, history, userMessage, liveContext, toolSteps, activeNudges, forceReply)

		flusher := newThinkingDeltaFlusher(caseID, round, maxSteps, redactEnabled, profileSecrets, emit)
		callStart := time.Now()
		resp, err := r.client.CompleteResilientStream(ctx, profile, sysPrompt, userPrompt, policy, flusher.OnDelta)
		flusher.Flush()
		callLatency := time.Since(callStart).Milliseconds()
		if err != nil {
			r.recordUsage(UsageRecord{
				Kind:      UsageKindCopilot,
				ProfileID: profile.ID,
				Provider:  profile.Provider,
				Model:     profile.Model,
				CaseID:    caseID,
				Scope:     ScopeCopilot,
				Label:     "copilot:" + module,
				LatencyMs: callLatency,
				Success:   false,
			})
			if ctx.Err() != nil {
				return CopilotMessage{}, lastRound, ctx.Err()
			}
			// Graceful fallback to smart deterministic analysis if LLM provider fails.
			fb, fbErr := r.runDeterministicFallback(
				ctx, caseID, module, locale, req, userMessage, liveContext,
				tools, execTool, toolSteps, err.Error(), redactEnabled, profileSecrets, emit,
			)
			if fbErr != nil {
				return CopilotMessage{}, lastRound, fbErr
			}
			fb.ReasoningSteps = append(reasoningSteps, fb.ReasoningSteps...)
			fb.PromptTokens += totalPromptTokens
			fb.CompletionTokens += totalCompletionTokens
			return fb, lastRound, nil
		}

		totalPromptTokens += resp.PromptTokens
		totalCompletionTokens += resp.CompletionTokens
		r.recordUsage(UsageRecord{
			Kind:             UsageKindCopilot,
			ProfileID:        profile.ID,
			Provider:         profile.Provider,
			Model:            profile.Model,
			CaseID:           caseID,
			Scope:            ScopeCopilot,
			Label:            "copilot:" + module,
			PromptTokens:     resp.PromptTokens,
			CompletionTokens: resp.CompletionTokens,
			LatencyMs:        callLatency,
			Success:          true,
		})
		roundRespThinking := strings.TrimSpace(resp.Thinking)
		if roundRespThinking != "" {
			thinkingParts = append(thinkingParts, roundRespThinking)
		}

		dec, parsed := parseCopilotDecision(resp.Content)
		if !parsed {
			// Strict 1-shot JSON repair retry before falling back.
			for repair := 0; repair < copilotMaxJSONRepairTurns && !parsed; repair++ {
				if ctx.Err() != nil {
					return CopilotMessage{}, lastRound, ctx.Err()
				}
				repairPrompt := userPrompt + "\n\n[FORMAT REPAIR]\nYour previous output was not a valid JSON object matching the required schema. Output ONLY one strict JSON object with either {\"action\":\"tool\",...} or {\"action\":\"reply\",\"reply\":\"...\",\"ui_actions\":[...],\"next_suggestions\":[...]}."
				repStart := time.Now()
				repResp, repErr := r.client.CompleteResilient(ctx, profile, sysPrompt, repairPrompt, policy)
				repLatency := time.Since(repStart).Milliseconds()
				if repErr != nil {
					r.recordUsage(UsageRecord{
						Kind:      UsageKindCopilot,
						ProfileID: profile.ID,
						Provider:  profile.Provider,
						Model:     profile.Model,
						CaseID:    caseID,
						Scope:     ScopeCopilot,
						Label:     "copilot:" + module + ":repair",
						LatencyMs: repLatency,
						Success:   false,
					})
					break
				}
				totalPromptTokens += repResp.PromptTokens
				totalCompletionTokens += repResp.CompletionTokens
				r.recordUsage(UsageRecord{
					Kind:             UsageKindCopilot,
					ProfileID:        profile.ID,
					Provider:         profile.Provider,
					Model:            profile.Model,
					CaseID:           caseID,
					Scope:            ScopeCopilot,
					Label:            "copilot:" + module + ":repair",
					PromptTokens:     repResp.PromptTokens,
					CompletionTokens: repResp.CompletionTokens,
					LatencyMs:        repLatency,
					Success:          true,
				})
				if th := strings.TrimSpace(repResp.Thinking); th != "" {
					thinkingParts = append(thinkingParts, th)
					if roundRespThinking == "" {
						roundRespThinking = th
					}
				}
				dec, parsed = parseCopilotDecision(repResp.Content)
			}
		}

		if !parsed {
			plain := strings.TrimSpace(resp.Content)
			if plain != "" {
				if roundRespThinking != "" {
					reasoningSteps = append(reasoningSteps, CopilotReasoningStep{
						Round:    round,
						Thinking: sanitizeCopilotText(roundRespThinking, redactEnabled, profileSecrets),
						Status:   "done",
					})
				}
				return CopilotMessage{
					Content:          plain,
					Thinking:         strings.Join(thinkingParts, "\n"),
					ReasoningSteps:   reasoningSteps,
					ToolSteps:        toolSteps,
					Model:            profile.Model,
					PromptTokens:     totalPromptTokens,
					CompletionTokens: totalCompletionTokens,
					Timestamp:        time.Now().UTC().Format(time.RFC3339),
				}, lastRound, nil
			}
			fb, fbErr := r.runDeterministicFallback(
				ctx, caseID, module, locale, req, userMessage, liveContext,
				tools, execTool, toolSteps, "invalid JSON response from model", redactEnabled, profileSecrets, emit,
			)
			if fbErr != nil {
				return CopilotMessage{}, lastRound, fbErr
			}
			fb.ReasoningSteps = append(reasoningSteps, fb.ReasoningSteps...)
			fb.PromptTokens += totalPromptTokens
			fb.CompletionTokens += totalCompletionTokens
			return fb, lastRound, nil
		}

		cleanThought := strings.TrimSpace(sanitizeCopilotText(dec.Thought, redactEnabled, profileSecrets))
		cleanRespThinking := strings.TrimSpace(sanitizeCopilotText(roundRespThinking, redactEnabled, profileSecrets))
		if cleanThought != "" {
			thinkingParts = append(thinkingParts, cleanThought)
		}
		if cleanThought != "" || cleanRespThinking != "" {
			nonStreamedThinking := ""
			if !flusher.emittedAny && cleanRespThinking != "" {
				nonStreamedThinking = cleanRespThinking
			}
			emitCopilotEvent(emit, CopilotEvent{
				CaseID:        caseID,
				Phase:         CopilotPhaseThought,
				Round:         round,
				MaxSteps:      maxSteps,
				Message:       cleanThought,
				Thought:       cleanThought,
				ThinkingDelta: nonStreamedThinking,
				Timestamp:     time.Now().UTC().Format(time.RFC3339),
			})
		}

		action := strings.ToLower(strings.TrimSpace(dec.Action))
		if action == "tool" && !forceReply {
			toolName := strings.TrimSpace(dec.Tool)
			safeArgs := sanitizeCopilotMap(cloneAnyMap(dec.Args), redactEnabled, profileSecrets)
			argsSummary := formatCopilotArgsSummary(safeArgs)
			canonKey := canonicalToolCallKey(toolName, dec.Args)

			// LoopGuard: prevent infinite identical tool calls in continuous / unlimited mode.
			if callCounts[canonKey] >= copilotLoopGuardRepeatLimit {
				consecutiveLoopGuardHits++
				step := CopilotToolStep{
					Tool:    toolName,
					Args:    safeArgs,
					Status:  "error",
					Summary: fmt.Sprintf("[loop_guard] skipped duplicate %s call", toolName),
					Output: fmt.Sprintf(
						"[loop_guard] Tool %q was already called %d times with identical arguments. Do NOT repeat the exact same call. Inspect a different tool or new arguments, or synthesize your final answer now with action=\"reply\".",
						toolName, callCounts[canonKey],
					),
				}
				toolSteps = append(toolSteps, step)
				reasoningSteps = append(reasoningSteps, CopilotReasoningStep{
					Round:         round,
					Thought:       cleanThought,
					Thinking:      cleanRespThinking,
					Tool:          toolName,
					ArgsSummary:   argsSummary,
					ResultSummary: step.Summary,
					Status:        step.Status,
				})
				stepCopy := step.Clone()
				emitCopilotEvent(emit, CopilotEvent{
					CaseID:    caseID,
					Phase:     CopilotPhaseToolDone,
					Round:     round,
					MaxSteps:  maxSteps,
					Message:   step.Summary,
					ToolStep:  &stepCopy,
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				})
				if consecutiveLoopGuardHits >= copilotLoopGuardMaxConsecutive {
					forceReplyNext = true
				}
				continue
			}

			callCounts[canonKey]++
			consecutiveLoopGuardHits = 0

			if _, ok := toolMap[toolName]; !ok {
				// Record unknown tool error as observation so the model can recover on next turn.
				step := CopilotToolStep{
					Tool:    toolName,
					Args:    safeArgs,
					Status:  "error",
					Summary: fmt.Sprintf("unknown tool %q", toolName),
					Output:  fmt.Sprintf("tool %q is not available; choose one of the declared tools or return action=reply", toolName),
				}
				toolSteps = append(toolSteps, step)
				reasoningSteps = append(reasoningSteps, CopilotReasoningStep{
					Round:         round,
					Thought:       cleanThought,
					Thinking:      cleanRespThinking,
					Tool:          toolName,
					ArgsSummary:   argsSummary,
					ResultSummary: step.Summary,
					Status:        step.Status,
				})
				stepCopy := step.Clone()
				emitCopilotEvent(emit, CopilotEvent{
					CaseID:    caseID,
					Phase:     CopilotPhaseToolDone,
					Round:     round,
					MaxSteps:  maxSteps,
					Message:   step.Summary,
					ToolStep:  &stepCopy,
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				})
				continue
			}

			step, execErr := executeCopilotToolStep(ctx, caseID, round, maxSteps, toolName, dec.Args, execTool, redactEnabled, profileSecrets, emit)
			if execErr != nil && ctx.Err() != nil {
				return CopilotMessage{}, lastRound, ctx.Err()
			}
			toolSteps = append(toolSteps, step)
			reasoningSteps = append(reasoningSteps, CopilotReasoningStep{
				Round:         round,
				Thought:       cleanThought,
				Thinking:      cleanRespThinking,
				Tool:          toolName,
				ArgsSummary:   formatCopilotArgsSummary(step.Args),
				ResultSummary: step.Summary,
				Status:        step.Status,
				DurationMs:    step.DurationMs,
			})
			continue
		}

		// Final reply path.
		if cleanThought != "" || cleanRespThinking != "" {
			reasoningSteps = append(reasoningSteps, CopilotReasoningStep{
				Round:    round,
				Thought:  cleanThought,
				Thinking: cleanRespThinking,
				Status:   "done",
			})
		}
		replyText := strings.TrimSpace(dec.Reply)
		if replyText == "" {
			replyText = strings.TrimSpace(dec.Thought)
		}
		if replyText == "" {
			replyText = copilotLocalizedText(locale, "已完成分析，请查看下方建议操作。", "Analysis complete. See the suggested actions below.")
		}
		return CopilotMessage{
			Content:          replyText,
			Thinking:         strings.Join(thinkingParts, "\n"),
			ReasoningSteps:   reasoningSteps,
			ToolSteps:        toolSteps,
			Actions:          dec.UIActions,
			NextSuggestions:  dec.NextSuggestions,
			Model:            profile.Model,
			PromptTokens:     totalPromptTokens,
			CompletionTokens: totalCompletionTokens,
			Timestamp:        time.Now().UTC().Format(time.RFC3339),
		}, lastRound, nil
	}
}

func executeCopilotToolStep(
	ctx context.Context,
	caseID string,
	round int,
	maxSteps int,
	toolName string,
	args map[string]any,
	execTool AgentToolHandler,
	redactEnabled bool,
	profileSecrets []string,
	emit func(CopilotEvent),
) (CopilotToolStep, error) {
	safeArgs := sanitizeCopilotMap(cloneAnyMap(args), redactEnabled, profileSecrets)
	runningStep := CopilotToolStep{
		Tool:   toolName,
		Args:   safeArgs,
		Status: "running",
	}
	runningCopy := runningStep.Clone()
	emitCopilotEvent(emit, CopilotEvent{
		CaseID:    caseID,
		Phase:     CopilotPhaseToolCall,
		Round:     round,
		MaxSteps:  maxSteps,
		Message:   fmt.Sprintf("Calling %s", toolName),
		ToolStep:  &runningCopy,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})

	t0 := time.Now()
	rawOut, err := invokeAgentTool(ctx, execTool, AgentToolCall{Tool: toolName, Args: args})
	durMs := time.Since(t0).Milliseconds()

	doneStep := CopilotToolStep{
		Tool:       toolName,
		Args:       safeArgs,
		DurationMs: durMs,
	}
	if err != nil {
		doneStep.Status = "error"
		errText := sanitizeCopilotText(err.Error(), redactEnabled, profileSecrets)
		doneStep.Summary = summarizeCopilotToolError(toolName, errText)
		doneStep.Output = errText
	} else {
		doneStep.Status = "done"
		cleanOut := sanitizeCopilotText(rawOut, redactEnabled, profileSecrets)
		if len(cleanOut) > copilotMaxToolOutputBytes {
			cleanOut = truncatePrefixUTF8(cleanOut, copilotMaxToolOutputBytes) + "\n... [output truncated]"
		}
		doneStep.Output = cleanOut
		doneStep.Summary = summarizeCopilotToolOutput(toolName, cleanOut)
	}

	doneCopy := doneStep.Clone()
	emitCopilotEvent(emit, CopilotEvent{
		CaseID:    caseID,
		Phase:     CopilotPhaseToolDone,
		Round:     round,
		MaxSteps:  maxSteps,
		Message:   doneStep.Summary,
		ToolStep:  &doneCopy,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
	return doneStep, err
}

func parseCopilotDecision(raw string) (copilotLLMDecision, bool) {
	cand, ok := ExtractStrictJSONObject(raw)
	if !ok {
		return copilotLLMDecision{}, false
	}
	var dec copilotLLMDecision
	if err := json.Unmarshal([]byte(cand), &dec); err != nil {
		return copilotLLMDecision{}, false
	}
	act := strings.ToLower(strings.TrimSpace(dec.Action))
	switch act {
	case "tool":
		if strings.TrimSpace(dec.Tool) == "" {
			return copilotLLMDecision{}, false
		}
		return dec, true
	case "reply":
		if strings.TrimSpace(dec.Reply) == "" && len(dec.UIActions) == 0 {
			return copilotLLMDecision{}, false
		}
		return dec, true
	default:
		// Accept implicit reply if the model emitted {"reply": "..."} without "action".
		if strings.TrimSpace(dec.Reply) != "" {
			dec.Action = "reply"
			return dec, true
		}
		return copilotLLMDecision{}, false
	}
}

func buildCopilotSystemPrompt(module, locale string, tools []AgentToolSpec, maxSteps int) string {
	var b strings.Builder
	b.WriteString("You are Cipher, an interactive, module-aware reverse-engineering and packet-analysis companion embedded inside CAP Workbench.\n")
	if locale == "zh-CN" {
		b.WriteString("Respond in clear, concise Simplified Chinese (zh-CN) with exact technical identifiers preserved.\n")
	} else {
		b.WriteString("Respond in clear, concise English with exact technical identifiers preserved.\n")
	}
	b.WriteString("STYLE RULE: Do not use decorative emojis in headings, lists, or summaries — write clean, concise technical prose.\n")
	fmt.Fprintf(&b, "Active CAP Module: %s\n", module)
	budgetDesc := fmt.Sprintf("%d tool turns", maxSteps)
	if maxSteps == CopilotMaxStepsUnlimited {
		budgetDesc = "Unlimited continuous turns"
	}
	fmt.Fprintf(&b, "\nYou have live inspection tools to verify facts before answering (current loop budget: %s). NEVER invent flow IDs, symbols, Frida statuses, or Swarm conclusions — inspect them with tools first when needed.\n", budgetDesc)
	b.WriteString("CONTINUOUS EXECUTION RULE: Do NOT stop halfway or ask the user to type \"go on\" / \"继续\". Keep calling tools across as many turns as needed within your budget until the user's goal is thoroughly answered with concrete evidence, or you genuinely need a physical user action on the device. Include a clear, concise `thought` explaining your reasoning and next step on every turn.\n")

	if len(tools) > 0 {
		b.WriteString("\nAvailable Tools:\n")
		for _, sp := range tools {
			fmt.Fprintf(&b, "- %s: %s", sp.Name, sp.Description)
			if strings.TrimSpace(sp.ArgsHint) != "" {
				fmt.Fprintf(&b, " | args: %s", sp.ArgsHint)
			}
			b.WriteByte('\n')
		}
	}

	b.WriteString(`
STRICT OUTPUT PROTOCOL — return ONLY ONE JSON object (no markdown fences, no trailing text):

Option 1 (call a read-only inspection tool):
{
  "action": "tool",
  "thought": "brief reason for calling this tool",
  "tool": "<tool_name>",
  "args": { ... }
}

Option 2 (final answer + actionable CAP UI actions):
{
  "action": "reply",
  "thought": "brief reasoning summary",
  "reply": "Markdown answer grounded in live data & tool results",
  "ui_actions": [
    {
      "kind": "<allowed_kind>",
      "label": "short button label",
      "description": "what clicking this action will do",
      "auto_apply": false,
      "params": { ... }
    }
  ],
  "next_suggestions": ["concise follow-up question 1", "concise follow-up question 2"]
}

Allowed ui_actions kinds and params:
- "filter_flows": auto_apply may be true! params: {"query": "...", "host": "...", "method": "...", "flow_ids": ["..."], "reason": "..."}
- "select_flow": auto_apply may be true! params: {"flow_id": "..."}
- "navigate_module": auto_apply MUST be false. params: {"target": "flows|capture|rules|recon|plugins|re-static|frida|trace|re-emulate|re-crypto|re-defense|gateway|terminal|pipeline"}
- "run_capture_doctor": auto_apply MUST be false. params: {"device_serial": "...", "auto_fix": true}
- "check_frida": auto_apply MUST be false. params: {"package_name": "...", "mode": "spawn|attach"}
- "steer_swarm": auto_apply MUST be false. params: {"role": "static-analyst|dynamic-debugger|algo-restorer|service-deployer|all", "message": "..."}
- "resume_swarm": auto_apply MUST be false. params: {"target_roles": ["..."], "follow_up": "..."}
- "open_swarm_pane": auto_apply MUST be false. params: {"pane_type": "lane|blackboard|audit|graph|briefing|synthesis", "role": "..."}
- "run_archive_4d": auto_apply MUST be false. params: {"run_llm_critic": true}

SAFETY RULE: auto_apply=true is ONLY permitted for safe non-destructive view actions (filter_flows, select_flow). Never set auto_apply=true on heavier actions.
`)
	return b.String()
}

func buildCopilotUserPrompt(
	module string,
	req CopilotChatRequest,
	history []CopilotMessage,
	userMessage string,
	liveContext string,
	toolSteps []CopilotToolStep,
	liveNudges []string,
	forceReply bool,
) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Active Module: %s\n", module)
	if tp := FormatCopilotTargetPlatform(req.TargetPlatform); tp != "" {
		fmt.Fprintf(&b, "Target Platform: %s\n", tp)
	}
	if s := strings.TrimSpace(req.SelectedFlowID); s != "" {
		fmt.Fprintf(&b, "Selected Flow ID: %s\n", s)
	}
	if d := strings.TrimSpace(req.DeviceSerial); d != "" {
		fmt.Fprintf(&b, "Active Device Serial: %s\n", d)
	}

	if strings.TrimSpace(liveContext) != "" {
		b.WriteString("\n## Live Workbench Context\n")
		b.WriteString(liveContext)
		b.WriteByte('\n')
	}

	if len(history) > 0 {
		start := 0
		if len(history) > copilotMaxPromptMessages {
			start = len(history) - copilotMaxPromptMessages
		}
		b.WriteString("\n## Recent Conversation History\n")
		for _, m := range history[start:] {
			content := strings.TrimSpace(m.Content)
			if len(content) > 1200 {
				content = truncatePrefixUTF8(content, 1200) + "..."
			}
			fmt.Fprintf(&b, "[%s|%s]: %s\n", m.Role, m.Module, content)
		}
	}

	b.WriteString("\n## Current User Request\n")
	b.WriteString(userMessage)
	b.WriteByte('\n')

	if len(toolSteps) > 0 {
		b.WriteString("\n## Tool Observations In This Turn\n")
		fullStart := 0
		if len(toolSteps) > copilotRecentFullToolSteps {
			fullStart = len(toolSteps) - copilotRecentFullToolSteps
		}
		for i, st := range toolSteps {
			argsJSON, _ := json.Marshal(st.Args)
			if i < fullStart {
				summary := compactToolObservation(st, copilotCompactToolSummaryBytes)
				fmt.Fprintf(&b, "Step %d [compacted]: tool=%s status=%s args=%s -> %s\n", i+1, st.Tool, st.Status, string(argsJSON), summary)
				continue
			}
			out := st.Output
			if len(out) > copilotMaxPromptToolBytes {
				out = truncatePrefixUTF8(out, copilotMaxPromptToolBytes) + "\n... [truncated]"
			}
			fmt.Fprintf(&b, "Step %d: tool=%s status=%s args=%s\nOutput:\n%s\n\n", i+1, st.Tool, st.Status, string(argsJSON), out)
		}
	}

	if len(liveNudges) > 0 {
		b.WriteString("\n## [LIVE USER NOTE DURING THINKING]\n")
		b.WriteString("The user sent real-time guidance while you were working. Prioritize this direction immediately:\n")
		for _, note := range liveNudges {
			fmt.Fprintf(&b, "- %s\n", note)
		}
	}

	if forceReply {
		b.WriteString("\nTool budget reached or user requested an immediate summary. Return ONLY the final JSON object with \"action\":\"reply\", grounded in the live context and tool observations above.\n")
	} else {
		b.WriteString("\nDecide whether to call a tool or reply now, and return ONLY the strict JSON object.\n")
	}
	return b.String()
}

// ==================== Smart Deterministic Offline Fallback ====================

func (r *CopilotRunner) runDeterministicFallback(
	ctx context.Context,
	caseID string,
	module string,
	locale string,
	req CopilotChatRequest,
	userMessage string,
	liveContext string,
	tools []AgentToolSpec,
	execTool AgentToolHandler,
	existingSteps []CopilotToolStep,
	fallbackReason string,
	redactEnabled bool,
	profileSecrets []string,
	emit func(CopilotEvent),
) (CopilotMessage, error) {
	hasTool := func(name string) bool {
		if execTool == nil {
			return false
		}
		for _, sp := range tools {
			if sp.Name == name {
				return true
			}
		}
		return false
	}

	toolSteps := append([]CopilotToolStep(nil), existingSteps...)
	findStepOutput := func(name string) (string, bool) {
		for i := len(toolSteps) - 1; i >= 0; i-- {
			if toolSteps[i].Tool == name && toolSteps[i].Status == "done" {
				return toolSteps[i].Output, true
			}
		}
		return "", false
	}

	runToolIfNeeded := func(name string, args map[string]any) (string, bool, error) {
		if out, ok := findStepOutput(name); ok {
			return out, true, nil
		}
		if !hasTool(name) || len(toolSteps) >= copilotFallbackMaxToolSteps {
			return "", false, nil
		}
		step, err := executeCopilotToolStep(ctx, caseID, len(toolSteps)+1, copilotFallbackMaxToolSteps, name, args, execTool, redactEnabled, profileSecrets, emit)
		if err != nil && ctx.Err() != nil {
			return "", false, ctx.Err()
		}
		toolSteps = append(toolSteps, step)
		if step.Status == "done" {
			return step.Output, true, nil
		}
		return "", false, nil
	}

	lowMsg := strings.ToLower(userMessage)
	isAudioOrFlowQuery := containsAnyKeyword(lowMsg,
		"音频", "播放", "audio", "media", "m3u8", "mp3", "aac", "hls", "stream", "drm",
		"链路", "筛选", "哪些包", "过滤", "filter", "packet", "flow",
	)
	isStaticOrSwarmQuery := containsAnyKeyword(lowMsg,
		"静态", "结论", "堵", "卡", "swarm", "进展", "blocker", "stall", "static", "结论是什么", "泳道", "黑板", "blackboard",
	)
	isFridaOrDynamicQuery := containsAnyKeyword(lowMsg,
		"动态", "frida", "调试", "hook", "abi", "frida-server", "环境", "dynamic", "debug", "attach", "spawn",
	)
	isCaptureQuery := containsAnyKeyword(lowMsg,
		"抓不到", "代理", "证书", "ssl", "tls", "pinning", "capture", "proxy", "doctor", "断网",
	)
	isGatewayQuery := containsAnyKeyword(lowMsg,
		"gateway", "网关", "路由", "部署", "audit", "审计", "归档", "4d",
	)

	var sections []string
	var actions []CopilotUIAction
	var suggestions []string

	// Scenario 1: Audio / media playback flow discovery & filtering
	if isAudioOrFlowQuery {
		isAudio := containsAnyKeyword(lowMsg, "音频", "播放", "audio", "media", "m3u8", "mp3", "aac", "hls", "stream", "drm")
		searchArgs := map[string]any{"limit": 30}
		if isAudio {
			searchArgs["preset"] = "audio"
			searchArgs["query"] = "audio|play|m3u8|mp3|aac|drm|stream|media|hls|license"
		} else {
			searchArgs["query"] = extractFallbackSearchQuery(userMessage)
		}

		out, ok, err := runToolIfNeeded("flows_search", searchArgs)
		if err != nil {
			return CopilotMessage{}, err
		}
		if ok {
			var parsed struct {
				TotalScanned     int      `json:"total_scanned"`
				TotalMatched     int      `json:"total_matched"`
				FlowIDs          []string `json:"flow_ids"`
				RecommendedQuery string   `json:"recommended_query"`
				Matches          []struct {
					ID           string   `json:"id"`
					Method       string   `json:"method"`
					Host         string   `json:"host"`
					Path         string   `json:"path"`
					Status       int      `json:"status"`
					ContentType  string   `json:"content_type"`
					BodyType     string   `json:"body_type"`
					SignParams   []string `json:"sign_params"`
					MatchReasons []string `json:"match_reasons"`
				} `json:"matches"`
			}
			if json.Unmarshal([]byte(out), &parsed) == nil && len(parsed.FlowIDs) > 0 {
				var sb strings.Builder
				if locale == "zh-CN" {
					fmt.Fprintf(&sb, "### 音频/播放链路数据包筛选结果（命中 %d / %d 条）\n", parsed.TotalMatched, parsed.TotalScanned)
					for _, m := range parsed.Matches {
						ct := firstNonEmptyAI(m.ContentType, m.BodyType, "-")
						fmt.Fprintf(&sb, "- `%s` **%s** `https://%s%s` (HTTP %d, `%s`)", m.ID, m.Method, m.Host, m.Path, m.Status, ct)
						if len(m.SignParams) > 0 {
							fmt.Fprintf(&sb, " — 签名参数: `%s`", strings.Join(m.SignParams, ", "))
						}
						sb.WriteByte('\n')
					}
					sb.WriteString("\n已为你自动生成并应用 **Flows 视图筛选**，建议下一步查看播放地址/DRM 授权接口详情，或在静态/动态逆向模块继续追踪签名与解密逻辑。")
				} else {
					fmt.Fprintf(&sb, "### Matched Playback/Media Flows (%d / %d scanned)\n", parsed.TotalMatched, parsed.TotalScanned)
					for _, m := range parsed.Matches {
						ct := firstNonEmptyAI(m.ContentType, m.BodyType, "-")
						fmt.Fprintf(&sb, "- `%s` **%s** `https://%s%s` (HTTP %d, `%s`)\n", m.ID, m.Method, m.Host, m.Path, m.Status, ct)
					}
				}
				sections = append(sections, sb.String())

				recQuery := firstNonEmptyAI(parsed.RecommendedQuery, "audio")
				actions = append(actions, CopilotUIAction{
					Kind:        CopilotActionFilterFlows,
					Label:       copilotLocalizedText(locale, fmt.Sprintf("筛选 %d 条音频链路包", len(parsed.FlowIDs)), fmt.Sprintf("Filter %d Audio Flows", len(parsed.FlowIDs))),
					Description: copilotLocalizedText(locale, "在流量列表中高亮并过滤出音频播放/DRM/流媒体相关数据包", "Filter and highlight matching audio playback/DRM/stream packets in Flows"),
					AutoApply:   true,
					Params: map[string]any{
						"query":    recQuery,
						"flow_ids": parsed.FlowIDs,
						"reason":   copilotLocalizedText(locale, "自动识别音频播放/授权/媒体分片链路", "Matched audio playback, DRM license, and media stream packets"),
					},
				})
				actions = append(actions, CopilotUIAction{
					Kind:        CopilotActionSelectFlow,
					Label:       copilotLocalizedText(locale, "查看首个核心接口详情", "Inspect Primary Flow"),
					Description: copilotLocalizedText(locale, "定位到首条命中的数据包查看请求头、响应体与签名参数", "Open the first matched flow to inspect headers, body, and sign params"),
					AutoApply:   false,
					Params:      map[string]any{"flow_id": parsed.FlowIDs[0]},
				})
				actions = append(actions, CopilotUIAction{
					Kind:        CopilotActionNavigateModule,
					Label:       copilotLocalizedText(locale, "进入静态分析追踪接口", "Open Static Analysis"),
					Description: copilotLocalizedText(locale, "跳转到静态分析模块定位音频接口的签名或解密函数", "Jump to Static Analysis to trace signing or decryption functions"),
					AutoApply:   false,
					Params:      map[string]any{"target": "re-static"},
				})
				actions = append(actions, CopilotUIAction{
					Kind:        CopilotActionResumeSwarm,
					Label:       copilotLocalizedText(locale, "交给 Swarm 继续分析音频链路", "Analyze Audio Chain in Swarm"),
					Description: copilotLocalizedText(locale, "携带命中的音频数据包上下文恢复多 Agent 协同分析", "Resume RE Swarm focused on the discovered audio playback flows"),
					AutoApply:   false,
					Params: map[string]any{
						"target_roles": []string{"static-analyst", "dynamic-debugger"},
						"follow_up":    fmt.Sprintf("Focus on the audio playback flows (%s) to trace URL signing and DRM/audio decryption.", strings.Join(parsed.FlowIDs, ", ")),
					},
				})
				suggestions = append(suggestions,
					copilotLocalizedText(locale, "分析这些音频接口的签名参数是怎么生成的", "How are the signature parameters on these audio endpoints generated?"),
					copilotLocalizedText(locale, "检查这些播放地址是否需要额外的 DRM 解密或 Token", "Do these playback URLs require DRM decryption or session tokens?"),
				)
			} else {
				sections = append(sections, copilotLocalizedText(locale,
					"### 数据包检索结果\n当前抓包记录中暂未发现明显匹配音频播放/流媒体（m3u8/mp3/aac/drm/audio）的流量。请确认目标 App 已实际触发播放且代理抓包正常。",
					"### Flow Search Result\nNo captured flows matched audio/playback keywords yet. Ensure playback was triggered while capture proxy was active.",
				))
				actions = append(actions, CopilotUIAction{
					Kind:        CopilotActionRunCaptureDoctor,
					Label:       copilotLocalizedText(locale, "运行抓包环境体检", "Run Capture Doctor"),
					Description: copilotLocalizedText(locale, "执行 8 项实时抓包诊断检查代理、证书与 SSL Pinning", "Run 8-point capture diagnostics for proxy, CA trust, and SSL pinning"),
					AutoApply:   false,
					Params:      map[string]any{"device_serial": req.DeviceSerial, "auto_fix": true},
				})
			}
		}
	}

	// Scenario 2: Static analysis conclusion, Swarm blockers & Dynamic/Frida environment diagnosis
	if isStaticOrSwarmQuery || isFridaOrDynamicQuery {
		var blockedRoles []string
		var pkgHint string

		if isStaticOrSwarmQuery || hasTool("swarm_inspect") {
			out, ok, err := runToolIfNeeded("swarm_inspect", map[string]any{"case_id": caseID})
			if err != nil {
				return CopilotMessage{}, err
			}
			if ok {
				var sw struct {
					Exists           bool   `json:"exists"`
					Status           string `json:"status"`
					PackageName      string `json:"package_name"`
					LastError        string `json:"last_error"`
					PendingQuestions []struct {
						Role     string `json:"role"`
						Kind     string `json:"kind"`
						Question string `json:"question"`
					} `json:"pending_questions"`
					Lanes []struct {
						Role        string   `json:"role"`
						Status      string   `json:"status"`
						GateStatus  string   `json:"gate_status"`
						GateReason  string   `json:"gate_reason"`
						Verdict     string   `json:"verdict"`
						Conclusion  string   `json:"conclusion"`
						KeyFindings []string `json:"key_findings"`
						Error       string   `json:"error"`
					} `json:"lanes"`
				}
				if json.Unmarshal([]byte(out), &sw) == nil && sw.Exists {
					pkgHint = sw.PackageName
					var sb strings.Builder
					if locale == "zh-CN" {
						fmt.Fprintf(&sb, "### Swarm 逆向进展与阻塞诊断（总体状态：`%s`）\n", sw.Status)
					} else {
						fmt.Fprintf(&sb, "### Swarm Reverse-Engineering Status (`%s`)\n", sw.Status)
					}
					for _, lane := range sw.Lanes {
						if locale == "zh-CN" {
							fmt.Fprintf(&sb, "- **%s** (`%s`, gate=`%s`)", lane.Role, lane.Status, firstNonEmptyAI(lane.GateStatus, "-"))
						} else {
							fmt.Fprintf(&sb, "- **%s** (`%s`, gate=`%s`)", lane.Role, lane.Status, firstNonEmptyAI(lane.GateStatus, "-"))
						}
						if lane.Verdict != "" {
							fmt.Fprintf(&sb, " verdict=`%s`", lane.Verdict)
						}
						if lane.Conclusion != "" {
							fmt.Fprintf(&sb, ": %s", truncatePrefixUTF8(lane.Conclusion, 260))
						}
						if lane.GateReason != "" {
							fmt.Fprintf(&sb, " | 阻塞原因: %s", lane.GateReason)
						}
						if lane.Error != "" {
							fmt.Fprintf(&sb, " | 错误: %s", lane.Error)
						}
						sb.WriteByte('\n')
						for _, f := range lane.KeyFindings {
							fmt.Fprintf(&sb, "  - 关键发现: %s\n", f)
						}
						if lane.Status == SwarmStatusPaused || lane.Status == SwarmStatusError || lane.GateStatus == "blocked" {
							blockedRoles = append(blockedRoles, lane.Role)
						}
					}
					if len(sw.PendingQuestions) > 0 {
						sb.WriteString(copilotLocalizedText(locale, "\n**待处理阻塞项：**\n", "\n**Pending Blockers:**\n"))
						for _, pq := range sw.PendingQuestions {
							fmt.Fprintf(&sb, "- `[%s/%s]` %s\n", pq.Role, pq.Kind, pq.Question)
						}
					}
					sections = append(sections, sb.String())
				}
			}
		}

		if isFridaOrDynamicQuery {
			fridaArgs := map[string]any{}
			if strings.TrimSpace(req.DeviceSerial) != "" {
				fridaArgs["serial"] = req.DeviceSerial
			}
			if pkgHint != "" {
				fridaArgs["package_name"] = pkgHint
			}
			out, ok, err := runToolIfNeeded("frida_env_check", fridaArgs)
			if err != nil {
				return CopilotMessage{}, err
			}
			if ok {
				var fr struct {
					Healthy           bool     `json:"healthy"`
					LikelyStuckReason string   `json:"likely_stuck_reason"`
					Issues            []string `json:"issues"`
					RecommendedFixes  []string `json:"recommended_fixes"`
					DeviceABI         string   `json:"device_abi"`
					APKABIs           []string `json:"apk_abis"`
					ABIMismatch       bool     `json:"abi_mismatch"`
					Session           struct {
						Status  string `json:"status"`
						Running bool   `json:"running"`
						PID     int    `json:"pid"`
						Error   string `json:"error"`
					} `json:"session"`
					Server struct {
						Running       bool   `json:"running"`
						VersionMatch  string `json:"version_match"`
						ServerVersion string `json:"server_version"`
						HostVersion   string `json:"host_version"`
						Forwarded     bool   `json:"forwarded"`
					} `json:"server"`
				}
				if json.Unmarshal([]byte(out), &fr) == nil {
					var sb strings.Builder
					if locale == "zh-CN" {
						statusLabel := "正常"
						if !fr.Healthy {
							statusLabel = "存在异常（可能导致动态调试卡住）"
						}
						fmt.Fprintf(&sb, "### Frida 动态调试环境体检：%s\n", statusLabel)
						fmt.Fprintf(&sb, "- Frida 会话状态：`%s` (running=%v, pid=%d)\n", firstNonEmptyAI(fr.Session.Status, "idle"), fr.Session.Running, fr.Session.PID)
						fmt.Fprintf(&sb, "- frida-server：`running=%v` (server=%s, host=%s, match=%s, forwarded=%v)\n",
							fr.Server.Running, firstNonEmptyAI(fr.Server.ServerVersion, "-"), firstNonEmptyAI(fr.Server.HostVersion, "-"),
							firstNonEmptyAI(fr.Server.VersionMatch, "unknown"), fr.Server.Forwarded)
						if fr.DeviceABI != "" || len(fr.APKABIs) > 0 {
							fmt.Fprintf(&sb, "- ABI 对齐：device=`%s`, apk=`%s`, mismatch=`%v`\n",
								firstNonEmptyAI(fr.DeviceABI, "unknown"), strings.Join(fr.APKABIs, ","), fr.ABIMismatch)
						}
						if fr.LikelyStuckReason != "" {
							fmt.Fprintf(&sb, "- **疑似卡住原因**：%s\n", fr.LikelyStuckReason)
						}
						for _, iss := range fr.Issues {
							fmt.Fprintf(&sb, "  - 问题：%s\n", iss)
						}
						for _, fix := range fr.RecommendedFixes {
							fmt.Fprintf(&sb, "  - 建议修复：%s\n", fix)
						}
					} else {
						fmt.Fprintf(&sb, "### Frida Environment Check (healthy=%v)\n", fr.Healthy)
						if fr.LikelyStuckReason != "" {
							fmt.Fprintf(&sb, "- Likely stall reason: %s\n", fr.LikelyStuckReason)
						}
						for _, iss := range fr.Issues {
							fmt.Fprintf(&sb, "- Issue: %s\n", iss)
						}
					}
					sections = append(sections, sb.String())
				}
			}

			actions = append(actions, CopilotUIAction{
				Kind:        CopilotActionCheckFrida,
				Label:       copilotLocalizedText(locale, "打开 Frida Studio 检查环境", "Inspect Frida Environment"),
				Description: copilotLocalizedText(locale, "跳转到 Frida Studio 刷新 server 状态、端口转发与注入模式", "Jump to Frida Studio to check frida-server, port forwarding, and hook mode"),
				AutoApply:   false,
				Params: map[string]any{
					"package_name": pkgHint,
					"mode":         "spawn",
				},
			})
		}

		if len(blockedRoles) > 0 {
			actions = append(actions, CopilotUIAction{
				Kind:        CopilotActionResumeSwarm,
				Label:       copilotLocalizedText(locale, "修复后恢复受阻 Lane", "Resume Blocked Swarm Lanes"),
				Description: copilotLocalizedText(locale, "解除阻塞后仅重跑受阻专家角色并保留已完成结论", "Resume blocked specialist roles while preserving completed findings"),
				AutoApply:   false,
				Params: map[string]any{
					"target_roles": blockedRoles,
					"follow_up":    copilotLocalizedText(locale, "Frida 环境/阻塞已排查，请继续动态验证并收集证据。", "Frida/environment blocker checked; resume dynamic verification."),
				},
			})
		}
		actions = append(actions, CopilotUIAction{
			Kind:        CopilotActionOpenSwarmPane,
			Label:       copilotLocalizedText(locale, "查看 Swarm 黑板与泳道详情", "Open Swarm Blackboard"),
			Description: copilotLocalizedText(locale, "打开多 Agent 协同面板查看各阶段结论与证据", "Open the Swarm panel to review lane findings and blackboard evidence"),
			AutoApply:   false,
			Params:      map[string]any{"pane_type": "blackboard", "role": "static-analyst"},
		})
		suggestions = append(suggestions,
			copilotLocalizedText(locale, "怎么快速修复当前 Frida ABI 或版本不匹配问题？", "How do I fix the current Frida ABI or version mismatch?"),
			copilotLocalizedText(locale, "把静态分析的结论汇总成下一步动态 Hook 清单", "Summarize static findings into a dynamic Frida hook checklist"),
		)
	}

	// Scenario 3: Capture / proxy diagnostics
	if len(sections) == 0 && isCaptureQuery {
		out, ok, err := runToolIfNeeded("probe_capture", map[string]any{"device_serial": req.DeviceSerial})
		if err != nil {
			return CopilotMessage{}, err
		}
		if ok {
			sections = append(sections, copilotLocalizedText(locale,
				"### 抓包环境实时探测完成\n已读取代理、ADB 转发、系统 CA 证书与 TLS 告警快照：\n```json\n"+truncatePrefixUTF8(out, 1800)+"\n```",
				"### Live Capture Probe Complete\n```json\n"+truncatePrefixUTF8(out, 1800)+"\n```",
			))
		}
		actions = append(actions, CopilotUIAction{
			Kind:        CopilotActionRunCaptureDoctor,
			Label:       copilotLocalizedText(locale, "一键运行 Capture AI Doctor", "Run Capture AI Doctor"),
			Description: copilotLocalizedText(locale, "自动诊断并修复代理、反向转发、证书与 SSL Pinning 问题", "Run automated capture diagnostics and remediation"),
			AutoApply:   false,
			Params:      map[string]any{"device_serial": req.DeviceSerial, "auto_fix": true},
		})
	}

	// Scenario 4: Gateway / 4D Audit
	if len(sections) == 0 && isGatewayQuery {
		out, ok, err := runToolIfNeeded("gateway_status", map[string]any{})
		if err != nil {
			return CopilotMessage{}, err
		}
		if ok {
			sections = append(sections, copilotLocalizedText(locale,
				"### Gateway 服务化状态\n```json\n"+truncatePrefixUTF8(out, 1600)+"\n```",
				"### Gateway Status\n```json\n"+truncatePrefixUTF8(out, 1600)+"\n```",
			))
		}
		actions = append(actions,
			CopilotUIAction{
				Kind:      CopilotActionNavigateModule,
				Label:     copilotLocalizedText(locale, "打开 API Gateway 模块", "Open API Gateway"),
				AutoApply: false,
				Params:    map[string]any{"target": "gateway"},
			},
			CopilotUIAction{
				Kind:      CopilotActionRunArchive4D,
				Label:     copilotLocalizedText(locale, "运行 4D 审计与归档", "Run 4D Audit & Archive"),
				AutoApply: false,
				Params:    map[string]any{"run_llm_critic": true},
			},
		)
	}

	if len(sections) == 0 {
		var sb strings.Builder
		if locale == "zh-CN" {
			fmt.Fprintf(&sb, "当前处于 **%s** 模块（离线规则模式，原因：%s）。\n\n你可以直接让我：\n- 筛选特定业务链路的数据包（例如：*“哪些是音频播放链路相关的包，帮我筛选出来”*）\n- 检查多 Agent 逆向结论与阻塞点（例如：*“静态分析的结论是什么，堵在哪了？动态调试卡了吗，是不是 frida 环境没处理好？”*）\n- 一键诊断抓包、Frida 环境或 Gateway 服务状态。", module, sanitizeCopilotText(fallbackReason, redactEnabled, profileSecrets))
		} else {
			fmt.Fprintf(&sb, "Active module: **%s** (deterministic offline mode: %s).\n\nYou can ask me to filter specific traffic chains, inspect static/dynamic reverse-engineering blockers, or check Frida/capture/gateway health.", module, sanitizeCopilotText(fallbackReason, redactEnabled, profileSecrets))
		}
		sections = append(sections, sb.String())
		actions = append(actions,
			CopilotUIAction{
				Kind:      CopilotActionNavigateModule,
				Label:     copilotLocalizedText(locale, "查看流量列表", "Open Flows"),
				AutoApply: false,
				Params:    map[string]any{"target": "flows"},
			},
			CopilotUIAction{
				Kind:      CopilotActionCheckFrida,
				Label:     copilotLocalizedText(locale, "检查 Frida 环境", "Check Frida"),
				AutoApply: false,
				Params:    map[string]any{"mode": "spawn"},
			},
		)
	}

	if len(suggestions) == 0 {
		suggestions = []string{
			copilotLocalizedText(locale, "哪些是音频播放链路相关的包，帮我筛选出来", "Which packets belong to the audio playback chain? Filter them for me"),
			copilotLocalizedText(locale, "静态分析的结论是什么，动态调试卡了吗？", "What are the static analysis findings, and is dynamic debugging stuck?"),
		}
	}

	return CopilotMessage{
		Content:         strings.Join(sections, "\n\n"),
		Thinking:        fmt.Sprintf("offline deterministic copilot fallback (%s)", sanitizeCopilotText(fallbackReason, redactEnabled, profileSecrets)),
		ToolSteps:       toolSteps,
		Actions:         normalizeCopilotUIActions(actions, redactEnabled, profileSecrets),
		NextSuggestions: suggestions,
		Model:           "offline-deterministic",
		Fallback:        true,
		Timestamp:       time.Now().UTC().Format(time.RFC3339),
	}, nil
}

// ==================== Helpers & Safety Enforcement ====================

func normalizeCopilotUIActions(in []CopilotUIAction, redactEnabled bool, secrets []string) []CopilotUIAction {
	if len(in) == 0 {
		return nil
	}
	out := make([]CopilotUIAction, 0, len(in))
	for _, raw := range in {
		kind := strings.ToLower(strings.TrimSpace(raw.Kind))
		if !allowedCopilotActionKinds[kind] {
			continue
		}
		act := CopilotUIAction{
			ID:          strings.TrimSpace(raw.ID),
			Kind:        kind,
			Label:       sanitizeCopilotText(strings.TrimSpace(raw.Label), redactEnabled, secrets),
			Description: sanitizeCopilotText(strings.TrimSpace(raw.Description), redactEnabled, secrets),
			// Strict safety invariant: AutoApply is ONLY permitted for safe non-destructive view actions!
			AutoApply: raw.AutoApply && safeAutoApplyCopilotActionKinds[kind],
			Params:    sanitizeCopilotMap(cloneAnyMap(raw.Params), redactEnabled, secrets),
		}
		if act.ID == "" {
			act.ID = fmt.Sprintf("act-%d", len(out)+1)
		}
		if act.Label == "" {
			act.Label = kind
		}
		out = append(out, act)
		if len(out) >= 6 {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func sanitizeCopilotText(s string, redactEnabled bool, secrets []string) string {
	if s == "" {
		return ""
	}
	out := s
	if redactEnabled {
		out = RedactLiteralSecrets(out, secrets...)
	} else {
		for _, sec := range secrets {
			if t := strings.TrimSpace(sec); t != "" {
				out = strings.ReplaceAll(out, t, "[REDACTED]")
			}
		}
	}
	return out
}

func sanitizeCopilotMap(in map[string]any, redactEnabled bool, secrets []string) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = sanitizeCopilotValue(v, redactEnabled, secrets)
	}
	return out
}

func sanitizeCopilotValue(v any, redactEnabled bool, secrets []string) any {
	switch typed := v.(type) {
	case string:
		return sanitizeCopilotText(typed, redactEnabled, secrets)
	case []string:
		cp := make([]string, len(typed))
		for i, item := range typed {
			cp[i] = sanitizeCopilotText(item, redactEnabled, secrets)
		}
		return cp
	case []any:
		cp := make([]any, len(typed))
		for i, item := range typed {
			cp[i] = sanitizeCopilotValue(item, redactEnabled, secrets)
		}
		return cp
	case map[string]any:
		return sanitizeCopilotMap(typed, redactEnabled, secrets)
	default:
		return v
	}
}

func sanitizeStringSlice(in []string, maxItems int, redactEnabled bool, secrets []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, min(len(in), maxItems))
	for _, s := range in {
		clean := strings.TrimSpace(sanitizeCopilotText(s, redactEnabled, secrets))
		if clean == "" {
			continue
		}
		out = append(out, clean)
		if maxItems > 0 && len(out) >= maxItems {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (r *CopilotRunner) collectStoreRedactionPolicy() (bool, []string) {
	if r == nil || r.store == nil {
		return true, nil
	}
	cfg := r.store.GetConfig()
	var secrets []string
	for _, p := range cfg.Profiles {
		secrets = mergeUniqueSecrets(secrets, collectProfileSecrets(p))
	}
	return cfg.RedactSecrets, secrets
}

func mergeUniqueSecrets(base, extra []string) []string {
	if len(extra) == 0 {
		return base
	}
	seen := make(map[string]struct{}, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, s := range base {
		if t := strings.TrimSpace(s); t != "" {
			if _, ok := seen[t]; !ok {
				seen[t] = struct{}{}
				out = append(out, t)
			}
		}
	}
	for _, s := range extra {
		if t := strings.TrimSpace(s); t != "" {
			if _, ok := seen[t]; !ok {
				seen[t] = struct{}{}
				out = append(out, t)
			}
		}
	}
	return out
}

func (r *CopilotRunner) resolveProfile(overrideID string) (ProviderConfig, error) {
	if r == nil || r.store == nil {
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

func (r *CopilotRunner) recordUsage(rec UsageRecord) {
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

func (r *CopilotRunner) registerActiveRun(caseID string, run *activeCopilotRun) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.active[caseID]; exists {
		return fmt.Errorf("copilot is already running for case %q", caseID)
	}
	r.active[caseID] = run
	return nil
}

func (r *CopilotRunner) unregisterActiveRun(caseID string, run *activeCopilotRun, cancel context.CancelFunc) {
	if cancel != nil {
		cancel()
	}
	r.mu.Lock()
	if cur, ok := r.active[caseID]; ok && cur == run {
		delete(r.active, caseID)
	}
	r.mu.Unlock()
}

func (r *CopilotRunner) sessionFilePath(caseID string) (string, error) {
	if strings.TrimSpace(r.copilotDir) == "" {
		return "", errors.New("copilot session directory is not configured")
	}
	safeName, err := safeCaseIDFilename(caseID)
	if err != nil {
		return "", err
	}
	cleanDir := filepath.Clean(r.copilotDir)
	full := filepath.Clean(filepath.Join(cleanDir, safeName+".json"))
	prefix := cleanDir + string(os.PathSeparator)
	if !strings.HasPrefix(full, prefix) {
		return "", fmt.Errorf("invalid case_id %q: path escapes copilot directory", caseID)
	}
	return full, nil
}

func (r *CopilotRunner) saveSessionLocked(path string, sess *CopilotSession) error {
	if err := os.MkdirAll(r.copilotDir, 0o700); err != nil {
		return fmt.Errorf("create copilot directory: %w", err)
	}
	_ = os.Chmod(r.copilotDir, 0o700)

	data, err := json.MarshalIndent(sess, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal copilot session: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomicPrivate(path, data)
}

func readCopilotSessionFile(path string) (*CopilotSession, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("read copilot session: %w", err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, false, nil
	}
	var sess CopilotSession
	if err := json.Unmarshal(data, &sess); err != nil {
		return nil, false, fmt.Errorf("parse copilot session: %w", err)
	}
	if sess.Messages == nil {
		sess.Messages = []CopilotMessage{}
	}
	return &sess, true, nil
}

func newEmptyCopilotSession(caseID string) *CopilotSession {
	return &CopilotSession{
		CaseID:   caseID,
		Messages: []CopilotMessage{},
	}
}

func emitCopilotEvent(emit func(CopilotEvent), ev CopilotEvent) {
	if emit == nil {
		return
	}
	emit(ev)
}

func generateCopilotID(prefix string) string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err == nil {
		return prefix + "-" + hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
}

func resolveCopilotLocale(explicit, msg string) string {
	if strings.TrimSpace(explicit) != "" {
		return NormalizeLocale(explicit)
	}
	for _, r := range msg {
		if unicode.Is(unicode.Han, r) {
			return "zh-CN"
		}
	}
	return "en"
}

func copilotLocalizedText(locale, zh, en string) string {
	if locale == "zh-CN" {
		return zh
	}
	return en
}

func containsAnyKeyword(lower string, keywords ...string) bool {
	for _, kw := range keywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func extractFallbackSearchQuery(msg string) string {
	fields := strings.Fields(msg)
	for _, f := range fields {
		clean := strings.Trim(f, ".,?!;:\"'()[]{}，。？！；：“”（）")
		if len(clean) >= 3 && !strings.HasPrefix(clean, "-") {
			return clean
		}
	}
	return ""
}

func firstNonEmptyAI(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func summarizeCopilotToolError(toolName, errText string) string {
	short := errText
	if len(short) > 120 {
		short = truncatePrefixUTF8(short, 120) + "..."
	}
	return fmt.Sprintf("%s error: %s", toolName, short)
}

func summarizeCopilotToolOutput(toolName, out string) string {
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err == nil {
		switch toolName {
		case "flows_search":
			if matched, ok := m["total_matched"]; ok {
				return fmt.Sprintf("matched %v flows", matched)
			}
		case "swarm_inspect":
			if st, ok := m["status"]; ok {
				return fmt.Sprintf("swarm status=%v", st)
			}
		case "frida_env_check":
			if healthy, ok := m["healthy"]; ok {
				return fmt.Sprintf("frida healthy=%v", healthy)
			}
		case "gateway_status":
			if running, ok := m["running"]; ok {
				return fmt.Sprintf("gateway running=%v", running)
			}
		}
	}
	return fmt.Sprintf("%s completed (%d bytes)", toolName, len(out))
}

func formatCopilotRoundThinkingMsg(locale string, round, maxSteps int) string {
	if maxSteps == CopilotMaxStepsUnlimited {
		return copilotLocalizedText(
			locale,
			fmt.Sprintf("第 %d 轮 · 正在思考下一步…", round),
			fmt.Sprintf("Round %d · Thinking...", round),
		)
	}
	return copilotLocalizedText(
		locale,
		fmt.Sprintf("第 %d / %d 轮 · 正在思考下一步…", round, maxSteps),
		fmt.Sprintf("Round %d / %d · Thinking...", round, maxSteps),
	)
}

func canonicalToolCallKey(toolName string, args map[string]any) string {
	name := strings.TrimSpace(toolName)
	if len(args) == 0 {
		return name + ":{}"
	}
	b, err := json.Marshal(args)
	if err != nil {
		return name + ":" + fmt.Sprintf("%v", args)
	}
	return name + ":" + string(b)
}

func formatCopilotArgsSummary(args map[string]any) string {
	if len(args) == 0 {
		return ""
	}
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		v := args[k]
		var valStr string
		switch typed := v.(type) {
		case string:
			s := strings.TrimSpace(typed)
			if len(s) > 36 {
				s = truncatePrefixUTF8(s, 36) + "…"
			}
			valStr = fmt.Sprintf("%q", s)
		default:
			b, err := json.Marshal(typed)
			if err == nil {
				valStr = string(b)
				if len(valStr) > 36 {
					valStr = truncatePrefixUTF8(valStr, 36) + "…"
				}
			} else {
				valStr = fmt.Sprintf("%v", typed)
			}
		}
		parts = append(parts, fmt.Sprintf("%s=%s", k, valStr))
		if len(parts) >= 3 {
			break
		}
	}
	out := strings.Join(parts, " · ")
	if len(keys) > len(parts) {
		out += fmt.Sprintf(" (+%d)", len(keys)-len(parts))
	}
	return out
}

func compactToolObservation(st CopilotToolStep, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = copilotCompactToolSummaryBytes
	}
	summary := strings.TrimSpace(st.Summary)
	excerpt := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(st.Output, "\r\n", " "), "\n", " "))
	combined := summary
	if excerpt != "" {
		if combined == "" {
			combined = excerpt
		} else if !strings.Contains(combined, excerpt) {
			combined = combined + " | " + excerpt
		}
	}
	if combined == "" {
		combined = fmt.Sprintf("%s (%s)", st.Tool, st.Status)
	}
	if len(combined) > maxBytes {
		combined = truncatePrefixUTF8(combined, maxBytes) + "..."
	}
	return combined
}

func sanitizeReasoningSteps(steps []CopilotReasoningStep, redactEnabled bool, secrets []string) []CopilotReasoningStep {
	if len(steps) == 0 {
		return nil
	}
	out := make([]CopilotReasoningStep, len(steps))
	for i, st := range steps {
		out[i] = CopilotReasoningStep{
			Round:         st.Round,
			Thought:       sanitizeCopilotText(st.Thought, redactEnabled, secrets),
			Thinking:      sanitizeCopilotText(st.Thinking, redactEnabled, secrets),
			Tool:          st.Tool,
			ArgsSummary:   sanitizeCopilotText(st.ArgsSummary, redactEnabled, secrets),
			ResultSummary: sanitizeCopilotText(st.ResultSummary, redactEnabled, secrets),
			Status:        st.Status,
			DurationMs:    st.DurationMs,
		}
	}
	return out
}

func isWrapUpNudge(note string) bool {
	low := strings.ToLower(strings.TrimSpace(note))
	if low == "" {
		return false
	}
	return containsAnyKeyword(low,
		"[wrap_up]",
		"直接给结论",
		"直接结论",
		"给出结论",
		"总结结论",
		"现在总结",
		"先给结论",
		"不用再查",
		"wrap up",
		"give conclusion",
		"final answer now",
		"summarize now",
		"answer now",
		"stop digging",
	)
}
