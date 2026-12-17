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

	"github.com/overkazaf/cap/internal/intel"
)

const (
	// 4 Expert Specialist Roles forming the complete Static -> Dynamic -> Algorithm/Parity -> Deployable Gateway lifecycle.
	SwarmRoleStatic  = "static-analyst"
	SwarmRoleDynamic = "dynamic-debugger"
	SwarmRoleAlgo    = "algo-restorer"
	SwarmRoleDeploy  = "service-deployer"

	// Swarm execution modes.
	SwarmExecAdaptive   = "adaptive"   // Default: evidence-driven dependency DAG & precondition gates; runs concurrent only when preconditions are satisfied
	SwarmExecStaged     = "staged"     // Strict sequential 4-phase dependency waterfall with precondition gates (Static -> Dynamic -> Algo -> Deploy)
	SwarmExecConcurrent = "concurrent" // Explicit opt-in override: bypass dependency gates and run all selected roles concurrently up to MaxConcurrency
	SwarmExecOneShot    = "oneshot"    // One-Shot Pure-Static + Verification Reverse mode (community intel scout -> pure static -> clean-room verification tests -> deploy)

	// Swarm session lifecycle statuses.
	SwarmStatusIdle         = "idle"
	SwarmStatusRunning      = "running"
	SwarmStatusSynthesizing = "synthesizing"
	SwarmStatusPaused       = "paused"
	SwarmStatusCompleted    = "completed"
	SwarmStatusCancelled    = "cancelled"
	SwarmStatusError        = "error"

	// Per-lane lifecycle statuses.
	SwarmLaneStatusPending     = "pending"
	SwarmLaneStatusWaitingDeps = "waiting_deps"
	SwarmLaneStatusBlockedDeps = "blocked_deps"
	SwarmLaneStatusRunning     = "running"
	SwarmLaneStatusCompleted   = "completed"
	SwarmLaneStatusPaused      = "paused"
	SwarmLaneStatusError       = "error"
	SwarmLaneStatusCancelled   = "cancelled"

	// Live event phases emitted during RunSwarm.
	SwarmEventStarted           = "started"
	SwarmEventScheduleDecision  = "schedule_decision"
	SwarmEventAgentStarted      = "agent_started"
	SwarmEventAgentThinking     = "agent_thinking"
	SwarmEventAgentToolStart    = "agent_tool_start"
	SwarmEventAgentToolDone     = "agent_tool_done"
	SwarmEventBlackboardAdded   = "blackboard_added"
	SwarmEventBlackboardUpdated = "blackboard_updated"
	SwarmEventAgentDone         = "agent_done"
	SwarmEventSynthesizing      = "synthesizing"
	SwarmEventRoundStarted      = "round_started"
	SwarmEventCompacted         = "compacted"
	SwarmEventRetrying          = "retrying"
	SwarmEventMilestoneUpdated  = "milestone_updated"
	SwarmEventSteeringInjected  = "steering_injected"
	SwarmEventCompleted         = "completed"
	SwarmEventPaused            = "paused"
	SwarmEventCancelled         = "cancelled"
	SwarmEventError             = "error"

	// SwarmRoundsUnlimited runs multi-round supervisor convergence until verified
	// convergence, plateau guard, or cancellation.
	SwarmRoundsUnlimited = -1

	// 5-Stage Canonical Milestone keys.
	SwarmMilestoneStaticMapped    = "static_mapped"
	SwarmMilestoneDynamicCaptured = "dynamic_captured"
	SwarmMilestoneAlgoReproduced  = "algo_reproduced"
	SwarmMilestoneParityVerified  = "parity_verified"
	SwarmMilestoneServiceDeployed = "service_deployed"

	// Milestone lifecycle values.
	MilestoneStatusPending  = "pending"
	MilestoneStatusRunning  = "running"
	MilestoneStatusVerified = "verified"
	MilestoneStatusGap      = "gap"

	// Usage ledger kind emitted by the multi-agent RE swarm orchestrator.
	UsageKindSwarm = "swarm"

	defaultSwarmMaxConcurrency       = 4
	minSwarmMaxConcurrency           = 1
	maxSwarmMaxConcurrency           = 6
	defaultSwarmMaxSteps             = 12
	minSwarmMaxSteps                 = 1
	maxSwarmMaxSteps                 = maxAgentMaxSteps
	maxSwarmBlackboardEntries        = 200
	maxSwarmBlackboardInPrompt       = 48
	maxSwarmContextBytes             = 24 * 1024
	maxSwarmPromptStepBytes          = 8192
	maxSwarmWorkingMemoryPromptBytes = 10000
	maxSwarmJSONRepairTurns          = 2
	maxSwarmZeroProgressRounds       = 2
	maxSwarmRoleTaskBytes            = 4000

	swarmRoleStoppedReason = "Stopped individually by Master Console"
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

// SwarmBlackboardRevision records one historical snapshot of a Blackboard entry
// captured across reason-validated human revisions.
type SwarmBlackboardRevision struct {
	Revision          int    `json:"revision"`
	Title             string `json:"title"`
	Kind              string `json:"kind"`
	Value             string `json:"value"`
	Evidence          string `json:"evidence,omitempty"`
	Reason            string `json:"reason"`
	ValidationSummary string `json:"validation_summary,omitempty"`
	ValidationScore   int    `json:"validation_score,omitempty"`
	UpdatedBy         string `json:"updated_by"`
	Timestamp         string `json:"timestamp"`
}

// SwarmBlackboardEntry records one structured discovery shared live across all swarm lanes.
type SwarmBlackboardEntry struct {
	ID                string                    `json:"id"`
	Role              string                    `json:"role"`
	Model             string                    `json:"model,omitempty"`
	Phase             int                       `json:"phase"`
	Kind              string                    `json:"kind"` // "symbol" | "endpoint" | "crypto" | "hook" | "parity" | "gateway" | "deploy" | "finding"
	Title             string                    `json:"title"`
	Value             string                    `json:"value"`
	Evidence          string                    `json:"evidence,omitempty"`
	Detail            string                    `json:"detail,omitempty"`
	Source            string                    `json:"source,omitempty"`        // e.g. "operator_frida" | "operator_blackboard"
	ArtifactPath      string                    `json:"artifact_path,omitempty"` // relative workspace path(s)
	Verified          bool                      `json:"verified,omitempty"`
	Timestamp         string                    `json:"timestamp"`
	Revision          int                       `json:"revision,omitempty"`
	UpdatedAt         string                    `json:"updated_at,omitempty"`
	UpdatedBy         string                    `json:"updated_by,omitempty"` // "user" when corrected by user
	UpdateReason      string                    `json:"update_reason,omitempty"`
	ValidationSummary string                    `json:"validation_summary,omitempty"`
	PreviousValue     string                    `json:"previous_value,omitempty"`
	History           []SwarmBlackboardRevision `json:"history,omitempty"`
}

// Clone returns a deep copy of SwarmBlackboardEntry.
func (e SwarmBlackboardEntry) Clone() SwarmBlackboardEntry {
	cp := e
	if e.History != nil {
		cp.History = append([]SwarmBlackboardRevision(nil), e.History...)
	}
	return cp
}

// SwarmAgentLane holds the execution state, reasoning steps, and findings of one specialist role.
type SwarmAgentLane struct {
	Role             string               `json:"role"`
	Phase            int                  `json:"phase"`
	TitleEN          string               `json:"title_en"`
	TitleZH          string               `json:"title_zh"`
	ProfileID        string               `json:"profile_id"`
	ProfileName      string               `json:"profile_name,omitempty"`
	Provider         string               `json:"provider,omitempty"`
	Model            string               `json:"model"`
	AssignedTask     string               `json:"assigned_task,omitempty"`
	Status           string               `json:"status"` // pending | waiting_deps | blocked_deps | running | completed | paused | error | cancelled
	DependsOn        []string             `json:"depends_on,omitempty"`
	GateStatus       string               `json:"gate_status,omitempty"` // ready | waiting | satisfied | blocked
	GateReason       string               `json:"gate_reason,omitempty"`
	Steps            []AgentStep          `json:"steps"`
	Conclusion       string               `json:"conclusion,omitempty"`
	KeyFindings      []string             `json:"key_findings,omitempty"`
	Verdict          string               `json:"verdict,omitempty"` // confirmed | conditional | unproven
	Confidence       float64              `json:"confidence,omitempty"`
	PromptTokens     int                  `json:"prompt_tokens"`
	CompletionTokens int                  `json:"completion_tokens"`
	TotalTokens      int                  `json:"total_tokens"`
	ElapsedMs        int64                `json:"elapsed_ms"`
	Error            string               `json:"error,omitempty"`
	StartedAt        string               `json:"started_at,omitempty"`
	CompletedAt      string               `json:"completed_at,omitempty"`
	CompactionCount  int                  `json:"compaction_count,omitempty"`
	WorkingMemory    *WorkingMemory       `json:"working_memory,omitempty"`
	InjectedContext  *SwarmCuratedContext `json:"injected_context,omitempty"`
	RetryCount       int                  `json:"retry_count,omitempty"`
	CurrentRound     int                  `json:"current_round,omitempty"`
}

// Clone returns a deep copy of SwarmAgentLane.
func (l SwarmAgentLane) Clone() SwarmAgentLane {
	cp := l
	if l.DependsOn != nil {
		cp.DependsOn = append([]string(nil), l.DependsOn...)
	}
	cp.Steps = cloneAgentSteps(l.Steps)
	if l.KeyFindings != nil {
		cp.KeyFindings = append([]string(nil), l.KeyFindings...)
	}
	cp.WorkingMemory = l.WorkingMemory.Clone()
	cp.InjectedContext = l.InjectedContext.Clone()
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

// SwarmChatMessage records one human-in-the-loop conversational turn or specialist
// question/blocker persisted on a SwarmSession across resume cycles.
type SwarmChatMessage struct {
	ID            string   `json:"id"`
	Sender        string   `json:"sender"` // "user" | "agent" | "system"
	Role          string   `json:"role,omitempty"`
	TargetRoles   []string `json:"target_roles,omitempty"`
	Content       string   `json:"content"`
	UpdatedAPK    string   `json:"updated_apk,omitempty"`
	UpdatedDevice string   `json:"updated_device,omitempty"`
	Round         int      `json:"round,omitempty"`
	Timestamp     string   `json:"timestamp"`
}

// SwarmPendingQuestion records an active specialist blocker or ask_user prompt
// awaiting operator reply / material swap before selective resume.
type SwarmPendingQuestion struct {
	Role      string `json:"role"`
	Title     string `json:"title,omitempty"`
	Question  string `json:"question"`
	Kind      string `json:"kind"` // "ask_user" | "blocker" | "error"
	Timestamp string `json:"timestamp"`
}

// SwarmSession holds the full persisted state of a case-scoped 4-phase RE swarm.
type SwarmSession struct {
	ID                    string                      `json:"id"`
	CaseID                string                      `json:"case_id"`
	CaseName              string                      `json:"case_name,omitempty"`
	Goal                  string                      `json:"goal"`
	RoleTasks             map[string]string           `json:"role_tasks,omitempty"`
	ExecutionMode         string                      `json:"execution_mode"` // "oneshot" | "adaptive" | "staged" | "concurrent"
	IntelPolicy           *SwarmIntelPolicy           `json:"intel_policy,omitempty"`
	IntelLeads            []intel.IntelItem           `json:"intel_leads,omitempty"`
	ContextImages         []ImageAttachment           `json:"context_images,omitempty"` // metadata-only persisted summary; DataBase64 always stripped on disk
	MaxConcurrency        int                         `json:"max_concurrency"`          // 1..6 (default 4)
	MaxStepsPerAgent      int                         `json:"max_steps_per_agent"`      // 1..200 or -1 (unlimited)
	InfiniteMode          bool                        `json:"infinite_mode,omitempty"`
	CurrentRound          int                         `json:"current_round,omitempty"`
	MaxRounds             int                         `json:"max_rounds,omitempty"`
	CompactionCount       int                         `json:"compaction_count,omitempty"`
	WorkingMemory         *WorkingMemory              `json:"working_memory,omitempty"`
	Milestones            map[string]string           `json:"milestones,omitempty"`
	SteeringHistory       []SwarmSteeringNote         `json:"steering_history,omitempty"`
	Conversation          []SwarmChatMessage          `json:"conversation,omitempty"`
	PendingQuestions      []SwarmPendingQuestion      `json:"pending_questions,omitempty"`
	TargetAPK             string                      `json:"target_apk,omitempty"`
	PackageName           string                      `json:"package_name,omitempty"`
	TargetSO              string                      `json:"target_so,omitempty"`
	DeviceSerial          string                      `json:"device_serial,omitempty"`
	SkillIDs              []string                    `json:"skill_ids,omitempty"`
	SynthesisProfileID    string                      `json:"synthesis_profile_id,omitempty"`
	ReporterEnabled       bool                        `json:"reporter_enabled,omitempty"`
	ReporterIntervalSec   int                         `json:"reporter_interval_sec,omitempty"`
	ReporterProfileID     string                      `json:"reporter_profile_id,omitempty"`
	Status                string                      `json:"status"`
	Lanes                 []SwarmAgentLane            `json:"lanes"`
	Blackboard            []SwarmBlackboardEntry      `json:"blackboard"`
	Hypotheses            []SwarmHypothesis           `json:"hypotheses,omitempty"`
	HandoffHistory        []SwarmContextHandoffRecord `json:"handoff_history,omitempty"`
	LastAudit             *FourDimAuditReport         `json:"last_audit,omitempty"`
	ArchivePath           string                      `json:"archive_path,omitempty"`
	ProgressReports       []SwarmProgressReport       `json:"progress_reports,omitempty"`
	Synthesis             *SwarmSynthesis             `json:"synthesis,omitempty"`
	TotalPromptTokens     int                         `json:"total_prompt_tokens"`
	TotalCompletionTokens int                         `json:"total_completion_tokens"`
	TotalTokens           int                         `json:"total_tokens"`
	ElapsedMs             int64                       `json:"elapsed_ms"`
	LastError             string                      `json:"last_error,omitempty"`
	CreatedAt             string                      `json:"created_at"`
	UpdatedAt             string                      `json:"updated_at"`
}

// Clone returns a deep copy of SwarmSession.
func (s *SwarmSession) Clone() *SwarmSession {
	if s == nil {
		return nil
	}
	cp := *s
	if len(s.RoleTasks) > 0 {
		cp.RoleTasks = make(map[string]string, len(s.RoleTasks))
		for k, v := range s.RoleTasks {
			cp.RoleTasks[k] = v
		}
	}
	if s.SkillIDs != nil {
		cp.SkillIDs = append([]string(nil), s.SkillIDs...)
	}
	cp.IntelPolicy = s.IntelPolicy.Clone()
	cp.IntelLeads = cloneIntelItems(s.IntelLeads)
	cp.ContextImages = StripImageBase64(s.ContextImages)
	cp.WorkingMemory = s.WorkingMemory.Clone()
	cp.Milestones = cloneMilestones(s.Milestones)
	cp.SteeringHistory = cloneSteeringNotes(s.SteeringHistory)
	cp.Conversation = cloneSwarmConversation(s.Conversation)
	cp.PendingQuestions = cloneSwarmPendingQuestions(s.PendingQuestions)
	cp.Lanes = make([]SwarmAgentLane, len(s.Lanes))
	for i, lane := range s.Lanes {
		cp.Lanes[i] = lane.Clone()
	}
	cp.Blackboard = make([]SwarmBlackboardEntry, len(s.Blackboard))
	for i, entry := range s.Blackboard {
		cp.Blackboard[i] = entry.Clone()
	}
	cp.Hypotheses = cloneSwarmHypotheses(s.Hypotheses)
	cp.HandoffHistory = cloneSwarmHandoffHistory(s.HandoffHistory)
	cp.LastAudit = s.LastAudit.Clone()
	cp.ProgressReports = cloneProgressReports(s.ProgressReports)
	cp.Synthesis = s.Synthesis.Clone()
	return &cp
}

// SwarmRunRequest specifies parameters for launching, resuming, or sending a follow-up to a RE swarm.
type SwarmRunRequest struct {
	CaseID              string               `json:"case_id"`
	CaseName            string               `json:"case_name,omitempty"`
	Goal                string               `json:"goal"`
	FollowUp            string               `json:"follow_up,omitempty"`
	TargetRoles         []string             `json:"target_roles,omitempty"`
	CuratedContext      *SwarmCuratedContext `json:"curated_context,omitempty"`
	ExecutionMode       string               `json:"execution_mode,omitempty"` // "oneshot" | "adaptive" (default) | "staged" | "concurrent"
	IntelPolicy         *SwarmIntelPolicy    `json:"intel_policy,omitempty"`
	MaxConcurrency      int                  `json:"max_concurrency,omitempty"`     // 1..6
	MaxStepsPerAgent    int                  `json:"max_steps_per_agent,omitempty"` // 1..200 or -1
	InfiniteMode        bool                 `json:"infinite_mode,omitempty"`
	MaxRounds           int                  `json:"max_rounds,omitempty"` // 0 = auto, <0 = unlimited, >0 = cap
	Roles               []string             `json:"roles,omitempty"`      // subset of 4 roles (defaults to all 4)
	RoleModels          map[string]string    `json:"role_models,omitempty"`
	RoleTasks           map[string]string    `json:"role_tasks,omitempty"`
	SynthesisProfileID  string               `json:"synthesis_profile_id,omitempty"`
	ReporterEnabled     *bool                `json:"reporter_enabled,omitempty"`
	ReporterIntervalSec int                  `json:"reporter_interval_sec,omitempty"`
	ReporterProfileID   string               `json:"reporter_profile_id,omitempty"`
	SkillIDs            []string             `json:"skill_ids,omitempty"`
	TargetPlatform      string               `json:"target_platform,omitempty"`
	PackageID           string               `json:"package_id,omitempty"`
	TargetPath          string               `json:"target_path,omitempty"`
	TargetAPK           string               `json:"target_apk,omitempty"`
	PackageName         string               `json:"package_name,omitempty"`
	TargetSO            string               `json:"target_so,omitempty"`
	DeviceSerial        string               `json:"device_serial,omitempty"`
	CaseContextSummary  string               `json:"case_context_summary,omitempty"`
	ContextImages       []ImageAttachment    `json:"context_images,omitempty"`
	Locale              string               `json:"locale,omitempty"`
	Resume              bool                 `json:"resume,omitempty"`
	UnbindStaleTarget   bool                 `json:"unbind_stale_target,omitempty"`
	CreateFreshCase     bool                 `json:"create_fresh_case,omitempty"`
	FreshCaseName       string               `json:"fresh_case_name,omitempty"`
}

// SwarmEvent reports live progress transitions during RunSwarm.
type SwarmEvent struct {
	SessionID       string                `json:"session_id"`
	CaseID          string                `json:"case_id"`
	Phase           string                `json:"phase"`
	Role            string                `json:"role,omitempty"`
	Model           string                `json:"model,omitempty"`
	StepIndex       int                   `json:"step_index,omitempty"`
	Round           int                   `json:"round,omitempty"`
	Attempt         int                   `json:"attempt,omitempty"`
	CompactionCount int                   `json:"compaction_count,omitempty"`
	Milestone       string                `json:"milestone,omitempty"`
	MilestoneStatus string                `json:"milestone_status,omitempty"`
	Milestones      map[string]string     `json:"milestones,omitempty"`
	WorkingMemory   *WorkingMemory        `json:"working_memory,omitempty"`
	Steering        *SwarmSteeringNote    `json:"steering,omitempty"`
	Message         string                `json:"message,omitempty"`
	Step            *AgentStep            `json:"step,omitempty"`
	Entry           *SwarmBlackboardEntry `json:"entry,omitempty"`
	Report          *SwarmProgressReport  `json:"report,omitempty"`
	Digest          *SwarmExecutiveDigest `json:"digest,omitempty"`
	FixationSignal  *FixationSignal       `json:"fixation_signal,omitempty"`
	Session         *SwarmSession         `json:"session,omitempty"`
	Timestamp       string                `json:"timestamp"`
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
	cancel                 context.CancelFunc
	roleCancels            map[string]context.CancelFunc // protected by SwarmRunner.mu
	cancelledRoles         map[string]bool               // roles stopped individually via CancelRole; protected by SwarmRunner.mu
	session                *SwarmSession
	discard                bool
	checkpointFlushed      bool // set by CancelAll after flushing shutdown checkpoint; protected by SwarmRunner.mu
	finished               bool
	emitMu                 sync.Mutex
	emitFn                 func(SwarmEvent)
	path                   string
	contextImages          []ImageAttachment // sanitized in-memory images for kickoff multimodal turns; never persisted to disk
	steeringMu             sync.Mutex
	steering               []SwarmSteeringNote
	steeringConsumed       map[string]map[string]bool // noteID -> role -> consumed
	reporterMu             sync.Mutex                 // serializes sidecar briefings; never acquired under fileMu or mu
	reporterState          *swarmReporterState
	reporterLocale         string
	reporterProfile        ProviderConfig
	reporterHasProfile     bool
	reporterRunStart       time.Time
	reporterPriorElapsedMs int64
}

func (a *activeSwarmRun) enqueueSteering(note SwarmSteeringNote) {
	if a == nil {
		return
	}
	a.steeringMu.Lock()
	a.steering = append(a.steering, note)
	a.steeringMu.Unlock()
}

func (a *activeSwarmRun) peekSteering() []SwarmSteeringNote {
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

// consumeSteeringForRole returns all newly applicable steering notes for role
// (broadcast notes with empty Role or notes targeting role) that role has not
// yet consumed, along with the IDs of notes consumed so session.SteeringHistory
// can mark them Applied=true.
func (a *activeSwarmRun) consumeSteeringForRole(role string) (messages []string, consumedIDs []string) {
	if a == nil {
		return nil, nil
	}
	normRole := strings.ToLower(strings.TrimSpace(role))
	a.steeringMu.Lock()
	defer a.steeringMu.Unlock()
	if len(a.steering) == 0 {
		return nil, nil
	}
	if a.steeringConsumed == nil {
		a.steeringConsumed = make(map[string]map[string]bool)
	}
	for _, n := range a.steering {
		target := strings.ToLower(strings.TrimSpace(n.Role))
		if target != "" && target != "all" && target != normRole {
			continue
		}
		byRole := a.steeringConsumed[n.ID]
		if byRole == nil {
			byRole = make(map[string]bool)
			a.steeringConsumed[n.ID] = byRole
		}
		if byRole[normRole] {
			continue
		}
		byRole[normRole] = true
		if msg := strings.TrimSpace(n.Message); msg != "" {
			messages = append(messages, msg)
			consumedIDs = append(consumedIDs, n.ID)
		}
	}
	return messages, consumedIDs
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

	// Optional overrides for deterministic unit tests (0 = production defaults).
	retryBaseDelay          time.Duration
	retryMaxDelay           time.Duration
	compactionCharThreshold int
	compactionKeepRecent    int
	reporterTickOverride    time.Duration

	fileMu        sync.Mutex // lock order: always acquire fileMu before mu
	mu            sync.Mutex
	usage         *UsageStore
	skillStore    *SkillStore
	intelSearcher SwarmIntelSearcher
	onUsage       func(UsageRecord)
	active        map[string]*activeSwarmRun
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
	if digestPath, dErr := r.swarmDigestFilePath(cleanID); dErr == nil && digestPath != "" {
		_ = os.Remove(digestPath)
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

// CancelRole cancels a single specialist role lane inside an active swarm run
// for caseID without canceling sibling lanes or the overall swarm session.
// Returns true if the target role was actively running or queued and was stopped.
func (r *SwarmRunner) CancelRole(caseID, role string) bool {
	if r == nil {
		return false
	}
	cleanID := strings.TrimSpace(caseID)
	normRole := canonicalizeSwarmRole(role)
	if cleanID == "" || normRole == "" {
		return false
	}

	var (
		roleCancel   context.CancelFunc
		act          *activeSwarmRun
		emitFn       func(SwarmEvent)
		persistPath  string
		stoppedQueue bool
		sessionID    string
		modelName    string
		stepCount    int
		round        int
	)

	r.mu.Lock()
	cur, ok := r.active[cleanID]
	if !ok || cur == nil || cur.discard || cur.finished {
		r.mu.Unlock()
		return false
	}
	act = cur
	if act.roleCancels != nil {
		if fn, exists := act.roleCancels[normRole]; exists && fn != nil {
			roleCancel = fn
			delete(act.roleCancels, normRole)
			if act.cancelledRoles == nil {
				act.cancelledRoles = make(map[string]bool)
			}
			act.cancelledRoles[normRole] = true
		}
	}
	if roleCancel == nil && act.session != nil {
		// Handle lanes waiting on upstream deps or pending dispatch before their goroutine starts.
		for i := range act.session.Lanes {
			ln := &act.session.Lanes[i]
			if ln.Role != normRole {
				continue
			}
			if ln.Status == SwarmLaneStatusPending || ln.Status == SwarmLaneStatusWaitingDeps {
				ln.Status = SwarmLaneStatusCancelled
				ln.Error = swarmRoleStoppedReason
				ln.Conclusion = swarmRoleStoppedReason
				ln.CompletedAt = time.Now().UTC().Format(time.RFC3339Nano)
				if act.cancelledRoles == nil {
					act.cancelledRoles = make(map[string]bool)
				}
				act.cancelledRoles[normRole] = true
				stoppedQueue = true
				emitFn = act.emitFn
				persistPath = act.path
				sessionID = act.session.ID
				modelName = ln.Model
				stepCount = len(ln.Steps)
				round = act.session.CurrentRound
			}
			break
		}
	}
	r.mu.Unlock()

	if roleCancel != nil {
		roleCancel()
		return true
	}
	if stoppedQueue {
		if persistPath != "" {
			_ = r.persistSession(act, persistPath)
		}
		act.emit(emitFn, SwarmEvent{
			SessionID: sessionID,
			CaseID:    cleanID,
			Phase:     SwarmEventAgentDone,
			Role:      normRole,
			Model:     modelName,
			StepIndex: stepCount,
			Round:     round,
			Message:   fmt.Sprintf("Specialist %s stopped: %s", normRole, swarmRoleStoppedReason),
			Session:   r.snapshotActive(act),
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
		return true
	}
	return false
}

// CancelAll cancels all currently active swarm runs across all cases and
// synchronously flushes a clean resumable "paused" checkpoint for each active
// session to disk before returning so abrupt app shutdown (Cmd+Q / window close)
// never drops in-flight progress, Blackboard findings, WorkingMemory, or
// queued steering notes before background goroutines finish unwinding.
func (r *SwarmRunner) CancelAll() {
	if r == nil {
		return
	}

	type activeEntry struct {
		caseID string
		act    *activeSwarmRun
		cancel context.CancelFunc
	}
	type flushedPayload struct {
		path string
		snap *SwarmSession
	}

	// Lock order strictly matches persistSession: fileMu -> mu (-> steeringMu).
	r.fileMu.Lock()
	r.mu.Lock()
	entries := make([]activeEntry, 0, len(r.active))
	for caseID, act := range r.active {
		if act == nil {
			continue
		}
		entries = append(entries, activeEntry{
			caseID: caseID,
			act:    act,
			cancel: act.cancel,
		})
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	flushes := make([]flushedPayload, 0, len(entries))
	for _, item := range entries {
		act := item.act
		if act == nil || act.discard || act.session == nil {
			continue
		}
		persistPath := act.path
		if persistPath == "" {
			if resolved, err := r.swarmFilePath(item.caseID); err == nil {
				persistPath = resolved
			}
		}
		if persistPath == "" {
			continue
		}
		snap := act.session.Clone()
		mergeUnrecordedSwarmSteeringNotes(snap, act.peekSteering())
		snap.UpdatedAt = now
		if snap.CreatedAt == "" {
			snap.CreatedAt = now
		}
		if !act.reporterRunStart.IsZero() {
			elapsed := act.reporterPriorElapsedMs + time.Since(act.reporterRunStart).Milliseconds()
			if elapsed > snap.ElapsedMs {
				snap.ElapsedMs = elapsed
			}
		}
		recomputeSwarmTotalsLocked(snap)
		normalizeDetachedSwarmStatus(snap)
		act.checkpointFlushed = true
		flushes = append(flushes, flushedPayload{path: persistPath, snap: snap})
	}
	r.mu.Unlock()

	for _, f := range flushes {
		dir := filepath.Dir(f.path)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			continue
		}
		_ = os.Chmod(dir, 0o700)
		f.snap.ContextImages = StripImageBase64(f.snap.ContextImages)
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

// SteerSwarm injects a live mid-flight operator guidance note into the active
// (or persisted paused/idle) swarm session for caseID. Pass role="" or "all"
// to broadcast to every lane, or a specific role ID (e.g. "algo-restorer").
func (r *SwarmRunner) SteerSwarm(caseID, role, message string) bool {
	if r == nil {
		return false
	}
	cleanID := strings.TrimSpace(caseID)
	cleanMsg := strings.TrimSpace(message)
	if cleanID == "" || cleanMsg == "" {
		return false
	}
	cleanRole := strings.ToLower(strings.TrimSpace(role))
	if cleanRole == "all" {
		cleanRole = ""
	}
	path, err := r.swarmFilePath(cleanID)
	if err != nil {
		return false
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)

	r.mu.Lock()
	if act, ok := r.active[cleanID]; ok && act != nil && !act.discard {
		round := 1
		var sessionID string
		if act.session != nil {
			if act.session.CurrentRound > 0 {
				round = act.session.CurrentRound
			}
			sessionID = act.session.ID
		}
		note := SwarmSteeringNote{
			ID:        generateHarnessID("steer"),
			Role:      cleanRole,
			Message:   cleanMsg,
			Round:     round,
			Applied:   false,
			Timestamp: now,
		}
		if act.session != nil {
			act.session.SteeringHistory = append(act.session.SteeringHistory, note)
		}
		act.enqueueSteering(note)
		emitFn := act.emitFn
		persistPath := act.path
		if persistPath == "" {
			persistPath = path
		}
		r.mu.Unlock()

		_ = r.persistSession(act, persistPath)
		snap := r.snapshotActive(act)
		noteCopy := note
		act.emit(emitFn, SwarmEvent{
			SessionID: sessionID,
			CaseID:    cleanID,
			Phase:     SwarmEventSteeringInjected,
			Role:      cleanRole,
			Round:     round,
			Steering:  &noteCopy,
			Message:   "Live steering injected.",
			Session:   snap,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
		return true
	}
	r.mu.Unlock()

	r.fileMu.Lock()
	defer r.fileMu.Unlock()

	sess, exists, loadErr := readSwarmSessionFile(path)
	if loadErr != nil || !exists || sess == nil {
		return false
	}
	round := sess.CurrentRound
	if round < 1 {
		round = 1
	}
	note := SwarmSteeringNote{
		ID:        generateHarnessID("steer"),
		Role:      cleanRole,
		Message:   cleanMsg,
		Round:     round,
		Applied:   false,
		Timestamp: now,
	}
	sess.SteeringHistory = append(sess.SteeringHistory, note)
	sess.UpdatedAt = now
	if sess.CreatedAt == "" {
		sess.CreatedAt = now
	}
	if err := os.MkdirAll(r.swarmDir, 0o700); err != nil {
		return false
	}
	_ = os.Chmod(r.swarmDir, 0o700)
	sess.ContextImages = StripImageBase64(sess.ContextImages)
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
	targetRoleList := normalizeSwarmTargetRoles(req.TargetRoles)
	cfg := r.getConfigSafe()
	curatedCtx := normalizeSwarmCuratedContext(req.CuratedContext, targetRoleList, cfg.RedactSecrets)
	isPreFlightIntelCurated := curatedCtx != nil &&
		strings.EqualFold(strings.TrimSpace(curatedCtx.SourceRole), "external_intel") &&
		!req.Resume && followUp == ""
	if len(targetRoleList) == 0 && curatedCtx != nil && !isPreFlightIntelCurated && len(curatedCtx.TargetRoles) > 0 {
		targetRoleList = append([]string(nil), curatedCtx.TargetRoles...)
	}
	effectiveResume := req.Resume || (curatedCtx != nil && !isPreFlightIntelCurated)
	reqRoleTasks, reqRoleTaskKeys := normalizeSwarmRoleTasksInput(req.RoleTasks, cfg.RedactSecrets)
	if !effectiveResume && followUp == "" && goal == "" && len(targetRoleList) == 0 && len(reqRoleTasks) == 0 {
		return nil, errors.New("goal is required")
	}

	var contextImages []ImageAttachment
	if len(req.ContextImages) > 0 {
		sanitizedImgs, imgErr := SanitizeImageAttachments(req.ContextImages)
		if imgErr != nil {
			return nil, fmt.Errorf("invalid context_images: %w", imgErr)
		}
		contextImages = sanitizedImgs
	}

	// Register active slot early so concurrent launches for the same case are rejected cleanly.
	runCtx, cancel := context.WithCancel(ctx)
	active := &activeSwarmRun{
		cancel:         cancel,
		roleCancels:    make(map[string]context.CancelFunc),
		cancelledRoles: make(map[string]bool),
		emitFn:         emit,
		path:           path,
		contextImages:  contextImages,
	}
	if err := r.registerActiveRun(caseID, active); err != nil {
		cancel()
		return nil, err
	}
	defer r.unregisterActiveRun(caseID, active, cancel)

	// Load existing session when resuming, sending a follow-up, handing off curated
	// upstream context, or dispatching targeted sub-module(s) so other lanes'
	// persisted state is preserved cleanly.
	// Also preserve pre-pinned operator Blackboard entries from an idle shell session
	// created prior to launching the first Swarm run.
	var existing *SwarmSession
	var preSeededBlackboard []SwarmBlackboardEntry
	if effectiveResume || followUp != "" || len(targetRoleList) > 0 {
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
	} else {
		r.fileMu.Lock()
		loaded, exists, loadErr := readSwarmSessionFile(path)
		r.fileMu.Unlock()
		if loadErr == nil && exists && loaded != nil &&
			strings.EqualFold(strings.TrimSpace(loaded.Status), SwarmStatusIdle) &&
			len(loaded.Blackboard) > 0 {
			preSeededBlackboard = make([]SwarmBlackboardEntry, len(loaded.Blackboard))
			for i, entry := range loaded.Blackboard {
				preSeededBlackboard[i] = entry.Clone()
			}
		}
	}

	// Determine effective execution mode & role list.
	effectiveExecMode := normalizeSwarmExecMode(req.ExecutionMode)
	if strings.TrimSpace(req.ExecutionMode) == "" && existing != nil && strings.TrimSpace(existing.ExecutionMode) != "" {
		effectiveExecMode = normalizeSwarmExecMode(existing.ExecutionMode)
	}
	requestedRoles := req.Roles
	if len(requestedRoles) == 0 && existing != nil && len(existing.Lanes) > 0 {
		requestedRoles = make([]string, 0, len(existing.Lanes)+len(targetRoleList)+1)
		for _, lane := range existing.Lanes {
			requestedRoles = append(requestedRoles, lane.Role)
		}
		requestedRoles = append(requestedRoles, targetRoleList...)
		if curatedCtx != nil && len(targetRoleList) == 0 {
			requestedRoles = append(requestedRoles, recommendedDownstreamRoles(curatedCtx.SourceRole)...)
		}
	} else if len(requestedRoles) == 0 && effectiveExecMode == SwarmExecOneShot {
		// One-Shot defaults to pure static + clean-room verification tests (no physical device needed).
		requestedRoles = DefaultOneShotRoles(false)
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

	reporterEnabled := resolveReporterEnabled(req.ReporterEnabled, existing)
	reporterIntervalSec := normalizeSwarmReporterIntervalSec(req.ReporterIntervalSec)
	if req.ReporterIntervalSec <= 0 && existing != nil && existing.ReporterIntervalSec > 0 {
		reporterIntervalSec = normalizeSwarmReporterIntervalSec(existing.ReporterIntervalSec)
	}
	reporterOverride := strings.TrimSpace(req.ReporterProfileID)
	if reporterOverride == "" && existing != nil && strings.TrimSpace(existing.ReporterProfileID) != "" {
		if _, pErr := r.resolveSingleProfile(existing.ReporterProfileID); pErr == nil {
			reporterOverride = strings.TrimSpace(existing.ReporterProfileID)
		}
	}
	reporterProfile, hasReporterProfile := r.resolveReporterProfile(reporterOverride, synthProfile)

	now := time.Now().UTC().Format(time.RFC3339Nano)
	locale := NormalizeLocale(req.Locale)
	runStart := time.Now()
	priorElapsedMs := int64(0)

	targetRoleSet := make(map[string]bool, len(targetRoleList))
	for _, tr := range targetRoleList {
		targetRoleSet[tr] = true
	}

	updatedAPK := ""
	updatedDevice := ""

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
		if req.InfiniteMode {
			session.InfiniteMode = true
		}
		if req.MaxRounds != 0 {
			session.MaxRounds = normalizeSwarmMaxRounds(req.MaxRounds, session.InfiniteMode)
		} else {
			session.MaxRounds = normalizeSwarmMaxRounds(session.MaxRounds, session.InfiniteMode)
		}
		if session.CurrentRound < 1 {
			session.CurrentRound = 1
		}
		session.Milestones = cloneMilestones(session.Milestones)

		prevAPK := strings.TrimSpace(session.TargetAPK)
		prevDevice := strings.TrimSpace(session.DeviceSerial)
		if reqAPK := strings.TrimSpace(req.TargetAPK); reqAPK != "" {
			if reqAPK != prevAPK {
				updatedAPK = reqAPK
			}
			session.TargetAPK = reqAPK
		}
		if strings.TrimSpace(req.PackageName) != "" {
			session.PackageName = strings.TrimSpace(req.PackageName)
		}
		if strings.TrimSpace(req.TargetSO) != "" {
			session.TargetSO = strings.TrimSpace(req.TargetSO)
		}
		if reqDevice := strings.TrimSpace(req.DeviceSerial); reqDevice != "" {
			if reqDevice != prevDevice {
				updatedDevice = reqDevice
			}
			session.DeviceSerial = reqDevice
		}
		if len(req.SkillIDs) > 0 {
			session.SkillIDs = dedupeStrings(req.SkillIDs)
		}
		session.SynthesisProfileID = synthProfile.ID
		session.ReporterEnabled = reporterEnabled
		session.ReporterIntervalSec = reporterIntervalSec
		if hasReporterProfile {
			session.ReporterProfileID = reporterProfile.ID
		} else {
			session.ReporterProfileID = reporterOverride
		}
		if session.ID == "" {
			session.ID = generateHarnessID("swm")
		}
		if session.CreatedAt == "" {
			session.CreatedAt = now
		}
		if session.Blackboard == nil {
			session.Blackboard = []SwarmBlackboardEntry{}
		}
		if session.ProgressReports == nil {
			session.ProgressReports = []SwarmProgressReport{}
		}
		if session.Conversation == nil {
			session.Conversation = []SwarmChatMessage{}
		}
		if session.PendingQuestions == nil {
			session.PendingQuestions = []SwarmPendingQuestion{}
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

		// Record conversational user reply / material swap and clear pending questions for resumed lanes.
		if followUp != "" || updatedAPK != "" || updatedDevice != "" {
			cfg := r.getConfigSafe()
			msgContent := followUp
			if msgContent == "" {
				var parts []string
				if updatedAPK != "" {
					parts = append(parts, fmt.Sprintf("Updated Target APK to %s", updatedAPK))
				}
				if updatedDevice != "" {
					parts = append(parts, fmt.Sprintf("Switched Device Serial to %s", updatedDevice))
				}
				msgContent = strings.Join(parts, "; ")
			}
			if cfg.RedactSecrets {
				msgContent, _ = RedactSecrets(msgContent)
			}
			appendSwarmConversationLocked(session, SwarmChatMessage{
				ID:            generateHarnessID("msg"),
				Sender:        "user",
				TargetRoles:   append([]string(nil), targetRoleList...),
				Content:       msgContent,
				UpdatedAPK:    updatedAPK,
				UpdatedDevice: updatedDevice,
				Round:         session.CurrentRound,
				Timestamp:     now,
			})
		}

		// Clear PendingQuestions for the roles that are about to be resumed.
		rolesToClear := make(map[string]bool)
		if len(targetRoleSet) > 0 {
			for roleName := range targetRoleSet {
				rolesToClear[roleName] = true
			}
		} else if followUp != "" || updatedAPK != "" || updatedDevice != "" {
			for _, ln := range session.Lanes {
				rolesToClear[ln.Role] = true
			}
		} else {
			for _, ln := range session.Lanes {
				if ln.Status != SwarmLaneStatusCompleted || ln.Verdict != HarnessVerdictConfirmed {
					rolesToClear[ln.Role] = true
				}
			}
		}
		if len(rolesToClear) > 0 {
			clearSwarmPendingQuestionsLocked(session, rolesToClear)
		}
	} else {
		effectiveGoal := goal
		if effectiveGoal == "" {
			effectiveGoal = followUp
		}
		if effectiveGoal == "" {
			effectiveGoal = firstSwarmRoleTask(reqRoleTasks)
		}
		if effectiveGoal == "" && curatedCtx != nil {
			if curatedCtx.OperatorNote != "" {
				effectiveGoal = curatedCtx.OperatorNote
			} else if curatedCtx.ConclusionExcerpt != "" {
				effectiveGoal = curatedCtx.ConclusionExcerpt
			} else if curatedCtx.SourceRole != "" {
				effectiveGoal = fmt.Sprintf("Continue downstream analysis using curated context from %s", curatedCtx.SourceRole)
			}
		}
		if effectiveGoal == "" {
			return nil, errors.New("goal is required")
		}
		lanes := make([]SwarmAgentLane, 0, len(roleSpecs))
		for _, spec := range roleSpecs {
			lanes = append(lanes, newPendingSwarmLane(spec, roleProfiles[spec.Role]))
		}
		resolvedReporterProfileID := reporterOverride
		if hasReporterProfile {
			resolvedReporterProfileID = reporterProfile.ID
		}
		initialBB := []SwarmBlackboardEntry{}
		if len(preSeededBlackboard) > 0 {
			initialBB = preSeededBlackboard
		}
		session = &SwarmSession{
			ID:                  generateHarnessID("swm"),
			CaseID:              caseID,
			CaseName:            strings.TrimSpace(req.CaseName),
			Goal:                effectiveGoal,
			ExecutionMode:       normalizeSwarmExecMode(req.ExecutionMode),
			MaxConcurrency:      normalizeSwarmConcurrency(req.MaxConcurrency),
			MaxStepsPerAgent:    normalizeSwarmMaxSteps(req.MaxStepsPerAgent),
			InfiniteMode:        req.InfiniteMode,
			CurrentRound:        1,
			MaxRounds:           normalizeSwarmMaxRounds(req.MaxRounds, req.InfiniteMode),
			Milestones:          defaultSwarmMilestones(),
			Conversation:        []SwarmChatMessage{},
			PendingQuestions:    []SwarmPendingQuestion{},
			TargetAPK:           strings.TrimSpace(req.TargetAPK),
			PackageName:         strings.TrimSpace(req.PackageName),
			TargetSO:            strings.TrimSpace(req.TargetSO),
			DeviceSerial:        strings.TrimSpace(req.DeviceSerial),
			SkillIDs:            dedupeStrings(req.SkillIDs),
			SynthesisProfileID:  synthProfile.ID,
			ReporterEnabled:     reporterEnabled,
			ReporterIntervalSec: reporterIntervalSec,
			ReporterProfileID:   resolvedReporterProfileID,
			Status:              SwarmStatusRunning,
			Lanes:               lanes,
			Blackboard:          initialBB,
			ProgressReports:     []SwarmProgressReport{},
			CreatedAt:           now,
			UpdatedAt:           now,
		}
	}

	// Merge normalized per-module RoleTasks into session.RoleTasks and each lane's AssignedTask.
	applySwarmRoleTasks(session, reqRoleTasks, reqRoleTaskKeys)

	// Resolve and persist effective per-stage external intel policy.
	session.IntelPolicy = ResolveEffectiveSwarmIntelPolicy(req, existing)

	// Persist ONLY metadata (never raw base64) for attached visual reference screenshots.
	if len(contextImages) > 0 {
		session.ContextImages = StripImageBase64(contextImages)
	} else if len(session.ContextImages) > 0 {
		session.ContextImages = StripImageBase64(session.ContextImages)
	}

	// Attach operator-curated upstream context onto targeted/downstream lanes and
	// append a bounded audit record to session.HandoffHistory.
	curatedTargetSet := make(map[string]bool)
	if curatedCtx != nil {
		curatedTargets := resolveCuratedTargetRoles(curatedCtx, targetRoleList, session.Lanes)
		for _, rName := range curatedTargets {
			curatedTargetSet[rName] = true
		}
		curatedCtx.TargetRoles = append([]string(nil), curatedTargets...)
		for i := range session.Lanes {
			if curatedTargetSet[session.Lanes[i].Role] {
				session.Lanes[i].InjectedContext = curatedCtx.Clone()
			}
		}
		if len(curatedTargetSet) > 0 {
			clearSwarmPendingQuestionsLocked(session, curatedTargetSet)
		}
		if len(curatedCtx.SelectedIntel) > 0 {
			session.IntelLeads = mergeUniqueIntelItems(session.IntelLeads, curatedCtx.SelectedIntel)
			recordIntelLeadsToBlackboardLocked(session, curatedCtx.SelectedIntel, maxStage00BlackboardIntelLeads, cfg.RedactSecrets)
		}
		appendSwarmHandoffHistoryLocked(session, SwarmContextHandoffRecord{
			ID:              generateHarnessID("hof"),
			SourceRole:      curatedCtx.SourceRole,
			TargetRoles:     append([]string(nil), curatedTargets...),
			EvidenceCount:   len(curatedCtx.Evidence),
			ArtifactCount:   len(curatedCtx.Artifacts),
			IntelCount:      len(curatedCtx.SelectedIntel),
			StrictGrounding: curatedCtx.StrictGrounding,
			OperatorNote:    curatedCtx.OperatorNote,
			CreatedAt:       curatedCtx.CreatedAt,
		})
	}

	// Enqueue any unapplied persisted steering notes so resumed lanes immediately receive them.
	for _, note := range session.SteeringHistory {
		if !note.Applied && strings.TrimSpace(note.Message) != "" {
			active.enqueueSteering(note)
		}
	}

	session.Status = SwarmStatusRunning
	session.LastError = ""
	recomputeSwarmTotalsLocked(session)

	r.mu.Lock()
	active.session = session
	active.reporterState = newSwarmReporterState(session)
	active.reporterLocale = locale
	active.reporterProfile = reporterProfile
	active.reporterHasProfile = hasReporterProfile
	active.reporterRunStart = runStart
	active.reporterPriorElapsedMs = priorElapsedMs
	r.mu.Unlock()

	if err := r.persistSession(active, path); err != nil {
		return nil, err
	}

	active.emit(emit, SwarmEvent{
		SessionID:  session.ID,
		CaseID:     caseID,
		Phase:      SwarmEventStarted,
		Round:      session.CurrentRound,
		Milestones: cloneMilestones(session.Milestones),
		Message:    fmt.Sprintf("Swarm started (%s mode, %d specialist lane(s), concurrency=%d).", session.ExecutionMode, len(session.Lanes), session.MaxConcurrency),
		Session:    r.snapshotActive(active),
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
	})

	// Pre-Flight Stage 00 Community Intel Scout (non-fatal on offline/error).
	// Runs when intel policy enables auto_scout_first and no leads were pre-seeded.
	r.runPreFlightIntelScout(runCtx, active, path, cfg.RedactSecrets, emit)

	// Resolve skills once for the run.
	activeSkills := r.resolveSwarmSkills(session.SkillIDs)

	roleSpecMap := make(map[string]SwarmRoleSpec, len(roleSpecs))
	for _, spec := range roleSpecs {
		roleSpecMap[spec.Role] = spec
	}

	startRound := session.CurrentRound
	if startRound < 1 {
		startRound = 1
	}
	multiRoundEnabled := session.InfiniteMode || session.MaxRounds > 1 || session.MaxRounds < 0
	consecutiveZeroProgress := 0
	var roundDirectives map[string]string

	// Launch non-blocking sidecar progress reporter goroutine when enabled.
	reporterCtx, reporterCancel := context.WithCancel(runCtx)
	var reporterWG sync.WaitGroup
	var stopReporterOnce sync.Once
	stopReporter := func() {
		stopReporterOnce.Do(func() {
			reporterCancel()
			reporterWG.Wait()
		})
	}
	defer stopReporter()

	if session.ReporterEnabled {
		tickInterval := r.reporterTickInterval(session.ReporterIntervalSec)
		reporterWG.Add(1)
		go func() {
			defer reporterWG.Done()
			r.runSidecarReporterLoop(reporterCtx, active, path, tickInterval, emit)
		}()
	}

	sem := make(chan struct{}, session.MaxConcurrency)
	for round := startRound; ; round++ {
		if runCtx.Err() != nil {
			r.markPendingLanesCancelled(active)
			break
		}

		r.mu.Lock()
		active.session.CurrentRound = round
		bbBefore := len(active.session.Blackboard)
		milestonesBefore := countVerifiedMilestones(active.session.Milestones)
		steeringBefore := len(active.session.SteeringHistory)

		// Decide which lane indices should execute in this round.
		runnable := make([]bool, len(active.session.Lanes))
		hasIncompleteOrUnconfirmed := false
		for i := range active.session.Lanes {
			ln := &active.session.Lanes[i]
			if ln.Status != SwarmLaneStatusCompleted || ln.Verdict != HarnessVerdictConfirmed {
				hasIncompleteOrUnconfirmed = true
				break
			}
		}
		for i := range active.session.Lanes {
			lane := &active.session.Lanes[i]
			if round == startRound {
				if len(targetRoleSet) > 0 {
					runnable[i] = targetRoleSet[lane.Role]
				} else if curatedCtx != nil && existing != nil {
					runnable[i] = curatedTargetSet[lane.Role]
				} else if req.Resume && existing != nil && followUp == "" {
					if hasIncompleteOrUnconfirmed {
						runnable[i] = lane.Status != SwarmLaneStatusCompleted || lane.Verdict != HarnessVerdictConfirmed
					} else if updatedAPK != "" || updatedDevice != "" {
						runnable[i] = true
					} else {
						runnable[i] = false
					}
				} else if followUp != "" {
					runnable[i] = true
				} else {
					runnable[i] = true
				}
			} else {
				if _, wake := roundDirectives[lane.Role]; wake {
					if !active.isRoleCancelledLocked(lane.Role) && (len(targetRoleSet) == 0 || targetRoleSet[lane.Role]) {
						runnable[i] = true
						lane.Status = SwarmLaneStatusPending
						lane.Error = ""
					}
				}
			}
		}
		execMode := active.session.ExecutionMode
		maxConc := active.session.MaxConcurrency
		activeRoleSet := make(map[string]bool, len(active.session.Lanes))
		roundRoleSet := make(map[string]bool, len(active.session.Lanes))
		roundIndices := make([]int, 0, len(active.session.Lanes))
		for i, ln := range active.session.Lanes {
			activeRoleSet[ln.Role] = true
			if runnable[i] {
				roundIndices = append(roundIndices, i)
				roundRoleSet[ln.Role] = true
			}
		}
		r.mu.Unlock()

		if round > startRound || multiRoundEnabled {
			_ = r.persistSession(active, path)
			active.emit(emit, SwarmEvent{
				SessionID:  session.ID,
				CaseID:     caseID,
				Phase:      SwarmEventRoundStarted,
				Round:      round,
				Milestones: cloneMilestones(r.snapshotActive(active).Milestones),
				Message:    fmt.Sprintf("Round #%d started.", round),
				Session:    r.snapshotActive(active),
				Timestamp:  time.Now().UTC().Format(time.RFC3339),
			})
		}

		if len(roundIndices) == 0 {
			break
		}

		if execMode == SwarmExecConcurrent {
			// Explicit concurrent override: bypass dependency gates and launch all selected lanes concurrently up to MaxConcurrency.
			bypassReason := localizedGateText(locale,
				"全并发覆盖模式（跳过前置依赖门控）",
				"Explicit concurrent override (dependency gates bypassed)")
			r.mu.Lock()
			for i := range active.session.Lanes {
				ln := &active.session.Lanes[i]
				ln.DependsOn = DependenciesForRole(ln.Role, activeRoleSet)
				if runnable[i] {
					ln.GateStatus = SwarmGateSatisfied
					ln.GateReason = bypassReason
				}
			}
			r.mu.Unlock()

			var wg sync.WaitGroup
			for _, laneIdx := range roundIndices {
				if runCtx.Err() != nil {
					r.markPendingLanesCancelled(active)
					break
				}
				r.mu.Lock()
				roleName := active.session.Lanes[laneIdx].Role
				if active.isRoleCancelledLocked(roleName) {
					r.mu.Unlock()
					continue
				}
				r.mu.Unlock()
				wg.Add(1)
				go func(idx int, role string) {
					defer wg.Done()
					laneCtx, cleanupLane := r.startLaneContext(runCtx, active, role)
					defer cleanupLane()
					select {
					case sem <- struct{}{}:
						defer func() { <-sem }()
					case <-laneCtx.Done():
						r.handleQueuedLaneCancelled(runCtx, active, path, idx, round, role, emit)
						return
					}
					spec := roleSpecMap[role]
					prof := roleProfiles[role]
					directive := ""
					if roundDirectives != nil {
						directive = roundDirectives[role]
					}
					r.executeLane(runCtx, laneCtx, active, path, idx, round, directive, spec, prof, req, followUp, updatedAPK, updatedDevice, activeSkills, locale, toolProvider, emit)
				}(laneIdx, roleName)
			}
			wg.Wait()
		} else {
			// Adaptive or Staged mode: event-driven dependency DAG & evidence precondition gate scheduler.
			// When explicit TargetRoles are specified, evaluate dependency gates strictly within
			// the targeted subset so single-module dispatch is never blocked by unselected lanes.
			gateRoleSet := activeRoleSet
			if len(targetRoleSet) > 0 {
				gateRoleSet = roundRoleSet
			}
			r.runRoundDAG(
				runCtx, active, path, round, execMode, roundIndices, activeRoleSet, gateRoleSet, maxConc, sem,
				roundDirectives, roleSpecMap, roleProfiles, req, followUp, updatedAPK, updatedDevice,
				activeSkills, locale, toolProvider, emit,
			)
		}

		if runCtx.Err() != nil {
			break
		}

		// Single-round mode preserves exact backward-compatible behavior.
		if !multiRoundEnabled {
			break
		}
		if session.MaxRounds > 0 && round >= session.MaxRounds {
			break
		}

		// Supervisor Convergence Check after round completes.
		snapAfterRound := r.snapshotActive(active)
		// Do not spin useless subsequent rounds when any lane paused for human input or
		// downstream lanes are held awaiting human-in-the-loop materials (e.g. APK/ABI swap).
		if hasPausedOrHumanBlockedLane(snapAfterRound) {
			break
		}
		converged, gapMilestones, nextDirectives := evaluateSwarmConvergence(snapAfterRound, roleSpecs)
		if converged {
			break
		}

		if len(nextDirectives) > 0 {
			r.mu.Lock()
			filtered := make(map[string]string, len(nextDirectives))
			for roleKey, dir := range nextDirectives {
				if active.isRoleCancelledLocked(roleKey) {
					continue
				}
				if len(targetRoleSet) > 0 && !targetRoleSet[roleKey] {
					continue
				}
				filtered[roleKey] = dir
			}
			r.mu.Unlock()
			nextDirectives = filtered
		}

		bbAfter := len(snapAfterRound.Blackboard)
		milestonesAfter := countVerifiedMilestones(snapAfterRound.Milestones)
		steeringAfter := len(snapAfterRound.SteeringHistory)
		if bbAfter <= bbBefore && milestonesAfter <= milestonesBefore && steeringAfter <= steeringBefore {
			consecutiveZeroProgress++
		} else {
			consecutiveZeroProgress = 0
		}

		// Mark unmet milestones as "gap" and notify UI live.
		for _, mKey := range gapMilestones {
			r.updateMilestone(active, path, mKey, MilestoneStatusGap, "", fmt.Sprintf("Milestone %s not yet verified after round #%d.", mKey, round), emit)
		}

		if consecutiveZeroProgress >= maxSwarmZeroProgressRounds {
			break
		}
		if len(nextDirectives) == 0 {
			break
		}
		roundDirectives = nextDirectives
		if session.ReporterEnabled && runCtx.Err() == nil {
			_, _ = r.generateActiveSwarmReport(reporterCtx, active, path, SwarmReportTriggerRoundEnd, emit)
		}
	}

	// Stop the sidecar progress reporter cleanly BEFORE final synthesis or return
	// so no goroutine or progress_report event can leak after RunSwarm exits.
	stopReporter()

	// Handle cancellation cleanly.
	if runCtx.Err() != nil {
		r.mu.Lock()
		for i := range active.session.Lanes {
			st := active.session.Lanes[i].Status
			if st == SwarmLaneStatusPending || st == SwarmLaneStatusWaitingDeps || st == SwarmLaneStatusRunning {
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
	blockedCount := 0
	cancelledCount := 0
	hasAskUserQuestion := false
	for _, pq := range active.session.PendingQuestions {
		if pq.Kind == "ask_user" {
			hasAskUserQuestion = true
			break
		}
	}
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
		case SwarmLaneStatusBlockedDeps:
			blockedCount++
		case SwarmLaneStatusCancelled:
			cancelledCount++
		case SwarmLaneStatusError:
			if firstLaneErr == "" && strings.TrimSpace(lane.Error) != "" {
				firstLaneErr = fmt.Sprintf("%s: %s", lane.Role, lane.Error)
			}
		}
	}
	r.mu.Unlock()

	if usableCount == 0 {
		if cancelledCount > 0 && firstLaneErr == "" {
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
				Message:   "All active specialist lanes were stopped.",
				Session:   snap,
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			})
			return snap, nil
		}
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
	synthesis, synthCancelled := r.synthesizeSwarm(runCtx, snapForSynth, synthProfile, locale, active.contextImages)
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
	if pausedCount > 0 || (blockedCount > 0 && hasAskUserQuestion) {
		finalStatus = SwarmStatusPaused
		finalPhase = SwarmEventPaused
		if blockedCount > 0 {
			finalMsg = fmt.Sprintf("Swarm paused (%d lane(s) awaiting continuation, %d downstream lane(s) held by dependency gates).", pausedCount, blockedCount)
		} else {
			finalMsg = fmt.Sprintf("Swarm paused (%d lane(s) awaiting continuation).", pausedCount)
		}
	} else if blockedCount > 0 {
		finalMsg = fmt.Sprintf("Swarm completed (%d downstream lane(s) held by dependency gates).", blockedCount)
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

	// Automatically archive & run fast deterministic 4D Anti-Narrative-Fixation audit
	// (non-fatal, zero LLM calls) so every completed/paused run is organized under
	// <capDir>/cases/<safeCaseID>/ with manifest.json and 4d_audit_report.json.
	if runCtx.Err() == nil {
		_, _ = r.ArchiveAndVerifyCase(runCtx, caseID, false, locale)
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
	parentCtx context.Context,
	laneCtx context.Context,
	active *activeSwarmRun,
	path string,
	laneIdx int,
	round int,
	roundDirective string,
	spec SwarmRoleSpec,
	profile ProviderConfig,
	req SwarmRunRequest,
	followUp string,
	updatedAPK string,
	updatedDevice string,
	skills []RESkill,
	locale string,
	toolProvider SwarmToolProvider,
	emit func(SwarmEvent),
) {
	cfg := r.getConfigSafe()
	profileSecrets := collectProfileSecrets(profile)
	laneStart := time.Now()
	startedAt := laneStart.UTC().Format(time.RFC3339Nano)
	if round < 1 {
		round = 1
	}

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
	lane.CurrentRound = round
	if lane.StartedAt == "" {
		lane.StartedAt = startedAt
	}
	steps := cloneAgentSteps(lane.Steps)
	laneWM := lane.WorkingMemory.Clone()
	promptTokens := lane.PromptTokens
	completionTokens := lane.CompletionTokens
	priorLaneElapsedMs := lane.ElapsedMs
	r.mu.Unlock()

	followUpStartIdx := len(steps)
	loopGuard := NewToolLoopGuard()
	var loopGuardHint string
	fixationChallenged := false
	var fixationChallengeHint string

	keepRecent := r.compactionKeepRecent
	if keepRecent <= 0 {
		keepRecent = DefaultKeepRecentSteps
	}
	charThreshold := r.compactionCharThreshold
	if charThreshold <= 0 {
		charThreshold = DefaultCompactionCharThreshold
	}

	if mKey := primaryMilestoneForRole(spec.Role); mKey != "" {
		r.updateMilestone(active, path, mKey, MilestoneStatusRunning, spec.Role, fmt.Sprintf("Specialist %s started (round #%d).", spec.Role, round), emit)
	}

	_ = r.persistSession(active, path)
	active.emit(emit, SwarmEvent{
		SessionID: sessionID,
		CaseID:    caseID,
		Phase:     SwarmEventAgentStarted,
		Role:      spec.Role,
		Model:     profile.Model,
		StepIndex: len(steps),
		Round:     round,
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
		ln.CurrentRound = round
		ln.Steps = cloneAgentSteps(steps)
		if laneWM != nil {
			ln.WorkingMemory = laneWM.Clone()
			ln.CompactionCount = laneWM.CompactionCount
		}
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
		if status == SwarmLaneStatusCompleted && verdict == HarnessVerdictConfirmed {
			clearSwarmPendingQuestionsLocked(active.session, map[string]bool{spec.Role: true})
		} else if status == SwarmLaneStatusPaused ||
			status == SwarmLaneStatusError ||
			(status == SwarmLaneStatusCompleted && verdict == HarnessVerdictUnproven && strings.TrimSpace(conclusion) != "") {
			qKind := "blocker"
			qText := strings.TrimSpace(conclusion)
			if status == SwarmLaneStatusPaused {
				qKind = "ask_user"
				if qText == "" {
					qText = strings.TrimSpace(errMsg)
				}
			} else if status == SwarmLaneStatusError {
				qKind = "error"
				qText = strings.TrimSpace(errMsg)
				if qText == "" {
					qText = strings.TrimSpace(conclusion)
				}
			}
			if qText != "" {
				qText = sanitizeAgentOutput(qText, cfg.RedactSecrets, profileSecrets)
				if len(qText) > 500 {
					qText = truncatePrefixUTF8(qText, 500) + "..."
				}
				qTitle := spec.TitleEN
				if NormalizeLocale(locale) == "zh-CN" && spec.TitleZH != "" {
					qTitle = spec.TitleZH
				}
				upsertSwarmPendingQuestionLocked(active.session, SwarmPendingQuestion{
					Role:      spec.Role,
					Title:     qTitle,
					Question:  qText,
					Kind:      qKind,
					Timestamp: completedAt,
				})
				appendSwarmConversationLocked(active.session, SwarmChatMessage{
					ID:        generateHarnessID("msg"),
					Sender:    "agent",
					Role:      spec.Role,
					Content:   qText,
					Round:     round,
					Timestamp: completedAt,
				})
			}
		}
		recomputeSwarmTotalsLocked(active.session)
		r.mu.Unlock()

		if status == SwarmLaneStatusCompleted && verdict == HarnessVerdictConfirmed {
			if mKey := confirmedMilestoneForRole(spec.Role); mKey != "" {
				r.updateMilestone(active, path, mKey, MilestoneStatusVerified, spec.Role, fmt.Sprintf("Specialist %s confirmed milestone %s.", spec.Role, mKey), emit)
			}
		}

		_ = r.persistSession(active, path)
		msg := fmt.Sprintf("Specialist %s finished (%s)", spec.Role, status)
		if errMsg != "" {
			if status == SwarmLaneStatusCancelled {
				msg = fmt.Sprintf("Specialist %s stopped: %s", spec.Role, errMsg)
			} else {
				msg = fmt.Sprintf("Specialist %s failed: %s", spec.Role, errMsg)
			}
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
			Round:     round,
			Message:   msg,
			Step:      stepCopy,
			Session:   r.snapshotActive(active),
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
	}

	finishLaneCancelled := func(lastStep *AgentStep) {
		if parentCtx.Err() == nil {
			finishLane(SwarmLaneStatusCancelled, swarmRoleStoppedReason, nil, "", 0, swarmRoleStoppedReason, lastStep)
			return
		}
		finishLane(SwarmLaneStatusCancelled, "", nil, "", 0, "", lastStep)
	}

	stepBudget := maxSteps
	for iter := 0; stepBudget < 0 || iter < stepBudget; iter++ {
		if laneCtx.Err() != nil {
			finishLaneCancelled(nil)
			return
		}

		// 1. Automatic Per-Lane Rolling Context Compaction.
		compactedUpTo := 0
		if laneWM != nil {
			compactedUpTo = laneWM.CompactedUpToStep
		}
		if NeedsCompaction(steps, compactedUpTo, keepRecent, charThreshold) {
			newMem, _, cPromptTok, cCompTok, didCompact := CompactStepsWithLLM(
				laneCtx, r.client, profile, laneWM, steps, keepRecent, locale, cfg.RedactSecrets,
			)
			if laneCtx.Err() != nil {
				finishLaneCancelled(nil)
				return
			}
			if didCompact && newMem != nil {
				laneWM = newMem
				promptTokens += cPromptTok
				completionTokens += cCompTok
				if cPromptTok > 0 || cCompTok > 0 {
					r.recordUsage(UsageRecord{
						Kind:             UsageKindSwarm,
						ProfileID:        profile.ID,
						Provider:         profile.Provider,
						Model:            profile.Model,
						CaseID:           caseID,
						Scope:            spec.Role,
						Label:            fmt.Sprintf("swarm %s compaction #%d", spec.Role, laneWM.CompactionCount),
						PromptTokens:     cPromptTok,
						CompletionTokens: cCompTok,
						TotalTokens:      cPromptTok + cCompTok,
						Success:          true,
					})
				}

				r.mu.Lock()
				ln := &active.session.Lanes[laneIdx]
				ln.WorkingMemory = laneWM.Clone()
				ln.CompactionCount = laneWM.CompactionCount
				ln.PromptTokens = promptTokens
				ln.CompletionTokens = completionTokens
				ln.TotalTokens = promptTokens + completionTokens
				if active.session.WorkingMemory == nil {
					active.session.WorkingMemory = &WorkingMemory{}
				}
				active.session.WorkingMemory.Merge(laneWM)
				active.session.CompactionCount++
				active.session.WorkingMemory.CompactionCount = active.session.CompactionCount
				sessCompactions := active.session.CompactionCount
				recomputeSwarmTotalsLocked(active.session)
				r.mu.Unlock()

				_ = r.persistSession(active, path)
				active.emit(emit, SwarmEvent{
					SessionID:       sessionID,
					CaseID:          caseID,
					Phase:           SwarmEventCompacted,
					Role:            spec.Role,
					Model:           profile.Model,
					StepIndex:       len(steps),
					Round:           round,
					CompactionCount: sessCompactions,
					WorkingMemory:   laneWM.Clone(),
					Message:         fmt.Sprintf("Context auto-compacted (#%d, up to step #%d).", sessCompactions, laneWM.CompactedUpToStep),
					Session:         r.snapshotActive(active),
					Timestamp:       time.Now().UTC().Format(time.RFC3339),
				})
			}
		}

		// 2. Drain live mid-flight steering notes targeting this lane (or broadcast).
		steeringMsgs, consumedIDs := active.consumeSteeringForRole(spec.Role)
		if len(consumedIDs) > 0 {
			r.markSteeringApplied(active, path, consumedIDs)
		}

		stepIdx := len(steps) + 1
		stepStart := time.Now()
		currentHint := loopGuardHint
		loopGuardHint = ""
		currentFixationHint := fixationChallengeHint
		fixationChallengeHint = ""

		// Capture live Blackboard + peer lane summaries before each LLM turn.
		sessSnap := r.snapshotActive(active)
		userPrompt := buildSwarmLaneUserPromptWithChallenge(
			sessSnap, spec, req.CaseContextSummary, laneWM, steps,
			followUp, followUpStartIdx, updatedAPK, updatedDevice, round, roundDirective,
			steeringMsgs, currentHint, currentFixationHint, iter+1, stepBudget, cfg.RedactSecrets,
		)

		// Emit agent_thinking BEFORE the LLM call so the UI immediately reflects live reasoning.
		active.emit(emit, SwarmEvent{
			SessionID: sessionID,
			CaseID:    caseID,
			Phase:     SwarmEventAgentThinking,
			Role:      spec.Role,
			Model:     profile.Model,
			StepIndex: stepIdx,
			Round:     round,
			Message:   fmt.Sprintf("Step %d: thinking...", stepIdx),
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})

		retryPolicy := RetryPolicy{
			MaxRetries:    4,
			BaseDelay:     r.retryBaseDelay,
			MaxDelay:      r.retryMaxDelay,
			MinTimeoutSec: DefaultResilientAgentTimeoutSec,
			OnRetry: func(attempt int, statusCode int, reason string, wait time.Duration) {
				r.mu.Lock()
				if active.session != nil && laneIdx >= 0 && laneIdx < len(active.session.Lanes) {
					active.session.Lanes[laneIdx].RetryCount++
				}
				r.mu.Unlock()
				retryMsg := fmt.Sprintf("Transient provider retry #%d", attempt)
				if statusCode > 0 {
					retryMsg = fmt.Sprintf("Transient provider retry #%d (HTTP %d, backoff %s): %s", attempt, statusCode, wait.Round(time.Millisecond), reason)
				} else if reason != "" {
					retryMsg = fmt.Sprintf("Transient provider retry #%d (backoff %s): %s", attempt, wait.Round(time.Millisecond), reason)
				}
				active.emit(emit, SwarmEvent{
					SessionID: sessionID,
					CaseID:    caseID,
					Phase:     SwarmEventRetrying,
					Role:      spec.Role,
					Model:     profile.Model,
					StepIndex: stepIdx,
					Round:     round,
					Attempt:   attempt,
					Message:   retryMsg,
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				})
			},
		}

		turnProfile := effectiveSwarmTurnProfile(profile, 0)
		llmStart := time.Now()
		var comp *CompletionResponse
		var err error
		if iter == 0 && (round == 1 || len(steps) == 0) && len(active.contextImages) > 0 &&
			(spec.Role == SwarmRoleStatic || spec.Role == SwarmRoleDynamic || laneIdx == 0) {
			comp, err = r.client.CompleteResilientWithImages(laneCtx, turnProfile, systemPrompt, userPrompt, active.contextImages, retryPolicy)
		} else {
			comp, err = r.client.CompleteResilient(laneCtx, turnProfile, systemPrompt, userPrompt, retryPolicy)
		}
		llmLatencyMs := time.Since(llmStart).Milliseconds()

		if laneCtx.Err() != nil {
			finishLaneCancelled(nil)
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

		// 3. Strict JSON parsing with up to 2 Self-Healing Repair Turns on malformed/truncated output.
		stepPromptTok := comp.PromptTokens
		stepCompTok := comp.CompletionTokens
		combinedRawThinking := comp.Thinking
		lastRawContent := comp.Content
		decision, parsedOK := parseSwarmAgentDecisionStrict(lastRawContent)
		if !parsedOK {
			for repairTurn := 1; repairTurn <= maxSwarmJSONRepairTurns; repairTurn++ {
				if laneCtx.Err() != nil {
					break
				}
				active.emit(emit, SwarmEvent{
					SessionID: sessionID,
					CaseID:    caseID,
					Phase:     SwarmEventRetrying,
					Role:      spec.Role,
					Model:     profile.Model,
					StepIndex: stepIdx,
					Round:     round,
					Attempt:   repairTurn,
					Message:   fmt.Sprintf("Repairing malformed/truncated JSON decision (attempt #%d/%d)", repairTurn, maxSwarmJSONRepairTurns),
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				})
				repairProfile := effectiveSwarmTurnProfile(profile, repairTurn)
				repairPrompt := userPrompt + "\n\n" + BuildJSONRepairPrompt(lastRawContent, locale) +
					"\nKeep reasoning ultra-brief (<=3 sentences) so the JSON object is never truncated, and output ONLY the complete valid JSON object."
				repairStart := time.Now()
				repairComp, repairErr := r.client.CompleteResilient(laneCtx, repairProfile, systemPrompt, repairPrompt, retryPolicy)
				llmLatencyMs += time.Since(repairStart).Milliseconds()
				if laneCtx.Err() != nil {
					finishLaneCancelled(nil)
					return
				}
				if repairErr != nil {
					break
				}
				stepPromptTok += repairComp.PromptTokens
				stepCompTok += repairComp.CompletionTokens
				if repairComp.Thinking != "" {
					combinedRawThinking = combineThinking(combinedRawThinking, repairComp.Thinking)
				}
				lastRawContent = repairComp.Content
				if d, ok := parseSwarmAgentDecisionStrict(lastRawContent); ok {
					decision = d
					parsedOK = true
					break
				}
			}
		}
		if !parsedOK {
			decision = parseSwarmAgentDecision(lastRawContent)
		}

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
			PromptTokens:     stepPromptTok,
			CompletionTokens: stepCompTok,
			TotalTokens:      stepPromptTok + stepCompTok,
			LatencyMs:        llmLatencyMs,
			Success:          true,
		})

		promptTokens += stepPromptTok
		completionTokens += stepCompTok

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
			PromptTokens:     stepPromptTok,
			CompletionTokens: stepCompTok,
		}

		// Merge any explicit falsifiable hypotheses from this turn into the session ledger.
		if len(decision.Hypotheses) > 0 {
			r.mergeLaneHypotheses(active, path, spec, decision.Hypotheses, cfg.RedactSecrets, profileSecrets)
		}

		if decision.Action == "finish" || decision.Action == "ask_user" {
			summary := strings.TrimSpace(decision.Summary)
			if summary == "" {
				summary = strings.TrimSpace(decision.Plan)
			}
			if summary == "" {
				summary = strings.TrimSpace(lastRawContent)
			}
			summary = sanitizeAgentOutput(summary, cfg.RedactSecrets, profileSecrets)

			verdict := normalizeVerdict(decision.Verdict, summary)
			confidence := normalizeConfidence(decision.Confidence, verdict)

			// Runtime Narrative Fixation Watchdog (max 1 metacognitive backtrack challenge per lane):
			// Intercept premature high-confidence "confirmed" finishes right after unaddressed
			// tool/parity errors OR without running any required verification tool for this phase.
			if decision.Action == "finish" && parsedOK && !fixationChallenged && (stepBudget < 0 || iter+1 < stepBudget) {
				if sig, challenge := evaluateRuntimeFixationChallenge(
					spec, toolMap, steps, r.snapshotActive(active), laneWM, verdict, confidence, locale,
				); sig != nil {
					fixationChallenged = true
					fixationChallengeHint = challenge
					r.syncLaneStepsLocked(active, laneIdx, steps, promptTokens, completionTokens)
					_ = r.persistSession(active, path)
					sigCopy := *sig
					active.emit(emit, SwarmEvent{
						SessionID:      sessionID,
						CaseID:         caseID,
						Phase:          SwarmEventFixationAlert,
						Role:           spec.Role,
						Model:          profile.Model,
						StepIndex:      stepIdx,
						Round:          round,
						Message:        sig.Detail,
						FixationSignal: &sigCopy,
						Session:        r.snapshotActive(active),
						Timestamp:      time.Now().UTC().Format(time.RFC3339),
					})
					continue
				}
			}

			// Publish any explicit Blackboard entries after watchdog approval so
			// challenged premature finishes never prematurely flip milestones.
			if len(decision.Blackboard) > 0 {
				r.publishBlackboardEntries(active, path, spec, profile.Model, decision.Blackboard, cfg.RedactSecrets, profileSecrets, emit)
			}

			step.Status = "done"
			step.Output = summary
			step.DurationMs = time.Since(stepStart).Milliseconds()
			steps = append(steps, step)

			findings := sanitizeFindings(decision.KeyFindings, summary, cfg.RedactSecrets, profileSecrets)

			// Automatically publish completed key_findings to the shared Blackboard
			// only when the specialist decision parsed cleanly as structured JSON
			// and finished with non-unproven evidence (avoid polluting Blackboard
			// or falsely verifying milestones from truncated raw JSON or ask_user blockers).
			if parsedOK && decision.Action == "finish" && verdict != HarnessVerdictUnproven && len(findings) > 0 {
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

		// Publish any explicit Blackboard entries immediately on tool steps so peer lanes observe them live!
		if len(decision.Blackboard) > 0 {
			r.publishBlackboardEntries(active, path, spec, profile.Model, decision.Blackboard, cfg.RedactSecrets, profileSecrets, emit)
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
				if stuck, hint := loopGuard.Record(step.Tool, step.ToolArgs, true, step.Error); stuck {
					loopGuardHint = hint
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
					Round:     round,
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
			Round:     round,
			Message:   fmt.Sprintf("Running tool %s", step.Tool),
			Step:      stepPtr(step.Clone()),
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})

		toolOut, toolErr := invokeAgentTool(laneCtx, execTool, AgentToolCall{
			Tool: step.Tool,
			Args: cloneAnyMap(step.ToolArgs),
		})
		step.DurationMs = time.Since(stepStart).Milliseconds()

		if laneCtx.Err() != nil {
			step.Status = "skipped"
			step.Error = "cancelled during tool execution"
			steps = append(steps, step)
			finishLaneCancelled(&step)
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
		if stuck, hint := loopGuard.Record(step.Tool, step.ToolArgs, step.Status == "error", step.Error); stuck {
			loopGuardHint = hint
		}
		steps = append(steps, step)

		if step.Status == "done" {
			r.updateMilestonesFromToolSuccess(active, path, spec.Role, step.Tool, step.ToolArgs, cleanOut, emit)
		}

		r.syncLaneStepsLocked(active, laneIdx, steps, promptTokens, completionTokens)
		_ = r.persistSession(active, path)
		active.emit(emit, SwarmEvent{
			SessionID: sessionID,
			CaseID:    caseID,
			Phase:     SwarmEventAgentToolDone,
			Role:      spec.Role,
			Model:     profile.Model,
			StepIndex: step.Index,
			Round:     round,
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
	if verdict != HarnessVerdictUnproven && len(findings) > 0 {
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

func (a *activeSwarmRun) isRoleCancelledLocked(role string) bool {
	if a == nil || len(a.cancelledRoles) == 0 {
		return false
	}
	return a.cancelledRoles[canonicalizeSwarmRole(role)]
}

func (r *SwarmRunner) startLaneContext(parentCtx context.Context, active *activeSwarmRun, role string) (context.Context, func()) {
	laneCtx, laneCancel := context.WithCancel(parentCtx)
	normRole := canonicalizeSwarmRole(role)
	r.mu.Lock()
	alreadyCancelled := false
	if active != nil && normRole != "" {
		if active.isRoleCancelledLocked(normRole) {
			alreadyCancelled = true
		} else {
			if active.roleCancels == nil {
				active.roleCancels = make(map[string]context.CancelFunc)
			}
			active.roleCancels[normRole] = laneCancel
		}
	}
	r.mu.Unlock()
	if alreadyCancelled {
		laneCancel()
	}
	cleanup := func() {
		r.mu.Lock()
		if active != nil && active.roleCancels != nil && normRole != "" {
			delete(active.roleCancels, normRole)
		}
		r.mu.Unlock()
		laneCancel()
	}
	return laneCtx, cleanup
}

func (r *SwarmRunner) handleQueuedLaneCancelled(
	parentCtx context.Context,
	active *activeSwarmRun,
	path string,
	laneIdx int,
	round int,
	role string,
	emit func(SwarmEvent),
) {
	if parentCtx.Err() != nil {
		r.markLaneCancelled(active, laneIdx)
		return
	}
	var sessionID, caseID, modelName string
	var stepCount int
	r.mu.Lock()
	if active != nil && active.session != nil && laneIdx >= 0 && laneIdx < len(active.session.Lanes) {
		ln := &active.session.Lanes[laneIdx]
		st := ln.Status
		if st == SwarmLaneStatusPending || st == SwarmLaneStatusWaitingDeps || st == SwarmLaneStatusRunning {
			ln.Status = SwarmLaneStatusCancelled
			ln.Error = swarmRoleStoppedReason
			ln.Conclusion = swarmRoleStoppedReason
			ln.CompletedAt = time.Now().UTC().Format(time.RFC3339Nano)
		}
		sessionID = active.session.ID
		caseID = active.session.CaseID
		modelName = ln.Model
		stepCount = len(ln.Steps)
	}
	r.mu.Unlock()
	if path != "" {
		_ = r.persistSession(active, path)
	}
	active.emit(emit, SwarmEvent{
		SessionID: sessionID,
		CaseID:    caseID,
		Phase:     SwarmEventAgentDone,
		Role:      role,
		Model:     modelName,
		StepIndex: stepCount,
		Round:     round,
		Message:   fmt.Sprintf("Specialist %s stopped: %s", role, swarmRoleStoppedReason),
		Session:   r.snapshotActive(active),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
}

func (r *SwarmRunner) markLaneCancelled(active *activeSwarmRun, laneIdx int) {
	r.mu.Lock()
	if active != nil && active.session != nil && laneIdx >= 0 && laneIdx < len(active.session.Lanes) {
		st := active.session.Lanes[laneIdx].Status
		if st == SwarmLaneStatusPending || st == SwarmLaneStatusWaitingDeps || st == SwarmLaneStatusRunning {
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
			st := active.session.Lanes[i].Status
			if st == SwarmLaneStatusPending || st == SwarmLaneStatusWaitingDeps {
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
		// Preserve user-corrected entries by blocking agents from re-introducing
		// superseded or deprecated values from prior revisions.
		if strings.EqualFold(strings.TrimSpace(ex.UpdatedBy), "user") || ex.Revision > 0 {
			if prev := strings.TrimSpace(ex.PreviousValue); prev != "" {
				existingKeys[blackboardDedupKey(ex.Kind, ex.Title, prev)] = struct{}{}
			}
			for _, h := range ex.History {
				existingKeys[blackboardDedupKey(h.Kind, h.Title, h.Value)] = struct{}{}
				existingKeys[blackboardDedupKey(ex.Kind, ex.Title, h.Value)] = struct{}{}
				existingKeys[blackboardDedupKey(h.Kind, ex.Title, h.Value)] = struct{}{}
			}
		}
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
		r.updateMilestonesFromBlackboardEntry(active, path, e, emit)
	}
}

func blackboardDedupKey(kind, title, value string) string {
	return strings.ToLower(strings.TrimSpace(kind)) + "|" +
		strings.ToLower(strings.TrimSpace(title)) + "|" +
		strings.ToLower(strings.TrimSpace(value))
}

func normalizeBlackboardKind(rawKind, role, text string) string {
	switch strings.ToLower(strings.TrimSpace(rawKind)) {
	case "symbol", "jni", "func", "function", "rva", "offset", "address", "export":
		return "symbol"
	case "endpoint", "api", "url", "flow", "http", "traffic", "request", "response":
		return "endpoint"
	case "crypto", "cipher", "sign", "signature", "signature_algo", "crypto_key", "key", "iv", "salt", "hash", "hmac", "aes", "algo", "algorithm":
		return "crypto"
	case "hook", "hook_finding", "frida", "frida_script", "script_artifact", "dynamic_finding", "trace", "runtime":
		return "hook"
	case "parity", "verify", "verified", "match", "emulate":
		return "parity"
	case "gateway", "route", "signer":
		return "gateway"
	case "deploy", "deployment", "docker", "openapi":
		return "deploy"
	case "intel", "external_intel", "lead", "reference":
		return "intel"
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

func isReasoningModelName(model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" {
		return false
	}
	for _, marker := range []string{"reasoner", "thinking", "glm-5", "deepseek-r1", "qwq", "o1-", "o3-", "o4-"} {
		if strings.Contains(m, marker) {
			return true
		}
	}
	return m == "o1" || m == "o3" || m == "o4"
}

// effectiveSwarmTurnProfile raises low MaxTokens ceilings for reasoning models
// (whose reasoning_content shares max_tokens with JSON content) and for JSON
// repair turns after truncated output. CompleteResilient automatically steps
// down max_tokens if a provider rejects a larger ceiling with HTTP 400.
func effectiveSwarmTurnProfile(profile ProviderConfig, repairTurn int) ProviderConfig {
	cp := profile.Clone()
	minFloor := 0
	if isReasoningModelName(cp.Model) {
		minFloor = 8192
	}
	if repairTurn == 1 && minFloor < 8192 {
		minFloor = 8192
	} else if repairTurn >= 2 && minFloor < 16384 {
		minFloor = 16384
	}
	if minFloor > 0 && cp.MaxTokens < minFloor {
		cp.MaxTokens = minFloor
	}
	return cp
}

func looksLikeRawJSONFragment(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" {
		return true
	}
	switch t {
	case "{", "}", "[", "]", "},", "],", "```", "```json":
		return true
	}
	if strings.HasPrefix(t, `"`) {
		for _, field := range []string{`"thought"`, `"plan"`, `"action"`, `"tool"`, `"args"`, `"summary"`, `"key_findings"`, `"verdict"`, `"confidence"`, `"blackboard"`, `"hypotheses"`} {
			if strings.HasPrefix(t, field) {
				rest := strings.TrimSpace(strings.TrimPrefix(t, field))
				if rest == "" || strings.HasPrefix(rest, ":") {
					return true
				}
			}
		}
	}
	return false
}

func findingsToBlackboardDrafts(role string, findings []string) []swarmBlackboardDraft {
	drafts := make([]swarmBlackboardDraft, 0, len(findings))
	for _, f := range findings {
		t := strings.TrimSpace(f)
		if t == "" || looksLikeRawJSONFragment(t) {
			continue
		}
		title := t
		if idx := strings.IndexAny(t, ":\n"); idx > 0 && idx <= 80 {
			title = strings.TrimSpace(t[:idx])
		} else if len(title) > 80 {
			title = truncatePrefixUTF8(title, 80)
		}
		if looksLikeRawJSONFragment(title) {
			continue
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
	contextImages []ImageAttachment,
) (*SwarmSynthesis, bool) {
	if ctx.Err() != nil {
		return nil, true
	}

	cfg := r.getConfigSafe()
	profileSecrets := collectProfileSecrets(synthProfile)
	systemPrompt := buildSwarmSynthesisSystemPrompt(locale)
	userPrompt := buildSwarmSynthesisUserPrompt(sessSnap, cfg.RedactSecrets)

	start := time.Now()
	synthRetry := RetryPolicy{
		MaxRetries:    2,
		BaseDelay:     r.retryBaseDelay,
		MaxDelay:      r.retryMaxDelay,
		MinTimeoutSec: DefaultResilientAgentTimeoutSec,
	}
	var (
		comp *CompletionResponse
		err  error
	)
	if len(contextImages) > 0 {
		comp, err = r.client.CompleteResilientWithImages(ctx, effectiveSwarmTurnProfile(synthProfile, 0), systemPrompt, userPrompt, contextImages, synthRetry)
	} else {
		comp, err = r.client.CompleteResilient(ctx, effectiveSwarmTurnProfile(synthProfile, 0), systemPrompt, userPrompt, synthRetry)
	}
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
		case SwarmLaneStatusBlockedDeps:
			reason := strings.TrimSpace(lane.GateReason)
			if reason == "" {
				reason = "upstream preconditions not satisfied"
			}
			out.PhaseProgress[phaseKey] = fmt.Sprintf("blocked_deps: %s", reason)
			out.RemainingGaps = append(out.RemainingGaps, fmt.Sprintf("%s held (blocked_deps): %s", lane.Role, reason))
		case SwarmLaneStatusWaitingDeps:
			reason := strings.TrimSpace(lane.GateReason)
			if reason != "" {
				out.PhaseProgress[phaseKey] = fmt.Sprintf("waiting_deps: %s", reason)
			} else {
				out.PhaseProgress[phaseKey] = "waiting_deps"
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

type swarmHypothesisDraft struct {
	ID                 string   `json:"id,omitempty"`
	Claim              string   `json:"claim"`
	Status             string   `json:"status,omitempty"`
	Confidence         float64  `json:"confidence,omitempty"`
	SupportingEvidence []string `json:"supporting_evidence,omitempty"`
	CounterEvidence    []string `json:"counter_evidence,omitempty"`
	FalsificationTest  string   `json:"falsification_test,omitempty"`
	BacktrackFromID    string   `json:"backtrack_from_id,omitempty"`
}

func (r *SwarmRunner) mergeLaneHypotheses(
	active *activeSwarmRun,
	path string,
	spec SwarmRoleSpec,
	drafts []swarmHypothesisDraft,
	redact bool,
	profileSecrets []string,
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
			t, _ = RedactSecrets(t)
		} else {
			t = RedactLiteralSecrets(t, profileSecrets...)
		}
		if maxBytes > 0 && len(t) > maxBytes {
			t = truncatePrefixUTF8(t, maxBytes) + "..."
		}
		return t
	}
	cleanList := func(in []string) []string {
		var out []string
		for _, item := range in {
			if c := cleanField(item, 240); c != "" {
				out = append(out, c)
			}
		}
		return mergeUniqueStrings(nil, out)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	changed := false

	r.mu.Lock()
	if active.session == nil {
		r.mu.Unlock()
		return
	}
	idxByKey := make(map[string]int, len(active.session.Hypotheses))
	for i, h := range active.session.Hypotheses {
		idxByKey[strings.ToLower(h.Role)+"|"+strings.ToLower(strings.TrimSpace(h.Claim))] = i
	}
	for _, d := range drafts {
		claim := cleanField(d.Claim, 260)
		if claim == "" {
			continue
		}
		status := normalizeHypothesisStatus(d.Status)
		conf := d.Confidence
		if conf < 0 {
			conf = 0
		} else if conf > 1 {
			conf = 1
		}
		sup := cleanList(d.SupportingEvidence)
		cnt := cleanList(d.CounterEvidence)
		ftest := cleanField(d.FalsificationTest, 220)
		btID := cleanField(d.BacktrackFromID, 64)

		key := strings.ToLower(spec.Role) + "|" + strings.ToLower(claim)
		if idx, exists := idxByKey[key]; exists {
			cur := &active.session.Hypotheses[idx]
			cur.Status = status
			if conf > 0 || status == HypothesisStatusFalsified {
				cur.Confidence = conf
			}
			cur.SupportingEvidence = mergeUniqueStrings(cur.SupportingEvidence, sup)
			cur.CounterEvidence = mergeUniqueStrings(cur.CounterEvidence, cnt)
			if ftest != "" {
				cur.FalsificationTest = ftest
			}
			if btID != "" {
				cur.BacktrackFromID = btID
			}
			cur.UpdatedAt = now
			changed = true
			continue
		}
		if len(active.session.Hypotheses) >= maxPersistedHypotheses {
			break
		}
		id := cleanField(d.ID, 64)
		if id == "" {
			id = generateHarnessID("hyp")
		}
		active.session.Hypotheses = append(active.session.Hypotheses, SwarmHypothesis{
			ID:                 id,
			Phase:              spec.Phase,
			Role:               spec.Role,
			Claim:              claim,
			Status:             status,
			Confidence:         conf,
			SupportingEvidence: sup,
			CounterEvidence:    cnt,
			FalsificationTest:  ftest,
			BacktrackFromID:    btID,
			CreatedAt:          now,
			UpdatedAt:          now,
		})
		idxByKey[key] = len(active.session.Hypotheses) - 1
		changed = true
	}
	r.mu.Unlock()

	if changed {
		_ = r.persistSession(active, path)
	}
}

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
	Hypotheses  []swarmHypothesisDraft `json:"hypotheses,omitempty"`
}

func parseSwarmAgentDecisionFromJSON(cand string) (swarmAgentDecision, bool) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal([]byte(cand), &probe); err != nil || len(probe) == 0 {
		return swarmAgentDecision{}, false
	}
	recognized := false
	for _, k := range []string{"action", "tool", "thought", "plan", "summary", "key_findings", "verdict", "blackboard", "hypotheses"} {
		if _, ok := probe[k]; ok {
			recognized = true
			break
		}
	}
	if !recognized {
		return swarmAgentDecision{}, false
	}

	var d swarmAgentDecision
	if err := json.Unmarshal([]byte(cand), &d); err != nil {
		return swarmAgentDecision{}, false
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
	return d, true
}

func parseSwarmAgentDecisionStrict(raw string) (swarmAgentDecision, bool) {
	cand, ok := ExtractStrictJSONObject(raw)
	if !ok {
		return swarmAgentDecision{}, false
	}
	return parseSwarmAgentDecisionFromJSON(cand)
}

func parseSwarmAgentDecision(raw string) swarmAgentDecision {
	cleaned := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if cleaned == "" {
		return swarmAgentDecision{Action: "finish"}
	}
	if d, ok := parseSwarmAgentDecisionStrict(cleaned); ok {
		return d
	}

	for _, cand := range collectJSONCandidates(cleaned) {
		if d, ok := parseSwarmAgentDecisionFromJSON(cand); ok {
			return d
		}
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
  ],
  "hypotheses": [
    {
      "claim": "explicit falsifiable technical hypothesis (optional array)",
      "status": "proposed | testing | verified | falsified | superseded",
      "confidence": 0.65,
      "supporting_evidence": ["tool observation"],
      "counter_evidence": ["contradiction if falsified"],
      "falsification_test": "concrete tool check that would disprove this claim"
    }
  ]
}

Swarm Coordination Rules:
- Always check the Shared Live Blackboard first so you build directly on peer specialists' discoveries without duplicating work.
- Stay strictly within your assigned phase scope: do NOT perform downstream phases' work (e.g. Phase 1 maps static symbols/constants without deploying; Phase 2 captures/inspects runtime traces and flows without writing algorithm reproduction scripts).
- Emit concrete discoveries into "blackboard" as soon as you find them (even on "tool" steps) so concurrent and downstream lanes can consume them immediately.
- Only invoke tools listed in Available tools with valid arguments, and never repeat an identical failing tool call.
- Anti-Narrative-Fixation & Hypothesis Discipline: treat every unverified interpretation as a falsifiable hypothesis, NEVER a proven fact. When a tool fails, mismatches parity, returns HTTP 401/403, or hits an obfuscation decoy, record the refuted assumption in "hypotheses" with "status": "falsified" and "counter_evidence" and pivot rather than forcing evidence onto an early guess. Never declare "verdict": "confirmed" without hard tool proof for your phase.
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
	laneWM *WorkingMemory,
	steps []AgentStep,
	followUp string,
	followUpStartIdx int,
	updatedAPK string,
	updatedDevice string,
	round int,
	roundDirective string,
	steeringMessages []string,
	loopGuardHint string,
	currentIter int,
	stepBudget int,
	redact bool,
) string {
	return buildSwarmLaneUserPromptWithChallenge(
		sess, spec, caseContextSummary, laneWM, steps,
		followUp, followUpStartIdx, updatedAPK, updatedDevice, round, roundDirective,
		steeringMessages, loopGuardHint, "", currentIter, stepBudget, redact,
	)
}

func buildSwarmLaneUserPromptWithChallenge(
	sess *SwarmSession,
	spec SwarmRoleSpec,
	caseContextSummary string,
	laneWM *WorkingMemory,
	steps []AgentStep,
	followUp string,
	followUpStartIdx int,
	updatedAPK string,
	updatedDevice string,
	round int,
	roundDirective string,
	steeringMessages []string,
	loopGuardHint string,
	fixationChallengeHint string,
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
	if round > 1 || sess.InfiniteMode {
		fmt.Fprintf(&b, "Current Convergence Round: #%d\n", max(1, round))
	}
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

	assignedTask := ""
	var laneInjectedCtx *SwarmCuratedContext
	for _, ln := range sess.Lanes {
		if ln.Role == spec.Role {
			if strings.TrimSpace(ln.AssignedTask) != "" {
				assignedTask = strings.TrimSpace(ln.AssignedTask)
			}
			if ln.InjectedContext != nil {
				laneInjectedCtx = ln.InjectedContext
			}
			break
		}
	}
	if assignedTask == "" && sess.RoleTasks != nil {
		assignedTask = strings.TrimSpace(sess.RoleTasks[spec.Role])
	}
	if assignedTask != "" {
		fmt.Fprintf(&b, "\n[MASTER COMMANDER ASSIGNED TASK FOR THIS SUB-MODULE]\n%s\nFocus primarily on delivering this assigned sub-task and reporting structured evidence to the Shared Blackboard.\n", clean(assignedTask))
	}

	if normalizeSwarmExecMode(sess.ExecutionMode) == SwarmExecOneShot {
		b.WriteByte('\n')
		b.WriteString(formatOneShotModeDirective(spec))
		b.WriteByte('\n')
	}

	if intelDir := formatStageIntelPolicyDirective(sess.IntelPolicy, spec.Role); intelDir != "" {
		b.WriteByte('\n')
		b.WriteString(intelDir)
		b.WriteByte('\n')
	}

	if laneInjectedCtx != nil {
		if curatedPrompt := FormatCuratedContextPrompt(laneInjectedCtx); curatedPrompt != "" {
			b.WriteByte('\n')
			b.WriteString(curatedPrompt)
			b.WriteByte('\n')
		}
	}

	if leadsPrompt := formatStage00IntelLeadsPrompt(sess.IntelLeads, clean); leadsPrompt != "" {
		b.WriteByte('\n')
		b.WriteString(leadsPrompt)
		b.WriteByte('\n')
	}

	if imgPrompt := formatContextImagesPrompt(sess.ContextImages, clean); imgPrompt != "" {
		b.WriteByte('\n')
		b.WriteString(imgPrompt)
		b.WriteByte('\n')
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
		renderBBEntry := func(entry SwarmBlackboardEntry) {
			fmt.Fprintf(&b, "- [Phase %d | %s | %s]", entry.Phase, entry.Role, entry.Kind)
			if strings.EqualFold(strings.TrimSpace(entry.UpdatedBy), "user") {
				rev := entry.Revision
				if rev < 1 {
					rev = 1
				}
				if reason := clean(strings.TrimSpace(entry.UpdateReason)); reason != "" {
					fmt.Fprintf(&b, " [USER-VERIFIED v%d | reason: %s]", rev, reason)
				} else {
					fmt.Fprintf(&b, " [USER-VERIFIED v%d]", rev)
				}
			}
			fmt.Fprintf(&b, " %s: %s", clean(entry.Title), clean(entry.Value))
			if entry.Evidence != "" {
				fmt.Fprintf(&b, " (evidence: %s)", clean(entry.Evidence))
			}
			if strings.EqualFold(strings.TrimSpace(entry.UpdatedBy), "user") {
				if prev := clean(strings.TrimSpace(entry.PreviousValue)); prev != "" && prev != clean(entry.Value) {
					fmt.Fprintf(&b, " (replaces deprecated: %s)", prev)
				}
			}
			b.WriteByte('\n')
		}

		startIdx := 0
		if len(sess.Blackboard) > maxSwarmBlackboardInPrompt {
			startIdx = len(sess.Blackboard) - maxSwarmBlackboardInPrompt
			var pinned []SwarmBlackboardEntry
			for _, entry := range sess.Blackboard[:startIdx] {
				if strings.EqualFold(strings.TrimSpace(entry.UpdatedBy), "user") || entry.Revision > 0 {
					pinned = append(pinned, entry)
				}
			}
			omitted := startIdx - len(pinned)
			if omitted > 0 {
				fmt.Fprintf(&b, "- (%d earlier entries omitted; showing latest %d", omitted, maxSwarmBlackboardInPrompt)
				if len(pinned) > 0 {
					fmt.Fprintf(&b, " + %d pinned user-verified correction(s)", len(pinned))
				}
				b.WriteString(")\n")
			}
			for _, entry := range pinned {
				renderBBEntry(entry)
			}
		}
		for _, entry := range sess.Blackboard[startIdx:] {
			renderBBEntry(entry)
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

	// Inject compacted WorkingMemory for this lane so long-running sessions remain strictly bounded.
	compactedUpTo := 0
	if laneWM != nil {
		compactedUpTo = laneWM.CompactedUpToStep
		if wmText := laneWM.FormatForPrompt(maxSwarmWorkingMemoryPromptBytes); wmText != "" {
			b.WriteByte('\n')
			b.WriteString(clean(wmText))
			b.WriteByte('\n')
		}
	}

	visibleSteps, startOffset := uncompactedStepsWithOffset(steps, compactedUpTo)
	followUpRendered := false
	if len(visibleSteps) > 0 {
		if compactedUpTo > 0 {
			fmt.Fprintf(&b, "\nYour Recent Steps (after compacted step #%d):\n", compactedUpTo)
		} else {
			b.WriteString("\nYour Previous Steps:\n")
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

	if followUp != "" && !followUpRendered {
		fmt.Fprintf(&b, "\nFollow-up Instruction:\n%s\n", clean(followUp))
	}

	if updatedAPK != "" || updatedDevice != "" {
		b.WriteString("\n## Updated Target Materials (ACTIVE NOW — use immediately):\n")
		if updatedAPK != "" {
			fmt.Fprintf(&b, "- New Target APK: %s\n", clean(updatedAPK))
		}
		if updatedDevice != "" {
			fmt.Fprintf(&b, "- New Device Serial: %s\n", clean(updatedDevice))
		}
	}

	if len(sess.Conversation) > 0 {
		startConv := 0
		if len(sess.Conversation) > 6 {
			startConv = len(sess.Conversation) - 6
		}
		b.WriteString("\n## Recent Human-Agent Conversation:\n")
		for _, msg := range sess.Conversation[startConv:] {
			label := msg.Sender
			if msg.Role != "" {
				label = fmt.Sprintf("%s/%s", msg.Sender, msg.Role)
			}
			if len(msg.TargetRoles) > 0 {
				label = fmt.Sprintf("%s -> [%s]", label, strings.Join(msg.TargetRoles, ", "))
			}
			content := clean(strings.TrimSpace(msg.Content))
			if len(content) > 600 {
				content = truncatePrefixUTF8(content, 600) + "..."
			}
			fmt.Fprintf(&b, "- [%s] %s", label, content)
			if msg.UpdatedAPK != "" {
				fmt.Fprintf(&b, " (updated_apk=%s)", clean(msg.UpdatedAPK))
			}
			if msg.UpdatedDevice != "" {
				fmt.Fprintf(&b, " (updated_device=%s)", clean(msg.UpdatedDevice))
			}
			b.WriteByte('\n')
		}
	}

	if dir := strings.TrimSpace(roundDirective); dir != "" {
		fmt.Fprintf(&b, "\n## Supervisor Convergence Directive (Round #%d):\n%s\n", max(1, round), clean(dir))
	}

	if len(steeringMessages) > 0 {
		b.WriteString("\n## Live Operator Steering (PRIORITY — follow immediately):\n")
		for _, msg := range steeringMessages {
			fmt.Fprintf(&b, "- %s\n", clean(msg))
		}
	}

	if len(sess.Hypotheses) > 0 {
		startHyp := 0
		if len(sess.Hypotheses) > 12 {
			startHyp = len(sess.Hypotheses) - 12
		}
		b.WriteString("\n## Shared Hypothesis Ledger (do NOT repeat falsified/superseded dead ends):\n")
		for _, h := range sess.Hypotheses[startHyp:] {
			fmt.Fprintf(&b, "- [%s | P%d %s | %s | conf=%.2f] %s", h.ID, h.Phase, h.Role, h.Status, h.Confidence, clean(h.Claim))
			if len(h.CounterEvidence) > 0 {
				fmt.Fprintf(&b, " (counter: %s)", clean(strings.Join(h.CounterEvidence, "; ")))
			}
			b.WriteByte('\n')
		}
	}

	if hint := strings.TrimSpace(loopGuardHint); hint != "" {
		fmt.Fprintf(&b, "\n## Loop Guard Warning (MANDATORY PIVOT):\n%s\n", clean(hint))
	}

	if challenge := strings.TrimSpace(fixationChallengeHint); challenge != "" {
		fmt.Fprintf(&b, "\n## Runtime Narrative Fixation Watchdog (MANDATORY METACOGNITIVE BACKTRACK):\n%s\n", clean(challenge))
	}

	b.WriteString("\nDecide your next specialist action and return ONLY the strict JSON object.")
	return b.String()
}

func formatContextImagesPrompt(imgs []ImageAttachment, clean func(string) string) string {
	if len(imgs) == 0 {
		return ""
	}
	parts := make([]string, 0, len(imgs))
	for i, img := range imgs {
		name := strings.TrimSpace(img.Name)
		if name == "" {
			name = fmt.Sprintf("screenshot-%d", i+1)
		}
		label := clean(name)
		if note := strings.TrimSpace(img.Note); note != "" {
			label = fmt.Sprintf("%s (%s)", label, clean(note))
		}
		parts = append(parts, label)
	}
	return fmt.Sprintf(
		"## Visual Reference Context\nAttached %d visual reference screenshot(s): %s. Inspect them carefully for target screens, visible API modules, fields, headers, and UI flows.",
		len(imgs), strings.Join(parts, ", "),
	)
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

	if imgPrompt := formatContextImagesPrompt(sess.ContextImages, clean); imgPrompt != "" {
		b.WriteString(imgPrompt)
		b.WriteString("\n\n")
	}

	b.WriteString("=== Specialist Lanes ===\n")
	for _, lane := range sess.Lanes {
		fmt.Fprintf(&b, "\n[Phase %d | %s | model=%s | status=%s | verdict=%s | steps=%d",
			lane.Phase, lane.Role, lane.Model, lane.Status, lane.Verdict, len(lane.Steps))
		if lane.GateStatus != "" {
			fmt.Fprintf(&b, " | gate=%s", lane.GateStatus)
		}
		b.WriteString("]\n")
		if strings.TrimSpace(lane.GateReason) != "" && (lane.Status == SwarmLaneStatusBlockedDeps || lane.Status == SwarmLaneStatusWaitingDeps) {
			fmt.Fprintf(&b, "Gate Reason: %s\n", clean(lane.GateReason))
		}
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
			fmt.Fprintf(&b, "- [Phase %d | %s | %s]", entry.Phase, entry.Role, entry.Kind)
			if strings.EqualFold(strings.TrimSpace(entry.UpdatedBy), "user") {
				rev := entry.Revision
				if rev < 1 {
					rev = 1
				}
				if reason := clean(strings.TrimSpace(entry.UpdateReason)); reason != "" {
					fmt.Fprintf(&b, " [USER-VERIFIED v%d | reason: %s]", rev, reason)
				} else {
					fmt.Fprintf(&b, " [USER-VERIFIED v%d]", rev)
				}
			}
			fmt.Fprintf(&b, " %s: %s", clean(entry.Title), clean(entry.Value))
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
	if act != nil {
		act.finished = true
	}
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
	if act != nil && (act.discard || act.checkpointFlushed) {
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

	snap.ContextImages = StripImageBase64(snap.ContextImages)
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
	if sess.ProgressReports == nil {
		sess.ProgressReports = []SwarmProgressReport{}
	}
	if sess.Conversation == nil {
		sess.Conversation = []SwarmChatMessage{}
	}
	if sess.PendingQuestions == nil {
		sess.PendingQuestions = []SwarmPendingQuestion{}
	}
	sess.Milestones = cloneMilestones(sess.Milestones)
	if sess.CurrentRound < 1 {
		sess.CurrentRound = 1
	}
	sess.ExecutionMode = normalizeSwarmExecMode(sess.ExecutionMode)
	sess.ContextImages = StripImageBase64(sess.ContextImages)
	sess.MaxConcurrency = normalizeSwarmConcurrency(sess.MaxConcurrency)
	sess.MaxStepsPerAgent = normalizeSwarmMaxSteps(sess.MaxStepsPerAgent)
	sess.MaxRounds = normalizeSwarmMaxRounds(sess.MaxRounds, sess.InfiniteMode)
	return &sess, true, nil
}

func newIdleSwarmSession(caseID string) *SwarmSession {
	return &SwarmSession{
		CaseID:              caseID,
		ExecutionMode:       SwarmExecAdaptive,
		MaxConcurrency:      defaultSwarmMaxConcurrency,
		MaxStepsPerAgent:    defaultSwarmMaxSteps,
		CurrentRound:        1,
		MaxRounds:           1,
		Milestones:          defaultSwarmMilestones(),
		Conversation:        []SwarmChatMessage{},
		PendingQuestions:    []SwarmPendingQuestion{},
		ReporterEnabled:     true,
		ReporterIntervalSec: DefaultSwarmReporterIntervalSec,
		Status:              SwarmStatusIdle,
		Lanes:               []SwarmAgentLane{},
		Blackboard:          []SwarmBlackboardEntry{},
		ProgressReports:     []SwarmProgressReport{},
	}
}

const maxSwarmConversationMessages = 120

func cloneSwarmConversation(in []SwarmChatMessage) []SwarmChatMessage {
	if len(in) == 0 {
		return []SwarmChatMessage{}
	}
	out := make([]SwarmChatMessage, len(in))
	for i, msg := range in {
		cp := msg
		if len(msg.TargetRoles) > 0 {
			cp.TargetRoles = append([]string(nil), msg.TargetRoles...)
		}
		out[i] = cp
	}
	return out
}

func cloneSwarmPendingQuestions(in []SwarmPendingQuestion) []SwarmPendingQuestion {
	if len(in) == 0 {
		return []SwarmPendingQuestion{}
	}
	out := make([]SwarmPendingQuestion, len(in))
	copy(out, in)
	return out
}

func appendSwarmConversationLocked(sess *SwarmSession, msg SwarmChatMessage) {
	if sess == nil || strings.TrimSpace(msg.Content) == "" {
		return
	}
	if msg.ID == "" {
		msg.ID = generateHarnessID("msg")
	}
	if msg.Timestamp == "" {
		msg.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	sess.Conversation = append(sess.Conversation, msg)
	if len(sess.Conversation) > maxSwarmConversationMessages {
		sess.Conversation = append([]SwarmChatMessage(nil), sess.Conversation[len(sess.Conversation)-maxSwarmConversationMessages:]...)
	}
}

func upsertSwarmPendingQuestionLocked(sess *SwarmSession, q SwarmPendingQuestion) {
	if sess == nil || strings.TrimSpace(q.Role) == "" || strings.TrimSpace(q.Question) == "" {
		return
	}
	roleKey := strings.TrimSpace(q.Role)
	q.Role = roleKey
	for i := range sess.PendingQuestions {
		if sess.PendingQuestions[i].Role == roleKey {
			sess.PendingQuestions[i] = q
			return
		}
	}
	sess.PendingQuestions = append(sess.PendingQuestions, q)
	if len(sess.PendingQuestions) > 8 {
		sess.PendingQuestions = append([]SwarmPendingQuestion(nil), sess.PendingQuestions[len(sess.PendingQuestions)-8:]...)
	}
}

func clearSwarmPendingQuestionsLocked(sess *SwarmSession, roles map[string]bool) {
	if sess == nil || len(sess.PendingQuestions) == 0 {
		return
	}
	if len(roles) == 0 {
		sess.PendingQuestions = []SwarmPendingQuestion{}
		return
	}
	kept := make([]SwarmPendingQuestion, 0, len(sess.PendingQuestions))
	for _, q := range sess.PendingQuestions {
		if !roles[q.Role] {
			kept = append(kept, q)
		}
	}
	sess.PendingQuestions = kept
}

func canonicalizeSwarmRole(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case SwarmRoleStatic, "static", "static_analyst", "phase1", "1":
		return SwarmRoleStatic
	case SwarmRoleDynamic, "dynamic", "dynamic_debugger", "phase2", "2":
		return SwarmRoleDynamic
	case SwarmRoleAlgo, "algo", "algo_restorer", "algorithm", "phase3", "3":
		return SwarmRoleAlgo
	case SwarmRoleDeploy, "deploy", "service_deployer", "service", "gateway", "phase4", "4":
		return SwarmRoleDeploy
	default:
		return ""
	}
}

func normalizeSwarmRoleTasksInput(raw map[string]string, redact bool) (map[string]string, map[string]bool) {
	if len(raw) == 0 {
		return nil, nil
	}
	cleaned := make(map[string]string, len(raw))
	present := make(map[string]bool, len(raw))
	for k, v := range raw {
		role := canonicalizeSwarmRole(k)
		if role == "" {
			continue
		}
		present[role] = true
		val := strings.TrimSpace(v)
		if val == "" {
			delete(cleaned, role)
			continue
		}
		if redact {
			val, _ = RedactSecrets(val)
		}
		if len(val) > maxSwarmRoleTaskBytes {
			val = truncatePrefixUTF8(val, maxSwarmRoleTaskBytes) + "..."
		}
		cleaned[role] = val
	}
	return cleaned, present
}

func applySwarmRoleTasks(sess *SwarmSession, incoming map[string]string, incomingKeys map[string]bool) {
	if sess == nil {
		return
	}
	merged := make(map[string]string, 4)
	for k, v := range sess.RoleTasks {
		role := canonicalizeSwarmRole(k)
		val := strings.TrimSpace(v)
		if role != "" && val != "" {
			merged[role] = val
		}
	}
	for _, ln := range sess.Lanes {
		role := canonicalizeSwarmRole(ln.Role)
		val := strings.TrimSpace(ln.AssignedTask)
		if role != "" && val != "" {
			if _, exists := merged[role]; !exists {
				merged[role] = val
			}
		}
	}
	for role := range incomingKeys {
		if val := strings.TrimSpace(incoming[role]); val != "" {
			merged[role] = val
		} else {
			delete(merged, role)
		}
	}
	if len(merged) == 0 {
		sess.RoleTasks = nil
	} else {
		sess.RoleTasks = merged
	}
	for i := range sess.Lanes {
		role := canonicalizeSwarmRole(sess.Lanes[i].Role)
		sess.Lanes[i].AssignedTask = merged[role]
	}
}

func firstSwarmRoleTask(tasks map[string]string) string {
	for _, spec := range DefaultSwarmRoles() {
		if t := strings.TrimSpace(tasks[spec.Role]); t != "" {
			return t
		}
	}
	return ""
}

func normalizeSwarmTargetRoles(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		clean := canonicalizeSwarmRole(item)
		if clean == "" || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	return out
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

func mergeUnrecordedSwarmSteeringNotes(session *SwarmSession, pending []SwarmSteeringNote) {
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

func normalizeDetachedSwarmStatus(sess *SwarmSession) {
	if sess == nil {
		return
	}
	switch sess.Status {
	case SwarmStatusRunning, SwarmStatusSynthesizing:
		sess.Status = SwarmStatusPaused
	}
	for i := range sess.Lanes {
		switch sess.Lanes[i].Status {
		case SwarmLaneStatusRunning, SwarmLaneStatusPending:
			sess.Lanes[i].Status = SwarmLaneStatusPaused
		case SwarmLaneStatusWaitingDeps:
			sess.Lanes[i].Status = SwarmLaneStatusPending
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
	case SwarmExecOneShot, "one-shot", "one_shot", "static_verify":
		return SwarmExecOneShot
	case SwarmExecConcurrent, "parallel", "all":
		return SwarmExecConcurrent
	case SwarmExecStaged, "sequential", "waterfall":
		return SwarmExecStaged
	case SwarmExecAdaptive, "dag", "auto", "":
		return SwarmExecAdaptive
	default:
		return SwarmExecAdaptive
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

// --- 5-Stage Milestones, Multi-Round Supervisor Convergence, Waves & Steering Helpers ---

var canonicalSwarmMilestones = []string{
	SwarmMilestoneStaticMapped,
	SwarmMilestoneDynamicCaptured,
	SwarmMilestoneAlgoReproduced,
	SwarmMilestoneParityVerified,
	SwarmMilestoneServiceDeployed,
}

func defaultSwarmMilestones() map[string]string {
	m := make(map[string]string, len(canonicalSwarmMilestones))
	for _, k := range canonicalSwarmMilestones {
		m[k] = MilestoneStatusPending
	}
	return m
}

func cloneMilestones(in map[string]string) map[string]string {
	out := defaultSwarmMilestones()
	for k, v := range in {
		cleanKey := strings.ToLower(strings.TrimSpace(k))
		if _, known := out[cleanKey]; known {
			out[cleanKey] = normalizeMilestoneValue(v)
		}
	}
	return out
}

func normalizeMilestoneValue(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case MilestoneStatusVerified, "done", "completed", "passed":
		return MilestoneStatusVerified
	case MilestoneStatusRunning, "active", "in_progress":
		return MilestoneStatusRunning
	case MilestoneStatusGap, "failed", "blocked", "missing":
		return MilestoneStatusGap
	default:
		return MilestoneStatusPending
	}
}

func countVerifiedMilestones(m map[string]string) int {
	n := 0
	for _, k := range canonicalSwarmMilestones {
		if m[k] == MilestoneStatusVerified {
			n++
		}
	}
	return n
}

func normalizeSwarmMaxRounds(n int, infiniteMode bool) int {
	if n < 0 {
		return SwarmRoundsUnlimited
	}
	if n == 0 {
		if infiniteMode {
			return SwarmRoundsUnlimited
		}
		return 1
	}
	if n > 50 {
		return 50
	}
	return n
}

func primaryMilestoneForRole(role string) string {
	switch role {
	case SwarmRoleStatic:
		return SwarmMilestoneStaticMapped
	case SwarmRoleDynamic:
		return SwarmMilestoneDynamicCaptured
	case SwarmRoleAlgo:
		return SwarmMilestoneAlgoReproduced
	case SwarmRoleDeploy:
		return SwarmMilestoneServiceDeployed
	default:
		return ""
	}
}

func confirmedMilestoneForRole(role string) string {
	switch role {
	case SwarmRoleStatic:
		return SwarmMilestoneStaticMapped
	case SwarmRoleDynamic:
		return SwarmMilestoneDynamicCaptured
	case SwarmRoleAlgo:
		return SwarmMilestoneAlgoReproduced
	case SwarmRoleDeploy:
		return SwarmMilestoneServiceDeployed
	default:
		return ""
	}
}

func (r *SwarmRunner) updateMilestone(
	active *activeSwarmRun,
	path string,
	key string,
	status string,
	role string,
	reason string,
	emit func(SwarmEvent),
) bool {
	if active == nil {
		return false
	}
	cleanKey := strings.ToLower(strings.TrimSpace(key))
	cleanStatus := normalizeMilestoneValue(status)

	r.mu.Lock()
	if active.session == nil {
		r.mu.Unlock()
		return false
	}
	if active.session.Milestones == nil {
		active.session.Milestones = defaultSwarmMilestones()
	}
	cur, ok := active.session.Milestones[cleanKey]
	if !ok {
		r.mu.Unlock()
		return false
	}
	// Never downgrade an already verified milestone.
	if cur == MilestoneStatusVerified && cleanStatus != MilestoneStatusVerified {
		r.mu.Unlock()
		return false
	}
	if cur == cleanStatus {
		r.mu.Unlock()
		return false
	}
	active.session.Milestones[cleanKey] = cleanStatus
	milestonesCopy := cloneMilestones(active.session.Milestones)
	sessionID := active.session.ID
	caseID := active.session.CaseID
	round := active.session.CurrentRound
	r.mu.Unlock()

	_ = r.persistSession(active, path)
	if strings.TrimSpace(reason) == "" {
		reason = fmt.Sprintf("Milestone %s -> %s", cleanKey, cleanStatus)
	}
	active.emit(emit, SwarmEvent{
		SessionID:       sessionID,
		CaseID:          caseID,
		Phase:           SwarmEventMilestoneUpdated,
		Role:            role,
		Round:           round,
		Milestone:       cleanKey,
		MilestoneStatus: cleanStatus,
		Milestones:      milestonesCopy,
		Message:         reason,
		Session:         r.snapshotActive(active),
		Timestamp:       time.Now().UTC().Format(time.RFC3339),
	})
	return true
}

func (r *SwarmRunner) updateMilestonesFromToolSuccess(
	active *activeSwarmRun,
	path string,
	role string,
	toolName string,
	args map[string]any,
	output string,
	emit func(SwarmEvent),
) {
	switch strings.ToLower(strings.TrimSpace(toolName)) {
	case "apk_intake", "apk_inspect", "deobf_scan", "jadx_search_source", "static_analyze_so", "disasm_function":
		r.updateMilestone(active, path, SwarmMilestoneStaticMapped, MilestoneStatusVerified, role, fmt.Sprintf("Tool %s verified static mapping.", toolName), emit)

	case "frida_run_hook", "flow_detail":
		r.updateMilestone(active, path, SwarmMilestoneDynamicCaptured, MilestoneStatusVerified, role, fmt.Sprintf("Tool %s captured dynamic runtime evidence.", toolName), emit)

	case "flows_inspect":
		if role == SwarmRoleDynamic {
			r.updateMilestone(active, path, SwarmMilestoneDynamicCaptured, MilestoneStatusVerified, role, "Captured live traffic flows via flows_inspect.", emit)
		}

	case "workspace_file":
		action := ""
		if args != nil {
			if s, ok := args["action"].(string); ok {
				action = strings.ToLower(strings.TrimSpace(s))
			}
		}
		if action == "write" || action == "append" || action == "patch" {
			if role == SwarmRoleAlgo || role == SwarmRoleDeploy {
				r.updateMilestone(active, path, SwarmMilestoneAlgoReproduced, MilestoneStatusVerified, role, "Persisted algorithm artifact via workspace_file.", emit)
			}
		}

	case "workspace_run", "emulate_run":
		if jsonBoolFieldTrue(output, "exit_code", true) || !jsonHasNonZeroExitCode(output) {
			r.updateMilestone(active, path, SwarmMilestoneAlgoReproduced, MilestoneStatusVerified, role, fmt.Sprintf("Executed algorithm harness via %s.", toolName), emit)
		}

	case "crypto_analyze":
		if role == SwarmRoleAlgo || role == SwarmRoleDeploy || role == "" {
			r.updateMilestone(active, path, SwarmMilestoneAlgoReproduced, MilestoneStatusVerified, role, "Verified cryptographic primitive via crypto_analyze.", emit)
		}

	case "verify_parity":
		if jsonBoolFieldTrue(output, "matched", false) {
			r.updateMilestone(active, path, SwarmMilestoneAlgoReproduced, MilestoneStatusVerified, role, "Algorithm reproduced and parity matched.", emit)
			r.updateMilestone(active, path, SwarmMilestoneParityVerified, MilestoneStatusVerified, role, "Byte-for-byte parity verified via verify_parity.", emit)
		}

	case "http_probe":
		if jsonHTTPProbeAssertionsPassed(output) {
			r.updateMilestone(active, path, SwarmMilestoneParityVerified, MilestoneStatusVerified, role, "Live endpoint assertion passed via http_probe.", emit)
		}

	case "promote_gateway", "export_deployment":
		r.updateMilestone(active, path, SwarmMilestoneServiceDeployed, MilestoneStatusVerified, role, fmt.Sprintf("Deployment artifact ready via %s.", toolName), emit)
	}
}

func looksNegativeOrPendingBlackboard(entry SwarmBlackboardEntry) bool {
	combined := strings.ToLower(strings.TrimSpace(entry.Title + " " + entry.Value))
	for _, marker := range []string{
		"mismatch", "failed", "failure", "assertionerror", "currently red", "selftest red",
		"pending", "in progress", "initiated", "underway", "not yet", "remaining",
		"invalid", "wrong key", "unverified", "blocked",
	} {
		if strings.Contains(combined, marker) {
			return true
		}
	}
	return false
}

func (r *SwarmRunner) updateMilestonesFromBlackboardEntry(
	active *activeSwarmRun,
	path string,
	entry SwarmBlackboardEntry,
	emit func(SwarmEvent),
) {
	switch strings.ToLower(strings.TrimSpace(entry.Kind)) {
	case "symbol":
		if entry.Role == SwarmRoleStatic || entry.Role == "" {
			r.updateMilestone(active, path, SwarmMilestoneStaticMapped, MilestoneStatusVerified, entry.Role, "Blackboard symbol mapped: "+entry.Title, emit)
		}
	case "hook":
		if entry.Role == SwarmRoleDynamic || entry.Role == "" {
			r.updateMilestone(active, path, SwarmMilestoneDynamicCaptured, MilestoneStatusVerified, entry.Role, "Blackboard runtime hook captured: "+entry.Title, emit)
		}
	case "endpoint":
		if entry.Role == SwarmRoleDynamic {
			r.updateMilestone(active, path, SwarmMilestoneDynamicCaptured, MilestoneStatusVerified, entry.Role, "Blackboard endpoint captured: "+entry.Title, emit)
		}
	case "crypto":
		if entry.Role == SwarmRoleAlgo || entry.Role == SwarmRoleDeploy || entry.Role == "" {
			if !looksNegativeOrPendingBlackboard(entry) {
				r.updateMilestone(active, path, SwarmMilestoneAlgoReproduced, MilestoneStatusVerified, entry.Role, "Blackboard crypto primitive recorded: "+entry.Title, emit)
			}
		} else if entry.Role == SwarmRoleStatic {
			r.updateMilestone(active, path, SwarmMilestoneStaticMapped, MilestoneStatusVerified, entry.Role, "Blackboard static crypto anchor recorded: "+entry.Title, emit)
		}
	case "parity":
		if (entry.Role == SwarmRoleAlgo || entry.Role == SwarmRoleDeploy || entry.Role == "") && !looksNegativeOrPendingBlackboard(entry) {
			r.updateMilestone(active, path, SwarmMilestoneAlgoReproduced, MilestoneStatusVerified, entry.Role, "Blackboard parity evidence recorded: "+entry.Title, emit)
			r.updateMilestone(active, path, SwarmMilestoneParityVerified, MilestoneStatusVerified, entry.Role, "Blackboard parity verified: "+entry.Title, emit)
		}
	case "gateway", "deploy":
		if (entry.Role == SwarmRoleDeploy || entry.Role == "") && !looksNegativeOrPendingBlackboard(entry) {
			r.updateMilestone(active, path, SwarmMilestoneServiceDeployed, MilestoneStatusVerified, entry.Role, "Blackboard deployment published: "+entry.Title, emit)
		}
	}
}

func jsonBoolFieldTrue(raw string, field string, matchZeroInt bool) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
		return false
	}
	val, exists := m[field]
	if !exists {
		return false
	}
	if b, ok := val.(bool); ok {
		return b
	}
	if matchZeroInt {
		if f, ok := val.(float64); ok {
			return f == 0
		}
	}
	return false
}

// jsonHTTPProbeAssertionsPassed returns true only when an http_probe output
// explicitly ran at least one assertion (has_assertions=true or non-empty
// assertions array) AND expect_passed=true. An unasserted HTTP probe (e.g.
// HTTP 401/500 with assertions: []) never verifies parity_verified.
func jsonHTTPProbeAssertionsPassed(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
		return false
	}
	passed, ok := m["expect_passed"].(bool)
	if !ok || !passed {
		return false
	}
	if has, ok := m["has_assertions"].(bool); ok {
		return has
	}
	if assertions, ok := m["assertions"].([]any); ok {
		return len(assertions) > 0
	}
	return false
}

func jsonHasNonZeroExitCode(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
		return false
	}
	if v, ok := m["exit_code"].(float64); ok && v != 0 {
		return true
	}
	return false
}

func (r *SwarmRunner) markSteeringApplied(active *activeSwarmRun, path string, ids []string) {
	if active == nil || len(ids) == 0 {
		return
	}
	idSet := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		idSet[id] = struct{}{}
	}
	changed := false
	r.mu.Lock()
	if active.session != nil {
		for i := range active.session.SteeringHistory {
			if _, ok := idSet[active.session.SteeringHistory[i].ID]; ok && !active.session.SteeringHistory[i].Applied {
				active.session.SteeringHistory[i].Applied = true
				changed = true
			}
		}
	}
	r.mu.Unlock()
	if changed {
		_ = r.persistSession(active, path)
	}
}

// evaluateSwarmConvergence inspects lane statuses/verdicts and the 5-stage Milestones
// after a round completes, returning whether convergence criteria are met, any unmet
// milestones to flag as "gap", and targeted Round N+1 directives per needed role.
func evaluateSwarmConvergence(sess *SwarmSession, roleSpecs []SwarmRoleSpec) (converged bool, gapMilestones []string, directives map[string]string) {
	if sess == nil || len(roleSpecs) == 0 {
		return true, nil, nil
	}
	laneByRole := make(map[string]SwarmAgentLane, len(sess.Lanes))
	for _, ln := range sess.Lanes {
		laneByRole[ln.Role] = ln
	}
	hasRole := make(map[string]bool, len(roleSpecs))
	for _, sp := range roleSpecs {
		hasRole[sp.Role] = true
	}

	milestones := cloneMilestones(sess.Milestones)
	directives = make(map[string]string)
	gapSet := make(map[string]bool)
	addGap := func(mKey string) {
		if milestones[mKey] != MilestoneStatusVerified && !gapSet[mKey] {
			gapSet[mKey] = true
			gapMilestones = append(gapMilestones, mKey)
		}
	}

	laneNeedsRetry := func(role string) bool {
		ln, ok := laneByRole[role]
		if !ok {
			return true
		}
		if ln.Status != SwarmLaneStatusCompleted {
			return true
		}
		return normalizeVerdict(ln.Verdict, ln.Conclusion) != HarnessVerdictConfirmed
	}

	if hasRole[SwarmRoleStatic] {
		if milestones[SwarmMilestoneStaticMapped] != MilestoneStatusVerified || laneNeedsRetry(SwarmRoleStatic) {
			addGap(SwarmMilestoneStaticMapped)
			directives[SwarmRoleStatic] = "Static mapping is incomplete or unconfirmed. Inspect remaining JNI/ELF symbols, obfuscated classes, and crypto constants, publish exact symbol entries to the Blackboard, and finish with verdict=confirmed."
		}
	}

	if hasRole[SwarmRoleDynamic] {
		if milestones[SwarmMilestoneDynamicCaptured] != MilestoneStatusVerified || laneNeedsRetry(SwarmRoleDynamic) {
			addGap(SwarmMilestoneDynamicCaptured)
			directives[SwarmRoleDynamic] = "Dynamic runtime capture is incomplete or unconfirmed. Capture concrete live request/signature samples or Frida trace evidence, publish hook/endpoint entries to the Blackboard, and finish with verdict=confirmed."
		}
	}

	if hasRole[SwarmRoleAlgo] {
		algoGap := milestones[SwarmMilestoneAlgoReproduced] != MilestoneStatusVerified
		parityGap := milestones[SwarmMilestoneParityVerified] != MilestoneStatusVerified
		if algoGap || parityGap || laneNeedsRetry(SwarmRoleAlgo) {
			if algoGap {
				addGap(SwarmMilestoneAlgoReproduced)
			}
			if parityGap {
				addGap(SwarmMilestoneParityVerified)
			}
			directives[SwarmRoleAlgo] = "Algorithm reproduction or byte-for-byte parity is NOT yet verified (parity_verified gap). Review Blackboard evidence, refine your workspace script, run verify_parity or http_probe until exact match passes, publish a parity entry to the Blackboard, and finish with verdict=confirmed."
		}
	}

	if hasRole[SwarmRoleDeploy] {
		if milestones[SwarmMilestoneServiceDeployed] != MilestoneStatusVerified || laneNeedsRetry(SwarmRoleDeploy) {
			addGap(SwarmMilestoneServiceDeployed)
			directives[SwarmRoleDeploy] = "Service deployment is NOT yet verified (service_deployed gap). Promote the verified signer via promote_gateway and export the bundle via export_deployment, verify the endpoint via http_probe if applicable, publish deploy paths to the Blackboard, and finish with verdict=confirmed."
		}
	}

	if len(directives) == 0 && len(gapMilestones) == 0 {
		return true, nil, nil
	}
	return false, gapMilestones, directives
}
