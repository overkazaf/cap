package workflow

import (
	"maps"

	"github.com/overkazaf/cap/internal/ai"
)

// WorkflowNodeKind enumerates the 12 canonical reverse-engineering workflow node kinds.
type WorkflowNodeKind string

const (
	NodeKindIntentGate     WorkflowNodeKind = "intent_gate"
	NodeKindAcquirePkg     WorkflowNodeKind = "acquire_pkg"
	NodeKindIntelSearch    WorkflowNodeKind = "intel_search"
	NodeKindStaticRE       WorkflowNodeKind = "static_re"
	NodeKindDynamicHook    WorkflowNodeKind = "dynamic_hook"
	NodeKindEmulate        WorkflowNodeKind = "emulate"
	NodeKindRestoreAlgo    WorkflowNodeKind = "restore_algo"
	NodeKindVerifyParity   WorkflowNodeKind = "verify_parity"
	NodeKindPublishGateway WorkflowNodeKind = "publish_gateway"
	NodeKindCustomAgent    WorkflowNodeKind = "custom_agent"
	NodeKindPrompt         WorkflowNodeKind = "prompt_node"
	NodeKindREWriteup      WorkflowNodeKind = "re_writeup"
)

// ValidNodeKinds returns the full allowlist of canonical WorkflowNodeKind values.
func ValidNodeKinds() []WorkflowNodeKind {
	return []WorkflowNodeKind{
		NodeKindIntentGate,
		NodeKindAcquirePkg,
		NodeKindIntelSearch,
		NodeKindStaticRE,
		NodeKindDynamicHook,
		NodeKindEmulate,
		NodeKindRestoreAlgo,
		NodeKindVerifyParity,
		NodeKindPublishGateway,
		NodeKindCustomAgent,
		NodeKindPrompt,
		NodeKindREWriteup,
	}
}

// IsValidNodeKind reports whether k is one of the 12 canonical node kinds.
func IsValidNodeKind(k WorkflowNodeKind) bool {
	switch k {
	case NodeKindIntentGate,
		NodeKindAcquirePkg,
		NodeKindIntelSearch,
		NodeKindStaticRE,
		NodeKindDynamicHook,
		NodeKindEmulate,
		NodeKindRestoreAlgo,
		NodeKindVerifyParity,
		NodeKindPublishGateway,
		NodeKindCustomAgent,
		NodeKindPrompt,
		NodeKindREWriteup:
		return true
	default:
		return false
	}
}

// Canonical WorkflowEdge kinds and conditions.
const (
	EdgeKindForward  = "forward"
	EdgeKindLoopBack = "loop_back"

	EdgeCondAlways            = "always"
	EdgeCondOnVerifyFail      = "on_verify_fail"
	EdgeCondOnLowConfidence   = "on_low_confidence"
	EdgeCondOnMissingEvidence = "on_missing_evidence"
)

// Canonical WorkflowLoopPolicy exit conditions.
const (
	ExitCondParityPass          = "parity_pass"
	ExitCondConfidenceThreshold = "confidence_threshold"
	ExitCondArtifactPresent     = "artifact_present"
	ExitCondManualGate          = "manual_gate"
)

// Canonical WorkflowNodeRunState statuses.
const (
	NodeStatusPending = "pending"
	NodeStatusRunning = "running"
	NodeStatusLooping = "looping"
	NodeStatusPassed  = "passed"
	NodeStatusFailed  = "failed"
	NodeStatusSkipped = "skipped"
)

// Canonical WorkflowRun statuses.
const (
	RunStatusRunning   = "running"
	RunStatusLooping   = "looping"
	RunStatusPaused    = "paused"
	RunStatusCompleted = "completed"
	RunStatusFailed    = "failed"
	RunStatusCancelled = "cancelled"
)

// Canonical WorkflowRunEvent types.
const (
	EventRunStarted    = "run_started"
	EventNodeUpdated   = "node_updated"
	EventIterationLoop = "iteration_loop"
	EventRunCompleted  = "run_completed"
	EventRunFailed     = "run_failed"
	EventRunCancelled  = "run_cancelled"
)

// Workflow validation limits.
const (
	MinWorkflowNodes       = 1
	MaxWorkflowNodes       = 20
	MinLoopIterations      = 1
	MaxAllowedIterations   = 50
	MaxLoopIterations      = MaxAllowedIterations
	DefaultLoopMaxIter     = 3
	DefaultNodeTimeout     = 180
	MaxNodeTimeoutSec      = 3600
	DefaultListRunsLimit   = 50
	MaxNodeLogEntries      = 200
	MaxNodeLogHeadKeep     = 20
	MaxNodeLogMessageRunes = 2000
)

// Canonical WorkflowNodeLogEntry levels.
const (
	LogLevelInfo    = "info"
	LogLevelTool    = "tool"
	LogLevelThought = "thought"
	LogLevelWarn    = "warn"
	LogLevelError   = "error"
	LogLevelOK      = "ok"
)

// WorkflowNodeLogEntry represents one structured live/persisted execution log line for a workflow node.
type WorkflowNodeLogEntry struct {
	Timestamp string `json:"timestamp"`
	Iteration int    `json:"iteration,omitempty"`
	Level     string `json:"level"`            // "info" | "tool" | "thought" | "warn" | "error" | "ok"
	Source    string `json:"source,omitempty"` // e.g. "runner", "swarm", "tool:static_analyze_so", "llm", "writeup", "steer"
	Message   string `json:"message"`
}

// WorkflowNode defines one executable step in an RE workflow graph.
type WorkflowNode struct {
	ID            string           `json:"id"`
	Kind          WorkflowNodeKind `json:"kind"`
	Label         string           `json:"label"`
	Role          string           `json:"role"`
	Prompt        string           `json:"prompt"`
	ModelOverride string           `json:"model_override"`
	AllowIntel    bool             `json:"allow_intel"`
	X             float64          `json:"x"`
	Y             float64          `json:"y"`
	TimeoutSec    int              `json:"timeout_sec"`
	Config        map[string]any   `json:"config,omitempty"`
}

// Clone returns a deep copy of WorkflowNode.
func (n WorkflowNode) Clone() WorkflowNode {
	cp := n
	if n.Config != nil {
		cp.Config = make(map[string]any, len(n.Config))
		maps.Copy(cp.Config, n.Config)
	}
	return cp
}

// WorkflowEdge connects two nodes via a forward dependency or a self-looping feedback arc.
type WorkflowEdge struct {
	ID        string `json:"id"`
	Source    string `json:"source"`
	Target    string `json:"target"`
	Kind      string `json:"kind"`      // "forward" | "loop_back"
	Condition string `json:"condition"` // "always" | "on_verify_fail" | "on_low_confidence" | "on_missing_evidence"
	Label     string `json:"label"`
}

// WorkflowLoopPolicy configures iterative self-loop convergence behavior for a workflow.
type WorkflowLoopPolicy struct {
	Enabled        bool    `json:"enabled"`
	MaxIterations  int     `json:"max_iterations"`
	TargetScore    float64 `json:"target_score"`
	ExitCondition  string  `json:"exit_condition"` // "parity_pass" | "confidence_threshold" | "artifact_present" | "manual_gate"
	FeedbackPrompt string  `json:"feedback_prompt"`
}

// WorkflowDef defines a reusable built-in or user-customizable RE workflow graph.
type WorkflowDef struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	Description string             `json:"description"`
	Category    string             `json:"category"`
	Platforms   []string           `json:"platforms"`
	IntentKinds []string           `json:"intent_kinds"`
	Builtin     bool               `json:"builtin"`
	Version     int                `json:"version"`
	LoopPolicy  WorkflowLoopPolicy `json:"loop_policy"`
	Nodes       []WorkflowNode     `json:"nodes"`
	Edges       []WorkflowEdge     `json:"edges"`
	CreatedAt   string             `json:"created_at"`
	UpdatedAt   string             `json:"updated_at"`
}

// Clone returns a deep copy of WorkflowDef with non-nil slices for clean JSON serialization.
func (d WorkflowDef) Clone() WorkflowDef {
	cp := d
	if len(d.Platforms) > 0 {
		cp.Platforms = append([]string(nil), d.Platforms...)
	} else {
		cp.Platforms = []string{}
	}
	if len(d.IntentKinds) > 0 {
		cp.IntentKinds = append([]string(nil), d.IntentKinds...)
	} else {
		cp.IntentKinds = []string{}
	}
	cp.Nodes = make([]WorkflowNode, len(d.Nodes))
	for i, n := range d.Nodes {
		cp.Nodes[i] = n.Clone()
	}
	cp.Edges = make([]WorkflowEdge, len(d.Edges))
	copy(cp.Edges, d.Edges)
	return cp
}

// WorkflowNodeRunState tracks runtime progress, timing, artifacts, logs, and reflection for one node.
type WorkflowNodeRunState struct {
	NodeID        string                 `json:"node_id"`
	Status        string                 `json:"status"` // "pending" | "running" | "looping" | "passed" | "failed" | "skipped"
	Iteration     int                    `json:"iteration"`
	StartedAt     string                 `json:"started_at,omitempty"`
	EndedAt       string                 `json:"ended_at,omitempty"`
	DurationMS    int64                  `json:"duration_ms"`
	Summary       string                 `json:"summary,omitempty"`
	Error         string                 `json:"error,omitempty"`
	EvidenceCount int                    `json:"evidence_count"`
	Artifacts     []string               `json:"artifacts"`
	Logs          []WorkflowNodeLogEntry `json:"logs,omitempty"`
	Reflection    string                 `json:"reflection,omitempty"`
	SwarmLaneID   string                 `json:"swarm_lane_id,omitempty"`
}

// Clone returns a deep copy of WorkflowNodeRunState.
func (s *WorkflowNodeRunState) Clone() *WorkflowNodeRunState {
	if s == nil {
		return nil
	}
	cp := *s
	if len(s.Artifacts) > 0 {
		cp.Artifacts = append([]string(nil), s.Artifacts...)
	} else {
		cp.Artifacts = []string{}
	}
	if len(s.Logs) > 0 {
		cp.Logs = append([]WorkflowNodeLogEntry(nil), s.Logs...)
	} else {
		cp.Logs = nil
	}
	return &cp
}

// WorkflowIterationLog records one self-looping iteration transition and synthesized feedback directive.
type WorkflowIterationLog struct {
	Iteration      int    `json:"iteration"`
	TriggerNodeID  string `json:"trigger_node_id"`
	LoopBackToID   string `json:"loop_back_to_id"`
	Reason         string `json:"reason"`
	FailureSummary string `json:"failure_summary"`
	NextDirective  string `json:"next_directive"`
	Timestamp      string `json:"timestamp"`
}

// WorkflowRun stores the complete live and persisted execution state of one workflow run.
type WorkflowRun struct {
	ID               string                           `json:"id"`
	WorkflowID       string                           `json:"workflow_id"`
	WorkflowName     string                           `json:"workflow_name"`
	SessionID        string                           `json:"session_id,omitempty"`
	Goal             string                           `json:"goal"`
	Platform         string                           `json:"platform,omitempty"`
	CaseID           string                           `json:"case_id,omitempty"`
	PackageID        string                           `json:"package_id,omitempty"`
	TargetPath       string                           `json:"target_path,omitempty"`
	TargetAPK        string                           `json:"target_apk,omitempty"`
	Status           string                           `json:"status"` // "running" | "looping" | "paused" | "completed" | "failed" | "cancelled"
	CurrentNodeID    string                           `json:"current_node_id,omitempty"`
	CurrentIteration int                              `json:"current_iteration"`
	MaxIterations    int                              `json:"max_iterations"`
	GoalAchieved     bool                             `json:"goal_achieved"`
	NodeStates       map[string]*WorkflowNodeRunState `json:"node_states"`
	Iterations       []WorkflowIterationLog           `json:"iterations"`
	StartedAt        string                           `json:"started_at"`
	UpdatedAt        string                           `json:"updated_at"`
	CompletedAt      string                           `json:"completed_at,omitempty"`
}

// Clone returns a deep copy of WorkflowRun.
func (r *WorkflowRun) Clone() *WorkflowRun {
	if r == nil {
		return nil
	}
	cp := *r
	cp.NodeStates = make(map[string]*WorkflowNodeRunState, len(r.NodeStates))
	for k, st := range r.NodeStates {
		cp.NodeStates[k] = st.Clone()
	}
	if len(r.Iterations) > 0 {
		cp.Iterations = append([]WorkflowIterationLog(nil), r.Iterations...)
	} else {
		cp.Iterations = []WorkflowIterationLog{}
	}
	return &cp
}

// WorkflowRecommendation represents a ranked workflow match returned by the intent router.
type WorkflowRecommendation struct {
	WorkflowID   string   `json:"workflow_id"`
	WorkflowName string   `json:"workflow_name"`
	Description  string   `json:"description"`
	Reason       string   `json:"reason"`
	Score        int      `json:"score"`
	LoopCapable  bool     `json:"loop_capable"`
	NodeCount    int      `json:"node_count"`
	Platforms    []string `json:"platforms"`
	Builtin      bool     `json:"builtin"`
}

// RecommendRequest carries intent/platform/goal/target_path cues for RecommendWorkflowsForIntent.
type RecommendRequest struct {
	IntentKind   string `json:"intent_kind"`
	Platform     string `json:"platform"`
	Goal         string `json:"goal"`
	TargetPath   string `json:"target_path,omitempty"`
	HasHardening bool   `json:"has_hardening"`
}

// StartRunRequest starts a new iterative workflow run.
type StartRunRequest struct {
	WorkflowID        string               `json:"workflow_id"`
	Goal              string               `json:"goal"`
	Platform          string               `json:"platform,omitempty"`
	CaseID            string               `json:"case_id,omitempty"`
	PackageID         string               `json:"package_id,omitempty"`
	TargetPath        string               `json:"target_path,omitempty"`
	TargetAPK         string               `json:"target_apk,omitempty"`
	DeviceSerial      string               `json:"device_serial,omitempty"`
	AllowIntel        *bool                `json:"allow_intel,omitempty"`
	MaxIterations     int                  `json:"max_iterations,omitempty"`
	UnbindStaleTarget bool                 `json:"unbind_stale_target,omitempty"`
	CreateFreshCase   bool                 `json:"create_fresh_case,omitempty"`
	FreshCaseName     string               `json:"fresh_case_name,omitempty"`
	ContextImages     []ai.ImageAttachment `json:"context_images,omitempty"`
}

// WorkflowRunEvent is emitted on live run transitions ("workflow:run-event").
type WorkflowRunEvent struct {
	Type      string       `json:"type"` // "run_started" | "node_updated" | "iteration_loop" | "run_completed" | "run_failed" | "run_cancelled"
	Run       *WorkflowRun `json:"run"`
	NodeID    string       `json:"node_id,omitempty"`
	Message   string       `json:"message,omitempty"`
	Timestamp string       `json:"timestamp"`
}

// NodeExecOutcome captures the structured result returned by NodeExecutor.ExecuteNode.
type NodeExecOutcome struct {
	Passed        bool                   `json:"passed"`
	GoalAchieved  bool                   `json:"goal_achieved"`
	Confidence    float64                `json:"confidence"`
	Summary       string                 `json:"summary"`
	Error         string                 `json:"error,omitempty"`
	EvidenceCount int                    `json:"evidence_count"`
	Artifacts     []string               `json:"artifacts,omitempty"`
	Logs          []WorkflowNodeLogEntry `json:"logs,omitempty"`
	Reflection    string                 `json:"reflection,omitempty"`
	SwarmLaneID   string                 `json:"swarm_lane_id,omitempty"`
	SessionID     string                 `json:"session_id,omitempty"`
}
