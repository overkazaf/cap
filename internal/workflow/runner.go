package workflow

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/overkazaf/cap/internal/ai"
)

const nodeLogEmitThrottle = 150 * time.Millisecond

var promptTemplateVarRe = regexp.MustCompile(`\{\{\s*([a-zA-Z0-9_]+)\s*\}\}`)

// RenderPromptTemplate substitutes {{variable}} placeholders in tmpl using vars in a single pass
// without text/template parsing so arbitrary JSON or user braces never fail or panic.
// Supported canonical keys include goal, target_path, platform, prev_summary, artifacts, iteration, and feedback.
func RenderPromptTemplate(tmpl string, vars map[string]string) string {
	if tmpl == "" || len(vars) == 0 || !strings.Contains(tmpl, "{{") {
		return tmpl
	}
	lowerVars := make(map[string]string, len(vars))
	for k, v := range vars {
		lowerVars[strings.ToLower(strings.TrimSpace(k))] = v
	}
	return promptTemplateVarRe.ReplaceAllStringFunc(tmpl, func(match string) string {
		sub := promptTemplateVarRe.FindStringSubmatch(match)
		if len(sub) != 2 {
			return match
		}
		key := sub[1]
		if val, ok := vars[key]; ok {
			return val
		}
		if val, ok := lowerVars[strings.ToLower(key)]; ok {
			return val
		}
		return match
	})
}

// NodeExecutor runs one workflow node during a specific iteration with optional self-loop feedback.
type NodeExecutor interface {
	ExecuteNode(ctx context.Context, run *WorkflowRun, node WorkflowNode, iteration int, feedbackDirective string) (NodeExecOutcome, error)
}

// NodeExecutorFunc adapts a plain function to NodeExecutor.
type NodeExecutorFunc func(ctx context.Context, run *WorkflowRun, node WorkflowNode, iteration int, feedbackDirective string) (NodeExecOutcome, error)

// ExecuteNode invokes f.
func (f NodeExecutorFunc) ExecuteNode(ctx context.Context, run *WorkflowRun, node WorkflowNode, iteration int, feedbackDirective string) (NodeExecOutcome, error) {
	return f(ctx, run, node, iteration, feedbackDirective)
}

// RunOptions holds transient per-run execution parameters (never persisted to disk).
type RunOptions struct {
	DeviceSerial      string
	AllowIntel        *bool
	UnbindStaleTarget bool
	ContextImages     []ai.ImageAttachment
}

// NodeProgressUpdate carries mid-node streaming telemetry back into the active WorkflowRun.
type NodeProgressUpdate struct {
	Summary       string
	EvidenceCount int
	Artifacts     []string
	SwarmLaneID   string
	SessionID     string
}

type runOptionsCtxKey struct{}
type nodeProgressCtxKey struct{}
type nodeLogCtxKey struct{}

// WithRunOptions attaches transient RunOptions to ctx.
func WithRunOptions(ctx context.Context, opts RunOptions) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, runOptionsCtxKey{}, opts)
}

// RunOptionsFromContext extracts transient RunOptions attached to ctx.
func RunOptionsFromContext(ctx context.Context) RunOptions {
	if ctx == nil {
		return RunOptions{}
	}
	if opts, ok := ctx.Value(runOptionsCtxKey{}).(RunOptions); ok {
		return opts
	}
	return RunOptions{}
}

// ReportNodeProgress reports live mid-node progress (evidence counts, swarm lane/session IDs, summary)
// to the running workflow engine if ctx originated from Runner execution.
func ReportNodeProgress(ctx context.Context, upd NodeProgressUpdate) {
	if ctx == nil {
		return
	}
	if fn, ok := ctx.Value(nodeProgressCtxKey{}).(func(NodeProgressUpdate)); ok && fn != nil {
		fn(upd)
	}
}

// ReportNodeLog appends a structured live execution log entry for the currently executing node
// if ctx originated from Runner execution.
func ReportNodeLog(ctx context.Context, level, source, message string) {
	ReportNodeLogEntry(ctx, WorkflowNodeLogEntry{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Level:     level,
		Source:    source,
		Message:   message,
	})
}

// ReportNodeLogEntry appends a structured WorkflowNodeLogEntry for the currently executing node
// if ctx originated from Runner execution.
func ReportNodeLogEntry(ctx context.Context, entry WorkflowNodeLogEntry) {
	if ctx == nil {
		return
	}
	if fn, ok := ctx.Value(nodeLogCtxKey{}).(func(WorkflowNodeLogEntry)); ok && fn != nil {
		fn(entry)
	}
}

// TopoSortNodes computes a deterministic topological execution order using only "forward" edges.
// Original node order breaks ties; if a malformed graph contains a forward cycle, remaining
// unvisited nodes are appended cleanly in original definition order so execution never stalls.
func TopoSortNodes(def WorkflowDef) []WorkflowNode {
	n := len(def.Nodes)
	if n == 0 {
		return []WorkflowNode{}
	}

	idxByID := make(map[string]int, n)
	for i, node := range def.Nodes {
		idxByID[node.ID] = i
	}

	adj := make([][]int, n)
	inDeg := make([]int, n)
	seenEdge := make(map[[2]int]struct{}, len(def.Edges))

	for _, e := range def.Edges {
		if e.Kind != "" && e.Kind != EdgeKindForward {
			continue
		}
		u, okU := idxByID[e.Source]
		v, okV := idxByID[e.Target]
		if !okU || !okV || u == v {
			continue
		}
		key := [2]int{u, v}
		if _, dup := seenEdge[key]; dup {
			continue
		}
		seenEdge[key] = struct{}{}
		adj[u] = append(adj[u], v)
		inDeg[v]++
	}

	visited := make([]bool, n)
	ordered := make([]WorkflowNode, 0, n)

	for len(ordered) < n {
		next := -1
		for i := 0; i < n; i++ {
			if !visited[i] && inDeg[i] == 0 {
				next = i
				break
			}
		}
		if next == -1 {
			// Cycle detected in forward edges: break cleanly by original order.
			for i := 0; i < n; i++ {
				if !visited[i] {
					next = i
					break
				}
			}
		}
		visited[next] = true
		ordered = append(ordered, def.Nodes[next].Clone())
		for _, v := range adj[next] {
			if inDeg[v] > 0 {
				inDeg[v]--
			}
		}
	}

	return ordered
}

type activeWorkflowRun struct {
	emitMu         sync.Mutex // strictly ordered BEFORE mu; serializes persist + emit
	mu             sync.Mutex
	run            *WorkflowRun
	def            WorkflowDef
	opts           RunOptions
	cancel         context.CancelFunc
	done           chan struct{}
	steering       map[string][]string // nodeID (or "" broadcast) -> pending directives
	finished       bool
	lastLogEmit    time.Time
	logDirty       bool
	logTimer       *time.Timer
	lastLogNodeID  string
	lastLogMessage string
	lastLogTS      string
}

func (a *activeWorkflowRun) popSteering(nodeID string) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.steering) == 0 {
		return nil
	}
	var out []string
	if list := a.steering[""]; len(list) > 0 {
		out = append(out, list...)
		delete(a.steering, "")
	}
	if list := a.steering[nodeID]; len(list) > 0 {
		out = append(out, list...)
		delete(a.steering, nodeID)
	}
	return out
}

// Manager coordinates workflow persistence, routing, and live iterative self-loop execution.
type Manager struct {
	store    *Store
	mu       sync.RWMutex
	executor NodeExecutor
	emit     func(WorkflowRunEvent)
	onSteer  func(run *WorkflowRun, nodeID, directive string)
	active   map[string]*activeWorkflowRun
}

// NewManager creates a workflow Manager backed by <baseDir>/workflows/.
func NewManager(baseDir string, executor NodeExecutor, emit func(WorkflowRunEvent)) (*Manager, error) {
	st, err := NewStore(baseDir)
	if err != nil {
		return nil, err
	}
	return &Manager{
		store:    st,
		executor: executor,
		emit:     emit,
		active:   make(map[string]*activeWorkflowRun),
	}, nil
}

// Store returns the underlying workflow Store.
func (m *Manager) Store() *Store {
	return m.store
}

// SetExecutor replaces the NodeExecutor used for new workflow runs.
func (m *Manager) SetExecutor(executor NodeExecutor) {
	m.mu.Lock()
	m.executor = executor
	m.mu.Unlock()
}

// SetEmitter replaces the live event callback used for WorkflowRunEvent notifications.
func (m *Manager) SetEmitter(emit func(WorkflowRunEvent)) {
	m.mu.Lock()
	m.emit = emit
	m.mu.Unlock()
}

// SetOnSteer registers an optional hook invoked whenever an active run receives a SteerNode directive.
func (m *Manager) SetOnSteer(fn func(run *WorkflowRun, nodeID, directive string)) {
	m.mu.Lock()
	m.onSteer = fn
	m.mu.Unlock()
}

// ListWorkflows returns all built-in presets and saved custom workflows.
func (m *Manager) ListWorkflows() []WorkflowDef {
	return m.store.ListDefs()
}

// GetWorkflow retrieves a workflow definition by ID.
func (m *Manager) GetWorkflow(id string) (*WorkflowDef, error) {
	return m.store.GetDef(id)
}

// SaveWorkflow validates and saves a custom workflow (or creates a custom override copy of a built-in).
func (m *Manager) SaveWorkflow(def WorkflowDef) (*WorkflowDef, error) {
	return m.store.SaveDef(def)
}

// CloneWorkflow clones an existing workflow into a new custom workflow.
func (m *Manager) CloneWorkflow(id, newName string) (*WorkflowDef, error) {
	return m.store.CloneDef(id, newName)
}

// DeleteWorkflow deletes a custom workflow (built-in presets are protected).
func (m *Manager) DeleteWorkflow(id string) error {
	return m.store.DeleteDef(id)
}

// RecommendWorkflows ranks all known workflows for the given intent/platform/goal/target_path cues.
func (m *Manager) RecommendWorkflows(req RecommendRequest) []WorkflowRecommendation {
	return RecommendWorkflowsWithTarget(m.store.ListDefs(), req.IntentKind, req.Platform, req.Goal, req.TargetPath, req.HasHardening)
}

// AppendNodeLog appends a structured execution log entry to runID/nodeID in a thread-safe manner.
// For active runs, live node_updated emissions are throttled (~150ms) with a trailing-edge flush
// and persisted cleanly to runs/<runID>.json.
func (m *Manager) AppendNodeLog(runID, nodeID string, entry WorkflowNodeLogEntry) {
	cleanRunID := strings.TrimSpace(runID)
	cleanNodeID := strings.TrimSpace(nodeID)
	if !IsValidWorkflowID(cleanRunID) || cleanNodeID == "" {
		return
	}

	m.mu.RLock()
	active := m.active[cleanRunID]
	m.mu.RUnlock()

	if active != nil {
		m.appendNodeLogActive(active, cleanNodeID, entry)
		return
	}

	// Inactive/persisted run fallback.
	persisted, err := m.store.GetRun(cleanRunID)
	if err != nil || persisted == nil {
		return
	}
	ns, ok := persisted.NodeStates[cleanNodeID]
	if !ok || ns == nil {
		return
	}
	norm, valid := normalizeNodeLogEntry(entry, persisted.CurrentIteration)
	if !valid {
		return
	}
	ns.Logs = appendCappedNodeLog(ns.Logs, norm)
	persisted.UpdatedAt = norm.Timestamp
	_ = m.store.SaveRun(persisted)
}

func (m *Manager) appendNodeLogActive(active *activeWorkflowRun, nodeID string, entry WorkflowNodeLogEntry) {
	if active == nil || nodeID == "" {
		return
	}

	active.mu.Lock()
	if active.finished {
		active.mu.Unlock()
		return
	}
	st := active.run.NodeStates[nodeID]
	if st == nil {
		active.mu.Unlock()
		return
	}
	norm, valid := normalizeNodeLogEntry(entry, active.run.CurrentIteration)
	if !valid {
		active.mu.Unlock()
		return
	}
	st.Logs = appendCappedNodeLog(st.Logs, norm)
	active.run.UpdatedAt = norm.Timestamp

	now := time.Now()
	elapsed := now.Sub(active.lastLogEmit)
	if active.lastLogEmit.IsZero() || elapsed >= nodeLogEmitThrottle {
		clearPendingLogTimerLocked(active)
		active.mu.Unlock()

		active.emitMu.Lock()
		active.mu.Lock()
		if active.finished {
			active.mu.Unlock()
			active.emitMu.Unlock()
			return
		}
		snap := active.run.Clone()
		active.mu.Unlock()

		_ = m.store.SaveRun(snap)
		m.dispatchEvent(WorkflowRunEvent{
			Type:      EventNodeUpdated,
			Run:       snap,
			NodeID:    nodeID,
			Message:   norm.Message,
			Timestamp: norm.Timestamp,
		})
		active.emitMu.Unlock()
		return
	}

	// Within throttle window: coalesce into trailing-edge flush timer.
	active.logDirty = true
	active.lastLogNodeID = nodeID
	active.lastLogMessage = norm.Message
	active.lastLogTS = norm.Timestamp
	if active.logTimer == nil {
		remaining := nodeLogEmitThrottle - elapsed
		if remaining < time.Millisecond {
			remaining = time.Millisecond
		}
		active.logTimer = time.AfterFunc(remaining, func() {
			m.flushPendingLogEmit(active)
		})
	}
	active.mu.Unlock()
}

func (m *Manager) flushPendingLogEmit(active *activeWorkflowRun) {
	if active == nil {
		return
	}
	active.emitMu.Lock()
	defer active.emitMu.Unlock()

	active.mu.Lock()
	if active.finished || !active.logDirty {
		active.logTimer = nil
		active.mu.Unlock()
		return
	}
	active.logDirty = false
	active.logTimer = nil
	active.lastLogEmit = time.Now()
	nodeID := active.lastLogNodeID
	msg := active.lastLogMessage
	ts := active.lastLogTS
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339Nano)
	}
	snap := active.run.Clone()
	active.mu.Unlock()

	_ = m.store.SaveRun(snap)
	m.dispatchEvent(WorkflowRunEvent{
		Type:      EventNodeUpdated,
		Run:       snap,
		NodeID:    nodeID,
		Message:   msg,
		Timestamp: ts,
	})
}

func clearPendingLogTimerLocked(active *activeWorkflowRun) {
	active.logDirty = false
	active.lastLogEmit = time.Now()
	if active.logTimer != nil {
		active.logTimer.Stop()
		active.logTimer = nil
	}
}

// GetRun returns the latest snapshot of runID (live if active, persisted otherwise).
func (m *Manager) GetRun(runID string) (*WorkflowRun, error) {
	cleanID := strings.TrimSpace(runID)
	if !IsValidWorkflowID(cleanID) {
		return nil, fmt.Errorf("invalid workflow run id %q", runID)
	}
	m.mu.RLock()
	active := m.active[cleanID]
	m.mu.RUnlock()
	if active != nil {
		active.mu.Lock()
		snap := active.run.Clone()
		active.mu.Unlock()
		return snap, nil
	}
	return m.store.GetRun(cleanID)
}

// ListRuns returns recent workflow runs sorted newest first.
func (m *Manager) ListRuns(limit int) []WorkflowRun {
	return m.store.ListRuns(limit)
}

// StartRun validates req, initializes and persists a new WorkflowRun, launches the
// iterative self-looping runner in a managed goroutine, and returns the initial snapshot immediately.
func (m *Manager) StartRun(ctx context.Context, req StartRunRequest) (*WorkflowRun, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	wfID := strings.TrimSpace(req.WorkflowID)
	if wfID == "" {
		return nil, errors.New("workflow_id is required")
	}
	goal := strings.TrimSpace(req.Goal)
	if goal == "" {
		return nil, errors.New("goal is required")
	}

	def, err := m.store.GetDef(wfID)
	if err != nil {
		return nil, err
	}

	m.mu.RLock()
	executor := m.executor
	m.mu.RUnlock()
	if executor == nil {
		return nil, errors.New("workflow node executor is not configured")
	}

	var sanitizedImages []ai.ImageAttachment
	if len(req.ContextImages) > 0 {
		sanitizedImages, err = ai.SanitizeImageAttachments(req.ContextImages)
		if err != nil {
			return nil, fmt.Errorf("invalid context_images: %w", err)
		}
	}

	orderedNodes := TopoSortNodes(*def)
	maxIter := def.LoopPolicy.MaxIterations
	if req.MaxIterations > 0 {
		maxIter = clampIterations(req.MaxIterations)
	}
	if !def.LoopPolicy.Enabled {
		maxIter = 1
	} else {
		maxIter = clampIterations(maxIter)
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	nodeStates := make(map[string]*WorkflowNodeRunState, len(orderedNodes))
	for _, n := range orderedNodes {
		nodeStates[n.ID] = &WorkflowNodeRunState{
			NodeID:    n.ID,
			Status:    NodeStatusPending,
			Iteration: 0,
			Artifacts: []string{},
		}
	}

	run := &WorkflowRun{
		ID:               generateRunID(),
		WorkflowID:       def.ID,
		WorkflowName:     def.Name,
		Goal:             goal,
		Platform:         strings.ToLower(strings.TrimSpace(req.Platform)),
		CaseID:           strings.TrimSpace(req.CaseID),
		PackageID:        strings.TrimSpace(req.PackageID),
		TargetPath:       strings.TrimSpace(req.TargetPath),
		TargetAPK:        strings.TrimSpace(req.TargetAPK),
		Status:           RunStatusRunning,
		CurrentNodeID:    orderedNodes[0].ID,
		CurrentIteration: 1,
		MaxIterations:    maxIter,
		GoalAchieved:     false,
		NodeStates:       nodeStates,
		Iterations:       []WorkflowIterationLog{},
		StartedAt:        now,
		UpdatedAt:        now,
	}

	opts := RunOptions{
		DeviceSerial:      strings.TrimSpace(req.DeviceSerial),
		AllowIntel:        req.AllowIntel,
		UnbindStaleTarget: req.UnbindStaleTarget,
		ContextImages:     sanitizedImages,
	}

	return m.launchRun(ctx, run, *def, orderedNodes, 0, "", nil, opts, executor)
}

// CancelRun cancels an active workflow run and reports whether an active run was signalled.
func (m *Manager) CancelRun(runID string) bool {
	cleanID := strings.TrimSpace(runID)
	m.mu.RLock()
	active := m.active[cleanID]
	m.mu.RUnlock()
	if active == nil {
		return false
	}
	active.cancel()
	return true
}

// SteerNode records an operator steering directive for a running or persisted workflow run.
// For active runs, the directive is queued for immediate/next-node injection and forwarded to OnSteer.
func (m *Manager) SteerNode(runID, nodeID, directive string) (*WorkflowRun, error) {
	cleanRunID := strings.TrimSpace(runID)
	cleanNodeID := strings.TrimSpace(nodeID)
	cleanDirective := strings.TrimSpace(directive)
	if !IsValidWorkflowID(cleanRunID) {
		return nil, fmt.Errorf("invalid workflow run id %q", runID)
	}
	if cleanDirective == "" {
		return nil, errors.New("steering directive is required")
	}

	m.mu.RLock()
	active := m.active[cleanRunID]
	onSteer := m.onSteer
	m.mu.RUnlock()

	now := time.Now().UTC().Format(time.RFC3339Nano)

	if active != nil {
		active.emitMu.Lock()
		active.mu.Lock()
		if cleanNodeID != "" {
			if _, ok := active.run.NodeStates[cleanNodeID]; !ok {
				active.mu.Unlock()
				active.emitMu.Unlock()
				return nil, fmt.Errorf("node %q not found in run %q", cleanNodeID, cleanRunID)
			}
		}
		if active.steering == nil {
			active.steering = make(map[string][]string)
		}
		active.steering[cleanNodeID] = append(active.steering[cleanNodeID], cleanDirective)
		if cleanNodeID != "" {
			ns := active.run.NodeStates[cleanNodeID]
			ns.Reflection = appendReflectionLine(ns.Reflection, "Operator steer: "+cleanDirective)
			if entry, ok := normalizeNodeLogEntry(WorkflowNodeLogEntry{
				Timestamp: now,
				Iteration: active.run.CurrentIteration,
				Level:     LogLevelInfo,
				Source:    "steer",
				Message:   "Operator steer: " + cleanDirective,
			}, active.run.CurrentIteration); ok {
				ns.Logs = appendCappedNodeLog(ns.Logs, entry)
			}
		} else if curID := strings.TrimSpace(active.run.CurrentNodeID); curID != "" {
			if ns := active.run.NodeStates[curID]; ns != nil {
				if entry, ok := normalizeNodeLogEntry(WorkflowNodeLogEntry{
					Timestamp: now,
					Iteration: active.run.CurrentIteration,
					Level:     LogLevelInfo,
					Source:    "steer",
					Message:   "Operator steer (broadcast): " + cleanDirective,
				}, active.run.CurrentIteration); ok {
					ns.Logs = appendCappedNodeLog(ns.Logs, entry)
				}
			}
		}
		clearPendingLogTimerLocked(active)
		active.run.UpdatedAt = now
		snap := active.run.Clone()
		active.mu.Unlock()

		_ = m.store.SaveRun(snap)
		m.dispatchEvent(WorkflowRunEvent{
			Type:      EventNodeUpdated,
			Run:       snap,
			NodeID:    cleanNodeID,
			Message:   "Steering directive recorded: " + cleanDirective,
			Timestamp: now,
		})
		active.emitMu.Unlock()

		if onSteer != nil {
			onSteer(snap.Clone(), cleanNodeID, cleanDirective)
		}
		return snap, nil
	}

	// Inactive/persisted run: validate and record steering note on the persisted snapshot.
	persisted, err := m.store.GetRun(cleanRunID)
	if err != nil {
		return nil, err
	}
	if cleanNodeID != "" {
		ns, ok := persisted.NodeStates[cleanNodeID]
		if !ok || ns == nil {
			return nil, fmt.Errorf("node %q not found in run %q", cleanNodeID, cleanRunID)
		}
		ns.Reflection = appendReflectionLine(ns.Reflection, "Operator steer: "+cleanDirective)
		if entry, valid := normalizeNodeLogEntry(WorkflowNodeLogEntry{
			Timestamp: now,
			Iteration: persisted.CurrentIteration,
			Level:     LogLevelInfo,
			Source:    "steer",
			Message:   "Operator steer: " + cleanDirective,
		}, persisted.CurrentIteration); valid {
			ns.Logs = appendCappedNodeLog(ns.Logs, entry)
		}
	}
	persisted.UpdatedAt = now
	if err := m.store.SaveRun(persisted); err != nil {
		return nil, err
	}
	return persisted, nil
}

// RerunFromNode starts a fresh follow-up WorkflowRun beginning at nodeID while preserving
// all prior passed nodes' state and artifacts from runID and injecting directive.
func (m *Manager) RerunFromNode(ctx context.Context, runID, nodeID, directive string) (*WorkflowRun, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cleanRunID := strings.TrimSpace(runID)
	cleanNodeID := strings.TrimSpace(nodeID)
	cleanDirective := strings.TrimSpace(directive)
	if !IsValidWorkflowID(cleanRunID) {
		return nil, fmt.Errorf("invalid workflow run id %q", runID)
	}
	if cleanNodeID == "" {
		return nil, errors.New("node_id is required")
	}

	m.mu.RLock()
	_, isActive := m.active[cleanRunID]
	executor := m.executor
	m.mu.RUnlock()
	if isActive {
		return nil, fmt.Errorf("workflow run %q is still active; cancel it before re-running", cleanRunID)
	}
	if executor == nil {
		return nil, errors.New("workflow node executor is not configured")
	}

	prevRun, err := m.store.GetRun(cleanRunID)
	if err != nil {
		return nil, err
	}
	def, err := m.store.GetDef(prevRun.WorkflowID)
	if err != nil {
		return nil, err
	}

	orderedNodes := TopoSortNodes(*def)
	targetIdx := -1
	for i, n := range orderedNodes {
		if n.ID == cleanNodeID {
			targetIdx = i
			break
		}
	}
	if targetIdx < 0 {
		return nil, fmt.Errorf("node %q not found in workflow %q", cleanNodeID, def.ID)
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	nodeStates := make(map[string]*WorkflowNodeRunState, len(orderedNodes))
	var priorArtifacts []string
	var priorSummaries []string

	for i, n := range orderedNodes {
		if i < targetIdx {
			if prevState, ok := prevRun.NodeStates[n.ID]; ok && prevState != nil {
				cp := prevState.Clone()
				nodeStates[n.ID] = cp
				priorArtifacts = appendUniqueStrings(priorArtifacts, cp.Artifacts...)
				if strings.TrimSpace(cp.Summary) != "" {
					priorSummaries = append(priorSummaries, fmt.Sprintf("%s: %s", n.Label, strings.TrimSpace(cp.Summary)))
				}
				continue
			}
		}
		nodeStates[n.ID] = &WorkflowNodeRunState{
			NodeID:    n.ID,
			Status:    NodeStatusPending,
			Iteration: 0,
			Artifacts: []string{},
		}
	}

	maxIter := prevRun.MaxIterations
	if maxIter < MinLoopIterations {
		maxIter = def.LoopPolicy.MaxIterations
	}
	if !def.LoopPolicy.Enabled {
		maxIter = 1
	} else {
		maxIter = clampIterations(maxIter)
	}

	var dirParts []string
	dirParts = append(dirParts, fmt.Sprintf("[Rerun from node %s (prior run %s)]", cleanNodeID, prevRun.ID))
	if cleanDirective != "" {
		dirParts = append(dirParts, "Operator directive: "+cleanDirective)
	}
	if len(priorArtifacts) > 0 {
		dirParts = append(dirParts, "Preserved prior artifacts: "+strings.Join(priorArtifacts, ", "))
	}
	if len(priorSummaries) > 0 {
		dirParts = append(dirParts, "Prior completed steps:\n- "+strings.Join(priorSummaries, "\n- "))
	}
	initialDirective := strings.Join(dirParts, "\n")

	freshRun := &WorkflowRun{
		ID:               generateRunID(),
		WorkflowID:       def.ID,
		WorkflowName:     def.Name,
		SessionID:        prevRun.SessionID,
		Goal:             prevRun.Goal,
		Platform:         prevRun.Platform,
		CaseID:           prevRun.CaseID,
		PackageID:        prevRun.PackageID,
		TargetPath:       prevRun.TargetPath,
		TargetAPK:        prevRun.TargetAPK,
		Status:           RunStatusRunning,
		CurrentNodeID:    orderedNodes[targetIdx].ID,
		CurrentIteration: 1,
		MaxIterations:    maxIter,
		GoalAchieved:     false,
		NodeStates:       nodeStates,
		Iterations:       []WorkflowIterationLog{},
		StartedAt:        now,
		UpdatedAt:        now,
	}

	return m.launchRun(ctx, freshRun, *def, orderedNodes, targetIdx, initialDirective, priorArtifacts, RunOptions{}, executor)
}

// WaitRun blocks until runID completes or timeout expires, returning the final snapshot and completion flag.
func (m *Manager) WaitRun(runID string, timeout time.Duration) (*WorkflowRun, bool) {
	cleanID := strings.TrimSpace(runID)
	m.mu.RLock()
	active := m.active[cleanID]
	m.mu.RUnlock()

	if active != nil {
		if timeout <= 0 {
			<-active.done
		} else {
			timer := time.NewTimer(timeout)
			defer timer.Stop()
			select {
			case <-active.done:
			case <-timer.C:
				snap, _ := m.GetRun(cleanID)
				return snap, false
			}
		}
	}
	snap, _ := m.GetRun(cleanID)
	return snap, true
}

// Shutdown cancels all active workflow runs and waits briefly for goroutines to unwind cleanly.
func (m *Manager) Shutdown() {
	m.mu.RLock()
	runs := make([]*activeWorkflowRun, 0, len(m.active))
	for _, r := range m.active {
		runs = append(runs, r)
	}
	m.mu.RUnlock()

	for _, r := range runs {
		r.cancel()
	}
	if len(runs) == 0 {
		return
	}
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for _, r := range runs {
		select {
		case <-r.done:
		case <-deadline.C:
			return
		}
	}
}

func (m *Manager) launchRun(
	parentCtx context.Context,
	run *WorkflowRun,
	def WorkflowDef,
	orderedNodes []WorkflowNode,
	startIdx int,
	initialDirective string,
	initialArtifacts []string,
	opts RunOptions,
	executor NodeExecutor,
) (*WorkflowRun, error) {
	runCtx, cancel := context.WithCancel(parentCtx)
	active := &activeWorkflowRun{
		run:      run.Clone(),
		def:      def.Clone(),
		opts:     opts,
		cancel:   cancel,
		done:     make(chan struct{}),
		steering: make(map[string][]string),
	}

	// Register active slot and emit initial run_started synchronously before launching goroutine.
	m.mu.Lock()
	m.active[run.ID] = active
	m.mu.Unlock()

	active.emitMu.Lock()
	initialSnap := active.run.Clone()
	if err := m.store.SaveRun(initialSnap); err != nil {
		active.emitMu.Unlock()
		m.mu.Lock()
		delete(m.active, run.ID)
		m.mu.Unlock()
		cancel()
		close(active.done)
		return nil, err
	}
	m.dispatchEvent(WorkflowRunEvent{
		Type:      EventRunStarted,
		Run:       initialSnap,
		NodeID:    initialSnap.CurrentNodeID,
		Message:   fmt.Sprintf("Workflow %q started (max %d iteration(s)).", def.Name, initialSnap.MaxIterations),
		Timestamp: initialSnap.StartedAt,
	})
	active.emitMu.Unlock()

	go func() {
		defer func() {
			active.emitMu.Lock()
			active.mu.Lock()
			active.finished = true
			clearPendingLogTimerLocked(active)
			active.mu.Unlock()
			active.emitMu.Unlock()

			m.mu.Lock()
			if m.active[run.ID] == active {
				delete(m.active, run.ID)
			}
			m.mu.Unlock()
			cancel()
			close(active.done)
		}()

		m.executeRunLoop(runCtx, active, orderedNodes, startIdx, initialDirective, initialArtifacts, executor)
	}()

	return initialSnap.Clone(), nil
}

func (m *Manager) executeRunLoop(
	runCtx context.Context,
	active *activeWorkflowRun,
	orderedNodes []WorkflowNode,
	startIdx int,
	feedbackDirective string,
	priorArtifacts []string,
	executor NodeExecutor,
) {
	idxByID := make(map[string]int, len(orderedNodes))
	hasVerifyNode := false
	for i, n := range orderedNodes {
		idxByID[n.ID] = i
		if n.Kind == NodeKindVerifyParity {
			hasVerifyNode = true
		}
	}

	loopBackBySource := make(map[string][]WorkflowEdge)
	for _, e := range active.def.Edges {
		if e.Kind == EdgeKindLoopBack {
			loopBackBySource[e.Source] = append(loopBackBySource[e.Source], e)
		}
	}

	curStart := startIdx
	curDirective := feedbackDirective
	collectedArtifacts := appendUniqueStrings(nil, priorArtifacts...)

	finalizeCancelled := func(nodeID string) {
		now := time.Now().UTC().Format(time.RFC3339Nano)
		active.emitMu.Lock()
		active.mu.Lock()
		clearPendingLogTimerLocked(active)
		if nodeID != "" {
			if ns := active.run.NodeStates[nodeID]; ns != nil && (ns.Status == NodeStatusRunning || ns.Status == NodeStatusLooping) {
				ns.Status = NodeStatusSkipped
				ns.EndedAt = now
				if ns.Error == "" {
					ns.Error = "cancelled"
				}
				if entry, ok := normalizeNodeLogEntry(WorkflowNodeLogEntry{
					Timestamp: now,
					Iteration: active.run.CurrentIteration,
					Level:     LogLevelWarn,
					Source:    "runner",
					Message:   "Node execution cancelled.",
				}, active.run.CurrentIteration); ok {
					ns.Logs = appendCappedNodeLog(ns.Logs, entry)
				}
			}
		}
		for _, n := range orderedNodes {
			if ns := active.run.NodeStates[n.ID]; ns != nil && (ns.Status == NodeStatusPending || ns.Status == NodeStatusLooping) {
				ns.Status = NodeStatusSkipped
			}
		}
		active.run.Status = RunStatusCancelled
		active.run.UpdatedAt = now
		active.run.CompletedAt = now
		snap := active.run.Clone()
		active.mu.Unlock()

		_ = m.store.SaveRun(snap)
		m.dispatchEvent(WorkflowRunEvent{
			Type:      EventRunCancelled,
			Run:       snap,
			NodeID:    nodeID,
			Message:   "Workflow run cancelled.",
			Timestamp: now,
		})
		active.emitMu.Unlock()
	}

	for {
		loopTriggered := false

		for idx := curStart; idx < len(orderedNodes); idx++ {
			if runCtx.Err() != nil {
				finalizeCancelled(orderedNodes[idx].ID)
				return
			}

			node := orderedNodes[idx]
			nodeStart := time.Now()
			startTS := nodeStart.UTC().Format(time.RFC3339Nano)

			// Combine loop feedback directive + any queued operator steering notes for this node.
			steerNotes := active.popSteering(node.ID)
			nodeDirective := combineDirectives(curDirective, steerNotes)

			// Mark node running and emit node_updated.
			active.emitMu.Lock()
			active.mu.Lock()
			clearPendingLogTimerLocked(active)
			curIter := active.run.CurrentIteration
			ns := active.run.NodeStates[node.ID]
			if ns == nil {
				ns = &WorkflowNodeRunState{NodeID: node.ID, Artifacts: []string{}}
				active.run.NodeStates[node.ID] = ns
			}
			ns.Status = NodeStatusRunning
			ns.Iteration = curIter
			ns.StartedAt = startTS
			ns.EndedAt = ""
			ns.Error = ""
			if entry, ok := normalizeNodeLogEntry(WorkflowNodeLogEntry{
				Timestamp: startTS,
				Iteration: curIter,
				Level:     LogLevelInfo,
				Source:    "runner",
				Message: fmt.Sprintf("Started node %q (kind=%s, role=%s, iteration %d/%d).",
					node.Label, node.Kind, firstNonEmptyString(node.Role, "default"), curIter, active.run.MaxIterations),
			}, curIter); ok {
				ns.Logs = appendCappedNodeLog(ns.Logs, entry)
			}
			if strings.TrimSpace(nodeDirective) != "" {
				if entry, ok := normalizeNodeLogEntry(WorkflowNodeLogEntry{
					Timestamp: startTS,
					Iteration: curIter,
					Level:     LogLevelInfo,
					Source:    "runner",
					Message:   "Directive: " + truncateLogRunes(nodeDirective, 1200),
				}, curIter); ok {
					ns.Logs = appendCappedNodeLog(ns.Logs, entry)
				}
			}
			active.run.Status = RunStatusRunning
			active.run.CurrentNodeID = node.ID
			active.run.UpdatedAt = startTS
			runSnap := active.run.Clone()
			active.mu.Unlock()

			_ = m.store.SaveRun(runSnap)
			m.dispatchEvent(WorkflowRunEvent{
				Type:      EventNodeUpdated,
				Run:       runSnap,
				NodeID:    node.ID,
				Message:   fmt.Sprintf("Running node %q (iteration %d/%d).", node.Label, curIter, runSnap.MaxIterations),
				Timestamp: startTS,
			})
			active.emitMu.Unlock()

			// Prepare node context with timeout, transient run options, live progress hook, and live log hook.
			nodeCtx := WithRunOptions(runCtx, active.opts)
			var cancelNode context.CancelFunc
			if node.TimeoutSec > 0 {
				nodeCtx, cancelNode = context.WithTimeout(nodeCtx, time.Duration(node.TimeoutSec)*time.Second)
			}
			nodeCtx = context.WithValue(nodeCtx, nodeLogCtxKey{}, func(entry WorkflowNodeLogEntry) {
				if entry.Iteration <= 0 {
					entry.Iteration = curIter
				}
				m.appendNodeLogActive(active, node.ID, entry)
			})
			nodeCtx = context.WithValue(nodeCtx, nodeProgressCtxKey{}, func(upd NodeProgressUpdate) {
				ts := time.Now().UTC().Format(time.RFC3339Nano)
				active.emitMu.Lock()
				active.mu.Lock()
				if active.finished || active.run.CurrentNodeID != node.ID {
					active.mu.Unlock()
					active.emitMu.Unlock()
					return
				}
				clearPendingLogTimerLocked(active)
				st := active.run.NodeStates[node.ID]
				if st == nil {
					active.mu.Unlock()
					active.emitMu.Unlock()
					return
				}
				if strings.TrimSpace(upd.Summary) != "" {
					st.Summary = strings.TrimSpace(upd.Summary)
				}
				if upd.EvidenceCount > st.EvidenceCount {
					st.EvidenceCount = upd.EvidenceCount
				}
				if len(upd.Artifacts) > 0 {
					st.Artifacts = appendUniqueStrings(st.Artifacts, upd.Artifacts...)
				}
				if strings.TrimSpace(upd.SwarmLaneID) != "" {
					st.SwarmLaneID = strings.TrimSpace(upd.SwarmLaneID)
				}
				if strings.TrimSpace(upd.SessionID) != "" {
					active.run.SessionID = strings.TrimSpace(upd.SessionID)
				}
				active.run.UpdatedAt = ts
				snap := active.run.Clone()
				active.mu.Unlock()

				_ = m.store.SaveRun(snap)
				var progressSummary string
				if snapSt := snap.NodeStates[node.ID]; snapSt != nil {
					progressSummary = snapSt.Summary
				}
				m.dispatchEvent(WorkflowRunEvent{
					Type:      EventNodeUpdated,
					Run:       snap,
					NodeID:    node.ID,
					Message:   progressSummary,
					Timestamp: ts,
				})
				active.emitMu.Unlock()
			})

			outcome, execErr := executor.ExecuteNode(nodeCtx, runSnap.Clone(), node, curIter, nodeDirective)
			if cancelNode != nil {
				cancelNode()
			}

			// If parent run context was cancelled during execution, finalize immediately as cancelled.
			if runCtx.Err() != nil {
				finalizeCancelled(node.ID)
				return
			}

			elapsedMS := time.Since(nodeStart).Milliseconds()
			endTS := time.Now().UTC().Format(time.RFC3339Nano)

			if execErr != nil {
				outcome.Passed = false
				if strings.TrimSpace(outcome.Error) == "" {
					outcome.Error = execErr.Error()
				}
			}

			// Honor exit policy signals when node succeeded structurally.
			if outcome.Passed && !outcome.GoalAchieved && (node.Kind == NodeKindVerifyParity || node.Kind == NodeKindRestoreAlgo) {
				switch active.def.LoopPolicy.ExitCondition {
				case ExitCondConfidenceThreshold:
					if active.def.LoopPolicy.TargetScore > 0 && outcome.Confidence >= active.def.LoopPolicy.TargetScore {
						outcome.GoalAchieved = true
					}
				case ExitCondArtifactPresent:
					if len(outcome.Artifacts) > 0 {
						outcome.GoalAchieved = true
					}
				}
			}

			// Update node completion state and flush any throttled node logs immediately.
			active.emitMu.Lock()
			active.mu.Lock()
			clearPendingLogTimerLocked(active)
			st := active.run.NodeStates[node.ID]
			st.Iteration = curIter
			st.EndedAt = endTS
			st.DurationMS = elapsedMS
			if strings.TrimSpace(outcome.Summary) != "" {
				st.Summary = strings.TrimSpace(outcome.Summary)
			}
			st.Error = strings.TrimSpace(outcome.Error)
			if outcome.EvidenceCount > 0 {
				st.EvidenceCount = outcome.EvidenceCount
			}
			if len(outcome.Artifacts) > 0 {
				st.Artifacts = appendUniqueStrings(st.Artifacts, outcome.Artifacts...)
				collectedArtifacts = appendUniqueStrings(collectedArtifacts, outcome.Artifacts...)
			}
			for _, rawLog := range outcome.Logs {
				if norm, ok := normalizeNodeLogEntry(rawLog, curIter); ok {
					st.Logs = appendCappedNodeLog(st.Logs, norm)
				}
			}
			if strings.TrimSpace(outcome.Reflection) != "" {
				st.Reflection = strings.TrimSpace(outcome.Reflection)
			}
			if strings.TrimSpace(outcome.SwarmLaneID) != "" {
				st.SwarmLaneID = strings.TrimSpace(outcome.SwarmLaneID)
			}
			if strings.TrimSpace(outcome.SessionID) != "" {
				active.run.SessionID = strings.TrimSpace(outcome.SessionID)
			}
			if outcome.Passed {
				st.Status = NodeStatusPassed
				msg := fmt.Sprintf("Completed node %q in %dms (evidence=%d, artifacts=%d).", node.Label, elapsedMS, st.EvidenceCount, len(st.Artifacts))
				if st.Summary != "" {
					msg += " Summary: " + truncateLogRunes(st.Summary, 600)
				}
				if entry, ok := normalizeNodeLogEntry(WorkflowNodeLogEntry{
					Timestamp: endTS,
					Iteration: curIter,
					Level:     LogLevelOK,
					Source:    "runner",
					Message:   msg,
				}, curIter); ok {
					st.Logs = appendCappedNodeLog(st.Logs, entry)
				}
			} else {
				st.Status = NodeStatusFailed
				failMsg := fmt.Sprintf("Node %q failed in %dms: %s", node.Label, elapsedMS, firstNonEmptyString(st.Error, st.Summary, "execution failed"))
				if entry, ok := normalizeNodeLogEntry(WorkflowNodeLogEntry{
					Timestamp: endTS,
					Iteration: curIter,
					Level:     LogLevelError,
					Source:    "runner",
					Message:   failMsg,
				}, curIter); ok {
					st.Logs = appendCappedNodeLog(st.Logs, entry)
				}
				if st.Reflection != "" && !strings.EqualFold(st.Reflection, st.Error) {
					if entry, ok := normalizeNodeLogEntry(WorkflowNodeLogEntry{
						Timestamp: endTS,
						Iteration: curIter,
						Level:     LogLevelWarn,
						Source:    "runner",
						Message:   "Reflection: " + st.Reflection,
					}, curIter); ok {
						st.Logs = appendCappedNodeLog(st.Logs, entry)
					}
				}
			}
			if outcome.GoalAchieved {
				active.run.GoalAchieved = true
			}
			active.run.UpdatedAt = endTS
			nodeDoneSnap := active.run.Clone()
			active.mu.Unlock()

			_ = m.store.SaveRun(nodeDoneSnap)
			var doneSummary, doneErr, doneStatus string
			if doneSt := nodeDoneSnap.NodeStates[node.ID]; doneSt != nil {
				doneSummary = doneSt.Summary
				doneErr = doneSt.Error
				doneStatus = doneSt.Status
			}
			m.dispatchEvent(WorkflowRunEvent{
				Type:      EventNodeUpdated,
				Run:       nodeDoneSnap,
				NodeID:    node.ID,
				Message:   firstNonEmptyString(doneSummary, doneErr, fmt.Sprintf("Node %q finished (%s).", node.Label, doneStatus)),
				Timestamp: endTS,
			})
			active.emitMu.Unlock()

			// Evaluate outgoing loop_back edges for self-looping convergence.
			if edge, reason, ok := selectTriggeredLoopBack(active.def, node, outcome, curIter, nodeDoneSnap.MaxIterations, loopBackBySource[node.ID], idxByID); ok {
				targetIdx := idxByID[edge.Target]
				loopTS := time.Now().UTC().Format(time.RFC3339Nano)
				failureSummary := summarizeLoopFailure(outcome)
				nextDirective := buildNextIterationDirective(active.def.LoopPolicy, node, curIter, curIter+1, failureSummary, outcome.Reflection, collectedArtifacts)

				active.emitMu.Lock()
				active.mu.Lock()
				clearPendingLogTimerLocked(active)
				if trigState := active.run.NodeStates[node.ID]; trigState != nil {
					if entry, ok := normalizeNodeLogEntry(WorkflowNodeLogEntry{
						Timestamp: loopTS,
						Iteration: curIter,
						Level:     LogLevelWarn,
						Source:    "runner",
						Message:   fmt.Sprintf("Loop-back triggered (iter %d -> %d) to %q (reason=%s): %s", curIter, curIter+1, edge.Target, reason, failureSummary),
					}, curIter); ok {
						trigState.Logs = appendCappedNodeLog(trigState.Logs, entry)
					}
				}
				active.run.Iterations = append(active.run.Iterations, WorkflowIterationLog{
					Iteration:      curIter,
					TriggerNodeID:  node.ID,
					LoopBackToID:   edge.Target,
					Reason:         reason,
					FailureSummary: failureSummary,
					NextDirective:  nextDirective,
					Timestamp:      loopTS,
				})
				active.run.CurrentIteration = curIter + 1
				active.run.Status = RunStatusLooping
				active.run.CurrentNodeID = edge.Target
				active.run.UpdatedAt = loopTS

				// Reset nodes from targetIdx onward to "looping", preserving Iteration & prior Reflection.
				for rIdx := targetIdx; rIdx < len(orderedNodes); rIdx++ {
					resetNode := orderedNodes[rIdx]
					if rState := active.run.NodeStates[resetNode.ID]; rState != nil {
						rState.Status = NodeStatusLooping
						rState.Error = ""
					}
				}
				loopSnap := active.run.Clone()
				active.mu.Unlock()

				_ = m.store.SaveRun(loopSnap)
				m.dispatchEvent(WorkflowRunEvent{
					Type:      EventIterationLoop,
					Run:       loopSnap,
					NodeID:    edge.Target,
					Message:   fmt.Sprintf("Iteration %d -> %d: looping back from %s to %s (%s).", curIter, curIter+1, node.ID, edge.Target, reason),
					Timestamp: loopTS,
				})
				active.emitMu.Unlock()

				curStart = targetIdx
				curDirective = nextDirective
				loopTriggered = true
				break
			}

			// No eligible loop-back triggered: if node failed, abort downstream nodes and fail run cleanly.
			if !outcome.Passed {
				failTS := time.Now().UTC().Format(time.RFC3339Nano)
				active.emitMu.Lock()
				active.mu.Lock()
				clearPendingLogTimerLocked(active)
				for sIdx := idx + 1; sIdx < len(orderedNodes); sIdx++ {
					if sState := active.run.NodeStates[orderedNodes[sIdx].ID]; sState != nil && (sState.Status == NodeStatusPending || sState.Status == NodeStatusLooping) {
						sState.Status = NodeStatusSkipped
					}
				}
				active.run.Status = RunStatusFailed
				active.run.UpdatedAt = failTS
				active.run.CompletedAt = failTS
				failSnap := active.run.Clone()
				active.mu.Unlock()

				_ = m.store.SaveRun(failSnap)
				m.dispatchEvent(WorkflowRunEvent{
					Type:      EventRunFailed,
					Run:       failSnap,
					NodeID:    node.ID,
					Message:   firstNonEmptyString(outcome.Error, outcome.Summary, fmt.Sprintf("Workflow failed at node %q.", node.Label)),
					Timestamp: failTS,
				})
				active.emitMu.Unlock()
				return
			}
		}

		if !loopTriggered {
			break
		}
	}

	// All nodes finished cleanly.
	doneTS := time.Now().UTC().Format(time.RFC3339Nano)
	active.emitMu.Lock()
	active.mu.Lock()
	clearPendingLogTimerLocked(active)
	if !hasVerifyNode {
		active.run.GoalAchieved = true
	}
	active.run.Status = RunStatusCompleted
	active.run.UpdatedAt = doneTS
	active.run.CompletedAt = doneTS
	doneSnap := active.run.Clone()
	active.mu.Unlock()

	_ = m.store.SaveRun(doneSnap)
	m.dispatchEvent(WorkflowRunEvent{
		Type:      EventRunCompleted,
		Run:       doneSnap,
		NodeID:    doneSnap.CurrentNodeID,
		Message:   fmt.Sprintf("Workflow completed (iteration %d/%d, goal_achieved=%v).", doneSnap.CurrentIteration, doneSnap.MaxIterations, doneSnap.GoalAchieved),
		Timestamp: doneTS,
	})
	active.emitMu.Unlock()
}

func (m *Manager) dispatchEvent(ev WorkflowRunEvent) {
	m.mu.RLock()
	emit := m.emit
	m.mu.RUnlock()
	if emit != nil {
		emit(ev)
	}
}

func selectTriggeredLoopBack(
	def WorkflowDef,
	node WorkflowNode,
	outcome NodeExecOutcome,
	currentIter int,
	maxIter int,
	outgoing []WorkflowEdge,
	idxByID map[string]int,
) (WorkflowEdge, string, bool) {
	if !def.LoopPolicy.Enabled || currentIter >= maxIter || len(outgoing) == 0 {
		return WorkflowEdge{}, "", false
	}

	isVerificationNode := node.Kind == NodeKindVerifyParity || node.Kind == NodeKindRestoreAlgo
	lowConfidence := def.LoopPolicy.TargetScore > 0 && outcome.Confidence < def.LoopPolicy.TargetScore

	for _, e := range outgoing {
		if _, ok := idxByID[e.Target]; !ok {
			continue
		}
		cond := e.Condition
		if cond == "" {
			cond = EdgeCondOnVerifyFail
		}
		switch cond {
		case EdgeCondAlways:
			if !outcome.GoalAchieved {
				return e, "always_iterate_until_goal", true
			}
		case EdgeCondOnLowConfidence:
			if !outcome.Passed {
				return e, "node_failed", true
			}
			if lowConfidence {
				return e, "low_confidence", true
			}
			if isVerificationNode && !outcome.GoalAchieved {
				return e, "goal_not_achieved", true
			}
		case EdgeCondOnMissingEvidence:
			if !outcome.Passed {
				return e, "node_failed", true
			}
			if outcome.EvidenceCount == 0 {
				return e, "missing_evidence", true
			}
			if isVerificationNode && !outcome.GoalAchieved {
				return e, "goal_not_achieved", true
			}
		default: // EdgeCondOnVerifyFail
			if !outcome.Passed {
				return e, "verify_failed", true
			}
			if isVerificationNode && !outcome.GoalAchieved {
				return e, "goal_not_achieved", true
			}
			if def.LoopPolicy.ExitCondition == ExitCondConfidenceThreshold && lowConfidence {
				return e, "confidence_below_target", true
			}
			if def.LoopPolicy.ExitCondition == ExitCondArtifactPresent && len(outcome.Artifacts) == 0 {
				return e, "artifact_missing", true
			}
		}
	}
	return WorkflowEdge{}, "", false
}

func summarizeLoopFailure(outcome NodeExecOutcome) string {
	var parts []string
	if s := strings.TrimSpace(outcome.Error); s != "" {
		parts = append(parts, s)
	}
	if s := strings.TrimSpace(outcome.Reflection); s != "" && !containsCaseFold(parts, s) {
		parts = append(parts, s)
	}
	if len(parts) == 0 {
		if s := strings.TrimSpace(outcome.Summary); s != "" {
			parts = append(parts, s)
		}
	}
	if len(parts) == 0 {
		return "Verification did not satisfy exit criteria."
	}
	return strings.Join(parts, " | ")
}

func buildNextIterationDirective(
	policy WorkflowLoopPolicy,
	triggerNode WorkflowNode,
	fromIter int,
	toIter int,
	failureSummary string,
	reflection string,
	priorArtifacts []string,
) string {
	var parts []string
	parts = append(parts, fmt.Sprintf("[Self-Loop Iteration %d -> %d | Triggered by %s (%s)]", fromIter, toIter, triggerNode.Label, triggerNode.ID))
	if fp := strings.TrimSpace(policy.FeedbackPrompt); fp != "" {
		parts = append(parts, "Loop Policy Guidance: "+fp)
	}
	if fs := strings.TrimSpace(failureSummary); fs != "" {
		parts = append(parts, "Prior Failure Summary: "+fs)
	}
	if rf := strings.TrimSpace(reflection); rf != "" && rf != strings.TrimSpace(failureSummary) {
		parts = append(parts, "Node Reflection: "+rf)
	}
	if len(priorArtifacts) > 0 {
		parts = append(parts, "Prior Artifacts: "+strings.Join(priorArtifacts, ", "))
	}
	return strings.Join(parts, "\n")
}

func combineDirectives(base string, steerNotes []string) string {
	var parts []string
	if s := strings.TrimSpace(base); s != "" {
		parts = append(parts, s)
	}
	for _, note := range steerNotes {
		if n := strings.TrimSpace(note); n != "" {
			parts = append(parts, "Operator Steering Directive: "+n)
		}
	}
	return strings.Join(parts, "\n\n")
}

func appendReflectionLine(existing, line string) string {
	e := strings.TrimSpace(existing)
	l := strings.TrimSpace(line)
	if l == "" {
		return e
	}
	if e == "" {
		return l
	}
	return e + "\n" + l
}

func appendUniqueStrings(base []string, items ...string) []string {
	seen := make(map[string]struct{}, len(base)+len(items))
	out := make([]string, 0, len(base)+len(items))
	for _, v := range base {
		t := strings.TrimSpace(v)
		if t == "" {
			continue
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	for _, v := range items {
		t := strings.TrimSpace(v)
		if t == "" {
			continue
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func containsCaseFold(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), strings.TrimSpace(target)) {
			return true
		}
	}
	return false
}

func clampIterations(v int) int {
	return clampInt(v, MinLoopIterations, MaxAllowedIterations)
}

func normalizeNodeLogLevel(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case LogLevelInfo, LogLevelTool, LogLevelThought, LogLevelWarn, LogLevelError, LogLevelOK:
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return LogLevelInfo
	}
}

func truncateLogRunes(s string, maxRunes int) string {
	trimmed := strings.TrimSpace(s)
	if maxRunes <= 0 || utf8.RuneCountInString(trimmed) <= maxRunes {
		return trimmed
	}
	if maxRunes <= 3 {
		r := []rune(trimmed)
		return string(r[:maxRunes])
	}
	r := []rune(trimmed)
	return string(r[:maxRunes-3]) + "..."
}

func normalizeNodeLogEntry(entry WorkflowNodeLogEntry, defaultIteration int) (WorkflowNodeLogEntry, bool) {
	msg := truncateLogRunes(entry.Message, MaxNodeLogMessageRunes)
	if msg == "" {
		return WorkflowNodeLogEntry{}, false
	}
	ts := strings.TrimSpace(entry.Timestamp)
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339Nano)
	}
	iter := entry.Iteration
	if iter <= 0 && defaultIteration > 0 {
		iter = defaultIteration
	}
	return WorkflowNodeLogEntry{
		Timestamp: ts,
		Iteration: iter,
		Level:     normalizeNodeLogLevel(entry.Level),
		Source:    truncateLogRunes(entry.Source, 120),
		Message:   msg,
	}, true
}

func appendCappedNodeLog(logs []WorkflowNodeLogEntry, entry WorkflowNodeLogEntry) []WorkflowNodeLogEntry {
	if len(logs) < MaxNodeLogEntries {
		return append(logs, entry)
	}
	if len(logs) > MaxNodeLogEntries {
		logs = capNodeLogs(logs)
	}
	// Preserve first MaxNodeLogHeadKeep (20) entries for startup context and newest 180 entries.
	copy(logs[MaxNodeLogHeadKeep:], logs[MaxNodeLogHeadKeep+1:])
	logs[len(logs)-1] = entry
	return logs
}

func capNodeLogs(logs []WorkflowNodeLogEntry) []WorkflowNodeLogEntry {
	if len(logs) <= MaxNodeLogEntries {
		return logs
	}
	tailKeep := MaxNodeLogEntries - MaxNodeLogHeadKeep
	out := make([]WorkflowNodeLogEntry, 0, MaxNodeLogEntries)
	out = append(out, logs[:MaxNodeLogHeadKeep]...)
	out = append(out, logs[len(logs)-tailKeep:]...)
	return out
}
