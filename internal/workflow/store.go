package workflow

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/overkazaf/cap/internal/fsutil"
)

var safeWorkflowIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}$`)
var safeNodeIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

var validNodeKindAllowlist = map[WorkflowNodeKind]struct{}{
	NodeKindIntentGate:     {},
	NodeKindAcquirePkg:     {},
	NodeKindIntelSearch:    {},
	NodeKindStaticRE:       {},
	NodeKindDynamicHook:    {},
	NodeKindEmulate:        {},
	NodeKindRestoreAlgo:    {},
	NodeKindVerifyParity:   {},
	NodeKindPublishGateway: {},
	NodeKindCustomAgent:    {},
	NodeKindPrompt:         {},
	NodeKindREWriteup:      {},
}

func isAllowedNodeKind(k WorkflowNodeKind) bool {
	if _, ok := validNodeKindAllowlist[k]; ok {
		return true
	}
	return IsValidNodeKind(k)
}

// IsValidWorkflowID reports whether id is non-empty and strictly path-traversal safe.
func IsValidWorkflowID(id string) bool {
	return safeWorkflowIDRe.MatchString(id)
}

// ValidateWorkflow validates and normalizes def in place.
// Rules enforced:
//   - non-empty name
//   - if ID is set, must be path-traversal safe ([a-zA-Z0-9][a-zA-Z0-9_-]{0,79})
//   - 1..20 nodes with unique, valid IDs, valid WorkflowNodeKind, and non-empty labels
//   - edges reference valid source and target node IDs
//   - no self-edge on forward edges
//   - LoopPolicy.MaxIterations within 1..MaxAllowedIterations (50); values > 50 are rejected
func ValidateWorkflow(def *WorkflowDef) error {
	if def == nil {
		return errors.New("workflow definition is required")
	}

	def.ID = strings.TrimSpace(def.ID)
	if def.ID != "" && !IsValidWorkflowID(def.ID) {
		return fmt.Errorf("invalid workflow id %q: must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}$", def.ID)
	}

	def.Name = strings.TrimSpace(def.Name)
	if def.Name == "" {
		return errors.New("workflow name is required")
	}
	if len([]rune(def.Name)) > 120 {
		return errors.New("workflow name exceeds 120 characters")
	}
	def.Description = strings.TrimSpace(def.Description)
	def.Category = strings.ToLower(strings.TrimSpace(def.Category))

	// Normalize platforms & intent_kinds to non-nil deduplicated slices.
	def.Platforms = normalizeStringSlice(def.Platforms, true)
	def.IntentKinds = normalizeStringSlice(def.IntentKinds, true)

	if len(def.Nodes) < MinWorkflowNodes || len(def.Nodes) > MaxWorkflowNodes {
		return fmt.Errorf("workflow must contain between %d and %d nodes (got %d)", MinWorkflowNodes, MaxWorkflowNodes, len(def.Nodes))
	}

	nodeSet := make(map[string]struct{}, len(def.Nodes))
	for i := range def.Nodes {
		n := &def.Nodes[i]
		n.ID = strings.TrimSpace(n.ID)
		if !safeNodeIDRe.MatchString(n.ID) {
			return fmt.Errorf("node[%d] has invalid id %q: must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$", i, n.ID)
		}
		if _, dup := nodeSet[n.ID]; dup {
			return fmt.Errorf("duplicate node id %q", n.ID)
		}
		nodeSet[n.ID] = struct{}{}

		if !isAllowedNodeKind(n.Kind) {
			return fmt.Errorf("node %q has unsupported kind %q", n.ID, n.Kind)
		}
		if err := validateNodeConfig(n); err != nil {
			return err
		}
		n.Label = strings.TrimSpace(n.Label)
		if n.Label == "" {
			return fmt.Errorf("node %q requires a non-empty label", n.ID)
		}
		n.Role = strings.TrimSpace(n.Role)
		n.Prompt = strings.TrimSpace(n.Prompt)
		n.ModelOverride = strings.TrimSpace(n.ModelOverride)
		if n.TimeoutSec < 0 {
			return fmt.Errorf("node %q timeout_sec cannot be negative", n.ID)
		}
		if n.TimeoutSec == 0 {
			n.TimeoutSec = DefaultNodeTimeout
		} else if n.TimeoutSec > MaxNodeTimeoutSec {
			n.TimeoutSec = MaxNodeTimeoutSec
		}
	}

	edgeIDs := make(map[string]struct{}, len(def.Edges))
	for i := range def.Edges {
		e := &def.Edges[i]
		e.ID = strings.TrimSpace(e.ID)
		if e.ID == "" {
			e.ID = fmt.Sprintf("edge-%d", i+1)
		}
		if !safeNodeIDRe.MatchString(e.ID) {
			return fmt.Errorf("edge[%d] has invalid id %q", i, e.ID)
		}
		if _, dup := edgeIDs[e.ID]; dup {
			return fmt.Errorf("duplicate edge id %q", e.ID)
		}
		edgeIDs[e.ID] = struct{}{}

		e.Source = strings.TrimSpace(e.Source)
		e.Target = strings.TrimSpace(e.Target)
		if _, ok := nodeSet[e.Source]; !ok {
			return fmt.Errorf("edge %q references unknown source node %q", e.ID, e.Source)
		}
		if _, ok := nodeSet[e.Target]; !ok {
			return fmt.Errorf("edge %q references unknown target node %q", e.ID, e.Target)
		}

		e.Kind = strings.ToLower(strings.TrimSpace(e.Kind))
		if e.Kind == "" {
			e.Kind = EdgeKindForward
		}
		if e.Kind != EdgeKindForward && e.Kind != EdgeKindLoopBack {
			return fmt.Errorf("edge %q has invalid kind %q (must be %q or %q)", e.ID, e.Kind, EdgeKindForward, EdgeKindLoopBack)
		}
		if e.Kind == EdgeKindForward && e.Source == e.Target {
			return fmt.Errorf("forward edge %q cannot be a self-edge on node %q", e.ID, e.Source)
		}

		e.Condition = strings.ToLower(strings.TrimSpace(e.Condition))
		if e.Condition == "" {
			if e.Kind == EdgeKindLoopBack {
				e.Condition = EdgeCondOnVerifyFail
			} else {
				e.Condition = EdgeCondAlways
			}
		}
		switch e.Condition {
		case EdgeCondAlways, EdgeCondOnVerifyFail, EdgeCondOnLowConfidence, EdgeCondOnMissingEvidence:
		default:
			return fmt.Errorf("edge %q has unsupported condition %q", e.ID, e.Condition)
		}
		e.Label = strings.TrimSpace(e.Label)
	}

	// Validate and normalize LoopPolicy.
	if def.LoopPolicy.MaxIterations > MaxAllowedIterations {
		return fmt.Errorf("loop_policy.max_iterations %d exceeds maximum allowed (%d)", def.LoopPolicy.MaxIterations, MaxAllowedIterations)
	}
	normalizeWorkflowDef(def)

	switch def.LoopPolicy.ExitCondition {
	case ExitCondParityPass, ExitCondConfidenceThreshold, ExitCondArtifactPresent, ExitCondManualGate:
	default:
		return fmt.Errorf("unsupported loop_policy.exit_condition %q", def.LoopPolicy.ExitCondition)
	}
	return nil
}

// normalizeWorkflowDef normalizes loop policy defaults, clamps bounds cleanly, and sets version defaults.
func normalizeWorkflowDef(def *WorkflowDef) {
	if def == nil {
		return
	}
	if def.LoopPolicy.MaxIterations == 0 {
		if def.LoopPolicy.Enabled {
			def.LoopPolicy.MaxIterations = DefaultLoopMaxIter
		} else {
			def.LoopPolicy.MaxIterations = MinLoopIterations
		}
	}
	def.LoopPolicy.MaxIterations = clampInt(def.LoopPolicy.MaxIterations, MinLoopIterations, MaxAllowedIterations)

	if def.LoopPolicy.TargetScore < 0 {
		def.LoopPolicy.TargetScore = 0
	} else if def.LoopPolicy.TargetScore > 1 {
		def.LoopPolicy.TargetScore = 1
	}

	def.LoopPolicy.ExitCondition = strings.ToLower(strings.TrimSpace(def.LoopPolicy.ExitCondition))
	if def.LoopPolicy.ExitCondition == "" {
		def.LoopPolicy.ExitCondition = ExitCondParityPass
	}
	def.LoopPolicy.FeedbackPrompt = strings.TrimSpace(def.LoopPolicy.FeedbackPrompt)

	if def.Version < 1 {
		def.Version = 1
	}
}

// Store manages built-in preset workflows, custom user workflows, and persisted workflow runs.
type Store struct {
	mu       sync.RWMutex
	baseDir  string
	defsDir  string
	runsDir  string
	builtins []WorkflowDef
	byBuilt  map[string]WorkflowDef
	custom   map[string]WorkflowDef
	runs     map[string]*WorkflowRun
}

// NewStore initializes a Store backed by <baseDir>/workflows/{defs,runs}.
// When baseDir is empty, Store operates purely in memory.
// Any orphaned runs left in "running" or "looping" state on disk are normalized to "cancelled".
func NewStore(baseDir string) (*Store, error) {
	builtins := BuiltinPresets()
	byBuilt := make(map[string]WorkflowDef, len(builtins))
	for _, b := range builtins {
		byBuilt[b.ID] = b.Clone()
	}

	s := &Store{
		baseDir:  strings.TrimSpace(baseDir),
		builtins: builtins,
		byBuilt:  byBuilt,
		custom:   make(map[string]WorkflowDef),
		runs:     make(map[string]*WorkflowRun),
	}

	if s.baseDir != "" {
		wfRoot := filepath.Join(s.baseDir, "workflows")
		s.defsDir = filepath.Join(wfRoot, "defs")
		s.runsDir = filepath.Join(wfRoot, "runs")
		if err := os.MkdirAll(s.defsDir, 0o700); err != nil {
			return nil, fmt.Errorf("create workflow defs dir: %w", err)
		}
		if err := os.MkdirAll(s.runsDir, 0o700); err != nil {
			return nil, fmt.Errorf("create workflow runs dir: %w", err)
		}
		if err := s.loadDefsLocked(); err != nil {
			return nil, err
		}
		if err := s.loadRunsLocked(); err != nil {
			return nil, err
		}
	}

	return s, nil
}

func (s *Store) loadDefsLocked() error {
	entries, err := os.ReadDir(s.defsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read workflow defs dir: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(s.defsDir, entry.Name()))
		if rErr != nil {
			continue
		}
		var def WorkflowDef
		if uErr := json.Unmarshal(raw, &def); uErr != nil {
			continue
		}
		if def.ID == "" || !IsValidWorkflowID(def.ID) || IsBuiltinPresetID(def.ID) {
			continue
		}
		def.Builtin = false
		normalizeWorkflowDef(&def)
		if vErr := ValidateWorkflow(&def); vErr != nil {
			continue
		}
		s.custom[def.ID] = def.Clone()
	}
	return nil
}

func (s *Store) loadRunsLocked() error {
	entries, err := os.ReadDir(s.runsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read workflow runs dir: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		fullPath := filepath.Join(s.runsDir, entry.Name())
		raw, rErr := os.ReadFile(fullPath)
		if rErr != nil {
			continue
		}
		var run WorkflowRun
		if uErr := json.Unmarshal(raw, &run); uErr != nil {
			continue
		}
		if !IsValidWorkflowID(run.ID) {
			continue
		}
		if run.NodeStates == nil {
			run.NodeStates = make(map[string]*WorkflowNodeRunState)
		}
		for _, ns := range run.NodeStates {
			if ns == nil {
				continue
			}
			if ns.Artifacts == nil {
				ns.Artifacts = []string{}
			}
			if len(ns.Logs) > MaxNodeLogEntries {
				ns.Logs = capNodeLogs(ns.Logs)
			}
		}
		if run.Iterations == nil {
			run.Iterations = []WorkflowIterationLog{}
		}

		// Normalize orphaned in-flight runs from prior process exit to "cancelled".
		if run.Status == RunStatusRunning || run.Status == RunStatusLooping {
			run.Status = RunStatusCancelled
			run.UpdatedAt = now
			if run.CompletedAt == "" {
				run.CompletedAt = now
			}
			for _, ns := range run.NodeStates {
				if ns != nil && (ns.Status == NodeStatusRunning || ns.Status == NodeStatusLooping) {
					ns.Status = NodeStatusSkipped
					if ns.EndedAt == "" {
						ns.EndedAt = now
					}
					if strings.TrimSpace(ns.Error) == "" {
						ns.Error = "interrupted before completion"
					}
				}
			}
			if data, mErr := json.MarshalIndent(&run, "", "  "); mErr == nil {
				_ = fsutil.WriteFileAtomic(fullPath, data, 0o600)
			}
		}

		s.runs[run.ID] = run.Clone()
	}
	return nil
}

// ListDefs returns all built-in presets (in canonical order) followed by custom workflows (newest updated first).
func (s *Store) ListDefs() []WorkflowDef {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]WorkflowDef, 0, len(s.builtins)+len(s.custom))
	for _, b := range s.builtins {
		out = append(out, b.Clone())
	}
	customs := make([]WorkflowDef, 0, len(s.custom))
	for _, c := range s.custom {
		customs = append(customs, c.Clone())
	}
	sort.Slice(customs, func(i, j int) bool {
		if customs[i].UpdatedAt != customs[j].UpdatedAt {
			return customs[i].UpdatedAt > customs[j].UpdatedAt
		}
		if customs[i].Name != customs[j].Name {
			return customs[i].Name < customs[j].Name
		}
		return customs[i].ID < customs[j].ID
	})
	out = append(out, customs...)
	return out
}

// GetDef retrieves a built-in or custom workflow by ID.
func (s *Store) GetDef(id string) (*WorkflowDef, error) {
	cleanID := strings.TrimSpace(id)
	if !IsValidWorkflowID(cleanID) {
		return nil, fmt.Errorf("invalid workflow id %q", id)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	if b, ok := s.byBuilt[cleanID]; ok {
		cp := b.Clone()
		return &cp, nil
	}
	if c, ok := s.custom[cleanID]; ok {
		cp := c.Clone()
		return &cp, nil
	}
	return nil, fmt.Errorf("workflow %q not found", cleanID)
}

// SaveDef validates and persists a custom workflow.
// If def.ID is empty, a safe custom ID is generated.
// If def.ID matches a built-in preset ID, an override copy with a derived custom ID is saved so built-ins remain intact.
func (s *Store) SaveDef(def WorkflowDef) (*WorkflowDef, error) {
	working := def.Clone()
	if err := ValidateWorkflow(&working); err != nil {
		return nil, err
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)

	s.mu.Lock()
	defer s.mu.Unlock()

	if working.ID == "" {
		working.ID = generateWorkflowID("wf-custom", working.Name)
		working.Version = 1
		working.CreatedAt = now
	} else if IsBuiltinPresetID(working.ID) {
		// Built-in presets stay immutable; saving an edit produces a custom override copy.
		baseSlug := strings.TrimPrefix(working.ID, "wf-")
		working.ID = generateWorkflowID("wf-custom", baseSlug)
		working.Version = 1
		working.CreatedAt = now
	} else if existing, ok := s.custom[working.ID]; ok {
		working.Version = existing.Version + 1
		if strings.TrimSpace(existing.CreatedAt) != "" {
			working.CreatedAt = existing.CreatedAt
		} else {
			working.CreatedAt = now
		}
	} else {
		working.Version = 1
		if strings.TrimSpace(working.CreatedAt) == "" {
			working.CreatedAt = now
		}
	}

	working.Builtin = false
	working.UpdatedAt = now

	if s.defsDir != "" {
		path, err := s.defFilePath(working.ID)
		if err != nil {
			return nil, err
		}
		data, err := json.MarshalIndent(working, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("marshal workflow def: %w", err)
		}
		if err := fsutil.WriteFileAtomic(path, data, 0o600); err != nil {
			return nil, fmt.Errorf("persist workflow def: %w", err)
		}
	}

	s.custom[working.ID] = working.Clone()
	cp := working.Clone()
	return &cp, nil
}

// CloneDef clones an existing built-in or custom workflow into a new custom workflow.
func (s *Store) CloneDef(id, newName string) (*WorkflowDef, error) {
	src, err := s.GetDef(id)
	if err != nil {
		return nil, err
	}
	cloned := src.Clone()
	cloned.ID = ""
	cloned.Builtin = false
	cloned.Version = 1
	cloned.CreatedAt = ""
	cloned.UpdatedAt = ""
	trimmedName := strings.TrimSpace(newName)
	if trimmedName != "" {
		cloned.Name = trimmedName
	} else {
		cloned.Name = strings.TrimSpace(src.Name) + " (Copy)"
	}
	return s.SaveDef(cloned)
}

// DeleteDef deletes a custom workflow by ID. Built-in preset workflows cannot be deleted.
func (s *Store) DeleteDef(id string) error {
	cleanID := strings.TrimSpace(id)
	if !IsValidWorkflowID(cleanID) {
		return fmt.Errorf("invalid workflow id %q", id)
	}
	if IsBuiltinPresetID(cleanID) {
		return fmt.Errorf("cannot delete built-in preset workflow %q; clone it to create a custom editable copy", cleanID)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.custom[cleanID]; !exists {
		return fmt.Errorf("custom workflow %q not found", cleanID)
	}
	if s.defsDir != "" {
		path, err := s.defFilePath(cleanID)
		if err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove workflow file: %w", err)
		}
	}
	delete(s.custom, cleanID)
	return nil
}

// SaveRun validates run.ID and atomically persists a deep snapshot of run.
func (s *Store) SaveRun(run *WorkflowRun) error {
	if run == nil {
		return errors.New("workflow run is nil")
	}
	if !IsValidWorkflowID(run.ID) {
		return fmt.Errorf("invalid workflow run id %q", run.ID)
	}
	snap := run.Clone()
	if snap.NodeStates == nil {
		snap.NodeStates = make(map[string]*WorkflowNodeRunState)
	}
	if snap.Iterations == nil {
		snap.Iterations = []WorkflowIterationLog{}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.runsDir != "" {
		path, err := s.runFilePath(snap.ID)
		if err != nil {
			return err
		}
		data, err := json.MarshalIndent(snap, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal workflow run: %w", err)
		}
		if err := fsutil.WriteFileAtomic(path, data, 0o600); err != nil {
			return fmt.Errorf("persist workflow run: %w", err)
		}
	}
	s.runs[snap.ID] = snap
	return nil
}

// GetRun returns a deep clone of the stored WorkflowRun for runID.
func (s *Store) GetRun(runID string) (*WorkflowRun, error) {
	cleanID := strings.TrimSpace(runID)
	if !IsValidWorkflowID(cleanID) {
		return nil, fmt.Errorf("invalid workflow run id %q", runID)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	run, ok := s.runs[cleanID]
	if !ok || run == nil {
		return nil, fmt.Errorf("workflow run %q not found", cleanID)
	}
	return run.Clone(), nil
}

// ListRuns returns persisted workflow runs sorted newest-first, capped to limit.
func (s *Store) ListRuns(limit int) []WorkflowRun {
	if limit <= 0 {
		limit = DefaultListRunsLimit
	}
	if limit > 200 {
		limit = 200
	}

	s.mu.RLock()
	list := make([]WorkflowRun, 0, len(s.runs))
	for _, r := range s.runs {
		if r != nil {
			list = append(list, *r.Clone())
		}
	}
	s.mu.RUnlock()

	sort.Slice(list, func(i, j int) bool {
		if list[i].UpdatedAt != list[j].UpdatedAt {
			return list[i].UpdatedAt > list[j].UpdatedAt
		}
		if list[i].StartedAt != list[j].StartedAt {
			return list[i].StartedAt > list[j].StartedAt
		}
		return list[i].ID > list[j].ID
	})
	if len(list) > limit {
		list = list[:limit]
	}
	return list
}

// BaseDir returns the configured storage root directory (empty when in-memory).
func (s *Store) BaseDir() string {
	if s == nil {
		return ""
	}
	return s.baseDir
}

// ArtifactsDir returns the confined artifact output directory
// <baseDir>/workflows/artifacts/<runID> after validating runID against path traversal.
func (s *Store) ArtifactsDir(runID string) (string, error) {
	cleanID := strings.TrimSpace(runID)
	if !IsValidWorkflowID(cleanID) {
		return "", fmt.Errorf("invalid workflow run id %q", runID)
	}
	root := strings.TrimSpace(s.baseDir)
	if root == "" {
		if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			root = filepath.Join(home, ".cap")
		} else {
			root = filepath.Join(os.TempDir(), "cap")
		}
	}
	artRoot := filepath.Clean(filepath.Join(root, "workflows", "artifacts"))
	target := filepath.Clean(filepath.Join(artRoot, cleanID))
	prefix := artRoot + string(os.PathSeparator)
	if !strings.HasPrefix(target, prefix) {
		return "", fmt.Errorf("invalid workflow run id %q: escapes artifacts directory", runID)
	}
	return target, nil
}

func validateNodeConfig(n *WorkflowNode) error {
	if n == nil || len(n.Config) == 0 {
		return nil
	}
	switch n.Kind {
	case NodeKindPrompt:
		if raw, ok := n.Config["exec_mode"]; ok {
			mode := strings.ToLower(strings.TrimSpace(fmt.Sprint(raw)))
			if mode != "" {
				switch mode {
				case "direct_llm", "agent_tools":
					n.Config["exec_mode"] = mode
				default:
					return fmt.Errorf("node %q has invalid prompt exec_mode %q (must be direct_llm or agent_tools)", n.ID, mode)
				}
			}
		}
		if raw, ok := n.Config["output_format"]; ok {
			outFmt := strings.ToLower(strings.TrimSpace(fmt.Sprint(raw)))
			if outFmt != "" {
				switch outFmt {
				case "markdown", "json", "code":
					n.Config["output_format"] = outFmt
				default:
					return fmt.Errorf("node %q has invalid prompt output_format %q (must be markdown, json, or code)", n.ID, outFmt)
				}
			}
		}
		if raw, ok := n.Config["require_keyword"]; ok {
			if s, okStr := raw.(string); okStr {
				n.Config["require_keyword"] = strings.TrimSpace(s)
			}
		}
	case NodeKindREWriteup:
		if raw, ok := n.Config["format"]; ok {
			wfFmt := strings.ToLower(strings.TrimSpace(fmt.Sprint(raw)))
			if wfFmt != "" {
				switch wfFmt {
				case "markdown", "html_arxiv", "both":
					n.Config["format"] = wfFmt
				default:
					return fmt.Errorf("node %q has invalid re_writeup format %q (must be markdown, html_arxiv, or both)", n.ID, wfFmt)
				}
			}
		}
	}
	return nil
}

func (s *Store) defFilePath(id string) (string, error) {
	if !IsValidWorkflowID(id) {
		return "", fmt.Errorf("invalid workflow id %q", id)
	}
	return filepath.Join(s.defsDir, id+".json"), nil
}

func (s *Store) runFilePath(id string) (string, error) {
	if !IsValidWorkflowID(id) {
		return "", fmt.Errorf("invalid workflow run id %q", id)
	}
	return filepath.Join(s.runsDir, id+".json"), nil
}

func generateWorkflowID(prefix, hint string) string {
	slug := slugifyASCII(hint, 28)
	suffix := randomHex(4)
	if slug != "" {
		return fmt.Sprintf("%s-%s-%s", prefix, slug, suffix)
	}
	return fmt.Sprintf("%s-%s", prefix, suffix)
}

func generateRunID() string {
	return fmt.Sprintf("wfr-%d-%s", time.Now().UTC().UnixNano(), randomHex(4))
}

func slugifyASCII(s string, maxLen int) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if unicode.IsSpace(r) || r == '-' || r == '_' {
			if b.Len() > 0 && !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
		}
		if b.Len() >= maxLen {
			break
		}
	}
	return strings.Trim(b.String(), "-")
}

func randomHex(nBytes int) string {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

func normalizeStringSlice(in []string, lower bool) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		trimmed := strings.TrimSpace(v)
		if lower {
			trimmed = strings.ToLower(trimmed)
		}
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func clampInt(v, minVal, maxVal int) int {
	if v < minVal {
		return minVal
	}
	if v > maxVal {
		return maxVal
	}
	return v
}
