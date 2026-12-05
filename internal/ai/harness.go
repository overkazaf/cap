package ai

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// Harness run lifecycle statuses.
	HarnessStatusIdle         = "idle"
	HarnessStatusRunning      = "running"
	HarnessStatusSynthesizing = "synthesizing"
	HarnessStatusWriting      = "writing"
	HarnessStatusCompleted    = "completed"
	HarnessStatusCancelled    = "cancelled"
	HarnessStatusError        = "error"

	// Harness live event phases.
	HarnessEventStarted      = "started"
	HarnessEventTrialStarted = "trial_started"
	HarnessEventTrialStep    = "trial_step"
	HarnessEventTrialDone    = "trial_done"
	HarnessEventSynthesizing = "synthesizing"
	HarnessEventWriting      = "writing"
	HarnessEventCompleted    = "completed"
	HarnessEventCancelled    = "cancelled"
	HarnessEventError        = "error"

	// Trial lifecycle statuses.
	HarnessTrialStatusPending   = "pending"
	HarnessTrialStatusRunning   = "running"
	HarnessTrialStatusCompleted = "completed"
	HarnessTrialStatusPaused    = "paused"
	HarnessTrialStatusError     = "error"
	HarnessTrialStatusCancelled = "cancelled"

	// Verdicts for individual trials and cross-model consensus.
	HarnessVerdictConfirmed   = "confirmed"
	HarnessVerdictConditional = "conditional"
	HarnessVerdictUnproven    = "unproven"

	// Usage ledger kinds emitted by the harness and writeup engine.
	UsageKindHarness = "harness"
	UsageKindWriteup = "writeup"

	maxHarnessProfiles        = 6
	defaultHarnessMaxSteps    = 8
	minHarnessMaxSteps        = 1
	maxHarnessMaxSteps        = maxAgentMaxSteps
	maxHarnessWriteups        = 10
	maxHarnessContextBytes    = 24 * 1024
	maxHarnessSkillBodyBytes  = 12 * 1024
	maxHarnessPromptStepLen   = 4096
	maxWriteupSkillBodyBytes  = 48 * 1024
	maxWriteupContextBytes    = 28 * 1024
	maxWriteupStepOutputBytes = 3000
	minWriteupMaxTokens       = 32768
	minWriteupTimeoutSec      = 300
)

var (
	htmlTitleTagRe                = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title>`)
	htmlH1TagRe                   = regexp.MustCompile(`(?is)<h1\b[^>]*>(.*?)</h1>`)
	htmlTitleDivRe                = regexp.MustCompile(`(?is)<div\b[^>]*class=["'][^"']*\btitle\b[^"']*["'][^>]*>(.*?)</div>`)
	htmlBodyOpenTagRe             = regexp.MustCompile(`(?is)^\s*<body\b[^>]*>`)
	htmlBodyCloseTagRe            = regexp.MustCompile(`(?is)</body>\s*$`)
	htmlStripTagRe                = regexp.MustCompile(`(?s)<[^>]+>`)
	htmlH2TagRe                   = regexp.MustCompile(`(?i)<h2\b`)
	htmlTableTagRe                = regexp.MustCompile(`(?i)<table\b`)
	htmlSVGTagRe                  = regexp.MustCompile(`(?i)<svg\b`)
	htmlPreTagRe                  = regexp.MustCompile(`(?i)<pre\b`)
	htmlHeadCloseTagRe            = regexp.MustCompile(`(?i)</head>`)
	htmlOpenTagRe                 = regexp.MustCompile(`(?i)<html\b[^>]*>`)
	htmlBodyCloseRe               = regexp.MustCompile(`(?i)</body>`)
	htmlCloseRe                   = regexp.MustCompile(`(?i)</html>`)
	htmlArticleCloseRe            = regexp.MustCompile(`(?i)</article>`)
	htmlMainCloseRe               = regexp.MustCompile(`(?i)</main>`)
	htmlPaperDivCloseBeforeBodyRe = regexp.MustCompile(`(?is)(</div>\s*)(</body>)`)
	mdTableSepLineRe              = regexp.MustCompile(`^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)+\|?\s*$`)
	digitHalfGlyphRe              = regexp.MustCompile(`([0-9])½`)
)

// HarnessSkillContext carries a decoupled snapshot of a skill's prompt and
// metadata into the harness and writeup engine without coupling to SkillStore.
type HarnessSkillContext struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Category     string `json:"category,omitempty"`
	Role         string `json:"role,omitempty"`
	OutputFormat string `json:"output_format,omitempty"` // "markdown" | "html_arxiv"
	PromptBody   string `json:"prompt_body"`
}

// HarnessTrial records one model's isolated ReAct execution inside a HarnessRun.
type HarnessTrial struct {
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

// Clone returns a deep copy of HarnessTrial.
func (t HarnessTrial) Clone() HarnessTrial {
	cp := t
	cp.Steps = make([]AgentStep, len(t.Steps))
	for i, step := range t.Steps {
		cp.Steps[i] = step.Clone()
	}
	if t.KeyFindings != nil {
		cp.KeyFindings = append([]string(nil), t.KeyFindings...)
	}
	return cp
}

// HarnessConsensus synthesizes agreements, divergences, and next actions across models.
type HarnessConsensus struct {
	ExecutiveSummary string            `json:"executive_summary"`
	AgreedFindings   []string          `json:"agreed_findings"`
	Divergences      []string          `json:"divergences"`
	RecommendedNext  []string          `json:"recommended_next"`
	ModelComparison  map[string]string `json:"model_comparison,omitempty"` // model -> concise strengths/gaps
	OverallVerdict   string            `json:"overall_verdict"`            // confirmed | conditional | unproven
	SynthesisModel   string            `json:"synthesis_model,omitempty"`
	PromptTokens     int               `json:"prompt_tokens,omitempty"`
	CompletionTokens int               `json:"completion_tokens,omitempty"`
	GeneratedAt      string            `json:"generated_at,omitempty"`
}

// Clone returns a deep copy of HarnessConsensus.
func (c *HarnessConsensus) Clone() *HarnessConsensus {
	if c == nil {
		return nil
	}
	cp := *c
	cp.AgreedFindings = append([]string(nil), c.AgreedFindings...)
	if cp.AgreedFindings == nil {
		cp.AgreedFindings = []string{}
	}
	cp.Divergences = append([]string(nil), c.Divergences...)
	if cp.Divergences == nil {
		cp.Divergences = []string{}
	}
	cp.RecommendedNext = append([]string(nil), c.RecommendedNext...)
	if cp.RecommendedNext == nil {
		cp.RecommendedNext = []string{}
	}
	if c.ModelComparison != nil {
		cp.ModelComparison = make(map[string]string, len(c.ModelComparison))
		for k, v := range c.ModelComparison {
			cp.ModelComparison[k] = v
		}
	}
	return &cp
}

// WriteupQualityMetrics reports deterministic structural completeness checks
// for a generated Markdown or arXiv HTML writeup.
type WriteupQualityMetrics struct {
	Sections    int      `json:"sections"`
	Tables      int      `json:"tables"`
	Figures     int      `json:"figures"` // inline <svg> count for html_arxiv; mermaid blocks for markdown
	CodeBlocks  int      `json:"code_blocks"`
	CharCount   int      `json:"char_count"`
	HasHouseCSS bool     `json:"has_house_css,omitempty"`
	Passed      bool     `json:"passed"`
	Missing     []string `json:"missing,omitempty"`
}

// Clone returns a deep copy of WriteupQualityMetrics.
func (q *WriteupQualityMetrics) Clone() *WriteupQualityMetrics {
	if q == nil {
		return nil
	}
	cp := *q
	if q.Missing != nil {
		cp.Missing = append([]string(nil), q.Missing...)
	}
	return &cp
}

// GeneratedWriteup stores a skill-generated Markdown or arXiv HTML report.
type GeneratedWriteup struct {
	ID               string                 `json:"id"`
	SkillID          string                 `json:"skill_id"`
	SkillName        string                 `json:"skill_name"`
	Format           string                 `json:"format"` // "markdown" | "html_arxiv"
	Title            string                 `json:"title"`
	Content          string                 `json:"content"`
	SavedPath        string                 `json:"saved_path,omitempty"`
	Model            string                 `json:"model,omitempty"`
	PromptTokens     int                    `json:"prompt_tokens,omitempty"`
	CompletionTokens int                    `json:"completion_tokens,omitempty"`
	Quality          *WriteupQualityMetrics `json:"quality,omitempty"`
	CreatedAt        string                 `json:"created_at"`
}

// Clone returns a deep copy of GeneratedWriteup.
func (w GeneratedWriteup) Clone() GeneratedWriteup {
	cp := w
	cp.Quality = w.Quality.Clone()
	return cp
}

// HarnessRun persists a case-scoped multi-model RE harness run, consensus, and writeups.
type HarnessRun struct {
	ID                    string             `json:"id"`
	CaseID                string             `json:"case_id"`
	CaseName              string             `json:"case_name,omitempty"`
	Goal                  string             `json:"goal"`
	TargetAPK             string             `json:"target_apk,omitempty"`
	PackageName           string             `json:"package_name,omitempty"`
	TargetSO              string             `json:"target_so,omitempty"`
	DeviceSerial          string             `json:"device_serial,omitempty"`
	ProfileIDs            []string           `json:"profile_ids"`
	SkillIDs              []string           `json:"skill_ids,omitempty"`
	WriteupSkillID        string             `json:"writeup_skill_id,omitempty"`
	SynthesisProfileID    string             `json:"synthesis_profile_id,omitempty"`
	MaxStepsPerModel      int                `json:"max_steps_per_model"`
	Parallel              bool               `json:"parallel"`
	Status                string             `json:"status"`
	Trials                []HarnessTrial     `json:"trials"`
	Consensus             *HarnessConsensus  `json:"consensus,omitempty"`
	Writeups              []GeneratedWriteup `json:"writeups,omitempty"`
	TotalPromptTokens     int                `json:"total_prompt_tokens"`
	TotalCompletionTokens int                `json:"total_completion_tokens"`
	TotalTokens           int                `json:"total_tokens"`
	ElapsedMs             int64              `json:"elapsed_ms"`
	LastError             string             `json:"last_error,omitempty"`
	CreatedAt             string             `json:"created_at"`
	UpdatedAt             string             `json:"updated_at"`
}

// Clone returns a deep copy of HarnessRun.
func (r *HarnessRun) Clone() *HarnessRun {
	if r == nil {
		return nil
	}
	cp := *r
	if r.ProfileIDs != nil {
		cp.ProfileIDs = append([]string(nil), r.ProfileIDs...)
	} else {
		cp.ProfileIDs = []string{}
	}
	if r.SkillIDs != nil {
		cp.SkillIDs = append([]string(nil), r.SkillIDs...)
	}
	cp.Trials = make([]HarnessTrial, len(r.Trials))
	for i, trial := range r.Trials {
		cp.Trials[i] = trial.Clone()
	}
	cp.Consensus = r.Consensus.Clone()
	if r.Writeups != nil {
		cp.Writeups = make([]GeneratedWriteup, len(r.Writeups))
		for i, w := range r.Writeups {
			cp.Writeups[i] = w.Clone()
		}
	}
	return &cp
}

// HarnessRunRequest specifies parameters for running a multi-model RE harness.
type HarnessRunRequest struct {
	CaseID             string   `json:"case_id"`
	CaseName           string   `json:"case_name,omitempty"`
	Goal               string   `json:"goal"`
	TargetAPK          string   `json:"target_apk,omitempty"`
	PackageName        string   `json:"package_name,omitempty"`
	TargetSO           string   `json:"target_so,omitempty"`
	DeviceSerial       string   `json:"device_serial,omitempty"`
	ProfileIDs         []string `json:"profile_ids"`
	SkillIDs           []string `json:"skill_ids,omitempty"`
	WriteupSkillID     string   `json:"writeup_skill_id,omitempty"`
	SynthesisProfileID string   `json:"synthesis_profile_id,omitempty"`
	MaxStepsPerModel   int      `json:"max_steps_per_model,omitempty"`
	Parallel           bool     `json:"parallel,omitempty"`
	AutoWriteup        bool     `json:"auto_writeup,omitempty"`
	Locale             string   `json:"locale,omitempty"`
	CaseContextSummary string   `json:"case_context_summary,omitempty"` // optional pre-hydrated case artifacts/notes
}

// WriteupGenerateRequest specifies parameters for generating a case writeup or arXiv paper.
type WriteupGenerateRequest struct {
	CaseID             string `json:"case_id"`
	CaseName           string `json:"case_name,omitempty"`
	SkillID            string `json:"skill_id"`             // "reverse-writeup" | "arxiv-writeup" | custom skill ID
	ProfileID          string `json:"profile_id,omitempty"` // model used to author the writeup
	Author             string `json:"author,omitempty"`     // e.g. "0xAF" for arXiv byline
	Locale             string `json:"locale,omitempty"`
	AdditionalNotes    string `json:"additional_notes,omitempty"`
	CaseContextSummary string `json:"case_context_summary,omitempty"`
	SaveToDisk         bool   `json:"save_to_disk,omitempty"`
	RedactSecrets      bool   `json:"redact_secrets,omitempty"`
}

// HarnessEvent reports live progress transitions during RunHarness and GenerateWriteup.
type HarnessEvent struct {
	RunID     string      `json:"run_id"`
	CaseID    string      `json:"case_id"`
	Phase     string      `json:"phase"`
	ProfileID string      `json:"profile_id,omitempty"`
	Model     string      `json:"model,omitempty"`
	StepIndex int         `json:"step_index,omitempty"`
	Message   string      `json:"message,omitempty"`
	Step      *AgentStep  `json:"step,omitempty"`
	Run       *HarnessRun `json:"run,omitempty"`
	Timestamp string      `json:"timestamp"`
}

type activeHarnessRun struct {
	cancel  context.CancelFunc
	run     *HarnessRun
	discard bool
	emitMu  sync.Mutex
}

func (a *activeHarnessRun) emit(fn func(HarnessEvent), ev HarnessEvent) {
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

// HarnessRunner executes multi-model RE trials, synthesizes cross-model consensus,
// generates skill-driven Markdown/arXiv writeups, and persists runs atomically
// under <capDir>/ai-harness/<safeCaseID>.json (0600).
type HarnessRunner struct {
	store      *ConfigStore
	client     *Client
	capDir     string
	harnessDir string
	reportsDir string

	fileMu            sync.Mutex // lock order: always acquire fileMu before mu
	mu                sync.Mutex
	usage             *UsageStore
	onUsage           func(UsageRecord)
	workspaceResolver WorkspaceDirResolver
	active            map[string]*activeHarnessRun
}

// NewHarnessRunner constructs a HarnessRunner storing runs in <capDir>/ai-harness
// and saved reports in <capDir>/reports.
func NewHarnessRunner(store *ConfigStore, client *Client, capDir string) *HarnessRunner {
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
	return &HarnessRunner{
		store:      store,
		client:     client,
		capDir:     dir,
		harnessDir: filepath.Join(dir, "ai-harness"),
		reportsDir: filepath.Join(dir, "reports"),
		active:     make(map[string]*activeHarnessRun),
	}
}

// SetUsageCallback attaches an optional callback invoked for every LLM completion
// across trials, synthesis, and writeup generation.
func (r *HarnessRunner) SetUsageCallback(fn func(UsageRecord)) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.onUsage = fn
	r.mu.Unlock()
}

// SetUsageStore attaches a UsageStore directly so every LLM completion is persisted.
func (r *HarnessRunner) SetUsageStore(u *UsageStore) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.usage = u
	r.mu.Unlock()
}

// SetWorkspaceDirResolver attaches an optional thread-safe resolver mapping a
// caseID to its unified local workspace root directory. Passing nil restores
// legacy <capDir>/reports writeup output.
func (r *HarnessRunner) SetWorkspaceDirResolver(fn WorkspaceDirResolver) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.workspaceResolver = fn
	r.mu.Unlock()
}

func (r *HarnessRunner) getWorkspaceDirResolver() WorkspaceDirResolver {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	fn := r.workspaceResolver
	r.mu.Unlock()
	return fn
}

func (r *HarnessRunner) allowedWriteupReportDirs(caseID string) []string {
	var dirs []string
	if legacy := strings.TrimSpace(r.reportsDir); legacy != "" {
		dirs = append(dirs, legacy)
	}
	if resolver := r.getWorkspaceDirResolver(); resolver != nil {
		if paths, err := resolveCasePaths(r.capDir, caseID, resolver); err == nil && paths.Unified && strings.TrimSpace(paths.ReportsDir) != "" {
			if confinedDir, cerr := ensureConfinedWorkspaceSubdir(paths.WorkspaceRoot, "reports", false); cerr == nil {
				dirs = append(dirs, confinedDir)
			}
		}
	}
	return dirs
}

// HarnessDir returns the directory where per-case harness JSON files are stored.
func (r *HarnessRunner) HarnessDir() string {
	if r == nil {
		return ""
	}
	return r.harnessDir
}

// ReportsDir returns the directory where generated writeups are saved when SaveToDisk is true.
func (r *HarnessRunner) ReportsDir() string {
	if r == nil {
		return ""
	}
	return r.reportsDir
}

func (r *HarnessRunner) recordUsage(rec UsageRecord) {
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

// --- Lifecycle & Persistence ---

// GetRun returns the live active run or persisted HarnessRun for caseID.
// If no run exists yet, an idle HarnessRun with non-nil slices is returned.
func (r *HarnessRunner) GetRun(caseID string) (*HarnessRun, error) {
	cleanID := strings.TrimSpace(caseID)
	path, err := r.harnessFilePath(cleanID)
	if err != nil {
		return nil, err
	}

	r.fileMu.Lock()
	defer r.fileMu.Unlock()

	r.mu.Lock()
	if act, ok := r.active[cleanID]; ok && act != nil && !act.discard && act.run != nil {
		snap := act.run.Clone()
		r.mu.Unlock()
		return snap, nil
	}
	r.mu.Unlock()

	run, exists, err := readHarnessRunFile(path)
	if err != nil {
		return nil, err
	}
	if !exists {
		return newIdleHarnessRun(cleanID), nil
	}
	normalizeDetachedRunStatus(run)
	return run, nil
}

// ListRuns returns all persisted and active harness runs sorted by UpdatedAt descending.
func (r *HarnessRunner) ListRuns() ([]*HarnessRun, error) {
	r.fileMu.Lock()
	defer r.fileMu.Unlock()

	byID := make(map[string]*HarnessRun)

	entries, err := os.ReadDir(r.harnessDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read harness directory: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		run, exists, readErr := readHarnessRunFile(filepath.Join(r.harnessDir, name))
		if readErr != nil || !exists || strings.TrimSpace(run.CaseID) == "" {
			continue
		}
		normalizeDetachedRunStatus(run)
		byID[run.CaseID] = run
	}

	r.mu.Lock()
	for id, act := range r.active {
		if act != nil && !act.discard && act.run != nil {
			byID[id] = act.run.Clone()
		}
	}
	r.mu.Unlock()

	list := make([]*HarnessRun, 0, len(byID))
	for _, run := range byID {
		list = append(list, run)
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

// ClearRun cancels any active harness run for caseID and deletes its cached JSON file.
func (r *HarnessRunner) ClearRun(caseID string) error {
	cleanID := strings.TrimSpace(caseID)
	path, err := r.harnessFilePath(cleanID)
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
		return fmt.Errorf("remove harness run %q: %w", cleanID, err)
	}
	return nil
}

// DeleteWriteup deletes a single generated writeup identified by writeupID from
// the active or persisted HarnessRun for caseID, atomically persists the updated
// run (0600), and safely removes the writeup's on-disk report file if it resides
// strictly inside the runner's managed reports directory.
func (r *HarnessRunner) DeleteWriteup(caseID, writeupID string) (*HarnessRun, error) {
	if r == nil {
		return nil, errors.New("harness runner is nil")
	}
	cleanCaseID := strings.TrimSpace(caseID)
	path, err := r.harnessFilePath(cleanCaseID)
	if err != nil {
		return nil, err
	}
	cleanWriteupID := strings.TrimSpace(writeupID)
	if cleanWriteupID == "" {
		return nil, errors.New("writeup_id is required")
	}

	// Resolve allowed managed reports directories BEFORE acquiring any runner lock
	// (never invoke WorkspaceDirResolver while holding fileMu or mu).
	allowedReportDirs := r.allowedWriteupReportDirs(cleanCaseID)

	// Lock order: always acquire fileMu before mu.
	r.fileMu.Lock()
	defer r.fileMu.Unlock()

	var (
		snap            *HarnessRun
		savedPath       string
		stillReferenced bool
	)

	r.mu.Lock()
	act, hasActive := r.active[cleanCaseID]
	if hasActive && act != nil && !act.discard && act.run != nil {
		idx := -1
		for i, w := range act.run.Writeups {
			if strings.TrimSpace(w.ID) == cleanWriteupID {
				idx = i
				break
			}
		}
		if idx < 0 {
			r.mu.Unlock()
			return nil, fmt.Errorf("writeup %q not found for case %q", cleanWriteupID, cleanCaseID)
		}

		prevWriteups := act.run.Writeups
		prevUpdatedAt := act.run.UpdatedAt
		prevCreatedAt := act.run.CreatedAt
		savedPath = strings.TrimSpace(prevWriteups[idx].SavedPath)

		nextWriteups := make([]GeneratedWriteup, 0, len(prevWriteups)-1)
		for i, w := range prevWriteups {
			if i == idx {
				continue
			}
			if savedPath != "" && filepath.Clean(strings.TrimSpace(w.SavedPath)) == filepath.Clean(savedPath) {
				stillReferenced = true
			}
			nextWriteups = append(nextWriteups, w)
		}

		now := time.Now().UTC().Format(time.RFC3339Nano)
		act.run.Writeups = nextWriteups
		recomputeRunTotalsLocked(act.run)
		act.run.UpdatedAt = now
		if act.run.CreatedAt == "" {
			act.run.CreatedAt = now
		}
		snap = act.run.Clone()
		r.mu.Unlock()

		if err := r.writeHarnessRunSnapshot(path, snap); err != nil {
			r.mu.Lock()
			if cur, ok := r.active[cleanCaseID]; ok && cur == act && !cur.discard && cur.run != nil {
				cur.run.Writeups = prevWriteups
				cur.run.UpdatedAt = prevUpdatedAt
				cur.run.CreatedAt = prevCreatedAt
				recomputeRunTotalsLocked(cur.run)
			}
			r.mu.Unlock()
			return nil, err
		}
	} else {
		r.mu.Unlock()

		run, exists, loadErr := readHarnessRunFile(path)
		if loadErr != nil {
			return nil, loadErr
		}
		if !exists || run == nil {
			return nil, fmt.Errorf("writeup %q not found for case %q", cleanWriteupID, cleanCaseID)
		}
		normalizeDetachedRunStatus(run)

		idx := -1
		for i, w := range run.Writeups {
			if strings.TrimSpace(w.ID) == cleanWriteupID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, fmt.Errorf("writeup %q not found for case %q", cleanWriteupID, cleanCaseID)
		}

		savedPath = strings.TrimSpace(run.Writeups[idx].SavedPath)
		nextWriteups := make([]GeneratedWriteup, 0, len(run.Writeups)-1)
		for i, w := range run.Writeups {
			if i == idx {
				continue
			}
			if savedPath != "" && filepath.Clean(strings.TrimSpace(w.SavedPath)) == filepath.Clean(savedPath) {
				stillReferenced = true
			}
			nextWriteups = append(nextWriteups, w)
		}

		now := time.Now().UTC().Format(time.RFC3339Nano)
		run.Writeups = nextWriteups
		recomputeRunTotalsLocked(run)
		run.UpdatedAt = now
		if run.CreatedAt == "" {
			run.CreatedAt = now
		}
		if err := r.writeHarnessRunSnapshot(path, run); err != nil {
			return nil, err
		}
		snap = run.Clone()
	}

	if savedPath != "" && !stillReferenced {
		r.removeManagedWriteupFile(savedPath, allowedReportDirs...)
	}
	return snap, nil
}

// CancelRun cancels the active harness or writeup run for caseID, reporting whether one was active.
func (r *HarnessRunner) CancelRun(caseID string) bool {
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

// CancelAll cancels all currently active harness runs across all cases.
func (r *HarnessRunner) CancelAll() {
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

// --- Core Multi-Model Harness Execution ---

// RunHarness executes 1..6 isolated model trials sequentially or concurrently,
// synthesizes cross-model consensus, optionally generates a writeup when
// req.AutoWriteup is true and writeupSkill is provided, and atomically persists
// the HarnessRun under <capDir>/ai-harness/<safeCaseID>.json.
func (r *HarnessRunner) RunHarness(
	ctx context.Context,
	req HarnessRunRequest,
	agentSkills []HarnessSkillContext,
	writeupSkill *HarnessSkillContext,
	tools []AgentToolSpec,
	execTool AgentToolHandler,
	emit func(HarnessEvent),
) (*HarnessRun, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	caseID := strings.TrimSpace(req.CaseID)
	path, err := r.harnessFilePath(caseID)
	if err != nil {
		return nil, err
	}
	goal := strings.TrimSpace(req.Goal)
	if goal == "" {
		return nil, errors.New("goal is required")
	}

	profiles, err := r.resolveHarnessProfiles(req.ProfileIDs)
	if err != nil {
		return nil, err
	}

	synthProfile, err := r.resolveSynthesisProfile(req.SynthesisProfileID, profiles[0])
	if err != nil {
		return nil, err
	}

	maxSteps := normalizeHarnessMaxSteps(req.MaxStepsPerModel)
	locale := NormalizeLocale(req.Locale)

	// Load existing writeups on this case so re-running the harness does not erase prior reports.
	var priorWriteups []GeneratedWriteup
	r.fileMu.Lock()
	if existing, exists, loadErr := readHarnessRunFile(path); loadErr == nil && exists && existing != nil {
		priorWriteups = append([]GeneratedWriteup(nil), existing.Writeups...)
	}
	r.fileMu.Unlock()

	now := time.Now().UTC().Format(time.RFC3339Nano)
	runID := generateHarnessID("hrn")

	profileIDs := make([]string, len(profiles))
	trials := make([]HarnessTrial, len(profiles))
	for i, p := range profiles {
		profileIDs[i] = p.ID
		trials[i] = HarnessTrial{
			ProfileID:   p.ID,
			ProfileName: p.Name,
			Provider:    p.Provider,
			Model:       p.Model,
			Status:      HarnessTrialStatusPending,
			Steps:       []AgentStep{},
		}
	}

	skillIDs := dedupeStrings(req.SkillIDs)
	if len(skillIDs) == 0 && len(agentSkills) > 0 {
		for _, sk := range agentSkills {
			if id := strings.TrimSpace(sk.ID); id != "" {
				skillIDs = append(skillIDs, id)
			}
		}
	}

	writeupSkillID := strings.TrimSpace(req.WriteupSkillID)
	if writeupSkillID == "" && writeupSkill != nil {
		writeupSkillID = strings.TrimSpace(writeupSkill.ID)
	}

	run := &HarnessRun{
		ID:                 runID,
		CaseID:             caseID,
		CaseName:           strings.TrimSpace(req.CaseName),
		Goal:               goal,
		TargetAPK:          strings.TrimSpace(req.TargetAPK),
		PackageName:        strings.TrimSpace(req.PackageName),
		TargetSO:           strings.TrimSpace(req.TargetSO),
		DeviceSerial:       strings.TrimSpace(req.DeviceSerial),
		ProfileIDs:         profileIDs,
		SkillIDs:           skillIDs,
		WriteupSkillID:     writeupSkillID,
		SynthesisProfileID: synthProfile.ID,
		MaxStepsPerModel:   maxSteps,
		Parallel:           req.Parallel,
		Status:             HarnessStatusRunning,
		Trials:             trials,
		Writeups:           priorWriteups,
		CreatedAt:          now,
		UpdatedAt:          now,
	}

	runCtx, cancel := context.WithCancel(ctx)
	active := &activeHarnessRun{
		cancel: cancel,
		run:    run,
	}
	if err := r.registerActiveRun(caseID, active); err != nil {
		cancel()
		return nil, err
	}
	defer r.unregisterActiveRun(caseID, active, cancel)

	runStart := time.Now()
	if err := r.persistRun(active, path); err != nil {
		return nil, err
	}

	active.emit(emit, HarnessEvent{
		RunID:     runID,
		CaseID:    caseID,
		Phase:     HarnessEventStarted,
		Message:   fmt.Sprintf("Harness started with %d model(s).", len(profiles)),
		Run:       r.snapshotActive(active),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})

	// Execute trials either in parallel or sequentially.
	if req.Parallel && len(profiles) > 1 {
		var wg sync.WaitGroup
		for idx, profile := range profiles {
			wg.Add(1)
			go func(trialIdx int, prof ProviderConfig) {
				defer wg.Done()
				r.executeTrial(runCtx, active, path, trialIdx, prof, req, agentSkills, locale, maxSteps, tools, execTool, emit)
			}(idx, profile)
		}
		wg.Wait()
	} else {
		for idx, profile := range profiles {
			if runCtx.Err() != nil {
				r.markRemainingTrialsCancelled(active, idx)
				break
			}
			r.executeTrial(runCtx, active, path, idx, profile, req, agentSkills, locale, maxSteps, tools, execTool, emit)
		}
	}

	if runCtx.Err() != nil {
		r.mu.Lock()
		for i := range active.run.Trials {
			if active.run.Trials[i].Status == HarnessTrialStatusPending || active.run.Trials[i].Status == HarnessTrialStatusRunning {
				active.run.Trials[i].Status = HarnessTrialStatusCancelled
				active.run.Trials[i].CompletedAt = time.Now().UTC().Format(time.RFC3339Nano)
			}
		}
		active.run.Status = HarnessStatusCancelled
		active.run.ElapsedMs = time.Since(runStart).Milliseconds()
		recomputeRunTotalsLocked(active.run)
		r.mu.Unlock()

		_ = r.persistRun(active, path)
		snap := r.snapshotActive(active)
		active.emit(emit, HarnessEvent{
			RunID:     runID,
			CaseID:    caseID,
			Phase:     HarnessEventCancelled,
			Message:   "Harness cancelled.",
			Run:       snap,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
		return snap, nil
	}

	// Count usable trials (completed or paused with steps).
	r.mu.Lock()
	completedCount := 0
	usableCount := 0
	var firstTrialErr string
	for _, tr := range active.run.Trials {
		switch tr.Status {
		case HarnessTrialStatusCompleted:
			completedCount++
			usableCount++
		case HarnessTrialStatusPaused:
			if len(tr.Steps) > 0 {
				usableCount++
			}
		case HarnessTrialStatusError:
			if firstTrialErr == "" && strings.TrimSpace(tr.Error) != "" {
				firstTrialErr = fmt.Sprintf("%s: %s", tr.Model, tr.Error)
			}
		}
	}
	r.mu.Unlock()

	if usableCount == 0 {
		errMsg := "all model trials failed"
		if firstTrialErr != "" {
			errMsg = fmt.Sprintf("all model trials failed (%s)", firstTrialErr)
		}
		r.mu.Lock()
		active.run.Status = HarnessStatusError
		active.run.LastError = errMsg
		active.run.ElapsedMs = time.Since(runStart).Milliseconds()
		recomputeRunTotalsLocked(active.run)
		r.mu.Unlock()

		_ = r.persistRun(active, path)
		snap := r.snapshotActive(active)
		active.emit(emit, HarnessEvent{
			RunID:     runID,
			CaseID:    caseID,
			Phase:     HarnessEventError,
			Message:   errMsg,
			Run:       snap,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
		return snap, errors.New(errMsg)
	}

	// Synthesize cross-model consensus.
	r.mu.Lock()
	active.run.Status = HarnessStatusSynthesizing
	r.mu.Unlock()
	_ = r.persistRun(active, path)

	active.emit(emit, HarnessEvent{
		RunID:     runID,
		CaseID:    caseID,
		Phase:     HarnessEventSynthesizing,
		ProfileID: synthProfile.ID,
		Model:     synthProfile.Model,
		Message:   fmt.Sprintf("Synthesizing consensus across %d trial(s)...", len(profiles)),
		Run:       r.snapshotActive(active),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})

	snapForSynth := r.snapshotActive(active)
	consensus, synthCancelled := r.synthesizeConsensus(runCtx, snapForSynth, synthProfile, locale, completedCount)
	if synthCancelled || runCtx.Err() != nil {
		r.mu.Lock()
		active.run.Status = HarnessStatusCancelled
		active.run.ElapsedMs = time.Since(runStart).Milliseconds()
		recomputeRunTotalsLocked(active.run)
		r.mu.Unlock()

		_ = r.persistRun(active, path)
		snap := r.snapshotActive(active)
		active.emit(emit, HarnessEvent{
			RunID:     runID,
			CaseID:    caseID,
			Phase:     HarnessEventCancelled,
			Message:   "Harness cancelled during consensus synthesis.",
			Run:       snap,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
		return snap, nil
	}

	r.mu.Lock()
	active.run.Consensus = consensus
	recomputeRunTotalsLocked(active.run)
	r.mu.Unlock()
	_ = r.persistRun(active, path)

	// Optional auto-writeup generation.
	if req.AutoWriteup && writeupSkill != nil {
		r.mu.Lock()
		active.run.Status = HarnessStatusWriting
		r.mu.Unlock()
		_ = r.persistRun(active, path)

		cfg := r.getConfigSafe()
		wReq := WriteupGenerateRequest{
			CaseID:             caseID,
			CaseName:           req.CaseName,
			SkillID:            writeupSkill.ID,
			ProfileID:          synthProfile.ID,
			Locale:             locale,
			CaseContextSummary: req.CaseContextSummary,
			SaveToDisk:         true,
			RedactSecrets:      cfg.RedactSecrets,
		}
		if _, wErr := r.generateWriteupForActive(runCtx, active, path, wReq, *writeupSkill, emit); wErr != nil {
			if runCtx.Err() != nil {
				r.mu.Lock()
				active.run.Status = HarnessStatusCancelled
				active.run.ElapsedMs = time.Since(runStart).Milliseconds()
				recomputeRunTotalsLocked(active.run)
				r.mu.Unlock()
				_ = r.persistRun(active, path)
				snap := r.snapshotActive(active)
				active.emit(emit, HarnessEvent{
					RunID:     runID,
					CaseID:    caseID,
					Phase:     HarnessEventCancelled,
					Message:   "Harness cancelled during writeup generation.",
					Run:       snap,
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				})
				return snap, nil
			}
			// Keep the harness run successful with consensus, but record non-fatal writeup warning.
			r.mu.Lock()
			active.run.LastError = "auto-writeup failed: " + wErr.Error()
			r.mu.Unlock()
		}
	}

	r.mu.Lock()
	active.run.Status = HarnessStatusCompleted
	active.run.ElapsedMs = time.Since(runStart).Milliseconds()
	recomputeRunTotalsLocked(active.run)
	r.mu.Unlock()

	if err := r.persistRun(active, path); err != nil {
		return nil, err
	}
	finalSnap := r.snapshotActive(active)
	active.emit(emit, HarnessEvent{
		RunID:     runID,
		CaseID:    caseID,
		Phase:     HarnessEventCompleted,
		Message:   "Harness completed.",
		Run:       finalSnap,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
	return finalSnap, nil
}

func (r *HarnessRunner) markRemainingTrialsCancelled(active *activeHarnessRun, startIdx int) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	r.mu.Lock()
	for i := startIdx; i < len(active.run.Trials); i++ {
		if active.run.Trials[i].Status == HarnessTrialStatusPending {
			active.run.Trials[i].Status = HarnessTrialStatusCancelled
			active.run.Trials[i].CompletedAt = now
		}
	}
	r.mu.Unlock()
}

// executeTrial runs a single isolated model ReAct loop and updates active.run.Trials[trialIdx].
func (r *HarnessRunner) executeTrial(
	ctx context.Context,
	active *activeHarnessRun,
	path string,
	trialIdx int,
	profile ProviderConfig,
	req HarnessRunRequest,
	agentSkills []HarnessSkillContext,
	locale string,
	maxSteps int,
	tools []AgentToolSpec,
	execTool AgentToolHandler,
	emit func(HarnessEvent),
) {
	cfg := r.getConfigSafe()
	profileSecrets := collectProfileSecrets(profile)
	trialStart := time.Now()
	startedAt := trialStart.UTC().Format(time.RFC3339Nano)

	toolMap := make(map[string]AgentToolSpec, len(tools))
	for _, spec := range tools {
		if name := strings.TrimSpace(spec.Name); name != "" {
			toolMap[name] = spec
		}
	}

	r.mu.Lock()
	runID := active.run.ID
	caseID := active.run.CaseID
	active.run.Trials[trialIdx].Status = HarnessTrialStatusRunning
	active.run.Trials[trialIdx].StartedAt = startedAt
	r.mu.Unlock()

	_ = r.persistRun(active, path)
	active.emit(emit, HarnessEvent{
		RunID:     runID,
		CaseID:    caseID,
		Phase:     HarnessEventTrialStarted,
		ProfileID: profile.ID,
		Model:     profile.Model,
		Message:   fmt.Sprintf("Started trial for %s (%s)", profile.Name, profile.Model),
		Run:       r.snapshotActive(active),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})

	systemPrompt := buildHarnessTrialSystemPrompt(tools, agentSkills, locale)
	initCap := maxSteps
	if initCap < 0 || initCap > 16 {
		initCap = 16
	}
	steps := make([]AgentStep, 0, initCap)
	var promptTokens, completionTokens int

	finishTrial := func(status, conclusion string, findings []string, verdict string, confidence float64, errMsg string) {
		completedAt := time.Now().UTC().Format(time.RFC3339Nano)
		elapsedMs := time.Since(trialStart).Milliseconds()

		r.mu.Lock()
		tr := &active.run.Trials[trialIdx]
		tr.Status = status
		tr.Steps = cloneAgentSteps(steps)
		tr.Conclusion = conclusion
		tr.KeyFindings = findings
		tr.Verdict = verdict
		tr.Confidence = confidence
		tr.PromptTokens = promptTokens
		tr.CompletionTokens = completionTokens
		tr.TotalTokens = promptTokens + completionTokens
		tr.ElapsedMs = elapsedMs
		tr.Error = errMsg
		tr.CompletedAt = completedAt
		recomputeRunTotalsLocked(active.run)
		r.mu.Unlock()

		_ = r.persistRun(active, path)
		msg := fmt.Sprintf("Trial %s finished (%s)", profile.Model, status)
		if errMsg != "" {
			msg = fmt.Sprintf("Trial %s failed: %s", profile.Model, errMsg)
		}
		active.emit(emit, HarnessEvent{
			RunID:     runID,
			CaseID:    caseID,
			Phase:     HarnessEventTrialDone,
			ProfileID: profile.ID,
			Model:     profile.Model,
			StepIndex: len(steps),
			Message:   msg,
			Run:       r.snapshotActive(active),
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
	}

	for iter := 0; maxSteps < 0 || iter < maxSteps; iter++ {
		if ctx.Err() != nil {
			finishTrial(HarnessTrialStatusCancelled, "", nil, "", 0, "")
			return
		}

		stepIdx := len(steps) + 1
		stepStart := time.Now()
		userPrompt := buildHarnessTrialUserPrompt(req, profile.Model, steps, stepIdx, maxSteps, cfg.RedactSecrets)

		llmStart := time.Now()
		comp, err := r.client.Complete(ctx, profile, systemPrompt, userPrompt)
		llmLatencyMs := time.Since(llmStart).Milliseconds()

		if ctx.Err() != nil {
			finishTrial(HarnessTrialStatusCancelled, "", nil, "", 0, "")
			return
		}
		if err != nil {
			r.recordUsage(UsageRecord{
				Kind:      UsageKindHarness,
				ProfileID: profile.ID,
				Provider:  profile.Provider,
				Model:     profile.Model,
				CaseID:    caseID,
				Scope:     UsageKindHarness,
				Label:     fmt.Sprintf("trial %s step #%d", profile.Model, stepIdx),
				LatencyMs: llmLatencyMs,
				Success:   false,
			})
			errMsg := RedactLiteralSecrets(err.Error(), profileSecrets...)
			finishTrial(HarnessTrialStatusError, "", nil, HarnessVerdictUnproven, 0, errMsg)
			return
		}

		decision := parseHarnessTrialDecision(comp.Content)
		usageLabel := fmt.Sprintf("trial %s step #%d", profile.Model, stepIdx)
		if decision.Action == "tool" && decision.Tool != "" {
			usageLabel = fmt.Sprintf("trial %s step #%d · %s", profile.Model, stepIdx, decision.Tool)
		} else if decision.Action == "finish" {
			usageLabel = fmt.Sprintf("trial %s step #%d · finish", profile.Model, stepIdx)
		}
		r.recordUsage(UsageRecord{
			Kind:             UsageKindHarness,
			ProfileID:        profile.ID,
			Provider:         profile.Provider,
			Model:            profile.Model,
			CaseID:           caseID,
			Scope:            UsageKindHarness,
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

			r.syncTrialStepLocked(active, trialIdx, steps, promptTokens, completionTokens)
			_ = r.persistRun(active, path)
			active.emit(emit, HarnessEvent{
				RunID:     runID,
				CaseID:    caseID,
				Phase:     HarnessEventTrialStep,
				ProfileID: profile.ID,
				Model:     profile.Model,
				StepIndex: step.Index,
				Message:   step.Plan,
				Step:      stepPtr(step.Clone()),
				Run:       r.snapshotActive(active),
				Timestamp: time.Now().UTC().Format(time.RFC3339),
			})

			finishTrial(HarnessTrialStatusCompleted, summary, findings, verdict, confidence, "")
			return
		}

		// Tool execution step.
		toolName := strings.TrimSpace(decision.Tool)
		step.Tool = toolName
		step.ToolArgs = cloneAnyMap(decision.Args)

		if len(toolMap) > 0 {
			if _, known := toolMap[toolName]; !known {
				step.Status = "error"
				step.Error = fmt.Sprintf("unknown tool %q", toolName)
				step.DurationMs = time.Since(stepStart).Milliseconds()
				steps = append(steps, step)

				r.syncTrialStepLocked(active, trialIdx, steps, promptTokens, completionTokens)
				_ = r.persistRun(active, path)
				active.emit(emit, HarnessEvent{
					RunID:     runID,
					CaseID:    caseID,
					Phase:     HarnessEventTrialStep,
					ProfileID: profile.ID,
					Model:     profile.Model,
					StepIndex: step.Index,
					Message:   step.Error,
					Step:      stepPtr(step.Clone()),
					Run:       r.snapshotActive(active),
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				})
				continue
			}
		}

		step.Status = "running"
		toolOut, toolErr := invokeAgentTool(ctx, execTool, AgentToolCall{
			Tool: step.Tool,
			Args: cloneAnyMap(step.ToolArgs),
		})
		step.DurationMs = time.Since(stepStart).Milliseconds()

		if ctx.Err() != nil {
			step.Status = "skipped"
			step.Error = "cancelled during tool execution"
			steps = append(steps, step)
			finishTrial(HarnessTrialStatusCancelled, "", nil, "", 0, "")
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

		r.syncTrialStepLocked(active, trialIdx, steps, promptTokens, completionTokens)
		_ = r.persistRun(active, path)
		active.emit(emit, HarnessEvent{
			RunID:     runID,
			CaseID:    caseID,
			Phase:     HarnessEventTrialStep,
			ProfileID: profile.ID,
			Model:     profile.Model,
			StepIndex: step.Index,
			Message:   fmt.Sprintf("Step %d: %s (%s)", step.Index, step.Tool, step.Status),
			Step:      stepPtr(step.Clone()),
			Run:       r.snapshotActive(active),
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
	}

	// Exhausted step budget without explicit finish: distill partial conclusion from steps.
	partialConclusion := buildPartialConclusionFromSteps(steps)
	findings := sanitizeFindings(nil, partialConclusion, cfg.RedactSecrets, profileSecrets)
	verdict := HarnessVerdictConditional
	if partialConclusion == "" {
		verdict = HarnessVerdictUnproven
	}
	finishTrial(HarnessTrialStatusPaused, partialConclusion, findings, verdict, normalizeConfidence(0, verdict), "")
}

func (r *HarnessRunner) syncTrialStepLocked(
	active *activeHarnessRun,
	trialIdx int,
	steps []AgentStep,
	promptTokens, completionTokens int,
) {
	r.mu.Lock()
	tr := &active.run.Trials[trialIdx]
	tr.Steps = cloneAgentSteps(steps)
	tr.PromptTokens = promptTokens
	tr.CompletionTokens = completionTokens
	tr.TotalTokens = promptTokens + completionTokens
	recomputeRunTotalsLocked(active.run)
	r.mu.Unlock()
}

// --- Cross-Model Consensus Synthesizer ---

func (r *HarnessRunner) synthesizeConsensus(
	ctx context.Context,
	runSnap *HarnessRun,
	synthProfile ProviderConfig,
	locale string,
	completedCount int,
) (*HarnessConsensus, bool) {
	if ctx.Err() != nil {
		return nil, true
	}

	// Deterministic fast-path when only 1 trial succeeded.
	if completedCount <= 1 {
		return buildDeterministicConsensus(runSnap), false
	}

	cfg := r.getConfigSafe()
	profileSecrets := collectProfileSecrets(synthProfile)
	systemPrompt := buildConsensusSystemPrompt(locale)
	userPrompt := buildConsensusUserPrompt(runSnap, cfg.RedactSecrets)

	start := time.Now()
	comp, err := r.client.Complete(ctx, synthProfile, systemPrompt, userPrompt)
	latencyMs := time.Since(start).Milliseconds()

	if ctx.Err() != nil {
		return nil, true
	}
	if err != nil {
		r.recordUsage(UsageRecord{
			Kind:      UsageKindHarness,
			ProfileID: synthProfile.ID,
			Provider:  synthProfile.Provider,
			Model:     synthProfile.Model,
			CaseID:    runSnap.CaseID,
			Scope:     UsageKindHarness,
			Label:     "consensus synthesis",
			LatencyMs: latencyMs,
			Success:   false,
		})
		return buildDeterministicConsensus(runSnap), false
	}

	r.recordUsage(UsageRecord{
		Kind:             UsageKindHarness,
		ProfileID:        synthProfile.ID,
		Provider:         synthProfile.Provider,
		Model:            synthProfile.Model,
		CaseID:           runSnap.CaseID,
		Scope:            UsageKindHarness,
		Label:            "consensus synthesis",
		PromptTokens:     comp.PromptTokens,
		CompletionTokens: comp.CompletionTokens,
		TotalTokens:      comp.PromptTokens + comp.CompletionTokens,
		LatencyMs:        latencyMs,
		Success:          true,
	})

	parsed, parseErr := parseConsensusJSON(comp.Content, cfg.RedactSecrets, profileSecrets)
	if parseErr != nil {
		fallback := buildDeterministicConsensus(runSnap)
		fallback.SynthesisModel = synthProfile.Model + " (fallback)"
		fallback.PromptTokens = comp.PromptTokens
		fallback.CompletionTokens = comp.CompletionTokens
		return fallback, false
	}

	parsed.SynthesisModel = synthProfile.Model
	parsed.PromptTokens = comp.PromptTokens
	parsed.CompletionTokens = comp.CompletionTokens
	parsed.GeneratedAt = time.Now().UTC().Format(time.RFC3339Nano)
	return parsed, false
}

func parseConsensusJSON(raw string, redact bool, profileSecrets []string) (*HarnessConsensus, error) {
	cleaned := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if cleaned == "" {
		return nil, errors.New("empty consensus response")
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
		for _, k := range []string{"executive_summary", "agreed_findings", "divergences", "recommended_next", "overall_verdict"} {
			if _, ok := probe[k]; ok {
				recognized = true
				break
			}
		}
		if !recognized {
			continue
		}

		var c HarnessConsensus
		if err := json.Unmarshal([]byte(cand), &c); err != nil {
			continue
		}
		c.ExecutiveSummary = cleanText(c.ExecutiveSummary)
		c.AgreedFindings = cleanSlice(c.AgreedFindings)
		c.Divergences = cleanSlice(c.Divergences)
		c.RecommendedNext = cleanSlice(c.RecommendedNext)
		if len(c.ModelComparison) > 0 {
			cleanMap := make(map[string]string, len(c.ModelComparison))
			for k, v := range c.ModelComparison {
				ck := strings.TrimSpace(k)
				cv := cleanText(v)
				if ck != "" && cv != "" {
					cleanMap[ck] = cv
				}
			}
			c.ModelComparison = cleanMap
		}
		c.OverallVerdict = normalizeVerdict(c.OverallVerdict, c.ExecutiveSummary)
		if c.ExecutiveSummary == "" && len(c.AgreedFindings) == 0 && len(c.Divergences) == 0 {
			continue
		}
		return &c, nil
	}
	return nil, errors.New("no valid consensus JSON found")
}

func buildDeterministicConsensus(run *HarnessRun) *HarnessConsensus {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	out := &HarnessConsensus{
		AgreedFindings:  []string{},
		Divergences:     []string{},
		RecommendedNext: []string{},
		ModelComparison: map[string]string{},
		OverallVerdict:  HarnessVerdictUnproven,
		SynthesisModel:  "deterministic-fallback",
		GeneratedAt:     now,
	}
	if run == nil || len(run.Trials) == 0 {
		out.ExecutiveSummary = "No model trials available for synthesis."
		return out
	}

	var summaryParts []string
	findingCounts := make(map[string]int)
	findingCanonical := make(map[string]string)
	findingOrder := make([]string, 0)
	verdicts := make(map[string]int)
	succeeded := 0

	for _, tr := range run.Trials {
		modelKey := tr.Model
		if modelKey == "" {
			modelKey = tr.ProfileID
		}
		switch tr.Status {
		case HarnessTrialStatusCompleted, HarnessTrialStatusPaused:
			succeeded++
			v := normalizeVerdict(tr.Verdict, tr.Conclusion)
			verdicts[v]++
			compNote := fmt.Sprintf("status=%s, verdict=%s, steps=%d", tr.Status, v, len(tr.Steps))
			if tr.Conclusion != "" {
				excerpt := tr.Conclusion
				if len(excerpt) > 160 {
					excerpt = truncatePrefixUTF8(excerpt, 160) + "..."
				}
				summaryParts = append(summaryParts, fmt.Sprintf("[%s] %s", modelKey, excerpt))
			}
			out.ModelComparison[modelKey] = compNote

			seenInTrial := make(map[string]struct{})
			for _, f := range tr.KeyFindings {
				norm := strings.ToLower(strings.TrimSpace(f))
				if norm == "" {
					continue
				}
				if _, dup := seenInTrial[norm]; dup {
					continue
				}
				seenInTrial[norm] = struct{}{}
				if _, exists := findingCanonical[norm]; !exists {
					findingCanonical[norm] = strings.TrimSpace(f)
					findingOrder = append(findingOrder, norm)
				}
				findingCounts[norm]++
			}
		case HarnessTrialStatusError:
			out.ModelComparison[modelKey] = fmt.Sprintf("error: %s", tr.Error)
			out.Divergences = append(out.Divergences, fmt.Sprintf("Model %s failed: %s", modelKey, tr.Error))
		case HarnessTrialStatusCancelled:
			out.ModelComparison[modelKey] = "cancelled"
		default:
			out.ModelComparison[modelKey] = tr.Status
		}
	}

	for _, norm := range findingOrder {
		text := findingCanonical[norm]
		if succeeded <= 1 || findingCounts[norm] >= 2 {
			out.AgreedFindings = append(out.AgreedFindings, text)
		} else {
			out.Divergences = append(out.Divergences, fmt.Sprintf("Single-model finding: %s", text))
		}
	}
	if len(out.AgreedFindings) == 0 && len(findingOrder) > 0 {
		for _, norm := range findingOrder {
			out.AgreedFindings = append(out.AgreedFindings, findingCanonical[norm])
		}
	}

	if len(summaryParts) > 0 {
		out.ExecutiveSummary = strings.Join(summaryParts, "\n")
	} else {
		out.ExecutiveSummary = "Trials finished without a consolidated textual conclusion."
	}

	switch {
	case succeeded == 0:
		out.OverallVerdict = HarnessVerdictUnproven
	case verdicts[HarnessVerdictConfirmed] == succeeded:
		out.OverallVerdict = HarnessVerdictConfirmed
	case verdicts[HarnessVerdictConfirmed] > 0 || verdicts[HarnessVerdictConditional] > 0:
		out.OverallVerdict = HarnessVerdictConditional
	default:
		out.OverallVerdict = HarnessVerdictUnproven
	}

	if len(out.Divergences) > 0 {
		out.RecommendedNext = append(out.RecommendedNext, "Verify single-model or divergent findings with targeted dynamic instrumentation or static disassembly.")
	}
	if succeeded < len(run.Trials) {
		out.RecommendedNext = append(out.RecommendedNext, "Retry failed model profiles or review provider connectivity/quotas.")
	}
	if len(out.RecommendedNext) == 0 {
		out.RecommendedNext = append(out.RecommendedNext, "Generate a Markdown or arXiv HTML technical writeup to archive verified evidence.")
	}
	return out
}

// --- Skill-Driven Writeup & arXiv HTML Generator ---

// GenerateWriteup authors a Markdown or self-contained arXiv HTML report for
// req.CaseID using writeupSkill, the persisted HarnessRun (if present), and
// optional CaseContextSummary/AdditionalNotes.
func (r *HarnessRunner) GenerateWriteup(
	ctx context.Context,
	req WriteupGenerateRequest,
	writeupSkill HarnessSkillContext,
	emit func(HarnessEvent),
) (*GeneratedWriteup, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	caseID := strings.TrimSpace(req.CaseID)
	path, err := r.harnessFilePath(caseID)
	if err != nil {
		return nil, err
	}

	r.fileMu.Lock()
	existing, exists, loadErr := readHarnessRunFile(path)
	r.fileMu.Unlock()
	if loadErr != nil {
		return nil, loadErr
	}

	var run *HarnessRun
	var prevStatus string
	if exists && existing != nil {
		run = existing
		normalizeDetachedRunStatus(run)
		prevStatus = run.Status
	} else {
		now := time.Now().UTC().Format(time.RFC3339Nano)
		run = &HarnessRun{
			ID:         generateHarnessID("hrn"),
			CaseID:     caseID,
			CaseName:   strings.TrimSpace(req.CaseName),
			ProfileIDs: []string{},
			Status:     HarnessStatusIdle,
			Trials:     []HarnessTrial{},
			Writeups:   []GeneratedWriteup{},
			CreatedAt:  now,
			UpdatedAt:  now,
		}
		prevStatus = HarnessStatusCompleted
	}
	if strings.TrimSpace(req.CaseName) != "" {
		run.CaseName = strings.TrimSpace(req.CaseName)
	}

	runCtx, cancel := context.WithCancel(ctx)
	active := &activeHarnessRun{
		cancel: cancel,
		run:    run,
	}
	if err := r.registerActiveRun(caseID, active); err != nil {
		cancel()
		return nil, err
	}
	defer r.unregisterActiveRun(caseID, active, cancel)

	r.mu.Lock()
	active.run.Status = HarnessStatusWriting
	r.mu.Unlock()
	_ = r.persistRun(active, path)

	writeup, genErr := r.generateWriteupForActive(runCtx, active, path, req, writeupSkill, emit)
	if genErr != nil {
		r.mu.Lock()
		if runCtx.Err() != nil {
			active.run.Status = HarnessStatusCancelled
		} else if prevStatus != "" && prevStatus != HarnessStatusIdle {
			active.run.Status = prevStatus
		} else {
			active.run.Status = HarnessStatusError
		}
		active.run.LastError = genErr.Error()
		r.mu.Unlock()
		_ = r.persistRun(active, path)

		phase := HarnessEventError
		if runCtx.Err() != nil {
			phase = HarnessEventCancelled
		}
		active.emit(emit, HarnessEvent{
			RunID:     active.run.ID,
			CaseID:    caseID,
			Phase:     phase,
			Message:   genErr.Error(),
			Run:       r.snapshotActive(active),
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
		return nil, genErr
	}

	r.mu.Lock()
	if prevStatus == HarnessStatusCompleted || prevStatus == HarnessStatusIdle || prevStatus == "" {
		active.run.Status = HarnessStatusCompleted
	} else {
		active.run.Status = prevStatus
	}
	active.run.LastError = ""
	recomputeRunTotalsLocked(active.run)
	r.mu.Unlock()

	if err := r.persistRun(active, path); err != nil {
		return nil, err
	}
	active.emit(emit, HarnessEvent{
		RunID:     active.run.ID,
		CaseID:    caseID,
		Phase:     HarnessEventCompleted,
		Message:   fmt.Sprintf("Generated writeup %q (%s).", writeup.Title, writeup.Format),
		Run:       r.snapshotActive(active),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
	return writeup, nil
}

func (r *HarnessRunner) generateWriteupForActive(
	ctx context.Context,
	active *activeHarnessRun,
	path string,
	req WriteupGenerateRequest,
	skill HarnessSkillContext,
	emit func(HarnessEvent),
) (*GeneratedWriteup, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	runSnap := r.snapshotActive(active)
	profileID := strings.TrimSpace(req.ProfileID)
	if profileID == "" && runSnap != nil {
		profileID = strings.TrimSpace(runSnap.SynthesisProfileID)
	}
	profile, err := r.resolveSingleProfile(profileID)
	if err != nil {
		return nil, err
	}

	format := normalizeHarnessWriteupFormat(skill)
	locale := NormalizeLocale(req.Locale)
	profileSecrets := collectProfileSecrets(profile)

	skillID := strings.TrimSpace(skill.ID)
	if skillID == "" {
		skillID = strings.TrimSpace(req.SkillID)
	}
	if skillID == "" {
		if format == WriteupFormatHTMLArxiv {
			skillID = "arxiv-writeup"
		} else {
			skillID = "reverse-writeup"
		}
	}
	skillName := strings.TrimSpace(skill.Name)
	if skillName == "" {
		skillName = skillID
	}

	// Boost output token budget and timeout so the model has full room to author
	// comprehensive, publication-grade reports with inline SVGs / Mermaid & tables.
	writeProfile := profile.Clone()
	if writeProfile.MaxTokens < minWriteupMaxTokens {
		writeProfile.MaxTokens = minWriteupMaxTokens
	}
	if writeProfile.MaxTokens > MaxTokensLimit {
		writeProfile.MaxTokens = MaxTokensLimit
	}
	if writeProfile.TimeoutSec < minWriteupTimeoutSec {
		writeProfile.TimeoutSec = minWriteupTimeoutSec
	}
	if writeProfile.TimeoutSec > MaxTimeoutSec {
		writeProfile.TimeoutSec = MaxTimeoutSec
	}

	active.emit(emit, HarnessEvent{
		RunID:     runSnap.ID,
		CaseID:    runSnap.CaseID,
		Phase:     HarnessEventWriting,
		ProfileID: writeProfile.ID,
		Model:     writeProfile.Model,
		Message:   fmt.Sprintf("Generating %s writeup with %s (%s)...", format, skillName, writeProfile.Model),
		Run:       runSnap,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})

	systemPrompt := buildWriteupSystemPrompt(skill, format, req.Author, locale)
	userPrompt := buildWriteupUserPrompt(runSnap, req, format)

	cleanWriteupOutput := func(raw string) string {
		out := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
		if format == WriteupFormatHTMLArxiv {
			out = stripMarkdownCodeFence(out, "html", "htm", "xml")
		} else {
			out = unwrapOuterMarkdownFence(out)
		}
		// Always remove provider credentials; also apply full RedactSecrets when requested.
		if req.RedactSecrets {
			out = RedactLiteralSecrets(out, profileSecrets...)
		} else {
			for _, sec := range profileSecrets {
				if st := strings.TrimSpace(sec); st != "" {
					out = strings.ReplaceAll(out, st, "[REDACTED]")
				}
			}
		}
		return out
	}

	start := time.Now()
	comp, err := r.completeWriteupWithTokenFallback(ctx, &writeProfile, systemPrompt, userPrompt)
	latencyMs := time.Since(start).Milliseconds()

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		r.recordUsage(UsageRecord{
			Kind:      UsageKindWriteup,
			ProfileID: writeProfile.ID,
			Provider:  writeProfile.Provider,
			Model:     writeProfile.Model,
			CaseID:    runSnap.CaseID,
			Scope:     UsageKindWriteup,
			Label:     fmt.Sprintf("writeup · %s", skillID),
			LatencyMs: latencyMs,
			Success:   false,
		})
		return nil, errors.New(RedactLiteralSecrets(err.Error(), profileSecrets...))
	}

	r.recordUsage(UsageRecord{
		Kind:             UsageKindWriteup,
		ProfileID:        writeProfile.ID,
		Provider:         writeProfile.Provider,
		Model:            writeProfile.Model,
		CaseID:           runSnap.CaseID,
		Scope:            UsageKindWriteup,
		Label:            fmt.Sprintf("writeup · %s", skillID),
		PromptTokens:     comp.PromptTokens,
		CompletionTokens: comp.CompletionTokens,
		TotalTokens:      comp.PromptTokens + comp.CompletionTokens,
		LatencyMs:        latencyMs,
		Success:          true,
	})

	totalPromptTokens := comp.PromptTokens
	totalCompletionTokens := comp.CompletionTokens

	content := cleanWriteupOutput(comp.Content)
	q1 := EvaluateWriteupQuality(content, format)

	// Automatic 1-round quality expansion pass if the first draft misses mandatory
	// structural requirements (sections, tables, inline SVGs / Mermaid, house CSS, depth).
	if !q1.Passed && ctx.Err() == nil {
		active.emit(emit, HarnessEvent{
			RunID:     runSnap.ID,
			CaseID:    runSnap.CaseID,
			Phase:     HarnessEventWriting,
			ProfileID: writeProfile.ID,
			Model:     writeProfile.Model,
			Message:   fmt.Sprintf("Draft missing required structure (%s); running strict expansion pass...", strings.Join(q1.Missing, "; ")),
			Run:       runSnap,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})

		expansionPrompt := buildWriteupExpansionPrompt(content, userPrompt, q1, format, req.Author, locale)
		expStart := time.Now()
		expComp, expErr := r.completeWriteupWithTokenFallback(ctx, &writeProfile, systemPrompt, expansionPrompt)
		expLatencyMs := time.Since(expStart).Milliseconds()

		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if expErr != nil {
			r.recordUsage(UsageRecord{
				Kind:      UsageKindWriteup,
				ProfileID: writeProfile.ID,
				Provider:  writeProfile.Provider,
				Model:     writeProfile.Model,
				CaseID:    runSnap.CaseID,
				Scope:     UsageKindWriteup,
				Label:     fmt.Sprintf("writeup · %s (expansion)", skillID),
				LatencyMs: expLatencyMs,
				Success:   false,
			})
			// Keep the first-pass draft gracefully instead of failing the whole writeup.
		} else {
			r.recordUsage(UsageRecord{
				Kind:             UsageKindWriteup,
				ProfileID:        writeProfile.ID,
				Provider:         writeProfile.Provider,
				Model:            writeProfile.Model,
				CaseID:           runSnap.CaseID,
				Scope:            UsageKindWriteup,
				Label:            fmt.Sprintf("writeup · %s (expansion)", skillID),
				PromptTokens:     expComp.PromptTokens,
				CompletionTokens: expComp.CompletionTokens,
				TotalTokens:      expComp.PromptTokens + expComp.CompletionTokens,
				LatencyMs:        expLatencyMs,
				Success:          true,
			})
			totalPromptTokens += expComp.PromptTokens
			totalCompletionTokens += expComp.CompletionTokens

			expanded := cleanWriteupOutput(expComp.Content)
			q2 := EvaluateWriteupQuality(expanded, format)
			if isBetterWriteupQuality(q2, q1, format) {
				content = expanded
			}
		}
	}

	fallbackTitle := buildFallbackWriteupTitle(runSnap, req, skillName)
	title := extractWriteupTitle(content, format, fallbackTitle)
	if req.RedactSecrets {
		title = RedactLiteralSecrets(title, profileSecrets...)
	}

	if format == WriteupFormatHTMLArxiv {
		content = ensureSelfContainedHTMLDocument(content, title, req.Author, locale, runSnap)
	}
	finalQuality := EvaluateWriteupQuality(content, format)

	now := time.Now().UTC().Format(time.RFC3339Nano)
	writeup := GeneratedWriteup{
		ID:               generateHarnessID("wrp"),
		SkillID:          skillID,
		SkillName:        skillName,
		Format:           format,
		Title:            title,
		Content:          content,
		Model:            writeProfile.Model,
		PromptTokens:     totalPromptTokens,
		CompletionTokens: totalCompletionTokens,
		Quality:          finalQuality,
		CreatedAt:        now,
	}

	if req.SaveToDisk {
		savedPath, saveErr := r.saveWriteupToDisk(runSnap.CaseID, skillID, format, content)
		if saveErr != nil {
			return nil, saveErr
		}
		writeup.SavedPath = savedPath
	}

	r.mu.Lock()
	active.run.Writeups = append(active.run.Writeups, writeup.Clone())
	if len(active.run.Writeups) > maxHarnessWriteups {
		trimmed := make([]GeneratedWriteup, maxHarnessWriteups)
		for i, w := range active.run.Writeups[len(active.run.Writeups)-maxHarnessWriteups:] {
			trimmed[i] = w.Clone()
		}
		active.run.Writeups = trimmed
	}
	if active.run.WriteupSkillID == "" {
		active.run.WriteupSkillID = skillID
	}
	recomputeRunTotalsLocked(active.run)
	r.mu.Unlock()

	if err := r.persistRun(active, path); err != nil {
		return nil, err
	}

	cp := writeup.Clone()
	return &cp, nil
}

// completeWriteupWithTokenFallback invokes r.client.Complete with the boosted
// writeup max_tokens budget (32768+ for reasoning models), and transparently
// steps down to 16384 -> 8192 if a provider rejects the larger ceiling with an
// HTTP 400 max_tokens range error.
func (r *HarnessRunner) completeWriteupWithTokenFallback(
	ctx context.Context,
	profile *ProviderConfig,
	systemPrompt, userPrompt string,
) (*CompletionResponse, error) {
	if profile == nil {
		return nil, errors.New("writeup AI profile is nil")
	}
	fallbacks := []int{16384, 8192}
	for {
		comp, err := r.client.Complete(ctx, *profile, systemPrompt, userPrompt)
		if err == nil || ctx.Err() != nil || !isMaxTokensLimitError(err) {
			return comp, err
		}
		nextCap := 0
		for _, cand := range fallbacks {
			if profile.MaxTokens > cand {
				nextCap = cand
				break
			}
		}
		if nextCap == 0 {
			return nil, err
		}
		profile.MaxTokens = nextCap
	}
}

func isMaxTokensLimitError(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	if !strings.Contains(low, "http 400") && !strings.Contains(low, "http 422") {
		return false
	}
	return strings.Contains(low, "max_tokens") ||
		strings.Contains(low, "max_completion_tokens") ||
		strings.Contains(low, "maxoutputtokens") ||
		strings.Contains(low, "output tokens")
}

func (r *HarnessRunner) saveWriteupToDisk(caseID, skillID, format, content string) (string, error) {
	safeCase, err := safeCaseIDFilename(caseID)
	if err != nil {
		return "", err
	}

	targetDir := strings.TrimSpace(r.reportsDir)
	if resolver := r.getWorkspaceDirResolver(); resolver != nil {
		if paths, rerr := resolveCasePaths(r.capDir, caseID, resolver); rerr == nil && paths.Unified && strings.TrimSpace(paths.ReportsDir) != "" {
			confinedDir, cerr := ensureConfinedWorkspaceSubdir(paths.WorkspaceRoot, "reports", true)
			if cerr != nil {
				return "", cerr
			}
			targetDir = confinedDir
		}
	}
	if targetDir == "" {
		return "", errors.New("reports directory is not configured")
	}

	safeSkill := sanitizeSlugToken(skillID, "writeup")
	ext := ".md"
	if format == WriteupFormatHTMLArxiv {
		ext = ".html"
	}
	stamp := time.Now().UTC().Format("20060102-150405")
	suffix := randomHexBytes(3)
	fileName := fmt.Sprintf("%s-%s-%s-%s%s", safeCase, safeSkill, stamp, suffix, ext)

	cleanDir := filepath.Clean(targetDir)
	fullPath := filepath.Clean(filepath.Join(cleanDir, fileName))
	prefix := cleanDir + string(os.PathSeparator)
	if !strings.HasPrefix(fullPath, prefix) {
		return "", fmt.Errorf("invalid report filename %q: escapes reports directory", fileName)
	}

	if err := os.MkdirAll(cleanDir, 0o700); err != nil {
		return "", fmt.Errorf("create reports directory: %w", err)
	}
	_ = os.Chmod(cleanDir, 0o700)
	if isLink, lerr := isPathSymlink(fullPath); lerr != nil {
		return "", fmt.Errorf("lstat report file: %w", lerr)
	} else if isLink {
		return "", fmt.Errorf("report target %q must not be a symlink", fileName)
	}

	data := []byte(content)
	if len(data) == 0 || data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	if err := writeFileAtomicPrivate(fullPath, data); err != nil {
		return "", fmt.Errorf("write report file: %w", err)
	}
	return fullPath, nil
}

// --- Prompt Builders ---

func buildHarnessTrialSystemPrompt(tools []AgentToolSpec, skills []HarnessSkillContext, locale string) string {
	var b strings.Builder
	b.WriteString("You are CAP's Multi-Model Reverse Engineering & Security Analysis Harness Agent.\n")
	if NormalizeLocale(locale) == "zh-CN" {
		b.WriteString("Language requirement: Write thought, plan, summary, and key_findings in clear, concise Simplified Chinese (简体中文). Keep JSON keys, action/verdict values, tool names, arguments, addresses, and symbols exact.\n\n")
	} else {
		b.WriteString("Language requirement: Write thought, plan, summary, and key_findings in clear, concise English.\n\n")
	}

	if len(skills) > 0 {
		b.WriteString("Active Reverse Engineering Skills:\n")
		for _, sk := range skills {
			name := strings.TrimSpace(sk.Name)
			if name == "" {
				name = strings.TrimSpace(sk.ID)
			}
			body := strings.TrimSpace(sk.PromptBody)
			if body == "" {
				continue
			}
			if len(body) > maxHarnessSkillBodyBytes {
				body = truncatePrefixUTF8(body, maxHarnessSkillBodyBytes) + "\n... [skill body truncated]"
			}
			fmt.Fprintf(&b, "\n### Skill: %s", name)
			if sk.Category != "" {
				fmt.Fprintf(&b, " [%s]", strings.TrimSpace(sk.Category))
			}
			b.WriteByte('\n')
			b.WriteString(body)
			b.WriteByte('\n')
		}
		b.WriteByte('\n')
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
			b.WriteByte('\n')
		}
	}

	b.WriteString(`
STRICT OUTPUT CONTRACT:
Respond with ONLY a single valid JSON object (no extra prose outside JSON):
{
  "thought": "concise step-by-step reasoning based on evidence so far",
  "plan": "short one-line summary of what this step does",
  "action": "tool | finish",
  "tool": "exact tool name from Available tools when action is tool, otherwise empty string",
  "args": {"key": "value"},
  "summary": "final concise evidence-backed conclusion when action is finish",
  "key_findings": ["specific verifiable finding with addresses/symbols/evidence when action is finish"],
  "verdict": "confirmed | conditional | unproven",
  "confidence": 0.85
}

Rules:
- Only invoke tools listed in Available tools with valid arguments.
- Never repeat an identical failing tool call with the same arguments.
- Ground every finding in concrete tool outputs or provided artifacts; distinguish confirmed evidence from hypotheses.
- Once you have enough evidence to answer the goal, set action to "finish" and populate summary, key_findings, verdict, and confidence.`)

	return b.String()
}

func buildHarnessTrialUserPrompt(
	req HarnessRunRequest,
	model string,
	steps []AgentStep,
	currentStep int,
	maxSteps int,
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
	fmt.Fprintf(&b, "Case ID: %s\n", strings.TrimSpace(req.CaseID))
	if req.CaseName != "" {
		fmt.Fprintf(&b, "Case Name: %s\n", clean(strings.TrimSpace(req.CaseName)))
	}
	fmt.Fprintf(&b, "Model Trial: %s\n", model)
	fmt.Fprintf(&b, "Goal: %s\n", clean(strings.TrimSpace(req.Goal)))
	if req.TargetAPK != "" {
		fmt.Fprintf(&b, "Target APK: %s\n", clean(strings.TrimSpace(req.TargetAPK)))
	}
	if req.PackageName != "" {
		fmt.Fprintf(&b, "Package Name: %s\n", clean(strings.TrimSpace(req.PackageName)))
	}
	if req.TargetSO != "" {
		fmt.Fprintf(&b, "Target SO: %s\n", clean(strings.TrimSpace(req.TargetSO)))
	}
	if req.DeviceSerial != "" {
		fmt.Fprintf(&b, "Device Serial: %s\n", clean(strings.TrimSpace(req.DeviceSerial)))
	}
	if maxSteps < 0 {
		fmt.Fprintf(&b, "Step Budget: %d of unlimited\n", currentStep)
	} else {
		fmt.Fprintf(&b, "Step Budget: %d of %d\n", currentStep, maxSteps)
	}

	if ctxSum := strings.TrimSpace(req.CaseContextSummary); ctxSum != "" {
		ctxSum = clean(ctxSum)
		if len(ctxSum) > maxHarnessContextBytes {
			ctxSum = truncatePrefixUTF8(ctxSum, maxHarnessContextBytes) + "\n... [case context truncated]"
		}
		b.WriteString("\nPre-Hydrated Case Context:\n")
		b.WriteString(ctxSum)
		b.WriteByte('\n')
	}

	if len(steps) > 0 {
		b.WriteString("\nPrevious Steps:\n")
		for _, st := range steps {
			fmt.Fprintf(&b, "- Step #%d [status=%s", st.Index, st.Status)
			if st.Tool != "" {
				fmt.Fprintf(&b, ", tool=%s", st.Tool)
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
				if len(out) > maxHarnessPromptStepLen {
					out = truncatePrefixUTF8(out, maxHarnessPromptStepLen) + "\n... [truncated]"
				}
				fmt.Fprintf(&b, "  Output:\n%s\n", out)
			}
			if st.Error != "" {
				fmt.Fprintf(&b, "  Error: %s\n", clean(st.Error))
			}
		}
	}

	b.WriteString("\nDecide the next action and return ONLY the strict JSON object.")
	return b.String()
}

func buildConsensusSystemPrompt(locale string) string {
	langRule := "Language requirement: Write all narrative fields in clear, concise English."
	if NormalizeLocale(locale) == "zh-CN" {
		langRule = "Language requirement: Write executive_summary, agreed_findings, divergences, recommended_next, and model_comparison values in clear, concise Simplified Chinese (简体中文). Keep JSON keys, overall_verdict values, model names, and technical identifiers exact."
	}

	return fmt.Sprintf(`You are CAP's Cross-Model Reverse Engineering Consensus Synthesizer.
Compare independent ReAct trial results from multiple AI models on the same reverse-engineering goal.
Identify findings corroborated across models, highlight meaningful divergences or contradictions, evaluate each model's strengths and gaps, and recommend concrete next verification steps.
%s

STRICT OUTPUT CONTRACT:
Respond with ONLY a single valid JSON object (no surrounding markdown prose):
{
  "executive_summary": "concise synthesis of overall reverse-engineering findings",
  "agreed_findings": ["finding corroborated by multiple models or solid tool evidence"],
  "divergences": ["disagreement, unique uncorroborated claim, or failed model gap"],
  "recommended_next": ["concrete next reverse-engineering or verification step"],
  "model_comparison": {
    "model-name": "concise summary of strengths, evidence depth, and gaps"
  },
  "overall_verdict": "confirmed | conditional | unproven"
}`, langRule)
}

func buildConsensusUserPrompt(run *HarnessRun, redact bool) string {
	clean := func(s string) string {
		if !redact || s == "" {
			return s
		}
		out, _ := RedactSecrets(s)
		return out
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Case ID: %s\n", run.CaseID)
	if run.CaseName != "" {
		fmt.Fprintf(&b, "Case Name: %s\n", clean(run.CaseName))
	}
	fmt.Fprintf(&b, "Goal: %s\n", clean(run.Goal))
	if run.TargetAPK != "" {
		fmt.Fprintf(&b, "Target APK: %s\n", clean(run.TargetAPK))
	}
	if run.PackageName != "" {
		fmt.Fprintf(&b, "Package Name: %s\n", clean(run.PackageName))
	}
	if run.TargetSO != "" {
		fmt.Fprintf(&b, "Target SO: %s\n", clean(run.TargetSO))
	}

	b.WriteString("\nModel Trials:\n")
	for i, tr := range run.Trials {
		fmt.Fprintf(&b, "\n--- Trial #%d: model=%s (provider=%s, status=%s, verdict=%s, confidence=%.2f) ---\n",
			i+1, tr.Model, tr.Provider, tr.Status, tr.Verdict, tr.Confidence)
		if tr.Error != "" {
			fmt.Fprintf(&b, "Error: %s\n", clean(tr.Error))
		}
		if tr.Conclusion != "" {
			fmt.Fprintf(&b, "Conclusion:\n%s\n", clean(tr.Conclusion))
		}
		if len(tr.KeyFindings) > 0 {
			b.WriteString("Key Findings:\n")
			for _, f := range tr.KeyFindings {
				fmt.Fprintf(&b, "- %s\n", clean(f))
			}
		}
		if len(tr.Steps) > 0 {
			b.WriteString("Tool Evidence:\n")
			for _, st := range tr.Steps {
				if st.Tool == "" {
					continue
				}
				excerpt := clean(st.Output)
				if len(excerpt) > 800 {
					excerpt = truncatePrefixUTF8(excerpt, 800) + "... [truncated]"
				}
				fmt.Fprintf(&b, "- Step #%d tool=%s status=%s: %s\n", st.Index, st.Tool, st.Status, excerpt)
				if st.Error != "" {
					fmt.Fprintf(&b, "  error: %s\n", clean(st.Error))
				}
			}
		}
	}

	b.WriteString("\nReturn ONLY the strict JSON consensus object.")
	return b.String()
}

func buildWriteupSystemPrompt(skill HarnessSkillContext, format, author, locale string) string {
	var b strings.Builder
	b.WriteString("You are CAP's Technical Reverse Engineering Writeup & Research Paper Author.\n")
	if NormalizeLocale(locale) == "zh-CN" {
		b.WriteString("Language requirement: Author the document in polished, publication-grade Simplified Chinese (简体中文), preserving exact technical identifiers, symbols, addresses, assembly/code snippets, and protocol names.\n")
	} else {
		b.WriteString("Language requirement: Author the document in polished, publication-grade English.\n")
	}

	if author = strings.TrimSpace(author); author != "" {
		fmt.Fprintf(&b, "Author byline to credit: %s\n", author)
	}

	if format == WriteupFormatHTMLArxiv {
		b.WriteString(`
OUTPUT FORMAT CONTRACT (html_arxiv):
- Output a SINGLE complete, self-contained HTML5 document starting with <!DOCTYPE html>.
- Embed the FULL house CSS stylesheet inline inside <head><style>...</style></head> (zero external CDN links, external fonts, or JavaScript).
- Produce a comprehensive, publication-grade arXiv security research paper (NEVER a brief outline): include centered title, single-line monospace byline, abstract + core-findings callout, numbered <h2> sections (at least 6–9), at least 4–5 structured <table> elements with bottom <caption>, at least 3 distinct light-theme inline <svg viewBox="0 0 760 H"> diagrams inside <figure><div class="dg">...</div><figcaption>...</figcaption></figure>, <pre class="term"> tool dumps, blue .callout / amber .callout.warn boxes, .evidence three-verdict tags, glossary, numbered references, and masking footnotes.
- Use decimal star ratings (e.g. 3.5★) — NEVER use the ½ glyph.
- Do NOT wrap your HTML output in markdown code fences (` + "```html" + `). Output raw HTML directly.
`)
	} else {
		b.WriteString(`
OUTPUT FORMAT CONTRACT (markdown):
- Output comprehensive, publication-grade GitHub-Flavored Markdown starting with a single H1 (# Title) heading (NEVER a brief outline).
- Include at least 5–8 ## sections, at least 4 structured GFM Markdown tables (Target Info, Key Functions/Addresses, Evidence-Confidence Matrix, Five-Layer P0/P1/P2 Hardening Roadmap), at least 2 distinct Mermaid diagrams (` + "```mermaid" + ` flowchart + sequenceDiagram), and at least 2 non-Mermaid fenced code blocks (redacted tool outputs, disassembly/pseudocode, Frida hooks).
- Do NOT wrap the entire document inside an outer markdown code fence.
`)
	}

	if body := strings.TrimSpace(skill.PromptBody); body != "" {
		if len(body) > maxWriteupSkillBodyBytes {
			body = truncatePrefixUTF8(body, maxWriteupSkillBodyBytes) + "\n... [skill body truncated]"
		}
		b.WriteString("\nSkill Instructions:\n")
		b.WriteString(body)
		b.WriteByte('\n')
	}

	return b.String()
}

func buildWriteupUserPrompt(run *HarnessRun, req WriteupGenerateRequest, format string) string {
	clean := func(s string) string {
		if !req.RedactSecrets || s == "" {
			return s
		}
		out, _ := RedactSecrets(s)
		return out
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Case ID: %s\n", strings.TrimSpace(req.CaseID))
	caseName := strings.TrimSpace(req.CaseName)
	if caseName == "" && run != nil {
		caseName = run.CaseName
	}
	if caseName != "" {
		fmt.Fprintf(&b, "Case Name: %s\n", clean(caseName))
	}
	if req.Author != "" {
		fmt.Fprintf(&b, "Author: %s\n", clean(strings.TrimSpace(req.Author)))
	}
	fmt.Fprintf(&b, "Report Date: %s\n", time.Now().UTC().Format("2006-01-02"))
	fmt.Fprintf(&b, "Requested Output Format: %s\n", format)

	if run != nil {
		if run.Goal != "" {
			fmt.Fprintf(&b, "Analysis Goal: %s\n", clean(run.Goal))
		}
		if run.TargetAPK != "" {
			fmt.Fprintf(&b, "Target APK: %s\n", clean(run.TargetAPK))
		}
		if run.PackageName != "" {
			fmt.Fprintf(&b, "Package Name: %s\n", clean(run.PackageName))
		}
		if run.TargetSO != "" {
			fmt.Fprintf(&b, "Target SO: %s\n", clean(run.TargetSO))
		}
		if run.DeviceSerial != "" {
			fmt.Fprintf(&b, "Device Serial: %s\n", clean(run.DeviceSerial))
		}

		if run.Consensus != nil {
			b.WriteString("\n=== Cross-Model Consensus ===\n")
			fmt.Fprintf(&b, "Overall Verdict: %s\n", run.Consensus.OverallVerdict)
			if run.Consensus.ExecutiveSummary != "" {
				fmt.Fprintf(&b, "Executive Summary:\n%s\n", clean(run.Consensus.ExecutiveSummary))
			}
			if len(run.Consensus.AgreedFindings) > 0 {
				b.WriteString("Agreed Findings:\n")
				for _, f := range run.Consensus.AgreedFindings {
					fmt.Fprintf(&b, "- %s\n", clean(f))
				}
			}
			if len(run.Consensus.Divergences) > 0 {
				b.WriteString("Divergences:\n")
				for _, d := range run.Consensus.Divergences {
					fmt.Fprintf(&b, "- %s\n", clean(d))
				}
			}
			if len(run.Consensus.ModelComparison) > 0 {
				b.WriteString("Model Comparison:\n")
				models := make([]string, 0, len(run.Consensus.ModelComparison))
				for k := range run.Consensus.ModelComparison {
					models = append(models, k)
				}
				sort.Strings(models)
				for _, m := range models {
					fmt.Fprintf(&b, "- %s: %s\n", m, clean(run.Consensus.ModelComparison[m]))
				}
			}
			if len(run.Consensus.RecommendedNext) > 0 {
				b.WriteString("Recommended Next Steps:\n")
				for _, n := range run.Consensus.RecommendedNext {
					fmt.Fprintf(&b, "- %s\n", clean(n))
				}
			}
		}

		if len(run.Trials) > 0 {
			b.WriteString("\n=== Multi-Model Trial Evidence ===\n")
			for i, tr := range run.Trials {
				fmt.Fprintf(&b, "\nTrial #%d: %s (provider=%s, status=%s, verdict=%s, confidence=%.2f, steps=%d)\n",
					i+1, tr.Model, tr.Provider, tr.Status, tr.Verdict, tr.Confidence, len(tr.Steps))
				if tr.Error != "" {
					fmt.Fprintf(&b, "Trial Error: %s\n", clean(tr.Error))
				}
				if tr.Conclusion != "" {
					fmt.Fprintf(&b, "Conclusion: %s\n", clean(tr.Conclusion))
				}
				for _, f := range tr.KeyFindings {
					fmt.Fprintf(&b, "- Finding: %s\n", clean(f))
				}
				for _, st := range tr.Steps {
					label := st.Tool
					if label == "" {
						label = "reasoning"
					}
					fmt.Fprintf(&b, "  * Step #%d [%s] (%s):\n", st.Index, label, st.Status)
					if plan := strings.TrimSpace(st.Plan); plan != "" {
						fmt.Fprintf(&b, "    Plan: %s\n", clean(plan))
					}
					if think := strings.TrimSpace(st.Thinking); think != "" {
						think = clean(think)
						if len(think) > 600 {
							think = truncatePrefixUTF8(think, 600) + "... [truncated]"
						}
						fmt.Fprintf(&b, "    Thinking: %s\n", think)
					}
					if len(st.ToolArgs) > 0 {
						if rawArgs, err := json.Marshal(st.ToolArgs); err == nil {
							fmt.Fprintf(&b, "    Args: %s\n", clean(string(rawArgs)))
						}
					}
					if out := strings.TrimSpace(st.Output); out != "" {
						out = clean(out)
						if len(out) > maxWriteupStepOutputBytes {
							out = truncatePrefixUTF8(out, maxWriteupStepOutputBytes) + "... [truncated]"
						}
						fmt.Fprintf(&b, "    Output:\n%s\n", out)
					}
					if errStr := strings.TrimSpace(st.Error); errStr != "" {
						fmt.Fprintf(&b, "    Error: %s\n", clean(errStr))
					}
				}
			}
		}
	}

	if ctxSum := strings.TrimSpace(req.CaseContextSummary); ctxSum != "" {
		ctxSum = clean(ctxSum)
		if len(ctxSum) > maxWriteupContextBytes {
			ctxSum = truncatePrefixUTF8(ctxSum, maxWriteupContextBytes) + "\n... [case context truncated]"
		}
		b.WriteString("\n=== Case Context & Pinned Artifacts ===\n")
		b.WriteString(ctxSum)
		b.WriteByte('\n')
	}

	if notes := strings.TrimSpace(req.AdditionalNotes); notes != "" {
		b.WriteString("\n=== Additional Author Notes ===\n")
		b.WriteString(clean(notes))
		b.WriteByte('\n')
	}

	b.WriteString("\nProduce the complete, comprehensive, deeply detailed writeup now following the exact output format contract and ALL mandatory figure/table requirements.")
	return b.String()
}

func buildWriteupExpansionPrompt(draft, originalUserPrompt string, q *WriteupQualityMetrics, format, author, locale string) string {
	var b strings.Builder
	b.WriteString("Your previous draft failed CAP's strict structural quality audit and is too brief or missing mandatory components.\n")
	if q != nil && len(q.Missing) > 0 {
		b.WriteString("\nMISSING / FAILED REQUIREMENTS (FIX EVERY SINGLE ONE):\n")
		for _, item := range q.Missing {
			fmt.Fprintf(&b, "- %s\n", item)
		}
	}

	if format == WriteupFormatHTMLArxiv {
		b.WriteString(`
MANDATORY EXPANSION DIRECTIVES (html_arxiv):
1. Rewrite and expand the draft into a COMPLETE, self-contained HTML5 academic paper starting directly with <!DOCTYPE html> (NO markdown fences).
2. Embed the EXACT house CSS stylesheet inside <head><style>...</style></head> (including .paper, .title, .subtitle, .abstract, .keywords, b{font-weight:400}, .callout, .callout.warn, pre.term, .tag, .evidence, .dg, caption{caption-side:bottom}, figcaption, .refs, .footnotes, @media print).
3. Include at least 6–9 numbered <h2> sections, at least 5 structured <table> elements (each with <caption><span class="fl">表 N.</span> ...</caption>), at least 3 distinct light-theme inline <svg viewBox="0 0 760 H"> diagrams inside <figure><div class="dg">...</div><figcaption>...</figcaption></figure>, and <pre class="term"> evidence dumps.
4. Keep every factual claim strictly grounded in the Original Evidence below; mark unproven items explicitly with <span class="evidence">未证明</span> and amber .callout.warn boxes. Use decimal stars (e.g. 3.5★), never ½.
`)
	} else {
		b.WriteString(`
MANDATORY EXPANSION DIRECTIVES (markdown):
1. Rewrite and expand the draft into a COMPLETE, deeply detailed GitHub-Flavored Markdown technical writeup starting directly with a single # Title (NO outer code fence).
2. Include at least 5–8 ## sections, at least 4 structured GFM Markdown tables (Target Info, Key Functions/Addresses, Evidence-Confidence Matrix, Five-Layer P0/P1/P2 Hardening Roadmap), at least 2 distinct Mermaid diagrams (` + "```mermaid" + ` flowchart + sequenceDiagram), and at least 2 non-Mermaid fenced code blocks with redacted tool dumps / pseudocode.
3. Ground every finding in the Original Evidence below, clearly separating confirmed evidence from unproven hypotheses, and mask all sensitive secrets.
`)
	}
	if a := strings.TrimSpace(author); a != "" {
		fmt.Fprintf(&b, "Author byline to preserve: %s\n", a)
	}
	if NormalizeLocale(locale) == "zh-CN" {
		b.WriteString("Language: Simplified Chinese (简体中文) with exact technical identifiers.\n")
	}

	draftPreview := strings.TrimSpace(draft)
	if len(draftPreview) > 12*1024 {
		draftPreview = truncatePrefixUTF8(draftPreview, 12*1024) + "\n... [draft truncated]"
	}
	b.WriteString("\n=== Previous Draft (To Expand & Fix) ===\n")
	b.WriteString(draftPreview)
	b.WriteString("\n\n=== Original Case Evidence & Requirements ===\n")
	b.WriteString(originalUserPrompt)
	b.WriteString("\n\nOutput ONLY the complete, fully compliant final document now.")
	return b.String()
}

// --- Trial Decision Parsing ---

type harnessTrialDecision struct {
	Thought     string         `json:"thought"`
	Plan        string         `json:"plan"`
	Action      string         `json:"action"`
	Tool        string         `json:"tool"`
	Args        map[string]any `json:"args"`
	Summary     string         `json:"summary"`
	KeyFindings []string       `json:"key_findings"`
	Verdict     string         `json:"verdict"`
	Confidence  float64        `json:"confidence"`
}

func parseHarnessTrialDecision(raw string) harnessTrialDecision {
	cleaned := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if cleaned == "" {
		return harnessTrialDecision{Action: "finish"}
	}

	for _, cand := range collectJSONCandidates(cleaned) {
		var probe map[string]json.RawMessage
		if err := json.Unmarshal([]byte(cand), &probe); err != nil || len(probe) == 0 {
			continue
		}
		recognized := false
		for _, k := range []string{"action", "tool", "thought", "plan", "summary", "key_findings", "verdict"} {
			if _, ok := probe[k]; ok {
				recognized = true
				break
			}
		}
		if !recognized {
			continue
		}
		var d harnessTrialDecision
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

	// Fallback to standard agent decision parser / plain text finish.
	base := parseAgentDecision(cleaned)
	return harnessTrialDecision{
		Thought: base.Thought,
		Plan:    base.Plan,
		Action:  base.Action,
		Tool:    base.Tool,
		Args:    base.Args,
		Summary: base.Summary,
	}
}

// --- HTML & Markdown Writeup Helpers ---

// stripMarkdownCodeFence removes surrounding ```lang ... ``` fences from raw
// model output (preferring fences matching preferredLangs when prose wraps them).
func stripMarkdownCodeFence(raw string, preferredLangs ...string) string {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if trimmed == "" {
		return ""
	}

	// Fast-path: the entire output is a single outer code fence.
	if unwrapped, ok := unwrapExactOuterFence(trimmed); ok {
		return unwrapped
	}

	// Fallback: extract fenced block if the model added brief prose around ```html ... ```.
	lines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
	langSet := make(map[string]struct{}, len(preferredLangs))
	for _, l := range preferredLangs {
		langSet[strings.ToLower(strings.TrimSpace(l))] = struct{}{}
	}

	type fenceBlock struct {
		lang    string
		content string
	}
	var blocks []fenceBlock
	inFence := false
	curLang := ""
	var buf []string

	for _, line := range lines {
		lt := strings.TrimSpace(line)
		if !inFence {
			if strings.HasPrefix(lt, "```") {
				info := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(lt, "```")))
				if fields := strings.Fields(info); len(fields) > 0 {
					curLang = fields[0]
				} else {
					curLang = ""
				}
				inFence = true
				buf = buf[:0]
			}
			continue
		}
		if strings.HasPrefix(lt, "```") && strings.Trim(lt, "`") == "" {
			body := strings.TrimSpace(strings.Join(buf, "\n"))
			if body != "" {
				blocks = append(blocks, fenceBlock{lang: curLang, content: body})
			}
			inFence = false
			curLang = ""
			buf = buf[:0]
			continue
		}
		buf = append(buf, line)
	}
	// Tolerate unclosed trailing fence if the model truncated at max_tokens.
	if inFence && len(buf) > 0 {
		body := strings.TrimSpace(strings.Join(buf, "\n"))
		if body != "" {
			blocks = append(blocks, fenceBlock{lang: curLang, content: body})
		}
	}

	for _, blk := range blocks {
		if _, ok := langSet[blk.lang]; ok {
			return blk.content
		}
	}
	for _, blk := range blocks {
		low := strings.ToLower(blk.content)
		if strings.Contains(low, "<!doctype html") || strings.Contains(low, "<html") || strings.Contains(low, "<body") {
			return blk.content
		}
	}
	return trimmed
}

func unwrapOuterMarkdownFence(raw string) string {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if trimmed == "" {
		return ""
	}
	normalized := strings.ReplaceAll(trimmed, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	if len(lines) < 2 {
		return trimmed
	}
	first := strings.TrimSpace(lines[0])
	last := strings.TrimSpace(lines[len(lines)-1])
	if !strings.HasPrefix(first, "```") || !strings.HasPrefix(last, "```") || strings.Trim(last, "`") != "" {
		return trimmed
	}
	info := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(first, "```")))
	if info != "" && info != "markdown" && info != "md" {
		return trimmed
	}
	inner := lines[1 : len(lines)-1]
	if info == "" {
		// Do not strip unlabeled fences if inner lines contain another fence marker
		// (which could indicate two separate code blocks in a markdown document).
		for _, l := range inner {
			if strings.HasPrefix(strings.TrimSpace(l), "```") {
				return trimmed
			}
		}
	}
	return strings.TrimSpace(strings.Join(inner, "\n"))
}

func unwrapExactOuterFence(trimmed string) (string, bool) {
	normalized := strings.ReplaceAll(trimmed, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	if len(lines) < 2 {
		return "", false
	}
	first := strings.TrimSpace(lines[0])
	last := strings.TrimSpace(lines[len(lines)-1])
	if !strings.HasPrefix(first, "```") {
		return "", false
	}
	if !strings.HasPrefix(last, "```") || strings.Trim(last, "`") != "" {
		return "", false
	}
	return strings.TrimSpace(strings.Join(lines[1:len(lines)-1], "\n")), true
}

// EvaluateWriteupQuality audits structural completeness of a generated
// Markdown or arXiv HTML writeup without calling an LLM.
func EvaluateWriteupQuality(content, format string) *WriteupQualityMetrics {
	trimmed := strings.TrimSpace(content)
	m := &WriteupQualityMetrics{
		CharCount: len([]rune(trimmed)),
	}

	if format == WriteupFormatHTMLArxiv {
		m.Sections = len(htmlH2TagRe.FindAllStringIndex(trimmed, -1))
		m.Tables = len(htmlTableTagRe.FindAllStringIndex(trimmed, -1))
		m.Figures = len(htmlSVGTagRe.FindAllStringIndex(trimmed, -1))
		m.CodeBlocks = len(htmlPreTagRe.FindAllStringIndex(trimmed, -1))
		m.HasHouseCSS = hasArxivHouseCSS(trimmed)

		if m.Sections < 6 {
			m.Missing = append(m.Missing, fmt.Sprintf("need at least 6 <h2> sections (found %d)", m.Sections))
		}
		if m.Tables < 4 {
			m.Missing = append(m.Missing, fmt.Sprintf("need at least 4 <table> data tables (found %d)", m.Tables))
		}
		if m.Figures < 2 {
			m.Missing = append(m.Missing, fmt.Sprintf("need at least 2 inline <svg> figures (found %d)", m.Figures))
		}
		if m.CodeBlocks < 1 {
			m.Missing = append(m.Missing, fmt.Sprintf("need at least 1 <pre> code/dump block (found %d)", m.CodeBlocks))
		}
		if !m.HasHouseCSS {
			m.Missing = append(m.Missing, "missing arXiv house CSS markers (.paper, .callout, .evidence)")
		}
		if m.CharCount < 3500 {
			m.Missing = append(m.Missing, fmt.Sprintf("content too brief: need at least 3500 characters (found %d)", m.CharCount))
		}
		m.Passed = len(m.Missing) == 0
		return m
	}

	// Markdown structural audit.
	lines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
	inFence := false
	fenceChar := byte(0)
	fenceLen := 0

	for _, line := range lines {
		lt := strings.TrimSpace(line)
		if !inFence {
			if ch, n, info, ok := parseFenceOpen(lt); ok {
				inFence = true
				fenceChar = ch
				fenceLen = n
				lang := ""
				if fields := strings.Fields(strings.ToLower(info)); len(fields) > 0 {
					lang = fields[0]
				}
				if lang == "mermaid" {
					m.Figures++
				} else {
					m.CodeBlocks++
				}
				continue
			}
			if strings.HasPrefix(lt, "## ") {
				m.Sections++
			} else if mdTableSepLineRe.MatchString(line) {
				m.Tables++
			}
		} else {
			if isFenceClose(lt, fenceChar, fenceLen) {
				inFence = false
				fenceChar = 0
				fenceLen = 0
			}
		}
	}

	if m.Sections < 5 {
		m.Missing = append(m.Missing, fmt.Sprintf("need at least 5 ## sections (found %d)", m.Sections))
	}
	if m.Tables < 3 {
		m.Missing = append(m.Missing, fmt.Sprintf("need at least 3 GFM Markdown tables (found %d)", m.Tables))
	}
	if m.Figures < 2 {
		m.Missing = append(m.Missing, fmt.Sprintf("need at least 2 mermaid diagrams (found %d)", m.Figures))
	}
	if m.CodeBlocks < 2 {
		m.Missing = append(m.Missing, fmt.Sprintf("need at least 2 fenced code blocks (found %d)", m.CodeBlocks))
	}
	if m.CharCount < 1800 {
		m.Missing = append(m.Missing, fmt.Sprintf("content too brief: need at least 1800 characters (found %d)", m.CharCount))
	}
	m.Passed = len(m.Missing) == 0
	return m
}

func parseFenceOpen(trimmedLine string) (fenceChar byte, fenceLen int, info string, ok bool) {
	if len(trimmedLine) < 3 {
		return 0, 0, "", false
	}
	ch := trimmedLine[0]
	if ch != '`' && ch != '~' {
		return 0, 0, "", false
	}
	n := 0
	for n < len(trimmedLine) && trimmedLine[n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0, "", false
	}
	rest := strings.TrimSpace(trimmedLine[n:])
	// Backtick info strings cannot contain backticks in CommonMark (prevents inline ```code``` false positives).
	if ch == '`' && strings.ContainsRune(rest, '`') {
		return 0, 0, "", false
	}
	return ch, n, rest, true
}

func isFenceClose(trimmedLine string, fenceChar byte, minLen int) bool {
	if len(trimmedLine) < minLen {
		return false
	}
	for i := 0; i < len(trimmedLine); i++ {
		if trimmedLine[i] != fenceChar {
			return false
		}
	}
	return true
}

func scoreWriteupQuality(q *WriteupQualityMetrics, format string) int {
	if q == nil {
		return 0
	}
	score := 0
	if q.Passed {
		score += 10000
	}
	score += minInt(q.Sections, 12) * 100
	score += minInt(q.Tables, 8) * 150
	score += minInt(q.Figures, 6) * 200
	if format == WriteupFormatHTMLArxiv {
		score += minInt(q.CodeBlocks, 6) * 80
		if q.HasHouseCSS {
			score += 300
		}
	} else {
		score += minInt(q.CodeBlocks, 8) * 100
	}
	score += minInt(q.CharCount, 20000) / 20
	return score
}

func isBetterWriteupQuality(candidate, baseline *WriteupQualityMetrics, format string) bool {
	if candidate == nil {
		return false
	}
	if baseline == nil {
		return true
	}
	if candidate.Passed && !baseline.Passed {
		return true
	}
	if !candidate.Passed && baseline.Passed {
		return false
	}
	return scoreWriteupQuality(candidate, format) > scoreWriteupQuality(baseline, format)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func hasArxivHouseCSS(content string) bool {
	return strings.Contains(content, ".paper") &&
		strings.Contains(content, ".callout") &&
		strings.Contains(content, ".evidence")
}

func replaceHalfStarGlyph(s string) string {
	if !strings.ContainsRune(s, '½') {
		return s
	}
	// Preserve numeric decimal formatting for "3½★" -> "3.5★" before replacing any standalone "½" -> "0.5".
	s = digitHalfGlyphRe.ReplaceAllString(s, "${1}.5")
	return strings.ReplaceAll(s, "½", "0.5")
}

func ensureSelfContainedHTMLDocument(content, title, author, locale string, run *HarnessRun) string {
	trimmed := replaceHalfStarGlyph(strings.TrimSpace(content))
	low := strings.ToLower(trimmed)

	var doc string
	switch {
	case strings.HasPrefix(low, "<!doctype html") && strings.Contains(low, "<html"):
		doc = closeTruncatedHTMLDocument(trimmed)
		if !hasArxivHouseCSS(doc) {
			doc = injectArxivHouseCSS(doc, title)
		}
	case strings.HasPrefix(low, "<html"):
		doc = closeTruncatedHTMLDocument("<!DOCTYPE html>\n" + trimmed)
		if !hasArxivHouseCSS(doc) {
			doc = injectArxivHouseCSS(doc, title)
		}
	default:
		// Partial HTML fragment (or plain text): wrap into a self-contained arXiv-style HTML5 page
		// using the exact house CSS stylesheet and centered single-line monospace byline.
		langAttr := "en"
		if NormalizeLocale(locale) == "zh-CN" {
			langAttr = "zh-CN"
		}
		bodyHTML := trimmed
		if bodyHTML == "" {
			bodyHTML = "<p>No content generated.</p>"
		} else if !strings.Contains(bodyHTML, "<") {
			bodyHTML = "<pre class=\"term\">" + html.EscapeString(bodyHTML) + "</pre>"
		} else {
			bodyHTML = strings.TrimSpace(htmlBodyCloseTagRe.ReplaceAllString(htmlBodyOpenTagRe.ReplaceAllString(bodyHTML, ""), ""))
		}

		escapedTitle := html.EscapeString(title)
		dateStr := time.Now().UTC().Format("2006-01-02")
		authorName := strings.TrimSpace(author)
		if authorName == "" {
			authorName = "0xAF"
		}
		bylineHTML := fmt.Sprintf(`<div style="text-align:center;margin-top:1.2rem;font-size:.95rem;color:#333;line-height:1.6">
  Author:&nbsp;<strong style="font-family:'SF Mono',Menlo,Consolas,monospace;font-size:1.05rem">%s</strong>
  &nbsp;&nbsp;·&nbsp;&nbsp;Date:&nbsp;%s</div>`, html.EscapeString(authorName), dateStr)

		doc = fmt.Sprintf(`<!DOCTYPE html>
<html lang="%s">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>%s — %s</title>
  <style>
%s
  </style>
</head>
<body>
  <div class="paper">
    <div class="title">%s</div>
    %s
    <hr class="rule">
    <article>
%s
    </article>
  </div>
</body>
</html>`, langAttr, escapedTitle, html.EscapeString(authorName), arxivHouseCSS, escapedTitle, bylineHTML, bodyHTML)
	}

	// Deterministic safety net: an arXiv HTML paper must never ship with zero inline <svg> figures.
	if !htmlSVGTagRe.MatchString(doc) {
		fig := buildFallbackArxivSVGFigure(run, title)
		doc = injectFallbackSVGFigure(doc, fig)
	}
	return doc
}

func injectArxivHouseCSS(doc, title string) string {
	styleTag := "\n<style id=\"cap-arxiv-house-css\">\n" + arxivHouseCSS + "\n</style>\n"
	if loc := htmlHeadCloseTagRe.FindStringIndex(doc); loc != nil {
		return doc[:loc[0]] + styleTag + doc[loc[0]:]
	}
	headBlock := fmt.Sprintf("\n<head>\n<meta charset=\"utf-8\">\n<title>%s</title>%s</head>\n", html.EscapeString(title), styleTag)
	if loc := htmlOpenTagRe.FindStringIndex(doc); loc != nil {
		return doc[:loc[1]] + headBlock + doc[loc[1]:]
	}
	return headBlock + doc
}

func closeTruncatedHTMLDocument(doc string) string {
	low := strings.ToLower(doc)
	if strings.Contains(low, "</html>") {
		return doc
	}
	// Strip an incomplete trailing HTML tag (e.g., "...mutated vector</") if the model truncated mid-tag.
	if lastLT := strings.LastIndexByte(doc, '<'); lastLT >= 0 {
		if lastGT := strings.LastIndexByte(doc, '>'); lastLT > lastGT {
			doc = strings.TrimRight(doc[:lastLT], " \t\r\n")
		}
	}
	low = strings.ToLower(doc)
	if !strings.Contains(low, "</body>") {
		if strings.Contains(low, `class="paper"`) || strings.Contains(low, `class='paper'`) {
			doc += "\n</div>"
		}
		doc += "\n</body>"
	}
	return doc + "\n</html>"
}

func injectFallbackSVGFigure(doc, figureHTML string) string {
	block := "\n" + figureHTML + "\n"
	if loc := htmlArticleCloseRe.FindStringIndex(doc); loc != nil {
		return doc[:loc[0]] + block + doc[loc[0]:]
	}
	if loc := htmlMainCloseRe.FindStringIndex(doc); loc != nil {
		return doc[:loc[0]] + block + doc[loc[0]:]
	}
	if loc := htmlPaperDivCloseBeforeBodyRe.FindStringSubmatchIndex(doc); loc != nil {
		// Insert inside the closing .paper </div> before </body>.
		return doc[:loc[2]] + block + doc[loc[2]:]
	}
	if loc := htmlBodyCloseRe.FindStringIndex(doc); loc != nil {
		return doc[:loc[0]] + block + doc[loc[0]:]
	}
	if loc := htmlCloseRe.FindStringIndex(doc); loc != nil {
		return doc[:loc[0]] + block + doc[loc[0]:]
	}
	return doc + block
}

func svgTruncate(s string, maxRunes int) string {
	s = strings.TrimSpace(strings.Join(strings.Fields(s), " "))
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	if maxRunes <= 1 {
		return string(r[:maxRunes])
	}
	return string(r[:maxRunes-1]) + "…"
}

func buildFallbackArxivSVGFigure(run *HarnessRun, title string) string {
	targetLabel := "Target Artifact"
	subTarget := "Static + Dynamic Evidence"
	trialLabel := "Single / Manual Analysis"
	trialDetail := "CAP Writeup Pipeline"
	verdictLabel := "未证明 / 待核验"
	verdictDetail := "Consensus: N/A"
	footerMeta := "CAP Automated Evidence Pipeline · Light Inline SVG Safety Net"

	if run != nil {
		switch {
		case strings.TrimSpace(run.TargetSO) != "":
			targetLabel = run.TargetSO
		case strings.TrimSpace(run.PackageName) != "":
			targetLabel = run.PackageName
		case strings.TrimSpace(run.TargetAPK) != "":
			targetLabel = filepath.Base(run.TargetAPK)
		case strings.TrimSpace(run.CaseName) != "":
			targetLabel = run.CaseName
		case strings.TrimSpace(run.CaseID) != "":
			targetLabel = run.CaseID
		}
		if run.PackageName != "" && run.PackageName != targetLabel {
			subTarget = run.PackageName
		} else if run.Goal != "" {
			subTarget = run.Goal
		}

		if len(run.Trials) > 0 {
			totalSteps := 0
			models := make([]string, 0, len(run.Trials))
			for _, tr := range run.Trials {
				totalSteps += len(tr.Steps)
				if tr.Model != "" {
					models = append(models, tr.Model)
				}
			}
			trialLabel = fmt.Sprintf("%d Model(s) · %d Step(s)", len(run.Trials), totalSteps)
			if len(models) > 0 {
				trialDetail = strings.Join(models, " / ")
			}
		}

		if run.Consensus != nil {
			switch run.Consensus.OverallVerdict {
			case HarnessVerdictConfirmed:
				verdictLabel = "已验证 (Confirmed)"
			case HarnessVerdictConditional:
				verdictLabel = "条件可行 (Conditional)"
			default:
				verdictLabel = "未证明 (Unproven)"
			}
			verdictDetail = fmt.Sprintf("Agreed: %d · Divergences: %d", len(run.Consensus.AgreedFindings), len(run.Consensus.Divergences))
		}

		if run.CaseID != "" {
			footerMeta = fmt.Sprintf("Case: %s · Trials: %d · Verdict: %s", run.CaseID, len(run.Trials), verdictLabel)
		}
	}

	reportLabel := title
	if strings.TrimSpace(reportLabel) == "" {
		reportLabel = "arXiv Security Report"
	}

	return fmt.Sprintf(`<figure>
  <div class="dg">
    <svg viewBox="0 0 760 240" xmlns="http://www.w3.org/2000/svg" font-family="Georgia,'Songti SC',serif">
      <defs>
        <marker id="cap-arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b"/>
        </marker>
      </defs>
      <text x="380" y="24" text-anchor="middle" font-size="13" font-weight="700" fill="#1e293b">CAP 案例分析架构与证据流转总览</text>
      <!-- Arrows drawn before boxes -->
      <line x1="178" y1="92" x2="204" y2="92" stroke="#64748b" stroke-width="1.5" marker-end="url(#cap-arr)"/>
      <line x1="364" y1="92" x2="390" y2="92" stroke="#64748b" stroke-width="1.5" marker-end="url(#cap-arr)"/>
      <line x1="550" y1="92" x2="576" y2="92" stroke="#64748b" stroke-width="1.5" marker-end="url(#cap-arr)"/>
      <line x1="284" y1="138" x2="284" y2="168" stroke="#7c3aed" stroke-width="1.3" stroke-dasharray="4 3" marker-end="url(#cap-arr)"/>
      <line x1="470" y1="138" x2="470" y2="168" stroke="#7c3aed" stroke-width="1.3" stroke-dasharray="4 3" marker-end="url(#cap-arr)"/>
      <!-- Stage 1 -->
      <rect x="20" y="48" width="158" height="88" rx="5" fill="#f1f5f9" stroke="#94a3b8" stroke-width="1.4"/>
      <text x="99" y="70" text-anchor="middle" font-size="11.5" font-weight="700" fill="#334155">① 目标样本输入</text>
      <text x="99" y="93" text-anchor="middle" font-size="10.5" fill="#0f172a">%s</text>
      <text x="99" y="114" text-anchor="middle" font-size="9.5" fill="#475569">%s</text>
      <!-- Stage 2 -->
      <rect x="206" y="48" width="158" height="88" rx="5" fill="#f0f9ff" stroke="#0891b2" stroke-width="1.4"/>
      <text x="285" y="70" text-anchor="middle" font-size="11.5" font-weight="700" fill="#0e7490">② 多模型逆向试验</text>
      <text x="285" y="93" text-anchor="middle" font-size="10.5" fill="#0f172a">%s</text>
      <text x="285" y="114" text-anchor="middle" font-size="9.5" fill="#475569">%s</text>
      <!-- Stage 3 -->
      <rect x="392" y="48" width="158" height="88" rx="5" fill="#ecfdf5" stroke="#059669" stroke-width="1.4"/>
      <text x="471" y="70" text-anchor="middle" font-size="11.5" font-weight="700" fill="#047857">③ 共识裁决与边界</text>
      <text x="471" y="93" text-anchor="middle" font-size="10.5" fill="#0f172a">%s</text>
      <text x="471" y="114" text-anchor="middle" font-size="9.5" fill="#475569">%s</text>
      <!-- Stage 4 -->
      <rect x="578" y="48" width="162" height="88" rx="5" fill="#fffbeb" stroke="#d97706" stroke-width="1.4"/>
      <text x="659" y="70" text-anchor="middle" font-size="11.5" font-weight="700" fill="#b45309">④ 学术报告产出</text>
      <text x="659" y="93" text-anchor="middle" font-size="10.5" fill="#0f172a">%s</text>
      <text x="659" y="114" text-anchor="middle" font-size="9.5" fill="#475569">Self-Contained arXiv HTML</text>
      <!-- Bottom metadata bar -->
      <rect x="20" y="170" width="720" height="48" rx="5" fill="#ede9fe" stroke="#7c3aed" stroke-width="1.2"/>
      <text x="380" y="191" text-anchor="middle" font-size="10.5" font-weight="700" fill="#5b21b6">证据链与质量门控审计摘要</text>
      <text x="380" y="208" text-anchor="middle" font-size="9.5" fill="#3b0764">%s</text>
    </svg>
  </div>
  <figcaption><span class="fl">图 1.</span> CAP 案例分析架构与证据流转图。</figcaption>
</figure>`,
		html.EscapeString(svgTruncate(targetLabel, 22)),
		html.EscapeString(svgTruncate(subTarget, 24)),
		html.EscapeString(svgTruncate(trialLabel, 22)),
		html.EscapeString(svgTruncate(trialDetail, 24)),
		html.EscapeString(svgTruncate(verdictLabel, 22)),
		html.EscapeString(svgTruncate(verdictDetail, 24)),
		html.EscapeString(svgTruncate(reportLabel, 22)),
		html.EscapeString(svgTruncate(footerMeta, 96)),
	)
}

func extractWriteupTitle(content, format, fallback string) string {
	if format == WriteupFormatHTMLArxiv {
		if m := htmlTitleTagRe.FindStringSubmatch(content); len(m) == 2 {
			if t := cleanHTMLInlineText(m[1]); t != "" {
				return t
			}
		}
		if m := htmlH1TagRe.FindStringSubmatch(content); len(m) == 2 {
			if t := cleanHTMLInlineText(m[1]); t != "" {
				return t
			}
		}
		if m := htmlTitleDivRe.FindStringSubmatch(content); len(m) == 2 {
			if t := cleanHTMLInlineText(m[1]); t != "" {
				return t
			}
		}
	} else {
		for _, line := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
			lt := strings.TrimSpace(line)
			if strings.HasPrefix(lt, "# ") {
				if t := strings.TrimSpace(strings.TrimPrefix(lt, "# ")); t != "" {
					return t
				}
			}
		}
	}
	return fallback
}

func cleanHTMLInlineText(raw string) string {
	noTags := htmlStripTagRe.ReplaceAllString(raw, "")
	unescaped := html.UnescapeString(noTags)
	return strings.TrimSpace(strings.Join(strings.Fields(unescaped), " "))
}

func buildFallbackWriteupTitle(run *HarnessRun, req WriteupGenerateRequest, skillName string) string {
	name := strings.TrimSpace(req.CaseName)
	if name == "" && run != nil {
		name = strings.TrimSpace(run.CaseName)
	}
	if name == "" {
		name = strings.TrimSpace(req.CaseID)
	}
	if name == "" {
		name = "CAP Case"
	}
	if strings.TrimSpace(skillName) != "" {
		return fmt.Sprintf("%s — %s", name, strings.TrimSpace(skillName))
	}
	return name + " Technical Writeup"
}

// --- Profile, Locking, Persistence & Normalization Helpers ---

func (r *HarnessRunner) getConfigSafe() AIConfig {
	if r.store == nil {
		return defaultAIConfig()
	}
	return r.store.GetConfig()
}

func (r *HarnessRunner) resolveHarnessProfiles(requested []string) ([]ProviderConfig, error) {
	if r.store == nil {
		return nil, errors.New("AI config store is not initialized")
	}
	ids := dedupeStrings(requested)
	if len(ids) == 0 {
		active, ok := r.store.GetActiveProfile()
		if !ok {
			return nil, errors.New("no active AI profile configured")
		}
		if !active.Enabled {
			return nil, fmt.Errorf("active AI profile %q is disabled", active.ID)
		}
		return []ProviderConfig{active}, nil
	}
	if len(ids) > maxHarnessProfiles {
		return nil, fmt.Errorf("too many AI profiles selected: %d (maximum %d)", len(ids), maxHarnessProfiles)
	}
	profiles := make([]ProviderConfig, 0, len(ids))
	for _, id := range ids {
		p, ok := r.store.GetProfile(id)
		if !ok {
			return nil, fmt.Errorf("AI profile %q not found", id)
		}
		if !p.Enabled {
			return nil, fmt.Errorf("AI profile %q is disabled", p.ID)
		}
		profiles = append(profiles, p)
	}
	return profiles, nil
}

func (r *HarnessRunner) resolveSynthesisProfile(overrideID string, fallback ProviderConfig) (ProviderConfig, error) {
	if id := strings.TrimSpace(overrideID); id != "" {
		return r.resolveSingleProfile(id)
	}
	if strings.TrimSpace(fallback.ID) != "" {
		return fallback, nil
	}
	return r.resolveSingleProfile("")
}

func (r *HarnessRunner) resolveSingleProfile(overrideID string) (ProviderConfig, error) {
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

func (r *HarnessRunner) registerActiveRun(caseID string, act *activeHarnessRun) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.active[caseID]; exists {
		return fmt.Errorf("harness is already running for case %q", caseID)
	}
	r.active[caseID] = act
	return nil
}

func (r *HarnessRunner) unregisterActiveRun(caseID string, act *activeHarnessRun, cancel context.CancelFunc) {
	if cancel != nil {
		cancel()
	}
	r.mu.Lock()
	if cur, ok := r.active[caseID]; ok && cur == act {
		delete(r.active, caseID)
	}
	r.mu.Unlock()
}

func (r *HarnessRunner) snapshotActive(act *activeHarnessRun) *HarnessRun {
	if act == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return act.run.Clone()
}

func (r *HarnessRunner) persistRun(act *activeHarnessRun, path string) error {
	r.fileMu.Lock()
	defer r.fileMu.Unlock()

	r.mu.Lock()
	if act != nil && act.discard {
		r.mu.Unlock()
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	act.run.UpdatedAt = now
	if act.run.CreatedAt == "" {
		act.run.CreatedAt = now
	}
	snap := act.run.Clone()
	r.mu.Unlock()

	return r.writeHarnessRunSnapshot(path, snap)
}

func (r *HarnessRunner) writeHarnessRunSnapshot(path string, snap *HarnessRun) error {
	if err := os.MkdirAll(r.harnessDir, 0o700); err != nil {
		return fmt.Errorf("create harness directory: %w", err)
	}
	_ = os.Chmod(r.harnessDir, 0o700)

	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal harness run: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomicPrivate(path, data)
}

// removeManagedWriteupFile deletes savedPath ONLY if its resolved parent directory
// and canonical path reside strictly inside r.reportsDir or one of the caller-
// supplied allowed managed reports directories (e.g. a case's unified workspace
// <WorkspaceRoot>/reports) and it is a regular file. Any path outside those
// directories (e.g. tampered run JSON or symlink escape) is silently skipped;
// os.ErrNotExist is ignored.
func (r *HarnessRunner) removeManagedWriteupFile(savedPath string, allowedDirs ...string) {
	cleanSaved := strings.TrimSpace(savedPath)
	if cleanSaved == "" {
		return
	}

	candidateDirs := make([]string, 0, len(allowedDirs)+1)
	seenDirs := make(map[string]struct{}, len(allowedDirs)+1)
	addCandidate := func(dir string) {
		d := strings.TrimSpace(dir)
		if d == "" {
			return
		}
		clean := filepath.Clean(d)
		if _, dup := seenDirs[clean]; dup {
			return
		}
		seenDirs[clean] = struct{}{}
		candidateDirs = append(candidateDirs, clean)
	}
	addCandidate(r.reportsDir)
	for _, d := range allowedDirs {
		addCandidate(d)
	}
	if len(candidateDirs) == 0 {
		return
	}

	absTarget, err := filepath.Abs(filepath.Clean(cleanSaved))
	if err != nil {
		return
	}
	base := filepath.Base(absTarget)
	if base == "" || base == "." || base == ".." || base == string(os.PathSeparator) {
		return
	}
	realParent, err := filepath.EvalSymlinks(filepath.Dir(absTarget))
	if err != nil {
		return
	}
	resolvedTarget := filepath.Clean(filepath.Join(realParent, base))

	confined := false
	for _, dir := range candidateDirs {
		absDir, aerr := filepath.Abs(dir)
		if aerr != nil {
			continue
		}
		realDir, rerr := filepath.EvalSymlinks(absDir)
		if rerr != nil {
			continue
		}
		rel, relErr := filepath.Rel(realDir, resolvedTarget)
		if relErr != nil || rel == "" || rel == "." || rel == ".." ||
			strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
			continue
		}
		confined = true
		break
	}
	if !confined {
		return
	}

	fi, err := os.Lstat(resolvedTarget)
	if err != nil {
		return
	}
	if !fi.Mode().IsRegular() {
		return
	}

	if err := os.Remove(resolvedTarget); err != nil && !errors.Is(err, os.ErrNotExist) {
		return
	}
}

func (r *HarnessRunner) harnessFilePath(caseID string) (string, error) {
	if strings.TrimSpace(r.harnessDir) == "" {
		return "", errors.New("harness directory is not configured")
	}
	safeName, err := safeCaseIDFilename(caseID)
	if err != nil {
		return "", err
	}
	cleanDir := filepath.Clean(r.harnessDir)
	full := filepath.Clean(filepath.Join(cleanDir, safeName+".json"))
	prefix := cleanDir + string(os.PathSeparator)
	if !strings.HasPrefix(full, prefix) {
		return "", fmt.Errorf("invalid case_id %q: path escapes harness directory", caseID)
	}
	return full, nil
}

func readHarnessRunFile(path string) (*HarnessRun, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("read harness run: %w", err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, false, nil
	}
	var run HarnessRun
	if err := json.Unmarshal(data, &run); err != nil {
		return nil, false, fmt.Errorf("parse harness run: %w", err)
	}
	if run.ProfileIDs == nil {
		run.ProfileIDs = []string{}
	}
	if run.Trials == nil {
		run.Trials = []HarnessTrial{}
	}
	for i := range run.Trials {
		if run.Trials[i].Steps == nil {
			run.Trials[i].Steps = []AgentStep{}
		}
	}
	if run.Consensus != nil {
		if run.Consensus.AgreedFindings == nil {
			run.Consensus.AgreedFindings = []string{}
		}
		if run.Consensus.Divergences == nil {
			run.Consensus.Divergences = []string{}
		}
		if run.Consensus.RecommendedNext == nil {
			run.Consensus.RecommendedNext = []string{}
		}
	}
	return &run, true, nil
}

func newIdleHarnessRun(caseID string) *HarnessRun {
	return &HarnessRun{
		CaseID:           caseID,
		ProfileIDs:       []string{},
		MaxStepsPerModel: defaultHarnessMaxSteps,
		Status:           HarnessStatusIdle,
		Trials:           []HarnessTrial{},
	}
}

func normalizeDetachedRunStatus(run *HarnessRun) {
	if run == nil {
		return
	}
	switch run.Status {
	case HarnessStatusRunning, HarnessStatusSynthesizing, HarnessStatusWriting:
		run.Status = HarnessStatusCancelled
	}
	for i := range run.Trials {
		if run.Trials[i].Status == HarnessTrialStatusRunning || run.Trials[i].Status == HarnessTrialStatusPending {
			run.Trials[i].Status = HarnessTrialStatusCancelled
		}
	}
}

func recomputeRunTotalsLocked(run *HarnessRun) {
	if run == nil {
		return
	}
	var promptTok, compTok int
	for i := range run.Trials {
		tr := &run.Trials[i]
		tr.TotalTokens = tr.PromptTokens + tr.CompletionTokens
		promptTok += tr.PromptTokens
		compTok += tr.CompletionTokens
	}
	if run.Consensus != nil {
		promptTok += run.Consensus.PromptTokens
		compTok += run.Consensus.CompletionTokens
	}
	for _, w := range run.Writeups {
		promptTok += w.PromptTokens
		compTok += w.CompletionTokens
	}
	run.TotalPromptTokens = promptTok
	run.TotalCompletionTokens = compTok
	run.TotalTokens = promptTok + compTok
}

func normalizeHarnessMaxSteps(n int) int {
	if n < 0 {
		return AgentMaxStepsUnlimited
	}
	if n == 0 {
		return defaultHarnessMaxSteps
	}
	if n < minHarnessMaxSteps {
		return minHarnessMaxSteps
	}
	if n > maxHarnessMaxSteps {
		return maxHarnessMaxSteps
	}
	return n
}

func normalizeHarnessWriteupFormat(skill HarnessSkillContext) string {
	switch strings.ToLower(strings.TrimSpace(skill.OutputFormat)) {
	case WriteupFormatHTMLArxiv, "html", "arxiv", "arxiv_html":
		return WriteupFormatHTMLArxiv
	case WriteupFormatMarkdown, "md":
		return WriteupFormatMarkdown
	default:
		if strings.Contains(strings.ToLower(strings.TrimSpace(skill.ID)), "arxiv") {
			return WriteupFormatHTMLArxiv
		}
		return WriteupFormatMarkdown
	}
}

func normalizeVerdict(raw, conclusion string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case HarnessVerdictConfirmed, "verified", "proven", "high":
		return HarnessVerdictConfirmed
	case HarnessVerdictConditional, "partial", "likely", "medium":
		return HarnessVerdictConditional
	case HarnessVerdictUnproven, "inconclusive", "failed", "low":
		return HarnessVerdictUnproven
	default:
		if strings.TrimSpace(conclusion) != "" {
			return HarnessVerdictConditional
		}
		return HarnessVerdictUnproven
	}
}

func normalizeConfidence(val float64, verdict string) float64 {
	if math.IsNaN(val) || math.IsInf(val, 0) || val <= 0 {
		switch verdict {
		case HarnessVerdictConfirmed:
			return 0.85
		case HarnessVerdictConditional:
			return 0.55
		default:
			return 0.25
		}
	}
	if val > 1 {
		return 1
	}
	return val
}

func sanitizeFindings(raw []string, fallbackSummary string, redact bool, profileSecrets []string) []string {
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	add := func(s string) {
		c := strings.TrimSpace(s)
		if c == "" {
			return
		}
		c = sanitizeAgentOutput(c, redact, profileSecrets)
		if c == "" {
			return
		}
		if _, dup := seen[c]; dup {
			return
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	for _, item := range raw {
		add(item)
	}
	if len(out) == 0 && strings.TrimSpace(fallbackSummary) != "" {
		trimmedFallback := strings.TrimSpace(fallbackSummary)
		// Never split an unparsed/truncated JSON decision object line-by-line into bogus findings.
		isBrokenJSON := (strings.HasPrefix(trimmedFallback, "{") || strings.HasPrefix(trimmedFallback, "```json")) &&
			(strings.Contains(trimmedFallback, `"thought"`) || strings.Contains(trimmedFallback, `"action"`) || strings.Contains(trimmedFallback, `"tool"`))
		if !isBrokenJSON {
			for _, line := range strings.Split(strings.ReplaceAll(fallbackSummary, "\r\n", "\n"), "\n") {
				lt := strings.TrimSpace(strings.TrimLeft(line, "-*• "))
				if lt != "" {
					add(lt)
					if len(out) >= 5 {
						break
					}
				}
			}
		}
	}
	return out
}

func buildPartialConclusionFromSteps(steps []AgentStep) string {
	for i := len(steps) - 1; i >= 0; i-- {
		if out := strings.TrimSpace(steps[i].Output); out != "" {
			if len(out) > 600 {
				out = truncatePrefixUTF8(out, 600) + "..."
			}
			return fmt.Sprintf("Reached step limit after %d step(s). Latest observation: %s", len(steps), out)
		}
		if plan := strings.TrimSpace(steps[i].Plan); plan != "" {
			return fmt.Sprintf("Reached step limit after %d step(s). Latest plan: %s", len(steps), plan)
		}
	}
	return ""
}

func cloneAgentSteps(steps []AgentStep) []AgentStep {
	cp := make([]AgentStep, len(steps))
	for i, s := range steps {
		cp[i] = s.Clone()
	}
	return cp
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, s := range in {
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

func sanitizeSlugToken(raw, fallback string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return fallback
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-_")
	if out == "" {
		return fallback
	}
	if len(out) > 48 {
		out = out[:48]
	}
	return out
}

func generateHarnessID(prefix string) string {
	return prefix + "-" + randomHexBytes(6)
}

func randomHexBytes(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}
