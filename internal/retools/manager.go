package retools

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/overkazaf/cap/internal/config"
	captrace "github.com/overkazaf/cap/internal/trace"
)

var projectSlugRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// ProjectStore manages built-in curated RE project templates plus user-saved
// projects in ~/.cap/re-projects/*.json with automatic disk hot-reload and
// graceful degradation on read-only filesystems.
type ProjectStore struct {
	dir      string
	mu       sync.RWMutex
	custom   map[string]REProject
	dirStamp string
}

// NewProjectStore initializes a persistent RE project store at dir.
// If dir cannot be created (e.g., read-only home directory), built-in templates
// remain readable and Save retries directory creation on demand.
func NewProjectStore(dir string) (*ProjectStore, error) {
	if strings.TrimSpace(dir) == "" {
		dir = filepath.Join(config.DefaultDir(), "re-projects")
	}
	_ = os.MkdirAll(dir, 0755)
	s := &ProjectStore{
		dir:    dir,
		custom: make(map[string]REProject),
	}
	_ = s.Reload()
	return s, nil
}

// Dir returns the filesystem directory where custom RE projects are persisted.
func (s *ProjectStore) Dir() string {
	return s.dir
}

// BuiltinProjects returns all built-in Unidbg, Qiling, angr, and radare2 templates.
func BuiltinProjects() []REProject {
	var all []REProject
	all = append(all, BuiltinUnidbgProjects()...)
	all = append(all, BuiltinQilingProjects()...)
	all = append(all, BuiltinAngrProjects()...)
	all = append(all, BuiltinR2Projects()...)
	return all
}

// Reload re-reads all custom *.json projects from disk.
func (s *ProjectStore) Reload() error {
	stamp := computeProjectsStamp(s.dir)
	loaded := readProjectsDir(s.dir)
	s.mu.Lock()
	s.custom = loaded
	s.dirStamp = stamp
	s.mu.Unlock()
	return nil
}

func (s *ProjectStore) maybeReload() {
	stamp := computeProjectsStamp(s.dir)
	s.mu.RLock()
	same := stamp == s.dirStamp
	s.mu.RUnlock()
	if same {
		return
	}
	_ = s.Reload()
}

// List returns all built-in templates followed by user-saved custom projects.
func (s *ProjectStore) List() []REProject {
	s.maybeReload()
	builtins := BuiltinProjects()
	s.mu.RLock()
	customs := make([]REProject, 0, len(s.custom))
	for _, p := range s.custom {
		customs = append(customs, p)
	}
	s.mu.RUnlock()

	sort.Slice(customs, func(i, j int) bool {
		if customs[i].UpdatedAt != customs[j].UpdatedAt {
			return customs[i].UpdatedAt > customs[j].UpdatedAt
		}
		return strings.ToLower(customs[i].Name) < strings.ToLower(customs[j].Name)
	})

	out := make([]REProject, 0, len(builtins)+len(customs))
	out = append(out, builtins...)
	out = append(out, customs...)
	return out
}

// ListByEngine filters projects by engine ("unidbg" | "qiling" | "angr" | "radare2").
// An empty engine string returns all projects.
func (s *ProjectStore) ListByEngine(engine string) []REProject {
	if strings.TrimSpace(engine) == "" {
		return s.List()
	}
	eng := normalizeEngineName(engine)
	if eng == "" {
		return []REProject{}
	}
	all := s.List()
	out := []REProject{}
	for _, p := range all {
		if p.Engine == eng {
			out = append(out, p)
		}
	}
	return out
}

// Get retrieves a project by ID (checking custom projects first, then built-ins).
func (s *ProjectStore) Get(id string) (*REProject, bool) {
	s.maybeReload()
	id = strings.TrimSpace(id)
	s.mu.RLock()
	if p, ok := s.custom[id]; ok {
		s.mu.RUnlock()
		return &p, true
	}
	s.mu.RUnlock()

	for _, b := range BuiltinProjects() {
		if b.ID == id {
			cp := b
			return &cp, true
		}
	}
	return nil, false
}

// Save persists a custom RE project to disk. Saving a built-in project ID
// forks it cleanly into a user-owned copy.
func (s *ProjectStore) Save(p REProject) (*REProject, error) {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return nil, fmt.Errorf("project name is required")
	}
	eng := normalizeEngineName(p.Engine)
	if eng == "" {
		return nil, fmt.Errorf("unsupported project engine %q", p.Engine)
	}
	p.Engine = eng

	p.ID = strings.TrimSpace(p.ID)
	if p.ID == "" || strings.HasPrefix(p.ID, "builtin:") {
		p.ID = "user:" + sanitizeProjectID(p.Name)
	}
	p.Builtin = false
	now := nowRFC3339()
	if p.CreatedAt == "" {
		p.CreatedAt = now
	}
	p.UpdatedAt = now

	if err := os.MkdirAll(s.dir, 0755); err != nil {
		return nil, fmt.Errorf("create re-projects dir: %w", err)
	}
	filePath := s.projectFilePath(p.ID)
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filePath, data, 0644); err != nil {
		return nil, fmt.Errorf("write project %s: %w", filePath, err)
	}

	s.mu.Lock()
	s.custom[p.ID] = p
	s.dirStamp = computeProjectsStamp(s.dir)
	s.mu.Unlock()
	return &p, nil
}

// Delete removes a user-saved RE project from disk. Built-in templates cannot be deleted.
func (s *ProjectStore) Delete(id string) error {
	id = strings.TrimSpace(id)
	if strings.HasPrefix(id, "builtin:") {
		return fmt.Errorf("cannot delete built-in template %s", id)
	}
	filePath := s.projectFilePath(id)
	if err := os.Remove(filePath); err != nil && !os.IsNotExist(err) {
		return err
	}
	s.mu.Lock()
	delete(s.custom, id)
	s.dirStamp = computeProjectsStamp(s.dir)
	s.mu.Unlock()
	return nil
}

func (s *ProjectStore) projectFilePath(id string) string {
	safe := sanitizeProjectID(strings.TrimPrefix(id, "user:"))
	return filepath.Join(s.dir, safe+".json")
}

func sanitizeProjectID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = projectSlugRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-._")
	if s == "" {
		return "project"
	}
	return s
}

func computeProjectsStamp(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var b strings.Builder
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		if fi, err := e.Info(); err == nil {
			fmt.Fprintf(&b, "%s:%d:%d;", e.Name(), fi.Size(), fi.ModTime().UnixNano())
		}
	}
	return b.String()
}

func readProjectsDir(dir string) map[string]REProject {
	out := make(map[string]REProject)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var p REProject
		if json.Unmarshal(raw, &p) == nil && p.Name != "" {
			if p.ID == "" {
				p.ID = "user:" + strings.TrimSuffix(e.Name(), ".json")
			}
			if p.Engine == "" {
				p.Engine = EngineUnidbg
			}
			p.Builtin = false
			out[p.ID] = p
		}
	}
	return out
}

// --- Manager & Async Cancellable Job Execution -----------------------------

const (
	// MaxJobTraceLines bounds the lossless per-job [CAP_TRACE] ring buffer so
	// large emulation traces are preserved for 1-click ExecTrace import even
	// when the UI log stream trims older display events.
	MaxJobTraceLines  = 50000
	maxTrackedJobLogs = 5
	jobTracePrefix    = "[CAP_TRACE]"
)

// Manager owns the RE project store, host toolchain configuration/cache,
// binary analysis entrypoints, and async cancellable job lifecycle.
type Manager struct {
	capDir   string
	projects *ProjectStore

	tcMu   sync.RWMutex
	tcCfg  ToolchainConfig
	tcInfo *ToolchainInfo
	tcGen  uint64

	jobOpMu  sync.Mutex // serializes StartJob / CancelJob / Shutdown transitions
	mu       sync.Mutex
	active   *activeJob
	state    *JobState
	seq      atomic.Int64
	onLog    func(JobLogEvent)
	onStatus func(*JobState)

	traceMu        sync.RWMutex
	jobTraces      map[string][]string
	jobTraceOrder  []string
	lastTraceJobID string
}

type activeJob struct {
	id        string
	engine    string
	ctx       context.Context
	cancel    context.CancelFunc
	tempPaths []string
	cancelled atomic.Bool
	doneCh    chan struct{}
}

// NewManager creates an RE Manager backed by capDir (defaulting to ~/.cap).
func NewManager(capDir string) (*Manager, error) {
	if strings.TrimSpace(capDir) == "" {
		capDir = config.DefaultDir()
	}
	projectsDir := filepath.Join(capDir, "re-projects")
	store, err := NewProjectStore(projectsDir)
	if err != nil {
		return nil, err
	}
	return &Manager{
		capDir:    capDir,
		projects:  store,
		jobTraces: make(map[string][]string),
		state: &JobState{
			Status:  StatusIdle,
			Events:  []JobLogEvent{},
			Results: []JobResult{},
		},
	}, nil
}

// SetCallbacks installs optional live log and status listeners (used by Wails GUI / CLI).
func (m *Manager) SetCallbacks(onLog func(JobLogEvent), onStatus func(*JobState)) {
	m.mu.Lock()
	m.onLog = onLog
	m.onStatus = onStatus
	m.mu.Unlock()
}

// SetToolchainConfig updates custom tool paths and invalidates the cached probe.
func (m *Manager) SetToolchainConfig(cfg ToolchainConfig) {
	m.tcMu.Lock()
	m.tcCfg = cfg
	m.tcInfo = nil
	m.tcGen++
	m.tcMu.Unlock()
}

// GetToolchainConfig returns the currently configured custom toolchain paths.
func (m *Manager) GetToolchainConfig() ToolchainConfig {
	return m.currentToolchainConfig()
}

// GetToolchain returns host toolchain readiness (re-probing if forceRefresh is true).
func (m *Manager) GetToolchain(forceRefresh bool) ToolchainInfo {
	m.tcMu.RLock()
	cached := m.tcInfo
	cfg := m.tcCfg
	gen := m.tcGen
	m.tcMu.RUnlock()
	if cached != nil && !forceRefresh {
		return *cached
	}
	info := DetectToolchain(cfg)
	m.tcMu.Lock()
	if m.tcGen == gen {
		m.tcInfo = &info
	}
	m.tcMu.Unlock()
	return info
}

func (m *Manager) currentToolchainConfig() ToolchainConfig {
	m.tcMu.RLock()
	defer m.tcMu.RUnlock()
	return m.tcCfg
}

// Projects returns the underlying persistent REProject store.
func (m *Manager) Projects() *ProjectStore { return m.projects }

// ListProjects lists all built-in and custom RE projects.
func (m *Manager) ListProjects() []REProject { return m.projects.List() }

// GetProject fetches a single project by ID.
func (m *Manager) GetProject(id string) (*REProject, bool) { return m.projects.Get(id) }

// SaveProject saves a custom RE project to disk.
func (m *Manager) SaveProject(p REProject) (*REProject, error) { return m.projects.Save(p) }

// DeleteProject deletes a custom RE project from disk.
func (m *Manager) DeleteProject(id string) error { return m.projects.Delete(id) }

// AnalyzeBinary analyzes binaryPath using the manager's configured r2 path (or pure-Go ELF fallback).
func (m *Manager) AnalyzeBinary(ctx context.Context, binaryPath string) (*BinaryAnalysis, error) {
	cfg := m.currentToolchainConfig()
	return AnalyzeBinary(ctx, binaryPath, cfg.R2Path)
}

// InspectFunction inspects a function using the manager's configured r2 path (or pure-Go ELF fallback).
func (m *Manager) InspectFunction(ctx context.Context, binaryPath, funcNameOrAddr string) (*FunctionDetail, error) {
	cfg := m.currentToolchainConfig()
	return InspectFunction(ctx, binaryPath, funcNameOrAddr, cfg.R2Path)
}

// RunR2Command runs a sanitized read-only r2 command using the manager's configured r2 path.
func (m *Manager) RunR2Command(ctx context.Context, binaryPath, r2Cmd string) (*R2CommandResult, error) {
	cfg := m.currentToolchainConfig()
	return RunR2Command(ctx, binaryPath, r2Cmd, cfg.R2Path)
}

// GenerateFromTrace synthesizes an emulation/analysis harness from a DeepTrace result.
func (m *Manager) GenerateFromTrace(res *captrace.TraceResult, engine string, opts GenerateOptions) (*GeneratedHarness, error) {
	cfg := m.currentToolchainConfig()
	if opts.RootFS == "" && cfg.QilingRootFS != "" {
		opts.RootFS = cfg.QilingRootFS
	}
	return GenerateFromTrace(res, engine, opts)
}

// GetJobState returns a thread-safe deep snapshot of the current or last job.
func (m *Manager) GetJobState() *JobState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloneJobState(m.state)
}

// GetJobTraceLines returns a copy of all buffered [CAP_TRACE] lines (up to
// MaxJobTraceLines = 50,000) captured for jobID. When jobID is empty, it
// resolves the active/most recent job with captured trace lines.
func (m *Manager) GetJobTraceLines(jobID string) []string {
	jid := strings.TrimSpace(jobID)
	if jid == "" {
		m.mu.Lock()
		if m.active != nil {
			jid = m.active.id
		} else if m.state != nil && m.state.ID != "" {
			jid = m.state.ID
		}
		m.mu.Unlock()
	}

	m.traceMu.RLock()
	defer m.traceMu.RUnlock()
	if jid == "" {
		jid = m.lastTraceJobID
	}
	lines := m.jobTraces[jid]
	if len(lines) == 0 && jobID == "" && m.lastTraceJobID != "" && jid != m.lastTraceJobID {
		lines = m.jobTraces[m.lastTraceJobID]
	}
	out := make([]string, len(lines))
	copy(out, lines)
	return out
}

// ClearJobLogs clears recorded log events and results on the current job snapshot.
func (m *Manager) ClearJobLogs() {
	m.mu.Lock()
	if m.state != nil {
		m.state.Events = []JobLogEvent{}
		m.state.Results = []JobResult{}
		m.state.EventCount = 0
	}
	snap := cloneJobState(m.state)
	onStatus := m.onStatus
	m.mu.Unlock()
	if onStatus != nil {
		onStatus(snap)
	}
}

// StartJob launches an asynchronous, cancellable execution job for Unidbg,
// Qiling, angr, or radare2. Any currently running job is cancelled cleanly first.
func (m *Manager) StartJob(req RunJobRequest) (*JobState, error) {
	// Hydrate missing fields from a saved project if ProjectID is provided.
	if req.ProjectID != "" {
		if proj, ok := m.projects.Get(req.ProjectID); ok {
			if req.Engine == "" {
				req.Engine = proj.Engine
			}
			if req.ProjectName == "" {
				req.ProjectName = proj.Name
			}
			if strings.TrimSpace(req.Code) == "" {
				req.Code = proj.Code
			}
			if req.BinaryPath == "" {
				req.BinaryPath = proj.BinaryPath
			}
			if req.APKPath == "" {
				req.APKPath = proj.APKPath
			}
			if req.RootFS == "" {
				req.RootFS = proj.RootFS
			}
			if req.TargetSymbol == "" {
				req.TargetSymbol = proj.TargetSymbol
			}
			if req.TargetAddr == "" {
				req.TargetAddr = proj.TargetAddr
			}
			if req.FindAddr == "" {
				req.FindAddr = proj.FindAddr
			}
			if req.AvoidAddr == "" {
				req.AvoidAddr = proj.AvoidAddr
			}
			if len(req.Args) == 0 && len(proj.Args) > 0 {
				req.Args = append([]string(nil), proj.Args...)
			}
		}
	}

	if strings.TrimSpace(req.Engine) == "" {
		return nil, fmt.Errorf("RE engine is required (unidbg, qiling, angr, or radare2)")
	}
	eng := normalizeEngineName(req.Engine)
	if eng == "" {
		return nil, fmt.Errorf("unsupported RE engine %q", req.Engine)
	}
	req.Engine = eng

	tc := m.GetToolchain(false)
	if (!tc.R2Ready && eng == EngineRadare2) ||
		(!tc.QilingReady && eng == EngineQiling) ||
		(!tc.AngrReady && eng == EngineAngr) ||
		(!tc.UnidbgReady && eng == EngineUnidbg) {
		// Refresh once in case config/environment changed.
		tc = m.GetToolchain(true)
	}

	// Prepare engine-specific execution plan before mutating manager state.
	plan, err := prepareJobPlan(req, tc, m.capDir)
	if err != nil {
		return nil, err
	}

	// Serialize job start/cancel transitions so concurrent StartJob calls never
	// race or orphan subprocesses.
	m.jobOpMu.Lock()
	defer m.jobOpMu.Unlock()

	m.cancelJobLocked()

	var ctx context.Context
	var cancel context.CancelFunc
	if req.TimeoutSec > 0 {
		ctx, cancel = context.WithTimeout(context.Background(), time.Duration(req.TimeoutSec)*time.Second)
	} else {
		ctx, cancel = context.WithCancel(context.Background())
	}

	jobID := fmt.Sprintf("rejob-%d", time.Now().UnixNano())
	startedAt := time.Now().UnixMilli()
	job := &activeJob{
		id:        jobID,
		engine:    eng,
		ctx:       ctx,
		cancel:    cancel,
		tempPaths: plan.tempPaths,
		doneCh:    make(chan struct{}),
	}

	projName := strings.TrimSpace(req.ProjectName)
	if projName == "" {
		projName = strings.ToUpper(eng) + " Job"
	}

	m.mu.Lock()
	m.active = job
	m.state = &JobState{
		ID:          jobID,
		ProjectID:   req.ProjectID,
		ProjectName: projName,
		Engine:      eng,
		Status:      StatusRunning,
		Running:     true,
		Command:     plan.displayCmd,
		StartedAtMs: startedAt,
		Events:      make([]JobLogEvent, 0, 64),
		Results:     make([]JobResult, 0, 8),
	}
	snap := cloneJobState(m.state)
	onStatus := m.onStatus
	m.mu.Unlock()

	if onStatus != nil {
		onStatus(snap)
	}
	m.appendLog(jobID, JobLogEvent{
		Stream:  "system",
		Level:   "system",
		Message: fmt.Sprintf("Starting %s job (%s)", eng, projName),
	})

	go m.runJobPlan(job, plan)
	return snap, nil
}

// CancelJob terminates the currently running job and its child process group.
func (m *Manager) CancelJob() error {
	m.jobOpMu.Lock()
	defer m.jobOpMu.Unlock()
	m.cancelJobLocked()
	return nil
}

func (m *Manager) cancelJobLocked() {
	m.mu.Lock()
	job := m.active
	m.mu.Unlock()

	if job == nil {
		return
	}
	job.cancelled.Store(true)
	// Cancelling job.ctx triggers exec.CommandContext's synchronized cmd.Cancel
	// (killProcGroup) without ever racing against cmd.Wait() reaping the PID.
	job.cancel()

	select {
	case <-job.doneCh:
	case <-time.After(2 * time.Second):
	}
}

// WaitJob blocks until the active job finishes (or ctx is cancelled) and
// returns the latest JobState snapshot.
func (m *Manager) WaitJob(ctx context.Context) (*JobState, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	job := m.active
	m.mu.Unlock()
	if job == nil {
		return m.GetJobState(), nil
	}
	select {
	case <-job.doneCh:
		return m.GetJobState(), nil
	case <-ctx.Done():
		return m.GetJobState(), ctx.Err()
	}
}

// Shutdown cancels any active RE job during application exit.
func (m *Manager) Shutdown() {
	_ = m.CancelJob()
}

// --- Execution Plan Builder & Runner ---------------------------------------

type jobStep struct {
	label       string
	bin         string
	args        []string
	resolveArgs func() ([]string, error)
	dir         string
	env         []string
}

type jobPlan struct {
	steps      []jobStep
	displayCmd string
	tempPaths  []string
}

func prepareJobPlan(req RunJobRequest, tc ToolchainInfo, capDir string) (*jobPlan, error) {
	env := buildJobEnv(req, tc)

	switch req.Engine {
	case EngineQiling, EngineAngr:
		if strings.TrimSpace(req.Code) == "" {
			return nil, fmt.Errorf("%s script code is required", req.Engine)
		}
		var engStatus ToolStatus
		if req.Engine == EngineQiling {
			engStatus = tc.Qiling
		} else {
			engStatus = tc.Angr
		}
		var pyPath string
		switch {
		case engStatus.Ready && engStatus.Path != "":
			pyPath = engStatus.Path
		case engStatus.Path != "" && engStatus.Path != tc.Python.Path:
			return nil, fmt.Errorf("Python 3 runtime for %s not available (%s)", req.Engine, firstNonEmpty(engStatus.Issue, tc.Python.Issue))
		case tc.Python.Ready && tc.Python.Path != "":
			pyPath = tc.Python.Path
		default:
			return nil, fmt.Errorf("Python 3 runtime for %s not available (%s)", req.Engine, firstNonEmpty(engStatus.Issue, tc.Python.Issue))
		}
		tmpFile, err := os.CreateTemp(os.TempDir(), fmt.Sprintf("cap-%s-*.py", req.Engine))
		if err != nil {
			return nil, fmt.Errorf("create temp script: %w", err)
		}
		if _, err := tmpFile.WriteString(req.Code); err != nil {
			tmpFile.Close()
			_ = os.Remove(tmpFile.Name())
			return nil, err
		}
		tmpFile.Close()

		args := append([]string{"-u", tmpFile.Name()}, req.Args...)
		return &jobPlan{
			steps: []jobStep{
				{
					label: req.Engine,
					bin:   pyPath,
					args:  args,
					dir:   req.WorkDir,
					env:   env,
				},
			},
			displayCmd: fmt.Sprintf("%s -u %s", filepath.Base(pyPath), filepath.Base(tmpFile.Name())),
			tempPaths:  []string{tmpFile.Name()},
		}, nil

	case EngineRadare2:
		r2Cmd := strings.TrimSpace(firstNonEmpty(req.R2Command, req.Code))
		if err := ValidateR2Command(r2Cmd); err != nil {
			return nil, err
		}
		binPath := strings.TrimSpace(req.BinaryPath)
		if binPath == "" {
			return nil, fmt.Errorf("binary_path is required for radare2 job")
		}
		if fi, err := os.Stat(binPath); err != nil || fi.IsDir() {
			return nil, fmt.Errorf("binary file not accessible: %s", binPath)
		}
		if abs, err := filepath.Abs(binPath); err == nil {
			binPath = abs
		}
		if !tc.R2.Ready || tc.R2.Path == "" {
			return nil, fmt.Errorf("radare2 (r2) not available (%s)", tc.R2.Issue)
		}
		args := []string{"-q", "-e", "scr.color=0", "-c", "e cfg.sandbox=true", "-c", r2Cmd, binPath}
		return &jobPlan{
			steps: []jobStep{
				{
					label: "radare2",
					bin:   tc.R2.Path,
					args:  args,
					dir:   req.WorkDir,
					env:   env,
				},
			},
			displayCmd: fmt.Sprintf("%s -q -c %q %s", filepath.Base(tc.R2.Path), r2Cmd, filepath.Base(binPath)),
		}, nil

	case EngineUnidbg:
		if strings.TrimSpace(req.Code) == "" {
			return nil, fmt.Errorf("Unidbg Java source code is required")
		}
		if !tc.Java.Ready || tc.Java.Path == "" {
			return nil, fmt.Errorf("Java runtime not available (%s)", tc.Java.Issue)
		}
		if !tc.Unidbg.Ready {
			return nil, fmt.Errorf("Unidbg not configured (%s)", tc.Unidbg.Issue)
		}
		if tc.JavacPath == "" {
			return nil, fmt.Errorf("JDK javac compiler not found (required to compile Unidbg harnesses)")
		}

		// Pin JAVA_HOME and prepend the exact matched JDK bin dir to PATH so mvn,
		// javac, and java all execute against the same JDK.
		unidbgEnv := append([]string(nil), env...)
		if strings.TrimSpace(tc.JavaHome) != "" {
			unidbgEnv = setEnvVar(unidbgEnv, "JAVA_HOME", tc.JavaHome)
			unidbgEnv = prependPathEnv(unidbgEnv, filepath.Join(tc.JavaHome, "bin"))
		} else if tc.Java.Path != "" {
			unidbgEnv = prependPathEnv(unidbgEnv, filepath.Dir(tc.Java.Path))
		}

		tmpDir, err := os.MkdirTemp(os.TempDir(), "cap-unidbg-*")
		if err != nil {
			return nil, fmt.Errorf("create unidbg temp dir: %w", err)
		}

		className := extractJavaClassName(req.Code)
		pkgName := extractJavaPackageName(req.Code)
		srcDir := filepath.Join(tmpDir, "src")
		outDir := filepath.Join(tmpDir, "classes")
		if pkgName != "" {
			srcDir = filepath.Join(srcDir, filepath.FromSlash(strings.ReplaceAll(pkgName, ".", "/")))
		}
		if err := os.MkdirAll(srcDir, 0755); err != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, err
		}
		if err := os.MkdirAll(outDir, 0755); err != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, err
		}

		javaFile := filepath.Join(srcDir, className+".java")
		if err := os.WriteFile(javaFile, []byte(req.Code), 0644); err != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, err
		}

		fqcn := className
		if pkgName != "" {
			fqcn = pkgName + "." + className
		}

		mode := strings.TrimSpace(tc.UnidbgMode)
		if mode == "" {
			if len(tc.UnidbgJars) > 0 {
				mode = UnidbgModeJarBundle
			} else if resolveUnidbgPomPath(tc.Unidbg.Path) != "" {
				mode = UnidbgModeMavenRepo
			}
		}

		extraArgs := append([]string(nil), req.Args...)
		javaWorkDir := firstNonEmpty(req.WorkDir, tmpDir)

		// Mode 1: Direct javac + java using pre-built fat jar or full jar bundle.
		if (mode == UnidbgModeFatJar || mode == UnidbgModeJarBundle) && len(tc.UnidbgJars) > 0 {
			cpJars := strings.Join(dedupeClasspathEntries(tc.UnidbgJars), string(os.PathListSeparator))
			runCP := outDir + string(os.PathListSeparator) + cpJars
			javaArgs := append([]string{"-cp", runCP, fqcn}, extraArgs...)
			return &jobPlan{
				steps: []jobStep{
					{
						label: "javac",
						bin:   tc.JavacPath,
						args:  []string{"-encoding", "UTF-8", "-cp", cpJars, "-d", outDir, javaFile},
						dir:   tmpDir,
						env:   unidbgEnv,
					},
					{
						label: "java",
						bin:   tc.Java.Path,
						args:  javaArgs,
						dir:   javaWorkDir,
						env:   unidbgEnv,
					},
				},
				displayCmd: fmt.Sprintf("%s && %s %s", filepath.Base(tc.JavacPath), filepath.Base(tc.Java.Path), fqcn),
				tempPaths:  []string{tmpDir},
			}, nil
		}

		// Mode 2: Maven source repository — cache `mvn dependency:build-classpath`
		// in <capDir>/cache/unidbg-cp-<hash>.txt and combine with compiled module targets.
		if mode == UnidbgModeMavenRepo {
			rootPom := filepath.Join(tc.Unidbg.Path, "pom.xml")
			androidPom := filepath.Join(tc.Unidbg.Path, "unidbg-android", "pom.xml")
			isMultiModule := isRegularFile(rootPom) && isRegularFile(androidPom)
			pomPath := resolveUnidbgPomPath(tc.Unidbg.Path)
			if pomPath == "" {
				_ = os.RemoveAll(tmpDir)
				return nil, fmt.Errorf("Unidbg Maven pom.xml not found under %s", tc.Unidbg.Path)
			}
			pomDir := filepath.Dir(pomPath)

			cacheKeyParts := []string{"maven-repo", pomPath, statSignature(pomPath), tc.JavaHome, tc.Java.Path}
			if isMultiModule {
				cacheKeyParts = append(cacheKeyParts, rootPom, statSignature(rootPom))
			}
			cacheFile := unidbgClasspathCachePath(capDir, cacheKeyParts...)

			assembleCP := func(mavenRaw string) (string, error) {
				var rawEntries []string
				if s := strings.TrimSpace(mavenRaw); s != "" {
					rawEntries = append(rawEntries, s)
				}
				rawEntries = append(rawEntries, collectUnidbgModuleTargets(tc.Unidbg.Path, pomDir)...)
				deduped := dedupeClasspathEntries(rawEntries)
				if len(deduped) == 0 {
					return "", fmt.Errorf("maven dependency:build-classpath produced empty classpath")
				}
				return strings.Join(deduped, string(os.PathListSeparator)), nil
			}

			// Fast path: cache hit where every cached classpath entry exists on disk -> skip mvn!
			// For multi-module repos, also verify compiled module targets still exist (prevents stale
			// cache hit after `mvn clean`).
			if cachedRaw, ok := loadValidCachedClasspath(cacheFile); ok && (!isMultiModule || len(collectUnidbgModuleTargets(tc.Unidbg.Path, pomDir)) > 0) {
				cp, err := assembleCP(cachedRaw)
				if err == nil {
					runCP := outDir + string(os.PathListSeparator) + cp
					return &jobPlan{
						steps: []jobStep{
							{
								label: "javac",
								bin:   tc.JavacPath,
								args:  []string{"-encoding", "UTF-8", "-cp", cp, "-d", outDir, javaFile},
								dir:   tmpDir,
								env:   unidbgEnv,
							},
							{
								label: "java",
								bin:   tc.Java.Path,
								args:  append([]string{"-cp", runCP, fqcn}, extraArgs...),
								dir:   javaWorkDir,
								env:   unidbgEnv,
							},
						},
						displayCmd: fmt.Sprintf("%s && %s %s (cached cp)", filepath.Base(tc.JavacPath), filepath.Base(tc.Java.Path), fqcn),
						tempPaths:  []string{tmpDir},
					}, nil
				}
			}

			if !tc.Mvn.Ready || tc.Mvn.Path == "" {
				_ = os.RemoveAll(tmpDir)
				return nil, fmt.Errorf("Unidbg Maven project requires Maven (mvn) to resolve classpath (%s)", tc.Mvn.Issue)
			}

			tmpCPFile := filepath.Join(tmpDir, "unidbg-classpath.txt")
			var mvnArgs []string
			mvnDir := pomDir
			if isMultiModule {
				// Multi-module Unidbg reactor: run compile on unidbg-android & upstream
				// modules so sibling SNAPSHOT modules (e.g. unidbg-api) resolve in-reactor
				// even when never installed into ~/.m2.
				mvnArgs = []string{
					"-q", "-f", rootPom,
					"-pl", "unidbg-android", "-am",
					"compile", "dependency:build-classpath",
					"-DincludeScope=runtime",
					"-Dmdep.outputFile=" + tmpCPFile,
				}
				mvnDir = tc.Unidbg.Path
			} else {
				mvnArgs = []string{
					"-q", "-f", pomPath,
					"dependency:build-classpath",
					"-DincludeScope=runtime",
					"-Dmdep.outputFile=" + tmpCPFile,
				}
			}

			var (
				cachedOnce sync.Once
				resolvedCP string
				resolveErr error
			)
			readAndCacheCP := func() (string, error) {
				cachedOnce.Do(func() {
					raw, err := os.ReadFile(tmpCPFile)
					if err != nil {
						resolveErr = fmt.Errorf("read maven classpath %s: %w", tmpCPFile, err)
						return
					}
					trimmed := strings.TrimSpace(string(raw))
					if trimmed != "" && cacheFile != "" {
						saveCachedClasspath(cacheFile, trimmed)
					}
					resolvedCP, resolveErr = assembleCP(trimmed)
				})
				return resolvedCP, resolveErr
			}

			return &jobPlan{
				steps: []jobStep{
					{
						label: "mvn-classpath",
						bin:   tc.Mvn.Path,
						args:  mvnArgs,
						dir:   mvnDir,
						env:   unidbgEnv,
					},
					{
						label: "javac",
						bin:   tc.JavacPath,
						resolveArgs: func() ([]string, error) {
							cp, err := readAndCacheCP()
							if err != nil {
								return nil, err
							}
							return []string{"-encoding", "UTF-8", "-cp", cp, "-d", outDir, javaFile}, nil
						},
						dir: tmpDir,
						env: unidbgEnv,
					},
					{
						label: "java",
						bin:   tc.Java.Path,
						resolveArgs: func() ([]string, error) {
							cp, err := readAndCacheCP()
							if err != nil {
								return nil, err
							}
							runCP := outDir + string(os.PathListSeparator) + cp
							return append([]string{"-cp", runCP, fqcn}, extraArgs...), nil
						},
						dir: javaWorkDir,
						env: unidbgEnv,
					},
				},
				displayCmd: fmt.Sprintf("%s classpath && %s && %s %s",
					filepath.Base(tc.Mvn.Path), filepath.Base(tc.JavacPath), filepath.Base(tc.Java.Path), fqcn),
				tempPaths: []string{tmpDir},
			}, nil
		}

		// Mode 3: ~/.m2 local repository cache — synthesize a minimal transient pom.xml
		// referencing com.github.zhkl0228:unidbg-android:<ver>, resolve & cache offline
		// via `mvn -q -o dependency:build-classpath`, prepend the cached jar, then javac + java.
		if mode == UnidbgModeM2Cache {
			mainJar := ""
			if len(tc.UnidbgJars) > 0 {
				mainJar = tc.UnidbgJars[0]
			} else if j, _ := findM2ArtifactFiles(tc.Unidbg.Path, filepath.Base(tc.Unidbg.Path)); j != "" {
				mainJar = j
			}
			ver := firstNonEmpty(tc.Unidbg.Version, filepath.Base(tc.Unidbg.Path))
			cacheFile := unidbgClasspathCachePath(capDir, "m2-cache", tc.Unidbg.Path, ver, mainJar, statSignature(mainJar), tc.JavaHome, tc.Java.Path)

			assembleM2CP := func(mavenRaw string) (string, error) {
				var rawEntries []string
				if mainJar != "" {
					rawEntries = append(rawEntries, mainJar)
				}
				if s := strings.TrimSpace(mavenRaw); s != "" {
					rawEntries = append(rawEntries, s)
				}
				deduped := dedupeClasspathEntries(rawEntries)
				if len(deduped) == 0 {
					return "", fmt.Errorf("m2-cache dependency:build-classpath produced empty classpath")
				}
				return strings.Join(deduped, string(os.PathListSeparator)), nil
			}

			if cachedRaw, ok := loadValidCachedClasspath(cacheFile); ok {
				cp, err := assembleM2CP(cachedRaw)
				if err == nil {
					runCP := outDir + string(os.PathListSeparator) + cp
					return &jobPlan{
						steps: []jobStep{
							{
								label: "javac",
								bin:   tc.JavacPath,
								args:  []string{"-encoding", "UTF-8", "-cp", cp, "-d", outDir, javaFile},
								dir:   tmpDir,
								env:   unidbgEnv,
							},
							{
								label: "java",
								bin:   tc.Java.Path,
								args:  append([]string{"-cp", runCP, fqcn}, extraArgs...),
								dir:   javaWorkDir,
								env:   unidbgEnv,
							},
						},
						displayCmd: fmt.Sprintf("%s && %s %s (cached m2 cp)", filepath.Base(tc.JavacPath), filepath.Base(tc.Java.Path), fqcn),
						tempPaths:  []string{tmpDir},
					}, nil
				}
			}

			// When Maven is unavailable, resolve transitive dependencies directly in
			// pure Go from cached .pom files under ~/.m2/repository so Unidbg runs
			// with javac + java alone.
			if !tc.Mvn.Ready || tc.Mvn.Path == "" {
				m2Root := inferM2RepoRoot(tc.Unidbg.Path)
				offlineJars, resolveErr := ResolveM2ClasspathOffline(m2Root, tc.Unidbg.Path, ver)
				if resolveErr != nil && mainJar == "" {
					_ = os.RemoveAll(tmpDir)
					return nil, fmt.Errorf("Unidbg m2-cache offline POM resolve failed: %w", resolveErr)
				}
				var entries []string
				if mainJar != "" {
					entries = append(entries, mainJar)
				}
				entries = append(entries, offlineJars...)
				deduped := dedupeClasspathEntries(entries)
				if len(deduped) == 0 {
					_ = os.RemoveAll(tmpDir)
					return nil, fmt.Errorf("Unidbg m2-cache offline resolver produced empty classpath")
				}
				cp := strings.Join(deduped, string(os.PathListSeparator))
				if cacheFile != "" {
					saveCachedClasspath(cacheFile, cp)
				}
				runCP := outDir + string(os.PathListSeparator) + cp
				return &jobPlan{
					steps: []jobStep{
						{
							label: "javac",
							bin:   tc.JavacPath,
							args:  []string{"-encoding", "UTF-8", "-cp", cp, "-d", outDir, javaFile},
							dir:   tmpDir,
							env:   unidbgEnv,
						},
						{
							label: "java",
							bin:   tc.Java.Path,
							args:  append([]string{"-cp", runCP, fqcn}, extraArgs...),
							dir:   javaWorkDir,
							env:   unidbgEnv,
						},
					},
					displayCmd: fmt.Sprintf("%s && %s %s (offline m2 cp)", filepath.Base(tc.JavacPath), filepath.Base(tc.Java.Path), fqcn),
					tempPaths:  []string{tmpDir},
				}, nil
			}

			tmpPom := filepath.Join(tmpDir, "pom.xml")
			pomXML := fmt.Sprintf(`<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.cap.unidbg</groupId>
  <artifactId>cap-unidbg-m2-resolver</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>com.github.zhkl0228</groupId>
      <artifactId>unidbg-android</artifactId>
      <version>%s</version>
    </dependency>
  </dependencies>
</project>
`, xmlEscapeText(ver))
			if err := os.WriteFile(tmpPom, []byte(pomXML), 0644); err != nil {
				_ = os.RemoveAll(tmpDir)
				return nil, fmt.Errorf("write transient m2 pom.xml: %w", err)
			}

			tmpCPFile := filepath.Join(tmpDir, "unidbg-m2-classpath.txt")
			var (
				cachedOnce sync.Once
				resolvedCP string
				resolveErr error
			)
			readAndCacheM2CP := func() (string, error) {
				cachedOnce.Do(func() {
					raw, err := os.ReadFile(tmpCPFile)
					if err != nil {
						resolveErr = fmt.Errorf("read maven m2 classpath %s: %w", tmpCPFile, err)
						return
					}
					trimmed := strings.TrimSpace(string(raw))
					if trimmed != "" && cacheFile != "" {
						saveCachedClasspath(cacheFile, trimmed)
					}
					resolvedCP, resolveErr = assembleM2CP(trimmed)
				})
				return resolvedCP, resolveErr
			}

			return &jobPlan{
				steps: []jobStep{
					{
						label: "mvn-m2-classpath",
						bin:   tc.Mvn.Path,
						args: []string{
							"-q", "-o", "-f", tmpPom,
							"dependency:build-classpath",
							"-DincludeScope=runtime",
							"-Dmdep.outputFile=" + tmpCPFile,
						},
						dir: tmpDir,
						env: unidbgEnv,
					},
					{
						label: "javac",
						bin:   tc.JavacPath,
						resolveArgs: func() ([]string, error) {
							cp, err := readAndCacheM2CP()
							if err != nil {
								return nil, err
							}
							return []string{"-encoding", "UTF-8", "-cp", cp, "-d", outDir, javaFile}, nil
						},
						dir: tmpDir,
						env: unidbgEnv,
					},
					{
						label: "java",
						bin:   tc.Java.Path,
						resolveArgs: func() ([]string, error) {
							cp, err := readAndCacheM2CP()
							if err != nil {
								return nil, err
							}
							runCP := outDir + string(os.PathListSeparator) + cp
							return append([]string{"-cp", runCP, fqcn}, extraArgs...), nil
						},
						dir: javaWorkDir,
						env: unidbgEnv,
					},
				},
				displayCmd: fmt.Sprintf("%s -o classpath && %s && %s %s",
					filepath.Base(tc.Mvn.Path), filepath.Base(tc.JavacPath), filepath.Base(tc.Java.Path), fqcn),
				tempPaths: []string{tmpDir},
			}, nil
		}

		_ = os.RemoveAll(tmpDir)
		return nil, fmt.Errorf("Unidbg requires either pre-built JARs + javac or a Maven pom.xml with mvn + javac")

	default:
		return nil, fmt.Errorf("unsupported RE engine %q", req.Engine)
	}
}

func resolveUnidbgPomPath(unidbgPath string) string {
	for _, cand := range []string{
		filepath.Join(unidbgPath, "unidbg-android", "pom.xml"),
		filepath.Join(unidbgPath, "pom.xml"),
	} {
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			return cand
		}
	}
	return ""
}

func collectUnidbgModuleTargets(unidbgDir, pomDir string) []string {
	var out []string
	addDir := func(d string) {
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			out = append(out, d)
		}
	}
	addMatchingJars := func(dir, prefix string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		var names []string
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if !isRuntimeJarName(name) {
				continue
			}
			if prefix != "" && !strings.HasPrefix(strings.ToLower(name), strings.ToLower(prefix)) {
				continue
			}
			names = append(names, filepath.Join(dir, name))
		}
		sort.Strings(names)
		out = append(out, names...)
	}

	addDir(filepath.Join(unidbgDir, "unidbg-android", "target", "classes"))
	addMatchingJars(filepath.Join(unidbgDir, "unidbg-android", "target"), "unidbg-android-")
	addDir(filepath.Join(unidbgDir, "unidbg-api", "target", "classes"))
	addMatchingJars(filepath.Join(unidbgDir, "unidbg-api", "target"), "unidbg-api-")

	if backendClasses, err := filepath.Glob(filepath.Join(unidbgDir, "backend", "*", "target", "classes")); err == nil {
		sort.Strings(backendClasses)
		for _, d := range backendClasses {
			addDir(d)
		}
	}
	if pomDir != "" {
		addDir(filepath.Join(pomDir, "target", "classes"))
	}
	addDir(filepath.Join(unidbgDir, "target", "classes"))
	return out
}

func dedupeClasspathEntries(inputs []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, chunk := range inputs {
		for _, item := range filepath.SplitList(chunk) {
			item = strings.TrimSpace(item)
			if item == "" || seen[item] {
				continue
			}
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

func statSignature(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return "missing"
	}
	return fmt.Sprintf("%d:%d", fi.ModTime().UnixNano(), fi.Size())
}

func unidbgClasspathCachePath(capDir string, keyParts ...string) string {
	capDir = strings.TrimSpace(capDir)
	if capDir == "" {
		return ""
	}
	h := sha256.New()
	for _, p := range keyParts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	sum := hex.EncodeToString(h.Sum(nil))[:16]
	return filepath.Join(capDir, "cache", "unidbg-cp-"+sum+".txt")
}

func loadValidCachedClasspath(cacheFile string) (string, bool) {
	if strings.TrimSpace(cacheFile) == "" {
		return "", false
	}
	raw, err := os.ReadFile(cacheFile)
	if err != nil {
		return "", false
	}
	entries := dedupeClasspathEntries([]string{string(raw)})
	if len(entries) == 0 {
		return "", false
	}
	for _, entry := range entries {
		if _, err := os.Stat(entry); err != nil {
			return "", false
		}
	}
	return strings.Join(entries, string(os.PathListSeparator)), true
}

func saveCachedClasspath(cacheFile, content string) {
	if strings.TrimSpace(cacheFile) == "" || strings.TrimSpace(content) == "" {
		return
	}
	dir := filepath.Dir(cacheFile)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return
	}
	f, err := os.CreateTemp(dir, filepath.Base(cacheFile)+".*.tmp")
	if err != nil {
		return
	}
	tmpName := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := f.WriteString(strings.TrimSpace(content)); err != nil {
		_ = f.Close()
		return
	}
	if err := f.Close(); err != nil {
		return
	}
	if err := os.Chmod(tmpName, 0644); err != nil {
		return
	}
	if err := os.Rename(tmpName, cacheFile); err == nil {
		cleanup = false
	}
}

func setEnvVar(env []string, key, val string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	replaced := false
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			if !replaced {
				out = append(out, prefix+val)
				replaced = true
			}
			continue
		}
		out = append(out, kv)
	}
	if !replaced {
		out = append(out, prefix+val)
	}
	return out
}

func prependPathEnv(env []string, dir string) []string {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return env
	}
	sep := string(os.PathListSeparator)
	effective := ""
	hasPath := false
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			effective = strings.TrimPrefix(kv, "PATH=")
			hasPath = true
			continue
		}
		out = append(out, kv)
	}
	if !hasPath || effective == "" {
		return append(out, "PATH="+dir)
	}
	return append(out, "PATH="+dir+sep+effective)
}

func xmlEscapeText(s string) string {
	replacer := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&apos;",
	)
	return replacer.Replace(s)
}

func buildJobEnv(req RunJobRequest, tc ToolchainInfo) []string {
	env := os.Environ()
	add := func(k, v string) {
		if strings.TrimSpace(v) != "" {
			env = setEnvVar(env, k, v)
		}
	}
	binPath := strings.TrimSpace(req.BinaryPath)
	if binPath != "" {
		if _, err := os.Stat(binPath); err == nil {
			if abs, err := filepath.Abs(binPath); err == nil {
				binPath = abs
			}
		}
	}
	add("CAP_RE_BINARY", binPath)
	add("CAP_RE_APK", req.APKPath)
	add("CAP_RE_ROOTFS", firstNonEmpty(req.RootFS, tc.QilingRootFS))
	add("CAP_RE_SYMBOL", req.TargetSymbol)
	add("CAP_RE_TARGET_ADDR", req.TargetAddr)
	add("CAP_RE_ADDR", req.TargetAddr)
	add("CAP_RE_FIND_ADDR", req.FindAddr)
	add("CAP_RE_AVOID_ADDR", req.AvoidAddr)
	for k, v := range req.Env {
		key := strings.TrimSpace(k)
		if key != "" && !strings.Contains(key, "=") {
			env = setEnvVar(env, key, v)
		}
	}
	return env
}

func (m *Manager) runJobPlan(job *activeJob, plan *jobPlan) {
	defer close(job.doneCh)
	defer job.cancel()
	defer cleanupPaths(job.tempPaths)

	var lastErr error
	exitCode := 0

	for idx, step := range plan.steps {
		if job.ctx.Err() != nil {
			lastErr = job.ctx.Err()
			break
		}
		if len(plan.steps) > 1 {
			m.appendLog(job.id, JobLogEvent{
				Stream:  "system",
				Level:   "system",
				Message: fmt.Sprintf("Step %d/%d (%s)...", idx+1, len(plan.steps), step.label),
			})
		}

		code, err := m.runSingleStep(job, step)
		exitCode = code
		if err != nil {
			lastErr = err
			break
		}
	}

	nowMs := time.Now().UnixMilli()
	cancelled := job.cancelled.Load() || errors.Is(job.ctx.Err(), context.Canceled)
	timedOut := errors.Is(job.ctx.Err(), context.DeadlineExceeded)

	switch {
	case cancelled:
		m.appendLog(job.id, JobLogEvent{
			Stream:  "system",
			Level:   "warn",
			Message: "Job cancelled by user",
		})
	case timedOut:
		m.appendLog(job.id, JobLogEvent{
			Stream:  "system",
			Level:   "error",
			Message: "Job exceeded timeout and was terminated",
		})
	case lastErr != nil:
		m.appendLog(job.id, JobLogEvent{
			Stream:  "system",
			Level:   "error",
			Message: fmt.Sprintf("Job failed (exit %d): %v", exitCode, lastErr),
		})
	default:
		m.appendLog(job.id, JobLogEvent{
			Stream:  "system",
			Level:   "system",
			Message: "Job completed successfully (exit 0)",
		})
	}

	m.mu.Lock()
	if m.active == job {
		m.active = nil
	}
	var snap *JobState
	onStatus := m.onStatus
	if m.state != nil && m.state.ID == job.id {
		m.state.Running = false
		m.state.PID = 0
		m.state.ExitCode = exitCode
		m.state.FinishedAtMs = nowMs
		if m.state.StartedAtMs > 0 {
			m.state.ElapsedMs = nowMs - m.state.StartedAtMs
		}
		switch {
		case cancelled:
			m.state.Status = StatusCancelled
			m.state.Error = "cancelled by user"
		case timedOut:
			m.state.Status = StatusError
			m.state.Error = "job timed out"
		case lastErr != nil:
			m.state.Status = StatusError
			m.state.Error = lastErr.Error()
		default:
			m.state.Status = StatusDone
		}
		snap = cloneJobState(m.state)
	}
	m.mu.Unlock()

	if onStatus != nil && snap != nil {
		onStatus(snap)
	}
}

func (m *Manager) runSingleStep(job *activeJob, step jobStep) (int, error) {
	args := step.args
	if step.resolveArgs != nil {
		resolved, err := step.resolveArgs()
		if err != nil {
			return -1, err
		}
		args = resolved
	}
	cmd := exec.CommandContext(job.ctx, step.bin, args...)
	if step.dir != "" {
		cmd.Dir = step.dir
	}
	cmd.Env = step.env
	configureProcGroup(cmd)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return -1, fmt.Errorf("stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return -1, fmt.Errorf("stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return -1, fmt.Errorf("start %s: %w", step.label, err)
	}

	// Record live PID
	m.mu.Lock()
	if m.state != nil && m.state.ID == job.id && cmd.Process != nil {
		m.state.PID = cmd.Process.Pid
	}
	m.mu.Unlock()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		m.streamPipe(job.id, stdout, false)
	}()
	go func() {
		defer wg.Done()
		m.streamPipe(job.id, stderr, true)
	}()

	wg.Wait()
	waitErr := cmd.Wait()

	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			return exitErr.ExitCode(), waitErr
		}
		return -1, waitErr
	}
	return 0, nil
}

func (m *Manager) streamPipe(jobID string, r io.Reader, isStderr bool) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 32*1024), 2*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if !isStderr {
			m.recordJobTraceLineIfPresent(jobID, trimmed)
			if idx := strings.Index(trimmed, StructuredOutputPrefix); idx >= 0 {
				jsonPart := strings.TrimSpace(trimmed[idx+len(StructuredOutputPrefix):])
				var payload map[string]any
				if json.Unmarshal([]byte(jsonPart), &payload) == nil {
					kind, _ := payload["kind"].(string)
					if kind == "" {
						kind = "generic"
					}
					summary := summarizeJobResult(payload)
					m.appendResult(jobID, JobResult{
						Kind:    kind,
						Summary: summary,
						Payload: payload,
					})
					m.appendLog(jobID, JobLogEvent{
						Stream:  "result",
						Level:   "result",
						Message: summary,
						Data:    payload,
						Raw:     trimmed,
					})
					continue
				}
			}
		}

		stream := "stdout"
		lvl := "info"
		if isStderr {
			stream = "stderr"
			lvl = "error"
		}
		m.appendLog(jobID, JobLogEvent{
			Stream:  stream,
			Level:   lvl,
			Message: line,
			Raw:     line,
		})
	}
}

func (m *Manager) appendLog(jobID string, ev JobLogEvent) {
	ev.Seq = m.seq.Add(1)
	ev.JobID = jobID
	if ev.TimestampMs == 0 {
		ev.TimestampMs = time.Now().UnixMilli()
	}

	m.mu.Lock()
	if m.state != nil && m.state.ID == jobID {
		m.state.EventCount++
		m.state.Events = append(m.state.Events, ev)
		if len(m.state.Events) > MaxJobEvents {
			m.state.Events = m.state.Events[len(m.state.Events)-MaxJobEvents:]
		}
	}
	onLog := m.onLog
	m.mu.Unlock()

	if onLog != nil {
		onLog(ev)
	}
}

func (m *Manager) appendResult(jobID string, res JobResult) {
	m.mu.Lock()
	if m.state != nil && m.state.ID == jobID {
		m.state.Results = append(m.state.Results, res)
	}
	m.mu.Unlock()
}

func summarizeJobResult(payload map[string]any) string {
	kind, _ := payload["kind"].(string)
	if v, ok := payload["solution_utf8"].(string); ok && v != "" {
		return fmt.Sprintf("[%s] solution = %q", firstNonEmpty(kind, "solution"), v)
	}
	if v, ok := payload["sign"].(string); ok && v != "" {
		return fmt.Sprintf("[%s] sign = %s", firstNonEmpty(kind, "signature"), v)
	}
	if v, ok := payload["result"].(string); ok && v != "" {
		return fmt.Sprintf("[%s] result = %s", firstNonEmpty(kind, "result"), v)
	}
	if v, ok := payload["url"].(string); ok && v != "" {
		return fmt.Sprintf("[%s] listening at %s", firstNonEmpty(kind, "server"), v)
	}
	if v, ok := payload["retval"].(string); ok && v != "" {
		sym, _ := payload["symbol"].(string)
		if sym != "" {
			return fmt.Sprintf("[%s] %s -> %s", firstNonEmpty(kind, "return_value"), sym, v)
		}
		return fmt.Sprintf("[%s] retval = %s", firstNonEmpty(kind, "return_value"), v)
	}
	if v, ok := payload["message"].(string); ok && v != "" {
		return fmt.Sprintf("[%s] %s", firstNonEmpty(kind, "info"), v)
	}
	b, _ := json.Marshal(payload)
	s := string(b)
	if len(s) > 160 {
		return s[:160] + "…"
	}
	return s
}

func cloneJobState(st *JobState) *JobState {
	if st == nil {
		return &JobState{Status: StatusIdle, Events: []JobLogEvent{}, Results: []JobResult{}}
	}
	cp := *st
	cp.Events = make([]JobLogEvent, len(st.Events))
	copy(cp.Events, st.Events)
	cp.Results = make([]JobResult, len(st.Results))
	copy(cp.Results, st.Results)
	return &cp
}

func cleanupPaths(paths []string) {
	for _, p := range paths {
		if p != "" {
			_ = os.RemoveAll(p)
		}
	}
}

func (m *Manager) recordJobTraceLineIfPresent(jobID, text string) {
	idx := strings.Index(text, jobTracePrefix)
	if idx < 0 {
		return
	}
	line := strings.TrimSpace(text[idx:])
	if line == "" {
		return
	}

	m.traceMu.Lock()
	defer m.traceMu.Unlock()
	if m.jobTraces == nil {
		m.jobTraces = make(map[string][]string)
	}
	buf, exists := m.jobTraces[jobID]
	if !exists {
		m.jobTraceOrder = append(m.jobTraceOrder, jobID)
		for len(m.jobTraceOrder) > maxTrackedJobLogs {
			evict := m.jobTraceOrder[0]
			m.jobTraceOrder = m.jobTraceOrder[1:]
			delete(m.jobTraces, evict)
		}
	}
	buf = append(buf, line)
	if len(buf) > MaxJobTraceLines {
		buf = buf[len(buf)-MaxJobTraceLines:]
	}
	m.jobTraces[jobID] = buf
	m.lastTraceJobID = jobID
}

// --- Pure-Go Offline ~/.m2 POM Transitive Dependency Resolver --------------

type m2PomProject struct {
	Parent               *m2PomParent       `xml:"parent"`
	GroupID              string             `xml:"groupId"`
	ArtifactID           string             `xml:"artifactId"`
	Version              string             `xml:"version"`
	Packaging            string             `xml:"packaging"`
	Properties           m2PomProperties    `xml:"properties"`
	DependencyManagement m2PomDepManagement `xml:"dependencyManagement"`
	Dependencies         []m2PomDependency  `xml:"dependencies>dependency"`
}

type m2PomParent struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
}

type m2PomDepManagement struct {
	Dependencies []m2PomDependency `xml:"dependencies>dependency"`
}

type m2PomDependency struct {
	GroupID    string           `xml:"groupId"`
	ArtifactID string           `xml:"artifactId"`
	Version    string           `xml:"version"`
	Type       string           `xml:"type"`
	Classifier string           `xml:"classifier"`
	Scope      string           `xml:"scope"`
	Optional   string           `xml:"optional"`
	Exclusions []m2PomExclusion `xml:"exclusions>exclusion"`
}

type m2PomExclusion struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
}

type m2PomProperties map[string]string

func (p *m2PomProperties) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	props := make(map[string]string)
	for {
		tok, err := d.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			var val string
			if err := d.DecodeElement(&val, &t); err != nil {
				return err
			}
			props[strings.TrimSpace(t.Name.Local)] = strings.TrimSpace(val)
		case xml.EndElement:
			if t.Name.Local == start.Name.Local {
				*p = props
				return nil
			}
		}
	}
	*p = props
	return nil
}

type resolvedPomModel struct {
	groupID    string
	artifactID string
	version    string
	props      map[string]string
	depMgmt    map[string]string // "groupId:artifactId" -> version
	deps       []m2PomDependency
}

var pomPropVarRe = regexp.MustCompile(`\$\{([^}]+)\}`)

func inferM2RepoRoot(artifactDir string) string {
	if strings.TrimSpace(m2RepoOverride) != "" {
		return strings.TrimSpace(m2RepoOverride)
	}
	clean := filepath.Clean(strings.TrimSpace(artifactDir))
	norm := filepath.ToSlash(clean)
	if idx := strings.Index(norm, "/com/github/zhkl0228/"); idx > 0 {
		return filepath.FromSlash(norm[:idx])
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".m2", "repository")
	}
	return ""
}

// ResolveM2ClasspathOffline walks cached Maven .pom files under m2RepoRoot
// starting from the artifact in artifactDir (e.g. unidbg-android-<version>.pom),
// resolving <parent>, <properties>, <dependencyManagement> (including BOM
// imports), and transitive compile/runtime <dependencies> with cycle protection
// and cached-jar fallback scanning.
func ResolveM2ClasspathOffline(m2RepoRoot, artifactDir, version string) ([]string, error) {
	if strings.TrimSpace(m2RepoRoot) == "" {
		m2RepoRoot = inferM2RepoRoot(artifactDir)
	}
	rootPom := findArtifactPomInDir(artifactDir, version)
	rootJar, _ := findM2ArtifactFiles(artifactDir, firstNonEmpty(version, filepath.Base(artifactDir)))

	type queueItem struct {
		groupID    string
		artifactID string
		version    string
		classifier string
		pomPath    string
		jarPath    string
		exclusions map[string]bool
	}

	var (
		jars     []string
		seenJars = make(map[string]bool)
		visited  = make(map[string]bool)
		pomCache = make(map[string]*resolvedPomModel)
	)
	addJar := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || !isRegularFile(p) || seenJars[p] {
			return
		}
		seenJars[p] = true
		jars = append(jars, p)
	}

	if rootJar != "" {
		addJar(rootJar)
	}

	rootGroup := "com.github.zhkl0228"
	rootArtifact := "unidbg-android"
	rootVer := firstNonEmpty(version, filepath.Base(artifactDir))

	if rootPom != "" {
		if rawModel, err := parseRawPomFile(rootPom); err == nil {
			if g := strings.TrimSpace(rawModel.GroupID); g != "" {
				rootGroup = g
			} else if rawModel.Parent != nil && strings.TrimSpace(rawModel.Parent.GroupID) != "" {
				rootGroup = strings.TrimSpace(rawModel.Parent.GroupID)
			}
			if a := strings.TrimSpace(rawModel.ArtifactID); a != "" {
				rootArtifact = a
			}
			if v := strings.TrimSpace(rawModel.Version); v != "" {
				rootVer = v
			} else if rawModel.Parent != nil && strings.TrimSpace(rawModel.Parent.Version) != "" {
				rootVer = strings.TrimSpace(rawModel.Parent.Version)
			}
		}
	}

	queue := []queueItem{
		{
			groupID:    rootGroup,
			artifactID: rootArtifact,
			version:    rootVer,
			pomPath:    rootPom,
			jarPath:    rootJar,
			exclusions: map[string]bool{},
		},
	}

	// Root dependencyManagement overrides transitive versions just like Maven.
	rootDepMgmt := make(map[string]string)

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		gaKey := cur.groupID + ":" + cur.artifactID
		if cur.classifier != "" {
			gaKey += ":" + cur.classifier
		}
		if visited[gaKey] {
			continue
		}
		visited[gaKey] = true

		jarPath := cur.jarPath
		if jarPath == "" && m2RepoRoot != "" {
			jarPath = locateM2Jar(m2RepoRoot, cur.groupID, cur.artifactID, cur.version, cur.classifier)
		}
		addJar(jarPath)

		pomPath := cur.pomPath
		if pomPath == "" && m2RepoRoot != "" {
			pomPath = locateM2Pom(m2RepoRoot, cur.groupID, cur.artifactID, cur.version)
		}
		if pomPath == "" {
			continue
		}

		model, err := loadResolvedPomModel(m2RepoRoot, pomPath, pomCache, map[string]bool{})
		if err != nil || model == nil {
			continue
		}
		if len(rootDepMgmt) == 0 && len(model.depMgmt) > 0 {
			for k, v := range model.depMgmt {
				rootDepMgmt[k] = v
			}
		}

		for _, dep := range model.deps {
			scope := strings.ToLower(strings.TrimSpace(dep.Scope))
			if scope != "" && scope != "compile" && scope != "runtime" {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(dep.Optional), "true") {
				continue
			}
			depType := strings.ToLower(strings.TrimSpace(dep.Type))
			if depType != "" && depType != "jar" && depType != "bundle" && depType != "eclipse-plugin" && depType != "pom" {
				continue
			}

			g := strings.TrimSpace(dep.GroupID)
			a := strings.TrimSpace(dep.ArtifactID)
			if g == "" || a == "" {
				continue
			}
			if isExcludedDep(cur.exclusions, g, a) {
				continue
			}

			v := strings.TrimSpace(dep.Version)
			depGA := g + ":" + a
			if v == "" {
				if mv, ok := rootDepMgmt[depGA]; ok {
					v = mv
				} else if mv, ok := model.depMgmt[depGA]; ok {
					v = mv
				}
			}
			if (v == "" || strings.Contains(v, "${")) && m2RepoRoot != "" {
				v = findLatestCachedM2Version(m2RepoRoot, g, a)
			}
			if v == "" {
				continue
			}

			childKey := depGA
			if dep.Classifier != "" {
				childKey += ":" + strings.TrimSpace(dep.Classifier)
			}
			if visited[childKey] {
				continue
			}

			childExcl := make(map[string]bool, len(cur.exclusions)+len(dep.Exclusions))
			for k, val := range cur.exclusions {
				childExcl[k] = val
			}
			for _, ex := range dep.Exclusions {
				eg := strings.TrimSpace(ex.GroupID)
				ea := strings.TrimSpace(ex.ArtifactID)
				if eg != "" && ea != "" {
					childExcl[eg+":"+ea] = true
				}
			}

			queue = append(queue, queueItem{
				groupID:    g,
				artifactID: a,
				version:    v,
				classifier: strings.TrimSpace(dep.Classifier),
				exclusions: childExcl,
			})
		}
	}

	// Fallback scan: if the POM had no transitive deps resolved (e.g. partial
	// cache or stub POM), scan cached jars under m2RepoRoot picking the latest
	// version per artifact directory so offline compilation still has jars.
	if len(jars) <= 1 && m2RepoRoot != "" {
		for _, fallbackJar := range scanCachedM2FallbackJars(m2RepoRoot) {
			addJar(fallbackJar)
		}
	}

	if len(jars) == 0 {
		return nil, fmt.Errorf("no cached jars resolved from %s", m2RepoRoot)
	}
	return jars, nil
}

func findArtifactPomInDir(dir, ver string) string {
	if strings.TrimSpace(dir) == "" {
		return ""
	}
	if ver != "" {
		exact := filepath.Join(dir, fmt.Sprintf("unidbg-android-%s.pom", ver))
		if isRegularFile(exact) {
			return exact
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".pom") {
			return filepath.Join(dir, e.Name())
		}
	}
	return ""
}

func parseRawPomFile(pomPath string) (*m2PomProject, error) {
	raw, err := os.ReadFile(pomPath)
	if err != nil {
		return nil, err
	}
	var proj m2PomProject
	if err := xml.Unmarshal(raw, &proj); err != nil {
		return nil, err
	}
	return &proj, nil
}

func loadResolvedPomModel(m2RepoRoot, pomPath string, cache map[string]*resolvedPomModel, stack map[string]bool) (*resolvedPomModel, error) {
	cleanPath := filepath.Clean(pomPath)
	if cached, ok := cache[cleanPath]; ok {
		return cached, nil
	}
	if stack[cleanPath] {
		return nil, fmt.Errorf("pom parent cycle detected at %s", cleanPath)
	}
	stack[cleanPath] = true
	defer delete(stack, cleanPath)

	raw, err := parseRawPomFile(cleanPath)
	if err != nil {
		return nil, err
	}

	props := make(map[string]string)
	depMgmt := make(map[string]string)
	var parentGroup, parentVersion string

	if raw.Parent != nil {
		parentGroup = strings.TrimSpace(raw.Parent.GroupID)
		parentVersion = strings.TrimSpace(raw.Parent.Version)
		parentArtifact := strings.TrimSpace(raw.Parent.ArtifactID)
		if parentGroup != "" && parentArtifact != "" && parentVersion != "" && m2RepoRoot != "" {
			if parentPom := locateM2Pom(m2RepoRoot, parentGroup, parentArtifact, parentVersion); parentPom != "" {
				if pModel, pErr := loadResolvedPomModel(m2RepoRoot, parentPom, cache, stack); pErr == nil && pModel != nil {
					for k, v := range pModel.props {
						props[k] = v
					}
					for k, v := range pModel.depMgmt {
						depMgmt[k] = v
					}
				}
			}
		}
	}

	groupID := strings.TrimSpace(raw.GroupID)
	if groupID == "" {
		groupID = parentGroup
	}
	artifactID := strings.TrimSpace(raw.ArtifactID)
	version := strings.TrimSpace(raw.Version)
	if version == "" {
		version = parentVersion
	}

	for k, v := range raw.Properties {
		props[k] = v
	}
	if groupID != "" {
		props["project.groupId"] = groupID
		props["pom.groupId"] = groupID
	}
	if artifactID != "" {
		props["project.artifactId"] = artifactID
		props["pom.artifactId"] = artifactID
	}
	if version != "" {
		props["project.version"] = version
		props["pom.version"] = version
		props["version"] = version
	}
	if parentGroup != "" {
		props["project.parent.groupId"] = parentGroup
	}
	if parentVersion != "" {
		props["project.parent.version"] = parentVersion
	}

	// Re-interpolate group/version if they referenced properties.
	groupID = interpolatePomProps(groupID, props)
	artifactID = interpolatePomProps(artifactID, props)
	version = interpolatePomProps(version, props)
	props["project.groupId"] = groupID
	props["project.version"] = version

	// Process dependencyManagement (including BOM imports).
	for _, dm := range raw.DependencyManagement.Dependencies {
		g := interpolatePomProps(strings.TrimSpace(dm.GroupID), props)
		a := interpolatePomProps(strings.TrimSpace(dm.ArtifactID), props)
		v := interpolatePomProps(strings.TrimSpace(dm.Version), props)
		scope := strings.ToLower(strings.TrimSpace(dm.Scope))
		typ := strings.ToLower(strings.TrimSpace(dm.Type))
		if scope == "import" && typ == "pom" && g != "" && a != "" && v != "" && m2RepoRoot != "" {
			if bomPom := locateM2Pom(m2RepoRoot, g, a, v); bomPom != "" {
				if bomModel, bomErr := loadResolvedPomModel(m2RepoRoot, bomPom, cache, stack); bomErr == nil && bomModel != nil {
					for bk, bv := range bomModel.depMgmt {
						if _, exists := depMgmt[bk]; !exists {
							depMgmt[bk] = bv
						}
					}
				}
			}
			continue
		}
		if g != "" && a != "" && v != "" {
			depMgmt[g+":"+a] = v
		}
	}

	resolvedDeps := make([]m2PomDependency, 0, len(raw.Dependencies))
	for _, dep := range raw.Dependencies {
		resolvedDeps = append(resolvedDeps, m2PomDependency{
			GroupID:    interpolatePomProps(strings.TrimSpace(dep.GroupID), props),
			ArtifactID: interpolatePomProps(strings.TrimSpace(dep.ArtifactID), props),
			Version:    interpolatePomProps(strings.TrimSpace(dep.Version), props),
			Type:       interpolatePomProps(strings.TrimSpace(dep.Type), props),
			Classifier: interpolatePomProps(strings.TrimSpace(dep.Classifier), props),
			Scope:      interpolatePomProps(strings.TrimSpace(dep.Scope), props),
			Optional:   interpolatePomProps(strings.TrimSpace(dep.Optional), props),
			Exclusions: dep.Exclusions,
		})
	}

	model := &resolvedPomModel{
		groupID:    groupID,
		artifactID: artifactID,
		version:    version,
		props:      props,
		depMgmt:    depMgmt,
		deps:       resolvedDeps,
	}
	cache[cleanPath] = model
	return model, nil
}

func interpolatePomProps(val string, props map[string]string) string {
	if !strings.Contains(val, "${") {
		return val
	}
	out := val
	for depth := 0; depth < 8 && strings.Contains(out, "${"); depth++ {
		changed := false
		next := pomPropVarRe.ReplaceAllStringFunc(out, func(match string) string {
			key := strings.TrimSpace(match[2 : len(match)-1])
			if rep, ok := props[key]; ok && rep != "" && rep != match {
				changed = true
				return rep
			}
			return match
		})
		out = next
		if !changed {
			break
		}
	}
	return out
}

func isExcludedDep(exclusions map[string]bool, groupID, artifactID string) bool {
	if len(exclusions) == 0 {
		return false
	}
	return exclusions[groupID+":"+artifactID] ||
		exclusions[groupID+":*"] ||
		exclusions["*:"+artifactID] ||
		exclusions["*:*"]
}

func m2ArtifactDir(repoRoot, groupID, artifactID, version string) string {
	parts := append([]string{repoRoot}, strings.Split(groupID, ".")...)
	parts = append(parts, artifactID, version)
	return filepath.Join(parts...)
}

func locateM2Pom(repoRoot, groupID, artifactID, version string) string {
	dir := m2ArtifactDir(repoRoot, groupID, artifactID, version)
	exact := filepath.Join(dir, fmt.Sprintf("%s-%s.pom", artifactID, version))
	if isRegularFile(exact) {
		return exact
	}
	// Try latest cached version if requested version is missing locally.
	if fallbackVer := findLatestCachedM2Version(repoRoot, groupID, artifactID); fallbackVer != "" && fallbackVer != version {
		fDir := m2ArtifactDir(repoRoot, groupID, artifactID, fallbackVer)
		fExact := filepath.Join(fDir, fmt.Sprintf("%s-%s.pom", artifactID, fallbackVer))
		if isRegularFile(fExact) {
			return fExact
		}
	}
	return ""
}

func locateM2Jar(repoRoot, groupID, artifactID, version, classifier string) string {
	checkDir := func(ver string) string {
		dir := m2ArtifactDir(repoRoot, groupID, artifactID, ver)
		if classifier != "" {
			cJar := filepath.Join(dir, fmt.Sprintf("%s-%s-%s.jar", artifactID, ver, classifier))
			if isRegularFile(cJar) {
				return cJar
			}
		}
		exact := filepath.Join(dir, fmt.Sprintf("%s-%s.jar", artifactID, ver))
		if isRegularFile(exact) {
			return exact
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return ""
		}
		for _, e := range entries {
			if !e.IsDir() && isRuntimeJarName(e.Name()) && strings.HasPrefix(e.Name(), artifactID+"-") {
				return filepath.Join(dir, e.Name())
			}
		}
		return ""
	}
	if j := checkDir(version); j != "" {
		return j
	}
	if fallbackVer := findLatestCachedM2Version(repoRoot, groupID, artifactID); fallbackVer != "" && fallbackVer != version {
		return checkDir(fallbackVer)
	}
	return ""
}

func findLatestCachedM2Version(repoRoot, groupID, artifactID string) string {
	parts := append([]string{repoRoot}, strings.Split(groupID, ".")...)
	parts = append(parts, artifactID)
	baseDir := filepath.Join(parts...)
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return ""
	}
	var versions []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		v := e.Name()
		vDir := filepath.Join(baseDir, v)
		if isRegularFile(filepath.Join(vDir, fmt.Sprintf("%s-%s.jar", artifactID, v))) ||
			isRegularFile(filepath.Join(vDir, fmt.Sprintf("%s-%s.pom", artifactID, v))) {
			versions = append(versions, v)
		}
	}
	if len(versions) == 0 {
		return ""
	}
	sort.Slice(versions, func(i, j int) bool {
		return compareVersionStringsDesc(versions[i], versions[j])
	})
	return versions[0]
}

// scanCachedM2FallbackJars walks m2RepoRoot and returns the newest cached
// runtime JAR per artifact directory (used only when POM metadata is absent).
func scanCachedM2FallbackJars(m2RepoRoot string) []string {
	type verJar struct {
		ver string
		jar string
	}
	bestByArtifact := make(map[string]verJar)
	_ = filepath.WalkDir(m2RepoRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if !isRuntimeJarName(d.Name()) {
			return nil
		}
		verDir := filepath.Dir(path)
		artDir := filepath.Dir(verDir)
		ver := filepath.Base(verDir)
		if existing, ok := bestByArtifact[artDir]; !ok || compareVersionStringsDesc(ver, existing.ver) {
			bestByArtifact[artDir] = verJar{ver: ver, jar: path}
		}
		return nil
	})
	out := make([]string, 0, len(bestByArtifact))
	for _, vj := range bestByArtifact {
		out = append(out, vj.jar)
	}
	sort.Strings(out)
	return out
}
