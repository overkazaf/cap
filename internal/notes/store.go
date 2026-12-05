package notes

import (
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
	"sync/atomic"
	"time"
	"unicode"

	"github.com/overkazaf/cap/internal/workspace"
)

const (
	storeFileName       = "store.json"
	storeSchemaVersion  = 1
	defaultScratchTitle = "Quick Scratchpad"
)

var validCaseStatuses = map[string]struct{}{
	CaseStatusActive:   {},
	CaseStatusArchived: {},
}

var validArtifactKinds = map[string]struct{}{
	ArtifactKindAddress: {},
	ArtifactKindSymbol:  {},
	ArtifactKindAPI:     {},
	ArtifactKindKey:     {},
	ArtifactKindSecret:  {},
	ArtifactKindHook:    {},
	ArtifactKindIoC:     {},
}

var validNoteCategories = map[string]struct{}{
	NoteCategoryObservation: {},
	NoteCategoryHypothesis:  {},
	NoteCategoryFinding:     {},
	NoteCategorySnippet:     {},
	NoteCategoryTodo:        {},
}

type persistedStore struct {
	Version      int     `json:"version"`
	ActiveCaseID string  `json:"active_case_id,omitempty"`
	Cases        []*Case `json:"cases"`
}

// Manager provides thread-safe CRUD, search, guided-step tracking, and atomic
// JSON persistence for RE cases, artifacts, and investigation notes.
type Manager struct {
	mu           sync.RWMutex
	baseDir      string
	storePath    string
	activeCaseID string
	cases        map[string]*Case
	idSeq        uint64
}

// NewManager initializes a notes Manager backed by baseDir/store.json.
// When baseDir is empty, it defaults to ~/.cap/notes.
func NewManager(baseDir string) (*Manager, error) {
	dir := strings.TrimSpace(baseDir)
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			dir = filepath.Join(os.TempDir(), "cap-notes")
		} else {
			dir = filepath.Join(home, ".cap", "notes")
		}
	} else {
		dir = filepath.Clean(expandHomePath(dir))
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("notes: create storage directory: %w", err)
	}

	m := &Manager{
		baseDir:   dir,
		storePath: filepath.Join(dir, storeFileName),
		cases:     make(map[string]*Case),
	}
	if err := m.load(); err != nil {
		return nil, err
	}
	return m, nil
}

// BaseDir returns the resolved storage directory of this manager.
func (m *Manager) BaseDir() string {
	return m.baseDir
}

func (m *Manager) load() error {
	data, err := os.ReadFile(m.storePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("notes: read store: %w", err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}

	var ps persistedStore
	if err := json.Unmarshal(data, &ps); err != nil {
		return fmt.Errorf("notes: decode store: %w", err)
	}

	m.cases = make(map[string]*Case, len(ps.Cases))
	for _, c := range ps.Cases {
		if c == nil || strings.TrimSpace(c.ID) == "" {
			continue
		}
		normalizeCase(c)
		m.cases[c.ID] = c
	}

	if ps.ActiveCaseID != "" {
		if _, ok := m.cases[ps.ActiveCaseID]; ok {
			m.activeCaseID = ps.ActiveCaseID
		}
	}
	if m.activeCaseID == "" && len(m.cases) > 0 {
		m.activeCaseID = m.pickFallbackActiveLocked()
	}
	return nil
}

func normalizeCase(c *Case) {
	if _, ok := validCaseStatuses[c.Status]; !ok {
		c.Status = CaseStatusActive
	}
	c.WorkspaceDir = strings.TrimSpace(c.WorkspaceDir)
	if len(c.ScopedDomains) > 0 {
		c.ScopedDomains = workspace.NormalizeDomains(c.ScopedDomains)
	}
	if len(c.GatewayRouteIDs) > 0 {
		c.GatewayRouteIDs = cleanStringSlice(c.GatewayRouteIDs)
	}
	if len(c.Steps) == 0 {
		c.Steps = DefaultAPKSteps()
	}
	if c.Artifacts == nil {
		c.Artifacts = []Artifact{}
	}
	if c.Notes == nil {
		c.Notes = []NoteEntry{}
	}
	now := nowRFC3339()
	if c.CreatedAt == "" {
		c.CreatedAt = now
	}
	if c.UpdatedAt == "" {
		c.UpdatedAt = c.CreatedAt
	}
}

func (m *Manager) persistLocked() error {
	list := make([]*Case, 0, len(m.cases))
	for _, c := range m.cases {
		list = append(list, cloneCase(c))
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].CreatedAt != list[j].CreatedAt {
			return list[i].CreatedAt < list[j].CreatedAt
		}
		return list[i].ID < list[j].ID
	})

	ps := persistedStore{
		Version:      storeSchemaVersion,
		ActiveCaseID: m.activeCaseID,
		Cases:        list,
	}
	encoded, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return fmt.Errorf("notes: encode store: %w", err)
	}
	encoded = append(encoded, '\n')
	if err := writeFileAtomic(m.storePath, encoded, 0o600); err != nil {
		return fmt.Errorf("notes: write store: %w", err)
	}
	return nil
}

// ListCases returns summaries of all cases ordered with active cases first,
// then by UpdatedAt descending.
func (m *Manager) ListCases() []CaseSummary {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]CaseSummary, 0, len(m.cases))
	for _, c := range m.cases {
		done := 0
		for _, s := range c.Steps {
			if s.Done {
				done++
			}
		}
		out = append(out, CaseSummary{
			ID:            c.ID,
			Name:          c.Name,
			PackageName:   c.PackageName,
			TargetAPK:     c.TargetAPK,
			TargetDomain:  c.TargetDomain,
			WorkspaceDir:  c.WorkspaceDir,
			Status:        c.Status,
			StepsDone:     done,
			StepsTotal:    len(c.Steps),
			NoteCount:     len(c.Notes),
			ArtifactCount: len(c.Artifacts),
			IsActive:      c.ID == m.activeCaseID,
			CreatedAt:     c.CreatedAt,
			UpdatedAt:     c.UpdatedAt,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Status != out[j].Status {
			return out[i].Status == CaseStatusActive
		}
		if out[i].UpdatedAt != out[j].UpdatedAt {
			return out[i].UpdatedAt > out[j].UpdatedAt
		}
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt > out[j].CreatedAt
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// GetCase returns a deep copy of the case with the given ID.
func (m *Manager) GetCase(id string) (*Case, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, errors.New("notes: case id is required")
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	c, ok := m.cases[id]
	if !ok {
		return nil, fmt.Errorf("notes: case %q not found", id)
	}
	return cloneCase(c), nil
}

// GetActiveCase returns a deep copy of the active case, or nil when no cases exist.
func (m *Manager) GetActiveCase() *Case {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.activeCaseID != "" {
		if c, ok := m.cases[m.activeCaseID]; ok {
			return cloneCase(c)
		}
	}
	fallbackID := m.pickFallbackActiveLocked()
	if fallbackID == "" {
		return nil
	}
	return cloneCase(m.cases[fallbackID])
}

// SetActiveCase marks an existing case as the active investigation case.
func (m *Manager) SetActiveCase(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("notes: case id is required")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.cases[id]; !ok {
		return fmt.Errorf("notes: case %q not found", id)
	}
	prev := m.activeCaseID
	m.activeCaseID = id
	if err := m.persistLocked(); err != nil {
		m.activeCaseID = prev
		return err
	}
	return nil
}

// UpsertCase creates a new case (when req.ID is empty) or updates metadata of an existing case.
func (m *Manager) UpsertCase(req UpsertCaseRequest) (*Case, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := nowRFC3339()
	id := strings.TrimSpace(req.ID)
	status := strings.ToLower(strings.TrimSpace(req.Status))
	if status != "" {
		if _, ok := validCaseStatuses[status]; !ok {
			return nil, fmt.Errorf("notes: invalid case status %q", req.Status)
		}
	}

	customWorkspaceDir := strings.TrimSpace(req.WorkspaceDir)
	if customWorkspaceDir != "" {
		validatedDir, err := workspace.ValidateCustomDir(customWorkspaceDir)
		if err != nil {
			return nil, fmt.Errorf("notes: invalid workspace_dir: %w", err)
		}
		customWorkspaceDir = validatedDir
	}

	if id == "" {
		name := strings.TrimSpace(req.Name)
		if name == "" {
			switch {
			case strings.TrimSpace(req.PackageName) != "":
				name = strings.TrimSpace(req.PackageName)
			case strings.TrimSpace(req.TargetAPK) != "":
				name = filepath.Base(strings.TrimSpace(req.TargetAPK))
			default:
				return nil, errors.New("notes: case name is required")
			}
		}
		if status == "" {
			status = CaseStatusActive
		}
		c := &Case{
			ID:            m.nextID("case"),
			Name:          name,
			Description:   strings.TrimSpace(req.Description),
			TargetAPK:     strings.TrimSpace(req.TargetAPK),
			PackageName:   strings.TrimSpace(req.PackageName),
			TargetSO:      strings.TrimSpace(req.TargetSO),
			TargetDomain:  strings.TrimSpace(req.TargetDomain),
			APKSHA256:     strings.ToLower(strings.TrimSpace(req.APKSHA256)),
			APKSizeBytes:  req.APKSizeBytes,
			NativeLibs:    cleanStringSlice(req.NativeLibs),
			WorkspaceDir:  customWorkspaceDir,
			ScopedDomains: workspace.NormalizeDomains(req.ScopedDomains),
			Status:        status,
			Steps:         DefaultAPKSteps(),
			Artifacts:     []Artifact{},
			Notes:         []NoteEntry{},
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		prevActive := m.activeCaseID
		m.cases[c.ID] = c
		if m.activeCaseID == "" {
			m.activeCaseID = c.ID
		}
		if err := m.persistLocked(); err != nil {
			delete(m.cases, c.ID)
			m.activeCaseID = prevActive
			return nil, err
		}
		return cloneCase(c), nil
	}

	existing, ok := m.cases[id]
	if !ok {
		return nil, fmt.Errorf("notes: case %q not found", id)
	}
	backup := cloneCase(existing)

	if name := strings.TrimSpace(req.Name); name != "" {
		existing.Name = name
	}
	existing.Description = strings.TrimSpace(req.Description)
	existing.TargetAPK = strings.TrimSpace(req.TargetAPK)
	existing.PackageName = strings.TrimSpace(req.PackageName)
	existing.TargetSO = strings.TrimSpace(req.TargetSO)
	existing.TargetDomain = strings.TrimSpace(req.TargetDomain)
	existing.APKSHA256 = strings.ToLower(strings.TrimSpace(req.APKSHA256))
	existing.APKSizeBytes = req.APKSizeBytes
	if req.NativeLibs != nil {
		existing.NativeLibs = cleanStringSlice(req.NativeLibs)
	}
	if customWorkspaceDir != "" {
		existing.WorkspaceDir = customWorkspaceDir
	}
	if req.ScopedDomains != nil {
		existing.ScopedDomains = workspace.NormalizeDomains(req.ScopedDomains)
	}
	if status != "" {
		existing.Status = status
	}
	existing.UpdatedAt = now

	if err := m.persistLocked(); err != nil {
		m.cases[id] = backup
		return nil, err
	}
	return cloneCase(existing), nil
}

// UpdateCaseWorkspace updates a case's custom local workspace directory and/or
// scoped domains atomically while preserving all other fields. An empty
// workspaceDir resets the binding to the default ~/.cap/workspaces/<safeCaseID>.
// A nil scopedDomains slice preserves existing scoped domains; a non-nil slice
// replaces them with normalized, deduplicated hostnames.
func (m *Manager) UpdateCaseWorkspace(caseID string, workspaceDir string, scopedDomains []string) (*Case, error) {
	cleanDir := strings.TrimSpace(workspaceDir)
	if cleanDir != "" {
		validated, err := workspace.ValidateCustomDir(cleanDir)
		if err != nil {
			return nil, fmt.Errorf("notes: invalid workspace_dir: %w", err)
		}
		cleanDir = validated
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	c, err := m.resolveExistingCaseLocked(caseID)
	if err != nil {
		return nil, err
	}

	backup := cloneCase(c)
	c.WorkspaceDir = cleanDir
	if scopedDomains != nil {
		c.ScopedDomains = workspace.NormalizeDomains(scopedDomains)
	}
	c.UpdatedAt = nowRFC3339()

	if err := m.persistLocked(); err != nil {
		m.cases[c.ID] = backup
		return nil, err
	}
	return cloneCase(c), nil
}

// AddCaseScopedDomains idempotently merges normalized hostnames/domain suffixes
// into a case's ScopedDomains list, skipping empty or invalid inputs.
func (m *Manager) AddCaseScopedDomains(caseID string, domains ...string) (*Case, error) {
	normalized := workspace.NormalizeDomains(domains)

	m.mu.Lock()
	defer m.mu.Unlock()

	c, err := m.resolveExistingCaseLocked(caseID)
	if err != nil {
		return nil, err
	}
	if len(normalized) == 0 {
		return cloneCase(c), nil
	}

	seen := make(map[string]struct{}, len(c.ScopedDomains)+len(normalized))
	merged := make([]string, 0, len(c.ScopedDomains)+len(normalized))
	for _, existing := range workspace.NormalizeDomains(c.ScopedDomains) {
		if _, ok := seen[existing]; !ok {
			seen[existing] = struct{}{}
			merged = append(merged, existing)
		}
	}
	added := false
	for _, d := range normalized {
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		merged = append(merged, d)
		added = true
	}
	if !added {
		return cloneCase(c), nil
	}

	backup := cloneCase(c)
	c.ScopedDomains = merged
	c.UpdatedAt = nowRFC3339()

	if err := m.persistLocked(); err != nil {
		m.cases[c.ID] = backup
		return nil, err
	}
	return cloneCase(c), nil
}

// LinkCaseGatewayRoute idempotently associates a promoted Gateway route ID/slug
// with a case and persists atomically.
func (m *Manager) LinkCaseGatewayRoute(caseID string, routeID string) (*Case, error) {
	rid := strings.TrimSpace(routeID)
	if rid == "" {
		return nil, errors.New("notes: gateway route id is required")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	c, err := m.resolveExistingCaseLocked(caseID)
	if err != nil {
		return nil, err
	}

	for _, existing := range c.GatewayRouteIDs {
		if existing == rid {
			return cloneCase(c), nil
		}
	}

	backup := cloneCase(c)
	c.GatewayRouteIDs = append(c.GatewayRouteIDs, rid)
	c.UpdatedAt = nowRFC3339()

	if err := m.persistLocked(); err != nil {
		m.cases[c.ID] = backup
		return nil, err
	}
	return cloneCase(c), nil
}

// DeleteCase removes a case by ID and updates the active case selection if needed.
func (m *Manager) DeleteCase(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("notes: case id is required")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	existing, ok := m.cases[id]
	if !ok {
		return fmt.Errorf("notes: case %q not found", id)
	}
	prevActive := m.activeCaseID
	delete(m.cases, id)
	if m.activeCaseID == id {
		m.activeCaseID = m.pickFallbackActiveLocked()
	}
	if err := m.persistLocked(); err != nil {
		m.cases[id] = existing
		m.activeCaseID = prevActive
		return err
	}
	return nil
}

// ToggleStep marks a guided APK RE step as done or not done.
func (m *Manager) ToggleStep(caseID, stepID string, done bool) (*Case, error) {
	stepID = strings.TrimSpace(stepID)
	if stepID == "" {
		return nil, errors.New("notes: step id is required")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	c, err := m.resolveExistingCaseLocked(caseID)
	if err != nil {
		return nil, err
	}

	idx := -1
	for i := range c.Steps {
		if c.Steps[i].ID == stepID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("notes: step %q not found in case %q", stepID, c.ID)
	}

	backup := cloneCase(c)
	now := nowRFC3339()
	c.Steps[idx].Done = done
	if done {
		c.Steps[idx].CompletedAt = now
	} else {
		c.Steps[idx].CompletedAt = ""
	}
	c.UpdatedAt = now

	if err := m.persistLocked(); err != nil {
		m.cases[c.ID] = backup
		return nil, err
	}
	return cloneCase(c), nil
}

// UpsertNote creates or updates a NoteEntry. When caseID is empty, it targets
// the active case or automatically creates a "Quick Scratchpad" case if none exist.
func (m *Manager) UpsertNote(caseID string, req UpsertNoteRequest) (*NoteEntry, error) {
	category := strings.ToLower(strings.TrimSpace(req.Category))
	if category == "" {
		category = NoteCategoryObservation
	}
	if _, ok := validNoteCategories[category]; !ok {
		return nil, fmt.Errorf("notes: invalid note category %q", req.Category)
	}

	title := strings.TrimSpace(req.Title)
	content := req.Content
	if title == "" && strings.TrimSpace(content) == "" {
		return nil, errors.New("notes: note title or content is required")
	}
	if title == "" {
		title = deriveTitleFromContent(content, 60)
	}

	module := strings.TrimSpace(req.Module)
	tags := cleanStringSlice(req.Tags)
	noteID := strings.TrimSpace(req.ID)

	m.mu.Lock()
	defer m.mu.Unlock()

	c, createdScratch, prevActive, err := m.resolveOrCreateCaseLocked(caseID)
	if err != nil {
		return nil, err
	}
	backup := cloneCase(c)
	now := nowRFC3339()

	var saved NoteEntry
	if noteID == "" {
		saved = NoteEntry{
			ID:        m.nextID("note"),
			Title:     title,
			Category:  category,
			Module:    module,
			Tags:      tags,
			Content:   content,
			Pinned:    req.Pinned,
			CreatedAt: now,
			UpdatedAt: now,
		}
		c.Notes = append(c.Notes, saved)
	} else {
		idx := -1
		for i := range c.Notes {
			if c.Notes[i].ID == noteID {
				idx = i
				break
			}
		}
		if idx < 0 {
			if createdScratch {
				delete(m.cases, c.ID)
				m.activeCaseID = prevActive
			}
			return nil, fmt.Errorf("notes: note %q not found in case %q", noteID, c.ID)
		}
		saved = c.Notes[idx]
		saved.Title = title
		saved.Category = category
		saved.Module = module
		saved.Tags = tags
		saved.Content = content
		saved.Pinned = req.Pinned
		saved.UpdatedAt = now
		c.Notes[idx] = saved
	}
	c.UpdatedAt = now

	if err := m.persistLocked(); err != nil {
		if createdScratch {
			delete(m.cases, c.ID)
			m.activeCaseID = prevActive
		} else {
			m.cases[c.ID] = backup
		}
		return nil, err
	}

	cp := cloneNote(saved)
	return &cp, nil
}

// DeleteNote removes a note by ID from the target (or active) case.
func (m *Manager) DeleteNote(caseID, noteID string) error {
	noteID = strings.TrimSpace(noteID)
	if noteID == "" {
		return errors.New("notes: note id is required")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	c, err := m.resolveExistingCaseLocked(caseID)
	if err != nil {
		return err
	}

	idx := -1
	for i := range c.Notes {
		if c.Notes[i].ID == noteID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("notes: note %q not found in case %q", noteID, c.ID)
	}

	backup := cloneCase(c)
	c.Notes = append(c.Notes[:idx], c.Notes[idx+1:]...)
	c.UpdatedAt = nowRFC3339()

	if err := m.persistLocked(); err != nil {
		m.cases[c.ID] = backup
		return err
	}
	return nil
}

// UpsertArtifact creates or updates a structured Artifact. When caseID is empty,
// it targets the active case or automatically creates a "Quick Scratchpad" case if none exist.
func (m *Manager) UpsertArtifact(caseID string, req UpsertArtifactRequest) (*Artifact, error) {
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind == "" {
		kind = ArtifactKindAddress
	}
	if _, ok := validArtifactKinds[kind]; !ok {
		return nil, fmt.Errorf("notes: invalid artifact kind %q", req.Kind)
	}

	value := strings.TrimSpace(req.Value)
	if value == "" {
		return nil, errors.New("notes: artifact value is required")
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = deriveTitleFromContent(value, 48)
	}
	module := strings.TrimSpace(req.Module)
	note := strings.TrimSpace(req.Note)
	artID := strings.TrimSpace(req.ID)

	m.mu.Lock()
	defer m.mu.Unlock()

	c, createdScratch, prevActive, err := m.resolveOrCreateCaseLocked(caseID)
	if err != nil {
		return nil, err
	}
	backup := cloneCase(c)
	now := nowRFC3339()

	var saved Artifact
	if artID == "" {
		saved = Artifact{
			ID:        m.nextID("art"),
			Kind:      kind,
			Label:     label,
			Value:     value,
			Module:    module,
			Note:      note,
			Pinned:    req.Pinned,
			CreatedAt: now,
			UpdatedAt: now,
		}
		c.Artifacts = append(c.Artifacts, saved)
	} else {
		idx := -1
		for i := range c.Artifacts {
			if c.Artifacts[i].ID == artID {
				idx = i
				break
			}
		}
		if idx < 0 {
			if createdScratch {
				delete(m.cases, c.ID)
				m.activeCaseID = prevActive
			}
			return nil, fmt.Errorf("notes: artifact %q not found in case %q", artID, c.ID)
		}
		saved = c.Artifacts[idx]
		saved.Kind = kind
		saved.Label = label
		saved.Value = value
		saved.Module = module
		saved.Note = note
		saved.Pinned = req.Pinned
		saved.UpdatedAt = now
		c.Artifacts[idx] = saved
	}
	c.UpdatedAt = now

	if err := m.persistLocked(); err != nil {
		if createdScratch {
			delete(m.cases, c.ID)
			m.activeCaseID = prevActive
		} else {
			m.cases[c.ID] = backup
		}
		return nil, err
	}

	cp := saved
	return &cp, nil
}

// DeleteArtifact removes an artifact by ID from the target (or active) case.
func (m *Manager) DeleteArtifact(caseID, artifactID string) error {
	artifactID = strings.TrimSpace(artifactID)
	if artifactID == "" {
		return errors.New("notes: artifact id is required")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	c, err := m.resolveExistingCaseLocked(caseID)
	if err != nil {
		return err
	}

	idx := -1
	for i := range c.Artifacts {
		if c.Artifacts[i].ID == artifactID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("notes: artifact %q not found in case %q", artifactID, c.ID)
	}

	backup := cloneCase(c)
	c.Artifacts = append(c.Artifacts[:idx], c.Artifacts[idx+1:]...)
	c.UpdatedAt = nowRFC3339()

	if err := m.persistLocked(); err != nil {
		m.cases[c.ID] = backup
		return err
	}
	return nil
}

// Search filters notes and artifacts within a case (or active case when caseID is empty)
// by case-insensitive query text, note category / artifact kind, and module name.
func (m *Manager) Search(caseID, query, category, module string) (*SearchResult, error) {
	q := strings.ToLower(strings.TrimSpace(query))
	cat := strings.ToLower(strings.TrimSpace(category))
	mod := strings.ToLower(strings.TrimSpace(module))

	m.mu.RLock()
	defer m.mu.RUnlock()

	cid := strings.TrimSpace(caseID)
	var c *Case
	if cid == "" {
		if m.activeCaseID != "" {
			c = m.cases[m.activeCaseID]
		}
		if c == nil {
			if fallback := m.pickFallbackActiveLocked(); fallback != "" {
				c = m.cases[fallback]
			}
		}
		if c == nil {
			return &SearchResult{
				CaseID:    "",
				Notes:     []NoteEntry{},
				Artifacts: []Artifact{},
			}, nil
		}
	} else {
		var ok bool
		c, ok = m.cases[cid]
		if !ok {
			return nil, fmt.Errorf("notes: case %q not found", cid)
		}
	}

	notesOut := make([]NoteEntry, 0)
	for _, n := range c.Notes {
		if cat != "" && !strings.EqualFold(n.Category, cat) {
			continue
		}
		if mod != "" && !strings.EqualFold(n.Module, mod) {
			continue
		}
		if q != "" && !noteMatchesQuery(n, q) {
			continue
		}
		notesOut = append(notesOut, cloneNote(n))
	}
	sortNotes(notesOut)

	artsOut := make([]Artifact, 0)
	for _, a := range c.Artifacts {
		if cat != "" && !strings.EqualFold(a.Kind, cat) {
			continue
		}
		if mod != "" && !strings.EqualFold(a.Module, mod) {
			continue
		}
		if q != "" && !artifactMatchesQuery(a, q) {
			continue
		}
		artsOut = append(artsOut, a)
	}
	sortArtifacts(artsOut)

	return &SearchResult{
		CaseID:    c.ID,
		Notes:     notesOut,
		Artifacts: artsOut,
	}, nil
}

// ExportMarkdown renders a case (or active case when caseID is empty) to Markdown.
func (m *Manager) ExportMarkdown(caseID string, opts ExportOptions) (string, error) {
	m.mu.RLock()
	c, err := m.resolveExistingCaseLocked(caseID)
	var snapshot *Case
	if err == nil {
		snapshot = cloneCase(c)
	}
	m.mu.RUnlock()
	if err != nil {
		return "", err
	}
	return ExportMarkdown(snapshot, opts), nil
}

// SaveReportToFile exports a case report to outPath (or defaults to
// ~/.cap/reports/<sanitized-slug>.md when outPath is empty) using atomic writes.
// It returns the resolved output path.
func (m *Manager) SaveReportToFile(caseID string, opts ExportOptions, outPath string) (string, error) {
	m.mu.RLock()
	c, err := m.resolveExistingCaseLocked(caseID)
	var snapshot *Case
	if err == nil {
		snapshot = cloneCase(c)
	}
	m.mu.RUnlock()
	if err != nil {
		return "", err
	}

	targetPath, err := m.resolveSafeReportPath(snapshot, outPath)
	if err != nil {
		return "", err
	}

	md := ExportMarkdown(snapshot, opts)
	if err := writeFileAtomic(targetPath, []byte(md), 0o600); err != nil {
		return "", fmt.Errorf("notes: save report: %w", err)
	}
	return targetPath, nil
}

func (m *Manager) resolveSafeReportPath(c *Case, outPath string) (string, error) {
	trimmed := strings.TrimSpace(outPath)
	if trimmed == "" {
		reportDir := m.defaultReportsDir()
		slug := sanitizeSlug(c.Name)
		if slug == "" {
			slug = sanitizeSlug(c.PackageName)
		}
		if slug == "" {
			slug = sanitizeSlug(c.ID)
		}
		if slug == "" {
			slug = "re-case-report"
		}
		absPath, err := filepath.Abs(filepath.Join(reportDir, slug+".md"))
		if err != nil {
			return "", fmt.Errorf("notes: resolve default report path: %w", err)
		}
		return absPath, nil
	}

	if strings.ContainsRune(trimmed, '\x00') {
		return "", errors.New("notes: invalid report path")
	}
	if strings.HasSuffix(trimmed, "/") || strings.HasSuffix(trimmed, string(filepath.Separator)) {
		return "", errors.New("notes: report path must be a file, not a directory")
	}
	if hasDotDotSegment(trimmed) {
		return "", errors.New("notes: report path must not contain '..' traversal segments")
	}

	expanded := expandHomePath(trimmed)
	absPath, err := filepath.Abs(filepath.Clean(expanded))
	if err != nil {
		return "", fmt.Errorf("notes: resolve report path: %w", err)
	}
	if isBlockedSystemPath(absPath) {
		return "", fmt.Errorf("notes: refusing to write report to system path %q", absPath)
	}
	resolvedPath, err := resolvePathThroughSymlinks(absPath)
	if err != nil {
		return "", fmt.Errorf("notes: resolve report path symlinks: %w", err)
	}
	if isBlockedSystemPath(resolvedPath) {
		return "", fmt.Errorf("notes: refusing to write report to system path %q", resolvedPath)
	}
	if info, err := os.Stat(resolvedPath); err == nil && info.IsDir() {
		return "", fmt.Errorf("notes: report path %q is a directory", absPath)
	}
	return absPath, nil
}

func (m *Manager) defaultReportsDir() string {
	if filepath.Base(m.baseDir) == "notes" {
		return filepath.Join(filepath.Dir(m.baseDir), "reports")
	}
	return filepath.Join(m.baseDir, "reports")
}

func (m *Manager) resolveExistingCaseLocked(caseID string) (*Case, error) {
	cid := strings.TrimSpace(caseID)
	if cid == "" {
		if m.activeCaseID != "" {
			if c, ok := m.cases[m.activeCaseID]; ok {
				return c, nil
			}
		}
		if fallback := m.pickFallbackActiveLocked(); fallback != "" {
			return m.cases[fallback], nil
		}
		return nil, errors.New("notes: no active case found")
	}
	c, ok := m.cases[cid]
	if !ok {
		return nil, fmt.Errorf("notes: case %q not found", cid)
	}
	return c, nil
}

func (m *Manager) resolveOrCreateCaseLocked(caseID string) (c *Case, created bool, prevActive string, err error) {
	cid := strings.TrimSpace(caseID)
	if cid != "" {
		existing, ok := m.cases[cid]
		if !ok {
			return nil, false, m.activeCaseID, fmt.Errorf("notes: case %q not found", cid)
		}
		return existing, false, m.activeCaseID, nil
	}

	if m.activeCaseID != "" {
		if existing, ok := m.cases[m.activeCaseID]; ok {
			return existing, false, m.activeCaseID, nil
		}
	}
	if fallback := m.pickFallbackActiveLocked(); fallback != "" {
		return m.cases[fallback], false, m.activeCaseID, nil
	}

	now := nowRFC3339()
	prevActive = m.activeCaseID
	scratch := &Case{
		ID:          m.nextID("case"),
		Name:        defaultScratchTitle,
		Description: "Auto-created scratchpad for quick investigation notes and pinned artifacts.",
		Status:      CaseStatusActive,
		Steps:       DefaultAPKSteps(),
		Artifacts:   []Artifact{},
		Notes:       []NoteEntry{},
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	m.cases[scratch.ID] = scratch
	m.activeCaseID = scratch.ID
	return scratch, true, prevActive, nil
}

func (m *Manager) pickFallbackActiveLocked() string {
	if len(m.cases) == 0 {
		return ""
	}
	var best *Case
	for _, c := range m.cases {
		if best == nil {
			best = c
			continue
		}
		if c.Status != best.Status {
			if c.Status == CaseStatusActive {
				best = c
			}
			continue
		}
		if c.UpdatedAt > best.UpdatedAt || (c.UpdatedAt == best.UpdatedAt && c.ID < best.ID) {
			best = c
		}
	}
	return best.ID
}

func (m *Manager) nextID(prefix string) string {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err == nil {
		return prefix + "-" + hex.EncodeToString(buf[:])
	}
	seq := atomic.AddUint64(&m.idSeq, 1)
	return fmt.Sprintf("%s-%016x", prefix, uint64(time.Now().UnixNano())^seq)
}

func nowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339)
}

func cloneCase(c *Case) *Case {
	if c == nil {
		return nil
	}
	cp := *c
	if c.NativeLibs != nil {
		cp.NativeLibs = append([]string(nil), c.NativeLibs...)
	}
	if c.ScopedDomains != nil {
		cp.ScopedDomains = append([]string(nil), c.ScopedDomains...)
	}
	if c.GatewayRouteIDs != nil {
		cp.GatewayRouteIDs = append([]string(nil), c.GatewayRouteIDs...)
	}
	cp.Steps = make([]CaseStep, len(c.Steps))
	copy(cp.Steps, c.Steps)

	cp.Artifacts = make([]Artifact, len(c.Artifacts))
	copy(cp.Artifacts, c.Artifacts)

	cp.Notes = make([]NoteEntry, len(c.Notes))
	for i, n := range c.Notes {
		cp.Notes[i] = cloneNote(n)
	}
	return &cp
}

func cloneNote(n NoteEntry) NoteEntry {
	cp := n
	if n.Tags != nil {
		cp.Tags = append([]string(nil), n.Tags...)
	}
	return cp
}

func cleanStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if _, dup := seen[item]; dup {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func deriveTitleFromContent(content string, maxRunes int) string {
	first := ""
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(strings.TrimLeft(line, "#*- "))
		if trimmed != "" {
			first = trimmed
			break
		}
	}
	if first == "" {
		return "Untitled"
	}
	runes := []rune(first)
	if len(runes) <= maxRunes {
		return first
	}
	return string(runes[:maxRunes])
}

func noteMatchesQuery(n NoteEntry, q string) bool {
	if strings.Contains(strings.ToLower(n.Title), q) ||
		strings.Contains(strings.ToLower(n.Content), q) ||
		strings.Contains(strings.ToLower(n.Category), q) ||
		strings.Contains(strings.ToLower(n.Module), q) {
		return true
	}
	for _, tag := range n.Tags {
		if strings.Contains(strings.ToLower(tag), q) {
			return true
		}
	}
	return false
}

func artifactMatchesQuery(a Artifact, q string) bool {
	return strings.Contains(strings.ToLower(a.Label), q) ||
		strings.Contains(strings.ToLower(a.Value), q) ||
		strings.Contains(strings.ToLower(a.Kind), q) ||
		strings.Contains(strings.ToLower(a.Module), q) ||
		strings.Contains(strings.ToLower(a.Note), q)
}

func sortNotes(list []NoteEntry) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Pinned != list[j].Pinned {
			return list[i].Pinned
		}
		if list[i].UpdatedAt != list[j].UpdatedAt {
			return list[i].UpdatedAt > list[j].UpdatedAt
		}
		return list[i].ID < list[j].ID
	})
}

func sortArtifacts(list []Artifact) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Pinned != list[j].Pinned {
			return list[i].Pinned
		}
		if list[i].UpdatedAt != list[j].UpdatedAt {
			return list[i].UpdatedAt > list[j].UpdatedAt
		}
		return list[i].ID < list[j].ID
	})
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}
	cleanup = false
	return nil
}

func expandHomePath(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func hasDotDotSegment(p string) bool {
	normalized := strings.ReplaceAll(p, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func isBlockedSystemPath(absPath string) bool {
	clean := filepath.Clean(absPath)
	blocked := []string{
		"/etc", "/private/etc",
		"/System", "/bin", "/sbin",
		"/usr/bin", "/usr/sbin",
		"/dev", "/proc", "/sys",
		"/var/root", "/private/var/root",
	}
	for _, prefix := range blocked {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return true
		}
	}
	return false
}

// resolvePathThroughSymlinks resolves symlinks on absPath (or its nearest existing
// ancestor when the target file or leaf subdirectories do not exist yet).
func resolvePathThroughSymlinks(absPath string) (string, error) {
	cur := filepath.Clean(absPath)
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(absPath), nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func sanitizeSlug(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return ""
	}
	var b strings.Builder
	prevDash := false
	for _, r := range raw {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevDash = false
		case unicode.IsSpace(r) || r == '-' || r == '_' || r == '.' || r == '/':
			if b.Len() > 0 && !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
		}
		if b.Len() >= 64 {
			break
		}
	}
	return strings.Trim(b.String(), "-")
}
