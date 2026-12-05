package wailsgui

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/config"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/workspace"
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// ==================== Unified Local-Directory Workspace RPCs ====================

// WorkspaceMilestones tracks the 5 canonical RE & service-reconstruction milestones.
type WorkspaceMilestones struct {
	StaticMapped    bool `json:"static_mapped"`
	DynamicCaptured bool `json:"dynamic_captured"`
	AlgoReproduced  bool `json:"algo_reproduced"`
	ParityVerified  bool `json:"parity_verified"`
	ServiceDeployed bool `json:"service_deployed"`
}

// WorkspaceSummary is the unified project summary returned to the global
// workspace switcher and multi-project progress hub.
type WorkspaceSummary struct {
	ID                 string              `json:"id"`
	Name               string              `json:"name"`
	Description        string              `json:"description,omitempty"`
	Status             string              `json:"status"`
	TargetAPK          string              `json:"target_apk,omitempty"`
	PackageName        string              `json:"package_name,omitempty"`
	TargetSO           string              `json:"target_so,omitempty"`
	WorkspaceDir       string              `json:"workspace_dir"`
	IsCustomDir        bool                `json:"is_custom_dir"`
	DirExists          bool                `json:"dir_exists"`
	ScopedDomains      []string            `json:"scoped_domains"`
	GatewayRouteIDs    []string            `json:"gateway_route_ids"`
	Active             bool                `json:"active"`
	ProgressPct        int                 `json:"progress_pct"`
	VerifiedMilestones int                 `json:"verified_milestones"`
	TotalMilestones    int                 `json:"total_milestones"`
	Milestones         WorkspaceMilestones `json:"milestones"`
	SwarmStatus        string              `json:"swarm_status"`
	PendingBlockers    int                 `json:"pending_blockers"`
	AuditScore         int                 `json:"audit_score"`
	AuditVerdict       string              `json:"audit_verdict,omitempty"`
	FixationRiskLevel  string              `json:"fixation_risk_level,omitempty"`
	TotalTokens        int                 `json:"total_tokens"`
	ScriptCount        int                 `json:"script_count"`
	ArchiveCount       int                 `json:"archive_count"`
	DeployCount        int                 `json:"deploy_count"`
	ReportCount        int                 `json:"report_count"`
	TotalFiles         int                 `json:"total_files"`
	TotalBytes         int64               `json:"total_bytes"`
	NoteCount          int                 `json:"note_count"`
	EvidenceCount      int                 `json:"evidence_count"`
	CreatedAt          string              `json:"created_at"`
	UpdatedAt          string              `json:"updated_at"`
}

// CreateWorkspaceRequest creates a new unified RE workspace and initializes its
// local directory layout (<WorkspaceDir>/{workspace.json,scripts,evidence,archive,deploy,reports}).
type CreateWorkspaceRequest struct {
	Name          string   `json:"name"`
	Description   string   `json:"description,omitempty"`
	TargetAPK     string   `json:"target_apk,omitempty"`
	PackageName   string   `json:"package_name,omitempty"`
	TargetSO      string   `json:"target_so,omitempty"`
	WorkspaceDir  string   `json:"workspace_dir,omitempty"`
	ScopedDomains []string `json:"scoped_domains,omitempty"`
}

// UpdateWorkspaceConfigRequest updates workspace metadata, scoped domains,
// and/or local folder binding with optional safe file migration.
type UpdateWorkspaceConfigRequest struct {
	CaseID        string   `json:"case_id"`
	Name          string   `json:"name,omitempty"`
	Description   string   `json:"description,omitempty"`
	WorkspaceDir  string   `json:"workspace_dir,omitempty"`
	ScopedDomains []string `json:"scoped_domains,omitempty"`
	MigrateFiles  bool     `json:"migrate_files,omitempty"`
}

// WorkspaceFileListResponse is returned by ListWorkspaceFiles.
type WorkspaceFileListResponse struct {
	WorkspaceDir string                `json:"workspace_dir"`
	Entries      []workspace.FileEntry `json:"entries"`
	Stats        workspace.DirStats    `json:"stats"`
}

// openInOSFinderFn launches the platform file manager. Replaced in tests.
var openInOSFinderFn = launchOSFileManager

func (a *App) capBaseDir() string {
	if a != nil {
		a.mu.Lock()
		dir := strings.TrimSpace(a.certDir)
		a.mu.Unlock()
		if dir != "" {
			return dir
		}
	}
	return config.DefaultDir()
}

// resolveWorkspaceDir maps caseID to its effective unified local directory,
// checking notesMgr for a custom WorkspaceDir binding before defaulting to
// <capBaseDir>/workspaces/<safeCaseID>.
func (a *App) resolveWorkspaceDir(caseID string) (string, error) {
	cleanID := strings.TrimSpace(caseID)
	if cleanID == "" {
		return "", errors.New("workspace: case_id is required")
	}

	customDir := ""
	if a != nil {
		if notesMgr, err := a.ensureNotesManager(); err == nil && notesMgr != nil {
			if c, cerr := notesMgr.GetCase(cleanID); cerr == nil && c != nil {
				customDir = strings.TrimSpace(c.WorkspaceDir)
			}
		}
	}
	return workspace.ResolveDir(a.capBaseDir(), cleanID, customDir)
}

func manifestFromCase(c *notes.Case, resolvedDir string) workspace.Manifest {
	if c == nil {
		return workspace.Manifest{WorkspaceDir: resolvedDir}
	}
	return workspace.Manifest{
		SchemaVersion:   workspace.SchemaVersion,
		CaseID:          c.ID,
		Name:            c.Name,
		TargetAPK:       c.TargetAPK,
		PackageName:     c.PackageName,
		TargetSO:        c.TargetSO,
		ScopedDomains:   c.ScopedDomains,
		GatewayRouteIDs: c.GatewayRouteIDs,
		WorkspaceDir:    resolvedDir,
		CreatedAt:       c.CreatedAt,
		UpdatedAt:       c.UpdatedAt,
	}
}

func (a *App) syncWorkspaceManifestIfExists(c *notes.Case) {
	if a == nil || c == nil {
		return
	}
	wsDir, err := workspace.ResolveDir(a.capBaseDir(), c.ID, c.WorkspaceDir)
	if err != nil {
		return
	}
	fi, statErr := os.Stat(wsDir)
	if statErr != nil || !fi.IsDir() {
		return
	}
	_ = workspace.SyncManifest(wsDir, manifestFromCase(c, wsDir))
}

func (a *App) buildWorkspaceSummary(
	c *notes.Case,
	activeCaseID string,
	swarmByCase map[string]ai.SwarmSession,
	tokensByCase map[string]int,
	aiMgr *ai.Manager,
) WorkspaceSummary {
	const totalMilestones = 5

	wsDir, _ := workspace.ResolveDir(a.capBaseDir(), c.ID, c.WorkspaceDir)
	isCustom := strings.TrimSpace(c.WorkspaceDir) != ""
	_, stats, _ := workspace.ListTree(wsDir, workspace.DefaultMaxEntries)

	scopedDomains := make([]string, len(c.ScopedDomains))
	copy(scopedDomains, c.ScopedDomains)
	routeIDs := make([]string, len(c.GatewayRouteIDs))
	copy(routeIDs, c.GatewayRouteIDs)

	ms := WorkspaceMilestones{}
	for _, step := range c.Steps {
		if !step.Done {
			continue
		}
		switch step.ID {
		case notes.StepIDStatic:
			ms.StaticMapped = true
		case notes.StepIDTrace, notes.StepIDDynamic:
			ms.DynamicCaptured = true
		case notes.StepIDEmulate:
			ms.AlgoReproduced = true
		case notes.StepIDDeliver:
			ms.ServiceDeployed = true
		}
	}
	if len(routeIDs) > 0 {
		ms.ServiceDeployed = true
	}

	swarmStatus := "idle"
	pendingBlockers := 0
	var audit *ai.FourDimAuditReport
	sessTokens := 0

	var sessPtr *ai.SwarmSession
	if swarmByCase != nil {
		if s, ok := swarmByCase[c.ID]; ok {
			sc := s
			sessPtr = &sc
		}
	} else if aiMgr != nil {
		if s, err := aiMgr.GetSwarmSession(c.ID); err == nil && s != nil {
			sessPtr = s
		}
	}

	if sessPtr != nil {
		if st := strings.TrimSpace(strings.ToLower(sessPtr.Status)); st != "" {
			swarmStatus = st
		}
		pendingBlockers = len(sessPtr.PendingQuestions)
		sessTokens = sessPtr.TotalTokens
		if sessPtr.Milestones[ai.SwarmMilestoneStaticMapped] == ai.MilestoneStatusVerified {
			ms.StaticMapped = true
		}
		if sessPtr.Milestones[ai.SwarmMilestoneDynamicCaptured] == ai.MilestoneStatusVerified {
			ms.DynamicCaptured = true
		}
		if sessPtr.Milestones[ai.SwarmMilestoneAlgoReproduced] == ai.MilestoneStatusVerified {
			ms.AlgoReproduced = true
		}
		if sessPtr.Milestones[ai.SwarmMilestoneParityVerified] == ai.MilestoneStatusVerified {
			ms.ParityVerified = true
		}
		if sessPtr.Milestones[ai.SwarmMilestoneServiceDeployed] == ai.MilestoneStatusVerified {
			ms.ServiceDeployed = true
		}
		if sessPtr.LastAudit != nil {
			audit = sessPtr.LastAudit
		}
	}

	if audit == nil && aiMgr != nil {
		if arch, err := aiMgr.GetCaseArchive(c.ID); err == nil && arch != nil && arch.Audit != nil {
			audit = arch.Audit
		}
	}

	verified := 0
	for _, done := range []bool{
		ms.StaticMapped,
		ms.DynamicCaptured,
		ms.AlgoReproduced,
		ms.ParityVerified,
		ms.ServiceDeployed,
	} {
		if done {
			verified++
		}
	}
	progressPct := (verified * 100) / totalMilestones

	totalTokens := 0
	if tokensByCase != nil {
		totalTokens = tokensByCase[c.ID]
	} else if aiMgr != nil && aiMgr.Usage() != nil {
		if sum := aiMgr.Usage().Summary(c.ID, 0); sum != nil {
			totalTokens = sum.TotalTokens
		}
	}
	if totalTokens == 0 && sessTokens > 0 {
		totalTokens = sessTokens
	}

	summary := WorkspaceSummary{
		ID:                 c.ID,
		Name:               c.Name,
		Description:        c.Description,
		Status:             c.Status,
		TargetAPK:          c.TargetAPK,
		PackageName:        c.PackageName,
		TargetSO:           c.TargetSO,
		WorkspaceDir:       wsDir,
		IsCustomDir:        isCustom,
		DirExists:          stats.Exists,
		ScopedDomains:      scopedDomains,
		GatewayRouteIDs:    routeIDs,
		Active:             c.ID == activeCaseID,
		ProgressPct:        progressPct,
		VerifiedMilestones: verified,
		TotalMilestones:    totalMilestones,
		Milestones:         ms,
		SwarmStatus:        swarmStatus,
		PendingBlockers:    pendingBlockers,
		TotalTokens:        totalTokens,
		ScriptCount:        stats.ScriptCount,
		ArchiveCount:       stats.ArchiveCount,
		DeployCount:        stats.DeployCount,
		ReportCount:        stats.ReportCount,
		TotalFiles:         stats.TotalFiles,
		TotalBytes:         stats.TotalBytes,
		NoteCount:          len(c.Notes),
		EvidenceCount:      len(c.Artifacts),
		CreatedAt:          c.CreatedAt,
		UpdatedAt:          c.UpdatedAt,
	}
	if audit != nil {
		summary.AuditScore = audit.OverallScore
		summary.AuditVerdict = audit.OverallVerdict
		summary.FixationRiskLevel = audit.FixationRiskLevel
	}
	return summary
}

// ListWorkspaces returns unified summaries for all RE workspaces ordered with
// active/recently updated workspaces first.
func (a *App) ListWorkspaces() ([]WorkspaceSummary, error) {
	notesMgr, err := a.ensureNotesManager()
	if err != nil {
		return nil, err
	}
	caseSummaries := notesMgr.ListCases()
	activeCaseID := ""
	if active := notesMgr.GetActiveCase(); active != nil {
		activeCaseID = active.ID
	}

	aiMgr, _ := a.ensureAIManager()
	swarmByCase := make(map[string]ai.SwarmSession)
	tokensByCase := make(map[string]int)
	if aiMgr != nil {
		if sessions, serr := aiMgr.ListSwarmSessions(); serr == nil {
			for _, sess := range sessions {
				if strings.TrimSpace(sess.CaseID) != "" {
					swarmByCase[sess.CaseID] = sess
				}
			}
		}
		if u := aiMgr.Usage(); u != nil {
			if sum := u.Summary("", 0); sum != nil {
				for _, b := range sum.ByCase {
					tokensByCase[b.Key] = b.TotalTokens
				}
			}
		}
	}

	out := make([]WorkspaceSummary, 0, len(caseSummaries))
	for _, cs := range caseSummaries {
		c, cerr := notesMgr.GetCase(cs.ID)
		if cerr != nil || c == nil {
			continue
		}
		out = append(out, a.buildWorkspaceSummary(c, activeCaseID, swarmByCase, tokensByCase, aiMgr))
	}
	return out, nil
}

// GetWorkspaceSummary returns the unified summary for a single workspace (or
// the active workspace when caseID is empty).
func (a *App) GetWorkspaceSummary(caseID string) (*WorkspaceSummary, error) {
	notesMgr, err := a.ensureNotesManager()
	if err != nil {
		return nil, err
	}
	cleanID := strings.TrimSpace(caseID)
	var c *notes.Case
	if cleanID == "" {
		c = notesMgr.GetActiveCase()
		if c == nil {
			return nil, errors.New("workspace: no active workspace found")
		}
	} else {
		c, err = notesMgr.GetCase(cleanID)
		if err != nil {
			return nil, err
		}
	}

	activeCaseID := ""
	if active := notesMgr.GetActiveCase(); active != nil {
		activeCaseID = active.ID
	}
	aiMgr, _ := a.ensureAIManager()
	summary := a.buildWorkspaceSummary(c, activeCaseID, nil, nil, aiMgr)
	return &summary, nil
}

// CreateWorkspace creates a new RE Case, initializes its unified local
// directory layout, sets it as the active workspace, and returns its summary.
func (a *App) CreateWorkspace(req CreateWorkspaceRequest) (*WorkspaceSummary, error) {
	notesMgr, err := a.ensureNotesManager()
	if err != nil {
		return nil, err
	}

	customDir := strings.TrimSpace(req.WorkspaceDir)
	if customDir != "" {
		validated, verr := workspace.ValidateCustomDir(customDir)
		if verr != nil {
			return nil, verr
		}
		customDir = validated
	}

	domains := workspace.NormalizeDomains(req.ScopedDomains)
	targetDomain := ""
	if len(domains) > 0 {
		targetDomain = domains[0]
	}

	created, err := notesMgr.UpsertCase(notes.UpsertCaseRequest{
		Name:          strings.TrimSpace(req.Name),
		Description:   strings.TrimSpace(req.Description),
		TargetAPK:     strings.TrimSpace(req.TargetAPK),
		PackageName:   strings.TrimSpace(req.PackageName),
		TargetSO:      strings.TrimSpace(req.TargetSO),
		TargetDomain:  targetDomain,
		WorkspaceDir:  customDir,
		ScopedDomains: domains,
	})
	if err != nil {
		return nil, err
	}

	wsDir, err := workspace.ResolveDir(a.capBaseDir(), created.ID, created.WorkspaceDir)
	if err != nil {
		_ = notesMgr.DeleteCase(created.ID)
		return nil, err
	}
	if err := workspace.InitDir(wsDir, manifestFromCase(created, wsDir)); err != nil {
		_ = notesMgr.DeleteCase(created.ID)
		return nil, err
	}
	if err := notesMgr.SetActiveCase(created.ID); err != nil {
		return nil, err
	}

	aiMgr, _ := a.ensureAIManager()
	summary := a.buildWorkspaceSummary(created, created.ID, nil, nil, aiMgr)
	return &summary, nil
}

// SwitchWorkspace activates caseID as the current RE workspace and syncs its
// workspace.json manifest if its local directory exists.
func (a *App) SwitchWorkspace(caseID string) (*WorkspaceSummary, error) {
	notesMgr, err := a.ensureNotesManager()
	if err != nil {
		return nil, err
	}
	cleanID := strings.TrimSpace(caseID)
	if cleanID == "" {
		return nil, errors.New("workspace: case_id is required")
	}
	if err := notesMgr.SetActiveCase(cleanID); err != nil {
		return nil, err
	}
	c, err := notesMgr.GetCase(cleanID)
	if err != nil {
		return nil, err
	}
	a.syncWorkspaceManifestIfExists(c)

	aiMgr, _ := a.ensureAIManager()
	summary := a.buildWorkspaceSummary(c, cleanID, nil, nil, aiMgr)
	return &summary, nil
}

// UpdateWorkspaceConfig updates workspace metadata, scoped domains, and local
// directory binding, optionally migrating files into the newly bound folder.
func (a *App) UpdateWorkspaceConfig(req UpdateWorkspaceConfigRequest) (*WorkspaceSummary, error) {
	notesMgr, err := a.ensureNotesManager()
	if err != nil {
		return nil, err
	}
	caseID := strings.TrimSpace(req.CaseID)
	if caseID == "" {
		return nil, errors.New("workspace: case_id is required")
	}
	existing, err := notesMgr.GetCase(caseID)
	if err != nil {
		return nil, err
	}

	oldDir, err := workspace.ResolveDir(a.capBaseDir(), existing.ID, existing.WorkspaceDir)
	if err != nil {
		return nil, err
	}

	newCustomDir := strings.TrimSpace(req.WorkspaceDir)
	if newCustomDir != "" {
		validated, verr := workspace.ValidateCustomDir(newCustomDir)
		if verr != nil {
			return nil, verr
		}
		newCustomDir = validated
	}
	newDir, err := workspace.ResolveDir(a.capBaseDir(), existing.ID, newCustomDir)
	if err != nil {
		return nil, err
	}

	updatedName := strings.TrimSpace(req.Name)
	if updatedName == "" {
		updatedName = existing.Name
	}
	updatedDesc := strings.TrimSpace(req.Description)

	// Update name/description while preserving all APK/native metadata.
	if updatedName != existing.Name || updatedDesc != existing.Description {
		existing, err = notesMgr.UpsertCase(notes.UpsertCaseRequest{
			ID:           existing.ID,
			Name:         updatedName,
			Description:  updatedDesc,
			TargetAPK:    existing.TargetAPK,
			PackageName:  existing.PackageName,
			TargetSO:     existing.TargetSO,
			TargetDomain: existing.TargetDomain,
			APKSHA256:    existing.APKSHA256,
			APKSizeBytes: existing.APKSizeBytes,
			NativeLibs:   existing.NativeLibs,
			Status:       existing.Status,
		})
		if err != nil {
			return nil, err
		}
	}

	updated, err := notesMgr.UpdateCaseWorkspace(existing.ID, newCustomDir, req.ScopedDomains)
	if err != nil {
		return nil, err
	}

	if req.MigrateFiles && !pathsEqualClean(oldDir, newDir) {
		if err := workspace.InitDir(newDir, manifestFromCase(updated, newDir)); err != nil {
			return nil, err
		}
		if _, merr := workspace.MigrateFiles(oldDir, newDir); merr != nil {
			return nil, merr
		}
		_ = workspace.SyncManifest(newDir, manifestFromCase(updated, newDir))
	} else {
		if err := workspace.SyncManifest(newDir, manifestFromCase(updated, newDir)); err != nil {
			return nil, err
		}
	}

	activeCaseID := ""
	if active := notesMgr.GetActiveCase(); active != nil {
		activeCaseID = active.ID
	}
	aiMgr, _ := a.ensureAIManager()
	summary := a.buildWorkspaceSummary(updated, activeCaseID, nil, nil, aiMgr)
	return &summary, nil
}

// DeleteWorkspace removes the RE Case from CAP. When deleteFiles is true, it
// ONLY removes CAP's internal default directory (<capDir>/workspaces/<safeCaseID>);
// custom user directories bound via WorkspaceDir are NEVER deleted.
func (a *App) DeleteWorkspace(caseID string, deleteFiles bool) error {
	notesMgr, err := a.ensureNotesManager()
	if err != nil {
		return err
	}
	cleanID := strings.TrimSpace(caseID)
	if cleanID == "" {
		return errors.New("workspace: case_id is required")
	}
	existing, err := notesMgr.GetCase(cleanID)
	if err != nil {
		return err
	}

	isCustomDir := strings.TrimSpace(existing.WorkspaceDir) != ""
	var defaultDirToRemove string
	if deleteFiles && !isCustomDir {
		if resolved, rerr := workspace.ResolveDir(a.capBaseDir(), existing.ID, ""); rerr == nil {
			defaultDirToRemove = resolved
		}
	}

	if err := notesMgr.DeleteCase(cleanID); err != nil {
		return err
	}

	if deleteFiles && !isCustomDir && defaultDirToRemove != "" {
		baseWS, berr := filepath.Abs(filepath.Clean(filepath.Join(a.capBaseDir(), "workspaces")))
		targetAbs, terr := filepath.Abs(filepath.Clean(defaultDirToRemove))
		if berr == nil && terr == nil && ensureStrictSubpath(baseWS, targetAbs) == nil {
			if fi, lerr := os.Lstat(targetAbs); lerr == nil && fi.Mode()&os.ModeSymlink == 0 && fi.IsDir() {
				_ = os.RemoveAll(targetAbs)
			}
		}
	}
	return nil
}

// PickWorkspaceDirectory opens a native OS directory picker dialog so users can
// bind a workspace directly to an existing or newly created local folder.
func (a *App) PickWorkspaceDirectory() (string, error) {
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx == nil {
		return "", errors.New("desktop directory picker unavailable")
	}
	selected, err := wailsruntime.OpenDirectoryDialog(ctx, wailsruntime.OpenDialogOptions{
		Title:                "Select Workspace Directory",
		CanCreateDirectories: true,
	})
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(selected), nil
}

// ListWorkspaceFiles returns the confined file tree and directory stats for caseID.
func (a *App) ListWorkspaceFiles(caseID string) (*WorkspaceFileListResponse, error) {
	wsDir, err := a.resolveWorkspaceDir(caseID)
	if err != nil {
		return nil, err
	}
	entries, stats, err := workspace.ListTree(wsDir, workspace.DefaultMaxEntries)
	if err != nil {
		return nil, err
	}
	if entries == nil {
		entries = []workspace.FileEntry{}
	}
	return &WorkspaceFileListResponse{
		WorkspaceDir: wsDir,
		Entries:      entries,
		Stats:        stats,
	}, nil
}

// ReadWorkspaceFile safely reads a confined file inside caseID's local workspace.
func (a *App) ReadWorkspaceFile(caseID, relPath string) (*workspace.FileContent, error) {
	wsDir, err := a.resolveWorkspaceDir(caseID)
	if err != nil {
		return nil, err
	}
	return workspace.ReadFile(wsDir, relPath, workspace.DefaultReadMaxBytes)
}

// OpenWorkspaceInFinder opens caseID's workspace root or reveals a strictly
// confined relative file path in the host OS file manager.
func (a *App) OpenWorkspaceInFinder(caseID, relPath string) error {
	wsDir, err := a.resolveWorkspaceDir(caseID)
	if err != nil {
		return err
	}
	fi, statErr := os.Stat(wsDir)
	if statErr != nil {
		return fmt.Errorf("workspace directory unavailable: %w", statErr)
	}
	if !fi.IsDir() {
		return fmt.Errorf("workspace path %q is not a directory", wsDir)
	}
	realRoot, err := filepath.EvalSymlinks(wsDir)
	if err != nil {
		return fmt.Errorf("resolve workspace root: %w", err)
	}

	target := realRoot
	revealFile := false
	cleanRel := strings.TrimSpace(relPath)
	if cleanRel != "" {
		for _, r := range cleanRel {
			if r < 0x20 || r == 0x7f {
				return errors.New("workspace: relative path must not contain control characters")
			}
		}
		normRel := strings.ReplaceAll(cleanRel, "\\", "/")
		if strings.HasPrefix(normRel, "/") || filepath.IsAbs(cleanRel) {
			return fmt.Errorf("workspace: path %q must be relative", relPath)
		}
		for _, seg := range strings.Split(normRel, "/") {
			if seg == ".." {
				return fmt.Errorf("workspace: path %q must not contain traversal segments", relPath)
			}
		}
		candidate := filepath.Clean(filepath.Join(realRoot, filepath.FromSlash(normRel)))
		if err := ensureStrictSubpath(realRoot, candidate); err != nil {
			return err
		}
		tfi, lerr := os.Lstat(candidate)
		if lerr != nil {
			return fmt.Errorf("workspace: stat target %q: %w", cleanRel, lerr)
		}
		if tfi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("workspace: refusing to open symlink %q", cleanRel)
		}
		realTarget, rerr := filepath.EvalSymlinks(candidate)
		if rerr != nil {
			return fmt.Errorf("workspace: resolve target %q: %w", cleanRel, rerr)
		}
		if err := ensureStrictSubpath(realRoot, realTarget); err != nil {
			return err
		}
		target = realTarget
		revealFile = !tfi.IsDir()
	}

	return openInOSFinderFn(target, revealFile)
}

func launchOSFileManager(target string, revealFile bool) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		if revealFile {
			cmd = exec.Command("open", "-R", target)
		} else {
			cmd = exec.Command("open", target)
		}
	case "windows":
		if revealFile {
			cmd = exec.Command("explorer", "/select,"+target)
		} else {
			cmd = exec.Command("explorer", target)
		}
	default:
		dir := target
		if revealFile {
			dir = filepath.Dir(target)
		}
		cmd = exec.Command("xdg-open", dir)
	}
	return cmd.Start()
}

func pathsEqualClean(a, b string) bool {
	ca, cb := filepath.Clean(strings.TrimSpace(a)), filepath.Clean(strings.TrimSpace(b))
	if ca == "" || cb == "" {
		return false
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		if strings.EqualFold(ca, cb) {
			return true
		}
	} else if ca == cb {
		return true
	}
	ra, ea := filepath.EvalSymlinks(ca)
	rb, eb := filepath.EvalSymlinks(cb)
	if ea == nil && eb == nil {
		if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
			return strings.EqualFold(ra, rb)
		}
		return ra == rb
	}
	return false
}
