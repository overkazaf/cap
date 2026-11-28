package wailsgui

import (
	"path/filepath"
	"strings"

	"github.com/overkazaf/cap/internal/notes"
)

// ==================== RE Notebook & Guided APK Cases ====================

func (a *App) ensureNotesManager() (*notes.Manager, error) {
	a.mu.Lock()
	mgr := a.notesMgr
	capDir := a.certDir
	a.mu.Unlock()

	if mgr != nil {
		return mgr, nil
	}

	baseDir := ""
	if strings.TrimSpace(capDir) != "" {
		baseDir = filepath.Join(capDir, "notes")
	}
	created, err := notes.NewManager(baseDir)
	if err != nil {
		return nil, err
	}

	a.mu.Lock()
	if a.notesMgr == nil {
		a.notesMgr = created
	}
	mgr = a.notesMgr
	a.mu.Unlock()
	return mgr, nil
}

// ListRECases returns summaries of all RE Notebook cases.
func (a *App) ListRECases() []notes.CaseSummary {
	mgr, err := a.ensureNotesManager()
	if err != nil {
		return []notes.CaseSummary{}
	}
	list := mgr.ListCases()
	if list == nil {
		return []notes.CaseSummary{}
	}
	return list
}

// GetRECase returns a full RE case by ID.
func (a *App) GetRECase(id string) (*notes.Case, error) {
	mgr, err := a.ensureNotesManager()
	if err != nil {
		return nil, err
	}
	return mgr.GetCase(id)
}

// GetActiveRECase returns the active RE case, or nil when none exist.
func (a *App) GetActiveRECase() *notes.Case {
	mgr, err := a.ensureNotesManager()
	if err != nil {
		return nil
	}
	return mgr.GetActiveCase()
}

// SetActiveRECase sets the active RE case ID.
func (a *App) SetActiveRECase(id string) error {
	mgr, err := a.ensureNotesManager()
	if err != nil {
		return err
	}
	return mgr.SetActiveCase(id)
}

// InspectAPKForCase runs pure-Go quick APK metadata inspection (SHA-256, DEX count,
// ABIs, native libraries, package name, suggested target .so).
func (a *App) InspectAPKForCase(apkPath string) (*notes.APKQuickInfo, error) {
	return notes.InspectAPKQuick(apkPath)
}

// UpsertRECase creates or updates an RE case.
func (a *App) UpsertRECase(req notes.UpsertCaseRequest) (*notes.Case, error) {
	mgr, err := a.ensureNotesManager()
	if err != nil {
		return nil, err
	}
	return mgr.UpsertCase(req)
}

// DeleteRECase removes an RE case by ID.
func (a *App) DeleteRECase(id string) error {
	mgr, err := a.ensureNotesManager()
	if err != nil {
		return err
	}
	return mgr.DeleteCase(id)
}

// ToggleRECaseStep marks a guided APK workflow step done or undone.
func (a *App) ToggleRECaseStep(caseID, stepID string, done bool) (*notes.Case, error) {
	mgr, err := a.ensureNotesManager()
	if err != nil {
		return nil, err
	}
	return mgr.ToggleStep(caseID, stepID, done)
}

// UpsertRENote creates or updates an investigation note entry inside a case
// (auto-creating a Quick Scratchpad case when caseID is empty and no cases exist).
func (a *App) UpsertRENote(caseID string, req notes.UpsertNoteRequest) (*notes.NoteEntry, error) {
	mgr, err := a.ensureNotesManager()
	if err != nil {
		return nil, err
	}
	return mgr.UpsertNote(caseID, req)
}

// DeleteRENote deletes a note entry from a case.
func (a *App) DeleteRENote(caseID, noteID string) error {
	mgr, err := a.ensureNotesManager()
	if err != nil {
		return err
	}
	return mgr.DeleteNote(caseID, noteID)
}

// UpsertREArtifact creates or updates a structured key artifact inside a case
// (auto-creating a Quick Scratchpad case when caseID is empty and no cases exist).
func (a *App) UpsertREArtifact(caseID string, req notes.UpsertArtifactRequest) (*notes.Artifact, error) {
	mgr, err := a.ensureNotesManager()
	if err != nil {
		return nil, err
	}
	return mgr.UpsertArtifact(caseID, req)
}

// DeleteREArtifact deletes an artifact from a case.
func (a *App) DeleteREArtifact(caseID, artifactID string) error {
	mgr, err := a.ensureNotesManager()
	if err != nil {
		return err
	}
	return mgr.DeleteArtifact(caseID, artifactID)
}

// SearchRENotes searches notes and artifacts within a case (or active case).
func (a *App) SearchRENotes(caseID, query, category, module string) (*notes.SearchResult, error) {
	mgr, err := a.ensureNotesManager()
	if err != nil {
		return nil, err
	}
	return mgr.Search(caseID, query, category, module)
}

// ExportRECaseMarkdown renders an RE case as a Markdown investigation report.
func (a *App) ExportRECaseMarkdown(caseID string, redactSecrets bool) (string, error) {
	mgr, err := a.ensureNotesManager()
	if err != nil {
		return "", err
	}
	return mgr.ExportMarkdown(caseID, notes.ExportOptions{
		RedactSecrets: redactSecrets,
	})
}

// SaveRECaseReportToFile saves an RE case Markdown report to outPath (or defaults
// to ~/.cap/reports/<case-slug>.md when outPath is empty) and returns the saved path.
func (a *App) SaveRECaseReportToFile(caseID string, redactSecrets bool, outPath string) (string, error) {
	mgr, err := a.ensureNotesManager()
	if err != nil {
		return "", err
	}
	return mgr.SaveReportToFile(caseID, notes.ExportOptions{
		RedactSecrets: redactSecrets,
	}, outPath)
}
