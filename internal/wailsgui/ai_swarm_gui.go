package wailsgui

import (
	"errors"
	"fmt"
	"strings"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/notify"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// ==================== Concurrent 4-Phase Multi-Agent RE Swarm RPCs ====================

func (a *App) emitSwarmEvent(ev ai.SwarmEvent) {
	a.mu.Lock()
	events := a.events
	a.mu.Unlock()
	if events != nil {
		events.Emit(EventAISwarm, ev)
	}
	switch ev.Phase {
	case ai.SwarmEventCompleted:
		summary := strings.TrimSpace(ev.Message)
		if summary == "" && ev.Session != nil {
			summary = strings.TrimSpace(ev.Session.Goal)
		}
		if summary == "" {
			summary = "AI Swarm campaign completed."
		}
		a.NotifyTaskEvent(notify.TaskEvent{
			Event:     notify.EventSwarmComplete,
			Severity:  notify.SeveritySuccess,
			Title:     "AI Swarm Completed",
			Summary:   summary,
			TaskID:    ev.SessionID,
			Workspace: ev.CaseID,
			Progress:  100,
		})
	case ai.SwarmEventError:
		summary := strings.TrimSpace(ev.Message)
		if summary == "" {
			summary = "AI Swarm encountered an error."
		}
		a.NotifyTaskEvent(notify.TaskEvent{
			Event:     notify.EventSwarmError,
			Severity:  notify.SeverityError,
			Title:     "AI Swarm Error",
			Summary:   summary,
			TaskID:    ev.SessionID,
			Workspace: ev.CaseID,
		})
	case ai.SwarmEventMilestoneUpdated:
		if ev.MilestoneStatus == ai.MilestoneStatusVerified {
			done, total := 0, len(ev.Milestones)
			for _, st := range ev.Milestones {
				if st == ai.MilestoneStatusVerified {
					done++
				}
			}
			pct := 0
			if total > 0 {
				pct = (done * 100) / total
			}
			summary := strings.TrimSpace(ev.Message)
			if summary == "" {
				summary = fmt.Sprintf("Milestone %s verified (%d/%d).", ev.Milestone, done, total)
			}
			a.NotifyTaskEvent(notify.TaskEvent{
				Event:     notify.EventSwarmMilestone,
				Severity:  notify.SeverityInfo,
				Title:     fmt.Sprintf("AI Swarm Milestone: %s", ev.Milestone),
				Summary:   summary,
				TaskID:    ev.SessionID,
				Workspace: ev.CaseID,
				Progress:  pct,
				Fields: map[string]string{
					"milestone": ev.Milestone,
					"status":    ev.MilestoneStatus,
				},
			})
		}
	}
}

func (a *App) hydrateSwarmRequest(req ai.SwarmRunRequest, existing *ai.SwarmSession) ai.SwarmRunRequest {
	req.CaseID = a.resolveAgentCaseID(req.CaseID)
	if strings.TrimSpace(req.Locale) == "" {
		req.Locale = a.GetSetting("locale")
	}

	// Preserve explicit user-supplied overrides first; on resume/follow-up fall back to
	// previously swapped session materials BEFORE old cached Case values.
	req.TargetAPK = strings.TrimSpace(req.TargetAPK)
	req.PackageName = strings.TrimSpace(req.PackageName)
	req.TargetSO = strings.TrimSpace(req.TargetSO)
	req.DeviceSerial = strings.TrimSpace(req.DeviceSerial)

	if existing != nil && (req.Resume || strings.TrimSpace(req.FollowUp) != "") {
		if strings.TrimSpace(req.CaseName) == "" {
			req.CaseName = strings.TrimSpace(existing.CaseName)
		}
		if req.TargetAPK == "" {
			req.TargetAPK = strings.TrimSpace(existing.TargetAPK)
		}
		if req.PackageName == "" {
			req.PackageName = strings.TrimSpace(existing.PackageName)
		}
		if req.TargetSO == "" {
			req.TargetSO = strings.TrimSpace(existing.TargetSO)
		}
		if req.DeviceSerial == "" {
			req.DeviceSerial = strings.TrimSpace(existing.DeviceSerial)
		}
	}

	c := a.lookupCaseForHarness(req.CaseID)
	if c != nil {
		if strings.TrimSpace(req.CaseName) == "" {
			req.CaseName = c.Name
		}
		if req.TargetAPK == "" {
			req.TargetAPK = strings.TrimSpace(c.TargetAPK)
		}
		if req.PackageName == "" {
			req.PackageName = strings.TrimSpace(c.PackageName)
		}
		if req.TargetSO == "" {
			req.TargetSO = strings.TrimSpace(c.TargetSO)
		}
	}

	if req.DeviceSerial == "" {
		a.deviceMu.Lock()
		if len(a.connectedDevices) == 1 {
			for serial := range a.connectedDevices {
				req.DeviceSerial = strings.TrimSpace(serial)
			}
		}
		a.deviceMu.Unlock()
	}

	if strings.TrimSpace(req.CaseContextSummary) == "" && c != nil {
		req.CaseContextSummary = buildHarnessCaseContextSummary(c, nil, nil)
	}
	return req
}

func (a *App) makeSwarmToolProvider(toolCtx *agentToolContext) ai.SwarmToolProvider {
	allSpecs := allExpertToolSpecs()
	handler := a.makeAllExpertToolHandler(toolCtx)
	return func(role string) ([]ai.AgentToolSpec, ai.AgentToolHandler) {
		return filterToolsForRoleV2(role, allSpecs), handler
	}
}

// GetAISwarmSession returns the persisted or live active concurrent RE swarm session for caseID.
func (a *App) GetAISwarmSession(caseID string) (*ai.SwarmSession, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	return mgr.GetSwarmSession(a.resolveAgentCaseID(caseID))
}

// ListAISwarmSessions returns all cached and active concurrent RE swarm sessions sorted by UpdatedAt desc.
func (a *App) ListAISwarmSessions() ([]ai.SwarmSession, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	list, err := mgr.ListSwarmSessions()
	if err != nil {
		return nil, err
	}
	if list == nil {
		return []ai.SwarmSession{}, nil
	}
	return list, nil
}

// StartAISwarm hydrates case context and launches, resumes, or continues a 4-phase
// concurrent multi-agent RE swarm campaign, streaming live EventAISwarm ("ai:agent-swarm") updates.
func (a *App) StartAISwarm(req ai.SwarmRunRequest) (*ai.SwarmSession, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	var existing *ai.SwarmSession
	if req.Resume || strings.TrimSpace(req.FollowUp) != "" {
		if prev, pErr := mgr.GetSwarmSession(a.resolveAgentCaseID(req.CaseID)); pErr == nil && prev != nil {
			existing = prev
		}
	}
	req = a.hydrateSwarmRequest(req, existing)
	toolCtx := newAgentToolContext(ai.AgentRunRequest{
		CaseID:       req.CaseID,
		CaseName:     req.CaseName,
		TargetAPK:    req.TargetAPK,
		PackageName:  req.PackageName,
		TargetSO:     req.TargetSO,
		DeviceSerial: req.DeviceSerial,
	})
	provider := a.makeSwarmToolProvider(toolCtx)
	return mgr.RunSwarm(a.appBaseContext(), req, provider, a.emitSwarmEvent)
}

// PickAPKFile opens a native OS file picker dialog filtered to Android APK packages
// so operators can swap a 32-bit/64-bit APK mid-session without leaving the swarm UI.
func (a *App) PickAPKFile() (string, error) {
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx == nil {
		return "", errors.New("desktop file picker unavailable")
	}
	path, err := runtime.OpenFileDialog(ctx, runtime.OpenDialogOptions{
		Title: "Select Android APK",
		Filters: []runtime.FileFilter{
			{
				DisplayName: "Android Packages (*.apk, *.xapk, *.apks)",
				Pattern:     "*.apk;*.xapk;*.apks",
			},
			{
				DisplayName: "All Files (*.*)",
				Pattern:     "*.*",
			},
		},
	})
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(path), nil
}

// CancelAISwarm cancels an active concurrent RE swarm run for caseID, reporting whether one was active.
func (a *App) CancelAISwarm(caseID string) (bool, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return false, err
	}
	return mgr.CancelSwarm(a.resolveAgentCaseID(caseID)), nil
}

// SteerAISwarm injects a live mid-flight operator guidance note into the active
// (or paused) multi-agent swarm session for caseID (targeting a specific role or all lanes).
func (a *App) SteerAISwarm(caseID, role, message string) (bool, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return false, err
	}
	return mgr.SteerSwarm(a.resolveAgentCaseID(caseID), role, message), nil
}

// TriggerAISwarmReport triggers an immediate on-demand sidecar progress briefing
// for caseID (live mid-flight or persisted session) and broadcasts the resulting
// progress_report event to the frontend.
func (a *App) TriggerAISwarmReport(caseID string) (*ai.SwarmProgressReport, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	return mgr.TriggerSwarmReportStream(a.appBaseContext(), a.resolveAgentCaseID(caseID), a.emitSwarmEvent)
}

// UpdateAISwarmBlackboard validates the operator's rationale for modifying a
// Blackboard evidence entry and, only when approved, persists the revised entry
// with revision history, emits a live blackboard_updated event, and returns
// targeted downstream rerun metadata.
func (a *App) UpdateAISwarmBlackboard(req ai.BlackboardUpdateRequest) (*ai.BlackboardUpdateResult, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	req.CaseID = a.resolveAgentCaseID(req.CaseID)
	if strings.TrimSpace(req.Locale) == "" {
		req.Locale = a.GetSetting("locale")
	}
	return mgr.UpdateSwarmBlackboard(a.appBaseContext(), req, a.emitSwarmEvent)
}

// ArchiveAndVerifyAISwarm runs the 4-Dimensional Anti-Narrative-Fixation audit
// (with optional independent Devil's-Advocate LLM critique) and archives all
// swarm evidence, workspace scripts, deployment bundles, writeups, and SHA-256
// manifest into ~/.cap/cases/<safeCaseID>/.
func (a *App) ArchiveAndVerifyAISwarm(caseID string, runLLMCritic bool) (*ai.ArchiveCaseResult, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	locale := a.GetSetting("locale")
	return mgr.ArchiveAndVerifyCase(a.appBaseContext(), a.resolveAgentCaseID(caseID), runLLMCritic, locale)
}

// GetAISwarmArchive loads the persisted case archive manifest and 4D audit report
// for caseID from ~/.cap/cases/<safeCaseID>/.
func (a *App) GetAISwarmArchive(caseID string) (*ai.ArchiveCaseResult, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	return mgr.GetCaseArchive(a.resolveAgentCaseID(caseID))
}

// ClearAISwarmSession cancels any active swarm run and deletes its persisted cache file for caseID.
func (a *App) ClearAISwarmSession(caseID string) error {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return err
	}
	return mgr.ClearSwarmSession(a.resolveAgentCaseID(caseID))
}
