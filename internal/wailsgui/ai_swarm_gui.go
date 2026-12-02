package wailsgui

import (
	"strings"

	"github.com/overkazaf/cap/internal/ai"
)

// ==================== Concurrent 4-Phase Multi-Agent RE Swarm RPCs ====================

func (a *App) emitSwarmEvent(ev ai.SwarmEvent) {
	a.mu.Lock()
	events := a.events
	a.mu.Unlock()
	if events != nil {
		events.Emit(EventAISwarm, ev)
	}
}

func (a *App) hydrateSwarmRequest(req ai.SwarmRunRequest) ai.SwarmRunRequest {
	req.CaseID = a.resolveAgentCaseID(req.CaseID)
	if strings.TrimSpace(req.Locale) == "" {
		req.Locale = a.GetSetting("locale")
	}

	c := a.lookupCaseForHarness(req.CaseID)
	if c != nil {
		if strings.TrimSpace(req.CaseName) == "" {
			req.CaseName = c.Name
		}
		if strings.TrimSpace(req.TargetAPK) == "" {
			req.TargetAPK = c.TargetAPK
		}
		if strings.TrimSpace(req.PackageName) == "" {
			req.PackageName = c.PackageName
		}
		if strings.TrimSpace(req.TargetSO) == "" {
			req.TargetSO = c.TargetSO
		}
	}

	if strings.TrimSpace(req.DeviceSerial) == "" {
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
	req = a.hydrateSwarmRequest(req)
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

// ClearAISwarmSession cancels any active swarm run and deletes its persisted cache file for caseID.
func (a *App) ClearAISwarmSession(caseID string) error {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return err
	}
	return mgr.ClearSwarmSession(a.resolveAgentCaseID(caseID))
}
