package wailsgui

import (
	"strings"

	"github.com/overkazaf/cap/internal/ai"
)

// ==================== Sidecar Briefing Distiller RPCs ====================

// DistillAISwarmBriefing synthesizes and persists a concise executive digest
// (strictly at most 5 deduplicated key conclusions) from all cumulative signals
// in the case's live or persisted RE swarm session.
func (a *App) DistillAISwarmBriefing(caseID, locale string) (*ai.SwarmExecutiveDigest, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	cleanCaseID := a.resolveAgentCaseID(caseID)
	effLocale := strings.TrimSpace(locale)
	if effLocale == "" {
		effLocale = a.GetSetting("locale")
	}
	return mgr.DistillSwarmBriefing(a.appBaseContext(), cleanCaseID, effLocale)
}

// GetAISwarmDigest loads the latest persisted sidecar briefing executive digest
// for caseID without invoking an LLM call. Returns (nil, nil) if none exists yet.
func (a *App) GetAISwarmDigest(caseID string) (*ai.SwarmExecutiveDigest, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	return mgr.GetSwarmBriefingDigest(a.resolveAgentCaseID(caseID))
}
