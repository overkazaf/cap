package wailsgui

import (
	"context"
	"errors"
	"fmt"
	goruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/notify"
	"github.com/overkazaf/cap/internal/pkgvault"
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

	if !req.UnbindStaleTarget && existing != nil && (req.Resume || strings.TrimSpace(req.FollowUp) != "" || len(req.TargetRoles) > 0 || req.CuratedContext != nil) {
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
	if c != nil && !req.UnbindStaleTarget {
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

	if strings.TrimSpace(req.CaseContextSummary) == "" && c != nil && !req.UnbindStaleTarget {
		req.CaseContextSummary = buildHarnessCaseContextSummary(c, nil, nil)
	}
	return req
}

func (a *App) makeSwarmToolProvider(toolCtx *agentToolContext) ai.SwarmToolProvider {
	return a.makeSwarmToolProviderWithPolicy(toolCtx, nil)
}

func (a *App) makeSwarmToolProviderWithPolicy(toolCtx *agentToolContext, policy *ai.SwarmIntelPolicy) ai.SwarmToolProvider {
	allSpecs := allExpertToolSpecs()
	intelSpecs := intelExpertToolSpecs()
	baseHandler := a.makeAllExpertToolHandler(toolCtx)
	var normPolicy *ai.SwarmIntelPolicy
	if policy != nil {
		normPolicy = policy.Clone().Normalize()
	}

	return func(role string) ([]ai.AgentToolSpec, ai.AgentToolHandler) {
		roleSpecs := filterToolsForRoleV2(role, allSpecs)
		roleEnabled := normPolicy != nil && normPolicy.IsRoleEnabled(role)
		if roleEnabled {
			roleSpecs = append(roleSpecs, intelSpecs...)
		}
		allowedSources := normPolicy.SourcesForRole(role)
		maxPerSrcCap := 0
		if normPolicy != nil {
			maxPerSrcCap = normPolicy.MaxPerSource
		}

		roleHandler := func(ctx context.Context, call ai.AgentToolCall) (string, error) {
			if ctx == nil {
				ctx = context.Background()
			}
			toolName := strings.TrimSpace(call.Tool)
			if toolName == "intel_search" || toolName == "intel_fetch" {
				if !roleEnabled {
					return "", fmt.Errorf("external intel tool %q is disabled for role %q by intel policy", toolName, role)
				}
				args := call.Args
				if args == nil {
					args = map[string]any{}
				}
				if toolName == "intel_search" {
					return a.toolIntelSearch(ctx, args, allowedSources, maxPerSrcCap)
				}
				return a.toolIntelFetch(ctx, args)
			}
			return baseHandler(ctx, call)
		}
		return roleSpecs, roleHandler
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

// GetAISwarmStageDossier returns the structured process steps, categorized
// evidence, verified on-disk artifacts, credibility assessment, and curated
// context handoff metadata for a specialist stage in caseID.
func (a *App) GetAISwarmStageDossier(caseID, role string) (*ai.SwarmStageDossier, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	resolvedCaseID := a.resolveAgentCaseID(caseID)
	sess, err := mgr.GetSwarmSession(resolvedCaseID)
	if err != nil {
		return nil, err
	}
	caseObj := a.lookupCaseForHarness(resolvedCaseID)
	wsDir := ""
	if resolvedCaseID != "" {
		if dir, wsErr := a.resolveWorkspaceDir(resolvedCaseID); wsErr == nil {
			wsDir = strings.TrimSpace(dir)
		}
	}
	return ai.BuildSwarmStageDossier(sess, caseObj, wsDir, role), nil
}

// PreviewStageArtifact safely previews up to 64 KiB of an allowlisted on-disk
// stage artifact for the Stage Dossier & Context Handoff Drawer (with secret
// redaction for text files and safe magic/size/sha256 summaries for binaries).
func (a *App) PreviewStageArtifact(caseID, artifactPath string) (*ai.SwarmArtifactPreview, error) {
	resolvedCaseID := a.resolveAgentCaseID(caseID)
	var sess *ai.SwarmSession
	if mgr, err := a.ensureAIManager(); err == nil && mgr != nil {
		if loaded, sErr := mgr.GetSwarmSession(resolvedCaseID); sErr == nil {
			sess = loaded
		}
	}
	caseObj := a.lookupCaseForHarness(resolvedCaseID)
	wsDir := ""
	if resolvedCaseID != "" {
		if dir, wsErr := a.resolveWorkspaceDir(resolvedCaseID); wsErr == nil {
			wsDir = strings.TrimSpace(dir)
		}
	}
	return ai.PreviewSwarmStageArtifact(sess, caseObj, wsDir, artifactPath), nil
}

// StartAISwarm validates request/provider/workspace synchronously, guards
// duplicate concurrent runs for the same case, launches RunSwarm in a managed
// goroutine streaming live EventAISwarm ("ai:agent-swarm") updates, and
// returns immediately with the initialized running SwarmSession snapshot so
// frontend UI controls never block.
func (a *App) StartAISwarm(req ai.SwarmRunRequest) (*ai.SwarmSession, error) {
	if len(req.ContextImages) > 0 {
		sanitizedImages, imgErr := ai.SanitizeImageAttachments(req.ContextImages)
		if imgErr != nil {
			return nil, fmt.Errorf("invalid context_images: %w", imgErr)
		}
		req.ContextImages = sanitizedImages
	}
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}

	var staleCaseName, staleTargetAPK, stalePackageName, staleTargetSO string
	if req.UnbindStaleTarget || req.CreateFreshCase {
		if oldCase := a.lookupCurrentBoundCase(req.CaseID); oldCase != nil {
			staleCaseName = strings.TrimSpace(oldCase.Name)
			staleTargetAPK = strings.TrimSpace(oldCase.TargetAPK)
			stalePackageName = strings.TrimSpace(oldCase.PackageName)
			staleTargetSO = strings.TrimSpace(oldCase.TargetSO)
		}
	}

	req.TargetPlatform = strings.ToLower(strings.TrimSpace(req.TargetPlatform))
	req.PackageID = strings.TrimSpace(req.PackageID)
	req.TargetPath = strings.TrimSpace(req.TargetPath)
	req.TargetAPK = strings.TrimSpace(req.TargetAPK)
	req.PackageName = strings.TrimSpace(req.PackageName)
	req.TargetSO = strings.TrimSpace(req.TargetSO)

	var vaultItem *pkgvault.PackageItem
	if req.PackageID != "" {
		if pkgVaultMgr, pvErr := a.ensurePkgVault(); pvErr == nil && pkgVaultMgr != nil {
			if item, getErr := pkgVaultMgr.Get(req.PackageID); getErr == nil && item != nil {
				vaultItem = item
				if req.TargetPath == "" {
					req.TargetPath = strings.TrimSpace(item.FilePath)
				}
				if req.TargetPlatform == "" {
					req.TargetPlatform = strings.ToLower(strings.TrimSpace(item.Platform))
				}
				if req.PackageName == "" {
					req.PackageName = firstNonEmpty(strings.TrimSpace(item.PackageName), strings.TrimSpace(item.Name))
				}
				if req.TargetAPK == "" && isAndroidPackageExt(req.TargetPath) {
					req.TargetAPK = req.TargetPath
				}
			}
		}
	}

	if req.UnbindStaleTarget {
		if vaultItem != nil {
			if !isVerifiedReplacementPath(vaultItem.FilePath, staleTargetAPK) {
				vaultItem = nil
				req.PackageID = ""
				req.TargetPath = ""
				req.TargetAPK = ""
			}
		} else {
			req.PackageID = ""
			if req.TargetPath != "" && !isVerifiedReplacementPath(req.TargetPath, staleTargetAPK) {
				req.TargetPath = ""
			}
			if req.TargetAPK != "" && !isVerifiedReplacementPath(req.TargetAPK, staleTargetAPK) {
				req.TargetAPK = ""
			}
		}
		if req.TargetPath == "" && req.TargetAPK == "" && vaultItem == nil {
			if strings.EqualFold(strings.TrimSpace(req.CaseName), staleCaseName) {
				req.CaseName = ""
			}
			if strings.EqualFold(req.PackageName, stalePackageName) {
				req.PackageName = ""
			}
			if strings.EqualFold(req.TargetSO, staleTargetSO) {
				req.TargetSO = ""
			}
		}
	}

	if req.TargetAPK == "" && req.TargetPath != "" && isAndroidPackageExt(req.TargetPath) && (req.TargetPlatform == "" || req.TargetPlatform == "android") {
		req.TargetAPK = req.TargetPath
	}

	if req.TargetAPK != "" && (req.PackageName == "" || req.TargetSO == "") {
		if info, inspErr := notes.InspectAPKQuick(req.TargetAPK); inspErr == nil && info != nil {
			if req.PackageName == "" {
				req.PackageName = strings.TrimSpace(info.PackageName)
			}
			if req.TargetSO == "" {
				req.TargetSO = strings.TrimSpace(info.SuggestedSO)
			}
		}
	}

	if req.CreateFreshCase {
		created, cErr := a.createFreshCaseForLaunch(
			req.FreshCaseName,
			req.CaseName,
			req.Goal,
			req.TargetAPK,
			req.PackageName,
			req.TargetSO,
			"AI Swarm Reverse Engineering campaign",
		)
		if cErr != nil {
			return nil, fmt.Errorf("create fresh case: %w", cErr)
		}
		req.CaseID = strings.TrimSpace(created.ID)
		req.CaseName = strings.TrimSpace(created.Name)
		req.Resume = false
		// The fresh case already holds only clean/verified target bindings.
		req.CreateFreshCase = false
		req.UnbindStaleTarget = false
	}

	if targetSummary := formatOneShotTargetContext(req.TargetPlatform, req.PackageID, req.TargetPath, vaultItem); targetSummary != "" {
		existingSummary := strings.TrimSpace(req.CaseContextSummary)
		if existingSummary == "" {
			req.CaseContextSummary = targetSummary
		} else if !strings.Contains(existingSummary, targetSummary) {
			req.CaseContextSummary = targetSummary + "\n\n" + existingSummary
		}
	}

	var existing *ai.SwarmSession
	isPreFlightIntelCurated := req.CuratedContext != nil &&
		strings.EqualFold(strings.TrimSpace(req.CuratedContext.SourceRole), "external_intel") &&
		!req.Resume && strings.TrimSpace(req.FollowUp) == ""
	if !req.UnbindStaleTarget && (req.Resume || strings.TrimSpace(req.FollowUp) != "" || len(req.TargetRoles) > 0 || (req.CuratedContext != nil && !isPreFlightIntelCurated)) {
		if prev, pErr := mgr.GetSwarmSession(a.resolveAgentCaseID(req.CaseID)); pErr == nil && prev != nil {
			existing = prev
		}
	}
	req = a.hydrateSwarmRequest(req, existing)
	caseID := strings.TrimSpace(req.CaseID)

	// Guard duplicate concurrent launches for the same case before spawning.
	done := make(chan struct{})
	a.swarmRunMu.Lock()
	if a.swarmRuns == nil {
		a.swarmRuns = make(map[string]chan struct{})
	}
	if _, alreadyRunning := a.swarmRuns[caseID]; alreadyRunning {
		a.swarmRunMu.Unlock()
		return nil, fmt.Errorf("swarm is already running for case %q", caseID)
	}
	a.swarmRuns[caseID] = done
	a.swarmRunMu.Unlock()

	toolCtx := newAgentToolContext(ai.AgentRunRequest{
		CaseID:       req.CaseID,
		CaseName:     req.CaseName,
		TargetAPK:    req.TargetAPK,
		PackageName:  req.PackageName,
		TargetSO:     req.TargetSO,
		DeviceSerial: req.DeviceSerial,
	})
	effectivePolicy := ai.ResolveEffectiveSwarmIntelPolicy(req, existing)
	provider := a.makeSwarmToolProviderWithPolicy(toolCtx, effectivePolicy)

	startedCh := make(chan *ai.SwarmSession, 1)
	earlyErrCh := make(chan error, 1)
	var startOnce sync.Once
	var sawTerminal atomic.Bool

	wrappedEmit := func(ev ai.SwarmEvent) {
		switch ev.Phase {
		case ai.SwarmEventStarted:
			startOnce.Do(func() {
				var snap *ai.SwarmSession
				if ev.Session != nil {
					snap = ev.Session.Clone()
				}
				startedCh <- snap
			})
		case ai.SwarmEventCompleted, ai.SwarmEventError, ai.SwarmEventCancelled:
			sawTerminal.Store(true)
		}
		a.emitSwarmEvent(ev)
	}

	baseCtx := a.appBaseContext()
	go func() {
		defer func() {
			a.swarmRunMu.Lock()
			if a.swarmRuns[caseID] == done {
				delete(a.swarmRuns, caseID)
			}
			a.swarmRunMu.Unlock()
			close(done)
		}()

		sess, runErr := mgr.RunSwarm(baseCtx, req, provider, wrappedEmit)
		if runErr != nil {
			sentEarly := false
			startOnce.Do(func() {
				earlyErrCh <- runErr
				sentEarly = true
			})
			if !sentEarly && !sawTerminal.Load() {
				a.emitSwarmEvent(ai.SwarmEvent{
					CaseID:    caseID,
					Phase:     ai.SwarmEventError,
					Message:   runErr.Error(),
					Session:   sess,
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				})
			}
			return
		}
		startOnce.Do(func() {
			var snap *ai.SwarmSession
			if sess != nil {
				snap = sess.Clone()
			}
			startedCh <- snap
		})
	}()

	select {
	case snap := <-startedCh:
		return snap, nil
	case earlyErr := <-earlyErrCh:
		return nil, earlyErr
	case <-baseCtx.Done():
		return nil, baseCtx.Err()
	}
}

func (a *App) waitAISwarm(caseID string, timeout time.Duration) bool {
	resolved := a.resolveAgentCaseID(caseID)
	a.swarmRunMu.Lock()
	done := a.swarmRuns[resolved]
	a.swarmRunMu.Unlock()
	if done == nil {
		return true
	}
	if timeout <= 0 {
		<-done
		return true
	}
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

func (a *App) waitAllAISwarms(timeout time.Duration) {
	a.swarmRunMu.Lock()
	chans := make([]chan struct{}, 0, len(a.swarmRuns))
	for _, ch := range a.swarmRuns {
		chans = append(chans, ch)
	}
	a.swarmRunMu.Unlock()
	if len(chans) == 0 {
		return
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for _, ch := range chans {
		select {
		case <-ch:
		case <-deadline.C:
			return
		}
	}
}

// apkFileDialogFilters builds native OpenFileDialog filters for Android APK
// selection. On macOS, omit "*.*" because Wails v2 strips "*." and passes "*"
// to [UTType typeWithFilenameExtension:@"*"], producing a bogus dynamic UTI.
func apkFileDialogFilters(goos string) []runtime.FileFilter {
	filters := []runtime.FileFilter{
		{
			DisplayName: "Android Packages (*.apk, *.xapk, *.apks)",
			Pattern:     "*.apk;*.xapk;*.apks",
		},
	}
	if goos != "darwin" {
		filters = append(filters, runtime.FileFilter{
			DisplayName: "All Files (*.*)",
			Pattern:     "*.*",
		})
	}
	return filters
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
		Title:   "Select Android APK",
		Filters: apkFileDialogFilters(goruntime.GOOS),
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

// CancelAISwarmRole cancels a single specialist role lane inside an active concurrent
// RE swarm run for caseID without interrupting sibling lanes or overall synthesis.
func (a *App) CancelAISwarmRole(caseID, role string) (bool, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return false, err
	}
	return mgr.CancelRole(a.resolveAgentCaseID(caseID), role), nil
}

// PlanAISwarmTasks decomposes a high-level operator mission into per-module specialist
// tasks, auto-hydrating Case metadata, connected device serial, and any persisted
// Breakthrough Dossier evidence so the task split is grounded in real captured packets.
func (a *App) PlanAISwarmTasks(req ai.SwarmTaskPlanRequest) (*ai.SwarmTaskPlanResult, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	req = a.hydrateSwarmTaskPlanRequest(req)
	return mgr.PlanSwarmTasks(a.appBaseContext(), req)
}

func (a *App) hydrateSwarmTaskPlanRequest(req ai.SwarmTaskPlanRequest) ai.SwarmTaskPlanRequest {
	req.CaseID = a.resolveAgentCaseID(req.CaseID)
	if strings.TrimSpace(req.Locale) == "" {
		req.Locale = a.GetSetting("locale")
	}
	req.Goal = strings.TrimSpace(req.Goal)
	req.TargetPlatform = strings.TrimSpace(req.TargetPlatform)
	req.TargetAPK = strings.TrimSpace(req.TargetAPK)
	req.PackageName = strings.TrimSpace(req.PackageName)
	req.DeviceSerial = strings.TrimSpace(req.DeviceSerial)

	c := a.lookupCaseForHarness(req.CaseID)
	if c != nil {
		if req.TargetAPK == "" {
			req.TargetAPK = strings.TrimSpace(c.TargetAPK)
		}
		if req.PackageName == "" {
			req.PackageName = strings.TrimSpace(c.PackageName)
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

	var dossier *BreakthroughDossier
	if d, err := a.GetActiveBreakthroughDossier(req.CaseID); err == nil && d != nil {
		dossier = d
		if req.TargetPlatform == "" && strings.TrimSpace(d.TargetPlatform) != "" {
			req.TargetPlatform = strings.TrimSpace(d.TargetPlatform)
		}
		if req.Goal == "" {
			if g := strings.TrimSpace(d.Goal); g != "" {
				req.Goal = g
			} else if sp := strings.TrimSpace(d.SwarmGoalPrompt); sp != "" {
				req.Goal = sp
			}
		}
	}

	var ctxParts []string
	if existingCtx := strings.TrimSpace(req.CaseContextSummary); existingCtx != "" {
		ctxParts = append(ctxParts, existingCtx)
	} else if c != nil {
		if caseSummary := strings.TrimSpace(buildHarnessCaseContextSummary(c, nil, nil)); caseSummary != "" {
			ctxParts = append(ctxParts, caseSummary)
		}
	}
	if dossier != nil {
		if dossierSummary := formatBreakthroughDossierForSwarmPlanner(dossier); dossierSummary != "" {
			ctxParts = append(ctxParts, dossierSummary)
		}
	}
	if len(ctxParts) > 0 {
		req.CaseContextSummary = strings.Join(ctxParts, "\n\n")
	}
	return req
}

func formatBreakthroughDossierForSwarmPlanner(d *BreakthroughDossier) string {
	if d == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("## Active Breakthrough Dossier Evidence\n")
	if strings.TrimSpace(d.Method) != "" || strings.TrimSpace(d.URL) != "" {
		fmt.Fprintf(&b, "- Target Endpoint: %s %s (HTTP %d)\n", strings.TrimSpace(d.Method), strings.TrimSpace(d.URL), d.Status)
	}
	if strings.TrimSpace(d.TargetPlatform) != "" {
		fmt.Fprintf(&b, "- Target Platform: %s\n", strings.TrimSpace(d.TargetPlatform))
	}
	if strings.TrimSpace(d.BusinessSummary) != "" {
		fmt.Fprintf(&b, "- Business Summary: %s\n", strings.TrimSpace(d.BusinessSummary))
	}
	if len(d.Params) > 0 {
		b.WriteString("- Key Request Parameters:\n")
		limit := len(d.Params)
		if limit > 12 {
			limit = 12
		}
		for _, p := range d.Params[:limit] {
			line := fmt.Sprintf("  - [%s | %s] %s", strings.TrimSpace(p.Location), strings.TrimSpace(p.Category), strings.TrimSpace(p.Name))
			if algo := strings.TrimSpace(p.SuspectedAlgo); algo != "" {
				line += fmt.Sprintf(" (suspected: %s)", algo)
			}
			b.WriteString(line + "\n")
		}
	}
	if len(d.PrerequisiteHints) > 0 {
		b.WriteString("- Prerequisite Chain Hints:\n")
		limit := len(d.PrerequisiteHints)
		if limit > 6 {
			limit = 6
		}
		for _, h := range d.PrerequisiteHints[:limit] {
			fmt.Fprintf(&b, "  - %s field %s -> %s\n", strings.TrimSpace(h.Endpoint), strings.TrimSpace(h.Field), strings.TrimSpace(h.FeedsInto))
		}
	}
	if len(d.StaticBlueprint.SearchKeywords) > 0 {
		fmt.Fprintf(&b, "- Static Search Keywords: %s\n", strings.Join(d.StaticBlueprint.SearchKeywords, ", "))
	}
	if len(d.StaticBlueprint.NativeHints) > 0 {
		fmt.Fprintf(&b, "- Native Binary Hints: %s\n", strings.Join(d.StaticBlueprint.NativeHints, ", "))
	}
	if len(d.DynamicBlueprint.HookTargets) > 0 {
		fmt.Fprintf(&b, "- Dynamic Hook Targets: %s\n", strings.Join(d.DynamicBlueprint.HookTargets, ", "))
	}
	if strings.TrimSpace(d.ResponseAnalysis.SuccessOracle) != "" {
		fmt.Fprintf(&b, "- Success Oracle: %s\n", strings.TrimSpace(d.ResponseAnalysis.SuccessOracle))
	}
	return strings.TrimSpace(b.String())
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
