package wailsgui

import (
	"context"
	"errors"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/fsutil"
	"github.com/overkazaf/cap/internal/intel"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/pkgvault"
	"github.com/overkazaf/cap/internal/workflow"
)

// ==================== Iterative Self-Looping RE Workflow RPCs ====================

func (a *App) ensureWorkflowManager() (*workflow.Manager, error) {
	a.mu.Lock()
	mgr := a.workflowMgr
	capDir := a.certDir
	a.mu.Unlock()

	if mgr != nil {
		return mgr, nil
	}

	created, err := workflow.NewManager(capDir, &SwarmNodeExecutor{app: a}, a.emitWorkflowRunEvent)
	if err != nil {
		return nil, err
	}
	created.SetOnSteer(func(run *workflow.WorkflowRun, nodeID, directive string) {
		if run == nil || strings.TrimSpace(run.CaseID) == "" {
			return
		}
		role := ""
		if nodeID != "" {
			if st, ok := run.NodeStates[nodeID]; ok && st != nil && strings.TrimSpace(st.SwarmLaneID) != "" {
				role = strings.TrimSpace(st.SwarmLaneID)
			}
		}
		_, _ = a.SteerAISwarm(run.CaseID, role, directive)
	})

	a.mu.Lock()
	if a.workflowMgr == nil {
		a.workflowMgr = created
	}
	mgr = a.workflowMgr
	a.mu.Unlock()
	return mgr, nil
}

func (a *App) emitWorkflowRunEvent(ev workflow.WorkflowRunEvent) {
	a.mu.Lock()
	events := a.events
	a.mu.Unlock()
	if events != nil {
		events.Emit(EventWorkflowRunEvent, ev)
	}
}

// ListWorkflows returns all built-in preset workflows followed by saved custom workflows.
func (a *App) ListWorkflows() ([]workflow.WorkflowDef, error) {
	mgr, err := a.ensureWorkflowManager()
	if err != nil {
		return nil, err
	}
	list := mgr.ListWorkflows()
	if list == nil {
		return []workflow.WorkflowDef{}, nil
	}
	return list, nil
}

// GetWorkflow retrieves a single built-in or custom workflow definition by ID.
func (a *App) GetWorkflow(id string) (*workflow.WorkflowDef, error) {
	mgr, err := a.ensureWorkflowManager()
	if err != nil {
		return nil, err
	}
	return mgr.GetWorkflow(id)
}

// SaveWorkflow validates and persists a custom workflow (or creates an editable custom copy of a built-in).
func (a *App) SaveWorkflow(def workflow.WorkflowDef) (*workflow.WorkflowDef, error) {
	mgr, err := a.ensureWorkflowManager()
	if err != nil {
		return nil, err
	}
	return mgr.SaveWorkflow(def)
}

// CloneWorkflow clones an existing built-in or custom workflow into a new custom workflow.
func (a *App) CloneWorkflow(id, newName string) (*workflow.WorkflowDef, error) {
	mgr, err := a.ensureWorkflowManager()
	if err != nil {
		return nil, err
	}
	return mgr.CloneWorkflow(id, newName)
}

// DeleteWorkflow removes a custom workflow by ID (built-in presets cannot be deleted).
func (a *App) DeleteWorkflow(id string) error {
	mgr, err := a.ensureWorkflowManager()
	if err != nil {
		return err
	}
	return mgr.DeleteWorkflow(id)
}

// RecommendWorkflowsForIntent ranks all built-in and custom workflows for the given intent/platform/goal cues.
func (a *App) RecommendWorkflowsForIntent(req workflow.RecommendRequest) ([]workflow.WorkflowRecommendation, error) {
	mgr, err := a.ensureWorkflowManager()
	if err != nil {
		return nil, err
	}
	recs := mgr.RecommendWorkflows(req)
	if recs == nil {
		return []workflow.WorkflowRecommendation{}, nil
	}
	return recs, nil
}

// StartWorkflowRun hydrates target/case bindings, validates inputs, starts an iterative
// self-looping workflow run in the background, and returns the initial WorkflowRun snapshot.
func (a *App) StartWorkflowRun(req workflow.StartRunRequest) (*workflow.WorkflowRun, error) {
	mgr, err := a.ensureWorkflowManager()
	if err != nil {
		return nil, err
	}

	req.WorkflowID = strings.TrimSpace(req.WorkflowID)
	req.Goal = strings.TrimSpace(req.Goal)
	if req.WorkflowID == "" {
		return nil, errors.New("workflow_id is required")
	}
	if req.Goal == "" {
		return nil, errors.New("goal is required")
	}

	if len(req.ContextImages) > 0 {
		sanitized, imgErr := ai.SanitizeImageAttachments(req.ContextImages)
		if imgErr != nil {
			return nil, fmt.Errorf("invalid context_images: %w", imgErr)
		}
		req.ContextImages = sanitized
	}

	var hErr error
	req, hErr = a.hydrateWorkflowStartRequest(req)
	if hErr != nil {
		return nil, hErr
	}
	return mgr.StartRun(a.appBaseContext(), req)
}

// GetWorkflowRun returns the latest live or persisted WorkflowRun snapshot for runID.
func (a *App) GetWorkflowRun(runID string) (*workflow.WorkflowRun, error) {
	mgr, err := a.ensureWorkflowManager()
	if err != nil {
		return nil, err
	}
	return mgr.GetRun(runID)
}

// ListWorkflowRuns returns recent workflow runs sorted newest first.
func (a *App) ListWorkflowRuns(limit int) ([]workflow.WorkflowRun, error) {
	mgr, err := a.ensureWorkflowManager()
	if err != nil {
		return nil, err
	}
	runs := mgr.ListRuns(limit)
	if runs == nil {
		return []workflow.WorkflowRun{}, nil
	}
	return runs, nil
}

// CancelWorkflowRun cancels an active workflow run and reports whether an active run was signalled.
func (a *App) CancelWorkflowRun(runID string) (bool, error) {
	mgr, err := a.ensureWorkflowManager()
	if err != nil {
		return false, err
	}
	return mgr.CancelRun(runID), nil
}

// SteerWorkflowNode records an operator steering directive for a running or persisted workflow node
// and forwards live steering to any linked AI Swarm session.
func (a *App) SteerWorkflowNode(runID, nodeID, directive string) (*workflow.WorkflowRun, error) {
	mgr, err := a.ensureWorkflowManager()
	if err != nil {
		return nil, err
	}
	return mgr.SteerNode(runID, nodeID, directive)
}

// RerunWorkflowFromNode launches a fresh follow-up workflow run starting at nodeID while
// preserving upstream passed-node artifacts from runID.
func (a *App) RerunWorkflowFromNode(runID, nodeID, directive string) (*workflow.WorkflowRun, error) {
	mgr, err := a.ensureWorkflowManager()
	if err != nil {
		return nil, err
	}
	return mgr.RerunFromNode(a.appBaseContext(), runID, nodeID, directive)
}

func (a *App) hydrateWorkflowStartRequest(req workflow.StartRunRequest) (workflow.StartRunRequest, error) {
	req.Platform = strings.ToLower(strings.TrimSpace(req.Platform))
	req.CaseID = strings.TrimSpace(req.CaseID)
	req.PackageID = strings.TrimSpace(req.PackageID)
	req.TargetPath = strings.TrimSpace(req.TargetPath)
	req.TargetAPK = strings.TrimSpace(req.TargetAPK)
	req.DeviceSerial = strings.TrimSpace(req.DeviceSerial)

	var staleTargetAPK string
	if req.UnbindStaleTarget || req.CreateFreshCase {
		if oldCase := a.lookupCurrentBoundCase(req.CaseID); oldCase != nil {
			staleTargetAPK = strings.TrimSpace(oldCase.TargetAPK)
		}
	}

	var vaultItem *pkgvault.PackageItem
	var packageName, targetSO string
	if req.PackageID != "" {
		if pkgVaultMgr, pvErr := a.ensurePkgVault(); pvErr == nil && pkgVaultMgr != nil {
			if item, getErr := pkgVaultMgr.Get(req.PackageID); getErr == nil && item != nil {
				vaultItem = item
				if req.TargetPath == "" {
					req.TargetPath = strings.TrimSpace(item.FilePath)
				}
				if req.Platform == "" {
					req.Platform = strings.ToLower(strings.TrimSpace(item.Platform))
				}
				packageName = firstNonEmpty(strings.TrimSpace(item.PackageName), strings.TrimSpace(item.Name))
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
				packageName = ""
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
	} else if !req.CreateFreshCase && req.CaseID != defaultScratchpadCaseID &&
		req.TargetAPK == "" && req.TargetPath == "" && req.PackageID == "" {
		if boundCase := a.lookupCurrentBoundCase(req.CaseID); boundCase != nil {
			if caseAPK := strings.TrimSpace(boundCase.TargetAPK); caseAPK != "" {
				req.TargetAPK = caseAPK
				req.TargetPath = caseAPK
			}
			if packageName == "" {
				packageName = strings.TrimSpace(boundCase.PackageName)
			}
			if targetSO == "" {
				targetSO = strings.TrimSpace(boundCase.TargetSO)
			}
		}
	}

	if req.TargetAPK == "" && req.TargetPath != "" && isAndroidPackageExt(req.TargetPath) && (req.Platform == "" || req.Platform == "android") {
		req.TargetAPK = req.TargetPath
	}

	if req.TargetAPK != "" {
		if info, err := notes.InspectAPKQuick(req.TargetAPK); err == nil && info != nil {
			if packageName == "" {
				packageName = strings.TrimSpace(info.PackageName)
			}
			targetSO = strings.TrimSpace(info.SuggestedSO)
		}
	}

	if req.CreateFreshCase {
		created, cErr := a.createFreshCaseForLaunch(
			req.FreshCaseName,
			"",
			req.Goal,
			req.TargetAPK,
			packageName,
			targetSO,
			"Iterative RE Workflow Run",
		)
		if cErr != nil {
			return req, fmt.Errorf("create fresh case: %w", cErr)
		}
		if created == nil || strings.TrimSpace(created.ID) == "" {
			return req, errors.New("create fresh case: empty case returned")
		}
		req.CaseID = strings.TrimSpace(created.ID)
		req.CreateFreshCase = false
		req.UnbindStaleTarget = false
	} else if req.UnbindStaleTarget && req.CaseID == "" {
		req.CaseID = defaultScratchpadCaseID
	} else if req.CaseID == "" {
		req.CaseID = a.resolveAgentCaseID("")
	}
	return req, nil
}

// SwarmNodeExecutor bridges workflow.Manager node execution onto CAP's Preflight,
// Package Vault, External Intel, and AI Swarm specialist lanes.
type SwarmNodeExecutor struct {
	app *App
}

// ExecuteNode executes a single workflow node, streaming live Swarm events into both
// EventAISwarm and workflow.ReportNodeProgress.
func (e *SwarmNodeExecutor) ExecuteNode(
	ctx context.Context,
	run *workflow.WorkflowRun,
	node workflow.WorkflowNode,
	iteration int,
	feedbackDirective string,
) (workflow.NodeExecOutcome, error) {
	if e == nil || e.app == nil {
		return workflow.NodeExecOutcome{}, errors.New("workflow executor app unavailable")
	}
	if ctx.Err() != nil {
		return workflow.NodeExecOutcome{}, ctx.Err()
	}

	opts := workflow.RunOptionsFromContext(ctx)

	switch node.Kind {
	case workflow.NodeKindIntentGate:
		return e.executeIntentGate(run, node, opts)
	case workflow.NodeKindAcquirePkg:
		return e.executeAcquirePkg(ctx, run, node, iteration, feedbackDirective, opts)
	case workflow.NodeKindIntelSearch:
		return e.executeIntelSearch(ctx, run, node, opts)
	case workflow.NodeKindPrompt:
		return e.executePromptNode(ctx, run, node, iteration, feedbackDirective, opts)
	case workflow.NodeKindREWriteup:
		return e.executeREWriteupNode(ctx, run, node, iteration, feedbackDirective, opts)
	default:
		return e.executeSwarmLane(ctx, run, node, iteration, feedbackDirective, opts)
	}
}

func (e *SwarmNodeExecutor) executeIntentGate(
	run *workflow.WorkflowRun,
	node workflow.WorkflowNode,
	opts workflow.RunOptions,
) (workflow.NodeExecOutcome, error) {
	res, err := e.app.PreflightSwarmLaunch(ai.PreflightLaunchRequest{
		Goal:              run.Goal,
		TargetAPK:         run.TargetAPK,
		TargetPath:        run.TargetPath,
		PackageID:         run.PackageID,
		TargetPlatform:    run.Platform,
		CaseID:            run.CaseID,
		UnbindStaleTarget: opts.UnbindStaleTarget,
		ContextImageCount: len(opts.ContextImages),
	})
	if err != nil {
		return workflow.NodeExecOutcome{
			Passed: false,
			Error:  err.Error(),
		}, err
	}

	var issueNotes []string
	for _, iss := range res.Issues {
		issueNotes = append(issueNotes, fmt.Sprintf("[%s] %s", iss.Severity, iss.Title))
	}

	summary := fmt.Sprintf("Intent=%s | Platform=%s | Status=%s",
		firstNonEmpty(res.Intent.Kind, "analyze_existing"),
		firstNonEmpty(res.Intent.RequestedPlatform, run.Platform, "auto"),
		res.Status,
	)
	if res.BoundTarget.ExistsOnDisk && strings.TrimSpace(res.BoundTarget.FileName) != "" {
		summary += fmt.Sprintf(" | Target=%s", res.BoundTarget.FileName)
	}

	var artifacts []string
	if res.BoundTarget.ExistsOnDisk && strings.TrimSpace(res.BoundTarget.FilePath) != "" {
		artifacts = append(artifacts, strings.TrimSpace(res.BoundTarget.FilePath))
	}

	confidence := 0.95
	if res.Status != ai.PreflightStatusReady {
		confidence = 0.75
	}

	return workflow.NodeExecOutcome{
		Passed:        true,
		Confidence:    confidence,
		Summary:       summary,
		EvidenceCount: len(artifacts) + len(res.VaultMatches),
		Artifacts:     artifacts,
		Reflection:    strings.Join(issueNotes, "; "),
		SwarmLaneID:   firstNonEmpty(node.Role, "coordinator"),
	}, nil
}

func (e *SwarmNodeExecutor) executeAcquirePkg(
	ctx context.Context,
	run *workflow.WorkflowRun,
	node workflow.WorkflowNode,
	iteration int,
	feedbackDirective string,
	opts workflow.RunOptions,
) (workflow.NodeExecOutcome, error) {
	target := firstNonEmpty(run.TargetPath, run.TargetAPK)
	if target == "" && strings.TrimSpace(run.PackageID) != "" {
		if pv, err := e.app.ensurePkgVault(); err == nil && pv != nil {
			if item, gErr := pv.Get(run.PackageID); gErr == nil && item != nil {
				target = strings.TrimSpace(item.FilePath)
			}
		}
	}

	if target != "" {
		clean := filepath.Clean(expandLeadingTilde(target))
		if fi, statErr := os.Stat(clean); statErr == nil {
			summary := fmt.Sprintf("Target artifact ready: %s (%d bytes)", filepath.Base(clean), fi.Size())
			if isAndroidPackageExt(clean) {
				if info, inspErr := notes.InspectAPKQuick(clean); inspErr == nil && info != nil {
					if info.PackageName != "" {
						summary += fmt.Sprintf(" | pkg=%s", info.PackageName)
					}
					if info.SuggestedSO != "" {
						summary += fmt.Sprintf(" | so=%s", info.SuggestedSO)
					}
				}
			}
			return workflow.NodeExecOutcome{
				Passed:        true,
				Confidence:    0.95,
				Summary:       summary,
				EvidenceCount: 1,
				Artifacts:     []string{clean},
				SwarmLaneID:   firstNonEmpty(node.Role, ai.SwarmRoleStatic),
			}, nil
		}
	}

	// If AI is configured and prompt requests active inspection/unpacking, delegate to static lane;
	// otherwise pass with clear advisory reflection so offline/research flows continue cleanly.
	if e.hasConfiguredAIProfile() {
		return e.executeSwarmLane(ctx, run, node, iteration, feedbackDirective, opts)
	}
	return workflow.NodeExecOutcome{
		Passed:        true,
		Confidence:    0.70,
		Summary:       "No local target artifact bound on disk; continuing with available case context.",
		EvidenceCount: 0,
		Reflection:    "Attach or download a target package in Package Vault for binary unpacking.",
		SwarmLaneID:   firstNonEmpty(node.Role, ai.SwarmRoleStatic),
	}, nil
}

func (e *SwarmNodeExecutor) executeIntelSearch(
	ctx context.Context,
	run *workflow.WorkflowRun,
	node workflow.WorkflowNode,
	opts workflow.RunOptions,
) (workflow.NodeExecOutcome, error) {
	allowIntel := node.AllowIntel
	if opts.AllowIntel != nil {
		allowIntel = *opts.AllowIntel
	}
	if !allowIntel {
		return workflow.NodeExecOutcome{
			Passed:        true,
			Confidence:    0.85,
			Summary:       "External intel search skipped (disabled by workflow/run policy).",
			EvidenceCount: 0,
			SwarmLaneID:   firstNonEmpty(node.Role, ai.SwarmRoleStatic),
		}, nil
	}

	query := strings.TrimSpace(run.Goal)
	if len([]rune(query)) > 160 {
		query = string([]rune(query)[:160])
	}
	resp, err := e.app.ensureIntelClient().Search(ctx, intel.SearchRequest{
		Query:     query,
		Sources:   intel.DefaultSources(),
		MaxPerSrc: 4,
	})
	if err != nil || resp == nil {
		reason := "External intel unavailable or offline; proceeding to local analysis."
		if err != nil {
			reason = fmt.Sprintf("External intel non-fatal error (%v); proceeding to local analysis.", err)
		}
		return workflow.NodeExecOutcome{
			Passed:        true,
			Confidence:    0.75,
			Summary:       "External intel search yielded 0 leads (offline/skipped).",
			EvidenceCount: 0,
			Reflection:    reason,
			SwarmLaneID:   firstNonEmpty(node.Role, ai.SwarmRoleStatic),
		}, nil
	}

	var urls []string
	var titles []string
	for _, item := range resp.Items {
		if u := strings.TrimSpace(item.URL); u != "" && len(urls) < 6 {
			urls = append(urls, u)
		}
		if t := strings.TrimSpace(item.Title); t != "" && len(titles) < 4 {
			titles = append(titles, t)
		}
	}
	summary := fmt.Sprintf("Collected %d external intel lead(s)", len(resp.Items))
	if len(titles) > 0 {
		summary += ": " + strings.Join(titles, "; ")
	}
	return workflow.NodeExecOutcome{
		Passed:        true,
		Confidence:    0.85,
		Summary:       summary,
		EvidenceCount: len(resp.Items),
		Artifacts:     urls,
		SwarmLaneID:   firstNonEmpty(node.Role, ai.SwarmRoleStatic),
	}, nil
}

func (e *SwarmNodeExecutor) executeSwarmLane(
	ctx context.Context,
	run *workflow.WorkflowRun,
	node workflow.WorkflowNode,
	iteration int,
	feedbackDirective string,
	opts workflow.RunOptions,
) (workflow.NodeExecOutcome, error) {
	mgr, err := e.app.ensureAIManager()
	if err != nil {
		return workflow.NodeExecOutcome{Passed: false, Error: err.Error()}, err
	}

	role := resolveSwarmRoleForNode(node)
	allowIntel := node.AllowIntel
	if opts.AllowIntel != nil {
		allowIntel = *opts.AllowIntel
	}

	var policy *ai.SwarmIntelPolicy
	if allowIntel {
		policy = &ai.SwarmIntelPolicy{
			Enabled:        true,
			Sources:        intel.DefaultSources(),
			AutoScoutFirst: false,
			MaxPerSource:   4,
		}
	} else {
		policy = &ai.SwarmIntelPolicy{
			Enabled:        false,
			AutoScoutFirst: false,
		}
	}

	taskPrompt := buildSwarmNodeTaskPrompt(run, node, iteration, feedbackDirective)
	reporterOff := false
	isFollowOn := strings.TrimSpace(run.SessionID) != "" || iteration > 1

	swarmReq := ai.SwarmRunRequest{
		CaseID:            run.CaseID,
		Goal:              run.Goal,
		FollowUp:          strings.TrimSpace(feedbackDirective),
		TargetRoles:       []string{role},
		ExecutionMode:     ai.SwarmExecConcurrent,
		IntelPolicy:       policy,
		MaxConcurrency:    1,
		MaxRounds:         1,
		ReporterEnabled:   &reporterOff,
		RoleTasks:         map[string]string{role: taskPrompt},
		TargetPlatform:    run.Platform,
		PackageID:         run.PackageID,
		TargetPath:        run.TargetPath,
		TargetAPK:         run.TargetAPK,
		DeviceSerial:      opts.DeviceSerial,
		ContextImages:     opts.ContextImages,
		Locale:            e.app.GetSetting("locale"),
		Resume:            isFollowOn,
		UnbindStaleTarget: opts.UnbindStaleTarget,
	}
	if !isFollowOn {
		swarmReq.Roles = []string{role}
	}
	if strings.TrimSpace(node.ModelOverride) != "" {
		swarmReq.RoleModels = map[string]string{role: strings.TrimSpace(node.ModelOverride)}
	}

	var existing *ai.SwarmSession
	if isFollowOn && !opts.UnbindStaleTarget {
		if prev, pErr := mgr.GetSwarmSession(e.app.resolveAgentCaseID(run.CaseID)); pErr == nil && prev != nil {
			existing = prev
		}
	}
	swarmReq = e.app.hydrateSwarmRequest(swarmReq, existing)

	toolCtx := newAgentToolContext(ai.AgentRunRequest{
		CaseID:       swarmReq.CaseID,
		CaseName:     swarmReq.CaseName,
		TargetAPK:    swarmReq.TargetAPK,
		PackageName:  swarmReq.PackageName,
		TargetSO:     swarmReq.TargetSO,
		DeviceSerial: swarmReq.DeviceSerial,
	})
	effectivePolicy := ai.ResolveEffectiveSwarmIntelPolicy(swarmReq, existing)
	provider := e.app.makeSwarmToolProviderWithPolicy(toolCtx, effectivePolicy)

	var streamedEvidence int
	wrappedEmit := func(ev ai.SwarmEvent) {
		e.app.emitSwarmEvent(ev)
		upd := workflow.NodeProgressUpdate{
			SwarmLaneID: role,
			SessionID:   strings.TrimSpace(ev.SessionID),
		}
		if ev.Phase == ai.SwarmEventBlackboardAdded {
			streamedEvidence++
			upd.EvidenceCount = streamedEvidence
			if ev.Entry != nil && strings.TrimSpace(ev.Entry.ArtifactPath) != "" {
				upd.Artifacts = []string{strings.TrimSpace(ev.Entry.ArtifactPath)}
			}
		}
		if strings.TrimSpace(ev.Message) != "" && (ev.Role == "" || ev.Role == role) {
			upd.Summary = strings.TrimSpace(ev.Message)
		}
		if upd.Summary != "" || upd.EvidenceCount > 0 || upd.SessionID != "" || len(upd.Artifacts) > 0 {
			workflow.ReportNodeProgress(ctx, upd)
		}
	}

	sess, runErr := mgr.RunSwarm(ctx, swarmReq, provider, wrappedEmit)
	if runErr != nil {
		return workflow.NodeExecOutcome{
			Passed:      false,
			Error:       runErr.Error(),
			Reflection:  fmt.Sprintf("Swarm lane %s failed: %v", role, runErr),
			SwarmLaneID: role,
		}, runErr
	}

	return extractOutcomeFromSwarmSession(sess, role, node), nil
}

func (e *SwarmNodeExecutor) hasConfiguredAIProfile() bool {
	mgr, err := e.app.ensureAIManager()
	if err != nil || mgr == nil {
		return false
	}
	if _, err := mgr.ResolveProfile(""); err == nil {
		return true
	}
	return false
}

func (e *SwarmNodeExecutor) resolveNodeAIProfile(mgr *ai.Manager, modelOverride string) (ai.ProviderConfig, error) {
	if mgr == nil {
		return ai.ProviderConfig{}, errors.New("AI manager is not initialized")
	}
	override := strings.TrimSpace(modelOverride)
	if override != "" {
		if p, err := mgr.ResolveProfile(override); err == nil {
			return p, nil
		}
		// Treat modelOverride as a raw model ID layered onto the active profile.
		base, err := mgr.ResolveProfile("")
		if err != nil {
			return ai.ProviderConfig{}, err
		}
		cp := base.Clone()
		cp.Model = override
		return cp, nil
	}
	return mgr.ResolveProfile("")
}

type workflowStageSnapshot struct {
	NodeID        string
	Label         string
	Kind          string
	Status        string
	Iteration     int
	DurationMS    int64
	Summary       string
	Reflection    string
	Error         string
	EvidenceCount int
	Artifacts     []string
}

func (e *SwarmNodeExecutor) collectOrderedStageSnapshots(run *workflow.WorkflowRun, excludeNodeID string) []workflowStageSnapshot {
	if run == nil || len(run.NodeStates) == 0 {
		return nil
	}

	var orderedIDs []string
	metaByID := make(map[string]workflow.WorkflowNode)
	seen := make(map[string]struct{}, len(run.NodeStates))

	if wfMgr, err := e.app.ensureWorkflowManager(); err == nil && wfMgr != nil && strings.TrimSpace(run.WorkflowID) != "" {
		if def, getErr := wfMgr.GetWorkflow(run.WorkflowID); getErr == nil && def != nil {
			for _, n := range workflow.TopoSortNodes(*def) {
				metaByID[n.ID] = n
				if _, exists := run.NodeStates[n.ID]; exists {
					orderedIDs = append(orderedIDs, n.ID)
					seen[n.ID] = struct{}{}
				}
			}
		}
	}

	var extraIDs []string
	for id := range run.NodeStates {
		if _, ok := seen[id]; !ok {
			extraIDs = append(extraIDs, id)
		}
	}
	sort.Strings(extraIDs)
	orderedIDs = append(orderedIDs, extraIDs...)

	out := make([]workflowStageSnapshot, 0, len(orderedIDs))
	for _, id := range orderedIDs {
		if id == excludeNodeID {
			continue
		}
		st := run.NodeStates[id]
		if st == nil {
			continue
		}
		label := id
		kind := ""
		if n, ok := metaByID[id]; ok {
			if strings.TrimSpace(n.Label) != "" {
				label = strings.TrimSpace(n.Label)
			}
			kind = string(n.Kind)
		}
		out = append(out, workflowStageSnapshot{
			NodeID:        id,
			Label:         label,
			Kind:          kind,
			Status:        st.Status,
			Iteration:     st.Iteration,
			DurationMS:    st.DurationMS,
			Summary:       strings.TrimSpace(st.Summary),
			Reflection:    strings.TrimSpace(st.Reflection),
			Error:         strings.TrimSpace(st.Error),
			EvidenceCount: st.EvidenceCount,
			Artifacts:     append([]string(nil), st.Artifacts...),
		})
	}
	return out
}

func (e *SwarmNodeExecutor) buildPromptTemplateVars(
	run *workflow.WorkflowRun,
	node workflow.WorkflowNode,
	iteration int,
	feedbackDirective string,
) map[string]string {
	stages := e.collectOrderedStageSnapshots(run, node.ID)

	var summaries []string
	var artifacts []string
	seenArt := make(map[string]struct{})
	for _, st := range stages {
		if st.Summary != "" {
			summaries = append(summaries, fmt.Sprintf("- [%s] (%s): %s", st.Label, st.Status, st.Summary))
		}
		for _, art := range st.Artifacts {
			clean := strings.TrimSpace(art)
			if clean == "" {
				continue
			}
			if _, dup := seenArt[clean]; dup {
				continue
			}
			seenArt[clean] = struct{}{}
			artifacts = append(artifacts, clean)
		}
	}

	feedback := strings.TrimSpace(feedbackDirective)
	if feedback == "" && run != nil && iteration > 1 && len(run.Iterations) > 0 {
		last := run.Iterations[len(run.Iterations)-1]
		feedback = firstNonEmpty(last.NextDirective, last.FailureSummary)
	}

	var goal, targetPath, platform string
	if run != nil {
		goal = strings.TrimSpace(run.Goal)
		targetPath = firstNonEmpty(run.TargetPath, run.TargetAPK)
		platform = firstNonEmpty(run.Platform, "auto")
	}

	return map[string]string{
		"goal":         goal,
		"target_path":  targetPath,
		"platform":     platform,
		"prev_summary": strings.Join(summaries, "\n"),
		"artifacts":    strings.Join(artifacts, "\n"),
		"iteration":    strconv.Itoa(iteration),
		"feedback":     feedback,
	}
}

func (e *SwarmNodeExecutor) executePromptNode(
	ctx context.Context,
	run *workflow.WorkflowRun,
	node workflow.WorkflowNode,
	iteration int,
	feedbackDirective string,
	opts workflow.RunOptions,
) (workflow.NodeExecOutcome, error) {
	laneRole := firstNonEmpty(node.Role, "coordinator")
	vars := e.buildPromptTemplateVars(run, node, iteration, feedbackDirective)

	execMode := strings.ToLower(strings.TrimSpace(configString(node.Config, "exec_mode")))
	if execMode == "" {
		execMode = "direct_llm"
	}
	outputFmt := strings.ToLower(strings.TrimSpace(configString(node.Config, "output_format")))
	if outputFmt == "" {
		outputFmt = "markdown"
	}
	requireKeyword := strings.TrimSpace(configString(node.Config, "require_keyword"))

	systemPrompt := strings.TrimSpace(workflow.RenderPromptTemplate(configString(node.Config, "system_prompt"), vars))
	userPrompt := strings.TrimSpace(workflow.RenderPromptTemplate(node.Prompt, vars))
	if userPrompt == "" {
		var fallbackParts []string
		fallbackParts = append(fallbackParts, "Mission Goal: "+vars["goal"])
		if vars["target_path"] != "" {
			fallbackParts = append(fallbackParts, "Target Path: "+vars["target_path"])
		}
		if vars["platform"] != "" {
			fallbackParts = append(fallbackParts, "Platform: "+vars["platform"])
		}
		if vars["prev_summary"] != "" {
			fallbackParts = append(fallbackParts, "Upstream Summaries:\n"+vars["prev_summary"])
		}
		if vars["artifacts"] != "" {
			fallbackParts = append(fallbackParts, "Artifacts:\n"+vars["artifacts"])
		}
		if vars["feedback"] != "" {
			fallbackParts = append(fallbackParts, "Loop Feedback:\n"+vars["feedback"])
		}
		userPrompt = strings.Join(fallbackParts, "\n\n")
	}

	locale := ai.NormalizeLocale(e.app.GetSetting("locale"))
	if systemPrompt == "" {
		systemPrompt = defaultPromptNodeSystemPrompt(outputFmt, locale)
	} else {
		switch outputFmt {
		case "json":
			if !strings.Contains(strings.ToLower(systemPrompt), "json") {
				systemPrompt += "\nOutput strictly valid JSON."
			}
		case "code":
			if !strings.Contains(strings.ToLower(systemPrompt), "code") {
				systemPrompt += "\nOutput clean, directly usable source code."
			}
		}
	}

	if execMode == "agent_tools" {
		renderedNode := node.Clone()
		if systemPrompt != "" {
			renderedNode.Prompt = systemPrompt + "\n\n" + userPrompt
		} else {
			renderedNode.Prompt = userPrompt
		}
		outcome, err := e.executeSwarmLane(ctx, run, renderedNode, iteration, feedbackDirective, opts)
		if err != nil || !outcome.Passed {
			return outcome, err
		}
		return applyPromptPassGate(outcome, outcome.Summary+"\n"+outcome.Reflection, requireKeyword, iteration), nil
	}

	// Default execution mode: direct_llm via resilient AI client.
	mgr, err := e.app.ensureAIManager()
	if err != nil {
		return workflow.NodeExecOutcome{
			Passed:      false,
			Error:       err.Error(),
			Reflection:  "AI manager unavailable for direct_llm prompt node: " + err.Error(),
			SwarmLaneID: laneRole,
		}, err
	}
	profile, err := e.resolveNodeAIProfile(mgr, node.ModelOverride)
	if err != nil {
		return workflow.NodeExecOutcome{
			Passed:      false,
			Error:       err.Error(),
			Reflection:  "Configure an active AI provider profile to run prompt_node: " + err.Error(),
			SwarmLaneID: laneRole,
		}, err
	}

	workflow.ReportNodeProgress(ctx, workflow.NodeProgressUpdate{
		Summary:     fmt.Sprintf("Running direct LLM prompt via %s (iteration %d)...", profile.Model, iteration),
		SwarmLaneID: laneRole,
	})

	start := time.Now()
	comp, callErr := mgr.Client().CompleteResilient(ctx, profile, systemPrompt, userPrompt, ai.RetryPolicy{
		MaxRetries:    2,
		MinTimeoutSec: 60,
	})
	latencyMs := time.Since(start).Milliseconds()

	if callErr != nil {
		mgr.RecordUsage(ai.UsageRecord{
			Kind:      "workflow_prompt",
			ProfileID: profile.ID,
			Provider:  profile.Provider,
			Model:     profile.Model,
			CaseID:    run.CaseID,
			Scope:     "workflow",
			Label:     "prompt_node · " + node.ID,
			LatencyMs: latencyMs,
			Success:   false,
		})
		safeErr := redactProfileKey(callErr.Error(), profile.APIKey)
		return workflow.NodeExecOutcome{
			Passed:      false,
			Error:       safeErr,
			Reflection:  "Direct LLM completion failed: " + safeErr,
			SwarmLaneID: laneRole,
		}, errors.New(safeErr)
	}

	mgr.RecordUsage(ai.UsageRecord{
		Kind:             "workflow_prompt",
		ProfileID:        profile.ID,
		Provider:         profile.Provider,
		Model:            profile.Model,
		CaseID:           run.CaseID,
		Scope:            "workflow",
		Label:            "prompt_node · " + node.ID,
		PromptTokens:     comp.PromptTokens,
		CompletionTokens: comp.CompletionTokens,
		TotalTokens:      comp.PromptTokens + comp.CompletionTokens,
		LatencyMs:        latencyMs,
		Success:          true,
	})

	content := redactProfileKey(strings.TrimSpace(comp.Content), profile.APIKey)
	if content == "" {
		return workflow.NodeExecOutcome{
			Passed:      false,
			Error:       "LLM returned empty response",
			Reflection:  "Direct LLM prompt node received empty output; refine prompt instructions.",
			SwarmLaneID: laneRole,
		}, nil
	}

	outcome := workflow.NodeExecOutcome{
		Passed:        true,
		Confidence:    0.90,
		Summary:       truncateRunes(content, 8000),
		EvidenceCount: 1,
		SwarmLaneID:   laneRole,
	}
	return applyPromptPassGate(outcome, content, requireKeyword, iteration), nil
}

func defaultPromptNodeSystemPrompt(outputFmt, locale string) string {
	var b strings.Builder
	b.WriteString("You are CAP's reverse-engineering workflow analyst executing a focused prompt stage.")
	if locale == "zh-CN" {
		b.WriteString(" Respond concisely in Simplified Chinese while keeping exact symbols, addresses, headers, and code identifiers.")
	} else {
		b.WriteString(" Respond clearly and concisely, grounded strictly in provided evidence.")
	}
	switch outputFmt {
	case "json":
		b.WriteString(" Return ONLY valid JSON without surrounding prose.")
	case "code":
		b.WriteString(" Return clean, runnable source code.")
	default:
		b.WriteString(" Format output in structured GitHub-Flavored Markdown.")
	}
	return b.String()
}

func applyPromptPassGate(outcome workflow.NodeExecOutcome, outputText, requireKeyword string, iteration int) workflow.NodeExecOutcome {
	kw := strings.TrimSpace(requireKeyword)
	if kw == "" {
		return outcome
	}
	if strings.Contains(strings.ToLower(outputText), strings.ToLower(kw)) {
		outcome.Passed = true
		outcome.GoalAchieved = true
		if outcome.Confidence < 0.95 {
			outcome.Confidence = 0.95
		}
		outcome.Reflection = fmt.Sprintf("Pass-gate keyword %q verified on iteration %d.", kw, iteration)
		return outcome
	}
	outcome.Passed = false
	outcome.GoalAchieved = false
	outcome.Confidence = 0.35
	outcome.Error = fmt.Sprintf("required pass-gate keyword %q not found in output", kw)
	outcome.Reflection = fmt.Sprintf("Prompt pass-gate failed (iteration %d): output did not contain required keyword %q. Refine upstream analysis or criteria and loop back.", iteration, kw)
	return outcome
}

func (e *SwarmNodeExecutor) executeREWriteupNode(
	ctx context.Context,
	run *workflow.WorkflowRun,
	node workflow.WorkflowNode,
	iteration int,
	feedbackDirective string,
	_ workflow.RunOptions,
) (workflow.NodeExecOutcome, error) {
	laneRole := firstNonEmpty(node.Role, "coordinator")
	format := strings.ToLower(strings.TrimSpace(configString(node.Config, "format")))
	switch format {
	case "markdown", "html_arxiv", "both":
	default:
		format = "markdown"
	}
	includeEvidence := configBool(node.Config, "include_evidence", true)
	saveToNotes := configBool(node.Config, "save_to_notes", true)
	author := firstNonEmpty(configString(node.Config, "author"), "CAP")
	locale := ai.NormalizeLocale(e.app.GetSetting("locale"))

	vars := e.buildPromptTemplateVars(run, node, iteration, feedbackDirective)
	customInstructions := strings.TrimSpace(workflow.RenderPromptTemplate(node.Prompt, vars))

	var stages []workflowStageSnapshot
	var caseContextSummary string
	var caseName string
	upstreamEvidenceCount := 0

	if includeEvidence {
		stages = e.collectOrderedStageSnapshots(run, node.ID)
		for _, st := range stages {
			upstreamEvidenceCount += st.EvidenceCount + len(st.Artifacts)
		}
		c := e.app.lookupCaseForHarness(run.CaseID)
		if c != nil {
			caseName = strings.TrimSpace(c.Name)
		}
		var agentSess *ai.AgentSession
		var swarmSess *ai.SwarmSession
		if aiMgr, aErr := e.app.ensureAIManager(); aErr == nil && aiMgr != nil && strings.TrimSpace(run.CaseID) != "" {
			if sess, sErr := aiMgr.GetAgentSession(run.CaseID); sErr == nil && sess != nil {
				if len(sess.Steps) > 0 || strings.TrimSpace(sess.FinalSummary) != "" || strings.TrimSpace(sess.Goal) != "" {
					agentSess = sess
				}
			}
			if sw, swErr := aiMgr.GetSwarmSession(run.CaseID); swErr == nil && sw != nil {
				if len(sw.Lanes) > 0 || len(sw.Blackboard) > 0 || sw.Synthesis != nil || strings.TrimSpace(sw.Goal) != "" {
					swarmSess = sw
					upstreamEvidenceCount += len(sw.Blackboard)
				}
			}
		}
		caseContextSummary = buildHarnessCaseContextSummary(c, agentSess, swarmSess)
	}

	workflowEvidenceMD := buildWorkflowEvidenceMarkdown(run, stages, includeEvidence)
	combinedEvidence := strings.TrimSpace(workflowEvidenceMD)
	if caseContextSummary != "" {
		if combinedEvidence != "" {
			combinedEvidence += "\n\n"
		}
		combinedEvidence += caseContextSummary
	}

	wfMgr, err := e.app.ensureWorkflowManager()
	if err != nil {
		return workflow.NodeExecOutcome{Passed: false, Error: err.Error(), SwarmLaneID: laneRole}, err
	}
	artDir, err := wfMgr.Store().ArtifactsDir(run.ID)
	if err != nil {
		return workflow.NodeExecOutcome{Passed: false, Error: err.Error(), SwarmLaneID: laneRole}, err
	}
	if err := os.MkdirAll(artDir, 0o700); err != nil {
		return workflow.NodeExecOutcome{Passed: false, Error: err.Error(), SwarmLaneID: laneRole}, err
	}

	wantMD := format == "markdown" || format == "both"
	wantHTML := format == "html_arxiv" || format == "both"

	var mdContent, htmlContent string
	var writeupTitle string
	var reflectionNotes []string
	usedLLM := false

	if e.hasConfiguredAIProfile() {
		if aiMgr, aErr := e.app.ensureAIManager(); aErr == nil && aiMgr != nil {
			profileIDOverride := ""
			if override := strings.TrimSpace(node.ModelOverride); override != "" {
				if _, pErr := aiMgr.ResolveProfile(override); pErr == nil {
					profileIDOverride = override
				}
			}
			effectiveCaseID := firstNonEmpty(strings.TrimSpace(run.CaseID), "wf-"+run.ID)

			runSkillWriteup := func(skillID string) (*ai.GeneratedWriteup, error) {
				req := ai.WriteupGenerateRequest{
					CaseID:             effectiveCaseID,
					CaseName:           firstNonEmpty(caseName, run.WorkflowName, run.ID),
					SkillID:            skillID,
					ProfileID:          profileIDOverride,
					Author:             author,
					Locale:             locale,
					AdditionalNotes:    customInstructions,
					CaseContextSummary: combinedEvidence,
					SaveToDisk:         false,
					RedactSecrets:      true,
				}
				return aiMgr.GenerateWriteupStream(ctx, req, e.app.emitHarnessEvent)
			}

			if wantMD {
				workflow.ReportNodeProgress(ctx, workflow.NodeProgressUpdate{
					Summary:     "Synthesizing Markdown RE Writeup via CAP Writeup Engine...",
					SwarmLaneID: laneRole,
				})
				wr, wErr := runSkillWriteup("reverse-writeup")
				if ctx.Err() != nil {
					return workflow.NodeExecOutcome{Passed: false, Error: ctx.Err().Error(), SwarmLaneID: laneRole}, ctx.Err()
				}
				if wErr != nil || wr == nil || strings.TrimSpace(wr.Content) == "" {
					if wErr != nil {
						reflectionNotes = append(reflectionNotes, "Markdown AI writeup fallback used: "+wErr.Error())
					}
				} else {
					mdContent = wr.Content
					writeupTitle = firstNonEmpty(writeupTitle, wr.Title)
					usedLLM = true
				}
			}

			if wantHTML {
				workflow.ReportNodeProgress(ctx, workflow.NodeProgressUpdate{
					Summary:     "Synthesizing arXiv HTML RE Writeup via CAP Writeup Engine...",
					SwarmLaneID: laneRole,
				})
				wr, wErr := runSkillWriteup("arxiv-writeup")
				if ctx.Err() != nil {
					return workflow.NodeExecOutcome{Passed: false, Error: ctx.Err().Error(), SwarmLaneID: laneRole}, ctx.Err()
				}
				if wErr != nil || wr == nil || strings.TrimSpace(wr.Content) == "" {
					if wErr != nil {
						reflectionNotes = append(reflectionNotes, "arXiv HTML AI writeup fallback used: "+wErr.Error())
					}
				} else {
					htmlContent = wr.Content
					writeupTitle = firstNonEmpty(writeupTitle, wr.Title)
					usedLLM = true
				}
			}
		}
	}

	if wantMD && strings.TrimSpace(mdContent) == "" {
		mdContent = buildDeterministicWorkflowWriteupMarkdown(run, stages, caseContextSummary, customInstructions, locale)
	}
	if wantHTML && strings.TrimSpace(htmlContent) == "" {
		htmlContent = buildDeterministicWorkflowWriteupHTML(run, stages, caseContextSummary, customInstructions, locale, author)
	}
	if writeupTitle == "" {
		writeupTitle = fmt.Sprintf("RE Writeup: %s", firstNonEmpty(truncateRunes(strings.TrimSpace(run.Goal), 72), run.WorkflowName, run.ID))
	}

	safeRunID := strings.TrimSpace(run.ID)
	var savedPaths []string
	if wantMD {
		mdPath := filepath.Join(artDir, fmt.Sprintf("writeup_%s.md", safeRunID))
		data := []byte(mdContent)
		if len(data) == 0 || data[len(data)-1] != '\n' {
			data = append(data, '\n')
		}
		if wErr := fsutil.WriteFileAtomic(mdPath, data, 0o600); wErr != nil {
			return workflow.NodeExecOutcome{Passed: false, Error: wErr.Error(), SwarmLaneID: laneRole}, wErr
		}
		savedPaths = append(savedPaths, mdPath)
	}
	if wantHTML {
		htmlPath := filepath.Join(artDir, fmt.Sprintf("writeup_%s.html", safeRunID))
		data := []byte(htmlContent)
		if len(data) == 0 || data[len(data)-1] != '\n' {
			data = append(data, '\n')
		}
		if wErr := fsutil.WriteFileAtomic(htmlPath, data, 0o600); wErr != nil {
			return workflow.NodeExecOutcome{Passed: false, Error: wErr.Error(), SwarmLaneID: laneRole}, wErr
		}
		savedPaths = append(savedPaths, htmlPath)
	}

	savedNoteID := ""
	if saveToNotes && strings.TrimSpace(run.CaseID) != "" {
		notesMgr, nErr := e.app.ensureNotesManager()
		if nErr != nil || notesMgr == nil {
			if nErr != nil {
				reflectionNotes = append(reflectionNotes, "Case Notes unavailable: "+nErr.Error())
			}
		} else {
			noteMD := mdContent
			if strings.TrimSpace(noteMD) == "" {
				noteMD = buildDeterministicWorkflowWriteupMarkdown(run, stages, caseContextSummary, customInstructions, locale)
			}
			var noteHeader strings.Builder
			noteHeader.WriteString("Generated by Workflow `re_writeup` node.\n")
			for _, p := range savedPaths {
				fmt.Fprintf(&noteHeader, "- Artifact: `%s`\n", p)
			}
			noteHeader.WriteByte('\n')

			targetCaseID := strings.TrimSpace(run.CaseID)
			if targetCaseID == defaultScratchpadCaseID {
				targetCaseID = ""
			}
			savedNote, upErr := notesMgr.UpsertNote(targetCaseID, notes.UpsertNoteRequest{
				Title:    writeupTitle,
				Category: notes.NoteCategoryFinding,
				Module:   "workflow",
				Tags:     []string{"workflow", "re-writeup", format},
				Content:  noteHeader.String() + noteMD,
				Pinned:   true,
			})
			if upErr != nil {
				reflectionNotes = append(reflectionNotes, "Could not auto-save writeup to Case Notes: "+upErr.Error())
			} else if savedNote != nil {
				savedNoteID = savedNote.ID
			}
		}
	}

	modeTag := "deterministic"
	if usedLLM {
		modeTag = "AI-synthesized"
	}
	var fileNames []string
	for _, p := range savedPaths {
		fileNames = append(fileNames, filepath.Base(p))
	}
	summaryHead := fmt.Sprintf("Generated %s RE Writeup (%s): %s", modeTag, format, strings.Join(fileNames, ", "))
	if savedNoteID != "" {
		summaryHead += fmt.Sprintf(" | Saved to Case Notes (%s)", savedNoteID)
	}

	previewSource := mdContent
	if strings.TrimSpace(previewSource) == "" {
		previewSource = buildDeterministicWorkflowWriteupMarkdown(run, stages, "", customInstructions, locale)
	}
	preview := truncateRunes(strings.TrimSpace(previewSource), 500)
	fullSummary := summaryHead
	if preview != "" {
		fullSummary += "\n\n" + preview
	}

	return workflow.NodeExecOutcome{
		Passed:        true,
		Confidence:    0.95,
		Summary:       fullSummary,
		EvidenceCount: len(savedPaths) + upstreamEvidenceCount,
		Artifacts:     savedPaths,
		Reflection:    strings.Join(reflectionNotes, "; "),
		SwarmLaneID:   laneRole,
	}, nil
}

func buildWorkflowEvidenceMarkdown(run *workflow.WorkflowRun, stages []workflowStageSnapshot, includeEvidence bool) string {
	var b strings.Builder
	b.WriteString("## Iterative RE Workflow Execution Record\n")
	if run != nil {
		fmt.Fprintf(&b, "- Workflow: %s (`%s`)\n", firstNonEmpty(run.WorkflowName, run.WorkflowID), run.WorkflowID)
		fmt.Fprintf(&b, "- Run ID: `%s`\n", run.ID)
		fmt.Fprintf(&b, "- Mission Goal: %s\n", strings.TrimSpace(run.Goal))
		if strings.TrimSpace(run.Platform) != "" {
			fmt.Fprintf(&b, "- Platform: %s\n", strings.TrimSpace(run.Platform))
		}
		if tp := firstNonEmpty(run.TargetPath, run.TargetAPK); tp != "" {
			fmt.Fprintf(&b, "- Target Artifact: `%s`\n", tp)
		}
		fmt.Fprintf(&b, "- Iteration Progress: %d / %d (Goal Achieved: %v)\n", run.CurrentIteration, run.MaxIterations, run.GoalAchieved)
	}
	if !includeEvidence {
		return strings.TrimSpace(b.String())
	}

	if len(stages) > 0 {
		b.WriteString("\n### Upstream Stage Outputs\n")
		for _, st := range stages {
			fmt.Fprintf(&b, "- **%s** (`%s`, status=%s, iter=%d, evidence=%d)\n",
				st.Label, st.NodeID, st.Status, st.Iteration, st.EvidenceCount)
			if st.Summary != "" {
				fmt.Fprintf(&b, "  - Summary: %s\n", truncateRunes(st.Summary, 1600))
			}
			if st.Reflection != "" {
				fmt.Fprintf(&b, "  - Reflection: %s\n", truncateRunes(st.Reflection, 600))
			}
			if st.Error != "" {
				fmt.Fprintf(&b, "  - Error: %s\n", truncateRunes(st.Error, 300))
			}
			if len(st.Artifacts) > 0 {
				fmt.Fprintf(&b, "  - Artifacts: %s\n", strings.Join(st.Artifacts, ", "))
			}
		}
	}

	if run != nil && len(run.Iterations) > 0 {
		b.WriteString("\n### Self-Loop Iteration Reflections\n")
		for _, it := range run.Iterations {
			fmt.Fprintf(&b, "- **Iter %d** (`%s` -> `%s`, reason=%s)\n",
				it.Iteration, it.TriggerNodeID, it.LoopBackToID, it.Reason)
			if strings.TrimSpace(it.FailureSummary) != "" {
				fmt.Fprintf(&b, "  - Failure Summary: %s\n", truncateRunes(strings.TrimSpace(it.FailureSummary), 600))
			}
			if strings.TrimSpace(it.NextDirective) != "" {
				fmt.Fprintf(&b, "  - Injected Directive: %s\n", truncateRunes(strings.TrimSpace(it.NextDirective), 600))
			}
		}
	}

	return strings.TrimSpace(b.String())
}

func buildDeterministicWorkflowWriteupMarkdown(
	run *workflow.WorkflowRun,
	stages []workflowStageSnapshot,
	caseContextSummary string,
	customInstructions string,
	locale string,
) string {
	var b strings.Builder
	isZH := locale == "zh-CN"
	now := time.Now().UTC().Format("2006-01-02 15:04 UTC")

	goal := "Reverse Engineering Assessment"
	runID := "run"
	if run != nil {
		if trimmedGoal := strings.TrimSpace(run.Goal); trimmedGoal != "" {
			goal = trimmedGoal
		}
		runID = firstNonEmpty(strings.TrimSpace(run.ID), runID)
	}
	if isZH {
		fmt.Fprintf(&b, "# 逆向工程技术分析报告：%s\n\n", goal)
	} else {
		fmt.Fprintf(&b, "# Reverse Engineering Technical Writeup: %s\n\n", goal)
	}

	b.WriteString("| Field | Observed Value |\n")
	b.WriteString("| --- | --- |\n")
	if run != nil {
		fmt.Fprintf(&b, "| Workflow | `%s` (%s) |\n", run.WorkflowID, firstNonEmpty(run.WorkflowName, run.WorkflowID))
		fmt.Fprintf(&b, "| Run ID | `%s` |\n", runID)
		fmt.Fprintf(&b, "| Platform | `%s` |\n", firstNonEmpty(run.Platform, "auto"))
		fmt.Fprintf(&b, "| Target Path | `%s` |\n", firstNonEmpty(run.TargetPath, run.TargetAPK, "N/A"))
		fmt.Fprintf(&b, "| Case ID | `%s` |\n", firstNonEmpty(run.CaseID, "N/A"))
		fmt.Fprintf(&b, "| Iterations | %d / %d |\n", run.CurrentIteration, run.MaxIterations)
		fmt.Fprintf(&b, "| Goal Achieved | `%v` |\n", run.GoalAchieved)
	}
	fmt.Fprintf(&b, "| Generated At | %s |\n\n", now)

	b.WriteString("## 1. Executive Summary\n\n")
	fmt.Fprintf(&b, "This report consolidates automated evidence collected during workflow run `%s` for mission: **%s**.\n\n", runID, goal)
	if customInstructions != "" {
		b.WriteString("### Custom Section Focus\n\n")
		b.WriteString(customInstructions + "\n\n")
	}

	b.WriteString("## 2. Pipeline Stage Findings\n\n")
	if len(stages) == 0 {
		b.WriteString("No upstream stage evidence recorded.\n\n")
	} else {
		b.WriteString("| Stage | Status | Iteration | Evidence | Summary |\n")
		b.WriteString("| --- | --- | --- | --- | --- |\n")
		for _, st := range stages {
			summaryCell := strings.ReplaceAll(truncateRunes(firstNonEmpty(st.Summary, st.Error, "No summary"), 180), "\n", " ")
			summaryCell = strings.ReplaceAll(summaryCell, "|", "\\|")
			fmt.Fprintf(&b, "| %s (`%s`) | %s | %d | %d | %s |\n",
				st.Label, st.NodeID, st.Status, st.Iteration, st.EvidenceCount, summaryCell)
		}
		b.WriteByte('\n')
		for _, st := range stages {
			fmt.Fprintf(&b, "### %s (`%s`)\n\n", st.Label, st.NodeID)
			if st.Summary != "" {
				b.WriteString(st.Summary + "\n\n")
			}
			if st.Reflection != "" {
				fmt.Fprintf(&b, "> Reflection: %s\n\n", st.Reflection)
			}
			if st.Error != "" {
				fmt.Fprintf(&b, "> Error: `%s`\n\n", st.Error)
			}
		}
	}

	if run != nil && len(run.Iterations) > 0 {
		b.WriteString("## 3. Self-Loop Convergence Log\n\n")
		b.WriteString("| Iter | Trigger Node | Loop Target | Reason | Failure Summary |\n")
		b.WriteString("| --- | --- | --- | --- | --- |\n")
		for _, it := range run.Iterations {
			failCell := strings.ReplaceAll(truncateRunes(strings.TrimSpace(it.FailureSummary), 180), "\n", " ")
			failCell = strings.ReplaceAll(failCell, "|", "\\|")
			fmt.Fprintf(&b, "| %d | `%s` | `%s` | %s | %s |\n",
				it.Iteration, it.TriggerNodeID, it.LoopBackToID, it.Reason, failCell)
		}
		b.WriteByte('\n')
	}

	var allArts []string
	seenArt := make(map[string]struct{})
	for _, st := range stages {
		for _, a := range st.Artifacts {
			clean := strings.TrimSpace(a)
			if clean == "" {
				continue
			}
			if _, ok := seenArt[clean]; ok {
				continue
			}
			seenArt[clean] = struct{}{}
			allArts = append(allArts, clean)
		}
	}
	b.WriteString("## 4. Collected Artifacts\n\n")
	if len(allArts) == 0 {
		b.WriteString("- No upstream artifacts recorded.\n\n")
	} else {
		for _, a := range allArts {
			fmt.Fprintf(&b, "- `%s`\n", a)
		}
		b.WriteByte('\n')
	}

	if strings.TrimSpace(caseContextSummary) != "" {
		b.WriteString("## 5. Active Case & Blackboard Evidence\n\n")
		b.WriteString(truncateRunes(strings.TrimSpace(caseContextSummary), 8000) + "\n")
	}

	return strings.TrimSpace(b.String()) + "\n"
}

func buildDeterministicWorkflowWriteupHTML(
	run *workflow.WorkflowRun,
	stages []workflowStageSnapshot,
	caseContextSummary string,
	customInstructions string,
	locale string,
	author string,
) string {
	langAttr := "en"
	if locale == "zh-CN" {
		langAttr = "zh-CN"
	}
	goal := "Reverse Engineering Technical Report"
	runID := "run"
	wfName := "Iterative RE Workflow"
	platform := "auto"
	target := "N/A"
	iterText := "1 / 1"
	verdictBadge := "Unproven"
	if run != nil {
		goal = firstNonEmpty(strings.TrimSpace(run.Goal), goal)
		runID = firstNonEmpty(strings.TrimSpace(run.ID), runID)
		wfName = firstNonEmpty(strings.TrimSpace(run.WorkflowName), strings.TrimSpace(run.WorkflowID), wfName)
		platform = firstNonEmpty(strings.TrimSpace(run.Platform), platform)
		target = firstNonEmpty(strings.TrimSpace(run.TargetPath), strings.TrimSpace(run.TargetAPK), target)
		iterText = fmt.Sprintf("%d / %d", run.CurrentIteration, run.MaxIterations)
		if run.GoalAchieved {
			verdictBadge = "Confirmed"
		}
	}
	dateStr := time.Now().UTC().Format("2006-01-02")
	authorName := firstNonEmpty(strings.TrimSpace(author), "CAP")

	var stagesRows strings.Builder
	var stagesDetail strings.Builder
	var artifactItems strings.Builder
	seenArt := make(map[string]struct{})
	for _, st := range stages {
		fmt.Fprintf(&stagesRows, "<tr><td><code>%s</code> (%s)</td><td><span class=\"evidence\">%s</span></td><td>%d</td><td>%d</td><td>%s</td></tr>\n",
			html.EscapeString(st.NodeID),
			html.EscapeString(st.Label),
			html.EscapeString(st.Status),
			st.Iteration,
			st.EvidenceCount,
			html.EscapeString(truncateRunes(firstNonEmpty(st.Summary, st.Error, "No summary"), 220)),
		)
		fmt.Fprintf(&stagesDetail, "<h3>%s (<code>%s</code>)</h3>\n", html.EscapeString(st.Label), html.EscapeString(st.NodeID))
		if st.Summary != "" {
			fmt.Fprintf(&stagesDetail, "<pre class=\"term\">%s</pre>\n", html.EscapeString(truncateRunes(st.Summary, 2500)))
		}
		if st.Reflection != "" {
			fmt.Fprintf(&stagesDetail, "<div class=\"callout warn\"><strong>Reflection.</strong> %s</div>\n", html.EscapeString(st.Reflection))
		}
		for _, a := range st.Artifacts {
			clean := strings.TrimSpace(a)
			if clean == "" {
				continue
			}
			if _, ok := seenArt[clean]; ok {
				continue
			}
			seenArt[clean] = struct{}{}
			fmt.Fprintf(&artifactItems, "<li><code>%s</code></li>\n", html.EscapeString(clean))
		}
	}
	if stagesRows.Len() == 0 {
		stagesRows.WriteString("<tr><td colspan=\"5\">No upstream stages recorded.</td></tr>\n")
	}
	if artifactItems.Len() == 0 {
		artifactItems.WriteString("<li>No upstream artifacts recorded.</li>\n")
	}

	var iterHTML strings.Builder
	if run != nil && len(run.Iterations) > 0 {
		iterHTML.WriteString("<h2>3. Self-Loop Convergence Log</h2>\n<table><thead><tr><th>Iter</th><th>Trigger</th><th>Loop Target</th><th>Reason</th><th>Failure Summary</th></tr></thead><tbody>\n")
		for _, it := range run.Iterations {
			fmt.Fprintf(&iterHTML, "<tr><td>%d</td><td><code>%s</code></td><td><code>%s</code></td><td>%s</td><td>%s</td></tr>\n",
				it.Iteration,
				html.EscapeString(it.TriggerNodeID),
				html.EscapeString(it.LoopBackToID),
				html.EscapeString(it.Reason),
				html.EscapeString(truncateRunes(strings.TrimSpace(it.FailureSummary), 220)),
			)
		}
		iterHTML.WriteString("</tbody><caption><span class=\"fl\">Table 2.</span> Self-Loop Iteration Transitions.</caption></table>\n")
	}

	var customHTML string
	if strings.TrimSpace(customInstructions) != "" {
		customHTML = fmt.Sprintf("<div class=\"callout\"><strong>Custom Section Instructions.</strong> %s</div>\n", html.EscapeString(customInstructions))
	}

	var caseHTML string
	if strings.TrimSpace(caseContextSummary) != "" {
		caseHTML = fmt.Sprintf("<h2>5. Active Case &amp; Blackboard Evidence</h2>\n<pre class=\"term\">%s</pre>\n",
			html.EscapeString(truncateRunes(strings.TrimSpace(caseContextSummary), 8000)))
	}

	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="%s">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>%s — %s</title>
  <style>
*{margin:0;padding:0;box-sizing:border-box}
body{background:#e9e9ec;color:#1a1a1a;padding:2.4rem 1rem;font-family:"Latin Modern Roman",Georgia,"Times New Roman","Songti SC",STSong,SimSun,serif;line-height:1.75;font-size:16px}
.paper{max-width:820px;margin:0 auto;background:#fff;border:1px solid #d8d8d8;padding:3.6rem 4rem 3rem;box-shadow:0 2px 14px rgba(0,0,0,.08)}
.title{text-align:center;font-size:1.55rem;font-weight:700;line-height:1.4}
.subtitle{text-align:center;font-size:.98rem;color:#333;margin-top:.45rem}
.byline{text-align:center;margin-top:1.1rem;font-size:.92rem;color:#333}
.rule{border:none;border-top:1px solid #ccc;margin:1.5rem 0}
.abstract{margin:1.2rem 1.8rem 0;font-size:.9rem;line-height:1.7;color:#222}
.abstract .lab{font-weight:700}
h2{font-size:1.14rem;font-weight:700;margin:1.8rem 0 .55rem;color:#111}
h3{font-size:1rem;font-weight:700;margin:1.1rem 0 .35rem;color:#1a1a1a}
p{font-size:.95rem;margin:.5rem 0;color:#1a1a1a}
ul{margin:.4rem 0 .7rem 1.6rem;font-size:.92rem}
code{font-family:"SF Mono",Menlo,Consolas,monospace;background:#f4f4f6;border:1px solid #e2e2e6;border-radius:3px;padding:0 3px;font-size:.82em;color:#7a1f6b;word-break:break-all}
figure{margin:1.2rem 0}
.dg{background:#fff;border:1px solid #e2e2e6;border-radius:4px;padding:.9rem;overflow-x:auto}
.dg svg{width:100%%;min-width:640px;display:block}
figcaption{text-align:center;font-size:.84rem;color:#333;margin-top:.55rem}
figcaption .fl,caption .fl{font-weight:700}
table{border-collapse:collapse;width:100%%;font-size:.85rem;margin:.4rem 0 1.1rem}
caption{caption-side:bottom;text-align:center;font-size:.84rem;color:#333;margin-top:.5rem}
th,td{border:1px solid #cfcfd4;padding:7px 10px;text-align:left;vertical-align:top}
th{background:#f2f2f4;font-weight:700;color:#222}
.callout{margin:.85rem 0;padding:.7rem .9rem;border-left:3px solid #0b5cad;background:#f4f8fc;font-size:.9rem;line-height:1.65}
.callout.warn{border-left-color:#b45309;background:#fff9ef}
pre.term{background:#f6f8fa;border:1px solid #e2e2e6;border-radius:5px;padding:.7rem .9rem;font-family:"SF Mono",Menlo,Consolas,monospace;font-size:.76rem;line-height:1.55;overflow-x:auto;margin:.6rem 0;white-space:pre-wrap;word-break:break-word;color:#24292f}
.evidence{font-family:"SF Mono",Menlo,Consolas,monospace;font-size:.72rem;border:1px solid #cfd7df;border-radius:3px;padding:1px 4px;white-space:nowrap;color:#334155;background:#f8fafc}
  </style>
</head>
<body>
  <div class="paper">
    <div class="title">RE Technical Writeup: %s</div>
    <div class="subtitle">%s · Run %s</div>
    <div class="byline">Author:&nbsp;<strong style="font-family:'SF Mono',Menlo,Consolas,monospace">%s</strong>&nbsp;&nbsp;·&nbsp;&nbsp;Date:&nbsp;%s</div>
    <hr class="rule">
    <div class="abstract"><span class="lab">Abstract — </span>Automated reverse-engineering evidence report synthesized from workflow <code>%s</code> targeting <code>%s</code> on platform <code>%s</code> (iterations: %s, verdict: <span class="evidence">%s</span>).</div>
    %s
    <hr class="rule">
    <h2>1. Execution Architecture &amp; Evidence Flow</h2>
    <figure>
      <div class="dg">
        <svg viewBox="0 0 760 150" xmlns="http://www.w3.org/2000/svg" font-family="Georgia,'Songti SC',serif">
          <defs>
            <marker id="wf-arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b"/>
            </marker>
          </defs>
          <line x1="178" y1="74" x2="206" y2="74" stroke="#64748b" stroke-width="1.5" marker-end="url(#wf-arr)"/>
          <line x1="366" y1="74" x2="394" y2="74" stroke="#64748b" stroke-width="1.5" marker-end="url(#wf-arr)"/>
          <line x1="554" y1="74" x2="582" y2="74" stroke="#64748b" stroke-width="1.5" marker-end="url(#wf-arr)"/>
          <rect x="20" y="34" width="158" height="80" rx="5" fill="#f1f5f9" stroke="#94a3b8" stroke-width="1.4"/>
          <text x="99" y="64" text-anchor="middle" font-size="11.5" font-weight="700" fill="#334155">1. Target Intake</text>
          <text x="99" y="88" text-anchor="middle" font-size="10" fill="#475569">%s</text>
          <rect x="208" y="34" width="158" height="80" rx="5" fill="#f0f9ff" stroke="#0891b2" stroke-width="1.4"/>
          <text x="287" y="64" text-anchor="middle" font-size="11.5" font-weight="700" fill="#0e7490">2. Iterative RE</text>
          <text x="287" y="88" text-anchor="middle" font-size="10" fill="#475569">Stages: %d · Iter %s</text>
          <rect x="396" y="34" width="158" height="80" rx="5" fill="#ecfdf5" stroke="#059669" stroke-width="1.4"/>
          <text x="475" y="64" text-anchor="middle" font-size="11.5" font-weight="700" fill="#047857">3. Verdict</text>
          <text x="475" y="88" text-anchor="middle" font-size="10" fill="#475569">%s</text>
          <rect x="584" y="34" width="156" height="80" rx="5" fill="#fffbeb" stroke="#d97706" stroke-width="1.4"/>
          <text x="662" y="64" text-anchor="middle" font-size="11.5" font-weight="700" fill="#b45309">4. RE Writeup</text>
          <text x="662" y="88" text-anchor="middle" font-size="10" fill="#475569">Self-Contained HTML</text>
        </svg>
      </div>
      <figcaption><span class="fl">Figure 1.</span> Automated workflow execution and writeup pipeline summary.</figcaption>
    </figure>
    <h2>2. Stage Evidence Summary</h2>
    <table>
      <thead><tr><th>Stage</th><th>Status</th><th>Iter</th><th>Evidence</th><th>Summary</th></tr></thead>
      <tbody>%s</tbody>
      <caption><span class="fl">Table 1.</span> Upstream Workflow Stage Outcomes.</caption>
    </table>
    %s
    %s
    <h2>4. Collected Artifacts</h2>
    <ul>%s</ul>
    %s
  </div>
</body>
</html>
`,
		langAttr,
		html.EscapeString(goal), html.EscapeString(authorName),
		html.EscapeString(goal),
		html.EscapeString(wfName), html.EscapeString(runID),
		html.EscapeString(authorName), dateStr,
		html.EscapeString(wfName), html.EscapeString(target), html.EscapeString(platform), html.EscapeString(iterText), html.EscapeString(verdictBadge),
		customHTML,
		html.EscapeString(truncateRunes(filepath.Base(target), 22)),
		len(stages), html.EscapeString(iterText),
		html.EscapeString(verdictBadge),
		stagesRows.String(),
		stagesDetail.String(),
		iterHTML.String(),
		artifactItems.String(),
		caseHTML,
	)
}

func configString(cfg map[string]any, key string) string {
	if len(cfg) == 0 {
		return ""
	}
	v, ok := cfg[key]
	if !ok || v == nil {
		return ""
	}
	switch typed := v.(type) {
	case string:
		return typed
	default:
		return fmt.Sprint(typed)
	}
}

func configBool(cfg map[string]any, key string, def bool) bool {
	if len(cfg) == 0 {
		return def
	}
	v, ok := cfg[key]
	if !ok || v == nil {
		return def
	}
	switch typed := v.(type) {
	case bool:
		return typed
	case string:
		switch strings.ToLower(strings.TrimSpace(typed)) {
		case "true", "1", "yes":
			return true
		case "false", "0", "no":
			return false
		default:
			return def
		}
	default:
		return def
	}
}

func redactProfileKey(s, apiKey string) string {
	k := strings.TrimSpace(apiKey)
	if k == "" || s == "" {
		return s
	}
	return strings.ReplaceAll(s, k, "[REDACTED]")
}

func resolveSwarmRoleForNode(node workflow.WorkflowNode) string {
	switch strings.ToLower(strings.TrimSpace(node.Role)) {
	case ai.SwarmRoleStatic, "static", "static_analyst":
		return ai.SwarmRoleStatic
	case ai.SwarmRoleDynamic, "dynamic", "dynamic_debugger":
		return ai.SwarmRoleDynamic
	case ai.SwarmRoleAlgo, "algo", "algo_restorer", "verifier", "emulator", "parity-verifier", "parity_verifier":
		return ai.SwarmRoleAlgo
	case ai.SwarmRoleDeploy, "deploy", "service_deployer", "gateway":
		return ai.SwarmRoleDeploy
	}
	switch node.Kind {
	case workflow.NodeKindDynamicHook:
		return ai.SwarmRoleDynamic
	case workflow.NodeKindEmulate, workflow.NodeKindRestoreAlgo, workflow.NodeKindVerifyParity:
		return ai.SwarmRoleAlgo
	case workflow.NodeKindPublishGateway:
		return ai.SwarmRoleDeploy
	default:
		return ai.SwarmRoleStatic
	}
}

func buildSwarmNodeTaskPrompt(run *workflow.WorkflowRun, node workflow.WorkflowNode, iteration int, feedbackDirective string) string {
	var parts []string
	parts = append(parts, fmt.Sprintf("Workflow Step: %s (kind=%s, iteration %d/%d)", node.Label, node.Kind, iteration, run.MaxIterations))
	if strings.TrimSpace(node.Prompt) != "" {
		parts = append(parts, "Step Objective: "+strings.TrimSpace(node.Prompt))
	}
	parts = append(parts, "Overall Mission: "+strings.TrimSpace(run.Goal))
	if strings.TrimSpace(feedbackDirective) != "" {
		parts = append(parts, "Self-Loop Feedback & Operator Steering:\n"+strings.TrimSpace(feedbackDirective))
	}
	return strings.Join(parts, "\n\n")
}

func extractOutcomeFromSwarmSession(sess *ai.SwarmSession, role string, node workflow.WorkflowNode) workflow.NodeExecOutcome {
	outcome := workflow.NodeExecOutcome{
		SwarmLaneID: role,
	}
	if sess == nil {
		outcome.Passed = false
		outcome.Error = "swarm returned empty session"
		return outcome
	}
	outcome.SessionID = strings.TrimSpace(sess.ID)

	var lane *ai.SwarmAgentLane
	for i := range sess.Lanes {
		if sess.Lanes[i].Role == role {
			lane = &sess.Lanes[i]
			break
		}
	}

	var artifacts []string
	seenArt := make(map[string]struct{})
	evidenceCount := 0
	for _, entry := range sess.Blackboard {
		if entry.Role == role || role == "" {
			evidenceCount++
		}
		if art := strings.TrimSpace(entry.ArtifactPath); art != "" {
			if _, ok := seenArt[art]; !ok {
				seenArt[art] = struct{}{}
				artifacts = append(artifacts, art)
			}
		}
	}
	if evidenceCount == 0 {
		evidenceCount = len(sess.Blackboard)
	}
	outcome.EvidenceCount = evidenceCount
	outcome.Artifacts = artifacts

	if lane == nil {
		outcome.Passed = sess.Status == ai.SwarmStatusCompleted
		if sess.Synthesis != nil {
			outcome.Summary = strings.TrimSpace(sess.Synthesis.ExecutiveSummary)
		}
		if !outcome.Passed {
			outcome.Error = firstNonEmpty(sess.LastError, fmt.Sprintf("swarm lane %s missing in session", role))
		}
		return outcome
	}

	outcome.Confidence = lane.Confidence
	outcome.Summary = firstNonEmpty(strings.TrimSpace(lane.Conclusion), strings.Join(lane.KeyFindings, "; "))
	outcome.Error = strings.TrimSpace(lane.Error)

	parityVerified := sess.Milestones != nil && sess.Milestones[ai.SwarmMilestoneParityVerified] == ai.MilestoneStatusVerified
	laneCompleted := lane.Status == ai.SwarmLaneStatusCompleted && outcome.Error == ""
	laneConfirmed := laneCompleted && strings.EqualFold(strings.TrimSpace(lane.Verdict), ai.HarnessVerdictConfirmed)

	if node.Kind == workflow.NodeKindVerifyParity {
		outcome.GoalAchieved = parityVerified || (laneConfirmed && lane.Confidence >= 0.75)
		outcome.Passed = laneCompleted && (outcome.GoalAchieved || (!strings.EqualFold(strings.TrimSpace(lane.Verdict), ai.HarnessVerdictUnproven) && lane.Confidence >= 0.70))
		if !outcome.Passed || !outcome.GoalAchieved {
			var reflParts []string
			if outcome.Error != "" {
				reflParts = append(reflParts, outcome.Error)
			}
			if strings.TrimSpace(lane.Conclusion) != "" {
				reflParts = append(reflParts, strings.TrimSpace(lane.Conclusion))
			}
			if sess.Synthesis != nil && len(sess.Synthesis.RemainingGaps) > 0 {
				reflParts = append(reflParts, "Remaining gaps: "+strings.Join(sess.Synthesis.RemainingGaps, "; "))
			}
			if len(reflParts) == 0 {
				reflParts = append(reflParts, fmt.Sprintf("Parity verification did not reach confirmed verdict (verdict=%q, confidence=%.2f).", lane.Verdict, lane.Confidence))
			}
			outcome.Reflection = strings.Join(reflParts, " | ")
		}
		return outcome
	}

	outcome.Passed = laneCompleted
	if !outcome.Passed {
		outcome.Reflection = firstNonEmpty(outcome.Error, outcome.Summary, fmt.Sprintf("Lane %s ended with status %s.", role, lane.Status))
	} else if len(lane.KeyFindings) > 0 {
		outcome.Reflection = strings.Join(lane.KeyFindings, "; ")
	}
	if parityVerified && node.Kind == workflow.NodeKindPublishGateway {
		outcome.GoalAchieved = true
	}
	return outcome
}
