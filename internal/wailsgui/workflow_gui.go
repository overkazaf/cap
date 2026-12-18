package wailsgui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/overkazaf/cap/internal/ai"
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
	cfg := mgr.GetPublicConfig()
	return len(cfg.Profiles) > 0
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
