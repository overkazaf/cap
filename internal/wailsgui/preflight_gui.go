package wailsgui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/pkgvault"
	"github.com/overkazaf/cap/internal/workflow"
)

const (
	defaultPreflightADBMatchTimeout = 1500 * time.Millisecond
	discoveryDeviceLookupTimeout    = 2 * time.Second
)

var (
	preflightTestHooksMu         sync.RWMutex
	preflightADBMatchTimeout     = defaultPreflightADBMatchTimeout
	discoverPackageSourcesOptsFn func(a *App, base pkgvault.SourceDiscoveryOptions) pkgvault.SourceDiscoveryOptions
)

// ==================== Pre-Flight Intent & Target Alignment RPC ====================

// PreflightSwarmLaunch runs CAP's deterministic, zero-token intent recognition
// and target alignment check before launching an AI Swarm or One-Shot Reverse
// campaign. It hydrates active Case metadata, resolves PackageID -> file path,
// inspects on-disk Vault artifacts, and returns structured issues and remediation
// actions so stale or mismatched targets never burn tokens.
func (a *App) PreflightSwarmLaunch(req ai.PreflightLaunchRequest) (*ai.PreflightCheckResult, error) {
	explicitTargetPath := strings.TrimSpace(req.TargetPath)
	explicitTargetAPK := strings.TrimSpace(req.TargetAPK)
	explicitPackageID := strings.TrimSpace(req.PackageID)

	// 1. Hydrate active Case metadata when CaseID is provided or an active case exists,
	//    unless the operator explicitly requested unbinding the stale/active target.
	if !req.UnbindStaleTarget {
		if c := a.lookupCurrentBoundCase(req.CaseID); c != nil {
			if strings.TrimSpace(req.CaseID) == "" {
				req.CaseID = strings.TrimSpace(c.ID)
			}
			if strings.TrimSpace(req.CaseName) == "" {
				req.CaseName = strings.TrimSpace(c.Name)
			}
			if strings.TrimSpace(req.CasePackageName) == "" {
				req.CasePackageName = strings.TrimSpace(c.PackageName)
			}
			// Only inherit the Case's TargetAPK when the caller did not specify a target path, APK, or PackageID.
			if explicitTargetPath == "" && explicitTargetAPK == "" && explicitPackageID == "" {
				req.TargetAPK = strings.TrimSpace(c.TargetAPK)
			}
		}
	} else if explicitTargetPath == "" && explicitTargetAPK == "" && explicitPackageID == "" {
		// Explicit unbind without a replacement target: never re-inject or carry stale Case identity.
		req.CaseID = ""
		req.CaseName = ""
		req.CasePackageName = ""
		req.TargetAPK = ""
		req.TargetPath = ""
		req.PackageID = ""
	}

	// 2. Resolve PackageID -> Vault file path and collect on-disk Vault inventory.
	var vaultItems []ai.PreflightVaultItem
	if pkgVaultMgr, pvErr := a.ensurePkgVault(); pvErr == nil && pkgVaultMgr != nil {
		if explicitPackageID != "" {
			if item, getErr := pkgVaultMgr.Get(explicitPackageID); getErr == nil && item != nil {
				if strings.TrimSpace(req.TargetPath) == "" {
					req.TargetPath = strings.TrimSpace(item.FilePath)
				}
				if strings.TrimSpace(req.TargetPlatform) == "" {
					req.TargetPlatform = strings.ToLower(strings.TrimSpace(item.Platform))
				}
				if strings.TrimSpace(req.CasePackageName) == "" {
					req.CasePackageName = firstNonEmpty(strings.TrimSpace(item.PackageName), strings.TrimSpace(item.Name))
				}
				if strings.TrimSpace(req.TargetAPK) == "" && isAndroidPackageExt(req.TargetPath) {
					req.TargetAPK = req.TargetPath
				}
			}
		}

		if listResp, listErr := pkgVaultMgr.List(pkgvault.ListFilter{}); listErr == nil && listResp != nil {
			vaultItems = make([]ai.PreflightVaultItem, 0, len(listResp.Packages))
			for _, item := range listResp.Packages {
				if item == nil {
					continue
				}
				rawPath := strings.TrimSpace(item.FilePath)
				cleanPath := ""
				existsOnDisk := false
				fileSize := item.SizeBytes
				if rawPath != "" {
					cleanPath = filepath.Clean(expandLeadingTilde(rawPath))
					if fi, statErr := os.Stat(cleanPath); statErr == nil {
						existsOnDisk = true
						if !fi.IsDir() && fi.Size() > 0 {
							fileSize = fi.Size()
						}
					}
				}
				fileName := strings.TrimSpace(item.FileName)
				if fileName == "" && cleanPath != "" {
					fileName = filepath.Base(cleanPath)
				}
				vaultItems = append(vaultItems, ai.PreflightVaultItem{
					ID:           strings.TrimSpace(item.ID),
					Name:         firstNonEmpty(strings.TrimSpace(item.Name), strings.TrimSpace(item.AppLabel), fileName),
					FileName:     fileName,
					FilePath:     cleanPath,
					PackageName:  strings.TrimSpace(item.PackageName),
					Platform:     strings.ToLower(strings.TrimSpace(item.Platform)),
					Version:      strings.TrimSpace(item.VersionName),
					FileSize:     fileSize,
					ExistsOnDisk: existsOnDisk,
				})
			}
		}
	}

	result := ai.EvaluateSwarmPreflight(req, vaultItems)
	if result != nil && result.Status == ai.PreflightStatusNeedsClarification &&
		(result.Intent.DetectedPlatform == "" || result.Intent.DetectedPlatform == "android") {
		if deviceMatches := a.fastMatchConnectedADBDevice(req.Goal, result.Intent.ExtractedTargets); len(deviceMatches) > 0 {
			result = ai.EvaluateSwarmPreflightWithDevices(req, vaultItems, deviceMatches)
		}
	}
	a.populatePreflightRecommendedWorkflow(result, req)
	return result, nil
}

func (a *App) populatePreflightRecommendedWorkflow(res *ai.PreflightCheckResult, req ai.PreflightLaunchRequest) {
	if res == nil {
		return
	}
	targetPath := firstNonEmpty(
		strings.TrimSpace(res.BoundTarget.FilePath),
		strings.TrimSpace(req.TargetPath),
		strings.TrimSpace(req.TargetAPK),
	)
	platform := firstNonEmpty(
		strings.TrimSpace(res.Intent.DetectedPlatform),
		strings.TrimSpace(res.Intent.RequestedPlatform),
		strings.TrimSpace(res.BoundTarget.Platform),
	)
	recReq := workflow.RecommendRequest{
		IntentKind: res.Intent.Kind,
		Platform:   platform,
		Goal:       req.Goal,
		TargetPath: targetPath,
	}

	var recs []workflow.WorkflowRecommendation
	if wfMgr, err := a.ensureWorkflowManager(); err == nil && wfMgr != nil {
		recs = wfMgr.RecommendWorkflows(recReq)
	} else {
		recs = workflow.RecommendWorkflowsWithTarget(
			workflow.BuiltinPresets(),
			recReq.IntentKind,
			recReq.Platform,
			recReq.Goal,
			recReq.TargetPath,
			recReq.HasHardening,
		)
	}
	if len(recs) > 0 {
		res.Intent.RecommendedWorkflowID = recs[0].WorkflowID
		res.Intent.RecommendedWorkflowName = recs[0].WorkflowName
	}
}

// DiscoverPackageSources runs CAP's safe, read-only package source discovery
// engine across connected ADB devices, direct/landing-page URLs, GitHub Releases,
// and F-Droid, returning ranked candidate metadata for explicit user confirmation.
func (a *App) DiscoverPackageSources(req pkgvault.SourceDiscoveryRequest) (*pkgvault.SourceDiscoveryResult, error) {
	a.mu.Lock()
	ghToken := ""
	fdroidMirror := ""
	if a.settings != nil {
		ghToken = strings.TrimSpace(a.settings["github_token"])
		fdroidMirror = strings.TrimSpace(a.settings["fdroid_mirror"])
	}
	a.mu.Unlock()
	if ghToken == "" {
		ghToken = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	}

	opts := pkgvault.SourceDiscoveryOptions{
		GitHubToken:      ghToken,
		FDroidMirrorBase: fdroidMirror,
		ProxyURL:         a.configuredOutboundProxyURL(),
		SelfProxyAddrs:   a.selfMITMProxyAddrs(),
		AllowLoopback:    false,
		Timeout:          10 * time.Second,
		DevicePackagesFn: func(ctx context.Context, serial string) (string, string, []pkgvault.DeviceAppEntry, error) {
			mgr, err := a.ensurePkgVault()
			if err != nil || mgr == nil {
				return "", "", nil, err
			}
			devCtx, cancel := context.WithTimeout(ctx, discoveryDeviceLookupTimeout)
			defer cancel()
			return mgr.SnapshotDeviceAppsForDiscovery(devCtx, serial)
		},
	}

	preflightTestHooksMu.RLock()
	overrideFn := discoverPackageSourcesOptsFn
	preflightTestHooksMu.RUnlock()
	if overrideFn != nil {
		opts = overrideFn(a, opts)
	}

	return pkgvault.DiscoverPackageSources(a.pkgVaultBaseContext(), req, opts)
}

func (a *App) fastMatchConnectedADBDevice(goal string, targets []string) []ai.PreflightDeviceMatch {
	if strings.TrimSpace(goal) == "" && len(targets) == 0 {
		return nil
	}

	preflightTestHooksMu.RLock()
	timeout := preflightADBMatchTimeout
	preflightTestHooksMu.RUnlock()
	if timeout <= 0 {
		timeout = defaultPreflightADBMatchTimeout
	}

	devCtx, cancel := context.WithTimeout(a.pkgVaultBaseContext(), timeout)
	defer cancel()

	resultCh := make(chan []ai.PreflightDeviceMatch, 1)
	go func() {
		mgr, err := a.ensurePkgVault()
		if err != nil || mgr == nil {
			resultCh <- nil
			return
		}
		serial, model, pkgs, err := mgr.SnapshotDeviceAppsForDiscovery(devCtx, "")
		if err != nil || len(pkgs) == 0 {
			resultCh <- nil
			return
		}
		matched := pkgvault.MatchDeviceApps(goal, targets, serial, model, pkgs)
		if len(matched) == 0 {
			resultCh <- nil
			return
		}
		out := make([]ai.PreflightDeviceMatch, 0, len(matched))
		for _, m := range matched {
			out = append(out, ai.PreflightDeviceMatch{
				DeviceSerial: m.DeviceSerial,
				DeviceModel:  m.DeviceModel,
				PackageName:  m.PackageName,
				AppName:      m.AppName,
				Score:        m.Score,
			})
		}
		resultCh <- out
	}()

	select {
	case matches := <-resultCh:
		return matches
	case <-devCtx.Done():
		return nil
	}
}

func (a *App) lookupCurrentBoundCase(caseID string) *notes.Case {
	notesMgr, err := a.ensureNotesManager()
	if err != nil || notesMgr == nil {
		return nil
	}
	trimmed := strings.TrimSpace(caseID)
	if trimmed != "" && trimmed != defaultScratchpadCaseID {
		if loaded, getErr := notesMgr.GetCase(trimmed); getErr == nil && loaded != nil {
			return loaded
		}
		return nil
	}
	return notesMgr.GetActiveCase()
}

func sameCleanPath(p1, p2 string) bool {
	c1 := strings.TrimSpace(p1)
	c2 := strings.TrimSpace(p2)
	if c1 == "" || c2 == "" {
		return false
	}
	return filepath.Clean(expandLeadingTilde(c1)) == filepath.Clean(expandLeadingTilde(c2))
}

func isVerifiedReplacementPath(candidate, stalePath string) bool {
	raw := strings.TrimSpace(candidate)
	if raw == "" {
		return false
	}
	if stalePath != "" && sameCleanPath(raw, stalePath) {
		return false
	}
	clean := filepath.Clean(expandLeadingTilde(raw))
	_, err := os.Stat(clean)
	return err == nil
}

func (a *App) createFreshCaseForLaunch(freshName, fallbackName, goal, targetAPK, packageName, targetSO, description string) (*notes.Case, error) {
	notesMgr, err := a.ensureNotesManager()
	if err != nil || notesMgr == nil {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("notes manager unavailable")
	}

	name := strings.TrimSpace(freshName)
	if name == "" {
		name = strings.TrimSpace(ai.SuggestPreflightCaseName(goal))
	}
	if name == "" {
		name = formatOneShotCaseName(fallbackName, goal)
	}

	created, err := notesMgr.UpsertCase(notes.UpsertCaseRequest{
		Name:        name,
		Description: strings.TrimSpace(description),
		TargetAPK:   strings.TrimSpace(targetAPK),
		PackageName: strings.TrimSpace(packageName),
		TargetSO:    strings.TrimSpace(targetSO),
	})
	if err != nil {
		return nil, err
	}
	if created != nil && strings.TrimSpace(created.ID) != "" {
		_ = notesMgr.SetActiveCase(strings.TrimSpace(created.ID))
	}
	return created, nil
}
