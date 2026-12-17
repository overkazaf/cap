package wailsgui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/pkgvault"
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

	return ai.EvaluateSwarmPreflight(req, vaultItems), nil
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
