package wailsgui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"time"

	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/pkgvault"
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// ==================== Multi-Platform Package Vault RPCs ====================

const (
	pkgDeviceListTimeout    = 20 * time.Second
	pkgDeviceTransferTimout = 3 * time.Minute
)

// packageFileDialogFilters builds native OpenFileDialog filters for the
// multi-platform Package Vault. On macOS, Wails v2 flattens all filters into a
// single NSOpenPanel.allowedContentTypes list without a filter dropdown and
// turns "*.*" into a bogus literal ".*" UTType ("dyn.ah62d4rv4ge8wy"), while
// disabling allowsOtherFileTypes so extensionless ELF/Mach-O binaries cannot be
// picked. Returning nil on darwin lets NSOpenPanel enable allowsOtherFileTypes.
func packageFileDialogFilters(goos string) []wailsruntime.FileFilter {
	if goos == "darwin" {
		return nil
	}
	return []wailsruntime.FileFilter{
		{
			DisplayName: "Supported Packages (*.apk, *.xapk, *.apks, *.ipa, *.wxapkg, *.har, *.js, *.mjs, *.wasm, *.zip, *.so, *.dylib, *.dll, *.exe)",
			Pattern:     "*.apk;*.xapk;*.apks;*.ipa;*.wxapkg;*.har;*.js;*.mjs;*.wasm;*.zip;*.so;*.dylib;*.dll;*.exe",
		},
		{
			DisplayName: "Android Packages (*.apk, *.xapk, *.apks)",
			Pattern:     "*.apk;*.xapk;*.apks",
		},
		{
			DisplayName: "iOS Packages (*.ipa)",
			Pattern:     "*.ipa",
		},
		{
			DisplayName: "MiniApp & Web (*.wxapkg, *.har, *.js, *.mjs, *.wasm, *.zip)",
			Pattern:     "*.wxapkg;*.har;*.js;*.mjs;*.wasm;*.zip",
		},
		{
			DisplayName: "Native / Desktop Binaries (*.so, *.dylib, *.dll, *.exe)",
			Pattern:     "*.so;*.dylib;*.dll;*.exe",
		},
		{
			DisplayName: "All Files (*.*)",
			Pattern:     "*.*",
		},
	}
}

// Overridable dialog functions for unit tests.
var (
	pickPackageFileDialogFn = func(ctx context.Context) (string, error) {
		return wailsruntime.OpenFileDialog(ctx, wailsruntime.OpenDialogOptions{
			Title:   "Import Target Package",
			Filters: packageFileDialogFilters(goruntime.GOOS),
		})
	}

	pickPackageDirDialogFn = func(ctx context.Context) (string, error) {
		return wailsruntime.OpenDirectoryDialog(ctx, wailsruntime.OpenDialogOptions{
			Title: "Select Directory to Scan for Target Packages",
		})
	}
)

func (a *App) ensurePkgVault() (*pkgvault.Manager, error) {
	a.mu.Lock()
	mgr := a.pkgVault
	a.mu.Unlock()
	if mgr != nil {
		return mgr, nil
	}

	created, err := pkgvault.NewManager(a.capBaseDir())
	if err != nil {
		return nil, err
	}

	a.mu.Lock()
	if a.pkgVault == nil {
		a.pkgVault = created
	}
	mgr = a.pkgVault
	a.mu.Unlock()
	return mgr, nil
}

// ListPackages returns indexed target packages matching filter along with
// vault-wide platform/category badge counts and vault directory path.
func (a *App) ListPackages(filter pkgvault.ListFilter) (*pkgvault.ListResponse, error) {
	mgr, err := a.ensurePkgVault()
	if err != nil {
		return nil, err
	}
	return mgr.List(filter)
}

// GetPackage returns a single indexed target package by ID.
func (a *App) GetPackage(id string) (*pkgvault.PackageItem, error) {
	mgr, err := a.ensurePkgVault()
	if err != nil {
		return nil, err
	}
	return mgr.Get(id)
}

// ImportPackage validates, hashes, deduplicates, optionally copies into the
// vault, and deeply inspects a local target package file.
func (a *App) ImportPackage(req pkgvault.ImportRequest) (*pkgvault.PackageItem, error) {
	mgr, err := a.ensurePkgVault()
	if err != nil {
		return nil, err
	}
	return mgr.ImportLocal(req)
}

// PickAndImportPackage opens a native OS file picker and imports the chosen
// target package. Returns (nil, nil) if the user cancels the dialog.
func (a *App) PickAndImportPackage(category string, copyIntoVault bool) (*pkgvault.PackageItem, error) {
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx == nil {
		return nil, errors.New("desktop file picker unavailable")
	}

	selected, err := pickPackageFileDialogFn(ctx)
	if err != nil {
		return nil, err
	}
	selected = strings.TrimSpace(selected)
	if selected == "" {
		return nil, nil
	}

	mgr, err := a.ensurePkgVault()
	if err != nil {
		return nil, err
	}
	return mgr.ImportLocal(pkgvault.ImportRequest{
		FilePath:      selected,
		Category:      category,
		CopyIntoVault: copyIntoVault,
		Source:        pkgvault.SourceImport,
	})
}

// DownloadPackage downloads a package from an http(s) URL into the managed
// vault while emitting EventPkgDownloadProgress ("pkg:download-progress") events.
func (a *App) DownloadPackage(req pkgvault.DownloadRequest) (*pkgvault.PackageItem, error) {
	mgr, err := a.ensurePkgVault()
	if err != nil {
		return nil, err
	}

	a.mu.Lock()
	ctx := a.ctx
	events := a.events
	a.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}

	return mgr.DownloadFromURL(ctx, req, func(p pkgvault.DownloadProgress) {
		if events != nil {
			events.Emit(EventPkgDownloadProgress, p)
		}
	})
}

// ScanPackageDirectory scans a local directory for supported target packages
// and registers/imports newly discovered artifacts.
func (a *App) ScanPackageDirectory(req pkgvault.ScanDirRequest) (*pkgvault.ScanDirResult, error) {
	mgr, err := a.ensurePkgVault()
	if err != nil {
		return nil, err
	}
	return mgr.ScanDirectory(req)
}

// PickAndScanPackageDirectory opens a native OS directory picker and scans the
// chosen folder (recursively up to depth 3) for supported packages. Returns
// (nil, nil) when the user cancels the dialog.
func (a *App) PickAndScanPackageDirectory(category string, copyIntoVault bool) (*pkgvault.ScanDirResult, error) {
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx == nil {
		return nil, errors.New("desktop directory picker unavailable")
	}

	selected, err := pickPackageDirDialogFn(ctx)
	if err != nil {
		return nil, err
	}
	selected = strings.TrimSpace(selected)
	if selected == "" {
		return nil, nil
	}

	mgr, err := a.ensurePkgVault()
	if err != nil {
		return nil, err
	}
	return mgr.ScanDirectory(pkgvault.ScanDirRequest{
		DirPath:       selected,
		Category:      category,
		CopyIntoVault: copyIntoVault,
		Recursive:     true,
	})
}

// ListDevicePackages lists installed Android packages on a connected ADB device.
func (a *App) ListDevicePackages(serial string, thirdPartyOnly bool) ([]pkgvault.DeviceAppInfo, error) {
	mgr, err := a.ensurePkgVault()
	if err != nil {
		return nil, err
	}

	baseCtx := a.pkgVaultBaseContext()
	ctx, cancel := context.WithTimeout(baseCtx, pkgDeviceListTimeout)
	defer cancel()

	list, err := mgr.ListDevicePackages(ctx, serial, thirdPartyOnly)
	if err != nil {
		return nil, err
	}
	if list == nil {
		return []pkgvault.DeviceAppInfo{}, nil
	}
	return list, nil
}

// PullDeviceAPK pulls an installed Android APK (or split APK bundle as .apks)
// from a connected ADB device into the managed package vault.
func (a *App) PullDeviceAPK(req pkgvault.PullDeviceRequest) (*pkgvault.PackageItem, error) {
	mgr, err := a.ensurePkgVault()
	if err != nil {
		return nil, err
	}

	baseCtx := a.pkgVaultBaseContext()
	ctx, cancel := context.WithTimeout(baseCtx, pkgDeviceTransferTimout)
	defer cancel()

	return mgr.PullFromDevice(ctx, req)
}

// InstallVaultPackage installs an indexed Android .apk, .apks, or .xapk package
// onto a connected ADB device.
func (a *App) InstallVaultPackage(id, serial string) (*pkgvault.InstallResult, error) {
	mgr, err := a.ensurePkgVault()
	if err != nil {
		return nil, err
	}

	baseCtx := a.pkgVaultBaseContext()
	ctx, cancel := context.WithTimeout(baseCtx, pkgDeviceTransferTimout)
	defer cancel()

	return mgr.InstallToDevice(ctx, id, serial)
}

// UpdatePackageMeta updates editable metadata (name, platform, category, tags,
// notes, starred, case_id) on an indexed package.
func (a *App) UpdatePackageMeta(req pkgvault.UpdateMetaRequest) (*pkgvault.PackageItem, error) {
	mgr, err := a.ensurePkgVault()
	if err != nil {
		return nil, err
	}
	return mgr.UpdateMeta(req)
}

// ReinspectPackage re-runs pure-Go binary metadata extraction for an indexed package.
func (a *App) ReinspectPackage(id string) (*pkgvault.PackageItem, error) {
	mgr, err := a.ensurePkgVault()
	if err != nil {
		return nil, err
	}
	return mgr.Reinspect(id)
}

// DeletePackage removes an indexed package and optionally deletes its managed
// copy inside the vault directory.
func (a *App) DeletePackage(id string, deleteManagedFile bool) error {
	mgr, err := a.ensurePkgVault()
	if err != nil {
		return err
	}
	return mgr.Delete(id, deleteManagedFile)
}

// OpenPackageFolder reveals the package file (or opens its containing directory)
// in the host OS file manager safely.
func (a *App) OpenPackageFolder(id string) error {
	mgr, err := a.ensurePkgVault()
	if err != nil {
		return err
	}
	item, err := mgr.Get(id)
	if err != nil {
		return err
	}

	rawPath := strings.TrimSpace(item.FilePath)
	if rawPath == "" {
		return errors.New("pkgvault: package has no file path")
	}
	for _, r := range rawPath {
		if r < 0x20 || r == 0x7f {
			return errors.New("pkgvault: package path contains invalid control characters")
		}
	}

	cleanPath := filepath.Clean(rawPath)
	fi, statErr := os.Stat(cleanPath)
	if statErr != nil {
		return fmt.Errorf("pkgvault: package file unavailable: %w", statErr)
	}
	realTarget, err := filepath.EvalSymlinks(cleanPath)
	if err != nil {
		return fmt.Errorf("pkgvault: resolve package path: %w", err)
	}
	return openInOSFinderFn(realTarget, !fi.IsDir())
}

// BindPackageToCase binds an indexed package to caseID (or the active RE Case,
// auto-creating one if none exists). For Android packages it sets TargetAPK,
// PackageName, TargetSO, APKSHA256, APKSizeBytes, and NativeLibs on the case;
// for iOS, MiniApp, Web, and Desktop packages it pins a structured artifact
// inside the case. Updates and returns the package item with CaseID set.
func (a *App) BindPackageToCase(id, caseID string) (*pkgvault.PackageItem, error) {
	mgr, err := a.ensurePkgVault()
	if err != nil {
		return nil, err
	}
	item, err := mgr.Get(id)
	if err != nil {
		return nil, err
	}

	notesMgr, err := a.ensureNotesManager()
	if err != nil {
		return nil, err
	}

	var targetCase *notes.Case
	cleanCaseID := strings.TrimSpace(caseID)
	if cleanCaseID != "" {
		targetCase, err = notesMgr.GetCase(cleanCaseID)
		if err != nil {
			return nil, fmt.Errorf("pkgvault: target case %q: %w", cleanCaseID, err)
		}
	} else {
		targetCase = notesMgr.GetActiveCase()
		if targetCase == nil {
			caseName := strings.TrimSpace(item.Name)
			if caseName == "" {
				caseName = item.FileName
			}
			targetCase, err = notesMgr.UpsertCase(notes.UpsertCaseRequest{
				Name:        caseName,
				Description: fmt.Sprintf("Auto-created RE case for %s (%s)", caseName, item.Platform),
				PackageName: item.PackageName,
			})
			if err != nil {
				return nil, fmt.Errorf("pkgvault: auto-create RE case: %w", err)
			}
		}
	}

	if item.Platform == pkgvault.PlatformAndroid {
		pkgName := item.PackageName
		if pkgName == "" {
			pkgName = targetCase.PackageName
		}
		targetSO := item.PrimarySO
		if targetSO == "" {
			targetSO = targetCase.TargetSO
		}
		sha := item.SHA256
		if sha == "" {
			sha = targetCase.APKSHA256
		}
		sizeBytes := item.SizeBytes
		if sizeBytes <= 0 {
			sizeBytes = targetCase.APKSizeBytes
		}
		nativeLibs := targetCase.NativeLibs
		if len(item.NativeLibs) > 0 {
			nativeLibs = append([]string{}, item.NativeLibs...)
		}

		updatedCase, uerr := notesMgr.UpsertCase(notes.UpsertCaseRequest{
			ID:            targetCase.ID,
			Name:          targetCase.Name,
			Description:   targetCase.Description,
			TargetAPK:     item.FilePath,
			PackageName:   pkgName,
			TargetSO:      targetSO,
			TargetDomain:  targetCase.TargetDomain,
			APKSHA256:     sha,
			APKSizeBytes:  sizeBytes,
			NativeLibs:    nativeLibs,
			WorkspaceDir:  targetCase.WorkspaceDir,
			ScopedDomains: targetCase.ScopedDomains,
			Status:        targetCase.Status,
		})
		if uerr != nil {
			return nil, fmt.Errorf("pkgvault: bind Android package to case: %w", uerr)
		}
		_ = notesMgr.SetActiveCase(updatedCase.ID)
		a.syncWorkspaceManifestIfExists(updatedCase)
		targetCase = updatedCase
	} else {
		// Fill blank package/SO metadata on the case if empty, without clobbering existing Android TargetAPK.
		needCaseMetaUpdate := (targetCase.PackageName == "" && item.PackageName != "") ||
			(targetCase.TargetSO == "" && item.PrimarySO != "")
		if needCaseMetaUpdate {
			pkgName := targetCase.PackageName
			if pkgName == "" {
				pkgName = item.PackageName
			}
			targetSO := targetCase.TargetSO
			if targetSO == "" {
				targetSO = item.PrimarySO
			}
			if updatedCase, uerr := notesMgr.UpsertCase(notes.UpsertCaseRequest{
				ID:            targetCase.ID,
				Name:          targetCase.Name,
				Description:   targetCase.Description,
				TargetAPK:     targetCase.TargetAPK,
				PackageName:   pkgName,
				TargetSO:      targetSO,
				TargetDomain:  targetCase.TargetDomain,
				APKSHA256:     targetCase.APKSHA256,
				APKSizeBytes:  targetCase.APKSizeBytes,
				NativeLibs:    targetCase.NativeLibs,
				WorkspaceDir:  targetCase.WorkspaceDir,
				ScopedDomains: targetCase.ScopedDomains,
				Status:        targetCase.Status,
			}); uerr == nil && updatedCase != nil {
				targetCase = updatedCase
				a.syncWorkspaceManifestIfExists(updatedCase)
			}
		}

		existingArtID := ""
		for _, art := range targetCase.Artifacts {
			if art.Module == "pkgvault" && art.Value == item.FilePath {
				existingArtID = art.ID
				break
			}
		}

		noteParts := []string{
			fmt.Sprintf("platform=%s format=%s", item.Platform, item.Format),
		}
		if item.PackageName != "" {
			noteParts = append(noteParts, "id="+item.PackageName)
		}
		if item.VersionName != "" {
			noteParts = append(noteParts, "version="+item.VersionName)
		}
		if len(item.ABIs) > 0 {
			noteParts = append(noteParts, "abis="+strings.Join(item.ABIs, ","))
		}
		if item.Platform == pkgvault.PlatformIOS && item.FairPlayEncrypted {
			noteParts = append(noteParts, "fairplay=encrypted")
		}
		if len(item.SHA256) >= 12 {
			noteParts = append(noteParts, "sha256="+item.SHA256[:12])
		}

		label := fmt.Sprintf("Target Package (%s/%s): %s", item.Platform, item.Format, item.Name)
		if _, aerr := notesMgr.UpsertArtifact(targetCase.ID, notes.UpsertArtifactRequest{
			ID:     existingArtID,
			Kind:   notes.ArtifactKindIoC,
			Label:  label,
			Value:  item.FilePath,
			Module: "pkgvault",
			Note:   strings.Join(noteParts, " | "),
			Pinned: true,
		}); aerr != nil {
			return nil, fmt.Errorf("pkgvault: pin target artifact to case: %w", aerr)
		}
		_ = notesMgr.SetActiveCase(targetCase.ID)
	}

	boundCaseID := targetCase.ID
	return mgr.UpdateMeta(pkgvault.UpdateMetaRequest{
		ID:     item.ID,
		CaseID: &boundCaseID,
	})
}

func (a *App) pkgVaultBaseContext() context.Context {
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

const defaultWxapkgReadLimit = 256 * 1024

func (a *App) resolveWxapkgTarget(pkgIDOrPath string) (filePath string, safeID string, wxidHint string, err error) {
	raw := strings.TrimSpace(pkgIDOrPath)
	if raw == "" {
		return "", "", "", errors.New("pkgvault: package ID or path is required")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", "", "", errors.New("pkgvault: target contains invalid control characters")
		}
	}

	if mgr, mErr := a.ensurePkgVault(); mErr == nil && mgr != nil {
		if item, gErr := mgr.Get(raw); gErr == nil && item != nil && strings.TrimSpace(item.FilePath) != "" {
			fp := filepath.Clean(strings.TrimSpace(item.FilePath))
			if _, sErr := os.Stat(fp); sErr != nil {
				return "", "", "", fmt.Errorf("pkgvault: package file unavailable: %w", sErr)
			}
			hint := ""
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(item.PackageName)), "wx") {
				hint = strings.TrimSpace(item.PackageName)
			}
			return fp, sanitizeWxapkgDirID(item.ID), hint, nil
		}
	}

	expanded := expandLeadingTilde(raw)
	clean := filepath.Clean(expanded)
	fi, sErr := os.Stat(clean)
	if sErr != nil {
		return "", "", "", fmt.Errorf("pkgvault: wxapkg file %q not found: %w", raw, sErr)
	}
	if fi.IsDir() {
		return "", "", "", fmt.Errorf("pkgvault: %q is a directory, expected a .wxapkg file", raw)
	}
	sum := sha256.Sum256([]byte(clean))
	base := strings.TrimSuffix(filepath.Base(clean), filepath.Ext(clean))
	return clean, sanitizeWxapkgDirID(base + "-" + hex.EncodeToString(sum[:4])), "", nil
}

func sanitizeWxapkgDirID(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	out := strings.Trim(b.String(), "_-")
	if out == "" {
		return "wxapkg"
	}
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

// ListWxapkgFiles lists all file entries inside a vaulted or local .wxapkg package.
func (a *App) ListWxapkgFiles(pkgIDOrPath string) ([]pkgvault.WxapkgFileEntry, error) {
	filePath, _, wxidHint, err := a.resolveWxapkgTarget(pkgIDOrPath)
	if err != nil {
		return nil, err
	}
	var entries []pkgvault.WxapkgFileEntry
	if wxidHint != "" {
		entries, err = pkgvault.ListWxapkgFilesWithKey(filePath, wxidHint)
	} else {
		entries, err = pkgvault.ListWxapkgFiles(filePath)
	}
	if err != nil {
		return nil, err
	}
	if entries == nil {
		return []pkgvault.WxapkgFileEntry{}, nil
	}
	return entries, nil
}

// ReadWxapkgEntry reads a single file entry from a vaulted or local .wxapkg
// archive (bounded to 256 KiB).
func (a *App) ReadWxapkgEntry(pkgIDOrPath string, entryPath string) (string, error) {
	filePath, _, wxidHint, err := a.resolveWxapkgTarget(pkgIDOrPath)
	if err != nil {
		return "", err
	}
	cleanEntry := strings.TrimSpace(entryPath)
	if cleanEntry == "" {
		return "", errors.New("pkgvault: entry path is required")
	}
	if wxidHint != "" {
		return pkgvault.ReadWxapkgEntryWithKey(filePath, cleanEntry, wxidHint, defaultWxapkgReadLimit)
	}
	return pkgvault.ReadWxapkgEntry(filePath, cleanEntry, defaultWxapkgReadLimit)
}

// UnpackWxapkg unpacks a vaulted or local .wxapkg archive (optionally decrypting
// PC WeChat V1MMWX encryption with wxid) into ~/.cap/pkgvault/unpacked/<safeID>/.
func (a *App) UnpackWxapkg(pkgIDOrPath string, wxid string) (*pkgvault.WxapkgUnpackResult, error) {
	filePath, safeID, wxidHint, err := a.resolveWxapkgTarget(pkgIDOrPath)
	if err != nil {
		return nil, err
	}
	effectiveWxid := strings.TrimSpace(wxid)
	if effectiveWxid == "" {
		effectiveWxid = wxidHint
	}
	outDir := filepath.Join(a.capBaseDir(), "pkgvault", "unpacked", safeID)
	return pkgvault.UnpackWxapkg(filePath, outDir, effectiveWxid)
}

// ==================== Managed Package Download Queue RPCs ====================

func (a *App) configuredOutboundProxyURL() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.settings == nil {
		return ""
	}
	for _, key := range []string{"outbound_proxy", "upstream_proxy", "ai_proxy"} {
		if v := strings.TrimSpace(a.settings[key]); v != "" {
			return v
		}
	}
	return ""
}

func (a *App) selfMITMProxyAddrs() []string {
	a.mu.Lock()
	running := a.isRunning
	p := a.proxy
	a.mu.Unlock()
	if !running || p == nil {
		return nil
	}
	if addr := strings.TrimSpace(p.Addr()); addr != "" {
		return []string{addr}
	}
	return nil
}

func (a *App) ensureDownloadManager() (*pkgvault.DownloadManager, error) {
	a.mu.Lock()
	mgr := a.downloadMgr
	events := a.events
	allowLoopback := a.downloadMgrAllowLoopback
	a.mu.Unlock()
	if mgr != nil {
		return mgr, nil
	}

	vault, err := a.ensurePkgVault()
	if err != nil {
		return nil, err
	}

	created, err := pkgvault.NewDownloadManager(vault, pkgvault.DownloadManagerConfig{
		AllowLoopback:      allowLoopback,
		ProxyURLFunc:       a.configuredOutboundProxyURL,
		SelfProxyAddrsFunc: a.selfMITMProxyAddrs,
		OnProgress: func(task pkgvault.DownloadTask) {
			if events != nil {
				events.Emit(EventPkgVaultDownloadProgress, task)
			}
		},
	})
	if err != nil {
		return nil, err
	}

	a.mu.Lock()
	if a.downloadMgr == nil {
		a.downloadMgr = created
		mgr = created
	} else {
		mgr = a.downloadMgr
	}
	a.mu.Unlock()

	if mgr != created {
		created.Close()
	}
	return mgr, nil
}

// EnqueuePackageDownload validates and queues a resumable package download task,
// streaming live progress updates on Wails event "pkgvault:download-progress".
func (a *App) EnqueuePackageDownload(req pkgvault.DownloadEnqueueRequest) (*pkgvault.DownloadTask, error) {
	mgr, err := a.ensureDownloadManager()
	if err != nil {
		return nil, err
	}
	return mgr.Enqueue(req)
}

// ListPackageDownloads returns all active, queued, and historical download tasks.
func (a *App) ListPackageDownloads() ([]pkgvault.DownloadTask, error) {
	mgr, err := a.ensureDownloadManager()
	if err != nil {
		return nil, err
	}
	list := mgr.List()
	if list == nil {
		return []pkgvault.DownloadTask{}, nil
	}
	return list, nil
}

// CancelPackageDownload cancels a queued or active download task by ID.
func (a *App) CancelPackageDownload(id string) bool {
	mgr, err := a.ensureDownloadManager()
	if err != nil {
		return false
	}
	return mgr.Cancel(strings.TrimSpace(id))
}

// RetryPackageDownload resumes or restarts a failed or cancelled download task.
func (a *App) RetryPackageDownload(id string) (*pkgvault.DownloadTask, error) {
	mgr, err := a.ensureDownloadManager()
	if err != nil {
		return nil, err
	}
	return mgr.Retry(strings.TrimSpace(id))
}

// RemovePackageDownload deletes a download task record and optionally deletes
// its downloaded/partial file on disk.
func (a *App) RemovePackageDownload(id string, deleteFile bool) bool {
	mgr, err := a.ensureDownloadManager()
	if err != nil {
		return false
	}
	return mgr.Remove(strings.TrimSpace(id), deleteFile)
}

// ClearCompletedPackageDownloads removes all terminal (completed/failed/cancelled)
// tasks from the download queue and returns the number of removed entries.
func (a *App) ClearCompletedPackageDownloads() int {
	mgr, err := a.ensureDownloadManager()
	if err != nil {
		return 0
	}
	return mgr.ClearCompleted()
}
