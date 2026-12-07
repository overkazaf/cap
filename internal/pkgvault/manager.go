package pkgvault

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/overkazaf/cap/internal/config"
	"github.com/overkazaf/cap/internal/fsutil"
)

const (
	indexFileName    = "index.json"
	indexSchemaVer   = 1
	maxScanDepth     = 3
	maxScanFileCount = 500
)

var scanSupportedExts = map[string]struct{}{
	".apk":    {},
	".xapk":   {},
	".apks":   {},
	".ipa":    {},
	".wxapkg": {},
	".har":    {},
	".so":     {},
	".dylib":  {},
}

type persistedIndex struct {
	Version  int            `json:"version"`
	Packages []*PackageItem `json:"packages"`
}

// ADBRunner executes `adb args...` and returns combined output.
type ADBRunner func(ctx context.Context, args ...string) (string, error)

// Manager manages the Multi-Platform App Package / Target Artifact Vault.
// All exported operations are safe for concurrent use.
type Manager struct {
	mu         sync.RWMutex
	vaultDir   string
	indexPath  string
	items      map[string]*PackageItem
	httpClient *http.Client
	adbRun     ADBRunner
}

// NewManager initializes a package vault under <baseDir>/packages (defaulting
// to ~/.cap/packages when baseDir is empty) and loads index.json if present.
func NewManager(baseDir string) (*Manager, error) {
	base := strings.TrimSpace(baseDir)
	if base == "" {
		base = config.DefaultDir()
	} else {
		base = filepath.Clean(expandHomePath(base))
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return nil, fmt.Errorf("pkgvault: resolve base dir: %w", err)
	}

	vaultDir := filepath.Join(absBase, "packages")
	if err := os.MkdirAll(vaultDir, 0o700); err != nil {
		return nil, fmt.Errorf("pkgvault: create vault directory: %w", err)
	}

	m := &Manager{
		vaultDir:  vaultDir,
		indexPath: filepath.Join(vaultDir, indexFileName),
		items:     make(map[string]*PackageItem),
		adbRun:    defaultADBRunner,
	}
	if err := m.load(); err != nil {
		return nil, err
	}
	return m, nil
}

// VaultDir returns the absolute path to the vault root (<baseDir>/packages).
func (m *Manager) VaultDir() string {
	return m.vaultDir
}

// SetHTTPClient overrides the HTTP client used by DownloadFromURL (useful in tests).
func (m *Manager) SetHTTPClient(client *http.Client) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.httpClient = client
}

// SetADBRunner overrides the ADB command runner (useful in tests).
func (m *Manager) SetADBRunner(runner ADBRunner) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if runner == nil {
		m.adbRun = defaultADBRunner
		return
	}
	m.adbRun = runner
}

func defaultADBRunner(ctx context.Context, args ...string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, "adb", args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (m *Manager) getADBRunner() ADBRunner {
	m.mu.RLock()
	r := m.adbRun
	m.mu.RUnlock()
	if r == nil {
		return defaultADBRunner
	}
	return r
}

func (m *Manager) load() error {
	data, err := os.ReadFile(m.indexPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("pkgvault: read index: %w", err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}

	var idx persistedIndex
	if err := json.Unmarshal(data, &idx); err != nil {
		return fmt.Errorf("pkgvault: decode index: %w", err)
	}
	m.items = make(map[string]*PackageItem, len(idx.Packages))
	for _, item := range idx.Packages {
		if item == nil || strings.TrimSpace(item.ID) == "" {
			continue
		}
		normalizePackageItem(item)
		m.items[item.ID] = item
	}
	return nil
}

func (m *Manager) persistLocked() error {
	list := make([]*PackageItem, 0, len(m.items))
	for _, item := range m.items {
		list = append(list, clonePackageItem(item))
	}
	sortPackages(list)

	payload := persistedIndex{
		Version:  indexSchemaVer,
		Packages: list,
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("pkgvault: marshal index: %w", err)
	}
	raw = append(raw, '\n')
	if err := fsutil.WriteFileAtomic(m.indexPath, raw, 0o600); err != nil {
		return fmt.Errorf("pkgvault: write index: %w", err)
	}
	return nil
}

// List returns packages matching filter, sorted by starred desc, updated_at desc,
// along with vault-wide platform_counts, category_counts, and vault_dir.
func (m *Manager) List(filter ListFilter) (*ListResponse, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	platformCounts := make(map[string]int, len(AllPlatforms))
	for _, p := range AllPlatforms {
		platformCounts[p] = 0
	}
	categoryCounts := make(map[string]int, len(AllCategories))
	for _, c := range AllCategories {
		categoryCounts[c] = 0
	}

	wantPlatform := strings.ToLower(strings.TrimSpace(filter.Platform))
	if wantPlatform == "all" {
		wantPlatform = ""
	}
	wantCategory := strings.ToLower(strings.TrimSpace(filter.Category))
	if wantCategory == "all" {
		wantCategory = ""
	}
	wantTag := strings.ToLower(strings.TrimSpace(filter.Tag))
	wantSearch := strings.ToLower(strings.TrimSpace(filter.Search))

	matched := make([]*PackageItem, 0, len(m.items))
	for _, item := range m.items {
		platformCounts[item.Platform]++
		categoryCounts[item.Category]++

		if wantPlatform != "" && item.Platform != wantPlatform {
			continue
		}
		if wantCategory != "" && item.Category != wantCategory {
			continue
		}
		if filter.StarredOnly && !item.Starred {
			continue
		}
		if wantTag != "" && !hasTagFold(item.Tags, wantTag) {
			continue
		}
		if wantSearch != "" && !matchesSearch(item, wantSearch) {
			continue
		}
		matched = append(matched, clonePackageItem(item))
	}

	sortPackages(matched)
	return &ListResponse{
		Packages:       matched,
		Total:          len(matched),
		PlatformCounts: platformCounts,
		CategoryCounts: categoryCounts,
		VaultDir:       m.vaultDir,
	}, nil
}

// Get returns a deep copy of the package with the given ID.
func (m *Manager) Get(id string) (*PackageItem, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, errors.New("pkgvault: package id is required")
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	item, ok := m.items[id]
	if !ok {
		return nil, fmt.Errorf("pkgvault: package %q not found", id)
	}
	return clonePackageItem(item), nil
}

// ImportLocal validates, hashes, deduplicates, optionally copies into the
// managed vault, and inspects a local package file.
func (m *Manager) ImportLocal(req ImportRequest) (*PackageItem, error) {
	rawPath := strings.TrimSpace(req.FilePath)
	if rawPath == "" {
		return nil, errors.New("pkgvault: file_path is required")
	}
	absPath, err := filepath.Abs(filepath.Clean(expandHomePath(rawPath)))
	if err != nil {
		return nil, fmt.Errorf("pkgvault: resolve file_path: %w", err)
	}
	st, err := os.Stat(absPath)
	if err != nil {
		return nil, fmt.Errorf("pkgvault: stat %q: %w", absPath, err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("pkgvault: %q is not a regular file", absPath)
	}

	explicitPlatform, err := normalizePlatform(req.Platform)
	if err != nil {
		return nil, err
	}
	explicitCategory, err := normalizeCategory(req.Category, false)
	if err != nil {
		return nil, err
	}

	hashHex, sizeBytes, err := computeFileSHA256(absPath)
	if err != nil {
		return nil, fmt.Errorf("pkgvault: hash file: %w", err)
	}

	// Check SHA-256 deduplication against existing indexed items whose files still exist on disk.
	if dup := m.findExistingBySHA256(hashHex); dup != nil {
		return m.mergeDuplicateImport(dup.ID, absPath, req, explicitPlatform, explicitCategory)
	}

	insp, err := inspectPackageFile(absPath, explicitPlatform, hashHex, sizeBytes)
	if err != nil {
		return nil, fmt.Errorf("pkgvault: inspect file: %w", err)
	}

	id, err := generatePackageID()
	if err != nil {
		return nil, err
	}

	fileName := filepath.Base(absPath)
	finalPath := absPath
	managed := false

	if req.CopyIntoVault {
		dstPath, copyErr := m.copyIntoVault(absPath, insp.Platform, id, fileName)
		if copyErr != nil {
			return nil, copyErr
		}
		finalPath = dstPath
		managed = true
	}

	category := explicitCategory
	if category == "" {
		category = CategoryOther
	}
	source := normalizeSource(req.Source)
	sourceRef := strings.TrimSpace(req.SourceRef)
	if sourceRef == "" {
		sourceRef = absPath
	}

	displayName := pickDisplayName(req.Name, insp.AppLabel, insp.PackageName, fileName)
	now := nowRFC3339()

	item := &PackageItem{
		ID:                id,
		Name:              displayName,
		FileName:          fileName,
		FilePath:          finalPath,
		Managed:           managed,
		Platform:          insp.Platform,
		Format:            insp.Format,
		Category:          category,
		Tags:              normalizeTags(req.Tags),
		Notes:             strings.TrimSpace(req.Notes),
		Starred:           false,
		Source:            source,
		SourceRef:         sourceRef,
		CaseID:            "",
		SHA256:            insp.SHA256,
		SizeBytes:         insp.SizeBytes,
		PackageName:       insp.PackageName,
		AppLabel:          insp.AppLabel,
		VersionName:       insp.VersionName,
		VersionCode:       insp.VersionCode,
		MinSDK:            insp.MinSDK,
		TargetSDK:         insp.TargetSDK,
		ABIs:              insp.ABIs,
		NativeLibs:        insp.NativeLibs,
		PrimarySO:         insp.PrimarySO,
		DEXCount:          insp.DEXCount,
		PackerHints:       insp.PackerHints,
		TLSPinCount:       insp.TLSPinCount,
		FairPlayEncrypted: insp.FairPlayEncrypted,
		EntryCount:        insp.EntryCount,
		ExtraMeta:         insp.ExtraMeta,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	normalizePackageItem(item)

	m.mu.Lock()
	// Re-check dedup under lock in case a concurrent import inserted the same SHA-256.
	for _, existing := range m.items {
		if existing.SHA256 == hashHex && fileExistsRegular(existing.FilePath) {
			existID := existing.ID
			m.mu.Unlock()
			if managed {
				_ = os.Remove(finalPath)
			}
			return m.mergeDuplicateImport(existID, absPath, req, explicitPlatform, explicitCategory)
		}
	}
	m.items[item.ID] = item
	if err := m.persistLocked(); err != nil {
		delete(m.items, item.ID)
		m.mu.Unlock()
		if managed {
			_ = os.Remove(finalPath)
		}
		return nil, err
	}
	out := clonePackageItem(item)
	m.mu.Unlock()
	return out, nil
}

func (m *Manager) findExistingBySHA256(hashHex string) *PackageItem {
	m.mu.RLock()
	var candidates []*PackageItem
	for _, item := range m.items {
		if item.SHA256 == hashHex {
			candidates = append(candidates, clonePackageItem(item))
		}
	}
	m.mu.RUnlock()

	sortPackages(candidates)
	for _, cand := range candidates {
		if fileExistsRegular(cand.FilePath) {
			return cand
		}
	}
	return nil
}

func (m *Manager) mergeDuplicateImport(existingID, srcAbsPath string, req ImportRequest, explicitPlatform, explicitCategory string) (*PackageItem, error) {
	// If copy_into_vault requested for an unmanaged existing item, copy outside lock first.
	m.mu.RLock()
	cur, ok := m.items[existingID]
	if !ok {
		m.mu.RUnlock()
		return nil, fmt.Errorf("pkgvault: package %q not found", existingID)
	}
	needCopy := req.CopyIntoVault && !cur.Managed
	targetPlatform := cur.Platform
	if explicitPlatform != "" {
		targetPlatform = explicitPlatform
	}
	curFileName := cur.FileName
	m.mu.RUnlock()

	var copiedPath string
	if needCopy {
		var err error
		copiedPath, err = m.copyIntoVault(srcAbsPath, targetPlatform, existingID, curFileName)
		if err != nil {
			return nil, err
		}
	}

	m.mu.Lock()
	item, ok := m.items[existingID]
	if !ok {
		m.mu.Unlock()
		if copiedPath != "" {
			_ = os.Remove(copiedPath)
		}
		return nil, fmt.Errorf("pkgvault: package %q not found", existingID)
	}
	backup := clonePackageItem(item)

	if name := strings.TrimSpace(req.Name); name != "" {
		item.Name = name
	}
	if explicitPlatform != "" {
		item.Platform = explicitPlatform
	}
	if explicitCategory != "" {
		item.Category = explicitCategory
	}
	if len(req.Tags) > 0 {
		item.Tags = mergeTags(item.Tags, req.Tags)
	}
	if notes := strings.TrimSpace(req.Notes); notes != "" {
		item.Notes = notes
	}
	if copiedPath != "" && !item.Managed {
		item.FilePath = copiedPath
		item.Managed = true
	} else if copiedPath != "" {
		_ = os.Remove(copiedPath)
		copiedPath = ""
	}
	item.UpdatedAt = nowRFC3339()

	if err := m.persistLocked(); err != nil {
		m.items[existingID] = backup
		m.mu.Unlock()
		if copiedPath != "" {
			_ = os.Remove(copiedPath)
		}
		return nil, err
	}
	out := clonePackageItem(item)
	m.mu.Unlock()
	return out, nil
}

// ScanDirectory discovers supported packages in a local directory (optionally
// recursive up to depth 3) and imports each while skipping already-indexed SHA-256s.
func (m *Manager) ScanDirectory(req ScanDirRequest) (*ScanDirResult, error) {
	rawDir := strings.TrimSpace(req.DirPath)
	if rawDir == "" {
		return nil, errors.New("pkgvault: dir_path is required")
	}
	absDir, err := filepath.Abs(filepath.Clean(expandHomePath(rawDir)))
	if err != nil {
		return nil, fmt.Errorf("pkgvault: resolve dir_path: %w", err)
	}
	st, err := os.Stat(absDir)
	if err != nil {
		return nil, fmt.Errorf("pkgvault: stat directory %q: %w", absDir, err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("pkgvault: %q is not a directory", absDir)
	}

	if _, err := normalizeCategory(req.Category, false); err != nil {
		return nil, err
	}

	res := &ScanDirResult{
		DirPath:  absDir,
		Packages: []*PackageItem{},
		Errors:   []string{},
	}

	var files []string
	var walkDir func(dir string, depth int)
	walkDir = func(dir string, depth int) {
		if len(files) >= maxScanFileCount {
			return
		}
		entries, derr := os.ReadDir(dir)
		if derr != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", dir, derr))
			return
		}
		for _, entry := range entries {
			if len(files) >= maxScanFileCount {
				return
			}
			name := entry.Name()
			full := filepath.Join(dir, name)
			if entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			if entry.IsDir() {
				if strings.HasPrefix(name, ".") {
					continue
				}
				if req.Recursive && depth < maxScanDepth {
					walkDir(full, depth+1)
				}
				continue
			}
			ext := strings.ToLower(filepath.Ext(name))
			if _, ok := scanSupportedExts[ext]; !ok {
				continue
			}
			if info, ierr := entry.Info(); ierr == nil && info.Mode().IsRegular() {
				files = append(files, full)
			}
		}
	}
	walkDir(absDir, 0)
	sort.Strings(files)

	for _, filePath := range files {
		res.Scanned++
		hashHex, _, herr := computeFileSHA256(filePath)
		if herr != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", filepath.Base(filePath), herr))
			continue
		}
		if dup := m.findExistingBySHA256(hashHex); dup != nil {
			res.Skipped++
			continue
		}

		item, ierr := m.ImportLocal(ImportRequest{
			FilePath:      filePath,
			Category:      req.Category,
			Tags:          req.Tags,
			CopyIntoVault: req.CopyIntoVault,
			Source:        SourceDirScan,
			SourceRef:     absDir,
		})
		if ierr != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", filepath.Base(filePath), ierr))
			continue
		}
		res.Imported++
		res.Packages = append(res.Packages, item)
	}

	return res, nil
}

// UpdateMeta updates editable user metadata fields on an existing PackageItem.
func (m *Manager) UpdateMeta(req UpdateMetaRequest) (*PackageItem, error) {
	id := strings.TrimSpace(req.ID)
	if id == "" {
		return nil, errors.New("pkgvault: package id is required")
	}

	var newPlatform string
	if req.Platform != nil && strings.TrimSpace(*req.Platform) != "" {
		p, err := normalizePlatform(*req.Platform)
		if err != nil {
			return nil, err
		}
		newPlatform = p
	}
	var newCategory string
	if req.Category != nil && strings.TrimSpace(*req.Category) != "" {
		c, err := normalizeCategory(*req.Category, false)
		if err != nil {
			return nil, err
		}
		newCategory = c
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	item, ok := m.items[id]
	if !ok {
		return nil, fmt.Errorf("pkgvault: package %q not found", id)
	}
	backup := clonePackageItem(item)

	if req.Name != nil {
		if trimmed := strings.TrimSpace(*req.Name); trimmed != "" {
			item.Name = trimmed
		}
	}
	if newPlatform != "" {
		item.Platform = newPlatform
	}
	if newCategory != "" {
		item.Category = newCategory
	}
	if req.Tags != nil {
		item.Tags = normalizeTags(*req.Tags)
	}
	if req.Notes != nil {
		item.Notes = strings.TrimSpace(*req.Notes)
	}
	if req.Starred != nil {
		item.Starred = *req.Starred
	}
	if req.CaseID != nil {
		item.CaseID = strings.TrimSpace(*req.CaseID)
	}
	item.UpdatedAt = nowRFC3339()

	if err := m.persistLocked(); err != nil {
		m.items[id] = backup
		return nil, err
	}
	return clonePackageItem(item), nil
}

// Reinspect re-runs pure-Go binary metadata inspection on an existing item from disk.
func (m *Manager) Reinspect(id string) (*PackageItem, error) {
	cur, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if !fileExistsRegular(cur.FilePath) {
		return nil, fmt.Errorf("pkgvault: package file %q is missing on disk", cur.FilePath)
	}

	insp, err := inspectPackageFile(cur.FilePath, cur.Platform, "", 0)
	if err != nil {
		return nil, fmt.Errorf("pkgvault: reinspect %q: %w", cur.ID, err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	item, ok := m.items[cur.ID]
	if !ok {
		return nil, fmt.Errorf("pkgvault: package %q not found", cur.ID)
	}
	backup := clonePackageItem(item)

	item.Format = insp.Format
	item.SHA256 = insp.SHA256
	item.SizeBytes = insp.SizeBytes
	item.PackageName = insp.PackageName
	item.AppLabel = insp.AppLabel
	item.VersionName = insp.VersionName
	item.VersionCode = insp.VersionCode
	item.MinSDK = insp.MinSDK
	item.TargetSDK = insp.TargetSDK
	item.ABIs = insp.ABIs
	item.NativeLibs = insp.NativeLibs
	item.PrimarySO = insp.PrimarySO
	item.DEXCount = insp.DEXCount
	item.PackerHints = insp.PackerHints
	item.TLSPinCount = insp.TLSPinCount
	item.FairPlayEncrypted = insp.FairPlayEncrypted
	item.EntryCount = insp.EntryCount
	item.ExtraMeta = insp.ExtraMeta
	item.UpdatedAt = nowRFC3339()
	normalizePackageItem(item)

	if err := m.persistLocked(); err != nil {
		m.items[cur.ID] = backup
		return nil, err
	}
	return clonePackageItem(item), nil
}

// Delete removes a package from the vault index. It ONLY deletes the file on
// disk if deleteManagedFile is true, item.Managed is true, AND the cleaned
// (and symlink-verified) file path is strictly inside vaultDir.
func (m *Manager) Delete(id string, deleteManagedFile bool) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("pkgvault: package id is required")
	}

	m.mu.Lock()
	item, ok := m.items[id]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("pkgvault: package %q not found", id)
	}
	snapshot := clonePackageItem(item)
	delete(m.items, id)
	if err := m.persistLocked(); err != nil {
		m.items[id] = snapshot
		m.mu.Unlock()
		return err
	}
	m.mu.Unlock()

	if deleteManagedFile && snapshot.Managed && isSafeManagedDeletePath(m.vaultDir, m.indexPath, snapshot.FilePath) {
		_ = os.Remove(filepath.Clean(snapshot.FilePath))
	}
	return nil
}

// --- Vault path & file helpers ----------------------------------------------

func (m *Manager) managedTargetPath(platform, id, origName string) (string, error) {
	cleanPlat, err := normalizePlatform(platform)
	if err != nil || cleanPlat == "" {
		cleanPlat = PlatformDesktop
	}
	platDir := filepath.Join(m.vaultDir, cleanPlat)
	if !isStrictlyInsideDir(m.vaultDir, platDir) {
		return "", errors.New("pkgvault: invalid managed platform directory")
	}
	if err := os.MkdirAll(platDir, 0o700); err != nil {
		return "", fmt.Errorf("pkgvault: create platform directory: %w", err)
	}
	safeName := sanitizeFilename(origName)
	dst := filepath.Clean(filepath.Join(platDir, id+"_"+safeName))
	if !isStrictlyInsideDir(m.vaultDir, dst) {
		return "", errors.New("pkgvault: resolved managed file path escapes vault")
	}
	return dst, nil
}

func (m *Manager) copyIntoVault(srcPath, platform, id, origName string) (string, error) {
	dst, err := m.managedTargetPath(platform, id, origName)
	if err != nil {
		return "", err
	}
	if err := copyFileAtomic(srcPath, dst, 0o600); err != nil {
		return "", fmt.Errorf("pkgvault: copy into vault: %w", err)
	}
	return dst, nil
}

func copyFileAtomic(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".pkgvault-copy-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func isStrictlyInsideDir(rootDir, targetPath string) bool {
	if strings.TrimSpace(rootDir) == "" || strings.TrimSpace(targetPath) == "" {
		return false
	}
	cleanRoot := filepath.Clean(rootDir)
	cleanTarget := filepath.Clean(targetPath)
	rel, err := filepath.Rel(cleanRoot, cleanTarget)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return false
	}
	return !filepath.IsAbs(rel)
}

func isSafeManagedDeletePath(vaultDir, indexPath, candidate string) bool {
	cleanTarget := filepath.Clean(strings.TrimSpace(candidate))
	cleanRoot := filepath.Clean(strings.TrimSpace(vaultDir))
	cleanIdx := filepath.Clean(strings.TrimSpace(indexPath))

	if cleanTarget == "" || cleanRoot == "" {
		return false
	}
	if pathsEqual(cleanTarget, cleanRoot) || pathsEqual(cleanTarget, cleanIdx) {
		return false
	}
	if !isStrictlyInsideDir(cleanRoot, cleanTarget) {
		return false
	}

	fi, err := os.Lstat(cleanTarget)
	if err != nil {
		return false
	}
	// Never follow symlinks when deleting managed vault files.
	if fi.Mode()&os.ModeSymlink != 0 || fi.IsDir() {
		return false
	}

	realRoot, err1 := filepath.EvalSymlinks(cleanRoot)
	realTarget, err2 := filepath.EvalSymlinks(cleanTarget)
	if err1 != nil || err2 != nil {
		return false
	}
	if !isStrictlyInsideDir(realRoot, realTarget) {
		return false
	}
	return true
}

func pathsEqual(a, b string) bool {
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func fileExistsRegular(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular()
}

func expandHomePath(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "~\\") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func generatePackageID() (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("pkgvault: generate id: %w", err)
	}
	return "pkg_" + hex.EncodeToString(b[:]), nil
}

func nowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}

func pickDisplayName(explicit, appLabel, pkgName, fileName string) string {
	for _, cand := range []string{explicit, appLabel, pkgName} {
		if s := strings.TrimSpace(cand); s != "" {
			return s
		}
	}
	stem := strings.TrimSuffix(fileName, filepath.Ext(fileName))
	if s := strings.TrimSpace(stem); s != "" {
		return s
	}
	return fileName
}

func sortPackages(items []*PackageItem) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Starred != items[j].Starred {
			return items[i].Starred
		}
		if items[i].UpdatedAt != items[j].UpdatedAt {
			return items[i].UpdatedAt > items[j].UpdatedAt
		}
		if items[i].CreatedAt != items[j].CreatedAt {
			return items[i].CreatedAt > items[j].CreatedAt
		}
		return items[i].ID < items[j].ID
	})
}

func hasTagFold(tags []string, want string) bool {
	for _, t := range tags {
		if strings.EqualFold(t, want) {
			return true
		}
	}
	return false
}

func matchesSearch(item *PackageItem, q string) bool {
	fields := []string{
		item.Name,
		item.FileName,
		item.PackageName,
		item.AppLabel,
		item.VersionName,
		item.PrimarySO,
		item.Notes,
		item.SHA256,
		item.SourceRef,
		item.Format,
		item.Platform,
		item.Category,
	}
	for _, f := range fields {
		if f != "" && strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	for _, t := range item.Tags {
		if strings.Contains(strings.ToLower(t), q) {
			return true
		}
	}
	for _, ph := range item.PackerHints {
		if strings.Contains(strings.ToLower(ph), q) {
			return true
		}
	}
	return false
}
