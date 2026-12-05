package workspace

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode"
)

const (
	// SchemaVersion identifies the workspace.json manifest schema.
	SchemaVersion = "cap.workspace.v1"

	// ManifestFileName is the portable metadata file stored at the workspace root.
	ManifestFileName = "workspace.json"

	// Standard workspace subdirectory names.
	DirScripts  = "scripts"
	DirEvidence = "evidence"
	DirArchive  = "archive"
	DirDeploy   = "deploy"
	DirReports  = "reports"

	// DefaultReadMaxBytes is the default bounded read limit for ReadFile (128 KiB).
	DefaultReadMaxBytes = 128 * 1024

	// MaxWriteBytes is the maximum content size allowed by WriteFile (512 KiB).
	MaxWriteBytes = 512 * 1024

	// MaxMigrateFileBytes is the per-file size cap during MigrateFiles (10 MiB).
	MaxMigrateFileBytes = 10 * 1024 * 1024

	// DefaultMaxEntries is the default entry limit for ListTree.
	DefaultMaxEntries = 2000
)

var standardDirs = []string{
	DirScripts,
	DirEvidence,
	DirArchive,
	DirDeploy,
	DirReports,
}

var skippedDirNames = map[string]struct{}{
	".git":         {},
	"node_modules": {},
	"__pycache__":  {},
}

var skippedFileNames = map[string]struct{}{
	".DS_Store": {},
}

// StandardSubdirs returns a fresh copy of the 5 canonical workspace subdirectories.
func StandardSubdirs() []string {
	out := make([]string, len(standardDirs))
	copy(out, standardDirs)
	return out
}

// Manifest is the portable JSON manifest stored at <WorkspaceDir>/workspace.json.
type Manifest struct {
	SchemaVersion   string   `json:"schema_version"`
	CaseID          string   `json:"case_id"`
	Name            string   `json:"name"`
	TargetAPK       string   `json:"target_apk,omitempty"`
	PackageName     string   `json:"package_name,omitempty"`
	TargetSO        string   `json:"target_so,omitempty"`
	ScopedDomains   []string `json:"scoped_domains,omitempty"`
	GatewayRouteIDs []string `json:"gateway_route_ids,omitempty"`
	WorkspaceDir    string   `json:"workspace_dir,omitempty"`
	CreatedAt       string   `json:"created_at"`
	UpdatedAt       string   `json:"updated_at"`
}

// FileEntry describes a file or directory inside a local workspace directory.
type FileEntry struct {
	RelPath   string `json:"rel_path"`
	Name      string `json:"name"`
	Category  string `json:"category"`
	IsDir     bool   `json:"is_dir"`
	SizeBytes int64  `json:"size_bytes"`
	ModTime   string `json:"mod_time"`
	Ext       string `json:"ext,omitempty"`
}

// FileContent holds the bounded text (or binary metadata) result of ReadFile.
type FileContent struct {
	RelPath   string `json:"rel_path"`
	Category  string `json:"category"`
	SizeBytes int64  `json:"size_bytes"`
	IsBinary  bool   `json:"is_binary"`
	Truncated bool   `json:"truncated"`
	Content   string `json:"content"`
	ModTime   string `json:"mod_time"`
}

// DirStats summarizes file counts and total size across a workspace directory.
type DirStats struct {
	TotalFiles   int   `json:"total_files"`
	TotalBytes   int64 `json:"total_bytes"`
	ScriptCount  int   `json:"script_count"`
	ArchiveCount int   `json:"archive_count"`
	DeployCount  int   `json:"deploy_count"`
	ReportCount  int   `json:"report_count"`
	Exists       bool  `json:"exists"`
}

// SanitizeCaseID validates and normalizes a case ID for safe single-segment
// filesystem use. It strictly rejects empty strings, ".", "..", path separators
// ('/', '\'), NUL bytes, and ASCII control characters.
func SanitizeCaseID(raw string) (string, error) {
	id := strings.TrimSpace(raw)
	if id == "" {
		return "", errors.New("workspace: case_id is required")
	}
	if id == "." || id == ".." || strings.Contains(id, "..") {
		return "", fmt.Errorf("workspace: invalid case_id %q: traversal sequence not allowed", raw)
	}
	if strings.ContainsAny(id, "/\\\x00") {
		return "", fmt.Errorf("workspace: invalid case_id %q: path separators not allowed", raw)
	}
	for _, r := range id {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("workspace: invalid case_id %q: control characters not allowed", raw)
		}
	}

	var b strings.Builder
	modified := false
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
			modified = true
		}
	}
	out := b.String()
	if out == "" || strings.HasPrefix(out, ".") {
		out = "case_" + out
		modified = true
	}
	if len(out) > 96 {
		out = out[:96]
		modified = true
	}
	if modified {
		sum := sha256.Sum256([]byte(id))
		out = out + "-" + hex.EncodeToString(sum[:4])
	}
	return out, nil
}

// ValidateCustomDir validates and normalizes a custom local workspace directory.
// It expands a leading "~/" via os.UserHomeDir, requires an absolute path with no
// ".." traversal segments, rejects dangerous system/root directories and bare $HOME,
// and resolves symlink components to ensure they do not point into forbidden roots.
func ValidateCustomDir(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("workspace: directory path is required")
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("workspace: directory path must not contain control characters")
		}
	}
	if hasDotDotSegment(trimmed) {
		return "", errors.New("workspace: directory path must not contain '..' traversal segments")
	}

	expanded, err := expandHomePathStrict(trimmed)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(expanded) {
		return "", fmt.Errorf("workspace: directory path %q must be absolute", raw)
	}

	clean := filepath.Clean(expanded)
	if err := checkAllowedWorkspaceDir(clean); err != nil {
		return "", err
	}

	resolved, err := resolvePathThroughSymlinks(clean)
	if err != nil {
		return "", fmt.Errorf("workspace: resolve directory symlinks: %w", err)
	}
	if err := checkAllowedWorkspaceDir(resolved); err != nil {
		return "", err
	}

	if fi, statErr := os.Stat(resolved); statErr == nil && !fi.IsDir() {
		return "", fmt.Errorf("workspace: path %q exists and is not a directory", clean)
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return "", fmt.Errorf("workspace: stat directory %q: %w", clean, statErr)
	}

	return clean, nil
}

// ResolveDir resolves the effective local directory for a workspace. When customDir
// is non-empty, it is validated via ValidateCustomDir and returned; otherwise it
// defaults to <capDir>/workspaces/<safeCaseID>.
func ResolveDir(capDir, caseID, customDir string) (string, error) {
	if strings.TrimSpace(customDir) != "" {
		return ValidateCustomDir(customDir)
	}
	safeCaseID, err := SanitizeCaseID(caseID)
	if err != nil {
		return "", err
	}
	base := strings.TrimSpace(capDir)
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			base = filepath.Join(os.TempDir(), "cap")
		} else {
			base = filepath.Join(home, ".cap")
		}
	} else {
		expanded, err := expandHomePathStrict(base)
		if err != nil {
			return "", err
		}
		absBase, err := filepath.Abs(filepath.Clean(expanded))
		if err != nil {
			return "", fmt.Errorf("workspace: resolve capDir: %w", err)
		}
		base = absBase
	}
	return filepath.Clean(filepath.Join(base, "workspaces", safeCaseID)), nil
}

// InitDir validates dir, creates the workspace root (0700) and all 5 standard
// subdirectories (scripts, evidence, archive, deploy, reports with 0700 perms),
// and atomically writes workspace.json (0600).
func InitDir(dir string, manifest Manifest) error {
	cleanDir, err := ValidateCustomDir(dir)
	if err != nil {
		return err
	}
	if err := ensureDirectory(cleanDir); err != nil {
		return fmt.Errorf("workspace: create root directory: %w", err)
	}
	for _, sub := range standardDirs {
		subPath := filepath.Join(cleanDir, sub)
		if err := ensureNonSymlinkSubdir(subPath); err != nil {
			return fmt.Errorf("workspace: create %s directory: %w", sub, err)
		}
	}

	normalized := prepareManifest(cleanDir, manifest, nil)
	return writeManifestAtomic(cleanDir, normalized)
}

// SyncManifest updates workspace.json in dir if dir exists, or initializes the
// full workspace directory layout if dir does not yet exist.
func SyncManifest(dir string, manifest Manifest) error {
	cleanDir, err := ValidateCustomDir(dir)
	if err != nil {
		return err
	}
	fi, err := os.Stat(cleanDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return InitDir(cleanDir, manifest)
		}
		return fmt.Errorf("workspace: stat directory: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("workspace: path %q exists and is not a directory", cleanDir)
	}

	existing, _ := ReadManifest(cleanDir)
	normalized := prepareManifest(cleanDir, manifest, existing)
	return writeManifestAtomic(cleanDir, normalized)
}

// ReadManifest reads and decodes <dir>/workspace.json.
func ReadManifest(dir string) (*Manifest, error) {
	realRoot, err := resolveConfinedRoot(dir)
	if err != nil {
		return nil, err
	}
	manifestPath := filepath.Join(realRoot, ManifestFileName)
	fi, err := os.Lstat(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("workspace: stat manifest: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, errors.New("workspace: manifest must be a regular file")
	}
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("workspace: read manifest: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("workspace: decode manifest: %w", err)
	}
	return &m, nil
}

// MigrateFiles safely copies regular files from srcDir into dstDir when rebinding
// a workspace to a new local directory. It skips .git, node_modules, __pycache__,
// .DS_Store, symlinks, files larger than 10 MiB, and destination files that exist
// and are at least as new as the source file.
func MigrateFiles(srcDir, dstDir string) (int, error) {
	srcTrimmed := strings.TrimSpace(srcDir)
	if srcTrimmed == "" {
		return 0, nil
	}
	srcExpanded, err := expandHomePathStrict(srcTrimmed)
	if err != nil {
		return 0, err
	}
	srcClean, err := filepath.Abs(filepath.Clean(srcExpanded))
	if err != nil {
		return 0, fmt.Errorf("workspace: resolve source directory: %w", err)
	}

	dstClean, err := ValidateCustomDir(dstDir)
	if err != nil {
		return 0, err
	}

	srcStat, err := os.Stat(srcClean)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("workspace: stat source directory: %w", err)
	}
	if !srcStat.IsDir() {
		return 0, fmt.Errorf("workspace: source path %q is not a directory", srcClean)
	}

	if err := ensureDirectory(dstClean); err != nil {
		return 0, fmt.Errorf("workspace: create destination directory: %w", err)
	}

	srcReal, err := filepath.EvalSymlinks(srcClean)
	if err != nil {
		return 0, fmt.Errorf("workspace: resolve source symlinks: %w", err)
	}
	dstReal, err := filepath.EvalSymlinks(dstClean)
	if err != nil {
		return 0, fmt.Errorf("workspace: resolve destination symlinks: %w", err)
	}
	if samePath(srcReal, dstReal) {
		return 0, nil
	}

	copied := 0
	walkErr := filepath.WalkDir(srcReal, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if path == srcReal {
			return nil
		}
		// Prevent recursion if destination lives inside source.
		if samePath(path, dstReal) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if _, skip := skippedDirNames[name]; skip {
				return filepath.SkipDir
			}
			return nil
		}
		if _, skip := skippedFileNames[name]; skip {
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() {
			return nil
		}
		if info.Size() > MaxMigrateFileBytes {
			return nil
		}

		rel, err := filepath.Rel(srcReal, path)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return nil
		}
		dstPath := filepath.Clean(filepath.Join(dstReal, rel))
		if err := ensureStrictSubpath(dstReal, dstPath); err != nil {
			return nil
		}

		// Ensure no symlink component exists along the destination path.
		if err := rejectSymlinkComponents(dstReal, rel); err != nil {
			return nil
		}

		if dstInfo, lerr := os.Lstat(dstPath); lerr == nil {
			if dstInfo.Mode()&os.ModeSymlink != 0 || dstInfo.IsDir() || !dstInfo.Mode().IsRegular() {
				return nil
			}
			// Do not overwrite destination file unless source is strictly newer.
			if !info.ModTime().After(dstInfo.ModTime()) {
				return nil
			}
		} else if !errors.Is(lerr, os.ErrNotExist) {
			return nil
		}

		ok, err := copyFileAtomic(path, dstPath, info.ModTime())
		if err != nil {
			return err
		}
		if ok {
			copied++
		}
		return nil
	})
	if walkErr != nil {
		return copied, fmt.Errorf("workspace: migrate files: %w", walkErr)
	}
	return copied, nil
}

// ListTree walks rootDir safely without following symlinks, skipping .git,
// node_modules, __pycache__, and .DS_Store, and returns sorted entries
// (grouped by category, directories first, then relative path) plus DirStats.
func ListTree(rootDir string, maxEntries int) ([]FileEntry, DirStats, error) {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}

	trimmed := strings.TrimSpace(rootDir)
	if trimmed == "" {
		return []FileEntry{}, DirStats{Exists: false}, errors.New("workspace: root directory is required")
	}
	expanded, err := expandHomePathStrict(trimmed)
	if err != nil {
		return []FileEntry{}, DirStats{Exists: false}, err
	}
	cleanRoot, err := filepath.Abs(filepath.Clean(expanded))
	if err != nil {
		return []FileEntry{}, DirStats{Exists: false}, fmt.Errorf("workspace: resolve root directory: %w", err)
	}

	rootInfo, err := os.Stat(cleanRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []FileEntry{}, DirStats{Exists: false}, nil
		}
		return []FileEntry{}, DirStats{Exists: false}, fmt.Errorf("workspace: stat root directory: %w", err)
	}
	if !rootInfo.IsDir() {
		return []FileEntry{}, DirStats{Exists: false}, fmt.Errorf("workspace: path %q is not a directory", cleanRoot)
	}

	realRoot, err := filepath.EvalSymlinks(cleanRoot)
	if err != nil {
		return []FileEntry{}, DirStats{Exists: false}, fmt.Errorf("workspace: resolve root symlinks: %w", err)
	}

	entries := make([]FileEntry, 0, 32)
	stats := DirStats{Exists: true}

	walkErr := filepath.WalkDir(realRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if path == realRoot {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if _, skip := skippedDirNames[name]; skip {
				return filepath.SkipDir
			}
		} else {
			if _, skip := skippedFileNames[name]; skip {
				return nil
			}
		}

		info, err := d.Info()
		if err != nil {
			return nil
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return nil
		}

		rel, err := filepath.Rel(realRoot, path)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		cat := classifyCategory(relSlash)

		entry := FileEntry{
			RelPath:  relSlash,
			Name:     name,
			Category: cat,
			IsDir:    info.IsDir(),
			ModTime:  info.ModTime().UTC().Format(time.RFC3339),
		}
		if !info.IsDir() {
			entry.SizeBytes = info.Size()
			entry.Ext = strings.ToLower(filepath.Ext(name))
			stats.TotalFiles++
			stats.TotalBytes += info.Size()
			switch cat {
			case DirScripts:
				stats.ScriptCount++
			case DirArchive:
				stats.ArchiveCount++
			case DirDeploy:
				stats.DeployCount++
			case DirReports:
				stats.ReportCount++
			}
		}
		entries = append(entries, entry)
		return nil
	})
	if walkErr != nil {
		return nil, stats, fmt.Errorf("workspace: walk directory: %w", walkErr)
	}

	sort.Slice(entries, func(i, j int) bool {
		ci, cj := categoryRank(entries[i].Category), categoryRank(entries[j].Category)
		if ci != cj {
			return ci < cj
		}
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return entries[i].RelPath < entries[j].RelPath
	})

	if len(entries) > maxEntries {
		entries = entries[:maxEntries]
	}
	return entries, stats, nil
}

// ReadFile safely reads a confined regular file inside rootDir with bounded
// byte reading (default 128 KiB) and binary NUL-byte detection. Symlinks and
// path traversal escapes are strictly rejected.
func ReadFile(rootDir, relPath string, maxBytes int) (*FileContent, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultReadMaxBytes
	}

	cleanRel, err := validateRelativePath(relPath)
	if err != nil {
		return nil, err
	}
	realRoot, err := resolveConfinedRoot(rootDir)
	if err != nil {
		return nil, err
	}

	candidate := filepath.Clean(filepath.Join(realRoot, filepath.FromSlash(cleanRel)))
	if err := ensureStrictSubpath(realRoot, candidate); err != nil {
		return nil, err
	}
	if err := rejectSymlinkComponents(realRoot, cleanRel); err != nil {
		return nil, err
	}

	fi, err := os.Lstat(candidate)
	if err != nil {
		return nil, fmt.Errorf("workspace: stat file %q: %w", cleanRel, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("workspace: refusing to read symlink %q", cleanRel)
	}
	if fi.IsDir() || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("workspace: %q is not a regular file", cleanRel)
	}

	realFile, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return nil, fmt.Errorf("workspace: resolve file symlinks: %w", err)
	}
	if err := ensureStrictSubpath(realRoot, realFile); err != nil {
		return nil, err
	}

	f, err := os.Open(realFile)
	if err != nil {
		return nil, fmt.Errorf("workspace: open file %q: %w", cleanRel, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("workspace: read file %q: %w", cleanRel, err)
	}

	truncated := len(data) > maxBytes
	if truncated {
		data = data[:maxBytes]
	}

	relSlash := filepath.ToSlash(cleanRel)
	isBinary := bytes.IndexByte(data, 0) >= 0
	content := ""
	if !isBinary {
		content = string(data)
	}

	return &FileContent{
		RelPath:   relSlash,
		Category:  classifyCategory(relSlash),
		SizeBytes: fi.Size(),
		IsBinary:  isBinary,
		Truncated: truncated,
		Content:   content,
		ModTime:   fi.ModTime().UTC().Format(time.RFC3339),
	}, nil
}

// WriteFile safely and atomically writes UTF-8 text content (<= 512 KiB, mode 0600)
// to a confined path inside rootDir. Symlinks and path traversal escapes are rejected.
func WriteFile(rootDir, relPath, content string) error {
	if len(content) > MaxWriteBytes {
		return fmt.Errorf("workspace: content size %d exceeds maximum %d bytes", len(content), MaxWriteBytes)
	}

	cleanRel, err := validateRelativePath(relPath)
	if err != nil {
		return err
	}
	realRoot, err := resolveConfinedRoot(rootDir)
	if err != nil {
		return err
	}

	candidate := filepath.Clean(filepath.Join(realRoot, filepath.FromSlash(cleanRel)))
	if err := ensureStrictSubpath(realRoot, candidate); err != nil {
		return err
	}
	if err := rejectSymlinkComponents(realRoot, cleanRel); err != nil {
		return err
	}

	parentDir := filepath.Dir(candidate)
	resolvedParent, err := resolvePathThroughSymlinks(parentDir)
	if err != nil {
		return fmt.Errorf("workspace: resolve parent symlinks: %w", err)
	}
	if !samePath(realRoot, resolvedParent) {
		if err := ensureStrictSubpath(realRoot, resolvedParent); err != nil {
			return err
		}
	}

	if fi, lerr := os.Lstat(candidate); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("workspace: refusing to overwrite symlink %q", cleanRel)
		}
		if fi.IsDir() {
			return fmt.Errorf("workspace: target %q is a directory", cleanRel)
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return fmt.Errorf("workspace: stat target %q: %w", cleanRel, lerr)
	}

	if err := os.MkdirAll(parentDir, 0o700); err != nil {
		return fmt.Errorf("workspace: create parent directory: %w", err)
	}

	// Re-verify resolved parent after directory creation.
	realParent, err := filepath.EvalSymlinks(parentDir)
	if err != nil {
		return fmt.Errorf("workspace: verify parent directory: %w", err)
	}
	if !samePath(realRoot, realParent) {
		if err := ensureStrictSubpath(realRoot, realParent); err != nil {
			return err
		}
	}

	return writeFileAtomic(candidate, []byte(content), 0o600)
}

// NormalizeDomains extracts, lowercases, and deduplicates hostnames/domain suffixes
// from raw URLs, host:port pairs, or wildcard domain strings (e.g.
// "https://api.foo.com:443/v1" -> "api.foo.com", "*.bar.com" -> "bar.com").
// Empty or invalid inputs are skipped.
func NormalizeDomains(domains []string) []string {
	if len(domains) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(domains))
	out := make([]string, 0, len(domains))
	for _, raw := range domains {
		host := normalizeSingleDomain(raw)
		if host == "" {
			continue
		}
		if _, dup := seen[host]; dup {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeSingleDomain(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Reject strings with whitespace or control characters.
	for _, r := range s {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return ""
		}
	}

	// Strip scheme (e.g., https://, http://, ws://, wss://, grpc://) or leading "//".
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	} else if strings.HasPrefix(s, "//") {
		s = s[2:]
	}

	// Reject bare path inputs like "/api/v1".
	if strings.HasPrefix(s, "/") {
		return ""
	}

	// Strip path, query, and fragment.
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}

	// Strip userinfo (user:pass@host).
	if idx := strings.LastIndexByte(s, '@'); idx >= 0 {
		s = s[idx+1:]
	}

	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}

	// Strip port, handling both IPv6 bracketed form "[::1]:443" and "host:443".
	if strings.HasPrefix(s, "[") {
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		} else if strings.HasSuffix(s, "]") {
			s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
		} else {
			return ""
		}
	} else if strings.Count(s, ":") == 1 {
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		} else {
			return ""
		}
	}

	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimLeft(s, ".")
	s = strings.TrimRight(s, ".")
	if s == "" {
		return ""
	}

	// Allow valid IP literals (IPv4/IPv6).
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}

	// Validate hostname characters: [a-z0-9.-], no consecutive dots, at least one alphanumeric.
	if strings.Contains(s, "..") {
		return ""
	}
	hasAlphaNum := false
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			hasAlphaNum = true
		case r == '.' || r == '-' || r == '_':
		default:
			return ""
		}
	}
	if !hasAlphaNum {
		return ""
	}
	return s
}

func prepareManifest(cleanDir string, manifest Manifest, existing *Manifest) Manifest {
	now := time.Now().UTC().Format(time.RFC3339)
	out := manifest
	out.SchemaVersion = SchemaVersion
	out.WorkspaceDir = cleanDir
	out.ScopedDomains = NormalizeDomains(manifest.ScopedDomains)
	out.GatewayRouteIDs = cleanStringSlice(manifest.GatewayRouteIDs)
	if strings.TrimSpace(out.CreatedAt) == "" {
		if existing != nil && strings.TrimSpace(existing.CreatedAt) != "" {
			out.CreatedAt = existing.CreatedAt
		} else {
			out.CreatedAt = now
		}
	}
	if strings.TrimSpace(out.UpdatedAt) == "" {
		out.UpdatedAt = now
	}
	return out
}

func writeManifestAtomic(cleanDir string, manifest Manifest) error {
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("workspace: encode manifest: %w", err)
	}
	encoded = append(encoded, '\n')
	manifestPath := filepath.Join(cleanDir, ManifestFileName)
	if fi, err := os.Lstat(manifestPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("workspace: refusing to overwrite symlinked workspace.json")
	}
	if err := writeFileAtomic(manifestPath, encoded, 0o600); err != nil {
		return fmt.Errorf("workspace: write manifest: %w", err)
	}
	return nil
}

func ensureDirectory(dir string) error {
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			resolved, rerr := filepath.EvalSymlinks(dir)
			if rerr != nil {
				return rerr
			}
			rfi, serr := os.Stat(resolved)
			if serr != nil {
				return serr
			}
			if !rfi.IsDir() {
				return fmt.Errorf("%q is not a directory", dir)
			}
			return os.Chmod(resolved, 0o700)
		}
		if !fi.IsDir() {
			return fmt.Errorf("%q exists and is not a directory", dir)
		}
		return os.Chmod(dir, 0o700)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

func ensureNonSymlinkSubdir(dir string) error {
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%q must not be a symlink", dir)
		}
		if !fi.IsDir() {
			return fmt.Errorf("%q exists and is not a directory", dir)
		}
		return os.Chmod(dir, 0o700)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return os.Chmod(dir, 0o700)
}

func resolveConfinedRoot(rootDir string) (string, error) {
	trimmed := strings.TrimSpace(rootDir)
	if trimmed == "" {
		return "", errors.New("workspace: root directory is required")
	}
	expanded, err := expandHomePathStrict(trimmed)
	if err != nil {
		return "", err
	}
	absRoot, err := filepath.Abs(filepath.Clean(expanded))
	if err != nil {
		return "", fmt.Errorf("workspace: resolve root directory: %w", err)
	}
	fi, err := os.Stat(absRoot)
	if err != nil {
		return "", fmt.Errorf("workspace: stat root directory: %w", err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("workspace: %q is not a directory", absRoot)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", fmt.Errorf("workspace: resolve root symlinks: %w", err)
	}
	return filepath.Clean(realRoot), nil
}

func validateRelativePath(relPath string) (string, error) {
	trimmed := strings.TrimSpace(relPath)
	if trimmed == "" {
		return "", errors.New("workspace: relative path is required")
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("workspace: relative path must not contain control characters")
		}
	}
	normalized := strings.ReplaceAll(trimmed, "\\", "/")
	if strings.HasPrefix(normalized, "/") || filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("workspace: path %q must be relative to workspace root", relPath)
	}
	if hasDotDotSegment(normalized) {
		return "", fmt.Errorf("workspace: path %q must not contain '..' traversal segments", relPath)
	}
	clean := filepath.Clean(filepath.FromSlash(normalized))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("workspace: invalid relative path %q", relPath)
	}
	return clean, nil
}

func ensureStrictSubpath(root, target string) error {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return fmt.Errorf("workspace: path confinement check failed: %w", err)
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return fmt.Errorf("workspace: path escapes workspace root")
	}
	return nil
}

// rejectSymlinkComponents walks each existing path component under root for rel
// and returns an error if any component is a symbolic link.
func rejectSymlinkComponents(root, rel string) error {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	cur := root
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("workspace: stat path component: %w", err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("workspace: symlink component %q is not allowed", part)
		}
	}
	return nil
}

func checkAllowedWorkspaceDir(p string) error {
	clean := filepath.Clean(p)
	// Reject filesystem root ("/", "C:\", etc.).
	if filepath.Dir(clean) == clean {
		return fmt.Errorf("workspace: refusing to use root directory %q", clean)
	}

	// Reject bare $HOME itself (subdirectories under $HOME are allowed).
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		cleanHome := filepath.Clean(home)
		if samePath(clean, cleanHome) {
			return fmt.Errorf("workspace: refusing to use bare home directory %q; choose a project subdirectory", clean)
		}
		if resolvedHome, rerr := filepath.EvalSymlinks(cleanHome); rerr == nil && samePath(clean, resolvedHome) {
			return fmt.Errorf("workspace: refusing to use bare home directory %q; choose a project subdirectory", clean)
		}
	}

	// Reject bare top-level container directories.
	bareBlocked := []string{
		"/tmp",
		"/private",
		"/private/tmp",
		"/var/folders",
		"/private/var/folders",
		"/Users",
		"/home",
		"/Volumes",
		"/Applications",
	}
	if td := strings.TrimSpace(os.TempDir()); td != "" {
		bareBlocked = append(bareBlocked, filepath.Clean(td))
		if rtd, err := resolvePathThroughSymlinks(filepath.Clean(td)); err == nil {
			bareBlocked = append(bareBlocked, rtd)
		}
	}
	for _, b := range bareBlocked {
		if samePath(clean, b) {
			return fmt.Errorf("workspace: refusing to use bare directory %q; choose a project subdirectory", clean)
		}
	}

	// Explicitly allow strict subdirectories inside system temp roots (e.g., /tmp/...,
	// /private/tmp/..., /var/folders/..., /private/var/folders/..., os.TempDir()/...).
	if isAllowedTempSubdir(clean) {
		return nil
	}

	// Block dangerous system/root directories and anything beneath them.
	blockedRoots := []string{
		"/System",
		"/usr",
		"/bin",
		"/sbin",
		"/etc",
		"/private/etc",
		"/var",
		"/private/var",
		"/Library",
		"/dev",
		"/proc",
		"/sys",
		"/boot",
		"/root",
	}
	for _, prefix := range blockedRoots {
		if samePath(clean, prefix) || isStrictSubpathFold(prefix, clean) {
			return fmt.Errorf("workspace: refusing to use system directory %q", clean)
		}
	}
	return nil
}

func isAllowedTempSubdir(clean string) bool {
	tempRoots := []string{
		"/tmp",
		"/private/tmp",
		"/var/folders",
		"/private/var/folders",
	}
	if td := strings.TrimSpace(os.TempDir()); td != "" {
		cleanTD := filepath.Clean(td)
		tempRoots = append(tempRoots, cleanTD)
		if rtd, err := resolvePathThroughSymlinks(cleanTD); err == nil {
			tempRoots = append(tempRoots, rtd)
		}
	}
	for _, root := range tempRoots {
		if isStrictSubpathFold(root, clean) {
			return true
		}
	}
	return false
}

func samePath(a, b string) bool {
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func isStrictSubpathFold(prefix, target string) bool {
	cp := filepath.Clean(prefix)
	ct := filepath.Clean(target)
	sep := string(os.PathSeparator)
	p := cp
	if !strings.HasSuffix(p, sep) {
		p += sep
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		if len(ct) <= len(p) {
			return false
		}
		return strings.EqualFold(ct[:len(p)], p)
	}
	return len(ct) > len(p) && strings.HasPrefix(ct, p)
}

func expandHomePathStrict(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			return "", fmt.Errorf("workspace: resolve home directory: %w", err)
		}
		if p == "~" {
			return home, nil
		}
		return filepath.Join(home, p[2:]), nil
	}
	return p, nil
}

func hasDotDotSegment(p string) bool {
	normalized := strings.ReplaceAll(p, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func resolvePathThroughSymlinks(absPath string) (string, error) {
	cur := filepath.Clean(absPath)
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(absPath), nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func classifyCategory(relSlash string) string {
	first := relSlash
	if idx := strings.IndexByte(relSlash, '/'); idx >= 0 {
		first = relSlash[:idx]
	}
	switch first {
	case DirScripts:
		return DirScripts
	case DirEvidence:
		return DirEvidence
	case DirArchive:
		return DirArchive
	case DirDeploy:
		return DirDeploy
	case DirReports:
		return DirReports
	default:
		return "root"
	}
}

func categoryRank(cat string) int {
	switch cat {
	case DirScripts:
		return 0
	case DirEvidence:
		return 1
	case DirArchive:
		return 2
	case DirDeploy:
		return 3
	case DirReports:
		return 4
	default:
		return 5
	}
}

func cleanStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if _, dup := seen[item]; dup {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func copyFileAtomic(srcPath, dstPath string, modTime time.Time) (bool, error) {
	src, err := os.Open(srcPath)
	if err != nil {
		return false, fmt.Errorf("open source file: %w", err)
	}
	defer src.Close()

	data, err := io.ReadAll(io.LimitReader(src, MaxMigrateFileBytes+1))
	if err != nil {
		return false, fmt.Errorf("read source file: %w", err)
	}
	if len(data) > MaxMigrateFileBytes {
		return false, nil
	}
	if err := writeFileAtomic(dstPath, data, 0o600); err != nil {
		return false, err
	}
	if !modTime.IsZero() {
		_ = os.Chtimes(dstPath, modTime, modTime)
	}
	return true, nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}
	cleanup = false
	return nil
}
