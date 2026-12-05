package ai

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// WorkspaceDirResolver resolves a caseID to its unified local workspace root
// directory (e.g. /Users/alice/cap-workspaces/case-123). Returning an empty
// path or error falls back cleanly to CAP's legacy <capDir> directories.
type WorkspaceDirResolver func(caseID string) (string, error)

// ResolvedCasePaths holds the resolved filesystem locations for a case's
// scripts, evidence, archive vault, deployment bundle, and writeup reports.
type ResolvedCasePaths struct {
	Unified       bool
	WorkspaceRoot string
	ScriptsDir    string
	EvidenceDir   string
	ArchiveDir    string
	DeployDir     string
	ReportsDir    string
}

var (
	swarmWorkspaceResolversMu sync.RWMutex
	swarmWorkspaceResolvers   = make(map[*SwarmRunner]WorkspaceDirResolver)
)

// SetWorkspaceDirResolver attaches a thread-safe pluggable resolver mapping a
// caseID to its unified local workspace root directory. Passing nil restores
// legacy <capDir> path resolution.
func (r *SwarmRunner) SetWorkspaceDirResolver(fn WorkspaceDirResolver) {
	if r == nil {
		return
	}
	swarmWorkspaceResolversMu.Lock()
	if fn == nil {
		delete(swarmWorkspaceResolvers, r)
	} else {
		swarmWorkspaceResolvers[r] = fn
	}
	swarmWorkspaceResolversMu.Unlock()
}

func (r *SwarmRunner) getWorkspaceDirResolver() WorkspaceDirResolver {
	if r == nil {
		return nil
	}
	swarmWorkspaceResolversMu.RLock()
	fn := swarmWorkspaceResolvers[r]
	swarmWorkspaceResolversMu.RUnlock()
	return fn
}

func sameCleanOrRealPath(a, b string) bool {
	ca := strings.TrimSpace(a)
	cb := strings.TrimSpace(b)
	if ca == "" || cb == "" {
		return false
	}
	ca = filepath.Clean(ca)
	cb = filepath.Clean(cb)
	if ca == cb {
		return true
	}
	ra, ea := filepath.EvalSymlinks(ca)
	rb, eb := filepath.EvalSymlinks(cb)
	if ea == nil && eb == nil && ra == rb {
		return true
	}
	return false
}

func isForbiddenWorkspaceRoot(cleanRoot string) bool {
	if cleanRoot == "" || strings.ContainsRune(cleanRoot, '\x00') {
		return true
	}
	if !filepath.IsAbs(cleanRoot) {
		return true
	}
	// Reject filesystem or drive root ("/", "C:\").
	if filepath.Dir(cleanRoot) == cleanRoot {
		return true
	}
	norm := strings.ToLower(filepath.ToSlash(cleanRoot))
	switch norm {
	case "/", "/bin", "/sbin", "/etc", "/usr", "/var", "/lib", "/lib64",
		"/dev", "/proc", "/sys", "/boot", "/root", "/opt", "/tmp",
		"/system", "/library", "/applications", "/volumes", "/users", "/home",
		"/private", "/private/etc", "/private/var", "/private/tmp":
		return true
	}
	if tmp := strings.TrimSpace(os.TempDir()); tmp != "" {
		if sameCleanOrRealPath(cleanRoot, tmp) {
			return true
		}
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		if sameCleanOrRealPath(cleanRoot, home) {
			return true
		}
	}
	return false
}

// resolveCasePaths resolves a case's workspace, scripts, evidence, archive,
// deployment, and reports paths. When resolver is non-nil and returns a valid
// non-system absolute workspace root, Unified is true and all paths live under
// that unified root. Otherwise Unified is false and exact legacy <capDir> paths
// are returned.
//
// Callers MUST NOT hold any runner mutex when invoking resolveCasePaths.
func resolveCasePaths(capDir, caseID string, resolver WorkspaceDirResolver) (ResolvedCasePaths, error) {
	cleanID := strings.TrimSpace(caseID)
	safeCaseID, err := safeCaseIDFilename(cleanID)
	if err != nil {
		return ResolvedCasePaths{}, err
	}

	if resolver != nil {
		rawRoot, rerr := resolver(cleanID)
		trimmed := strings.TrimSpace(rawRoot)
		if rerr == nil && trimmed != "" && filepath.IsAbs(trimmed) && !strings.ContainsRune(trimmed, '\x00') {
			cleanRoot := filepath.Clean(trimmed)
			if !isForbiddenWorkspaceRoot(cleanRoot) {
				validRoot := true
				if fi, lerr := os.Lstat(cleanRoot); lerr == nil {
					if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
						validRoot = false
					}
				} else if !errors.Is(lerr, os.ErrNotExist) {
					validRoot = false
				}
				if validRoot {
					return ResolvedCasePaths{
						Unified:       true,
						WorkspaceRoot: cleanRoot,
						ScriptsDir:    filepath.Join(cleanRoot, "scripts"),
						EvidenceDir:   filepath.Join(cleanRoot, "evidence"),
						ArchiveDir:    filepath.Join(cleanRoot, "archive"),
						DeployDir:     filepath.Join(cleanRoot, "deploy"),
						ReportsDir:    filepath.Join(cleanRoot, "reports"),
					}, nil
				}
			}
		}
	}

	cleanCap := strings.TrimSpace(capDir)
	if cleanCap == "" {
		return ResolvedCasePaths{}, errors.New("cap directory is not configured")
	}
	absCap, err := filepath.Abs(filepath.Clean(cleanCap))
	if err != nil {
		return ResolvedCasePaths{}, fmt.Errorf("resolve cap directory: %w", err)
	}
	wsDir := filepath.Join(absCap, "workspaces", safeCaseID)
	return ResolvedCasePaths{
		Unified:       false,
		WorkspaceRoot: wsDir,
		ScriptsDir:    wsDir,
		EvidenceDir:   filepath.Join(wsDir, "evidence"),
		ArchiveDir:    filepath.Join(absCap, "cases", safeCaseID),
		DeployDir:     filepath.Join(absCap, "deployments", safeCaseID),
		ReportsDir:    filepath.Join(absCap, "ai-writeups"),
	}, nil
}

// ensureConfinedWorkspaceSubdir validates and optionally creates a direct
// subdirectory (e.g. "archive", "scripts", "deploy", "reports") strictly inside
// a unified workspaceRoot without allowing symlinks or path escape.
func ensureConfinedWorkspaceSubdir(workspaceRoot, subdirName string, create bool) (string, error) {
	cleanRoot := filepath.Clean(strings.TrimSpace(workspaceRoot))
	if isForbiddenWorkspaceRoot(cleanRoot) {
		return "", fmt.Errorf("invalid workspace root %q", workspaceRoot)
	}
	sub := strings.TrimSpace(subdirName)
	if sub == "" || sub == "." || sub == ".." || strings.ContainsAny(sub, `/\`) {
		return "", fmt.Errorf("invalid workspace subdir %q", subdirName)
	}

	if fi, lerr := os.Lstat(cleanRoot); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("workspace root %q must not be a symlink", cleanRoot)
		}
		if !fi.IsDir() {
			return "", fmt.Errorf("workspace root %q exists and is not a directory", cleanRoot)
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return "", fmt.Errorf("lstat workspace root: %w", lerr)
	} else if !create {
		return filepath.Join(cleanRoot, sub), nil
	}

	targetDir := filepath.Clean(filepath.Join(cleanRoot, sub))
	if err := ensureStrictSubpathAI(cleanRoot, targetDir); err != nil {
		return "", err
	}

	if fi, lerr := os.Lstat(targetDir); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("workspace subdir %q must not be a symlink", sub)
		}
		if !fi.IsDir() {
			return "", fmt.Errorf("workspace subdir %q exists and is not a directory", sub)
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return "", fmt.Errorf("lstat workspace subdir %q: %w", sub, lerr)
	} else if !create {
		return targetDir, nil
	}

	if create {
		if err := os.MkdirAll(cleanRoot, 0o700); err != nil {
			return "", fmt.Errorf("create workspace root: %w", err)
		}
		if err := os.Mkdir(targetDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("create workspace subdir %q: %w", sub, err)
		}
		if err := os.Chmod(targetDir, 0o700); err != nil {
			return "", fmt.Errorf("chmod workspace subdir %q: %w", sub, err)
		}
	}

	if _, statErr := os.Lstat(targetDir); statErr == nil {
		realRoot, err := filepath.EvalSymlinks(cleanRoot)
		if err != nil {
			return "", fmt.Errorf("resolve workspace root symlinks: %w", err)
		}
		realTarget, err := filepath.EvalSymlinks(targetDir)
		if err != nil {
			return "", fmt.Errorf("resolve workspace subdir symlinks: %w", err)
		}
		if err := ensureStrictSubpathAI(realRoot, realTarget); err != nil {
			return "", err
		}
	}
	return targetDir, nil
}

func resolveArchiveDirForPaths(capDir, caseID string, paths ResolvedCasePaths, create bool) (string, error) {
	if paths.Unified {
		return ensureConfinedWorkspaceSubdir(paths.WorkspaceRoot, "archive", create)
	}
	return resolveConfinedCaseSubdir(capDir, "cases", caseID, create)
}

func isTopLevelWorkspaceScript(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".py", ".js", ".mjs", ".sh":
		return true
	default:
		return false
	}
}

func isUnifiedReportFilename(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".md", ".html", ".htm", ".txt":
		return true
	default:
		return false
	}
}

// walkTopLevelWorkspaceScripts inspects only direct regular script files
// (.py/.js/.mjs/.sh) at the top level of workspaceRoot without descending into
// subdirectories (such as archive/, deploy/, or reports/).
func walkTopLevelWorkspaceScripts(workspaceRoot string) ([]confinedWalkFile, error) {
	fi, err := os.Lstat(workspaceRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return nil, fmt.Errorf("workspace root %q is invalid or symlink", workspaceRoot)
	}
	realRoot, err := filepath.EvalSymlinks(workspaceRoot)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(workspaceRoot)
	if err != nil {
		return nil, err
	}
	var out []confinedWalkFile
	for _, entry := range entries {
		name := entry.Name()
		if name == "" || name == "." || name == ".." || strings.HasPrefix(name, ".") || !isTopLevelWorkspaceScript(name) {
			continue
		}
		full := filepath.Join(workspaceRoot, name)
		info, lerr := os.Lstat(full)
		if lerr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		realFile, rerr := filepath.EvalSymlinks(full)
		if rerr != nil || ensureStrictSubpathAI(realRoot, realFile) != nil {
			continue
		}
		out = append(out, confinedWalkFile{
			FullPath: full,
			RelPath:  filepath.ToSlash(name),
			Size:     info.Size(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].RelPath < out[j].RelPath
	})
	return out, nil
}

// collectCaseWorkspaceFiles gathers workspace script artifacts from the unified
// workspace (<root>/scripts + top-level .py/.js/.mjs/.sh in <root>) plus legacy
// <capDir>/workspaces/<safeCaseID> when different, deduplicated by RelPath.
func collectCaseWorkspaceFiles(capDir, caseID string, paths ResolvedCasePaths) []confinedWalkFile {
	var out []confinedWalkFile
	seenRel := make(map[string]struct{})
	appendUnique := func(files []confinedWalkFile) {
		for _, f := range files {
			if _, dup := seenRel[f.RelPath]; dup {
				continue
			}
			seenRel[f.RelPath] = struct{}{}
			out = append(out, f)
		}
	}

	if paths.Unified {
		if scriptsDir, err := ensureConfinedWorkspaceSubdir(paths.WorkspaceRoot, "scripts", false); err == nil {
			if files, werr := walkConfinedRegularFiles(scriptsDir); werr == nil {
				appendUnique(files)
			}
		}
		if topFiles, werr := walkTopLevelWorkspaceScripts(paths.WorkspaceRoot); werr == nil {
			appendUnique(topFiles)
		}
		if strings.TrimSpace(capDir) != "" {
			if legacyWS, err := resolveConfinedCaseSubdir(capDir, "workspaces", caseID, false); err == nil {
				if !sameCleanOrRealPath(legacyWS, paths.ScriptsDir) && !sameCleanOrRealPath(legacyWS, paths.WorkspaceRoot) {
					if files, werr := walkConfinedRegularFiles(legacyWS); werr == nil {
						appendUnique(files)
					}
				}
			}
		}
	} else if strings.TrimSpace(capDir) != "" {
		if wsDir, err := resolveConfinedCaseSubdir(capDir, "workspaces", caseID, false); err == nil {
			if files, werr := walkConfinedRegularFiles(wsDir); werr == nil {
				appendUnique(files)
			}
		}
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].RelPath < out[j].RelPath
	})
	return out
}

// collectCaseDeploymentFiles gathers deployment bundle artifacts from
// <root>/deploy (when unified) plus legacy <capDir>/deployments/<safeCaseID>
// when different, deduplicated by RelPath.
func collectCaseDeploymentFiles(capDir, caseID string, paths ResolvedCasePaths) []confinedWalkFile {
	var out []confinedWalkFile
	seenRel := make(map[string]struct{})
	appendUnique := func(files []confinedWalkFile) {
		for _, f := range files {
			if _, dup := seenRel[f.RelPath]; dup {
				continue
			}
			seenRel[f.RelPath] = struct{}{}
			out = append(out, f)
		}
	}

	if paths.Unified {
		if deployDir, err := ensureConfinedWorkspaceSubdir(paths.WorkspaceRoot, "deploy", false); err == nil {
			if files, werr := walkConfinedRegularFiles(deployDir); werr == nil {
				appendUnique(files)
			}
		}
		if strings.TrimSpace(capDir) != "" {
			if legacyDep, err := resolveConfinedCaseSubdir(capDir, "deployments", caseID, false); err == nil {
				if !sameCleanOrRealPath(legacyDep, paths.DeployDir) {
					if files, werr := walkConfinedRegularFiles(legacyDep); werr == nil {
						appendUnique(files)
					}
				}
			}
		}
	} else if strings.TrimSpace(capDir) != "" {
		if depDir, err := resolveConfinedCaseSubdir(capDir, "deployments", caseID, false); err == nil {
			if files, werr := walkConfinedRegularFiles(depDir); werr == nil {
				appendUnique(files)
			}
		}
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].RelPath < out[j].RelPath
	})
	return out
}

// collectCaseWriteupFiles gathers writeup reports from <root>/reports (when
// unified) plus legacy <capDir>/ai-writeups and <capDir>/reports matching
// caseID, deduplicated by basename.
func collectCaseWriteupFiles(capDir, caseID, safeCaseID string, paths ResolvedCasePaths) []confinedWalkFile {
	var out []confinedWalkFile
	seenBase := make(map[string]struct{})

	if paths.Unified {
		if reportsDir, err := ensureConfinedWorkspaceSubdir(paths.WorkspaceRoot, "reports", false); err == nil {
			if files, werr := walkConfinedRegularFiles(reportsDir); werr == nil {
				for _, f := range files {
					base := filepath.Base(f.RelPath)
					if !matchesCaseWriteupFilename(base, caseID, safeCaseID) && !isUnifiedReportFilename(base) {
						continue
					}
					if _, dup := seenBase[base]; dup {
						continue
					}
					seenBase[base] = struct{}{}
					out = append(out, f)
				}
			}
		}
	}

	if cleanCap := strings.TrimSpace(capDir); cleanCap != "" {
		if absCap, err := filepath.Abs(filepath.Clean(cleanCap)); err == nil {
			for _, sub := range []string{"ai-writeups", "reports"} {
				dirPath := filepath.Join(absCap, sub)
				if paths.Unified && sameCleanOrRealPath(dirPath, paths.ReportsDir) {
					continue
				}
				files, werr := walkConfinedRegularFiles(dirPath)
				if werr != nil {
					continue
				}
				for _, f := range files {
					base := filepath.Base(f.RelPath)
					if !matchesCaseWriteupFilename(base, caseID, safeCaseID) {
						continue
					}
					if _, dup := seenBase[base]; dup {
						continue
					}
					seenBase[base] = struct{}{}
					out = append(out, f)
				}
			}
		}
	}

	sort.Slice(out, func(i, j int) bool {
		bi := filepath.Base(out[i].RelPath)
		bj := filepath.Base(out[j].RelPath)
		if bi != bj {
			return bi < bj
		}
		return out[i].FullPath < out[j].FullPath
	})
	return out
}
