package ai

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	CaseArchiveSchemaVersion = "cap.archive.v1"
	maxArchiveCopyBytes      = 2 * 1024 * 1024 // 2 MiB hard cap per copied file
)

// ArchivedArtifact describes one SHA-256 integrity-tracked file stored inside
// <capDir>/cases/<safeCaseID>/.
type ArchivedArtifact struct {
	RelPath    string `json:"rel_path"`
	Category   string `json:"category"` // "static" | "dynamic" | "algorithm" | "deployment" | "verification" | "report"
	SizeBytes  int64  `json:"size_bytes"`
	SHA256     string `json:"sha256"`
	Verified   bool   `json:"verified"`
	SourcePath string `json:"source_path,omitempty"`
	ArchivedAt string `json:"archived_at"`
}

// CaseArchiveManifest is written to <capDir>/cases/<safeCaseID>/manifest.json
// and indexes every archived artifact along with its SHA-256 checksum and the
// latest 4D Anti-Narrative-Fixation verification summary.
type CaseArchiveManifest struct {
	SchemaVersion     string             `json:"schema_version"` // "cap.archive.v1"
	CaseID            string             `json:"case_id"`
	CaseName          string             `json:"case_name,omitempty"`
	TargetAPK         string             `json:"target_apk,omitempty"`
	PackageName       string             `json:"package_name,omitempty"`
	ArchiveDir        string             `json:"archive_dir"`
	ArchivedAt        string             `json:"archived_at"`
	OverallVerdict    string             `json:"overall_verdict,omitempty"`
	OverallScore      int                `json:"overall_score,omitempty"`
	FixationRiskLevel string             `json:"fixation_risk_level,omitempty"`
	TotalFiles        int                `json:"total_files"`
	TotalBytes        int64              `json:"total_bytes"`
	Artifacts         []ArchivedArtifact `json:"artifacts"`
}

// ArchiveCaseResult bundles the structured archive manifest, 4D verification
// audit report, and updated swarm session snapshot returned by archival RPCs.
type ArchiveCaseResult struct {
	Manifest *CaseArchiveManifest `json:"manifest"`
	Audit    *FourDimAuditReport  `json:"audit"`
	Session  *SwarmSession        `json:"session,omitempty"`
}

func ensureConfinedArchiveSubdir(archiveDir, relDir string) (string, error) {
	cleanRel := filepath.Clean(filepath.FromSlash(relDir))
	if cleanRel == "" || cleanRel == "." || cleanRel == ".." || filepath.IsAbs(cleanRel) || strings.HasPrefix(cleanRel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("invalid archive subdir %q", relDir)
	}
	fullDir := filepath.Clean(filepath.Join(archiveDir, cleanRel))
	if err := ensureStrictSubpathAI(archiveDir, fullDir); err != nil {
		return "", err
	}

	// Walk every path component under archiveDir to ensure no symlink component exists.
	parts := strings.Split(filepath.ToSlash(cleanRel), "/")
	cur := archiveDir
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return "", fmt.Errorf("archive subdir %q contains traversal segment", relDir)
		}
		cur = filepath.Join(cur, part)
		if fi, err := os.Lstat(cur); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("archive path %q must not be a symlink", cur)
			}
			if !fi.IsDir() {
				return "", fmt.Errorf("archive path %q exists and is not a directory", cur)
			}
		} else if errors.Is(err, os.ErrNotExist) {
			if mkErr := os.Mkdir(cur, 0o700); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
				return "", fmt.Errorf("create archive subdir %q: %w", relDir, mkErr)
			}
		} else {
			return "", fmt.Errorf("lstat archive subdir %q: %w", relDir, err)
		}
		if chErr := os.Chmod(cur, 0o700); chErr != nil {
			return "", fmt.Errorf("chmod archive subdir %q: %w", relDir, chErr)
		}
	}

	realArchive, err := filepath.EvalSymlinks(archiveDir)
	if err != nil {
		return "", fmt.Errorf("resolve archive root symlinks: %w", err)
	}
	realFull, err := filepath.EvalSymlinks(fullDir)
	if err != nil {
		return "", fmt.Errorf("resolve archive subdir symlinks: %w", err)
	}
	if err := ensureStrictSubpathAI(realArchive, realFull); err != nil {
		return "", err
	}
	return fullDir, nil
}

func resetConfinedArchiveSubdir(archiveDir, relDir string) (string, error) {
	fullDir, err := ensureConfinedArchiveSubdir(archiveDir, relDir)
	if err != nil {
		return "", err
	}
	if err := os.RemoveAll(fullDir); err != nil {
		return "", fmt.Errorf("clear stale archive subdir %q: %w", relDir, err)
	}
	return ensureConfinedArchiveSubdir(archiveDir, relDir)
}

func writeArchiveBytes(
	archiveDir string,
	relPath string,
	category string,
	data []byte,
	verified bool,
	sourcePath string,
	archivedAt string,
) (ArchivedArtifact, error) {
	cleanRel := filepath.ToSlash(filepath.Clean(filepath.FromSlash(relPath)))
	if cleanRel == "" || cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, "/") || strings.HasPrefix(cleanRel, "../") {
		return ArchivedArtifact{}, fmt.Errorf("invalid archive relative path %q", relPath)
	}
	parentRel := filepath.ToSlash(filepath.Dir(filepath.FromSlash(cleanRel)))
	if parentRel != "" && parentRel != "." {
		if _, err := ensureConfinedArchiveSubdir(archiveDir, parentRel); err != nil {
			return ArchivedArtifact{}, err
		}
	}
	fullPath := filepath.Clean(filepath.Join(archiveDir, filepath.FromSlash(cleanRel)))
	if err := ensureStrictSubpathAI(archiveDir, fullPath); err != nil {
		return ArchivedArtifact{}, err
	}
	if isLink, err := isPathSymlink(fullPath); err != nil {
		return ArchivedArtifact{}, err
	} else if isLink {
		return ArchivedArtifact{}, fmt.Errorf("archive target %q must not be a symlink", cleanRel)
	}

	if err := writeFileAtomicPrivate(fullPath, data); err != nil {
		return ArchivedArtifact{}, fmt.Errorf("write archive artifact %q: %w", cleanRel, err)
	}
	sum := sha256.Sum256(data)
	return ArchivedArtifact{
		RelPath:    cleanRel,
		Category:   category,
		SizeBytes:  int64(len(data)),
		SHA256:     hex.EncodeToString(sum[:]),
		Verified:   verified,
		SourcePath: sourcePath,
		ArchivedAt: archivedAt,
	}, nil
}

func writeArchiveJSON(
	archiveDir string,
	relPath string,
	category string,
	payload any,
	verified bool,
	archivedAt string,
) (ArchivedArtifact, error) {
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return ArchivedArtifact{}, fmt.Errorf("marshal archive JSON %q: %w", relPath, err)
	}
	data = append(data, '\n')
	return writeArchiveBytes(archiveDir, relPath, category, data, verified, "", archivedAt)
}

func filterBlackboardByPhase(entries []SwarmBlackboardEntry, phase int, role string) []SwarmBlackboardEntry {
	out := make([]SwarmBlackboardEntry, 0)
	for _, e := range entries {
		if resolveBlackboardEntryPhase(e) == phase || strings.EqualFold(strings.TrimSpace(e.Role), role) {
			out = append(out, e.Clone())
		}
	}
	return out
}

func findLaneByRole(sess *SwarmSession, role string) (*SwarmAgentLane, bool) {
	if sess == nil {
		return nil, false
	}
	for i := range sess.Lanes {
		if strings.EqualFold(strings.TrimSpace(sess.Lanes[i].Role), role) {
			cp := sess.Lanes[i].Clone()
			return &cp, true
		}
	}
	return nil, false
}

func copyConfinedFilesIntoArchive(
	files []confinedWalkFile,
	archiveDir string,
	destRelSubdir string,
	category string,
	checkPrefix string,
	artifactCheckPassed map[string]bool,
	archivedAt string,
) ([]ArchivedArtifact, error) {
	if _, err := resetConfinedArchiveSubdir(archiveDir, destRelSubdir); err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, nil
	}

	var archived []ArchivedArtifact
	for _, f := range files {
		if f.Size > maxArchiveCopyBytes {
			// Enforce 2 MiB per-file copy cap to prevent copying large binaries/APKs into the vault.
			continue
		}
		raw, _, _, oversized, rerr := readFileBoundedAndHash(f.FullPath, maxArchiveCopyBytes)
		if rerr != nil || oversized {
			continue
		}
		relDest := destRelSubdir + "/" + f.RelPath
		verified := true
		if checkPrefix != "" {
			if passed, ok := artifactCheckPassed[checkPrefix+f.RelPath]; ok {
				verified = passed
			}
		}
		art, werr := writeArchiveBytes(archiveDir, relDest, category, raw, verified, f.FullPath, archivedAt)
		if werr != nil {
			return archived, werr
		}
		archived = append(archived, art)
	}
	return archived, nil
}

func isConfinedWriteupSourcePath(cleanSaved, absCap, realCap string, paths ResolvedCasePaths) bool {
	if link, lerr := isPathSymlink(cleanSaved); lerr != nil || link {
		return false
	}
	realSaved, rerr := filepath.EvalSymlinks(cleanSaved)
	if rerr != nil {
		return false
	}
	if absCap != "" && ensureStrictSubpathAI(absCap, cleanSaved) == nil {
		if realCap == "" || ensureStrictSubpathAI(realCap, realSaved) == nil {
			return true
		}
	}
	if paths.Unified && strings.TrimSpace(paths.ReportsDir) != "" {
		if reportsDir, err := ensureConfinedWorkspaceSubdir(paths.WorkspaceRoot, "reports", false); err == nil {
			if ensureStrictSubpathAI(reportsDir, cleanSaved) == nil {
				if realReports, rerr := filepath.EvalSymlinks(reportsDir); rerr == nil && ensureStrictSubpathAI(realReports, realSaved) == nil {
					return true
				}
			}
		}
	}
	return false
}

func copyWriteupsIntoArchive(
	capDir string,
	caseID string,
	safeCaseID string,
	archiveDir string,
	paths ResolvedCasePaths,
	artifactCheckPassed map[string]bool,
	archivedAt string,
) ([]ArchivedArtifact, error) {
	if _, err := resetConfinedArchiveSubdir(archiveDir, "reports/writeups"); err != nil {
		return nil, err
	}

	var archived []ArchivedArtifact
	seenNames := make(map[string]bool)
	var absCap, realCap string
	if strings.TrimSpace(capDir) != "" {
		if a, err := filepath.Abs(filepath.Clean(capDir)); err == nil {
			absCap = a
			realCap, _ = filepath.EvalSymlinks(absCap)
		}
	}

	// 1. Copy writeups from unified <WorkspaceRoot>/reports/ and legacy <capDir>/ai-writeups/ & <capDir>/reports/.
	for _, f := range collectCaseWriteupFiles(capDir, caseID, safeCaseID, paths) {
		base := filepath.Base(f.RelPath)
		if seenNames[base] || f.Size > maxArchiveCopyBytes {
			continue
		}
		raw, _, _, oversized, rerr := readFileBoundedAndHash(f.FullPath, maxArchiveCopyBytes)
		if rerr != nil || oversized {
			continue
		}
		verified := true
		if passed, ok := artifactCheckPassed["writeups/"+base]; ok {
			verified = passed
		}
		art, werr := writeArchiveBytes(archiveDir, "reports/writeups/"+base, "report", raw, verified, f.FullPath, archivedAt)
		if werr != nil {
			return archived, werr
		}
		seenNames[base] = true
		archived = append(archived, art)
	}

	// 2. Also inspect persisted HarnessRun writeups under <capDir>/ai-harness/<safeCaseID>.json.
	if absCap != "" {
		harnessPath := filepath.Clean(filepath.Join(absCap, "ai-harness", safeCaseID+".json"))
		if ensureStrictSubpathAI(absCap, harnessPath) == nil {
			if isLink, lerr := isPathSymlink(harnessPath); lerr == nil && !isLink {
				if rawHarness, rerr := os.ReadFile(harnessPath); rerr == nil && len(rawHarness) > 0 {
					var run HarnessRun
					if json.Unmarshal(rawHarness, &run) == nil && len(run.Writeups) > 0 {
						for idx, wup := range run.Writeups {
							var data []byte
							var srcPath string
							var fileName string

							if saved := strings.TrimSpace(wup.SavedPath); saved != "" {
								cleanSaved, aerr := filepath.Abs(filepath.Clean(saved))
								if aerr == nil && isConfinedWriteupSourcePath(cleanSaved, absCap, realCap, paths) {
									if b, _, _, oversized, readErr := readFileBoundedAndHash(cleanSaved, maxArchiveCopyBytes); readErr == nil && !oversized {
										data = b
										srcPath = cleanSaved
										fileName = filepath.Base(cleanSaved)
									}
								}
							}
							if len(data) == 0 && strings.TrimSpace(wup.Content) != "" && int64(len(wup.Content)) <= maxArchiveCopyBytes {
								data = []byte(wup.Content)
								if data[len(data)-1] != '\n' {
									data = append(data, '\n')
								}
								ext := ".md"
								if wup.Format == WriteupFormatHTMLArxiv {
									ext = ".html"
								}
								slug := sanitizeSlugToken(wup.ID, fmt.Sprintf("writeup-%d", idx+1))
								fileName = fmt.Sprintf("%s-%s%s", safeCaseID, slug, ext)
							}
							if len(data) == 0 || fileName == "" || seenNames[fileName] {
								continue
							}
							art, werr := writeArchiveBytes(archiveDir, "reports/writeups/"+fileName, "report", data, true, srcPath, archivedAt)
							if werr != nil {
								return archived, werr
							}
							seenNames[fileName] = true
							archived = append(archived, art)
						}
					}
				}
			}
		}
	}

	return archived, nil
}

// ArchiveCaseArtifacts organizes all phase evidence, workspace scripts,
// deployment bundles, verification ledgers, 4D audit reports, and writeups into
// <capDir>/cases/<safeCaseID>/ with strict 0700 dirs, 0600 atomic writes,
// symlink/traversal confinement, and a complete SHA-256 manifest.json.
func ArchiveCaseArtifacts(
	capDir string,
	sess *SwarmSession,
	audit *FourDimAuditReport,
	locale string,
) (*CaseArchiveManifest, error) {
	if sess == nil {
		return nil, errors.New("swarm session is required for archival")
	}
	paths, err := resolveCasePaths(capDir, strings.TrimSpace(sess.CaseID), nil)
	if err != nil {
		return nil, err
	}
	return archiveCaseArtifactsWithPaths(capDir, sess, audit, locale, paths)
}

func archiveCaseArtifactsWithPaths(
	capDir string,
	sess *SwarmSession,
	audit *FourDimAuditReport,
	locale string,
	paths ResolvedCasePaths,
) (*CaseArchiveManifest, error) {
	if sess == nil {
		return nil, errors.New("swarm session is required for archival")
	}
	caseID := strings.TrimSpace(sess.CaseID)
	safeCaseID, err := safeCaseIDFilename(caseID)
	if err != nil {
		return nil, err
	}

	archiveDir, err := resolveArchiveDirForPaths(capDir, caseID, paths, true)
	if err != nil {
		return nil, err
	}
	if audit == nil {
		audit = auditCaseArtifacts4DWithPaths(capDir, sess, locale, paths)
	}

	now := time.Now().UTC().Format(time.RFC3339)

	artifactCheckPassed := make(map[string]bool, len(audit.ArtifactChecks))
	for _, chk := range audit.ArtifactChecks {
		artifactCheckPassed[chk.Path] = chk.Passed
	}

	var artifacts []ArchivedArtifact
	record := func(art ArchivedArtifact, err error) error {
		if err != nil {
			return err
		}
		artifacts = append(artifacts, art)
		return nil
	}

	type phaseLayout struct {
		phase     int
		role      string
		dir       string
		category  string
		bbFile    string
		laneFile  string
		milestone string
	}
	phases := []phaseLayout{
		{1, SwarmRoleStatic, "01-static", "static", "blackboard_static.json", "static_lane.json", SwarmMilestoneStaticMapped},
		{2, SwarmRoleDynamic, "02-dynamic", "dynamic", "blackboard_dynamic.json", "dynamic_lane.json", SwarmMilestoneDynamicCaptured},
		{3, SwarmRoleAlgo, "03-algorithm", "algorithm", "blackboard_algo.json", "algo_lane.json", SwarmMilestoneParityVerified},
		{4, SwarmRoleDeploy, "04-deployment", "deployment", "blackboard_deploy.json", "deploy_lane.json", SwarmMilestoneServiceDeployed},
	}

	for _, pl := range phases {
		bb := filterBlackboardByPhase(sess.Blackboard, pl.phase, pl.role)
		lane, hasLane := findLaneByRole(sess, pl.role)
		phaseVerified := normalizeMilestoneValue(sess.Milestones[pl.milestone]) == MilestoneStatusVerified
		if hasLane && lane.Status == SwarmLaneStatusCompleted && normalizeVerdict(lane.Verdict, lane.Conclusion) == HarnessVerdictConfirmed && laneHasHardToolProof(*lane, sess) {
			phaseVerified = true
		}

		if err := record(writeArchiveJSON(archiveDir, pl.dir+"/"+pl.bbFile, pl.category, bb, phaseVerified, now)); err != nil {
			return nil, err
		}
		var lanePayload any
		if hasLane {
			lanePayload = lane
		} else {
			lanePayload = map[string]any{"role": pl.role, "phase": pl.phase, "status": SwarmLaneStatusPending}
		}
		if err := record(writeArchiveJSON(archiveDir, pl.dir+"/"+pl.laneFile, pl.category, lanePayload, phaseVerified, now)); err != nil {
			return nil, err
		}
	}

	// Copy 03-algorithm/workspace/* safely from unified (<root>/scripts + top-level scripts) and/or legacy <capDir>/workspaces/<safeCaseID>/
	wsFiles := collectCaseWorkspaceFiles(capDir, caseID, paths)
	if copied, cerr := copyConfinedFilesIntoArchive(wsFiles, archiveDir, "03-algorithm/workspace", "algorithm", "workspace/", artifactCheckPassed, now); cerr != nil {
		return nil, cerr
	} else {
		artifacts = append(artifacts, copied...)
	}

	// Copy 04-deployment/bundle/* safely from unified (<root>/deploy) and/or legacy <capDir>/deployments/<safeCaseID>/
	depFiles := collectCaseDeploymentFiles(capDir, caseID, paths)
	if copied, cerr := copyConfinedFilesIntoArchive(depFiles, archiveDir, "04-deployment/bundle", "deployment", "deployment/", artifactCheckPassed, now); cerr != nil {
		return nil, cerr
	} else {
		artifacts = append(artifacts, copied...)
	}

	// verification/ artifacts
	hypotheses := audit.Hypotheses
	if hypotheses == nil {
		hypotheses = []SwarmHypothesis{}
	}
	auditVerified := audit.OverallVerdict == AuditVerdictVerified
	if err := record(writeArchiveJSON(archiveDir, "verification/hypotheses.json", "verification", hypotheses, true, now)); err != nil {
		return nil, err
	}
	if err := record(writeArchiveJSON(archiveDir, "verification/4d_audit_report.json", "verification", audit, auditVerified, now)); err != nil {
		return nil, err
	}
	mdReport := Format4DAuditMarkdown(audit, locale)
	if !strings.HasSuffix(mdReport, "\n") {
		mdReport += "\n"
	}
	if err := record(writeArchiveBytes(archiveDir, "verification/4d_audit_report.md", "verification", []byte(mdReport), auditVerified, "", now)); err != nil {
		return nil, err
	}

	// reports/ artifacts
	var synthPayload any = map[string]any{}
	if sess.Synthesis != nil {
		synthPayload = sess.Synthesis
	}
	if err := record(writeArchiveJSON(archiveDir, "reports/synthesis.json", "report", synthPayload, true, now)); err != nil {
		return nil, err
	}
	progressReports := sess.ProgressReports
	if progressReports == nil {
		progressReports = []SwarmProgressReport{}
	}
	if err := record(writeArchiveJSON(archiveDir, "reports/progress_reports.json", "report", progressReports, true, now)); err != nil {
		return nil, err
	}
	conversation := sess.Conversation
	if conversation == nil {
		conversation = []SwarmChatMessage{}
	}
	if err := record(writeArchiveJSON(archiveDir, "reports/conversation.json", "report", conversation, true, now)); err != nil {
		return nil, err
	}

	// Copy reports/writeups/* safely from unified <WorkspaceRoot>/reports/, legacy <capDir>/ai-writeups/, <capDir>/reports/, and HarnessRun writeups
	copiedWriteups, werr := copyWriteupsIntoArchive(capDir, caseID, safeCaseID, archiveDir, paths, artifactCheckPassed, now)
	if werr != nil {
		return nil, werr
	}
	artifacts = append(artifacts, copiedWriteups...)

	sort.Slice(artifacts, func(i, j int) bool {
		return artifacts[i].RelPath < artifacts[j].RelPath
	})

	var totalBytes int64
	for _, a := range artifacts {
		totalBytes += a.SizeBytes
	}

	manifest := &CaseArchiveManifest{
		SchemaVersion:     CaseArchiveSchemaVersion,
		CaseID:            caseID,
		CaseName:          strings.TrimSpace(sess.CaseName),
		TargetAPK:         strings.TrimSpace(sess.TargetAPK),
		PackageName:       strings.TrimSpace(sess.PackageName),
		ArchiveDir:        archiveDir,
		ArchivedAt:        now,
		OverallVerdict:    audit.OverallVerdict,
		OverallScore:      audit.OverallScore,
		FixationRiskLevel: audit.FixationRiskLevel,
		TotalFiles:        len(artifacts),
		TotalBytes:        totalBytes,
		Artifacts:         artifacts,
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal case archive manifest: %w", err)
	}
	manifestBytes = append(manifestBytes, '\n')
	manifestPath := filepath.Join(archiveDir, "manifest.json")
	if err := ensureStrictSubpathAI(archiveDir, manifestPath); err != nil {
		return nil, err
	}
	if isLink, err := isPathSymlink(manifestPath); err != nil {
		return nil, err
	} else if isLink {
		return nil, errors.New("manifest.json must not be a symlink")
	}
	if err := writeFileAtomicPrivate(manifestPath, manifestBytes); err != nil {
		return nil, fmt.Errorf("write manifest.json: %w", err)
	}

	return manifest, nil
}

// ArchiveAndVerifyCase runs the 4D Anti-Narrative-Fixation audit (with optional
// Devil's-Advocate LLM critic) and archives all artifacts into
// <capDir>/cases/<safeCaseID>/, updating session.LastAudit, session.ArchivePath,
// and normalized session.Hypotheses under strict lock order (fileMu -> mu).
func (r *SwarmRunner) ArchiveAndVerifyCase(
	ctx context.Context,
	caseID string,
	runLLMCritic bool,
	locale string,
) (*ArchiveCaseResult, error) {
	if r == nil {
		return nil, errors.New("swarm runner is not initialized")
	}
	cleanID := strings.TrimSpace(caseID)
	path, err := r.swarmFilePath(cleanID)
	if err != nil {
		return nil, err
	}

	// Step 1: Capture read-only snapshot under strict lock order (fileMu -> mu).
	snap, err := r.GetSession(cleanID)
	if err != nil {
		return nil, err
	}

	// Step 2: Resolve unified/legacy paths and run 4D audit WITHOUT holding any lock!
	paths, err := resolveCasePaths(r.capDir, cleanID, r.getWorkspaceDirResolver())
	if err != nil {
		return nil, err
	}
	audit := r.auditCaseArtifacts4DWithPaths(ctx, snap, runLLMCritic, locale, paths)

	// Step 3: Write structured archive vault & sync session metadata under fileMu -> mu.
	r.fileMu.Lock()
	defer r.fileMu.Unlock()

	manifest, err := archiveCaseArtifactsWithPaths(r.capDir, snap, audit, locale, paths)
	if err != nil {
		return nil, err
	}

	var updatedSnap *SwarmSession
	r.mu.Lock()
	if act, ok := r.active[cleanID]; ok && act != nil && !act.discard && act.session != nil {
		act.session.LastAudit = audit.Clone()
		act.session.ArchivePath = manifest.ArchiveDir
		if len(audit.Hypotheses) > 0 {
			act.session.Hypotheses = cloneSwarmHypotheses(audit.Hypotheses)
		}
		act.session.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
		updatedSnap = act.session.Clone()
	}
	r.mu.Unlock()

	if updatedSnap != nil {
		_ = r.writeSwarmSessionFileLocked(path, updatedSnap)
	} else {
		// If a persisted session file exists on disk, update its LastAudit & ArchivePath atomically.
		persisted, exists, loadErr := readSwarmSessionFile(path)
		if loadErr == nil && exists && persisted != nil {
			persisted.LastAudit = audit.Clone()
			persisted.ArchivePath = manifest.ArchiveDir
			if len(audit.Hypotheses) > 0 {
				persisted.Hypotheses = cloneSwarmHypotheses(audit.Hypotheses)
			}
			persisted.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
			_ = r.writeSwarmSessionFileLocked(path, persisted)
			markSwarmSessionCached(persisted)
			normalizeDetachedSwarmStatus(persisted)
			updatedSnap = persisted
		} else {
			snap.LastAudit = audit.Clone()
			snap.ArchivePath = manifest.ArchiveDir
			if len(audit.Hypotheses) > 0 {
				snap.Hypotheses = cloneSwarmHypotheses(audit.Hypotheses)
			}
			updatedSnap = snap
		}
	}

	return &ArchiveCaseResult{
		Manifest: manifest,
		Audit:    audit,
		Session:  updatedSnap,
	}, nil
}

// GetCaseArchive reads the persisted manifest.json and verification/4d_audit_report.json
// from the case's resolved archive directory (<WorkspaceRoot>/archive when unified,
// else <capDir>/cases/<safeCaseID>/) cleanly without modifying disk state.
func (r *SwarmRunner) GetCaseArchive(caseID string) (*ArchiveCaseResult, error) {
	if r == nil {
		return nil, errors.New("swarm runner is not initialized")
	}
	cleanID := strings.TrimSpace(caseID)
	// Resolve workspace path BEFORE acquiring r.fileMu (never invoke resolver under locks).
	paths, err := resolveCasePaths(r.capDir, cleanID, r.getWorkspaceDirResolver())
	if err != nil {
		return nil, err
	}
	archiveDir, err := resolveArchiveDirForPaths(r.capDir, cleanID, paths, false)
	if err != nil {
		return nil, err
	}

	r.fileMu.Lock()
	manifestPath := filepath.Join(archiveDir, "manifest.json")
	auditPath := filepath.Join(archiveDir, "verification", "4d_audit_report.json")

	var manifest *CaseArchiveManifest
	var audit *FourDimAuditReport

	if isLink, lerr := isPathSymlink(manifestPath); lerr != nil {
		r.fileMu.Unlock()
		return nil, fmt.Errorf("lstat manifest.json: %w", lerr)
	} else if isLink {
		r.fileMu.Unlock()
		return nil, errors.New("manifest.json must not be a symlink")
	}

	if raw, rerr := os.ReadFile(manifestPath); rerr == nil && len(raw) > 0 {
		var m CaseArchiveManifest
		if uerr := json.Unmarshal(raw, &m); uerr != nil {
			r.fileMu.Unlock()
			return nil, fmt.Errorf("parse case archive manifest: %w", uerr)
		}
		if m.Artifacts == nil {
			m.Artifacts = []ArchivedArtifact{}
		}
		manifest = &m
	} else if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		r.fileMu.Unlock()
		return nil, fmt.Errorf("read case archive manifest: %w", rerr)
	}

	if isLink, lerr := isPathSymlink(auditPath); lerr == nil && !isLink {
		if raw, rerr := os.ReadFile(auditPath); rerr == nil && len(raw) > 0 {
			var rep FourDimAuditReport
			if json.Unmarshal(raw, &rep) == nil {
				audit = &rep
			}
		}
	}
	r.fileMu.Unlock()

	sess, _ := r.GetSession(cleanID)
	if audit == nil && sess != nil && sess.LastAudit != nil {
		audit = sess.LastAudit.Clone()
	}

	return &ArchiveCaseResult{
		Manifest: manifest,
		Audit:    audit,
		Session:  sess,
	}, nil
}
