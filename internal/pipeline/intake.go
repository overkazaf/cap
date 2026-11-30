package pipeline

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/overkazaf/cap/internal/deobf"
	"github.com/overkazaf/cap/internal/fsutil"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/repro"
	"github.com/overkazaf/cap/internal/retools"
	"github.com/overkazaf/cap/internal/tlskit"
)

const (
	maxExtractedSOBytes = 128 << 20 // 128 MiB cap on extracted native .so binaries
	maxTopBindings      = 20
	maxTopExports       = 20
	maxCertNames        = 20
)

// RunAPKIntake executes the 6-step automated APK triage and evidence-pinning
// pipeline (inspect_apk -> tls_scan -> deobf_scan -> jadx_jni -> r2_analyze ->
// record_case), emitting live StageProgressEvent callbacks and persisting the
// resulting summary into both the Case notebook and pipeline state.
func (m *Manager) RunAPKIntake(ctx context.Context, req PipelineRunRequest, onProgress func(StageProgressEvent)) (*IntakeRunResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	notesMgr, _, retoolsMgr, _ := m.getDeps()
	if notesMgr == nil {
		return nil, errors.New("pipeline: notes manager is not configured")
	}

	apkPath := strings.TrimSpace(req.APKPath)
	var existingCase *notes.Case
	if cid := strings.TrimSpace(req.CaseID); cid != "" {
		c, err := notesMgr.GetCase(cid)
		if err != nil {
			return nil, fmt.Errorf("pipeline: load case %q: %w", cid, err)
		}
		existingCase = c
		if apkPath == "" {
			apkPath = strings.TrimSpace(c.TargetAPK)
		}
	}
	if apkPath == "" {
		return nil, errors.New("pipeline: apk_path is required")
	}
	resolvedAPK, err := filepath.Abs(filepath.Clean(expandHomePath(apkPath)))
	if err != nil {
		return nil, fmt.Errorf("pipeline: resolve apk path: %w", err)
	}
	st, err := os.Stat(resolvedAPK)
	if err != nil {
		return nil, fmt.Errorf("pipeline: stat apk: %w", err)
	}
	if st.IsDir() || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("pipeline: %q is not a regular APK file", resolvedAPK)
	}

	entryMode := EntryModeAPKOnly
	if strings.TrimSpace(req.EntryMode) != "" {
		norm, ok := normalizeEntryMode(req.EntryMode)
		if !ok {
			return nil, fmt.Errorf("pipeline: invalid entry_mode %q", req.EntryMode)
		}
		entryMode = norm
	} else if existingCase != nil {
		m.mu.RLock()
		if cst, ok := m.cases[existingCase.ID]; ok && cst.EntryMode != "" {
			entryMode = cst.EntryMode
		}
		m.mu.RUnlock()
	}

	// Cancel any previously active intake run before starting a new one.
	runCtx, cancel, doneCh, err := m.beginIntakeRun(ctx)
	if err != nil {
		return nil, err
	}
	defer m.endIntakeRun(cancel, doneCh)

	runID := "intake-" + randomHex(6)
	startedAt := time.Now()
	result := &IntakeRunResult{
		RunID:           runID,
		Recommendations: []Recommendation{},
		Stages:          []StageProgressEvent{},
	}

	emit := func(step, status, message string, stepStart time.Time, percent int, record bool) {
		ev := StageProgressEvent{
			RunID:     runID,
			CaseID:    result.CaseID,
			Step:      step,
			Status:    status,
			Message:   message,
			ElapsedMs: time.Since(stepStart).Milliseconds(),
			Percent:   percent,
		}
		if record {
			result.Stages = append(result.Stages, ev)
		}
		if onProgress != nil {
			onProgress(ev)
		}
	}

	finalizeErr := func(err error) (*IntakeRunResult, error) {
		result.Error = err.Error()
		result.ElapsedMs = time.Since(startedAt).Milliseconds()
		result.CompletedAt = nowRFC3339()
		return result, err
	}

	// ---- Step 1: inspect_apk (15%) ----
	if err := runCtx.Err(); err != nil {
		return finalizeErr(err)
	}
	stepStart := time.Now()
	emit(StepInspectAPK, ProgressRunning, "Inspecting APK manifest, SHA-256, DEX & native libraries...", stepStart, 5, false)

	apkInfo, err := notes.InspectAPKQuick(resolvedAPK)
	if err != nil {
		emit(StepInspectAPK, ProgressError, err.Error(), stepStart, 15, true)
		return finalizeErr(fmt.Errorf("pipeline: inspect apk: %w", err))
	}
	result.APKInfo = apkInfo

	upsertReq := buildCaseUpsertFromAPK(existingCase, req, apkInfo)
	savedCase, err := notesMgr.UpsertCase(upsertReq)
	if err != nil {
		emit(StepInspectAPK, ProgressError, err.Error(), stepStart, 15, true)
		return finalizeErr(fmt.Errorf("pipeline: upsert case: %w", err))
	}
	_ = notesMgr.SetActiveCase(savedCase.ID)
	result.CaseID = savedCase.ID
	result.CaseName = savedCase.Name

	emit(StepInspectAPK, ProgressDone,
		fmt.Sprintf("Package %s · %d DEX · %d native libs", fallbackStr(apkInfo.PackageName, apkInfo.FileName), apkInfo.DEXCount, len(apkInfo.NativeLibs)),
		stepStart, 15, true)

	// ---- Step 2: tls_scan (30%) ----
	if err := runCtx.Err(); err != nil {
		return finalizeErr(err)
	}
	stepStart = time.Now()
	emit(StepTLSScan, ProgressRunning, "Scanning APK for embedded X.509 certs, pinning & mTLS indicators...", stepStart, 20, false)

	var tlsReport *tlskit.APKCertScanReport
	if rep, scanErr := tlskit.ScanAPKForCertificates(resolvedAPK); scanErr != nil {
		emit(StepTLSScan, ProgressError, scanErr.Error(), stepStart, 30, true)
	} else {
		tlsReport = rep
		result.TLSSummary = summarizeTLSScan(rep)
		emit(StepTLSScan, ProgressDone,
			fmt.Sprintf("%d certs · %d pins · pinning=%t · mTLS=%t",
				result.TLSSummary.CertCount, result.TLSSummary.PinCount, result.TLSSummary.HasPinning, result.TLSSummary.HasMTLS),
			stepStart, 30, true)
	}

	// ---- Step 3: deobf_scan (50%) ----
	if err := runCtx.Err(); err != nil {
		return finalizeErr(err)
	}
	stepStart = time.Now()
	emit(StepDeobfScan, ProgressRunning, "Auditing packers, obfuscation, anti-debug & VMP indicators...", stepStart, 35, false)

	var deobfReport *deobf.ProtectionReport
	if rep, scanErr := deobf.ScanAPK(resolvedAPK); scanErr != nil {
		emit(StepDeobfScan, ProgressError, scanErr.Error(), stepStart, 50, true)
	} else {
		deobfReport = rep
		result.DeobfSummary = summarizeDeobfScan(rep)
		emit(StepDeobfScan, ProgressDone,
			fmt.Sprintf("Risk %d/100 (%s) · %d packers · %d anti-debug · %d VMP",
				result.DeobfSummary.RiskScore, result.DeobfSummary.HardeningLevel,
				len(result.DeobfSummary.Packers), result.DeobfSummary.AntiDebugCount, result.DeobfSummary.VMPCount),
			stepStart, 50, true)
	}

	// Extract target .so before Step 4 & Step 5 so both JNI linking and r2/ELF analysis can inspect it.
	if err := runCtx.Err(); err != nil {
		return finalizeErr(err)
	}
	extractedSOPath, extractErr := m.resolveOrExtractTargetSO(resolvedAPK, savedCase.ID, req.TargetSO, apkInfo)
	if extractErr == nil && extractedSOPath != "" {
		result.ExtractedSOPath = extractedSOPath
	}

	// ---- Step 4: jadx_jni (72%) ----
	if err := runCtx.Err(); err != nil {
		return finalizeErr(err)
	}
	stepStart = time.Now()
	var jniReport *repro.JavaNativeLinkReport
	if req.SkipJADX {
		emit(StepJADXJNI, ProgressSkipped, "Skipped JADX decompilation and JNI linking", stepStart, 72, true)
	} else {
		emit(StepJADXJNI, ProgressRunning, "Decompiling DEX/Java classes and cross-linking JNI native methods...", stepStart, 55, false)
		cacheDir := filepath.Join(m.baseDir, "jadx-cache")
		ws, decErr := repro.DecompileAPK(runCtx, resolvedAPK, "", cacheDir, 0)
		if decErr != nil {
			if runCtx.Err() != nil {
				return finalizeErr(runCtx.Err())
			}
			emit(StepJADXJNI, ProgressError, decErr.Error(), stepStart, 72, true)
		} else {
			linkRep, linkErr := repro.LinkJavaToNative(ws.WorkspaceDir, extractedSOPath, "")
			if linkErr != nil {
				// Still preserve class counts from workspace even if ELF linking failed.
				result.JADXJNISummary = &JADXJNISummary{
					ClassCount:       ws.ClassCount,
					NativeClassCount: ws.NativeClassCount,
					Mode:             ws.Mode,
					TopBindings:      []JNIBindingLite{},
				}
				emit(StepJADXJNI, ProgressDone,
					fmt.Sprintf("%d classes (%s); JNI link note: %v", ws.ClassCount, ws.Mode, linkErr),
					stepStart, 72, true)
			} else {
				jniReport = linkRep
				result.JADXJNISummary = summarizeJADXJNI(ws, linkRep)
				emit(StepJADXJNI, ProgressDone,
					fmt.Sprintf("%d classes (%s) · %d native methods (%d static, %d dynamic)",
						result.JADXJNISummary.ClassCount, result.JADXJNISummary.Mode,
						result.JADXJNISummary.TotalNativeMethods, result.JADXJNISummary.StaticCount, result.JADXJNISummary.DynamicCount),
					stepStart, 72, true)
			}
		}
	}

	// ---- Step 5: r2_analyze (88%) ----
	if err := runCtx.Err(); err != nil {
		return finalizeErr(err)
	}
	stepStart = time.Now()
	var binAnalysis *retools.BinaryAnalysis
	if req.SkipR2 {
		emit(StepR2Analyze, ProgressSkipped, "Skipped binary static analysis", stepStart, 88, true)
	} else if extractedSOPath == "" {
		msg := "No native .so library available for binary analysis"
		if extractErr != nil {
			msg = fmt.Sprintf("Skipped binary analysis: %v", extractErr)
		}
		emit(StepR2Analyze, ProgressSkipped, msg, stepStart, 88, true)
	} else {
		emit(StepR2Analyze, ProgressRunning, fmt.Sprintf("Analyzing %s symbols, exports & functions...", filepath.Base(extractedSOPath)), stepStart, 76, false)
		var (
			analysis *retools.BinaryAnalysis
			anaErr   error
		)
		if retoolsMgr != nil {
			analysis, anaErr = retoolsMgr.AnalyzeBinary(runCtx, extractedSOPath)
		} else {
			analysis, anaErr = retools.AnalyzeBinary(runCtx, extractedSOPath, "")
		}
		if anaErr != nil {
			if runCtx.Err() != nil {
				return finalizeErr(runCtx.Err())
			}
			emit(StepR2Analyze, ProgressError, anaErr.Error(), stepStart, 88, true)
		} else {
			binAnalysis = analysis
			result.R2Summary = summarizeR2Binary(analysis, extractedSOPath)
			emit(StepR2Analyze, ProgressDone,
				fmt.Sprintf("%s (%s) · %d funcs · %d exports · %d imports",
					result.R2Summary.BinaryName, result.R2Summary.Arch,
					result.R2Summary.FunctionCount, result.R2Summary.ExportCount, result.R2Summary.ImportCount),
				stepStart, 88, true)
		}
	}

	// ---- Step 6: record_case (100%) ----
	if err := runCtx.Err(); err != nil {
		return finalizeErr(err)
	}
	stepStart = time.Now()
	emit(StepRecordCase, ProgressRunning, "Generating recommendations and recording findings into case...", stepStart, 92, false)

	recs := buildIntakeRecommendations(apkInfo, result.TLSSummary, result.DeobfSummary, result.JADXJNISummary, result.R2Summary, extractedSOPath, entryMode)
	result.Recommendations = recs

	if req.shouldAutoRecord() {
		addedArts, addedNotes, recErr := m.recordIntakeFindings(notesMgr, savedCase.ID, entryMode, result, tlsReport, deobfReport, jniReport, binAnalysis)
		if recErr != nil {
			emit(StepRecordCase, ProgressError, recErr.Error(), stepStart, 100, true)
			return finalizeErr(fmt.Errorf("pipeline: record findings: %w", recErr))
		}
		result.ArtifactsAdded = addedArts
		result.NotesAdded = addedNotes
	}

	result.ElapsedMs = time.Since(startedAt).Milliseconds()
	result.CompletedAt = nowRFC3339()

	emit(StepRecordCase, ProgressDone,
		fmt.Sprintf("Pinned %d artifacts, added %d note(s), %d recommendations",
			result.ArtifactsAdded, result.NotesAdded, len(result.Recommendations)),
		stepStart, 100, true)

	// Persist LastIntake, EntryMode, and Recommendations into state.json.
	m.mu.Lock()
	cst := m.ensureCaseStateLocked(savedCase.ID)
	cst.EntryMode = entryMode
	cst.LastIntake = cloneIntakeRunResult(result)
	cst.Recommendations = append([]Recommendation{}, recs...)
	cst.UpdatedAt = result.CompletedAt
	persistErr := m.persistStateLocked()
	m.mu.Unlock()
	if persistErr != nil {
		return result, persistErr
	}

	return cloneIntakeRunResult(result), nil
}

func (m *Manager) beginIntakeRun(parent context.Context) (context.Context, context.CancelFunc, chan struct{}, error) {
	for {
		if err := parent.Err(); err != nil {
			return nil, nil, nil, err
		}
		m.runMu.Lock()
		prevCancel := m.runCancel
		prevDone := m.runDone
		if prevCancel == nil {
			runCtx, cancel := context.WithCancel(parent)
			doneCh := make(chan struct{})
			m.runCancel = cancel
			m.runDone = doneCh
			m.runMu.Unlock()
			return runCtx, cancel, doneCh, nil
		}
		m.runMu.Unlock()

		prevCancel()
		if prevDone != nil {
			select {
			case <-prevDone:
			case <-parent.Done():
				return nil, nil, nil, parent.Err()
			}
		}
	}
}

func (m *Manager) endIntakeRun(cancel context.CancelFunc, doneCh chan struct{}) {
	cancel()
	m.runMu.Lock()
	if m.runDone == doneCh {
		m.runCancel = nil
		m.runDone = nil
	}
	m.runMu.Unlock()
	close(doneCh)
}

func buildCaseUpsertFromAPK(existing *notes.Case, req PipelineRunRequest, info *notes.APKQuickInfo) notes.UpsertCaseRequest {
	name := strings.TrimSpace(req.CaseName)
	if name == "" && existing != nil {
		name = existing.Name
	}
	if name == "" {
		name = fallbackStr(info.PackageName, info.FileName)
	}

	targetSO := strings.TrimSpace(req.TargetSO)
	if targetSO == "" && existing != nil && existing.TargetSO != "" {
		targetSO = existing.TargetSO
	}
	if targetSO == "" {
		targetSO = info.SuggestedSO
	}

	up := notes.UpsertCaseRequest{
		Name:         name,
		TargetAPK:    info.APKPath,
		PackageName:  info.PackageName,
		TargetSO:     targetSO,
		APKSHA256:    info.SHA256,
		APKSizeBytes: info.FileSize,
		NativeLibs:   info.NativeLibs,
	}
	if existing != nil {
		up.ID = existing.ID
		up.Description = existing.Description
		up.TargetDomain = existing.TargetDomain
		up.Status = existing.Status
		if up.PackageName == "" {
			up.PackageName = existing.PackageName
		}
	}
	return up
}

func (m *Manager) resolveOrExtractTargetSO(apkPath, caseID, requestedSO string, info *notes.APKQuickInfo) (string, error) {
	reqSO := strings.TrimSpace(requestedSO)
	if reqSO != "" {
		expanded := expandHomePath(reqSO)
		if st, err := os.Stat(expanded); err == nil && !st.IsDir() && st.Mode().IsRegular() {
			abs, err := filepath.Abs(filepath.Clean(expanded))
			if err == nil {
				return abs, nil
			}
			return expanded, nil
		}
	}

	zr, err := zip.OpenReader(apkPath)
	if err != nil {
		return "", fmt.Errorf("open apk for .so extraction: %w", err)
	}
	defer zr.Close()

	desired := reqSO
	if desired == "" && info != nil {
		desired = info.SuggestedSO
	}

	targetFile, matchErr := matchAPKTargetSO(zr.File, desired)
	if matchErr != nil {
		return "", matchErr
	}
	if targetFile == nil {
		if reqSO != "" {
			return "", fmt.Errorf("target .so %q not found in APK", reqSO)
		}
		return "", nil
	}

	safeCaseDir, err := sanitizePathSegment(caseID, "case")
	if err != nil {
		return "", err
	}
	rawBase := filepath.Base(filepath.ToSlash(targetFile.Name))
	safeBase, err := sanitizeSOFileName(rawBase)
	if err != nil {
		return "", err
	}

	extractDir := filepath.Join(m.baseDir, "extracted", safeCaseDir)
	if err := os.MkdirAll(extractDir, 0o700); err != nil {
		return "", fmt.Errorf("create extract directory: %w", err)
	}
	dstPath := filepath.Join(extractDir, safeBase)
	if err := ensureWithinDir(extractDir, dstPath); err != nil {
		return "", err
	}

	if targetFile.UncompressedSize64 > maxExtractedSOBytes {
		return "", fmt.Errorf("native library %q exceeds %d MiB extraction limit", safeBase, maxExtractedSOBytes>>20)
	}

	rc, err := targetFile.Open()
	if err != nil {
		return "", fmt.Errorf("open apk entry %q: %w", safeBase, err)
	}
	defer rc.Close()

	data, err := io.ReadAll(io.LimitReader(rc, maxExtractedSOBytes+1))
	if err != nil {
		return "", fmt.Errorf("read apk entry %q: %w", safeBase, err)
	}
	if int64(len(data)) > maxExtractedSOBytes {
		return "", fmt.Errorf("native library %q exceeds %d MiB extraction limit", safeBase, maxExtractedSOBytes>>20)
	}
	if err := fsutil.WriteFileAtomic(dstPath, data, 0o600); err != nil {
		return "", fmt.Errorf("write extracted .so: %w", err)
	}
	return dstPath, nil
}

// matchAPKTargetSO resolves a requested target .so against APK zip entries.
// Matching precedence:
//  1. Exact archive path (case-sensitive, then case-insensitive)
//  2. Exact basename (case-insensitive) or exact stem (when bare name given),
//     preferring arm64-v8a > armeabi-v7a > armeabi > x86_64 > x86 across ABIs
//  3. Unique case-insensitive prefix match on basename or lib-stripped stem
//  4. Unique case-insensitive substring match on basename
func matchAPKTargetSO(files []*zip.File, desired string) (*zip.File, error) {
	desired = strings.TrimSpace(desired)
	if desired == "" {
		return nil, nil
	}

	desiredSlash := strings.TrimPrefix(filepath.ToSlash(desired), "./")
	desiredLower := strings.ToLower(desiredSlash)
	hasSlash := strings.Contains(desiredSlash, "/")
	desiredBaseLower := strings.ToLower(filepath.Base(desiredSlash))

	type soEntry struct {
		file      *zip.File
		norm      string
		baseLower string
		stemLower string
	}

	var exactCaseInsensitive *zip.File
	soEntries := make([]soEntry, 0, 32)
	for _, f := range files {
		norm := strings.TrimPrefix(filepath.ToSlash(f.Name), "./")
		if norm == desiredSlash {
			return f, nil
		}
		if exactCaseInsensitive == nil && strings.EqualFold(norm, desiredSlash) {
			exactCaseInsensitive = f
		}
		normLower := strings.ToLower(norm)
		if strings.HasPrefix(normLower, "lib/") && strings.HasSuffix(normLower, ".so") {
			baseLower := strings.ToLower(filepath.Base(norm))
			stemLower := strings.TrimSuffix(strings.TrimPrefix(baseLower, "lib"), ".so")
			soEntries = append(soEntries, soEntry{
				file:      f,
				norm:      norm,
				baseLower: baseLower,
				stemLower: stemLower,
			})
		}
	}
	if exactCaseInsensitive != nil {
		return exactCaseInsensitive, nil
	}
	if len(soEntries) == 0 {
		return nil, nil
	}

	pickBest := func(matches []soEntry) *zip.File {
		best := matches[0]
		bestABI := notes.ABIPriority(best.norm)
		for _, cand := range matches[1:] {
			candABI := notes.ABIPriority(cand.norm)
			if candABI > bestABI || (candABI == bestABI && cand.norm < best.norm) {
				best = cand
				bestABI = candABI
			}
		}
		return best.file
	}

	distinctBases := func(matches []soEntry) []string {
		seen := make(map[string]struct{}, len(matches))
		bases := make([]string, 0, len(matches))
		for _, m := range matches {
			if _, ok := seen[m.baseLower]; !ok {
				seen[m.baseLower] = struct{}{}
				bases = append(bases, filepath.Base(m.norm))
			}
		}
		sort.Strings(bases)
		return bases
	}

	// Pass 2a: Exact basename match (case-insensitive), preferring highest ABI.
	var baseMatches []soEntry
	for _, e := range soEntries {
		if e.baseLower == desiredBaseLower {
			baseMatches = append(baseMatches, e)
		}
	}
	if len(baseMatches) > 0 {
		return pickBest(baseMatches), nil
	}

	// Only apply bare-name stem/prefix/substring matching when desired is not a path.
	if hasSlash {
		return nil, nil
	}

	// Pass 2b: Exact stem match without .so suffix (e.g. "libcustom" or "custom").
	if !strings.HasSuffix(desiredLower, ".so") {
		var stemMatches []soEntry
		for _, e := range soEntries {
			noExt := strings.TrimSuffix(e.baseLower, ".so")
			if noExt == desiredLower || e.stemLower == desiredLower {
				stemMatches = append(stemMatches, e)
			}
		}
		if len(stemMatches) > 0 {
			return pickBest(stemMatches), nil
		}
	}

	// Pass 3: Unique case-insensitive prefix match on basename or lib-stripped stem.
	var prefixMatches []soEntry
	for _, e := range soEntries {
		if strings.HasPrefix(e.baseLower, desiredLower) || strings.HasPrefix(e.stemLower, desiredLower) {
			prefixMatches = append(prefixMatches, e)
		}
	}
	if len(prefixMatches) > 0 {
		bases := distinctBases(prefixMatches)
		if len(bases) == 1 {
			return pickBest(prefixMatches), nil
		}
		return nil, fmt.Errorf("ambiguous target .so %q matches multiple libraries: %s", desired, strings.Join(bases, ", "))
	}

	// Pass 4: Unique case-insensitive substring match on basename.
	var subMatches []soEntry
	for _, e := range soEntries {
		if strings.Contains(e.baseLower, desiredLower) {
			subMatches = append(subMatches, e)
		}
	}
	if len(subMatches) > 0 {
		bases := distinctBases(subMatches)
		if len(bases) == 1 {
			return pickBest(subMatches), nil
		}
		return nil, fmt.Errorf("ambiguous target .so %q matches multiple libraries: %s", desired, strings.Join(bases, ", "))
	}

	return nil, nil
}

func summarizeTLSScan(rep *tlskit.APKCertScanReport) *TLSScanSummary {
	if rep == nil {
		return nil
	}
	names := make([]string, 0, min(len(rep.Certificates), maxCertNames))
	seen := make(map[string]struct{})
	for _, c := range rep.Certificates {
		label := strings.TrimSpace(c.CommonName)
		if label == "" {
			label = strings.TrimSpace(c.Subject)
		}
		if label == "" {
			label = strings.TrimSpace(c.SourcePath)
		}
		if label == "" {
			continue
		}
		if _, dup := seen[label]; dup {
			continue
		}
		seen[label] = struct{}{}
		names = append(names, label)
		if len(names) >= maxCertNames {
			break
		}
	}
	return &TLSScanSummary{
		EntriesScanned: rep.EntriesScanned,
		CertCount:      len(rep.Certificates),
		PinCount:       len(rep.Pins),
		HasPinning:     rep.HasPinning,
		HasMTLS:        rep.HasMTLSIndicators,
		CertNames:      names,
	}
}

func summarizeDeobfScan(rep *deobf.ProtectionReport) *DeobfScanSummary {
	if rep == nil {
		return nil
	}
	packers := make([]string, 0, len(rep.Packers))
	seen := make(map[string]struct{})
	for _, p := range rep.Packers {
		n := strings.TrimSpace(p.Name)
		if n == "" {
			continue
		}
		if _, dup := seen[n]; dup {
			continue
		}
		seen[n] = struct{}{}
		packers = append(packers, n)
	}
	return &DeobfScanSummary{
		RiskScore:        rep.RiskScore,
		HardeningLevel:   rep.HardeningLevel,
		Packers:          packers,
		ObfuscationCount: len(rep.Obfuscation),
		AntiDebugCount:   len(rep.AntiDebugFindings),
		VMPCount:         len(rep.VMPIndicators),
		SOCount:          len(rep.SOAudits),
		Summary:          rep.Summary,
	}
}

func summarizeJADXJNI(ws *repro.JadxWorkspace, link *repro.JavaNativeLinkReport) *JADXJNISummary {
	sum := &JADXJNISummary{
		ClassCount:       ws.ClassCount,
		NativeClassCount: ws.NativeClassCount,
		Mode:             ws.Mode,
		TopBindings:      []JNIBindingLite{},
	}
	if link == nil {
		return sum
	}
	sum.TotalNativeMethods = link.TotalNativeMethods
	sum.StaticCount = link.StaticCount
	sum.DynamicCount = link.DynamicCount

	ordered := append([]repro.JavaNativeBinding(nil), link.Bindings...)
	rank := func(kind string) int {
		switch kind {
		case repro.BindingStaticExport:
			return 0
		case repro.BindingDynamicRegister:
			return 1
		default:
			return 2
		}
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		return rank(ordered[i].BindingKind) < rank(ordered[j].BindingKind)
	})
	for _, b := range ordered {
		sum.TopBindings = append(sum.TopBindings, JNIBindingLite{
			JavaClass:     b.JavaClass,
			JavaMethod:    b.JavaMethod,
			JavaSignature: b.JavaSignature,
			NativeSymbol:  b.NativeSymbol,
			NativeAddr:    b.NativeAddr,
			SOName:        b.SOName,
			BindingKind:   b.BindingKind,
		})
		if len(sum.TopBindings) >= maxTopBindings {
			break
		}
	}
	return sum
}

func summarizeR2Binary(analysis *retools.BinaryAnalysis, soPath string) *R2BinarySummary {
	if analysis == nil {
		return nil
	}
	exports := append([]retools.BinarySymbol(nil), analysis.Exports...)
	sort.SliceStable(exports, func(i, j int) bool {
		pi := exportPriority(exports[i])
		pj := exportPriority(exports[j])
		if pi != pj {
			return pi < pj
		}
		return exports[i].Name < exports[j].Name
	})

	top := make([]string, 0, min(len(exports), maxTopExports))
	seen := make(map[string]struct{})
	for _, e := range exports {
		name := strings.TrimSpace(e.Name)
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		top = append(top, name)
		if len(top) >= maxTopExports {
			break
		}
	}

	binName := strings.TrimSpace(analysis.FileName)
	if binName == "" {
		binName = filepath.Base(soPath)
	}
	return &R2BinarySummary{
		BinaryName:    binName,
		Arch:          analysis.Arch,
		FunctionCount: len(analysis.Functions),
		ExportCount:   len(analysis.Exports),
		ImportCount:   len(analysis.Imports),
		TopExports:    top,
	}
}

func exportPriority(sym retools.BinarySymbol) int {
	if sym.IsJNI || strings.HasPrefix(sym.Name, "Java_") || sym.Name == "JNI_OnLoad" {
		return 0
	}
	return 1
}

func buildIntakeRecommendations(
	apkInfo *notes.APKQuickInfo,
	tlsSum *TLSScanSummary,
	deobfSum *DeobfScanSummary,
	jadxSum *JADXJNISummary,
	r2Sum *R2BinarySummary,
	extractedSOPath string,
	entryMode string,
) []Recommendation {
	recs := make([]Recommendation, 0, 8)

	if deobfSum != nil && len(deobfSum.Packers) > 0 {
		recs = append(recs, Recommendation{
			ID:           "rec-unpack-dex",
			Severity:     SeverityHigh,
			TitleEN:      fmt.Sprintf("Unpack %s Protection First", strings.Join(deobfSum.Packers, ", ")),
			TitleZH:      fmt.Sprintf("优先脱壳处理（检测到 %s）", strings.Join(deobfSum.Packers, "、")),
			DetailEN:     "Commercial packer signatures detected; generate a Frida DEX unpacker before relying on static Java source.",
			DetailZH:     "检测到商业加壳特征，建议先生成 Frida DEX 脱壳脚本再进行深入源码分析。",
			ActionStage:  PageStageReverse,
			ActionSubTab: "re-defense",
		})
	}

	if deobfSum != nil && deobfSum.AntiDebugCount > 0 {
		recs = append(recs, Recommendation{
			ID:           "rec-stealth-antidebug",
			Severity:     SeverityHigh,
			TitleEN:      fmt.Sprintf("Deploy Anti-Debug Stealth Script (%d findings)", deobfSum.AntiDebugCount),
			TitleZH:      fmt.Sprintf("部署反调试隐身脚本（发现 %d 处对抗）", deobfSum.AntiDebugCount),
			DetailEN:     "Anti-debug / anti-Frida checks were found. Generate a tailored Stealth Frida script in Defense & Deobf before attaching.",
			DetailZH:     "检测到反调试/反 Frida 特征，建议先在防护与反混淆面板生成隐身对抗脚本后再注入。",
			ActionStage:  PageStageReverse,
			ActionSubTab: "re-defense",
		})
	}

	if deobfSum != nil && deobfSum.VMPCount > 0 {
		recs = append(recs, Recommendation{
			ID:           "rec-vmp-trace",
			Severity:     SeverityHigh,
			TitleEN:      fmt.Sprintf("Trace Virtualized Routines (%d VMP indicators)", deobfSum.VMPCount),
			TitleZH:      fmt.Sprintf("追踪 VMP 虚拟化指令流（%d 处指标）", deobfSum.VMPCount),
			DetailEN:     "VMP indicators detected; use Frida Stalker or Unidbg trace analysis to locate dispatcher and handler hotspots.",
			DetailZH:     "发现 VMP 虚拟化保护特征，建议使用 Frida Stalker 或 Unidbg 追踪定位分发器与核心 Handler。",
			ActionStage:  PageStageReverse,
			ActionSubTab: "re-defense",
		})
	}

	if tlsSum != nil && (tlsSum.HasPinning || tlsSum.HasMTLS) {
		detailEN := "TLS certificate pinning or custom trust anchors detected — apply Frida SSL unpinning before live MITM capture."
		detailZH := "检测到证书绑定或自定义信任锚，建议在真机抓包前启用 Frida SSL Unpinning / TLS 兼容脚本。"
		if tlsSum.HasMTLS {
			detailEN = "mTLS client keystore indicators detected alongside TLS config — inspect client certificates and deploy mTLS observer."
			detailZH = "检测到双向 TLS (mTLS) 客户端证书特征，建议检查内置 Keystore 并启用 mTLS 观察脚本。"
		}
		recs = append(recs, Recommendation{
			ID:           "rec-tls-unpin",
			Severity:     SeverityHigh,
			TitleEN:      "Bypass TLS Pinning / Inspect mTLS",
			TitleZH:      "绕过证书绑定 / 排查双向 TLS",
			DetailEN:     detailEN,
			DetailZH:     detailZH,
			ActionStage:  PageStageReverse,
			ActionSubTab: "frida",
		})
	}

	if jadxSum != nil && (jadxSum.StaticCount > 0 || jadxSum.DynamicCount > 0 || jadxSum.TotalNativeMethods > 0) {
		recs = append(recs, Recommendation{
			ID:           "rec-emulate-jni",
			Severity:     SeverityMedium,
			TitleEN:      fmt.Sprintf("Emulate %d Linked JNI Method(s) in Unidbg / angr", jadxSum.TotalNativeMethods),
			TitleZH:      fmt.Sprintf("仿真 %d 个关联 JNI 方法（Unidbg / angr）", jadxSum.TotalNativeMethods),
			DetailEN:     "Java-to-Native bindings were mapped; generate an offline Unidbg or Qiling harness to reproduce signatures without a device.",
			DetailZH:     "已完成 Java↔Native 符号映射，可直接在仿真实验室生成 Unidbg/Qiling 脚本离线还原签名。",
			ActionStage:  PageStageEmulate,
			ActionSubTab: "re-emulate",
		})
	} else if extractedSOPath != "" || (r2Sum != nil && r2Sum.ExportCount > 0) {
		recs = append(recs, Recommendation{
			ID:           "rec-inspect-native-so",
			Severity:     SeverityMedium,
			TitleEN:      fmt.Sprintf("Inspect Extracted %s in Static & Emulate Lab", filepath.Base(extractedSOPath)),
			TitleZH:      fmt.Sprintf("深入分析已提取的 %s", filepath.Base(extractedSOPath)),
			DetailEN:     "Target shared library was extracted automatically; inspect JNI_OnLoad / exported functions and prepare an emulation harness.",
			DetailZH:     "已自动提取目标 .so 文件，建议查看 JNI_OnLoad 与关键导出函数并准备离线仿真。",
			ActionStage:  PageStageEmulate,
			ActionSubTab: "re-emulate",
		})
	}

	if entryMode == EntryModeLiveDevice {
		recs = append(recs, Recommendation{
			ID:           "rec-live-capture",
			Severity:     SeverityInfo,
			TitleEN:      "Capture Live Traffic & Correlate Signing Headers",
			TitleZH:      "抓包采集真实请求与签名头",
			DetailEN:     "Switch to Stage 2 Flows & DeepTrace to record ground-truth signature values for Stage 4 parity verification.",
			DetailZH:     "前往阶段 2 抓取真实接口请求，作为阶段 4 签名一致性校验的标准样本。",
			ActionStage:  PageStageTraffic,
			ActionSubTab: "flows",
		})
	} else if apkInfo != nil {
		recs = append(recs, Recommendation{
			ID:           "rec-apk-only-next",
			Severity:     SeverityInfo,
			TitleEN:      "Proceed Along Pure-APK Path (Stage 3 → Stage 4 → Stage 5)",
			TitleZH:      "沿纯 APK 静态路径推进（阶段 3 → 4 → 5）",
			DetailEN:     "Stage 2 live capture is skipped in apk-only mode; verify recovered algorithms and promote straight to Gateway.",
			DetailZH:     "纯 APK 模式下已自动跳过阶段 2 真机抓包，完成静态与仿真还原后可直接一键服务化。",
			ActionStage:  PageStageReverse,
			ActionSubTab: "re-static",
		})
	}

	sortRecommendations(recs)
	return recs
}

func (m *Manager) recordIntakeFindings(
	notesMgr *notes.Manager,
	caseID string,
	entryMode string,
	res *IntakeRunResult,
	tlsRep *tlskit.APKCertScanReport,
	deobfRep *deobf.ProtectionReport,
	jniRep *repro.JavaNativeLinkReport,
	binAna *retools.BinaryAnalysis,
) (int, int, error) {
	c, err := notesMgr.GetCase(caseID)
	if err != nil {
		return 0, 0, err
	}

	// Update TargetSO on the Case if we extracted a concrete .so path.
	if res.ExtractedSOPath != "" && c.TargetSO != res.ExtractedSOPath {
		_, err := notesMgr.UpsertCase(notes.UpsertCaseRequest{
			ID:           c.ID,
			Name:         c.Name,
			Description:  c.Description,
			TargetAPK:    c.TargetAPK,
			PackageName:  c.PackageName,
			TargetSO:     res.ExtractedSOPath,
			TargetDomain: c.TargetDomain,
			APKSHA256:    c.APKSHA256,
			APKSizeBytes: c.APKSizeBytes,
			NativeLibs:   c.NativeLibs,
			Status:       c.Status,
		})
		if err != nil {
			return 0, 0, err
		}
	}

	// Build deduplication set from existing case artifacts.
	existingArts := make(map[string]struct{}, len(c.Artifacts))
	for _, a := range c.Artifacts {
		existingArts[artifactDedupKey(a.Kind, a.Value)] = struct{}{}
	}

	addedArts := 0
	pinArtifact := func(kind, label, value, module, note string) {
		val := strings.TrimSpace(value)
		if val == "" {
			return
		}
		key := artifactDedupKey(kind, val)
		if _, dup := existingArts[key]; dup {
			return
		}
		if _, err := notesMgr.UpsertArtifact(caseID, notes.UpsertArtifactRequest{
			Kind:   kind,
			Label:  label,
			Value:  val,
			Module: module,
			Note:   note,
			Pinned: true,
		}); err == nil {
			existingArts[key] = struct{}{}
			addedArts++
		}
	}

	// 1. APK SHA-256
	if res.APKInfo != nil && res.APKInfo.SHA256 != "" {
		pinArtifact(
			notes.ArtifactKindIoC,
			"APK SHA-256",
			res.APKInfo.SHA256,
			"pipeline",
			fmt.Sprintf("%s (%d bytes)", res.APKInfo.FileName, res.APKInfo.FileSize),
		)
	}

	// 1b. Top ranked high-value candidate native .so libraries (up to 3)
	if res.APKInfo != nil && len(res.APKInfo.NativeLibs) > 0 {
		for idx, cand := range topHighValueNativeSOs(res.APKInfo.APKPath, res.APKInfo.NativeLibs, 3) {
			score, tier := notes.ScoreNativeLib(cand)
			baseName := filepath.Base(filepath.ToSlash(cand))
			noteText := fmt.Sprintf("tier=%s score=%d", tier, score)
			if cand == res.APKInfo.SuggestedSO {
				noteText += " (suggested primary target)"
			}
			pinArtifact(
				notes.ArtifactKindSymbol,
				fmt.Sprintf("Priority Native SO #%d: %s", idx+1, baseName),
				cand,
				"pipeline",
				noteText,
			)
		}
	}

	// 2. TLS Pins & Embedded Certificates
	if tlsRep != nil {
		for i, pin := range tlsRep.Pins {
			if i >= 5 {
				break
			}
			pinArtifact(
				notes.ArtifactKindKey,
				fmt.Sprintf("TLS Pin (%s)", fallbackStr(pin.Digest, "sha256")),
				pin.Value,
				"tlskit",
				strings.Join(pin.Domains, ", "),
			)
		}
		for i, cert := range tlsRep.Certificates {
			if i >= 5 {
				break
			}
			cname := fallbackStr(cert.CommonName, fallbackStr(cert.Subject, cert.SourcePath))
			pinArtifact(
				notes.ArtifactKindKey,
				"Embedded Cert: "+cname,
				cert.SHA256Fingerprint,
				"tlskit",
				fmt.Sprintf("%s (%s, CA=%t)", cert.SourcePath, cert.Format, cert.IsCA),
			)
		}
	}

	// 3. High/Critical Anti-Debug Findings
	if deobfRep != nil {
		count := 0
		for _, f := range deobfRep.AntiDebugFindings {
			sev := strings.ToLower(strings.TrimSpace(f.Severity))
			if sev != deobf.SeverityHigh && sev != deobf.SeverityCritical {
				continue
			}
			val := fmt.Sprintf("%s:%s", fallbackStr(f.Module, "apk"), f.SymbolOrPattern)
			if f.OffsetHex != "" {
				val += "@" + f.OffsetHex
			}
			pinArtifact(
				notes.ArtifactKindIoC,
				fmt.Sprintf("Anti-Debug (%s)", f.Kind),
				val,
				"deobf",
				f.Countermeasure,
			)
			count++
			if count >= 6 {
				break
			}
		}
	}

	// 4. Top JNI Static / Dynamic Bindings (with so + addr)
	if jniRep != nil {
		count := 0
		for _, b := range jniRep.Bindings {
			if b.BindingKind != repro.BindingStaticExport && b.BindingKind != repro.BindingDynamicRegister {
				continue
			}
			soName := fallbackStr(b.SOName, filepath.Base(res.ExtractedSOPath))
			sym := fallbackStr(b.NativeSymbol, b.MangledName)
			val := fmt.Sprintf("%s!%s", soName, sym)
			if b.NativeAddr != "" {
				val += "@" + b.NativeAddr
			}
			pinArtifact(
				notes.ArtifactKindSymbol,
				fmt.Sprintf("JNI %s.%s", b.JavaClass, b.JavaMethod),
				val,
				"repro",
				fmt.Sprintf("%s (%s)", b.JavaSignature, b.BindingKind),
			)
			count++
			if count >= 6 {
				break
			}
		}
	}

	// 5. Top r2/ELF Exports (prioritizing JNI exports)
	if binAna != nil {
		exports := append([]retools.BinarySymbol(nil), binAna.Exports...)
		sort.SliceStable(exports, func(i, j int) bool {
			pi := exportPriority(exports[i])
			pj := exportPriority(exports[j])
			if pi != pj {
				return pi < pj
			}
			return exports[i].Name < exports[j].Name
		})
		binName := fallbackStr(binAna.FileName, filepath.Base(res.ExtractedSOPath))
		count := 0
		for _, exp := range exports {
			if strings.TrimSpace(exp.Name) == "" {
				continue
			}
			val := fmt.Sprintf("%s!%s", binName, exp.Name)
			if exp.Addr != "" {
				val += "@" + exp.Addr
			}
			pinArtifact(
				notes.ArtifactKindAddress,
				"ELF Export: "+exp.Name,
				val,
				"retools",
				fmt.Sprintf("arch=%s engine=%s", binAna.Arch, binAna.Engine),
			)
			count++
			if count >= 6 {
				break
			}
		}
	}

	// Append clean Markdown summary note.
	addedNotes := 0
	summaryMD := renderIntakeSummaryMarkdown(entryMode, res)
	titleTarget := res.CaseName
	if res.APKInfo != nil && res.APKInfo.PackageName != "" {
		titleTarget = res.APKInfo.PackageName
	}
	if _, err := notesMgr.UpsertNote(caseID, notes.UpsertNoteRequest{
		Title:    fmt.Sprintf("APK Auto-Intake Summary — %s", titleTarget),
		Category: notes.NoteCategoryFinding,
		Module:   "pipeline",
		Tags:     []string{"pipeline", "apk-intake", entryMode},
		Content:  summaryMD,
		Pinned:   true,
	}); err == nil {
		addedNotes = 1
	}

	// Mark canonical checklist steps done.
	_, _ = notesMgr.ToggleStep(caseID, notes.StepIDDefense, true)
	if res.JADXJNISummary != nil || res.R2Summary != nil {
		_, _ = notesMgr.ToggleStep(caseID, notes.StepIDStatic, true)
	}

	return addedArts, addedNotes, nil
}

func topHighValueNativeSOs(apkPath string, nativeLibs []string, limit int) []string {
	if len(nativeLibs) == 0 || limit <= 0 {
		return nil
	}
	candidates := notes.FilterAPKELFLibs(apkPath, nativeLibs)
	ranked := notes.RankNativeLibs(candidates)
	seenBases := make(map[string]struct{}, limit)
	out := make([]string, 0, limit)
	for _, libPath := range ranked {
		score, tier := notes.ScoreNativeLib(libPath)
		if tier == "" || score <= 0 {
			continue
		}
		baseKey := strings.ToLower(filepath.Base(filepath.ToSlash(libPath)))
		if _, dup := seenBases[baseKey]; dup {
			continue
		}
		seenBases[baseKey] = struct{}{}
		out = append(out, libPath)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func renderIntakeSummaryMarkdown(entryMode string, res *IntakeRunResult) string {
	var sb strings.Builder
	sb.WriteString("## Automated APK Intake Summary\n\n")
	if res.APKInfo != nil {
		fmt.Fprintf(&sb, "- **APK**: `%s` (%d bytes)\n", res.APKInfo.FileName, res.APKInfo.FileSize)
		if res.APKInfo.PackageName != "" {
			fmt.Fprintf(&sb, "- **Package**: `%s`\n", res.APKInfo.PackageName)
		}
		fmt.Fprintf(&sb, "- **SHA-256**: `%s`\n", res.APKInfo.SHA256)
		fmt.Fprintf(&sb, "- **Entry Mode**: `%s` · **DEX**: %d · **Native Libs**: %d\n",
			entryMode, res.APKInfo.DEXCount, len(res.APKInfo.NativeLibs))
		if topSOs := topHighValueNativeSOs(res.APKInfo.APKPath, res.APKInfo.NativeLibs, 3); len(topSOs) > 0 {
			fmt.Fprintf(&sb, "- **Priority Native Candidates**: `%s`\n", strings.Join(topSOs, "`, `"))
		}
	}
	if res.ExtractedSOPath != "" {
		fmt.Fprintf(&sb, "- **Extracted Target .so**: `%s`\n", res.ExtractedSOPath)
	}
	sb.WriteString("\n### Triage Findings\n")
	if res.TLSSummary != nil {
		fmt.Fprintf(&sb, "- **TLS / Pinning**: %d certs, %d pins, pinning=`%t`, mTLS=`%t`\n",
			res.TLSSummary.CertCount, res.TLSSummary.PinCount, res.TLSSummary.HasPinning, res.TLSSummary.HasMTLS)
	}
	if res.DeobfSummary != nil {
		fmt.Fprintf(&sb, "- **Protection Audit**: risk=%d/100 (`%s`), packers=%d, obfuscation=%d, anti-debug=%d, VMP=%d, .so audits=%d\n",
			res.DeobfSummary.RiskScore, res.DeobfSummary.HardeningLevel, len(res.DeobfSummary.Packers),
			res.DeobfSummary.ObfuscationCount, res.DeobfSummary.AntiDebugCount, res.DeobfSummary.VMPCount, res.DeobfSummary.SOCount)
	}
	if res.JADXJNISummary != nil {
		fmt.Fprintf(&sb, "- **JADX / JNI**: %d classes (%d native, mode=`%s`), %d native methods (%d static, %d dynamic)\n",
			res.JADXJNISummary.ClassCount, res.JADXJNISummary.NativeClassCount, res.JADXJNISummary.Mode,
			res.JADXJNISummary.TotalNativeMethods, res.JADXJNISummary.StaticCount, res.JADXJNISummary.DynamicCount)
	}
	if res.R2Summary != nil {
		fmt.Fprintf(&sb, "- **Binary Analysis**: `%s` (`%s`), %d functions, %d exports, %d imports\n",
			res.R2Summary.BinaryName, res.R2Summary.Arch, res.R2Summary.FunctionCount, res.R2Summary.ExportCount, res.R2Summary.ImportCount)
	}
	if len(res.Recommendations) > 0 {
		sb.WriteString("\n### Recommended Next Steps\n")
		for _, rec := range res.Recommendations {
			fmt.Fprintf(&sb, "- `[%s]` **%s** (`%s`): %s\n", strings.ToUpper(rec.Severity), rec.TitleEN, rec.ActionStage, rec.DetailEN)
		}
	}
	return sb.String()
}

func artifactDedupKey(kind, value string) string {
	return strings.ToLower(strings.TrimSpace(kind)) + "\x00" + strings.TrimSpace(value)
}

func sanitizePathSegment(raw, fallback string) (string, error) {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "..") || strings.ContainsAny(s, "/\\\x00") {
		return "", fmt.Errorf("pipeline: unsafe path segment %q", raw)
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), ".-_")
	if out == "" {
		out = fallback
	}
	if out == "" || out == "." || out == ".." {
		return "", fmt.Errorf("pipeline: invalid path segment %q", raw)
	}
	return out, nil
}

func sanitizeSOFileName(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "." || s == ".." || strings.Contains(s, "..") || strings.ContainsAny(s, "/\\\x00") {
		return "", fmt.Errorf("pipeline: unsafe library filename %q", raw)
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "" || out == "." || out == ".." || strings.Contains(out, "..") {
		return "", fmt.Errorf("pipeline: invalid library filename %q", raw)
	}
	if !strings.HasSuffix(strings.ToLower(out), ".so") {
		out += ".so"
	}
	return out, nil
}

func ensureWithinDir(baseDir, targetPath string) error {
	absBase, err := filepath.Abs(filepath.Clean(baseDir))
	if err != nil {
		return fmt.Errorf("pipeline: resolve base dir: %w", err)
	}
	absTarget, err := filepath.Abs(filepath.Clean(targetPath))
	if err != nil {
		return fmt.Errorf("pipeline: resolve target path: %w", err)
	}
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("pipeline: path %q escapes directory %q", targetPath, baseDir)
	}
	return nil
}

func fallbackStr(primary, secondary string) string {
	if strings.TrimSpace(primary) != "" {
		return strings.TrimSpace(primary)
	}
	return strings.TrimSpace(secondary)
}
