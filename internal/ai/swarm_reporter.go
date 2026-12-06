package ai

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	// SwarmEventProgressReport is emitted whenever the sidecar progress reporter
	// produces a new 3D swarm briefing (periodic timer, manual trigger, or round end).
	SwarmEventProgressReport = "progress_report"

	DefaultSwarmReporterIntervalSec = 45
	MinSwarmReporterIntervalSec     = 15
	MaxSwarmReporterIntervalSec     = 600
	maxPersistedProgressReports     = 40

	SwarmReportTriggerTimer    = "timer"
	SwarmReportTriggerManual   = "manual"
	SwarmReportTriggerRoundEnd = "round_end"

	maxReporterDeltaBlackboardInPrompt = 20
	maxReporterLaneConclusionBytes     = 280
	maxReporterHeadlineBytes           = 160
	maxReporterSummaryBytes            = 1200
)

// SwarmProgressReport captures one sidecar executive progress briefing across
// all specialist lanes, milestones, delta Blackboard breakthroughs, and blockers.
type SwarmProgressReport struct {
	ID                string            `json:"id"`
	Seq               int               `json:"seq"`
	Timestamp         string            `json:"timestamp"`
	Round             int               `json:"round"`
	ElapsedMs         int64             `json:"elapsed_ms"`
	ProgressPct       int               `json:"progress_pct"`
	Headline          string            `json:"headline"`
	OverallSummary    string            `json:"overall_summary"`
	LaneDigests       map[string]string `json:"lane_digests,omitempty"`
	NewBreakthroughs  []string          `json:"new_breakthroughs,omitempty"`
	Blockers          []string          `json:"blockers,omitempty"`
	RecommendedAction string            `json:"recommended_action,omitempty"`
	Model             string            `json:"model,omitempty"`
	Fallback          bool              `json:"fallback,omitempty"`
	PromptTokens      int               `json:"prompt_tokens,omitempty"`
	CompletionTokens  int               `json:"completion_tokens,omitempty"`
	Trigger           string            `json:"trigger,omitempty"` // "timer" | "manual" | "round_end"
}

// Clone returns a deep copy of SwarmProgressReport.
func (r SwarmProgressReport) Clone() SwarmProgressReport {
	cp := r
	if r.LaneDigests != nil {
		cp.LaneDigests = make(map[string]string, len(r.LaneDigests))
		for k, v := range r.LaneDigests {
			cp.LaneDigests[k] = v
		}
	}
	if r.NewBreakthroughs != nil {
		cp.NewBreakthroughs = append([]string(nil), r.NewBreakthroughs...)
	}
	if r.Blockers != nil {
		cp.Blockers = append([]string(nil), r.Blockers...)
	}
	return cp
}

func cloneProgressReports(in []SwarmProgressReport) []SwarmProgressReport {
	out := make([]SwarmProgressReport, len(in))
	for i, rep := range in {
		out[i] = rep.Clone()
	}
	return out
}

type swarmReporterState struct {
	lastFingerprint     string
	lastBlackboardCount int
	nextSeq             int
}

func newSwarmReporterState(sess *SwarmSession) *swarmReporterState {
	st := &swarmReporterState{
		nextSeq: 1,
	}
	if sess == nil {
		return st
	}
	maxSeq := 0
	for _, rep := range sess.ProgressReports {
		if rep.Seq > maxSeq {
			maxSeq = rep.Seq
		}
	}
	if len(sess.ProgressReports) > maxSeq {
		maxSeq = len(sess.ProgressReports)
	}
	st.nextSeq = maxSeq + 1
	if len(sess.ProgressReports) > 0 {
		st.lastBlackboardCount = len(sess.Blackboard)
	}
	st.lastFingerprint = computeSwarmProgressFingerprint(sess)
	return st
}

func normalizeSwarmReporterIntervalSec(sec int) int {
	if sec <= 0 {
		return DefaultSwarmReporterIntervalSec
	}
	if sec < MinSwarmReporterIntervalSec {
		return MinSwarmReporterIntervalSec
	}
	if sec > MaxSwarmReporterIntervalSec {
		return MaxSwarmReporterIntervalSec
	}
	return sec
}

func resolveReporterEnabled(reqVal *bool, existing *SwarmSession) bool {
	if reqVal != nil {
		return *reqVal
	}
	if existing != nil && existing.ReporterIntervalSec > 0 {
		return existing.ReporterEnabled
	}
	return true
}

func (r *SwarmRunner) reporterTickInterval(intervalSec int) time.Duration {
	if r != nil && r.reporterTickOverride > 0 {
		return r.reporterTickOverride
	}
	return time.Duration(normalizeSwarmReporterIntervalSec(intervalSec)) * time.Second
}

var reporterFastModelTiers = [][]string{
	{"flash"},
	{"mini", "haiku", "lite", "nano"},
	{"fast", "turbo", "small"},
}

func profileFastTierScore(p ProviderConfig) int {
	haystack := strings.ToLower(strings.TrimSpace(p.Model) + " " + strings.TrimSpace(p.Name) + " " + strings.TrimSpace(p.ID))
	for tierIdx, keywords := range reporterFastModelTiers {
		for _, kw := range keywords {
			if strings.Contains(haystack, kw) {
				return tierIdx + 1
			}
		}
	}
	return 0
}

// resolveReporterProfile selects the dedicated fast model profile for the
// sidecar progress reporter: explicit override -> fastest configured flash/mini
// profile -> synthesis/default fallback profile.
func (r *SwarmRunner) resolveReporterProfile(overrideID string, fallback ProviderConfig) (ProviderConfig, bool) {
	if r == nil {
		if strings.TrimSpace(fallback.Model) != "" && strings.TrimSpace(fallback.BaseURL) != "" {
			return fallback, true
		}
		return ProviderConfig{}, false
	}

	if id := strings.TrimSpace(overrideID); id != "" {
		if p, err := r.resolveSingleProfile(id); err == nil {
			return p, true
		}
	}

	if r.store != nil {
		cfg := r.store.GetConfig()
		var best ProviderConfig
		bestTier := 0
		for _, p := range cfg.Profiles {
			if !p.Enabled {
				continue
			}
			if strings.TrimSpace(p.Model) == "" || strings.TrimSpace(p.BaseURL) == "" {
				continue
			}
			tier := profileFastTierScore(p)
			if tier > 0 && (bestTier == 0 || tier < bestTier) {
				best = p.Clone()
				bestTier = tier
			}
		}
		if bestTier > 0 {
			return best, true
		}
	}

	if strings.TrimSpace(fallback.ID) != "" && strings.TrimSpace(fallback.Model) != "" {
		return fallback, true
	}
	if p, err := r.resolveSingleProfile(""); err == nil {
		return p, true
	}
	return ProviderConfig{}, false
}

// computeSwarmProgressFingerprint computes a deterministic state digest across
// round, lane step counts & statuses, Blackboard count, milestones, and steering
// notes so timer ticks skip redundant LLM calls when nothing changed.
func computeSwarmProgressFingerprint(sess *SwarmSession) string {
	if sess == nil {
		return ""
	}
	var b strings.Builder
	totalSteps := 0
	lanes := make([]SwarmAgentLane, len(sess.Lanes))
	copy(lanes, sess.Lanes)
	sort.Slice(lanes, func(i, j int) bool {
		return lanes[i].Role < lanes[j].Role
	})
	for _, ln := range lanes {
		totalSteps += len(ln.Steps)
	}

	fmt.Fprintf(&b, "r=%d|ts=%d|bb=%d|st=%d|",
		max(1, sess.CurrentRound),
		totalSteps,
		len(sess.Blackboard),
		len(sess.SteeringHistory),
	)

	for _, ln := range lanes {
		lastTool := ""
		lastStatus := ""
		lastIdx := 0
		if n := len(ln.Steps); n > 0 {
			last := ln.Steps[n-1]
			lastTool = last.Tool
			lastStatus = last.Status
			lastIdx = last.Index
		}
		fmt.Fprintf(&b, "ln:%s=%s:%s:%d:%s:%s:%s:%d:%s|",
			ln.Role, ln.Status, ln.GateStatus, len(ln.Steps), ln.Verdict, ln.Error, lastTool, lastIdx, lastStatus)
	}

	milestones := cloneMilestones(sess.Milestones)
	for _, k := range canonicalSwarmMilestones {
		fmt.Fprintf(&b, "m:%s=%s|", k, milestones[k])
	}

	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// computeSwarmProgressPct derives a deterministic 0..100 progress percentage
// from the 5 canonical milestones (verified=20% each, running=8% each).
func computeSwarmProgressPct(sess *SwarmSession) int {
	if sess == nil {
		return 0
	}
	milestones := cloneMilestones(sess.Milestones)
	pct := 0
	for _, k := range canonicalSwarmMilestones {
		switch milestones[k] {
		case MilestoneStatusVerified:
			pct += 20
		case MilestoneStatusRunning:
			pct += 8
		}
	}
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return pct
}

func appendProgressReportLocked(sess *SwarmSession, rep SwarmProgressReport) {
	if sess == nil {
		return
	}
	sess.ProgressReports = append(sess.ProgressReports, rep)
	if len(sess.ProgressReports) > maxPersistedProgressReports {
		start := len(sess.ProgressReports) - maxPersistedProgressReports
		trimmed := make([]SwarmProgressReport, maxPersistedProgressReports)
		copy(trimmed, sess.ProgressReports[start:])
		sess.ProgressReports = trimmed
	}
}

func (r *SwarmRunner) runSidecarReporterLoop(
	ctx context.Context,
	active *activeSwarmRun,
	path string,
	interval time.Duration,
	emit func(SwarmEvent),
) {
	if interval <= 0 {
		interval = time.Duration(DefaultSwarmReporterIntervalSec) * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			_, _ = r.generateActiveSwarmReport(ctx, active, path, SwarmReportTriggerTimer, emit)
		}
	}
}

func (r *SwarmRunner) generateActiveSwarmReport(
	ctx context.Context,
	active *activeSwarmRun,
	path string,
	trigger string,
	emit func(SwarmEvent),
) (*SwarmProgressReport, error) {
	if r == nil || active == nil {
		return nil, errors.New("swarm run is not active")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	active.reporterMu.Lock()
	defer active.reporterMu.Unlock()

	r.mu.Lock()
	if active.discard || active.finished || active.session == nil {
		r.mu.Unlock()
		return nil, nil
	}
	snap := active.session.Clone()
	locale := active.reporterLocale
	profile := active.reporterProfile
	hasProfile := active.reporterHasProfile
	runStart := active.reporterRunStart
	priorElapsedMs := active.reporterPriorElapsedMs
	r.mu.Unlock()

	if active.reporterState == nil {
		active.reporterState = newSwarmReporterState(snap)
	}

	fp := computeSwarmProgressFingerprint(snap)
	if trigger == SwarmReportTriggerTimer {
		if fp == active.reporterState.lastFingerprint {
			return nil, nil
		}
	}

	elapsedMs := snap.ElapsedMs
	if !runStart.IsZero() {
		elapsedMs = priorElapsedMs + time.Since(runStart).Milliseconds()
	}

	lastBB := active.reporterState.lastBlackboardCount
	if lastBB < 0 || lastBB > len(snap.Blackboard) {
		lastBB = 0
	}
	seq := active.reporterState.nextSeq
	if seq < 1 {
		seq = 1
	}

	rep, cancelled := r.buildSwarmProgressReport(ctx, snap, profile, hasProfile, locale, seq, elapsedMs, lastBB, trigger)
	if cancelled {
		if trigger == SwarmReportTriggerManual {
			return nil, ctx.Err()
		}
		return nil, nil
	}

	r.mu.Lock()
	if active.discard || active.finished || active.session == nil {
		r.mu.Unlock()
		if trigger == SwarmReportTriggerManual {
			repCopy := rep.Clone()
			return &repCopy, nil
		}
		return nil, nil
	}
	appendProgressReportLocked(active.session, rep.Clone())
	sessionID := active.session.ID
	caseID := active.session.CaseID
	r.mu.Unlock()

	active.reporterState.lastFingerprint = fp
	active.reporterState.lastBlackboardCount = len(snap.Blackboard)
	active.reporterState.nextSeq = seq + 1

	_ = r.persistSession(active, path)
	updatedSnap := r.snapshotActive(active)
	repCopy := rep.Clone()
	digest := r.distillAndSaveProgressDigest(ctx, caseID, updatedSnap, locale, profile, hasProfile)

	active.emit(emit, SwarmEvent{
		SessionID: sessionID,
		CaseID:    caseID,
		Phase:     SwarmEventProgressReport,
		Model:     repCopy.Model,
		Round:     repCopy.Round,
		Message:   repCopy.Headline,
		Report:    &repCopy,
		Digest:    digest,
		Session:   updatedSnap,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})

	return &repCopy, nil
}

// TriggerSwarmReport generates an immediate on-demand "manual" progress briefing
// for caseID, whether the swarm is actively executing mid-flight or persisted on disk.
func (r *SwarmRunner) TriggerSwarmReport(ctx context.Context, caseID string) (*SwarmProgressReport, error) {
	return r.TriggerSwarmReportWithEmit(ctx, caseID, nil)
}

// TriggerSwarmReportWithEmit is like TriggerSwarmReport and emits a live
// SwarmEventProgressReport through emit when broadcasting to UI subscribers.
func (r *SwarmRunner) TriggerSwarmReportWithEmit(
	ctx context.Context,
	caseID string,
	emit func(SwarmEvent),
) (*SwarmProgressReport, error) {
	if r == nil {
		return nil, errors.New("swarm runner is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cleanID := strings.TrimSpace(caseID)
	path, err := r.swarmFilePath(cleanID)
	if err != nil {
		return nil, err
	}

	// Fast path: live active swarm run.
	r.mu.Lock()
	act, ok := r.active[cleanID]
	var activeEmit func(SwarmEvent)
	var persistPath string
	isLive := ok && act != nil && !act.discard && !act.finished && act.session != nil
	if isLive {
		activeEmit = act.emitFn
		if activeEmit == nil {
			activeEmit = emit
		}
		persistPath = act.path
		if persistPath == "" {
			persistPath = path
		}
	}
	r.mu.Unlock()

	if isLive {
		return r.generateActiveSwarmReport(ctx, act, persistPath, SwarmReportTriggerManual, activeEmit)
	}

	// Persisted session path (paused / completed / cancelled / error).
	r.fileMu.Lock()
	sess, exists, loadErr := readSwarmSessionFile(path)
	r.fileMu.Unlock()
	if loadErr != nil {
		return nil, loadErr
	}
	if !exists || sess == nil {
		return nil, fmt.Errorf("no swarm session found for case %q", cleanID)
	}
	markSwarmSessionCached(sess)
	normalizeDetachedSwarmStatus(sess)

	// Resolve reporter profile without holding any lock.
	var fallbackProf ProviderConfig
	if synthID := strings.TrimSpace(sess.SynthesisProfileID); synthID != "" {
		if p, pErr := r.resolveSingleProfile(synthID); pErr == nil {
			fallbackProf = p
		}
	}
	profile, hasProfile := r.resolveReporterProfile(sess.ReporterProfileID, fallbackProf)

	maxSeq := 0
	for _, prev := range sess.ProgressReports {
		if prev.Seq > maxSeq {
			maxSeq = prev.Seq
		}
	}
	if len(sess.ProgressReports) > maxSeq {
		maxSeq = len(sess.ProgressReports)
	}
	seq := maxSeq + 1

	rep, cancelled := r.buildSwarmProgressReport(
		ctx, sess, profile, hasProfile, "", seq, sess.ElapsedMs, 0, SwarmReportTriggerManual,
	)
	if cancelled {
		return nil, ctx.Err()
	}

	// Persist updated session atomically under fileMu (respecting fileMu -> mu order).
	r.fileMu.Lock()
	latest, latestExists, reloadErr := readSwarmSessionFile(path)
	if reloadErr == nil && latestExists && latest != nil {
		markSwarmSessionCached(latest)
		normalizeDetachedSwarmStatus(latest)
		sess = latest
	}
	// Ensure monotonic seq if another manual trigger ran concurrently.
	curMaxSeq := 0
	for _, prev := range sess.ProgressReports {
		if prev.Seq > curMaxSeq {
			curMaxSeq = prev.Seq
		}
	}
	if rep.Seq <= curMaxSeq {
		rep.Seq = curMaxSeq + 1
	}
	appendProgressReportLocked(sess, rep.Clone())
	now := time.Now().UTC().Format(time.RFC3339Nano)
	sess.UpdatedAt = now
	if sess.CreatedAt == "" {
		sess.CreatedAt = now
	}
	snap := sess.Clone()
	writeErr := r.writeSwarmSessionFileLocked(path, snap)
	r.fileMu.Unlock()
	if writeErr != nil {
		return nil, writeErr
	}

	repCopy := rep.Clone()
	digest := r.distillAndSaveProgressDigest(ctx, snap.CaseID, snap, "", profile, hasProfile)
	if emit != nil {
		emit(SwarmEvent{
			SessionID: snap.ID,
			CaseID:    snap.CaseID,
			Phase:     SwarmEventProgressReport,
			Model:     repCopy.Model,
			Round:     repCopy.Round,
			Message:   repCopy.Headline,
			Report:    &repCopy,
			Digest:    digest,
			Session:   snap,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
	}
	return &repCopy, nil
}

// distillAndSaveProgressDigest produces a fast, deterministic <= 5 executive
// briefing digest right after a new SwarmProgressReport is persisted, writes it
// atomically under r.fileMu (never holding r.mu), and returns a safe clone to
// attach to the live SwarmEventProgressReport event.
func (r *SwarmRunner) distillAndSaveProgressDigest(
	ctx context.Context,
	caseID string,
	snap *SwarmSession,
	locale string,
	profile ProviderConfig,
	hasProfile bool,
) *SwarmExecutiveDigest {
	if r == nil || snap == nil {
		return nil
	}
	cfg := r.getConfigSafe()
	var secrets []string
	if hasProfile {
		secrets = collectProfileSecrets(profile)
	}
	// Deterministic fast path (nil client) keeps periodic reporter ticks sub-ms
	// and non-blocking while folding the freshly produced report + blackboard into <= 5 points.
	digest := DistillSwarmSnapshot(ctx, nil, ProviderConfig{}, snap, locale, cfg.RedactSecrets, secrets)
	if digest == nil {
		return nil
	}
	cleanID := strings.TrimSpace(caseID)
	if cleanID == "" {
		cleanID = strings.TrimSpace(snap.CaseID)
	}
	if cleanID != "" {
		_ = r.saveBriefingDigest(cleanID, digest)
	}
	return digest.Clone()
}

// writeSwarmSessionFileLocked persists snap atomically with 0600 permissions.
// Caller MUST hold r.fileMu.
func (r *SwarmRunner) writeSwarmSessionFileLocked(path string, snap *SwarmSession) error {
	if err := os.MkdirAll(r.swarmDir, 0o700); err != nil {
		return fmt.Errorf("create swarm directory: %w", err)
	}
	_ = os.Chmod(r.swarmDir, 0o700)
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal swarm session: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomicPrivate(path, data)
}

func (r *SwarmRunner) buildSwarmProgressReport(
	ctx context.Context,
	sess *SwarmSession,
	profile ProviderConfig,
	hasProfile bool,
	locale string,
	seq int,
	elapsedMs int64,
	lastBBCount int,
	trigger string,
) (SwarmProgressReport, bool) {
	if ctx.Err() != nil {
		return SwarmProgressReport{}, true
	}

	cfg := r.getConfigSafe()
	var profileSecrets []string
	fallbackModel := "deterministic-fallback"
	if hasProfile {
		profileSecrets = collectProfileSecrets(profile)
		if strings.TrimSpace(profile.Model) != "" {
			fallbackModel = profile.Model
		}
	}

	det := buildDeterministicProgressReport(sess, seq, elapsedMs, lastBBCount, trigger, locale, fallbackModel, cfg.RedactSecrets, profileSecrets)

	if !hasProfile || r.client == nil {
		return det, false
	}

	var deltaBB []SwarmBlackboardEntry
	if lastBBCount >= 0 && lastBBCount < len(sess.Blackboard) {
		deltaBB = sess.Blackboard[lastBBCount:]
	}

	sysPrompt := buildSwarmReporterSystemPrompt(locale)
	userPrompt := buildSwarmReporterUserPrompt(sess, deltaBB, elapsedMs, trigger, cfg.RedactSecrets)

	start := time.Now()
	comp, err := r.client.CompleteResilient(ctx, profile, sysPrompt, userPrompt, RetryPolicy{
		MaxRetries:    1,
		BaseDelay:     r.retryBaseDelay,
		MaxDelay:      r.retryMaxDelay,
		MinTimeoutSec: 45,
	})
	latencyMs := time.Since(start).Milliseconds()

	if ctx.Err() != nil {
		return SwarmProgressReport{}, true
	}

	if err != nil {
		r.recordUsage(UsageRecord{
			Kind:      UsageKindSwarm,
			ProfileID: profile.ID,
			Provider:  profile.Provider,
			Model:     profile.Model,
			CaseID:    sess.CaseID,
			Scope:     "reporter",
			Label:     fmt.Sprintf("swarm sidecar briefing #%d", seq),
			LatencyMs: latencyMs,
			Success:   false,
		})
		return det, false
	}

	r.recordUsage(UsageRecord{
		Kind:             UsageKindSwarm,
		ProfileID:        profile.ID,
		Provider:         profile.Provider,
		Model:            profile.Model,
		CaseID:           sess.CaseID,
		Scope:            "reporter",
		Label:            fmt.Sprintf("swarm sidecar briefing #%d", seq),
		PromptTokens:     comp.PromptTokens,
		CompletionTokens: comp.CompletionTokens,
		TotalTokens:      comp.PromptTokens + comp.CompletionTokens,
		LatencyMs:        latencyMs,
		Success:          true,
	})

	parsed, parseErr := parseSwarmProgressReportJSON(comp.Content, cfg.RedactSecrets, profileSecrets)
	if parseErr != nil {
		det.PromptTokens = comp.PromptTokens
		det.CompletionTokens = comp.CompletionTokens
		return det, false
	}

	rep := SwarmProgressReport{
		ID:                det.ID,
		Seq:               seq,
		Timestamp:         time.Now().UTC().Format(time.RFC3339Nano),
		Round:             det.Round,
		ElapsedMs:         elapsedMs,
		ProgressPct:       parsed.ProgressPct,
		Headline:          parsed.Headline,
		OverallSummary:    parsed.OverallSummary,
		LaneDigests:       parsed.LaneDigests,
		NewBreakthroughs:  parsed.NewBreakthroughs,
		Blockers:          parsed.Blockers,
		RecommendedAction: parsed.RecommendedAction,
		Model:             profile.Model,
		Fallback:          false,
		PromptTokens:      comp.PromptTokens,
		CompletionTokens:  comp.CompletionTokens,
		Trigger:           trigger,
	}

	// Fill any missing structured fields from deterministic baseline so UI cards are never sparse.
	if rep.ProgressPct <= 0 && det.ProgressPct > 0 {
		rep.ProgressPct = det.ProgressPct
	}
	if rep.ProgressPct < 0 {
		rep.ProgressPct = 0
	} else if rep.ProgressPct > 100 {
		rep.ProgressPct = 100
	}
	if rep.Headline == "" {
		if rep.OverallSummary != "" {
			rep.Headline = truncatePrefixUTF8(rep.OverallSummary, maxReporterHeadlineBytes)
		} else {
			rep.Headline = det.Headline
		}
	}
	if rep.OverallSummary == "" {
		rep.OverallSummary = det.OverallSummary
	}
	if len(det.LaneDigests) > 0 {
		if rep.LaneDigests == nil {
			rep.LaneDigests = make(map[string]string, len(det.LaneDigests))
		}
		for role, digest := range det.LaneDigests {
			if strings.TrimSpace(rep.LaneDigests[role]) == "" {
				rep.LaneDigests[role] = digest
			}
		}
	}
	if len(rep.NewBreakthroughs) == 0 && len(det.NewBreakthroughs) > 0 {
		rep.NewBreakthroughs = det.NewBreakthroughs
	}
	if len(rep.Blockers) == 0 && len(det.Blockers) > 0 {
		rep.Blockers = det.Blockers
	}
	if rep.RecommendedAction == "" {
		rep.RecommendedAction = det.RecommendedAction
	}

	return rep, false
}

type swarmReporterLLMOutput struct {
	ProgressPct       int               `json:"progress_pct"`
	Headline          string            `json:"headline"`
	OverallSummary    string            `json:"overall_summary"`
	LaneDigests       map[string]string `json:"lane_digests"`
	NewBreakthroughs  []string          `json:"new_breakthroughs"`
	Blockers          []string          `json:"blockers"`
	RecommendedAction string            `json:"recommended_action"`
}

func parseSwarmProgressReportJSON(raw string, redact bool, profileSecrets []string) (*swarmReporterLLMOutput, error) {
	cand, ok := ExtractStrictJSONObject(raw)
	if !ok {
		return nil, errors.New("no strict JSON object found in sidecar reporter output")
	}

	var probe map[string]json.RawMessage
	if err := json.Unmarshal([]byte(cand), &probe); err != nil || len(probe) == 0 {
		return nil, errors.New("invalid JSON object in sidecar reporter output")
	}
	recognized := false
	for _, k := range []string{
		"headline", "overall_summary", "lane_digests",
		"new_breakthroughs", "blockers", "recommended_action", "progress_pct",
	} {
		if _, exists := probe[k]; exists {
			recognized = true
			break
		}
	}
	if !recognized {
		return nil, errors.New("JSON object missing sidecar reporter fields")
	}

	var parsed swarmReporterLLMOutput
	if err := json.Unmarshal([]byte(cand), &parsed); err != nil {
		return nil, fmt.Errorf("unmarshal sidecar reporter JSON: %w", err)
	}

	cleanText := func(s string, maxBytes int) string {
		t := strings.TrimSpace(s)
		if t == "" {
			return ""
		}
		if redact {
			t = RedactLiteralSecrets(t, profileSecrets...)
			t, _ = RedactSecrets(t)
		} else {
			for _, sec := range profileSecrets {
				if st := strings.TrimSpace(sec); st != "" {
					t = strings.ReplaceAll(t, st, "[REDACTED]")
				}
			}
		}
		if maxBytes > 0 && len(t) > maxBytes {
			t = truncatePrefixUTF8(t, maxBytes) + "..."
		}
		return t
	}
	cleanSlice := func(in []string, maxItems int) []string {
		if len(in) == 0 {
			return nil
		}
		out := make([]string, 0, min(len(in), maxItems))
		seen := make(map[string]struct{}, len(in))
		for _, item := range in {
			c := cleanText(item, 240)
			if c == "" {
				continue
			}
			if _, dup := seen[c]; dup {
				continue
			}
			seen[c] = struct{}{}
			out = append(out, c)
			if len(out) >= maxItems {
				break
			}
		}
		return out
	}

	parsed.Headline = cleanText(parsed.Headline, maxReporterHeadlineBytes)
	parsed.OverallSummary = cleanText(parsed.OverallSummary, maxReporterSummaryBytes)
	parsed.RecommendedAction = cleanText(parsed.RecommendedAction, 320)
	parsed.NewBreakthroughs = cleanSlice(parsed.NewBreakthroughs, 8)
	parsed.Blockers = cleanSlice(parsed.Blockers, 8)

	if len(parsed.LaneDigests) > 0 {
		cleanMap := make(map[string]string, len(parsed.LaneDigests))
		for k, v := range parsed.LaneDigests {
			ck := strings.TrimSpace(k)
			cv := cleanText(v, 240)
			if ck != "" && cv != "" {
				cleanMap[ck] = cv
			}
		}
		parsed.LaneDigests = cleanMap
	}

	if parsed.Headline == "" && parsed.OverallSummary == "" {
		return nil, errors.New("sidecar reporter JSON missing headline and overall_summary")
	}
	return &parsed, nil
}

func buildDeterministicProgressReport(
	sess *SwarmSession,
	seq int,
	elapsedMs int64,
	lastBBCount int,
	trigger string,
	locale string,
	model string,
	redact bool,
	profileSecrets []string,
) SwarmProgressReport {
	clean := func(s string, maxBytes int) string {
		t := strings.TrimSpace(s)
		if t == "" {
			return ""
		}
		if redact {
			t = RedactLiteralSecrets(t, profileSecrets...)
			t, _ = RedactSecrets(t)
		} else {
			for _, sec := range profileSecrets {
				if st := strings.TrimSpace(sec); st != "" {
					t = strings.ReplaceAll(t, st, "[REDACTED]")
				}
			}
		}
		if maxBytes > 0 && len(t) > maxBytes {
			t = truncatePrefixUTF8(t, maxBytes) + "..."
		}
		return t
	}

	if model == "" {
		model = "deterministic-fallback"
	}
	round := 1
	if sess != nil && sess.CurrentRound > 0 {
		round = sess.CurrentRound
	}
	pct := computeSwarmProgressPct(sess)
	isZH := NormalizeLocale(locale) == "zh-CN"

	laneDigests := make(map[string]string)
	var blockers []string
	var activeRoles, completedRoles, errorRoles, waitingRoles, blockedRoles []string
	totalSteps := 0

	if sess != nil {
		for _, lane := range sess.Lanes {
			stepCount := len(lane.Steps)
			totalSteps += stepCount
			switch lane.Status {
			case SwarmLaneStatusRunning:
				activeRoles = append(activeRoles, lane.Role)
			case SwarmLaneStatusCompleted:
				completedRoles = append(completedRoles, lane.Role)
			case SwarmLaneStatusError:
				errorRoles = append(errorRoles, lane.Role)
			case SwarmLaneStatusWaitingDeps:
				waitingRoles = append(waitingRoles, lane.Role)
			case SwarmLaneStatusBlockedDeps:
				blockedRoles = append(blockedRoles, lane.Role)
			}

			var detail string
			if lane.Status == SwarmLaneStatusBlockedDeps {
				reason := clean(lane.GateReason, 140)
				if reason == "" {
					reason = "upstream dependencies not satisfied"
				}
				detail = fmt.Sprintf("blocked_deps: %s", reason)
				blockers = append(blockers, fmt.Sprintf("%s (blocked_deps): %s", lane.Role, reason))
			} else if lane.Status == SwarmLaneStatusWaitingDeps {
				reason := clean(lane.GateReason, 140)
				if reason != "" {
					detail = fmt.Sprintf("waiting_deps: %s", reason)
				} else {
					detail = "waiting_deps (awaiting upstream)"
				}
			} else if lane.Status == SwarmLaneStatusError && strings.TrimSpace(lane.Error) != "" {
				errTxt := clean(lane.Error, 120)
				detail = fmt.Sprintf("error (%d steps): %s", stepCount, errTxt)
				blockers = append(blockers, fmt.Sprintf("%s: %s", lane.Role, errTxt))
			} else if lane.Status == SwarmLaneStatusCompleted && strings.TrimSpace(lane.Conclusion) != "" {
				detail = fmt.Sprintf("completed (%s, %d steps): %s", normalizeVerdict(lane.Verdict, lane.Conclusion), stepCount, clean(lane.Conclusion, 140))
			} else if stepCount > 0 {
				last := lane.Steps[stepCount-1]
				if last.Status == "error" && strings.TrimSpace(last.Error) != "" {
					errTxt := clean(last.Error, 110)
					detail = fmt.Sprintf("%s (step #%d %s error): %s", lane.Status, last.Index, last.Tool, errTxt)
					blockers = append(blockers, fmt.Sprintf("%s step #%d (%s): %s", lane.Role, last.Index, last.Tool, errTxt))
				} else if strings.TrimSpace(last.Tool) != "" {
					detail = fmt.Sprintf("%s (step #%d · %s): %s", lane.Status, last.Index, last.Tool, clean(last.Plan, 120))
				} else if strings.TrimSpace(last.Plan) != "" {
					detail = fmt.Sprintf("%s (step #%d): %s", lane.Status, last.Index, clean(last.Plan, 120))
				} else {
					detail = fmt.Sprintf("%s (%d steps)", lane.Status, stepCount)
				}
			} else {
				detail = fmt.Sprintf("%s (0 steps)", lane.Status)
			}
			laneDigests[lane.Role] = strings.TrimSpace(detail)
		}

		// Record any gap milestones as blockers.
		milestones := cloneMilestones(sess.Milestones)
		for _, k := range canonicalSwarmMilestones {
			if milestones[k] == MilestoneStatusGap {
				blockers = append(blockers, fmt.Sprintf("milestone %s is not yet verified (gap)", k))
			}
		}
	}

	// Harvest newly added Blackboard breakthroughs since last report.
	var breakthroughs []string
	if sess != nil && lastBBCount >= 0 && lastBBCount < len(sess.Blackboard) {
		delta := sess.Blackboard[lastBBCount:]
		start := 0
		if len(delta) > 6 {
			start = len(delta) - 6
		}
		for _, entry := range delta[start:] {
			item := fmt.Sprintf("[%s/%s] %s: %s", entry.Kind, entry.Role, clean(entry.Title, 80), clean(entry.Value, 120))
			breakthroughs = append(breakthroughs, item)
		}
	}

	verifiedCount := 0
	if sess != nil {
		verifiedCount = countVerifiedMilestones(sess.Milestones)
	}
	laneTotal := 0
	bbTotal := 0
	if sess != nil {
		laneTotal = len(sess.Lanes)
		bbTotal = len(sess.Blackboard)
	}

	var headline, overallSummary, recommended string
	if isZH {
		headline = fmt.Sprintf("第%d轮进度 %d%%：%d/%d 里程碑已验证，%d/%d 子代理已完成，黑板 %d 条发现",
			round, pct, verifiedCount, len(canonicalSwarmMilestones), len(completedRoles), laneTotal, bbTotal)
		overallSummary = fmt.Sprintf("当前执行至第 %d 轮（共 %d 步，黑板累计 %d 条证据，新增 %d 条突破）。运行中：%s；已完成：%s；异常：%s。",
			round, totalSteps, bbTotal, len(breakthroughs),
			joinOrDash(activeRoles), joinOrDash(completedRoles), joinOrDash(errorRoles))
		if len(waitingRoles) > 0 || len(blockedRoles) > 0 {
			overallSummary += fmt.Sprintf("等待前置：%s；门控暂缓：%s。", joinOrDash(waitingRoles), joinOrDash(blockedRoles))
		}
		switch {
		case len(blockers) > 0:
			recommended = fmt.Sprintf("优先排查阻塞项（%s），必要时通过实时引导（Steer）调整对应子代理方向。", blockers[0])
		case len(activeRoles) > 0:
			recommended = "子代理正在推进，继续观察黑板新增证据并在需要时介入引导。"
		case pct >= 100:
			recommended = "核心里程碑均已验证，可检查最终综合报告并导出部署产物或技术 Writeup。"
		default:
			recommended = "可继续运行下一轮收敛或针对未验证里程碑追加专项指令。"
		}
	} else {
		headline = fmt.Sprintf("Round #%d at %d%%: %d/%d milestones verified, %d/%d lanes done, %d blackboard entries",
			round, pct, verifiedCount, len(canonicalSwarmMilestones), len(completedRoles), laneTotal, bbTotal)
		overallSummary = fmt.Sprintf("Swarm round #%d (%d total steps, %d blackboard findings, %d new since last briefing). Active: %s; Completed: %s; Errors: %s.",
			round, totalSteps, bbTotal, len(breakthroughs),
			joinOrDash(activeRoles), joinOrDash(completedRoles), joinOrDash(errorRoles))
		if len(waitingRoles) > 0 || len(blockedRoles) > 0 {
			overallSummary += fmt.Sprintf(" Waiting deps: %s; Blocked deps: %s.", joinOrDash(waitingRoles), joinOrDash(blockedRoles))
		}
		switch {
		case len(blockers) > 0:
			recommended = fmt.Sprintf("Investigate blocker (%s) or send live steering to redirect affected lanes.", blockers[0])
		case len(activeRoles) > 0:
			recommended = "Specialist lanes are making active progress; monitor new Blackboard discoveries."
		case pct >= 100:
			recommended = "All canonical milestones verified; review synthesis and export deployment or writeup."
		default:
			recommended = "Continue convergence or provide targeted follow-up guidance for remaining milestones."
		}
	}

	return SwarmProgressReport{
		ID:                generateHarnessID("rpt"),
		Seq:               seq,
		Timestamp:         time.Now().UTC().Format(time.RFC3339Nano),
		Round:             round,
		ElapsedMs:         elapsedMs,
		ProgressPct:       pct,
		Headline:          clean(headline, maxReporterHeadlineBytes),
		OverallSummary:    clean(overallSummary, maxReporterSummaryBytes),
		LaneDigests:       laneDigests,
		NewBreakthroughs:  breakthroughs,
		Blockers:          blockers,
		RecommendedAction: clean(recommended, 320),
		Model:             model,
		Fallback:          true,
		Trigger:           trigger,
	}
}

func joinOrDash(items []string) string {
	if len(items) == 0 {
		return "-"
	}
	return strings.Join(items, ", ")
}

func buildSwarmReporterSystemPrompt(locale string) string {
	var b strings.Builder
	b.WriteString("You are CAP's Sidecar Progress Reporter Agent observing a live 4-Phase Multi-Agent Reverse Engineering Swarm.\n")
	b.WriteString("Your role is strictly observational: synthesize a crisp, 3-dimensional executive briefing across all specialist lanes, milestones, dependency gates (waiting_deps / blocked_deps), newly added Blackboard deltas, and active blockers without interfering with workers.\n")
	if NormalizeLocale(locale) == "zh-CN" {
		b.WriteString("Language requirement: Write headline, overall_summary, lane_digests values, new_breakthroughs, blockers, and recommended_action in clear, concise Simplified Chinese (简体中文). Keep JSON keys, lane role IDs, symbol names, offsets, URLs, and file paths exact.\n\n")
	} else {
		b.WriteString("Language requirement: Write headline, overall_summary, lane_digests values, new_breakthroughs, blockers, and recommended_action in clear, concise English.\n\n")
	}
	b.WriteString(`STRICT OUTPUT CONTRACT:
Respond with ONLY a single valid JSON object (no markdown fences or extra prose):
{
  "progress_pct": 48,
  "headline": "concise single-line executive progress headline (<= 100 chars)",
  "overall_summary": "2-3 sentence cross-lane synthesis explaining current momentum, corroborated discoveries, and what remains",
  "lane_digests": {
    "<role_id>": "one-line live status and key finding for each lane listed in the user prompt"
  },
  "new_breakthroughs": ["concrete new finding or milestone verified since the previous briefing"],
  "blockers": ["active error, stall, or unverified gap if any"],
  "recommended_action": "one concrete operator suggestion or empty string if proceeding smoothly"
}`)
	return b.String()
}

func buildSwarmReporterUserPrompt(
	sess *SwarmSession,
	deltaBB []SwarmBlackboardEntry,
	elapsedMs int64,
	trigger string,
	redact bool,
) string {
	clean := func(s string) string {
		if !redact || s == "" {
			return s
		}
		out, _ := RedactSecrets(s)
		return out
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Case ID: %s\n", sess.CaseID)
	if sess.CaseName != "" {
		fmt.Fprintf(&b, "Case Name: %s\n", clean(sess.CaseName))
	}
	fmt.Fprintf(&b, "Goal: %s\n", clean(sess.Goal))
	fmt.Fprintf(&b, "Session Status: %s | Mode: %s | Round: #%d | Elapsed: %dms | Trigger: %s\n",
		sess.Status, sess.ExecutionMode, max(1, sess.CurrentRound), elapsedMs, trigger)

	milestones := cloneMilestones(sess.Milestones)
	fmt.Fprintf(&b, "\n5-Stage Milestones (baseline progress=%d%%):\n", computeSwarmProgressPct(sess))
	for _, k := range canonicalSwarmMilestones {
		fmt.Fprintf(&b, "- %s: %s\n", k, milestones[k])
	}

	b.WriteString("\nSpecialist Lanes:\n")
	for _, lane := range sess.Lanes {
		fmt.Fprintf(&b, "- %s (phase=%d, status=%s, model=%s, steps=%d",
			lane.Role, lane.Phase, lane.Status, lane.Model, len(lane.Steps))
		if lane.GateStatus != "" {
			fmt.Fprintf(&b, ", gate=%s", lane.GateStatus)
		}
		if len(lane.DependsOn) > 0 {
			fmt.Fprintf(&b, ", depends_on=%s", strings.Join(lane.DependsOn, "+"))
		}
		if lane.Verdict != "" {
			fmt.Fprintf(&b, ", verdict=%s", lane.Verdict)
		}
		if lane.RetryCount > 0 {
			fmt.Fprintf(&b, ", retries=%d", lane.RetryCount)
		}
		b.WriteString(")\n")
		if strings.TrimSpace(lane.GateReason) != "" &&
			(lane.Status == SwarmLaneStatusWaitingDeps || lane.Status == SwarmLaneStatusBlockedDeps ||
				lane.GateStatus == SwarmGateWaiting || lane.GateStatus == SwarmGateBlocked) {
			fmt.Fprintf(&b, "  gate_reason: %s\n", clean(truncatePrefixUTF8(lane.GateReason, 220)))
		}
		if len(lane.Steps) > 0 {
			last := lane.Steps[len(lane.Steps)-1]
			if last.Plan != "" {
				fmt.Fprintf(&b, "  latest_plan: %s\n", clean(truncatePrefixUTF8(last.Plan, 180)))
			}
			if last.Tool != "" {
				fmt.Fprintf(&b, "  latest_tool: %s (status=%s)\n", last.Tool, last.Status)
			}
			if last.Error != "" {
				fmt.Fprintf(&b, "  latest_step_error: %s\n", clean(truncatePrefixUTF8(last.Error, 180)))
			}
		}
		if lane.Error != "" {
			fmt.Fprintf(&b, "  lane_error: %s\n", clean(truncatePrefixUTF8(lane.Error, 200)))
		}
		if lane.Conclusion != "" {
			fmt.Fprintf(&b, "  conclusion: %s\n", clean(truncatePrefixUTF8(lane.Conclusion, maxReporterLaneConclusionBytes)))
		}
	}

	fmt.Fprintf(&b, "\nNew Blackboard Entries Since Last Briefing (%d new / %d total):\n", len(deltaBB), len(sess.Blackboard))
	if len(deltaBB) == 0 {
		b.WriteString("- (none)\n")
	} else {
		start := 0
		if len(deltaBB) > maxReporterDeltaBlackboardInPrompt {
			start = len(deltaBB) - maxReporterDeltaBlackboardInPrompt
			fmt.Fprintf(&b, "- (%d earlier delta entries omitted; showing latest %d)\n", start, maxReporterDeltaBlackboardInPrompt)
		}
		for _, entry := range deltaBB[start:] {
			fmt.Fprintf(&b, "- [P%d | %s | %s] %s: %s", entry.Phase, entry.Role, entry.Kind, clean(entry.Title), clean(truncatePrefixUTF8(entry.Value, 200)))
			if entry.Evidence != "" {
				fmt.Fprintf(&b, " (evidence: %s)", clean(truncatePrefixUTF8(entry.Evidence, 120)))
			}
			b.WriteByte('\n')
		}
	}

	if len(sess.SteeringHistory) > 0 {
		b.WriteString("\nRecent Operator Steering Notes:\n")
		start := 0
		if len(sess.SteeringHistory) > 6 {
			start = len(sess.SteeringHistory) - 6
		}
		for _, note := range sess.SteeringHistory[start:] {
			target := note.Role
			if target == "" {
				target = "all"
			}
			fmt.Fprintf(&b, "- [round #%d | target=%s | applied=%v] %s\n", note.Round, target, note.Applied, clean(truncatePrefixUTF8(note.Message, 180)))
		}
	}

	b.WriteString("\nProduce the concise sidecar progress briefing as a single strict JSON object.")
	return b.String()
}
