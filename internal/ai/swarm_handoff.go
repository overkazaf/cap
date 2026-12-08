package ai

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/overkazaf/cap/internal/intel"
	"github.com/overkazaf/cap/internal/notes"
)

const (
	// Canonical structured evidence categories for Stage Dossier & Context Handoff.
	SwarmEvidenceCategorySymbols   = "symbols"
	SwarmEvidenceCategoryEndpoints = "endpoints"
	SwarmEvidenceCategoryCrypto    = "crypto"
	SwarmEvidenceCategoryHooks     = "hooks"
	SwarmEvidenceCategoryParity    = "parity"
	SwarmEvidenceCategoryFindings  = "findings"

	// Canonical structured artifact categories for Stage Dossier & Context Handoff.
	SwarmArtifactCategoryBinaries = "binaries"
	SwarmArtifactCategoryScripts  = "scripts"
	SwarmArtifactCategoryLogs     = "logs"
	SwarmArtifactCategoryDeploy   = "deploy"

	// Stage credibility levels.
	SwarmCredibilityHigh   = "high"
	SwarmCredibilityMedium = "medium"
	SwarmCredibilityLow    = "low"

	maxSwarmHandoffHistory       = 32
	maxCuratedContextPromptRunes = 8000
	maxArtifactHashBytes         = 16 * 1024 * 1024 // 16 MiB cap for SHA-256 prefix calculation
	maxArtifactPreviewBytes      = 65536            // 64 KiB hard read cap for safe on-disk artifact previews
	maxDossierWorkspaceScanFiles = 256
	maxStepPlanPreviewRunes      = 500
	maxStepThinkingPreviewRunes  = 1600
	maxStepArgsPreviewRunes      = 1600
	maxStepOutputPreviewRunes    = 2000
	maxStepErrorPreviewRunes     = 800
	maxCuratedNoteRunes          = 2000
	maxCuratedConclusionRunes    = 2400
)

var (
	canonicalEvidenceCategories = []string{
		SwarmEvidenceCategorySymbols,
		SwarmEvidenceCategoryEndpoints,
		SwarmEvidenceCategoryCrypto,
		SwarmEvidenceCategoryHooks,
		SwarmEvidenceCategoryParity,
		SwarmEvidenceCategoryFindings,
	}

	canonicalArtifactCategories = []string{
		SwarmArtifactCategoryBinaries,
		SwarmArtifactCategoryScripts,
		SwarmArtifactCategoryLogs,
		SwarmArtifactCategoryDeploy,
	}

	reSymbolHint   = regexp.MustCompile(`(?i)(?:0x[0-9a-f]{2,}|\bjni_onload\b|\bjava_[a-z0-9_]+\b|\bregisternatives\b|\bsub_[0-9a-f]+\b|\.so![^\s]+|\bsymbol\b|\boffset\b|\brva\b|\bfunction\b)`)
	reEndpointHint = regexp.MustCompile(`(?i)(?:https?://[^\s]+|\b(?:get|post|put|patch|delete)\s+/[^\s]+|/api/[^\s]*|/v[0-9]+/[^\s]*|/gw/[^\s]*|\bendpoint\b|\bgateway\b)`)
	reCryptoHint   = regexp.MustCompile(`(?i)(?:\baes\b|\bhmac\b|\bsha-?(?:1|256|384|512)\b|\bmd5\b|\brsa\b|\bsm[234]\b|\bpbkdf2\b|\bs-?box\b|\bcbc\b|\bgcm\b|\becb\b|\bctr\b|\bcipher\b|\biv\b|\bsalt\b|\bkey\b|\bencrypt|\bdecrypt|\bsignature\b)`)
	reHookHint     = regexp.MustCompile(`(?i)(?:\bfrida\b|\binterceptor\b|\bjava\.use\b|\bonenter\b|\bonleave\b|\bhook(?:ed|ing|s)?\b|\bbacktrace\b|\battach\b|\bspawn\b)`)
	reParityHint   = regexp.MustCompile(`(?i)(?:\bparity\b|byte-for-byte|\breproduced\b|\bverified\s+signature\b|\bmatch(?:ed|es)?\s+100%|\breplay\s+passed\b)`)
	reMultiSpace   = regexp.MustCompile(`\s+`)
)

// SwarmStageDossier summarizes one specialist stage's execution process,
// structured evidence, verified on-disk artifacts, credibility score, and
// curated downstream handoff metadata.
type SwarmStageDossier struct {
	CaseID                string                      `json:"case_id"`
	SessionID             string                      `json:"session_id"`
	Role                  string                      `json:"role"`
	Phase                 int                         `json:"phase"`
	Status                string                      `json:"status"`
	Verdict               string                      `json:"verdict"`
	Confidence            int                         `json:"confidence"`
	Model                 string                      `json:"model"`
	Conclusion            string                      `json:"conclusion"`
	GateStatus            string                      `json:"gate_status"`
	GateReason            string                      `json:"gate_reason"`
	StepCount             int                         `json:"step_count"`
	TotalTokens           int                         `json:"total_tokens"`
	DurationMs            int64                       `json:"duration_ms"`
	Credibility           SwarmStageCredibility       `json:"credibility"`
	ProcessSteps          []SwarmProcessStepSummary   `json:"process_steps"`
	EvidenceGroups        []SwarmEvidenceGroup        `json:"evidence_groups"`
	ArtifactGroups        []SwarmArtifactGroup        `json:"artifact_groups"`
	RecommendedDownstream []string                    `json:"recommended_downstream"`
	SelectableDownstream  []string                    `json:"selectable_downstream"`
	InjectedContext       *SwarmCuratedContext        `json:"injected_context,omitempty"`
	HandoffHistory        []SwarmContextHandoffRecord `json:"handoff_history,omitempty"`
	GeneratedAt           string                      `json:"generated_at"`
}

// SwarmStageCredibility captures the deterministic credibility assessment for a
// specialist stage, combining verdict, confidence, tool verification, evidence
// grounding, artifact integrity, and 4D audit metrics.
type SwarmStageCredibility struct {
	Level             string   `json:"level"` // "high" | "medium" | "low"
	Score             int      `json:"score"` // 0..100
	Verdict           string   `json:"verdict"`
	Confidence        int      `json:"confidence"`
	ToolTotal         int      `json:"tool_total"`
	ToolSucceeded     int      `json:"tool_succeeded"`
	ToolFailed        int      `json:"tool_failed"`
	VerifiedEvidence  int      `json:"verified_evidence"`
	TotalEvidence     int      `json:"total_evidence"`
	VerifiedArtifacts int      `json:"verified_artifacts"`
	TotalArtifacts    int      `json:"total_artifacts"`
	Audit4DScore      int      `json:"audit_4d_score"`
	AuditFixationRisk string   `json:"audit_fixation_risk"`
	Reasons           []string `json:"reasons"`
}

// SwarmProcessStepSummary describes one chronological specialist step in a
// redacted, UI-ready format.
type SwarmProcessStepSummary struct {
	Index         int    `json:"index"`
	Tool          string `json:"tool"`
	Status        string `json:"status"` // "done" | "error" | "running" | "skipped"
	Plan          string `json:"plan"`
	Thinking      string `json:"thinking"`
	ToolArgsJSON  string `json:"tool_args_json"`
	OutputPreview string `json:"output_preview"`
	Error         string `json:"error"`
	DurationMs    int64  `json:"duration_ms"`
	Cached        bool   `json:"cached"`
}

// SwarmEvidenceGroup groups curated stage evidence under one canonical category.
type SwarmEvidenceGroup struct {
	Category string                 `json:"category"` // "symbols" | "endpoints" | "crypto" | "hooks" | "parity" | "findings"
	Items    []SwarmCuratedEvidence `json:"items"`
}

// SwarmCuratedEvidence represents one structured, selectable evidence anchor.
type SwarmCuratedEvidence struct {
	ID           string `json:"id"`
	Category     string `json:"category"`
	Kind         string `json:"kind"`
	Title        string `json:"title"`
	Value        string `json:"value"`
	Evidence     string `json:"evidence"`
	SourceType   string `json:"source_type"` // "blackboard" | "lane_finding" | "case_artifact" | "case_note"
	Verified     bool   `json:"verified"`
	Confidence   int    `json:"confidence"`
	Revision     int    `json:"revision"`
	Recommended  bool   `json:"recommended"`
	ArtifactPath string `json:"artifact_path"`
}

// SwarmArtifactGroup groups concrete stage artifacts under one canonical category.
type SwarmArtifactGroup struct {
	Category string                 `json:"category"` // "binaries" | "scripts" | "logs" | "deploy"
	Items    []SwarmCuratedArtifact `json:"items"`
}

// SwarmCuratedArtifact represents one discovered file artifact with on-disk
// existence and bounded SHA-256 verification metadata.
type SwarmCuratedArtifact struct {
	ID           string `json:"id"`
	Category     string `json:"category"`
	Name         string `json:"name"`
	Path         string `json:"path"`
	Kind         string `json:"kind"`
	SizeBytes    int64  `json:"size_bytes"`
	SHA256Prefix string `json:"sha256_prefix"`
	ExistsOnDisk bool   `json:"exists_on_disk"`
	Verified     bool   `json:"verified"`
	Recommended  bool   `json:"recommended"`
	Source       string `json:"source"`
}

// SwarmCuratedContext carries operator-curated upstream evidence, verified
// artifacts, external intel leads, conclusion excerpts, and grounding directives into downstream lanes.
type SwarmCuratedContext struct {
	SourceRole        string                 `json:"source_role"`
	SourcePhase       int                    `json:"source_phase"`
	SourceVerdict     string                 `json:"source_verdict,omitempty"`
	SourceConfidence  int                    `json:"source_confidence,omitempty"`
	IncludeConclusion bool                   `json:"include_conclusion"`
	ConclusionExcerpt string                 `json:"conclusion_excerpt,omitempty"`
	Evidence          []SwarmCuratedEvidence `json:"evidence,omitempty"`
	Artifacts         []SwarmCuratedArtifact `json:"artifacts,omitempty"`
	SelectedIntel     []intel.IntelItem      `json:"selected_intel,omitempty"`
	OperatorNote      string                 `json:"operator_note,omitempty"`
	StrictGrounding   bool                   `json:"strict_grounding"`
	TargetRoles       []string               `json:"target_roles,omitempty"`
	CreatedAt         string                 `json:"created_at,omitempty"`
}

// Clone returns a deep copy of SwarmCuratedContext.
func (c *SwarmCuratedContext) Clone() *SwarmCuratedContext {
	if c == nil {
		return nil
	}
	cp := *c
	if c.Evidence != nil {
		cp.Evidence = append([]SwarmCuratedEvidence(nil), c.Evidence...)
	}
	if c.Artifacts != nil {
		cp.Artifacts = append([]SwarmCuratedArtifact(nil), c.Artifacts...)
	}
	cp.SelectedIntel = cloneIntelItems(c.SelectedIntel)
	if c.TargetRoles != nil {
		cp.TargetRoles = append([]string(nil), c.TargetRoles...)
	}
	return &cp
}

// SwarmContextHandoffRecord persists an audit trail entry whenever curated
// upstream context is handed off to downstream specialist lane(s).
type SwarmContextHandoffRecord struct {
	ID              string   `json:"id"`
	SourceRole      string   `json:"source_role"`
	TargetRoles     []string `json:"target_roles"`
	EvidenceCount   int      `json:"evidence_count"`
	ArtifactCount   int      `json:"artifact_count"`
	IntelCount      int      `json:"intel_count,omitempty"`
	StrictGrounding bool     `json:"strict_grounding"`
	OperatorNote    string   `json:"operator_note,omitempty"`
	CreatedAt       string   `json:"created_at"`
}

// Clone returns a deep copy of SwarmContextHandoffRecord.
func (r SwarmContextHandoffRecord) Clone() SwarmContextHandoffRecord {
	cp := r
	if r.TargetRoles != nil {
		cp.TargetRoles = append([]string(nil), r.TargetRoles...)
	}
	return cp
}

func cloneSwarmHandoffHistory(in []SwarmContextHandoffRecord) []SwarmContextHandoffRecord {
	if len(in) == 0 {
		return nil
	}
	out := make([]SwarmContextHandoffRecord, len(in))
	for i, rec := range in {
		out[i] = rec.Clone()
	}
	return out
}

func appendSwarmHandoffHistoryLocked(sess *SwarmSession, rec SwarmContextHandoffRecord) {
	if sess == nil {
		return
	}
	if strings.TrimSpace(rec.ID) == "" {
		rec.ID = generateHarnessID("hof")
	}
	if strings.TrimSpace(rec.CreatedAt) == "" {
		rec.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if rec.TargetRoles == nil {
		rec.TargetRoles = []string{}
	}
	sess.HandoffHistory = append(sess.HandoffHistory, rec.Clone())
	if len(sess.HandoffHistory) > maxSwarmHandoffHistory {
		sess.HandoffHistory = append([]SwarmContextHandoffRecord(nil), sess.HandoffHistory[len(sess.HandoffHistory)-maxSwarmHandoffHistory:]...)
	}
}

func recommendedDownstreamRoles(role string) []string {
	switch canonicalizeSwarmRole(role) {
	case SwarmRoleStatic:
		return []string{SwarmRoleDynamic}
	case SwarmRoleDynamic:
		return []string{SwarmRoleAlgo}
	case SwarmRoleAlgo:
		return []string{SwarmRoleDeploy}
	case SwarmRoleDeploy:
		return []string{SwarmRoleDeploy}
	default:
		return []string{SwarmRoleDynamic}
	}
}

func selectableDownstreamRoles() []string {
	return []string{
		SwarmRoleStatic,
		SwarmRoleDynamic,
		SwarmRoleAlgo,
		SwarmRoleDeploy,
	}
}

func normalizeSwarmCuratedContext(ctx *SwarmCuratedContext, fallbackTargets []string, redact bool) *SwarmCuratedContext {
	if ctx == nil {
		return nil
	}
	cleanText := func(s string, maxRunes int) string {
		t := strings.TrimSpace(s)
		if t == "" {
			return ""
		}
		if redact {
			t, _ = RedactSecrets(t)
		}
		if maxRunes > 0 {
			t = handoffTruncateRunes(t, maxRunes)
		}
		return t
	}

	cp := ctx.Clone()
	if canon := canonicalizeSwarmRole(cp.SourceRole); canon != "" {
		cp.SourceRole = canon
	} else {
		cp.SourceRole = strings.ToLower(strings.TrimSpace(cp.SourceRole))
	}
	if cp.SourcePhase <= 0 {
		if ph := swarmRolePhaseOrder(cp.SourceRole); ph >= 1 && ph <= 4 {
			cp.SourcePhase = ph
		}
	}
	cp.SourceVerdict = strings.ToLower(strings.TrimSpace(cp.SourceVerdict))
	cp.SourceConfidence = clampInt(cp.SourceConfidence, 0, 100)
	cp.ConclusionExcerpt = cleanText(cp.ConclusionExcerpt, maxCuratedConclusionRunes)
	cp.OperatorNote = cleanText(cp.OperatorNote, maxCuratedNoteRunes)

	targets := normalizeSwarmTargetRoles(cp.TargetRoles)
	if len(targets) == 0 && len(fallbackTargets) > 0 {
		targets = normalizeSwarmTargetRoles(fallbackTargets)
	}
	cp.TargetRoles = targets

	if len(cp.Evidence) > 0 {
		cleaned := make([]SwarmCuratedEvidence, 0, len(cp.Evidence))
		for _, ev := range cp.Evidence {
			ev.ID = strings.TrimSpace(ev.ID)
			ev.Category = normalizeEvidenceCategory(ev.Category, ev.Kind, ev.Title+" "+ev.Value)
			ev.Kind = strings.TrimSpace(ev.Kind)
			ev.Title = cleanText(ev.Title, 240)
			ev.Value = cleanText(ev.Value, 1200)
			ev.Evidence = cleanText(ev.Evidence, 800)
			ev.SourceType = strings.TrimSpace(ev.SourceType)
			ev.Confidence = clampInt(ev.Confidence, 0, 100)
			ev.ArtifactPath = strings.TrimSpace(ev.ArtifactPath)
			if ev.Title == "" && ev.Value == "" {
				continue
			}
			cleaned = append(cleaned, ev)
		}
		cp.Evidence = cleaned
	}

	if len(cp.Artifacts) > 0 {
		cleaned := make([]SwarmCuratedArtifact, 0, len(cp.Artifacts))
		for _, art := range cp.Artifacts {
			art.ID = strings.TrimSpace(art.ID)
			art.Name = strings.TrimSpace(art.Name)
			art.Path = strings.TrimSpace(art.Path)
			if art.Path == "" && art.Name == "" {
				continue
			}
			if art.Path != "" && hasTraversalSegment(art.Path) {
				continue
			}
			art.Category = normalizeArtifactCategory(art.Category, art.Path, art.Kind, art.Source)
			art.Kind = strings.TrimSpace(art.Kind)
			art.SHA256Prefix = strings.TrimSpace(art.SHA256Prefix)
			art.Source = strings.TrimSpace(art.Source)
			cleaned = append(cleaned, art)
		}
		cp.Artifacts = cleaned
	}

	if len(cp.SelectedIntel) > 0 {
		cp.SelectedIntel = cleanIntelItems(cp.SelectedIntel, redact)
	}

	if strings.TrimSpace(cp.CreatedAt) == "" {
		cp.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	return cp
}

// resolveCuratedTargetRoles resolves which roles should receive curated context
// and run when a RunSwarm request includes CuratedContext.
func resolveCuratedTargetRoles(curated *SwarmCuratedContext, explicitTargets []string, lanes []SwarmAgentLane) []string {
	if len(explicitTargets) > 0 {
		return normalizeSwarmTargetRoles(explicitTargets)
	}
	if curated != nil && len(curated.TargetRoles) > 0 {
		return normalizeSwarmTargetRoles(curated.TargetRoles)
	}
	if curated == nil {
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(curated.SourceRole), "external_intel") {
		if len(lanes) > 0 {
			out := make([]string, 0, len(lanes))
			for _, ln := range lanes {
				out = append(out, ln.Role)
			}
			return normalizeSwarmTargetRoles(out)
		}
		return []string{SwarmRoleStatic}
	}
	srcPhase := curated.SourcePhase
	if srcPhase <= 0 {
		srcPhase = swarmRolePhaseOrder(curated.SourceRole)
	}
	var downstream []string
	if len(lanes) > 0 && srcPhase >= 1 && srcPhase <= 4 {
		for _, ln := range lanes {
			if ln.Phase > srcPhase {
				downstream = append(downstream, ln.Role)
			}
		}
	}
	if len(downstream) == 0 {
		downstream = recommendedDownstreamRoles(curated.SourceRole)
	}
	out := normalizeSwarmTargetRoles(downstream)
	sort.Slice(out, func(i, j int) bool {
		return swarmRolePhaseOrder(out[i]) < swarmRolePhaseOrder(out[j])
	})
	return out
}

// hasCuratedContextGateSatisfaction returns true when a lane carries an
// operator-curated upstream context containing verified evidence, an explicit
// conclusion excerpt, or verified on-disk artifacts.
func hasCuratedContextGateSatisfaction(ln SwarmAgentLane) bool {
	ctx := ln.InjectedContext
	if ctx == nil {
		return false
	}
	if ctx.IncludeConclusion && strings.TrimSpace(ctx.ConclusionExcerpt) != "" {
		return true
	}
	for _, ev := range ctx.Evidence {
		if ev.Verified {
			return true
		}
	}
	for _, art := range ctx.Artifacts {
		if art.Verified && art.ExistsOnDisk {
			return true
		}
	}
	return false
}

// BuildSwarmStageDossier assembles a structured, redacted, credibility-scored
// dossier for a specialist role from the swarm session, case metadata, and
// workspace filesystem.
func BuildSwarmStageDossier(sess *SwarmSession, caseObj *notes.Case, workspaceDir string, role string) *SwarmStageDossier {
	canonRole := canonicalizeSwarmRole(role)
	if canonRole == "" {
		if strings.TrimSpace(role) == "" {
			canonRole = SwarmRoleStatic
		} else {
			canonRole = strings.ToLower(strings.TrimSpace(role))
		}
	}
	phase := swarmRolePhaseOrder(canonRole)
	if phase == 99 {
		phase = 0
	}

	dossier := &SwarmStageDossier{
		Role:                  canonRole,
		Phase:                 phase,
		Status:                SwarmLaneStatusPending,
		ProcessSteps:          []SwarmProcessStepSummary{},
		EvidenceGroups:        make([]SwarmEvidenceGroup, 0, len(canonicalEvidenceCategories)),
		ArtifactGroups:        make([]SwarmArtifactGroup, 0, len(canonicalArtifactCategories)),
		RecommendedDownstream: recommendedDownstreamRoles(canonRole),
		SelectableDownstream:  selectableDownstreamRoles(),
		GeneratedAt:           time.Now().UTC().Format(time.RFC3339),
	}

	if sess != nil {
		dossier.CaseID = strings.TrimSpace(sess.CaseID)
		dossier.SessionID = strings.TrimSpace(sess.ID)
		dossier.HandoffHistory = cloneSwarmHandoffHistory(sess.HandoffHistory)
	}
	if dossier.CaseID == "" && caseObj != nil {
		dossier.CaseID = strings.TrimSpace(caseObj.ID)
	}

	var lane *SwarmAgentLane
	if sess != nil {
		if found, ok := findLaneByRole(sess, canonRole); ok {
			lane = found
		}
	}

	toolTotal := 0
	toolSucceeded := 0
	toolFailed := 0

	if lane != nil {
		if lane.Phase > 0 {
			dossier.Phase = lane.Phase
			phase = lane.Phase
		}
		if st := strings.TrimSpace(lane.Status); st != "" {
			dossier.Status = st
		}
		if strings.TrimSpace(lane.Verdict) != "" || lane.Status == SwarmLaneStatusCompleted {
			dossier.Verdict = normalizeVerdict(lane.Verdict, lane.Conclusion)
		}
		dossier.Confidence = normalizeConfidencePct(lane.Confidence)
		dossier.Model = strings.TrimSpace(lane.Model)
		dossier.Conclusion = redactTextSafe(strings.TrimSpace(lane.Conclusion))
		dossier.GateStatus = strings.TrimSpace(lane.GateStatus)
		dossier.GateReason = strings.TrimSpace(lane.GateReason)
		dossier.StepCount = len(lane.Steps)
		totalTok := lane.TotalTokens
		if totalTok <= 0 {
			totalTok = lane.PromptTokens + lane.CompletionTokens
		}
		dossier.TotalTokens = totalTok
		dossier.DurationMs = lane.ElapsedMs
		dossier.InjectedContext = lane.InjectedContext.Clone()

		var stepDurSum int64
		for i, st := range lane.Steps {
			summary := buildProcessStepSummary(i, st)
			dossier.ProcessSteps = append(dossier.ProcessSteps, summary)
			stepDurSum += summary.DurationMs
			if summary.Tool != "" {
				toolTotal++
				if summary.Status == "error" || summary.Error != "" {
					toolFailed++
				} else if summary.Status == "done" {
					toolSucceeded++
				}
			}
		}
		if dossier.DurationMs <= 0 && stepDurSum > 0 {
			dossier.DurationMs = stepDurSum
		}
	}

	// Collect & categorize structured evidence across all sources.
	evGroups, verifiedEv, totalEv := collectStageEvidenceGroups(
		sess, lane, caseObj, canonRole, phase, dossier.Verdict, dossier.Confidence, toolSucceeded,
	)
	dossier.EvidenceGroups = evGroups

	// Collect, verify on-disk, and categorize concrete artifacts.
	artGroups, verifiedArt, totalArt := collectStageArtifactGroups(
		sess, lane, caseObj, workspaceDir, canonRole, phase,
	)
	dossier.ArtifactGroups = artGroups

	// Compute deterministic weighted credibility score and factual reasons.
	dossier.Credibility = computeStageCredibility(
		sess, lane, dossier.Status, dossier.Verdict, dossier.Confidence,
		toolTotal, toolSucceeded, toolFailed,
		verifiedEv, totalEv, verifiedArt, totalArt,
	)

	return dossier
}

func buildProcessStepSummary(idx int, st AgentStep) SwarmProcessStepSummary {
	stepIndex := st.Index
	if stepIndex <= 0 {
		stepIndex = idx + 1
	}
	status := normalizeProcessStepStatus(st.Status, st.Error)
	argsJSON := ""
	if len(st.ToolArgs) > 0 {
		if raw, err := json.Marshal(st.ToolArgs); err == nil {
			argsJSON = handoffTruncateRunes(redactTextSafe(string(raw)), maxStepArgsPreviewRunes)
		}
	}
	return SwarmProcessStepSummary{
		Index:         stepIndex,
		Tool:          strings.TrimSpace(st.Tool),
		Status:        status,
		Plan:          handoffTruncateRunes(redactTextSafe(strings.TrimSpace(st.Plan)), maxStepPlanPreviewRunes),
		Thinking:      handoffTruncateRunes(redactTextSafe(strings.TrimSpace(st.Thinking)), maxStepThinkingPreviewRunes),
		ToolArgsJSON:  argsJSON,
		OutputPreview: handoffTruncateRunes(redactTextSafe(strings.TrimSpace(st.Output)), maxStepOutputPreviewRunes),
		Error:         handoffTruncateRunes(redactTextSafe(strings.TrimSpace(st.Error)), maxStepErrorPreviewRunes),
		DurationMs:    st.DurationMs,
		Cached:        st.Cached,
	}
}

func normalizeProcessStepStatus(rawStatus, errMsg string) string {
	switch strings.ToLower(strings.TrimSpace(rawStatus)) {
	case "error", "failed":
		return "error"
	case "skipped":
		return "skipped"
	case "running", "thinking", "awaiting_approval":
		return "running"
	case "done", "completed", "success":
		if strings.TrimSpace(errMsg) != "" {
			return "error"
		}
		return "done"
	default:
		if strings.TrimSpace(errMsg) != "" {
			return "error"
		}
		return "done"
	}
}

// --- Structured Evidence Categorization & Deduplication ---

func collectStageEvidenceGroups(
	sess *SwarmSession,
	lane *SwarmAgentLane,
	caseObj *notes.Case,
	role string,
	phase int,
	laneVerdict string,
	laneConf int,
	toolSucceeded int,
) ([]SwarmEvidenceGroup, int, int) {
	byCategory := make(map[string][]SwarmCuratedEvidence, len(canonicalEvidenceCategories))
	indexByDedupKey := make(map[string]int)

	addOrMerge := func(item SwarmCuratedEvidence) {
		item.Title = redactTextSafe(strings.TrimSpace(item.Title))
		item.Value = redactTextSafe(strings.TrimSpace(item.Value))
		item.Evidence = redactTextSafe(strings.TrimSpace(item.Evidence))
		item.ArtifactPath = strings.TrimSpace(item.ArtifactPath)
		if item.Title == "" && item.Value == "" {
			return
		}
		if item.Title == "" {
			item.Title = handoffTruncateRunes(item.Value, 72)
		}
		item.Category = normalizeEvidenceCategory(item.Category, item.Kind, item.Title+" "+item.Value)
		item.Confidence = clampInt(item.Confidence, 0, 100)
		if item.ID == "" {
			item.ID = "ev-" + shortDeterministicID(item.Category+"|"+item.Title+"|"+item.Value)
		}

		dedupTarget := item.Value
		if dedupTarget == "" {
			dedupTarget = item.Title
		}
		key := item.Category + "|" + normalizeDedupToken(dedupTarget)
		if existingIdx, dup := indexByDedupKey[key]; dup {
			cur := &byCategory[item.Category][existingIdx]
			if evidenceSourceRank(item.SourceType) > evidenceSourceRank(cur.SourceType) {
				cur.ID = item.ID
				cur.SourceType = item.SourceType
				if item.Kind != "" {
					cur.Kind = item.Kind
				}
				if item.Title != "" {
					cur.Title = item.Title
				}
			}
			cur.Verified = cur.Verified || item.Verified
			cur.Recommended = cur.Recommended || item.Recommended
			if item.Confidence > cur.Confidence {
				cur.Confidence = item.Confidence
			}
			if item.Revision > cur.Revision {
				cur.Revision = item.Revision
			}
			if len(item.Evidence) > len(cur.Evidence) {
				cur.Evidence = item.Evidence
			}
			if cur.ArtifactPath == "" && item.ArtifactPath != "" {
				cur.ArtifactPath = item.ArtifactPath
			}
			return
		}

		indexByDedupKey[key] = len(byCategory[item.Category])
		byCategory[item.Category] = append(byCategory[item.Category], item)
	}

	// 1. Shared Blackboard entries belonging to this stage/role.
	if sess != nil {
		for _, entry := range sess.Blackboard {
			if !blackboardMatchesStage(entry, role, phase) {
				continue
			}
			isUserRevised := strings.EqualFold(strings.TrimSpace(entry.UpdatedBy), "user") || entry.Revision > 0
			hasHardEvidence := strings.TrimSpace(entry.Evidence) != "" || strings.TrimSpace(entry.ArtifactPath) != ""
			verified := entry.Verified || isUserRevised || (hasHardEvidence && laneVerdict == HarnessVerdictConfirmed && (toolSucceeded > 0 || laneConf >= 75))

			conf := laneConf
			switch {
			case isUserRevised:
				if conf < 95 {
					conf = 95
				}
			case entry.Verified:
				if conf < 90 {
					conf = 90
				}
			case verified:
				if conf < 80 {
					conf = 80
				}
			case hasHardEvidence:
				if conf == 0 {
					conf = 65
				} else if conf > 74 {
					conf = 74
				}
			default:
				if conf == 0 {
					conf = 45
				} else if conf > 60 {
					conf = 60
				}
			}
			if laneVerdict == HarnessVerdictUnproven && !entry.Verified && !isUserRevised {
				if conf > 45 {
					conf = 45
				}
			}

			cat := normalizeEvidenceCategory("", entry.Kind, entry.Title+" "+entry.Value)
			evText := strings.TrimSpace(entry.Evidence)
			if evText == "" {
				evText = strings.TrimSpace(entry.Detail)
			}
			recommended := verified || isUserRevised || conf >= 75
			addOrMerge(SwarmCuratedEvidence{
				ID:           strings.TrimSpace(entry.ID),
				Category:     cat,
				Kind:         strings.TrimSpace(entry.Kind),
				Title:        entry.Title,
				Value:        entry.Value,
				Evidence:     evText,
				SourceType:   "blackboard",
				Verified:     verified,
				Confidence:   conf,
				Revision:     entry.Revision,
				Recommended:  recommended,
				ArtifactPath: entry.ArtifactPath,
			})
		}
	}

	// 2. Lane key findings.
	if lane != nil {
		for _, rawFinding := range lane.KeyFindings {
			finding := strings.TrimSpace(rawFinding)
			if finding == "" {
				continue
			}
			title, val := splitFindingTitleValue(finding)
			cat := inferEvidenceCategoryFromText(finding)
			verified := laneVerdict == HarnessVerdictConfirmed && toolSucceeded > 0
			conf := laneConf
			if conf == 0 {
				if laneVerdict == HarnessVerdictConfirmed {
					conf = 80
				} else if laneVerdict == HarnessVerdictConditional {
					conf = 60
				} else {
					conf = 40
				}
			}
			if laneVerdict == HarnessVerdictUnproven && conf > 45 {
				conf = 45
			}
			recommended := verified || conf >= 75
			addOrMerge(SwarmCuratedEvidence{
				Category:    cat,
				Kind:        "finding",
				Title:       title,
				Value:       val,
				Evidence:    fmt.Sprintf("Reported by %s key findings", role),
				SourceType:  "lane_finding",
				Verified:    verified,
				Confidence:  conf,
				Recommended: recommended,
			})
		}
	}

	// 3. Case Artifacts and Case Notes matching stage module/phase.
	if caseObj != nil {
		for _, art := range caseObj.Artifacts {
			if !caseArtifactMatchesStage(art, role, phase) {
				continue
			}
			cat := mapCaseArtifactKindToCategory(art.Kind, art.Label+" "+art.Value)
			verified := art.Pinned
			conf := 70
			if verified {
				conf = 88
			}
			recommended := verified || conf >= 75
			addOrMerge(SwarmCuratedEvidence{
				ID:          strings.TrimSpace(art.ID),
				Category:    cat,
				Kind:        strings.TrimSpace(art.Kind),
				Title:       art.Label,
				Value:       art.Value,
				Evidence:    strings.TrimSpace(art.Note),
				SourceType:  "case_artifact",
				Verified:    verified,
				Confidence:  conf,
				Recommended: recommended,
			})
		}

		for _, note := range caseObj.Notes {
			if !caseNoteMatchesStage(note, role, phase) {
				continue
			}
			content := strings.TrimSpace(note.Content)
			title := strings.TrimSpace(note.Title)
			if title == "" && content == "" {
				continue
			}
			cat := inferEvidenceCategoryFromText(title + " " + content)
			verified := note.Pinned
			conf := 65
			if verified {
				conf = 85
			}
			recommended := verified || conf >= 75
			addOrMerge(SwarmCuratedEvidence{
				ID:          strings.TrimSpace(note.ID),
				Category:    cat,
				Kind:        strings.TrimSpace(note.Category),
				Title:       title,
				Value:       handoffTruncateRunes(content, 480),
				Evidence:    strings.TrimSpace(note.Module),
				SourceType:  "case_note",
				Verified:    verified,
				Confidence:  conf,
				Recommended: recommended,
			})
		}
	}

	groups := make([]SwarmEvidenceGroup, 0, len(canonicalEvidenceCategories))
	verifiedCount := 0
	totalCount := 0
	for _, cat := range canonicalEvidenceCategories {
		items := byCategory[cat]
		if items == nil {
			items = []SwarmCuratedEvidence{}
		}
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].Verified != items[j].Verified {
				return items[i].Verified
			}
			if items[i].Revision != items[j].Revision {
				return items[i].Revision > items[j].Revision
			}
			if items[i].Recommended != items[j].Recommended {
				return items[i].Recommended
			}
			if items[i].Confidence != items[j].Confidence {
				return items[i].Confidence > items[j].Confidence
			}
			if items[i].Title != items[j].Title {
				return items[i].Title < items[j].Title
			}
			return items[i].Value < items[j].Value
		})
		for _, item := range items {
			totalCount++
			if item.Verified {
				verifiedCount++
			}
		}
		groups = append(groups, SwarmEvidenceGroup{
			Category: cat,
			Items:    items,
		})
	}
	return groups, verifiedCount, totalCount
}

func blackboardMatchesStage(entry SwarmBlackboardEntry, role string, phase int) bool {
	entryRole := canonicalizeSwarmRole(entry.Role)
	if entryRole != "" && entryRole == role {
		return true
	}
	if entry.Phase > 0 && phase > 0 && entry.Phase == phase {
		return true
	}
	if entryRole == "" && phase > 0 && resolveBlackboardEntryPhase(entry) == phase {
		return true
	}
	return false
}

func moduleMatchesStage(module string, role string, phase int) bool {
	m := strings.ToLower(strings.TrimSpace(module))
	if m == "" {
		return false
	}
	if canonicalizeSwarmRole(m) == role {
		return true
	}
	switch phase {
	case 1:
		for _, tok := range []string{"static", "defense", "deobf", "jadx", "native", "elf", "dex", "apk", "step-1", "step-2"} {
			if strings.Contains(m, tok) {
				return true
			}
		}
	case 2:
		for _, tok := range []string{"dynamic", "frida", "flow", "trace", "capture", "device", "adb", "hook", "step-3", "step-4"} {
			if strings.Contains(m, tok) {
				return true
			}
		}
	case 3:
		for _, tok := range []string{"algo", "crypto", "emulate", "unidbg", "qiling", "parity", "solver", "step-5"} {
			if strings.Contains(m, tok) {
				return true
			}
		}
	case 4:
		for _, tok := range []string{"deploy", "gateway", "service", "deliver", "docker", "openapi", "step-6"} {
			if strings.Contains(m, tok) {
				return true
			}
		}
	}
	return false
}

func caseArtifactMatchesStage(art notes.Artifact, role string, phase int) bool {
	if strings.TrimSpace(art.Module) != "" {
		return moduleMatchesStage(art.Module, role, phase)
	}
	switch strings.ToLower(strings.TrimSpace(art.Kind)) {
	case notes.ArtifactKindAddress, notes.ArtifactKindSymbol, notes.ArtifactKindIoC:
		return phase == 1
	case notes.ArtifactKindHook, notes.ArtifactKindAPI:
		return phase == 2
	case notes.ArtifactKindKey, notes.ArtifactKindSecret:
		return phase == 3
	default:
		return phase == 1
	}
}

func caseNoteMatchesStage(note notes.NoteEntry, role string, phase int) bool {
	if strings.TrimSpace(note.Module) != "" {
		return moduleMatchesStage(note.Module, role, phase)
	}
	for _, tag := range note.Tags {
		if moduleMatchesStage(tag, role, phase) {
			return true
		}
	}
	return false
}

func mapCaseArtifactKindToCategory(kind, fallbackText string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case notes.ArtifactKindAddress, notes.ArtifactKindSymbol:
		return SwarmEvidenceCategorySymbols
	case notes.ArtifactKindAPI:
		return SwarmEvidenceCategoryEndpoints
	case notes.ArtifactKindKey, notes.ArtifactKindSecret:
		return SwarmEvidenceCategoryCrypto
	case notes.ArtifactKindHook:
		return SwarmEvidenceCategoryHooks
	case notes.ArtifactKindIoC:
		return SwarmEvidenceCategoryFindings
	default:
		return inferEvidenceCategoryFromText(fallbackText)
	}
}

func normalizeEvidenceCategory(rawCategory, rawKind, fallbackText string) string {
	for _, raw := range []string{rawCategory, rawKind} {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case SwarmEvidenceCategorySymbols, "symbol", "address", "offset", "jni", "native":
			return SwarmEvidenceCategorySymbols
		case SwarmEvidenceCategoryEndpoints, "endpoint", "api", "url", "gateway", "route":
			return SwarmEvidenceCategoryEndpoints
		case SwarmEvidenceCategoryCrypto, "key", "secret", "cipher", "algorithm", "sign", "signature":
			return SwarmEvidenceCategoryCrypto
		case SwarmEvidenceCategoryHooks, "hook", "frida", "trace":
			return SwarmEvidenceCategoryHooks
		case SwarmEvidenceCategoryParity, "verify", "verification", "replay":
			return SwarmEvidenceCategoryParity
		case SwarmEvidenceCategoryFindings, "finding", "ioc", "deploy":
			return SwarmEvidenceCategoryFindings
		}
	}
	return inferEvidenceCategoryFromText(fallbackText)
}

func inferEvidenceCategoryFromText(text string) string {
	t := strings.TrimSpace(text)
	if t == "" {
		return SwarmEvidenceCategoryFindings
	}
	switch {
	case reParityHint.MatchString(t):
		return SwarmEvidenceCategoryParity
	case reHookHint.MatchString(t):
		return SwarmEvidenceCategoryHooks
	case reEndpointHint.MatchString(t):
		return SwarmEvidenceCategoryEndpoints
	case reCryptoHint.MatchString(t):
		return SwarmEvidenceCategoryCrypto
	case reSymbolHint.MatchString(t):
		return SwarmEvidenceCategorySymbols
	default:
		return SwarmEvidenceCategoryFindings
	}
}

func evidenceSourceRank(src string) int {
	switch src {
	case "blackboard":
		return 4
	case "case_artifact":
		return 3
	case "lane_finding":
		return 2
	case "case_note":
		return 1
	default:
		return 0
	}
}

func splitFindingTitleValue(finding string) (string, string) {
	for _, sep := range []string{": ", "："} {
		if idx := strings.Index(finding, sep); idx > 0 {
			left := strings.TrimSpace(finding[:idx])
			right := strings.TrimSpace(finding[idx+len(sep):])
			if left != "" && right != "" && utf8.RuneCountInString(left) <= 64 {
				return left, right
			}
		}
	}
	return handoffTruncateRunes(finding, 72), finding
}

// --- Structured Artifact Discovery & Safe On-Disk Verification ---

type artifactCandidate struct {
	RawPath    string
	Kind       string
	Source     string
	StepFailed bool
}

func collectStageArtifactGroups(
	sess *SwarmSession,
	lane *SwarmAgentLane,
	caseObj *notes.Case,
	workspaceDir string,
	role string,
	phase int,
) ([]SwarmArtifactGroup, int, int) {
	var candidates []artifactCandidate

	addPathList := func(raw, kind, source string, stepFailed bool) {
		for _, p := range splitArtifactPaths(raw) {
			candidates = append(candidates, artifactCandidate{
				RawPath:    p,
				Kind:       kind,
				Source:     source,
				StepFailed: stepFailed,
			})
		}
	}

	// 1. Blackboard artifact paths matching this stage.
	if sess != nil {
		for _, entry := range sess.Blackboard {
			if !blackboardMatchesStage(entry, role, phase) {
				continue
			}
			if strings.TrimSpace(entry.ArtifactPath) != "" {
				addPathList(entry.ArtifactPath, entry.Kind, "blackboard", false)
			}
			if strings.EqualFold(strings.TrimSpace(entry.Kind), "deploy") && looksLikeFilePath(entry.Value) {
				addPathList(entry.Value, "deploy", "blackboard", false)
			}
		}
	}

	// 2. Tool args & outputs from lane steps.
	if lane != nil {
		for _, st := range lane.Steps {
			stepFailed := normalizeProcessStepStatus(st.Status, st.Error) == "error"
			extracted := extractHandoffArtifactPathsFromStep(st)
			for _, p := range extracted {
				candidates = append(candidates, artifactCandidate{
					RawPath:    p,
					Kind:       inferArtifactKindFromTool(st.Tool, p),
					Source:     strings.TrimSpace(st.Tool),
					StepFailed: stepFailed,
				})
			}
		}
	}

	// 3. TargetAPK & TargetSO from session and case metadata.
	cleanWS := strings.TrimSpace(workspaceDir)
	targetAPK := ""
	targetSO := ""
	var explicitTargets []string
	if sess != nil {
		targetAPK = strings.TrimSpace(sess.TargetAPK)
		targetSO = strings.TrimSpace(sess.TargetSO)
		explicitTargets = append(explicitTargets, targetAPK, targetSO)
	}
	if caseObj != nil {
		caseAPK := strings.TrimSpace(caseObj.TargetAPK)
		caseSO := strings.TrimSpace(caseObj.TargetSO)
		explicitTargets = append(explicitTargets, caseAPK, caseSO)
		if targetAPK == "" {
			targetAPK = caseAPK
		}
		if targetSO == "" {
			targetSO = caseSO
		}
	}
	diskAllowlist := buildArtifactDiskAllowlist(cleanWS, explicitTargets...)

	if targetAPK != "" && (phase == 1 || phase == 2) {
		candidates = append(candidates, artifactCandidate{
			RawPath: targetAPK,
			Kind:    "apk",
			Source:  "case_target",
		})
	}
	if targetSO != "" && (phase == 1 || phase == 3) {
		// Include TargetSO unconditionally when it is a concrete file path; when it is a
		// bare library name (e.g. "libsign.so" inside an APK), include it only if it
		// resolves to an extracted file inside workspaceDir.
		includeSO := strings.ContainsAny(targetSO, `/\`)
		if !includeSO && cleanWS != "" {
			_, _, soExists, _, _ := inspectArtifactOnDisk(targetSO, diskAllowlist)
			includeSO = soExists
		}
		if includeSO {
			candidates = append(candidates, artifactCandidate{
				RawPath: targetSO,
				Kind:    "so",
				Source:  "case_target",
			})
		}
	}

	// 4. Workspace directory files belonging to this stage.
	if cleanWS != "" {
		if files, err := walkConfinedRegularFiles(cleanWS); err == nil {
			limit := len(files)
			if limit > maxDossierWorkspaceScanFiles {
				limit = maxDossierWorkspaceScanFiles
			}
			for _, f := range files[:limit] {
				if !workspaceFileMatchesStage(f.RelPath, role, phase) {
					continue
				}
				candidates = append(candidates, artifactCandidate{
					RawPath: f.RelPath,
					Kind:    inferArtifactKindFromExt(f.RelPath),
					Source:  "workspace",
				})
			}
		}
	}

	// Build audit check lookup map when 4D audit results exist.
	auditChecksByNormPath := make(map[string]ArtifactCheck)
	if sess != nil && sess.LastAudit != nil {
		for _, chk := range sess.LastAudit.ArtifactChecks {
			norm := normalizeArtifactLookupPath(chk.Path)
			if norm != "" {
				auditChecksByNormPath[norm] = chk
			}
		}
	}

	type artifactSlot struct {
		cat string
		idx int
	}
	byCategory := make(map[string][]SwarmCuratedArtifact, len(canonicalArtifactCategories))
	slotByDedupKey := make(map[string]artifactSlot)

	for _, cand := range candidates {
		raw := strings.TrimSpace(cand.RawPath)
		if raw == "" || strings.ContainsRune(raw, '\x00') || isURLString(raw) || hasTraversalSegment(raw) {
			continue
		}

		displayPath, realKey, exists, sizeBytes, shaPrefix := inspectArtifactOnDisk(raw, diskAllowlist)
		if displayPath == "" {
			continue
		}
		cat := normalizeArtifactCategory("", displayPath, cand.Kind, cand.Source)
		kind := strings.TrimSpace(cand.Kind)
		if kind == "" {
			kind = inferArtifactKindFromExt(displayPath)
		}
		name := filepath.Base(filepath.FromSlash(displayPath))
		if name == "" || name == "." || name == "/" {
			name = displayPath
		}

		verified := exists && !cand.StepFailed
		if exists {
			if chk, ok := lookupAuditCheck(auditChecksByNormPath, displayPath, raw); ok {
				verified = chk.Passed
				if shaPrefix == "" && len(chk.SHA256) >= 12 {
					shaPrefix = chk.SHA256[:12]
				}
			}
		}
		recommended := exists && verified

		art := SwarmCuratedArtifact{
			ID:           "art-" + shortDeterministicID(cat+"|"+displayPath),
			Category:     cat,
			Name:         name,
			Path:         displayPath,
			Kind:         kind,
			SizeBytes:    sizeBytes,
			SHA256Prefix: shaPrefix,
			ExistsOnDisk: exists,
			Verified:     verified,
			Recommended:  recommended,
			Source:       strings.TrimSpace(cand.Source),
		}

		dedupKey := realKey
		if dedupKey == "" {
			dedupKey = strings.ToLower(filepath.ToSlash(displayPath))
		}
		if slot, dup := slotByDedupKey[dedupKey]; dup {
			cur := &byCategory[slot.cat][slot.idx]
			cur.ExistsOnDisk = cur.ExistsOnDisk || art.ExistsOnDisk
			cur.Verified = cur.Verified || art.Verified
			cur.Recommended = cur.ExistsOnDisk && cur.Verified
			if cur.SizeBytes == 0 && art.SizeBytes > 0 {
				cur.SizeBytes = art.SizeBytes
			}
			if cur.SHA256Prefix == "" && art.SHA256Prefix != "" {
				cur.SHA256Prefix = art.SHA256Prefix
			}
			if cur.Source == "" || cur.Source == "workspace" {
				if art.Source != "" && art.Source != "workspace" {
					cur.Source = art.Source
				}
			}
			continue
		}

		slotByDedupKey[dedupKey] = artifactSlot{cat: cat, idx: len(byCategory[cat])}
		byCategory[cat] = append(byCategory[cat], art)
	}

	groups := make([]SwarmArtifactGroup, 0, len(canonicalArtifactCategories))
	verifiedCount := 0
	totalCount := 0
	for _, cat := range canonicalArtifactCategories {
		items := byCategory[cat]
		if items == nil {
			items = []SwarmCuratedArtifact{}
		}
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].Recommended != items[j].Recommended {
				return items[i].Recommended
			}
			if items[i].ExistsOnDisk != items[j].ExistsOnDisk {
				return items[i].ExistsOnDisk
			}
			if items[i].Verified != items[j].Verified {
				return items[i].Verified
			}
			if items[i].Name != items[j].Name {
				return items[i].Name < items[j].Name
			}
			return items[i].Path < items[j].Path
		})
		for _, item := range items {
			totalCount++
			if item.ExistsOnDisk && item.Verified {
				verifiedCount++
			}
		}
		groups = append(groups, SwarmArtifactGroup{
			Category: cat,
			Items:    items,
		})
	}
	return groups, verifiedCount, totalCount
}

type artifactDiskAllowlist struct {
	cleanWorkspaceDir string
	realWorkspaceDir  string
	cleanTempDir      string
	realTempDir       string
	rawExplicitFiles  map[string]struct{}
	realExplicitFiles map[string]struct{}
}

func normalizeAbsPathKey(p string) string {
	return strings.ToLower(filepath.ToSlash(filepath.Clean(p)))
}

func buildArtifactDiskAllowlist(workspaceDir string, explicitPaths ...string) artifactDiskAllowlist {
	al := artifactDiskAllowlist{
		rawExplicitFiles:  make(map[string]struct{}),
		realExplicitFiles: make(map[string]struct{}),
	}

	if cleanWS := strings.TrimSpace(workspaceDir); cleanWS != "" && filepath.IsAbs(cleanWS) && !strings.ContainsRune(cleanWS, '\x00') && !hasTraversalSegment(cleanWS) {
		cleanWS = filepath.Clean(cleanWS)
		if wsInfo, err := os.Lstat(cleanWS); err == nil && wsInfo.Mode()&os.ModeSymlink == 0 && wsInfo.IsDir() {
			if realWS, rerr := filepath.EvalSymlinks(cleanWS); rerr == nil && !isSensitiveSystemFilePath(realWS) {
				al.cleanWorkspaceDir = cleanWS
				al.realWorkspaceDir = realWS
			}
		}
	}

	if tmp := strings.TrimSpace(os.TempDir()); tmp != "" && filepath.IsAbs(tmp) {
		cleanTmp := filepath.Clean(tmp)
		if realTmp, rerr := filepath.EvalSymlinks(cleanTmp); rerr == nil && !isSensitiveSystemFilePath(realTmp) {
			al.cleanTempDir = cleanTmp
			al.realTempDir = realTmp
		}
	}

	for _, raw := range explicitPaths {
		t := strings.TrimSpace(raw)
		if t == "" || !filepath.IsAbs(t) || strings.ContainsRune(t, '\x00') || hasTraversalSegment(t) {
			continue
		}
		cleanAbs := filepath.Clean(t)
		if isSensitiveSystemFilePath(cleanAbs) {
			continue
		}
		fi, err := os.Lstat(cleanAbs)
		if err != nil {
			// Record unresolved explicit target path only if its parent does not resolve into sensitive paths.
			if os.IsNotExist(err) {
				if realDir, derr := filepath.EvalSymlinks(filepath.Dir(cleanAbs)); derr != nil || !isSensitiveSystemFilePath(realDir) {
					al.rawExplicitFiles[normalizeAbsPathKey(cleanAbs)] = struct{}{}
				}
			}
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			continue
		}
		realFile, rerr := filepath.EvalSymlinks(cleanAbs)
		if rerr != nil || isSensitiveSystemFilePath(realFile) {
			continue
		}
		al.rawExplicitFiles[normalizeAbsPathKey(cleanAbs)] = struct{}{}
		al.realExplicitFiles[normalizeAbsPathKey(realFile)] = struct{}{}
	}
	return al
}

func (al artifactDiskAllowlist) allowsResolvedAbsPath(realFile string) (inWorkspace bool, allowed bool) {
	if realFile == "" || isSensitiveSystemFilePath(realFile) {
		return false, false
	}
	if al.realWorkspaceDir != "" && ensureStrictSubpathAI(al.realWorkspaceDir, realFile) == nil {
		return true, true
	}
	if al.realTempDir != "" && ensureStrictSubpathAI(al.realTempDir, realFile) == nil {
		return false, true
	}
	if _, ok := al.realExplicitFiles[normalizeAbsPathKey(realFile)]; ok {
		return false, true
	}
	return false, false
}

func (al artifactDiskAllowlist) allowsUnresolvedAbsPath(cleanAbs string) bool {
	if cleanAbs == "" || isSensitiveSystemFilePath(cleanAbs) {
		return false
	}
	if al.cleanWorkspaceDir != "" && ensureStrictSubpathAI(al.cleanWorkspaceDir, cleanAbs) == nil {
		return true
	}
	if al.cleanTempDir != "" && ensureStrictSubpathAI(al.cleanTempDir, cleanAbs) == nil {
		return true
	}
	if _, ok := al.rawExplicitFiles[normalizeAbsPathKey(cleanAbs)]; ok {
		return true
	}
	return false
}

func inspectArtifactOnDisk(rawPath string, al artifactDiskAllowlist) (displayPath, realKey string, exists bool, sizeBytes int64, shaPrefix string) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || strings.ContainsRune(trimmed, '\x00') || hasTraversalSegment(trimmed) {
		return "", "", false, 0, ""
	}

	if filepath.IsAbs(trimmed) {
		cleanAbs := filepath.Clean(trimmed)
		if isSensitiveSystemFilePath(cleanAbs) {
			return "", "", false, 0, ""
		}

		// Resolve symlinks BEFORE checking sensitivity and allowlist confinement so
		// symlinked parent directories (e.g. /tmp/linkdir -> /etc) can never bypass checks.
		realFile, evalErr := filepath.EvalSymlinks(cleanAbs)
		if evalErr != nil {
			if !al.allowsUnresolvedAbsPath(cleanAbs) {
				return "", "", false, 0, ""
			}
			displayPath = cleanAbs
			if al.cleanWorkspaceDir != "" && ensureStrictSubpathAI(al.cleanWorkspaceDir, cleanAbs) == nil {
				if rel, rerr := filepath.Rel(al.cleanWorkspaceDir, cleanAbs); rerr == nil {
					displayPath = filepath.ToSlash(rel)
				}
			}
			return displayPath, normalizeAbsPathKey(cleanAbs), false, 0, ""
		}

		if isSensitiveSystemFilePath(realFile) {
			return "", "", false, 0, ""
		}
		inWorkspace, allowed := al.allowsResolvedAbsPath(realFile)
		if !allowed {
			return "", "", false, 0, ""
		}

		// Reject leaf symlinks and non-regular files (directories, FIFOs, devices).
		leafInfo, lerr := os.Lstat(cleanAbs)
		if lerr != nil || leafInfo.Mode()&os.ModeSymlink != 0 || !leafInfo.Mode().IsRegular() {
			return "", "", false, 0, ""
		}
		realInfo, rerr := os.Lstat(realFile)
		if rerr != nil || realInfo.Mode()&os.ModeSymlink != 0 || !realInfo.Mode().IsRegular() {
			return "", "", false, 0, ""
		}

		displayPath = cleanAbs
		if inWorkspace && al.realWorkspaceDir != "" {
			if rel, relErr := filepath.Rel(al.realWorkspaceDir, realFile); relErr == nil {
				displayPath = filepath.ToSlash(rel)
			}
		}
		realKey = normalizeAbsPathKey(realFile)
		sizeBytes = realInfo.Size()
		shaPrefix = computeBoundedSHA256Prefix(realFile, maxArtifactHashBytes)
		return displayPath, realKey, true, sizeBytes, shaPrefix
	}

	// Relative path: strictly confined inside workspaceDir (no traversal, no symlinks).
	cleanRel := filepath.ToSlash(filepath.Clean(filepath.FromSlash(trimmed)))
	if cleanRel == "" || cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") {
		return "", "", false, 0, ""
	}
	displayPath = cleanRel
	realKey = strings.ToLower(cleanRel)
	if al.cleanWorkspaceDir == "" || al.realWorkspaceDir == "" {
		return displayPath, realKey, false, 0, ""
	}

	// Also support direct filename lookup inside common stage subdirs when a bare name is given.
	candidateRels := []string{cleanRel}
	if !strings.Contains(cleanRel, "/") {
		candidateRels = append(candidateRels,
			"scripts/"+cleanRel,
			"binaries/"+cleanRel,
			"deploy/"+cleanRel,
			"evidence/"+cleanRel,
		)
	}

	for _, relCand := range candidateRels {
		full := filepath.Clean(filepath.Join(al.cleanWorkspaceDir, filepath.FromSlash(relCand)))
		if ensureStrictSubpathAI(al.cleanWorkspaceDir, full) != nil {
			continue
		}
		fi, lerr := os.Lstat(full)
		if lerr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			continue
		}
		realFull, rerr := filepath.EvalSymlinks(full)
		if rerr != nil || isSensitiveSystemFilePath(realFull) || ensureStrictSubpathAI(al.realWorkspaceDir, realFull) != nil {
			continue
		}
		return filepath.ToSlash(relCand), normalizeAbsPathKey(realFull), true, fi.Size(), computeBoundedSHA256Prefix(realFull, maxArtifactHashBytes)
	}

	return displayPath, realKey, false, 0, ""
}

func computeBoundedSHA256Prefix(path string, maxBytes int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxBytes {
		return ""
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBytes+1))
	if err != nil || n > maxBytes {
		return ""
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if len(sum) > 12 {
		return sum[:12]
	}
	return sum
}

func hasTraversalSegment(raw string) bool {
	norm := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func isSensitiveSystemFilePath(cleanAbs string) bool {
	norm := strings.ToLower(filepath.ToSlash(cleanAbs))
	for _, prefix := range []string{
		"/etc/", "/private/etc/",
		"/proc/", "/sys/", "/dev/",
		"/var/db/", "/private/var/db/",
		"/var/run/", "/private/var/run/",
		"/root/", "/boot/",
	} {
		if strings.HasPrefix(norm, prefix) || norm == strings.TrimSuffix(prefix, "/") {
			return true
		}
	}
	return false
}

func splitArtifactPaths(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		t := strings.TrimSpace(strings.Trim(p, `"'`+"`"))
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

func looksLikeFilePath(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" || len(t) > 512 || strings.ContainsAny(t, "\n\r\t") || isURLString(t) {
		return false
	}
	if strings.ContainsAny(t, `/\`) {
		return true
	}
	ext := strings.ToLower(filepath.Ext(t))
	if ext != "" && len(ext) <= 8 {
		return true
	}
	base := strings.ToLower(t)
	return base == "dockerfile" || base == "makefile" || base == "procfile"
}

func extractHandoffArtifactPathsFromStep(st AgentStep) []string {
	var out []string
	toolLower := strings.ToLower(strings.TrimSpace(st.Tool))
	if toolLower == "workspace_file" {
		if action, ok := st.ToolArgs["action"].(string); ok && strings.EqualFold(strings.TrimSpace(action), "delete") {
			return nil
		}
	}

	pathKeys := map[string]bool{
		"path": true, "rel_path": true, "abs_path": true, "file": true, "file_path": true,
		"filepath": true, "script_path": true, "output_path": true, "log_path": true,
		"report_path": true, "apk_path": true, "target_apk": true, "so_path": true,
		"target_so": true, "binary_path": true, "artifact_path": true, "dockerfile": true,
		"compose_path": true, "openapi_path": true, "bundle_path": true,
	}
	listKeys := map[string]bool{
		"paths": true, "files": true, "deployment_paths": true, "artifact_paths": true, "artifacts": true,
	}

	var walkMap func(m map[string]any, depth int)
	walkMap = func(m map[string]any, depth int) {
		if depth > 3 || len(m) == 0 {
			return
		}
		for k, v := range m {
			lk := strings.ToLower(strings.TrimSpace(k))
			switch val := v.(type) {
			case string:
				if pathKeys[lk] && looksLikeFilePath(val) {
					out = append(out, strings.TrimSpace(val))
				}
			case []string:
				if listKeys[lk] {
					for _, s := range val {
						if looksLikeFilePath(s) {
							out = append(out, strings.TrimSpace(s))
						}
					}
				}
			case []any:
				if listKeys[lk] {
					for _, elem := range val {
						switch e := elem.(type) {
						case string:
							if looksLikeFilePath(e) {
								out = append(out, strings.TrimSpace(e))
							}
						case map[string]any:
							walkMap(e, depth+1)
						}
					}
				}
			case map[string]any:
				walkMap(val, depth+1)
			}
		}
	}

	if len(st.ToolArgs) > 0 {
		walkMap(st.ToolArgs, 0)
	}
	if trimmedOut := strings.TrimSpace(st.Output); strings.HasPrefix(trimmedOut, "{") {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(trimmedOut), &parsed); err == nil {
			walkMap(parsed, 0)
		}
	}
	return out
}

func inferArtifactKindFromTool(tool, path string) string {
	tl := strings.ToLower(strings.TrimSpace(tool))
	switch {
	case strings.Contains(tl, "deploy") || strings.Contains(tl, "gateway"):
		return "deploy"
	case strings.Contains(tl, "frida"):
		return "frida_script"
	case strings.Contains(tl, "apk"):
		return "apk"
	case strings.Contains(tl, "disasm") || strings.Contains(tl, "elf"):
		return "so"
	default:
		return inferArtifactKindFromExt(path)
	}
}

func inferArtifactKindFromExt(path string) string {
	base := strings.ToLower(filepath.Base(filepath.FromSlash(path)))
	if base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") ||
		base == "docker-compose.yml" || base == "docker-compose.yaml" ||
		base == "openapi.json" || base == "openapi.yaml" || base == "openapi.yml" {
		return "deploy"
	}
	ext := strings.ToLower(filepath.Ext(base))
	switch ext {
	case ".apk", ".xapk", ".apks":
		return "apk"
	case ".so", ".elf", ".dylib", ".a":
		return "so"
	case ".dex", ".jar", ".oat", ".vdex", ".bin":
		return "binary"
	case ".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".java", ".kt", ".go", ".c", ".cpp":
		return "script"
	case ".log", ".har", ".pcap", ".pcapng":
		return "log"
	case ".md", ".html", ".htm", ".txt":
		return "report"
	case ".json", ".jsonl", ".xml", ".yaml", ".yml":
		return "data"
	default:
		return "file"
	}
}

func normalizeArtifactCategory(rawCategory, path, kind, source string) string {
	switch strings.ToLower(strings.TrimSpace(rawCategory)) {
	case SwarmArtifactCategoryBinaries:
		return SwarmArtifactCategoryBinaries
	case SwarmArtifactCategoryScripts:
		return SwarmArtifactCategoryScripts
	case SwarmArtifactCategoryLogs:
		return SwarmArtifactCategoryLogs
	case SwarmArtifactCategoryDeploy:
		return SwarmArtifactCategoryDeploy
	}

	normPath := strings.ToLower(filepath.ToSlash(strings.TrimSpace(path)))
	base := strings.ToLower(filepath.Base(normPath))
	ext := strings.ToLower(filepath.Ext(base))
	lk := strings.ToLower(strings.TrimSpace(kind))
	ls := strings.ToLower(strings.TrimSpace(source))

	// 1. Deploy artifacts take precedence over generic .json/.yml extensions.
	if lk == "deploy" || lk == "gateway" ||
		strings.Contains(ls, "export_deployment") || strings.Contains(ls, "promote_gateway") ||
		strings.HasPrefix(normPath, "deploy/") || strings.Contains(normPath, "/deploy/") ||
		strings.HasPrefix(normPath, "deployments/") || strings.Contains(normPath, "/deployments/") ||
		base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") ||
		base == "docker-compose.yml" || base == "docker-compose.yaml" ||
		base == "compose.yml" || base == "compose.yaml" ||
		base == "openapi.json" || base == "openapi.yaml" || base == "openapi.yml" ||
		base == "requirements.txt" || base == "package.json" || base == "procfile" {
		return SwarmArtifactCategoryDeploy
	}

	// 2. Binaries.
	switch ext {
	case ".apk", ".xapk", ".apks", ".so", ".dex", ".jar", ".oat", ".vdex", ".elf", ".bin", ".dylib", ".a":
		return SwarmArtifactCategoryBinaries
	}
	switch lk {
	case "apk", "so", "binary", "dex", "elf":
		return SwarmArtifactCategoryBinaries
	}

	// 3. Scripts & source files.
	switch ext {
	case ".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".java", ".kt", ".go", ".c", ".cc", ".cpp", ".h", ".rb", ".lua":
		return SwarmArtifactCategoryScripts
	}
	switch lk {
	case "script", "frida_script", "hook_script", "signer":
		return SwarmArtifactCategoryScripts
	}

	// 4. Logs, traces, reports, and structured dumps.
	return SwarmArtifactCategoryLogs
}

func workspaceFileMatchesStage(relPath, role string, phase int) bool {
	norm := strings.ToLower(filepath.ToSlash(strings.TrimSpace(relPath)))
	if norm == "" || strings.HasPrefix(norm, "archive/") {
		return false
	}
	base := filepath.Base(norm)
	ext := filepath.Ext(base)

	// Explicit directory mapping.
	switch {
	case strings.HasPrefix(norm, "static/"), strings.HasPrefix(norm, "jadx/"),
		strings.HasPrefix(norm, "decompiled/"), strings.HasPrefix(norm, "elf/"),
		strings.HasPrefix(norm, "dex/"), strings.HasPrefix(norm, "binaries/"):
		return phase == 1
	case strings.HasPrefix(norm, "dynamic/"), strings.HasPrefix(norm, "frida/"),
		strings.HasPrefix(norm, "hooks/"), strings.HasPrefix(norm, "traces/"),
		strings.HasPrefix(norm, "flows/"), strings.HasPrefix(norm, "captures/"):
		return phase == 2
	case strings.HasPrefix(norm, "algo/"), strings.HasPrefix(norm, "emulate/"),
		strings.HasPrefix(norm, "unidbg/"), strings.HasPrefix(norm, "qiling/"),
		strings.HasPrefix(norm, "parity/"):
		return phase == 3
	case strings.HasPrefix(norm, "deploy/"), strings.HasPrefix(norm, "deployments/"),
		strings.HasPrefix(norm, "gateway/"), strings.HasPrefix(norm, "docker/"):
		return phase == 4
	}

	// Deploy filenames.
	if base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") ||
		base == "docker-compose.yml" || base == "docker-compose.yaml" ||
		base == "openapi.json" || base == "openapi.yaml" || base == "openapi.yml" ||
		base == "requirements.txt" || base == "package.json" {
		return phase == 4
	}

	// Binaries default to static analysis.
	switch ext {
	case ".apk", ".xapk", ".apks", ".so", ".dex", ".jar", ".elf", ".oat", ".vdex":
		return phase == 1
	case ".asm", ".s", ".disasm":
		return phase == 1
	}

	// Keyword-based attribution on path/filename.
	switch {
	case containsAnySubstring(norm, "frida", "hook", "trace", "capture", "flow", "pinning", "bypass", "logcat", "dynamic"):
		return phase == 2
	case containsAnySubstring(norm, "sign", "algo", "crypto", "decrypt", "encrypt", "parity", "repro", "unidbg", "qiling", "solver", "hmac", "aes"):
		return phase == 3
	case containsAnySubstring(norm, "deploy", "gateway", "docker", "openapi", "service"):
		return phase == 4
	case containsAnySubstring(norm, "static", "jadx", "disasm", "elf", "jni", "deobf", "manifest", "ollvm"):
		return phase == 1
	}

	// Sensible extension defaults when no stage keyword is present.
	switch ext {
	case ".js", ".mjs", ".log", ".har", ".pcap", ".pcapng":
		return phase == 2
	case ".py":
		return phase == 3
	case ".md", ".html", ".htm":
		return phase == 4
	}
	return phase == 1
}

func normalizeArtifactLookupPath(p string) string {
	clean := strings.ToLower(filepath.ToSlash(strings.TrimSpace(p)))
	clean = strings.TrimPrefix(clean, "workspace/")
	clean = strings.TrimPrefix(clean, "deployment/")
	clean = strings.TrimPrefix(clean, "writeup/")
	return clean
}

func lookupAuditCheck(checks map[string]ArtifactCheck, displayPath, rawPath string) (ArtifactCheck, bool) {
	if len(checks) == 0 {
		return ArtifactCheck{}, false
	}
	for _, cand := range []string{
		normalizeArtifactLookupPath(displayPath),
		normalizeArtifactLookupPath(rawPath),
		strings.ToLower(filepath.Base(filepath.FromSlash(displayPath))),
	} {
		if chk, ok := checks[cand]; ok {
			return chk, true
		}
	}
	return ArtifactCheck{}, false
}

// --- Credibility Computation ---

func computeStageCredibility(
	sess *SwarmSession,
	lane *SwarmAgentLane,
	status string,
	verdict string,
	laneConf int,
	toolTotal int,
	toolSucceeded int,
	toolFailed int,
	verifiedEv int,
	totalEv int,
	verifiedArt int,
	totalArt int,
) SwarmStageCredibility {
	cred := SwarmStageCredibility{
		Level:             SwarmCredibilityLow,
		Verdict:           verdict,
		Confidence:        laneConf,
		ToolTotal:         toolTotal,
		ToolSucceeded:     toolSucceeded,
		ToolFailed:        toolFailed,
		VerifiedEvidence:  verifiedEv,
		TotalEvidence:     totalEv,
		VerifiedArtifacts: verifiedArt,
		TotalArtifacts:    totalArt,
		Reasons:           []string{},
	}

	if sess != nil && sess.LastAudit != nil {
		cred.Audit4DScore = clampInt(sess.LastAudit.OverallScore, 0, 100)
		cred.AuditFixationRisk = strings.ToLower(strings.TrimSpace(sess.LastAudit.FixationRiskLevel))
	}

	hasRun := lane != nil && (len(lane.Steps) > 0 ||
		strings.TrimSpace(lane.Conclusion) != "" ||
		strings.TrimSpace(lane.Verdict) != "" ||
		(status != "" && status != SwarmLaneStatusPending && status != SwarmLaneStatusWaitingDeps))

	if !hasRun && totalEv == 0 && totalArt == 0 {
		stLabel := status
		if stLabel == "" {
			stLabel = SwarmLaneStatusPending
		}
		cred.Score = 0
		cred.Level = SwarmCredibilityLow
		cred.Reasons = append(cred.Reasons, fmt.Sprintf("Stage has not executed yet (status: %s).", stLabel))
		return cred
	}

	weightedSum := 0.0
	totalWeight := 0.0
	addComponent := func(scoreVal float64, weight float64) {
		weightedSum += scoreVal * weight
		totalWeight += weight
	}

	// 1. Verdict signal (weight 25).
	switch verdict {
	case HarnessVerdictConfirmed:
		addComponent(95, 25)
		cred.Reasons = append(cred.Reasons, fmt.Sprintf("Stage verdict is confirmed with %d%% reported confidence.", laneConf))
	case HarnessVerdictConditional:
		addComponent(60, 25)
		cred.Reasons = append(cred.Reasons, fmt.Sprintf("Stage verdict is conditional with %d%% reported confidence.", laneConf))
	case HarnessVerdictUnproven:
		addComponent(20, 25)
		cred.Reasons = append(cred.Reasons, fmt.Sprintf("Stage verdict is unproven with %d%% reported confidence.", laneConf))
	default:
		if status == SwarmLaneStatusCompleted {
			addComponent(50, 25)
		} else {
			addComponent(25, 25)
		}
		cred.Reasons = append(cred.Reasons, fmt.Sprintf("Stage status is %s with %d%% reported confidence.", status, laneConf))
	}

	// 2. Lane confidence signal (weight 20).
	if laneConf > 0 || hasRun {
		addComponent(float64(laneConf), 20)
	}

	// 3. Tool execution success rate (weight 20 when tools ran, else weight 10 penalty).
	if toolTotal > 0 {
		rate := float64(toolSucceeded) * 100.0 / float64(toolTotal)
		addComponent(rate, 20)
		if toolFailed > 0 {
			cred.Reasons = append(cred.Reasons, fmt.Sprintf("Tool verification: %d/%d tool calls succeeded (%d failed).", toolSucceeded, toolTotal, toolFailed))
		} else {
			cred.Reasons = append(cred.Reasons, fmt.Sprintf("Tool verification: %d/%d tool calls succeeded.", toolSucceeded, toolTotal))
		}
	} else if hasRun {
		addComponent(35, 10)
		cred.Reasons = append(cred.Reasons, "No tool calls were executed in this stage.")
	}

	// 4. Verified evidence ratio (weight 20 when evidence exists, else weight 10 penalty).
	if totalEv > 0 {
		ratio := float64(verifiedEv) * 100.0 / float64(totalEv)
		addComponent(ratio, 20)
		cred.Reasons = append(cred.Reasons, fmt.Sprintf("Evidence grounding: %d/%d structured items verified.", verifiedEv, totalEv))
	} else if hasRun {
		addComponent(25, 10)
		cred.Reasons = append(cred.Reasons, "No structured evidence items recorded for this stage.")
	}

	// 5. Verified on-disk artifacts (weight 10 when artifacts discovered).
	if totalArt > 0 {
		ratio := float64(verifiedArt) * 100.0 / float64(totalArt)
		addComponent(ratio, 10)
		missing := totalArt - verifiedArt
		if missing > 0 {
			cred.Reasons = append(cred.Reasons, fmt.Sprintf("Artifact integrity: %d/%d artifacts verified on disk (%d missing or unverified).", verifiedArt, totalArt, missing))
		} else {
			cred.Reasons = append(cred.Reasons, fmt.Sprintf("Artifact integrity: %d/%d artifacts verified on disk.", verifiedArt, totalArt))
		}
	}

	// 6. 4D Anti-Narrative-Fixation audit score (weight 15 when available).
	if sess != nil && sess.LastAudit != nil && cred.Audit4DScore > 0 {
		addComponent(float64(cred.Audit4DScore), 15)
		if cred.AuditFixationRisk != "" {
			cred.Reasons = append(cred.Reasons, fmt.Sprintf("4D audit score: %d/100 (fixation risk: %s).", cred.Audit4DScore, cred.AuditFixationRisk))
		} else {
			cred.Reasons = append(cred.Reasons, fmt.Sprintf("4D audit score: %d/100.", cred.Audit4DScore))
		}
	}

	score := 0
	if totalWeight > 0 {
		score = int(math.Round(weightedSum / totalWeight))
	}

	// Guardrails against hallucinated confidence or fixation risk.
	if toolTotal > 0 && toolSucceeded == 0 {
		score -= 15
		cred.Reasons = append(cred.Reasons, "All tool calls failed in this stage (-15 penalty).")
	}
	if cred.AuditFixationRisk == "high" {
		score -= 12
		cred.Reasons = append(cred.Reasons, "High narrative fixation risk flagged by 4D audit (-12 penalty).")
	} else if cred.AuditFixationRisk == "moderate" {
		score -= 5
	}
	if verdict == HarnessVerdictUnproven && score > 44 {
		score = 44
	}
	if status == SwarmLaneStatusError || status == SwarmLaneStatusBlockedDeps || status == SwarmLaneStatusCancelled {
		if score > 44 {
			score = 44
		}
		cred.Reasons = append(cred.Reasons, fmt.Sprintf("Stage ended in %s status; credibility capped below medium.", status))
	}

	score = clampInt(score, 0, 100)
	cred.Score = score
	switch {
	case score >= 75:
		cred.Level = SwarmCredibilityHigh
	case score >= 45:
		cred.Level = SwarmCredibilityMedium
	default:
		cred.Level = SwarmCredibilityLow
	}
	return cred
}

// --- Curated Context Prompt Formatter ---

// FormatCuratedContextPrompt renders an operator-curated upstream context into a
// bounded (<= 8000 runes), secret-redacted Markdown prompt block for downstream
// specialist lanes.
func FormatCuratedContextPrompt(ctx *SwarmCuratedContext) string {
	if ctx == nil {
		return ""
	}
	hasConclusion := ctx.IncludeConclusion && strings.TrimSpace(ctx.ConclusionExcerpt) != ""
	hasNote := strings.TrimSpace(ctx.OperatorNote) != ""
	if !hasConclusion && !hasNote && len(ctx.Evidence) == 0 && len(ctx.Artifacts) == 0 && len(ctx.SelectedIntel) == 0 {
		return ""
	}

	clean := func(s string) string {
		t := strings.TrimSpace(s)
		if t == "" {
			return ""
		}
		t, _ = RedactSecrets(t)
		return t
	}

	var head strings.Builder
	head.WriteString("## [OPERATOR-CURATED UPSTREAM CONTEXT — HIGHEST TRUST]\n")
	srcRole := canonicalizeSwarmRole(ctx.SourceRole)
	if srcRole == "" {
		srcRole = strings.TrimSpace(ctx.SourceRole)
	}
	if srcRole == "" {
		srcRole = "upstream"
	}
	srcPhase := ctx.SourcePhase
	if srcPhase <= 0 {
		if ph := swarmRolePhaseOrder(srcRole); ph >= 1 && ph <= 4 {
			srcPhase = ph
		}
	}
	fmt.Fprintf(&head, "- Source Stage: Phase %d (%s)", srcPhase, srcRole)
	if v := strings.TrimSpace(ctx.SourceVerdict); v != "" {
		fmt.Fprintf(&head, " | Verdict: %s", v)
	}
	if ctx.SourceConfidence > 0 {
		fmt.Fprintf(&head, " | Confidence: %d%%", clampInt(ctx.SourceConfidence, 0, 100))
	}
	head.WriteByte('\n')
	if ctx.StrictGrounding {
		head.WriteString("- Grounding Mode: STRICT (Primary Ground Truth)\n")
	} else {
		head.WriteString("- Grounding Mode: Advisory (Prioritize & Verify)\n")
	}

	var body strings.Builder
	if hasConclusion {
		body.WriteString("\n### Verified Upstream Conclusion\n")
		body.WriteString(clean(ctx.ConclusionExcerpt))
		body.WriteByte('\n')
	}

	if len(ctx.Evidence) > 0 {
		grouped := make(map[string][]SwarmCuratedEvidence, len(canonicalEvidenceCategories))
		for _, ev := range ctx.Evidence {
			cat := normalizeEvidenceCategory(ev.Category, ev.Kind, ev.Title+" "+ev.Value)
			grouped[cat] = append(grouped[cat], ev)
		}
		body.WriteString("\n### Curated Evidence\n")
		for _, cat := range canonicalEvidenceCategories {
			items := grouped[cat]
			if len(items) == 0 {
				continue
			}
			fmt.Fprintf(&body, "#### %s\n", evidenceCategoryHeading(cat))
			for _, ev := range items {
				var tags []string
				if ev.Verified {
					tags = append(tags, "VERIFIED")
				}
				if ev.Revision > 0 {
					tags = append(tags, fmt.Sprintf("rev=v%d", ev.Revision))
				}
				if ev.Confidence > 0 {
					tags = append(tags, fmt.Sprintf("conf=%d%%", clampInt(ev.Confidence, 0, 100)))
				}
				prefix := "- "
				if len(tags) > 0 {
					prefix = fmt.Sprintf("- [%s] ", strings.Join(tags, " | "))
				}
				title := clean(ev.Title)
				val := clean(ev.Value)
				if title != "" && val != "" && title != val {
					fmt.Fprintf(&body, "%s%s: %s", prefix, title, val)
				} else if val != "" {
					fmt.Fprintf(&body, "%s%s", prefix, val)
				} else {
					fmt.Fprintf(&body, "%s%s", prefix, title)
				}
				if evNote := clean(ev.Evidence); evNote != "" {
					fmt.Fprintf(&body, " (evidence: %s)", evNote)
				}
				if artPath := strings.TrimSpace(ev.ArtifactPath); artPath != "" && !hasTraversalSegment(artPath) {
					fmt.Fprintf(&body, " [artifact: %s]", clean(artPath))
				}
				body.WriteByte('\n')
			}
		}
	}

	if len(ctx.Artifacts) > 0 {
		grouped := make(map[string][]SwarmCuratedArtifact, len(canonicalArtifactCategories))
		for _, art := range ctx.Artifacts {
			if strings.TrimSpace(art.Path) != "" && hasTraversalSegment(art.Path) {
				continue
			}
			cat := normalizeArtifactCategory(art.Category, art.Path, art.Kind, art.Source)
			grouped[cat] = append(grouped[cat], art)
		}
		hasAnyArt := false
		for _, cat := range canonicalArtifactCategories {
			if len(grouped[cat]) > 0 {
				hasAnyArt = true
				break
			}
		}
		if hasAnyArt {
			body.WriteString("\n### Curated Artifacts\n")
			for _, cat := range canonicalArtifactCategories {
				items := grouped[cat]
				if len(items) == 0 {
					continue
				}
				fmt.Fprintf(&body, "#### %s\n", artifactCategoryHeading(cat))
				for _, art := range items {
					var tags []string
					if art.ExistsOnDisk {
						tags = append(tags, "ON-DISK")
					} else {
						tags = append(tags, "REFERENCED")
					}
					if art.Verified {
						tags = append(tags, "VERIFIED")
					}
					if art.SizeBytes > 0 {
						tags = append(tags, fmt.Sprintf("%d B", art.SizeBytes))
					}
					if sha := strings.TrimSpace(art.SHA256Prefix); sha != "" {
						tags = append(tags, "sha256:"+sha)
					}
					name := clean(art.Name)
					path := clean(art.Path)
					if name != "" && path != "" && name != path {
						fmt.Fprintf(&body, "- [%s] %s -> `%s`\n", strings.Join(tags, " | "), name, path)
					} else if path != "" {
						fmt.Fprintf(&body, "- [%s] `%s`\n", strings.Join(tags, " | "), path)
					} else {
						fmt.Fprintf(&body, "- [%s] %s\n", strings.Join(tags, " | "), name)
					}
				}
			}
		}
	}

	if len(ctx.SelectedIntel) > 0 {
		body.WriteString("\n### Operator-Selected External References (Verify Before Relying)\n")
		for _, it := range ctx.SelectedIntel {
			src := strings.ToUpper(strings.TrimSpace(it.Source))
			if src == "" {
				src = "INTEL"
			}
			var meta []string
			meta = append(meta, src)
			if it.Stars > 0 {
				meta = append(meta, fmt.Sprintf("stars=%d", it.Stars))
			}
			if lang := clean(it.Language); lang != "" {
				meta = append(meta, lang)
			}
			if auth := clean(it.Author); auth != "" {
				meta = append(meta, auth)
			}
			title := clean(handoffTruncateRunes(it.Title, 180))
			rawURL := clean(handoffTruncateRunes(it.URL, 320))
			if title != "" && rawURL != "" {
				fmt.Fprintf(&body, "- [%s] %s (%s)", strings.Join(meta, " | "), title, rawURL)
			} else if title != "" {
				fmt.Fprintf(&body, "- [%s] %s", strings.Join(meta, " | "), title)
			} else if rawURL != "" {
				fmt.Fprintf(&body, "- [%s] %s", strings.Join(meta, " | "), rawURL)
			} else {
				continue
			}
			if sum := clean(handoffTruncateRunes(it.Summary, 280)); sum != "" {
				fmt.Fprintf(&body, ": %s", sum)
			}
			if snip := clean(handoffTruncateRunes(it.Snippet, 280)); snip != "" && snip != clean(handoffTruncateRunes(it.Summary, 280)) {
				fmt.Fprintf(&body, " | snippet: %s", snip)
			}
			body.WriteByte('\n')
		}
	}

	if hasNote {
		body.WriteString("\n### Operator Focus & Instructions\n")
		body.WriteString(clean(ctx.OperatorNote))
		body.WriteByte('\n')
	}

	var footer strings.Builder
	if ctx.StrictGrounding {
		footer.WriteString("\n### Strict Grounding Policy\n")
		footer.WriteString("Treat the operator-curated anchors above as primary ground truth. Build directly on these symbols/offsets/keys/files; do NOT invent contradictory claims without explicit tool-verified falsification.")
	} else {
		footer.WriteString("\n### Context Grounding Policy\n")
		footer.WriteString("Prioritize the operator-curated upstream anchors above as primary starting hypotheses and verify or refine them with direct tool observations.")
	}

	// Redact full assembled text BEFORE any truncation so secrets spanning lines cannot leak fragments.
	headStr, _ := RedactSecrets(head.String())
	bodyStr, _ := RedactSecrets(body.String())
	footerStr, _ := RedactSecrets(footer.String())

	full := strings.TrimSpace(headStr + bodyStr + footerStr)
	if utf8.RuneCountInString(full) <= maxCuratedContextPromptRunes {
		return full
	}

	const truncNotice = "\n... [curated context truncated to 8000-rune budget] ...\n"
	footerRunes := utf8.RuneCountInString(footerStr)
	noticeRunes := utf8.RuneCountInString(truncNotice)
	prefixBudget := maxCuratedContextPromptRunes - footerRunes - noticeRunes
	if prefixBudget <= 0 {
		return handoffTruncateRunes(full, maxCuratedContextPromptRunes)
	}
	trimmedPrefix := truncateRunesExact(headStr+bodyStr, prefixBudget)
	out := strings.TrimSpace(trimmedPrefix + truncNotice + footerStr)
	if utf8.RuneCountInString(out) > maxCuratedContextPromptRunes {
		return truncateRunesExact(out, maxCuratedContextPromptRunes)
	}
	return out
}

func evidenceCategoryHeading(cat string) string {
	switch cat {
	case SwarmEvidenceCategorySymbols:
		return "Symbols & Native Offsets"
	case SwarmEvidenceCategoryEndpoints:
		return "Endpoints & Routes"
	case SwarmEvidenceCategoryCrypto:
		return "Crypto Primitives & Keys"
	case SwarmEvidenceCategoryHooks:
		return "Runtime Hooks & Traces"
	case SwarmEvidenceCategoryParity:
		return "Parity & Verification"
	default:
		return "Key Findings"
	}
}

func artifactCategoryHeading(cat string) string {
	switch cat {
	case SwarmArtifactCategoryBinaries:
		return "Binaries"
	case SwarmArtifactCategoryScripts:
		return "Scripts"
	case SwarmArtifactCategoryLogs:
		return "Logs & Reports"
	case SwarmArtifactCategoryDeploy:
		return "Deployment Bundles"
	default:
		return "Artifacts"
	}
}

// --- General Utilities ---

func normalizeConfidencePct(c float64) int {
	if c <= 0 {
		return 0
	}
	if c <= 1.0 {
		return clampInt(int(math.Round(c*100.0)), 0, 100)
	}
	return clampInt(int(math.Round(c)), 0, 100)
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func redactTextSafe(s string) string {
	if s == "" {
		return ""
	}
	out, _ := RedactSecrets(s)
	return out
}

func normalizeDedupToken(s string) string {
	collapsed := reMultiSpace.ReplaceAllString(strings.TrimSpace(s), " ")
	return strings.ToLower(collapsed)
}

func shortDeterministicID(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:6])
}

func handoffTruncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	const ellipsis = "..."
	if maxRunes <= len(ellipsis) {
		return truncateRunesExact(s, maxRunes)
	}
	return truncateRunesExact(s, maxRunes-len(ellipsis)) + ellipsis
}

func truncateRunesExact(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	count := 0
	for idx := range s {
		if count == maxRunes {
			return s[:idx]
		}
		count++
	}
	return s
}

func containsAnySubstring(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// --- Allowlisted Read-Only Stage Artifact Content Preview ---

// SwarmArtifactPreview holds a bounded, secret-redacted on-disk preview of one
// allowlisted stage artifact for the Stage Dossier & Context Handoff Drawer.
type SwarmArtifactPreview struct {
	Path         string `json:"path"`
	Name         string `json:"name"`
	Content      string `json:"content"`
	Truncated    bool   `json:"truncated"`
	IsBinary     bool   `json:"is_binary"`
	SizeBytes    int64  `json:"size_bytes"`
	SHA256Prefix string `json:"sha256_prefix"`
	Error        string `json:"error,omitempty"`
}

// PreviewSwarmStageArtifact safely reads up to 64 KiB of a stage artifact file
// strictly confined to the exact same artifactDiskAllowlist, symlink, regular-file,
// and sensitive-path rules used by BuildSwarmStageDossier.
func PreviewSwarmStageArtifact(sess *SwarmSession, caseObj *notes.Case, workspaceDir, rawPath string) *SwarmArtifactPreview {
	trimmed := strings.TrimSpace(rawPath)
	baseName := filepath.Base(filepath.FromSlash(strings.ReplaceAll(trimmed, "\\", "/")))
	if baseName == "." || baseName == "/" {
		baseName = ""
	}
	fail := func(displayPath, msg string) *SwarmArtifactPreview {
		return &SwarmArtifactPreview{
			Path:  displayPath,
			Name:  baseName,
			Error: msg,
		}
	}

	if trimmed == "" || strings.ContainsRune(trimmed, '\x00') || isURLString(trimmed) || hasTraversalSegment(trimmed) {
		return fail(trimmed, "artifact path is empty or invalid")
	}

	var explicitTargets []string
	if sess != nil {
		explicitTargets = append(explicitTargets, strings.TrimSpace(sess.TargetAPK), strings.TrimSpace(sess.TargetSO))
	}
	if caseObj != nil {
		explicitTargets = append(explicitTargets, strings.TrimSpace(caseObj.TargetAPK), strings.TrimSpace(caseObj.TargetSO))
	}
	al := buildArtifactDiskAllowlist(strings.TrimSpace(workspaceDir), explicitTargets...)

	realFile, displayPath, resolveErr := resolveAllowlistedArtifactFile(trimmed, al)
	if resolveErr != nil {
		return fail(trimmed, resolveErr.Error())
	}

	name := filepath.Base(filepath.FromSlash(displayPath))
	if name == "" || name == "." || name == "/" {
		name = filepath.Base(realFile)
	}

	f, err := os.Open(realFile)
	if err != nil {
		return &SwarmArtifactPreview{
			Path:  displayPath,
			Name:  name,
			Error: fmt.Sprintf("open artifact: %v", err),
		}
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return &SwarmArtifactPreview{
			Path:  displayPath,
			Name:  name,
			Error: "artifact is not a regular file",
		}
	}

	raw, readErr := io.ReadAll(io.LimitReader(f, maxArtifactPreviewBytes+1))
	if readErr != nil {
		return &SwarmArtifactPreview{
			Path:      displayPath,
			Name:      name,
			SizeBytes: fi.Size(),
			Error:     fmt.Sprintf("read artifact: %v", readErr),
		}
	}

	truncated := false
	if len(raw) > maxArtifactPreviewBytes {
		truncated = true
		raw = raw[:maxArtifactPreviewBytes]
	}

	shaPrefix := computeBoundedSHA256Prefix(realFile, maxArtifactHashBytes)
	sizeBytes := fi.Size()

	if isBinaryArtifactPreview(displayPath, raw, truncated) {
		magic := detectArtifactBinaryMagic(raw, filepath.Ext(displayPath))
		shaNote := shaPrefix
		if shaNote == "" {
			shaNote = "n/a"
		}
		return &SwarmArtifactPreview{
			Path:         displayPath,
			Name:         name,
			Content:      fmt.Sprintf("Binary artifact (%s, %d bytes, sha256:%s) - raw binary preview omitted.", magic, sizeBytes, shaNote),
			Truncated:    false,
			IsBinary:     true,
			SizeBytes:    sizeBytes,
			SHA256Prefix: shaPrefix,
		}
	}

	validBytes := trimTrailingPartialUTF8(raw, truncated)
	redacted, _ := RedactSecrets(string(validBytes))
	return &SwarmArtifactPreview{
		Path:         displayPath,
		Name:         name,
		Content:      redacted,
		Truncated:    truncated,
		IsBinary:     false,
		SizeBytes:    sizeBytes,
		SHA256Prefix: shaPrefix,
	}
}

func resolveAllowlistedArtifactFile(trimmed string, al artifactDiskAllowlist) (realFile string, displayPath string, err error) {
	if filepath.IsAbs(trimmed) {
		cleanAbs := filepath.Clean(trimmed)
		if isSensitiveSystemFilePath(cleanAbs) {
			return "", "", fmt.Errorf("artifact path is outside allowlist")
		}
		leafInfo, lerr := os.Lstat(cleanAbs)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				return "", "", fmt.Errorf("artifact file does not exist")
			}
			return "", "", fmt.Errorf("artifact path is not accessible")
		}
		if leafInfo.Mode()&os.ModeSymlink != 0 || !leafInfo.Mode().IsRegular() {
			return "", "", fmt.Errorf("artifact path must be a regular non-symlink file")
		}
		resolved, evalErr := filepath.EvalSymlinks(cleanAbs)
		if evalErr != nil || isSensitiveSystemFilePath(resolved) {
			return "", "", fmt.Errorf("artifact path is outside allowlist")
		}
		inWorkspace, allowed := al.allowsResolvedAbsPath(resolved)
		if !allowed {
			return "", "", fmt.Errorf("artifact path is outside allowlist")
		}
		realInfo, rerr := os.Lstat(resolved)
		if rerr != nil || realInfo.Mode()&os.ModeSymlink != 0 || !realInfo.Mode().IsRegular() {
			return "", "", fmt.Errorf("artifact path must be a regular non-symlink file")
		}
		disp := cleanAbs
		if inWorkspace && al.realWorkspaceDir != "" {
			if rel, relErr := filepath.Rel(al.realWorkspaceDir, resolved); relErr == nil {
				disp = filepath.ToSlash(rel)
			}
		}
		return resolved, disp, nil
	}

	cleanRel := filepath.ToSlash(filepath.Clean(filepath.FromSlash(trimmed)))
	if cleanRel == "" || cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") {
		return "", "", fmt.Errorf("artifact path is outside allowlist")
	}
	if al.cleanWorkspaceDir == "" || al.realWorkspaceDir == "" {
		return "", "", fmt.Errorf("workspace directory is unavailable")
	}

	candidateRels := []string{cleanRel}
	if !strings.Contains(cleanRel, "/") {
		candidateRels = append(candidateRels,
			"scripts/"+cleanRel,
			"binaries/"+cleanRel,
			"deploy/"+cleanRel,
			"evidence/"+cleanRel,
		)
	}

	sawRejectedSymlink := false
	for _, relCand := range candidateRels {
		full := filepath.Clean(filepath.Join(al.cleanWorkspaceDir, filepath.FromSlash(relCand)))
		if ensureStrictSubpathAI(al.cleanWorkspaceDir, full) != nil {
			continue
		}
		fi, lerr := os.Lstat(full)
		if lerr != nil {
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			sawRejectedSymlink = true
			continue
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		resolved, rerr := filepath.EvalSymlinks(full)
		if rerr != nil || isSensitiveSystemFilePath(resolved) || ensureStrictSubpathAI(al.realWorkspaceDir, resolved) != nil {
			sawRejectedSymlink = true
			continue
		}
		realInfo, riErr := os.Lstat(resolved)
		if riErr != nil || realInfo.Mode()&os.ModeSymlink != 0 || !realInfo.Mode().IsRegular() {
			sawRejectedSymlink = true
			continue
		}
		return resolved, filepath.ToSlash(relCand), nil
	}
	if sawRejectedSymlink {
		return "", "", fmt.Errorf("artifact path rejected (symlink or outside workspace allowlist)")
	}
	return "", "", fmt.Errorf("artifact file not found in workspace allowlist")
}

func trimTrailingPartialUTF8(buf []byte, truncated bool) []byte {
	if !truncated || utf8.Valid(buf) {
		return buf
	}
	trimmed := buf
	for i := 0; i < 3 && len(trimmed) > 0; i++ {
		trimmed = trimmed[:len(trimmed)-1]
		if utf8.Valid(trimmed) {
			return trimmed
		}
	}
	return buf
}

func isBinaryArtifactPreview(path string, buf []byte, truncated bool) bool {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(path)))
	switch ext {
	case ".apk", ".xapk", ".apks", ".so", ".dex", ".jar", ".oat", ".vdex",
		".elf", ".dylib", ".a", ".bin", ".zip", ".gz", ".tar", ".xz",
		".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf",
		".class", ".wasm", ".sqlite", ".db", ".pcap", ".pcapng":
		return true
	}
	if bytes.IndexByte(buf, 0) >= 0 {
		return true
	}
	trimmed := trimTrailingPartialUTF8(buf, truncated)
	return !utf8.Valid(trimmed)
}

func detectArtifactBinaryMagic(buf []byte, ext string) string {
	switch {
	case len(buf) >= 4 && bytes.Equal(buf[:4], []byte{0x7f, 'E', 'L', 'F'}):
		return "ELF binary"
	case len(buf) >= 4 && bytes.Equal(buf[:4], []byte{'P', 'K', 0x03, 0x04}):
		if strings.EqualFold(ext, ".apk") || strings.EqualFold(ext, ".xapk") || strings.EqualFold(ext, ".apks") {
			return "Android APK / ZIP archive"
		}
		return "ZIP archive"
	case len(buf) >= 4 && bytes.Equal(buf[:4], []byte{'d', 'e', 'x', '\n'}):
		return "Dalvik DEX bytecode"
	case len(buf) >= 4 && (bytes.Equal(buf[:4], []byte{0xcf, 0xfa, 0xed, 0xfe}) || bytes.Equal(buf[:4], []byte{0xfe, 0xed, 0xfa, 0xcf}) || bytes.Equal(buf[:4], []byte{0xca, 0xfe, 0xba, 0xbe})):
		return "Mach-O / Java binary"
	case len(buf) >= 8 && bytes.Equal(buf[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}):
		return "PNG image"
	case len(buf) >= 5 && bytes.Equal(buf[:5], []byte("%PDF-")):
		return "PDF document"
	case len(buf) >= 16 && bytes.HasPrefix(buf, []byte("SQLite format 3\x00")):
		return "SQLite database"
	case strings.TrimSpace(ext) != "":
		return strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(ext), ".")) + " binary"
	default:
		return "binary data"
	}
}
