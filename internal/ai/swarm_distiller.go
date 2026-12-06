package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxDistilledConclusions is the hard upper bound on key conclusions in a
	// distilled executive briefing. The distiller NEVER emits more than 5 items.
	MaxDistilledConclusions = 5

	maxDistilledPointRunes   = 140
	maxDistilledVerdictRunes = 120
	maxDistilledRefRunes     = 64

	DistilledCategoryVerified     = "verified"
	DistilledCategoryBreakthrough = "breakthrough"
	DistilledCategoryBlocker      = "blocker"
	DistilledCategoryNextAction   = "next_action"

	maxDistillRecentReportsInPrompt = 8
	maxDistillBlackboardInPrompt    = 24
	distillerRetryMinTimeoutSec     = 45
)

// SwarmDistilledPoint is a single sharp, deduplicated key conclusion produced
// by the sidecar briefing distiller.
type SwarmDistilledPoint struct {
	Rank        int    `json:"rank"`
	Category    string `json:"category"` // "verified" | "breakthrough" | "blocker" | "next_action"
	Point       string `json:"point"`
	EvidenceRef string `json:"evidence_ref,omitempty"`
}

// SwarmExecutiveDigest is the high-signal executive summary synthesized from
// multi-lane sidecar progress reports, Blackboard facts, milestones, and blockers.
// Conclusions is strictly bounded to at most MaxDistilledConclusions (5) items.
type SwarmExecutiveDigest struct {
	ID                    string                `json:"id"`
	CaseID                string                `json:"case_id"`
	GeneratedAt           string                `json:"generated_at"`
	Round                 int                   `json:"round"`
	ProgressPct           int                   `json:"progress_pct"`
	Verdict               string                `json:"verdict"`
	Conclusions           []SwarmDistilledPoint `json:"conclusions"`
	TopNextAction         string                `json:"top_next_action,omitempty"`
	SourceReportCount     int                   `json:"source_report_count"`
	SourceBlackboardCount int                   `json:"source_blackboard_count"`
	Model                 string                `json:"model,omitempty"`
	Fallback              bool                  `json:"fallback,omitempty"`
	LatencyMs             int64                 `json:"latency_ms,omitempty"`
}

// Clone returns a deep copy of SwarmExecutiveDigest.
func (d *SwarmExecutiveDigest) Clone() *SwarmExecutiveDigest {
	if d == nil {
		return nil
	}
	cp := *d
	if d.Conclusions != nil {
		cp.Conclusions = make([]SwarmDistilledPoint, len(d.Conclusions))
		copy(cp.Conclusions, d.Conclusions)
	}
	return &cp
}

// DistillSwarmBriefing synthesizes and persists an executive digest (<= 5 key
// conclusions) for the given caseID from its live or persisted swarm session.
func (m *Manager) DistillSwarmBriefing(ctx context.Context, caseID, locale string) (*SwarmExecutiveDigest, error) {
	if m == nil || m.swarm == nil {
		return nil, errors.New("swarm runner is not initialized")
	}
	return m.swarm.DistillBriefing(ctx, caseID, locale)
}

// GetSwarmBriefingDigest loads the latest persisted executive digest for caseID.
// Returns (nil, nil) if no digest has been saved yet.
func (m *Manager) GetSwarmBriefingDigest(caseID string) (*SwarmExecutiveDigest, error) {
	if m == nil || m.swarm == nil {
		return nil, errors.New("swarm runner is not initialized")
	}
	return m.swarm.GetSavedBriefingDigest(caseID)
}

// DistillBriefing collects all cumulative signals from caseID's active or
// persisted SwarmSession, distills them into strictly at most 5 deduplicated
// key conclusions (AI fast-model path with deterministic offline fallback),
// and persists the digest atomically (0600) to <capDir>/ai-swarm/<safeCaseID>.digest.json.
func (r *SwarmRunner) DistillBriefing(ctx context.Context, caseID, locale string) (*SwarmExecutiveDigest, error) {
	if r == nil {
		return nil, errors.New("swarm runner is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	cleanID := strings.TrimSpace(caseID)
	sessionPath, err := r.swarmFilePath(cleanID)
	if err != nil {
		return nil, err
	}

	var (
		sess           *SwarmSession
		activeLocale   string
		activeProfile  ProviderConfig
		hasActiveProf  bool
		loadedFromLive bool
	)

	r.mu.Lock()
	if act, ok := r.active[cleanID]; ok && act != nil && !act.discard && act.session != nil {
		sess = act.session.Clone()
		activeLocale = act.reporterLocale
		activeProfile = act.reporterProfile
		hasActiveProf = act.reporterHasProfile
		loadedFromLive = true
	}
	r.mu.Unlock()

	if !loadedFromLive {
		r.fileMu.Lock()
		loaded, exists, loadErr := readSwarmSessionFile(sessionPath)
		r.fileMu.Unlock()
		if loadErr != nil {
			return nil, loadErr
		}
		if !exists || loaded == nil {
			return nil, fmt.Errorf("no swarm session found for case %q", cleanID)
		}
		markSwarmSessionCached(loaded)
		normalizeDetachedSwarmStatus(loaded)
		sess = loaded
	}

	effLocale := strings.TrimSpace(locale)
	if effLocale == "" {
		effLocale = strings.TrimSpace(activeLocale)
	}

	var profile ProviderConfig
	hasProfile := false
	if hasActiveProf && strings.TrimSpace(activeProfile.Model) != "" && strings.TrimSpace(activeProfile.BaseURL) != "" {
		profile = activeProfile
		hasProfile = true
	} else {
		var fallbackProf ProviderConfig
		if synthID := strings.TrimSpace(sess.SynthesisProfileID); synthID != "" {
			if p, pErr := r.resolveSingleProfile(synthID); pErr == nil {
				fallbackProf = p
			}
		}
		profile, hasProfile = r.resolveReporterProfile(sess.ReporterProfileID, fallbackProf)
	}

	cfg := r.getConfigSafe()
	var profileSecrets []string
	if hasProfile {
		profileSecrets = collectProfileSecrets(profile)
	} else {
		profile = ProviderConfig{}
	}

	digest, comp, attemptedLLM, llmErr := distillSwarmSnapshotCore(
		ctx,
		r.client,
		profile,
		sess,
		effLocale,
		cfg.RedactSecrets,
		profileSecrets,
		r.retryBaseDelay,
		r.retryMaxDelay,
	)
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if attemptedLLM {
		rec := UsageRecord{
			Kind:      UsageKindSwarm,
			ProfileID: profile.ID,
			Provider:  profile.Provider,
			Model:     profile.Model,
			CaseID:    sess.CaseID,
			Scope:     "distiller",
			Label:     fmt.Sprintf("swarm briefing digest (round #%d)", max(1, sess.CurrentRound)),
			LatencyMs: digest.LatencyMs,
			Success:   llmErr == nil,
		}
		if comp != nil {
			rec.PromptTokens = comp.PromptTokens
			rec.CompletionTokens = comp.CompletionTokens
			rec.TotalTokens = comp.PromptTokens + comp.CompletionTokens
		}
		r.recordUsage(rec)
	}

	if err := r.saveBriefingDigest(cleanID, digest); err != nil {
		return nil, err
	}

	return digest.Clone(), nil
}

// GetSavedBriefingDigest reads the latest persisted SwarmExecutiveDigest from
// <capDir>/ai-swarm/<safeCaseID>.digest.json. Returns (nil, nil) when absent.
func (r *SwarmRunner) GetSavedBriefingDigest(caseID string) (*SwarmExecutiveDigest, error) {
	if r == nil {
		return nil, errors.New("swarm runner is not initialized")
	}
	path, err := r.swarmDigestFilePath(strings.TrimSpace(caseID))
	if err != nil {
		return nil, err
	}

	r.fileMu.Lock()
	data, readErr := os.ReadFile(path)
	r.fileMu.Unlock()
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read swarm digest: %w", readErr)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, nil
	}

	var digest SwarmExecutiveDigest
	if err := json.Unmarshal(data, &digest); err != nil {
		return nil, fmt.Errorf("parse swarm digest: %w", err)
	}

	cfg := r.getConfigSafe()
	normalized := normalizeExecutiveDigest(&digest, cfg.RedactSecrets, nil)
	return normalized.Clone(), nil
}

// DistillSwarmSnapshot distills a point-in-time SwarmSession snapshot into a
// strictly bounded (<= 5 conclusions) SwarmExecutiveDigest. It uses the AI
// fast-model path when client and profile are configured, and transparently
// falls back to the deterministic offline distiller otherwise.
func DistillSwarmSnapshot(
	ctx context.Context,
	client *Client,
	profile ProviderConfig,
	sess *SwarmSession,
	locale string,
	redact bool,
	secrets []string,
) *SwarmExecutiveDigest {
	if ctx == nil {
		ctx = context.Background()
	}
	digest, _, _, _ := distillSwarmSnapshotCore(ctx, client, profile, sess, locale, redact, secrets, 0, 0)
	return digest
}

func (r *SwarmRunner) swarmDigestFilePath(caseID string) (string, error) {
	if strings.TrimSpace(r.swarmDir) == "" {
		return "", errors.New("swarm directory is not configured")
	}
	safeName, err := safeCaseIDFilename(caseID)
	if err != nil {
		return "", err
	}
	cleanDir := filepath.Clean(r.swarmDir)
	full := filepath.Clean(filepath.Join(cleanDir, safeName+".digest.json"))
	prefix := cleanDir + string(os.PathSeparator)
	if !strings.HasPrefix(full, prefix) {
		return "", fmt.Errorf("invalid case_id %q: digest path escapes swarm directory", caseID)
	}
	return full, nil
}

func (r *SwarmRunner) saveBriefingDigest(caseID string, digest *SwarmExecutiveDigest) error {
	if r == nil || digest == nil {
		return nil
	}
	path, err := r.swarmDigestFilePath(caseID)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(digest, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal swarm digest: %w", err)
	}
	data = append(data, '\n')

	r.fileMu.Lock()
	defer r.fileMu.Unlock()
	if err := os.MkdirAll(r.swarmDir, 0o700); err != nil {
		return fmt.Errorf("create swarm directory: %w", err)
	}
	_ = os.Chmod(r.swarmDir, 0o700)
	return writeFileAtomicPrivate(path, data)
}

func distillSwarmSnapshotCore(
	ctx context.Context,
	client *Client,
	profile ProviderConfig,
	sess *SwarmSession,
	locale string,
	redact bool,
	secrets []string,
	retryBaseDelay time.Duration,
	retryMaxDelay time.Duration,
) (*SwarmExecutiveDigest, *CompletionResponse, bool, error) {
	allSecrets := mergeSecretSlices(secrets, collectProfileSecrets(profile))

	fallbackModel := "deterministic-fallback"
	hasProfile := strings.TrimSpace(profile.Model) != "" && strings.TrimSpace(profile.BaseURL) != ""
	if hasProfile {
		fallbackModel = strings.TrimSpace(profile.Model)
	}

	det := buildDeterministicExecutiveDigest(sess, locale, fallbackModel, redact, allSecrets)
	if sess == nil || !hasProfile || client == nil || ctx.Err() != nil {
		return det, nil, false, nil
	}

	sysPrompt := buildSwarmDistillerSystemPrompt(locale)
	userPrompt := buildSwarmDistillerUserPrompt(sess, redact, allSecrets)

	start := time.Now()
	comp, err := client.CompleteResilient(ctx, profile, sysPrompt, userPrompt, RetryPolicy{
		MaxRetries:    1,
		BaseDelay:     retryBaseDelay,
		MaxDelay:      retryMaxDelay,
		MinTimeoutSec: distillerRetryMinTimeoutSec,
	})
	latencyMs := time.Since(start).Milliseconds()

	if err != nil {
		det.LatencyMs = latencyMs
		return det, nil, true, err
	}

	parsed, parseErr := parseSwarmExecutiveDigestJSON(comp.Content)
	if parseErr != nil {
		det.LatencyMs = latencyMs
		return det, comp, true, parseErr
	}

	candidate := &SwarmExecutiveDigest{
		ID:                    det.ID,
		CaseID:                det.CaseID,
		GeneratedAt:           time.Now().UTC().Format(time.RFC3339Nano),
		Round:                 det.Round,
		ProgressPct:           det.ProgressPct,
		Verdict:               parsed.Verdict,
		Conclusions:           parsed.Conclusions,
		TopNextAction:         parsed.TopNextAction,
		SourceReportCount:     det.SourceReportCount,
		SourceBlackboardCount: det.SourceBlackboardCount,
		Model:                 strings.TrimSpace(profile.Model),
		Fallback:              false,
		LatencyMs:             latencyMs,
	}

	normalized := normalizeExecutiveDigest(candidate, redact, allSecrets)

	// Guardrail: if the LLM produced an empty verdict or zero usable conclusions
	// after cleanup/deduplication, gracefully fill from deterministic baseline.
	if normalized.Verdict == "" {
		normalized.Verdict = det.Verdict
	}
	if len(normalized.Conclusions) == 0 {
		det.LatencyMs = latencyMs
		return det, comp, true, errors.New("distiller JSON yielded zero usable conclusions")
	}
	if normalized.TopNextAction == "" && det.TopNextAction != "" {
		normalized.TopNextAction = det.TopNextAction
	}

	return normalized, comp, true, nil
}

type swarmDistillerLLMOutput struct {
	Verdict       string                `json:"verdict"`
	Conclusions   []SwarmDistilledPoint `json:"conclusions"`
	TopNextAction string                `json:"top_next_action"`
}

func parseSwarmExecutiveDigestJSON(raw string) (*swarmDistillerLLMOutput, error) {
	cand, ok := ExtractStrictJSONObject(raw)
	if !ok {
		return nil, errors.New("no strict JSON object found in briefing distiller output")
	}

	var probe map[string]json.RawMessage
	if err := json.Unmarshal([]byte(cand), &probe); err != nil || len(probe) == 0 {
		return nil, errors.New("invalid JSON object in briefing distiller output")
	}

	_, hasVerdict := probe["verdict"]
	_, hasConclusions := probe["conclusions"]
	_, hasNext := probe["top_next_action"]
	if !hasVerdict && !hasConclusions && !hasNext {
		return nil, errors.New("JSON object missing briefing distiller fields")
	}

	var parsed swarmDistillerLLMOutput
	if err := json.Unmarshal([]byte(cand), &parsed); err != nil {
		// Tolerate string-array conclusions if a small model emits ["point 1", ...].
		var loose struct {
			Verdict       string            `json:"verdict"`
			Conclusions   []json.RawMessage `json:"conclusions"`
			TopNextAction string            `json:"top_next_action"`
		}
		if looseErr := json.Unmarshal([]byte(cand), &loose); looseErr != nil {
			return nil, fmt.Errorf("unmarshal briefing distiller JSON: %w", err)
		}
		parsed.Verdict = loose.Verdict
		parsed.TopNextAction = loose.TopNextAction
		for i, item := range loose.Conclusions {
			var pt SwarmDistilledPoint
			if uErr := json.Unmarshal(item, &pt); uErr == nil && strings.TrimSpace(pt.Point) != "" {
				parsed.Conclusions = append(parsed.Conclusions, pt)
				continue
			}
			var s string
			if sErr := json.Unmarshal(item, &s); sErr == nil && strings.TrimSpace(s) != "" {
				parsed.Conclusions = append(parsed.Conclusions, SwarmDistilledPoint{
					Rank:     i + 1,
					Category: DistilledCategoryBreakthrough,
					Point:    s,
				})
			}
		}
	}

	if strings.TrimSpace(parsed.Verdict) == "" && len(parsed.Conclusions) == 0 {
		return nil, errors.New("briefing distiller JSON has empty verdict and conclusions")
	}
	return &parsed, nil
}

// normalizeExecutiveDigest enforces all safety, deduplication, length, emoji,
// redaction, and hard-cap (len(Conclusions) <= MaxDistilledConclusions) rules.
func normalizeExecutiveDigest(d *SwarmExecutiveDigest, redact bool, secrets []string) *SwarmExecutiveDigest {
	if d == nil {
		return &SwarmExecutiveDigest{
			ID:          generateHarnessID("dig"),
			GeneratedAt: time.Now().UTC().Format(time.RFC3339Nano),
			Round:       1,
			Conclusions: []SwarmDistilledPoint{},
		}
	}

	out := d.Clone()
	if strings.TrimSpace(out.ID) == "" {
		out.ID = generateHarnessID("dig")
	}
	if strings.TrimSpace(out.GeneratedAt) == "" {
		out.GeneratedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if out.Round < 1 {
		out.Round = 1
	}
	if out.ProgressPct < 0 {
		out.ProgressPct = 0
	} else if out.ProgressPct > 100 {
		out.ProgressPct = 100
	}
	if out.SourceReportCount < 0 {
		out.SourceReportCount = 0
	}
	if out.SourceBlackboardCount < 0 {
		out.SourceBlackboardCount = 0
	}

	out.Verdict = cleanDistilledText(out.Verdict, maxDistilledVerdictRunes, redact, secrets)
	out.TopNextAction = cleanDistilledText(out.TopNextAction, maxDistilledPointRunes, redact, secrets)
	out.Model = cleanDistilledText(out.Model, 80, redact, secrets)

	deduped := make([]SwarmDistilledPoint, 0, MaxDistilledConclusions)
	keptKeys := make([]string, 0, MaxDistilledConclusions)

	for _, rawPt := range out.Conclusions {
		if len(deduped) >= MaxDistilledConclusions {
			break
		}
		ptText := cleanDistilledText(rawPt.Point, maxDistilledPointRunes, redact, secrets)
		if ptText == "" {
			continue
		}
		normKey := canonicalDedupKey(ptText)
		if normKey == "" {
			continue
		}
		if isDuplicateDistilledKey(normKey, keptKeys) {
			continue
		}
		keptKeys = append(keptKeys, normKey)
		deduped = append(deduped, SwarmDistilledPoint{
			Rank:        len(deduped) + 1,
			Category:    normalizeDistilledCategory(rawPt.Category),
			Point:       ptText,
			EvidenceRef: cleanDistilledRef(rawPt.EvidenceRef, redact, secrets),
		})
	}

	out.Conclusions = deduped
	return out
}

func normalizeDistilledCategory(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case DistilledCategoryVerified, "confirmed", "fact", "proven", "parity", "root_cause":
		return DistilledCategoryVerified
	case DistilledCategoryBreakthrough, "finding", "discovery", "milestone", "progress", "insight":
		return DistilledCategoryBreakthrough
	case DistilledCategoryBlocker, "blocked", "error", "risk", "gap", "stall", "warning":
		return DistilledCategoryBlocker
	case DistilledCategoryNextAction, "next", "action", "recommendation", "recommended", "suggestion", "todo":
		return DistilledCategoryNextAction
	default:
		return DistilledCategoryBreakthrough
	}
}

var (
	distillBulletPrefixRe = regexp.MustCompile(`^(?:[-*•·]+|\d+[.)、:：]|\[[ xX]?\]|#+|>+)\s*`)
	distillNoiseTokenRe   = regexp.MustCompile(`(?i)\b(?:tick|briefing|report|check|round|step|update)\s*#?\s*\d+\b|#\d+|第\s*\d+\s*[轮次条步]`)
	distillEvidenceHintRe = regexp.MustCompile(`([A-Za-z0-9_.-]+\.so(?:\+0x[0-9a-fA-F]+|!0x[0-9a-fA-F]+|![A-Za-z0-9_]+)?|/[A-Za-z0-9_./:-]{2,48}|0x[0-9a-fA-F]{3,16})`)
)

func cleanDistilledText(raw string, maxRunes int, redact bool, secrets []string) string {
	t := strings.TrimSpace(raw)
	if t == "" {
		return ""
	}
	// Flatten newlines/tabs into single spaces so every conclusion stays 1 line.
	t = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "\t", " ").Replace(t)
	t = stripGraphicalEmojis(t)
	// Strip simple markdown bold/italic/code fences without destroying identifiers.
	t = strings.ReplaceAll(t, "**", "")
	t = strings.ReplaceAll(t, "__", "")
	t = strings.ReplaceAll(t, "`", "")

	// Strip stacked list/heading prefixes (e.g. "- 1. **...").
	for i := 0; i < 3; i++ {
		trimmed := strings.TrimSpace(distillBulletPrefixRe.ReplaceAllString(strings.TrimSpace(t), ""))
		if trimmed == t {
			break
		}
		t = trimmed
	}

	// Collapse consecutive whitespace.
	t = strings.Join(strings.Fields(t), " ")
	if t == "" {
		return ""
	}

	t = redactDistilledString(t, redact, secrets)
	t = strings.TrimSpace(t)
	if t == "" {
		return ""
	}

	if maxRunes > 0 {
		t = truncateDistilledRunes(t, maxRunes)
	}
	return t
}

func cleanDistilledRef(raw string, redact bool, secrets []string) string {
	ref := cleanDistilledText(raw, maxDistilledRefRunes, redact, secrets)
	ref = strings.Trim(ref, "()[]{}<>.,;: ")
	return truncateDistilledRunes(ref, maxDistilledRefRunes)
}

func redactDistilledString(t string, redact bool, secrets []string) string {
	if redact {
		t = RedactLiteralSecrets(t, secrets...)
		t, _ = RedactSecrets(t)
		return t
	}
	for _, sec := range secrets {
		if st := strings.TrimSpace(sec); st != "" {
			t = strings.ReplaceAll(t, st, "[REDACTED]")
		}
	}
	return t
}

// stripGraphicalEmojis removes pictographs, dingbats, emoticons, regional
// indicators, variation selectors, and ZWJ sequences so distilled output stays
// strictly emoji-free.
func stripGraphicalEmojis(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isGraphicalEmojiRune(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isGraphicalEmojiRune(r rune) bool {
	switch {
	case r == 0x200D || r == 0xFE0E || r == 0xFE0F || r == 0x20E3:
		return true
	case r >= 0x1F000 && r <= 0x1FAFF:
		return true
	case r >= 0x2600 && r <= 0x27BF:
		return true
	case r >= 0x2300 && r <= 0x23FF:
		return true
	case r >= 0x2B00 && r <= 0x2BFF:
		return true
	case r >= 0x1F1E6 && r <= 0x1F1FF:
		return true
	case r == 0x203C || r == 0x2049 || r == 0x2122 || r == 0x2139 ||
		(r >= 0x2194 && r <= 0x21AA) || (r >= 0x25AA && r <= 0x25FE):
		return true
	default:
		return false
	}
}

func truncateDistilledRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	if maxRunes <= 3 {
		runes := []rune(s)
		return string(runes[:maxRunes])
	}
	runes := []rune(s)
	cut := strings.TrimRightFunc(string(runes[:maxRunes-3]), func(r rune) bool {
		return unicode.IsSpace(r) || r == ',' || r == ';' || r == ':' || r == '，' || r == '；' || r == '：'
	})
	if cut == "" {
		cut = string(runes[:maxRunes-3])
	}
	return cut + "..."
}

func canonicalDedupKey(s string) string {
	cleaned := distillNoiseTokenRe.ReplaceAllString(strings.ToLower(s), " ")
	var b strings.Builder
	b.Grow(len(cleaned))
	lastSpace := true
	for _, r := range cleaned {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
			lastSpace = false
		case unicode.IsSpace(r) || r == '/' || r == '_' || r == '-' || r == '.' || r == '+' || r == ':' || r == '!':
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
		}
	}
	return strings.TrimSpace(b.String())
}

func isDuplicateDistilledKey(cand string, kept []string) bool {
	if cand == "" {
		return true
	}
	candTokens := dedupFeatureSet(cand)
	for _, existing := range kept {
		if cand == existing {
			return true
		}
		// Substring or long shared prefix overlap (handles repeated ticks with minor suffix drift).
		shorter, longer := cand, existing
		if len(shorter) > len(longer) {
			shorter, longer = longer, shorter
		}
		shorterRunes := utf8.RuneCountInString(shorter)
		if shorterRunes >= 12 && strings.Contains(longer, shorter) {
			return true
		}
		if commonRunePrefixLen(cand, existing) >= 24 {
			return true
		}
		// Lexical token / CJK bigram Jaccard similarity.
		if jaccardSimilarity(candTokens, dedupFeatureSet(existing)) >= 0.70 {
			return true
		}
	}
	return false
}

func commonRunePrefixLen(a, b string) int {
	ra := []rune(a)
	rb := []rune(b)
	n := min(len(ra), len(rb))
	i := 0
	for i < n && ra[i] == rb[i] {
		i++
	}
	return i
}

func dedupFeatureSet(key string) map[string]struct{} {
	set := make(map[string]struct{})
	for _, tok := range strings.Fields(key) {
		if utf8.RuneCountInString(tok) <= 1 {
			continue
		}
		// For CJK-heavy contiguous tokens, add character bigrams so Chinese
		// near-duplicate sentences match reliably without a word segmenter.
		runes := []rune(tok)
		hasCJK := false
		for _, r := range runes {
			if unicode.In(r, unicode.Han) {
				hasCJK = true
				break
			}
		}
		if hasCJK && len(runes) >= 2 {
			for i := 0; i < len(runes)-1; i++ {
				set[string(runes[i:i+2])] = struct{}{}
			}
		} else {
			set[tok] = struct{}{}
		}
	}
	return set
}

func jaccardSimilarity(a, b map[string]struct{}) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inter := 0
	for k := range a {
		if _, ok := b[k]; ok {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func mergeSecretSlices(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, s := range list {
			st := strings.TrimSpace(s)
			if st == "" {
				continue
			}
			if _, ok := seen[st]; ok {
				continue
			}
			seen[st] = struct{}{}
			out = append(out, st)
		}
	}
	return out
}

type scoredBlackboard struct {
	entry SwarmBlackboardEntry
	score int
	order int
}

func rankBlackboardForDistill(entries []SwarmBlackboardEntry) []SwarmBlackboardEntry {
	if len(entries) == 0 {
		return nil
	}
	scored := make([]scoredBlackboard, len(entries))
	for i, e := range entries {
		sc := 10
		if e.Verified {
			sc += 50
		}
		if e.Revision > 0 || strings.EqualFold(strings.TrimSpace(e.UpdatedBy), "user") {
			sc += 35
		}
		switch strings.ToLower(strings.TrimSpace(e.Kind)) {
		case "parity":
			sc += 30
		case "deploy", "gateway":
			sc += 25
		case "crypto":
			sc += 24
		case "endpoint":
			sc += 20
		case "symbol":
			sc += 18
		case "hook":
			sc += 14
		}
		if strings.TrimSpace(e.Evidence) != "" {
			sc += 6
		}
		if strings.TrimSpace(e.ArtifactPath) != "" {
			sc += 4
		}
		scored[i] = scoredBlackboard{entry: e, score: sc, order: i}
	}
	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		return scored[i].order > scored[j].order
	})
	out := make([]SwarmBlackboardEntry, len(scored))
	for i, item := range scored {
		out[i] = item.entry
	}
	return out
}

func extractEvidenceRef(primary, fallbackText, fallbackRole string) string {
	for _, cand := range []string{primary, fallbackText} {
		c := strings.TrimSpace(cand)
		if c == "" {
			continue
		}
		if m := distillEvidenceHintRe.FindString(c); m != "" {
			return m
		}
	}
	if p := strings.TrimSpace(primary); p != "" && utf8.RuneCountInString(p) <= 48 {
		return p
	}
	return strings.TrimSpace(fallbackRole)
}

// buildDeterministicExecutiveDigest constructs a clean, ranked, deduplicated
// executive digest (1..5 conclusions) offline with zero external LLM calls.
func buildDeterministicExecutiveDigest(
	sess *SwarmSession,
	locale string,
	model string,
	redact bool,
	secrets []string,
) *SwarmExecutiveDigest {
	isZH := NormalizeLocale(locale) == "zh-CN"
	if strings.TrimSpace(model) == "" {
		model = "deterministic-fallback"
	}

	caseID := ""
	round := 1
	pct := 0
	reportCount := 0
	bbCount := 0
	if sess != nil {
		caseID = sess.CaseID
		if sess.CurrentRound > 0 {
			round = sess.CurrentRound
		}
		pct = computeSwarmProgressPct(sess)
		reportCount = len(sess.ProgressReports)
		bbCount = len(sess.Blackboard)
	}

	var (
		candidates      []SwarmDistilledPoint
		verifiedCount   int
		completedLanes  []string
		activeLanes     []string
		errorLanes      []string
		blockedLanes    []string
		blockerTexts    []string
		topNextAction   string
	)

	if sess != nil {
		verifiedCount = countVerifiedMilestones(sess.Milestones)
		milestones := cloneMilestones(sess.Milestones)

		// 1. Collect ranked Blackboard facts (verified & revised first).
		rankedBB := rankBlackboardForDistill(sess.Blackboard)
		for _, entry := range rankedBB {
			cat := DistilledCategoryBreakthrough
			if entry.Verified || entry.Revision > 0 || strings.EqualFold(strings.TrimSpace(entry.UpdatedBy), "user") || entry.Kind == "parity" {
				cat = DistilledCategoryVerified
			}
			title := strings.TrimSpace(entry.Title)
			val := strings.TrimSpace(entry.Value)
			var text string
			switch {
			case title != "" && val != "":
				text = fmt.Sprintf("%s: %s", title, val)
			case val != "":
				text = val
			default:
				text = title
			}
			if text == "" {
				continue
			}
			ref := extractEvidenceRef(entry.Evidence, val+" "+entry.ArtifactPath, entry.Role)
			candidates = append(candidates, SwarmDistilledPoint{
				Category:    cat,
				Point:       text,
				EvidenceRef: ref,
			})
		}

		// 2. Collect lane statuses, confirmed conclusions, key findings, and errors.
		for _, lane := range sess.Lanes {
			switch lane.Status {
			case SwarmLaneStatusCompleted:
				completedLanes = append(completedLanes, lane.Role)
			case SwarmLaneStatusRunning:
				activeLanes = append(activeLanes, lane.Role)
			case SwarmLaneStatusError:
				errorLanes = append(errorLanes, lane.Role)
			case SwarmLaneStatusBlockedDeps:
				blockedLanes = append(blockedLanes, lane.Role)
			}

			if lane.Status == SwarmLaneStatusError && strings.TrimSpace(lane.Error) != "" {
				msg := fmt.Sprintf("%s: %s", lane.Role, strings.TrimSpace(lane.Error))
				blockerTexts = append(blockerTexts, msg)
				candidates = append(candidates, SwarmDistilledPoint{
					Category:    DistilledCategoryBlocker,
					Point:       msg,
					EvidenceRef: lane.Role,
				})
			} else if lane.Status == SwarmLaneStatusBlockedDeps {
				reason := strings.TrimSpace(lane.GateReason)
				if reason == "" {
					if isZH {
						reason = "前置依赖尚未满足，门控暂缓"
					} else {
						reason = "upstream dependency gate not satisfied"
					}
				}
				msg := fmt.Sprintf("%s: %s", lane.Role, reason)
				blockerTexts = append(blockerTexts, msg)
				candidates = append(candidates, SwarmDistilledPoint{
					Category:    DistilledCategoryBlocker,
					Point:       msg,
					EvidenceRef: lane.Role,
				})
			} else if lane.Status == SwarmLaneStatusCompleted && strings.TrimSpace(lane.Conclusion) != "" {
				cat := DistilledCategoryBreakthrough
				if normalizeVerdict(lane.Verdict, lane.Conclusion) == "confirmed" {
					cat = DistilledCategoryVerified
				}
				candidates = append(candidates, SwarmDistilledPoint{
					Category:    cat,
					Point:       strings.TrimSpace(lane.Conclusion),
					EvidenceRef: extractEvidenceRef("", lane.Conclusion, lane.Role),
				})
			}

			for _, kf := range lane.KeyFindings {
				if strings.TrimSpace(kf) == "" {
					continue
				}
				candidates = append(candidates, SwarmDistilledPoint{
					Category:    DistilledCategoryBreakthrough,
					Point:       kf,
					EvidenceRef: extractEvidenceRef("", kf, lane.Role),
				})
			}
		}

		// 3. Collect active pending operator questions as high-priority blockers.
		for _, q := range sess.PendingQuestions {
			qText := strings.TrimSpace(q.Question)
			if qText == "" {
				continue
			}
			msg := qText
			if strings.TrimSpace(q.Role) != "" {
				msg = fmt.Sprintf("%s: %s", q.Role, qText)
			}
			blockerTexts = append(blockerTexts, msg)
			candidates = append(candidates, SwarmDistilledPoint{
				Category:    DistilledCategoryBlocker,
				Point:       msg,
				EvidenceRef: strings.TrimSpace(q.Role),
			})
		}

		// 4. Collect latest-first breakthroughs, blockers, and recommended action from ProgressReports.
		for i := len(sess.ProgressReports) - 1; i >= 0; i-- {
			rep := sess.ProgressReports[i]
			if topNextAction == "" && strings.TrimSpace(rep.RecommendedAction) != "" {
				topNextAction = strings.TrimSpace(rep.RecommendedAction)
			}
			for _, b := range rep.NewBreakthroughs {
				if strings.TrimSpace(b) == "" {
					continue
				}
				candidates = append(candidates, SwarmDistilledPoint{
					Category:    DistilledCategoryBreakthrough,
					Point:       b,
					EvidenceRef: extractEvidenceRef("", b, fmt.Sprintf("report#%d", rep.Seq)),
				})
			}
			for _, blk := range rep.Blockers {
				if strings.TrimSpace(blk) == "" {
					continue
				}
				blockerTexts = append(blockerTexts, blk)
				candidates = append(candidates, SwarmDistilledPoint{
					Category:    DistilledCategoryBlocker,
					Point:       blk,
					EvidenceRef: extractEvidenceRef("", blk, fmt.Sprintf("report#%d", rep.Seq)),
				})
			}
		}

		// 5. Synthesis highlights if present.
		if sess.Synthesis != nil {
			if topNextAction == "" && len(sess.Synthesis.RecommendedNext) > 0 {
				topNextAction = strings.TrimSpace(sess.Synthesis.RecommendedNext[0])
			}
			if strings.TrimSpace(sess.Synthesis.RecoveredAlgo) != "" {
				candidates = append(candidates, SwarmDistilledPoint{
					Category:    DistilledCategoryVerified,
					Point:       strings.TrimSpace(sess.Synthesis.RecoveredAlgo),
					EvidenceRef: "synthesis",
				})
			}
			for _, gap := range sess.Synthesis.RemainingGaps {
				if strings.TrimSpace(gap) != "" {
					blockerTexts = append(blockerTexts, gap)
					candidates = append(candidates, SwarmDistilledPoint{
						Category:    DistilledCategoryBlocker,
						Point:       gap,
						EvidenceRef: "synthesis",
					})
				}
			}
		}

		// 6. Gap milestones as blockers when no richer blockers exist.
		for _, k := range canonicalSwarmMilestones {
			if milestones[k] == MilestoneStatusGap {
				var msg string
				if isZH {
					msg = fmt.Sprintf("里程碑 %s 尚未验证（gap）", k)
				} else {
					msg = fmt.Sprintf("Milestone %s remains unverified (gap)", k)
				}
				blockerTexts = append(blockerTexts, msg)
				candidates = append(candidates, SwarmDistilledPoint{
					Category:    DistilledCategoryBlocker,
					Point:       msg,
					EvidenceRef: k,
				})
			}
		}
	}

	// Determine crisp TopNextAction if still empty.
	if topNextAction == "" {
		if isZH {
			switch {
			case len(blockerTexts) > 0:
				topNextAction = fmt.Sprintf("优先解决阻塞项：%s", truncateDistilledRunes(cleanDistilledText(blockerTexts[0], 96, redact, secrets), 96))
			case len(activeLanes) > 0:
				topNextAction = fmt.Sprintf("持续跟踪运行中的专家轨道（%s）并验证新增黑板证据。", strings.Join(activeLanes, ", "))
			case pct >= 100:
				topNextAction = "核验最终综合结论，导出生产级网关部署产物或技术复盘。"
			default:
				topNextAction = "推进下一轮收敛或通过主控台补充针对性引导指令。"
			}
		} else {
			switch {
			case len(blockerTexts) > 0:
				topNextAction = fmt.Sprintf("Resolve blocker first: %s", truncateDistilledRunes(cleanDistilledText(blockerTexts[0], 96, redact, secrets), 96))
			case len(activeLanes) > 0:
				topNextAction = fmt.Sprintf("Monitor active specialist lanes (%s) and verify incoming Blackboard facts.", strings.Join(activeLanes, ", "))
			case pct >= 100:
				topNextAction = "Review final synthesis and export the verified gateway bundle or writeup."
			default:
				topNextAction = "Advance the next convergence round or send targeted steering from the Master Console."
			}
		}
	}

	// Prioritize categories cleanly: verified -> breakthrough -> blocker -> next_action,
	// while ensuring at least one real blocker is preserved inside top 5 if any exist.
	ordered := prioritizeDeterministicCandidates(candidates, topNextAction)

	// Ensure even a brand-new empty session produces at least 1 crisp status point.
	if len(ordered) == 0 {
		var msg string
		if isZH {
			msg = fmt.Sprintf("第 %d 轮已就绪，当前进度 %d%%，尚无旁路汇报或黑板证据。", round, pct)
		} else {
			msg = fmt.Sprintf("Round #%d initialized at %d%% progress; awaiting sidecar briefings and Blackboard evidence.", round, pct)
		}
		ordered = append(ordered, SwarmDistilledPoint{
			Category: DistilledCategoryNextAction,
			Point:    msg,
		})
	}

	var verdict string
	laneTotal := 0
	if sess != nil {
		laneTotal = len(sess.Lanes)
	}
	if isZH {
		switch {
		case len(errorLanes) > 0 || len(blockedLanes) > 0:
			verdict = fmt.Sprintf("第%d轮进度 %d%%（%d/5 里程碑），存在 %d 个阻塞/异常轨道需优先介入",
				round, pct, verifiedCount, len(errorLanes)+len(blockedLanes))
		case pct >= 100:
			verdict = fmt.Sprintf("第%d轮全部 5/5 核心里程碑已验证，累计提炼 %d 条黑板证据", round, bbCount)
		case len(activeLanes) > 0:
			verdict = fmt.Sprintf("第%d轮推进中（%d%%）：%d/5 里程碑已验证，%d/%d 轨道已完成",
				round, pct, verifiedCount, len(completedLanes), laneTotal)
		default:
			verdict = fmt.Sprintf("第%d轮进度 %d%%：%d/5 里程碑已验证，汇总 %d 条汇报与 %d 条黑板证据",
				round, pct, verifiedCount, reportCount, bbCount)
		}
	} else {
		switch {
		case len(errorLanes) > 0 || len(blockedLanes) > 0:
			verdict = fmt.Sprintf("Round #%d at %d%% (%d/5 milestones); %d blocked or errored lane(s) require action",
				round, pct, verifiedCount, len(errorLanes)+len(blockedLanes))
		case pct >= 100:
			verdict = fmt.Sprintf("Round #%d reached 100%% (5/5 milestones verified) across %d Blackboard facts",
				round, bbCount)
		case len(activeLanes) > 0:
			verdict = fmt.Sprintf("Round #%d active at %d%%: %d/5 milestones verified, %d/%d lanes completed",
				round, pct, verifiedCount, len(completedLanes), laneTotal)
		default:
			verdict = fmt.Sprintf("Round #%d at %d%%: %d/5 milestones verified from %d reports and %d Blackboard facts",
				round, pct, verifiedCount, reportCount, bbCount)
		}
	}

	rawDigest := &SwarmExecutiveDigest{
		ID:                    generateHarnessID("dig"),
		CaseID:                caseID,
		GeneratedAt:           time.Now().UTC().Format(time.RFC3339Nano),
		Round:                 round,
		ProgressPct:           pct,
		Verdict:               verdict,
		Conclusions:           ordered,
		TopNextAction:         topNextAction,
		SourceReportCount:     reportCount,
		SourceBlackboardCount: bbCount,
		Model:                 model,
		Fallback:              true,
	}

	return normalizeExecutiveDigest(rawDigest, redact, secrets)
}

func prioritizeDeterministicCandidates(in []SwarmDistilledPoint, topNextAction string) []SwarmDistilledPoint {
	var verified, breakthroughs, blockers, actions []SwarmDistilledPoint
	for _, pt := range in {
		switch normalizeDistilledCategory(pt.Category) {
		case DistilledCategoryVerified:
			verified = append(verified, pt)
		case DistilledCategoryBlocker:
			blockers = append(blockers, pt)
		case DistilledCategoryNextAction:
			actions = append(actions, pt)
		default:
			breakthroughs = append(breakthroughs, pt)
		}
	}

	// Reserve balanced slots so 1 real blocker isn't drowned out by 15 breakthroughs,
	// while still prioritizing verified root causes first.
	out := make([]SwarmDistilledPoint, 0, len(in)+1)
	maxVerified := 3
	if len(blockers) == 0 {
		maxVerified = 4
	}
	for i := 0; i < len(verified) && i < maxVerified; i++ {
		out = append(out, verified[i])
	}
	if len(blockers) > 0 {
		out = append(out, blockers[0])
	}
	for i := 0; i < len(breakthroughs); i++ {
		out = append(out, breakthroughs[i])
	}
	for i := maxVerified; i < len(verified); i++ {
		out = append(out, verified[i])
	}
	for i := 1; i < len(blockers); i++ {
		out = append(out, blockers[i])
	}
	out = append(out, actions...)
	if strings.TrimSpace(topNextAction) != "" {
		out = append(out, SwarmDistilledPoint{
			Category: DistilledCategoryNextAction,
			Point:    topNextAction,
		})
	}
	return out
}

func buildSwarmDistillerSystemPrompt(locale string) string {
	var b strings.Builder
	b.WriteString("You are CAP's Sidecar Briefing Distiller for a multi-agent reverse-engineering swarm.\n")
	b.WriteString("Distill all raw progress into AT MOST 5 high-signal conclusions (1 concise sentence each, deduplicated, zero filler, zero emojis).\n")
	b.WriteString("Prioritize verified root causes, concrete offsets/keys/endpoints, real blockers, and the next decisive step.\n")
	b.WriteString("Hard constraints:\n")
	b.WriteString("- Never emit more than 5 items in conclusions.\n")
	b.WriteString("- Merge repetitive progress ticks and overlapping facts into a single crisp conclusion.\n")
	b.WriteString("- Do NOT use any graphical emojis, decorative symbols, or markdown bullets.\n")
	b.WriteString("- Keep verdict <= 120 characters and each conclusion point <= 140 characters.\n")
	if NormalizeLocale(locale) == "zh-CN" {
		b.WriteString("- Write verdict, point, and top_next_action in crisp Simplified Chinese (简体中文). Preserve exact symbol names, offsets, endpoints, role IDs, and filenames.\n\n")
	} else {
		b.WriteString("- Write verdict, point, and top_next_action in crisp English. Preserve exact symbol names, offsets, endpoints, role IDs, and filenames.\n\n")
	}
	b.WriteString(`Output strict JSON ONLY (no markdown fences, no commentary):
{
  "verdict": "single-line overall status verdict (<= 120 chars, zero emojis)",
  "conclusions": [
    {
      "rank": 1,
      "category": "verified | breakthrough | blocker | next_action",
      "point": "concise deduplicated single-sentence conclusion (<= 140 chars, zero emojis)",
      "evidence_ref": "short anchor tag e.g. libsec.so+0x14a80, static-analyst, or /v5/url"
    }
  ],
  "top_next_action": "single decisive next step for the operator"
}`)
	return b.String()
}

func buildSwarmDistillerUserPrompt(sess *SwarmSession, redact bool, secrets []string) string {
	clean := func(s string, maxRunes int) string {
		return cleanDistilledText(s, maxRunes, redact, secrets)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Case: %s", sess.CaseID)
	if name := clean(sess.CaseName, 80); name != "" {
		fmt.Fprintf(&b, " (%s)", name)
	}
	b.WriteByte('\n')
	fmt.Fprintf(&b, "Goal: %s\n", clean(sess.Goal, 220))
	fmt.Fprintf(&b, "Status: %s | Round: #%d | Progress: %d%% | Total Reports: %d | Total Blackboard: %d\n",
		sess.Status, max(1, sess.CurrentRound), computeSwarmProgressPct(sess), len(sess.ProgressReports), len(sess.Blackboard))

	milestones := cloneMilestones(sess.Milestones)
	b.WriteString("\nMilestones:\n")
	for _, k := range canonicalSwarmMilestones {
		fmt.Fprintf(&b, "- %s: %s\n", k, milestones[k])
	}

	if len(sess.Lanes) > 0 {
		b.WriteString("\nSpecialist Lanes:\n")
		for _, lane := range sess.Lanes {
			fmt.Fprintf(&b, "- %s (status=%s, verdict=%s, steps=%d)", lane.Role, lane.Status, lane.Verdict, len(lane.Steps))
			if lane.GateReason != "" && (lane.Status == SwarmLaneStatusBlockedDeps || lane.Status == SwarmLaneStatusWaitingDeps) {
				fmt.Fprintf(&b, " gate=%s", clean(lane.GateReason, 120))
			}
			if lane.Error != "" {
				fmt.Fprintf(&b, " error=%s", clean(lane.Error, 140))
			}
			if lane.Conclusion != "" {
				fmt.Fprintf(&b, " conclusion=%s", clean(lane.Conclusion, 160))
			}
			b.WriteByte('\n')
		}
	}

	rankedBB := rankBlackboardForDistill(sess.Blackboard)
	if len(rankedBB) > 0 {
		limit := min(len(rankedBB), maxDistillBlackboardInPrompt)
		fmt.Fprintf(&b, "\nPrioritized Blackboard Evidence (top %d of %d):\n", limit, len(rankedBB))
		for _, entry := range rankedBB[:limit] {
			tag := entry.Kind
			if entry.Verified {
				tag += ",VERIFIED"
			}
			if entry.Revision > 0 || strings.EqualFold(strings.TrimSpace(entry.UpdatedBy), "user") {
				tag += ",REVISED"
			}
			fmt.Fprintf(&b, "- [%s | %s] %s: %s", tag, entry.Role, clean(entry.Title, 80), clean(entry.Value, 140))
			if ev := clean(entry.Evidence, 80); ev != "" {
				fmt.Fprintf(&b, " (ref=%s)", ev)
			}
			b.WriteByte('\n')
		}
	}

	if len(sess.ProgressReports) > 0 {
		start := 0
		if len(sess.ProgressReports) > maxDistillRecentReportsInPrompt {
			start = len(sess.ProgressReports) - maxDistillRecentReportsInPrompt
		}
		fmt.Fprintf(&b, "\nRecent Sidecar Progress Reports (latest %d of %d):\n", len(sess.ProgressReports)-start, len(sess.ProgressReports))
		for _, rep := range sess.ProgressReports[start:] {
			fmt.Fprintf(&b, "- [#%d R%d %d%%] %s", rep.Seq, rep.Round, rep.ProgressPct, clean(rep.Headline, 120))
			if len(rep.NewBreakthroughs) > 0 {
				fmt.Fprintf(&b, " | breakthroughs: %s", clean(strings.Join(rep.NewBreakthroughs, "; "), 180))
			}
			if len(rep.Blockers) > 0 {
				fmt.Fprintf(&b, " | blockers: %s", clean(strings.Join(rep.Blockers, "; "), 140))
			}
			if rep.RecommendedAction != "" {
				fmt.Fprintf(&b, " | next: %s", clean(rep.RecommendedAction, 120))
			}
			b.WriteByte('\n')
		}
	}

	if len(sess.PendingQuestions) > 0 {
		b.WriteString("\nActive Pending Questions / Blockers:\n")
		for _, q := range sess.PendingQuestions {
			fmt.Fprintf(&b, "- [%s/%s] %s\n", q.Role, q.Kind, clean(q.Question, 140))
		}
	}

	if sess.Synthesis != nil {
		b.WriteString("\nSynthesis Snapshot:\n")
		if sess.Synthesis.ExecutiveSummary != "" {
			fmt.Fprintf(&b, "- summary: %s\n", clean(sess.Synthesis.ExecutiveSummary, 180))
		}
		if sess.Synthesis.RecoveredAlgo != "" {
			fmt.Fprintf(&b, "- algo: %s\n", clean(sess.Synthesis.RecoveredAlgo, 140))
		}
		if len(sess.Synthesis.RemainingGaps) > 0 {
			fmt.Fprintf(&b, "- gaps: %s\n", clean(strings.Join(sess.Synthesis.RemainingGaps, "; "), 160))
		}
	}

	b.WriteString("\nDistill all of the above into strict JSON with AT MOST 5 sharp, deduplicated conclusions and zero emojis.")
	return b.String()
}
