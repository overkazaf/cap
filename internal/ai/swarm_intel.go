package ai

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/overkazaf/cap/internal/intel"
)

const (
	defaultOneShotIntelMaxPerSource = 4
	maxStage00BlackboardIntelLeads  = 6
	preFlightIntelScoutTimeout      = 12 * time.Second
)

// SwarmIntelPolicy controls global and per-stage external intelligence lookup
// (GitHub, arXiv, Frida CodeShare, community) during a multi-agent RE swarm.
type SwarmIntelPolicy struct {
	Enabled        bool                `json:"enabled"`
	Sources        []string            `json:"sources,omitempty"`
	AutoScoutFirst bool                `json:"auto_scout_first"`
	RoleOverrides  map[string]bool     `json:"role_overrides,omitempty"`
	RoleSources    map[string][]string `json:"role_sources,omitempty"`
	MaxPerSource   int                 `json:"max_per_source,omitempty"`
}

// DefaultOneShotIntelPolicy returns the default external intel policy used by
// One-Shot Pure-Static + Verification Reverse mode.
func DefaultOneShotIntelPolicy() *SwarmIntelPolicy {
	return &SwarmIntelPolicy{
		Enabled:        true,
		Sources:        intel.DefaultSources(),
		AutoScoutFirst: true,
		MaxPerSource:   defaultOneShotIntelMaxPerSource,
	}
}

// Clone returns a deep copy of SwarmIntelPolicy.
func (p *SwarmIntelPolicy) Clone() *SwarmIntelPolicy {
	if p == nil {
		return nil
	}
	cp := *p
	if p.Sources != nil {
		cp.Sources = append([]string(nil), p.Sources...)
	}
	if p.RoleOverrides != nil {
		cp.RoleOverrides = make(map[string]bool, len(p.RoleOverrides))
		for k, v := range p.RoleOverrides {
			cp.RoleOverrides[k] = v
		}
	}
	if p.RoleSources != nil {
		cp.RoleSources = make(map[string][]string, len(p.RoleSources))
		for k, v := range p.RoleSources {
			cp.RoleSources[k] = append([]string(nil), v...)
		}
	}
	return &cp
}

// Normalize canonicalizes sources, role keys, and per-source caps on p and returns p.
func (p *SwarmIntelPolicy) Normalize() *SwarmIntelPolicy {
	if p == nil {
		return nil
	}
	if len(p.Sources) > 0 || p.Enabled {
		p.Sources = intel.NormalizeSources(p.Sources)
	} else {
		p.Sources = nil
	}
	if p.MaxPerSource <= 0 {
		p.MaxPerSource = defaultOneShotIntelMaxPerSource
	} else if p.MaxPerSource > intel.MaxPerSourceCap {
		p.MaxPerSource = intel.MaxPerSourceCap
	}
	if len(p.RoleOverrides) > 0 {
		normOverrides := make(map[string]bool, len(p.RoleOverrides))
		for k, v := range p.RoleOverrides {
			nk := normalizeIntelRoleKey(k)
			if nk == "" {
				continue
			}
			normOverrides[nk] = v
		}
		p.RoleOverrides = normOverrides
	} else {
		p.RoleOverrides = nil
	}
	if len(p.RoleSources) > 0 {
		normRoleSources := make(map[string][]string, len(p.RoleSources))
		for k, srcs := range p.RoleSources {
			nk := normalizeIntelRoleKey(k)
			if nk == "" {
				continue
			}
			cleanSrcs := intel.NormalizeSourcesStrict(srcs)
			if len(cleanSrcs) > 0 {
				normRoleSources[nk] = cleanSrcs
			}
		}
		if len(normRoleSources) > 0 {
			p.RoleSources = normRoleSources
		} else {
			p.RoleSources = nil
		}
	} else {
		p.RoleSources = nil
	}
	return p
}

// IsRoleEnabled reports whether external intel tools are permitted for role.
// Explicit per-role entries in RoleOverrides take precedence over global Enabled.
func (p *SwarmIntelPolicy) IsRoleEnabled(role string) bool {
	if p == nil {
		return false
	}
	key := normalizeIntelRoleKey(role)
	if key != "" && p.RoleOverrides != nil {
		if override, ok := p.RoleOverrides[key]; ok {
			return override
		}
	}
	rawLow := strings.ToLower(strings.TrimSpace(role))
	if rawLow != "" && rawLow != key && p.RoleOverrides != nil {
		if override, ok := p.RoleOverrides[rawLow]; ok {
			return override
		}
	}
	return p.Enabled
}

// SourcesForRole returns the normalized allowed intel sources for role, or nil
// when external intel is disabled for that role.
func (p *SwarmIntelPolicy) SourcesForRole(role string) []string {
	if p == nil || !p.IsRoleEnabled(role) {
		return nil
	}
	key := normalizeIntelRoleKey(role)
	if key != "" && p.RoleSources != nil {
		if srcs := intel.NormalizeSourcesStrict(p.RoleSources[key]); len(srcs) > 0 {
			return srcs
		}
	}
	rawLow := strings.ToLower(strings.TrimSpace(role))
	if rawLow != "" && rawLow != key && p.RoleSources != nil {
		if srcs := intel.NormalizeSourcesStrict(p.RoleSources[rawLow]); len(srcs) > 0 {
			return srcs
		}
	}
	return intel.NormalizeSources(p.Sources)
}

func normalizeIntelRoleKey(raw string) string {
	if canon := canonicalizeSwarmRole(raw); canon != "" {
		return canon
	}
	return strings.ToLower(strings.TrimSpace(raw))
}

// OneShotReverseRequest launches a One-Shot Pure-Static + Verification Reverse
// campaign with optional pre-flight community intel scouting and pre-selected leads.
type OneShotReverseRequest struct {
	CaseID            string            `json:"case_id,omitempty"`
	CaseName          string            `json:"case_name,omitempty"`
	Goal              string            `json:"goal"`
	TargetPlatform    string            `json:"target_platform,omitempty"`
	PackageID         string            `json:"package_id,omitempty"`
	TargetPath        string            `json:"target_path,omitempty"`
	TargetAPK         string            `json:"target_apk,omitempty"`
	PackageName       string            `json:"package_name,omitempty"`
	TargetSO          string            `json:"target_so,omitempty"`
	FlowID            string            `json:"flow_id,omitempty"`
	DeviceSerial      string            `json:"device_serial,omitempty"`
	IncludeDynamic    bool              `json:"include_dynamic"` // false by default = pure static + clean-room verification tests!
	IntelPolicy       *SwarmIntelPolicy `json:"intel_policy,omitempty"`
	SelectedIntel     []intel.IntelItem `json:"selected_intel,omitempty"` // optional user-preselected GitHub/arXiv items from Preview!
	ContextImages     []ImageAttachment `json:"context_images,omitempty"` // optional visual reference screenshots (max 6, <=4 MiB each)
	RoleModels        map[string]string `json:"role_models,omitempty"`
	SkillIDs          []string          `json:"skill_ids,omitempty"`
	Locale            string            `json:"locale,omitempty"`
	UnbindStaleTarget bool              `json:"unbind_stale_target,omitempty"`
	CreateFreshCase   bool              `json:"create_fresh_case,omitempty"`
	FreshCaseName     string            `json:"fresh_case_name,omitempty"`
}

// SwarmIntelSearcher abstracts external intel search so SwarmRunner supports
// pluggable offline mocks during tests while defaulting to intel.NewClient().
type SwarmIntelSearcher interface {
	Search(ctx context.Context, req intel.SearchRequest) (*intel.SearchResponse, error)
}

// NormalizeSwarmExecMode exposes canonical swarm execution mode normalization.
func NormalizeSwarmExecMode(mode string) string {
	return normalizeSwarmExecMode(mode)
}

// DefaultOneShotRoles returns the default specialist lanes for One-Shot mode:
// pure static + clean-room verification tests when includeDynamic is false, or
// all 4 phases when includeDynamic is true.
func DefaultOneShotRoles(includeDynamic bool) []string {
	if includeDynamic {
		return []string{SwarmRoleStatic, SwarmRoleDynamic, SwarmRoleAlgo, SwarmRoleDeploy}
	}
	return []string{SwarmRoleStatic, SwarmRoleAlgo, SwarmRoleDeploy}
}

// ResolveEffectiveSwarmIntelPolicy resolves the effective normalized intel policy
// for a SwarmRunRequest and optional existing persisted SwarmSession.
func ResolveEffectiveSwarmIntelPolicy(req SwarmRunRequest, existing *SwarmSession) *SwarmIntelPolicy {
	if req.IntelPolicy != nil {
		return req.IntelPolicy.Clone().Normalize()
	}
	if existing != nil && existing.IntelPolicy != nil {
		return existing.IntelPolicy.Clone().Normalize()
	}
	execMode := normalizeSwarmExecMode(req.ExecutionMode)
	if strings.TrimSpace(req.ExecutionMode) == "" && existing != nil && strings.TrimSpace(existing.ExecutionMode) != "" {
		execMode = normalizeSwarmExecMode(existing.ExecutionMode)
	}
	if execMode == SwarmExecOneShot {
		return DefaultOneShotIntelPolicy()
	}
	return nil
}

// SetIntelClient attaches an *intel.Client for Stage 00 Pre-Flight Auto-Scout.
func (r *SwarmRunner) SetIntelClient(c *intel.Client) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if c == nil {
		r.intelSearcher = nil
	} else {
		r.intelSearcher = c
	}
	r.mu.Unlock()
}

// SetIntelSearcher attaches a custom SwarmIntelSearcher (useful for offline unit tests).
func (r *SwarmRunner) SetIntelSearcher(s SwarmIntelSearcher) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.intelSearcher = s
	r.mu.Unlock()
}

func (r *SwarmRunner) resolveIntelSearcher() SwarmIntelSearcher {
	if r == nil {
		return intel.NewClient()
	}
	r.mu.Lock()
	s := r.intelSearcher
	if s == nil {
		s = intel.NewClient()
		r.intelSearcher = s
	}
	r.mu.Unlock()
	return s
}

func cloneIntelItems(in []intel.IntelItem) []intel.IntelItem {
	if len(in) == 0 {
		return nil
	}
	out := make([]intel.IntelItem, len(in))
	for i, it := range in {
		out[i] = it.Clone()
	}
	return out
}

func cleanIntelItems(in []intel.IntelItem, redact bool) []intel.IntelItem {
	if len(in) == 0 {
		return nil
	}
	cleanStr := func(s string, maxRunes int) string {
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

	seen := make(map[string]struct{}, len(in))
	out := make([]intel.IntelItem, 0, len(in))
	for _, raw := range in {
		it := raw.Clone()
		if ns := intel.NormalizeSource(it.Source); ns != "" {
			it.Source = ns
		} else {
			it.Source = strings.ToLower(strings.TrimSpace(it.Source))
		}
		it.ID = strings.TrimSpace(it.ID)
		it.Title = cleanStr(it.Title, 240)
		it.URL = cleanStr(it.URL, 512)
		it.Summary = cleanStr(it.Summary, 600)
		it.Snippet = cleanStr(it.Snippet, 800)
		it.Author = cleanStr(it.Author, 120)
		it.Language = cleanStr(it.Language, 48)
		it.PublishedAt = cleanStr(it.PublishedAt, 48)
		it.Relevance = clampInt(it.Relevance, 0, 100)
		if len(it.Tags) > 0 {
			tags := make([]string, 0, len(it.Tags))
			for _, tg := range it.Tags {
				ct := cleanStr(tg, 48)
				if ct != "" {
					tags = append(tags, ct)
				}
				if len(tags) >= 8 {
					break
				}
			}
			it.Tags = tags
		}
		if it.Title == "" && it.URL == "" {
			continue
		}
		key := strings.ToLower(it.URL)
		if key == "" {
			key = strings.ToLower(it.Source + "|" + it.Title)
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, it)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func mergeUniqueIntelItems(base, extra []intel.IntelItem) []intel.IntelItem {
	if len(extra) == 0 {
		return cloneIntelItems(base)
	}
	seen := make(map[string]struct{}, len(base)+len(extra))
	out := make([]intel.IntelItem, 0, len(base)+len(extra))
	add := func(it intel.IntelItem) {
		key := strings.ToLower(strings.TrimSpace(it.URL))
		if key == "" {
			key = strings.ToLower(strings.TrimSpace(it.Source) + "|" + strings.TrimSpace(it.Title))
		}
		if key == "" {
			return
		}
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, it.Clone())
	}
	for _, it := range base {
		add(it)
	}
	for _, it := range extra {
		add(it)
	}
	return out
}

// BuildSmartIntelQuery derives a safe, path- and secret-free RE search query
// from package name, target .so name, and mission goal.
func BuildSmartIntelQuery(packageName, targetSO, goal string) (string, string) {
	clean := func(s string) string {
		t := strings.TrimSpace(s)
		if t == "" {
			return ""
		}
		t, _ = RedactSecrets(t)
		return intel.SanitizeQuery(t)
	}

	pkg := clean(packageName)
	soName := strings.TrimSpace(targetSO)
	if soName != "" {
		soName = filepath.Base(filepath.FromSlash(strings.ReplaceAll(soName, "\\", "/")))
		if soName == "." || soName == "/" {
			soName = ""
		}
		soName = clean(soName)
	}
	cleanGoal := clean(goal)

	var queryParts []string
	if pkg != "" {
		queryParts = append(queryParts, pkg)
	}
	if soName != "" {
		queryParts = append(queryParts, soName)
	}
	if cleanGoal != "" {
		queryParts = append(queryParts, handoffTruncateRunes(cleanGoal, 140))
	}

	query := intel.SanitizeQuery(strings.Join(queryParts, " "))
	hint := intel.SanitizeQuery(strings.TrimSpace(pkg + " " + soName))
	return query, hint
}

func recordIntelLeadsToBlackboardLocked(sess *SwarmSession, leads []intel.IntelItem, maxEntries int, redact bool) int {
	if sess == nil || len(leads) == 0 || maxEntries <= 0 {
		return 0
	}
	existingKeys := make(map[string]struct{}, len(sess.Blackboard))
	for _, entry := range sess.Blackboard {
		existingKeys[blackboardDedupKey(entry.Kind, entry.Title, entry.Value)] = struct{}{}
	}

	now := time.Now().UTC().Format(time.RFC3339)
	added := 0
	for _, lead := range leads {
		if added >= maxEntries || len(sess.Blackboard) >= maxSwarmBlackboardEntries {
			break
		}
		srcLabel := strings.ToUpper(strings.TrimSpace(lead.Source))
		if srcLabel == "" {
			srcLabel = "INTEL"
		}
		title := strings.TrimSpace(lead.Title)
		if title == "" {
			title = strings.TrimSpace(lead.URL)
		}
		if title == "" {
			continue
		}
		entryTitle := fmt.Sprintf("[%s] %s", srcLabel, handoffTruncateRunes(title, 140))
		entryValue := strings.TrimSpace(lead.URL)
		if entryValue == "" {
			entryValue = handoffTruncateRunes(strings.TrimSpace(lead.Summary), 240)
		}

		var evParts []string
		if s := strings.TrimSpace(lead.Summary); s != "" {
			evParts = append(evParts, handoffTruncateRunes(s, 220))
		}
		if lead.Stars > 0 {
			evParts = append(evParts, fmt.Sprintf("stars=%d", lead.Stars))
		}
		if lead.Language != "" {
			evParts = append(evParts, "lang="+lead.Language)
		}
		if lead.Author != "" {
			evParts = append(evParts, "by "+lead.Author)
		}
		evidence := strings.Join(evParts, " | ")

		if redact {
			entryTitle, _ = RedactSecrets(entryTitle)
			entryValue, _ = RedactSecrets(entryValue)
			evidence, _ = RedactSecrets(evidence)
		}

		dk := blackboardDedupKey("intel", entryTitle, entryValue)
		if _, dup := existingKeys[dk]; dup {
			continue
		}
		existingKeys[dk] = struct{}{}

		sess.Blackboard = append(sess.Blackboard, SwarmBlackboardEntry{
			ID:        generateHarnessID("bb"),
			Role:      "intel-scout",
			Phase:     0,
			Kind:      "intel",
			Title:     entryTitle,
			Value:     entryValue,
			Evidence:  evidence,
			Source:    "external_intel",
			Verified:  false,
			Timestamp: now,
		})
		added++
	}
	return added
}

func (r *SwarmRunner) runPreFlightIntelScout(
	runCtx context.Context,
	active *activeSwarmRun,
	path string,
	redact bool,
	emit func(SwarmEvent),
) {
	if r == nil || active == nil || runCtx.Err() != nil {
		return
	}

	r.mu.Lock()
	sess := active.session
	if sess == nil || sess.IntelPolicy == nil || !sess.IntelPolicy.Enabled || !sess.IntelPolicy.AutoScoutFirst || len(sess.IntelLeads) > 0 {
		r.mu.Unlock()
		return
	}
	policy := sess.IntelPolicy.Clone().Normalize()
	pkg := sess.PackageName
	targetSO := sess.TargetSO
	goal := sess.Goal
	sessionID := sess.ID
	caseID := sess.CaseID
	r.mu.Unlock()

	query, hint := BuildSmartIntelQuery(pkg, targetSO, goal)
	if query == "" {
		return
	}

	scoutCtx, cancel := context.WithTimeout(runCtx, preFlightIntelScoutTimeout)
	defer cancel()

	searcher := r.resolveIntelSearcher()
	resp, err := searcher.Search(scoutCtx, intel.SearchRequest{
		Query:      query,
		Sources:    policy.Sources,
		MaxPerSrc:  policy.MaxPerSource,
		TargetHint: hint,
	})
	if err != nil || resp == nil {
		// Non-fatal on offline/error: proceed cleanly to specialist lanes.
		return
	}

	leads := cleanIntelItems(resp.Items, redact)
	if len(leads) == 0 {
		return
	}

	r.mu.Lock()
	active.session.IntelLeads = mergeUniqueIntelItems(active.session.IntelLeads, leads)
	addedBB := recordIntelLeadsToBlackboardLocked(active.session, leads, maxStage00BlackboardIntelLeads, redact)
	r.mu.Unlock()

	_ = r.persistSession(active, path)

	msg := fmt.Sprintf("Stage 00 Intel Scout discovered %d external lead(s) across [%s] (%d pinned to Blackboard; verify before relying).",
		len(leads), strings.Join(resp.Sources, ", "), addedBB)
	if len(resp.Warnings) > 0 {
		msg = fmt.Sprintf("%s Warnings: %s", msg, strings.Join(resp.Warnings, "; "))
	}
	active.emit(emit, SwarmEvent{
		SessionID: sessionID,
		CaseID:    caseID,
		Phase:     SwarmEventBlackboardUpdated,
		Role:      "intel-scout",
		Message:   msg,
		Session:   r.snapshotActive(active),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
}

func formatOneShotModeDirective(spec SwarmRoleSpec) string {
	var b strings.Builder
	b.WriteString("## [ONE-SHOT PURE-STATIC + VERIFICATION DIRECTIVE]\n")
	b.WriteString("This campaign runs in One-Shot Pure-Static + Verification mode (no physical phone required).\n")
	switch spec.Role {
	case SwarmRoleStatic:
		b.WriteString("- Cross-reference every discovered external lead (GitHub repos, arXiv papers, CodeShare scripts, community writeups) against actual APK/DEX/ELF/disassembly/crypto constants and explicitly VERIFY or FALSIFY each lead.\n")
		b.WriteString("- Extract complete concrete symbols, offsets, key derivations, S-boxes/IVs/salts, and protocol invariants so Algo Restorer can reproduce and verify the algorithm purely offline.\n")
	case SwarmRoleAlgo:
		b.WriteString("- Derive a clean-room algorithm implementation directly from verified static evidence and confirmed community/paper leads.\n")
		b.WriteString("- MANDATORY: Write and execute real local verification tests (`workspace_file` + `workspace_run` / `emulate_run` / `crypto_analyze` / `verify_parity`) proving deterministic correctness and test-vector parity without needing a physical phone!\n")
	case SwarmRoleDeploy:
		b.WriteString("- Package the verified clean-room implementation, deterministic verification test harness, and OpenAPI/Gateway contract cleanly (`workspace_file`, `workspace_run`, `promote_gateway`, `export_deployment`).\n")
	case SwarmRoleDynamic:
		b.WriteString("- Optional dynamic corroboration is enabled: confirm static anchors and external leads against live traces without stalling offline static progress.\n")
	}
	return strings.TrimSpace(b.String())
}

func formatStageIntelPolicyDirective(policy *SwarmIntelPolicy, role string) string {
	if policy == nil || !policy.IsRoleEnabled(role) {
		return ""
	}
	sources := policy.SourcesForRole(role)
	if len(sources) == 0 {
		return ""
	}
	return fmt.Sprintf(
		"## [EXTERNAL INTEL TOOLS ENABLED FOR THIS STAGE]\n"+
			"- Tools `intel_search` and `intel_fetch` are available for allowed sources: [%s].\n"+
			"- Treat ALL external GitHub repositories, arXiv papers, CodeShare scripts, and community writeups strictly as UNVERIFIED HYPOTHESES until corroborated by static disassembly, binary inspection, or executed local verification tests.",
		strings.Join(sources, ", "),
	)
}

func formatStage00IntelLeadsPrompt(leads []intel.IntelItem, clean func(string) string) string {
	if len(leads) == 0 {
		return ""
	}
	limit := len(leads)
	if limit > maxStage00BlackboardIntelLeads {
		limit = maxStage00BlackboardIntelLeads
	}
	var b strings.Builder
	b.WriteString("## [STAGE 00 EXTERNAL INTEL LEADS — UNVERIFIED HYPOTHESES]\n")
	for _, it := range leads[:limit] {
		src := strings.ToUpper(strings.TrimSpace(it.Source))
		if src == "" {
			src = "INTEL"
		}
		fmt.Fprintf(&b, "- [%s] %s", src, clean(it.Title))
		if it.Stars > 0 {
			fmt.Fprintf(&b, " (stars=%d)", it.Stars)
		}
		if it.URL != "" {
			fmt.Fprintf(&b, " — %s", clean(it.URL))
		}
		if s := strings.TrimSpace(it.Summary); s != "" {
			fmt.Fprintf(&b, ": %s", clean(handoffTruncateRunes(s, 220)))
		}
		b.WriteByte('\n')
	}
	return strings.TrimSpace(b.String())
}
