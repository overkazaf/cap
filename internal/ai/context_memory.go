package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultCompactionCharThreshold is the default uncompacted step history
	// character volume (approx. 7k–9k tokens) at which rolling compaction triggers.
	DefaultCompactionCharThreshold = 26000

	// DefaultKeepRecentSteps is the default number of most-recent steps kept
	// verbatim in the prompt after rolling compaction.
	DefaultKeepRecentSteps = 4

	compactionStepCountOverhead   = 6
	defaultWorkingMemoryMaxBytes  = 6000
	defaultCompactedSummaryBytes  = 2048
	maxWorkingMemorySummaryBytes  = 4096
	maxWorkingMemoryFacts         = 30
	maxWorkingMemoryArtifacts     = 30
	maxWorkingMemoryRejected      = 15
	maxWorkingMemoryOpenQuestions = 15
	maxCompactPromptStepOutput    = 1500
	maxCompactLLMTimeoutSec       = 45
	maxCompactLLMMaxTokens        = 2048
	maxLoopGuardBriefBytes        = 160
)

var (
	// Matches common Unix/Windows/relative artifact paths with extensions or
	// recognizable workspace prefixes while avoiding URLs.
	artifactPathRe = regexp.MustCompile(`(?i)(?:^|[\s"'` + "`" + `(\[:,=])((?:/[a-z0-9._@+-]+){2,}|(?:[a-z]:\\[^\s"'` + "`" + `)\],;]+)|(?:[a-z0-9._-]+/)+[a-z0-9._-]+\.(?:apk|so|dex|jar|smali|java|kt|py|js|ts|go|c|cc|cpp|h|hpp|sh|json|yaml|yml|xml|txt|log|bin|elf|pcap|zip|tar|gz|md|cfg|ini|conf))`)
)

// SwarmSteeringNote represents a live mid-flight operator guidance note
// injected into an active or paused single-agent or multi-agent swarm session.
type SwarmSteeringNote struct {
	ID        string `json:"id"`
	Role      string `json:"role,omitempty"`
	Message   string `json:"message"`
	Round     int    `json:"round,omitempty"`
	Applied   bool   `json:"applied"`
	Timestamp string `json:"timestamp"`
}

// SteeringNote is an alias of SwarmSteeringNote for single-agent clarity.
type SteeringNote = SwarmSteeringNote

func cloneSteeringNotes(in []SwarmSteeringNote) []SwarmSteeringNote {
	if len(in) == 0 {
		return nil
	}
	out := make([]SwarmSteeringNote, len(in))
	copy(out, in)
	return out
}

// WorkingMemory holds a compact, structured summary of older agent steps so
// long-running sessions maintain continuity without unbounded prompt growth.
type WorkingMemory struct {
	Summary            string   `json:"summary,omitempty"`
	ConfirmedFacts     []string `json:"confirmed_facts,omitempty"`
	RejectedHypotheses []string `json:"rejected_hypotheses,omitempty"`
	ArtifactPaths      []string `json:"artifact_paths,omitempty"`
	OpenQuestions      []string `json:"open_questions,omitempty"`
	CompactedUpToStep  int      `json:"compacted_up_to_step,omitempty"`
	CompactionCount    int      `json:"compaction_count,omitempty"`
	UpdatedAt          string   `json:"updated_at,omitempty"`
}

// Clone returns a deep copy of WorkingMemory.
func (m *WorkingMemory) Clone() *WorkingMemory {
	if m == nil {
		return nil
	}
	cp := *m
	if m.ConfirmedFacts != nil {
		cp.ConfirmedFacts = append([]string(nil), m.ConfirmedFacts...)
	}
	if m.RejectedHypotheses != nil {
		cp.RejectedHypotheses = append([]string(nil), m.RejectedHypotheses...)
	}
	if m.ArtifactPaths != nil {
		cp.ArtifactPaths = append([]string(nil), m.ArtifactPaths...)
	}
	if m.OpenQuestions != nil {
		cp.OpenQuestions = append([]string(nil), m.OpenQuestions...)
	}
	return &cp
}

// Merge combines another WorkingMemory into m, deduplicating list entries
// case-insensitively and enforcing sensible upper caps on every section.
func (m *WorkingMemory) Merge(other *WorkingMemory) {
	if m == nil || other == nil {
		return
	}

	otherSummary := strings.TrimSpace(other.Summary)
	if otherSummary != "" {
		curSummary := strings.TrimSpace(m.Summary)
		switch {
		case curSummary == "":
			m.Summary = truncateSummaryTail(otherSummary, maxWorkingMemorySummaryBytes)
		case strings.EqualFold(curSummary, otherSummary) ||
			strings.Contains(strings.ToLower(otherSummary), strings.ToLower(curSummary)):
			m.Summary = truncateSummaryTail(otherSummary, maxWorkingMemorySummaryBytes)
		case strings.Contains(strings.ToLower(curSummary), strings.ToLower(otherSummary)):
			m.Summary = truncateSummaryTail(curSummary, maxWorkingMemorySummaryBytes)
		default:
			m.Summary = truncateSummaryTail(curSummary+"\n"+otherSummary, maxWorkingMemorySummaryBytes)
		}
	}

	m.ConfirmedFacts = mergeMemoryStrings(m.ConfirmedFacts, other.ConfirmedFacts, maxWorkingMemoryFacts)
	m.RejectedHypotheses = mergeMemoryStrings(m.RejectedHypotheses, other.RejectedHypotheses, maxWorkingMemoryRejected)
	m.ArtifactPaths = mergeMemoryStrings(m.ArtifactPaths, other.ArtifactPaths, maxWorkingMemoryArtifacts)
	m.OpenQuestions = mergeMemoryStrings(m.OpenQuestions, other.OpenQuestions, maxWorkingMemoryOpenQuestions)

	if other.CompactedUpToStep > m.CompactedUpToStep {
		m.CompactedUpToStep = other.CompactedUpToStep
	}
	if other.CompactionCount > m.CompactionCount {
		m.CompactionCount = other.CompactionCount
	}
	if ts := strings.TrimSpace(other.UpdatedAt); ts != "" {
		m.UpdatedAt = ts
	}
}

// FormatForPrompt renders WorkingMemory as a compact, structured Markdown-lite
// section bounded to maxBytes for direct LLM prompt injection.
func (m *WorkingMemory) FormatForPrompt(maxBytes int) string {
	if m == nil || m.isEmpty() {
		return ""
	}
	if maxBytes <= 0 {
		maxBytes = defaultWorkingMemoryMaxBytes
	}

	var b strings.Builder
	if m.CompactedUpToStep > 0 || m.CompactionCount > 0 {
		fmt.Fprintf(&b, "## Working Memory (compacted up to step #%d, compactions=%d)\n", m.CompactedUpToStep, m.CompactionCount)
	} else {
		b.WriteString("## Working Memory\n")
	}

	if summary := strings.TrimSpace(m.Summary); summary != "" {
		b.WriteString("### Summary\n")
		b.WriteString(summary)
		b.WriteByte('\n')
	}
	writeMemorySection(&b, "Confirmed Facts", m.ConfirmedFacts)
	writeMemorySection(&b, "Artifact Paths", m.ArtifactPaths)
	writeMemorySection(&b, "Rejected Hypotheses / Failed Approaches", m.RejectedHypotheses)
	writeMemorySection(&b, "Open Questions", m.OpenQuestions)

	out := strings.TrimSpace(b.String())
	if len(out) <= maxBytes {
		return out
	}

	const suffix = "\n... [working memory truncated]"
	if maxBytes <= len(suffix) {
		return truncatePrefixUTF8(out, maxBytes)
	}
	return strings.TrimRight(truncatePrefixUTF8(out, maxBytes-len(suffix)), " \t\r\n") + suffix
}

func (m *WorkingMemory) isEmpty() bool {
	if m == nil {
		return true
	}
	return strings.TrimSpace(m.Summary) == "" &&
		len(m.ConfirmedFacts) == 0 &&
		len(m.RejectedHypotheses) == 0 &&
		len(m.ArtifactPaths) == 0 &&
		len(m.OpenQuestions) == 0
}

func writeMemorySection(b *strings.Builder, title string, items []string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(b, "### %s\n", title)
	for _, item := range items {
		t := strings.TrimSpace(item)
		if t == "" {
			continue
		}
		fmt.Fprintf(b, "- %s\n", t)
	}
}

func mergeMemoryStrings(existing, incoming []string, maxItems int) []string {
	seen := make(map[string]struct{}, len(existing)+len(incoming))
	out := make([]string, 0, len(existing)+len(incoming))

	add := func(items []string) {
		for _, raw := range items {
			cleaned := normalizeSingleLine(raw, 280)
			if cleaned == "" {
				continue
			}
			key := strings.ToLower(cleaned)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, cleaned)
		}
	}

	add(existing)
	add(incoming)

	if maxItems > 0 && len(out) > maxItems {
		out = out[len(out)-maxItems:]
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeSingleLine(s string, maxBytes int) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	trimmed = strings.ReplaceAll(trimmed, "\r\n", " ")
	trimmed = strings.ReplaceAll(trimmed, "\n", " ")
	trimmed = strings.ReplaceAll(trimmed, "\r", " ")
	trimmed = strings.ReplaceAll(trimmed, "\t", " ")
	parts := strings.Fields(trimmed)
	joined := strings.Join(parts, " ")
	if maxBytes > 0 && len(joined) > maxBytes {
		if maxBytes <= 3 {
			return truncatePrefixUTF8(joined, maxBytes)
		}
		return truncatePrefixUTF8(joined, maxBytes-3) + "..."
	}
	return joined
}

func truncateSummaryTail(s string, maxBytes int) string {
	trimmed := strings.TrimSpace(s)
	if maxBytes <= 0 || len(trimmed) <= maxBytes {
		return trimmed
	}
	const prefix = "... [earlier summary compacted]\n"
	if maxBytes <= len(prefix) {
		return truncateSuffixUTF8(trimmed, maxBytes)
	}
	return prefix + strings.TrimLeft(truncateSuffixUTF8(trimmed, maxBytes-len(prefix)), " \t\r\n")
}

// EstimateStepHistoryChars estimates the serialized prompt character volume of
// steps across plans, tools, arguments, outputs, errors, and thinking text.
func EstimateStepHistoryChars(steps []AgentStep) int {
	total := 0
	for _, st := range steps {
		total += len(st.Plan) + len(st.Tool) + len(st.Output) + len(st.Error) + len(st.Thinking)
		if len(st.ToolArgs) > 0 {
			if raw, err := json.Marshal(st.ToolArgs); err == nil {
				total += len(raw)
			}
		}
	}
	return total
}

// NeedsCompaction reports whether uncompacted steps should be compacted into
// WorkingMemory. It returns true when there are uncompacted steps beyond
// keepRecent AND either their char volume exceeds charThreshold OR the
// uncompacted step count is at least keepRecent + 6.
func NeedsCompaction(steps []AgentStep, compactedUpTo int, keepRecent int, charThreshold int) bool {
	if keepRecent <= 0 {
		keepRecent = DefaultKeepRecentSteps
	}
	if charThreshold <= 0 {
		charThreshold = DefaultCompactionCharThreshold
	}
	uncompacted := uncompactedStepsSlice(steps, compactedUpTo)
	if len(uncompacted) <= keepRecent {
		return false
	}
	if len(uncompacted) >= keepRecent+compactionStepCountOverhead {
		return true
	}
	return EstimateStepHistoryChars(uncompacted) > charThreshold
}

// CompactStepsDeterministic compacts all uncompacted steps older than the last
// keepRecent steps into WorkingMemory without making any network calls.
// It returns (updatedMem, recentSteps, didCompact).
func CompactStepsDeterministic(mem *WorkingMemory, steps []AgentStep, keepRecent int, maxSummaryBytes int) (*WorkingMemory, []AgentStep, bool) {
	if keepRecent <= 0 {
		keepRecent = DefaultKeepRecentSteps
	}
	if maxSummaryBytes <= 0 {
		maxSummaryBytes = defaultCompactedSummaryBytes
	}

	out := mem.Clone()
	if out == nil {
		out = &WorkingMemory{}
	}

	uncompacted, startPos := uncompactedStepsWithOffset(steps, out.CompactedUpToStep)
	if len(uncompacted) <= keepRecent {
		return out, cloneStepSlice(uncompacted), false
	}

	splitAt := len(uncompacted) - keepRecent
	toCompact := uncompacted[:splitAt]
	recent := cloneStepSlice(uncompacted[splitAt:])

	var (
		summaryLines []string
		facts        []string
		rejected     []string
		artifacts    []string
		lastStepNum  = out.CompactedUpToStep
	)

	for i, st := range toCompact {
		stepNum := stepLogicalNumber(st, startPos+i)
		if stepNum > lastStepNum {
			lastStepNum = stepNum
		}

		// Extract candidate artifact paths from args, plan, and output.
		artifacts = append(artifacts, extractArtifactPathsFromStep(st)...)

		toolLabel := strings.TrimSpace(st.Tool)
		planText := normalizeSingleLine(st.Plan, 160)
		argsText := compactArgsPreview(st.ToolArgs, 120)
		errText := normalizeSingleLine(st.Error, 180)
		outLine := firstMeaningfulLine(st.Output, 180)

		isErr := errText != "" || strings.EqualFold(strings.TrimSpace(st.Status), "error")
		if isErr {
			if errText == "" {
				errText = outLine
			}
			if errText == "" {
				errText = "step failed"
			}
			var rej string
			switch {
			case toolLabel != "" && argsText != "":
				rej = fmt.Sprintf("%s(%s): %s", toolLabel, argsText, errText)
			case toolLabel != "":
				rej = fmt.Sprintf("%s: %s", toolLabel, errText)
			case planText != "":
				rej = fmt.Sprintf("%s — %s", planText, errText)
			default:
				rej = fmt.Sprintf("step #%d: %s", stepNum, errText)
			}
			rejected = append(rejected, rej)
			summaryLines = append(summaryLines, fmt.Sprintf("Step #%d [error%s]: %s", stepNum, formatToolSuffix(toolLabel), rej))
			continue
		}

		var fact string
		switch {
		case planText != "" && outLine != "":
			fact = fmt.Sprintf("%s -> %s", planText, outLine)
		case toolLabel != "" && outLine != "":
			fact = fmt.Sprintf("%s: %s", toolLabel, outLine)
		case planText != "":
			fact = planText
		case outLine != "":
			fact = outLine
		}
		if fact != "" {
			facts = append(facts, fact)
			summaryLines = append(summaryLines, fmt.Sprintf("Step #%d [%s%s]: %s", stepNum, defaultStepStatus(st.Status), formatToolSuffix(toolLabel), fact))
		}
	}

	delta := &WorkingMemory{
		Summary:            strings.Join(summaryLines, "\n"),
		ConfirmedFacts:     facts,
		RejectedHypotheses: rejected,
		ArtifactPaths:      artifacts,
		CompactedUpToStep:  lastStepNum,
		UpdatedAt:          time.Now().UTC().Format(time.RFC3339),
	}
	out.Merge(delta)
	out.Summary = truncateSummaryTail(out.Summary, maxSummaryBytes)
	out.CompactedUpToStep = lastStepNum
	out.CompactionCount++
	out.UpdatedAt = delta.UpdatedAt

	return out, recent, true
}

// CompactStepsWithLLM uses the configured LLM (via CompleteResilient with a
// short timeout and compact JSON schema) to distill older steps into structured
// WorkingMemory, seamlessly falling back to CompactStepsDeterministic on any
// transport error or invalid JSON output.
// It returns (updatedMem, recentSteps, promptTokens, completionTokens, didCompact).
func CompactStepsWithLLM(
	ctx context.Context,
	client *Client,
	profile ProviderConfig,
	mem *WorkingMemory,
	steps []AgentStep,
	keepRecent int,
	locale string,
	redact bool,
) (*WorkingMemory, []AgentStep, int, int, bool) {
	if keepRecent <= 0 {
		keepRecent = DefaultKeepRecentSteps
	}
	baseMem := mem.Clone()
	if baseMem == nil {
		baseMem = &WorkingMemory{}
	}

	uncompacted, startPos := uncompactedStepsWithOffset(steps, baseMem.CompactedUpToStep)
	if len(uncompacted) <= keepRecent {
		return baseMem, cloneStepSlice(uncompacted), 0, 0, false
	}

	if client == nil || (ctx != nil && ctx.Err() != nil) {
		detMem, recent, did := CompactStepsDeterministic(mem, steps, keepRecent, defaultCompactedSummaryBytes)
		return detMem, recent, 0, 0, did
	}

	splitAt := len(uncompacted) - keepRecent
	toCompact := uncompacted[:splitAt]
	recent := cloneStepSlice(uncompacted[splitAt:])

	lastStepNum := baseMem.CompactedUpToStep
	for i, st := range toCompact {
		if n := stepLogicalNumber(st, startPos+i); n > lastStepNum {
			lastStepNum = n
		}
	}

	compactProfile := normalizeProfileDefaults(profile)
	if compactProfile.TimeoutSec > maxCompactLLMTimeoutSec {
		compactProfile.TimeoutSec = maxCompactLLMTimeoutSec
	}
	if compactProfile.MaxTokens > maxCompactLLMMaxTokens {
		compactProfile.MaxTokens = maxCompactLLMMaxTokens
	}
	compactProfile.Temperature = 0
	profileSecrets := collectProfileSecrets(compactProfile)

	sysPrompt := buildCompactionSystemPrompt(locale)
	userPrompt := buildCompactionUserPrompt(baseMem, toCompact, startPos, redact, profileSecrets)

	policy := RetryPolicy{
		MaxRetries: 1,
		BaseDelay:  500 * time.Millisecond,
		MaxDelay:   2 * time.Second,
	}

	resp, err := client.CompleteResilient(ctx, compactProfile, sysPrompt, userPrompt, policy)
	if err != nil {
		detMem, detRecent, did := CompactStepsDeterministic(mem, steps, keepRecent, defaultCompactedSummaryBytes)
		return detMem, detRecent, 0, 0, did
	}

	cand, ok := ExtractStrictJSONObject(resp.Content)
	if !ok {
		detMem, detRecent, did := CompactStepsDeterministic(mem, steps, keepRecent, defaultCompactedSummaryBytes)
		return detMem, detRecent, resp.PromptTokens, resp.CompletionTokens, did
	}

	var parsed WorkingMemory
	if err := json.Unmarshal([]byte(cand), &parsed); err != nil || parsed.isEmpty() {
		detMem, detRecent, did := CompactStepsDeterministic(mem, steps, keepRecent, defaultCompactedSummaryBytes)
		return detMem, detRecent, resp.PromptTokens, resp.CompletionTokens, did
	}

	// Sanitize LLM output to prevent secret leakage into persisted WorkingMemory.
	sanitizeWorkingMemory(&parsed, redact, profileSecrets)

	merged := baseMem.Clone()
	merged.Merge(&parsed)
	if consolidated := strings.TrimSpace(parsed.Summary); consolidated != "" {
		merged.Summary = truncateSummaryTail(consolidated, maxWorkingMemorySummaryBytes)
	}
	merged.CompactedUpToStep = lastStepNum
	merged.CompactionCount = baseMem.CompactionCount + 1
	merged.UpdatedAt = time.Now().UTC().Format(time.RFC3339)

	return merged, recent, resp.PromptTokens, resp.CompletionTokens, true
}

func buildCompactionSystemPrompt(locale string) string {
	langRule := "Write summary, confirmed_facts, rejected_hypotheses, and open_questions in clear, concise English."
	if NormalizeLocale(locale) == "zh-CN" {
		langRule = "Write summary, confirmed_facts, rejected_hypotheses, and open_questions in clear, concise Simplified Chinese (简体中文). Keep JSON keys, tool names, addresses, symbols, and file paths exact."
	}
	return `You are a concise working-memory compactor for an autonomous reverse-engineering and security analysis agent.
Distill the prior Working Memory (if present) together with the older agent steps into a single compact JSON object.
` + langRule + `

Respond with ONLY a single valid JSON object (no markdown fences, no commentary):
{
  "summary": "concise consolidated progress summary (<= 8 sentences)",
  "confirmed_facts": ["verified factual findings, addresses, symbols, behaviors"],
  "rejected_hypotheses": ["failed tool calls, dead ends, or disproved hypotheses to avoid repeating"],
  "artifact_paths": ["discovered or generated file/binary/script paths"],
  "open_questions": ["unresolved questions or remaining verification items"]
}`
}

func buildCompactionUserPrompt(baseMem *WorkingMemory, toCompact []AgentStep, startPos int, redact bool, profileSecrets []string) string {
	clean := func(s string) string {
		if s == "" {
			return ""
		}
		if redact {
			return RedactLiteralSecrets(s, profileSecrets...)
		}
		out := s
		for _, sec := range profileSecrets {
			if t := strings.TrimSpace(sec); t != "" {
				out = strings.ReplaceAll(out, t, "[REDACTED]")
			}
		}
		return out
	}

	var b strings.Builder
	if prior := baseMem.FormatForPrompt(2800); prior != "" {
		b.WriteString(clean(prior))
		b.WriteString("\n\n")
	}

	b.WriteString("Steps to compact into Working Memory:\n")
	for i, st := range toCompact {
		stepNum := stepLogicalNumber(st, startPos+i)
		fmt.Fprintf(&b, "- Step #%d [status=%s", stepNum, defaultStepStatus(st.Status))
		if t := strings.TrimSpace(st.Tool); t != "" {
			fmt.Fprintf(&b, ", tool=%s", t)
		}
		b.WriteString("]:\n")
		if p := strings.TrimSpace(st.Plan); p != "" {
			fmt.Fprintf(&b, "  Plan: %s\n", clean(normalizeSingleLine(p, 240)))
		}
		if len(st.ToolArgs) > 0 {
			if rawArgs, err := json.Marshal(st.ToolArgs); err == nil {
				argStr := clean(string(rawArgs))
				if len(argStr) > 400 {
					argStr = truncatePrefixUTF8(argStr, 400) + "..."
				}
				fmt.Fprintf(&b, "  Args: %s\n", argStr)
			}
		}
		if st.Output != "" {
			out := clean(strings.TrimSpace(st.Output))
			if len(out) > maxCompactPromptStepOutput {
				out = truncatePrefixUTF8(out, maxCompactPromptStepOutput) + "\n... [truncated]"
			}
			fmt.Fprintf(&b, "  Output:\n%s\n", out)
		}
		if st.Error != "" {
			fmt.Fprintf(&b, "  Error: %s\n", clean(normalizeSingleLine(st.Error, 320)))
		}
	}
	b.WriteString("\nReturn ONLY the strict consolidated WorkingMemory JSON object.")
	return b.String()
}

func sanitizeWorkingMemory(m *WorkingMemory, redact bool, profileSecrets []string) {
	if m == nil {
		return
	}
	clean := func(s string) string {
		if s == "" {
			return ""
		}
		if redact {
			return RedactLiteralSecrets(s, profileSecrets...)
		}
		out := s
		for _, sec := range profileSecrets {
			if t := strings.TrimSpace(sec); t != "" {
				out = strings.ReplaceAll(out, t, "[REDACTED]")
			}
		}
		return out
	}
	cleanSlice := func(in []string) []string {
		if len(in) == 0 {
			return nil
		}
		out := make([]string, 0, len(in))
		for _, item := range in {
			if c := strings.TrimSpace(clean(item)); c != "" {
				out = append(out, c)
			}
		}
		return out
	}

	m.Summary = strings.TrimSpace(clean(m.Summary))
	m.ConfirmedFacts = cleanSlice(m.ConfirmedFacts)
	m.RejectedHypotheses = cleanSlice(m.RejectedHypotheses)
	m.ArtifactPaths = cleanSlice(m.ArtifactPaths)
	m.OpenQuestions = cleanSlice(m.OpenQuestions)
}

func stepLogicalNumber(st AgentStep, pos int) int {
	if st.Index > 0 {
		return st.Index
	}
	return pos + 1
}

func uncompactedStepsSlice(steps []AgentStep, compactedUpTo int) []AgentStep {
	sub, _ := uncompactedStepsWithOffset(steps, compactedUpTo)
	return sub
}

func uncompactedStepsWithOffset(steps []AgentStep, compactedUpTo int) ([]AgentStep, int) {
	if len(steps) == 0 {
		return nil, 0
	}
	if compactedUpTo <= 0 {
		return steps, 0
	}
	for i, st := range steps {
		if stepLogicalNumber(st, i) > compactedUpTo {
			return steps[i:], i
		}
	}
	return nil, len(steps)
}

func cloneStepSlice(steps []AgentStep) []AgentStep {
	if len(steps) == 0 {
		return nil
	}
	out := make([]AgentStep, len(steps))
	for i, st := range steps {
		out[i] = st.Clone()
	}
	return out
}

func formatToolSuffix(tool string) string {
	if tool == "" {
		return ""
	}
	return ", tool=" + tool
}

func defaultStepStatus(status string) string {
	s := strings.TrimSpace(status)
	if s == "" {
		return "done"
	}
	return s
}

func compactArgsPreview(args map[string]any, maxBytes int) string {
	if len(args) == 0 {
		return ""
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return ""
	}
	return normalizeSingleLine(string(raw), maxBytes)
}

func firstMeaningfulLine(s string, maxBytes int) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	for _, line := range lines {
		cleaned := normalizeSingleLine(line, maxBytes)
		if cleaned != "" {
			return cleaned
		}
	}
	return ""
}

func extractArtifactPathsFromStep(st AgentStep) []string {
	var paths []string
	// 1. Inspect path-like arguments directly.
	for k, v := range st.ToolArgs {
		sv, ok := v.(string)
		if !ok {
			continue
		}
		trimmed := strings.TrimSpace(sv)
		if trimmed == "" || isURLString(trimmed) {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		if strings.Contains(lk, "path") || strings.Contains(lk, "file") ||
			lk == "apk" || lk == "so" || lk == "target" || lk == "script" ||
			lk == "output" || lk == "dir" || lk == "binary" {
			if strings.ContainsAny(trimmed, `/\`) || strings.Contains(trimmed, ".") {
				paths = append(paths, trimmed)
			}
		}
	}
	// 2. Regex-scan plan and output for recognizable file paths.
	for _, src := range []string{st.Plan, st.Output} {
		if strings.TrimSpace(src) == "" {
			continue
		}
		matches := artifactPathRe.FindAllStringSubmatch(src, 16)
		for _, m := range matches {
			if len(m) < 2 {
				continue
			}
			cand := strings.TrimRight(strings.TrimSpace(m[1]), `.,;:)]}'"`+"`")
			if cand == "" || isURLString(cand) || len(cand) < 4 {
				continue
			}
			if strings.HasPrefix(cand, "//") {
				continue
			}
			paths = append(paths, cand)
		}
	}
	return paths
}

func isURLString(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(low, "http://") ||
		strings.HasPrefix(low, "https://") ||
		strings.HasPrefix(low, "ws://") ||
		strings.HasPrefix(low, "wss://")
}

// ToolLoopGuard deterministically detects repetitive identical tool calls and
// consecutive error streaks so agents can pivot strategy instead of looping.
type ToolLoopGuard struct {
	mu                 sync.Mutex
	callCounts         map[string]int
	globalConsecErrors int
	lastErrorTool      string
	toolConsecErrors   int
}

// NewToolLoopGuard creates a thread-safe ToolLoopGuard.
func NewToolLoopGuard() *ToolLoopGuard {
	return &ToolLoopGuard{
		callCounts: make(map[string]int),
	}
}

// Record logs one tool invocation outcome and reports whether the agent is
// stuck in a loop, along with a crisp actionable pivot hint when stuck.
func (g *ToolLoopGuard) Record(tool string, args map[string]any, failed bool, errMsg string) (stuck bool, hint string) {
	if g == nil {
		return false, ""
	}
	toolName := strings.TrimSpace(tool)
	if toolName == "" {
		toolName = "unknown_tool"
	}
	canonicalArgs := canonicalizeToolArgs(args)
	key := toolName + "|" + canonicalArgs

	g.mu.Lock()
	defer g.mu.Unlock()

	if g.callCounts == nil {
		g.callCounts = make(map[string]int)
	}
	g.callCounts[key]++
	count := g.callCounts[key]

	if failed {
		g.globalConsecErrors++
		if g.lastErrorTool == toolName {
			g.toolConsecErrors++
		} else {
			g.lastErrorTool = toolName
			g.toolConsecErrors = 1
		}
	} else {
		g.globalConsecErrors = 0
		g.lastErrorTool = ""
		g.toolConsecErrors = 0
	}

	briefArgs := normalizeSingleLine(canonicalArgs, maxLoopGuardBriefBytes)
	redactedErr, _ := RedactSecrets(errMsg)
	briefErr := normalizeSingleLine(redactedErr, maxLoopGuardBriefBytes)

	var reasons []string
	if count >= 2 {
		if failed {
			if briefErr != "" {
				reasons = append(reasons, fmt.Sprintf("identical failing call %s(%s) repeated %d times (last error: %s)", toolName, briefArgs, count, briefErr))
			} else {
				reasons = append(reasons, fmt.Sprintf("identical failing call %s(%s) repeated %d times", toolName, briefArgs, count))
			}
		} else {
			reasons = append(reasons, fmt.Sprintf("identical call %s(%s) already executed %d times", toolName, briefArgs, count))
		}
	}
	if failed && g.toolConsecErrors >= 3 {
		if briefErr != "" {
			reasons = append(reasons, fmt.Sprintf("tool %q failed %d times in a row (last error: %s)", toolName, g.toolConsecErrors, briefErr))
		} else {
			reasons = append(reasons, fmt.Sprintf("tool %q failed %d times in a row", toolName, g.toolConsecErrors))
		}
	}
	if failed && g.globalConsecErrors >= 4 {
		reasons = append(reasons, fmt.Sprintf("%d consecutive tool failures across recent steps", g.globalConsecErrors))
	}

	if len(reasons) == 0 {
		return false, ""
	}
	return true, fmt.Sprintf(
		"LoopGuard triggered: %s. Do NOT repeat the same call; inspect prior observations, change arguments/strategy, try an alternative tool, or ask the user if blocked.",
		strings.Join(reasons, "; "),
	)
}

// Reset clears all recorded call counts and consecutive error streaks.
func (g *ToolLoopGuard) Reset() {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.callCounts = make(map[string]int)
	g.globalConsecErrors = 0
	g.lastErrorTool = ""
	g.toolConsecErrors = 0
}

// SnapshotCounts returns a concurrency-safe copy of canonical call counts.
func (g *ToolLoopGuard) SnapshotCounts() map[string]int {
	out := make(map[string]int)
	if g == nil {
		return out
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, v := range g.callCounts {
		out[k] = v
	}
	return out
}

func canonicalizeToolArgs(args map[string]any) string {
	if len(args) == 0 {
		return "{}"
	}
	b, err := json.Marshal(args)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// ExtractStrictJSONObject extracts and validates a single JSON object from raw
// model output. It strips UTF-8 BOM and <think>...</think> blocks, checks
// fenced ```json blocks and balanced outermost {...} objects (never descending
// into inner sub-objects of a truncated outer object), applies lightweight
// string-safe repair (trailing commas before }/] and unescaped control chars
// inside strings), and verifies json.Valid.
//
// Returns ("", false) when no valid JSON object can be recovered.
func ExtractStrictJSONObject(raw string) (candidate string, ok bool) {
	cleaned := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if cleaned == "" {
		return "", false
	}

	// Fast path: raw text is already a valid top-level JSON object.
	if isValidJSONObject(cleaned) {
		return cleaned, true
	}

	// Strip <think>...</think> reasoning blocks before searching for JSON.
	stripped, _ := extractThinkTags(cleaned)
	stripped = strings.TrimSpace(stripped)
	if stripped == "" {
		return "", false
	}
	// If the remaining text starts with an unclosed <think> tag, the output was
	// truncated mid-reasoning and never emitted a final JSON object.
	if strings.HasPrefix(strings.ToLower(stripped), "<think") &&
		!strings.Contains(strings.ToLower(stripped), "</think>") {
		return "", false
	}

	tryCandidate := func(s string) (string, bool) {
		t := strings.TrimSpace(s)
		if !strings.HasPrefix(t, "{") || !strings.HasSuffix(t, "}") {
			return "", false
		}
		if isValidJSONObject(t) {
			return t, true
		}
		repaired := repairLightweightJSON(t)
		if isValidJSONObject(repaired) {
			return repaired, true
		}
		return "", false
	}

	// 1. Direct candidate (including lightweight repair for trailing commas / control chars).
	if strings.HasPrefix(stripped, "{") {
		if valid, ok := tryCandidate(stripped); ok {
			return valid, true
		}
		// If the outermost object starting at byte 0 is unclosed, do NOT fall
		// through and extract an inner nested sub-object from truncated JSON.
		if isTruncatedOuterObject(stripped) {
			return "", false
		}
	}

	// 2. Markdown code fences (prefer ```json blocks, then other fences).
	jsonFences, otherFences := extractMarkdownFences(stripped)
	for _, block := range append(jsonFences, otherFences...) {
		if valid, ok := tryCandidate(block); ok {
			return valid, true
		}
		for _, obj := range extractTopLevelBalancedObjects(block) {
			if valid, ok := tryCandidate(obj); ok {
				return valid, true
			}
		}
	}

	// 3. Outermost balanced {...} objects in surrounding prose (truncation-safe).
	for _, obj := range extractTopLevelBalancedObjects(stripped) {
		if valid, ok := tryCandidate(obj); ok {
			return valid, true
		}
	}

	return "", false
}

// BuildJSONRepairPrompt returns a concise follow-up prompt instructing the
// model to re-emit ONLY a strict valid JSON decision object when its previous
// response failed JSON extraction/validation.
func BuildJSONRepairPrompt(rawOutput string, locale string) string {
	excerpt := strings.TrimSpace(rawOutput)
	if len(excerpt) > 800 {
		excerpt = truncatePrefixUTF8(excerpt, 800) + "... [truncated]"
	}

	var b strings.Builder
	if NormalizeLocale(locale) == "zh-CN" {
		b.WriteString("你上一次的回复不是合法的 JSON 决策对象（可能包含多余说明文字、尾随逗号、未转义控制字符，或输出被截断）。\n")
		b.WriteString("请立即修复并只输出一个严格合法的 JSON 对象（不要使用 Markdown 代码块，不要附加任何解释文字，不要留尾随逗号）。")
		if excerpt != "" {
			b.WriteString("\n\n上一次无效输出片段：\n")
			b.WriteString(excerpt)
		}
		return b.String()
	}

	b.WriteString("Your previous response was not a valid JSON decision object (it may have contained extra prose, trailing commas, unescaped control characters, or was truncated).\n")
	b.WriteString("Reply with ONLY a single strict, valid JSON decision object (no markdown fences, no commentary outside JSON, no trailing commas).")
	if excerpt != "" {
		b.WriteString("\n\nInvalid output excerpt:\n")
		b.WriteString(excerpt)
	}
	return b.String()
}

func isValidJSONObject(s string) bool {
	t := strings.TrimSpace(s)
	return strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}") && json.Valid([]byte(t))
}

// isTruncatedOuterObject reports whether s begins with '{' and reaches EOF
// while still inside an unclosed brace or string.
func isTruncatedOuterObject(s string) bool {
	t := strings.TrimSpace(s)
	if !strings.HasPrefix(t, "{") {
		return false
	}
	depth := 0
	inString := false
	escaped := false
	for i := 0; i < len(t); i++ {
		ch := t[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inString = false
			}
			continue
		}
		switch ch {
		case '"':
			inString = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return false
			}
		}
	}
	return depth > 0 || inString
}

// extractTopLevelBalancedObjects finds outermost `{...}` spans while respecting
// JSON strings and escapes. Unlike naive scanning, if an outermost `{` is
// unclosed at EOF (truncated JSON), it stops instead of descending into inner
// nested `{...}` fragments.
func extractTopLevelBalancedObjects(text string) []string {
	var objs []string
	n := len(text)
	i := 0
	for i < n {
		if text[i] != '{' {
			i++
			continue
		}
		start := i
		depth := 0
		inString := false
		escaped := false
		matched := false
		for j := i; j < n; j++ {
			ch := text[j]
			if inString {
				if escaped {
					escaped = false
					continue
				}
				if ch == '\\' {
					escaped = true
					continue
				}
				if ch == '"' {
					inString = false
				}
				continue
			}
			switch ch {
			case '"':
				inString = true
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					objs = append(objs, text[start:j+1])
					i = j + 1
					matched = true
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			// Outermost '{' never closed before EOF: truncated JSON object.
			break
		}
	}
	return objs
}

// repairLightweightJSON fixes two common LLM JSON syntax slips without altering
// string semantics: (1) unescaped control characters inside double-quoted
// strings, and (2) trailing commas directly before '}' or ']'.
func repairLightweightJSON(s string) string {
	return stripTrailingJSONCommas(escapeJSONStringControlChars(s))
}

func escapeJSONStringControlChars(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 16)
	inString := false
	escaped := false

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inString {
			if escaped {
				b.WriteByte(ch)
				escaped = false
				continue
			}
			if ch == '\\' {
				b.WriteByte(ch)
				escaped = true
				continue
			}
			if ch == '"' {
				b.WriteByte(ch)
				inString = false
				continue
			}
			switch {
			case ch == '\n':
				b.WriteString(`\n`)
			case ch == '\r':
				b.WriteString(`\r`)
			case ch == '\t':
				b.WriteString(`\t`)
			case ch < 0x20:
				fmt.Fprintf(&b, `\u%04x`, ch)
			default:
				b.WriteByte(ch)
			}
			continue
		}
		if ch == '"' {
			inString = true
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func stripTrailingJSONCommas(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inString := false
	escaped := false
	n := len(s)

	for i := 0; i < n; i++ {
		ch := s[i]
		if inString {
			b.WriteByte(ch)
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inString = false
			}
			continue
		}
		if ch == '"' {
			inString = true
			b.WriteByte(ch)
			continue
		}
		if ch == ',' {
			k := i + 1
			for k < n && (s[k] == ' ' || s[k] == '\t' || s[k] == '\r' || s[k] == '\n') {
				k++
			}
			if k < n && (s[k] == '}' || s[k] == ']') {
				continue
			}
		}
		b.WriteByte(ch)
	}
	return b.String()
}
