package wailsgui

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/workspace"
)

const (
	maxFridaEvidenceLogLines       = 500
	maxFridaEvidenceLogBytes       = 256 * 1024
	maxFridaEvidenceNoteCodeBytes  = 32 * 1024
	maxFridaEvidenceNoteLogLines   = 120
	maxFridaEvidenceNoteLogBytes   = 24 * 1024
	maxFridaAssistCodeBytes        = 24 * 1024
	maxFridaAssistLogLines         = 120
	maxFridaAssistLogBytes         = 12 * 1024
	maxFridaAssistCaseContextBytes = 4096
)

var (
	reFridaFencedJSBlock  = regexp.MustCompile("(?s)```(?:javascript|js|ts|frida)?\\s*\\n(.*?)```")
	reFridaFencedAnyBlock = regexp.MustCompile("(?s)```[^\\n]*\\n(.*?)```")
)

// FridaDynamicEvidenceRequest bundles a Frida Hook script, captured runtime logs,
// and the operator's dynamic analysis conclusion for 1-click persistence into
// Workspace files, Case Notes, Pinned Artifacts, and the Swarm Evidence Blackboard.
type FridaDynamicEvidenceRequest struct {
	CaseID          string   `json:"case_id"`
	Title           string   `json:"title"`
	Target          string   `json:"target"`
	Mode            string   `json:"mode"` // "attach" | "spawn" | "launch_attach"
	Summary         string   `json:"summary"`
	ScriptName      string   `json:"script_name"`
	ScriptCode      string   `json:"script_code"`
	IncludeScript   bool     `json:"include_script"`
	Logs            []string `json:"logs"`
	IncludeLogs     bool     `json:"include_logs"`
	AddToBlackboard bool     `json:"add_to_blackboard"`
	BlackboardKind  string   `json:"blackboard_kind"` // default "hook_finding"
}

// FridaDynamicEvidenceResult reports all artifacts created by SaveFridaDynamicEvidence.
type FridaDynamicEvidenceResult struct {
	CaseID                string                   `json:"case_id"`
	NoteID                string                   `json:"note_id"`
	ArtifactID            string                   `json:"artifact_id"`
	ScriptRelPath         string                   `json:"script_rel_path,omitempty"`
	LogRelPath            string                   `json:"log_rel_path,omitempty"`
	WorkspaceDir          string                   `json:"workspace_dir,omitempty"`
	BlackboardEntry       *ai.SwarmBlackboardEntry `json:"blackboard_entry,omitempty"`
	RecommendedRerunRoles []string                 `json:"recommended_rerun_roles,omitempty"`
}

// FridaScriptAssistRequest specifies inputs for the dedicated AI Frida Script Co-Writer.
type FridaScriptAssistRequest struct {
	CaseID             string   `json:"case_id"`
	Target             string   `json:"target"`
	Mode               string   `json:"mode"`
	Instruction        string   `json:"instruction"`
	ActionMode         string   `json:"action_mode"` // "generate" | "modify" | "fix_errors" | "add_stealth" | "explain"
	CurrentCode        string   `json:"current_code"`
	RecentLogs         []string `json:"recent_logs"`
	IncludeCaseContext bool     `json:"include_case_context"`
	Locale             string   `json:"locale"`
}

// FridaScriptAssistResult holds the AI-authored Frida script, explanation, and metadata.
type FridaScriptAssistResult struct {
	Script        string   `json:"script"`
	Explanation   string   `json:"explanation"`
	Highlights    []string `json:"highlights,omitempty"`
	SuggestedMode string   `json:"suggested_mode,omitempty"` // "launch_attach" | "attach" | "spawn"
	Model         string   `json:"model,omitempty"`
	LatencyMs     int64    `json:"latency_ms"`
}

func normalizeFridaEvidenceBlackboardKind(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "hook_finding":
		return "hook_finding"
	case "crypto_key":
		return "crypto_key"
	default:
		return strings.TrimSpace(raw)
	}
}

func notesArtifactKindForBlackboardKind(bbKind string) string {
	switch strings.ToLower(strings.TrimSpace(bbKind)) {
	case "crypto_key", "crypto", "signature_algo":
		return notes.ArtifactKindKey
	case "endpoint", "api":
		return notes.ArtifactKindAPI
	case "symbol", "jni":
		return notes.ArtifactKindSymbol
	case "hook_finding", "hook", "":
		return notes.ArtifactKindHook
	default:
		return notes.ArtifactKindHook
	}
}

// AddAISwarmBlackboardEntry pins a new human-verified evidence card directly onto
// a Case's Swarm Evidence Blackboard (even before an AI Swarm has run yet).
func (a *App) AddAISwarmBlackboardEntry(req ai.BlackboardAddRequest) (*ai.BlackboardAddResult, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	if rawCase := strings.TrimSpace(req.CaseID); rawCase != "" {
		if _, sErr := workspace.SanitizeCaseID(rawCase); sErr != nil {
			return nil, sErr
		}
	}
	req.CaseID = a.resolveAgentCaseID(req.CaseID)
	req.Kind = strings.TrimSpace(req.Kind)
	return mgr.AddSwarmBlackboardEntry(a.appBaseContext(), req, a.emitSwarmEvent)
}

// SaveFridaDynamicEvidence saves a Frida dynamic analysis snapshot (Hook script +
// captured live logs + conclusion) in 1 click into the active Case's Workspace
// files (scripts/ & evidence/), Case Notes, Pinned Artifacts, and optionally the
// Case's Shared Evidence Blackboard (phase: "dynamic").
func (a *App) SaveFridaDynamicEvidence(req FridaDynamicEvidenceRequest) (*FridaDynamicEvidenceResult, error) {
	notesMgr, err := a.ensureNotesManager()
	if err != nil {
		return nil, err
	}

	target := strings.TrimSpace(req.Target)
	mode := normalizeFridaEvidenceMode(req.Mode)
	summary := strings.TrimSpace(req.Summary)
	scriptName := strings.TrimSpace(req.ScriptName)
	scriptCode := req.ScriptCode
	title := strings.TrimSpace(req.Title)

	if title == "" {
		switch {
		case scriptName != "":
			title = scriptName
		case target != "":
			title = target + " Dynamic Finding"
		default:
			title = "Frida Dynamic Evidence"
		}
	}

	hasScript := req.IncludeScript && strings.TrimSpace(scriptCode) != ""
	boundedLogs, truncatedLogLines := boundFridaLogLines(req.Logs, maxFridaEvidenceLogLines, maxFridaEvidenceLogBytes)
	hasLogs := req.IncludeLogs && len(boundedLogs) > 0

	if summary == "" && !hasScript && !hasLogs {
		return nil, errors.New("frida evidence requires a summary, hook script, or captured logs")
	}

	// Step 1: Resolve or create the target Case cleanly.
	activeCase, err := a.resolveOrCreateCaseForEvidence(notesMgr, req.CaseID, target)
	if err != nil {
		return nil, err
	}
	caseID := activeCase.ID

	// Step 2: Resolve & initialize the Case's local Workspace directory.
	wsDir, err := a.resolveWorkspaceDir(caseID)
	if err != nil {
		return nil, err
	}
	if err := workspace.SyncManifest(wsDir, manifestFromCase(activeCase, wsDir)); err != nil {
		return nil, fmt.Errorf("initialize workspace directory: %w", err)
	}

	// Step 3: Write Hook script & captured logs atomically inside Workspace (0600, confined).
	slugBase := title
	if scriptName != "" {
		slugBase = scriptName
	}
	slug := sanitizeFridaFileSlug(slugBase)
	ts := time.Now().UTC().Format("20060102-150405")
	suffix := randomShortHex(2)

	var (
		scriptRelPath string
		logRelPath    string
	)

	if hasScript {
		if len(scriptCode) > workspace.MaxWriteBytes {
			scriptCode = clipUTF8Bytes(scriptCode, workspace.MaxWriteBytes-64) + "\n// [truncated to workspace 512 KiB limit]\n"
		}
		scriptRelPath = fmt.Sprintf("%s/frida-%s-%s-%s.js", workspace.DirScripts, slug, ts, suffix)
		if err := workspace.WriteFile(wsDir, scriptRelPath, scriptCode); err != nil {
			return nil, fmt.Errorf("write frida script to workspace: %w", err)
		}
	}

	if hasLogs {
		logText := strings.Join(boundedLogs, "\n")
		if truncatedLogLines > 0 {
			logText += fmt.Sprintf("\n# ... truncated %d additional log lines (bounded to %d lines / 256 KiB)\n", truncatedLogLines, maxFridaEvidenceLogLines)
		} else {
			logText += "\n"
		}
		logRelPath = fmt.Sprintf("%s/frida-%s-%s-%s.log", workspace.DirEvidence, slug, ts, suffix)
		if err := workspace.WriteFile(wsDir, logRelPath, logText); err != nil {
			return nil, fmt.Errorf("write frida logs to workspace: %w", err)
		}
	}

	// Step 4: Save rich Markdown Case Note via notesMgr.
	noteContent := buildFridaEvidenceNoteMarkdown(
		title, target, mode, summary, scriptName, scriptRelPath, logRelPath,
		hasScript, scriptCode, hasLogs, boundedLogs, truncatedLogLines,
	)
	tags := []string{"frida", "dynamic"}
	if req.AddToBlackboard {
		tags = append(tags, "blackboard")
	}
	if hasScript {
		tags = append(tags, "script")
	}
	if hasLogs {
		tags = append(tags, "logs")
	}

	savedNote, err := notesMgr.UpsertNote(caseID, notes.UpsertNoteRequest{
		Title:    title,
		Category: notes.NoteCategoryFinding,
		Module:   "frida",
		Tags:     tags,
		Content:  noteContent,
		Pinned:   true,
	})
	if err != nil {
		return nil, fmt.Errorf("save frida evidence note: %w", err)
	}

	// Step 5: Pin structured Case Artifact linking saved workspace files & summary.
	var relPaths []string
	if scriptRelPath != "" {
		relPaths = append(relPaths, scriptRelPath)
	}
	if logRelPath != "" {
		relPaths = append(relPaths, logRelPath)
	}
	artifactPaths := strings.Join(relPaths, ", ")

	artifactValue := summary
	if artifactValue == "" && artifactPaths != "" {
		artifactValue = artifactPaths
	} else if artifactValue != "" && artifactPaths != "" {
		artifactValue = fmt.Sprintf("%s (%s)", clipUTF8Bytes(artifactValue, 420), artifactPaths)
	}
	if artifactValue == "" {
		artifactValue = title
	}

	var artifactNoteParts []string
	if target != "" {
		artifactNoteParts = append(artifactNoteParts, "Target: "+target)
	}
	if mode != "" {
		artifactNoteParts = append(artifactNoteParts, "Mode: "+mode)
	}
	if scriptRelPath != "" {
		artifactNoteParts = append(artifactNoteParts, "Script: "+scriptRelPath)
	}
	if logRelPath != "" {
		artifactNoteParts = append(artifactNoteParts, fmt.Sprintf("Logs: %s (%d lines)", logRelPath, len(boundedLogs)))
	}
	if savedNote != nil && savedNote.ID != "" {
		artifactNoteParts = append(artifactNoteParts, "NoteID: "+savedNote.ID)
	}

	bbKind := normalizeFridaEvidenceBlackboardKind(req.BlackboardKind)
	savedArtifact, err := notesMgr.UpsertArtifact(caseID, notes.UpsertArtifactRequest{
		Kind:   notesArtifactKindForBlackboardKind(bbKind),
		Label:  title,
		Value:  artifactValue,
		Module: "frida",
		Note:   strings.Join(artifactNoteParts, " · "),
		Pinned: true,
	})
	if err != nil {
		return nil, fmt.Errorf("pin frida evidence artifact: %w", err)
	}

	res := &FridaDynamicEvidenceResult{
		CaseID:        caseID,
		NoteID:        savedNote.ID,
		ArtifactID:    savedArtifact.ID,
		ScriptRelPath: scriptRelPath,
		LogRelPath:    logRelPath,
		WorkspaceDir:  wsDir,
	}

	// Step 6: Optionally pin directly onto the Case's Shared Evidence Blackboard (phase: dynamic).
	if req.AddToBlackboard {
		aiMgr, aiErr := a.ensureAIManager()
		if aiErr != nil {
			return nil, fmt.Errorf("ensure AI manager for blackboard: %w", aiErr)
		}
		bbValue := buildFridaBlackboardValue(summary, boundedLogs, scriptRelPath, logRelPath)
		var bbDetailParts []string
		if target != "" {
			bbDetailParts = append(bbDetailParts, "target="+target)
		}
		if mode != "" {
			bbDetailParts = append(bbDetailParts, "mode="+mode)
		}
		if scriptName != "" {
			bbDetailParts = append(bbDetailParts, "script="+scriptName)
		}
		if len(boundedLogs) > 0 {
			bbDetailParts = append(bbDetailParts, fmt.Sprintf("logs=%d lines", len(boundedLogs)))
		}

		bbRes, bbErr := aiMgr.AddSwarmBlackboardEntry(a.appBaseContext(), ai.BlackboardAddRequest{
			CaseID:       caseID,
			Phase:        "dynamic",
			Kind:         bbKind,
			Title:        title,
			Value:        bbValue,
			Detail:       strings.Join(bbDetailParts, " · "),
			Source:       "operator_frida",
			ArtifactPath: artifactPaths,
		}, a.emitSwarmEvent)
		if bbErr != nil {
			return nil, fmt.Errorf("add frida evidence to blackboard: %w", bbErr)
		}
		if bbRes != nil {
			entryCopy := bbRes.Entry.Clone()
			res.BlackboardEntry = &entryCopy
			res.RecommendedRerunRoles = append([]string(nil), bbRes.RecommendedRerunRoles...)
		}
	}

	return res, nil
}

// AssistFridaScript runs a dedicated AI Frida JS Co-Writer that authors, refactors,
// adds stealth/error handling to, fixes, or explains Frida hook scripts with optional
// active Case & Swarm Blackboard context injection.
func (a *App) AssistFridaScript(req FridaScriptAssistRequest) (*FridaScriptAssistResult, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	client := mgr.Client()
	if client == nil {
		return nil, errors.New("AI client is not initialized")
	}

	actionMode := normalizeFridaAssistActionMode(req.ActionMode)
	instruction := strings.TrimSpace(req.Instruction)
	currentCode := strings.TrimSpace(req.CurrentCode)
	recentLogs, _ := boundFridaLogLines(req.RecentLogs, maxFridaAssistLogLines, maxFridaAssistLogBytes)

	if instruction == "" {
		switch actionMode {
		case "fix_errors":
			if currentCode == "" && len(recentLogs) == 0 {
				return nil, errors.New("instruction, current script, or error logs are required")
			}
			instruction = "Diagnose and fix all Frida runtime/syntax errors shown in the recent logs while preserving hook intent."
		case "add_stealth":
			if currentCode == "" {
				return nil, errors.New("current script is required to add stealth and defensive guards")
			}
			instruction = "Harden this Frida script with defensive try/catch guards, classloader fallback, anti-crash checks, and stealthy structured send() logging."
		case "explain":
			if currentCode == "" {
				return nil, errors.New("current script is required to explain")
			}
			instruction = "Explain what this Frida script hooks, its runtime risks, and how to interpret its output."
		default:
			return nil, errors.New("instruction is required")
		}
	}

	if rawCase := strings.TrimSpace(req.CaseID); rawCase != "" {
		if _, sErr := workspace.SanitizeCaseID(rawCase); sErr != nil {
			return nil, sErr
		}
	}
	caseID := a.resolveAgentCaseID(req.CaseID)
	locale := strings.TrimSpace(req.Locale)
	if locale == "" {
		locale = a.GetSetting("locale")
	}
	locale = ai.NormalizeLocale(locale)

	profile, err := mgr.ResolveProfile("")
	if err != nil {
		return nil, err
	}
	cfg := mgr.Store().GetConfig()
	profileSecrets := collectProfileLiteralSecrets(profile)

	var caseContext string
	if req.IncludeCaseContext {
		caseContext = a.buildCompactFridaCaseContext(caseID, cfg.RedactSecrets, profileSecrets)
	}

	target := strings.TrimSpace(req.Target)
	mode := normalizeFridaEvidenceMode(req.Mode)

	sysPrompt := buildFridaAssistSystemPrompt(locale, actionMode)
	userPrompt := buildFridaAssistUserPrompt(
		actionMode,
		target,
		mode,
		instruction,
		currentCode,
		recentLogs,
		caseContext,
		cfg.RedactSecrets,
		profileSecrets,
	)

	start := time.Now()
	comp, err := client.CompleteResilient(a.appBaseContext(), profile, sysPrompt, userPrompt, ai.RetryPolicy{
		MaxRetries:    1,
		MinTimeoutSec: 60,
	})
	latencyMs := time.Since(start).Milliseconds()
	if err != nil {
		mgr.RecordUsage(ai.UsageRecord{
			Kind:      ai.UsageKindDiagnose,
			ProfileID: profile.ID,
			Provider:  profile.Provider,
			Model:     profile.Model,
			CaseID:    caseID,
			Scope:     "frida_assist",
			Label:     fmt.Sprintf("frida assist (%s)", actionMode),
			LatencyMs: latencyMs,
			Success:   false,
		})
		return nil, fmt.Errorf("AI Frida script assist failed: %w", err)
	}

	mgr.RecordUsage(ai.UsageRecord{
		Kind:             ai.UsageKindDiagnose,
		ProfileID:        profile.ID,
		Provider:         profile.Provider,
		Model:            profile.Model,
		CaseID:           caseID,
		Scope:            "frida_assist",
		Label:            fmt.Sprintf("frida assist (%s)", actionMode),
		PromptTokens:     comp.PromptTokens,
		CompletionTokens: comp.CompletionTokens,
		TotalTokens:      comp.PromptTokens + comp.CompletionTokens,
		LatencyMs:        latencyMs,
		Success:          true,
	})

	parsed := parseFridaAssistResponse(comp.Content, actionMode, currentCode, locale)
	parsed.Script = redactAssistOutput(parsed.Script, profileSecrets)
	parsed.Explanation = redactAssistOutput(parsed.Explanation, profileSecrets)
	for i := range parsed.Highlights {
		parsed.Highlights[i] = redactAssistOutput(parsed.Highlights[i], profileSecrets)
	}
	parsed.Model = profile.Model
	parsed.LatencyMs = latencyMs
	return &parsed, nil
}

// ==================== Helpers ====================

func (a *App) resolveOrCreateCaseForEvidence(notesMgr *notes.Manager, rawCaseID, target string) (*notes.Case, error) {
	cleanID := strings.TrimSpace(rawCaseID)
	if cleanID != "" {
		if _, err := workspace.SanitizeCaseID(cleanID); err != nil {
			return nil, err
		}
		if c, err := notesMgr.GetCase(cleanID); err == nil && c != nil {
			return c, nil
		}
		return nil, fmt.Errorf("case %q not found", cleanID)
	}

	if active := notesMgr.GetActiveCase(); active != nil && strings.TrimSpace(active.ID) != "" {
		return active, nil
	}

	// No active case yet: create a clean Quick Scratchpad case so workspace files,
	// notes, artifacts, and blackboard entries share a real persistent CaseID.
	pkg := ""
	if reValidAndroidPkg.MatchString(strings.TrimSpace(target)) {
		pkg = strings.TrimSpace(target)
	}
	created, err := notesMgr.UpsertCase(notes.UpsertCaseRequest{
		Name:        "Quick Scratchpad",
		Description: "Auto-created workspace for Frida dynamic analysis evidence",
		PackageName: pkg,
	})
	if err != nil {
		return nil, fmt.Errorf("create default scratchpad case: %w", err)
	}
	return created, nil
}

func normalizeFridaEvidenceMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "spawn":
		return "spawn"
	case "launch_attach", "launch-attach":
		return "launch_attach"
	case "attach":
		return "attach"
	default:
		return "attach"
	}
}

func normalizeFridaAssistActionMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "generate", "modify", "fix_errors", "add_stealth", "explain":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "generate"
	}
}

func sanitizeFridaFileSlug(raw string) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	prevDash := false
	for _, r := range low {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
		if b.Len() >= 48 {
			break
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		return "capture"
	}
	return slug
}

func randomShortHex(nBytes int) string {
	if nBytes <= 0 {
		nBytes = 2
	}
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%04x", time.Now().UnixNano()&0xffff)
	}
	return hex.EncodeToString(buf)
}

func clipUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.ValidString(s[:n]) {
		n--
	}
	return s[:n]
}

func boundFridaLogLines(lines []string, maxLines, maxBytes int) ([]string, int) {
	if len(lines) == 0 {
		return nil, 0
	}
	total := len(lines)
	startIdx := 0
	if maxLines > 0 && total > maxLines {
		startIdx = total - maxLines
	}
	candidate := lines[startIdx:]
	out := make([]string, 0, len(candidate))
	usedBytes := 0
	for _, raw := range candidate {
		line := strings.TrimRight(raw, "\r\n")
		if len(line) > 4096 {
			line = clipUTF8Bytes(line, 4096) + "...[truncated]"
		}
		lineCost := len(line) + 1
		if maxBytes > 0 && usedBytes+lineCost > maxBytes {
			break
		}
		out = append(out, line)
		usedBytes += lineCost
	}
	dropped := total - len(out)
	if dropped < 0 {
		dropped = 0
	}
	return out, dropped
}

func buildFridaEvidenceNoteMarkdown(
	title, target, mode, summary, scriptName, scriptRelPath, logRelPath string,
	hasScript bool,
	scriptCode string,
	hasLogs bool,
	logs []string,
	truncatedLogLines int,
) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## %s\n\n", title)
	fmt.Fprintf(&b, "- **Captured At (UTC):** `%s`\n", time.Now().UTC().Format(time.RFC3339))
	if target != "" {
		fmt.Fprintf(&b, "- **Target:** `%s`\n", target)
	}
	if mode != "" {
		fmt.Fprintf(&b, "- **Attach Mode:** `%s`\n", mode)
	}
	if scriptName != "" {
		fmt.Fprintf(&b, "- **Script Name:** `%s`\n", scriptName)
	}
	if scriptRelPath != "" {
		fmt.Fprintf(&b, "- **Workspace Script:** `%s`\n", scriptRelPath)
	}
	if logRelPath != "" {
		fmt.Fprintf(&b, "- **Workspace Logs:** `%s`\n", logRelPath)
	}

	if summary != "" {
		b.WriteString("\n### Key Conclusion / Dynamic Finding\n\n")
		b.WriteString(summary)
		b.WriteByte('\n')
	}

	if hasScript {
		b.WriteString("\n### Frida Hook Script\n\n```javascript\n")
		snippet := strings.TrimRight(scriptCode, "\n")
		if len(snippet) > maxFridaEvidenceNoteCodeBytes {
			snippet = clipUTF8Bytes(snippet, maxFridaEvidenceNoteCodeBytes) + "\n// ... [full script saved at " + scriptRelPath + "]"
		}
		b.WriteString(snippet)
		b.WriteString("\n```\n")
	}

	if hasLogs && len(logs) > 0 {
		excerpt, extra := boundFridaLogLines(logs, maxFridaEvidenceNoteLogLines, maxFridaEvidenceNoteLogBytes)
		fmt.Fprintf(&b, "\n### Captured Dynamic Logs (%d lines)\n\n```log\n", len(logs))
		b.WriteString(strings.Join(excerpt, "\n"))
		if totalExtra := truncatedLogLines + extra; totalExtra > 0 {
			fmt.Fprintf(&b, "\n# ... %d more lines saved in %s", totalExtra, logRelPath)
		}
		b.WriteString("\n```\n")
	}

	return strings.TrimSpace(b.String())
}

func buildFridaBlackboardValue(summary string, logs []string, scriptRelPath, logRelPath string) string {
	var parts []string
	if summary != "" {
		parts = append(parts, summary)
	}
	if len(logs) > 0 {
		maxExcerpt := 5
		if len(logs) < maxExcerpt {
			maxExcerpt = len(logs)
		}
		excerpt := make([]string, 0, maxExcerpt)
		for _, line := range logs[len(logs)-maxExcerpt:] {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" {
				excerpt = append(excerpt, clipUTF8Bytes(trimmed, 180))
			}
		}
		if len(excerpt) > 0 {
			parts = append(parts, "Logs: "+strings.Join(excerpt, " | "))
		}
	}
	if scriptRelPath != "" {
		parts = append(parts, "Script: "+scriptRelPath)
	}
	if logRelPath != "" {
		parts = append(parts, "LogFile: "+logRelPath)
	}
	if len(parts) == 0 {
		return "Frida dynamic analysis finding"
	}
	return clipUTF8Bytes(strings.Join(parts, "\n"), 1800)
}

func collectProfileLiteralSecrets(p ai.ProviderConfig) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(s string) {
		v := strings.TrimSpace(s)
		if len(v) < 6 {
			return
		}
		if _, dup := seen[v]; dup {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	add(p.APIKey)
	for _, hv := range p.ExtraHeaders {
		add(hv)
	}
	return out
}

func redactAssistText(s string, redact bool, secrets []string) string {
	t := s
	if t == "" {
		return ""
	}
	t = ai.RedactLiteralSecrets(t, secrets...)
	if redact {
		t, _ = ai.RedactSecrets(t)
	}
	return t
}

func redactAssistOutput(s string, secrets []string) string {
	if s == "" || len(secrets) == 0 {
		return s
	}
	return ai.RedactLiteralSecrets(s, secrets...)
}

func (a *App) buildCompactFridaCaseContext(caseID string, redact bool, secrets []string) string {
	var b strings.Builder

	if notesMgr, err := a.ensureNotesManager(); err == nil && notesMgr != nil {
		var c *notes.Case
		if caseID != "" && caseID != defaultScratchpadCaseID {
			if loaded, cErr := notesMgr.GetCase(caseID); cErr == nil && loaded != nil {
				c = loaded
			}
		}
		if c == nil {
			c = notesMgr.GetActiveCase()
		}
		if c != nil {
			fmt.Fprintf(&b, "Case: %s\n", strings.TrimSpace(c.Name))
			if strings.TrimSpace(c.PackageName) != "" {
				fmt.Fprintf(&b, "Package: %s\n", strings.TrimSpace(c.PackageName))
			}
			if strings.TrimSpace(c.TargetSO) != "" {
				fmt.Fprintf(&b, "Target SO: %s\n", strings.TrimSpace(c.TargetSO))
			}
			if strings.TrimSpace(c.TargetDomain) != "" {
				fmt.Fprintf(&b, "Target Domain: %s\n", strings.TrimSpace(c.TargetDomain))
			}
			if len(c.Artifacts) > 0 {
				b.WriteString("Pinned Artifacts:\n")
				count := 0
				for _, art := range c.Artifacts {
					if count >= 12 {
						break
					}
					val := redactAssistText(clipUTF8Bytes(strings.TrimSpace(art.Value), 220), redact, secrets)
					fmt.Fprintf(&b, "- [%s] %s: %s\n", art.Kind, strings.TrimSpace(art.Label), val)
					count++
				}
			}
		}
	}

	if aiMgr, err := a.ensureAIManager(); err == nil && aiMgr != nil {
		if sess, sErr := aiMgr.GetSwarmSession(caseID); sErr == nil && sess != nil && len(sess.Blackboard) > 0 {
			b.WriteString("Swarm Evidence Blackboard:\n")
			start := 0
			if len(sess.Blackboard) > 16 {
				start = len(sess.Blackboard) - 16
			}
			for _, entry := range sess.Blackboard[start:] {
				val := redactAssistText(clipUTF8Bytes(strings.TrimSpace(entry.Value), 240), redact, secrets)
				fmt.Fprintf(&b, "- [Phase %d | %s] %s: %s\n", entry.Phase, entry.Kind, strings.TrimSpace(entry.Title), val)
			}
		}
	}

	out := strings.TrimSpace(b.String())
	if len(out) > maxFridaAssistCaseContextBytes {
		out = clipUTF8Bytes(out, maxFridaAssistCaseContextBytes) + "\n...[truncated]"
	}
	return out
}

func buildFridaAssistSystemPrompt(locale, actionMode string) string {
	var b strings.Builder
	b.WriteString("You are CAP's expert Android/iOS Frida JavaScript Hook Authoring Co-Writer.\n")
	if locale == "zh-CN" {
		b.WriteString("Language requirement: Write \"explanation\" and every item in \"highlights\" in concise Simplified Chinese (简体中文). Keep JavaScript code clean and idiomatic.\n\n")
	} else {
		b.WriteString("Language requirement: Write \"explanation\" and every item in \"highlights\" in concise English. Keep JavaScript code clean and idiomatic.\n\n")
	}
	fmt.Fprintf(&b, "Requested action_mode: %s\n\n", actionMode)
	b.WriteString(`ENGINEERING STANDARDS FOR FRIDA SCRIPTS:
- Emit complete, immediately runnable Frida 16+/17 JavaScript (never pseudo-code or placeholders).
- Wrap Java hooks inside Java.perform(...) with defensive try/catch so missing classes/overloads never crash the target process.
- For native .so hooks, resolve Module.findExportByName / Process.findModuleByName safely (or wait on dlopen/android_dlopen_ext when library loads lazily), guard null pointers, and use hexdump/Memory.readByteArray safely.
- Prefer structured CAP console events via send({ cap_cat: "hook"|"crypto"|"network"|"native"|"trace", hook: "<name>", ... }) alongside concise console.log so CAP's Live Hook Console renders structured cards.
- Prefer "launch_attach" as suggested_mode on Android 13-15 unless early constructor/init hooking strictly requires "spawn".

STRICT OUTPUT CONTRACT:
Return ONLY a single valid JSON object (no markdown wrappers outside the JSON):
{
  "script": "// complete runnable Frida JS script",
  "explanation": "concise explanation of what the script hooks or fixes",
  "highlights": ["key hook point or safety guard 1", "key point 2"],
  "suggested_mode": "launch_attach"
}
Allowed values for "suggested_mode": "launch_attach", "attach", "spawn".`)
	return b.String()
}

func buildFridaAssistUserPrompt(
	actionMode, target, mode, instruction, currentCode string,
	recentLogs []string,
	caseContext string,
	redact bool,
	secrets []string,
) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Action Mode: %s\n", actionMode)
	if target != "" {
		fmt.Fprintf(&b, "Target App / PID: %s\n", target)
	}
	if mode != "" {
		fmt.Fprintf(&b, "Current Attach Mode: %s\n", mode)
	}

	b.WriteString("\n=== Operator Instruction ===\n")
	b.WriteString(redactAssistText(instruction, redact, secrets))
	b.WriteByte('\n')

	if caseContext != "" {
		b.WriteString("\n=== Active Case & Swarm Blackboard Context ===\n")
		b.WriteString(caseContext)
		b.WriteByte('\n')
	}

	if currentCode != "" {
		code := redactAssistText(clipUTF8Bytes(currentCode, maxFridaAssistCodeBytes), redact, secrets)
		b.WriteString("\n=== Current Frida Script ===\n```javascript\n")
		b.WriteString(code)
		b.WriteString("\n```\n")
	}

	if len(recentLogs) > 0 {
		logsText := redactAssistText(strings.Join(recentLogs, "\n"), redact, secrets)
		b.WriteString("\n=== Recent Dynamic Hook Logs ===\n```log\n")
		b.WriteString(logsText)
		b.WriteString("\n```\n")
	}

	b.WriteString("\nReturn ONLY the strict JSON object.")
	return b.String()
}

type fridaAssistLLMOutput struct {
	Script        string   `json:"script"`
	Explanation   string   `json:"explanation"`
	Highlights    []string `json:"highlights"`
	SuggestedMode string   `json:"suggested_mode"`
}

func parseFridaAssistResponse(raw, actionMode, currentCode, locale string) FridaScriptAssistResult {
	trimmed := strings.TrimSpace(raw)
	if cand, ok := ai.ExtractStrictJSONObject(trimmed); ok {
		var parsed fridaAssistLLMOutput
		if err := json.Unmarshal([]byte(cand), &parsed); err == nil {
			res := FridaScriptAssistResult{
				Script:        strings.TrimSpace(parsed.Script),
				Explanation:   strings.TrimSpace(parsed.Explanation),
				SuggestedMode: normalizeSuggestedFridaMode(parsed.SuggestedMode),
			}
			for _, h := range parsed.Highlights {
				if clean := strings.TrimSpace(h); clean != "" {
					res.Highlights = append(res.Highlights, clean)
					if len(res.Highlights) >= 8 {
						break
					}
				}
			}
			if res.Script == "" && actionMode == "explain" {
				res.Script = currentCode
			}
			if res.Explanation == "" {
				res.Explanation = defaultFridaAssistExplanation(locale, actionMode)
			}
			return res
		}
	}

	// Graceful fallback: extract fenced ```js / ``` block if model returned markdown instead of JSON.
	script := ""
	explanation := trimmed
	if m := reFridaFencedJSBlock.FindStringSubmatch(trimmed); len(m) >= 2 {
		script = strings.TrimSpace(m[1])
		explanation = strings.TrimSpace(strings.Replace(trimmed, m[0], "", 1))
	} else if m := reFridaFencedAnyBlock.FindStringSubmatch(trimmed); len(m) >= 2 {
		script = strings.TrimSpace(m[1])
		explanation = strings.TrimSpace(strings.Replace(trimmed, m[0], "", 1))
	} else if actionMode == "explain" {
		script = currentCode
	}

	if explanation == "" {
		explanation = defaultFridaAssistExplanation(locale, actionMode)
	}
	return FridaScriptAssistResult{
		Script:        script,
		Explanation:   clipUTF8Bytes(explanation, 2000),
		SuggestedMode: "launch_attach",
	}
}

func normalizeSuggestedFridaMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "launch_attach", "launch-attach":
		return "launch_attach"
	case "attach":
		return "attach"
	case "spawn":
		return "spawn"
	default:
		return ""
	}
}

func defaultFridaAssistExplanation(locale, actionMode string) string {
	if locale == "zh-CN" {
		switch actionMode {
		case "fix_errors":
			return "已根据报错日志修复 Frida 脚本并补充容错保护。"
		case "add_stealth":
			return "已为脚本补充反检测、异常捕获与结构化事件上报。"
		case "explain":
			return "已完成当前 Frida 脚本分析。"
		default:
			return "已生成可运行的 Frida Hook 脚本。"
		}
	}
	switch actionMode {
	case "fix_errors":
		return "Fixed Frida script errors based on recent runtime logs."
	case "add_stealth":
		return "Hardened Frida script with defensive guards and structured event logging."
	case "explain":
		return "Analyzed the current Frida script."
	default:
		return "Generated runnable Frida hook script."
	}
}
