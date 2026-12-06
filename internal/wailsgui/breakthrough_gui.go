package wailsgui

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/export/agent"
	"github.com/overkazaf/cap/internal/fsutil"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/sign"
	"github.com/overkazaf/cap/internal/types"
	"github.com/overkazaf/cap/internal/workspace"
)

const (
	breakthroughMaxScanFlows     = 400
	breakthroughDefaultMaxCands  = 8
	breakthroughHardMaxCands     = 15
	breakthroughAICatalogLimit   = 80
	breakthroughAICatalogMaxByte = 17500
	breakthroughSiblingWindow    = 20
	breakthroughMaxPrereqHints   = 10
	breakthroughMaxRespFields    = 12
	breakthroughDefaultCaseKey   = "default"
)

// ==================== Breakthrough Engine Types & JSON Contracts ====================

// BreakthroughDiscoverRequest describes natural-language target flow discovery
// across captured HTTP traffic.
type BreakthroughDiscoverRequest struct {
	CaseID         string `json:"case_id"`
	Goal           string `json:"goal"`
	TargetPlatform string `json:"target_platform"` // "android" | "web" | "ios" | "miniapp" | "desktop"
	DomainFilter   string `json:"domain_filter"`
	ScopedOnly     bool   `json:"scoped_only"`
	MaxCandidates  int    `json:"max_candidates"` // default 8, max 15
	Locale         string `json:"locale"`
}

// BreakthroughCandidate is a verified in-store HTTP flow ranked by relevance
// to the user's breakthrough goal.
type BreakthroughCandidate struct {
	FlowID         string   `json:"flow_id"`
	Role           string   `json:"role"`       // "primary" | "prerequisite" | "followup" | "telemetry"
	Confidence     int      `json:"confidence"` // 0..100
	Reason         string   `json:"reason"`
	MatchedSignals []string `json:"matched_signals"`
	Method         string   `json:"method"`
	Host           string   `json:"host"`
	Path           string   `json:"path"`
	URL            string   `json:"url"`
	Status         int      `json:"status"`
	DurationMs     int64    `json:"duration_ms"`
	SignParams     []string `json:"sign_params"`
	ContentType    string   `json:"content_type"`
}

// BreakthroughDiscoverResult contains the ranked target packet discovery output.
type BreakthroughDiscoverResult struct {
	Goal           string                  `json:"goal"`
	TargetPlatform string                  `json:"target_platform"`
	Summary        string                  `json:"summary"`
	ChainNarrative string                  `json:"chain_narrative"`
	Candidates     []BreakthroughCandidate `json:"candidates"`
	TotalScanned   int                     `json:"total_scanned"`
	Model          string                  `json:"model"`
	Fallback       bool                    `json:"fallback"`
	LatencyMs      int64                   `json:"latency_ms"`
}

// BreakthroughAnalyzeRequest requests deep structured packet anatomy on one captured flow.
type BreakthroughAnalyzeRequest struct {
	CaseID         string `json:"case_id"`
	FlowID         string `json:"flow_id"`
	Goal           string `json:"goal"`
	TargetPlatform string `json:"target_platform"`
	Locale         string `json:"locale"`
}

// BreakthroughParam represents one classified request parameter across query, header, cookie, or body.
type BreakthroughParam struct {
	Name           string `json:"name"`
	Location       string `json:"location"` // "query" | "header" | "cookie" | "body"
	Category       string `json:"category"` // "signature" | "dynamic_business" | "auth_session" | "device_env"
	SamplePreview  string `json:"sample_preview"`
	SuspectedAlgo  string `json:"suspected_algo"`
	Description    string `json:"description"`
	Confidence     int    `json:"confidence"` // 0..100
	GatewayDynamic bool   `json:"gateway_dynamic"`
}

// BreakthroughPrereqHint links an earlier response field to a parameter of the target flow.
type BreakthroughPrereqHint struct {
	FlowID    string `json:"flow_id"`
	Endpoint  string `json:"endpoint"`
	Field     string `json:"field"`
	FeedsInto string `json:"feeds_into"`
	Note      string `json:"note"`
}

// BreakthroughResponseField describes a key field in the target flow's response payload.
type BreakthroughResponseField struct {
	Path    string `json:"path"`
	Meaning string `json:"meaning"`
	Sample  string `json:"sample"`
}

// BreakthroughResponseAnalysis summarizes response structure and the concrete Success Oracle.
type BreakthroughResponseAnalysis struct {
	Summary       string                      `json:"summary"`
	ContentType   string                      `json:"content_type"`
	StatusCode    int                         `json:"status_code"`
	KeyFields     []BreakthroughResponseField `json:"key_fields"`
	SuccessOracle string                      `json:"success_oracle"`
}

// BreakthroughStaticBlueprint gives concrete static search seeds and binary/decompile hints.
type BreakthroughStaticBlueprint struct {
	Strategy          string   `json:"strategy"`
	SearchKeywords    []string `json:"search_keywords"`
	TargetHints       []string `json:"target_hints"`
	NativeHints       []string `json:"native_hints"`
	RecommendedModule string   `json:"recommended_module"` // "trace" | "re-static" | "recon"
}

// BreakthroughDynamicBlueprint provides platform-tailored hook targets and ready-to-run script drafts.
type BreakthroughDynamicBlueprint struct {
	Strategy           string   `json:"strategy"`
	RecommendedMode    string   `json:"recommended_mode"` // "launch_attach" | "attach" | "rules_js_hook"
	HookTargets        []string `json:"hook_targets"`
	FridaScriptDraft   string   `json:"frida_script_draft"`
	WebHookSnippet     string   `json:"web_hook_snippet"`
	ExpectedLogSignals []string `json:"expected_log_signals"`
}

// BreakthroughDossier is the complete persisted Stage-01 breakthrough anatomy for a target API flow.
type BreakthroughDossier struct {
	ID                string                       `json:"id"`
	CaseID            string                       `json:"case_id"`
	FlowID            string                       `json:"flow_id"`
	Goal              string                       `json:"goal"`
	TargetPlatform    string                       `json:"target_platform"`
	Method            string                       `json:"method"`
	Host              string                       `json:"host"`
	Path              string                       `json:"path"`
	URL               string                       `json:"url"`
	Status            int                          `json:"status"`
	BusinessSummary   string                       `json:"business_summary"`
	PrerequisiteHints []BreakthroughPrereqHint     `json:"prerequisite_hints"`
	Params            []BreakthroughParam          `json:"params"`
	ResponseAnalysis  BreakthroughResponseAnalysis `json:"response_analysis"`
	StaticBlueprint   BreakthroughStaticBlueprint  `json:"static_blueprint"`
	DynamicBlueprint  BreakthroughDynamicBlueprint `json:"dynamic_blueprint"`
	SwarmGoalPrompt   string                       `json:"swarm_goal_prompt"`
	CreatedAt         string                       `json:"created_at"`
	Model             string                       `json:"model"`
	Fallback          bool                         `json:"fallback"`
	LatencyMs         int64                        `json:"latency_ms"`
	SavedPath         string                       `json:"saved_path"`
}

// BreakthroughPinResult reports all artifacts and blackboard entries created by PinBreakthroughToBlackboard.
type BreakthroughPinResult struct {
	CaseID                string                   `json:"case_id"`
	FlowID                string                   `json:"flow_id"`
	NoteID                string                   `json:"note_id"`
	ArtifactID            string                   `json:"artifact_id"`
	BlackboardEntry       *ai.SwarmBlackboardEntry `json:"blackboard_entry,omitempty"`
	RecommendedRerunRoles []string                 `json:"recommended_rerun_roles,omitempty"`
}

// ==================== Wails RPC Methods ====================

// DiscoverBreakthroughFlows scans captured flows in store and ranks target breakthrough
// candidates matching a natural-language user goal, combining deterministic heuristics
// with optional AI enrichment under strict in-store FlowID verification.
func (a *App) DiscoverBreakthroughFlows(req BreakthroughDiscoverRequest) (*BreakthroughDiscoverResult, error) {
	start := time.Now()
	if a == nil || a.store == nil {
		return nil, errors.New("flow store is not initialized")
	}

	goal := strings.TrimSpace(req.Goal)
	if goal == "" {
		return nil, errors.New("breakthrough goal is required")
	}

	if rawCase := strings.TrimSpace(req.CaseID); rawCase != "" {
		if _, err := workspace.SanitizeCaseID(rawCase); err != nil {
			return nil, err
		}
	}

	caseID := a.resolveAgentCaseID(req.CaseID)
	platform := normalizeBreakthroughPlatform(req.TargetPlatform, nil, a.lookupCaseForBreakthrough(caseID))
	maxCands := normalizeBreakthroughMaxCandidates(req.MaxCandidates)
	locale := a.resolveBreakthroughLocale(req.Locale)

	flows, err := a.loadBreakthroughFlows(caseID, strings.TrimSpace(req.DomainFilter), req.ScopedOnly)
	if err != nil {
		return nil, fmt.Errorf("load captured flows: %w", err)
	}

	totalScanned := len(flows)
	if totalScanned == 0 {
		return &BreakthroughDiscoverResult{
			Goal:           goal,
			TargetPlatform: platform,
			Summary:        breakthroughEmptySummary(locale, goal),
			ChainNarrative: "",
			Candidates:     []BreakthroughCandidate{},
			TotalScanned:   0,
			Fallback:       true,
			LatencyMs:      time.Since(start).Milliseconds(),
		}, nil
	}

	flowByID := make(map[string]*types.Flow, len(flows))
	for _, f := range flows {
		if f != nil && strings.TrimSpace(f.ID) != "" {
			flowByID[f.ID] = f
		}
	}

	scored := scoreBreakthroughFlows(flows, goal)
	detCandidates, detSummary, detNarrative := buildDeterministicDiscoverResult(scored, goal, maxCands, locale)

	// Attempt AI enrichment when an active AI profile is available.
	if aiMgr, mErr := a.ensureAIManager(); mErr == nil && aiMgr != nil && aiMgr.Client() != nil {
		if profile, pErr := aiMgr.ResolveProfile(""); pErr == nil {
			aiRes := a.tryAIDiscoverBreakthrough(
				aiMgr,
				profile,
				caseID,
				goal,
				platform,
				locale,
				maxCands,
				scored,
				flowByID,
			)
			if aiRes != nil && len(aiRes.Candidates) > 0 {
				aiRes.Goal = goal
				aiRes.TargetPlatform = platform
				aiRes.TotalScanned = totalScanned
				aiRes.Model = profile.Model
				aiRes.Fallback = false
				aiRes.LatencyMs = time.Since(start).Milliseconds()
				if strings.TrimSpace(aiRes.Summary) == "" {
					aiRes.Summary = detSummary
				}
				if strings.TrimSpace(aiRes.ChainNarrative) == "" {
					aiRes.ChainNarrative = detNarrative
				}
				return aiRes, nil
			}
		}
	}

	return &BreakthroughDiscoverResult{
		Goal:           goal,
		TargetPlatform: platform,
		Summary:        detSummary,
		ChainNarrative: detNarrative,
		Candidates:     detCandidates,
		TotalScanned:   totalScanned,
		Model:          "",
		Fallback:       true,
		LatencyMs:      time.Since(start).Milliseconds(),
	}, nil
}

// AnalyzeBreakthroughFlow performs deep structured packet anatomy on one captured flow,
// classifies parameters, detects prerequisite sibling flows, builds static/dynamic hook
// blueprints and Swarm prompt, optionally enriches with AI, and persists the dossier atomically.
func (a *App) AnalyzeBreakthroughFlow(req BreakthroughAnalyzeRequest) (*BreakthroughDossier, error) {
	return a.analyzeBreakthroughFlowInternal(req, true)
}

func (a *App) analyzeBreakthroughFlowInternal(req BreakthroughAnalyzeRequest, allowAI bool) (*BreakthroughDossier, error) {
	start := time.Now()
	if a == nil || a.store == nil {
		return nil, errors.New("flow store is not initialized")
	}

	flowID := strings.TrimSpace(req.FlowID)
	if flowID == "" {
		return nil, errors.New("flow_id is required")
	}
	if rawCase := strings.TrimSpace(req.CaseID); rawCase != "" {
		if _, err := workspace.SanitizeCaseID(rawCase); err != nil {
			return nil, err
		}
	}

	flow, err := a.store.GetFlow(flowID)
	if err != nil {
		return nil, fmt.Errorf("load flow %q: %w", flowID, err)
	}
	if flow == nil {
		return nil, fmt.Errorf("flow %q not found", flowID)
	}

	caseID := a.resolveAgentCaseID(req.CaseID)
	activeCase := a.lookupCaseForBreakthrough(caseID)
	platform := normalizeBreakthroughPlatform(req.TargetPlatform, flow, activeCase)
	locale := a.resolveBreakthroughLocale(req.Locale)
	goal := strings.TrimSpace(req.Goal)
	if goal == "" {
		goal = fmt.Sprintf("Analyze and reproduce %s %s%s", strings.ToUpper(flow.Method), flow.Host, flow.Path)
	}

	siblings := a.loadSiblingFlowsForBreakthrough(flow, breakthroughSiblingWindow)
	prereqHints := detectBreakthroughPrereqHints(flow, siblings)
	params := buildBreakthroughParams(flow, prereqHints)
	respAnalysis := buildBreakthroughResponseAnalysis(flow, locale)
	staticBP := buildBreakthroughStaticBlueprint(flow, params, platform, activeCase, locale)
	dynamicBP := buildBreakthroughDynamicBlueprint(flow, params, platform, activeCase, locale)
	businessSummary := buildDeterministicBusinessSummary(flow, goal, params, prereqHints, respAnalysis, locale)

	dossier := &BreakthroughDossier{
		ID:                "bt-" + time.Now().UTC().Format("20060102150405") + "-" + randomShortHex(3),
		CaseID:            caseID,
		FlowID:            flow.ID,
		Goal:              goal,
		TargetPlatform:    platform,
		Method:            strings.ToUpper(strings.TrimSpace(flow.Method)),
		Host:              strings.TrimSpace(flow.Host),
		Path:              breakthroughFlowPath(flow),
		URL:               flow.URL,
		Status:            flow.Status,
		BusinessSummary:   businessSummary,
		PrerequisiteHints: prereqHints,
		Params:            params,
		ResponseAnalysis:  respAnalysis,
		StaticBlueprint:   staticBP,
		DynamicBlueprint:  dynamicBP,
		CreatedAt:         time.Now().UTC().Format(time.RFC3339),
		Fallback:          true,
	}
	dossier.SwarmGoalPrompt = buildBreakthroughSwarmGoalPrompt(dossier, activeCase)

	if allowAI {
		if aiMgr, mErr := a.ensureAIManager(); mErr == nil && aiMgr != nil && aiMgr.Client() != nil {
			if profile, pErr := aiMgr.ResolveProfile(""); pErr == nil {
				if a.tryAIEnrichBreakthroughDossier(aiMgr, profile, caseID, flow, siblings, dossier, locale) {
					dossier.Model = profile.Model
					dossier.Fallback = false
				}
			}
		}
	}

	dossier.LatencyMs = time.Since(start).Milliseconds()
	normalizeBreakthroughDossierSlices(dossier)

	savedPath, err := a.persistBreakthroughDossier(caseID, dossier)
	if err != nil {
		return nil, fmt.Errorf("persist breakthrough dossier: %w", err)
	}
	dossier.SavedPath = savedPath
	return dossier, nil
}

// GetActiveBreakthroughDossier loads the persisted breakthrough dossier for caseID
// (or the active Case / default slot when caseID is empty). Returns (nil, nil) if not found.
func (a *App) GetActiveBreakthroughDossier(caseID string) (*BreakthroughDossier, error) {
	if a == nil {
		return nil, errors.New("app is not initialized")
	}
	if rawCase := strings.TrimSpace(caseID); rawCase != "" {
		if _, err := workspace.SanitizeCaseID(rawCase); err != nil {
			return nil, err
		}
	}

	resolved := a.resolveAgentCaseID(caseID)
	path, err := a.breakthroughDossierPath(resolved)
	if err != nil {
		return nil, err
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read breakthrough dossier: %w", err)
	}

	var dossier BreakthroughDossier
	if err := json.Unmarshal(data, &dossier); err != nil {
		return nil, fmt.Errorf("parse breakthrough dossier: %w", err)
	}
	if dossier.SavedPath == "" {
		dossier.SavedPath = path
	}
	normalizeBreakthroughDossierSlices(&dossier)
	return &dossier, nil
}

// PinBreakthroughToBlackboard pins the active breakthrough dossier (or analyzes flowID
// deterministically when not yet saved) into Case Notes, pinned Case API Artifacts,
// and Stage 01 (phase: "traffic") of the Case's 3D Swarm Evidence Blackboard.
func (a *App) PinBreakthroughToBlackboard(caseID, flowID string) (*BreakthroughPinResult, error) {
	if a == nil {
		return nil, errors.New("app is not initialized")
	}
	if rawCase := strings.TrimSpace(caseID); rawCase != "" {
		if _, err := workspace.SanitizeCaseID(rawCase); err != nil {
			return nil, err
		}
	}

	notesMgr, err := a.ensureNotesManager()
	if err != nil {
		return nil, err
	}
	aiMgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}

	activeCase, err := a.resolveOrCreateCaseForEvidence(notesMgr, caseID, "")
	if err != nil {
		return nil, err
	}
	resolvedCaseID := activeCase.ID

	cleanFlowID := strings.TrimSpace(flowID)
	dossier, err := a.GetActiveBreakthroughDossier(resolvedCaseID)
	if err != nil {
		return nil, err
	}
	if dossier == nil && strings.TrimSpace(caseID) == "" {
		// Also check default slot if user analyzed before creating a case.
		if defDossier, dErr := a.GetActiveBreakthroughDossier(breakthroughDefaultCaseKey); dErr == nil && defDossier != nil {
			if cleanFlowID == "" || defDossier.FlowID == cleanFlowID {
				dossier = defDossier
			}
		}
	}

	if dossier == nil || (cleanFlowID != "" && dossier.FlowID != cleanFlowID) {
		if cleanFlowID == "" {
			return nil, errors.New("no active breakthrough dossier found; specify flow_id to analyze first")
		}
		dossier, err = a.analyzeBreakthroughFlowInternal(BreakthroughAnalyzeRequest{
			CaseID: resolvedCaseID,
			FlowID: cleanFlowID,
		}, false)
		if err != nil {
			return nil, err
		}
	} else if dossier.CaseID != resolvedCaseID {
		dossier.CaseID = resolvedCaseID
		if savedPath, pErr := a.persistBreakthroughDossier(resolvedCaseID, dossier); pErr == nil {
			dossier.SavedPath = savedPath
		}
	}

	// Scope the target host to the active Case when available.
	if strings.TrimSpace(dossier.Host) != "" {
		_, _ = notesMgr.AddCaseScopedDomains(resolvedCaseID, dossier.Host)
	}

	// Ensure workspace copy exists so Blackboard ArtifactPath points to a portable relative path.
	artifactRelPath := ""
	if wsDir, wsErr := a.resolveWorkspaceDir(resolvedCaseID); wsErr == nil && wsDir != "" {
		if err := workspace.SyncManifest(wsDir, manifestFromCase(activeCase, wsDir)); err == nil {
			if rel, wErr := writeBreakthroughWorkspaceCopy(wsDir, dossier); wErr == nil {
				artifactRelPath = rel
			}
		}
	}

	// 1. Save rich structured Markdown Case Note.
	noteTitle := fmt.Sprintf("Breakthrough Dossier: %s %s", dossier.Method, dossier.Path)
	noteContent := buildBreakthroughNoteMarkdown(dossier, artifactRelPath)
	noteTags := []string{"breakthrough", "traffic", "target-api"}
	if dossier.TargetPlatform != "" {
		noteTags = append(noteTags, dossier.TargetPlatform)
	}
	savedNote, err := notesMgr.UpsertNote(resolvedCaseID, notes.UpsertNoteRequest{
		Title:    noteTitle,
		Category: notes.NoteCategoryFinding,
		Module:   "flows",
		Tags:     noteTags,
		Content:  noteContent,
		Pinned:   true,
	})
	if err != nil {
		return nil, fmt.Errorf("save breakthrough note: %w", err)
	}

	// 2. Pin structured API Artifact (kind: "api", module: "flows").
	signNames := breakthroughSignParamNames(dossier.Params)
	var artifactNoteParts []string
	artifactNoteParts = append(artifactNoteParts, "FlowID: "+dossier.FlowID)
	if len(signNames) > 0 {
		artifactNoteParts = append(artifactNoteParts, "SignParams: "+strings.Join(signNames, ", "))
	}
	if strings.TrimSpace(dossier.ResponseAnalysis.SuccessOracle) != "" {
		artifactNoteParts = append(artifactNoteParts, "Oracle: "+clipUTF8Bytes(dossier.ResponseAnalysis.SuccessOracle, 180))
	}
	if artifactRelPath != "" {
		artifactNoteParts = append(artifactNoteParts, "Evidence: "+artifactRelPath)
	}
	if savedNote != nil && savedNote.ID != "" {
		artifactNoteParts = append(artifactNoteParts, "NoteID: "+savedNote.ID)
	}

	savedArtifact, err := notesMgr.UpsertArtifact(resolvedCaseID, notes.UpsertArtifactRequest{
		Kind:   notes.ArtifactKindAPI,
		Label:  fmt.Sprintf("Breakthrough Target: %s %s", dossier.Method, dossier.Path),
		Value:  fmt.Sprintf("%s %s%s", dossier.Method, dossier.Host, dossier.Path),
		Module: "flows",
		Note:   strings.Join(artifactNoteParts, " · "),
		Pinned: true,
	})
	if err != nil {
		return nil, fmt.Errorf("pin breakthrough API artifact: %w", err)
	}

	// 3. Pin verified Stage 01 (phase: "traffic") entry onto the 3D Evidence Blackboard.
	bbValue := buildBreakthroughBlackboardValue(dossier, signNames)
	var bbDetailParts []string
	bbDetailParts = append(bbDetailParts, "flow_id="+dossier.FlowID)
	if dossier.TargetPlatform != "" {
		bbDetailParts = append(bbDetailParts, "platform="+dossier.TargetPlatform)
	}
	if dossier.Status > 0 {
		bbDetailParts = append(bbDetailParts, fmt.Sprintf("status=%d", dossier.Status))
	}
	if len(signNames) > 0 {
		bbDetailParts = append(bbDetailParts, "sign="+strings.Join(signNames, ","))
	}
	if len(dossier.PrerequisiteHints) > 0 {
		bbDetailParts = append(bbDetailParts, fmt.Sprintf("prereqs=%d", len(dossier.PrerequisiteHints)))
	}

	bbArtifactPath := artifactRelPath
	if bbArtifactPath == "" {
		bbArtifactPath = dossier.SavedPath
	}

	bbRes, err := aiMgr.AddSwarmBlackboardEntry(a.appBaseContext(), ai.BlackboardAddRequest{
		CaseID:       resolvedCaseID,
		Phase:        "traffic",
		Kind:         "endpoint",
		Title:        fmt.Sprintf("Target API: %s %s", dossier.Method, dossier.Path),
		Value:        bbValue,
		Detail:       strings.Join(bbDetailParts, " · "),
		Source:       "operator_breakthrough",
		ArtifactPath: bbArtifactPath,
	}, a.emitSwarmEvent)
	if err != nil {
		return nil, fmt.Errorf("pin breakthrough to blackboard: %w", err)
	}

	res := &BreakthroughPinResult{
		CaseID:     resolvedCaseID,
		FlowID:     dossier.FlowID,
		NoteID:     savedNote.ID,
		ArtifactID: savedArtifact.ID,
	}
	if bbRes != nil {
		entryCopy := bbRes.Entry.Clone()
		res.BlackboardEntry = &entryCopy
		res.RecommendedRerunRoles = append([]string(nil), bbRes.RecommendedRerunRoles...)
	}
	return res, nil
}

// ==================== Discovery Scoring & AI Enrichment ====================

type breakthroughIntentCluster struct {
	name          string
	goalTriggers  []string
	pathTokens    []string
	paramTokens   []string
	respTokens    []string
	prereqTokens  []string
	followupWords []string
}

var breakthroughIntentClusters = []breakthroughIntentCluster{
	{
		name:          "media_audio",
		goalTriggers:  []string{"audio", "music", "song", "play", "stream", "mp3", "flac", "m3u8", "aac", "lyric", "lrc", "album", "singer", "track", "bitrate", "video", "vod", "live", "url", "音乐", "歌曲", "播放", "音频", "无损", "歌词", "音质", "下载", "视频", "直播", "流媒体"},
		pathTokens:    []string{"url", "play", "audio", "song", "music", "media", "stream", "track", "lyric", "lrc", "video", "vod", "m3u8", "mp3", "flac", "download", "privilege", "bitrate"},
		paramTokens:   []string{"hash", "album_audio_id", "mixsongid", "emixsongid", "song_id", "songid", "audio_id", "album_id", "mid", "quality", "bitrate", "behavior", "vip"},
		respTokens:    []string{"play_url", "backup_url", "url", "mp3", "flac", "m3u8", "bitrate", "filesize", "extname", "timelength", "hash", "audio_name", "trans_param"},
		prereqTokens:  []string{"audio_info", "song_info", "info", "detail", "search", "list", "album", "privilege", "config"},
		followupWords: []string{"report", "playlog", "history", "stat"},
	},
	{
		name:          "auth_session",
		goalTriggers:  []string{"login", "signin", "sign in", "auth", "oauth", "token", "refresh", "session", "sso", "sms", "otp", "passwd", "password", "passport", "account", "user", "登录", "认证", "令牌", "鉴权", "刷新", "账号", "验证码", "短信", "会话"},
		pathTokens:    []string{"login", "signin", "auth", "oauth", "token", "refresh", "session", "sso", "sms", "otp", "passport", "account", "user", "verify"},
		paramTokens:   []string{"username", "password", "passwd", "mobile", "phone", "code", "otp", "grant_type", "refresh_token", "client_id", "redirect_uri"},
		respTokens:    []string{"access_token", "refresh_token", "token", "jwt", "session", "uid", "userid", "expire", "openid"},
		prereqTokens:  []string{"captcha", "sms", "send_code", "nonce", "pubkey", "challenge", "init", "prelogin"},
		followupWords: []string{"profile", "me", "userinfo"},
	},
	{
		name:          "commerce_order",
		goalTriggers:  []string{"order", "pay", "payment", "checkout", "cart", "sku", "goods", "product", "item", "price", "coupon", "trade", "refund", "wallet", "balance", "bill", "订单", "支付", "下单", "结算", "购物车", "商品", "优惠券", "余额", "交易"},
		pathTokens:    []string{"order", "pay", "payment", "checkout", "cart", "sku", "goods", "product", "item", "trade", "coupon", "wallet", "bill", "submit", "create"},
		paramTokens:   []string{"sku_id", "skuid", "item_id", "product_id", "order_id", "order_no", "amount", "price", "quantity", "coupon_id", "pay_channel"},
		respTokens:    []string{"order_id", "order_no", "pay_url", "prepay_id", "trade_no", "total_amount", "checkout", "sign"},
		prereqTokens:  []string{"cart", "detail", "stock", "price", "coupon", "address", "preview", "confirm"},
		followupWords: []string{"status", "query", "callback", "notify", "receipt"},
	},
	{
		name:          "search_feed",
		goalTriggers:  []string{"search", "query", "feed", "list", "recommend", "detail", "info", "rank", "hot", "suggest", "home", "timeline", "搜索", "列表", "推荐", "详情", "榜单", "首页", "信息"},
		pathTokens:    []string{"search", "query", "feed", "list", "recommend", "detail", "info", "rank", "hot", "suggest", "home", "timeline", "index"},
		paramTokens:   []string{"keyword", "q", "query", "page", "pagesize", "page_size", "cursor", "offset", "limit", "sort", "tab", "category"},
		respTokens:    []string{"items", "list", "results", "records", "total", "has_more", "next_cursor", "data"},
		prereqTokens:  []string{"config", "tab", "category", "init", "token"},
		followupWords: []string{"detail", "click", "expose"},
	},
	{
		name:          "security_risk",
		goalTriggers:  []string{"captcha", "verify", "slider", "geetest", "device", "fp", "fingerprint", "risk", "shield", "guard", "dfid", "mid", "check", "encrypt", "sign", "风控", "滑块", "验证", "设备", "指纹", "签名", "加密"},
		pathTokens:    []string{"captcha", "verify", "slider", "geetest", "device", "register", "fp", "risk", "shield", "guard", "check", "challenge", "token", "sign"},
		paramTokens:   []string{"dfid", "mid", "fp", "fingerprint", "captcha", "challenge", "validate", "seccode", "signature", "sign", "x-bogus", "x-s", "device_id"},
		respTokens:    []string{"dfid", "mid", "token", "challenge", "pass_token", "verify", "ticket", "key", "salt"},
		prereqTokens:  []string{"init", "config", "challenge", "register", "bootstrap"},
		followupWords: []string{"verify", "validate", "check"},
	},
}

var (
	btStaticAssetExts = []string{
		".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp",
		".css", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".map",
	}
	btTelemetryMarkers = []string{
		"telemetry", "analytics", "metric", "metrics", "beacon", "logreport", "/log/", "/logs",
		"report_log", "stat/report", "/stat", "/stats", "crash", "sentry", "umeng", "sensors",
		"apm", "heartbeat", "/ping", "collect", "track_event", "event_track", "adreport",
		"monitor", "bi_report", "applog", "slog", "btrace", "datadog", "firebase", "bugly",
	}
	btPrereqPathMarkers = []string{
		"info", "detail", "meta", "search", "list", "config", "init", "token", "auth",
		"login", "session", "register", "device", "challenge", "privilege", "lookup", "union",
	}
	btFollowupPathMarkers = []string{
		"callback", "notify", "confirm", "ack", "receipt", "complete", "finish", "history", "progress",
	}
	btTransportHeaders = map[string]bool{
		"host":                      true,
		"content-length":            true,
		"connection":                true,
		"accept-encoding":           true,
		"accept":                    true,
		"accept-language":           true,
		"cache-control":             true,
		"pragma":                    true,
		"upgrade-insecure-requests": true,
		"origin":                    true,
		"referer":                   true,
		"content-type":              true,
		"te":                        true,
		"transfer-encoding":         true,
		"keep-alive":                true,
		"dnt":                       true,
		"priority":                  true,
		"if-none-match":             true,
		"if-modified-since":         true,
	}
	btSignatureNameRe = regexp.MustCompile(`(?i)^(?:x-)?(?:sign|signature|sig|hmac|digest|checksum|mac|x-bogus|x-s|x-t|x-gorgon|x-khronos|x-ladon|x-argus|x-medusa|x-sign|x-signature|key|app_?secret|secret|salt|nonce|ts|timestamp|clienttime|client_time|_t|req_time|sign_ver|s_sign)$`)
	btAuthNameRe      = regexp.MustCompile(`(?i)^(?:authorization|cookie|token|access_?token|refresh_?token|auth_?token|kugou_?token|session|session_?id|sid|uid|userid|user_id|openid|unionid|jwt|bearer|csrf|xsrf|ticket|x-auth.*|x-token.*)$`)
	btDeviceEnvNameRe = regexp.MustCompile(`(?i)^(?:user-agent|dfid|mid|uuid|udid|imei|oaid|android_?id|device_?id|device|dev|model|brand|os|os_?ver|os_?version|clientver|client_?ver|appid|app_?id|appver|app_?ver|app_?version|version|ver|plat|platform|channel|lang|locale|region|screen|network|net|build|abi|srcappid|x-device.*|x-app.*|x-os.*|x-client.*)$`)
	btHexRe           = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	btDigitsRe        = regexp.MustCompile(`^[0-9]+$`)
	btGenericSkipVals = map[string]bool{
		"true": true, "false": true, "null": true, "none": true, "json": true,
		"gzip": true, "utf-8": true, "utf8": true, "android": true, "ios": true,
		"web": true, "play": true, "default": true, "zh-cn": true, "en-us": true,
		"http": true, "https": true, "success": true, "failed": true,
	}
)

type btScoredFlow struct {
	flow           *types.Flow
	score          float64
	role           string
	signals        []string
	signParams     []string
	signAnalyses   []sign.Analysis
	contentType    string
	queryKeys      []string
	bodyKeys       []string
	respKeys       []string
	isTelemetry    bool
	isStaticAsset  bool
	isJSONAPI      bool
	endpointKey    string
	prereqBoostFor string
}

func (a *App) loadBreakthroughFlows(caseID, domainFilter string, scopedOnly bool) ([]*types.Flow, error) {
	var (
		flows []*types.Flow
		err   error
	)

	if domainFilter != "" {
		flows, err = a.store.ListFlows(types.FlowFilter{
			Host:  domainFilter,
			Limit: breakthroughMaxScanFlows,
		})
		if err != nil {
			return nil, err
		}
		// Fallback to in-memory wildcard/suffix/substring match when exact host returned 0.
		if len(flows) == 0 {
			allFlows, allErr := a.store.ListFlows(types.FlowFilter{Limit: breakthroughMaxScanFlows})
			if allErr != nil {
				return nil, allErr
			}
			for _, f := range allFlows {
				if f != nil && breakthroughHostMatches(f.Host, domainFilter) {
					flows = append(flows, f)
				}
			}
		}
	} else {
		flows, err = a.store.ListFlows(types.FlowFilter{Limit: breakthroughMaxScanFlows})
		if err != nil {
			return nil, err
		}
	}

	if scopedOnly && len(flows) > 0 {
		if c := a.lookupCaseForBreakthrough(caseID); c != nil && len(c.ScopedDomains) > 0 {
			scoped := make([]*types.Flow, 0, len(flows))
			for _, f := range flows {
				if f == nil {
					continue
				}
				for _, pat := range c.ScopedDomains {
					if breakthroughHostMatches(f.Host, pat) {
						scoped = append(scoped, f)
						break
					}
				}
			}
			// Fall back to full loaded list when scoped subset is empty.
			if len(scoped) > 0 {
				flows = scoped
			}
		}
	}
	return flows, nil
}

func scoreBreakthroughFlows(flows []*types.Flow, goal string) []btScoredFlow {
	goalLower := strings.ToLower(goal)
	goalTokens := extractBreakthroughGoalTokens(goalLower)
	activeClusters := matchBreakthroughIntentClusters(goalLower)
	goalWantsTelemetry := strings.Contains(goalLower, "telemetry") ||
		strings.Contains(goalLower, "analytics") ||
		strings.Contains(goalLower, "埋点") ||
		strings.Contains(goalLower, "上报")

	items := make([]btScoredFlow, 0, len(flows))
	for _, f := range flows {
		if f == nil || strings.TrimSpace(f.ID) == "" {
			continue
		}
		pathStr := breakthroughFlowPath(f)
		pathLower := strings.ToLower(pathStr)
		hostLower := strings.ToLower(strings.TrimSpace(f.Host))
		ct := breakthroughFlowContentType(f)
		ctLower := strings.ToLower(ct)

		queryMap := extractQueryParamMap(f.URL)
		bodyMap := extractBodyParamMap(f.ReqBody)
		queryKeys := sortedMapKeys(queryMap)
		bodyKeys := sortedMapKeys(bodyMap)
		respFlat := flattenJSONBody(f.RespBody, 3, 40)
		respKeys := sortedMapKeys(respFlat)
		respSnippetLower := strings.ToLower(clipUTF8Bytes(string(f.RespBody), 1200))

		signAnalyses := sign.AnalyzeSingle(f)
		signParams := collectBreakthroughSignParams(f, signAnalyses)

		isStatic := isStaticAssetPath(pathLower, ctLower)
		isTelemetry := isTelemetryEndpoint(hostLower, pathLower)
		isJSON := isJSONFlow(ctLower, f.RespBody)

		score := 15.0
		var signals []string

		// Status code signal
		switch {
		case f.Status >= 200 && f.Status < 300:
			score += 12
		case f.Status >= 300 && f.Status < 400:
			score -= 6
		case f.Status >= 400:
			score -= 36
			signals = append(signals, fmt.Sprintf("http_%d", f.Status))
		}

		// API / static / telemetry classification
		if isStatic {
			score -= 42
			signals = append(signals, "static_asset")
		} else if isJSON {
			score += 14
			signals = append(signals, "json_api")
		}

		if isTelemetry && !goalWantsTelemetry {
			score -= 32
			signals = append(signals, "telemetry_noise")
		}

		// Signature / crypto signals
		if len(signParams) > 0 {
			score += math.Min(24, 12+float64(len(signParams))*3)
			signals = append(signals, "sign:"+strings.Join(clipStringSlice(signParams, 4), ","))
		}
		if len(signAnalyses) > 0 {
			score += 8
		}
		if len(queryKeys)+len(bodyKeys) >= 3 && !isTelemetry {
			score += 4
		}

		// Direct goal token matching
		allParamLower := strings.ToLower(strings.Join(append(append([]string{}, queryKeys...), bodyKeys...), " "))
		allRespKeyLower := strings.ToLower(strings.Join(respKeys, " "))
		directHits := 0
		for _, tok := range goalTokens {
			if len(tok) < 2 {
				continue
			}
			hit := false
			if strings.Contains(pathLower, tok) {
				score += 14
				hit = true
			} else if strings.Contains(hostLower, tok) {
				score += 8
				hit = true
			} else if strings.Contains(allParamLower, tok) {
				score += 9
				hit = true
			} else if strings.Contains(allRespKeyLower, tok) {
				score += 8
				hit = true
			}
			if hit {
				directHits++
				if directHits <= 3 {
					signals = append(signals, "goal:"+tok)
				}
			}
		}

		// Intent cluster matching
		clusterPrimaryHit := false
		clusterPrereqHit := false
		for _, cl := range activeClusters {
			pHit := countSubstrMatches(pathLower, cl.pathTokens)
			qHit := countSliceTokenMatches(queryKeys, cl.paramTokens) + countSliceTokenMatches(bodyKeys, cl.paramTokens)
			rKeyHit := countSliceTokenMatches(respKeys, cl.respTokens)
			rValHit := countSubstrMatches(respSnippetLower, cl.respTokens)

			if pHit > 0 {
				score += math.Min(26, float64(pHit)*13)
				clusterPrimaryHit = true
			}
			if qHit > 0 {
				score += math.Min(18, float64(qHit)*6)
			}
			if rKeyHit > 0 || rValHit > 0 {
				score += math.Min(22, float64(rKeyHit)*7+float64(rValHit)*4)
				clusterPrimaryHit = true
			}
			if countSubstrMatches(pathLower, cl.prereqTokens) > 0 {
				clusterPrereqHit = true
				score += 8
			}
			if pHit > 0 || rKeyHit > 0 || qHit > 0 {
				signals = append(signals, "intent:"+cl.name)
			}
		}

		// Assign initial role
		role := "primary"
		switch {
		case isTelemetry && !goalWantsTelemetry:
			role = "telemetry"
		case isStatic:
			role = "telemetry"
		case clusterPrereqHit && !isStrongTargetPayload(pathLower, respKeys, activeClusters):
			role = "prerequisite"
		case hasAnySubstr(pathLower, btFollowupPathMarkers) && !clusterPrimaryHit:
			role = "followup"
		case hasAnySubstr(pathLower, btPrereqPathMarkers) && !isStrongTargetPayload(pathLower, respKeys, activeClusters):
			role = "prerequisite"
		}

		items = append(items, btScoredFlow{
			flow:          f,
			score:         score,
			role:          role,
			signals:       dedupeStrings(signals, 6),
			signParams:    signParams,
			signAnalyses:  signAnalyses,
			contentType:   ct,
			queryKeys:     queryKeys,
			bodyKeys:      bodyKeys,
			respKeys:      respKeys,
			isTelemetry:   isTelemetry,
			isStaticAsset: isStatic,
			isJSONAPI:     isJSON,
			endpointKey:   strings.ToUpper(f.Method) + " " + hostLower + normalizePathForCluster(pathLower),
		})
	}

	// Sort once to identify top primary target, then boost real prerequisite flows
	// whose response values actually feed into the top primary flow's request parameters!
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].score != items[j].score {
			return items[i].score > items[j].score
		}
		return items[i].flow.Timestamp.After(items[j].flow.Timestamp)
	})

	if len(items) > 1 && !items[0].isTelemetry && !items[0].isStaticAsset && items[0].flow.Status < 400 {
		primary := items[0].flow
		primaryReqVals := collectNonTrivialParamValues(primary)
		if len(primaryReqVals) > 0 {
			for i := 1; i < len(items); i++ {
				cand := &items[i]
				if cand.isTelemetry || cand.isStaticAsset || cand.flow.Status >= 400 {
					continue
				}
				matchedField, matchedParam := matchSiblingResponseToTargetParams(cand.flow, primaryReqVals)
				if matchedField != "" {
					cand.score += 18
					cand.role = "prerequisite"
					cand.prereqBoostFor = matchedParam
					cand.signals = dedupeStrings(append(cand.signals, fmt.Sprintf("feeds:%s->%s", matchedField, matchedParam)), 6)
				}
			}
			sort.SliceStable(items, func(i, j int) bool {
				if items[i].score != items[j].score {
					return items[i].score > items[j].score
				}
				return items[i].flow.Timestamp.After(items[j].flow.Timestamp)
			})
		}
	}

	return items
}

func buildDeterministicDiscoverResult(scored []btScoredFlow, goal string, maxCands int, locale string) ([]BreakthroughCandidate, string, string) {
	if len(scored) == 0 {
		return []BreakthroughCandidate{}, breakthroughEmptySummary(locale, goal), ""
	}

	// Deduplicate by endpointKey, keeping the strongest representative per endpoint.
	seenEndpoint := make(map[string]bool, maxCands*2)
	selected := make([]btScoredFlow, 0, maxCands)
	for _, it := range scored {
		if seenEndpoint[it.endpointKey] {
			continue
		}
		seenEndpoint[it.endpointKey] = true
		selected = append(selected, it)
		if len(selected) >= maxCands {
			break
		}
	}

	topScore := selected[0].score
	if topScore < 30 {
		topScore = 30
	}

	candidates := make([]BreakthroughCandidate, 0, len(selected))
	var primaryEp, prereqEp string
	for idx, it := range selected {
		role := it.role
		if idx == 0 && !it.isTelemetry && !it.isStaticAsset && it.flow.Status < 400 {
			role = "primary"
		}
		conf := normalizeScoreToConfidence(it.score, topScore, idx, role)
		reason := buildDeterministicCandidateReason(it, role, locale)

		signParams := append([]string(nil), it.signParams...)
		if signParams == nil {
			signParams = []string{}
		}
		signals := append([]string(nil), it.signals...)
		if signals == nil {
			signals = []string{}
		}

		c := BreakthroughCandidate{
			FlowID:         it.flow.ID,
			Role:           role,
			Confidence:     conf,
			Reason:         reason,
			MatchedSignals: signals,
			Method:         strings.ToUpper(strings.TrimSpace(it.flow.Method)),
			Host:           strings.TrimSpace(it.flow.Host),
			Path:           breakthroughFlowPath(it.flow),
			URL:            it.flow.URL,
			Status:         it.flow.Status,
			DurationMs:     it.flow.LatencyMs,
			SignParams:     signParams,
			ContentType:    it.contentType,
		}
		candidates = append(candidates, c)
		if role == "primary" && primaryEp == "" {
			primaryEp = fmt.Sprintf("%s %s", c.Method, c.Path)
		}
		if role == "prerequisite" && prereqEp == "" {
			prereqEp = fmt.Sprintf("%s %s", c.Method, c.Path)
		}
	}

	isZH := strings.HasPrefix(strings.ToLower(locale), "zh")
	var summary, narrative string
	if isZH {
		summary = fmt.Sprintf("已在 %d 条抓包流量中按目标「%s」筛出 %d 个候选突破接口，首选主接口为 %s。",
			len(scored), clipUTF8Bytes(goal, 60), len(candidates), primaryEp)
		if prereqEp != "" && primaryEp != "" {
			narrative = fmt.Sprintf("建议调用链：%s（前置元数据/参数获取） -> %s（核心突破目标接口）。", prereqEp, primaryEp)
		} else if primaryEp != "" {
			narrative = fmt.Sprintf("直接聚焦核心接口 %s，先剖析签名与动态业务参数，再生成 Hook 与逆向蓝图。", primaryEp)
		}
	} else {
		summary = fmt.Sprintf("Ranked %d target breakthrough candidates from %d captured flows for goal %q; primary target is %s.",
			len(candidates), len(scored), clipUTF8Bytes(goal, 60), primaryEp)
		if prereqEp != "" && primaryEp != "" {
			narrative = fmt.Sprintf("Suggested chain: %s (prerequisite metadata/token) -> %s (primary breakthrough target).", prereqEp, primaryEp)
		} else if primaryEp != "" {
			narrative = fmt.Sprintf("Focus on primary target %s: dissect signature/business params, verify response oracle, and generate platform hooks.", primaryEp)
		}
	}
	return candidates, summary, narrative
}

func (a *App) tryAIDiscoverBreakthrough(
	aiMgr *ai.Manager,
	profile ai.ProviderConfig,
	caseID, goal, platform, locale string,
	maxCands int,
	scored []btScoredFlow,
	flowByID map[string]*types.Flow,
) *BreakthroughDiscoverResult {
	cfg := aiMgr.Store().GetConfig()
	profileSecrets := collectProfileLiteralSecrets(profile)

	catalog := buildCompactBreakthroughCatalog(scored, breakthroughAICatalogLimit, breakthroughAICatalogMaxByte, cfg.RedactSecrets, profileSecrets)
	if catalog == "" {
		return nil
	}

	langHint := "Respond in concise English."
	if strings.HasPrefix(strings.ToLower(locale), "zh") {
		langHint = "Use concise Simplified Chinese for summary, chain_narrative, and reason fields."
	}

	sysPrompt := strings.TrimSpace(`You are CAP's AI Target Packet Breakthrough Engine.
Given a user's reverse-engineering goal and a compact catalog of real captured HTTP flows, identify the highest-value target API flow(s) and their prerequisite/followup chain.

STRICT RULES:
1. Return ONLY a valid JSON object matching this exact schema:
   {"summary":"...","chain_narrative":"...","candidates":[{"flow_id":"...","role":"primary|prerequisite|followup|telemetry","confidence":92,"reason":"...","matched_signals":["..."]}]}
2. Every flow_id MUST appear verbatim in the provided catalog. NEVER invent, alter, or hallucinate a flow_id.
3. Rank primary business/signed API endpoints above noisy telemetry, static assets, and 4xx/5xx failures.
4. ` + langHint + `
5. Do not use decorative emojis in headings, lists, or summaries — write clean, concise technical prose.`)

	userPrompt := fmt.Sprintf("Goal: %s\nTarget Platform: %s\nMax Candidates: %d\n\nCaptured Flow Catalog (JSONL, redacted):\n%s",
		redactBreakthroughText(goal, cfg.RedactSecrets, profileSecrets),
		platform,
		maxCands,
		catalog,
	)

	start := time.Now()
	comp, err := aiMgr.Client().CompleteResilient(a.appBaseContext(), profile, sysPrompt, userPrompt, ai.RetryPolicy{
		MaxRetries:    1,
		MinTimeoutSec: 45,
	})
	latencyMs := time.Since(start).Milliseconds()
	if err != nil {
		aiMgr.RecordUsage(ai.UsageRecord{
			Kind:      ai.UsageKindDiagnose,
			ProfileID: profile.ID,
			Provider:  profile.Provider,
			Model:     profile.Model,
			CaseID:    caseID,
			Scope:     "breakthrough",
			Label:     "breakthrough discover",
			LatencyMs: latencyMs,
			Success:   false,
		})
		return nil
	}

	aiMgr.RecordUsage(ai.UsageRecord{
		Kind:             ai.UsageKindDiagnose,
		ProfileID:        profile.ID,
		Provider:         profile.Provider,
		Model:            profile.Model,
		CaseID:           caseID,
		Scope:            "breakthrough",
		Label:            "breakthrough discover",
		PromptTokens:     comp.PromptTokens,
		CompletionTokens: comp.CompletionTokens,
		TotalTokens:      comp.PromptTokens + comp.CompletionTokens,
		LatencyMs:        latencyMs,
		Success:          true,
	})

	var parsed struct {
		Summary        string `json:"summary"`
		ChainNarrative string `json:"chain_narrative"`
		Candidates     []struct {
			FlowID         string   `json:"flow_id"`
			Role           string   `json:"role"`
			Confidence     int      `json:"confidence"`
			Reason         string   `json:"reason"`
			MatchedSignals []string `json:"matched_signals"`
		} `json:"candidates"`
	}
	if !decodeBreakthroughJSON(comp.Content, &parsed) {
		return nil
	}

	// Build lookup for precomputed sign params & content types.
	scoredByID := make(map[string]btScoredFlow, len(scored))
	for _, s := range scored {
		scoredByID[s.flow.ID] = s
	}

	seen := make(map[string]bool, maxCands)
	validCands := make([]BreakthroughCandidate, 0, maxCands)
	for _, raw := range parsed.Candidates {
		fid := strings.TrimSpace(raw.FlowID)
		if fid == "" || seen[fid] {
			continue
		}
		realFlow, ok := flowByID[fid]
		if !ok || realFlow == nil {
			// Strict store-ID verification: drop hallucinated flow IDs!
			continue
		}
		seen[fid] = true

		meta := scoredByID[fid]
		signParams := append([]string(nil), meta.signParams...)
		if signParams == nil {
			signParams = []string{}
		}
		signals := make([]string, 0, len(raw.MatchedSignals))
		for _, s := range raw.MatchedSignals {
			clean := strings.TrimSpace(ai.RedactLiteralSecrets(s, profileSecrets...))
			if clean != "" {
				signals = append(signals, clipUTF8Bytes(clean, 80))
			}
		}
		if len(signals) == 0 {
			signals = append([]string(nil), meta.signals...)
		}
		if signals == nil {
			signals = []string{}
		}

		conf := clampInt(raw.Confidence, 1, 100)
		if raw.Confidence <= 0 {
			conf = 75
		}
		reason := strings.TrimSpace(ai.RedactLiteralSecrets(raw.Reason, profileSecrets...))
		if reason == "" {
			reason = buildDeterministicCandidateReason(meta, normalizeBreakthroughRole(raw.Role), locale)
		}

		validCands = append(validCands, BreakthroughCandidate{
			FlowID:         realFlow.ID,
			Role:           normalizeBreakthroughRole(raw.Role),
			Confidence:     conf,
			Reason:         reason,
			MatchedSignals: signals,
			Method:         strings.ToUpper(strings.TrimSpace(realFlow.Method)),
			Host:           strings.TrimSpace(realFlow.Host),
			Path:           breakthroughFlowPath(realFlow),
			URL:            realFlow.URL,
			Status:         realFlow.Status,
			DurationMs:     realFlow.LatencyMs,
			SignParams:     signParams,
			ContentType:    meta.contentType,
		})
		if len(validCands) >= maxCands {
			break
		}
	}

	if len(validCands) == 0 {
		return nil
	}

	return &BreakthroughDiscoverResult{
		Summary:        strings.TrimSpace(ai.RedactLiteralSecrets(parsed.Summary, profileSecrets...)),
		ChainNarrative: strings.TrimSpace(ai.RedactLiteralSecrets(parsed.ChainNarrative, profileSecrets...)),
		Candidates:     validCands,
	}
}

func buildCompactBreakthroughCatalog(scored []btScoredFlow, maxItems, maxBytes int, redact bool, profileSecrets []string) string {
	var b strings.Builder
	count := 0
	for _, it := range scored {
		if count >= maxItems {
			break
		}
		entry := map[string]any{
			"flow_id":      it.flow.ID,
			"method":       strings.ToUpper(it.flow.Method),
			"host":         it.flow.Host,
			"path":         breakthroughFlowPath(it.flow),
			"status":       it.flow.Status,
			"duration_ms":  it.flow.LatencyMs,
			"content_type": clipUTF8Bytes(it.contentType, 40),
		}
		if len(it.signParams) > 0 {
			entry["sign_params"] = clipStringSlice(it.signParams, 6)
		}
		if len(it.queryKeys) > 0 {
			entry["query_keys"] = clipStringSlice(it.queryKeys, 10)
		}
		if len(it.bodyKeys) > 0 {
			entry["body_keys"] = clipStringSlice(it.bodyKeys, 10)
		}
		if len(it.respKeys) > 0 {
			entry["resp_keys"] = clipStringSlice(it.respKeys, 10)
		}
		if preview := strings.TrimSpace(clipUTF8Bytes(string(it.flow.RespBody), 120)); preview != "" && !it.isStaticAsset {
			entry["resp_preview"] = redactBreakthroughText(preview, redact, profileSecrets)
		}

		rawLine, err := json.Marshal(entry)
		if err != nil {
			continue
		}
		line := redactBreakthroughText(string(rawLine), redact, profileSecrets) + "\n"
		if b.Len()+len(line) > maxBytes {
			break
		}
		b.WriteString(line)
		count++
	}
	return b.String()
}

// ==================== Deep Anatomy & Blueprint Generation ====================

func (a *App) loadSiblingFlowsForBreakthrough(target *types.Flow, limit int) []*types.Flow {
	all, err := a.store.ListFlows(types.FlowFilter{Limit: 120})
	if err != nil || len(all) == 0 {
		return nil
	}
	type rankedSibling struct {
		flow     *types.Flow
		sameHost bool
		earlier  bool
		delta    time.Duration
	}
	cands := make([]rankedSibling, 0, len(all))
	targetHost := strings.ToLower(strings.TrimSpace(target.Host))
	targetRoot := extractRootDomain(targetHost)

	for _, f := range all {
		if f == nil || f.ID == target.ID {
			continue
		}
		if f.Status >= 400 {
			continue
		}
		fh := strings.ToLower(strings.TrimSpace(f.Host))
		sameHost := fh == targetHost || (targetRoot != "" && extractRootDomain(fh) == targetRoot)
		earlier := !f.Timestamp.After(target.Timestamp)
		delta := target.Timestamp.Sub(f.Timestamp)
		if delta < 0 {
			delta = -delta
		}
		cands = append(cands, rankedSibling{
			flow:     f,
			sameHost: sameHost,
			earlier:  earlier,
			delta:    delta,
		})
	}

	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].earlier != cands[j].earlier {
			return cands[i].earlier
		}
		if cands[i].sameHost != cands[j].sameHost {
			return cands[i].sameHost
		}
		return cands[i].delta < cands[j].delta
	})

	if len(cands) > limit {
		cands = cands[:limit]
	}
	out := make([]*types.Flow, 0, len(cands))
	for _, c := range cands {
		out = append(out, c.flow)
	}
	return out
}

type btParamRef struct {
	name     string
	location string
	value    string
}

func collectNonTrivialParamValues(flow *types.Flow) []btParamRef {
	if flow == nil {
		return nil
	}
	var refs []btParamRef
	add := func(loc, name, val string) {
		v := strings.TrimSpace(val)
		if len(v) < 4 {
			return
		}
		if btGenericSkipVals[strings.ToLower(v)] {
			return
		}
		refs = append(refs, btParamRef{name: name, location: loc, value: v})
	}

	qMap := extractQueryParamMap(flow.URL)
	for _, k := range sortedMapKeys(qMap) {
		add("query", k, qMap[k])
	}
	bMap := extractBodyParamMap(flow.ReqBody)
	for _, k := range sortedMapKeys(bMap) {
		add("body", k, bMap[k])
	}
	for _, k := range sortedMapKeys(flow.ReqHeaders) {
		low := strings.ToLower(strings.TrimSpace(k))
		if btTransportHeaders[low] || strings.HasPrefix(low, "sec-") || low == "user-agent" || low == "cookie" {
			continue
		}
		add("header", k, flow.ReqHeaders[k])
	}
	return refs
}

func matchSiblingResponseToTargetParams(sibling *types.Flow, targetParams []btParamRef) (fieldPath, targetParamName string) {
	if sibling == nil || len(sibling.RespBody) == 0 || len(targetParams) == 0 {
		return "", ""
	}
	respFlat := flattenJSONBody(sibling.RespBody, 4, 80)
	if len(respFlat) == 0 {
		return "", ""
	}
	// Prefer exact key-name match first, then any exact value match.
	keys := sortedMapKeys(respFlat)
	for _, rk := range keys {
		rv := strings.TrimSpace(respFlat[rk])
		if len(rv) < 4 {
			continue
		}
		leaf := lastJSONPathSegment(rk)
		for _, tp := range targetParams {
			if rv == tp.value && strings.EqualFold(leaf, tp.name) {
				return rk, tp.name
			}
		}
	}
	for _, rk := range keys {
		rv := strings.TrimSpace(respFlat[rk])
		if len(rv) < 6 {
			continue
		}
		for _, tp := range targetParams {
			if rv == tp.value {
				return rk, tp.name
			}
		}
	}
	return "", ""
}

func detectBreakthroughPrereqHints(flow *types.Flow, siblings []*types.Flow) []BreakthroughPrereqHint {
	targetParams := collectNonTrivialParamValues(flow)
	if len(targetParams) == 0 || len(siblings) == 0 {
		return []BreakthroughPrereqHint{}
	}

	seen := make(map[string]bool)
	hints := make([]BreakthroughPrereqHint, 0, 4)

	for _, sib := range siblings {
		if sib == nil || len(sib.RespBody) == 0 {
			continue
		}
		// Only treat earlier (or equal-timestamp) flows as prerequisites.
		if !flow.Timestamp.IsZero() && !sib.Timestamp.IsZero() && sib.Timestamp.After(flow.Timestamp) {
			continue
		}
		respFlat := flattenJSONBody(sib.RespBody, 4, 80)
		if len(respFlat) == 0 {
			continue
		}
		respKeys := sortedMapKeys(respFlat)
		for _, rk := range respKeys {
			rv := strings.TrimSpace(respFlat[rk])
			if len(rv) < 4 || btGenericSkipVals[strings.ToLower(rv)] {
				continue
			}
			for _, tp := range targetParams {
				if rv != tp.value {
					continue
				}
				// Require either matching leaf key name or value length >= 6 to prevent accidental short-number collisions.
				if !strings.EqualFold(lastJSONPathSegment(rk), tp.name) && len(rv) < 6 {
					continue
				}
				dedupeKey := sib.ID + "|" + rk + "|" + tp.location + "." + tp.name
				if seen[dedupeKey] {
					continue
				}
				seen[dedupeKey] = true

				ep := fmt.Sprintf("%s %s%s", strings.ToUpper(sib.Method), sib.Host, breakthroughFlowPath(sib))
				hints = append(hints, BreakthroughPrereqHint{
					FlowID:    sib.ID,
					Endpoint:  ep,
					Field:     rk,
					FeedsInto: tp.name,
					Note:      fmt.Sprintf("Response field %q from %s (HTTP %d) matches %s.%s verbatim.", rk, ep, sib.Status, tp.location, tp.name),
				})
				if len(hints) >= breakthroughMaxPrereqHints {
					return hints
				}
			}
		}
	}
	return hints
}

func buildBreakthroughParams(flow *types.Flow, prereqHints []BreakthroughPrereqHint) []BreakthroughParam {
	signAnalyses := sign.AnalyzeSingle(flow)
	signByLower := make(map[string]sign.Analysis, len(signAnalyses))
	for _, an := range signAnalyses {
		signByLower[strings.ToLower(an.ParamName)] = an
	}

	detectedSignSet := make(map[string]bool)
	for _, n := range agent.DetectSignParams(flow) {
		detectedSignSet[strings.ToLower(n)] = true
	}
	for _, n := range flow.SignParams {
		detectedSignSet[strings.ToLower(n)] = true
	}

	prereqByParam := make(map[string]BreakthroughPrereqHint, len(prereqHints))
	for _, h := range prereqHints {
		prereqByParam[strings.ToLower(h.FeedsInto)] = h
	}

	params := make([]BreakthroughParam, 0, 16)
	seen := make(map[string]bool)
	addParam := func(loc, name, val string) {
		cleanName := strings.TrimSpace(name)
		if cleanName == "" {
			return
		}
		key := loc + "|" + strings.ToLower(cleanName)
		if seen[key] {
			return
		}
		seen[key] = true
		p := classifyBreakthroughParam(loc, cleanName, val, signByLower, detectedSignSet, prereqByParam)
		params = append(params, p)
	}

	// 1. Query parameters
	qMap := extractQueryParamMap(flow.URL)
	for _, k := range sortedMapKeys(qMap) {
		addParam("query", k, qMap[k])
	}

	// 2. Business Headers + Cookies
	var cookieHeader string
	for _, k := range sortedMapKeys(flow.ReqHeaders) {
		low := strings.ToLower(strings.TrimSpace(k))
		if low == "cookie" {
			cookieHeader = flow.ReqHeaders[k]
			continue
		}
		if btTransportHeaders[low] || strings.HasPrefix(low, "sec-fetch-") || strings.HasPrefix(low, "sec-ch-") {
			continue
		}
		addParam("header", k, flow.ReqHeaders[k])
	}

	// 3. Parsed Cookie parameters
	if strings.TrimSpace(cookieHeader) != "" {
		cMap := parseCookieHeader(cookieHeader)
		for _, k := range sortedMapKeys(cMap) {
			addParam("cookie", k, cMap[k])
		}
	}

	// 4. Body parameters (JSON object or form-urlencoded)
	bMap := extractBodyParamMap(flow.ReqBody)
	for _, k := range sortedMapKeys(bMap) {
		addParam("body", k, bMap[k])
	}

	return params
}

func classifyBreakthroughParam(
	location, name, val string,
	signByLower map[string]sign.Analysis,
	detectedSignSet map[string]bool,
	prereqByParam map[string]BreakthroughPrereqHint,
) BreakthroughParam {
	low := strings.ToLower(strings.TrimSpace(name))
	trimmedVal := strings.TrimSpace(val)

	an, hasSignAnalysis := signByLower[low]
	prereq, hasPrereq := prereqByParam[low]

	category := "dynamic_business"
	suspectedAlgo := ""
	description := ""
	confidence := 70
	gatewayDynamic := true

	switch {
	case hasPrereq && !btSignatureNameRe.MatchString(low):
		// Value explicitly traced from an earlier business API response (e.g. audio_info -> hash).
		category = "dynamic_business"
		confidence = 92
		gatewayDynamic = true
		description = fmt.Sprintf("Dynamic business identifier fed from prerequisite %s (%s).", prereq.Endpoint, prereq.Field)
		if algo := inferValueEncodingHint(trimmedVal); algo != "" {
			suspectedAlgo = algo
		}

	case btSignatureNameRe.MatchString(low) || (hasSignAnalysis && low != "hash" && low != "token"):
		category = "signature"
		confidence = 88
		gatewayDynamic = true
		if hasSignAnalysis {
			confidence = clampInt(int(math.Round(an.Confidence*100)), 72, 98)
			if len(an.PossibleAlgs) > 0 {
				suspectedAlgo = strings.Join(an.PossibleAlgs, " / ")
			}
			if an.InputGuess != "" {
				description = fmt.Sprintf("Request signature/anti-replay parameter (%s; guessed input: %s).", formatLenEnc(trimmedVal), an.InputGuess)
			}
		}
		if suspectedAlgo == "" {
			suspectedAlgo = inferSignatureAlgoHint(low, trimmedVal)
		}
		if description == "" {
			if isTimestampParamName(low) {
				description = "Request timestamp companion feeding into signature / replay protection."
			} else if strings.Contains(low, "nonce") {
				description = "Per-request random nonce companion for replay protection."
			} else {
				description = fmt.Sprintf("Signature / integrity parameter (%s) computed by client signer.", formatLenEnc(trimmedVal))
			}
		}

	case btAuthNameRe.MatchString(low) || location == "cookie":
		// Cookies that look like device IDs (e.g. dfid/mid) still go to device_env, sign cookies to signature.
		if btDeviceEnvNameRe.MatchString(low) {
			category = "device_env"
			confidence = 84
			gatewayDynamic = false
			description = "Device or client environment identifier carried in request."
		} else {
			category = "auth_session"
			confidence = 88
			gatewayDynamic = false
			description = "Authentication credential or session cookie required for authorized playback/API access."
			if strings.HasPrefix(strings.ToLower(trimmedVal), "bearer ") {
				suspectedAlgo = "Bearer Token / JWT"
			}
		}

	case btDeviceEnvNameRe.MatchString(low):
		category = "device_env"
		confidence = 85
		gatewayDynamic = false
		description = "Client device, app version, or environment fingerprint parameter."

	case hasSignAnalysis || detectedSignSet[low]:
		// e.g. standalone `hash` without a prerequisite flow match
		category = "signature"
		confidence = 80
		gatewayDynamic = true
		if hasSignAnalysis && len(an.PossibleAlgs) > 0 {
			suspectedAlgo = strings.Join(an.PossibleAlgs, " / ")
		} else {
			suspectedAlgo = inferSignatureAlgoHint(low, trimmedVal)
		}
		description = fmt.Sprintf("Hash/digest-like parameter (%s); verify whether content ID or request signature.", formatLenEnc(trimmedVal))

	default:
		category = "dynamic_business"
		confidence = 74
		gatewayDynamic = true
		description = "Business query/payload parameter driving target endpoint behavior."
	}

	preview := formatSafeParamPreview(category, low, trimmedVal)
	return BreakthroughParam{
		Name:           name,
		Location:       location,
		Category:       category,
		SamplePreview:  preview,
		SuspectedAlgo:  suspectedAlgo,
		Description:    description,
		Confidence:     confidence,
		GatewayDynamic: gatewayDynamic,
	}
}

func buildBreakthroughResponseAnalysis(flow *types.Flow, locale string) BreakthroughResponseAnalysis {
	ct := breakthroughFlowContentType(flow)
	analysis := BreakthroughResponseAnalysis{
		ContentType: ct,
		StatusCode:  flow.Status,
		KeyFields:   []BreakthroughResponseField{},
	}

	isZH := strings.HasPrefix(strings.ToLower(locale), "zh")
	if len(flow.RespBody) == 0 {
		if isZH {
			analysis.Summary = fmt.Sprintf("响应状态码 HTTP %d，无响应体内容。", flow.Status)
		} else {
			analysis.Summary = fmt.Sprintf("HTTP %d response with empty body.", flow.Status)
		}
		analysis.SuccessOracle = fmt.Sprintf("HTTP %d", flow.Status)
		return analysis
	}

	var parsed any
	if err := json.Unmarshal(flow.RespBody, &parsed); err != nil {
		if isZH {
			analysis.Summary = fmt.Sprintf("非 JSON 响应（HTTP %d，%s，%d 字节）。", flow.Status, ct, len(flow.RespBody))
		} else {
			analysis.Summary = fmt.Sprintf("Non-JSON response (HTTP %d, %s, %d bytes).", flow.Status, ct, len(flow.RespBody))
		}
		analysis.SuccessOracle = fmt.Sprintf("HTTP %d && len(body) > 0", flow.Status)
		return analysis
	}

	flat := flattenJSONAny(parsed, "", 3, 60)
	orderedKeys := prioritizeResponseKeys(flat)

	statusExpr := ""
	payloadExpr := ""

	for _, k := range orderedKeys {
		valStr := flat[k]
		meaning := inferResponseFieldMeaning(k, valStr)
		if len(analysis.KeyFields) < breakthroughMaxRespFields {
			redactedVal, _ := ai.RedactSecrets(clipUTF8Bytes(valStr, 96))
			analysis.KeyFields = append(analysis.KeyFields, BreakthroughResponseField{
				Path:    k,
				Meaning: meaning,
				Sample:  redactedVal,
			})
		}

		leaf := strings.ToLower(lastJSONPathSegment(k))
		if statusExpr == "" && isStatusCodeField(leaf) {
			statusExpr = formatOracleEquality("json."+k, valStr)
		}
		if payloadExpr == "" && isPrimaryPayloadField(leaf) && strings.TrimSpace(valStr) != "" && valStr != "[]" && valStr != "{}" {
			payloadExpr = fmt.Sprintf(`json.%s != ""`, k)
		}
	}

	oracleParts := []string{fmt.Sprintf("HTTP %d", flow.Status)}
	if statusExpr != "" {
		oracleParts = append(oracleParts, statusExpr)
	}
	if payloadExpr != "" {
		oracleParts = append(oracleParts, payloadExpr)
	}
	analysis.SuccessOracle = strings.Join(oracleParts, " && ")

	if isZH {
		analysis.Summary = fmt.Sprintf("JSON 业务响应（HTTP %d），提取到 %d 个关键字段；成功判定条件：%s。",
			flow.Status, len(analysis.KeyFields), analysis.SuccessOracle)
	} else {
		analysis.Summary = fmt.Sprintf("Structured JSON response (HTTP %d) with %d key business fields; success oracle: %s.",
			flow.Status, len(analysis.KeyFields), analysis.SuccessOracle)
	}
	return analysis
}

func buildBreakthroughStaticBlueprint(
	flow *types.Flow,
	params []BreakthroughParam,
	platform string,
	activeCase *notes.Case,
	locale string,
) BreakthroughStaticBlueprint {
	pathStr := breakthroughFlowPath(flow)
	var keywords []string
	if pathStr != "" && pathStr != "/" {
		keywords = append(keywords, pathStr)
		segs := strings.Split(strings.Trim(pathStr, "/"), "/")
		if len(segs) >= 2 {
			keywords = append(keywords, segs[len(segs)-2]+"/"+segs[len(segs)-1])
		}
		if last := segs[len(segs)-1]; len(last) >= 3 {
			keywords = append(keywords, last)
		}
	}
	if host := strings.TrimSpace(flow.Host); host != "" {
		keywords = append(keywords, host)
	}
	for _, p := range params {
		if p.Category == "signature" {
			keywords = append(keywords, p.Name)
		}
	}
	for _, p := range params {
		if p.Location == "header" && strings.HasPrefix(strings.ToLower(p.Name), "x-") {
			keywords = append(keywords, p.Name)
		}
	}
	keywords = dedupeStrings(keywords, 12)

	var targetHints, nativeHints []string
	recommendedModule := "re-static"

	switch platform {
	case "web", "miniapp":
		recommendedModule = "recon"
		targetHints = []string{
			"Search bundled JS chunks for endpoint path " + pathStr,
			"Inspect Axios / Fetch / wx.request request interceptors for signature injection",
			"Check Webpack/Vite runtime modules referencing signature params: " + strings.Join(breakthroughSignParamNames(params), ", "),
		}
		nativeHints = []string{
			"Inspect WebAssembly (.wasm) exports if signature uses non-standard binary crypto",
			"Check JSVMP / obfuscated dispatcher functions near XMLHttpRequest.send / fetch",
		}
	case "ios":
		recommendedModule = "re-static"
		targetHints = []string{
			"Search Mach-O strings & ObjC selectors referencing " + pathStr,
			"Inspect NSURLSession / AFHTTPSessionManager request serializer classes",
		}
		nativeHints = []string{
			"Cross-reference CC_MD5 / CC_SHA256 / CCHmac / CCCrypt callers in main binary & frameworks",
		}
	default: // android / desktop
		recommendedModule = "re-static"
		if activeCase != nil && strings.TrimSpace(activeCase.PackageName) != "" {
			targetHints = append(targetHints, "Package scope: "+activeCase.PackageName)
		}
		targetHints = append(targetHints,
			"Search DEX/JADX strings for exact URL path "+pathStr+" and Retrofit/OkHttp annotations",
			"Trace OkHttp Interceptor.intercept() and Request.Builder.url()/addHeader() call sites",
		)
		if sigs := breakthroughSignParamNames(params); len(sigs) > 0 {
			targetHints = append(targetHints, "Cross-reference parameter builders for: "+strings.Join(sigs, ", "))
		}
		if activeCase != nil && strings.TrimSpace(activeCase.TargetSO) != "" {
			nativeHints = append(nativeHints, "Inspect target native library "+activeCase.TargetSO+" (JNI_OnLoad / RegisterNatives / exported sign symbols)")
		} else {
			nativeHints = append(nativeHints, "Inspect APK lib/arm64-v8a/*.so for JNI_OnLoad, RegisterNatives, MD5/HMAC/SHA256 constants")
		}
	}

	isZH := strings.HasPrefix(strings.ToLower(locale), "zh")
	strategy := fmt.Sprintf("Locate request assembly for %s %s via path & signature-parameter string xrefs, then walk backwards to the signer routine.", strings.ToUpper(flow.Method), pathStr)
	if isZH {
		strategy = fmt.Sprintf("先用路径 %s 与签名参数名在反编译代码中做字符串交叉引用，定位请求组装点并回溯到签名算法入口。", pathStr)
	}

	return BreakthroughStaticBlueprint{
		Strategy:          strategy,
		SearchKeywords:    keywords,
		TargetHints:       targetHints,
		NativeHints:       nativeHints,
		RecommendedModule: recommendedModule,
	}
}

func buildBreakthroughDynamicBlueprint(
	flow *types.Flow,
	params []BreakthroughParam,
	platform string,
	activeCase *notes.Case,
	locale string,
) BreakthroughDynamicBlueprint {
	pathStr := breakthroughFlowPath(flow)
	signNames := breakthroughSignParamNames(params)
	if len(signNames) == 0 {
		for _, p := range params {
			if p.Category == "dynamic_business" {
				signNames = append(signNames, p.Name)
				if len(signNames) >= 3 {
					break
				}
			}
		}
	}

	recommendedMode := "launch_attach"
	var hookTargets []string
	var fridaDraft string
	webSnippet := buildWebHookSnippet(pathStr, signNames)

	switch platform {
	case "web", "miniapp":
		recommendedMode = "rules_js_hook"
		hookTargets = []string{
			"window.fetch",
			"XMLHttpRequest.prototype.open / send",
			"wx.request (MiniApp runtime)",
		}
		fridaDraft = buildAndroidFridaDraft(pathStr, signNames, activeCase)
	case "ios":
		recommendedMode = "launch_attach"
		hookTargets = []string{
			"-[NSURLSession dataTaskWithRequest:completionHandler:]",
			"-[NSMutableURLRequest setValue:forHTTPHeaderField:]",
			"CCHmac / CC_MD5 / CC_SHA256 (libcommonCrypto)",
		}
		fridaDraft = buildIOSFridaDraft(pathStr, signNames)
	case "desktop":
		recommendedMode = "attach"
		hookTargets = []string{
			"libcurl curl_easy_setopt",
			"SSL_write / OpenSSL EVP_DigestUpdate",
		}
		fridaDraft = buildDesktopFridaDraft(pathStr, signNames)
	default: // android
		recommendedMode = "launch_attach"
		hookTargets = []string{
			"okhttp3.OkHttpClient.newCall",
			"okhttp3.Request$Builder.build",
			"java.net.URL.$init",
		}
		if activeCase != nil && strings.TrimSpace(activeCase.TargetSO) != "" {
			hookTargets = append(hookTargets, activeCase.TargetSO+"!RegisterNatives")
		}
		fridaDraft = buildAndroidFridaDraft(pathStr, signNames, activeCase)
	}

	expectedSignals := []string{
		fmt.Sprintf("[cap:breakthrough] matched request path %s", pathStr),
	}
	if len(signNames) > 0 {
		expectedSignals = append(expectedSignals, "captured params: "+strings.Join(signNames, ", "))
	}
	expectedSignals = append(expectedSignals, "stack trace pinpointing signer class/method or native library")

	isZH := strings.HasPrefix(strings.ToLower(locale), "zh")
	strategy := fmt.Sprintf("Attach at the HTTP client boundary matching %q, dump signature parameters and full call stack to pinpoint the signer function.", pathStr)
	if isZH {
		strategy = fmt.Sprintf("在网络发包边界按路径 %q 过滤拦截，实时打印签名参数与完整调用栈，一步定位签名生成函数。", pathStr)
	}

	return BreakthroughDynamicBlueprint{
		Strategy:           strategy,
		RecommendedMode:    recommendedMode,
		HookTargets:        hookTargets,
		FridaScriptDraft:   fridaDraft,
		WebHookSnippet:     webSnippet,
		ExpectedLogSignals: expectedSignals,
	}
}

func buildAndroidFridaDraft(targetPath string, watchParams []string, activeCase *notes.Case) string {
	pathJSON, _ := json.Marshal(targetPath)
	paramsJSON, _ := json.Marshal(watchParams)
	soHint := ""
	if activeCase != nil && strings.TrimSpace(activeCase.TargetSO) != "" {
		soHint = fmt.Sprintf("// Case target native library hint: %s\n", strings.TrimSpace(activeCase.TargetSO))
	}
	return fmt.Sprintf(`%s'use strict';
// CAP Breakthrough Auto-Generated Android Frida Hook
// Target path: %s

const TARGET_PATH = %s;
const WATCH_PARAMS = %s;

function extractWatchParams(urlStr, headersObj) {
  const found = {};
  try {
    const qIdx = urlStr.indexOf('?');
    if (qIdx >= 0) {
      const pairs = urlStr.slice(qIdx + 1).split('&');
      for (let i = 0; i < pairs.length; i++) {
        const kv = pairs[i].split('=');
        const k = decodeURIComponent(kv[0] || '');
        if (WATCH_PARAMS.length === 0 || WATCH_PARAMS.indexOf(k) >= 0) {
          found['query.' + k] = decodeURIComponent(kv.slice(1).join('=') || '');
        }
      }
    }
    if (headersObj) {
      for (let i = 0; i < WATCH_PARAMS.length; i++) {
        const name = WATCH_PARAMS[i];
        const hv = headersObj.get(name);
        if (hv) found['header.' + name] = String(hv);
      }
    }
  } catch (_) {}
  return found;
}

Java.perform(function () {
  const Log = Java.use('android.util.Log');
  const Exception = Java.use('java.lang.Exception');

  function emitHit(source, urlStr, headersObj) {
    if (!urlStr || urlStr.indexOf(TARGET_PATH) === -1) return;
    const stack = Log.getStackTraceString(Exception.$new());
    send({
      cap_cat: 'breakthrough',
      source: source,
      url: urlStr,
      params: extractWatchParams(urlStr, headersObj),
      stack: stack.split('\n').slice(0, 14).join('\n'),
    });
  }

  try {
    const OkHttpClient = Java.use('okhttp3.OkHttpClient');
    OkHttpClient.newCall.implementation = function (request) {
      try {
        const urlStr = request.url().toString();
        emitHit('okhttp3.OkHttpClient.newCall', urlStr, request.headers());
      } catch (e) {}
      return this.newCall(request);
    };
    send({ cap_cat: 'breakthrough', status: 'hooked', target: 'okhttp3.OkHttpClient.newCall' });
  } catch (e) {
    send({ cap_cat: 'breakthrough', status: 'skip', target: 'okhttp3.OkHttpClient.newCall', error: String(e) });
  }

  try {
    const URL = Java.use('java.net.URL');
    URL.$init.overload('java.lang.String').implementation = function (spec) {
      try { emitHit('java.net.URL', String(spec), null); } catch (e) {}
      return this.$init(spec);
    };
  } catch (e) {}
});
`, soHint, targetPath, string(pathJSON), string(paramsJSON))
}

func buildIOSFridaDraft(targetPath string, watchParams []string) string {
	pathJSON, _ := json.Marshal(targetPath)
	paramsJSON, _ := json.Marshal(watchParams)
	return fmt.Sprintf(`'use strict';
// CAP Breakthrough Auto-Generated iOS Frida Hook
// Target path: %s

const TARGET_PATH = %s;
const WATCH_PARAMS = %s;

if (ObjC.available) {
  try {
    const NSURLSession = ObjC.classes.NSURLSession;
    const sel = NSURLSession['- dataTaskWithRequest:completionHandler:'];
    if (sel) {
      Interceptor.attach(sel.implementation, {
        onEnter(args) {
          try {
            const req = new ObjC.Object(args[2]);
            const urlStr = req.URL().absoluteString().toString();
            if (urlStr.indexOf(TARGET_PATH) === -1) return;
            const headers = req.allHTTPHeaderFields() ? req.allHTTPHeaderFields().toString() : '';
            const bt = Thread.backtrace(this.context, Backtracer.ACCURATE)
              .slice(0, 12)
              .map(DebugSymbol.fromAddress)
              .join('\n');
            send({
              cap_cat: 'breakthrough',
              source: 'NSURLSession.dataTaskWithRequest',
              url: urlStr,
              watch_params: WATCH_PARAMS,
              headers: headers,
              stack: bt,
            });
          } catch (e) {}
        },
      });
      send({ cap_cat: 'breakthrough', status: 'hooked', target: 'NSURLSession' });
    }
  } catch (e) {
    send({ cap_cat: 'breakthrough', status: 'error', error: String(e) });
  }
}
`, targetPath, string(pathJSON), string(paramsJSON))
}

func buildDesktopFridaDraft(targetPath string, watchParams []string) string {
	pathJSON, _ := json.Marshal(targetPath)
	paramsJSON, _ := json.Marshal(watchParams)
	return fmt.Sprintf(`'use strict';
// CAP Breakthrough Auto-Generated Native/Desktop Frida Hook
// Target path: %s

const TARGET_PATH = %s;
const WATCH_PARAMS = %s;

const sslWrite = Module.findExportByName(null, 'SSL_write');
if (sslWrite) {
  Interceptor.attach(sslWrite, {
    onEnter(args) {
      try {
        const len = args[2].toInt32();
        if (len <= 0 || len > 32768) return;
        const text = args[1].readUtf8String(Math.min(len, 2048));
        if (!text || text.indexOf(TARGET_PATH) === -1) return;
        const bt = Thread.backtrace(this.context, Backtracer.ACCURATE)
          .slice(0, 12)
          .map(DebugSymbol.fromAddress)
          .join('\n');
        send({
          cap_cat: 'breakthrough',
          source: 'SSL_write',
          watch_params: WATCH_PARAMS,
          preview: text.slice(0, 512),
          stack: bt,
        });
      } catch (e) {}
    },
  });
}
`, targetPath, string(pathJSON), string(paramsJSON))
}

func buildWebHookSnippet(targetPath string, watchParams []string) string {
	pathJSON, _ := json.Marshal(targetPath)
	paramsJSON, _ := json.Marshal(watchParams)
	return fmt.Sprintf(`// CAP Breakthrough Web/MiniApp Request Interceptor
(function () {
  const TARGET_PATH = %s;
  const WATCH_PARAMS = %s;

  function logMatch(source, url, init) {
    if (!url || String(url).indexOf(TARGET_PATH) === -1) return;
    console.group('[CAP Breakthrough] ' + source + ' -> ' + url);
    console.log('Watch params:', WATCH_PARAMS);
    if (init && init.headers) console.log('Headers:', init.headers);
    if (init && init.body) console.log('Body:', init.body);
    console.log('Stack:', new Error().stack);
    console.groupEnd();
  }

  if (typeof window !== 'undefined' && typeof window.fetch === 'function') {
    const origFetch = window.fetch;
    window.fetch = function (input, init) {
      const url = typeof input === 'string' ? input : (input && input.url) || '';
      logMatch('fetch', url, init);
      return origFetch.apply(this, arguments);
    };
  }

  if (typeof XMLHttpRequest !== 'undefined') {
    const origOpen = XMLHttpRequest.prototype.open;
    const origSend = XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.open = function (method, url) {
      this.__capUrl = url;
      return origOpen.apply(this, arguments);
    };
    XMLHttpRequest.prototype.send = function (body) {
      logMatch('XHR', this.__capUrl, { body });
      return origSend.apply(this, arguments);
    };
  }
})();
`, string(pathJSON), string(paramsJSON))
}

func buildDeterministicBusinessSummary(
	flow *types.Flow,
	goal string,
	params []BreakthroughParam,
	prereqs []BreakthroughPrereqHint,
	resp BreakthroughResponseAnalysis,
	locale string,
) string {
	signNames := breakthroughSignParamNames(params)
	pathStr := breakthroughFlowPath(flow)
	isZH := strings.HasPrefix(strings.ToLower(locale), "zh")
	if isZH {
		sigPart := "未检出显式签名参数"
		if len(signNames) > 0 {
			sigPart = "核心签名/防重放参数为 " + strings.Join(signNames, ", ")
		}
		prePart := ""
		if len(prereqs) > 0 {
			prePart = fmt.Sprintf("；关联到 %d 条前置接口参数流转（如 %s -> %s）", len(prereqs), prereqs[0].Field, prereqs[0].FeedsInto)
		}
		return fmt.Sprintf("围绕目标「%s」解剖接口 %s %s%s（HTTP %d）：%s%s。成功判定：%s。",
			clipUTF8Bytes(goal, 60), strings.ToUpper(flow.Method), flow.Host, pathStr, flow.Status, sigPart, prePart, resp.SuccessOracle)
	}
	sigPart := "no explicit signature parameters detected"
	if len(signNames) > 0 {
		sigPart = "signature/replay parameters: " + strings.Join(signNames, ", ")
	}
	prePart := ""
	if len(prereqs) > 0 {
		prePart = fmt.Sprintf("; linked to %d prerequisite flow feed(s) (e.g. %s -> %s)", len(prereqs), prereqs[0].Field, prereqs[0].FeedsInto)
	}
	return fmt.Sprintf("Target endpoint %s %s%s (HTTP %d) for goal %q: %s%s. Success oracle: %s.",
		strings.ToUpper(flow.Method), flow.Host, pathStr, flow.Status, clipUTF8Bytes(goal, 60), sigPart, prePart, resp.SuccessOracle)
}

func buildBreakthroughSwarmGoalPrompt(d *BreakthroughDossier, activeCase *notes.Case) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Reproduce and deploy a verified signing/API pipeline for target endpoint %s %s%s (flow_id=%s, platform=%s).\n",
		d.Method, d.Host, d.Path, d.FlowID, d.TargetPlatform)
	fmt.Fprintf(&b, "User Goal: %s\n", d.Goal)
	if activeCase != nil {
		if activeCase.PackageName != "" {
			fmt.Fprintf(&b, "Target Package: %s\n", activeCase.PackageName)
		}
		if activeCase.TargetSO != "" {
			fmt.Fprintf(&b, "Target Native SO: %s\n", activeCase.TargetSO)
		}
	}
	if sigs := breakthroughSignParamNames(d.Params); len(sigs) > 0 {
		fmt.Fprintf(&b, "Signature / Replay Parameters to Reverse: %s\n", strings.Join(sigs, ", "))
	}
	if len(d.PrerequisiteHints) > 0 {
		fmt.Fprintf(&b, "Prerequisite Flow Dependency: %s (%s -> %s)\n",
			d.PrerequisiteHints[0].Endpoint, d.PrerequisiteHints[0].Field, d.PrerequisiteHints[0].FeedsInto)
	}
	if d.ResponseAnalysis.SuccessOracle != "" {
		fmt.Fprintf(&b, "Success Oracle: %s\n", d.ResponseAnalysis.SuccessOracle)
	}
	if len(d.StaticBlueprint.SearchKeywords) > 0 {
		fmt.Fprintf(&b, "Static Search Seeds: %s\n", strings.Join(clipStringSlice(d.StaticBlueprint.SearchKeywords, 6), ", "))
	}
	return strings.TrimSpace(b.String())
}

func (a *App) tryAIEnrichBreakthroughDossier(
	aiMgr *ai.Manager,
	profile ai.ProviderConfig,
	caseID string,
	flow *types.Flow,
	siblings []*types.Flow,
	dossier *BreakthroughDossier,
	locale string,
) bool {
	cfg := aiMgr.Store().GetConfig()
	profileSecrets := collectProfileLiteralSecrets(profile)

	langHint := "Write explanations in concise English."
	if strings.HasPrefix(strings.ToLower(locale), "zh") {
		langHint = "Write explanations in concise Simplified Chinese while keeping technical identifiers in English."
	}

	sysPrompt := strings.TrimSpace(`You are CAP's Deep Packet Breakthrough Analyst.
Enrich the provided deterministic packet anatomy with precise reverse-engineering explanations, suspected signature algorithms, static search hints, a refined platform-tailored hook script, and a Swarm goal prompt.

STRICT RULES:
1. Return ONLY a valid JSON object:
{
  "business_summary": "...",
  "param_enrichments": [{"location":"query|header|cookie|body","name":"...","category":"signature|dynamic_business|auth_session|device_env","suspected_algo":"...","description":"...","confidence":90}],
  "response_summary": "...",
  "success_oracle": "...",
  "static_blueprint": {"strategy":"...","search_keywords":["..."],"target_hints":["..."],"native_hints":["..."],"recommended_module":"trace|re-static|recon"},
  "dynamic_blueprint": {"strategy":"...","recommended_mode":"launch_attach|attach|rules_js_hook","hook_targets":["..."],"frida_script_draft":"...","web_hook_snippet":"...","expected_log_signals":["..."]},
  "swarm_goal_prompt": "..."
}
2. Preserve real parameter names and locations exactly as supplied; never invent fake flow IDs or endpoints.
3. ` + langHint + `
4. Do not use decorative emojis in headings, lists, or summaries — write clean, concise technical prose.`)

	// Build compact redacted anatomy snapshot for the LLM.
	snap := map[string]any{
		"goal":            dossier.Goal,
		"target_platform": dossier.TargetPlatform,
		"method":          dossier.Method,
		"host":            dossier.Host,
		"path":            dossier.Path,
		"status":          dossier.Status,
		"params":          dossier.Params,
		"prereq_hints":    dossier.PrerequisiteHints,
		"response_fields": dossier.ResponseAnalysis.KeyFields,
		"success_oracle":  dossier.ResponseAnalysis.SuccessOracle,
		"resp_preview":    clipUTF8Bytes(string(flow.RespBody), 1200),
		"sibling_count":   len(siblings),
	}
	rawSnap, err := json.Marshal(snap)
	if err != nil {
		return false
	}
	userPrompt := "Deterministic Packet Anatomy (redacted JSON):\n" + redactBreakthroughText(string(rawSnap), cfg.RedactSecrets, profileSecrets)

	start := time.Now()
	comp, err := aiMgr.Client().CompleteResilient(a.appBaseContext(), profile, sysPrompt, userPrompt, ai.RetryPolicy{
		MaxRetries:    1,
		MinTimeoutSec: 60,
	})
	latencyMs := time.Since(start).Milliseconds()
	if err != nil {
		aiMgr.RecordUsage(ai.UsageRecord{
			Kind:      ai.UsageKindDiagnose,
			ProfileID: profile.ID,
			Provider:  profile.Provider,
			Model:     profile.Model,
			CaseID:    caseID,
			Scope:     "breakthrough",
			Label:     "breakthrough analyze",
			LatencyMs: latencyMs,
			Success:   false,
		})
		return false
	}

	aiMgr.RecordUsage(ai.UsageRecord{
		Kind:             ai.UsageKindDiagnose,
		ProfileID:        profile.ID,
		Provider:         profile.Provider,
		Model:            profile.Model,
		CaseID:           caseID,
		Scope:            "breakthrough",
		Label:            "breakthrough analyze",
		PromptTokens:     comp.PromptTokens,
		CompletionTokens: comp.CompletionTokens,
		TotalTokens:      comp.PromptTokens + comp.CompletionTokens,
		LatencyMs:        latencyMs,
		Success:          true,
	})

	var enrich struct {
		BusinessSummary  string `json:"business_summary"`
		ParamEnrichments []struct {
			Location      string `json:"location"`
			Name          string `json:"name"`
			Category      string `json:"category"`
			SuspectedAlgo string `json:"suspected_algo"`
			Description   string `json:"description"`
			Confidence    int    `json:"confidence"`
		} `json:"param_enrichments"`
		ResponseSummary  string                       `json:"response_summary"`
		SuccessOracle    string                       `json:"success_oracle"`
		StaticBlueprint  BreakthroughStaticBlueprint  `json:"static_blueprint"`
		DynamicBlueprint BreakthroughDynamicBlueprint `json:"dynamic_blueprint"`
		SwarmGoalPrompt  string                       `json:"swarm_goal_prompt"`
	}
	if !decodeBreakthroughJSON(comp.Content, &enrich) {
		return false
	}

	clean := func(s string) string {
		return strings.TrimSpace(ai.RedactLiteralSecrets(s, profileSecrets...))
	}

	if s := clean(enrich.BusinessSummary); s != "" {
		dossier.BusinessSummary = s
	}

	// Safe merge over deterministic params: never delete or rename ground-truth params.
	if len(enrich.ParamEnrichments) > 0 {
		byKey := make(map[string]int, len(dossier.Params))
		byName := make(map[string]int, len(dossier.Params))
		for i, p := range dossier.Params {
			byKey[strings.ToLower(p.Location)+"|"+strings.ToLower(p.Name)] = i
			byName[strings.ToLower(p.Name)] = i
		}
		for _, pe := range enrich.ParamEnrichments {
			idx, ok := byKey[strings.ToLower(strings.TrimSpace(pe.Location))+"|"+strings.ToLower(strings.TrimSpace(pe.Name))]
			if !ok {
				idx, ok = byName[strings.ToLower(strings.TrimSpace(pe.Name))]
			}
			if !ok {
				continue
			}
			if desc := clean(pe.Description); desc != "" {
				dossier.Params[idx].Description = desc
			}
			if algo := clean(pe.SuspectedAlgo); algo != "" {
				dossier.Params[idx].SuspectedAlgo = algo
			}
			if cat := normalizeBreakthroughParamCategory(pe.Category); cat != "" {
				dossier.Params[idx].Category = cat
				dossier.Params[idx].GatewayDynamic = cat == "signature" || cat == "dynamic_business"
			}
			if pe.Confidence > 0 {
				dossier.Params[idx].Confidence = clampInt(pe.Confidence, 1, 100)
			}
		}
	}

	if s := clean(enrich.ResponseSummary); s != "" {
		dossier.ResponseAnalysis.Summary = s
	}
	if s := clean(enrich.SuccessOracle); s != "" {
		dossier.ResponseAnalysis.SuccessOracle = s
	}

	if s := clean(enrich.StaticBlueprint.Strategy); s != "" {
		dossier.StaticBlueprint.Strategy = s
	}
	if len(enrich.StaticBlueprint.SearchKeywords) > 0 {
		merged := append([]string(nil), dossier.StaticBlueprint.SearchKeywords...)
		for _, kw := range enrich.StaticBlueprint.SearchKeywords {
			if c := clean(kw); c != "" {
				merged = append(merged, c)
			}
		}
		dossier.StaticBlueprint.SearchKeywords = dedupeStrings(merged, 16)
	}
	if len(enrich.StaticBlueprint.TargetHints) > 0 {
		dossier.StaticBlueprint.TargetHints = cleanStringSlice(enrich.StaticBlueprint.TargetHints, profileSecrets, 10)
	}
	if len(enrich.StaticBlueprint.NativeHints) > 0 {
		dossier.StaticBlueprint.NativeHints = cleanStringSlice(enrich.StaticBlueprint.NativeHints, profileSecrets, 8)
	}
	if mod := normalizeBreakthroughStaticModule(enrich.StaticBlueprint.RecommendedModule); mod != "" {
		dossier.StaticBlueprint.RecommendedModule = mod
	}

	if s := clean(enrich.DynamicBlueprint.Strategy); s != "" {
		dossier.DynamicBlueprint.Strategy = s
	}
	if mode := normalizeBreakthroughDynamicMode(enrich.DynamicBlueprint.RecommendedMode); mode != "" {
		dossier.DynamicBlueprint.RecommendedMode = mode
	}
	if len(enrich.DynamicBlueprint.HookTargets) > 0 {
		dossier.DynamicBlueprint.HookTargets = cleanStringSlice(enrich.DynamicBlueprint.HookTargets, profileSecrets, 10)
	}
	if draft := clean(enrich.DynamicBlueprint.FridaScriptDraft); looksLikeValidHookScript(draft) {
		dossier.DynamicBlueprint.FridaScriptDraft = draft
	}
	if snippet := clean(enrich.DynamicBlueprint.WebHookSnippet); looksLikeValidWebSnippet(snippet) {
		dossier.DynamicBlueprint.WebHookSnippet = snippet
	}
	if len(enrich.DynamicBlueprint.ExpectedLogSignals) > 0 {
		dossier.DynamicBlueprint.ExpectedLogSignals = cleanStringSlice(enrich.DynamicBlueprint.ExpectedLogSignals, profileSecrets, 8)
	}

	if s := clean(enrich.SwarmGoalPrompt); s != "" {
		dossier.SwarmGoalPrompt = s
	}
	return true
}

// ==================== Persistence & Markdown Rendering ====================

func (a *App) breakthroughDossierPath(caseID string) (string, error) {
	key := strings.TrimSpace(caseID)
	if key == "" {
		key = breakthroughDefaultCaseKey
	}
	safeCaseID, err := workspace.SanitizeCaseID(key)
	if err != nil {
		return "", err
	}
	return filepath.Join(a.capBaseDir(), "breakthrough", safeCaseID+".json"), nil
}

func (a *App) persistBreakthroughDossier(caseID string, dossier *BreakthroughDossier) (string, error) {
	path, err := a.breakthroughDossierPath(caseID)
	if err != nil {
		return "", err
	}
	dossier.SavedPath = path

	data, err := json.MarshalIndent(dossier, "", "  ")
	if err != nil {
		return "", err
	}
	data = append(data, '\n')
	if err := fsutil.WriteFileAtomic(path, data, 0o600); err != nil {
		return "", err
	}

	// Also persist an evidence copy inside the Case's workspace when the workspace directory exists.
	if strings.TrimSpace(caseID) != "" {
		if wsDir, wsErr := a.resolveWorkspaceDir(caseID); wsErr == nil && wsDir != "" {
			if fi, stErr := os.Stat(wsDir); stErr == nil && fi.IsDir() {
				_, _ = writeBreakthroughWorkspaceCopy(wsDir, dossier)
			}
		}
	}
	return path, nil
}

func writeBreakthroughWorkspaceCopy(wsDir string, dossier *BreakthroughDossier) (string, error) {
	if wsDir == "" || dossier == nil {
		return "", errors.New("workspace dir and dossier required")
	}
	safeFlowID := sanitizeFridaFileSlug(dossier.FlowID)
	relPath := fmt.Sprintf("%s/breakthrough-%s.json", workspace.DirEvidence, safeFlowID)
	data, err := json.MarshalIndent(dossier, "", "  ")
	if err != nil {
		return "", err
	}
	data = append(data, '\n')
	if err := workspace.WriteFile(wsDir, relPath, string(data)); err != nil {
		return "", err
	}
	return relPath, nil
}

func buildBreakthroughNoteMarkdown(d *BreakthroughDossier, artifactRelPath string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Breakthrough Target Dossier: `%s %s`\n\n", d.Method, d.Path)
	fmt.Fprintf(&b, "- **Flow ID:** `%s`\n", d.FlowID)
	fmt.Fprintf(&b, "- **Endpoint:** `%s %s%s` (HTTP `%d`)\n", d.Method, d.Host, d.Path, d.Status)
	fmt.Fprintf(&b, "- **Platform:** `%s`\n", d.TargetPlatform)
	fmt.Fprintf(&b, "- **Goal:** %s\n", d.Goal)
	if artifactRelPath != "" {
		fmt.Fprintf(&b, "- **Workspace Evidence:** `%s`\n", artifactRelPath)
	}
	fmt.Fprintf(&b, "\n### Business Summary\n\n%s\n", d.BusinessSummary)

	if len(d.PrerequisiteHints) > 0 {
		b.WriteString("\n### Prerequisite Flow Chain\n\n")
		for _, h := range d.PrerequisiteHints {
			fmt.Fprintf(&b, "- `%s` (`%s`) -> **`%s`** (%s)\n", h.Endpoint, h.Field, h.FeedsInto, h.Note)
		}
	}

	if len(d.Params) > 0 {
		b.WriteString("\n### Parameter Anatomy\n\n")
		b.WriteString("| Location | Name | Category | Suspected Algo | Preview |\n")
		b.WriteString("| --- | --- | --- | --- | --- |\n")
		for _, p := range d.Params {
			algo := p.SuspectedAlgo
			if algo == "" {
				algo = "-"
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | %s | `%s` |\n",
				p.Location, p.Name, p.Category, strings.ReplaceAll(algo, "|", "/"), strings.ReplaceAll(p.SamplePreview, "|", "/"))
		}
	}

	b.WriteString("\n### Response & Success Oracle\n\n")
	fmt.Fprintf(&b, "- **Oracle:** `%s`\n", d.ResponseAnalysis.SuccessOracle)
	if d.ResponseAnalysis.Summary != "" {
		fmt.Fprintf(&b, "- **Summary:** %s\n", d.ResponseAnalysis.Summary)
	}

	if len(d.StaticBlueprint.SearchKeywords) > 0 {
		b.WriteString("\n### Static Search Seeds\n\n")
		fmt.Fprintf(&b, "- **Recommended Module:** `%s`\n", d.StaticBlueprint.RecommendedModule)
		fmt.Fprintf(&b, "- **Keywords:** `%s`\n", strings.Join(d.StaticBlueprint.SearchKeywords, "`, `"))
	}

	if strings.TrimSpace(d.DynamicBlueprint.FridaScriptDraft) != "" {
		b.WriteString("\n### Dynamic Hook Draft\n\n```javascript\n")
		b.WriteString(clipUTF8Bytes(strings.TrimSpace(d.DynamicBlueprint.FridaScriptDraft), 8192))
		b.WriteString("\n```\n")
	}

	if strings.TrimSpace(d.SwarmGoalPrompt) != "" {
		b.WriteString("\n### Swarm Goal Prompt\n\n")
		b.WriteString(d.SwarmGoalPrompt)
		b.WriteString("\n")
	}
	return b.String()
}

func buildBreakthroughBlackboardValue(d *BreakthroughDossier, signNames []string) string {
	var parts []string
	parts = append(parts, fmt.Sprintf("%s %s%s (HTTP %d)", d.Method, d.Host, d.Path, d.Status))
	if len(signNames) > 0 {
		parts = append(parts, "SignParams: "+strings.Join(signNames, ", "))
	}
	if len(d.PrerequisiteHints) > 0 {
		parts = append(parts, fmt.Sprintf("Prereq: %s (%s -> %s)",
			d.PrerequisiteHints[0].Endpoint, d.PrerequisiteHints[0].Field, d.PrerequisiteHints[0].FeedsInto))
	}
	if d.ResponseAnalysis.SuccessOracle != "" {
		parts = append(parts, "Oracle: "+d.ResponseAnalysis.SuccessOracle)
	}
	return clipUTF8Bytes(strings.Join(parts, " | "), 1200)
}

// ==================== Small Utility Helpers ====================

func (a *App) lookupCaseForBreakthrough(caseID string) *notes.Case {
	if a == nil {
		return nil
	}
	notesMgr, err := a.ensureNotesManager()
	if err != nil || notesMgr == nil {
		return nil
	}
	if strings.TrimSpace(caseID) != "" {
		if c, cErr := notesMgr.GetCase(caseID); cErr == nil && c != nil {
			return c
		}
	}
	return notesMgr.GetActiveCase()
}

func (a *App) resolveBreakthroughLocale(raw string) string {
	loc := strings.TrimSpace(raw)
	if loc == "" && a != nil {
		loc = a.GetSetting("locale")
	}
	return ai.NormalizeLocale(loc)
}

func normalizeBreakthroughPlatform(raw string, flow *types.Flow, activeCase *notes.Case) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "android", "apk":
		return "android"
	case "web", "browser", "h5":
		return "web"
	case "ios", "ipa", "iphone":
		return "ios"
	case "miniapp", "miniprogram", "wechat":
		return "miniapp"
	case "desktop", "macos", "windows", "linux", "electron":
		return "desktop"
	}
	if flow != nil {
		ua := strings.ToLower(breakthroughHeaderValue(flow.ReqHeaders, "user-agent"))
		switch {
		case strings.Contains(ua, "micromessenger") && strings.Contains(ua, "miniprogram"):
			return "miniapp"
		case strings.Contains(ua, "android") || strings.Contains(ua, "okhttp") || strings.Contains(ua, "dalvik"):
			return "android"
		case strings.Contains(ua, "iphone") || strings.Contains(ua, "ipad") || strings.Contains(ua, "cfnetwork") || strings.Contains(ua, "darwin"):
			return "ios"
		case strings.Contains(ua, "mozilla/5.0") && (strings.Contains(ua, "chrome/") || strings.Contains(ua, "safari/") || strings.Contains(ua, "firefox/")):
			return "web"
		}
	}
	if activeCase != nil && (activeCase.PackageName != "" || activeCase.TargetAPK != "") {
		return "android"
	}
	return "android"
}

func normalizeBreakthroughMaxCandidates(n int) int {
	if n <= 0 {
		return breakthroughDefaultMaxCands
	}
	if n > breakthroughHardMaxCands {
		return breakthroughHardMaxCands
	}
	return n
}

func normalizeBreakthroughRole(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "primary", "prerequisite", "followup", "telemetry":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "primary"
	}
}

func normalizeBreakthroughParamCategory(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "signature", "dynamic_business", "auth_session", "device_env":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ""
	}
}

func normalizeBreakthroughStaticModule(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "trace", "re-static", "recon":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ""
	}
}

func normalizeBreakthroughDynamicMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "launch_attach", "attach", "rules_js_hook":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ""
	}
}

func normalizeBreakthroughDossierSlices(d *BreakthroughDossier) {
	if d == nil {
		return
	}
	if d.PrerequisiteHints == nil {
		d.PrerequisiteHints = []BreakthroughPrereqHint{}
	}
	if d.Params == nil {
		d.Params = []BreakthroughParam{}
	}
	if d.ResponseAnalysis.KeyFields == nil {
		d.ResponseAnalysis.KeyFields = []BreakthroughResponseField{}
	}
	if d.StaticBlueprint.SearchKeywords == nil {
		d.StaticBlueprint.SearchKeywords = []string{}
	}
	if d.StaticBlueprint.TargetHints == nil {
		d.StaticBlueprint.TargetHints = []string{}
	}
	if d.StaticBlueprint.NativeHints == nil {
		d.StaticBlueprint.NativeHints = []string{}
	}
	if d.DynamicBlueprint.HookTargets == nil {
		d.DynamicBlueprint.HookTargets = []string{}
	}
	if d.DynamicBlueprint.ExpectedLogSignals == nil {
		d.DynamicBlueprint.ExpectedLogSignals = []string{}
	}
}

func breakthroughHostMatches(host, pattern string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.IndexByte(h, ':'); idx > 0 {
		h = h[:idx]
	}
	p := strings.ToLower(strings.TrimSpace(pattern))
	p = strings.TrimPrefix(p, "https://")
	p = strings.TrimPrefix(p, "http://")
	if idx := strings.IndexByte(p, '/'); idx > 0 {
		p = p[:idx]
	}
	if idx := strings.IndexByte(p, ':'); idx > 0 {
		p = p[:idx]
	}
	if h == "" || p == "" {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		suf := strings.TrimPrefix(p, "*.")
		return h == suf || strings.HasSuffix(h, "."+suf)
	}
	return h == p || strings.HasSuffix(h, "."+p) || strings.Contains(h, p)
}

func breakthroughFlowPath(f *types.Flow) string {
	if f == nil {
		return "/"
	}
	if p := strings.TrimSpace(f.Path); p != "" {
		if idx := strings.IndexByte(p, '?'); idx >= 0 {
			p = p[:idx]
		}
		if p != "" {
			return p
		}
	}
	if u, err := url.Parse(f.URL); err == nil && u.Path != "" {
		return u.Path
	}
	return "/"
}

func breakthroughFlowContentType(f *types.Flow) string {
	if f == nil {
		return ""
	}
	if ct := strings.TrimSpace(f.RespBodyType); ct != "" {
		return ct
	}
	return strings.TrimSpace(breakthroughHeaderValue(f.RespHeaders, "content-type"))
}

func breakthroughHeaderValue(headers map[string]string, target string) string {
	for k, v := range headers {
		if strings.EqualFold(strings.TrimSpace(k), target) {
			return v
		}
	}
	return ""
}

func extractQueryParamMap(rawURL string) map[string]string {
	out := make(map[string]string)
	u, err := url.Parse(rawURL)
	if err != nil {
		return out
	}
	for k, vals := range u.Query() {
		if len(vals) > 0 {
			out[k] = vals[0]
		} else {
			out[k] = ""
		}
	}
	return out
}

func extractBodyParamMap(body []byte) map[string]string {
	out := make(map[string]string)
	if len(body) == 0 {
		return out
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return out
	}
	if strings.HasPrefix(trimmed, "{") {
		var obj map[string]any
		if err := json.Unmarshal(body, &obj); err == nil {
			for k, v := range obj {
				out[k] = compactAnyString(v)
			}
			return out
		}
	}
	if strings.Contains(trimmed, "=") && !strings.HasPrefix(trimmed, "<") {
		if vals, err := url.ParseQuery(trimmed); err == nil {
			for k, vs := range vals {
				if k != "" && len(vs) > 0 {
					out[k] = vs[0]
				}
			}
		}
	}
	return out
}

func parseCookieHeader(raw string) map[string]string {
	out := make(map[string]string)
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			continue
		}
		k := strings.TrimSpace(part[:eq])
		v := strings.TrimSpace(part[eq+1:])
		if k != "" {
			out[k] = v
		}
	}
	return out
}

func flattenJSONBody(body []byte, maxDepth, maxFields int) map[string]string {
	if len(body) == 0 {
		return nil
	}
	trimmed := strings.TrimSpace(string(body))
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return nil
	}
	var parsed any
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil
	}
	return flattenJSONAny(parsed, "", maxDepth, maxFields)
}

func flattenJSONAny(val any, prefix string, maxDepth, maxFields int) map[string]string {
	out := make(map[string]string)
	var walk func(v any, pfx string, depth int)
	walk = func(v any, pfx string, depth int) {
		if len(out) >= maxFields || depth > maxDepth {
			return
		}
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if len(out) >= maxFields {
					return
				}
				next := k
				if pfx != "" {
					next = pfx + "." + k
				}
				child := x[k]
				switch c := child.(type) {
				case map[string]any:
					if depth < maxDepth {
						walk(c, next, depth+1)
					} else {
						out[next] = compactAnyString(c)
					}
				case []any:
					if len(c) > 0 && depth < maxDepth {
						if _, isObj := c[0].(map[string]any); isObj {
							walk(c[0], next+"[0]", depth+1)
						} else {
							out[next] = compactAnyString(c[0])
						}
					} else {
						out[next] = "[]"
					}
				default:
					out[next] = compactAnyString(child)
				}
			}
		case []any:
			if len(x) > 0 && depth < maxDepth {
				walk(x[0], pfx+"[0]", depth+1)
			}
		default:
			if pfx != "" {
				out[pfx] = compactAnyString(x)
			}
		}
	}
	walk(val, prefix, 0)
	return out
}

func compactAnyString(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return x
	case float64:
		if x == math.Trunc(x) && math.Abs(x) < 1e15 {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return fmt.Sprintf("%v", x)
		}
		return clipUTF8Bytes(string(b), 120)
	}
}

func collectBreakthroughSignParams(flow *types.Flow, analyses []sign.Analysis) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(name string) {
		n := strings.TrimSpace(name)
		if n == "" || seen[strings.ToLower(n)] {
			return
		}
		seen[strings.ToLower(n)] = true
		out = append(out, n)
	}
	for _, an := range analyses {
		add(an.ParamName)
	}
	for _, n := range agent.DetectSignParams(flow) {
		add(n)
	}
	for _, n := range flow.SignParams {
		add(n)
	}
	for k := range extractQueryParamMap(flow.URL) {
		if btSignatureNameRe.MatchString(k) {
			add(k)
		}
	}
	for k := range flow.ReqHeaders {
		if btSignatureNameRe.MatchString(k) {
			add(k)
		}
	}
	for k := range extractBodyParamMap(flow.ReqBody) {
		if btSignatureNameRe.MatchString(k) {
			add(k)
		}
	}
	sort.Strings(out)
	return out
}

func breakthroughSignParamNames(params []BreakthroughParam) []string {
	var out []string
	for _, p := range params {
		if p.Category == "signature" {
			out = append(out, p.Name)
		}
	}
	return dedupeStrings(out, 12)
}

func extractBreakthroughGoalTokens(goalLower string) []string {
	var tokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tok := cur.String()
			if len(tok) >= 2 && !isGoalStopword(tok) {
				tokens = append(tokens, tok)
			}
			cur.Reset()
		}
	}
	for _, r := range goalLower {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' || r == '/' || r == '.' {
			// Split CJK vs ASCII cleanly.
			if unicode.Is(unicode.Han, r) {
				flush()
				continue
			}
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return dedupeStrings(tokens, 16)
}

func isGoalStopword(tok string) bool {
	switch tok {
	case "the", "and", "for", "with", "from", "that", "this", "find", "get", "api", "request", "flow", "target", "how", "what":
		return true
	default:
		return false
	}
}

func matchBreakthroughIntentClusters(goalLower string) []breakthroughIntentCluster {
	var matched []breakthroughIntentCluster
	for _, cl := range breakthroughIntentClusters {
		for _, trig := range cl.goalTriggers {
			if strings.Contains(goalLower, trig) {
				matched = append(matched, cl)
				break
			}
		}
	}
	return matched
}

func isStaticAssetPath(pathLower, ctLower string) bool {
	for _, ext := range btStaticAssetExts {
		if strings.HasSuffix(pathLower, ext) {
			return true
		}
	}
	if strings.HasPrefix(ctLower, "image/") || strings.HasPrefix(ctLower, "font/") || strings.Contains(ctLower, "text/css") {
		return true
	}
	return false
}

func isTelemetryEndpoint(hostLower, pathLower string) bool {
	combined := hostLower + " " + pathLower
	for _, m := range btTelemetryMarkers {
		if strings.Contains(combined, m) {
			return true
		}
	}
	return false
}

func isJSONFlow(ctLower string, body []byte) bool {
	if strings.Contains(ctLower, "json") || strings.Contains(ctLower, "javascript") {
		return true
	}
	trimmed := strings.TrimSpace(string(body))
	return strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")
}

func isStrongTargetPayload(pathLower string, respKeys []string, clusters []breakthroughIntentCluster) bool {
	if strings.Contains(pathLower, "/url") || strings.Contains(pathLower, "play") ||
		strings.Contains(pathLower, "checkout") || strings.Contains(pathLower, "login") {
		return true
	}
	for _, cl := range clusters {
		if countSliceTokenMatches(respKeys, cl.respTokens) >= 2 {
			return true
		}
	}
	return false
}

func normalizePathForCluster(pathLower string) string {
	segs := strings.Split(pathLower, "/")
	for i, s := range segs {
		if len(s) >= 6 && (btDigitsRe.MatchString(s) || (len(s) >= 16 && btHexRe.MatchString(s))) {
			segs[i] = ":id"
		}
	}
	return strings.Join(segs, "/")
}

func normalizeScoreToConfidence(score, topScore float64, idx int, role string) int {
	if role == "telemetry" {
		return clampInt(int(math.Round(math.Max(12, math.Min(45, score)))), 10, 45)
	}
	ratio := score / topScore
	conf := int(math.Round(35 + ratio*60))
	if idx == 0 && conf < 72 {
		conf = 78
	}
	return clampInt(conf, 15, 98)
}

func buildDeterministicCandidateReason(it btScoredFlow, role, locale string) string {
	isZH := strings.HasPrefix(strings.ToLower(locale), "zh")
	var parts []string
	if it.prereqBoostFor != "" {
		if isZH {
			parts = append(parts, fmt.Sprintf("响应字段直接供给主接口参数 %s", it.prereqBoostFor))
		} else {
			parts = append(parts, fmt.Sprintf("response directly feeds primary request parameter %q", it.prereqBoostFor))
		}
	}
	if len(it.signParams) > 0 {
		if isZH {
			parts = append(parts, "携带签名/关键参数("+strings.Join(clipStringSlice(it.signParams, 3), ",")+")")
		} else {
			parts = append(parts, "carries sign/replay params ("+strings.Join(clipStringSlice(it.signParams, 3), ",")+")")
		}
	}
	if it.isJSONAPI && it.flow.Status >= 200 && it.flow.Status < 300 {
		if isZH {
			parts = append(parts, fmt.Sprintf("HTTP %d JSON 业务接口", it.flow.Status))
		} else {
			parts = append(parts, fmt.Sprintf("HTTP %d JSON API", it.flow.Status))
		}
	}
	if len(parts) == 0 {
		if isZH {
			return fmt.Sprintf("角色 %s：路径与目标语义匹配（HTTP %d）。", role, it.flow.Status)
		}
		return fmt.Sprintf("Role %s: endpoint matches goal intent signals (HTTP %d).", role, it.flow.Status)
	}
	sep := "; "
	if isZH {
		sep = "；"
	}
	return strings.Join(parts, sep)
}

func breakthroughEmptySummary(locale, goal string) string {
	if strings.HasPrefix(strings.ToLower(locale), "zh") {
		return fmt.Sprintf("当前未找到匹配目标「%s」的抓包流量，请先开启代理抓包或放宽域名过滤。", clipUTF8Bytes(goal, 60))
	}
	return fmt.Sprintf("No captured flows found for goal %q. Capture traffic first or widen domain filters.", clipUTF8Bytes(goal, 60))
}

func redactBreakthroughText(s string, redact bool, profileSecrets []string) string {
	out := s
	if redact {
		out, _ = ai.RedactSecrets(out)
	}
	if len(profileSecrets) > 0 {
		out = ai.RedactLiteralSecrets(out, profileSecrets...)
	}
	return out
}

func decodeBreakthroughJSON(raw string, dst any) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if err := json.Unmarshal([]byte(s), dst); err == nil {
		return true
	}
	if m := reFridaFencedAnyBlock.FindStringSubmatch(s); len(m) >= 2 {
		if err := json.Unmarshal([]byte(strings.TrimSpace(m[1])), dst); err == nil {
			return true
		}
	}
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start >= 0 && end > start {
		if err := json.Unmarshal([]byte(s[start:end+1]), dst); err == nil {
			return true
		}
	}
	return false
}

func formatSafeParamPreview(category, nameLower, val string) string {
	if val == "" {
		return ""
	}
	clipped := clipUTF8Bytes(val, 64)
	if category == "auth_session" || strings.Contains(nameLower, "secret") || strings.Contains(nameLower, "password") {
		if len(clipped) > 12 {
			return clipped[:4] + "…" + clipped[len(clipped)-4:]
		}
		return "****"
	}
	redacted, _ := ai.RedactSecrets(clipped)
	return redacted
}

func inferSignatureAlgoHint(nameLower, val string) string {
	if isTimestampParamName(nameLower) {
		if len(val) == 13 && btDigitsRe.MatchString(val) {
			return "Unix Timestamp (ms)"
		}
		if len(val) == 10 && btDigitsRe.MatchString(val) {
			return "Unix Timestamp (s)"
		}
		return "Timestamp"
	}
	if strings.Contains(nameLower, "nonce") {
		return "Random Nonce"
	}
	return inferValueEncodingHint(val)
}

func inferValueEncodingHint(val string) string {
	n := len(val)
	if n == 0 {
		return ""
	}
	if btHexRe.MatchString(val) {
		switch n {
		case 32:
			return "MD5 / HMAC-MD5 (32-hex)"
		case 40:
			return "SHA1 / HMAC-SHA1 (40-hex)"
		case 64:
			return "SHA256 / HMAC-SHA256 (64-hex)"
		case 128:
			return "SHA512 (128-hex)"
		default:
			if n >= 16 {
				return fmt.Sprintf("Hex digest (%d chars)", n)
			}
		}
	}
	if n >= 24 && strings.ContainsAny(val, "+/=") {
		return fmt.Sprintf("Base64 encoded (%d chars)", n)
	}
	return ""
}

func formatLenEnc(val string) string {
	if val == "" {
		return "empty"
	}
	if btHexRe.MatchString(val) {
		return fmt.Sprintf("%d-char hex", len(val))
	}
	if btDigitsRe.MatchString(val) {
		return fmt.Sprintf("%d-digit numeric", len(val))
	}
	return fmt.Sprintf("%d chars", len(val))
}

func isTimestampParamName(low string) bool {
	return low == "ts" || low == "_t" || low == "timestamp" || low == "time_stamp" ||
		low == "clienttime" || low == "client_time" || low == "req_time" || low == "x-t" || low == "x-khronos"
}

func prioritizeResponseKeys(flat map[string]string) []string {
	keys := sortedMapKeys(flat)
	sort.SliceStable(keys, func(i, j int) bool {
		pi := responseKeyPriority(keys[i])
		pj := responseKeyPriority(keys[j])
		if pi != pj {
			return pi > pj
		}
		return keys[i] < keys[j]
	})
	return keys
}

func responseKeyPriority(path string) int {
	leaf := strings.ToLower(lastJSONPathSegment(path))
	switch {
	case leaf == "status" || leaf == "code":
		return 110
	case isStatusCodeField(leaf):
		return 100
	case leaf == "url" || leaf == "play_url" || leaf == "stream_url" || leaf == "download_url" || leaf == "pay_url" || leaf == "access_token" || leaf == "token":
		return 95
	case isPrimaryPayloadField(leaf):
		return 85
	case leaf == "msg" || leaf == "message" || leaf == "error" || leaf == "errmsg":
		return 80
	case strings.Contains(leaf, "hash") || strings.Contains(leaf, "id") || strings.Contains(leaf, "bitrate") || strings.Contains(leaf, "size"):
		return 65
	default:
		return 30
	}
}

func isStatusCodeField(leaf string) bool {
	switch leaf {
	case "status", "code", "err_code", "errcode", "ret", "errno", "success", "ok":
		return true
	default:
		return false
	}
}

func isPrimaryPayloadField(leaf string) bool {
	switch leaf {
	case "url", "play_url", "backup_url", "download_url", "stream_url", "token", "access_token", "order_id", "order_no", "pay_url", "hash", "data", "items", "list", "result":
		return true
	default:
		return false
	}
}

func inferResponseFieldMeaning(path, val string) string {
	leaf := strings.ToLower(lastJSONPathSegment(path))
	switch {
	case isStatusCodeField(leaf):
		return "Business status / error code indicator"
	case strings.Contains(leaf, "url"):
		return "Target media or resource URL"
	case strings.Contains(leaf, "token") || strings.Contains(leaf, "jwt"):
		return "Session or authorization token"
	case strings.Contains(leaf, "hash"):
		return "Content or media resource hash identifier"
	case strings.Contains(leaf, "msg") || strings.Contains(leaf, "err"):
		return "Server status message"
	case strings.Contains(leaf, "bitrate") || strings.Contains(leaf, "size") || strings.Contains(leaf, "ext"):
		return "Media format / quality metadata"
	case strings.Contains(leaf, "id"):
		return "Entity identifier"
	default:
		if strings.HasPrefix(val, "http://") || strings.HasPrefix(val, "https://") {
			return "URL reference"
		}
		return "Business response field"
	}
}

func formatOracleEquality(expr, val string) string {
	if val == "true" || val == "false" || btDigitsRe.MatchString(val) {
		return fmt.Sprintf("%s == %s", expr, val)
	}
	return fmt.Sprintf("%s == %q", expr, val)
}

func lastJSONPathSegment(p string) string {
	if idx := strings.LastIndexByte(p, '.'); idx >= 0 {
		p = p[idx+1:]
	}
	if idx := strings.IndexByte(p, '['); idx >= 0 {
		p = p[:idx]
	}
	return p
}

func extractRootDomain(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.IndexByte(h, ':'); idx > 0 {
		h = h[:idx]
	}
	parts := strings.Split(h, ".")
	if len(parts) < 2 {
		return h
	}
	return parts[len(parts)-2] + "." + parts[len(parts)-1]
}

func sortedMapKeys[V any](m map[string]V) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func countSubstrMatches(s string, needles []string) int {
	n := 0
	for _, needle := range needles {
		if needle != "" && strings.Contains(s, needle) {
			n++
		}
	}
	return n
}

func countSliceTokenMatches(items, needles []string) int {
	n := 0
	for _, it := range items {
		low := strings.ToLower(it)
		for _, needle := range needles {
			if needle != "" && (low == needle || strings.Contains(low, needle)) {
				n++
				break
			}
		}
	}
	return n
}

func hasAnySubstr(s string, needles []string) bool {
	for _, needle := range needles {
		if needle != "" && strings.Contains(s, needle) {
			return true
		}
	}
	return false
}

func dedupeStrings(in []string, maxLen int) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		clean := strings.TrimSpace(s)
		if clean == "" {
			continue
		}
		key := strings.ToLower(clean)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, clean)
		if maxLen > 0 && len(out) >= maxLen {
			break
		}
	}
	return out
}

func cleanStringSlice(in, profileSecrets []string, maxLen int) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		c := strings.TrimSpace(ai.RedactLiteralSecrets(s, profileSecrets...))
		if c != "" {
			out = append(out, c)
		}
		if maxLen > 0 && len(out) >= maxLen {
			break
		}
	}
	return dedupeStrings(out, maxLen)
}

func clipStringSlice(in []string, maxLen int) []string {
	if len(in) <= maxLen {
		return in
	}
	return in[:maxLen]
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

func looksLikeValidHookScript(s string) bool {
	if len(s) < 24 {
		return false
	}
	return strings.Contains(s, "Java.perform") ||
		strings.Contains(s, "Interceptor.attach") ||
		strings.Contains(s, "ObjC.available") ||
		strings.Contains(s, "Module.findExportByName")
}

func looksLikeValidWebSnippet(s string) bool {
	if len(s) < 24 {
		return false
	}
	return strings.Contains(s, "fetch") ||
		strings.Contains(s, "XMLHttpRequest") ||
		strings.Contains(s, "wx.request")
}
