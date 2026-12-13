package wailsgui

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/intel"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/types"
)

// ==================== External Intelligence & One-Shot Reverse RPCs ====================

func (a *App) ensureIntelClient() *intel.Client {
	a.mu.Lock()
	c := a.intelClient
	if c == nil {
		c = intel.NewClient()
		a.intelClient = c
	}
	a.mu.Unlock()
	return c
}

// SetIntelClient replaces the App's external intelligence client (and propagates
// it to the AI Manager's SwarmRunner when initialized). Primarily used in offline tests.
func (a *App) SetIntelClient(c *intel.Client) {
	if c == nil {
		c = intel.NewClient()
	}
	a.mu.Lock()
	a.intelClient = c
	mgr := a.aiMgr
	a.mu.Unlock()
	if mgr != nil {
		mgr.SetIntelClient(c)
	}
}

// SearchExternalIntel queries public RE intelligence sources (GitHub, arXiv,
// Frida CodeShare, community technical writeups) concurrently with bounded TTL caching.
func (a *App) SearchExternalIntel(req intel.SearchRequest) (*intel.SearchResponse, error) {
	return a.ensureIntelClient().Search(a.appBaseContext(), req)
}

// FetchExternalIntelDoc fetches and extracts bounded plain text (<=256 KiB) from
// an external HTTPS documentation, GitHub README, or arXiv abstract URL with strict SSRF protection.
func (a *App) FetchExternalIntelDoc(rawURL string) (*intel.FetchDocResponse, error) {
	return a.ensureIntelClient().FetchSafeDocument(a.appBaseContext(), rawURL)
}

func detectAllowedLocalImageMIME(data []byte, filePath string) (string, error) {
	ext := strings.ToLower(strings.TrimSpace(filepath.Ext(filePath)))
	switch ext {
	case ".svg", ".bmp", ".ico", ".tif", ".tiff", ".heic", ".avif", ".pdf", ".txt", ".html", ".htm", ".xml", ".json":
		return "", fmt.Errorf("unsupported image extension %q (allowed: png, jpg, jpeg, webp, gif)", ext)
	}

	detected := strings.ToLower(strings.TrimSpace(http.DetectContentType(data)))
	if semi := strings.IndexByte(detected, ';'); semi >= 0 {
		detected = strings.TrimSpace(detected[:semi])
	}
	if detected == "application/octet-stream" || detected == "" {
		switch {
		case len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}):
			detected = "image/png"
		case len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff:
			detected = "image/jpeg"
		case len(data) >= 6 && (bytes.HasPrefix(data, []byte("GIF87a")) || bytes.HasPrefix(data, []byte("GIF89a"))):
			detected = "image/gif"
		case len(data) >= 12 && bytes.Equal(data[:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")):
			detected = "image/webp"
		}
	}

	switch detected {
	case "image/png", "image/jpeg", "image/webp", "image/gif":
		return detected, nil
	default:
		return "", fmt.Errorf("unsupported image format %q (allowed: image/png, image/jpeg, image/webp, image/gif)", detected)
	}
}

// ReadLocalImageBase64 reads a local PNG/JPEG/WebP/GIF screenshot (<= 4 MiB)
// and returns its normalized base64 payload and metadata for One-Shot multimodal context.
func (a *App) ReadLocalImageBase64(path string) (map[string]any, error) {
	raw := strings.TrimSpace(path)
	if raw == "" {
		return nil, errors.New("image file path is required")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return nil, errors.New("image file path contains invalid control characters")
		}
	}

	clean := filepath.Clean(expandLeadingTilde(raw))
	fi, err := os.Stat(clean)
	if err != nil {
		return nil, fmt.Errorf("image file not found: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("image path %q must be a regular file", clean)
	}
	if fi.Size() <= 0 {
		return nil, errors.New("image file is empty")
	}
	if fi.Size() > ai.MaxImageAttachmentBytes {
		return nil, fmt.Errorf("image file size %d exceeds maximum %d bytes (4 MiB)", fi.Size(), ai.MaxImageAttachmentBytes)
	}

	f, err := os.Open(clean)
	if err != nil {
		return nil, fmt.Errorf("open image file: %w", err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, ai.MaxImageAttachmentBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read image file: %w", err)
	}
	if len(data) == 0 {
		return nil, errors.New("image file is empty")
	}
	if int64(len(data)) > ai.MaxImageAttachmentBytes {
		return nil, fmt.Errorf("image file size exceeds maximum %d bytes (4 MiB)", ai.MaxImageAttachmentBytes)
	}

	mimeType, err := detectAllowedLocalImageMIME(data, clean)
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"name":        filepath.Base(clean),
		"mime_type":   mimeType,
		"data_base64": base64.StdEncoding.EncodeToString(data),
		"size_bytes":  int64(len(data)),
		"path":        clean,
	}, nil
}

// StartOneShotReverse launches a One-Shot Pure-Static + Verification Reverse
// campaign (Community Intel -> Pure Static Analysis -> Clean-Room Verification
// Tests -> Deployable Packaging, with optional dynamic debugger opt-in).
func (a *App) StartOneShotReverse(req ai.OneShotReverseRequest) (*ai.SwarmSession, error) {
	goal := strings.TrimSpace(req.Goal)
	if goal == "" {
		return nil, errors.New("goal is required")
	}

	sanitizedImages, err := ai.SanitizeImageAttachments(req.ContextImages)
	if err != nil {
		return nil, fmt.Errorf("invalid context_images: %w", err)
	}

	caseID := strings.TrimSpace(req.CaseID)
	caseName := strings.TrimSpace(req.CaseName)
	targetAPK := strings.TrimSpace(req.TargetAPK)
	packageName := strings.TrimSpace(req.PackageName)
	targetSO := strings.TrimSpace(req.TargetSO)

	// Non-fatally enrich package/SO hints when an APK file path is provided.
	if targetAPK != "" && (packageName == "" || targetSO == "") {
		if info, err := notes.InspectAPKQuick(targetAPK); err == nil && info != nil {
			if packageName == "" {
				packageName = strings.TrimSpace(info.PackageName)
			}
			if targetSO == "" {
				targetSO = strings.TrimSpace(info.SuggestedSO)
			}
		}
	}

	// Resolve active case or create a clean "One-Shot: <short goal>" case when CaseID is omitted.
	if notesMgr, err := a.ensureNotesManager(); err == nil && notesMgr != nil {
		if caseID == "" {
			if active := notesMgr.GetActiveCase(); active != nil && strings.TrimSpace(active.ID) != "" {
				caseID = strings.TrimSpace(active.ID)
				if caseName == "" {
					caseName = strings.TrimSpace(active.Name)
				}
			} else {
				createdName := formatOneShotCaseName(caseName, goal)
				created, cErr := notesMgr.UpsertCase(notes.UpsertCaseRequest{
					Name:        createdName,
					Description: "One-Shot Pure-Static + Verification Reverse campaign",
					TargetAPK:   targetAPK,
					PackageName: packageName,
					TargetSO:    targetSO,
				})
				if cErr == nil && created != nil && strings.TrimSpace(created.ID) != "" {
					caseID = strings.TrimSpace(created.ID)
					caseName = strings.TrimSpace(created.Name)
					_ = notesMgr.SetActiveCase(caseID)
				}
			}
		} else if existingCase, gErr := notesMgr.GetCase(caseID); gErr == nil && existingCase != nil {
			if caseName == "" {
				caseName = strings.TrimSpace(existingCase.Name)
			}
			// Bind newly supplied APK/Package/SO onto the case when missing.
			needsUpdate := (targetAPK != "" && strings.TrimSpace(existingCase.TargetAPK) == "") ||
				(packageName != "" && strings.TrimSpace(existingCase.PackageName) == "") ||
				(targetSO != "" && strings.TrimSpace(existingCase.TargetSO) == "")
			if needsUpdate {
				upd := notes.UpsertCaseRequest{
					ID:          existingCase.ID,
					Name:        existingCase.Name,
					Description: existingCase.Description,
					TargetAPK:   firstNonEmpty(existingCase.TargetAPK, targetAPK),
					PackageName: firstNonEmpty(existingCase.PackageName, packageName),
					TargetSO:    firstNonEmpty(existingCase.TargetSO, targetSO),
				}
				_, _ = notesMgr.UpsertCase(upd)
			}
		}
	}
	if caseID == "" {
		caseID = a.resolveAgentCaseID("")
	}

	// Optional bound HTTP flow context summary (redacted & bounded).
	var ctxParts []string
	if flowID := strings.TrimSpace(req.FlowID); flowID != "" && a.store != nil {
		if flow, fErr := a.store.GetFlow(flowID); fErr == nil && flow != nil {
			if summary := formatOneShotFlowContext(flow); summary != "" {
				ctxParts = append(ctxParts, summary)
			}
		}
	}

	roles := ai.DefaultOneShotRoles(req.IncludeDynamic)

	var policy *ai.SwarmIntelPolicy
	if req.IntelPolicy != nil {
		policy = req.IntelPolicy.Clone().Normalize()
	} else {
		policy = ai.DefaultOneShotIntelPolicy()
	}

	var curatedCtx *ai.SwarmCuratedContext
	if len(req.SelectedIntel) > 0 {
		selected := make([]intel.IntelItem, len(req.SelectedIntel))
		for i, it := range req.SelectedIntel {
			selected[i] = it.Clone()
		}
		curatedCtx = &ai.SwarmCuratedContext{
			SourceRole:    "external_intel",
			SourcePhase:   0,
			SelectedIntel: selected,
			TargetRoles:   append([]string(nil), roles...),
		}
	}

	swarmReq := ai.SwarmRunRequest{
		CaseID:             caseID,
		CaseName:           caseName,
		Goal:               goal,
		ExecutionMode:      ai.SwarmExecOneShot,
		IntelPolicy:        policy,
		CuratedContext:     curatedCtx,
		ContextImages:      sanitizedImages,
		Roles:              roles,
		RoleModels:         req.RoleModels,
		SkillIDs:           req.SkillIDs,
		TargetAPK:          targetAPK,
		PackageName:        packageName,
		TargetSO:           targetSO,
		DeviceSerial:       strings.TrimSpace(req.DeviceSerial),
		CaseContextSummary: strings.Join(ctxParts, "\n\n"),
		Locale:             strings.TrimSpace(req.Locale),
	}

	return a.StartAISwarm(swarmReq)
}

func formatOneShotCaseName(explicitName, goal string) string {
	if trimmed := strings.TrimSpace(explicitName); trimmed != "" {
		return trimmed
	}
	line := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(goal), "\r", " "), "\n", " ")
	fields := strings.Fields(line)
	short := strings.Join(fields, " ")
	if utf8.RuneCountInString(short) > 48 {
		count := 0
		for idx := range short {
			if count == 48 {
				short = short[:idx] + "..."
				break
			}
			count++
		}
	}
	if short == "" {
		return "One-Shot Reverse"
	}
	return "One-Shot: " + short
}

func formatOneShotFlowContext(flow *types.Flow) string {
	if flow == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("## Bound Captured HTTP Flow Context\n")
	fmt.Fprintf(&b, "- Flow ID: %s\n", strings.TrimSpace(flow.ID))
	fmt.Fprintf(&b, "- Endpoint: %s %s (HTTP %d)\n", strings.TrimSpace(flow.Method), strings.TrimSpace(flow.URL), flow.Status)
	if len(flow.SignParams) > 0 {
		fmt.Fprintf(&b, "- Suspected Signature Params: %s\n", strings.Join(flow.SignParams, ", "))
	}
	if len(flow.ReqHeaders) > 0 {
		keys := make([]string, 0, len(flow.ReqHeaders))
		for k := range flow.ReqHeaders {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString("- Request Headers:\n")
		limit := len(keys)
		if limit > 16 {
			limit = 16
		}
		for _, k := range keys[:limit] {
			val := flow.ReqHeaders[k]
			if isProbeSensitiveHeader(k) {
				val = "[REDACTED]"
			} else {
				val, _ = ai.RedactSecrets(val)
			}
			fmt.Fprintf(&b, "  - %s: %s\n", k, val)
		}
	}
	if len(flow.ReqBody) > 0 {
		bodyPreview := string(flow.ReqBody)
		if len(bodyPreview) > 1024 {
			bodyPreview = bodyPreview[:1024] + "..."
		}
		bodyPreview, _ = ai.RedactSecrets(bodyPreview)
		fmt.Fprintf(&b, "- Request Body Preview:\n%s\n", bodyPreview)
	}
	return strings.TrimSpace(b.String())
}
