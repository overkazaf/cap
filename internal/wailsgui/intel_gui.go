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
	"github.com/overkazaf/cap/internal/desktop"
	"github.com/overkazaf/cap/internal/intel"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/pkgvault"
	"github.com/overkazaf/cap/internal/repro"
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
	targetPlatform := strings.ToLower(strings.TrimSpace(req.TargetPlatform))
	packageID := strings.TrimSpace(req.PackageID)
	targetPath := strings.TrimSpace(req.TargetPath)
	targetAPK := strings.TrimSpace(req.TargetAPK)
	packageName := strings.TrimSpace(req.PackageName)
	targetSO := strings.TrimSpace(req.TargetSO)

	// Snapshot the previously bound case metadata before unbinding or creating a fresh case
	// so stale paths/packages are never carried forward into unrelated tasks.
	var staleCaseName, staleTargetAPK, stalePackageName, staleTargetSO string
	if req.UnbindStaleTarget || req.CreateFreshCase {
		if oldCase := a.lookupCurrentBoundCase(caseID); oldCase != nil {
			staleCaseName = strings.TrimSpace(oldCase.Name)
			staleTargetAPK = strings.TrimSpace(oldCase.TargetAPK)
			stalePackageName = strings.TrimSpace(oldCase.PackageName)
			staleTargetSO = strings.TrimSpace(oldCase.TargetSO)
		}
	}

	var vaultItem *pkgvault.PackageItem
	if packageID != "" {
		if pkgVaultMgr, pvErr := a.ensurePkgVault(); pvErr == nil && pkgVaultMgr != nil {
			if item, getErr := pkgVaultMgr.Get(packageID); getErr == nil && item != nil {
				vaultItem = item
				if targetPath == "" {
					targetPath = strings.TrimSpace(item.FilePath)
				}
				if targetPlatform == "" {
					targetPlatform = strings.ToLower(strings.TrimSpace(item.Platform))
				}
				if packageName == "" {
					packageName = firstNonEmpty(strings.TrimSpace(item.PackageName), strings.TrimSpace(item.Name))
				}
				if targetAPK == "" && isAndroidPackageExt(targetPath) {
					targetAPK = targetPath
				}
			}
		}
	}

	if req.UnbindStaleTarget {
		// Drop stale/missing paths and vault bindings unless the caller supplied a brand-new verified on-disk file.
		if vaultItem != nil {
			if !isVerifiedReplacementPath(vaultItem.FilePath, staleTargetAPK) {
				vaultItem = nil
				packageID = ""
				targetPath = ""
				targetAPK = ""
			}
		} else {
			packageID = ""
			if targetPath != "" && !isVerifiedReplacementPath(targetPath, staleTargetAPK) {
				targetPath = ""
			}
			if targetAPK != "" && !isVerifiedReplacementPath(targetAPK, staleTargetAPK) {
				targetAPK = ""
			}
		}
		if targetPath == "" && targetAPK == "" && vaultItem == nil {
			if strings.EqualFold(caseName, staleCaseName) {
				caseName = ""
			}
			if strings.EqualFold(packageName, stalePackageName) {
				packageName = ""
			}
			if strings.EqualFold(targetSO, staleTargetSO) {
				targetSO = ""
			}
		}
	}

	if targetAPK == "" && targetPath != "" && isAndroidPackageExt(targetPath) && (targetPlatform == "" || targetPlatform == "android") {
		targetAPK = targetPath
	}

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

	// Resolve active case, or create an isolated fresh case when CreateFreshCase is requested.
	if req.CreateFreshCase {
		created, cErr := a.createFreshCaseForLaunch(
			req.FreshCaseName,
			caseName,
			goal,
			targetAPK,
			packageName,
			targetSO,
			"One-Shot Pure-Static + Verification Reverse campaign",
		)
		if cErr != nil {
			return nil, fmt.Errorf("create fresh case: %w", cErr)
		}
		caseID = strings.TrimSpace(created.ID)
		caseName = strings.TrimSpace(created.Name)
	} else if !req.UnbindStaleTarget {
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
	}
	if caseID == "" {
		caseID = a.resolveAgentCaseID("")
	}

	// Build structured turn-1 context: bound non-Android target static analysis + optional HTTP flow.
	var ctxParts []string
	if targetSummary := formatOneShotTargetContext(targetPlatform, packageID, targetPath, vaultItem); targetSummary != "" {
		ctxParts = append(ctxParts, targetSummary)
	}
	if !req.UnbindStaleTarget && !req.CreateFreshCase {
		if flowID := strings.TrimSpace(req.FlowID); flowID != "" && a.store != nil {
			if flow, fErr := a.store.GetFlow(flowID); fErr == nil && flow != nil {
				if summary := formatOneShotFlowContext(flow); summary != "" {
					ctxParts = append(ctxParts, summary)
				}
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

	// If CreateFreshCase already isolated the new case with its clean target, StartAISwarm
	// should not re-unbind or create a second case. When UnbindStaleTarget is used on an
	// existing case without CreateFreshCase, forward UnbindStaleTarget so hydrateSwarmRequest
	// skips inheriting the stale case's target metadata and context summary.
	forwardUnbind := req.UnbindStaleTarget && !req.CreateFreshCase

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
		UnbindStaleTarget:  forwardUnbind,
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

func isAndroidPackageExt(path string) bool {
	switch strings.ToLower(strings.TrimSpace(filepath.Ext(path))) {
	case ".apk", ".xapk", ".apks":
		return true
	default:
		return false
	}
}

func boundedStringList(items []string, maxItems int) []string {
	if len(items) == 0 || maxItems <= 0 {
		return nil
	}
	seen := make(map[string]struct{}, min(len(items), maxItems))
	out := make([]string, 0, min(len(items), maxItems))
	for _, raw := range items {
		val := strings.TrimSpace(raw)
		if val == "" {
			continue
		}
		if _, dup := seen[val]; dup {
			continue
		}
		seen[val] = struct{}{}
		out = append(out, val)
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

func prioritizeArchivePaths(paths []string, maxItems int) []string {
	if len(paths) == 0 || maxItems <= 0 {
		return nil
	}
	scorePath := func(p string) int {
		low := strings.ToLower(p)
		score := 0
		for _, kw := range []string{"sign", "crypto", "auth", "api", "client", "market", "news", "quote", "request", "http", "preload", "app-service", "app-config", "package.json", "main"} {
			if strings.Contains(low, kw) {
				score += 10
			}
		}
		switch strings.ToLower(filepath.Ext(low)) {
		case ".js", ".mjs", ".cjs", ".ts", ".json":
			score += 5
		}
		if strings.Contains(low, "node_modules/") {
			score -= 8
		}
		return score
	}
	ranked := make([]string, len(paths))
	copy(ranked, paths)
	sort.SliceStable(ranked, func(i, j int) bool {
		si, sj := scorePath(ranked[i]), scorePath(ranked[j])
		if si != sj {
			return si > sj
		}
		return ranked[i] < ranked[j]
	})
	return boundedStringList(ranked, maxItems)
}

func formatOneShotTargetContext(targetPlatform, packageID, targetPath string, vaultItem *pkgvault.PackageItem) string {
	plat := strings.ToLower(strings.TrimSpace(targetPlatform))
	pkgID := strings.TrimSpace(packageID)
	cleanPath := strings.TrimSpace(targetPath)
	if cleanPath != "" {
		cleanPath = filepath.Clean(cleanPath)
	}
	ext := strings.ToLower(strings.TrimSpace(filepath.Ext(cleanPath)))

	// Android APKs already flow through TargetAPK/PackageName/TargetSO unless a non-Android
	// target path or explicit non-Android platform was bound.
	if cleanPath != "" && isAndroidPackageExt(cleanPath) && (plat == "" || plat == pkgvault.PlatformAndroid) {
		return ""
	}
	if plat == "" && pkgID == "" && cleanPath == "" && vaultItem == nil {
		return ""
	}
	if plat == pkgvault.PlatformAndroid && cleanPath == "" && vaultItem == nil {
		return ""
	}

	if plat == "" && vaultItem != nil {
		plat = strings.ToLower(strings.TrimSpace(vaultItem.Platform))
	}
	if plat == "" {
		switch ext {
		case ".exe", ".dll", ".sys", ".ocx", ".app", ".asar", ".dylib":
			plat = pkgvault.PlatformDesktop
		case ".ipa":
			plat = pkgvault.PlatformIOS
		case ".wxapkg":
			plat = pkgvault.PlatformMiniApp
		case ".har", ".js", ".mjs", ".wasm":
			plat = pkgvault.PlatformWeb
		}
	}

	var b strings.Builder
	b.WriteString("## Bound Multi-Platform Target Context\n")
	if plat != "" {
		fmt.Fprintf(&b, "- Target Platform: %s\n", plat)
	}
	if pkgID != "" {
		fmt.Fprintf(&b, "- Package Vault ID: %s\n", pkgID)
	}
	if cleanPath != "" {
		fmt.Fprintf(&b, "- Target Path: %s\n", cleanPath)
		fmt.Fprintf(&b, "- Artifact File: %s\n", filepath.Base(cleanPath))
	}
	if vaultItem != nil {
		if name := strings.TrimSpace(vaultItem.Name); name != "" {
			fmt.Fprintf(&b, "- Package Name: %s\n", name)
		}
		if format := strings.TrimSpace(vaultItem.Format); format != "" {
			fmt.Fprintf(&b, "- Artifact Format: %s\n", format)
		}
		if ver := strings.TrimSpace(vaultItem.VersionName); ver != "" {
			fmt.Fprintf(&b, "- Version: %s\n", ver)
		}
		if sha := strings.TrimSpace(vaultItem.SHA256); sha != "" {
			if len(sha) > 16 {
				sha = sha[:16] + "..."
			}
			fmt.Fprintf(&b, "- SHA-256: %s\n", sha)
		}
		if len(vaultItem.PackerHints) > 0 {
			fmt.Fprintf(&b, "- Vault Packer Hints: %s\n", strings.Join(boundedStringList(vaultItem.PackerHints, 8), ", "))
		}
	}

	// Automatic pure-Go static inspection for non-Android targets so Turn 1 has immediate facts.
	if cleanPath != "" {
		if st, statErr := os.Stat(cleanPath); statErr == nil {
			switch {
			case ext == ".exe" || ext == ".dll" || ext == ".sys" || ext == ".ocx":
				if rep, err := desktop.AnalyzePE(cleanPath); err == nil && rep != nil {
					writeOneShotPESummary(&b, rep, cleanPath)
				}
			case ext == ".app" || (st.IsDir() && strings.HasSuffix(strings.ToLower(cleanPath), ".app")):
				if rep, err := desktop.AnalyzeMacApp(cleanPath); err == nil && rep != nil {
					writeOneShotMacAppSummary(&b, rep)
				}
			case ext == ".asar":
				if entries, err := desktop.ListASARFiles(cleanPath); err == nil && len(entries) > 0 {
					writeOneShotASARSummary(&b, entries)
				}
			case ext == ".ipa":
				if rep, err := repro.AnalyzeIOSBinary(cleanPath); err == nil && rep != nil {
					writeOneShotIOSSummary(&b, rep)
				}
			case ext == ".wxapkg":
				if entries, err := pkgvault.ListWxapkgFiles(cleanPath); err == nil && len(entries) > 0 {
					writeOneShotWxapkgSummary(&b, entries)
				}
			case (plat == pkgvault.PlatformDesktop || plat == "macos") && st.Mode().IsRegular():
				if rep, err := desktop.AnalyzeMacApp(cleanPath); err == nil && rep != nil {
					writeOneShotMacAppSummary(&b, rep)
				}
			}
		}
	}

	out := strings.TrimSpace(b.String())
	out, _ = ai.RedactSecrets(out)
	const maxRunes = 4096
	if utf8.RuneCountInString(out) > maxRunes {
		count := 0
		for idx := range out {
			if count == maxRunes {
				out = out[:idx] + "\n... [target context truncated]"
				break
			}
			count++
		}
	}
	return out
}

func writeOneShotPESummary(b *strings.Builder, rep *desktop.PEAnalysisReport, exePath string) {
	b.WriteString("### Static PE32/PE32+ Inspection\n")
	kind := "EXE"
	if rep.IsDLL {
		kind = "DLL"
	}
	fmt.Fprintf(b, "- Binary: %s (%s, 64bit=%t, Subsystem=%s, EntryPoint=%s)\n",
		rep.Arch, kind, rep.Is64Bit, firstNonEmpty(rep.Subsystem, "unknown"), firstNonEmpty(rep.EntryPoint, "n/a"))
	var mitFlags []string
	if rep.Mitigations.ASLR {
		mitFlags = append(mitFlags, "ASLR")
	}
	if rep.Mitigations.HighEntropyVA {
		mitFlags = append(mitFlags, "HighEntropyVA")
	}
	if rep.Mitigations.DEPNX {
		mitFlags = append(mitFlags, "DEP/NX")
	}
	if rep.Mitigations.CFG {
		mitFlags = append(mitFlags, "CFG")
	}
	if rep.Mitigations.NoSEH {
		mitFlags = append(mitFlags, "NoSEH")
	}
	if rep.Mitigations.AuthenticodePresent {
		mitFlags = append(mitFlags, "Authenticode")
	}
	if rep.Mitigations.IsDotNet {
		mitFlags = append(mitFlags, ".NET")
	}
	fmt.Fprintf(b, "- Mitigations (score=%d/100): %s\n", rep.Mitigations.HardeningScore, firstNonEmpty(strings.Join(mitFlags, ", "), "none"))
	if packers := boundedStringList(rep.Packers, 8); len(packers) > 0 {
		fmt.Fprintf(b, "- Packers / Runtime Markers: %s\n", strings.Join(packers, ", "))
	}
	if len(rep.Imports) > 0 {
		b.WriteString("- Key Imported DLLs:\n")
		limit := min(len(rep.Imports), 10)
		for _, imp := range rep.Imports[:limit] {
			funcs := boundedStringList(imp.Functions, 6)
			cat := strings.TrimSpace(imp.Category)
			if cat != "" {
				fmt.Fprintf(b, "  - %s [%s]: %s\n", imp.DLL, cat, strings.Join(funcs, ", "))
			} else {
				fmt.Fprintf(b, "  - %s: %s\n", imp.DLL, strings.Join(funcs, ", "))
			}
		}
	}
	if eps := boundedStringList(rep.Endpoints, 12); len(eps) > 0 {
		fmt.Fprintf(b, "- Static Endpoints: %s\n", strings.Join(eps, ", "))
	}
	if paths := boundedStringList(rep.APIPaths, 12); len(paths) > 0 {
		fmt.Fprintf(b, "- Static API Paths: %s\n", strings.Join(paths, ", "))
	}
	if hdrs := boundedStringList(rep.HeaderHints, 12); len(hdrs) > 0 {
		fmt.Fprintf(b, "- Suspected Header Hints: %s\n", strings.Join(hdrs, ", "))
	}
	// If this Windows PE is an Electron app, also index a sibling resources/app.asar when present.
	hasElectron := false
	for _, p := range rep.Packers {
		if strings.EqualFold(strings.TrimSpace(p), "Electron") {
			hasElectron = true
			break
		}
	}
	if hasElectron && exePath != "" {
		exeDir := filepath.Dir(exePath)
		for _, candidate := range []string{
			filepath.Join(exeDir, "resources", "app.asar"),
			filepath.Join(exeDir, "app.asar"),
		} {
			if desktop.IsASARFile(candidate) {
				if entries, err := desktop.ListASARFiles(candidate); err == nil && len(entries) > 0 {
					fmt.Fprintf(b, "- Sibling Electron ASAR: %s\n", candidate)
					writeOneShotASARSummary(b, entries)
					break
				}
			}
		}
	}
}

func writeOneShotMacAppSummary(b *strings.Builder, rep *desktop.MacAppReport) {
	b.WriteString("### Static macOS Bundle / Mach-O Inspection\n")
	fmt.Fprintf(b, "- Bundle: %s (bundle_id=%s, version=%s, min_macos=%s, kind=%s)\n",
		firstNonEmpty(rep.AppName, filepath.Base(rep.BundlePath)),
		firstNonEmpty(rep.BundleID, "n/a"),
		firstNonEmpty(rep.ShortVersion, rep.Version, "n/a"),
		firstNonEmpty(rep.MinMacOS, "n/a"),
		firstNonEmpty(rep.Kind, "macho"))
	if len(rep.Architectures) > 0 {
		fmt.Fprintf(b, "- Architectures: %s (universal=%t)\n", strings.Join(rep.Architectures, ", "), rep.IsUniversal)
	}
	fmt.Fprintf(b, "- Hardening (score=%d/100): PIE=%t ARC=%t StackCanary=%t HardenedRuntime=%t\n",
		rep.Mitigations.HardeningScore, rep.Mitigations.PIE, rep.Mitigations.ARC, rep.Mitigations.StackCanary, rep.Mitigations.HardenedRuntime)
	if rep.IsElectron {
		fmt.Fprintf(b, "- Electron App Detected (asar=%s)\n", firstNonEmpty(rep.ASARPath, "present"))
		if rep.ASARPath != "" {
			if entries, err := desktop.ListASARFiles(rep.ASARPath); err == nil && len(entries) > 0 {
				writeOneShotASARSummary(b, entries)
			}
		}
	}
	if schemes := boundedStringList(rep.URLSchemes, 8); len(schemes) > 0 {
		fmt.Fprintf(b, "- URL Schemes: %s\n", strings.Join(schemes, ", "))
	}
	if fws := boundedStringList(rep.Frameworks, 10); len(fws) > 0 {
		fmt.Fprintf(b, "- Frameworks: %s\n", strings.Join(fws, ", "))
	}
	if eps := boundedStringList(rep.Endpoints, 12); len(eps) > 0 {
		fmt.Fprintf(b, "- Static Endpoints: %s\n", strings.Join(eps, ", "))
	}
}

func writeOneShotASARSummary(b *strings.Builder, entries []desktop.ASARFileEntry) {
	b.WriteString("### Electron ASAR Archive Index\n")
	var totalBytes int64
	paths := make([]string, 0, len(entries))
	for _, e := range entries {
		totalBytes += e.Size
		paths = append(paths, e.Path)
	}
	fmt.Fprintf(b, "- Entries: %d files (%d bytes total)\n", len(entries), totalBytes)
	if top := prioritizeArchivePaths(paths, 20); len(top) > 0 {
		fmt.Fprintf(b, "- Key Files: %s\n", strings.Join(top, ", "))
	}
}

func writeOneShotIOSSummary(b *strings.Builder, rep *repro.IOSBinaryReport) {
	b.WriteString("### Static iOS IPA / Mach-O Inspection\n")
	var arches []string
	for _, a := range rep.Architectures {
		if arch := strings.TrimSpace(a.Arch); arch != "" {
			arches = append(arches, arch)
		}
	}
	fmt.Fprintf(b, "- Kind: %s, Main Binary: %s, Archs: %s, MinOS: %s\n",
		firstNonEmpty(rep.FileKind, "ipa"),
		firstNonEmpty(rep.MainBinaryName, rep.FileName),
		firstNonEmpty(strings.Join(arches, ", "), "unknown"),
		firstNonEmpty(rep.MinOS, "n/a"))
	if rep.InfoPlist != nil {
		fmt.Fprintf(b, "- Bundle ID: %s, Display Name: %s, Version: %s\n",
			firstNonEmpty(rep.InfoPlist.BundleID, "n/a"),
			firstNonEmpty(rep.InfoPlist.DisplayName, rep.InfoPlist.BundleName, "n/a"),
			firstNonEmpty(rep.InfoPlist.Version, rep.InfoPlist.BuildVersion, "n/a"))
	}
	score := 0
	if rep.Hardening != nil {
		score = rep.Hardening.HardeningScore
	}
	fmt.Fprintf(b, "- Hardening (score=%d/100): PIE=%t NX=%t ARC=%t StackCanary=%t FairPlayEncryptedFlag=%t\n",
		score, rep.PIE, rep.NX, rep.ARC, rep.StackCanary, rep.FairPlayEncryptedFlag)
	if fws := boundedStringList(rep.Frameworks, 10); len(fws) > 0 {
		fmt.Fprintf(b, "- Frameworks: %s\n", strings.Join(fws, ", "))
	}
	if rep.Swift != nil && len(rep.Swift.Modules) > 0 {
		fmt.Fprintf(b, "- Swift Modules: %s\n", strings.Join(boundedStringList(rep.Swift.Modules, 10), ", "))
	}
	if cls := boundedStringList(rep.PriorityObjCClasses, 12); len(cls) > 0 {
		fmt.Fprintf(b, "- Priority ObjC Classes: %s\n", strings.Join(cls, ", "))
	}
	if sels := boundedStringList(rep.PriorityObjCSelectors, 12); len(sels) > 0 {
		fmt.Fprintf(b, "- Priority ObjC Selectors: %s\n", strings.Join(sels, ", "))
	}
}

func writeOneShotWxapkgSummary(b *strings.Builder, entries []pkgvault.WxapkgFileEntry) {
	b.WriteString("### MiniApp .wxapkg Archive Index\n")
	paths := make([]string, 0, len(entries))
	for _, e := range entries {
		paths = append(paths, e.Path)
	}
	fmt.Fprintf(b, "- Entries: %d files\n", len(entries))
	if top := prioritizeArchivePaths(paths, 20); len(top) > 0 {
		fmt.Fprintf(b, "- Key Files: %s\n", strings.Join(top, ", "))
	}
}
