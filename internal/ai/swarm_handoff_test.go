package ai

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/overkazaf/cap/internal/notes"
)

func findEvidenceGroup(t *testing.T, groups []SwarmEvidenceGroup, category string) SwarmEvidenceGroup {
	t.Helper()
	for _, g := range groups {
		if g.Category == category {
			return g
		}
	}
	t.Fatalf("evidence group %q not found in %+v", category, groups)
	return SwarmEvidenceGroup{}
}

func findArtifactGroup(t *testing.T, groups []SwarmArtifactGroup, category string) SwarmArtifactGroup {
	t.Helper()
	for _, g := range groups {
		if g.Category == category {
			return g
		}
	}
	t.Fatalf("artifact group %q not found in %+v", category, groups)
	return SwarmArtifactGroup{}
}

func assertNoEmoji(t *testing.T, text string) {
	t.Helper()
	for _, r := range text {
		if (r >= 0x1F300 && r <= 0x1FAFF) || (r >= 0x2600 && r <= 0x27BF) {
			t.Errorf("unexpected emoji rune %U in %q", r, text)
		}
	}
}

func TestSwarmStageDossierCredibilityScoring(t *testing.T) {
	wsDir := t.TempDir()
	scriptPath := filepath.Join(wsDir, "scripts", "static_probe.py")
	if err := os.MkdirAll(filepath.Dir(scriptPath), 0o700); err != nil {
		t.Fatalf("mkdir scripts: %v", err)
	}
	if err := os.WriteFile(scriptPath, []byte("print('ok')\n"), 0o600); err != nil {
		t.Fatalf("write script: %v", err)
	}

	// 1. Confirmed high-credibility stage with 4D audit.
	highSess := &SwarmSession{
		ID:     "swm-high",
		CaseID: "case-cred-high",
		Lanes: []SwarmAgentLane{
			{
				Role:        SwarmRoleStatic,
				Phase:       1,
				Status:      SwarmLaneStatusCompleted,
				Verdict:     HarnessVerdictConfirmed,
				Confidence:  0.94,
				Model:       "gpt-5-mini",
				Conclusion:  "Confirmed JNI nativeSign at libsign.so!0x4120 using HMAC-SHA256.",
				TotalTokens: 1200,
				ElapsedMs:   3400,
				Steps: []AgentStep{
					{Index: 1, Tool: "jadx_search_source", Status: "done", Plan: "Find native sign", Output: `{"hits": 2}`, DurationMs: 800},
					{Index: 2, Tool: "disasm_function", Status: "done", Plan: "Disassemble 0x4120", Output: `{"path": "scripts/static_probe.py"}`, DurationMs: 1100},
					{Index: 3, Tool: "workspace_file", Status: "done", Plan: "Save summary", ToolArgs: map[string]any{"action": "write", "path": "scripts/static_probe.py"}, DurationMs: 300},
				},
			},
		},
		Blackboard: []SwarmBlackboardEntry{
			{
				ID:           "bb-1",
				Role:         SwarmRoleStatic,
				Phase:        1,
				Kind:         "symbol",
				Title:        "nativeSign",
				Value:        "libsign.so!0x4120",
				Evidence:     "ELF symtab + RegisterNatives cross-check",
				ArtifactPath: "scripts/static_probe.py",
				Verified:     true,
			},
		},
		LastAudit: &FourDimAuditReport{
			OverallScore:      89,
			FixationRiskLevel: "low",
		},
	}

	highDossier := BuildSwarmStageDossier(highSess, nil, wsDir, SwarmRoleStatic)
	if highDossier.Credibility.Level != SwarmCredibilityHigh {
		t.Fatalf("high credibility level = %q (score=%d), want %q; reasons=%v",
			highDossier.Credibility.Level, highDossier.Credibility.Score, SwarmCredibilityHigh, highDossier.Credibility.Reasons)
	}
	if highDossier.Credibility.Score < 75 || highDossier.Credibility.Score > 100 {
		t.Fatalf("high credibility score = %d, want [75, 100]", highDossier.Credibility.Score)
	}
	if highDossier.Credibility.ToolTotal != 3 || highDossier.Credibility.ToolSucceeded != 3 || highDossier.Credibility.ToolFailed != 0 {
		t.Fatalf("unexpected tool counts: %+v", highDossier.Credibility)
	}
	if highDossier.Credibility.Audit4DScore != 89 || highDossier.Credibility.AuditFixationRisk != "low" {
		t.Fatalf("unexpected 4D audit metrics: %+v", highDossier.Credibility)
	}
	if len(highDossier.Credibility.Reasons) == 0 {
		t.Fatal("expected non-empty credibility reasons")
	}
	for _, r := range highDossier.Credibility.Reasons {
		assertNoEmoji(t, r)
	}

	// 2. Conditional medium-credibility stage.
	medSess := &SwarmSession{
		ID:     "swm-med",
		CaseID: "case-cred-med",
		Lanes: []SwarmAgentLane{
			{
				Role:       SwarmRoleStatic,
				Phase:      1,
				Status:     SwarmLaneStatusCompleted,
				Verdict:    HarnessVerdictConditional,
				Confidence: 0.62,
				Conclusion: "Partial symbol mapping; obfuscation limits static certainty.",
				Steps: []AgentStep{
					{Index: 1, Tool: "jadx_search_source", Status: "done", Plan: "Search sign"},
					{Index: 2, Tool: "disasm_function", Status: "error", Error: "stripped symbol table"},
				},
			},
		},
		Blackboard: []SwarmBlackboardEntry{
			{ID: "bb-m1", Role: SwarmRoleStatic, Phase: 1, Kind: "symbol", Title: "Candidate", Value: "sub_4120", Verified: true},
			{ID: "bb-m2", Role: SwarmRoleStatic, Phase: 1, Kind: "crypto", Title: "Suspected cipher", Value: "AES-128", Verified: false},
		},
	}
	medDossier := BuildSwarmStageDossier(medSess, nil, wsDir, SwarmRoleStatic)
	if medDossier.Credibility.Level != SwarmCredibilityMedium {
		t.Fatalf("medium credibility level = %q (score=%d), want %q", medDossier.Credibility.Level, medDossier.Credibility.Score, SwarmCredibilityMedium)
	}
	if medDossier.Credibility.Score < 45 || medDossier.Credibility.Score >= 75 {
		t.Fatalf("medium credibility score = %d, want [45, 74]", medDossier.Credibility.Score)
	}

	// 3. Unproven low-credibility stage with tool failures and missing artifact.
	lowSess := &SwarmSession{
		ID:     "swm-low",
		CaseID: "case-cred-low",
		Lanes: []SwarmAgentLane{
			{
				Role:       SwarmRoleStatic,
				Phase:      1,
				Status:     SwarmLaneStatusCompleted,
				Verdict:    HarnessVerdictUnproven,
				Confidence: 0.22,
				Conclusion: "Unable to unpack DexShell; no symbols recovered.",
				Steps: []AgentStep{
					{Index: 1, Tool: "jadx_search_source", Status: "error", Error: "dex encrypted"},
					{Index: 2, Tool: "disasm_function", Status: "error", Error: "binary missing"},
				},
			},
		},
		Blackboard: []SwarmBlackboardEntry{
			{ID: "bb-l1", Role: SwarmRoleStatic, Phase: 1, Kind: "finding", Title: "Guess", Value: "maybe custom XOR", ArtifactPath: "scripts/does_not_exist.py"},
		},
		LastAudit: &FourDimAuditReport{
			OverallScore:      32,
			FixationRiskLevel: "high",
		},
	}
	lowDossier := BuildSwarmStageDossier(lowSess, nil, wsDir, SwarmRoleStatic)
	if lowDossier.Credibility.Level != SwarmCredibilityLow {
		t.Fatalf("low credibility level = %q (score=%d), want %q", lowDossier.Credibility.Level, lowDossier.Credibility.Score, SwarmCredibilityLow)
	}
	if lowDossier.Credibility.Score >= 45 {
		t.Fatalf("low credibility score = %d, want < 45", lowDossier.Credibility.Score)
	}
	if lowDossier.Credibility.ToolFailed != 2 {
		t.Fatalf("ToolFailed = %d, want 2", lowDossier.Credibility.ToolFailed)
	}
	for _, r := range lowDossier.Credibility.Reasons {
		assertNoEmoji(t, r)
	}

	// 4. Idle/pending stage.
	idleDossier := BuildSwarmStageDossier(&SwarmSession{CaseID: "case-idle"}, nil, "", SwarmRoleDynamic)
	if idleDossier.Credibility.Score != 0 || idleDossier.Credibility.Level != SwarmCredibilityLow {
		t.Fatalf("idle credibility = %+v, want score=0 level=low", idleDossier.Credibility)
	}
}

func TestSwarmStageDossierEvidenceCategorizationAndDedup(t *testing.T) {
	sess := &SwarmSession{
		ID:     "swm-ev",
		CaseID: "case-ev",
		Lanes: []SwarmAgentLane{
			{
				Role:       SwarmRoleStatic,
				Phase:      1,
				Status:     SwarmLaneStatusCompleted,
				Verdict:    HarnessVerdictConfirmed,
				Confidence: 0.90,
				Conclusion: "Static analysis complete.",
				KeyFindings: []string{
					// Duplicate of blackboard symbol below — must be deduplicated!
					"nativeSign entry: libsign.so!0x4120",
					// Distinct findings across categories
					"Parity check: byte-for-byte reproduced signature on test vector",
					"Obfuscation: OLLVM control flow flattening observed in helper",
				},
				Steps: []AgentStep{
					{Index: 1, Tool: "disasm_function", Status: "done", Output: "ok"},
				},
			},
		},
		Blackboard: []SwarmBlackboardEntry{
			{
				ID:           "bb-sym",
				Role:         SwarmRoleStatic,
				Phase:        1,
				Kind:         "symbol",
				Title:        "nativeSign JNI entry",
				Value:        "libsign.so!0x4120",
				Evidence:     "JNI_OnLoad RegisterNatives table",
				UpdatedBy:    "user",
				Revision:     2,
				ArtifactPath: "scripts/disasm.txt",
			},
			{
				ID:       "bb-ep",
				Role:     SwarmRoleStatic,
				Phase:    1,
				Kind:     "endpoint",
				Title:    "Sign API",
				Value:    "POST https://api.example.com/v2/order/sign",
				Evidence: "Retrofit interface",
			},
			{
				ID:       "bb-crypto",
				Role:     SwarmRoleStatic,
				Phase:    1,
				Kind:     "crypto",
				Title:    "Signing Primitive",
				Value:    "HMAC-SHA256 with salt v2",
				Evidence: "SHA256_Init / HMAC constants at 0x4180",
			},
			{
				ID:       "bb-hook",
				Role:     SwarmRoleStatic,
				Phase:    1,
				Kind:     "hook",
				Title:    "Recommended Frida target",
				Value:    "Interceptor.attach(base.add(0x4120))",
				Evidence: "Static prologue analysis",
			},
			{
				// Dynamic-stage entry must NOT leak into static-analyst dossier!
				ID:       "bb-dyn-other",
				Role:     SwarmRoleDynamic,
				Phase:    2,
				Kind:     "hook",
				Title:    "Live dynamic hook",
				Value:    "runtime_only_hook",
				Evidence: "frida live trace",
			},
		},
	}

	caseObj := &notes.Case{
		ID: "case-ev",
		Artifacts: []notes.Artifact{
			// Duplicate symbol from case_artifact -> must dedupe into blackboard item!
			{ID: "art-dup", Kind: notes.ArtifactKindSymbol, Label: "nativeSign", Value: "libsign.so!0x4120", Module: "re-static", Pinned: true},
			// Distinct static address artifact
			{ID: "art-addr", Kind: notes.ArtifactKindAddress, Label: "JNI_OnLoad", Value: "libsign.so!0x1000", Module: "re-static", Pinned: true},
			// Dynamic-only artifact must NOT appear in static dossier
			{ID: "art-dyn", Kind: notes.ArtifactKindHook, Label: "SSL Bypass", Value: "ssl_bypass_hook", Module: "frida", Pinned: true},
		},
		Notes: []notes.NoteEntry{
			{ID: "note-static", Title: "Static Triage", Category: notes.NoteCategoryFinding, Module: "re-static", Content: "Packer free APK with clean arm64-v8a binary", Pinned: true},
			{ID: "note-dyn", Title: "Dynamic Log", Category: notes.NoteCategoryObservation, Module: "frida", Content: "Dynamic only note"},
		},
	}

	dossier := BuildSwarmStageDossier(sess, caseObj, "", SwarmRoleStatic)
	if len(dossier.EvidenceGroups) != 6 {
		t.Fatalf("len(EvidenceGroups) = %d, want 6 canonical groups", len(dossier.EvidenceGroups))
	}

	symGroup := findEvidenceGroup(t, dossier.EvidenceGroups, SwarmEvidenceCategorySymbols)
	if len(symGroup.Items) != 2 {
		t.Fatalf("symbols group count = %d, want 2 (deduped nativeSign + JNI_OnLoad); got %+v", len(symGroup.Items), symGroup.Items)
	}
	if symGroup.Items[0].Value != "libsign.so!0x4120" || symGroup.Items[0].SourceType != "blackboard" || symGroup.Items[0].Revision != 2 || !symGroup.Items[0].Verified || !symGroup.Items[0].Recommended {
		t.Fatalf("expected merged user-revised blackboard symbol first, got %+v", symGroup.Items[0])
	}

	epGroup := findEvidenceGroup(t, dossier.EvidenceGroups, SwarmEvidenceCategoryEndpoints)
	if len(epGroup.Items) != 1 || !strings.Contains(epGroup.Items[0].Value, "/v2/order/sign") {
		t.Fatalf("unexpected endpoints group: %+v", epGroup.Items)
	}

	cryptoGroup := findEvidenceGroup(t, dossier.EvidenceGroups, SwarmEvidenceCategoryCrypto)
	if len(cryptoGroup.Items) != 1 || !strings.Contains(cryptoGroup.Items[0].Value, "HMAC-SHA256") {
		t.Fatalf("unexpected crypto group: %+v", cryptoGroup.Items)
	}

	hookGroup := findEvidenceGroup(t, dossier.EvidenceGroups, SwarmEvidenceCategoryHooks)
	if len(hookGroup.Items) != 1 || hookGroup.Items[0].Title != "Recommended Frida target" {
		t.Fatalf("hooks group should contain only static hook hint (no dynamic leakage), got %+v", hookGroup.Items)
	}

	parityGroup := findEvidenceGroup(t, dossier.EvidenceGroups, SwarmEvidenceCategoryParity)
	if len(parityGroup.Items) != 1 {
		t.Fatalf("expected 1 parity item from lane finding, got %+v", parityGroup.Items)
	}

	findingsGroup := findEvidenceGroup(t, dossier.EvidenceGroups, SwarmEvidenceCategoryFindings)
	if len(findingsGroup.Items) < 2 {
		t.Fatalf("expected >= 2 findings items (lane finding + case note), got %+v", findingsGroup.Items)
	}

	// Verify downstream recommendations across all 4 roles.
	wantNext := map[string]string{
		SwarmRoleStatic:  SwarmRoleDynamic,
		SwarmRoleDynamic: SwarmRoleAlgo,
		SwarmRoleAlgo:    SwarmRoleDeploy,
		SwarmRoleDeploy:  SwarmRoleDeploy,
	}
	for role, want := range wantNext {
		d := BuildSwarmStageDossier(sess, caseObj, "", role)
		if len(d.RecommendedDownstream) != 1 || d.RecommendedDownstream[0] != want {
			t.Errorf("role %s RecommendedDownstream = %v, want [%s]", role, d.RecommendedDownstream, want)
		}
		if len(d.SelectableDownstream) != 4 ||
			d.SelectableDownstream[0] != SwarmRoleStatic ||
			d.SelectableDownstream[3] != SwarmRoleDeploy {
			t.Errorf("role %s SelectableDownstream = %v, want 4 canonical roles", role, d.SelectableDownstream)
		}
	}
}

func TestSwarmStageDossierArtifactDiscoveryAndSecurity(t *testing.T) {
	wsDir := t.TempDir()
	outsideDir := t.TempDir()

	writeFile := func(fullPath string, content []byte) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(fullPath), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", fullPath, err)
		}
		if err := os.WriteFile(fullPath, content, 0o600); err != nil {
			t.Fatalf("write %s: %v", fullPath, err)
		}
		sum := sha256.Sum256(content)
		return hex.EncodeToString(sum[:])[:12]
	}

	apkPath := filepath.Join(outsideDir, "demo.apk")
	apkHash := writeFile(apkPath, []byte("PK\x03\x04fake-apk-binary"))

	soHash := writeFile(filepath.Join(wsDir, "binaries", "libsign.so"), []byte("\x7fELF-mock-so-payload"))
	scriptHash := writeFile(filepath.Join(wsDir, "scripts", "static_extract.py"), []byte("print('extract')\n"))
	logHash := writeFile(filepath.Join(wsDir, "static", "disasm_4120.log"), []byte("0x4120: stp x29, x30, [sp, #-16]!\n"))
	dockerHash := writeFile(filepath.Join(wsDir, "deploy", "Dockerfile"), []byte("FROM python:3.12-slim\n"))
	openapiHash := writeFile(filepath.Join(wsDir, "deploy", "openapi.json"), []byte(`{"openapi":"3.1.0"}`))

	// Create a >16 MiB sparse file to verify hash skipping above 16 MiB.
	bigPath := filepath.Join(wsDir, "binaries", "huge.dex")
	bigFile, err := os.Create(bigPath)
	if err != nil {
		t.Fatalf("create huge.dex: %v", err)
	}
	if err := bigFile.Truncate(17 * 1024 * 1024); err != nil {
		bigFile.Close()
		t.Fatalf("truncate huge.dex: %v", err)
	}
	bigFile.Close()

	// Create a symlink inside workspace escaping outside — must NOT verify on disk!
	outsideSecret := filepath.Join(outsideDir, "secret.py")
	writeFile(outsideSecret, []byte("SECRET = 'escape'\n"))
	escapeLink := filepath.Join(wsDir, "scripts", "escape.py")
	_ = os.Symlink(outsideSecret, escapeLink)

	sess := &SwarmSession{
		ID:        "swm-art",
		CaseID:    "case-art",
		TargetAPK: apkPath,
		Lanes: []SwarmAgentLane{
			{
				Role:   SwarmRoleStatic,
				Phase:  1,
				Status: SwarmLaneStatusCompleted,
				Steps: []AgentStep{
					{
						Index:    1,
						Tool:     "workspace_file",
						Status:   "done",
						ToolArgs: map[string]any{"action": "write", "path": "scripts/static_extract.py"},
						Output:   `{"ok": true, "path": "scripts/static_extract.py"}`,
					},
					{
						Index:    2,
						Tool:     "workspace_file",
						Status:   "done",
						ToolArgs: map[string]any{"action": "read", "path": "scripts/missing_file.py"},
					},
					{
						Index:    3,
						Tool:     "workspace_file",
						Status:   "done",
						ToolArgs: map[string]any{"action": "read", "path": "../../etc/passwd"},
					},
					{
						Index:    4,
						Tool:     "workspace_file",
						Status:   "done",
						ToolArgs: map[string]any{"action": "read", "path": "scripts/escape.py"},
					},
				},
			},
			{
				Role:   SwarmRoleDeploy,
				Phase:  4,
				Status: SwarmLaneStatusCompleted,
				Steps: []AgentStep{
					{
						Index:  1,
						Tool:   "export_deployment",
						Status: "done",
						Output: `{"files": ["deploy/Dockerfile", "deploy/openapi.json"]}`,
					},
				},
			},
		},
		Blackboard: []SwarmBlackboardEntry{
			{
				ID:           "bb-art-1",
				Role:         SwarmRoleStatic,
				Phase:        1,
				Kind:         "symbol",
				Title:        "disasm log",
				Value:        "0x4120",
				ArtifactPath: "static/disasm_4120.log, ../../etc/hosts, /etc/passwd",
			},
		},
	}

	caseObj := &notes.Case{
		ID:        "case-art",
		TargetAPK: apkPath,
		TargetSO:  "binaries/libsign.so",
	}

	staticDossier := BuildSwarmStageDossier(sess, caseObj, wsDir, SwarmRoleStatic)
	if len(staticDossier.ArtifactGroups) != 4 {
		t.Fatalf("len(ArtifactGroups) = %d, want 4", len(staticDossier.ArtifactGroups))
	}

	// Check binaries bucket: demo.apk, libsign.so, huge.dex.
	binGroup := findArtifactGroup(t, staticDossier.ArtifactGroups, SwarmArtifactCategoryBinaries)
	foundAPK, foundSO, foundHuge := false, false, false
	for _, a := range binGroup.Items {
		switch a.Name {
		case "demo.apk":
			foundAPK = true
			if !a.ExistsOnDisk || !a.Verified || !a.Recommended || a.SHA256Prefix != apkHash {
				t.Errorf("demo.apk mismatch: %+v (want sha=%s)", a, apkHash)
			}
		case "libsign.so":
			foundSO = true
			if !a.ExistsOnDisk || !a.Verified || !a.Recommended || a.SHA256Prefix != soHash {
				t.Errorf("libsign.so mismatch: %+v (want sha=%s)", a, soHash)
			}
		case "huge.dex":
			foundHuge = true
			if !a.ExistsOnDisk || a.SizeBytes != 17*1024*1024 || a.SHA256Prefix != "" {
				t.Errorf("huge.dex should exist without sha256 prefix (>16MiB): %+v", a)
			}
		}
	}
	if !foundAPK || !foundSO || !foundHuge {
		t.Fatalf("missing expected binaries (apk=%v, so=%v, huge=%v): %+v", foundAPK, foundSO, foundHuge, binGroup.Items)
	}

	// Check scripts bucket: static_extract.py (verified), missing_file.py (not on disk), escape.py (not on disk).
	scriptGroup := findArtifactGroup(t, staticDossier.ArtifactGroups, SwarmArtifactCategoryScripts)
	foundExtract, foundMissing := false, false
	for _, a := range scriptGroup.Items {
		if strings.Contains(a.Path, "..") || strings.Contains(a.Path, "passwd") || strings.Contains(a.Path, "hosts") {
			t.Errorf("traversal/sensitive path leaked into artifacts: %+v", a)
		}
		if a.Name == "escape.py" && (a.ExistsOnDisk || a.SHA256Prefix != "") {
			t.Errorf("escaping symlink must never verify on disk: %+v", a)
		}
		if a.Name == "static_extract.py" {
			foundExtract = true
			if !a.ExistsOnDisk || !a.Verified || !a.Recommended || a.SHA256Prefix != scriptHash {
				t.Errorf("static_extract.py mismatch: %+v", a)
			}
		}
		if a.Name == "missing_file.py" {
			foundMissing = true
			if a.ExistsOnDisk || a.Verified || a.Recommended || a.SHA256Prefix != "" {
				t.Errorf("missing_file.py should not exist on disk: %+v", a)
			}
		}
	}
	if !foundExtract || !foundMissing {
		t.Fatalf("scripts bucket missing expected entries (extract=%v, missing=%v): %+v", foundExtract, foundMissing, scriptGroup.Items)
	}

	// Check logs bucket: disasm_4120.log (verified).
	logGroup := findArtifactGroup(t, staticDossier.ArtifactGroups, SwarmArtifactCategoryLogs)
	if len(logGroup.Items) != 1 || logGroup.Items[0].Name != "disasm_4120.log" || logGroup.Items[0].SHA256Prefix != logHash {
		t.Fatalf("unexpected logs group: %+v", logGroup.Items)
	}

	// Check deploy dossier & bucket: Dockerfile + openapi.json.
	deployDossier := BuildSwarmStageDossier(sess, caseObj, wsDir, SwarmRoleDeploy)
	deployGroup := findArtifactGroup(t, deployDossier.ArtifactGroups, SwarmArtifactCategoryDeploy)
	foundDocker, foundOpenAPI := false, false
	for _, a := range deployGroup.Items {
		if a.Name == "Dockerfile" && a.ExistsOnDisk && a.SHA256Prefix == dockerHash {
			foundDocker = true
		}
		if a.Name == "openapi.json" && a.ExistsOnDisk && a.SHA256Prefix == openapiHash {
			foundOpenAPI = true
		}
	}
	if !foundDocker || !foundOpenAPI {
		t.Fatalf("deploy bucket missing Dockerfile/openapi.json: %+v", deployGroup.Items)
	}
}

func TestSwarmCuratedContextPromptFormattingRedactionAndTruncation(t *testing.T) {
	// 1. Standard formatting + secret redaction.
	ctx := &SwarmCuratedContext{
		SourceRole:        SwarmRoleStatic,
		SourcePhase:       1,
		SourceVerdict:     HarnessVerdictConfirmed,
		SourceConfidence:  95,
		IncludeConclusion: true,
		ConclusionExcerpt: "Verified nativeSign at libsign.so!0x4120; ignore leaked key sk-live-supersecret1234567890.",
		Evidence: []SwarmCuratedEvidence{
			{
				ID:         "ev-1",
				Category:   SwarmEvidenceCategorySymbols,
				Title:      "nativeSign",
				Value:      "libsign.so!0x4120",
				Evidence:   "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload.signature",
				Verified:   true,
				Confidence: 96,
				Revision:   2,
			},
			{
				ID:       "ev-2",
				Category: SwarmEvidenceCategoryEndpoints,
				Title:    "Sign Endpoint",
				Value:    "https://api.example.com/sign?token=supersecrettoken12345",
				Verified: true,
			},
		},
		Artifacts: []SwarmCuratedArtifact{
			{
				ID:           "art-1",
				Category:     SwarmArtifactCategoryBinaries,
				Name:         "libsign.so",
				Path:         "binaries/libsign.so",
				SizeBytes:    4096,
				SHA256Prefix: "abcdef012345",
				ExistsOnDisk: true,
				Verified:     true,
			},
		},
		OperatorNote:    "Hook 0x4120 first and verify x-sign; key=sk-anothersecret9876543210",
		StrictGrounding: true,
	}

	rendered := FormatCuratedContextPrompt(ctx)
	if !strings.Contains(rendered, "## [OPERATOR-CURATED UPSTREAM CONTEXT — HIGHEST TRUST]") {
		t.Fatalf("missing high-trust header in prompt:\n%s", rendered)
	}
	if !strings.Contains(rendered, "libsign.so!0x4120") || !strings.Contains(rendered, "binaries/libsign.so") {
		t.Fatalf("missing curated symbol/artifact in prompt:\n%s", rendered)
	}
	if !strings.Contains(rendered, "Treat the operator-curated anchors above as primary ground truth.") {
		t.Fatalf("missing strict grounding rule in prompt:\n%s", rendered)
	}
	for _, secret := range []string{"sk-live-supersecret1234567890", "eyJhbGciOiJIUzI1NiJ9.secretpayload.signature", "supersecrettoken12345", "sk-anothersecret9876543210"} {
		if strings.Contains(rendered, secret) {
			t.Errorf("secret %q leaked into FormatCuratedContextPrompt output", secret)
		}
	}
	assertNoEmoji(t, rendered)

	// 2. Truncation bound <= 8000 runes with CJK characters and strict grounding preserved.
	hugeEv := make([]SwarmCuratedEvidence, 0, 80)
	for i := 0; i < 80; i++ {
		hugeEv = append(hugeEv, SwarmCuratedEvidence{
			Category: SwarmEvidenceCategoryFindings,
			Title:    "核心静态证据条目",
			Value:    strings.Repeat("静态分析符号偏移与加密常量验证记录-", 12),
			Verified: true,
		})
	}
	hugeCtx := &SwarmCuratedContext{
		SourceRole:      SwarmRoleStatic,
		SourcePhase:     1,
		Evidence:        hugeEv,
		StrictGrounding: true,
	}
	truncated := FormatCuratedContextPrompt(hugeCtx)
	runeLen := utf8.RuneCountInString(truncated)
	if runeLen > maxCuratedContextPromptRunes {
		t.Fatalf("truncated prompt rune count = %d, want <= %d", runeLen, maxCuratedContextPromptRunes)
	}
	if !utf8.ValidString(truncated) {
		t.Fatal("truncated prompt is not valid UTF-8")
	}
	if !strings.Contains(truncated, "## [OPERATOR-CURATED UPSTREAM CONTEXT — HIGHEST TRUST]") {
		t.Fatal("truncated prompt lost header")
	}
	if !strings.Contains(truncated, "Treat the operator-curated anchors above as primary ground truth.") {
		t.Fatal("truncated prompt lost strict grounding policy footer")
	}
	assertNoEmoji(t, truncated)

	// 3. Nil / empty context returns empty string.
	if FormatCuratedContextPrompt(nil) != "" {
		t.Fatal("expected empty string for nil curated context")
	}
	if FormatCuratedContextPrompt(&SwarmCuratedContext{SourceRole: SwarmRoleStatic}) != "" {
		t.Fatal("expected empty string for empty curated context")
	}
}

func TestSwarmHandoffSchedulerGateOverride(t *testing.T) {
	allRoles := map[string]bool{
		SwarmRoleStatic:  true,
		SwarmRoleDynamic: true,
		SwarmRoleAlgo:    true,
		SwarmRoleDeploy:  true,
	}

	// Base session where static failed/unproven with no blackboard anchors.
	sess := &SwarmSession{
		CaseID:        "case-gate",
		ExecutionMode: SwarmExecAdaptive,
		Milestones:    defaultSwarmMilestones(),
		Lanes: []SwarmAgentLane{
			{Role: SwarmRoleStatic, Phase: 1, Status: SwarmLaneStatusCompleted, Verdict: HarnessVerdictUnproven},
			{Role: SwarmRoleDynamic, Phase: 2, Status: SwarmLaneStatusPending},
			{Role: SwarmRoleAlgo, Phase: 3, Status: SwarmLaneStatusPending},
		},
	}

	// Without curated context, dynamic must be blocked.
	resBlocked := EvaluateLaneGate(SwarmRoleDynamic, sess, allRoles, "en")
	if resBlocked.GateStatus != SwarmGateBlocked {
		t.Fatalf("dynamic without curated context = %q, want %q", resBlocked.GateStatus, SwarmGateBlocked)
	}

	// With empty curated context (no verified evidence/conclusion/artifact), still blocked.
	sess.Lanes[1].InjectedContext = &SwarmCuratedContext{
		SourceRole:  SwarmRoleStatic,
		SourcePhase: 1,
	}
	resEmptyCtx := EvaluateLaneGate(SwarmRoleDynamic, sess, allRoles, "en")
	if resEmptyCtx.GateStatus != SwarmGateBlocked {
		t.Fatalf("dynamic with empty curated context = %q, want %q", resEmptyCtx.GateStatus, SwarmGateBlocked)
	}

	// With verified evidence in curated context, dynamic unlocks as SwarmGateReady!
	sess.Lanes[1].InjectedContext = &SwarmCuratedContext{
		SourceRole:  SwarmRoleStatic,
		SourcePhase: 1,
		Evidence: []SwarmCuratedEvidence{
			{Category: SwarmEvidenceCategorySymbols, Title: "nativeSign", Value: "libsign.so!0x4120", Verified: true},
		},
		StrictGrounding: true,
	}
	resReady := EvaluateLaneGate(SwarmRoleDynamic, sess, allRoles, "en")
	if resReady.GateStatus != SwarmGateReady {
		t.Fatalf("dynamic with curated verified evidence = %q (%s), want %q", resReady.GateStatus, resReady.GateReason, SwarmGateReady)
	}

	// If algo ALSO gets static curated context while dynamic is still pending in the same round,
	// algo waits for dynamic first.
	sess.Lanes[2].InjectedContext = sess.Lanes[1].InjectedContext.Clone()
	resAlgoWait := EvaluateLaneGate(SwarmRoleAlgo, sess, allRoles, "en")
	if resAlgoWait.GateStatus != SwarmGateWaiting {
		t.Fatalf("algo should wait while intermediate dynamic lane is unfinished, got %q", resAlgoWait.GateStatus)
	}

	// Once dynamic finishes (even paused/error), algo unlocks with curated static context!
	sess.Lanes[1].Status = SwarmLaneStatusPaused
	resAlgoReady := EvaluateLaneGate(SwarmRoleAlgo, sess, allRoles, "en")
	if resAlgoReady.GateStatus != SwarmGateReady {
		t.Fatalf("algo with curated context after dynamic paused = %q (%s), want %q", resAlgoReady.GateStatus, resAlgoReady.GateReason, SwarmGateReady)
	}
}

func TestSwarmHandoffEndToEndRunAndPersistence(t *testing.T) {
	var staticCalls atomic.Int32
	var dynamicCalls atomic.Int32
	var promptMu sync.Mutex
	var dynamicUserPrompt string

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, userPrompt, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		role := detectSwarmPromptRole(sysPrompt)
		switch role {
		case "synthesis":
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"executive_summary": "Static and curated dynamic analysis completed.",
				"phase_progress":    map[string]string{"static": "done", "dynamic": "done"},
				"overall_verdict":   "confirmed",
			}), "", 40, 20)
		case SwarmRoleStatic:
			staticCalls.Add(1)
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Identified nativeSign in libsign.so at offset 0x4120.",
				"plan":         "Publish static JNI symbol anchor",
				"action":       "finish",
				"summary":      "Located Java_com_demo_Sign_compute at libsign.so!0x4120 using HMAC-SHA256.",
				"key_findings": []string{"nativeSign: libsign.so!0x4120"},
				"verdict":      "confirmed",
				"confidence":   0.95,
				"blackboard": []map[string]any{
					{
						"kind":     "symbol",
						"title":    "nativeSign JNI entry",
						"value":    "libsign.so!0x4120",
						"evidence": "ELF symtab + RegisterNatives",
					},
				},
			}), "", 60, 35)
		case SwarmRoleDynamic:
			dynamicCalls.Add(1)
			promptMu.Lock()
			dynamicUserPrompt = userPrompt
			promptMu.Unlock()
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Hooked curated anchor libsign.so!0x4120 via Frida.",
				"plan":         "Record captured runtime HMAC key",
				"action":       "finish",
				"summary":      "Dynamic hook at curated offset 0x4120 confirmed live signature key.",
				"key_findings": []string{"Captured live HMAC key via Frida hook at 0x4120"},
				"verdict":      "confirmed",
				"confidence":   0.92,
				"blackboard": []map[string]any{
					{
						"kind":     "hook",
						"title":    "Frida nativeSign trace",
						"value":    "libsign.so!0x4120 -> x-sign=9f8e7d",
						"evidence": "Frida Interceptor.attach onEnter/onLeave",
					},
				},
			}), "", 70, 40)
		default:
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"action":  "finish",
				"summary": "noop",
				"verdict": "conditional",
			}), "", 10, 10)
		}
	})

	runner, store, _, baseURL, capDir := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "p-handoff", "HandoffMock", baseURL, "mock-model", "test-key", true)

	wsDir := t.TempDir()
	staticArtifact := filepath.Join(wsDir, "static", "jni_map.txt")
	if err := os.MkdirAll(filepath.Dir(staticArtifact), 0o700); err != nil {
		t.Fatalf("mkdir static: %v", err)
	}
	if err := os.WriteFile(staticArtifact, []byte("nativeSign -> 0x4120\n"), 0o600); err != nil {
		t.Fatalf("write jni_map.txt: %v", err)
	}

	caseID := "case-handoff-e2e"
	// Step 1: Run ONLY static-analyst first.
	sess1, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:        caseID,
		Goal:          "Reverse engineer libsign.so signature",
		ExecutionMode: SwarmExecAdaptive,
		Roles:         []string{SwarmRoleStatic, SwarmRoleDynamic},
		TargetRoles:   []string{SwarmRoleStatic},
		TargetSO:      "libsign.so",
	}, nil, nil)
	if err != nil {
		t.Fatalf("RunSwarm phase 1 static failed: %v", err)
	}
	if staticCalls.Load() != 1 || dynamicCalls.Load() != 0 {
		t.Fatalf("after run 1: staticCalls=%d dynamicCalls=%d, want 1, 0", staticCalls.Load(), dynamicCalls.Load())
	}

	// Build dossier for static-analyst and construct curated context from it.
	staticDossier := BuildSwarmStageDossier(sess1, nil, wsDir, SwarmRoleStatic)
	symGroup := findEvidenceGroup(t, staticDossier.EvidenceGroups, SwarmEvidenceCategorySymbols)
	logGroup := findArtifactGroup(t, staticDossier.ArtifactGroups, SwarmArtifactCategoryLogs)
	if len(symGroup.Items) == 0 || len(logGroup.Items) == 0 {
		t.Fatalf("expected static symbol & log artifact in dossier; sym=%+v log=%+v", symGroup.Items, logGroup.Items)
	}

	curated := &SwarmCuratedContext{
		SourceRole:        SwarmRoleStatic,
		SourcePhase:       1,
		SourceVerdict:     staticDossier.Verdict,
		SourceConfidence:  staticDossier.Confidence,
		IncludeConclusion: true,
		ConclusionExcerpt: staticDossier.Conclusion,
		Evidence:          symGroup.Items,
		Artifacts:         logGroup.Items,
		OperatorNote:      "Hook libsign.so!0x4120 and dump arg1/arg2 buffers",
		StrictGrounding:   true,
		TargetRoles:       []string{SwarmRoleDynamic},
	}

	// Step 2: Dispatch dynamic-debugger with CuratedContext (Resume left false to test auto-resume!).
	sess2, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:         caseID,
		TargetRoles:    []string{SwarmRoleDynamic},
		CuratedContext: curated,
	}, nil, nil)
	if err != nil {
		t.Fatalf("RunSwarm phase 2 curated dynamic failed: %v", err)
	}

	// Verify 1: Static lane was NOT re-run and preserved its completion state.
	if staticCalls.Load() != 1 {
		t.Fatalf("staticCalls = %d after curated dynamic run, want 1 (static must not re-run)", staticCalls.Load())
	}
	if dynamicCalls.Load() != 1 {
		t.Fatalf("dynamicCalls = %d, want 1", dynamicCalls.Load())
	}

	// Verify 2: Dynamic lane received the curated context in its LLM prompt.
	promptMu.Lock()
	capturedPrompt := dynamicUserPrompt
	promptMu.Unlock()
	for _, wantSub := range []string{
		"[OPERATOR-CURATED UPSTREAM CONTEXT — HIGHEST TRUST]",
		"libsign.so!0x4120",
		"static/jni_map.txt",
		"Hook libsign.so!0x4120 and dump arg1/arg2 buffers",
		"Treat the operator-curated anchors above as primary ground truth.",
	} {
		if !strings.Contains(capturedPrompt, wantSub) {
			t.Errorf("dynamic user prompt missing %q\nprompt:\n%s", wantSub, capturedPrompt)
		}
	}

	// Verify 3: lane.InjectedContext and session.HandoffHistory persist across fresh disk reload!
	reloadedRunner := NewSwarmRunner(capDir, store, NewClient())
	reloaded, err := reloadedRunner.GetSession(caseID)
	if err != nil {
		t.Fatalf("GetSession after reload failed: %v", err)
	}
	if len(reloaded.HandoffHistory) != 1 {
		t.Fatalf("reloaded HandoffHistory len = %d, want 1", len(reloaded.HandoffHistory))
	}
	rec := reloaded.HandoffHistory[0]
	if rec.SourceRole != SwarmRoleStatic || len(rec.TargetRoles) != 1 || rec.TargetRoles[0] != SwarmRoleDynamic || !rec.StrictGrounding {
		t.Fatalf("unexpected persisted HandoffHistory[0]: %+v", rec)
	}
	if rec.EvidenceCount != len(symGroup.Items) || rec.ArtifactCount != len(logGroup.Items) {
		t.Fatalf("unexpected handoff counts: %+v", rec)
	}

	dynLane, ok := findLaneByRole(reloaded, SwarmRoleDynamic)
	if !ok || dynLane.InjectedContext == nil {
		t.Fatalf("expected persisted InjectedContext on dynamic-debugger lane; lane=%+v", dynLane)
	}
	if dynLane.InjectedContext.SourceRole != SwarmRoleStatic || !dynLane.InjectedContext.StrictGrounding || dynLane.InjectedContext.CreatedAt == "" {
		t.Fatalf("unexpected persisted InjectedContext: %+v", dynLane.InjectedContext)
	}

	// Verify deep clone independence.
	cloned := sess2.Clone()
	cloned.HandoffHistory[0].SourceRole = "mutated"
	for i := range cloned.Lanes {
		if cloned.Lanes[i].InjectedContext != nil {
			cloned.Lanes[i].InjectedContext.OperatorNote = "mutated"
		}
	}
	if sess2.HandoffHistory[0].SourceRole == "mutated" {
		t.Fatal("SwarmSession.Clone() aliased HandoffHistory")
	}
	for _, ln := range sess2.Lanes {
		if ln.InjectedContext != nil && ln.InjectedContext.OperatorNote == "mutated" {
			t.Fatal("SwarmAgentLane.Clone() aliased InjectedContext")
		}
	}

	// Verify dossier on dynamic lane reflects InjectedContext and HandoffHistory.
	dynDossier := BuildSwarmStageDossier(reloaded, nil, wsDir, SwarmRoleDynamic)
	if dynDossier.InjectedContext == nil || len(dynDossier.HandoffHistory) != 1 {
		t.Fatalf("expected dynamic dossier to expose InjectedContext and HandoffHistory: %+v", dynDossier)
	}

	// Verify HandoffHistory bound (max 32).
	boundSess := &SwarmSession{}
	for i := 0; i < 40; i++ {
		appendSwarmHandoffHistoryLocked(boundSess, SwarmContextHandoffRecord{
			SourceRole:  SwarmRoleStatic,
			TargetRoles: []string{SwarmRoleDynamic},
		})
	}
	if len(boundSess.HandoffHistory) != maxSwarmHandoffHistory {
		t.Fatalf("HandoffHistory len = %d, want capped at %d", len(boundSess.HandoffHistory), maxSwarmHandoffHistory)
	}

	// Verify exact JSON wire contract keys for SwarmStageDossier.
	rawDossier, err := json.Marshal(dynDossier)
	if err != nil {
		t.Fatalf("json.Marshal(dynDossier): %v", err)
	}
	var wire map[string]any
	if err := json.Unmarshal(rawDossier, &wire); err != nil {
		t.Fatalf("json.Unmarshal(dynDossier): %v", err)
	}
	for _, key := range []string{
		"case_id", "session_id", "role", "phase", "status", "verdict", "confidence",
		"model", "conclusion", "gate_status", "gate_reason", "step_count",
		"total_tokens", "duration_ms", "credibility", "process_steps",
		"evidence_groups", "artifact_groups", "recommended_downstream",
		"selectable_downstream", "injected_context", "handoff_history", "generated_at",
	} {
		if _, ok := wire[key]; !ok {
			t.Errorf("SwarmStageDossier JSON missing required contract key %q", key)
		}
	}
}

func TestSwarmStageDossierArtifactSecurityAllowlistAndSymlinkParent(t *testing.T) {
	wsDir := t.TempDir()
	wsFile := filepath.Join(wsDir, "scripts", "ok.py")
	if err := os.MkdirAll(filepath.Dir(wsFile), 0o700); err != nil {
		t.Fatalf("mkdir scripts: %v", err)
	}
	if err := os.WriteFile(wsFile, []byte("print('safe')\n"), 0o600); err != nil {
		t.Fatalf("write ok.py: %v", err)
	}

	// Real existing host files strictly OUTSIDE workspaceDir and OUTSIDE os.TempDir().
	outsideHostFile, err := filepath.Abs("swarm_handoff.go")
	if err != nil {
		t.Fatalf("Abs(swarm_handoff.go): %v", err)
	}
	outsideExplicitTarget, err := filepath.Abs("swarm_scheduler.go")
	if err != nil {
		t.Fatalf("Abs(swarm_scheduler.go): %v", err)
	}
	if _, err := os.Stat(outsideHostFile); err != nil {
		t.Fatalf("expected outsideHostFile to exist: %v", err)
	}

	// Symlinked parent directory under temp pointing to /etc (closes /tmp/linkdir/passwd bypass).
	symlinkParentBase := t.TempDir()
	linkEtcDir := filepath.Join(symlinkParentBase, "link_etc")
	if err := os.Symlink("/etc", linkEtcDir); err != nil {
		t.Fatalf("symlink /etc: %v", err)
	}
	etcHostsViaLink := filepath.Join(linkEtcDir, "hosts")
	etcPasswdViaLink := filepath.Join(linkEtcDir, "passwd")

	// Symlinked parent directory under temp pointing to outside host directory.
	linkHostDir := filepath.Join(symlinkParentBase, "link_host")
	if err := os.Symlink(filepath.Dir(outsideHostFile), linkHostDir); err != nil {
		t.Fatalf("symlink outside host dir: %v", err)
	}
	hostFileViaLink := filepath.Join(linkHostDir, filepath.Base(outsideHostFile))

	// Simulated sensitive user paths outside allowlist.
	homeDir, _ := os.UserHomeDir()
	sshKeyPath := filepath.Join(homeDir, ".ssh", "id_rsa")
	capConfigPath := filepath.Join(homeDir, ".cap", "ai.json")

	sess := &SwarmSession{
		ID:        "swm-sec",
		CaseID:    "case-sec",
		TargetAPK: etcHostsViaLink, // malicious TargetAPK via symlinked /etc parent must also be rejected!
		Lanes: []SwarmAgentLane{
			{
				Role:   SwarmRoleStatic,
				Phase:  1,
				Status: SwarmLaneStatusCompleted,
				Steps: []AgentStep{
					{Index: 1, Tool: "workspace_file", Status: "done", ToolArgs: map[string]any{"action": "read", "path": "scripts/ok.py"}},
					{Index: 2, Tool: "workspace_file", Status: "done", ToolArgs: map[string]any{"action": "read", "path": outsideHostFile}},
					{Index: 3, Tool: "workspace_file", Status: "done", ToolArgs: map[string]any{"action": "read", "path": etcHostsViaLink}},
					{Index: 4, Tool: "workspace_file", Status: "done", ToolArgs: map[string]any{"action": "read", "path": etcPasswdViaLink}},
					{Index: 5, Tool: "workspace_file", Status: "done", ToolArgs: map[string]any{"action": "read", "path": hostFileViaLink}},
					{Index: 6, Tool: "workspace_file", Status: "done", ToolArgs: map[string]any{"action": "read", "path": sshKeyPath}},
					{Index: 7, Tool: "workspace_file", Status: "done", ToolArgs: map[string]any{"action": "read", "path": capConfigPath}},
				},
			},
		},
		Blackboard: []SwarmBlackboardEntry{
			{
				ID:           "bb-sec-1",
				Role:         SwarmRoleStatic,
				Phase:        1,
				Kind:         "finding",
				Title:        "crafted paths",
				Value:        "probe",
				ArtifactPath: strings.Join([]string{outsideHostFile, etcHostsViaLink, hostFileViaLink, sshKeyPath, capConfigPath}, ", "),
			},
		},
	}

	caseObj := &notes.Case{
		ID:       "case-sec",
		TargetSO: outsideExplicitTarget, // explicit case TargetSO outside workspace/temp MUST be allowed!
	}

	dossier := BuildSwarmStageDossier(sess, caseObj, wsDir, SwarmRoleStatic)

	foundSafeWS := false
	foundExplicitTarget := false
	for _, g := range dossier.ArtifactGroups {
		for _, art := range g.Items {
			switch art.Path {
			case "scripts/ok.py":
				foundSafeWS = true
				if !art.ExistsOnDisk || !art.Verified || art.SHA256Prefix == "" {
					t.Errorf("expected workspace scripts/ok.py verified on disk, got %+v", art)
				}
			case outsideExplicitTarget:
				foundExplicitTarget = true
				if !art.ExistsOnDisk || !art.Verified || art.SHA256Prefix == "" || art.SizeBytes <= 0 {
					t.Errorf("expected explicit case TargetSO verified on disk, got %+v", art)
				}
			default:
				t.Errorf("unexpected outside/symlink-bypass artifact leaked into dossier: %+v", art)
			}
		}
	}
	if !foundSafeWS {
		t.Fatal("missing safe workspace artifact scripts/ok.py")
	}
	if !foundExplicitTarget {
		t.Fatal("missing allowlisted explicit TargetSO artifact")
	}
}

func TestSwarmCuratedContextConfidenceIntNormalization(t *testing.T) {
	wireJSON := `{
		"case_id": "case-int-conf",
		"target_roles": ["dynamic-debugger"],
		"curated_context": {
			"source_role": "static-analyst",
			"source_phase": 1,
			"source_verdict": "confirmed",
			"source_confidence": 94,
			"include_conclusion": true,
			"conclusion_excerpt": "Static mapping complete",
			"strict_grounding": true,
			"evidence": [
				{"id": "e1", "category": "symbols", "title": "low", "value": "0x1", "confidence": 1, "verified": true},
				{"id": "e2", "category": "symbols", "title": "neg", "value": "0x2", "confidence": -10, "verified": false},
				{"id": "e3", "category": "symbols", "title": "over", "value": "0x3", "confidence": 150, "verified": true}
			]
		}
	}`

	var req SwarmRunRequest
	if err := json.Unmarshal([]byte(wireJSON), &req); err != nil {
		t.Fatalf("json.Unmarshal integer confidence payload failed: %v", err)
	}
	norm := normalizeSwarmCuratedContext(req.CuratedContext, req.TargetRoles, true)
	if norm == nil {
		t.Fatal("normalizeSwarmCuratedContext returned nil")
	}
	if norm.SourceConfidence != 94 {
		t.Fatalf("SourceConfidence = %d, want 94", norm.SourceConfidence)
	}
	wantConfs := []int{1, 0, 100}
	if len(norm.Evidence) != len(wantConfs) {
		t.Fatalf("len(Evidence) = %d, want %d", len(norm.Evidence), len(wantConfs))
	}
	for i, want := range wantConfs {
		if norm.Evidence[i].Confidence != want {
			t.Errorf("Evidence[%d].Confidence = %d, want %d", i, norm.Evidence[i].Confidence, want)
		}
	}
}

func TestSwarmStageDossierPreviewArtifactSecurityAndRedaction(t *testing.T) {
	wsDir := t.TempDir()
	scriptsDir := filepath.Join(wsDir, "scripts")
	binariesDir := filepath.Join(wsDir, "binaries")
	if err := os.MkdirAll(scriptsDir, 0o700); err != nil {
		t.Fatalf("mkdir scripts: %v", err)
	}
	if err := os.MkdirAll(binariesDir, 0o700); err != nil {
		t.Fatalf("mkdir binaries: %v", err)
	}

	// 1. Text artifact containing secrets -> redacted preview.
	pyPath := filepath.Join(scriptsDir, "sign_verify.py")
	pyBody := "# clean-room signer\nAPI_KEY = \"sk-supersecret1234567890abcdef\"\nAUTH = \"Bearer tok_secret_payload_12345\"\nprint('ok')\n"
	if err := os.WriteFile(pyPath, []byte(pyBody), 0o600); err != nil {
		t.Fatalf("write sign_verify.py: %v", err)
	}

	// 2. Large text artifact > 64 KiB -> truncated cleanly.
	bigLog := filepath.Join(scriptsDir, "huge.log")
	if err := os.WriteFile(bigLog, []byte(strings.Repeat("LINE-OK\n", 10000)), 0o600); err != nil {
		t.Fatalf("write huge.log: %v", err)
	}

	// 3. Binary ELF .so artifact -> is_binary=true with safe summary, no NUL bytes.
	elfPath := filepath.Join(binariesDir, "libsign.so")
	elfBytes := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0}, make([]byte, 128)...)
	if err := os.WriteFile(elfPath, elfBytes, 0o600); err != nil {
		t.Fatalf("write libsign.so: %v", err)
	}

	// 4. Outside-allowlist file & symlink escape attempts.
	outsideFile, err := filepath.Abs("swarm_handoff.go")
	if err != nil {
		t.Fatalf("Abs(swarm_handoff.go): %v", err)
	}
	wsSymlink := filepath.Join(scriptsDir, "escape.py")
	if err := os.Symlink(outsideFile, wsSymlink); err != nil {
		t.Fatalf("symlink escape: %v", err)
	}
	linkParentBase := t.TempDir()
	linkEtc := filepath.Join(linkParentBase, "etc_link")
	if err := os.Symlink("/etc", linkEtc); err != nil {
		t.Fatalf("symlink /etc: %v", err)
	}

	sess := &SwarmSession{ID: "swm-prev", CaseID: "case-prev"}

	// Verify text preview + secret redaction.
	prevText := PreviewSwarmStageArtifact(sess, nil, wsDir, "scripts/sign_verify.py")
	if prevText.Error != "" {
		t.Fatalf("expected clean text preview, got error: %q", prevText.Error)
	}
	if prevText.IsBinary || prevText.Truncated {
		t.Fatalf("expected non-binary, non-truncated preview: %+v", prevText)
	}
	if strings.Contains(prevText.Content, "sk-supersecret1234567890abcdef") || strings.Contains(prevText.Content, "tok_secret_payload_12345") {
		t.Fatalf("secrets leaked in artifact preview: %q", prevText.Content)
	}
	if !strings.Contains(prevText.Content, "print('ok')") || prevText.SHA256Prefix == "" || prevText.SizeBytes != int64(len(pyBody)) {
		t.Fatalf("unexpected text preview metadata/content: %+v", prevText)
	}

	// Verify 64 KiB truncation.
	prevBig := PreviewSwarmStageArtifact(sess, nil, wsDir, "scripts/huge.log")
	if prevBig.Error != "" || !prevBig.Truncated || prevBig.IsBinary {
		t.Fatalf("expected truncated non-binary preview for huge.log, got %+v", prevBig)
	}
	if len(prevBig.Content) > maxArtifactPreviewBytes {
		t.Fatalf("truncated preview exceeded 64 KiB cap: len=%d", len(prevBig.Content))
	}

	// Verify binary ELF detection.
	prevBin := PreviewSwarmStageArtifact(sess, nil, wsDir, "binaries/libsign.so")
	if prevBin.Error != "" || !prevBin.IsBinary || prevBin.Truncated {
		t.Fatalf("expected binary preview for libsign.so, got %+v", prevBin)
	}
	if strings.ContainsRune(prevBin.Content, '\x00') || !strings.Contains(prevBin.Content, "ELF binary") {
		t.Fatalf("expected safe ELF summary without NUL bytes, got %q", prevBin.Content)
	}

	// Verify outside-allowlist, traversal, sensitive path, and symlink rejections.
	rejectedPaths := []string{
		outsideFile,
		"/etc/hosts",
		"../swarm_handoff.go",
		"scripts/escape.py",
		filepath.Join(linkEtc, "hosts"),
	}
	for _, badPath := range rejectedPaths {
		res := PreviewSwarmStageArtifact(sess, nil, wsDir, badPath)
		if res.Error == "" || res.Content != "" {
			t.Errorf("expected rejection for %q, got %+v", badPath, res)
		}
	}
}
