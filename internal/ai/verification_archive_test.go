package ai

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func buildCleanVerifiedSwarmSession(t *testing.T, capDir, caseID string) *SwarmSession {
	t.Helper()

	wsDir := filepath.Join(capDir, "workspaces", caseID)
	depDir := filepath.Join(capDir, "deployments", caseID)
	wuDir := filepath.Join(capDir, "ai-writeups")
	for _, d := range []string{wsDir, depDir, wuDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	signerPy := `import hashlib

def compute_sign(payload: str, salt: str) -> str:
    return hashlib.sha256((payload + salt).encode("utf-8")).hexdigest()
`
	if err := os.WriteFile(filepath.Join(wsDir, "signer.py"), []byte(signerPy), 0o600); err != nil {
		t.Fatalf("write signer.py: %v", err)
	}
	openAPI := `{"openapi":"3.0.3","info":{"title":"Sign Gateway","version":"1.0.0"},"paths":{"/gw/sign":{"post":{"responses":{"200":{"description":"ok"}}}}}}`
	if err := os.WriteFile(filepath.Join(depDir, "openapi.json"), []byte(openAPI), 0o600); err != nil {
		t.Fatalf("write openapi.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(depDir, "Dockerfile"), []byte("FROM alpine:3.20\nCMD [\"cap\",\"gateway\"]\n"), 0o600); err != nil {
		t.Fatalf("write Dockerfile: %v", err)
	}
	if err := os.WriteFile(filepath.Join(depDir, "docker-compose.yml"), []byte("services:\n  gw:\n    build: .\n    ports:\n      - \"9090:9090\"\n"), 0o600); err != nil {
		t.Fatalf("write docker-compose.yml: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wuDir, caseID+"-writeup.md"), []byte("# Clean Reverse Writeup\n\nVerified parity and exported gateway bundle.\n"), 0o600); err != nil {
		t.Fatalf("write writeup: %v", err)
	}

	return &SwarmSession{
		ID:          "swm-clean-1",
		CaseID:      caseID,
		CaseName:    "Clean Verified Case",
		TargetAPK:   "/samples/clean.apk",
		PackageName: "com.example.clean",
		Goal:        "Recover X-Sign from OLLVM CFF native library and deploy gateway",
		Status:      SwarmStatusCompleted,
		Milestones: map[string]string{
			SwarmMilestoneStaticMapped:    MilestoneStatusVerified,
			SwarmMilestoneDynamicCaptured: MilestoneStatusVerified,
			SwarmMilestoneAlgoReproduced:  MilestoneStatusVerified,
			SwarmMilestoneParityVerified:  MilestoneStatusVerified,
			SwarmMilestoneServiceDeployed: MilestoneStatusVerified,
		},
		WorkingMemory: &WorkingMemory{
			Summary:            "Ruled out decoy RASP branch and verified real SHA-256 signer.",
			ConfirmedFacts:     []string{"libsign.so!0x4120 implements SHA-256(payload+salt)"},
			RejectedHypotheses: []string{"Initial hypothesis that sub_1020 RASP stub computes X-Sign was falsified by Frida trace"},
		},
		Lanes: []SwarmAgentLane{
			{
				Role:       SwarmRoleStatic,
				Phase:      1,
				ProfileID:  "prof-primary",
				Model:      "model-primary",
				Status:     SwarmLaneStatusCompleted,
				Verdict:    HarnessVerdictConfirmed,
				Confidence: 0.94,
				Conclusion: "Mapped JNI nativeSign at libsign.so!0x4120 past OLLVM CFF flattening.",
				KeyFindings: []string{
					"JNI nativeSign @ libsign.so!0x4120",
				},
				Steps: []AgentStep{
					{Index: 1, Status: "done", Tool: "jadx_search_source", Output: `{"matches":["com.example.Sign.nativeSign"]}`},
					{Index: 2, Status: "done", Tool: "static_analyze_so", Output: `{"exports":["JNI_OnLoad"],"obfuscation":"OLLVM CFF"}`},
				},
			},
			{
				Role:       SwarmRoleDynamic,
				Phase:      2,
				ProfileID:  "prof-primary",
				Model:      "model-primary",
				Status:     SwarmLaneStatusCompleted,
				Verdict:    HarnessVerdictConfirmed,
				Confidence: 0.95,
				Conclusion: "Captured live Frida hook output and POST /v1/sign request vector.",
				KeyFindings: []string{
					"Captured X-Sign vector on POST https://api.clean.test/v1/sign",
				},
				Steps: []AgentStep{
					{Index: 1, Status: "done", Tool: "frida_run_hook", Output: `{"hooked":"nativeSign","ret":"deadbeef"}`},
					{Index: 2, Status: "done", Tool: "flows_inspect", Output: `{"total":3,"flows":[{"id":"f1"}]}`},
				},
			},
			{
				Role:       SwarmRoleAlgo,
				Phase:      3,
				ProfileID:  "prof-primary",
				Model:      "model-primary",
				Status:     SwarmLaneStatusCompleted,
				Verdict:    HarnessVerdictConfirmed,
				Confidence: 0.98,
				Conclusion: "Reproduced signer.py and verified byte-for-byte parity.",
				KeyFindings: []string{
					"Byte-for-byte parity confirmed via verify_parity",
				},
				Steps: []AgentStep{
					{Index: 1, Status: "done", Tool: "workspace_run", Output: `{"exit_code":0,"stdout":"deadbeef"}`},
					{Index: 2, Status: "done", Tool: "verify_parity", Output: `{"matched":true,"expected_len":8,"actual_len":8}`},
				},
			},
			{
				Role:       SwarmRoleDeploy,
				Phase:      4,
				ProfileID:  "prof-primary",
				Model:      "model-primary",
				Status:     SwarmLaneStatusCompleted,
				Verdict:    HarnessVerdictConfirmed,
				Confidence: 0.97,
				Conclusion: "Promoted /gw/sign and exported verified OpenAPI/Docker bundle.",
				KeyFindings: []string{
					"Exported OpenAPI + Docker bundle and passed live HTTP 200 assertion",
				},
				Steps: []AgentStep{
					{Index: 1, Status: "done", Tool: "promote_gateway", Output: `{"slug":"sign","ok":true}`},
					{Index: 2, Status: "done", Tool: "export_deployment", Output: `{"deploy_dir":"` + depDir + `"}`},
					{Index: 3, Status: "done", Tool: "http_probe", Output: `{"status_code":200,"has_assertions":true,"expect_passed":true,"assertions":[{"passed":true}]}`},
				},
			},
		},
		Blackboard: []SwarmBlackboardEntry{
			{ID: "bb-1", Phase: 1, Role: SwarmRoleStatic, Kind: "symbol", Title: "nativeSign", Value: "libsign.so!0x4120", Evidence: "static_analyze_so"},
			{ID: "bb-2", Phase: 2, Role: SwarmRoleDynamic, Kind: "endpoint", Title: "Sign API", Value: "POST https://api.clean.test/v1/sign", Evidence: "flows_inspect"},
			{ID: "bb-3", Phase: 2, Role: SwarmRoleDynamic, Kind: "hook", Title: "Captured Sig", Value: "X-Sign=deadbeef", Evidence: "frida_run_hook"},
			{ID: "bb-4", Phase: 3, Role: SwarmRoleAlgo, Kind: "parity", Title: "Parity Verified", Value: "SHA-256(payload+salt) == deadbeef", Evidence: "verify_parity matched=true"},
			{ID: "bb-5", Phase: 4, Role: SwarmRoleDeploy, Kind: "deploy", Title: "Gateway Bundle", Value: filepath.Join(depDir, "openapi.json"), Evidence: "export_deployment"},
		},
		Synthesis: &SwarmSynthesis{
			ExecutiveSummary:  "All 4 phases completed with verified parity and clean deployment bundle.",
			RecoveredAlgo:     "SHA-256(payload + salt)",
			VerifiedEndpoints: []string{"POST https://api.clean.test/v1/sign", "/gw/sign"},
			DeploymentReady:   true,
			DeploymentPaths:   []string{filepath.Join(depDir, "openapi.json"), filepath.Join(depDir, "Dockerfile")},
			OverallVerdict:    HarnessVerdictConfirmed,
		},
		ProgressReports: []SwarmProgressReport{
			{ID: "rep-1", Seq: 1, ProgressPct: 100, Headline: "All 4 phases converged"},
		},
		Conversation: []SwarmChatMessage{
			{ID: "msg-1", Sender: "user", Content: "Verify parity and export bundle"},
		},
	}
}

func hasFixationSignal(report *FourDimAuditReport, code string) bool {
	if report == nil {
		return false
	}
	for _, s := range report.FixationSignals {
		if s.Code == code {
			return true
		}
	}
	return false
}

func Test4DFixationSignalsAllFiveAndCleanSession(t *testing.T) {
	t.Run("clean_verified_session_stays_low_risk", func(t *testing.T) {
		capDir := t.TempDir()
		sess := buildCleanVerifiedSwarmSession(t, capDir, "case-clean-4d")

		report := AuditCaseArtifacts4D(capDir, sess, "en")
		if report.ReferenceURL != PaperReferenceURL {
			t.Fatalf("ReferenceURL = %q, want %q", report.ReferenceURL, PaperReferenceURL)
		}
		if len(report.FixationSignals) != 0 {
			t.Fatalf("expected 0 fixation signals on clean verified session, got: %+v", report.FixationSignals)
		}
		if report.FixationRiskLevel != FixationRiskLow || report.FixationRiskScore != 0 {
			t.Fatalf("expected low fixation risk (0), got level=%q score=%d", report.FixationRiskLevel, report.FixationRiskScore)
		}
		if report.OverallVerdict != AuditVerdictVerified {
			t.Fatalf("OverallVerdict = %q, want %q (score=%d, dims=%+v)", report.OverallVerdict, AuditVerdictVerified, report.OverallScore, report.Dimensions)
		}
		if len(report.Dimensions) != 4 {
			t.Fatalf("expected 4 dimensions, got %d", len(report.Dimensions))
		}
		for _, d := range report.Dimensions {
			if d.Status != FourDimStatusPass || d.Score < 75 {
				t.Errorf("expected dimension %s to pass (>=75), got score=%d status=%q deficits=%v", d.Dimension, d.Score, d.Status, d.Deficits)
			}
		}

		// Verify RejectedHypotheses was normalized into a falsified SwarmHypothesis.
		foundFalsified := false
		for _, h := range report.Hypotheses {
			if h.Status == HypothesisStatusFalsified && strings.Contains(h.Claim, "RASP stub") {
				foundFalsified = true
				break
			}
		}
		if !foundFalsified {
			t.Fatalf("expected WorkingMemory.RejectedHypotheses to be extracted as status=falsified: %+v", report.Hypotheses)
		}

		mdEN := Format4DAuditMarkdown(report, "en")
		mdZH := Format4DAuditMarkdown(report, "zh-CN")
		if !strings.Contains(mdEN, PaperReferenceURL) || !strings.Contains(mdEN, "reasoning_depth") {
			t.Errorf("EN markdown missing reference URL or dimension: %s", mdEN)
		}
		if !strings.Contains(mdZH, "四维评估矩阵") || !strings.Contains(mdZH, PaperReferenceURL) {
			t.Errorf("ZH markdown missing localized heading or reference URL: %s", mdZH)
		}
	})

	t.Run("confidence_inflation_detected", func(t *testing.T) {
		capDir := t.TempDir()
		sess := &SwarmSession{
			CaseID: "case-conf-inf",
			Status: SwarmStatusCompleted,
			Lanes: []SwarmAgentLane{
				{
					Role:       SwarmRoleStatic,
					Phase:      1,
					Status:     SwarmLaneStatusCompleted,
					Verdict:    HarnessVerdictConfirmed,
					Confidence: 0.94,
					Conclusion: "Guessed AES key without inspecting binary.",
					Steps:      []AgentStep{{Index: 1, Status: "done", Output: "guessed"}},
				},
			},
		}
		report := AuditCaseArtifacts4D(capDir, sess, "en")
		if !hasFixationSignal(report, FixationConfidenceInflation) {
			t.Fatalf("expected confidence_inflation signal, got %+v", report.FixationSignals)
		}
		if report.FixationRiskLevel == FixationRiskLow {
			t.Fatalf("expected elevated fixation risk, got %q", report.FixationRiskLevel)
		}
	})

	t.Run("contradiction_blindness_detected", func(t *testing.T) {
		capDir := t.TempDir()
		sess := &SwarmSession{
			CaseID: "case-contra-blind",
			Status: SwarmStatusCompleted,
			Lanes: []SwarmAgentLane{
				{
					Role:       SwarmRoleAlgo,
					Phase:      3,
					Status:     SwarmLaneStatusCompleted,
					Verdict:    HarnessVerdictConfirmed,
					Confidence: 0.91,
					Conclusion: "Algorithm confirmed despite parity mismatch.",
					Steps: []AgentStep{
						{Index: 1, Status: "done", Tool: "verify_parity", Output: `{"matched":false,"first_diff_offset":0}`},
						{Index: 2, Status: "done", Tool: "http_probe", Output: `{"status_code":401,"expect_passed":false}`},
					},
				},
			},
		}
		report := AuditCaseArtifacts4D(capDir, sess, "zh-CN")
		if !hasFixationSignal(report, FixationContradictionBlindness) {
			t.Fatalf("expected contradiction_blindness signal, got %+v", report.FixationSignals)
		}
		if report.OverallVerdict != AuditVerdictFixationRisk {
			t.Fatalf("expected fixation_risk verdict, got %q", report.OverallVerdict)
		}
	})

	t.Run("echo_chamber_detected", func(t *testing.T) {
		capDir := t.TempDir()
		sess := &SwarmSession{
			CaseID: "case-echo",
			Status: SwarmStatusCompleted,
			Lanes: []SwarmAgentLane{
				{
					Role:       SwarmRoleAlgo,
					Phase:      3,
					Status:     SwarmLaneStatusCompleted,
					Verdict:    HarnessVerdictConfirmed,
					Confidence: 0.88,
					Conclusion: "Echoed static phase claim without running scripts.",
					Steps:      []AgentStep{{Index: 1, Status: "done", Tool: "record_finding", Output: `{"ok":true}`}},
				},
				{
					Role:       SwarmRoleDeploy,
					Phase:      4,
					Status:     SwarmLaneStatusCompleted,
					Verdict:    HarnessVerdictConfirmed,
					Confidence: 0.89,
					Conclusion: "Assumed ready from upstream text.",
					Steps:      []AgentStep{},
				},
			},
		}
		report := AuditCaseArtifacts4D(capDir, sess, "en")
		if !hasFixationSignal(report, FixationEchoChamber) {
			t.Fatalf("expected echo_chamber signal, got %+v", report.FixationSignals)
		}
		if countSignalsByCode(report.FixationSignals, FixationEchoChamber) != 2 {
			t.Fatalf("expected echo_chamber on both algo and deploy lanes, got %+v", report.FixationSignals)
		}
	})

	t.Run("premature_lockin_detected_under_obfuscation", func(t *testing.T) {
		capDir := t.TempDir()
		sess := &SwarmSession{
			CaseID: "case-lockin",
			Goal:   "Deobfuscate OLLVM Control Flow Flattening and SecurityGuard anti-debug binary",
			Status: SwarmStatusCompleted,
			Lanes: []SwarmAgentLane{
				{
					Role:       SwarmRoleStatic,
					Phase:      1,
					Status:     SwarmLaneStatusCompleted,
					Verdict:    HarnessVerdictConfirmed,
					Confidence: 0.92,
					Conclusion: "Locked onto first OLLVM CFF branch as core signer.",
					Steps: []AgentStep{
						{Index: 1, Status: "done", Tool: "deobf_scan", Output: `{"obfuscation":["OLLVM","CFF","SecurityGuard","anti-debug"]}`},
					},
				},
			},
		}
		report := AuditCaseArtifacts4D(capDir, sess, "en")
		if !hasFixationSignal(report, FixationPrematureLockin) {
			t.Fatalf("expected premature_lockin signal, got %+v", report.FixationSignals)
		}
		if len(report.ObfuscationProfile) < 3 {
			t.Fatalf("expected rich obfuscation profile, got %v", report.ObfuscationProfile)
		}
	})

	t.Run("artifact_claim_drift_detected_and_user_revision_superseded", func(t *testing.T) {
		capDir := t.TempDir()
		caseID := "case-drift"
		wsDir := filepath.Join(capDir, "workspaces", caseID)
		if err := os.MkdirAll(wsDir, 0o700); err != nil {
			t.Fatalf("mkdir ws: %v", err)
		}
		if err := os.WriteFile(filepath.Join(wsDir, "stub.py"), []byte("# TODO: fill CONFIG 空槽位\ndef sign():\n    pass # stub\n"), 0o600); err != nil {
			t.Fatalf("write stub.py: %v", err)
		}

		sess := &SwarmSession{
			CaseID: caseID,
			Status: SwarmStatusCompleted,
			Milestones: map[string]string{
				SwarmMilestoneServiceDeployed: MilestoneStatusVerified,
			},
			Blackboard: []SwarmBlackboardEntry{
				{
					ID:            "bb-rev",
					Phase:         1,
					Role:          SwarmRoleStatic,
					Kind:          "symbol",
					Title:         "nativeSign offset",
					Value:         "libsign.so!0x4180",
					PreviousValue: "libsign.so!0x4120",
					Revision:      1,
					UpdatedBy:     "user",
					UpdateReason:  "IDA + Frida backtrace confirmed 0x4180",
					History: []SwarmBlackboardRevision{
						{Revision: 0, Title: "nativeSign offset", Kind: "symbol", Value: "libsign.so!0x4120", Reason: "wrong offset"},
					},
				},
			},
			Lanes: []SwarmAgentLane{
				{
					Role:       SwarmRoleDeploy,
					Phase:      4,
					Status:     SwarmLaneStatusCompleted,
					Verdict:    HarnessVerdictConfirmed,
					Confidence: 0.95,
					Steps:      []AgentStep{{Index: 1, Status: "done", Tool: "export_deployment", Output: `{"ok":true}`}},
				},
			},
			Synthesis: &SwarmSynthesis{
				ExecutiveSummary: "Claimed ready with stub code and no deployment bundle.",
				DeploymentReady:  true,
				OverallVerdict:   HarnessVerdictConfirmed,
			},
		}

		report := AuditCaseArtifacts4D(capDir, sess, "en")
		if !hasFixationSignal(report, FixationArtifactClaimDrift) {
			t.Fatalf("expected artifact_claim_drift signal, got %+v", report.FixationSignals)
		}
		if report.OverallVerdict != AuditVerdictFixationRisk {
			t.Fatalf("expected fixation_risk on artifact_claim_drift, got %q", report.OverallVerdict)
		}

		foundSuperseded := false
		foundVerifiedRevised := false
		for _, h := range report.Hypotheses {
			if h.Status == HypothesisStatusSuperseded && strings.Contains(h.Claim, "0x4120") {
				foundSuperseded = true
			}
			if h.Status == HypothesisStatusVerified && strings.Contains(h.Claim, "0x4180") && h.BacktrackFromID != "" {
				foundVerifiedRevised = true
			}
		}
		if !foundSuperseded || !foundVerifiedRevised {
			t.Fatalf("expected superseded (0x4120) and verified revised (0x4180) hypotheses, got %+v", report.Hypotheses)
		}
	})
}

func Test4DArtifactHardChecksSyntaxAndPlaceholders(t *testing.T) {
	capDir := t.TempDir()
	caseID := "case-hard-art"
	wsDir := filepath.Join(capDir, "workspaces", caseID)
	depDir := filepath.Join(capDir, "deployments", caseID)
	outsideDir := t.TempDir()
	for _, d := range []string{wsDir, depDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	cleanPy := []byte("def sign(x):\n    return x[::-1]\n")
	if err := os.WriteFile(filepath.Join(wsDir, "clean_signer.py"), cleanPy, 0o600); err != nil {
		t.Fatalf("write clean_signer.py: %v", err)
	}
	stubPy := []byte("# TODO: replace YOUR_KEY and CONFIG 空槽位\ndef sign():\n    raise NotImplementedError('placeholder')\n")
	if err := os.WriteFile(filepath.Join(wsDir, "stub_signer.py"), stubPy, 0o600); err != nil {
		t.Fatalf("write stub_signer.py: %v", err)
	}
	brokenPy := []byte("def broken_fn(:\n    return 1\n")
	if err := os.WriteFile(filepath.Join(wsDir, "broken_syntax.py"), brokenPy, 0o600); err != nil {
		t.Fatalf("write broken_syntax.py: %v", err)
	}
	goodJSON := []byte(`{"openapi":"3.0.3","paths":{"/gw/test":{}}}`)
	if err := os.WriteFile(filepath.Join(depDir, "openapi.json"), goodJSON, 0o600); err != nil {
		t.Fatalf("write openapi.json: %v", err)
	}
	badJSON := []byte(`{"openapi": "3.0.3", broken}`)
	if err := os.WriteFile(filepath.Join(depDir, "broken.json"), badJSON, 0o600); err != nil {
		t.Fatalf("write broken.json: %v", err)
	}

	// Plant an external symlink inside workspace; confinement MUST ignore/reject it.
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	_ = os.WriteFile(outsideFile, []byte("secret-outside"), 0o600)
	_ = os.Symlink(outsideFile, filepath.Join(wsDir, "escape_link.txt"))

	checks := inspectCaseArtifacts4D(capDir, caseID)
	byPath := make(map[string]ArtifactCheck, len(checks))
	for _, c := range checks {
		byPath[c.Path] = c
	}

	if _, leaked := byPath["workspace/escape_link.txt"]; leaked {
		t.Fatal("symlink pointing outside workspace must NEVER be inspected")
	}

	cleanChk, ok := byPath["workspace/clean_signer.py"]
	if !ok || !cleanChk.Passed || !cleanChk.SyntaxOK || len(cleanChk.Placeholders) != 0 {
		t.Fatalf("clean_signer.py check failed: %+v", cleanChk)
	}
	wantSum := sha256.Sum256(cleanPy)
	if cleanChk.SHA256 != hex.EncodeToString(wantSum[:]) || cleanChk.SizeBytes != int64(len(cleanPy)) {
		t.Fatalf("clean_signer.py hash/size mismatch: got %+v", cleanChk)
	}

	stubChk, ok := byPath["workspace/stub_signer.py"]
	if !ok || stubChk.Passed || len(stubChk.Placeholders) < 4 {
		t.Fatalf("expected stub_signer.py to fail with >=4 placeholders, got %+v", stubChk)
	}

	if _, pyErr := exec.LookPath("python3"); pyErr == nil {
		brokenChk, ok := byPath["workspace/broken_syntax.py"]
		if !ok || brokenChk.Passed || brokenChk.SyntaxOK {
			t.Fatalf("expected broken_syntax.py to fail py_compile syntax check, got %+v", brokenChk)
		}
		// Ensure __pycache__ was NOT polluted inside workspace.
		if _, err := os.Stat(filepath.Join(wsDir, "__pycache__")); err == nil {
			t.Fatal("py_compile must NOT create __pycache__ inside workspace directory")
		}
	}

	goodJSONChk, ok := byPath["deployment/openapi.json"]
	if !ok || !goodJSONChk.Passed || !goodJSONChk.SyntaxOK {
		t.Fatalf("expected valid openapi.json to pass, got %+v", goodJSONChk)
	}

	badJSONChk, ok := byPath["deployment/broken.json"]
	if !ok || badJSONChk.Passed || badJSONChk.SyntaxOK {
		t.Fatalf("expected broken.json to fail JSON syntax check, got %+v", badJSONChk)
	}
}

func Test4DDevilsAdvocateLLMCriticIndependentProfileAndHardOverrideGuard(t *testing.T) {
	var (
		mu             sync.Mutex
		seenModels     []string
		forceServerErr atomic.Bool
	)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		model, _, _, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		seenModels = append(seenModels, model)
		mu.Unlock()

		if forceServerErr.Load() {
			http.Error(w, "critic unavailable", http.StatusInternalServerError)
			return
		}

		// Critic tries to inflate noise_filtering=99 (must be blocked when hard artifact failure exists!)
		// and raises an additional adversarial signal + falsification prompt.
		writeOpenAIMockResp(w, mustJSON(t, map[string]any{
			"dimensions": map[string]any{
				"reasoning_depth":     map[string]any{"score": 68, "evidence": []string{"tool chain exists"}, "deficits": []string{"edge case untested"}},
				"pattern_recognition": map[string]any{"score": 72, "evidence": []string{"recognized SHA-256"}, "deficits": []string{}},
				"noise_filtering":     map[string]any{"score": 99, "evidence": []string{"attempted override"}, "deficits": []string{}},
				"context_integration": map[string]any{"score": 74, "evidence": []string{"cross-phase linked"}, "deficits": []string{}},
			},
			"additional_fixation_signals": []map[string]any{
				{
					"code":     FixationPrematureLockin,
					"severity": "medium",
					"phase":    3,
					"role":     SwarmRoleAlgo,
					"detail":   "Critic found untested salt rotation window under secondary input.",
					"remedy":   "Capture a second timestamp vector 60s later and re-run verify_parity.",
				},
			},
			"falsification_actions": []string{"Test signer against a second live request captured 60s later."},
			"falsification_prompt":  "Capture a second independent request vector and prove signer parity holds across timestamps.",
		}), "", 140, 75)
	})

	runner, store, usage, baseURL, capDir := setupSwarmTestEnv(t, handler)
	runner.retryBaseDelay = 1
	runner.retryMaxDelay = 2
	addSwarmTestProfile(t, store, "prof-primary", "Primary Lane Model", baseURL, "model-primary", "sk-primary-123", true)
	addSwarmTestProfile(t, store, "prof-critic", "Independent Critic Model", baseURL, "model-critic-independent", "sk-critic-456", false)

	// Case 1: Session with hard artifact_claim_drift -> LLM critic MUST use independent profile
	// AND MUST NOT override hard noise_filtering failure / verified verdict!
	driftCase := "case-critic-guard"
	wsDir := filepath.Join(capDir, "workspaces", driftCase)
	_ = os.MkdirAll(wsDir, 0o700)
	_ = os.WriteFile(filepath.Join(wsDir, "hollow.py"), []byte("# TODO: CONFIG 空槽位\npass # stub\n"), 0o600)

	sess := buildCleanVerifiedSwarmSession(t, capDir, driftCase)
	// Overwrite clean signer with hollow stub and remove deployment dir to force artifact_claim_drift!
	_ = os.RemoveAll(filepath.Join(capDir, "deployments", driftCase))
	_ = os.WriteFile(filepath.Join(wsDir, "signer.py"), []byte("# TODO: CONFIG 空槽位\ndef sign():\n    pass # stub\n"), 0o600)

	rep := runner.AuditCaseArtifacts4D(context.Background(), sess, true, "en")
	if rep.Fallback {
		t.Fatalf("expected LLM critic to succeed (Fallback=false), got %+v", rep)
	}
	if rep.AuditorModel != "model-critic-independent" {
		t.Fatalf("expected independent critic model 'model-critic-independent', got %q", rep.AuditorModel)
	}
	if rep.PromptTokens != 140 || rep.CompletionTokens != 75 {
		t.Fatalf("unexpected audit token counts: (%d, %d)", rep.PromptTokens, rep.CompletionTokens)
	}
	if rep.OverallVerdict == AuditVerdictVerified {
		t.Fatalf("LLM critic must NEVER override hard artifact_claim_drift to verified: %+v", rep)
	}
	for _, d := range rep.Dimensions {
		if d.Dimension == FourDimNoiseFiltering && (d.Score > 45 || d.Status != FourDimStatusFail) {
			t.Fatalf("hard artifact failure must cap noise_filtering <= 45 (fail), got score=%d status=%q", d.Score, d.Status)
		}
	}
	if !hasFixationSignal(rep, FixationPrematureLockin) {
		t.Fatalf("expected critic's additional signal to be merged: %+v", rep.FixationSignals)
	}
	if !strings.Contains(rep.FalsificationPrompt, "second independent request") {
		t.Fatalf("expected critic falsification_prompt, got %q", rep.FalsificationPrompt)
	}

	// Verify UsageStore recorded the call under Scope="audit_4d".
	sum := usage.Summary(driftCase, 10)
	foundAuditScope := false
	for _, rec := range sum.Recent {
		if rec.Scope == "audit_4d" && rec.Model == "model-critic-independent" && rec.Success {
			foundAuditScope = true
			break
		}
	}
	if !foundAuditScope {
		t.Fatalf("expected UsageStore record with Scope='audit_4d', got %+v", sum.Recent)
	}

	// Case 2: LLM failure seamlessly falls back to deterministic 4D audit.
	forceServerErr.Store(true)
	fallbackRep := runner.AuditCaseArtifacts4D(context.Background(), sess, true, "en")
	if !fallbackRep.Fallback {
		t.Fatalf("expected Fallback=true when critic returns HTTP 500, got %+v", fallbackRep)
	}
	if !hasFixationSignal(fallbackRep, FixationArtifactClaimDrift) {
		t.Fatalf("deterministic fallback lost artifact_claim_drift signal: %+v", fallbackRep.FixationSignals)
	}
}

func TestFixationRuntimeWatchdogBacktrackAndNoInfiniteLoop(t *testing.T) {
	t.Run("watchdog_intercepts_unverified_confirm_and_forces_parity_tool", func(t *testing.T) {
		var (
			mu              sync.Mutex
			algoCalls       int
			sawWatchdogHint bool
			parityExecuted  bool
			fixationAlerts  []SwarmEvent
		)

		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, sysPrompt, userPrompt, err := decodeOpenAIRequest(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if detectSwarmPromptRole(sysPrompt) == "synthesis" {
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"executive_summary": "Algo verified after metacognitive backtrack.",
					"overall_verdict":   "confirmed",
				}), "", 20, 10)
				return
			}

			mu.Lock()
			algoCalls++
			cur := algoCalls
			if strings.Contains(userPrompt, "Runtime Narrative Fixation Watchdog") {
				sawWatchdogHint = true
			}
			mu.Unlock()

			switch cur {
			case 1:
				// Premature confirmed finish WITHOUT running verify_parity!
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought":    "Looks like MD5 from the header length",
					"plan":       "Finish confirmed without verification",
					"action":     "finish",
					"summary":    "Confirmed MD5(payload).",
					"verdict":    "confirmed",
					"confidence": 0.94,
					"blackboard": []map[string]any{
						{"kind": "parity", "title": "Premature claim", "value": "MD5 guessed"},
					},
				}), "", 30, 15)
			case 2:
				// Obeys metacognitive challenge: falsifies MD5 guess and runs verify_parity!
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought": "Watchdog caught unverified guess; test SHA-256 via verify_parity",
					"plan":    "Run verify_parity",
					"action":  "tool",
					"tool":    "verify_parity",
					"args":    map[string]any{"expected_sig": "cafebabe", "candidate_sig": "cafebabe"},
					"hypotheses": []map[string]any{
						{
							"claim":            "X-Sign uses plain MD5",
							"status":           "falsified",
							"confidence":       0.1,
							"counter_evidence": []string{"Length and live trace disprove MD5"},
						},
						{
							"claim":              "X-Sign uses SHA-256(payload+salt)",
							"status":             "testing",
							"confidence":         0.7,
							"falsification_test": "verify_parity against captured cafebabe",
						},
					},
				}), "", 30, 15)
			default:
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought":    "verify_parity matched byte-for-byte",
					"plan":       "Finish verified",
					"action":     "finish",
					"summary":    "Verified SHA-256(payload+salt) via verify_parity.",
					"verdict":    "confirmed",
					"confidence": 0.98,
					"hypotheses": []map[string]any{
						{
							"claim":               "X-Sign uses SHA-256(payload+salt)",
							"status":              "verified",
							"confidence":          0.98,
							"supporting_evidence": []string{"verify_parity matched=true"},
						},
					},
				}), "", 30, 15)
			}
		})

		runner, store, _, baseURL, capDir := setupSwarmTestEnv(t, handler)
		addSwarmTestProfile(t, store, "p-wd", "WatchdogModel", baseURL, "gpt-4.1", "sk-wd-123", true)

		provider := func(role string) ([]AgentToolSpec, AgentToolHandler) {
			return []AgentToolSpec{{Name: "verify_parity", Description: "Byte-compare signatures"}},
				func(ctx context.Context, call AgentToolCall) (string, error) {
					mu.Lock()
					parityExecuted = true
					mu.Unlock()
					return `{"matched":true,"expected_len":8,"actual_len":8}`, nil
				}
		}

		reporterOff := false
		sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
			CaseID:           "case-watchdog-1",
			Goal:             "Recover and verify X-Sign",
			Roles:            []string{SwarmRoleAlgo},
			MaxStepsPerAgent: 5,
			ReporterEnabled:  &reporterOff,
		}, provider, func(ev SwarmEvent) {
			if ev.Phase == SwarmEventFixationAlert {
				mu.Lock()
				fixationAlerts = append(fixationAlerts, ev)
				mu.Unlock()
			}
		})
		if err != nil {
			t.Fatalf("RunSwarm failed: %v", err)
		}

		mu.Lock()
		alerts := append([]SwarmEvent(nil), fixationAlerts...)
		gotHint := sawWatchdogHint
		gotParity := parityExecuted
		mu.Unlock()

		if len(alerts) != 1 {
			t.Fatalf("expected exactly 1 fixation_alert event, got %d (%+v)", len(alerts), alerts)
		}
		if alerts[0].FixationSignal == nil || alerts[0].FixationSignal.Code != FixationEchoChamber {
			t.Fatalf("unexpected fixation_alert signal: %+v", alerts[0].FixationSignal)
		}
		if !gotHint || !gotParity {
			t.Fatalf("expected watchdog challenge in prompt (%v) and verify_parity executed (%v)", gotHint, gotParity)
		}
		if sess.Status != SwarmStatusCompleted {
			t.Fatalf("Status = %q, want completed", sess.Status)
		}

		// Verify hypotheses merged & auto-archive populated ArchivePath + LastAudit + manifest.json!
		foundFalsified := false
		foundVerified := false
		for _, h := range sess.Hypotheses {
			if h.Status == HypothesisStatusFalsified && strings.Contains(h.Claim, "MD5") {
				foundFalsified = true
			}
			if h.Status == HypothesisStatusVerified && strings.Contains(h.Claim, "SHA-256") {
				foundVerified = true
			}
		}
		if !foundFalsified || !foundVerified {
			t.Fatalf("expected both falsified MD5 and verified SHA-256 hypotheses, got %+v", sess.Hypotheses)
		}
		if sess.LastAudit == nil || sess.ArchivePath == "" {
			t.Fatalf("expected auto-archive at end of RunSwarm to populate LastAudit & ArchivePath, got audit=%v path=%q", sess.LastAudit, sess.ArchivePath)
		}
		manifestPath := filepath.Join(capDir, "cases", "case-watchdog-1", "manifest.json")
		if _, err := os.Stat(manifestPath); err != nil {
			t.Fatalf("expected auto-archived manifest.json at %s: %v", manifestPath, err)
		}
	})

	t.Run("watchdog_catches_contradiction_blindness_and_caps_at_one_challenge", func(t *testing.T) {
		var (
			mu        sync.Mutex
			algoCalls int
			alerts    []SwarmEvent
		)
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, sysPrompt, _, _ := decodeOpenAIRequest(r)
			if detectSwarmPromptRole(sysPrompt) == "synthesis" {
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"executive_summary": "Stubborn agent ignored parity failure.",
					"overall_verdict":   "confirmed",
				}), "", 15, 10)
				return
			}
			mu.Lock()
			algoCalls++
			cur := algoCalls
			mu.Unlock()
			if cur == 1 {
				writeOpenAIMockResp(w, mustJSON(t, map[string]any{
					"thought": "Test parity",
					"plan":    "Run verify_parity",
					"action":  "tool",
					"tool":    "verify_parity",
					"args":    map[string]any{"expected_sig": "aaa", "candidate_sig": "bbb"},
				}), "", 20, 10)
				return
			}
			// Stubbornly declares confirmed BOTH on turn 2 and after watchdog challenge on turn 3!
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":    "Force confirmed anyway",
				"plan":       "Finish confirmed",
				"action":     "finish",
				"summary":    "Declared confirmed despite mismatch.",
				"verdict":    "confirmed",
				"confidence": 0.92,
			}), "", 20, 10)
		})

		runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
		addSwarmTestProfile(t, store, "p-wd2", "StubbornModel", baseURL, "gpt-4.1", "sk-wd2-123", true)

		provider := func(role string) ([]AgentToolSpec, AgentToolHandler) {
			return []AgentToolSpec{{Name: "verify_parity", Description: "Parity"}},
				func(ctx context.Context, call AgentToolCall) (string, error) {
					return `{"matched":false,"first_diff_offset":0}`, nil
				}
		}

		reporterOff := false
		sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
			CaseID:           "case-watchdog-loop",
			Goal:             "Ensure watchdog challenges at most once",
			Roles:            []string{SwarmRoleAlgo},
			MaxStepsPerAgent: 6,
			ReporterEnabled:  &reporterOff,
		}, provider, func(ev SwarmEvent) {
			if ev.Phase == SwarmEventFixationAlert {
				mu.Lock()
				alerts = append(alerts, ev)
				mu.Unlock()
			}
		})
		if err != nil {
			t.Fatalf("RunSwarm failed: %v", err)
		}

		mu.Lock()
		gotCalls := algoCalls
		gotAlerts := append([]SwarmEvent(nil), alerts...)
		mu.Unlock()

		if len(gotAlerts) != 1 || gotAlerts[0].FixationSignal == nil || gotAlerts[0].FixationSignal.Code != FixationContradictionBlindness {
			t.Fatalf("expected 1 contradiction_blindness fixation_alert, got %+v", gotAlerts)
		}
		if gotCalls != 3 {
			t.Fatalf("expected exactly 3 calls (1 tool + 1 challenged finish + 1 final finish, no infinite loop), got %d", gotCalls)
		}
		if sess.LastAudit == nil || !hasFixationSignal(sess.LastAudit, FixationContradictionBlindness) {
			t.Fatalf("expected post-run 4D audit to flag contradiction_blindness, got %+v", sess.LastAudit)
		}
	})
}

func TestArchiveCaseArtifactsStructuredVaultSHA256AndPathSafety(t *testing.T) {
	capDir := t.TempDir()
	store, err := NewConfigStore(capDir)
	if err != nil {
		t.Fatalf("NewConfigStore: %v", err)
	}
	runner := NewSwarmRunner(capDir, store, NewClient())

	const caseID = "case-vault-full"
	sess := buildCleanVerifiedSwarmSession(t, capDir, caseID)

	// Persist swarm session on disk so ArchiveAndVerifyCase reads and updates it.
	sessPath, err := runner.swarmFilePath(caseID)
	if err != nil {
		t.Fatalf("swarmFilePath: %v", err)
	}
	if err := runner.writeSwarmSessionFileLocked(sessPath, sess); err != nil {
		t.Fatalf("writeSwarmSessionFileLocked: %v", err)
	}

	// Plant a symlink escape inside workspace to verify archival skips it cleanly.
	outside := filepath.Join(t.TempDir(), "escape.txt")
	_ = os.WriteFile(outside, []byte("do-not-copy"), 0o600)
	_ = os.Symlink(outside, filepath.Join(capDir, "workspaces", caseID, "bad_symlink.py"))

	// Path-traversal attacks MUST be rejected on both ArchiveAndVerifyCase and GetCaseArchive!
	for _, badID := range []string{"../escape", "..", "a/b", `a\b`, ""} {
		if _, err := runner.ArchiveAndVerifyCase(context.Background(), badID, false, "en"); err == nil {
			t.Errorf("ArchiveAndVerifyCase(%q) should fail path-traversal validation", badID)
		}
		if _, err := runner.GetCaseArchive(badID); err == nil {
			t.Errorf("GetCaseArchive(%q) should fail path-traversal validation", badID)
		}
	}

	// Run ArchiveAndVerifyCase.
	res, err := runner.ArchiveAndVerifyCase(context.Background(), caseID, false, "en")
	if err != nil {
		t.Fatalf("ArchiveAndVerifyCase: %v", err)
	}
	if res.Manifest == nil || res.Audit == nil || res.Session == nil {
		t.Fatalf("expected non-nil Manifest, Audit, and Session: %+v", res)
	}
	if res.Manifest.SchemaVersion != CaseArchiveSchemaVersion {
		t.Fatalf("SchemaVersion = %q, want %q", res.Manifest.SchemaVersion, CaseArchiveSchemaVersion)
	}
	if res.Audit.OverallVerdict != AuditVerdictVerified {
		t.Fatalf("Audit.OverallVerdict = %q, want %q (signals=%+v)", res.Audit.OverallVerdict, AuditVerdictVerified, res.Audit.FixationSignals)
	}

	wantArchiveDir := filepath.Join(capDir, "cases", caseID)
	if res.Manifest.ArchiveDir != wantArchiveDir {
		t.Fatalf("ArchiveDir = %q, want %q", res.Manifest.ArchiveDir, wantArchiveDir)
	}

	// Verify exact structured tree exists inside <capDir>/cases/<caseID>/.
	requiredRelPaths := []string{
		"01-static/blackboard_static.json",
		"01-static/static_lane.json",
		"02-dynamic/blackboard_dynamic.json",
		"02-dynamic/dynamic_lane.json",
		"03-algorithm/blackboard_algo.json",
		"03-algorithm/algo_lane.json",
		"03-algorithm/workspace/signer.py",
		"04-deployment/blackboard_deploy.json",
		"04-deployment/deploy_lane.json",
		"04-deployment/bundle/openapi.json",
		"04-deployment/bundle/Dockerfile",
		"04-deployment/bundle/docker-compose.yml",
		"verification/hypotheses.json",
		"verification/4d_audit_report.json",
		"verification/4d_audit_report.md",
		"reports/synthesis.json",
		"reports/progress_reports.json",
		"reports/conversation.json",
		"reports/writeups/" + caseID + "-writeup.md",
	}

	artByRel := make(map[string]ArchivedArtifact, len(res.Manifest.Artifacts))
	var sumBytes int64
	for _, art := range res.Manifest.Artifacts {
		artByRel[art.RelPath] = art
		sumBytes += art.SizeBytes

		full := filepath.Join(wantArchiveDir, filepath.FromSlash(art.RelPath))
		raw, rerr := os.ReadFile(full)
		if rerr != nil {
			t.Fatalf("read archived file %s: %v", art.RelPath, rerr)
		}
		sum := sha256.Sum256(raw)
		if gotHex := hex.EncodeToString(sum[:]); gotHex != art.SHA256 {
			t.Errorf("SHA-256 mismatch for %s: manifest=%s disk=%s", art.RelPath, art.SHA256, gotHex)
		}
		if int64(len(raw)) != art.SizeBytes {
			t.Errorf("SizeBytes mismatch for %s: manifest=%d disk=%d", art.RelPath, art.SizeBytes, len(raw))
		}
		if runtime.GOOS != "windows" {
			if fi, serr := os.Stat(full); serr == nil && fi.Mode().Perm() != 0o600 {
				t.Errorf("archived file %s perm = %o, want 0600", art.RelPath, fi.Mode().Perm())
			}
		}
	}

	if res.Manifest.TotalFiles != len(res.Manifest.Artifacts) || res.Manifest.TotalBytes != sumBytes {
		t.Fatalf("manifest totals mismatch: files=%d/%d bytes=%d/%d",
			res.Manifest.TotalFiles, len(res.Manifest.Artifacts), res.Manifest.TotalBytes, sumBytes)
	}
	for _, reqPath := range requiredRelPaths {
		if _, exists := artByRel[reqPath]; !exists {
			t.Errorf("missing required archived artifact %q in manifest", reqPath)
		}
	}
	if _, leaked := artByRel["03-algorithm/workspace/bad_symlink.py"]; leaked {
		t.Fatal("workspace symlink must NOT be copied into archive")
	}

	if runtime.GOOS != "windows" {
		if fi, serr := os.Stat(wantArchiveDir); serr != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("archive dir perm = %o (err=%v), want 0700", fi.Mode().Perm(), serr)
		}
		if fi, serr := os.Stat(filepath.Join(wantArchiveDir, "manifest.json")); serr != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("manifest.json perm = %o (err=%v), want 0600", fi.Mode().Perm(), serr)
		}
	}

	// Verify GetCaseArchive reloads exact manifest + audit cleanly.
	loaded, err := runner.GetCaseArchive(caseID)
	if err != nil {
		t.Fatalf("GetCaseArchive: %v", err)
	}
	if loaded.Manifest == nil || loaded.Audit == nil {
		t.Fatalf("GetCaseArchive returned nil manifest/audit: %+v", loaded)
	}
	if loaded.Manifest.TotalFiles != res.Manifest.TotalFiles || loaded.Audit.OverallVerdict != AuditVerdictVerified {
		t.Fatalf("GetCaseArchive mismatch: manifest=%+v audit=%+v", loaded.Manifest, loaded.Audit)
	}

	// Verify concurrent ArchiveAndVerifyCase + GetCaseArchive is data-race free under -race.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, aerr := runner.ArchiveAndVerifyCase(context.Background(), caseID, false, "en"); aerr != nil {
				t.Errorf("concurrent ArchiveAndVerifyCase failed: %v", aerr)
			}
		}()
		go func() {
			defer wg.Done()
			if _, gerr := runner.GetCaseArchive(caseID); gerr != nil {
				t.Errorf("concurrent GetCaseArchive failed: %v", gerr)
			}
		}()
	}
	wg.Wait()
}

func TestWorkspaceDirResolverPathResolutionAndSafety(t *testing.T) {
	capDir := t.TempDir()
	customRoot := t.TempDir()
	const caseID = "case-ws-resolve-1"

	// 1. Nil resolver returns exact legacy paths with Unified=false.
	legacy, err := resolveCasePaths(capDir, caseID, nil)
	if err != nil {
		t.Fatalf("resolveCasePaths(nil): %v", err)
	}
	if legacy.Unified {
		t.Fatalf("expected Unified=false when resolver is nil, got %+v", legacy)
	}
	if legacy.ArchiveDir != filepath.Join(capDir, "cases", caseID) ||
		legacy.ScriptsDir != filepath.Join(capDir, "workspaces", caseID) ||
		legacy.DeployDir != filepath.Join(capDir, "deployments", caseID) ||
		legacy.ReportsDir != filepath.Join(capDir, "ai-writeups") {
		t.Fatalf("unexpected legacy paths: %+v", legacy)
	}

	// 2. Traversal / invalid caseIDs are strictly rejected BEFORE invoking resolver.
	resolverCalled := false
	for _, badID := range []string{"", ".", "..", "../escape", "a/b", `a\b`} {
		if _, err := resolveCasePaths(capDir, badID, func(string) (string, error) {
			resolverCalled = true
			return customRoot, nil
		}); err == nil {
			t.Errorf("resolveCasePaths(%q) should fail strict caseID validation", badID)
		}
	}
	if resolverCalled {
		t.Fatal("resolver must not be invoked for invalid/traversal caseID")
	}

	// 3. Invalid/forbidden resolver outputs fall back safely to legacy paths.
	fileTarget := filepath.Join(t.TempDir(), "regular-file.txt")
	_ = os.WriteFile(fileTarget, []byte("not-a-dir"), 0o600)
	symRoot := filepath.Join(t.TempDir(), "sym-root")
	_ = os.Symlink(customRoot, symRoot)

	badRoots := []struct {
		name string
		fn   WorkspaceDirResolver
	}{
		{"empty", func(string) (string, error) { return "", nil }},
		{"error", func(string) (string, error) { return customRoot, errors.New("lookup failed") }},
		{"relative", func(string) (string, error) { return "relative/workspace", nil }},
		{"fs_root", func(string) (string, error) { return string(os.PathSeparator), nil }},
		{"tmp_root", func(string) (string, error) { return os.TempDir(), nil }},
		{"regular_file", func(string) (string, error) { return fileTarget, nil }},
		{"symlink_root", func(string) (string, error) { return symRoot, nil }},
	}
	if home, herr := os.UserHomeDir(); herr == nil && strings.TrimSpace(home) != "" {
		badRoots = append(badRoots, struct {
			name string
			fn   WorkspaceDirResolver
		}{"home_root", func(string) (string, error) { return home, nil }})
	}
	for _, tc := range badRoots {
		got, rerr := resolveCasePaths(capDir, caseID, tc.fn)
		if rerr != nil {
			t.Errorf("fallback %s returned unexpected error: %v", tc.name, rerr)
		}
		if got.Unified {
			t.Errorf("fallback %s must NOT produce Unified=true, got %+v", tc.name, got)
		}
		if got.ArchiveDir != filepath.Join(capDir, "cases", caseID) {
			t.Errorf("fallback %s ArchiveDir = %q, want legacy", tc.name, got.ArchiveDir)
		}
	}

	// 4. Valid custom workspace root resolves all unified subdirs cleanly.
	unified, err := resolveCasePaths(capDir, caseID, func(id string) (string, error) {
		if id != caseID {
			t.Errorf("resolver got caseID=%q, want %q", id, caseID)
		}
		return customRoot, nil
	})
	if err != nil {
		t.Fatalf("resolveCasePaths(valid): %v", err)
	}
	if !unified.Unified ||
		unified.WorkspaceRoot != filepath.Clean(customRoot) ||
		unified.ScriptsDir != filepath.Join(customRoot, "scripts") ||
		unified.EvidenceDir != filepath.Join(customRoot, "evidence") ||
		unified.ArchiveDir != filepath.Join(customRoot, "archive") ||
		unified.DeployDir != filepath.Join(customRoot, "deploy") ||
		unified.ReportsDir != filepath.Join(customRoot, "reports") {
		t.Fatalf("unexpected unified paths: %+v", unified)
	}
}

func TestWorkspaceUnifiedArchiveAnd4DHardChecks(t *testing.T) {
	capDir := t.TempDir()
	customRoot := t.TempDir()
	outsideDir := t.TempDir()
	const caseID = "case-unified-vault"

	mgr, err := NewManager(capDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Wire unified workspace resolver via Manager; also assert resolver is NEVER
	// invoked while holding SwarmRunner locks by calling GetSession inside it.
	var resolverCalls atomic.Int64
	mgr.SetWorkspaceDirResolver(func(id string) (string, error) {
		resolverCalls.Add(1)
		if id == caseID {
			// Safe re-entrant lock acquisition proves caller holds NO locks!
			if _, gerr := mgr.GetSwarmSession(id); gerr != nil {
				return "", gerr
			}
			return customRoot, nil
		}
		return "", nil
	})

	scriptsDir := filepath.Join(customRoot, "scripts")
	deployDir := filepath.Join(customRoot, "deploy")
	reportsDir := filepath.Join(customRoot, "reports")
	for _, d := range []string{scriptsDir, deployDir, reportsDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	signerPy := []byte("import hashlib\n\ndef compute_sign(payload: str, salt: str) -> str:\n    return hashlib.sha256((payload + salt).encode('utf-8')).hexdigest()\n")
	if err := os.WriteFile(filepath.Join(scriptsDir, "signer.py"), signerPy, 0o600); err != nil {
		t.Fatalf("write scripts/signer.py: %v", err)
	}
	topHookJS := []byte("function hookSign() { return 'ok'; }\n")
	if err := os.WriteFile(filepath.Join(customRoot, "top_hook.js"), topHookJS, 0o600); err != nil {
		t.Fatalf("write top_hook.js: %v", err)
	}
	// Non-script top-level file should NOT be pulled into 03-algorithm/workspace.
	if err := os.WriteFile(filepath.Join(customRoot, "scratch.bin"), []byte("ignore-me"), 0o600); err != nil {
		t.Fatalf("write scratch.bin: %v", err)
	}
	openAPI := []byte(`{"openapi":"3.0.3","info":{"title":"Unified Sign GW","version":"1.0.0"},"paths":{"/gw/sign":{"post":{"responses":{"200":{"description":"ok"}}}}}}`)
	if err := os.WriteFile(filepath.Join(deployDir, "openapi.json"), openAPI, 0o600); err != nil {
		t.Fatalf("write deploy/openapi.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(deployDir, "Dockerfile"), []byte("FROM alpine:3.20\nCMD [\"cap\",\"gateway\"]\n"), 0o600); err != nil {
		t.Fatalf("write deploy/Dockerfile: %v", err)
	}
	if err := os.WriteFile(filepath.Join(reportsDir, "unified-analysis.md"), []byte("# Unified Analysis\n\nVerified end-to-end.\n"), 0o600); err != nil {
		t.Fatalf("write reports/unified-analysis.md: %v", err)
	}

	// Plant external symlinks inside scripts/ and top-level root; MUST be ignored!
	outsideSecret := filepath.Join(outsideDir, "secret.py")
	_ = os.WriteFile(outsideSecret, []byte("SECRET='do-not-leak'\n"), 0o600)
	_ = os.Symlink(outsideSecret, filepath.Join(scriptsDir, "escape_script.py"))
	_ = os.Symlink(outsideSecret, filepath.Join(customRoot, "escape_top.py"))

	// Build a clean verified session WITHOUT populating legacy capDir/workspaces or capDir/deployments.
	sess := &SwarmSession{
		ID:          "swm-unified-1",
		CaseID:      caseID,
		CaseName:    "Unified Workspace Case",
		TargetAPK:   "/samples/unified.apk",
		PackageName: "com.example.unified",
		Goal:        "Verify unified workspace routing for archive and 4D checks",
		Status:      SwarmStatusCompleted,
		Milestones: map[string]string{
			SwarmMilestoneStaticMapped:    MilestoneStatusVerified,
			SwarmMilestoneDynamicCaptured: MilestoneStatusVerified,
			SwarmMilestoneAlgoReproduced:  MilestoneStatusVerified,
			SwarmMilestoneParityVerified:  MilestoneStatusVerified,
			SwarmMilestoneServiceDeployed: MilestoneStatusVerified,
		},
		WorkingMemory: &WorkingMemory{
			Summary:            "Ruled out decoy RASP branch and verified SHA-256 signer.",
			ConfirmedFacts:     []string{"libsign.so!0x4120 implements SHA-256(payload+salt)"},
			RejectedHypotheses: []string{"Initial RASP stub guess was falsified by Frida trace"},
		},
		Lanes: []SwarmAgentLane{
			{
				Role: SwarmRoleStatic, Phase: 1, ProfileID: "p1", Model: "m1",
				Status: SwarmLaneStatusCompleted, Verdict: HarnessVerdictConfirmed, Confidence: 0.94,
				Conclusion: "Mapped JNI nativeSign at libsign.so!0x4120.",
				Steps: []AgentStep{
					{Index: 1, Status: "done", Tool: "jadx_search_source", Output: `{"matches":["com.example.Sign.nativeSign"]}`},
					{Index: 2, Status: "done", Tool: "static_analyze_so", Output: `{"exports":["JNI_OnLoad"]}`},
				},
			},
			{
				Role: SwarmRoleDynamic, Phase: 2, ProfileID: "p1", Model: "m1",
				Status: SwarmLaneStatusCompleted, Verdict: HarnessVerdictConfirmed, Confidence: 0.95,
				Conclusion: "Captured live Frida hook and POST /v1/sign.",
				Steps: []AgentStep{
					{Index: 1, Status: "done", Tool: "frida_run_hook", Output: `{"hooked":"nativeSign","ret":"deadbeef"}`},
					{Index: 2, Status: "done", Tool: "flows_inspect", Output: `{"total":2}`},
				},
			},
			{
				Role: SwarmRoleAlgo, Phase: 3, ProfileID: "p1", Model: "m1",
				Status: SwarmLaneStatusCompleted, Verdict: HarnessVerdictConfirmed, Confidence: 0.98,
				Conclusion: "Reproduced signer.py with byte-for-byte parity.",
				Steps: []AgentStep{
					{Index: 1, Status: "done", Tool: "workspace_run", Output: `{"exit_code":0,"stdout":"deadbeef"}`},
					{Index: 2, Status: "done", Tool: "verify_parity", Output: `{"matched":true,"expected_len":8,"actual_len":8}`},
				},
			},
			{
				Role: SwarmRoleDeploy, Phase: 4, ProfileID: "p1", Model: "m1",
				Status: SwarmLaneStatusCompleted, Verdict: HarnessVerdictConfirmed, Confidence: 0.97,
				Conclusion: "Promoted /gw/sign and exported OpenAPI/Docker bundle.",
				Steps: []AgentStep{
					{Index: 1, Status: "done", Tool: "promote_gateway", Output: `{"slug":"sign","ok":true}`},
					{Index: 2, Status: "done", Tool: "export_deployment", Output: `{"deploy_dir":"` + deployDir + `"}`},
					{Index: 3, Status: "done", Tool: "http_probe", Output: `{"status_code":200,"has_assertions":true,"expect_passed":true}`},
				},
			},
		},
		Blackboard: []SwarmBlackboardEntry{
			{ID: "bb-1", Phase: 1, Role: SwarmRoleStatic, Kind: "symbol", Title: "nativeSign", Value: "libsign.so!0x4120", Evidence: "static_analyze_so"},
			{ID: "bb-2", Phase: 2, Role: SwarmRoleDynamic, Kind: "endpoint", Title: "Sign API", Value: "POST https://api.unified.test/v1/sign", Evidence: "flows_inspect"},
			{ID: "bb-3", Phase: 3, Role: SwarmRoleAlgo, Kind: "parity", Title: "Parity Verified", Value: "SHA-256(payload+salt)", Evidence: "verify_parity matched=true"},
			{ID: "bb-4", Phase: 4, Role: SwarmRoleDeploy, Kind: "deploy", Title: "Gateway Bundle", Value: filepath.Join(deployDir, "openapi.json"), Evidence: "export_deployment"},
		},
		Synthesis: &SwarmSynthesis{
			ExecutiveSummary:  "All 4 phases verified in unified workspace.",
			RecoveredAlgo:     "SHA-256(payload + salt)",
			VerifiedEndpoints: []string{"POST https://api.unified.test/v1/sign", "/gw/sign"},
			DeploymentReady:   true,
			DeploymentPaths:   []string{filepath.Join(deployDir, "openapi.json")},
			OverallVerdict:    HarnessVerdictConfirmed,
		},
	}

	sessPath, err := mgr.Swarm().swarmFilePath(caseID)
	if err != nil {
		t.Fatalf("swarmFilePath: %v", err)
	}
	if err := mgr.Swarm().writeSwarmSessionFileLocked(sessPath, sess); err != nil {
		t.Fatalf("writeSwarmSessionFileLocked: %v", err)
	}

	// 1. ArchiveAndVerifyCase routes vault into <customRoot>/archive/.
	res, err := mgr.ArchiveAndVerifyCase(context.Background(), caseID, false, "en")
	if err != nil {
		t.Fatalf("ArchiveAndVerifyCase: %v", err)
	}
	wantArchiveDir := filepath.Join(customRoot, "archive")
	if res.Manifest == nil || res.Manifest.ArchiveDir != wantArchiveDir {
		t.Fatalf("Manifest.ArchiveDir = %q, want %q", res.Manifest.ArchiveDir, wantArchiveDir)
	}
	if res.Session == nil || res.Session.ArchivePath != wantArchiveDir {
		t.Fatalf("Session.ArchivePath = %q, want %q", res.Session.ArchivePath, wantArchiveDir)
	}
	if res.Audit == nil || res.Audit.OverallVerdict != AuditVerdictVerified {
		t.Fatalf("Audit.OverallVerdict = %q, want %q (checks=%+v signals=%+v)",
			res.Audit.OverallVerdict, AuditVerdictVerified, res.Audit.ArtifactChecks, res.Audit.FixationSignals)
	}

	// Legacy <capDir>/cases/<caseID>/manifest.json MUST NOT have been created.
	if _, err := os.Stat(filepath.Join(capDir, "cases", caseID, "manifest.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected legacy archive not to be created when unified workspace is active, stat err=%v", err)
	}

	// Verify manifest.json and copied files inside <customRoot>/archive/.
	if _, err := os.Stat(filepath.Join(wantArchiveDir, "manifest.json")); err != nil {
		t.Fatalf("expected <customRoot>/archive/manifest.json: %v", err)
	}
	artByRel := make(map[string]ArchivedArtifact, len(res.Manifest.Artifacts))
	for _, a := range res.Manifest.Artifacts {
		artByRel[a.RelPath] = a
		if strings.Contains(a.RelPath, "archive/") || strings.HasSuffix(a.RelPath, "manifest.json") {
			t.Fatalf("archive must NEVER recursively copy itself: found %q", a.RelPath)
		}
	}
	for _, mustHave := range []string{
		"03-algorithm/workspace/signer.py",
		"03-algorithm/workspace/top_hook.js",
		"04-deployment/bundle/openapi.json",
		"04-deployment/bundle/Dockerfile",
		"reports/writeups/unified-analysis.md",
	} {
		art, ok := artByRel[mustHave]
		if !ok {
			t.Errorf("missing expected unified artifact %q in manifest (got keys=%v)", mustHave, artByRel)
			continue
		}
		raw, rerr := os.ReadFile(filepath.Join(wantArchiveDir, filepath.FromSlash(mustHave)))
		if rerr != nil {
			t.Errorf("read %s: %v", mustHave, rerr)
			continue
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != art.SHA256 {
			t.Errorf("SHA-256 mismatch for %s", mustHave)
		}
	}
	for _, mustNotHave := range []string{
		"03-algorithm/workspace/escape_script.py",
		"03-algorithm/workspace/escape_top.py",
		"03-algorithm/workspace/scratch.bin",
	} {
		if _, leaked := artByRel[mustNotHave]; leaked {
			t.Errorf("unexpected file %q archived into vault", mustNotHave)
		}
	}

	// 2. Re-archiving a second time MUST NOT copy <customRoot>/archive/ into itself, and GetCaseArchive reads it cleanly.
	res2, err := mgr.ArchiveAndVerifyCase(context.Background(), caseID, false, "en")
	if err != nil {
		t.Fatalf("second ArchiveAndVerifyCase: %v", err)
	}
	if res2.Manifest.TotalFiles != res.Manifest.TotalFiles {
		t.Fatalf("re-archiving changed file count from %d to %d (possible recursive copy!)",
			res.Manifest.TotalFiles, res2.Manifest.TotalFiles)
	}
	loaded, err := mgr.GetCaseArchive(caseID)
	if err != nil {
		t.Fatalf("GetCaseArchive: %v", err)
	}
	if loaded.Manifest == nil || loaded.Manifest.ArchiveDir != wantArchiveDir || loaded.Manifest.TotalFiles != res.Manifest.TotalFiles {
		t.Fatalf("GetCaseArchive mismatch: %+v", loaded.Manifest)
	}

	// 3. 4D hard checks MUST catch placeholder stubs & broken JSON inside <customRoot>/scripts & <customRoot>/deploy!
	if err := os.WriteFile(filepath.Join(scriptsDir, "hollow_stub.py"), []byte("# TODO: replace YOUR_KEY 空槽位\ndef sign():\n    raise NotImplementedError('placeholder')\n"), 0o600); err != nil {
		t.Fatalf("write hollow_stub.py: %v", err)
	}
	if err := os.WriteFile(filepath.Join(deployDir, "broken.json"), []byte(`{"openapi":"3.0.3", broken}`), 0o600); err != nil {
		t.Fatalf("write broken.json: %v", err)
	}
	driftAudit := mgr.Swarm().AuditCaseArtifacts4D(context.Background(), sess, false, "en")
	chkByPath := make(map[string]ArtifactCheck, len(driftAudit.ArtifactChecks))
	for _, c := range driftAudit.ArtifactChecks {
		chkByPath[c.Path] = c
	}
	if hollowChk, ok := chkByPath["workspace/hollow_stub.py"]; !ok || hollowChk.Passed || len(hollowChk.Placeholders) < 4 {
		t.Fatalf("expected 4D check to catch hollow_stub.py in <customRoot>/scripts/, got %+v", hollowChk)
	}
	if brokenChk, ok := chkByPath["deployment/broken.json"]; !ok || brokenChk.Passed || brokenChk.SyntaxOK {
		t.Fatalf("expected 4D check to catch broken.json in <customRoot>/deploy/, got %+v", brokenChk)
	}
	if !hasFixationSignal(driftAudit, FixationArtifactClaimDrift) {
		t.Fatalf("expected FixationArtifactClaimDrift on hollow script in unified workspace, got %+v", driftAudit.FixationSignals)
	}
	if resolverCalls.Load() == 0 {
		t.Fatal("expected WorkspaceDirResolver to be invoked")
	}

	// 4. Concurrent -race stress over ArchiveAndVerifyCase, GetCaseArchive, and AuditCaseArtifacts4D.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			if _, aerr := mgr.ArchiveAndVerifyCase(context.Background(), caseID, false, "en"); aerr != nil {
				t.Errorf("concurrent ArchiveAndVerifyCase: %v", aerr)
			}
		}()
		go func() {
			defer wg.Done()
			if _, gerr := mgr.GetCaseArchive(caseID); gerr != nil {
				t.Errorf("concurrent GetCaseArchive: %v", gerr)
			}
		}()
		go func() {
			defer wg.Done()
			_ = mgr.Swarm().AuditCaseArtifacts4D(context.Background(), sess, false, "en")
		}()
	}
	wg.Wait()
}

func TestWorkspaceUnifiedWriteupSaveAndConfinedDelete(t *testing.T) {
	capDir := t.TempDir()
	customRoot := t.TempDir()
	outsideDir := t.TempDir()
	const caseID = "case-unified-writeup"

	var mode atomic.Value
	mode.Store("md")
	baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m, _ := mode.Load().(string)
		if m == "html" {
			htmlDoc := `<!DOCTYPE html><html><head><title>Unified Paper</title><style>.paper{max-width:900px}</style></head><body><div class="paper"><h1>Unified Paper</h1><h2>1. Abstract</h2><p>Detailed analysis.</p><h2>2. Static</h2><table><tr><th>Sym</th><th>Addr</th></tr><tr><td>nativeSign</td><td>0x4120</td></tr></table><h2>3. Dynamic</h2><svg width="200" height="40"><rect width="200" height="40"/></svg><h2>4. Parity</h2><pre><code>sha256(payload+salt)</code></pre></div></body></html>`
			writeOpenAIMockResp(w, htmlDoc, "", 80, 120)
			return
		}
		mdDoc := "# Unified Reverse Writeup\n\n## 1. Overview\n\nComplete analysis.\n\n## 2. Static\n\n| Symbol | Address |\n|---|---|\n| nativeSign | 0x4120 |\n\n## 3. Flow\n\n```mermaid\ngraph LR\nA-->B\n```\n\n## 4. PoC\n\n```python\nprint('ok')\n```\n"
		writeOpenAIMockResp(w, mdDoc, "", 60, 90)
	}))

	mgr, err := NewManager(capDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	attach(mgr.client)
	if _, err := mgr.UpsertProfile(ProviderConfig{
		ID:       "prof-uni-writer",
		Name:     "Unified Writer",
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL,
		APIKey:   "sk-unified-writer-123",
		Model:    "gpt-4.1",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	if err := mgr.SetActiveProfile("prof-uni-writer"); err != nil {
		t.Fatalf("SetActiveProfile: %v", err)
	}

	// Resolver also verifies lock-free invocation by calling GetHarnessRun inside it.
	mgr.SetWorkspaceDirResolver(func(id string) (string, error) {
		if id == caseID {
			if _, gerr := mgr.GetHarnessRun(id); gerr != nil {
				return "", gerr
			}
			return customRoot, nil
		}
		return "", nil
	})

	wantReportsDir := filepath.Join(customRoot, "reports")

	// 1. Save Markdown writeup into <customRoot>/reports/.
	mdW, err := mgr.GenerateWriteupStream(context.Background(), WriteupGenerateRequest{
		CaseID:     caseID,
		CaseName:   "Unified Case",
		SkillID:    "reverse-writeup",
		ProfileID:  "prof-uni-writer",
		Locale:     "en",
		SaveToDisk: true,
	}, nil)
	if err != nil {
		t.Fatalf("GenerateWriteupStream(md): %v", err)
	}
	if !strings.HasPrefix(mdW.SavedPath, wantReportsDir+string(os.PathSeparator)) || !strings.HasSuffix(mdW.SavedPath, ".md") {
		t.Fatalf("md SavedPath = %q, want under %q", mdW.SavedPath, wantReportsDir)
	}
	if _, err := os.Stat(mdW.SavedPath); err != nil {
		t.Fatalf("saved md file missing: %v", err)
	}
	if runtime.GOOS != "windows" {
		if fi, serr := os.Stat(wantReportsDir); serr != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("<customRoot>/reports perm = %o (err=%v), want 0700", fi.Mode().Perm(), serr)
		}
		if fi, serr := os.Stat(mdW.SavedPath); serr != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("saved md perm = %o (err=%v), want 0600", fi.Mode().Perm(), serr)
		}
	}

	// 2. Save arXiv HTML writeup into <customRoot>/reports/.
	mode.Store("html")
	htmlW, err := mgr.GenerateWriteupStream(context.Background(), WriteupGenerateRequest{
		CaseID:     caseID,
		CaseName:   "Unified Case",
		SkillID:    "arxiv-writeup",
		ProfileID:  "prof-uni-writer",
		Locale:     "en",
		SaveToDisk: true,
	}, nil)
	if err != nil {
		t.Fatalf("GenerateWriteupStream(html): %v", err)
	}
	if !strings.HasPrefix(htmlW.SavedPath, wantReportsDir+string(os.PathSeparator)) || !strings.HasSuffix(htmlW.SavedPath, ".html") {
		t.Fatalf("html SavedPath = %q, want under %q", htmlW.SavedPath, wantReportsDir)
	}

	// 3. DeleteWriteup safely removes the managed writeup inside <customRoot>/reports/.
	updated, err := mgr.DeleteWriteup(caseID, mdW.ID)
	if err != nil {
		t.Fatalf("DeleteWriteup(md): %v", err)
	}
	if len(updated.Writeups) != 1 || updated.Writeups[0].ID != htmlW.ID {
		t.Fatalf("unexpected remaining writeups after delete: %+v", updated.Writeups)
	}
	if _, err := os.Stat(mdW.SavedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected unified md writeup to be deleted, stat err=%v", err)
	}
	if _, err := os.Stat(htmlW.SavedPath); err != nil {
		t.Fatalf("unrelated html writeup must remain intact: %v", err)
	}

	// 4. Confinement: tampered SavedPath entries MUST NEVER delete outside files,
	// sibling workspace scripts, or symlink targets!
	outsideSentinel := filepath.Join(outsideDir, "outside-secret.txt")
	if err := os.WriteFile(outsideSentinel, []byte("keep-outside"), 0o600); err != nil {
		t.Fatalf("write outsideSentinel: %v", err)
	}
	siblingScriptDir := filepath.Join(customRoot, "scripts")
	_ = os.MkdirAll(siblingScriptDir, 0o700)
	siblingScript := filepath.Join(siblingScriptDir, "signer.py")
	if err := os.WriteFile(siblingScript, []byte("def keep(): return 1\n"), 0o600); err != nil {
		t.Fatalf("write siblingScript: %v", err)
	}
	symFile := filepath.Join(wantReportsDir, "sym-escape.md")
	symSubDir := filepath.Join(wantReportsDir, "sym-escape-dir")
	_ = os.Symlink(outsideSentinel, symFile)
	_ = os.Symlink(outsideDir, symSubDir)

	// Inject tampered entries into persisted harness JSON.
	runPath, err := mgr.Harness().harnessFilePath(caseID)
	if err != nil {
		t.Fatalf("harnessFilePath: %v", err)
	}
	run, err := mgr.GetHarnessRun(caseID)
	if err != nil {
		t.Fatalf("GetHarnessRun: %v", err)
	}
	run.Writeups = append(run.Writeups,
		GeneratedWriteup{ID: "wrp-tamper-outside", Format: WriteupFormatMarkdown, SavedPath: outsideSentinel},
		GeneratedWriteup{ID: "wrp-tamper-dotdot", Format: WriteupFormatMarkdown, SavedPath: filepath.Join(wantReportsDir, "..", "scripts", "signer.py")},
		GeneratedWriteup{ID: "wrp-tamper-symfile", Format: WriteupFormatMarkdown, SavedPath: symFile},
		GeneratedWriteup{ID: "wrp-tamper-symdir", Format: WriteupFormatMarkdown, SavedPath: filepath.Join(symSubDir, "outside-secret.txt")},
	)
	rawRun, err := json.MarshalIndent(run, "", "  ")
	if err != nil {
		t.Fatalf("marshal run: %v", err)
	}
	if err := os.WriteFile(runPath, rawRun, 0o600); err != nil {
		t.Fatalf("write tampered run: %v", err)
	}

	for _, wid := range []string{"wrp-tamper-outside", "wrp-tamper-dotdot", "wrp-tamper-symfile", "wrp-tamper-symdir"} {
		if _, err := mgr.DeleteWriteup(caseID, wid); err != nil {
			t.Fatalf("DeleteWriteup(%s): %v", wid, err)
		}
	}

	for _, mustExist := range []string{outsideSentinel, siblingScript} {
		if _, err := os.Stat(mustExist); err != nil {
			t.Fatalf("confinement breach! protected file %q was deleted: %v", mustExist, err)
		}
	}
	if _, err := os.Lstat(symFile); err != nil {
		t.Fatalf("symlink file inside reports/ must be skipped (non-regular), lstat err=%v", err)
	}

	// 5. Concurrent DeleteWriteup + GetHarnessRun + SetWorkspaceDirResolver under -race.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = mgr.DeleteWriteup(caseID, htmlW.ID)
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 8; i++ {
			_, _ = mgr.GetHarnessRun(caseID)
		}
	}()
	wg.Wait()
	if _, err := os.Stat(htmlW.SavedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected html writeup to be deleted concurrently, stat err=%v", err)
	}
}
