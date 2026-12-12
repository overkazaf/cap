package wailsgui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/intel"
)

func newOfflineTestIntelServers(t *testing.T) (*intel.Client, func()) {
	t.Helper()

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/search/repositories"):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"id":               777,
						"name":             "mobile-sign-ref",
						"full_name":        "open-re/mobile-sign-ref",
						"html_url":         "https://github.com/open-re/mobile-sign-ref",
						"description":      "Reference implementation of clean-room Android HMAC signer",
						"stargazers_count": 512,
						"language":         "Python",
						"topics":           []string{"android", "hmac", "re"},
						"updated_at":       "2026-02-10T00:00:00Z",
						"owner":            map[string]any{"login": "open-re"},
					},
				},
			})
		case r.URL.Path == "/repos/open-re/mobile-sign-ref/readme":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("# mobile-sign-ref\nClean-room verification harness."))
		default:
			http.NotFound(w, r)
		}
	}))

	arxivSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/atom+xml")
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom" xmlns:arxiv="http://arxiv.org/schemas/atom">
  <entry>
    <id>https://arxiv.org/abs/2503.00420v1</id>
    <published>2025-03-01T00:00:00Z</published>
    <title>Deterministic Verification of Recovered Mobile Signatures</title>
    <summary>Pure-static analysis and clean-room unit testing of cryptographic signers.</summary>
    <author><name>L. Researcher</name></author>
    <arxiv:primary_category term="cs.CR"/>
  </entry>
</feed>`))
	}))

	client := intel.NewClientWithConfig(intel.ClientConfig{
		GitHubAPIBase: ghSrv.URL,
		ArXivAPIBase:  arxivSrv.URL,
	})
	cleanup := func() {
		ghSrv.Close()
		arxivSrv.Close()
	}
	return client, cleanup
}

func TestIntelToolInjectionPolicyAndAllExpertToolSpecsPreserved(t *testing.T) {
	// Core registry stays at exact 31 tools (intel_search/intel_fetch are injected per policy).
	if got := len(allExpertToolSpecs()); got != 31 {
		t.Fatalf("allExpertToolSpecs() len = %d, want 31", got)
	}
	if got := len(AllExpertToolSpecs()); got != 31 {
		t.Fatalf("AllExpertToolSpecs() len = %d, want 31", got)
	}

	app := newTestAIAgentApp(t)
	intelClient, cleanup := newOfflineTestIntelServers(t)
	defer cleanup()
	app.SetIntelClient(intelClient)

	toolCtx := newAgentToolContext(ai.AgentRunRequest{CaseID: "case-intel-tools"})

	// 1. Nil policy: intel tools strictly absent and rejected for every role.
	nilProvider := app.makeSwarmToolProviderWithPolicy(toolCtx, nil)
	for _, role := range []string{ai.SwarmRoleStatic, ai.SwarmRoleDynamic, ai.SwarmRoleAlgo, ai.SwarmRoleDeploy} {
		specs, handler := nilProvider(role)
		for _, sp := range specs {
			if sp.Name == "intel_search" || sp.Name == "intel_fetch" {
				t.Fatalf("role %s received %s with nil policy", role, sp.Name)
			}
		}
		if _, err := handler(context.Background(), ai.AgentToolCall{Tool: "intel_search", Args: map[string]any{"query": "test"}}); err == nil {
			t.Fatalf("expected intel_search to be rejected for role %s under nil policy", role)
		}
	}

	// 2. Policy with per-role disable (deploy=false) and per-role source narrowing (algo=arxiv only).
	policy := &ai.SwarmIntelPolicy{
		Enabled:        true,
		Sources:        []string{intel.SourceGitHub, intel.SourceArXiv},
		AutoScoutFirst: true,
		RoleOverrides: map[string]bool{
			ai.SwarmRoleDeploy: false,
		},
		RoleSources: map[string][]string{
			ai.SwarmRoleAlgo: {intel.SourceArXiv},
		},
		MaxPerSource: 3,
	}
	provider := app.makeSwarmToolProviderWithPolicy(toolCtx, policy)

	hasTool := func(specs []ai.AgentToolSpec, name string) bool {
		for _, sp := range specs {
			if sp.Name == name {
				return true
			}
		}
		return false
	}

	// static-analyst: enabled with [github, arxiv].
	staticSpecs, staticHandler := provider(ai.SwarmRoleStatic)
	if !hasTool(staticSpecs, "intel_search") || !hasTool(staticSpecs, "intel_fetch") {
		t.Fatalf("static-analyst missing intel_search/intel_fetch when enabled")
	}
	outStatic, err := staticHandler(context.Background(), ai.AgentToolCall{
		Tool: "intel_search",
		Args: map[string]any{"query": "android hmac signer"},
	})
	if err != nil {
		t.Fatalf("static-analyst intel_search failed: %v", err)
	}
	if !strings.Contains(outStatic, "open-re/mobile-sign-ref") || !strings.Contains(outStatic, "2503.00420v1") {
		t.Fatalf("static-analyst intel_search output missing expected github+arxiv items: %s", outStatic)
	}
	if _, err := staticHandler(context.Background(), ai.AgentToolCall{
		Tool: "intel_search",
		Args: map[string]any{"query": "test", "sources": []any{"community"}},
	}); err == nil {
		t.Fatal("expected static-analyst request for disallowed source 'community' to be rejected")
	}

	// algo-restorer: enabled with ONLY [arxiv].
	algoSpecs, algoHandler := provider(ai.SwarmRoleAlgo)
	if !hasTool(algoSpecs, "intel_search") || !hasTool(algoSpecs, "intel_fetch") {
		t.Fatalf("algo-restorer missing intel tools")
	}
	outAlgo, err := algoHandler(context.Background(), ai.AgentToolCall{
		Tool: "intel_search",
		Args: map[string]any{"query": "mobile signature"},
	})
	if err != nil {
		t.Fatalf("algo-restorer intel_search failed: %v", err)
	}
	if !strings.Contains(outAlgo, "2503.00420v1") || strings.Contains(outAlgo, "open-re/mobile-sign-ref") {
		t.Fatalf("algo-restorer intel_search should only return arxiv results, got: %s", outAlgo)
	}
	if _, err := algoHandler(context.Background(), ai.AgentToolCall{
		Tool: "intel_search",
		Args: map[string]any{"query": "mobile signature", "sources": []any{"github"}},
	}); err == nil {
		t.Fatal("expected algo-restorer request for disallowed source 'github' to be rejected")
	}

	// service-deployer: strictly OMITTED & REJECTED!
	deploySpecs, deployHandler := provider(ai.SwarmRoleDeploy)
	if hasTool(deploySpecs, "intel_search") || hasTool(deploySpecs, "intel_fetch") {
		t.Fatalf("service-deployer must NOT receive intel tools when RoleOverrides[deploy]=false")
	}
	if _, err := deployHandler(context.Background(), ai.AgentToolCall{
		Tool: "intel_search",
		Args: map[string]any{"query": "test"},
	}); err == nil {
		t.Fatal("expected service-deployer intel_search call to be rejected")
	}
	if _, err := deployHandler(context.Background(), ai.AgentToolCall{
		Tool: "intel_fetch",
		Args: map[string]any{"url": "https://arxiv.org/abs/2503.00420v1"},
	}); err == nil {
		t.Fatal("expected service-deployer intel_fetch call to be rejected")
	}
}

func TestIntelSearchAndFetchRPCs(t *testing.T) {
	app := newTestAIAgentApp(t)
	intelClient, cleanup := newOfflineTestIntelServers(t)
	defer cleanup()
	app.SetIntelClient(intelClient)

	resp, err := app.SearchExternalIntel(intel.SearchRequest{
		Query:   "android hmac signer",
		Sources: []string{intel.SourceGitHub, intel.SourceArXiv},
	})
	if err != nil {
		t.Fatalf("SearchExternalIntel failed: %v", err)
	}
	if len(resp.Items) != 2 || resp.SourceCounts[intel.SourceGitHub] != 1 || resp.SourceCounts[intel.SourceArXiv] != 1 {
		t.Fatalf("unexpected SearchExternalIntel response: %+v", resp)
	}

	// Verify FetchExternalIntelDoc enforces SSRF protection.
	for _, bad := range []string{
		"http://example.com/doc",
		"https://127.0.0.1/secret",
		"https://169.254.169.254/latest/meta-data/",
	} {
		if _, err := app.FetchExternalIntelDoc(bad); err == nil {
			t.Errorf("expected FetchExternalIntelDoc to block SSRF target %q", bad)
		}
	}
}

func TestOneShotReverseRPCEndToEndAndPreviewStageArtifact(t *testing.T) {
	app := newTestAIAgentApp(t)
	defer func() {
		if app.aiMgr != nil {
			app.aiMgr.CancelAllSwarms()
		}
	}()

	intelClient, cleanup := newOfflineTestIntelServers(t)
	defer cleanup()
	app.SetIntelClient(intelClient)

	var mu sync.Mutex
	var staticStep int
	var seenRoles []string

	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sysPrompt := ""
		for _, m := range body.Messages {
			if m.Role == "system" {
				sysPrompt = m.Content
				break
			}
		}
		role := detectSwarmRoleForGUITest(sysPrompt)

		writeResp := func(payload map[string]any) {
			raw, _ := json.Marshal(payload)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "chatcmpl-oneshot",
				"choices": []map[string]any{
					{"index": 0, "message": map[string]any{"role": "assistant", "content": string(raw)}, "finish_reason": "stop"},
				},
				"usage": map[string]any{"prompt_tokens": 40, "completion_tokens": 25, "total_tokens": 65},
			})
		}

		if role == "synthesis" {
			writeResp(map[string]any{
				"executive_summary": "One-Shot pure-static reverse engineering completed with clean-room verification.",
				"phase_progress":    map[string]string{"static": "confirmed", "algo": "confirmed", "deploy": "confirmed"},
				"recovered_algo":    "HMAC-SHA256",
				"deployment_ready":  true,
				"overall_verdict":   "confirmed",
			})
			return
		}

		mu.Lock()
		seenRoles = append(seenRoles, role)
		curStaticStep := staticStep
		if role == ai.SwarmRoleStatic {
			staticStep++
		}
		mu.Unlock()

		switch role {
		case ai.SwarmRoleStatic:
			// Step 1 exercises dynamic intel_search tool injection end-to-end!
			if curStaticStep == 0 {
				writeResp(map[string]any{
					"thought": "Search GitHub and arXiv to cross-check X-Sign references.",
					"plan":    "Query external intel",
					"action":  "tool",
					"tool":    "intel_search",
					"args":    map[string]any{"query": "android hmac signer", "sources": []string{"github", "arxiv"}},
				})
				return
			}
			writeResp(map[string]any{
				"thought":      "Static anchors and external intel cross-referenced.",
				"plan":         "Finish static stage",
				"action":       "finish",
				"summary":      "Verified libsign.so!0x4120 HMAC-SHA256 routine.",
				"key_findings": []string{"libsign.so!0x4120: HMAC-SHA256"},
				"verdict":      "confirmed",
				"confidence":   0.95,
				"blackboard": []map[string]any{
					{"kind": "crypto", "title": "X-Sign HMAC", "value": "libsign.so!0x4120", "evidence": "static constants"},
				},
			})
		case ai.SwarmRoleAlgo:
			writeResp(map[string]any{
				"thought":      "Clean-room verification vectors passed.",
				"plan":         "Finish algo stage",
				"action":       "finish",
				"summary":      "Verified clean-room Python HMAC-SHA256 implementation.",
				"key_findings": []string{"Clean-room vector test passed"},
				"verdict":      "confirmed",
				"confidence":   0.93,
			})
		case ai.SwarmRoleDeploy:
			writeResp(map[string]any{
				"thought":      "Packaged clean-room service.",
				"plan":         "Finish deploy stage",
				"action":       "finish",
				"summary":      "Packaged signer and OpenAPI spec.",
				"key_findings": []string{"OpenAPI bundle ready"},
				"verdict":      "confirmed",
				"confidence":   0.91,
			})
		default:
			t.Errorf("unexpected role %q in pure-static One-Shot run", role)
			writeResp(map[string]any{"action": "finish", "summary": "unexpected", "verdict": "conditional"})
		}
	}))
	defer mockLLM.Close()

	// Configure active mock AI profile.
	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "p-oneshot-gui",
		Name:     "OneShotGUIMock",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  mockLLM.URL,
		APIKey:   "test-key",
		Model:    "mock-model",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	if err := app.SetActiveAIProfile("p-oneshot-gui"); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}

	// Launch StartOneShotReverse with empty CaseID and pre-selected GitHub lead!
	startedSess, err := app.StartOneShotReverse(ai.OneShotReverseRequest{
		Goal:        "Recover and verify X-Sign HMAC-SHA256 algorithm purely statically",
		PackageName: "com.demo.oneshot",
		TargetSO:    "libsign.so",
		SelectedIntel: []intel.IntelItem{
			{
				ID:       "gh-pre-gui",
				Source:   intel.SourceGitHub,
				Title:    "open-re/mobile-sign-ref",
				URL:      "https://github.com/open-re/mobile-sign-ref",
				Summary:  "Pre-selected GitHub study",
				Stars:    512,
				Language: "Python",
			},
		},
	})
	if err != nil {
		t.Fatalf("StartOneShotReverse failed: %v", err)
	}
	if startedSess == nil || startedSess.CaseID == "" {
		t.Fatalf("expected initial running session with CaseID, got %+v", startedSess)
	}
	if !app.waitAISwarm(startedSess.CaseID, 15*time.Second) {
		t.Fatalf("timed out waiting for async StartOneShotReverse(%q)", startedSess.CaseID)
	}
	sess, err := app.GetAISwarmSession(startedSess.CaseID)
	if err != nil {
		t.Fatalf("GetAISwarmSession after StartOneShotReverse: %v", err)
	}

	if sess.ExecutionMode != ai.SwarmExecOneShot {
		t.Fatalf("ExecutionMode = %q, want %q", sess.ExecutionMode, ai.SwarmExecOneShot)
	}
	if sess.Status != ai.SwarmStatusCompleted {
		t.Fatalf("Status = %q, want completed (last_error=%q)", sess.Status, sess.LastError)
	}
	if !strings.HasPrefix(sess.CaseName, "One-Shot:") {
		t.Errorf("expected auto-created CaseName starting with 'One-Shot:', got %q", sess.CaseName)
	}
	gotRoles := make([]string, len(sess.Lanes))
	for i, ln := range sess.Lanes {
		gotRoles[i] = ln.Role
	}
	wantRoles := []string{ai.SwarmRoleStatic, ai.SwarmRoleAlgo, ai.SwarmRoleDeploy}
	if !reflect.DeepEqual(gotRoles, wantRoles) {
		t.Fatalf("One-Shot lanes = %v, want %v", gotRoles, wantRoles)
	}
	// Verify static-analyst executed intel_search tool call cleanly!
	if len(sess.Lanes[0].Steps) == 0 || sess.Lanes[0].Steps[0].Tool != "intel_search" || sess.Lanes[0].Steps[0].Error != "" {
		t.Fatalf("expected static-analyst step 0 to succeed with intel_search, got %+v", sess.Lanes[0].Steps)
	}
	if len(sess.HandoffHistory) != 1 || sess.HandoffHistory[0].IntelCount != 1 {
		t.Fatalf("expected HandoffHistory[0].IntelCount=1, got %+v", sess.HandoffHistory)
	}

	// Verify PreviewStageArtifact RPC on the active case workspace (text redaction + allowlist check).
	wsDir, err := app.workspaceDirForCase(sess.CaseID)
	if err != nil {
		t.Fatalf("workspaceDirForCase: %v", err)
	}
	scriptPath := filepath.Join(wsDir, "scripts", "verify_xsign.py")
	if err := os.MkdirAll(filepath.Dir(scriptPath), 0o700); err != nil {
		t.Fatalf("mkdir scripts: %v", err)
	}
	if err := os.WriteFile(scriptPath, []byte("TOKEN = \"sk-secret1234567890abcdef\"\nprint('verified')\n"), 0o600); err != nil {
		t.Fatalf("write verify_xsign.py: %v", err)
	}

	prev, err := app.PreviewStageArtifact(sess.CaseID, "scripts/verify_xsign.py")
	if err != nil {
		t.Fatalf("PreviewStageArtifact error: %v", err)
	}
	if prev.Error != "" || prev.IsBinary || strings.Contains(prev.Content, "sk-secret1234567890abcdef") || !strings.Contains(prev.Content, "verified") {
		t.Fatalf("unexpected PreviewStageArtifact response: %+v", prev)
	}
	rejected, err := app.PreviewStageArtifact(sess.CaseID, "/etc/hosts")
	if err != nil {
		t.Fatalf("PreviewStageArtifact(/etc/hosts) unexpected rpc err: %v", err)
	}
	if rejected.Error == "" || rejected.Content != "" {
		t.Fatalf("expected PreviewStageArtifact to reject /etc/hosts, got %+v", rejected)
	}
}
