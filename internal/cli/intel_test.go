package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/intel"
)

func TestCLIIntelSearchAndFetchCommands(t *testing.T) {
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/search/repositories"):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"id":               42,
						"full_name":        "re-org/xsign-doc",
						"html_url":         "https://github.com/re-org/xsign-doc",
						"description":      "X-Sign HMAC algorithm study",
						"stargazers_count": 210,
						"language":         "Python",
						"owner":            map[string]any{"login": "re-org"},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghSrv.Close()

	arxivSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/atom+xml")
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>https://arxiv.org/abs/2504.01001v1</id>
    <title>Static Signature Verification Paper</title>
    <summary>Clean-room verification of mobile API signers.</summary>
  </entry>
</feed>`))
	}))
	defer arxivSrv.Close()

	origFactory := newIntelClientCLI
	t.Cleanup(func() { newIntelClientCLI = origFactory })
	newIntelClientCLI = func() *intel.Client {
		return intel.NewClientWithConfig(intel.ClientConfig{
			GitHubAPIBase:    ghSrv.URL,
			ArXivAPIBase:     arxivSrv.URL,
			SkipGitHubReadme: true,
		})
	}

	// 1. JSON output mode.
	root := NewRootCmd()
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"intel", "search", "android x-sign", "--sources", "github,arxiv", "--max", "4", "--json"})
	if err := root.Execute(); err != nil {
		t.Fatalf("cap intel search --json failed: %v", err)
	}
	var resp intel.SearchResponse
	if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil {
		t.Fatalf("decode intel search JSON: %v\nraw=%s", err, stdout.String())
	}
	if len(resp.Items) != 2 || resp.SourceCounts[intel.SourceGitHub] != 1 || resp.SourceCounts[intel.SourceArXiv] != 1 {
		t.Fatalf("unexpected CLI intel search response: %+v", resp)
	}

	// 2. Human-readable table output mode.
	root2 := NewRootCmd()
	stdout.Reset()
	stderr.Reset()
	root2.SetOut(&stdout)
	root2.SetErr(&stderr)
	root2.SetArgs([]string{"intel", "search", "android x-sign", "--sources", "github,arxiv"})
	if err := root2.Execute(); err != nil {
		t.Fatalf("cap intel search text mode failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "re-org/xsign-doc") || !strings.Contains(stdout.String(), "Static Signature Verification Paper") {
		t.Fatalf("unexpected text output:\n%s", stdout.String())
	}

	// 3. cap intel fetch rejects SSRF loopback / non-HTTPS targets cleanly.
	for _, badURL := range []string{"http://example.com/a", "https://127.0.0.1/secret", "https://169.254.169.254/latest/meta-data/"} {
		rootFetch := NewRootCmd()
		stdout.Reset()
		stderr.Reset()
		rootFetch.SetOut(&stdout)
		rootFetch.SetErr(&stderr)
		rootFetch.SetArgs([]string{"intel", "fetch", badURL})
		if err := rootFetch.Execute(); err == nil {
			t.Errorf("expected cap intel fetch %q to fail SSRF check", badURL)
		}
	}
}

func TestCLIAISwarmOneShotAndIntelFlags(t *testing.T) {
	swarmCmd := newAISwarmCmd()
	for _, flagName := range []string{"mode", "intel", "intel-sources", "no-auto-scout"} {
		if swarmCmd.Flags().Lookup(flagName) == nil {
			t.Fatalf("cap ai swarm missing expected flag --%s", flagName)
		}
	}

	// Verify invalid --mode is rejected cleanly.
	rootBad := NewRootCmd()
	var stdout, stderr bytes.Buffer
	rootBad.SetOut(&stdout)
	rootBad.SetErr(&stderr)
	rootBad.SetArgs([]string{"ai", "swarm", "--goal", "test", "--mode", "bogus"})
	err := rootBad.Execute()
	if err == nil || !strings.Contains(err.Error(), "oneshot") {
		t.Fatalf("expected invalid --mode error mentioning oneshot, got: %v", err)
	}

	// Verify CLI tool provider dynamically injects intel tools ONLY for enabled roles.
	policy := (&ai.SwarmIntelPolicy{
		Enabled: true,
		Sources: []string{intel.SourceGitHub},
		RoleOverrides: map[string]bool{
			ai.SwarmRoleDeploy: false,
		},
	}).Normalize()
	provider := buildCLISwarmToolProviderWithIntel("case-cli", "", nil, policy)
	staticSpecs, _ := provider(ai.SwarmRoleStatic)
	deploySpecs, deployHandler := provider(ai.SwarmRoleDeploy)

	has := func(specs []ai.AgentToolSpec, name string) bool {
		for _, sp := range specs {
			if sp.Name == name {
				return true
			}
		}
		return false
	}
	if !has(staticSpecs, "intel_search") || !has(staticSpecs, "intel_fetch") {
		t.Fatalf("CLI static-analyst missing intel_search/intel_fetch when enabled")
	}
	if has(deploySpecs, "intel_search") || has(deploySpecs, "intel_fetch") {
		t.Fatalf("CLI service-deployer must not receive intel tools when disabled")
	}
	if _, err := deployHandler(t.Context(), ai.AgentToolCall{Tool: "intel_search", Args: map[string]any{"query": "test"}}); err == nil {
		t.Fatal("expected CLI service-deployer intel_search call to be rejected")
	}
}
