package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/overkazaf/cap/internal/workspace"
)

func TestWorkspaceCLICreateListInfo(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	customDir := filepath.Join(t.TempDir(), "cli-ws-custom")

	// 1. cap workspace create
	root := NewRootCmd()
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetErr(&buf)
	root.SetArgs([]string{
		"workspace", "create", "CLI Demo Target",
		"--dir", customDir,
		"--domains", "https://api.cli.test/v1,auth.cli.test",
		"--json",
	})
	if err := root.Execute(); err != nil {
		t.Fatalf("workspace create failed: %v\noutput: %s", err, buf.String())
	}

	var created cliWorkspaceInfo
	if err := json.Unmarshal(buf.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal create json: %v\nraw: %s", err, buf.String())
	}
	if created.ID == "" || !created.Active || !created.IsCustomDir || created.WorkspaceDir != customDir {
		t.Fatalf("unexpected created workspace: %+v", created)
	}
	if len(created.ScopedDomains) != 2 || created.ScopedDomains[0] != "api.cli.test" {
		t.Fatalf("unexpected scoped domains: %v", created.ScopedDomains)
	}
	if _, err := os.Stat(filepath.Join(customDir, workspace.ManifestFileName)); err != nil {
		t.Fatalf("missing workspace.json: %v", err)
	}

	// 2. cap workspace list --json
	buf.Reset()
	root = NewRootCmd()
	root.SetOut(&buf)
	root.SetErr(&buf)
	root.SetArgs([]string{"workspace", "list", "--json"})
	if err := root.Execute(); err != nil {
		t.Fatalf("workspace list failed: %v", err)
	}
	var listed []cliWorkspaceInfo
	if err := json.Unmarshal(buf.Bytes(), &listed); err != nil {
		t.Fatalf("unmarshal list json: %v", err)
	}
	if len(listed) != 1 || listed[0].ID != created.ID {
		t.Fatalf("unexpected list result: %+v", listed)
	}

	// 3. cap workspace info
	buf.Reset()
	root = NewRootCmd()
	root.SetOut(&buf)
	root.SetErr(&buf)
	root.SetArgs([]string{"workspace", "info", created.ID})
	if err := root.Execute(); err != nil {
		t.Fatalf("workspace info failed: %v", err)
	}
	if !strings.Contains(buf.String(), customDir) || !strings.Contains(buf.String(), "api.cli.test") {
		t.Fatalf("unexpected info output:\n%s", buf.String())
	}
}
