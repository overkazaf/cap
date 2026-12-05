package wailsgui

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/types"
	"github.com/overkazaf/cap/internal/workspace"
)

func newTestWorkspaceApp(t *testing.T, flows ...*types.Flow) *App {
	t.Helper()
	return newTestExpertToolsApp(t, flows...)
}

func TestWorkspaceGUIDefaultAndCustomLifecycle(t *testing.T) {
	app := newTestWorkspaceApp(t)

	// 1. Create default workspace.
	ws1, err := app.CreateWorkspace(CreateWorkspaceRequest{
		Name:          "Alpha Target",
		Description:   "Initial default dir workspace",
		PackageName:   "com.alpha.app",
		TargetSO:      "libalpha.so",
		ScopedDomains: []string{"https://API.Alpha.com:443/v1", "auth.alpha.com"},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace(default): %v", err)
	}
	if ws1.ID == "" || !ws1.Active || ws1.IsCustomDir || !ws1.DirExists {
		t.Fatalf("unexpected default workspace summary: %+v", ws1)
	}
	if len(ws1.ScopedDomains) != 2 || ws1.ScopedDomains[0] != "api.alpha.com" {
		t.Fatalf("expected normalized scoped domains, got %v", ws1.ScopedDomains)
	}
	for _, sub := range workspace.StandardSubdirs() {
		if fi, serr := os.Stat(filepath.Join(ws1.WorkspaceDir, sub)); serr != nil || !fi.IsDir() {
			t.Fatalf("missing standard subdir %s in %s: %v", sub, ws1.WorkspaceDir, serr)
		}
	}
	if _, err := os.Stat(filepath.Join(ws1.WorkspaceDir, workspace.ManifestFileName)); err != nil {
		t.Fatalf("missing workspace.json: %v", err)
	}

	// 2. Create custom folder workspace.
	customDir := filepath.Join(t.TempDir(), "beta-project")
	ws2, err := app.CreateWorkspace(CreateWorkspaceRequest{
		Name:          "Beta Custom",
		WorkspaceDir:  customDir,
		PackageName:   "com.beta.app",
		ScopedDomains: []string{"api.beta.io"},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace(custom): %v", err)
	}
	if !ws2.Active || !ws2.IsCustomDir || ws2.WorkspaceDir != customDir {
		t.Fatalf("unexpected custom workspace summary: %+v", ws2)
	}

	// 3. ListWorkspaces & SwitchWorkspace.
	list, err := app.ListWorkspaces()
	if err != nil {
		t.Fatalf("ListWorkspaces: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("ListWorkspaces len = %d, want 2", len(list))
	}

	switched, err := app.SwitchWorkspace(ws1.ID)
	if err != nil {
		t.Fatalf("SwitchWorkspace: %v", err)
	}
	if !switched.Active || switched.ID != ws1.ID {
		t.Fatalf("SwitchWorkspace returned unexpected summary: %+v", switched)
	}

	// 4. Write script file, list tree, read file, and reject traversal.
	if err := workspace.WriteFile(ws1.WorkspaceDir, "scripts/sign.py", "def sign(x):\n    return x\n"); err != nil {
		t.Fatalf("workspace.WriteFile: %v", err)
	}
	filesResp, err := app.ListWorkspaceFiles(ws1.ID)
	if err != nil {
		t.Fatalf("ListWorkspaceFiles: %v", err)
	}
	if filesResp.Stats.ScriptCount != 1 {
		t.Fatalf("ScriptCount = %d, want 1", filesResp.Stats.ScriptCount)
	}
	fc, err := app.ReadWorkspaceFile(ws1.ID, "scripts/sign.py")
	if err != nil {
		t.Fatalf("ReadWorkspaceFile: %v", err)
	}
	if !strings.Contains(fc.Content, "def sign(x):") {
		t.Fatalf("unexpected file content: %q", fc.Content)
	}
	if _, err := app.ReadWorkspaceFile(ws1.ID, "../outside.txt"); err == nil {
		t.Fatal("ReadWorkspaceFile must reject path traversal")
	}

	// 5. UpdateWorkspaceConfig + MigrateFiles into a new custom folder.
	migratedDir := filepath.Join(t.TempDir(), "alpha-migrated")
	updated, err := app.UpdateWorkspaceConfig(UpdateWorkspaceConfigRequest{
		CaseID:        ws1.ID,
		Name:          "Alpha Renamed",
		Description:   "Migrated to git repo",
		WorkspaceDir:  migratedDir,
		ScopedDomains: []string{"edge.alpha.com"},
		MigrateFiles:  true,
	})
	if err != nil {
		t.Fatalf("UpdateWorkspaceConfig(migrate): %v", err)
	}
	if updated.Name != "Alpha Renamed" || !updated.IsCustomDir || updated.WorkspaceDir != migratedDir {
		t.Fatalf("unexpected updated summary: %+v", updated)
	}
	if len(updated.ScopedDomains) != 1 || updated.ScopedDomains[0] != "edge.alpha.com" {
		t.Fatalf("unexpected updated scoped domains: %v", updated.ScopedDomains)
	}
	migratedScript, err := app.ReadWorkspaceFile(ws1.ID, "scripts/sign.py")
	if err != nil || !strings.Contains(migratedScript.Content, "def sign(x):") {
		t.Fatalf("expected migrated script in %s, got content=%+v err=%v", migratedDir, migratedScript, err)
	}

	// 6. OpenWorkspaceInFinder confinement check (mocked launcher).
	origOpen := openInOSFinderFn
	defer func() { openInOSFinderFn = origOpen }()
	var openedTarget string
	var openedReveal bool
	openInOSFinderFn = func(target string, reveal bool) error {
		openedTarget = target
		openedReveal = reveal
		return nil
	}
	if err := app.OpenWorkspaceInFinder(ws1.ID, "scripts/sign.py"); err != nil {
		t.Fatalf("OpenWorkspaceInFinder(file): %v", err)
	}
	if !openedReveal || !strings.HasSuffix(openedTarget, filepath.Join("scripts", "sign.py")) {
		t.Fatalf("unexpected finder call target=%q reveal=%v", openedTarget, openedReveal)
	}
	if err := app.OpenWorkspaceInFinder(ws1.ID, "../escape"); err == nil {
		t.Fatal("OpenWorkspaceInFinder must reject path traversal")
	}

	// 7. DeleteWorkspace on custom folder MUST NEVER delete user files even when deleteFiles=true!
	sentinel := filepath.Join(customDir, "user-keep.txt")
	if err := os.WriteFile(sentinel, []byte("precious"), 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	if err := app.DeleteWorkspace(ws2.ID, true); err != nil {
		t.Fatalf("DeleteWorkspace(custom): %v", err)
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("custom user folder file MUST NOT be deleted: %v", err)
	}

	// 8. DeleteWorkspace on default internal folder with deleteFiles=true removes internal folder.
	ws3, err := app.CreateWorkspace(CreateWorkspaceRequest{Name: "Temp Internal"})
	if err != nil {
		t.Fatalf("CreateWorkspace(ws3): %v", err)
	}
	if err := app.DeleteWorkspace(ws3.ID, true); err != nil {
		t.Fatalf("DeleteWorkspace(default, deleteFiles=true): %v", err)
	}
	if _, err := os.Stat(ws3.WorkspaceDir); !os.IsNotExist(err) {
		t.Fatalf("expected default internal workspace dir %s to be deleted, stat err=%v", ws3.WorkspaceDir, err)
	}
}

func TestExecCommandInWorkspaceAndToolsRouting(t *testing.T) {
	app := newTestWorkspaceApp(t)

	customDir := filepath.Join(t.TempDir(), "custom-re-ws")
	ws, err := app.CreateWorkspace(CreateWorkspaceRequest{
		Name:         "Custom Tooling WS",
		WorkspaceDir: customDir,
		PackageName:  "com.tools.demo",
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}

	// 1. ExecCommandInWorkspace runs inside the workspace directory.
	out, err := app.ExecCommandInWorkspace("pwd", ws.ID)
	if err != nil {
		t.Fatalf("ExecCommandInWorkspace: %v", err)
	}
	gotPwd := strings.TrimSpace(out)
	wantReal, _ := filepath.EvalSymlinks(customDir)
	gotReal, _ := filepath.EvalSymlinks(gotPwd)
	if gotReal != wantReal {
		t.Fatalf("ExecCommandInWorkspace pwd = %q (real %q), want %q (real %q)", gotPwd, gotReal, customDir, wantReal)
	}

	// 2. Seed a flow so promote_gateway binds route & adds upstream host to ScopedDomains!
	flow := &types.Flow{
		ID:         "flow-ws-001",
		Method:     "POST",
		URL:        "https://sign.partner.example.com/v2/order",
		Host:       "sign.partner.example.com",
		Path:       "/v2/order",
		Status:     200,
		ReqHeaders: map[string]string{"X-Sign": "abc"},
	}
	if err := app.store.SaveFlow(flow); err != nil {
		t.Fatalf("SaveFlow: %v", err)
	}

	toolCtx := newAgentToolContext(ai.AgentRunRequest{CaseID: ws.ID})
	handler := app.makeAllExpertToolHandler(toolCtx)

	// Write a script via workspace_file -> lands directly inside customDir!
	if _, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "workspace_file",
		Args: map[string]any{
			"action":  "write",
			"case_id": ws.ID,
			"path":    "scripts/sign_order.py",
			"content": "import json, sys\njson.dump({'sign': 'ok'}, sys.stdout)\n",
		},
	}); err != nil {
		t.Fatalf("workspace_file write: %v", err)
	}
	if _, err := os.Stat(filepath.Join(customDir, "scripts", "sign_order.py")); err != nil {
		t.Fatalf("expected script in custom workspace dir: %v", err)
	}

	// promote_gateway -> links route slug AND upstream host to workspace!
	if _, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "promote_gateway",
		Args: map[string]any{
			"case_id":       ws.ID,
			"signer_name":   "Order Signer",
			"workspace_path": "scripts/sign_order.py",
			"flow_id":       flow.ID,
			"route_slug":    "partner-order-v2",
			"target_header": "X-Sign",
		},
	}); err != nil {
		t.Fatalf("promote_gateway: %v", err)
	}

	afterPromote, err := app.GetWorkspaceSummary(ws.ID)
	if err != nil {
		t.Fatalf("GetWorkspaceSummary: %v", err)
	}
	if len(afterPromote.GatewayRouteIDs) != 1 || afterPromote.GatewayRouteIDs[0] != "partner-order-v2" {
		t.Fatalf("expected linked gateway route partner-order-v2, got %v", afterPromote.GatewayRouteIDs)
	}
	foundHost := false
	for _, d := range afterPromote.ScopedDomains {
		if d == "sign.partner.example.com" {
			foundHost = true
			break
		}
	}
	if !foundHost {
		t.Fatalf("expected upstream host sign.partner.example.com in scoped_domains, got %v", afterPromote.ScopedDomains)
	}

	// export_deployment -> writes into <customDir>/deploy/!
	rawDeploy, err := handler(context.Background(), ai.AgentToolCall{
		Tool: "export_deployment",
		Args: map[string]any{
			"case_id": ws.ID,
		},
	})
	if err != nil {
		t.Fatalf("export_deployment: %v", err)
	}
	var deployOut struct {
		DeployDir         string   `json:"deploy_dir"`
		OpenAPIPath       string   `json:"openapi_path"`
		DockerfilePath    string   `json:"dockerfile_path"`
		DockerComposePath string   `json:"docker_compose_path"`
		ScriptFiles       []string `json:"script_files"`
	}
	if err := json.Unmarshal([]byte(rawDeploy), &deployOut); err != nil {
		t.Fatalf("unmarshal export_deployment: %v", err)
	}
	wantDeployDir := filepath.Join(customDir, "deploy")
	if deployOut.DeployDir != wantDeployDir {
		t.Fatalf("deploy_dir = %q, want %q", deployOut.DeployDir, wantDeployDir)
	}
	for _, p := range []string{deployOut.OpenAPIPath, deployOut.DockerfilePath, deployOut.DockerComposePath} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("missing exported file %q: %v", p, err)
		}
	}
	if len(deployOut.ScriptFiles) != 1 {
		t.Fatalf("expected 1 bundled script file (excluding workspace.json & deploy/), got %v", deployOut.ScriptFiles)
	}
}
