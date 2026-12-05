package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/overkazaf/cap/internal/config"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/tui"
	"github.com/overkazaf/cap/internal/workspace"
)

type cliWorkspaceInfo struct {
	ID              string             `json:"id"`
	Name            string             `json:"name"`
	Description     string             `json:"description,omitempty"`
	Active          bool               `json:"active"`
	TargetAPK       string             `json:"target_apk,omitempty"`
	PackageName     string             `json:"package_name,omitempty"`
	TargetSO        string             `json:"target_so,omitempty"`
	WorkspaceDir    string             `json:"workspace_dir"`
	IsCustomDir     bool               `json:"is_custom_dir"`
	ScopedDomains   []string           `json:"scoped_domains"`
	GatewayRouteIDs []string           `json:"gateway_route_ids"`
	Stats           workspace.DirStats `json:"stats"`
	CreatedAt       string             `json:"created_at"`
	UpdatedAt       string             `json:"updated_at"`
}

func newWorkspaceCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "workspace",
		Aliases: []string{"ws"},
		Short:   "Manage unified local-directory RE workspaces",
		Long: `Manage unified local-directory reverse-engineering workspaces where scripts,
evidence, archives, deploy bundles, and reports live together under one folder:

  list    — List all RE workspaces and their local directory stats
  create  — Create & initialize a new RE workspace (default or custom --dir)
  info    — Inspect workspace metadata, scoped domains, and file tree stats

Examples:
  cap workspace list
  cap workspace create "OrderSign RE" --dir ~/projects/order-sign --apk ./app.apk --domains api.example.com
  cap workspace info --json`,
	}

	cmd.AddCommand(
		newWorkspaceListCmd(),
		newWorkspaceCreateCmd(),
		newWorkspaceInfoCmd(),
	)
	return cmd
}

func buildCLIWorkspaceInfo(capDir string, c *notes.Case, activeID string) cliWorkspaceInfo {
	wsDir, _ := workspace.ResolveDir(capDir, c.ID, c.WorkspaceDir)
	_, stats, _ := workspace.ListTree(wsDir, workspace.DefaultMaxEntries)
	domains := make([]string, len(c.ScopedDomains))
	copy(domains, c.ScopedDomains)
	routes := make([]string, len(c.GatewayRouteIDs))
	copy(routes, c.GatewayRouteIDs)
	return cliWorkspaceInfo{
		ID:              c.ID,
		Name:            c.Name,
		Description:     c.Description,
		Active:          c.ID == activeID,
		TargetAPK:       c.TargetAPK,
		PackageName:     c.PackageName,
		TargetSO:        c.TargetSO,
		WorkspaceDir:    wsDir,
		IsCustomDir:     strings.TrimSpace(c.WorkspaceDir) != "",
		ScopedDomains:   domains,
		GatewayRouteIDs: routes,
		Stats:           stats,
		CreatedAt:       c.CreatedAt,
		UpdatedAt:       c.UpdatedAt,
	}
}

func newWorkspaceListCmd() *cobra.Command {
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List all unified RE workspaces",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			capDir := config.DefaultDir()
			mgr, err := openNotesManager()
			if err != nil {
				return err
			}
			activeID := ""
			if active := mgr.GetActiveCase(); active != nil {
				activeID = active.ID
			}
			cases := mgr.ListCases()
			infos := make([]cliWorkspaceInfo, 0, len(cases))
			for _, cs := range cases {
				c, cerr := mgr.GetCase(cs.ID)
				if cerr != nil || c == nil {
					continue
				}
				infos = append(infos, buildCLIWorkspaceInfo(capDir, c, activeID))
			}

			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(infos)
			}

			if len(infos) == 0 {
				fmt.Fprintln(out, `No RE workspaces yet. Create one with: cap workspace create "My Target" --domains api.example.com`)
				return nil
			}
			fmt.Fprintf(out, "%-3s %-22s %-22s %-7s %-6s %s\n", "ACT", "ID", "NAME", "FILES", "MODE", "DIRECTORY")
			for _, ws := range infos {
				act := ""
				if ws.Active {
					act = "*"
				}
				mode := "default"
				if ws.IsCustomDir {
					mode = "custom"
				}
				fmt.Fprintf(out, "%-3s %-22s %-22s %-7d %-6s %s\n",
					act,
					ws.ID,
					tui.Truncate(ws.Name, 22),
					ws.Stats.TotalFiles,
					mode,
					ws.WorkspaceDir,
				)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func newWorkspaceCreateCmd() *cobra.Command {
	var (
		dirPath     string
		apkPath     string
		packageName string
		targetSO    string
		domainsRaw  []string
		desc        string
		jsonOut     bool
	)

	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create and initialize a unified local-directory RE workspace",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			name := strings.TrimSpace(args[0])
			if name == "" {
				return errors.New("workspace name is required")
			}

			customDir := strings.TrimSpace(dirPath)
			if customDir != "" {
				validated, err := workspace.ValidateCustomDir(customDir)
				if err != nil {
					return err
				}
				customDir = validated
			}

			var splitDomains []string
			for _, raw := range domainsRaw {
				for _, part := range strings.Split(raw, ",") {
					if p := strings.TrimSpace(part); p != "" {
						splitDomains = append(splitDomains, p)
					}
				}
			}
			domains := workspace.NormalizeDomains(splitDomains)
			targetDomain := ""
			if len(domains) > 0 {
				targetDomain = domains[0]
			}

			cleanAPK := strings.TrimSpace(apkPath)
			if cleanAPK != "" {
				if absAPK, err := filepath.Abs(cleanAPK); err == nil {
					cleanAPK = absAPK
				}
				if info, err := notes.InspectAPKQuick(cleanAPK); err == nil && info != nil {
					if strings.TrimSpace(packageName) == "" {
						packageName = info.PackageName
					}
					if strings.TrimSpace(targetSO) == "" {
						targetSO = info.SuggestedSO
					}
				}
			}

			capDir := config.DefaultDir()
			mgr, err := openNotesManager()
			if err != nil {
				return err
			}

			created, err := mgr.UpsertCase(notes.UpsertCaseRequest{
				Name:          name,
				Description:   strings.TrimSpace(desc),
				TargetAPK:     cleanAPK,
				PackageName:   strings.TrimSpace(packageName),
				TargetSO:      strings.TrimSpace(targetSO),
				TargetDomain:  targetDomain,
				WorkspaceDir:  customDir,
				ScopedDomains: domains,
			})
			if err != nil {
				return err
			}

			wsDir, err := workspace.ResolveDir(capDir, created.ID, created.WorkspaceDir)
			if err != nil {
				_ = mgr.DeleteCase(created.ID)
				return err
			}
			manifest := workspace.Manifest{
				SchemaVersion:   workspace.SchemaVersion,
				CaseID:          created.ID,
				Name:            created.Name,
				TargetAPK:       created.TargetAPK,
				PackageName:     created.PackageName,
				TargetSO:        created.TargetSO,
				ScopedDomains:   created.ScopedDomains,
				GatewayRouteIDs: created.GatewayRouteIDs,
				WorkspaceDir:    wsDir,
				CreatedAt:       created.CreatedAt,
				UpdatedAt:       created.UpdatedAt,
			}
			if err := workspace.InitDir(wsDir, manifest); err != nil {
				_ = mgr.DeleteCase(created.ID)
				return err
			}
			if err := mgr.SetActiveCase(created.ID); err != nil {
				return err
			}

			info := buildCLIWorkspaceInfo(capDir, created, created.ID)
			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(info)
			}

			fmt.Fprintf(out, "Created workspace %s (%s)\n", info.Name, info.ID)
			fmt.Fprintf(out, "Directory: %s\n", info.WorkspaceDir)
			if len(info.ScopedDomains) > 0 {
				fmt.Fprintf(out, "Domains:   %s\n", strings.Join(info.ScopedDomains, ", "))
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&dirPath, "dir", "", "custom local directory path for this workspace")
	cmd.Flags().StringVar(&apkPath, "apk", "", "target APK file path")
	cmd.Flags().StringVar(&packageName, "package", "", "target Android package name")
	cmd.Flags().StringVar(&targetSO, "so", "", "target native .so library")
	cmd.Flags().StringSliceVar(&domainsRaw, "domains", nil, "comma-separated scoped domains")
	cmd.Flags().StringVar(&desc, "desc", "", "workspace description")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func newWorkspaceInfoCmd() *cobra.Command {
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "info [case-id]",
		Short: "Show unified local workspace details and file counts",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			capDir := config.DefaultDir()
			mgr, err := openNotesManager()
			if err != nil {
				return err
			}

			activeID := ""
			if active := mgr.GetActiveCase(); active != nil {
				activeID = active.ID
			}

			var c *notes.Case
			if len(args) == 1 && strings.TrimSpace(args[0]) != "" {
				c, err = mgr.GetCase(args[0])
				if err != nil {
					return err
				}
			} else {
				c = mgr.GetActiveCase()
				if c == nil {
					return errors.New("no active workspace found")
				}
			}

			info := buildCLIWorkspaceInfo(capDir, c, activeID)
			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(info)
			}

			fmt.Fprintf(out, "Workspace: %s (%s)\n", info.Name, info.ID)
			fmt.Fprintf(out, "Active:    %v\n", info.Active)
			fmt.Fprintf(out, "Directory: %s (custom=%v, exists=%v)\n", info.WorkspaceDir, info.IsCustomDir, info.Stats.Exists)
			if info.PackageName != "" {
				fmt.Fprintf(out, "Package:   %s\n", info.PackageName)
			}
			if info.TargetAPK != "" {
				fmt.Fprintf(out, "APK:       %s\n", info.TargetAPK)
			}
			if info.TargetSO != "" {
				fmt.Fprintf(out, "Native SO: %s\n", info.TargetSO)
			}
			if len(info.ScopedDomains) > 0 {
				fmt.Fprintf(out, "Domains:   %s\n", strings.Join(info.ScopedDomains, ", "))
			}
			if len(info.GatewayRouteIDs) > 0 {
				fmt.Fprintf(out, "Routes:    %s\n", strings.Join(info.GatewayRouteIDs, ", "))
			}
			fmt.Fprintf(out, "Files:     %d total (scripts=%d, archive=%d, deploy=%d, reports=%d, %d bytes)\n",
				info.Stats.TotalFiles, info.Stats.ScriptCount, info.Stats.ArchiveCount,
				info.Stats.DeployCount, info.Stats.ReportCount, info.Stats.TotalBytes)
			return nil
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}
