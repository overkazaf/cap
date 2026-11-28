package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/overkazaf/cap/internal/config"
	"github.com/overkazaf/cap/internal/i18n"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/tui"
)

func openNotesManager() (*notes.Manager, error) {
	return notes.NewManager(filepath.Join(config.DefaultDir(), "notes"))
}

func newNotesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "notes",
		Short: "RE Notebook cases, APK quick inspection, evidence pins & Markdown reports",
		Long: `Manage reverse-engineering investigation cases, 6-step APK workflows,
structured evidence artifacts, investigation notes, and redacted Markdown reports:

  cases    — List, create, activate, or delete RE investigation cases
  inspect  — Pure-Go quick APK inspection (SHA-256, DEX, ABIs, native .so, package)
  add      — Add a Markdown investigation note to the active or specified case
  pin      — Pin a key evidence artifact (address/symbol/api/key/secret/hook/ioc)
  search   — Search notes and artifacts across the active or specified case
  export   — Export a Markdown investigation report (with optional secret redaction)

Examples:
  cap notes inspect ./target.apk --json
  cap notes cases create "TargetApp v8.4" --apk ./target.apk
  cap notes cases list
  cap notes cases use <case-id>
  cap notes add --title "JNI_OnLoad found" --category finding --module re-static --content "offset 0x1a4f0"
  cap notes pin --kind key --label "AES-128 Master Key" --value "00112233445566778899aabbccddeeff" --module re-crypto
  cap notes search "JNI" --json
  cap notes export --redact --out ./report.md`,
	}

	cmd.AddCommand(
		newNotesCasesCmd(),
		newNotesInspectCmd(),
		newNotesAddCmd(),
		newNotesPinCmd(),
		newNotesSearchCmd(),
		newNotesExportCmd(),
	)
	return cmd
}

func newNotesCasesCmd() *cobra.Command {
	var jsonOut bool

	cmd := &cobra.Command{
		Use:   "cases",
		Short: "List, create, activate, or delete RE cases",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runNotesCasesList(cmd, jsonOut)
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")

	cmd.AddCommand(
		newNotesCasesListCmd(),
		newNotesCasesCreateCmd(),
		newNotesCasesUseCmd(),
		newNotesCasesDeleteCmd(),
	)
	return cmd
}

func runNotesCasesList(cmd *cobra.Command, jsonOut bool) error {
	out := cmd.OutOrStdout()
	mgr, err := openNotesManager()
	if err != nil {
		return err
	}
	list := mgr.ListCases()

	if jsonOut {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(list)
	}

	styled := isStyledWriter(out)
	th := cliTheme(styled)
	if styled {
		printSectionHeader(out, th, i18n.T("cli.notes.cases.title"), fmt.Sprintf("%d", len(list)))
	}
	if len(list) == 0 {
		fmt.Fprintln(out, "No RE cases yet. Create one with: cap notes cases create \"My Case\" --apk ./app.apk")
		return nil
	}
	fmt.Fprintf(out, "%-3s %-22s %-24s %-22s %-8s %-7s %s\n", "ACT", "ID", "NAME", "PACKAGE", "STEPS", "NOTES", "ARTIFACTS")
	for _, c := range list {
		act := ""
		if c.IsActive {
			act = "*"
		}
		fmt.Fprintf(out, "%-3s %-22s %-24s %-22s %d/%-6d %-7d %d\n",
			act,
			c.ID,
			tui.Truncate(c.Name, 24),
			tui.Truncate(c.PackageName, 22),
			c.StepsDone,
			c.StepsTotal,
			c.NoteCount,
			c.ArtifactCount,
		)
	}
	return nil
}

func newNotesCasesListCmd() *cobra.Command {
	var jsonOut bool
	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List all RE cases",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runNotesCasesList(cmd, jsonOut)
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func newNotesCasesCreateCmd() *cobra.Command {
	var (
		name        string
		apkPath     string
		pkgName     string
		targetSO    string
		domain      string
		description string
		activate    bool
		jsonOut     bool
	)

	cmd := &cobra.Command{
		Use:   "create [name]",
		Short: "Create a new RE case (auto-inspecting --apk when provided)",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openNotesManager()
			if err != nil {
				return err
			}

			resolvedName := strings.TrimSpace(name)
			if resolvedName == "" && len(args) > 0 {
				resolvedName = strings.TrimSpace(strings.Join(args, " "))
			}

			req := notes.UpsertCaseRequest{
				Name:         resolvedName,
				Description:  strings.TrimSpace(description),
				TargetAPK:    strings.TrimSpace(apkPath),
				PackageName:  strings.TrimSpace(pkgName),
				TargetSO:     strings.TrimSpace(targetSO),
				TargetDomain: strings.TrimSpace(domain),
				Status:       notes.CaseStatusActive,
			}

			if req.TargetAPK != "" {
				if info, inspectErr := notes.InspectAPKQuick(req.TargetAPK); inspectErr == nil && info != nil {
					req.TargetAPK = info.APKPath
					req.APKSHA256 = info.SHA256
					req.APKSizeBytes = info.FileSize
					req.NativeLibs = info.NativeLibs
					if req.PackageName == "" {
						req.PackageName = info.PackageName
					}
					if req.TargetSO == "" {
						req.TargetSO = info.SuggestedSO
					}
					if req.Name == "" {
						if info.PackageName != "" {
							req.Name = info.PackageName
						} else {
							req.Name = info.FileName
						}
					}
				}
			}

			created, err := mgr.UpsertCase(req)
			if err != nil {
				return err
			}
			if activate {
				if err := mgr.SetActiveCase(created.ID); err != nil {
					return err
				}
			}

			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(created)
			}

			fmt.Fprintf(out, "Created RE case %s (%s)\n", created.ID, created.Name)
			if created.PackageName != "" {
				fmt.Fprintf(out, "Package:    %s\n", created.PackageName)
			}
			if created.TargetSO != "" {
				fmt.Fprintf(out, "Target SO:  %s\n", created.TargetSO)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&name, "name", "", "case name")
	cmd.Flags().StringVar(&apkPath, "apk", "", "target APK file path (auto-inspected if readable)")
	cmd.Flags().StringVar(&pkgName, "pkg", "", "Android package name")
	cmd.Flags().StringVar(&targetSO, "so", "", "target native library (.so)")
	cmd.Flags().StringVar(&domain, "domain", "", "target API domain")
	cmd.Flags().StringVar(&description, "desc", "", "case description or scope")
	cmd.Flags().BoolVar(&activate, "activate", true, "set the newly created case as active")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func newNotesCasesUseCmd() *cobra.Command {
	var jsonOut bool

	cmd := &cobra.Command{
		Use:   "use <case-id>",
		Short: "Set the active RE case",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openNotesManager()
			if err != nil {
				return err
			}
			id := strings.TrimSpace(args[0])
			if err := mgr.SetActiveCase(id); err != nil {
				return err
			}
			active, err := mgr.GetCase(id)
			if err != nil {
				return err
			}

			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(active)
			}
			fmt.Fprintf(out, "Active RE case set to %s (%s)\n", active.ID, active.Name)
			return nil
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func newNotesCasesDeleteCmd() *cobra.Command {
	var jsonOut bool

	cmd := &cobra.Command{
		Use:     "delete <case-id>",
		Aliases: []string{"rm"},
		Short:   "Delete an RE case by ID",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openNotesManager()
			if err != nil {
				return err
			}
			id := strings.TrimSpace(args[0])
			if err := mgr.DeleteCase(id); err != nil {
				return err
			}

			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(map[string]any{"deleted": id})
			}
			fmt.Fprintf(out, "Deleted RE case %s.\n", id)
			return nil
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func newNotesInspectCmd() *cobra.Command {
	var jsonOut bool

	cmd := &cobra.Command{
		Use:   "inspect <apk>",
		Short: "Inspect an APK archive (SHA-256, DEX count, ABIs, native .so, package)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			info, err := notes.InspectAPKQuick(args[0])
			if err != nil {
				return err
			}

			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(info)
			}

			styled := isStyledWriter(out)
			th := cliTheme(styled)
			if styled {
				printSectionHeader(out, th, i18n.T("cli.notes.inspect.title"), info.FileName)
			}
			fmt.Fprintf(out, "APK Path:     %s\n", info.APKPath)
			fmt.Fprintf(out, "Package:      %s\n", valueOrDash(info.PackageName))
			fmt.Fprintf(out, "SHA-256:      %s\n", info.SHA256)
			fmt.Fprintf(out, "Size:         %d bytes\n", info.FileSize)
			fmt.Fprintf(out, "DEX Files:    %d (entries: %d, manifest: %v)\n", info.DEXCount, info.EntryCount, info.HasManifest)
			fmt.Fprintf(out, "ABIs:         %s\n", joinOrDash(info.ABIs))
			fmt.Fprintf(out, "Suggested SO: %s\n", valueOrDash(info.SuggestedSO))
			if len(info.NativeLibs) > 0 {
				fmt.Fprintf(out, "Native Libs (%d):\n", len(info.NativeLibs))
				for _, lib := range info.NativeLibs {
					fmt.Fprintf(out, "  - %s\n", lib)
				}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func newNotesAddCmd() *cobra.Command {
	var (
		caseID   string
		title    string
		category string
		module   string
		tags     []string
		content  string
		filePath string
		pinned   bool
		jsonOut  bool
	)

	cmd := &cobra.Command{
		Use:   "add [title]",
		Short: "Add a Markdown investigation note to the active or specified case",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openNotesManager()
			if err != nil {
				return err
			}

			resolvedTitle := strings.TrimSpace(title)
			if resolvedTitle == "" && len(args) > 0 {
				resolvedTitle = strings.TrimSpace(strings.Join(args, " "))
			}

			resolvedContent := content
			if strings.TrimSpace(filePath) != "" {
				raw, err := os.ReadFile(filePath)
				if err != nil {
					return fmt.Errorf("read --file %q: %w", filePath, err)
				}
				resolvedContent = string(raw)
			}

			var cleanTags []string
			for _, tItem := range tags {
				for _, part := range strings.Split(tItem, ",") {
					if p := strings.TrimSpace(part); p != "" {
						cleanTags = append(cleanTags, p)
					}
				}
			}

			saved, err := mgr.UpsertNote(caseID, notes.UpsertNoteRequest{
				Title:    resolvedTitle,
				Category: category,
				Module:   module,
				Tags:     cleanTags,
				Content:  resolvedContent,
				Pinned:   pinned,
			})
			if err != nil {
				return err
			}

			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(saved)
			}

			styled := isStyledWriter(out)
			th := cliTheme(styled)
			if styled {
				printSectionHeader(out, th, i18n.T("cli.notes.add.title"), saved.ID)
			}
			fmt.Fprintf(out, "Saved note %s [%s] %s\n", saved.ID, saved.Category, saved.Title)
			return nil
		},
	}

	cmd.Flags().StringVar(&caseID, "case", "", "target case ID (defaults to active case)")
	cmd.Flags().StringVar(&title, "title", "", "note title")
	cmd.Flags().StringVar(&category, "category", notes.NoteCategoryObservation, "category: observation, hypothesis, finding, snippet, todo")
	cmd.Flags().StringVar(&module, "module", "", "source workspace/module (e.g. re-static, frida, flows)")
	cmd.Flags().StringSliceVar(&tags, "tags", nil, "comma-separated tags")
	cmd.Flags().StringVar(&content, "content", "", "Markdown note content")
	cmd.Flags().StringVar(&filePath, "file", "", "read note content from file")
	cmd.Flags().BoolVar(&pinned, "pin", false, "pin this note to the top")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func newNotesPinCmd() *cobra.Command {
	var (
		caseID   string
		kind     string
		label    string
		value    string
		module   string
		note     string
		unpinned bool
		jsonOut  bool
	)

	cmd := &cobra.Command{
		Use:   "pin [label] [value]",
		Short: "Pin a key evidence artifact (address/symbol/api/key/secret/hook/ioc)",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openNotesManager()
			if err != nil {
				return err
			}

			resolvedLabel := strings.TrimSpace(label)
			resolvedValue := strings.TrimSpace(value)
			if len(args) >= 2 {
				if resolvedLabel == "" {
					resolvedLabel = strings.TrimSpace(args[0])
				}
				if resolvedValue == "" {
					resolvedValue = strings.TrimSpace(args[1])
				}
			} else if len(args) == 1 {
				if resolvedValue == "" {
					resolvedValue = strings.TrimSpace(args[0])
				}
			}

			saved, err := mgr.UpsertArtifact(caseID, notes.UpsertArtifactRequest{
				Kind:   kind,
				Label:  resolvedLabel,
				Value:  resolvedValue,
				Module: module,
				Note:   note,
				Pinned: !unpinned,
			})
			if err != nil {
				return err
			}

			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(saved)
			}

			styled := isStyledWriter(out)
			th := cliTheme(styled)
			if styled {
				printSectionHeader(out, th, i18n.T("cli.notes.pin.title"), saved.ID)
			}
			fmt.Fprintf(out, "Pinned artifact %s [%s] %s = %s\n", saved.ID, saved.Kind, saved.Label, saved.Value)
			return nil
		},
	}

	cmd.Flags().StringVar(&caseID, "case", "", "target case ID (defaults to active case)")
	cmd.Flags().StringVar(&kind, "kind", notes.ArtifactKindAddress, "kind: address, symbol, api, key, secret, hook, ioc")
	cmd.Flags().StringVar(&label, "label", "", "artifact label")
	cmd.Flags().StringVar(&value, "value", "", "artifact value")
	cmd.Flags().StringVar(&module, "module", "", "source workspace/module")
	cmd.Flags().StringVar(&note, "note", "", "optional context note")
	cmd.Flags().BoolVar(&unpinned, "unpinned", false, "store artifact without pinning it to the top")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func newNotesSearchCmd() *cobra.Command {
	var (
		caseID   string
		category string
		module   string
		jsonOut  bool
	)

	cmd := &cobra.Command{
		Use:   "search [query]",
		Short: "Search notes and artifacts in the active or specified case",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openNotesManager()
			if err != nil {
				return err
			}

			query := strings.TrimSpace(strings.Join(args, " "))
			res, err := mgr.Search(caseID, query, category, module)
			if err != nil {
				return err
			}

			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(res)
			}

			styled := isStyledWriter(out)
			th := cliTheme(styled)
			if styled {
				printSectionHeader(out, th, i18n.T("cli.notes.search.title"), fmt.Sprintf("%d notes · %d artifacts", len(res.Notes), len(res.Artifacts)))
			}
			fmt.Fprintf(out, "Case: %s (%d notes, %d artifacts)\n", valueOrDash(res.CaseID), len(res.Notes), len(res.Artifacts))
			if len(res.Artifacts) > 0 {
				fmt.Fprintln(out, "\nArtifacts:")
				for _, a := range res.Artifacts {
					pin := " "
					if a.Pinned {
						pin = "*"
					}
					fmt.Fprintf(out, "  %s [%s] %s = %s (%s)\n", pin, a.Kind, a.Label, a.Value, valueOrDash(a.Module))
				}
			}
			if len(res.Notes) > 0 {
				fmt.Fprintln(out, "\nNotes:")
				for _, n := range res.Notes {
					pin := " "
					if n.Pinned {
						pin = "*"
					}
					fmt.Fprintf(out, "  %s [%s] %s (%s)\n", pin, n.Category, n.Title, valueOrDash(n.Module))
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&caseID, "case", "", "target case ID (defaults to active case)")
	cmd.Flags().StringVar(&category, "category", "", "filter by note category or artifact kind")
	cmd.Flags().StringVar(&module, "module", "", "filter by source module")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func newNotesExportCmd() *cobra.Command {
	var (
		caseID  string
		redact  bool
		outPath string
		jsonOut bool
	)

	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export an RE case as a Markdown report (optionally redacted)",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openNotesManager()
			if err != nil {
				return err
			}

			opts := notes.ExportOptions{RedactSecrets: redact}
			if strings.TrimSpace(outPath) != "" {
				savedPath, err := mgr.SaveReportToFile(caseID, opts, outPath)
				if err != nil {
					return err
				}
				if jsonOut {
					enc := json.NewEncoder(out)
					enc.SetIndent("", "  ")
					return enc.Encode(map[string]any{
						"case_id": caseID,
						"path":    savedPath,
						"redact":  redact,
					})
				}
				styled := isStyledWriter(out)
				th := cliTheme(styled)
				if styled {
					printSectionHeader(out, th, i18n.T("cli.notes.export.title"), savedPath)
				}
				fmt.Fprintf(out, "Saved Markdown report to %s\n", savedPath)
				return nil
			}

			md, err := mgr.ExportMarkdown(caseID, opts)
			if err != nil {
				return err
			}
			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(map[string]any{
					"case_id":  caseID,
					"redact":   redact,
					"markdown": md,
				})
			}
			fmt.Fprint(out, md)
			return nil
		},
	}

	cmd.Flags().StringVar(&caseID, "case", "", "target case ID (defaults to active case)")
	cmd.Flags().BoolVar(&redact, "redact", false, "redact secret artifacts, tokens, private keys, and local home paths")
	cmd.Flags().StringVar(&outPath, "out", "", "save Markdown report to file path")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func valueOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func joinOrDash(list []string) string {
	if len(list) == 0 {
		return "-"
	}
	return strings.Join(list, ", ")
}
