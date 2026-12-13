package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/overkazaf/cap/internal/config"
	"github.com/overkazaf/cap/internal/pkgvault"
	"github.com/overkazaf/cap/internal/tui"
)

func cmdContext(cmd *cobra.Command) context.Context {
	if cmd != nil && cmd.Context() != nil {
		return cmd.Context()
	}
	return context.Background()
}

func openPkgVault() (*pkgvault.Manager, error) {
	return pkgvault.NewManager(config.DefaultDir())
}

func writePkgJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func newPkgCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "pkg",
		Aliases: []string{"packages", "vault"},
		Short:   "Manage multi-platform target packages (APK, IPA, WXAPKG, HAR, native binaries)",
		Long: `Manage CAP's Multi-Platform App Package & Target Artifact Vault across Android
(.apk/.xapk/.apks), iOS (.ipa/Mach-O), MiniApp (.wxapkg), Web (.har/.js/.wasm/.zip),
and Desktop/Native (.so/.dylib/.dll/.exe/.app/.asar) targets:

  list         — List indexed packages with platform/category/search filters
  import       — Import and inspect a local package file
  scan         — Scan a directory for supported target packages
  download     — Download a package over http(s) with SHA-256 verification
  device-apps  — List installed apps on a connected Android ADB device
  pull         — Pull an APK (or split .apks bundle) from an Android device
  install      — Install a vaulted Android package onto a connected device
  inspect      — Re-inspect binary metadata for an indexed package
  unpack       — Unpack a .wxapkg (with optional V1MMWX --wxid), .asar, .ipa, or .apk archive
  tag          — Update name, platform, category, tags, note, or star state
  delete       — Remove a package from the vault index (and optional managed copy)`,
	}

	cmd.AddCommand(
		newPkgListCmd(),
		newPkgImportCmd(),
		newPkgScanCmd(),
		newPkgDownloadCmd(),
		newPkgDeviceAppsCmd(),
		newPkgPullCmd(),
		newPkgInstallCmd(),
		newPkgInspectCmd(),
		newPkgUnpackCmd(),
		newPkgTagCmd(),
		newPkgDeleteCmd(),
	)
	return cmd
}

func newPkgListCmd() *cobra.Command {
	var (
		platform string
		category string
		search   string
		starred  bool
		jsonOut  bool
	)

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List indexed target packages in the vault",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openPkgVault()
			if err != nil {
				return err
			}
			resp, err := mgr.List(pkgvault.ListFilter{
				Platform:    platform,
				Category:    category,
				Search:      search,
				StarredOnly: starred,
			})
			if err != nil {
				return err
			}
			if jsonOut {
				return writePkgJSON(out, resp)
			}

			if len(resp.Packages) == 0 {
				fmt.Fprintln(out, "No packages found in vault. Import one with: cap pkg import <file>")
				return nil
			}
			fmt.Fprintf(out, "%-2s %-16s %-8s %-7s %-10s %-24s %-24s %s\n",
				"ST", "ID", "PLATFORM", "FORMAT", "CATEGORY", "NAME", "PACKAGE", "SIZE")
			for _, p := range resp.Packages {
				star := " "
				if p.Starred {
					star = "*"
				}
				fmt.Fprintf(out, "%-2s %-16s %-8s %-7s %-10s %-24s %-24s %s\n",
					star,
					p.ID,
					p.Platform,
					strings.ToUpper(p.Format),
					p.Category,
					tui.Truncate(p.Name, 24),
					tui.Truncate(p.PackageName, 24),
					formatPkgBytes(p.SizeBytes),
				)
			}
			fmt.Fprintf(out, "\nTotal: %d  Vault: %s\n", resp.Total, resp.VaultDir)
			return nil
		},
	}

	cmd.Flags().StringVar(&platform, "platform", "", "filter by platform (android, ios, miniapp, web, desktop)")
	cmd.Flags().StringVar(&category, "category", "", "filter by category (fintech, ecommerce, social, media, tool, game, security, demo, other)")
	cmd.Flags().StringVar(&search, "search", "", "case-insensitive substring search")
	cmd.Flags().BoolVar(&starred, "starred", false, "show only starred packages")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output pure JSON")
	return cmd
}

func newPkgImportCmd() *cobra.Command {
	var (
		category string
		tags     []string
		name     string
		note     string
		copyFile bool
		jsonOut  bool
	)

	cmd := &cobra.Command{
		Use:   "import <file>",
		Short: "Import and inspect a local package file into the vault",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openPkgVault()
			if err != nil {
				return err
			}
			item, err := mgr.ImportLocal(pkgvault.ImportRequest{
				FilePath:      args[0],
				Name:          name,
				Category:      category,
				Tags:          tags,
				Notes:         note,
				CopyIntoVault: copyFile,
				Source:        pkgvault.SourceImport,
			})
			if err != nil {
				return err
			}
			if jsonOut {
				return writePkgJSON(out, item)
			}
			printPkgDetail(out, item)
			return nil
		},
	}

	cmd.Flags().StringVar(&category, "category", "", "package category")
	cmd.Flags().StringSliceVar(&tags, "tags", nil, "comma-separated tags")
	cmd.Flags().StringVar(&name, "name", "", "display name override")
	cmd.Flags().StringVar(&note, "note", "", "initial investigation note")
	cmd.Flags().BoolVar(&copyFile, "copy", false, "copy file into managed vault directory")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output pure JSON")
	return cmd
}

func newPkgScanCmd() *cobra.Command {
	var (
		category  string
		tags      []string
		copyFile  bool
		recursive bool
		jsonOut   bool
	)

	cmd := &cobra.Command{
		Use:   "scan <dir>",
		Short: "Scan a directory for supported target packages",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openPkgVault()
			if err != nil {
				return err
			}
			res, err := mgr.ScanDirectory(pkgvault.ScanDirRequest{
				DirPath:       args[0],
				Category:      category,
				Tags:          tags,
				CopyIntoVault: copyFile,
				Recursive:     recursive,
			})
			if err != nil {
				return err
			}
			if jsonOut {
				return writePkgJSON(out, res)
			}
			fmt.Fprintf(out, "Scanned: %s\n", res.DirPath)
			fmt.Fprintf(out, "Files:   %d scanned, %d imported, %d skipped\n", res.Scanned, res.Imported, res.Skipped)
			for _, item := range res.Packages {
				fmt.Fprintf(out, "  + %-16s [%s/%s] %s (%s)\n", item.ID, item.Platform, item.Format, item.Name, formatPkgBytes(item.SizeBytes))
			}
			for _, e := range res.Errors {
				fmt.Fprintf(out, "  ! %s\n", e)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&category, "category", "", "default category for newly imported packages")
	cmd.Flags().StringSliceVar(&tags, "tags", nil, "comma-separated tags for newly imported packages")
	cmd.Flags().BoolVar(&copyFile, "copy", false, "copy discovered files into managed vault directory")
	cmd.Flags().BoolVar(&recursive, "recursive", false, "recursively scan subdirectories (max depth 3)")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output pure JSON")
	return cmd
}

func newPkgDownloadCmd() *cobra.Command {
	var (
		category string
		tags     []string
		name     string
		sha256   string
		jsonOut  bool
	)

	cmd := &cobra.Command{
		Use:   "download <url>",
		Short: "Download a package from an http(s) URL into the managed vault",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			errOut := cmd.ErrOrStderr()
			mgr, err := openPkgVault()
			if err != nil {
				return err
			}

			var onProgress func(pkgvault.DownloadProgress)
			if !jsonOut {
				lastStatus := ""
				onProgress = func(p pkgvault.DownloadProgress) {
					if p.Status != lastStatus && (p.Status == pkgvault.DownloadStatusStarting || p.Status == pkgvault.DownloadStatusInspecting) {
						fmt.Fprintf(errOut, "[%s] %s\n", p.Status, p.Filename)
						lastStatus = p.Status
					}
				}
			}

			ctx, cancel := context.WithTimeout(cmdContext(cmd), 10*time.Minute)
			defer cancel()

			item, err := mgr.DownloadFromURL(ctx, pkgvault.DownloadRequest{
				URL:            args[0],
				Name:           name,
				Category:       category,
				Tags:           tags,
				ExpectedSHA256: sha256,
			}, onProgress)
			if err != nil {
				return err
			}
			if jsonOut {
				return writePkgJSON(out, item)
			}
			printPkgDetail(out, item)
			return nil
		},
	}

	cmd.Flags().StringVar(&category, "category", "", "package category")
	cmd.Flags().StringSliceVar(&tags, "tags", nil, "comma-separated tags")
	cmd.Flags().StringVar(&name, "name", "", "display name override")
	cmd.Flags().StringVar(&sha256, "sha256", "", "expected SHA-256 hex digest for verification")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output pure JSON")
	return cmd
}

func newPkgDeviceAppsCmd() *cobra.Command {
	var (
		serial  string
		showAll bool
		jsonOut bool
	)

	cmd := &cobra.Command{
		Use:   "device-apps",
		Short: "List installed packages on a connected Android ADB device",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openPkgVault()
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmdContext(cmd), 20*time.Second)
			defer cancel()

			apps, err := mgr.ListDevicePackages(ctx, serial, !showAll)
			if err != nil {
				return err
			}
			if jsonOut {
				return writePkgJSON(out, apps)
			}
			if len(apps) == 0 {
				fmt.Fprintln(out, "No matching packages found on device.")
				return nil
			}
			fmt.Fprintf(out, "%-38s %-6s %s\n", "PACKAGE", "TYPE", "APK PATH")
			for _, app := range apps {
				kind := "user"
				if app.IsSystem {
					kind = "sys"
				}
				fmt.Fprintf(out, "%-38s %-6s %s\n", tui.Truncate(app.PackageName, 38), kind, app.APKPath)
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&serial, "serial", "s", "", "target Android ADB device serial")
	cmd.Flags().BoolVar(&showAll, "all", false, "include system packages")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output pure JSON")
	return cmd
}

func newPkgPullCmd() *cobra.Command {
	var (
		serial   string
		category string
		tags     []string
		jsonOut  bool
	)

	cmd := &cobra.Command{
		Use:   "pull <package-name>",
		Short: "Pull an installed Android APK (or split APKs as .apks) from a device into the vault",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openPkgVault()
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmdContext(cmd), 3*time.Minute)
			defer cancel()

			item, err := mgr.PullFromDevice(ctx, pkgvault.PullDeviceRequest{
				Serial:      serial,
				PackageName: args[0],
				Category:    category,
				Tags:        tags,
			})
			if err != nil {
				return err
			}
			if jsonOut {
				return writePkgJSON(out, item)
			}
			printPkgDetail(out, item)
			return nil
		},
	}

	cmd.Flags().StringVarP(&serial, "serial", "s", "", "target Android ADB device serial")
	cmd.Flags().StringVar(&category, "category", "", "package category")
	cmd.Flags().StringSliceVar(&tags, "tags", nil, "comma-separated tags")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output pure JSON")
	return cmd
}

func newPkgInstallCmd() *cobra.Command {
	var (
		serial  string
		jsonOut bool
	)

	cmd := &cobra.Command{
		Use:   "install <id-or-pkg>",
		Short: "Install a vaulted Android package (.apk/.apks/.xapk) onto a connected device",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openPkgVault()
			if err != nil {
				return err
			}

			pkgID, err := resolvePkgIDOrName(mgr, args[0])
			if err != nil {
				return err
			}

			ctx, cancel := context.WithTimeout(cmdContext(cmd), 3*time.Minute)
			defer cancel()

			res, err := mgr.InstallToDevice(ctx, pkgID, serial)
			if err != nil {
				return err
			}
			if jsonOut {
				return writePkgJSON(out, res)
			}
			status := "OK"
			if !res.OK {
				status = "FAILED"
			}
			fmt.Fprintf(out, "Install [%s] id=%s package=%s duration=%dms\n", status, res.ID, res.PackageName, res.DurationMs)
			if res.Output != "" {
				fmt.Fprintln(out, res.Output)
			}
			if !res.OK {
				return fmt.Errorf("adb install failed: %s", res.Output)
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&serial, "serial", "s", "", "target Android ADB device serial")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output pure JSON")
	return cmd
}

func newPkgInspectCmd() *cobra.Command {
	var jsonOut bool

	cmd := &cobra.Command{
		Use:   "inspect <id>",
		Short: "Re-inspect binary metadata for an indexed package",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openPkgVault()
			if err != nil {
				return err
			}
			item, err := mgr.Reinspect(args[0])
			if err != nil {
				return err
			}
			if jsonOut {
				return writePkgJSON(out, item)
			}
			printPkgDetail(out, item)
			return nil
		},
	}

	cmd.Flags().BoolVar(&jsonOut, "json", false, "output pure JSON")
	return cmd
}

func newPkgUnpackCmd() *cobra.Command {
	var (
		outDir  string
		wxid    string
		jsonOut bool
	)

	cmd := &cobra.Command{
		Use:   "unpack <pkg-id-or-path>",
		Short: "Unpack a .wxapkg (with optional V1MMWX --wxid decryption), Electron .asar, .ipa, or .apk archive",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			target := strings.TrimSpace(args[0])
			if target == "" {
				return errors.New("package id or file path is required")
			}

			filePath := target
			if st, err := os.Stat(target); err != nil || st.IsDir() {
				if err == nil && st.IsDir() && strings.HasSuffix(strings.ToLower(target), ".app") {
					asarCandidate := filepath.Join(target, "Contents", "Resources", "app.asar")
					if ast, aerr := os.Stat(asarCandidate); aerr == nil && ast.Mode().IsRegular() {
						filePath = asarCandidate
					} else {
						return fmt.Errorf("macOS .app bundle %q does not contain Contents/Resources/app.asar", target)
					}
				} else {
					mgr, merr := openPkgVault()
					if merr != nil {
						return merr
					}
					pkgID, rerr := resolvePkgIDOrName(mgr, target)
					if rerr != nil {
						return rerr
					}
					item, gerr := mgr.Get(pkgID)
					if gerr != nil {
						return gerr
					}
					filePath = item.FilePath
					if wxid == "" && item.Platform == pkgvault.PlatformMiniApp && strings.HasPrefix(strings.ToLower(item.PackageName), "wx") {
						wxid = item.PackageName
					}
				}
			}

			destDir := strings.TrimSpace(outDir)
			if destDir == "" {
				base := filepath.Base(filePath)
				stem := strings.TrimSuffix(base, filepath.Ext(base))
				if stem == "" {
					stem = "package"
				}
				destDir = stem + "_unpacked"
			}

			res, err := pkgvault.UnpackPackage(filePath, destDir, wxid)
			if err != nil {
				return err
			}
			if jsonOut {
				return writePkgJSON(out, res)
			}
			fmt.Fprintf(out, "Unpacked:  %s\n", filePath)
			fmt.Fprintf(out, "Output:    %s\n", res.OutDir)
			fmt.Fprintf(out, "Files:     %d (decrypted=%v)\n", res.FileCount, res.Decrypted)
			if len(res.SampleFiles) > 0 {
				fmt.Fprintf(out, "Samples:   %s\n", strings.Join(res.SampleFiles, ", "))
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&outDir, "out", "o", "", "destination directory (defaults to <name>_unpacked)")
	cmd.Flags().StringVar(&wxid, "wxid", "", "WeChat Mini Program AppID (wx...) for V1MMWX decryption")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output pure JSON")
	return cmd
}

func newPkgTagCmd() *cobra.Command {
	var (
		name     string
		platform string
		category string
		tags     []string
		note     string
		star     bool
		unstar   bool
		jsonOut  bool
	)

	cmd := &cobra.Command{
		Use:   "tag <id>",
		Short: "Update metadata, classification, tags, notes, or starred state for a package",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			if star && unstar {
				return errors.New("cannot specify both --star and --unstar")
			}

			req := pkgvault.UpdateMetaRequest{ID: strings.TrimSpace(args[0])}
			flags := cmd.Flags()
			if flags.Changed("name") {
				v := name
				req.Name = &v
			}
			if flags.Changed("platform") {
				v := platform
				req.Platform = &v
			}
			if flags.Changed("category") {
				v := category
				req.Category = &v
			}
			if flags.Changed("tags") {
				v := append([]string{}, tags...)
				req.Tags = &v
			}
			if flags.Changed("note") {
				v := note
				req.Notes = &v
			}
			if star {
				v := true
				req.Starred = &v
			} else if unstar {
				v := false
				req.Starred = &v
			}

			mgr, err := openPkgVault()
			if err != nil {
				return err
			}
			item, err := mgr.UpdateMeta(req)
			if err != nil {
				return err
			}
			if jsonOut {
				return writePkgJSON(out, item)
			}
			printPkgDetail(out, item)
			return nil
		},
	}

	cmd.Flags().StringVar(&name, "name", "", "display name")
	cmd.Flags().StringVar(&platform, "platform", "", "platform (android, ios, miniapp, web, desktop)")
	cmd.Flags().StringVar(&category, "category", "", "category (fintech, ecommerce, social, media, tool, game, security, demo, other)")
	cmd.Flags().StringSliceVar(&tags, "tags", nil, "comma-separated tags (replaces existing tags)")
	cmd.Flags().StringVar(&note, "note", "", "notes text")
	cmd.Flags().BoolVar(&star, "star", false, "mark package as starred")
	cmd.Flags().BoolVar(&unstar, "unstar", false, "remove starred mark")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output pure JSON")
	return cmd
}

func newPkgDeleteCmd() *cobra.Command {
	var (
		deleteFile bool
		jsonOut    bool
	)

	cmd := &cobra.Command{
		Use:   "delete <id>",
		Short: "Remove a package from the vault index",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			id := strings.TrimSpace(args[0])
			mgr, err := openPkgVault()
			if err != nil {
				return err
			}
			if err := mgr.Delete(id, deleteFile); err != nil {
				return err
			}
			if jsonOut {
				return writePkgJSON(out, map[string]any{
					"id":                  id,
					"deleted":             true,
					"delete_managed_file": deleteFile,
				})
			}
			fmt.Fprintf(out, "Deleted package %s\n", id)
			return nil
		},
	}

	cmd.Flags().BoolVar(&deleteFile, "delete-file", false, "also delete managed vault copy on disk")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output pure JSON")
	return cmd
}

func resolvePkgIDOrName(mgr *pkgvault.Manager, query string) (string, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return "", errors.New("package id or package name is required")
	}
	if _, err := mgr.Get(q); err == nil {
		return q, nil
	}
	resp, err := mgr.List(pkgvault.ListFilter{})
	if err != nil {
		return "", err
	}
	for _, p := range resp.Packages {
		if strings.EqualFold(p.PackageName, q) {
			return p.ID, nil
		}
	}
	var prefixMatches []string
	for _, p := range resp.Packages {
		if strings.HasPrefix(p.ID, q) {
			prefixMatches = append(prefixMatches, p.ID)
		}
	}
	if len(prefixMatches) == 1 {
		return prefixMatches[0], nil
	}
	if len(prefixMatches) > 1 {
		return "", fmt.Errorf("ambiguous package id prefix %q (%s)", q, strings.Join(prefixMatches, ", "))
	}
	return "", fmt.Errorf("package %q not found in vault", q)
}

func printPkgDetail(w io.Writer, p *pkgvault.PackageItem) {
	if p == nil {
		return
	}
	fmt.Fprintf(w, "ID:        %s\n", p.ID)
	fmt.Fprintf(w, "Name:      %s\n", p.Name)
	fmt.Fprintf(w, "Platform:  %s (%s)\n", p.Platform, p.Format)
	fmt.Fprintf(w, "Category:  %s\n", p.Category)
	if p.PackageName != "" {
		fmt.Fprintf(w, "Package:   %s\n", p.PackageName)
	}
	if p.VersionName != "" || p.VersionCode != "" {
		fmt.Fprintf(w, "Version:   %s (%s)\n", p.VersionName, p.VersionCode)
	}
	if p.MinSDK != "" || p.TargetSDK != "" {
		fmt.Fprintf(w, "SDK:       min=%s target=%s\n", p.MinSDK, p.TargetSDK)
	}
	fmt.Fprintf(w, "Size:      %s (%d bytes)\n", formatPkgBytes(p.SizeBytes), p.SizeBytes)
	fmt.Fprintf(w, "SHA-256:   %s\n", p.SHA256)
	fmt.Fprintf(w, "Path:      %s (managed=%v, source=%s)\n", p.FilePath, p.Managed, p.Source)
	if len(p.ABIs) > 0 {
		fmt.Fprintf(w, "ABIs:      %s\n", strings.Join(p.ABIs, ", "))
	}
	if p.PrimarySO != "" {
		fmt.Fprintf(w, "PrimarySO: %s\n", p.PrimarySO)
	}
	if p.DEXCount > 0 {
		fmt.Fprintf(w, "DEX Count: %d\n", p.DEXCount)
	}
	if len(p.PackerHints) > 0 {
		fmt.Fprintf(w, "Packers:   %s\n", strings.Join(p.PackerHints, ", "))
	}
	if p.TLSPinCount > 0 {
		fmt.Fprintf(w, "TLS Pins:  %d\n", p.TLSPinCount)
	}
	if p.Platform == pkgvault.PlatformIOS {
		fmt.Fprintf(w, "FairPlay:  encrypted=%v\n", p.FairPlayEncrypted)
	}
	if len(p.Tags) > 0 {
		fmt.Fprintf(w, "Tags:      %s\n", strings.Join(p.Tags, ", "))
	}
	if p.Notes != "" {
		fmt.Fprintf(w, "Notes:     %s\n", p.Notes)
	}
	if p.CaseID != "" {
		fmt.Fprintf(w, "Case ID:   %s\n", p.CaseID)
	}
}

func formatPkgBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.2f GiB", float64(n)/float64(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.2f MiB", float64(n)/float64(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/float64(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
