package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/config"
	"github.com/overkazaf/cap/internal/i18n"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/tui"
)

func openAIManager() (*ai.Manager, error) {
	return ai.NewManager(config.DefaultDir())
}

func newAICmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ai",
		Short: "Multi-model AI assistant, diagnosis, and self-healing code fixes",
		Long: `Configure multi-model AI providers (OpenAI-compatible, Anthropic Claude,
Google Gemini, DeepSeek, Qwen/DashScope, local Ollama) and run AI-assisted
failure diagnosis and validated code patching:

  status    — Show active AI profile, auto-heal settings, and masked profile summary
  presets   — List built-in cloud and local LLM provider presets
  profiles  — List, add, activate, or delete configured AI model profiles
  test      — Probe connectivity to the active or specified AI profile
  diagnose  — Diagnose a failure from code, error message, and/or log file
  fix       — Diagnose and print unified diff (or apply validated patch with --apply)
  usage     — Inspect or clear persistent AI token consumption & call history
  skills    — List, inspect, discover, and import configurable RE skills (SKILL.md)
  harness   — Run a multi-model RE harness campaign with cross-model consensus
  writeup   — Generate a Markdown technical writeup or academic arXiv HTML report

Examples:
  cap ai status
  cap ai presets --json
  cap ai profiles --add --provider deepseek --api-key-env DEEPSEEK_API_KEY
  cap ai profiles --add "Local Ollama" --provider ollama --model qwen2.5-coder:14b
  cap ai profiles --activate <profile-id>
  cap ai test
  cap ai diagnose --scope qiling --file ./emulate.py --log-file ./run.log
  cap ai fix --scope frida --file ./hook.js --error "has more than one overload" --apply
  cap ai usage --limit 20
  cap ai skills --discover
  cap ai harness --goal "Audit APK hardening and locate JNI signing entrypoints" --models prof1,prof2 --skills android-re-methodology
  cap ai writeup --skill arxiv-writeup --case <case-id> --author 0xAF --out ./report.html`,
	}

	cmd.AddCommand(
		newAIStatusCmd(),
		newAIPresetsCmd(),
		newAIProfilesCmd(),
		newAITestCmd(),
		newAIDiagnoseCmd(),
		newAIFixCmd(),
		newAIUsageCmd(),
		newAISkillsCmd(),
		newAIHarnessCmd(),
		newAIWriteupCmd(),
	)
	return cmd
}

func newAIStatusCmd() *cobra.Command {
	var jsonOut bool

	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show AI provider configuration and auto-heal status",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openAIManager()
			if err != nil {
				return err
			}
			pub := mgr.GetPublicConfig()

			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(pub)
			}

			styled := isStyledWriter(out)
			th := cliTheme(styled)
			if styled {
				printSectionHeader(out, th, i18n.T("cli.ai.status.title"), "")
			}

			activeLabel := "(none)"
			for _, p := range pub.Profiles {
				if p.ID == pub.ActiveProfileID {
					activeLabel = fmt.Sprintf("%s (%s · %s · %s)", p.Name, p.ID, p.Provider, p.Model)
					break
				}
			}
			fmt.Fprintf(out, "Active Profile:   %s\n", activeLabel)
			fmt.Fprintf(out, "Profiles:         %d\n", len(pub.Profiles))
			fmt.Fprintf(out, "Auto-Heal:        %v (max retries: %d)\n", pub.AutoHealEnabled, pub.MaxAutoRetries)
			fmt.Fprintf(out, "Redact Secrets:   %v\n", pub.RedactSecrets)
			fmt.Fprintf(out, "Config File:      %s\n", mgr.Store().Path())
			return nil
		},
	}

	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func newAIPresetsCmd() *cobra.Command {
	var jsonOut bool

	cmd := &cobra.Command{
		Use:   "presets",
		Short: "List built-in AI model provider presets",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			presets := ai.ListProviderPresets()

			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(presets)
			}

			styled := isStyledWriter(out)
			th := cliTheme(styled)
			if styled {
				printSectionHeader(out, th, i18n.T("cli.ai.presets.title"), fmt.Sprintf("%d", len(presets)))
			}
			fmt.Fprintf(out, "%-11s %-18s %-14s %-24s %s\n", "ID", "NAME", "PROTOCOL", "DEFAULT MODEL", "BASE URL")
			for _, pr := range presets {
				fmt.Fprintf(out, "%-11s %-18s %-14s %-24s %s\n",
					pr.ID,
					tui.Truncate(pr.Name, 18),
					pr.Provider,
					tui.Truncate(pr.DefaultModel, 24),
					pr.BaseURL)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func findAIPresetByID(id string) (ai.ProviderPreset, bool) {
	needle := strings.ToLower(strings.TrimSpace(id))
	for _, pr := range ai.ListProviderPresets() {
		if strings.ToLower(pr.ID) == needle {
			return pr, true
		}
	}
	return ai.ProviderPreset{}, false
}

func newAIProfilesCmd() *cobra.Command {
	var (
		addName    string
		nameFlag   string
		idFlag     string
		provider   string
		baseURL    string
		model      string
		apiKey     string
		apiKeyEnv  string
		activateID string
		deleteID   string
		timeoutSec int
		maxTokens  int
		jsonOut    bool
	)

	cmd := &cobra.Command{
		Use:   "profiles",
		Short: "List, add, activate, or delete AI provider profiles",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openAIManager()
			if err != nil {
				return err
			}

			if strings.TrimSpace(deleteID) != "" {
				if err := mgr.DeleteProfile(deleteID); err != nil {
					return err
				}
				if jsonOut {
					enc := json.NewEncoder(out)
					enc.SetIndent("", "  ")
					return enc.Encode(map[string]any{"deleted": deleteID})
				}
				fmt.Fprintf(out, "Deleted AI profile %s.\n", deleteID)
				return nil
			}

			if cmd.Flags().Changed("add") {
				resolvedName := strings.TrimSpace(nameFlag)
				if resolvedName == "" && addName != "" && addName != "__auto__" {
					resolvedName = strings.TrimSpace(addName)
				}
				if resolvedName == "" && len(args) > 0 {
					resolvedName = strings.TrimSpace(args[0])
				}

				effProvider := strings.TrimSpace(provider)
				effBaseURL := strings.TrimSpace(baseURL)
				effModel := strings.TrimSpace(model)

				// Support passing a preset ID (e.g. "openai", "deepseek", "qwen", "glm", "anthropic", "gemini", "ollama")
				// to --provider while honoring explicit --base-url / --model overrides.
				if pr, ok := findAIPresetByID(effProvider); ok {
					effProvider = pr.Provider
					if effBaseURL == "" {
						effBaseURL = pr.BaseURL
					}
					if effModel == "" {
						effModel = pr.DefaultModel
					}
					if resolvedName == "" {
						resolvedName = pr.Name
					}
				}

				effKey := strings.TrimSpace(apiKey)
				if envName := strings.TrimSpace(apiKeyEnv); envName != "" && effKey == "" {
					effKey = strings.TrimSpace(os.Getenv(envName))
					if effKey == "" {
						return fmt.Errorf("environment variable %q is not set or empty", envName)
					}
				}

				saved, err := mgr.UpsertProfile(ai.ProviderConfig{
					ID:         strings.TrimSpace(idFlag),
					Name:       resolvedName,
					Provider:   effProvider,
					BaseURL:    effBaseURL,
					APIKey:     effKey,
					Model:      effModel,
					MaxTokens:  maxTokens,
					TimeoutSec: timeoutSec,
					Enabled:    true,
				})
				if err != nil {
					return err
				}

				if jsonOut {
					enc := json.NewEncoder(out)
					enc.SetIndent("", "  ")
					return enc.Encode(saved)
				}
				fmt.Fprintf(out, "Saved AI profile %s (%s · %s · %s · key=%s)\n",
					saved.ID, saved.Name, saved.Provider, saved.Model, saved.APIKeyPreview)
				return nil
			}

			if strings.TrimSpace(activateID) != "" {
				if err := mgr.SetActiveProfile(activateID); err != nil {
					return err
				}
				if jsonOut {
					enc := json.NewEncoder(out)
					enc.SetIndent("", "  ")
					return enc.Encode(mgr.GetPublicConfig())
				}
				fmt.Fprintf(out, "Activated AI profile %s.\n", activateID)
				return nil
			}

			pub := mgr.GetPublicConfig()
			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(pub.Profiles)
			}

			styled := isStyledWriter(out)
			th := cliTheme(styled)
			if styled {
				printSectionHeader(out, th, i18n.T("cli.ai.profiles.title"), fmt.Sprintf("%d", len(pub.Profiles)))
			}
			if len(pub.Profiles) == 0 {
				fmt.Fprintln(out, "No AI profiles configured. Run 'cap ai profiles --add --provider openai --api-key-env OPENAI_API_KEY' to add one.")
				return nil
			}
			fmt.Fprintf(out, "%-2s %-22s %-18s %-14s %-22s %s\n", "", "ID", "NAME", "PROVIDER", "MODEL", "API KEY")
			for _, p := range pub.Profiles {
				mark := " "
				if p.ID == pub.ActiveProfileID {
					mark = "*"
				}
				keyStatus := "(none)"
				if p.HasAPIKey {
					keyStatus = p.APIKeyPreview
				}
				fmt.Fprintf(out, "%-2s %-22s %-18s %-14s %-22s %s\n",
					mark,
					tui.Truncate(p.ID, 22),
					tui.Truncate(p.Name, 18),
					p.Provider,
					tui.Truncate(p.Model, 22),
					keyStatus)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&addName, "add", "", "add a new AI profile (optional display name via --add=<name> or positional arg)")
	cmd.Flags().Lookup("add").NoOptDefVal = "__auto__"
	cmd.Flags().StringVar(&nameFlag, "name", "", "display name for --add")
	cmd.Flags().StringVar(&idFlag, "id", "", "optional explicit profile ID for --add")
	cmd.Flags().StringVar(&provider, "provider", "", "provider protocol or preset ID (openai_compat, anthropic, gemini, ollama, openai, deepseek, qwen, glm)")
	cmd.Flags().StringVar(&baseURL, "base-url", "", "provider API base URL")
	cmd.Flags().StringVar(&model, "model", "", "model identifier")
	cmd.Flags().StringVar(&apiKey, "api-key", "", "raw API key (stored locally with 0600 permissions)")
	cmd.Flags().StringVar(&apiKeyEnv, "api-key-env", "", "environment variable name containing the API key")
	cmd.Flags().IntVar(&timeoutSec, "timeout", 0, "request timeout in seconds")
	cmd.Flags().IntVar(&maxTokens, "max-tokens", 0, "max completion tokens")
	cmd.Flags().StringVar(&activateID, "activate", "", "set active AI profile by ID")
	cmd.Flags().StringVar(&deleteID, "delete", "", "delete an AI profile by ID")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func newAITestCmd() *cobra.Command {
	var (
		profileID string
		jsonOut   bool
	)

	cmd := &cobra.Command{
		Use:   "test",
		Short: "Test connectivity against the active or specified AI profile",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openAIManager()
			if err != nil {
				return err
			}

			targetID := strings.TrimSpace(profileID)
			if targetID == "" {
				active, ok := mgr.Store().GetActiveProfile()
				if !ok {
					return fmt.Errorf("no active AI profile configured (add one with 'cap ai profiles --add' or specify --profile)")
				}
				targetID = active.ID
			}

			ctx, cancel := context.WithTimeout(cmdBaseContext(cmd), 30*time.Second)
			defer cancel()

			res := mgr.TestProfileByID(ctx, targetID)
			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				if encErr := enc.Encode(res); encErr != nil {
					return encErr
				}
			} else {
				styled := isStyledWriter(out)
				th := cliTheme(styled)
				if styled {
					printSectionHeader(out, th, i18n.T("cli.ai.test.title"), targetID)
				}
				if res.OK {
					fmt.Fprintf(out, "OK (%dms) · %s / %s · reply=%q\n", res.LatencyMs, res.Provider, res.Model, res.Reply)
				} else {
					fmt.Fprintf(out, "FAILED (%dms) · %s / %s · error=%s\n", res.LatencyMs, res.Provider, res.Model, res.Error)
				}
			}

			if !res.OK {
				return fmt.Errorf("AI connection test failed: %s", res.Error)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&profileID, "profile", "", "profile ID to test (defaults to active profile)")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

type aiDiagCLIOpts struct {
	scope     string
	filePath  string
	errorText string
	logFile   string
	locale    string
	profileID string
	language  string
	jsonOut   bool
}

func inferLanguageAndScopeFromFile(filePath, explicitScope, explicitLang string) (scope, lang string) {
	lang = strings.TrimSpace(explicitLang)
	scope = strings.TrimSpace(explicitScope)

	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(filePath)))
	if lang == "" {
		switch ext {
		case ".py":
			lang = "python"
		case ".java":
			lang = "java"
		case ".js", ".mjs", ".cjs", ".ts":
			lang = "javascript"
		}
	}
	if scope == "" {
		switch ext {
		case ".java":
			scope = ai.ScopeUnidbg
		case ".js", ".mjs", ".cjs":
			scope = ai.ScopeFrida
		default:
			scope = ai.ScopeGeneral
		}
	}
	return ai.NormalizeScope(scope), lang
}

func buildDiagnoseRequestFromCLI(cmd *cobra.Command, opts aiDiagCLIOpts) (ai.DiagnoseRequest, []byte, os.FileMode, error) {
	var (
		origBytes []byte
		fileMode  os.FileMode = 0o644
		code      string
		logs      string
	)

	fp := strings.TrimSpace(opts.filePath)
	if fp != "" {
		fi, err := os.Stat(fp)
		if err != nil {
			return ai.DiagnoseRequest{}, nil, 0, fmt.Errorf("stat source file %s: %w", fp, err)
		}
		fileMode = fi.Mode().Perm()
		raw, err := os.ReadFile(fp)
		if err != nil {
			return ai.DiagnoseRequest{}, nil, 0, fmt.Errorf("read source file %s: %w", fp, err)
		}
		origBytes = raw
		code = string(raw)
	}

	lf := strings.TrimSpace(opts.logFile)
	if lf != "" {
		if lf == "-" {
			raw, err := io.ReadAll(cmd.InOrStdin())
			if err != nil {
				return ai.DiagnoseRequest{}, nil, 0, fmt.Errorf("read logs from stdin: %w", err)
			}
			logs = string(raw)
		} else {
			raw, err := os.ReadFile(lf)
			if err != nil {
				return ai.DiagnoseRequest{}, nil, 0, fmt.Errorf("read log file %s: %w", lf, err)
			}
			logs = string(raw)
		}
	}

	errText := strings.TrimSpace(opts.errorText)
	if strings.TrimSpace(code) == "" && errText == "" && strings.TrimSpace(logs) == "" {
		return ai.DiagnoseRequest{}, nil, 0, fmt.Errorf("at least one of --file, --error, or --log-file is required")
	}

	scope, lang := inferLanguageAndScopeFromFile(fp, opts.scope, opts.language)
	locale := strings.TrimSpace(opts.locale)
	if locale == "" {
		locale = string(i18n.Lang())
	}

	meta := map[string]string{}
	if fp != "" {
		meta["file"] = filepath.Base(fp)
	}

	req := ai.DiagnoseRequest{
		Scope:     scope,
		Code:      code,
		Language:  lang,
		ErrorText: errText,
		Logs:      logs,
		Metadata:  meta,
		Locale:    locale,
		ProfileID: strings.TrimSpace(opts.profileID),
	}
	return req, origBytes, fileMode, nil
}

func runAIDiagnoseWithTimeout(ctx context.Context, mgr *ai.Manager, req ai.DiagnoseRequest) (*ai.DiagnoseResult, error) {
	timeoutSec := ai.DefaultTimeoutSec
	if req.ProfileID != "" {
		if p, ok := mgr.Store().GetProfile(req.ProfileID); ok && p.TimeoutSec > 0 {
			timeoutSec = p.TimeoutSec
		}
	} else if p, ok := mgr.Store().GetActiveProfile(); ok && p.TimeoutSec > 0 {
		timeoutSec = p.TimeoutSec
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec+15)*time.Second)
	defer cancel()
	return mgr.DiagnoseAndFix(runCtx, req)
}

func printDiagnoseResultText(out io.Writer, res *ai.DiagnoseResult) {
	fmt.Fprintf(out, "Provider:    %s / %s (%dms · redacted=%d)\n", res.ProviderUsed, res.ModelUsed, res.ElapsedMs, res.RedactedCount)
	fmt.Fprintf(out, "Category:    %s · fix_kind=%s · confidence=%.2f\n", res.ErrorCategory, res.FixKind, res.Confidence)
	fmt.Fprintf(out, "Root Cause:  %s\n", res.RootCause)
	if strings.TrimSpace(res.Explanation) != "" {
		fmt.Fprintf(out, "\nExplanation:\n%s\n", strings.TrimSpace(res.Explanation))
	}
	if res.Validation != nil {
		state := "PASSED"
		if !res.Validation.Passed {
			state = "FAILED"
		}
		fmt.Fprintf(out, "\nValidation:  %s (%s)\n", state, res.Validation.Validator)
		for _, issue := range res.Validation.Issues {
			fmt.Fprintf(out, "  [issue] %s\n", issue)
		}
		for _, warn := range res.Validation.Warnings {
			fmt.Fprintf(out, "  [warn]  %s\n", warn)
		}
	}
	if strings.TrimSpace(res.UnifiedDiff) != "" {
		fmt.Fprintf(out, "\nUnified Diff:\n%s", res.UnifiedDiff)
		if !strings.HasSuffix(res.UnifiedDiff, "\n") {
			fmt.Fprintln(out)
		}
	}
	if len(res.ConfigChanges) > 0 {
		fmt.Fprintln(out, "\nSuggested Config Changes:")
		keys := make([]string, 0, len(res.ConfigChanges))
		for k := range res.ConfigChanges {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(out, "  %s = %s\n", k, res.ConfigChanges[k])
		}
	}
	if len(res.CommandHints) > 0 {
		fmt.Fprintln(out, "\nCommand Hints:")
		for _, c := range res.CommandHints {
			fmt.Fprintf(out, "  $ %s\n", c)
		}
	}
	if strings.TrimSpace(res.VerifyHint) != "" {
		fmt.Fprintf(out, "\nVerify Hint: %s\n", strings.TrimSpace(res.VerifyHint))
	}
}

func bindDiagFlags(cmd *cobra.Command, opts *aiDiagCLIOpts) {
	cmd.Flags().StringVar(&opts.scope, "scope", "", "diagnostic scope (unidbg, qiling, angr, frida, plugin, signer, toolchain, recon, general)")
	cmd.Flags().StringVar(&opts.filePath, "file", "", "source code file path to inspect")
	cmd.Flags().StringVar(&opts.errorText, "error", "", "error text or exception summary")
	cmd.Flags().StringVar(&opts.logFile, "log-file", "", "execution log file path (or '-' for stdin)")
	cmd.Flags().StringVar(&opts.locale, "locale", "", "response language (en, zh-CN)")
	cmd.Flags().StringVar(&opts.profileID, "profile", "", "override AI profile ID")
	cmd.Flags().StringVar(&opts.language, "language", "", "explicit code language (python, java, javascript)")
	cmd.Flags().BoolVar(&opts.jsonOut, "json", false, "output JSON")
}

func newAIDiagnoseCmd() *cobra.Command {
	var opts aiDiagCLIOpts

	cmd := &cobra.Command{
		Use:   "diagnose",
		Short: "Diagnose an error using the configured AI provider",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			req, _, _, err := buildDiagnoseRequestFromCLI(cmd, opts)
			if err != nil {
				return err
			}
			mgr, err := openAIManager()
			if err != nil {
				return err
			}
			res, err := runAIDiagnoseWithTimeout(cmdBaseContext(cmd), mgr, req)
			if err != nil {
				return err
			}

			if opts.jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(res)
			}

			styled := isStyledWriter(out)
			th := cliTheme(styled)
			if styled {
				printSectionHeader(out, th, i18n.T("cli.ai.diagnose.title"), req.Scope)
			}
			printDiagnoseResultText(out, res)
			return nil
		},
	}

	bindDiagFlags(cmd, &opts)
	return cmd
}

type aiFixOutput struct {
	*ai.DiagnoseResult
	Applied    bool   `json:"applied"`
	TargetFile string `json:"target_file,omitempty"`
	BackupPath string `json:"backup_path,omitempty"`
}

func applyValidatedPatchToFile(filePath string, originalBytes []byte, patchedCode string, perm os.FileMode) (string, error) {
	if perm == 0 {
		perm = 0o644
	}
	backupPath := filePath + ".bak"
	if err := os.WriteFile(backupPath, originalBytes, perm); err != nil {
		return "", fmt.Errorf("write backup file %s: %w", backupPath, err)
	}

	dir := filepath.Dir(filePath)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(filePath)+".cap-fix.*")
	if err != nil {
		return backupPath, fmt.Errorf("create temp patch file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return backupPath, fmt.Errorf("chmod temp patch file: %w", err)
	}
	if _, err := tmp.WriteString(patchedCode); err != nil {
		_ = tmp.Close()
		return backupPath, fmt.Errorf("write temp patch file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return backupPath, fmt.Errorf("sync temp patch file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return backupPath, fmt.Errorf("close temp patch file: %w", err)
	}
	if err := os.Rename(tmpPath, filePath); err != nil {
		return backupPath, fmt.Errorf("replace %s with patched code: %w", filePath, err)
	}
	cleanup = false
	return backupPath, nil
}

func newAIFixCmd() *cobra.Command {
	var (
		opts  aiDiagCLIOpts
		apply bool
	)

	cmd := &cobra.Command{
		Use:   "fix",
		Short: "Diagnose and print a unified diff, or apply a validated patch with --apply",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			fp := strings.TrimSpace(opts.filePath)
			if apply && fp == "" {
				return fmt.Errorf("--apply requires --file to be specified")
			}

			req, origBytes, fileMode, err := buildDiagnoseRequestFromCLI(cmd, opts)
			if err != nil {
				return err
			}
			mgr, err := openAIManager()
			if err != nil {
				return err
			}
			res, err := runAIDiagnoseWithTimeout(cmdBaseContext(cmd), mgr, req)
			if err != nil {
				return err
			}

			payload := aiFixOutput{
				DiagnoseResult: res,
				Applied:        false,
				TargetFile:     fp,
			}

			if apply {
				if res.FixKind != ai.FixKindCodePatch || strings.TrimSpace(res.PatchedCode) == "" {
					return fmt.Errorf("cannot apply patch: AI returned fix_kind=%q without patched code", res.FixKind)
				}
				if res.Validation == nil || !res.Validation.Passed {
					issues := ""
					if res.Validation != nil && len(res.Validation.Issues) > 0 {
						issues = ": " + strings.Join(res.Validation.Issues, "; ")
					}
					return fmt.Errorf("refusing to apply unvalidated patch%s", issues)
				}
				backupPath, err := applyValidatedPatchToFile(fp, origBytes, res.PatchedCode, fileMode)
				if err != nil {
					return err
				}
				payload.Applied = true
				payload.BackupPath = backupPath
			}

			if opts.jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(payload)
			}

			styled := isStyledWriter(out)
			th := cliTheme(styled)
			if styled {
				printSectionHeader(out, th, i18n.T("cli.ai.fix.title"), req.Scope)
			}
			printDiagnoseResultText(out, res)
			if payload.Applied {
				fmt.Fprintf(out, "\nApplied validated patch to %s (backup saved to %s).\n", fp, payload.BackupPath)
			} else if fp != "" && res.FixKind == ai.FixKindCodePatch && res.Validation != nil && res.Validation.Passed {
				fmt.Fprintf(out, "\nDry-run only. Re-run with --apply to write patched code to %s (creates %s.bak).\n", fp, fp)
			}
			return nil
		},
	}

	bindDiagFlags(cmd, &opts)
	cmd.Flags().BoolVar(&apply, "apply", false, "write validated patched_code back to --file (creates <file>.bak backup)")
	return cmd
}

func formatTokenCountCLI(n int) string {
	neg := n < 0
	if neg {
		n = -n
	}
	s := fmt.Sprintf("%d", n)
	if len(s) <= 3 {
		if neg {
			return "-" + s
		}
		return s
	}
	var b strings.Builder
	if neg {
		b.WriteByte('-')
	}
	rem := len(s) % 3
	if rem > 0 {
		b.WriteString(s[:rem])
	}
	for i := rem; i < len(s); i += 3 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func formatUsageTimeCLI(ts string) string {
	if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		return t.Local().Format("01-02 15:04:05")
	}
	if t, err := time.Parse(time.RFC3339, ts); err == nil {
		return t.Local().Format("01-02 15:04:05")
	}
	return tui.Truncate(ts, 14)
}

func newAIUsageCmd() *cobra.Command {
	var (
		caseID  string
		limit   int
		clear   bool
		jsonOut bool
	)

	cmd := &cobra.Command{
		Use:   "usage",
		Short: "Inspect or clear persistent AI token usage statistics and call history",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openAIManager()
			if err != nil {
				return err
			}

			cleanCase := strings.TrimSpace(caseID)
			if clear {
				if err := mgr.ClearUsageHistory(cleanCase); err != nil {
					return err
				}
				if jsonOut {
					enc := json.NewEncoder(out)
					enc.SetIndent("", "  ")
					return enc.Encode(map[string]any{
						"cleared": true,
						"case_id": cleanCase,
					})
				}
				if cleanCase != "" {
					fmt.Fprintf(out, "Cleared AI usage history for case %s.\n", cleanCase)
				} else {
					fmt.Fprintln(out, "Cleared all AI usage history.")
				}
				return nil
			}

			summary := mgr.GetUsageSummary(cleanCase, limit)
			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(summary)
			}

			styled := isStyledWriter(out)
			th := cliTheme(styled)
			if styled {
				sub := fmt.Sprintf("%d call(s)", summary.TotalCalls)
				if cleanCase != "" {
					sub = fmt.Sprintf("case=%s · %d call(s)", cleanCase, summary.TotalCalls)
				}
				printSectionHeader(out, th, i18n.T("cli.ai.usage.title"), sub)
			}

			if cleanCase != "" {
				fmt.Fprintf(out, "Case Filter:      %s\n", cleanCase)
			}
			fmt.Fprintf(out, "Total Tokens:     %s (%d calls)\n", formatTokenCountCLI(summary.TotalTokens), summary.TotalCalls)
			fmt.Fprintf(out, "Today:            %s (%d calls)\n", formatTokenCountCLI(summary.TodayTokens), summary.TodayCalls)
			fmt.Fprintf(out, "Input / Output:   %s in · %s out\n",
				formatTokenCountCLI(summary.TotalPromptTokens),
				formatTokenCountCLI(summary.TotalCompletionTokens))
			if mgr.Usage() != nil {
				fmt.Fprintf(out, "Usage Ledger:     %s\n", mgr.Usage().Path())
			}

			if summary.TotalCalls == 0 {
				fmt.Fprintln(out, "\nNo AI token usage recorded yet. Run 'cap ai test', 'cap ai diagnose', or the Desktop AI Agent.")
				return nil
			}

			if len(summary.ByModel) > 0 {
				fmt.Fprintln(out, "\nBy Model:")
				fmt.Fprintf(out, "%-26s %7s %12s %12s %12s\n", "MODEL", "CALLS", "INPUT", "OUTPUT", "TOTAL")
				for _, b := range summary.ByModel {
					fmt.Fprintf(out, "%-26s %7d %12s %12s %12s\n",
						tui.Truncate(b.Key, 26),
						b.Calls,
						formatTokenCountCLI(b.PromptTokens),
						formatTokenCountCLI(b.CompletionTokens),
						formatTokenCountCLI(b.TotalTokens))
				}
			}

			if len(summary.Recent) > 0 {
				fmt.Fprintf(out, "\nRecent Calls (%d):\n", len(summary.Recent))
				fmt.Fprintf(out, "%-14s %-9s %-20s %-18s %15s %9s %8s\n",
					"TIME", "TYPE", "MODEL", "CASE / SCOPE", "IN / OUT", "TOTAL", "LATENCY")
				for _, rec := range summary.Recent {
					target := rec.CaseID
					if target == "" {
						target = rec.Scope
					}
					if target == "" {
						target = rec.Label
					}
					if target == "" {
						target = "-"
					}
					inOut := fmt.Sprintf("%s/%s", formatTokenCountCLI(rec.PromptTokens), formatTokenCountCLI(rec.CompletionTokens))
					kindCell := rec.Kind
					if !rec.Success {
						kindCell += "!"
					}
					fmt.Fprintf(out, "%-14s %-9s %-20s %-18s %15s %9s %7dms\n",
						formatUsageTimeCLI(rec.Timestamp),
						tui.Truncate(kindCell, 9),
						tui.Truncate(rec.Model, 20),
						tui.Truncate(target, 18),
						tui.Truncate(inOut, 15),
						formatTokenCountCLI(rec.TotalTokens),
						rec.LatencyMs)
				}
			}

			return nil
		},
	}

	cmd.Flags().StringVar(&caseID, "case", "", "filter usage statistics (or --clear) to a specific RE Case ID")
	cmd.Flags().IntVar(&limit, "limit", 20, "maximum number of recent calls to display (1-200)")
	cmd.Flags().BoolVar(&clear, "clear", false, "clear persisted AI usage history (globally, or for --case)")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func splitCommaListCLI(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		clean := strings.TrimSpace(p)
		if clean == "" {
			continue
		}
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	return out
}

func resolveCLICaseContext(caseID string, mgr *ai.Manager, includeAgent bool) (resolvedID, caseName, targetAPK, packageName, targetSO, summary string) {
	resolvedID = strings.TrimSpace(caseID)
	notesMgr, err := notes.NewManager(filepath.Join(config.DefaultDir(), "notes"))
	var c *notes.Case
	if err == nil && notesMgr != nil {
		if resolvedID != "" {
			if loaded, getErr := notesMgr.GetCase(resolvedID); getErr == nil {
				c = loaded
			}
		} else if active := notesMgr.GetActiveCase(); active != nil {
			c = active
			resolvedID = strings.TrimSpace(active.ID)
		}
	}
	if resolvedID == "" {
		resolvedID = "scratchpad"
	}

	var b strings.Builder
	if c != nil {
		caseName = c.Name
		targetAPK = c.TargetAPK
		packageName = c.PackageName
		targetSO = c.TargetSO

		b.WriteString("## Active RE Case Metadata\n")
		if c.Name != "" {
			fmt.Fprintf(&b, "- Case Name: %s\n", c.Name)
		}
		if c.PackageName != "" {
			fmt.Fprintf(&b, "- Package Name: %s\n", c.PackageName)
		}
		if c.TargetAPK != "" {
			fmt.Fprintf(&b, "- Target APK: %s\n", c.TargetAPK)
		}
		if c.TargetSO != "" {
			fmt.Fprintf(&b, "- Target SO: %s\n", c.TargetSO)
		}
		if c.APKSHA256 != "" {
			fmt.Fprintf(&b, "- APK SHA-256: %s\n", c.APKSHA256)
		}
		if len(c.Artifacts) > 0 {
			b.WriteString("\n### Case Key Artifacts\n")
			limit := len(c.Artifacts)
			if limit > 30 {
				limit = 30
			}
			for _, art := range c.Artifacts[:limit] {
				fmt.Fprintf(&b, "- [%s] %s: `%s`\n", art.Kind, art.Label, art.Value)
			}
		}
		if len(c.Notes) > 0 {
			b.WriteString("\n### Recent Investigation Notes\n")
			limit := len(c.Notes)
			if limit > 10 {
				limit = 10
			}
			for _, n := range c.Notes[:limit] {
				content := strings.TrimSpace(n.Content)
				if len(content) > 600 {
					content = content[:600] + "…"
				}
				fmt.Fprintf(&b, "- **%s** [%s]: %s\n", n.Title, n.Category, content)
			}
		}
	}

	if includeAgent && mgr != nil {
		if sess, getErr := mgr.GetAgentSession(resolvedID); getErr == nil && sess != nil {
			if len(sess.Steps) > 0 || strings.TrimSpace(sess.FinalSummary) != "" || strings.TrimSpace(sess.Goal) != "" {
				if caseName == "" && strings.TrimSpace(sess.CaseName) != "" {
					caseName = strings.TrimSpace(sess.CaseName)
				}
				if b.Len() > 0 {
					b.WriteByte('\n')
				}
				b.WriteString("## Single-Model AI Agent Session Evidence\n")
				if sess.Model != "" {
					fmt.Fprintf(&b, "- Agent Model: %s\n", sess.Model)
				}
				if sess.Goal != "" {
					fmt.Fprintf(&b, "- Agent Goal: %s\n", sess.Goal)
				}
				if sess.FinalSummary != "" {
					fmt.Fprintf(&b, "\n### Agent Final Summary\n%s\n", sess.FinalSummary)
				}
			}
		}
	}

	return resolvedID, caseName, targetAPK, packageName, targetSO, strings.TrimSpace(b.String())
}

func newAISkillsCmd() *cobra.Command {
	var (
		discover   bool
		importPath string
		category   string
		role       string
		showID     string
		jsonOut    bool
	)

	cmd := &cobra.Command{
		Use:   "skills",
		Short: "List, inspect, discover, and import configurable RE skills (SKILL.md)",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openAIManager()
			if err != nil {
				return err
			}

			if strings.TrimSpace(importPath) != "" {
				imported, err := mgr.ImportLocalSkill(importPath, category, role)
				if err != nil {
					return err
				}
				if jsonOut {
					enc := json.NewEncoder(out)
					enc.SetIndent("", "  ")
					return enc.Encode(imported)
				}
				fmt.Fprintf(out, "Imported RE skill %s (%s · category=%s · role=%s)\n",
					imported.ID, imported.Name, imported.Category, imported.Role)
				return nil
			}

			if discover {
				candidates := mgr.DiscoverLocalSkills()
				if jsonOut {
					enc := json.NewEncoder(out)
					enc.SetIndent("", "  ")
					return enc.Encode(candidates)
				}
				styled := isStyledWriter(out)
				th := cliTheme(styled)
				if styled {
					printSectionHeader(out, th, i18n.T("cli.ai.skills.title"), fmt.Sprintf("discover · %d", len(candidates)))
				}
				if len(candidates) == 0 {
					fmt.Fprintln(out, "No local SKILL.md files found in ~/.claude/skills, ~/.gemini/skills, ~/.codex/skills, or ~/.agents/skills.")
					return nil
				}
				fmt.Fprintf(out, "%-24s %-22s %-18s %-10s %s\n", "ID", "NAME", "SOURCE", "IMPORTED", "PATH")
				for _, c := range candidates {
					imp := "no"
					if c.AlreadyImported {
						imp = "yes"
					}
					fmt.Fprintf(out, "%-24s %-22s %-18s %-10s %s\n",
						tui.Truncate(c.ID, 24),
						tui.Truncate(c.Name, 22),
						tui.Truncate(c.SourceDir, 18),
						imp,
						c.Path)
				}
				return nil
			}

			if strings.TrimSpace(showID) != "" {
				sk, ok := mgr.Skills().Get(showID)
				if !ok {
					return fmt.Errorf("RE skill %q not found", showID)
				}
				if jsonOut {
					enc := json.NewEncoder(out)
					enc.SetIndent("", "  ")
					return enc.Encode(sk)
				}
				fmt.Fprintf(out, "ID:           %s\n", sk.ID)
				fmt.Fprintf(out, "Name:         %s\n", sk.Name)
				fmt.Fprintf(out, "Category:     %s\n", sk.Category)
				fmt.Fprintf(out, "Role:         %s\n", sk.Role)
				if sk.OutputFormat != "" {
					fmt.Fprintf(out, "Format:       %s\n", sk.OutputFormat)
				}
				fmt.Fprintf(out, "Enabled:      %v (builtin=%v, customized=%v)\n", sk.Enabled, sk.Builtin, sk.Customized)
				if len(sk.Tags) > 0 {
					fmt.Fprintf(out, "Tags:         %s\n", strings.Join(sk.Tags, ", "))
				}
				if sk.Description != "" {
					fmt.Fprintf(out, "Description:  %s\n", sk.Description)
				}
				fmt.Fprintf(out, "\n--- Prompt Body ---\n%s\n", sk.PromptBody)
				return nil
			}

			skills := mgr.ListSkills()
			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(skills)
			}

			styled := isStyledWriter(out)
			th := cliTheme(styled)
			if styled {
				printSectionHeader(out, th, i18n.T("cli.ai.skills.title"), fmt.Sprintf("%d", len(skills)))
			}
			fmt.Fprintf(out, "%-28s %-11s %-9s %-10s %-8s %s\n", "ID", "CATEGORY", "ROLE", "FORMAT", "ORIGIN", "NAME")
			for _, sk := range skills {
				origin := "custom"
				if sk.Builtin && sk.Customized {
					origin = "override"
				} else if sk.Builtin {
					origin = "builtin"
				}
				fmtStr := sk.OutputFormat
				if fmtStr == "" {
					fmtStr = "-"
				}
				fmt.Fprintf(out, "%-28s %-11s %-9s %-10s %-8s %s\n",
					tui.Truncate(sk.ID, 28),
					sk.Category,
					sk.Role,
					fmtStr,
					origin,
					tui.Truncate(sk.Name, 40))
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&discover, "discover", false, "scan local agent skill directories (~/.claude/skills, ~/.gemini/skills, etc.)")
	cmd.Flags().StringVar(&importPath, "import", "", "import a local SKILL.md file into CAP's skill registry")
	cmd.Flags().StringVar(&category, "category", "", "optional category override for --import (strategy, static, dynamic, emulation, protocol, writeup)")
	cmd.Flags().StringVar(&role, "role", "", "optional role override for --import (agent, writeup, both)")
	cmd.Flags().StringVar(&showID, "show", "", "show full metadata and prompt body for a skill ID")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func newAIHarnessCmd() *cobra.Command {
	var (
		goal         string
		modelsCSV    string
		skillsCSV    string
		writeupSkill string
		apkPath      string
		caseID       string
		maxSteps     int
		parallel     bool
		locale       string
		jsonOut      bool
	)

	cmd := &cobra.Command{
		Use:   "harness",
		Short: "Run a multi-model RE harness campaign with cross-model consensus",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			errOut := cmd.ErrOrStderr()
			cleanGoal := strings.TrimSpace(goal)
			if cleanGoal == "" {
				return fmt.Errorf("--goal is required")
			}

			mgr, err := openAIManager()
			if err != nil {
				return err
			}

			resolvedCaseID, caseName, caseAPK, casePkg, caseSO, ctxSummary := resolveCLICaseContext(caseID, mgr, false)
			effAPK := strings.TrimSpace(apkPath)
			if effAPK == "" {
				effAPK = caseAPK
			}
			effLocale := strings.TrimSpace(locale)
			if effLocale == "" {
				effLocale = string(i18n.Lang())
			}

			tools := []ai.AgentToolSpec{
				{
					Name:        "shell_probe",
					Description: "Execute a strictly allowlisted read-only diagnostic command (adb devices -l, frida-ps -U, cap ai status, etc.).",
					ArgsHint:    `{"command": "cap ai status"}`,
				},
			}
			execTool := func(ctx context.Context, call ai.AgentToolCall) (string, error) {
				if strings.TrimSpace(call.Tool) != "shell_probe" {
					return "", fmt.Errorf("tool %q is not available in CLI harness mode", call.Tool)
				}
				cmdStr, _ := call.Args["command"].(string)
				res := ai.RunDiagnosticCommand(ctx, cmdStr, 25*time.Second, nil)
				raw, _ := json.Marshal(res)
				if !res.Allowed {
					return string(raw), fmt.Errorf("command blocked: %s", res.BlockedReason)
				}
				return string(raw), nil
			}

			var emit func(ai.HarnessEvent)
			if !jsonOut {
				emit = func(ev ai.HarnessEvent) {
					if ev.Message != "" {
						fmt.Fprintf(errOut, "[harness:%s] %s\n", ev.Phase, ev.Message)
					}
				}
			}

			cleanWriteup := strings.TrimSpace(writeupSkill)
			req := ai.HarnessRunRequest{
				CaseID:             resolvedCaseID,
				CaseName:           caseName,
				Goal:               cleanGoal,
				TargetAPK:          effAPK,
				PackageName:        casePkg,
				TargetSO:           caseSO,
				ProfileIDs:         splitCommaListCLI(modelsCSV),
				SkillIDs:           splitCommaListCLI(skillsCSV),
				WriteupSkillID:     cleanWriteup,
				AutoWriteup:        cleanWriteup != "",
				MaxStepsPerModel:   maxSteps,
				Parallel:           parallel,
				Locale:             effLocale,
				CaseContextSummary: ctxSummary,
			}

			run, err := mgr.RunHarness(cmdBaseContext(cmd), req, tools, execTool, emit)
			if err != nil {
				return err
			}

			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(run)
			}

			styled := isStyledWriter(out)
			th := cliTheme(styled)
			if styled {
				printSectionHeader(out, th, i18n.T("cli.ai.harness.title"), fmt.Sprintf("%s · %d trials", run.Status, len(run.Trials)))
			}
			fmt.Fprintf(out, "Run ID:       %s (case=%s · status=%s · tokens=%s · %dms)\n",
				run.ID, run.CaseID, run.Status, formatTokenCountCLI(run.TotalTokens), run.ElapsedMs)
			fmt.Fprintf(out, "Goal:         %s\n\n", run.Goal)

			fmt.Fprintf(out, "%-22s %-11s %-12s %-6s %10s %8s\n", "MODEL", "STATUS", "VERDICT", "STEPS", "TOKENS", "ELAPSED")
			for _, tr := range run.Trials {
				verdict := tr.Verdict
				if verdict == "" {
					verdict = "-"
				}
				fmt.Fprintf(out, "%-22s %-11s %-12s %-6d %10s %7dms\n",
					tui.Truncate(tr.Model, 22),
					tr.Status,
					verdict,
					len(tr.Steps),
					formatTokenCountCLI(tr.TotalTokens),
					tr.ElapsedMs)
			}

			if run.Consensus != nil {
				fmt.Fprintf(out, "\nConsensus (%s · verdict=%s):\n%s\n",
					run.Consensus.SynthesisModel, run.Consensus.OverallVerdict, strings.TrimSpace(run.Consensus.ExecutiveSummary))
				if len(run.Consensus.AgreedFindings) > 0 {
					fmt.Fprintln(out, "\nAgreed Findings:")
					for _, f := range run.Consensus.AgreedFindings {
						fmt.Fprintf(out, "  - %s\n", f)
					}
				}
				if len(run.Consensus.Divergences) > 0 {
					fmt.Fprintln(out, "\nDivergences:")
					for _, d := range run.Consensus.Divergences {
						fmt.Fprintf(out, "  - %s\n", d)
					}
				}
			}

			if len(run.Writeups) > 0 {
				latest := run.Writeups[len(run.Writeups)-1]
				fmt.Fprintf(out, "\nGenerated Writeup: %s (%s)\n", latest.Title, latest.Format)
				if latest.SavedPath != "" {
					fmt.Fprintf(out, "Saved Path:        %s\n", latest.SavedPath)
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&goal, "goal", "", "reverse-engineering investigation goal (required)")
	cmd.Flags().StringVar(&modelsCSV, "models", "", "comma-separated AI profile IDs to compare (defaults to active profile)")
	cmd.Flags().StringVar(&skillsCSV, "skills", "", "comma-separated RE skill IDs to inject")
	cmd.Flags().StringVar(&writeupSkill, "writeup", "", "optional writeup skill ID to auto-generate after consensus (reverse-writeup | arxiv-writeup)")
	cmd.Flags().StringVar(&apkPath, "apk", "", "optional target APK file path")
	cmd.Flags().StringVar(&caseID, "case", "", "optional RE Case ID (defaults to active case or scratchpad)")
	cmd.Flags().IntVar(&maxSteps, "steps", 8, "maximum steps per model trial (-1 for unlimited)")
	cmd.Flags().BoolVar(&parallel, "parallel", false, "run model trials concurrently")
	cmd.Flags().StringVar(&locale, "locale", "", "response language (en, zh-CN)")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func newAIWriteupCmd() *cobra.Command {
	var (
		skillID   string
		caseID    string
		profileID string
		author    string
		outPath   string
		locale    string
		notesText string
		jsonOut   bool
	)

	cmd := &cobra.Command{
		Use:   "writeup",
		Short: "Generate a Markdown reverse writeup or academic arXiv HTML paper",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openAIManager()
			if err != nil {
				return err
			}

			resolvedCaseID, caseName, _, _, _, ctxSummary := resolveCLICaseContext(caseID, mgr, true)
			effLocale := strings.TrimSpace(locale)
			if effLocale == "" {
				effLocale = string(i18n.Lang())
			}
			effSkill := strings.TrimSpace(skillID)
			if effSkill == "" {
				effSkill = "reverse-writeup"
			}
			effAuthor := strings.TrimSpace(author)
			if effAuthor == "" {
				effAuthor = "0xAF"
			}

			wup, err := mgr.GenerateWriteup(cmdBaseContext(cmd), ai.WriteupGenerateRequest{
				CaseID:             resolvedCaseID,
				CaseName:           caseName,
				SkillID:            effSkill,
				ProfileID:          strings.TrimSpace(profileID),
				Author:             effAuthor,
				Locale:             effLocale,
				AdditionalNotes:    strings.TrimSpace(notesText),
				CaseContextSummary: ctxSummary,
				SaveToDisk:         strings.TrimSpace(outPath) == "",
				RedactSecrets:      true,
			})
			if err != nil {
				return err
			}

			if cleanOut := strings.TrimSpace(outPath); cleanOut != "" {
				if dir := filepath.Dir(cleanOut); dir != "" && dir != "." {
					if mkErr := os.MkdirAll(dir, 0o755); mkErr != nil {
						return fmt.Errorf("create output directory: %w", mkErr)
					}
				}
				if wrErr := os.WriteFile(cleanOut, []byte(wup.Content), 0o644); wrErr != nil {
					return fmt.Errorf("write output file %s: %w", cleanOut, wrErr)
				}
				wup.SavedPath = cleanOut
			}

			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(wup)
			}

			styled := isStyledWriter(out)
			th := cliTheme(styled)
			if styled {
				printSectionHeader(out, th, i18n.T("cli.ai.writeup.title"), fmt.Sprintf("%s · %s", wup.SkillID, wup.Format))
			}
			if strings.TrimSpace(outPath) != "" {
				fmt.Fprintf(out, "Generated %s writeup %q (%s · %d bytes)\nSaved to: %s\n",
					wup.Format, wup.Title, wup.Model, len(wup.Content), wup.SavedPath)
				return nil
			}
			fmt.Fprintln(out, wup.Content)
			if wup.SavedPath != "" {
				fmt.Fprintf(cmd.ErrOrStderr(), "Saved report to: %s\n", wup.SavedPath)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&skillID, "skill", "reverse-writeup", "writeup skill ID (reverse-writeup | arxiv-writeup | custom)")
	cmd.Flags().StringVar(&caseID, "case", "", "RE Case ID (defaults to active case or scratchpad)")
	cmd.Flags().StringVar(&profileID, "profile", "", "AI profile ID used to author the writeup")
	cmd.Flags().StringVar(&author, "author", "0xAF", "byline author name (used in arXiv/technical reports)")
	cmd.Flags().StringVar(&outPath, "out", "", "optional output file path to write the generated report")
	cmd.Flags().StringVar(&locale, "locale", "", "response language (en, zh-CN)")
	cmd.Flags().StringVar(&notesText, "notes", "", "optional extra caveats or guidance for the writeup")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}
