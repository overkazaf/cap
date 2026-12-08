package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/config"
	"github.com/overkazaf/cap/internal/cryptolab"
	"github.com/overkazaf/cap/internal/fsutil"
	"github.com/overkazaf/cap/internal/gateway"
	"github.com/overkazaf/cap/internal/i18n"
	"github.com/overkazaf/cap/internal/intel"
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
  swarm     — Run a concurrent 4-phase multi-agent RE swarm (Static → Dynamic → Algo → Deploy)
  archive   — Archive case evidence with SHA-256 manifest and run 4D Anti-Narrative-Fixation audit
  writeup   — Generate, list, or delete Markdown technical writeups and arXiv HTML reports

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
  cap ai swarm --goal "Recover X-Sign, verify parity, and export OpenAPI gateway" --mode adaptive --apk ./target.apk
  cap ai archive --case <case-id> --verify
  cap ai writeup --skill arxiv-writeup --case <case-id> --author 0xAF --out ./report.html
  cap ai writeup --case <case-id> --list
  cap ai writeup --case <case-id> --delete <writeup-id>`,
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
		newAISwarmCmd(),
		newAIArchiveCmd(),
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
		Use:     "profiles",
		Aliases: []string{"list"},
		Short:   "List, add, activate, or delete AI provider profiles",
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
		if sw, getErr := mgr.GetSwarmSession(resolvedID); getErr == nil && sw != nil {
			if len(sw.Lanes) > 0 || len(sw.Blackboard) > 0 || sw.Synthesis != nil || strings.TrimSpace(sw.Goal) != "" {
				if caseName == "" && strings.TrimSpace(sw.CaseName) != "" {
					caseName = strings.TrimSpace(sw.CaseName)
				}
				if b.Len() > 0 {
					b.WriteByte('\n')
				}
				b.WriteString("## Concurrent 4-Phase Multi-Agent RE Swarm Evidence\n")
				if sw.Goal != "" {
					fmt.Fprintf(&b, "- Swarm Goal: %s\n", sw.Goal)
				}
				for _, lane := range sw.Lanes {
					fmt.Fprintf(&b, "- Phase %d · %s (%s · %s): %s\n",
						lane.Phase, lane.Role, lane.Model, lane.Status, strings.TrimSpace(lane.Conclusion))
				}
				if len(sw.Blackboard) > 0 {
					b.WriteString("\n### Shared Evidence Blackboard\n")
					limit := len(sw.Blackboard)
					if limit > 30 {
						limit = 30
					}
					for _, e := range sw.Blackboard[:limit] {
						fmt.Fprintf(&b, "- [%s · %s] %s: `%s`\n", e.Kind, e.Role, e.Title, e.Value)
					}
				}
				if syn := sw.Synthesis; syn != nil {
					fmt.Fprintf(&b, "\n### Swarm Synthesis (verdict=%s · deploy_ready=%v)\n%s\n",
						syn.OverallVerdict, syn.DeploymentReady, strings.TrimSpace(syn.ExecutiveSummary))
					if syn.RecoveredAlgo != "" {
						fmt.Fprintf(&b, "\n#### Recovered Algorithm\n%s\n", strings.TrimSpace(syn.RecoveredAlgo))
					}
					if len(syn.VerifiedEndpoints) > 0 {
						b.WriteString("\n#### Verified Endpoints\n")
						for _, ep := range syn.VerifiedEndpoints {
							fmt.Fprintf(&b, "- `%s`\n", ep)
						}
					}
					if len(syn.DeploymentPaths) > 0 {
						b.WriteString("\n#### Deployment Paths\n")
						for _, dp := range syn.DeploymentPaths {
							fmt.Fprintf(&b, "- `%s`\n", dp)
						}
					}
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
		skillID      string
		caseID       string
		profileID    string
		author       string
		outPath      string
		locale       string
		notesText    string
		listWriteups bool
		deleteID     string
		jsonOut      bool
	)

	cmd := &cobra.Command{
		Use:   "writeup",
		Short: "Generate, list, or delete Markdown reverse writeups and academic arXiv HTML papers",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openAIManager()
			if err != nil {
				return err
			}

			if cleanDeleteID := strings.TrimSpace(deleteID); cleanDeleteID != "" {
				resolvedCaseID, _, _, _, _, _ := resolveCLICaseContext(caseID, mgr, false)
				updatedRun, delErr := mgr.DeleteWriteup(resolvedCaseID, cleanDeleteID)
				if delErr != nil {
					return delErr
				}
				if jsonOut {
					enc := json.NewEncoder(out)
					enc.SetIndent("", "  ")
					return enc.Encode(map[string]any{
						"deleted":   cleanDeleteID,
						"case_id":   resolvedCaseID,
						"remaining": len(updatedRun.Writeups),
						"run":       updatedRun,
					})
				}
				fmt.Fprintf(out, "Deleted writeup %s from case %s (%d remaining).\n",
					cleanDeleteID, resolvedCaseID, len(updatedRun.Writeups))
				return nil
			}

			if listWriteups {
				resolvedCaseID, _, _, _, _, _ := resolveCLICaseContext(caseID, mgr, false)
				run, loadErr := mgr.GetHarnessRun(resolvedCaseID)
				if loadErr != nil {
					return loadErr
				}
				writeups := run.Writeups
				if writeups == nil {
					writeups = []ai.GeneratedWriteup{}
				}
				if jsonOut {
					enc := json.NewEncoder(out)
					enc.SetIndent("", "  ")
					return enc.Encode(writeups)
				}
				styled := isStyledWriter(out)
				th := cliTheme(styled)
				if styled {
					printSectionHeader(out, th, i18n.T("cli.ai.writeup.title"), fmt.Sprintf("%s · %d", resolvedCaseID, len(writeups)))
				}
				if len(writeups) == 0 {
					fmt.Fprintf(out, "No saved writeups for case %s.\n", resolvedCaseID)
					return nil
				}
				fmt.Fprintf(out, "%-18s %-11s %-18s %-20s %-20s %s\n", "ID", "FORMAT", "SKILL", "MODEL", "CREATED", "TITLE")
				for _, w := range writeups {
					created := w.CreatedAt
					if len(created) > 19 {
						created = created[:19]
					}
					fmt.Fprintf(out, "%-18s %-11s %-18s %-20s %-20s %s\n",
						tui.Truncate(w.ID, 18),
						tui.Truncate(w.Format, 11),
						tui.Truncate(w.SkillID, 18),
						tui.Truncate(w.Model, 20),
						created,
						tui.Truncate(w.Title, 44))
				}
				return nil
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
	cmd.Flags().BoolVar(&listWriteups, "list", false, "list saved generated writeups for the target case")
	cmd.Flags().StringVar(&deleteID, "delete", "", "delete a saved writeup by ID from the target case")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

var reCLISafeDeployDir = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func newAISwarmCmd() *cobra.Command {
	var (
		goal          string
		mode          string
		rolesCSV      string
		roleModelArgs []string
		profileID     string
		concurrency   int
		maxSteps      int
		infinite      bool
		maxRounds     int
		apkPath       string
		packageName   string
		deviceSerial  string
		caseID        string
		skillsCSV     string
		resume           bool
		followUp         string
		locale           string
		reporterEnabled  bool
		reporterInterval int
		reporterProfile  string
		intelEnabled     bool
		intelSourcesCSV  string
		noAutoScout      bool
		jsonOut          bool
	)

	cmd := &cobra.Command{
		Use:   "swarm",
		Short: "Run a concurrent 4-phase multi-agent RE swarm (Static → Dynamic → Algo → Deploy)",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			errOut := cmd.ErrOrStderr()

			cleanGoal := strings.TrimSpace(goal)
			cleanFollowUp := strings.TrimSpace(followUp)
			if !resume && cleanFollowUp == "" && cleanGoal == "" {
				return fmt.Errorf("--goal is required (unless --resume or --follow-up is specified)")
			}

			rawMode := strings.ToLower(strings.TrimSpace(mode))
			var execMode string
			switch rawMode {
			case "", ai.SwarmExecAdaptive:
				execMode = ai.SwarmExecAdaptive
			case ai.SwarmExecStaged:
				execMode = ai.SwarmExecStaged
			case ai.SwarmExecConcurrent:
				execMode = ai.SwarmExecConcurrent
			case ai.SwarmExecOneShot, "one-shot", "one_shot", "static_verify":
				execMode = ai.SwarmExecOneShot
			default:
				return fmt.Errorf("invalid --mode %q (expected oneshot, adaptive, staged, or concurrent)", mode)
			}

			mgr, err := openAIManager()
			if err != nil {
				return err
			}
			intelClient := newIntelClientCLI()
			mgr.SetIntelClient(intelClient)

			resolvedCaseID, caseName, caseAPK, casePkg, caseSO, ctxSummary := resolveCLICaseContext(caseID, mgr, false)
			effAPK := strings.TrimSpace(apkPath)
			if effAPK == "" {
				effAPK = caseAPK
			}
			effPkg := strings.TrimSpace(packageName)
			if effPkg == "" {
				effPkg = casePkg
			}
			effLocale := strings.TrimSpace(locale)
			if effLocale == "" {
				effLocale = string(i18n.Lang())
			}

			roles := splitCommaListCLI(rolesCSV)
			roleModels := make(map[string]string)
			for _, item := range roleModelArgs {
				eq := strings.IndexByte(item, '=')
				if eq <= 0 || eq >= len(item)-1 {
					return fmt.Errorf("invalid --role-model %q (expected role=profile)", item)
				}
				rKey := strings.TrimSpace(item[:eq])
				pVal := strings.TrimSpace(item[eq+1:])
				if rKey == "" || pVal == "" {
					return fmt.Errorf("invalid --role-model %q (expected role=profile)", item)
				}
				roleModels[rKey] = pVal
			}

			cleanProfile := strings.TrimSpace(profileID)
			if cleanProfile != "" {
				targetRoles := roles
				if len(targetRoles) == 0 {
					for _, spec := range ai.DefaultSwarmRoles() {
						targetRoles = append(targetRoles, spec.Role)
					}
				}
				for _, r := range targetRoles {
					if _, exists := roleModels[r]; !exists {
						roleModels[r] = cleanProfile
					}
				}
			}

			var intelPolicy *ai.SwarmIntelPolicy
			if execMode == ai.SwarmExecOneShot || intelEnabled || strings.TrimSpace(intelSourcesCSV) != "" || cmd.Flags().Changed("no-auto-scout") {
				enabled := execMode == ai.SwarmExecOneShot || intelEnabled || strings.TrimSpace(intelSourcesCSV) != ""
				intelPolicy = (&ai.SwarmIntelPolicy{
					Enabled:        enabled,
					Sources:        splitCommaListCLI(intelSourcesCSV),
					AutoScoutFirst: !noAutoScout,
					MaxPerSource:   4,
				}).Normalize()
			}

			provider := buildCLISwarmToolProviderWithIntel(resolvedCaseID, effAPK, intelClient, intelPolicy)

			var emit func(ai.SwarmEvent)
			if !jsonOut {
				emit = func(ev ai.SwarmEvent) {
					switch ev.Phase {
					case ai.SwarmEventScheduleDecision:
						if ev.Role != "" {
							fmt.Fprintf(errOut, "[Scheduler %s] %s\n", ev.Role, ev.Message)
						} else if ev.Message != "" {
							fmt.Fprintf(errOut, "[Scheduler] %s\n", ev.Message)
						}
						return
					case ai.SwarmEventRoundStarted:
						fmt.Fprintf(errOut, "[swarm:round #%d] %s\n", max(1, ev.Round), ev.Message)
						return
					case ai.SwarmEventCompacted:
						roleTag := ev.Role
						if roleTag == "" {
							roleTag = "session"
						}
						fmt.Fprintf(errOut, "[swarm:compacted %s #%d] %s\n", roleTag, ev.CompactionCount, ev.Message)
						return
					case ai.SwarmEventRetrying:
						roleTag := ev.Role
						if roleTag == "" {
							roleTag = "swarm"
						}
						fmt.Fprintf(errOut, "[swarm:retrying %s attempt=%d] %s\n", roleTag, ev.Attempt, ev.Message)
						return
					case ai.SwarmEventMilestoneUpdated:
						if ev.Milestone != "" && ev.MilestoneStatus != "" {
							fmt.Fprintf(errOut, "[swarm:milestone %s=%s] %s\n", ev.Milestone, ev.MilestoneStatus, ev.Message)
						} else if ev.Message != "" {
							fmt.Fprintf(errOut, "[swarm:milestone] %s\n", ev.Message)
						}
						return
					case ai.SwarmEventProgressReport:
						if ev.Report != nil {
							fmt.Fprintf(errOut, "[Briefing #%d · %d%%] %s\n", ev.Report.Seq, ev.Report.ProgressPct, ev.Report.Headline)
						} else if ev.Message != "" {
							fmt.Fprintf(errOut, "[Briefing] %s\n", ev.Message)
						}
						return
					case ai.SwarmEventFixationAlert:
						code := "fixation"
						if ev.FixationSignal != nil && ev.FixationSignal.Code != "" {
							code = ev.FixationSignal.Code
						}
						fmt.Fprintf(errOut, "[Fixation Alert · %s · %s] %s\n", ev.Role, code, ev.Message)
						return
					}
					if ev.Message == "" && ev.Role == "" {
						return
					}
					prefix := fmt.Sprintf("[swarm:%s]", ev.Phase)
					if ev.Role != "" {
						if ev.Model != "" {
							prefix = fmt.Sprintf("[swarm:%s %s/%s]", ev.Phase, ev.Role, ev.Model)
						} else {
							prefix = fmt.Sprintf("[swarm:%s %s]", ev.Phase, ev.Role)
						}
					}
					if ev.Message != "" {
						fmt.Fprintf(errOut, "%s %s\n", prefix, ev.Message)
					} else {
						fmt.Fprintln(errOut, prefix)
					}
				}
			}

			req := ai.SwarmRunRequest{
				CaseID:             resolvedCaseID,
				CaseName:           caseName,
				Goal:               cleanGoal,
				FollowUp:           cleanFollowUp,
				ExecutionMode:      execMode,
				IntelPolicy:        intelPolicy,
				MaxConcurrency:     concurrency,
				MaxStepsPerAgent:   maxSteps,
				InfiniteMode:       infinite,
				MaxRounds:          maxRounds,
				Roles:              roles,
				RoleModels:         roleModels,
				SynthesisProfileID:  cleanProfile,
				ReporterEnabled:     &reporterEnabled,
				ReporterIntervalSec: reporterInterval,
				ReporterProfileID:   strings.TrimSpace(reporterProfile),
				SkillIDs:            splitCommaListCLI(skillsCSV),
				TargetAPK:          effAPK,
				PackageName:        effPkg,
				TargetSO:           caseSO,
				DeviceSerial:       strings.TrimSpace(deviceSerial),
				CaseContextSummary: ctxSummary,
				Locale:             effLocale,
				Resume:             resume,
			}

			sess, err := mgr.RunSwarm(cmdBaseContext(cmd), req, provider, emit)
			if err != nil {
				return err
			}

			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(sess)
			}

			styled := isStyledWriter(out)
			th := cliTheme(styled)
			if styled {
				printSectionHeader(out, th, i18n.T("cli.ai.swarm.title"), fmt.Sprintf("%s · %d lanes", sess.Status, len(sess.Lanes)))
			}
			fmt.Fprintf(out, "Session ID:   %s (case=%s · mode=%s · status=%s · tokens=%s · %dms)\n",
				sess.ID, sess.CaseID, sess.ExecutionMode, sess.Status, formatTokenCountCLI(sess.TotalTokens), sess.ElapsedMs)
			fmt.Fprintf(out, "Goal:         %s\n\n", sess.Goal)

			fmt.Fprintf(out, "%-5s %-18s %-20s %-13s %-11s %-6s %10s %8s\n",
				"PHASE", "ROLE", "MODEL", "STATUS", "VERDICT", "STEPS", "TOKENS", "ELAPSED")
			for _, lane := range sess.Lanes {
				verdict := lane.Verdict
				if verdict == "" {
					verdict = "-"
				}
				fmt.Fprintf(out, "P%-4d %-18s %-20s %-13s %-11s %-6d %10s %7dms\n",
					lane.Phase,
					tui.Truncate(lane.Role, 18),
					tui.Truncate(lane.Model, 20),
					lane.Status,
					verdict,
					len(lane.Steps),
					formatTokenCountCLI(lane.TotalTokens),
					lane.ElapsedMs)
				if lane.Status == ai.SwarmLaneStatusBlockedDeps && strings.TrimSpace(lane.GateReason) != "" {
					fmt.Fprintf(out, "      └─ [gate:%s] %s\n", lane.GateStatus, lane.GateReason)
				}
			}

			if len(sess.Blackboard) > 0 {
				fmt.Fprintf(out, "\nShared Blackboard (%d entries):\n", len(sess.Blackboard))
				limit := len(sess.Blackboard)
				if limit > 12 {
					limit = 12
				}
				for _, entry := range sess.Blackboard[:limit] {
					fmt.Fprintf(out, "  - [%s · %s] %s: %s\n", entry.Kind, entry.Role, entry.Title, tui.Truncate(entry.Value, 96))
				}
			}

			if syn := sess.Synthesis; syn != nil {
				fmt.Fprintf(out, "\n4-Phase Synthesis (%s · verdict=%s · deployment_ready=%v):\n%s\n",
					syn.SynthesisModel, syn.OverallVerdict, syn.DeploymentReady, strings.TrimSpace(syn.ExecutiveSummary))
				if len(syn.VerifiedEndpoints) > 0 {
					fmt.Fprintln(out, "\nVerified Endpoints:")
					for _, ep := range syn.VerifiedEndpoints {
						fmt.Fprintf(out, "  - %s\n", ep)
					}
				}
				if strings.TrimSpace(syn.RecoveredAlgo) != "" {
					fmt.Fprintf(out, "\nRecovered Algorithm:\n%s\n", strings.TrimSpace(syn.RecoveredAlgo))
				}
				if len(syn.DeploymentPaths) > 0 {
					fmt.Fprintln(out, "\nDeployment Bundle Paths:")
					for _, dp := range syn.DeploymentPaths {
						fmt.Fprintf(out, "  - %s\n", dp)
					}
				}
				if len(syn.RemainingGaps) > 0 {
					fmt.Fprintln(out, "\nRemaining Gaps:")
					for _, g := range syn.RemainingGaps {
						fmt.Fprintf(out, "  - %s\n", g)
					}
				}
				if len(syn.RecommendedNext) > 0 {
					fmt.Fprintln(out, "\nRecommended Next Steps:")
					for _, n := range syn.RecommendedNext {
						fmt.Fprintf(out, "  - %s\n", n)
					}
				}
			}
			if sess.ArchivePath != "" || sess.LastAudit != nil {
				fmt.Fprintln(out)
				if sess.ArchivePath != "" {
					fmt.Fprintf(out, "Case Archive: %s\n", sess.ArchivePath)
				}
				if aud := sess.LastAudit; aud != nil {
					fmt.Fprintf(out, "4D Audit:     verdict=%s · score=%d/100 · fixation_risk=%s (%d/100)\n",
						aud.OverallVerdict, aud.OverallScore, aud.FixationRiskLevel, aud.FixationRiskScore)
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&goal, "goal", "", "end-to-end reverse-engineering mission goal")
	cmd.Flags().StringVar(&mode, "mode", ai.SwarmExecAdaptive, "execution mode: oneshot | adaptive | staged | concurrent")
	cmd.Flags().StringVar(&rolesCSV, "roles", "", "comma-separated specialist roles (default all 4; oneshot defaults to static-analyst,algo-restorer,service-deployer)")
	cmd.Flags().StringArrayVar(&roleModelArgs, "role-model", nil, "per-role model profile override (repeatable: role=profile)")
	cmd.Flags().StringVar(&profileID, "profile", "", "default AI profile ID for all unmapped roles and lead synthesis")
	cmd.Flags().IntVar(&concurrency, "concurrency", 4, "max concurrent specialist lanes (1..6)")
	cmd.Flags().IntVar(&maxSteps, "steps", 12, "max steps per specialist agent (-1 for unlimited)")
	cmd.Flags().BoolVar(&infinite, "infinite", false, "enable multi-round infinite-session mode with auto-compaction and supervisor convergence")
	cmd.Flags().IntVar(&maxRounds, "max-rounds", 0, "maximum convergence rounds in infinite mode (-1 for unlimited, 0 for auto)")
	cmd.Flags().StringVar(&apkPath, "apk", "", "optional target APK file path")
	cmd.Flags().StringVar(&packageName, "package", "", "optional target Android package name")
	cmd.Flags().StringVar(&deviceSerial, "device", "", "optional target ADB device serial")
	cmd.Flags().StringVar(&caseID, "case", "", "optional RE Case ID (defaults to active case or scratchpad)")
	cmd.Flags().StringVar(&skillsCSV, "skills", "", "comma-separated RE skill IDs to inject")
	cmd.Flags().BoolVar(&resume, "resume", false, "resume an existing persisted swarm session for --case")
	cmd.Flags().StringVar(&followUp, "follow-up", "", "optional follow-up guidance for the swarm")
	cmd.Flags().StringVar(&locale, "locale", "", "response language (en, zh-CN)")
	cmd.Flags().BoolVar(&reporterEnabled, "reporter", true, "enable sidecar progress reporter agent for periodic 3D briefings")
	cmd.Flags().IntVar(&reporterInterval, "reporter-interval", ai.DefaultSwarmReporterIntervalSec, "sidecar progress reporter interval in seconds (15..600)")
	cmd.Flags().StringVar(&reporterProfile, "reporter-profile", "", "optional dedicated fast AI profile ID for the sidecar progress reporter")
	cmd.Flags().BoolVar(&intelEnabled, "intel", false, "enable external intelligence lookup (GitHub/arXiv/CodeShare/community) for swarm specialists")
	cmd.Flags().StringVar(&intelSourcesCSV, "intel-sources", "", "comma-separated external intel sources: github,arxiv,codeshare,community")
	cmd.Flags().BoolVar(&noAutoScout, "no-auto-scout", false, "disable Stage 00 pre-flight community intel auto-scout")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func buildCLISwarmToolProvider(defaultCaseID, defaultAPK string) ai.SwarmToolProvider {
	return buildCLISwarmToolProviderWithIntel(defaultCaseID, defaultAPK, nil, nil)
}

func buildCLISwarmToolProviderWithIntel(defaultCaseID, defaultAPK string, intelClient *intel.Client, policy *ai.SwarmIntelPolicy) ai.SwarmToolProvider {
	allTools := []ai.AgentToolSpec{
		{
			Name:        "apk_inspect",
			Description: "Inspect an APK file offline (manifest package name, SHA-256, DEX count, native .so libraries, suggested primary .so).",
			ArgsHint:    `{"apk_path": "/path/to/app.apk"}`,
		},
		{
			Name:        "crypto_analyze",
			Description: "Identify unknown encodings/ciphers or run CryptoLab transforms (sha256, hmac_sha256, md5, base64_decode, hex_decode, aes_decrypt, etc.).",
			ArgsHint:    `{"mode": "identify | run", "input": "payload", "op": "sha256", "params": {"key": "..."}, "input_format": "utf8|hex|base64", "output_format": "hex|utf8|base64"}`,
		},
		{
			Name:        "emulate_run",
			Description: "Execute a standalone Python or Node signer script with optional stdin JSON and bounded timeout.",
			ArgsHint:    `{"engine": "python | node", "code": "script source", "input_json": "optional JSON stdin", "timeout_sec": 15}`,
		},
		{
			Name:        "verify_parity",
			Description: "Byte-compare a reproduced signature candidate against an expected signature value.",
			ArgsHint:    `{"expected_sig": "expected", "candidate_sig": "candidate", "case_insensitive": false}`,
		},
		{
			Name:        "export_deployment",
			Description: "Export OpenAPI 3.0.3 spec, Dockerfile, and docker-compose.yml under ~/.cap/deployments/<safeCaseID>/.",
			ArgsHint:    `{"case_id": "optional", "listen_addr": "0.0.0.0:9090", "out_dir": "optional-subdir"}`,
		},
		{
			Name:        "record_finding",
			Description: "Record a verified artifact or investigation note into the active RE Case.",
			ArgsHint:    `{"type": "artifact | note", "kind": "symbol|endpoint|crypto|finding", "label": "title", "value": "content"}`,
		},
		{
			Name:        "shell_probe",
			Description: "Execute a strictly allowlisted read-only diagnostic command (adb devices -l, frida-ps -U, cap ai status, etc.).",
			ArgsHint:    `{"command": "cap ai status"}`,
		},
	}

	roleAllow := map[string]map[string]bool{
		ai.SwarmRoleStatic:  {"apk_inspect": true, "crypto_analyze": true, "record_finding": true, "shell_probe": true},
		ai.SwarmRoleDynamic: {"record_finding": true, "shell_probe": true},
		ai.SwarmRoleAlgo:    {"crypto_analyze": true, "emulate_run": true, "verify_parity": true, "record_finding": true},
		ai.SwarmRoleDeploy:  {"verify_parity": true, "export_deployment": true, "record_finding": true},
	}

	handler := func(ctx context.Context, call ai.AgentToolCall) (string, error) {
		args := call.Args
		if args == nil {
			args = map[string]any{}
		}
		strArg := func(k string) string {
			if v, ok := args[k]; ok && v != nil {
				if s, ok := v.(string); ok {
					return strings.TrimSpace(s)
				}
				return strings.TrimSpace(fmt.Sprintf("%v", v))
			}
			return ""
		}

		switch strings.TrimSpace(call.Tool) {
		case "apk_inspect":
			target := strArg("apk_path")
			if target == "" {
				target = strings.TrimSpace(defaultAPK)
			}
			if target == "" {
				return "", fmt.Errorf("apk_path is required")
			}
			info, err := notes.InspectAPKQuick(target)
			if err != nil {
				return "", err
			}
			raw, _ := json.Marshal(info)
			return string(raw), nil

		case "crypto_analyze":
			modeStr := strings.ToLower(strArg("mode"))
			input := ""
			if v, ok := args["input"].(string); ok {
				input = v
			}
			if input == "" {
				return "", fmt.Errorf("input is required for crypto_analyze")
			}
			if modeStr == "" || modeStr == "identify" {
				idRes := cryptolab.IdentifyPayload(input)
				raw, _ := json.Marshal(idRes)
				return string(raw), nil
			}
			op := strings.ToLower(strArg("op"))
			if op == "" {
				return "", fmt.Errorf("op is required when mode=run")
			}
			inFmt := strings.ToLower(strArg("input_format"))
			if inFmt == "" {
				inFmt = "utf8"
			}
			params := map[string]string{}
			if pm, ok := args["params"].(map[string]any); ok {
				for k, v := range pm {
					if v != nil {
						params[k] = fmt.Sprintf("%v", v)
					}
				}
			}
			res := cryptolab.RunPipeline(cryptolab.PipelineRequest{
				Input:         input,
				InputEncoding: inFmt,
				Steps:         []cryptolab.PipelineStep{{Op: op, Params: params}},
			})
			raw, _ := json.Marshal(res)
			if !res.Success {
				return string(raw), fmt.Errorf("crypto_analyze run failed: %s", res.Error)
			}
			return string(raw), nil

		case "emulate_run":
			engine := strings.ToLower(strArg("engine"))
			code, _ := args["code"].(string)
			if strings.TrimSpace(code) == "" {
				return "", fmt.Errorf("code is required for emulate_run")
			}
			var bin, ext string
			switch engine {
			case "python", "python3", "py":
				bin = "python3"
				ext = ".py"
			case "node", "nodejs", "js":
				bin = "node"
				ext = ".js"
			default:
				return "", fmt.Errorf("CLI emulate_run supports python or node (got %q)", engine)
			}
			binPath, err := exec.LookPath(bin)
			if err != nil {
				return "", fmt.Errorf("%s not found on PATH: %w", bin, err)
			}
			tmpDir, err := os.MkdirTemp("", "cap-cli-swarm-emu-*")
			if err != nil {
				return "", err
			}
			defer os.RemoveAll(tmpDir)
			scriptPath := filepath.Join(tmpDir, "signer"+ext)
			if err := os.WriteFile(scriptPath, []byte(code), 0o600); err != nil {
				return "", err
			}
			timeoutSec := 15
			if tv, ok := args["timeout_sec"].(float64); ok && tv >= 1 && tv <= 30 {
				timeoutSec = int(tv)
			}
			runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
			defer cancel()
			c := exec.CommandContext(runCtx, binPath, scriptPath)
			c.Dir = tmpDir
			if inJSON, ok := args["input_json"].(string); ok && inJSON != "" {
				c.Stdin = strings.NewReader(inJSON)
			}
			var stdout, stderr bytes.Buffer
			c.Stdout = &stdout
			c.Stderr = &stderr
			runErr := c.Run()
			exitCode := 0
			if runErr != nil {
				if ee, ok := runErr.(*exec.ExitError); ok {
					exitCode = ee.ExitCode()
				} else {
					exitCode = -1
				}
			}
			outStr := stdout.String()
			if len(outStr) > 32*1024 {
				outStr = outStr[:32*1024]
			}
			errStr := stderr.String()
			if len(errStr) > 8*1024 {
				errStr = errStr[:8*1024]
			}
			raw, _ := json.Marshal(map[string]any{
				"engine":    engine,
				"exit_code": exitCode,
				"stdout":    outStr,
				"stderr":    errStr,
			})
			return string(raw), nil

		case "verify_parity":
			exp := strArg("expected_sig")
			if exp == "" {
				exp = strArg("expected_value")
			}
			cand := strArg("candidate_sig")
			if cand == "" {
				cand = strArg("candidate_value")
			}
			ci, _ := args["case_insensitive"].(bool)
			aCmp, bCmp := exp, cand
			if ci {
				aCmp = strings.ToLower(aCmp)
				bCmp = strings.ToLower(bCmp)
			}
			matched := exp != "" && aCmp == bCmp
			firstDiff := -1
			if !matched {
				minLen := len(aCmp)
				if len(bCmp) < minLen {
					minLen = len(bCmp)
				}
				for i := 0; i < minLen; i++ {
					if aCmp[i] != bCmp[i] {
						firstDiff = i
						break
					}
				}
				if firstDiff == -1 && len(aCmp) != len(bCmp) {
					firstDiff = minLen
				}
			}
			raw, _ := json.Marshal(map[string]any{
				"matched":           matched,
				"expected_len":      len(exp),
				"actual_len":        len(cand),
				"first_diff_offset": firstDiff,
			})
			return string(raw), nil

		case "export_deployment":
			capDir := config.DefaultDir()
			gwMgr, err := gateway.NewManager(capDir)
			if err != nil {
				return "", err
			}
			subdir := strArg("out_dir")
			if subdir == "" {
				subdir = strArg("case_id")
			}
			if subdir == "" {
				subdir = defaultCaseID
			}
			if !reCLISafeDeployDir.MatchString(subdir) {
				subdir = "default"
			}
			deployDir := filepath.Join(capDir, "deployments", subdir)
			if err := os.MkdirAll(deployDir, 0o700); err != nil {
				return "", err
			}
			listenAddr := strArg("listen_addr")
			if listenAddr == "" {
				listenAddr = "0.0.0.0:9090"
			}
			openAPIBytes, err := gwMgr.OpenAPISpecJSON()
			if err != nil {
				return "", err
			}
			bundle := gwMgr.ExportDockerBundle(listenAddr)
			openAPIPath := filepath.Join(deployDir, "openapi.json")
			dockerfilePath := filepath.Join(deployDir, "Dockerfile")
			composePath := filepath.Join(deployDir, "docker-compose.yml")
			if err := fsutil.WriteFileAtomic(openAPIPath, openAPIBytes, 0o600); err != nil {
				return "", err
			}
			if err := fsutil.WriteFileAtomic(dockerfilePath, []byte(bundle.Dockerfile), 0o600); err != nil {
				return "", err
			}
			if err := fsutil.WriteFileAtomic(composePath, []byte(bundle.DockerCompose), 0o600); err != nil {
				return "", err
			}
			raw, _ := json.Marshal(map[string]any{
				"deploy_dir":      deployDir,
				"openapi_path":    openAPIPath,
				"dockerfile_path": dockerfilePath,
				"compose_path":    composePath,
				"listen_addr":     bundle.ListenAddr,
			})
			return string(raw), nil

		case "record_finding":
			notesMgr, err := notes.NewManager(filepath.Join(config.DefaultDir(), "notes"))
			if err != nil {
				return "", err
			}
			cid := strArg("case_id")
			if cid == "" {
				cid = defaultCaseID
			}
			label := strArg("label")
			if label == "" {
				label = strArg("title")
			}
			value := strArg("value")
			if value == "" {
				value = strArg("content")
			}
			kind := strArg("kind")
			if kind == "" {
				kind = notes.ArtifactKindSymbol
			}
			art, err := notesMgr.UpsertArtifact(cid, notes.UpsertArtifactRequest{
				Kind:   kind,
				Label:  label,
				Value:  value,
				Module: "ai-swarm",
				Pinned: true,
			})
			if err != nil {
				return "", err
			}
			raw, _ := json.Marshal(art)
			return string(raw), nil

		case "shell_probe":
			cmdStr := strArg("command")
			res := ai.RunDiagnosticCommand(ctx, cmdStr, 25*time.Second, nil)
			raw, _ := json.Marshal(res)
			if !res.Allowed {
				return string(raw), fmt.Errorf("command blocked: %s", res.BlockedReason)
			}
			return string(raw), nil

		default:
			return "", fmt.Errorf("tool %q is not available in CLI swarm mode", call.Tool)
		}
	}

	intelTools := []ai.AgentToolSpec{
		{
			Name:        "intel_search",
			Description: "Search external RE knowledge sources (GitHub, arXiv, CodeShare, community) within stage intel policy.",
			ArgsHint:    `{"query": "android x-sign native algorithm", "sources": ["github", "arxiv", "codeshare"], "max_per_src": 4}`,
		},
		{
			Name:        "intel_fetch",
			Description: "Safely fetch bounded plain text (<=256 KiB, HTTPS-only, SSRF-protected) from an external doc URL.",
			ArgsHint:    `{"url": "https://arxiv.org/abs/2501.00001"}`,
		},
	}

	var normPolicy *ai.SwarmIntelPolicy
	if policy != nil {
		normPolicy = policy.Clone().Normalize()
	}

	return func(role string) ([]ai.AgentToolSpec, ai.AgentToolHandler) {
		allow, ok := roleAllow[strings.ToLower(strings.TrimSpace(role))]
		var out []ai.AgentToolSpec
		if !ok {
			out = make([]ai.AgentToolSpec, len(allTools))
			copy(out, allTools)
		} else {
			out = make([]ai.AgentToolSpec, 0, len(allow)+len(intelTools))
			for _, spec := range allTools {
				if allow[spec.Name] {
					out = append(out, spec)
				}
			}
		}

		roleEnabled := normPolicy != nil && normPolicy.IsRoleEnabled(role)
		if roleEnabled {
			out = append(out, intelTools...)
		}
		allowedSources := normPolicy.SourcesForRole(role)
		maxPerSrcCap := 0
		if normPolicy != nil {
			maxPerSrcCap = normPolicy.MaxPerSource
		}

		roleHandler := func(ctx context.Context, call ai.AgentToolCall) (string, error) {
			toolName := strings.TrimSpace(call.Tool)
			if toolName == "intel_search" || toolName == "intel_fetch" {
				if !roleEnabled {
					return "", fmt.Errorf("external intel tool %q is disabled for role %q", toolName, role)
				}
				ic := intelClient
				if ic == nil {
					ic = newIntelClientCLI()
				}
				args := call.Args
				if args == nil {
					args = map[string]any{}
				}
				if toolName == "intel_search" {
					q, _ := args["query"].(string)
					q = strings.TrimSpace(q)
					if q == "" {
						return "", fmt.Errorf("query is required")
					}
					var reqSrcs []string
					switch raw := args["sources"].(type) {
					case string:
						reqSrcs = splitCommaListCLI(raw)
					case []string:
						reqSrcs = raw
					case []any:
						for _, elem := range raw {
							if s, ok := elem.(string); ok {
								reqSrcs = append(reqSrcs, s)
							}
						}
					}
					effSrcs := intel.IntersectSources(reqSrcs, allowedSources)
					if len(effSrcs) == 0 {
						return "", fmt.Errorf("requested intel sources are not permitted for role %q", role)
					}
					maxN := maxPerSrcCap
					if mv, ok := args["max_per_src"].(float64); ok && int(mv) > 0 {
						if maxN <= 0 || int(mv) < maxN {
							maxN = int(mv)
						}
					}
					hint, _ := args["target_hint"].(string)
					resp, err := ic.Search(ctx, intel.SearchRequest{
						Query:      q,
						Sources:    effSrcs,
						MaxPerSrc:  maxN,
						TargetHint: strings.TrimSpace(hint),
					})
					if err != nil {
						return "", err
					}
					raw, _ := json.Marshal(resp)
					redacted, _ := ai.RedactSecrets(string(raw))
					return redacted, nil
				}
				rawURL, _ := args["url"].(string)
				doc, err := ic.FetchSafeDocument(ctx, strings.TrimSpace(rawURL))
				if err != nil {
					return "", err
				}
				raw, _ := json.Marshal(doc)
				redacted, _ := ai.RedactSecrets(string(raw))
				return redacted, nil
			}
			return handler(ctx, call)
		}
		return out, roleHandler
	}
}

func newAIArchiveCmd() *cobra.Command {
	var (
		caseID  string
		verify  bool
		noLLM   bool
		locale  string
		jsonOut bool
	)

	cmd := &cobra.Command{
		Use:   "archive",
		Short: "Archive case artifacts with SHA-256 manifest and run 4D Anti-Narrative-Fixation verification",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openAIManager()
			if err != nil {
				return err
			}

			resolvedCaseID := strings.TrimSpace(caseID)
			if resolvedCaseID == "" {
				resolvedCaseID, _, _, _, _, _ = resolveCLICaseContext("", mgr, false)
			}
			effLocale := strings.TrimSpace(locale)
			if effLocale == "" {
				effLocale = string(i18n.Lang())
			}

			runLLMCritic := verify && !noLLM
			res, err := mgr.ArchiveAndVerifyCase(cmdBaseContext(cmd), resolvedCaseID, runLLMCritic, effLocale)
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
				badge := resolvedCaseID
				if res.Audit != nil {
					badge = fmt.Sprintf("%s · %s", resolvedCaseID, res.Audit.OverallVerdict)
				}
				printSectionHeader(out, th, "4D Case Archive & Anti-Narrative-Fixation Audit", badge)
			}

			if m := res.Manifest; m != nil {
				shaCount := 0
				for _, art := range m.Artifacts {
					if art.SHA256 != "" {
						shaCount++
					}
				}
				fmt.Fprintf(out, "Case ID:        %s\n", m.CaseID)
				fmt.Fprintf(out, "Archive Path:   %s\n", m.ArchiveDir)
				fmt.Fprintf(out, "Manifest:       %s (%s · %d files · %d SHA-256 hashes · %d bytes)\n",
					filepath.Join(m.ArchiveDir, "manifest.json"), m.SchemaVersion, m.TotalFiles, shaCount, m.TotalBytes)
			}

			if aud := res.Audit; aud != nil {
				fmt.Fprintf(out, "4D Verdict:     %s (score=%d/100)\n", aud.OverallVerdict, aud.OverallScore)
				fmt.Fprintf(out, "Fixation Risk:  %s (%d/100, lower is better)\n", aud.FixationRiskLevel, aud.FixationRiskScore)
				fmt.Fprintf(out, "Auditor Model:  %s (fallback=%v)\n", aud.AuditorModel, aud.Fallback)
				fmt.Fprintf(out, "Paper Ref:      %s\n", aud.ReferenceURL)

				if len(aud.Dimensions) > 0 {
					fmt.Fprintf(out, "\n%-22s %-7s %-8s %s\n", "DIMENSION", "SCORE", "STATUS", "SUMMARY")
					for _, d := range aud.Dimensions {
						note := ""
						if len(d.Deficits) > 0 {
							note = "deficit: " + d.Deficits[0]
						} else if len(d.Evidence) > 0 {
							note = d.Evidence[0]
						}
						fmt.Fprintf(out, "%-22s %3d/100 %-8s %s\n", d.Dimension, d.Score, d.Status, tui.Truncate(note, 72))
					}
				}

				if len(aud.ObfuscationProfile) > 0 {
					fmt.Fprintf(out, "\nObfuscation Profile: %s\n", strings.Join(aud.ObfuscationProfile, ", "))
				}

				if len(aud.FixationSignals) > 0 {
					fmt.Fprintf(out, "\nNarrative Fixation Signals (%d):\n", len(aud.FixationSignals))
					for _, sig := range aud.FixationSignals {
						roleTag := sig.Role
						if roleTag == "" {
							roleTag = "session"
						}
						fmt.Fprintf(out, "  - [%s] %s (%s): %s\n", strings.ToUpper(sig.Severity), sig.Code, roleTag, sig.Detail)
						if sig.Remedy != "" {
							fmt.Fprintf(out, "      remedy: %s\n", sig.Remedy)
						}
					}
				} else {
					fmt.Fprintln(out, "\nNarrative Fixation Signals: none detected")
				}

				if len(aud.ArtifactChecks) > 0 {
					fmt.Fprintf(out, "\nExecutable Artifact Checks (%d):\n", len(aud.ArtifactChecks))
					for _, chk := range aud.ArtifactChecks {
						state := "PASS"
						if !chk.Passed {
							state = "FAIL"
						}
						shaShort := chk.SHA256
						if len(shaShort) > 12 {
							shaShort = shaShort[:12]
						}
						fmt.Fprintf(out, "  - [%s] %-10s %s (syntax=%v · sha256=%s)\n", state, chk.Category, chk.Path, chk.SyntaxOK, shaShort)
						if len(chk.Placeholders) > 0 {
							fmt.Fprintf(out, "      placeholders: %s\n", strings.Join(chk.Placeholders, ", "))
						}
						for _, iss := range chk.Issues {
							fmt.Fprintf(out, "      issue: %s\n", iss)
						}
					}
				}

				if len(aud.FalsificationActions) > 0 {
					fmt.Fprintln(out, "\nFalsification Actions:")
					for i, act := range aud.FalsificationActions {
						fmt.Fprintf(out, "  %d. %s\n", i+1, act)
					}
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&caseID, "case", "", "RE Case ID to archive and verify (defaults to active case or scratchpad)")
	cmd.Flags().BoolVar(&verify, "verify", true, "run 4D Anti-Narrative-Fixation verification with independent Devil's-Advocate LLM critic when configured")
	cmd.Flags().BoolVar(&noLLM, "no-llm", false, "disable LLM critic and run fast offline deterministic 4D verification only")
	cmd.Flags().StringVar(&locale, "locale", "", "report language (en, zh-CN)")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}
