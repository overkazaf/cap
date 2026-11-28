package cli

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/overkazaf/cap/internal/config"
	"github.com/overkazaf/cap/internal/gateway"
	"github.com/overkazaf/cap/internal/i18n"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/pipeline"
	"github.com/overkazaf/cap/internal/retools"
)

func openPipelineManager() (*pipeline.Manager, error) {
	capDir := config.DefaultDir()
	notesMgr, err := notes.NewManager(filepath.Join(capDir, "notes"))
	if err != nil {
		return nil, err
	}
	gwMgr, _ := gateway.NewManager(capDir)
	rtMgr, _ := retools.NewManager(capDir)
	return pipeline.NewManager(pipeline.Options{
		BaseDir: filepath.Join(capDir, "pipeline"),
		Notes:   notesMgr,
		Gateway: gwMgr,
		RETools: rtMgr,
	})
}

func newPipelineCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "pipeline",
		Short: "5-stage RE & service-reconstruction pipeline (APK auto-intake, status, parity, demo)",
		Long: `Orchestrate cap's 5-stage Reverse-Engineering & Service-Reconstruction Pipeline:

  run     — Run 1-click 6-step APK auto-intake (inspect -> TLS -> deobf -> JADX/JNI -> r2 -> record case)
  status  — Inspect the 5-stage pipeline DAG status and prioritized next-step recommendations
  parity  — Verify byte-for-byte signature parity against ground-truth or a Gateway signer
  demo    — Seed or reset the built-in zero-setup sandbox training case (SignLab)

Examples:
  cap pipeline run ./target.apk
  cap pipeline run ./target.apk --case case-123 --skip-jadx --json
  cap pipeline status
  cap pipeline status --case case-123 --json
  cap pipeline parity --expected a1b2c3d4 --actual a1b2c3d4 --field X-Sign
  cap pipeline demo --json`,
	}

	cmd.AddCommand(
		newPipelineRunCmd(),
		newPipelineStatusCmd(),
		newPipelineParityCmd(),
		newPipelineDemoCmd(),
	)
	return cmd
}

func newPipelineRunCmd() *cobra.Command {
	var (
		caseID   string
		caseName string
		targetSO string
		skipJADX bool
		skipR2   bool
		jsonOut  bool
	)

	cmd := &cobra.Command{
		Use:   "run <apk>",
		Short: "Run 6-step automated APK intake & evidence recording",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openPipelineManager()
			if err != nil {
				return err
			}

			req := pipeline.PipelineRunRequest{
				CaseID:   strings.TrimSpace(caseID),
				CaseName: strings.TrimSpace(caseName),
				APKPath:  strings.TrimSpace(args[0]),
				TargetSO: strings.TrimSpace(targetSO),
				SkipJADX: skipJADX,
				SkipR2:   skipR2,
			}

			var onProgress func(pipeline.StageProgressEvent)
			if !jsonOut {
				styled := isStyledWriter(out)
				th := cliTheme(styled)
				if styled {
					printSectionHeader(out, th, i18n.T("cli.pipeline.run.title"), filepath.Base(req.APKPath))
				}
				onProgress = func(ev pipeline.StageProgressEvent) {
					if ev.Status == pipeline.ProgressRunning {
						return
					}
					fmt.Fprintf(out, "  [%3d%%] %-12s %-7s %s (%dms)\n",
						ev.Percent, ev.Step, ev.Status, ev.Message, ev.ElapsedMs)
				}
			}

			res, err := mgr.RunAPKIntake(cmd.Context(), req, onProgress)
			if err != nil {
				return err
			}

			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(res)
			}

			fmt.Fprintln(out)
			fmt.Fprintf(out, "Case:        %s (%s)\n", res.CaseName, res.CaseID)
			if res.APKInfo != nil {
				fmt.Fprintf(out, "Package:     %s\n", res.APKInfo.PackageName)
				fmt.Fprintf(out, "SHA-256:     %s\n", res.APKInfo.SHA256)
				fmt.Fprintf(out, "DEX / Libs:  %d DEX, %d native libs\n", res.APKInfo.DEXCount, len(res.APKInfo.NativeLibs))
			}
			if res.ExtractedSOPath != "" {
				fmt.Fprintf(out, "Extracted:   %s\n", res.ExtractedSOPath)
			}
			if res.TLSSummary != nil {
				fmt.Fprintf(out, "TLS Scan:    certs=%d pins=%d pinning=%v mtls=%v\n",
					res.TLSSummary.CertCount, res.TLSSummary.PinCount, res.TLSSummary.HasPinning, res.TLSSummary.HasMTLS)
			}
			if res.DeobfSummary != nil {
				fmt.Fprintf(out, "Deobf Scan:  risk=%d/100 level=%s anti_debug=%d vmp=%d\n",
					res.DeobfSummary.RiskScore, res.DeobfSummary.HardeningLevel, res.DeobfSummary.AntiDebugCount, res.DeobfSummary.VMPCount)
			}
			if res.JADXJNISummary != nil {
				fmt.Fprintf(out, "JADX/JNI:    classes=%d native_methods=%d (static=%d dynamic=%d)\n",
					res.JADXJNISummary.ClassCount, res.JADXJNISummary.TotalNativeMethods,
					res.JADXJNISummary.StaticCount, res.JADXJNISummary.DynamicCount)
			}
			if res.R2Summary != nil {
				fmt.Fprintf(out, "Binary/r2:   %s (%s) funcs=%d exports=%d imports=%d\n",
					res.R2Summary.BinaryName, res.R2Summary.Arch,
					res.R2Summary.FunctionCount, res.R2Summary.ExportCount, res.R2Summary.ImportCount)
			}
			fmt.Fprintf(out, "Recorded:    +%d artifacts, +%d notes (%dms)\n", res.ArtifactsAdded, res.NotesAdded, res.ElapsedMs)
			if len(res.Recommendations) > 0 {
				fmt.Fprintln(out, "\nRecommendations:")
				for _, rec := range res.Recommendations {
					fmt.Fprintf(out, "  [%s] %s -> %s\n", strings.ToUpper(rec.Severity), rec.TitleEN, rec.ActionStage)
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&caseID, "case", "", "existing RE case ID (optional; creates/activates a new case when omitted)")
	cmd.Flags().StringVar(&caseName, "name", "", "case name when creating a new case")
	cmd.Flags().StringVar(&targetSO, "so", "", "target native .so override")
	cmd.Flags().BoolVar(&skipJADX, "skip-jadx", false, "skip JADX/DEX JNI cross-linking step")
	cmd.Flags().BoolVar(&skipR2, "skip-r2", false, "skip radare2/ELF binary analysis step")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func newPipelineStatusCmd() *cobra.Command {
	var (
		caseID  string
		jsonOut bool
	)

	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show 5-stage pipeline snapshot and next-step recommendations",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openPipelineManager()
			if err != nil {
				return err
			}
			snap, err := mgr.GetSnapshot(strings.TrimSpace(caseID))
			if err != nil {
				return err
			}

			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(snap)
			}

			styled := isStyledWriter(out)
			th := cliTheme(styled)
			if styled {
				badge := snap.EntryMode
				if snap.CaseID != "" {
					badge = snap.CaseID
				}
				printSectionHeader(out, th, i18n.T("cli.pipeline.status.title"), badge)
			}

			if snap.CaseID == "" {
				fmt.Fprintf(out, "Case:       (none) — run `cap pipeline run <apk>` to start\n")
			} else {
				fmt.Fprintf(out, "Case:       %s (%s)\n", snap.CaseName, snap.CaseID)
			}
			fmt.Fprintf(out, "Entry Mode: %s\n", snap.EntryMode)
			if snap.PackageName != "" {
				fmt.Fprintf(out, "Package:    %s\n", snap.PackageName)
			}
			if snap.TargetSO != "" {
				fmt.Fprintf(out, "Target SO:  %s\n", snap.TargetSO)
			}
			fmt.Fprintln(out)
			fmt.Fprintf(out, "%-4s %-22s %-10s %-10s %s\n", "STEP", "STAGE", "STATUS", "EVIDENCE", "SUMMARY")
			for _, st := range snap.Stages {
				ev := fmt.Sprintf("%da/%dn", st.ArtifactCount, st.NoteCount)
				fmt.Fprintf(out, "%02d   %-22s %-10s %-10s %s\n",
					st.Order, st.TitleEN, st.Status, ev, st.SummaryEN)
			}
			if len(snap.Recommendations) > 0 {
				fmt.Fprintln(out, "\nRecommendations:")
				for _, rec := range snap.Recommendations {
					fmt.Fprintf(out, "  [%s] %s (%s)\n", strings.ToUpper(rec.Severity), rec.TitleEN, rec.ActionStage)
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&caseID, "case", "", "RE case ID (defaults to active case)")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func newPipelineParityCmd() *cobra.Command {
	var (
		caseID          string
		field           string
		expected        string
		actual          string
		signerID        string
		caseInsensitive bool
		jsonOut         bool
	)

	cmd := &cobra.Command{
		Use:   "parity",
		Short: "Verify byte-for-byte signature parity between expected and reproduced values",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openPipelineManager()
			if err != nil {
				return err
			}

			req := pipeline.ParityVerifyRequest{
				CaseID:          strings.TrimSpace(caseID),
				ExpectedField:   strings.TrimSpace(field),
				ExpectedValue:   strings.TrimSpace(expected),
				CandidateValue:  strings.TrimSpace(actual),
				SignerID:        strings.TrimSpace(signerID),
				CaseInsensitive: caseInsensitive,
			}

			res, err := mgr.VerifyParity(cmd.Context(), req)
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
				statusLabel := "MISMATCH"
				if res.Matched {
					statusLabel = "MATCH"
				}
				printSectionHeader(out, th, i18n.T("cli.pipeline.parity.title"), statusLabel)
			}
			if res.ExpectedField != "" {
				fmt.Fprintf(out, "Field:    %s\n", res.ExpectedField)
			}
			fmt.Fprintf(out, "Matched:  %v (%s)\n", res.Matched, res.MatchMode)
			fmt.Fprintf(out, "Expected: %s\n", res.ExpectedValue)
			fmt.Fprintf(out, "Actual:   %s\n", res.ActualValue)
			fmt.Fprintf(out, "Summary:  %s (%dms)\n", res.DiffSummary, res.LatencyMs)
			return nil
		},
	}

	cmd.Flags().StringVar(&caseID, "case", "", "RE case ID to record parity verification into")
	cmd.Flags().StringVar(&field, "field", "", "signature field/header name (e.g. X-Sign)")
	cmd.Flags().StringVar(&expected, "expected", "", "expected ground-truth signature value")
	cmd.Flags().StringVar(&actual, "actual", "", "candidate reproduced signature value")
	cmd.Flags().StringVar(&signerID, "signer", "", "optional registered Gateway signer ID to invoke")
	cmd.Flags().BoolVar(&caseInsensitive, "case-insensitive", false, "compare values case-insensitively")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	_ = cmd.MarkFlagRequired("expected")
	return cmd
}

func newPipelineDemoCmd() *cobra.Command {
	var (
		reset   bool
		mode    string
		jsonOut bool
	)

	cmd := &cobra.Command{
		Use:   "demo",
		Short: "Seed or reset the built-in SignLab sandbox training case",
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			mgr, err := openPipelineManager()
			if err != nil {
				return err
			}

			res, err := mgr.SeedDemoCase(pipeline.DemoSeedRequest{
				Reset:     reset,
				EntryMode: strings.TrimSpace(mode),
			})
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
				badge := "REUSED"
				if res.Created {
					badge = "CREATED"
				}
				printSectionHeader(out, th, i18n.T("cli.pipeline.demo.title"), badge)
			}

			if res.Case != nil {
				fmt.Fprintf(out, "Case:        %s (%s)\n", res.Case.Name, res.Case.ID)
				fmt.Fprintf(out, "Package:     %s\n", res.Case.PackageName)
				fmt.Fprintf(out, "Target SO:   %s\n", res.Case.TargetSO)
				fmt.Fprintf(out, "Evidence:    %d artifacts, %d notes\n", len(res.Case.Artifacts), len(res.Case.Notes))
			}
			if res.Snapshot != nil {
				fmt.Fprintf(out, "Entry Mode:  %s\n", res.Snapshot.EntryMode)
			}
			fmt.Fprintf(out, "Created:     %v\n", res.Created)
			fmt.Fprintf(out, "Sign Field:  %s\n", res.SampleFieldName)
			fmt.Fprintf(out, "Expected:    %s\n", res.SampleExpectedSig)
			fmt.Fprintln(out)
			fmt.Fprintf(out, "Next:\n  cap pipeline status\n  cap pipeline parity --field %s --expected %s --actual %s\n",
				res.SampleFieldName, res.SampleExpectedSig, res.SampleExpectedSig)
			return nil
		},
	}

	cmd.Flags().BoolVar(&reset, "reset", false, "delete existing sandbox demo case and re-seed from scratch")
	cmd.Flags().StringVar(&mode, "mode", pipeline.EntryModeAPKOnly, "pipeline entry mode (apk-only|live-device)")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}
