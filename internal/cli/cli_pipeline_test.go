package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/overkazaf/cap/internal/i18n"
	"github.com/overkazaf/cap/internal/pipeline"
)

func TestRootHelpIncludesPipeline(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	orig := i18n.Lang()
	defer i18n.SetLang(string(orig))
	i18n.SetLang("en")

	out, err := execCLI(t, "", "--help")
	if err != nil {
		t.Fatalf("cap --help failed: %v", err)
	}
	if !strings.Contains(out, "pipeline") {
		t.Fatalf("cap --help missing 'pipeline' command:\n%s", out)
	}

	pipeHelp, err := execCLI(t, "", "pipeline", "--help")
	if err != nil {
		t.Fatalf("cap pipeline --help failed: %v", err)
	}
	for _, sub := range []string{"run", "status", "parity", "demo"} {
		if !strings.Contains(pipeHelp, sub) {
			t.Errorf("cap pipeline --help missing subcommand %q:\n%s", sub, pipeHelp)
		}
	}
}

func TestCLIPipelineFullWorkflowHermetic(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	apkPath := createCLINotesTestAPK(t, t.TempDir(), "pipe_sample.apk", "com.example.pipelab")

	// 1. Initial status (no active case yet)
	out, err := execCLI(t, "", "pipeline", "status", "--json")
	if err != nil {
		t.Fatalf("cap pipeline status --json: %v\n%s", err, out)
	}
	var emptySnap pipeline.PipelineSnapshot
	if err := json.Unmarshal([]byte(out), &emptySnap); err != nil {
		t.Fatalf("unmarshal empty snapshot: %v\n%s", err, out)
	}
	if len(emptySnap.Stages) != 5 {
		t.Fatalf("expected 5 pipeline stages, got %d", len(emptySnap.Stages))
	}

	// 2. Run APK auto-intake (--skip-jadx --skip-r2 --json)
	out, err = execCLI(t, "", "pipeline", "run", apkPath, "--skip-jadx", "--skip-r2", "--json")
	if err != nil {
		t.Fatalf("cap pipeline run --json: %v\n%s", err, out)
	}
	var runRes pipeline.IntakeRunResult
	if err := json.Unmarshal([]byte(out), &runRes); err != nil {
		t.Fatalf("unmarshal IntakeRunResult: %v\n%s", err, out)
	}
	if runRes.CaseID == "" || runRes.APKInfo == nil || runRes.APKInfo.PackageName != "com.example.pipelab" {
		t.Fatalf("unexpected IntakeRunResult: %+v", runRes)
	}
	if runRes.ArtifactsAdded == 0 {
		t.Fatalf("expected recorded artifacts > 0, got %+v", runRes)
	}

	// 3. Status after intake (text + JSON)
	out, err = execCLI(t, "", "pipeline", "status", "--case", runRes.CaseID)
	if err != nil || !strings.Contains(out, "com.example.pipelab") {
		t.Fatalf("cap pipeline status text failed: err=%v out=%s", err, out)
	}

	out, err = execCLI(t, "", "pipeline", "status", "--case", runRes.CaseID, "--json")
	if err != nil {
		t.Fatalf("cap pipeline status --json after intake: %v\n%s", err, out)
	}
	var activeSnap pipeline.PipelineSnapshot
	if err := json.Unmarshal([]byte(out), &activeSnap); err != nil {
		t.Fatalf("unmarshal active snapshot: %v\n%s", err, out)
	}
	if activeSnap.CaseID != runRes.CaseID || activeSnap.LastIntake == nil {
		t.Fatalf("expected active snapshot with LastIntake, got %+v", activeSnap)
	}

	// 4. Parity exact match + case-insensitive match + mismatch
	out, err = execCLI(t, "", "pipeline", "parity",
		"--case", runRes.CaseID,
		"--field", "X-Sign",
		"--expected", "ABCDEF0123456789",
		"--actual", "abcdef0123456789",
		"--case-insensitive",
		"--json",
	)
	if err != nil {
		t.Fatalf("cap pipeline parity --json: %v\n%s", err, out)
	}
	var parityRes pipeline.ParityVerifyResult
	if err := json.Unmarshal([]byte(out), &parityRes); err != nil {
		t.Fatalf("unmarshal ParityVerifyResult: %v\n%s", err, out)
	}
	if !parityRes.Matched || parityRes.MatchMode != pipeline.MatchModeCaseInsensitive {
		t.Fatalf("expected case-insensitive parity match, got %+v", parityRes)
	}

	out, err = execCLI(t, "", "pipeline", "parity",
		"--expected", "deadbeef",
		"--actual", "cafebabe",
		"--field", "sign",
	)
	if err != nil || !strings.Contains(out, "mismatch") {
		t.Fatalf("cap pipeline parity mismatch text failed: err=%v out=%s", err, out)
	}
}

func TestCLIPipelineDemoHermetic(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	// 1. Initial seed via --json
	out, err := execCLI(t, "", "pipeline", "demo", "--json")
	if err != nil {
		t.Fatalf("cap pipeline demo --json: %v\n%s", err, out)
	}
	var first pipeline.DemoSeedResult
	if err := json.Unmarshal([]byte(out), &first); err != nil {
		t.Fatalf("unmarshal first DemoSeedResult: %v\n%s", err, out)
	}
	if !first.Created || first.Case == nil || first.Case.PackageName != pipeline.DemoPackageName {
		t.Fatalf("unexpected first demo result: %+v", first)
	}
	if first.Snapshot == nil || len(first.Snapshot.Stages) != 5 || first.Snapshot.EntryMode != pipeline.EntryModeAPKOnly {
		t.Fatalf("unexpected demo snapshot: %+v", first.Snapshot)
	}
	if len(first.SampleExpectedSig) != 64 || first.SampleFieldName != "X-Cap-Demo-Sig" {
		t.Fatalf("unexpected sample sig/field: field=%q sig=%q", first.SampleFieldName, first.SampleExpectedSig)
	}

	// 2. Idempotent reuse
	out, err = execCLI(t, "", "pipeline", "demo", "--json")
	if err != nil {
		t.Fatalf("cap pipeline demo reuse --json: %v\n%s", err, out)
	}
	var reused pipeline.DemoSeedResult
	if err := json.Unmarshal([]byte(out), &reused); err != nil {
		t.Fatalf("unmarshal reused DemoSeedResult: %v\n%s", err, out)
	}
	if reused.Created || reused.Case == nil || reused.Case.ID != first.Case.ID {
		t.Fatalf("expected idempotent reuse of case %q, got %+v", first.Case.ID, reused)
	}

	// 3. Reset with --mode live-device
	out, err = execCLI(t, "", "pipeline", "demo", "--reset", "--mode", "live-device", "--json")
	if err != nil {
		t.Fatalf("cap pipeline demo --reset --json: %v\n%s", err, out)
	}
	var resetRes pipeline.DemoSeedResult
	if err := json.Unmarshal([]byte(out), &resetRes); err != nil {
		t.Fatalf("unmarshal reset DemoSeedResult: %v\n%s", err, out)
	}
	if !resetRes.Created || resetRes.Case == nil || resetRes.Case.ID == first.Case.ID {
		t.Fatalf("expected recreated case after --reset (old=%q, got=%+v)", first.Case.ID, resetRes)
	}
	if resetRes.Snapshot == nil || resetRes.Snapshot.EntryMode != pipeline.EntryModeLiveDevice {
		t.Fatalf("expected entry_mode=live-device after reset, got %+v", resetRes.Snapshot)
	}

	// 4. Text output check
	txt, err := execCLI(t, "", "pipeline", "demo")
	if err != nil || !strings.Contains(txt, pipeline.DemoPackageName) {
		t.Fatalf("cap pipeline demo text failed: err=%v out=%s", err, txt)
	}
}
