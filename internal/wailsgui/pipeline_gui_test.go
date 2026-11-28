package wailsgui

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/pipeline"
)

func newTestPipelineApp(t *testing.T) *App {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	capDir := filepath.Join(home, ".cap")
	if err := os.MkdirAll(capDir, 0o755); err != nil {
		t.Fatalf("mkdir capDir: %v", err)
	}
	return &App{
		certDir:          capDir,
		events:           NewEventBus(),
		settings:         loadSettings(filepath.Join(capDir, "settings.json")),
		tlsErrors:        map[string]int{},
		connectedDevices: map[string]*connectedDeviceSession{},
		staleDevices:     map[string]bool{},
	}
}

func TestPipelineGUIBindingsLifecycleHermetic(t *testing.T) {
	app := newTestPipelineApp(t)
	defer app.Shutdown(context.Background())

	// 1. Health check before any case exists.
	health := app.CheckPipelineHealth()
	if health == nil || !health.Ready || !health.NotesReady || !health.GatewayReady || !health.REToolsReady {
		t.Fatalf("unexpected pipeline health: %+v", health)
	}
	if app.CancelAPKIntakePipeline() {
		t.Fatalf("expected CancelAPKIntakePipeline() == false when idle")
	}

	// 2. Empty snapshot + entry mode toggle.
	snap, err := app.GetPipelineSnapshot("")
	if err != nil {
		t.Fatalf("GetPipelineSnapshot empty: %v", err)
	}
	if snap.EntryMode != pipeline.EntryModeAPKOnly || len(snap.Stages) != 5 {
		t.Fatalf("unexpected empty snapshot: mode=%q stages=%d", snap.EntryMode, len(snap.Stages))
	}

	toggled, err := app.SetPipelineEntryMode("", pipeline.EntryModeLiveDevice)
	if err != nil {
		t.Fatalf("SetPipelineEntryMode: %v", err)
	}
	if toggled.EntryMode != pipeline.EntryModeLiveDevice {
		t.Fatalf("expected entry_mode=%q, got %q", pipeline.EntryModeLiveDevice, toggled.EntryMode)
	}

	// 3. Create synthetic APK and run auto-intake with progress event verification.
	apkPath := writeTestAPK(t, t.TempDir(), "pipeline_demo.apk", "com.demo.pipeline", []string{
		"lib/arm64-v8a/libsigncore.so",
	})

	var mu sync.Mutex
	var progressEvents []pipeline.StageProgressEvent
	app.events.SetEmitter(func(event string, data ...interface{}) {
		if event != EventPipelineProgress || len(data) == 0 {
			return
		}
		if ev, ok := data[0].(pipeline.StageProgressEvent); ok {
			mu.Lock()
			progressEvents = append(progressEvents, ev)
			mu.Unlock()
		}
	})

	intakeRes, err := app.RunAPKIntakePipeline(pipeline.PipelineRunRequest{
		CaseName:  "Pipeline GUI Case",
		APKPath:   apkPath,
		EntryMode: pipeline.EntryModeAPKOnly,
		SkipJADX:  true,
		SkipR2:    true,
	})
	if err != nil {
		t.Fatalf("RunAPKIntakePipeline: %v", err)
	}
	if intakeRes.CaseID == "" || intakeRes.APKInfo == nil || intakeRes.APKInfo.PackageName != "com.demo.pipeline" {
		t.Fatalf("unexpected intake result: %+v", intakeRes)
	}

	mu.Lock()
	evCount := len(progressEvents)
	mu.Unlock()
	if evCount == 0 {
		t.Fatalf("expected EventPipelineProgress emissions during RunAPKIntakePipeline")
	}

	// 4. Case-scoped entry mode toggle & recommendations.
	caseSnap, err := app.SetPipelineEntryMode(intakeRes.CaseID, pipeline.EntryModeLiveDevice)
	if err != nil {
		t.Fatalf("SetPipelineEntryMode(case): %v", err)
	}
	if caseSnap.CaseID != intakeRes.CaseID || caseSnap.EntryMode != pipeline.EntryModeLiveDevice {
		t.Fatalf("unexpected case snapshot after mode toggle: %+v", caseSnap)
	}

	recs, err := app.ListPipelineRecommendations(intakeRes.CaseID)
	if err != nil {
		t.Fatalf("ListPipelineRecommendations: %v", err)
	}
	if len(recs) == 0 {
		t.Fatalf("expected non-empty pipeline recommendations")
	}

	// 5. VerifySignatureParity (exact match + mismatch).
	parityOK, err := app.VerifySignatureParity(pipeline.ParityVerifyRequest{
		CaseID:         intakeRes.CaseID,
		ExpectedField:  "X-Sign",
		ExpectedValue:  "deadbeef01234567",
		CandidateValue: "deadbeef01234567",
	})
	if err != nil {
		t.Fatalf("VerifySignatureParity match: %v", err)
	}
	if !parityOK.Matched || parityOK.MatchMode != pipeline.MatchModeExact {
		t.Fatalf("expected exact parity match, got %+v", parityOK)
	}

	parityDiff, err := app.VerifySignatureParity(pipeline.ParityVerifyRequest{
		CaseID:         intakeRes.CaseID,
		ExpectedField:  "X-Sign",
		ExpectedValue:  "deadbeef01234567",
		CandidateValue: "0000000000000000",
	})
	if err != nil {
		t.Fatalf("VerifySignatureParity mismatch: %v", err)
	}
	if parityDiff.Matched || parityDiff.MatchMode != pipeline.MatchModeMismatch {
		t.Fatalf("expected parity mismatch, got %+v", parityDiff)
	}

	// 6. PromoteToGatewaySigner.
	promoted, err := app.PromoteToGatewaySigner(pipeline.PromoteSignerRequest{
		CaseID:     intakeRes.CaseID,
		SignerName: "demo-py-signer",
		Engine:     pipeline.EnginePython,
		ScriptCode: "import json, sys\nprint(json.dumps({'sign': 'ok'}))\n",
		TimeoutSec: 10,
		PoolSize:   1,
	})
	if err != nil {
		t.Fatalf("PromoteToGatewaySigner: %v", err)
	}
	if promoted.SignerID == "" || promoted.ScriptPath == "" {
		t.Fatalf("unexpected PromoteSignerResult: %+v", promoted)
	}
	if _, err := os.Stat(promoted.ScriptPath); err != nil {
		t.Fatalf("expected persisted signer script at %q: %v", promoted.ScriptPath, err)
	}

	// Verify case step-6-deliver was marked done by promotion.
	c, err := app.GetRECase(intakeRes.CaseID)
	if err != nil {
		t.Fatalf("GetRECase: %v", err)
	}
	var deliverDone bool
	for _, st := range c.Steps {
		if st.ID == notes.StepIDDeliver && st.Done {
			deliverDone = true
		}
	}
	if !deliverDone {
		t.Fatalf("expected %s to be marked done after signer promotion", notes.StepIDDeliver)
	}
}

func TestSeedPipelineDemoCaseHermetic(t *testing.T) {
	app := newTestPipelineApp(t)
	defer app.Shutdown(context.Background())

	// 1. Initial create.
	created, err := app.SeedPipelineDemoCase(pipeline.DemoSeedRequest{})
	if err != nil {
		t.Fatalf("SeedPipelineDemoCase create: %v", err)
	}
	if !created.Created {
		t.Fatalf("expected Created=true on initial seed")
	}
	if created.Case == nil || created.Case.PackageName != pipeline.DemoPackageName {
		t.Fatalf("unexpected demo case: %+v", created.Case)
	}
	if created.Snapshot == nil || len(created.Snapshot.Stages) != 5 {
		t.Fatalf("unexpected demo snapshot: %+v", created.Snapshot)
	}
	if len(created.SampleExpectedSig) != 64 || created.SampleFieldName == "" || created.SampleSignerCode == "" {
		t.Fatalf("expected populated sample signer/sig/field, got field=%q sigLen=%d codeLen=%d",
			created.SampleFieldName, len(created.SampleExpectedSig), len(created.SampleSignerCode))
	}

	// 2. Idempotent reuse without reset.
	reused, err := app.SeedPipelineDemoCase(pipeline.DemoSeedRequest{})
	if err != nil {
		t.Fatalf("SeedPipelineDemoCase reuse: %v", err)
	}
	if reused.Created {
		t.Fatalf("expected Created=false on idempotent reuse")
	}
	if reused.Case == nil || reused.Case.ID != created.Case.ID {
		t.Fatalf("expected same case ID %q on reuse, got %+v", created.Case.ID, reused.Case)
	}

	// 3. VerifySignatureParity exact match on SampleExpectedSig.
	parityRes, err := app.VerifySignatureParity(pipeline.ParityVerifyRequest{
		CaseID:         created.Case.ID,
		ExpectedField:  created.SampleFieldName,
		ExpectedValue:  created.SampleExpectedSig,
		CandidateValue: created.SampleExpectedSig,
	})
	if err != nil {
		t.Fatalf("VerifySignatureParity on demo case: %v", err)
	}
	if !parityRes.Matched || parityRes.MatchMode != pipeline.MatchModeExact {
		t.Fatalf("expected exact match on demo SampleExpectedSig, got %+v", parityRes)
	}

	// 4. Reset with explicit live-device entry mode.
	resetRes, err := app.SeedPipelineDemoCase(pipeline.DemoSeedRequest{
		Reset:     true,
		EntryMode: pipeline.EntryModeLiveDevice,
	})
	if err != nil {
		t.Fatalf("SeedPipelineDemoCase reset: %v", err)
	}
	if !resetRes.Created {
		t.Fatalf("expected Created=true on reset")
	}
	if resetRes.Case == nil || resetRes.Case.ID == created.Case.ID {
		t.Fatalf("expected new case ID after reset (old=%q, new=%+v)", created.Case.ID, resetRes.Case)
	}
	if resetRes.Snapshot == nil || resetRes.Snapshot.EntryMode != pipeline.EntryModeLiveDevice {
		t.Fatalf("expected EntryMode=%q after reset, got %+v", pipeline.EntryModeLiveDevice, resetRes.Snapshot)
	}
}
