package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/overkazaf/cap/internal/notes"
)

func TestSeedDemoCaseInitial(t *testing.T) {
	mgr, notesMgr, _ := newTestPipelineManager(t, nil)

	res, err := mgr.SeedDemoCase(DemoSeedRequest{})
	if err != nil {
		t.Fatalf("SeedDemoCase failed: %v", err)
	}
	if !res.Created {
		t.Fatalf("expected Created=true on initial seed")
	}
	if res.Case == nil {
		t.Fatalf("expected non-nil Case")
	}
	if res.Snapshot == nil {
		t.Fatalf("expected non-nil Snapshot")
	}

	// Verify canonical case metadata.
	if res.Case.Name != DemoCaseName {
		t.Errorf("case name = %q, want %q", res.Case.Name, DemoCaseName)
	}
	if res.Case.PackageName != DemoPackageName {
		t.Errorf("package_name = %q, want %q", res.Case.PackageName, DemoPackageName)
	}
	if res.Case.TargetSO != DemoTargetSO {
		t.Errorf("target_so = %q, want %q", res.Case.TargetSO, DemoTargetSO)
	}
	if res.Case.TargetDomain != DemoTargetDomain {
		t.Errorf("target_domain = %q, want %q", res.Case.TargetDomain, DemoTargetDomain)
	}
	if res.Case.APKSHA256 != demoAPKSHA256 {
		t.Errorf("apk_sha256 = %q, want %q", res.Case.APKSHA256, demoAPKSHA256)
	}
	if res.Case.APKSizeBytes != demoAPKSizeBytes {
		t.Errorf("apk_size_bytes = %d, want %d", res.Case.APKSizeBytes, demoAPKSizeBytes)
	}
	if len(res.Case.NativeLibs) != 1 || res.Case.NativeLibs[0] != demoNativeLibPath {
		t.Errorf("native_libs = %v, want [%s]", res.Case.NativeLibs, demoNativeLibPath)
	}

	// Active case must be the seeded demo case.
	active := notesMgr.GetActiveCase()
	if active == nil || active.ID != res.Case.ID {
		t.Fatalf("expected active case %q, got %v", res.Case.ID, active)
	}

	// 6 curated artifacts covering symbol, address, api, key, hook, ioc.
	if len(res.Case.Artifacts) != 6 {
		t.Fatalf("artifacts count = %d, want 6", len(res.Case.Artifacts))
	}
	seenKinds := make(map[string]bool, 6)
	for _, a := range res.Case.Artifacts {
		seenKinds[a.Kind] = true
	}
	for _, wantKind := range []string{
		notes.ArtifactKindSymbol,
		notes.ArtifactKindAddress,
		notes.ArtifactKindAPI,
		notes.ArtifactKindKey,
		notes.ArtifactKindHook,
		notes.ArtifactKindIoC,
	} {
		if !seenKinds[wantKind] {
			t.Errorf("missing expected artifact kind %q", wantKind)
		}
	}

	// 2 structured Markdown notes.
	if len(res.Case.Notes) != 2 {
		t.Fatalf("notes count = %d, want 2", len(res.Case.Notes))
	}
	if !res.Case.Notes[0].Pinned || res.Case.Notes[0].Category != notes.NoteCategoryFinding {
		t.Errorf("first note expected pinned finding, got pinned=%v category=%q", res.Case.Notes[0].Pinned, res.Case.Notes[0].Category)
	}
	if res.Case.Notes[1].Category != notes.NoteCategorySnippet {
		t.Errorf("second note category = %q, want %q", res.Case.Notes[1].Category, notes.NoteCategorySnippet)
	}
	if !strings.Contains(res.Case.Notes[1].Content, res.SampleExpectedSig) {
		t.Errorf("second note should embed SampleExpectedSig")
	}

	// Exactly 3 steps done (Defense, Static, Trace); Emulate and Deliver remain open.
	doneMap := stepDoneMap(res.Case)
	if len(doneMap) != 3 {
		t.Errorf("completed steps count = %d, want 3 (%v)", len(doneMap), doneMap)
	}
	for _, wantDone := range []string{notes.StepIDDefense, notes.StepIDStatic, notes.StepIDTrace} {
		if !doneMap[wantDone] {
			t.Errorf("expected step %q to be done", wantDone)
		}
	}
	for _, wantOpen := range []string{notes.StepIDDynamic, notes.StepIDEmulate, notes.StepIDDeliver} {
		if doneMap[wantOpen] {
			t.Errorf("expected step %q to remain open", wantOpen)
		}
	}

	// Snapshot checks.
	snap := res.Snapshot
	if snap.CaseID != res.Case.ID {
		t.Errorf("snapshot case_id = %q, want %q", snap.CaseID, res.Case.ID)
	}
	if snap.EntryMode != EntryModeAPKOnly {
		t.Errorf("snapshot entry_mode = %q, want %q", snap.EntryMode, EntryModeAPKOnly)
	}
	if snap.LastIntake == nil {
		t.Fatalf("expected non-nil snapshot.LastIntake")
	}
	if snap.LastIntake.Error != "" {
		t.Errorf("expected empty LastIntake.Error, got %q", snap.LastIntake.Error)
	}
	if snap.LastIntake.TLSSummary == nil || !snap.LastIntake.TLSSummary.HasPinning {
		t.Errorf("expected LastIntake.TLSSummary.HasPinning = true")
	}
	if snap.LastIntake.DeobfSummary == nil || snap.LastIntake.DeobfSummary.RiskScore != 30 {
		t.Errorf("expected LastIntake.DeobfSummary.RiskScore = 30, got %+v", snap.LastIntake.DeobfSummary)
	}
	if snap.LastIntake.JADXJNISummary == nil || len(snap.LastIntake.JADXJNISummary.TopBindings) != 1 {
		t.Errorf("expected 1 JADX JNI binding, got %+v", snap.LastIntake.JADXJNISummary)
	}
	if snap.LastIntake.R2Summary == nil || snap.LastIntake.R2Summary.ExportCount != 4 {
		t.Errorf("expected R2 ExportCount = 4, got %+v", snap.LastIntake.R2Summary)
	}
	if snap.LastIntake.ArtifactsAdded != 6 || snap.LastIntake.NotesAdded != 2 {
		t.Errorf("expected ArtifactsAdded=6 NotesAdded=2, got %d / %d", snap.LastIntake.ArtifactsAdded, snap.LastIntake.NotesAdded)
	}
	if len(snap.Recommendations) < 2 {
		t.Errorf("expected at least 2 recommendations, got %d", len(snap.Recommendations))
	}
	if len(snap.Stages) != 5 {
		t.Fatalf("expected 5 pipeline stages, got %d", len(snap.Stages))
	}
	if snap.Stages[3].Status != StageStatusReady {
		t.Errorf("expected Stage 4 status %q, got %q", StageStatusReady, snap.Stages[3].Status)
	}

	// Deterministic 64-hex SHA-256 SampleExpectedSig & SampleFieldName.
	if res.SampleFieldName != demoSampleFieldName {
		t.Errorf("sample_field_name = %q, want %q", res.SampleFieldName, demoSampleFieldName)
	}
	if len(res.SampleExpectedSig) != 64 {
		t.Fatalf("expected 64-char hex SHA-256, got len=%d (%q)", len(res.SampleExpectedSig), res.SampleExpectedSig)
	}
	if _, err := hex.DecodeString(res.SampleExpectedSig); err != nil {
		t.Fatalf("SampleExpectedSig is not valid hex: %v", err)
	}
	wantSum := sha256.Sum256([]byte(demoCanonicalInput))
	if wantHex := hex.EncodeToString(wantSum[:]); res.SampleExpectedSig != wantHex {
		t.Errorf("SampleExpectedSig = %q, want %q", res.SampleExpectedSig, wantHex)
	}
	if strings.TrimSpace(res.SampleSignerCode) == "" {
		t.Errorf("expected non-empty SampleSignerCode")
	}

	// Verify state.json was persisted atomically with 0600 permissions.
	stInfo, err := os.Stat(filepath.Join(mgr.BaseDir(), stateFileName))
	if err != nil {
		t.Fatalf("stat state.json: %v", err)
	}
	if perm := stInfo.Mode().Perm(); perm != 0o600 {
		t.Errorf("state.json permissions = %o, want 0600", perm)
	}
}

func TestSeedDemoCaseIdempotencyAndEntryModeSwitch(t *testing.T) {
	mgr, notesMgr, _ := newTestPipelineManager(t, nil)

	first, err := mgr.SeedDemoCase(DemoSeedRequest{})
	if err != nil {
		t.Fatalf("first SeedDemoCase failed: %v", err)
	}
	if !first.Created {
		t.Fatalf("expected Created=true on first seed")
	}

	// Create another unrelated case and make it active so we verify re-seeding re-activates demo.
	other, err := notesMgr.UpsertCase(notes.UpsertCaseRequest{
		Name:        "Other Case",
		PackageName: "com.other.app",
	})
	if err != nil {
		t.Fatalf("create other case: %v", err)
	}
	if err := notesMgr.SetActiveCase(other.ID); err != nil {
		t.Fatalf("activate other case: %v", err)
	}

	second, err := mgr.SeedDemoCase(DemoSeedRequest{
		Reset:     false,
		EntryMode: EntryModeLiveDevice,
	})
	if err != nil {
		t.Fatalf("second SeedDemoCase failed: %v", err)
	}
	if second.Created {
		t.Fatalf("expected Created=false on idempotent re-seed")
	}
	if second.Case.ID != first.Case.ID {
		t.Errorf("expected same Case ID %q, got %q", first.Case.ID, second.Case.ID)
	}
	if len(second.Case.Artifacts) != 6 {
		t.Errorf("expected 6 artifacts (no duplicates), got %d", len(second.Case.Artifacts))
	}
	if len(second.Case.Notes) != 2 {
		t.Errorf("expected 2 notes (no duplicates), got %d", len(second.Case.Notes))
	}
	if second.Snapshot.EntryMode != EntryModeLiveDevice {
		t.Errorf("expected entry_mode switched to %q, got %q", EntryModeLiveDevice, second.Snapshot.EntryMode)
	}
	if active := notesMgr.GetActiveCase(); active == nil || active.ID != first.Case.ID {
		t.Errorf("expected demo case %q to be re-activated, got %v", first.Case.ID, active)
	}
}

func TestSeedDemoCaseReset(t *testing.T) {
	mgr, notesMgr, _ := newTestPipelineManager(t, nil)

	first, err := mgr.SeedDemoCase(DemoSeedRequest{})
	if err != nil {
		t.Fatalf("first SeedDemoCase failed: %v", err)
	}

	// Mutate the first demo case so we can verify Reset gives a clean slate.
	if _, err := notesMgr.UpsertNote(first.Case.ID, notes.UpsertNoteRequest{
		Title:   "Scratch note",
		Content: "temporary user note",
	}); err != nil {
		t.Fatalf("add scratch note: %v", err)
	}

	resetRes, err := mgr.SeedDemoCase(DemoSeedRequest{Reset: true})
	if err != nil {
		t.Fatalf("reset SeedDemoCase failed: %v", err)
	}
	if !resetRes.Created {
		t.Fatalf("expected Created=true on reset")
	}
	if resetRes.Case.ID == first.Case.ID {
		t.Fatalf("expected fresh Case ID on reset, still got %q", resetRes.Case.ID)
	}
	if len(resetRes.Case.Artifacts) != 6 {
		t.Errorf("expected 6 artifacts after reset, got %d", len(resetRes.Case.Artifacts))
	}
	if len(resetRes.Case.Notes) != 2 {
		t.Errorf("expected 2 notes after reset, got %d", len(resetRes.Case.Notes))
	}

	// Old demo case must be removed from both notes store and pipeline state.
	if _, err := notesMgr.GetCase(first.Case.ID); err == nil {
		t.Errorf("expected old demo case %q to be deleted from notes store", first.Case.ID)
	}
	mgr.mu.RLock()
	_, oldTracked := mgr.cases[first.Case.ID]
	_, newTracked := mgr.cases[resetRes.Case.ID]
	mgr.mu.RUnlock()
	if oldTracked {
		t.Errorf("expected old demo case %q removed from mgr.cases", first.Case.ID)
	}
	if !newTracked {
		t.Errorf("expected new demo case %q tracked in mgr.cases", resetRes.Case.ID)
	}
}

func TestSeedDemoCaseInvalidEntryMode(t *testing.T) {
	mgr, _, _ := newTestPipelineManager(t, nil)

	if _, err := mgr.SeedDemoCase(DemoSeedRequest{EntryMode: "invalid-mode"}); err == nil {
		t.Fatalf("expected error for invalid entry_mode")
	}
}

func TestSeedDemoCaseParityCompatibility(t *testing.T) {
	mgr, _, _ := newTestPipelineManager(t, nil)

	seedRes, err := mgr.SeedDemoCase(DemoSeedRequest{})
	if err != nil {
		t.Fatalf("SeedDemoCase failed: %v", err)
	}

	parityRes, err := mgr.VerifyParity(context.Background(), ParityVerifyRequest{
		CaseID:         seedRes.Case.ID,
		ExpectedField:  seedRes.SampleFieldName,
		ExpectedValue:  seedRes.SampleExpectedSig,
		CandidateValue: seedRes.SampleExpectedSig,
	})
	if err != nil {
		t.Fatalf("VerifyParity failed: %v", err)
	}
	if !parityRes.Matched {
		t.Fatalf("expected Matched=true, got false (%s)", parityRes.DiffSummary)
	}
	if parityRes.MatchMode != MatchModeExact {
		t.Errorf("expected MatchMode=%q, got %q", MatchModeExact, parityRes.MatchMode)
	}

	// If python3 is available locally, also prove the generated SampleSignerCode
	// produces the exact same SHA-256 digest when executed as a standalone script
	// and when promoted as a live Gateway signer.
	if pyPath, err := exec.LookPath("python3"); err == nil {
		cmd := exec.Command(pyPath, "-c", seedRes.SampleSignerCode)
		cmd.Stdin = strings.NewReader(`{"method":"POST","query":{},"input":{}}`)
		outBytes, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("run SampleSignerCode with python3: %v\noutput: %s", err, string(outBytes))
		}
		var parsed struct {
			Sign    string            `json:"sign"`
			Headers map[string]string `json:"headers"`
		}
		if err := json.Unmarshal(outBytes, &parsed); err != nil {
			t.Fatalf("decode python3 signer stdout %q: %v", string(outBytes), err)
		}
		if parsed.Sign != seedRes.SampleExpectedSig {
			t.Errorf("python3 sign = %q, want %q", parsed.Sign, seedRes.SampleExpectedSig)
		}
		if parsed.Headers[seedRes.SampleFieldName] != seedRes.SampleExpectedSig {
			t.Errorf("python3 header %q = %q, want %q", seedRes.SampleFieldName, parsed.Headers[seedRes.SampleFieldName], seedRes.SampleExpectedSig)
		}

		// End-to-end promotion + live signer parity check.
		promoted, err := mgr.PromoteToSigner(context.Background(), PromoteSignerRequest{
			CaseID:       seedRes.Case.ID,
			SignerName:   "SignLab Demo Signer",
			Engine:       EnginePython,
			ScriptCode:   seedRes.SampleSignerCode,
			TargetHeader: seedRes.SampleFieldName,
		})
		if err != nil {
			t.Fatalf("PromoteToSigner failed: %v", err)
		}
		liveParity, err := mgr.VerifyParity(context.Background(), ParityVerifyRequest{
			CaseID:        seedRes.Case.ID,
			ExpectedField: seedRes.SampleFieldName,
			ExpectedValue: seedRes.SampleExpectedSig,
			SignerID:      promoted.SignerID,
		})
		if err != nil {
			t.Fatalf("live VerifyParity via promoted signer failed: %v", err)
		}
		if !liveParity.Matched || liveParity.MatchMode != MatchModeExact {
			t.Errorf("expected live signer exact match, got matched=%v mode=%q diff=%q",
				liveParity.Matched, liveParity.MatchMode, liveParity.DiffSummary)
		}
	}
}
