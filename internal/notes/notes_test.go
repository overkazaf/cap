package notes

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"

	"github.com/overkazaf/cap/internal/workspace"
)

func TestCaseCRUDAndPersistenceReload(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "notes")
	mgr, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	if got := mgr.ListCases(); len(got) != 0 {
		t.Fatalf("expected 0 cases initially, got %d", len(got))
	}
	if active := mgr.GetActiveCase(); active != nil {
		t.Fatalf("expected nil active case initially, got %+v", active)
	}

	created, err := mgr.UpsertCase(UpsertCaseRequest{
		Name:         "NovaPay Signer Audit",
		Description:  "Analyze libnovasign.so request signing",
		TargetAPK:    "/Users/researcher/apks/com.novapay.client.apk",
		PackageName:  "com.novapay.client",
		TargetSO:     "lib/arm64-v8a/libnovasign.so",
		TargetDomain: "api.novapay.dev",
		APKSHA256:    "ABCDEF0123456789",
		APKSizeBytes: 12345678,
		NativeLibs:   []string{"lib/arm64-v8a/libnovasign.so", "lib/arm64-v8a/libnovasign.so", "  "},
	})
	if err != nil {
		t.Fatalf("UpsertCase create: %v", err)
	}
	if !strings.HasPrefix(created.ID, "case-") {
		t.Fatalf("unexpected case ID prefix: %q", created.ID)
	}
	if created.Status != CaseStatusActive {
		t.Fatalf("expected status active, got %q", created.Status)
	}
	if len(created.Steps) != 6 {
		t.Fatalf("expected 6 canonical steps, got %d", len(created.Steps))
	}
	wantStepIDs := []string{
		StepIDDefense, StepIDStatic, StepIDTrace,
		StepIDDynamic, StepIDEmulate, StepIDDeliver,
	}
	for i, wantID := range wantStepIDs {
		if created.Steps[i].ID != wantID {
			t.Fatalf("step[%d].ID = %q, want %q", i, created.Steps[i].ID, wantID)
		}
	}
	if len(created.NativeLibs) != 1 || created.NativeLibs[0] != "lib/arm64-v8a/libnovasign.so" {
		t.Fatalf("unexpected deduplicated NativeLibs: %+v", created.NativeLibs)
	}
	if created.APKSHA256 != "abcdef0123456789" {
		t.Fatalf("expected lowercase sha256, got %q", created.APKSHA256)
	}

	// Verify file permissions on store.json are 0600.
	st, err := os.Stat(filepath.Join(dir, "store.json"))
	if err != nil {
		t.Fatalf("stat store.json: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("store.json mode = %o, want 0600", perm)
	}

	// Update existing case preserves steps/notes/artifacts and CreatedAt.
	updated, err := mgr.UpsertCase(UpsertCaseRequest{
		ID:           created.ID,
		Name:         "NovaPay Signer Audit v2",
		Description:  "Updated description",
		TargetAPK:    created.TargetAPK,
		PackageName:  created.PackageName,
		TargetSO:     created.TargetSO,
		TargetDomain: "v2.api.novapay.dev",
		Status:       CaseStatusArchived,
	})
	if err != nil {
		t.Fatalf("UpsertCase update: %v", err)
	}
	if updated.CreatedAt != created.CreatedAt {
		t.Fatalf("CreatedAt changed on update: %q vs %q", updated.CreatedAt, created.CreatedAt)
	}
	if updated.Status != CaseStatusArchived || updated.Name != "NovaPay Signer Audit v2" {
		t.Fatalf("unexpected updated case: %+v", updated)
	}

	// Reload from disk in a brand-new Manager instance.
	reloaded, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager reload: %v", err)
	}
	got, err := reloaded.GetCase(created.ID)
	if err != nil {
		t.Fatalf("GetCase after reload: %v", err)
	}
	if got.Name != "NovaPay Signer Audit v2" || got.TargetDomain != "v2.api.novapay.dev" {
		t.Fatalf("reloaded case mismatch: %+v", got)
	}
	active := reloaded.GetActiveCase()
	if active == nil || active.ID != created.ID {
		t.Fatalf("expected active case %q after reload, got %+v", created.ID, active)
	}

	// Deep-copy isolation: mutating returned slices must not affect manager state.
	got.Name = "MUTATED"
	got.NativeLibs[0] = "MUTATED.so"
	got.Steps[0].Done = true
	fresh, err := reloaded.GetCase(created.ID)
	if err != nil {
		t.Fatalf("GetCase fresh: %v", err)
	}
	if fresh.Name != "NovaPay Signer Audit v2" || fresh.NativeLibs[0] != "lib/arm64-v8a/libnovasign.so" || fresh.Steps[0].Done {
		t.Fatalf("deep copy broken: %+v", fresh)
	}

	// Delete case clears active selection.
	if err := reloaded.DeleteCase(created.ID); err != nil {
		t.Fatalf("DeleteCase: %v", err)
	}
	if reloaded.GetActiveCase() != nil {
		t.Fatalf("expected nil active case after deleting only case")
	}
	if len(reloaded.ListCases()) != 0 {
		t.Fatalf("expected 0 cases after delete")
	}
}

func TestAutoScratchpadAndActiveCaseFallback(t *testing.T) {
	mgr, err := NewManager(filepath.Join(t.TempDir(), "notes"))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Pinning an artifact with empty caseID on an empty store auto-creates Quick Scratchpad.
	art, err := mgr.UpsertArtifact("", UpsertArtifactRequest{
		Kind:   ArtifactKindSymbol,
		Label:  "JNI Sign Entry",
		Value:  "Java_com_novapay_Signer_signPayload",
		Module: "re-static",
		Pinned: true,
	})
	if err != nil {
		t.Fatalf("UpsertArtifact auto-scratchpad: %v", err)
	}
	if !strings.HasPrefix(art.ID, "art-") {
		t.Fatalf("unexpected artifact ID: %q", art.ID)
	}

	active := mgr.GetActiveCase()
	if active == nil || active.Name != "Quick Scratchpad" {
		t.Fatalf("expected auto-created Quick Scratchpad, got %+v", active)
	}
	if len(active.Artifacts) != 1 || active.Artifacts[0].ID != art.ID {
		t.Fatalf("artifact not attached to scratchpad: %+v", active.Artifacts)
	}

	// Adding a note with empty caseID uses the active case without creating a second scratchpad.
	note, err := mgr.UpsertNote("", UpsertNoteRequest{
		Title:    "",
		Category: NoteCategoryFinding,
		Module:   "frida",
		Tags:     []string{"jni", "aes", "jni"},
		Content:  "# Hook confirmed\nInput buffer is UTF-8 JSON.",
		Pinned:   true,
	})
	if err != nil {
		t.Fatalf("UpsertNote on active case: %v", err)
	}
	if !strings.HasPrefix(note.ID, "note-") {
		t.Fatalf("unexpected note ID: %q", note.ID)
	}
	if note.Title != "Hook confirmed" {
		t.Fatalf("expected derived title 'Hook confirmed', got %q", note.Title)
	}
	if len(note.Tags) != 2 {
		t.Fatalf("expected deduplicated tags, got %+v", note.Tags)
	}
	if len(mgr.ListCases()) != 1 {
		t.Fatalf("expected 1 case total, got %d", len(mgr.ListCases()))
	}

	// Create second case, switch active, then delete active to test fallback.
	case2, err := mgr.UpsertCase(UpsertCaseRequest{Name: "Second Target"})
	if err != nil {
		t.Fatalf("UpsertCase second: %v", err)
	}
	if err := mgr.SetActiveCase(case2.ID); err != nil {
		t.Fatalf("SetActiveCase: %v", err)
	}
	if got := mgr.GetActiveCase(); got == nil || got.ID != case2.ID {
		t.Fatalf("active case = %+v, want %q", got, case2.ID)
	}
	if err := mgr.DeleteCase(case2.ID); err != nil {
		t.Fatalf("DeleteCase second: %v", err)
	}
	if got := mgr.GetActiveCase(); got == nil || got.ID != active.ID {
		t.Fatalf("expected fallback active case %q, got %+v", active.ID, got)
	}
}

func TestStepToggleAndNoteArtifactUpdatesDeletes(t *testing.T) {
	mgr, err := NewManager(filepath.Join(t.TempDir(), "notes"))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	c, err := mgr.UpsertCase(UpsertCaseRequest{Name: "Step Test"})
	if err != nil {
		t.Fatalf("UpsertCase: %v", err)
	}

	// Complete step 1 & step 2.
	c1, err := mgr.ToggleStep(c.ID, StepIDDefense, true)
	if err != nil {
		t.Fatalf("ToggleStep 1: %v", err)
	}
	if !c1.Steps[0].Done || c1.Steps[0].CompletedAt == "" {
		t.Fatalf("expected step 1 done with CompletedAt: %+v", c1.Steps[0])
	}
	if _, err := mgr.ToggleStep(c.ID, StepIDStatic, true); err != nil {
		t.Fatalf("ToggleStep 2: %v", err)
	}
	summaries := mgr.ListCases()
	if len(summaries) != 1 || summaries[0].StepsDone != 2 || summaries[0].StepsTotal != 6 {
		t.Fatalf("unexpected step summary: %+v", summaries)
	}

	// Uncheck step 1 clears CompletedAt.
	c1Unchecked, err := mgr.ToggleStep(c.ID, StepIDDefense, false)
	if err != nil {
		t.Fatalf("ToggleStep uncheck: %v", err)
	}
	if c1Unchecked.Steps[0].Done || c1Unchecked.Steps[0].CompletedAt != "" {
		t.Fatalf("expected step 1 unchecked & empty CompletedAt: %+v", c1Unchecked.Steps[0])
	}

	// Update and delete note + artifact.
	note, err := mgr.UpsertNote(c.ID, UpsertNoteRequest{
		Title:   "Initial",
		Content: "body v1",
	})
	if err != nil {
		t.Fatalf("UpsertNote create: %v", err)
	}
	note2, err := mgr.UpsertNote(c.ID, UpsertNoteRequest{
		ID:       note.ID,
		Title:    "Revised",
		Category: NoteCategoryTodo,
		Content:  "body v2",
		Pinned:   true,
	})
	if err != nil {
		t.Fatalf("UpsertNote update: %v", err)
	}
	if note2.CreatedAt != note.CreatedAt || note2.Title != "Revised" || note2.Category != NoteCategoryTodo {
		t.Fatalf("unexpected updated note: %+v", note2)
	}
	if err := mgr.DeleteNote(c.ID, note.ID); err != nil {
		t.Fatalf("DeleteNote: %v", err)
	}

	art, err := mgr.UpsertArtifact(c.ID, UpsertArtifactRequest{
		Kind:  ArtifactKindAddress,
		Label: "sub_4a10",
		Value: "0x4a10",
	})
	if err != nil {
		t.Fatalf("UpsertArtifact create: %v", err)
	}
	art2, err := mgr.UpsertArtifact(c.ID, UpsertArtifactRequest{
		ID:     art.ID,
		Kind:   ArtifactKindHook,
		Label:  "sub_4a10 hook",
		Value:  "Interceptor.attach(base.add(0x4a10))",
		Pinned: true,
	})
	if err != nil {
		t.Fatalf("UpsertArtifact update: %v", err)
	}
	if art2.CreatedAt != art.CreatedAt || art2.Kind != ArtifactKindHook {
		t.Fatalf("unexpected updated artifact: %+v", art2)
	}
	if err := mgr.DeleteArtifact(c.ID, art.ID); err != nil {
		t.Fatalf("DeleteArtifact: %v", err)
	}

	got, _ := mgr.GetCase(c.ID)
	if len(got.Notes) != 0 || len(got.Artifacts) != 0 {
		t.Fatalf("expected 0 notes and 0 artifacts after deletes, got %d / %d", len(got.Notes), len(got.Artifacts))
	}
}

func TestSearchAndFiltering(t *testing.T) {
	mgr, err := NewManager(filepath.Join(t.TempDir(), "notes"))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Empty store search returns empty non-nil slices.
	emptyRes, err := mgr.Search("", "anything", "", "")
	if err != nil {
		t.Fatalf("Search empty store: %v", err)
	}
	if emptyRes.Notes == nil || emptyRes.Artifacts == nil || len(emptyRes.Notes) != 0 || len(emptyRes.Artifacts) != 0 {
		t.Fatalf("unexpected empty search result: %+v", emptyRes)
	}

	c, err := mgr.UpsertCase(UpsertCaseRequest{Name: "Search Case"})
	if err != nil {
		t.Fatalf("UpsertCase: %v", err)
	}

	_, _ = mgr.UpsertNote(c.ID, UpsertNoteRequest{
		Title:    "AES-GCM Key Schedule",
		Category: NoteCategoryFinding,
		Module:   "re-crypto",
		Tags:     []string{"whitebox", "aes"},
		Content:  "Recovered 128-bit key via DFA.",
		Pinned:   false,
	})
	_, _ = mgr.UpsertNote(c.ID, UpsertNoteRequest{
		Title:    "Pinned AES Trace",
		Category: NoteCategoryObservation,
		Module:   "re-crypto",
		Tags:     []string{"trace"},
		Content:  "Calls AES routine from JNI_OnLoad.",
		Pinned:   true,
	})
	_, _ = mgr.UpsertArtifact(c.ID, UpsertArtifactRequest{
		Kind:   ArtifactKindKey,
		Label:  "AES Key",
		Value:  "00112233445566778899aabbccddeeff",
		Module: "re-crypto",
		Note:   "White-box output",
		Pinned: true,
	})
	_, _ = mgr.UpsertArtifact(c.ID, UpsertArtifactRequest{
		Kind:   ArtifactKindAPI,
		Label:  "Token Refresh",
		Value:  "POST /v2/auth/refresh",
		Module: "flows",
		Pinned: false,
	})

	// Query + module filter.
	res, err := mgr.Search(c.ID, "aes", "", "re-crypto")
	if err != nil {
		t.Fatalf("Search aes: %v", err)
	}
	if len(res.Notes) != 2 || !res.Notes[0].Pinned {
		t.Fatalf("expected 2 notes with pinned first, got %+v", res.Notes)
	}
	if len(res.Artifacts) != 1 || res.Artifacts[0].Kind != ArtifactKindKey {
		t.Fatalf("expected 1 key artifact, got %+v", res.Artifacts)
	}

	// Category filter matches note category ("finding") only.
	catRes, err := mgr.Search(c.ID, "", NoteCategoryFinding, "")
	if err != nil {
		t.Fatalf("Search finding: %v", err)
	}
	if len(catRes.Notes) != 1 || len(catRes.Artifacts) != 0 {
		t.Fatalf("expected 1 finding note and 0 artifacts, got %+v", catRes)
	}

	// Category filter also matches artifact kind ("api").
	kindRes, err := mgr.Search(c.ID, "refresh", ArtifactKindAPI, "flows")
	if err != nil {
		t.Fatalf("Search api: %v", err)
	}
	if len(kindRes.Notes) != 0 || len(kindRes.Artifacts) != 1 {
		t.Fatalf("expected 0 notes and 1 api artifact, got %+v", kindRes)
	}
}

func TestJSONContractExactSnakeCaseKeys(t *testing.T) {
	mgr, err := NewManager(filepath.Join(t.TempDir(), "notes"))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	c, err := mgr.UpsertCase(UpsertCaseRequest{
		Name:         "Contract Check",
		PackageName:  "com.example.contract",
		TargetAPK:    "/tmp/app.apk",
		TargetSO:     "lib/arm64-v8a/libcore.so",
		TargetDomain: "api.example.com",
		APKSHA256:    "deadbeef",
		APKSizeBytes: 1024,
		NativeLibs:   []string{"lib/arm64-v8a/libcore.so"},
	})
	if err != nil {
		t.Fatalf("UpsertCase: %v", err)
	}
	_, _ = mgr.UpsertNote(c.ID, UpsertNoteRequest{Title: "N1", Content: "hello"})
	_, _ = mgr.UpsertArtifact(c.ID, UpsertArtifactRequest{Kind: "ioc", Label: "Host", Value: "api.example.com"})
	full, _ := mgr.GetCase(c.ID)

	rawCase, err := json.Marshal(full)
	if err != nil {
		t.Fatalf("marshal Case: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(rawCase, &m); err != nil {
		t.Fatalf("unmarshal Case map: %v", err)
	}
	for _, key := range []string{
		"id", "name", "target_apk", "package_name", "target_so", "target_domain",
		"apk_sha256", "apk_size_bytes", "native_libs", "status", "steps",
		"artifacts", "notes", "created_at", "updated_at",
	} {
		if _, ok := m[key]; !ok {
			t.Errorf("Case JSON missing expected key %q", key)
		}
	}

	rawSummary, err := json.Marshal(mgr.ListCases()[0])
	if err != nil {
		t.Fatalf("marshal CaseSummary: %v", err)
	}
	var sm map[string]any
	_ = json.Unmarshal(rawSummary, &sm)
	for _, key := range []string{
		"id", "name", "package_name", "target_apk", "target_domain", "status",
		"steps_done", "steps_total", "note_count", "artifact_count", "is_active",
		"created_at", "updated_at",
	} {
		if _, ok := sm[key]; !ok {
			t.Errorf("CaseSummary JSON missing expected key %q", key)
		}
	}
}

func TestInspectAPKQuickSyntheticAXMLAndFallbacks(t *testing.T) {
	t.Run("binary AXML UTF-8 manifest and preferred arm64 custom SO", func(t *testing.T) {
		apkPath := filepath.Join(t.TempDir(), "sample_release.apk")
		axml := buildSyntheticAXML("com.novapay.client", true)
		writeSyntheticAPK(t, apkPath, map[string][]byte{
			"AndroidManifest.xml":            axml,
			"classes.dex":                    []byte("dex\n035\x00"),
			"classes2.dex":                   []byte("dex\n035\x00"),
			"lib/armeabi-v7a/libnovasign.so": []byte("\x7fELF"),
			"lib/arm64-v8a/libc++_shared.so": []byte("\x7fELF"),
			"lib/arm64-v8a/libnovasign.so":   []byte("\x7fELF"),
			"assets/config.json":             []byte(`{"env":"prod"}`),
		})

		info, err := InspectAPKQuick(apkPath)
		if err != nil {
			t.Fatalf("InspectAPKQuick: %v", err)
		}
		if !info.HasManifest {
			t.Fatalf("expected HasManifest=true")
		}
		if info.DEXCount != 2 {
			t.Fatalf("DEXCount = %d, want 2", info.DEXCount)
		}
		if info.EntryCount != 7 {
			t.Fatalf("EntryCount = %d, want 7", info.EntryCount)
		}
		if info.PackageName != "com.novapay.client" {
			t.Fatalf("PackageName = %q, want com.novapay.client", info.PackageName)
		}
		if len(info.ABIs) != 2 || info.ABIs[0] != "arm64-v8a" || info.ABIs[1] != "armeabi-v7a" {
			t.Fatalf("unexpected ABIs: %+v", info.ABIs)
		}
		if info.SuggestedSO != "lib/arm64-v8a/libnovasign.so" {
			t.Fatalf("SuggestedSO = %q, want lib/arm64-v8a/libnovasign.so", info.SuggestedSO)
		}

		// Verify SHA-256 matches actual file bytes.
		raw, _ := os.ReadFile(apkPath)
		sum := sha256.Sum256(raw)
		if info.SHA256 != hex.EncodeToString(sum[:]) {
			t.Fatalf("SHA256 mismatch: got %q", info.SHA256)
		}
		if info.FileSize != int64(len(raw)) {
			t.Fatalf("FileSize = %d, want %d", info.FileSize, len(raw))
		}
	})

	t.Run("binary AXML UTF-16LE manifest", func(t *testing.T) {
		apkPath := filepath.Join(t.TempDir(), "app.apk")
		axml := buildSyntheticAXML("org.acme.wallet", false)
		writeSyntheticAPK(t, apkPath, map[string][]byte{
			"AndroidManifest.xml": axml,
			"classes.dex":         []byte("dex"),
		})
		info, err := InspectAPKQuick(apkPath)
		if err != nil {
			t.Fatalf("InspectAPKQuick UTF-16: %v", err)
		}
		if info.PackageName != "org.acme.wallet" {
			t.Fatalf("PackageName = %q, want org.acme.wallet", info.PackageName)
		}
	})

	t.Run("filename heuristic fallback when manifest absent", func(t *testing.T) {
		apkPath := filepath.Join(t.TempDir(), "com.demo.bank-3.4.1.apk")
		writeSyntheticAPK(t, apkPath, map[string][]byte{
			"classes.dex": []byte("dex"),
		})
		info, err := InspectAPKQuick(apkPath)
		if err != nil {
			t.Fatalf("InspectAPKQuick fallback: %v", err)
		}
		if info.HasManifest {
			t.Fatalf("expected HasManifest=false")
		}
		if info.PackageName != "com.demo.bank" {
			t.Fatalf("PackageName = %q, want com.demo.bank", info.PackageName)
		}
		if info.ABIs == nil || info.NativeLibs == nil {
			t.Fatalf("expected non-nil empty slices for ABIs/NativeLibs")
		}
	})

	t.Run("invalid paths return error", func(t *testing.T) {
		if _, err := InspectAPKQuick(""); err == nil {
			t.Fatalf("expected error for empty path")
		}
		if _, err := InspectAPKQuick(t.TempDir()); err == nil {
			t.Fatalf("expected error for directory")
		}
		badZip := filepath.Join(t.TempDir(), "not-a-zip.apk")
		_ = os.WriteFile(badZip, []byte("not a zip"), 0o600)
		if _, err := InspectAPKQuick(badZip); err == nil {
			t.Fatalf("expected error for invalid zip")
		}
	})
}

func TestRankNativeLibsAndSuggestedSOCommercialAPK(t *testing.T) {
	t.Run("commercial APK picks libsgmainso over libEffectsCore and ranks tiers accurately", func(t *testing.T) {
		apkPath := filepath.Join(t.TempDir(), "com.youku.bluray.tv.apk")
		axml := buildSyntheticAXML("com.youku.bluray.tv", true)
		entries := map[string][]byte{
			"AndroidManifest.xml":                axml,
			"classes.dex":                        []byte("dex\n035\x00"),
			"lib/armeabi/libEffectsCore.so":      []byte("\x7fELF"),
			"lib/armeabi/libMNN.so":              []byte("\x7fELF"),
			"lib/armeabi/libffmpeg.so":           []byte("\x7fELF"),
			"lib/armeabi/libc++_shared.so":       []byte("\x7fELF"),
			"lib/armeabi/libcrashsdk.so":         []byte("\x7fELF"),
			"lib/armeabi/libmmkv.so":             []byte("\x7fELF"),
			"lib/armeabi/libquickjs.so":          []byte("\x7fELF"),
			"lib/armeabi/libtbmarsxlog.so":       []byte("\x7fELF"),
			"lib/armeabi/libykplayerserver.so":   []byte("\x7fELF"),
			"lib/armeabi/libcustombiz.so":        []byte("\x7fELF"),
			"lib/armeabi/libtnet-4.0.0.so":       []byte("\x7fELF"),
			"lib/armeabi/libsgavmpso-6.4.39.so":  []byte("\x7fELF"),
			"lib/armeabi/libsgmainso-6.4.193.so": []byte("\x7fELF"),
			"lib/armeabi/libsign_helper.so":      []byte("\x7fELF"),
		}
		writeSyntheticAPK(t, apkPath, entries)

		info, err := InspectAPKQuick(apkPath)
		if err != nil {
			t.Fatalf("InspectAPKQuick: %v", err)
		}
		if info.SuggestedSO != "lib/armeabi/libsgmainso-6.4.193.so" {
			t.Fatalf("SuggestedSO = %q, want lib/armeabi/libsgmainso-6.4.193.so", info.SuggestedSO)
		}

		orig := append([]string(nil), info.NativeLibs...)
		ranked := RankNativeLibs(info.NativeLibs)
		// Verify input slice was not mutated.
		for i := range orig {
			if info.NativeLibs[i] != orig[i] {
				t.Fatalf("RankNativeLibs mutated input slice at %d: %q != %q", i, info.NativeLibs[i], orig[i])
			}
		}

		indexOf := func(target string) int {
			for i, s := range ranked {
				if s == target {
					return i
				}
			}
			return -1
		}

		idxSGMain := indexOf("lib/armeabi/libsgmainso-6.4.193.so")
		idxSGAVMP := indexOf("lib/armeabi/libsgavmpso-6.4.39.so")
		idxSign := indexOf("lib/armeabi/libsign_helper.so")
		idxTnet := indexOf("lib/armeabi/libtnet-4.0.0.so")
		idxCustom := indexOf("lib/armeabi/libcustombiz.so")
		idxEffects := indexOf("lib/armeabi/libEffectsCore.so")
		idxMNN := indexOf("lib/armeabi/libMNN.so")
		idxFFmpeg := indexOf("lib/armeabi/libffmpeg.so")
		idxCpp := indexOf("lib/armeabi/libc++_shared.so")

		if idxSGMain != 0 {
			t.Fatalf("expected libsgmainso ranked #0, got #%d (%v)", idxSGMain, ranked)
		}
		if !(idxSGMain < idxSGAVMP && idxSGAVMP < idxSign && idxSign < idxTnet && idxTnet < idxCustom) {
			t.Fatalf("unexpected high-value tier order: sgmain=%d sgavmp=%d sign=%d tnet=%d custom=%d\nranked=%v",
				idxSGMain, idxSGAVMP, idxSign, idxTnet, idxCustom, ranked)
		}
		for name, idx := range map[string]int{
			"libEffectsCore.so": idxEffects,
			"libMNN.so":         idxMNN,
			"libffmpeg.so":      idxFFmpeg,
			"libc++_shared.so":  idxCpp,
		} {
			if idx <= idxCustom {
				t.Fatalf("expected deprioritized %s (idx=%d) ranked below neutral custom lib (idx=%d)\nranked=%v",
					name, idx, idxCustom, ranked)
			}
		}
	})

	t.Run("ABI tie-break priority and deterministic alphabetical ordering", func(t *testing.T) {
		libs := []string{
			"lib/x86/libsigncore.so",
			"lib/armeabi/libsigncore.so",
			"lib/x86_64/libsigncore.so",
			"lib/armeabi-v7a/libsigncore.so",
			"lib/arm64-v8a/libsigncore.so",
		}
		ranked := RankNativeLibs(libs)
		want := []string{
			"lib/arm64-v8a/libsigncore.so",
			"lib/armeabi-v7a/libsigncore.so",
			"lib/armeabi/libsigncore.so",
			"lib/x86_64/libsigncore.so",
			"lib/x86/libsigncore.so",
		}
		for i := range want {
			if ranked[i] != want[i] {
				t.Fatalf("ABI rank[%d] = %q, want %q (all=%v)", i, ranked[i], want[i], ranked)
			}
		}
		if got := pickSuggestedSO(libs); got != want[0] {
			t.Fatalf("pickSuggestedSO = %q, want %q", got, want[0])
		}

		// Equal-score alphabetical tie-break.
		tied := []string{
			"lib/arm64-v8a/libzeta.so",
			"lib/arm64-v8a/libalpha.so",
			"lib/arm64-v8a/libbeta.so",
		}
		rankedTied := RankNativeLibs(tied)
		if rankedTied[0] != "lib/arm64-v8a/libalpha.so" || rankedTied[1] != "lib/arm64-v8a/libbeta.so" || rankedTied[2] != "lib/arm64-v8a/libzeta.so" {
			t.Fatalf("expected deterministic alphabetical tie-break, got %v", rankedTied)
		}
	})
}

func TestExportMarkdownAndSecretRedactionAndSaveReport(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "notes")
	mgr, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	c, err := mgr.UpsertCase(UpsertCaseRequest{
		Name:         "NovaPay Report",
		Description:  "APK stored at /Users/alice/work/novapay.apk and /home/bob/dump/lib.so",
		TargetAPK:    "/Users/alice/work/novapay.apk",
		PackageName:  "com.novapay.client",
		TargetSO:     "lib/arm64-v8a/libnovasign.so",
		TargetDomain: "api.novapay.dev",
		APKSizeBytes: 2 * 1024 * 1024,
	})
	if err != nil {
		t.Fatalf("UpsertCase: %v", err)
	}
	_, _ = mgr.ToggleStep(c.ID, StepIDDefense, true)

	longSecret := "super_secret_token_987654"
	shortSecret := "short12345"
	fakeJWT := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	fakeOpenAI := "sk-test1234567890abcdef"
	fakeGH := "ghp_1234567890abcdef123456"
	fakePEM := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\n-----END PRIVATE KEY-----"

	_, _ = mgr.UpsertArtifact(c.ID, UpsertArtifactRequest{
		Kind:   ArtifactKindSecret,
		Label:  "Long HMAC Secret",
		Value:  longSecret,
		Module: "re-crypto",
		Pinned: true,
	})
	_, _ = mgr.UpsertArtifact(c.ID, UpsertArtifactRequest{
		Kind:   ArtifactKindSecret,
		Label:  "Short PIN",
		Value:  shortSecret,
		Module: "frida",
		Pinned: false,
	})
	_, _ = mgr.UpsertArtifact(c.ID, UpsertArtifactRequest{
		Kind:   ArtifactKindAPI,
		Label:  "Auth Endpoint",
		Value:  "Authorization: Bearer tok_abcdef1234567890",
		Module: "flows",
		Note:   "Saw from /Users/alice/captures/flow1.json",
		Pinned: true,
	})
	_, _ = mgr.UpsertNote(c.ID, UpsertNoteRequest{
		Title:    "Captured Credentials",
		Category: NoteCategoryFinding,
		Module:   "flows",
		Tags:     []string{"auth", "leak"},
		Content: fmt.Sprintf(
			"JWT: %s\nOpenAI: %s\nGitHub: %s\nPath: /home/bob/keys/id.pem\n%s",
			fakeJWT, fakeOpenAI, fakeGH, fakePEM,
		),
		Pinned: true,
	})

	// Unredacted report retains raw values.
	rawMD, err := mgr.ExportMarkdown(c.ID, ExportOptions{RedactSecrets: false})
	if err != nil {
		t.Fatalf("ExportMarkdown unredacted: %v", err)
	}
	for _, want := range []string{
		"# NovaPay Report",
		"- [x] **Step 1",
		"- [ ] **Step 2",
		longSecret,
		shortSecret,
		fakeJWT,
		fakeOpenAI,
		fakeGH,
		"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj",
		"/Users/alice/work/novapay.apk",
	} {
		if !strings.Contains(rawMD, want) {
			t.Errorf("unredacted markdown missing %q", want)
		}
	}

	// Redacted report masks every sensitive class properly.
	redactedMD, err := mgr.ExportMarkdown(c.ID, ExportOptions{RedactSecrets: true})
	if err != nil {
		t.Fatalf("ExportMarkdown redacted: %v", err)
	}
	for _, forbidden := range []string{
		longSecret,
		shortSecret,
		"tok_abcdef1234567890",
		fakeJWT,
		fakeOpenAI,
		fakeGH,
		"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj",
		"/Users/alice/",
		"/home/bob/",
	} {
		if strings.Contains(redactedMD, forbidden) {
			t.Errorf("redacted markdown leaked forbidden value %q\n---\n%s", forbidden, redactedMD)
		}
	}
	for _, expected := range []string{
		"supe***7654",
		"[REDACTED]",
		"Bearer [REDACTED]",
		"[REDACTED_JWT]",
		"[REDACTED_KEY]",
		"[REDACTED_PRIVATE_KEY]",
		"~/work/novapay.apk",
		"~/dump/lib.so",
		"~/captures/flow1.json",
		"~/keys/id.pem",
	} {
		if !strings.Contains(redactedMD, expected) {
			t.Errorf("redacted markdown missing expected marker %q\n---\n%s", expected, redactedMD)
		}
	}

	// SaveReportToFile default path resolves under sibling reports/ directory with 0600 perms.
	savedPath, err := mgr.SaveReportToFile(c.ID, ExportOptions{RedactSecrets: true}, "")
	if err != nil {
		t.Fatalf("SaveReportToFile default: %v", err)
	}
	wantDir := filepath.Join(filepath.Dir(dir), "reports")
	if filepath.Dir(savedPath) != wantDir || !strings.HasSuffix(savedPath, "novapay-report.md") {
		t.Fatalf("unexpected default savedPath: %q (want under %q)", savedPath, wantDir)
	}
	info, err := os.Stat(savedPath)
	if err != nil {
		t.Fatalf("stat saved report: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("saved report mode = %o, want 0600", info.Mode().Perm())
	}
	data, _ := os.ReadFile(savedPath)
	if string(data) != redactedMD {
		t.Fatalf("saved report content mismatch")
	}

	// Path safety validation rejects traversal, system paths, /private/etc & symlinked parents.
	if _, err := mgr.SaveReportToFile(c.ID, ExportOptions{}, "../escape.md"); err == nil {
		t.Fatalf("expected error for path traversal")
	}
	if _, err := mgr.SaveReportToFile(c.ID, ExportOptions{}, "/etc/evil-report.md"); err == nil {
		t.Fatalf("expected error for /etc path")
	}
	if _, err := mgr.SaveReportToFile(c.ID, ExportOptions{}, "/private/etc/evil-report.md"); err == nil {
		t.Fatalf("expected error for /private/etc path")
	}
	if _, err := mgr.SaveReportToFile(c.ID, ExportOptions{}, t.TempDir()); err == nil {
		t.Fatalf("expected error for existing directory path")
	}
	symlinkDir := filepath.Join(t.TempDir(), "etc-link")
	if err := os.Symlink("/etc", symlinkDir); err == nil {
		if _, err := mgr.SaveReportToFile(c.ID, ExportOptions{}, filepath.Join(symlinkDir, "nested", "evil.md")); err == nil {
			t.Fatalf("expected error for symlinked /etc parent directory")
		}
	}
}

func TestSecurityRegressionAXMLBombAndJWTDashAndMarkdownEscaping(t *testing.T) {
	// 1. Crafted AXML string-pool amplification bomb: 50,000 entries all pointing
	// to a single 4 KiB UTF-16LE string at offset 0. Lazy decoding resolves quickly
	// without allocating hundreds of megabytes and never panics on malformed inputs.
	const bombStrings = 50000
	bigPayload := strings.Repeat("A", 2048)
	var strData bytes.Buffer
	u16Big := utf16.Encode([]rune(bigPayload))
	_ = binary.Write(&strData, binary.LittleEndian, uint16(len(u16Big)))
	for _, cu := range u16Big {
		_ = binary.Write(&strData, binary.LittleEndian, cu)
	}
	_ = binary.Write(&strData, binary.LittleEndian, uint16(0))
	for strData.Len()%4 != 0 {
		strData.WriteByte(0)
	}

	stringsStart := uint32(28 + 4*bombStrings)
	spSize := stringsStart + uint32(strData.Len())
	var bomb bytes.Buffer
	_ = binary.Write(&bomb, binary.LittleEndian, uint16(axmlResXMLType))
	_ = binary.Write(&bomb, binary.LittleEndian, uint16(8))
	_ = binary.Write(&bomb, binary.LittleEndian, uint32(8+spSize))
	_ = binary.Write(&bomb, binary.LittleEndian, uint16(axmlResStringPoolType))
	_ = binary.Write(&bomb, binary.LittleEndian, uint16(28))
	_ = binary.Write(&bomb, binary.LittleEndian, spSize)
	_ = binary.Write(&bomb, binary.LittleEndian, uint32(bombStrings))
	_ = binary.Write(&bomb, binary.LittleEndian, uint32(0))
	_ = binary.Write(&bomb, binary.LittleEndian, uint32(0)) // UTF-16LE
	_ = binary.Write(&bomb, binary.LittleEndian, stringsStart)
	_ = binary.Write(&bomb, binary.LittleEndian, uint32(0))
	for i := 0; i < bombStrings; i++ {
		_ = binary.Write(&bomb, binary.LittleEndian, uint32(0)) // all point to offset 0!
	}
	bomb.Write(strData.Bytes())

	if got := parsePackageFromAXML(bomb.Bytes()); got != "" {
		t.Fatalf("expected empty package from bomb AXML, got %q", got)
	}

	// Malformed/overflow chunk sizes must safely return "" without panicking.
	malformedSamples := [][]byte{
		{0x03, 0x00, 0x08, 0x00, 0x10, 0x00, 0x00, 0x00, 0x01, 0x00, 0x1c, 0x00, 0xff, 0xff, 0xff, 0xff},
		{0x03, 0x00, 0x08, 0x00, 0x20, 0x00, 0x00, 0x00, 0x02, 0x01, 0x10, 0x00, 0x18, 0x00, 0x00, 0x00},
		{0x03, 0x00, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00},
	}
	for i, sample := range malformedSamples {
		if got := parsePackageFromAXML(sample); got != "" {
			t.Fatalf("malformed sample %d returned %q", i, got)
		}
	}

	// 2. Trailing '-' JWT redaction + Markdown cell escaping for '|', '\n', and bare '\r'.
	dashJWT := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.abc1234567-"
	c := &Case{
		ID:        "case-sec-test",
		Name:      "Sec|Test",
		Status:    CaseStatusActive,
		Steps:     DefaultAPKSteps(),
		CreatedAt: "2026-11-28T00:00:00Z",
		UpdatedAt: "2026-11-28T00:00:00Z",
		Artifacts: []Artifact{
			{
				ID:     "art-1",
				Kind:   ArtifactKindAPI,
				Label:  "Header|Row",
				Value:  "token=" + dashJWT + " line1\rline2\npipe|end",
				Module: "flows",
				Note:   "cell|with\rbreaks\nhere",
				Pinned: true,
			},
		},
		Notes: []NoteEntry{
			{
				ID:       "note-1",
				Title:    "Dash JWT",
				Category: NoteCategoryFinding,
				Content:  `Caught "` + dashJWT + `" in response`,
			},
		},
	}

	md := ExportMarkdown(c, ExportOptions{RedactSecrets: true})
	if strings.Contains(md, dashJWT) || strings.Contains(md, "abc1234567-") {
		t.Fatalf("dash-terminated JWT leaked in redacted markdown:\n%s", md)
	}
	if !strings.Contains(md, "[REDACTED_JWT]") {
		t.Fatalf("expected [REDACTED_JWT] placeholder in markdown:\n%s", md)
	}
	if !strings.Contains(md, `Header\|Row`) {
		t.Fatalf("expected escaped pipe in artifact label:\n%s", md)
	}
	if !strings.Contains(md, `cell\|with breaks here`) {
		t.Fatalf("expected escaped pipe and CR/LF replacement in artifact note:\n%s", md)
	}
	if strings.Contains(md, "\r") {
		t.Fatalf("bare CR leaked into markdown output")
	}
}

func TestConcurrentAccessSafety(t *testing.T) {
	mgr, err := NewManager(filepath.Join(t.TempDir(), "notes"))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	c, err := mgr.UpsertCase(UpsertCaseRequest{Name: "Concurrent Case"})
	if err != nil {
		t.Fatalf("UpsertCase: %v", err)
	}

	const workers = 8
	const iters = 15
	var wg sync.WaitGroup
	errCh := make(chan error, workers*iters*4)

	for w := 0; w < workers; w++ {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				if _, err := mgr.UpsertNote(c.ID, UpsertNoteRequest{
					Title:    fmt.Sprintf("W%d-N%d", w, i),
					Category: NoteCategoryObservation,
					Module:   "frida",
					Content:  "concurrent note body",
				}); err != nil {
					errCh <- err
				}
				if _, err := mgr.UpsertArtifact(c.ID, UpsertArtifactRequest{
					Kind:   ArtifactKindAddress,
					Label:  fmt.Sprintf("addr-%d-%d", w, i),
					Value:  fmt.Sprintf("0x%x", w*1000+i),
					Module: "re-static",
				}); err != nil {
					errCh <- err
				}
				if _, err := mgr.ToggleStep(c.ID, StepIDStatic, i%2 == 0); err != nil {
					errCh <- err
				}
				_ = mgr.ListCases()
				if _, err := mgr.Search(c.ID, "concurrent", "", ""); err != nil {
					errCh <- err
				}
				if _, err := mgr.ExportMarkdown(c.ID, ExportOptions{RedactSecrets: true}); err != nil {
					errCh <- err
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent error: %v", err)
	}

	got, err := mgr.GetCase(c.ID)
	if err != nil {
		t.Fatalf("GetCase after concurrency: %v", err)
	}
	if len(got.Notes) != workers*iters || len(got.Artifacts) != workers*iters {
		t.Fatalf("expected %d notes and %d artifacts, got %d / %d", workers*iters, workers*iters, len(got.Notes), len(got.Artifacts))
	}
}

func writeSyntheticAPK(t *testing.T, dst string, entries map[string][]byte) {
	t.Helper()
	f, err := os.Create(dst)
	if err != nil {
		t.Fatalf("create synthetic apk: %v", err)
	}
	zw := zip.NewWriter(f)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %q: %v", name, err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatalf("zip write %q: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("file close: %v", err)
	}
}

// buildSyntheticAXML builds a minimal valid Android Binary XML (AXML) buffer
// containing a string pool and a <manifest package="..."> start element.
func buildSyntheticAXML(pkg string, useUTF8 bool) []byte {
	poolStrings := []string{"manifest", "package", pkg}

	var strData bytes.Buffer
	offsets := make([]uint32, len(poolStrings))
	for i, s := range poolStrings {
		offsets[i] = uint32(strData.Len())
		if useUTF8 {
			u16Len := len(utf16.Encode([]rune(s)))
			strData.WriteByte(byte(u16Len))
			strData.WriteByte(byte(len(s)))
			strData.WriteString(s)
			strData.WriteByte(0)
		} else {
			u16 := utf16.Encode([]rune(s))
			_ = binary.Write(&strData, binary.LittleEndian, uint16(len(u16)))
			for _, cu := range u16 {
				_ = binary.Write(&strData, binary.LittleEndian, cu)
			}
			_ = binary.Write(&strData, binary.LittleEndian, uint16(0))
		}
	}
	for strData.Len()%4 != 0 {
		strData.WriteByte(0)
	}

	// String pool chunk: 28-byte header + 4*N offsets + string data.
	stringsStart := uint32(28 + 4*len(poolStrings))
	spSize := stringsStart + uint32(strData.Len())
	var sp bytes.Buffer
	_ = binary.Write(&sp, binary.LittleEndian, uint16(axmlResStringPoolType))
	_ = binary.Write(&sp, binary.LittleEndian, uint16(28))
	_ = binary.Write(&sp, binary.LittleEndian, spSize)
	_ = binary.Write(&sp, binary.LittleEndian, uint32(len(poolStrings)))
	_ = binary.Write(&sp, binary.LittleEndian, uint32(0)) // styleCount
	var flags uint32
	if useUTF8 {
		flags = axmlStringPoolUTF8
	}
	_ = binary.Write(&sp, binary.LittleEndian, flags)
	_ = binary.Write(&sp, binary.LittleEndian, stringsStart)
	_ = binary.Write(&sp, binary.LittleEndian, uint32(0)) // stylesStart
	for _, off := range offsets {
		_ = binary.Write(&sp, binary.LittleEndian, off)
	}
	sp.Write(strData.Bytes())

	// Start element chunk: 16-byte header + 20-byte attrExt + 1*20-byte attribute = 56 bytes.
	var elem bytes.Buffer
	_ = binary.Write(&elem, binary.LittleEndian, uint16(axmlResXMLStartElem))
	_ = binary.Write(&elem, binary.LittleEndian, uint16(16))
	_ = binary.Write(&elem, binary.LittleEndian, uint32(56))
	_ = binary.Write(&elem, binary.LittleEndian, uint32(1))  // lineNumber
	_ = binary.Write(&elem, binary.LittleEndian, int32(-1))  // comment
	_ = binary.Write(&elem, binary.LittleEndian, int32(-1))  // ns
	_ = binary.Write(&elem, binary.LittleEndian, int32(0))   // name ("manifest")
	_ = binary.Write(&elem, binary.LittleEndian, uint16(20)) // attributeStart
	_ = binary.Write(&elem, binary.LittleEndian, uint16(20)) // attributeSize
	_ = binary.Write(&elem, binary.LittleEndian, uint16(1))  // attributeCount
	_ = binary.Write(&elem, binary.LittleEndian, uint16(0))  // idIndex
	_ = binary.Write(&elem, binary.LittleEndian, uint16(0))  // classIndex
	_ = binary.Write(&elem, binary.LittleEndian, uint16(0))  // styleIndex
	// Attribute 0: package="<pkg>"
	_ = binary.Write(&elem, binary.LittleEndian, int32(-1)) // ns
	_ = binary.Write(&elem, binary.LittleEndian, int32(1))  // name ("package")
	_ = binary.Write(&elem, binary.LittleEndian, int32(2))  // rawValue (pkg)
	_ = binary.Write(&elem, binary.LittleEndian, uint16(8)) // typedValue.size
	elem.WriteByte(0)                                       // res0
	elem.WriteByte(axmlTypeString)                          // dataType
	_ = binary.Write(&elem, binary.LittleEndian, int32(2))  // data

	totalSize := uint32(8 + sp.Len() + elem.Len())
	var doc bytes.Buffer
	_ = binary.Write(&doc, binary.LittleEndian, uint16(axmlResXMLType))
	_ = binary.Write(&doc, binary.LittleEndian, uint16(8))
	_ = binary.Write(&doc, binary.LittleEndian, totalSize)
	doc.Write(sp.Bytes())
	doc.Write(elem.Bytes())
	return doc.Bytes()
}

func TestInspectAPKQuick_SkipsZIPDisguisedSOContainers(t *testing.T) {
	dir := t.TempDir()
	apkPath := filepath.Join(dir, "securityguard.apk")

	zipMagic := []byte{'P', 'K', 0x03, 0x04, 0x14, 0x00, 0x00, 0x00}
	elfMagic := []byte{0x7f, 'E', 'L', 'F', 0x01, 0x01, 0x01, 0x00}

	writeSyntheticAPK(t, apkPath, map[string][]byte{
		"AndroidManifest.xml":                      buildSyntheticAXML("com.youku.bluray.tv", true),
		"classes.dex":                              []byte("dex\n035\x00"),
		"lib/armeabi/libEffectsCore.so":            elfMagic,
		"lib/armeabi/libsgmain.so":                 zipMagic,
		"lib/armeabi/libsgmainso-6.4.193.so":       elfMagic,
		"lib/armeabi/libsgavmp.so":                 zipMagic,
		"lib/armeabi/libsgavmpso-6.4.39.so":        elfMagic,
		"lib/armeabi/libsgsecuritybody.so":         zipMagic,
		"lib/armeabi/libsgsecuritybodyso-6.4.112.so": elfMagic,
	})

	info, err := InspectAPKQuick(apkPath)
	if err != nil {
		t.Fatalf("InspectAPKQuick: %v", err)
	}
	if info.SuggestedSO != "lib/armeabi/libsgmainso-6.4.193.so" {
		t.Fatalf("SuggestedSO = %q, want %q", info.SuggestedSO, "lib/armeabi/libsgmainso-6.4.193.so")
	}

	filtered := FilterAPKELFLibs(apkPath, info.NativeLibs)
	for _, lib := range filtered {
		if strings.HasSuffix(lib, "/libsgmain.so") || strings.HasSuffix(lib, "/libsgavmp.so") || strings.HasSuffix(lib, "/libsgsecuritybody.so") {
			t.Fatalf("FilterAPKELFLibs failed to exclude ZIP-disguised container %q: %v", lib, filtered)
		}
	}
	ranked := RankNativeLibs(filtered)
	if len(ranked) < 3 || ranked[0] != "lib/armeabi/libsgmainso-6.4.193.so" {
		t.Fatalf("unexpected ranked ELF candidates: %v", ranked)
	}
}

func TestLegacyCasesReloadBackwardCompatibleWorkspaceDefaults(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "notes")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir notes: %v", err)
	}

	// Legacy store.json written before workspace_dir / scoped_domains / gateway_route_ids existed.
	legacyJSON := `{
  "version": 1,
  "active_case_id": "case-legacy-01",
  "cases": [
    {
      "id": "case-legacy-01",
      "name": "Legacy APK Audit",
      "package_name": "com.legacy.app",
      "target_domain": "api.legacy.dev",
      "status": "active",
      "steps": [],
      "artifacts": [],
      "notes": [],
      "created_at": "2026-01-01T00:00:00Z",
      "updated_at": "2026-01-01T00:00:00Z"
    }
  ]
}`
	if err := os.WriteFile(filepath.Join(dir, "store.json"), []byte(legacyJSON), 0o600); err != nil {
		t.Fatalf("write legacy store.json: %v", err)
	}

	mgr, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager legacy reload: %v", err)
	}
	got, err := mgr.GetCase("case-legacy-01")
	if err != nil {
		t.Fatalf("GetCase legacy: %v", err)
	}
	if got.WorkspaceDir != "" || len(got.ScopedDomains) != 0 || len(got.GatewayRouteIDs) != 0 {
		t.Fatalf("expected empty workspace fields on legacy case, got dir=%q domains=%v routes=%v",
			got.WorkspaceDir, got.ScopedDomains, got.GatewayRouteIDs)
	}

	// Empty workspace_dir resolves cleanly to default <capDir>/workspaces/<safeCaseID>.
	capDir := filepath.Dir(dir)
	resolved, err := workspace.ResolveDir(capDir, got.ID, got.WorkspaceDir)
	if err != nil {
		t.Fatalf("ResolveDir legacy: %v", err)
	}
	wantDir := filepath.Join(capDir, "workspaces", "case-legacy-01")
	if resolved != wantDir {
		t.Fatalf("ResolveDir legacy = %q, want %q", resolved, wantDir)
	}

	// Empty optional fields must remain omitted from JSON.
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal legacy case: %v", err)
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	for _, omitemptyKey := range []string{"workspace_dir", "scoped_domains", "gateway_route_ids"} {
		if _, exists := m[omitemptyKey]; exists {
			t.Errorf("expected empty %q to be omitted from JSON", omitemptyKey)
		}
	}
}

func TestCaseWorkspaceMutatorsPersistenceAndDeepCopy(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "notes")
	mgr, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	created, err := mgr.UpsertCase(UpsertCaseRequest{
		Name:         "NovaPay Workspace",
		PackageName:  "com.novapay.client",
		TargetDomain: "api.novapay.dev",
	})
	if err != nil {
		t.Fatalf("UpsertCase: %v", err)
	}
	_, _ = mgr.UpsertNote(created.ID, UpsertNoteRequest{Title: "Keep Me", Content: "preserved"})
	_, _ = mgr.UpsertArtifact(created.ID, UpsertArtifactRequest{Kind: ArtifactKindAPI, Label: "Sign", Value: "/v1/sign"})

	// UpdateCaseWorkspace rejects dangerous system directories without mutating state.
	if _, err := mgr.UpdateCaseWorkspace(created.ID, "/etc", []string{"api.novapay.dev"}); err == nil {
		t.Fatalf("expected error for /etc workspace_dir")
	}

	customDir := filepath.Join(t.TempDir(), "novapay-local")
	updated, err := mgr.UpdateCaseWorkspace(created.ID, customDir, []string{
		"HTTPS://API.NovaPay.dev:443/v1",
		"api.novapay.dev",
		"*.gateway.novapay.dev",
		"   ",
		"invalid domain with spaces",
	})
	if err != nil {
		t.Fatalf("UpdateCaseWorkspace: %v", err)
	}
	if updated.WorkspaceDir != filepath.Clean(customDir) {
		t.Fatalf("WorkspaceDir = %q, want %q", updated.WorkspaceDir, filepath.Clean(customDir))
	}
	wantDomains := []string{"api.novapay.dev", "gateway.novapay.dev"}
	if !reflect.DeepEqual(updated.ScopedDomains, wantDomains) {
		t.Fatalf("ScopedDomains = %v, want %v", updated.ScopedDomains, wantDomains)
	}
	if len(updated.Notes) != 1 || len(updated.Artifacts) != 1 || updated.CreatedAt != created.CreatedAt {
		t.Fatalf("UpdateCaseWorkspace failed to preserve existing case data: %+v", updated)
	}

	// AddCaseScopedDomains is idempotent and skips invalid/empty strings.
	merged, err := mgr.AddCaseScopedDomains(created.ID, "", "https://", "API.NOVAPAY.DEV", "https://ups.novapay.dev:8443/sign")
	if err != nil {
		t.Fatalf("AddCaseScopedDomains: %v", err)
	}
	wantMerged := []string{"api.novapay.dev", "gateway.novapay.dev", "ups.novapay.dev"}
	if !reflect.DeepEqual(merged.ScopedDomains, wantMerged) {
		t.Fatalf("ScopedDomains after add = %v, want %v", merged.ScopedDomains, wantMerged)
	}

	// LinkCaseGatewayRoute is idempotent and rejects empty route IDs.
	if _, err := mgr.LinkCaseGatewayRoute(created.ID, "   "); err == nil {
		t.Fatalf("expected error for empty routeID")
	}
	linked1, err := mgr.LinkCaseGatewayRoute(created.ID, "novapay-sign")
	if err != nil {
		t.Fatalf("LinkCaseGatewayRoute 1: %v", err)
	}
	linked2, err := mgr.LinkCaseGatewayRoute(created.ID, "novapay-sign")
	if err != nil {
		t.Fatalf("LinkCaseGatewayRoute duplicate: %v", err)
	}
	linked3, err := mgr.LinkCaseGatewayRoute(created.ID, "novapay-token")
	if err != nil {
		t.Fatalf("LinkCaseGatewayRoute 2: %v", err)
	}
	if len(linked1.GatewayRouteIDs) != 1 || len(linked2.GatewayRouteIDs) != 1 ||
		!reflect.DeepEqual(linked3.GatewayRouteIDs, []string{"novapay-sign", "novapay-token"}) {
		t.Fatalf("unexpected GatewayRouteIDs: %v", linked3.GatewayRouteIDs)
	}

	// UpsertCase metadata update without workspace fields preserves workspace binding, domains, and routes.
	metaUpdated, err := mgr.UpsertCase(UpsertCaseRequest{
		ID:          created.ID,
		Name:        "NovaPay Workspace v2",
		PackageName: created.PackageName,
	})
	if err != nil {
		t.Fatalf("UpsertCase metadata update: %v", err)
	}
	if metaUpdated.WorkspaceDir != filepath.Clean(customDir) ||
		!reflect.DeepEqual(metaUpdated.ScopedDomains, wantMerged) ||
		!reflect.DeepEqual(metaUpdated.GatewayRouteIDs, []string{"novapay-sign", "novapay-token"}) {
		t.Fatalf("UpsertCase clobbered workspace fields: %+v", metaUpdated)
	}

	// Deep-copy isolation for ScopedDomains and GatewayRouteIDs.
	metaUpdated.ScopedDomains[0] = "MUTATED.EXAMPLE"
	metaUpdated.GatewayRouteIDs[0] = "MUTATED-ROUTE"
	fresh, err := mgr.GetCase(created.ID)
	if err != nil {
		t.Fatalf("GetCase fresh: %v", err)
	}
	if fresh.ScopedDomains[0] != "api.novapay.dev" || fresh.GatewayRouteIDs[0] != "novapay-sign" {
		t.Fatalf("deep copy broken for workspace slices: domains=%v routes=%v", fresh.ScopedDomains, fresh.GatewayRouteIDs)
	}

	// Reload from disk verifies atomic persistence.
	reloaded, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager reload: %v", err)
	}
	gotReload, err := reloaded.GetCase(created.ID)
	if err != nil {
		t.Fatalf("GetCase after reload: %v", err)
	}
	if gotReload.WorkspaceDir != filepath.Clean(customDir) ||
		!reflect.DeepEqual(gotReload.ScopedDomains, wantMerged) ||
		!reflect.DeepEqual(gotReload.GatewayRouteIDs, []string{"novapay-sign", "novapay-token"}) {
		t.Fatalf("reloaded workspace fields mismatch: %+v", gotReload)
	}

	// UpdateCaseWorkspace with nil scopedDomains preserves existing domains; empty workspaceDir resets to default.
	resetDir, err := reloaded.UpdateCaseWorkspace(created.ID, "", nil)
	if err != nil {
		t.Fatalf("UpdateCaseWorkspace reset dir: %v", err)
	}
	if resetDir.WorkspaceDir != "" || !reflect.DeepEqual(resetDir.ScopedDomains, wantMerged) {
		t.Fatalf("expected cleared WorkspaceDir and preserved ScopedDomains, got dir=%q domains=%v",
			resetDir.WorkspaceDir, resetDir.ScopedDomains)
	}

	// Passing non-nil empty slice clears ScopedDomains.
	clearedDomains, err := reloaded.UpdateCaseWorkspace(created.ID, "", []string{})
	if err != nil {
		t.Fatalf("UpdateCaseWorkspace clear domains: %v", err)
	}
	if len(clearedDomains.ScopedDomains) != 0 {
		t.Fatalf("expected cleared ScopedDomains, got %v", clearedDomains.ScopedDomains)
	}
}

func TestCaseWorkspaceConcurrentMutators(t *testing.T) {
	mgr, err := NewManager(filepath.Join(t.TempDir(), "notes"))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	c, err := mgr.UpsertCase(UpsertCaseRequest{Name: "Concurrent Workspace"})
	if err != nil {
		t.Fatalf("UpsertCase: %v", err)
	}
	wsBase := t.TempDir()

	const workers = 6
	const iters = 10
	var wg sync.WaitGroup
	errCh := make(chan error, workers*iters*3)

	for w := 0; w < workers; w++ {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				if _, err := mgr.AddCaseScopedDomains(c.ID, fmt.Sprintf("https://w%d-%d.example.com:443/v1", w, i)); err != nil {
					errCh <- err
				}
				if _, err := mgr.LinkCaseGatewayRoute(c.ID, fmt.Sprintf("route-%d-%d", w, i)); err != nil {
					errCh <- err
				}
				if i%3 == 0 {
					if _, err := mgr.UpdateCaseWorkspace(c.ID, filepath.Join(wsBase, fmt.Sprintf("ws-%d", w)), nil); err != nil {
						errCh <- err
					}
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent workspace mutator error: %v", err)
	}

	got, err := mgr.GetCase(c.ID)
	if err != nil {
		t.Fatalf("GetCase after concurrency: %v", err)
	}
	if len(got.ScopedDomains) != workers*iters || len(got.GatewayRouteIDs) != workers*iters {
		t.Fatalf("expected %d domains & routes, got %d / %d", workers*iters, len(got.ScopedDomains), len(got.GatewayRouteIDs))
	}
}
