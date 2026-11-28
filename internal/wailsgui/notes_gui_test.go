package wailsgui

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/overkazaf/cap/internal/notes"
)

func newTestNotesApp(t *testing.T) *App {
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

func writeTestAPK(t *testing.T, dir, fileName, pkgName string, libs []string) string {
	t.Helper()
	apkPath := filepath.Join(dir, fileName)
	f, err := os.Create(apkPath)
	if err != nil {
		t.Fatalf("create apk: %v", err)
	}
	zw := zip.NewWriter(f)
	addEntry := func(name, content string) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	addEntry("AndroidManifest.xml", `<manifest package="`+pkgName+`"><application/></manifest>`)
	addEntry("classes.dex", "dex\n035\x00stub")
	addEntry("classes2.dex", "dex\n035\x00stub2")
	for _, lib := range libs {
		addEntry(lib, "\x7fELFstub")
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("file close: %v", err)
	}
	return apkPath
}

func TestNewAppInitializesNotesManager(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	app := NewApp(nil)
	defer app.Shutdown(context.Background())

	if app.notesMgr == nil {
		t.Fatalf("NewApp must initialize notesMgr")
	}
	if got := app.ListRECases(); len(got) != 0 {
		t.Fatalf("expected empty initial cases, got %d", len(got))
	}
	if got := app.GetActiveRECase(); got != nil {
		t.Fatalf("expected nil active case initially, got %+v", got)
	}
}

func TestNotesGUIBindingsLifecycleHermetic(t *testing.T) {
	app := newTestNotesApp(t)
	defer app.Shutdown(context.Background())

	// 1. InspectAPKForCase on synthetic APK
	apkPath := writeTestAPK(t, t.TempDir(), "demo.apk", "com.demo.secureapp", []string{
		"lib/arm64-v8a/libc++_shared.so",
		"lib/arm64-v8a/libsigncore.so",
		"lib/armeabi-v7a/libsigncore.so",
	})
	info, err := app.InspectAPKForCase(apkPath)
	if err != nil {
		t.Fatalf("InspectAPKForCase: %v", err)
	}
	if info.PackageName != "com.demo.secureapp" || info.DEXCount != 2 || info.SuggestedSO != "lib/arm64-v8a/libsigncore.so" {
		t.Fatalf("unexpected APKQuickInfo: %+v", info)
	}

	// 2. UpsertRECase (create + update) & ListRECases / GetRECase / GetActiveRECase / SetActiveRECase
	c1, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:         "Demo Sign RE",
		Description:  "Analyze sign_v2 in libsigncore.so",
		TargetAPK:    apkPath,
		PackageName:  info.PackageName,
		TargetSO:     info.SuggestedSO,
		TargetDomain: "api.demo.test",
		APKSHA256:    info.SHA256,
		APKSizeBytes: info.FileSize,
		NativeLibs:   info.NativeLibs,
	})
	if err != nil {
		t.Fatalf("UpsertRECase create c1: %v", err)
	}
	if c1.ID == "" || len(c1.Steps) != 6 {
		t.Fatalf("unexpected created case: %+v", c1)
	}

	c2, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "Second Target",
		PackageName: "com.second.app",
	})
	if err != nil {
		t.Fatalf("UpsertRECase create c2: %v", err)
	}

	if err := app.SetActiveRECase(c2.ID); err != nil {
		t.Fatalf("SetActiveRECase(c2): %v", err)
	}
	if active := app.GetActiveRECase(); active == nil || active.ID != c2.ID {
		t.Fatalf("expected active case c2 (%s), got %+v", c2.ID, active)
	}
	if err := app.SetActiveRECase(c1.ID); err != nil {
		t.Fatalf("SetActiveRECase(c1): %v", err)
	}

	fetched, err := app.GetRECase(c1.ID)
	if err != nil || fetched.Name != "Demo Sign RE" {
		t.Fatalf("GetRECase(c1): err=%v case=%+v", err, fetched)
	}

	list := app.ListRECases()
	if len(list) != 2 {
		t.Fatalf("ListRECases len = %d, want 2", len(list))
	}

	// 3. ToggleRECaseStep
	stepped, err := app.ToggleRECaseStep(c1.ID, notes.StepIDDefense, true)
	if err != nil {
		t.Fatalf("ToggleRECaseStep: %v", err)
	}
	if !stepped.Steps[0].Done || stepped.Steps[0].CompletedAt == "" {
		t.Fatalf("expected step-1-defense done, got %+v", stepped.Steps[0])
	}

	// 4. UpsertRENote / DeleteRENote
	note1, err := app.UpsertRENote(c1.ID, notes.UpsertNoteRequest{
		Title:    "Found JNI_OnLoad offset",
		Category: notes.NoteCategoryFinding,
		Module:   "re-static",
		Tags:     []string{"jni", "sign"},
		Content:  "Token Bearer supersecret-token-123456 at /Users/alice/work/demo.apk",
		Pinned:   true,
	})
	if err != nil {
		t.Fatalf("UpsertRENote create: %v", err)
	}
	note2, err := app.UpsertRENote(c1.ID, notes.UpsertNoteRequest{
		Title:    "Temp hypothesis",
		Category: notes.NoteCategoryHypothesis,
		Module:   "frida",
		Content:  "Might use HMAC-SHA256",
	})
	if err != nil {
		t.Fatalf("UpsertRENote create 2: %v", err)
	}

	// 5. UpsertREArtifact / DeleteREArtifact
	art1, err := app.UpsertREArtifact(c1.ID, notes.UpsertArtifactRequest{
		Kind:   notes.ArtifactKindSecret,
		Label:  "API Signing Secret",
		Value:  "my-very-secret-key-9876543210",
		Module: "re-crypto",
		Note:   "Recovered via DFA",
		Pinned: true,
	})
	if err != nil {
		t.Fatalf("UpsertREArtifact create: %v", err)
	}
	art2, err := app.UpsertREArtifact(c1.ID, notes.UpsertArtifactRequest{
		Kind:   notes.ArtifactKindAPI,
		Label:  "POST /v2/sign",
		Value:  "https://api.demo.test/v2/sign",
		Module: "flows",
		Pinned: false,
	})
	if err != nil {
		t.Fatalf("UpsertREArtifact create 2: %v", err)
	}

	// 6. SearchRENotes
	sr, err := app.SearchRENotes(c1.ID, "jni", "", "re-static")
	if err != nil {
		t.Fatalf("SearchRENotes: %v", err)
	}
	if len(sr.Notes) != 1 || sr.Notes[0].ID != note1.ID {
		t.Fatalf("expected 1 matching note, got %+v", sr.Notes)
	}

	// 7. ExportRECaseMarkdown (redacted vs raw)
	mdRedacted, err := app.ExportRECaseMarkdown(c1.ID, true)
	if err != nil {
		t.Fatalf("ExportRECaseMarkdown(redact=true): %v", err)
	}
	if strings.Contains(mdRedacted, "supersecret-token-123456") ||
		strings.Contains(mdRedacted, "my-very-secret-key-9876543210") ||
		strings.Contains(mdRedacted, "/Users/alice/") {
		t.Fatalf("redacted markdown leaked sensitive data:\n%s", mdRedacted)
	}
	if !strings.Contains(mdRedacted, "Demo Sign RE") {
		t.Fatalf("redacted markdown missing case title:\n%s", mdRedacted)
	}

	mdRaw, err := app.ExportRECaseMarkdown(c1.ID, false)
	if err != nil {
		t.Fatalf("ExportRECaseMarkdown(redact=false): %v", err)
	}
	if !strings.Contains(mdRaw, "my-very-secret-key-9876543210") {
		t.Fatalf("raw markdown missing expected secret artifact")
	}

	// 8. SaveRECaseReportToFile (default path + custom path)
	defaultPath, err := app.SaveRECaseReportToFile(c1.ID, true, "")
	if err != nil {
		t.Fatalf("SaveRECaseReportToFile default: %v", err)
	}
	if !strings.HasSuffix(defaultPath, ".md") {
		t.Fatalf("unexpected default report path: %q", defaultPath)
	}
	data, err := os.ReadFile(defaultPath)
	if err != nil || !strings.Contains(string(data), "Demo Sign RE") {
		t.Fatalf("read default report failed: err=%v", err)
	}

	customPath := filepath.Join(t.TempDir(), "custom-report.md")
	savedCustom, err := app.SaveRECaseReportToFile(c1.ID, false, customPath)
	if err != nil || savedCustom != customPath {
		t.Fatalf("SaveRECaseReportToFile custom: err=%v path=%q", err, savedCustom)
	}

	// 9. Delete note, artifact, and case
	if err := app.DeleteRENote(c1.ID, note2.ID); err != nil {
		t.Fatalf("DeleteRENote: %v", err)
	}
	if err := app.DeleteREArtifact(c1.ID, art2.ID); err != nil {
		t.Fatalf("DeleteREArtifact: %v", err)
	}
	if err := app.DeleteRECase(c2.ID); err != nil {
		t.Fatalf("DeleteRECase(c2): %v", err)
	}

	// Verify remaining counts
	finalCase, err := app.GetRECase(c1.ID)
	if err != nil {
		t.Fatalf("GetRECase final: %v", err)
	}
	if len(finalCase.Notes) != 1 || len(finalCase.Artifacts) != 1 || finalCase.Artifacts[0].ID != art1.ID {
		t.Fatalf("unexpected final counts: notes=%d arts=%d", len(finalCase.Notes), len(finalCase.Artifacts))
	}
}

func TestNotesGUIConcurrentRaceSafety(t *testing.T) {
	app := newTestNotesApp(t)
	defer app.Shutdown(context.Background())

	c, err := app.UpsertRECase(notes.UpsertCaseRequest{Name: "Concurrent Case"})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _ = app.UpsertRENote(c.ID, notes.UpsertNoteRequest{
				Title:   "Note",
				Content: "Concurrent write",
			})
			_, _ = app.UpsertREArtifact(c.ID, notes.UpsertArtifactRequest{
				Kind:  notes.ArtifactKindAddress,
				Label: "Offset",
				Value: "0x1000",
			})
			_ = app.ListRECases()
			_ = app.GetActiveRECase()
			_, _ = app.SearchRENotes(c.ID, "Concurrent", "", "")
			_, _ = app.ExportRECaseMarkdown(c.ID, true)
		}(i)
	}
	wg.Wait()
}
