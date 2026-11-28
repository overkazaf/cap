package cli

import (
	"archive/zip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/overkazaf/cap/internal/i18n"
	"github.com/overkazaf/cap/internal/notes"
)

func createCLINotesTestAPK(t *testing.T, dir, fileName, pkgName string) string {
	t.Helper()
	p := filepath.Join(dir, fileName)
	f, err := os.Create(p)
	if err != nil {
		t.Fatalf("create apk: %v", err)
	}
	zw := zip.NewWriter(f)
	add := func(name, content string) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	add("AndroidManifest.xml", `<manifest package="`+pkgName+`"><application/></manifest>`)
	add("classes.dex", "dex\n035\x00")
	add("lib/arm64-v8a/libcrypto_sign.so", "\x7fELFstub")
	add("lib/armeabi-v7a/libcrypto_sign.so", "\x7fELFstub")
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("file close: %v", err)
	}
	return p
}

func TestRootHelpIncludesNotes(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	orig := i18n.Lang()
	defer i18n.SetLang(string(orig))
	i18n.SetLang("en")

	out, err := execCLI(t, "", "--help")
	if err != nil {
		t.Fatalf("cap --help failed: %v", err)
	}
	if !strings.Contains(out, "notes") {
		t.Fatalf("cap --help missing 'notes' command:\n%s", out)
	}

	notesHelp, err := execCLI(t, "", "notes", "--help")
	if err != nil {
		t.Fatalf("cap notes --help failed: %v", err)
	}
	for _, sub := range []string{"cases", "inspect", "add", "pin", "search", "export"} {
		if !strings.Contains(notesHelp, sub) {
			t.Errorf("cap notes --help missing subcommand %q:\n%s", sub, notesHelp)
		}
	}
}

func TestCLINotesFullWorkflowHermetic(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	apkPath := createCLINotesTestAPK(t, t.TempDir(), "sample.apk", "com.example.signlab")

	// 1. inspect --json & text
	out, err := execCLI(t, "", "notes", "inspect", apkPath, "--json")
	if err != nil {
		t.Fatalf("cap notes inspect --json: %v\n%s", err, out)
	}
	var apkInfo notes.APKQuickInfo
	if err := json.Unmarshal([]byte(out), &apkInfo); err != nil {
		t.Fatalf("unmarshal APKQuickInfo: %v\n%s", err, out)
	}
	if apkInfo.PackageName != "com.example.signlab" || apkInfo.SuggestedSO != "lib/arm64-v8a/libcrypto_sign.so" {
		t.Fatalf("unexpected inspect output: %+v", apkInfo)
	}
	out, err = execCLI(t, "", "notes", "inspect", apkPath)
	if err != nil || !strings.Contains(out, "com.example.signlab") {
		t.Fatalf("cap notes inspect text failed: err=%v out=%s", err, out)
	}

	// 2. cases create / list / use / delete
	out, err = execCLI(t, "", "notes", "cases", "create", "SignLab Case", "--apk", apkPath, "--domain", "api.signlab.test", "--json")
	if err != nil {
		t.Fatalf("cap notes cases create --json: %v\n%s", err, out)
	}
	var c1 notes.Case
	if err := json.Unmarshal([]byte(out), &c1); err != nil || c1.ID == "" || c1.PackageName != "com.example.signlab" {
		t.Fatalf("unexpected created case: err=%v case=%+v", err, c1)
	}

	out, err = execCLI(t, "", "notes", "cases", "create", "Second Case", "--json")
	if err != nil {
		t.Fatalf("cap notes cases create second: %v\n%s", err, out)
	}
	var c2 notes.Case
	if err := json.Unmarshal([]byte(out), &c2); err != nil || c2.ID == "" {
		t.Fatalf("unexpected second case: err=%v case=%+v", err, c2)
	}

	out, err = execCLI(t, "", "notes", "cases", "use", c1.ID, "--json")
	if err != nil {
		t.Fatalf("cap notes cases use: %v\n%s", err, out)
	}
	var activeCase notes.Case
	if err := json.Unmarshal([]byte(out), &activeCase); err != nil || activeCase.ID != c1.ID {
		t.Fatalf("unexpected active case after use: err=%v active=%+v", err, activeCase)
	}

	out, err = execCLI(t, "", "notes", "cases", "list", "--json")
	if err != nil {
		t.Fatalf("cap notes cases list --json: %v\n%s", err, out)
	}
	var summaries []notes.CaseSummary
	if err := json.Unmarshal([]byte(out), &summaries); err != nil || len(summaries) != 2 {
		t.Fatalf("expected 2 cases in list, err=%v len=%d", err, len(summaries))
	}

	// 3. add note
	out, err = execCLI(t, "", "notes", "add",
		"--title", "JNI_OnLoad RegisterNatives",
		"--category", "finding",
		"--module", "re-static",
		"--tags", "jni,sign",
		"--content", "Bearer secret-jwt-token-999999 found at /Users/bob/src/app.apk",
		"--pin",
		"--json",
	)
	if err != nil {
		t.Fatalf("cap notes add --json: %v\n%s", err, out)
	}
	var noteEntry notes.NoteEntry
	if err := json.Unmarshal([]byte(out), &noteEntry); err != nil || noteEntry.ID == "" || !noteEntry.Pinned {
		t.Fatalf("unexpected note entry: err=%v note=%+v", err, noteEntry)
	}

	// 4. pin artifact
	out, err = execCLI(t, "", "notes", "pin",
		"--kind", "secret",
		"--label", "HMAC Secret",
		"--value", "top-secret-hmac-key-0123456789",
		"--module", "re-crypto",
		"--note", "Recovered from libcrypto_sign.so",
		"--json",
	)
	if err != nil {
		t.Fatalf("cap notes pin --json: %v\n%s", err, out)
	}
	var art notes.Artifact
	if err := json.Unmarshal([]byte(out), &art); err != nil || art.ID == "" || !art.Pinned {
		t.Fatalf("unexpected artifact: err=%v art=%+v", err, art)
	}

	// 5. search
	out, err = execCLI(t, "", "notes", "search", "JNI_OnLoad", "--json")
	if err != nil {
		t.Fatalf("cap notes search --json: %v\n%s", err, out)
	}
	var sr notes.SearchResult
	if err := json.Unmarshal([]byte(out), &sr); err != nil || len(sr.Notes) != 1 {
		t.Fatalf("unexpected search result: err=%v sr=%+v", err, sr)
	}

	// 6. export (--redact stdout + --out file)
	out, err = execCLI(t, "", "notes", "export", "--redact")
	if err != nil {
		t.Fatalf("cap notes export --redact: %v\n%s", err, out)
	}
	if !strings.Contains(out, "SignLab Case") {
		t.Fatalf("export missing case name:\n%s", out)
	}
	if strings.Contains(out, "secret-jwt-token-999999") ||
		strings.Contains(out, "top-secret-hmac-key-0123456789") ||
		strings.Contains(out, "/Users/bob/") {
		t.Fatalf("redacted export leaked sensitive content:\n%s", out)
	}

	reportFile := filepath.Join(t.TempDir(), "case-report.md")
	out, err = execCLI(t, "", "notes", "export", "--redact", "--out", reportFile, "--json")
	if err != nil {
		t.Fatalf("cap notes export --out --json: %v\n%s", err, out)
	}
	var exportResp map[string]any
	if err := json.Unmarshal([]byte(out), &exportResp); err != nil || exportResp["path"] != reportFile {
		t.Fatalf("unexpected export --out JSON: err=%v resp=%+v", err, exportResp)
	}
	fileBytes, err := os.ReadFile(reportFile)
	if err != nil || !strings.Contains(string(fileBytes), "SignLab Case") {
		t.Fatalf("saved report file invalid: err=%v", err)
	}

	// 7. cases delete
	out, err = execCLI(t, "", "notes", "cases", "delete", c2.ID, "--json")
	if err != nil {
		t.Fatalf("cap notes cases delete --json: %v\n%s", err, out)
	}
	out, err = execCLI(t, "", "notes", "cases", "--json")
	if err != nil {
		t.Fatalf("cap notes cases --json after delete: %v\n%s", err, out)
	}
	summaries = nil
	if err := json.Unmarshal([]byte(out), &summaries); err != nil || len(summaries) != 1 || summaries[0].ID != c1.ID {
		t.Fatalf("expected only c1 remaining, err=%v summaries=%+v", err, summaries)
	}
}
