package workspace

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSanitizeCaseID(t *testing.T) {
	valid := map[string]string{
		"case-abcdef0123456789": "case-abcdef0123456789",
		"com.novapay.client":    "com.novapay.client",
		"  case_123  ":          "case_123",
	}
	for in, want := range valid {
		got, err := SanitizeCaseID(in)
		if err != nil {
			t.Fatalf("SanitizeCaseID(%q) unexpected error: %v", in, err)
		}
		if got != want {
			t.Fatalf("SanitizeCaseID(%q) = %q, want %q", in, got, want)
		}
	}

	// Leading dot or non-alphanumeric chars get safely normalized with hash suffix.
	gotSpecial, err := SanitizeCaseID(".hidden case")
	if err != nil {
		t.Fatalf("SanitizeCaseID(.hidden case) unexpected error: %v", err)
	}
	if strings.HasPrefix(gotSpecial, ".") || strings.Contains(gotSpecial, " ") {
		t.Fatalf("SanitizeCaseID(.hidden case) = %q not safely normalized", gotSpecial)
	}

	rejected := []string{
		"",
		"   ",
		".",
		"..",
		"../escape",
		"foo..bar",
		"foo/bar",
		`foo\bar`,
		"case\x00id",
		"case\nid",
		"case\x7fid",
	}
	for _, in := range rejected {
		if got, err := SanitizeCaseID(in); err == nil {
			t.Fatalf("SanitizeCaseID(%q) succeeded with %q, want error", in, got)
		}
	}
}

func TestValidateCustomDir(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Fatalf("UserHomeDir: %v", err)
	}

	// Dangerous roots, bare $HOME, relative paths, traversals, control chars must be rejected.
	rejected := []string{
		"",
		"   ",
		"/",
		"/System",
		"/System/Library",
		"/usr",
		"/usr/local",
		"/usr/bin",
		"/bin",
		"/sbin",
		"/etc",
		"/etc/nginx",
		"/private/etc",
		"/private/etc/hosts",
		"/var",
		"/var/log",
		"/private/var",
		"/Library",
		"/Library/Caches",
		"/tmp",
		home,
		"~",
		"relative/path",
		"./ws",
		t.TempDir() + "/../escape",
		"/tmp/foo\x00bar",
		"/tmp/foo\nbar",
	}
	for _, raw := range rejected {
		if got, err := ValidateCustomDir(raw); err == nil {
			t.Errorf("ValidateCustomDir(%q) unexpectedly succeeded with %q", raw, got)
		}
	}

	// Symlink resolving into forbidden roots (/etc, /usr, bare $HOME) must be rejected.
	base := t.TempDir()
	for name, target := range map[string]string{
		"link-etc":  "/etc",
		"link-usr":  "/usr",
		"link-home": home,
	} {
		link := filepath.Join(base, name)
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symlink creation unsupported: %v", err)
		}
		if got, err := ValidateCustomDir(link); err == nil {
			t.Errorf("ValidateCustomDir(%q -> %q) succeeded with %q, want error", link, target, got)
		}
		if name != "link-home" {
			nested := filepath.Join(link, "nested-ws")
			if got, err := ValidateCustomDir(nested); err == nil {
				t.Errorf("ValidateCustomDir(%q -> %q/nested) succeeded with %q, want error", nested, target, got)
			}
		}
	}

	// Existing regular file must be rejected.
	regularFile := filepath.Join(base, "not-a-dir")
	if err := os.WriteFile(regularFile, []byte("hi"), 0o600); err != nil {
		t.Fatalf("write regular file: %v", err)
	}
	if _, err := ValidateCustomDir(regularFile); err == nil {
		t.Fatalf("expected error when custom dir is an existing regular file")
	}

	// Valid project subdirectory under ~/ expands cleanly.
	gotHomeSub, err := ValidateCustomDir("~/re-projects/novapay-audit")
	if err != nil {
		t.Fatalf("ValidateCustomDir(~/re-projects/novapay-audit): %v", err)
	}
	wantHomeSub := filepath.Join(home, "re-projects", "novapay-audit")
	if gotHomeSub != wantHomeSub {
		t.Fatalf("got %q, want %q", gotHomeSub, wantHomeSub)
	}

	// Valid temp subdirectory passes.
	validTmp := filepath.Join(t.TempDir(), "my-workspace")
	gotTmp, err := ValidateCustomDir(validTmp)
	if err != nil {
		t.Fatalf("ValidateCustomDir(%q): %v", validTmp, err)
	}
	if gotTmp != filepath.Clean(validTmp) {
		t.Fatalf("got %q, want %q", gotTmp, filepath.Clean(validTmp))
	}
}

func TestResolveDir(t *testing.T) {
	capDir := filepath.Join(t.TempDir(), ".cap")

	// Default resolution when customDir is empty.
	gotDefault, err := ResolveDir(capDir, "case-1234", "")
	if err != nil {
		t.Fatalf("ResolveDir default: %v", err)
	}
	wantDefault := filepath.Join(capDir, "workspaces", "case-1234")
	if gotDefault != wantDefault {
		t.Fatalf("ResolveDir default = %q, want %q", gotDefault, wantDefault)
	}

	// Custom resolution overrides default.
	custom := filepath.Join(t.TempDir(), "custom-re-ws")
	gotCustom, err := ResolveDir(capDir, "case-1234", custom)
	if err != nil {
		t.Fatalf("ResolveDir custom: %v", err)
	}
	if gotCustom != filepath.Clean(custom) {
		t.Fatalf("ResolveDir custom = %q, want %q", gotCustom, filepath.Clean(custom))
	}

	// Unsafe caseID or unsafe customDir rejected.
	if _, err := ResolveDir(capDir, "../evil", ""); err == nil {
		t.Fatalf("expected error for traversal caseID")
	}
	if _, err := ResolveDir(capDir, "case-1234", "/etc"); err == nil {
		t.Fatalf("expected error for /etc customDir")
	}
}

func TestInitDirLayoutPermsAndSyncManifest(t *testing.T) {
	wsDir := filepath.Join(t.TempDir(), "novapay-ws")
	initial := Manifest{
		CaseID:          "case-novapay",
		Name:            "NovaPay Audit",
		TargetAPK:       "/tmp/novapay.apk",
		PackageName:     "com.novapay.client",
		TargetSO:        "lib/arm64-v8a/libnovasign.so",
		ScopedDomains:   []string{"HTTPS://API.NovaPay.dev:443/v1", "api.novapay.dev", "*.pay.novapay.dev"},
		GatewayRouteIDs: []string{"sign-v1", "sign-v1", "  "},
	}

	if err := InitDir(wsDir, initial); err != nil {
		t.Fatalf("InitDir: %v", err)
	}

	// Verify root and all 5 standard subdirectories exist with 0700 perms.
	stRoot, err := os.Stat(wsDir)
	if err != nil {
		t.Fatalf("stat root: %v", err)
	}
	if perm := stRoot.Mode().Perm(); perm != 0o700 {
		t.Fatalf("root mode = %o, want 0700", perm)
	}
	for _, sub := range []string{DirScripts, DirEvidence, DirArchive, DirDeploy, DirReports} {
		st, err := os.Stat(filepath.Join(wsDir, sub))
		if err != nil {
			t.Fatalf("stat subdir %s: %v", sub, err)
		}
		if !st.IsDir() {
			t.Fatalf("%s is not a directory", sub)
		}
		if perm := st.Mode().Perm(); perm != 0o700 {
			t.Fatalf("subdir %s mode = %o, want 0700", sub, perm)
		}
	}

	// Verify workspace.json mode 0600 and JSON contents.
	manifestPath := filepath.Join(wsDir, ManifestFileName)
	stM, err := os.Stat(manifestPath)
	if err != nil {
		t.Fatalf("stat workspace.json: %v", err)
	}
	if perm := stM.Mode().Perm(); perm != 0o600 {
		t.Fatalf("workspace.json mode = %o, want 0600", perm)
	}

	got, err := ReadManifest(wsDir)
	if err != nil {
		t.Fatalf("ReadManifest: %v", err)
	}
	if got.SchemaVersion != SchemaVersion {
		t.Fatalf("SchemaVersion = %q, want %q", got.SchemaVersion, SchemaVersion)
	}
	if got.WorkspaceDir != filepath.Clean(wsDir) {
		t.Fatalf("WorkspaceDir = %q, want %q", got.WorkspaceDir, filepath.Clean(wsDir))
	}
	wantDomains := []string{"api.novapay.dev", "pay.novapay.dev"}
	if !reflect.DeepEqual(got.ScopedDomains, wantDomains) {
		t.Fatalf("ScopedDomains = %v, want %v", got.ScopedDomains, wantDomains)
	}
	if !reflect.DeepEqual(got.GatewayRouteIDs, []string{"sign-v1"}) {
		t.Fatalf("GatewayRouteIDs = %v, want [sign-v1]", got.GatewayRouteIDs)
	}
	if got.CreatedAt == "" || got.UpdatedAt == "" {
		t.Fatalf("expected non-empty timestamps: %+v", got)
	}

	// Verify JSON snake_case contract keys.
	raw, _ := os.ReadFile(manifestPath)
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal workspace.json: %v", err)
	}
	for _, key := range []string{
		"schema_version", "case_id", "name", "target_apk", "package_name",
		"target_so", "scoped_domains", "gateway_route_ids", "workspace_dir",
		"created_at", "updated_at",
	} {
		if _, ok := m[key]; !ok {
			t.Errorf("workspace.json missing expected key %q", key)
		}
	}

	// SyncManifest on existing dir preserves CreatedAt when omitted and updates fields.
	origCreated := got.CreatedAt
	if err := SyncManifest(wsDir, Manifest{
		CaseID:        "case-novapay",
		Name:          "NovaPay Audit v2",
		ScopedDomains: []string{"v2.novapay.dev"},
	}); err != nil {
		t.Fatalf("SyncManifest existing: %v", err)
	}
	got2, err := ReadManifest(wsDir)
	if err != nil {
		t.Fatalf("ReadManifest after sync: %v", err)
	}
	if got2.CreatedAt != origCreated {
		t.Fatalf("CreatedAt changed on SyncManifest: %q vs %q", got2.CreatedAt, origCreated)
	}
	if got2.Name != "NovaPay Audit v2" || !reflect.DeepEqual(got2.ScopedDomains, []string{"v2.novapay.dev"}) {
		t.Fatalf("unexpected synced manifest: %+v", got2)
	}

	// SyncManifest on non-existent dir initializes full layout.
	wsDir2 := filepath.Join(t.TempDir(), "fresh-sync-ws")
	if err := SyncManifest(wsDir2, Manifest{CaseID: "case-fresh", Name: "Fresh"}); err != nil {
		t.Fatalf("SyncManifest fresh: %v", err)
	}
	if _, err := os.Stat(filepath.Join(wsDir2, DirScripts)); err != nil {
		t.Fatalf("expected SyncManifest to initialize scripts/: %v", err)
	}
}

func TestListTreeAndDirStats(t *testing.T) {
	// Non-existent dir returns Exists=false without error.
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	entries, stats, err := ListTree(missing, 0)
	if err != nil {
		t.Fatalf("ListTree missing: %v", err)
	}
	if stats.Exists || len(entries) != 0 {
		t.Fatalf("expected Exists=false and 0 entries, got stats=%+v len=%d", stats, len(entries))
	}

	wsDir := filepath.Join(t.TempDir(), "tree-ws")
	if err := InitDir(wsDir, Manifest{CaseID: "case-tree", Name: "Tree"}); err != nil {
		t.Fatalf("InitDir: %v", err)
	}

	// Populate files across all categories + skipped dirs/files + symlink.
	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(wsDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	mustWrite("scripts/sign.py", "print('ok')\n")
	mustWrite("scripts/hooks/ssl.js", "console.log('hook')\n")
	mustWrite("evidence/note.md", "# finding\n")
	mustWrite("archive/manifest.json", `{"ok":true}`)
	mustWrite("deploy/Dockerfile", "FROM python:3.12\n")
	mustWrite("deploy/openapi.json", "{}")
	mustWrite("reports/writeup.html", "<html></html>")
	mustWrite(".git/HEAD", "ref: refs/heads/main\n")
	mustWrite("node_modules/pkg/index.js", "module.exports={}")
	mustWrite("scripts/__pycache__/sign.cpython-312.pyc", "pyc")
	mustWrite(".DS_Store", "junk")

	// Symlink inside workspace must be skipped.
	outside := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(outside, []byte("top-secret"), 0o600)
	_ = os.Symlink(outside, filepath.Join(wsDir, "scripts", "evil-link.txt"))

	entries, stats, err = ListTree(wsDir, 0)
	if err != nil {
		t.Fatalf("ListTree: %v", err)
	}
	if !stats.Exists {
		t.Fatalf("expected stats.Exists=true")
	}
	// Files: workspace.json(root), sign.py + ssl.js (2 scripts), note.md(1 evidence),
	// manifest.json(1 archive), Dockerfile + openapi.json(2 deploy), writeup.html(1 reports) = 8 files.
	if stats.TotalFiles != 8 {
		t.Fatalf("TotalFiles = %d, want 8 (entries=%+v)", stats.TotalFiles, entries)
	}
	if stats.ScriptCount != 2 || stats.ArchiveCount != 1 || stats.DeployCount != 2 || stats.ReportCount != 1 {
		t.Fatalf("unexpected category stats: %+v", stats)
	}
	if stats.TotalBytes <= 0 {
		t.Fatalf("expected positive TotalBytes, got %d", stats.TotalBytes)
	}

	for _, e := range entries {
		if strings.Contains(e.RelPath, "\\") {
			t.Errorf("RelPath not forward-slash normalized: %q", e.RelPath)
		}
		if strings.Contains(e.RelPath, ".git") || strings.Contains(e.RelPath, "node_modules") ||
			strings.Contains(e.RelPath, "__pycache__") || e.Name == ".DS_Store" || e.Name == "evil-link.txt" {
			t.Errorf("skipped entry leaked into ListTree: %+v", e)
		}
	}

	// Verify deterministic ordering: scripts dirs first, then scripts files, ..., root last.
	if len(entries) < 3 || entries[0].Category != DirScripts || !entries[0].IsDir {
		t.Fatalf("expected scripts directory first, got %+v", entries[:3])
	}

	// Verify maxEntries cap.
	capped, _, err := ListTree(wsDir, 3)
	if err != nil {
		t.Fatalf("ListTree capped: %v", err)
	}
	if len(capped) != 3 {
		t.Fatalf("capped len = %d, want 3", len(capped))
	}
}

func TestReadWriteFileConfinementSymlinksAndBinary(t *testing.T) {
	wsDir := filepath.Join(t.TempDir(), "rw-ws")
	if err := InitDir(wsDir, Manifest{CaseID: "case-rw", Name: "RW"}); err != nil {
		t.Fatalf("InitDir: %v", err)
	}

	// WriteFile creates nested parent dirs and writes atomically with 0600 perms.
	body := "def sign(x):\n    return x[::-1]\n"
	if err := WriteFile(wsDir, "scripts/nested/sign.py", body); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	st, err := os.Stat(filepath.Join(wsDir, "scripts", "nested", "sign.py"))
	if err != nil {
		t.Fatalf("stat written file: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("written file mode = %o, want 0600", perm)
	}

	// ReadFile reads full text back cleanly.
	fc, err := ReadFile(wsDir, "scripts/nested/sign.py", 0)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if fc.RelPath != "scripts/nested/sign.py" || fc.Category != DirScripts || fc.IsBinary || fc.Truncated || fc.Content != body {
		t.Fatalf("unexpected FileContent: %+v", fc)
	}

	// Bounded read truncates cleanly.
	trunc, err := ReadFile(wsDir, "scripts/nested/sign.py", 10)
	if err != nil {
		t.Fatalf("ReadFile truncated: %v", err)
	}
	if !trunc.Truncated || len(trunc.Content) != 10 || trunc.Content != body[:10] {
		t.Fatalf("unexpected truncated result: %+v", trunc)
	}

	// Binary NUL-byte detection.
	binPath := filepath.Join(wsDir, "archive", "sample.bin")
	binPayload := []byte{0x7f, 'E', 'L', 'F', 0x00, 0x01, 0x02}
	if err := os.WriteFile(binPath, binPayload, 0o600); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	binFC, err := ReadFile(wsDir, "archive/sample.bin", 0)
	if err != nil {
		t.Fatalf("ReadFile binary: %v", err)
	}
	if !binFC.IsBinary || binFC.Content != "" || binFC.SizeBytes != int64(len(binPayload)) {
		t.Fatalf("expected IsBinary=true with empty Content, got %+v", binFC)
	}

	// WriteFile rejects > 512 KiB content.
	oversized := strings.Repeat("A", MaxWriteBytes+1)
	if err := WriteFile(wsDir, "scripts/huge.txt", oversized); err == nil {
		t.Fatalf("expected error for oversized WriteFile")
	}

	// Traversal & absolute path rejection for both ReadFile and WriteFile.
	badPaths := []string{
		"",
		".",
		"..",
		"../outside.txt",
		"scripts/../../outside.txt",
		"/etc/passwd",
		"scripts/bad\x00.py",
	}
	for _, p := range badPaths {
		if _, err := ReadFile(wsDir, p, 0); err == nil {
			t.Errorf("ReadFile(%q) unexpectedly succeeded", p)
		}
		if err := WriteFile(wsDir, p, "evil"); err == nil {
			t.Errorf("WriteFile(%q) unexpectedly succeeded", p)
		}
	}

	// Symlink file escape & symlinked parent directory escape must be rejected.
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	fileLink := filepath.Join(wsDir, "scripts", "escape-file.txt")
	if err := os.Symlink(outsideFile, fileLink); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, err := ReadFile(wsDir, "scripts/escape-file.txt", 0); err == nil {
		t.Fatalf("ReadFile allowed symlink file escape")
	}
	if err := WriteFile(wsDir, "scripts/escape-file.txt", "pwned"); err == nil {
		t.Fatalf("WriteFile allowed overwriting symlink file")
	}

	dirLink := filepath.Join(wsDir, "scripts", "escape-dir")
	if err := os.Symlink(outsideDir, dirLink); err != nil {
		t.Skipf("dir symlink unsupported: %v", err)
	}
	if _, err := ReadFile(wsDir, "scripts/escape-dir/secret.txt", 0); err == nil {
		t.Fatalf("ReadFile allowed symlinked parent dir escape")
	}
	if err := WriteFile(wsDir, "scripts/escape-dir/pwn.txt", "pwned"); err == nil {
		t.Fatalf("WriteFile allowed symlinked parent dir escape")
	}
	if _, err := os.Stat(filepath.Join(outsideDir, "pwn.txt")); err == nil {
		t.Fatalf("WriteFile created file outside workspace via symlink!")
	}
}

func TestMigrateFiles(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src-ws")
	dst := filepath.Join(t.TempDir(), "dst-ws")
	if err := InitDir(src, Manifest{CaseID: "case-mig", Name: "Mig"}); err != nil {
		t.Fatalf("InitDir src: %v", err)
	}
	if err := InitDir(dst, Manifest{CaseID: "case-mig", Name: "Mig"}); err != nil {
		t.Fatalf("InitDir dst: %v", err)
	}

	older := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	newer := time.Now().Add(-10 * time.Minute).Truncate(time.Second)

	writeWithTime := func(path string, data []byte, mt time.Time) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", path, err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		if err := os.Chtimes(path, mt, mt); err != nil {
			t.Fatalf("chtimes %s: %v", path, err)
		}
	}

	// 1. Missing in dst -> should copy.
	writeWithTime(filepath.Join(src, "scripts", "hook.js"), []byte("hook-v1"), older)
	// 2. Older in src, newer in dst -> must NOT overwrite dst.
	writeWithTime(filepath.Join(src, "scripts", "keep_dst.py"), []byte("old-src"), older)
	writeWithTime(filepath.Join(dst, "scripts", "keep_dst.py"), []byte("new-dst"), newer)
	// 3. Newer in src, older in dst -> should overwrite dst.
	writeWithTime(filepath.Join(src, "reports", "report.md"), []byte("new-src-report"), newer)
	writeWithTime(filepath.Join(dst, "reports", "report.md"), []byte("old-dst-report"), older)
	// 4. Skipped dirs (.git, node_modules, __pycache__) & .DS_Store & symlink & > 10 MiB file.
	writeWithTime(filepath.Join(src, ".git", "config"), []byte("[core]"), newer)
	writeWithTime(filepath.Join(src, "node_modules", "x", "a.js"), []byte("js"), newer)
	writeWithTime(filepath.Join(src, "scripts", "__pycache__", "a.pyc"), []byte("pyc"), newer)
	writeWithTime(filepath.Join(src, ".DS_Store"), []byte("ds"), newer)
	outside := filepath.Join(t.TempDir(), "outside.txt")
	_ = os.WriteFile(outside, []byte("secret"), 0o600)
	_ = os.Symlink(outside, filepath.Join(src, "scripts", "link.txt"))
	huge := bytes.Repeat([]byte("X"), MaxMigrateFileBytes+1024)
	writeWithTime(filepath.Join(src, "archive", "huge.bin"), huge, newer)

	// Make dst/workspace.json newer than src/workspace.json so manifest isn't overwritten.
	_ = os.Chtimes(filepath.Join(src, ManifestFileName), older, older)
	_ = os.Chtimes(filepath.Join(dst, ManifestFileName), newer, newer)

	copied, err := MigrateFiles(src, dst)
	if err != nil {
		t.Fatalf("MigrateFiles: %v", err)
	}
	if copied != 2 {
		t.Fatalf("copied = %d, want 2 (hook.js + report.md)", copied)
	}

	// Verify copied files and preserved newer destination file.
	gotHook, err := os.ReadFile(filepath.Join(dst, "scripts", "hook.js"))
	if err != nil || string(gotHook) != "hook-v1" {
		t.Fatalf("hook.js mismatch: %q, err=%v", gotHook, err)
	}
	gotKeep, err := os.ReadFile(filepath.Join(dst, "scripts", "keep_dst.py"))
	if err != nil || string(gotKeep) != "new-dst" {
		t.Fatalf("keep_dst.py was overwritten: %q, err=%v", gotKeep, err)
	}
	gotReport, err := os.ReadFile(filepath.Join(dst, "reports", "report.md"))
	if err != nil || string(gotReport) != "new-src-report" {
		t.Fatalf("report.md not updated: %q, err=%v", gotReport, err)
	}

	// Verify skipped items did not appear in dst.
	for _, skipped := range []string{
		filepath.Join(dst, ".git", "config"),
		filepath.Join(dst, "node_modules", "x", "a.js"),
		filepath.Join(dst, "scripts", "__pycache__", "a.pyc"),
		filepath.Join(dst, ".DS_Store"),
		filepath.Join(dst, "scripts", "link.txt"),
		filepath.Join(dst, "archive", "huge.bin"),
	} {
		if _, err := os.Lstat(skipped); err == nil {
			t.Errorf("skipped item unexpectedly migrated: %s", skipped)
		}
	}

	// Second migration is idempotent (0 files copied).
	copiedAgain, err := MigrateFiles(src, dst)
	if err != nil {
		t.Fatalf("MigrateFiles idempotent: %v", err)
	}
	if copiedAgain != 0 {
		t.Fatalf("expected 0 copied on second run, got %d", copiedAgain)
	}

	// Same directory returns 0, nil.
	if n, err := MigrateFiles(dst, dst); err != nil || n != 0 {
		t.Fatalf("MigrateFiles same dir = (%d, %v), want (0, nil)", n, err)
	}

	// Missing source returns 0, nil.
	if n, err := MigrateFiles(filepath.Join(t.TempDir(), "nonexistent"), dst); err != nil || n != 0 {
		t.Fatalf("MigrateFiles missing src = (%d, %v), want (0, nil)", n, err)
	}
}

func TestNormalizeDomains(t *testing.T) {
	in := []string{
		"https://api.foo.com:443/v1/login?token=1#frag",
		"  HTTP://API.FOO.COM/ ",
		"wss://stream.bar.io:8443/ws",
		"*.Baz.Example.org.",
		"user:pass@auth.novapay.dev:8080/oauth",
		"127.0.0.1:9000",
		"https://[2001:db8::1]:443/api",
		"localhost:3000",
		"",
		"   ",
		"https://",
		":443",
		"/just/a/path",
		"bad domain with spaces",
		"evil\nheader.com",
	}
	got := NormalizeDomains(in)
	want := []string{
		"api.foo.com",
		"stream.bar.io",
		"baz.example.org",
		"auth.novapay.dev",
		"127.0.0.1",
		"2001:db8::1",
		"localhost",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("NormalizeDomains = %#v, want %#v", got, want)
	}

	if empty := NormalizeDomains([]string{"", "   ", "https://"}); empty != nil {
		t.Fatalf("expected nil for all-invalid domains, got %#v", empty)
	}
}

func TestWorkspaceConcurrentReadWriteAndList(t *testing.T) {
	wsDir := filepath.Join(t.TempDir(), "concurrent-ws")
	if err := InitDir(wsDir, Manifest{CaseID: "case-race", Name: "Race"}); err != nil {
		t.Fatalf("InitDir: %v", err)
	}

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
				rel := fmt.Sprintf("scripts/w%d_%d.py", w, i)
				body := fmt.Sprintf("# worker %d iter %d\n", w, i)
				if err := WriteFile(wsDir, rel, body); err != nil {
					errCh <- err
					continue
				}
				fc, err := ReadFile(wsDir, rel, 0)
				if err != nil {
					errCh <- err
					continue
				}
				if fc.Content != body {
					errCh <- fmt.Errorf("content mismatch for %s", rel)
				}
				if _, _, err := ListTree(wsDir, 0); err != nil {
					errCh <- err
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent workspace error: %v", err)
	}

	_, stats, err := ListTree(wsDir, 0)
	if err != nil {
		t.Fatalf("final ListTree: %v", err)
	}
	if stats.ScriptCount != workers*iters {
		t.Fatalf("ScriptCount = %d, want %d", stats.ScriptCount, workers*iters)
	}
}
