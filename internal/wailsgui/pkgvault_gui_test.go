package wailsgui

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/pkgvault"
)

func buildTestMinimalELF(machine elf.Machine) []byte {
	buf := make([]byte, 64)
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_DYN))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint16(buf[52:54], 64)
	return buf
}

func writePkgVaultTestAPK(t *testing.T, dst, pkg, label string) {
	t.Helper()
	f, err := os.Create(dst)
	if err != nil {
		t.Fatalf("create apk %s: %v", dst, err)
	}
	defer f.Close()

	zw := zip.NewWriter(f)
	manifest := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="%s" android:versionName="2.1.0" android:versionCode="210">
  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>
  <application android:label="%s"/>
</manifest>`, pkg, label)
	entries := map[string][]byte{
		"AndroidManifest.xml":          []byte(manifest),
		"classes.dex":                  []byte("dex\n035\x00test"),
		"lib/arm64-v8a/libapp_sign.so": buildTestMinimalELF(elf.EM_AARCH64),
	}
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
}

func TestPkgVaultGUIRPCsAndDownloadEvents(t *testing.T) {
	app := newTestExpertToolsApp(t)
	app.ctx = context.Background()

	var evMu sync.Mutex
	var progressEvents []pkgvault.DownloadProgress
	app.events.SetEmitter(func(event string, data ...interface{}) {
		if event != EventPkgDownloadProgress || len(data) == 0 {
			return
		}
		if p, ok := data[0].(pkgvault.DownloadProgress); ok {
			evMu.Lock()
			progressEvents = append(progressEvents, p)
			evMu.Unlock()
		}
	})

	// 1. ImportPackage + ListPackages + GetPackage + UpdatePackageMeta + ReinspectPackage.
	apkPath := filepath.Join(t.TempDir(), "gui_demo.apk")
	writePkgVaultTestAPK(t, apkPath, "com.gui.demo", "GUI Demo")

	imported, err := app.ImportPackage(pkgvault.ImportRequest{
		FilePath:      apkPath,
		Category:      pkgvault.CategoryFintech,
		Tags:          []string{"android", "demo"},
		CopyIntoVault: true,
	})
	if err != nil {
		t.Fatalf("ImportPackage: %v", err)
	}
	if imported.PackageName != "com.gui.demo" || imported.PrimarySO != "lib/arm64-v8a/libapp_sign.so" {
		t.Fatalf("unexpected imported item: %+v", imported)
	}

	got, err := app.GetPackage(imported.ID)
	if err != nil || got.ID != imported.ID {
		t.Fatalf("GetPackage: got=%+v err=%v", got, err)
	}

	star := true
	note := "Verified via GUI RPC"
	updated, err := app.UpdatePackageMeta(pkgvault.UpdateMetaRequest{
		ID:      imported.ID,
		Starred: &star,
		Notes:   &note,
	})
	if err != nil || !updated.Starred || updated.Notes != note {
		t.Fatalf("UpdatePackageMeta: updated=%+v err=%v", updated, err)
	}

	reinspected, err := app.ReinspectPackage(imported.ID)
	if err != nil || reinspected.VersionName != "2.1.0" {
		t.Fatalf("ReinspectPackage: %+v err=%v", reinspected, err)
	}

	// 2. DownloadPackage emits EventPkgDownloadProgress.
	dlSrc := filepath.Join(t.TempDir(), "dl_target.apk")
	writePkgVaultTestAPK(t, dlSrc, "com.gui.remote", "Remote GUI App")
	dlBytes, _ := os.ReadFile(dlSrc)
	sum := sha256.Sum256(dlBytes)
	expectedHash := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Disposition", `attachment; filename="remote_gui.apk"`)
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(dlBytes)))
		_, _ = w.Write(dlBytes)
	}))
	defer srv.Close()

	downloaded, err := app.DownloadPackage(pkgvault.DownloadRequest{
		URL:            srv.URL + "/remote_gui.apk",
		Category:       pkgvault.CategoryDemo,
		ExpectedSHA256: expectedHash,
	})
	if err != nil {
		t.Fatalf("DownloadPackage: %v", err)
	}
	if !downloaded.Managed || downloaded.Source != pkgvault.SourceDownload || downloaded.PackageName != "com.gui.remote" {
		t.Fatalf("unexpected downloaded item: %+v", downloaded)
	}

	evMu.Lock()
	evCount := len(progressEvents)
	var lastStatus string
	if evCount > 0 {
		lastStatus = progressEvents[evCount-1].Status
	}
	evMu.Unlock()
	if evCount < 3 || lastStatus != pkgvault.DownloadStatusDone {
		t.Fatalf("expected >=3 %s events ending in done, got count=%d last=%q", EventPkgDownloadProgress, evCount, lastStatus)
	}

	// 3. PickAndImportPackage (cancel -> nil, nil; select -> imported).
	origPickFile := pickPackageFileDialogFn
	origPickDir := pickPackageDirDialogFn
	origFinder := openInOSFinderFn
	defer func() {
		pickPackageFileDialogFn = origPickFile
		pickPackageDirDialogFn = origPickDir
		openInOSFinderFn = origFinder
	}()

	pickPackageFileDialogFn = func(ctx context.Context) (string, error) { return "", nil }
	canceled, err := app.PickAndImportPackage(pkgvault.CategoryTool, false)
	if err != nil || canceled != nil {
		t.Fatalf("expected (nil, nil) on file picker cancel, got (%+v, %v)", canceled, err)
	}

	harFile := filepath.Join(t.TempDir(), "picked.har")
	_ = os.WriteFile(harFile, []byte(`{"log":{"entries":[{"request":{"url":"https://picked.test/api"}}]}}`), 0o644)
	pickPackageFileDialogFn = func(ctx context.Context) (string, error) { return harFile, nil }
	picked, err := app.PickAndImportPackage(pkgvault.CategoryTool, false)
	if err != nil || picked == nil || picked.Platform != pkgvault.PlatformWeb {
		t.Fatalf("PickAndImportPackage(selected): item=%+v err=%v", picked, err)
	}

	// 4. PickAndScanPackageDirectory & ScanPackageDirectory.
	scanDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(scanDir, "libscan.so"), buildTestMinimalELF(elf.EM_AARCH64), 0o644)
	pickPackageDirDialogFn = func(ctx context.Context) (string, error) { return scanDir, nil }
	scanRes, err := app.PickAndScanPackageDirectory(pkgvault.CategorySecurity, false)
	if err != nil || scanRes == nil || scanRes.Imported != 1 {
		t.Fatalf("PickAndScanPackageDirectory: res=%+v err=%v", scanRes, err)
	}
	rescanRes, err := app.ScanPackageDirectory(pkgvault.ScanDirRequest{DirPath: scanDir, Recursive: true})
	if err != nil || rescanRes.Skipped != 1 || rescanRes.Imported != 0 {
		t.Fatalf("ScanPackageDirectory(dedup): res=%+v err=%v", rescanRes, err)
	}

	// 4b. ListDevicePackages, PullDeviceAPK, InstallVaultPackage via mocked ADB runner.
	mgr, err := app.ensurePkgVault()
	if err != nil {
		t.Fatalf("ensurePkgVault: %v", err)
	}
	devAPK := filepath.Join(t.TempDir(), "dev_pulled.apk")
	writePkgVaultTestAPK(t, devAPK, "com.device.pulled", "Device Pulled")
	mgr.SetADBRunner(func(ctx context.Context, args ...string) (string, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "pm list packages"):
			return "package:/data/app/~~dev==/com.device.pulled-1==/base.apk=com.device.pulled", nil
		case strings.Contains(joined, "pm path com.device.pulled"):
			return "package:/data/app/~~dev==/com.device.pulled-1==/base.apk", nil
		case len(args) >= 3 && args[len(args)-3] == "pull":
			data, rerr := os.ReadFile(devAPK)
			if rerr != nil {
				return "", rerr
			}
			return "pulled", os.WriteFile(args[len(args)-1], data, 0o600)
		case strings.Contains(joined, "install -r"):
			return "Success", nil
		default:
			return "", fmt.Errorf("unexpected adb args: %v", args)
		}
	})

	devApps, err := app.ListDevicePackages("DEV01", true)
	if err != nil || len(devApps) != 1 || devApps[0].PackageName != "com.device.pulled" {
		t.Fatalf("ListDevicePackages: apps=%+v err=%v", devApps, err)
	}
	pulled, err := app.PullDeviceAPK(pkgvault.PullDeviceRequest{
		Serial:      "DEV01",
		PackageName: "com.device.pulled",
		Category:    pkgvault.CategoryTool,
	})
	if err != nil || !pulled.Managed || pulled.Source != pkgvault.SourceADBPull {
		t.Fatalf("PullDeviceAPK: item=%+v err=%v", pulled, err)
	}
	instRes, err := app.InstallVaultPackage(pulled.ID, "DEV01")
	if err != nil || !instRes.OK {
		t.Fatalf("InstallVaultPackage: res=%+v err=%v", instRes, err)
	}

	// 5. OpenPackageFolder invokes OS file manager helper with revealFile=true.
	var openedTarget string
	var openedReveal bool
	openInOSFinderFn = func(target string, revealFile bool) error {
		openedTarget = target
		openedReveal = revealFile
		return nil
	}
	if err := app.OpenPackageFolder(imported.ID); err != nil {
		t.Fatalf("OpenPackageFolder: %v", err)
	}
	if !openedReveal || openedTarget == "" {
		t.Fatalf("OpenPackageFolder did not reveal package file: target=%q reveal=%v", openedTarget, openedReveal)
	}

	// 6. ListPackages & DeletePackage.
	listed, err := app.ListPackages(pkgvault.ListFilter{})
	if err != nil || listed.Total != 5 {
		t.Fatalf("ListPackages: total=%d err=%v", listed.Total, err)
	}
	if err := app.DeletePackage(downloaded.ID, true); err != nil {
		t.Fatalf("DeletePackage: %v", err)
	}
	if _, err := os.Stat(downloaded.FilePath); !os.IsNotExist(err) {
		t.Fatalf("expected managed download copy deleted, stat err=%v", err)
	}
}

func TestBindPackageToCaseAndroidAndNonAndroid(t *testing.T) {
	app := newTestExpertToolsApp(t)
	app.ctx = context.Background()

	// 1. Bind Android APK when no active case exists -> auto-creates & populates case!
	apkPath := filepath.Join(t.TempDir(), "bind_target.apk")
	writePkgVaultTestAPK(t, apkPath, "com.bind.target", "BindTarget")
	apkItem, err := app.ImportPackage(pkgvault.ImportRequest{
		FilePath:      apkPath,
		Category:      pkgvault.CategoryFintech,
		CopyIntoVault: true,
	})
	if err != nil {
		t.Fatalf("ImportPackage(APK): %v", err)
	}

	boundAPK, err := app.BindPackageToCase(apkItem.ID, "")
	if err != nil {
		t.Fatalf("BindPackageToCase(APK): %v", err)
	}
	if boundAPK.CaseID == "" {
		t.Fatalf("expected boundAPK.CaseID to be set")
	}

	activeCase := app.GetActiveRECase()
	if activeCase == nil || activeCase.ID != boundAPK.CaseID {
		t.Fatalf("expected active case %q, got %+v", boundAPK.CaseID, activeCase)
	}
	if activeCase.TargetAPK != apkItem.FilePath || activeCase.PackageName != "com.bind.target" || activeCase.TargetSO != "lib/arm64-v8a/libapp_sign.so" {
		t.Fatalf("case Android fields not populated: target_apk=%q pkg=%q so=%q", activeCase.TargetAPK, activeCase.PackageName, activeCase.TargetSO)
	}
	if activeCase.APKSHA256 != apkItem.SHA256 || activeCase.APKSizeBytes != apkItem.SizeBytes {
		t.Fatalf("case APK sha/size mismatch: sha=%q size=%d", activeCase.APKSHA256, activeCase.APKSizeBytes)
	}

	// 2. Bind non-Android artifact (.har) to an explicit RE case -> pins artifact idempotently!
	webCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:         "Web Protocol Case",
		TargetDomain: "api.webcase.example",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}

	harPath := filepath.Join(t.TempDir(), "webcase.har")
	_ = os.WriteFile(harPath, []byte(`{"log":{"entries":[{"request":{"method":"POST","url":"https://api.webcase.example/sign"}}]}}`), 0o644)
	harItem, err := app.ImportPackage(pkgvault.ImportRequest{
		FilePath: harPath,
		Category: pkgvault.CategoryEcommerce,
	})
	if err != nil {
		t.Fatalf("ImportPackage(HAR): %v", err)
	}

	boundHAR, err := app.BindPackageToCase(harItem.ID, webCase.ID)
	if err != nil {
		t.Fatalf("BindPackageToCase(HAR): %v", err)
	}
	if boundHAR.CaseID != webCase.ID {
		t.Fatalf("boundHAR.CaseID = %q, want %q", boundHAR.CaseID, webCase.ID)
	}

	// Bind a second time to verify idempotent artifact pinning (no duplicate artifact).
	if _, err := app.BindPackageToCase(harItem.ID, webCase.ID); err != nil {
		t.Fatalf("second BindPackageToCase(HAR): %v", err)
	}

	reloadedCase, err := app.GetRECase(webCase.ID)
	if err != nil {
		t.Fatalf("GetRECase: %v", err)
	}
	pinnedCount := 0
	for _, art := range reloadedCase.Artifacts {
		if art.Module == "pkgvault" && art.Value == harItem.FilePath && art.Pinned && strings.Contains(art.Label, "web/har") {
			pinnedCount++
		}
	}
	if pinnedCount != 1 {
		t.Fatalf("expected exactly 1 pinned pkgvault artifact on non-Android case, got %d (%+v)", pinnedCount, reloadedCase.Artifacts)
	}
}

func TestPackageFileDialogFiltersByPlatform(t *testing.T) {
	if filters := packageFileDialogFilters("darwin"); len(filters) != 0 {
		t.Fatalf("expected nil/empty filters on darwin so NSOpenPanel enables allowsOtherFileTypes and avoids bogus '*.*' UTType, got %+v", filters)
	}
	for _, goos := range []string{"windows", "linux"} {
		filters := packageFileDialogFilters(goos)
		if len(filters) < 5 {
			t.Fatalf("expected categorized filters on %s, got %+v", goos, filters)
		}
		hasAll := false
		for _, f := range filters {
			if f.Pattern == "*.*" {
				hasAll = true
			}
		}
		if !hasAll {
			t.Fatalf("expected All Files (*.*) filter on %s, got %+v", goos, filters)
		}
	}
}
