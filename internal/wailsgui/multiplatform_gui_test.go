package wailsgui

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/macho"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/pkgvault"
)

// ==================== Synthetic Binary Fixtures ====================

func buildSyntheticTestPE64(t *testing.T, extraStrings []byte) []byte {
	t.Helper()

	const (
		dosStubSize     = 0x80
		peSigSize       = 4
		coffHeaderSize  = 20
		optHeaderSize   = 240
		secHeaderSize   = 40
		numSections     = 2
		fileAlign       = 0x200
		secAlign        = 0x1000
		textRawOff      = 0x200
		textRawSize     = 0x200
		rdataRawOff     = 0x400
		rdataRawSize    = 0x400
		totalFileSize   = rdataRawOff + rdataRawSize
		imageBase       = uint64(0x140000000)
		textRVA         = uint32(0x1000)
		rdataRVA        = uint32(0x2000)
		sizeOfImage     = uint32(0x3000)
		dllCharASLR     = 0x0040
		dllCharHighEnt  = 0x0020
		dllCharNX       = 0x0100
		dllCharCFG      = 0x4000
		secCodeExecRead = 0x60000020
		secInitDataRead = 0x40000040
	)

	buf := make([]byte, totalFileSize)
	// DOS Header
	buf[0] = 'M'
	buf[1] = 'Z'
	binary.LittleEndian.PutUint32(buf[0x3c:0x40], dosStubSize)

	// PE Signature
	off := dosStubSize
	copy(buf[off:off+4], []byte{'P', 'E', 0, 0})
	off += peSigSize

	// COFF File Header
	binary.LittleEndian.PutUint16(buf[off+0:off+2], 0x8664)          // IMAGE_FILE_MACHINE_AMD64
	binary.LittleEndian.PutUint16(buf[off+2:off+4], numSections)     // NumberOfSections
	binary.LittleEndian.PutUint32(buf[off+4:off+8], 1700000000)      // TimeDateStamp
	binary.LittleEndian.PutUint16(buf[off+16:off+18], optHeaderSize) // SizeOfOptionalHeader
	binary.LittleEndian.PutUint16(buf[off+18:off+20], 0x0022)        // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
	off += coffHeaderSize

	// Optional Header PE32+
	optStart := off
	binary.LittleEndian.PutUint16(buf[optStart+0:optStart+2], 0x20b) // PE32+ magic
	binary.LittleEndian.PutUint32(buf[optStart+16:optStart+20], textRVA)
	binary.LittleEndian.PutUint64(buf[optStart+24:optStart+32], imageBase)
	binary.LittleEndian.PutUint32(buf[optStart+32:optStart+36], secAlign)
	binary.LittleEndian.PutUint32(buf[optStart+36:optStart+40], fileAlign)
	binary.LittleEndian.PutUint32(buf[optStart+56:optStart+60], sizeOfImage)
	binary.LittleEndian.PutUint32(buf[optStart+60:optStart+64], textRawOff)
	binary.LittleEndian.PutUint16(buf[optStart+68:optStart+70], 3) // Windows CUI
	binary.LittleEndian.PutUint16(buf[optStart+70:optStart+72], dllCharASLR|dllCharHighEnt|dllCharNX|dllCharCFG)
	binary.LittleEndian.PutUint32(buf[optStart+108:optStart+112], 16) // NumberOfRvaAndSizes
	off += optHeaderSize

	// Section 1: .text
	copy(buf[off:off+8], []byte(".text\x00\x00\x00"))
	binary.LittleEndian.PutUint32(buf[off+8:off+12], textRawSize)
	binary.LittleEndian.PutUint32(buf[off+12:off+16], textRVA)
	binary.LittleEndian.PutUint32(buf[off+16:off+20], textRawSize)
	binary.LittleEndian.PutUint32(buf[off+20:off+24], textRawOff)
	binary.LittleEndian.PutUint32(buf[off+36:off+40], secCodeExecRead)
	off += secHeaderSize

	// Section 2: .rdata
	copy(buf[off:off+8], []byte(".rdata\x00\x00"))
	binary.LittleEndian.PutUint32(buf[off+8:off+12], rdataRawSize)
	binary.LittleEndian.PutUint32(buf[off+12:off+16], rdataRVA)
	binary.LittleEndian.PutUint32(buf[off+16:off+20], rdataRawSize)
	binary.LittleEndian.PutUint32(buf[off+20:off+24], rdataRawOff)
	binary.LittleEndian.PutUint32(buf[off+36:off+40], secInitDataRead)

	// .text stub instructions (ret)
	buf[textRawOff] = 0xc3

	// .rdata strings
	payload := extraStrings
	if len(payload) == 0 {
		payload = []byte("https://api.example.com/v2/desktop/sign\x00X-Desktop-Sign\x00")
	}
	copy(buf[rdataRawOff:rdataRawOff+min(len(payload), rdataRawSize)], payload)
	return buf
}

func buildSyntheticTestASAR(t *testing.T, files map[string][]byte) []byte {
	t.Helper()

	type fileNode struct {
		Size   int    `json:"size"`
		Offset string `json:"offset"`
	}
	root := map[string]any{"files": map[string]any{}}
	var body bytes.Buffer

	for relPath, content := range files {
		parts := strings.Split(strings.TrimPrefix(relPath, "/"), "/")
		cur := root["files"].(map[string]any)
		for i := 0; i < len(parts)-1; i++ {
			sub, ok := cur[parts[i]].(map[string]any)
			if !ok {
				sub = map[string]any{"files": map[string]any{}}
				cur[parts[i]] = sub
			}
			cur = sub["files"].(map[string]any)
		}
		offset := body.Len()
		body.Write(content)
		cur[parts[len(parts)-1]] = fileNode{
			Size:   len(content),
			Offset: fmt.Sprintf("%d", offset),
		}
	}

	jsonBytes, err := json.Marshal(root)
	if err != nil {
		t.Fatalf("marshal asar header: %v", err)
	}
	// Chromium Pickle framing:
	// [0:4]   uint32 = 4 (size pickle payload size)
	// [4:8]   uint32 = headerSize (size of string pickle)
	// [8:12]  uint32 = stringPicklePayloadSize (4 + alignedLen)
	// [12:16] uint32 = len(jsonBytes)
	// [16:]   jsonBytes + padding to 4 bytes
	pad := (4 - (len(jsonBytes) % 4)) % 4
	strPicklePayload := uint32(4 + len(jsonBytes) + pad)
	headerSize := uint32(4) + strPicklePayload

	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint32(4))
	_ = binary.Write(&out, binary.LittleEndian, headerSize)
	_ = binary.Write(&out, binary.LittleEndian, strPicklePayload)
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(jsonBytes)))
	out.Write(jsonBytes)
	if pad > 0 {
		out.Write(make([]byte, pad))
	}
	out.Write(body.Bytes())
	return out.Bytes()
}

func buildSyntheticTestMachO64(t *testing.T, dylib string) []byte {
	t.Helper()

	const (
		headerSize   = 32
		lcLoadDylib  = 0xC
		dylibHdrSize = 24
		mhPIE        = 0x200000
		mhExecute    = 2
		cpuArm64     = uint32(macho.CpuArm64)
		cpuSubAll    = 0
	)
	nameBytes := append([]byte(dylib), 0)
	cmdSize := dylibHdrSize + len(nameBytes)
	if rem := cmdSize % 8; rem != 0 {
		cmdSize += 8 - rem
	}

	buf := make([]byte, headerSize+cmdSize+256)
	binary.LittleEndian.PutUint32(buf[0:4], macho.Magic64)
	binary.LittleEndian.PutUint32(buf[4:8], cpuArm64)
	binary.LittleEndian.PutUint32(buf[8:12], cpuSubAll)
	binary.LittleEndian.PutUint32(buf[12:16], mhExecute)
	binary.LittleEndian.PutUint32(buf[16:20], 1)               // ncmds
	binary.LittleEndian.PutUint32(buf[20:24], uint32(cmdSize)) // sizeofcmds
	binary.LittleEndian.PutUint32(buf[24:28], mhPIE)           // flags

	// LC_LOAD_DYLIB
	lc := buf[headerSize : headerSize+cmdSize]
	binary.LittleEndian.PutUint32(lc[0:4], lcLoadDylib)
	binary.LittleEndian.PutUint32(lc[4:8], uint32(cmdSize))
	binary.LittleEndian.PutUint32(lc[8:12], dylibHdrSize) // name offset
	copy(lc[dylibHdrSize:], nameBytes)

	copy(buf[headerSize+cmdSize:], []byte("https://api.macdemo.example.com/v1/token\x00"))
	return buf
}

func buildSyntheticTestMacApp(t *testing.T, dir string) (appBundlePath, asarPath string) {
	t.Helper()

	appBundlePath = filepath.Join(dir, "ElectronDemo.app")
	macOSDir := filepath.Join(appBundlePath, "Contents", "MacOS")
	resDir := filepath.Join(appBundlePath, "Contents", "Resources")
	if err := os.MkdirAll(macOSDir, 0o755); err != nil {
		t.Fatalf("mkdir macOSDir: %v", err)
	}
	if err := os.MkdirAll(resDir, 0o755); err != nil {
		t.Fatalf("mkdir resDir: %v", err)
	}

	plistXML := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleName</key>
	<string>ElectronDemo</string>
	<key>CFBundleIdentifier</key>
	<string>com.example.electrondemo</string>
	<key>CFBundleVersion</key>
	<string>42</string>
	<key>CFBundleShortVersionString</key>
	<string>1.2.3</string>
	<key>CFBundleExecutable</key>
	<string>ElectronDemo</string>
	<key>LSMinimumSystemVersion</key>
	<string>13.0</string>
</dict>
</plist>`
	if err := os.WriteFile(filepath.Join(appBundlePath, "Contents", "Info.plist"), []byte(plistXML), 0o644); err != nil {
		t.Fatalf("write Info.plist: %v", err)
	}

	machoData := buildSyntheticTestMachO64(t, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation")
	if err := os.WriteFile(filepath.Join(macOSDir, "ElectronDemo"), machoData, 0o755); err != nil {
		t.Fatalf("write main binary: %v", err)
	}

	asarData := buildSyntheticTestASAR(t, map[string][]byte{
		"package.json": []byte(`{"name":"electron-demo","main":"src/main.js","version":"1.2.3"}`),
		"src/main.js":  []byte("const api = 'https://api.electron.example.com/sign';\nconst token = 'sk-secret-value-1234567890abcdef';\nconsole.log(api);\n"),
	})
	asarPath = filepath.Join(resDir, "app.asar")
	if err := os.WriteFile(asarPath, asarData, 0o644); err != nil {
		t.Fatalf("write app.asar: %v", err)
	}
	return appBundlePath, asarPath
}

// 1x1 transparent PNG bytes.
var validTestPNG = []byte{
	0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
	0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
	0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
	0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
	0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41,
	0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
	0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00,
	0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
	0x42, 0x60, 0x82,
}

// Minimal valid GIF89a 1x1 bytes.
var validTestGIF = []byte{
	'G', 'I', 'F', '8', '9', 'a', 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00,
	0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0x2c, 0x00, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
}

// ==================== 1. Desktop Toolkit RPC Tests ====================

func TestDesktopGUIRPCs_PE_MacOS_ASAR_Processes_Proxy(t *testing.T) {
	app := newTestExpertToolsApp(t)
	app.ctx = context.Background()
	app.settings["proxy_addr"] = "0.0.0.0:9191"
	app.settings["proxy_port"] = "9191"

	// 1. ProbeDesktopToolchain
	tc := app.ProbeDesktopToolchain()
	if tc.HostOS == "" || tc.TotalCount == 0 || len(tc.Tools) != tc.TotalCount {
		t.Fatalf("unexpected ProbeDesktopToolchain result: %+v", tc)
	}

	// 2. AnalyzePEBinary (direct path + Package Vault ID resolution)
	tmpDir := t.TempDir()
	pePath := filepath.Join(tmpDir, "demo_client.exe")
	if err := os.WriteFile(pePath, buildSyntheticTestPE64(t, nil), 0o644); err != nil {
		t.Fatalf("write synthetic PE: %v", err)
	}
	peRep, err := app.AnalyzePEBinary(pePath)
	if err != nil {
		t.Fatalf("AnalyzePEBinary: %v", err)
	}
	if peRep.Arch != "x64" || !peRep.Is64Bit || !peRep.Mitigations.ASLR || !peRep.Mitigations.DEPNX || !peRep.Mitigations.CFG {
		t.Fatalf("unexpected PE report: arch=%s 64bit=%v mitigations=%+v", peRep.Arch, peRep.Is64Bit, peRep.Mitigations)
	}
	if len(peRep.Sections) != 2 {
		t.Fatalf("expected 2 PE sections, got %d", len(peRep.Sections))
	}

	importedPE, err := app.ImportPackage(pkgvault.ImportRequest{
		FilePath:      pePath,
		CopyIntoVault: true,
	})
	if err != nil {
		t.Fatalf("ImportPackage PE: %v", err)
	}
	peRepByID, err := app.AnalyzePEBinary(importedPE.ID)
	if err != nil || peRepByID.Arch != "x64" {
		t.Fatalf("AnalyzePEBinary by vault ID: rep=%+v err=%v", peRepByID, err)
	}

	if _, err := app.AnalyzePEBinary(""); err == nil {
		t.Fatalf("expected error on empty PE path")
	}

	// 3. AnalyzeMacAppBundle + ASAR (direct .asar, .app dir, and Vault ID)
	appBundlePath, asarPath := buildSyntheticTestMacApp(t, tmpDir)
	macRep, err := app.AnalyzeMacAppBundle(appBundlePath)
	if err != nil {
		t.Fatalf("AnalyzeMacAppBundle: %v", err)
	}
	if macRep.AppName != "ElectronDemo" || macRep.BundleID != "com.example.electrondemo" || !macRep.IsElectron {
		t.Fatalf("unexpected macOS report: %+v", macRep)
	}
	if macRep.ASARPath != asarPath {
		t.Fatalf("ASARPath = %q, want %q", macRep.ASARPath, asarPath)
	}
	if !macRep.Mitigations.PIE {
		t.Fatalf("expected PIE=true on synthetic Mach-O")
	}

	// ListASARFiles via .app directory
	entriesFromApp, err := app.ListASARFiles(appBundlePath)
	if err != nil || len(entriesFromApp) != 2 {
		t.Fatalf("ListASARFiles(.app) = (%d entries, %v), want 2", len(entriesFromApp), err)
	}

	// Import .asar into Package Vault and test List/Read/Unpack by Vault ID
	importedASAR, err := app.ImportPackage(pkgvault.ImportRequest{
		FilePath:      asarPath,
		CopyIntoVault: true,
	})
	if err != nil {
		t.Fatalf("ImportPackage ASAR: %v", err)
	}

	entriesByID, err := app.ListASARFiles(importedASAR.ID)
	if err != nil || len(entriesByID) != 2 {
		t.Fatalf("ListASARFiles(vaultID) = (%d entries, %v), want 2", len(entriesByID), err)
	}

	pkgJSON, err := app.ReadASAREntry(importedASAR.ID, "package.json")
	if err != nil || !strings.Contains(pkgJSON, "electron-demo") {
		t.Fatalf("ReadASAREntry(package.json) = (%q, %v)", pkgJSON, err)
	}
	if _, err := app.ReadASAREntry(importedASAR.ID, "../escape.js"); err == nil {
		t.Fatalf("expected traversal rejection in ReadASAREntry")
	}

	unpackRes, err := app.UnpackASAR(importedASAR.ID)
	if err != nil {
		t.Fatalf("UnpackASAR: %v", err)
	}
	if unpackRes.FileCount != 2 {
		t.Fatalf("UnpackASAR FileCount = %d, want 2", unpackRes.FileCount)
	}
	expectedPrefix := filepath.Join(app.capBaseDir(), "pkgvault", "unpacked")
	if !strings.HasPrefix(unpackRes.OutDir, expectedPrefix) {
		t.Fatalf("UnpackASAR OutDir = %q, want prefix %q", unpackRes.OutDir, expectedPrefix)
	}
	if _, err := os.Stat(filepath.Join(unpackRes.OutDir, "src", "main.js")); err != nil {
		t.Fatalf("expected unpacked src/main.js on disk: %v", err)
	}

	// 4. ListLocalProcesses
	procs, err := app.ListLocalProcesses("")
	if err != nil {
		t.Fatalf("ListLocalProcesses: %v", err)
	}
	if len(procs) == 0 {
		t.Fatalf("expected at least 1 local process")
	}

	// 5. GetDesktopProxySetup (normalizes 0.0.0.0:9191 -> 127.0.0.1:9191 + real CA path)
	macSetup, err := app.GetDesktopProxySetup("macos")
	if err != nil {
		t.Fatalf("GetDesktopProxySetup(macos): %v", err)
	}
	if macSetup.ProxyAddr != "127.0.0.1:9191" {
		t.Fatalf("macOS ProxyAddr = %q, want 127.0.0.1:9191", macSetup.ProxyAddr)
	}
	if !strings.HasPrefix(macSetup.CACertPath, app.capBaseDir()) {
		t.Fatalf("CACertPath = %q, expected under %q", macSetup.CACertPath, app.capBaseDir())
	}
	if len(macSetup.Commands) == 0 {
		t.Fatalf("expected macOS onboarding commands")
	}

	winSetup, err := app.GetDesktopProxySetup("windows")
	if err != nil || winSetup.Platform != "windows" || winSetup.ProxyAddr != "127.0.0.1:9191" || len(winSetup.Commands) == 0 {
		t.Fatalf("unexpected Windows setup: %+v err=%v", winSetup, err)
	}

	// 6. ToggleMacOSProxy rejects invalid service names safely without touching host settings
	if _, err := app.ToggleMacOSProxy("--bad-flag", true); err == nil {
		t.Fatalf("expected ToggleMacOSProxy to reject invalid service name")
	}
}

// ==================== 2. iOS Companion Toolkit RPC Tests ====================

func TestIOSCompanionGUIRPCs_Toolchain_MobileConfig_Validation(t *testing.T) {
	app := newTestExpertToolsApp(t)
	app.ctx = context.Background()
	app.settings["proxy_port"] = "8888"

	// 1. ProbeIOSToolchain
	tc := app.ProbeIOSToolchain()
	if !tc.MachOReady || tc.TotalCount == 0 || len(tc.Tools) != tc.TotalCount {
		t.Fatalf("unexpected ProbeIOSToolchain: %+v", tc)
	}

	// 2. GenerateIOSMobileConfig (CA-only)
	caOnly, err := app.GenerateIOSMobileConfig("IgnoredWhenDisabled", false)
	if err != nil {
		t.Fatalf("GenerateIOSMobileConfig(CA-only): %v", err)
	}
	if caOnly.IncludesWiFiProxy || caOnly.SHA256 == "" || !strings.Contains(caOnly.Content, "com.apple.security.root") {
		t.Fatalf("unexpected CA-only mobileconfig: %+v", caOnly)
	}

	// 3. GenerateIOSMobileConfig (CA + Wi-Fi HTTP proxy with XML escaping)
	withProxy, err := app.GenerateIOSMobileConfig("Corp <Lab> & WiFi", true)
	if err != nil {
		t.Fatalf("GenerateIOSMobileConfig(withProxy): %v", err)
	}
	if !withProxy.IncludesWiFiProxy {
		t.Fatalf("expected IncludesWiFiProxy=true")
	}
	if !strings.Contains(withProxy.Content, "Corp &lt;Lab&gt; &amp; WiFi") {
		t.Fatalf("expected XML-escaped Wi-Fi SSID in mobileconfig")
	}
	if !strings.Contains(withProxy.Content, "<integer>8888</integer>") {
		t.Fatalf("expected configured proxy port 8888 in mobileconfig")
	}

	// 4. ListIOSDevices runs gracefully regardless of Xcode/libimobiledevice availability
	devs, err := app.ListIOSDevices()
	if err != nil {
		t.Fatalf("ListIOSDevices should degrade gracefully, got err: %v", err)
	}
	if devs == nil {
		t.Fatalf("ListIOSDevices returned nil slice")
	}

	// 5. Validation guards on UDID / bundle ID
	if _, err := app.ListIOSApps("-invalid-udid", true); err == nil {
		t.Fatalf("expected ListIOSApps to reject invalid UDID")
	}
	if _, err := app.InstallIOSSimulatorCA("../escape"); err == nil {
		t.Fatalf("expected InstallIOSSimulatorCA to reject invalid UDID")
	}
	if err := app.LaunchIOSSimulatorApp("12345678-1234-1234-1234-1234567890AB", "-bad bundle!"); err == nil {
		t.Fatalf("expected LaunchIOSSimulatorApp to reject invalid bundle ID")
	}
	if _, err := app.CaptureIOSSyslog("bad!", true, "", 50); err == nil {
		t.Fatalf("expected CaptureIOSSyslog to reject invalid UDID")
	}
}

// ==================== 3. Package Download Manager RPC Tests ====================

func TestPackageDownloadManagerGUIRPCs_LifecycleAndEvents(t *testing.T) {
	// 1. Default App enforces SSRF block on loopback URLs.
	strictApp := newTestExpertToolsApp(t)
	strictApp.ctx = context.Background()
	defer strictApp.Shutdown(context.Background())

	if _, err := strictApp.EnqueuePackageDownload(pkgvault.DownloadEnqueueRequest{
		URL: "http://127.0.0.1:1/secret.apk",
	}); err == nil {
		t.Fatalf("expected strict DownloadManager to reject loopback URL by default")
	}

	// 2. Hermetic loopback DownloadManager test covering all 6 RPCs + Wails progress events.
	app := newTestExpertToolsApp(t)
	app.ctx = context.Background()
	app.downloadMgrAllowLoopback = true
	defer app.Shutdown(context.Background())

	var evMu sync.Mutex
	var events []pkgvault.DownloadTask
	app.events.SetEmitter(func(event string, data ...interface{}) {
		if event != EventPkgVaultDownloadProgress || len(data) == 0 {
			return
		}
		if task, ok := data[0].(pkgvault.DownloadTask); ok {
			evMu.Lock()
			events = append(events, task)
			evMu.Unlock()
		}
	})

	apkSrc := filepath.Join(t.TempDir(), "dlmgr_demo.apk")
	writePkgVaultTestAPK(t, apkSrc, "com.example.dlmgr", "DLMgr Demo")
	apkBytes, err := os.ReadFile(apkSrc)
	if err != nil {
		t.Fatalf("read test apk: %v", err)
	}
	sum := sha256.Sum256(apkBytes)
	expectedSHA := hex.EncodeToString(sum[:])

	var flakyAttempts atomic.Int32
	slowStarted := make(chan struct{}, 1)
	slowRelease := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app.apk":
			w.Header().Set("Content-Disposition", `attachment; filename="dlmgr_demo.apk"`)
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(apkBytes)))
			_, _ = w.Write(apkBytes)
		case "/flaky.bin":
			if flakyAttempts.Add(1) == 1 {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			payload := []byte("recovered-download-payload")
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
			_, _ = w.Write(payload)
		case "/slow.bin":
			w.Header().Set("Content-Length", "1048576")
			w.WriteHeader(http.StatusOK)
			if fl, ok := w.(http.Flusher); ok {
				_, _ = w.Write([]byte("partial-chunk"))
				fl.Flush()
			}
			select {
			case slowStarted <- struct{}{}:
			default:
			}
			select {
			case <-r.Context().Done():
			case <-slowRelease:
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer func() {
		close(slowRelease)
		srv.Close()
	}()

	// Enqueue with auto_import=true and expected SHA-256
	task, err := app.EnqueuePackageDownload(pkgvault.DownloadEnqueueRequest{
		URL:            srv.URL + "/app.apk",
		Platform:       "android",
		Category:       pkgvault.CategoryDemo,
		ExpectedSHA256: expectedSHA,
	})
	if err != nil || task == nil || task.ID == "" {
		t.Fatalf("EnqueuePackageDownload: task=%+v err=%v", task, err)
	}

	waitTaskStatus := func(id string, want pkgvault.DownloadTaskStatus) pkgvault.DownloadTask {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			list, lErr := app.ListPackageDownloads()
			if lErr == nil {
				for _, item := range list {
					if item.ID == id && item.Status == want {
						return item
					}
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		list, _ := app.ListPackageDownloads()
		t.Fatalf("timed out waiting for task %s to reach %s; tasks=%+v", id, want, list)
		return pkgvault.DownloadTask{}
	}

	doneTask := waitTaskStatus(task.ID, pkgvault.DownloadTaskCompleted)
	if doneTask.SHA256 != expectedSHA || doneTask.PackageID == "" {
		t.Fatalf("unexpected completed task: %+v", doneTask)
	}
	if pkgItem, gErr := app.GetPackage(doneTask.PackageID); gErr != nil || pkgItem.PackageName != "com.example.dlmgr" {
		t.Fatalf("expected auto-imported package in vault: item=%+v err=%v", pkgItem, gErr)
	}

	evMu.Lock()
	gotEventCount := len(events)
	evMu.Unlock()
	if gotEventCount == 0 {
		t.Fatalf("expected %s Wails progress events, got 0", EventPkgVaultDownloadProgress)
	}

	// Cancel test on slow endpoint
	autoImportFalse := false
	slowTask, err := app.EnqueuePackageDownload(pkgvault.DownloadEnqueueRequest{
		URL:        srv.URL + "/slow.bin",
		AutoImport: &autoImportFalse,
	})
	if err != nil {
		t.Fatalf("enqueue slow: %v", err)
	}
	select {
	case <-slowStarted:
	case <-time.After(5 * time.Second):
		t.Fatalf("slow download did not start in time")
	}
	if !app.CancelPackageDownload(slowTask.ID) {
		t.Fatalf("expected CancelPackageDownload to return true")
	}
	waitTaskStatus(slowTask.ID, pkgvault.DownloadTaskCancelled)

	// Retry test on flaky endpoint (fails first, succeeds on retry)
	flakyTask, err := app.EnqueuePackageDownload(pkgvault.DownloadEnqueueRequest{
		URL:        srv.URL + "/flaky.bin",
		AutoImport: &autoImportFalse,
	})
	if err != nil {
		t.Fatalf("enqueue flaky: %v", err)
	}
	waitTaskStatus(flakyTask.ID, pkgvault.DownloadTaskFailed)
	retried, err := app.RetryPackageDownload(flakyTask.ID)
	if err != nil || retried == nil {
		t.Fatalf("RetryPackageDownload: retried=%+v err=%v", retried, err)
	}
	retriedDone := waitTaskStatus(flakyTask.ID, pkgvault.DownloadTaskCompleted)
	if retriedDone.FilePath == "" {
		t.Fatalf("expected completed retried task FilePath")
	}

	// Remove with deleteFile=true
	if !app.RemovePackageDownload(retriedDone.ID, true) {
		t.Fatalf("expected RemovePackageDownload to return true")
	}
	if _, err := os.Stat(retriedDone.FilePath); !os.IsNotExist(err) {
		t.Fatalf("expected RemovePackageDownload(deleteFile=true) to remove file %s", retriedDone.FilePath)
	}

	// ClearCompletedPackageDownloads clears remaining terminal tasks (doneTask + slowTask)
	cleared := app.ClearCompletedPackageDownloads()
	if cleared < 2 {
		t.Fatalf("ClearCompletedPackageDownloads = %d, want >= 2", cleared)
	}
	remaining, err := app.ListPackageDownloads()
	if err != nil || len(remaining) != 0 {
		t.Fatalf("expected 0 remaining tasks after clear, got %d (err=%v)", len(remaining), err)
	}
}

// ==================== 4. Multimodal Image Context & One-Shot Tests ====================

func TestReadLocalImageBase64_AndOneShotContextImages(t *testing.T) {
	app := newTestAIAgentApp(t)
	tmpDir := t.TempDir()

	// Valid PNG
	pngPath := filepath.Join(tmpDir, "screen.png")
	if err := os.WriteFile(pngPath, validTestPNG, 0o644); err != nil {
		t.Fatalf("write png: %v", err)
	}
	res, err := app.ReadLocalImageBase64(pngPath)
	if err != nil {
		t.Fatalf("ReadLocalImageBase64(png): %v", err)
	}
	if res["name"] != "screen.png" || res["mime_type"] != "image/png" || res["path"] != pngPath {
		t.Fatalf("unexpected PNG metadata: %+v", res)
	}
	if res["size_bytes"] != int64(len(validTestPNG)) {
		t.Fatalf("size_bytes = %v, want %d", res["size_bytes"], len(validTestPNG))
	}
	b64, _ := res["data_base64"].(string)
	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || !bytes.Equal(decoded, validTestPNG) {
		t.Fatalf("base64 round-trip mismatch: err=%v", err)
	}

	// Valid GIF
	gifPath := filepath.Join(tmpDir, "anim.gif")
	if err := os.WriteFile(gifPath, validTestGIF, 0o644); err != nil {
		t.Fatalf("write gif: %v", err)
	}
	gifRes, err := app.ReadLocalImageBase64(gifPath)
	if err != nil || gifRes["mime_type"] != "image/gif" {
		t.Fatalf("ReadLocalImageBase64(gif): res=%+v err=%v", gifRes, err)
	}

	// Rejection cases
	if _, err := app.ReadLocalImageBase64(tmpDir); err == nil {
		t.Fatalf("expected directory rejection")
	}
	emptyPath := filepath.Join(tmpDir, "empty.png")
	_ = os.WriteFile(emptyPath, nil, 0o644)
	if _, err := app.ReadLocalImageBase64(emptyPath); err == nil {
		t.Fatalf("expected empty file rejection")
	}
	spoofPath := filepath.Join(tmpDir, "spoof.png")
	_ = os.WriteFile(spoofPath, []byte("plain text pretending to be png"), 0o644)
	if _, err := app.ReadLocalImageBase64(spoofPath); err == nil {
		t.Fatalf("expected spoofed text-as-png rejection")
	}
	svgPath := filepath.Join(tmpDir, "vector.svg")
	_ = os.WriteFile(svgPath, []byte("<svg></svg>"), 0o644)
	if _, err := app.ReadLocalImageBase64(svgPath); err == nil {
		t.Fatalf("expected svg rejection")
	}
	oversizePath := filepath.Join(tmpDir, "huge.png")
	hugeBuf := make([]byte, ai.MaxImageAttachmentBytes+16)
	copy(hugeBuf, validTestPNG)
	_ = os.WriteFile(oversizePath, hugeBuf, 0o644)
	if _, err := app.ReadLocalImageBase64(oversizePath); err == nil {
		t.Fatalf("expected >4 MiB oversize image rejection")
	}

	// StartOneShotReverse rejects invalid MIME upfront
	if _, err := app.StartOneShotReverse(ai.OneShotReverseRequest{
		Goal: "Reverse checkout signature",
		ContextImages: []ai.ImageAttachment{
			{Name: "bad.svg", MimeType: "image/svg+xml", DataBase64: base64.StdEncoding.EncodeToString([]byte("<svg/>"))},
		},
	}); err == nil {
		t.Fatalf("expected StartOneShotReverse to reject invalid MIME upfront")
	}

	// StartAISwarm rejects >6 attachments upfront
	tooMany := make([]ai.ImageAttachment, ai.MaxImageAttachments+1)
	for i := range tooMany {
		tooMany[i] = ai.ImageAttachment{
			MimeType:   "image/png",
			DataBase64: base64.StdEncoding.EncodeToString(validTestPNG),
		}
	}
	if _, err := app.StartAISwarm(ai.SwarmRunRequest{
		Goal:          "Analyze screenshot",
		ContextImages: tooMany,
	}); err == nil {
		t.Fatalf("expected StartAISwarm to reject >6 attachments upfront")
	}

	// End-to-end multimodal forwarding via StartOneShotReverse -> mock OpenAI server
	var sawMultimodal atomic.Bool
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []json.RawMessage `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err == nil {
			for _, rawMsg := range body.Messages {
				if strings.Contains(string(rawMsg), "image_url") && strings.Contains(string(rawMsg), "data:image/png;base64,") {
					sawMultimodal.Store(true)
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{
			"id":    "chatcmpl-mp-img",
			"model": "gpt-4o-mini",
			"choices": []map[string]any{
				{
					"index": 0,
					"message": map[string]any{
						"role":    "assistant",
						"content": `{"action":"finish","summary":"Visual target analyzed cleanly.","verdict":"confirmed","confidence":0.9}`,
					},
					"finish_reason": "stop",
				},
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer mockLLM.Close()

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "mock-vision",
		Name:     "Mock Vision",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  mockLLM.URL,
		APIKey:   "sk-test-vision-key",
		Model:    "gpt-4o-mini",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	if err := app.SetActiveAIProfile("mock-vision"); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}

	sess, err := app.StartOneShotReverse(ai.OneShotReverseRequest{
		CaseID: "case-oneshot-multimodal",
		Goal:   "Inspect login screen screenshot for signature parameters",
		IntelPolicy: &ai.SwarmIntelPolicy{
			Enabled: false,
		},
		ContextImages: []ai.ImageAttachment{
			{
				Name:       "login.png",
				MimeType:   "image/png",
				DataBase64: "data:image/png;base64," + base64.StdEncoding.EncodeToString(validTestPNG),
				Note:       "Login button triggers X-Sign request",
			},
		},
	})
	if err != nil {
		t.Fatalf("StartOneShotReverse(valid image): %v", err)
	}
	if sess == nil {
		t.Fatalf("expected non-nil SwarmSession")
	}
	if !app.waitAISwarm("case-oneshot-multimodal", 10*time.Second) {
		t.Fatalf("swarm did not finish within timeout")
	}
	if !sawMultimodal.Load() {
		t.Fatalf("expected outbound OpenAI request to include multimodal image_url payload")
	}

	// Persisted session must keep attachment metadata with DataBase64 stripped
	loaded, err := app.GetAISwarmSession("case-oneshot-multimodal")
	if err != nil {
		t.Fatalf("GetAISwarmSession: %v", err)
	}
	if len(loaded.ContextImages) != 1 || loaded.ContextImages[0].Name != "login.png" || loaded.ContextImages[0].DataBase64 != "" {
		t.Fatalf("expected persisted session ContextImages metadata with stripped base64, got %+v", loaded.ContextImages)
	}
}

// ==================== 5. Frida Local Desktop Support Test ====================

func TestFridaLocalDesktopProcessListFallback(t *testing.T) {
	app := newTestExpertToolsApp(t)
	app.ctx = context.Background()

	procs, err := app.ListFridaProcesses("local", "127.0.0.1:27042")
	if err != nil {
		t.Fatalf("ListFridaProcesses(local): %v", err)
	}
	if len(procs) == 0 {
		t.Fatalf("expected local desktop processes from ListFridaProcesses(\"local\")")
	}
}

// ==================== 6. 5 New Bounded AI Expert Tools Tests ====================

func TestFiveNewMultiPlatformAIExpertAndCopilotTools(t *testing.T) {
	app := newTestExpertToolsApp(t)
	app.ctx = context.Background()

	// Verify 36 expert tools and 22 read-only Copilot tools include all 5 new tools
	allSpecs := AllExpertToolSpecs()
	if len(allSpecs) != 36 {
		t.Fatalf("AllExpertToolSpecs() len = %d, want 36", len(allSpecs))
	}
	copilotSpecs := copilotToolSpecs()
	if len(copilotSpecs) != 22 {
		t.Fatalf("copilotToolSpecs() len = %d, want 22", len(copilotSpecs))
	}

	newToolNames := []string{"pe_analyze", "macos_app_analyze", "asar_read", "ios_devices", "ios_apps"}
	hasIn := func(list []ai.AgentToolSpec, name string) bool {
		for _, s := range list {
			if s.Name == name {
				return true
			}
		}
		return false
	}
	for _, name := range newToolNames {
		if !hasIn(allSpecs, name) {
			t.Errorf("AllExpertToolSpecs() missing %q", name)
		}
		if !hasIn(copilotSpecs, name) {
			t.Errorf("copilotToolSpecs() missing %q", name)
		}
	}

	tmpDir := t.TempDir()
	pePath := filepath.Join(tmpDir, "tool_test.exe")
	if err := os.WriteFile(pePath, buildSyntheticTestPE64(t, nil), 0o644); err != nil {
		t.Fatalf("write PE: %v", err)
	}
	appBundlePath, _ := buildSyntheticTestMacApp(t, tmpDir)

	toolCtx := newAgentToolContext(ai.AgentRunRequest{CaseID: "case-mp-tools"})
	expertHandler := app.makeAllExpertToolHandler(toolCtx)
	copilotHandler := app.makeCopilotToolHandler(toolCtx, ai.CopilotChatRequest{CaseID: "case-mp-tools"})

	// 1. pe_analyze (expert + copilot)
	for label, handler := range map[string]ai.AgentToolHandler{"expert": expertHandler, "copilot": copilotHandler} {
		out, err := handler(context.Background(), ai.AgentToolCall{
			Tool: "pe_analyze",
			Args: map[string]any{"file_path": pePath},
		})
		if err != nil {
			t.Fatalf("%s pe_analyze failed: %v", label, err)
		}
		if len(out) > maxREToolOutputBytes {
			t.Fatalf("%s pe_analyze exceeded %d bytes: %d", label, maxREToolOutputBytes, len(out))
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatalf("%s pe_analyze invalid JSON: %v", label, err)
		}
		if parsed["arch"] != "x64" {
			t.Fatalf("%s pe_analyze arch = %v, want x64", label, parsed["arch"])
		}
	}

	// 2. macos_app_analyze (expert + copilot)
	for label, handler := range map[string]ai.AgentToolHandler{"expert": expertHandler, "copilot": copilotHandler} {
		out, err := handler(context.Background(), ai.AgentToolCall{
			Tool: "macos_app_analyze",
			Args: map[string]any{"file_path": appBundlePath},
		})
		if err != nil {
			t.Fatalf("%s macos_app_analyze failed: %v", label, err)
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatalf("%s macos_app_analyze invalid JSON: %v", label, err)
		}
		if parsed["bundle_id"] != "com.example.electrondemo" || parsed["is_electron"] != true {
			t.Fatalf("%s macos_app_analyze unexpected output: %+v", label, parsed)
		}
	}

	// 3. asar_read (list + read + secret redaction + read-only enforcement)
	listOut, err := expertHandler(context.Background(), ai.AgentToolCall{
		Tool: "asar_read",
		Args: map[string]any{"action": "list", "target": appBundlePath},
	})
	if err != nil {
		t.Fatalf("asar_read list failed: %v", err)
	}
	if !strings.Contains(listOut, "package.json") || !strings.Contains(listOut, "src/main.js") {
		t.Fatalf("asar_read list missing entries: %s", listOut)
	}

	readOut, err := copilotHandler(context.Background(), ai.AgentToolCall{
		Tool: "asar_read",
		Args: map[string]any{"action": "read", "target": appBundlePath, "entry_path": "src/main.js"},
	})
	if err != nil {
		t.Fatalf("asar_read read failed: %v", err)
	}
	if !strings.Contains(readOut, "api.electron.example.com/sign") {
		t.Fatalf("asar_read read missing expected JS content: %s", readOut)
	}
	if strings.Contains(readOut, "sk-secret-value-1234567890abcdef") {
		t.Fatalf("expected secret redaction in asar_read output, got raw secret: %s", readOut)
	}
	if _, err := copilotHandler(context.Background(), ai.AgentToolCall{
		Tool: "asar_read",
		Args: map[string]any{"action": "unpack", "target": appBundlePath},
	}); err == nil {
		t.Fatalf("expected asar_read to remain strictly read-only (reject unpack)")
	}

	// 4. ios_devices (expert + copilot)
	for label, handler := range map[string]ai.AgentToolHandler{"expert": expertHandler, "copilot": copilotHandler} {
		out, err := handler(context.Background(), ai.AgentToolCall{
			Tool: "ios_devices",
			Args: map[string]any{"include_toolchain": true},
		})
		if err != nil {
			t.Fatalf("%s ios_devices failed: %v", label, err)
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatalf("%s ios_devices invalid JSON: %v", label, err)
		}
		tcMap, ok := parsed["toolchain"].(map[string]any)
		if !ok || tcMap["macho_ready"] != true {
			t.Fatalf("%s ios_devices missing expected toolchain summary: %+v", label, parsed)
		}
	}

	// 5. ios_apps (missing udid / invalid udid validation in both expert & copilot)
	for label, handler := range map[string]ai.AgentToolHandler{"expert": expertHandler, "copilot": copilotHandler} {
		if _, err := handler(context.Background(), ai.AgentToolCall{
			Tool: "ios_apps",
			Args: map[string]any{},
		}); err == nil {
			t.Fatalf("%s ios_apps expected error on missing udid", label)
		}
		if _, err := handler(context.Background(), ai.AgentToolCall{
			Tool: "ios_apps",
			Args: map[string]any{"udid": "../bad-udid", "is_simulator": true},
		}); err == nil {
			t.Fatalf("%s ios_apps expected error on invalid udid", label)
		}
	}
}
