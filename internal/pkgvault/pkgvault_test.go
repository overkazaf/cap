package pkgvault

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"
)

// --- Synthetic Test Artifact Builders ---------------------------------------

func writeZipFile(t *testing.T, dst string, entries map[string][]byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(dst), err)
	}
	f, err := os.Create(dst)
	if err != nil {
		t.Fatalf("create zip %s: %v", dst, err)
	}
	defer f.Close()

	zw := zip.NewWriter(f)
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
		t.Fatalf("zip close %s: %v", dst, err)
	}
}

// buildSyntheticAXMLManifest builds a valid binary AXML document containing
// <manifest package="..." versionName="..." versionCode="...">,
// <uses-sdk minSdkVersion="..." targetSdkVersion="..."/>, and
// <application label="..."/>.
func buildSyntheticAXMLManifest(pkg, label, versionName string, versionCode, minSDK, targetSDK int32) []byte {
	poolStrings := []string{
		"manifest",
		"package",
		"versionName",
		"versionCode",
		"uses-sdk",
		"minSdkVersion",
		"targetSdkVersion",
		"application",
		"label",
		pkg,
		versionName,
		label,
	}

	var strData bytes.Buffer
	offsets := make([]uint32, len(poolStrings))
	for i, s := range poolStrings {
		offsets[i] = uint32(strData.Len())
		u16 := utf16.Encode([]rune(s))
		_ = binary.Write(&strData, binary.LittleEndian, uint16(len(u16)))
		for _, cu := range u16 {
			_ = binary.Write(&strData, binary.LittleEndian, cu)
		}
		_ = binary.Write(&strData, binary.LittleEndian, uint16(0))
	}
	for strData.Len()%4 != 0 {
		strData.WriteByte(0)
	}

	stringsStart := uint32(28 + 4*len(poolStrings))
	spSize := stringsStart + uint32(strData.Len())
	var sp bytes.Buffer
	_ = binary.Write(&sp, binary.LittleEndian, uint16(axmlResStringPoolType))
	_ = binary.Write(&sp, binary.LittleEndian, uint16(28))
	_ = binary.Write(&sp, binary.LittleEndian, spSize)
	_ = binary.Write(&sp, binary.LittleEndian, uint32(len(poolStrings)))
	_ = binary.Write(&sp, binary.LittleEndian, uint32(0)) // styleCount
	_ = binary.Write(&sp, binary.LittleEndian, uint32(0)) // flags (UTF-16)
	_ = binary.Write(&sp, binary.LittleEndian, stringsStart)
	_ = binary.Write(&sp, binary.LittleEndian, uint32(0)) // stylesStart
	for _, off := range offsets {
		_ = binary.Write(&sp, binary.LittleEndian, off)
	}
	sp.Write(strData.Bytes())

	type axmlAttr struct {
		nameIdx  int32
		rawIdx   int32
		dataType byte
		dataVal  uint32
	}
	buildStartElem := func(nameIdx int32, attrs []axmlAttr) []byte {
		chunkSize := uint32(16 + 20 + len(attrs)*20)
		var b bytes.Buffer
		_ = binary.Write(&b, binary.LittleEndian, uint16(axmlResXMLStartElem))
		_ = binary.Write(&b, binary.LittleEndian, uint16(16))
		_ = binary.Write(&b, binary.LittleEndian, chunkSize)
		_ = binary.Write(&b, binary.LittleEndian, uint32(1))
		_ = binary.Write(&b, binary.LittleEndian, int32(-1))
		_ = binary.Write(&b, binary.LittleEndian, int32(-1))
		_ = binary.Write(&b, binary.LittleEndian, nameIdx)
		_ = binary.Write(&b, binary.LittleEndian, uint16(20))
		_ = binary.Write(&b, binary.LittleEndian, uint16(20))
		_ = binary.Write(&b, binary.LittleEndian, uint16(len(attrs)))
		_ = binary.Write(&b, binary.LittleEndian, uint16(0))
		_ = binary.Write(&b, binary.LittleEndian, uint16(0))
		_ = binary.Write(&b, binary.LittleEndian, uint16(0))
		for _, a := range attrs {
			_ = binary.Write(&b, binary.LittleEndian, int32(-1))
			_ = binary.Write(&b, binary.LittleEndian, a.nameIdx)
			_ = binary.Write(&b, binary.LittleEndian, a.rawIdx)
			_ = binary.Write(&b, binary.LittleEndian, uint16(8))
			b.WriteByte(0)
			b.WriteByte(a.dataType)
			_ = binary.Write(&b, binary.LittleEndian, a.dataVal)
		}
		return b.Bytes()
	}

	manifestElem := buildStartElem(0, []axmlAttr{
		{nameIdx: 1, rawIdx: 9, dataType: axmlTypeString, dataVal: 9},
		{nameIdx: 2, rawIdx: 10, dataType: axmlTypeString, dataVal: 10},
		{nameIdx: 3, rawIdx: -1, dataType: axmlTypeIntDec, dataVal: uint32(versionCode)},
	})
	usesSDKElem := buildStartElem(4, []axmlAttr{
		{nameIdx: 5, rawIdx: -1, dataType: axmlTypeIntDec, dataVal: uint32(minSDK)},
		{nameIdx: 6, rawIdx: -1, dataType: axmlTypeIntDec, dataVal: uint32(targetSDK)},
	})
	appElem := buildStartElem(7, []axmlAttr{
		{nameIdx: 8, rawIdx: 11, dataType: axmlTypeString, dataVal: 11},
	})

	totalSize := uint32(8 + sp.Len() + len(manifestElem) + len(usesSDKElem) + len(appElem))
	var doc bytes.Buffer
	_ = binary.Write(&doc, binary.LittleEndian, uint16(axmlResXMLType))
	_ = binary.Write(&doc, binary.LittleEndian, uint16(8))
	_ = binary.Write(&doc, binary.LittleEndian, totalSize)
	doc.Write(sp.Bytes())
	doc.Write(manifestElem)
	doc.Write(usesSDKElem)
	doc.Write(appElem)
	return doc.Bytes()
}

// buildMinimalELF64 creates a valid 64-bit little-endian ELF shared object header.
func buildMinimalELF64(machine elf.Machine) []byte {
	buf := make([]byte, 64)
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_DYN))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint16(buf[52:54], 64) // ehsize
	return buf
}

// buildMinimalMachO64 creates a valid 64-bit ARM64 Mach-O binary with optional
// FairPlay cryptid and linked dylib load commands.
func buildMinimalMachO64(cryptID uint32, dylibs []string) []byte {
	const (
		lcLoadDylib        = 0x0c
		lcEncryptionInfo64 = 0x2c
		lcBuildVersion     = 0x32
	)
	var cmds bytes.Buffer
	ncmds := uint32(0)

	// LC_ENCRYPTION_INFO_64 (24 bytes).
	_ = binary.Write(&cmds, binary.LittleEndian, uint32(lcEncryptionInfo64))
	_ = binary.Write(&cmds, binary.LittleEndian, uint32(24))
	_ = binary.Write(&cmds, binary.LittleEndian, uint32(0x1000)) // cryptoff
	_ = binary.Write(&cmds, binary.LittleEndian, uint32(0x4000)) // cryptsize
	_ = binary.Write(&cmds, binary.LittleEndian, cryptID)        // cryptid
	_ = binary.Write(&cmds, binary.LittleEndian, uint32(0))      // pad
	ncmds++

	// LC_BUILD_VERSION (24 bytes): iOS 16.0.
	_ = binary.Write(&cmds, binary.LittleEndian, uint32(lcBuildVersion))
	_ = binary.Write(&cmds, binary.LittleEndian, uint32(24))
	_ = binary.Write(&cmds, binary.LittleEndian, uint32(2))      // PLATFORM_IOS
	_ = binary.Write(&cmds, binary.LittleEndian, uint32(16<<16)) // minos 16.0.0
	_ = binary.Write(&cmds, binary.LittleEndian, uint32(17<<16)) // sdk 17.0.0
	_ = binary.Write(&cmds, binary.LittleEndian, uint32(0))      // ntools
	ncmds++

	for _, dl := range dylibs {
		nameBytes := append([]byte(dl), 0)
		cmdSize := 24 + len(nameBytes)
		if rem := cmdSize % 8; rem != 0 {
			cmdSize += 8 - rem
		}
		var lc bytes.Buffer
		_ = binary.Write(&lc, binary.LittleEndian, uint32(lcLoadDylib))
		_ = binary.Write(&lc, binary.LittleEndian, uint32(cmdSize))
		_ = binary.Write(&lc, binary.LittleEndian, uint32(24)) // name offset
		_ = binary.Write(&lc, binary.LittleEndian, uint32(0))  // timestamp
		_ = binary.Write(&lc, binary.LittleEndian, uint32(0x10000))
		_ = binary.Write(&lc, binary.LittleEndian, uint32(0x10000))
		lc.Write(nameBytes)
		for lc.Len() < cmdSize {
			lc.WriteByte(0)
		}
		cmds.Write(lc.Bytes())
		ncmds++
	}

	var hdr bytes.Buffer
	_ = binary.Write(&hdr, binary.LittleEndian, uint32(macho.Magic64))
	_ = binary.Write(&hdr, binary.LittleEndian, uint32(macho.CpuArm64))
	_ = binary.Write(&hdr, binary.LittleEndian, uint32(0))
	_ = binary.Write(&hdr, binary.LittleEndian, uint32(macho.TypeExec))
	_ = binary.Write(&hdr, binary.LittleEndian, ncmds)
	_ = binary.Write(&hdr, binary.LittleEndian, uint32(cmds.Len()))
	_ = binary.Write(&hdr, binary.LittleEndian, uint32(0x00200000)) // PIE
	_ = binary.Write(&hdr, binary.LittleEndian, uint32(0))          // reserved
	hdr.Write(cmds.Bytes())
	return hdr.Bytes()
}

// buildSyntheticWxapkg constructs a valid WeChat MiniApp .wxapkg binary.
func buildSyntheticWxapkg(files map[string][]byte) []byte {
	names := make([]string, 0, len(files))
	for k := range files {
		names = append(names, k)
	}
	// Deterministic order.
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			if names[j] < names[i] {
				names[i], names[j] = names[j], names[i]
			}
		}
	}

	// Calculate index section length: 4 (fileCount) + sum(4 + len(name) + 4 + 4).
	indexLen := uint32(4)
	for _, name := range names {
		indexLen += 4 + uint32(len(name)) + 8
	}
	bodyStart := uint32(14) + indexLen

	var indexBuf bytes.Buffer
	var bodyBuf bytes.Buffer
	_ = binary.Write(&indexBuf, binary.BigEndian, uint32(len(names)))
	curOffset := bodyStart
	for _, name := range names {
		content := files[name]
		_ = binary.Write(&indexBuf, binary.BigEndian, uint32(len(name)))
		indexBuf.WriteString(name)
		_ = binary.Write(&indexBuf, binary.BigEndian, curOffset)
		_ = binary.Write(&indexBuf, binary.BigEndian, uint32(len(content)))
		bodyBuf.Write(content)
		curOffset += uint32(len(content))
	}

	var out bytes.Buffer
	out.WriteByte(0xBE)
	_ = binary.Write(&out, binary.BigEndian, uint32(0))
	_ = binary.Write(&out, binary.BigEndian, indexLen)
	_ = binary.Write(&out, binary.BigEndian, uint32(bodyBuf.Len()))
	out.WriteByte(0xED)
	out.Write(indexBuf.Bytes())
	out.Write(bodyBuf.Bytes())
	return out.Bytes()
}

func writeSyntheticAPK(t *testing.T, dst, pkg, label, verName string, verCode int32) {
	t.Helper()
	nsc := `<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <domain-config>
    <domain includeSubdomains="true">api.finvault.example</domain>
    <pin-set expiration="2028-01-01">
      <pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>
      <pin digest="SHA-256">BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=</pin>
    </pin-set>
  </domain-config>
</network-security-config>`

	writeZipFile(t, dst, map[string][]byte{
		"AndroidManifest.xml":                 buildSyntheticAXMLManifest(pkg, label, verName, verCode, 24, 34),
		"classes.dex":                         []byte("dex\n035\x00dummy-dex-1"),
		"classes2.dex":                        []byte("dex\n035\x00dummy-dex-2"),
		"lib/arm64-v8a/libcore_sign.so":       buildMinimalELF64(elf.EM_AARCH64),
		"lib/armeabi-v7a/libc++_shared.so":    buildMinimalELF64(elf.EM_ARM),
		"lib/arm64-v8a/libjiagu.so":           buildMinimalELF64(elf.EM_AARCH64),
		"res/xml/network_security_config.xml": []byte(nsc),
	})
}

// --- Tests ------------------------------------------------------------------

func TestPkgVaultAndroidAPKAndSplitBundleInspection(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	apkPath := filepath.Join(t.TempDir(), "finvault.apk")
	writeSyntheticAPK(t, apkPath, "com.finvault.app", "FinVault Pro", "3.2.1", 30201)

	item, err := mgr.ImportLocal(ImportRequest{
		FilePath:      apkPath,
		Category:      CategoryFintech,
		Tags:          []string{"prod", "signing", "PROD"},
		Notes:         "Target Android APK",
		CopyIntoVault: true,
	})
	if err != nil {
		t.Fatalf("ImportLocal(APK): %v", err)
	}

	if item.Platform != PlatformAndroid || item.Format != "apk" {
		t.Fatalf("unexpected platform/format: %s/%s", item.Platform, item.Format)
	}
	if !item.Managed || !isStrictlyInsideDir(mgr.VaultDir(), item.FilePath) {
		t.Fatalf("expected managed file inside vault, got managed=%v path=%s", item.Managed, item.FilePath)
	}
	if item.PackageName != "com.finvault.app" {
		t.Errorf("package_name = %q, want com.finvault.app", item.PackageName)
	}
	if item.AppLabel != "FinVault Pro" {
		t.Errorf("app_label = %q, want FinVault Pro", item.AppLabel)
	}
	if item.VersionName != "3.2.1" || item.VersionCode != "30201" {
		t.Errorf("version = %q (%q), want 3.2.1 (30201)", item.VersionName, item.VersionCode)
	}
	if item.MinSDK != "24" || item.TargetSDK != "34" {
		t.Errorf("sdk = min:%q target:%q, want 24/34", item.MinSDK, item.TargetSDK)
	}
	if item.DEXCount != 2 {
		t.Errorf("dex_count = %d, want 2", item.DEXCount)
	}
	if len(item.ABIs) != 2 || item.ABIs[0] != "arm64-v8a" || item.ABIs[1] != "armeabi-v7a" {
		t.Errorf("abis = %v, want [arm64-v8a armeabi-v7a]", item.ABIs)
	}
	if item.PrimarySO == "" || !strings.Contains(item.PrimarySO, "arm64-v8a") {
		t.Errorf("primary_so = %q, expected arm64-v8a high-value lib", item.PrimarySO)
	}
	if len(item.PackerHints) == 0 {
		t.Errorf("expected packer_hints to detect libjiagu.so, got %v", item.PackerHints)
	}
	if item.TLSPinCount != 2 {
		t.Errorf("tls_pin_count = %d, want 2", item.TLSPinCount)
	}
	if item.EntryCount != 7 {
		t.Errorf("entry_count = %d, want 7", item.EntryCount)
	}
	if len(item.SHA256) != 64 || item.SizeBytes <= 0 {
		t.Errorf("invalid hash/size: sha=%q size=%d", item.SHA256, item.SizeBytes)
	}
	if len(item.Tags) != 2 {
		t.Errorf("expected case-insensitive deduped tags, got %v", item.Tags)
	}

	// Verify index.json mode is 0600 on Unix.
	if runtime.GOOS != "windows" {
		st, serr := os.Stat(filepath.Join(mgr.VaultDir(), indexFileName))
		if serr != nil {
			t.Fatalf("stat index.json: %v", serr)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("index.json perm = %o, want 0600", st.Mode().Perm())
		}
	}

	// Build a synthetic .xapk bundle containing manifest.json + base.apk + config.arm64_v8a.apk.
	tmpSplits := t.TempDir()
	baseAPK := filepath.Join(tmpSplits, "base.apk")
	writeZipFile(t, baseAPK, map[string][]byte{
		"AndroidManifest.xml": buildSyntheticAXMLManifest("com.shop.bundle", "ShopBundle", "5.0.0", 500, 26, 35),
		"classes.dex":         []byte("dex\n035\x00base-dex"),
	})
	cfgAPK := filepath.Join(tmpSplits, "config.arm64_v8a.apk")
	writeZipFile(t, cfgAPK, map[string][]byte{
		"lib/arm64-v8a/libshop_sign.so": buildMinimalELF64(elf.EM_AARCH64),
	})
	baseBytes, _ := os.ReadFile(baseAPK)
	cfgBytes, _ := os.ReadFile(cfgAPK)

	xapkPath := filepath.Join(tmpSplits, "shop.xapk")
	writeZipFile(t, xapkPath, map[string][]byte{
		"manifest.json":        []byte(`{"package_name":"com.shop.bundle","name":"ShopBundle","version_name":"5.0.0","version_code":500}`),
		"base.apk":             baseBytes,
		"config.arm64_v8a.apk": cfgBytes,
	})

	bundleItem, err := mgr.ImportLocal(ImportRequest{
		FilePath: xapkPath,
		Category: CategoryEcommerce,
	})
	if err != nil {
		t.Fatalf("ImportLocal(XAPK): %v", err)
	}
	if bundleItem.Platform != PlatformAndroid || bundleItem.Format != "xapk" {
		t.Fatalf("unexpected xapk platform/format: %s/%s", bundleItem.Platform, bundleItem.Format)
	}
	if bundleItem.PackageName != "com.shop.bundle" || bundleItem.VersionName != "5.0.0" || bundleItem.DEXCount != 1 {
		t.Errorf("unexpected xapk metadata: pkg=%q ver=%q dex=%d", bundleItem.PackageName, bundleItem.VersionName, bundleItem.DEXCount)
	}
	if len(bundleItem.ABIs) != 1 || bundleItem.ABIs[0] != "arm64-v8a" {
		t.Errorf("xapk abis = %v, want [arm64-v8a]", bundleItem.ABIs)
	}
	if bundleItem.PrimarySO != "lib/arm64-v8a/libshop_sign.so" {
		t.Errorf("xapk primary_so = %q, want lib/arm64-v8a/libshop_sign.so", bundleItem.PrimarySO)
	}
	if bundleItem.ExtraMeta["split_apk_count"] != "2" {
		t.Errorf("xapk split_apk_count = %q, want 2", bundleItem.ExtraMeta["split_apk_count"])
	}
}

func TestPkgVaultIOSIPAMachOInspection(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	infoPlist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>com.ios.wallet</string>
  <key>CFBundleDisplayName</key><string>Wallet iOS</string>
  <key>CFBundleExecutable</key><string>WalletApp</string>
  <key>CFBundleShortVersionString</key><string>4.1.0</string>
  <key>CFBundleVersion</key><string>4102</string>
  <key>MinimumOSVersion</key><string>15.0</string>
</dict>
</plist>`

	machoBin := buildMinimalMachO64(1, []string{
		"/System/Library/Frameworks/UIKit.framework/UIKit",
		"/System/Library/Frameworks/Foundation.framework/Foundation",
		"/usr/lib/libSystem.B.dylib",
	})

	ipaPath := filepath.Join(t.TempDir(), "WalletApp.ipa")
	writeZipFile(t, ipaPath, map[string][]byte{
		"Payload/WalletApp.app/Info.plist": []byte(infoPlist),
		"Payload/WalletApp.app/WalletApp":  machoBin,
	})

	item, err := mgr.ImportLocal(ImportRequest{
		FilePath: ipaPath,
		Category: CategoryFintech,
	})
	if err != nil {
		t.Fatalf("ImportLocal(IPA): %v", err)
	}
	if item.Platform != PlatformIOS || item.Format != "ipa" {
		t.Fatalf("unexpected platform/format: %s/%s", item.Platform, item.Format)
	}
	if item.PackageName != "com.ios.wallet" {
		t.Errorf("package_name = %q, want com.ios.wallet", item.PackageName)
	}
	if item.AppLabel != "Wallet iOS" {
		t.Errorf("app_label = %q, want Wallet iOS", item.AppLabel)
	}
	if item.VersionName != "4.1.0" || item.VersionCode != "4102" || item.MinSDK != "15.0" {
		t.Errorf("version/sdk = %q/%q/%q", item.VersionName, item.VersionCode, item.MinSDK)
	}
	if !item.FairPlayEncrypted {
		t.Errorf("expected fairplay_encrypted=true")
	}
	if len(item.ABIs) != 1 || item.ABIs[0] != "arm64" {
		t.Errorf("abis = %v, want [arm64]", item.ABIs)
	}
	if len(item.NativeLibs) < 2 {
		t.Errorf("expected linked frameworks/dylibs, got %v", item.NativeLibs)
	}
	if item.EntryCount != 2 {
		t.Errorf("entry_count = %d, want 2", item.EntryCount)
	}
}

func TestPkgVaultMiniAppWxapkgInspection(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	appCfg := `{
		"appid": "wx1234567890abcdef",
		"pages": ["pages/index/index", "pages/pay/pay", "pages/order/detail"],
		"entryPagePath": "pages/index/index",
		"global": { "window": { "navigationBarTitleText": "MiniPay Mall" } }
	}`
	wxBytes := buildSyntheticWxapkg(map[string][]byte{
		"/app-config.json": []byte(appCfg),
		"/app-service.js":  []byte("console.log('miniapp');"),
	})

	wxPath := filepath.Join(t.TempDir(), "minipay.wxapkg")
	if err := os.WriteFile(wxPath, wxBytes, 0o644); err != nil {
		t.Fatalf("write wxapkg: %v", err)
	}

	item, err := mgr.ImportLocal(ImportRequest{
		FilePath: wxPath,
		Category: CategoryEcommerce,
	})
	if err != nil {
		t.Fatalf("ImportLocal(wxapkg): %v", err)
	}
	if item.Platform != PlatformMiniApp || item.Format != "wxapkg" {
		t.Fatalf("unexpected platform/format: %s/%s", item.Platform, item.Format)
	}
	if item.EntryCount != 2 {
		t.Errorf("entry_count = %d, want 2", item.EntryCount)
	}
	if item.PackageName != "wx1234567890abcdef" {
		t.Errorf("package_name = %q, want wx1234567890abcdef", item.PackageName)
	}
	if item.AppLabel != "MiniPay Mall" {
		t.Errorf("app_label = %q, want MiniPay Mall", item.AppLabel)
	}
	if item.ExtraMeta["page_count"] != "3" || item.ExtraMeta["entry_page"] != "pages/index/index" {
		t.Errorf("unexpected extra_meta: %+v", item.ExtraMeta)
	}
	if item.ExtraMeta["has_app_config"] != "true" || item.ExtraMeta["has_app_service"] != "true" {
		t.Errorf("expected app-config & app-service flags true: %+v", item.ExtraMeta)
	}
}

func TestPkgVaultWebAndDesktopInspection(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	tmp := t.TempDir()

	// 1. HAR capture
	harPath := filepath.Join(tmp, "checkout.har")
	harBody := `{
		"log": {
			"version": "1.2",
			"creator": {"name": "CAP", "version": "1.0"},
			"entries": [
				{"request": {"method": "POST", "url": "https://api.shop.example/v1/sign"}},
				{"request": {"method": "GET", "url": "https://api.shop.example/v1/orders"}},
				{"request": {"method": "GET", "url": "https://cdn.shop.example/app.js"}}
			]
		}
	}`
	if err := os.WriteFile(harPath, []byte(harBody), 0o644); err != nil {
		t.Fatalf("write har: %v", err)
	}
	harItem, err := mgr.ImportLocal(ImportRequest{FilePath: harPath, Category: CategoryEcommerce})
	if err != nil {
		t.Fatalf("ImportLocal(HAR): %v", err)
	}
	if harItem.Platform != PlatformWeb || harItem.Format != "har" {
		t.Fatalf("unexpected HAR platform/format: %s/%s", harItem.Platform, harItem.Format)
	}
	if harItem.EntryCount != 3 || harItem.ExtraMeta["unique_host_count"] != "2" {
		t.Errorf("unexpected HAR counts: entries=%d meta=%+v", harItem.EntryCount, harItem.ExtraMeta)
	}
	if !strings.Contains(harItem.ExtraMeta["hosts"], "api.shop.example") {
		t.Errorf("expected api.shop.example in hosts: %+v", harItem.ExtraMeta)
	}

	// 2. WASM module
	wasmPath := filepath.Join(tmp, "signer.wasm")
	if err := os.WriteFile(wasmPath, []byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00}, 0o644); err != nil {
		t.Fatalf("write wasm: %v", err)
	}
	wasmItem, err := mgr.ImportLocal(ImportRequest{FilePath: wasmPath})
	if err != nil {
		t.Fatalf("ImportLocal(WASM): %v", err)
	}
	if wasmItem.Platform != PlatformWeb || wasmItem.Format != "wasm" || wasmItem.ExtraMeta["wasm_version"] != "1" {
		t.Errorf("unexpected wasm item: %+v", wasmItem)
	}

	// 3. Desktop ELF .so binary
	soPath := filepath.Join(tmp, "libnative_signer.so")
	if err := os.WriteFile(soPath, buildMinimalELF64(elf.EM_AARCH64), 0o644); err != nil {
		t.Fatalf("write so: %v", err)
	}
	soItem, err := mgr.ImportLocal(ImportRequest{FilePath: soPath, Category: CategorySecurity})
	if err != nil {
		t.Fatalf("ImportLocal(SO): %v", err)
	}
	if soItem.Platform != PlatformDesktop || soItem.Format != "so" {
		t.Fatalf("unexpected SO platform/format: %s/%s", soItem.Platform, soItem.Format)
	}
	if len(soItem.ABIs) != 1 || soItem.ABIs[0] != "arm64-v8a" || soItem.ExtraMeta["binary_format"] != "ELF" {
		t.Errorf("unexpected SO metadata: abis=%v meta=%+v", soItem.ABIs, soItem.ExtraMeta)
	}
}

func TestPkgVaultDownloadFromURLProgressAndSHA256Verify(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	srcAPK := filepath.Join(t.TempDir(), "remote.apk")
	writeSyntheticAPK(t, srcAPK, "com.remote.demo", "Remote Demo", "1.0.9", 109)
	apkBytes, err := os.ReadFile(srcAPK)
	if err != nil {
		t.Fatalf("read synthetic apk: %v", err)
	}
	sum := sha256.Sum256(apkBytes)
	expectedHash := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.android.package-archive")
		w.Header().Set("Content-Disposition", `attachment; filename="remote-demo-v1.apk"`)
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(apkBytes)))
		_, _ = w.Write(apkBytes)
	}))
	defer srv.Close()

	// Reject non-http(s) scheme and verify DownloadStatusError is emitted.
	var earlyErrEvents []DownloadProgress
	if _, err := mgr.DownloadFromURL(context.Background(), DownloadRequest{URL: "file:///etc/passwd"}, func(p DownloadProgress) {
		earlyErrEvents = append(earlyErrEvents, p)
	}); err == nil {
		t.Fatal("expected file:// URL to be rejected")
	}
	if len(earlyErrEvents) == 0 || earlyErrEvents[len(earlyErrEvents)-1].Status != DownloadStatusError {
		t.Fatalf("expected DownloadStatusError progress event on invalid URL, got %+v", earlyErrEvents)
	}

	// Reject SHA-256 mismatch.
	badHash := strings.Repeat("0", 64)
	if _, err := mgr.DownloadFromURL(context.Background(), DownloadRequest{
		URL:            srv.URL + "/latest",
		ExpectedSHA256: badHash,
	}, nil); err == nil {
		t.Fatal("expected sha256 mismatch error")
	}

	// Succeed with matching SHA-256 and verify progress events.
	var mu sync.Mutex
	var events []DownloadProgress
	item, err := mgr.DownloadFromURL(context.Background(), DownloadRequest{
		URL:            srv.URL + "/latest",
		Category:       CategoryDemo,
		Tags:           []string{"remote", "ci"},
		ExpectedSHA256: strings.ToUpper(expectedHash),
	}, func(p DownloadProgress) {
		mu.Lock()
		events = append(events, p)
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("DownloadFromURL: %v", err)
	}

	if !item.Managed || item.Source != SourceDownload || item.SourceRef != srv.URL+"/latest" {
		t.Fatalf("unexpected download item source/managed: managed=%v source=%q ref=%q", item.Managed, item.Source, item.SourceRef)
	}
	if item.FileName != "remote-demo-v1.apk" || item.PackageName != "com.remote.demo" || item.SHA256 != expectedHash {
		t.Errorf("unexpected downloaded item metadata: file=%q pkg=%q sha=%q", item.FileName, item.PackageName, item.SHA256)
	}
	if !isStrictlyInsideDir(mgr.VaultDir(), item.FilePath) {
		t.Errorf("managed download path %q not inside vault %q", item.FilePath, mgr.VaultDir())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) < 3 {
		t.Fatalf("expected >= 3 download progress events, got %d: %+v", len(events), events)
	}
	if events[0].Status != DownloadStatusStarting || events[len(events)-1].Status != DownloadStatusDone {
		t.Errorf("unexpected progress lifecycle: first=%q last=%q", events[0].Status, events[len(events)-1].Status)
	}

	// Concurrent downloads of identical bytes must deduplicate cleanly without leaking extra entries or files.
	raceMgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("race NewManager: %v", err)
	}
	var wg sync.WaitGroup
	var raceErrMu sync.Mutex
	var raceErrs []error
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, derr := raceMgr.DownloadFromURL(context.Background(), DownloadRequest{
				URL:      srv.URL + "/latest",
				Category: CategoryDemo,
			}, nil); derr != nil {
				raceErrMu.Lock()
				raceErrs = append(raceErrs, derr)
				raceErrMu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(raceErrs) > 0 {
		t.Fatalf("concurrent duplicate downloads failed: %v", raceErrs)
	}
	raceList, err := raceMgr.List(ListFilter{})
	if err != nil || raceList.Total != 1 {
		t.Fatalf("expected exactly 1 deduplicated item after concurrent downloads, got total=%d err=%v", raceList.Total, err)
	}
	managedFiles, err := os.ReadDir(filepath.Join(raceMgr.VaultDir(), PlatformAndroid))
	if err != nil || len(managedFiles) != 1 {
		t.Fatalf("expected exactly 1 managed file on disk after concurrent downloads, got %d (err=%v)", len(managedFiles), err)
	}
}

func TestPkgVaultScanDirectoryDedupSortAndReinspect(t *testing.T) {
	baseDir := t.TempDir()
	mgr, err := NewManager(baseDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	scanRoot := t.TempDir()
	writeSyntheticAPK(t, filepath.Join(scanRoot, "a.apk"), "com.scan.one", "Scan One", "1.0", 1)
	harData := []byte(`{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"https://a.test/"}}]}}`)
	_ = os.WriteFile(filepath.Join(scanRoot, "trace.har"), harData, 0o644)
	// Nested depth 2 with duplicate HAR and unique .so.
	sub2 := filepath.Join(scanRoot, "lvl1", "lvl2")
	_ = os.MkdirAll(sub2, 0o755)
	_ = os.WriteFile(filepath.Join(sub2, "trace_dup.har"), harData, 0o644)
	_ = os.WriteFile(filepath.Join(sub2, "libdeep.so"), buildMinimalELF64(elf.EM_X86_64), 0o644)
	// Depth 4 (> maxScanDepth 3) should NOT be scanned.
	sub4 := filepath.Join(scanRoot, "l1", "l2", "l3", "l4")
	_ = os.MkdirAll(sub4, 0o755)
	writeSyntheticAPK(t, filepath.Join(sub4, "too_deep.apk"), "com.too.deep", "Too Deep", "1.0", 1)

	// Non-recursive scan picks only depth 0 files (a.apk, trace.har).
	res1, err := mgr.ScanDirectory(ScanDirRequest{
		DirPath:   scanRoot,
		Category:  CategoryTool,
		Recursive: false,
	})
	if err != nil {
		t.Fatalf("ScanDirectory(non-recursive): %v", err)
	}
	if res1.Scanned != 2 || res1.Imported != 2 || res1.Skipped != 0 {
		t.Fatalf("unexpected non-recursive scan: %+v", res1)
	}

	// Recursive scan picks up libdeep.so, skips a.apk, trace.har, trace_dup.har, and ignores depth 4.
	res2, err := mgr.ScanDirectory(ScanDirRequest{
		DirPath:   scanRoot,
		Category:  CategoryTool,
		Recursive: true,
	})
	if err != nil {
		t.Fatalf("ScanDirectory(recursive): %v", err)
	}
	if res2.Scanned != 4 || res2.Imported != 1 || res2.Skipped != 3 {
		t.Fatalf("unexpected recursive scan: scanned=%d imported=%d skipped=%d errs=%v", res2.Scanned, res2.Imported, res2.Skipped, res2.Errors)
	}

	// Test ImportLocal deduplication merges tags without duplicating entry.
	dupImport, err := mgr.ImportLocal(ImportRequest{
		FilePath: filepath.Join(scanRoot, "a.apk"),
		Tags:     []string{"extra-tag"},
		Notes:    "Updated note on dedup",
	})
	if err != nil {
		t.Fatalf("dedup ImportLocal: %v", err)
	}
	if !hasTagFold(dupImport.Tags, "extra-tag") || dupImport.Notes != "Updated note on dedup" {
		t.Errorf("dedup merge failed: %+v", dupImport)
	}

	// Star the desktop .so and verify List sorting puts starred first.
	soItem := res2.Packages[0]
	starTrue := true
	updatedSO, err := mgr.UpdateMeta(UpdateMetaRequest{
		ID:      soItem.ID,
		Starred: &starTrue,
	})
	if err != nil {
		t.Fatalf("UpdateMeta(star): %v", err)
	}
	if !updatedSO.Starred || updatedSO.Category != CategoryTool {
		t.Fatalf("partial UpdateMeta clobbered fields: %+v", updatedSO)
	}

	listed, err := mgr.List(ListFilter{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if listed.Total != 3 {
		t.Fatalf("total = %d, want 3", listed.Total)
	}
	if listed.Packages[0].ID != soItem.ID {
		t.Errorf("expected starred item first, got %s", listed.Packages[0].ID)
	}
	if listed.PlatformCounts[PlatformAndroid] != 1 || listed.PlatformCounts[PlatformWeb] != 1 || listed.PlatformCounts[PlatformDesktop] != 1 {
		t.Errorf("unexpected platform counts: %+v", listed.PlatformCounts)
	}

	// Persistence reload check.
	reloaded, err := NewManager(baseDir)
	if err != nil {
		t.Fatalf("reload NewManager: %v", err)
	}
	reinspected, err := reloaded.Reinspect(dupImport.ID)
	if err != nil {
		t.Fatalf("Reinspect: %v", err)
	}
	if reinspected.PackageName != "com.scan.one" || reinspected.Notes != "Updated note on dedup" {
		t.Errorf("Reinspect unexpected result: %+v", reinspected)
	}
}

func TestPkgVaultSafeDeleteBoundary(t *testing.T) {
	baseDir := t.TempDir()
	mgr, err := NewManager(baseDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// 1. Unmanaged external file MUST NOT be deleted even when deleteManagedFile=true.
	extFile := filepath.Join(t.TempDir(), "external.har")
	_ = os.WriteFile(extFile, []byte(`{"log":{"entries":[]}}`), 0o644)
	extItem, err := mgr.ImportLocal(ImportRequest{FilePath: extFile, CopyIntoVault: false})
	if err != nil {
		t.Fatalf("ImportLocal(unmanaged): %v", err)
	}
	if err := mgr.Delete(extItem.ID, true); err != nil {
		t.Fatalf("Delete(unmanaged): %v", err)
	}
	if _, err := os.Stat(extFile); err != nil {
		t.Fatalf("external unmanaged file must NOT be deleted: %v", err)
	}

	// 2. Managed copy deleted ONLY when deleteManagedFile=true.
	srcKeep := filepath.Join(t.TempDir(), "keep.har")
	_ = os.WriteFile(srcKeep, []byte(`{"log":{"entries":[{"request":{"url":"https://keep.test"}}]}}`), 0o644)
	keepItem, err := mgr.ImportLocal(ImportRequest{FilePath: srcKeep, CopyIntoVault: true})
	if err != nil {
		t.Fatalf("ImportLocal(managed keep): %v", err)
	}
	if err := mgr.Delete(keepItem.ID, false); err != nil {
		t.Fatalf("Delete(keep): %v", err)
	}
	if _, err := os.Stat(keepItem.FilePath); err != nil {
		t.Fatalf("managed file should remain when deleteManagedFile=false: %v", err)
	}

	srcDel := filepath.Join(t.TempDir(), "del.har")
	_ = os.WriteFile(srcDel, []byte(`{"log":{"entries":[{"request":{"url":"https://del.test"}}]}}`), 0o644)
	delItem, err := mgr.ImportLocal(ImportRequest{FilePath: srcDel, CopyIntoVault: true})
	if err != nil {
		t.Fatalf("ImportLocal(managed del): %v", err)
	}
	if err := mgr.Delete(delItem.ID, true); err != nil {
		t.Fatalf("Delete(del): %v", err)
	}
	if _, err := os.Stat(delItem.FilePath); !os.IsNotExist(err) {
		t.Fatalf("managed file should be removed when deleteManagedFile=true, err=%v", err)
	}

	// 3. Tampered index.json pointing outside vaultDir MUST NOT delete outside file!
	outsideSecret := filepath.Join(t.TempDir(), "precious_outside.txt")
	_ = os.WriteFile(outsideSecret, []byte("do not delete"), 0o644)
	tampered := persistedIndex{
		Version: indexSchemaVer,
		Packages: []*PackageItem{
			{
				ID:       "pkg_tampered",
				Name:     "Tampered",
				FileName: "precious_outside.txt",
				FilePath: outsideSecret,
				Managed:  true,
				Platform: PlatformWeb,
				Format:   "har",
				Category: CategoryOther,
			},
		},
	}
	raw, _ := json.MarshalIndent(tampered, "", "  ")
	_ = os.WriteFile(filepath.Join(mgr.VaultDir(), indexFileName), raw, 0o600)

	reloaded, err := NewManager(baseDir)
	if err != nil {
		t.Fatalf("reload tampered manager: %v", err)
	}
	if reloadedErr := reloaded.Delete("pkg_tampered", true); reloadedErr != nil {
		t.Fatalf("Delete(tampered): %v", reloadedErr)
	}
	if _, err := os.Stat(outsideSecret); err != nil {
		t.Fatalf("outside file MUST NEVER be deleted via tampered managed path: %v", err)
	}

	// 4. Symlink inside vaultDir pointing outside MUST NOT delete outside target!
	if runtime.GOOS != "windows" {
		outsideTarget := filepath.Join(t.TempDir(), "symlink_outside_target.txt")
		_ = os.WriteFile(outsideTarget, []byte("keep me"), 0o644)
		platDir := filepath.Join(mgr.VaultDir(), PlatformWeb)
		_ = os.MkdirAll(platDir, 0o700)
		symPath := filepath.Join(platDir, "pkg_sym_escape.har")
		if err := os.Symlink(outsideTarget, symPath); err == nil {
			symIdx := persistedIndex{
				Version: indexSchemaVer,
				Packages: []*PackageItem{
					{
						ID:       "pkg_sym",
						Name:     "SymlinkEscape",
						FileName: "escape.har",
						FilePath: symPath,
						Managed:  true,
						Platform: PlatformWeb,
						Format:   "har",
						Category: CategoryOther,
					},
				},
			}
			rawSym, _ := json.MarshalIndent(symIdx, "", "  ")
			_ = os.WriteFile(filepath.Join(mgr.VaultDir(), indexFileName), rawSym, 0o600)
			symMgr, err := NewManager(baseDir)
			if err != nil {
				t.Fatalf("reload symlink manager: %v", err)
			}
			if err := symMgr.Delete("pkg_sym", true); err != nil {
				t.Fatalf("Delete(sym): %v", err)
			}
			if _, err := os.Stat(outsideTarget); err != nil {
				t.Fatalf("symlink escape target outside vault must remain intact: %v", err)
			}
		}
	}

	// 5. Dedup creates a fresh entry when previously indexed file is missing on disk.
	missingDir := t.TempDir()
	ephemeral := filepath.Join(missingDir, "ephemeral.har")
	harBody := []byte(`{"log":{"entries":[{"request":{"url":"https://ephemeral.test/1"}}]}}`)
	_ = os.WriteFile(ephemeral, harBody, 0o644)
	firstItem, err := mgr.ImportLocal(ImportRequest{FilePath: ephemeral, CopyIntoVault: false})
	if err != nil {
		t.Fatalf("ImportLocal(ephemeral 1): %v", err)
	}
	_ = os.Remove(ephemeral)

	recreated := filepath.Join(missingDir, "recreated.har")
	_ = os.WriteFile(recreated, harBody, 0o644)
	secondItem, err := mgr.ImportLocal(ImportRequest{FilePath: recreated, CopyIntoVault: false})
	if err != nil {
		t.Fatalf("ImportLocal(ephemeral 2): %v", err)
	}
	if secondItem.ID == firstItem.ID {
		t.Fatalf("expected fresh package ID when prior indexed file is missing on disk, both got %s", firstItem.ID)
	}
}

func TestPkgVaultDeviceOperationsMockADB(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	fixturesDir := t.TempDir()
	singleAPK := filepath.Join(fixturesDir, "single.apk")
	writeSyntheticAPK(t, singleAPK, "com.demo.single", "Single App", "1.2.0", 12)

	splitBase := filepath.Join(fixturesDir, "base.apk")
	writeZipFile(t, splitBase, map[string][]byte{
		"AndroidManifest.xml": buildSyntheticAXMLManifest("com.demo.splits", "Split App", "2.0.0", 200, 24, 34),
		"classes.dex":         []byte("dex\n035\x00split-base"),
	})
	splitARM64 := filepath.Join(fixturesDir, "split_config.arm64_v8a.apk")
	writeZipFile(t, splitARM64, map[string][]byte{
		"lib/arm64-v8a/libsplit_sign.so": buildMinimalELF64(elf.EM_AARCH64),
	})

	var recordedCalls [][]string
	mgr.SetADBRunner(func(ctx context.Context, args ...string) (string, error) {
		recordedCalls = append(recordedCalls, append([]string{}, args...))
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "pm list packages"):
			return strings.Join([]string{
				"package:/data/app/~~aBcDeFg==/com.demo.single-XyZ==/base.apk=com.demo.single",
				"package:/system/priv-app/Settings/Settings.apk=com.android.settings",
			}, "\n"), nil
		case strings.Contains(joined, "pm path com.demo.single"):
			return "package:/data/app/~~aBcDeFg==/com.demo.single-XyZ==/base.apk", nil
		case strings.Contains(joined, "pm path com.demo.splits"):
			return "package:/data/app/~~111==/com.demo.splits/base.apk\npackage:/data/app/~~111==/com.demo.splits/split_config.arm64_v8a.apk", nil
		case len(args) >= 4 && args[len(args)-3] == "pull":
			remote := args[len(args)-2]
			local := args[len(args)-1]
			var src string
			switch {
			case strings.Contains(remote, "com.demo.single"):
				src = singleAPK
			case strings.HasSuffix(remote, "base.apk"):
				src = splitBase
			default:
				src = splitARM64
			}
			data, rerr := os.ReadFile(src)
			if rerr != nil {
				return "", rerr
			}
			if werr := os.WriteFile(local, data, 0o600); werr != nil {
				return "", werr
			}
			return "1 file pulled", nil
		case strings.Contains(joined, "install-multiple -r"):
			return "Success", nil
		case strings.Contains(joined, "install -r"):
			return "Success", nil
		default:
			return "", fmt.Errorf("unexpected adb call: %v", args)
		}
	})

	// 1. ListDevicePackages handles Android 11+ paths with '==' cleanly.
	apps, err := mgr.ListDevicePackages(context.Background(), "PIXEL4", false)
	if err != nil {
		t.Fatalf("ListDevicePackages: %v", err)
	}
	if len(apps) != 2 {
		t.Fatalf("expected 2 device apps, got %+v", apps)
	}
	if apps[0].PackageName != "com.android.settings" || !apps[0].IsSystem {
		t.Errorf("unexpected system app info: %+v", apps[0])
	}
	if apps[1].PackageName != "com.demo.single" || apps[1].IsSystem || !strings.Contains(apps[1].APKPath, "~~aBcDeFg==") {
		t.Errorf("unexpected user app info: %+v", apps[1])
	}

	// 2. Reject invalid package name (shell injection attempt).
	if _, err := mgr.PullFromDevice(context.Background(), PullDeviceRequest{
		Serial:      "PIXEL4",
		PackageName: "com.bad;rm -rf /",
	}); err == nil {
		t.Fatal("expected invalid package_name to be rejected")
	}

	// 3. Pull single APK.
	singleItem, err := mgr.PullFromDevice(context.Background(), PullDeviceRequest{
		Serial:      "PIXEL4",
		PackageName: "com.demo.single",
		Category:    CategoryDemo,
	})
	if err != nil {
		t.Fatalf("PullFromDevice(single): %v", err)
	}
	if !singleItem.Managed || singleItem.Source != SourceADBPull || singleItem.SourceRef != "device:PIXEL4" || singleItem.Format != "apk" {
		t.Fatalf("unexpected pulled single item: %+v", singleItem)
	}

	// 4. Pull multi-split APK bundle -> zipped as .apks and deeply inspected.
	splitItem, err := mgr.PullFromDevice(context.Background(), PullDeviceRequest{
		Serial:      "PIXEL4",
		PackageName: "com.demo.splits",
		Category:    CategoryTool,
	})
	if err != nil {
		t.Fatalf("PullFromDevice(splits): %v", err)
	}
	if splitItem.Format != "apks" || splitItem.PackageName != "com.demo.splits" || splitItem.PrimarySO != "lib/arm64-v8a/libsplit_sign.so" {
		t.Fatalf("unexpected pulled split item: format=%q pkg=%q primary_so=%q", splitItem.Format, splitItem.PackageName, splitItem.PrimarySO)
	}

	// 5. Install single APK & split bundle.
	inst1, err := mgr.InstallToDevice(context.Background(), singleItem.ID, "PIXEL4")
	if err != nil || !inst1.OK {
		t.Fatalf("InstallToDevice(single): res=%+v err=%v", inst1, err)
	}
	inst2, err := mgr.InstallToDevice(context.Background(), splitItem.ID, "PIXEL4")
	if err != nil || !inst2.OK {
		t.Fatalf("InstallToDevice(splits): res=%+v err=%v", inst2, err)
	}

	sawInstallMultiple := false
	for _, call := range recordedCalls {
		if strings.Contains(strings.Join(call, " "), "install-multiple -r") {
			sawInstallMultiple = true
			break
		}
	}
	if !sawInstallMultiple {
		t.Fatalf("expected install-multiple invocation for .apks bundle, calls=%v", recordedCalls)
	}

	// 6. Verify 3+ identical split basenames do not collide or overwrite each other.
	dupSplitMgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager(dup splits): %v", err)
	}
	dupSplitMgr.SetADBRunner(func(ctx context.Context, args ...string) (string, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "pm path com.demo.dupsplits"):
			return strings.Join([]string{
				"package:/data/app/a/split.apk",
				"package:/data/app/b/split.apk",
				"package:/data/app/c/split.apk",
			}, "\n"), nil
		case len(args) >= 3 && args[len(args)-3] == "pull":
			remote := args[len(args)-2]
			local := args[len(args)-1]
			src := splitARM64
			if strings.Contains(remote, "/a/") {
				src = splitBase
			}
			data, rerr := os.ReadFile(src)
			if rerr != nil {
				return "", rerr
			}
			return "pulled", os.WriteFile(local, data, 0o600)
		default:
			return "", fmt.Errorf("unexpected adb call: %v", args)
		}
	})
	dupSplitItem, err := dupSplitMgr.PullFromDevice(context.Background(), PullDeviceRequest{
		Serial:      "PIXEL4",
		PackageName: "com.demo.dupsplits",
	})
	if err != nil {
		t.Fatalf("PullFromDevice(3 duplicate basenames): %v", err)
	}
	zr, err := zip.OpenReader(dupSplitItem.FilePath)
	if err != nil {
		t.Fatalf("open pulled .apks: %v", err)
	}
	defer zr.Close()
	if len(zr.File) != 3 {
		t.Fatalf("expected 3 distinct entries in .apks bundle, got %d", len(zr.File))
	}
	gotNames := map[string]bool{}
	for _, zf := range zr.File {
		gotNames[zf.Name] = true
	}
	for _, want := range []string{"split.apk", "split_1.apk", "split_2.apk"} {
		if !gotNames[want] {
			t.Errorf("missing expected deduplicated split entry %q in %v", want, gotNames)
		}
	}
}

func TestPkgVaultConcurrentAccess(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := filepath.Join(t.TempDir(), fmt.Sprintf("mod_%d.js", i))
			_ = os.WriteFile(p, []byte(fmt.Sprintf("export const id = %d;\n", i)), 0o644)
			item, ierr := mgr.ImportLocal(ImportRequest{FilePath: p, Category: CategoryTool, CopyIntoVault: true})
			if ierr != nil {
				t.Errorf("concurrent import %d: %v", i, ierr)
				return
			}
			_, _ = mgr.List(ListFilter{})
			star := i%2 == 0
			_, _ = mgr.UpdateMeta(UpdateMetaRequest{ID: item.ID, Starred: &star})
		}()
	}
	wg.Wait()

	resp, err := mgr.List(ListFilter{})
	if err != nil {
		t.Fatalf("final List: %v", err)
	}
	if resp.Total != 6 {
		t.Fatalf("expected 6 items after concurrent imports, got %d", resp.Total)
	}
}

func buildMinimalTestPE64ForVault(t *testing.T) []byte {
	t.Helper()
	const (
		dosSize   = 0x80
		fileAlign = 0x200
		sectAlign = 0x1000
	)
	rdata := []byte("https://api.desktopvault.example/v1/auth\x00Authorization\x00Go buildinfo\x00")
	rawLen := uint32(fileAlign)
	paddedRdata := make([]byte, rawLen)
	copy(paddedRdata, rdata)

	headersAligned := uint32(0x200)
	var out bytes.Buffer
	dos := make([]byte, dosSize)
	dos[0] = 'M'
	dos[1] = 'Z'
	binary.LittleEndian.PutUint32(dos[0x3c:0x40], dosSize)
	out.Write(dos)
	out.Write([]byte{'P', 'E', 0, 0})

	// COFF Header
	_ = binary.Write(&out, binary.LittleEndian, uint16(pe.IMAGE_FILE_MACHINE_AMD64))
	_ = binary.Write(&out, binary.LittleEndian, uint16(1)) // 1 section
	_ = binary.Write(&out, binary.LittleEndian, uint32(1700000000))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(240))
	_ = binary.Write(&out, binary.LittleEndian, uint16(pe.IMAGE_FILE_EXECUTABLE_IMAGE))

	oh := pe.OptionalHeader64{
		Magic:               0x20b,
		AddressOfEntryPoint: 0x1000,
		ImageBase:           0x140000000,
		SectionAlignment:    sectAlign,
		FileAlignment:       fileAlign,
		SizeOfImage:         0x2000,
		SizeOfHeaders:       headersAligned,
		Subsystem:           pe.IMAGE_SUBSYSTEM_WINDOWS_GUI,
		DllCharacteristics:  0x0040 | 0x0100 | 0x4000, // ASLR + DEP/NX + CFG
		NumberOfRvaAndSizes: 16,
	}
	_ = binary.Write(&out, binary.LittleEndian, &oh)

	var name [8]byte
	copy(name[:], ".rdata")
	out.Write(name[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(rdata)))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0x1000))
	_ = binary.Write(&out, binary.LittleEndian, rawLen)
	_ = binary.Write(&out, binary.LittleEndian, headersAligned)
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0x40000040)) // R--

	for uint32(out.Len()) < headersAligned {
		out.WriteByte(0)
	}
	out.Write(paddedRdata)
	return out.Bytes()
}

func buildMinimalTestASARForVault(t *testing.T, pkgJSON, mainJS string) []byte {
	t.Helper()
	headerJSON := fmt.Sprintf(
		`{"files":{"package.json":{"size":%d,"offset":"0"},"main.js":{"size":%d,"offset":"%d"}}}`,
		len(pkgJSON), len(mainJS), len(pkgJSON),
	)
	strLen := uint32(len(headerJSON))
	pad := (4 - (strLen % 4)) % 4
	headerObjSize := 4 + strLen + pad
	headerSize := 4 + headerObjSize

	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint32(4))
	_ = binary.Write(&out, binary.LittleEndian, headerSize)
	_ = binary.Write(&out, binary.LittleEndian, headerObjSize)
	_ = binary.Write(&out, binary.LittleEndian, strLen)
	out.WriteString(headerJSON)
	for i := uint32(0); i < pad; i++ {
		out.WriteByte(0)
	}
	out.WriteString(pkgJSON)
	out.WriteString(mainJS)
	return out.Bytes()
}

func TestPkgVaultDesktopPEMacOSAndASAR(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	tmp := t.TempDir()

	// 1. Windows PE32+ executable
	exePath := filepath.Join(tmp, "client_app.exe")
	if err := os.WriteFile(exePath, buildMinimalTestPE64ForVault(t), 0o644); err != nil {
		t.Fatalf("write exe: %v", err)
	}
	peItem, err := mgr.ImportLocal(ImportRequest{FilePath: exePath, Category: CategoryTool})
	if err != nil {
		t.Fatalf("ImportLocal(PE): %v", err)
	}
	if peItem.Platform != PlatformDesktop || peItem.Format != "exe" {
		t.Fatalf("unexpected PE platform/format: %s/%s", peItem.Platform, peItem.Format)
	}
	if len(peItem.ABIs) != 1 || peItem.ABIs[0] != "x86_64" {
		t.Errorf("PE abis = %v, want [x86_64]", peItem.ABIs)
	}
	if peItem.ExtraMeta["binary_format"] != "PE" || peItem.ExtraMeta["subsystem"] != "GUI" ||
		peItem.ExtraMeta["aslr"] != "true" || peItem.ExtraMeta["dep_nx"] != "true" ||
		peItem.ExtraMeta["cfg"] != "true" || peItem.ExtraMeta["hardening_score"] != "70" {
		t.Errorf("unexpected PE extra_meta: %+v", peItem.ExtraMeta)
	}
	if peItem.ExtraMeta["endpoint_count"] != "1" || !strings.Contains(peItem.ExtraMeta["sample_endpoints"], "desktopvault.example") {
		t.Errorf("expected PE endpoint metadata, got %+v", peItem.ExtraMeta)
	}
	if len(peItem.PackerHints) == 0 || peItem.PackerHints[0] != "Go" {
		t.Errorf("expected Go runtime hint in PE packer_hints, got %v", peItem.PackerHints)
	}

	// 2. Electron app.asar import + UnpackPackage support
	asarBytes := buildMinimalTestASARForVault(t, `{"name":"cap-electron","productName":"CAP Electron","version":"1.9.0","main":"main.js"}`, "console.log('electron');")
	asarPath := filepath.Join(tmp, "app.asar")
	if err := os.WriteFile(asarPath, asarBytes, 0o644); err != nil {
		t.Fatalf("write asar: %v", err)
	}
	asarItem, err := mgr.ImportLocal(ImportRequest{FilePath: asarPath, Category: CategoryTool})
	if err != nil {
		t.Fatalf("ImportLocal(ASAR): %v", err)
	}
	if asarItem.Platform != PlatformDesktop || asarItem.Format != "asar" {
		t.Fatalf("unexpected ASAR platform/format: %s/%s", asarItem.Platform, asarItem.Format)
	}
	if asarItem.PackageName != "cap-electron" || asarItem.AppLabel != "CAP Electron" || asarItem.VersionName != "1.9.0" {
		t.Errorf("unexpected ASAR identity: pkg=%q label=%q ver=%q", asarItem.PackageName, asarItem.AppLabel, asarItem.VersionName)
	}
	if asarItem.EntryCount != 2 || asarItem.ExtraMeta["binary_format"] != "ASAR" || asarItem.ExtraMeta["electron_main"] != "main.js" {
		t.Errorf("unexpected ASAR extra_meta: count=%d meta=%+v", asarItem.EntryCount, asarItem.ExtraMeta)
	}

	asarOut := filepath.Join(tmp, "asar_unpacked")
	unpackRes, err := UnpackPackage(asarPath, asarOut, "")
	if err != nil {
		t.Fatalf("UnpackPackage(.asar): %v", err)
	}
	if unpackRes.FileCount != 2 || unpackRes.Decrypted {
		t.Fatalf("unexpected ASAR unpack result: %+v", unpackRes)
	}
	mainOnDisk, err := os.ReadFile(filepath.Join(asarOut, "main.js"))
	if err != nil || string(mainOnDisk) != "console.log('electron');" {
		t.Fatalf("unpacked main.js mismatch: %q err=%v", string(mainOnDisk), err)
	}

	// 3. macOS .app bundle inspection via inspectPackageFile
	appDir := filepath.Join(tmp, "MacClient.app")
	_ = os.MkdirAll(filepath.Join(appDir, "Contents", "MacOS"), 0o755)
	_ = os.MkdirAll(filepath.Join(appDir, "Contents", "Resources"), 0o755)
	_ = os.WriteFile(filepath.Join(appDir, "Contents", "Info.plist"), []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleDisplayName</key><string>MacClient</string>
  <key>CFBundleIdentifier</key><string>com.desktop.macclient</string>
  <key>CFBundleExecutable</key><string>MacClient</string>
  <key>CFBundleShortVersionString</key><string>2.1.0</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
</dict></plist>`), 0o644)
	_ = os.WriteFile(filepath.Join(appDir, "Contents", "Resources", "app.asar"), asarBytes, 0o644)
	macBin := buildMinimalMachO64(0, []string{"/System/Library/Frameworks/Cocoa.framework/Cocoa"})
	_ = os.WriteFile(filepath.Join(appDir, "Contents", "MacOS", "MacClient"), macBin, 0o755)

	macInsp, err := inspectPackageFile(appDir, PlatformDesktop, "", 0)
	if err != nil {
		t.Fatalf("inspectPackageFile(.app): %v", err)
	}
	if macInsp.Format != "app" || macInsp.PackageName != "com.desktop.macclient" || macInsp.AppLabel != "MacClient" || macInsp.VersionName != "2.1.0" {
		t.Errorf("unexpected .app inspection result: %+v", macInsp)
	}
	if macInsp.ExtraMeta["binary_format"] != "macOS.app" || macInsp.ExtraMeta["is_electron"] != "true" || macInsp.ExtraMeta["pie"] != "true" {
		t.Errorf("unexpected .app extra_meta: %+v", macInsp.ExtraMeta)
	}
}
