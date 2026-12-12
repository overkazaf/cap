package pkgvault

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha1"
	"debug/macho"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildTestWxapkg(t *testing.T, files map[string][]byte, order []string) []byte {
	t.Helper()
	var indexBuf bytes.Buffer
	_ = binary.Write(&indexBuf, binary.BigEndian, uint32(len(order)))

	// Compute index length first: 4 (count) + sum(4 + len(name) + 8)
	indexLen := uint32(4)
	for _, name := range order {
		indexLen += 4 + uint32(len(name)) + 8
	}

	var bodyBuf bytes.Buffer
	dataOffset := uint32(14) + indexLen
	for _, name := range order {
		payload := files[name]
		_ = binary.Write(&indexBuf, binary.BigEndian, uint32(len(name)))
		indexBuf.WriteString(name)
		_ = binary.Write(&indexBuf, binary.BigEndian, dataOffset+uint32(bodyBuf.Len()))
		_ = binary.Write(&indexBuf, binary.BigEndian, uint32(len(payload)))
		bodyBuf.Write(payload)
	}

	var out bytes.Buffer
	out.WriteByte(0xBE)
	_ = binary.Write(&out, binary.BigEndian, uint32(0)) // info1
	_ = binary.Write(&out, binary.BigEndian, indexLen)
	_ = binary.Write(&out, binary.BigEndian, uint32(bodyBuf.Len()))
	out.WriteByte(0xED)
	out.Write(indexBuf.Bytes())
	out.Write(bodyBuf.Bytes())
	return out.Bytes()
}

func encryptTestWxapkgV1(t *testing.T, plain []byte, wxid string, pcWeChat1023Pad bool) []byte {
	t.Helper()
	key, err := pbkdf2.Key(sha1.New, wxid, []byte("saltiest"), 1000, 32)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	iv := []byte("the iv: 16 bytes")
	xorByte := byte(0x66)
	if len(wxid) >= 2 {
		xorByte = wxid[len(wxid)-2]
	}

	var out bytes.Buffer
	out.WriteString("V1MMWX")

	if len(plain) < 1024 {
		padLen := 16 - (len(plain) % 16)
		padded := append(append([]byte{}, plain...), bytes.Repeat([]byte{byte(padLen)}, padLen)...)
		ct := make([]byte, len(padded))
		cipher.NewCBCEncrypter(blk, iv).CryptBlocks(ct, padded)
		out.Write(ct)
		return out.Bytes()
	}

	var headPlain []byte
	var tailPlain []byte
	if pcWeChat1023Pad {
		headPlain = make([]byte, 1024)
		copy(headPlain[:1023], plain[:1023])
		headPlain[1023] = 0x01 // PKCS#7 pad byte for 1023 -> 1024
		tailPlain = plain[1023:]
	} else {
		headPlain = append([]byte{}, plain[:1024]...)
		tailPlain = plain[1024:]
	}

	headCT := make([]byte, 1024)
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(headCT, headPlain)
	out.Write(headCT)

	tailCT := make([]byte, len(tailPlain))
	for i, b := range tailPlain {
		tailCT[i] = b ^ xorByte
	}
	out.Write(tailCT)
	return out.Bytes()
}

func TestWxapkg_ListReadUnpackAndV1MMWXDecrypt(t *testing.T) {
	tmp := t.TempDir()
	wxid := "wx1234567890abcdef"

	// Create a payload > 1024 bytes so both AES-CBC first block and XOR tail are exercised.
	bigJS := "console.log('wxapkg-signer');\n" + strings.Repeat("const k = '0123456789abcdef';\n", 60)
	appCfg := `{"appid":"wx1234567890abcdef","pages":["pages/index/index"],"entryPagePath":"pages/index/index","global":{"window":{"navigationBarTitleText":"DemoMini"}}}`
	files := map[string][]byte{
		"/app-config.json": []byte(appCfg),
		"/app-service.js":  []byte(bigJS),
		"/pages/index.js":  []byte("Page({ onLoad() {} });"),
	}
	order := []string{"/app-config.json", "/app-service.js", "/pages/index.js"}
	plainPkg := buildTestWxapkg(t, files, order)
	if len(plainPkg) <= 1024 {
		t.Fatalf("expected test wxapkg > 1024 bytes, got %d", len(plainPkg))
	}

	// 1. Plain .wxapkg list, read (bounded & traversal-safe), unpack
	plainPath := filepath.Join(tmp, "plain.wxapkg")
	if err := os.WriteFile(plainPath, plainPkg, 0o644); err != nil {
		t.Fatal(err)
	}

	entries, err := ListWxapkgFiles(plainPath)
	if err != nil || len(entries) != 3 {
		t.Fatalf("ListWxapkgFiles failed: len=%d err=%v", len(entries), err)
	}

	gotCfg, err := ReadWxapkgEntry(plainPath, "app-config.json", 0)
	if err != nil || gotCfg != appCfg {
		t.Fatalf("ReadWxapkgEntry mismatch: got=%q err=%v", gotCfg, err)
	}
	gotTrunc, err := ReadWxapkgEntry(plainPath, "/app-service.js", 32)
	if err != nil || len(gotTrunc) != 32 {
		t.Fatalf("ReadWxapkgEntry maxBytes=32 got len=%d err=%v", len(gotTrunc), err)
	}
	if _, err := ReadWxapkgEntry(plainPath, "../etc/passwd", 64); err == nil {
		t.Fatal("expected path traversal rejection in ReadWxapkgEntry")
	}

	plainOut := filepath.Join(tmp, "out_plain")
	unpackRes, err := UnpackWxapkg(plainPath, plainOut, "")
	if err != nil {
		t.Fatalf("UnpackWxapkg(plain) failed: %v", err)
	}
	if unpackRes.FileCount != 3 || unpackRes.Decrypted {
		t.Fatalf("unexpected plain unpack result: %+v", unpackRes)
	}
	readBack, err := os.ReadFile(filepath.Join(plainOut, "app-service.js"))
	if err != nil || string(readBack) != bigJS {
		t.Fatalf("unpacked app-service.js mismatch (err=%v, len=%d vs %d)", err, len(readBack), len(bigJS))
	}

	// 2. V1MMWX decryption (standard PC WeChat 1023+1 PKCS7 AND raw 1024-byte CBC)
	for _, mode := range []struct {
		name string
		pad  bool
	}{
		{"pc_wechat_1023_pkcs7", true},
		{"raw_1024_cbc", false},
	} {
		t.Run(mode.name, func(t *testing.T) {
			encBytes := encryptTestWxapkgV1(t, plainPkg, wxid, mode.pad)
			dec, wasEnc, err := DecryptWxapkg(encBytes, wxid)
			if err != nil || !wasEnc {
				t.Fatalf("DecryptWxapkg failed: wasEnc=%v err=%v", wasEnc, err)
			}
			if !bytes.Equal(dec, plainPkg) {
				t.Fatalf("decrypted bytes mismatch (len=%d vs %d)", len(dec), len(plainPkg))
			}

			// Wrong wxid must fail cleanly
			if _, _, err := DecryptWxapkg(encBytes, "wx0000000000000000"); err == nil {
				t.Fatal("expected wrong wxid to fail DecryptWxapkg")
			}

			encPath := filepath.Join(tmp, mode.name+".wxapkg")
			if err := os.WriteFile(encPath, encBytes, 0o644); err != nil {
				t.Fatal(err)
			}
			encOut := filepath.Join(tmp, "out_"+mode.name)
			res, err := UnpackWxapkg(encPath, encOut, wxid)
			if err != nil {
				t.Fatalf("UnpackWxapkg(V1MMWX) failed: %v", err)
			}
			if !res.Decrypted || res.FileCount != 3 {
				t.Fatalf("unexpected V1MMWX unpack result: %+v", res)
			}
			jsBytes, err := os.ReadFile(filepath.Join(encOut, "app-service.js"))
			if err != nil || string(jsBytes) != bigJS {
				t.Fatalf("unpacked V1MMWX app-service.js mismatch (err=%v)", err)
			}
		})
	}

	// 3. Small (<1024B) V1MMWX encrypted wxapkg
	smallPkg := buildTestWxapkg(t, map[string][]byte{"/app.json": []byte(`{"ok":true}`)}, []string{"/app.json"})
	smallEnc := encryptTestWxapkgV1(t, smallPkg, wxid, true)
	smallDec, wasEnc, err := DecryptWxapkg(smallEnc, wxid)
	if err != nil || !wasEnc || !bytes.Equal(smallDec, smallPkg) {
		t.Fatalf("small V1MMWX decrypt failed: wasEnc=%v err=%v len=%d vs %d", wasEnc, err, len(smallDec), len(smallPkg))
	}

	// 4. Zip-slip traversal inside malicious .wxapkg MUST be rejected without writing files
	evilPkg := buildTestWxapkg(t, map[string][]byte{"/../../evil.txt": []byte("pwn")}, []string{"/../../evil.txt"})
	evilPath := filepath.Join(tmp, "evil.wxapkg")
	_ = os.WriteFile(evilPath, evilPkg, 0o644)
	if _, err := UnpackWxapkg(evilPath, filepath.Join(tmp, "evil_out"), ""); err == nil {
		t.Fatal("expected Zip-slip rejection in UnpackWxapkg")
	}
}

func buildMinimalTestBplistForIPA(t *testing.T) []byte {
	t.Helper()
	// Hand-encoded minimal bplist00 dict:
	//   CFBundleIdentifier = "com.appstore.realipa"
	//   CFBundleDisplayName = "RealApp"
	//   CFBundleExecutable = "RealApp"
	//   CFBundleShortVersionString = "3.1.0"
	//   CFBundleVersion = "310"
	//   MinimumOSVersion = "14.0"
	//   CFBundleURLTypes = [ { CFBundleURLSchemes: ["realapp"] } ]
	//   NSAppTransportSecurity = { NSAllowsArbitraryLoads: true }
	type obj []byte
	var objs []obj
	addASCII := func(s string) byte {
		idx := byte(len(objs))
		var b bytes.Buffer
		if len(s) < 15 {
			b.WriteByte(0x50 | byte(len(s)))
		} else {
			b.WriteByte(0x5f)
			b.WriteByte(0x10)
			b.WriteByte(byte(len(s)))
		}
		b.WriteString(s)
		objs = append(objs, b.Bytes())
		return idx
	}
	addBool := func(v bool) byte {
		idx := byte(len(objs))
		if v {
			objs = append(objs, []byte{0x09})
		} else {
			objs = append(objs, []byte{0x08})
		}
		return idx
	}
	addArr := func(refs ...byte) byte {
		idx := byte(len(objs))
		b := append([]byte{0xA0 | byte(len(refs))}, refs...)
		objs = append(objs, b)
		return idx
	}
	addDict := func(kRefs, vRefs []byte) byte {
		idx := byte(len(objs))
		var b bytes.Buffer
		b.WriteByte(0xD0 | byte(len(kRefs)))
		b.Write(kRefs)
		b.Write(vRefs)
		objs = append(objs, b.Bytes())
		return idx
	}

	// Build sub-objects first
	kSchemes := addASCII("CFBundleURLSchemes")
	vScheme := addASCII("realapp")
	arrSchemes := addArr(vScheme)
	urlTypeDict := addDict([]byte{kSchemes}, []byte{arrSchemes})
	urlTypesArr := addArr(urlTypeDict)

	kArbitrary := addASCII("NSAllowsArbitraryLoads")
	vTrue := addBool(true)
	atsDict := addDict([]byte{kArbitrary}, []byte{vTrue})

	keys := []byte{
		addASCII("CFBundleIdentifier"),
		addASCII("CFBundleDisplayName"),
		addASCII("CFBundleExecutable"),
		addASCII("CFBundleShortVersionString"),
		addASCII("CFBundleVersion"),
		addASCII("MinimumOSVersion"),
		addASCII("CFBundleURLTypes"),
		addASCII("NSAppTransportSecurity"),
	}
	vals := []byte{
		addASCII("com.appstore.realipa"),
		addASCII("RealApp"),
		addASCII("RealApp"),
		addASCII("3.1.0"),
		addASCII("310"),
		addASCII("14.0"),
		urlTypesArr,
		atsDict,
	}
	top := addDict(keys, vals)

	var out bytes.Buffer
	out.WriteString("bplist00")
	offsets := make([]uint16, len(objs))
	for i, o := range objs {
		offsets[i] = uint16(out.Len())
		out.Write(o)
	}
	offTable := uint64(out.Len())
	for _, off := range offsets {
		_ = binary.Write(&out, binary.BigEndian, off)
	}
	var trailer [32]byte
	trailer[6] = 2 // offsetIntSize
	trailer[7] = 1 // objectRefSize
	binary.BigEndian.PutUint64(trailer[8:16], uint64(len(objs)))
	binary.BigEndian.PutUint64(trailer[16:24], uint64(top))
	binary.BigEndian.PutUint64(trailer[24:32], offTable)
	out.Write(trailer[:])
	return out.Bytes()
}

func buildMinimalArm64MachO(t *testing.T) []byte {
	t.Helper()
	buf := make([]byte, 32)
	le := binary.LittleEndian
	le.PutUint32(buf[0:4], macho.Magic64)
	le.PutUint32(buf[4:8], uint32(macho.CpuArm64))
	le.PutUint32(buf[12:16], uint32(macho.TypeExec))
	le.PutUint32(buf[24:28], macho.FlagPIE)
	return buf
}

func TestInspectIOSPackage_BinaryPlistAndEntitlements(t *testing.T) {
	tmp := t.TempDir()
	ipaPath := filepath.Join(tmp, "RealApp.ipa")

	f, err := os.Create(ipaPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	entries := map[string][]byte{
		"Payload/RealApp.app/Info.plist": buildMinimalTestBplistForIPA(t),
		"Payload/RealApp.app/RealApp":    buildMinimalArm64MachO(t),
		"Payload/RealApp.app/embedded.mobileprovision": []byte("CMSHDR<plist version=\"1.0\"><dict>" +
			"<key>TeamName</key><string>RealTeam</string>" +
			"<key>Entitlements</key><dict>" +
			"<key>application-identifier</key><string>TEAM1.com.appstore.realipa</string>" +
			"<key>get-task-allow</key><false/>" +
			"<key>aps-environment</key><string>production</string>" +
			"<key>keychain-access-groups</key><array><string>TEAM1.shared</string></array>" +
			"<key>com.apple.security.application-groups</key><array><string>group.realapp</string></array>" +
			"<key>com.apple.developer.associated-domains</key><array><string>applinks:realapp.example</string></array>" +
			"</dict></dict></plist>CMSTRAILER"),
	}
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(body)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	mgr, err := NewManager(filepath.Join(tmp, "vault"))
	if err != nil {
		t.Fatal(err)
	}
	item, err := mgr.ImportLocal(ImportRequest{FilePath: ipaPath})
	if err != nil {
		t.Fatalf("ImportLocal(IPA) failed: %v", err)
	}
	if item.PackageName != "com.appstore.realipa" ||
		item.AppLabel != "RealApp" ||
		item.VersionName != "3.1.0" ||
		item.VersionCode != "310" ||
		item.MinSDK != "14.0" {
		t.Fatalf("expected binary Info.plist metadata populated on IPA, got: %+v", item)
	}
	if item.ExtraMeta["plist_format"] != "bplist" ||
		item.ExtraMeta["url_schemes"] != "realapp" ||
		item.ExtraMeta["ats_allows_arbitrary_loads"] != "true" ||
		item.ExtraMeta["entitlements_aps_env"] != "production" ||
		item.ExtraMeta["entitlements_keychain_groups"] != "TEAM1.shared" ||
		item.ExtraMeta["entitlements_app_groups"] != "group.realapp" ||
		item.ExtraMeta["entitlements_associated_domains"] != "applinks:realapp.example" {
		t.Fatalf("unexpected IPA ExtraMeta: %+v", item.ExtraMeta)
	}

	// Verify UnpackPackage works on .ipa too
	unpackDir := filepath.Join(tmp, "ipa_unpacked")
	ures, err := UnpackPackage(ipaPath, unpackDir, "")
	if err != nil || ures.FileCount != 3 {
		t.Fatalf("UnpackPackage(IPA) failed: res=%+v err=%v", ures, err)
	}
	if _, err := os.Stat(filepath.Join(unpackDir, "Payload", "RealApp.app", "Info.plist")); err != nil {
		t.Fatalf("expected unpacked Info.plist: %v", err)
	}
}
