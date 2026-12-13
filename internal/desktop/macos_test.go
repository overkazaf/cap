package desktop

import (
	"bytes"
	"context"
	"debug/macho"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func buildTestMacBplist(t *testing.T) []byte {
	t.Helper()
	var objs [][]byte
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
	addArray := func(refs ...byte) byte {
		idx := byte(len(objs))
		b := append([]byte{0xa0 | byte(len(refs))}, refs...)
		objs = append(objs, b)
		return idx
	}
	addDict := func(keys, vals []byte) byte {
		idx := byte(len(objs))
		var b bytes.Buffer
		if len(keys) < 15 {
			b.WriteByte(0xd0 | byte(len(keys)))
		} else {
			b.WriteByte(0xdf)
			b.WriteByte(0x10)
			b.WriteByte(byte(len(keys)))
		}
		b.Write(keys)
		b.Write(vals)
		objs = append(objs, b.Bytes())
		return idx
	}

	kDisplayName := addASCII("CFBundleDisplayName")
	vDisplayName := addASCII("CapDesk Pro")
	kBundleID := addASCII("CFBundleIdentifier")
	vBundleID := addASCII("com.cap.desktop.pro")
	kExec := addASCII("CFBundleExecutable")
	vExec := addASCII("CapDesk")
	kShortVer := addASCII("CFBundleShortVersionString")
	vShortVer := addASCII("3.4.0")
	kVer := addASCII("CFBundleVersion")
	vVer := addASCII("3401")
	kMinOS := addASCII("LSMinimumSystemVersion")
	vMinOS := addASCII("13.0")

	kURLTypes := addASCII("CFBundleURLTypes")
	kURLSchemes := addASCII("CFBundleURLSchemes")
	vScheme1 := addASCII("capdesk")
	vScheme2 := addASCII("capauth")
	schemesArr := addArray(vScheme1, vScheme2)
	urlTypeDict := addDict([]byte{kURLSchemes}, []byte{schemesArr})
	urlTypesArr := addArray(urlTypeDict)

	kATS := addASCII("NSAppTransportSecurity")
	kAllowArb := addASCII("NSAllowsArbitraryLoads")
	vTrue := addBool(true)
	kExDomains := addASCII("NSExceptionDomains")
	kDom1 := addASCII("api.internal.test")
	emptyDomDict := addDict(nil, nil)
	exDomDict := addDict([]byte{kDom1}, []byte{emptyDomDict})
	atsDict := addDict([]byte{kAllowArb, kExDomains}, []byte{vTrue, exDomDict})

	rootRef := addDict(
		[]byte{kDisplayName, kBundleID, kExec, kShortVer, kVer, kMinOS, kURLTypes, kATS},
		[]byte{vDisplayName, vBundleID, vExec, vShortVer, vVer, vMinOS, urlTypesArr, atsDict},
	)

	var out bytes.Buffer
	out.WriteString("bplist00")
	offsets := make([]uint16, len(objs))
	for i, o := range objs {
		offsets[i] = uint16(out.Len())
		out.Write(o)
	}
	offsetTableOff := uint64(out.Len())
	for _, off := range offsets {
		_ = binary.Write(&out, binary.BigEndian, off)
	}

	// 32-byte trailer: 6 unused bytes, offsetIntSize=2, objectRefSize=1, numObjects, topObject, offsetTableOffset
	out.Write(make([]byte, 6))
	out.WriteByte(2)
	out.WriteByte(1)
	_ = binary.Write(&out, binary.BigEndian, uint64(len(objs)))
	_ = binary.Write(&out, binary.BigEndian, uint64(rootRef))
	_ = binary.Write(&out, binary.BigEndian, offsetTableOff)
	return out.Bytes()
}

func buildSyntheticMachO64(cpu macho.Cpu, flags uint32, dylibs, weakDylibs []string, withRestrict bool, syms []string) []byte {
	const (
		lcSymtab    = 0x02
		lcSegment64 = 0x19
	)

	var cmds bytes.Buffer
	ncmds := uint32(0)

	writeDylibCmd := func(cmdID uint32, name string) {
		nameBytes := append([]byte(name), 0)
		cmdSize := 24 + len(nameBytes)
		if rem := cmdSize % 8; rem != 0 {
			cmdSize += 8 - rem
		}
		var lc bytes.Buffer
		_ = binary.Write(&lc, binary.LittleEndian, cmdID)
		_ = binary.Write(&lc, binary.LittleEndian, uint32(cmdSize))
		_ = binary.Write(&lc, binary.LittleEndian, uint32(24))
		_ = binary.Write(&lc, binary.LittleEndian, uint32(0))
		_ = binary.Write(&lc, binary.LittleEndian, uint32(0x10000))
		_ = binary.Write(&lc, binary.LittleEndian, uint32(0x10000))
		lc.Write(nameBytes)
		for lc.Len() < cmdSize {
			lc.WriteByte(0)
		}
		cmds.Write(lc.Bytes())
		ncmds++
	}

	for _, dl := range dylibs {
		writeDylibCmd(lcMacLoadDylib, dl)
	}
	for _, dl := range weakDylibs {
		writeDylibCmd(lcMacLoadWeakDylib, dl)
	}

	// LC_BUILD_VERSION (macOS 13.5)
	_ = binary.Write(&cmds, binary.LittleEndian, uint32(lcMacBuildVersion))
	_ = binary.Write(&cmds, binary.LittleEndian, uint32(24))
	_ = binary.Write(&cmds, binary.LittleEndian, uint32(machoPlatformMacOS))
	_ = binary.Write(&cmds, binary.LittleEndian, uint32((13<<16)|(5<<8)))
	_ = binary.Write(&cmds, binary.LittleEndian, uint32(14<<16))
	_ = binary.Write(&cmds, binary.LittleEndian, uint32(0))
	ncmds++

	if withRestrict {
		// LC_SEGMENT_64 (72 bytes, 0 sections) named __RESTRICT
		var segName [16]byte
		copy(segName[:], "__RESTRICT")
		_ = binary.Write(&cmds, binary.LittleEndian, uint32(lcSegment64))
		_ = binary.Write(&cmds, binary.LittleEndian, uint32(72))
		cmds.Write(segName[:])
		_ = binary.Write(&cmds, binary.LittleEndian, uint64(0x100000000)) // vmaddr
		_ = binary.Write(&cmds, binary.LittleEndian, uint64(0x1000))      // vmsize
		_ = binary.Write(&cmds, binary.LittleEndian, uint64(0))           // fileoff
		_ = binary.Write(&cmds, binary.LittleEndian, uint64(0))           // filesize
		_ = binary.Write(&cmds, binary.LittleEndian, uint32(1))           // maxprot
		_ = binary.Write(&cmds, binary.LittleEndian, uint32(1))           // initprot
		_ = binary.Write(&cmds, binary.LittleEndian, uint32(0))           // nsects
		_ = binary.Write(&cmds, binary.LittleEndian, uint32(0))           // flags
		ncmds++
	}

	// Optional LC_SYMTAB (24 bytes) with nlist_64 entries & string table appended after header+cmds.
	var symTable bytes.Buffer
	var strTable bytes.Buffer
	if len(syms) > 0 {
		strTable.WriteByte(0) // index 0 is empty string
		for _, s := range syms {
			strOff := uint32(strTable.Len())
			strTable.WriteString(s)
			strTable.WriteByte(0)
			// nlist_64: n_strx(4), n_type(1), n_sect(1), n_desc(2), n_value(8) = 16 bytes
			_ = binary.Write(&symTable, binary.LittleEndian, strOff)
			symTable.WriteByte(0x01) // N_EXT | N_UNDF
			symTable.WriteByte(0)    // NO_SECT
			_ = binary.Write(&symTable, binary.LittleEndian, uint16(0))
			_ = binary.Write(&symTable, binary.LittleEndian, uint64(0))
		}
		headerPlusCmds := uint32(32 + cmds.Len() + 24)
		symOff := headerPlusCmds
		strOff := symOff + uint32(symTable.Len())

		_ = binary.Write(&cmds, binary.LittleEndian, uint32(lcSymtab))
		_ = binary.Write(&cmds, binary.LittleEndian, uint32(24))
		_ = binary.Write(&cmds, binary.LittleEndian, symOff)
		_ = binary.Write(&cmds, binary.LittleEndian, uint32(len(syms)))
		_ = binary.Write(&cmds, binary.LittleEndian, strOff)
		_ = binary.Write(&cmds, binary.LittleEndian, uint32(strTable.Len()))
		ncmds++
	}

	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint32(macho.Magic64))
	_ = binary.Write(&out, binary.LittleEndian, uint32(cpu))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(macho.TypeExec))
	_ = binary.Write(&out, binary.LittleEndian, ncmds)
	_ = binary.Write(&out, binary.LittleEndian, uint32(cmds.Len()))
	_ = binary.Write(&out, binary.LittleEndian, flags)
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	out.Write(cmds.Bytes())
	out.Write(symTable.Bytes())
	out.Write(strTable.Bytes())
	return out.Bytes()
}

func buildSyntheticFatMachO(slicesData []struct {
	cpu  macho.Cpu
	data []byte
}) []byte {
	const pageAlign = 4096
	var out bytes.Buffer
	_ = binary.Write(&out, binary.BigEndian, uint32(macho.MagicFat))
	_ = binary.Write(&out, binary.BigEndian, uint32(len(slicesData)))

	curOff := uint32(pageAlign)
	type entry struct {
		cpu  macho.Cpu
		off  uint32
		size uint32
		data []byte
	}
	entries := make([]entry, 0, len(slicesData))
	for _, s := range slicesData {
		entries = append(entries, entry{
			cpu:  s.cpu,
			off:  curOff,
			size: uint32(len(s.data)),
			data: s.data,
		})
		curOff += alignUp(uint32(len(s.data)), pageAlign)
	}

	for _, e := range entries {
		_ = binary.Write(&out, binary.BigEndian, uint32(e.cpu))
		_ = binary.Write(&out, binary.BigEndian, uint32(0)) // subcpu
		_ = binary.Write(&out, binary.BigEndian, e.off)
		_ = binary.Write(&out, binary.BigEndian, e.size)
		_ = binary.Write(&out, binary.BigEndian, uint32(12)) // 2^12 = 4096
	}

	for _, e := range entries {
		for uint32(out.Len()) < e.off {
			out.WriteByte(0)
		}
		out.Write(e.data)
	}
	return out.Bytes()
}

func TestAnalyzeMacAppBundleElectronUniversal(t *testing.T) {
	tmp := t.TempDir()
	appDir := filepath.Join(tmp, "CapDesk.app")
	contentsDir := filepath.Join(appDir, "Contents")
	macosDir := filepath.Join(contentsDir, "MacOS")
	fwDir := filepath.Join(contentsDir, "Frameworks", "Electron Framework.framework")
	resDir := filepath.Join(contentsDir, "Resources")

	for _, dir := range []string{macosDir, fwDir, resDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	// Write binary Info.plist
	if err := os.WriteFile(filepath.Join(contentsDir, "Info.plist"), buildTestMacBplist(t), 0o644); err != nil {
		t.Fatalf("write Info.plist: %v", err)
	}

	// Write valid Electron app.asar
	asarBytes := buildSyntheticASAR(t, map[string][]byte{
		"package.json": []byte(`{"name":"capdesk","version":"3.4.0"}`),
	}, nil)
	asarPath := filepath.Join(resDir, "app.asar")
	if err := os.WriteFile(asarPath, asarBytes, 0o644); err != nil {
		t.Fatalf("write app.asar: %v", err)
	}

	// Write Universal Fat Mach-O (arm64 + x86_64) with PIE, ARC, StackCanary, __RESTRICT, weak dylib
	dylibs := []string{
		"/System/Library/Frameworks/Cocoa.framework/Cocoa",
		"/usr/lib/libSystem.B.dylib",
	}
	weakDylibs := []string{
		"@rpath/TelemetryKit.framework/TelemetryKit",
	}
	syms := []string{"_objc_release", "___stack_chk_fail"}
	arm64Slice := buildSyntheticMachO64(macho.CpuArm64, machoFlagPIEConsistent, dylibs, weakDylibs, true, syms)
	amd64Slice := buildSyntheticMachO64(macho.CpuAmd64, machoFlagPIEConsistent, dylibs, weakDylibs, true, syms)
	fatBin := buildSyntheticFatMachO([]struct {
		cpu  macho.Cpu
		data []byte
	}{
		{cpu: macho.CpuArm64, data: arm64Slice},
		{cpu: macho.CpuAmd64, data: amd64Slice},
	})
	execPath := filepath.Join(macosDir, "CapDesk")
	if err := os.WriteFile(execPath, fatBin, 0o755); err != nil {
		t.Fatalf("write Fat Mach-O: %v", err)
	}

	// Inject deterministic mock codesign runner for darwin.
	origRunner := macCodesignRunner
	macCodesignRunner = func(ctx context.Context, args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "--entitlements") {
			return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>com.apple.security.network.client</key><true/>
  <key>com.apple.security.cs.allow-jit</key><true/>
</dict>
</plist>`), nil
		}
		return []byte(`Executable=/Applications/CapDesk.app/Contents/MacOS/CapDesk
Identifier=com.cap.desktop.pro
Format=app bundle with Mach-O universal (x86_64 arm64)
CodeDirectory v=20500 size=1024 flags=0x10000(runtime) hashes=12+5 location=embedded
Authority=Developer ID Application: Cap Labs Inc (TEAM123456)
Authority=Developer ID Certification Authority
TeamIdentifier=TEAM123456`), nil
	}
	defer func() { macCodesignRunner = origRunner }()

	rep, err := AnalyzeMacApp(appDir)
	if err != nil {
		t.Fatalf("AnalyzeMacApp(.app): %v", err)
	}

	if rep.Kind != "app_bundle" || rep.AppName != "CapDesk Pro" || rep.BundleID != "com.cap.desktop.pro" {
		t.Errorf("unexpected bundle identity: kind=%q name=%q id=%q", rep.Kind, rep.AppName, rep.BundleID)
	}
	if rep.ShortVersion != "3.4.0" || rep.Version != "3401" || rep.MinMacOS != "13.0" {
		t.Errorf("unexpected version/minOS: short=%q ver=%q min=%q", rep.ShortVersion, rep.Version, rep.MinMacOS)
	}
	if !slices.Contains(rep.URLSchemes, "capdesk") || !slices.Contains(rep.URLSchemes, "capauth") {
		t.Errorf("unexpected url_schemes: %v", rep.URLSchemes)
	}
	if !rep.ATSAllowsArbitraryLoads || !slices.Contains(rep.ATSExceptionDomains, "api.internal.test") {
		t.Errorf("unexpected ATS config: allow=%v domains=%v", rep.ATSAllowsArbitraryLoads, rep.ATSExceptionDomains)
	}
	if !rep.IsUniversal || !slices.Contains(rep.Architectures, "arm64") || !slices.Contains(rep.Architectures, "x86_64") {
		t.Errorf("unexpected arch info: universal=%v arches=%v", rep.IsUniversal, rep.Architectures)
	}
	if !slices.Contains(rep.Dylibs, "@rpath/TelemetryKit.framework/TelemetryKit") {
		t.Errorf("expected LC_LOAD_WEAK_DYLIB in dylibs, got %v", rep.Dylibs)
	}
	if !rep.IsElectron || rep.ASARPath != asarPath {
		t.Errorf("expected Electron detection with asarPath=%q, got isElectron=%v path=%q", asarPath, rep.IsElectron, rep.ASARPath)
	}
	if !rep.Mitigations.PIE || !rep.Mitigations.ARC || !rep.Mitigations.StackCanary || !rep.Mitigations.RestrictSegment {
		t.Errorf("expected PIE/ARC/StackCanary/RestrictSegment true, got %+v", rep.Mitigations)
	}
	if runtime.GOOS == "darwin" {
		if rep.CodeSign == nil || !rep.CodeSign.Signed || !rep.CodeSign.HardenedRuntime || rep.CodeSign.TeamID != "TEAM123456" || !strings.Contains(rep.CodeSign.Authority, "Cap Labs") {
			t.Fatalf("unexpected darwin codesign info: %+v", rep.CodeSign)
		}
		if len(rep.CodeSign.Authorities) != 2 {
			t.Errorf("expected 2 authorities, got %v", rep.CodeSign.Authorities)
		}
		if rep.Entitlements["com.apple.security.network.client"] != true || rep.CodeSign.Entitlements["com.apple.security.network.client"] != true {
			t.Errorf("expected parsed XML entitlements on report & codesign, got %+v", rep.Entitlements)
		}
		if rep.Mitigations.HardeningScore != 100 {
			t.Errorf("hardening_score = %d, want 100", rep.Mitigations.HardeningScore)
		}
	} else if rep.Mitigations.HardeningScore != 80 {
		t.Errorf("hardening_score = %d, want 80 (non-darwin without codesign)", rep.Mitigations.HardeningScore)
	}
}

func TestAnalyzeMacStandaloneMachOAndXMLPlist(t *testing.T) {
	tmp := t.TempDir()

	// Disable codesign calls in this unit test so standalone Mach-O stays pure-Go & fast.
	origRunner := macCodesignRunner
	macCodesignRunner = func(ctx context.Context, args ...string) ([]byte, error) {
		return []byte("code object is not signed at all"), nil
	}
	defer func() { macCodesignRunner = origRunner }()

	// 1. Standalone thin Mach-O binary
	thinBin := buildSyntheticMachO64(
		macho.CpuArm64,
		machoFlagPIEConsistent,
		[]string{"/usr/lib/libSystem.B.dylib"},
		nil,
		false,
		[]string{"_objc_release"},
	)
	binPath := filepath.Join(tmp, "helper_tool")
	if err := os.WriteFile(binPath, thinBin, 0o755); err != nil {
		t.Fatalf("write thin Mach-O: %v", err)
	}

	rep, err := AnalyzeMacApp(binPath)
	if err != nil {
		t.Fatalf("AnalyzeMacApp(standalone): %v", err)
	}
	if rep.Kind != "macho" || rep.IsUniversal || !slices.Contains(rep.Architectures, "arm64") {
		t.Errorf("unexpected standalone Mach-O report: kind=%q univ=%v arches=%v", rep.Kind, rep.IsUniversal, rep.Architectures)
	}
	if rep.MinMacOS != "13.5" {
		t.Errorf("min_macos from LC_BUILD_VERSION = %q, want 13.5", rep.MinMacOS)
	}
	if !rep.Mitigations.PIE || !rep.Mitigations.ARC || rep.Mitigations.StackCanary || rep.Mitigations.HardeningScore != 45 {
		t.Errorf("unexpected standalone mitigations: %+v", rep.Mitigations)
	}

	// 2. XML Info.plist fallback inside .app bundle
	xmlApp := filepath.Join(tmp, "XMLApp.app")
	_ = os.MkdirAll(filepath.Join(xmlApp, "Contents", "MacOS"), 0o755)
	xmlPlist := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>XMLDesktop</string>
  <key>CFBundleIdentifier</key><string>com.xml.desktop</string>
  <key>CFBundleExecutable</key><string>XMLDesktop</string>
  <key>CFBundleShortVersionString</key><string>1.2.3</string>
</dict></plist>`
	_ = os.WriteFile(filepath.Join(xmlApp, "Contents", "Info.plist"), []byte(xmlPlist), 0o644)
	_ = os.WriteFile(filepath.Join(xmlApp, "Contents", "MacOS", "XMLDesktop"), thinBin, 0o755)

	xmlRep, err := AnalyzeMacApp(xmlApp)
	if err != nil {
		t.Fatalf("AnalyzeMacApp(xml .app): %v", err)
	}
	if xmlRep.AppName != "XMLDesktop" || xmlRep.BundleID != "com.xml.desktop" || xmlRep.ShortVersion != "1.2.3" {
		t.Errorf("unexpected xml bundle metadata: %+v", xmlRep)
	}

	// 3. Direct codesign output parser tests (signed, adhoc, unsigned)
	adhoc := parseCodesignOutput("Identifier=demo\nSignature=adhoc\nCodeDirectory v=20400 flags=0x2(adhoc)")
	if adhoc == nil || !adhoc.Signed || !adhoc.AdHoc || adhoc.HardenedRuntime {
		t.Errorf("unexpected adhoc codesign parse: %+v", adhoc)
	}
	unsigned := parseCodesignOutput("foo: code object is not signed at all")
	if unsigned == nil || unsigned.Signed {
		t.Errorf("unexpected unsigned codesign parse: %+v", unsigned)
	}

	// 4. probeMacCodeSign must resolve filepath.Abs and pass "--" before targetPath
	// so dash-prefixed filenames cannot be interpreted as flags by codesign.
	var capturedCalls [][]string
	macCodesignRunner = func(ctx context.Context, args ...string) ([]byte, error) {
		capturedCalls = append(capturedCalls, append([]string(nil), args...))
		if slices.Contains(args, "--entitlements") {
			return []byte(`<plist version="1.0"><dict></dict></plist>`), nil
		}
		return []byte("Identifier=com.cap.dash\nAuthority=Developer ID Application: Test\n"), nil
	}
	cs := probeMacCodeSign(context.Background(), "-weird-target.app")
	if cs == nil || !cs.Signed {
		t.Fatalf("expected signed codesign result from mock runner, got %+v", cs)
	}
	if len(capturedCalls) != 2 {
		t.Fatalf("expected 2 codesign invocations, got %d: %v", len(capturedCalls), capturedCalls)
	}
	for i, callArgs := range capturedCalls {
		if len(callArgs) < 2 || callArgs[len(callArgs)-2] != "--" {
			t.Errorf("codesign call %d missing '--' separator before target path: %v", i, callArgs)
		}
		targetArg := callArgs[len(callArgs)-1]
		if !filepath.IsAbs(targetArg) || !strings.HasSuffix(targetArg, "-weird-target.app") {
			t.Errorf("codesign call %d target arg = %q, want absolute path ending in -weird-target.app", i, targetArg)
		}
	}
}
