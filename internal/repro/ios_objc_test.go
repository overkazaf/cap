package repro

import (
	"bytes"
	"debug/macho"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type synthRichMachOOpts struct {
	pie             bool
	nx              bool
	restrictSeg     bool
	swiftSection    bool
	cryptID         uint32
	dylibs          []string
	imports         []string
	exports         []string
	objcClasses     []string
	objcMethods     []string
	selRefMethodIdx []int  // indices into objcMethods referenced by __DATA/__objc_selrefs
	selRefTagMask   uint64 // optional high-bit pointer tag (e.g. arm64e) for testing tag stripping
}

func buildSyntheticRichMachO64(t *testing.T, opts synthRichMachOOpts) []byte {
	t.Helper()
	le := binary.LittleEndian

	var classNamesBuf bytes.Buffer
	for _, c := range opts.objcClasses {
		classNamesBuf.WriteString(c)
		classNamesBuf.WriteByte(0)
	}
	if classNamesBuf.Len() == 0 {
		classNamesBuf.WriteByte(0)
	}

	var methNamesBuf bytes.Buffer
	methOffsets := make([]uint64, len(opts.objcMethods))
	for i, m := range opts.objcMethods {
		methOffsets[i] = uint64(methNamesBuf.Len())
		methNamesBuf.WriteString(m)
		methNamesBuf.WriteByte(0)
	}
	if methNamesBuf.Len() == 0 {
		methNamesBuf.WriteByte(0)
	}

	const (
		textVMBase     = uint64(0x100000000)
		classNamesAddr = uint64(0x100001000)
		methNamesAddr  = uint64(0x100002000)
		swiftTypesAddr = uint64(0x100006000)
		dataVMBase     = uint64(0x100008000)
		selRefsAddr    = uint64(0x100008000)
		restrictVMBase = uint64(0x100010000)
	)

	var selRefsBuf bytes.Buffer
	for i, idx := range opts.selRefMethodIdx {
		if idx < 0 || idx >= len(methOffsets) {
			continue
		}
		ptr := methNamesAddr + methOffsets[idx]
		if i == len(opts.selRefMethodIdx)-1 && opts.selRefTagMask != 0 {
			ptr |= opts.selRefTagMask
		}
		_ = binary.Write(&selRefsBuf, le, ptr)
	}
	if selRefsBuf.Len() == 0 {
		_ = binary.Write(&selRefsBuf, le, uint64(0))
	}

	swiftTypesData := []byte{0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00}

	// Build string table and nlist64 entries.
	var strtab []byte
	strtab = append(strtab, 0)
	addStr := func(s string) uint32 {
		off := uint32(len(strtab))
		strtab = append(strtab, []byte(s)...)
		strtab = append(strtab, 0)
		return off
	}

	var nlists bytes.Buffer
	writeSym := func(name string, symType, sect uint8, val uint64) {
		var nl macho.Nlist64
		nl.Name = addStr(name)
		nl.Type = symType
		nl.Sect = sect
		nl.Value = val
		_ = binary.Write(&nlists, le, nl)
	}
	for _, imp := range opts.imports {
		writeSym(imp, 0x01, 0, 0) // N_EXT, N_UNDF
	}
	for i, exp := range opts.exports {
		writeSym(exp, 0x0f, 1, textVMBase+0x400+uint64(i*16)) // N_EXT | N_SECT
	}

	// Build LC_LOAD_DYLIB commands.
	var dylibCmds [][]byte
	for _, lib := range opts.dylibs {
		nameBytes := append([]byte(lib), 0)
		cmdLen := 24 + len(nameBytes)
		for cmdLen%8 != 0 {
			cmdLen++
		}
		buf := make([]byte, cmdLen)
		le.PutUint32(buf[0:4], uint32(macho.LoadCmdDylib))
		le.PutUint32(buf[4:8], uint32(cmdLen))
		le.PutUint32(buf[8:12], 24)
		le.PutUint32(buf[12:16], 2)
		le.PutUint32(buf[16:20], 0x00010000)
		le.PutUint32(buf[20:24], 0x00010000)
		copy(buf[24:], nameBytes)
		dylibCmds = append(dylibCmds, buf)
	}

	// LC_ENCRYPTION_INFO_64 (24 bytes)
	encCmd := make([]byte, 24)
	le.PutUint32(encCmd[0:4], lcEncryptionInfo64)
	le.PutUint32(encCmd[4:8], 24)
	le.PutUint32(encCmd[8:12], 0x4000)
	le.PutUint32(encCmd[12:16], 0x1000)
	le.PutUint32(encCmd[16:20], opts.cryptID)

	// LC_BUILD_VERSION (24 bytes)
	bvCmd := make([]byte, 24)
	le.PutUint32(bvCmd[0:4], lcBuildVersion)
	le.PutUint32(bvCmd[4:8], 24)
	le.PutUint32(bvCmd[8:12], 2) // iOS
	le.PutUint32(bvCmd[12:16], (16<<16)|(4<<8))
	le.PutUint32(bvCmd[16:20], (17<<16)|(0<<8))

	textNsect := uint32(2)
	if opts.swiftSection {
		textNsect = 3
	}
	const machoHdrSize = 32
	textSegSize := 72 + int(textNsect)*80
	const dataSegSize = 72 + 1*80
	const restrictSegSize = 72
	const symtabSize = 24

	sizeofCmds := textSegSize + dataSegSize + symtabSize + len(encCmd) + len(bvCmd)
	ncmds := uint32(5 + len(dylibCmds))
	if opts.restrictSeg {
		sizeofCmds += restrictSegSize
		ncmds++
	}
	for _, dc := range dylibCmds {
		sizeofCmds += len(dc)
	}

	payloadOff := machoHdrSize + sizeofCmds
	for payloadOff%8 != 0 {
		payloadOff++
	}

	classNamesOff := uint32(payloadOff)
	classNamesBytes := classNamesBuf.Bytes()
	methNamesOff := classNamesOff + uint32(len(classNamesBytes))
	methNamesBytes := methNamesBuf.Bytes()
	swiftTypesOff := methNamesOff + uint32(len(methNamesBytes))
	for swiftTypesOff%8 != 0 {
		swiftTypesOff++
	}
	selRefsOff := swiftTypesOff
	if opts.swiftSection {
		selRefsOff = swiftTypesOff + uint32(len(swiftTypesData))
		for selRefsOff%8 != 0 {
			selRefsOff++
		}
	}
	selRefsBytes := selRefsBuf.Bytes()
	symOff := selRefsOff + uint32(len(selRefsBytes))
	for symOff%8 != 0 {
		symOff++
	}
	strOff := symOff + uint32(nlists.Len())
	totalSize := int(strOff) + len(strtab)

	out := make([]byte, totalSize)

	var flags uint32
	if opts.pie {
		flags |= mhFlagPIE
	}
	if !opts.nx {
		flags |= mhFlagAllowStackExec
	}
	le.PutUint32(out[0:4], macho.Magic64)
	le.PutUint32(out[4:8], uint32(macho.CpuArm64))
	le.PutUint32(out[8:12], 2) // arm64e
	le.PutUint32(out[12:16], uint32(macho.TypeExec))
	le.PutUint32(out[16:20], ncmds)
	le.PutUint32(out[20:24], uint32(sizeofCmds))
	le.PutUint32(out[24:28], flags)

	pos := machoHdrSize
	writeSeg64 := func(segName string, vmAddr, fileOff, fileSize uint64, nsect uint32) {
		var seg macho.Segment64
		seg.Cmd = macho.LoadCmdSegment64
		seg.Len = uint32(72 + nsect*80)
		copy(seg.Name[:], segName)
		seg.Addr = vmAddr
		seg.Memsz = fileSize
		seg.Offset = fileOff
		seg.Filesz = fileSize
		seg.Maxprot = 7
		seg.Prot = 5
		seg.Nsect = nsect
		var b bytes.Buffer
		_ = binary.Write(&b, le, seg)
		copy(out[pos:], b.Bytes())
		pos += 72
	}
	writeSec64 := func(secName, segName string, addr, size uint64, off uint32) {
		var sec macho.Section64
		copy(sec.Name[:], secName)
		copy(sec.Seg[:], segName)
		sec.Addr = addr
		sec.Size = size
		sec.Offset = off
		sec.Align = 3
		var b bytes.Buffer
		_ = binary.Write(&b, le, sec)
		copy(out[pos:], b.Bytes())
		pos += 80
	}

	textEnd := methNamesOff + uint32(len(methNamesBytes))
	if opts.swiftSection {
		textEnd = swiftTypesOff + uint32(len(swiftTypesData))
	}
	writeSeg64("__TEXT", textVMBase, uint64(classNamesOff), uint64(textEnd-classNamesOff), textNsect)
	writeSec64("__objc_classname", "__TEXT", classNamesAddr, uint64(len(classNamesBytes)), classNamesOff)
	writeSec64("__objc_methname", "__TEXT", methNamesAddr, uint64(len(methNamesBytes)), methNamesOff)
	if opts.swiftSection {
		writeSec64("__swift5_types", "__TEXT", swiftTypesAddr, uint64(len(swiftTypesData)), swiftTypesOff)
	}

	writeSeg64("__DATA", dataVMBase, uint64(selRefsOff), uint64(len(selRefsBytes)), 1)
	writeSec64("__objc_selrefs", "__DATA", selRefsAddr, uint64(len(selRefsBytes)), selRefsOff)

	if opts.restrictSeg {
		writeSeg64("__RESTRICT", restrictVMBase, 0, 0, 0)
	}

	var symCmd macho.SymtabCmd
	symCmd.Cmd = macho.LoadCmdSymtab
	symCmd.Len = symtabSize
	symCmd.Symoff = symOff
	symCmd.Nsyms = uint32(len(opts.imports) + len(opts.exports))
	symCmd.Stroff = strOff
	symCmd.Strsize = uint32(len(strtab))
	var sb bytes.Buffer
	_ = binary.Write(&sb, le, symCmd)
	copy(out[pos:], sb.Bytes())
	pos += symtabSize

	copy(out[pos:], encCmd)
	pos += len(encCmd)
	copy(out[pos:], bvCmd)
	pos += len(bvCmd)
	for _, dc := range dylibCmds {
		copy(out[pos:], dc)
		pos += len(dc)
	}

	copy(out[classNamesOff:], classNamesBytes)
	copy(out[methNamesOff:], methNamesBytes)
	if opts.swiftSection {
		copy(out[swiftTypesOff:], swiftTypesData)
	}
	copy(out[selRefsOff:], selRefsBytes)
	copy(out[symOff:], nlists.Bytes())
	copy(out[strOff:], strtab)

	return out
}

func TestAnalyzeIOSBinary_EnhancedObjCSelRefsSwiftAndHardening(t *testing.T) {
	tmp := t.TempDir()
	machoBytes := buildSyntheticRichMachO64(t, synthRichMachOOpts{
		pie:          true,
		nx:           true,
		restrictSeg:  true,
		swiftSection: true,
		cryptID:      1,
		dylibs: []string{
			"/usr/lib/swift/libswiftCore.dylib",
			"/usr/lib/swift/libswiftFoundation.dylib",
			"/System/Library/Frameworks/CryptoKit.framework/CryptoKit",
			"@rpath/Alamofire.framework/Alamofire",
			"@rpath/Moya.framework/Moya",
			"@rpath/TrustKit.framework/TrustKit",
			"@rpath/AFNetworking.framework/AFNetworking",
		},
		imports: []string{
			"_objc_release",
			"___stack_chk_fail",
			"_CCCrypt",
			"_CCHmac",
			"_swift_allocObject",
			"_$s9CryptoKit6SHA256V4hash",
		},
		exports: []string{
			"_$s9Alamofire7SessionC7request",
			"_$s10DemoSigner11TokenHelperC10signParams",
			"_OBJC_CLASS_$_TSKPinningValidator",
		},
		objcClasses: []string{
			"PlainViewController",
			"HomeBannerCell",
			"HMACRequestSigner",
			"SSLTrustEvaluator",
			"_TtC10AuthClient13RequestSigner",
		},
		objcMethods: []string{
			"viewDidLoad",
			"computeHMACSignature:timestamp:",
			"evaluateServerTrust:forDomain:",
			"cellForRowAtIndexPath:",
		},
		selRefMethodIdx: []int{1, 2},
		selRefTagMask:   0x8001000000000000, // simulate arm64e tagged pointer on second entry
	})

	binPath := filepath.Join(tmp, "SwiftDemoApp")
	if err := os.WriteFile(binPath, machoBytes, 0o755); err != nil {
		t.Fatalf("write synthetic Mach-O: %v", err)
	}

	report, err := AnalyzeIOSBinary(binPath)
	if err != nil {
		t.Fatalf("AnalyzeIOSBinary: %v", err)
	}

	// 1. Verify __objc_selrefs extraction (including arm64e tagged pointer).
	for _, wantSel := range []string{"computeHMACSignature:timestamp:", "evaluateServerTrust:forDomain:"} {
		if !slices.Contains(report.ObjCSelRefs, wantSel) {
			t.Errorf("expected ObjCSelRefs to contain %q, got %v", wantSel, report.ObjCSelRefs)
		}
	}

	// 2. Verify prioritized ObjC classes and selectors surface signing/crypto/network first.
	if len(report.PriorityObjCClasses) == 0 {
		t.Fatalf("expected non-empty PriorityObjCClasses")
	}
	for _, wantCls := range []string{"HMACRequestSigner", "SSLTrustEvaluator", "_TtC10AuthClient13RequestSigner"} {
		if !slices.Contains(report.PriorityObjCClasses, wantCls) {
			t.Errorf("expected PriorityObjCClasses to include %q, got %v", wantCls, report.PriorityObjCClasses)
		}
	}
	if slices.Contains(report.PriorityObjCClasses, "PlainViewController") {
		t.Errorf("did not expect generic UI class in PriorityObjCClasses: %v", report.PriorityObjCClasses)
	}
	if len(report.PriorityObjCSelectors) < 2 ||
		!slices.Contains(report.PriorityObjCSelectors, "computeHMACSignature:timestamp:") ||
		!slices.Contains(report.PriorityObjCSelectors, "evaluateServerTrust:forDomain:") {
		t.Errorf("unexpected PriorityObjCSelectors: %v", report.PriorityObjCSelectors)
	}

	// 3. Verify Swift runtime, modules, demangled symbols, and known iOS frameworks.
	if report.Swift == nil || !report.Swift.UsesSwift {
		t.Fatalf("expected Swift metadata with UsesSwift=true, got %+v", report.Swift)
	}
	if !slices.Contains(report.Swift.RuntimeLibraries, "libswiftCore.dylib") {
		t.Errorf("expected libswiftCore.dylib in RuntimeLibraries, got %v", report.Swift.RuntimeLibraries)
	}
	for _, wantMod := range []string{"Alamofire", "AuthClient", "CryptoKit", "DemoSigner"} {
		if !slices.Contains(report.Swift.Modules, wantMod) {
			t.Errorf("expected Swift module %q, got %v", wantMod, report.Swift.Modules)
		}
	}
	for _, wantSym := range []string{
		"DemoSigner.TokenHelper.signParams",
		"CryptoKit.SHA256.hash",
		"Alamofire.Session.request",
		"AuthClient.RequestSigner",
	} {
		if !slices.Contains(report.Swift.Symbols, wantSym) {
			t.Errorf("expected demangled Swift symbol %q, got %v", wantSym, report.Swift.Symbols)
		}
	}
	for _, wantSDK := range []string{"AFNetworking", "Alamofire", "CommonCrypto", "CryptoKit", "Moya", "TrustKit"} {
		if !slices.Contains(report.Swift.DetectedFrameworks, wantSDK) {
			t.Errorf("expected detected framework %q, got %v", wantSDK, report.Swift.DetectedFrameworks)
		}
	}

	// 4. Verify structured security hardening summary & FairPlay informational flag.
	if !report.FairPlayEncrypted || !report.FairPlayEncryptedFlag {
		t.Errorf("expected FairPlayEncrypted & FairPlayEncryptedFlag true, got %v / %v", report.FairPlayEncrypted, report.FairPlayEncryptedFlag)
	}
	if report.Hardening == nil {
		t.Fatal("expected non-nil Hardening summary")
	}
	h := report.Hardening
	if !h.PIE || !h.NX || !h.ARC || !h.StackCanary || !h.RestrictSegment || !h.FairPlayEncryptedFlag || h.CryptID != 1 {
		t.Errorf("unexpected Hardening flags: %+v", h)
	}
	if h.HardeningScore != 100 {
		t.Errorf("expected HardeningScore=100, got %d", h.HardeningScore)
	}
	if !strings.Contains(h.Summary, "FairPlayEncrypted=true") {
		t.Errorf("unexpected Hardening summary: %q", h.Summary)
	}

	// 5. Verify JSON serialization includes expected new fields.
	rawJSON, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("json.Marshal(report): %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(report): %v", err)
	}
	for _, key := range []string{"fairplay_encrypted", "fairplay_encrypted_flag", "objc_selrefs", "priority_objc_classes", "priority_objc_selectors", "swift", "hardening"} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("expected JSON key %q in IOSBinaryReport", key)
		}
	}
}

func TestAnalyzeIOSBinary_UnencryptedHardening(t *testing.T) {
	tmp := t.TempDir()
	machoBytes := buildSyntheticRichMachO64(t, synthRichMachOOpts{
		pie:     false,
		nx:      false,
		cryptID: 0,
	})
	binPath := filepath.Join(tmp, "WeakBin")
	if err := os.WriteFile(binPath, machoBytes, 0o755); err != nil {
		t.Fatalf("write weak binary: %v", err)
	}

	rep, err := AnalyzeIOSBinary(binPath)
	if err != nil {
		t.Fatalf("AnalyzeIOSBinary: %v", err)
	}
	if rep.FairPlayEncrypted || rep.FairPlayEncryptedFlag {
		t.Errorf("expected unencrypted flags false, got %v / %v", rep.FairPlayEncrypted, rep.FairPlayEncryptedFlag)
	}
	if rep.Hardening == nil || rep.Hardening.HardeningScore != 0 || rep.Hardening.PIE || rep.Hardening.ARC || rep.Hardening.StackCanary || rep.Hardening.FairPlayEncryptedFlag {
		t.Errorf("expected zero hardening score for unhardened binary, got %+v", rep.Hardening)
	}
}

func TestDemangleSwiftSymbolAndPrioritizedBounding(t *testing.T) {
	cases := []struct {
		sym      string
		wantMod  string
		wantRead string
		wantOK   bool
	}{
		{"_$s9Alamofire7SessionC7request", "Alamofire", "Alamofire.Session.request", true},
		{"$s9CryptoKit6SHA256V4hash", "CryptoKit", "CryptoKit.SHA256.hash", true},
		{"$ss6StringV", "Swift", "Swift.String", true},
		{"__T08DemoCore9APIClientC", "DemoCore", "DemoCore.APIClient", true},
		{"_TtC10AuthClient13RequestSigner", "AuthClient", "AuthClient.RequestSigner", true},
		// Malformed / edge inputs must never panic:
		{"_$s9999999999999999999999abc", "", "", false},
		{"_$s", "", "", false},
		{"_objc_msgSend", "", "", false},
	}
	for _, tc := range cases {
		mod, read, ok := demangleSwiftSymbol(tc.sym)
		if ok != tc.wantOK || mod != tc.wantMod || read != tc.wantRead {
			t.Errorf("demangleSwiftSymbol(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.sym, mod, read, ok, tc.wantMod, tc.wantRead, tc.wantOK)
		}
	}

	// Verify prioritizeAndBoundObjC preserves high-value signing/crypto classes
	// even when total class count exceeds the cap.
	huge := make(map[string]bool, 5005)
	for i := 0; i < 5000; i++ {
		huge[fmt.Sprintf("AAViewCell%04d", i)] = true
	}
	huge["ZZZCryptoRequestSigner"] = true
	huge["ZZZSSLTrustPinningManager"] = true
	huge["ZZZTokenHMACGenerator"] = true

	bounded := prioritizeAndBoundObjC(huge, 100)
	if len(bounded) != 100 {
		t.Fatalf("expected bounded length 100, got %d", len(bounded))
	}
	for _, mustKeep := range []string{"ZZZCryptoRequestSigner", "ZZZSSLTrustPinningManager", "ZZZTokenHMACGenerator"} {
		if !slices.Contains(bounded, mustKeep) {
			t.Errorf("expected prioritized bounding to retain %q even with ZZZ prefix", mustKeep)
		}
	}
}
