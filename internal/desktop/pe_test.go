package desktop

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

type syntheticPEOpts struct {
	is64Bit          bool
	isDLL            bool
	subsystem        uint16
	timestamp        uint32
	dllChars         uint16
	authenticode     bool
	isDotNet         bool
	imports          map[string][]string
	ordinalImportDLL string
	exports          []string
	extraSections    []syntheticPESection
	rdataStrings     []string
	rdataUTF16       []string
}

type syntheticPESection struct {
	name  string
	chars uint32
	data  []byte
}

func alignUp(v, align uint32) uint32 {
	if align == 0 {
		return v
	}
	rem := v % align
	if rem == 0 {
		return v
	}
	return v + (align - rem)
}

func buildSyntheticPE(opts syntheticPEOpts) []byte {
	const (
		fileAlign = 0x200
		sectAlign = 0x1000
		dosSize   = 0x80
	)

	// Build .rdata payload (RVA = 0x2000) containing Import Directory, Export Directory, and strings.
	const rdataRVA = uint32(0x2000)
	var rdata bytes.Buffer
	writeAligned4 := func() {
		for rdata.Len()%4 != 0 {
			rdata.WriteByte(0)
		}
	}
	writeAligned8 := func() {
		for rdata.Len()%8 != 0 {
			rdata.WriteByte(0)
		}
	}
	appendCString := func(s string) uint32 {
		rva := rdataRVA + uint32(rdata.Len())
		rdata.WriteString(s)
		rdata.WriteByte(0)
		return rva
	}

	// 1. Export Directory
	var exportDirRVA, exportDirSize uint32
	if len(opts.exports) > 0 {
		writeAligned4()
		exportDirRVA = rdataRVA + uint32(rdata.Len())
		dirStart := rdata.Len()
		// Reserve 40-byte IMAGE_EXPORT_DIRECTORY
		rdata.Write(make([]byte, 40))

		nameRVAs := make([]uint32, len(opts.exports))
		for i, exp := range opts.exports {
			nameRVAs[i] = appendCString(exp)
		}
		writeAligned4()
		addrOfNamesRVA := rdataRVA + uint32(rdata.Len())
		for _, rva := range nameRVAs {
			_ = binary.Write(&rdata, binary.LittleEndian, rva)
		}
		exportDirSize = uint32(rdata.Len() - dirStart)

		buf := rdata.Bytes()
		binary.LittleEndian.PutUint32(buf[dirStart+24:dirStart+28], uint32(len(opts.exports)))
		binary.LittleEndian.PutUint32(buf[dirStart+32:dirStart+36], addrOfNamesRVA)
	}

	// 2. Import Directory
	var importDirRVA, importDirSize uint32
	type impSpec struct {
		dll     string
		funcs   []string
		ordinal uint16
	}
	var impList []impSpec
	dllNames := make([]string, 0, len(opts.imports))
	for k := range opts.imports {
		dllNames = append(dllNames, k)
	}
	slices.Sort(dllNames)
	for _, dll := range dllNames {
		impList = append(impList, impSpec{dll: dll, funcs: opts.imports[dll]})
	}
	if opts.ordinalImportDLL != "" {
		impList = append(impList, impSpec{dll: opts.ordinalImportDLL, ordinal: 42})
	}

	if len(impList) > 0 {
		writeAligned8()
		importDirRVA = rdataRVA + uint32(rdata.Len())
		descStart := rdata.Len()
		// (N + 1) * 20 bytes descriptors (last is null terminator)
		rdata.Write(make([]byte, (len(impList)+1)*20))

		for idx, spec := range impList {
			dllNameRVA := appendCString(spec.dll)
			funcRVAs := make([]uint32, 0, len(spec.funcs))
			for _, fn := range spec.funcs {
				writeAligned4()
				hnRVA := rdataRVA + uint32(rdata.Len())
				_ = binary.Write(&rdata, binary.LittleEndian, uint16(0)) // Hint
				rdata.WriteString(fn)
				rdata.WriteByte(0)
				funcRVAs = append(funcRVAs, hnRVA)
			}

			writeAligned8()
			iltRVA := rdataRVA + uint32(rdata.Len())
			if opts.is64Bit {
				for _, rva := range funcRVAs {
					_ = binary.Write(&rdata, binary.LittleEndian, uint64(rva))
				}
				if spec.ordinal > 0 {
					_ = binary.Write(&rdata, binary.LittleEndian, uint64(1<<63)|uint64(spec.ordinal))
				}
				_ = binary.Write(&rdata, binary.LittleEndian, uint64(0))
			} else {
				for _, rva := range funcRVAs {
					_ = binary.Write(&rdata, binary.LittleEndian, rva)
				}
				if spec.ordinal > 0 {
					_ = binary.Write(&rdata, binary.LittleEndian, uint32(1<<31)|uint32(spec.ordinal))
				}
				_ = binary.Write(&rdata, binary.LittleEndian, uint32(0))
			}

			// Patch descriptor
			buf := rdata.Bytes()
			dOff := descStart + idx*20
			binary.LittleEndian.PutUint32(buf[dOff+0:dOff+4], iltRVA)       // OriginalFirstThunk
			binary.LittleEndian.PutUint32(buf[dOff+12:dOff+16], dllNameRVA) // Name
			binary.LittleEndian.PutUint32(buf[dOff+16:dOff+20], iltRVA)     // FirstThunk
		}
		importDirSize = uint32((len(impList) + 1) * 20)
	}

	// 3. Embedded ASCII and UTF-16LE strings
	for _, s := range opts.rdataStrings {
		rdata.WriteString(s)
		rdata.WriteByte(0)
	}
	if rdata.Len()%2 != 0 {
		rdata.WriteByte(0)
	}
	for _, s := range opts.rdataUTF16 {
		for _, cu := range utf16.Encode([]rune(s)) {
			_ = binary.Write(&rdata, binary.LittleEndian, cu)
		}
		_ = binary.Write(&rdata, binary.LittleEndian, uint16(0))
	}

	// Build section list: .text (0x1000), .rdata (0x2000), plus any extraSections.
	sections := []syntheticPESection{
		{
			name:  ".text",
			chars: peScnMemRead | peScnMemExecute | 0x00000020,
			data:  bytes.Repeat([]byte{0x90, 0xC3}, 64),
		},
		{
			name:  ".rdata",
			chars: peScnMemRead | 0x00000040,
			data:  rdata.Bytes(),
		},
	}
	sections = append(sections, opts.extraSections...)

	optSize := uint16(224) // OptionalHeader32 with 16 data directories
	machine := uint16(pe.IMAGE_FILE_MACHINE_I386)
	if opts.is64Bit {
		optSize = 240 // OptionalHeader64 with 16 data directories
		machine = pe.IMAGE_FILE_MACHINE_AMD64
	}
	chars := uint16(pe.IMAGE_FILE_EXECUTABLE_IMAGE)
	if opts.isDLL {
		chars |= pe.IMAGE_FILE_DLL
	}

	headersRawLen := uint32(dosSize + 4 + 20 + int(optSize) + len(sections)*40)
	headersAligned := alignUp(headersRawLen, fileAlign)

	type laidSection struct {
		name        string
		chars       uint32
		vaddr       uint32
		vsize       uint32
		rawOffset   uint32
		rawSize     uint32
		paddedBytes []byte
	}
	laid := make([]laidSection, 0, len(sections))
	curRVA := uint32(0x1000)
	curOff := headersAligned
	for _, s := range sections {
		rawLen := alignUp(uint32(max(len(s.data), 1)), fileAlign)
		padded := make([]byte, rawLen)
		copy(padded, s.data)
		vsize := uint32(len(s.data))
		if vsize == 0 {
			vsize = rawLen
		}
		laid = append(laid, laidSection{
			name:        s.name,
			chars:       s.chars,
			vaddr:       curRVA,
			vsize:       vsize,
			rawOffset:   curOff,
			rawSize:     rawLen,
			paddedBytes: padded,
		})
		curOff += rawLen
		curRVA += alignUp(max(vsize, sectAlign), sectAlign)
	}

	// Optional Authenticode dummy certificate table appended at end of file.
	var secDirOffset, secDirSize uint32
	if opts.authenticode {
		secDirOffset = curOff
		secDirSize = 64
	}

	var out bytes.Buffer
	// DOS Header
	dos := make([]byte, dosSize)
	dos[0] = 'M'
	dos[1] = 'Z'
	binary.LittleEndian.PutUint32(dos[0x3c:0x40], dosSize)
	out.Write(dos)

	// PE Signature
	out.Write([]byte{'P', 'E', 0, 0})

	// COFF File Header (20 bytes)
	_ = binary.Write(&out, binary.LittleEndian, machine)
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(laid)))
	_ = binary.Write(&out, binary.LittleEndian, opts.timestamp)
	_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // PointerToSymbolTable
	_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // NumberOfSymbols
	_ = binary.Write(&out, binary.LittleEndian, optSize)
	_ = binary.Write(&out, binary.LittleEndian, chars)

	// Optional Header
	var dataDirs [16]pe.DataDirectory
	dataDirs[0] = pe.DataDirectory{VirtualAddress: exportDirRVA, Size: exportDirSize}
	dataDirs[1] = pe.DataDirectory{VirtualAddress: importDirRVA, Size: importDirSize}
	if opts.authenticode {
		dataDirs[4] = pe.DataDirectory{VirtualAddress: secDirOffset, Size: secDirSize}
	}
	if opts.isDotNet {
		dataDirs[14] = pe.DataDirectory{VirtualAddress: 0x1000, Size: 72}
	}

	if opts.is64Bit {
		oh := pe.OptionalHeader64{
			Magic:               0x20b,
			AddressOfEntryPoint: 0x1000,
			ImageBase:           0x140000000,
			SectionAlignment:    sectAlign,
			FileAlignment:       fileAlign,
			SizeOfImage:         curRVA,
			SizeOfHeaders:       headersAligned,
			Subsystem:           opts.subsystem,
			DllCharacteristics:  opts.dllChars,
			NumberOfRvaAndSizes: 16,
			DataDirectory:       dataDirs,
		}
		_ = binary.Write(&out, binary.LittleEndian, &oh)
	} else {
		oh := pe.OptionalHeader32{
			Magic:               0x10b,
			AddressOfEntryPoint: 0x1000,
			ImageBase:           0x400000,
			SectionAlignment:    sectAlign,
			FileAlignment:       fileAlign,
			SizeOfImage:         curRVA,
			SizeOfHeaders:       headersAligned,
			Subsystem:           opts.subsystem,
			DllCharacteristics:  opts.dllChars,
			NumberOfRvaAndSizes: 16,
			DataDirectory:       dataDirs,
		}
		_ = binary.Write(&out, binary.LittleEndian, &oh)
	}

	// Section Headers (40 bytes each)
	for _, s := range laid {
		var nameBytes [8]byte
		copy(nameBytes[:], s.name)
		out.Write(nameBytes[:])
		_ = binary.Write(&out, binary.LittleEndian, s.vsize)
		_ = binary.Write(&out, binary.LittleEndian, s.vaddr)
		_ = binary.Write(&out, binary.LittleEndian, s.rawSize)
		_ = binary.Write(&out, binary.LittleEndian, s.rawOffset)
		_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // relocs
		_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // linenums
		_ = binary.Write(&out, binary.LittleEndian, uint16(0))
		_ = binary.Write(&out, binary.LittleEndian, uint16(0))
		_ = binary.Write(&out, binary.LittleEndian, s.chars)
	}

	// Pad to headersAligned
	for uint32(out.Len()) < headersAligned {
		out.WriteByte(0)
	}

	// Section raw bytes
	for _, s := range laid {
		out.Write(s.paddedBytes)
	}

	if opts.authenticode {
		out.Write(make([]byte, secDirSize))
	}

	return out.Bytes()
}

func makeUniformHighEntropyBytes(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(i % 256)
	}
	return out
}

func TestAnalyzePE64FullFeatureSet(t *testing.T) {
	peBytes := buildSyntheticPE(syntheticPEOpts{
		is64Bit:      true,
		isDLL:        true,
		subsystem:    pe.IMAGE_SUBSYSTEM_WINDOWS_GUI,
		timestamp:    1700000000, // 2023-11-14T22:13:20Z
		dllChars:     peDllCharDynamicBase | peDllCharHighEntropyVA | peDllCharNXCompat | peDllCharGuardCF | peDllCharNoSEH,
		authenticode: true,
		isDotNet:     true,
		imports: map[string][]string{
			"winhttp.dll":  {"WinHttpOpen", "WinHttpSendRequest"},
			"bcrypt.dll":   {"BCryptEncrypt", "BCryptCreateHash"},
			"schannel.dll": {"SslEmptyCacheW"},
			"KERNEL32.dll": {"CreateProcessW", "VirtualAlloc"},
		},
		ordinalImportDLL: "ws2_32.dll",
		exports:          []string{"InitSigner", "SignRequest", "VerifyToken"},
		extraSections: []syntheticPESection{
			{
				name:  ".vmp0",
				chars: peScnMemRead | peScnMemWrite | peScnMemExecute,
				data:  makeUniformHighEntropyBytes(1024),
			},
		},
		rdataStrings: []string{
			"https://api.finvault.example/v2/sign/request",
			"wss://stream.finvault.example/ws",
			"X-Sign-Timestamp",
			"Authorization",
			"X-Signature",
			"Go buildinfo",
			"rustc/1.80.0",
			"app.asar",
		},
		rdataUTF16: []string{
			"https://auth.desktop.example/oauth/token",
		},
	})

	tmp := t.TempDir()
	dllPath := filepath.Join(tmp, "signer_core.dll")
	if err := os.WriteFile(dllPath, peBytes, 0o644); err != nil {
		t.Fatalf("write synthetic PE: %v", err)
	}

	rep, err := AnalyzePE(dllPath)
	if err != nil {
		t.Fatalf("AnalyzePE: %v", err)
	}

	if rep.FileName != "signer_core.dll" || rep.FileSize != int64(len(peBytes)) {
		t.Errorf("unexpected file info: name=%q size=%d", rep.FileName, rep.FileSize)
	}
	if rep.Arch != "x64" || !rep.Is64Bit || !rep.IsDLL {
		t.Errorf("unexpected arch/bitness/dll: arch=%q is64=%v isDLL=%v", rep.Arch, rep.Is64Bit, rep.IsDLL)
	}
	if rep.Subsystem != "GUI" {
		t.Errorf("subsystem = %q, want GUI", rep.Subsystem)
	}
	if rep.Timestamp != "2023-11-14T22:13:20Z" {
		t.Errorf("timestamp = %q, want 2023-11-14T22:13:20Z", rep.Timestamp)
	}
	if rep.EntryPoint != "0x1000" || rep.ImageBase != "0x140000000" {
		t.Errorf("entry=%q base=%q, want 0x1000 / 0x140000000", rep.EntryPoint, rep.ImageBase)
	}

	// Mitigations
	m := rep.Mitigations
	if !m.ASLR || !m.HighEntropyVA || !m.DEPNX || !m.CFG || !m.NoSEH || !m.AuthenticodePresent || !m.IsDotNet {
		t.Errorf("expected all mitigation flags set, got %+v", m)
	}
	if m.HardeningScore != 100 {
		t.Errorf("hardening_score = %d, want 100", m.HardeningScore)
	}

	// Sections & entropy
	if len(rep.Sections) != 3 {
		t.Fatalf("sections len = %d, want 3", len(rep.Sections))
	}
	if rep.Sections[0].Name != ".text" || rep.Sections[0].Flags != "R-X" || rep.Sections[0].PackedHint {
		t.Errorf("unexpected .text section: %+v", rep.Sections[0])
	}
	vmp := rep.Sections[2]
	if vmp.Name != ".vmp0" || vmp.Flags != "RWX" || vmp.Entropy < 7.5 || !vmp.PackedHint {
		t.Errorf("expected high-entropy packed .vmp0 section, got %+v", vmp)
	}

	// Imports & tags
	if len(rep.Imports) != 5 {
		t.Fatalf("expected 5 imported DLLs, got %d: %+v", len(rep.Imports), rep.Imports)
	}
	byDLL := make(map[string]PEImportDLL)
	for _, imp := range rep.Imports {
		byDLL[strings.ToLower(imp.DLL)] = imp
	}
	if byDLL["winhttp.dll"].Category != "network" || !slices.Contains(byDLL["winhttp.dll"].Tags, "network") || !slices.Contains(byDLL["winhttp.dll"].Functions, "WinHttpSendRequest") {
		t.Errorf("unexpected winhttp import: %+v", byDLL["winhttp.dll"])
	}
	if byDLL["bcrypt.dll"].Category != "crypto" || !slices.Contains(byDLL["bcrypt.dll"].Tags, "crypto") || !slices.Contains(byDLL["bcrypt.dll"].Functions, "BCryptEncrypt") {
		t.Errorf("unexpected bcrypt import: %+v", byDLL["bcrypt.dll"])
	}
	if byDLL["schannel.dll"].Category != "tls" || !slices.Contains(byDLL["schannel.dll"].Tags, "tls") {
		t.Errorf("unexpected schannel import: %+v", byDLL["schannel.dll"])
	}
	if byDLL["kernel32.dll"].Category != "process" || !slices.Contains(byDLL["kernel32.dll"].Tags, "process") {
		t.Errorf("unexpected kernel32 import: %+v", byDLL["kernel32.dll"])
	}
	if byDLL["ws2_32.dll"].Category != "network" || !slices.Contains(byDLL["ws2_32.dll"].Tags, "network") || !slices.Contains(byDLL["ws2_32.dll"].Functions, "Ordinal#42") {
		t.Errorf("unexpected ws2_32 ordinal import: %+v", byDLL["ws2_32.dll"])
	}

	// Exports
	if len(rep.Exports) != 3 || !slices.Contains(rep.Exports, "SignRequest") {
		t.Errorf("unexpected exports: %v", rep.Exports)
	}

	// Packer / Runtime heuristics
	for _, want := range []string{".NET CLR", "Electron", "Go", "Rust", "VMProtect"} {
		if !slices.Contains(rep.Packers, want) {
			t.Errorf("expected packer/runtime hint %q in %v", want, rep.Packers)
		}
	}
	if len(rep.StringsSample) == 0 {
		t.Errorf("expected non-empty strings_sample")
	}

	// Endpoints (both ASCII and UTF-16LE), API paths, Header hints
	for _, wantURL := range []string{
		"https://api.finvault.example/v2/sign/request",
		"wss://stream.finvault.example/ws",
		"https://auth.desktop.example/oauth/token",
	} {
		if !slices.Contains(rep.Endpoints, wantURL) {
			t.Errorf("expected endpoint %q in %v", wantURL, rep.Endpoints)
		}
	}
	if !slices.Contains(rep.APIPaths, "/v2/sign/request") {
		t.Errorf("expected API path /v2/sign/request in %v", rep.APIPaths)
	}
	if !slices.Contains(rep.HeaderHints, "Authorization") || !slices.Contains(rep.HeaderHints, "X-Signature") {
		t.Errorf("expected Authorization and X-Signature in header hints: %v", rep.HeaderHints)
	}
}

func TestAnalyzePE32UPXAndExportCap(t *testing.T) {
	manyExports := make([]string, 550)
	for i := range manyExports {
		manyExports[i] = "ExportFunc_" + string(rune('A'+(i%26))) + "_" + filepath.Base(string(rune('0'+(i/100)%10))) + string(rune('0'+(i/10)%10)) + string(rune('0'+i%10))
	}

	peBytes := buildSyntheticPE(syntheticPEOpts{
		is64Bit:   false,
		isDLL:     false,
		subsystem: pe.IMAGE_SUBSYSTEM_WINDOWS_CUI,
		timestamp: 1600000000,
		dllChars:  peDllCharDynamicBase | peDllCharNXCompat,
		imports: map[string][]string{
			"advapi32.dll": {"CryptGenRandom"},
		},
		exports: manyExports,
		extraSections: []syntheticPESection{
			{
				name:  "UPX0",
				chars: peScnMemRead | peScnMemWrite | peScnMemExecute,
				data:  []byte("UPX!_MEIPASS_PyInstaller"),
			},
		},
	})

	exePath := filepath.Join(t.TempDir(), "cli32.exe")
	if err := os.WriteFile(exePath, peBytes, 0o644); err != nil {
		t.Fatalf("write PE32: %v", err)
	}

	rep, err := AnalyzePE(exePath)
	if err != nil {
		t.Fatalf("AnalyzePE(PE32): %v", err)
	}

	if rep.Arch != "x86" || rep.Is64Bit || rep.IsDLL || rep.Subsystem != "CUI" {
		t.Errorf("unexpected PE32 header: arch=%q is64=%v isDLL=%v sub=%q", rep.Arch, rep.Is64Bit, rep.IsDLL, rep.Subsystem)
	}
	if rep.Mitigations.HardeningScore != 50 {
		t.Errorf("hardening_score = %d, want 50 (ASLR+DEP)", rep.Mitigations.HardeningScore)
	}
	if len(rep.Exports) != maxPEExportNames {
		t.Errorf("exports len = %d, want cap %d", len(rep.Exports), maxPEExportNames)
	}
	if !slices.Contains(rep.Packers, "UPX") || !slices.Contains(rep.Packers, "PyInstaller") {
		t.Errorf("expected UPX and PyInstaller hints, got %v", rep.Packers)
	}
}

func TestAnalyzePEErrors(t *testing.T) {
	if _, err := AnalyzePE(""); err == nil {
		t.Fatal("expected error for empty path")
	}
	if _, err := AnalyzePE(t.TempDir()); err == nil {
		t.Fatal("expected error for directory")
	}
	badFile := filepath.Join(t.TempDir(), "notpe.exe")
	_ = os.WriteFile(badFile, []byte("not a valid PE file"), 0o644)
	if _, err := AnalyzePE(badFile); err == nil {
		t.Fatal("expected error for invalid PE bytes")
	}
}
