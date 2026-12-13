package retools

import (
	"debug/pe"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	maxPEExports            = 5000
	maxPEImportDLLs         = 512
	maxPEImports            = 5000
	maxPEImportThunksPerDLL = 2048
	maxPEStringScanBytes    = 8 * 1024 * 1024 // 8 MiB total string scan cap across PE sections
	maxPEStringValueLen     = 512
)

// isPEFileMagic reports whether path begins with the DOS/PE "MZ" (0x4D, 0x5A) magic header.
func isPEFileMagic(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var magic [2]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return false
	}
	return magic[0] == 0x4d && magic[1] == 0x5a
}

type peHeaderMeta struct {
	arch          string
	bits          int
	is64          bool
	imageBase     uint64
	entryRVA      uint32
	dllChars      uint16
	subsystem     uint16
	sizeOfHeaders uint32
	dataDirs      [16]pe.DataDirectory
	numDataDirs   uint32
}

func (m peHeaderMeta) getDataDir(idx int) pe.DataDirectory {
	if idx < 0 || idx >= len(m.dataDirs) || uint32(idx) >= m.numDataDirs {
		return pe.DataDirectory{}
	}
	return m.dataDirs[idx]
}

func extractPEHeaderMeta(pf *pe.File) peHeaderMeta {
	meta := peHeaderMeta{
		arch: peMachineToArch(pf.FileHeader.Machine),
		bits: peMachineDefaultBits(pf.FileHeader.Machine),
	}
	meta.is64 = meta.bits == 64

	switch oh := pf.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		meta.is64 = true
		meta.bits = 64
		meta.imageBase = oh.ImageBase
		meta.entryRVA = oh.AddressOfEntryPoint
		meta.dllChars = oh.DllCharacteristics
		meta.subsystem = oh.Subsystem
		meta.sizeOfHeaders = oh.SizeOfHeaders
		meta.dataDirs = oh.DataDirectory
		meta.numDataDirs = oh.NumberOfRvaAndSizes
	case *pe.OptionalHeader32:
		meta.is64 = false
		meta.bits = 32
		meta.imageBase = uint64(oh.ImageBase)
		meta.entryRVA = oh.AddressOfEntryPoint
		meta.dllChars = oh.DllCharacteristics
		meta.subsystem = oh.Subsystem
		meta.sizeOfHeaders = oh.SizeOfHeaders
		meta.dataDirs = oh.DataDirectory
		meta.numDataDirs = oh.NumberOfRvaAndSizes
	}
	if meta.numDataDirs > uint32(len(meta.dataDirs)) {
		meta.numDataDirs = uint32(len(meta.dataDirs))
	}
	return meta
}

func peMachineToArch(machine uint16) string {
	switch machine {
	case pe.IMAGE_FILE_MACHINE_AMD64:
		return "x86_64"
	case pe.IMAGE_FILE_MACHINE_I386:
		return "x86"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		return "arm64"
	case pe.IMAGE_FILE_MACHINE_ARM, pe.IMAGE_FILE_MACHINE_ARMNT, pe.IMAGE_FILE_MACHINE_THUMB:
		return "arm"
	case pe.IMAGE_FILE_MACHINE_IA64:
		return "ia64"
	case pe.IMAGE_FILE_MACHINE_RISCV64:
		return "riscv64"
	case pe.IMAGE_FILE_MACHINE_RISCV32:
		return "riscv32"
	default:
		return fmt.Sprintf("0x%04x", machine)
	}
}

func peMachineDefaultBits(machine uint16) int {
	switch machine {
	case pe.IMAGE_FILE_MACHINE_AMD64, pe.IMAGE_FILE_MACHINE_ARM64, pe.IMAGE_FILE_MACHINE_IA64, pe.IMAGE_FILE_MACHINE_RISCV64:
		return 64
	default:
		return 32
	}
}

func peBinaryTypeString(chars uint16, subsystem uint16) string {
	if chars&pe.IMAGE_FILE_DLL != 0 {
		return "DLL"
	}
	if chars&pe.IMAGE_FILE_SYSTEM != 0 {
		return "SYS"
	}
	switch subsystem {
	case pe.IMAGE_SUBSYSTEM_EFI_APPLICATION, pe.IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER, pe.IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER, pe.IMAGE_SUBSYSTEM_EFI_ROM:
		return "EFI"
	}
	if chars&pe.IMAGE_FILE_EXECUTABLE_IMAGE != 0 {
		return "EXE"
	}
	return "COFF"
}

func peSectionFlags(chars uint32) string {
	b := [3]byte{'-', '-', '-'}
	if chars&pe.IMAGE_SCN_MEM_READ != 0 {
		b[0] = 'R'
	}
	if chars&pe.IMAGE_SCN_MEM_WRITE != 0 {
		b[1] = 'W'
	}
	if chars&pe.IMAGE_SCN_MEM_EXECUTE != 0 {
		b[2] = 'X'
	}
	return string(b[:])
}

func peShannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]uint64
	for _, b := range data {
		counts[b]++
	}
	total := float64(len(data))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		h -= p * math.Log2(p)
	}
	if h < 0 {
		h = 0
	}
	return math.Round(h*100) / 100
}

type peMapper struct {
	pf            *pe.File
	r             io.ReaderAt
	fileSize      uint64
	imageBase     uint64
	sizeOfHeaders uint32
}

func (m peMapper) sectionForRVA(rva uint32) (*pe.Section, uint64, uint64, bool) {
	for _, sec := range m.pf.Sections {
		if sec == nil || sec.Size == 0 || sec.Offset == 0 || uint64(sec.Offset) >= m.fileSize {
			continue
		}
		rawAvail := uint64(sec.Size)
		if rem := m.fileSize - uint64(sec.Offset); rawAvail > rem {
			rawAvail = rem
		}
		virtSpan := uint64(sec.VirtualSize)
		if virtSpan == 0 {
			virtSpan = rawAvail
		}
		maxSpan := virtSpan
		if rawAvail > maxSpan {
			maxSpan = rawAvail
		}
		if rva >= sec.VirtualAddress {
			delta := uint64(rva - sec.VirtualAddress)
			if delta < rawAvail && delta < maxSpan {
				return sec, uint64(sec.Offset) + delta, rawAvail - delta, true
			}
		}
	}
	return nil, 0, 0, false
}

func (m peMapper) rvaToFileSpan(rva uint32) (uint64, uint64, bool) {
	if _, off, avail, ok := m.sectionForRVA(rva); ok {
		return off, avail, true
	}
	if rva > 0 && uint64(rva) < uint64(m.sizeOfHeaders) && uint64(rva) < m.fileSize {
		avail := uint64(m.sizeOfHeaders) - uint64(rva)
		if rem := m.fileSize - uint64(rva); avail > rem {
			avail = rem
		}
		return uint64(rva), avail, true
	}
	return 0, 0, false
}

func (m peMapper) readAtRVA(rva uint32, n uint64) ([]byte, bool) {
	off, avail, ok := m.rvaToFileSpan(rva)
	if !ok || n == 0 || avail < n {
		return nil, false
	}
	return readExactAt(m.r, m.fileSize, off, n)
}

func (m peMapper) readUpToAtRVA(rva uint32, maxN uint64) []byte {
	off, avail, ok := m.rvaToFileSpan(rva)
	if !ok || maxN == 0 || avail == 0 {
		return nil
	}
	if maxN > avail {
		maxN = avail
	}
	return readUpToAt(m.r, m.fileSize, off, maxN)
}

func (m peMapper) readCStringAtRVA(rva uint32, maxLen uint64) string {
	if rva == 0 {
		return ""
	}
	buf := m.readUpToAtRVA(rva, maxLen)
	if len(buf) == 0 {
		return ""
	}
	return readCStringASCII(buf, 0)
}

func (m peMapper) readSectionDataBounded(sec *pe.Section, limit uint64) []byte {
	if sec == nil || sec.Size == 0 || sec.Offset == 0 || uint64(sec.Offset) >= m.fileSize || limit == 0 {
		return nil
	}
	n := uint64(sec.Size)
	if rem := m.fileSize - uint64(sec.Offset); n > rem {
		n = rem
	}
	if n > limit {
		n = limit
	}
	return readUpToAt(m.r, m.fileSize, uint64(sec.Offset), n)
}

type peExportEntry struct {
	Name      string
	Ordinal   uint32
	RVA       uint32
	VA        uint64
	Forwarder string
}

func parsePEExports(mapper peMapper, meta peHeaderMeta) []peExportEntry {
	expDir := meta.getDataDir(pe.IMAGE_DIRECTORY_ENTRY_EXPORT)
	if expDir.VirtualAddress == 0 {
		return nil
	}
	hdr, ok := mapper.readAtRVA(expDir.VirtualAddress, 40)
	if !ok {
		return nil
	}
	le := binary.LittleEndian
	ordBase := le.Uint32(hdr[16:20])
	numFuncs := le.Uint32(hdr[20:24])
	numNames := le.Uint32(hdr[24:28])
	addrFuncsRVA := le.Uint32(hdr[28:32])
	addrNamesRVA := le.Uint32(hdr[32:36])
	addrNameOrdsRVA := le.Uint32(hdr[36:40])

	if numFuncs == 0 || addrFuncsRVA == 0 {
		return nil
	}
	eatCount := uint64(numFuncs)
	if eatCount > maxPEExports {
		eatCount = maxPEExports
	}
	eatBuf := mapper.readUpToAtRVA(addrFuncsRVA, eatCount*4)
	actualEAT := len(eatBuf) / 4
	if actualEAT == 0 {
		return nil
	}
	eat := make([]uint32, actualEAT)
	for i := 0; i < actualEAT; i++ {
		eat[i] = le.Uint32(eatBuf[i*4 : i*4+4])
	}

	expStart := uint64(expDir.VirtualAddress)
	expEnd := expStart + uint64(expDir.Size)
	isForwarder := func(rva uint32) string {
		if expDir.Size > 0 && uint64(rva) >= expStart && uint64(rva) < expEnd {
			return mapper.readCStringAtRVA(rva, 256)
		}
		return ""
	}

	var entries []peExportEntry
	namedIdx := make(map[int]bool, int(numNames))

	if numNames > 0 && addrNamesRVA != 0 && addrNameOrdsRVA != 0 {
		nameCount := uint64(numNames)
		if nameCount > maxPEExports {
			nameCount = maxPEExports
		}
		namePtrBuf := mapper.readUpToAtRVA(addrNamesRVA, nameCount*4)
		ordBuf := mapper.readUpToAtRVA(addrNameOrdsRVA, nameCount*2)
		actualNames := len(namePtrBuf) / 4
		if ordLen := len(ordBuf) / 2; ordLen < actualNames {
			actualNames = ordLen
		}
		for i := 0; i < actualNames && len(entries) < maxPEExports; i++ {
			ordIdx := int(le.Uint16(ordBuf[i*2 : i*2+2]))
			if ordIdx < 0 || ordIdx >= len(eat) {
				continue
			}
			funcRVA := eat[ordIdx]
			if funcRVA == 0 {
				continue
			}
			nameRVA := le.Uint32(namePtrBuf[i*4 : i*4+4])
			name := mapper.readCStringAtRVA(nameRVA, 512)
			if name == "" {
				name = fmt.Sprintf("Ordinal_%d", ordBase+uint32(ordIdx))
			}
			namedIdx[ordIdx] = true
			entries = append(entries, peExportEntry{
				Name:      name,
				Ordinal:   ordBase + uint32(ordIdx),
				RVA:       funcRVA,
				VA:        meta.imageBase + uint64(funcRVA),
				Forwarder: isForwarder(funcRVA),
			})
		}
	}

	// Include ordinal-only exports not covered by the name pointer table.
	for idx, funcRVA := range eat {
		if len(entries) >= maxPEExports {
			break
		}
		if funcRVA == 0 || namedIdx[idx] {
			continue
		}
		entries = append(entries, peExportEntry{
			Name:      fmt.Sprintf("Ordinal_%d", ordBase+uint32(idx)),
			Ordinal:   ordBase + uint32(idx),
			RVA:       funcRVA,
			VA:        meta.imageBase + uint64(funcRVA),
			Forwarder: isForwarder(funcRVA),
		})
	}

	return entries
}

func isPECanarySymbol(name string) bool {
	low := strings.ToLower(strings.TrimLeft(name, "_"))
	return low == "security_check_cookie" ||
		low == "security_cookie" ||
		low == "report_gsfailure" ||
		low == "stack_chk_fail" ||
		low == "stack_chk_guard"
}

func parsePEImports(pf *pe.File, mapper peMapper, meta peHeaderMeta) ([]BinarySymbol, bool) {
	le := binary.LittleEndian
	seen := make(map[string]bool)
	var out []BinarySymbol
	hasCanary := false

	thunkSize := uint64(4)
	if meta.is64 {
		thunkSize = 8
	}

	addImport := func(dllName, symName string, iatVA uint64, bind string) {
		if dllName == "" || symName == "" || len(out) >= maxPEImports {
			return
		}
		if isPECanarySymbol(symName) {
			hasCanary = true
		}
		key := strings.ToLower(dllName) + "!" + symName
		if seen[key] {
			return
		}
		seen[key] = true
		addrStr := ""
		if iatVA > 0 {
			addrStr = fmt.Sprintf("0x%x", iatVA)
		}
		out = append(out, BinarySymbol{
			Name:    dllName + "!" + symName,
			Addr:    addrStr,
			Offset:  iatVA,
			Type:    "FUNC",
			Bind:    bind,
			Library: dllName,
		})
	}

	walkThunkTable := func(dllName string, thunkRVA, iatRVA uint32, bind string) {
		if thunkRVA == 0 || len(out) >= maxPEImports {
			return
		}
		buf := mapper.readUpToAtRVA(thunkRVA, uint64(maxPEImportThunksPerDLL)*thunkSize)
		count := uint64(len(buf)) / thunkSize
		for idx := uint64(0); idx < count && len(out) < maxPEImports; idx++ {
			off := idx * thunkSize
			var val uint64
			var isOrdinal bool
			if meta.is64 {
				val = le.Uint64(buf[off : off+8])
				isOrdinal = (val & (uint64(1) << 63)) != 0
			} else {
				val = uint64(le.Uint32(buf[off : off+4]))
				isOrdinal = (val & (uint64(1) << 31)) != 0
			}
			if val == 0 {
				break
			}
			var symName string
			if isOrdinal {
				symName = fmt.Sprintf("Ordinal_%d", val&0xffff)
			} else {
				hintNameRVA := uint32(val)
				if hintNameRVA == 0 || uint64(hintNameRVA)+2 > 0xffffffff {
					continue
				}
				symName = mapper.readCStringAtRVA(hintNameRVA+2, 512)
				if symName == "" {
					continue
				}
			}
			var iatVA uint64
			if iatRVA != 0 {
				iatVA = meta.imageBase + uint64(iatRVA) + idx*thunkSize
			}
			addImport(dllName, symName, iatVA, bind)
		}
	}

	// Standard Import Directory (DataDirectory[1]).
	if impDir := meta.getDataDir(pe.IMAGE_DIRECTORY_ENTRY_IMPORT); impDir.VirtualAddress != 0 {
		descBuf := mapper.readUpToAtRVA(impDir.VirtualAddress, uint64(maxPEImportDLLs)*20)
		for pos := 0; pos+20 <= len(descBuf) && len(out) < maxPEImports; pos += 20 {
			origFirstThunk := le.Uint32(descBuf[pos : pos+4])
			timeStamp := le.Uint32(descBuf[pos+4 : pos+8])
			fwdChain := le.Uint32(descBuf[pos+8 : pos+12])
			nameRVA := le.Uint32(descBuf[pos+12 : pos+16])
			firstThunk := le.Uint32(descBuf[pos+16 : pos+20])
			if origFirstThunk == 0 && timeStamp == 0 && fwdChain == 0 && nameRVA == 0 && firstThunk == 0 {
				break
			}
			dllName := mapper.readCStringAtRVA(nameRVA, 260)
			if dllName == "" {
				continue
			}
			thunkRVA := origFirstThunk
			if thunkRVA == 0 {
				thunkRVA = firstThunk
			}
			walkThunkTable(dllName, thunkRVA, firstThunk, "IMPORT")
		}
	}

	// Delay-Load Import Directory (DataDirectory[13]) when RVA-based (grAttrs & 1 != 0).
	if delayDir := meta.getDataDir(pe.IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT); delayDir.VirtualAddress != 0 && len(out) < maxPEImports {
		descBuf := mapper.readUpToAtRVA(delayDir.VirtualAddress, uint64(maxPEImportDLLs)*32)
		for pos := 0; pos+32 <= len(descBuf) && len(out) < maxPEImports; pos += 32 {
			grAttrs := le.Uint32(descBuf[pos : pos+4])
			dllNameRVA := le.Uint32(descBuf[pos+4 : pos+8])
			iatRVA := le.Uint32(descBuf[pos+12 : pos+16])
			intRVA := le.Uint32(descBuf[pos+16 : pos+20])
			if grAttrs == 0 && dllNameRVA == 0 && iatRVA == 0 && intRVA == 0 {
				break
			}
			if (grAttrs & 1) == 0 {
				continue // Skip legacy VA-based delay descriptors.
			}
			dllName := mapper.readCStringAtRVA(dllNameRVA, 260)
			if dllName == "" {
				continue
			}
			thunkRVA := intRVA
			if thunkRVA == 0 {
				thunkRVA = iatRVA
			}
			walkThunkTable(dllName, thunkRVA, iatRVA, "DELAY_IMPORT")
		}
	}

	// Fallback to Go stdlib ImportedSymbols when manual directory parse yielded none.
	if len(out) == 0 {
		if syms, err := pf.ImportedSymbols(); err == nil {
			for _, raw := range syms {
				if len(out) >= maxPEImports {
					break
				}
				// debug/pe formats entries as "SymbolName:DLLName".
				idx := strings.LastIndexByte(raw, ':')
				if idx <= 0 || idx >= len(raw)-1 {
					continue
				}
				symName := raw[:idx]
				dllName := raw[idx+1:]
				addImport(dllName, symName, 0, "IMPORT")
			}
		}
	}

	// Sort stably grouped by DLL (case-insensitive) then symbol name.
	sort.Slice(out, func(i, j int) bool {
		li := strings.ToLower(out[i].Library)
		lj := strings.ToLower(out[j].Library)
		if li != lj {
			return li < lj
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})

	return out, hasCanary
}

func extractUTF16LEPrintable(data []byte, minLen int) []asciiRun {
	if minLen <= 0 {
		minLen = minPrintableStringLen
	}
	var out []asciiRun
	n := len(data)
	for i := 0; i+1 < n; {
		if data[i] >= 0x20 && data[i] <= 0x7e && data[i+1] == 0x00 {
			// Avoid swallowing the trailing byte + NUL terminator of a preceding
			// ASCII C-string placed immediately before a UTF-16LE literal.
			if i > 0 && data[i-1] >= 0x20 && data[i-1] <= 0x7e {
				i++
				continue
			}
			start := i
			var chars []byte
			for i+1 < n && data[i] >= 0x20 && data[i] <= 0x7e && data[i+1] == 0x00 {
				chars = append(chars, data[i])
				i += 2
				if len(chars) >= maxPEStringValueLen {
					break
				}
			}
			if len(chars) >= minLen {
				out = append(out, asciiRun{offset: start, value: string(chars)})
			}
			continue
		}
		i++
	}
	return out
}

func scorePEString(s string) int {
	low := strings.ToLower(s)
	score := 0
	if strings.Contains(low, "https://") || strings.Contains(low, "http://") ||
		strings.Contains(low, "wss://") || strings.Contains(low, "ws://") {
		score += 100
	}
	for _, apiKw := range []string{"/api/", "/v1/", "/v2/", "/v3/", "/oauth", "/graphql", "/auth", "/login", "/token"} {
		if strings.Contains(low, apiKw) {
			score += 70
			break
		}
	}
	for _, cryptoKw := range []string{
		"aes", "rsa", "ecdsa", "ed25519", "sha256", "sha512", "hmac", "pkcs", "x509",
		"bcrypt", "ncrypt", "crypt32", "schannel", "openssl", "winhttp", "wininet",
		"authorization", "bearer", "x-sign", "signature", "secret", "token",
		"apikey", "api_key", "encrypt", "decrypt", "cipher",
	} {
		if strings.Contains(low, cryptoKw) {
			score += 60
			break
		}
	}
	for _, winKw := range []string{".dll", ".exe", "software\\", "system32", "kernel32", "ntdll", "advapi32", "ws2_32"} {
		if strings.Contains(low, winKw) {
			score += 30
			break
		}
	}
	return score
}

func extractPEStrings(pf *pe.File, mapper peMapper, imageBase uint64) []BinaryString {
	type scoredPEStr struct {
		item  BinaryString
		score int
	}

	isDataSection := func(sec *pe.Section) bool {
		if sec == nil || sec.Size == 0 || sec.Offset == 0 {
			return false
		}
		low := strings.ToLower(sec.Name)
		if low == ".rdata" || low == ".rodata" || low == ".data" || low == ".rsrc" || low == ".idata" || low == ".edata" {
			return true
		}
		return (sec.Characteristics&pe.IMAGE_SCN_CNT_INITIALIZED_DATA) != 0 &&
			(sec.Characteristics&pe.IMAGE_SCN_MEM_EXECUTE) == 0
	}

	var primarySecs, fallbackSecs []*pe.Section
	for _, sec := range pf.Sections {
		if sec == nil || sec.Size == 0 || sec.Offset == 0 {
			continue
		}
		if isDataSection(sec) {
			primarySecs = append(primarySecs, sec)
		} else {
			fallbackSecs = append(fallbackSecs, sec)
		}
	}

	seen := make(map[string]bool)
	var priorityCands []scoredPEStr
	var plainCands []scoredPEStr
	var totalScanned uint64

	scanSections := func(secs []*pe.Section) {
		for _, sec := range secs {
			if totalScanned >= maxPEStringScanBytes {
				break
			}
			budget := maxPEStringScanBytes - totalScanned
			if budget > maxPureGoSectionBytes {
				budget = maxPureGoSectionBytes
			}
			data := mapper.readSectionDataBounded(sec, budget)
			if len(data) == 0 {
				continue
			}
			totalScanned += uint64(len(data))

			addRuns := func(runs []asciiRun, strType string) {
				for _, run := range runs {
					val := run.value
					if len(val) > maxPEStringValueLen {
						val = val[:maxPEStringValueLen]
					}
					if seen[val] {
						continue
					}
					sc := scorePEString(val)
					if sc == 0 && !hasEnoughAlnum(val, 2) {
						continue
					}
					seen[val] = true
					vaddr := imageBase + uint64(sec.VirtualAddress) + uint64(run.offset)
					cand := scoredPEStr{
						item: BinaryString{
							Value:   val,
							Addr:    fmt.Sprintf("0x%x", vaddr),
							Offset:  vaddr,
							Section: sec.Name,
							Length:  len(val),
							Type:    strType,
						},
						score: sc,
					}
					if sc > 0 {
						if len(priorityCands) < maxExtractedStrings*2 {
							priorityCands = append(priorityCands, cand)
						}
					} else if len(plainCands) < maxExtractedStrings {
						plainCands = append(plainCands, cand)
					}
				}
			}

			addRuns(extractASCIIPrintable(data, minPrintableStringLen), "ascii")
			addRuns(extractUTF16LEPrintable(data, minPrintableStringLen), "utf16le")
		}
	}

	scanSections(primarySecs)
	if len(priorityCands)+len(plainCands) < 16 {
		scanSections(fallbackSecs)
	}

	sort.SliceStable(priorityCands, func(i, j int) bool {
		if priorityCands[i].score != priorityCands[j].score {
			return priorityCands[i].score > priorityCands[j].score
		}
		return priorityCands[i].item.Offset < priorityCands[j].item.Offset
	})

	out := make([]BinaryString, 0, maxExtractedStrings)
	for _, c := range priorityCands {
		if len(out) >= maxExtractedStrings {
			break
		}
		out = append(out, c.item)
	}
	for _, c := range plainCands {
		if len(out) >= maxExtractedStrings {
			break
		}
		out = append(out, c.item)
	}
	return out
}

func collectPEStringRegions(pf *pe.File, mapper peMapper, imageBase uint64) []roStringRegion {
	var regions []roStringRegion
	for _, sec := range pf.Sections {
		if sec == nil || sec.Size == 0 || sec.Offset == 0 {
			continue
		}
		low := strings.ToLower(sec.Name)
		isCandidate := low == ".rdata" || low == ".rodata" || low == ".data" ||
			((sec.Characteristics&pe.IMAGE_SCN_CNT_INITIALIZED_DATA) != 0 && (sec.Characteristics&pe.IMAGE_SCN_MEM_EXECUTE) == 0)
		if !isCandidate {
			continue
		}
		data := mapper.readSectionDataBounded(sec, maxPureGoSectionBytes)
		if len(data) == 0 {
			continue
		}
		regions = append(regions, roStringRegion{
			vaddr: imageBase + uint64(sec.VirtualAddress),
			data:  data,
		})
	}
	return regions
}

func scanPEARM64StringXRefs(pf *pe.File, mapper peMapper, imageBase uint64, res *BinaryAnalysis) {
	if pf.Machine != pe.IMAGE_FILE_MACHINE_ARM64 {
		return
	}
	regions := collectPEStringRegions(pf, mapper, imageBase)
	if len(regions) == 0 {
		return
	}
	for _, sec := range pf.Sections {
		if sec == nil || sec.Size == 0 || sec.Offset == 0 {
			continue
		}
		if sec.Name != ".text" && (sec.Characteristics&pe.IMAGE_SCN_MEM_EXECUTE) == 0 {
			continue
		}
		code := mapper.readSectionDataBounded(sec, maxPureGoSectionBytes)
		if len(code) < 4 {
			continue
		}
		if sec.VirtualSize > 0 && uint64(sec.VirtualSize) < uint64(len(code)) {
			code = code[:sec.VirtualSize]
		}
		scanARM64CodeForStringXRefs(code, imageBase+uint64(sec.VirtualAddress), regions, res.Functions, &res.XRefs)
	}
}

// analyzeBinaryPureGoPE performs pure-Go static analysis on Windows PE32/PE32+
// executables and DLLs using Go stdlib debug/pe without requiring radare2.
func analyzeBinaryPureGoPE(path string) (*BinaryAnalysis, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat PE %s: %w", path, err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("PE path is a directory: %s", path)
	}
	rawFile, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open PE %s: %w", path, err)
	}
	defer rawFile.Close()

	pf, err := pe.NewFile(rawFile)
	if err != nil {
		return nil, fmt.Errorf("pure-Go PE parse failed: %w", err)
	}
	defer pf.Close()

	meta := extractPEHeaderMeta(pf)
	mapper := peMapper{
		pf:            pf,
		r:             rawFile,
		fileSize:      uint64(fi.Size()),
		imageBase:     meta.imageBase,
		sizeOfHeaders: meta.sizeOfHeaders,
	}

	entryStr := ""
	if meta.entryRVA > 0 {
		entryStr = fmt.Sprintf("0x%x", meta.imageBase+uint64(meta.entryRVA))
	}

	secDir := meta.getDataDir(pe.IMAGE_DIRECTORY_ENTRY_SECURITY)
	clrDir := meta.getDataDir(pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR)
	dbgDir := meta.getDataDir(pe.IMAGE_DIRECTORY_ENTRY_DEBUG)

	mit := SecurityMitigations{
		PIE:      (meta.dllChars & pe.IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0,
		NX:       (meta.dllChars & pe.IMAGE_DLLCHARACTERISTICS_NX_COMPAT) != 0,
		CFG:      (meta.dllChars & pe.IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0,
		Signed:   secDir.VirtualAddress != 0 && secDir.Size != 0,
		DotNet:   clrDir.VirtualAddress != 0 && clrDir.Size != 0,
		RELRO:    RELROUnknown,
		Stripped: pf.FileHeader.NumberOfSymbols == 0 && dbgDir.Size == 0,
	}

	res := &BinaryAnalysis{
		FilePath:    path,
		FileName:    filepath.Base(path),
		FileSize:    fi.Size(),
		Format:      "PE",
		Arch:        meta.arch,
		Bits:        meta.bits,
		Endian:      "little",
		OS:          "windows",
		BinaryType:  peBinaryTypeString(pf.FileHeader.Characteristics, meta.subsystem),
		EntryPoint:  entryStr,
		Mitigations: mit,
		Sections:    make([]BinarySection, 0, len(pf.Sections)),
		Functions:   []BinaryFunction{},
		Exports:     []BinarySymbol{},
		Imports:     []BinarySymbol{},
		Strings:     []BinaryString{},
		XRefs:       []BinaryXRef{},
		Engine:      EnginePureGoPE,
		AnalyzedAt:  nowRFC3339(),
	}

	// Sections with virtual address, size, flags, and Shannon entropy.
	for _, sec := range pf.Sections {
		if sec == nil {
			continue
		}
		vaddr := meta.imageBase + uint64(sec.VirtualAddress)
		secData := mapper.readSectionDataBounded(sec, maxPureGoSectionBytes)
		if sec.VirtualSize > 0 && uint64(sec.VirtualSize) < uint64(len(secData)) {
			secData = secData[:sec.VirtualSize]
		}
		res.Sections = append(res.Sections, BinarySection{
			Name:        strings.TrimRight(sec.Name, "\x00"),
			Addr:        fmt.Sprintf("0x%x", vaddr),
			VAddr:       vaddr,
			VirtualSize: uint64(sec.VirtualSize),
			Size:        uint64(sec.Size),
			Offset:      uint64(sec.Offset),
			Flags:       peSectionFlags(sec.Characteristics),
			Entropy:     peShannonEntropy(secData),
		})
	}

	// Exports from PE Export Directory (DataDirectory[0]) -> also populate Functions.
	expEntries := parsePEExports(mapper, meta)
	fnSeenName := make(map[string]bool, len(expEntries)+1)
	fnSeenAddr := make(map[uint64]bool, len(expEntries)+1)
	for _, exp := range expEntries {
		symType := "FUNC"
		lib := ""
		if exp.Forwarder != "" {
			symType = "FORWARDER"
			lib = exp.Forwarder
		}
		res.Exports = append(res.Exports, BinarySymbol{
			Name:    exp.Name,
			Addr:    fmt.Sprintf("0x%x", exp.VA),
			Offset:  exp.VA,
			Type:    symType,
			Bind:    "GLOBAL",
			Library: lib,
			IsJNI:   isJNISymbolName(exp.Name),
		})
		if exp.Forwarder == "" && !fnSeenName[exp.Name] && len(res.Functions) < maxExtractedFunctions {
			fnSeenName[exp.Name] = true
			fnSeenAddr[exp.VA] = true
			res.Functions = append(res.Functions, BinaryFunction{
				Name:   exp.Name,
				Addr:   fmt.Sprintf("0x%x", exp.VA),
				Offset: exp.VA,
				IsJNI:  isJNISymbolName(exp.Name),
			})
		}
	}

	// Surface COFF function symbols (e.g. MinGW/Go/GCC PE binaries) & detect canary symbols.
	for _, sym := range pf.Symbols {
		if sym == nil || sym.Name == "" {
			continue
		}
		if isPECanarySymbol(sym.Name) {
			res.Mitigations.Canary = true
		}
		if sym.SectionNumber <= 0 || int(sym.SectionNumber) > len(pf.Sections) {
			continue
		}
		sec := pf.Sections[sym.SectionNumber-1]
		if sec == nil {
			continue
		}
		isFunc := (sym.Type&0x20) != 0 || ((sec.Characteristics&pe.IMAGE_SCN_MEM_EXECUTE) != 0 && sym.StorageClass == 2)
		if !isFunc {
			continue
		}
		va := meta.imageBase + uint64(sec.VirtualAddress) + uint64(sym.Value)
		if !fnSeenName[sym.Name] && !fnSeenAddr[va] && len(res.Functions) < maxExtractedFunctions {
			fnSeenName[sym.Name] = true
			fnSeenAddr[va] = true
			res.Functions = append(res.Functions, BinaryFunction{
				Name:   sym.Name,
				Addr:   fmt.Sprintf("0x%x", va),
				Offset: va,
				IsJNI:  isJNISymbolName(sym.Name),
			})
		}
	}

	// Always surface entry0 in Functions if AddressOfEntryPoint is non-zero and not yet listed.
	if meta.entryRVA > 0 {
		entryVA := meta.imageBase + uint64(meta.entryRVA)
		if !fnSeenAddr[entryVA] && !fnSeenName["entry0"] && len(res.Functions) < maxExtractedFunctions {
			fnSeenName["entry0"] = true
			fnSeenAddr[entryVA] = true
			res.Functions = append(res.Functions, BinaryFunction{
				Name:   "entry0",
				Addr:   fmt.Sprintf("0x%x", entryVA),
				Offset: entryVA,
			})
		}
	}

	sort.Slice(res.Functions, func(i, j int) bool {
		if res.Functions[i].Offset != res.Functions[j].Offset {
			return res.Functions[i].Offset < res.Functions[j].Offset
		}
		return res.Functions[i].Name < res.Functions[j].Name
	})
	sort.Slice(res.Exports, func(i, j int) bool {
		return res.Exports[i].Name < res.Exports[j].Name
	})

	// Imports (grouped DLL!Symbol).
	imports, importCanary := parsePEImports(pf, mapper, meta)
	res.Imports = imports
	if importCanary {
		res.Mitigations.Canary = true
	}

	// Bounded ASCII + UTF-16LE strings.
	res.Strings = extractPEStrings(pf, mapper, meta.imageBase)

	// ARM64 PE ADRP+ADD / ADR string XRefs.
	if pf.Machine == pe.IMAGE_FILE_MACHINE_ARM64 {
		scanPEARM64StringXRefs(pf, mapper, meta.imageBase, res)
	}

	return res, nil
}

func formatPEVirtualHexPreview(startVA uint64, rva uint32, secName, secFlags, arch, symName string, data []byte) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "; pure-go-pe %s preview: symbol=%s section=%s (%s) va=0x%x rva=0x%x (%d bytes)\n",
		arch, symName, secName, secFlags, startVA, rva, len(data))
	fmt.Fprintf(&sb, "; install radare2 (r2) for full %s instruction disassembly & pseudo-C\n", arch)

	addrWidth := 8
	if startVA > 0xffffffff {
		addrWidth = 12
	}
	for off := 0; off < len(data); off += 16 {
		end := off + 16
		if end > len(data) {
			end = len(data)
		}
		chunk := data[off:end]
		fmt.Fprintf(&sb, "0x%0*x  ", addrWidth, startVA+uint64(off))
		for i := 0; i < 16; i++ {
			if i == 8 {
				sb.WriteByte(' ')
			}
			if i < len(chunk) {
				fmt.Fprintf(&sb, "%02x ", chunk[i])
			} else {
				sb.WriteString("   ")
			}
		}
		sb.WriteString(" |")
		for _, b := range chunk {
			if b >= 0x20 && b <= 0x7e {
				sb.WriteByte(b)
			} else {
				sb.WriteByte('.')
			}
		}
		sb.WriteString("|\n")
	}
	return strings.TrimRight(sb.String(), "\n")
}

// inspectFunctionPureGoPE inspects a target function or address inside a Windows
// PE32/PE32+ binary without requiring radare2. It resolves exported names,
// "entry"/"entry0", COFF symbols, and hex VAs/RVAs (0x..., sub_...). For ARM64
// PE binaries it disassembles with DisassembleARM64 / FormatARM64Disasm; for
// x86/x64 it produces an annotated virtual-address hex + ASCII preview.
func inspectFunctionPureGoPE(path, target string) (*FunctionDetail, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat PE %s: %w", path, err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("PE path is a directory: %s", path)
	}
	rawFile, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open PE %s: %w", path, err)
	}
	defer rawFile.Close()

	pf, err := pe.NewFile(rawFile)
	if err != nil {
		return nil, fmt.Errorf("radare2 not available and pure-Go PE open failed: %w", err)
	}
	defer pf.Close()

	meta := extractPEHeaderMeta(pf)
	mapper := peMapper{
		pf:            pf,
		r:             rawFile,
		fileSize:      uint64(fi.Size()),
		imageBase:     meta.imageBase,
		sizeOfHeaders: meta.sizeOfHeaders,
	}

	exports := parsePEExports(mapper, meta)

	// Collect sorted known code RVAs to bound function preview sizes cleanly.
	knownRVAset := make(map[uint32]bool, len(exports)+1)
	exportByRVA := make(map[uint32]peExportEntry, len(exports))
	for _, exp := range exports {
		if exp.Forwarder == "" && exp.RVA != 0 {
			knownRVAset[exp.RVA] = true
			if _, exists := exportByRVA[exp.RVA]; !exists {
				exportByRVA[exp.RVA] = exp
			}
		}
	}
	if meta.entryRVA != 0 {
		knownRVAset[meta.entryRVA] = true
	}
	knownRVAs := make([]uint32, 0, len(knownRVAset))
	for rva := range knownRVAset {
		knownRVAs = append(knownRVAs, rva)
	}
	sort.Slice(knownRVAs, func(i, j int) bool { return knownRVAs[i] < knownRVAs[j] })

	cleanTarget := stripR2SymPrefix(strings.TrimSpace(target))
	if bang := strings.IndexByte(cleanTarget, '!'); bang >= 0 && bang+1 < len(cleanTarget) {
		cleanTarget = cleanTarget[bang+1:]
	}
	lowerClean := strings.ToLower(cleanTarget)

	var (
		resolved     bool
		resolvedRVA  uint32
		resolvedVA   uint64
		resolvedName string
		rawFileOff   uint64
		useRawOffset bool
	)

	// 1. Entry point aliases ("entry", "entry0").
	if lowerClean == "entry" || lowerClean == "entry0" {
		if meta.entryRVA == 0 {
			return nil, fmt.Errorf("PE %s has no entry point (AddressOfEntryPoint is 0)", filepath.Base(path))
		}
		resolved = true
		resolvedRVA = meta.entryRVA
		resolvedVA = meta.imageBase + uint64(meta.entryRVA)
		resolvedName = "entry0"
		if exp, ok := exportByRVA[meta.entryRVA]; ok {
			resolvedName = exp.Name
		}
	}

	// 2. Export name match (exact first, then case-insensitive).
	if !resolved {
		var matchedExp *peExportEntry
		for i := range exports {
			if exports[i].Name == target || exports[i].Name == cleanTarget {
				cp := exports[i]
				matchedExp = &cp
				break
			}
		}
		if matchedExp == nil {
			for i := range exports {
				if strings.EqualFold(exports[i].Name, cleanTarget) {
					cp := exports[i]
					matchedExp = &cp
					break
				}
			}
		}
		if matchedExp != nil {
			if matchedExp.Forwarder != "" {
				return &FunctionDetail{
					Name:      matchedExp.Name,
					Addr:      fmt.Sprintf("0x%x", matchedExp.VA),
					Disasm:    fmt.Sprintf("; pure-go-pe export forwarder: %s -> %s", matchedExp.Name, matchedExp.Forwarder),
					Engine:    EnginePureGoPE,
					XRefsTo:   []BinaryXRef{},
					XRefsFrom: []BinaryXRef{},
					Warnings:  []string{"radare2 (r2) not found; symbol is a PE export forwarder"},
				}, nil
			}
			resolved = true
			resolvedRVA = matchedExp.RVA
			resolvedVA = matchedExp.VA
			resolvedName = matchedExp.Name
		}
	}

	// 3. COFF symbol match.
	if !resolved {
		for _, sym := range pf.Symbols {
			if sym == nil || sym.Name == "" || sym.SectionNumber <= 0 || int(sym.SectionNumber) > len(pf.Sections) {
				continue
			}
			if sym.Name == target || sym.Name == cleanTarget {
				sec := pf.Sections[sym.SectionNumber-1]
				if sec != nil {
					resolved = true
					resolvedRVA = sec.VirtualAddress + sym.Value
					resolvedVA = meta.imageBase + uint64(resolvedRVA)
					resolvedName = sym.Name
					break
				}
			}
		}
	}

	// 4. Hex VA / RVA (0x..., sub_..., fcn...., loc_..., func_...).
	if !resolved {
		if targetAddr, isAddr := parseFunctionTargetAddr(target); isAddr {
			// Prefer treating targetAddr as a VA when >= ImageBase and maps to a section.
			if targetAddr >= meta.imageBase && targetAddr-meta.imageBase <= 0xffffffff {
				candRVA := uint32(targetAddr - meta.imageBase)
				if _, _, _, ok := mapper.sectionForRVA(candRVA); ok {
					resolved = true
					resolvedRVA = candRVA
					resolvedVA = targetAddr
				}
			}
			// Otherwise try treating targetAddr directly as an RVA.
			if !resolved && targetAddr <= 0xffffffff {
				candRVA := uint32(targetAddr)
				if _, _, _, ok := mapper.sectionForRVA(candRVA); ok {
					resolved = true
					resolvedRVA = candRVA
					resolvedVA = meta.imageBase + uint64(candRVA)
				}
			}
			// Raw file offset fallback if within file bounds.
			if !resolved && targetAddr < uint64(fi.Size()) {
				resolved = true
				useRawOffset = true
				rawFileOff = targetAddr
				resolvedVA = targetAddr
				resolvedName = target
			}
			if resolved && !useRawOffset {
				if exp, ok := exportByRVA[resolvedRVA]; ok {
					resolvedName = exp.Name
				} else if resolvedRVA == meta.entryRVA && meta.entryRVA != 0 {
					resolvedName = "entry0"
				} else {
					resolvedName = fmt.Sprintf("sub_%x", resolvedVA)
				}
			}
			if !resolved {
				return nil, fmt.Errorf("address 0x%x is outside mapped PE sections in %s", targetAddr, filepath.Base(path))
			}
		}
	}

	if !resolved {
		return nil, fmt.Errorf("symbol %q not found in PE %s (radare2 unavailable)", target, filepath.Base(path))
	}

	detail := &FunctionDetail{
		Name:      resolvedName,
		Addr:      fmt.Sprintf("0x%x", resolvedVA),
		Engine:    EnginePureGoPE,
		XRefsTo:   []BinaryXRef{},
		XRefsFrom: []BinaryXRef{},
		Warnings:  []string{"radare2 (r2) not found; using pure-Go PE static inspection (install radare2 for full pseudo-C pdg/pdc)"},
	}

	var (
		rawBytes []byte
		secName  = "<raw>"
		secFlags = "---"
	)

	if useRawOffset {
		rawBytes = readUpToAt(rawFile, uint64(fi.Size()), rawFileOff, 256)
	} else {
		sec, fileOff, rawAvail, ok := mapper.sectionForRVA(resolvedRVA)
		if !ok || sec == nil {
			return nil, fmt.Errorf("RVA 0x%x for %q is not backed by raw section data in %s", resolvedRVA, resolvedName, filepath.Base(path))
		}
		secName = strings.TrimRight(sec.Name, "\x00")
		secFlags = peSectionFlags(sec.Characteristics)

		relOff := uint64(resolvedRVA - sec.VirtualAddress)
		avail := rawAvail
		if sec.VirtualSize > 0 && uint64(sec.VirtualSize) > relOff {
			virtAvail := uint64(sec.VirtualSize) - relOff
			if virtAvail < avail {
				avail = virtAvail
			}
		}

		wantLen := uint64(256)
		// Bound read up to the next known function/export in the same section.
		nextIdx := sort.Search(len(knownRVAs), func(i int) bool { return knownRVAs[i] > resolvedRVA })
		if nextIdx < len(knownRVAs) {
			nextRVA := knownRVAs[nextIdx]
			secEndRVA := uint64(sec.VirtualAddress) + uint64(sec.Size)
			if sec.VirtualSize > 0 && uint64(sec.VirtualSize) > uint64(sec.Size) {
				secEndRVA = uint64(sec.VirtualAddress) + uint64(sec.VirtualSize)
			}
			if uint64(nextRVA) < secEndRVA {
				gap := uint64(nextRVA - resolvedRVA)
				if gap > 0 && gap < wantLen {
					wantLen = gap
				}
			}
		}
		if wantLen > avail {
			wantLen = avail
		}
		if wantLen > 2048 {
			wantLen = 2048
		}
		rawBytes = readUpToAt(rawFile, uint64(fi.Size()), fileOff, wantLen)
	}

	detail.Size = uint64(len(rawBytes))
	if len(rawBytes) == 0 {
		detail.Disasm = fmt.Sprintf("; pure-go-pe %s: symbol=%s section=%s (%s) va=0x%x rva=0x%x (0 bytes available)",
			meta.arch, resolvedName, secName, secFlags, resolvedVA, resolvedRVA)
		return detail, nil
	}

	if pf.Machine == pe.IMAGE_FILE_MACHINE_ARM64 && len(rawBytes) >= 4 {
		stringRegions := collectPEStringRegions(pf, mapper, meta.imageBase)
		formatPureGoFunctionBytes(detail, resolvedVA, rawBytes, true, stringRegions)
		detail.Disasm = fmt.Sprintf("; pure-go-pe arm64 disassembly: symbol=%s section=%s (%s) va=0x%x rva=0x%x (%d bytes)\n%s",
			resolvedName, secName, secFlags, resolvedVA, resolvedRVA, len(rawBytes), FormatARM64Disasm(detail.DisasmLines))
		return detail, nil
	}

	detail.Disasm = formatPEVirtualHexPreview(resolvedVA, resolvedRVA, secName, secFlags, meta.arch, resolvedName, rawBytes)
	return detail, nil
}
