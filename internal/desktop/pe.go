package desktop

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	maxPEFileBytes           = 256 << 20 // 256 MiB file stat cap
	maxPESectionReadBytes    = 16 << 20  // 16 MiB bounded read per section
	maxPETotalScanBytes      = 32 << 20  // 32 MiB bounded total scan across sections
	maxPEExportNames         = 500
	maxPEImportDLLs          = 256
	maxPEImportFuncsPerDLL   = 500
	maxPEEndpoints           = 200
	maxPEAPIPaths            = 150
	maxPEHeaderHints         = 64
	maxPEStringsSample       = 120
	pePackedEntropyThreshold = 7.2

	// PE OptionalHeader.DllCharacteristics flags.
	peDllCharHighEntropyVA = 0x0020
	peDllCharDynamicBase   = 0x0040
	peDllCharNXCompat      = 0x0100
	peDllCharNoSEH         = 0x0400
	peDllCharGuardCF       = 0x4000

	// PE SectionHeader.Characteristics memory flags.
	peScnMemExecute = 0x20000000
	peScnMemRead    = 0x40000000
	peScnMemWrite   = 0x80000000
)

var (
	peEndpointRe = regexp.MustCompile(`(?i)\b(?:https?|wss?)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,240}`)
	peAPIPathRe  = regexp.MustCompile(`(?:^|[\s"'=:(])(/(?:api|v[1-9][0-9]?|graphql|oauth2?|auth|sign|token|rpc|gateway|service)(?:/[A-Za-z0-9._~{}:-]{1,64}){0,6})`)
	peHeaderRe   = regexp.MustCompile(`(?i)\b(Authorization|Proxy-Authorization|X-Sign(?:ature)?|X-Token|X-Auth(?:orization|-Token)?|X-Api-Key|X-Timestamp|X-Nonce|X-Request-(?:Sign|Id)|X-Device-Id|X-Client-(?:Version|Id)|X-Signature-[A-Za-z0-9-]+|X-App-(?:Key|Id|Version)|X-Session-Token)\b`)
)

// AnalyzePE performs pure-Go static inspection of a Windows PE32 or PE32+
// executable or DLL using Go's stdlib debug/pe plus bounded section reads.
func AnalyzePE(path string) (*PEAnalysisReport, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("desktop: PE file path is required")
	}

	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("desktop: stat PE file: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("desktop: %q is not a regular file", path)
	}
	if st.Size() > maxPEFileBytes {
		return nil, fmt.Errorf("desktop: PE file size %d exceeds %d byte safety limit", st.Size(), maxPEFileBytes)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("desktop: open PE file: %w", err)
	}
	defer f.Close()

	pf, err := pe.NewFile(f)
	if err != nil {
		return nil, fmt.Errorf("desktop: parse PE headers: %w", err)
	}
	defer pf.Close()

	rep := &PEAnalysisReport{
		FilePath:      path,
		FileName:      filepath.Base(path),
		FileSize:      st.Size(),
		Arch:          peMachineArch(pf.FileHeader.Machine),
		IsDLL:         (pf.FileHeader.Characteristics & pe.IMAGE_FILE_DLL) != 0,
		Sections:      make([]PESectionInfo, 0, len(pf.Sections)),
		Imports:       []PEImportDLL{},
		Exports:       []string{},
		Packers:       []string{},
		StringsSample: []string{},
		Endpoints:     []string{},
		APIPaths:      []string{},
		HeaderHints:   []string{},
		Warnings:      []string{},
		AnalyzedAt:    time.Now().UTC().Format(time.RFC3339),
	}

	if pf.FileHeader.TimeDateStamp > 0 {
		rep.Timestamp = time.Unix(int64(pf.FileHeader.TimeDateStamp), 0).UTC().Format(time.RFC3339)
	}

	var (
		exportDir pe.DataDirectory
		importDir pe.DataDirectory
		dllChars  uint16
		hasSecDir bool
		hasCLRDir bool
	)

	switch opt := pf.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		rep.Is64Bit = true
		rep.Subsystem = peSubsystemName(opt.Subsystem)
		rep.EntryPoint = fmt.Sprintf("0x%x", opt.AddressOfEntryPoint)
		rep.ImageBase = fmt.Sprintf("0x%x", opt.ImageBase)
		dllChars = opt.DllCharacteristics
		if opt.NumberOfRvaAndSizes > 0 {
			exportDir = opt.DataDirectory[0]
		}
		if opt.NumberOfRvaAndSizes > 1 {
			importDir = opt.DataDirectory[1]
		}
		if opt.NumberOfRvaAndSizes > 4 {
			secDir := opt.DataDirectory[4]
			hasSecDir = secDir.VirtualAddress != 0 && secDir.Size > 0
		}
		if opt.NumberOfRvaAndSizes > 14 {
			clrDir := opt.DataDirectory[14]
			hasCLRDir = clrDir.VirtualAddress != 0 && clrDir.Size > 0
		}
	case *pe.OptionalHeader32:
		rep.Is64Bit = false
		rep.Subsystem = peSubsystemName(opt.Subsystem)
		rep.EntryPoint = fmt.Sprintf("0x%x", opt.AddressOfEntryPoint)
		rep.ImageBase = fmt.Sprintf("0x%x", opt.ImageBase)
		dllChars = opt.DllCharacteristics
		if opt.NumberOfRvaAndSizes > 0 {
			exportDir = opt.DataDirectory[0]
		}
		if opt.NumberOfRvaAndSizes > 1 {
			importDir = opt.DataDirectory[1]
		}
		if opt.NumberOfRvaAndSizes > 4 {
			secDir := opt.DataDirectory[4]
			hasSecDir = secDir.VirtualAddress != 0 && secDir.Size > 0
		}
		if opt.NumberOfRvaAndSizes > 14 {
			clrDir := opt.DataDirectory[14]
			hasCLRDir = clrDir.VirtualAddress != 0 && clrDir.Size > 0
		}
	default:
		rep.Warnings = append(rep.Warnings, "PE optional header absent or unrecognized")
	}

	rep.Mitigations = buildPEMitigations(dllChars, hasSecDir, hasCLRDir, rep.Is64Bit)

	// Parse sections, entropy, packer heuristics, and bounded strings.
	packerSet := make(map[string]struct{})
	endpointSet := make(map[string]struct{})
	apiPathSet := make(map[string]struct{})
	headerSet := make(map[string]struct{})
	var sawElectronToken bool
	var sawAsarToken bool
	var totalScanned int64

	if rep.Mitigations.IsDotNet {
		packerSet[".NET CLR"] = struct{}{}
	}

	for _, sec := range pf.Sections {
		secName := strings.TrimRight(sec.Name, "\x00")
		flags := peSectionFlagsString(sec.Characteristics)

		detectPESectionPacker(secName, packerSet)

		rawBytes := readPESectionBounded(f, st.Size(), sec, maxPESectionReadBytes)
		ent := shannonEntropy(rawBytes)
		packed := ent >= pePackedEntropyThreshold

		rep.Sections = append(rep.Sections, PESectionInfo{
			Name:        secName,
			VirtualAddr: fmt.Sprintf("0x%x", sec.VirtualAddress),
			VirtualSize: sec.VirtualSize,
			RawSize:     sec.Size,
			Flags:       flags,
			Entropy:     ent,
			PackedHint:  packed,
		})

		if len(rawBytes) > 0 && totalScanned < maxPETotalScanBytes {
			remaining := maxPETotalScanBytes - totalScanned
			scanBuf := rawBytes
			if int64(len(scanBuf)) > remaining {
				scanBuf = scanBuf[:remaining]
			}
			totalScanned += int64(len(scanBuf))

			detectPEContentRuntimeHints(scanBuf, packerSet, &sawElectronToken, &sawAsarToken)
			scanPEStrings(scanBuf, endpointSet, apiPathSet, headerSet)
		}
	}

	if sawElectronToken || sawAsarToken {
		packerSet["Electron"] = struct{}{}
	}

	// Parse Import Directory (RVA-to-offset with stdlib ImportedSymbols fallback).
	rep.Imports = parsePEImports(f, st.Size(), pf, importDir, rep.Is64Bit)
	for _, imp := range rep.Imports {
		if strings.EqualFold(strings.TrimSuffix(imp.DLL, ".dll"), "mscoree") {
			packerSet[".NET CLR"] = struct{}{}
		}
	}

	// Parse Export Directory (DataDirectory[0]) capped at 500 names.
	rep.Exports = parsePEExports(f, st.Size(), pf.Sections, exportDir)

	rep.Packers = sortedMapKeys(packerSet)
	rep.Endpoints = sortedMapKeysLimit(endpointSet, maxPEEndpoints)
	rep.APIPaths = sortedMapKeysLimit(apiPathSet, maxPEAPIPaths)
	rep.HeaderHints = sortedMapKeysLimit(headerSet, maxPEHeaderHints)
	rep.StringsSample = buildPEStringsSample(rep.Endpoints, rep.APIPaths, rep.HeaderHints, maxPEStringsSample)

	return rep, nil
}

func peMachineArch(machine uint16) string {
	switch machine {
	case pe.IMAGE_FILE_MACHINE_I386:
		return "x86"
	case pe.IMAGE_FILE_MACHINE_AMD64:
		return "x64"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		return "arm64"
	case pe.IMAGE_FILE_MACHINE_ARM, pe.IMAGE_FILE_MACHINE_ARMNT, pe.IMAGE_FILE_MACHINE_THUMB:
		return "arm"
	default:
		return fmt.Sprintf("0x%04x", machine)
	}
}

func peSubsystemName(sub uint16) string {
	switch sub {
	case pe.IMAGE_SUBSYSTEM_NATIVE:
		return "Native"
	case pe.IMAGE_SUBSYSTEM_WINDOWS_GUI, pe.IMAGE_SUBSYSTEM_WINDOWS_CE_GUI:
		return "GUI"
	case pe.IMAGE_SUBSYSTEM_WINDOWS_CUI, pe.IMAGE_SUBSYSTEM_POSIX_CUI:
		return "CUI"
	case pe.IMAGE_SUBSYSTEM_EFI_APPLICATION,
		pe.IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER,
		pe.IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER,
		pe.IMAGE_SUBSYSTEM_EFI_ROM:
		return "EFI"
	case pe.IMAGE_SUBSYSTEM_XBOX:
		return "Xbox"
	case pe.IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION:
		return "Boot"
	default:
		if sub == 0 {
			return "Unknown"
		}
		return fmt.Sprintf("Subsystem(%d)", sub)
	}
}

func peSectionFlagsString(chars uint32) string {
	var b [3]byte
	if chars&peScnMemRead != 0 {
		b[0] = 'R'
	} else {
		b[0] = '-'
	}
	if chars&peScnMemWrite != 0 {
		b[1] = 'W'
	} else {
		b[1] = '-'
	}
	if chars&peScnMemExecute != 0 {
		b[2] = 'X'
	} else {
		b[2] = '-'
	}
	return string(b[:])
}

func buildPEMitigations(dllChars uint16, authenticode, isDotNet, is64Bit bool) PEMitigations {
	m := PEMitigations{
		ASLR:                (dllChars & peDllCharDynamicBase) != 0,
		HighEntropyVA:       (dllChars & peDllCharHighEntropyVA) != 0,
		DEPNX:               (dllChars & peDllCharNXCompat) != 0,
		CFG:                 (dllChars & peDllCharGuardCF) != 0,
		NoSEH:               (dllChars & peDllCharNoSEH) != 0,
		AuthenticodePresent: authenticode,
		IsDotNet:            isDotNet,
	}

	score := 0
	if m.ASLR {
		score += 25
	}
	if m.DEPNX {
		score += 25
	}
	if m.CFG {
		score += 20
	}
	if m.AuthenticodePresent {
		score += 15
	}
	if is64Bit {
		if m.HighEntropyVA {
			score += 10
		}
		if m.NoSEH {
			score += 5
		}
	} else if m.NoSEH {
		score += 15
	}
	if score > 100 {
		score = 100
	}
	m.HardeningScore = score
	return m
}

func readPESectionBounded(ra io.ReaderAt, fileSize int64, sec *pe.Section, limit int64) []byte {
	if sec == nil || sec.Size == 0 || int64(sec.Offset) >= fileSize {
		return nil
	}
	avail := fileSize - int64(sec.Offset)
	toRead := int64(sec.Size)
	if toRead > avail {
		toRead = avail
	}
	if toRead > limit {
		toRead = limit
	}
	if toRead <= 0 {
		return nil
	}
	buf := make([]byte, toRead)
	n, err := ra.ReadAt(buf, int64(sec.Offset))
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil
	}
	return buf[:n]
}

// shannonEntropy computes base-2 Shannon entropy in bits/byte [0.0, 8.0], rounded to 2 decimals.
func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	n := float64(len(data))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return math.Round(h*100) / 100
}

func peRVAToFileOffset(sections []*pe.Section, rva uint32) (int64, bool) {
	for _, sec := range sections {
		start := sec.VirtualAddress
		span := sec.VirtualSize
		if sec.Size > span {
			span = sec.Size
		}
		if span == 0 {
			continue
		}
		if rva >= start && rva < start+span {
			rel := rva - start
			if rel >= sec.Size {
				return 0, false
			}
			return int64(sec.Offset) + int64(rel), true
		}
	}
	return 0, false
}

func readCStringAt(ra io.ReaderAt, fileSize, offset int64, maxLen int) (string, bool) {
	if offset < 0 || offset >= fileSize || maxLen <= 0 {
		return "", false
	}
	avail := fileSize - offset
	n := int64(maxLen)
	if avail < n {
		n = avail
	}
	buf := make([]byte, n)
	readN, err := ra.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", false
	}
	buf = buf[:readN]
	if idx := bytes.IndexByte(buf, 0); idx >= 0 {
		buf = buf[:idx]
	}
	if len(buf) == 0 {
		return "", false
	}
	for _, b := range buf {
		if b < 0x20 || b > 0x7e {
			return "", false
		}
	}
	return string(buf), true
}

func parsePEImports(ra io.ReaderAt, fileSize int64, pf *pe.File, importDir pe.DataDirectory, is64Bit bool) []PEImportDLL {
	byDLL := make(map[string]*PEImportDLL)
	seenFuncs := make(map[string]map[string]struct{})

	addImport := func(dllName, fnName string) {
		dllName = strings.TrimSpace(dllName)
		if dllName == "" {
			return
		}
		key := strings.ToLower(dllName)
		entry, ok := byDLL[key]
		if !ok {
			if len(byDLL) >= maxPEImportDLLs {
				return
			}
			tags := classifyPEImportDLL(dllName)
			cat := ""
			if len(tags) > 0 {
				cat = tags[0]
			}
			entry = &PEImportDLL{
				DLL:       dllName,
				Category:  cat,
				Tags:      tags,
				Functions: []string{},
			}
			byDLL[key] = entry
			seenFuncs[key] = make(map[string]struct{})
		}
		fnName = strings.TrimSpace(fnName)
		if fnName != "" && len(entry.Functions) < maxPEImportFuncsPerDLL {
			if _, dup := seenFuncs[key][fnName]; !dup {
				seenFuncs[key][fnName] = struct{}{}
				entry.Functions = append(entry.Functions, fnName)
			}
		}
	}

	// Primary path: direct RVA-to-file-offset parsing of IMAGE_IMPORT_DESCRIPTOR array.
	if importDir.VirtualAddress != 0 {
		if descOff, ok := peRVAToFileOffset(pf.Sections, importDir.VirtualAddress); ok {
			maxDescs := maxPEImportDLLs
			if importDir.Size >= 20 {
				if n := int(importDir.Size / 20); n < maxDescs {
					maxDescs = n
				}
			}
			var desc [20]byte
			for i := 0; i < maxDescs; i++ {
				off := descOff + int64(i)*20
				if off+20 > fileSize {
					break
				}
				if _, err := ra.ReadAt(desc[:], off); err != nil {
					break
				}
				origFirstThunk := binary.LittleEndian.Uint32(desc[0:4])
				nameRVA := binary.LittleEndian.Uint32(desc[12:16])
				firstThunk := binary.LittleEndian.Uint32(desc[16:20])
				if origFirstThunk == 0 && nameRVA == 0 && firstThunk == 0 {
					break
				}
				nameOff, ok := peRVAToFileOffset(pf.Sections, nameRVA)
				if !ok {
					continue
				}
				dllName, ok := readCStringAt(ra, fileSize, nameOff, 256)
				if !ok {
					continue
				}
				addImport(dllName, "")

				thunkRVA := origFirstThunk
				if thunkRVA == 0 {
					thunkRVA = firstThunk
				}
				if thunkRVA == 0 {
					continue
				}
				thunkOff, ok := peRVAToFileOffset(pf.Sections, thunkRVA)
				if !ok {
					continue
				}
				entrySize := int64(4)
				if is64Bit {
					entrySize = 8
				}
				var thunkBuf [8]byte
				for j := 0; j < maxPEImportFuncsPerDLL; j++ {
					tOff := thunkOff + int64(j)*entrySize
					if tOff+entrySize > fileSize {
						break
					}
					if _, err := ra.ReadAt(thunkBuf[:entrySize], tOff); err != nil {
						break
					}
					if is64Bit {
						val := binary.LittleEndian.Uint64(thunkBuf[:8])
						if val == 0 {
							break
						}
						if val&(1<<63) != 0 {
							addImport(dllName, fmt.Sprintf("Ordinal#%d", val&0xFFFF))
							continue
						}
						hintNameRVA := uint32(val & 0x7FFFFFFF)
						if hnOff, ok := peRVAToFileOffset(pf.Sections, hintNameRVA+2); ok {
							if fn, ok := readCStringAt(ra, fileSize, hnOff, 256); ok {
								addImport(dllName, fn)
							}
						}
					} else {
						val := binary.LittleEndian.Uint32(thunkBuf[:4])
						if val == 0 {
							break
						}
						if val&(1<<31) != 0 {
							addImport(dllName, fmt.Sprintf("Ordinal#%d", val&0xFFFF))
							continue
						}
						if hnOff, ok := peRVAToFileOffset(pf.Sections, val+2); ok {
							if fn, ok := readCStringAt(ra, fileSize, hnOff, 256); ok {
								addImport(dllName, fn)
							}
						}
					}
				}
			}
		}
	}

	// Fallback to debug/pe's ImportedSymbols() if direct descriptor parsing yielded none.
	if len(byDLL) == 0 {
		if syms, err := pf.ImportedSymbols(); err == nil {
			for _, sym := range syms {
				if idx := strings.LastIndexByte(sym, ':'); idx > 0 && idx < len(sym)-1 {
					fn := sym[:idx]
					dll := sym[idx+1:]
					addImport(dll, fn)
				}
			}
		}
		if len(byDLL) == 0 {
			if libs, err := pf.ImportedLibraries(); err == nil {
				for _, dll := range libs {
					addImport(dll, "")
				}
			}
		}
	}

	out := make([]PEImportDLL, 0, len(byDLL))
	for _, entry := range byDLL {
		out = append(out, *entry)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].DLL) < strings.ToLower(out[j].DLL)
	})
	return out
}

func classifyPEImportDLL(dll string) []string {
	stem := strings.ToLower(strings.TrimSuffix(filepath.Base(dll), ".dll"))
	tags := make([]string, 0, 2)
	add := func(tag string) {
		for _, existing := range tags {
			if existing == tag {
				return
			}
		}
		tags = append(tags, tag)
	}

	switch {
	case stem == "winhttp" || stem == "wininet" || stem == "ws2_32" || stem == "wsock32" || stem == "dnsapi" || stem == "iphlpapi" || stem == "urlmon" || strings.HasPrefix(stem, "libcurl"):
		add("network")
	}
	switch {
	case stem == "bcrypt" || stem == "crypt32" || stem == "ncrypt" || stem == "advapi32" || stem == "cryptsp" || strings.HasPrefix(stem, "libcrypto"):
		add("crypto")
	}
	switch {
	case stem == "schannel" || stem == "secur32" || stem == "sspicli" || strings.HasPrefix(stem, "libssl") || strings.Contains(stem, "boringssl"):
		add("tls")
	}
	switch {
	case stem == "kernel32" || stem == "ntdll" || stem == "kernelbase" || stem == "psapi":
		add("process")
	}

	return tags
}

func parsePEExports(ra io.ReaderAt, fileSize int64, sections []*pe.Section, exportDir pe.DataDirectory) []string {
	if exportDir.VirtualAddress == 0 {
		return []string{}
	}
	dirOff, ok := peRVAToFileOffset(sections, exportDir.VirtualAddress)
	if !ok || dirOff+40 > fileSize {
		return []string{}
	}

	var hdr [40]byte
	if _, err := ra.ReadAt(hdr[:], dirOff); err != nil {
		return []string{}
	}
	numNames := binary.LittleEndian.Uint32(hdr[24:28])
	addrOfNamesRVA := binary.LittleEndian.Uint32(hdr[32:36])
	if numNames == 0 || addrOfNamesRVA == 0 {
		return []string{}
	}
	count := int(numNames)
	if count > maxPEExportNames {
		count = maxPEExportNames
	}

	namesOff, ok := peRVAToFileOffset(sections, addrOfNamesRVA)
	if !ok || namesOff >= fileSize {
		return []string{}
	}

	tableBytes := int64(count) * 4
	if namesOff+tableBytes > fileSize {
		count = int((fileSize - namesOff) / 4)
	}
	if count <= 0 {
		return []string{}
	}

	rawTable := make([]byte, count*4)
	if _, err := ra.ReadAt(rawTable, namesOff); err != nil {
		return []string{}
	}

	out := make([]string, 0, count)
	seen := make(map[string]struct{}, count)
	for i := 0; i < count; i++ {
		nameRVA := binary.LittleEndian.Uint32(rawTable[i*4 : i*4+4])
		nOff, ok := peRVAToFileOffset(sections, nameRVA)
		if !ok {
			continue
		}
		name, ok := readCStringAt(ra, fileSize, nOff, 256)
		if !ok {
			continue
		}
		if _, dup := seen[name]; !dup {
			seen[name] = struct{}{}
			out = append(out, name)
		}
	}
	return out
}

func detectPESectionPacker(secName string, set map[string]struct{}) {
	low := strings.ToLower(strings.TrimSpace(secName))
	switch {
	case low == "upx0" || low == "upx1" || low == "upx2" || low == ".upx":
		set["UPX"] = struct{}{}
	case strings.HasPrefix(low, ".vmp") || low == "vmp0" || low == "vmp1":
		set["VMProtect"] = struct{}{}
	case low == ".themida" || low == ".winlice" || low == ".oreans":
		set["Themida/WinLicense"] = struct{}{}
	case low == ".gopclntab" || low == ".go.buildinfo":
		set["Go"] = struct{}{}
	case low == ".aspack" || low == ".adata":
		set["ASPack"] = struct{}{}
	}
}

func detectPEContentRuntimeHints(data []byte, set map[string]struct{}, sawElectron, sawAsar *bool) {
	if bytes.Contains(data, []byte("UPX!")) {
		set["UPX"] = struct{}{}
	}
	if bytes.Contains(data, []byte("\xff Go buildinf:")) ||
		bytes.Contains(data, []byte("Go buildinfo")) ||
		bytes.Contains(data, []byte("go.buildid")) {
		set["Go"] = struct{}{}
	}
	if bytes.Contains(data, []byte("rustc/")) || bytes.Contains(data, []byte("rust_panic")) {
		set["Rust"] = struct{}{}
	}
	if bytes.Contains(data, []byte("MEI\x0c\x0b\x0a\x0b\x0e")) ||
		bytes.Contains(data, []byte("_MEIPASS")) ||
		bytes.Contains(data, []byte("PYZ-00.pyz")) ||
		bytes.Contains(data, []byte("pyi-windows-manifest-filename")) {
		set["PyInstaller"] = struct{}{}
	}
	if bytes.Contains(data, []byte("app.asar")) || bytes.Contains(data, []byte("a\x00p\x00p\x00.\x00a\x00s\x00a\x00r\x00")) {
		*sawAsar = true
	}
	if bytes.Contains(data, []byte("ELECTRON_RUN_AS_NODE")) ||
		bytes.Contains(data, []byte("Electron/")) ||
		bytes.Contains(bytes.ToLower(data), []byte("electron.exe")) {
		*sawElectron = true
	}
}

func scanPEStrings(data []byte, endpoints, apiPaths, headers map[string]struct{}) {
	// Extract printable ASCII chunks and scan for endpoints, API paths, and header hints.
	scanText := func(text string) {
		if len(endpoints) < maxPEEndpoints {
			for _, m := range peEndpointRe.FindAllString(text, 64) {
				cleaned := strings.TrimRight(m, `.,;:'")]}>`)
				if cleaned == "" || isXMLNamespaceNoise(cleaned) {
					continue
				}
				endpoints[cleaned] = struct{}{}
				if len(apiPaths) < maxPEAPIPaths {
					if u, uerr := url.Parse(cleaned); uerr == nil && len(u.Path) >= 4 {
						if peAPIPathRe.MatchString(" " + u.Path) {
							apiPaths[u.Path] = struct{}{}
						}
					}
				}
				if len(endpoints) >= maxPEEndpoints {
					break
				}
			}
		}
		if len(apiPaths) < maxPEAPIPaths {
			for _, sm := range peAPIPathRe.FindAllStringSubmatch(text, 64) {
				if len(sm) < 2 {
					continue
				}
				p := strings.TrimRight(sm[1], `.,;:'")]}>`)
				if len(p) >= 4 {
					apiPaths[p] = struct{}{}
					if len(apiPaths) >= maxPEAPIPaths {
						break
					}
				}
			}
		}
		if len(headers) < maxPEHeaderHints {
			for _, h := range peHeaderRe.FindAllString(text, 32) {
				headers[canonicalHeaderHint(h)] = struct{}{}
				if len(headers) >= maxPEHeaderHints {
					break
				}
			}
		}
	}

	// 1. ASCII printable runs (>= 5 chars).
	var asciiBuf strings.Builder
	start := -1
	flushASCII := func(end int) {
		if start >= 0 && end-start >= 5 {
			asciiBuf.Write(data[start:end])
			asciiBuf.WriteByte('\n')
		}
		start = -1
	}
	for i, b := range data {
		if b >= 0x20 && b <= 0x7e {
			if start < 0 {
				start = i
			}
		} else {
			flushASCII(i)
		}
	}
	flushASCII(len(data))
	if asciiBuf.Len() > 0 {
		scanText(asciiBuf.String())
	}

	// 2. UTF-16LE printable ASCII runs (common in Windows PE binaries).
	// Scan both even and odd alignments so unaligned UTF-16LE blobs are also captured,
	// skipping the final char+NUL of a preceding ASCII string.
	var u16Buf strings.Builder
	var units []uint16
	flushU16 := func() {
		if len(units) >= 6 {
			u16Buf.WriteString(string(utf16.Decode(units)))
			u16Buf.WriteByte('\n')
		}
		units = units[:0]
	}
	for offset := 0; offset < 2; offset++ {
		units = units[:0]
		for i := offset; i+1 < len(data); i += 2 {
			lo := data[i]
			hi := data[i+1]
			if hi == 0 && lo >= 0x20 && lo <= 0x7e {
				if len(units) == 0 && i > 0 && data[i-1] >= 0x20 && data[i-1] <= 0x7e {
					continue
				}
				units = append(units, uint16(lo))
			} else {
				flushU16()
			}
		}
		flushU16()
	}
	if u16Buf.Len() > 0 {
		scanText(u16Buf.String())
	}
}

func isXMLNamespaceNoise(u string) bool {
	low := strings.ToLower(u)
	return strings.HasPrefix(low, "http://schemas.microsoft.com/") ||
		strings.HasPrefix(low, "http://www.w3.org/") ||
		strings.HasPrefix(low, "https://www.w3.org/")
}

func canonicalHeaderHint(h string) string {
	parts := strings.Split(h, "-")
	for i, p := range parts {
		if p == "" {
			continue
		}
		low := strings.ToLower(p)
		switch low {
		case "api":
			parts[i] = "API"
		case "id":
			parts[i] = "ID"
		default:
			parts[i] = strings.ToUpper(low[:1]) + low[1:]
		}
	}
	return strings.Join(parts, "-")
}

func sortedMapKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedMapKeysLimit(m map[string]struct{}, limit int) []string {
	out := sortedMapKeys(m)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func buildPEStringsSample(endpoints, apiPaths, headers []string, limit int) []string {
	out := make([]string, 0, min(len(endpoints)+len(apiPaths)+len(headers), limit))
	seen := make(map[string]struct{})
	addSlice := func(items []string) {
		for _, s := range items {
			if len(out) >= limit {
				return
			}
			if _, ok := seen[s]; ok {
				continue
			}
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	addSlice(endpoints)
	addSlice(apiPaths)
	addSlice(headers)
	return out
}
