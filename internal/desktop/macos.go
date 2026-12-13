package desktop

import (
	"bytes"
	"context"
	"debug/macho"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/overkazaf/cap/internal/repro"
)

const (
	maxMacPlistBytes       = 4 << 20 // 4 MiB Info.plist cap
	maxMacPlistDepth       = 64
	macCodesignTimeout     = 3 * time.Second
	lcMacLoadDylib         = 0x0c
	lcMacLoadWeakDylib     = 0x80000018
	lcMacReexportDylib     = 0x8000001f
	lcMacLazyLoadDylib     = 0x20
	lcMacVersionMinMacOSX  = 0x24
	lcMacBuildVersion      = 0x32
	machoPlatformMacOS     = 1
	machoFlagPIEConsistent = 0x00200000
)

// macCodesignRunner executes codesign with args and returns combined output.
// Overridable in unit tests for deterministic cross-platform codesign parsing checks.
var macCodesignRunner = defaultMacCodesignRunner

func defaultMacCodesignRunner(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "codesign", args...)
	return cmd.CombinedOutput()
}

// AnalyzeMacApp inspects either a macOS .app bundle directory or a standalone
// thin / Universal Fat Mach-O binary using pure-Go parsers (repro.ParseBinaryPlist,
// XML plist fallback, and debug/macho), optionally enriching with codesign on darwin.
func AnalyzeMacApp(path string) (*MacAppReport, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("desktop: macOS app or Mach-O path is required")
	}

	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("desktop: stat macOS target: %w", err)
	}

	rep := &MacAppReport{
		BundlePath:          path,
		URLSchemes:          []string{},
		ATSExceptionDomains: []string{},
		Architectures:       []string{},
		Dylibs:              []string{},
		Frameworks:          []string{},
		Endpoints:           []string{},
		Warnings:            []string{},
		AnalyzedAt:          time.Now().UTC().Format(time.RFC3339),
	}

	var execPath string
	if st.IsDir() {
		rep.Kind = "app_bundle"
		var err error
		execPath, err = inspectMacAppBundleDir(path, rep)
		if err != nil {
			return nil, err
		}
	} else {
		if !st.Mode().IsRegular() {
			return nil, fmt.Errorf("desktop: %q is not a regular file or .app directory", path)
		}
		rep.Kind = "macho"
		rep.AppName = filepath.Base(path)
		execPath = path
	}

	if execPath != "" {
		rep.MainBinary = execPath
		if err := inspectMacMachOBinary(execPath, rep); err != nil {
			if st.IsDir() {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("Mach-O inspection failed: %v", err))
			} else {
				return nil, err
			}
		} else {
			rep.Endpoints = scanMacBinaryEndpoints(execPath)
		}
	} else if st.IsDir() {
		rep.Warnings = append(rep.Warnings, "no Mach-O executable found inside .app bundle")
	}

	// Check Electron via dylibs if not already detected from bundle structure.
	if !rep.IsElectron {
		for _, dl := range rep.Dylibs {
			if strings.Contains(strings.ToLower(dl), "electron framework") {
				rep.IsElectron = true
				break
			}
		}
	}

	// Optional darwin-only codesign enrichment (graceful fallback on failure/non-darwin).
	if runtime.GOOS == "darwin" {
		if cs := probeMacCodeSign(context.Background(), path); cs != nil {
			rep.CodeSign = cs
			if len(cs.Entitlements) > 0 {
				rep.Entitlements = cs.Entitlements
			}
			if cs.HardenedRuntime {
				rep.Mitigations.HardenedRuntime = true
			}
		}
	}

	rep.Mitigations.HardeningScore = computeMacHardeningScore(rep.Mitigations)
	return rep, nil
}

func inspectMacAppBundleDir(appDir string, rep *MacAppReport) (string, error) {
	baseName := strings.TrimSuffix(filepath.Base(filepath.Clean(appDir)), ".app")
	rep.AppName = baseName

	// 1. Locate and parse Contents/Info.plist (fallback root Info.plist).
	plistPath := filepath.Join(appDir, "Contents", "Info.plist")
	if _, err := os.Stat(plistPath); err != nil {
		alt := filepath.Join(appDir, "Info.plist")
		if _, err2 := os.Stat(alt); err2 == nil {
			plistPath = alt
		} else {
			plistPath = ""
		}
	}

	var execName string
	if plistPath != "" {
		plistBytes, err := readFileBounded(plistPath, maxMacPlistBytes)
		if err != nil {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("read Info.plist failed: %v", err))
		} else {
			dict, perr := parseMacPlistDict(plistBytes)
			if perr != nil {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("parse Info.plist failed: %v", perr))
			} else {
				execName = applyMacInfoPlist(dict, rep)
			}
		}
	} else {
		rep.Warnings = append(rep.Warnings, "Contents/Info.plist not found in .app bundle")
	}

	// 2. Scan Contents/Frameworks for embedded frameworks & Electron Framework.
	fwSet := make(map[string]struct{})
	fwDir := filepath.Join(appDir, "Contents", "Frameworks")
	if entries, err := os.ReadDir(fwDir); err == nil {
		for _, e := range entries {
			name := e.Name()
			if strings.HasSuffix(name, ".framework") {
				fwStem := strings.TrimSuffix(name, ".framework")
				fwSet[fwStem] = struct{}{}
				if strings.EqualFold(name, "Electron Framework.framework") {
					rep.IsElectron = true
				}
			}
		}
	}
	rep.Frameworks = sortedMapKeys(fwSet)

	// 3. Check Contents/Resources/app.asar for Electron packaging.
	asarCandidate := filepath.Join(appDir, "Contents", "Resources", "app.asar")
	if st, err := os.Stat(asarCandidate); err == nil && st.Mode().IsRegular() {
		rep.IsElectron = true
		rep.ASARPath = asarCandidate
	}

	// 4. Resolve main Mach-O executable in Contents/MacOS/.
	macosDir := filepath.Join(appDir, "Contents", "MacOS")
	if execName != "" {
		if strings.ContainsAny(execName, `/\`) || strings.Contains(execName, "..") {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("ignoring unsafe CFBundleExecutable %q", execName))
			execName = ""
		} else {
			cand := filepath.Join(macosDir, execName)
			if st, err := os.Stat(cand); err == nil && st.Mode().IsRegular() {
				return cand, nil
			}
		}
	}

	// Fallback: locate the first Mach-O regular file inside Contents/MacOS/.
	if entries, err := os.ReadDir(macosDir); err == nil {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if !e.IsDir() {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			cand := filepath.Join(macosDir, name)
			if isMachOFile(cand) {
				return cand, nil
			}
		}
	}

	return "", nil
}

func applyMacInfoPlist(dict map[string]any, rep *MacAppReport) string {
	if bid := macPlistString(dict["CFBundleIdentifier"]); bid != "" {
		rep.BundleID = bid
	}
	switch {
	case macPlistString(dict["CFBundleDisplayName"]) != "":
		rep.AppName = macPlistString(dict["CFBundleDisplayName"])
	case macPlistString(dict["CFBundleName"]) != "":
		rep.AppName = macPlistString(dict["CFBundleName"])
	case macPlistString(dict["CFBundleExecutable"]) != "":
		rep.AppName = macPlistString(dict["CFBundleExecutable"])
	}
	if v := macPlistString(dict["CFBundleVersion"]); v != "" {
		rep.Version = v
	}
	if sv := macPlistString(dict["CFBundleShortVersionString"]); sv != "" {
		rep.ShortVersion = sv
	}
	if minOS := macPlistString(dict["LSMinimumSystemVersion"]); minOS != "" {
		rep.MinMacOS = minOS
	} else if minOS := macPlistString(dict["MinimumOSVersion"]); minOS != "" {
		rep.MinMacOS = minOS
	}

	// CFBundleURLTypes -> []dict -> CFBundleURLSchemes
	if urlTypes, ok := dict["CFBundleURLTypes"].([]any); ok {
		schemeSet := make(map[string]struct{})
		for _, item := range urlTypes {
			if d, ok := item.(map[string]any); ok {
				if schemes, ok := d["CFBundleURLSchemes"].([]any); ok {
					for _, s := range schemes {
						if str := strings.TrimSpace(macPlistString(s)); str != "" {
							schemeSet[str] = struct{}{}
						}
					}
				}
			}
		}
		rep.URLSchemes = sortedMapKeys(schemeSet)
	}

	// NSAppTransportSecurity
	if ats, ok := dict["NSAppTransportSecurity"].(map[string]any); ok {
		if allow, ok := ats["NSAllowsArbitraryLoads"].(bool); ok {
			rep.ATSAllowsArbitraryLoads = allow
		}
		if domains, ok := ats["NSExceptionDomains"].(map[string]any); ok {
			dSet := make(map[string]struct{}, len(domains))
			for dom := range domains {
				if trimmed := strings.TrimSpace(dom); trimmed != "" {
					dSet[trimmed] = struct{}{}
				}
			}
			rep.ATSExceptionDomains = sortedMapKeys(dSet)
		}
	}

	return strings.TrimSpace(macPlistString(dict["CFBundleExecutable"]))
}

func inspectMacMachOBinary(execPath string, rep *MacAppReport) error {
	var slices []*macho.File
	var closers []io.Closer
	defer func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}()

	if fat, err := macho.OpenFat(execPath); err == nil {
		closers = append(closers, fat)
		rep.IsUniversal = true
		if rep.Kind == "macho" {
			rep.Kind = "fat_macho"
		}
		for _, a := range fat.Arches {
			if a.File != nil {
				slices = append(slices, a.File)
			}
		}
	} else {
		mf, merr := macho.Open(execPath)
		if merr != nil {
			return fmt.Errorf("desktop: open Mach-O %q: %w", execPath, merr)
		}
		closers = append(closers, mf)
		slices = append(slices, mf)
	}

	if len(slices) == 0 {
		return errors.New("desktop: Mach-O contains zero architecture slices")
	}

	archSet := make(map[string]struct{})
	dylibSet := make(map[string]struct{})
	fwSet := make(map[string]struct{})
	for _, fw := range rep.Frameworks {
		fwSet[fw] = struct{}{}
	}

	allPIE := true
	anyARC := false
	anyCanary := false
	anyRestrict := false

	for _, mf := range slices {
		archSet[macArchName(mf.Cpu, mf.SubCpu)] = struct{}{}

		if (mf.Flags & machoFlagPIEConsistent) == 0 {
			allPIE = false
		}

		// Check __RESTRICT segment or section.
		for _, ld := range mf.Loads {
			if seg, ok := ld.(*macho.Segment); ok && seg.Name == "__RESTRICT" {
				anyRestrict = true
			}
		}
		for _, sec := range mf.Sections {
			if sec.Seg == "__RESTRICT" {
				anyRestrict = true
			}
		}

		// Extract linked dylibs (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB)
		// and fallback min macOS version from LC_VERSION_MIN_MACOSX / LC_BUILD_VERSION.
		bo := mf.ByteOrder
		for _, ld := range mf.Loads {
			raw := ld.Raw()
			if len(raw) < 8 {
				continue
			}
			cmd := bo.Uint32(raw[0:4])
			switch cmd {
			case lcMacLoadDylib, lcMacLoadWeakDylib, lcMacReexportDylib, lcMacLazyLoadDylib:
				if len(raw) >= 12 {
					nameOff := int(bo.Uint32(raw[8:12]))
					if nameOff >= 12 && nameOff < len(raw) {
						dl := extractNullTermASCII(raw[nameOff:])
						if dl != "" {
							dylibSet[dl] = struct{}{}
							if fw := extractMacFrameworkStem(dl); fw != "" {
								fwSet[fw] = struct{}{}
							}
						}
					}
				}
			case lcMacVersionMinMacOSX:
				if rep.MinMacOS == "" && len(raw) >= 12 {
					rep.MinMacOS = decodeMacVersionUint32(bo.Uint32(raw[8:12]))
				}
			case lcMacBuildVersion:
				if rep.MinMacOS == "" && len(raw) >= 16 && bo.Uint32(raw[8:12]) == machoPlatformMacOS {
					rep.MinMacOS = decodeMacVersionUint32(bo.Uint32(raw[12:16]))
				}
			}
		}

		if libs, err := mf.ImportedLibraries(); err == nil {
			for _, dl := range libs {
				dl = strings.TrimSpace(dl)
				if dl == "" {
					continue
				}
				dylibSet[dl] = struct{}{}
				if fw := extractMacFrameworkStem(dl); fw != "" {
					fwSet[fw] = struct{}{}
				}
			}
		}

		checkSym := func(sym string) {
			switch sym {
			case "_objc_release", "objc_release", "_objc_retain", "objc_retain",
				"_objc_autoreleaseReturnValue", "_objc_storeStrong":
				anyARC = true
			case "___stack_chk_fail", "__stack_chk_fail", "___stack_chk_guard", "__stack_chk_guard":
				anyCanary = true
			}
		}

		if imps, err := mf.ImportedSymbols(); err == nil {
			for _, sym := range imps {
				checkSym(sym)
			}
		}
		if mf.Symtab != nil {
			for _, sym := range mf.Symtab.Syms {
				if (sym.Type & 0xe0) != 0 {
					continue
				}
				checkSym(sym.Name)
			}
		}
	}

	rep.Architectures = sortedMapKeys(archSet)
	rep.Dylibs = sortedMapKeys(dylibSet)
	rep.Frameworks = sortedMapKeys(fwSet)
	rep.Mitigations.PIE = allPIE
	rep.Mitigations.ARC = anyARC
	rep.Mitigations.StackCanary = anyCanary
	rep.Mitigations.RestrictSegment = anyRestrict
	return nil
}

func computeMacHardeningScore(m MacMitigations) int {
	score := 0
	if m.PIE {
		score += 25
	}
	if m.ARC {
		score += 20
	}
	if m.StackCanary {
		score += 20
	}
	if m.RestrictSegment {
		score += 15
	}
	if m.HardenedRuntime {
		score += 20
	}
	if score > 100 {
		score = 100
	}
	return score
}

func probeMacCodeSign(parent context.Context, targetPath string) *MacCodeSignInfo {
	if parent == nil {
		parent = context.Background()
	}
	resolvedTarget := strings.TrimSpace(targetPath)
	if absPath, err := filepath.Abs(resolvedTarget); err == nil && absPath != "" {
		resolvedTarget = absPath
	}
	ctx1, cancel1 := context.WithTimeout(parent, macCodesignTimeout)
	defer cancel1()

	out, err := macCodesignRunner(ctx1, "-dv", "--verbose=2", "--", resolvedTarget)
	raw := strings.TrimSpace(string(out))
	if raw == "" && err != nil {
		return nil
	}

	cs := parseCodesignOutput(raw)
	if cs == nil {
		return nil
	}
	if !cs.Signed {
		return cs
	}

	ctx2, cancel2 := context.WithTimeout(parent, macCodesignTimeout)
	defer cancel2()
	entOut, _ := macCodesignRunner(ctx2, "-d", "--entitlements", ":-", "--", resolvedTarget)
	if entDict := parseCodesignEntitlements(entOut); len(entDict) > 0 {
		cs.Entitlements = entDict
	}
	return cs
}

func parseCodesignOutput(raw string) *MacCodeSignInfo {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	low := strings.ToLower(raw)
	if strings.Contains(low, "code object is not signed at all") {
		return &MacCodeSignInfo{
			Signed:      false,
			Authorities: []string{},
			RawSummary:  "not signed",
		}
	}

	cs := &MacCodeSignInfo{
		Signed:      true,
		Authorities: []string{},
	}
	var summaryLines []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "CodeDirectory") {
			if idx := strings.Index(line, "flags="); idx >= 0 {
				flagsPart := line[idx+len("flags="):]
				if sp := strings.IndexByte(flagsPart, ' '); sp >= 0 {
					flagsPart = flagsPart[:sp]
				}
				cs.Flags = flagsPart
				lowFlags := strings.ToLower(flagsPart)
				if strings.Contains(lowFlags, "runtime") {
					cs.HardenedRuntime = true
				}
				if strings.Contains(lowFlags, "adhoc") {
					cs.AdHoc = true
				}
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "Identifier":
			cs.Identifier = v
			summaryLines = append(summaryLines, line)
		case "TeamIdentifier":
			if !strings.EqualFold(v, "not set") {
				cs.TeamID = v
			}
			summaryLines = append(summaryLines, line)
		case "Authority":
			if v != "" {
				if cs.Authority == "" {
					cs.Authority = v
				}
				cs.Authorities = append(cs.Authorities, v)
				summaryLines = append(summaryLines, line)
			}
		case "Signature":
			if strings.EqualFold(v, "adhoc") {
				cs.AdHoc = true
			}
			summaryLines = append(summaryLines, line)
		}
	}

	if cs.Identifier == "" && len(cs.Authorities) == 0 && cs.Flags == "" && !cs.AdHoc {
		return nil
	}
	if len(summaryLines) > 0 {
		cs.RawSummary = strings.Join(summaryLines, "; ")
	}
	return cs
}

func parseCodesignEntitlements(raw []byte) map[string]any {
	start := bytes.Index(raw, []byte("<plist"))
	if start < 0 {
		return nil
	}
	endTag := []byte("</plist>")
	relEnd := bytes.Index(raw[start:], endTag)
	if relEnd < 0 {
		return nil
	}
	xmlSlice := raw[start : start+relEnd+len(endTag)]
	dict, err := parseMacXMLPlist(xmlSlice)
	if err != nil {
		return nil
	}
	return dict
}

// --- Plist (bplist00 via repro.ParseBinaryPlist + XML fallback) --------------

func parseMacPlistDict(data []byte) (map[string]any, error) {
	if bytes.HasPrefix(data, []byte("bplist")) {
		return repro.ParseBinaryPlist(data)
	}
	return parseMacXMLPlist(data)
}

func parseMacXMLPlist(data []byte) (map[string]any, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "dict" {
			return parseMacXMLDict(dec, 1)
		}
	}
}

func parseMacXMLDict(dec *xml.Decoder, depth int) (map[string]any, error) {
	if depth > maxMacPlistDepth {
		return nil, fmt.Errorf("desktop: XML plist nesting depth exceeds %d", maxMacPlistDepth)
	}
	out := make(map[string]any)
	var key string
	for {
		tok, err := dec.Token()
		if err != nil {
			return out, err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local == "dict" {
				return out, nil
			}
		case xml.StartElement:
			if t.Name.Local == "key" {
				var k string
				if err := dec.DecodeElement(&k, &t); err != nil {
					return out, err
				}
				key = strings.TrimSpace(k)
			} else {
				val, err := parseMacXMLVal(dec, t, depth+1)
				if err != nil {
					return out, err
				}
				if key != "" {
					out[key] = val
					key = ""
				}
			}
		}
	}
}

func parseMacXMLArray(dec *xml.Decoder, depth int) ([]any, error) {
	if depth > maxMacPlistDepth {
		return nil, fmt.Errorf("desktop: XML plist nesting depth exceeds %d", maxMacPlistDepth)
	}
	var out []any
	for {
		tok, err := dec.Token()
		if err != nil {
			return out, err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local == "array" {
				return out, nil
			}
		case xml.StartElement:
			val, err := parseMacXMLVal(dec, t, depth+1)
			if err != nil {
				return out, err
			}
			out = append(out, val)
		}
	}
}

func parseMacXMLVal(dec *xml.Decoder, start xml.StartElement, depth int) (any, error) {
	if depth > maxMacPlistDepth {
		return nil, fmt.Errorf("desktop: XML plist nesting depth exceeds %d", maxMacPlistDepth)
	}
	switch start.Name.Local {
	case "dict":
		return parseMacXMLDict(dec, depth)
	case "array":
		return parseMacXMLArray(dec, depth)
	case "true":
		_ = dec.Skip()
		return true, nil
	case "false":
		_ = dec.Skip()
		return false, nil
	case "string", "integer", "real", "date", "data":
		var s string
		if err := dec.DecodeElement(&s, &start); err != nil {
			return "", err
		}
		return strings.TrimSpace(s), nil
	default:
		_ = dec.Skip()
		return nil, nil
	}
}

func macPlistString(v any) string {
	switch val := v.(type) {
	case string:
		return strings.TrimSpace(val)
	case int64:
		return fmt.Sprintf("%d", val)
	case uint64:
		return fmt.Sprintf("%d", val)
	case float64:
		return fmt.Sprintf("%g", val)
	default:
		return ""
	}
}

// --- Mach-O & File Helpers ---------------------------------------------------

func readFileBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file %q exceeds %d byte cap", filepath.Base(path), limit)
	}
	return data, nil
}

func isMachOFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var head [4]byte
	if _, err := io.ReadFull(f, head[:]); err != nil {
		return false
	}
	be := binary.BigEndian.Uint32(head[:])
	le := binary.LittleEndian.Uint32(head[:])
	switch be {
	case macho.Magic32, macho.Magic64, macho.MagicFat:
		return true
	}
	switch le {
	case macho.Magic32, macho.Magic64, macho.MagicFat:
		return true
	}
	return false
}

func macArchName(cpu macho.Cpu, sub uint32) string {
	switch cpu {
	case macho.CpuArm64:
		if (sub & 0xff) == 2 {
			return "arm64e"
		}
		return "arm64"
	case macho.CpuArm:
		return "arm"
	case macho.CpuAmd64:
		return "x86_64"
	case macho.Cpu386:
		return "i386"
	default:
		return strings.ToLower(cpu.String())
	}
}

func decodeMacVersionUint32(v uint32) string {
	major := (v >> 16) & 0xffff
	minor := (v >> 8) & 0xff
	patch := v & 0xff
	if patch == 0 {
		return fmt.Sprintf("%d.%d", major, minor)
	}
	return fmt.Sprintf("%d.%d.%d", major, minor, patch)
}

func extractNullTermASCII(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		b = b[:idx]
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return ""
		}
	}
	return s
}

func extractMacFrameworkStem(libPath string) string {
	idx := strings.Index(libPath, ".framework/")
	if idx < 0 {
		return ""
	}
	prefix := libPath[:idx]
	if slash := strings.LastIndexByte(prefix, '/'); slash >= 0 {
		return prefix[slash+1:]
	}
	return prefix
}

func scanMacBinaryEndpoints(execPath string) []string {
	const maxScanBytes = 8 << 20
	f, err := os.Open(execPath)
	if err != nil {
		return []string{}
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, maxScanBytes))
	if err != nil || len(buf) == 0 {
		return []string{}
	}
	endpoints := make(map[string]struct{})
	apiPaths := make(map[string]struct{})
	headers := make(map[string]struct{})
	scanPEStrings(buf, endpoints, apiPaths, headers)
	return sortedMapKeysLimit(endpoints, 100)
}
