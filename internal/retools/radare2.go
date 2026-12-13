package retools

import (
	"bytes"
	"context"
	"debug/elf"
	"debug/macho"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultR2AnalyzeTimeout   = 45 * time.Second
	defaultR2CmdTimeout       = 20 * time.Second
	maxPureGoSectionBytes     = 4 * 1024 * 1024 // 4 MiB per section
	maxExtractedStrings       = 1500
	maxExtractedFunctions     = 5000
	minPrintableStringLen     = 4
	maxPTDynamicEntries       = 4096
	maxPTDynamicSymbols       = 4096
	maxPTDynamicStrtabBytes   = 2 * 1024 * 1024 // 2 MiB cap for DT_STRTAB
	maxPTDynamicNeededEntries = 256
	maxPTDynamicGnuBuckets    = 65536
	maxPTLoadRecoveredStrings = 120
	minPTLoadStringLen        = 6
	maxPTLoadTotalScanBytes   = 8 * 1024 * 1024 // 8 MiB cap across PT_LOAD segments
)

var (
	safeFuncTargetRe = regexp.MustCompile(`^[a-zA-Z0-9_.$:@+-]{1,256}$`)
	elfDF1Now        = uint64(0x00000001) // DF_1_NOW (Full RELRO with PT_GNU_RELRO)
	elfDF1Pie        = uint64(0x08000000) // DF_1_PIE
)

// AnalyzeBinary performs static analysis on a native binary using radare2
// (`r2 -q -e scr.color=0 -c "aaa;ij;aflj;iEj;iij;izzj" <bin>`) when available,
// and gracefully falls back to pure-Go ELF (`debug/elf`), Mach-O (`debug/macho`),
// or Windows PE (`debug/pe`) inspection when radare2 is not installed or fails.
func AnalyzeBinary(ctx context.Context, binaryPath, r2Path string) (*BinaryAnalysis, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	binaryPath = strings.TrimSpace(binaryPath)
	if binaryPath == "" {
		return nil, fmt.Errorf("binary path is required")
	}
	fi, err := os.Stat(binaryPath)
	if err != nil {
		return nil, fmt.Errorf("stat binary %s: %w", binaryPath, err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("binary path is a directory: %s", binaryPath)
	}
	if abs, err := filepath.Abs(binaryPath); err == nil {
		binaryPath = abs
	}

	started := time.Now()
	resolvedR2 := resolveR2Binary(r2Path)
	if resolvedR2 != "" {
		res, r2Err := analyzeBinaryWithR2(ctx, binaryPath, fi.Size(), resolvedR2)
		if r2Err == nil {
			supplementR2WithPureGoELF(binaryPath, fi.Size(), res)
			res.ElapsedMs = time.Since(started).Milliseconds()
			return res, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Fallback to pure-Go inspection if r2 failed on a readable binary.
		fb, fbErr := analyzeBinaryPureGo(binaryPath, fi.Size())
		if fbErr == nil {
			fb.Warnings = append(fb.Warnings, fmt.Sprintf("radare2 failed (%v); fell back to %s", r2Err, fb.Engine))
			fb.ElapsedMs = time.Since(started).Milliseconds()
			return fb, nil
		}
		return nil, fmt.Errorf("radare2 analysis failed (%v) and pure-Go fallback failed (%v)", r2Err, fbErr)
	}

	fb, err := analyzeBinaryPureGo(binaryPath, fi.Size())
	if err != nil {
		return nil, err
	}
	fb.Warnings = append(fb.Warnings, "radare2 (r2) not found; using pure-Go static binary inspection")
	fb.ElapsedMs = time.Since(started).Milliseconds()
	return fb, nil
}

// InspectFunction retrieves disassembly (pdfj with pdj fallback), pseudo-C
// (pdg with pdc fallback), and cross-references (axtj/axfj) for a single
// function name or hex address. Falls back gracefully to pure-Go ELF, Mach-O,
// or PE symbol inspection when radare2 is unavailable.
func InspectFunction(ctx context.Context, binaryPath, funcNameOrAddr, r2Path string) (*FunctionDetail, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	binaryPath = strings.TrimSpace(binaryPath)
	if binaryPath == "" {
		return nil, fmt.Errorf("binary path is required")
	}
	if fi, err := os.Stat(binaryPath); err != nil || fi.IsDir() {
		return nil, fmt.Errorf("binary file not accessible: %s", binaryPath)
	}
	if abs, err := filepath.Abs(binaryPath); err == nil {
		binaryPath = abs
	}

	target := strings.TrimSpace(funcNameOrAddr)
	if target == "" {
		return nil, fmt.Errorf("function name or address is required")
	}
	if !safeFuncTargetRe.MatchString(target) {
		return nil, fmt.Errorf("invalid function target %q: contains unsafe characters", target)
	}

	resolvedR2 := resolveR2Binary(r2Path)
	if resolvedR2 == "" {
		return inspectFunctionPureGo(binaryPath, target)
	}

	runCtx, cancel := withDefaultTimeout(ctx, defaultR2CmdTimeout)
	defer cancel()

	// Single r2 invocation using section delimiters for fast, reliable parsing.
	// Enable cfg.sandbox=true inside -c (after r2 opens binaryPath read-only)
	// because passing -e cfg.sandbox=true on the CLI prevents r2 5.8+ from opening the target file.
	r2Cmd := strings.Join([]string{
		"e cfg.sandbox=true",
		fmt.Sprintf("s %s", target),
		"af",
		"?e __CAP_PDFJ__",
		"pdfj",
		"?e __CAP_PDJ__",
		"pdj 48",
		"?e __CAP_AXTJ__",
		"axtj",
		"?e __CAP_AXFJ__",
		"axfj",
		"?e __CAP_PDG__",
		"pdg",
		"?e __CAP_PDC__",
		"pdc",
	}, "; ")

	cmd := exec.CommandContext(runCtx, resolvedR2,
		"-q",
		"-e", "scr.color=0",
		"-c", r2Cmd,
		binaryPath,
	)
	configureProcGroup(cmd)
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if fb, fbErr := inspectFunctionPureGo(binaryPath, target); fbErr == nil {
			fb.Warnings = append(fb.Warnings, fmt.Sprintf("radare2 inspect failed (%v); returned pure-Go symbol info", err))
			return fb, nil
		}
		return nil, fmt.Errorf("radare2 inspect %s: %w", target, err)
	}

	return parseInspectFunctionOutput(target, string(out)), nil
}

// allowedR2ReadOnlyCmds is an explicit allowlist of safe read-only radare2
// analysis, print, seek, search, flag-list, and query commands.
var allowedR2ReadOnlyCmds = map[string]bool{
	// Analysis & cross-references (in-memory only)
	"aa": true, "aaa": true, "aaaa": true,
	"af": true, "afl": true, "aflj": true, "afll": true,
	"afi": true, "afij": true, "afb": true, "afbj": true,
	"afv": true, "afvj": true, "afc": true, "afcj": true,
	"ax": true, "axj": true, "axt": true, "axtj": true, "axf": true, "axfj": true,
	"agj": true, "agfj": true, "agcj": true,
	"ao": true, "aoj": true, "ab": true, "abj": true,

	// Print / disassembly / decompilation
	"pd": true, "pdj": true, "pdf": true, "pdfj": true,
	"pdi": true, "pda": true, "pdc": true, "pdg": true, "pdgj": true,
	"pdr": true, "pdrj": true,
	"px": true, "pxj": true, "pxw": true, "pxq": true, "pxb": true, "pxr": true,
	"ps": true, "psj": true, "psz": true, "psw": true,
	"p8": true, "pc": true, "pi": true, "pij": true, "pif": true,
	"pr": true, "pt": true, "pm": true, "ph": true,

	// Seek
	"s": true, "s+": true, "s-": true, "sf": true, "sr": true, "sp": true, "sn": true, "s.": true, "sj": true,

	// Read-only flag listing
	"f": true, "fj": true, "fl": true, "fs": true, "fsj": true, "fd": true, "fdj": true,

	// Hex dump
	"x": true, "xj": true, "xw": true, "xq": true,

	// Read-only search
	"/": true, "/j": true, "/x": true, "/xj": true, "/c": true, "/cj": true,
	"/i": true, "/ij": true, "/r": true, "/s": true, "/z": true, "/w": true,

	// Read-only eval / echo
	"?": true, "?j": true, "?v": true, "?e": true, "?p": true, "?s": true,

	// Read-only config query (mutations blocked by '=' rejection) & quit
	"e": true, "q": true,
}

func isAllowedReadOnlyR2Cmd(cmd string) bool {
	if allowedR2ReadOnlyCmds[cmd] {
		return true
	}
	// Binary info family (`i`, `ij`, `iEj`, `iij`, `izzj`, `iS`, `isj`, ...):
	// strictly read-only rabin2 info queries.
	if strings.HasPrefix(cmd, "i") {
		for i := 1; i < len(cmd); i++ {
			c := cmd[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
				return false
			}
		}
		return true
	}
	return false
}

// ValidateR2Command enforces strict read-only safety on an r2 command string.
// It blocks shell/pipe/redirection/quoting/alias/env metacharacters, repeat
// prefixes, dot-interpret scripts, config mutations, plugin loads, debugger
// commands, and file/write operations via an explicit read-only allowlist.
func ValidateR2Command(r2Cmd string) error {
	trimmed := strings.TrimSpace(r2Cmd)
	if trimmed == "" {
		return fmt.Errorf("r2 command is required")
	}
	for _, r := range trimmed {
		if (r < 0x20 && r != ' ' && r != '\t') || r == 0x7f {
			return fmt.Errorf("r2 command must be a single line without control characters")
		}
	}
	for _, forbidden := range []string{"!", "`", "|", ">", "<", "\"", "'", "&", "$", "%", "\\", "(", ")", "{", "}", "=", "#", "@@", "@F:", "@f:", "@c:", "@k:"} {
		if strings.Contains(trimmed, forbidden) {
			return fmt.Errorf("unsafe r2 command rejected: contains forbidden token %q", forbidden)
		}
	}

	segments := strings.Split(trimmed, ";")
	validCount := 0
	for _, seg := range segments {
		s := strings.TrimSpace(seg)
		if s == "" {
			continue
		}
		if s[0] >= '0' && s[0] <= '9' {
			return fmt.Errorf("unsafe r2 repeat prefix rejected: %q", s)
		}
		if s[0] == '.' {
			return fmt.Errorf("unsafe r2 interpret command rejected: %q", s)
		}

		fields := strings.Fields(s)
		if len(fields) == 0 {
			continue
		}
		head := fields[0]
		// Strip inline `@addr` seek or `~filter` suffix attached to the command token.
		baseCmd := head
		if idx := strings.IndexAny(baseCmd, "@~"); idx >= 0 {
			baseCmd = baseCmd[:idx]
		}
		if baseCmd == "" || !isAllowedReadOnlyR2Cmd(baseCmd) {
			return fmt.Errorf("unsafe or non-read-only r2 command rejected: %q", head)
		}
		validCount++
	}
	if validCount == 0 {
		return fmt.Errorf("r2 command is required")
	}
	return nil
}

// RunR2Command runs a sanitized read-only radare2 command against binaryPath
// with `cfg.sandbox=true` enabled as defense-in-depth.
func RunR2Command(ctx context.Context, binaryPath, r2Cmd, r2Path string) (*R2CommandResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := ValidateR2Command(r2Cmd); err != nil {
		return nil, err
	}

	binaryPath = strings.TrimSpace(binaryPath)
	if binaryPath == "" {
		return nil, fmt.Errorf("binary path is required")
	}
	if fi, err := os.Stat(binaryPath); err != nil || fi.IsDir() {
		return nil, fmt.Errorf("binary file not accessible: %s", binaryPath)
	}
	if abs, err := filepath.Abs(binaryPath); err == nil {
		binaryPath = abs
	}

	resolvedR2 := resolveR2Binary(r2Path)
	if resolvedR2 == "" {
		return nil, fmt.Errorf("radare2 (r2) binary not found")
	}

	runCtx, cancel := withDefaultTimeout(ctx, defaultR2CmdTimeout)
	defer cancel()

	started := time.Now()
	// Enable cfg.sandbox=true in its own preceding -c argument so r2 opens
	// binaryPath read-only first, then latches sandbox mode before parsing r2Cmd.
	cmd := exec.CommandContext(runCtx, resolvedR2,
		"-q",
		"-e", "scr.color=0",
		"-c", "e cfg.sandbox=true",
		"-c", strings.TrimSpace(r2Cmd),
		binaryPath,
	)
	configureProcGroup(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("r2 command failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	return &R2CommandResult{
		BinaryPath: binaryPath,
		Command:    strings.TrimSpace(r2Cmd),
		Output:     strings.TrimRight(string(out), "\r\n"),
		ElapsedMs:  time.Since(started).Milliseconds(),
	}, nil
}

func resolveR2Binary(preferred string) string {
	return resolveR2Path(preferred)
}

func resolveR2Path(preferred string) string {
	preferred = strings.TrimSpace(preferred)
	cands := buildR2Candidates(preferred)
	for _, c := range cands {
		if isExecutableFile(c) {
			return c
		}
	}
	return ""
}

func withDefaultTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

func analyzeBinaryWithR2(ctx context.Context, binaryPath string, fileSize int64, r2Bin string) (*BinaryAnalysis, error) {
	runCtx, cancel := withDefaultTimeout(ctx, defaultR2AnalyzeTimeout)
	defer cancel()

	// Use deep analysis (`aaa` + `aflj` + `izzj`) for typical native libraries
	// (<= 8 MiB). For very large binaries (> 8 MiB, e.g. multi-MB Go/Flutter
	// executables), query symbol table (`isj`) + data strings (`izj`) directly
	// to avoid multi-minute whole-binary disassembly timeouts.
	parts := []string{"e cfg.sandbox=true"}
	if fileSize <= 8*1024*1024 {
		parts = append(parts,
			"aaa",
			"?e __CAP_IJ__", "ij",
			"?e __CAP_AFLJ__", "aflj",
			"?e __CAP_IEJ__", "iEj",
			"?e __CAP_IIJ__", "iij",
			"?e __CAP_IZZJ__", "izzj",
		)
	} else {
		parts = append(parts,
			"?e __CAP_IJ__", "ij",
			"?e __CAP_AFLJ__", "isj",
			"?e __CAP_IEJ__", "iEj",
			"?e __CAP_IIJ__", "iij",
			"?e __CAP_IZZJ__", "izj",
		)
	}
	r2Cmd := strings.Join(parts, "; ")

	cmd := exec.CommandContext(runCtx, r2Bin,
		"-q",
		"-e", "scr.color=0",
		"-c", r2Cmd,
		binaryPath,
	)
	configureProcGroup(cmd)

	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("run r2: %w", err)
	}
	return parseR2AnalyzeOutput(binaryPath, fileSize, out)
}

// supplementR2WithPureGoELF enriches a radare2 analysis result with dynamic
// exports and imports recovered by our pure-Go PT_DYNAMIC ELF parser when r2
// returns empty symbol tables on section-header-stripped/tampered ELFs (such
// as Alibaba SecurityGuard libsgmainso).
func supplementR2WithPureGoELF(binaryPath string, fileSize int64, res *BinaryAnalysis) {
	if res == nil || (len(res.Exports) > 0 || len(res.Imports) > 0) {
		return
	}
	f, err := os.Open(binaryPath)
	if err != nil {
		return
	}
	var magic [4]byte
	_, readErr := io.ReadFull(f, magic[:])
	_ = f.Close()
	if readErr != nil || magic[0] != 0x7f || magic[1] != 'E' || magic[2] != 'L' || magic[3] != 'F' {
		return
	}

	fb, fbErr := analyzeBinaryPureGo(binaryPath, fileSize)
	if fbErr != nil || fb == nil {
		return
	}
	if len(fb.Exports) == 0 && len(fb.Imports) == 0 {
		return
	}

	res.Exports = fb.Exports
	res.Imports = fb.Imports
	if len(res.Functions) == 0 && len(fb.Functions) > 0 {
		res.Functions = fb.Functions
	}
	if len(res.Strings) == 0 && len(fb.Strings) > 0 {
		res.Strings = fb.Strings
	}
	if res.Bits == 16 && fb.Bits == 32 && res.Arch == "arm" {
		res.Bits = 32
	}
	res.Warnings = append(res.Warnings, "radare2 returned no exports/imports (section headers missing/tampered); supplemented dynamic symbols via pure-Go PT_DYNAMIC recovery")
}

// parseR2AnalyzeOutput parses the marked sections (or legacy sequential JSON
// documents) produced by radare2's `aaa;ij;aflj;iEj;iij;izzj` pipeline.
func parseR2AnalyzeOutput(binaryPath string, fileSize int64, raw []byte) (*BinaryAnalysis, error) {
	analysis := &BinaryAnalysis{
		FilePath:    binaryPath,
		FileName:    filepath.Base(binaryPath),
		FileSize:    fileSize,
		Mitigations: SecurityMitigations{RELRO: RELROUnknown},
		Functions:   []BinaryFunction{},
		Exports:     []BinarySymbol{},
		Imports:     []BinarySymbol{},
		Strings:     []BinaryString{},
		XRefs:       []BinaryXRef{},
		Engine:      EngineRadare2,
		AnalyzedAt:  nowRFC3339(),
	}

	rawStr := string(raw)
	if strings.Contains(rawStr, "__CAP_IJ__") {
		sections := splitMarkedSections(rawStr, []string{
			"__CAP_IJ__",
			"__CAP_AFLJ__",
			"__CAP_IEJ__",
			"__CAP_IIJ__",
			"__CAP_IZZJ__",
		})
		parsedAny := false
		if docs := decodeR2JSONSequence([]byte(sections["__CAP_IJ__"])); len(docs) > 0 {
			parseR2IJ(docs[0], analysis)
			parsedAny = true
		}
		if docs := decodeR2JSONSequence([]byte(sections["__CAP_AFLJ__"])); len(docs) > 0 {
			parseR2AFLJ(docs[0], analysis)
			parsedAny = true
		}
		if docs := decodeR2JSONSequence([]byte(sections["__CAP_IEJ__"])); len(docs) > 0 {
			parseR2ExportsJSON(docs[0], analysis)
			parsedAny = true
		}
		if docs := decodeR2JSONSequence([]byte(sections["__CAP_IIJ__"])); len(docs) > 0 {
			parseR2ImportsJSON(docs[0], analysis)
			parsedAny = true
		}
		if docs := decodeR2JSONSequence([]byte(sections["__CAP_IZZJ__"])); len(docs) > 0 {
			parseR2StringsJSON(docs[0], analysis)
			parsedAny = true
		}
		if !parsedAny {
			return nil, fmt.Errorf("r2 returned no parseable JSON output")
		}
		return analysis, nil
	}

	docs := decodeR2JSONSequence(raw)
	if len(docs) == 0 {
		return nil, fmt.Errorf("r2 returned no parseable JSON output")
	}

	// Fallback positional decoding for raw unmarked output
	if len(docs) >= 1 {
		parseR2IJ(docs[0], analysis)
	}
	if len(docs) >= 2 {
		parseR2AFLJ(docs[1], analysis)
	}
	if len(docs) >= 3 {
		parseR2ExportsJSON(docs[2], analysis)
	}
	if len(docs) >= 4 {
		parseR2ImportsJSON(docs[3], analysis)
	}
	if len(docs) >= 5 {
		parseR2StringsJSON(docs[4], analysis)
	}

	return analysis, nil
}

// decodeR2JSONSequence extracts consecutive top-level JSON objects/arrays from
// radare2 stdout while skipping stray diagnostic/warning lines.
func decodeR2JSONSequence(raw []byte) []json.RawMessage {
	data := bytes.TrimSpace(raw)
	var docs []json.RawMessage
	pos := 0
	for pos < len(data) {
		idxObj := bytes.IndexByte(data[pos:], '{')
		idxArr := bytes.IndexByte(data[pos:], '[')
		rel := -1
		switch {
		case idxObj >= 0 && idxArr >= 0:
			if idxObj < idxArr {
				rel = idxObj
			} else {
				rel = idxArr
			}
		case idxObj >= 0:
			rel = idxObj
		case idxArr >= 0:
			rel = idxArr
		}
		if rel < 0 {
			break
		}
		pos += rel
		dec := json.NewDecoder(bytes.NewReader(data[pos:]))
		var msg json.RawMessage
		if err := dec.Decode(&msg); err != nil {
			pos++
			continue
		}
		docs = append(docs, msg)
		consumed := int(dec.InputOffset())
		if consumed <= 0 {
			pos++
		} else {
			pos += consumed
		}
	}
	return docs
}

func parseR2IJ(doc json.RawMessage, out *BinaryAnalysis) {
	var ij struct {
		Core struct {
			Format string `json:"format"`
			Size   int64  `json:"size"`
		} `json:"core"`
		Bin struct {
			Arch     string `json:"arch"`
			Bits     int    `json:"bits"`
			Endian   string `json:"endian"`
			BinType  string `json:"bintype"`
			Class    string `json:"class"`
			OS       string `json:"os"`
			Machine  string `json:"machine"`
			BAddr    uint64 `json:"baddr"`
			PIE      bool   `json:"pic"`
			NX       bool   `json:"nx"`
			Canary   bool   `json:"canary"`
			RELRO    string `json:"relro"`
			Stripped bool   `json:"stripped"`
		} `json:"bin"`
	}
	if err := json.Unmarshal(doc, &ij); err != nil {
		return
	}
	if out.FileSize == 0 && ij.Core.Size > 0 {
		out.FileSize = ij.Core.Size
	}
	out.Arch = normalizeArchName(ij.Bin.Arch, ij.Bin.Bits, ij.Bin.Machine)
	out.Bits = ij.Bin.Bits
	out.Endian = strings.ToLower(strings.TrimSpace(ij.Bin.Endian))
	if out.Endian == "" {
		out.Endian = "little"
	}
	out.OS = ij.Bin.OS
	out.Format = strings.ToLower(strings.TrimSpace(ij.Bin.Class))
	if out.Format == "" {
		out.Format = strings.ToLower(strings.TrimSpace(ij.Bin.BinType))
	}
	if out.Format == "" {
		out.Format = strings.ToLower(strings.TrimSpace(ij.Core.Format))
	}
	if ij.Bin.BAddr > 0 {
		out.EntryPoint = fmt.Sprintf("0x%x", ij.Bin.BAddr)
	}
	out.Mitigations = SecurityMitigations{
		PIE:      ij.Bin.PIE,
		NX:       ij.Bin.NX,
		Canary:   ij.Bin.Canary,
		RELRO:    normalizeRELRO(ij.Bin.RELRO),
		Stripped: ij.Bin.Stripped,
	}
}

func parseR2AFLJ(doc json.RawMessage, out *BinaryAnalysis) {
	var funcs []struct {
		Name      string `json:"name"`
		Offset    uint64 `json:"offset"`
		VAddr     uint64 `json:"vaddr"`
		Size      uint64 `json:"size"`
		RealSz    uint64 `json:"realsz"`
		Signature string `json:"signature"`
		CallRefs  []struct {
			Addr uint64 `json:"addr"`
			Type string `json:"type"`
			At   uint64 `json:"at"`
		} `json:"callrefs"`
	}
	if err := json.Unmarshal(doc, &funcs); err != nil {
		return
	}
	if len(funcs) > maxExtractedFunctions {
		funcs = funcs[:maxExtractedFunctions]
	}
	for _, f := range funcs {
		addr := f.Offset
		if addr == 0 {
			addr = f.VAddr
		}
		if strings.TrimSpace(f.Name) == "" && addr == 0 {
			continue
		}
		sz := f.Size
		if sz == 0 {
			sz = f.RealSz
		}
		clean := stripR2SymPrefix(f.Name)
		out.Functions = append(out.Functions, BinaryFunction{
			Name:      f.Name,
			Addr:      fmt.Sprintf("0x%x", addr),
			Offset:    addr,
			Size:      sz,
			Signature: f.Signature,
			CallCount: len(f.CallRefs),
			IsJNI:     isJNISymbolName(clean),
		})
		for _, cr := range f.CallRefs {
			if len(out.XRefs) >= 2000 {
				break
			}
			fromAddr := cr.At
			if fromAddr == 0 {
				fromAddr = addr
			}
			out.XRefs = append(out.XRefs, BinaryXRef{
				From:     fmt.Sprintf("0x%x", fromAddr),
				FromName: f.Name,
				To:       fmt.Sprintf("0x%x", cr.Addr),
				Type:     strings.ToUpper(cr.Type),
			})
		}
	}
}

func parseR2ExportsJSON(doc json.RawMessage, out *BinaryAnalysis) {
	var exps []struct {
		Name  string `json:"name"`
		VAddr uint64 `json:"vaddr"`
		PAddr uint64 `json:"paddr"`
		Size  uint64 `json:"size"`
		Type  string `json:"type"`
		Bind  string `json:"bind"`
	}
	if err := json.Unmarshal(doc, &exps); err != nil {
		return
	}
	for _, e := range exps {
		if strings.TrimSpace(e.Name) == "" {
			continue
		}
		addr := e.VAddr
		if addr == 0 {
			addr = e.PAddr
		}
		out.Exports = append(out.Exports, BinarySymbol{
			Name:   e.Name,
			Addr:   fmt.Sprintf("0x%x", addr),
			Offset: addr,
			Size:   e.Size,
			Type:   e.Type,
			Bind:   e.Bind,
			IsJNI:  isJNISymbolName(stripR2SymPrefix(e.Name)),
		})
	}
}

func parseR2ImportsJSON(doc json.RawMessage, out *BinaryAnalysis) {
	var imps []struct {
		Name    string `json:"name"`
		PLT     uint64 `json:"plt"`
		VAddr   uint64 `json:"vaddr"`
		Type    string `json:"type"`
		Bind    string `json:"bind"`
		LibName string `json:"libname"`
	}
	if err := json.Unmarshal(doc, &imps); err != nil {
		return
	}
	for _, imp := range imps {
		if strings.TrimSpace(imp.Name) == "" {
			continue
		}
		addr := imp.PLT
		if addr == 0 {
			addr = imp.VAddr
		}
		addrStr := ""
		if addr > 0 {
			addrStr = fmt.Sprintf("0x%x", addr)
		}
		out.Imports = append(out.Imports, BinarySymbol{
			Name:    imp.Name,
			Addr:    addrStr,
			Offset:  addr,
			Type:    imp.Type,
			Bind:    imp.Bind,
			Library: imp.LibName,
		})
	}
}

func parseR2StringsJSON(doc json.RawMessage, out *BinaryAnalysis) {
	type r2Str struct {
		VAddr   uint64 `json:"vaddr"`
		PAddr   uint64 `json:"paddr"`
		Length  int    `json:"length"`
		Section string `json:"section"`
		Type    string `json:"type"`
		String  string `json:"string"`
	}
	var list []r2Str
	if err := json.Unmarshal(doc, &list); err != nil {
		var wrapped struct {
			Strings []r2Str `json:"strings"`
		}
		if err2 := json.Unmarshal(doc, &wrapped); err2 != nil {
			return
		}
		list = wrapped.Strings
	}
	if len(list) > maxExtractedStrings {
		list = list[:maxExtractedStrings]
	}
	for _, s := range list {
		if s.String == "" {
			continue
		}
		addr := s.VAddr
		if addr == 0 {
			addr = s.PAddr
		}
		length := s.Length
		if length == 0 {
			length = len(s.String)
		}
		out.Strings = append(out.Strings, BinaryString{
			Value:   s.String,
			Addr:    fmt.Sprintf("0x%x", addr),
			Offset:  addr,
			Section: s.Section,
			Length:  length,
			Type:    s.Type,
		})
	}
}

func parseInspectFunctionOutput(target, raw string) *FunctionDetail {
	sections := splitMarkedSections(raw, []string{
		"__CAP_PDFJ__",
		"__CAP_PDJ__",
		"__CAP_AXTJ__",
		"__CAP_AXFJ__",
		"__CAP_PDG__",
		"__CAP_PDC__",
	})

	detail := &FunctionDetail{
		Name:      target,
		Engine:    EngineRadare2,
		XRefsTo:   []BinaryXRef{},
		XRefsFrom: []BinaryXRef{},
	}

	type r2Op struct {
		Offset  uint64 `json:"offset"`
		Bytes   string `json:"bytes"`
		Disasm  string `json:"disasm"`
		Opcode  string `json:"opcode"`
		Type    string `json:"type"`
		Comment string `json:"comment"`
		Jump    uint64 `json:"jump"`
	}

	var ops []r2Op
	// Try pdfj first
	if pdfDocs := decodeR2JSONSequence([]byte(sections["__CAP_PDFJ__"])); len(pdfDocs) > 0 {
		var pdf struct {
			Name string `json:"name"`
			Addr uint64 `json:"addr"`
			Size uint64 `json:"size"`
			Ops  []r2Op `json:"ops"`
		}
		if json.Unmarshal(pdfDocs[0], &pdf) == nil && len(pdf.Ops) > 0 {
			if pdf.Name != "" {
				detail.Name = pdf.Name
			}
			if pdf.Addr > 0 {
				detail.Addr = fmt.Sprintf("0x%x", pdf.Addr)
			}
			detail.Size = pdf.Size
			ops = pdf.Ops
		}
	}

	// Fallback to pdj when pdfj did not yield ops
	if len(ops) == 0 {
		if pdjDocs := decodeR2JSONSequence([]byte(sections["__CAP_PDJ__"])); len(pdjDocs) > 0 {
			var pdOps []r2Op
			if json.Unmarshal(pdjDocs[0], &pdOps) == nil && len(pdOps) > 0 {
				ops = pdOps
				if detail.Addr == "" && pdOps[0].Offset > 0 {
					detail.Addr = fmt.Sprintf("0x%x", pdOps[0].Offset)
				}
			}
		}
	}

	var disasmBuf strings.Builder
	for _, op := range ops {
		text := op.Disasm
		if text == "" {
			text = op.Opcode
		}
		jumpStr := ""
		if op.Jump > 0 {
			jumpStr = fmt.Sprintf("0x%x", op.Jump)
		}
		line := DisasmLine{
			Addr:    fmt.Sprintf("0x%x", op.Offset),
			Bytes:   op.Bytes,
			Disasm:  text,
			Type:    op.Type,
			Comment: op.Comment,
			Jump:    jumpStr,
		}
		detail.DisasmLines = append(detail.DisasmLines, line)
		fmt.Fprintf(&disasmBuf, "0x%08x  %-16s  %s\n", op.Offset, op.Bytes, text)
	}
	detail.Disasm = strings.TrimRight(disasmBuf.String(), "\n")

	// Parse axtj (xrefs TO this function)
	if axtDocs := decodeR2JSONSequence([]byte(sections["__CAP_AXTJ__"])); len(axtDocs) > 0 {
		var refs []struct {
			From    uint64 `json:"from"`
			Type    string `json:"type"`
			Opcode  string `json:"opcode"`
			FcnName string `json:"fcn_name"`
		}
		if json.Unmarshal(axtDocs[0], &refs) == nil {
			for _, r := range refs {
				detail.XRefsTo = append(detail.XRefsTo, BinaryXRef{
					From:     fmt.Sprintf("0x%x", r.From),
					FromName: r.FcnName,
					To:       detail.Addr,
					ToName:   detail.Name,
					Type:     strings.ToUpper(r.Type),
					Opcode:   r.Opcode,
				})
			}
		}
	}

	// Parse axfj (xrefs FROM this function)
	if axfDocs := decodeR2JSONSequence([]byte(sections["__CAP_AXFJ__"])); len(axfDocs) > 0 {
		var refs []struct {
			From   uint64 `json:"from"`
			To     uint64 `json:"to"`
			Type   string `json:"type"`
			Opcode string `json:"opcode"`
			Name   string `json:"name"`
		}
		if json.Unmarshal(axfDocs[0], &refs) == nil {
			for _, r := range refs {
				detail.XRefsFrom = append(detail.XRefsFrom, BinaryXRef{
					From:     fmt.Sprintf("0x%x", r.From),
					FromName: detail.Name,
					To:       fmt.Sprintf("0x%x", r.To),
					ToName:   r.Name,
					Type:     strings.ToUpper(r.Type),
					Opcode:   r.Opcode,
				})
			}
		}
	}

	// Pick pseudo-C: prefer pdg (r2ghidra), fallback to pdc (built-in)
	pdg := cleanPseudoC(sections["__CAP_PDG__"])
	pdc := cleanPseudoC(sections["__CAP_PDC__"])
	if pdg != "" {
		detail.PseudoC = pdg
		detail.PseudoCEngine = "pdg"
	} else if pdc != "" {
		detail.PseudoC = pdc
		detail.PseudoCEngine = "pdc"
	}

	return detail
}

func splitMarkedSections(raw string, markers []string) map[string]string {
	out := make(map[string]string, len(markers))
	markerSet := make(map[string]bool, len(markers))
	for _, m := range markers {
		markerSet[m] = true
	}
	var current string
	var buf strings.Builder
	flush := func() {
		if current != "" {
			out[current] = strings.TrimSpace(buf.String())
		}
		buf.Reset()
	}
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if markerSet[trimmed] {
			flush()
			current = trimmed
			continue
		}
		if current != "" {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	flush()
	return out
}

func cleanPseudoC(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	low := strings.ToLower(s)
	for _, errPrefix := range []string{"cannot find", "unknown command", "invalid command", "error:"} {
		if strings.HasPrefix(low, errPrefix) {
			return ""
		}
	}
	return s
}

// --- Pure-Go ELF, Mach-O & PE Fallback -------------------------------------

func analyzeBinaryPureGo(binaryPath string, fileSize int64) (*BinaryAnalysis, error) {
	if isPEFileMagic(binaryPath) {
		return analyzeBinaryPureGoPE(binaryPath)
	}
	if res, err := analyzeBinaryPureGoELF(binaryPath, fileSize); err == nil {
		return res, nil
	} else if moRes, moErr := analyzeBinaryPureGoMachO(binaryPath, fileSize); moErr == nil {
		return moRes, nil
	} else {
		return nil, fmt.Errorf("unsupported binary format (elf: %v; macho: %v)", err, moErr)
	}
}

func analyzeBinaryPureGoELF(binaryPath string, fileSize int64) (*BinaryAnalysis, error) {
	ef, err := elf.Open(binaryPath)
	if err != nil {
		return nil, err
	}
	defer ef.Close()

	bits := 64
	format := "elf64"
	if ef.Class == elf.ELFCLASS32 {
		bits = 32
		format = "elf32"
	}
	endian := "little"
	if ef.Data == elf.ELFDATA2MSB {
		endian = "big"
	}

	entry := ""
	if ef.Entry > 0 {
		entry = fmt.Sprintf("0x%x", ef.Entry)
	}

	res := &BinaryAnalysis{
		FilePath:   binaryPath,
		FileName:   filepath.Base(binaryPath),
		FileSize:   fileSize,
		Format:     format,
		Arch:       elfMachineToArch(ef.Machine),
		Bits:       bits,
		Endian:     endian,
		OS:         elfOSABIToString(ef.OSABI),
		BinaryType: elfTypeToString(ef.Type),
		EntryPoint: entry,
		Functions:  []BinaryFunction{},
		Exports:    []BinarySymbol{},
		Imports:    []BinarySymbol{},
		Strings:    []BinaryString{},
		XRefs:      []BinaryXRef{},
		Engine:     EnginePureGoELF,
		AnalyzedAt: nowRFC3339(),
	}

	// Mitigations: PIE, NX (PT_GNU_STACK), RELRO (PT_GNU_RELRO + BIND_NOW), Stripped, Canary
	mit := SecurityMitigations{
		PIE:      ef.Type == elf.ET_DYN,
		RELRO:    RELRONone,
		Stripped: ef.Section(".symtab") == nil,
	}
	hasRELRO := false
	for _, p := range ef.Progs {
		switch p.Type {
		case elf.PT_GNU_STACK:
			mit.NX = (p.Flags & elf.PF_X) == 0
		case elf.PT_GNU_RELRO:
			hasRELRO = true
		}
	}

	bindNow := false
	if vals, err := ef.DynValue(elf.DT_BIND_NOW); err == nil && len(vals) > 0 {
		bindNow = true
	}
	if vals, err := ef.DynValue(elf.DT_FLAGS); err == nil {
		for _, v := range vals {
			if elf.DynFlag(v)&elf.DF_BIND_NOW != 0 {
				bindNow = true
			}
		}
	}
	if vals, err := ef.DynValue(elf.DT_FLAGS_1); err == nil {
		for _, v := range vals {
			if v&elfDF1Now != 0 {
				bindNow = true
			}
			if v&elfDF1Pie != 0 {
				mit.PIE = true
			}
		}
	}
	if hasRELRO {
		if bindNow {
			mit.RELRO = RELROFull
		} else {
			mit.RELRO = RELROPartial
		}
	}

	// Symbols: exports, functions, imports, and stack canary detection
	expSeen := make(map[string]bool)
	fnSeen := make(map[string]bool)
	impSeen := make(map[string]bool)

	checkCanary := func(name string) {
		if name == "__stack_chk_fail" || name == "__stack_chk_guard" || name == "__stack_chk_fail_local" {
			mit.Canary = true
		}
	}

	processSymList := func(syms []elf.Symbol, isDynamic bool) {
		for _, s := range syms {
			if s.Name == "" {
				continue
			}
			checkCanary(s.Name)
			sType := elf.ST_TYPE(s.Info)
			sBind := elf.ST_BIND(s.Info)

			if s.Section == elf.SHN_UNDEF {
				if isDynamic && !impSeen[s.Name] {
					impSeen[s.Name] = true
					res.Imports = append(res.Imports, BinarySymbol{
						Name: s.Name,
						Type: elfSymTypeName(sType),
						Bind: elfSymBindName(sBind),
					})
				}
				continue
			}

			addrStr := fmt.Sprintf("0x%x", s.Value)
			isJNI := isJNISymbolName(s.Name)

			if (isDynamic || sBind == elf.STB_GLOBAL || sBind == elf.STB_WEAK) && !expSeen[s.Name] {
				expSeen[s.Name] = true
				res.Exports = append(res.Exports, BinarySymbol{
					Name:   s.Name,
					Addr:   addrStr,
					Offset: s.Value,
					Size:   s.Size,
					Type:   elfSymTypeName(sType),
					Bind:   elfSymBindName(sBind),
					IsJNI:  isJNI,
				})
			}

			if (sType == elf.STT_FUNC || isJNI) && !fnSeen[s.Name] && len(res.Functions) < maxExtractedFunctions {
				fnSeen[s.Name] = true
				res.Functions = append(res.Functions, BinaryFunction{
					Name:   s.Name,
					Addr:   addrStr,
					Offset: s.Value,
					Size:   s.Size,
					IsJNI:  isJNI,
				})
			}
		}
	}

	rawFile, openErr := os.Open(binaryPath)
	if openErr == nil {
		defer rawFile.Close()
		if fileSize <= 0 {
			if fi, statErr := rawFile.Stat(); statErr == nil {
				fileSize = fi.Size()
			}
		}
	}

	dynSyms, dynErr := ef.DynamicSymbols()
	if dynErr == nil {
		processSymList(dynSyms, true)
	}
	if allSyms, err := ef.Symbols(); err == nil {
		mit.Stripped = false
		processSymList(allSyms, false)
	} else if errors.Is(err, elf.ErrNoSymbols) {
		mit.Stripped = true
	}

	if impSyms, err := ef.ImportedSymbols(); err == nil {
		for _, imp := range impSyms {
			if imp.Name == "" {
				continue
			}
			checkCanary(imp.Name)
			if !impSeen[imp.Name] {
				impSeen[imp.Name] = true
				res.Imports = append(res.Imports, BinarySymbol{
					Name:    imp.Name,
					Library: imp.Library,
					Type:    "FUNC",
				})
			} else if imp.Library != "" {
				for i := range res.Imports {
					if res.Imports[i].Name == imp.Name && res.Imports[i].Library == "" {
						res.Imports[i].Library = imp.Library
						break
					}
				}
			}
		}
	}

	// Section-tampered / stripped-shdr ELF fallback: recover dynamic symbols,
	// DT_NEEDED libraries, and RELRO/PIE flags directly via PT_DYNAMIC + PT_LOAD.
	needPTDynamic := dynErr != nil || len(dynSyms) == 0 || len(ef.Sections) == 0
	if needPTDynamic && rawFile != nil && fileSize > 0 {
		ptRec := parsePTDynamicRecovery(ef, rawFile, fileSize)
		if ptRec.parsed {
			if ptRec.isPie {
				mit.PIE = true
			}
			if hasRELRO && ptRec.bindNow {
				mit.RELRO = RELROFull
			}
		}
		if len(ptRec.symbols) > 0 {
			processSymList(ptRec.symbols, true)
		}
		existingLibs := make(map[string]bool)
		for _, imp := range res.Imports {
			if imp.Library != "" {
				existingLibs[imp.Library] = true
			}
		}
		addedNeeded := 0
		for _, lib := range ptRec.neededLibs {
			if lib == "" || impSeen[lib] || existingLibs[lib] {
				continue
			}
			impSeen[lib] = true
			existingLibs[lib] = true
			res.Imports = append(res.Imports, BinarySymbol{
				Name:    lib,
				Type:    "NEEDED",
				Library: lib,
			})
			addedNeeded++
		}
		if len(ptRec.symbols) > 0 || addedNeeded > 0 {
			res.Warnings = append(res.Warnings, "ELF section headers missing/tampered; recovered dynamic symbols via PT_DYNAMIC")
		} else if len(ef.Sections) == 0 && ptRec.parsed {
			res.Warnings = append(res.Warnings, "ELF section headers missing/tampered; PT_DYNAMIC yielded no recoverable symbols")
		}
	}

	res.Mitigations = mit

	// Sort symbols stably for deterministic output
	sort.Slice(res.Functions, func(i, j int) bool {
		if res.Functions[i].Offset != res.Functions[j].Offset {
			return res.Functions[i].Offset < res.Functions[j].Offset
		}
		return res.Functions[i].Name < res.Functions[j].Name
	})
	sort.Slice(res.Exports, func(i, j int) bool { return res.Exports[i].Name < res.Exports[j].Name })
	sort.Slice(res.Imports, func(i, j int) bool { return res.Imports[i].Name < res.Imports[j].Name })

	// Strings from .rodata / .data / .rodata.str*
	strSeen := make(map[string]bool)
	hasRodataOrDynstr := false
	for _, sec := range ef.Sections {
		if sec == nil || sec.Size == 0 || sec.Type == elf.SHT_NOBITS {
			continue
		}
		if sec.Name == ".rodata" || strings.HasPrefix(sec.Name, ".rodata.") || sec.Name == ".dynstr" {
			hasRodataOrDynstr = true
		}
		if sec.Name != ".rodata" && sec.Name != ".data" && !strings.HasPrefix(sec.Name, ".rodata.") {
			continue
		}
		r := sec.Open()
		if r == nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(r, maxPureGoSectionBytes))
		if err != nil || len(data) == 0 {
			continue
		}
		for _, run := range extractASCIIPrintable(data, minPrintableStringLen) {
			if strSeen[run.value] {
				continue
			}
			strSeen[run.value] = true
			vaddr := sec.Addr + uint64(run.offset)
			res.Strings = append(res.Strings, BinaryString{
				Value:   run.value,
				Addr:    fmt.Sprintf("0x%x", vaddr),
				Offset:  vaddr,
				Section: sec.Name,
				Length:  len(run.value),
				Type:    "ascii",
			})
			if len(res.Strings) >= maxExtractedStrings {
				break
			}
		}
		if len(res.Strings) >= maxExtractedStrings {
			break
		}
	}

	// When .rodata/.dynstr sections are absent (e.g. stripped/tampered shdr),
	// recover bounded, prioritized printable strings directly from PT_LOAD segments.
	if (!hasRodataOrDynstr || len(ef.Sections) == 0) && rawFile != nil && fileSize > 0 {
		ptStrings := extractPTLoadPrioritizedStrings(ef.Progs, rawFile, fileSize, strSeen)
		for _, s := range ptStrings {
			if len(res.Strings) >= maxExtractedStrings {
				break
			}
			res.Strings = append(res.Strings, s)
		}
	}

	// Pure-Go ARM64 string XRefs (ADRP+ADD / ADR -> .rodata) and RegisterNatives
	// (JNINativeMethod triple scanner in .data / .data.rel.ro).
	if ef.Machine == elf.EM_AARCH64 {
		scanELFARM64StringXRefs(ef, res)
	}
	scanELFRegisterNatives(ef, rawFile, fileSize, res)

	return res, nil
}

// --- Pure-Go PT_DYNAMIC + PT_LOAD Fallback (Section-Tampered ELF Recovery) --

type elfLoadSeg struct {
	vaddr  uint64
	off    uint64
	filesz uint64
}

type elfLoadMapper struct {
	segs     []elfLoadSeg
	fileSize uint64
}

func newELFLoadMapper(progs []*elf.Prog, fileSize uint64) elfLoadMapper {
	segs := make([]elfLoadSeg, 0, len(progs))
	for _, p := range progs {
		if p == nil || p.Type != elf.PT_LOAD || p.Filesz == 0 {
			continue
		}
		segs = append(segs, elfLoadSeg{
			vaddr:  p.Vaddr,
			off:    p.Off,
			filesz: p.Filesz,
		})
	}
	return elfLoadMapper{segs: segs, fileSize: fileSize}
}

func (m elfLoadMapper) vaddrToFileOffset(vaddr uint64) (uint64, bool) {
	off, _, ok := m.vaddrSpanToFileOffset(vaddr)
	return off, ok
}

func (m elfLoadMapper) vaddrSpanToFileOffset(vaddr uint64) (uint64, uint64, bool) {
	for _, seg := range m.segs {
		if seg.filesz == 0 || seg.off >= m.fileSize {
			continue
		}
		maxFile := seg.filesz
		if rem := m.fileSize - seg.off; maxFile > rem {
			maxFile = rem
		}
		if vaddr >= seg.vaddr {
			delta := vaddr - seg.vaddr
			if delta < maxFile {
				return seg.off + delta, maxFile - delta, true
			}
		}
	}
	return 0, 0, false
}

func readExactAt(r io.ReaderAt, fileSize, off, n uint64) ([]byte, bool) {
	if r == nil || n == 0 || off >= fileSize || n > fileSize-off {
		return nil, false
	}
	buf := make([]byte, n)
	got, err := r.ReadAt(buf, int64(off))
	if got < int(n) || (err != nil && !errors.Is(err, io.EOF)) {
		return nil, false
	}
	return buf, true
}

func readUpToAt(r io.ReaderAt, fileSize, off, maxN uint64) []byte {
	if r == nil || maxN == 0 || off >= fileSize {
		return nil
	}
	n := maxN
	if rem := fileSize - off; n > rem {
		n = rem
	}
	if n == 0 {
		return nil
	}
	buf := make([]byte, n)
	got, err := r.ReadAt(buf, int64(off))
	if got <= 0 || (err != nil && !errors.Is(err, io.EOF)) {
		return nil
	}
	return buf[:got]
}

func readCStringASCII(strtab []byte, off uint64) string {
	const maxSymNameLen = 512
	if off >= uint64(len(strtab)) {
		return ""
	}
	start := int(off)
	limit := start + maxSymNameLen
	if limit > len(strtab) {
		limit = len(strtab)
	}
	end := start
	for end < limit {
		b := strtab[end]
		if b == 0 {
			break
		}
		if b < 0x20 || b > 0x7e {
			return ""
		}
		end++
	}
	if end == start {
		return ""
	}
	return string(strtab[start:end])
}

type ptDynamicRecovery struct {
	parsed        bool
	symbols       []elf.Symbol
	neededLibs    []string
	initArrayAddr uint64
	initArraySz   uint64
	bindNow       bool
	isPie         bool
}

func parsePTDynamicRecovery(ef *elf.File, r io.ReaderAt, fileSize int64) ptDynamicRecovery {
	var out ptDynamicRecovery
	if ef == nil || r == nil || fileSize <= 0 {
		return out
	}
	fSize := uint64(fileSize)
	mapper := newELFLoadMapper(ef.Progs, fSize)

	var dynProg *elf.Prog
	for _, p := range ef.Progs {
		if p != nil && p.Type == elf.PT_DYNAMIC && p.Filesz > 0 {
			dynProg = p
			break
		}
	}
	if dynProg == nil || dynProg.Off >= fSize {
		return out
	}

	is32 := ef.Class == elf.ELFCLASS32
	bo := ef.ByteOrder
	if bo == nil {
		bo = binary.LittleEndian
	}
	dynEntSize := uint64(16)
	if is32 {
		dynEntSize = 8
	}

	dynMaxBytes := dynProg.Filesz
	if rem := fSize - dynProg.Off; dynMaxBytes > rem {
		dynMaxBytes = rem
	}
	if capBytes := uint64(maxPTDynamicEntries) * dynEntSize; dynMaxBytes > capBytes {
		dynMaxBytes = capBytes
	}
	dynBuf := readUpToAt(r, fSize, dynProg.Off, dynMaxBytes)
	if uint64(len(dynBuf)) < dynEntSize {
		return out
	}
	out.parsed = true

	var (
		hasStrtab     bool
		strtabAddr    uint64
		strsz         uint64
		hasSymtab     bool
		symtabAddr    uint64
		dtSyment      uint64
		hasHash       bool
		hashAddr      uint64
		hasGnuHash    bool
		gnuHashAddr   uint64
		neededOffsets []uint64
	)

	for i := uint64(0); i+dynEntSize <= uint64(len(dynBuf)); i += dynEntSize {
		var tag elf.DynTag
		var val uint64
		if is32 {
			tag = elf.DynTag(int32(bo.Uint32(dynBuf[i : i+4])))
			val = uint64(bo.Uint32(dynBuf[i+4 : i+8]))
		} else {
			tag = elf.DynTag(int64(bo.Uint64(dynBuf[i : i+8])))
			val = bo.Uint64(dynBuf[i+8 : i+16])
		}
		if tag == elf.DT_NULL {
			break
		}
		switch tag {
		case elf.DT_STRTAB:
			hasStrtab = true
			strtabAddr = val
		case elf.DT_STRSZ:
			strsz = val
		case elf.DT_SYMTAB:
			hasSymtab = true
			symtabAddr = val
		case elf.DT_SYMENT:
			dtSyment = val
		case elf.DT_HASH:
			hasHash = true
			hashAddr = val
		case elf.DT_GNU_HASH:
			hasGnuHash = true
			gnuHashAddr = val
		case elf.DT_NEEDED:
			if len(neededOffsets) < maxPTDynamicNeededEntries {
				neededOffsets = append(neededOffsets, val)
			}
		case elf.DT_INIT_ARRAY:
			out.initArrayAddr = val
		case elf.DT_INIT_ARRAYSZ:
			out.initArraySz = val
		case elf.DT_BIND_NOW:
			out.bindNow = true
		case elf.DT_FLAGS:
			if elf.DynFlag(val)&elf.DF_BIND_NOW != 0 {
				out.bindNow = true
			}
		case elf.DT_FLAGS_1:
			if val&elfDF1Now != 0 {
				out.bindNow = true
			}
			if val&elfDF1Pie != 0 {
				out.isPie = true
			}
		}
	}

	if !hasStrtab {
		return out
	}
	strOff, strAvail, ok := mapper.vaddrSpanToFileOffset(strtabAddr)
	if !ok || strAvail == 0 {
		return out
	}
	strReadLen := strAvail
	if strsz > 0 && strsz < strReadLen {
		strReadLen = strsz
	}
	if strReadLen > maxPTDynamicStrtabBytes {
		strReadLen = maxPTDynamicStrtabBytes
	}
	strtab := readUpToAt(r, fSize, strOff, strReadLen)
	if len(strtab) == 0 {
		return out
	}

	// Resolve DT_NEEDED shared library names.
	neededSeen := make(map[string]bool, len(neededOffsets))
	for _, off := range neededOffsets {
		lib := readCStringASCII(strtab, off)
		if lib != "" && !neededSeen[lib] {
			neededSeen[lib] = true
			out.neededLibs = append(out.neededLibs, lib)
		}
	}

	if !hasSymtab {
		return out
	}
	symOff, symAvail, ok := mapper.vaddrSpanToFileOffset(symtabAddr)
	if !ok {
		return out
	}
	minEnt := uint64(24)
	if is32 {
		minEnt = 16
	}
	entSize := minEnt
	if dtSyment >= minEnt && dtSyment <= 64 {
		entSize = dtSyment
	}
	maxPossible := symAvail / entSize
	if maxPossible == 0 {
		return out
	}

	// Determine symbol table length safely: DT_HASH -> DT_GNU_HASH -> bounded fallback.
	var symCount uint64
	if hasHash {
		if hOff, hAvail, hOK := mapper.vaddrSpanToFileOffset(hashAddr); hOK && hAvail >= 8 {
			if hdr, rdOK := readExactAt(r, fSize, hOff, 8); rdOK {
				nchain := uint64(bo.Uint32(hdr[4:8]))
				if nchain > 0 {
					symCount = nchain
					if symCount > maxPTDynamicSymbols {
						symCount = maxPTDynamicSymbols
					}
				}
			}
		}
	}
	if symCount == 0 && hasGnuHash {
		symCount = parseGnuHashSymCount(r, fSize, mapper, gnuHashAddr, is32, bo)
	}
	if symCount == 0 {
		maxBytes := symAvail
		if strOff > symOff && strOff-symOff < maxBytes {
			maxBytes = strOff - symOff
		}
		symCount = maxBytes / entSize
	}
	if symCount > maxPossible {
		symCount = maxPossible
	}
	if symCount > maxPTDynamicSymbols {
		symCount = maxPTDynamicSymbols
	}
	if symCount <= 1 {
		return out
	}

	symBuf := readUpToAt(r, fSize, symOff, symCount*entSize)
	actualCount := uint64(len(symBuf)) / entSize
	if actualCount <= 1 {
		return out
	}

	out.symbols = make([]elf.Symbol, 0, actualCount-1)
	for i := uint64(1); i < actualCount; i++ {
		base := i * entSize
		var (
			stName  uint32
			stVal   uint64
			stSize  uint64
			stInfo  byte
			stOther byte
			stShndx elf.SectionIndex
		)
		if is32 {
			stName = bo.Uint32(symBuf[base : base+4])
			stVal = uint64(bo.Uint32(symBuf[base+4 : base+8]))
			stSize = uint64(bo.Uint32(symBuf[base+8 : base+12]))
			stInfo = symBuf[base+12]
			stOther = symBuf[base+13]
			stShndx = elf.SectionIndex(bo.Uint16(symBuf[base+14 : base+16]))
		} else {
			stName = bo.Uint32(symBuf[base : base+4])
			stInfo = symBuf[base+4]
			stOther = symBuf[base+5]
			stShndx = elf.SectionIndex(bo.Uint16(symBuf[base+6 : base+8]))
			stVal = bo.Uint64(symBuf[base+8 : base+16])
			stSize = bo.Uint64(symBuf[base+16 : base+24])
		}
		name := readCStringASCII(strtab, uint64(stName))
		if name == "" {
			continue
		}
		sBind := elf.ST_BIND(stInfo)
		sType := elf.ST_TYPE(stInfo)
		if stShndx != elf.SHN_UNDEF {
			if sBind != elf.STB_GLOBAL && sBind != elf.STB_WEAK {
				continue
			}
			if sType == elf.STT_SECTION || sType == elf.STT_FILE {
				continue
			}
		}
		out.symbols = append(out.symbols, elf.Symbol{
			Name:    name,
			Info:    stInfo,
			Other:   stOther,
			Section: stShndx,
			Value:   stVal,
			Size:    stSize,
		})
	}

	return out
}

func parseGnuHashSymCount(r io.ReaderAt, fileSize uint64, mapper elfLoadMapper, gnuHashAddr uint64, is32 bool, bo binary.ByteOrder) uint64 {
	ghOff, ghAvail, ok := mapper.vaddrSpanToFileOffset(gnuHashAddr)
	if !ok || ghAvail < 16 {
		return 0
	}
	hdr, ok := readExactAt(r, fileSize, ghOff, 16)
	if !ok {
		return 0
	}
	nbuckets := uint64(bo.Uint32(hdr[0:4]))
	symoffset := uint64(bo.Uint32(hdr[4:8]))
	bloomSize := uint64(bo.Uint32(hdr[8:12]))
	if nbuckets == 0 || nbuckets > maxPTDynamicGnuBuckets || bloomSize > maxPTDynamicGnuBuckets {
		return 0
	}
	wordSize := uint64(8)
	if is32 {
		wordSize = 4
	}
	bloomBytes := bloomSize * wordSize
	bucketsRel := uint64(16) + bloomBytes
	bucketsBytes := nbuckets * 4
	if bucketsRel > ghAvail || bucketsBytes > ghAvail-bucketsRel {
		return 0
	}
	bucketsBuf, ok := readExactAt(r, fileSize, ghOff+bucketsRel, bucketsBytes)
	if !ok {
		return 0
	}
	var maxSym uint64
	for i := uint64(0); i < nbuckets; i++ {
		v := uint64(bo.Uint32(bucketsBuf[i*4 : i*4+4]))
		if v > maxSym {
			maxSym = v
		}
	}
	if maxSym == 0 {
		if symoffset > maxPTDynamicSymbols {
			return maxPTDynamicSymbols
		}
		return symoffset
	}
	if maxSym < symoffset {
		return 0
	}
	if maxSym >= maxPTDynamicSymbols {
		return maxPTDynamicSymbols
	}

	chainsRel := bucketsRel + bucketsBytes
	chainIdx := maxSym - symoffset
	startChainRel := chainIdx * 4
	if chainsRel > ghAvail || startChainRel >= ghAvail-chainsRel {
		return 0
	}
	maxChainWords := maxPTDynamicSymbols - maxSym
	availChainBytes := ghAvail - chainsRel - startChainRel
	readBytes := maxChainWords * 4
	if readBytes > availChainBytes {
		readBytes = availChainBytes
	}
	chainBuf := readUpToAt(r, fileSize, ghOff+chainsRel+startChainRel, readBytes)
	idx := maxSym
	for pos := uint64(0); pos+4 <= uint64(len(chainBuf)) && idx < maxPTDynamicSymbols; pos += 4 {
		w := bo.Uint32(chainBuf[pos : pos+4])
		if (w & 1) != 0 {
			if idx+1 > maxPTDynamicSymbols {
				return maxPTDynamicSymbols
			}
			return idx + 1
		}
		idx++
	}
	if idx > maxPTDynamicSymbols {
		return maxPTDynamicSymbols
	}
	return idx
}

type scoredPTString struct {
	value string
	vaddr uint64
	score int
}

func scorePTLoadString(s string) int {
	low := strings.ToLower(s)
	score := 0
	if strings.Contains(s, "Java_") || strings.Contains(s, "JNI_OnLoad") {
		score += 100
	}
	if strings.Contains(low, "https://") || strings.Contains(low, "http://") {
		score += 80
	}
	for _, kw := range []string{"sign", "aes", "rsa", "hmac", "mtop", ".so"} {
		if strings.Contains(low, kw) {
			score += 40
		}
	}
	if strings.Contains(low, "sg") {
		score += 20
	}
	return score
}

func hasEnoughAlnum(s string, minAlnum int) bool {
	cnt := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			cnt++
			if cnt >= minAlnum {
				return true
			}
		}
	}
	return false
}

func extractPTLoadPrioritizedStrings(progs []*elf.Prog, r io.ReaderAt, fileSize int64, alreadySeen map[string]bool) []BinaryString {
	if r == nil || fileSize <= 0 {
		return nil
	}
	fSize := uint64(fileSize)
	seen := make(map[string]bool, len(alreadySeen))
	for k := range alreadySeen {
		seen[k] = true
	}

	var priorityCands []scoredPTString
	var plainCands []scoredPTString
	var totalScanned uint64

	for _, p := range progs {
		if p == nil || p.Type != elf.PT_LOAD || p.Filesz == 0 || p.Off >= fSize {
			continue
		}
		if totalScanned >= maxPTLoadTotalScanBytes {
			break
		}
		segBytes := p.Filesz
		if rem := fSize - p.Off; segBytes > rem {
			segBytes = rem
		}
		if segBytes > maxPureGoSectionBytes {
			segBytes = maxPureGoSectionBytes
		}
		if budget := maxPTLoadTotalScanBytes - totalScanned; segBytes > budget {
			segBytes = budget
		}
		data := readUpToAt(r, fSize, p.Off, segBytes)
		if len(data) == 0 {
			continue
		}
		totalScanned += uint64(len(data))

		for _, run := range extractASCIIPrintable(data, minPTLoadStringLen) {
			val := run.value
			if len(val) > 256 {
				val = val[:256]
			}
			if seen[val] {
				continue
			}
			sc := scorePTLoadString(val)
			if sc == 0 && !hasEnoughAlnum(val, 3) {
				continue
			}
			seen[val] = true
			cand := scoredPTString{
				value: val,
				vaddr: p.Vaddr + uint64(run.offset),
				score: sc,
			}
			if sc > 0 {
				if len(priorityCands) < 1024 {
					priorityCands = append(priorityCands, cand)
				}
			} else if len(plainCands) < maxPTLoadRecoveredStrings {
				plainCands = append(plainCands, cand)
			}
		}
	}

	sort.SliceStable(priorityCands, func(i, j int) bool {
		if priorityCands[i].score != priorityCands[j].score {
			return priorityCands[i].score > priorityCands[j].score
		}
		return priorityCands[i].vaddr < priorityCands[j].vaddr
	})

	combined := make([]scoredPTString, 0, maxPTLoadRecoveredStrings)
	for _, c := range priorityCands {
		if len(combined) >= maxPTLoadRecoveredStrings {
			break
		}
		combined = append(combined, c)
	}
	for _, c := range plainCands {
		if len(combined) >= maxPTLoadRecoveredStrings {
			break
		}
		combined = append(combined, c)
	}

	out := make([]BinaryString, 0, len(combined))
	for _, c := range combined {
		if alreadySeen != nil {
			alreadySeen[c.value] = true
		}
		out = append(out, BinaryString{
			Value:   c.value,
			Addr:    fmt.Sprintf("0x%x", c.vaddr),
			Offset:  c.vaddr,
			Section: "PT_LOAD",
			Length:  len(c.value),
			Type:    "ascii",
		})
	}
	return out
}

func openMachOOrFat(binaryPath string) (mf *macho.File, closeFn func(), isFat bool, sliceCount int, err error) {
	if fat, ferr := macho.OpenFat(binaryPath); ferr == nil {
		if len(fat.Arches) == 0 {
			_ = fat.Close()
			return nil, nil, true, 0, fmt.Errorf("fat Mach-O contains zero architecture slices")
		}
		picked := fat.Arches[0].File
		for _, a := range fat.Arches {
			if a.Cpu == macho.CpuArm64 && a.File != nil {
				picked = a.File
				break
			}
		}
		if picked == nil {
			_ = fat.Close()
			return nil, nil, true, len(fat.Arches), fmt.Errorf("fat Mach-O selected slice is nil")
		}
		return picked, func() { _ = fat.Close() }, true, len(fat.Arches), nil
	}
	thin, merr := macho.Open(binaryPath)
	if merr != nil {
		return nil, nil, false, 0, merr
	}
	return thin, func() { _ = thin.Close() }, false, 1, nil
}

func analyzeBinaryPureGoMachO(binaryPath string, fileSize int64) (*BinaryAnalysis, error) {
	mf, closeFn, isFat, sliceCount, err := openMachOOrFat(binaryPath)
	if err != nil {
		return nil, err
	}
	defer closeFn()

	bits := 64
	format := "macho64"
	if mf.Magic == macho.Magic32 {
		bits = 32
		format = "macho32"
	}
	arch := "unknown"
	switch mf.Cpu {
	case macho.CpuArm64:
		arch = "aarch64"
	case macho.CpuArm:
		arch = "arm"
	case macho.CpuAmd64:
		arch = "x86_64"
	case macho.Cpu386:
		arch = "x86"
	}

	res := &BinaryAnalysis{
		FilePath: binaryPath,
		FileName: filepath.Base(binaryPath),
		FileSize: fileSize,
		Format:   format,
		Arch:     arch,
		Bits:     bits,
		Endian:   "little",
		OS:       "darwin",
		Mitigations: SecurityMitigations{
			PIE:      mf.Flags&macho.FlagPIE != 0,
			NX:       mf.Flags&macho.FlagAllowStackExecution == 0,
			RELRO:    RELROUnknown,
			Stripped: mf.Symtab == nil || len(mf.Symtab.Syms) == 0,
		},
		Functions:  []BinaryFunction{},
		Exports:    []BinarySymbol{},
		Imports:    []BinarySymbol{},
		Strings:    []BinaryString{},
		XRefs:      []BinaryXRef{},
		Engine:     EnginePureGoMO,
		AnalyzedAt: nowRFC3339(),
	}
	if isFat {
		res.BinaryType = "FAT_UNIVERSAL"
		res.Warnings = append(res.Warnings, fmt.Sprintf("Universal Fat Mach-O (%d slices): analyzed %s slice", sliceCount, arch))
	}

	if mf.Symtab != nil {
		for _, s := range mf.Symtab.Syms {
			if s.Name == "" || (s.Type&0xe0) != 0 {
				continue
			}
			if s.Name == "___stack_chk_fail" || s.Name == "__stack_chk_fail" {
				res.Mitigations.Canary = true
			}
			if s.Sect == 0 {
				res.Imports = append(res.Imports, BinarySymbol{Name: s.Name})
				continue
			}
			addrStr := fmt.Sprintf("0x%x", s.Value)
			res.Exports = append(res.Exports, BinarySymbol{
				Name:   s.Name,
				Addr:   addrStr,
				Offset: s.Value,
				IsJNI:  isJNISymbolName(strings.TrimPrefix(s.Name, "_")),
			})
			if len(res.Functions) < maxExtractedFunctions {
				res.Functions = append(res.Functions, BinaryFunction{
					Name:   s.Name,
					Addr:   addrStr,
					Offset: s.Value,
					IsJNI:  isJNISymbolName(strings.TrimPrefix(s.Name, "_")),
				})
			}
		}
	}

	sort.Slice(res.Functions, func(i, j int) bool {
		if res.Functions[i].Offset != res.Functions[j].Offset {
			return res.Functions[i].Offset < res.Functions[j].Offset
		}
		return res.Functions[i].Name < res.Functions[j].Name
	})

	if sec := mf.Section("__cstring"); sec != nil {
		if data, err := io.ReadAll(io.LimitReader(sec.Open(), maxPureGoSectionBytes)); err == nil {
			for _, run := range extractASCIIPrintable(data, minPrintableStringLen) {
				vaddr := sec.Addr + uint64(run.offset)
				res.Strings = append(res.Strings, BinaryString{
					Value:   run.value,
					Addr:    fmt.Sprintf("0x%x", vaddr),
					Offset:  vaddr,
					Section: sec.Name,
					Length:  len(run.value),
					Type:    "ascii",
				})
				if len(res.Strings) >= maxExtractedStrings {
					break
				}
			}
		}
	}

	if mf.Cpu == macho.CpuArm64 {
		scanMachOARM64StringXRefs(mf, res)
	}

	return res, nil
}

func inspectFunctionPureGo(binaryPath, target string) (*FunctionDetail, error) {
	if isPEFileMagic(binaryPath) {
		return inspectFunctionPureGoPE(binaryPath, target)
	}
	if ef, err := elf.Open(binaryPath); err == nil {
		_ = ef.Close()
		return inspectFunctionPureGoELF(binaryPath, target)
	}
	return inspectFunctionPureGoMachO(binaryPath, target)
}

func parseFunctionTargetAddr(target string) (uint64, bool) {
	t := strings.TrimSpace(target)
	if v, ok := parseHexUint64(t); ok {
		return v, true
	}
	low := strings.ToLower(t)
	for _, prefix := range []string{"sub_", "fcn.", "loc_", "func_"} {
		if strings.HasPrefix(low, prefix) {
			hexPart := strings.TrimPrefix(low, prefix)
			hexPart = strings.TrimPrefix(hexPart, "0x")
			if hexPart != "" {
				if v, err := strconv.ParseUint(hexPart, 16, 64); err == nil {
					return v, true
				}
			}
		}
	}
	return 0, false
}

type roStringRegion struct {
	vaddr uint64
	data  []byte
}

func (r roStringRegion) readCString(vaddr uint64) (string, bool) {
	if vaddr < r.vaddr {
		return "", false
	}
	off := vaddr - r.vaddr
	if off >= uint64(len(r.data)) {
		return "", false
	}
	s := readCStringASCII(r.data, off)
	if len(s) < minPrintableStringLen {
		return "", false
	}
	return s, true
}

func lookupStringInRegions(regions []roStringRegion, vaddr uint64) (string, bool) {
	for _, reg := range regions {
		if s, ok := reg.readCString(vaddr); ok {
			return s, true
		}
	}
	return "", false
}

func collectELFStringRegions(ef *elf.File) []roStringRegion {
	var regions []roStringRegion
	for _, sec := range ef.Sections {
		if sec == nil || sec.Size == 0 || sec.Type == elf.SHT_NOBITS || sec.Addr == 0 {
			continue
		}
		if sec.Name != ".rodata" && !strings.HasPrefix(sec.Name, ".rodata.") && sec.Name != ".dynstr" {
			continue
		}
		r := sec.Open()
		if r == nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(r, maxPureGoSectionBytes))
		if err != nil || len(data) == 0 {
			continue
		}
		regions = append(regions, roStringRegion{vaddr: sec.Addr, data: data})
	}
	return regions
}

func collectMachOStringRegions(mf *macho.File) []roStringRegion {
	var regions []roStringRegion
	for _, sec := range mf.Sections {
		if sec == nil || sec.Size == 0 || sec.Addr == 0 {
			continue
		}
		if sec.Name != "__cstring" && sec.Name != "__const" {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(sec.Open(), maxPureGoSectionBytes))
		if err != nil || len(data) == 0 {
			continue
		}
		regions = append(regions, roStringRegion{vaddr: sec.Addr, data: data})
	}
	return regions
}

func findEnclosingFuncName(funcs []BinaryFunction, pc uint64) string {
	if len(funcs) == 0 {
		return fmt.Sprintf("sub_%x", pc)
	}
	// Binary search last function with Offset <= pc
	idx := sort.Search(len(funcs), func(i int) bool {
		return funcs[i].Offset > pc
	}) - 1
	if idx >= 0 {
		fn := funcs[idx]
		if fn.Size > 0 {
			if pc >= fn.Offset && pc < fn.Offset+fn.Size {
				return fn.Name
			}
		} else if pc >= fn.Offset && pc-fn.Offset < 0x10000 {
			return fn.Name
		}
	}
	return fmt.Sprintf("sub_%x", pc)
}

func truncateXRefText(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}

func scanARM64CodeForStringXRefs(code []byte, codeAddr uint64, regions []roStringRegion, funcs []BinaryFunction, out *[]BinaryXRef) {
	if len(code) < 4 || len(regions) == 0 {
		return
	}
	const maxStringXRefs = 1000
	var adrpPage [32]uint64
	var adrpPC [32]uint64
	var adrpValid [32]bool
	seen := make(map[string]bool)

	n := len(code) / 4
	for i := 0; i < n && len(*out) < maxStringXRefs; i++ {
		pc := codeAddr + uint64(i*4)
		raw := binary.LittleEndian.Uint32(code[i*4 : i*4+4])
		dec := DecodeARM64(pc, raw)

		if dec.IsADRP && dec.Rd >= 0 && dec.Rd < 31 {
			adrpPage[dec.Rd] = dec.Target
			adrpPC[dec.Rd] = pc
			adrpValid[dec.Rd] = true
			continue
		}
		if dec.IsAddImm && dec.Rn >= 0 && dec.Rn < 31 && adrpValid[dec.Rn] && pc-adrpPC[dec.Rn] <= 64 {
			target := adrpPage[dec.Rn] + dec.Imm
			if strVal, ok := lookupStringInRegions(regions, target); ok {
				key := fmt.Sprintf("%x->%x", pc, target)
				if !seen[key] {
					seen[key] = true
					*out = append(*out, BinaryXRef{
						From:     fmt.Sprintf("0x%x", pc),
						FromName: findEnclosingFuncName(funcs, pc),
						To:       fmt.Sprintf("0x%x", target),
						ToName:   strVal,
						Type:     "STR",
						Opcode:   fmt.Sprintf("adrp+add -> %q", truncateXRefText(strVal, 80)),
					})
				}
			}
			if dec.Rd == dec.Rn {
				adrpValid[dec.Rn] = false
			}
			continue
		}
		if dec.IsADR && dec.HasTarget {
			if strVal, ok := lookupStringInRegions(regions, dec.Target); ok {
				key := fmt.Sprintf("%x->%x", pc, dec.Target)
				if !seen[key] {
					seen[key] = true
					*out = append(*out, BinaryXRef{
						From:     fmt.Sprintf("0x%x", pc),
						FromName: findEnclosingFuncName(funcs, pc),
						To:       fmt.Sprintf("0x%x", dec.Target),
						ToName:   strVal,
						Type:     "STR",
						Opcode:   fmt.Sprintf("adr -> %q", truncateXRefText(strVal, 80)),
					})
				}
			}
		}
		if dec.Rd >= 0 && dec.Rd < 31 {
			adrpValid[dec.Rd] = false
		}
		if dec.Type == "ret" {
			adrpValid = [32]bool{}
		}
	}
}

func scanELFARM64StringXRefs(ef *elf.File, res *BinaryAnalysis) {
	textSec := ef.Section(".text")
	if textSec == nil || textSec.Size == 0 || textSec.Type == elf.SHT_NOBITS {
		return
	}
	regions := collectELFStringRegions(ef)
	if len(regions) == 0 {
		return
	}
	r := textSec.Open()
	if r == nil {
		return
	}
	code, err := io.ReadAll(io.LimitReader(r, maxPureGoSectionBytes))
	if err != nil || len(code) < 4 {
		return
	}
	scanARM64CodeForStringXRefs(code, textSec.Addr, regions, res.Functions, &res.XRefs)
}

func scanMachOARM64StringXRefs(mf *macho.File, res *BinaryAnalysis) {
	textSec := mf.Section("__text")
	if textSec == nil || textSec.Size == 0 {
		return
	}
	regions := collectMachOStringRegions(mf)
	if len(regions) == 0 {
		return
	}
	code, err := io.ReadAll(io.LimitReader(textSec.Open(), maxPureGoSectionBytes))
	if err != nil || len(code) < 4 {
		return
	}
	scanARM64CodeForStringXRefs(code, textSec.Addr, regions, res.Functions, &res.XRefs)
}

type execVAddrRange struct {
	start uint64
	end   uint64
}

func isValidJavaMethodName(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}

func isValidJNISignature(s string) bool {
	if len(s) < 3 || len(s) > 512 || s[0] != '(' {
		return false
	}
	closeIdx := strings.IndexByte(s, ')')
	if closeIdx < 1 || closeIdx >= len(s)-1 {
		return false
	}
	// Every character must be valid inside a JNI descriptor.
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '(' || c == ')' || c == '[' || c == ';' || c == '/' || c == '_' || c == '$'
		if !ok {
			return false
		}
	}
	ret := s[closeIdx+1:]
	// Strip leading array dimensions '['
	ret = strings.TrimLeft(ret, "[")
	if len(ret) == 0 {
		return false
	}
	if len(ret) == 1 {
		switch ret[0] {
		case 'V', 'Z', 'B', 'C', 'S', 'I', 'J', 'F', 'D':
			return true
		default:
			return false
		}
	}
	return ret[0] == 'L' && ret[len(ret)-1] == ';' && len(ret) >= 3
}

// scanELFRegisterNatives scans .data and .data.rel.ro sections (with .rela.dyn
// RELATIVE relocation overlay for PIE binaries) for JNINativeMethod triples
// `{ const char *name; const char *signature; void *fnPtr; }` and surfaces
// recovered JNI bindings in res.Functions and res.XRefs.
func scanELFRegisterNatives(ef *elf.File, rawFile io.ReaderAt, fileSize int64, res *BinaryAnalysis) {
	if ef == nil || res == nil {
		return
	}
	ptrSize := uint64(8)
	if ef.Class == elf.ELFCLASS32 {
		ptrSize = 4
	}
	bo := ef.ByteOrder
	if bo == nil {
		bo = binary.LittleEndian
	}

	// Collect executable (.text) address ranges.
	var execRanges []execVAddrRange
	if textSec := ef.Section(".text"); textSec != nil && textSec.Size > 0 {
		execRanges = append(execRanges, execVAddrRange{start: textSec.Addr, end: textSec.Addr + textSec.Size})
	} else {
		for _, sec := range ef.Sections {
			if sec != nil && sec.Size > 0 && (sec.Flags&elf.SHF_EXECINSTR) != 0 && sec.Name != ".plt" {
				execRanges = append(execRanges, execVAddrRange{start: sec.Addr, end: sec.Addr + sec.Size})
			}
		}
	}
	if len(execRanges) == 0 {
		for _, p := range ef.Progs {
			if p != nil && p.Type == elf.PT_LOAD && (p.Flags&elf.PF_X) != 0 && p.Memsz > 0 {
				execRanges = append(execRanges, execVAddrRange{start: p.Vaddr, end: p.Vaddr + p.Memsz})
			}
		}
	}
	if len(execRanges) == 0 {
		return
	}
	inText := func(addr uint64) bool {
		if addr == 0 {
			return false
		}
		checkAddr := addr
		if ef.Machine == elf.EM_ARM {
			checkAddr &^= 1 // Clear Thumb bit
		} else if ef.Machine == elf.EM_AARCH64 && (checkAddr&3) != 0 {
			return false
		}
		for _, r := range execRanges {
			if checkAddr >= r.start && checkAddr < r.end {
				return true
			}
		}
		return false
	}

	// Load candidate string sections for fast vaddr->CString resolution.
	var strRegions []roStringRegion
	for _, sec := range ef.Sections {
		if sec == nil || sec.Size == 0 || sec.Type == elf.SHT_NOBITS || sec.Addr == 0 {
			continue
		}
		if sec.Name == ".rodata" || strings.HasPrefix(sec.Name, ".rodata.") || sec.Name == ".data" || sec.Name == ".dynstr" {
			if r := sec.Open(); r != nil {
				if data, err := io.ReadAll(io.LimitReader(r, maxPureGoSectionBytes)); err == nil && len(data) > 0 {
					strRegions = append(strRegions, roStringRegion{vaddr: sec.Addr, data: data})
				}
			}
		}
	}
	var loadMapper elfLoadMapper
	if rawFile != nil && fileSize > 0 {
		loadMapper = newELFLoadMapper(ef.Progs, uint64(fileSize))
	}
	readCStrAtVAddr := func(vaddr uint64) string {
		if vaddr == 0 {
			return ""
		}
		for _, reg := range strRegions {
			if vaddr >= reg.vaddr && vaddr-reg.vaddr < uint64(len(reg.data)) {
				return readCStringASCII(reg.data, vaddr-reg.vaddr)
			}
		}
		if rawFile != nil && fileSize > 0 {
			if fOff, avail, ok := loadMapper.vaddrSpanToFileOffset(vaddr); ok && avail > 0 {
				want := avail
				if want > 512 {
					want = 512
				}
				buf := readUpToAt(rawFile, uint64(fileSize), fOff, want)
				return readCStringASCII(buf, 0)
			}
		}
		return ""
	}

	// Collect RELATIVE relocations from .rela.dyn (for PIE binaries where .data.rel.ro
	// stores pointers in relocation addends rather than inline section bytes).
	relAddends := make(map[uint64]uint64)
	if ef.Class == elf.ELFCLASS64 {
		for _, sec := range ef.Sections {
			if sec == nil || sec.Type != elf.SHT_RELA || sec.Size == 0 {
				continue
			}
			r := sec.Open()
			if r == nil {
				continue
			}
			data, err := io.ReadAll(io.LimitReader(r, maxPureGoSectionBytes))
			if err != nil {
				continue
			}
			for off := 0; off+24 <= len(data); off += 24 {
				rOff := bo.Uint64(data[off : off+8])
				rInfo := bo.Uint64(data[off+8 : off+16])
				rAddend := bo.Uint64(data[off+16 : off+24])
				rType := uint32(rInfo)
				// R_AARCH64_RELATIVE (1027) or R_X86_64_RELATIVE (8)
				if rType == 1027 || rType == 8 {
					relAddends[rOff] = rAddend
				}
			}
		}
	}

	readPtr := func(secData []byte, secAddr uint64, relOff uint64) uint64 {
		vaddr := secAddr + relOff
		if addend, ok := relAddends[vaddr]; ok && addend != 0 {
			return addend
		}
		if ptrSize == 8 {
			return bo.Uint64(secData[relOff : relOff+8])
		}
		return uint64(bo.Uint32(secData[relOff : relOff+4]))
	}

	fnByAddr := make(map[uint64]int, len(res.Functions))
	for i, fn := range res.Functions {
		fnByAddr[fn.Offset] = i
	}
	seenBinding := make(map[string]bool)
	const maxRecoveredJNI = 512
	recovered := 0

	for _, sec := range ef.Sections {
		if sec == nil || sec.Size < 3*ptrSize || sec.Type == elf.SHT_NOBITS {
			continue
		}
		if sec.Name != ".data" && sec.Name != ".data.rel.ro" && sec.Name != ".data.rel.ro.local" &&
			!strings.HasPrefix(sec.Name, ".data.rel.ro.") && sec.Name != ".rodata" {
			continue
		}
		r := sec.Open()
		if r == nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(r, maxPureGoSectionBytes))
		if err != nil || uint64(len(data)) < 3*ptrSize {
			continue
		}

		for off := uint64(0); off+3*ptrSize <= uint64(len(data)) && recovered < maxRecoveredJNI; {
			namePtr := readPtr(data, sec.Addr, off)
			sigPtr := readPtr(data, sec.Addr, off+ptrSize)
			fnPtr := readPtr(data, sec.Addr, off+2*ptrSize)

			if !inText(fnPtr) {
				off += ptrSize
				continue
			}
			sig := readCStrAtVAddr(sigPtr)
			if !isValidJNISignature(sig) {
				off += ptrSize
				continue
			}
			name := readCStrAtVAddr(namePtr)
			if !isValidJavaMethodName(name) {
				off += ptrSize
				continue
			}

			key := fmt.Sprintf("%s|%s|%x", name, sig, fnPtr)
			if !seenBinding[key] {
				seenBinding[key] = true
				recovered++
				if idx, exists := fnByAddr[fnPtr]; exists {
					res.Functions[idx].IsJNI = true
					if res.Functions[idx].Signature == "" {
						res.Functions[idx].Signature = sig
					}
				} else if len(res.Functions) < maxExtractedFunctions {
					fnByAddr[fnPtr] = len(res.Functions)
					res.Functions = append(res.Functions, BinaryFunction{
						Name:      name,
						Addr:      fmt.Sprintf("0x%x", fnPtr),
						Offset:    fnPtr,
						Signature: sig,
						IsJNI:     true,
					})
				}
				res.XRefs = append(res.XRefs, BinaryXRef{
					From:     fmt.Sprintf("0x%x", sec.Addr+off),
					FromName: "JNINativeMethod",
					To:       fmt.Sprintf("0x%x", fnPtr),
					ToName:   name + sig,
					Type:     "JNI_REGISTER",
					Opcode:   fmt.Sprintf("RegisterNatives(%s, %s)", name, sig),
				})
			}
			off += 3 * ptrSize
		}
	}
}

func formatPureGoFunctionBytes(detail *FunctionDetail, startAddr uint64, rawBytes []byte, isARM64 bool, stringRegions []roStringRegion) {
	if len(rawBytes) == 0 {
		return
	}
	if isARM64 && len(rawBytes) >= 4 {
		alignedLen := (len(rawBytes) / 4) * 4
		lines := DisassembleARM64(rawBytes[:alignedLen], startAddr)

		// Annotate ADRP+ADD string XRefs and BL call targets inside this function.
		var adrpPage [32]uint64
		var adrpPC [32]uint64
		var adrpValid [32]bool
		for i := 0; i < len(lines); i++ {
			pc := startAddr + uint64(i*4)
			word := binary.LittleEndian.Uint32(rawBytes[i*4 : i*4+4])
			dec := DecodeARM64(pc, word)
			if dec.IsADRP && dec.Rd >= 0 && dec.Rd < 31 {
				adrpPage[dec.Rd] = dec.Target
				adrpPC[dec.Rd] = pc
				adrpValid[dec.Rd] = true
			} else if dec.IsAddImm && dec.Rn >= 0 && dec.Rn < 31 && adrpValid[dec.Rn] && pc-adrpPC[dec.Rn] <= 64 {
				target := adrpPage[dec.Rn] + dec.Imm
				if strVal, ok := lookupStringInRegions(stringRegions, target); ok {
					lines[i].Comment = fmt.Sprintf("%q", truncateXRefText(strVal, 64))
					detail.XRefsFrom = append(detail.XRefsFrom, BinaryXRef{
						From:     fmt.Sprintf("0x%x", pc),
						FromName: detail.Name,
						To:       fmt.Sprintf("0x%x", target),
						ToName:   strVal,
						Type:     "STR",
						Opcode:   dec.Text,
					})
				}
				if dec.Rd == dec.Rn {
					adrpValid[dec.Rn] = false
				}
			} else if dec.Type == "call" && dec.HasTarget {
				detail.XRefsFrom = append(detail.XRefsFrom, BinaryXRef{
					From:     fmt.Sprintf("0x%x", pc),
					FromName: detail.Name,
					To:       fmt.Sprintf("0x%x", dec.Target),
					Type:     "CALL",
					Opcode:   dec.Text,
				})
			} else if dec.Rd >= 0 && dec.Rd < 31 {
				adrpValid[dec.Rd] = false
			}
		}

		detail.DisasmLines = lines
		detail.Disasm = fmt.Sprintf("; pure-go arm64 disassembly @ 0x%x (%d raw bytes)\n%s",
			startAddr, len(rawBytes), FormatARM64Disasm(lines))
		return
	}
	detail.Disasm = fmt.Sprintf("; raw bytes @ 0x%x (%d bytes, install r2 to disassemble)\n%s",
		startAddr, len(rawBytes), hex.Dump(rawBytes))
}

func inspectFunctionPureGoELF(binaryPath, target string) (*FunctionDetail, error) {
	ef, err := elf.Open(binaryPath)
	if err != nil {
		return nil, fmt.Errorf("radare2 not available and pure-Go ELF open failed: %w", err)
	}
	defer ef.Close()

	cleanTarget := stripR2SymPrefix(target)
	targetAddr, isAddr := parseFunctionTargetAddr(target)

	var matched *elf.Symbol
	search := func(list []elf.Symbol) {
		for i := range list {
			s := list[i]
			if s.Section == elf.SHN_UNDEF {
				continue
			}
			if (isAddr && s.Value == targetAddr) || s.Name == target || s.Name == cleanTarget {
				cp := s
				matched = &cp
				return
			}
		}
	}
	if syms, err := ef.DynamicSymbols(); err == nil {
		search(syms)
	}
	if matched == nil {
		if syms, err := ef.Symbols(); err == nil {
			search(syms)
		}
	}

	var rawFile *os.File
	var rawSize int64
	if f, openErr := os.Open(binaryPath); openErr == nil {
		defer f.Close()
		rawFile = f
		if fi, statErr := f.Stat(); statErr == nil {
			rawSize = fi.Size()
		}
	}
	recoveredViaPTDyn := false
	if matched == nil && rawFile != nil && rawSize > 0 {
		ptRec := parsePTDynamicRecovery(ef, rawFile, rawSize)
		if len(ptRec.symbols) > 0 {
			search(ptRec.symbols)
			if matched != nil {
				recoveredViaPTDyn = true
			}
		}
	}

	isARM64 := ef.Machine == elf.EM_AARCH64
	stringRegions := collectELFStringRegions(ef)

	detail := &FunctionDetail{
		Name:      target,
		Engine:    EnginePureGoELF,
		XRefsTo:   []BinaryXRef{},
		XRefsFrom: []BinaryXRef{},
		Warnings:  []string{"radare2 (r2) not found; using pure-Go static disassembly (install radare2 for full pseudo-C pdg/pdc)"},
	}
	if recoveredViaPTDyn {
		detail.Warnings = append(detail.Warnings, "ELF section headers missing/tampered; recovered dynamic symbols via PT_DYNAMIC")
	}

	readELFBytesAt := func(addr uint64, secIdx elf.SectionIndex, wantLen uint64) []byte {
		if wantLen == 0 {
			wantLen = 128
		}
		if wantLen > 2048 {
			wantLen = 2048
		}
		if int(secIdx) > 0 && int(secIdx) < len(ef.Sections) {
			sec := ef.Sections[secIdx]
			if sec != nil && sec.Type != elf.SHT_NOBITS && addr >= sec.Addr && addr < sec.Addr+sec.Size {
				relOff := addr - sec.Addr
				readLen := wantLen
				if relOff+readLen > sec.Size {
					readLen = sec.Size - relOff
				}
				buf := make([]byte, readLen)
				n, readErr := sec.ReadAt(buf, int64(relOff))
				if n > 0 && (readErr == nil || errors.Is(readErr, io.EOF)) {
					return buf[:n]
				}
			}
		}
		for _, sec := range ef.Sections {
			if sec == nil || sec.Type == elf.SHT_NOBITS || sec.Size == 0 {
				continue
			}
			if addr >= sec.Addr && addr < sec.Addr+sec.Size {
				relOff := addr - sec.Addr
				readLen := wantLen
				if relOff+readLen > sec.Size {
					readLen = sec.Size - relOff
				}
				buf := make([]byte, readLen)
				n, readErr := sec.ReadAt(buf, int64(relOff))
				if n > 0 && (readErr == nil || errors.Is(readErr, io.EOF)) {
					return buf[:n]
				}
			}
		}
		if rawFile != nil && rawSize > 0 {
			mapper := newELFLoadMapper(ef.Progs, uint64(rawSize))
			if fileOff, avail, ok := mapper.vaddrSpanToFileOffset(addr); ok && avail > 0 {
				readLen := wantLen
				if readLen > avail {
					readLen = avail
				}
				if b := readUpToAt(rawFile, uint64(rawSize), fileOff, readLen); len(b) > 0 {
					return b
				}
			}
			// Raw file offset fallback for stripped binaries where caller supplied a file offset.
			if addr < uint64(rawSize) {
				if b := readUpToAt(rawFile, uint64(rawSize), addr, wantLen); len(b) > 0 {
					return b
				}
			}
		}
		return nil
	}

	if matched != nil {
		detail.Name = matched.Name
		detail.Addr = fmt.Sprintf("0x%x", matched.Value)
		detail.Size = matched.Size
		readLen := matched.Size
		if readLen == 0 {
			readLen = 128
		}
		if rawBytes := readELFBytesAt(matched.Value, matched.Section, readLen); len(rawBytes) > 0 {
			formatPureGoFunctionBytes(detail, matched.Value, rawBytes, isARM64, stringRegions)
		}
		return detail, nil
	}

	if isAddr {
		detail.Addr = fmt.Sprintf("0x%x", targetAddr)
		if rawBytes := readELFBytesAt(targetAddr, 0, 256); len(rawBytes) > 0 {
			detail.Size = uint64(len(rawBytes))
			formatPureGoFunctionBytes(detail, targetAddr, rawBytes, isARM64, stringRegions)
		}
		return detail, nil
	}
	return nil, fmt.Errorf("symbol %q not found in ELF %s (radare2 unavailable)", target, filepath.Base(binaryPath))
}

func inspectFunctionPureGoMachO(binaryPath, target string) (*FunctionDetail, error) {
	mf, closeFn, isFat, sliceCount, err := openMachOOrFat(binaryPath)
	if err != nil {
		return nil, fmt.Errorf("radare2 not available and pure-Go Mach-O open failed: %w", err)
	}
	defer closeFn()

	cleanTarget := stripR2SymPrefix(target)
	targetAddr, isAddr := parseFunctionTargetAddr(target)

	var matched *macho.Symbol
	if mf.Symtab != nil {
		for i := range mf.Symtab.Syms {
			s := mf.Symtab.Syms[i]
			if s.Sect == 0 || (s.Type&0xe0) != 0 {
				continue
			}
			noLead := strings.TrimPrefix(s.Name, "_")
			if (isAddr && s.Value == targetAddr) || s.Name == target || s.Name == cleanTarget || noLead == cleanTarget || noLead == target {
				cp := s
				matched = &cp
				break
			}
		}
	}

	isARM64 := mf.Cpu == macho.CpuArm64
	stringRegions := collectMachOStringRegions(mf)

	detail := &FunctionDetail{
		Name:      target,
		Engine:    EnginePureGoMO,
		XRefsTo:   []BinaryXRef{},
		XRefsFrom: []BinaryXRef{},
		Warnings:  []string{"radare2 (r2) not found; using pure-Go Mach-O static disassembly"},
	}
	if isFat {
		detail.Warnings = append(detail.Warnings, fmt.Sprintf("Universal Fat Mach-O (%d slices): inspected selected slice", sliceCount))
	}

	readMachOBytesAt := func(addr uint64, sectNum uint8, wantLen uint64) []byte {
		if wantLen == 0 {
			wantLen = 256
		}
		if wantLen > 2048 {
			wantLen = 2048
		}
		trySec := func(sec *macho.Section) []byte {
			if sec == nil || sec.Size == 0 || addr < sec.Addr || addr >= sec.Addr+sec.Size {
				return nil
			}
			relOff := addr - sec.Addr
			readLen := wantLen
			if relOff+readLen > sec.Size {
				readLen = sec.Size - relOff
			}
			buf := make([]byte, readLen)
			n, rerr := sec.ReadAt(buf, int64(relOff))
			if n > 0 && (rerr == nil || errors.Is(rerr, io.EOF)) {
				return buf[:n]
			}
			return nil
		}
		if sectNum > 0 && int(sectNum) <= len(mf.Sections) {
			if b := trySec(mf.Sections[sectNum-1]); len(b) > 0 {
				return b
			}
		}
		for _, sec := range mf.Sections {
			if b := trySec(sec); len(b) > 0 {
				return b
			}
		}
		// Raw file offset fallback for stripped thin Mach-O when caller passes file offset.
		if f, ferr := os.Open(binaryPath); ferr == nil {
			defer f.Close()
			if fi, serr := f.Stat(); serr == nil && addr < uint64(fi.Size()) {
				return readUpToAt(f, uint64(fi.Size()), addr, wantLen)
			}
		}
		return nil
	}

	if matched != nil {
		detail.Name = matched.Name
		detail.Addr = fmt.Sprintf("0x%x", matched.Value)
		if rawBytes := readMachOBytesAt(matched.Value, matched.Sect, 256); len(rawBytes) > 0 {
			detail.Size = uint64(len(rawBytes))
			formatPureGoFunctionBytes(detail, matched.Value, rawBytes, isARM64, stringRegions)
		}
		return detail, nil
	}

	if isAddr {
		detail.Addr = fmt.Sprintf("0x%x", targetAddr)
		if rawBytes := readMachOBytesAt(targetAddr, 0, 256); len(rawBytes) > 0 {
			detail.Size = uint64(len(rawBytes))
			formatPureGoFunctionBytes(detail, targetAddr, rawBytes, isARM64, stringRegions)
		}
		return detail, nil
	}

	return nil, fmt.Errorf("symbol %q not found in Mach-O %s (radare2 unavailable)", target, filepath.Base(binaryPath))
}

// BuiltinR2Projects returns built-in radare2 static-analysis starter projects.
func BuiltinR2Projects() []REProject {
	return []REProject{
		{
			ID:          "builtin:r2-jni-audit",
			Name:        "radare2 JNI & Crypto Audit",
			Engine:      EngineRadare2,
			Description: "Read-only radare2 command batch inspecting binary info, JNI exports, crypto imports, and signature-related strings.",
			Code:        "ij; iEj; iij; izz~sign",
			Builtin:     true,
			Tags:        []string{"radare2", "static", "jni", "elf"},
		},
	}
}

// GenerateR2Harness builds a read-only radare2 inspection script tailored to opts.
func GenerateR2Harness(opts GenerateOptions) *GeneratedHarness {
	binPath := firstNonEmpty(opts.BinaryPath, opts.SOFile, "/path/to/libnative.so")
	target := firstNonEmpty(opts.TargetAddr, opts.TargetSymbol, "JNI_OnLoad")
	if !safeFuncTargetRe.MatchString(target) {
		target = "JNI_OnLoad"
	}

	var cmds []string
	cmds = append(cmds, "ij", "iEj", "iij")
	if target != "" {
		cmds = append(cmds, fmt.Sprintf("s %s", target), "af", "pdf", "axtj", "axfj")
	}
	code := strings.Join(cmds, "; ")

	name := fmt.Sprintf("radare2 Inspect · %s", filepath.Base(binPath))
	desc := fmt.Sprintf("Read-only radare2 analysis commands targeting %s in %s.", target, filepath.Base(binPath))
	proj := REProject{
		Name:         name,
		Engine:       EngineRadare2,
		Description:  desc,
		BinaryPath:   binPath,
		APKPath:      opts.APKPath,
		TargetClass:  opts.TargetClass,
		TargetMethod: opts.TargetMethod,
		TargetSymbol: opts.TargetSymbol,
		TargetAddr:   opts.TargetAddr,
		Code:         code,
		Tags:         []string{"radare2", "generated", "static"},
	}

	return &GeneratedHarness{
		Name:         name,
		Engine:       EngineRadare2,
		Language:     "r2",
		FileName:     "inspect.r2",
		Description:  desc,
		Summary:      fmt.Sprintf("Generated radare2 read-only inspection script for %s (%s)", filepath.Base(binPath), target),
		Code:         code,
		Project:      proj,
		BinaryPath:   binPath,
		APKPath:      opts.APKPath,
		TargetClass:  opts.TargetClass,
		TargetMethod: opts.TargetMethod,
		TargetSymbol: opts.TargetSymbol,
		TargetAddr:   opts.TargetAddr,
		GeneratedAt:  nowRFC3339(),
	}
}

// --- Helpers ---------------------------------------------------------------

type asciiRun struct {
	offset int
	value  string
}

func extractASCIIPrintable(data []byte, minLen int) []asciiRun {
	if minLen <= 0 {
		minLen = minPrintableStringLen
	}
	var out []asciiRun
	start := -1
	flush := func(end int) {
		if start >= 0 && end-start >= minLen {
			out = append(out, asciiRun{offset: start, value: string(data[start:end])})
		}
		start = -1
	}
	for i, b := range data {
		if b >= 0x20 && b <= 0x7e {
			if start < 0 {
				start = i
			}
			continue
		}
		flush(i)
	}
	flush(len(data))
	return out
}

func elfMachineToArch(m elf.Machine) string {
	switch m {
	case elf.EM_AARCH64:
		return "aarch64"
	case elf.EM_ARM:
		return "arm"
	case elf.EM_X86_64:
		return "x86_64"
	case elf.EM_386:
		return "x86"
	case elf.EM_MIPS:
		return "mips"
	case elf.EM_RISCV:
		return "riscv"
	default:
		return strings.ToLower(strings.TrimPrefix(m.String(), "EM_"))
	}
}

func elfTypeToString(t elf.Type) string {
	return strings.TrimPrefix(t.String(), "ET_")
}

func elfOSABIToString(o elf.OSABI) string {
	switch o {
	case elf.ELFOSABI_NONE, elf.ELFOSABI_LINUX:
		return "linux"
	default:
		return strings.ToLower(strings.TrimPrefix(o.String(), "ELFOSABI_"))
	}
}

func elfSymTypeName(t elf.SymType) string {
	return strings.TrimPrefix(t.String(), "STT_")
}

func elfSymBindName(b elf.SymBind) string {
	return strings.TrimPrefix(b.String(), "STB_")
}

func normalizeArchName(arch string, bits int, machine string) string {
	a := strings.ToLower(strings.TrimSpace(arch))
	m := strings.ToLower(strings.TrimSpace(machine))
	switch {
	case a == "arm" && bits == 64:
		return "aarch64"
	case a == "x86" && bits == 64:
		return "x86_64"
	case strings.Contains(m, "aarch64"):
		return "aarch64"
	case a != "":
		return a
	default:
		return "unknown"
	}
}

func normalizeRELRO(raw string) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(low, "full"):
		return RELROFull
	case strings.Contains(low, "partial"):
		return RELROPartial
	case low == "no" || low == "none" || low == "false":
		return RELRONone
	default:
		return RELROUnknown
	}
}

func stripR2SymPrefix(name string) string {
	for _, p := range []string{"sym.imp.", "sym.", "fcn.", "reloc.", "imp."} {
		if strings.HasPrefix(name, p) {
			return strings.TrimPrefix(name, p)
		}
	}
	return name
}

func isJNISymbolName(name string) bool {
	return name == "JNI_OnLoad" || name == "JNI_OnUnload" || strings.HasPrefix(name, "Java_")
}

func parseHexUint64(s string) (uint64, bool) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		v, err := strconv.ParseUint(s[2:], 16, 64)
		return v, err == nil
	}
	return 0, false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
