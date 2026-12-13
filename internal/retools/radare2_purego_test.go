package retools

import (
	"bytes"
	"context"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDecodeARM64Instructions(t *testing.T) {
	cases := []struct {
		name     string
		pc       uint64
		word     uint32
		wantText string
		wantType string
	}{
		{
			name:     "NOP",
			pc:       0x1000,
			word:     0xd503201f,
			wantText: "nop",
			wantType: "nop",
		},
		{
			name:     "SVC #0",
			pc:       0x1004,
			word:     0xd4000001,
			wantText: "svc #0x0",
			wantType: "swi",
		},
		{
			name:     "SVC #0x80",
			pc:       0x1008,
			word:     0xd4001001,
			wantText: "svc #0x80",
			wantType: "swi",
		},
		{
			name:     "ADRP X0, #0x3000 (from pc=0x1008 -> page diff +2)",
			pc:       0x1008,
			word:     0xd0000000, // immlo=2 (bits 30:29=10 -> 0x40000000 | 0x90000000 = 0xd0000000)
			wantText: "adrp x0, #0x3000",
			wantType: "lea",
		},
		{
			name:     "ADR X1, #0x1014 (from pc=0x1000 -> +0x14)",
			pc:       0x1000,
			word:     0x100000a1, // immlo=0, immhi=5 => 5<<2 = 20 = 0x14
			wantText: "adr x1, #0x1014",
			wantType: "lea",
		},
		{
			name:     "ADD X0, X0, #0x10",
			pc:       0x100c,
			word:     0x91004000,
			wantText: "add x0, x0, #0x10",
			wantType: "add",
		},
		{
			name:     "SUB SP, SP, #0x20",
			pc:       0x1010,
			word:     0xd10083ff,
			wantText: "sub sp, sp, #0x20",
			wantType: "sub",
		},
		{
			name:     "ADD X0, X1, X2",
			pc:       0x1014,
			word:     0x8b020020,
			wantText: "add x0, x1, x2",
			wantType: "add",
		},
		{
			name:     "SUB W3, W4, W5, LSL #2",
			pc:       0x1018,
			word:     0x4b050883,
			wantText: "sub w3, w4, w5, lsl #2",
			wantType: "sub",
		},
		{
			name:     "MOVZ X0, #0x1234",
			pc:       0x101c,
			word:     0xd2824680,
			wantText: "movz x0, #0x1234",
			wantType: "mov",
		},
		{
			name:     "MOVK X0, #0x5678, LSL #16",
			pc:       0x1020,
			word:     0xf2aacf00,
			wantText: "movk x0, #0x5678, lsl #16",
			wantType: "mov",
		},
		{
			name:     "MOVN W1, #0x1",
			pc:       0x1024,
			word:     0x12800021,
			wantText: "movn w1, #0x1",
			wantType: "mov",
		},
		{
			name:     "BL #0x1100 (from pc=0x1028 -> +0xd8 = +54*4)",
			pc:       0x1028,
			word:     0x94000036,
			wantText: "bl #0x1100",
			wantType: "call",
		},
		{
			name:     "B #0x1000 (from pc=0x102c -> -0x2c = -11*4)",
			pc:       0x102c,
			word:     0x17fffff5,
			wantText: "b #0x1000",
			wantType: "jmp",
		},
		{
			name:     "B.EQ #0x1040 (from pc=0x1030 -> +0x10 = +4*4)",
			pc:       0x1030,
			word:     0x54000080,
			wantText: "b.eq #0x1040",
			wantType: "cjmp",
		},
		{
			name:     "CBZ X0, #0x1044 (from pc=0x1034 -> +0x10 = +4*4)",
			pc:       0x1034,
			word:     0xb4000080,
			wantText: "cbz x0, #0x1044",
			wantType: "cjmp",
		},
		{
			name:     "CBNZ W1, #0x1048 (from pc=0x1038 -> +0x10 = +4*4)",
			pc:       0x1038,
			word:     0x35000081,
			wantText: "cbnz w1, #0x1048",
			wantType: "cjmp",
		},
		{
			name:     "TBZ W2, #3, #0x104c (from pc=0x103c -> +0x10 = +4*4)",
			pc:       0x103c,
			word:     0x36180082,
			wantText: "tbz w2, #3, #0x104c",
			wantType: "cjmp",
		},
		{
			name:     "TBNZ X3, #33, #0x1050 (from pc=0x1040 -> +0x10 = +4*4)",
			pc:       0x1040,
			word:     0xb7080083,
			wantText: "tbnz x3, #33, #0x1050",
			wantType: "cjmp",
		},
		{
			name:     "BR X8",
			pc:       0x1044,
			word:     0xd61f0100,
			wantText: "br x8",
			wantType: "ujmp",
		},
		{
			name:     "BLR X9",
			pc:       0x1048,
			word:     0xd63f0120,
			wantText: "blr x9",
			wantType: "ucall",
		},
		{
			name:     "RET",
			pc:       0x104c,
			word:     0xd65f03c0,
			wantText: "ret",
			wantType: "ret",
		},
		{
			name:     "STP X29, X30, [SP, #-0x10]!",
			pc:       0x1050,
			word:     0xa9bf7bfd,
			wantText: "stp x29, x30, [sp, #-0x10]!",
			wantType: "store",
		},
		{
			name:     "LDP X29, X30, [SP], #0x10",
			pc:       0x1054,
			word:     0xa8c17bfd,
			wantText: "ldp x29, x30, [sp], #0x10",
			wantType: "load",
		},
		{
			name:     "STR X0, [SP, #0x10]",
			pc:       0x1058,
			word:     0xf9000be0,
			wantText: "str x0, [sp, #0x10]",
			wantType: "store",
		},
		{
			name:     "LDR X0, [X1, #0x8]!",
			pc:       0x105c,
			word:     0xf8408c20,
			wantText: "ldr x0, [x1, #0x8]!",
			wantType: "load",
		},
		{
			name:     "LDRB W0, [X1, #0x2]",
			pc:       0x1060,
			word:     0x39400820,
			wantText: "ldrb w0, [x1, #0x2]",
			wantType: "load",
		},
		{
			name:     "STRB W0, [X1], #0x1",
			pc:       0x1064,
			word:     0x38001420,
			wantText: "strb w0, [x1], #0x1",
			wantType: "store",
		},
		{
			name:     "LDRH W2, [X3, #0x4]",
			pc:       0x1068,
			word:     0x79400862,
			wantText: "ldrh w2, [x3, #0x4]",
			wantType: "load",
		},
		{
			name:     "STRH W2, [X3, #0x6]",
			pc:       0x106c,
			word:     0x79000c62,
			wantText: "strh w2, [x3, #0x6]",
			wantType: "store",
		},
		{
			name:     "LDR X4, literal #0x1080 (from pc=0x1070 -> +0x10 = +4*4)",
			pc:       0x1070,
			word:     0x58000084,
			wantText: "ldr x4, #0x1080",
			wantType: "load",
		},
		{
			name:     "AND X0, X1, X2",
			pc:       0x1074,
			word:     0x8a020020,
			wantText: "and x0, x1, x2",
			wantType: "logic",
		},
		{
			name:     "ORR X0, X1, X2",
			pc:       0x1078,
			word:     0xaa020020,
			wantText: "orr x0, x1, x2",
			wantType: "logic",
		},
		{
			name:     "MOV X0, X1 (ORR X0, XZR, X1)",
			pc:       0x107c,
			word:     0xaa0103e0,
			wantText: "mov x0, x1",
			wantType: "mov",
		},
		{
			name:     "EOR X0, X1, X2",
			pc:       0x1080,
			word:     0xca020020,
			wantText: "eor x0, x1, x2",
			wantType: "logic",
		},
		{
			name:     "BIC X0, X1, X2",
			pc:       0x1084,
			word:     0x8a220020,
			wantText: "bic x0, x1, x2",
			wantType: "logic",
		},
		{
			name:     "LSL X0, X1, #4 (UBFM X0, X1, #60, #59)",
			pc:       0x1088,
			word:     0xd37cec20,
			wantText: "lsl x0, x1, #4",
			wantType: "logic",
		},
		{
			name:     "LSR X0, X1, #4 (UBFM X0, X1, #4, #63)",
			pc:       0x108c,
			word:     0xd344fc20,
			wantText: "lsr x0, x1, #4",
			wantType: "logic",
		},
		{
			name:     "ASR X0, X1, #4 (SBFM X0, X1, #4, #63)",
			pc:       0x1090,
			word:     0x9344fc20,
			wantText: "asr x0, x1, #4",
			wantType: "logic",
		},
		{
			name:     "LSL X0, X1, X2 (LSLV)",
			pc:       0x1094,
			word:     0x9ac22020,
			wantText: "lsl x0, x1, x2",
			wantType: "logic",
		},
		{
			name:     "CMP X0, #0x1",
			pc:       0x1098,
			word:     0xf100041f,
			wantText: "cmp x0, #0x1",
			wantType: "cmp",
		},
		{
			name:     "CMN X0, #0x1",
			pc:       0x109c,
			word:     0xb100041f,
			wantText: "cmn x0, #0x1",
			wantType: "cmp",
		},
		{
			name:     "TST X0, X1",
			pc:       0x10a0,
			word:     0xea01001f,
			wantText: "tst x0, x1",
			wantType: "cmp",
		},
		{
			name:     "CSEL X0, X1, X2, EQ",
			pc:       0x10a4,
			word:     0x9a820020,
			wantText: "csel x0, x1, x2, eq",
			wantType: "cmov",
		},
		{
			name:     "Fallback .word for SIMD/unallocated",
			pc:       0x10a8,
			word:     0x00000000,
			wantText: ".word 0x00000000",
			wantType: "word",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := DecodeARM64(tc.pc, tc.word)
			if got.Text != tc.wantText {
				t.Errorf("DecodeARM64(0x%x, 0x%08x).Text = %q, want %q", tc.pc, tc.word, got.Text, tc.wantText)
			}
			if got.Type != tc.wantType {
				t.Errorf("DecodeARM64(0x%x, 0x%08x).Type = %q, want %q", tc.pc, tc.word, got.Type, tc.wantType)
			}
		})
	}
}

// buildARM64RichELF64 constructs a valid ELF64 AArch64 shared library containing:
// - .text with real ARM64 instructions including ADRP+ADD referencing .rodata
// - .rodata with printable strings (URL + JNI method name + JNI signature)
// - .data.rel.ro with a JNINativeMethod table (inline + one .rela.dyn RELATIVE entry)
// - .dynsym + .dynstr with exported symbols
func buildARM64RichELF64(t *testing.T, machine elf.Machine) []byte {
	t.Helper()

	const (
		textVAddr    = uint64(0x1000)
		rodataVAddr  = uint64(0x3000)
		dataRelVAddr = uint64(0x4000)
		relaDynVAddr = uint64(0x5000)
		dynsymVAddr  = uint64(0x6000)
		dynstrVAddr  = uint64(0x7000)
	)

	// .rodata layout at 0x3000:
	var rodata bytes.Buffer
	rodata.Write(make([]byte, 0x10)) // padding so first string is at 0x3010
	urlOff := rodata.Len()
	rodata.WriteString("https://api.example.com/v2/sign")
	rodata.WriteByte(0)
	jniName1Off := rodata.Len()
	rodata.WriteString("nativeSign")
	rodata.WriteByte(0)
	jniSig1Off := rodata.Len()
	rodata.WriteString("(Ljava/lang/String;)Ljava/lang/String;")
	rodata.WriteByte(0)
	jniName2Off := rodata.Len()
	rodata.WriteString("verifyToken")
	rodata.WriteByte(0)
	jniSig2Off := rodata.Len()
	rodata.WriteString("([BI)Z")
	rodata.WriteByte(0)

	// .text layout at 0x1000:
	// 0x1000: JNI_OnLoad (24 bytes):
	//   stp x29, x30, [sp, #-0x10]!  (0xa9bf7bfd)
	//   adrp x0, #0x3000             (page(0x1004)=0x1000 -> +2 pages -> 0xd0000000)
	//   add x0, x0, #0x10            (0x91004000) -> resolves to 0x3010 ("https://api.example.com/v2/sign")
	//   bl #0x1020                   (from 0x100c -> +0x14 = +5*4 -> 0x94000005)
	//   ldp x29, x30, [sp], #0x10    (0xa8c17bfd)
	//   ret                          (0xd65f03c0)
	// 0x1018: nop, nop (padding to 0x1020)
	// 0x1020: stripped nativeSign target (12 bytes):
	//   movz x0, #0x42               (0xd2800840)
	//   nop                          (0xd503201f)
	//   ret                          (0xd65f03c0)
	// 0x102c: stripped verifyToken target (8 bytes):
	//   movz x0, #0x1                (0xd2800020)
	//   ret                          (0xd65f03c0)
	insns := []uint32{
		0xa9bf7bfd,
		0xd0000000,
		0x91004000,
		0x94000005,
		0xa8c17bfd,
		0xd65f03c0,
		0xd503201f,
		0xd503201f,
		0xd2800840,
		0xd503201f,
		0xd65f03c0,
		0xd2800020,
		0xd65f03c0,
	}
	var textBuf bytes.Buffer
	for _, w := range insns {
		_ = binary.Write(&textBuf, binary.LittleEndian, w)
	}

	// .data.rel.ro at 0x4000: two JNINativeMethod entries (24 bytes each = 48 bytes)
	// Entry 0: inline pointers (nativeSign -> 0x1020)
	// Entry 1: zeroed inline, resolved via .rela.dyn R_AARCH64_RELATIVE (verifyToken -> 0x102c)
	var dataRel bytes.Buffer
	_ = binary.Write(&dataRel, binary.LittleEndian, rodataVAddr+uint64(jniName1Off))
	_ = binary.Write(&dataRel, binary.LittleEndian, rodataVAddr+uint64(jniSig1Off))
	_ = binary.Write(&dataRel, binary.LittleEndian, uint64(0x1020))
	_ = binary.Write(&dataRel, binary.LittleEndian, uint64(0))
	_ = binary.Write(&dataRel, binary.LittleEndian, uint64(0))
	_ = binary.Write(&dataRel, binary.LittleEndian, uint64(0))

	// .rela.dyn at 0x5000: 3 R_AARCH64_RELATIVE (type 1027) relocations for Entry 1
	var relaDyn bytes.Buffer
	writeRela := func(rOff, addend uint64) {
		_ = binary.Write(&relaDyn, binary.LittleEndian, rOff)
		_ = binary.Write(&relaDyn, binary.LittleEndian, uint64(1027)) // R_AARCH64_RELATIVE
		_ = binary.Write(&relaDyn, binary.LittleEndian, addend)
	}
	writeRela(dataRelVAddr+24, rodataVAddr+uint64(jniName2Off))
	writeRela(dataRelVAddr+32, rodataVAddr+uint64(jniSig2Off))
	writeRela(dataRelVAddr+40, uint64(0x102c))

	// .dynstr & .dynsym
	var dynstr bytes.Buffer
	dynstr.WriteByte(0)
	jniOnLoadStrOff := uint32(dynstr.Len())
	dynstr.WriteString("JNI_OnLoad")
	dynstr.WriteByte(0)

	var dynsym bytes.Buffer
	dynsym.Write(make([]byte, 24)) // STN_UNDEF
	_ = binary.Write(&dynsym, binary.LittleEndian, elf.Sym64{
		Name:  jniOnLoadStrOff,
		Info:  elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC),
		Shndx: 1, // .text
		Value: textVAddr,
		Size:  24,
	})

	// .shstrtab
	var shstr bytes.Buffer
	shstr.WriteByte(0)
	addShName := func(s string) uint32 {
		off := uint32(shstr.Len())
		shstr.WriteString(s)
		shstr.WriteByte(0)
		return off
	}
	nmText := addShName(".text")
	nmRodata := addShName(".rodata")
	nmDataRel := addShName(".data.rel.ro")
	nmRelaDyn := addShName(".rela.dyn")
	nmDynsym := addShName(".dynsym")
	nmDynstr := addShName(".dynstr")
	nmShstr := addShName(".shstrtab")

	// Assemble file layout
	const ehdrSize = 64
	align16 := func(n int) int { return (n + 15) &^ 15 }

	var file bytes.Buffer
	file.Write(make([]byte, ehdrSize))

	appendSec := func(b []byte) (uint64, uint64) {
		for file.Len() < align16(file.Len()) {
			file.WriteByte(0)
		}
		off := uint64(file.Len())
		file.Write(b)
		return off, uint64(len(b))
	}

	textOff, textSz := appendSec(textBuf.Bytes())
	rodataOff, rodataSz := appendSec(rodata.Bytes())
	dataRelOff, dataRelSz := appendSec(dataRel.Bytes())
	relaOff, relaSz := appendSec(relaDyn.Bytes())
	dynsymOff, dynsymSz := appendSec(dynsym.Bytes())
	dynstrOff, dynstrSz := appendSec(dynstr.Bytes())
	shstrOff, shstrSz := appendSec(shstr.Bytes())

	for file.Len() < align16(file.Len()) {
		file.WriteByte(0)
	}
	shOff := uint64(file.Len())

	secs := []elf.Section64{
		{}, // 0: SHT_NULL
		{Name: nmText, Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC | elf.SHF_EXECINSTR), Addr: textVAddr, Off: textOff, Size: textSz, Addralign: 4},
		{Name: nmRodata, Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC), Addr: rodataVAddr, Off: rodataOff, Size: rodataSz, Addralign: 1},
		{Name: nmDataRel, Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC | elf.SHF_WRITE), Addr: dataRelVAddr, Off: dataRelOff, Size: dataRelSz, Addralign: 8},
		{Name: nmRelaDyn, Type: uint32(elf.SHT_RELA), Flags: uint64(elf.SHF_ALLOC), Addr: relaDynVAddr, Off: relaOff, Size: relaSz, Entsize: 24, Addralign: 8},
		{Name: nmDynsym, Type: uint32(elf.SHT_DYNSYM), Flags: uint64(elf.SHF_ALLOC), Addr: dynsymVAddr, Off: dynsymOff, Size: dynsymSz, Link: 6, Entsize: 24, Addralign: 8},
		{Name: nmDynstr, Type: uint32(elf.SHT_STRTAB), Flags: uint64(elf.SHF_ALLOC), Addr: dynstrVAddr, Off: dynstrOff, Size: dynstrSz, Addralign: 1},
		{Name: nmShstr, Type: uint32(elf.SHT_STRTAB), Off: shstrOff, Size: shstrSz, Addralign: 1},
	}
	for _, s := range secs {
		_ = binary.Write(&file, binary.LittleEndian, s)
	}

	raw := file.Bytes()
	ehdr := elf.Header64{
		Ident:     [16]byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)},
		Type:      uint16(elf.ET_DYN),
		Machine:   uint16(machine),
		Version:   uint32(elf.EV_CURRENT),
		Entry:     textVAddr,
		Shoff:     shOff,
		Ehsize:    ehdrSize,
		Shentsize: 64,
		Shnum:     uint16(len(secs)),
		Shstrndx:  7,
	}
	var hdrBuf bytes.Buffer
	_ = binary.Write(&hdrBuf, binary.LittleEndian, ehdr)
	copy(raw[:ehdrSize], hdrBuf.Bytes())
	_ = urlOff
	return raw
}

func TestAnalyzeAndInspectPureGoARM64ELF_DisasmXRefsAndRegisterNatives(t *testing.T) {
	dir := t.TempDir()
	missingR2 := filepath.Join(dir, "missing-r2")
	soPath := filepath.Join(dir, "libnative_arm64.so")

	if err := os.WriteFile(soPath, buildARM64RichELF64(t, elf.EM_AARCH64), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := AnalyzeBinary(context.Background(), soPath, missingR2)
	if err != nil {
		t.Fatalf("AnalyzeBinary(ARM64 ELF) failed: %v", err)
	}
	if res.Engine != EnginePureGoELF || res.Arch != "aarch64" {
		t.Fatalf("unexpected engine/arch: %s / %s", res.Engine, res.Arch)
	}

	// 1. Verify ADRP+ADD string XRef into .rodata
	foundStrXRef := false
	foundJNI1 := false
	foundJNI2 := false
	for _, xr := range res.XRefs {
		if xr.Type == "STR" && xr.ToName == "https://api.example.com/v2/sign" && xr.FromName == "JNI_OnLoad" {
			foundStrXRef = true
		}
		if xr.Type == "JNI_REGISTER" && xr.To == "0x1020" && strings.Contains(xr.ToName, "nativeSign(Ljava/lang/String;)Ljava/lang/String;") {
			foundJNI1 = true
		}
		if xr.Type == "JNI_REGISTER" && xr.To == "0x102c" && strings.Contains(xr.ToName, "verifyToken([BI)Z") {
			foundJNI2 = true
		}
	}
	if !foundStrXRef {
		t.Errorf("expected ADRP+ADD string XRef to https://api.example.com/v2/sign; got XRefs=%+v", res.XRefs)
	}
	if !foundJNI1 || !foundJNI2 {
		t.Errorf("expected both inline and RELA RegisterNatives JNI_REGISTER XRefs (found1=%v found2=%v); XRefs=%+v", foundJNI1, foundJNI2, res.XRefs)
	}

	// Verify RegisterNatives functions surfaced in res.Functions
	fnMap := make(map[string]BinaryFunction)
	for _, fn := range res.Functions {
		fnMap[fn.Name] = fn
	}
	if fn, ok := fnMap["nativeSign"]; !ok || !fn.IsJNI || fn.Signature != "(Ljava/lang/String;)Ljava/lang/String;" || fn.Addr != "0x1020" {
		t.Errorf("expected recovered JNI function nativeSign, got %+v", fnMap["nativeSign"])
	}
	if fn, ok := fnMap["verifyToken"]; !ok || !fn.IsJNI || fn.Signature != "([BI)Z" || fn.Addr != "0x102c" {
		t.Errorf("expected recovered RELA JNI function verifyToken, got %+v", fnMap["verifyToken"])
	}

	// 2. Inspect named symbol -> real ARM64 disassembly + DisasmLines + XRefsFrom
	detail, err := InspectFunction(context.Background(), soPath, "JNI_OnLoad", missingR2)
	if err != nil {
		t.Fatalf("InspectFunction(JNI_OnLoad) failed: %v", err)
	}
	if len(detail.DisasmLines) != 6 {
		t.Fatalf("expected 6 ARM64 disasm lines for JNI_OnLoad, got %d:\n%s", len(detail.DisasmLines), detail.Disasm)
	}
	for _, want := range []string{"stp x29, x30, [sp, #-0x10]!", "adrp x0, #0x3000", "add x0, x0, #0x10", "bl #0x1020", "ldp x29, x30, [sp], #0x10", "ret"} {
		if !strings.Contains(detail.Disasm, want) {
			t.Errorf("expected %q in ARM64 disassembly:\n%s", want, detail.Disasm)
		}
	}
	if !strings.Contains(detail.Disasm, "https://api.example.com/v2/sign") {
		t.Errorf("expected inline string comment in ARM64 disassembly:\n%s", detail.Disasm)
	}
	if len(detail.XRefsFrom) < 2 {
		t.Errorf("expected STR and CALL XRefsFrom, got %+v", detail.XRefsFrom)
	}

	// 3. Inspect stripped raw hex address (`0x1020` and `sub_1020`)
	for _, target := range []string{"0x1020", "sub_1020"} {
		rawDet, err := InspectFunction(context.Background(), soPath, target, missingR2)
		if err != nil {
			t.Fatalf("InspectFunction(%s) failed: %v", target, err)
		}
		if rawDet.Addr != "0x1020" || !strings.Contains(rawDet.Disasm, "movz x0, #0x42") {
			t.Errorf("InspectFunction(%s) expected ARM64 disasm at 0x1020, got addr=%s disasm:\n%s", target, rawDet.Addr, rawDet.Disasm)
		}
	}

	// 4. Non-ARM64 ELF (x86_64) keeps hex.Dump fallback
	x86Path := filepath.Join(dir, "libnative_x86_64.so")
	if err := os.WriteFile(x86Path, buildARM64RichELF64(t, elf.EM_X86_64), 0o644); err != nil {
		t.Fatal(err)
	}
	x86Det, err := InspectFunction(context.Background(), x86Path, "JNI_OnLoad", missingR2)
	if err != nil {
		t.Fatalf("InspectFunction(x86_64 ELF) failed: %v", err)
	}
	if !strings.Contains(x86Det.Disasm, "raw bytes") || len(x86Det.DisasmLines) != 0 {
		t.Errorf("expected hex dump fallback for x86_64, got lines=%d disasm:\n%s", len(x86Det.DisasmLines), x86Det.Disasm)
	}
}

// buildSynthMachO64 creates a minimal valid 64-bit Mach-O with __TEXT,__text,
// __TEXT,__cstring, and LC_SYMTAB.
func buildSynthMachO64(t *testing.T, cpu macho.Cpu, textCode []byte, cstring string, symName string) []byte {
	t.Helper()

	const (
		lcSegment64 = uint32(0x19)
		lcSymtab    = uint32(0x02)
		hdrSize     = 32
		segCmdSize  = 72 + 2*80 // segment_command_64 + 2 section_64
		symCmdSize  = 24
		cmdSize     = segCmdSize + symCmdSize
		textFileOff = 0x1000
		textVMAddr  = uint64(0x100001000)
		cstrFileOff = 0x2000
		cstrVMAddr  = uint64(0x100002000)
		symFileOff  = 0x3000
	)

	cstrBytes := append([]byte(cstring), 0)
	strtab := append([]byte{0}, append([]byte(symName), 0)...)
	strFileOff := symFileOff + 16 // 1 nlist_64 (16 bytes)

	totalSize := strFileOff + len(strtab)
	buf := make([]byte, totalSize)
	le := binary.LittleEndian

	// mach_header_64
	le.PutUint32(buf[0:4], macho.Magic64)
	le.PutUint32(buf[4:8], uint32(cpu))
	le.PutUint32(buf[8:12], 0)
	le.PutUint32(buf[12:16], uint32(macho.TypeExec))
	le.PutUint32(buf[16:20], 2) // ncmds
	le.PutUint32(buf[20:24], cmdSize)
	le.PutUint32(buf[24:28], macho.FlagPIE)

	// LC_SEGMENT_64 __TEXT
	off := hdrSize
	le.PutUint32(buf[off:off+4], lcSegment64)
	le.PutUint32(buf[off+4:off+8], segCmdSize)
	copy(buf[off+8:off+24], "__TEXT")
	le.PutUint64(buf[off+24:off+32], 0x100000000) // vmaddr
	le.PutUint64(buf[off+32:off+40], 0x4000)      // vmsize
	le.PutUint64(buf[off+40:off+48], 0)           // fileoff
	le.PutUint64(buf[off+48:off+56], 0x3000)      // filesize
	le.PutUint32(buf[off+56:off+60], 7)           // maxprot
	le.PutUint32(buf[off+60:off+64], 5)           // initprot
	le.PutUint32(buf[off+64:off+68], 2)           // nsects
	off += 72

	// Section 1: __text
	copy(buf[off:off+16], "__text")
	copy(buf[off+16:off+32], "__TEXT")
	le.PutUint64(buf[off+32:off+40], textVMAddr)
	le.PutUint64(buf[off+40:off+48], uint64(len(textCode)))
	le.PutUint32(buf[off+48:off+52], textFileOff)
	le.PutUint32(buf[off+52:off+56], 2)
	off += 80

	// Section 2: __cstring
	copy(buf[off:off+16], "__cstring")
	copy(buf[off+16:off+32], "__TEXT")
	le.PutUint64(buf[off+32:off+40], cstrVMAddr)
	le.PutUint64(buf[off+40:off+48], uint64(len(cstrBytes)))
	le.PutUint32(buf[off+48:off+52], cstrFileOff)
	off += 80

	// LC_SYMTAB
	le.PutUint32(buf[off:off+4], lcSymtab)
	le.PutUint32(buf[off+4:off+8], symCmdSize)
	le.PutUint32(buf[off+8:off+12], symFileOff)
	le.PutUint32(buf[off+12:off+16], 1)
	le.PutUint32(buf[off+16:off+20], uint32(strFileOff))
	le.PutUint32(buf[off+20:off+24], uint32(len(strtab)))

	// Copy payloads
	copy(buf[textFileOff:], textCode)
	copy(buf[cstrFileOff:], cstrBytes)

	// nlist_64: n_strx=1, n_type=0x0f (N_EXT|N_SECT), n_sect=1, n_desc=0, n_value=textVMAddr
	le.PutUint32(buf[symFileOff:symFileOff+4], 1)
	buf[symFileOff+4] = 0x0f
	buf[symFileOff+5] = 1
	le.PutUint16(buf[symFileOff+6:symFileOff+8], 0)
	le.PutUint64(buf[symFileOff+8:symFileOff+16], textVMAddr)

	copy(buf[strFileOff:], strtab)
	return buf
}

func buildUniversalFatMachO(t *testing.T, sliceA []byte, cpuA macho.Cpu, sliceB []byte, cpuB macho.Cpu) []byte {
	t.Helper()
	// Fat header is big-endian: magic (4) + nfat_arch (4) + 2 * fat_arch (20 bytes each) = 48 bytes
	const offA = uint32(0x1000)
	offB := uint32((int(offA) + len(sliceA) + 0xfff) &^ 0xfff)
	total := int(offB) + len(sliceB)
	out := make([]byte, total)
	be := binary.BigEndian

	be.PutUint32(out[0:4], macho.MagicFat)
	be.PutUint32(out[4:8], 2)

	// Arch 0 (sliceA)
	be.PutUint32(out[8:12], uint32(cpuA))
	be.PutUint32(out[12:16], 0)
	be.PutUint32(out[16:20], offA)
	be.PutUint32(out[20:24], uint32(len(sliceA)))
	be.PutUint32(out[24:28], 12)

	// Arch 1 (sliceB)
	be.PutUint32(out[28:32], uint32(cpuB))
	be.PutUint32(out[32:36], 0)
	be.PutUint32(out[36:40], offB)
	be.PutUint32(out[40:44], uint32(len(sliceB)))
	be.PutUint32(out[44:48], 12)

	copy(out[offA:], sliceA)
	copy(out[offB:], sliceB)
	return out
}

func TestAnalyzeAndInspectUniversalFatMachO_PicksARM64AndDisassembles(t *testing.T) {
	dir := t.TempDir()
	missingR2 := filepath.Join(dir, "missing-r2")

	// ARM64 code at 0x100001000:
	//   adrp x0, #0x100002000 (+1 page => immlo=1 -> 0xb0000000)
	//   add x0, x0, #0x0      (0x91000000)
	//   ret                   (0xd65f03c0)
	var armCode bytes.Buffer
	for _, w := range []uint32{0xb0000000, 0x91000000, 0xd65f03c0} {
		_ = binary.Write(&armCode, binary.LittleEndian, w)
	}
	x86Code := []byte{0x55, 0x48, 0x89, 0xe5, 0xc3}

	x86Slice := buildSynthMachO64(t, macho.CpuAmd64, x86Code, "x86_unused_string", "_x86_sign")
	armSlice := buildSynthMachO64(t, macho.CpuArm64, armCode.Bytes(), "ios_universal_sign_secret", "_ios_sign_token")

	// Place x86_64 slice FIRST to verify Fat Mach-O prefers arm64 slice!
	fatBytes := buildUniversalFatMachO(t, x86Slice, macho.CpuAmd64, armSlice, macho.CpuArm64)
	fatPath := filepath.Join(dir, "UniversalSigner")
	if err := os.WriteFile(fatPath, fatBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := AnalyzeBinary(context.Background(), fatPath, missingR2)
	if err != nil {
		t.Fatalf("AnalyzeBinary(Fat Mach-O) failed: %v", err)
	}
	if res.Engine != EnginePureGoMO || res.Arch != "aarch64" || res.BinaryType != "FAT_UNIVERSAL" {
		t.Fatalf("expected pure-go-macho aarch64 FAT_UNIVERSAL, got engine=%s arch=%s type=%s", res.Engine, res.Arch, res.BinaryType)
	}
	foundXRef := false
	for _, xr := range res.XRefs {
		if xr.Type == "STR" && xr.ToName == "ios_universal_sign_secret" {
			foundXRef = true
		}
	}
	if !foundXRef {
		t.Errorf("expected ARM64 ADRP+ADD XRef to ios_universal_sign_secret in Fat Mach-O; got XRefs=%+v", res.XRefs)
	}

	// Inspect by symbol name (without leading underscore)
	det, err := InspectFunction(context.Background(), fatPath, "ios_sign_token", missingR2)
	if err != nil {
		t.Fatalf("InspectFunction(Fat Mach-O symbol) failed: %v", err)
	}
	if det.Engine != EnginePureGoMO || det.Name != "_ios_sign_token" || !strings.Contains(det.Disasm, "adrp x0, #0x100002000") || !strings.Contains(det.Disasm, "ret") {
		t.Errorf("unexpected Fat Mach-O InspectFunction detail: %+v", det)
	}

	// Inspect by raw hex address (`sub_100001000`)
	detAddr, err := InspectFunction(context.Background(), fatPath, "sub_100001000", missingR2)
	if err != nil {
		t.Fatalf("InspectFunction(Fat Mach-O sub_addr) failed: %v", err)
	}
	if detAddr.Addr != "0x100001000" || !strings.Contains(detAddr.Disasm, "adrp x0, #0x100002000") {
		t.Errorf("unexpected Fat Mach-O raw addr disasm: %+v", detAddr)
	}
}

type synthPEExportSpec struct {
	name      string
	rva       uint32
	forwarder string
	ordinalNo bool // if true, export by ordinal only (no name entry)
}

type synthPEImportDLL struct {
	dll              string
	funcs            []string // "#42" encodes ordinal 42
	useFirstThunkOly bool
}

type synthPEConfig struct {
	machine            uint16
	is32               bool
	imageBase          uint64
	characteristics    uint16
	dllCharacteristics uint16
	signed             bool
	dotnet             bool
	entryRVA           uint32
	textCode           []byte
	rdataPrefix        []byte // optional raw bytes placed at start of .rdata (e.g. for ARM64 ADRP+ADD)
	asciiStrings       []string
	utf16Strings       []string
	exports            []synthPEExportSpec
	imports            []synthPEImportDLL
	dataPayload        []byte
}

func alignUpPE(n, align int) int {
	if align <= 1 {
		return n
	}
	return (n + align - 1) &^ (align - 1)
}

func encodeUTF16LEString(s string) []byte {
	out := make([]byte, (len(s)+1)*2)
	for i := 0; i < len(s); i++ {
		out[i*2] = s[i]
		out[i*2+1] = 0
	}
	return out
}

// buildSynthPE constructs a valid PE32 or PE32+ binary in memory with .text,
// .rdata (exports, imports, ASCII & UTF-16LE strings), .data, and optional
// Authenticode certificate table and .NET CLR header descriptor.
func buildSynthPE(t *testing.T, cfg synthPEConfig) []byte {
	t.Helper()

	const (
		fileAlign  = 0x200
		sectAlign  = 0x1000
		textRVA    = uint32(0x1000)
		rdataRVA   = uint32(0x2000)
		dataRVA    = uint32(0x3000)
		peSigOff   = 0x80
		hdrRawSize = 0x400
	)

	le := binary.LittleEndian

	// Build .rdata contents starting at rdataRVA.
	var rdata bytes.Buffer
	alignRdata := func(a int) {
		for rdata.Len()%a != 0 {
			rdata.WriteByte(0)
		}
	}
	writeRdataCString := func(s string) uint32 {
		rva := rdataRVA + uint32(rdata.Len())
		rdata.WriteString(s)
		rdata.WriteByte(0)
		return rva
	}

	if len(cfg.rdataPrefix) > 0 {
		rdata.Write(cfg.rdataPrefix)
	}
	alignRdata(4)

	for _, s := range cfg.asciiStrings {
		writeRdataCString(s)
	}
	alignRdata(2)
	for _, s := range cfg.utf16Strings {
		rdata.Write(encodeUTF16LEString(s))
	}
	alignRdata(8)

	// Build Export Directory inside .rdata.
	var expDir pe.DataDirectory
	if len(cfg.exports) > 0 {
		expStartOff := rdata.Len()
		expDir.VirtualAddress = rdataRVA + uint32(expStartOff)

		// Reserve 40 bytes for IMAGE_EXPORT_DIRECTORY (patched after tables are laid out).
		rdata.Write(make([]byte, 40))

		dllNameRVA := writeRdataCString("synth_retools.dll")
		alignRdata(4)

		eatRVAs := make([]uint32, len(cfg.exports))
		type namedPair struct {
			nameRVA uint32
			ordIdx  uint16
		}
		var named []namedPair
		for idx, ex := range cfg.exports {
			if ex.forwarder != "" {
				eatRVAs[idx] = writeRdataCString(ex.forwarder)
			} else {
				eatRVAs[idx] = ex.rva
			}
			if !ex.ordinalNo && ex.name != "" {
				named = append(named, namedPair{
					nameRVA: writeRdataCString(ex.name),
					ordIdx:  uint16(idx),
				})
			}
		}
		alignRdata(4)

		addrFuncsRVA := rdataRVA + uint32(rdata.Len())
		for _, rva := range eatRVAs {
			_ = binary.Write(&rdata, le, rva)
		}

		var addrNamesRVA, addrOrdsRVA uint32
		if len(named) > 0 {
			addrNamesRVA = rdataRVA + uint32(rdata.Len())
			for _, np := range named {
				_ = binary.Write(&rdata, le, np.nameRVA)
			}
			addrOrdsRVA = rdataRVA + uint32(rdata.Len())
			for _, np := range named {
				_ = binary.Write(&rdata, le, np.ordIdx)
			}
		}

		expDir.Size = uint32(rdata.Len() - expStartOff)

		// Patch IMAGE_EXPORT_DIRECTORY header.
		rb := rdata.Bytes()
		le.PutUint32(rb[expStartOff+12:expStartOff+16], dllNameRVA)
		le.PutUint32(rb[expStartOff+16:expStartOff+20], 1) // Base ordinal
		le.PutUint32(rb[expStartOff+20:expStartOff+24], uint32(len(eatRVAs)))
		le.PutUint32(rb[expStartOff+24:expStartOff+28], uint32(len(named)))
		le.PutUint32(rb[expStartOff+28:expStartOff+32], addrFuncsRVA)
		le.PutUint32(rb[expStartOff+32:expStartOff+36], addrNamesRVA)
		le.PutUint32(rb[expStartOff+36:expStartOff+40], addrOrdsRVA)
	}

	alignRdata(8)

	// Build Import Directory inside .rdata.
	var impDir pe.DataDirectory
	if len(cfg.imports) > 0 {
		impStartOff := rdata.Len()
		impDir.VirtualAddress = rdataRVA + uint32(impStartOff)
		// Reserve (len(imports)+1) * 20 bytes for IMAGE_IMPORT_DESCRIPTOR array.
		descCount := len(cfg.imports) + 1
		rdata.Write(make([]byte, descCount*20))

		type builtImpDesc struct {
			origFirstThunk uint32
			nameRVA        uint32
			firstThunk     uint32
		}
		builtDescs := make([]builtImpDesc, len(cfg.imports))

		for i, dllSpec := range cfg.imports {
			dllNameRVA := writeRdataCString(dllSpec.dll)
			alignRdata(2)

			var thunkVals []uint64
			for _, fn := range dllSpec.funcs {
				if strings.HasPrefix(fn, "#") {
					var ord uint64
					for k := 1; k < len(fn); k++ {
						ord = ord*10 + uint64(fn[k]-'0')
					}
					if cfg.is32 {
						thunkVals = append(thunkVals, (uint64(1)<<31)|(ord&0xffff))
					} else {
						thunkVals = append(thunkVals, (uint64(1)<<63)|(ord&0xffff))
					}
					continue
				}
				alignRdata(2)
				hintNameRVA := rdataRVA + uint32(rdata.Len())
				_ = binary.Write(&rdata, le, uint16(0)) // Hint
				rdata.WriteString(fn)
				rdata.WriteByte(0)
				thunkVals = append(thunkVals, uint64(hintNameRVA))
			}

			alignRdata(8)
			writeThunks := func() uint32 {
				rva := rdataRVA + uint32(rdata.Len())
				for _, v := range thunkVals {
					if cfg.is32 {
						_ = binary.Write(&rdata, le, uint32(v))
					} else {
						_ = binary.Write(&rdata, le, v)
					}
				}
				// NUL terminator thunk.
				if cfg.is32 {
					_ = binary.Write(&rdata, le, uint32(0))
				} else {
					_ = binary.Write(&rdata, le, uint64(0))
				}
				return rva
			}

			var iltRVA, iatRVA uint32
			if dllSpec.useFirstThunkOly {
				iltRVA = 0
				iatRVA = writeThunks()
			} else {
				iltRVA = writeThunks()
				iatRVA = writeThunks()
			}

			builtDescs[i] = builtImpDesc{
				origFirstThunk: iltRVA,
				nameRVA:        dllNameRVA,
				firstThunk:     iatRVA,
			}
		}

		impDir.Size = uint32(rdata.Len() - impStartOff)
		rb := rdata.Bytes()
		for i, d := range builtDescs {
			base := impStartOff + i*20
			le.PutUint32(rb[base:base+4], d.origFirstThunk)
			le.PutUint32(rb[base+12:base+16], d.nameRVA)
			le.PutUint32(rb[base+16:base+20], d.firstThunk)
		}
	}

	var clrDir pe.DataDirectory
	if cfg.dotnet {
		alignRdata(8)
		clrDir = pe.DataDirectory{
			VirtualAddress: rdataRVA + uint32(rdata.Len()),
			Size:           72,
		}
		rdata.Write(make([]byte, 72))
	}

	textRaw := cfg.textCode
	if len(textRaw) == 0 {
		textRaw = []byte{0xc3}
	}
	rdataRaw := rdata.Bytes()
	dataRaw := cfg.dataPayload
	if len(dataRaw) == 0 {
		dataRaw = []byte("synthetic-pe-data-payload-0123456789abcdef")
	}

	textRawAligned := alignUpPE(len(textRaw), fileAlign)
	rdataRawAligned := alignUpPE(len(rdataRaw), fileAlign)
	dataRawAligned := alignUpPE(len(dataRaw), fileAlign)

	textFileOff := hdrRawSize
	rdataFileOff := textFileOff + textRawAligned
	dataFileOff := rdataFileOff + rdataRawAligned
	certFileOff := dataFileOff + dataRawAligned

	var certBlob []byte
	var secDir pe.DataDirectory
	if cfg.signed {
		certBlob = make([]byte, 64)
		le.PutUint32(certBlob[0:4], uint32(len(certBlob))) // dwLength
		le.PutUint16(certBlob[4:6], 0x0200)                // wRevision = WIN_CERT_REVISION_2_0
		le.PutUint16(certBlob[6:8], 0x0002)                // wCertificateType = WIN_CERT_TYPE_PKCS_SIGNED_DATA
		secDir = pe.DataDirectory{
			VirtualAddress: uint32(certFileOff), // Security dir uses file offset
			Size:           uint32(len(certBlob)),
		}
	}

	totalSize := certFileOff + len(certBlob)
	buf := make([]byte, totalSize)

	// DOS header
	buf[0] = 'M'
	buf[1] = 'Z'
	le.PutUint32(buf[0x3c:0x40], peSigOff)

	// PE signature
	copy(buf[peSigOff:peSigOff+4], []byte{'P', 'E', 0, 0})

	// Optional header
	var optHdrBuf bytes.Buffer
	if cfg.is32 {
		oh32 := pe.OptionalHeader32{
			Magic:               0x10b,
			AddressOfEntryPoint: cfg.entryRVA,
			BaseOfCode:          textRVA,
			BaseOfData:          rdataRVA,
			ImageBase:           uint32(cfg.imageBase),
			SectionAlignment:    sectAlign,
			FileAlignment:       fileAlign,
			SizeOfImage:         0x4000,
			SizeOfHeaders:       hdrRawSize,
			Subsystem:           pe.IMAGE_SUBSYSTEM_WINDOWS_CUI,
			DllCharacteristics:  cfg.dllCharacteristics,
			NumberOfRvaAndSizes: 16,
		}
		oh32.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_EXPORT] = expDir
		oh32.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_IMPORT] = impDir
		oh32.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_SECURITY] = secDir
		oh32.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR] = clrDir
		_ = binary.Write(&optHdrBuf, le, oh32)
	} else {
		oh64 := pe.OptionalHeader64{
			Magic:               0x20b,
			AddressOfEntryPoint: cfg.entryRVA,
			BaseOfCode:          textRVA,
			ImageBase:           cfg.imageBase,
			SectionAlignment:    sectAlign,
			FileAlignment:       fileAlign,
			SizeOfImage:         0x4000,
			SizeOfHeaders:       hdrRawSize,
			Subsystem:           pe.IMAGE_SUBSYSTEM_WINDOWS_CUI,
			DllCharacteristics:  cfg.dllCharacteristics,
			NumberOfRvaAndSizes: 16,
		}
		oh64.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_EXPORT] = expDir
		oh64.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_IMPORT] = impDir
		oh64.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_SECURITY] = secDir
		oh64.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR] = clrDir
		_ = binary.Write(&optHdrBuf, le, oh64)
	}

	// COFF FileHeader
	var fileHdrBuf bytes.Buffer
	_ = binary.Write(&fileHdrBuf, le, pe.FileHeader{
		Machine:              cfg.machine,
		NumberOfSections:     3,
		TimeDateStamp:        0x67000000,
		SizeOfOptionalHeader: uint16(optHdrBuf.Len()),
		Characteristics:      cfg.characteristics,
	})

	off := peSigOff + 4
	copy(buf[off:], fileHdrBuf.Bytes())
	off += fileHdrBuf.Len()
	copy(buf[off:], optHdrBuf.Bytes())
	off += optHdrBuf.Len()

	// Section headers
	makeName8 := func(s string) [8]uint8 {
		var out [8]uint8
		copy(out[:], s)
		return out
	}
	secs := []pe.SectionHeader32{
		{
			Name:             makeName8(".text"),
			VirtualSize:      uint32(len(textRaw)),
			VirtualAddress:   textRVA,
			SizeOfRawData:    uint32(textRawAligned),
			PointerToRawData: uint32(textFileOff),
			Characteristics:  pe.IMAGE_SCN_CNT_CODE | pe.IMAGE_SCN_MEM_EXECUTE | pe.IMAGE_SCN_MEM_READ,
		},
		{
			Name:             makeName8(".rdata"),
			VirtualSize:      uint32(len(rdataRaw)),
			VirtualAddress:   rdataRVA,
			SizeOfRawData:    uint32(rdataRawAligned),
			PointerToRawData: uint32(rdataFileOff),
			Characteristics:  pe.IMAGE_SCN_CNT_INITIALIZED_DATA | pe.IMAGE_SCN_MEM_READ,
		},
		{
			Name:             makeName8(".data"),
			VirtualSize:      uint32(len(dataRaw)),
			VirtualAddress:   dataRVA,
			SizeOfRawData:    uint32(dataRawAligned),
			PointerToRawData: uint32(dataFileOff),
			Characteristics:  pe.IMAGE_SCN_CNT_INITIALIZED_DATA | pe.IMAGE_SCN_MEM_READ | pe.IMAGE_SCN_MEM_WRITE,
		},
	}
	var secHdrBuf bytes.Buffer
	for _, sh := range secs {
		_ = binary.Write(&secHdrBuf, le, sh)
	}
	copy(buf[off:], secHdrBuf.Bytes())

	// Copy section payloads & optional Authenticode blob.
	copy(buf[textFileOff:], textRaw)
	copy(buf[rdataFileOff:], rdataRaw)
	copy(buf[dataFileOff:], dataRaw)
	if len(certBlob) > 0 {
		copy(buf[certFileOff:], certBlob)
	}

	return buf
}

func TestAnalyzeAndInspectPureGoPE64_X64(t *testing.T) {
	dir := t.TempDir()
	missingR2 := filepath.Join(dir, "missing-r2")
	pePath := filepath.Join(dir, "signer_x64.dll")

	// Two synthetic x86_64 functions + one ordinal-only stub in .text (RVA 0x1000):
	//   0x1000 (20 bytes): ComputeSign
	//   0x1014 (12 bytes): VerifyToken
	//   0x1020 (4 bytes):  Ordinal_4
	textCode := []byte{
		// ComputeSign @ 0x1000 (20 bytes)
		0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20,
		0xb8, 0x2a, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4,
		0x20, 0x5d, 0xc3, 0x90,
		// VerifyToken @ 0x1014 (12 bytes)
		0x48, 0x31, 0xc0, 0xb0, 0x01, 0x90, 0x90, 0x90,
		0x90, 0x90, 0x90, 0xc3,
		// Ordinal_4 @ 0x1020 (4 bytes)
		0x31, 0xc0, 0xc3, 0x90,
	}

	rawPE := buildSynthPE(t, synthPEConfig{
		machine:         pe.IMAGE_FILE_MACHINE_AMD64,
		imageBase:       0x140000000,
		characteristics: pe.IMAGE_FILE_EXECUTABLE_IMAGE | pe.IMAGE_FILE_DLL,
		dllCharacteristics: pe.IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE |
			pe.IMAGE_DLLCHARACTERISTICS_NX_COMPAT |
			pe.IMAGE_DLLCHARACTERISTICS_GUARD_CF |
			pe.IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA,
		signed:   true,
		dotnet:   true,
		entryRVA: 0x1000,
		textCode: textCode,
		asciiStrings: []string{
			"https://api.example.com/v2/auth",
			"AES-256-GCM-KEY",
		},
		utf16Strings: []string{
			"https://wide.example.com/v1/token",
			"X-Sign-Header",
		},
		exports: []synthPEExportSpec{
			{name: "ComputeSign", rva: 0x1000},
			{name: "VerifyToken", rva: 0x1014},
			{name: "ForwardedAlloc", forwarder: "NTDLL.RtlAllocateHeap"},
			{rva: 0x1020, ordinalNo: true},
		},
		imports: []synthPEImportDLL{
			{dll: "WINHTTP.dll", funcs: []string{"WinHttpOpen", "WinHttpSendRequest"}},
			{dll: "KERNEL32.dll", funcs: []string{"CreateFileW", "__security_check_cookie", "#42"}},
		},
	})

	if err := os.WriteFile(pePath, rawPE, 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. AnalyzeBinary must auto-detect MZ header and dispatch to pure-go-pe.
	res, err := AnalyzeBinary(context.Background(), pePath, missingR2)
	if err != nil {
		t.Fatalf("AnalyzeBinary(x64 PE) failed: %v", err)
	}
	if res.Engine != EnginePureGoPE || res.Format != "PE" || res.Arch != "x86_64" || res.Bits != 64 {
		t.Fatalf("unexpected PE metadata: engine=%q format=%q arch=%q bits=%d", res.Engine, res.Format, res.Arch, res.Bits)
	}
	if res.OS != "windows" || res.BinaryType != "DLL" || res.EntryPoint != "0x140001000" {
		t.Errorf("unexpected OS/type/entry: os=%q type=%q entry=%q", res.OS, res.BinaryType, res.EntryPoint)
	}

	// Mitigations: ASLR (PIE), DEP (NX), CFG, Signed, .NET, Canary
	m := res.Mitigations
	if !m.PIE || !m.NX || !m.CFG || !m.Signed || !m.DotNet || !m.Canary {
		t.Errorf("expected PIE/NX/CFG/Signed/DotNet/Canary all true, got %+v", m)
	}

	// Sections
	if len(res.Sections) != 3 {
		t.Fatalf("expected 3 PE sections, got %d: %+v", len(res.Sections), res.Sections)
	}
	secMap := make(map[string]BinarySection, len(res.Sections))
	for _, s := range res.Sections {
		secMap[s.Name] = s
	}
	if s, ok := secMap[".text"]; !ok || s.Flags != "R-X" || s.VAddr != 0x140001000 || s.Entropy <= 0 {
		t.Errorf("unexpected .text section: %+v", s)
	}
	if s, ok := secMap[".rdata"]; !ok || s.Flags != "R--" || s.VAddr != 0x140002000 {
		t.Errorf("unexpected .rdata section: %+v", s)
	}
	if s, ok := secMap[".data"]; !ok || s.Flags != "RW-" || s.VAddr != 0x140003000 || s.Entropy <= 0 {
		t.Errorf("unexpected .data section: %+v", s)
	}

	// Exports & Functions populated with real addresses
	expMap := make(map[string]BinarySymbol, len(res.Exports))
	for _, e := range res.Exports {
		expMap[e.Name] = e
	}
	if e, ok := expMap["ComputeSign"]; !ok || e.Addr != "0x140001000" || e.Offset != 0x140001000 {
		t.Errorf("missing/bad ComputeSign export: %+v", e)
	}
	if e, ok := expMap["VerifyToken"]; !ok || e.Addr != "0x140001014" {
		t.Errorf("missing/bad VerifyToken export: %+v", e)
	}
	if e, ok := expMap["ForwardedAlloc"]; !ok || e.Type != "FORWARDER" || e.Library != "NTDLL.RtlAllocateHeap" {
		t.Errorf("missing/bad ForwardedAlloc forwarder export: %+v", e)
	}
	if e, ok := expMap["Ordinal_4"]; !ok || e.Addr != "0x140001020" {
		t.Errorf("missing/bad ordinal-only export Ordinal_4: %+v", e)
	}

	fnMap := make(map[string]BinaryFunction, len(res.Functions))
	for _, f := range res.Functions {
		fnMap[f.Name] = f
	}
	if f, ok := fnMap["ComputeSign"]; !ok || f.Addr != "0x140001000" {
		t.Errorf("expected ComputeSign in Functions, got %+v", fnMap)
	}
	if f, ok := fnMap["VerifyToken"]; !ok || f.Addr != "0x140001014" {
		t.Errorf("expected VerifyToken in Functions, got %+v", fnMap)
	}
	if _, hasFwd := fnMap["ForwardedAlloc"]; hasFwd {
		t.Errorf("export forwarder ForwardedAlloc should not be listed as executable Function")
	}

	// Imports grouped by DLL!Symbol
	impSet := make(map[string]string, len(res.Imports))
	for _, imp := range res.Imports {
		impSet[imp.Name] = imp.Library
	}
	for _, want := range []struct {
		name string
		lib  string
	}{
		{"KERNEL32.dll!CreateFileW", "KERNEL32.dll"},
		{"KERNEL32.dll!Ordinal_42", "KERNEL32.dll"},
		{"KERNEL32.dll!__security_check_cookie", "KERNEL32.dll"},
		{"WINHTTP.dll!WinHttpOpen", "WINHTTP.dll"},
		{"WINHTTP.dll!WinHttpSendRequest", "WINHTTP.dll"},
	} {
		if lib, ok := impSet[want.name]; !ok || lib != want.lib {
			t.Errorf("expected import %q (lib %q), got imports=%+v", want.name, want.lib, res.Imports)
		}
	}

	// Strings: both ASCII and UTF-16LE URL/API/crypto strings
	strTypeByVal := make(map[string]string, len(res.Strings))
	for _, st := range res.Strings {
		strTypeByVal[st.Value] = st.Type
	}
	if strTypeByVal["https://api.example.com/v2/auth"] != "ascii" {
		t.Errorf("expected ASCII URL string; got strings=%+v", res.Strings)
	}
	if strTypeByVal["https://wide.example.com/v1/token"] != "utf16le" {
		t.Errorf("expected UTF-16LE URL string; got strings=%+v", res.Strings)
	}
	if strTypeByVal["X-Sign-Header"] != "utf16le" {
		t.Errorf("expected UTF-16LE header string; got strings=%+v", res.Strings)
	}

	// 2. InspectFunction by export name, entry alias, VA, and RVA
	detExp, err := InspectFunction(context.Background(), pePath, "ComputeSign", missingR2)
	if err != nil {
		t.Fatalf("InspectFunction(ComputeSign) failed: %v", err)
	}
	if detExp.Engine != EnginePureGoPE || detExp.Name != "ComputeSign" || detExp.Addr != "0x140001000" {
		t.Fatalf("unexpected InspectFunction(ComputeSign) header: %+v", detExp)
	}
	for _, wantSub := range []string{"section=.text (R-X)", "symbol=ComputeSign", "0x000140001000", "55 48 89 e5"} {
		if !strings.Contains(detExp.Disasm, wantSub) {
			t.Errorf("expected %q in x64 PE hex preview:\n%s", wantSub, detExp.Disasm)
		}
	}

	for _, entryAlias := range []string{"entry", "entry0"} {
		detEntry, err := InspectFunction(context.Background(), pePath, entryAlias, missingR2)
		if err != nil {
			t.Fatalf("InspectFunction(%s) failed: %v", entryAlias, err)
		}
		if detEntry.Addr != "0x140001000" || !strings.Contains(detEntry.Disasm, "55 48 89 e5") {
			t.Errorf("InspectFunction(%s) unexpected result: %+v", entryAlias, detEntry)
		}
	}

	for _, addrTarget := range []string{"0x140001014", "sub_140001014", "0x1014", "sub_1014"} {
		detAddr, err := InspectFunction(context.Background(), pePath, addrTarget, missingR2)
		if err != nil {
			t.Fatalf("InspectFunction(%s) failed: %v", addrTarget, err)
		}
		if detAddr.Addr != "0x140001014" || detAddr.Name != "VerifyToken" || !strings.Contains(detAddr.Disasm, "48 31 c0 b0 01") {
			t.Errorf("InspectFunction(%s) unexpected result: addr=%s name=%s disasm:\n%s", addrTarget, detAddr.Addr, detAddr.Name, detAddr.Disasm)
		}
	}

	detFwd, err := InspectFunction(context.Background(), pePath, "ForwardedAlloc", missingR2)
	if err != nil {
		t.Fatalf("InspectFunction(ForwardedAlloc) failed: %v", err)
	}
	if !strings.Contains(detFwd.Disasm, "NTDLL.RtlAllocateHeap") {
		t.Errorf("expected forwarder target in disasm, got:\n%s", detFwd.Disasm)
	}
}

func TestAnalyzeAndInspectPureGoPE64_ARM64DisasmAndXRefs(t *testing.T) {
	dir := t.TempDir()
	missingR2 := filepath.Join(dir, "missing-r2")
	pePath := filepath.Join(dir, "signer_arm64.dll")

	// .rdata starts at VA 0x140002000; place 0x10 zero padding then URL at 0x140002010.
	var rdataPrefix bytes.Buffer
	rdataPrefix.Write(make([]byte, 0x10))
	rdataPrefix.WriteString("https://arm64.example.com/v2/sign")
	rdataPrefix.WriteByte(0)

	// .text starts at VA 0x140001000:
	//   0x140001000 Arm64Sign (24 bytes):
	//     stp x29, x30, [sp, #-0x10]!   (0xa9bf7bfd)
	//     adrp x0, #0x140002000         (page(0x140001004)=0x140001000 -> +1 page -> 0xb0000000)
	//     add x0, x0, #0x10             (0x91004000 -> 0x140002010)
	//     bl #0x140001018               (from 0x14000100c -> +0xc = +3*4 -> 0x94000003)
	//     ldp x29, x30, [sp], #0x10     (0xa8c17bfd)
	//     ret                           (0xd65f03c0)
	//   0x140001018 Arm64Helper (8 bytes):
	//     movz x0, #0x7b                (0xd2800f60)
	//     ret                           (0xd65f03c0)
	insns := []uint32{
		0xa9bf7bfd,
		0xb0000000,
		0x91004000,
		0x94000003,
		0xa8c17bfd,
		0xd65f03c0,
		0xd2800f60,
		0xd65f03c0,
	}
	var textBuf bytes.Buffer
	for _, w := range insns {
		_ = binary.Write(&textBuf, binary.LittleEndian, w)
	}

	rawPE := buildSynthPE(t, synthPEConfig{
		machine:            pe.IMAGE_FILE_MACHINE_ARM64,
		imageBase:          0x140000000,
		characteristics:    pe.IMAGE_FILE_EXECUTABLE_IMAGE | pe.IMAGE_FILE_DLL,
		dllCharacteristics: pe.IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | pe.IMAGE_DLLCHARACTERISTICS_NX_COMPAT,
		entryRVA:           0x1000,
		textCode:           textBuf.Bytes(),
		rdataPrefix:        rdataPrefix.Bytes(),
		exports: []synthPEExportSpec{
			{name: "Arm64Sign", rva: 0x1000},
			{name: "Arm64Helper", rva: 0x1018},
		},
	})
	if err := os.WriteFile(pePath, rawPE, 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. AnalyzeBinary verifies arm64 metadata + ADRP+ADD string XRef.
	res, err := AnalyzeBinary(context.Background(), pePath, missingR2)
	if err != nil {
		t.Fatalf("AnalyzeBinary(ARM64 PE) failed: %v", err)
	}
	if res.Engine != EnginePureGoPE || res.Format != "PE" || res.Arch != "arm64" || res.Bits != 64 {
		t.Fatalf("unexpected ARM64 PE metadata: engine=%q format=%q arch=%q bits=%d", res.Engine, res.Format, res.Arch, res.Bits)
	}
	foundXRef := false
	for _, xr := range res.XRefs {
		if xr.Type == "STR" && xr.ToName == "https://arm64.example.com/v2/sign" && xr.FromName == "Arm64Sign" {
			foundXRef = true
		}
	}
	if !foundXRef {
		t.Errorf("expected ARM64 PE ADRP+ADD string XRef from Arm64Sign; got XRefs=%+v", res.XRefs)
	}

	// 2. InspectFunction by export name -> real ARM64 disassembly via DisassembleARM64/FormatARM64Disasm.
	det, err := InspectFunction(context.Background(), pePath, "Arm64Sign", missingR2)
	if err != nil {
		t.Fatalf("InspectFunction(Arm64Sign) failed: %v", err)
	}
	if det.Engine != EnginePureGoPE || len(det.DisasmLines) != 6 {
		t.Fatalf("expected 6 ARM64 disasm lines for Arm64Sign, got engine=%s lines=%d:\n%s", det.Engine, len(det.DisasmLines), det.Disasm)
	}
	for _, want := range []string{
		"stp x29, x30, [sp, #-0x10]!",
		"adrp x0, #0x140002000",
		"add x0, x0, #0x10",
		"bl #0x140001018",
		"ldp x29, x30, [sp], #0x10",
		"ret",
		"https://arm64.example.com/v2/sign",
	} {
		if !strings.Contains(det.Disasm, want) {
			t.Errorf("expected %q in ARM64 PE disassembly:\n%s", want, det.Disasm)
		}
	}
	if len(det.XRefsFrom) < 2 {
		t.Errorf("expected STR and CALL XRefsFrom in ARM64 PE inspect, got %+v", det.XRefsFrom)
	}

	// 3. InspectFunction by RVA and sub_VA -> disassembles Arm64Helper.
	for _, target := range []string{"0x1018", "sub_140001018"} {
		detHelper, err := InspectFunction(context.Background(), pePath, target, missingR2)
		if err != nil {
			t.Fatalf("InspectFunction(%s) failed: %v", target, err)
		}
		if detHelper.Addr != "0x140001018" || len(detHelper.DisasmLines) != 2 || !strings.Contains(detHelper.Disasm, "movz x0, #0x7b") {
			t.Errorf("unexpected ARM64 PE helper inspect for %s: addr=%s lines=%d disasm:\n%s", target, detHelper.Addr, len(detHelper.DisasmLines), detHelper.Disasm)
		}
	}
}

func TestAnalyzeAndInspectPureGoPE32_X86(t *testing.T) {
	dir := t.TempDir()
	missingR2 := filepath.Join(dir, "missing-r2")
	pePath := filepath.Join(dir, "client_x86.exe")

	rawPE := buildSynthPE(t, synthPEConfig{
		machine:            pe.IMAGE_FILE_MACHINE_I386,
		is32:               true,
		imageBase:          0x400000,
		characteristics:    pe.IMAGE_FILE_EXECUTABLE_IMAGE | pe.IMAGE_FILE_32BIT_MACHINE,
		dllCharacteristics: pe.IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | pe.IMAGE_DLLCHARACTERISTICS_NX_COMPAT,
		entryRVA:           0x1000,
		textCode:           []byte{0x55, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3},
		asciiStrings:       []string{"https://pe32.example.com/api/login"},
		imports: []synthPEImportDLL{
			// Exercise OriginalFirstThunk==0 -> FirstThunk fallback on PE32!
			{dll: "ADVAPI32.dll", funcs: []string{"CryptAcquireContextW"}, useFirstThunkOly: true},
		},
	})
	if err := os.WriteFile(pePath, rawPE, 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := analyzeBinaryPureGoPE(pePath)
	if err != nil {
		t.Fatalf("analyzeBinaryPureGoPE(PE32) failed: %v", err)
	}
	if res.Engine != EnginePureGoPE || res.Format != "PE" || res.Arch != "x86" || res.Bits != 32 || res.BinaryType != "EXE" {
		t.Fatalf("unexpected PE32 metadata: engine=%q format=%q arch=%q bits=%d type=%q", res.Engine, res.Format, res.Arch, res.Bits, res.BinaryType)
	}
	if res.EntryPoint != "0x401000" {
		t.Errorf("expected PE32 entry 0x401000, got %q", res.EntryPoint)
	}
	if len(res.Functions) != 1 || res.Functions[0].Name != "entry0" || res.Functions[0].Addr != "0x401000" {
		t.Errorf("expected entry0 in PE32 Functions, got %+v", res.Functions)
	}
	if len(res.Imports) != 1 || res.Imports[0].Name != "ADVAPI32.dll!CryptAcquireContextW" {
		t.Errorf("expected FirstThunk fallback import ADVAPI32.dll!CryptAcquireContextW, got %+v", res.Imports)
	}

	det, err := InspectFunction(context.Background(), pePath, "entry0", missingR2)
	if err != nil {
		t.Fatalf("InspectFunction(PE32 entry0) failed: %v", err)
	}
	if det.Engine != EnginePureGoPE || det.Addr != "0x401000" || !strings.Contains(det.Disasm, "55 89 e5 31 c0 5d c3") {
		t.Errorf("unexpected PE32 entry0 inspect: %+v", det)
	}
}

func TestAnalyzeAndInspectPureGoPE_EdgeCasesAndARM32(t *testing.T) {
	dir := t.TempDir()
	missingR2 := filepath.Join(dir, "missing-r2")

	// 1. Truncated / corrupt MZ header returns a clean error without panicking.
	badPEPath := filepath.Join(dir, "corrupt.exe")
	if err := os.WriteFile(badPEPath, []byte("MZnot-a-real-pe-binary"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := AnalyzeBinary(context.Background(), badPEPath, missingR2); err == nil {
		t.Errorf("expected error for corrupt MZ file in AnalyzeBinary")
	}
	if _, err := InspectFunction(context.Background(), badPEPath, "entry0", missingR2); err == nil {
		t.Errorf("expected error for corrupt MZ file in InspectFunction")
	}

	// 2. ARM32 PE with all mitigations disabled verifies false paths & arm/32 detection.
	armPEPath := filepath.Join(dir, "module_arm32.dll")
	rawARM := buildSynthPE(t, synthPEConfig{
		machine:            pe.IMAGE_FILE_MACHINE_ARMNT,
		is32:               true,
		imageBase:          0x10000000,
		characteristics:    pe.IMAGE_FILE_EXECUTABLE_IMAGE | pe.IMAGE_FILE_DLL,
		dllCharacteristics: 0,
		entryRVA:           0x1000,
		textCode:           []byte{0x70, 0x47, 0x00, 0xbf},
		exports:            []synthPEExportSpec{{name: "ArmThumbEntry", rva: 0x1000}},
	})
	if err := os.WriteFile(armPEPath, rawARM, 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := AnalyzeBinary(context.Background(), armPEPath, missingR2)
	if err != nil {
		t.Fatalf("AnalyzeBinary(ARM32 PE) failed: %v", err)
	}
	if res.Arch != "arm" || res.Bits != 32 || res.Format != "PE" || res.Engine != EnginePureGoPE {
		t.Fatalf("unexpected ARM32 PE metadata: %+v", res)
	}
	if res.Mitigations.PIE || res.Mitigations.NX || res.Mitigations.CFG || res.Mitigations.Signed || res.Mitigations.DotNet || res.Mitigations.Canary {
		t.Errorf("expected all PE mitigations false when unset, got %+v", res.Mitigations)
	}

	// 3. Unknown symbol and out-of-range hex address fail cleanly without crashing.
	if _, err := InspectFunction(context.Background(), armPEPath, "NoSuchExport", missingR2); err == nil {
		t.Errorf("expected error for missing PE symbol")
	}
	if _, err := InspectFunction(context.Background(), armPEPath, "0xdeadbeefdeadbeef", missingR2); err == nil {
		t.Errorf("expected error for out-of-range PE address")
	}
}
