package retools

import (
	"bytes"
	"context"
	"debug/elf"
	"debug/macho"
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
