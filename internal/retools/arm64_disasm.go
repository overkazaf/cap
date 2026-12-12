package retools

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// ARM64Insn holds the decoded fields of a single 32-bit AArch64 instruction.
type ARM64Insn struct {
	Addr      uint64
	Raw       uint32
	Mnemonic  string
	Operands  string
	Text      string
	Type      string // "mov", "add", "sub", "call", "jmp", "cjmp", "ret", "load", "store", "cmp", "logic", "swi", "nop", "word"
	Target    uint64
	HasTarget bool
	Rd        int // destination register (0..31), -1 if none
	Rn        int // source/base register (0..31), -1 if none
	Imm       uint64
	HasImm    bool
	IsADRP    bool
	IsADR     bool
	IsAddImm  bool
}

var arm64CondNames = [16]string{
	"eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
	"hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
}

var arm64ShiftNames = [4]string{"lsl", "lsr", "asr", "ror"}

func signExtend64(v uint64, width uint) int64 {
	shift := 64 - width
	return int64(v<<shift) >> shift
}

func arm64Reg(idx uint32, is64 bool, spFor31 bool) string {
	idx &= 0x1f
	if idx == 31 {
		if spFor31 {
			if is64 {
				return "sp"
			}
			return "wsp"
		}
		if is64 {
			return "xzr"
		}
		return "wzr"
	}
	if is64 {
		return fmt.Sprintf("x%d", idx)
	}
	return fmt.Sprintf("w%d", idx)
}

func formatSignedImmHex(v int64) string {
	if v < 0 {
		return fmt.Sprintf("#-0x%x", uint64(-v))
	}
	return fmt.Sprintf("#0x%x", uint64(v))
}

func makeARM64Insn(pc uint64, raw uint32, mnem, ops, typ string) ARM64Insn {
	text := mnem
	if ops != "" {
		text = mnem + " " + ops
	}
	return ARM64Insn{
		Addr:     pc,
		Raw:      raw,
		Mnemonic: mnem,
		Operands: ops,
		Text:     text,
		Type:     typ,
		Rd:       -1,
		Rn:       -1,
	}
}

// DecodeARM64 decodes a single 32-bit little-endian AArch64 instruction word at pc.
func DecodeARM64(pc uint64, insn uint32) ARM64Insn {
	// NOP and common HINT instructions.
	if insn == 0xd503201f {
		return makeARM64Insn(pc, insn, "nop", "", "nop")
	}

	// SVC #imm16: 1101 0100 000 imm16 00001
	if (insn & 0xffe0001f) == 0xd4000001 {
		imm16 := uint64((insn >> 5) & 0xffff)
		out := makeARM64Insn(pc, insn, "svc", fmt.Sprintf("#0x%x", imm16), "swi")
		out.Imm = imm16
		out.HasImm = true
		return out
	}

	// BRK #imm16: 1101 0100 001 imm16 00000
	if (insn & 0xffe0001f) == 0xd4200000 {
		imm16 := uint64((insn >> 5) & 0xffff)
		out := makeARM64Insn(pc, insn, "brk", fmt.Sprintf("#0x%x", imm16), "swi")
		out.Imm = imm16
		out.HasImm = true
		return out
	}

	// Unconditional branch (register): BR, BLR, RET
	if (insn & 0xfffffc1f) == 0xd61f0000 {
		rn := (insn >> 5) & 0x1f
		out := makeARM64Insn(pc, insn, "br", arm64Reg(rn, true, false), "ujmp")
		out.Rn = int(rn)
		return out
	}
	if (insn & 0xfffffc1f) == 0xd63f0000 {
		rn := (insn >> 5) & 0x1f
		out := makeARM64Insn(pc, insn, "blr", arm64Reg(rn, true, false), "ucall")
		out.Rn = int(rn)
		return out
	}
	if (insn & 0xfffffc1f) == 0xd65f0000 {
		rn := (insn >> 5) & 0x1f
		ops := ""
		if rn != 30 {
			ops = arm64Reg(rn, true, false)
		}
		out := makeARM64Insn(pc, insn, "ret", ops, "ret")
		out.Rn = int(rn)
		return out
	}

	// PC-rel addressing: ADR / ADRP (op0 [28:24] = 10000)
	if (insn & 0x1f000000) == 0x10000000 {
		isADRP := (insn >> 31) != 0
		immlo := uint64((insn >> 29) & 0x3)
		immhi := uint64((insn >> 5) & 0x7ffff)
		rd := insn & 0x1f
		imm21 := signExtend64((immhi<<2)|immlo, 21)
		var target uint64
		mnem := "adr"
		if isADRP {
			mnem = "adrp"
			target = (pc &^ 0xfff) + uint64(imm21<<12)
		} else {
			target = pc + uint64(imm21)
		}
		out := makeARM64Insn(pc, insn, mnem, fmt.Sprintf("%s, #0x%x", arm64Reg(rd, true, false), target), "lea")
		out.Rd = int(rd)
		out.Target = target
		out.HasTarget = true
		out.Imm = target
		out.HasImm = true
		out.IsADRP = isADRP
		out.IsADR = !isADRP
		return out
	}

	// Unconditional branch (immediate): B / BL ([30:26] = 00101)
	if (insn & 0x7c000000) == 0x14000000 {
		isBL := (insn >> 31) != 0
		imm26 := signExtend64(uint64(insn&0x03ffffff), 26)
		target := pc + uint64(imm26<<2)
		mnem, typ := "b", "jmp"
		if isBL {
			mnem, typ = "bl", "call"
		}
		out := makeARM64Insn(pc, insn, mnem, fmt.Sprintf("#0x%x", target), typ)
		out.Target = target
		out.HasTarget = true
		return out
	}

	// Conditional branch (immediate): B.cond ([31:24] = 01010100, bit 4 = 0)
	if (insn & 0xff000010) == 0x54000000 {
		imm19 := signExtend64(uint64((insn>>5)&0x7ffff), 19)
		cond := arm64CondNames[insn&0xf]
		target := pc + uint64(imm19<<2)
		out := makeARM64Insn(pc, insn, "b."+cond, fmt.Sprintf("#0x%x", target), "cjmp")
		out.Target = target
		out.HasTarget = true
		return out
	}

	// Compare and branch: CBZ / CBNZ ([30:25] = 011010)
	if (insn & 0x7e000000) == 0x34000000 {
		is64 := (insn >> 31) != 0
		isNZ := ((insn >> 24) & 1) != 0
		imm19 := signExtend64(uint64((insn>>5)&0x7ffff), 19)
		rt := insn & 0x1f
		target := pc + uint64(imm19<<2)
		mnem := "cbz"
		if isNZ {
			mnem = "cbnz"
		}
		out := makeARM64Insn(pc, insn, mnem, fmt.Sprintf("%s, #0x%x", arm64Reg(rt, is64, false), target), "cjmp")
		out.Rn = int(rt)
		out.Target = target
		out.HasTarget = true
		return out
	}

	// Test and branch: TBZ / TBNZ ([30:25] = 011011)
	if (insn & 0x7e000000) == 0x36000000 {
		b5 := (insn >> 31) & 1
		isNZ := ((insn >> 24) & 1) != 0
		b40 := (insn >> 19) & 0x1f
		bitNum := (b5 << 5) | b40
		imm14 := signExtend64(uint64((insn>>5)&0x3fff), 14)
		rt := insn & 0x1f
		target := pc + uint64(imm14<<2)
		mnem := "tbz"
		if isNZ {
			mnem = "tbnz"
		}
		out := makeARM64Insn(pc, insn, mnem, fmt.Sprintf("%s, #%d, #0x%x", arm64Reg(rt, b5 == 1, false), bitNum, target), "cjmp")
		out.Rn = int(rt)
		out.Target = target
		out.HasTarget = true
		return out
	}

	// Move wide immediate: MOVN / MOVZ / MOVK ([28:23] = 100101)
	if (insn & 0x1f800000) == 0x12800000 {
		is64 := (insn >> 31) != 0
		opc := (insn >> 29) & 0x3
		hw := (insn >> 21) & 0x3
		if opc != 1 && (is64 || hw < 2) {
			imm16 := uint64((insn >> 5) & 0xffff)
			rd := insn & 0x1f
			shift := hw * 16
			mnem := "movz"
			switch opc {
			case 0:
				mnem = "movn"
			case 2:
				mnem = "movz"
			case 3:
				mnem = "movk"
			}
			ops := fmt.Sprintf("%s, #0x%x", arm64Reg(rd, is64, false), imm16)
			if shift > 0 {
				ops += fmt.Sprintf(", lsl #%d", shift)
			}
			out := makeARM64Insn(pc, insn, mnem, ops, "mov")
			out.Rd = int(rd)
			out.Imm = imm16 << shift
			out.HasImm = true
			return out
		}
	}

	// Add/subtract (immediate): ADD, ADDS, SUB, SUBS, CMP, CMN ([28:23] = 100010)
	if (insn & 0x1f800000) == 0x11000000 {
		is64 := (insn >> 31) != 0
		isSub := ((insn >> 30) & 1) != 0
		setsFlags := ((insn >> 29) & 1) != 0
		sh := (insn >> 22) & 1
		imm12 := uint64((insn >> 10) & 0xfff)
		rn := (insn >> 5) & 0x1f
		rd := insn & 0x1f

		immVal := imm12
		immStr := fmt.Sprintf("#0x%x", imm12)
		if sh == 1 {
			immVal = imm12 << 12
			immStr = fmt.Sprintf("#0x%x, lsl #12", imm12)
		}

		if setsFlags && rd == 31 {
			mnem := "cmn"
			if isSub {
				mnem = "cmp"
			}
			out := makeARM64Insn(pc, insn, mnem, fmt.Sprintf("%s, %s", arm64Reg(rn, is64, true), immStr), "cmp")
			out.Rn = int(rn)
			out.Imm = immVal
			out.HasImm = true
			return out
		}

		if !setsFlags && !isSub && sh == 0 && imm12 == 0 && (rd == 31 || rn == 31) {
			out := makeARM64Insn(pc, insn, "mov", fmt.Sprintf("%s, %s", arm64Reg(rd, is64, true), arm64Reg(rn, is64, true)), "mov")
			out.Rd = int(rd)
			out.Rn = int(rn)
			return out
		}

		mnem := "add"
		typ := "add"
		if isSub {
			mnem = "sub"
			typ = "sub"
		}
		if setsFlags {
			mnem += "s"
		}
		rdName := arm64Reg(rd, is64, !setsFlags)
		rnName := arm64Reg(rn, is64, true)
		out := makeARM64Insn(pc, insn, mnem, fmt.Sprintf("%s, %s, %s", rdName, rnName, immStr), typ)
		out.Rd = int(rd)
		out.Rn = int(rn)
		out.Imm = immVal
		out.HasImm = true
		out.IsAddImm = !isSub && !setsFlags
		return out
	}

	// Add/subtract (shifted register): ADD, ADDS, SUB, SUBS, CMP, CMN ([28:24] = 01011, bit 21 = 0)
	if (insn & 0x1f200000) == 0x0b000000 {
		is64 := (insn >> 31) != 0
		isSub := ((insn >> 30) & 1) != 0
		setsFlags := ((insn >> 29) & 1) != 0
		shift := (insn >> 22) & 0x3
		rm := (insn >> 16) & 0x1f
		imm6 := (insn >> 10) & 0x3f
		rn := (insn >> 5) & 0x1f
		rd := insn & 0x1f

		if shift < 3 && (is64 || imm6 < 32) {
			rmPart := arm64Reg(rm, is64, false)
			if imm6 > 0 {
				rmPart += fmt.Sprintf(", %s #%d", arm64ShiftNames[shift], imm6)
			}
			if setsFlags && rd == 31 {
				mnem := "cmn"
				if isSub {
					mnem = "cmp"
				}
				out := makeARM64Insn(pc, insn, mnem, fmt.Sprintf("%s, %s", arm64Reg(rn, is64, false), rmPart), "cmp")
				out.Rn = int(rn)
				return out
			}
			mnem, typ := "add", "add"
			if isSub {
				mnem, typ = "sub", "sub"
			}
			if setsFlags {
				mnem += "s"
			}
			out := makeARM64Insn(pc, insn, mnem, fmt.Sprintf("%s, %s, %s", arm64Reg(rd, is64, false), arm64Reg(rn, is64, false), rmPart), typ)
			out.Rd = int(rd)
			out.Rn = int(rn)
			return out
		}
	}

	// Logical (shifted register): AND, BIC, ORR, ORN, EOR, EON, ANDS, BICS, MOV, MVN, TST
	if (insn & 0x1f000000) == 0x0a000000 {
		is64 := (insn >> 31) != 0
		opc := (insn >> 29) & 0x3
		shift := (insn >> 22) & 0x3
		invert := ((insn >> 21) & 1) != 0
		rm := (insn >> 16) & 0x1f
		imm6 := (insn >> 10) & 0x3f
		rn := (insn >> 5) & 0x1f
		rd := insn & 0x1f

		if is64 || imm6 < 32 {
			rmPart := arm64Reg(rm, is64, false)
			if imm6 > 0 {
				rmPart += fmt.Sprintf(", %s #%d", arm64ShiftNames[shift], imm6)
			}
			if opc == 1 && !invert && rn == 31 && shift == 0 && imm6 == 0 {
				out := makeARM64Insn(pc, insn, "mov", fmt.Sprintf("%s, %s", arm64Reg(rd, is64, false), arm64Reg(rm, is64, false)), "mov")
				out.Rd = int(rd)
				out.Rn = int(rm)
				return out
			}
			if opc == 1 && invert && rn == 31 && shift == 0 && imm6 == 0 {
				out := makeARM64Insn(pc, insn, "mvn", fmt.Sprintf("%s, %s", arm64Reg(rd, is64, false), arm64Reg(rm, is64, false)), "logic")
				out.Rd = int(rd)
				out.Rn = int(rm)
				return out
			}
			if opc == 3 && !invert && rd == 31 {
				out := makeARM64Insn(pc, insn, "tst", fmt.Sprintf("%s, %s", arm64Reg(rn, is64, false), rmPart), "cmp")
				out.Rn = int(rn)
				return out
			}
			var mnem string
			switch opc {
			case 0:
				if invert {
					mnem = "bic"
				} else {
					mnem = "and"
				}
			case 1:
				if invert {
					mnem = "orn"
				} else {
					mnem = "orr"
				}
			case 2:
				if invert {
					mnem = "eon"
				} else {
					mnem = "eor"
				}
			case 3:
				if invert {
					mnem = "bics"
				} else {
					mnem = "ands"
				}
			}
			out := makeARM64Insn(pc, insn, mnem, fmt.Sprintf("%s, %s, %s", arm64Reg(rd, is64, false), arm64Reg(rn, is64, false), rmPart), "logic")
			out.Rd = int(rd)
			out.Rn = int(rn)
			return out
		}
	}

	// Logical (immediate): AND, ORR, EOR, ANDS, TST ([28:23] = 100100)
	if (insn & 0x1f800000) == 0x12000000 {
		is64 := (insn >> 31) != 0
		opc := (insn >> 29) & 0x3
		nBit := (insn >> 22) & 1
		immr := (insn >> 16) & 0x3f
		imms := (insn >> 10) & 0x3f
		rn := (insn >> 5) & 0x1f
		rd := insn & 0x1f
		if immVal, ok := decodeARM64BitmaskImm(nBit, imms, immr, is64); ok {
			if opc == 3 && rd == 31 {
				out := makeARM64Insn(pc, insn, "tst", fmt.Sprintf("%s, #0x%x", arm64Reg(rn, is64, false), immVal), "cmp")
				out.Rn = int(rn)
				out.Imm = immVal
				out.HasImm = true
				return out
			}
			mnems := [4]string{"and", "orr", "eor", "ands"}
			rdSP := opc != 3
			out := makeARM64Insn(pc, insn, mnems[opc], fmt.Sprintf("%s, %s, #0x%x", arm64Reg(rd, is64, rdSP), arm64Reg(rn, is64, false), immVal), "logic")
			out.Rd = int(rd)
			out.Rn = int(rn)
			out.Imm = immVal
			out.HasImm = true
			return out
		}
	}

	// Bitfield / immediate shifts: LSL, LSR, ASR, UBFM, SBFM, BFM ([28:23] = 100110)
	if (insn & 0x1f800000) == 0x13000000 {
		is64 := (insn >> 31) != 0
		opc := (insn >> 29) & 0x3
		nBit := (insn >> 22) & 1
		immr := (insn >> 16) & 0x3f
		imms := (insn >> 10) & 0x3f
		rn := (insn >> 5) & 0x1f
		rd := insn & 0x1f
		regBits := uint32(32)
		if is64 {
			regBits = 64
		}
		if opc < 3 && ((is64 && nBit == 1) || (!is64 && nBit == 0 && immr < 32 && imms < 32)) {
			rdName := arm64Reg(rd, is64, false)
			rnName := arm64Reg(rn, is64, false)
			switch opc {
			case 2: // UBFM -> LSL / LSR / UXTB / UXTH
				if imms == regBits-1 {
					out := makeARM64Insn(pc, insn, "lsr", fmt.Sprintf("%s, %s, #%d", rdName, rnName, immr), "logic")
					out.Rd, out.Rn = int(rd), int(rn)
					return out
				}
				if imms+1 == immr {
					shift := regBits - immr
					out := makeARM64Insn(pc, insn, "lsl", fmt.Sprintf("%s, %s, #%d", rdName, rnName, shift), "logic")
					out.Rd, out.Rn = int(rd), int(rn)
					return out
				}
				out := makeARM64Insn(pc, insn, "ubfm", fmt.Sprintf("%s, %s, #%d, #%d", rdName, rnName, immr, imms), "logic")
				out.Rd, out.Rn = int(rd), int(rn)
				return out
			case 0: // SBFM -> ASR
				if imms == regBits-1 {
					out := makeARM64Insn(pc, insn, "asr", fmt.Sprintf("%s, %s, #%d", rdName, rnName, immr), "logic")
					out.Rd, out.Rn = int(rd), int(rn)
					return out
				}
				out := makeARM64Insn(pc, insn, "sbfm", fmt.Sprintf("%s, %s, #%d, #%d", rdName, rnName, immr, imms), "logic")
				out.Rd, out.Rn = int(rd), int(rn)
				return out
			case 1:
				out := makeARM64Insn(pc, insn, "bfm", fmt.Sprintf("%s, %s, #%d, #%d", rdName, rnName, immr, imms), "logic")
				out.Rd, out.Rn = int(rd), int(rn)
				return out
			}
		}
	}

	// Variable shifts: LSL, LSR, ASR, ROR (Data-processing 2-source: [30:21]=0011010110, [15:12]=0010)
	if (insn & 0x7fe0f000) == 0x1ac02000 {
		is64 := (insn >> 31) != 0
		op2 := (insn >> 10) & 0x3f
		rm := (insn >> 16) & 0x1f
		rn := (insn >> 5) & 0x1f
		rd := insn & 0x1f
		var mnem string
		switch op2 {
		case 0x08:
			mnem = "lsl"
		case 0x09:
			mnem = "lsr"
		case 0x0a:
			mnem = "asr"
		case 0x0b:
			mnem = "ror"
		}
		if mnem != "" {
			out := makeARM64Insn(pc, insn, mnem, fmt.Sprintf("%s, %s, %s",
				arm64Reg(rd, is64, false), arm64Reg(rn, is64, false), arm64Reg(rm, is64, false)), "logic")
			out.Rd, out.Rn = int(rd), int(rn)
			return out
		}
	}

	// Conditional select: CSEL, CSINC, CSINV, CSNEG ([29:21] = 0 11010100, bit 11 = 0)
	if (insn & 0x3fe00800) == 0x1a800000 {
		is64 := (insn >> 31) != 0
		op := (insn >> 30) & 1
		o2 := (insn >> 10) & 1
		rm := (insn >> 16) & 0x1f
		cond := arm64CondNames[(insn>>12)&0xf]
		rn := (insn >> 5) & 0x1f
		rd := insn & 0x1f
		var mnem string
		switch (op << 1) | o2 {
		case 0:
			mnem = "csel"
		case 1:
			mnem = "csinc"
		case 2:
			mnem = "csinv"
		case 3:
			mnem = "csneg"
		}
		out := makeARM64Insn(pc, insn, mnem, fmt.Sprintf("%s, %s, %s, %s",
			arm64Reg(rd, is64, false), arm64Reg(rn, is64, false), arm64Reg(rm, is64, false), cond), "cmov")
		out.Rd, out.Rn = int(rd), int(rn)
		return out
	}

	// Load register (literal): LDR Wt/Xt, LDRSW Xt ([29:24] = 011000, V = 0)
	if (insn & 0x3f000000) == 0x18000000 {
		opc := (insn >> 30) & 0x3
		if opc <= 2 {
			imm19 := signExtend64(uint64((insn>>5)&0x7ffff), 19)
			rt := insn & 0x1f
			target := pc + uint64(imm19<<2)
			mnem := "ldr"
			is64 := opc == 1
			if opc == 2 {
				mnem = "ldrsw"
				is64 = true
			}
			out := makeARM64Insn(pc, insn, mnem, fmt.Sprintf("%s, #0x%x", arm64Reg(rt, is64, false), target), "load")
			out.Rd = int(rt)
			out.Target = target
			out.HasTarget = true
			return out
		}
	}

	// Load/Store Register Pair (GP): LDP / STP ([29:26] = 1010)
	if (insn & 0x3c000000) == 0x28000000 {
		opc := (insn >> 30) & 0x3
		mode := (insn >> 23) & 0x7
		isLoad := ((insn >> 22) & 1) != 0
		if (opc == 0 || opc == 2 || (opc == 1 && isLoad)) && (mode >= 1 && mode <= 3) {
			imm7 := signExtend64(uint64((insn>>15)&0x7f), 7)
			rt2 := (insn >> 10) & 0x1f
			rn := (insn >> 5) & 0x1f
			rt := insn & 0x1f
			is64 := opc == 2
			scale := int64(4)
			if is64 {
				scale = 8
			}
			off := imm7 * scale
			mnem, typ := "stp", "store"
			if isLoad {
				mnem, typ = "ldp", "load"
				if opc == 1 {
					mnem = "ldpsw"
					is64 = true
				}
			}
			r1 := arm64Reg(rt, is64, false)
			r2 := arm64Reg(rt2, is64, false)
			base := arm64Reg(rn, true, true)
			var addrExpr string
			switch mode {
			case 1: // post-index
				addrExpr = fmt.Sprintf("[%s], %s", base, formatSignedImmHex(off))
			case 2: // signed offset
				if off == 0 {
					addrExpr = fmt.Sprintf("[%s]", base)
				} else {
					addrExpr = fmt.Sprintf("[%s, %s]", base, formatSignedImmHex(off))
				}
			case 3: // pre-index
				addrExpr = fmt.Sprintf("[%s, %s]!", base, formatSignedImmHex(off))
			}
			out := makeARM64Insn(pc, insn, mnem, fmt.Sprintf("%s, %s, %s", r1, r2, addrExpr), typ)
			out.Rd = int(rt)
			out.Rn = int(rn)
			return out
		}
	}

	// Load/Store Register (GP, unsigned immediate): LDR/STR/LDRB/STRB/LDRH/STRH ([29:24] = 111001)
	if (insn & 0x3b000000) == 0x39000000 {
		size := (insn >> 30) & 0x3
		opc := (insn >> 22) & 0x3
		imm12 := uint64((insn >> 10) & 0xfff)
		rn := (insn >> 5) & 0x1f
		rt := insn & 0x1f
		if mnem, is64, typ, ok := decodeARM64LSROp(size, opc, false); ok {
			off := imm12 << size
			base := arm64Reg(rn, true, true)
			addrExpr := fmt.Sprintf("[%s]", base)
			if off != 0 {
				addrExpr = fmt.Sprintf("[%s, #0x%x]", base, off)
			}
			out := makeARM64Insn(pc, insn, mnem, fmt.Sprintf("%s, %s", arm64Reg(rt, is64, false), addrExpr), typ)
			out.Rd = int(rt)
			out.Rn = int(rn)
			out.Imm = off
			out.HasImm = true
			return out
		}
	}

	// Load/Store Register (GP, unscaled / pre-index / post-index): ([29:24]=111000, bit 21=0)
	if (insn & 0x3b200000) == 0x38000000 {
		size := (insn >> 30) & 0x3
		opc := (insn >> 22) & 0x3
		subop := (insn >> 10) & 0x3
		imm9 := signExtend64(uint64((insn>>12)&0x1ff), 9)
		rn := (insn >> 5) & 0x1f
		rt := insn & 0x1f
		if subop == 0 || subop == 1 || subop == 3 {
			if mnem, is64, typ, ok := decodeARM64LSROp(size, opc, subop == 0); ok {
				base := arm64Reg(rn, true, true)
				var addrExpr string
				switch subop {
				case 0: // unscaled offset (ldur/stur)
					if imm9 == 0 {
						addrExpr = fmt.Sprintf("[%s]", base)
					} else {
						addrExpr = fmt.Sprintf("[%s, %s]", base, formatSignedImmHex(imm9))
					}
				case 1: // post-index
					addrExpr = fmt.Sprintf("[%s], %s", base, formatSignedImmHex(imm9))
				case 3: // pre-index
					addrExpr = fmt.Sprintf("[%s, %s]!", base, formatSignedImmHex(imm9))
				}
				out := makeARM64Insn(pc, insn, mnem, fmt.Sprintf("%s, %s", arm64Reg(rt, is64, false), addrExpr), typ)
				out.Rd = int(rt)
				out.Rn = int(rn)
				return out
			}
		}
	}

	// Fallback for unimplemented / SIMD / FP instructions.
	return makeARM64Insn(pc, insn, ".word", fmt.Sprintf("0x%08x", insn), "word")
}

func decodeARM64LSROp(size, opc uint32, unscaled bool) (mnem string, is64 bool, typ string, ok bool) {
	prefix := ""
	switch opc {
	case 0:
		if unscaled {
			prefix = "stur"
		} else {
			prefix = "str"
		}
		typ = "store"
	case 1:
		if unscaled {
			prefix = "ldur"
		} else {
			prefix = "ldr"
		}
		typ = "load"
	case 2:
		if size == 3 {
			return "", false, "", false // PRFM
		}
		if unscaled {
			prefix = "ldurs"
		} else {
			prefix = "ldrs"
		}
		typ = "load"
		is64 = true
	case 3:
		if size >= 2 {
			return "", false, "", false
		}
		if unscaled {
			prefix = "ldurs"
		} else {
			prefix = "ldrs"
		}
		typ = "load"
		is64 = false
	}
	switch size {
	case 0:
		return prefix + "b", is64, typ, true
	case 1:
		return prefix + "h", is64, typ, true
	case 2:
		if opc == 2 {
			return prefix + "w", true, typ, true
		}
		return prefix, false, typ, true
	case 3:
		return prefix, true, typ, true
	default:
		return "", false, "", false
	}
}

// decodeARM64BitmaskImm decodes the ARMv8 logical immediate (N, imms, immr) encoding.
func decodeARM64BitmaskImm(nBit, imms, immr uint32, is64 bool) (uint64, bool) {
	if !is64 && nBit != 0 {
		return 0, false
	}
	// Find highest set bit of (N:NOT(imms))
	combined := (nBit << 6) | (^imms & 0x3f)
	length := -1
	for i := 6; i >= 1; i-- {
		if (combined & (1 << uint(i))) != 0 {
			length = i
			break
		}
	}
	if length < 1 {
		return 0, false
	}
	esize := uint32(1) << uint(length)
	levels := esize - 1
	s := imms & levels
	r := immr & levels
	if s == levels {
		return 0, false // all-ones element is reserved
	}
	welem := (uint64(1) << (s + 1)) - 1
	// Rotate welem right by r within esize bits
	if r > 0 {
		welem = ((welem >> r) | (welem << (esize - r))) & ((uint64(1) << esize) - 1)
	}
	// Replicate pattern to 64 (or 32) bits
	total := uint32(32)
	if is64 {
		total = 64
	}
	var res uint64
	for pos := uint32(0); pos < total; pos += esize {
		res |= welem << pos
	}
	return res, true
}

// DisassembleARM64 decodes a contiguous slice of little-endian AArch64 machine
// code starting at baseAddr into structured DisasmLine entries.
func DisassembleARM64(code []byte, baseAddr uint64) []DisasmLine {
	n := len(code) / 4
	lines := make([]DisasmLine, 0, n)
	for i := 0; i < n; i++ {
		pc := baseAddr + uint64(i*4)
		raw := binary.LittleEndian.Uint32(code[i*4 : i*4+4])
		dec := DecodeARM64(pc, raw)
		jump := ""
		if dec.HasTarget && (dec.Type == "call" || dec.Type == "jmp" || dec.Type == "cjmp") {
			jump = fmt.Sprintf("0x%x", dec.Target)
		}
		lines = append(lines, DisasmLine{
			Addr:   fmt.Sprintf("0x%x", pc),
			Bytes:  fmt.Sprintf("%08x", raw),
			Disasm: dec.Text,
			Type:   dec.Type,
			Jump:   jump,
		})
	}
	return lines
}

// FormatARM64Disasm formats structured DisasmLine entries into canonical
// `0xADDR  HEX  MNEMONIC  OPERANDS` assembly text.
func FormatARM64Disasm(lines []DisasmLine) string {
	var sb strings.Builder
	for _, l := range lines {
		addrVal, ok := parseHexUint64(l.Addr)
		if ok {
			fmt.Fprintf(&sb, "0x%08x  %-8s  %s", addrVal, l.Bytes, l.Disasm)
		} else {
			fmt.Fprintf(&sb, "%-10s  %-8s  %s", l.Addr, l.Bytes, l.Disasm)
		}
		if l.Comment != "" {
			fmt.Fprintf(&sb, "  ; %s", l.Comment)
		}
		sb.WriteByte('\n')
	}
	return strings.TrimRight(sb.String(), "\n")
}
