package cryptolab

import (
	"crypto/hmac"
	"encoding/binary"
	"hash"
	"math/bits"
)

// SM3BlockSize is the block size of SM3 in bytes (512 bits).
const SM3BlockSize = 64

// SM3Size is the digest size of SM3 in bytes (256 bits).
const SM3Size = 32

var sm3IV = [8]uint32{
	0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
	0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e,
}

type sm3Digest struct {
	h   [8]uint32
	x   [SM3BlockSize]byte
	nx  int
	len uint64
}

// NewSM3 returns a new hash.Hash computing the GM/T 0004-2012 SM3 checksum.
func NewSM3() hash.Hash {
	d := new(sm3Digest)
	d.Reset()
	return d
}

func (d *sm3Digest) Reset() {
	d.h = sm3IV
	d.nx = 0
	d.len = 0
}

func (d *sm3Digest) Size() int      { return SM3Size }
func (d *sm3Digest) BlockSize() int { return SM3BlockSize }

func (d *sm3Digest) Write(p []byte) (int, error) {
	nn := len(p)
	d.len += uint64(nn)
	if d.nx > 0 {
		n := copy(d.x[d.nx:], p)
		d.nx += n
		if d.nx == SM3BlockSize {
			d.compress(d.x[:])
			d.nx = 0
		}
		p = p[n:]
	}
	for len(p) >= SM3BlockSize {
		d.compress(p[:SM3BlockSize])
		p = p[SM3BlockSize:]
	}
	if len(p) > 0 {
		d.nx = copy(d.x[:], p)
	}
	return nn, nil
}

func (d *sm3Digest) Sum(in []byte) []byte {
	d0 := *d
	hashBytes := d0.checkSum()
	return append(in, hashBytes[:]...)
}

func (d *sm3Digest) checkSum() [SM3Size]byte {
	bitLen := d.len << 3
	var tmp [64 + 8]byte
	tmp[0] = 0x80
	var padLen int
	if d.nx < 56 {
		padLen = 56 - d.nx
	} else {
		padLen = 64 + 56 - d.nx
	}
	binary.BigEndian.PutUint64(tmp[padLen:padLen+8], bitLen)
	_, _ = d.Write(tmp[:padLen+8])

	var digest [SM3Size]byte
	for i := 0; i < 8; i++ {
		binary.BigEndian.PutUint32(digest[i*4:i*4+4], d.h[i])
	}
	return digest
}

func sm3P0(x uint32) uint32 { return x ^ bits.RotateLeft32(x, 9) ^ bits.RotateLeft32(x, 17) }
func sm3P1(x uint32) uint32 { return x ^ bits.RotateLeft32(x, 15) ^ bits.RotateLeft32(x, 23) }

func (d *sm3Digest) compress(block []byte) {
	var w [68]uint32
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint32(block[i*4 : i*4+4])
	}
	for j := 16; j < 68; j++ {
		w[j] = sm3P1(w[j-16]^w[j-9]^bits.RotateLeft32(w[j-3], 15)) ^
			bits.RotateLeft32(w[j-13], 7) ^ w[j-6]
	}

	a, b, c, dd := d.h[0], d.h[1], d.h[2], d.h[3]
	e, f, g, h := d.h[4], d.h[5], d.h[6], d.h[7]

	for j := 0; j < 16; j++ {
		wPrime := w[j] ^ w[j+4]
		a12 := bits.RotateLeft32(a, 12)
		ss1 := bits.RotateLeft32(a12+e+bits.RotateLeft32(0x79cc4519, j), 7)
		ss2 := ss1 ^ a12
		tt1 := (a ^ b ^ c) + dd + ss2 + wPrime
		tt2 := (e ^ f ^ g) + h + ss1 + w[j]
		dd = c
		c = bits.RotateLeft32(b, 9)
		b = a
		a = tt1
		h = g
		g = bits.RotateLeft32(f, 19)
		f = e
		e = sm3P0(tt2)
	}
	for j := 16; j < 64; j++ {
		wPrime := w[j] ^ w[j+4]
		a12 := bits.RotateLeft32(a, 12)
		ss1 := bits.RotateLeft32(a12+e+bits.RotateLeft32(0x7a879d8a, j&31), 7)
		ss2 := ss1 ^ a12
		tt1 := ((a & b) | (a & c) | (b & c)) + dd + ss2 + wPrime
		tt2 := ((e & f) | ((^e) & g)) + h + ss1 + w[j]
		dd = c
		c = bits.RotateLeft32(b, 9)
		b = a
		a = tt1
		h = g
		g = bits.RotateLeft32(f, 19)
		f = e
		e = sm3P0(tt2)
	}

	d.h[0] ^= a
	d.h[1] ^= b
	d.h[2] ^= c
	d.h[3] ^= dd
	d.h[4] ^= e
	d.h[5] ^= f
	d.h[6] ^= g
	d.h[7] ^= h
}

// SM3Sum computes the GM/T 0004-2012 SM3 256-bit digest of data.
func SM3Sum(data []byte) [SM3Size]byte {
	var d sm3Digest
	d.Reset()
	_, _ = d.Write(data)
	return d.checkSum()
}

// HMACSM3 computes HMAC-SM3 over data with the provided secret key.
func HMACSM3(data, key []byte) []byte {
	mac := hmac.New(NewSM3, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}
