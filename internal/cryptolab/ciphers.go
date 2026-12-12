package cryptolab

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rc4"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"math/big"
	"math/bits"
	"strings"
)

// ─── Block Padding Helpers ───────────────────────────────────────────────────

func padBlock(data []byte, blockSize int, padding string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(padding)) {
	case "", "pkcs7", "pkcs5":
		padLen := blockSize - (len(data) % blockSize)
		out := make([]byte, len(data)+padLen)
		copy(out, data)
		for i := len(data); i < len(out); i++ {
			out[i] = byte(padLen)
		}
		return out, nil
	case "zero", "zeros":
		if len(data) == 0 {
			return make([]byte, blockSize), nil
		}
		rem := len(data) % blockSize
		if rem == 0 {
			out := make([]byte, len(data))
			copy(out, data)
			return out, nil
		}
		out := make([]byte, len(data)+(blockSize-rem))
		copy(out, data)
		return out, nil
	case "none", "nopadding":
		if len(data)%blockSize != 0 {
			return nil, fmt.Errorf("plaintext length %d is not a multiple of block size %d with padding=none", len(data), blockSize)
		}
		out := make([]byte, len(data))
		copy(out, data)
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported padding %q (want pkcs7, zero, or none)", padding)
	}
}

func unpadBlock(data []byte, blockSize int, padding string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(padding)) {
	case "", "pkcs7", "pkcs5":
		if len(data) == 0 || len(data)%blockSize != 0 {
			return nil, fmt.Errorf("pkcs7 unpad: invalid length %d", len(data))
		}
		padLen := int(data[len(data)-1])
		if padLen == 0 || padLen > blockSize || padLen > len(data) {
			return nil, fmt.Errorf("pkcs7 unpad: invalid padding byte 0x%02x", padLen)
		}
		for i := len(data) - padLen; i < len(data); i++ {
			if data[i] != byte(padLen) {
				return nil, fmt.Errorf("pkcs7 unpad: malformed padding bytes")
			}
		}
		return data[:len(data)-padLen], nil
	case "zero", "zeros":
		return bytes.TrimRight(data, "\x00"), nil
	case "none", "nopadding":
		return data, nil
	default:
		return nil, fmt.Errorf("unsupported padding %q (want pkcs7, zero, or none)", padding)
	}
}

func ecbEncrypt(block cipher.Block, padded []byte) []byte {
	bs := block.BlockSize()
	out := make([]byte, len(padded))
	for off := 0; off < len(padded); off += bs {
		block.Encrypt(out[off:off+bs], padded[off:off+bs])
	}
	return out
}

func ecbDecrypt(block cipher.Block, ct []byte) ([]byte, error) {
	bs := block.BlockSize()
	if len(ct)%bs != 0 {
		return nil, fmt.Errorf("ecb decrypt: ciphertext length %d is not a multiple of block size %d", len(ct), bs)
	}
	out := make([]byte, len(ct))
	for off := 0; off < len(ct); off += bs {
		block.Decrypt(out[off:off+bs], ct[off:off+bs])
	}
	return out, nil
}

// ─── AES-128 / 192 / 256 ─────────────────────────────────────────────────────

// AESEncrypt encrypts plaintext using AES-128/192/256 in ecb, cbc, ctr, cfb, ofb, or gcm mode.
func AESEncrypt(plaintext, key, iv []byte, mode, padding string, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes key: %w", err)
	}
	bs := block.BlockSize()
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "ecb":
		padded, err := padBlock(plaintext, bs, padding)
		if err != nil {
			return nil, err
		}
		return ecbEncrypt(block, padded), nil
	case "", "cbc":
		if len(iv) != bs {
			return nil, fmt.Errorf("aes-cbc requires %d-byte IV, got %d", bs, len(iv))
		}
		padded, err := padBlock(plaintext, bs, padding)
		if err != nil {
			return nil, err
		}
		out := make([]byte, len(padded))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
		return out, nil
	case "ctr":
		if len(iv) != bs {
			return nil, fmt.Errorf("aes-ctr requires %d-byte IV/counter, got %d", bs, len(iv))
		}
		out := make([]byte, len(plaintext))
		cipher.NewCTR(block, iv).XORKeyStream(out, plaintext)
		return out, nil
	case "cfb":
		if len(iv) != bs {
			return nil, fmt.Errorf("aes-cfb requires %d-byte IV, got %d", bs, len(iv))
		}
		out := make([]byte, len(plaintext))
		cipher.NewCFBEncrypter(block, iv).XORKeyStream(out, plaintext)
		return out, nil
	case "ofb":
		if len(iv) != bs {
			return nil, fmt.Errorf("aes-ofb requires %d-byte IV, got %d", bs, len(iv))
		}
		out := make([]byte, len(plaintext))
		cipher.NewOFB(block, iv).XORKeyStream(out, plaintext)
		return out, nil
	case "gcm":
		if len(iv) == 0 {
			return nil, fmt.Errorf("aes-gcm requires a non-empty nonce (standard 12 bytes)")
		}
		aead, err := newAESGCM(block, len(iv))
		if err != nil {
			return nil, err
		}
		return aead.Seal(nil, iv, plaintext, aad), nil
	default:
		return nil, fmt.Errorf("unsupported aes mode %q (want ecb, cbc, ctr, cfb, ofb, or gcm)", mode)
	}
}

// AESDecrypt decrypts ciphertext using AES-128/192/256 in ecb, cbc, ctr, cfb, ofb, or gcm mode.
func AESDecrypt(ciphertext, key, iv []byte, mode, padding string, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes key: %w", err)
	}
	bs := block.BlockSize()
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "ecb":
		raw, err := ecbDecrypt(block, ciphertext)
		if err != nil {
			return nil, err
		}
		return unpadBlock(raw, bs, padding)
	case "", "cbc":
		if len(iv) != bs {
			return nil, fmt.Errorf("aes-cbc requires %d-byte IV, got %d", bs, len(iv))
		}
		if len(ciphertext) == 0 || len(ciphertext)%bs != 0 {
			return nil, fmt.Errorf("aes-cbc ciphertext length %d must be a positive multiple of %d", len(ciphertext), bs)
		}
		raw := make([]byte, len(ciphertext))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(raw, ciphertext)
		return unpadBlock(raw, bs, padding)
	case "ctr":
		if len(iv) != bs {
			return nil, fmt.Errorf("aes-ctr requires %d-byte IV/counter, got %d", bs, len(iv))
		}
		out := make([]byte, len(ciphertext))
		cipher.NewCTR(block, iv).XORKeyStream(out, ciphertext)
		return out, nil
	case "cfb":
		if len(iv) != bs {
			return nil, fmt.Errorf("aes-cfb requires %d-byte IV, got %d", bs, len(iv))
		}
		out := make([]byte, len(ciphertext))
		cipher.NewCFBDecrypter(block, iv).XORKeyStream(out, ciphertext)
		return out, nil
	case "ofb":
		if len(iv) != bs {
			return nil, fmt.Errorf("aes-ofb requires %d-byte IV, got %d", bs, len(iv))
		}
		out := make([]byte, len(ciphertext))
		cipher.NewOFB(block, iv).XORKeyStream(out, ciphertext)
		return out, nil
	case "gcm":
		if len(iv) == 0 {
			return nil, fmt.Errorf("aes-gcm requires a non-empty nonce (standard 12 bytes)")
		}
		aead, err := newAESGCM(block, len(iv))
		if err != nil {
			return nil, err
		}
		pt, err := aead.Open(nil, iv, ciphertext, aad)
		if err != nil {
			return nil, fmt.Errorf("aes-gcm decrypt/authenticate failed: %w", err)
		}
		return pt, nil
	default:
		return nil, fmt.Errorf("unsupported aes mode %q (want ecb, cbc, ctr, cfb, ofb, or gcm)", mode)
	}
}

func newAESGCM(block cipher.Block, nonceLen int) (cipher.AEAD, error) {
	if nonceLen == 12 {
		return cipher.NewGCM(block)
	}
	return cipher.NewGCMWithNonceSize(block, nonceLen)
}

// ─── SM4 (GB/T 32907-2016) Pure-Go Implementation ────────────────────────────

// SM4BlockSize is the SM4 block and key size in bytes (128 bits).
const SM4BlockSize = 16

var sm4Sbox = [256]byte{
	0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
	0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
	0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
	0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
	0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
	0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
	0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
	0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
	0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
	0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
	0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
	0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
	0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
	0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
	0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
	0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48,
}

var sm4FK = [4]uint32{0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc}

var sm4CK = [32]uint32{
	0x00070e15, 0x1c232a31, 0x383f464d, 0x545b6269,
	0x70777e85, 0x8c939aa1, 0xa8afb6bd, 0xc4cbd2d9,
	0xe0e7eef5, 0xfc030a11, 0x181f262d, 0x343b4249,
	0x50575e65, 0x6c737a81, 0x888f969d, 0xa4abb2b9,
	0xc0c7ced5, 0xdce3eaf1, 0xf8ff060d, 0x141b2229,
	0x30373e45, 0x4c535a61, 0x686f767d, 0x848b9299,
	0xa0a7aeb5, 0xbcc3cad1, 0xd8dfe6ed, 0xf4fb0209,
	0x10171e25, 0x2c333a41, 0x484f565d, 0x646b7279,
}

type sm4Cipher struct {
	encRK [32]uint32
	decRK [32]uint32
}

func sm4Tau(a uint32) uint32 {
	return uint32(sm4Sbox[a>>24])<<24 |
		uint32(sm4Sbox[(a>>16)&0xff])<<16 |
		uint32(sm4Sbox[(a>>8)&0xff])<<8 |
		uint32(sm4Sbox[a&0xff])
}

func sm4L(b uint32) uint32 {
	return b ^ bits.RotateLeft32(b, 2) ^ bits.RotateLeft32(b, 10) ^ bits.RotateLeft32(b, 18) ^ bits.RotateLeft32(b, 24)
}

func sm4LPrime(b uint32) uint32 {
	return b ^ bits.RotateLeft32(b, 13) ^ bits.RotateLeft32(b, 23)
}

// NewSM4Cipher creates a standard GB/T 32907-2016 SM4 cipher.Block from a 16-byte key.
func NewSM4Cipher(key []byte) (cipher.Block, error) {
	if len(key) != SM4BlockSize {
		return nil, fmt.Errorf("sm4: invalid key size %d (must be 16 bytes)", len(key))
	}
	var c sm4Cipher
	var k [36]uint32
	for i := 0; i < 4; i++ {
		k[i] = binary.BigEndian.Uint32(key[i*4:i*4+4]) ^ sm4FK[i]
	}
	for i := 0; i < 32; i++ {
		t := sm4LPrime(sm4Tau(k[i+1] ^ k[i+2] ^ k[i+3] ^ sm4CK[i]))
		k[i+4] = k[i] ^ t
		c.encRK[i] = k[i+4]
		c.decRK[31-i] = k[i+4]
	}
	return &c, nil
}

func (c *sm4Cipher) BlockSize() int { return SM4BlockSize }

func (c *sm4Cipher) Encrypt(dst, src []byte) {
	sm4CryptBlock(dst, src, &c.encRK)
}

func (c *sm4Cipher) Decrypt(dst, src []byte) {
	sm4CryptBlock(dst, src, &c.decRK)
}

func sm4CryptBlock(dst, src []byte, rk *[32]uint32) {
	x0 := binary.BigEndian.Uint32(src[0:4])
	x1 := binary.BigEndian.Uint32(src[4:8])
	x2 := binary.BigEndian.Uint32(src[8:12])
	x3 := binary.BigEndian.Uint32(src[12:16])

	for i := 0; i < 32; i += 4 {
		x0 ^= sm4L(sm4Tau(x1 ^ x2 ^ x3 ^ rk[i]))
		x1 ^= sm4L(sm4Tau(x2 ^ x3 ^ x0 ^ rk[i+1]))
		x2 ^= sm4L(sm4Tau(x3 ^ x0 ^ x1 ^ rk[i+2]))
		x3 ^= sm4L(sm4Tau(x0 ^ x1 ^ x2 ^ rk[i+3]))
	}

	// Reverse transform R(x32, x33, x34, x35) = (x35, x34, x33, x32).
	binary.BigEndian.PutUint32(dst[0:4], x3)
	binary.BigEndian.PutUint32(dst[4:8], x2)
	binary.BigEndian.PutUint32(dst[8:12], x1)
	binary.BigEndian.PutUint32(dst[12:16], x0)
}

// SM4Encrypt encrypts plaintext using SM4 in ecb, cbc, or ctr mode.
func SM4Encrypt(plaintext, key, iv []byte, mode, padding string) ([]byte, error) {
	block, err := NewSM4Cipher(key)
	if err != nil {
		return nil, err
	}
	bs := block.BlockSize()
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "ecb":
		padded, err := padBlock(plaintext, bs, padding)
		if err != nil {
			return nil, err
		}
		return ecbEncrypt(block, padded), nil
	case "", "cbc":
		if len(iv) != bs {
			return nil, fmt.Errorf("sm4-cbc requires %d-byte IV, got %d", bs, len(iv))
		}
		padded, err := padBlock(plaintext, bs, padding)
		if err != nil {
			return nil, err
		}
		out := make([]byte, len(padded))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
		return out, nil
	case "ctr":
		if len(iv) != bs {
			return nil, fmt.Errorf("sm4-ctr requires %d-byte IV/counter, got %d", bs, len(iv))
		}
		out := make([]byte, len(plaintext))
		cipher.NewCTR(block, iv).XORKeyStream(out, plaintext)
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported sm4 mode %q (want ecb, cbc, or ctr)", mode)
	}
}

// SM4Decrypt decrypts ciphertext using SM4 in ecb, cbc, or ctr mode.
func SM4Decrypt(ciphertext, key, iv []byte, mode, padding string) ([]byte, error) {
	block, err := NewSM4Cipher(key)
	if err != nil {
		return nil, err
	}
	bs := block.BlockSize()
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "ecb":
		raw, err := ecbDecrypt(block, ciphertext)
		if err != nil {
			return nil, err
		}
		return unpadBlock(raw, bs, padding)
	case "", "cbc":
		if len(iv) != bs {
			return nil, fmt.Errorf("sm4-cbc requires %d-byte IV, got %d", bs, len(iv))
		}
		if len(ciphertext) == 0 || len(ciphertext)%bs != 0 {
			return nil, fmt.Errorf("sm4-cbc ciphertext length %d must be a positive multiple of %d", len(ciphertext), bs)
		}
		raw := make([]byte, len(ciphertext))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(raw, ciphertext)
		return unpadBlock(raw, bs, padding)
	case "ctr":
		if len(iv) != bs {
			return nil, fmt.Errorf("sm4-ctr requires %d-byte IV/counter, got %d", bs, len(iv))
		}
		out := make([]byte, len(ciphertext))
		cipher.NewCTR(block, iv).XORKeyStream(out, ciphertext)
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported sm4 mode %q (want ecb, cbc, or ctr)", mode)
	}
}

// ─── ChaCha20 (Pure-Go RFC 8439) ─────────────────────────────────────────────

func chachaQuarterRound(s *[16]uint32, a, b, c, d int) {
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 16)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 12)
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 8)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 7)
}

func chacha20Block(key []byte, counter uint32, nonce []byte, out *[64]byte) {
	var init [16]uint32
	init[0] = 0x61707865 // "expa"
	init[1] = 0x3320646e // "nd 3"
	init[2] = 0x79622d32 // "2-by"
	init[3] = 0x6b206574 // "te k"
	for i := 0; i < 8; i++ {
		init[4+i] = binary.LittleEndian.Uint32(key[i*4 : i*4+4])
	}
	init[12] = counter
	init[13] = binary.LittleEndian.Uint32(nonce[0:4])
	init[14] = binary.LittleEndian.Uint32(nonce[4:8])
	init[15] = binary.LittleEndian.Uint32(nonce[8:12])

	work := init
	for i := 0; i < 10; i++ {
		// Column rounds
		chachaQuarterRound(&work, 0, 4, 8, 12)
		chachaQuarterRound(&work, 1, 5, 9, 13)
		chachaQuarterRound(&work, 2, 6, 10, 14)
		chachaQuarterRound(&work, 3, 7, 11, 15)
		// Diagonal rounds
		chachaQuarterRound(&work, 0, 5, 10, 15)
		chachaQuarterRound(&work, 1, 6, 11, 12)
		chachaQuarterRound(&work, 2, 7, 8, 13)
		chachaQuarterRound(&work, 3, 4, 9, 14)
	}
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[i*4:i*4+4], work[i]+init[i])
	}
}

// ChaCha20XOR encrypts or decrypts data using RFC 8439 ChaCha20 (32-byte key,
// 12-byte nonce, 32-bit initial block counter).
func ChaCha20XOR(data, key, nonce []byte, counter uint32) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("chacha20: key must be 32 bytes, got %d", len(key))
	}
	if len(nonce) != 12 {
		return nil, fmt.Errorf("chacha20: nonce must be 12 bytes (RFC 8439), got %d", len(nonce))
	}
	if len(data) > 0 {
		blocks := (uint64(len(data)) + 63) / 64
		if uint64(counter)+blocks > (uint64(1) << 32) {
			return nil, fmt.Errorf("chacha20: 32-bit block counter overflow (counter=%d, blocks=%d)", counter, blocks)
		}
	}
	out := make([]byte, len(data))
	var block [64]byte
	ctr := counter
	for off := 0; off < len(data); off += 64 {
		chacha20Block(key, ctr, nonce, &block)
		n := len(data) - off
		if n > 64 {
			n = 64
		}
		for i := 0; i < n; i++ {
			out[off+i] = data[off+i] ^ block[i]
		}
		ctr++
	}
	return out, nil
}

// ─── RC4 & RC4-dropN ─────────────────────────────────────────────────────────

const maxRC4Drop = 16 << 20

// RC4XOR encrypts or decrypts data with RC4, optionally dropping the first
// drop keystream bytes (RC4-dropN).
func RC4XOR(data, key []byte, drop int) ([]byte, error) {
	if len(key) < 1 || len(key) > 256 {
		return nil, fmt.Errorf("rc4: key length %d out of range [1, 256]", len(key))
	}
	if drop < 0 || drop > maxRC4Drop {
		return nil, fmt.Errorf("rc4: drop count %d out of range [0, %d]", drop, maxRC4Drop)
	}
	c, err := rc4.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("rc4: %w", err)
	}
	if drop > 0 {
		var scratch [4096]byte
		rem := drop
		for rem > 0 {
			chunk := rem
			if chunk > len(scratch) {
				chunk = len(scratch)
			}
			c.XORKeyStream(scratch[:chunk], scratch[:chunk])
			rem -= chunk
		}
	}
	out := make([]byte, len(data))
	c.XORKeyStream(out, data)
	return out, nil
}

// ─── DES & 3DES (CBC / ECB / CTR / CFB / OFB) ────────────────────────────────

func blockCipherEncrypt(name string, block cipher.Block, plaintext, iv []byte, mode, padding string) ([]byte, error) {
	bs := block.BlockSize()
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "ecb":
		padded, err := padBlock(plaintext, bs, padding)
		if err != nil {
			return nil, err
		}
		return ecbEncrypt(block, padded), nil
	case "", "cbc":
		if len(iv) != bs {
			return nil, fmt.Errorf("%s-cbc requires %d-byte IV, got %d", name, bs, len(iv))
		}
		padded, err := padBlock(plaintext, bs, padding)
		if err != nil {
			return nil, err
		}
		out := make([]byte, len(padded))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
		return out, nil
	case "ctr":
		if len(iv) != bs {
			return nil, fmt.Errorf("%s-ctr requires %d-byte IV/counter, got %d", name, bs, len(iv))
		}
		out := make([]byte, len(plaintext))
		cipher.NewCTR(block, iv).XORKeyStream(out, plaintext)
		return out, nil
	case "cfb":
		if len(iv) != bs {
			return nil, fmt.Errorf("%s-cfb requires %d-byte IV, got %d", name, bs, len(iv))
		}
		out := make([]byte, len(plaintext))
		cipher.NewCFBEncrypter(block, iv).XORKeyStream(out, plaintext)
		return out, nil
	case "ofb":
		if len(iv) != bs {
			return nil, fmt.Errorf("%s-ofb requires %d-byte IV, got %d", name, bs, len(iv))
		}
		out := make([]byte, len(plaintext))
		cipher.NewOFB(block, iv).XORKeyStream(out, plaintext)
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported %s mode %q (want ecb, cbc, ctr, cfb, or ofb)", name, mode)
	}
}

func blockCipherDecrypt(name string, block cipher.Block, ciphertext, iv []byte, mode, padding string) ([]byte, error) {
	bs := block.BlockSize()
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "ecb":
		raw, err := ecbDecrypt(block, ciphertext)
		if err != nil {
			return nil, err
		}
		return unpadBlock(raw, bs, padding)
	case "", "cbc":
		if len(iv) != bs {
			return nil, fmt.Errorf("%s-cbc requires %d-byte IV, got %d", name, bs, len(iv))
		}
		if len(ciphertext) == 0 || len(ciphertext)%bs != 0 {
			return nil, fmt.Errorf("%s-cbc ciphertext length %d must be a positive multiple of %d", name, len(ciphertext), bs)
		}
		raw := make([]byte, len(ciphertext))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(raw, ciphertext)
		return unpadBlock(raw, bs, padding)
	case "ctr":
		if len(iv) != bs {
			return nil, fmt.Errorf("%s-ctr requires %d-byte IV/counter, got %d", name, bs, len(iv))
		}
		out := make([]byte, len(ciphertext))
		cipher.NewCTR(block, iv).XORKeyStream(out, ciphertext)
		return out, nil
	case "cfb":
		if len(iv) != bs {
			return nil, fmt.Errorf("%s-cfb requires %d-byte IV, got %d", name, bs, len(iv))
		}
		out := make([]byte, len(ciphertext))
		cipher.NewCFBDecrypter(block, iv).XORKeyStream(out, ciphertext)
		return out, nil
	case "ofb":
		if len(iv) != bs {
			return nil, fmt.Errorf("%s-ofb requires %d-byte IV, got %d", name, bs, len(iv))
		}
		out := make([]byte, len(ciphertext))
		cipher.NewOFB(block, iv).XORKeyStream(out, ciphertext)
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported %s mode %q (want ecb, cbc, ctr, cfb, or ofb)", name, mode)
	}
}

// DESEncrypt encrypts plaintext using DES (8-byte key).
func DESEncrypt(plaintext, key, iv []byte, mode, padding string) ([]byte, error) {
	block, err := des.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("des key: %w", err)
	}
	return blockCipherEncrypt("des", block, plaintext, iv, mode, padding)
}

// DESDecrypt decrypts ciphertext using DES (8-byte key).
func DESDecrypt(ciphertext, key, iv []byte, mode, padding string) ([]byte, error) {
	block, err := des.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("des key: %w", err)
	}
	return blockCipherDecrypt("des", block, ciphertext, iv, mode, padding)
}

func expandTripleDESKey(key []byte) ([]byte, error) {
	if len(key) == 24 {
		return key, nil
	}
	if len(key) == 16 {
		// 2-key 3DES (EDE2): K1 || K2 || K1
		out := make([]byte, 24)
		copy(out[0:16], key)
		copy(out[16:24], key[0:8])
		return out, nil
	}
	return nil, fmt.Errorf("3des key must be 16 or 24 bytes, got %d", len(key))
}

// TripleDESEncrypt encrypts plaintext using 3DES (16-byte EDE2 or 24-byte EDE3 key).
func TripleDESEncrypt(plaintext, key, iv []byte, mode, padding string) ([]byte, error) {
	k, err := expandTripleDESKey(key)
	if err != nil {
		return nil, err
	}
	block, err := des.NewTripleDESCipher(k)
	if err != nil {
		return nil, fmt.Errorf("3des key: %w", err)
	}
	return blockCipherEncrypt("3des", block, plaintext, iv, mode, padding)
}

// TripleDESDecrypt decrypts ciphertext using 3DES (16-byte EDE2 or 24-byte EDE3 key).
func TripleDESDecrypt(ciphertext, key, iv []byte, mode, padding string) ([]byte, error) {
	k, err := expandTripleDESKey(key)
	if err != nil {
		return nil, err
	}
	block, err := des.NewTripleDESCipher(k)
	if err != nil {
		return nil, fmt.Errorf("3des key: %w", err)
	}
	return blockCipherDecrypt("3des", block, ciphertext, iv, mode, padding)
}

// ─── XXTEA (Corrected Block TEA, Needham & Wheeler) ──────────────────────────

const xxteaDelta = uint32(0x9e3779b9)

func xxteaBytesToUint32s(data []byte, includeLength bool) []uint32 {
	length := len(data)
	n := (length + 3) / 4
	var v []uint32
	if includeLength {
		v = make([]uint32, n+1)
		v[n] = uint32(length)
	} else {
		v = make([]uint32, n)
	}
	for i := 0; i < length; i++ {
		v[i>>2] |= uint32(data[i]) << ((uint(i) & 3) << 3)
	}
	return v
}

func xxteaUint32sToBytes(v []uint32, includeLength bool) ([]byte, error) {
	n := len(v) << 2
	if includeLength {
		if len(v) == 0 {
			return nil, fmt.Errorf("xxtea: empty decrypted block")
		}
		m := int(v[len(v)-1])
		n -= 4
		if m < n-3 || m > n {
			return nil, fmt.Errorf("xxtea: invalid embedded length %d (expected %d..%d)", m, n-3, n)
		}
		n = m
	}
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = byte(v[i>>2] >> ((uint(i) & 3) << 3))
	}
	return out, nil
}

func xxteaPrepareKey(key []byte) ([4]uint32, error) {
	if len(key) == 0 {
		return [4]uint32{}, fmt.Errorf("xxtea: key must not be empty")
	}
	var fixed [16]byte
	copy(fixed[:], key)
	var k [4]uint32
	for i := 0; i < 4; i++ {
		k[i] = binary.LittleEndian.Uint32(fixed[i*4 : i*4+4])
	}
	return k, nil
}

func xxteaMX(sum, y, z uint32, p, e uint32, k [4]uint32) uint32 {
	return (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ ((sum ^ y) + (k[(p&3)^e] ^ z))
}

// XXTEAEncrypt encrypts plaintext using standard Corrected Block TEA (XXTEA).
func XXTEAEncrypt(plaintext, key []byte, includeLength bool) ([]byte, error) {
	if len(plaintext) == 0 {
		return []byte{}, nil
	}
	k, err := xxteaPrepareKey(key)
	if err != nil {
		return nil, err
	}
	v := xxteaBytesToUint32s(plaintext, includeLength)
	if len(v) < 2 {
		// Pad single-word block to minimum 2 words (8 bytes) required by XXTEA.
		v = append(v, 0)
	}
	n := uint32(len(v))
	rounds := 6 + 52/n
	var sum uint32
	z := v[n-1]
	for rounds > 0 {
		rounds--
		sum += xxteaDelta
		e := (sum >> 2) & 3
		for p := uint32(0); p < n-1; p++ {
			y := v[p+1]
			v[p] += xxteaMX(sum, y, z, p, e, k)
			z = v[p]
		}
		y := v[0]
		v[n-1] += xxteaMX(sum, y, z, n-1, e, k)
		z = v[n-1]
	}
	return xxteaUint32sToBytes(v, false)
}

// XXTEADecrypt decrypts ciphertext using standard Corrected Block TEA (XXTEA).
func XXTEADecrypt(ciphertext, key []byte, includeLength bool) ([]byte, error) {
	if len(ciphertext) == 0 {
		return []byte{}, nil
	}
	if len(ciphertext) < 8 || len(ciphertext)%4 != 0 {
		return nil, fmt.Errorf("xxtea: ciphertext length %d must be at least 8 bytes and a multiple of 4", len(ciphertext))
	}
	k, err := xxteaPrepareKey(key)
	if err != nil {
		return nil, err
	}
	v := xxteaBytesToUint32s(ciphertext, false)
	n := uint32(len(v))
	rounds := 6 + 52/n
	sum := rounds * xxteaDelta
	y := v[0]
	for sum != 0 {
		e := (sum >> 2) & 3
		for p := n - 1; p > 0; p-- {
			z := v[p-1]
			v[p] -= xxteaMX(sum, y, z, p, e, k)
			y = v[p]
		}
		z := v[n-1]
		v[0] -= xxteaMX(sum, y, z, 0, e, k)
		y = v[0]
		sum -= xxteaDelta
	}
	return xxteaUint32sToBytes(v, includeLength)
}

// ─── ChaCha20-Poly1305 AEAD (Pure-Go RFC 8439) ───────────────────────────────

var poly1305Prime = func() *big.Int {
	p := new(big.Int).Lsh(big.NewInt(1), 130)
	return p.Sub(p, big.NewInt(5))
}()

func poly1305LEBytesToBig(b []byte) *big.Int {
	rev := make([]byte, len(b))
	for i := range b {
		rev[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(rev)
}

func poly1305MAC(otk [32]byte, msg []byte) [16]byte {
	var rBytes [16]byte
	copy(rBytes[:], otk[0:16])
	// Clamp r per RFC 8439 Section 2.5
	rBytes[3] &= 15
	rBytes[7] &= 15
	rBytes[11] &= 15
	rBytes[15] &= 15
	rBytes[4] &= 252
	rBytes[8] &= 252
	rBytes[12] &= 252

	r := poly1305LEBytesToBig(rBytes[:])
	s := poly1305LEBytesToBig(otk[16:32])
	acc := new(big.Int)

	var blockBuf [17]byte
	for off := 0; off < len(msg); off += 16 {
		end := off + 16
		if end > len(msg) {
			end = len(msg)
		}
		nLen := end - off
		copy(blockBuf[:nLen], msg[off:end])
		blockBuf[nLen] = 0x01
		n := poly1305LEBytesToBig(blockBuf[:nLen+1])
		acc.Add(acc, n)
		acc.Mul(acc, r)
		acc.Mod(acc, poly1305Prime)
	}

	acc.Add(acc, s)
	var tag [16]byte
	beBytes := acc.Bytes()
	for i := 0; i < 16 && i < len(beBytes); i++ {
		tag[i] = beBytes[len(beBytes)-1-i]
	}
	return tag
}

func chacha20Poly1305Tag(key, nonce, aad, ciphertext []byte) [16]byte {
	var block0 [64]byte
	chacha20Block(key, 0, nonce, &block0)
	var otk [32]byte
	copy(otk[:], block0[:32])

	pad16 := func(n int) int {
		rem := n % 16
		if rem == 0 {
			return 0
		}
		return 16 - rem
	}
	macLen := len(aad) + pad16(len(aad)) + len(ciphertext) + pad16(len(ciphertext)) + 16
	macData := make([]byte, 0, macLen)
	macData = append(macData, aad...)
	macData = append(macData, make([]byte, pad16(len(aad)))...)
	macData = append(macData, ciphertext...)
	macData = append(macData, make([]byte, pad16(len(ciphertext)))...)
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(ciphertext)))
	macData = append(macData, lens[:]...)

	return poly1305MAC(otk, macData)
}

// ChaCha20Poly1305Encrypt seals plaintext with RFC 8439 ChaCha20-Poly1305 AEAD
// (32-byte key, 12-byte nonce), returning ciphertext || 16-byte tag.
func ChaCha20Poly1305Encrypt(plaintext, key, nonce, aad []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("chacha20_poly1305: key must be 32 bytes, got %d", len(key))
	}
	if len(nonce) != 12 {
		return nil, fmt.Errorf("chacha20_poly1305: nonce must be 12 bytes, got %d", len(nonce))
	}
	ct, err := ChaCha20XOR(plaintext, key, nonce, 1)
	if err != nil {
		return nil, err
	}
	tag := chacha20Poly1305Tag(key, nonce, aad, ct)
	out := make([]byte, len(ct)+16)
	copy(out, ct)
	copy(out[len(ct):], tag[:])
	return out, nil
}

// ChaCha20Poly1305Decrypt authenticates and decrypts ciphertext || 16-byte tag
// with RFC 8439 ChaCha20-Poly1305 AEAD.
func ChaCha20Poly1305Decrypt(ciphertextWithTag, key, nonce, aad []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("chacha20_poly1305: key must be 32 bytes, got %d", len(key))
	}
	if len(nonce) != 12 {
		return nil, fmt.Errorf("chacha20_poly1305: nonce must be 12 bytes, got %d", len(nonce))
	}
	if len(ciphertextWithTag) < 16 {
		return nil, fmt.Errorf("chacha20_poly1305: ciphertext too short (%d bytes, need at least 16-byte tag)", len(ciphertextWithTag))
	}
	ct := ciphertextWithTag[:len(ciphertextWithTag)-16]
	gotTag := ciphertextWithTag[len(ciphertextWithTag)-16:]
	wantTag := chacha20Poly1305Tag(key, nonce, aad, ct)
	if subtle.ConstantTimeCompare(gotTag, wantTag[:]) != 1 {
		return nil, fmt.Errorf("chacha20_poly1305: authentication tag verification failed")
	}
	return ChaCha20XOR(ct, key, nonce, 1)
}
