package cryptolab

import (
	"crypto/hkdf"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"hash"
	"math/bits"
	"strings"
)

const (
	maxKDFKeyLen    = 4096
	maxPBKDF2Iter   = 5_000_000
	maxScryptMemory = 128 << 20 // 128 MiB memory cap
	maxEVPCount     = 1_000_000
)

func resolveHashConstructor(name string) (func() hash.Hash, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "sha256", "sha-256":
		return sha256.New, nil
	case "sha1", "sha-1":
		return sha1.New, nil
	case "sha512", "sha-512":
		return sha512.New, nil
	case "sm3":
		return NewSM3, nil
	case "md5":
		return md5.New, nil
	default:
		return nil, fmt.Errorf("unsupported hash algorithm %q (want sha1, sha256, sha512, sm3, or md5)", name)
	}
}

// PBKDF2Derive derives a key of length keyLen bytes using PBKDF2-HMAC with
// sha1, sha256, sha512, sm3, or md5.
func PBKDF2Derive(password, salt []byte, iterations, keyLen int, hashAlgo string) ([]byte, error) {
	if iterations < 1 || iterations > maxPBKDF2Iter {
		return nil, fmt.Errorf("pbkdf2: iterations %d out of range [1, %d]", iterations, maxPBKDF2Iter)
	}
	if keyLen < 1 || keyLen > maxKDFKeyLen {
		return nil, fmt.Errorf("pbkdf2: key_len %d out of range [1, %d]", keyLen, maxKDFKeyLen)
	}
	hFn, err := resolveHashConstructor(hashAlgo)
	if err != nil {
		return nil, fmt.Errorf("pbkdf2: %w", err)
	}
	return pbkdf2.Key(hFn, string(password), salt, iterations, keyLen)
}

// HKDFDerive derives a key of length keyLen bytes using RFC 5869 HKDF with
// sha256, sha512, sha1, or sm3.
func HKDFDerive(ikm, salt, info []byte, keyLen int, hashAlgo string) ([]byte, error) {
	if keyLen < 1 || keyLen > maxKDFKeyLen {
		return nil, fmt.Errorf("hkdf: key_len %d out of range [1, %d]", keyLen, maxKDFKeyLen)
	}
	hFn, err := resolveHashConstructor(hashAlgo)
	if err != nil {
		return nil, fmt.Errorf("hkdf: %w", err)
	}
	return hkdf.Key(hFn, ikm, salt, string(info), keyLen)
}

// EVPBytesToKey implements OpenSSL's EVP_BytesToKey key/IV derivation function
// using MD5 (default), SHA-256, SHA-1, or SHA-512.
func EVPBytesToKey(password, salt []byte, keyLen, ivLen, count int, hashAlgo string) (key, iv []byte, err error) {
	if count <= 0 {
		count = 1
	}
	if count > maxEVPCount {
		return nil, nil, fmt.Errorf("evp_bytes_to_key: count %d exceeds limit %d", count, maxEVPCount)
	}
	if keyLen < 0 || ivLen < 0 || keyLen+ivLen == 0 || keyLen+ivLen > maxKDFKeyLen {
		return nil, nil, fmt.Errorf("evp_bytes_to_key: invalid key_len=%d iv_len=%d", keyLen, ivLen)
	}
	if len(salt) > 8 {
		salt = salt[:8] // OpenSSL PKCS5_SALT_LEN = 8
	}
	if strings.TrimSpace(hashAlgo) == "" {
		hashAlgo = "md5"
	}
	hFn, err := resolveHashConstructor(hashAlgo)
	if err != nil {
		return nil, nil, fmt.Errorf("evp_bytes_to_key: %w", err)
	}

	total := keyLen + ivLen
	derived := make([]byte, 0, total+64)
	var prev []byte

	for len(derived) < total {
		h := hFn()
		if len(prev) > 0 {
			_, _ = h.Write(prev)
		}
		_, _ = h.Write(password)
		if len(salt) > 0 {
			_, _ = h.Write(salt)
		}
		d := h.Sum(nil)
		for i := 1; i < count; i++ {
			h.Reset()
			_, _ = h.Write(d)
			d = h.Sum(nil)
		}
		derived = append(derived, d...)
		prev = d
	}

	key = append([]byte{}, derived[:keyLen]...)
	if ivLen > 0 {
		iv = append([]byte{}, derived[keyLen:keyLen+ivLen]...)
	}
	return key, iv, nil
}

// ─── Pure-Go RFC 7914 Scrypt ─────────────────────────────────────────────────

// ScryptDerive computes RFC 7914 scrypt key derivation in pure Go with strict
// parameter validation and a 128 MiB memory ceiling.
func ScryptDerive(password, salt []byte, N, r, p, keyLen int) ([]byte, error) {
	if N <= 1 || (N&(N-1)) != 0 {
		return nil, fmt.Errorf("scrypt: N must be a power of 2 greater than 1, got %d", N)
	}
	if r <= 0 || p <= 0 {
		return nil, fmt.Errorf("scrypt: r (%d) and p (%d) must be positive", r, p)
	}
	if keyLen < 1 || keyLen > maxKDFKeyLen {
		return nil, fmt.Errorf("scrypt: key_len %d out of range [1, %d]", keyLen, maxKDFKeyLen)
	}
	// Check overflow and cap working memory (128 * r * N + 128 * r * p).
	blockBytes := uint64(128) * uint64(r)
	if uint64(r) > (1<<20) || uint64(p) > (1<<20) || uint64(N) > (1<<20) {
		return nil, fmt.Errorf("scrypt: parameters (N=%d, r=%d, p=%d) exceed safety bounds", N, r, p)
	}
	vBytes := blockBytes * uint64(N)
	bBytes := blockBytes * uint64(p)
	if vBytes+bBytes > maxScryptMemory {
		return nil, fmt.Errorf("scrypt: required memory (%d bytes) exceeds %d byte cap", vBytes+bBytes, maxScryptMemory)
	}

	b, err := pbkdf2.Key(sha256.New, string(password), salt, 1, int(bBytes))
	if err != nil {
		return nil, fmt.Errorf("scrypt initial pbkdf2: %w", err)
	}

	wordsPerBlock := 32 * r
	v := make([]uint32, N*wordsPerBlock)
	xy := make([]uint32, 2*wordsPerBlock)
	x := xy[:wordsPerBlock]
	y := xy[wordsPerBlock:]

	for i := 0; i < p; i++ {
		chunk := b[i*int(blockBytes) : (i+1)*int(blockBytes)]
		for j := 0; j < wordsPerBlock; j++ {
			x[j] = binary.LittleEndian.Uint32(chunk[j*4 : j*4+4])
		}
		scryptROMix(x, y, v, N, r)
		for j := 0; j < wordsPerBlock; j++ {
			binary.LittleEndian.PutUint32(chunk[j*4:j*4+4], x[j])
		}
	}

	return pbkdf2.Key(sha256.New, string(password), b, 1, keyLen)
}

func scryptSalsa208Core(in *[16]uint32) {
	x := *in
	for i := 0; i < 8; i += 2 {
		// Column round
		x[4] ^= bits.RotateLeft32(x[0]+x[12], 7)
		x[8] ^= bits.RotateLeft32(x[4]+x[0], 9)
		x[12] ^= bits.RotateLeft32(x[8]+x[4], 13)
		x[0] ^= bits.RotateLeft32(x[12]+x[8], 18)

		x[9] ^= bits.RotateLeft32(x[5]+x[1], 7)
		x[13] ^= bits.RotateLeft32(x[9]+x[5], 9)
		x[1] ^= bits.RotateLeft32(x[13]+x[9], 13)
		x[5] ^= bits.RotateLeft32(x[1]+x[13], 18)

		x[14] ^= bits.RotateLeft32(x[10]+x[6], 7)
		x[2] ^= bits.RotateLeft32(x[14]+x[10], 9)
		x[6] ^= bits.RotateLeft32(x[2]+x[14], 13)
		x[10] ^= bits.RotateLeft32(x[6]+x[2], 18)

		x[3] ^= bits.RotateLeft32(x[15]+x[11], 7)
		x[7] ^= bits.RotateLeft32(x[3]+x[15], 9)
		x[11] ^= bits.RotateLeft32(x[7]+x[3], 13)
		x[15] ^= bits.RotateLeft32(x[11]+x[7], 18)

		// Row round
		x[1] ^= bits.RotateLeft32(x[0]+x[3], 7)
		x[2] ^= bits.RotateLeft32(x[1]+x[0], 9)
		x[3] ^= bits.RotateLeft32(x[2]+x[1], 13)
		x[0] ^= bits.RotateLeft32(x[3]+x[2], 18)

		x[6] ^= bits.RotateLeft32(x[5]+x[4], 7)
		x[7] ^= bits.RotateLeft32(x[6]+x[5], 9)
		x[4] ^= bits.RotateLeft32(x[7]+x[6], 13)
		x[5] ^= bits.RotateLeft32(x[4]+x[7], 18)

		x[11] ^= bits.RotateLeft32(x[10]+x[9], 7)
		x[8] ^= bits.RotateLeft32(x[11]+x[10], 9)
		x[9] ^= bits.RotateLeft32(x[8]+x[11], 13)
		x[10] ^= bits.RotateLeft32(x[9]+x[8], 18)

		x[12] ^= bits.RotateLeft32(x[15]+x[14], 7)
		x[13] ^= bits.RotateLeft32(x[12]+x[15], 9)
		x[14] ^= bits.RotateLeft32(x[13]+x[12], 13)
		x[15] ^= bits.RotateLeft32(x[14]+x[13], 18)
	}
	for i := 0; i < 16; i++ {
		in[i] += x[i]
	}
}

func scryptBlockMix(b, out []uint32, r int) {
	var x [16]uint32
	copy(x[:], b[(2*r-1)*16:(2*r)*16])
	for i := 0; i < 2*r; i++ {
		off := i * 16
		for j := 0; j < 16; j++ {
			x[j] ^= b[off+j]
		}
		scryptSalsa208Core(&x)
		var dstOff int
		if (i & 1) == 0 {
			dstOff = (i / 2) * 16
		} else {
			dstOff = (r + i/2) * 16
		}
		copy(out[dstOff:dstOff+16], x[:])
	}
}

func scryptROMix(x, y, v []uint32, N, r int) {
	w := 32 * r
	for i := 0; i < N; i++ {
		copy(v[i*w:(i+1)*w], x)
		scryptBlockMix(x, y, r)
		copy(x, y)
	}
	mask := uint32(N - 1)
	lastChunkWord := (2*r - 1) * 16
	for i := 0; i < N; i++ {
		j := int(x[lastChunkWord] & mask)
		vj := v[j*w : (j+1)*w]
		for k := 0; k < w; k++ {
			x[k] ^= vj[k]
		}
		scryptBlockMix(x, y, r)
		copy(x, y)
	}
}
