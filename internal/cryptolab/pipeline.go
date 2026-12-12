package cryptolab

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const stepPreviewMaxBytes = 65536

// ListOperations returns the full self-describing catalog of composable pipeline
// operations so GUI and CLI clients can render dynamic operation cards.
func ListOperations() []OperationSpec {
	keyEncParam := OperationParamSpec{
		Name: "key_encoding", Label: "Key Encoding", Type: "select",
		Default: "utf8", Options: []string{"utf8", "hex", "base64"},
	}
	cipherKeyEncParam := OperationParamSpec{
		Name: "key_encoding", Label: "Key Encoding", Type: "select",
		Default: "hex", Options: []string{"hex", "utf8", "base64"},
	}
	ivEncParam := OperationParamSpec{
		Name: "iv_encoding", Label: "IV / Nonce Encoding", Type: "select",
		Default: "hex", Options: []string{"hex", "utf8", "base64"},
	}
	digestOutParam := OperationParamSpec{
		Name: "output_encoding", Label: "Output Encoding", Type: "select",
		Default: "hex", Options: []string{"hex", "hex_upper", "base64", "raw"},
	}
	aesModeParam := OperationParamSpec{
		Name: "mode", Label: "Mode", Type: "select",
		Default: "cbc", Options: []string{"ecb", "cbc", "ctr", "cfb", "ofb", "gcm"},
	}
	sm4ModeParam := OperationParamSpec{
		Name: "mode", Label: "Mode", Type: "select",
		Default: "cbc", Options: []string{"ecb", "cbc", "ctr"},
	}
	desModeParam := OperationParamSpec{
		Name: "mode", Label: "Mode", Type: "select",
		Default: "cbc", Options: []string{"ecb", "cbc", "ctr", "cfb", "ofb"},
	}
	paddingParam := OperationParamSpec{
		Name: "padding", Label: "Padding", Type: "select",
		Default: "pkcs7", Options: []string{"pkcs7", "zero", "none"},
	}
	saltEncParam := OperationParamSpec{
		Name: "salt_encoding", Label: "Salt Encoding", Type: "select",
		Default: "utf8", Options: []string{"utf8", "hex", "base64"},
	}
	sigEncParam := OperationParamSpec{
		Name: "signature_encoding", Label: "Signature Encoding", Type: "select",
		Default: "base64", Options: []string{"base64", "hex", "utf8"},
	}

	return []OperationSpec{
		// ── Codecs ──
		{
			Name: "base64_encode", Category: "codec", Label: "Base64 Encode",
			Description: "Encode bytes to Base64 with optional custom 64-char alphabet and no-padding mode.",
			Params: []OperationParamSpec{
				{Name: "alphabet", Label: "Alphabet", Type: "string", Default: "standard", Placeholder: "standard, url, or 64-char custom alphabet"},
				{Name: "raw", Label: "No Padding (Raw)", Type: "boolean", Default: "false"},
			},
		},
		{
			Name: "base64_decode", Category: "codec", Label: "Base64 Decode",
			Description: "Decode Base64 with optional custom 64-char alphabet and no-padding mode.",
			Params: []OperationParamSpec{
				{Name: "alphabet", Label: "Alphabet", Type: "string", Default: "standard", Placeholder: "standard, url, or 64-char custom alphabet"},
				{Name: "raw", Label: "No Padding (Raw)", Type: "boolean", Default: "false"},
			},
		},
		{
			Name: "hex_encode", Category: "codec", Label: "Hex Encode",
			Description: "Encode raw bytes as hexadecimal characters.",
			Params: []OperationParamSpec{
				{Name: "uppercase", Label: "Uppercase", Type: "boolean", Default: "false"},
				{Name: "delimiter", Label: "Delimiter", Type: "string", Default: "", Placeholder: "optional separator e.g. space or :"},
			},
		},
		{
			Name: "hex_decode", Category: "codec", Label: "Hex Decode",
			Description: "Decode hexadecimal text (tolerates whitespace, 0x prefixes, and :/-/, separators).",
		},
		{
			Name: "url_encode", Category: "codec", Label: "URL Encode",
			Description: "Percent-encode bytes for query, path, or all-byte encoding.",
			Params: []OperationParamSpec{
				{Name: "mode", Label: "Mode", Type: "select", Default: "query", Options: []string{"query", "path", "all"}},
			},
		},
		{
			Name: "url_decode", Category: "codec", Label: "URL Decode",
			Description: "Decode URL percent-encoded strings.",
			Params: []OperationParamSpec{
				{Name: "mode", Label: "Mode", Type: "select", Default: "query", Options: []string{"query", "path"}},
			},
		},
		{
			Name: "base32_encode", Category: "codec", Label: "Base32 Encode",
			Description: "Encode bytes to Base32 (standard, hex, or custom 32-char alphabet).",
			Params: []OperationParamSpec{
				{Name: "alphabet", Label: "Alphabet", Type: "string", Default: "standard", Placeholder: "standard, hex, or 32-char custom alphabet"},
				{Name: "raw", Label: "No Padding (Raw)", Type: "boolean", Default: "false"},
			},
		},
		{
			Name: "base32_decode", Category: "codec", Label: "Base32 Decode",
			Description: "Decode Base32 (standard, hex, or custom 32-char alphabet).",
			Params: []OperationParamSpec{
				{Name: "alphabet", Label: "Alphabet", Type: "string", Default: "standard", Placeholder: "standard, hex, or 32-char custom alphabet"},
				{Name: "raw", Label: "No Padding (Raw)", Type: "boolean", Default: "false"},
			},
		},

		// ── Compression ──
		{
			Name: "gzip_compress", Category: "compression", Label: "Gzip Compress",
			Description: "Compress payload using Gzip.",
			Params: []OperationParamSpec{
				{Name: "level", Label: "Level (-1..9)", Type: "number", Default: "-1"},
			},
		},
		{
			Name: "gzip_decompress", Category: "compression", Label: "Gzip Decompress",
			Description: "Decompress Gzip payload (bounded to 16 MiB).",
		},
		{
			Name: "zlib_compress", Category: "compression", Label: "Zlib Compress",
			Description: "Compress payload using Zlib (RFC 1950).",
			Params: []OperationParamSpec{
				{Name: "level", Label: "Level (-1..9)", Type: "number", Default: "-1"},
			},
		},
		{
			Name: "zlib_decompress", Category: "compression", Label: "Zlib Decompress",
			Description: "Decompress Zlib payload (bounded to 16 MiB).",
		},
		{
			Name: "deflate_compress", Category: "compression", Label: "Deflate Compress",
			Description: "Compress payload using raw DEFLATE (RFC 1951).",
			Params: []OperationParamSpec{
				{Name: "level", Label: "Level (-1..9)", Type: "number", Default: "-1"},
			},
		},
		{
			Name: "deflate_decompress", Category: "compression", Label: "Deflate Decompress",
			Description: "Decompress raw DEFLATE payload (bounded to 16 MiB).",
		},

		// ── XOR ──
		{
			Name: "xor", Category: "xor", Label: "XOR (Repeating Key)",
			Description: "XOR payload against a repeating UTF-8, hex, or base64 key.",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Key", Type: "string", Required: true, Placeholder: "key material"},
				keyEncParam,
			},
		},
		{
			Name: "xor_bruteforce", Category: "xor", Label: "XOR Brute Force (Single-Byte)",
			Description: "Score all 256 single-byte XOR keys by printable ASCII frequency.",
			Params: []OperationParamSpec{
				{Name: "top_n", Label: "Top N Candidates", Type: "number", Default: "5"},
				{Name: "output_mode", Label: "Output Mode", Type: "select", Default: "json", Options: []string{"json", "best"}},
			},
		},

		// ── Hashes & HMAC ──
		{
			Name: "md5", Category: "hash", Label: "MD5 (Custom IV Supported)",
			Description: "Compute MD5 digest; optionally override the 4x32-bit LE initial chaining state via iv_hex.",
			Params: []OperationParamSpec{
				{Name: "iv_hex", Label: "Custom IV (32 hex chars, 4x32-bit LE)", Type: "hex", Placeholder: "0123456789abcdeffedcba9876543210"},
				digestOutParam,
			},
		},
		{
			Name: "sha1", Category: "hash", Label: "SHA-1",
			Description: "Compute SHA-1 digest.",
			Params:      []OperationParamSpec{digestOutParam},
		},
		{
			Name: "sha256", Category: "hash", Label: "SHA-256 (Custom IV Supported)",
			Description: "Compute SHA-256 digest; optionally override the 8x32-bit BE initial hash state via iv_hex.",
			Params: []OperationParamSpec{
				{Name: "iv_hex", Label: "Custom IV (64 hex chars, 8x32-bit BE)", Type: "hex", Placeholder: "6a09e667bb67ae853c6ef372a54ff53a..."},
				digestOutParam,
			},
		},
		{
			Name: "sha512", Category: "hash", Label: "SHA-512",
			Description: "Compute SHA-512 digest.",
			Params:      []OperationParamSpec{digestOutParam},
		},
		{
			Name: "hmac_md5", Category: "hmac", Label: "HMAC-MD5",
			Description: "Compute HMAC-MD5 with a secret key.",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Secret Key", Type: "string", Required: true},
				keyEncParam,
				digestOutParam,
			},
		},
		{
			Name: "hmac_sha1", Category: "hmac", Label: "HMAC-SHA1",
			Description: "Compute HMAC-SHA1 with a secret key.",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Secret Key", Type: "string", Required: true},
				keyEncParam,
				digestOutParam,
			},
		},
		{
			Name: "hmac_sha256", Category: "hmac", Label: "HMAC-SHA256",
			Description: "Compute HMAC-SHA256 with a secret key.",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Secret Key", Type: "string", Required: true},
				keyEncParam,
				digestOutParam,
			},
		},
		{
			Name: "hmac_sha512", Category: "hmac", Label: "HMAC-SHA512",
			Description: "Compute HMAC-SHA512 with a secret key.",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Secret Key", Type: "string", Required: true},
				keyEncParam,
				digestOutParam,
			},
		},
		{
			Name: "crc32", Category: "hash", Label: "CRC-32",
			Description: "Compute CRC-32 checksum (IEEE, Castagnoli, or Koopman).",
			Params: []OperationParamSpec{
				{Name: "polynomial", Label: "Polynomial", Type: "select", Default: "ieee", Options: []string{"ieee", "castagnoli", "koopman"}},
				digestOutParam,
			},
		},
		{
			Name: "sm3", Category: "hash", Label: "SM3 (GM/T 0004-2012)",
			Description: "Compute Chinese National Standard SM3 256-bit cryptographic digest.",
			Params:      []OperationParamSpec{digestOutParam},
		},
		{
			Name: "hmac_sm3", Category: "hmac", Label: "HMAC-SM3",
			Description: "Compute HMAC-SM3 with a secret key.",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Secret Key", Type: "string", Required: true},
				keyEncParam,
				digestOutParam,
			},
		},
		{
			Name: "sha3_256", Category: "hash", Label: "SHA3-256",
			Description: "Compute FIPS 202 SHA3-256 digest.",
			Params:      []OperationParamSpec{digestOutParam},
		},
		{
			Name: "blake2b_256", Category: "hash", Label: "BLAKE2b-256",
			Description: "Compute RFC 7693 BLAKE2b-256 digest.",
			Params:      []OperationParamSpec{digestOutParam},
		},
		{
			Name: "murmur3", Category: "hash", Label: "MurmurHash3 (32-bit)",
			Description: "Compute 32-bit x86 MurmurHash3 with configurable seed.",
			Params: []OperationParamSpec{
				{Name: "seed", Label: "Seed (uint32)", Type: "number", Default: "0"},
				digestOutParam,
			},
		},
		{
			Name: "fnv1a", Category: "hash", Label: "FNV-1a (32/64-bit)",
			Description: "Compute FNV-1a non-cryptographic hash (32-bit or 64-bit).",
			Params: []OperationParamSpec{
				{Name: "bits", Label: "Width", Type: "select", Default: "32", Options: []string{"32", "64"}},
				digestOutParam,
			},
		},
		{
			Name: "adler32", Category: "hash", Label: "Adler-32",
			Description: "Compute RFC 1950 Adler-32 checksum.",
			Params:      []OperationParamSpec{digestOutParam},
		},
		{
			Name: "crc16", Category: "hash", Label: "CRC-16 (CCITT / MODBUS)",
			Description: "Compute CRC-16 checksum (CCITT-FALSE, XMODEM, MODBUS, or IBM).",
			Params: []OperationParamSpec{
				{Name: "variant", Label: "Variant", Type: "select", Default: "ccitt", Options: []string{"ccitt", "xmodem", "modbus", "ibm"}},
				digestOutParam,
			},
		},

		// ── KDFs ──
		{
			Name: "pbkdf2", Category: "kdf", Label: "PBKDF2-HMAC",
			Description: "Derive key bytes from input password using PBKDF2-HMAC (SHA1/SHA256/SHA512/SM3).",
			Params: []OperationParamSpec{
				{Name: "salt", Label: "Salt", Type: "string", Placeholder: "salt value"},
				saltEncParam,
				{Name: "iterations", Label: "Iterations", Type: "number", Default: "1000"},
				{Name: "key_len", Label: "Key Length (bytes)", Type: "number", Default: "32"},
				{Name: "hash", Label: "Hash", Type: "select", Default: "sha256", Options: []string{"sha256", "sha1", "sha512", "sm3", "md5"}},
				digestOutParam,
			},
		},
		{
			Name: "hkdf", Category: "kdf", Label: "HKDF (RFC 5869)",
			Description: "Derive key bytes from input keying material using HKDF (SHA256/SHA512/SHA1/SM3).",
			Params: []OperationParamSpec{
				{Name: "salt", Label: "Salt", Type: "string", Placeholder: "optional salt"},
				saltEncParam,
				{Name: "info", Label: "Info / Context", Type: "string", Placeholder: "optional context info"},
				{Name: "info_encoding", Label: "Info Encoding", Type: "select", Default: "utf8", Options: []string{"utf8", "hex", "base64"}},
				{Name: "key_len", Label: "Key Length (bytes)", Type: "number", Default: "32"},
				{Name: "hash", Label: "Hash", Type: "select", Default: "sha256", Options: []string{"sha256", "sha512", "sha1", "sm3"}},
				digestOutParam,
			},
		},
		{
			Name: "scrypt", Category: "kdf", Label: "scrypt (RFC 7914)",
			Description: "Derive key bytes from input password using memory-hard scrypt KDF.",
			Params: []OperationParamSpec{
				{Name: "salt", Label: "Salt", Type: "string", Placeholder: "salt value"},
				saltEncParam,
				{Name: "n", Label: "Cost Factor N (power of 2)", Type: "number", Default: "16384"},
				{Name: "r", Label: "Block Size r", Type: "number", Default: "8"},
				{Name: "p", Label: "Parallelism p", Type: "number", Default: "1"},
				{Name: "key_len", Label: "Key Length (bytes)", Type: "number", Default: "32"},
				digestOutParam,
			},
		},
		{
			Name: "evp_bytes_to_key", Category: "kdf", Label: "OpenSSL EVP_BytesToKey",
			Description: "Derive OpenSSL-compatible key (and optional IV) from input password and 8-byte salt.",
			Params: []OperationParamSpec{
				{Name: "salt", Label: "Salt (up to 8 bytes)", Type: "hex", Placeholder: "optional 8-byte OpenSSL salt"},
				{Name: "salt_encoding", Label: "Salt Encoding", Type: "select", Default: "hex", Options: []string{"hex", "utf8", "base64"}},
				{Name: "key_len", Label: "Key Length (bytes)", Type: "number", Default: "32"},
				{Name: "iv_len", Label: "IV Length (bytes)", Type: "number", Default: "16"},
				{Name: "count", Label: "Iterations", Type: "number", Default: "1"},
				{Name: "hash", Label: "Hash", Type: "select", Default: "md5", Options: []string{"md5", "sha256", "sha1", "sha512"}},
				{Name: "output_encoding", Label: "Output Encoding", Type: "select", Default: "hex", Options: []string{"hex", "hex_upper", "base64", "raw", "json"}},
			},
		},

		// ── Symmetric Ciphers ──
		{
			Name: "aes_encrypt", Category: "cipher", Label: "AES Encrypt",
			Description: "Encrypt using AES-128/192/256 (ECB, CBC, CTR, CFB, OFB, GCM).",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Key (16/24/32 bytes)", Type: "hex", Required: true},
				cipherKeyEncParam,
				{Name: "iv", Label: "IV / Nonce", Type: "hex", Placeholder: "16 bytes (12 bytes for GCM)"},
				ivEncParam,
				aesModeParam,
				paddingParam,
				{Name: "aad_hex", Label: "GCM AAD (Hex)", Type: "hex", Placeholder: "optional additional authenticated data"},
			},
		},
		{
			Name: "aes_decrypt", Category: "cipher", Label: "AES Decrypt",
			Description: "Decrypt using AES-128/192/256 (ECB, CBC, CTR, CFB, OFB, GCM).",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Key (16/24/32 bytes)", Type: "hex", Required: true},
				cipherKeyEncParam,
				{Name: "iv", Label: "IV / Nonce", Type: "hex", Placeholder: "16 bytes (12 bytes for GCM)"},
				ivEncParam,
				aesModeParam,
				paddingParam,
				{Name: "aad_hex", Label: "GCM AAD (Hex)", Type: "hex", Placeholder: "optional additional authenticated data"},
			},
		},
		{
			Name: "sm4_encrypt", Category: "cipher", Label: "SM4 Encrypt (GB/T 32907)",
			Description: "Encrypt using standard pure-Go SM4 (ECB, CBC, CTR).",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Key (16 bytes)", Type: "hex", Required: true},
				cipherKeyEncParam,
				{Name: "iv", Label: "IV / Counter (16 bytes)", Type: "hex"},
				ivEncParam,
				sm4ModeParam,
				paddingParam,
			},
		},
		{
			Name: "sm4_decrypt", Category: "cipher", Label: "SM4 Decrypt (GB/T 32907)",
			Description: "Decrypt using standard pure-Go SM4 (ECB, CBC, CTR).",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Key (16 bytes)", Type: "hex", Required: true},
				cipherKeyEncParam,
				{Name: "iv", Label: "IV / Counter (16 bytes)", Type: "hex"},
				ivEncParam,
				sm4ModeParam,
				paddingParam,
			},
		},
		{
			Name: "chacha20_encrypt", Category: "cipher", Label: "ChaCha20 Encrypt",
			Description: "Encrypt using RFC 8439 ChaCha20 (32-byte key, 12-byte nonce).",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Key (32 bytes)", Type: "hex", Required: true},
				cipherKeyEncParam,
				{Name: "nonce", Label: "Nonce (12 bytes)", Type: "hex", Required: true},
				ivEncParam,
				{Name: "counter", Label: "Initial Counter", Type: "number", Default: "0"},
			},
		},
		{
			Name: "chacha20_decrypt", Category: "cipher", Label: "ChaCha20 Decrypt",
			Description: "Decrypt using RFC 8439 ChaCha20 (32-byte key, 12-byte nonce).",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Key (32 bytes)", Type: "hex", Required: true},
				cipherKeyEncParam,
				{Name: "nonce", Label: "Nonce (12 bytes)", Type: "hex", Required: true},
				ivEncParam,
				{Name: "counter", Label: "Initial Counter", Type: "number", Default: "0"},
			},
		},
		{
			Name: "rc4_encrypt", Category: "cipher", Label: "RC4 / RC4-dropN Encrypt",
			Description: "Encrypt using RC4 with optional initial keystream byte drop.",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Key (1..256 bytes)", Type: "hex", Required: true},
				cipherKeyEncParam,
				{Name: "drop", Label: "Drop Initial Keystream Bytes", Type: "number", Default: "0"},
			},
		},
		{
			Name: "rc4_decrypt", Category: "cipher", Label: "RC4 / RC4-dropN Decrypt",
			Description: "Decrypt using RC4 with optional initial keystream byte drop.",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Key (1..256 bytes)", Type: "hex", Required: true},
				cipherKeyEncParam,
				{Name: "drop", Label: "Drop Initial Keystream Bytes", Type: "number", Default: "0"},
			},
		},
		{
			Name: "des_encrypt", Category: "cipher", Label: "DES Encrypt",
			Description: "Encrypt using DES (8-byte key; ECB, CBC, CTR, CFB, OFB).",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Key (8 bytes)", Type: "hex", Required: true},
				cipherKeyEncParam,
				{Name: "iv", Label: "IV (8 bytes)", Type: "hex"},
				ivEncParam,
				desModeParam,
				paddingParam,
			},
		},
		{
			Name: "des_decrypt", Category: "cipher", Label: "DES Decrypt",
			Description: "Decrypt using DES (8-byte key; ECB, CBC, CTR, CFB, OFB).",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Key (8 bytes)", Type: "hex", Required: true},
				cipherKeyEncParam,
				{Name: "iv", Label: "IV (8 bytes)", Type: "hex"},
				ivEncParam,
				desModeParam,
				paddingParam,
			},
		},
		{
			Name: "3des_encrypt", Category: "cipher", Label: "3DES Encrypt (Triple DES)",
			Description: "Encrypt using 3DES (16-byte EDE2 or 24-byte EDE3 key).",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Key (16 or 24 bytes)", Type: "hex", Required: true},
				cipherKeyEncParam,
				{Name: "iv", Label: "IV (8 bytes)", Type: "hex"},
				ivEncParam,
				desModeParam,
				paddingParam,
			},
		},
		{
			Name: "3des_decrypt", Category: "cipher", Label: "3DES Decrypt (Triple DES)",
			Description: "Decrypt using 3DES (16-byte EDE2 or 24-byte EDE3 key).",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Key (16 or 24 bytes)", Type: "hex", Required: true},
				cipherKeyEncParam,
				{Name: "iv", Label: "IV (8 bytes)", Type: "hex"},
				ivEncParam,
				desModeParam,
				paddingParam,
			},
		},
		{
			Name: "xxtea_encrypt", Category: "cipher", Label: "XXTEA Encrypt",
			Description: "Encrypt using Corrected Block TEA (XXTEA) with 16-byte zero-padded key.",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Key (up to 16 bytes)", Type: "string", Required: true},
				keyEncParam,
				{Name: "include_length", Label: "Include Length Trailer", Type: "boolean", Default: "true"},
			},
		},
		{
			Name: "xxtea_decrypt", Category: "cipher", Label: "XXTEA Decrypt",
			Description: "Decrypt using Corrected Block TEA (XXTEA) with 16-byte zero-padded key.",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Key (up to 16 bytes)", Type: "string", Required: true},
				keyEncParam,
				{Name: "include_length", Label: "Include Length Trailer", Type: "boolean", Default: "true"},
			},
		},
		{
			Name: "chacha20_poly1305_encrypt", Category: "cipher", Label: "ChaCha20-Poly1305 Encrypt (AEAD)",
			Description: "Encrypt and authenticate using RFC 8439 ChaCha20-Poly1305 (32-byte key, 12-byte nonce).",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Key (32 bytes)", Type: "hex", Required: true},
				cipherKeyEncParam,
				{Name: "nonce", Label: "Nonce (12 bytes)", Type: "hex", Required: true},
				ivEncParam,
				{Name: "aad_hex", Label: "AAD (Hex)", Type: "hex", Placeholder: "optional additional authenticated data"},
			},
		},
		{
			Name: "chacha20_poly1305_decrypt", Category: "cipher", Label: "ChaCha20-Poly1305 Decrypt (AEAD)",
			Description: "Verify tag and decrypt RFC 8439 ChaCha20-Poly1305 ciphertext || 16-byte tag.",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Key (32 bytes)", Type: "hex", Required: true},
				cipherKeyEncParam,
				{Name: "nonce", Label: "Nonce (12 bytes)", Type: "hex", Required: true},
				ivEncParam,
				{Name: "aad_hex", Label: "AAD (Hex)", Type: "hex", Placeholder: "optional additional authenticated data"},
			},
		},

		// ── Asymmetric & Signatures ──
		{
			Name: "rsa_encrypt", Category: "asymmetric", Label: "RSA Encrypt",
			Description: "Encrypt payload with an RSA public key (PEM or base64/hex DER).",
			Params: []OperationParamSpec{
				{Name: "public_key", Label: "Public Key (PEM / DER)", Type: "string", Required: true},
				{Name: "padding", Label: "Padding", Type: "select", Default: "oaep_sha256", Options: []string{"oaep_sha256", "pkcs1v15", "oaep_sha1", "oaep_sha512"}},
			},
		},
		{
			Name: "rsa_decrypt", Category: "asymmetric", Label: "RSA Decrypt",
			Description: "Decrypt ciphertext with an RSA private key (PEM or base64/hex DER).",
			Params: []OperationParamSpec{
				{Name: "private_key", Label: "Private Key (PEM / DER)", Type: "string", Required: true},
				{Name: "padding", Label: "Padding", Type: "select", Default: "oaep_sha256", Options: []string{"oaep_sha256", "pkcs1v15", "oaep_sha1", "oaep_sha512"}},
			},
		},
		{
			Name: "rsa_sign", Category: "asymmetric", Label: "RSA Sign",
			Description: "Sign payload with an RSA private key (PKCS#1 v1.5 or PSS).",
			Params: []OperationParamSpec{
				{Name: "private_key", Label: "Private Key (PEM / DER)", Type: "string", Required: true},
				{Name: "scheme", Label: "Scheme", Type: "select", Default: "pkcs1v15_sha256", Options: []string{"pkcs1v15_sha256", "pss_sha256", "pkcs1v15_sha512", "pss_sha512", "pkcs1v15_sha1"}},
				{Name: "output_encoding", Label: "Output Encoding", Type: "select", Default: "raw", Options: []string{"raw", "hex", "hex_upper", "base64"}},
			},
		},
		{
			Name: "rsa_verify", Category: "asymmetric", Label: "RSA Verify",
			Description: "Verify an RSA signature over the input payload using a public key.",
			Params: []OperationParamSpec{
				{Name: "public_key", Label: "Public Key (PEM / DER)", Type: "string", Required: true},
				{Name: "signature", Label: "Signature", Type: "string", Required: true},
				sigEncParam,
				{Name: "scheme", Label: "Scheme", Type: "select", Default: "pkcs1v15_sha256", Options: []string{"pkcs1v15_sha256", "pss_sha256", "pkcs1v15_sha512", "pss_sha512", "pkcs1v15_sha1"}},
			},
		},
		{
			Name: "ecdsa_verify", Category: "asymmetric", Label: "ECDSA Verify",
			Description: "Verify an ASN.1 DER or raw r||s ECDSA signature over the input payload.",
			Params: []OperationParamSpec{
				{Name: "public_key", Label: "Public Key (PEM / DER)", Type: "string", Required: true},
				{Name: "signature", Label: "Signature", Type: "string", Required: true},
				sigEncParam,
				{Name: "hash", Label: "Hash", Type: "select", Default: "sha256", Options: []string{"sha256", "sha384", "sha512", "sha1"}},
			},
		},
		{
			Name: "ed25519_verify", Category: "asymmetric", Label: "Ed25519 Verify",
			Description: "Verify an Ed25519 signature over the input payload.",
			Params: []OperationParamSpec{
				{Name: "public_key", Label: "Public Key (PEM / DER / 32B hex or base64)", Type: "string", Required: true},
				{Name: "signature", Label: "Signature (64 bytes)", Type: "string", Required: true},
				sigEncParam,
			},
		},

		// ── JWT ──
		{
			Name: "jwt_decode", Category: "jwt", Label: "JWT Decode",
			Description: "Decode a compact JWT into pretty-printed JSON header, payload, and signature hex.",
		},
		{
			Name: "jwt_sign", Category: "jwt", Label: "JWT Sign",
			Description: "Sign JSON payload bytes into a compact JWT (HS256, HS384, HS512, RS256, RS512, ES256, EdDSA).",
			Params: []OperationParamSpec{
				{Name: "alg", Label: "Algorithm", Type: "select", Default: "HS256", Options: []string{"HS256", "HS384", "HS512", "RS256", "RS512", "ES256", "EdDSA"}},
				{Name: "key", Label: "Secret or Private Key PEM", Type: "string", Required: true},
				keyEncParam,
			},
		},
		{
			Name: "jwt_verify", Category: "jwt", Label: "JWT Verify",
			Description: "Verify a compact JWT signature using HMAC secret or asymmetric public key (rejects alg=none).",
			Params: []OperationParamSpec{
				{Name: "key", Label: "Secret or Public Key PEM", Type: "string", Required: true},
				keyEncParam,
			},
		},

		// ── Protobuf ──
		{
			Name: "protobuf_decode", Category: "protobuf", Label: "Protobuf Wire Decode (Schema-less)",
			Description: "Decode raw Protobuf wire bytes into an indented JSON AST without a .proto schema.",
		},
	}
}

// RunPipeline executes an ordered chain of CyberChef-style operations, recording
// per-step previews, lengths, timings, and precise error attribution.
func RunPipeline(req PipelineRequest) *PipelineResult {
	totalStart := time.Now()
	res := &PipelineResult{
		Success:    false,
		FailedStep: -1,
		Steps:      make([]PipelineStepResult, 0, len(req.Steps)),
	}

	cur, err := decodeParamBytes(req.Input, req.InputEncoding)
	if err != nil {
		res.Error = fmt.Sprintf("input decode (%s): %v", req.InputEncoding, err)
		res.TotalElapsedUS = time.Since(totalStart).Microseconds()
		return res
	}

	for idx, step := range req.Steps {
		if step.Disabled {
			res.Steps = append(res.Steps, PipelineStepResult{
				Index:      idx,
				Op:         step.Op,
				Disabled:   true,
				OutputUTF8: safeUTF8Preview(cur, stepPreviewMaxBytes),
				OutputHex:  hexPreview(cur, stepPreviewMaxBytes),
				ByteLen:    len(cur),
				ElapsedUS:  0,
			})
			continue
		}

		stepStart := time.Now()
		next, stepErr := executePipelineStep(cur, step)
		elapsed := time.Since(stepStart).Microseconds()

		if stepErr != nil {
			res.Steps = append(res.Steps, PipelineStepResult{
				Index:     idx,
				Op:        step.Op,
				ByteLen:   len(cur),
				ElapsedUS: elapsed,
				Error:     stepErr.Error(),
			})
			res.FailedStep = idx
			res.Error = fmt.Sprintf("step %d (%s): %v", idx, step.Op, stepErr)
			res.TotalElapsedUS = time.Since(totalStart).Microseconds()
			return res
		}

		cur = next
		res.Steps = append(res.Steps, PipelineStepResult{
			Index:      idx,
			Op:         step.Op,
			OutputUTF8: safeUTF8Preview(cur, stepPreviewMaxBytes),
			OutputHex:  hexPreview(cur, stepPreviewMaxBytes),
			ByteLen:    len(cur),
			ElapsedUS:  elapsed,
		})
	}

	res.Success = true
	res.FailedStep = -1
	res.OutputUTF8 = string(cur)
	res.OutputHex = hex.EncodeToString(cur)
	res.OutputBase64 = base64.StdEncoding.EncodeToString(cur)
	res.ByteLen = len(cur)
	res.TotalElapsedUS = time.Since(totalStart).Microseconds()
	return res
}

func executePipelineStep(data []byte, step PipelineStep) ([]byte, error) {
	p := step.Params
	op := strings.ToLower(strings.TrimSpace(step.Op))

	switch op {
	case "base64_encode":
		return Base64Encode(data, p["alphabet"], parseBoolParam(p["raw"]))
	case "base64_decode":
		return Base64Decode(data, p["alphabet"], parseBoolParam(p["raw"]))
	case "hex_encode":
		return HexEncode(data, parseBoolParam(p["uppercase"]), p["delimiter"]), nil
	case "hex_decode":
		return HexDecode(data)
	case "url_encode":
		return URLEncode(data, p["mode"]), nil
	case "url_decode":
		return URLDecode(data, p["mode"])
	case "base32_encode":
		return Base32Encode(data, p["alphabet"], parseBoolParam(p["raw"]))
	case "base32_decode":
		return Base32Decode(data, p["alphabet"], parseBoolParam(p["raw"]))

	case "gzip_compress":
		level, err := parseIntParamStrict("level", p["level"], -1)
		if err != nil {
			return nil, err
		}
		return GzipCompress(data, level)
	case "gzip_decompress":
		return GzipDecompress(data)
	case "zlib_compress":
		level, err := parseIntParamStrict("level", p["level"], -1)
		if err != nil {
			return nil, err
		}
		return ZlibCompress(data, level)
	case "zlib_decompress":
		return ZlibDecompress(data)
	case "deflate_compress":
		level, err := parseIntParamStrict("level", p["level"], -1)
		if err != nil {
			return nil, err
		}
		return DeflateCompress(data, level)
	case "deflate_decompress":
		return DeflateDecompress(data)

	case "xor":
		key, err := decodeParamBytes(p["key"], p["key_encoding"])
		if err != nil {
			return nil, fmt.Errorf("xor key: %w", err)
		}
		return XORBytes(data, key)
	case "xor_bruteforce":
		topN, err := parseIntParamStrict("top_n", p["top_n"], 5)
		if err != nil {
			return nil, err
		}
		cands := XORBruteforce(data, topN)
		if len(cands) == 0 {
			return nil, fmt.Errorf("xor_bruteforce: input is empty")
		}
		if strings.EqualFold(strings.TrimSpace(p["output_mode"]), "best") {
			return XORBytes(data, []byte{cands[0].KeyByte})
		}
		out, err := json.MarshalIndent(cands, "", "  ")
		if err != nil {
			return nil, err
		}
		return out, nil

	case "md5":
		sum, err := MD5Sum(data, p["iv_hex"])
		if err != nil {
			return nil, err
		}
		return formatDigestOutput(sum, p["output_encoding"])
	case "sha1":
		sum := SHA1Sum(data)
		return formatDigestOutput(sum[:], p["output_encoding"])
	case "sha256":
		sum, err := SHA256Sum(data, p["iv_hex"])
		if err != nil {
			return nil, err
		}
		return formatDigestOutput(sum, p["output_encoding"])
	case "sha512":
		sum := SHA512Sum(data)
		return formatDigestOutput(sum[:], p["output_encoding"])
	case "hmac_md5", "hmac_sha1", "hmac_sha256", "hmac_sha512", "hmac_sm3":
		key, err := decodeParamBytes(p["key"], p["key_encoding"])
		if err != nil {
			return nil, fmt.Errorf("%s key: %w", op, err)
		}
		sum, err := HMACSum(op, data, key)
		if err != nil {
			return nil, err
		}
		return formatDigestOutput(sum, p["output_encoding"])
	case "sm3":
		sum := SM3Sum(data)
		return formatDigestOutput(sum[:], p["output_encoding"])
	case "sha3_256":
		sum := SHA3_256Sum(data)
		return formatDigestOutput(sum[:], p["output_encoding"])
	case "blake2b_256":
		sum := BLAKE2b256Sum(data)
		return formatDigestOutput(sum[:], p["output_encoding"])
	case "murmur3":
		var seed uint32
		if s := strings.TrimSpace(p["seed"]); s != "" {
			v, err := strconv.ParseUint(s, 0, 32)
			if err != nil {
				return nil, fmt.Errorf("murmur3 seed: %w", err)
			}
			seed = uint32(v)
		}
		v := Murmur3Sum32(data, seed)
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], v)
		return formatDigestOutput(buf[:], p["output_encoding"])
	case "fnv1a":
		if strings.TrimSpace(p["bits"]) == "64" {
			v := FNV1a64(data)
			var buf [8]byte
			binary.BigEndian.PutUint64(buf[:], v)
			return formatDigestOutput(buf[:], p["output_encoding"])
		}
		v := FNV1a32(data)
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], v)
		return formatDigestOutput(buf[:], p["output_encoding"])
	case "adler32":
		v := Adler32Sum(data)
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], v)
		return formatDigestOutput(buf[:], p["output_encoding"])
	case "crc16":
		v, err := CRC16Sum(data, p["variant"])
		if err != nil {
			return nil, err
		}
		var buf [2]byte
		binary.BigEndian.PutUint16(buf[:], v)
		return formatDigestOutput(buf[:], p["output_encoding"])
	case "crc32":
		v, err := CRC32Sum(data, p["polynomial"])
		if err != nil {
			return nil, err
		}
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], v)
		return formatDigestOutput(buf[:], p["output_encoding"])

	case "pbkdf2":
		salt, err := decodeParamBytes(p["salt"], p["salt_encoding"])
		if err != nil {
			return nil, fmt.Errorf("pbkdf2 salt: %w", err)
		}
		iters, err := parseIntParamStrict("iterations", p["iterations"], 1000)
		if err != nil {
			return nil, err
		}
		keyLen, err := parseIntParamStrict("key_len", p["key_len"], 32)
		if err != nil {
			return nil, err
		}
		dk, err := PBKDF2Derive(data, salt, iters, keyLen, p["hash"])
		if err != nil {
			return nil, err
		}
		return formatDigestOutput(dk, p["output_encoding"])

	case "hkdf":
		salt, err := decodeParamBytes(p["salt"], p["salt_encoding"])
		if err != nil {
			return nil, fmt.Errorf("hkdf salt: %w", err)
		}
		info, err := decodeParamBytes(p["info"], p["info_encoding"])
		if err != nil {
			return nil, fmt.Errorf("hkdf info: %w", err)
		}
		keyLen, err := parseIntParamStrict("key_len", p["key_len"], 32)
		if err != nil {
			return nil, err
		}
		dk, err := HKDFDerive(data, salt, info, keyLen, p["hash"])
		if err != nil {
			return nil, err
		}
		return formatDigestOutput(dk, p["output_encoding"])

	case "scrypt":
		salt, err := decodeParamBytes(p["salt"], p["salt_encoding"])
		if err != nil {
			return nil, fmt.Errorf("scrypt salt: %w", err)
		}
		nVal, err := parseIntParamStrict("n", p["n"], 16384)
		if err != nil {
			return nil, err
		}
		rVal, err := parseIntParamStrict("r", p["r"], 8)
		if err != nil {
			return nil, err
		}
		pVal, err := parseIntParamStrict("p", p["p"], 1)
		if err != nil {
			return nil, err
		}
		keyLen, err := parseIntParamStrict("key_len", p["key_len"], 32)
		if err != nil {
			return nil, err
		}
		dk, err := ScryptDerive(data, salt, nVal, rVal, pVal, keyLen)
		if err != nil {
			return nil, err
		}
		return formatDigestOutput(dk, p["output_encoding"])

	case "evp_bytes_to_key":
		saltEnc := defaultStr(p["salt_encoding"], "hex")
		var salt []byte
		if strings.TrimSpace(p["salt"]) != "" {
			var err error
			salt, err = decodeParamBytes(p["salt"], saltEnc)
			if err != nil {
				return nil, fmt.Errorf("evp_bytes_to_key salt: %w", err)
			}
		}
		keyLen, err := parseIntParamStrict("key_len", p["key_len"], 32)
		if err != nil {
			return nil, err
		}
		ivLen, err := parseIntParamStrict("iv_len", p["iv_len"], 16)
		if err != nil {
			return nil, err
		}
		count, err := parseIntParamStrict("count", p["count"], 1)
		if err != nil {
			return nil, err
		}
		key, iv, err := EVPBytesToKey(data, salt, keyLen, ivLen, count, p["hash"])
		if err != nil {
			return nil, err
		}
		if strings.EqualFold(strings.TrimSpace(p["output_encoding"]), "json") {
			return json.MarshalIndent(map[string]string{
				"key_hex": hex.EncodeToString(key),
				"iv_hex":  hex.EncodeToString(iv),
			}, "", "  ")
		}
		combined := make([]byte, 0, len(key)+len(iv))
		combined = append(combined, key...)
		combined = append(combined, iv...)
		return formatDigestOutput(combined, p["output_encoding"])

	case "aes_encrypt", "aes_decrypt":
		key, iv, aad, err := parseCipherParams(p)
		if err != nil {
			return nil, err
		}
		if op == "aes_encrypt" {
			return AESEncrypt(data, key, iv, p["mode"], p["padding"], aad)
		}
		return AESDecrypt(data, key, iv, p["mode"], p["padding"], aad)

	case "sm4_encrypt", "sm4_decrypt":
		key, iv, _, err := parseCipherParams(p)
		if err != nil {
			return nil, err
		}
		if op == "sm4_encrypt" {
			return SM4Encrypt(data, key, iv, p["mode"], p["padding"])
		}
		return SM4Decrypt(data, key, iv, p["mode"], p["padding"])

	case "chacha20_encrypt", "chacha20_decrypt":
		keyEnc := defaultStr(p["key_encoding"], "hex")
		key, err := decodeParamBytes(p["key"], keyEnc)
		if err != nil {
			return nil, fmt.Errorf("chacha20 key: %w", err)
		}
		nonceStr := p["nonce"]
		if nonceStr == "" {
			nonceStr = p["iv"]
		}
		ivEnc := defaultStr(p["iv_encoding"], "hex")
		nonce, err := decodeParamBytes(nonceStr, ivEnc)
		if err != nil {
			return nil, fmt.Errorf("chacha20 nonce: %w", err)
		}
		var ctr uint32
		if s := strings.TrimSpace(p["counter"]); s != "" {
			v, err := strconv.ParseUint(s, 0, 32)
			if err != nil {
				return nil, fmt.Errorf("chacha20 counter: %w", err)
			}
			ctr = uint32(v)
		}
		return ChaCha20XOR(data, key, nonce, ctr)

	case "rc4_encrypt", "rc4_decrypt":
		keyEnc := defaultStr(p["key_encoding"], "hex")
		key, err := decodeParamBytes(p["key"], keyEnc)
		if err != nil {
			return nil, fmt.Errorf("rc4 key: %w", err)
		}
		drop, err := parseIntParamStrict("drop", p["drop"], 0)
		if err != nil {
			return nil, err
		}
		return RC4XOR(data, key, drop)

	case "des_encrypt", "des_decrypt":
		key, iv, _, err := parseCipherParams(p)
		if err != nil {
			return nil, err
		}
		if op == "des_encrypt" {
			return DESEncrypt(data, key, iv, p["mode"], p["padding"])
		}
		return DESDecrypt(data, key, iv, p["mode"], p["padding"])

	case "3des_encrypt", "3des_decrypt":
		key, iv, _, err := parseCipherParams(p)
		if err != nil {
			return nil, err
		}
		if op == "3des_encrypt" {
			return TripleDESEncrypt(data, key, iv, p["mode"], p["padding"])
		}
		return TripleDESDecrypt(data, key, iv, p["mode"], p["padding"])

	case "xxtea_encrypt", "xxtea_decrypt":
		key, err := decodeParamBytes(p["key"], p["key_encoding"])
		if err != nil {
			return nil, fmt.Errorf("xxtea key: %w", err)
		}
		incLen := true
		if rawInc := strings.TrimSpace(p["include_length"]); rawInc != "" {
			incLen = parseBoolParam(rawInc)
		}
		if op == "xxtea_encrypt" {
			return XXTEAEncrypt(data, key, incLen)
		}
		return XXTEADecrypt(data, key, incLen)

	case "chacha20_poly1305_encrypt", "chacha20_poly1305_decrypt":
		key, iv, aad, err := parseCipherParams(p)
		if err != nil {
			return nil, err
		}
		if op == "chacha20_poly1305_encrypt" {
			return ChaCha20Poly1305Encrypt(data, key, iv, aad)
		}
		return ChaCha20Poly1305Decrypt(data, key, iv, aad)

	case "rsa_encrypt":
		pubKey := defaultStr(p["public_key"], p["key"])
		return RSAEncrypt(data, pubKey, p["padding"])
	case "rsa_decrypt":
		privKey := defaultStr(p["private_key"], p["key"])
		return RSADecrypt(data, privKey, p["padding"])
	case "rsa_sign":
		privKey := defaultStr(p["private_key"], p["key"])
		sig, err := RSASign(data, privKey, p["scheme"])
		if err != nil {
			return nil, err
		}
		outEnc := defaultStr(p["output_encoding"], "raw")
		return formatDigestOutput(sig, outEnc)
	case "rsa_verify":
		pubKey := defaultStr(p["public_key"], p["key"])
		sigEnc := defaultStr(p["signature_encoding"], "base64")
		sig, err := decodeParamBytes(p["signature"], sigEnc)
		if err != nil {
			return nil, fmt.Errorf("rsa_verify signature: %w", err)
		}
		ok, err := RSAVerify(data, sig, pubKey, p["scheme"])
		if err != nil {
			return nil, err
		}
		return json.MarshalIndent(map[string]any{"valid": ok, "scheme": defaultStr(p["scheme"], "pkcs1v15_sha256")}, "", "  ")
	case "ecdsa_verify":
		pubKey := defaultStr(p["public_key"], p["key"])
		sigEnc := defaultStr(p["signature_encoding"], "base64")
		sig, err := decodeParamBytes(p["signature"], sigEnc)
		if err != nil {
			return nil, fmt.Errorf("ecdsa_verify signature: %w", err)
		}
		ok, err := ECDSAVerify(data, sig, pubKey, p["hash"])
		if err != nil {
			return nil, err
		}
		return json.MarshalIndent(map[string]any{"valid": ok, "hash": defaultStr(p["hash"], "sha256")}, "", "  ")
	case "ed25519_verify":
		pubKey := defaultStr(p["public_key"], p["key"])
		sigEnc := defaultStr(p["signature_encoding"], "base64")
		sig, err := decodeParamBytes(p["signature"], sigEnc)
		if err != nil {
			return nil, fmt.Errorf("ed25519_verify signature: %w", err)
		}
		ok, err := Ed25519Verify(data, sig, pubKey)
		if err != nil {
			return nil, err
		}
		return json.MarshalIndent(map[string]any{"valid": ok}, "", "  ")

	case "jwt_decode":
		dec, err := JWTDecode(string(data))
		if err != nil {
			return nil, err
		}
		return json.MarshalIndent(dec, "", "  ")
	case "jwt_sign":
		tok, err := JWTSign(data, p["key"], p["alg"], p["key_encoding"])
		if err != nil {
			return nil, err
		}
		return []byte(tok), nil
	case "jwt_verify":
		res, err := JWTVerify(string(data), p["key"], p["key_encoding"])
		if err != nil {
			return nil, err
		}
		return json.MarshalIndent(res, "", "  ")

	case "protobuf_decode":
		node, err := DecodeProtobufRaw(data)
		if err != nil {
			return nil, err
		}
		return json.MarshalIndent(node, "", "  ")

	default:
		return nil, fmt.Errorf("unknown pipeline operation %q", step.Op)
	}
}

func parseCipherParams(p map[string]string) (key, iv, aad []byte, err error) {
	keyEnc := defaultStr(p["key_encoding"], "hex")
	key, err = decodeParamBytes(p["key"], keyEnc)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("cipher key: %w", err)
	}
	ivEnc := defaultStr(p["iv_encoding"], "hex")
	ivRaw := p["iv"]
	if ivRaw == "" {
		ivRaw = p["nonce"]
	}
	if ivRaw != "" {
		iv, err = decodeParamBytes(ivRaw, ivEnc)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("cipher iv/nonce: %w", err)
		}
	}
	if aadHex := strings.TrimSpace(p["aad_hex"]); aadHex != "" {
		aad, err = HexDecode([]byte(aadHex))
		if err != nil {
			return nil, nil, nil, fmt.Errorf("cipher aad_hex: %w", err)
		}
	}
	return key, iv, aad, nil
}

func parseBoolParam(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func parseIntParamStrict(name, v string, fallback int) (int, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("invalid integer parameter %s=%q: %w", name, v, err)
	}
	return n, nil
}

func defaultStr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func hexPreview(data []byte, maxBytes int) string {
	if len(data) <= maxBytes {
		return hex.EncodeToString(data)
	}
	return hex.EncodeToString(data[:maxBytes]) + "..."
}
