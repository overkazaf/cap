package cryptolab

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

func TestSM3AndHMACSM3_OfficialVectors(t *testing.T) {
	// GM/T 0004-2012 Appendix A Example 1: "abc"
	got1 := SM3Sum([]byte("abc"))
	want1 := "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
	if hex.EncodeToString(got1[:]) != want1 {
		t.Fatalf("SM3(\"abc\") = %s, want %s", hex.EncodeToString(got1[:]), want1)
	}

	// GM/T 0004-2012 Appendix A Example 2: 16x "abcd"
	msg2 := bytes.Repeat([]byte("abcd"), 16)
	got2 := SM3Sum(msg2)
	want2 := "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"
	if hex.EncodeToString(got2[:]) != want2 {
		t.Fatalf("SM3(16x\"abcd\") = %s, want %s", hex.EncodeToString(got2[:]), want2)
	}

	// Pipeline execution for sm3 & hmac_sm3
	res := RunPipeline(PipelineRequest{
		Input: "abc",
		Steps: []PipelineStep{{Op: "sm3"}},
	})
	if !res.Success || res.OutputUTF8 != want1 {
		t.Fatalf("pipeline sm3 failed: %+v", res)
	}

	mac1 := HMACSM3([]byte("payload"), []byte("secret"))
	resMac := RunPipeline(PipelineRequest{
		Input: "payload",
		Steps: []PipelineStep{{Op: "hmac_sm3", Params: map[string]string{"key": "secret"}}},
	})
	if !resMac.Success || resMac.OutputUTF8 != hex.EncodeToString(mac1) {
		t.Fatalf("pipeline hmac_sm3 mismatch: %+v vs %x", resMac, mac1)
	}
}

func TestNonCryptoAndModernHashes(t *testing.T) {
	// Murmur3 x86-32 canonical vectors
	if got := Murmur3Sum32([]byte(""), 0); got != 0x00000000 {
		t.Errorf("Murmur3(\"\") = 0x%08x, want 0x00000000", got)
	}
	if got := Murmur3Sum32([]byte("hello"), 0); got != 0x248bfa47 {
		t.Errorf("Murmur3(\"hello\") = 0x%08x, want 0x248bfa47", got)
	}
	if got := Murmur3Sum32([]byte("The quick brown fox jumps over the lazy dog"), 0); got != 0x2e4ff723 {
		t.Errorf("Murmur3(fox) = 0x%08x, want 0x2e4ff723", got)
	}

	// FNV-1a 32 & 64
	if got := FNV1a32([]byte("foobar")); got != 0xbf9cf968 {
		t.Errorf("FNV1a32(\"foobar\") = 0x%08x, want 0xbf9cf968", got)
	}
	if got := FNV1a64([]byte("foobar")); got != 0x85944171f73967e8 {
		t.Errorf("FNV1a64(\"foobar\") = 0x%016x, want 0x85944171f73967e8", got)
	}

	// Adler-32 ("Wikipedia" -> 0x11e60398)
	if got := Adler32Sum([]byte("Wikipedia")); got != 0x11e60398 {
		t.Errorf("Adler32(\"Wikipedia\") = 0x%08x, want 0x11e60398", got)
	}

	// CRC-16 standard "123456789" check values
	checkCRC16 := func(variant string, want uint16) {
		got, err := CRC16Sum([]byte("123456789"), variant)
		if err != nil || got != want {
			t.Errorf("CRC16(%s) = 0x%04x (err=%v), want 0x%04x", variant, got, err, want)
		}
	}
	checkCRC16("ccitt", 0x29b1)
	checkCRC16("xmodem", 0x31c3)
	checkCRC16("modbus", 0x4b37)
	checkCRC16("ibm", 0xbb3d)

	// SHA3-256 ("abc" -> 3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532)
	s3 := SHA3_256Sum([]byte("abc"))
	wantS3 := "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
	if hex.EncodeToString(s3[:]) != wantS3 {
		t.Errorf("SHA3-256(\"abc\") = %x, want %s", s3, wantS3)
	}

	// BLAKE2b-256 RFC 7693 vectors
	b0 := BLAKE2b256Sum(nil)
	wantB0 := "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
	if hex.EncodeToString(b0[:]) != wantB0 {
		t.Errorf("BLAKE2b-256(\"\") = %x, want %s", b0, wantB0)
	}
	bAbc := BLAKE2b256Sum([]byte("abc"))
	wantBAbc := "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
	if hex.EncodeToString(bAbc[:]) != wantBAbc {
		t.Errorf("BLAKE2b-256(\"abc\") = %x, want %s", bAbc, wantBAbc)
	}

	// Smoke pipeline execution for all hash ops
	for _, op := range []string{"murmur3", "fnv1a", "adler32", "crc16", "sha3_256", "blake2b_256"} {
		res := RunPipeline(PipelineRequest{Input: "abc", Steps: []PipelineStep{{Op: op}}})
		if !res.Success || res.OutputUTF8 == "" {
			t.Errorf("pipeline %s failed: %+v", op, res)
		}
	}
}

func TestKDFs_PBKDF2_HKDF_Scrypt_EVP(t *testing.T) {
	// PBKDF2-HMAC-SHA1 RFC 6070 vector: password="password", salt="salt", c=1, dkLen=20
	dk, err := PBKDF2Derive([]byte("password"), []byte("salt"), 1, 20, "sha1")
	if err != nil {
		t.Fatal(err)
	}
	wantPBKDF := "0c60c80f961f0e71f3a9b524af6012062fe037a6"
	if hex.EncodeToString(dk) != wantPBKDF {
		t.Fatalf("PBKDF2-SHA1 = %x, want %s", dk, wantPBKDF)
	}

	// PBKDF2-HMAC-SM3 smoke
	dkSM3, err := PBKDF2Derive([]byte("pass"), []byte("salt"), 100, 32, "sm3")
	if err != nil || len(dkSM3) != 32 {
		t.Fatalf("PBKDF2-SM3 failed: len=%d err=%v", len(dkSM3), err)
	}

	// HKDF-SHA256 RFC 5869 Test Case 1
	ikm, _ := hex.DecodeString("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
	salt, _ := hex.DecodeString("000102030405060708090a0b0c")
	info, _ := hex.DecodeString("f0f1f2f3f4f5f6f7f8f9")
	hkdfOut, err := HKDFDerive(ikm, salt, info, 42, "sha256")
	if err != nil {
		t.Fatal(err)
	}
	wantHKDF := "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
	if hex.EncodeToString(hkdfOut) != wantHKDF {
		t.Fatalf("HKDF-SHA256 = %x, want %s", hkdfOut, wantHKDF)
	}

	// Scrypt RFC 7914 Section 12 Test Vector 1: P="", S="", N=16, r=1, p=1, dkLen=64
	scr1, err := ScryptDerive([]byte(""), []byte(""), 16, 1, 1, 64)
	if err != nil {
		t.Fatal(err)
	}
	wantScr1 := "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
	if hex.EncodeToString(scr1) != wantScr1 {
		t.Fatalf("Scrypt(RFC7914 #1) = %x, want %s", scr1, wantScr1)
	}

	// Scrypt RFC 7914 Section 12 Test Vector 2: P="password", S="NaCl", N=1024, r=8, p=16, dkLen=64
	scr2, err := ScryptDerive([]byte("password"), []byte("NaCl"), 1024, 8, 16, 64)
	if err != nil {
		t.Fatal(err)
	}
	wantScr2 := "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"
	if hex.EncodeToString(scr2) != wantScr2 {
		t.Fatalf("Scrypt(RFC7914 #2) = %x, want %s", scr2, wantScr2)
	}

	// EVP_BytesToKey OpenSSL MD5 test
	evpKey, evpIV, err := EVPBytesToKey([]byte("password"), []byte("12345678"), 32, 16, 1, "md5")
	if err != nil || len(evpKey) != 32 || len(evpIV) != 16 {
		t.Fatalf("EVPBytesToKey failed: key=%d iv=%d err=%v", len(evpKey), len(evpIV), err)
	}
	evpRes := RunPipeline(PipelineRequest{
		Input: "password",
		Steps: []PipelineStep{{Op: "evp_bytes_to_key", Params: map[string]string{
			"salt": "12345678", "salt_encoding": "utf8", "output_encoding": "json",
		}}},
	})
	if !evpRes.Success || !strings.Contains(evpRes.OutputUTF8, hex.EncodeToString(evpKey)) {
		t.Fatalf("pipeline evp_bytes_to_key failed: %+v", evpRes)
	}
}

func TestClassicCiphers_DES_3DES_XXTEA_ChaCha20Poly1305(t *testing.T) {
	// DES CBC roundtrip
	desKey := []byte("12345678")
	desIV := []byte("87654321")
	pt := []byte("mobile-re-classic-cipher-payload")
	ct, err := DESEncrypt(pt, desKey, desIV, "cbc", "pkcs7")
	if err != nil {
		t.Fatal(err)
	}
	dec, err := DESDecrypt(ct, desKey, desIV, "cbc", "pkcs7")
	if err != nil || !bytes.Equal(dec, pt) {
		t.Fatalf("DES roundtrip failed: got=%q err=%v", dec, err)
	}

	// 3DES (16-byte 2-key and 24-byte 3-key) roundtrip
	for _, k := range [][]byte{[]byte("0123456789abcdef"), []byte("0123456789abcdef01234567")} {
		ct3, err := TripleDESEncrypt(pt, k, desIV, "cbc", "pkcs7")
		if err != nil {
			t.Fatal(err)
		}
		dec3, err := TripleDESDecrypt(ct3, k, desIV, "cbc", "pkcs7")
		if err != nil || !bytes.Equal(dec3, pt) {
			t.Fatalf("3DES(%dB) roundtrip failed: got=%q err=%v", len(k), dec3, err)
		}
	}

	// XXTEA roundtrip (with & without length trailer)
	for _, incLen := range []bool{true, false} {
		xpt := []byte("hello xxtea 1234")
		xct, err := XXTEAEncrypt(xpt, []byte("secretkey"), incLen)
		if err != nil {
			t.Fatal(err)
		}
		xdec, err := XXTEADecrypt(xct, []byte("secretkey"), incLen)
		if err != nil || !bytes.Equal(xdec, xpt) {
			t.Fatalf("XXTEA(incLen=%v) roundtrip failed: got=%q err=%v", incLen, xdec, err)
		}
	}

	// ChaCha20-Poly1305 RFC 8439 Section 2.8.2 official test vector!
	rfcKey, _ := hex.DecodeString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	rfcNonce, _ := hex.DecodeString("070000004041424344454647")
	rfcAAD, _ := hex.DecodeString("50515253c0c1c2c3c4c5c6c7")
	rfcPT := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	wantCTHex := "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116"
	wantTagHex := "1ae10b594f09e26a7e902ecbd0600691"

	sealed, err := ChaCha20Poly1305Encrypt(rfcPT, rfcKey, rfcNonce, rfcAAD)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(sealed) != wantCTHex+wantTagHex {
		t.Fatalf("ChaCha20-Poly1305 RFC8439 mismatch:\ngot:  %x\nwant: %s", sealed, wantCTHex+wantTagHex)
	}
	opened, err := ChaCha20Poly1305Decrypt(sealed, rfcKey, rfcNonce, rfcAAD)
	if err != nil || !bytes.Equal(opened, rfcPT) {
		t.Fatalf("ChaCha20-Poly1305 decrypt failed: %v", err)
	}
	// Tampered tag must fail
	tampered := append([]byte{}, sealed...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := ChaCha20Poly1305Decrypt(tampered, rfcKey, rfcNonce, rfcAAD); err == nil {
		t.Fatal("expected tampered ChaCha20-Poly1305 tag to fail")
	}
}

func TestAsymmetricAndJWT_Pipeline(t *testing.T) {
	// Generate ephemeral RSA-2048, ECDSA P-256, and Ed25519 keys for testing
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPrivPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaPriv)}))
	rsaPubDER, _ := x509.MarshalPKIXPublicKey(&rsaPriv.PublicKey)
	rsaPubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rsaPubDER}))

	// RSA OAEP & PKCS1v15 roundtrip
	for _, pad := range []string{"oaep_sha256", "pkcs1v15"} {
		res := RunPipeline(PipelineRequest{
			Input: "rsa-secret-token",
			Steps: []PipelineStep{
				{Op: "rsa_encrypt", Params: map[string]string{"public_key": rsaPubPEM, "padding": pad}},
				{Op: "rsa_decrypt", Params: map[string]string{"private_key": rsaPrivPEM, "padding": pad}},
			},
		})
		if !res.Success || res.OutputUTF8 != "rsa-secret-token" {
			t.Fatalf("RSA(%s) roundtrip failed: %+v", pad, res)
		}
	}

	// RSA Sign + Verify (PKCS1v15 & PSS)
	for _, scheme := range []string{"pkcs1v15_sha256", "pss_sha256"} {
		sig, err := RSASign([]byte("sign-me"), rsaPrivPEM, scheme)
		if err != nil {
			t.Fatal(err)
		}
		vRes := RunPipeline(PipelineRequest{
			Input: "sign-me",
			Steps: []PipelineStep{{Op: "rsa_verify", Params: map[string]string{
				"public_key":         rsaPubPEM,
				"signature":          base64.StdEncoding.EncodeToString(sig),
				"signature_encoding": "base64",
				"scheme":             scheme,
			}}},
		})
		if !vRes.Success || !strings.Contains(vRes.OutputUTF8, `"valid": true`) {
			t.Fatalf("RSA verify(%s) failed: %+v", scheme, vRes)
		}
	}

	// ECDSA P-256 verify (ASN.1 DER)
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPrivDER, _ := x509.MarshalECPrivateKey(ecPriv)
	ecPrivPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecPrivDER}))
	ecPubDER, _ := x509.MarshalPKIXPublicKey(&ecPriv.PublicKey)
	ecPubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecPubDER}))
	ecSig, err := ECDSASign([]byte("ecdsa-msg"), ecPrivPEM, "sha256")
	if err != nil {
		t.Fatal(err)
	}
	ecVRes := RunPipeline(PipelineRequest{
		Input: "ecdsa-msg",
		Steps: []PipelineStep{{Op: "ecdsa_verify", Params: map[string]string{
			"public_key":         ecPubPEM,
			"signature":          hex.EncodeToString(ecSig),
			"signature_encoding": "hex",
		}}},
	})
	if !ecVRes.Success || !strings.Contains(ecVRes.OutputUTF8, `"valid": true`) {
		t.Fatalf("ECDSA verify failed: %+v", ecVRes)
	}

	// Ed25519 verify (raw hex key)
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSig := ed25519.Sign(edPriv, []byte("ed25519-msg"))
	edVRes := RunPipeline(PipelineRequest{
		Input: "ed25519-msg",
		Steps: []PipelineStep{{Op: "ed25519_verify", Params: map[string]string{
			"public_key":         hex.EncodeToString(edPub),
			"signature":          hex.EncodeToString(edSig),
			"signature_encoding": "hex",
		}}},
	})
	if !edVRes.Success || !strings.Contains(edVRes.OutputUTF8, `"valid": true`) {
		t.Fatalf("Ed25519 verify failed: %+v", edVRes)
	}

	// JWT sign / decode / verify (HS256 + RS256 + reject alg=none)
	hsTok, err := JWTSign([]byte(`{"sub":"u123","role":"auditor"}`), "my-jwt-secret", "HS256", "utf8")
	if err != nil {
		t.Fatal(err)
	}
	hsDec, err := JWTDecode(hsTok)
	if err != nil || hsDec.Algorithm != "HS256" || hsDec.Payload["sub"] != "u123" || hsDec.SignatureHex == "" {
		t.Fatalf("JWTDecode HS256 failed: %+v err=%v", hsDec, err)
	}
	hsVer, err := JWTVerify(hsTok, "my-jwt-secret", "utf8")
	if err != nil || !hsVer.Valid {
		t.Fatalf("JWTVerify HS256 failed: %+v err=%v", hsVer, err)
	}

	rsTok, err := JWTSign([]byte(`{"sub":"rsa-user"}`), rsaPrivPEM, "RS256", "utf8")
	if err != nil {
		t.Fatal(err)
	}
	rsVer, err := JWTVerify(rsTok, rsaPubPEM, "utf8")
	if err != nil || !rsVer.Valid {
		t.Fatalf("JWTVerify RS256 failed: %+v err=%v", rsVer, err)
	}

	// Reject alg=none
	noneTok := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"admin":true}`)) + "."
	noneVer, err := JWTVerify(noneTok, "any", "utf8")
	if err != nil || noneVer.Valid {
		t.Fatalf("expected alg=none to be rejected, got valid=%v err=%v", noneVer.Valid, err)
	}
}

func TestDiffProtobufRawHex_RecursiveNestedDiff(t *testing.T) {
	u1, u2 := uint64(42), uint64(99)
	msgA := &ProtoMessageNode{
		Fields: []ProtoFieldNode{
			{FieldNumber: 1, WireType: 0, Kind: "varint", VarintU64: &u1},
			{FieldNumber: 2, WireType: 2, Kind: "string", StringVal: "unchanged"},
			{FieldNumber: 3, WireType: 2, Kind: "string", StringVal: "will-be-removed"},
			{FieldNumber: 4, WireType: 2, Kind: "message", Nested: &ProtoMessageNode{
				Fields: []ProtoFieldNode{
					{FieldNumber: 1, WireType: 2, Kind: "string", StringVal: "nested-old"},
					{FieldNumber: 2, WireType: 0, Kind: "varint", VarintU64: &u1},
				},
			}},
		},
	}
	msgB := &ProtoMessageNode{
		Fields: []ProtoFieldNode{
			{FieldNumber: 1, WireType: 0, Kind: "varint", VarintU64: &u2},
			{FieldNumber: 2, WireType: 2, Kind: "string", StringVal: "unchanged"},
			{FieldNumber: 4, WireType: 2, Kind: "message", Nested: &ProtoMessageNode{
				Fields: []ProtoFieldNode{
					{FieldNumber: 1, WireType: 2, Kind: "string", StringVal: "nested-new"},
					{FieldNumber: 2, WireType: 0, Kind: "varint", VarintU64: &u1},
					{FieldNumber: 3, WireType: 2, Kind: "string", StringVal: "nested-added"},
				},
			}},
			{FieldNumber: 5, WireType: 0, Kind: "varint", VarintU64: &u2},
		},
	}

	rawA, err := EncodeProtobufRaw(msgA)
	if err != nil {
		t.Fatal(err)
	}
	rawB, err := EncodeProtobufRaw(msgB)
	if err != nil {
		t.Fatal(err)
	}

	diff, err := DiffProtobufRawHex(hex.EncodeToString(rawA), hex.EncodeToString(rawB))
	if err != nil {
		t.Fatalf("DiffProtobufRawHex failed: %v", err)
	}
	if len(diff.Added) != 2 || len(diff.Removed) != 1 || len(diff.Changed) != 2 || len(diff.Unchanged) != 2 {
		b, _ := json.MarshalIndent(diff, "", "  ")
		t.Fatalf("unexpected diff counts: %s", string(b))
	}
	// Verify snake_case JSON tags
	rawJSON, err := json.Marshal(diff)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"added"`, `"removed"`, `"changed"`, `"unchanged"`, `"summary"`} {
		if !strings.Contains(string(rawJSON), key) {
			t.Errorf("expected snake_case JSON key %s in %s", key, string(rawJSON))
		}
	}
}

func TestExportRecipeCode_AllLanguages(t *testing.T) {
	steps := []PipelineStep{
		{Op: "xor", Params: map[string]string{"key": "deadbeef", "key_encoding": "hex"}},
		{Op: "gzip_compress"},
		{Op: "base64_encode", Params: map[string]string{"alphabet": "url", "raw": "true"}},
		{Op: "sha256"},
		{Op: "md5", Disabled: true},
	}

	// Go code must parse cleanly as valid Go AST via go/parser!
	goCode, err := ExportRecipeCode(steps, "go")
	if err != nil {
		t.Fatalf("ExportRecipeCode(go): %v", err)
	}
	fset := token.NewFileSet()
	if _, err := parser.ParseFile(fset, "recipe.go", goCode, parser.AllErrors); err != nil {
		t.Fatalf("generated Go recipe has syntax error: %v\n%s", err, goCode)
	}

	for _, lang := range []string{"python", "js", "frida"} {
		code, err := ExportRecipeCode(steps, lang)
		if err != nil {
			t.Fatalf("ExportRecipeCode(%s): %v", lang, err)
		}
		if len(code) < 100 || !strings.Contains(code, "disabled") {
			t.Errorf("unexpected %s code output:\n%s", lang, code)
		}
	}

	if _, err := ExportRecipeCode(steps, "cobol"); err == nil {
		t.Error("expected error for unsupported export language")
	}
}
