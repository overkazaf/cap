package cryptolab

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"strings"
)

// ─── Key Parsing (PEM / DER) ─────────────────────────────────────────────────

func decodeKeyPEMOrDER(raw string) ([]byte, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, "", errors.New("key material is required")
	}
	if block, _ := pem.Decode([]byte(trimmed)); block != nil {
		return block.Bytes, block.Type, nil
	}
	// Try base64 DER, then hex DER.
	if b, err := Base64Decode([]byte(trimmed), "", false); err == nil && len(b) > 0 {
		return b, "", nil
	}
	if b, err := HexDecode([]byte(trimmed)); err == nil && len(b) > 0 {
		return b, "", nil
	}
	return nil, "", errors.New("key is neither valid PEM nor base64/hex DER")
}

func parseRSAPublicKey(raw string) (*rsa.PublicKey, error) {
	der, pemType, err := decodeKeyPEMOrDER(raw)
	if err != nil {
		return nil, fmt.Errorf("rsa public key: %w", err)
	}
	if pemType == "RSA PUBLIC KEY" {
		return x509.ParsePKCS1PublicKey(der)
	}
	if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
		if rk, ok := pub.(*rsa.PublicKey); ok {
			return rk, nil
		}
		return nil, fmt.Errorf("rsa public key: parsed PKIX key is %T, not *rsa.PublicKey", pub)
	}
	if rk, err := x509.ParsePKCS1PublicKey(der); err == nil {
		return rk, nil
	}
	if cert, err := x509.ParseCertificate(der); err == nil {
		if rk, ok := cert.PublicKey.(*rsa.PublicKey); ok {
			return rk, nil
		}
	}
	return nil, errors.New("rsa public key: unable to parse PKIX, PKCS#1, or X.509 certificate key")
}

func parseRSAPrivateKey(raw string) (*rsa.PrivateKey, error) {
	der, pemType, err := decodeKeyPEMOrDER(raw)
	if err != nil {
		return nil, fmt.Errorf("rsa private key: %w", err)
	}
	if pemType == "RSA PRIVATE KEY" {
		return x509.ParsePKCS1PrivateKey(der)
	}
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if rk, ok := key.(*rsa.PrivateKey); ok {
			return rk, nil
		}
		return nil, fmt.Errorf("rsa private key: parsed PKCS#8 key is %T, not *rsa.PrivateKey", key)
	}
	if rk, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return rk, nil
	}
	return nil, errors.New("rsa private key: unable to parse PKCS#1 or PKCS#8 key")
}

func parseECDSAPublicKey(raw string) (*ecdsa.PublicKey, error) {
	der, _, err := decodeKeyPEMOrDER(raw)
	if err != nil {
		return nil, fmt.Errorf("ecdsa public key: %w", err)
	}
	if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
		if ek, ok := pub.(*ecdsa.PublicKey); ok {
			return ek, nil
		}
		return nil, fmt.Errorf("ecdsa public key: parsed key is %T, not *ecdsa.PublicKey", pub)
	}
	if cert, err := x509.ParseCertificate(der); err == nil {
		if ek, ok := cert.PublicKey.(*ecdsa.PublicKey); ok {
			return ek, nil
		}
	}
	return nil, errors.New("ecdsa public key: unable to parse PKIX or certificate public key")
}

func parseECDSAPrivateKey(raw string) (*ecdsa.PrivateKey, error) {
	der, _, err := decodeKeyPEMOrDER(raw)
	if err != nil {
		return nil, fmt.Errorf("ecdsa private key: %w", err)
	}
	if ek, err := x509.ParseECPrivateKey(der); err == nil {
		return ek, nil
	}
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if ek, ok := key.(*ecdsa.PrivateKey); ok {
			return ek, nil
		}
		return nil, fmt.Errorf("ecdsa private key: parsed PKCS#8 key is %T, not *ecdsa.PrivateKey", key)
	}
	return nil, errors.New("ecdsa private key: unable to parse SEC1 or PKCS#8 key")
}

func parseEd25519PublicKey(raw string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("ed25519 public key is required")
	}
	if block, _ := pem.Decode([]byte(trimmed)); block != nil {
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("ed25519 public key PEM: %w", err)
		}
		ek, ok := pub.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("ed25519 public key: PEM contains %T", pub)
		}
		return ek, nil
	}
	if b, err := HexDecode([]byte(trimmed)); err == nil {
		if len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil
		}
		if pub, perr := x509.ParsePKIXPublicKey(b); perr == nil {
			if ek, ok := pub.(ed25519.PublicKey); ok {
				return ek, nil
			}
		}
	}
	if b, err := Base64Decode([]byte(trimmed), "", false); err == nil {
		if len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil
		}
		if pub, perr := x509.ParsePKIXPublicKey(b); perr == nil {
			if ek, ok := pub.(ed25519.PublicKey); ok {
				return ek, nil
			}
		}
	}
	return nil, errors.New("ed25519 public key must be PEM/DER PKIX or 32-byte hex/base64 key")
}

func parseEd25519PrivateKey(raw string) (ed25519.PrivateKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("ed25519 private key is required")
	}
	if block, _ := pem.Decode([]byte(trimmed)); block != nil {
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("ed25519 private key PEM: %w", err)
		}
		ek, ok := key.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("ed25519 private key: PEM contains %T", key)
		}
		return ek, nil
	}
	if b, err := HexDecode([]byte(trimmed)); err == nil {
		if len(b) == ed25519.PrivateKeySize {
			return ed25519.PrivateKey(b), nil
		}
		if len(b) == ed25519.SeedSize {
			return ed25519.NewKeyFromSeed(b), nil
		}
		if key, perr := x509.ParsePKCS8PrivateKey(b); perr == nil {
			if ek, ok := key.(ed25519.PrivateKey); ok {
				return ek, nil
			}
		}
	}
	if b, err := Base64Decode([]byte(trimmed), "", false); err == nil {
		if len(b) == ed25519.PrivateKeySize {
			return ed25519.PrivateKey(b), nil
		}
		if len(b) == ed25519.SeedSize {
			return ed25519.NewKeyFromSeed(b), nil
		}
		if key, perr := x509.ParsePKCS8PrivateKey(b); perr == nil {
			if ek, ok := key.(ed25519.PrivateKey); ok {
				return ek, nil
			}
		}
	}
	return nil, errors.New("ed25519 private key must be PEM/DER PKCS#8 or 32/64-byte hex/base64 key")
}

// ─── RSA Encrypt / Decrypt / Sign / Verify ───────────────────────────────────

// RSAEncrypt encrypts plaintext using RSA with OAEP-SHA256 (default), OAEP-SHA1,
// OAEP-SHA512, or PKCS#1 v1.5 padding.
func RSAEncrypt(plaintext []byte, pubKeyPEM, padding string) ([]byte, error) {
	pub, err := parseRSAPublicKey(pubKeyPEM)
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(strings.TrimSpace(padding)) {
	case "", "oaep", "oaep_sha256", "oaep-sha256":
		return rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, plaintext, nil)
	case "oaep_sha1", "oaep-sha1":
		return rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, plaintext, nil)
	case "oaep_sha512", "oaep-sha512":
		return rsa.EncryptOAEP(sha512.New(), rand.Reader, pub, plaintext, nil)
	case "pkcs1v15", "pkcs1":
		return rsa.EncryptPKCS1v15(rand.Reader, pub, plaintext)
	default:
		return nil, fmt.Errorf("rsa_encrypt: unsupported padding %q (want oaep_sha256, oaep_sha1, oaep_sha512, or pkcs1v15)", padding)
	}
}

// RSADecrypt decrypts ciphertext using RSA with OAEP-SHA256 (default), OAEP-SHA1,
// OAEP-SHA512, or PKCS#1 v1.5 padding.
func RSADecrypt(ciphertext []byte, privKeyPEM, padding string) ([]byte, error) {
	priv, err := parseRSAPrivateKey(privKeyPEM)
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(strings.TrimSpace(padding)) {
	case "", "oaep", "oaep_sha256", "oaep-sha256":
		return rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, ciphertext, nil)
	case "oaep_sha1", "oaep-sha1":
		return rsa.DecryptOAEP(sha1.New(), rand.Reader, priv, ciphertext, nil)
	case "oaep_sha512", "oaep-sha512":
		return rsa.DecryptOAEP(sha512.New(), rand.Reader, priv, ciphertext, nil)
	case "pkcs1v15", "pkcs1":
		return rsa.DecryptPKCS1v15(rand.Reader, priv, ciphertext)
	default:
		return nil, fmt.Errorf("rsa_decrypt: unsupported padding %q (want oaep_sha256, oaep_sha1, oaep_sha512, or pkcs1v15)", padding)
	}
}

func resolveRSASignScheme(scheme string) (isPSS bool, hType crypto.Hash, hFn func() hash.Hash, err error) {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "", "pkcs1v15_sha256", "pkcs1v15", "rs256":
		return false, crypto.SHA256, sha256.New, nil
	case "pkcs1v15_sha512", "rs512":
		return false, crypto.SHA512, sha512.New, nil
	case "pkcs1v15_sha1":
		return false, crypto.SHA1, sha1.New, nil
	case "pss_sha256", "pss", "ps256":
		return true, crypto.SHA256, sha256.New, nil
	case "pss_sha512", "ps512":
		return true, crypto.SHA512, sha512.New, nil
	default:
		return false, 0, nil, fmt.Errorf("unsupported RSA signature scheme %q (want pkcs1v15_sha256, pss_sha256, pkcs1v15_sha512, pss_sha512, or pkcs1v15_sha1)", scheme)
	}
}

// RSASign signs data using an RSA private key (PKCS#1 v1.5 or PSS).
func RSASign(data []byte, privKeyPEM, scheme string) ([]byte, error) {
	priv, err := parseRSAPrivateKey(privKeyPEM)
	if err != nil {
		return nil, err
	}
	isPSS, hType, hFn, err := resolveRSASignScheme(scheme)
	if err != nil {
		return nil, err
	}
	h := hFn()
	_, _ = h.Write(data)
	digest := h.Sum(nil)
	if isPSS {
		return rsa.SignPSS(rand.Reader, priv, hType, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	}
	return rsa.SignPKCS1v15(rand.Reader, priv, hType, digest)
}

// RSAVerify verifies an RSA signature over data using a public key.
func RSAVerify(data, sig []byte, pubKeyPEM, scheme string) (bool, error) {
	pub, err := parseRSAPublicKey(pubKeyPEM)
	if err != nil {
		return false, err
	}
	isPSS, hType, hFn, err := resolveRSASignScheme(scheme)
	if err != nil {
		return false, err
	}
	h := hFn()
	_, _ = h.Write(data)
	digest := h.Sum(nil)
	if isPSS {
		if err := rsa.VerifyPSS(pub, hType, digest, sig, nil); err != nil {
			return false, nil
		}
		return true, nil
	}
	if err := rsa.VerifyPKCS1v15(pub, hType, digest, sig); err != nil {
		return false, nil
	}
	return true, nil
}

// ─── ECDSA & Ed25519 ─────────────────────────────────────────────────────────

func hashForECDSA(data []byte, hashAlgo string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(hashAlgo)) {
	case "", "sha256", "sha-256":
		s := sha256.Sum256(data)
		return s[:], nil
	case "sha384", "sha-384":
		s := sha512.Sum384(data)
		return s[:], nil
	case "sha512", "sha-512":
		s := sha512.Sum512(data)
		return s[:], nil
	case "sha1", "sha-1":
		s := sha1.Sum(data)
		return s[:], nil
	default:
		return nil, fmt.Errorf("ecdsa: unsupported hash %q (want sha256, sha384, sha512, or sha1)", hashAlgo)
	}
}

// ECDSASign signs data using ECDSA (ASN.1 DER output).
func ECDSASign(data []byte, privKeyPEM, hashAlgo string) ([]byte, error) {
	priv, err := parseECDSAPrivateKey(privKeyPEM)
	if err != nil {
		return nil, err
	}
	digest, err := hashForECDSA(data, hashAlgo)
	if err != nil {
		return nil, err
	}
	return ecdsa.SignASN1(rand.Reader, priv, digest)
}

// ECDSAVerify verifies either an ASN.1 DER signature or a raw IEEE P1363 (r||s)
// ECDSA signature over data.
func ECDSAVerify(data, sig []byte, pubKeyPEM, hashAlgo string) (bool, error) {
	pub, err := parseECDSAPublicKey(pubKeyPEM)
	if err != nil {
		return false, err
	}
	digest, err := hashForECDSA(data, hashAlgo)
	if err != nil {
		return false, err
	}
	if ecdsa.VerifyASN1(pub, digest, sig) {
		return true, nil
	}
	// Fallback: raw IEEE P1363 r||s encoding (used by JWT ES256/ES384/ES512).
	keySize := (pub.Curve.Params().BitSize + 7) / 8
	if len(sig) == 2*keySize {
		r := new(big.Int).SetBytes(sig[:keySize])
		s := new(big.Int).SetBytes(sig[keySize:])
		return ecdsa.Verify(pub, digest, r, s), nil
	}
	return false, nil
}

// Ed25519Sign signs data using an Ed25519 private key.
func Ed25519Sign(data []byte, privKey string) ([]byte, error) {
	priv, err := parseEd25519PrivateKey(privKey)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(priv, data), nil
}

// Ed25519Verify verifies an Ed25519 signature over data.
func Ed25519Verify(data, sig []byte, pubKey string) (bool, error) {
	pub, err := parseEd25519PublicKey(pubKey)
	if err != nil {
		return false, err
	}
	if len(sig) != ed25519.SignatureSize {
		return false, nil
	}
	return ed25519.Verify(pub, data, sig), nil
}

// ─── JWT Decode / Sign / Verify ──────────────────────────────────────────────

// JWTDecoded holds decoded header, payload, and raw signature metadata of a JWT.
type JWTDecoded struct {
	Algorithm    string         `json:"algorithm"`
	Header       map[string]any `json:"header"`
	Payload      map[string]any `json:"payload"`
	SignatureB64 string         `json:"signature_b64"`
	SignatureHex string         `json:"signature_hex"`
}

// JWTVerifyResult captures the structured result of JWT signature verification.
type JWTVerifyResult struct {
	Valid     bool           `json:"valid"`
	Algorithm string         `json:"algorithm"`
	Header    map[string]any `json:"header,omitempty"`
	Payload   map[string]any `json:"payload,omitempty"`
	Error     string         `json:"error,omitempty"`
}

// JWTDecode parses a 3-part compact JWS/JWT into header, payload, and signature hex.
func JWTDecode(token string) (*JWTDecoded, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("jwt_decode: expected 3 dot-separated segments, got %d", len(parts))
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("jwt_decode: invalid base64url header: %w", err)
	}
	payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("jwt_decode: invalid base64url payload: %w", err)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("jwt_decode: invalid base64url signature: %w", err)
	}
	var hdr map[string]any
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, fmt.Errorf("jwt_decode: header is not valid JSON object: %w", err)
	}
	var pay map[string]any
	if err := json.Unmarshal(payBytes, &pay); err != nil {
		return nil, fmt.Errorf("jwt_decode: payload is not valid JSON object: %w", err)
	}
	alg, _ := hdr["alg"].(string)
	return &JWTDecoded{
		Algorithm:    alg,
		Header:       hdr,
		Payload:      pay,
		SignatureB64: parts[2],
		SignatureHex: hex.EncodeToString(sigBytes),
	}, nil
}

// JWTSign builds and signs a compact JWS/JWT supporting HS256, HS384, HS512,
// RS256, RS512, ES256, and EdDSA.
func JWTSign(payloadJSON []byte, key, alg, keyEncoding string) (string, error) {
	trimmedPayload := strings.TrimSpace(string(payloadJSON))
	if trimmedPayload == "" {
		trimmedPayload = "{}"
	}
	if !json.Valid([]byte(trimmedPayload)) {
		return "", errors.New("jwt_sign: input payload must be valid JSON")
	}

	normAlg := strings.ToUpper(strings.TrimSpace(alg))
	if normAlg == "" {
		normAlg = "HS256"
	}
	if normAlg == "EDDSA" {
		normAlg = "EdDSA"
	}
	headerObj := map[string]string{
		"alg": normAlg,
		"typ": "JWT",
	}
	hdrJSON, err := json.Marshal(headerObj)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(trimmedPayload))

	var sig []byte
	switch normAlg {
	case "HS256":
		secret, derr := decodeParamBytes(key, keyEncoding)
		if derr != nil {
			return "", fmt.Errorf("jwt_sign key: %w", derr)
		}
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write([]byte(signingInput))
		sig = mac.Sum(nil)
	case "HS384":
		secret, derr := decodeParamBytes(key, keyEncoding)
		if derr != nil {
			return "", fmt.Errorf("jwt_sign key: %w", derr)
		}
		mac := hmac.New(sha512.New384, secret)
		_, _ = mac.Write([]byte(signingInput))
		sig = mac.Sum(nil)
	case "HS512":
		secret, derr := decodeParamBytes(key, keyEncoding)
		if derr != nil {
			return "", fmt.Errorf("jwt_sign key: %w", derr)
		}
		mac := hmac.New(sha512.New, secret)
		_, _ = mac.Write([]byte(signingInput))
		sig = mac.Sum(nil)
	case "RS256":
		sig, err = RSASign([]byte(signingInput), key, "pkcs1v15_sha256")
	case "RS512":
		sig, err = RSASign([]byte(signingInput), key, "pkcs1v15_sha512")
	case "ES256":
		priv, perr := parseECDSAPrivateKey(key)
		if perr != nil {
			return "", perr
		}
		digest := sha256.Sum256([]byte(signingInput))
		r, s, serr := ecdsa.Sign(rand.Reader, priv, digest[:])
		if serr != nil {
			return "", serr
		}
		keySize := (priv.Curve.Params().BitSize + 7) / 8
		sig = make([]byte, 2*keySize)
		r.FillBytes(sig[:keySize])
		s.FillBytes(sig[keySize:])
	case "EdDSA":
		sig, err = Ed25519Sign([]byte(signingInput), key)
	default:
		return "", fmt.Errorf("jwt_sign: unsupported algorithm %q (want HS256, HS384, HS512, RS256, RS512, ES256, or EdDSA)", alg)
	}
	if err != nil {
		return "", fmt.Errorf("jwt_sign (%s): %w", normAlg, err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// JWTVerify validates a compact JWS/JWT signature using the header algorithm
// (strictly rejecting alg=none).
func JWTVerify(token, key, keyEncoding string) (*JWTVerifyResult, error) {
	decoded, err := JWTDecode(token)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(strings.TrimSpace(token), ".")
	signingInput := parts[0] + "." + parts[1]
	sigBytes, _ := base64.RawURLEncoding.DecodeString(parts[2])

	res := &JWTVerifyResult{
		Algorithm: decoded.Algorithm,
		Header:    decoded.Header,
		Payload:   decoded.Payload,
	}

	alg := strings.TrimSpace(decoded.Algorithm)
	if strings.EqualFold(alg, "none") || alg == "" {
		res.Valid = false
		res.Error = "unsigned JWT (alg=none) rejected"
		return res, nil
	}

	switch strings.ToUpper(alg) {
	case "HS256":
		secret, derr := decodeParamBytes(key, keyEncoding)
		if derr != nil {
			return nil, fmt.Errorf("jwt_verify key: %w", derr)
		}
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write([]byte(signingInput))
		res.Valid = hmac.Equal(sigBytes, mac.Sum(nil))
	case "HS384":
		secret, derr := decodeParamBytes(key, keyEncoding)
		if derr != nil {
			return nil, fmt.Errorf("jwt_verify key: %w", derr)
		}
		mac := hmac.New(sha512.New384, secret)
		_, _ = mac.Write([]byte(signingInput))
		res.Valid = hmac.Equal(sigBytes, mac.Sum(nil))
	case "HS512":
		secret, derr := decodeParamBytes(key, keyEncoding)
		if derr != nil {
			return nil, fmt.Errorf("jwt_verify key: %w", derr)
		}
		mac := hmac.New(sha512.New, secret)
		_, _ = mac.Write([]byte(signingInput))
		res.Valid = hmac.Equal(sigBytes, mac.Sum(nil))
	case "RS256":
		res.Valid, err = RSAVerify([]byte(signingInput), sigBytes, key, "pkcs1v15_sha256")
	case "RS512":
		res.Valid, err = RSAVerify([]byte(signingInput), sigBytes, key, "pkcs1v15_sha512")
	case "ES256":
		res.Valid, err = ECDSAVerify([]byte(signingInput), sigBytes, key, "sha256")
	case "ES384":
		res.Valid, err = ECDSAVerify([]byte(signingInput), sigBytes, key, "sha384")
	case "ES512":
		res.Valid, err = ECDSAVerify([]byte(signingInput), sigBytes, key, "sha512")
	case "EDDSA":
		res.Valid, err = Ed25519Verify([]byte(signingInput), sigBytes, key)
	default:
		res.Valid = false
		res.Error = fmt.Sprintf("unsupported JWT algorithm %q", alg)
		return res, nil
	}
	if err != nil {
		return nil, fmt.Errorf("jwt_verify (%s): %w", alg, err)
	}
	if !res.Valid {
		res.Error = "signature verification failed"
	}
	return res, nil
}
