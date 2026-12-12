package cryptolab

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// ExportRecipeCode generates a clean, immediately runnable script implementing
// the given CryptoLab pipeline steps in "python", "go", "js" (Node.js), or
// "frida" (Frida JS).
func ExportRecipeCode(steps []PipelineStep, lang string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "python", "py", "python3":
		return exportRecipePython(steps), nil
	case "go", "golang":
		return exportRecipeGo(steps), nil
	case "js", "javascript", "node", "nodejs":
		return exportRecipeJS(steps), nil
	case "frida", "frida-js":
		return exportRecipeFrida(steps), nil
	default:
		return "", fmt.Errorf("unsupported export language %q (want python, go, js, or frida)", lang)
	}
}

func quoteJSONStr(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func pyParamBytesExpr(val, enc string) string {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "hex":
		return fmt.Sprintf("bytes.fromhex(%s)", quoteJSONStr(cleanHexString(val)))
	case "base64", "b64":
		return fmt.Sprintf("base64.b64decode(%s)", quoteJSONStr(val))
	default:
		return fmt.Sprintf("%s.encode('utf-8')", quoteJSONStr(val))
	}
}

func pyFormatDigestExpr(digestExpr, outEnc string) string {
	switch strings.ToLower(strings.TrimSpace(outEnc)) {
	case "raw", "bytes":
		return digestExpr
	case "base64", "b64":
		return fmt.Sprintf("base64.b64encode(%s)", digestExpr)
	case "hex_upper":
		return fmt.Sprintf("%s.hex().upper().encode('ascii')", digestExpr)
	default:
		return fmt.Sprintf("%s.hex().encode('ascii')", digestExpr)
	}
}

func exportRecipePython(steps []PipelineStep) string {
	var sb strings.Builder
	sb.WriteString("#!/usr/bin/env python3\n")
	sb.WriteString("\"\"\"Auto-generated runnable CryptoLab recipe (Python 3).\"\"\"\n\n")
	sb.WriteString("import base64\n")
	sb.WriteString("import gzip\n")
	sb.WriteString("import hashlib\n")
	sb.WriteString("import hmac\n")
	sb.WriteString("import json\n")
	sb.WriteString("import sys\n")
	sb.WriteString("import urllib.parse\n")
	sb.WriteString("import zlib\n\n")

	sb.WriteString("def xor_bytes(data: bytes, key: bytes) -> bytes:\n")
	sb.WriteString("    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))\n\n")

	sb.WriteString("def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:\n")
	sb.WriteString("    pad = block_size - (len(data) % block_size)\n")
	sb.WriteString("    return data + bytes([pad] * pad)\n\n")

	sb.WriteString("def pkcs7_unpad(data: bytes) -> bytes:\n")
	sb.WriteString("    pad = data[-1]\n")
	sb.WriteString("    return data[:-pad]\n\n")

	sb.WriteString("def run_recipe(data: bytes) -> bytes:\n")
	if len(steps) == 0 {
		sb.WriteString("    return data\n")
	}
	for i, step := range steps {
		p := step.Params
		op := strings.ToLower(strings.TrimSpace(step.Op))
		if step.Disabled {
			fmt.Fprintf(&sb, "    # Step %d (%s): disabled\n", i+1, op)
			continue
		}
		fmt.Fprintf(&sb, "    # Step %d: %s\n", i+1, op)
		switch op {
		case "base64_encode":
			if strings.EqualFold(p["alphabet"], "url") {
				sb.WriteString("    data = base64.urlsafe_b64encode(data)\n")
			} else {
				sb.WriteString("    data = base64.b64encode(data)\n")
			}
			if parseBoolParam(p["raw"]) {
				sb.WriteString("    data = data.rstrip(b'=')\n")
			}
		case "base64_decode":
			sb.WriteString("    _b64 = data + b'=' * ((4 - len(data) % 4) % 4)\n")
			if strings.EqualFold(p["alphabet"], "url") {
				sb.WriteString("    data = base64.urlsafe_b64decode(_b64)\n")
			} else {
				sb.WriteString("    data = base64.b64decode(_b64)\n")
			}
		case "hex_encode":
			if parseBoolParam(p["uppercase"]) {
				sb.WriteString("    data = data.hex().upper().encode('ascii')\n")
			} else {
				sb.WriteString("    data = data.hex().encode('ascii')\n")
			}
		case "hex_decode":
			sb.WriteString("    data = bytes.fromhex(data.decode('ascii').strip())\n")
		case "url_encode":
			if strings.EqualFold(p["mode"], "path") {
				sb.WriteString("    data = urllib.parse.quote(data.decode('utf-8', errors='replace'), safe='').encode('ascii')\n")
			} else {
				sb.WriteString("    data = urllib.parse.quote_plus(data.decode('utf-8', errors='replace')).encode('ascii')\n")
			}
		case "url_decode":
			if strings.EqualFold(p["mode"], "path") {
				sb.WriteString("    data = urllib.parse.unquote(data.decode('ascii')).encode('utf-8')\n")
			} else {
				sb.WriteString("    data = urllib.parse.unquote_plus(data.decode('ascii')).encode('utf-8')\n")
			}
		case "base32_encode":
			sb.WriteString("    data = base64.b32encode(data)\n")
		case "base32_decode":
			sb.WriteString("    data = base64.b32decode(data)\n")
		case "gzip_compress":
			sb.WriteString("    data = gzip.compress(data)\n")
		case "gzip_decompress":
			sb.WriteString("    data = gzip.decompress(data)\n")
		case "zlib_compress":
			sb.WriteString("    data = zlib.compress(data)\n")
		case "zlib_decompress":
			sb.WriteString("    data = zlib.decompress(data)\n")
		case "deflate_compress":
			sb.WriteString("    _c = zlib.compressobj(wbits=-zlib.MAX_WBITS)\n")
			sb.WriteString("    data = _c.compress(data) + _c.flush()\n")
		case "deflate_decompress":
			sb.WriteString("    data = zlib.decompress(data, -zlib.MAX_WBITS)\n")
		case "xor":
			fmt.Fprintf(&sb, "    data = xor_bytes(data, %s)\n", pyParamBytesExpr(p["key"], p["key_encoding"]))
		case "md5", "sha1", "sha256", "sha512", "sha3_256":
			fmt.Fprintf(&sb, "    data = %s\n", pyFormatDigestExpr(fmt.Sprintf("hashlib.%s(data).digest()", op), p["output_encoding"]))
		case "blake2b_256":
			fmt.Fprintf(&sb, "    data = %s\n", pyFormatDigestExpr("hashlib.blake2b(data, digest_size=32).digest()", p["output_encoding"]))
		case "hmac_md5", "hmac_sha1", "hmac_sha256", "hmac_sha512":
			hName := strings.TrimPrefix(op, "hmac_")
			fmt.Fprintf(&sb, "    _mac = hmac.new(%s, data, hashlib.%s).digest()\n", pyParamBytesExpr(p["key"], p["key_encoding"]), hName)
			fmt.Fprintf(&sb, "    data = %s\n", pyFormatDigestExpr("_mac", p["output_encoding"]))
		case "crc32":
			sb.WriteString("    _crc = (zlib.crc32(data) & 0xffffffff).to_bytes(4, 'big')\n")
			fmt.Fprintf(&sb, "    data = %s\n", pyFormatDigestExpr("_crc", p["output_encoding"]))
		case "adler32":
			sb.WriteString("    _adler = (zlib.adler32(data) & 0xffffffff).to_bytes(4, 'big')\n")
			fmt.Fprintf(&sb, "    data = %s\n", pyFormatDigestExpr("_adler", p["output_encoding"]))
		case "pbkdf2":
			hName := defaultStr(p["hash"], "sha256")
			iters := defaultStr(p["iterations"], "1000")
			klen := defaultStr(p["key_len"], "32")
			fmt.Fprintf(&sb, "    _dk = hashlib.pbkdf2_hmac(%s, data, %s, %s, dklen=%s)\n",
				quoteJSONStr(hName), pyParamBytesExpr(p["salt"], p["salt_encoding"]), iters, klen)
			fmt.Fprintf(&sb, "    data = %s\n", pyFormatDigestExpr("_dk", p["output_encoding"]))
		case "scrypt":
			nVal := defaultStr(p["n"], "16384")
			rVal := defaultStr(p["r"], "8")
			pVal := defaultStr(p["p"], "1")
			klen := defaultStr(p["key_len"], "32")
			fmt.Fprintf(&sb, "    _dk = hashlib.scrypt(data, salt=%s, n=%s, r=%s, p=%s, dklen=%s)\n",
				pyParamBytesExpr(p["salt"], p["salt_encoding"]), nVal, rVal, pVal, klen)
			fmt.Fprintf(&sb, "    data = %s\n", pyFormatDigestExpr("_dk", p["output_encoding"]))
		case "aes_encrypt", "aes_decrypt":
			mode := strings.ToLower(defaultStr(p["mode"], "cbc"))
			keyEnc := defaultStr(p["key_encoding"], "hex")
			ivEnc := defaultStr(p["iv_encoding"], "hex")
			sb.WriteString("    from Crypto.Cipher import AES  # pip install pycryptodome\n")
			fmt.Fprintf(&sb, "    _key = %s\n", pyParamBytesExpr(p["key"], keyEnc))
			if mode == "ecb" {
				sb.WriteString("    _cipher = AES.new(_key, AES.MODE_ECB)\n")
			} else if mode == "gcm" {
				fmt.Fprintf(&sb, "    _iv = %s\n", pyParamBytesExpr(defaultStr(p["iv"], p["nonce"]), ivEnc))
				sb.WriteString("    _cipher = AES.new(_key, AES.MODE_GCM, nonce=_iv)\n")
			} else {
				fmt.Fprintf(&sb, "    _iv = %s\n", pyParamBytesExpr(p["iv"], ivEnc))
				sb.WriteString("    _cipher = AES.new(_key, AES.MODE_CBC, iv=_iv)\n")
			}
			if op == "aes_encrypt" {
				if mode == "gcm" {
					sb.WriteString("    _ct, _tag = _cipher.encrypt_and_digest(data)\n    data = _ct + _tag\n")
				} else {
					sb.WriteString("    data = _cipher.encrypt(pkcs7_pad(data, 16))\n")
				}
			} else {
				if mode == "gcm" {
					sb.WriteString("    data = _cipher.decrypt_and_verify(data[:-16], data[-16:])\n")
				} else {
					sb.WriteString("    data = pkcs7_unpad(_cipher.decrypt(data))\n")
				}
			}
		case "jwt_decode":
			sb.WriteString("    _parts = data.decode('ascii').strip().split('.')\n")
			sb.WriteString("    _pad = lambda s: s + '=' * ((4 - len(s) % 4) % 4)\n")
			sb.WriteString("    _obj = {'header': json.loads(base64.urlsafe_b64decode(_pad(_parts[0]))), 'payload': json.loads(base64.urlsafe_b64decode(_pad(_parts[1]))), 'signature_hex': base64.urlsafe_b64decode(_pad(_parts[2])).hex()}\n")
			sb.WriteString("    data = json.dumps(_obj, indent=2).encode('utf-8')\n")
		default:
			fmt.Fprintf(&sb, "    # Operation %q uses CAP built-in implementation; params=%s\n", op, formatParamsComment(p))
		}
	}
	if len(steps) > 0 {
		sb.WriteString("    return data\n")
	}
	sb.WriteString("\nif __name__ == '__main__':\n")
	sb.WriteString("    raw = sys.argv[1].encode('utf-8') if len(sys.argv) > 1 else b'hello world'\n")
	sb.WriteString("    out = run_recipe(raw)\n")
	sb.WriteString("    print('UTF-8:', out.decode('utf-8', errors='replace'))\n")
	sb.WriteString("    print('HEX:  ', out.hex())\n")
	return sb.String()
}

func goParamBytesExpr(val, enc string) string {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "hex":
		return fmt.Sprintf("mustHex(%s)", strconv.Quote(cleanHexString(val)))
	case "base64", "b64":
		return fmt.Sprintf("mustB64(%s)", strconv.Quote(val))
	default:
		return fmt.Sprintf("[]byte(%s)", strconv.Quote(val))
	}
}

func exportRecipeGo(steps []PipelineStep) string {
	imports := map[string]bool{
		"encoding/hex": true,
		"fmt":          true,
		"os":           true,
	}
	needHexHelper := false
	needB64Helper := false
	needXORHelper := false
	needAESPad := false

	var body strings.Builder
	for i, step := range steps {
		p := step.Params
		op := strings.ToLower(strings.TrimSpace(step.Op))
		if step.Disabled {
			fmt.Fprintf(&body, "\t// Step %d (%s): disabled\n", i+1, op)
			continue
		}
		fmt.Fprintf(&body, "\t// Step %d: %s\n", i+1, op)
		switch op {
		case "base64_encode":
			imports["encoding/base64"] = true
			enc := "base64.StdEncoding"
			if strings.EqualFold(p["alphabet"], "url") {
				enc = "base64.URLEncoding"
			}
			if parseBoolParam(p["raw"]) {
				enc += ".WithPadding(base64.NoPadding)"
			}
			fmt.Fprintf(&body, "\tdata = []byte(%s.EncodeToString(data))\n", enc)
		case "base64_decode":
			imports["encoding/base64"] = true
			enc := "base64.StdEncoding"
			if strings.EqualFold(p["alphabet"], "url") {
				enc = "base64.URLEncoding"
			}
			if parseBoolParam(p["raw"]) {
				enc += ".WithPadding(base64.NoPadding)"
			}
			fmt.Fprintf(&body, "\tdata, err = %s.DecodeString(string(data))\n\tif err != nil {\n\t\treturn nil, err\n\t}\n", enc)
		case "hex_encode":
			if parseBoolParam(p["uppercase"]) {
				imports["strings"] = true
				body.WriteString("\tdata = []byte(strings.ToUpper(hex.EncodeToString(data)))\n")
			} else {
				body.WriteString("\tdata = []byte(hex.EncodeToString(data))\n")
			}
		case "hex_decode":
			body.WriteString("\tdata, err = hex.DecodeString(string(data))\n\tif err != nil {\n\t\treturn nil, err\n\t}\n")
		case "url_encode":
			imports["net/url"] = true
			if strings.EqualFold(p["mode"], "path") {
				body.WriteString("\tdata = []byte(url.PathEscape(string(data)))\n")
			} else {
				body.WriteString("\tdata = []byte(url.QueryEscape(string(data)))\n")
			}
		case "url_decode":
			imports["net/url"] = true
			if strings.EqualFold(p["mode"], "path") {
				body.WriteString("\t{\n\t\ts, e := url.PathUnescape(string(data))\n\t\tif e != nil {\n\t\t\treturn nil, e\n\t\t}\n\t\tdata = []byte(s)\n\t}\n")
			} else {
				body.WriteString("\t{\n\t\ts, e := url.QueryUnescape(string(data))\n\t\tif e != nil {\n\t\t\treturn nil, e\n\t\t}\n\t\tdata = []byte(s)\n\t}\n")
			}
		case "gzip_compress":
			imports["bytes"] = true
			imports["compress/gzip"] = true
			body.WriteString("\t{\n\t\tvar b bytes.Buffer\n\t\tw := gzip.NewWriter(&b)\n\t\t_, _ = w.Write(data)\n\t\t_ = w.Close()\n\t\tdata = b.Bytes()\n\t}\n")
		case "gzip_decompress":
			imports["bytes"] = true
			imports["compress/gzip"] = true
			imports["io"] = true
			body.WriteString("\t{\n\t\tr, e := gzip.NewReader(bytes.NewReader(data))\n\t\tif e != nil {\n\t\t\treturn nil, e\n\t\t}\n\t\tdata, err = io.ReadAll(r)\n\t\t_ = r.Close()\n\t\tif err != nil {\n\t\t\treturn nil, err\n\t\t}\n\t}\n")
		case "xor":
			needXORHelper = true
			if strings.EqualFold(p["key_encoding"], "hex") {
				needHexHelper = true
			} else if strings.EqualFold(p["key_encoding"], "base64") {
				needB64Helper = true
			}
			fmt.Fprintf(&body, "\tdata = xorBytes(data, %s)\n", goParamBytesExpr(p["key"], p["key_encoding"]))
		case "md5":
			imports["crypto/md5"] = true
			body.WriteString("\t{\n\t\tsum := md5.Sum(data)\n\t\tdata = []byte(hex.EncodeToString(sum[:]))\n\t}\n")
		case "sha1":
			imports["crypto/sha1"] = true
			body.WriteString("\t{\n\t\tsum := sha1.Sum(data)\n\t\tdata = []byte(hex.EncodeToString(sum[:]))\n\t}\n")
		case "sha256":
			imports["crypto/sha256"] = true
			body.WriteString("\t{\n\t\tsum := sha256.Sum256(data)\n\t\tdata = []byte(hex.EncodeToString(sum[:]))\n\t}\n")
		case "sha512":
			imports["crypto/sha512"] = true
			body.WriteString("\t{\n\t\tsum := sha512.Sum512(data)\n\t\tdata = []byte(hex.EncodeToString(sum[:]))\n\t}\n")
		case "sha3_256":
			imports["crypto/sha3"] = true
			body.WriteString("\t{\n\t\tsum := sha3.Sum256(data)\n\t\tdata = []byte(hex.EncodeToString(sum[:]))\n\t}\n")
		case "hmac_sha256":
			imports["crypto/hmac"] = true
			imports["crypto/sha256"] = true
			if strings.EqualFold(p["key_encoding"], "hex") {
				needHexHelper = true
			} else if strings.EqualFold(p["key_encoding"], "base64") {
				needB64Helper = true
			}
			fmt.Fprintf(&body, "\t{\n\t\tmac := hmac.New(sha256.New, %s)\n\t\t_, _ = mac.Write(data)\n\t\tdata = []byte(hex.EncodeToString(mac.Sum(nil)))\n\t}\n",
				goParamBytesExpr(p["key"], p["key_encoding"]))
		case "aes_encrypt", "aes_decrypt":
			imports["crypto/aes"] = true
			imports["crypto/cipher"] = true
			needHexHelper = true
			needAESPad = true
			keyEnc := defaultStr(p["key_encoding"], "hex")
			ivEnc := defaultStr(p["iv_encoding"], "hex")
			if strings.EqualFold(keyEnc, "base64") || strings.EqualFold(ivEnc, "base64") {
				needB64Helper = true
			}
			fmt.Fprintf(&body, "\t{\n\t\tblk, e := aes.NewCipher(%s)\n\t\tif e != nil {\n\t\t\treturn nil, e\n\t\t}\n",
				goParamBytesExpr(p["key"], keyEnc))
			fmt.Fprintf(&body, "\t\tiv := %s\n", goParamBytesExpr(p["iv"], ivEnc))
			if op == "aes_encrypt" {
				body.WriteString("\t\tpadded := pkcs7Pad(data, 16)\n\t\tout := make([]byte, len(padded))\n\t\tcipher.NewCBCEncrypter(blk, iv).CryptBlocks(out, padded)\n\t\tdata = out\n\t}\n")
			} else {
				body.WriteString("\t\tout := make([]byte, len(data))\n\t\tcipher.NewCBCDecrypter(blk, iv).CryptBlocks(out, data)\n\t\tdata = pkcs7Unpad(out)\n\t}\n")
			}
		default:
			fmt.Fprintf(&body, "\t// Operation %q: invoke cryptolab.RunPipeline in-process; params=%s\n", op, formatParamsComment(p))
		}
	}

	if needB64Helper {
		imports["encoding/base64"] = true
	}

	importList := make([]string, 0, len(imports))
	for imp := range imports {
		importList = append(importList, imp)
	}
	sort.Strings(importList)

	var sb strings.Builder
	sb.WriteString("// Auto-generated runnable CryptoLab recipe (Go).\n")
	sb.WriteString("package main\n\nimport (\n")
	for _, imp := range importList {
		fmt.Fprintf(&sb, "\t%q\n", imp)
	}
	sb.WriteString(")\n\n")

	if needHexHelper {
		sb.WriteString("func mustHex(s string) []byte {\n\tb, err := hex.DecodeString(s)\n\tif err != nil {\n\t\tpanic(err)\n\t}\n\treturn b\n}\n\n")
	}
	if needB64Helper {
		sb.WriteString("func mustB64(s string) []byte {\n\tb, err := base64.StdEncoding.DecodeString(s)\n\tif err != nil {\n\t\tpanic(err)\n\t}\n\treturn b\n}\n\n")
	}
	if needXORHelper {
		sb.WriteString("func xorBytes(data, key []byte) []byte {\n\tout := make([]byte, len(data))\n\tfor i, b := range data {\n\t\tout[i] = b ^ key[i%len(key)]\n\t}\n\treturn out\n}\n\n")
	}
	if needAESPad {
		sb.WriteString("func pkcs7Pad(data []byte, bs int) []byte {\n\tn := bs - (len(data) % bs)\n\tout := make([]byte, len(data)+n)\n\tcopy(out, data)\n\tfor i := len(data); i < len(out); i++ {\n\t\tout[i] = byte(n)\n\t}\n\treturn out\n}\n\n")
		sb.WriteString("func pkcs7Unpad(data []byte) []byte {\n\tif len(data) == 0 {\n\t\treturn data\n\t}\n\tn := int(data[len(data)-1])\n\tif n == 0 || n > len(data) {\n\t\treturn data\n\t}\n\treturn data[:len(data)-n]\n}\n\n")
	}

	sb.WriteString("func runRecipe(data []byte) ([]byte, error) {\n")
	sb.WriteString("\tvar err error\n\t_ = err\n")
	sb.WriteString(body.String())
	sb.WriteString("\treturn data, nil\n}\n\n")
	sb.WriteString("func main() {\n")
	sb.WriteString("\tinput := []byte(\"hello world\")\n")
	sb.WriteString("\tif len(os.Args) > 1 {\n\t\tinput = []byte(os.Args[1])\n\t}\n")
	sb.WriteString("\tout, err := runRecipe(input)\n")
	sb.WriteString("\tif err != nil {\n\t\tfmt.Fprintf(os.Stderr, \"error: %v\\n\", err)\n\t\tos.Exit(1)\n\t}\n")
	sb.WriteString("\tfmt.Printf(\"UTF-8: %s\\nHEX:   %s\\n\", string(out), hex.EncodeToString(out))\n")
	sb.WriteString("}\n")
	return sb.String()
}

func jsBufFromExpr(val, enc string) string {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "hex":
		return fmt.Sprintf("Buffer.from(%s, 'hex')", quoteJSONStr(cleanHexString(val)))
	case "base64", "b64":
		return fmt.Sprintf("Buffer.from(%s, 'base64')", quoteJSONStr(val))
	default:
		return fmt.Sprintf("Buffer.from(%s, 'utf8')", quoteJSONStr(val))
	}
}

func jsFormatDigestExpr(bufExpr, outEnc string) string {
	switch strings.ToLower(strings.TrimSpace(outEnc)) {
	case "raw", "bytes":
		return bufExpr
	case "base64", "b64":
		return fmt.Sprintf("Buffer.from(%s.toString('base64'), 'ascii')", bufExpr)
	case "hex_upper":
		return fmt.Sprintf("Buffer.from(%s.toString('hex').toUpperCase(), 'ascii')", bufExpr)
	default:
		return fmt.Sprintf("Buffer.from(%s.toString('hex'), 'ascii')", bufExpr)
	}
}

func exportRecipeJS(steps []PipelineStep) string {
	var sb strings.Builder
	sb.WriteString("#!/usr/bin/env node\n")
	sb.WriteString("'use strict';\n")
	sb.WriteString("// Auto-generated runnable CryptoLab recipe (Node.js).\n\n")
	sb.WriteString("const crypto = require('crypto');\n")
	sb.WriteString("const zlib = require('zlib');\n\n")
	sb.WriteString("function xorBytes(data, key) {\n")
	sb.WriteString("  const out = Buffer.alloc(data.length);\n")
	sb.WriteString("  for (let i = 0; i < data.length; i++) out[i] = data[i] ^ key[i % key.length];\n")
	sb.WriteString("  return out;\n")
	sb.WriteString("}\n\n")
	sb.WriteString("function runRecipe(inputBuf) {\n")
	sb.WriteString("  let data = Buffer.isBuffer(inputBuf) ? inputBuf : Buffer.from(String(inputBuf), 'utf8');\n")

	for i, step := range steps {
		p := step.Params
		op := strings.ToLower(strings.TrimSpace(step.Op))
		if step.Disabled {
			fmt.Fprintf(&sb, "  // Step %d (%s): disabled\n", i+1, op)
			continue
		}
		fmt.Fprintf(&sb, "  // Step %d: %s\n", i+1, op)
		switch op {
		case "base64_encode":
			enc := "base64"
			if strings.EqualFold(p["alphabet"], "url") {
				enc = "base64url"
			}
			fmt.Fprintf(&sb, "  data = Buffer.from(data.toString(%q), 'ascii');\n", enc)
		case "base64_decode":
			enc := "base64"
			if strings.EqualFold(p["alphabet"], "url") {
				enc = "base64url"
			}
			fmt.Fprintf(&sb, "  data = Buffer.from(data.toString('ascii').trim(), %q);\n", enc)
		case "hex_encode":
			if parseBoolParam(p["uppercase"]) {
				sb.WriteString("  data = Buffer.from(data.toString('hex').toUpperCase(), 'ascii');\n")
			} else {
				sb.WriteString("  data = Buffer.from(data.toString('hex'), 'ascii');\n")
			}
		case "hex_decode":
			sb.WriteString("  data = Buffer.from(data.toString('ascii').replace(/[^0-9a-fA-F]/g, ''), 'hex');\n")
		case "url_encode":
			sb.WriteString("  data = Buffer.from(encodeURIComponent(data.toString('utf8')), 'ascii');\n")
		case "url_decode":
			sb.WriteString("  data = Buffer.from(decodeURIComponent(data.toString('ascii')), 'utf8');\n")
		case "gzip_compress":
			sb.WriteString("  data = zlib.gzipSync(data);\n")
		case "gzip_decompress":
			sb.WriteString("  data = zlib.gunzipSync(data);\n")
		case "zlib_compress":
			sb.WriteString("  data = zlib.deflateSync(data);\n")
		case "zlib_decompress":
			sb.WriteString("  data = zlib.inflateSync(data);\n")
		case "deflate_compress":
			sb.WriteString("  data = zlib.deflateRawSync(data);\n")
		case "deflate_decompress":
			sb.WriteString("  data = zlib.inflateRawSync(data);\n")
		case "xor":
			fmt.Fprintf(&sb, "  data = xorBytes(data, %s);\n", jsBufFromExpr(p["key"], p["key_encoding"]))
		case "md5", "sha1", "sha256", "sha512":
			fmt.Fprintf(&sb, "  data = %s;\n", jsFormatDigestExpr(fmt.Sprintf("crypto.createHash(%q).update(data).digest()", op), p["output_encoding"]))
		case "sha3_256":
			fmt.Fprintf(&sb, "  data = %s;\n", jsFormatDigestExpr("crypto.createHash('sha3-256').update(data).digest()", p["output_encoding"]))
		case "hmac_md5", "hmac_sha1", "hmac_sha256", "hmac_sha512":
			hName := strings.TrimPrefix(op, "hmac_")
			fmt.Fprintf(&sb, "  data = %s;\n", jsFormatDigestExpr(fmt.Sprintf("crypto.createHmac(%q, %s).update(data).digest()", hName, jsBufFromExpr(p["key"], p["key_encoding"])), p["output_encoding"]))
		case "pbkdf2":
			hName := defaultStr(p["hash"], "sha256")
			iters := defaultStr(p["iterations"], "1000")
			klen := defaultStr(p["key_len"], "32")
			fmt.Fprintf(&sb, "  data = %s;\n", jsFormatDigestExpr(fmt.Sprintf("crypto.pbkdf2Sync(data, %s, %s, %s, %q)", jsBufFromExpr(p["salt"], p["salt_encoding"]), iters, klen, hName), p["output_encoding"]))
		case "aes_encrypt", "aes_decrypt":
			keyEnc := defaultStr(p["key_encoding"], "hex")
			ivEnc := defaultStr(p["iv_encoding"], "hex")
			mode := strings.ToLower(defaultStr(p["mode"], "cbc"))
			fmt.Fprintf(&sb, "  {\n    const key = %s;\n    const iv = %s;\n", jsBufFromExpr(p["key"], keyEnc), jsBufFromExpr(defaultStr(p["iv"], p["nonce"]), ivEnc))
			fmt.Fprintf(&sb, "    const alg = 'aes-' + (key.length * 8) + '-%s';\n", mode)
			if op == "aes_encrypt" {
				sb.WriteString("    const c = crypto.createCipheriv(alg, key, iv);\n    data = Buffer.concat([c.update(data), c.final()]);\n  }\n")
			} else {
				sb.WriteString("    const d = crypto.createDecipheriv(alg, key, iv);\n    data = Buffer.concat([d.update(data), d.final()]);\n  }\n")
			}
		case "jwt_decode":
			sb.WriteString("  {\n    const parts = data.toString('ascii').trim().split('.');\n")
			sb.WriteString("    const obj = { header: JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')), payload: JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')), signature_hex: Buffer.from(parts[2], 'base64url').toString('hex') };\n")
			sb.WriteString("    data = Buffer.from(JSON.stringify(obj, null, 2), 'utf8');\n  }\n")
		default:
			fmt.Fprintf(&sb, "  // Operation %q uses CAP built-in implementation; params=%s\n", op, formatParamsComment(p))
		}
	}

	sb.WriteString("  return data;\n}\n\n")
	sb.WriteString("const input = process.argv[2] || 'hello world';\n")
	sb.WriteString("const out = runRecipe(Buffer.from(input, 'utf8'));\n")
	sb.WriteString("console.log('UTF-8:', out.toString('utf8'));\n")
	sb.WriteString("console.log('HEX:  ', out.toString('hex'));\n")
	return sb.String()
}

func exportRecipeFrida(steps []PipelineStep) string {
	var sb strings.Builder
	sb.WriteString("'use strict';\n")
	sb.WriteString("// Auto-generated Frida CryptoLab recipe helper (inline hook / RPC replay).\n\n")
	sb.WriteString(`function utf8ToBytes(str) {
  const out = [];
  for (let i = 0; i < str.length; i++) {
    let c = str.charCodeAt(i);
    if (c < 0x80) out.push(c);
    else if (c < 0x800) { out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f)); }
    else { out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f)); }
  }
  return out;
}

function bytesToUtf8(arr) {
  let s = '';
  for (let i = 0; i < arr.length; i++) s += String.fromCharCode(arr[i] & 0xff);
  return s;
}

function hexEncode(arr) {
  let s = '';
  for (let i = 0; i < arr.length; i++) s += ('0' + (arr[i] & 0xff).toString(16)).slice(-2);
  return s;
}

function hexDecode(str) {
  const clean = str.replace(/[^0-9a-fA-F]/g, '');
  const out = [];
  for (let i = 0; i < clean.length; i += 2) out.push(parseInt(clean.substr(i, 2), 16));
  return out;
}

function xorBytes(data, key) {
  const out = new Array(data.length);
  for (let i = 0; i < data.length; i++) out[i] = (data[i] ^ key[i % key.length]) & 0xff;
  return out;
}

function javaDigest(algo, bytesArr) {
  if (typeof Java === 'undefined' || !Java.available) return bytesArr;
  let result = [];
  Java.perform(function () {
    const MessageDigest = Java.use('java.security.MessageDigest');
    const md = MessageDigest.getInstance(algo);
    const jBytes = Java.array('byte', bytesArr.map(function (b) { return b > 127 ? b - 256 : b; }));
    const dig = md.digest(jBytes);
    for (let i = 0; i < dig.length; i++) result.push(dig[i] & 0xff);
  });
  return result;
}

function runRecipe(inputStr) {
  let data = utf8ToBytes(String(inputStr || ''));
`)

	for i, step := range steps {
		p := step.Params
		op := strings.ToLower(strings.TrimSpace(step.Op))
		if step.Disabled {
			fmt.Fprintf(&sb, "  // Step %d (%s): disabled\n", i+1, op)
			continue
		}
		fmt.Fprintf(&sb, "  // Step %d: %s\n", i+1, op)
		switch op {
		case "hex_encode":
			sb.WriteString("  data = utf8ToBytes(hexEncode(data));\n")
		case "hex_decode":
			sb.WriteString("  data = hexDecode(bytesToUtf8(data));\n")
		case "xor":
			if strings.EqualFold(p["key_encoding"], "hex") {
				fmt.Fprintf(&sb, "  data = xorBytes(data, hexDecode(%s));\n", quoteJSONStr(cleanHexString(p["key"])))
			} else {
				fmt.Fprintf(&sb, "  data = xorBytes(data, utf8ToBytes(%s));\n", quoteJSONStr(p["key"]))
			}
		case "md5":
			sb.WriteString("  data = utf8ToBytes(hexEncode(javaDigest('MD5', data)));\n")
		case "sha1":
			sb.WriteString("  data = utf8ToBytes(hexEncode(javaDigest('SHA-1', data)));\n")
		case "sha256":
			sb.WriteString("  data = utf8ToBytes(hexEncode(javaDigest('SHA-256', data)));\n")
		case "sha512":
			sb.WriteString("  data = utf8ToBytes(hexEncode(javaDigest('SHA-512', data)));\n")
		case "base64_encode":
			sb.WriteString("  if (typeof Java !== 'undefined' && Java.available) {\n")
			sb.WriteString("    Java.perform(function () {\n")
			sb.WriteString("      const B64 = Java.use('android.util.Base64');\n")
			sb.WriteString("      const jb = Java.array('byte', data.map(function (b) { return b > 127 ? b - 256 : b; }));\n")
			sb.WriteString("      data = utf8ToBytes(String(B64.encodeToString(jb, 2)));\n")
			sb.WriteString("    });\n  }\n")
		case "base64_decode":
			sb.WriteString("  if (typeof Java !== 'undefined' && Java.available) {\n")
			sb.WriteString("    Java.perform(function () {\n")
			sb.WriteString("      const B64 = Java.use('android.util.Base64');\n")
			sb.WriteString("      const dec = B64.decode(bytesToUtf8(data), 0);\n")
			sb.WriteString("      const out = [];\n      for (let i = 0; i < dec.length; i++) out.push(dec[i] & 0xff);\n      data = out;\n")
			sb.WriteString("    });\n  }\n")
		default:
			fmt.Fprintf(&sb, "  // Step %q params=%s\n", op, formatParamsComment(p))
		}
	}

	sb.WriteString("  return { utf8: bytesToUtf8(data), hex: hexEncode(data) };\n}\n\n")
	sb.WriteString("rpc.exports = {\n  runRecipe: function (inputStr) {\n    return runRecipe(inputStr);\n  }\n};\n")
	return sb.String()
}

func formatParamsComment(p map[string]string) string {
	if len(p) == 0 {
		return "{}"
	}
	keys := make([]string, 0, len(p))
	for k := range p {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		// Sanitize newlines so comments cannot break syntax.
		val := strings.ReplaceAll(strings.ReplaceAll(p[k], "\n", " "), "\r", " ")
		parts = append(parts, fmt.Sprintf("%s=%s", k, quoteJSONStr(val)))
	}
	return "{" + strings.Join(parts, ", ") + "}"
}
