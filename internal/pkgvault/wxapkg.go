package pkgvault

import (
	"archive/zip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/overkazaf/cap/internal/desktop"
)

const (
	wxapkgDefaultReadMaxBytes = 256 * 1024        // 256 KiB default preview cap
	wxapkgHardReadMaxBytes    = 4 * 1024 * 1024   // 4 MiB hard cap for ReadWxapkgEntry
	maxWxapkgArchiveBytes     = 256 * 1024 * 1024 // 256 MiB max .wxapkg file size
	maxUnpackTotalBytes       = 512 * 1024 * 1024 // 512 MiB total unpacked output cap
	maxUnpackFileCount        = 100000
	wxapkgV1Magic             = "V1MMWX"
	wxapkgSalt                = "saltiest"
	wxapkgIV                  = "the iv: 16 bytes"
	wxapkgPBKDF2Iter          = 1000
)

// WxapkgFileEntry describes one entry in a WeChat Mini Program .wxapkg archive.
type WxapkgFileEntry struct {
	Path   string `json:"path"`
	Size   uint32 `json:"size"`
	Offset uint32 `json:"offset"`
}

// WxapkgUnpackResult summarizes unpacking a .wxapkg (or .ipa / .apk) archive to disk.
type WxapkgUnpackResult struct {
	OutDir      string   `json:"out_dir"`
	FileCount   int      `json:"file_count"`
	Decrypted   bool     `json:"decrypted"`
	SampleFiles []string `json:"sample_files"`
}

func isWxapkgV1Encrypted(data []byte) bool {
	return len(data) >= len(wxapkgV1Magic) && string(data[:len(wxapkgV1Magic)]) == wxapkgV1Magic
}

func isValidWxapkgHeader(data []byte) bool {
	return len(data) >= 18 && data[0] == 0xBE && data[13] == 0xED
}

func pkcs7UnpadStrict(buf []byte, blockSize int) ([]byte, bool) {
	if len(buf) == 0 || len(buf)%blockSize != 0 {
		return nil, false
	}
	pad := int(buf[len(buf)-1])
	if pad < 1 || pad > blockSize || pad > len(buf) {
		return nil, false
	}
	for i := len(buf) - pad; i < len(buf); i++ {
		if buf[i] != byte(pad) {
			return nil, false
		}
	}
	return buf[:len(buf)-pad], true
}

func wxapkgDeclaredTotalLen(hdr []byte) (uint64, bool) {
	if !isValidWxapkgHeader(hdr) {
		return 0, false
	}
	indexLen := uint64(binary.BigEndian.Uint32(hdr[5:9]))
	bodyLen := uint64(binary.BigEndian.Uint32(hdr[9:13]))
	return 14 + indexLen + bodyLen, true
}

// DecryptWxapkg detects PC WeChat `V1MMWX`-encrypted `.wxapkg` archives and
// decrypts them using PBKDF2-HMAC-SHA1 (`salt="saltiest"`, `iter=1000`, 32-byte
// AES-256 key), AES-256-CBC (`iv="the iv: 16 bytes"`) over the first 1024-byte
// encrypted block, and single-byte XOR (`wxid[len(wxid)-2]`, fallback `0x66`)
// over the remaining bytes, verifying the resulting `0xBE ... 0xED` header.
//
// If data is already an unencrypted `.wxapkg` (`0xBE ... 0xED`), it returns
// `(data, false, nil)`.
func DecryptWxapkg(data []byte, wxid string) ([]byte, bool, error) {
	if !isWxapkgV1Encrypted(data) {
		if isValidWxapkgHeader(data) {
			return data, false, nil
		}
		return nil, false, errors.New("wxapkg: invalid archive header (expected 0xBE..0xED or V1MMWX)")
	}

	wxid = strings.TrimSpace(wxid)
	if wxid == "" {
		return nil, false, errors.New("wxapkg: V1MMWX encrypted archive requires non-empty wxid (e.g. wx1234567890abcdef)")
	}

	enc := data[len(wxapkgV1Magic):]
	if len(enc) < aes.BlockSize {
		return nil, false, fmt.Errorf("wxapkg: V1MMWX encrypted payload too short (%d bytes)", len(enc))
	}

	aesKey, err := pbkdf2.Key(sha1.New, wxid, []byte(wxapkgSalt), wxapkgPBKDF2Iter, 32)
	if err != nil {
		return nil, false, fmt.Errorf("wxapkg: pbkdf2 key derivation failed: %w", err)
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, false, fmt.Errorf("wxapkg: aes init failed: %w", err)
	}

	xorByte := byte(0x66)
	if len(wxid) >= 2 {
		xorByte = wxid[len(wxid)-2]
	}

	iv := []byte(wxapkgIV)

	// Case 1: small archive (<= 1024 encrypted bytes, whole payload AES-CBC encrypted).
	if len(enc) <= 1024 {
		if len(enc)%aes.BlockSize != 0 {
			return nil, false, fmt.Errorf("wxapkg: V1MMWX AES block length %d is not a multiple of 16", len(enc))
		}
		dec := make([]byte, len(enc))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(dec, enc)
		if !isValidWxapkgHeader(dec) {
			return nil, false, errors.New("wxapkg: V1MMWX decryption failed (invalid 0xBE magic; verify wxid)")
		}
		if unpadded, ok := pkcs7UnpadStrict(dec, aes.BlockSize); ok && isValidWxapkgHeader(unpadded) {
			if decl, ok := wxapkgDeclaredTotalLen(unpadded); ok && decl == uint64(len(unpadded)) {
				return unpadded, true, nil
			}
			// If declared len doesn't match raw len either, prefer unpadded.
			if decl, ok := wxapkgDeclaredTotalLen(dec); !ok || decl != uint64(len(dec)) {
				return unpadded, true, nil
			}
		}
		return dec, true, nil
	}

	// Case 2: standard archive (> 1024 encrypted bytes): first 1024 bytes AES-256-CBC,
	// remaining bytes XORed with xorByte.
	headDec := make([]byte, 1024)
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(headDec, enc[:1024])
	if !isValidWxapkgHeader(headDec) {
		return nil, false, errors.New("wxapkg: V1MMWX decryption failed (invalid 0xBE magic; verify wxid)")
	}

	tailEnc := enc[1024:]
	tailDec := make([]byte, len(tailEnc))
	for i, b := range tailEnc {
		tailDec[i] = b ^ xorByte
	}

	// Distinguish standard PC WeChat (first 1023 plain bytes + 1-byte 0x01 PKCS#7 pad = 1024)
	// vs raw 1024-byte CBC block without padding using the declared header total size.
	declLen, hasDecl := wxapkgDeclaredTotalLen(headDec)
	headPart := headDec
	if hasDecl && declLen == uint64(1023+len(tailDec)) && headDec[1023] == 0x01 {
		headPart = headDec[:1023]
	} else if (!hasDecl || declLen != uint64(1024+len(tailDec))) && headDec[1023] == 0x01 {
		// Standard PC WeChat always pads 1023 bytes with 0x01 to 1024 bytes.
		headPart = headDec[:1023]
	}

	out := make([]byte, 0, len(headPart)+len(tailDec))
	out = append(out, headPart...)
	out = append(out, tailDec...)
	if !isValidWxapkgHeader(out) {
		return nil, false, errors.New("wxapkg: decrypted data failed header validation")
	}
	return out, true, nil
}

func readWxapkgArchiveBytes(pkgPath, wxid string) ([]byte, bool, error) {
	pkgPath = strings.TrimSpace(pkgPath)
	if pkgPath == "" {
		return nil, false, errors.New("wxapkg: package path is required")
	}
	st, err := os.Stat(pkgPath)
	if err != nil {
		return nil, false, fmt.Errorf("wxapkg: stat %q: %w", pkgPath, err)
	}
	if !st.Mode().IsRegular() {
		return nil, false, fmt.Errorf("wxapkg: %q is not a regular file", pkgPath)
	}
	if st.Size() > maxWxapkgArchiveBytes {
		return nil, false, fmt.Errorf("wxapkg: file size %d exceeds %d byte cap", st.Size(), maxWxapkgArchiveBytes)
	}
	raw, err := os.ReadFile(pkgPath)
	if err != nil {
		return nil, false, fmt.Errorf("wxapkg: read %q: %w", pkgPath, err)
	}
	if isWxapkgV1Encrypted(raw) && strings.TrimSpace(wxid) == "" {
		if m := wxAppIDRe.FindString(filepath.Base(pkgPath)); m != "" {
			wxid = m
		}
	}
	return DecryptWxapkg(raw, wxid)
}

func parseWxapkgEntries(data []byte) ([]WxapkgFileEntry, error) {
	if !isValidWxapkgHeader(data) {
		return nil, errors.New("wxapkg: invalid archive header (expected 0xBE..0xED)")
	}
	fileCount := binary.BigEndian.Uint32(data[14:18])
	if fileCount > maxWxapkgFileCount {
		return nil, fmt.Errorf("wxapkg: file count %d exceeds safety cap %d", fileCount, maxWxapkgFileCount)
	}

	pos := 18
	entries := make([]WxapkgFileEntry, 0, min(int(fileCount), 512))
	for i := uint32(0); i < fileCount; i++ {
		if pos+4 > len(data) {
			return nil, fmt.Errorf("wxapkg: truncated index entry %d name length", i)
		}
		nameLen := binary.BigEndian.Uint32(data[pos : pos+4])
		pos += 4
		if nameLen == 0 || nameLen > maxWxapkgNameBytes || pos+int(nameLen)+8 > len(data) {
			return nil, fmt.Errorf("wxapkg: invalid or truncated index entry %d (nameLen=%d)", i, nameLen)
		}
		name := string(data[pos : pos+int(nameLen)])
		pos += int(nameLen)
		offset := binary.BigEndian.Uint32(data[pos : pos+4])
		size := binary.BigEndian.Uint32(data[pos+4 : pos+8])
		pos += 8

		if uint64(offset)+uint64(size) > uint64(len(data)) {
			return nil, fmt.Errorf("wxapkg: entry %q bounds (offset=%d, size=%d) exceed archive length %d", name, offset, size, len(data))
		}
		entries = append(entries, WxapkgFileEntry{
			Path:   name,
			Size:   size,
			Offset: offset,
		})
	}
	return entries, nil
}

func sanitizeWxapkgEntryPath(raw string) (string, error) {
	if raw == "" || strings.ContainsRune(raw, 0) || strings.Contains(raw, "\\") {
		return "", fmt.Errorf("wxapkg: unsafe entry path %q", raw)
	}
	trimmed := strings.TrimLeft(raw, "/")
	if trimmed == "" {
		return "", fmt.Errorf("wxapkg: empty entry path %q", raw)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return "", fmt.Errorf("wxapkg: path traversal rejected in entry %q", raw)
		}
	}
	clean := filepath.ToSlash(filepath.Clean(trimmed))
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("wxapkg: invalid cleaned entry path %q", raw)
	}
	return clean, nil
}

// ListWxapkgFiles lists all files inside a `.wxapkg` archive (`path`, `size`,
// `offset`). For PC WeChat `V1MMWX` archives, it auto-detects a `wx...` AppID
// from the filename if present.
func ListWxapkgFiles(pkgPath string) ([]WxapkgFileEntry, error) {
	return ListWxapkgFilesWithKey(pkgPath, "")
}

// ListWxapkgFilesWithKey lists all files inside a `.wxapkg` archive using an
// optional explicit `wxid` to decrypt `V1MMWX` archives.
func ListWxapkgFilesWithKey(pkgPath, wxid string) ([]WxapkgFileEntry, error) {
	data, _, err := readWxapkgArchiveBytes(pkgPath, wxid)
	if err != nil {
		return nil, err
	}
	return parseWxapkgEntries(data)
}

// ReadWxapkgEntry safely reads the contents of one entry from a `.wxapkg`
// archive, bounded to maxBytes (default 256 KiB) with strict path-traversal checks.
func ReadWxapkgEntry(pkgPath string, entryPath string, maxBytes int) (string, error) {
	return ReadWxapkgEntryWithKey(pkgPath, entryPath, "", maxBytes)
}

// ReadWxapkgEntryWithKey safely reads one entry from a `.wxapkg` archive using
// an optional explicit `wxid` to decrypt `V1MMWX` archives.
func ReadWxapkgEntryWithKey(pkgPath, entryPath, wxid string, maxBytes int) (string, error) {
	wantClean, err := sanitizeWxapkgEntryPath(entryPath)
	if err != nil {
		return "", err
	}
	if maxBytes <= 0 {
		maxBytes = wxapkgDefaultReadMaxBytes
	}
	if maxBytes > wxapkgHardReadMaxBytes {
		maxBytes = wxapkgHardReadMaxBytes
	}

	data, _, err := readWxapkgArchiveBytes(pkgPath, wxid)
	if err != nil {
		return "", err
	}
	entries, err := parseWxapkgEntries(data)
	if err != nil {
		return "", err
	}

	for _, e := range entries {
		clean, cerr := sanitizeWxapkgEntryPath(e.Path)
		if cerr != nil {
			continue
		}
		if clean == wantClean {
			end := uint64(e.Offset) + uint64(e.Size)
			if end > uint64(len(data)) {
				return "", fmt.Errorf("wxapkg: entry %q out of bounds", entryPath)
			}
			slice := data[e.Offset:end]
			if len(slice) > maxBytes {
				slice = slice[:maxBytes]
			}
			return string(slice), nil
		}
	}
	return "", fmt.Errorf("wxapkg: entry %q not found in %s", entryPath, filepath.Base(pkgPath))
}

// UnpackWxapkg decrypts (if `V1MMWX`) and unpacks all files from a `.wxapkg`
// archive into `outDir`, strictly rejecting Zip-slip / path traversal attempts.
func UnpackWxapkg(pkgPath string, outDir string, wxid string) (*WxapkgUnpackResult, error) {
	outDir = strings.TrimSpace(outDir)
	if outDir == "" {
		return nil, errors.New("wxapkg: outDir is required")
	}
	absOut, err := filepath.Abs(outDir)
	if err != nil {
		return nil, fmt.Errorf("wxapkg: resolve outDir: %w", err)
	}

	data, decrypted, err := readWxapkgArchiveBytes(pkgPath, wxid)
	if err != nil {
		return nil, err
	}
	entries, err := parseWxapkgEntries(data)
	if err != nil {
		return nil, err
	}

	// Pre-validate every entry path before writing anything to disk.
	cleanPaths := make([]string, len(entries))
	for i, e := range entries {
		clean, cerr := sanitizeWxapkgEntryPath(e.Path)
		if cerr != nil {
			return nil, cerr
		}
		target := filepath.Join(absOut, filepath.FromSlash(clean))
		rel, rerr := filepath.Rel(absOut, target)
		if rerr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return nil, fmt.Errorf("wxapkg: path traversal rejected for %q", e.Path)
		}
		cleanPaths[i] = clean
	}

	if err := os.MkdirAll(absOut, 0o755); err != nil {
		return nil, fmt.Errorf("wxapkg: create outDir %q: %w", absOut, err)
	}

	var totalWritten int64
	samples := make([]string, 0, 12)
	for i, e := range entries {
		totalWritten += int64(e.Size)
		if totalWritten > maxUnpackTotalBytes {
			return nil, fmt.Errorf("wxapkg: unpacked total size exceeds %d byte cap", maxUnpackTotalBytes)
		}
		clean := cleanPaths[i]
		target := filepath.Join(absOut, filepath.FromSlash(clean))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return nil, fmt.Errorf("wxapkg: mkdir for %q: %w", clean, err)
		}
		payload := data[e.Offset : e.Offset+e.Size]
		if err := os.WriteFile(target, payload, 0o644); err != nil {
			return nil, fmt.Errorf("wxapkg: write %q: %w", clean, err)
		}
		if len(samples) < 12 {
			samples = append(samples, clean)
		}
	}

	return &WxapkgUnpackResult{
		OutDir:      absOut,
		FileCount:   len(entries),
		Decrypted:   decrypted,
		SampleFiles: samples,
	}, nil
}

// UnpackPackage unpacks a `.wxapkg` (with optional `V1MMWX` decryption via wxid),
// Electron `.asar`, `.ipa`, or `.apk` (ZIP-based archive) safely into `outDir`
// with strict Zip-slip and decompression size bounds.
func UnpackPackage(pkgPath, outDir, wxid string) (*WxapkgUnpackResult, error) {
	pkgPath = strings.TrimSpace(pkgPath)
	if pkgPath == "" {
		return nil, errors.New("pkgvault: package path is required")
	}
	head := readFileHead(pkgPath, 16)
	ext := strings.ToLower(filepath.Ext(pkgPath))

	if ext == ".wxapkg" || isWxapkgMagicHead(head) || isWxapkgV1Encrypted(head) {
		return UnpackWxapkg(pkgPath, outDir, wxid)
	}
	if ext == ".asar" || desktop.IsASARFile(pkgPath) {
		res, err := desktop.UnpackASAR(pkgPath, outDir)
		if err != nil {
			return nil, err
		}
		return &WxapkgUnpackResult{
			OutDir:      res.OutDir,
			FileCount:   res.FileCount,
			Decrypted:   false,
			SampleFiles: res.SampleFiles,
		}, nil
	}
	if ext == ".ipa" || ext == ".apk" || ext == ".xapk" || ext == ".apks" || ext == ".zip" || isZipMagicHead(head) {
		return unpackZipPackage(pkgPath, outDir)
	}
	return nil, fmt.Errorf("pkgvault: unsupported archive format for unpack: %s (expected .wxapkg, .asar, .ipa, or .apk)", filepath.Base(pkgPath))
}

func unpackZipPackage(zipPath, outDir string) (*WxapkgUnpackResult, error) {
	outDir = strings.TrimSpace(outDir)
	if outDir == "" {
		return nil, errors.New("pkgvault: outDir is required")
	}
	absOut, err := filepath.Abs(outDir)
	if err != nil {
		return nil, fmt.Errorf("pkgvault: resolve outDir: %w", err)
	}

	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("pkgvault: open zip archive %q: %w", zipPath, err)
	}
	defer zr.Close()

	if len(zr.File) > maxUnpackFileCount {
		return nil, fmt.Errorf("pkgvault: archive entry count %d exceeds cap %d", len(zr.File), maxUnpackFileCount)
	}

	if err := os.MkdirAll(absOut, 0o755); err != nil {
		return nil, fmt.Errorf("pkgvault: create outDir %q: %w", absOut, err)
	}

	var totalWritten int64
	fileCount := 0
	samples := make([]string, 0, 12)

	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 {
			continue // Skip symlinks inside archives for safety
		}
		clean, ok := validateZipEntry(f.Name)
		if !ok {
			return nil, fmt.Errorf("pkgvault: zip-slip path rejected in archive entry %q", f.Name)
		}
		target := filepath.Join(absOut, filepath.FromSlash(clean))
		rel, rerr := filepath.Rel(absOut, target)
		if rerr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return nil, fmt.Errorf("pkgvault: zip-slip path rejected for %q", f.Name)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return nil, fmt.Errorf("pkgvault: mkdir for %q: %w", clean, err)
		}

		remaining := maxUnpackTotalBytes - totalWritten
		if remaining <= 0 {
			return nil, fmt.Errorf("pkgvault: unpacked archive exceeds %d byte safety cap", maxUnpackTotalBytes)
		}
		n, err := extractZipEntryToFile(f, target, remaining)
		if err != nil {
			return nil, fmt.Errorf("pkgvault: extract %q: %w", clean, err)
		}
		totalWritten += n
		fileCount++
		if len(samples) < 12 {
			samples = append(samples, clean)
		}
	}

	return &WxapkgUnpackResult{
		OutDir:      absOut,
		FileCount:   fileCount,
		Decrypted:   false,
		SampleFiles: samples,
	}, nil
}
