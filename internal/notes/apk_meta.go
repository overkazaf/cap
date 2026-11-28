package notes

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	maxAPKSizeBytes       = 4 << 30 // 4 GiB sanity bound
	maxAPKZipEntries      = 250000
	maxManifestReadBytes  = 4 << 20 // 4 MiB bound for AndroidManifest.xml
	maxAXMLStringBytes    = 64 << 10
	aapt2CommandTimeout   = 5 * time.Second
	axmlResXMLType        = 0x0003
	axmlResStringPoolType = 0x0001
	axmlResXMLStartElem   = 0x0102
	axmlStringPoolUTF8    = 1 << 8
	axmlTypeString        = 0x03
)

var (
	aapt2PackageRe = regexp.MustCompile(`package:\s+name='([^']+)'`)
	xmlPackageRe   = regexp.MustCompile(`\bpackage\s*=\s*"([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+)"`)
	pkgNameRe      = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$`)
)

// commonThirdPartySOs lists framework/runtime libraries deprioritized when picking SuggestedSO.
var commonThirdPartySOs = map[string]struct{}{
	"libc++_shared.so":     {},
	"libflutter.so":        {},
	"libapp.so":            {},
	"libreactnativejni.so": {},
	"libhermes.so":         {},
	"libfbjni.so":          {},
	"libfolly_runtime.so":  {},
	"libmmkv.so":           {},
	"libbugly.so":          {},
	"libxcrash.so":         {},
	"libsqlcipher.so":      {},
	"libcronet.so":         {},
	"libijkffmpeg.so":      {},
	"libijkplayer.so":      {},
	"libijksdl.so":         {},
	"libconscrypt_jni.so":  {},
}

// InspectAPKQuick performs a fast, pure-Go inspection of an APK archive to
// extract size, SHA-256, DEX count, ABIs, native libraries, suggested target .so,
// and best-effort Android package name.
func InspectAPKQuick(apkPath string) (*APKQuickInfo, error) {
	trimmed := strings.TrimSpace(apkPath)
	if trimmed == "" {
		return nil, errors.New("notes: apk path is required")
	}
	resolved, err := filepath.Abs(filepath.Clean(expandHomePath(trimmed)))
	if err != nil {
		return nil, fmt.Errorf("notes: resolve apk path: %w", err)
	}

	st, err := os.Stat(resolved)
	if err != nil {
		return nil, fmt.Errorf("notes: stat apk: %w", err)
	}
	if st.IsDir() {
		return nil, fmt.Errorf("notes: %q is a directory, not an APK file", resolved)
	}
	if st.Size() > maxAPKSizeBytes {
		return nil, fmt.Errorf("notes: apk size %d exceeds maximum allowed limit", st.Size())
	}

	hashHex, err := hashFileSHA256(resolved, st.Size())
	if err != nil {
		return nil, fmt.Errorf("notes: hash apk: %w", err)
	}

	zr, err := zip.OpenReader(resolved)
	if err != nil {
		return nil, fmt.Errorf("notes: open apk zip: %w", err)
	}
	defer zr.Close()

	if len(zr.File) > maxAPKZipEntries {
		return nil, fmt.Errorf("notes: apk entry count %d exceeds maximum allowed limit", len(zr.File))
	}

	abiSet := make(map[string]struct{})
	libSet := make(map[string]struct{})
	dexCount := 0
	hasManifest := false
	var manifestFile *zip.File

	for _, f := range zr.File {
		name := strings.TrimPrefix(filepath.ToSlash(f.Name), "./")
		if name == "AndroidManifest.xml" {
			hasManifest = true
			manifestFile = f
			continue
		}
		if !strings.Contains(name, "/") && strings.HasPrefix(name, "classes") && strings.HasSuffix(name, ".dex") {
			dexCount++
			continue
		}
		if strings.HasPrefix(name, "lib/") && strings.HasSuffix(name, ".so") {
			parts := strings.Split(name, "/")
			if len(parts) == 3 && parts[1] != "" && parts[2] != "" {
				abiSet[parts[1]] = struct{}{}
				libSet[name] = struct{}{}
			}
		}
	}

	abis := make([]string, 0, len(abiSet))
	for abi := range abiSet {
		abis = append(abis, abi)
	}
	sort.Strings(abis)

	nativeLibs := make([]string, 0, len(libSet))
	for lib := range libSet {
		nativeLibs = append(nativeLibs, lib)
	}
	sort.Strings(nativeLibs)

	pkgName := detectAPKPackageName(resolved, manifestFile)

	return &APKQuickInfo{
		APKPath:     resolved,
		FileName:    filepath.Base(resolved),
		FileSize:    st.Size(),
		SHA256:      hashHex,
		PackageName: pkgName,
		ABIs:        abis,
		NativeLibs:  nativeLibs,
		DEXCount:    dexCount,
		EntryCount:  len(zr.File),
		HasManifest: hasManifest,
		SuggestedSO: pickSuggestedSO(nativeLibs),
	}, nil
}

func hashFileSHA256(path string, maxBytes int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxBytes+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func pickSuggestedSO(nativeLibs []string) string {
	if len(nativeLibs) == 0 {
		return ""
	}
	arm64Custom := ""
	arm64Any := ""
	otherCustom := ""
	for _, lib := range nativeLibs {
		base := strings.ToLower(filepath.Base(lib))
		_, isThirdParty := commonThirdPartySOs[base]
		isArm64 := strings.HasPrefix(lib, "lib/arm64-v8a/")
		if isArm64 {
			if arm64Any == "" {
				arm64Any = lib
			}
			if !isThirdParty && arm64Custom == "" {
				arm64Custom = lib
			}
		} else if !isThirdParty && otherCustom == "" {
			otherCustom = lib
		}
	}
	switch {
	case arm64Custom != "":
		return arm64Custom
	case arm64Any != "":
		return arm64Any
	case otherCustom != "":
		return otherCustom
	default:
		return nativeLibs[0]
	}
}

func detectAPKPackageName(apkPath string, manifestFile *zip.File) string {
	if pkg := packageNameViaAAPT2(apkPath); pkg != "" {
		return pkg
	}
	if manifestFile != nil {
		if pkg := packageNameFromManifestZip(manifestFile); pkg != "" {
			return pkg
		}
	}
	return packageNameFromFileName(filepath.Base(apkPath))
}

func packageNameViaAAPT2(apkPath string) string {
	bin, err := exec.LookPath("aapt2")
	if err != nil || bin == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), aapt2CommandTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, "dump", "badging", apkPath)
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		return ""
	}
	m := aapt2PackageRe.FindSubmatch(out)
	if len(m) == 2 {
		return strings.TrimSpace(string(m[1]))
	}
	return ""
}

func packageNameFromManifestZip(f *zip.File) string {
	rc, err := f.Open()
	if err != nil {
		return ""
	}
	defer rc.Close()

	data, err := io.ReadAll(io.LimitReader(rc, maxManifestReadBytes))
	if err != nil || len(data) == 0 {
		return ""
	}
	if pkg := parsePackageFromAXML(data); pkg != "" {
		return pkg
	}
	// Fallback for plain-text XML manifests (e.g., synthetic fixtures).
	if bytes.Contains(data[:minInt(len(data), 128)], []byte("<")) {
		if m := xmlPackageRe.FindSubmatch(data); len(m) == 2 {
			return string(m[1])
		}
	}
	return ""
}

type axmlStringPool struct {
	chunk        []byte
	headerSize   int
	stringCount  int
	stringsStart int
	isUTF8       bool
}

func (p *axmlStringPool) get(idx int) string {
	if p == nil || idx < 0 || idx >= p.stringCount {
		return ""
	}
	offPos := p.headerSize + idx*4
	if offPos < p.headerSize || offPos+4 > len(p.chunk) {
		return ""
	}
	relOff := uint64(binary.LittleEndian.Uint32(p.chunk[offPos : offPos+4]))
	if relOff > uint64(len(p.chunk)-p.stringsStart) {
		return ""
	}
	pos := p.stringsStart + int(relOff)
	if pos < p.stringsStart || pos >= len(p.chunk) {
		return ""
	}
	if p.isUTF8 {
		return readAXMLUTF8String(p.chunk, pos)
	}
	return readAXMLUTF16String(p.chunk, pos)
}

// parsePackageFromAXML parses Android's binary XML (AXML) format to extract the
// package attribute on the <manifest> element without external dependencies.
// Strings are decoded lazily on demand to prevent string-pool amplification OOM.
func parsePackageFromAXML(data []byte) string {
	if len(data) < 8 {
		return ""
	}
	chunkType := binary.LittleEndian.Uint16(data[0:2])
	headerSize := int(binary.LittleEndian.Uint16(data[2:4]))
	if chunkType != axmlResXMLType || headerSize < 8 || headerSize > len(data) {
		return ""
	}

	var pool *axmlStringPool
	offset := headerSize
	for offset+8 <= len(data) {
		cType := binary.LittleEndian.Uint16(data[offset : offset+2])
		cHdrSize := int(binary.LittleEndian.Uint16(data[offset+2 : offset+4]))
		cSizeU32 := binary.LittleEndian.Uint32(data[offset+4 : offset+8])
		if cSizeU32 < 8 || uint64(cSizeU32) > uint64(len(data)-offset) {
			break
		}
		cSize := int(cSizeU32)

		chunk := data[offset : offset+cSize]
		switch cType {
		case axmlResStringPoolType:
			pool = parseAXMLStringPool(chunk)
		case axmlResXMLStartElem:
			if pool == nil || cHdrSize < 16 || cHdrSize > len(chunk) || len(chunk)-cHdrSize < 20 {
				break
			}
			body := chunk[cHdrSize:]
			nameIdx := int(int32(binary.LittleEndian.Uint32(body[4:8])))
			attrStart := int(binary.LittleEndian.Uint16(body[8:10]))
			attrSize := int(binary.LittleEndian.Uint16(body[10:12]))
			attrCount := int(binary.LittleEndian.Uint16(body[12:14]))

			if pool.get(nameIdx) == "manifest" && attrSize >= 20 && attrStart <= len(body) {
				maxAttrs := (len(body) - attrStart) / attrSize
				if attrCount > maxAttrs {
					attrCount = maxAttrs
				}
				for i := 0; i < attrCount; i++ {
					pos := attrStart + i*attrSize
					if pos < 0 || len(body)-pos < 20 {
						break
					}
					attr := body[pos : pos+20]
					attrNameIdx := int(int32(binary.LittleEndian.Uint32(attr[4:8])))
					rawValIdx := int(int32(binary.LittleEndian.Uint32(attr[8:12])))
					dataType := attr[15]
					dataVal := int(int32(binary.LittleEndian.Uint32(attr[16:20])))

					if pool.get(attrNameIdx) != "package" {
						continue
					}
					if s := pool.get(rawValIdx); s != "" {
						return s
					}
					if dataType == axmlTypeString {
						if s := pool.get(dataVal); s != "" {
							return s
						}
					}
				}
			}
		}
		offset += cSize
	}
	return ""
}

func parseAXMLStringPool(chunk []byte) *axmlStringPool {
	if len(chunk) < 28 {
		return nil
	}
	headerSize := int(binary.LittleEndian.Uint16(chunk[2:4]))
	stringCountU32 := binary.LittleEndian.Uint32(chunk[8:12])
	flags := binary.LittleEndian.Uint32(chunk[16:20])
	stringsStartU32 := binary.LittleEndian.Uint32(chunk[20:24])

	if headerSize < 28 || headerSize > len(chunk) {
		return nil
	}
	if stringCountU32 == 0 || uint64(stringsStartU32) < 28 || uint64(stringsStartU32) > uint64(len(chunk)) {
		return nil
	}
	if uint64(headerSize)+uint64(stringCountU32)*4 > uint64(len(chunk)) {
		return nil
	}

	return &axmlStringPool{
		chunk:        chunk,
		headerSize:   headerSize,
		stringCount:  int(stringCountU32),
		stringsStart: int(stringsStartU32),
		isUTF8:       (flags & axmlStringPoolUTF8) != 0,
	}
}

func readAXMLUTF8String(buf []byte, pos int) string {
	// Skip UTF-16 length varint.
	_, n := readAXMLLen8(buf, pos)
	if n == 0 {
		return ""
	}
	pos += n
	byteLen, n := readAXMLLen8(buf, pos)
	if n == 0 {
		return ""
	}
	pos += n
	if byteLen < 0 || byteLen > maxAXMLStringBytes || byteLen > len(buf)-pos {
		return ""
	}
	return string(buf[pos : pos+byteLen])
}

func readAXMLLen8(buf []byte, pos int) (int, int) {
	if pos >= len(buf) {
		return 0, 0
	}
	first := int(buf[pos])
	if (first & 0x80) == 0 {
		return first, 1
	}
	if pos+1 >= len(buf) {
		return 0, 0
	}
	return ((first & 0x7f) << 8) | int(buf[pos+1]), 2
}

func readAXMLUTF16String(buf []byte, pos int) string {
	if pos < 0 || len(buf)-pos < 2 {
		return ""
	}
	charLen := int(binary.LittleEndian.Uint16(buf[pos : pos+2]))
	pos += 2
	if (charLen & 0x8000) != 0 {
		if len(buf)-pos < 2 {
			return ""
		}
		charLen = ((charLen & 0x7fff) << 16) | int(binary.LittleEndian.Uint16(buf[pos:pos+2]))
		pos += 2
	}
	if charLen < 0 || charLen > maxAXMLStringBytes/2 || charLen > (len(buf)-pos)/2 {
		return ""
	}
	u16 := make([]uint16, charLen)
	for i := 0; i < charLen; i++ {
		u16[i] = binary.LittleEndian.Uint16(buf[pos+i*2 : pos+i*2+2])
	}
	return string(utf16.Decode(u16))
}

func packageNameFromFileName(fileName string) string {
	base := strings.TrimSuffix(fileName, filepath.Ext(fileName))
	if pkgNameRe.MatchString(base) {
		return base
	}
	for _, sep := range []string{"-", "_"} {
		if idx := strings.Index(base, sep); idx > 0 {
			candidate := base[:idx]
			if pkgNameRe.MatchString(candidate) {
				return candidate
			}
		}
	}
	return ""
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
