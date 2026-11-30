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

// commonThirdPartySOs lists exact framework/runtime library basenames
// deprioritized when ranking native libraries for SuggestedSO.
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

type soKeywordRule struct {
	keyword string
	score   int
	tier    string
}

// High-value RE/security/signing/transport keyword rules evaluated against the
// normalized lowercase library stem (highest matching tier wins).
var highValueSOKeywordRules = []soKeywordRule{
	// Tier 1a: Commercial security / signing / hardening SDKs (+105 to +92).
	// Alibaba SecurityGuard ships real native ELFs as libsg*so-<ver>.so alongside
	// ZIP-disguised plugin containers (libsgmain.so, libsgavmp.so, etc.), so the
	// explicit "*so" binary stems outrank the container stems even on name-only ranking.
	{keyword: "sgmainso", score: 105, tier: "security-sdk"},
	{keyword: "sgavmpso", score: 98, tier: "security-sdk"},
	{keyword: "sgsecuritybodyso", score: 98, tier: "security-sdk"},
	{keyword: "sgmiddletierso", score: 98, tier: "security-sdk"},
	// Primary entry modules (e.g. sgmain, metasec, packers) rank first on equal ABI.
	{keyword: "sgmain", score: 100, tier: "security-sdk"},
	{keyword: "metasec", score: 100, tier: "security-sdk"},
	{keyword: "jiagu", score: 100, tier: "security-sdk"},
	{keyword: "bangcle", score: 100, tier: "security-sdk"},
	{keyword: "ijiami", score: 100, tier: "security-sdk"},
	{keyword: "virbox", score: 100, tier: "security-sdk"},
	{keyword: "sgavmp", score: 95, tier: "security-sdk"},
	{keyword: "sgsecuritybody", score: 95, tier: "security-sdk"},
	{keyword: "sgmiddletier", score: 95, tier: "security-sdk"},
	{keyword: "msaoaid", score: 95, tier: "security-sdk"},
	{keyword: "byted", score: 95, tier: "security-sdk"},
	{keyword: "sec", score: 92, tier: "security-sdk"},
	{keyword: "shield", score: 92, tier: "security-sdk"},
	{keyword: "guard", score: 92, tier: "security-sdk"},
	{keyword: "vmp", score: 92, tier: "security-sdk"},

	// Tier 1b: Signing / crypto / auth / anti-bot (+85).
	{keyword: "core_sign", score: 85, tier: "signing-crypto"},
	{keyword: "native-lib", score: 85, tier: "signing-crypto"},
	{keyword: "xsign", score: 85, tier: "signing-crypto"},
	{keyword: "sign", score: 85, tier: "signing-crypto"},
	{keyword: "encrypt", score: 85, tier: "signing-crypto"},
	{keyword: "crypto", score: 85, tier: "signing-crypto"},
	{keyword: "cipher", score: 85, tier: "signing-crypto"},
	{keyword: "aes", score: 85, tier: "signing-crypto"},
	{keyword: "rsa", score: 85, tier: "signing-crypto"},
	{keyword: "hmac", score: 85, tier: "signing-crypto"},
	{keyword: "sm4", score: 85, tier: "signing-crypto"},
	{keyword: "auth", score: 85, tier: "signing-crypto"},
	{keyword: "token", score: 85, tier: "signing-crypto"},
	{keyword: "risk", score: 85, tier: "signing-crypto"},
	{keyword: "anti", score: 85, tier: "signing-crypto"},
	{keyword: "wua", score: 85, tier: "signing-crypto"},
	{keyword: "cms", score: 85, tier: "signing-crypto"},

	// Tier 1c: Custom transport / DRM (+60).
	{keyword: "alidrm", score: 60, tier: "transport-drm"},
	{keyword: "tnet", score: 60, tier: "transport-drm"},
	{keyword: "ntk", score: 60, tier: "transport-drm"},
	{keyword: "mtop", score: 60, tier: "transport-drm"},
	{keyword: "drm", score: 60, tier: "transport-drm"},
	{keyword: "cronet", score: 60, tier: "transport-drm"},
	{keyword: "ssl", score: 60, tier: "transport-drm"},
	{keyword: "tls", score: 60, tier: "transport-drm"},
}

// Generic media, UI, codec, ML, logging, runtime, and crash libraries
// deprioritized by -50 when ranking native libraries.
var deprioritizedSOKeywords = []string{
	"effectscore",
	"mnn",
	"ffmpeg",
	"avcodec",
	"avformat",
	"avutil",
	"swscale",
	"swresample",
	"pcdn",
	"xcdn",
	"crashsdk",
	"mmkv",
	"mimalloc",
	"c++_shared",
	"pex",
	"pwebp",
	"quickjs",
	"gaiax",
	"v8bridge",
	"jingle_peerconnection",
	"logging",
	"xlog",
	"tbmarsxlog",
	"uxmonitor",
	"perf",
	"daemon_",
	"downloader",
	"subtitle",
	"codec",
	"ykplayerserver",
	"youkuabr",
	"aliplayer",
	"alixplayer",
	"flutter",
	"reactnative",
	"hermes",
	"fbjni",
	"folly",
	"glog",
	"yoga",
	"fresco",
	"glide",
	"skia",
	"opencv",
	"tensorflow",
	"ncnn",
	"ijk",
	"bugly",
	"umeng",
	"mars",
	"yuv",
	"opus",
	"vorbis",
	"webp",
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
	elfSet := make(map[string]struct{})
	nonZipSet := make(map[string]struct{})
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
				magic := peekZipEntryMagic4(f)
				if isELFMagic(magic) {
					elfSet[name] = struct{}{}
				}
				if !isZIPMagic(magic) {
					nonZipSet[name] = struct{}{}
				}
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

	elfCandidates := selectELFLibCandidates(nativeLibs, elfSet, nonZipSet)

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
		SuggestedSO: pickSuggestedSO(elfCandidates),
	}, nil
}

func peekZipEntryMagic4(f *zip.File) [4]byte {
	var magic [4]byte
	if f == nil {
		return magic
	}
	rc, err := f.Open()
	if err != nil {
		return magic
	}
	defer rc.Close()
	_, _ = io.ReadFull(rc, magic[:])
	return magic
}

func isELFMagic(magic [4]byte) bool {
	return magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F'
}

func isZIPMagic(magic [4]byte) bool {
	return magic[0] == 'P' && magic[1] == 'K' &&
		((magic[2] == 0x03 && magic[3] == 0x04) || (magic[2] == 0x05 && magic[3] == 0x06))
}

func selectELFLibCandidates(nativeLibs []string, elfSet, nonZipSet map[string]struct{}) []string {
	if len(elfSet) > 0 {
		out := make([]string, 0, len(elfSet))
		for _, lib := range nativeLibs {
			if _, ok := elfSet[lib]; ok {
				out = append(out, lib)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if len(nonZipSet) > 0 && len(nonZipSet) < len(nativeLibs) {
		out := make([]string, 0, len(nonZipSet))
		for _, lib := range nativeLibs {
			if _, ok := nonZipSet[lib]; ok {
				out = append(out, lib)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nativeLibs
}

// FilterAPKELFLibs inspects the 4-byte magic of lib/*/*.so entries inside apkPath
// and returns only real ELF binaries when present (or non-ZIP entries otherwise),
// filtering out ZIP-disguised plugin containers such as Alibaba SecurityGuard's
// libsgmain.so / libsgavmp.so wrappers. If apkPath cannot be read, nativeLibs is
// returned unchanged.
func FilterAPKELFLibs(apkPath string, nativeLibs []string) []string {
	if strings.TrimSpace(apkPath) == "" || len(nativeLibs) == 0 {
		return nativeLibs
	}
	zr, err := zip.OpenReader(apkPath)
	if err != nil {
		return nativeLibs
	}
	defer zr.Close()

	want := make(map[string]struct{}, len(nativeLibs))
	for _, lib := range nativeLibs {
		want[strings.TrimPrefix(filepath.ToSlash(lib), "./")] = struct{}{}
	}
	elfSet := make(map[string]struct{})
	nonZipSet := make(map[string]struct{})
	for _, f := range zr.File {
		name := strings.TrimPrefix(filepath.ToSlash(f.Name), "./")
		if _, ok := want[name]; !ok {
			continue
		}
		magic := peekZipEntryMagic4(f)
		if isELFMagic(magic) {
			elfSet[name] = struct{}{}
		}
		if !isZIPMagic(magic) {
			nonZipSet[name] = struct{}{}
		}
	}
	return selectELFLibCandidates(nativeLibs, elfSet, nonZipSet)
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

// ABIPriority returns the ABI tie-break bonus for a native library path:
// arm64-v8a (+15) > armeabi-v7a (+10) > armeabi (+5) > x86_64 (+3) > x86 (+1).
func ABIPriority(libPath string) int {
	norm := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(libPath)), "./")
	parts := strings.Split(norm, "/")
	for i := len(parts) - 2; i >= 0; i-- {
		switch strings.ToLower(parts[i]) {
		case "arm64-v8a":
			return 15
		case "armeabi-v7a":
			return 10
		case "armeabi":
			return 5
		case "x86_64":
			return 3
		case "x86":
			return 1
		}
	}
	return 0
}

// ScoreNativeLib computes a deterministic security/RE priority score for a
// native library path (e.g. "lib/arm64-v8a/libsgmainso-6.4.193.so" or
// "libsgmainso-6.4.193.so") and returns the matched high-value tier
// ("security-sdk", "signing-crypto", "transport-drm", or "" if none matched).
func ScoreNativeLib(libPath string) (int, string) {
	norm := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(libPath)), "./")
	base := strings.ToLower(filepath.Base(norm))
	stem := strings.TrimSuffix(strings.TrimPrefix(base, "lib"), ".so")

	score := ABIPriority(norm)

	bestBonus := 0
	matchedTier := ""
	for _, rule := range highValueSOKeywordRules {
		if strings.Contains(stem, rule.keyword) && rule.score > bestBonus {
			bestBonus = rule.score
			matchedTier = rule.tier
		}
	}
	score += bestBonus

	_, deprioritized := commonThirdPartySOs[base]
	if !deprioritized {
		for _, kw := range deprioritizedSOKeywords {
			if strings.Contains(stem, kw) {
				deprioritized = true
				break
			}
		}
	}
	if deprioritized {
		score -= 50
	}

	return score, matchedTier
}

// RankNativeLibs returns a new slice containing nativeLibs ordered by
// descending security/RE priority score with a deterministic alphabetical
// tie-break on equal scores.
func RankNativeLibs(nativeLibs []string) []string {
	if len(nativeLibs) == 0 {
		return []string{}
	}
	type scoredLib struct {
		path  string
		score int
	}
	scored := make([]scoredLib, len(nativeLibs))
	for i, lib := range nativeLibs {
		s, _ := ScoreNativeLib(lib)
		scored[i] = scoredLib{path: lib, score: s}
	}
	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		return scored[i].path < scored[j].path
	})
	ranked := make([]string, len(scored))
	for i, item := range scored {
		ranked[i] = item.path
	}
	return ranked
}

func pickSuggestedSO(nativeLibs []string) string {
	ranked := RankNativeLibs(nativeLibs)
	if len(ranked) == 0 {
		return ""
	}
	return ranked[0]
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
