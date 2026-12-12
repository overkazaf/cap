package pkgvault

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/overkazaf/cap/internal/deobf"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/repro"
	"github.com/overkazaf/cap/internal/tlskit"
)

const (
	maxInspectFileBytes    = 4 << 30 // 4 GiB
	maxZipInspectEntries   = 250000
	maxSplitBundleAPKs     = 32
	maxSplitAPKBytes       = 256 << 20 // 256 MiB per embedded split APK
	maxSplitTotalBytes     = 512 << 20 // 512 MiB total embedded split APK read
	maxNativeLibsIndexed   = 128
	maxWxapkgFileCount     = 100000
	maxWxapkgNameBytes     = 4096
	maxWxapkgConfigBytes   = 4 << 20
	maxHARReadBytes        = 64 << 20
	maxScriptReadBytes     = 8 << 20
	maxXAPKManifestBytes   = 2 << 20
	maxHARHostsMetaPreview = 10
)

// inspectionResult holds all binary/archive metadata extracted from a file.
type inspectionResult struct {
	Platform          string
	Format            string
	SHA256            string
	SizeBytes         int64
	PackageName       string
	AppLabel          string
	VersionName       string
	VersionCode       string
	MinSDK            string
	TargetSDK         string
	ABIs              []string
	NativeLibs        []string
	PrimarySO         string
	DEXCount          int
	PackerHints       []string
	TLSPinCount       int
	FairPlayEncrypted bool
	EntryCount        int
	ExtraMeta         map[string]string
}

func newInspectionResult(platform, format, hashHex string, sizeBytes int64) *inspectionResult {
	return &inspectionResult{
		Platform:    platform,
		Format:      format,
		SHA256:      hashHex,
		SizeBytes:   sizeBytes,
		ABIs:        []string{},
		NativeLibs:  []string{},
		PackerHints: []string{},
		ExtraMeta:   map[string]string{},
	}
}

func computeFileSHA256(path string) (string, int64, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", 0, err
	}
	if !st.Mode().IsRegular() {
		return "", 0, fmt.Errorf("pkgvault: %q is not a regular file", path)
	}
	if st.Size() > maxInspectFileBytes {
		return "", 0, fmt.Errorf("pkgvault: file size %d exceeds maximum supported limit", st.Size())
	}

	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxInspectFileBytes+1))
	if err != nil {
		return "", 0, err
	}
	if n > maxInspectFileBytes {
		return "", 0, fmt.Errorf("pkgvault: file size exceeds maximum supported limit")
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// DetectPlatformAndFormat detects the target platform and artifact format using
// file extension combined with magic-byte and archive-content sniffing.
func DetectPlatformAndFormat(filePath string) (string, string) {
	return detectPlatformAndFormatWithHint(filePath, filepath.Base(filePath))
}

func detectPlatformAndFormatWithHint(filePath, fileNameHint string) (string, string) {
	ext := strings.ToLower(filepath.Ext(fileNameHint))
	if ext == "" {
		ext = strings.ToLower(filepath.Ext(filePath))
	}
	switch ext {
	case ".apk":
		return PlatformAndroid, "apk"
	case ".xapk":
		return PlatformAndroid, "xapk"
	case ".apks":
		return PlatformAndroid, "apks"
	case ".ipa":
		return PlatformIOS, "ipa"
	case ".wxapkg":
		return PlatformMiniApp, "wxapkg"
	case ".har":
		return PlatformWeb, "har"
	case ".js":
		return PlatformWeb, "js"
	case ".mjs":
		return PlatformWeb, "mjs"
	case ".wasm":
		return PlatformWeb, "wasm"
	case ".so":
		return PlatformDesktop, "so"
	case ".dylib":
		return PlatformDesktop, "dylib"
	case ".dll":
		return PlatformDesktop, "dll"
	case ".exe":
		return PlatformDesktop, "exe"
	case ".zip":
		if p, f := sniffZipPlatformAndFormat(filePath); p != "" {
			return p, f
		}
		return PlatformWeb, "zip"
	}

	// Sniff magic bytes for extensionless or generic files (.bin, etc.).
	head := readFileHead(filePath, 16)
	switch {
	case isZipMagicHead(head):
		if p, f := sniffZipPlatformAndFormat(filePath); p != "" {
			return p, f
		}
		return PlatformWeb, "zip"
	case isWxapkgMagicHead(head):
		return PlatformMiniApp, "wxapkg"
	case len(head) >= 4 && head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F':
		return PlatformDesktop, "elf"
	case isMachOMagicHead(head):
		if rep, err := repro.AnalyzeIOSBinary(filePath); err == nil && rep != nil && isIOSMachOReport(rep) {
			return PlatformIOS, "macho"
		}
		return PlatformDesktop, "macho"
	case len(head) >= 2 && head[0] == 'M' && head[1] == 'Z':
		return PlatformDesktop, "pe"
	case len(head) >= 4 && head[0] == 0x00 && head[1] == 'a' && head[2] == 's' && head[3] == 'm':
		return PlatformWeb, "wasm"
	}

	// JSON HAR heuristic if file begins with '{' and looks like a HAR log.
	trimmed := bytes.TrimSpace(head)
	if len(trimmed) > 0 && trimmed[0] == '{' && strings.Contains(strings.ToLower(fileNameHint), "har") {
		return PlatformWeb, "har"
	}

	return PlatformDesktop, strings.TrimPrefix(ext, ".")
}

func isIOSMachOReport(rep *repro.IOSBinaryReport) bool {
	if rep == nil {
		return false
	}
	for _, arch := range rep.Architectures {
		low := strings.ToLower(arch.Platform)
		if strings.Contains(low, "ios") || strings.Contains(low, "iphone") {
			return true
		}
	}
	for _, fw := range rep.Frameworks {
		switch strings.ToLower(fw) {
		case "uikit", "swiftui", "coretelephony", "watchkit":
			return true
		}
	}
	return rep.FairPlayEncrypted
}

func sniffZipPlatformAndFormat(filePath string) (string, string) {
	zr, err := zip.OpenReader(filePath)
	if err != nil {
		return "", ""
	}
	defer zr.Close()

	hasAndroidManifest := false
	hasXAPKManifest := false
	hasPayloadApp := false
	embeddedAPKs := 0

	limit := len(zr.File)
	if limit > 5000 {
		limit = 5000
	}
	for i := 0; i < limit; i++ {
		name := strings.TrimPrefix(filepath.ToSlash(zr.File[i].Name), "./")
		low := strings.ToLower(name)
		if name == "AndroidManifest.xml" {
			hasAndroidManifest = true
			break
		}
		if low == "manifest.json" {
			hasXAPKManifest = true
		}
		if strings.HasSuffix(low, ".apk") {
			embeddedAPKs++
		}
		if strings.HasPrefix(name, "Payload/") && strings.Contains(name, ".app/") {
			hasPayloadApp = true
		}
	}

	switch {
	case hasAndroidManifest:
		return PlatformAndroid, "apk"
	case embeddedAPKs > 0 && hasXAPKManifest:
		return PlatformAndroid, "xapk"
	case embeddedAPKs > 0:
		return PlatformAndroid, "apks"
	case hasPayloadApp:
		return PlatformIOS, "ipa"
	default:
		return PlatformWeb, "zip"
	}
}

func readFileHead(path string, n int) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	buf := make([]byte, n)
	readN, _ := io.ReadFull(f, buf)
	return buf[:readN]
}

func isZipMagicHead(head []byte) bool {
	return len(head) >= 4 && head[0] == 'P' && head[1] == 'K' &&
		((head[2] == 0x03 && head[3] == 0x04) || (head[2] == 0x05 && head[3] == 0x06))
}

func isWxapkgMagicHead(head []byte) bool {
	if len(head) >= 6 && string(head[:6]) == wxapkgV1Magic {
		return true
	}
	return len(head) >= 14 && head[0] == 0xBE && head[13] == 0xED
}

func isMachOMagicHead(head []byte) bool {
	if len(head) < 4 {
		return false
	}
	m := binary.BigEndian.Uint32(head[:4])
	switch m {
	case 0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe, 0xcafebabe, 0xbebafeca:
		return true
	default:
		return false
	}
}

// inspectPackageFile computes SHA-256 & size (or reuses precomputed hash/size)
// and dispatches to the platform-specific pure-Go binary inspector.
func inspectPackageFile(filePath, explicitPlatform, preHash string, preSize int64) (*inspectionResult, error) {
	return inspectPackageFileWithHint(filePath, filepath.Base(filePath), explicitPlatform, preHash, preSize)
}

func inspectPackageFileWithHint(filePath, fileNameHint, explicitPlatform, preHash string, preSize int64) (*inspectionResult, error) {
	hashHex := preHash
	sizeBytes := preSize
	if hashHex == "" {
		var err error
		hashHex, sizeBytes, err = computeFileSHA256(filePath)
		if err != nil {
			return nil, err
		}
	}

	detectedPlatform, format := detectPlatformAndFormatWithHint(filePath, fileNameHint)
	platform := detectedPlatform
	if explicitPlatform != "" {
		platform = explicitPlatform
	}
	if format == "" {
		format = strings.TrimPrefix(strings.ToLower(filepath.Ext(fileNameHint)), ".")
		if format == "" {
			format = strings.TrimPrefix(strings.ToLower(filepath.Ext(filePath)), ".")
		}
		if format == "" {
			format = "bin"
		}
	}

	res := newInspectionResult(platform, format, hashHex, sizeBytes)

	switch {
	case format == "xapk" || format == "apks":
		inspectAndroidBundle(filePath, res)
	case format == "apk" || (platform == PlatformAndroid && isZipMagicHead(readFileHead(filePath, 4))):
		inspectAndroidAPK(filePath, res)
	case platform == PlatformIOS || format == "ipa":
		inspectIOSPackage(filePath, res)
	case platform == PlatformMiniApp || format == "wxapkg":
		inspectWxapkg(filePath, fileNameHint, res)
	case platform == PlatformWeb || format == "har" || format == "js" || format == "mjs" || format == "wasm" || format == "zip":
		inspectWebArtifact(filePath, format, res)
	default:
		inspectDesktopBinary(filePath, fileNameHint, res)
	}

	res.ABIs = sortedUnique(res.ABIs)
	res.PackerHints = sortedUnique(res.PackerHints)
	if len(res.NativeLibs) > maxNativeLibsIndexed {
		res.NativeLibs = res.NativeLibs[:maxNativeLibsIndexed]
	}
	return res, nil
}

// --- Android (.apk / .xapk / .apks) -----------------------------------------

func inspectAndroidAPK(apkPath string, res *inspectionResult) {
	zr, err := zip.OpenReader(apkPath)
	if err != nil {
		res.ExtraMeta["inspect_warning"] = "failed to open APK archive"
		return
	}
	defer zr.Close()

	if len(zr.File) > maxZipInspectEntries {
		res.ExtraMeta["inspect_warning"] = fmt.Sprintf("entry count %d exceeds inspection limit", len(zr.File))
		res.EntryCount = len(zr.File)
		return
	}
	res.EntryCount = len(zr.File)

	abiSet := make(map[string]struct{})
	libSet := make(map[string]struct{})
	elfSet := make(map[string]struct{})
	nonZipSet := make(map[string]struct{})
	var manifestFile *zip.File

	for _, f := range zr.File {
		name := strings.TrimPrefix(filepath.ToSlash(f.Name), "./")
		if name == "AndroidManifest.xml" && manifestFile == nil {
			manifestFile = f
			continue
		}
		if !strings.Contains(name, "/") && strings.HasPrefix(name, "classes") && strings.HasSuffix(name, ".dex") {
			res.DEXCount++
			continue
		}
		if strings.HasPrefix(name, "lib/") && strings.HasSuffix(name, ".so") {
			parts := strings.Split(name, "/")
			if len(parts) == 3 && parts[1] != "" && parts[2] != "" {
				abiSet[parts[1]] = struct{}{}
				libSet[name] = struct{}{}
				magic := peekZipMagic4(f)
				if isELFMagic4(magic) {
					elfSet[name] = struct{}{}
				}
				if !isZIPMagic4(magic) {
					nonZipSet[name] = struct{}{}
				}
			}
		}
	}

	if manifestFile != nil {
		m := parseAndroidManifestZipFile(manifestFile)
		res.PackageName = m.PackageName
		res.AppLabel = m.AppLabel
		res.VersionName = m.VersionName
		res.VersionCode = m.VersionCode
		res.MinSDK = m.MinSDK
		res.TargetSDK = m.TargetSDK
	}
	if res.PackageName == "" {
		if q, err := notes.InspectAPKQuick(apkPath); err == nil && q != nil && q.PackageName != "" {
			res.PackageName = q.PackageName
		}
	}
	if res.AppLabel == "" {
		if lbl := resolveAppLabelViaAAPT2(apkPath); lbl != "" {
			res.AppLabel = lbl
		}
	}

	for abi := range abiSet {
		res.ABIs = append(res.ABIs, abi)
	}
	allLibs := make([]string, 0, len(libSet))
	for lib := range libSet {
		allLibs = append(allLibs, lib)
	}
	sort.Strings(allLibs)

	candidates := selectELFCandidates(allLibs, elfSet, nonZipSet)
	ranked := notes.RankNativeLibs(candidates)
	if len(ranked) > 0 {
		res.PrimarySO = ranked[0]
	}
	res.NativeLibs = notes.RankNativeLibs(allLibs)

	// Packer / hardening inspection via pure-Go deobf.ScanAPK.
	if prot, err := deobf.ScanAPK(apkPath); err == nil && prot != nil {
		for _, p := range prot.Packers {
			if name := strings.TrimSpace(p.Name); name != "" {
				res.PackerHints = append(res.PackerHints, name)
			}
		}
		if prot.HardeningLevel != "" {
			res.ExtraMeta["hardening_level"] = prot.HardeningLevel
		}
		if prot.RiskScore > 0 {
			res.ExtraMeta["risk_score"] = strconv.Itoa(prot.RiskScore)
		}
	}

	// TLS pinning & embedded cert scan via pure-Go tlskit.ScanAPKForCertificates.
	if tlsRep, err := tlskit.ScanAPKForCertificates(apkPath); err == nil && tlsRep != nil {
		res.TLSPinCount = len(tlsRep.Pins)
		if len(tlsRep.Certificates) > 0 {
			res.ExtraMeta["cert_count"] = strconv.Itoa(len(tlsRep.Certificates))
		}
		if len(tlsRep.Keystores) > 0 {
			res.ExtraMeta["keystore_count"] = strconv.Itoa(len(tlsRep.Keystores))
		}
		if tlsRep.HasMTLSIndicators {
			res.ExtraMeta["has_mtls"] = "true"
		}
	}
}

type xapkManifestJSON struct {
	PackageName      string `json:"package_name"`
	Name             string `json:"name"`
	VersionName      string `json:"version_name"`
	VersionCode      any    `json:"version_code"`
	MinSDKVersion    any    `json:"min_sdk_version"`
	TargetSDKVersion any    `json:"target_sdk_version"`
}

func jsonScalarString(v any) string {
	switch val := v.(type) {
	case string:
		return strings.TrimSpace(val)
	case float64:
		return strconv.FormatInt(int64(val), 10)
	case int:
		return strconv.Itoa(val)
	case int64:
		return strconv.FormatInt(val, 10)
	default:
		return ""
	}
}

func inspectAndroidBundle(bundlePath string, res *inspectionResult) {
	zr, err := zip.OpenReader(bundlePath)
	if err != nil {
		res.ExtraMeta["inspect_warning"] = "failed to open Android bundle archive"
		return
	}
	defer zr.Close()

	res.EntryCount = len(zr.File)

	var apkEntries []*zip.File
	for _, f := range zr.File {
		clean, ok := validateZipEntry(f.Name)
		if !ok || f.FileInfo().IsDir() {
			continue
		}
		low := strings.ToLower(clean)
		if low == "manifest.json" && f.UncompressedSize64 <= maxXAPKManifestBytes {
			if raw, rerr := readZipEntryBounded(f, maxXAPKManifestBytes); rerr == nil {
				var xm xapkManifestJSON
				if json.Unmarshal(raw, &xm) == nil {
					if xm.PackageName != "" {
						res.PackageName = strings.TrimSpace(xm.PackageName)
					}
					if xm.Name != "" {
						res.AppLabel = strings.TrimSpace(xm.Name)
					}
					if xm.VersionName != "" {
						res.VersionName = strings.TrimSpace(xm.VersionName)
					}
					if vc := jsonScalarString(xm.VersionCode); vc != "" {
						res.VersionCode = vc
					}
					if ms := jsonScalarString(xm.MinSDKVersion); ms != "" {
						res.MinSDK = ms
					}
					if ts := jsonScalarString(xm.TargetSDKVersion); ts != "" {
						res.TargetSDK = ts
					}
				}
			}
			continue
		}
		if strings.HasSuffix(low, ".apk") {
			apkEntries = append(apkEntries, f)
		}
	}

	if len(apkEntries) == 0 {
		return
	}

	// Sort base APKs first so base manifest fields take priority over config splits.
	sort.SliceStable(apkEntries, func(i, j int) bool {
		return splitAPKPriority(apkEntries[i].Name) < splitAPKPriority(apkEntries[j].Name)
	})
	if len(apkEntries) > maxSplitBundleAPKs {
		apkEntries = apkEntries[:maxSplitBundleAPKs]
	}
	res.ExtraMeta["split_apk_count"] = strconv.Itoa(len(apkEntries))

	tmpDir, err := os.MkdirTemp("", "cap-pkgvault-bundle-*")
	if err != nil {
		return
	}
	defer os.RemoveAll(tmpDir)

	var totalExtracted int64
	abiSet := make(map[string]struct{})
	libSet := make(map[string]struct{})
	elfCandidates := make([]string, 0)
	packerSet := make(map[string]struct{})
	splitNames := make([]string, 0, len(apkEntries))

	for idx, entry := range apkEntries {
		remaining := maxSplitTotalBytes - totalExtracted
		if remaining <= 0 {
			break
		}
		entryLimit := min(maxSplitAPKBytes, remaining)
		if entry.UncompressedSize64 > uint64(entryLimit) {
			continue
		}
		splitNames = append(splitNames, filepath.Base(entry.Name))
		tmpAPK := filepath.Join(tmpDir, fmt.Sprintf("split_%02d.apk", idx))
		written, werr := extractZipEntryToFile(entry, tmpAPK, entryLimit)
		if werr != nil {
			_ = os.Remove(tmpAPK)
			continue
		}
		totalExtracted += written

		sub := newInspectionResult(PlatformAndroid, "apk", "", written)
		inspectAndroidAPK(tmpAPK, sub)
		_ = os.Remove(tmpAPK)

		if res.PackageName == "" && sub.PackageName != "" {
			res.PackageName = sub.PackageName
		}
		if res.AppLabel == "" && sub.AppLabel != "" {
			res.AppLabel = sub.AppLabel
		}
		if res.VersionName == "" && sub.VersionName != "" {
			res.VersionName = sub.VersionName
		}
		if res.VersionCode == "" && sub.VersionCode != "" {
			res.VersionCode = sub.VersionCode
		}
		if res.MinSDK == "" && sub.MinSDK != "" {
			res.MinSDK = sub.MinSDK
		}
		if res.TargetSDK == "" && sub.TargetSDK != "" {
			res.TargetSDK = sub.TargetSDK
		}
		res.DEXCount += sub.DEXCount
		res.TLSPinCount += sub.TLSPinCount
		for _, abi := range sub.ABIs {
			abiSet[abi] = struct{}{}
		}
		for _, lib := range sub.NativeLibs {
			libSet[lib] = struct{}{}
		}
		if sub.PrimarySO != "" {
			elfCandidates = append(elfCandidates, sub.PrimarySO)
		}
		for _, ph := range sub.PackerHints {
			packerSet[ph] = struct{}{}
		}
	}

	for abi := range abiSet {
		res.ABIs = append(res.ABIs, abi)
	}
	allLibs := make([]string, 0, len(libSet))
	for lib := range libSet {
		allLibs = append(allLibs, lib)
	}
	res.NativeLibs = notes.RankNativeLibs(allLibs)
	if len(elfCandidates) > 0 {
		ranked := notes.RankNativeLibs(elfCandidates)
		res.PrimarySO = ranked[0]
	} else if len(res.NativeLibs) > 0 {
		res.PrimarySO = res.NativeLibs[0]
	}
	for ph := range packerSet {
		res.PackerHints = append(res.PackerHints, ph)
	}
	if len(splitNames) > 0 {
		preview := splitNames
		if len(preview) > 6 {
			preview = preview[:6]
		}
		res.ExtraMeta["split_apks"] = strings.Join(preview, ", ")
	}
}

func splitAPKPriority(name string) int {
	base := strings.ToLower(filepath.Base(name))
	switch {
	case base == "base.apk" || base == "base-master.apk":
		return 0
	case strings.HasPrefix(base, "config.") || strings.HasPrefix(base, "split_config.") || strings.Contains(base, "split_"):
		return 2
	default:
		return 1
	}
}

// --- iOS (.ipa / Mach-O) ----------------------------------------------------

func inspectIOSPackage(filePath string, res *inspectionResult) {
	if strings.EqualFold(filepath.Ext(filePath), ".ipa") || isZipMagicHead(readFileHead(filePath, 4)) {
		if zr, err := zip.OpenReader(filePath); err == nil {
			res.EntryCount = len(zr.File)
			_ = zr.Close()
		}
	}

	report, err := repro.AnalyzeIOSBinary(filePath)
	if err != nil || report == nil {
		if err != nil {
			res.ExtraMeta["inspect_warning"] = err.Error()
		}
		return
	}

	if report.FileKind != "" {
		res.ExtraMeta["file_kind"] = report.FileKind
	}
	res.FairPlayEncrypted = report.FairPlayEncrypted
	res.ExtraMeta["crypt_id"] = strconv.FormatUint(uint64(report.CryptID), 10)
	res.ExtraMeta["pie"] = strconv.FormatBool(report.PIE)
	res.ExtraMeta["nx"] = strconv.FormatBool(report.NX)
	res.ExtraMeta["arc"] = strconv.FormatBool(report.ARC)
	res.ExtraMeta["stack_canary"] = strconv.FormatBool(report.StackCanary)
	if len(report.ObjCClasses) > 0 {
		res.ExtraMeta["objc_class_count"] = strconv.Itoa(len(report.ObjCClasses))
	}

	if report.MainBinaryName != "" {
		res.PrimarySO = report.MainBinaryName
	}

	for _, arch := range report.Architectures {
		if arch.Arch != "" {
			res.ABIs = append(res.ABIs, arch.Arch)
		}
	}
	if res.EntryCount == 0 {
		res.EntryCount = max(len(report.Architectures), 1)
	}

	libs := make([]string, 0, len(report.Frameworks)+len(report.LinkedDylibs))
	libs = append(libs, report.Frameworks...)
	libs = append(libs, report.LinkedDylibs...)
	libs = normalizeStringSlice(libs)
	if len(libs) > 64 {
		libs = libs[:64]
	}
	res.NativeLibs = libs

	if report.InfoPlist != nil {
		if report.InfoPlist.RawFormat != "" {
			res.ExtraMeta["plist_format"] = report.InfoPlist.RawFormat
		}
		if report.InfoPlist.BundleID != "" {
			res.PackageName = report.InfoPlist.BundleID
		}
		switch {
		case report.InfoPlist.DisplayName != "":
			res.AppLabel = report.InfoPlist.DisplayName
		case report.InfoPlist.BundleName != "":
			res.AppLabel = report.InfoPlist.BundleName
		case report.MainBinaryName != "":
			res.AppLabel = report.MainBinaryName
		}
		res.VersionName = report.InfoPlist.Version
		res.VersionCode = report.InfoPlist.BuildVersion
		res.MinSDK = report.InfoPlist.MinimumOSVersion
		if len(report.InfoPlist.URLSchemes) > 0 {
			res.ExtraMeta["url_schemes"] = strings.Join(report.InfoPlist.URLSchemes, ", ")
		}
		if len(report.InfoPlist.QueriesSchemes) > 0 {
			res.ExtraMeta["queries_schemes"] = strings.Join(report.InfoPlist.QueriesSchemes, ", ")
		}
		res.ExtraMeta["ats_allows_arbitrary_loads"] = strconv.FormatBool(report.InfoPlist.ATSAllowsArbitraryLoads)
		if len(report.InfoPlist.ATSExceptionDomains) > 0 {
			res.ExtraMeta["ats_exception_domains"] = strings.Join(report.InfoPlist.ATSExceptionDomains, ", ")
		}
	}
	if report.Entitlements != nil {
		ent := report.Entitlements
		if ent.ApplicationID != "" {
			res.ExtraMeta["entitlements_app_id"] = ent.ApplicationID
		}
		if ent.TeamName != "" {
			res.ExtraMeta["entitlements_team"] = ent.TeamName
		}
		res.ExtraMeta["entitlements_get_task_allow"] = strconv.FormatBool(ent.GetTaskAllow)
		if ent.APSEnvironment != "" {
			res.ExtraMeta["entitlements_aps_env"] = ent.APSEnvironment
		}
		if len(ent.KeychainAccessGroups) > 0 {
			res.ExtraMeta["entitlements_keychain_groups"] = strings.Join(ent.KeychainAccessGroups, ", ")
		}
		if len(ent.AppGroups) > 0 {
			res.ExtraMeta["entitlements_app_groups"] = strings.Join(ent.AppGroups, ", ")
		}
		if len(ent.AssociatedDomains) > 0 {
			res.ExtraMeta["entitlements_associated_domains"] = strings.Join(ent.AssociatedDomains, ", ")
		}
	}
	if res.MinSDK == "" && report.MinOS != "" {
		res.MinSDK = report.MinOS
	}
	if res.AppLabel == "" && report.MainBinaryName != "" {
		res.AppLabel = report.MainBinaryName
	}
}

// --- MiniApp (.wxapkg) ------------------------------------------------------

type wxapkgEntry struct {
	Name   string
	Offset uint32
	Size   uint32
}

type wxAppConfigJSON struct {
	Pages         []string `json:"pages"`
	EntryPagePath string   `json:"entryPagePath"`
	AppID         string   `json:"appid"`
	SubPackages   []any    `json:"subPackages"`
	Global        struct {
		Window struct {
			NavigationBarTitleText string `json:"navigationBarTitleText"`
		} `json:"window"`
	} `json:"global"`
}

func inspectWxapkg(filePath, fileNameHint string, res *inspectionResult) {
	f, err := os.Open(filePath)
	if err != nil {
		return
	}
	defer f.Close()

	// Header: [0]=0xBE, [1..4]=info1, [5..8]=indexLen, [9..12]=bodyLen, [13]=0xED, [14..17]=fileCount.
	// Also detect PC WeChat V1MMWX encrypted .wxapkg and auto-decrypt when filename embeds wxAppID.
	var hdr [18]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		res.ExtraMeta["wxapkg_valid"] = "false"
		return
	}
	if isWxapkgV1Encrypted(hdr[:]) {
		res.ExtraMeta["wxapkg_encrypted"] = "true"
		res.ExtraMeta["wxapkg_cipher"] = wxapkgV1Magic
		wxid := wxAppIDRe.FindString(filepath.Base(fileNameHint))
		if wxid == "" {
			wxid = wxAppIDRe.FindString(filepath.Base(filePath))
		}
		if wxid != "" {
			res.PackageName = strings.ToLower(wxid)
			if raw, rerr := os.ReadFile(filePath); rerr == nil {
				if dec, _, derr := DecryptWxapkg(raw, wxid); derr == nil {
					inspectWxapkgBuffer(dec, fileNameHint, res)
					return
				}
			}
		}
		res.ExtraMeta["wxapkg_valid"] = "true"
		res.ExtraMeta["inspect_warning"] = "V1MMWX encrypted wxapkg; supply --wxid during unpack to decrypt"
		return
	}
	if hdr[0] != 0xBE || hdr[13] != 0xED {
		res.ExtraMeta["wxapkg_valid"] = "false"
		return
	}

	indexLen := binary.BigEndian.Uint32(hdr[5:9])
	bodyLen := binary.BigEndian.Uint32(hdr[9:13])
	fileCount := binary.BigEndian.Uint32(hdr[14:18])

	res.ExtraMeta["wxapkg_valid"] = "true"
	res.ExtraMeta["index_bytes"] = strconv.FormatUint(uint64(indexLen), 10)
	res.ExtraMeta["body_bytes"] = strconv.FormatUint(uint64(bodyLen), 10)

	if fileCount > maxWxapkgFileCount {
		res.ExtraMeta["inspect_warning"] = fmt.Sprintf("wxapkg file count %d exceeds limit", fileCount)
		res.EntryCount = int(maxWxapkgFileCount)
		return
	}
	res.EntryCount = int(fileCount)

	// Bound index reading by both indexLen and a 32 MiB ceiling.
	maxIdxRead := int64(indexLen)
	if maxIdxRead <= 0 || maxIdxRead > 32<<20 {
		maxIdxRead = 32 << 20
	}
	idxReader := io.LimitReader(f, maxIdxRead)

	entries := make([]wxapkgEntry, 0, min(int(fileCount), 256))
	sampleNames := make([]string, 0, 8)
	var appConfigEntry *wxapkgEntry
	hasAppService := false

	for i := uint32(0); i < fileCount; i++ {
		var nameLen uint32
		if err := binary.Read(idxReader, binary.BigEndian, &nameLen); err != nil {
			break
		}
		if nameLen == 0 || nameLen > maxWxapkgNameBytes {
			break
		}
		nameBuf := make([]byte, nameLen)
		if _, err := io.ReadFull(idxReader, nameBuf); err != nil {
			break
		}
		var offset, size uint32
		if err := binary.Read(idxReader, binary.BigEndian, &offset); err != nil {
			break
		}
		if err := binary.Read(idxReader, binary.BigEndian, &size); err != nil {
			break
		}

		name := string(nameBuf)
		e := wxapkgEntry{Name: name, Offset: offset, Size: size}
		entries = append(entries, e)

		if len(sampleNames) < 8 {
			sampleNames = append(sampleNames, name)
		}
		cleanLow := strings.ToLower(strings.TrimPrefix(name, "/"))
		if cleanLow == "app-config.json" {
			ec := e
			appConfigEntry = &ec
		}
		if cleanLow == "app-service.js" {
			hasAppService = true
		}
	}

	if len(sampleNames) > 0 {
		res.ExtraMeta["sample_entries"] = strings.Join(sampleNames, ", ")
	}
	res.ExtraMeta["has_app_config"] = strconv.FormatBool(appConfigEntry != nil)
	res.ExtraMeta["has_app_service"] = strconv.FormatBool(hasAppService)

	if appConfigEntry != nil && appConfigEntry.Size > 0 && appConfigEntry.Size <= maxWxapkgConfigBytes {
		if int64(appConfigEntry.Offset)+int64(appConfigEntry.Size) <= res.SizeBytes {
			cfgBuf := make([]byte, appConfigEntry.Size)
			if _, err := f.ReadAt(cfgBuf, int64(appConfigEntry.Offset)); err == nil {
				var cfg wxAppConfigJSON
				if json.Unmarshal(cfgBuf, &cfg) == nil {
					if len(cfg.Pages) > 0 {
						res.ExtraMeta["page_count"] = strconv.Itoa(len(cfg.Pages))
					}
					if cfg.EntryPagePath != "" {
						res.ExtraMeta["entry_page"] = cfg.EntryPagePath
					}
					if len(cfg.SubPackages) > 0 {
						res.ExtraMeta["subpackage_count"] = strconv.Itoa(len(cfg.SubPackages))
					}
					if title := strings.TrimSpace(cfg.Global.Window.NavigationBarTitleText); title != "" {
						res.AppLabel = title
					}
					if appID := strings.TrimSpace(cfg.AppID); appID != "" {
						res.PackageName = appID
					}
				}
			}
		}
	}

	if res.PackageName == "" {
		if m := wxAppIDRe.FindString(filepath.Base(fileNameHint)); m != "" {
			res.PackageName = strings.ToLower(m)
		}
	}
}

func inspectWxapkgBuffer(data []byte, fileNameHint string, res *inspectionResult) {
	entries, err := parseWxapkgEntries(data)
	if err != nil {
		res.ExtraMeta["wxapkg_valid"] = "false"
		return
	}
	res.ExtraMeta["wxapkg_valid"] = "true"
	res.ExtraMeta["index_bytes"] = strconv.FormatUint(uint64(binary.BigEndian.Uint32(data[5:9])), 10)
	res.ExtraMeta["body_bytes"] = strconv.FormatUint(uint64(binary.BigEndian.Uint32(data[9:13])), 10)
	res.EntryCount = len(entries)

	sampleNames := make([]string, 0, 8)
	var appConfigEntry *WxapkgFileEntry
	hasAppService := false
	for i := range entries {
		e := entries[i]
		if len(sampleNames) < 8 {
			sampleNames = append(sampleNames, e.Path)
		}
		cleanLow := strings.ToLower(strings.TrimPrefix(e.Path, "/"))
		if cleanLow == "app-config.json" {
			ec := e
			appConfigEntry = &ec
		}
		if cleanLow == "app-service.js" {
			hasAppService = true
		}
	}
	if len(sampleNames) > 0 {
		res.ExtraMeta["sample_entries"] = strings.Join(sampleNames, ", ")
	}
	res.ExtraMeta["has_app_config"] = strconv.FormatBool(appConfigEntry != nil)
	res.ExtraMeta["has_app_service"] = strconv.FormatBool(hasAppService)

	if appConfigEntry != nil && appConfigEntry.Size > 0 && appConfigEntry.Size <= maxWxapkgConfigBytes &&
		uint64(appConfigEntry.Offset)+uint64(appConfigEntry.Size) <= uint64(len(data)) {
		var cfg wxAppConfigJSON
		if json.Unmarshal(data[appConfigEntry.Offset:appConfigEntry.Offset+appConfigEntry.Size], &cfg) == nil {
			if len(cfg.Pages) > 0 {
				res.ExtraMeta["page_count"] = strconv.Itoa(len(cfg.Pages))
			}
			if cfg.EntryPagePath != "" {
				res.ExtraMeta["entry_page"] = cfg.EntryPagePath
			}
			if len(cfg.SubPackages) > 0 {
				res.ExtraMeta["subpackage_count"] = strconv.Itoa(len(cfg.SubPackages))
			}
			if title := strings.TrimSpace(cfg.Global.Window.NavigationBarTitleText); title != "" {
				res.AppLabel = title
			}
			if appID := strings.TrimSpace(cfg.AppID); appID != "" {
				res.PackageName = appID
			}
		}
	}
	if res.PackageName == "" {
		if m := wxAppIDRe.FindString(filepath.Base(fileNameHint)); m != "" {
			res.PackageName = strings.ToLower(m)
		}
	}
}

// --- Web (.har / .js / .mjs / .wasm / .zip) ---------------------------------

type harArchive struct {
	Log struct {
		Version string `json:"version"`
		Creator struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"creator"`
		Entries []struct {
			Request struct {
				Method string `json:"method"`
				URL    string `json:"url"`
			} `json:"request"`
		} `json:"entries"`
	} `json:"log"`
}

func inspectWebArtifact(filePath, format string, res *inspectionResult) {
	switch format {
	case "har":
		f, err := os.Open(filePath)
		if err != nil {
			return
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, maxHARReadBytes))
		if err != nil {
			return
		}
		var doc harArchive
		if err := json.Unmarshal(data, &doc); err != nil {
			res.ExtraMeta["har_valid"] = "false"
			return
		}
		res.EntryCount = len(doc.Log.Entries)
		res.ExtraMeta["har_valid"] = "true"
		res.ExtraMeta["har_entries"] = strconv.Itoa(len(doc.Log.Entries))
		if doc.Log.Version != "" {
			res.ExtraMeta["har_version"] = doc.Log.Version
		}
		if doc.Log.Creator.Name != "" {
			creator := doc.Log.Creator.Name
			if doc.Log.Creator.Version != "" {
				creator += " " + doc.Log.Creator.Version
			}
			res.ExtraMeta["creator"] = creator
		}
		hostCounts := make(map[string]int)
		for _, entry := range doc.Log.Entries {
			u, uerr := url.Parse(strings.TrimSpace(entry.Request.URL))
			if uerr == nil && u.Hostname() != "" {
				hostCounts[strings.ToLower(u.Hostname())]++
			}
		}
		hosts := make([]string, 0, len(hostCounts))
		for h := range hostCounts {
			hosts = append(hosts, h)
		}
		sort.Slice(hosts, func(i, j int) bool {
			if hostCounts[hosts[i]] != hostCounts[hosts[j]] {
				return hostCounts[hosts[i]] > hostCounts[hosts[j]]
			}
			return hosts[i] < hosts[j]
		})
		res.ExtraMeta["unique_host_count"] = strconv.Itoa(len(hosts))
		if len(hosts) > 0 {
			res.PackageName = hosts[0]
			preview := hosts
			if len(preview) > maxHARHostsMetaPreview {
				preview = preview[:maxHARHostsMetaPreview]
			}
			res.ExtraMeta["hosts"] = strings.Join(preview, ", ")
		}

	case "zip":
		zr, err := zip.OpenReader(filePath)
		if err != nil {
			return
		}
		defer zr.Close()
		res.EntryCount = len(zr.File)
		jsCount, htmlCount, wasmCount := 0, 0, 0
		for _, zf := range zr.File {
			switch strings.ToLower(filepath.Ext(zf.Name)) {
			case ".js", ".mjs":
				jsCount++
			case ".html", ".htm":
				htmlCount++
			case ".wasm":
				wasmCount++
			}
		}
		res.ExtraMeta["js_files"] = strconv.Itoa(jsCount)
		res.ExtraMeta["html_files"] = strconv.Itoa(htmlCount)
		if wasmCount > 0 {
			res.ExtraMeta["wasm_files"] = strconv.Itoa(wasmCount)
		}

	case "wasm":
		res.EntryCount = 1
		head := readFileHead(filePath, 8)
		if len(head) == 8 && head[0] == 0x00 && head[1] == 'a' && head[2] == 's' && head[3] == 'm' {
			ver := binary.LittleEndian.Uint32(head[4:8])
			res.ExtraMeta["wasm_version"] = strconv.FormatUint(uint64(ver), 10)
			res.ABIs = append(res.ABIs, "wasm32")
		}

	case "js", "mjs":
		res.EntryCount = 1
		f, err := os.Open(filePath)
		if err != nil {
			return
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, maxScriptReadBytes))
		if err == nil {
			lines := bytes.Count(data, []byte{'\n'}) + 1
			res.ExtraMeta["line_count"] = strconv.Itoa(lines)
			if bytes.Contains(data, []byte("sourceMappingURL=")) {
				res.ExtraMeta["has_sourcemap"] = "true"
			}
		}
	}
}

// --- Desktop / Native (ELF / Mach-O / PE) -----------------------------------

func inspectDesktopBinary(filePath, fileNameHint string, res *inspectionResult) {
	displayBase := filepath.Base(fileNameHint)
	if displayBase == "" || displayBase == "." {
		displayBase = filepath.Base(filePath)
	}
	head := readFileHead(filePath, 4)
	switch {
	case len(head) >= 4 && head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F':
		res.ExtraMeta["binary_format"] = "ELF"
		res.PrimarySO = displayBase
		if ef, err := elf.Open(filePath); err == nil {
			defer ef.Close()
			res.ABIs = append(res.ABIs, elfMachineToABI(ef.Machine))
			res.EntryCount = len(ef.Sections)
			res.ExtraMeta["elf_class"] = ef.Class.String()
			res.ExtraMeta["elf_type"] = ef.Type.String()
			res.ExtraMeta["section_count"] = strconv.Itoa(len(ef.Sections))
			if libs, lerr := ef.ImportedLibraries(); lerr == nil && len(libs) > 0 {
				if len(libs) > 64 {
					libs = libs[:64]
				}
				res.NativeLibs = normalizeStringSlice(libs)
			}
		}
		if prot, err := deobf.ScanELF(filePath); err == nil && prot != nil {
			for _, p := range prot.Packers {
				if p.Name != "" {
					res.PackerHints = append(res.PackerHints, p.Name)
				}
			}
			if prot.HardeningLevel != "" {
				res.ExtraMeta["hardening_level"] = prot.HardeningLevel
			}
		}

	case isMachOMagicHead(head):
		res.ExtraMeta["binary_format"] = "Mach-O"
		res.PrimarySO = displayBase
		if fat, err := macho.OpenFat(filePath); err == nil {
			defer fat.Close()
			res.ExtraMeta["is_universal"] = "true"
			res.EntryCount = len(fat.Arches)
			libSet := make(map[string]struct{})
			for _, a := range fat.Arches {
				res.ABIs = append(res.ABIs, machoCPUToABI(a.Cpu))
				if libs, lerr := a.ImportedLibraries(); lerr == nil {
					for _, l := range libs {
						libSet[l] = struct{}{}
					}
				}
			}
			for l := range libSet {
				res.NativeLibs = append(res.NativeLibs, l)
			}
			sort.Strings(res.NativeLibs)
		} else if mf, err := macho.Open(filePath); err == nil {
			defer mf.Close()
			res.EntryCount = 1
			res.ABIs = append(res.ABIs, machoCPUToABI(mf.Cpu))
			if libs, lerr := mf.ImportedLibraries(); lerr == nil && len(libs) > 0 {
				res.NativeLibs = normalizeStringSlice(libs)
			}
		}

	case len(head) >= 2 && head[0] == 'M' && head[1] == 'Z':
		res.ExtraMeta["binary_format"] = "PE"
		res.PrimarySO = displayBase
		if pf, err := pe.Open(filePath); err == nil {
			defer pf.Close()
			res.ABIs = append(res.ABIs, peMachineToABI(pf.FileHeader.Machine))
			res.EntryCount = len(pf.Sections)
			res.ExtraMeta["section_count"] = strconv.Itoa(len(pf.Sections))
			if pf.FileHeader.Characteristics&0x2000 != 0 {
				res.ExtraMeta["is_dll"] = "true"
			}
			if libs, lerr := pf.ImportedLibraries(); lerr == nil && len(libs) > 0 {
				res.NativeLibs = normalizeStringSlice(libs)
			}
		}
	default:
		res.EntryCount = 1
	}
}

func elfMachineToABI(m elf.Machine) string {
	switch m {
	case elf.EM_AARCH64:
		return "arm64-v8a"
	case elf.EM_ARM:
		return "armeabi-v7a"
	case elf.EM_X86_64:
		return "x86_64"
	case elf.EM_386:
		return "x86"
	case elf.EM_RISCV:
		return "riscv64"
	default:
		return strings.TrimPrefix(strings.ToLower(m.String()), "em_")
	}
}

func machoCPUToABI(cpu macho.Cpu) string {
	switch cpu {
	case macho.CpuArm64:
		return "arm64"
	case macho.CpuArm:
		return "arm"
	case macho.CpuAmd64:
		return "x86_64"
	case macho.Cpu386:
		return "x86"
	default:
		return strings.ToLower(cpu.String())
	}
}

func peMachineToABI(machine uint16) string {
	switch machine {
	case pe.IMAGE_FILE_MACHINE_AMD64:
		return "x86_64"
	case pe.IMAGE_FILE_MACHINE_I386:
		return "x86"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		return "arm64"
	case pe.IMAGE_FILE_MACHINE_ARM, pe.IMAGE_FILE_MACHINE_ARMNT:
		return "arm"
	default:
		return fmt.Sprintf("0x%04x", machine)
	}
}

// --- ZIP & binary helpers ---------------------------------------------------

func peekZipMagic4(f *zip.File) [4]byte {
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

func isELFMagic4(m [4]byte) bool {
	return m[0] == 0x7f && m[1] == 'E' && m[2] == 'L' && m[3] == 'F'
}

func isZIPMagic4(m [4]byte) bool {
	return m[0] == 'P' && m[1] == 'K' && ((m[2] == 0x03 && m[3] == 0x04) || (m[2] == 0x05 && m[3] == 0x06))
}

func selectELFCandidates(allLibs []string, elfSet, nonZipSet map[string]struct{}) []string {
	if len(elfSet) > 0 {
		out := make([]string, 0, len(elfSet))
		for _, lib := range allLibs {
			if _, ok := elfSet[lib]; ok {
				out = append(out, lib)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if len(nonZipSet) > 0 && len(nonZipSet) < len(allLibs) {
		out := make([]string, 0, len(nonZipSet))
		for _, lib := range allLibs {
			if _, ok := nonZipSet[lib]; ok {
				out = append(out, lib)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return allLibs
}

func validateZipEntry(name string) (string, bool) {
	if name == "" || strings.ContainsRune(name, 0) || strings.Contains(name, "\\") {
		return "", false
	}
	if strings.HasPrefix(name, "/") {
		return "", false
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return "", false
		}
	}
	clean := strings.TrimSuffix(filepath.ToSlash(filepath.Clean(name)), "/")
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", false
	}
	return clean, true
}

func readZipEntryBounded(f *zip.File, limit int64) ([]byte, error) {
	if f.UncompressedSize64 > uint64(limit) {
		return nil, fmt.Errorf("zip entry %q exceeds size limit", f.Name)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("zip entry %q exceeded size limit while reading", f.Name)
	}
	return data, nil
}

func extractZipEntryToFile(f *zip.File, dst string, limit int64) (int64, error) {
	if f.UncompressedSize64 > uint64(limit) {
		return 0, fmt.Errorf("zip entry %q exceeds size limit", f.Name)
	}
	rc, err := f.Open()
	if err != nil {
		return 0, err
	}
	defer rc.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	defer out.Close()

	n, err := io.Copy(out, io.LimitReader(rc, limit+1))
	if err != nil {
		return 0, err
	}
	if n > limit {
		return 0, errors.New("zip entry exceeded size limit during extraction")
	}
	return n, out.Close()
}
