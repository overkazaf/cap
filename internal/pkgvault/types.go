// Package pkgvault implements CAP's thread-safe, zero-external-dependency
// Multi-Platform App Package and Target Artifact Vault covering Android
// (.apk/.xapk/.apks), iOS (.ipa/Mach-O), MiniApp (.wxapkg), Web
// (.har/.js/.mjs/.wasm/.zip), and Desktop/Native (.so/.dylib/.dll/.exe)
// targets.
package pkgvault

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Supported target platforms.
const (
	PlatformAndroid = "android"
	PlatformIOS     = "ios"
	PlatformMiniApp = "miniapp"
	PlatformWeb     = "web"
	PlatformDesktop = "desktop"
)

// Supported business/investigation categories.
const (
	CategoryFintech   = "fintech"
	CategoryEcommerce = "ecommerce"
	CategorySocial    = "social"
	CategoryMedia     = "media"
	CategoryTool      = "tool"
	CategoryGame      = "game"
	CategorySecurity  = "security"
	CategoryDemo      = "demo"
	CategoryOther     = "other"
)

// Package acquisition sources.
const (
	SourceImport   = "import"
	SourceDownload = "download"
	SourceADBPull  = "adb_pull"
	SourceDirScan  = "dir_scan"
)

// Download progress status values.
const (
	DownloadStatusStarting    = "starting"
	DownloadStatusDownloading = "downloading"
	DownloadStatusInspecting  = "inspecting"
	DownloadStatusDone        = "done"
	DownloadStatusError       = "error"
)

// AllPlatforms lists all supported platforms in canonical UI order.
var AllPlatforms = []string{
	PlatformAndroid,
	PlatformIOS,
	PlatformMiniApp,
	PlatformWeb,
	PlatformDesktop,
}

// AllCategories lists all supported categories in canonical UI order.
var AllCategories = []string{
	CategoryFintech,
	CategoryEcommerce,
	CategorySocial,
	CategoryMedia,
	CategoryTool,
	CategoryGame,
	CategorySecurity,
	CategoryDemo,
	CategoryOther,
}

var (
	validPlatforms = map[string]struct{}{
		PlatformAndroid: {},
		PlatformIOS:     {},
		PlatformMiniApp: {},
		PlatformWeb:     {},
		PlatformDesktop: {},
	}
	validCategories = map[string]struct{}{
		CategoryFintech:   {},
		CategoryEcommerce: {},
		CategorySocial:    {},
		CategoryMedia:     {},
		CategoryTool:      {},
		CategoryGame:      {},
		CategorySecurity:  {},
		CategoryDemo:      {},
		CategoryOther:     {},
	}
	validSources = map[string]struct{}{
		SourceImport:   {},
		SourceDownload: {},
		SourceADBPull:  {},
		SourceDirScan:  {},
	}

	// Strict Android package identifier pattern (e.g. com.example.app, com.360.app).
	androidPackageNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$`)
	sha256HexRe          = regexp.MustCompile(`^[0-9a-f]{64}$`)
	wxAppIDRe            = regexp.MustCompile(`wx[0-9a-fA-F]{16}`)
)

// PackageItem represents one indexed target package or binary artifact in the vault.
type PackageItem struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	FileName          string            `json:"file_name"`
	FilePath          string            `json:"file_path"`
	Managed           bool              `json:"managed"`
	Platform          string            `json:"platform"`
	Format            string            `json:"format"`
	Category          string            `json:"category"`
	Tags              []string          `json:"tags"`
	Notes             string            `json:"notes"`
	Starred           bool              `json:"starred"`
	Source            string            `json:"source"`
	SourceRef         string            `json:"source_ref"`
	CaseID            string            `json:"case_id"`
	SHA256            string            `json:"sha256"`
	SizeBytes         int64             `json:"size_bytes"`
	PackageName       string            `json:"package_name"`
	AppLabel          string            `json:"app_label"`
	VersionName       string            `json:"version_name"`
	VersionCode       string            `json:"version_code"`
	MinSDK            string            `json:"min_sdk"`
	TargetSDK         string            `json:"target_sdk"`
	ABIs              []string          `json:"abis"`
	NativeLibs        []string          `json:"native_libs"`
	PrimarySO         string            `json:"primary_so"`
	DEXCount          int               `json:"dex_count"`
	PackerHints       []string          `json:"packer_hints"`
	TLSPinCount       int               `json:"tls_pin_count"`
	FairPlayEncrypted bool              `json:"fairplay_encrypted"`
	EntryCount        int               `json:"entry_count"`
	ExtraMeta         map[string]string `json:"extra_meta"`
	CreatedAt         string            `json:"created_at"`
	UpdatedAt         string            `json:"updated_at"`
}

// ListFilter filters packages returned by Manager.List.
type ListFilter struct {
	Platform    string `json:"platform"`
	Category    string `json:"category"`
	Tag         string `json:"tag"`
	Search      string `json:"search"`
	StarredOnly bool   `json:"starred_only"`
}

// ListResponse is returned by Manager.List.
type ListResponse struct {
	Packages       []*PackageItem `json:"packages"`
	Total          int            `json:"total"`
	PlatformCounts map[string]int `json:"platform_counts"`
	CategoryCounts map[string]int `json:"category_counts"`
	VaultDir       string         `json:"vault_dir"`
}

// ImportRequest configures Manager.ImportLocal.
type ImportRequest struct {
	FilePath      string   `json:"file_path"`
	Name          string   `json:"name"`
	Platform      string   `json:"platform"`
	Category      string   `json:"category"`
	Tags          []string `json:"tags"`
	Notes         string   `json:"notes"`
	CopyIntoVault bool     `json:"copy_into_vault"`
	Source        string   `json:"source"`
	SourceRef     string   `json:"source_ref"`
}

// DownloadRequest configures Manager.DownloadFromURL.
type DownloadRequest struct {
	URL            string   `json:"url"`
	Name           string   `json:"name"`
	Platform       string   `json:"platform"`
	Category       string   `json:"category"`
	Tags           []string `json:"tags"`
	Notes          string   `json:"notes"`
	ExpectedSHA256 string   `json:"expected_sha256"`
}

// DownloadProgress streams live progress during Manager.DownloadFromURL.
type DownloadProgress struct {
	ID              string  `json:"id"`
	URL             string  `json:"url"`
	Filename        string  `json:"filename"`
	DownloadedBytes int64   `json:"downloaded_bytes"`
	TotalBytes      int64   `json:"total_bytes"`
	Percent         float64 `json:"percent"`
	Status          string  `json:"status"`
	Error           string  `json:"error,omitempty"`
}

// ScanDirRequest configures Manager.ScanDirectory.
type ScanDirRequest struct {
	DirPath       string   `json:"dir_path"`
	Category      string   `json:"category"`
	Tags          []string `json:"tags"`
	CopyIntoVault bool     `json:"copy_into_vault"`
	Recursive     bool     `json:"recursive"`
}

// ScanDirResult summarizes a directory scan operation.
type ScanDirResult struct {
	DirPath  string         `json:"dir_path"`
	Scanned  int            `json:"scanned"`
	Imported int            `json:"imported"`
	Skipped  int            `json:"skipped"`
	Packages []*PackageItem `json:"packages"`
	Errors   []string       `json:"errors"`
}

// DeviceAppInfo describes an installed package discovered on an Android device via ADB.
type DeviceAppInfo struct {
	PackageName string `json:"package_name"`
	APKPath     string `json:"apk_path"`
	IsSystem    bool   `json:"is_system"`
	SplitCount  int    `json:"split_count"`
	Serial      string `json:"serial"`
}

// PullDeviceRequest configures Manager.PullFromDevice.
type PullDeviceRequest struct {
	Serial      string   `json:"serial"`
	PackageName string   `json:"package_name"`
	Category    string   `json:"category"`
	Tags        []string `json:"tags"`
	Notes       string   `json:"notes"`
}

// InstallResult summarizes an ADB install or install-multiple invocation.
type InstallResult struct {
	ID          string `json:"id"`
	PackageName string `json:"package_name"`
	Serial      string `json:"serial"`
	OK          bool   `json:"ok"`
	Output      string `json:"output"`
	DurationMs  int64  `json:"duration_ms"`
}

// UpdateMetaRequest performs partial or full metadata updates on a PackageItem.
// Pointer fields allow callers (including JS/Wails and CLI) to update a subset
// of fields without clobbering unrelated fields.
type UpdateMetaRequest struct {
	ID       string    `json:"id"`
	Name     *string   `json:"name,omitempty"`
	Platform *string   `json:"platform,omitempty"`
	Category *string   `json:"category,omitempty"`
	Tags     *[]string `json:"tags,omitempty"`
	Notes    *string   `json:"notes,omitempty"`
	Starred  *bool     `json:"starred,omitempty"`
	CaseID   *string   `json:"case_id,omitempty"`
}

// IsValidPlatform reports whether p is one of the 5 supported platforms.
func IsValidPlatform(p string) bool {
	_, ok := validPlatforms[strings.ToLower(strings.TrimSpace(p))]
	return ok
}

// IsValidCategory reports whether c is one of the 9 supported categories.
func IsValidCategory(c string) bool {
	_, ok := validCategories[strings.ToLower(strings.TrimSpace(c))]
	return ok
}

// IsValidAndroidPackageName validates an Android package identifier strictly.
func IsValidAndroidPackageName(pkg string) bool {
	pkg = strings.TrimSpace(pkg)
	if len(pkg) < 3 || len(pkg) > 255 {
		return false
	}
	return androidPackageNameRe.MatchString(pkg)
}

func normalizePlatform(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	if p == "" {
		return "", nil
	}
	if _, ok := validPlatforms[p]; !ok {
		return "", fmt.Errorf("pkgvault: unsupported platform %q (expected android, ios, miniapp, web, or desktop)", raw)
	}
	return p, nil
}

func normalizeCategory(raw string, defaultOther bool) (string, error) {
	c := strings.ToLower(strings.TrimSpace(raw))
	if c == "" {
		if defaultOther {
			return CategoryOther, nil
		}
		return "", nil
	}
	if _, ok := validCategories[c]; !ok {
		return "", fmt.Errorf("pkgvault: unsupported category %q", raw)
	}
	return c, nil
}

func normalizeSource(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if _, ok := validSources[s]; ok {
		return s
	}
	return SourceImport
}

func normalizeTags(raw []string) []string {
	if len(raw) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		for _, piece := range strings.Split(entry, ",") {
			tag := strings.TrimSpace(piece)
			if tag == "" {
				continue
			}
			if len(tag) > 64 {
				tag = tag[:64]
			}
			key := strings.ToLower(tag)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, tag)
		}
	}
	return out
}

func mergeTags(existing, added []string) []string {
	combined := make([]string, 0, len(existing)+len(added))
	combined = append(combined, existing...)
	combined = append(combined, added...)
	return normalizeTags(combined)
}

func normalizeStringSlice(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func normalizePackageItem(item *PackageItem) {
	if item == nil {
		return
	}
	if item.Tags == nil {
		item.Tags = []string{}
	} else {
		item.Tags = normalizeTags(item.Tags)
	}
	if item.ABIs == nil {
		item.ABIs = []string{}
	}
	if item.NativeLibs == nil {
		item.NativeLibs = []string{}
	}
	if item.PackerHints == nil {
		item.PackerHints = []string{}
	}
	if item.ExtraMeta == nil {
		item.ExtraMeta = map[string]string{}
	}
	if _, ok := validPlatforms[item.Platform]; !ok {
		item.Platform = PlatformDesktop
	}
	if _, ok := validCategories[item.Category]; !ok {
		item.Category = CategoryOther
	}
	item.Source = normalizeSource(item.Source)
	item.SHA256 = strings.ToLower(strings.TrimSpace(item.SHA256))
}

func clonePackageItem(src *PackageItem) *PackageItem {
	if src == nil {
		return nil
	}
	cp := *src
	cp.Tags = append([]string{}, src.Tags...)
	if cp.Tags == nil {
		cp.Tags = []string{}
	}
	cp.ABIs = append([]string{}, src.ABIs...)
	if cp.ABIs == nil {
		cp.ABIs = []string{}
	}
	cp.NativeLibs = append([]string{}, src.NativeLibs...)
	if cp.NativeLibs == nil {
		cp.NativeLibs = []string{}
	}
	cp.PackerHints = append([]string{}, src.PackerHints...)
	if cp.PackerHints == nil {
		cp.PackerHints = []string{}
	}
	cp.ExtraMeta = make(map[string]string, len(src.ExtraMeta))
	for k, v := range src.ExtraMeta {
		cp.ExtraMeta[k] = v
	}
	return &cp
}

func sanitizeFilename(raw string) string {
	name := strings.TrimSpace(raw)
	// Strip both slash directions before Base to handle Windows-style headers on Unix.
	name = strings.ReplaceAll(name, "\\", "/")
	name = filepath.Base(name)
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." || name == "/" {
		return "package.bin"
	}

	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_':
			b.WriteRune(r)
		case unicode.IsSpace(r):
			b.WriteByte('_')
		default:
			b.WriteByte('_')
		}
	}
	clean := strings.TrimLeft(b.String(), ".")
	clean = strings.Trim(clean, "_")
	if clean == "" {
		return "package.bin"
	}

	const maxLen = 120
	if len(clean) > maxLen {
		ext := filepath.Ext(clean)
		if len(ext) > 16 {
			ext = ""
		}
		stem := strings.TrimSuffix(clean, ext)
		keep := maxLen - len(ext)
		if keep < 8 {
			keep = 8
		}
		if len(stem) > keep {
			stem = stem[:keep]
		}
		clean = stem + ext
	}
	return clean
}

func validateSerial(serial string) (string, error) {
	s := strings.TrimSpace(serial)
	if s == "" {
		return "", nil
	}
	if strings.HasPrefix(s, "-") {
		return "", fmt.Errorf("pkgvault: invalid device serial %q", serial)
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || r == ';' || r == '|' || r == '&' || r == '$' || r == '`' {
			return "", fmt.Errorf("pkgvault: invalid character in device serial %q", serial)
		}
	}
	return s, nil
}

func validateExpectedSHA256(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", nil
	}
	if !sha256HexRe.MatchString(s) {
		return "", errors.New("pkgvault: expected_sha256 must be a 64-character lowercase/uppercase hex digest")
	}
	return s, nil
}

func sortedUnique(in []string) []string {
	out := normalizeStringSlice(in)
	sort.Strings(out)
	return out
}
