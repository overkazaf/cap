// Package desktop provides pure-Go static analysis and developer onboarding
// utilities for desktop application targets: Windows PE32/PE32+ executables and
// DLLs, macOS .app bundles and Mach-O binaries, Electron app.asar archives,
// host reverse-engineering toolchain probing, local process enumeration, and
// macOS/Windows proxy and root CA configuration helpers.
package desktop

// PEAnalysisReport holds structured static metadata extracted from a Windows
// PE32 or PE32+ executable or dynamic-link library.
type PEAnalysisReport struct {
	FilePath      string          `json:"file_path"`
	FileName      string          `json:"file_name"`
	FileSize      int64           `json:"file_size"`
	Arch          string          `json:"arch"`
	Is64Bit       bool            `json:"is_64bit"`
	IsDLL         bool            `json:"is_dll"`
	Subsystem     string          `json:"subsystem"`
	Timestamp     string          `json:"timestamp"`
	EntryPoint    string          `json:"entry_point"`
	ImageBase     string          `json:"image_base"`
	Sections      []PESectionInfo `json:"sections"`
	Mitigations   PEMitigations   `json:"mitigations"`
	Imports       []PEImportDLL   `json:"imports"`
	Exports       []string        `json:"exports"`
	Packers       []string        `json:"packers"`
	StringsSample []string        `json:"strings_sample"`
	Endpoints     []string        `json:"endpoints"`
	APIPaths      []string        `json:"api_paths"`
	HeaderHints   []string        `json:"header_hints"`
	Warnings      []string        `json:"warnings"`
	AnalyzedAt    string          `json:"analyzed_at"`
}

// PESectionInfo describes one PE section including permissions and Shannon entropy.
type PESectionInfo struct {
	Name        string  `json:"name"`
	VirtualAddr string  `json:"virtual_addr"`
	VirtualSize uint32  `json:"virtual_size"`
	RawSize     uint32  `json:"raw_size"`
	Flags       string  `json:"flags"`
	Entropy     float64 `json:"entropy"`
	PackedHint  bool    `json:"packed_hint"`
}

// PEMitigations summarizes Windows binary security mitigations and runtime traits.
type PEMitigations struct {
	ASLR                bool `json:"aslr"`
	HighEntropyVA       bool `json:"high_entropy_va"`
	DEPNX               bool `json:"dep_nx"`
	CFG                 bool `json:"cfg"`
	NoSEH               bool `json:"no_seh"`
	AuthenticodePresent bool `json:"authenticode_present"`
	IsDotNet            bool `json:"is_dotnet"`
	HardeningScore      int  `json:"hardening_score"`
}

// PEImportDLL groups imported symbols by DLL name alongside capability tags.
type PEImportDLL struct {
	DLL       string   `json:"dll"`
	Category  string   `json:"category,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	Functions []string `json:"functions"`
}

// ASARFileEntry describes a single file entry inside an Electron .asar archive.
type ASARFileEntry struct {
	Path     string `json:"path"`
	Size     int64  `json:"size"`
	Offset   int64  `json:"offset"`
	Unpacked bool   `json:"unpacked"`
}

// ASARUnpackResult summarizes safely unpacking an Electron .asar archive to disk.
type ASARUnpackResult struct {
	OutDir          string   `json:"out_dir"`
	FileCount       int      `json:"file_count"`
	SkippedUnpacked int      `json:"skipped_unpacked,omitempty"`
	SampleFiles     []string `json:"sample_files"`
}

// MacAppReport summarizes static metadata from a macOS .app bundle or
// standalone thin/Universal Mach-O binary.
type MacAppReport struct {
	BundlePath              string           `json:"bundle_path"`
	Kind                    string           `json:"kind"`
	AppName                 string           `json:"app_name"`
	BundleID                string           `json:"bundle_id"`
	Version                 string           `json:"version"`
	ShortVersion            string           `json:"short_version"`
	MinMacOS                string           `json:"min_macos"`
	MainBinary              string           `json:"main_binary"`
	Architectures           []string         `json:"architectures"`
	IsUniversal             bool             `json:"is_universal"`
	IsElectron              bool             `json:"is_electron"`
	ASARPath                string           `json:"asar_path,omitempty"`
	Frameworks              []string         `json:"frameworks"`
	Dylibs                  []string         `json:"dylibs"`
	URLSchemes              []string         `json:"url_schemes"`
	ATSAllowsArbitraryLoads bool             `json:"ats_allows_arbitrary_loads"`
	ATSExceptionDomains     []string         `json:"ats_exception_domains"`
	Entitlements            map[string]any   `json:"entitlements,omitempty"`
	CodeSign                *MacCodeSignInfo `json:"code_sign,omitempty"`
	Mitigations             MacMitigations   `json:"mitigations"`
	Endpoints               []string         `json:"endpoints"`
	Warnings                []string         `json:"warnings"`
	AnalyzedAt              string           `json:"analyzed_at"`
}

// MacMitigations summarizes Mach-O binary hardening traits for macOS targets.
type MacMitigations struct {
	PIE             bool `json:"pie"`
	ARC             bool `json:"arc"`
	StackCanary     bool `json:"stack_canary"`
	RestrictSegment bool `json:"restrict_segment"`
	HardenedRuntime bool `json:"hardened_runtime"`
	HardeningScore  int  `json:"hardening_score"`
}

// MacCodeSignInfo stores code-signing and entitlement metadata collected from
// macOS codesign (darwin only; omitted or nil when unavailable).
type MacCodeSignInfo struct {
	Signed          bool           `json:"signed"`
	Authority       string         `json:"authority,omitempty"`
	Authorities     []string       `json:"authorities,omitempty"`
	TeamID          string         `json:"team_id,omitempty"`
	HardenedRuntime bool           `json:"hardened_runtime"`
	AdHoc           bool           `json:"adhoc"`
	Identifier      string         `json:"identifier,omitempty"`
	Flags           string         `json:"flags,omitempty"`
	Entitlements    map[string]any `json:"entitlements,omitempty"`
	RawSummary      string         `json:"raw_summary,omitempty"`
}

// DesktopToolInfo reports availability and version metadata for one host tool.
type DesktopToolInfo struct {
	Name        string `json:"name"`
	Category    string `json:"category"`
	Found       bool   `json:"found"`
	Path        string `json:"path,omitempty"`
	Version     string `json:"version,omitempty"`
	InstallHint string `json:"install_hint,omitempty"`
}

// DesktopToolchainStatus aggregates host developer and binary analysis tool probes.
type DesktopToolchainStatus struct {
	HostOS     string            `json:"host_os"`
	HostArch   string            `json:"host_arch"`
	Tools      []DesktopToolInfo `json:"tools"`
	ReadyCount int               `json:"ready_count"`
	TotalCount int               `json:"total_count"`
	CheckedAt  string            `json:"checked_at"`
}

// DesktopProcessInfo describes one running local host process.
type DesktopProcessInfo struct {
	PID  int    `json:"pid"`
	Name string `json:"name"`
	Path string `json:"path"`
	User string `json:"user,omitempty"`
	Arch string `json:"arch,omitempty"`
}

// DesktopProxyCommand describes one copyable proxy or CA onboarding command.
type DesktopProxyCommand struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Category    string `json:"category"`
	Description string `json:"description,omitempty"`
	Command     string `json:"command"`
	Shell       string `json:"shell"`
}

// MacNetworkServiceProxy reports the current web proxy state of one macOS network service.
type MacNetworkServiceProxy struct {
	Service      string `json:"service"`
	HTTPEnabled  bool   `json:"http_enabled"`
	HTTPServer   string `json:"http_server,omitempty"`
	HTTPPort     int    `json:"http_port,omitempty"`
	HTTPSEnabled bool   `json:"https_enabled"`
	HTTPSServer  string `json:"https_server,omitempty"`
	HTTPSPort    int    `json:"https_port,omitempty"`
}

// DesktopProxySetupInfo provides host proxy status, CA trust status, and
// copyable developer proxy/CA onboarding commands for macOS, Windows, or Linux.
type DesktopProxySetupInfo struct {
	Platform           string                   `json:"platform"`
	ProxyAddr          string                   `json:"proxy_addr"`
	CACertPath         string                   `json:"ca_cert_path"`
	CATrusted          bool                     `json:"ca_trusted"`
	CADetail           string                   `json:"ca_detail,omitempty"`
	SystemProxyEnabled bool                     `json:"system_proxy_enabled"`
	SystemProxyService string                   `json:"system_proxy_service,omitempty"`
	ActiveServices     []MacNetworkServiceProxy `json:"active_services"`
	Commands           []DesktopProxyCommand    `json:"commands"`
	Notes              []string                 `json:"notes"`
	CheckedAt          string                   `json:"checked_at"`
}
