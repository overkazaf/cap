package notes

// Case status constants.
const (
	CaseStatusActive   = "active"
	CaseStatusArchived = "archived"
)

// Artifact kind constants.
const (
	ArtifactKindAddress = "address"
	ArtifactKindSymbol  = "symbol"
	ArtifactKindAPI     = "api"
	ArtifactKindKey     = "key"
	ArtifactKindSecret  = "secret"
	ArtifactKindHook    = "hook"
	ArtifactKindIoC     = "ioc"
)

// Note category constants.
const (
	NoteCategoryObservation = "observation"
	NoteCategoryHypothesis  = "hypothesis"
	NoteCategoryFinding     = "finding"
	NoteCategorySnippet     = "snippet"
	NoteCategoryTodo        = "todo"
)

// Canonical APK RE guided step IDs.
const (
	StepIDDefense = "step-1-defense"
	StepIDStatic  = "step-2-static"
	StepIDTrace   = "step-3-trace"
	StepIDDynamic = "step-4-dynamic"
	StepIDEmulate = "step-5-emulate"
	StepIDDeliver = "step-6-deliver"
)

// Case represents a complete reverse-engineering investigation case, including
// target metadata, unified local workspace scoping, the 6-step guided APK
// workflow, key artifacts, and notes.
type Case struct {
	ID              string      `json:"id"`
	Name            string      `json:"name"`
	Description     string      `json:"description,omitempty"`
	TargetAPK       string      `json:"target_apk,omitempty"`
	PackageName     string      `json:"package_name,omitempty"`
	TargetSO        string      `json:"target_so,omitempty"`
	TargetDomain    string      `json:"target_domain,omitempty"`
	APKSHA256       string      `json:"apk_sha256,omitempty"`
	APKSizeBytes    int64       `json:"apk_size_bytes,omitempty"`
	NativeLibs      []string    `json:"native_libs,omitempty"`
	WorkspaceDir    string      `json:"workspace_dir,omitempty"`
	ScopedDomains   []string    `json:"scoped_domains,omitempty"`
	GatewayRouteIDs []string    `json:"gateway_route_ids,omitempty"`
	Status          string      `json:"status"`
	Steps           []CaseStep  `json:"steps"`
	Artifacts       []Artifact  `json:"artifacts"`
	Notes           []NoteEntry `json:"notes"`
	CreatedAt       string      `json:"created_at"`
	UpdatedAt       string      `json:"updated_at"`
}

// CaseStep represents one step in the guided APK reverse-engineering checklist.
type CaseStep struct {
	ID           string `json:"id"`
	Order        int    `json:"order"`
	TargetPage   string `json:"target_page"`
	TargetSubTab string `json:"target_sub_tab,omitempty"`
	TitleEN      string `json:"title_en"`
	TitleZH      string `json:"title_zh"`
	HintEN       string `json:"hint_en"`
	HintZH       string `json:"hint_zh"`
	Done         bool   `json:"done"`
	CompletedAt  string `json:"completed_at,omitempty"`
}

// Artifact represents a structured key finding (offset, symbol, API, key,
// secret, Frida hook, or indicator of compromise).
type Artifact struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Label     string `json:"label"`
	Value     string `json:"value"`
	Module    string `json:"module,omitempty"`
	Note      string `json:"note,omitempty"`
	Pinned    bool   `json:"pinned"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

// NoteEntry represents a Markdown investigation journal entry.
type NoteEntry struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Category  string   `json:"category"`
	Module    string   `json:"module,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	Content   string   `json:"content"`
	Pinned    bool     `json:"pinned"`
	CreatedAt string   `json:"created_at"`
	UpdatedAt string   `json:"updated_at"`
}

// CaseSummary provides lightweight case list metadata for the sidebar rail.
type CaseSummary struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	PackageName   string `json:"package_name,omitempty"`
	TargetAPK     string `json:"target_apk,omitempty"`
	TargetDomain  string `json:"target_domain,omitempty"`
	WorkspaceDir  string `json:"workspace_dir,omitempty"`
	Status        string `json:"status"`
	StepsDone     int    `json:"steps_done"`
	StepsTotal    int    `json:"steps_total"`
	NoteCount     int    `json:"note_count"`
	ArtifactCount int    `json:"artifact_count"`
	IsActive      bool   `json:"is_active"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
}

// UpsertCaseRequest creates a new case (when ID is empty) or updates an existing case.
type UpsertCaseRequest struct {
	ID            string   `json:"id,omitempty"`
	Name          string   `json:"name"`
	Description   string   `json:"description,omitempty"`
	TargetAPK     string   `json:"target_apk,omitempty"`
	PackageName   string   `json:"package_name,omitempty"`
	TargetSO      string   `json:"target_so,omitempty"`
	TargetDomain  string   `json:"target_domain,omitempty"`
	APKSHA256     string   `json:"apk_sha256,omitempty"`
	APKSizeBytes  int64    `json:"apk_size_bytes,omitempty"`
	NativeLibs    []string `json:"native_libs,omitempty"`
	WorkspaceDir  string   `json:"workspace_dir,omitempty"`
	ScopedDomains []string `json:"scoped_domains,omitempty"`
	Status        string   `json:"status,omitempty"`
}

// UpsertNoteRequest creates or updates a NoteEntry inside a case.
type UpsertNoteRequest struct {
	ID       string   `json:"id,omitempty"`
	Title    string   `json:"title"`
	Category string   `json:"category,omitempty"`
	Module   string   `json:"module,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Content  string   `json:"content"`
	Pinned   bool     `json:"pinned"`
}

// UpsertArtifactRequest creates or updates an Artifact inside a case.
type UpsertArtifactRequest struct {
	ID     string `json:"id,omitempty"`
	Kind   string `json:"kind,omitempty"`
	Label  string `json:"label"`
	Value  string `json:"value"`
	Module string `json:"module,omitempty"`
	Note   string `json:"note,omitempty"`
	Pinned bool   `json:"pinned"`
}

// SearchResult holds matching notes and artifacts for a case search query.
type SearchResult struct {
	CaseID    string      `json:"case_id"`
	Notes     []NoteEntry `json:"notes"`
	Artifacts []Artifact  `json:"artifacts"`
}

// APKQuickInfo contains fast, pure-Go inspection results for an APK archive.
type APKQuickInfo struct {
	APKPath     string   `json:"apk_path"`
	FileName    string   `json:"file_name"`
	FileSize    int64    `json:"file_size"`
	SHA256      string   `json:"sha256"`
	PackageName string   `json:"package_name,omitempty"`
	ABIs        []string `json:"abis"`
	NativeLibs  []string `json:"native_libs"`
	DEXCount    int      `json:"dex_count"`
	EntryCount  int      `json:"entry_count"`
	HasManifest bool     `json:"has_manifest"`
	SuggestedSO string   `json:"suggested_so,omitempty"`
}

// ExportOptions controls Markdown report generation behavior.
type ExportOptions struct {
	RedactSecrets bool `json:"redact_secrets"`
}

// DefaultAPKSteps returns a fresh slice of the 6 canonical APK RE guided steps.
func DefaultAPKSteps() []CaseStep {
	return []CaseStep{
		{
			ID:           StepIDDefense,
			Order:        1,
			TargetPage:   "re-defense",
			TargetSubTab: "deobf",
			TitleEN:      "Defense, Packer & Pinning Triage",
			TitleZH:      "防护、加壳与证书体检",
			HintEN:       "Start here when you only have an APK: detect packers/VMP, anti-debug/root checks, and TLS pinning libraries before investing time in decompilation.",
			HintZH:       "只有 APK 时先做这步：检测加壳/VMP、反调试/Root 检测及证书绑定方案，避免后续逆向踩坑。",
		},
		{
			ID:           StepIDStatic,
			Order:        2,
			TargetPage:   "re-static",
			TargetSubTab: "native",
			TitleEN:      "Static APK, DEX & Native JNI Mapping",
			TitleZH:      "静态源码与 Native JNI 定位",
			HintEN:       "Inspect AndroidManifest, decompiled Java/Kotlin classes, exported JNI_OnLoad / Java_* symbols, and hardcoded endpoints in target .so binaries.",
			HintZH:       "分析 Manifest、反编译 Java/Kotlin 源码，提取目标 .so 的 JNI_OnLoad / Java_* 导出符号、关键偏移与硬编码域名。",
		},
		{
			ID:           StepIDTrace,
			Order:        3,
			TargetPage:   "trace",
			TargetSubTab: "",
			TitleEN:      "Deep Call-Chain & Protocol Tracing",
			TitleZH:      "深度调用链与协议追踪",
			HintEN:       "Correlate captured HTTP/gRPC flows with sign headers, nonces, and Java-to-Native call stacks to pinpoint the exact signing entry point.",
			HintZH:       "将抓包流量中的签名头、Nonce 与 Java→Native 调用栈关联，精准锁定签名与加密入口。",
		},
		{
			ID:           StepIDDynamic,
			Order:        4,
			TargetPage:   "frida",
			TargetSubTab: "",
			TitleEN:      "Dynamic Bypass & Runtime Hooking",
			TitleZH:      "动态对抗与运行时 Hook",
			HintEN:       "Bypass SSL pinning and anti-Frida checks, hook target Java methods or native offsets, and capture plaintext inputs, keys, and return values.",
			HintZH:       "绕过证书绑定与反调试，注入 Frida 脚本 Hook 目标函数或偏移地址，采集明文入参、密钥与返回值。",
		},
		{
			ID:           StepIDEmulate,
			Order:        5,
			TargetPage:   "re-emulate",
			TargetSubTab: "emulate",
			TitleEN:      "Black-Box Emulation & Algorithm Recovery",
			TitleZH:      "原生仿真与算法还原",
			HintEN:       "Reproduce the target .so signature or crypto routine offline via Unidbg/Qiling emulation or CryptoLab analysis, and verify outputs against real traffic.",
			HintZH:       "通过 Unidbg/Qiling 离线仿真目标 .so 签名或加解密函数，或借助 CryptoLab 还原算法并与真实抓包交叉验证。",
		},
		{
			ID:           StepIDDeliver,
			Order:        6,
			TargetPage:   "gateway",
			TargetSubTab: "",
			TitleEN:      "Service Gateway Packaging & Report Export",
			TitleZH:      "服务化交付与逆向报告归档",
			HintEN:       "Wrap the verified algorithm into a reusable local gateway endpoint, review pinned artifacts, and export a redacted Markdown investigation report.",
			HintZH:       "将验证通过的算法封装为可复用的本地服务接口，复核关键证据板，并导出脱敏后的 Markdown 逆向报告。",
		},
	}
}
