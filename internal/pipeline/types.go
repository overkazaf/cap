// Package pipeline implements cap's 5-Stage Reverse-Engineering &
// Service-Reconstruction Pipeline Orchestration Engine:
//
//  1. Recon & APK Auto-Intake (inspect_apk -> tls_scan -> deobf_scan -> jadx_jni -> r2_analyze -> record_case)
//  2. Traffic & Protocol (optional/skipped in pure-APK entry mode)
//  3. Source & Dynamic RE
//  4. Emulation, Algorithm Recovery & Signature Parity Verification
//  5. Service Gateway Signer Promotion & Route Delivery
//
// All orchestration and persistence runs in pure Go with zero external
// dependencies beyond the Go standard library and cap's internal packages.
package pipeline

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/overkazaf/cap/internal/notes"
)

const (
	// Pipeline entry modes.
	EntryModeAPKOnly    = "apk-only"
	EntryModeLiveDevice = "live-device"

	// Auto-intake progress step identifiers.
	StepInspectAPK = "inspect_apk"
	StepTLSScan    = "tls_scan"
	StepDeobfScan  = "deobf_scan"
	StepJADXJNI    = "jadx_jni"
	StepR2Analyze  = "r2_analyze"
	StepRecordCase = "record_case"

	// Progress event statuses.
	ProgressRunning = "running"
	ProgressDone    = "done"
	ProgressSkipped = "skipped"
	ProgressError   = "error"

	// Canonical 5-stage pipeline IDs.
	StageIDIntake  = "stage-1-intake"
	StageIDTraffic = "stage-2-traffic"
	StageIDReverse = "stage-3-reverse"
	StageIDEmulate = "stage-4-emulate"
	StageIDGateway = "stage-5-gateway"

	// Canonical frontend target pages for each stage.
	PageStageIntake  = "stage-intake"
	PageStageTraffic = "stage-traffic"
	PageStageReverse = "stage-reverse"
	PageStageEmulate = "stage-emulate"
	PageStageGateway = "stage-gateway"

	// Stage lifecycle statuses.
	StageStatusPending = "pending"
	StageStatusReady   = "ready"
	StageStatusActive  = "active"
	StageStatusDone    = "done"
	StageStatusSkipped = "skipped"

	// Recommendation severities.
	SeverityHigh   = "high"
	SeverityMedium = "medium"
	SeverityInfo   = "info"

	// Signature parity match modes.
	MatchModeExact           = "exact"
	MatchModeCaseInsensitive = "case_insensitive"
	MatchModeMismatch        = "mismatch"

	// Allowed promotion signer engines.
	EnginePython = "python"
	EngineNode   = "node"
	EngineShell  = "shell"
	EngineUnidbg = "unidbg"
	EngineQiling = "qiling"
	EngineHTTP   = "http"
)

// PipelineRunRequest configures an automated 6-step APK intake run.
type PipelineRunRequest struct {
	CaseID             string `json:"case_id,omitempty"`
	CaseName           string `json:"case_name,omitempty"`
	APKPath            string `json:"apk_path"`
	TargetSO           string `json:"target_so,omitempty"`
	EntryMode          string `json:"entry_mode,omitempty"`
	SkipJADX           bool   `json:"skip_jadx,omitempty"`
	SkipR2             bool   `json:"skip_r2,omitempty"`
	AutoRecordFindings *bool  `json:"auto_record_findings,omitempty"`
}

func (r PipelineRunRequest) shouldAutoRecord() bool {
	return r.AutoRecordFindings == nil || *r.AutoRecordFindings
}

// StageProgressEvent describes a live progress update during APK auto-intake.
type StageProgressEvent struct {
	RunID     string `json:"run_id"`
	CaseID    string `json:"case_id,omitempty"`
	Step      string `json:"step"`
	Status    string `json:"status"`
	Message   string `json:"message,omitempty"`
	ElapsedMs int64  `json:"elapsed_ms"`
	Percent   int    `json:"percent"`
}

// TLSScanSummary summarizes APK certificate, pinning, and mTLS findings.
type TLSScanSummary struct {
	EntriesScanned int      `json:"entries_scanned"`
	CertCount      int      `json:"cert_count"`
	PinCount       int      `json:"pin_count"`
	HasPinning     bool     `json:"has_pinning"`
	HasMTLS        bool     `json:"has_mtls"`
	CertNames      []string `json:"cert_names"`
}

// DeobfScanSummary summarizes packer, obfuscation, anti-debug, and VMP triage.
type DeobfScanSummary struct {
	RiskScore        int      `json:"risk_score"`
	HardeningLevel   string   `json:"hardening_level"`
	Packers          []string `json:"packers"`
	ObfuscationCount int      `json:"obfuscation_count"`
	AntiDebugCount   int      `json:"anti_debug_count"`
	VMPCount         int      `json:"vmp_count"`
	SOCount          int      `json:"so_count"`
	Summary          string   `json:"summary,omitempty"`
}

// JNIBindingLite is a compact Java-to-Native JNI binding summary.
type JNIBindingLite struct {
	JavaClass     string `json:"java_class"`
	JavaMethod    string `json:"java_method"`
	JavaSignature string `json:"java_signature"`
	NativeSymbol  string `json:"native_symbol,omitempty"`
	NativeAddr    string `json:"native_addr,omitempty"`
	SOName        string `json:"so_name,omitempty"`
	BindingKind   string `json:"binding_kind"`
}

// JADXJNISummary summarizes JADX/DEX decompilation and Java<->JNI cross-linking.
type JADXJNISummary struct {
	ClassCount         int              `json:"class_count"`
	NativeClassCount   int              `json:"native_class_count"`
	Mode               string           `json:"mode"`
	TotalNativeMethods int              `json:"total_native_methods"`
	StaticCount        int              `json:"static_count"`
	DynamicCount       int              `json:"dynamic_count"`
	TopBindings        []JNIBindingLite `json:"top_bindings"`
}

// R2BinarySummary summarizes radare2 or pure-Go ELF binary analysis.
type R2BinarySummary struct {
	BinaryName    string   `json:"binary_name"`
	Arch          string   `json:"arch"`
	FunctionCount int      `json:"function_count"`
	ExportCount   int      `json:"export_count"`
	ImportCount   int      `json:"import_count"`
	TopExports    []string `json:"top_exports"`
}

// Recommendation is an actionable, bilingual next-step hint pointing to a
// specific pipeline stage and sub-tab.
type Recommendation struct {
	ID           string `json:"id"`
	Severity     string `json:"severity"`
	TitleEN      string `json:"title_en"`
	TitleZH      string `json:"title_zh"`
	DetailEN     string `json:"detail_en"`
	DetailZH     string `json:"detail_zh"`
	ActionStage  string `json:"action_stage"`
	ActionSubTab string `json:"action_sub_tab,omitempty"`
}

// IntakeRunResult captures the full output of one RunAPKIntake execution.
type IntakeRunResult struct {
	RunID           string               `json:"run_id"`
	CaseID          string               `json:"case_id"`
	CaseName        string               `json:"case_name"`
	APKInfo         *notes.APKQuickInfo  `json:"apk_info,omitempty"`
	ExtractedSOPath string               `json:"extracted_so_path,omitempty"`
	TLSSummary      *TLSScanSummary      `json:"tls_summary,omitempty"`
	DeobfSummary    *DeobfScanSummary    `json:"deobf_summary,omitempty"`
	JADXJNISummary  *JADXJNISummary      `json:"jadx_jni_summary,omitempty"`
	R2Summary       *R2BinarySummary     `json:"r2_summary,omitempty"`
	ArtifactsAdded  int                  `json:"artifacts_added"`
	NotesAdded      int                  `json:"notes_added"`
	Recommendations []Recommendation     `json:"recommendations"`
	Stages          []StageProgressEvent `json:"stages"`
	ElapsedMs       int64                `json:"elapsed_ms"`
	CompletedAt     string               `json:"completed_at"`
	Error           string               `json:"error,omitempty"`
}

// PipelineStageStatus describes one node in the 5-stage visual pipeline DAG.
type PipelineStageStatus struct {
	ID            string `json:"id"`
	Order         int    `json:"order"`
	TargetPage    string `json:"target_page"`
	TargetSubTab  string `json:"target_sub_tab,omitempty"`
	Status        string `json:"status"`
	TitleEN       string `json:"title_en"`
	TitleZH       string `json:"title_zh"`
	SummaryEN     string `json:"summary_en"`
	SummaryZH     string `json:"summary_zh"`
	NextActionEN  string `json:"next_action_en"`
	NextActionZH  string `json:"next_action_zh"`
	ArtifactCount int    `json:"artifact_count"`
	NoteCount     int    `json:"note_count"`
}

// PipelineSnapshot is the complete live dashboard state for a Case.
type PipelineSnapshot struct {
	CaseID            string                `json:"case_id"`
	CaseName          string                `json:"case_name"`
	EntryMode         string                `json:"entry_mode"`
	TargetAPK         string                `json:"target_apk,omitempty"`
	PackageName       string                `json:"package_name,omitempty"`
	TargetSO          string                `json:"target_so,omitempty"`
	TargetDomain      string                `json:"target_domain,omitempty"`
	Stages            []PipelineStageStatus `json:"stages"`
	Recommendations   []Recommendation      `json:"recommendations"`
	LastIntake        *IntakeRunResult      `json:"last_intake,omitempty"`
	LastParity        *ParityVerifyResult   `json:"last_parity,omitempty"`
	PromotedSignerID  string                `json:"promoted_signer_id,omitempty"`
	PromotedRouteID   string                `json:"promoted_route_id,omitempty"`
	PromotedRouteSlug string                `json:"promoted_route_slug,omitempty"`
	UpdatedAt         string                `json:"updated_at"`
}

// ParityVerifyRequest configures signature parity verification against either
// a candidate string or a registered gateway signer.
type ParityVerifyRequest struct {
	CaseID          string         `json:"case_id,omitempty"`
	FlowID          string         `json:"flow_id,omitempty"`
	ExpectedField   string         `json:"expected_field,omitempty"`
	ExpectedValue   string         `json:"expected_value"`
	CandidateValue  string         `json:"candidate_value,omitempty"`
	SignerID        string         `json:"signer_id,omitempty"`
	TestPayload     map[string]any `json:"test_payload,omitempty"`
	CaseInsensitive bool           `json:"case_insensitive,omitempty"`
}

// ParityVerifyResult reports the outcome of VerifyParity.
type ParityVerifyResult struct {
	Matched       bool   `json:"matched"`
	ExpectedField string `json:"expected_field,omitempty"`
	ExpectedValue string `json:"expected_value"`
	ActualValue   string `json:"actual_value"`
	MatchMode     string `json:"match_mode"`
	DiffSummary   string `json:"diff_summary"`
	LatencyMs     int64  `json:"latency_ms"`
	VerifiedAt    string `json:"verified_at"`
	Error         string `json:"error,omitempty"`
}

// PromoteSignerRequest configures promoting a verified script, command, or HTTP
// signer into the Open API Gateway and optionally binding a captured flow.
type PromoteSignerRequest struct {
	CaseID        string `json:"case_id,omitempty"`
	SignerName    string `json:"signer_name"`
	Engine        string `json:"engine"`
	ScriptCode    string `json:"script_code,omitempty"`
	Command       string `json:"command,omitempty"`
	EndpointURL   string `json:"endpoint_url,omitempty"`
	TimeoutSec    int    `json:"timeout_sec,omitempty"`
	PoolSize      int    `json:"pool_size,omitempty"`
	BindFlowID    string `json:"bind_flow_id,omitempty"`
	RouteSlug     string `json:"route_slug,omitempty"`
	RouteName     string `json:"route_name,omitempty"`
	TargetHeader  string `json:"target_header,omitempty"`
	RequireProxy  bool   `json:"require_proxy,omitempty"`
	RequireDevice bool   `json:"require_device,omitempty"`
}

// PromoteSignerResult reports the registered gateway signer and optional route.
type PromoteSignerResult struct {
	SignerID     string `json:"signer_id"`
	SignerName   string `json:"signer_name"`
	ScriptPath   string `json:"script_path,omitempty"`
	RouteID      string `json:"route_id,omitempty"`
	RouteSlug    string `json:"route_slug,omitempty"`
	EndpointPath string `json:"endpoint_path,omitempty"`
	Bound        bool   `json:"bound"`
	Message      string `json:"message"`
}

// HealthStatus summarizes runtime readiness of the pipeline orchestrator.
type HealthStatus struct {
	Ready           bool   `json:"ready"`
	BaseDir         string `json:"base_dir"`
	NotesReady      bool   `json:"notes_ready"`
	GatewayReady    bool   `json:"gateway_ready"`
	REToolsReady    bool   `json:"retools_ready"`
	FlowLookupReady bool   `json:"flow_lookup_ready"`
	IntakeRunning   bool   `json:"intake_running"`
	TrackedCases    int    `json:"tracked_cases"`
	UpdatedAt       string `json:"updated_at"`
}

func nowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339)
}

func randomHex(nBytes int) string {
	if nBytes <= 0 {
		nBytes = 6
	}
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%012x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
