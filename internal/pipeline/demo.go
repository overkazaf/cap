package pipeline

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/overkazaf/cap/internal/notes"
)

const (
	// Canonical metadata for CAP's built-in 1-click sandbox demo case (SignLab).
	DemoPackageName  = "com.cap.demo.signlab"
	DemoCaseName     = "CAP Sandbox Demo — SignLab"
	DemoTargetSO     = "libsignlab.so"
	DemoTargetDomain = "api.signlab.demo.local"

	demoTargetAPK       = "sandbox://cap-demo-signlab.apk"
	demoNativeLibPath   = "lib/arm64-v8a/libsignlab.so"
	demoAPKSHA256       = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	demoAPKSizeBytes    = int64(2486272)
	demoCanonicalInput  = "amount=100&sku=cap-demo|1700000000|signlab-demo-v1"
	demoSampleFieldName = "X-Cap-Demo-Sig"
)

// DemoSeedRequest configures seeding or resetting CAP's built-in sandbox training case.
type DemoSeedRequest struct {
	Reset     bool   `json:"reset,omitempty"`
	EntryMode string `json:"entry_mode,omitempty"`
}

// DemoSeedResult returns the seeded sandbox Case, live 5-stage PipelineSnapshot,
// and a runnable deterministic Python 3 signer paired with its exact expected SHA-256 digest.
type DemoSeedResult struct {
	Case              *notes.Case       `json:"case"`
	Snapshot          *PipelineSnapshot `json:"snapshot"`
	Created           bool              `json:"created"`
	SampleSignerCode  string            `json:"sample_signer_code"`
	SampleExpectedSig string            `json:"sample_expected_sig"`
	SampleFieldName   string            `json:"sample_field_name"`
}

func demoSampleSignerCode() string {
	return `#!/usr/bin/env python3
"""CAP Sandbox Demo Signer (SignLab — SHA-256).

Reads Gateway SignerInput JSON from stdin and writes SignerOutput JSON to stdout.
Canonical string format:
    amount=<amount>&sku=<sku>|<timestamp>|signlab-demo-v1
Default canonical vector:
    amount=100&sku=cap-demo|1700000000|signlab-demo-v1
"""
import hashlib
import json
import sys


def main() -> None:
    raw = sys.stdin.read().strip()
    data = json.loads(raw) if raw else {}
    query = data.get("query") or {}
    inp = data.get("input") or {}

    amount = str(query.get("amount") or inp.get("amount") or "100")
    sku = str(query.get("sku") or inp.get("sku") or "cap-demo")
    ts = str(query.get("ts") or inp.get("ts") or "1700000000")
    salt = "signlab-demo-v1"

    canonical = f"amount={amount}&sku={sku}|{ts}|{salt}"
    sig = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    print(json.dumps({
        "sign": sig,
        "headers": {
            "X-Cap-Demo-Sig": sig,
        },
    }))


if __name__ == "__main__":
    main()
`
}

func demoExpectedSignature() string {
	sum := sha256.Sum256([]byte(demoCanonicalInput))
	return hex.EncodeToString(sum[:])
}

func demoRecommendations() []Recommendation {
	return []Recommendation{
		{
			ID:           "rec-demo-stage4-parity",
			Severity:     SeverityHigh,
			TitleEN:      "Verify Signature Parity in Stage 04",
			TitleZH:      "在阶段 04 执行签名一致性校验",
			DetailEN:     "Open Stage 04 (Emulation & Algorithm), test the SignLab SHA-256 signer against SampleExpectedSig for X-Cap-Demo-Sig, and verify exact byte-for-byte parity.",
			DetailZH:     "前往阶段 04（仿真与算法），使用 SignLab SHA-256 签名器与 X-Cap-Demo-Sig 期望摘要进行比对，确认字节级完全一致。",
			ActionStage:  PageStageEmulate,
			ActionSubTab: "re-emulate",
		},
		{
			ID:           "rec-demo-stage3-static-frida",
			Severity:     SeverityMedium,
			TitleEN:      "Inspect Stage 03 JNI Export & Frida Hook",
			TitleZH:      "查看阶段 03 JNI 导出符号与 Frida Hook",
			DetailEN:     "Review Java_com_cap_demo_SignLab_signRequest (0x00014a80 in libsignlab.so) and the pinned Frida Interceptor snippet in Stage 03.",
			DetailZH:     "在阶段 03 查看 libsignlab.so 中的 Java_com_cap_demo_SignLab_signRequest（0x00014a80）及已沉淀的 Frida Hook 模板。",
			ActionStage:  PageStageReverse,
			ActionSubTab: "re-static",
		},
		{
			ID:           "rec-demo-stage5-promote",
			Severity:     SeverityInfo,
			TitleEN:      "Promote Verified Signer to Stage 05 Gateway",
			TitleZH:      "将校验通过的演练签名器晋升到阶段 05 网关",
			DetailEN:     "After Stage 04 parity passes, promote the Python 3 SignLab signer to Open API Gateway to complete the full 5-stage workflow.",
			DetailZH:     "通过阶段 04 签名一致性校验后，前往阶段 05 将 Python 3 SignLab 签名器晋升至 Open API 网关，完成五阶段闭环。",
			ActionStage:  PageStageGateway,
			ActionSubTab: "routes",
		},
	}
}

func buildDemoLastIntake(caseID, now string, recs []Recommendation) *IntakeRunResult {
	runID := "intake-demo-" + randomHex(4)
	recsCopy := append([]Recommendation(nil), recs...)
	return &IntakeRunResult{
		RunID:    runID,
		CaseID:   caseID,
		CaseName: DemoCaseName,
		APKInfo: &notes.APKQuickInfo{
			APKPath:     demoTargetAPK,
			FileName:    "cap-demo-signlab.apk",
			FileSize:    demoAPKSizeBytes,
			SHA256:      demoAPKSHA256,
			PackageName: DemoPackageName,
			ABIs:        []string{"arm64-v8a"},
			NativeLibs:  []string{demoNativeLibPath},
			DEXCount:    2,
			EntryCount:  148,
			HasManifest: true,
			SuggestedSO: DemoTargetSO,
		},
		ExtractedSOPath: DemoTargetSO,
		TLSSummary: &TLSScanSummary{
			EntriesScanned: 148,
			CertCount:      1,
			PinCount:       1,
			HasPinning:     true,
			HasMTLS:        false,
			CertNames:      []string{"CN=signlab-demo-ca.local"},
		},
		DeobfSummary: &DeobfScanSummary{
			RiskScore:        30,
			HardeningLevel:   "low",
			Packers:          []string{},
			ObfuscationCount: 1,
			AntiDebugCount:   1,
			VMPCount:         0,
			SOCount:          1,
			Summary:          "Hardening: LOW (risk 30/100) — OkHttp3 CertificatePinner + lightweight string obfuscation (sandbox demo).",
		},
		JADXJNISummary: &JADXJNISummary{
			ClassCount:         42,
			NativeClassCount:   1,
			Mode:               "sandbox-demo",
			TotalNativeMethods: 1,
			StaticCount:        1,
			DynamicCount:       0,
			TopBindings: []JNIBindingLite{
				{
					JavaClass:     "com.cap.demo.SignLab",
					JavaMethod:    "signRequest",
					JavaSignature: "(Ljava/lang/String;J)Ljava/lang/String;",
					NativeSymbol:  "Java_com_cap_demo_SignLab_signRequest",
					NativeAddr:    "0x00014a80",
					SOName:        DemoTargetSO,
					BindingKind:   "static_export",
				},
			},
		},
		R2Summary: &R2BinarySummary{
			BinaryName:    DemoTargetSO,
			Arch:          "aarch64",
			FunctionCount: 18,
			ExportCount:   4,
			ImportCount:   12,
			TopExports: []string{
				"JNI_OnLoad",
				"Java_com_cap_demo_SignLab_signRequest",
				"signlab_build_canonical",
				"signlab_sha256_hex",
			},
		},
		ArtifactsAdded:  6,
		NotesAdded:      2,
		Recommendations: recsCopy,
		Stages: []StageProgressEvent{
			{RunID: runID, CaseID: caseID, Step: StepInspectAPK, Status: ProgressDone, Message: "Sandbox APK manifest & native libs indexed", ElapsedMs: 12, Percent: 15},
			{RunID: runID, CaseID: caseID, Step: StepTLSScan, Status: ProgressDone, Message: "Detected OkHttp3 CertificatePinner for api.signlab.demo.local", ElapsedMs: 18, Percent: 30},
			{RunID: runID, CaseID: caseID, Step: StepDeobfScan, Status: ProgressDone, Message: "Hardening LOW (risk 30/100), no packer/VMP detected", ElapsedMs: 22, Percent: 50},
			{RunID: runID, CaseID: caseID, Step: StepJADXJNI, Status: ProgressDone, Message: "Mapped 1 static JNI binding: SignLab.signRequest", ElapsedMs: 26, Percent: 70},
			{RunID: runID, CaseID: caseID, Step: StepR2Analyze, Status: ProgressDone, Message: "Indexed 4 ARM64 exports in libsignlab.so (entry 0x00014a80)", ElapsedMs: 28, Percent: 85},
			{RunID: runID, CaseID: caseID, Step: StepRecordCase, Status: ProgressDone, Message: "Pinned 6 artifacts and 2 walkthrough notes", ElapsedMs: 14, Percent: 100},
		},
		ElapsedMs:   120,
		CompletedAt: now,
	}
}

// SeedDemoCase creates (or activates/resets) CAP's built-in 1-Click Sandbox Demo
// case ("CAP Sandbox Demo — SignLab") so newcomers can experience the complete
// 5-stage pipeline with zero external APK or device dependencies.
func (m *Manager) SeedDemoCase(req DemoSeedRequest) (*DemoSeedResult, error) {
	notesMgr, _, _, _ := m.getDeps()
	if notesMgr == nil {
		return nil, errors.New("pipeline: notes manager is not configured")
	}

	entryMode := EntryModeAPKOnly
	hasExplicitEntryMode := strings.TrimSpace(req.EntryMode) != ""
	if hasExplicitEntryMode {
		norm, ok := normalizeEntryMode(req.EntryMode)
		if !ok {
			return nil, fmt.Errorf("pipeline: invalid entry_mode %q (expected %q or %q)", req.EntryMode, EntryModeAPKOnly, EntryModeLiveDevice)
		}
		entryMode = norm
	}

	sampleCode := demoSampleSignerCode()
	sampleSig := demoExpectedSignature()

	// Check for existing sandbox demo case(s) by PackageName.
	var existingMatches []notes.CaseSummary
	for _, cs := range notesMgr.ListCases() {
		if strings.EqualFold(strings.TrimSpace(cs.PackageName), DemoPackageName) {
			existingMatches = append(existingMatches, cs)
		}
	}

	if len(existingMatches) > 0 && !req.Reset {
		existing := existingMatches[0]
		if err := notesMgr.SetActiveCase(existing.ID); err != nil {
			return nil, fmt.Errorf("pipeline: activate demo case: %w", err)
		}
		if hasExplicitEntryMode {
			if _, err := m.SetEntryMode(existing.ID, entryMode); err != nil {
				return nil, err
			}
		}
		c, err := notesMgr.GetCase(existing.ID)
		if err != nil {
			return nil, fmt.Errorf("pipeline: load demo case: %w", err)
		}
		snap, err := m.GetSnapshot(existing.ID)
		if err != nil {
			return nil, fmt.Errorf("pipeline: snapshot demo case: %w", err)
		}
		return &DemoSeedResult{
			Case:              c,
			Snapshot:          snap,
			Created:           false,
			SampleSignerCode:  sampleCode,
			SampleExpectedSig: sampleSig,
			SampleFieldName:   demoSampleFieldName,
		}, nil
	}

	if len(existingMatches) > 0 && req.Reset {
		for _, old := range existingMatches {
			if err := notesMgr.DeleteCase(old.ID); err != nil {
				return nil, fmt.Errorf("pipeline: delete old demo case %q: %w", old.ID, err)
			}
		}
		m.mu.Lock()
		for _, old := range existingMatches {
			delete(m.cases, old.ID)
		}
		if err := m.persistStateLocked(); err != nil {
			m.mu.Unlock()
			return nil, err
		}
		m.mu.Unlock()
	}

	// Create fresh sandbox demo case with fictional, redacted metadata.
	createdCase, err := notesMgr.UpsertCase(notes.UpsertCaseRequest{
		Name: DemoCaseName,
		Description: "Built-in sandbox training case (SignLab) for learning CAP's 5-stage APK reverse-engineering and service-reconstruction pipeline with zero external APK or device dependencies. All package names, domains, offsets, and salts are fictional and redacted.\n\n" +
			"内置沙盒演练案例（SignLab）：无需准备本地 APK 或连接真机，一键体验 CAP 五阶段逆向与服务化交付闭环。所有包名、域名、偏移与签名盐值均为脱敏虚构数据。",
		TargetAPK:    demoTargetAPK,
		PackageName:  DemoPackageName,
		TargetSO:     DemoTargetSO,
		TargetDomain: DemoTargetDomain,
		APKSHA256:    demoAPKSHA256,
		APKSizeBytes: demoAPKSizeBytes,
		NativeLibs:   []string{demoNativeLibPath},
		Status:       notes.CaseStatusActive,
	})
	if err != nil {
		return nil, fmt.Errorf("pipeline: create demo case: %w", err)
	}

	if err := notesMgr.SetActiveCase(createdCase.ID); err != nil {
		return nil, fmt.Errorf("pipeline: set active demo case: %w", err)
	}

	// Add 6 curated, realistic training artifacts across key kinds.
	demoArtifacts := []notes.UpsertArtifactRequest{
		{
			Kind:   notes.ArtifactKindSymbol,
			Label:  "JNI Export: SignLab.signRequest",
			Value:  "Java_com_cap_demo_SignLab_signRequest",
			Module: "re-static",
			Note:   "Static JNI export in lib/arm64-v8a/libsignlab.so generating the X-Cap-Demo-Sig header.",
			Pinned: true,
		},
		{
			Kind:   notes.ArtifactKindAddress,
			Label:  "signRequest Native Entry Offset",
			Value:  "0x00014a80",
			Module: "r2",
			Note:   "ARM64 .text offset of Java_com_cap_demo_SignLab_signRequest inside libsignlab.so.",
			Pinned: true,
		},
		{
			Kind:   notes.ArtifactKindAPI,
			Label:  "Order Quote API Endpoint",
			Value:  "POST https://api.signlab.demo.local/v1/order/quote",
			Module: "trace",
			Note:   "Fictional sandbox API protected by the X-Cap-Demo-Sig SHA-256 request header.",
			Pinned: true,
		},
		{
			Kind:   notes.ArtifactKindKey,
			Label:  "Sandbox SHA-256 Salt",
			Value:  "SHA256 salt: signlab-demo-v1 (sandbox)",
			Module: "re-emulate",
			Note:   "Fictional training salt recovered from .rodata in libsignlab.so.",
			Pinned: true,
		},
		{
			Kind:   notes.ArtifactKindHook,
			Label:  "Frida Native Interceptor Hook",
			Value:  `Interceptor.attach(Module.findExportByName("libsignlab.so", "Java_com_cap_demo_SignLab_signRequest"))`,
			Module: "frida",
			Note:   "Attach in Stage 03 Frida Workbench to inspect plaintext canonical inputs and returned digest.",
			Pinned: true,
		},
		{
			Kind:   notes.ArtifactKindIoC,
			Label:  "TLS Certificate Pinning",
			Value:  "OkHttp3 CertificatePinner (api.signlab.demo.local)",
			Module: "tlskit",
			Note:   "Detected by Stage 01 TLS scan; use CAP's Frida SSL unpinning preset when capturing live traffic.",
			Pinned: true,
		},
	}
	for _, art := range demoArtifacts {
		if _, err := notesMgr.UpsertArtifact(createdCase.ID, art); err != nil {
			return nil, fmt.Errorf("pipeline: seed demo artifact %q: %w", art.Label, err)
		}
	}

	// Add 2 structured Markdown walkthrough notes.
	demoNotes := []notes.UpsertNoteRequest{
		{
			Title:    "Stage 01–03: Sandbox Intake & JNI Mapping Summary",
			Category: notes.NoteCategoryFinding,
			Module:   "re-static",
			Tags:     []string{"sandbox", "demo", "intake", "jni"},
			Pinned:   true,
			Content: fmt.Sprintf("## Sandbox Recon & JNI Mapping Summary\n\n"+
				"- **Package**: `%s` (`%s`)\n"+
				"- **Target Native Library**: `%s` (`%s`)\n"+
				"- **Target Domain**: `%s` (OkHttp3 `CertificatePinner` detected)\n"+
				"- **JNI Export**: `Java_com_cap_demo_SignLab_signRequest` @ `0x00014a80`\n\n"+
				"### How the Signing Entry Was Located\n"+
				"1. **Stage 01 Intake** indexed `lib/arm64-v8a/libsignlab.so` and flagged `OkHttp3 CertificatePinner` on `api.signlab.demo.local` (Risk 30/100, Low hardening).\n"+
				"2. **Stage 02 Protocol Trace** correlated `POST https://api.signlab.demo.local/v1/order/quote` with the `X-Cap-Demo-Sig` header.\n"+
				"3. **Stage 03 Static & Frida** linked `com.cap.demo.SignLab.signRequest` to `Java_com_cap_demo_SignLab_signRequest` (`0x00014a80`), which concatenates `amount`, `sku`, `timestamp`, and the `.rodata` salt `signlab-demo-v1` before computing SHA-256.\n",
				DemoPackageName, demoTargetAPK, DemoTargetSO, demoNativeLibPath, DemoTargetDomain),
		},
		{
			Title:    "Stage 04–05: Signature Parity & Gateway Walkthrough",
			Category: notes.NoteCategorySnippet,
			Module:   "re-emulate",
			Tags:     []string{"sandbox", "demo", "parity", "gateway"},
			Pinned:   false,
			Content: fmt.Sprintf("## Stage 04–05 Hands-On Walkthrough\n\n"+
				"Complete the final two stages right inside CAP:\n\n"+
				"- **Signature Header**: `%s`\n"+
				"- **Canonical Input Vector**:\n"+
				"  ```text\n"+
				"  %s\n"+
				"  ```\n"+
				"- **Expected SHA-256 Digest (`SampleExpectedSig`)**:\n"+
				"  ```text\n"+
				"  %s\n"+
				"  ```\n\n"+
				"### Next Steps\n"+
				"1. **Stage 04 — Verify Parity**: Paste or run the provided Python 3 SignLab signer and click **Verify Parity** against `%s` to confirm an `exact` byte-for-byte match.\n"+
				"2. **Stage 05 — Promote to Gateway Signer**: Click **Promote to Gateway Signer** to register the verified signer in CAP's Open API Gateway and finish the 5-stage pipeline.\n",
				demoSampleFieldName, demoCanonicalInput, sampleSig, demoSampleFieldName),
		},
	}
	for _, n := range demoNotes {
		if _, err := notesMgr.UpsertNote(createdCase.ID, n); err != nil {
			return nil, fmt.Errorf("pipeline: seed demo note %q: %w", n.Title, err)
		}
	}

	// Mark Stages 1–3 checklist steps done, leaving Stage 4 (Emulate/Parity) and
	// Stage 5 (Deliver/Gateway) ready for the newcomer to complete hands-on.
	for _, stepID := range []string{notes.StepIDDefense, notes.StepIDStatic, notes.StepIDTrace} {
		if _, err := notesMgr.ToggleStep(createdCase.ID, stepID, true); err != nil {
			return nil, fmt.Errorf("pipeline: mark demo step %q done: %w", stepID, err)
		}
	}

	now := nowRFC3339()
	recs := demoRecommendations()
	lastIntake := buildDemoLastIntake(createdCase.ID, now, recs)

	m.mu.Lock()
	m.cases[createdCase.ID] = &casePipelineState{
		CaseID:          createdCase.ID,
		EntryMode:       entryMode,
		LastIntake:      lastIntake,
		Recommendations: recs,
		UpdatedAt:       now,
	}
	if err := m.persistStateLocked(); err != nil {
		delete(m.cases, createdCase.ID)
		m.mu.Unlock()
		return nil, err
	}
	m.mu.Unlock()

	finalCase, err := notesMgr.GetCase(createdCase.ID)
	if err != nil {
		return nil, fmt.Errorf("pipeline: reload demo case: %w", err)
	}
	snap, err := m.GetSnapshot(createdCase.ID)
	if err != nil {
		return nil, fmt.Errorf("pipeline: build demo snapshot: %w", err)
	}

	return &DemoSeedResult{
		Case:              finalCase,
		Snapshot:          snap,
		Created:           true,
		SampleSignerCode:  sampleCode,
		SampleExpectedSig: sampleSig,
		SampleFieldName:   demoSampleFieldName,
	}, nil
}
