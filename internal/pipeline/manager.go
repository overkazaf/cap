package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/overkazaf/cap/internal/config"
	"github.com/overkazaf/cap/internal/fsutil"
	"github.com/overkazaf/cap/internal/gateway"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/retools"
	"github.com/overkazaf/cap/internal/types"
)

const (
	stateFileName      = "state.json"
	stateSchemaVersion = 1
)

// Options configures a pipeline Manager.
type Options struct {
	BaseDir    string
	Notes      *notes.Manager
	Gateway    *gateway.Manager
	RETools    *retools.Manager
	FlowLookup func(flowID string) (*types.Flow, error)
}

type casePipelineState struct {
	CaseID            string              `json:"case_id"`
	EntryMode         string              `json:"entry_mode"`
	LastIntake        *IntakeRunResult    `json:"last_intake,omitempty"`
	LastParity        *ParityVerifyResult `json:"last_parity,omitempty"`
	PromotedSignerID  string              `json:"promoted_signer_id,omitempty"`
	PromotedRouteID   string              `json:"promoted_route_id,omitempty"`
	PromotedRouteSlug string              `json:"promoted_route_slug,omitempty"`
	Recommendations   []Recommendation    `json:"recommendations,omitempty"`
	UpdatedAt         string              `json:"updated_at"`
}

type persistedPipelineState struct {
	Version          int                           `json:"version"`
	DefaultEntryMode string                        `json:"default_entry_mode,omitempty"`
	Cases            map[string]*casePipelineState `json:"cases"`
}

// Manager coordinates cap's 5-stage RE & Service-Reconstruction pipeline,
// maintaining thread-safe per-case orchestration state persisted atomically
// under <baseDir>/state.json.
type Manager struct {
	mu               sync.RWMutex
	baseDir          string
	statePath        string
	notes            *notes.Manager
	gateway          *gateway.Manager
	retools          *retools.Manager
	flowLookup       func(flowID string) (*types.Flow, error)
	defaultEntryMode string
	cases            map[string]*casePipelineState

	runMu     sync.Mutex
	runCancel context.CancelFunc
	runDone   chan struct{}
}

// NewManager initializes a pipeline Manager backed by opts.BaseDir/state.json.
// When opts.BaseDir is empty, it defaults to ~/.cap/pipeline.
func NewManager(opts Options) (*Manager, error) {
	baseDir := strings.TrimSpace(opts.BaseDir)
	if baseDir == "" {
		baseDir = filepath.Join(config.DefaultDir(), "pipeline")
	} else {
		baseDir = filepath.Clean(expandHomePath(baseDir))
	}
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return nil, fmt.Errorf("pipeline: create storage directory: %w", err)
	}

	notesMgr := opts.Notes
	if notesMgr == nil {
		var err error
		notesMgr, err = notes.NewManager(filepath.Join(baseDir, "notes"))
		if err != nil {
			return nil, fmt.Errorf("pipeline: init notes manager: %w", err)
		}
	}

	m := &Manager{
		baseDir:          baseDir,
		statePath:        filepath.Join(baseDir, stateFileName),
		notes:            notesMgr,
		gateway:          opts.Gateway,
		retools:          opts.RETools,
		flowLookup:       opts.FlowLookup,
		defaultEntryMode: EntryModeAPKOnly,
		cases:            make(map[string]*casePipelineState),
	}
	if err := m.loadState(); err != nil {
		return nil, err
	}
	return m, nil
}

// BaseDir returns the resolved pipeline storage directory.
func (m *Manager) BaseDir() string {
	return m.baseDir
}

// SetGateway attaches or replaces the optional gateway.Manager at runtime.
func (m *Manager) SetGateway(gw *gateway.Manager) {
	m.mu.Lock()
	m.gateway = gw
	m.mu.Unlock()
}

// SetRETools attaches or replaces the optional retools.Manager at runtime.
func (m *Manager) SetRETools(rt *retools.Manager) {
	m.mu.Lock()
	m.retools = rt
	m.mu.Unlock()
}

// SetFlowLookup attaches or replaces the optional captured-flow lookup callback.
func (m *Manager) SetFlowLookup(fn func(flowID string) (*types.Flow, error)) {
	m.mu.Lock()
	m.flowLookup = fn
	m.mu.Unlock()
}

func (m *Manager) getDeps() (*notes.Manager, *gateway.Manager, *retools.Manager, func(string) (*types.Flow, error)) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.notes, m.gateway, m.retools, m.flowLookup
}

func (m *Manager) loadState() error {
	raw, err := os.ReadFile(m.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("pipeline: read state: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}

	var ps persistedPipelineState
	if err := json.Unmarshal(raw, &ps); err != nil {
		return fmt.Errorf("pipeline: decode state: %w", err)
	}
	if mode, ok := normalizeEntryMode(ps.DefaultEntryMode); ok {
		m.defaultEntryMode = mode
	}
	m.cases = make(map[string]*casePipelineState, len(ps.Cases))
	for id, st := range ps.Cases {
		if st == nil {
			continue
		}
		cid := strings.TrimSpace(id)
		if cid == "" {
			cid = strings.TrimSpace(st.CaseID)
		}
		if cid == "" {
			continue
		}
		st.CaseID = cid
		if mode, ok := normalizeEntryMode(st.EntryMode); ok {
			st.EntryMode = mode
		} else {
			st.EntryMode = m.defaultEntryMode
		}
		m.cases[cid] = st
	}
	return nil
}

func (m *Manager) persistStateLocked() error {
	casesCopy := make(map[string]*casePipelineState, len(m.cases))
	for id, st := range m.cases {
		casesCopy[id] = cloneCasePipelineState(st)
	}
	ps := persistedPipelineState{
		Version:          stateSchemaVersion,
		DefaultEntryMode: m.defaultEntryMode,
		Cases:            casesCopy,
	}
	encoded, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return fmt.Errorf("pipeline: encode state: %w", err)
	}
	encoded = append(encoded, '\n')
	if err := os.MkdirAll(m.baseDir, 0o700); err != nil {
		return fmt.Errorf("pipeline: ensure state directory: %w", err)
	}
	if err := fsutil.WriteFileAtomic(m.statePath, encoded, 0o600); err != nil {
		return fmt.Errorf("pipeline: write state: %w", err)
	}
	return nil
}

// CancelIntake cancels any currently running APK auto-intake pipeline.
// Returns true if an active intake was cancelled, false if idle.
func (m *Manager) CancelIntake() bool {
	m.runMu.Lock()
	cancel := m.runCancel
	m.runMu.Unlock()
	if cancel == nil {
		return false
	}
	cancel()
	return true
}

// Health returns a thread-safe operational summary of the pipeline Manager.
func (m *Manager) Health() HealthStatus {
	m.mu.RLock()
	notesReady := m.notes != nil
	gwReady := m.gateway != nil
	rtReady := m.retools != nil
	flowReady := m.flowLookup != nil
	tracked := len(m.cases)
	baseDir := m.baseDir
	m.mu.RUnlock()

	m.runMu.Lock()
	running := m.runCancel != nil
	m.runMu.Unlock()

	return HealthStatus{
		Ready:           notesReady,
		BaseDir:         baseDir,
		NotesReady:      notesReady,
		GatewayReady:    gwReady,
		REToolsReady:    rtReady,
		FlowLookupReady: flowReady,
		IntakeRunning:   running,
		TrackedCases:    tracked,
		UpdatedAt:       nowRFC3339(),
	}
}

// SetEntryMode switches a case's pipeline entry mode between "apk-only" and
// "live-device" and returns the updated PipelineSnapshot.
func (m *Manager) SetEntryMode(caseID, mode string) (*PipelineSnapshot, error) {
	normMode, ok := normalizeEntryMode(mode)
	if !ok {
		return nil, fmt.Errorf("pipeline: invalid entry_mode %q (expected %q or %q)", mode, EntryModeAPKOnly, EntryModeLiveDevice)
	}

	c, err := m.resolveOptionalCase(caseID)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	if c == nil {
		prev := m.defaultEntryMode
		m.defaultEntryMode = normMode
		if err := m.persistStateLocked(); err != nil {
			m.defaultEntryMode = prev
			m.mu.Unlock()
			return nil, err
		}
		m.mu.Unlock()
		return m.GetSnapshot("")
	}

	st := m.ensureCaseStateLocked(c.ID)
	prevMode := st.EntryMode
	prevUpdated := st.UpdatedAt
	st.EntryMode = normMode
	st.UpdatedAt = nowRFC3339()
	if err := m.persistStateLocked(); err != nil {
		st.EntryMode = prevMode
		st.UpdatedAt = prevUpdated
		m.mu.Unlock()
		return nil, err
	}
	m.mu.Unlock()

	return m.GetSnapshot(c.ID)
}

// ListRecommendations returns prioritized next-step recommendations for a case.
func (m *Manager) ListRecommendations(caseID string) ([]Recommendation, error) {
	snap, err := m.GetSnapshot(caseID)
	if err != nil {
		return nil, err
	}
	return snap.Recommendations, nil
}

// GetSnapshot builds the live 5-stage visual DAG snapshot for caseID (or the
// active case when caseID is empty).
func (m *Manager) GetSnapshot(caseID string) (*PipelineSnapshot, error) {
	c, err := m.resolveOptionalCase(caseID)
	if err != nil {
		return nil, err
	}

	m.mu.RLock()
	defaultMode := m.defaultEntryMode
	var st *casePipelineState
	if c != nil {
		if existing, ok := m.cases[c.ID]; ok {
			st = cloneCasePipelineState(existing)
		}
	}
	m.mu.RUnlock()

	if c == nil {
		stages := computeStages(nil, nil, defaultMode)
		recs := buildSnapshotRecommendations(nil, nil, defaultMode)
		return &PipelineSnapshot{
			EntryMode:       defaultMode,
			Stages:          stages,
			Recommendations: recs,
			UpdatedAt:       nowRFC3339(),
		}, nil
	}

	entryMode := defaultMode
	if st != nil && st.EntryMode != "" {
		entryMode = st.EntryMode
	} else if c.TargetAPK == "" && c.TargetDomain != "" {
		entryMode = EntryModeLiveDevice
	}

	stages := computeStages(c, st, entryMode)
	recs := buildSnapshotRecommendations(c, st, entryMode)

	updatedAt := c.UpdatedAt
	if st != nil && st.UpdatedAt > updatedAt {
		updatedAt = st.UpdatedAt
	}
	if updatedAt == "" {
		updatedAt = nowRFC3339()
	}

	snap := &PipelineSnapshot{
		CaseID:          c.ID,
		CaseName:        c.Name,
		EntryMode:       entryMode,
		TargetAPK:       c.TargetAPK,
		PackageName:     c.PackageName,
		TargetSO:        c.TargetSO,
		TargetDomain:    c.TargetDomain,
		Stages:          stages,
		Recommendations: recs,
		UpdatedAt:       updatedAt,
	}
	if st != nil {
		snap.LastIntake = st.LastIntake
		snap.LastParity = st.LastParity
		snap.PromotedSignerID = st.PromotedSignerID
		snap.PromotedRouteID = st.PromotedRouteID
		snap.PromotedRouteSlug = st.PromotedRouteSlug
	}
	return snap, nil
}

func (m *Manager) resolveOptionalCase(caseID string) (*notes.Case, error) {
	notesMgr, _, _, _ := m.getDeps()
	if notesMgr == nil {
		return nil, errors.New("pipeline: notes manager is not configured")
	}
	cid := strings.TrimSpace(caseID)
	if cid != "" {
		return notesMgr.GetCase(cid)
	}
	return notesMgr.GetActiveCase(), nil
}

func (m *Manager) ensureCaseStateLocked(caseID string) *casePipelineState {
	st, ok := m.cases[caseID]
	if !ok || st == nil {
		st = &casePipelineState{
			CaseID:    caseID,
			EntryMode: m.defaultEntryMode,
			UpdatedAt: nowRFC3339(),
		}
		m.cases[caseID] = st
	}
	return st
}

func normalizeEntryMode(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case EntryModeAPKOnly:
		return EntryModeAPKOnly, true
	case EntryModeLiveDevice:
		return EntryModeLiveDevice, true
	default:
		return "", false
	}
}

func stepDoneMap(c *notes.Case) map[string]bool {
	out := make(map[string]bool)
	if c == nil {
		return out
	}
	for _, s := range c.Steps {
		if s.Done {
			out[s.ID] = true
		}
	}
	return out
}

func countStageItems(c *notes.Case) (artCounts map[string]int, noteCounts map[string]int) {
	artCounts = make(map[string]int)
	noteCounts = make(map[string]int)
	if c == nil {
		return artCounts, noteCounts
	}
	for _, a := range c.Artifacts {
		stage := moduleToStageID(a.Module)
		artCounts[stage]++
	}
	for _, n := range c.Notes {
		stage := moduleToStageID(n.Module)
		noteCounts[stage]++
	}
	return artCounts, noteCounts
}

func moduleToStageID(module string) string {
	switch strings.ToLower(strings.TrimSpace(module)) {
	case "flows", "capture", "trace", "deeptrace", "proxy", "grpc", "ws":
		return StageIDTraffic
	case "re-static", "re-defense", "repro", "retools", "frida", "jadx", "r2", "deobf":
		return StageIDReverse
	case "re-emulate", "cryptolab", "unidbg", "qiling", "angr", "parity":
		return StageIDEmulate
	case "gateway", "signer", "deliver", "routes":
		return StageIDGateway
	default:
		return StageIDIntake
	}
}

func computeStages(c *notes.Case, st *casePipelineState, entryMode string) []PipelineStageStatus {
	done := stepDoneMap(c)
	artCounts, noteCounts := countStageItems(c)

	hasIntake := st != nil && st.LastIntake != nil && st.LastIntake.Error == ""
	hasParityMatch := st != nil && st.LastParity != nil && st.LastParity.Matched
	hasParityAttempt := st != nil && st.LastParity != nil
	hasPromoted := st != nil && (st.PromotedSignerID != "" || st.PromotedRouteID != "")
	hasTargetAPK := c != nil && c.TargetAPK != ""
	hasTargetSO := c != nil && c.TargetSO != ""

	// Stage 1: Recon & Intake
	stage1Status := StageStatusReady
	stage1SumEN := "Import an APK or create a case to start automated triage."
	stage1SumZH := "导入 APK 或新建案例以启动自动化初筛。"
	if done[notes.StepIDDefense] || hasIntake || (hasTargetAPK && c.APKSHA256 != "") {
		stage1Status = StageStatusDone
		if hasIntake && st.LastIntake.APKInfo != nil {
			stage1SumEN = fmt.Sprintf("APK triaged (%d DEX, %d native libs, %d findings pinned).",
				st.LastIntake.APKInfo.DEXCount, len(st.LastIntake.APKInfo.NativeLibs), st.LastIntake.ArtifactsAdded)
			stage1SumZH = fmt.Sprintf("已完成 APK 自动初筛（%d 个 DEX，%d 个原生库，沉淀 %d 条证据）。",
				st.LastIntake.APKInfo.DEXCount, len(st.LastIntake.APKInfo.NativeLibs), st.LastIntake.ArtifactsAdded)
		} else {
			stage1SumEN = "Defense triage and target metadata captured."
			stage1SumZH = "目标元信息与防护体检已完成。"
		}
	}

	// Stage 2: Traffic & Protocol (explicitly skipped in apk-only mode when unused)
	stage2Status := StageStatusPending
	stage2SumEN := "Capture live HTTP/gRPC traffic and trace signing parameters."
	stage2SumZH := "捕获真机 HTTP/gRPC 流量并追踪签名参数调用链。"
	if entryMode == EntryModeAPKOnly && !done[notes.StepIDTrace] && artCounts[StageIDTraffic] == 0 {
		stage2Status = StageStatusSkipped
		stage2SumEN = "Optional in APK-only mode — proceed directly to Stage 3."
		stage2SumZH = "纯 APK 静态起手模式下已跳过，可直接进入阶段 3。"
	} else if done[notes.StepIDTrace] {
		stage2Status = StageStatusDone
		stage2SumEN = "Protocol flows and signing call chains recorded."
		stage2SumZH = "协议流量与签名调用链已定位归档。"
	} else if entryMode == EntryModeLiveDevice || stage1Status == StageStatusDone {
		stage2Status = StageStatusReady
	}

	// Stage 3: Source & Dynamic RE
	stage3Status := StageStatusPending
	stage3SumEN := "Decompile DEX/Java, link JNI exports, and run dynamic Frida hooks."
	stage3SumZH := "反编译 DEX/Java 源码、映射 JNI 导出并执行 Frida 动态 Hook。"
	if done[notes.StepIDStatic] && (done[notes.StepIDDynamic] || entryMode == EntryModeAPKOnly) {
		stage3Status = StageStatusDone
		stage3SumEN = "Static source, JNI bindings, and binary symbols mapped."
		stage3SumZH = "静态源码、JNI 绑定与原生导出符号已映射完成。"
	} else if done[notes.StepIDStatic] || done[notes.StepIDDynamic] || (hasIntake && (st.LastIntake.JADXJNISummary != nil || st.LastIntake.R2Summary != nil)) {
		stage3Status = StageStatusActive
		stage3SumEN = "Static map ready — continue dynamic hooks or inspect JNI targets."
		stage3SumZH = "静态映射已就绪，可继续动态 Hook 或深入分析 JNI 目标函数。"
	} else if stage1Status == StageStatusDone {
		stage3Status = StageStatusReady
	}

	// Stage 4: Emulation & Algorithm
	stage4Status := StageStatusPending
	stage4SumEN := "Emulate target .so routines (Unidbg/Qiling/angr) and verify signature parity."
	stage4SumZH := "仿真目标 .so 函数（Unidbg/Qiling/angr）并校验签名字节一致性。"
	if done[notes.StepIDEmulate] || hasParityMatch {
		stage4Status = StageStatusDone
		if hasParityMatch {
			stage4SumEN = fmt.Sprintf("Signature parity verified (%s).", st.LastParity.MatchMode)
			stage4SumZH = fmt.Sprintf("签名一致性校验已通过（%s）。", st.LastParity.MatchMode)
		} else {
			stage4SumEN = "Emulation and algorithm recovery completed."
			stage4SumZH = "原生仿真与算法还原已完成。"
		}
	} else if hasParityAttempt {
		stage4Status = StageStatusActive
		stage4SumEN = "Parity check attempted — inspect diff and refine algorithm."
		stage4SumZH = "已执行签名比对，请排查差异并修正算法实现。"
	} else if hasTargetSO || stage3Status == StageStatusDone || stage3Status == StageStatusActive {
		stage4Status = StageStatusReady
	}

	// Stage 5: Service Gateway
	stage5Status := StageStatusPending
	stage5SumEN := "Promote verified signer to Gateway and publish callable /gw/<slug> API."
	stage5SumZH := "将校验通过的签名器晋升到服务网关并发布 /gw/<slug> 接口。"
	if done[notes.StepIDDeliver] || hasPromoted {
		stage5Status = StageStatusDone
		if st != nil && st.PromotedRouteSlug != "" {
			stage5SumEN = fmt.Sprintf("Published at /gw/%s with active signer.", st.PromotedRouteSlug)
			stage5SumZH = fmt.Sprintf("已发布网关服务 /gw/%s 并绑定签名器。", st.PromotedRouteSlug)
		} else {
			stage5SumEN = "Signer promoted to Open API Gateway."
			stage5SumZH = "签名器已晋升至 Open API 服务网关。"
		}
	} else if stage4Status == StageStatusDone {
		stage5Status = StageStatusReady
	}

	return []PipelineStageStatus{
		{
			ID:            StageIDIntake,
			Order:         1,
			TargetPage:    PageStageIntake,
			TargetSubTab:  "intake",
			Status:        stage1Status,
			TitleEN:       "Recon & Intake",
			TitleZH:       "侦察与准备",
			SummaryEN:     stage1SumEN,
			SummaryZH:     stage1SumZH,
			NextActionEN:  "Run APK Auto-Intake",
			NextActionZH:  "运行 APK 自动初筛",
			ArtifactCount: artCounts[StageIDIntake],
			NoteCount:     noteCounts[StageIDIntake],
		},
		{
			ID:            StageIDTraffic,
			Order:         2,
			TargetPage:    PageStageTraffic,
			TargetSubTab:  "flows",
			Status:        stage2Status,
			TitleEN:       "Traffic & Protocol",
			TitleZH:       "流量与协议",
			SummaryEN:     stage2SumEN,
			SummaryZH:     stage2SumZH,
			NextActionEN:  "Inspect Captured Flows",
			NextActionZH:  "查看抓包与调用链",
			ArtifactCount: artCounts[StageIDTraffic],
			NoteCount:     noteCounts[StageIDTraffic],
		},
		{
			ID:            StageIDReverse,
			Order:         3,
			TargetPage:    PageStageReverse,
			TargetSubTab:  "re-static",
			Status:        stage3Status,
			TitleEN:       "Source & Dynamic RE",
			TitleZH:       "源码与动态",
			SummaryEN:     stage3SumEN,
			SummaryZH:     stage3SumZH,
			NextActionEN:  "Explore JNI & Frida",
			NextActionZH:  "查看源码与动态 Hook",
			ArtifactCount: artCounts[StageIDReverse],
			NoteCount:     noteCounts[StageIDReverse],
		},
		{
			ID:            StageIDEmulate,
			Order:         4,
			TargetPage:    PageStageEmulate,
			TargetSubTab:  "re-emulate",
			Status:        stage4Status,
			TitleEN:       "Emulation & Algorithm",
			TitleZH:       "仿真与算法",
			SummaryEN:     stage4SumEN,
			SummaryZH:     stage4SumZH,
			NextActionEN:  "Emulate & Verify Parity",
			NextActionZH:  "仿真还原并校验签名",
			ArtifactCount: artCounts[StageIDEmulate],
			NoteCount:     noteCounts[StageIDEmulate],
		},
		{
			ID:            StageIDGateway,
			Order:         5,
			TargetPage:    PageStageGateway,
			TargetSubTab:  "routes",
			Status:        stage5Status,
			TitleEN:       "Service Gateway",
			TitleZH:       "服务还原",
			SummaryEN:     stage5SumEN,
			SummaryZH:     stage5SumZH,
			NextActionEN:  "Promote & Publish API",
			NextActionZH:  "一键发布网关服务",
			ArtifactCount: artCounts[StageIDGateway],
			NoteCount:     noteCounts[StageIDGateway],
		},
	}
}

func buildSnapshotRecommendations(c *notes.Case, st *casePipelineState, entryMode string) []Recommendation {
	recs := make([]Recommendation, 0, 8)
	seen := make(map[string]struct{})
	add := func(r Recommendation) {
		if r.ID == "" {
			return
		}
		if _, dup := seen[r.ID]; dup {
			return
		}
		seen[r.ID] = struct{}{}
		recs = append(recs, r)
	}

	if st != nil {
		for _, r := range st.Recommendations {
			add(r)
		}
	}

	if c == nil {
		add(Recommendation{
			ID:           "rec-start-intake",
			Severity:     SeverityInfo,
			TitleEN:      "Start with APK Auto-Intake",
			TitleZH:      "从 APK 自动初筛起手",
			DetailEN:     "Select a local APK to inspect manifest, TLS pinning, packers/anti-debug, JNI bindings, and ELF exports automatically.",
			DetailZH:     "选择本地 APK，一键完成包结构解析、证书绑定检测、加壳/反调试体检、JNI 映射与原生符号提取。",
			ActionStage:  PageStageIntake,
			ActionSubTab: "intake",
		})
		return recs
	}

	if st == nil || st.LastIntake == nil {
		if c.TargetAPK != "" {
			add(Recommendation{
				ID:           "rec-run-intake",
				Severity:     SeverityMedium,
				TitleEN:      "Run Automated APK Intake",
				TitleZH:      "运行一键 APK 自动初筛",
				DetailEN:     "This case has a target APK configured; run automated intake to extract the target .so and populate findings.",
				DetailZH:     "当前案例已关联 APK，建议运行自动初筛以提取目标 .so 并沉淀关键证据。",
				ActionStage:  PageStageIntake,
				ActionSubTab: "intake",
			})
		}
	}

	if st != nil && st.LastParity != nil && st.LastParity.Matched && st.PromotedSignerID == "" {
		add(Recommendation{
			ID:           "rec-promote-verified-signer",
			Severity:     SeverityHigh,
			TitleEN:      "Promote Verified Signer to Gateway",
			TitleZH:      "将校验通过的签名器一键发布到网关",
			DetailEN:     "Signature parity passed — promote your signer script/endpoint and bind a captured flow into a reusable /gw/<slug> API.",
			DetailZH:     "签名一致性已通过校验，可将脚本或仿真服务一键晋升为网关签名器并发布可调用的 /gw/<slug> 接口。",
			ActionStage:  PageStageGateway,
			ActionSubTab: "routes",
		})
	} else if st != nil && st.LastParity != nil && !st.LastParity.Matched {
		add(Recommendation{
			ID:           "rec-fix-parity-mismatch",
			Severity:     SeverityHigh,
			TitleEN:      "Investigate Signature Parity Mismatch",
			TitleZH:      "排查签名一致性差异",
			DetailEN:     "The last parity verification did not match (" + st.LastParity.DiffSummary + "). Review input ordering, salts, or native emulation environment.",
			DetailZH:     "最近一次签名校验未完全一致（" + st.LastParity.DiffSummary + "），请核对参数排序、盐值或原生仿真环境。",
			ActionStage:  PageStageEmulate,
			ActionSubTab: "re-emulate",
		})
	}

	if entryMode == EntryModeLiveDevice && len(recs) == 0 {
		add(Recommendation{
			ID:           "rec-capture-live-traffic",
			Severity:     SeverityInfo,
			TitleEN:      "Capture Live Traffic & Trace Calls",
			TitleZH:      "捕获真机流量并关联调用链",
			DetailEN:     "Use Stage 2 Flows & DeepTrace to correlate signature headers with Java/JNI call stacks.",
			DetailZH:     "前往阶段 2 捕获目标请求，并结合深度调用链锁定签名头生成入口。",
			ActionStage:  PageStageTraffic,
			ActionSubTab: "flows",
		})
	}

	sortRecommendations(recs)
	return recs
}

func sortRecommendations(recs []Recommendation) {
	rank := func(sev string) int {
		switch sev {
		case SeverityHigh:
			return 0
		case SeverityMedium:
			return 1
		default:
			return 2
		}
	}
	sort.SliceStable(recs, func(i, j int) bool {
		return rank(recs[i].Severity) < rank(recs[j].Severity)
	})
}

func cloneCasePipelineState(in *casePipelineState) *casePipelineState {
	if in == nil {
		return nil
	}
	cp := *in
	if in.Recommendations != nil {
		cp.Recommendations = make([]Recommendation, len(in.Recommendations))
		copy(cp.Recommendations, in.Recommendations)
	}
	if in.LastIntake != nil {
		cp.LastIntake = cloneIntakeRunResult(in.LastIntake)
	}
	if in.LastParity != nil {
		p := *in.LastParity
		cp.LastParity = &p
	}
	return &cp
}

func cloneIntakeRunResult(in *IntakeRunResult) *IntakeRunResult {
	if in == nil {
		return nil
	}
	cp := *in
	if in.APKInfo != nil {
		info := *in.APKInfo
		if in.APKInfo.ABIs != nil {
			info.ABIs = append([]string(nil), in.APKInfo.ABIs...)
		}
		if in.APKInfo.NativeLibs != nil {
			info.NativeLibs = append([]string(nil), in.APKInfo.NativeLibs...)
		}
		cp.APKInfo = &info
	}
	if in.TLSSummary != nil {
		t := *in.TLSSummary
		t.CertNames = append([]string{}, in.TLSSummary.CertNames...)
		cp.TLSSummary = &t
	}
	if in.DeobfSummary != nil {
		d := *in.DeobfSummary
		d.Packers = append([]string{}, in.DeobfSummary.Packers...)
		cp.DeobfSummary = &d
	}
	if in.JADXJNISummary != nil {
		j := *in.JADXJNISummary
		j.TopBindings = append([]JNIBindingLite{}, in.JADXJNISummary.TopBindings...)
		cp.JADXJNISummary = &j
	}
	if in.R2Summary != nil {
		r := *in.R2Summary
		r.TopExports = append([]string{}, in.R2Summary.TopExports...)
		cp.R2Summary = &r
	}
	if in.Recommendations != nil {
		cp.Recommendations = append([]Recommendation{}, in.Recommendations...)
	} else {
		cp.Recommendations = []Recommendation{}
	}
	if in.Stages != nil {
		cp.Stages = append([]StageProgressEvent{}, in.Stages...)
	} else {
		cp.Stages = []StageProgressEvent{}
	}
	return &cp
}

func expandHomePath(p string) string {
	if p == "" {
		return ""
	}
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}
