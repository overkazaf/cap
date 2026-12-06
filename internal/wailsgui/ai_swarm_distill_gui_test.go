package wailsgui

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/overkazaf/cap/internal/ai"
)

type guiPipeListener struct {
	addr   net.Addr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newGUIPipeListener(addr net.Addr) *guiPipeListener {
	return &guiPipeListener{
		addr:   addr,
		conns:  make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
}

func (l *guiPipeListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case c := <-l.conns:
		return c, nil
	}
}

func (l *guiPipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *guiPipeListener) Addr() net.Addr { return l.addr }

func (l *guiPipeListener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	clientConn, serverConn := net.Pipe()
	select {
	case <-l.closed:
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, errors.New("pipe listener closed")
	case <-ctx.Done():
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, ctx.Err()
	case l.conns <- serverConn:
		return clientConn, nil
	}
}

func startGUILocalMockServer(t *testing.T, handler http.Handler) string {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	addr := srv.Listener.Addr().String()
	probe, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
	if err == nil {
		_ = probe.Close()
		return srv.URL
	}

	// Sandboxed environments may disallow loopback TCP dial; bridge via in-memory net.Pipe.
	pl := newGUIPipeListener(srv.Listener.Addr())
	pipeSrv := &http.Server{Handler: handler}
	go func() { _ = pipeSrv.Serve(pl) }()
	t.Cleanup(func() {
		_ = pipeSrv.Close()
		_ = pl.Close()
	})

	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		origDial := dt.DialContext
		dt.DialContext = func(ctx context.Context, network, target string) (net.Conn, error) {
			if target == addr {
				return pl.DialContext(ctx, network, target)
			}
			if origDial != nil {
				return origDial(ctx, network, target)
			}
			return (&net.Dialer{}).DialContext(ctx, network, target)
		}
		t.Cleanup(func() {
			dt.DialContext = origDial
		})
	}
	return srv.URL
}

func TestAISwarmDistillGUIEndToEndAndPersistence(t *testing.T) {
	// 1. Start mock OpenAI-compatible server BEFORE ensureAIManager initializes Client.
	mockURL := startGUILocalMockServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload, _ := json.Marshal(map[string]any{
			"verdict": "第2轮进度 48%，已完成静态与动态核心取证，待确认最终盐值",
			"conclusions": []map[string]any{
				{"rank": 1, "category": "verified", "point": "已确认签名函数位于 libsec.so+0x14a80", "evidence_ref": "libsec.so+0x14a80"},
				{"rank": 2, "category": "breakthrough", "point": "动态抓包捕获 POST /v5/url 签名请求样本", "evidence_ref": "/v5/url"},
				{"rank": 3, "category": "blocker", "point": "算法还原轨道等待最终 HMAC 盐值核验", "evidence_ref": "algo-restorer"},
				{"rank": 4, "category": "next_action", "point": "使用 Frida dump 密钥派生缓冲区并复测一致性", "evidence_ref": "dynamic-debugger"},
				{"rank": 5, "category": "breakthrough", "point": "RegisterNatives 映射表已完成静态还原", "evidence_ref": "static-analyst"},
				{"rank": 6, "category": "breakthrough", "point": "超出上限的第6条结论应被截断", "evidence_ref": "overflow-6"},
				{"rank": 7, "category": "breakthrough", "point": "超出上限的第7条结论应被截断", "evidence_ref": "overflow-7"},
				{"rank": 8, "category": "breakthrough", "point": "超出上限的第8条结论应被截断", "evidence_ref": "overflow-8"},
			},
			"top_next_action": "核验 HMAC 盐值并完成 /v5/url 一致性校验",
		})
		resp := map[string]any{
			"choices": []map[string]any{
				{"message": map[string]any{"role": "assistant", "content": string(payload)}},
			},
			"usage": map[string]any{"prompt_tokens": 90, "completion_tokens": 60, "total_tokens": 150},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))

	app := newTestAIAgentApp(t)
	defer func() {
		if app.aiMgr != nil {
			app.aiMgr.CancelAllSwarms()
			app.aiMgr.CancelAllAgents()
			app.aiMgr.CancelAllHarnesses()
		}
	}()

	const caseID = "case-gui-distill"

	// 2. Before distillation, GetAISwarmDigest returns (nil, nil).
	initial, err := app.GetAISwarmDigest(caseID)
	if err != nil {
		t.Fatalf("initial GetAISwarmDigest(%q) error: %v", caseID, err)
	}
	if initial != nil {
		t.Fatalf("expected nil initial digest, got %+v", initial)
	}

	// 3. Seed a persisted SwarmSession under <certDir>/ai-swarm/<caseID>.json.
	swarmDir := filepath.Join(app.certDir, "ai-swarm")
	if err := os.MkdirAll(swarmDir, 0o700); err != nil {
		t.Fatalf("mkdir swarmDir: %v", err)
	}
	sess := ai.SwarmSession{
		ID:           "swm-gui-1",
		CaseID:       caseID,
		CaseName:     "GUI Distill Case",
		Goal:         "Recover /v5/sign native HMAC algorithm",
		Status:       ai.SwarmStatusPaused,
		CurrentRound: 2,
		Milestones: map[string]string{
			ai.SwarmMilestoneStaticMapped:    ai.MilestoneStatusVerified,
			ai.SwarmMilestoneDynamicCaptured: ai.MilestoneStatusVerified,
			ai.SwarmMilestoneAlgoReproduced:  ai.MilestoneStatusRunning,
			ai.SwarmMilestoneParityVerified:  ai.MilestoneStatusPending,
			ai.SwarmMilestoneServiceDeployed: ai.MilestoneStatusPending,
		},
		Blackboard: []ai.SwarmBlackboardEntry{
			{
				ID:       "bb-1",
				Role:     ai.SwarmRoleStatic,
				Phase:    1,
				Kind:     "symbol",
				Title:    "Native Sign Entry",
				Value:    "libsec.so+0x14a80",
				Evidence: "libsec.so+0x14a80",
				Verified: true,
			},
			{
				ID:       "bb-2",
				Role:     ai.SwarmRoleDynamic,
				Phase:    2,
				Kind:     "endpoint",
				Title:    "Signed Endpoint",
				Value:    "POST /v5/url with X-Sig header",
				Evidence: "/v5/url",
			},
		},
		ProgressReports: []ai.SwarmProgressReport{
			{
				ID:                "rpt-1",
				Seq:               1,
				Round:             1,
				ProgressPct:       20,
				Headline:          "Static lane located libsec.so+0x14a80",
				NewBreakthroughs:  []string{"Mapped JNI RegisterNatives table"},
				RecommendedAction: "Attach Frida hook on libsec.so+0x14a80",
			},
			{
				ID:                "rpt-2",
				Seq:               2,
				Round:             2,
				ProgressPct:       48,
				Headline:          "Dynamic lane captured /v5/url request payload",
				NewBreakthroughs:  []string{"Captured live /v5/url sample"},
				Blockers:          []string{"algo-restorer waiting for final salt verification"},
				RecommendedAction: "Verify HMAC salt against captured /v5/url payload",
			},
		},
	}
	rawSess, err := json.MarshalIndent(sess, "", "  ")
	if err != nil {
		t.Fatalf("marshal seed session: %v", err)
	}
	if err := os.WriteFile(filepath.Join(swarmDir, caseID+".json"), rawSess, 0o600); err != nil {
		t.Fatalf("write seed session: %v", err)
	}

	// 4. First verify offline deterministic fallback via DistillAISwarmBriefing before any profile is added.
	app.SetSetting("locale", "zh-CN")
	offlineDigest, err := app.DistillAISwarmBriefing(caseID, "")
	if err != nil {
		t.Fatalf("offline DistillAISwarmBriefing() error: %v", err)
	}
	if offlineDigest == nil || !offlineDigest.Fallback {
		t.Fatalf("expected offline fallback digest, got %+v", offlineDigest)
	}
	if len(offlineDigest.Conclusions) == 0 || len(offlineDigest.Conclusions) > ai.MaxDistilledConclusions {
		t.Fatalf("offline conclusions count = %d, want 1..%d", len(offlineDigest.Conclusions), ai.MaxDistilledConclusions)
	}

	// 5. Configure fast flash profile pointing to mock server and invoke DistillAISwarmBriefing again.
	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "p-gui-flash",
		Name:     "Fast Flash",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  mockURL + "/v1",
		Model:    "gemini-2.5-flash",
		APIKey:   "sk-gui-secret-123456",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}

	digest, err := app.DistillAISwarmBriefing(caseID, "")
	if err != nil {
		t.Fatalf("AI DistillAISwarmBriefing() error: %v", err)
	}
	if digest == nil {
		t.Fatal("DistillAISwarmBriefing() returned nil")
	}
	if digest.Fallback {
		t.Fatalf("expected AI distillation (Fallback=false), got Fallback=true")
	}
	if len(digest.Conclusions) != ai.MaxDistilledConclusions {
		t.Fatalf("expected %d conclusions (hard-capped from 8), got %d", ai.MaxDistilledConclusions, len(digest.Conclusions))
	}
	if digest.SourceReportCount != 2 || digest.SourceBlackboardCount != 2 {
		t.Fatalf("unexpected source counts: reports=%d bb=%d", digest.SourceReportCount, digest.SourceBlackboardCount)
	}
	if !strings.Contains(digest.Verdict, "48%") {
		t.Fatalf("unexpected Verdict: %q", digest.Verdict)
	}

	// 6. Call GetAISwarmDigest RPC and confirm persisted reload matches the latest AI digest.
	loaded, err := app.GetAISwarmDigest(caseID)
	if err != nil {
		t.Fatalf("GetAISwarmDigest() error: %v", err)
	}
	if loaded == nil {
		t.Fatal("GetAISwarmDigest() returned nil after distillation")
	}
	if loaded.ID != digest.ID || len(loaded.Conclusions) != len(digest.Conclusions) {
		t.Fatalf("persisted digest mismatch: got %+v, want %+v", loaded, digest)
	}
	if loaded.TopNextAction != digest.TopNextAction {
		t.Fatalf("TopNextAction mismatch: got %q, want %q", loaded.TopNextAction, digest.TopNextAction)
	}
}
