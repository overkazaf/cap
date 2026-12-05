package wailsgui

import (
	"archive/zip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/frida"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/store/sqlite"
	"github.com/overkazaf/cap/internal/types"
)

func newTestAICopilotApp(t *testing.T) *App {
	t.Helper()
	app := newTestAIAgentApp(t)
	st, err := sqlite.New(filepath.Join(t.TempDir(), "copilot-flows.db"))
	if err != nil {
		t.Fatalf("sqlite.New: %v", err)
	}
	app.store = st
	t.Cleanup(func() {
		setCopilotTestHooks(app, nil)
		setCaptureDoctorHooks(app, nil)
		app.releaseCopilotRunner()
		_ = st.Close()
	})
	return app
}

func seedAudioMixedFlows(t *testing.T, app *App) {
	t.Helper()
	now := time.Now().UTC()
	flows := []*types.Flow{
		{
			ID:           "flow-analytics-1",
			Timestamp:    now.Add(-5 * time.Second),
			Method:       "POST",
			URL:          "https://track.example.com/v1/analytics/event",
			Host:         "track.example.com",
			Path:         "/v1/analytics/event",
			ReqHeaders:   map[string]string{"Content-Type": "application/json"},
			RespHeaders:  map[string]string{"Content-Type": "application/json"},
			ReqBody:      []byte(`{"event":"app_open"}`),
			RespBody:     []byte(`{"ok":true}`),
			RespBodyType: "json",
			Status:       200,
			LatencyMs:    18,
		},
		{
			ID:           "flow-cover-img",
			Timestamp:    now.Add(-4 * time.Second),
			Method:       "GET",
			URL:          "https://cdn.example.com/img/album_cover.png",
			Host:         "cdn.example.com",
			Path:         "/img/album_cover.png",
			RespHeaders:  map[string]string{"Content-Type": "image/png"},
			RespBody:     []byte{0x89, 0x50, 0x4e, 0x47},
			RespBodyType: "binary",
			Status:       200,
			LatencyMs:    22,
		},
		{
			ID:           "flow-audio-m3u8",
			Timestamp:    now.Add(-3 * time.Second),
			Method:       "GET",
			URL:          "https://media.example.com/api/audio/play-url.m3u8?track_id=8848&sign=deadbeef1234",
			Host:         "media.example.com",
			Path:         "/api/audio/play-url.m3u8",
			ReqHeaders:   map[string]string{"Authorization": "Bearer super-secret-jwt-token-xyz"},
			RespHeaders:  map[string]string{"Content-Type": "application/vnd.apple.mpegurl"},
			RespBody:     []byte("#EXTM3U\n#EXT-X-VERSION:3\nhttps://cdn-audio.example.com/seg01.mp3\n"),
			RespBodyType: "text",
			Status:       200,
			LatencyMs:    45,
			SignParams:   []string{"sign"},
		},
		{
			ID:           "flow-audio-drm",
			Timestamp:    now.Add(-2 * time.Second),
			Method:       "POST",
			URL:          "https://drm.example.com/api/drm/audio-license",
			Host:         "drm.example.com",
			Path:         "/api/drm/audio-license",
			ReqHeaders:   map[string]string{"Content-Type": "application/json", "X-Sign": "sig-audio-999"},
			RespHeaders:  map[string]string{"Content-Type": "application/json"},
			ReqBody:      []byte(`{"track_id":"8848","key_ver":2}`),
			RespBody:     []byte(`{"license":"encrypted-key-blob"}`),
			RespBodyType: "json",
			Status:       200,
			LatencyMs:    62,
			SignParams:   []string{"X-Sign"},
		},
		{
			ID:           "flow-audio-chunk",
			Timestamp:    now.Add(-1 * time.Second),
			Method:       "GET",
			URL:          "https://cdn-audio.example.com/chunks/seg01.mp3",
			Host:         "cdn-audio.example.com",
			Path:         "/chunks/seg01.mp3",
			RespHeaders:  map[string]string{"Content-Type": "audio/mpeg"},
			RespBody:     []byte{0xff, 0xfb, 0x90, 0x64},
			RespBodyType: "binary",
			Status:       206,
			LatencyMs:    31,
		},
	}
	for _, f := range flows {
		if err := app.store.SaveFlow(f); err != nil {
			t.Fatalf("SaveFlow(%s): %v", f.ID, err)
		}
	}
}

func createMockAPKWithABI(t *testing.T, abi, soName string) string {
	t.Helper()
	apkPath := filepath.Join(t.TempDir(), "music-target.apk")
	f, err := os.Create(apkPath)
	if err != nil {
		t.Fatalf("create apk: %v", err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("lib/" + abi + "/" + soName)
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	_, _ = w.Write([]byte("\x7fELFmock"))
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("file close: %v", err)
	}
	return apkPath
}

func writeGUIMockCompletion(w http.ResponseWriter, content string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id": "chatcmpl-gui-copilot",
		"choices": []map[string]any{
			{
				"index":         0,
				"message":       map[string]any{"role": "assistant", "content": content},
				"finish_reason": "stop",
			},
		},
		"usage": map[string]any{"prompt_tokens": 110, "completion_tokens": 55},
	})
}

func TestAICopilotScenario1AudioPlaybackFlowDiscovery(t *testing.T) {
	app := newTestAICopilotApp(t)
	seedAudioMixedFlows(t, app)

	createdCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "Music Audio Chain Case",
		PackageName: "com.example.musicapp",
		TargetSO:    "libaudiosec.so",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}

	var (
		turn               atomic.Int32
		promptMu           sync.Mutex
		secondTurnPrompt   string
		firstTurnPrompt    string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		userMsg := ""
		for _, m := range body.Messages {
			if m.Role == "user" {
				userMsg = m.Content
			}
		}

		n := turn.Add(1)
		if n == 1 {
			promptMu.Lock()
			firstTurnPrompt = userMsg
			promptMu.Unlock()
			writeGUIMockCompletion(w, `{"action":"tool","thought":"Use flows_search to find all audio playback/DRM/stream flows","tool":"flows_search","args":{"preset":"audio","query":"audio|play|m3u8|drm|mp3"}}`)
			return
		}

		promptMu.Lock()
		secondTurnPrompt = userMsg
		promptMu.Unlock()

		// Return grounded reply + filter_flows (auto_apply:true) + resume_swarm (auto_apply:true -> must be forced false!) + navigate_module
		replyJSON := `{
			"action": "reply",
			"thought": "Identified exact 3 audio playback chain flows",
			"reply": "已为你自动筛选出 3 条音频播放链路核心数据包：\n1. ` + "`flow-audio-m3u8`" + ` (GET /api/audio/play-url.m3u8) — 播放列表与签名入口\n2. ` + "`flow-audio-drm`" + ` (POST /api/drm/audio-license) — DRM 音频授权接口\n3. ` + "`flow-audio-chunk`" + ` (GET /chunks/seg01.mp3, audio/mpeg) — 音频流分片",
			"ui_actions": [
				{
					"kind": "filter_flows",
					"label": "筛选 3 条音频播放链路包",
					"description": "在 Flows 面板高亮播放列表、DRM 授权与音频流分片",
					"auto_apply": true,
					"params": {
						"query": "audio|m3u8|drm|mp3",
						"flow_ids": ["flow-audio-m3u8", "flow-audio-drm", "flow-audio-chunk"],
						"reason": "音频播放地址、DRM 授权与 audio/mpeg 媒体流"
					}
				},
				{
					"kind": "resume_swarm",
					"label": "继续 Swarm 追踪音频签名",
					"auto_apply": true,
					"params": {
						"target_roles": ["static-analyst", "dynamic-debugger"],
						"follow_up": "分析 /api/audio/play-url.m3u8 与 /api/drm/audio-license 的签名与解密算法"
					}
				},
				{
					"kind": "navigate_module",
					"label": "前往静态分析定位签名函数",
					"auto_apply": false,
					"params": {"target": "re-static"}
				}
			],
			"next_suggestions": ["查看 flow-audio-drm 的完整请求体和 X-Sign 参数", "定位 libaudiosec.so 中的音频签名函数"]
		}`
		writeGUIMockCompletion(w, replyJSON)
	}))
	defer srv.Close()

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "copilot-s1",
		Name:     "Scenario 1 Mock",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srv.URL,
		APIKey:   "sk-scenario1-secret-123456",
		Model:    "copilot-test-1",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	if err := app.SetActiveAIProfile("copilot-s1"); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}

	var evMu sync.Mutex
	var events []ai.CopilotEvent
	app.events.SetEmitter(func(event string, data ...interface{}) {
		if event != EventAICopilot || len(data) == 0 {
			return
		}
		if ev, ok := data[0].(ai.CopilotEvent); ok {
			evMu.Lock()
			events = append(events, ev)
			evMu.Unlock()
		}
	})

	reply, err := app.SendAICopilotMessage(ai.CopilotChatRequest{
		CaseID:  createdCase.ID,
		Module:  "flows",
		Message: "哪些是音频播放链路相关的包，帮我筛选出来并继续下一步分析",
		Locale:  "zh-CN",
	})
	if err != nil {
		t.Fatalf("SendAICopilotMessage: %v", err)
	}

	// Verify flows_search ran and returned ONLY the 3 audio flows (not analytics/cover.png)
	if len(reply.ToolSteps) != 1 || reply.ToolSteps[0].Tool != "flows_search" || reply.ToolSteps[0].Status != "done" {
		t.Fatalf("expected 1 successful flows_search step, got %+v", reply.ToolSteps)
	}
	var toolOut struct {
		TotalScanned int      `json:"total_scanned"`
		TotalMatched int      `json:"total_matched"`
		FlowIDs      []string `json:"flow_ids"`
	}
	if err := json.Unmarshal([]byte(reply.ToolSteps[0].Output), &toolOut); err != nil {
		t.Fatalf("unmarshal flows_search output: %v", err)
	}
	if toolOut.TotalScanned != 5 || toolOut.TotalMatched != 3 {
		t.Fatalf("expected 3 matched out of 5 scanned, got %d/%d (ids=%v)", toolOut.TotalMatched, toolOut.TotalScanned, toolOut.FlowIDs)
	}
	for _, wantID := range []string{"flow-audio-m3u8", "flow-audio-drm", "flow-audio-chunk"} {
		if !slices.Contains(toolOut.FlowIDs, wantID) {
			t.Errorf("flows_search missing expected audio flow %q (got %v)", wantID, toolOut.FlowIDs)
		}
	}
	for _, noiseID := range []string{"flow-analytics-1", "flow-cover-img"} {
		if slices.Contains(toolOut.FlowIDs, noiseID) {
			t.Errorf("flows_search should NOT match non-audio flow %q", noiseID)
		}
	}

	// Verify live context hydrated the recent flows compact table
	promptMu.Lock()
	p1 := firstTurnPrompt
	p2 := secondTurnPrompt
	promptMu.Unlock()
	if !strings.Contains(p1, "flow-audio-m3u8") || !strings.Contains(p1, "com.example.musicapp") {
		t.Errorf("expected live context to hydrate recent flows and case package_name")
	}
	if !strings.Contains(p2, "flow-audio-drm") {
		t.Errorf("expected second turn prompt to carry flows_search observations")
	}

	// Verify UI actions & AutoApply safety enforcement
	var filterAct, resumeAct, navAct *ai.CopilotUIAction
	for i := range reply.Actions {
		a := &reply.Actions[i]
		switch a.Kind {
		case ai.CopilotActionFilterFlows:
			filterAct = a
		case ai.CopilotActionResumeSwarm:
			resumeAct = a
		case ai.CopilotActionNavigateModule:
			navAct = a
		}
	}
	if filterAct == nil || !filterAct.AutoApply {
		t.Fatalf("expected filter_flows action with auto_apply=true, got %+v", filterAct)
	}
	if resumeAct == nil || resumeAct.AutoApply {
		t.Fatalf("expected resume_swarm action with auto_apply=false (enforced!), got %+v", resumeAct)
	}
	if navAct == nil || navAct.AutoApply {
		t.Fatalf("expected navigate_module action with auto_apply=false, got %+v", navAct)
	}

	// Verify events & persistence
	evMu.Lock()
	evCount := len(events)
	evMu.Unlock()
	if evCount < 4 {
		t.Fatalf("expected >=4 EventAICopilot events (thinking, tool_call, tool_done, done), got %d", evCount)
	}

	sess, err := app.GetAICopilotSession(createdCase.ID)
	if err != nil {
		t.Fatalf("GetAICopilotSession: %v", err)
	}
	if len(sess.Messages) != 2 {
		t.Fatalf("expected 2 persisted messages, got %d", len(sess.Messages))
	}

	// Verify Offline Deterministic Fallback on Scenario 1 (no active AI profile!)
	offlineApp := newTestAICopilotApp(t)
	seedAudioMixedFlows(t, offlineApp)
	offlineReply, err := offlineApp.SendAICopilotMessage(ai.CopilotChatRequest{
		CaseID:  "case-offline-audio",
		Module:  "flows",
		Message: "哪些是音频播放链路相关的包，帮我筛选出来并继续下一步分析",
	})
	if err != nil {
		t.Fatalf("offline SendAICopilotMessage: %v", err)
	}
	if !offlineReply.Fallback {
		t.Fatalf("expected offline Fallback=true")
	}
	foundOfflineFilter := false
	for _, act := range offlineReply.Actions {
		if act.Kind == ai.CopilotActionFilterFlows && act.AutoApply {
			rawIDs, _ := act.Params["flow_ids"].([]string)
			if len(rawIDs) == 3 {
				foundOfflineFilter = true
			}
		}
		if act.Kind == ai.CopilotActionResumeSwarm && act.AutoApply {
			t.Errorf("offline resume_swarm must never auto_apply")
		}
	}
	if !foundOfflineFilter {
		t.Fatalf("expected offline audio fallback to produce auto_apply filter_flows with 3 exact flow_ids, got %+v", offlineReply.Actions)
	}
}

func TestAICopilotScenario2StaticConclusionAndFridaStall(t *testing.T) {
	app := newTestAICopilotApp(t)
	apkPath := createMockAPKWithABI(t, "armeabi-v7a", "libaudiosec.so")

	createdCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "Audio DRM RE Case",
		PackageName: "com.example.musicapp",
		TargetAPK:   apkPath,
		TargetSO:    "libaudiosec.so",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}

	// Seed a persisted SwarmSession with static-analyst completed & dynamic-debugger paused on Frida/ABI blocker.
	swarmDir := filepath.Join(app.capBaseDir(), "ai-swarm")
	if err := os.MkdirAll(swarmDir, 0o700); err != nil {
		t.Fatalf("mkdir ai-swarm: %v", err)
	}
	seededSwarm := ai.SwarmSession{
		ID:          "swarm-audio-1",
		CaseID:      createdCase.ID,
		CaseName:    createdCase.Name,
		Goal:        "Reverse audio playback signing and DRM decryption",
		Status:      ai.SwarmStatusPaused,
		PackageName: "com.example.musicapp",
		TargetAPK:   apkPath,
		TargetSO:    "libaudiosec.so",
		DeviceSerial: "emulator-5554",
		CurrentRound: 2,
		Milestones: map[string]string{
			ai.SwarmMilestoneStaticMapped:    ai.MilestoneStatusVerified,
			ai.SwarmMilestoneDynamicCaptured: ai.MilestoneStatusGap,
		},
		Lanes: []ai.SwarmAgentLane{
			{
				Role:        ai.SwarmRoleStatic,
				Phase:       1,
				Status:      ai.SwarmStatusCompleted,
				GateStatus:  "satisfied",
				Verdict:     "confirmed",
				Conclusion:  "Located native signing entry Java_com_example_music_Signer_signAudio in libaudiosec.so@0x14a80 using HMAC-SHA256 with static salt.",
				KeyFindings: []string{"JNI export libaudiosec.so@0x14a80", "Audio play-url uses HMAC-SHA256"},
			},
			{
				Role:       ai.SwarmRoleDynamic,
				Phase:      2,
				Status:     ai.SwarmStatusPaused,
				GateStatus: "blocked",
				GateReason: "frida-server is not running and APK only provides armeabi-v7a while device is arm64-v8a",
				Error:      "unable to connect to remote frida-server: connection refused",
			},
		},
		Blackboard: []ai.SwarmBlackboardEntry{
			{
				ID:    "bb-1",
				Role:  ai.SwarmRoleStatic,
				Phase: 1,
				Kind:  "symbol",
				Title: "Audio Signer JNI Export",
				Value: "Java_com_example_music_Signer_signAudio @ libaudiosec.so+0x14a80",
			},
		},
		PendingQuestions: []ai.SwarmPendingQuestion{
			{
				Role:     ai.SwarmRoleDynamic,
				Kind:     "blocker",
				Question: "请检查设备上 frida-server 是否启动，并确认 arm64-v8a 设备与 armeabi-v7a APK 的 ABI 匹配。",
			},
		},
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	swarmRaw, _ := json.MarshalIndent(seededSwarm, "", "  ")
	if err := os.WriteFile(filepath.Join(swarmDir, createdCase.ID+".json"), swarmRaw, 0o600); err != nil {
		t.Fatalf("write seeded swarm session: %v", err)
	}

	// Mock ADB & Frida probes deterministically
	setCopilotTestHooks(app, &copilotTestHooks{
		adbFn: func(_ context.Context, serial string, _ time.Duration, args ...string) (string, error) {
			cmd := strings.Join(args, " ")
			switch {
			case strings.HasPrefix(cmd, "devices"):
				return "List of devices attached\nemulator-5554\tdevice product:sdk_gphone64_arm64 model:Pixel_7\n", nil
			case strings.Contains(cmd, "ro.product.cpu.abi "):
				return "arm64-v8a\n", nil
			case strings.Contains(cmd, "ro.product.cpu.abilist"):
				return "arm64-v8a\n", nil
			case strings.Contains(cmd, "ro.product.cpu.abi"):
				return "arm64-v8a\n", nil
			case strings.Contains(cmd, "grep -i frida"):
				return "", nil
			case strings.Contains(cmd, "/data/local/tmp/frida"):
				return "/data/local/tmp/frida-server-16.5.9-android-arm64\n", nil
			case strings.HasPrefix(cmd, "forward --list"):
				return "", nil
			default:
				return "", nil
			}
		},
		fridaServerFn: func(serial string, port int) (*frida.ServerStatus, error) {
			return &frida.ServerStatus{
				Serial:       serial,
				Connected:    true,
				Rooted:       true,
				DeviceABI:    "arm64-v8a",
				Running:      false,
				HostVersion:  "16.5.9",
				VersionMatch: frida.VersionMatchUnknown,
				Port:         port,
				Forwarded:    false,
			}, nil
		},
		fridaStateFn: func() *frida.SessionState {
			return &frida.SessionState{
				Status:     frida.StatusError,
				Running:    false,
				Mode:       frida.ModeSpawn,
				Target:     "com.example.musicapp",
				ErrorCount: 1,
				Error:      "unable to connect to remote frida-server: connection refused",
				Events: []frida.LogEvent{
					{Level: "error", Category: "lifecycle", Message: "failed to attach: connection refused on 127.0.0.1:27042"},
				},
			}
		},
		fridaToolFn: func() frida.ToolchainInfo {
			return frida.ToolchainInfo{
				Driver:       frida.DriverPythonBridge,
				Ready:        true,
				FridaVersion: "16.5.9",
				ADBReady:     true,
			}
		},
	})

	var turn atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch turn.Add(1) {
		case 1:
			writeGUIMockCompletion(w, `{"action":"tool","thought":"Inspect Swarm lanes for static conclusion and dynamic blocker","tool":"swarm_inspect","args":{}}`)
		case 2:
			writeGUIMockCompletion(w, `{"action":"tool","thought":"Inspect Frida runtime and device/APK ABI alignment","tool":"frida_env_check","args":{"serial":"emulator-5554"}}`)
		default:
			replyJSON := `{
				"action": "reply",
				"thought": "Both swarm_inspect and frida_env_check pinpoint the exact cause",
				"reply": "### 1. 静态分析结论\n- ` + "`static-analyst`" + ` 已完成并确认：音频签名入口位于 ` + "`libaudiosec.so@0x14a80`" + ` (` + "`Java_com_example_music_Signer_signAudio`" + `)，算法为 HMAC-SHA256。\n\n### 2. 当前堵点 & 动态调试卡顿原因\n- ` + "`dynamic-debugger`" + ` 当前处于 **paused/blocked**：确实是 **Frida 环境问题**导致：\n  1. 设备 ` + "`emulator-5554`" + ` 上 ` + "`frida-server`" + ` 未运行且无 ` + "`tcp:27042`" + ` 转发；\n  2. 检测到 **ABI 不匹配**（设备仅 ` + "`arm64-v8a`" + `，而目标 APK 仅包含 ` + "`armeabi-v7a`" + `）。",
				"ui_actions": [
					{
						"kind": "check_frida",
						"label": "前往 Frida Studio 启动 Server",
						"description": "检查并启动 frida-server 与 27042 端口转发",
						"auto_apply": false,
						"params": {"package_name": "com.example.musicapp", "mode": "spawn"}
					},
					{
						"kind": "resume_swarm",
						"label": "环境就绪后恢复动态调试 Lane",
						"description": "保留静态分析结论，仅恢复 dynamic-debugger",
						"auto_apply": false,
						"params": {
							"target_roles": ["dynamic-debugger"],
							"follow_up": "frida-server 已启动且 ABI 已处理，请 Hook libaudiosec.so@0x14a80 验证音频签名"
						}
					}
				],
				"next_suggestions": ["帮我生成 libaudiosec.so@0x14a80 的 Frida Hook 脚本"]
			}`
			writeGUIMockCompletion(w, replyJSON)
		}
	}))
	defer srv.Close()

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "copilot-s2",
		Name:     "Scenario 2 Mock",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srv.URL,
		APIKey:   "sk-scenario2-secret-654321",
		Model:    "copilot-test-2",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	if err := app.SetActiveAIProfile("copilot-s2"); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}

	reply, err := app.SendAICopilotMessage(ai.CopilotChatRequest{
		CaseID:       createdCase.ID,
		Module:       "frida",
		DeviceSerial: "emulator-5554",
		Message:      "静态分析的结论是什么，堵在哪了？动态调试卡了吗，是不是frida环境没处理好？",
		Locale:       "zh-CN",
	})
	if err != nil {
		t.Fatalf("SendAICopilotMessage: %v", err)
	}

	if len(reply.ToolSteps) != 2 {
		t.Fatalf("expected 2 tool steps (swarm_inspect + frida_env_check), got %d: %+v", len(reply.ToolSteps), reply.ToolSteps)
	}
	if reply.ToolSteps[0].Tool != "swarm_inspect" || !strings.Contains(reply.ToolSteps[0].Output, "libaudiosec.so@0x14a80") {
		t.Errorf("unexpected swarm_inspect output: %s", reply.ToolSteps[0].Output)
	}
	if reply.ToolSteps[1].Tool != "frida_env_check" {
		t.Errorf("expected second tool frida_env_check, got %s", reply.ToolSteps[1].Tool)
	}
	var fridaOut struct {
		Healthy     bool     `json:"healthy"`
		ABIMismatch bool     `json:"abi_mismatch"`
		DeviceABI   string   `json:"device_abi"`
		APKABIs     []string `json:"apk_abis"`
		Issues      []string `json:"issues"`
	}
	if err := json.Unmarshal([]byte(reply.ToolSteps[1].Output), &fridaOut); err != nil {
		t.Fatalf("unmarshal frida_env_check output: %v", err)
	}
	if fridaOut.Healthy || !fridaOut.ABIMismatch || fridaOut.DeviceABI != "arm64-v8a" || !slices.Contains(fridaOut.APKABIs, "armeabi-v7a") {
		t.Fatalf("unexpected frida_env_check diagnostics: %+v", fridaOut)
	}

	hasCheckFrida, hasResumeSwarm := false, false
	for _, act := range reply.Actions {
		if act.Kind == ai.CopilotActionCheckFrida && !act.AutoApply {
			hasCheckFrida = true
		}
		if act.Kind == ai.CopilotActionResumeSwarm && !act.AutoApply {
			hasResumeSwarm = true
		}
	}
	if !hasCheckFrida || !hasResumeSwarm {
		t.Fatalf("expected check_frida and resume_swarm actions (both auto_apply=false), got %+v", reply.Actions)
	}

	// Verify Scenario 2 deterministic offline fallback as well!
	_ = app.DeleteAIProfile("copilot-s2")
	fbReply, err := app.SendAICopilotMessage(ai.CopilotChatRequest{
		CaseID:       createdCase.ID,
		Module:       "frida",
		DeviceSerial: "emulator-5554",
		Message:      "静态分析的结论是什么，堵在哪了？动态调试卡了吗，是不是frida环境没处理好？",
	})
	if err != nil {
		t.Fatalf("offline scenario 2 failed: %v", err)
	}
	if !fbReply.Fallback {
		t.Fatalf("expected Fallback=true when no active profile")
	}
	if !strings.Contains(fbReply.Content, "libaudiosec.so@0x14a80") || !strings.Contains(fbReply.Content, "frida-server") {
		t.Fatalf("expected offline fallback to include static conclusion & frida-server issue, got:\n%s", fbReply.Content)
	}
}

func TestAICopilotRPCsCancelClearPathTraversalAndRemainingTools(t *testing.T) {
	app := newTestAICopilotApp(t)
	seedAudioMixedFlows(t, app)

	// 1. Path-traversal rejection on Wails RPCs
	for _, bad := range []string{"../escape", "sub/dir", ".."} {
		if _, err := app.GetAICopilotSession(bad); err == nil {
			t.Errorf("GetAICopilotSession(%q) expected error", bad)
		}
		if err := app.ClearAICopilotSession(bad); err == nil {
			t.Errorf("ClearAICopilotSession(%q) expected error", bad)
		}
		if _, err := app.SendAICopilotMessage(ai.CopilotChatRequest{CaseID: bad, Message: "hi"}); err == nil {
			t.Errorf("SendAICopilotMessage(%q) expected error", bad)
		}
	}

	// 2. Verify all remaining Copilot tools directly via handler
	createdCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "Tools Verification Case",
		PackageName: "com.example.tools",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}
	if _, err := app.UpsertRENote(createdCase.ID, notes.UpsertNoteRequest{
		Title:    "Audio Sign Note",
		Category: notes.NoteCategoryFinding,
		Content:  "Found key derivation in JNI_OnLoad",
	}); err != nil {
		t.Fatalf("UpsertRENote: %v", err)
	}
	wsDir, err := app.workspaceDirForCase(createdCase.ID)
	if err != nil {
		t.Fatalf("workspaceDirForCase: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(wsDir, "scripts"), 0o700); err != nil {
		t.Fatalf("mkdir scripts: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "scripts", "hook_audio.js"), []byte("console.log('audio hook ready');\n"), 0o600); err != nil {
		t.Fatalf("write hook script: %v", err)
	}

	setCaptureDoctorHooks(app, &captureDoctorHooks{
		probeFn: func(_ context.Context, serial string) (*CaptureDiagSnapshot, error) {
			return &CaptureDiagSnapshot{
				DeviceSerial:   serial,
				ProxyRunning:   true,
				OverallHealthy: true,
				TotalFlows:     5,
			}, nil
		},
	})

	req := ai.CopilotChatRequest{CaseID: createdCase.ID, Module: "flows", DeviceSerial: "dev-1"}
	toolCtx := newAgentToolContext(ai.AgentRunRequest{CaseID: createdCase.ID, DeviceSerial: "dev-1"})
	handler := app.makeCopilotToolHandler(toolCtx, req)

	// flow_detail (verifies Bearer secret is redacted!)
	detailOut, err := handler(context.Background(), ai.AgentToolCall{Tool: "flow_detail", Args: map[string]any{"flow_id": "flow-audio-m3u8"}})
	if err != nil {
		t.Fatalf("flow_detail tool: %v", err)
	}
	if strings.Contains(detailOut, "super-secret-jwt-token-xyz") {
		t.Fatalf("flow_detail leaked Authorization bearer token: %s", detailOut)
	}
	if !strings.Contains(detailOut, "/api/audio/play-url.m3u8") {
		t.Fatalf("flow_detail missing path: %s", detailOut)
	}

	// probe_capture (real 8-point ProbeDeviceCapture)
	probeOut, err := handler(context.Background(), ai.AgentToolCall{Tool: "probe_capture", Args: map[string]any{"device_serial": "dev-1"}})
	if err != nil || !strings.Contains(probeOut, `"checks"`) || !strings.Contains(probeOut, `"total_flows":5`) {
		t.Fatalf("probe_capture failed: out=%s err=%v", probeOut, err)
	}

	// list_workspace_files & read_workspace_file
	listOut, err := handler(context.Background(), ai.AgentToolCall{Tool: "list_workspace_files", Args: map[string]any{"path": "scripts"}})
	if err != nil || !strings.Contains(listOut, "hook_audio.js") {
		t.Fatalf("list_workspace_files failed: out=%s err=%v", listOut, err)
	}
	readOut, err := handler(context.Background(), ai.AgentToolCall{Tool: "read_workspace_file", Args: map[string]any{"path": "scripts/hook_audio.js"}})
	if err != nil || !strings.Contains(readOut, "audio hook ready") {
		t.Fatalf("read_workspace_file failed: out=%s err=%v", readOut, err)
	}

	// read_case_notes
	notesOut, err := handler(context.Background(), ai.AgentToolCall{Tool: "read_case_notes", Args: map[string]any{}})
	if err != nil || !strings.Contains(notesOut, "JNI_OnLoad") {
		t.Fatalf("read_case_notes failed: out=%s err=%v", notesOut, err)
	}

	// gateway_status
	gwOut, err := handler(context.Background(), ai.AgentToolCall{Tool: "gateway_status", Args: map[string]any{}})
	if err != nil || !strings.Contains(gwOut, `"route_total"`) {
		t.Fatalf("gateway_status failed: out=%s err=%v", gwOut, err)
	}

	// 3. CancelAICopilot mid-flight against a slow mock HTTP server
	inRequest := make(chan struct{})
	stopSlow := make(chan struct{})
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-inRequest:
		default:
			close(inRequest)
		}
		select {
		case <-r.Context().Done():
		case <-stopSlow:
		}
	}))
	defer func() {
		close(stopSlow)
		slowSrv.CloseClientConnections()
		slowSrv.Close()
	}()

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "slow-prof",
		Name:     "Slow Mock",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  slowSrv.URL,
		APIKey:   "sk-slow-12345678",
		Model:    "slow-v1",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile slow: %v", err)
	}
	_ = app.SetActiveAIProfile("slow-prof")

	var sendErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, sendErr = app.SendAICopilotMessage(ai.CopilotChatRequest{
			CaseID:  createdCase.ID,
			Module:  "flows",
			Message: "wait for cancel",
		})
	}()
	<-inRequest
	cancelled, err := app.CancelAICopilot(createdCase.ID)
	if err != nil || !cancelled {
		t.Fatalf("CancelAICopilot expected (true, nil), got (%v, %v)", cancelled, err)
	}
	wg.Wait()
	if sendErr == nil {
		t.Fatalf("expected error from cancelled SendAICopilotMessage")
	}

	// 4. ClearAICopilotSession
	if err := app.ClearAICopilotSession(createdCase.ID); err != nil {
		t.Fatalf("ClearAICopilotSession: %v", err)
	}
	cleared, err := app.GetAICopilotSession(createdCase.ID)
	if err != nil || len(cleared.Messages) != 0 {
		t.Fatalf("expected empty session after ClearAICopilotSession, got %+v err=%v", cleared, err)
	}
}
