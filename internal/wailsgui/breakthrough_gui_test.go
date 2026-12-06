package wailsgui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/store/sqlite"
	"github.com/overkazaf/cap/internal/types"
)

func newTestBreakthroughApp(t *testing.T) *App {
	t.Helper()
	app := newTestNotesApp(t)
	st, err := sqlite.New(filepath.Join(app.certDir, "breakthrough-flows.db"))
	if err != nil {
		t.Fatalf("sqlite.New: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	app.store = st
	return app
}

func seedRealisticAudioFlows(t *testing.T, app *App) (audioInfoID, playURLID, telemetryID, assetID, err404ID string) {
	t.Helper()
	baseTime := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	const (
		sharedHash = "8f4b2e19c0a3d5f7e6b1a2c3d4e5f607"
		sigMD5     = "e10adc3949ba59abbe56e057f20f883e"
		keyMD5     = "5d41402abc4b2a76b9719d911017c592"
		xSignSHA   = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
	)

	audioInfoID = "flow-audio-info-01"
	playURLID = "flow-play-url-02"
	telemetryID = "flow-telemetry-03"
	assetID = "flow-cover-img-04"
	err404ID = "flow-broken-404-05"

	flows := []*types.Flow{
		{
			ID:        audioInfoID,
			Timestamp: baseTime,
			Method:    "GET",
			Host:      "gateway.music-demo.example",
			Path:      "/v1/union/audio_info",
			URL:       "https://gateway.music-demo.example/v1/union/audio_info?album_audio_id=987654321&appid=1005&clienttime=1770000100&signature=" + keyMD5,
			ReqHeaders: map[string]string{
				"User-Agent":    "Android14-MusicApp/12.4.0 okhttp/4.12.0",
				"Authorization": "Bearer secret-jwt-token-must-redact-998877",
			},
			Status:       200,
			RespBodyType: "application/json",
			RespHeaders:  map[string]string{"Content-Type": "application/json; charset=utf-8"},
			RespBody: []byte(`{
				"err_code": 0,
				"status": 1,
				"data": {
					"album_id": "445566",
					"audio_name": "Lossless Track",
					"hash": "` + sharedHash + `"
				}
			}`),
			LatencyMs: 62,
		},
		{
			ID:        playURLID,
			Timestamp: baseTime.Add(2 * time.Second),
			Method:    "GET",
			Host:      "tracker.music-demo.example",
			Path:      "/v5/url",
			URL:       "https://tracker.music-demo.example/v5/url?album_audio_id=987654321&appid=1005&behavior=play&clienttime=1770000102&hash=" + sharedHash + "&key=" + keyMD5 + "&mid=device-mid-9911&signature=" + sigMD5,
			ReqHeaders: map[string]string{
				"User-Agent":    "Android14-MusicApp/12.4.0 okhttp/4.12.0",
				"Authorization": "Bearer secret-jwt-token-must-redact-998877",
				"X-Sign":        xSignSHA,
				"Cookie":        "session_id=sess_super_secret_token_8877; dfid=dfid_device_fp_1122",
				"Host":          "tracker.music-demo.example",
				"Connection":    "keep-alive",
			},
			Status:       200,
			RespBodyType: "application/json",
			RespHeaders:  map[string]string{"Content-Type": "application/json; charset=utf-8"},
			RespBody: []byte(`{
				"status": 1,
				"err_code": 0,
				"url": ["https://cdn.music-demo.example/stream/track_320.mp3"],
				"backup_url": ["https://cdn2.music-demo.example/stream/track_320.mp3"],
				"bitRate": 320,
				"extName": "mp3",
				"fileSize": 9821344
			}`),
			LatencyMs: 85,
		},
		{
			ID:        telemetryID,
			Timestamp: baseTime.Add(3 * time.Second),
			Method:    "POST",
			Host:      "analytics.music-demo.example",
			Path:      "/v2/telemetry/logreport",
			URL:       "https://analytics.music-demo.example/v2/telemetry/logreport?event=play_click",
			ReqHeaders: map[string]string{
				"User-Agent": "Android14-MusicApp/12.4.0 okhttp/4.12.0",
			},
			ReqBody:      []byte(`{"event":"play_click","ts":1770000103}`),
			Status:       200,
			RespBodyType: "application/json",
			RespBody:     []byte(`{"ok":true}`),
			LatencyMs:    21,
		},
		{
			ID:           assetID,
			Timestamp:    baseTime.Add(4 * time.Second),
			Method:       "GET",
			Host:         "img.music-demo.example",
			Path:         "/static/album/cover_445566.png",
			URL:          "https://img.music-demo.example/static/album/cover_445566.png",
			Status:       200,
			RespBodyType: "image/png",
			RespBody:     []byte{0x89, 0x50, 0x4e, 0x47},
			LatencyMs:    18,
		},
		{
			ID:           err404ID,
			Timestamp:    baseTime.Add(5 * time.Second),
			Method:       "GET",
			Host:         "tracker.music-demo.example",
			Path:         "/v5/url/deprecated",
			URL:          "https://tracker.music-demo.example/v5/url/deprecated?hash=" + sharedHash,
			Status:       404,
			RespBodyType: "application/json",
			RespBody:     []byte(`{"status":0,"error":"not found"}`),
			LatencyMs:    15,
		},
	}

	for _, f := range flows {
		if err := app.store.SaveFlow(f); err != nil {
			t.Fatalf("SaveFlow(%s): %v", f.ID, err)
		}
	}
	return audioInfoID, playURLID, telemetryID, assetID, err404ID
}

func TestDiscoverBreakthroughFlows_AIAndOfflineFallback(t *testing.T) {
	app := newTestBreakthroughApp(t)
	audioInfoID, playURLID, telemetryID, _, err404ID := seedRealisticAudioFlows(t, app)

	// Input validation & traversal guardrails.
	if _, err := app.DiscoverBreakthroughFlows(BreakthroughDiscoverRequest{Goal: "   "}); err == nil {
		t.Fatal("expected empty goal error")
	}
	if _, err := app.DiscoverBreakthroughFlows(BreakthroughDiscoverRequest{CaseID: "../escape", Goal: "find audio url"}); err == nil {
		t.Fatal("expected traversal case_id to be rejected")
	}

	// 1. Offline deterministic fallback (no AI profile configured).
	offlineRes, err := app.DiscoverBreakthroughFlows(BreakthroughDiscoverRequest{
		Goal:           "找到获取无损音乐播放地址 mp3/flac url 的核心签名接口",
		TargetPlatform: "android",
		MaxCandidates:  5,
		Locale:         "zh-CN",
	})
	if err != nil {
		t.Fatalf("DiscoverBreakthroughFlows(offline): %v", err)
	}
	if !offlineRes.Fallback {
		t.Fatalf("expected Fallback=true when no AI profile configured")
	}
	if offlineRes.TotalScanned != 5 {
		t.Fatalf("TotalScanned = %d, want 5", offlineRes.TotalScanned)
	}
	if len(offlineRes.Candidates) < 2 {
		t.Fatalf("expected at least 2 candidates, got %+v", offlineRes.Candidates)
	}
	if offlineRes.Candidates[0].FlowID != playURLID || offlineRes.Candidates[0].Role != "primary" {
		t.Fatalf("expected top candidate %s (primary), got %+v", playURLID, offlineRes.Candidates[0])
	}
	// Verify /v1/union/audio_info is ranked ahead of telemetry and 404.
	idxInfo, idxTel, idx404 := -1, -1, -1
	for i, c := range offlineRes.Candidates {
		switch c.FlowID {
		case audioInfoID:
			idxInfo = i
		case telemetryID:
			idxTel = i
		case err404ID:
			idx404 = i
		}
	}
	if idxInfo == -1 {
		t.Fatalf("expected prerequisite %s in candidates, got %+v", audioInfoID, offlineRes.Candidates)
	}
	if offlineRes.Candidates[idxInfo].Role != "prerequisite" {
		t.Fatalf("expected %s role=prerequisite, got %q", audioInfoID, offlineRes.Candidates[idxInfo].Role)
	}
	if idxTel != -1 && idxTel < idxInfo {
		t.Fatalf("expected telemetry (%d) ranked below audio_info (%d)", idxTel, idxInfo)
	}
	if idx404 != -1 && idx404 < idxInfo {
		t.Fatalf("expected 404 (%d) ranked below audio_info (%d)", idx404, idxInfo)
	}

	// 2. ScopedOnly test: case scoped to tracker.music-demo.example narrows scan;
	// non-matching scoped domain cleanly falls back to full 5 flows.
	scopedCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:          "Music Scoped Case",
		ScopedDomains: []string{"tracker.music-demo.example"},
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}
	scopedRes, err := app.DiscoverBreakthroughFlows(BreakthroughDiscoverRequest{
		CaseID:     scopedCase.ID,
		Goal:       "find audio playback url",
		ScopedOnly: true,
	})
	if err != nil {
		t.Fatalf("DiscoverBreakthroughFlows(scoped): %v", err)
	}
	if scopedRes.TotalScanned != 2 {
		t.Fatalf("expected TotalScanned=2 for tracker scope, got %d", scopedRes.TotalScanned)
	}

	emptyScopeCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:          "Unmatched Scope Case",
		ScopedDomains: []string{"unmatched.other.example"},
	})
	if err != nil {
		t.Fatalf("UpsertRECase(emptyScope): %v", err)
	}
	fallbackScopeRes, err := app.DiscoverBreakthroughFlows(BreakthroughDiscoverRequest{
		CaseID:     emptyScopeCase.ID,
		Goal:       "find audio playback url",
		ScopedOnly: true,
	})
	if err != nil {
		t.Fatalf("DiscoverBreakthroughFlows(fallbackScope): %v", err)
	}
	if fallbackScopeRes.TotalScanned != 5 {
		t.Fatalf("expected fallback to full 5 flows when scoped subset is empty, got %d", fallbackScopeRes.TotalScanned)
	}

	// 3. Live mock AI httptest.Server: filters hallucinated flow IDs, redacts secrets, records telemetry!
	const testAPIKey = "sk-breakthrough-secret-991122"
	var (
		mu              sync.Mutex
		callCount       int
		capturedPrompts []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reqBody struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		userMsg := ""
		for _, m := range reqBody.Messages {
			if m.Role == "user" {
				userMsg = m.Content
			}
		}

		mu.Lock()
		callCount++
		cur := callCount
		capturedPrompts = append(capturedPrompts, userMsg)
		mu.Unlock()

		var content string
		if cur == 1 {
			payload, _ := json.Marshal(map[string]any{
				"summary":         "AI identified /v5/url as primary playback endpoint with /v1/union/audio_info prerequisite.",
				"chain_narrative": "Call /v1/union/audio_info to resolve hash, then sign and call /v5/url.",
				"candidates": []map[string]any{
					{
						"flow_id":         "flow-hallucinated-999",
						"role":            "primary",
						"confidence":      99,
						"reason":          "Invented fake flow that MUST be dropped",
						"matched_signals": []string{"fake"},
					},
					{
						"flow_id":         playURLID,
						"role":            "primary",
						"confidence":      96,
						"reason":          "Signed playback endpoint returning MP3 stream URL (leaked " + testAPIKey + ")",
						"matched_signals": []string{"sign:signature,key", "resp:url"},
					},
					{
						"flow_id":         audioInfoID,
						"role":            "prerequisite",
						"confidence":      88,
						"reason":          "Supplies audio hash required by /v5/url",
						"matched_signals": []string{"feeds:hash"},
					},
				},
			})
			content = string(payload)
		} else {
			// Call 2: AI returns ONLY hallucinated flow IDs -> must fall back cleanly to deterministic candidates!
			payload, _ := json.Marshal(map[string]any{
				"summary": "All bogus IDs",
				"candidates": []map[string]any{
					{"flow_id": "nonexistent-flow-abc", "role": "primary", "confidence": 95, "reason": "hallucinated"},
				},
			})
			content = string(payload)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-bt-discover",
			"object":  "chat.completion",
			"created": 1700000000,
			"model":   "gpt-4.1-mini",
			"choices": []map[string]any{
				{
					"index":         0,
					"message":       map[string]any{"role": "assistant", "content": content},
					"finish_reason": "stop",
				},
			},
			"usage": map[string]any{
				"prompt_tokens":     320,
				"completion_tokens": 110,
				"total_tokens":      430,
			},
		})
	}))
	defer srv.Close()

	aiMgr, err := app.ensureAIManager()
	if err != nil {
		t.Fatalf("ensureAIManager: %v", err)
	}
	if _, err := aiMgr.UpsertProfile(ai.ProviderConfig{
		ID:       "p-breakthrough",
		Name:     "Breakthrough Mock",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  srv.URL + "/v1",
		Model:    "gpt-4.1-mini",
		APIKey:   testAPIKey,
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	if err := aiMgr.SetActiveProfile("p-breakthrough"); err != nil {
		t.Fatalf("SetActiveProfile: %v", err)
	}

	aiRes, err := app.DiscoverBreakthroughFlows(BreakthroughDiscoverRequest{
		CaseID:         scopedCase.ID,
		Goal:           "get lossless audio stream playback url",
		TargetPlatform: "android",
		Locale:         "en",
	})
	if err != nil {
		t.Fatalf("DiscoverBreakthroughFlows(AI): %v", err)
	}
	if aiRes.Fallback {
		t.Fatalf("expected Fallback=false for valid AI response")
	}
	if aiRes.Model != "gpt-4.1-mini" {
		t.Fatalf("Model = %q, want gpt-4.1-mini", aiRes.Model)
	}
	if len(aiRes.Candidates) != 2 {
		t.Fatalf("expected 2 verified candidates (hallucinated dropped), got %+v", aiRes.Candidates)
	}
	if aiRes.Candidates[0].FlowID != playURLID || aiRes.Candidates[1].FlowID != audioInfoID {
		t.Fatalf("unexpected verified candidate order: %+v", aiRes.Candidates)
	}
	if strings.Contains(aiRes.Candidates[0].Reason, testAPIKey) {
		t.Fatalf("expected literal API key redacted from AI candidate reason, got %q", aiRes.Candidates[0].Reason)
	}
	if aiRes.Candidates[0].Host != "tracker.music-demo.example" || aiRes.Candidates[0].Path != "/v5/url" {
		t.Fatalf("expected candidate hydrated from real store flow, got %+v", aiRes.Candidates[0])
	}

	// Verify UsageStore recorded Scope="breakthrough".
	usage := aiMgr.GetUsageSummary(scopedCase.ID, 10)
	foundUsage := false
	for _, rec := range usage.Recent {
		if rec.Scope == "breakthrough" && rec.PromptTokens == 320 && rec.CompletionTokens == 110 && rec.Success {
			foundUsage = true
			break
		}
	}
	if !foundUsage {
		t.Fatalf("expected breakthrough usage record in UsageStore, recent=%+v", usage.Recent)
	}

	// Call 2: All AI flow IDs hallucinated -> deterministic fallback kicks in cleanly.
	hallucinatedFallback, err := app.DiscoverBreakthroughFlows(BreakthroughDiscoverRequest{
		CaseID:         scopedCase.ID,
		Goal:           "get audio playback url",
		TargetPlatform: "android",
	})
	if err != nil {
		t.Fatalf("DiscoverBreakthroughFlows(hallucinated fallback): %v", err)
	}
	if !hallucinatedFallback.Fallback || len(hallucinatedFallback.Candidates) == 0 {
		t.Fatalf("expected clean deterministic fallback when AI outputs 0 valid flow IDs, got %+v", hallucinatedFallback)
	}
	if hallucinatedFallback.Candidates[0].FlowID != playURLID {
		t.Fatalf("expected deterministic fallback top flow %s, got %+v", playURLID, hallucinatedFallback.Candidates[0])
	}
}

func TestAnalyzeBreakthroughFlow_DossierPersistenceAndFridaDraft(t *testing.T) {
	app := newTestBreakthroughApp(t)
	audioInfoID, playURLID, _, _, _ := seedRealisticAudioFlows(t, app)

	// Create a unified Workspace Case so workspace evidence copy is also verified!
	ws, err := app.CreateWorkspace(CreateWorkspaceRequest{
		Name:        "MusicLab Breakthrough Case",
		PackageName: "com.demo.musiclab",
		TargetSO:    "libkugousign.so",
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}

	// Verify GetActiveBreakthroughDossier returns (nil, nil) before any analysis.
	initial, err := app.GetActiveBreakthroughDossier(ws.ID)
	if err != nil || initial != nil {
		t.Fatalf("expected (nil, nil) before analysis, got dossier=%+v err=%v", initial, err)
	}

	// Run deterministic anatomy on /v5/url (no AI profile configured yet).
	dossier, err := app.AnalyzeBreakthroughFlow(BreakthroughAnalyzeRequest{
		CaseID:         ws.ID,
		FlowID:         playURLID,
		Goal:           "Break through /v5/url playback signature & reproduce MP3 stream URL",
		TargetPlatform: "android",
		Locale:         "en",
	})
	if err != nil {
		t.Fatalf("AnalyzeBreakthroughFlow: %v", err)
	}
	if !dossier.Fallback {
		t.Fatalf("expected Fallback=true without AI profile")
	}
	if dossier.FlowID != playURLID || dossier.Path != "/v5/url" || dossier.Status != 200 {
		t.Fatalf("unexpected dossier header: %+v", dossier)
	}

	// 1. Verify prerequisite sibling detection: audio_info.data.hash -> query.hash.
	foundPrereq := false
	for _, h := range dossier.PrerequisiteHints {
		if h.FlowID == audioInfoID && strings.EqualFold(h.FeedsInto, "hash") && strings.Contains(h.Field, "hash") {
			foundPrereq = true
			break
		}
	}
	if !foundPrereq {
		t.Fatalf("expected prerequisite hint from %s feeding hash, got %+v", audioInfoID, dossier.PrerequisiteHints)
	}

	// 2. Verify parameter classification across query, header, and cookie.
	paramByKey := make(map[string]BreakthroughParam, len(dossier.Params))
	for _, p := range dossier.Params {
		paramByKey[p.Location+":"+strings.ToLower(p.Name)] = p
	}
	checkCat := func(key, wantCat string) {
		t.Helper()
		p, ok := paramByKey[key]
		if !ok {
			t.Fatalf("missing expected parameter %q; got params=%+v", key, dossier.Params)
		}
		if p.Category != wantCat {
			t.Fatalf("param %q category = %q, want %q (param=%+v)", key, p.Category, wantCat, p)
		}
	}
	checkCat("query:signature", "signature")
	checkCat("query:key", "signature")
	checkCat("query:clienttime", "signature")
	checkCat("header:x-sign", "signature")
	checkCat("query:hash", "dynamic_business")
	checkCat("query:album_audio_id", "dynamic_business")
	checkCat("header:authorization", "auth_session")
	checkCat("cookie:session_id", "auth_session")
	checkCat("header:user-agent", "device_env")
	checkCat("query:mid", "device_env")
	checkCat("cookie:dfid", "device_env")

	// Transport headers like Host and Connection must NOT pollute business headers.
	if _, hasHost := paramByKey["header:host"]; hasHost {
		t.Fatalf("transport header Host should be filtered out")
	}
	if _, hasConn := paramByKey["header:connection"]; hasConn {
		t.Fatalf("transport header Connection should be filtered out")
	}
	// Auth preview must be masked (never raw secret token).
	if strings.Contains(paramByKey["header:authorization"].SamplePreview, "secret-jwt-token-must-redact") {
		t.Fatalf("expected Authorization preview masked, got %q", paramByKey["header:authorization"].SamplePreview)
	}
	// Signature suspected algo should recognize 32-char MD5/HMAC-MD5.
	if !strings.Contains(strings.ToUpper(paramByKey["query:signature"].SuspectedAlgo), "MD5") {
		t.Fatalf("expected MD5 suspected algo for signature, got %q", paramByKey["query:signature"].SuspectedAlgo)
	}

	// 3. Verify response analysis & concrete Success Oracle.
	if dossier.ResponseAnalysis.StatusCode != 200 || len(dossier.ResponseAnalysis.KeyFields) < 3 {
		t.Fatalf("unexpected response analysis: %+v", dossier.ResponseAnalysis)
	}
	oracle := dossier.ResponseAnalysis.SuccessOracle
	if !strings.Contains(oracle, "HTTP 200") || !strings.Contains(oracle, "json.status == 1") || !strings.Contains(oracle, "url") {
		t.Fatalf("unexpected SuccessOracle: %q", oracle)
	}

	// 4. Verify Static Blueprint & Android Frida Script Draft.
	if dossier.StaticBlueprint.RecommendedModule != "re-static" {
		t.Fatalf("expected re-static recommended module for Android, got %q", dossier.StaticBlueprint.RecommendedModule)
	}
	joinedKeywords := strings.Join(dossier.StaticBlueprint.SearchKeywords, " ")
	if !strings.Contains(joinedKeywords, "/v5/url") || !strings.Contains(joinedKeywords, "signature") {
		t.Fatalf("expected /v5/url and signature in StaticBlueprint.SearchKeywords, got %v", dossier.StaticBlueprint.SearchKeywords)
	}
	if dossier.DynamicBlueprint.RecommendedMode != "launch_attach" {
		t.Fatalf("expected launch_attach mode for Android, got %q", dossier.DynamicBlueprint.RecommendedMode)
	}
	if !strings.Contains(dossier.DynamicBlueprint.FridaScriptDraft, "Java.perform") ||
		!strings.Contains(dossier.DynamicBlueprint.FridaScriptDraft, "okhttp3.OkHttpClient") ||
		!strings.Contains(dossier.DynamicBlueprint.FridaScriptDraft, "/v5/url") ||
		!strings.Contains(dossier.DynamicBlueprint.FridaScriptDraft, "signature") {
		t.Fatalf("unexpected Android Frida script draft:\n%s", dossier.DynamicBlueprint.FridaScriptDraft)
	}
	if !strings.Contains(dossier.DynamicBlueprint.WebHookSnippet, "window.fetch") ||
		!strings.Contains(dossier.DynamicBlueprint.WebHookSnippet, "XMLHttpRequest") {
		t.Fatalf("expected valid WebHookSnippet, got:\n%s", dossier.DynamicBlueprint.WebHookSnippet)
	}
	if !strings.Contains(dossier.SwarmGoalPrompt, "/v5/url") || !strings.Contains(dossier.SwarmGoalPrompt, "libkugousign.so") {
		t.Fatalf("expected SwarmGoalPrompt to cite endpoint and TargetSO, got:\n%s", dossier.SwarmGoalPrompt)
	}

	// 5. Verify atomic 0600 persistence, workspace evidence copy, and GetActiveBreakthroughDossier roundtrip.
	if dossier.SavedPath == "" {
		t.Fatalf("expected non-empty SavedPath")
	}
	fi, err := os.Stat(dossier.SavedPath)
	if err != nil {
		t.Fatalf("stat SavedPath: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("SavedPath mode = %#o, want 0600", fi.Mode().Perm())
	}

	wsEvidencePath := filepath.Join(ws.WorkspaceDir, "evidence", "breakthrough-"+sanitizeFridaFileSlug(playURLID)+".json")
	if _, err := os.Stat(wsEvidencePath); err != nil {
		t.Fatalf("expected workspace evidence copy at %s: %v", wsEvidencePath, err)
	}

	loaded, err := app.GetActiveBreakthroughDossier(ws.ID)
	if err != nil || loaded == nil {
		t.Fatalf("GetActiveBreakthroughDossier: err=%v loaded=%+v", err, loaded)
	}
	if loaded.ID != dossier.ID || loaded.FlowID != playURLID || len(loaded.Params) != len(dossier.Params) {
		t.Fatalf("roundtrip dossier mismatch: got %+v", loaded)
	}

	// 6. Verify iOS and Web platform blueprints generate platform-tailored hook scripts.
	iosDossier, err := app.AnalyzeBreakthroughFlow(BreakthroughAnalyzeRequest{
		CaseID:         ws.ID,
		FlowID:         playURLID,
		TargetPlatform: "ios",
	})
	if err != nil {
		t.Fatalf("AnalyzeBreakthroughFlow(ios): %v", err)
	}
	if !strings.Contains(iosDossier.DynamicBlueprint.FridaScriptDraft, "ObjC.available") ||
		!strings.Contains(iosDossier.DynamicBlueprint.FridaScriptDraft, "NSURLSession") {
		t.Fatalf("expected ObjC NSURLSession hook for iOS, got:\n%s", iosDossier.DynamicBlueprint.FridaScriptDraft)
	}

	webDossier, err := app.AnalyzeBreakthroughFlow(BreakthroughAnalyzeRequest{
		CaseID:         ws.ID,
		FlowID:         playURLID,
		TargetPlatform: "web",
	})
	if err != nil {
		t.Fatalf("AnalyzeBreakthroughFlow(web): %v", err)
	}
	if webDossier.DynamicBlueprint.RecommendedMode != "rules_js_hook" || webDossier.StaticBlueprint.RecommendedModule != "recon" {
		t.Fatalf("unexpected web modes: dyn=%q static=%q", webDossier.DynamicBlueprint.RecommendedMode, webDossier.StaticBlueprint.RecommendedModule)
	}

	// 7. Verify AI enrichment safely merges on top of deterministic ground truth without losing params.
	const enrichKey = "sk-analyze-secret-554433"
	aiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload, _ := json.Marshal(map[string]any{
			"business_summary": "AI confirmed /v5/url resolves signed MP3 playback URLs via MD5(salt + sorted_query + salt).",
			"param_enrichments": []map[string]any{
				{
					"location":       "query",
					"name":           "signature",
					"category":       "signature",
					"suspected_algo": "MD5(salt + sorted_params + salt)",
					"description":    "Primary request signature computed in libkugousign.so (key=" + enrichKey + ")",
					"confidence":     97,
				},
			},
			"response_summary": "Returns direct CDN MP3 stream array when status == 1.",
			"success_oracle":   `HTTP 200 && json.status == 1 && json.url != ""`,
			"static_blueprint": map[string]any{
				"strategy":           "Cross-reference /v5/url in JADX then trace JNI signature bridge.",
				"search_keywords":    []string{"libkugousign.so", "nativeCalcSignature"},
				"target_hints":       []string{"com.demo.musiclab.net.SignInterceptor"},
				"native_hints":       []string{"libkugousign.so!JNI_OnLoad"},
				"recommended_module": "trace",
			},
			"dynamic_blueprint": map[string]any{
				"strategy":             "Hook SignInterceptor.signRequest and dump plaintext pre-image.",
				"recommended_mode":     "launch_attach",
				"hook_targets":         []string{"com.demo.musiclab.net.SignInterceptor.signRequest"},
				"frida_script_draft":   "Java.perform(function () { const S = Java.use('com.demo.musiclab.net.SignInterceptor'); send({ cap_cat: 'breakthrough', target: '/v5/url' }); });",
				"web_hook_snippet":     "window.fetch = function(u){ console.log('/v5/url', u); };",
				"expected_log_signals": []string{"[cap:breakthrough] SignInterceptor.signRequest"},
			},
			"swarm_goal_prompt": "Reverse libkugousign.so signature for GET /v5/url and deploy verified Gateway signer.",
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-bt-analyze",
			"object":  "chat.completion",
			"created": 1700000000,
			"model":   "gpt-4.1-mini",
			"choices": []map[string]any{
				{"index": 0, "message": map[string]any{"role": "assistant", "content": string(payload)}, "finish_reason": "stop"},
			},
			"usage": map[string]any{"prompt_tokens": 410, "completion_tokens": 180, "total_tokens": 590},
		})
	}))
	defer aiSrv.Close()

	aiMgr, err := app.ensureAIManager()
	if err != nil {
		t.Fatalf("ensureAIManager: %v", err)
	}
	if _, err := aiMgr.UpsertProfile(ai.ProviderConfig{
		ID:       "p-bt-analyze",
		Name:     "Analyze Mock",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  aiSrv.URL + "/v1",
		Model:    "gpt-4.1-mini",
		APIKey:   enrichKey,
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	if err := aiMgr.SetActiveProfile("p-bt-analyze"); err != nil {
		t.Fatalf("SetActiveProfile: %v", err)
	}

	aiDossier, err := app.AnalyzeBreakthroughFlow(BreakthroughAnalyzeRequest{
		CaseID:         ws.ID,
		FlowID:         playURLID,
		Goal:           "Break through /v5/url playback signature",
		TargetPlatform: "android",
		Locale:         "en",
	})
	if err != nil {
		t.Fatalf("AnalyzeBreakthroughFlow(AI): %v", err)
	}
	if aiDossier.Fallback || aiDossier.Model != "gpt-4.1-mini" {
		t.Fatalf("expected AI enriched dossier, got fallback=%v model=%q", aiDossier.Fallback, aiDossier.Model)
	}
	if len(aiDossier.Params) != len(dossier.Params) {
		t.Fatalf("AI enrichment must preserve all %d deterministic params, got %d", len(dossier.Params), len(aiDossier.Params))
	}
	foundEnrichedSig := false
	for _, p := range aiDossier.Params {
		if p.Location == "query" && p.Name == "signature" {
			foundEnrichedSig = true
			if !strings.Contains(p.SuspectedAlgo, "sorted_params") {
				t.Fatalf("expected AI suspected_algo merged, got %q", p.SuspectedAlgo)
			}
			if strings.Contains(p.Description, enrichKey) {
				t.Fatalf("expected API key redacted from param description, got %q", p.Description)
			}
		}
	}
	if !foundEnrichedSig {
		t.Fatalf("missing query.signature after AI merge")
	}
	if !strings.Contains(aiDossier.DynamicBlueprint.FridaScriptDraft, "SignInterceptor") {
		t.Fatalf("expected AI-refined Frida script, got %q", aiDossier.DynamicBlueprint.FridaScriptDraft)
	}
	if !strings.Contains(strings.Join(aiDossier.StaticBlueprint.SearchKeywords, " "), "/v5/url") ||
		!strings.Contains(strings.Join(aiDossier.StaticBlueprint.SearchKeywords, " "), "nativeCalcSignature") {
		t.Fatalf("expected deterministic + AI static keywords merged, got %v", aiDossier.StaticBlueprint.SearchKeywords)
	}
}

func TestPinBreakthroughToBlackboard(t *testing.T) {
	app := newTestBreakthroughApp(t)
	_, playURLID, _, _, _ := seedRealisticAudioFlows(t, app)

	// Reject traversal case IDs.
	if _, err := app.PinBreakthroughToBlackboard("../evil-case", playURLID); err == nil {
		t.Fatal("expected traversal case_id rejected")
	}

	// Create a Case (without pre-analyzing) so PinBreakthroughToBlackboard exercises
	// deterministic auto-analysis + Note + API Artifact + 3D Blackboard traffic pin!
	c, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "Pin Breakthrough Case",
		PackageName: "com.demo.musiclab",
		TargetSO:    "libkugousign.so",
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}

	pinRes, err := app.PinBreakthroughToBlackboard(c.ID, playURLID)
	if err != nil {
		t.Fatalf("PinBreakthroughToBlackboard: %v", err)
	}
	if pinRes.CaseID != c.ID || pinRes.FlowID != playURLID {
		t.Fatalf("unexpected pinRes IDs: %+v", pinRes)
	}
	if pinRes.NoteID == "" || pinRes.ArtifactID == "" {
		t.Fatalf("expected NoteID and ArtifactID populated: %+v", pinRes)
	}

	// Verify Case Note, pinned API Artifact, and ScopedDomains updated.
	reloadedCase, err := app.GetRECase(c.ID)
	if err != nil || reloadedCase == nil {
		t.Fatalf("GetRECase: err=%v case=%v", err, reloadedCase)
	}
	if len(reloadedCase.Notes) != 1 || reloadedCase.Notes[0].ID != pinRes.NoteID || reloadedCase.Notes[0].Module != "flows" || !reloadedCase.Notes[0].Pinned {
		t.Fatalf("unexpected case notes: %+v", reloadedCase.Notes)
	}
	noteContent := reloadedCase.Notes[0].Content
	for _, want := range []string{"/v5/url", "signature", "Java.perform", "HTTP 200"} {
		if !strings.Contains(noteContent, want) {
			t.Errorf("expected breakthrough note content to contain %q", want)
		}
	}

	if len(reloadedCase.Artifacts) != 1 ||
		reloadedCase.Artifacts[0].ID != pinRes.ArtifactID ||
		reloadedCase.Artifacts[0].Kind != notes.ArtifactKindAPI ||
		reloadedCase.Artifacts[0].Module != "flows" ||
		!reloadedCase.Artifacts[0].Pinned {
		t.Fatalf("unexpected pinned API artifact: %+v", reloadedCase.Artifacts)
	}

	scopedHostFound := false
	for _, d := range reloadedCase.ScopedDomains {
		if d == "tracker.music-demo.example" {
			scopedHostFound = true
			break
		}
	}
	if !scopedHostFound {
		t.Fatalf("expected target host added to ScopedDomains, got %v", reloadedCase.ScopedDomains)
	}

	// Verify Swarm 3D Blackboard entry pinned as verified traffic endpoint with downstream rerun roles.
	if pinRes.BlackboardEntry == nil {
		t.Fatalf("expected non-nil BlackboardEntry")
	}
	if !pinRes.BlackboardEntry.Verified || pinRes.BlackboardEntry.Kind != "endpoint" || pinRes.BlackboardEntry.Source != "operator_breakthrough" {
		t.Fatalf("unexpected BlackboardEntry: %+v", pinRes.BlackboardEntry)
	}
	if len(pinRes.RecommendedRerunRoles) == 0 {
		t.Fatalf("expected non-empty RecommendedRerunRoles for Stage 01 traffic pin")
	}
	hasStatic, hasDynamic := false, false
	for _, role := range pinRes.RecommendedRerunRoles {
		if role == ai.SwarmRoleStatic {
			hasStatic = true
		}
		if role == ai.SwarmRoleDynamic {
			hasDynamic = true
		}
	}
	if !hasStatic || !hasDynamic {
		t.Fatalf("expected downstream static & dynamic rerun roles, got %v", pinRes.RecommendedRerunRoles)
	}

	// Confirm the Swarm session persisted the blackboard entry cleanly.
	sess, err := app.GetAISwarmSession(c.ID)
	if err != nil || sess == nil || len(sess.Blackboard) != 1 {
		t.Fatalf("expected 1 persisted blackboard entry in SwarmSession, err=%v sess=%+v", err, sess)
	}

	// Confirm dossier was persisted and is retrievable via GetActiveBreakthroughDossier.
	activeDossier, err := app.GetActiveBreakthroughDossier(c.ID)
	if err != nil || activeDossier == nil || activeDossier.FlowID != playURLID {
		t.Fatalf("expected persisted active dossier after pin, err=%v dossier=%+v", err, activeDossier)
	}
}
