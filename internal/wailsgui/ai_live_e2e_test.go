package wailsgui

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/gateway"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/repro"
	"github.com/overkazaf/cap/internal/store/sqlite"
	"github.com/overkazaf/cap/internal/types"
)

const (
	miniSignPackageName = "com.caplab.minisign"
	miniSignAppID       = "cap-minisign-v1"
	miniSignPath        = "/api/v1/order/sign-check"
	miniSignSecret      = "cap_mini_secret_2026"
)

func computeMiniSignSignature(method, path, appID, ts, nonce, body string) string {
	bodySum := sha256.Sum256([]byte(body))
	bodyHex := hex.EncodeToString(bodySum[:])
	canonical := strings.ToUpper(method) + "\n" + path + "\n" + appID + "\n" + ts + "\n" + nonce + "\n" + bodyHex
	mac := hmac.New(sha256.New, []byte(miniSignSecret))
	_, _ = mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))[:32]
}

func loadLiveAIProfilesForE2E(t *testing.T, realHome string) ([]ai.ProviderConfig, string) {
	t.Helper()
	var profiles []ai.ProviderConfig
	activeID := ""

	if realHome != "" {
		raw, err := os.ReadFile(filepath.Join(realHome, ".cap", "ai.json"))
		if err == nil && len(bytes.TrimSpace(raw)) > 0 {
			var cfg ai.AIConfig
			if json.Unmarshal(raw, &cfg) == nil && len(cfg.Profiles) > 0 {
				activeID = cfg.ActiveProfileID
				for _, p := range cfg.Profiles {
					if p.Enabled && strings.TrimSpace(p.APIKey) != "" {
						profiles = append(profiles, p)
					}
				}
			}
		}
	}

	hasID := func(id string) bool {
		for _, p := range profiles {
			if p.ID == id {
				return true
			}
		}
		return false
	}

	if key := strings.TrimSpace(os.Getenv("DEEPSEEK_API_KEY")); key != "" && !hasID("deepseek") {
		profiles = append(profiles, ai.ProviderConfig{
			ID:       "deepseek",
			Name:     "DeepSeek",
			Provider: ai.ProviderOpenAICompat,
			BaseURL:  "https://api.deepseek.com/v1",
			APIKey:   key,
			Model:    "deepseek-chat",
			Enabled:  true,
		})
	}
	if key := strings.TrimSpace(os.Getenv("GLM_API_KEY")); key != "" {
		if !hasID("glm") {
			profiles = append(profiles, ai.ProviderConfig{
				ID:       "glm",
				Name:     "Zhipu GLM Flash",
				Provider: ai.ProviderOpenAICompat,
				BaseURL:  "https://open.bigmodel.cn/api/paas/v4",
				APIKey:   key,
				Model:    "glm-5.3-flash",
				Enabled:  true,
			})
		}
		if !hasID("glm-5.3") {
			profiles = append(profiles, ai.ProviderConfig{
				ID:       "glm-5.3",
				Name:     "Zhipu GLM-5.3",
				Provider: ai.ProviderOpenAICompat,
				BaseURL:  "https://open.bigmodel.cn/api/paas/v4",
				APIKey:   key,
				Model:    "glm-5.3",
				Enabled:  true,
			})
		}
	}

	if len(profiles) == 0 {
		t.Skip("no live AI profiles found in ~/.cap/ai.json or DEEPSEEK_API_KEY/GLM_API_KEY env")
	}
	if activeID == "" {
		activeID = profiles[0].ID
	}
	return profiles, activeID
}

// TestLiveAISwarmMiniSignEndToEnd verifies the full autonomous 4-phase adaptive DAG
// swarm lifecycle (APK static RE -> dynamic flow correlation -> algorithm restoration
// & live parity verification -> Gateway promotion & deployment bundle export) against
// a real compiled MiniSign APK and live signature-verifying HTTP API server.
//
// Strictly skipped unless CAP_LIVE_E2E=1 so offline/hermetic `make check` never calls
// external LLM APIs or depends on /tmp/cap-e2e-sample/minisign.apk.
func TestLiveAISwarmMiniSignEndToEnd(t *testing.T) {
	if os.Getenv("CAP_LIVE_E2E") != "1" {
		t.Skip("set CAP_LIVE_E2E=1 to run live LLM end-to-end swarm verification")
	}

	apkPath := strings.TrimSpace(os.Getenv("CAP_E2E_APK_PATH"))
	if apkPath == "" {
		apkPath = "/tmp/cap-e2e-sample/minisign.apk"
	}
	if _, err := os.Stat(apkPath); err != nil {
		t.Fatalf("target APK not found at %s: %v", apkPath, err)
	}

	// Capture real HOME before isolating test HOME so we can load ~/.cap/ai.json safely.
	realHome, _ := os.UserHomeDir()
	profiles, activeID := loadLiveAIProfilesForE2E(t, realHome)

	// Step 1: Verify CAP's APK inspector parses package_name = com.caplab.minisign.
	apkInfo, err := notes.InspectAPKQuick(apkPath)
	if err != nil {
		t.Fatalf("InspectAPKQuick(%s): %v", apkPath, err)
	}
	t.Logf("[APK] package=%s manifest=%v dex=%d size=%d sha256=%s",
		apkInfo.PackageName, apkInfo.HasManifest, apkInfo.DEXCount, apkInfo.FileSize, apkInfo.SHA256)
	if apkInfo.PackageName != miniSignPackageName {
		t.Fatalf("expected package %q, got %q", miniSignPackageName, apkInfo.PackageName)
	}
	jInfo := repro.DetectJadx("")
	t.Logf("[JADX] available=%v path=%s version=%s java_home=%s issue=%q",
		jInfo.Available, jInfo.Path, jInfo.Version, jInfo.JavaHome, jInfo.Issue)
	if !jInfo.Available {
		t.Fatalf("expected jadx to be available for live E2E, got issue=%q", jInfo.Issue)
	}

	// Step 2: Spin up the live MiniSign verification HTTP server on 127.0.0.1:<ephemeral>.
	var totalHits atomic.Int64
	var validHits atomic.Int64
	var seededDone atomic.Bool
	var liveAgentValidHits atomic.Int64

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		totalHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost || r.URL.Path != miniSignPath {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 404, "error": "not_found"})
			return
		}
		rawBody, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		appID := strings.TrimSpace(r.Header.Get("X-App-Id"))
		ts := strings.TrimSpace(r.Header.Get("X-Timestamp"))
		nonce := strings.TrimSpace(r.Header.Get("X-Nonce"))
		gotSig := strings.TrimSpace(r.Header.Get("X-Signature"))

		expectedSig := computeMiniSignSignature(r.Method, r.URL.Path, appID, ts, nonce, string(rawBody))
		if appID != miniSignAppID || ts == "" || nonce == "" || !hmac.Equal([]byte(gotSig), []byte(expectedSig)) {
			t.Logf("[TARGET-API] REJECT 403 app_id=%q ts=%q nonce=%q got_sig=%q want_sig=%q body=%q",
				appID, ts, nonce, gotSig, expectedSig, string(rawBody))
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 403, "error": "invalid_signature"})
			return
		}

		var reqObj map[string]any
		_ = json.Unmarshal(rawBody, &reqObj)
		orderID, _ := reqObj["order_id"].(string)
		if orderID == "" {
			orderID = "ORD-UNKNOWN"
		}
		validHits.Add(1)
		if seededDone.Load() {
			liveAgentValidHits.Add(1)
		}
		t.Logf("[TARGET-API] ACCEPT 200 order_id=%q ts=%q nonce=%q sig=%q", orderID, ts, nonce, gotSig)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code":           0,
			"status":         "ok",
			"verified_order": orderID,
			"token":          "minisign-verified-tok-" + orderID,
		})
	}))
	defer targetSrv.Close()

	// Step 3: Instantiate isolated wailsgui.App backed by real SQLite flow store.
	isoHome := t.TempDir()
	t.Setenv("HOME", isoHome)
	capDir := filepath.Join(isoHome, ".cap")
	if err := os.MkdirAll(capDir, 0o700); err != nil {
		t.Fatalf("mkdir capDir: %v", err)
	}
	st, err := sqlite.New(filepath.Join(capDir, "flows.db"))
	if err != nil {
		t.Fatalf("sqlite.New: %v", err)
	}
	defer st.Close()

	app := &App{
		store:            st,
		certDir:          capDir,
		events:           NewEventBus(),
		settings:         loadSettings(filepath.Join(capDir, "settings.json")),
		tlsErrors:        map[string]int{},
		connectedDevices: map[string]*connectedDeviceSession{},
		staleDevices:     map[string]bool{},
	}
	defer func() {
		if app.aiMgr != nil {
			app.aiMgr.CancelAllSwarms()
			app.aiMgr.CancelAllAgents()
			app.aiMgr.CancelAllHarnesses()
		}
		if app.gatewayMgr != nil {
			_ = app.gatewayMgr.Stop()
		}
	}()

	for _, p := range profiles {
		if _, err := app.UpsertAIProfile(p); err != nil {
			t.Fatalf("UpsertAIProfile(%s): %v", p.ID, err)
		}
		t.Logf("[AI-PROFILE] loaded id=%s model=%s base_url=%s", p.ID, p.Model, p.BaseURL)
	}
	if err := app.SetActiveAIProfile(activeID); err != nil {
		t.Fatalf("SetActiveAIProfile(%s): %v", activeID, err)
	}

	// Step 4: Send 1 real signed request against targetSrv and seed it as a genuine captured MITM flow.
	seedTS := "1733140000"
	seedNonce := "9f8e7d6c5b4a3210"
	seedBody := `{"order_id":"ORD-2026-0001","amount":19900}`
	seedSig := computeMiniSignSignature("POST", miniSignPath, miniSignAppID, seedTS, seedNonce, seedBody)
	seedURL := targetSrv.URL + miniSignPath

	seedReq, err := http.NewRequest(http.MethodPost, seedURL, strings.NewReader(seedBody))
	if err != nil {
		t.Fatalf("new seed req: %v", err)
	}
	seedReq.Header.Set("Content-Type", "application/json")
	seedReq.Header.Set("X-App-Id", miniSignAppID)
	seedReq.Header.Set("X-Timestamp", seedTS)
	seedReq.Header.Set("X-Nonce", seedNonce)
	seedReq.Header.Set("X-Signature", seedSig)

	seedStart := time.Now()
	seedResp, err := http.DefaultClient.Do(seedReq)
	if err != nil {
		t.Fatalf("seed HTTP call: %v", err)
	}
	seedRespBody, _ := io.ReadAll(seedResp.Body)
	seedResp.Body.Close()
	if seedResp.StatusCode != http.StatusOK {
		t.Fatalf("seed request expected 200, got %d: %s", seedResp.StatusCode, string(seedRespBody))
	}
	seededDone.Store(true)

	parsedSeedURL, _ := url.Parse(seedURL)
	capturedFlow := &types.Flow{
		ID:        "flow-minisign-001",
		Timestamp: time.Now().UTC(),
		Method:    http.MethodPost,
		URL:       seedURL,
		Host:      parsedSeedURL.Host,
		Path:      miniSignPath,
		ReqHeaders: map[string]string{
			"Content-Type": "application/json",
			"X-App-Id":     miniSignAppID,
			"X-Timestamp":  seedTS,
			"X-Nonce":      seedNonce,
			"X-Signature":  seedSig,
		},
		ReqBody:     []byte(seedBody),
		ReqBodyType: "json",
		Status:      seedResp.StatusCode,
		RespHeaders: map[string]string{
			"Content-Type": "application/json",
		},
		RespBody:     seedRespBody,
		RespBodyType: "json",
		LatencyMs:    time.Since(seedStart).Milliseconds(),
		Tags:         []string{"minisign", "signed-api"},
		SignParams:   []string{"X-Signature", "X-Timestamp", "X-Nonce", "X-App-Id"},
	}
	if err := st.SaveFlow(capturedFlow); err != nil {
		t.Fatalf("SaveFlow: %v", err)
	}
	t.Logf("[SEED-FLOW] id=%s url=%s X-Signature=%s resp=%s", capturedFlow.ID, seedURL, seedSig, strings.TrimSpace(string(seedRespBody)))

	// Step 5: Seed RE Case pointing to minisign.apk.
	reCase, err := app.UpsertRECase(notes.UpsertCaseRequest{
		Name:        "MiniSign Signed API Reverse & Deploy E2E",
		TargetAPK:   apkPath,
		PackageName: miniSignPackageName,
	})
	if err != nil {
		t.Fatalf("UpsertRECase: %v", err)
	}

	// Step 5b: Start CAP's embedded Open API Gateway on an ephemeral localhost port
	// so promote_gateway returns a live, probeable /gw/<slug> route URL!
	gwMgr, err := app.ensureGatewayManager()
	if err != nil {
		t.Fatalf("ensureGatewayManager: %v", err)
	}
	if err := gwMgr.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("gwMgr.Start: %v", err)
	}
	t.Logf("[GATEWAY] embedded server listening on %s", gwMgr.ListenAddr())

	// Step 6: Subscribe to live EventAISwarm telemetry.
	var evMu sync.Mutex
	phaseCounts := map[string]int{}
	var progressReportCount int

	app.events.SetEmitter(func(event string, data ...interface{}) {
		if event != EventAISwarm || len(data) == 0 {
			return
		}
		ev, ok := data[0].(ai.SwarmEvent)
		if !ok {
			return
		}
		evMu.Lock()
		phaseCounts[ev.Phase]++
		if ev.Phase == "progress_report" {
			progressReportCount++
		}
		evMu.Unlock()

		switch ev.Phase {
		case ai.SwarmEventScheduleDecision, ai.SwarmEventRoundStarted, ai.SwarmEventMilestoneUpdated,
			ai.SwarmEventCompleted, ai.SwarmEventPaused, ai.SwarmEventError, ai.SwarmEventSynthesizing, ai.SwarmEventRetrying:
			t.Logf("[SWARM:%s] round=%d role=%s milestone=%s:%s msg=%s",
				ev.Phase, ev.Round, ev.Role, ev.Milestone, ev.MilestoneStatus, ev.Message)
		case ai.SwarmEventAgentStarted, ai.SwarmEventAgentDone:
			t.Logf("[SWARM:%s] round=%d role=%s model=%s step=%d msg=%s",
				ev.Phase, ev.Round, ev.Role, ev.Model, ev.StepIndex, ev.Message)
		case ai.SwarmEventAgentToolStart:
			toolName := ""
			if ev.Step != nil {
				toolName = ev.Step.Tool
			}
			t.Logf("[SWARM:tool_start] role=%s step=%d tool=%s msg=%s", ev.Role, ev.StepIndex, toolName, ev.Message)
		case ai.SwarmEventAgentToolDone:
			toolName, stStatus, errTxt := "", "", ""
			outLen := 0
			if ev.Step != nil {
				toolName = ev.Step.Tool
				stStatus = ev.Step.Status
				errTxt = ev.Step.Error
				outLen = len(ev.Step.Output)
			}
			t.Logf("[SWARM:tool_done] role=%s step=%d tool=%s status=%s out_bytes=%d err=%q",
				ev.Role, ev.StepIndex, toolName, stStatus, outLen, errTxt)
		case ai.SwarmEventBlackboardAdded:
			if ev.Entry != nil {
				t.Logf("[SWARM:blackboard] role=%s kind=%s title=%q value=%q",
					ev.Entry.Role, ev.Entry.Kind, ev.Entry.Title, ev.Entry.Value)
			}
		case "progress_report":
			if ev.Report != nil {
				t.Logf("[SWARM:progress_report] model=%s headline=%q", ev.Report.Model, ev.Report.Headline)
			}
		}
	})

	// Pick per-role profiles from loaded profiles.
	pickProfile := func(preferred ...string) string {
		for _, want := range preferred {
			for _, p := range profiles {
				if p.ID == want {
					return p.ID
				}
			}
		}
		return activeID
	}

	roleModels := map[string]string{
		ai.SwarmRoleStatic:  pickProfile("deepseek", "glm-5.3", "glm"),
		ai.SwarmRoleDynamic: pickProfile("glm", "deepseek", "glm-5.3"),
		ai.SwarmRoleAlgo:    pickProfile("deepseek", "glm-5.3", "glm"),
		ai.SwarmRoleDeploy:  pickProfile("deepseek", "glm-5.3", "glm"),
	}
	t.Logf("[SWARM-CONFIG] role_models=%v", roleModels)

	reporterOn := true
	goal := fmt.Sprintf(
		"Reverse engineer Android app %s (%s), locate the %s endpoint and ApiSigner signing algorithm "+
			"(including ApiSigner.deriveKey() XOR secret decoding) using apk_intake and jadx_search_source; "+
			"inspect the already-captured real MITM traffic flow (flow-minisign-001 targeting %s) via flows_inspect and flow_detail "+
			"(no USB phone is required since real captured traffic is already in CAP Flow Store); "+
			"write a standalone Python reproduction script in the case workspace via workspace_file (e.g. minisign_signer.py) "+
			"that both works standalone AND supports CAP Gateway stdin JSON (`{\"method\",\"path\",\"headers\",\"body\",\"timestamp\",\"nonce\"}` -> stdout JSON `{\"sign\":\"...\",\"headers\":{\"X-App-Id\":\"cap-minisign-v1\",\"X-Timestamp\":\"...\",\"X-Nonce\":\"...\",\"X-Signature\":\"...\"}}`); "+
			"run it via workspace_run, verify exact byte-for-byte parity against captured flow-minisign-001 via verify_parity, "+
			"send a fresh live signed POST request to %s via http_probe with expect_status=200 and expect_contains=\"verified_order\", "+
			"promote the verified Python signer and flow-minisign-001 route (route_slug=\"minisign-order-check\", target_header=\"X-Signature\") into CAP Gateway via promote_gateway, "+
			"and export the production deployment bundle via export_deployment.",
		miniSignPackageName, apkPath, miniSignPath, seedURL, seedURL,
	)

	// Step 7: Execute the live 4-phase Adaptive DAG Swarm!
	runStart := time.Now()
	_, err = app.StartAISwarm(ai.SwarmRunRequest{
		CaseID:              reCase.ID,
		Goal:                goal,
		ExecutionMode:       ai.SwarmExecAdaptive,
		InfiniteMode:        true,
		MaxRounds:           3,
		MaxConcurrency:      4,
		MaxStepsPerAgent:    12,
		Roles:               []string{ai.SwarmRoleStatic, ai.SwarmRoleDynamic, ai.SwarmRoleAlgo, ai.SwarmRoleDeploy},
		RoleModels:          roleModels,
		SynthesisProfileID:  pickProfile("glm-5.3", "deepseek", "glm"),
		ReporterEnabled:     &reporterOn,
		ReporterIntervalSec: 20,
		ReporterProfileID:   pickProfile("glm", "deepseek", "glm-5.3"),
		Locale:              "en",
	})
	if err != nil {
		t.Fatalf("StartAISwarm returned error after %s: %v", time.Since(runStart).Round(time.Millisecond), err)
	}
	if !app.waitAISwarm(reCase.ID, 15*time.Minute) {
		t.Fatalf("StartAISwarm timed out waiting for completion")
	}
	elapsed := time.Since(runStart)
	sess, err := app.GetAISwarmSession(reCase.ID)
	if err != nil {
		t.Fatalf("GetAISwarmSession after StartAISwarm: %v", err)
	}

	// Step 8: Dump rich live telemetry summary.
	t.Logf("================ LIVE E2E TELEMETRY ================")
	t.Logf("SessionID=%s Status=%s Mode=%s Rounds=%d Elapsed=%s Tokens=%d (prompt=%d completion=%d) Blackboard=%d Reports=%d",
		sess.ID, sess.Status, sess.ExecutionMode, sess.CurrentRound, elapsed.Round(time.Millisecond),
		sess.TotalTokens, sess.TotalPromptTokens, sess.TotalCompletionTokens,
		len(sess.Blackboard), len(sess.ProgressReports))
	t.Logf("Milestones: %+v", sess.Milestones)
	for _, ln := range sess.Lanes {
		t.Logf("  Lane %-17s status=%-12s gate=%-10s verdict=%-11s steps=%d tokens=%d model=%s err=%q",
			ln.Role, ln.Status, ln.GateStatus, ln.Verdict, len(ln.Steps), ln.TotalTokens, ln.Model, ln.Error)
		if ln.GateReason != "" {
			t.Logf("    gate_reason: %s", ln.GateReason)
		}
		if ln.Conclusion != "" {
			conc := ln.Conclusion
			if len(conc) > 260 {
				conc = conc[:260] + "..."
			}
			t.Logf("    conclusion: %s", conc)
		}
	}
	if sess.Synthesis != nil {
		t.Logf("Synthesis verdict=%s deployment_ready=%v endpoints=%v paths=%v gaps=%v",
			sess.Synthesis.OverallVerdict, sess.Synthesis.DeploymentReady,
			sess.Synthesis.VerifiedEndpoints, sess.Synthesis.DeploymentPaths, sess.Synthesis.RemainingGaps)
	}
	t.Logf("Target Server Hits: total=%d valid=%d live_agent_valid=%d",
		totalHits.Load(), validHits.Load(), liveAgentValidHits.Load())

	evMu.Lock()
	t.Logf("Event Phase Counts: %+v (progress_reports=%d)", phaseCounts, progressReportCount)
	evMu.Unlock()

	// Step 9: Strict E2E Assertions.
	if sess.Status != ai.SwarmStatusCompleted {
		t.Fatalf("expected swarm status=%q, got %q (last_error=%q, pending_questions=%+v)",
			ai.SwarmStatusCompleted, sess.Status, sess.LastError, sess.PendingQuestions)
	}

	requiredMilestones := []string{
		ai.SwarmMilestoneStaticMapped,
		ai.SwarmMilestoneDynamicCaptured,
		ai.SwarmMilestoneAlgoReproduced,
		ai.SwarmMilestoneParityVerified,
		ai.SwarmMilestoneServiceDeployed,
	}
	for _, mKey := range requiredMilestones {
		if got := sess.Milestones[mKey]; got != ai.MilestoneStatusVerified {
			t.Errorf("milestone %q expected %q, got %q", mKey, ai.MilestoneStatusVerified, got)
		}
	}

	if liveAgentValidHits.Load() < 1 {
		t.Errorf("expected >=1 live authenticated HTTP 200 hit from agent http_probe against target server, got %d", liveAgentValidHits.Load())
	}

	// Verify Gateway promotion registered signer + route.
	signers := gwMgr.ListSigners()
	routes := gwMgr.ListRoutes()
	t.Logf("[GATEWAY] signers=%d routes=%d", len(signers), len(routes))
	if len(signers) == 0 {
		t.Errorf("expected >=1 promoted gateway signer, got 0")
	}
	if len(routes) == 0 {
		t.Errorf("expected >=1 published gateway route, got 0")
	}

	// BONUS LIVE GATEWAY INVOCATION CHECK: Invoke the promoted Gateway route directly against live targetSrv!
	if len(routes) > 0 {
		route := routes[0]
		liveBody := `{"order_id":"ORD-GW-LIVE-2026","amount":5500}`
		invRes, invErr := gwMgr.InvokeRoute(context.Background(), route.Slug, gateway.TestInvokeRequest{
			RouteSlug: route.Slug,
			Body:      liveBody,
		})
		if invErr != nil {
			t.Errorf("[GATEWAY-LIVE] InvokeRoute(%s) failed: %v (res=%+v)", route.Slug, invErr, invRes)
		} else {
			t.Logf("[GATEWAY-LIVE] InvokeRoute(%s) status=%d ok=%v body=%s", route.Slug, invRes.Status, invRes.OK, invRes.Body)
			if invRes.Status != http.StatusOK || !invRes.OK || !strings.Contains(invRes.Body, "verified_order") {
				t.Errorf("[GATEWAY-LIVE] expected HTTP 200 ok=true containing verified_order, got status=%d ok=%v body=%s", invRes.Status, invRes.OK, invRes.Body)
			}
		}
	}

	// Step 10: Verify exported deployment bundle files exist & are valid.
	deployBase := filepath.Join(capDir, "deployments")
	entries, err := os.ReadDir(deployBase)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected exported deployment directory under %s, got err=%v entries=%d", deployBase, err, len(entries))
	}
	deployDir := filepath.Join(deployBase, entries[0].Name())
	t.Logf("[DEPLOY-BUNDLE] dir=%s", deployDir)

	openAPIPath := filepath.Join(deployDir, "openapi.json")
	dockerfilePath := filepath.Join(deployDir, "Dockerfile")
	composePath := filepath.Join(deployDir, "docker-compose.yml")

	openAPIBytes, err := os.ReadFile(openAPIPath)
	if err != nil {
		t.Fatalf("missing openapi.json: %v", err)
	}
	var openAPIObj map[string]any
	if err := json.Unmarshal(openAPIBytes, &openAPIObj); err != nil {
		t.Fatalf("invalid openapi.json: %v", err)
	}
	if _, ok := openAPIObj["openapi"]; !ok {
		t.Errorf("openapi.json missing 'openapi' field")
	}

	for _, reqFile := range []string{dockerfilePath, composePath} {
		data, rErr := os.ReadFile(reqFile)
		if rErr != nil || len(bytes.TrimSpace(data)) == 0 {
			t.Errorf("missing or empty deployment file %s: err=%v", reqFile, rErr)
		}
	}

	// Verify exported Python script(s) under scripts/ AND independently run the Python signer against live targetSrv!
	scriptsDir := filepath.Join(deployDir, "scripts")
	var pyScripts []string
	_ = filepath.WalkDir(scriptsDir, func(p string, d os.DirEntry, werr error) error {
		if werr == nil && !d.IsDir() && strings.HasSuffix(strings.ToLower(d.Name()), ".py") {
			pyScripts = append(pyScripts, p)
		}
		return nil
	})
	t.Logf("[DEPLOY-SCRIPTS] found python scripts: %v", pyScripts)
	if len(pyScripts) == 0 {
		t.Errorf("expected >=1 exported .py script under %s", scriptsDir)
	}

	if len(pyScripts) > 0 {
		pyBin, lookErr := exec.LookPath("python3")
		if lookErr != nil {
			t.Fatalf("python3 not found: %v", lookErr)
		}
		// Syntax check all exported .py files.
		for _, pyFile := range pyScripts {
			cmd := exec.Command(pyBin, "-m", "py_compile", pyFile)
			if out, cErr := cmd.CombinedOutput(); cErr != nil {
				t.Errorf("python syntax check failed for %s: %v\n%s", pyFile, cErr, string(out))
			}
		}

		// Independently invoke the exported signer script using CAP Gateway stdin JSON contract
		// and send the resulting signed request to targetSrv to confirm HTTP 200!
		indepTS := fmt.Sprintf("%d", time.Now().Unix())
		indepNonce := "deadbeefcafebabe"
		indepBody := `{"order_id":"ORD-INDEP-VERIFY-777","amount":4200}`
		stdinPayload, _ := json.Marshal(map[string]any{
			"method":    "POST",
			"url":       seedURL,
			"path":      miniSignPath,
			"headers":   map[string]string{"Content-Type": "application/json", "X-App-Id": miniSignAppID, "X-Timestamp": indepTS, "X-Nonce": indepNonce},
			"body":      indepBody,
			"timestamp": time.Now().Unix(),
			"nonce":     indepNonce,
		})

		verifiedByExportedScript := false
		for _, pyFile := range pyScripts {
			cmd := exec.Command(pyBin, pyFile)
			cmd.Stdin = bytes.NewReader(stdinPayload)
			outBytes, rErr := cmd.CombinedOutput()
			if rErr != nil {
				t.Logf("[INDEP-SCRIPT] %s failed with gateway stdin: %v (out=%s)", filepath.Base(pyFile), rErr, strings.TrimSpace(string(outBytes)))
				continue
			}
			t.Logf("[INDEP-SCRIPT] %s stdout=%s", filepath.Base(pyFile), strings.TrimSpace(string(outBytes)))

			var outObj map[string]any
			if json.Unmarshal(bytes.TrimSpace(outBytes), &outObj) != nil {
				continue
			}
			reqHdrs := map[string]string{
				"Content-Type": "application/json",
				"X-App-Id":     miniSignAppID,
				"X-Timestamp":  indepTS,
				"X-Nonce":      indepNonce,
			}
			if hm, ok := outObj["headers"].(map[string]any); ok {
				for k, v := range hm {
					if s, ok := v.(string); ok && s != "" {
						reqHdrs[k] = s
					}
				}
			}
			if sig, ok := outObj["sign"].(string); ok && sig != "" && reqHdrs["X-Signature"] == "" {
				reqHdrs["X-Signature"] = sig
			}
			if reqHdrs["X-Signature"] == "" {
				continue
			}

			liveReq, _ := http.NewRequest(http.MethodPost, seedURL, strings.NewReader(indepBody))
			for k, v := range reqHdrs {
				liveReq.Header.Set(k, v)
			}
			liveResp, hErr := http.DefaultClient.Do(liveReq)
			if hErr != nil {
				continue
			}
			liveRespBytes, _ := io.ReadAll(liveResp.Body)
			liveResp.Body.Close()
			t.Logf("[INDEP-LIVE-HTTP] script=%s status=%d body=%s", filepath.Base(pyFile), liveResp.StatusCode, strings.TrimSpace(string(liveRespBytes)))
			if liveResp.StatusCode == http.StatusOK && strings.Contains(string(liveRespBytes), "ORD-INDEP-VERIFY-777") {
				verifiedByExportedScript = true
				break
			}
		}
		if !verifiedByExportedScript {
			t.Errorf("independent execution of exported Python script(s) %v did not yield HTTP 200 verified_order against live server", pyScripts)
		}
	}
}
