package ai

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func isBlackboardValidatorPrompt(sysPrompt string) bool {
	return strings.Contains(sysPrompt, "Blackboard Evidence Reason Validator")
}

func seedPersistedSwarmSession(t *testing.T, runner *SwarmRunner, sess *SwarmSession) string {
	t.Helper()
	path, err := runner.swarmFilePath(sess.CaseID)
	if err != nil {
		t.Fatalf("swarmFilePath(%q): %v", sess.CaseID, err)
	}
	runner.fileMu.Lock()
	defer runner.fileMu.Unlock()
	if err := runner.writeSwarmSessionFileLocked(path, sess); err != nil {
		t.Fatalf("writeSwarmSessionFileLocked: %v", err)
	}
	return path
}

func makeFourLaneVerifiedSession(caseID string) *SwarmSession {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	return &SwarmSession{
		ID:               "swm-bb-test-1",
		CaseID:           caseID,
		Goal:             "Recover X-Sign signing algorithm from libsign.so and deploy gateway",
		ExecutionMode:    SwarmExecStaged,
		MaxConcurrency:   4,
		MaxStepsPerAgent: 8,
		CurrentRound:     1,
		MaxRounds:        1,
		TargetSO:         "libsign.so",
		PackageName:      "com.example.signlab",
		Status:           SwarmStatusCompleted,
		Milestones: map[string]string{
			SwarmMilestoneStaticMapped:    MilestoneStatusVerified,
			SwarmMilestoneDynamicCaptured: MilestoneStatusVerified,
			SwarmMilestoneAlgoReproduced:  MilestoneStatusVerified,
			SwarmMilestoneParityVerified:  MilestoneStatusVerified,
			SwarmMilestoneServiceDeployed: MilestoneStatusVerified,
		},
		Lanes: []SwarmAgentLane{
			{Role: SwarmRoleStatic, Phase: 1, TitleEN: "Static Analyst", TitleZH: "静态逆向分析", Status: SwarmLaneStatusCompleted, Verdict: HarnessVerdictConfirmed, Steps: []AgentStep{}},
			{Role: SwarmRoleDynamic, Phase: 2, TitleEN: "Dynamic Debugger", TitleZH: "动态调试与抓包", Status: SwarmLaneStatusCompleted, Verdict: HarnessVerdictConfirmed, Steps: []AgentStep{}},
			{Role: SwarmRoleAlgo, Phase: 3, TitleEN: "Algo Restorer", TitleZH: "算法还原与验证", Status: SwarmLaneStatusCompleted, Verdict: HarnessVerdictConfirmed, Steps: []AgentStep{}},
			{Role: SwarmRoleDeploy, Phase: 4, TitleEN: "Service Deployer", TitleZH: "网关部署与服务化", Status: SwarmLaneStatusCompleted, Verdict: HarnessVerdictConfirmed, Steps: []AgentStep{}},
		},
		Blackboard: []SwarmBlackboardEntry{
			{
				ID:        "bb-sym-1",
				Role:      SwarmRoleStatic,
				Model:     "gpt-4.1",
				Phase:     1,
				Kind:      "symbol",
				Title:     "nativeSign JNI entry",
				Value:     "libsign.so!0x4120",
				Evidence:  "initial ELF symbol scan",
				Timestamp: now,
			},
			{
				ID:        "bb-deploy-4",
				Role:      SwarmRoleDeploy,
				Model:     "gpt-4.1",
				Phase:     4,
				Kind:      "deploy",
				Title:     "Gateway bundle",
				Value:     "/tmp/cap-deploy/signlab/Dockerfile",
				Evidence:  "export_deployment",
				Timestamp: now,
			},
		},
		Synthesis: &SwarmSynthesis{
			ExecutiveSummary: "All 4 phases completed.",
			OverallVerdict:   HarnessVerdictConfirmed,
			DeploymentReady:  true,
		},
		Conversation:     []SwarmChatMessage{},
		PendingQuestions: []SwarmPendingQuestion{},
		ProgressReports:  []SwarmProgressReport{},
		CreatedAt:        now,
		UpdatedAt:        now,
	}
}

func TestBlackboardLayer1StructuralPreChecksRejectWithoutMutationOrLLM(t *testing.T) {
	var llmCalls atomic.Int32
	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmCalls.Add(1)
		http.Error(w, "LLM must not be called during Layer 1 structural rejection", http.StatusInternalServerError)
	}))
	addSwarmTestProfile(t, store, "p-val", "Validator Flash", baseURL, "gemini-2.5-flash", "sk-val-123456", true)

	const caseID = "case-bb-layer1"
	path := seedPersistedSwarmSession(t, runner, makeFourLaneVerifiedSession(caseID))
	origBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read seeded file: %v", err)
	}

	var emitted int
	emit := func(SwarmEvent) { emitted++ }

	cases := []struct {
		name string
		req  BlackboardUpdateRequest
	}{
		{
			name: "missing entry_id",
			req: BlackboardUpdateRequest{
				CaseID:  caseID,
				EntryID: "bb-does-not-exist",
				Title:   "nativeSign JNI entry",
				Value:   "libsign.so!0x4180",
				Reason:  "IDA decompilation confirmed real offset is 0x4180",
			},
		},
		{
			name: "empty title",
			req: BlackboardUpdateRequest{
				CaseID:  caseID,
				EntryID: "bb-sym-1",
				Title:   "   ",
				Value:   "libsign.so!0x4180",
				Reason:  "IDA decompilation confirmed real offset is 0x4180",
			},
		},
		{
			name: "empty value",
			req: BlackboardUpdateRequest{
				CaseID:  caseID,
				EntryID: "bb-sym-1",
				Title:   "nativeSign JNI entry",
				Value:   "",
				Reason:  "IDA decompilation confirmed real offset is 0x4180",
			},
		},
		{
			name: "no-op edit",
			req: BlackboardUpdateRequest{
				CaseID:   caseID,
				EntryID:  "bb-sym-1",
				Kind:     "symbol",
				Title:    "nativeSign JNI entry",
				Value:    "libsign.so!0x4120",
				Evidence: "initial ELF symbol scan",
				Reason:   "IDA decompilation confirmed real offset is 0x4120",
			},
		},
		{
			name: "empty reason",
			req: BlackboardUpdateRequest{
				CaseID:  caseID,
				EntryID: "bb-sym-1",
				Title:   "nativeSign JNI entry",
				Value:   "libsign.so!0x4180",
				Reason:  "   ",
			},
		},
		{
			name: "short reason zh",
			req: BlackboardUpdateRequest{
				CaseID:  caseID,
				EntryID: "bb-sym-1",
				Title:   "nativeSign JNI entry",
				Value:   "libsign.so!0x4180",
				Reason:  "更新一下",
				Locale:  "zh-CN",
			},
		},
		{
			name: "numeric filler",
			req: BlackboardUpdateRequest{
				CaseID:  caseID,
				EntryID: "bb-sym-1",
				Title:   "nativeSign JNI entry",
				Value:   "libsign.so!0x4180",
				Reason:  "12345678",
			},
		},
		{
			name: "repeated single char",
			req: BlackboardUpdateRequest{
				CaseID:  caseID,
				EntryID: "bb-sym-1",
				Title:   "nativeSign JNI entry",
				Value:   "libsign.so!0x4180",
				Reason:  "哈哈哈哈哈哈哈哈哈哈",
			},
		},
		{
			name: "repeated word filler",
			req: BlackboardUpdateRequest{
				CaseID:  caseID,
				EntryID: "bb-sym-1",
				Title:   "nativeSign JNI entry",
				Value:   "libsign.so!0x4180",
				Reason:  "test test test",
			},
		},
		{
			name: "sequential alphabet filler",
			req: BlackboardUpdateRequest{
				CaseID:  caseID,
				EntryID: "bb-sym-1",
				Title:   "nativeSign JNI entry",
				Value:   "libsign.so!0x4180",
				Reason:  "abcdefghij",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := runner.UpdateSwarmBlackboard(context.Background(), tc.req, emit)
			if err != nil {
				t.Fatalf("UpdateSwarmBlackboard error: %v", err)
			}
			if res.Updated || res.Cancelled {
				t.Fatalf("expected Updated=false Cancelled=false, got %+v", res)
			}
			if res.Validation.Approved || res.Validation.Verdict != BlackboardVerdictRejected {
				t.Fatalf("expected rejected validation, got %+v", res.Validation)
			}
			if len(res.Validation.Issues) == 0 || strings.TrimSpace(res.Validation.Summary) == "" {
				t.Fatalf("expected non-empty summary and issues, got %+v", res.Validation)
			}
		})
	}

	if llmCalls.Load() != 0 {
		t.Fatalf("expected 0 LLM calls during Layer 1 rejections, got %d", llmCalls.Load())
	}
	if emitted != 0 {
		t.Fatalf("expected 0 emitted events during Layer 1 rejections, got %d", emitted)
	}
	afterBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file after rejections: %v", err)
	}
	if !bytes.Equal(origBytes, afterBytes) {
		t.Fatalf("expected disk file to remain untouched on Layer 1 rejections")
	}
}

func TestBlackboardAISemanticRejectionPreservesOriginalAndActiveRun(t *testing.T) {
	inFlightCh := make(chan struct{})
	releaseCh := make(chan struct{})
	var closeInFlight sync.Once
	var validatorCalls atomic.Int32

	runner, store, usage, baseURL, _ := setupSwarmTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, _, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if isBlackboardValidatorPrompt(sysPrompt) {
			validatorCalls.Add(1)
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"approved":       false,
				"score":          28,
				"summary":        "理由未给出具体逆向或抓包依据，无法确认 0x9999 的正确性。",
				"issues":         []string{"未说明为何原偏移 0x4120 错误", "未提供 Frida/IDA 验证依据"},
				"impacted_roles": []string{SwarmRoleDynamic, SwarmRoleAlgo},
			}), "", 110, 45)
			return
		}
		role := detectSwarmPromptRole(sysPrompt)
		switch role {
		case SwarmRoleStatic:
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Publish static symbol",
				"plan":    "Finish static",
				"action":  "finish",
				"summary": "Mapped libsign.so!0x4120",
				"verdict": "confirmed",
				"blackboard": []map[string]any{
					{"kind": "symbol", "title": "nativeSign", "value": "libsign.so!0x4120", "evidence": "ELF export"},
				},
			}), "", 30, 20)
		case SwarmRoleDynamic:
			closeInFlight.Do(func() { close(inFlightCh) })
			select {
			case <-releaseCh:
			case <-r.Context().Done():
				return
			}
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Dynamic finished normally",
				"plan":    "Finish dynamic",
				"action":  "finish",
				"summary": "Captured live request",
				"verdict": "confirmed",
			}), "", 30, 20)
		default:
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"executive_summary": "Done.",
				"overall_verdict":   "confirmed",
			}), "", 20, 10)
		}
	}))
	addSwarmTestProfile(t, store, "p-val-rej", "Flash Validator", baseURL, "gemini-2.5-flash", "sk-val-rej-123", true)

	const caseID = "case-bb-ai-reject"
	reporterOff := false
	runDone := make(chan *SwarmSession, 1)
	go func() {
		sess, runErr := runner.RunSwarm(context.Background(), SwarmRunRequest{
			CaseID:           caseID,
			Goal:             "Analyze libsign.so",
			ExecutionMode:    SwarmExecStaged,
			Roles:            []string{SwarmRoleStatic, SwarmRoleDynamic},
			MaxStepsPerAgent: 2,
			ReporterEnabled:  &reporterOff,
		}, nil, nil)
		if runErr != nil {
			t.Errorf("RunSwarm failed: %v", runErr)
		}
		runDone <- sess
	}()

	select {
	case <-inFlightCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for dynamic lane to be in flight")
	}

	snap, err := runner.GetSession(caseID)
	if err != nil || len(snap.Blackboard) == 0 {
		t.Fatalf("expected static blackboard entry before dynamic turn, err=%v bb=%d", err, len(snap.Blackboard))
	}
	entryID := snap.Blackboard[0].ID

	var bbUpdatedEvents atomic.Int32
	res, err := runner.UpdateSwarmBlackboard(context.Background(), BlackboardUpdateRequest{
		CaseID:    caseID,
		EntryID:   entryID,
		Title:     "nativeSign",
		Value:     "libsign.so!0x9999",
		Reason:    "我觉得这个地址看起来好像不太对所以想换一个试试",
		AutoRerun: true,
		Locale:    "zh-CN",
	}, func(ev SwarmEvent) {
		if ev.Phase == SwarmEventBlackboardUpdated {
			bbUpdatedEvents.Add(1)
		}
	})
	if err != nil {
		t.Fatalf("UpdateSwarmBlackboard: %v", err)
	}
	if res.Updated || res.Cancelled {
		t.Fatalf("AI rejection must NOT mutate or cancel active run: %+v", res)
	}
	if res.Validation.Approved || res.Validation.Score != 28 || res.Validation.Verdict != BlackboardVerdictRejected || res.Validation.Fallback {
		t.Fatalf("unexpected AI rejection validation result: %+v", res.Validation)
	}
	if validatorCalls.Load() != 1 {
		t.Fatalf("expected 1 AI validator call, got %d", validatorCalls.Load())
	}
	if bbUpdatedEvents.Load() != 0 {
		t.Fatalf("expected 0 blackboard_updated events on rejection, got %d", bbUpdatedEvents.Load())
	}

	// Active run MUST still be alive and complete cleanly once unblocked!
	if !runner.isRunActive(caseID) {
		t.Fatal("expected active swarm run to remain running after rejected blackboard update")
	}
	close(releaseCh)
	select {
	case finalSess := <-runDone:
		if finalSess == nil || finalSess.Status != SwarmStatusCompleted {
			t.Fatalf("expected active run to finish completed after rejection, got %+v", finalSess)
		}
		if finalSess.Blackboard[0].Value != "libsign.so!0x4120" || finalSess.Blackboard[0].Revision != 0 {
			t.Fatalf("original blackboard entry was mutated on rejection: %+v", finalSess.Blackboard[0])
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for unblocked swarm run to finish")
	}

	// Verify UsageStore tracked the validator call under Scope="blackboard_validator".
	sum := usage.Summary(caseID, 20)
	foundValidatorUsage := false
	for _, rec := range sum.Recent {
		if rec.Scope == "blackboard_validator" && rec.PromptTokens == 110 && rec.CompletionTokens == 45 {
			foundValidatorUsage = true
			break
		}
	}
	if !foundValidatorUsage {
		t.Fatalf("expected blackboard_validator usage record in UsageStore, recent=%+v", sum.Recent)
	}
}

func TestBlackboardAISemanticApprovalRevisionHistoryMilestonesPromptAndDedup(t *testing.T) {
	const validatorAPIKey = "sk-secret-validator-key-998877"
	var lastUserPrompt string
	var promptMu sync.Mutex

	runner, store, usage, baseURL, _ := setupSwarmTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, userPrompt, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if !isBlackboardValidatorPrompt(sysPrompt) {
			http.Error(w, "unexpected prompt", http.StatusBadRequest)
			return
		}
		promptMu.Lock()
		lastUserPrompt = userPrompt
		promptMu.Unlock()

		writeOpenAIMockResp(w, mustJSON(t, map[string]any{
			"approved":       true,
			"score":          94,
			"summary":        "IDA 反编译与 Frida 堆栈实测一致，确认真实入口偏移为 0x4180 (leaked=" + validatorAPIKey + ")",
			"issues":         []string{},
			"impacted_roles": []string{SwarmRoleDynamic, SwarmRoleAlgo, SwarmRoleDeploy},
		}), "", 140, 52)
	}))
	addSwarmTestProfile(t, store, "p-val-ok", "Flash Validator", baseURL, "gemini-2.5-flash", validatorAPIKey, true)

	const caseID = "case-bb-ai-approve"
	path := seedPersistedSwarmSession(t, runner, makeFourLaneVerifiedSession(caseID))

	var events []SwarmEvent
	var evMu sync.Mutex
	res, err := runner.UpdateSwarmBlackboard(context.Background(), BlackboardUpdateRequest{
		CaseID:    caseID,
		EntryID:   "bb-sym-1",
		Kind:      "symbol",
		Title:     "nativeSign JNI entry",
		Value:     "libsign.so!0x4180",
		Evidence:  "IDA 9.0 + Frida Interceptor backtrace @ 0x4180",
		Reason:    "IDA 反编译发现 0x4120 仅为 thunk 跳转，Frida 实测真实签名计算函数偏移为 0x4180",
		AutoRerun: true,
		Locale:    "zh-CN",
	}, func(ev SwarmEvent) {
		evMu.Lock()
		events = append(events, ev)
		evMu.Unlock()
	})
	if err != nil {
		t.Fatalf("UpdateSwarmBlackboard: %v", err)
	}
	if !res.Updated || res.Cancelled {
		t.Fatalf("expected Updated=true Cancelled=false, got %+v", res)
	}
	if !res.Validation.Approved || res.Validation.Score != 94 || res.Validation.Verdict != BlackboardVerdictApproved || res.Validation.Fallback {
		t.Fatalf("unexpected validation result: %+v", res.Validation)
	}
	if strings.Contains(res.Validation.Summary, validatorAPIKey) {
		t.Fatalf("validator API key leaked in validation summary: %q", res.Validation.Summary)
	}
	if res.Entry == nil || res.Entry.Revision != 1 || res.Entry.UpdatedBy != "user" || res.Entry.PreviousValue != "libsign.so!0x4120" || res.Entry.Value != "libsign.so!0x4180" {
		t.Fatalf("unexpected updated entry: %+v", res.Entry)
	}
	if len(res.Entry.History) != 1 || res.Entry.History[0].Value != "libsign.so!0x4120" || res.Entry.History[0].ValidationScore != 94 {
		t.Fatalf("unexpected revision history: %+v", res.Entry.History)
	}

	// Verify nearby Blackboard context was included in validator prompt.
	promptMu.Lock()
	gotValidatorPrompt := lastUserPrompt
	promptMu.Unlock()
	if !strings.Contains(gotValidatorPrompt, "Gateway bundle") || !strings.Contains(gotValidatorPrompt, "libsign.so!0x4120") {
		t.Fatalf("expected validator prompt to include original entry and nearby blackboard context, got:\n%s", gotValidatorPrompt)
	}

	// Verify downstream milestones invalidated cleanly (Phase 1 edit -> parity_verified & service_deployed become gap).
	if res.Session == nil {
		t.Fatal("expected updated session snapshot in result")
	}
	if res.Session.Milestones[SwarmMilestoneStaticMapped] != MilestoneStatusVerified ||
		res.Session.Milestones[SwarmMilestoneDynamicCaptured] != MilestoneStatusVerified ||
		res.Session.Milestones[SwarmMilestoneAlgoReproduced] != MilestoneStatusVerified ||
		res.Session.Milestones[SwarmMilestoneParityVerified] != MilestoneStatusGap ||
		res.Session.Milestones[SwarmMilestoneServiceDeployed] != MilestoneStatusGap {
		t.Fatalf("unexpected milestones after Phase 1 edit: %+v", res.Session.Milestones)
	}
	if res.Session.Synthesis != nil {
		t.Fatalf("expected stale Synthesis to be cleared when AutoRerun=true")
	}
	if len(res.Session.Conversation) != 1 || res.Session.Conversation[0].Sender != "user" || !strings.Contains(res.Session.Conversation[0].Content, "0x4180") {
		t.Fatalf("expected audited user conversation note, got %+v", res.Session.Conversation)
	}

	wantRoles := []string{SwarmRoleDynamic, SwarmRoleAlgo, SwarmRoleDeploy}
	if !reflect.DeepEqual(res.RerunRoles, wantRoles) {
		t.Fatalf("RerunRoles = %v, want %v", res.RerunRoles, wantRoles)
	}
	for _, wantSub := range []string{"【人工校正证据已校验通过】", "Phase 1", "nativeSign JNI entry", "libsign.so!0x4120", "libsign.so!0x4180", "禁止沿用已废弃旧值"} {
		if !strings.Contains(res.RerunPrompt, wantSub) {
			t.Errorf("RerunPrompt missing %q: %s", wantSub, res.RerunPrompt)
		}
	}

	// Verify live blackboard_updated event.
	evMu.Lock()
	evCount := len(events)
	var ev SwarmEvent
	if evCount > 0 {
		ev = events[0]
	}
	evMu.Unlock()
	if evCount != 1 || ev.Phase != SwarmEventBlackboardUpdated || ev.Entry == nil || ev.Entry.Revision != 1 || ev.Session == nil {
		t.Fatalf("expected 1 blackboard_updated event with entry & session, got count=%d ev=%+v", evCount, ev)
	}

	// Verify buildSwarmLaneUserPrompt annotates [USER-VERIFIED v1 | reason: ...].
	lanePrompt := buildSwarmLaneUserPrompt(
		res.Session, DefaultSwarmRoles()[1], "", nil, nil, "", 0, "", "", 1, "", nil, "", 1, 8, true,
	)
	if !strings.Contains(lanePrompt, "[USER-VERIFIED v1 | reason:") || !strings.Contains(lanePrompt, "replaces deprecated: libsign.so!0x4120") {
		t.Fatalf("expected [USER-VERIFIED] annotation in buildSwarmLaneUserPrompt, got:\n%s", lanePrompt)
	}

	// Verify SwarmSession.Clone deep-copies Blackboard entry History.
	cloned := res.Session.Clone()
	cloned.Blackboard[0].History[0].Value = "mutated-clone"
	if res.Session.Blackboard[0].History[0].Value != "libsign.so!0x4120" {
		t.Fatalf("SwarmSession.Clone did not deep-copy Blackboard entry History")
	}

	// Verify persisted file permissions (0600 on Unix) and disk reload parity.
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(path)
		if statErr != nil {
			t.Fatalf("stat persisted session: %v", statErr)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("expected 0600 permissions on persisted session, got %o", perm)
		}
	}
	reloaded, err := runner.GetSession(caseID)
	if err != nil {
		t.Fatalf("GetSession reload: %v", err)
	}
	if reloaded.Blackboard[0].Revision != 1 || reloaded.Blackboard[0].Value != "libsign.so!0x4180" || len(reloaded.Blackboard[0].History) != 1 {
		t.Fatalf("disk reload mismatch: %+v", reloaded.Blackboard[0])
	}

	// Verify publishBlackboardEntries blocks agents from re-introducing superseded old value libsign.so!0x4120.
	act := &activeSwarmRun{session: reloaded.Clone(), path: path}
	runner.publishBlackboardEntries(act, path, DefaultSwarmRoles()[0], "gpt-4.1", []swarmBlackboardDraft{
		{Kind: "symbol", Title: "nativeSign JNI entry", Value: "libsign.so!0x4120", Evidence: "stale cache"},
	}, true, nil, nil)
	if len(act.session.Blackboard) != len(reloaded.Blackboard) {
		t.Fatalf("publishBlackboardEntries re-introduced deprecated user-corrected value: len=%d want=%d", len(act.session.Blackboard), len(reloaded.Blackboard))
	}

	// Verify Revision history cap at 10 across 12 sequential updates.
	for i := 2; i <= 12; i++ {
		upd, uErr := runner.UpdateSwarmBlackboard(context.Background(), BlackboardUpdateRequest{
			CaseID:    caseID,
			EntryID:   "bb-sym-1",
			Title:     "nativeSign JNI entry",
			Value:     fmt.Sprintf("libsign.so!0x%x", 0x4180+i*0x10),
			Reason:    fmt.Sprintf("IDA + Frida 验证确认第 %d 次修订偏移地址为 0x%x", i, 0x4180+i*0x10),
			AutoRerun: false,
			Locale:    "zh-CN",
		}, nil)
		if uErr != nil || !upd.Updated {
			t.Fatalf("update #%d failed: err=%v res=%+v", i, uErr, upd)
		}
		if upd.Entry.Revision != i {
			t.Fatalf("update #%d expected Revision=%d, got %d", i, i, upd.Entry.Revision)
		}
		if len(upd.Entry.History) > maxBlackboardRevisionHistory {
			t.Fatalf("history length %d exceeded cap %d", len(upd.Entry.History), maxBlackboardRevisionHistory)
		}
	}
	finalReload, _ := runner.GetSession(caseID)
	if len(finalReload.Blackboard[0].History) != maxBlackboardRevisionHistory {
		t.Fatalf("expected history capped at %d, got %d", maxBlackboardRevisionHistory, len(finalReload.Blackboard[0].History))
	}

	// Verify Phase 4 edit with AutoRerun=false only invalidates service_deployed and keeps Synthesis intact.
	const caseIDP4 = "case-bb-p4-only"
	seedPersistedSwarmSession(t, runner, makeFourLaneVerifiedSession(caseIDP4))
	p4Res, err := runner.UpdateSwarmBlackboard(context.Background(), BlackboardUpdateRequest{
		CaseID:    caseIDP4,
		EntryID:   "bb-deploy-4",
		Title:     "Gateway bundle",
		Value:     "/tmp/cap-deploy/signlab-v2/Dockerfile",
		Reason:    "Docker 实测部署目录已迁移至 signlab-v2，需更新网关产物路径",
		AutoRerun: false,
		Locale:    "zh-CN",
	}, nil)
	if err != nil || !p4Res.Updated {
		t.Fatalf("Phase 4 update failed: err=%v res=%+v", err, p4Res)
	}
	if p4Res.Session.Milestones[SwarmMilestoneParityVerified] != MilestoneStatusVerified {
		t.Fatalf("Phase 4 edit must NOT invalidate parity_verified: %+v", p4Res.Session.Milestones)
	}
	if p4Res.Session.Milestones[SwarmMilestoneServiceDeployed] != MilestoneStatusGap {
		t.Fatalf("Phase 4 edit must invalidate service_deployed: %+v", p4Res.Session.Milestones)
	}
	if p4Res.Session.Synthesis == nil {
		t.Fatalf("AutoRerun=false must preserve existing Synthesis")
	}
	if !reflect.DeepEqual(p4Res.RerunRoles, []string{SwarmRoleDeploy}) {
		t.Fatalf("Phase 4 RerunRoles = %v, want [%s]", p4Res.RerunRoles, SwarmRoleDeploy)
	}

	// Verify UsageStore recorded validator tokens.
	sum := usage.Summary(caseID, 20)
	if sum.TotalPromptTokens == 0 || sum.TotalCompletionTokens == 0 {
		t.Fatalf("expected non-zero validator usage tokens, got %+v", sum)
	}
}

func TestBlackboardDeterministicOfflineFallback(t *testing.T) {
	// Case A: Offline (no AI profile configured at all).
	capDir := t.TempDir()
	store, err := NewConfigStore(capDir)
	if err != nil {
		t.Fatalf("NewConfigStore: %v", err)
	}
	runner := NewSwarmRunner(capDir, store, NewClient())

	const caseID = "case-bb-offline"
	seedPersistedSwarmSession(t, runner, makeFourLaneVerifiedSession(caseID))

	// 1. Vague English text containing "so" as a stopword (must NOT falsely trigger .so keyword!).
	rej1, err := runner.UpdateSwarmBlackboard(context.Background(), BlackboardUpdateRequest{
		CaseID:  caseID,
		EntryID: "bb-sym-1",
		Title:   "nativeSign JNI entry",
		Value:   "libsign.so!0x4180",
		Reason:  "this entry looks so wrong please change it to something else",
		Locale:  "en",
	}, nil)
	if err != nil {
		t.Fatalf("offline vague reject error: %v", err)
	}
	if rej1.Updated || rej1.Validation.Approved || !rej1.Validation.Fallback {
		t.Fatalf("expected offline deterministic rejection with Fallback=true, got %+v", rej1)
	}

	// 2. Too short for offline fallback (<12 runes, even with keyword).
	rej2, err := runner.UpdateSwarmBlackboard(context.Background(), BlackboardUpdateRequest{
		CaseID:  caseID,
		EntryID: "bb-sym-1",
		Title:   "nativeSign JNI entry",
		Value:   "libsign.so!0x4180",
		Reason:  "Frida实测不对", // 9 runes: passes Layer 1 (>=8), fails Layer 2 fallback (<12)
		Locale:  "zh-CN",
	}, nil)
	if err != nil {
		t.Fatalf("offline short reject error: %v", err)
	}
	if rej2.Updated || rej2.Validation.Approved || !rej2.Validation.Fallback {
		t.Fatalf("expected offline short rejection with Fallback=true, got %+v", rej2)
	}

	// 3. Grounded technical rationale in EN -> approved via deterministic fallback.
	okEN, err := runner.UpdateSwarmBlackboard(context.Background(), BlackboardUpdateRequest{
		CaseID:  caseID,
		EntryID: "bb-sym-1",
		Title:   "nativeSign JNI entry",
		Value:   "libsign.so!0x4180",
		Reason:  "Frida hook trace confirmed actual JNI offset 0x4180 in libsign.so",
		Locale:  "en",
	}, nil)
	if err != nil {
		t.Fatalf("offline EN approve error: %v", err)
	}
	if !okEN.Updated || !okEN.Validation.Approved || !okEN.Validation.Fallback || okEN.Entry.Revision != 1 {
		t.Fatalf("expected offline EN approval with Fallback=true, got %+v", okEN)
	}

	// Case B: Configured LLM returns HTTP 500 / malformed JSON -> gracefully falls back to deterministic check.
	runnerErr, storeErr, _, baseURL, _ := setupSwarmTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeOpenAIMockResp(w, "not valid json at all", "", 20, 10)
	}))
	runnerErr.retryBaseDelay = time.Millisecond
	runnerErr.retryMaxDelay = 5 * time.Millisecond
	addSwarmTestProfile(t, storeErr, "p-broken", "Broken JSON Model", baseURL, "gemini-2.5-flash", "sk-broken-123", true)

	const caseIDBroken = "case-bb-malformed-fallback"
	seedPersistedSwarmSession(t, runnerErr, makeFourLaneVerifiedSession(caseIDBroken))

	okZH, err := runnerErr.UpdateSwarmBlackboard(context.Background(), BlackboardUpdateRequest{
		CaseID:  caseIDBroken,
		EntryID: "bb-sym-1",
		Title:   "nativeSign JNI entry",
		Value:   "libsign.so!0x4200",
		Reason:  "通过 IDA 反编译 libsign.so 实测确认真实签名偏移应为 0x4200",
		Locale:  "zh-CN",
	}, nil)
	if err != nil {
		t.Fatalf("malformed fallback error: %v", err)
	}
	if !okZH.Updated || !okZH.Validation.Approved || !okZH.Validation.Fallback || okZH.Entry.Value != "libsign.so!0x4200" {
		t.Fatalf("expected deterministic fallback approval on malformed LLM JSON, got %+v", okZH)
	}
}

func TestBlackboardActiveRunCancelAndImmediateRerun(t *testing.T) {
	inFlightCh := make(chan struct{})
	var closeInFlight sync.Once
	var dynamicCalls atomic.Int32
	var mu sync.Mutex
	var rerunDynamicPrompt string

	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, userPrompt, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if isBlackboardValidatorPrompt(sysPrompt) {
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"approved":       true,
				"score":          95,
				"summary":        "Frida backtrace verified real JNI entrypoint at 0x4180.",
				"issues":         []string{},
				"impacted_roles": []string{SwarmRoleDynamic},
			}), "", 90, 35)
			return
		}
		role := detectSwarmPromptRole(sysPrompt)
		switch role {
		case SwarmRoleStatic:
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Static mapped entry",
				"plan":    "Finish static",
				"action":  "finish",
				"summary": "Mapped nativeSign at 0x4120",
				"verdict": "confirmed",
				"blackboard": []map[string]any{
					{"kind": "symbol", "title": "nativeSign", "value": "libsign.so!0x4120", "evidence": "ELF table"},
				},
			}), "", 30, 20)
		case SwarmRoleDynamic:
			n := dynamicCalls.Add(1)
			if n == 1 {
				closeInFlight.Do(func() { close(inFlightCh) })
				<-r.Context().Done()
				return
			}
			mu.Lock()
			rerunDynamicPrompt = userPrompt
			mu.Unlock()
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Hooked corrected offset 0x4180",
				"plan":    "Finish dynamic",
				"action":  "finish",
				"summary": "Captured live X-Sign at libsign.so!0x4180.",
				"verdict": "confirmed",
			}), "", 35, 22)
		default:
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"executive_summary": "Re-verified with corrected offset 0x4180.",
				"overall_verdict":   "confirmed",
			}), "", 20, 10)
		}
	}))
	addSwarmTestProfile(t, store, "p-cancel-rerun", "Swarm Model", baseURL, "gemini-2.5-flash", "sk-cancel-123", true)

	const caseID = "case-bb-cancel-rerun"
	reporterOff := false
	firstRunDone := make(chan *SwarmSession, 1)
	go func() {
		sess, _ := runner.RunSwarm(context.Background(), SwarmRunRequest{
			CaseID:           caseID,
			Goal:             "Hook nativeSign in libsign.so",
			ExecutionMode:    SwarmExecStaged,
			Roles:            []string{SwarmRoleStatic, SwarmRoleDynamic},
			MaxStepsPerAgent: 2,
			ReporterEnabled:  &reporterOff,
		}, nil, nil)
		firstRunDone <- sess
	}()

	select {
	case <-inFlightCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for dynamic lane in flight")
	}

	snap, err := runner.GetSession(caseID)
	if err != nil || len(snap.Blackboard) == 0 {
		t.Fatalf("expected static blackboard entry, err=%v len=%d", err, len(snap.Blackboard))
	}

	upd, err := runner.UpdateSwarmBlackboard(context.Background(), BlackboardUpdateRequest{
		CaseID:    caseID,
		EntryID:   snap.Blackboard[0].ID,
		Title:     "nativeSign",
		Value:     "libsign.so!0x4180",
		Evidence:  "Frida Interceptor backtrace confirmed 0x4180",
		Reason:    "Frida backtrace verified real JNI entrypoint is libsign.so!0x4180 instead of thunk 0x4120",
		AutoRerun: true,
		Locale:    "en",
	}, nil)
	if err != nil {
		t.Fatalf("UpdateSwarmBlackboard: %v", err)
	}
	if !upd.Updated || !upd.Cancelled || !upd.Validation.Approved {
		t.Fatalf("expected Updated=true Cancelled=true Approved=true, got %+v", upd)
	}

	// Wait briefly for first goroutine to return (slot should already be released!).
	select {
	case <-firstRunDone:
	case <-time.After(2 * time.Second):
		t.Fatal("first run goroutine did not exit after cancel")
	}

	// Immediately trigger targeted rerun without any sleep — slot MUST be free!
	rerunSess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:           caseID,
		Resume:           true,
		TargetRoles:      upd.RerunRoles,
		FollowUp:         upd.RerunPrompt,
		MaxStepsPerAgent: 2,
		ReporterEnabled:  &reporterOff,
	}, nil, nil)
	if err != nil {
		t.Fatalf("immediate targeted rerun failed: %v", err)
	}
	if rerunSess.Status != SwarmStatusCompleted {
		t.Fatalf("expected completed rerun session, got %q", rerunSess.Status)
	}

	mu.Lock()
	gotPrompt := rerunDynamicPrompt
	mu.Unlock()
	if !strings.Contains(gotPrompt, "[USER-VERIFIED v1") || !strings.Contains(gotPrompt, "libsign.so!0x4180") {
		t.Fatalf("expected rerun dynamic prompt to include [USER-VERIFIED v1] and revised value 0x4180, got:\n%s", gotPrompt)
	}
}

func TestBlackboardComputeImpactedRolesAndSecretRedaction(t *testing.T) {
	fullLanes := makeFourLaneVerifiedSession("c").Lanes
	if got := ComputeImpactedRolesForPhase(1, fullLanes, nil); !reflect.DeepEqual(got, []string{SwarmRoleDynamic, SwarmRoleAlgo, SwarmRoleDeploy}) {
		t.Fatalf("phase 1 full lanes = %v", got)
	}
	if got := ComputeImpactedRolesForPhase(2, fullLanes, nil); !reflect.DeepEqual(got, []string{SwarmRoleAlgo, SwarmRoleDeploy}) {
		t.Fatalf("phase 2 full lanes = %v", got)
	}
	if got := ComputeImpactedRolesForPhase(3, fullLanes, nil); !reflect.DeepEqual(got, []string{SwarmRoleAlgo, SwarmRoleDeploy}) {
		t.Fatalf("phase 3 full lanes = %v", got)
	}
	if got := ComputeImpactedRolesForPhase(4, fullLanes, nil); !reflect.DeepEqual(got, []string{SwarmRoleDeploy}) {
		t.Fatalf("phase 4 full lanes = %v", got)
	}

	staticOnly := []SwarmAgentLane{{Role: SwarmRoleStatic, Phase: 1}}
	if got := ComputeImpactedRolesForPhase(1, staticOnly, nil); !reflect.DeepEqual(got, []string{SwarmRoleStatic}) {
		t.Fatalf("phase 1 static-only fallback = %v", got)
	}
	dynamicOnly := []SwarmAgentLane{{Role: SwarmRoleDynamic, Phase: 2}}
	if got := ComputeImpactedRolesForPhase(2, dynamicOnly, nil); !reflect.DeepEqual(got, []string{SwarmRoleDynamic}) {
		t.Fatalf("phase 2 dynamic-only fallback = %v", got)
	}

	// Explicit roles filtered to session lanes and ordered by phase.
	if got := ComputeImpactedRolesForPhase(1, fullLanes, []string{SwarmRoleDeploy, SwarmRoleAlgo, "invalid-role"}); !reflect.DeepEqual(got, []string{SwarmRoleAlgo, SwarmRoleDeploy}) {
		t.Fatalf("explicit roles = %v", got)
	}

	// Secret redaction on proposed fields & reason (offline fallback path).
	capDir := t.TempDir()
	store, err := NewConfigStore(capDir)
	if err != nil {
		t.Fatalf("NewConfigStore: %v", err)
	}
	runner := NewSwarmRunner(capDir, store, NewClient())
	const caseID = "case-bb-redact"
	path := seedPersistedSwarmSession(t, runner, makeFourLaneVerifiedSession(caseID))

	rawSecret := "sk-proj-ABCDEF1234567890SECRETTOKEN999"
	res, err := runner.UpdateSwarmBlackboard(context.Background(), BlackboardUpdateRequest{
		CaseID:   caseID,
		EntryID:  "bb-sym-1",
		Title:    "Auth Header Sample",
		Value:    "Authorization: Bearer " + rawSecret,
		Evidence: "Frida trace captured token " + rawSecret,
		Reason:   "Frida hook trace verified endpoint header key against " + rawSecret,
		Locale:   "en",
	}, nil)
	if err != nil || !res.Updated {
		t.Fatalf("redaction update failed: err=%v res=%+v", err, res)
	}
	diskData, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatalf("read persisted file: %v", err)
	}
	if strings.Contains(string(diskData), rawSecret) || strings.Contains(res.RerunPrompt, rawSecret) {
		t.Fatalf("raw secret leaked into persisted session or rerun prompt!")
	}
}

func TestAddSwarmBlackboardEntryEmptyCaseIdleShellAndDownstreamRoles(t *testing.T) {
	capDir := t.TempDir()
	store, err := NewConfigStore(capDir)
	if err != nil {
		t.Fatalf("NewConfigStore: %v", err)
	}
	const profileSecret = "sk-operator-profile-secret-889900"
	addSwarmTestProfile(t, store, "p-add-sec", "Secret Profile", "http://127.0.0.1:9", "gpt-4.1", profileSecret, true)
	runner := NewSwarmRunner(capDir, store, NewClient())

	const caseID = "case-bb-add-empty"
	var events []SwarmEvent
	var evMu sync.Mutex
	emit := func(ev SwarmEvent) {
		evMu.Lock()
		events = append(events, ev)
		evMu.Unlock()
	}

	// Validation errors must fail without creating a session file.
	if _, err := runner.AddSwarmBlackboardEntry(context.Background(), BlackboardAddRequest{
		CaseID: caseID,
		Phase:  "dynamic",
		Title:  "   ",
		Value:  "HMAC-SHA256",
	}, emit); err == nil {
		t.Fatal("expected error for empty title")
	}
	if _, err := runner.AddSwarmBlackboardEntry(context.Background(), BlackboardAddRequest{
		CaseID: caseID,
		Phase:  "dynamic",
		Title:  "Sign Algo",
		Value:  "   ",
	}, emit); err == nil {
		t.Fatal("expected error for empty value")
	}
	path, err := runner.swarmFilePath(caseID)
	if err != nil {
		t.Fatalf("swarmFilePath: %v", err)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("expected no session file on disk after validation errors, got statErr=%v", statErr)
	}

	// Add dynamic Frida finding to a brand-new case with no prior Swarm.
	res, err := runner.AddSwarmBlackboardEntry(context.Background(), BlackboardAddRequest{
		CaseID:       caseID,
		Phase:        "dynamic",
		Kind:         "hook_finding",
		Title:        "X-Sign Frida Hook Finding",
		Value:        "Confirmed HMAC-SHA256(body+ts, key=s3cr3t) leak=" + profileSecret,
		Detail:       "Attached com.demo.app via launch_attach",
		Source:       "operator_frida",
		ArtifactPath: "scripts/frida-sign.js, evidence/frida-sign.log",
	}, emit)
	if err != nil {
		t.Fatalf("AddSwarmBlackboardEntry(dynamic): %v", err)
	}
	if res.Session == nil || res.Session.Status != SwarmStatusIdle || res.Session.CaseID != caseID {
		t.Fatalf("expected clean idle SwarmSession shell, got %+v", res.Session)
	}
	if !res.Entry.Verified || res.Entry.Phase != 2 || res.Entry.Role != SwarmRoleDynamic || res.Entry.Kind != "hook" {
		t.Fatalf("unexpected entry metadata: %+v", res.Entry)
	}
	if res.Entry.Source != "operator_frida" || res.Entry.ArtifactPath != "scripts/frida-sign.js, evidence/frida-sign.log" {
		t.Fatalf("unexpected source/artifact_path: %+v", res.Entry)
	}
	if strings.Contains(res.Entry.Value, profileSecret) {
		t.Fatalf("profile secret leaked into entry value: %q", res.Entry.Value)
	}
	wantDynRerun := []string{SwarmRoleAlgo, SwarmRoleDeploy}
	if !reflect.DeepEqual(res.RecommendedRerunRoles, wantDynRerun) {
		t.Fatalf("dynamic recommended rerun roles = %v, want %v", res.RecommendedRerunRoles, wantDynRerun)
	}

	// Verify persisted file permissions (0600 on Unix) and no leaked secret on disk.
	if runtime.GOOS != "windows" {
		fi, statErr := os.Stat(path)
		if statErr != nil {
			t.Fatalf("stat persisted file: %v", statErr)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("persisted session mode = %#o, want 0600", fi.Mode().Perm())
		}
	}
	diskBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read persisted file: %v", err)
	}
	if strings.Contains(string(diskBytes), profileSecret) {
		t.Fatalf("profile secret leaked onto disk")
	}

	// Verify blackboard_updated event was emitted.
	evMu.Lock()
	evCount := len(events)
	var firstEv SwarmEvent
	if evCount > 0 {
		firstEv = events[0]
	}
	evMu.Unlock()
	if evCount != 1 || firstEv.Phase != SwarmEventBlackboardUpdated || firstEv.Entry == nil || firstEv.Entry.ID != res.Entry.ID {
		t.Fatalf("unexpected emitted events: count=%d first=%+v", evCount, firstEv)
	}

	// Verify phase -> recommended rerun roles across traffic, static, emulate, synthesis.
	phaseExpectations := []struct {
		phase     string
		kind      string
		wantPhase int
		wantRole  string
		wantKind  string
		wantRerun []string
	}{
		{
			phase:     "traffic",
			kind:      "endpoint",
			wantPhase: 1,
			wantRole:  SwarmRoleStatic,
			wantKind:  "endpoint",
			wantRerun: []string{SwarmRoleStatic, SwarmRoleDynamic, SwarmRoleAlgo, SwarmRoleDeploy},
		},
		{
			phase:     "static",
			kind:      "symbol",
			wantPhase: 1,
			wantRole:  SwarmRoleStatic,
			wantKind:  "symbol",
			wantRerun: []string{SwarmRoleDynamic, SwarmRoleAlgo, SwarmRoleDeploy},
		},
		{
			phase:     "emulate",
			kind:      "signature_algo",
			wantPhase: 3,
			wantRole:  SwarmRoleAlgo,
			wantKind:  "crypto",
			wantRerun: []string{SwarmRoleAlgo, SwarmRoleDeploy},
		},
		{
			phase:     "synthesis",
			kind:      "deploy",
			wantPhase: 4,
			wantRole:  SwarmRoleDeploy,
			wantKind:  "deploy",
			wantRerun: []string{SwarmRoleDeploy},
		},
	}

	for _, tc := range phaseExpectations {
		addRes, addErr := runner.AddSwarmBlackboardEntry(context.Background(), BlackboardAddRequest{
			CaseID: caseID,
			Phase:  tc.phase,
			Kind:   tc.kind,
			Title:  "Entry for " + tc.phase,
			Value:  "Verified value for " + tc.phase,
		}, nil)
		if addErr != nil {
			t.Fatalf("AddSwarmBlackboardEntry(%s): %v", tc.phase, addErr)
		}
		if addRes.Entry.Phase != tc.wantPhase || addRes.Entry.Role != tc.wantRole || addRes.Entry.Kind != tc.wantKind {
			t.Fatalf("phase=%s got (phase=%d role=%s kind=%s), want (%d %s %s)",
				tc.phase, addRes.Entry.Phase, addRes.Entry.Role, addRes.Entry.Kind, tc.wantPhase, tc.wantRole, tc.wantKind)
		}
		if !reflect.DeepEqual(addRes.RecommendedRerunRoles, tc.wantRerun) {
			t.Fatalf("phase=%s recommended rerun roles = %v, want %v", tc.phase, addRes.RecommendedRerunRoles, tc.wantRerun)
		}
	}

	loaded, err := runner.GetSession(caseID)
	if err != nil || loaded == nil {
		t.Fatalf("GetSession: err=%v loaded=%v", err, loaded)
	}
	if len(loaded.Blackboard) != 5 {
		t.Fatalf("expected 5 persisted blackboard entries, got %d", len(loaded.Blackboard))
	}
}

func TestAddSwarmBlackboardEntryExistingSessionAndFirstLaunchCarryover(t *testing.T) {
	var sawPrePinned atomic.Bool
	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, userPrompt, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if strings.Contains(userPrompt, "PrePinnedFridaKeyMarker") {
			sawPrePinned.Store(true)
		}
		role := detectSwarmPromptRole(sysPrompt)
		if role != "" {
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Used pre-pinned blackboard finding",
				"plan":    "Finish",
				"action":  "finish",
				"summary": "Done",
				"verdict": "confirmed",
			}), "", 20, 15)
			return
		}
		writeOpenAIMockResp(w, mustJSON(t, map[string]any{
			"executive_summary": "Synthesized with pre-pinned finding.",
			"overall_verdict":   "confirmed",
		}), "", 15, 10)
	}))
	addSwarmTestProfile(t, store, "p-carry", "Test Model", baseURL, "gpt-4.1", "sk-carry-123456", true)

	// 1. Existing completed session: appending preserves all prior entries & lanes.
	const existingCaseID = "case-bb-add-existing"
	seedPersistedSwarmSession(t, runner, makeFourLaneVerifiedSession(existingCaseID))
	addExisting, err := runner.AddSwarmBlackboardEntry(context.Background(), BlackboardAddRequest{
		CaseID: existingCaseID,
		Phase:  "dynamic",
		Kind:   "crypto_key",
		Title:  "AES Key Dump",
		Value:  "AES-128-CBC key captured from Frida Interceptor",
		Source: "operator_frida",
	}, nil)
	if err != nil {
		t.Fatalf("AddSwarmBlackboardEntry(existing): %v", err)
	}
	if addExisting.Session == nil || len(addExisting.Session.Blackboard) != 3 {
		t.Fatalf("expected 3 entries (2 prior + 1 new), got %+v", addExisting.Session)
	}
	if addExisting.Session.Status != SwarmStatusCompleted {
		t.Fatalf("expected existing session status preserved as completed, got %q", addExisting.Session.Status)
	}

	// 2. Empty case -> pre-pin entry before Swarm -> first fresh RunSwarm preserves & injects it!
	const carryoverCaseID = "case-bb-carryover"
	if _, err := runner.AddSwarmBlackboardEntry(context.Background(), BlackboardAddRequest{
		CaseID: carryoverCaseID,
		Phase:  "dynamic",
		Kind:   "hook_finding",
		Title:  "PrePinnedFridaKeyMarker",
		Value:  "libsign.so!0x5540 returns hex signature",
		Source: "operator_frida",
	}, nil); err != nil {
		t.Fatalf("pre-pin AddSwarmBlackboardEntry: %v", err)
	}

	reporterOff := false
	sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:           carryoverCaseID,
		Goal:             "Reconstruct signing algorithm",
		ExecutionMode:    SwarmExecStaged,
		Roles:            []string{SwarmRoleStatic},
		MaxStepsPerAgent: 2,
		ReporterEnabled:  &reporterOff,
	}, nil, nil)
	if err != nil {
		t.Fatalf("RunSwarm after pre-pin: %v", err)
	}
	if sess == nil || len(sess.Blackboard) == 0 || sess.Blackboard[0].Title != "PrePinnedFridaKeyMarker" {
		t.Fatalf("expected pre-pinned entry to carry over into first Swarm run, got %+v", sess)
	}
	if !sawPrePinned.Load() {
		t.Fatal("expected specialist agent prompt to receive pre-pinned Blackboard entry")
	}
}
