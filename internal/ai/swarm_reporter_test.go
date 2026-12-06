package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func isSidecarReporterPrompt(sysPrompt string) bool {
	return strings.Contains(sysPrompt, "Sidecar Progress Reporter Agent")
}

func TestSwarmReporterPeriodicTickDeltaAndAntiSpam(t *testing.T) {
	step1Blocked := make(chan struct{})
	step1Release := make(chan struct{})
	step2Blocked := make(chan struct{})
	step2Release := make(chan struct{})

	var (
		mu                   sync.Mutex
		reporterCalls        int
		reporterModels       []string
		reporterUserPrompts  []string
		staticTurns          int
		reportEvents         []SwarmEvent
		step1BlockedOnce     sync.Once
		step2BlockedOnce     sync.Once
		secondReportArrived  = make(chan struct{})
		secondReportOnce     sync.Once
		firstReportArrived   = make(chan struct{})
		firstReportOnce      sync.Once
	)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		model, sysPrompt, userPrompt, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		if isSidecarReporterPrompt(sysPrompt) {
			mu.Lock()
			reporterCalls++
			callNum := reporterCalls
			reporterModels = append(reporterModels, model)
			reporterUserPrompts = append(reporterUserPrompts, userPrompt)
			mu.Unlock()

			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"progress_pct":    callNum * 25,
				"headline":        fmt.Sprintf("Briefing #%d: static lane progressing", callNum),
				"overall_summary": fmt.Sprintf("Live sidecar synthesis #%d across active lanes.", callNum),
				"lane_digests": map[string]string{
					SwarmRoleStatic: fmt.Sprintf("Static analyst active at check #%d", callNum),
				},
				"new_breakthroughs":  []string{fmt.Sprintf("Discovery batch #%d", callNum)},
				"blockers":           []string{},
				"recommended_action": "Continue monitoring",
			}), "", 40, 22)
			return
		}

		role := detectSwarmPromptRole(sysPrompt)
		if role == "synthesis" {
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"executive_summary": "Static lane finished with sidecar briefings active.",
				"overall_verdict":   "confirmed",
			}), "", 30, 15)
			return
		}

		mu.Lock()
		staticTurns++
		cur := staticTurns
		mu.Unlock()

		switch cur {
		case 1:
			step1BlockedOnce.Do(func() { close(step1Blocked) })
			select {
			case <-step1Release:
			case <-r.Context().Done():
				return
			}
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Inspect JNI entry",
				"plan":    "Search static symbols",
				"action":  "tool",
				"tool":    "jadx_search_source",
				"args":    map[string]any{"query": "nativeSign"},
				"blackboard": []map[string]any{
					{
						"kind":     "symbol",
						"title":    "nativeSign entry",
						"value":    "libsign.so!0x4120",
						"evidence": "JNI_OnLoad table",
					},
				},
			}), "", 35, 20)
		default:
			step2BlockedOnce.Do(func() { close(step2Blocked) })
			select {
			case <-step2Release:
			case <-r.Context().Done():
				return
			}
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":      "Static analysis complete",
				"plan":         "Finish",
				"action":       "finish",
				"summary":      "Mapped libsign.so!0x4120 cleanly.",
				"key_findings": []string{"JNI nativeSign @ 0x4120"},
				"verdict":      "confirmed",
				"confidence":   0.95,
			}), "", 35, 20)
		}
	})

	runner, store, usage, baseURL, _ := setupSwarmTestEnv(t, handler)
	runner.reporterTickOverride = 40 * time.Millisecond
	addSwarmTestProfile(t, store, "p-main", "Primary Deep Model", baseURL, "gpt-4.1", "sk-main-secret-123456", true)
	addSwarmTestProfile(t, store, "p-flash", "Fast Flash Model", baseURL, "gemini-2.5-flash", "sk-flash-secret-654321", false)

	provider := func(role string) ([]AgentToolSpec, AgentToolHandler) {
		return []AgentToolSpec{{Name: "jadx_search_source", Description: "Search decompiled source"}},
			func(ctx context.Context, call AgentToolCall) (string, error) {
				return `{"matches":["Java_com_app_Sign_nativeSign"]}`, nil
			}
	}

	doneCh := make(chan *SwarmSession, 1)
	errCh := make(chan error, 1)
	go func() {
		s, runErr := runner.RunSwarm(context.Background(), SwarmRunRequest{
			CaseID:              "case-reporter-tick",
			Goal:                "Test periodic sidecar reporter with delta tracking and anti-spam",
			Roles:               []string{SwarmRoleStatic},
			MaxStepsPerAgent:    4,
			ReporterIntervalSec: 5, // should clamp to MinSwarmReporterIntervalSec (15)
		}, provider, func(ev SwarmEvent) {
			if ev.Phase == SwarmEventProgressReport {
				mu.Lock()
				reportEvents = append(reportEvents, ev)
				cnt := len(reportEvents)
				mu.Unlock()
				if cnt >= 1 {
					firstReportOnce.Do(func() { close(firstReportArrived) })
				}
				if cnt >= 2 {
					secondReportOnce.Do(func() { close(secondReportArrived) })
				}
			}
		})
		errCh <- runErr
		doneCh <- s
	}()

	// Wait until lane enters step 1 and Report #1 fires.
	select {
	case <-step1Blocked:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for step 1")
	}
	select {
	case <-firstReportArrived:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first timer progress_report")
	}

	// Hold state unchanged across several tick intervals (~220ms = 5+ ticks) to verify anti-spam skips unchanged ticks!
	time.Sleep(220 * time.Millisecond)
	mu.Lock()
	callsDuringIdleWait := reporterCalls
	mu.Unlock()
	if callsDuringIdleWait != 1 {
		t.Fatalf("anti-spam failed: expected exactly 1 reporter call while state unchanged, got %d", callsDuringIdleWait)
	}

	// Release step 1 so tool executes & publishes Blackboard entry -> state fingerprint changes!
	close(step1Release)
	select {
	case <-step2Blocked:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for step 2")
	}
	select {
	case <-secondReportArrived:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for second timer progress_report after state change")
	}

	// Release step 2 so swarm finishes cleanly.
	close(step2Release)

	var sess *SwarmSession
	select {
	case runErr := <-errCh:
		if runErr != nil {
			t.Fatalf("RunSwarm failed: %v", runErr)
		}
		sess = <-doneCh
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for swarm completion")
	}

	if sess.Status != SwarmStatusCompleted {
		t.Fatalf("Status = %q, want completed", sess.Status)
	}
	if !sess.ReporterEnabled {
		t.Fatal("expected ReporterEnabled=true")
	}
	if sess.ReporterIntervalSec != MinSwarmReporterIntervalSec {
		t.Fatalf("ReporterIntervalSec = %d, want clamped %d", sess.ReporterIntervalSec, MinSwarmReporterIntervalSec)
	}
	if sess.ReporterProfileID != "p-flash" {
		t.Fatalf("ReporterProfileID = %q, want auto-selected flash profile %q", sess.ReporterProfileID, "p-flash")
	}
	if len(sess.ProgressReports) < 2 {
		t.Fatalf("expected >= 2 persisted progress reports, got %d", len(sess.ProgressReports))
	}
	if sess.ProgressReports[0].Seq != 1 || sess.ProgressReports[1].Seq != 2 {
		t.Fatalf("unexpected report seqs: %d, %d", sess.ProgressReports[0].Seq, sess.ProgressReports[1].Seq)
	}
	if sess.ProgressReports[0].Trigger != SwarmReportTriggerTimer || sess.ProgressReports[0].Fallback {
		t.Fatalf("unexpected report #1 metadata: %+v", sess.ProgressReports[0])
	}

	mu.Lock()
	models := append([]string(nil), reporterModels...)
	prompts := append([]string(nil), reporterUserPrompts...)
	evCount := len(reportEvents)
	mu.Unlock()

	if evCount < 2 {
		t.Fatalf("expected >= 2 progress_report events, got %d", evCount)
	}
	for i, m := range models {
		if m != "gemini-2.5-flash" {
			t.Errorf("reporter call #%d used model %q, want auto-selected gemini-2.5-flash", i+1, m)
		}
	}
	// Report #2 must receive the delta Blackboard entry added during step 1!
	if len(prompts) < 2 || !strings.Contains(prompts[1], "libsign.so!0x4120") {
		t.Fatalf("expected report #2 prompt to include delta Blackboard entry libsign.so!0x4120; prompts=%v", prompts)
	}

	// Verify UsageStore recorded reporter usage under Kind=swarm, Scope=reporter.
	uSummary := usage.Summary("case-reporter-tick", 30)
	foundReporterUsage := false
	for _, rec := range uSummary.Recent {
		if rec.Kind == UsageKindSwarm && rec.Scope == "reporter" && strings.HasPrefix(rec.Label, "swarm sidecar briefing #") && rec.Success {
			foundReporterUsage = true
			break
		}
	}
	if !foundReporterUsage {
		t.Fatalf("expected UsageStore record with Kind=swarm, Scope=reporter; recent=%+v", uSummary.Recent)
	}

	// Verify explicit ReporterEnabled=false disables sidecar reporter completely.
	mu.Lock()
	beforeDisabled := reporterCalls
	mu.Unlock()
	sessDisabled, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:              "case-reporter-disabled",
		Goal:                "Verify explicit ReporterEnabled=false",
		Roles:               []string{SwarmRoleStatic},
		MaxStepsPerAgent:    2,
		ReporterEnabled:     boolPtr(false),
		ReporterIntervalSec: 9999, // clamps to MaxSwarmReporterIntervalSec (600)
	}, provider, nil)
	if err != nil {
		t.Fatalf("RunSwarm(disabled) failed: %v", err)
	}
	if sessDisabled.ReporterEnabled {
		t.Fatal("expected ReporterEnabled=false")
	}
	if sessDisabled.ReporterIntervalSec != MaxSwarmReporterIntervalSec {
		t.Fatalf("ReporterIntervalSec = %d, want %d", sessDisabled.ReporterIntervalSec, MaxSwarmReporterIntervalSec)
	}
	if len(sessDisabled.ProgressReports) != 0 {
		t.Fatalf("expected 0 progress reports when disabled, got %d", len(sessDisabled.ProgressReports))
	}
	mu.Lock()
	afterDisabled := reporterCalls
	mu.Unlock()
	if afterDisabled != beforeDisabled {
		t.Fatalf("expected 0 reporter calls when disabled, got +%d", afterDisabled-beforeDisabled)
	}
}

func TestSwarmReporterManualTriggerMidFlightAndPersisted(t *testing.T) {
	inTool := make(chan struct{})
	releaseTool := make(chan struct{})
	var staticTurns atomic.Int32
	var reporterCalls atomic.Int32

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, _, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if isSidecarReporterPrompt(sysPrompt) {
			n := reporterCalls.Add(1)
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"progress_pct":       40 + int(n)*20,
				"headline":           fmt.Sprintf("Manual executive briefing #%d", n),
				"overall_summary":    fmt.Sprintf("Manual briefing #%d summary.", n),
				"lane_digests":       map[string]string{SwarmRoleStatic: "Static lane observed"},
				"new_breakthroughs":  []string{"Mapped JNI export"},
				"recommended_action": "Proceed to algo recovery",
			}), "", 30, 18)
			return
		}
		if detectSwarmPromptRole(sysPrompt) == "synthesis" {
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"executive_summary": "Completed static lane.",
				"overall_verdict":   "confirmed",
			}), "", 20, 10)
			return
		}
		if staticTurns.Add(1) == 1 {
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Run slow static tool",
				"plan":    "Hold in tool for manual briefing",
				"action":  "tool",
				"tool":    "hold_static",
			}), "", 20, 10)
			return
		}
		writeOpenAIMockResp(w, mustJSON(t, map[string]any{
			"thought":      "Done",
			"plan":         "Finish",
			"action":       "finish",
			"summary":      "Finished static analysis.",
			"key_findings": []string{"Exported JNI_OnLoad"},
			"verdict":      "confirmed",
			"confidence":   0.95,
		}), "", 20, 10)
	})

	runner, store, _, baseURL, capDir := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "p-manual", "Manual", baseURL, "gpt-4.1", "sk-manual-123456", true)

	provider := func(role string) ([]AgentToolSpec, AgentToolHandler) {
		return []AgentToolSpec{{Name: "hold_static", Description: "Holds for test"}},
			func(ctx context.Context, call AgentToolCall) (string, error) {
				close(inTool)
				<-releaseTool
				return `{"ok":true}`, nil
			}
	}

	var evMu sync.Mutex
	var liveEvents []SwarmEvent

	doneCh := make(chan *SwarmSession, 1)
	go func() {
		s, runErr := runner.RunSwarm(context.Background(), SwarmRunRequest{
			CaseID:           "case-reporter-manual",
			Goal:             "Test manual sidecar briefing mid-flight and post-completion",
			Roles:            []string{SwarmRoleStatic},
			MaxStepsPerAgent: 4,
		}, provider, func(ev SwarmEvent) {
			if ev.Phase == SwarmEventProgressReport {
				evMu.Lock()
				liveEvents = append(liveEvents, ev)
				evMu.Unlock()
			}
		})
		if runErr != nil {
			t.Errorf("RunSwarm error: %v", runErr)
		}
		doneCh <- s
	}()

	select {
	case <-inTool:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for tool hold")
	}

	// 1. Trigger manual report MID-FLIGHT while swarm is active.
	midRep, err := runner.TriggerSwarmReport(context.Background(), "case-reporter-manual")
	if err != nil {
		t.Fatalf("TriggerSwarmReport(mid-flight) failed: %v", err)
	}
	if midRep == nil || midRep.Seq != 1 || midRep.Trigger != SwarmReportTriggerManual || midRep.Fallback {
		t.Fatalf("unexpected mid-flight report: %+v", midRep)
	}

	evMu.Lock()
	midEvCount := len(liveEvents)
	evMu.Unlock()
	if midEvCount != 1 {
		t.Fatalf("expected 1 live progress_report event on mid-flight manual trigger, got %d", midEvCount)
	}

	// Finish the swarm.
	close(releaseTool)
	select {
	case sess := <-doneCh:
		if sess == nil || sess.Status != SwarmStatusCompleted {
			t.Fatalf("expected completed session, got %+v", sess)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for swarm completion")
	}

	// 2. Trigger manual report AFTER completion on persisted session.
	var postEvents []SwarmEvent
	postRep, err := runner.TriggerSwarmReportWithEmit(context.Background(), "case-reporter-manual", func(ev SwarmEvent) {
		postEvents = append(postEvents, ev)
	})
	if err != nil {
		t.Fatalf("TriggerSwarmReport(persisted) failed: %v", err)
	}
	if postRep == nil || postRep.Seq != 2 || postRep.Trigger != SwarmReportTriggerManual || postRep.Fallback {
		t.Fatalf("unexpected post-completion report: %+v", postRep)
	}
	if len(postEvents) != 1 || postEvents[0].Phase != SwarmEventProgressReport || postEvents[0].Report == nil {
		t.Fatalf("expected 1 emitted progress_report on persisted manual trigger, got %+v", postEvents)
	}

	// Verify persisted JSON on disk contains both reports.
	loaded, err := runner.GetSession("case-reporter-manual")
	if err != nil {
		t.Fatalf("GetSession failed: %v", err)
	}
	if len(loaded.ProgressReports) != 2 {
		t.Fatalf("expected 2 persisted reports, got %d", len(loaded.ProgressReports))
	}
	rawDisk, err := os.ReadFile(filepath.Join(capDir, "ai-swarm", "case-reporter-manual.json"))
	if err != nil {
		t.Fatalf("read disk file: %v", err)
	}
	if !json.Valid(rawDisk) || !strings.Contains(string(rawDisk), "Manual executive briefing #2") {
		t.Fatalf("persisted JSON missing report #2")
	}

	// 3. Nonexistent case returns clean error.
	if _, err := runner.TriggerSwarmReport(context.Background(), "case-does-not-exist"); err == nil {
		t.Fatal("expected error for nonexistent caseID")
	}
}

func TestSwarmReporterLLMErrorDeterministicFallbackAndZeroLaneImpact(t *testing.T) {
	const secretAPIKey = "sk-reporter-super-secret-999888777"
	var reporterAttempts atomic.Int32
	inTool := make(chan struct{})
	releaseTool := make(chan struct{})
	var staticTurns atomic.Int32

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, _, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if isSidecarReporterPrompt(sysPrompt) {
			reporterAttempts.Add(1)
			// Simulate provider hard failure on reporter calls!
			http.Error(w, "provider outage with leaked "+secretAPIKey, http.StatusBadGateway)
			return
		}
		if detectSwarmPromptRole(sysPrompt) == "synthesis" {
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"executive_summary": "Main lane succeeded despite reporter outage.",
				"overall_verdict":   "confirmed",
			}), "", 20, 10)
			return
		}
		if staticTurns.Add(1) == 1 {
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Run static inspection",
				"plan":    "Inspect binary",
				"action":  "tool",
				"tool":    "jadx_search_source",
				"blackboard": []map[string]any{
					{
						"kind":     "symbol",
						"title":    "HMAC key init",
						"value":    "libcrypto.so!0x1234 (key=" + secretAPIKey + ")",
						"evidence": "static scan",
					},
				},
			}), "", 20, 10)
			return
		}
		writeOpenAIMockResp(w, mustJSON(t, map[string]any{
			"thought":      "Static lane done",
			"plan":         "Finish",
			"action":       "finish",
			"summary":      "Located libcrypto.so!0x1234.",
			"key_findings": []string{"Found HMAC key init"},
			"verdict":      "confirmed",
			"confidence":   0.92,
		}), "", 20, 10)
	})

	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
	runner.retryBaseDelay = 5 * time.Millisecond
	runner.retryMaxDelay = 15 * time.Millisecond
	addSwarmTestProfile(t, store, "p-fb", "Fallback", baseURL, "gpt-4.1", secretAPIKey, true)

	provider := func(role string) ([]AgentToolSpec, AgentToolHandler) {
		return []AgentToolSpec{{Name: "jadx_search_source", Description: "Search source"}},
			func(ctx context.Context, call AgentToolCall) (string, error) {
				close(inTool)
				<-releaseTool
				return `{"ok":true}`, nil
			}
	}

	doneCh := make(chan *SwarmSession, 1)
	errCh := make(chan error, 1)
	go func() {
		s, runErr := runner.RunSwarm(context.Background(), SwarmRunRequest{
			CaseID:           "case-reporter-fallback",
			Goal:             "Verify deterministic fallback on reporter HTTP 502 without disturbing lanes",
			Roles:            []string{SwarmRoleStatic},
			MaxStepsPerAgent: 4,
			Locale:           "zh-CN",
		}, provider, nil)
		errCh <- runErr
		doneCh <- s
	}()

	select {
	case <-inTool:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for tool")
	}

	// Manual trigger while provider returns HTTP 502 -> must succeed with Fallback=true!
	rep, err := runner.TriggerSwarmReport(context.Background(), "case-reporter-fallback")
	if err != nil {
		t.Fatalf("TriggerSwarmReport should fall back deterministically, got error: %v", err)
	}
	if !rep.Fallback {
		t.Fatalf("expected Fallback=true on HTTP 502, got %+v", rep)
	}
	if rep.ProgressPct != 20 {
		// static_mapped milestone was already verified by Blackboard symbol entry (20%)!
		t.Fatalf("expected deterministic milestone ProgressPct=20, got %d", rep.ProgressPct)
	}
	if rep.Headline == "" || rep.OverallSummary == "" || len(rep.LaneDigests) == 0 {
		t.Fatalf("expected rich deterministic report fields, got %+v", rep)
	}
	if len(rep.NewBreakthroughs) == 0 {
		t.Fatalf("expected delta Blackboard entry in deterministic NewBreakthroughs, got %+v", rep)
	}
	// Verify raw API key was redacted everywhere in deterministic fallback output!
	rawRep, _ := json.Marshal(rep)
	if strings.Contains(string(rawRep), secretAPIKey) {
		t.Fatalf("secret API key leaked in fallback report: %s", string(rawRep))
	}

	close(releaseTool)
	select {
	case runErr := <-errCh:
		if runErr != nil {
			t.Fatalf("main swarm should not fail due to reporter error: %v", runErr)
		}
		sess := <-doneCh
		if sess.Status != SwarmStatusCompleted {
			t.Fatalf("expected Status=completed, got %q", sess.Status)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for swarm completion")
	}
	if reporterAttempts.Load() < 1 {
		t.Fatal("expected at least 1 reporter HTTP attempt")
	}
}

func TestSwarmReporterCancellationNoLeakAndPersistenceCap(t *testing.T) {
	startedCh := make(chan struct{})
	var startedOnce sync.Once
	var postExitReports atomic.Int32
	var swarmExited atomic.Bool

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, _, _ := decodeOpenAIRequest(r)
		if isSidecarReporterPrompt(sysPrompt) {
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"progress_pct":    10,
				"headline":        "Tick briefing before cancel",
				"overall_summary": "Running.",
			}), "", 10, 8)
			return
		}
		startedOnce.Do(func() { close(startedCh) })
		<-r.Context().Done()
	})

	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
	runner.reporterTickOverride = 20 * time.Millisecond
	addSwarmTestProfile(t, store, "p-cancel", "Cancel", baseURL, "gpt-4.1", "sk-cancel-123456", true)

	doneCh := make(chan *SwarmSession, 1)
	go func() {
		s, _ := runner.RunSwarm(context.Background(), SwarmRunRequest{
			CaseID:           "case-reporter-cancel",
			Goal:             "Verify clean sidecar shutdown on cancel",
			Roles:            []string{SwarmRoleStatic},
			MaxStepsPerAgent: 2,
		}, nil, func(ev SwarmEvent) {
			if ev.Phase == SwarmEventProgressReport && swarmExited.Load() {
				postExitReports.Add(1)
			}
		})
		swarmExited.Store(true)
		doneCh <- s
	}()

	select {
	case <-startedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for lane start")
	}

	// Let a couple ticks fire, then cancel.
	time.Sleep(60 * time.Millisecond)
	if !runner.CancelSwarm("case-reporter-cancel") {
		t.Fatal("expected CancelSwarm to return true")
	}

	select {
	case sess := <-doneCh:
		if sess == nil || sess.Status != SwarmStatusCancelled {
			t.Fatalf("expected cancelled status, got %+v", sess)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for cancelled swarm")
	}

	// Wait across several tick intervals after exit to verify ZERO leaked goroutine events!
	time.Sleep(120 * time.Millisecond)
	if leaked := postExitReports.Load(); leaked != 0 {
		t.Fatalf("detected %d leaked progress_report events after RunSwarm exited", leaked)
	}

	// Verify persistence cap (<= 40 reports) with monotonic Seq.
	sess := newIdleSwarmSession("case-cap")
	for i := 1; i <= 48; i++ {
		appendProgressReportLocked(sess, SwarmProgressReport{
			ID:       fmt.Sprintf("rpt-%d", i),
			Seq:      i,
			Headline: fmt.Sprintf("Report #%d", i),
		})
	}
	if len(sess.ProgressReports) != maxPersistedProgressReports {
		t.Fatalf("ProgressReports len = %d, want capped at %d", len(sess.ProgressReports), maxPersistedProgressReports)
	}
	if sess.ProgressReports[0].Seq != 9 || sess.ProgressReports[len(sess.ProgressReports)-1].Seq != 48 {
		t.Fatalf("expected retained seq range [9..48], got [%d..%d]",
			sess.ProgressReports[0].Seq, sess.ProgressReports[len(sess.ProgressReports)-1].Seq)
	}
}

func TestSwarmReporterRoundBoundaryBriefing(t *testing.T) {
	var algoTurns atomic.Int32
	var roundEndEvents []SwarmProgressReport
	var evMu sync.Mutex

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sysPrompt, _, err := decodeOpenAIRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if isSidecarReporterPrompt(sysPrompt) {
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"progress_pct":       55,
				"headline":           "Round #1 summary: static verified, parity gap queued for Round #2",
				"overall_summary":    "Round #1 finished; transitioning to Round #2 to verify parity.",
				"lane_digests":       map[string]string{SwarmRoleAlgo: "Candidate drafted, parity pending"},
				"blockers":           []string{"parity_verified gap"},
				"recommended_action": "Run verify_parity in Round #2",
			}), "", 30, 18)
			return
		}
		if detectSwarmPromptRole(sysPrompt) == "synthesis" {
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"executive_summary": "Converged in Round 2.",
				"overall_verdict":   "confirmed",
			}), "", 20, 10)
			return
		}
		switch algoTurns.Add(1) {
		case 1:
			// Round 1: unverified parity -> triggers Round 2 + round_end briefing!
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":    "Drafted candidate",
				"plan":       "Finish Round 1",
				"action":     "finish",
				"summary":    "Candidate drafted; parity pending.",
				"verdict":    "conditional",
				"confidence": 0.6,
			}), "", 20, 10)
		case 2:
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought": "Verify parity in Round 2",
				"plan":    "Run verify_parity",
				"action":  "tool",
				"tool":    "verify_parity",
				"args":    map[string]any{"expected_sig": "abc", "candidate_sig": "abc"},
			}), "", 20, 10)
		default:
			writeOpenAIMockResp(w, mustJSON(t, map[string]any{
				"thought":    "Parity matched",
				"plan":       "Finish confirmed",
				"action":     "finish",
				"summary":    "Parity verified in Round 2.",
				"verdict":    "confirmed",
				"confidence": 0.99,
				"blackboard": []map[string]any{{"kind": "parity", "title": "Parity OK", "value": "abc"}},
			}), "", 20, 10)
		}
	})

	runner, store, _, baseURL, _ := setupSwarmTestEnv(t, handler)
	addSwarmTestProfile(t, store, "p-rnd", "Round", baseURL, "gpt-4.1", "sk-rnd-123456", true)

	provider := func(role string) ([]AgentToolSpec, AgentToolHandler) {
		return []AgentToolSpec{{Name: "verify_parity", Description: "Verify parity"}},
			func(ctx context.Context, call AgentToolCall) (string, error) {
				return `{"matched":true}`, nil
			}
	}

	sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:           "case-reporter-round-end",
		Goal:             "Verify automatic round_end briefing in Infinite Mode",
		Roles:            []string{SwarmRoleAlgo},
		MaxStepsPerAgent: 4,
		InfiniteMode:     true,
		MaxRounds:        3,
	}, provider, func(ev SwarmEvent) {
		if ev.Phase == SwarmEventProgressReport && ev.Report != nil && ev.Report.Trigger == SwarmReportTriggerRoundEnd {
			evMu.Lock()
			roundEndEvents = append(roundEndEvents, ev.Report.Clone())
			evMu.Unlock()
		}
	})
	if err != nil {
		t.Fatalf("RunSwarm failed: %v", err)
	}
	if sess.Status != SwarmStatusCompleted || sess.CurrentRound != 2 {
		t.Fatalf("expected completed at round 2, got status=%q round=%d", sess.Status, sess.CurrentRound)
	}

	evMu.Lock()
	reps := append([]SwarmProgressReport(nil), roundEndEvents...)
	evMu.Unlock()
	if len(reps) != 1 {
		t.Fatalf("expected 1 round_end briefing at Round 1 -> Round 2 transition, got %d", len(reps))
	}
	if reps[0].Round != 1 || reps[0].Trigger != SwarmReportTriggerRoundEnd || reps[0].Fallback {
		t.Fatalf("unexpected round_end briefing: %+v", reps[0])
	}
}

func TestSwarmReporterAutoDistillsAndPersistsDigest(t *testing.T) {
	runner, _, _, _, _ := setupSwarmTestEnv(t, nil)

	caseID := "case-reporter-autodigest"
	sessPath, err := runner.swarmFilePath(caseID)
	if err != nil {
		t.Fatalf("swarmFilePath: %v", err)
	}
	sess := &SwarmSession{
		ID:           "swarm-autodigest-1",
		CaseID:       caseID,
		Goal:         "Recover signature algorithm and deploy gateway",
		Status:       SwarmStatusCompleted,
		CurrentRound: 2,
		Milestones: map[string]string{
			SwarmMilestoneStaticMapped:    MilestoneStatusVerified,
			SwarmMilestoneDynamicCaptured: MilestoneStatusVerified,
		},
		Blackboard: []SwarmBlackboardEntry{
			{ID: "bb-1", Role: SwarmRoleStatic, Kind: "symbol", Title: "JNI sign", Value: "libsign.so!0x4120", Verified: true},
			{ID: "bb-2", Role: SwarmRoleDynamic, Kind: "hook", Title: "Frida dump", Value: "HMAC-SHA256 salt=0x9f", Verified: true},
		},
		Lanes: []SwarmAgentLane{
			{Role: SwarmRoleStatic, Phase: 1, Status: SwarmStatusCompleted, Conclusion: "Mapped nativeSign @ 0x4120"},
			{Role: SwarmRoleDynamic, Phase: 2, Status: SwarmStatusCompleted, Conclusion: "Captured live HMAC inputs"},
		},
	}
	runner.fileMu.Lock()
	if err := runner.writeSwarmSessionFileLocked(sessPath, sess); err != nil {
		runner.fileMu.Unlock()
		t.Fatalf("writeSwarmSessionFileLocked: %v", err)
	}
	runner.fileMu.Unlock()

	var emittedDigest *SwarmExecutiveDigest
	rep, err := runner.TriggerSwarmReportWithEmit(context.Background(), caseID, func(ev SwarmEvent) {
		if ev.Phase == SwarmEventProgressReport && ev.Digest != nil {
			emittedDigest = ev.Digest.Clone()
		}
	})
	if err != nil {
		t.Fatalf("TriggerSwarmReportWithEmit: %v", err)
	}
	if rep == nil {
		t.Fatal("expected non-nil progress report")
	}
	if emittedDigest == nil {
		t.Fatal("expected SwarmEventProgressReport to include non-nil auto-distilled Digest")
	}
	if len(emittedDigest.Conclusions) == 0 || len(emittedDigest.Conclusions) > MaxDistilledConclusions {
		t.Fatalf("expected 1..%d distilled conclusions, got %d", MaxDistilledConclusions, len(emittedDigest.Conclusions))
	}

	saved, err := runner.GetSavedBriefingDigest(caseID)
	if err != nil {
		t.Fatalf("GetSavedBriefingDigest: %v", err)
	}
	if saved == nil || len(saved.Conclusions) == 0 || len(saved.Conclusions) > MaxDistilledConclusions {
		t.Fatalf("expected persisted digest with 1..%d conclusions, got %+v", MaxDistilledConclusions, saved)
	}

	// Clearing session must also clean up the persisted digest file.
	if err := runner.ClearSession(caseID); err != nil {
		t.Fatalf("ClearSession: %v", err)
	}
	afterClear, err := runner.GetSavedBriefingDigest(caseID)
	if err != nil {
		t.Fatalf("GetSavedBriefingDigest after clear: %v", err)
	}
	if afterClear != nil {
		t.Fatalf("expected nil digest after ClearSession, got %+v", afterClear)
	}
}
