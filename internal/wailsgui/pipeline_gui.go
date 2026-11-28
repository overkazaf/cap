package wailsgui

import (
	"context"

	"github.com/overkazaf/cap/internal/pipeline"
)

// ==================== 5-Stage RE & Service-Reconstruction Pipeline ====================

// GetPipelineSnapshot returns the live 5-stage visual DAG snapshot for caseID
// (or the active case when caseID is empty).
func (a *App) GetPipelineSnapshot(caseID string) (*pipeline.PipelineSnapshot, error) {
	mgr, err := a.ensurePipelineManager()
	if err != nil {
		return nil, err
	}
	return mgr.GetSnapshot(caseID)
}

// SetPipelineEntryMode toggles a case's pipeline entry mode between "apk-only"
// and "live-device" and returns the refreshed PipelineSnapshot.
func (a *App) SetPipelineEntryMode(caseID, entryMode string) (*pipeline.PipelineSnapshot, error) {
	mgr, err := a.ensurePipelineManager()
	if err != nil {
		return nil, err
	}
	return mgr.SetEntryMode(caseID, entryMode)
}

// RunAPKIntakePipeline executes the 6-step automated APK triage pipeline and
// streams live StageProgressEvent updates on EventPipelineProgress ("pipeline:progress").
func (a *App) RunAPKIntakePipeline(req pipeline.PipelineRunRequest) (*pipeline.IntakeRunResult, error) {
	mgr, err := a.ensurePipelineManager()
	if err != nil {
		return nil, err
	}

	a.mu.Lock()
	ctx := a.ctx
	events := a.events
	a.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}

	return mgr.RunAPKIntake(ctx, req, func(ev pipeline.StageProgressEvent) {
		if events != nil {
			events.Emit(EventPipelineProgress, ev)
		}
	})
}

// CancelAPKIntakePipeline cancels any currently running APK auto-intake run.
func (a *App) CancelAPKIntakePipeline() bool {
	a.mu.Lock()
	mgr := a.pipelineMgr
	a.mu.Unlock()
	if mgr == nil {
		return false
	}
	return mgr.CancelIntake()
}

// VerifySignatureParity byte-compares a reproduced signature (direct value or
// live Gateway signer execution) against an expected captured ground-truth value.
func (a *App) VerifySignatureParity(req pipeline.ParityVerifyRequest) (*pipeline.ParityVerifyResult, error) {
	mgr, err := a.ensurePipelineManager()
	if err != nil {
		return nil, err
	}

	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}

	return mgr.VerifyParity(ctx, req)
}

// PromoteToGatewaySigner registers a verified signing script, command, or HTTP
// signer into the Open API Gateway and optionally binds a captured flow route.
func (a *App) PromoteToGatewaySigner(req pipeline.PromoteSignerRequest) (*pipeline.PromoteSignerResult, error) {
	mgr, err := a.ensurePipelineManager()
	if err != nil {
		return nil, err
	}

	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}

	return mgr.PromoteToSigner(ctx, req)
}

// ListPipelineRecommendations returns prioritized bilingual next-step hints for caseID.
func (a *App) ListPipelineRecommendations(caseID string) ([]pipeline.Recommendation, error) {
	mgr, err := a.ensurePipelineManager()
	if err != nil {
		return nil, err
	}
	recs, err := mgr.ListRecommendations(caseID)
	if err != nil {
		return nil, err
	}
	if recs == nil {
		return []pipeline.Recommendation{}, nil
	}
	return recs, nil
}

// CheckPipelineHealth reports readiness of the pipeline orchestrator and its subsystems.
func (a *App) CheckPipelineHealth() *pipeline.HealthStatus {
	mgr, err := a.ensurePipelineManager()
	if err != nil {
		return &pipeline.HealthStatus{Ready: false}
	}
	h := mgr.Health()
	return &h
}

// SeedPipelineDemoCase creates (or activates/resets) CAP's built-in 1-click
// sandbox demo case ("CAP Sandbox Demo — SignLab").
func (a *App) SeedPipelineDemoCase(req pipeline.DemoSeedRequest) (*pipeline.DemoSeedResult, error) {
	mgr, err := a.ensurePipelineManager()
	if err != nil {
		return nil, err
	}
	return mgr.SeedDemoCase(req)
}
