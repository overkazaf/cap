package wailsgui

import (
	"strings"
	"testing"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/ai/devicefp"
)

func TestFreeRelayGUIStatusAndActivation(t *testing.T) {
	app := &App{
		certDir: t.TempDir(),
	}

	status, err := app.GetFreeRelayStatus()
	if err != nil {
		t.Fatalf("GetFreeRelayStatus() error: %v", err)
	}
	if status.AuthEngine != devicefp.EngineName() {
		t.Fatalf("AuthEngine = %q, want %q", status.AuthEngine, devicefp.EngineName())
	}
	if !strings.Contains(status.DeviceFPPreview, "••••") {
		t.Fatalf("expected masked DeviceFPPreview, got %q", status.DeviceFPPreview)
	}
	if status.Active {
		t.Fatalf("expected Active == false before activation")
	}
	if status.CurrentModel != ai.FreeRelayDefaultModel {
		t.Fatalf("CurrentModel = %q, want %q", status.CurrentModel, ai.FreeRelayDefaultModel)
	}

	pub, err := app.ActivateFreeTrialDeepSeek("https://tencent-relay.example.cn/v1", "deepseek-reasoner")
	if err != nil {
		t.Fatalf("ActivateFreeTrialDeepSeek() error: %v", err)
	}
	if pub == nil || pub.ActiveProfileID != ai.FreeRelayPresetID {
		t.Fatalf("unexpected PublicAIConfig after activation: %+v", pub)
	}

	status2, err := app.GetFreeRelayStatus()
	if err != nil {
		t.Fatalf("second GetFreeRelayStatus() error: %v", err)
	}
	if !status2.Active {
		t.Fatalf("expected Active == true after activation")
	}
	if status2.CurrentProfileID != ai.FreeRelayPresetID {
		t.Fatalf("CurrentProfileID = %q, want %q", status2.CurrentProfileID, ai.FreeRelayPresetID)
	}
	if status2.CurrentModel != "deepseek-reasoner" {
		t.Fatalf("CurrentModel = %q, want deepseek-reasoner", status2.CurrentModel)
	}
	if status2.CurrentRelayURL != "https://tencent-relay.example.cn/v1" {
		t.Fatalf("CurrentRelayURL = %q, want https://tencent-relay.example.cn/v1", status2.CurrentRelayURL)
	}
}
