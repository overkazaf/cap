package wailsgui

import (
	"fmt"
	"strings"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/ai/devicefp"
)

// FreeRelayStatusInfo describes the client's hardware device fingerprint
// authentication status and current Free Trial DeepSeek (Tencent Relay) state.
type FreeRelayStatusInfo struct {
	DeviceFPPreview  string             `json:"device_fp_preview"`
	AuthEngine       string             `json:"auth_engine"`
	DefaultRelayURL  string             `json:"default_relay_url"`
	Active           bool               `json:"active"`
	CurrentProfileID string             `json:"current_profile_id"`
	CurrentModel     string             `json:"current_model"`
	CurrentRelayURL  string             `json:"current_relay_url"`
	SuggestedModels  []string           `json:"suggested_models"`
	Quota            *ai.RelayQuotaInfo `json:"quota,omitempty"`
}

// GetFreeRelayStatus returns the masked hardware device fingerprint preview,
// active authentication engine ("c-native-v1" / "go-fallback-v1"), default
// Tencent Cloud relay URL, and whether the Free Trial DeepSeek profile is
// currently active.
func (a *App) GetFreeRelayStatus() (*FreeRelayStatusInfo, error) {
	fp, err := devicefp.GetDeviceFingerprint()
	if err != nil {
		return nil, fmt.Errorf("compute device fingerprint: %w", err)
	}

	defaultURL := ai.ResolveDefaultFreeRelayURL()
	info := &FreeRelayStatusInfo{
		DeviceFPPreview: devicefp.MaskDeviceFingerprint(fp),
		AuthEngine:      devicefp.EngineName(),
		DefaultRelayURL: defaultURL,
		CurrentModel:    ai.FreeRelayDefaultModel,
		CurrentRelayURL: defaultURL,
		SuggestedModels: ai.FreeRelaySuggestedModels(),
		Quota:           ai.GetLatestFreeRelayQuota(),
	}

	mgr, mgrErr := a.ensureAIManager()
	if mgrErr == nil && mgr != nil && mgr.Store() != nil {
		if active, ok := mgr.Store().GetActiveProfile(); ok {
			info.CurrentProfileID = active.ID
			if ai.IsFreeRelayProfile(active) {
				info.Active = true
				if strings.TrimSpace(active.Model) != "" {
					info.CurrentModel = active.Model
				}
				if strings.TrimSpace(active.BaseURL) != "" {
					info.CurrentRelayURL = active.BaseURL
				}
			}
		}
		if !info.Active {
			if saved, ok := mgr.Store().GetProfile(ai.FreeRelayPresetID); ok {
				if strings.TrimSpace(saved.Model) != "" {
					info.CurrentModel = saved.Model
				}
				if strings.TrimSpace(saved.BaseURL) != "" {
					info.CurrentRelayURL = saved.BaseURL
				}
			}
		}
	}

	return info, nil
}

// ActivateFreeTrialDeepSeek creates or updates the canonical cap_free_deepseek
// profile pointing at relayBaseURL (or the built-in default when empty) and
// sets it as the active AI profile, returning the masked PublicAIConfig.
func (a *App) ActivateFreeTrialDeepSeek(relayBaseURL, model string) (*ai.PublicAIConfig, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	pub, err := mgr.ActivateFreeTrialDeepSeek(relayBaseURL, model)
	if err != nil {
		return nil, err
	}
	return &pub, nil
}
