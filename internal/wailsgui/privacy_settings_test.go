package wailsgui

import (
	"path/filepath"
	"testing"
)

func TestPrivacySettingsDefaultsAndRoundtrip(t *testing.T) {
	tmpDir := t.TempDir()
	settingsPath := filepath.Join(tmpDir, "settings.json")

	// 1. Defaults when settings.json does not exist yet
	defaults := loadSettings(settingsPath)
	if got := defaults["privacy_mask_paths"]; got != "false" {
		t.Fatalf("default privacy_mask_paths = %q, want %q", got, "false")
	}
	if got := defaults["privacy_mask_style"]; got != "redact" {
		t.Fatalf("default privacy_mask_style = %q, want %q", got, "redact")
	}
	if got := defaults["privacy_extra_terms"]; got != "" {
		t.Fatalf("default privacy_extra_terms = %q, want empty string", got)
	}

	// 2. SetSetting / GetSetting / GetSettings roundtrip + disk persistence
	app := &App{
		certDir:  tmpDir,
		settings: defaults,
	}

	if err := app.SetSetting("privacy_mask_paths", "true"); err != nil {
		t.Fatalf("SetSetting(privacy_mask_paths) failed: %v", err)
	}
	if err := app.SetSetting("privacy_mask_style", "strict"); err != nil {
		t.Fatalf("SetSetting(privacy_mask_style) failed: %v", err)
	}
	if err := app.SetSetting("privacy_extra_terms", "acme-corp, secret-proj"); err != nil {
		t.Fatalf("SetSetting(privacy_extra_terms) failed: %v", err)
	}

	if got := app.GetSetting("privacy_mask_paths"); got != "true" {
		t.Fatalf("GetSetting(privacy_mask_paths) = %q, want %q", got, "true")
	}
	if got := app.GetSetting("privacy_mask_style"); got != "strict" {
		t.Fatalf("GetSetting(privacy_mask_style) = %q, want %q", got, "strict")
	}
	if got := app.GetSetting("privacy_extra_terms"); got != "acme-corp, secret-proj" {
		t.Fatalf("GetSetting(privacy_extra_terms) = %q, want %q", got, "acme-corp, secret-proj")
	}

	all := app.GetSettings()
	if all["privacy_mask_paths"] != "true" || all["privacy_mask_style"] != "strict" || all["privacy_extra_terms"] != "acme-corp, secret-proj" {
		t.Fatalf("GetSettings() mismatch: %+v", all)
	}

	// 3. Reload from disk
	reloaded := loadSettings(settingsPath)
	if reloaded["privacy_mask_paths"] != "true" {
		t.Fatalf("reloaded privacy_mask_paths = %q, want %q", reloaded["privacy_mask_paths"], "true")
	}
	if reloaded["privacy_mask_style"] != "strict" {
		t.Fatalf("reloaded privacy_mask_style = %q, want %q", reloaded["privacy_mask_style"], "strict")
	}
	if reloaded["privacy_extra_terms"] != "acme-corp, secret-proj" {
		t.Fatalf("reloaded privacy_extra_terms = %q, want %q", reloaded["privacy_extra_terms"], "acme-corp, secret-proj")
	}
}
