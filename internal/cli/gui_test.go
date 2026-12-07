package cli

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/wailsapp/wails/v2/pkg/options/mac"

	"github.com/overkazaf/cap/internal/wailsgui"
)

func TestNewGUIAppOptionsSetsExplicitMacAppearance(t *testing.T) {
	app := &wailsgui.App{}
	assets := fstest.MapFS{
		"index.html": {Data: []byte("<!doctype html>")},
	}

	opts := newGUIAppOptions(app, assets)
	if opts == nil {
		t.Fatal("expected non-nil Wails options")
	}
	if opts.Mac == nil {
		t.Fatal("expected non-nil Mac options")
	}
	// Regression guard: leaving Mac.Appearance empty ("") causes Wails v2 on
	// macOS 26 (Tahoe) to call [NSAppearance appearanceNamed:@""], producing a
	// broken NSAppearance that aborts NSOpenPanel/NSSavePanel sheets inside
	// openAndSavePanelService ("Display completed with service invalid.").
	if opts.Mac.Appearance == mac.DefaultAppearance || strings.TrimSpace(string(opts.Mac.Appearance)) == "" {
		t.Fatalf("Mac.Appearance must be explicitly set (not empty DefaultAppearance), got %q", opts.Mac.Appearance)
	}
	if opts.Mac.Appearance != mac.NSAppearanceNameDarkAqua {
		t.Fatalf("expected Mac.Appearance=%q, got %q", mac.NSAppearanceNameDarkAqua, opts.Mac.Appearance)
	}
}
