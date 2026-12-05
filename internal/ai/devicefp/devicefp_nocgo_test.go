//go:build !cgo

package devicefp

import "testing"

func TestEngineNameNoCGoIsFallback(t *testing.T) {
	if got := EngineName(); got != "go-fallback-v1" {
		t.Fatalf("non-CGo build EngineName() = %q, want %q", got, "go-fallback-v1")
	}
}
