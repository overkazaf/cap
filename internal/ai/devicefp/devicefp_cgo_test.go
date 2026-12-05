//go:build cgo

package devicefp

import "testing"

func TestEngineNameCGoIsNative(t *testing.T) {
	if got := EngineName(); got != "c-native-v1" {
		t.Fatalf("CGo build EngineName() = %q, want %q", got, "c-native-v1")
	}
}
