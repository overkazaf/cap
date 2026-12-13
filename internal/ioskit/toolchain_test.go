package ioskit

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"strings"
	"testing"
)

type fakeRunner struct {
	paths map[string]string
	runs  map[string]fakeRunResp
}

type fakeRunResp struct {
	stdout string
	stderr string
	err    error
}

func (f *fakeRunner) lookPath(name string) (string, error) {
	if p, ok := f.paths[name]; ok {
		return p, nil
	}
	return "", exec.ErrNotFound
}

func (f *fakeRunner) run(_ context.Context, name string, args ...string) (string, string, error) {
	key := name + " " + strings.Join(args, " ")
	if resp, ok := f.runs[key]; ok {
		return resp.stdout, resp.stderr, resp.err
	}
	return "", "not configured: " + key, errors.New("exit status 1")
}

func TestProbeIOSToolchain_DarwinAllPresent(t *testing.T) {
	r := &fakeRunner{
		paths: map[string]string{
			"xcrun":            "/usr/bin/xcrun",
			"idevice_id":       "/opt/homebrew/bin/idevice_id",
			"ideviceinfo":      "/opt/homebrew/bin/ideviceinfo",
			"ideviceinstaller": "/opt/homebrew/bin/ideviceinstaller",
			"idevicesyslog":    "/opt/homebrew/bin/idevicesyslog",
			"pymobiledevice3":  "/opt/homebrew/bin/pymobiledevice3",
			"otool":            "/usr/bin/otool",
			"nm":               "/usr/bin/nm",
			"codesign":         "/usr/bin/codesign",
			"lipo":             "/usr/bin/lipo",
			"dsdump":           "/opt/homebrew/bin/dsdump",
			"class-dump":       "/opt/homebrew/bin/class-dump",
			"frida":            "/opt/homebrew/bin/frida",
			"r2":               "/opt/homebrew/bin/r2",
		},
		runs: map[string]fakeRunResp{
			"/usr/bin/xcrun --version":                     {stdout: "xcrun version 72.\n"},
			"/usr/bin/xcrun --find simctl":                 {stdout: "/Applications/Xcode.app/Contents/Developer/usr/bin/simctl\n"},
			"/usr/bin/xcrun --find devicectl":              {stdout: "/Applications/Xcode.app/Contents/Developer/usr/bin/devicectl\n"},
			"/usr/bin/xcrun devicectl --version":           {stdout: "518.31\n", stderr: "Failed to load provisioning parameter list\n"},
			"/opt/homebrew/bin/idevice_id --version":       {stdout: "idevice_id 1.3.0\n"},
			"/opt/homebrew/bin/ideviceinfo --version":      {stdout: "ideviceinfo 1.3.0\n"},
			"/opt/homebrew/bin/ideviceinstaller --version": {stdout: "ideviceinstaller 1.1.1\n"},
			"/opt/homebrew/bin/idevicesyslog --version":    {stdout: "idevicesyslog 1.3.0\n"},
			"/opt/homebrew/bin/pymobiledevice3 version":    {stdout: "4.12.2\n"},
			"/usr/bin/otool --version":                     {stdout: "Apple Inc. version cctools-1040\n"},
			"/usr/bin/nm -V":                               {stdout: "Apple LLVM version 21.0.0\n"},
			"/usr/bin/codesign -h":                         {stderr: "Usage: codesign -s identity ...\n", err: errors.New("exit status 2")},
			"/usr/bin/lipo ":                               {stderr: "usage: lipo <input_file> <command>\n", err: errors.New("exit status 1")},
			"/opt/homebrew/bin/dsdump --version":           {stdout: "dsdump 0.1.5\n"},
			"/opt/homebrew/bin/class-dump --version":       {stdout: "class-dump 3.5\n"},
			"/opt/homebrew/bin/frida --version":            {stdout: "16.5.2\n"},
			"/opt/homebrew/bin/r2 -v":                      {stdout: "radare2 5.9.8 0 @ darwin-arm64\n"},
		},
	}

	status := probeIOSToolchainWith(context.Background(), nil, "darwin", "arm64", r)
	if status.HostOS != "darwin" || status.HostArch != "arm64" {
		t.Fatalf("unexpected host info: %+v", status)
	}
	if !status.USBReady || !status.SimReady || !status.MachOReady || !status.FridaReady {
		t.Fatalf("expected all readiness flags true, got usb=%v sim=%v macho=%v frida=%v",
			status.USBReady, status.SimReady, status.MachOReady, status.FridaReady)
	}
	if status.TotalCount != 16 || status.ReadyCount != 16 {
		t.Fatalf("expected 16/16 tools ready, got %d/%d (tools=%+v)", status.ReadyCount, status.TotalCount, status.Tools)
	}
	if len(status.InstallHints) != 0 {
		t.Errorf("expected zero install hints when all tools present, got %v", status.InstallHints)
	}

	// Verify devicectl extracted clean version from stdout ignoring XPC stderr noise.
	var devctl IOSToolProbe
	for _, tp := range status.Tools {
		if tp.Name == "devicectl" {
			devctl = tp
		}
	}
	if !devctl.Found || devctl.Version != "518.31" {
		t.Errorf("unexpected devicectl probe: %+v", devctl)
	}

	// Verify JSON serialization matches frozen frontend schema keys.
	raw, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal IOSToolchainStatus: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal IOSToolchainStatus: %v", err)
	}
	for _, key := range []string{"host_os", "tools", "usb_ready", "sim_ready", "macho_ready", "frida_ready", "ready_count", "total_count", "install_hints"} {
		if _, ok := m[key]; !ok {
			t.Errorf("expected JSON key %q in IOSToolchainStatus", key)
		}
	}
}

func TestProbeIOSToolchain_NonDarwinMinimalAndOverrides(t *testing.T) {
	r := &fakeRunner{
		paths: map[string]string{
			"pymobiledevice3": "/usr/local/bin/pymobiledevice3",
		},
		runs: map[string]fakeRunResp{
			"/usr/local/bin/pymobiledevice3 version": {stdout: "4.10.0\n"},
			"/custom/frida --version":                {stdout: "16.4.0\n"},
		},
	}

	status := probeIOSToolchainWith(context.Background(), map[string]string{
		"frida": "/custom/frida",
	}, "linux", "amd64", r)

	if !status.USBReady {
		t.Error("expected USBReady=true via pymobiledevice3")
	}
	if status.SimReady {
		t.Error("expected SimReady=false on linux")
	}
	if !status.MachOReady {
		t.Error("expected MachOReady=true always via pure-Go Mach-O parser")
	}
	if !status.FridaReady {
		t.Error("expected FridaReady=true via override path")
	}
	if status.ReadyCount != 2 {
		t.Errorf("expected ReadyCount=2, got %d", status.ReadyCount)
	}
	if len(status.InstallHints) == 0 {
		t.Error("expected non-empty InstallHints when libimobiledevice is missing")
	}
	joined := strings.Join(status.InstallHints, "\n")
	if !strings.Contains(joined, "brew install libimobiledevice") {
		t.Errorf("expected libimobiledevice hint, got %v", status.InstallHints)
	}
	if strings.Contains(joined, "xcode-select --install") {
		t.Errorf("did not expect darwin-only xcode-select hint on linux, got %v", status.InstallHints)
	}
}

func TestProbeIOSToolchain_RejectsBrokenXcodeStub(t *testing.T) {
	r := &fakeRunner{
		paths: map[string]string{
			"codesign": "/usr/bin/codesign",
			"otool":    "/usr/bin/otool",
		},
		runs: map[string]fakeRunResp{
			"/usr/bin/codesign -h":     {stderr: "xcrun: error: invalid active developer path (/Library/Developer/CommandLineTools)\n", err: errors.New("exit status 1")},
			"/usr/bin/otool --version": {stderr: "xcrun: error: invalid active developer path\n", err: errors.New("exit status 1")},
		},
	}

	status := probeIOSToolchainWith(context.Background(), nil, "darwin", "amd64", r)
	if status.ReadyCount != 0 {
		t.Errorf("expected broken Xcode stubs not to be counted as ready, got ReadyCount=%d", status.ReadyCount)
	}
	if !status.MachOReady {
		t.Error("expected MachOReady=true via pure-Go fallback even when otool is broken")
	}
	joined := strings.Join(status.InstallHints, "\n")
	if !strings.Contains(joined, "xcode-select --install") {
		t.Errorf("expected xcode-select hint on darwin, got %v", status.InstallHints)
	}
}

func TestProbeIOSToolchainAndListDevices_HostSmoke(t *testing.T) {
	status := ProbeIOSToolchain(context.Background(), nil)
	if status.HostOS == "" {
		t.Fatal("expected non-empty HostOS")
	}
	if !status.MachOReady {
		t.Error("expected MachOReady=true via built-in pure-Go Mach-O analyzer")
	}
	if status.TotalCount == 0 || len(status.Tools) != status.TotalCount {
		t.Fatalf("expected consistent TotalCount=%d and len(Tools)=%d", status.TotalCount, len(status.Tools))
	}
	if status.ReadyCount < 0 || status.ReadyCount > status.TotalCount {
		t.Fatalf("unexpected ReadyCount=%d for TotalCount=%d", status.ReadyCount, status.TotalCount)
	}
	if status.InstallHints == nil {
		t.Error("expected non-nil InstallHints slice")
	}

	devs, err := ListIOSDevices(context.Background())
	if err != nil {
		t.Fatalf("ListIOSDevices must never hard-error when tools are absent or unavailable: %v", err)
	}
	if devs == nil {
		t.Error("expected non-nil []IOSDeviceInfo slice")
	}
}
