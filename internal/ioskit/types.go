// Package ioskit implements cap's authorized iOS Companion Toolkit:
//
//  1. Host iOS toolchain probing (Xcode simctl/devicectl, libimobiledevice,
//     pymobiledevice3, Mach-O inspection tools, Frida, radare2).
//  2. USB physical device & Xcode iOS Simulator discovery, Simulator 1-click
//     CA trust, installed app listing, Simulator boot/launch, and bounded
//     syslog capture.
//  3. Pure-Go Apple .mobileconfig Configuration Profile generation for Root CA
//     installation and optional managed Wi-Fi HTTP proxy setup.
//
// All operations use strictly authorized Apple developer/diagnostic CLIs and
// Go standard library packages with zero external Go dependencies.
package ioskit

import "time"

const (
	// DeviceKindSimulator identifies an Xcode CoreSimulator virtual iOS device.
	DeviceKindSimulator = "simulator"
	// DeviceKindUSB identifies a physical iOS device discovered over USB/CoreDevice.
	DeviceKindUSB = "usb"

	// DeviceStateBooted indicates a running iOS Simulator.
	DeviceStateBooted = "Booted"
	// DeviceStateShutdown indicates a stopped iOS Simulator.
	DeviceStateShutdown = "Shutdown"
	// DeviceStateConnected indicates an attached physical iOS device.
	DeviceStateConnected = "Connected"

	// ConnectionSimulator indicates a local Xcode Simulator transport.
	ConnectionSimulator = "simulator"
	// ConnectionUSB indicates a wired USB transport.
	ConnectionUSB = "usb"
	// ConnectionNetwork indicates a wireless CoreDevice/Wi-Fi pairing transport.
	ConnectionNetwork = "network"

	// SyslogSourceSimctl identifies logs captured from `xcrun simctl spawn ... log show`.
	SyslogSourceSimctl = "simctl"
	// SyslogSourceIDeviceSyslog identifies logs captured from `idevicesyslog`.
	SyslogSourceIDeviceSyslog = "idevicesyslog"
	// SyslogSourcePyMobileDevice3 identifies logs captured from `pymobiledevice3 syslog live`.
	SyslogSourcePyMobileDevice3 = "pymobiledevice3"
)

// IOSToolProbe reports availability, resolved path, version, category, and
// install guidance for a single iOS developer or analysis tool.
type IOSToolProbe struct {
	Name        string `json:"name"`
	Found       bool   `json:"found"`
	Version     string `json:"version,omitempty"`
	Path        string `json:"path,omitempty"`
	Category    string `json:"category"`
	InstallHint string `json:"install_hint,omitempty"`
	Issue       string `json:"issue,omitempty"`
}

// IOSToolchainStatus summarizes host readiness across iOS Simulator, USB
// device tools, Mach-O inspection tools, and Frida instrumentation.
type IOSToolchainStatus struct {
	HostOS       string         `json:"host_os"`
	HostArch     string         `json:"host_arch,omitempty"`
	Tools        []IOSToolProbe `json:"tools"`
	USBReady     bool           `json:"usb_ready"`
	SimReady     bool           `json:"sim_ready"`
	MachOReady   bool           `json:"macho_ready"`
	FridaReady   bool           `json:"frida_ready"`
	ReadyCount   int            `json:"ready_count"`
	TotalCount   int            `json:"total_count"`
	InstallHints []string       `json:"install_hints"`
	CheckedAt    string         `json:"checked_at,omitempty"`
}

// IOSDeviceInfo describes one discovered physical iOS device or iOS Simulator.
type IOSDeviceInfo struct {
	UDID        string `json:"udid"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`  // "simulator" | "usb"
	State       string `json:"state"` // "Booted" | "Shutdown" | "Connected" | ...
	IOSVersion  string `json:"ios_version,omitempty"`
	ProductType string `json:"product_type,omitempty"`
	Arch        string `json:"arch,omitempty"`
	IsSimulator bool   `json:"is_simulator"`
	Connection  string `json:"connection,omitempty"` // "simulator" | "usb" | "network"
}

// IOSInstalledApp describes one application installed on an iOS Simulator or
// USB device.
type IOSInstalledApp struct {
	BundleID string `json:"bundle_id"`
	Name     string `json:"name"`
	Version  string `json:"version,omitempty"`
	Path     string `json:"path,omitempty"`
	IsSystem bool   `json:"is_system"`
}

// IOSSyslogResult holds a bounded syslog capture snapshot from an iOS device
// or Simulator.
type IOSSyslogResult struct {
	UDID      string   `json:"udid"`
	Lines     []string `json:"lines"`
	Raw       string   `json:"raw"`
	Truncated bool     `json:"truncated"`
	Source    string   `json:"source"` // "simctl" | "idevicesyslog" | "pymobiledevice3"
}

// MobileConfigOptions configures pure-Go Apple .mobileconfig generation.
type MobileConfigOptions struct {
	CACertPEM       []byte `json:"-"`
	ProfileName     string `json:"profile_name,omitempty"`
	Organization    string `json:"organization,omitempty"`
	PayloadIDPrefix string `json:"payload_id_prefix,omitempty"`
	Description     string `json:"description,omitempty"`
	WiFiSSID        string `json:"wifi_ssid,omitempty"`
	WiFiPassword    string `json:"wifi_password,omitempty"`
	WiFiEncryption  string `json:"wifi_encryption,omitempty"` // "Any" | "WPA" | "WPA2" | "WPA3" | "None"
	ProxyHost       string `json:"proxy_host,omitempty"`
	ProxyPort       int    `json:"proxy_port,omitempty"`
	Filename        string `json:"filename,omitempty"`
}

// MobileConfigResult holds the generated Apple Configuration Profile XML and
// embedded CA certificate metadata.
type MobileConfigResult struct {
	Filename          string `json:"filename"`
	Content           string `json:"content"`
	SHA256            string `json:"sha256"`
	CASubject         string `json:"ca_subject"`
	IncludesWiFiProxy bool   `json:"includes_wifi_proxy"`
}

func nowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339)
}
