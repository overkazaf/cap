package repro

import (
	"bytes"
	"debug/macho"
	"encoding/binary"
	"math"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// encodeTestBplist00 builds a spec-compliant Apple bplist00 binary plist for tests.
func encodeTestBplist00(t *testing.T, root any) []byte {
	t.Helper()

	type objEntry struct {
		raw []byte
	}
	var objs []objEntry

	var addObj func(v any) int
	writeCount := func(buf *bytes.Buffer, hi byte, count int) {
		if count < 15 {
			buf.WriteByte(hi | byte(count))
			return
		}
		buf.WriteByte(hi | 0x0f)
		if count <= 0xff {
			buf.WriteByte(0x10)
			buf.WriteByte(byte(count))
		} else {
			buf.WriteByte(0x11)
			_ = binary.Write(buf, binary.BigEndian, uint16(count))
		}
	}

	addObj = func(v any) int {
		idx := len(objs)
		objs = append(objs, objEntry{}) // reserve slot
		var buf bytes.Buffer
		switch val := v.(type) {
		case nil:
			buf.WriteByte(0x00)
		case bool:
			if val {
				buf.WriteByte(0x09)
			} else {
				buf.WriteByte(0x08)
			}
		case int64:
			if val >= 0 && val <= 0xff {
				buf.WriteByte(0x10)
				buf.WriteByte(byte(val))
			} else if val >= 0 && val <= 0xffff {
				buf.WriteByte(0x11)
				_ = binary.Write(&buf, binary.BigEndian, uint16(val))
			} else if val >= 0 && val <= 0xffffffff {
				buf.WriteByte(0x12)
				_ = binary.Write(&buf, binary.BigEndian, uint32(val))
			} else {
				buf.WriteByte(0x13)
				_ = binary.Write(&buf, binary.BigEndian, uint64(val))
			}
		case float32:
			buf.WriteByte(0x22)
			_ = binary.Write(&buf, binary.BigEndian, math.Float32bits(val))
		case float64:
			buf.WriteByte(0x23)
			_ = binary.Write(&buf, binary.BigEndian, math.Float64bits(val))
		case time.Time:
			buf.WriteByte(0x33)
			sec := val.UTC().Sub(appleEpoch).Seconds()
			_ = binary.Write(&buf, binary.BigEndian, math.Float64bits(sec))
		case []byte:
			writeCount(&buf, 0x40, len(val))
			buf.Write(val)
		case string:
			isASCII := true
			for i := 0; i < len(val); i++ {
				if val[i] >= 0x80 {
					isASCII = false
					break
				}
			}
			if isASCII {
				writeCount(&buf, 0x50, len(val))
				buf.WriteString(val)
			} else {
				units := utf16.Encode([]rune(val))
				writeCount(&buf, 0x60, len(units))
				for _, u := range units {
					_ = binary.Write(&buf, binary.BigEndian, u)
				}
			}
		case []any:
			refs := make([]int, len(val))
			for i, item := range val {
				refs[i] = addObj(item)
			}
			writeCount(&buf, 0xA0, len(refs))
			for _, r := range refs {
				_ = binary.Write(&buf, binary.BigEndian, uint16(r))
			}
		case map[string]any:
			keys := make([]string, 0, len(val))
			for k := range val {
				keys = append(keys, k)
			}
			kRefs := make([]int, len(keys))
			vRefs := make([]int, len(keys))
			for i, k := range keys {
				kRefs[i] = addObj(k)
				vRefs[i] = addObj(val[k])
			}
			writeCount(&buf, 0xD0, len(keys))
			for _, r := range kRefs {
				_ = binary.Write(&buf, binary.BigEndian, uint16(r))
			}
			for _, r := range vRefs {
				_ = binary.Write(&buf, binary.BigEndian, uint16(r))
			}
		default:
			t.Fatalf("unsupported test bplist type %T", v)
		}
		objs[idx].raw = buf.Bytes()
		return idx
	}

	topRef := addObj(root)

	var out bytes.Buffer
	out.WriteString("bplist00")
	offsets := make([]uint32, len(objs))
	for i, o := range objs {
		offsets[i] = uint32(out.Len())
		out.Write(o.raw)
	}
	offsetTableOff := uint64(out.Len())
	for _, off := range offsets {
		_ = binary.Write(&out, binary.BigEndian, off)
	}

	// 32-byte trailer: offsetIntSize=4, objectRefSize=2
	var trailer [32]byte
	trailer[6] = 4
	trailer[7] = 2
	binary.BigEndian.PutUint64(trailer[8:16], uint64(len(objs)))
	binary.BigEndian.PutUint64(trailer[16:24], uint64(topRef))
	binary.BigEndian.PutUint64(trailer[24:32], offsetTableOff)
	out.Write(trailer[:])
	return out.Bytes()
}

func TestParseBinaryPlist_AllTypes(t *testing.T) {
	ts := time.Date(2026, 6, 15, 12, 30, 0, 0, time.UTC)
	root := map[string]any{
		"nullVal":    nil,
		"boolTrue":   true,
		"boolFalse":  false,
		"intSmall":   int64(42),
		"intLarge":   int64(-1234567890123),
		"real32":     float32(3.5),
		"real64":     float64(2.718281828459),
		"dateVal":    ts,
		"dataVal":    []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c},
		"asciiShort": "ok",
		"asciiLong":  "com.example.superlong.bundle.identifier.test",
		"utf16Name":  "安全支付App",
		"arrayVal":   []any{"alpha", int64(7), true},
		"nestedDict": map[string]any{"inner": "value"},
	}

	raw := encodeTestBplist00(t, root)
	got, err := ParseBinaryPlist(raw)
	if err != nil {
		t.Fatalf("ParseBinaryPlist failed: %v", err)
	}

	if got["nullVal"] != nil {
		t.Errorf("nullVal = %v, want nil", got["nullVal"])
	}
	if got["boolTrue"] != true || got["boolFalse"] != false {
		t.Errorf("bool mismatch: %v / %v", got["boolTrue"], got["boolFalse"])
	}
	if got["intSmall"] != int64(42) || got["intLarge"] != int64(-1234567890123) {
		t.Errorf("int mismatch: %v / %v", got["intSmall"], got["intLarge"])
	}
	if got["real32"] != float64(3.5) {
		t.Errorf("real32 = %v, want 3.5", got["real32"])
	}
	if f64, ok := got["real64"].(float64); !ok || math.Abs(f64-2.718281828459) > 1e-12 {
		t.Errorf("real64 = %v", got["real64"])
	}
	if d, ok := got["dateVal"].(time.Time); !ok || !d.Equal(ts) {
		t.Errorf("dateVal = %v, want %v", got["dateVal"], ts)
	}
	if !bytes.Equal(got["dataVal"].([]byte), root["dataVal"].([]byte)) {
		t.Errorf("dataVal mismatch")
	}
	if got["asciiShort"] != "ok" || got["asciiLong"] != "com.example.superlong.bundle.identifier.test" {
		t.Errorf("ascii mismatch: %v / %v", got["asciiShort"], got["asciiLong"])
	}
	if got["utf16Name"] != "安全支付App" {
		t.Errorf("utf16Name = %q, want %q", got["utf16Name"], "安全支付App")
	}
	if !reflect.DeepEqual(got["arrayVal"], []any{"alpha", int64(7), true}) {
		t.Errorf("arrayVal = %#v", got["arrayVal"])
	}
	if nested, ok := got["nestedDict"].(map[string]any); !ok || nested["inner"] != "value" {
		t.Errorf("nestedDict = %#v", got["nestedDict"])
	}
}

func TestParseBinaryPlist_CycleAndBoundsProtection(t *testing.T) {
	// Construct a bplist with object 0 = array of length 1 pointing back to object 0 (cycle!)
	var buf bytes.Buffer
	buf.WriteString("bplist00")
	buf.Write([]byte{0xA1, 0x00}) // array(1) -> ref 0
	offTable := uint64(buf.Len())
	buf.WriteByte(8) // object 0 is at offset 8
	var trailer [32]byte
	trailer[6] = 1 // offsetIntSize
	trailer[7] = 1 // objectRefSize
	binary.BigEndian.PutUint64(trailer[8:16], 1)
	binary.BigEndian.PutUint64(trailer[16:24], 0)
	binary.BigEndian.PutUint64(trailer[24:32], offTable)
	buf.Write(trailer[:])

	if _, err := ParseBinaryPlistValue(buf.Bytes()); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected cycle detection error, got %v", err)
	}

	// Truncated / bogus inputs must fail cleanly without panic
	for _, bad := range [][]byte{
		{},
		[]byte("bplist00short"),
		append([]byte("bplist00"), make([]byte, 32)...),
	} {
		if _, err := ParseBinaryPlist(bad); err == nil {
			t.Errorf("expected error for malformed bplist len=%d", len(bad))
		}
	}
}

func TestAnalyzeIOSBinary_RealBplistAndMobileProvisionEntitlements(t *testing.T) {
	tmp := t.TempDir()

	// Build a real binary Info.plist
	infoDict := map[string]any{
		"CFBundleIdentifier":         "com.fintech.iosvault",
		"CFBundleDisplayName":        "星辰钱包",
		"CFBundleExecutable":         "VaultApp",
		"CFBundleShortVersionString": "4.2.1",
		"CFBundleVersion":            "4210",
		"MinimumOSVersion":           "15.0",
		"CFBundleURLTypes": []any{
			map[string]any{
				"CFBundleURLSchemes": []any{"vaultpay", "vaultoauth"},
			},
		},
		"NSAppTransportSecurity": map[string]any{
			"NSAllowsArbitraryLoads": true,
			"NSExceptionDomains": map[string]any{
				"legacy.fintech.local": map[string]any{"NSExceptionAllowsInsecureHTTPLoads": true},
			},
		},
	}
	bplistBytes := encodeTestBplist00(t, infoDict)

	// Build CMS/PKCS#7-like binary wrapper around embedded.mobileprovision XML plist
	mobileProvXML := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>AppIDName</key><string>VaultAppProd</string>
	<key>Name</key><string>iOS Team Provisioning Profile</string>
	<key>TeamName</key><string>Fintech Labs Inc.</string>
	<key>TeamIdentifier</key><array><string>ABC1234567</string></array>
	<key>Entitlements</key>
	<dict>
		<key>application-identifier</key><string>ABC1234567.com.fintech.iosvault</string>
		<key>get-task-allow</key><true/>
		<key>aps-environment</key><string>production</string>
		<key>keychain-access-groups</key><array><string>ABC1234567.com.fintech.shared</string></array>
		<key>com.apple.security.application-groups</key><array><string>group.com.fintech.vault</string></array>
		<key>com.apple.developer.associated-domains</key><array><string>applinks:vault.fintech.example</string></array>
	</dict>
</dict>
</plist>`
	mobileProvRaw := append(append([]byte{0x30, 0x82, 0x01, 0x00, 0x06, 0x09}, []byte(mobileProvXML)...), []byte{0xde, 0xad, 0xbe, 0xef}...)

	machoBytes := buildSyntheticMachO64(t, synthMachOOpts{
		cpu:         macho.CpuArm64,
		pie:         true,
		nx:          true,
		minOSMajor:  15,
		minOSMinor:  0,
		dylibs:      []string{"/System/Library/Frameworks/UIKit.framework/UIKit"},
		imports:     []string{"_objc_release", "___stack_chk_fail"},
		objcClasses: []string{"VaultSigner"},
		objcMethods: []string{"signRequest:"},
	})

	ipaPath := filepath.Join(tmp, "VaultApp.ipa")
	writeZipArchive(t, ipaPath, map[string][]byte{
		"Payload/VaultApp.app/Info.plist":               bplistBytes,
		"Payload/VaultApp.app/embedded.mobileprovision": mobileProvRaw,
		"Payload/VaultApp.app/VaultApp":                 machoBytes,
	})

	rep, err := AnalyzeIOSBinary(ipaPath)
	if err != nil {
		t.Fatalf("AnalyzeIOSBinary failed: %v", err)
	}
	if rep.InfoPlist == nil {
		t.Fatal("expected parsed InfoPlist")
	}
	if rep.InfoPlist.RawFormat != "bplist" ||
		rep.InfoPlist.BundleID != "com.fintech.iosvault" ||
		rep.InfoPlist.DisplayName != "星辰钱包" ||
		rep.InfoPlist.Version != "4.2.1" ||
		rep.InfoPlist.BuildVersion != "4210" ||
		rep.InfoPlist.MinimumOSVersion != "15.0" ||
		!rep.InfoPlist.ATSAllowsArbitraryLoads ||
		!reflect.DeepEqual(rep.InfoPlist.URLSchemes, []string{"vaultoauth", "vaultpay"}) ||
		!reflect.DeepEqual(rep.InfoPlist.ATSExceptionDomains, []string{"legacy.fintech.local"}) {
		t.Fatalf("unexpected binary InfoPlist fields: %+v", rep.InfoPlist)
	}

	if rep.Entitlements == nil {
		t.Fatal("expected parsed Entitlements from embedded.mobileprovision")
	}
	ent := rep.Entitlements
	if ent.ApplicationID != "ABC1234567.com.fintech.iosvault" ||
		ent.TeamName != "Fintech Labs Inc." ||
		!ent.GetTaskAllow ||
		ent.APSEnvironment != "production" ||
		!reflect.DeepEqual(ent.KeychainAccessGroups, []string{"ABC1234567.com.fintech.shared"}) ||
		!reflect.DeepEqual(ent.AppGroups, []string{"group.com.fintech.vault"}) ||
		!reflect.DeepEqual(ent.AssociatedDomains, []string{"applinks:vault.fintech.example"}) {
		t.Fatalf("unexpected Entitlements: %+v", ent)
	}

	// Ensure no bplist skip warning was emitted for a valid bplist00
	for _, w := range rep.Warnings {
		if strings.Contains(strings.ToLower(w), "bplist") || strings.Contains(strings.ToLower(w), "mobileprovision") {
			t.Errorf("unexpected warning on valid IPA: %q", w)
		}
	}
}
