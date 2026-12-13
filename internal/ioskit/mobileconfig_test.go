package ioskit

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"math/big"
	"regexp"
	"strings"
	"testing"
	"time"
)

func generateTestCACertPEM(t *testing.T, commonName string) ([]byte, *x509.Certificate) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"CAP Test Lab & QA"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create self-signed CA cert: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse generated cert: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: der,
	})
	return pemBytes, parsed
}

var uuidV4Re = regexp.MustCompile(`^[0-9A-F]{8}-[0-9A-F]{4}-4[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}$`)

// parsePlistDictTree parses an Apple XML plist <dict> into nested maps/slices
// strictly via encoding/xml, verifying full XML well-formedness.
func parsePlistDictTree(t *testing.T, xmlContent string) map[string]any {
	t.Helper()
	dec := xml.NewDecoder(strings.NewReader(xmlContent))
	for {
		tok, err := dec.Token()
		if err != nil {
			t.Fatalf("XML parse error before root <dict>: %v", err)
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "dict" {
			return decodeXMLTestDict(t, dec)
		}
	}
}

func decodeXMLTestDict(t *testing.T, dec *xml.Decoder) map[string]any {
	t.Helper()
	out := make(map[string]any)
	var key string
	for {
		tok, err := dec.Token()
		if err != nil {
			t.Fatalf("XML parse error inside <dict>: %v", err)
		}
		switch el := tok.(type) {
		case xml.EndElement:
			if el.Name.Local == "dict" {
				return out
			}
		case xml.StartElement:
			if el.Name.Local == "key" {
				var k string
				if err := dec.DecodeElement(&k, &el); err != nil {
					t.Fatalf("decode <key>: %v", err)
				}
				key = k
			} else {
				out[key] = decodeXMLTestValue(t, dec, el)
				key = ""
			}
		}
	}
}

func decodeXMLTestArray(t *testing.T, dec *xml.Decoder) []any {
	t.Helper()
	var out []any
	for {
		tok, err := dec.Token()
		if err != nil {
			t.Fatalf("XML parse error inside <array>: %v", err)
		}
		switch el := tok.(type) {
		case xml.EndElement:
			if el.Name.Local == "array" {
				return out
			}
		case xml.StartElement:
			out = append(out, decodeXMLTestValue(t, dec, el))
		}
	}
}

func decodeXMLTestValue(t *testing.T, dec *xml.Decoder, start xml.StartElement) any {
	t.Helper()
	switch start.Name.Local {
	case "dict":
		return decodeXMLTestDict(t, dec)
	case "array":
		return decodeXMLTestArray(t, dec)
	case "true":
		if err := dec.Skip(); err != nil {
			t.Fatalf("skip <true/>: %v", err)
		}
		return true
	case "false":
		if err := dec.Skip(); err != nil {
			t.Fatalf("skip <false/>: %v", err)
		}
		return false
	default:
		var s string
		if err := dec.DecodeElement(&s, &start); err != nil {
			t.Fatalf("decode <%s>: %v", start.Name.Local, err)
		}
		return s
	}
}

func TestGenerateMobileConfig_CAOnly(t *testing.T) {
	pemBytes, origCert := generateTestCACertPEM(t, "CAP Local Root CA")
	wantSum := sha256.Sum256(origCert.Raw)
	wantHex := hex.EncodeToString(wantSum[:])

	res, err := GenerateMobileConfig(MobileConfigOptions{
		CACertPEM: pemBytes,
	})
	if err != nil {
		t.Fatalf("GenerateMobileConfig(CA-only): %v", err)
	}
	if res.IncludesWiFiProxy {
		t.Error("expected IncludesWiFiProxy=false for CA-only profile")
	}
	if res.SHA256 != wantHex {
		t.Errorf("expected SHA256=%s, got %s", wantHex, res.SHA256)
	}
	if !strings.Contains(res.CASubject, "CAP Local Root CA") {
		t.Errorf("expected CASubject to contain CN, got %q", res.CASubject)
	}
	if !strings.HasSuffix(res.Filename, ".mobileconfig") {
		t.Errorf("expected .mobileconfig filename, got %q", res.Filename)
	}

	root := parsePlistDictTree(t, res.Content)
	if root["PayloadType"] != "Configuration" {
		t.Errorf("expected PayloadType=Configuration, got %v", root["PayloadType"])
	}
	rootUUID, _ := root["PayloadUUID"].(string)
	if !uuidV4Re.MatchString(rootUUID) {
		t.Errorf("expected valid UUID v4 for root PayloadUUID, got %q", rootUUID)
	}

	payloads, ok := root["PayloadContent"].([]any)
	if !ok || len(payloads) != 1 {
		t.Fatalf("expected 1 payload in CA-only profile, got %#v", root["PayloadContent"])
	}
	caPayload, ok := payloads[0].(map[string]any)
	if !ok {
		t.Fatalf("expected dict payload, got %T", payloads[0])
	}
	if caPayload["PayloadType"] != "com.apple.security.root" {
		t.Errorf("expected com.apple.security.root, got %v", caPayload["PayloadType"])
	}
	caUUID, _ := caPayload["PayloadUUID"].(string)
	if !uuidV4Re.MatchString(caUUID) || caUUID == rootUUID {
		t.Errorf("expected distinct valid UUID v4 for CA payload, got %q", caUUID)
	}

	// Verify embedded base64 DER round-trips to the exact x509 certificate!
	rawB64, _ := caPayload["PayloadContent"].(string)
	compactB64 := strings.Join(strings.Fields(rawB64), "")
	decodedDER, err := base64.StdEncoding.DecodeString(compactB64)
	if err != nil {
		t.Fatalf("base64 decode embedded PayloadContent: %v", err)
	}
	if !bytes.Equal(decodedDER, origCert.Raw) {
		t.Fatalf("embedded DER bytes do not match original certificate")
	}
	roundTripCert, err := x509.ParseCertificate(decodedDER)
	if err != nil {
		t.Fatalf("x509.ParseCertificate(decodedDER): %v", err)
	}
	if roundTripCert.Subject.CommonName != "CAP Local Root CA" {
		t.Errorf("round-trip CN mismatch: got %q", roundTripCert.Subject.CommonName)
	}
}

func TestGenerateMobileConfig_CAAndWiFiProxyWithXMLEscaping(t *testing.T) {
	pemBytes, origCert := generateTestCACertPEM(t, "CAP <Root> & CA")
	trickySSID := `Corp & Lab <WiFi> "5G"'s`
	trickyPass := `p@ss<&>"'word`

	res, err := GenerateMobileConfig(MobileConfigOptions{
		CACertPEM:      pemBytes,
		ProfileName:    `CAP <Profile> & "Proxy"`,
		Organization:   `QA & Security <Team>`,
		WiFiSSID:       trickySSID,
		WiFiPassword:   trickyPass,
		WiFiEncryption: "WPA2",
		ProxyHost:      "192.168.10.42",
		ProxyPort:      8080,
		Filename:       "my-lab-profile",
	})
	if err != nil {
		t.Fatalf("GenerateMobileConfig(CA+WiFi): %v", err)
	}
	if !res.IncludesWiFiProxy {
		t.Error("expected IncludesWiFiProxy=true")
	}
	if res.Filename != "my-lab-profile.mobileconfig" {
		t.Errorf("unexpected filename %q", res.Filename)
	}

	root := parsePlistDictTree(t, res.Content)
	if root["PayloadDisplayName"] != `CAP <Profile> & "Proxy"` {
		t.Errorf("unexpected decoded PayloadDisplayName: %q", root["PayloadDisplayName"])
	}
	if root["PayloadOrganization"] != `QA & Security <Team>` {
		t.Errorf("unexpected decoded PayloadOrganization: %q", root["PayloadOrganization"])
	}

	payloads, ok := root["PayloadContent"].([]any)
	if !ok || len(payloads) != 2 {
		t.Fatalf("expected 2 payloads (CA + Wi-Fi), got %#v", root["PayloadContent"])
	}

	// Verify CA payload round-trip.
	caPayload := payloads[0].(map[string]any)
	b64 := strings.Join(strings.Fields(caPayload["PayloadContent"].(string)), "")
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || !bytes.Equal(der, origCert.Raw) {
		t.Fatalf("CA DER round-trip failed: err=%v", err)
	}

	// Verify Wi-Fi proxy payload fields.
	wifiPayload := payloads[1].(map[string]any)
	if wifiPayload["PayloadType"] != "com.apple.wifi.managed" {
		t.Errorf("expected com.apple.wifi.managed, got %v", wifiPayload["PayloadType"])
	}
	if wifiPayload["ProxyType"] != "Manual" {
		t.Errorf("expected ProxyType=Manual, got %v", wifiPayload["ProxyType"])
	}
	if wifiPayload["ProxyServer"] != "192.168.10.42" {
		t.Errorf("expected ProxyServer=192.168.10.42, got %v", wifiPayload["ProxyServer"])
	}
	if wifiPayload["ProxyServerPort"] != "8080" {
		t.Errorf("expected ProxyServerPort=8080, got %v", wifiPayload["ProxyServerPort"])
	}
	if wifiPayload["SSID_STR"] != trickySSID {
		t.Errorf("expected SSID_STR=%q, got %q", trickySSID, wifiPayload["SSID_STR"])
	}
	if wifiPayload["Password"] != trickyPass {
		t.Errorf("expected Password=%q, got %q", trickyPass, wifiPayload["Password"])
	}
	if wifiPayload["EncryptionType"] != "WPA2" {
		t.Errorf("expected EncryptionType=WPA2, got %v", wifiPayload["EncryptionType"])
	}
	wifiUUID, _ := wifiPayload["PayloadUUID"].(string)
	if !uuidV4Re.MatchString(wifiUUID) {
		t.Errorf("expected valid UUID v4 for Wi-Fi payload, got %q", wifiUUID)
	}
}

func TestGenerateMobileConfig_ValidationErrors(t *testing.T) {
	pemBytes, _ := generateTestCACertPEM(t, "CAP CA")

	if _, err := GenerateMobileConfig(MobileConfigOptions{}); err == nil {
		t.Error("expected error for empty CACertPEM")
	}
	if _, err := GenerateMobileConfig(MobileConfigOptions{CACertPEM: []byte("not-a-pem")}); err == nil {
		t.Error("expected error for invalid PEM")
	}
	if _, err := GenerateMobileConfig(MobileConfigOptions{CACertPEM: pemBytes, WiFiSSID: "Lab", ProxyHost: "127.0.0.1", ProxyPort: 70000}); err == nil {
		t.Error("expected error for out-of-range proxy port")
	}
}
