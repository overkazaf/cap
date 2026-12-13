package ioskit

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
)

// GenerateMobileConfig synthesizes a standards-compliant Apple Configuration
// Profile (`.mobileconfig`) XML plist containing a `com.apple.security.root`
// payload for the provided CAP Root CA certificate and an optional
// `com.apple.wifi.managed` payload with manual HTTP proxy settings.
//
// All user-supplied strings are strictly XML-escaped via encoding/xml.EscapeText.
func GenerateMobileConfig(opts MobileConfigOptions) (*MobileConfigResult, error) {
	if len(bytes.TrimSpace(opts.CACertPEM)) == 0 {
		return nil, errors.New("CA certificate PEM is required")
	}

	cert, err := parseFirstPEMCertificate(opts.CACertPEM)
	if err != nil {
		return nil, err
	}

	caSubject := strings.TrimSpace(cert.Subject.String())
	if caSubject == "" {
		caSubject = strings.TrimSpace(cert.Subject.CommonName)
	}
	if caSubject == "" {
		caSubject = "CAP Root CA"
	}

	sum := sha256.Sum256(cert.Raw)
	sha256Hex := hex.EncodeToString(sum[:])

	wifiSSID := strings.TrimSpace(opts.WiFiSSID)
	proxyHost := strings.TrimSpace(opts.ProxyHost)
	proxyPort := opts.ProxyPort

	if proxyPort < 0 || proxyPort > 65535 {
		return nil, fmt.Errorf("invalid proxy port %d: must be between 1 and 65535", proxyPort)
	}
	includesWiFiProxy := wifiSSID != "" && proxyHost != "" && proxyPort > 0

	profileName := strings.TrimSpace(opts.ProfileName)
	if profileName == "" {
		if includesWiFiProxy {
			profileName = "CAP Root CA & Wi-Fi Proxy"
		} else {
			profileName = "CAP MITM Root CA"
		}
	}

	org := strings.TrimSpace(opts.Organization)
	if org == "" {
		org = "CAP Proxy"
	}

	prefix := sanitizePayloadPrefix(opts.PayloadIDPrefix)
	if prefix == "" {
		prefix = "com.overkazaf.cap.profile"
	}

	description := strings.TrimSpace(opts.Description)
	if description == "" {
		if includesWiFiProxy {
			description = "Installs the CAP Root CA certificate and configures a manual HTTP proxy for the selected Wi-Fi network."
		} else {
			description = "Installs the CAP Root CA certificate for authorized HTTPS traffic inspection."
		}
	}

	filename := sanitizeMobileConfigFilename(opts.Filename, includesWiFiProxy)

	rootUUID, err := newUUIDv4()
	if err != nil {
		return nil, fmt.Errorf("generate profile UUID: %w", err)
	}
	caUUID, err := newUUIDv4()
	if err != nil {
		return nil, fmt.Errorf("generate CA payload UUID: %w", err)
	}
	var wifiUUID string
	if includesWiFiProxy {
		wifiUUID, err = newUUIDv4()
		if err != nil {
			return nil, fmt.Errorf("generate Wi-Fi payload UUID: %w", err)
		}
	}

	certBase64 := wrapBase64Lines(base64.StdEncoding.EncodeToString(cert.Raw), 76, "\t\t\t")

	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	b.WriteString("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n")
	b.WriteString("<plist version=\"1.0\">\n")
	b.WriteString("<dict>\n")
	b.WriteString("\t<key>PayloadContent</key>\n")
	b.WriteString("\t<array>\n")

	// Payload 1: Root CA certificate (`com.apple.security.root`).
	b.WriteString("\t\t<dict>\n")
	b.WriteString("\t\t\t<key>PayloadCertificateFileName</key>\n")
	b.WriteString("\t\t\t<string>cap-root-ca.cer</string>\n")
	b.WriteString("\t\t\t<key>PayloadContent</key>\n")
	b.WriteString("\t\t\t<data>\n")
	b.WriteString(certBase64)
	b.WriteString("\n\t\t\t</data>\n")
	b.WriteString("\t\t\t<key>PayloadDescription</key>\n")
	b.WriteString("\t\t\t<string>Adds CAP Root CA certificate to the iOS trust store.</string>\n")
	b.WriteString("\t\t\t<key>PayloadDisplayName</key>\n")
	fmt.Fprintf(&b, "\t\t\t<string>%s</string>\n", escapeXMLText(caSubject))
	b.WriteString("\t\t\t<key>PayloadIdentifier</key>\n")
	fmt.Fprintf(&b, "\t\t\t<string>%s</string>\n", escapeXMLText(prefix+".ca."+caUUID))
	b.WriteString("\t\t\t<key>PayloadType</key>\n")
	b.WriteString("\t\t\t<string>com.apple.security.root</string>\n")
	b.WriteString("\t\t\t<key>PayloadUUID</key>\n")
	fmt.Fprintf(&b, "\t\t\t<string>%s</string>\n", caUUID)
	b.WriteString("\t\t\t<key>PayloadVersion</key>\n")
	b.WriteString("\t\t\t<integer>1</integer>\n")
	b.WriteString("\t\t</dict>\n")

	// Payload 2 (optional): Managed Wi-Fi HTTP proxy (`com.apple.wifi.managed`).
	if includesWiFiProxy {
		encType := normalizeWiFiEncryption(opts.WiFiEncryption)
		b.WriteString("\t\t<dict>\n")
		b.WriteString("\t\t\t<key>AutoJoin</key>\n")
		b.WriteString("\t\t\t<true/>\n")
		b.WriteString("\t\t\t<key>EncryptionType</key>\n")
		fmt.Fprintf(&b, "\t\t\t<string>%s</string>\n", escapeXMLText(encType))
		b.WriteString("\t\t\t<key>HIDDEN_NETWORK</key>\n")
		b.WriteString("\t\t\t<false/>\n")
		b.WriteString("\t\t\t<key>IsHotspot</key>\n")
		b.WriteString("\t\t\t<false/>\n")
		if opts.WiFiPassword != "" {
			b.WriteString("\t\t\t<key>Password</key>\n")
			fmt.Fprintf(&b, "\t\t\t<string>%s</string>\n", escapeXMLText(opts.WiFiPassword))
		}
		b.WriteString("\t\t\t<key>PayloadDescription</key>\n")
		b.WriteString("\t\t\t<string>Configures manual HTTP proxy settings for CAP traffic capture.</string>\n")
		b.WriteString("\t\t\t<key>PayloadDisplayName</key>\n")
		fmt.Fprintf(&b, "\t\t\t<string>%s</string>\n", escapeXMLText("CAP Wi-Fi Proxy ("+wifiSSID+")"))
		b.WriteString("\t\t\t<key>PayloadIdentifier</key>\n")
		fmt.Fprintf(&b, "\t\t\t<string>%s</string>\n", escapeXMLText(prefix+".wifi."+wifiUUID))
		b.WriteString("\t\t\t<key>PayloadType</key>\n")
		b.WriteString("\t\t\t<string>com.apple.wifi.managed</string>\n")
		b.WriteString("\t\t\t<key>PayloadUUID</key>\n")
		fmt.Fprintf(&b, "\t\t\t<string>%s</string>\n", wifiUUID)
		b.WriteString("\t\t\t<key>PayloadVersion</key>\n")
		b.WriteString("\t\t\t<integer>1</integer>\n")
		b.WriteString("\t\t\t<key>ProxyServer</key>\n")
		fmt.Fprintf(&b, "\t\t\t<string>%s</string>\n", escapeXMLText(proxyHost))
		b.WriteString("\t\t\t<key>ProxyServerPort</key>\n")
		fmt.Fprintf(&b, "\t\t\t<integer>%d</integer>\n", proxyPort)
		b.WriteString("\t\t\t<key>ProxyType</key>\n")
		b.WriteString("\t\t\t<string>Manual</string>\n")
		b.WriteString("\t\t\t<key>SSID_STR</key>\n")
		fmt.Fprintf(&b, "\t\t\t<string>%s</string>\n", escapeXMLText(wifiSSID))
		b.WriteString("\t\t</dict>\n")
	}

	b.WriteString("\t</array>\n")
	b.WriteString("\t<key>PayloadDescription</key>\n")
	fmt.Fprintf(&b, "\t<string>%s</string>\n", escapeXMLText(description))
	b.WriteString("\t<key>PayloadDisplayName</key>\n")
	fmt.Fprintf(&b, "\t<string>%s</string>\n", escapeXMLText(profileName))
	b.WriteString("\t<key>PayloadIdentifier</key>\n")
	fmt.Fprintf(&b, "\t<string>%s</string>\n", escapeXMLText(prefix+"."+rootUUID))
	b.WriteString("\t<key>PayloadOrganization</key>\n")
	fmt.Fprintf(&b, "\t<string>%s</string>\n", escapeXMLText(org))
	b.WriteString("\t<key>PayloadRemovalDisallowed</key>\n")
	b.WriteString("\t<false/>\n")
	b.WriteString("\t<key>PayloadType</key>\n")
	b.WriteString("\t<string>Configuration</string>\n")
	b.WriteString("\t<key>PayloadUUID</key>\n")
	fmt.Fprintf(&b, "\t<string>%s</string>\n", rootUUID)
	b.WriteString("\t<key>PayloadVersion</key>\n")
	b.WriteString("\t<integer>1</integer>\n")
	b.WriteString("</dict>\n")
	b.WriteString("</plist>\n")

	return &MobileConfigResult{
		Filename:          filename,
		Content:           b.String(),
		SHA256:            sha256Hex,
		CASubject:         caSubject,
		IncludesWiFiProxy: includesWiFiProxy,
	}, nil
}

func parseFirstPEMCertificate(pemBytes []byte) (*x509.Certificate, error) {
	rest := pemBytes
	for len(rest) > 0 {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" || block.Type == "X509 CERTIFICATE" || block.Type == "TRUSTED CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse X.509 certificate: %w", err)
			}
			return cert, nil
		}
		rest = next
	}
	return nil, errors.New("no valid PEM CERTIFICATE block found in CACertPEM")
}

func escapeXMLText(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // Version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf(
		"%08X-%04X-%04X-%04X-%012X",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16],
	), nil
}

func wrapBase64Lines(encoded string, width int, indent string) string {
	if width <= 0 || len(encoded) <= width {
		return indent + encoded
	}
	var b strings.Builder
	for i := 0; i < len(encoded); i += width {
		if i > 0 {
			b.WriteByte('\n')
		}
		end := i + width
		if end > len(encoded) {
			end = len(encoded)
		}
		b.WriteString(indent)
		b.WriteString(encoded[i:end])
	}
	return b.String()
}

func sanitizePayloadPrefix(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
			b.WriteRune(r)
		}
	}
	return strings.Trim(b.String(), ".-")
}

func sanitizeMobileConfigFilename(raw string, withWiFi bool) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		if withWiFi {
			return "cap-ios-ca-wifi-proxy.mobileconfig"
		}
		return "cap-ios-ca.mobileconfig"
	}
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	name := strings.Trim(b.String(), ".-_")
	if name == "" {
		return "cap-ios-ca.mobileconfig"
	}
	if !strings.HasSuffix(strings.ToLower(name), ".mobileconfig") {
		name += ".mobileconfig"
	}
	return name
}

func normalizeWiFiEncryption(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "WPA":
		return "WPA"
	case "WPA2":
		return "WPA2"
	case "WPA3":
		return "WPA3"
	case "WEP":
		return "WEP"
	case "NONE":
		return "None"
	default:
		return "Any"
	}
}
