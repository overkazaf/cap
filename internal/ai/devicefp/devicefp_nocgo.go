//go:build !cgo

package devicefp

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// EngineName returns the identifier of the pure-Go fallback engine ("go-fallback-v1").
func EngineName() string {
	return "go-fallback-v1"
}

// DefaultClientKeyFromEngine returns the default trial client key for the Go fallback engine.
func DefaultClientKeyFromEngine() string {
	return DefaultTrialClientKey
}

func computeDeviceFingerprint() (string, error) {
	hwID, err := collectHardwareSignalsGo()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(fingerprintDomainPrefix + hwID))
	return hex.EncodeToString(sum[:]), nil
}

func collectHardwareSignalsGo() (string, error) {
	switch runtime.GOOS {
	case "darwin":
		uuid := ""
		if out, err := exec.Command("ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				if strings.Contains(line, "IOPlatformUUID") {
					parts := strings.Split(line, "\"")
					if len(parts) >= 4 {
						uuid = strings.TrimSpace(parts[3])
						break
					}
				}
			}
		}
		model := ""
		if out, err := exec.Command("sysctl", "-n", "hw.model").Output(); err == nil {
			model = strings.TrimSpace(string(out))
		}
		if uuid != "" || model != "" {
			return fmt.Sprintf("darwin|uuid=%s|model=%s|ncpu=%d", uuid, model, runtime.NumCPU()), nil
		}
	case "linux":
		mid := readTrimmedFile("/etc/machine-id")
		if mid == "" {
			mid = readTrimmedFile("/var/lib/dbus/machine-id")
		}
		dmi := readTrimmedFile("/sys/class/dmi/id/product_uuid")
		if mid != "" || dmi != "" {
			return fmt.Sprintf("linux|mid=%s|dmi=%s|sys=Linux|arch=%s", mid, dmi, runtime.GOARCH), nil
		}
	case "windows":
		guid := ""
		if out, err := exec.Command("reg", "query", `HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid").Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				if strings.Contains(line, "MachineGuid") {
					fields := strings.Fields(line)
					if len(fields) >= 3 {
						guid = strings.TrimSpace(fields[len(fields)-1])
						break
					}
				}
			}
		}
		if guid != "" {
			return fmt.Sprintf("windows|guid=%s|arch=%s|ncpu=%d", guid, runtime.GOARCH, runtime.NumCPU()), nil
		}
	}

	host, _ := os.Hostname()
	fallback := fmt.Sprintf("%s|arch=%s|ncpu=%d|host=%s", runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), strings.TrimSpace(host))
	if strings.TrimSpace(fallback) == "" {
		return "", errors.New("unable to collect device signals")
	}
	return fallback, nil
}

func readTrimmedFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func signRelayRequestImpl(
	clientKey, deviceFP, timestamp, nonce, method, path, model, bodySHA256 string,
) (string, error) {
	if strings.TrimSpace(deviceFP) == "" {
		return "", errors.New("device fingerprint is required")
	}
	key := clientKey
	if key == "" {
		key = DefaultTrialClientKey
	}
	canonical := CanonicalRelaySigningString(deviceFP, timestamp, nonce, method, path, model, bodySHA256)
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil)), nil
}
