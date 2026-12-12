package cli

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/overkazaf/cap/internal/pkgvault"
)

func writeCLITestAPK(t *testing.T, dst, pkg, label string) {
	t.Helper()
	f, err := os.Create(dst)
	if err != nil {
		t.Fatalf("create apk: %v", err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	manifest := fmt.Sprintf(`<manifest package="%s" versionName="1.5.0" versionCode="15"><uses-sdk minSdkVersion="24" targetSdkVersion="34"/><application label="%s"/></manifest>`, pkg, label)
	for name, body := range map[string][]byte{
		"AndroidManifest.xml": []byte(manifest),
		"classes.dex":         []byte("dex\n035\x00cli"),
	} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		_, _ = w.Write(body)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
}

func runCLICmd(t *testing.T, args ...string) string {
	t.Helper()
	root := NewRootCmd()
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetErr(&buf)
	root.SetArgs(args)
	if err := root.Execute(); err != nil {
		t.Fatalf("cap %s failed: %v\noutput:\n%s", strings.Join(args, " "), err, buf.String())
	}
	return buf.String()
}

func TestPkgCLISmokeWorkflow(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	workDir := t.TempDir()
	apkPath := filepath.Join(workDir, "cli_demo.apk")
	writeCLITestAPK(t, apkPath, "com.cli.pkgdemo", "CLI Demo")

	// 1. cap pkg import --json
	out := runCLICmd(t, "pkg", "import", apkPath,
		"--category", "fintech",
		"--tags", "smoke,android",
		"--note", "CLI smoke target",
		"--copy",
		"--json",
	)
	if strings.Contains(out, "\x1b[") {
		t.Fatalf("expected uncolored JSON output, got ANSI escape: %q", out)
	}
	var imported pkgvault.PackageItem
	if err := json.Unmarshal([]byte(out), &imported); err != nil {
		t.Fatalf("unmarshal import JSON: %v\nraw:\n%s", err, out)
	}
	if imported.ID == "" || imported.PackageName != "com.cli.pkgdemo" || !imported.Managed || imported.Category != "fintech" {
		t.Fatalf("unexpected imported item: %+v", imported)
	}

	// 2. cap pkg tag --star --tags --json
	out = runCLICmd(t, "pkg", "tag", imported.ID,
		"--name", "CLI Demo Renamed",
		"--category", "security",
		"--tags", "audited,v1",
		"--star",
		"--json",
	)
	var tagged pkgvault.PackageItem
	if err := json.Unmarshal([]byte(out), &tagged); err != nil {
		t.Fatalf("unmarshal tag JSON: %v", err)
	}
	if !tagged.Starred || tagged.Name != "CLI Demo Renamed" || tagged.Category != "security" || len(tagged.Tags) != 2 {
		t.Fatalf("unexpected tagged item: %+v", tagged)
	}

	// 3. cap pkg inspect --json
	out = runCLICmd(t, "pkg", "inspect", imported.ID, "--json")
	var inspected pkgvault.PackageItem
	if err := json.Unmarshal([]byte(out), &inspected); err != nil {
		t.Fatalf("unmarshal inspect JSON: %v", err)
	}
	if inspected.VersionName != "1.5.0" || inspected.DEXCount != 1 {
		t.Fatalf("unexpected inspect item: %+v", inspected)
	}

	// 4. cap pkg scan --recursive --json
	scanDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(scanDir, "capture.har"), []byte(`{"log":{"entries":[{"request":{"url":"https://cli.scan.test/v1"}}]}}`), 0o644)
	out = runCLICmd(t, "pkg", "scan", scanDir, "--category", "demo", "--recursive", "--json")
	var scanRes pkgvault.ScanDirResult
	if err := json.Unmarshal([]byte(out), &scanRes); err != nil {
		t.Fatalf("unmarshal scan JSON: %v", err)
	}
	if scanRes.Scanned != 1 || scanRes.Imported != 1 {
		t.Fatalf("unexpected scan result: %+v", scanRes)
	}

	// 5. cap pkg download --sha256 --json
	dlPayload := []byte(`{"log":{"entries":[{"request":{"url":"https://dl.cli.test/api"}}]}}`)
	dlSum := sha256.Sum256(dlPayload)
	dlHash := hex.EncodeToString(dlSum[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Disposition", `attachment; filename="remote_cli.har"`)
		_, _ = w.Write(dlPayload)
	}))
	defer srv.Close()

	out = runCLICmd(t, "pkg", "download", srv.URL+"/remote_cli.har",
		"--category", "tool",
		"--sha256", dlHash,
		"--json",
	)
	var downloaded pkgvault.PackageItem
	if err := json.Unmarshal([]byte(out), &downloaded); err != nil {
		t.Fatalf("unmarshal download JSON: %v\nraw:\n%s", err, out)
	}
	if !downloaded.Managed || downloaded.SHA256 != dlHash || downloaded.Platform != pkgvault.PlatformWeb {
		t.Fatalf("unexpected downloaded item: %+v", downloaded)
	}

	// 6. cap pkg list --starred --json & text table
	out = runCLICmd(t, "pkg", "list", "--starred", "--json")
	var listed pkgvault.ListResponse
	if err := json.Unmarshal([]byte(out), &listed); err != nil {
		t.Fatalf("unmarshal list JSON: %v", err)
	}
	if listed.Total != 1 || listed.Packages[0].ID != imported.ID {
		t.Fatalf("unexpected starred list: %+v", listed)
	}

	textList := runCLICmd(t, "pkg", "list")
	if !strings.Contains(textList, imported.ID) || !strings.Contains(textList, "Total: 3") {
		t.Fatalf("unexpected text list output:\n%s", textList)
	}

	// 7. cap pkg delete --delete-file --json
	out = runCLICmd(t, "pkg", "delete", imported.ID, "--delete-file", "--json")
	var delResp map[string]any
	if err := json.Unmarshal([]byte(out), &delResp); err != nil {
		t.Fatalf("unmarshal delete JSON: %v", err)
	}
	if delResp["deleted"] != true {
		t.Fatalf("unexpected delete response: %+v", delResp)
	}
	if _, err := os.Stat(imported.FilePath); !os.IsNotExist(err) {
		t.Fatalf("expected managed APK deleted from vault, stat err=%v", err)
	}
}

func buildCLITestWxapkg(t *testing.T, name string, payload []byte) []byte {
	t.Helper()
	indexLen := uint32(4 + 4 + len(name) + 8)
	var out bytes.Buffer
	out.WriteByte(0xBE)
	_ = binary.Write(&out, binary.BigEndian, uint32(0))
	_ = binary.Write(&out, binary.BigEndian, indexLen)
	_ = binary.Write(&out, binary.BigEndian, uint32(len(payload)))
	out.WriteByte(0xED)
	_ = binary.Write(&out, binary.BigEndian, uint32(1))
	_ = binary.Write(&out, binary.BigEndian, uint32(len(name)))
	out.WriteString(name)
	_ = binary.Write(&out, binary.BigEndian, uint32(14)+indexLen)
	_ = binary.Write(&out, binary.BigEndian, uint32(len(payload)))
	out.Write(payload)
	return out.Bytes()
}

func encryptCLITestV1MMWX(t *testing.T, plain []byte, wxid string) []byte {
	t.Helper()
	key, err := pbkdf2.Key(sha1.New, wxid, []byte("saltiest"), 1000, 32)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	padLen := 16 - (len(plain) % 16)
	padded := append(append([]byte{}, plain...), bytes.Repeat([]byte{byte(padLen)}, padLen)...)
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(blk, []byte("the iv: 16 bytes")).CryptBlocks(ct, padded)
	return append([]byte("V1MMWX"), ct...)
}

func TestPkgCLIUnpackSubcommand(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	workDir := t.TempDir()

	// 1. Unpack V1MMWX encrypted .wxapkg by path with --wxid
	wxid := "wxabcdef0123456789"
	plainWx := buildCLITestWxapkg(t, "/app-config.json", []byte(`{"appid":"wxabcdef0123456789"}`))
	encWx := encryptCLITestV1MMWX(t, plainWx, wxid)
	wxPath := filepath.Join(workDir, "encrypted.wxapkg")
	if err := os.WriteFile(wxPath, encWx, 0o644); err != nil {
		t.Fatal(err)
	}

	wxOutDir := filepath.Join(workDir, "wx_out")
	out := runCLICmd(t, "pkg", "unpack", wxPath, "--out", wxOutDir, "--wxid", wxid, "--json")
	var wxRes pkgvault.WxapkgUnpackResult
	if err := json.Unmarshal([]byte(out), &wxRes); err != nil {
		t.Fatalf("unmarshal wxapkg unpack JSON: %v\nraw:\n%s", err, out)
	}
	if !wxRes.Decrypted || wxRes.FileCount != 1 {
		t.Fatalf("unexpected wxapkg unpack result: %+v", wxRes)
	}
	cfgBytes, err := os.ReadFile(filepath.Join(wxOutDir, "app-config.json"))
	if err != nil || !strings.Contains(string(cfgBytes), wxid) {
		t.Fatalf("expected unpacked app-config.json containing %s, got %q (err=%v)", wxid, string(cfgBytes), err)
	}

	// 2. Import APK into vault, then unpack by vault ID
	apkPath := filepath.Join(workDir, "vault_target.apk")
	writeCLITestAPK(t, apkPath, "com.cli.unpackdemo", "Unpack Demo")
	impOut := runCLICmd(t, "pkg", "import", apkPath, "--json")
	var item pkgvault.PackageItem
	if err := json.Unmarshal([]byte(impOut), &item); err != nil {
		t.Fatalf("unmarshal import JSON: %v", err)
	}

	apkOutDir := filepath.Join(workDir, "apk_out")
	apkUnpackOut := runCLICmd(t, "pkg", "unpack", item.ID, "--out", apkOutDir, "--json")
	var apkRes pkgvault.WxapkgUnpackResult
	if err := json.Unmarshal([]byte(apkUnpackOut), &apkRes); err != nil {
		t.Fatalf("unmarshal apk unpack JSON: %v", err)
	}
	if apkRes.FileCount != 2 || apkRes.Decrypted {
		t.Fatalf("unexpected apk unpack result: %+v", apkRes)
	}
	if _, err := os.Stat(filepath.Join(apkOutDir, "AndroidManifest.xml")); err != nil {
		t.Fatalf("expected unpacked AndroidManifest.xml: %v", err)
	}
}
