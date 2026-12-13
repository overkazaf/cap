package wailsgui

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/desktop"
	"github.com/overkazaf/cap/internal/gateway"
	"github.com/overkazaf/cap/internal/pkgvault"
	"github.com/overkazaf/cap/internal/retools"
	"github.com/overkazaf/cap/internal/types"
)

const (
	finPulseHMACSecret = "finpulse-win-v4-hmac-secret-2026"
)

func computeFinPulseSignature(method, path string, query map[string]string, ts string) string {
	keys := make([]string, 0, len(query))
	for k := range query {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var canonical strings.Builder
	for i, k := range keys {
		if i > 0 {
			canonical.WriteByte('&')
		}
		canonical.WriteString(k)
		canonical.WriteByte('=')
		canonical.WriteString(query[k])
	}
	payload := strings.ToUpper(strings.TrimSpace(method)) + "|" + path + "|" + canonical.String() + "|" + strings.TrimSpace(ts)
	mac := hmac.New(sha256.New, []byte(finPulseHMACSecret))
	_, _ = mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func e2eAlignUp(v, align uint32) uint32 {
	if align == 0 {
		return v
	}
	if rem := v % align; rem != 0 {
		return v + (align - rem)
	}
	return v
}

// buildFinPulseSyntheticPE64 constructs a valid PE32+ (AMD64) executable with
// WinHTTP + BCrypt imports, ASLR/HighEntropyVA/DEP/CFG mitigations, Electron
// markers, and endpoint/header strings for the local Windows E2E fixture.
func buildFinPulseSyntheticPE64(t *testing.T, serverBaseURL string) []byte {
	t.Helper()

	const (
		fileAlign      = uint32(0x200)
		sectAlign      = uint32(0x1000)
		dosSize        = uint32(0x80)
		rdataRVA       = uint32(0x2000)
		dllCharHighEnt = uint16(0x0020)
		dllCharASLR    = uint16(0x0040)
		dllCharDEP     = uint16(0x0100)
		dllCharCFG     = uint16(0x4000)
		scnExecRead    = uint32(0x60000020)
		scnDataRead    = uint32(0x40000040)
	)

	var rdata bytes.Buffer
	pad4 := func() {
		for rdata.Len()%4 != 0 {
			rdata.WriteByte(0)
		}
	}
	pad8 := func() {
		for rdata.Len()%8 != 0 {
			rdata.WriteByte(0)
		}
	}
	appendCString := func(s string) uint32 {
		rva := rdataRVA + uint32(rdata.Len())
		rdata.WriteString(s)
		rdata.WriteByte(0)
		return rva
	}

	// 1. Export Directory
	exports := []string{"FinPulseInit", "FinPulseSignRequest"}
	pad4()
	exportDirRVA := rdataRVA + uint32(rdata.Len())
	exportStart := rdata.Len()
	rdata.Write(make([]byte, 40))
	expNameRVAs := make([]uint32, len(exports))
	for i, exp := range exports {
		expNameRVAs[i] = appendCString(exp)
	}
	pad4()
	addrOfNamesRVA := rdataRVA + uint32(rdata.Len())
	for _, rva := range expNameRVAs {
		_ = binary.Write(&rdata, binary.LittleEndian, rva)
	}
	exportDirSize := uint32(rdata.Len() - exportStart)
	{
		b := rdata.Bytes()
		binary.LittleEndian.PutUint32(b[exportStart+24:exportStart+28], uint32(len(exports)))
		binary.LittleEndian.PutUint32(b[exportStart+32:exportStart+36], addrOfNamesRVA)
	}

	// 2. Import Directory: WINHTTP.dll (network) + bcrypt.dll (crypto)
	type impEntry struct {
		dll   string
		funcs []string
	}
	imports := []impEntry{
		{
			dll:   "WINHTTP.dll",
			funcs: []string{"WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest", "WinHttpSendRequest"},
		},
		{
			dll:   "bcrypt.dll",
			funcs: []string{"BCryptOpenAlgorithmProvider", "BCryptCreateHash", "BCryptHashData", "BCryptFinishHash"},
		},
	}

	pad8()
	importDirRVA := rdataRVA + uint32(rdata.Len())
	descStart := rdata.Len()
	rdata.Write(make([]byte, (len(imports)+1)*20))

	for idx, spec := range imports {
		dllNameRVA := appendCString(spec.dll)
		funcRVAs := make([]uint32, 0, len(spec.funcs))
		for _, fn := range spec.funcs {
			pad4()
			hnRVA := rdataRVA + uint32(rdata.Len())
			_ = binary.Write(&rdata, binary.LittleEndian, uint16(0)) // Hint
			rdata.WriteString(fn)
			rdata.WriteByte(0)
			funcRVAs = append(funcRVAs, hnRVA)
		}
		pad8()
		iltRVA := rdataRVA + uint32(rdata.Len())
		for _, rva := range funcRVAs {
			_ = binary.Write(&rdata, binary.LittleEndian, uint64(rva))
		}
		_ = binary.Write(&rdata, binary.LittleEndian, uint64(0))

		b := rdata.Bytes()
		dOff := descStart + idx*20
		binary.LittleEndian.PutUint32(b[dOff+0:dOff+4], iltRVA)
		binary.LittleEndian.PutUint32(b[dOff+12:dOff+16], dllNameRVA)
		binary.LittleEndian.PutUint32(b[dOff+16:dOff+20], iltRVA)
	}
	importDirSize := uint32((len(imports) + 1) * 20)

	// 3. Embedded Electron markers, endpoint URLs, API paths, and signature headers
	embeddedStrings := []string{
		"ELECTRON_RUN_AS_NODE",
		"Electron/31.2.0",
		"resources/app.asar",
		serverBaseURL + "/api/v1/news/flash-7x24",
		serverBaseURL + "/api/v1/news/focus",
		serverBaseURL + "/api/v1/market/quotes",
		"/api/v1/news/flash-7x24",
		"/api/v1/news/focus",
		"/api/v1/market/quotes",
		"X-Cap-Ts",
		"X-Cap-Sign",
		"FinPulse Desktop Terminal v4.2.0",
	}
	for _, s := range embeddedStrings {
		rdata.WriteString(s)
		rdata.WriteByte(0)
	}

	textRaw := bytes.Repeat([]byte{0x90, 0xC3}, 64)
	rdataRaw := rdata.Bytes()

	const optSize = uint16(240)
	const numSections = 2
	headersAligned := e2eAlignUp(dosSize+4+20+uint32(optSize)+numSections*40, fileAlign)

	textRawSize := e2eAlignUp(uint32(len(textRaw)), fileAlign)
	rdataRawSize := e2eAlignUp(uint32(len(rdataRaw)), fileAlign)
	textOffset := headersAligned
	rdataOffset := textOffset + textRawSize
	sizeOfImage := rdataRVA + e2eAlignUp(uint32(len(rdataRaw)), sectAlign)

	var out bytes.Buffer
	dos := make([]byte, dosSize)
	dos[0] = 'M'
	dos[1] = 'Z'
	binary.LittleEndian.PutUint32(dos[0x3c:0x40], dosSize)
	out.Write(dos)
	out.Write([]byte{'P', 'E', 0, 0})

	// COFF Header
	_ = binary.Write(&out, binary.LittleEndian, uint16(pe.IMAGE_FILE_MACHINE_AMD64))
	_ = binary.Write(&out, binary.LittleEndian, uint16(numSections))
	_ = binary.Write(&out, binary.LittleEndian, uint32(1734000000))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, optSize)
	_ = binary.Write(&out, binary.LittleEndian, uint16(pe.IMAGE_FILE_EXECUTABLE_IMAGE|0x0020))

	// Optional Header PE32+
	var dataDirs [16]pe.DataDirectory
	dataDirs[0] = pe.DataDirectory{VirtualAddress: exportDirRVA, Size: exportDirSize}
	dataDirs[1] = pe.DataDirectory{VirtualAddress: importDirRVA, Size: importDirSize}

	oh := pe.OptionalHeader64{
		Magic:               0x20b,
		AddressOfEntryPoint: 0x1000,
		ImageBase:           0x140000000,
		SectionAlignment:    sectAlign,
		FileAlignment:       fileAlign,
		SizeOfImage:         sizeOfImage,
		SizeOfHeaders:       headersAligned,
		Subsystem:           2, // Windows GUI
		DllCharacteristics:  dllCharASLR | dllCharHighEnt | dllCharDEP | dllCharCFG,
		NumberOfRvaAndSizes: 16,
		DataDirectory:       dataDirs,
	}
	_ = binary.Write(&out, binary.LittleEndian, &oh)

	writeSec := func(name string, vsize, vaddr, rawSize, rawOff, chars uint32) {
		var nb [8]byte
		copy(nb[:], name)
		out.Write(nb[:])
		_ = binary.Write(&out, binary.LittleEndian, vsize)
		_ = binary.Write(&out, binary.LittleEndian, vaddr)
		_ = binary.Write(&out, binary.LittleEndian, rawSize)
		_ = binary.Write(&out, binary.LittleEndian, rawOff)
		_ = binary.Write(&out, binary.LittleEndian, uint32(0))
		_ = binary.Write(&out, binary.LittleEndian, uint32(0))
		_ = binary.Write(&out, binary.LittleEndian, uint16(0))
		_ = binary.Write(&out, binary.LittleEndian, uint16(0))
		_ = binary.Write(&out, binary.LittleEndian, chars)
	}
	writeSec(".text", uint32(len(textRaw)), 0x1000, textRawSize, textOffset, scnExecRead)
	writeSec(".rdata", uint32(len(rdataRaw)), rdataRVA, rdataRawSize, rdataOffset, scnDataRead)

	for uint32(out.Len()) < headersAligned {
		out.WriteByte(0)
	}
	textPadded := make([]byte, textRawSize)
	copy(textPadded, textRaw)
	out.Write(textPadded)

	rdataPadded := make([]byte, rdataRawSize)
	copy(rdataPadded, rdataRaw)
	out.Write(rdataPadded)

	return out.Bytes()
}

func buildFinPulseMarketClientJS(serverBaseURL string) string {
	return fmt.Sprintf(`// FinPulse Windows Desktop Market & News Client
const crypto = require('crypto');

const API_BASE = %q;
const SIGN_SECRET = %q;
const ENDPOINTS = {
  FLASH_7X24: '/api/v1/news/flash-7x24',
  FOCUS: '/api/v1/news/focus',
  QUOTES: '/api/v1/market/quotes',
};

function signRequest(method, path, queryObj, ts) {
  const keys = Object.keys(queryObj || {}).sort();
  const canonical = keys.map((k) => k + '=' + String(queryObj[k])).join('&');
  const payload = String(method).toUpperCase() + '|' + path + '|' + canonical + '|' + String(ts);
  const sig = crypto.createHmac('sha256', SIGN_SECRET).update(payload).digest('hex');
  return {
    'X-Cap-Ts': String(ts),
    'X-Cap-Sign': sig,
  };
}

async function fetchFlash7x24(limit = 10) {
  const ts = String(Math.floor(Date.now() / 1000));
  const headers = signRequest('GET', ENDPOINTS.FLASH_7X24, { limit: String(limit) }, ts);
  return fetch(API_BASE + ENDPOINTS.FLASH_7X24 + '?limit=' + limit, { headers });
}

async function fetchFocusNews(channel = 'macro') {
  const ts = String(Math.floor(Date.now() / 1000));
  const headers = signRequest('GET', ENDPOINTS.FOCUS, { channel }, ts);
  return fetch(API_BASE + ENDPOINTS.FOCUS + '?channel=' + channel, { headers });
}

async function fetchMarketQuotes(symbols = 'NVDA,AAPL') {
  const ts = String(Math.floor(Date.now() / 1000));
  const headers = signRequest('GET', ENDPOINTS.QUOTES, { symbols }, ts);
  return fetch(API_BASE + ENDPOINTS.QUOTES + '?symbols=' + symbols, { headers });
}

module.exports = { ENDPOINTS, signRequest, fetchFlash7x24, fetchFocusNews, fetchMarketQuotes };
`, serverBaseURL, finPulseHMACSecret)
}

func writeFinPulseScreenshotPNG(t *testing.T, outPath string) {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 120, 72))
	bg := color.RGBA{R: 15, G: 23, B: 42, A: 255}
	accent := color.RGBA{R: 16, G: 185, B: 129, A: 255}
	ticker := color.RGBA{R: 59, G: 130, B: 246, A: 255}
	for y := 0; y < 72; y++ {
		for x := 0; x < 120; x++ {
			c := bg
			if y >= 6 && y < 16 {
				c = ticker
			} else if y >= 24 && y < 62 && x >= 10 && x < 54 {
				c = accent
			}
			img.Set(x, y, c)
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	if err := os.WriteFile(outPath, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write screenshot png: %v", err)
	}
}

func waitForE2EDownloadStatus(t *testing.T, dm *pkgvault.DownloadManager, id string, want pkgvault.DownloadTaskStatus, timeout time.Duration) pkgvault.DownloadTask {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if task, ok := dm.Get(id); ok && task != nil && task.Status == want {
			return *task
		}
		time.Sleep(15 * time.Millisecond)
	}
	last, _ := dm.Get(id)
	t.Fatalf("timed out waiting for download %q to reach status %q (last=%+v)", id, want, last)
	return pkgvault.DownloadTask{}
}

func TestWindowsFinanceDesktopE2EValidation(t *testing.T) {
	app, st := newHardeningApp(t)
	app.downloadMgrAllowLoopback = true

	fixtureDir := t.TempDir()

	// Build local synthetic FinPulse server serving BOTH release artifacts & signed Finance/News APIs.
	var (
		mu       sync.RWMutex
		exeBytes []byte
		asarData []byte
	)

	verifySignedAPI := func(w http.ResponseWriter, r *http.Request, dataPayload []map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		ts := strings.TrimSpace(r.Header.Get("X-Cap-Ts"))
		gotSign := strings.TrimSpace(r.Header.Get("X-Cap-Sign"))
		qMap := make(map[string]string, len(r.URL.Query()))
		for k, vals := range r.URL.Query() {
			if len(vals) > 0 {
				qMap[k] = vals[0]
			}
		}
		expected := computeFinPulseSignature(r.Method, r.URL.Path, qMap, ts)
		if ts == "" || gotSign == "" || !hmac.Equal([]byte(strings.ToLower(gotSign)), []byte(expected)) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 40101,
				"msg":  "invalid signature",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"msg":  "ok",
			"data": dataPayload,
		})
	}

	finPulseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/FinPulse-Windows-x64.exe":
			mu.RLock()
			payload := exeBytes
			mu.RUnlock()
			w.Header().Set("Content-Disposition", `attachment; filename="FinPulse-Windows-x64.exe"`)
			w.Header().Set("Accept-Ranges", "bytes")
			http.ServeContent(w, r, "FinPulse-Windows-x64.exe", time.Unix(1734000000, 0), bytes.NewReader(payload))
		case "/releases/app.asar":
			mu.RLock()
			payload := asarData
			mu.RUnlock()
			w.Header().Set("Content-Disposition", `attachment; filename="app.asar"`)
			w.Header().Set("Accept-Ranges", "bytes")
			http.ServeContent(w, r, "app.asar", time.Unix(1734000000, 0), bytes.NewReader(payload))
		case "/api/v1/news/flash-7x24":
			verifySignedAPI(w, r, []map[string]any{
				{"id": "fx-101", "title": "Central bank maintains policy rate", "ts": 1734000001},
				{"id": "fx-102", "title": "Chipmakers rally 2.4% on AI demand", "ts": 1734000002},
			})
		case "/api/v1/news/focus":
			verifySignedAPI(w, r, []map[string]any{
				{"id": "fc-201", "channel": "macro", "headline": "Q4 Global Liquidity & Rates Outlook"},
			})
		case "/api/v1/market/quotes":
			verifySignedAPI(w, r, []map[string]any{
				{"symbol": "NVDA", "price": 142.85, "chg_pct": 2.31},
				{"symbol": "AAPL", "price": 238.10, "chg_pct": 0.74},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer finPulseSrv.Close()

	// Generate synthetic Windows PE32+ executable, Electron app.asar, and UI screenshot PNG in t.TempDir().
	generatedEXE := buildFinPulseSyntheticPE64(t, finPulseSrv.URL)
	generatedASAR := buildSyntheticTestASAR(t, map[string][]byte{
		"package.json":              []byte(`{"name":"finpulse-desktop","version":"4.2.0","main":"src/main.js"}`),
		"src/main.js":               []byte("const { app, BrowserWindow } = require('electron');\nrequire('../dist/api/market_client');\n"),
		"dist/api/market_client.js": []byte(buildFinPulseMarketClientJS(finPulseSrv.URL)),
	})
	mu.Lock()
	exeBytes = generatedEXE
	asarData = generatedASAR
	mu.Unlock()

	exeSum := sha256.Sum256(generatedEXE)
	exeSHA := hex.EncodeToString(exeSum[:])
	asarSum := sha256.Sum256(generatedASAR)
	asarSHA := hex.EncodeToString(asarSum[:])

	pngPath := filepath.Join(fixtureDir, "finpulse_ui_7x24.png")
	writeFinPulseScreenshotPNG(t, pngPath)

	// =========================================================================
	// STAGE 1: Download Manager (OnProgress, SHA-256 verification, Vault auto-import)
	// =========================================================================
	var progressMu sync.Mutex
	progressByTask := make(map[string][]pkgvault.DownloadTask)
	app.events.SetEmitter(func(event string, data ...interface{}) {
		if event != EventPkgVaultDownloadProgress || len(data) == 0 {
			return
		}
		if task, ok := data[0].(pkgvault.DownloadTask); ok {
			progressMu.Lock()
			progressByTask[task.ID] = append(progressByTask[task.ID], task)
			progressMu.Unlock()
		}
	})

	dm, err := app.ensureDownloadManager()
	if err != nil {
		t.Fatalf("ensureDownloadManager: %v", err)
	}

	autoImport := true
	exeTask, err := app.EnqueuePackageDownload(pkgvault.DownloadEnqueueRequest{
		URL:            finPulseSrv.URL + "/releases/FinPulse-Windows-x64.exe",
		Platform:       pkgvault.PlatformDesktop,
		Category:       pkgvault.CategoryFintech,
		ExpectedSHA256: exeSHA,
		AutoImport:     &autoImport,
	})
	if err != nil {
		t.Fatalf("EnqueuePackageDownload(exe): %v", err)
	}
	asarTask, err := app.EnqueuePackageDownload(pkgvault.DownloadEnqueueRequest{
		URL:            finPulseSrv.URL + "/releases/app.asar",
		Platform:       pkgvault.PlatformDesktop,
		Category:       pkgvault.CategoryFintech,
		ExpectedSHA256: asarSHA,
		AutoImport:     &autoImport,
	})
	if err != nil {
		t.Fatalf("EnqueuePackageDownload(asar): %v", err)
	}

	exeDone := waitForE2EDownloadStatus(t, dm, exeTask.ID, pkgvault.DownloadTaskCompleted, 10*time.Second)
	asarDone := waitForE2EDownloadStatus(t, dm, asarTask.ID, pkgvault.DownloadTaskCompleted, 10*time.Second)

	if exeDone.SHA256 != exeSHA || exeDone.PackageID == "" || exeDone.FilePath == "" {
		t.Fatalf("exe download incomplete/unverified: %+v", exeDone)
	}
	if asarDone.SHA256 != asarSHA || asarDone.PackageID == "" || asarDone.FilePath == "" {
		t.Fatalf("asar download incomplete/unverified: %+v", asarDone)
	}

	progressMu.Lock()
	exeEvents := len(progressByTask[exeTask.ID])
	asarEvents := len(progressByTask[asarTask.ID])
	progressMu.Unlock()
	if exeEvents == 0 || asarEvents == 0 {
		t.Fatalf("expected live OnProgress events for both downloads, got exe=%d asar=%d", exeEvents, asarEvents)
	}

	exePkg, err := app.GetPackage(exeDone.PackageID)
	if err != nil || exePkg == nil {
		t.Fatalf("GetPackage(exe %s): %v", exeDone.PackageID, err)
	}
	asarPkg, err := app.GetPackage(asarDone.PackageID)
	if err != nil || asarPkg == nil {
		t.Fatalf("GetPackage(asar %s): %v", asarDone.PackageID, err)
	}
	if exePkg.Platform != pkgvault.PlatformDesktop || asarPkg.Platform != pkgvault.PlatformDesktop {
		t.Fatalf("unexpected vaulted platforms: exe=%q asar=%q", exePkg.Platform, asarPkg.Platform)
	}

	// =========================================================================
	// STAGE 2: Static Analysis (PE32+, retools.AnalyzeBinary, ASAR List/Read/Unpack)
	// =========================================================================
	peRep, err := app.AnalyzePEBinary(exePkg.FilePath)
	if err != nil {
		t.Fatalf("AnalyzePEBinary: %v", err)
	}
	if !peRep.Is64Bit || (peRep.Arch != "x64" && peRep.Arch != "x86_64") {
		t.Fatalf("unexpected PE arch/bits: arch=%q is64=%v", peRep.Arch, peRep.Is64Bit)
	}
	if !peRep.Mitigations.ASLR || !peRep.Mitigations.DEPNX || !peRep.Mitigations.CFG || peRep.Mitigations.HardeningScore == 0 {
		t.Fatalf("expected ASLR/DEP/CFG mitigations on PE, got %+v", peRep.Mitigations)
	}
	if !slices.Contains(peRep.Packers, "Electron") {
		t.Fatalf("expected Electron packer marker, got %v", peRep.Packers)
	}
	var sawWinHTTP, sawBCrypt bool
	for _, imp := range peRep.Imports {
		lowDLL := strings.ToLower(imp.DLL)
		if lowDLL == "winhttp.dll" && slices.Contains(imp.Tags, "network") {
			sawWinHTTP = true
		}
		if lowDLL == "bcrypt.dll" && slices.Contains(imp.Tags, "crypto") {
			sawBCrypt = true
		}
	}
	if !sawWinHTTP || !sawBCrypt {
		t.Fatalf("expected WinHTTP (network) + BCrypt (crypto) imports, got %+v", peRep.Imports)
	}
	if !slices.Contains(peRep.APIPaths, "/api/v1/news/flash-7x24") || !slices.Contains(peRep.APIPaths, "/api/v1/market/quotes") {
		t.Fatalf("expected PE API paths recovered, got %v", peRep.APIPaths)
	}

	// Cross-check with retools.AnalyzeBinary (pure-Go PE fallback when r2Path="")
	rtAnalysis, err := retools.AnalyzeBinary(context.Background(), exePkg.FilePath, "")
	if err != nil {
		t.Fatalf("retools.AnalyzeBinary(PE): %v", err)
	}
	if rtAnalysis == nil || !strings.Contains(strings.ToLower(rtAnalysis.Format), "pe") {
		t.Fatalf("expected PE format from retools.AnalyzeBinary, got %+v", rtAnalysis)
	}
	if len(rtAnalysis.Imports) == 0 || len(rtAnalysis.Strings) == 0 {
		t.Fatalf("expected non-empty imports & strings from retools.AnalyzeBinary, got imports=%d strings=%d", len(rtAnalysis.Imports), len(rtAnalysis.Strings))
	}

	// ASAR inspection: List -> Read -> Unpack
	asarEntries, err := app.ListASARFiles(asarPkg.FilePath)
	if err != nil {
		t.Fatalf("ListASARFiles: %v", err)
	}
	if len(asarEntries) != 3 {
		t.Fatalf("expected 3 ASAR entries, got %d: %+v", len(asarEntries), asarEntries)
	}
	clientJS, err := app.ReadASAREntry(asarPkg.FilePath, "dist/api/market_client.js")
	if err != nil {
		t.Fatalf("ReadASAREntry(dist/api/market_client.js): %v", err)
	}
	for _, needle := range []string{"/api/v1/news/flash-7x24", "/api/v1/news/focus", "/api/v1/market/quotes", "X-Cap-Ts", "X-Cap-Sign", "createHmac"} {
		if !strings.Contains(clientJS, needle) {
			t.Fatalf("ASAR market_client.js missing %q", needle)
		}
	}
	unpackRes, err := app.UnpackASAR(asarPkg.FilePath)
	if err != nil {
		t.Fatalf("UnpackASAR: %v", err)
	}
	if unpackRes.FileCount != 3 || unpackRes.OutDir == "" {
		t.Fatalf("UnpackASAR unexpected result: %+v", unpackRes)
	}
	unpackedClient, err := os.ReadFile(filepath.Join(unpackRes.OutDir, "dist", "api", "market_client.js"))
	if err != nil || !strings.Contains(string(unpackedClient), finPulseHMACSecret) {
		t.Fatalf("expected unpacked market_client.js on disk with signing logic, err=%v", err)
	}

	// =========================================================================
	// STAGE 3: One-Shot Multimodal + Non-Android Desktop Static Context Injection
	// =========================================================================
	imgMap, err := app.ReadLocalImageBase64(pngPath)
	if err != nil {
		t.Fatalf("ReadLocalImageBase64: %v", err)
	}
	imgMIME, _ := imgMap["mime_type"].(string)
	imgB64, _ := imgMap["data_base64"].(string)
	imgName, _ := imgMap["name"].(string)
	if imgMIME != "image/png" || imgB64 == "" {
		t.Fatalf("unexpected ReadLocalImageBase64 output: %+v", imgMap)
	}

	rawAttach := []ai.ImageAttachment{{
		Name:       imgName,
		MimeType:   imgMIME,
		DataBase64: imgB64,
		Note:       "FinPulse 7x24 Flash News and Live Quotes Desktop Window",
	}}
	sanitized, err := ai.SanitizeImageAttachments(rawAttach)
	if err != nil || len(sanitized) != 1 || sanitized[0].SizeBytes <= 0 {
		t.Fatalf("SanitizeImageAttachments: sanitized=%+v err=%v", sanitized, err)
	}
	stripped := ai.StripImageBase64(sanitized)
	if len(stripped) != 1 || stripped[0].DataBase64 != "" || stripped[0].Name != imgName {
		t.Fatalf("StripImageBase64 failed to strip bytes while preserving metadata: %+v", stripped)
	}

	// Verify PackageID-only resolution for ASAR generates rich ASAR index context.
	asarSummary := formatOneShotTargetContext("desktop", asarPkg.ID, asarPkg.FilePath, asarPkg)
	if !strings.Contains(asarSummary, "dist/api/market_client.js") || !strings.Contains(asarSummary, asarPkg.ID) {
		t.Fatalf("expected ASAR target summary to contain market_client.js and package ID, got:\n%s", asarSummary)
	}

	// Launch a full StartOneShotReverse run against a local mock OpenAI-compatible LLM
	// with PackageID-only binding (TargetPath omitted so pkgVaultMgr resolves it automatically!)
	// and inspect Turn-1 payload AND live static-analyst `asar_read` tool execution!
	var (
		llmMu          sync.Mutex
		sawPEContext   bool
		sawImageDataUI bool
		staticTurn     int
	)
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		bodyStr := string(rawBody)

		llmMu.Lock()
		if strings.Contains(bodyStr, "Static PE32/PE32+ Inspection") &&
			strings.Contains(bodyStr, "WINHTTP.dll") &&
			strings.Contains(bodyStr, "bcrypt.dll") &&
			strings.Contains(bodyStr, "Electron") &&
			strings.Contains(bodyStr, exePkg.ID) {
			sawPEContext = true
		}
		if strings.Contains(bodyStr, "data:image/png;base64,") {
			sawImageDataUI = true
		}
		llmMu.Unlock()

		var reqObj struct {
			Messages []struct {
				Role    string          `json:"role"`
				Content json.RawMessage `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(rawBody, &reqObj)
		sysPrompt := ""
		for _, m := range reqObj.Messages {
			if m.Role == "system" {
				var s string
				if json.Unmarshal(m.Content, &s) == nil {
					sysPrompt = s
				}
				break
			}
		}
		role := detectSwarmRoleForGUITest(sysPrompt)

		writeJSON := func(payload map[string]any) {
			raw, _ := json.Marshal(payload)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "chatcmpl-win-e2e",
				"choices": []map[string]any{
					{"index": 0, "message": map[string]any{"role": "assistant", "content": string(raw)}, "finish_reason": "stop"},
				},
				"usage": map[string]any{"prompt_tokens": 80, "completion_tokens": 30, "total_tokens": 110},
			})
		}

		if role == "synthesis" {
			writeJSON(map[string]any{
				"executive_summary": "Recovered FinPulse Windows Electron HMAC-SHA256 signing logic for flash-7x24, focus, and quotes.",
				"phase_progress":    map[string]string{"static": "confirmed", "algo": "confirmed", "deploy": "confirmed"},
				"recovered_algo":    "HMAC-SHA256(X-Cap-Ts + canonical query)",
				"deployment_ready":  true,
				"overall_verdict":   "confirmed",
			})
			return
		}
		if role == ai.SwarmRoleStatic {
			llmMu.Lock()
			turn := staticTurn
			staticTurn++
			llmMu.Unlock()
			if turn == 0 {
				// Turn 1: static-analyst invokes CAP's real `asar_read` expert tool on the vaulted app.asar!
				writeJSON(map[string]any{
					"thought": "PE32+ summary confirmed Electron; inspect dist/api/market_client.js inside vaulted app.asar.",
					"plan":    "Read market_client.js via asar_read",
					"action":  "tool",
					"tool":    "asar_read",
					"args": map[string]any{
						"action":     "read",
						"target":     asarPkg.ID,
						"entry_path": "dist/api/market_client.js",
					},
				})
				return
			}
		}
		writeJSON(map[string]any{
			"thought":      "Analyzed PE32+ & ASAR desktop artifacts.",
			"plan":         "Finish lane",
			"action":       "finish",
			"summary":      "Confirmed FinPulse X-Cap-Sign HMAC-SHA256.",
			"key_findings": []string{"dist/api/market_client.js HMAC-SHA256", "WINHTTP.dll + bcrypt.dll"},
			"verdict":      "confirmed",
			"confidence":   0.96,
		})
	}))
	defer mockLLM.Close()

	if _, err := app.UpsertAIProfile(ai.ProviderConfig{
		ID:       "p-win-e2e",
		Name:     "WinE2EMock",
		Provider: ai.ProviderOpenAICompat,
		BaseURL:  mockLLM.URL,
		APIKey:   "test-key",
		Model:    "mock-vision-model",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertAIProfile: %v", err)
	}
	if err := app.SetActiveAIProfile("p-win-e2e"); err != nil {
		t.Fatalf("SetActiveAIProfile: %v", err)
	}

	startedSess, err := app.StartOneShotReverse(ai.OneShotReverseRequest{
		Goal:           "Reverse engineer FinPulse Windows desktop client 7x24 flash news, focus, and quotes signing",
		TargetPlatform: pkgvault.PlatformDesktop,
		PackageID:      exePkg.ID,
		ContextImages:  rawAttach,
		IntelPolicy: &ai.SwarmIntelPolicy{
			Enabled:        false,
			AutoScoutFirst: false,
		},
	})
	if err != nil {
		t.Fatalf("StartOneShotReverse: %v", err)
	}
	if !app.waitAISwarm(startedSess.CaseID, 15*time.Second) {
		t.Fatalf("timed out waiting for Windows One-Shot swarm session %q", startedSess.CaseID)
	}
	doneSess, err := app.GetAISwarmSession(startedSess.CaseID)
	if err != nil {
		t.Fatalf("GetAISwarmSession: %v", err)
	}
	if doneSess.Status != ai.SwarmStatusCompleted {
		t.Fatalf("One-Shot swarm status = %q, want completed (last_error=%q)", doneSess.Status, doneSess.LastError)
	}
	if len(doneSess.Lanes) == 0 || len(doneSess.Lanes[0].Steps) == 0 ||
		doneSess.Lanes[0].Steps[0].Tool != "asar_read" ||
		doneSess.Lanes[0].Steps[0].Error != "" ||
		!strings.Contains(doneSess.Lanes[0].Steps[0].Output, "/api/v1/news/flash-7x24") {
		t.Fatalf("expected static-analyst step 0 to execute asar_read and recover endpoints, got %+v", doneSess.Lanes)
	}

	llmMu.Lock()
	gotPE := sawPEContext
	gotImg := sawImageDataUI
	llmMu.Unlock()
	if !gotPE {
		t.Fatalf("expected Turn-1 LLM prompt to include auto-inspected PE32+ static context summary")
	}
	if !gotImg {
		t.Fatalf("expected Turn-1 LLM payload to include multimodal data:image/png;base64 attachment")
	}
	for _, ci := range doneSess.ContextImages {
		if ci.DataBase64 != "" {
			t.Fatalf("persisted SwarmSession leaked raw base64 in ContextImages: %+v", ci)
		}
	}

	// =========================================================================
	// STAGE 4: API Restoration -> Parity Evaluation -> Live Gateway /gw/<slug>
	// =========================================================================
	type endpointSpec struct {
		flowID        string
		slug          string
		path          string
		rawQuery      string
		dynamicParams []string
		baselineBody  string
		liveQuery     string
		wantSubstr    string
	}
	endpoints := []endpointSpec{
		{
			flowID:        "f-finpulse-flash",
			slug:          "flash-7x24",
			path:          "/api/v1/news/flash-7x24",
			rawQuery:      "limit=10",
			dynamicParams: []string{"limit"},
			baselineBody:  `{"code":0,"msg":"ok","data":[{"id":"fx-101","title":"Central bank maintains policy rate","ts":1734000001}]}`,
			liveQuery:     "limit=5",
			wantSubstr:    "Central bank maintains policy rate",
		},
		{
			flowID:        "f-finpulse-focus",
			slug:          "focus",
			path:          "/api/v1/news/focus",
			rawQuery:      "channel=macro",
			dynamicParams: []string{"channel"},
			baselineBody:  `{"code":0,"msg":"ok","data":[{"id":"fc-201","channel":"macro","headline":"Q4 Global Liquidity & Rates Outlook"}]}`,
			liveQuery:     "channel=macro",
			wantSubstr:    "Q4 Global Liquidity",
		},
		{
			flowID:        "f-finpulse-quotes",
			slug:          "quotes",
			path:          "/api/v1/market/quotes",
			rawQuery:      "symbols=NVDA,AAPL",
			dynamicParams: []string{"symbols"},
			baselineBody:  `{"code":0,"msg":"ok","data":[{"symbol":"NVDA","price":142.85,"chg_pct":2.31}]}`,
			liveQuery:     "symbols=NVDA,AAPL",
			wantSubstr:    "NVDA",
		},
	}

	parsedSrvURL, err := url.Parse(finPulseSrv.URL)
	if err != nil {
		t.Fatalf("parse finPulseSrv.URL: %v", err)
	}
	baselineFlows := make(map[string]*types.Flow, len(endpoints))
	for _, ep := range endpoints {
		fl := &types.Flow{
			ID:          ep.flowID,
			Method:      http.MethodGet,
			URL:         finPulseSrv.URL + ep.path + "?" + ep.rawQuery,
			Host:        parsedSrvURL.Host,
			Path:        ep.path,
			Status:      http.StatusOK,
			ReqHeaders:  map[string]string{"Accept": "application/json", "X-Cap-Ts": "1734000000", "X-Cap-Sign": "captured-stale-sig"},
			RespHeaders: map[string]string{"Content-Type": "application/json"},
			RespBody:    []byte(ep.baselineBody),
			Timestamp:   time.Now().UTC(),
		}
		if err := st.SaveFlow(fl); err != nil {
			t.Fatalf("SaveFlow(%s): %v", ep.flowID, err)
		}
		baselineFlows[ep.slug] = fl
	}

	// Configure gateway to bind an ephemeral local port with CapturePayloads enabled and auth off for local E2E verification.
	gwMgr, err := app.ensureGatewayManager()
	if err != nil {
		t.Fatalf("ensureGatewayManager: %v", err)
	}
	gwCfg := gwMgr.GetConfig()
	gwCfg.ListenAddr = "127.0.0.1:0"
	gwCfg.RequireAuth = false
	gwCfg.CapturePayloads = true
	if err := gwMgr.UpdateConfig(gwCfg); err != nil {
		t.Fatalf("UpdateConfig(gateway): %v", err)
	}

	// 4a. Negative Parity Check: unsigned direct call MUST yield BusinessOK == false (code: 40101)
	// and must NOT falsely mark the route verified!
	unsignedPub, err := app.PublishRestoredFlowToGateway(RestoredGatewayPublishRequest{
		FlowID:              "f-finpulse-flash",
		Slug:                "flash-7x24-unsigned",
		DynamicParams:       []string{"limit"},
		RestorationMode:     gateway.RestorationModeDirectNoSig,
		VerifyBeforePublish: true,
		AutoStartGateway:    false,
	})
	if err != nil {
		t.Fatalf("PublishRestoredFlowToGateway(unsigned): %v", err)
	}
	if unsignedPub.ParityDiff == nil {
		t.Fatal("expected non-nil ParityDiff on unsigned verification")
	}
	if unsignedPub.ParityDiff.BusinessOK {
		t.Fatalf("expected BusinessOK=false for unsigned HTTP 200 code=40101 error, got %+v", unsignedPub.ParityDiff)
	}
	if unsignedPub.ParityDiff.BusinessCode != "40101" || !strings.Contains(strings.ToLower(unsignedPub.ParityDiff.BusinessMsg), "invalid signature") {
		t.Fatalf("unexpected unsigned parity business error: %+v", unsignedPub.ParityDiff)
	}
	if unsignedPub.Route.VerifiedStatus != 0 || unsignedPub.Route.VerifiedAt != "" {
		t.Fatalf("unsigned route must NOT be marked verified on code 40101, got %+v", unsignedPub.Route)
	}

	// 4b. Restored HMAC-SHA256 Signer microservice (implementing exact logic recovered from dist/api/market_client.js)
	restoredSignerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in gateway.SignerInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ts := strconv.FormatInt(in.Timestamp, 10)
		if ts == "" || ts == "0" {
			ts = strconv.FormatInt(time.Now().Unix(), 10)
		}
		sig := computeFinPulseSignature(in.Method, in.Path, in.Query, ts)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"headers": map[string]string{
				"X-Cap-Ts":   ts,
				"X-Cap-Sign": sig,
			},
		})
	}))
	defer restoredSignerSrv.Close()

	// Publish all 3 signed routes via PublishRestoredFlowToGateway (auto-starting embedded Gateway).
	for _, ep := range endpoints {
		pubRes, err := app.PublishRestoredFlowToGateway(RestoredGatewayPublishRequest{
			FlowID:              ep.flowID,
			Slug:                ep.slug,
			Name:                "FinPulse " + ep.slug,
			DynamicParams:       ep.dynamicParams,
			RestorationMode:     "promote_local_script",
			ScriptEngine:        "http",
			EndpointURL:         restoredSignerSrv.URL + "/sign",
			VerifyBeforePublish: true,
			AutoStartGateway:    true,
		})
		if err != nil {
			t.Fatalf("PublishRestoredFlowToGateway(%s): %v", ep.slug, err)
		}
		if pubRes.ParityDiff == nil || !pubRes.ParityDiff.BusinessOK || !pubRes.ParityDiff.StatusMatch {
			t.Fatalf("route %s parity failed: diff=%+v verify=%+v", ep.slug, pubRes.ParityDiff, pubRes.VerifyResult)
		}
		if pubRes.Route.VerifiedStatus != http.StatusOK || pubRes.Route.VerifiedAt == "" {
			t.Fatalf("route %s was not marked verified after passing parity: %+v", ep.slug, pubRes.Route)
		}
	}

	if !gwMgr.IsRunning() {
		t.Fatal("expected embedded CAP Gateway to be running after AutoStartGateway publish")
	}
	gwBase := "http://" + gwMgr.ListenAddr()

	// 4c. Live HTTP invocations against running CAP Gateway /gw/<slug> for all 3 endpoints!
	httpClient := &http.Client{Timeout: 5 * time.Second}
	for _, ep := range endpoints {
		liveURL := fmt.Sprintf("%s/gw/%s?%s", gwBase, ep.slug, ep.liveQuery)
		resp, err := httpClient.Get(liveURL)
		if err != nil {
			t.Fatalf("live Gateway GET %s: %v", liveURL, err)
		}
		bodyBytes, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			t.Fatalf("read Gateway body %s: %v", ep.slug, readErr)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("live Gateway %s status = %d, want 200 (body=%s)", ep.slug, resp.StatusCode, string(bodyBytes))
		}
		bodyStr := string(bodyBytes)
		if !strings.Contains(bodyStr, ep.wantSubstr) {
			t.Fatalf("live Gateway %s body missing %q: %s", ep.slug, ep.wantSubstr, bodyStr)
		}

		// Evaluate live Gateway response through CAP's parity evaluator.
		parity := computeGatewayParityDiff(baselineFlows[ep.slug], &gateway.TestInvokeResult{
			OK:     true,
			Status: resp.StatusCode,
			Body:   bodyStr,
		})
		if !parity.BusinessOK || !parity.StatusMatch {
			t.Fatalf("live Gateway %s parity failed: %+v", ep.slug, parity)
		}
	}

	// 4d. Verify captured InvocationRecord.RespBody in Gateway logs for all 3 slugs!
	logs := app.ListGatewayLogs(50)
	if len(logs) == 0 {
		t.Fatal("expected captured Gateway InvocationRecord logs")
	}
	foundLiveResp := make(map[string]bool)
	for _, rec := range logs {
		if rec.StatusCode == http.StatusOK && rec.OK && rec.RespBody != "" {
			for _, ep := range endpoints {
				if rec.RouteSlug == ep.slug && strings.Contains(rec.RespBody, ep.wantSubstr) {
					foundLiveResp[ep.slug] = true
				}
			}
		}
	}
	for _, ep := range endpoints {
		if !foundLiveResp[ep.slug] {
			t.Errorf("missing captured InvocationRecord.RespBody for slug %q in gateway logs", ep.slug)
		}
	}
}

func TestOneShotNonAndroidTargetContextInspection(t *testing.T) {
	tmp := t.TempDir()

	// 1. macOS .app bundle with embedded Electron app.asar
	appPath, _ := buildSyntheticTestMacApp(t, tmp)
	macCtx := formatOneShotTargetContext("desktop", "pkg-mac-1", appPath, nil)
	if !strings.Contains(macCtx, "Static macOS Bundle / Mach-O Inspection") || !strings.Contains(macCtx, "Electron App Detected") {
		t.Fatalf("unexpected macOS One-Shot target context:\n%s", macCtx)
	}

	// 2. MiniApp .wxapkg archive
	wxPath := buildSyntheticWxapkg(t, map[string][]byte{
		"/app-config.json": []byte(`{"pages":["pages/index/index"]}`),
		"/app-service.js":  []byte(`function signRequest(p){ return p; }`),
	})
	wxCtx := formatOneShotTargetContext("miniapp", "pkg-wx-1", wxPath, nil)
	if !strings.Contains(wxCtx, "MiniApp .wxapkg Archive Index") || !strings.Contains(wxCtx, "app-service.js") {
		t.Fatalf("unexpected wxapkg One-Shot target context:\n%s", wxCtx)
	}

	// 3. Standalone .asar archive
	asarPath := filepath.Join(tmp, "standalone.asar")
	asarRaw := buildSyntheticTestASAR(t, map[string][]byte{
		"dist/api/auth.js": []byte(`exports.sign = () => 'ok';`),
	})
	if err := os.WriteFile(asarPath, asarRaw, 0o600); err != nil {
		t.Fatalf("write standalone.asar: %v", err)
	}
	asarCtx := formatOneShotTargetContext("desktop", "pkg-asar-1", asarPath, nil)
	if !strings.Contains(asarCtx, "Electron ASAR Archive Index") || !strings.Contains(asarCtx, "dist/api/auth.js") {
		t.Fatalf("unexpected asar One-Shot target context:\n%s", asarCtx)
	}

	// 4. Desktop Electron PE executable with sibling resources/app.asar auto-discovery
	winInstallDir := filepath.Join(tmp, "FinPulseInstall")
	if err := os.MkdirAll(filepath.Join(winInstallDir, "resources"), 0o755); err != nil {
		t.Fatalf("mkdir resources: %v", err)
	}
	exePath := filepath.Join(winInstallDir, "FinPulse.exe")
	if err := os.WriteFile(exePath, buildFinPulseSyntheticPE64(t, "http://127.0.0.1:9999"), 0o600); err != nil {
		t.Fatalf("write FinPulse.exe: %v", err)
	}
	if err := os.WriteFile(filepath.Join(winInstallDir, "resources", "app.asar"), asarRaw, 0o600); err != nil {
		t.Fatalf("write sibling resources/app.asar: %v", err)
	}
	peCtx := formatOneShotTargetContext("desktop", "pkg-exe-1", exePath, nil)
	if !strings.Contains(peCtx, "Static PE32/PE32+ Inspection") || !strings.Contains(peCtx, "WINHTTP.dll") || !strings.Contains(peCtx, "bcrypt.dll") {
		t.Fatalf("unexpected PE One-Shot target context:\n%s", peCtx)
	}
	if !strings.Contains(peCtx, "Sibling Electron ASAR") || !strings.Contains(peCtx, "dist/api/auth.js") {
		t.Fatalf("expected sibling resources/app.asar auto-discovery in PE target context:\n%s", peCtx)
	}

	// 5. Verify desktop.AnalyzePE returns consistent report on same PE fixture
	if rep, err := desktop.AnalyzePE(exePath); err != nil || !rep.Is64Bit {
		t.Fatalf("desktop.AnalyzePE: rep=%+v err=%v", rep, err)
	}
}
