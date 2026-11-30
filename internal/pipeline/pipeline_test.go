package pipeline

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/overkazaf/cap/internal/gateway"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/retools"
	"github.com/overkazaf/cap/internal/types"
)

func buildTestCertDER(t *testing.T, cn string) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return der
}

type synthSym struct {
	name string
	addr uint64
	size uint64
}

func buildTestELF64SO(t *testing.T, syms []synthSym, rodataPayload []byte) []byte {
	t.Helper()

	shstrtab := []byte{0}
	addShStr := func(s string) uint32 {
		off := uint32(len(shstrtab))
		shstrtab = append(shstrtab, s...)
		shstrtab = append(shstrtab, 0)
		return off
	}
	offShstr := addShStr(".shstrtab")
	offDynstr := addShStr(".dynstr")
	offDynsym := addShStr(".dynsym")
	offText := addShStr(".text")
	offRodata := addShStr(".rodata")

	dynstr := []byte{0}
	var dynsym bytes.Buffer
	writeSym := func(nameOff uint32, info byte, shndx uint16, val, size uint64) {
		var s elf.Sym64
		s.Name = nameOff
		s.Info = info
		s.Shndx = shndx
		s.Value = val
		s.Size = size
		_ = binary.Write(&dynsym, binary.LittleEndian, s)
	}
	writeSym(0, 0, 0, 0, 0)
	for _, sym := range syms {
		nameOff := uint32(len(dynstr))
		dynstr = append(dynstr, sym.name...)
		dynstr = append(dynstr, 0)
		writeSym(nameOff, elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC), 4, sym.addr, sym.size)
	}

	textData := make([]byte, 0x100)
	for i := 0; i < len(textData); i += 4 {
		binary.LittleEndian.PutUint32(textData[i:], 0xd65f03c0) // ARM64 RET
	}
	if len(rodataPayload) == 0 {
		rodataPayload = []byte("TracerPid\x00/proc/self/status\x00frida-server\x00")
	}

	var out bytes.Buffer
	out.Write(make([]byte, 64))
	appendSec := func(data []byte) (uint64, uint64) {
		for out.Len()%8 != 0 {
			out.WriteByte(0)
		}
		off := uint64(out.Len())
		out.Write(data)
		return off, uint64(len(data))
	}

	shstrOff, shstrSize := appendSec(shstrtab)
	dynstrOff, dynstrSize := appendSec(dynstr)
	dynsymOff, dynsymSize := appendSec(dynsym.Bytes())
	textOff, textSize := appendSec(textData)
	roOff, roSize := appendSec(rodataPayload)

	for out.Len()%8 != 0 {
		out.WriteByte(0)
	}
	shOff := uint64(out.Len())

	headers := []elf.Section64{
		{},
		{Name: offShstr, Type: uint32(elf.SHT_STRTAB), Off: shstrOff, Size: shstrSize, Addralign: 1},
		{Name: offDynstr, Type: uint32(elf.SHT_STRTAB), Flags: uint64(elf.SHF_ALLOC), Off: dynstrOff, Size: dynstrSize, Addralign: 1},
		{Name: offDynsym, Type: uint32(elf.SHT_DYNSYM), Flags: uint64(elf.SHF_ALLOC), Off: dynsymOff, Size: dynsymSize, Link: 2, Info: 1, Addralign: 8, Entsize: 24},
		{Name: offText, Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC | elf.SHF_EXECINSTR), Addr: 0x1000, Off: textOff, Size: textSize, Addralign: 4},
		{Name: offRodata, Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC), Addr: 0x2000, Off: roOff, Size: roSize, Addralign: 1},
	}
	for _, h := range headers {
		_ = binary.Write(&out, binary.LittleEndian, h)
	}

	raw := out.Bytes()
	var ehdr elf.Header64
	copy(ehdr.Ident[:4], []byte{0x7f, 'E', 'L', 'F'})
	ehdr.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	ehdr.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	ehdr.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	ehdr.Type = uint16(elf.ET_DYN)
	ehdr.Machine = uint16(elf.EM_AARCH64)
	ehdr.Version = uint32(elf.EV_CURRENT)
	ehdr.Shoff = shOff
	ehdr.Ehsize = 64
	ehdr.Shentsize = 64
	ehdr.Shnum = uint16(len(headers))
	ehdr.Shstrndx = 1

	var hbuf bytes.Buffer
	_ = binary.Write(&hbuf, binary.LittleEndian, ehdr)
	copy(raw[:64], hbuf.Bytes())
	return raw
}

func buildSyntheticDEX(classDesc, methodName string) []byte {
	strs := []string{classDesc, "Ljava/lang/String;", methodName, "LL"}
	var strData bytes.Buffer
	strOffs := make([]uint32, len(strs))

	const (
		strIDsOff    = 112
		typeIDsOff   = 128
		protoIDsOff  = 136
		methIDsOff   = 148
		classDefsOff = 156
		typeListOff  = 188
		classDataOff = 196
		strDataBase  = 224
	)

	for i, s := range strs {
		strOffs[i] = uint32(strDataBase + strData.Len())
		strData.WriteByte(byte(len(s)))
		strData.WriteString(s)
		strData.WriteByte(0)
	}

	buf := make([]byte, strDataBase+strData.Len())
	le := binary.LittleEndian

	copy(buf[0:8], []byte{'d', 'e', 'x', '\n', '0', '3', '5', 0})
	le.PutUint32(buf[32:36], uint32(len(buf)))
	le.PutUint32(buf[36:40], 112)
	le.PutUint32(buf[40:44], 0x12345678)
	le.PutUint32(buf[56:60], uint32(len(strs)))
	le.PutUint32(buf[60:64], strIDsOff)
	le.PutUint32(buf[64:68], 2)
	le.PutUint32(buf[68:72], typeIDsOff)
	le.PutUint32(buf[72:76], 1)
	le.PutUint32(buf[76:80], protoIDsOff)
	le.PutUint32(buf[88:92], 1)
	le.PutUint32(buf[92:96], methIDsOff)
	le.PutUint32(buf[96:100], 1)
	le.PutUint32(buf[100:104], classDefsOff)

	for i, off := range strOffs {
		le.PutUint32(buf[strIDsOff+i*4:strIDsOff+i*4+4], off)
	}
	le.PutUint32(buf[typeIDsOff:typeIDsOff+4], 0)
	le.PutUint32(buf[typeIDsOff+4:typeIDsOff+8], 1)
	le.PutUint32(buf[protoIDsOff:protoIDsOff+4], 3)
	le.PutUint32(buf[protoIDsOff+4:protoIDsOff+8], 1)
	le.PutUint32(buf[protoIDsOff+8:protoIDsOff+12], typeListOff)
	le.PutUint16(buf[methIDsOff:methIDsOff+2], 0)
	le.PutUint16(buf[methIDsOff+2:methIDsOff+4], 0)
	le.PutUint32(buf[methIDsOff+4:methIDsOff+8], 2)
	le.PutUint32(buf[classDefsOff:classDefsOff+4], 0)
	le.PutUint32(buf[classDefsOff+24:classDefsOff+28], classDataOff)
	le.PutUint32(buf[typeListOff:typeListOff+4], 1)
	le.PutUint16(buf[typeListOff+4:typeListOff+6], 1)

	cd := []byte{0, 0, 1, 0, 0, 0x89, 0x02, 0} // public static native
	copy(buf[classDataOff:], cd)
	copy(buf[strDataBase:], strData.Bytes())
	return buf
}

func buildSyntheticAPK(t *testing.T, dir string) string {
	t.Helper()
	apkPath := filepath.Join(dir, "sample-app.apk")

	certDER := buildTestCertDER(t, "cap-test-ca.example.local")
	nscXML := []byte(`<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <domain-config>
    <domain includeSubdomains="true">api.example.local</domain>
    <pin-set>
      <pin digest="SHA-256">47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=</pin>
    </pin-set>
  </domain-config>
</network-security-config>`)
	manifest := []byte(`<?xml version="1.0" encoding="utf-8"?><manifest package="com.example.demo"></manifest>`)
	dexBytes := buildSyntheticDEX("Lcom/example/demo/SignBridge;", "signPayload")
	elfBytes := buildTestELF64SO(t, []synthSym{
		{name: "JNI_OnLoad", addr: 0x1000, size: 0x40},
		{name: "Java_com_example_demo_SignBridge_signPayload", addr: 0x1040, size: 0x80},
		{name: "ptrace", addr: 0x10c0, size: 0x20},
	}, []byte("TracerPid\x00/proc/self/status\x00frida-server\x00re.frida.server\x00"))

	entries := map[string][]byte{
		"AndroidManifest.xml":                 manifest,
		"classes.dex":                         dexBytes,
		"res/raw/pinned_ca.der":               certDER,
		"res/xml/network_security_config.xml": nscXML,
		"lib/arm64-v8a/libsigner.so":          elfBytes,
	}

	f, err := os.Create(apkPath)
	if err != nil {
		t.Fatalf("create synthetic apk: %v", err)
	}
	zw := zip.NewWriter(f)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close apk file: %v", err)
	}
	return apkPath
}

func newTestPipelineManager(t *testing.T, flows map[string]*types.Flow) (*Manager, *notes.Manager, *gateway.Manager) {
	t.Helper()
	tmp := t.TempDir()

	notesMgr, err := notes.NewManager(filepath.Join(tmp, "notes"))
	if err != nil {
		t.Fatalf("init notes manager: %v", err)
	}
	gwMgr, err := gateway.NewManager(tmp)
	if err != nil {
		t.Fatalf("init gateway manager: %v", err)
	}
	rtMgr, err := retools.NewManager(tmp)
	if err != nil {
		t.Fatalf("init retools manager: %v", err)
	}
	// Force pure-Go fallback in tests so they stay fast and hermetic even if r2 is installed.
	rtMgr.SetToolchainConfig(retools.ToolchainConfig{R2Path: filepath.Join(tmp, "nonexistent-r2")})

	var lookup func(string) (*types.Flow, error)
	if flows != nil {
		lookup = func(id string) (*types.Flow, error) {
			f, ok := flows[id]
			if !ok {
				return nil, os.ErrNotExist
			}
			return f, nil
		}
	}

	mgr, err := NewManager(Options{
		BaseDir:    filepath.Join(tmp, "pipeline"),
		Notes:      notesMgr,
		Gateway:    gwMgr,
		RETools:    rtMgr,
		FlowLookup: lookup,
	})
	if err != nil {
		t.Fatalf("init pipeline manager: %v", err)
	}
	return mgr, notesMgr, gwMgr
}

func TestRunAPKIntakeFullPipelineAndSnapshotModes(t *testing.T) {
	mgr, notesMgr, _ := newTestPipelineManager(t, nil)
	apkPath := buildSyntheticAPK(t, t.TempDir())

	// Reject directory or empty path.
	if _, err := mgr.RunAPKIntake(context.Background(), PipelineRunRequest{APKPath: ""}, nil); err == nil {
		t.Fatalf("expected error for empty apk_path")
	}
	if _, err := mgr.RunAPKIntake(context.Background(), PipelineRunRequest{APKPath: t.TempDir()}, nil); err == nil {
		t.Fatalf("expected error for directory apk_path")
	}

	var events []StageProgressEvent
	res, err := mgr.RunAPKIntake(context.Background(), PipelineRunRequest{
		CaseName:  "Demo Signing App",
		APKPath:   apkPath,
		EntryMode: EntryModeAPKOnly,
	}, func(ev StageProgressEvent) {
		events = append(events, ev)
	})
	if err != nil {
		t.Fatalf("RunAPKIntake failed: %v", err)
	}
	if res.CaseID == "" || res.RunID == "" {
		t.Fatalf("expected non-empty CaseID and RunID, got %+v", res)
	}
	if res.APKInfo == nil || res.APKInfo.PackageName != "com.example.demo" {
		t.Fatalf("unexpected APKInfo: %+v", res.APKInfo)
	}
	if res.ExtractedSOPath == "" {
		t.Fatalf("expected ExtractedSOPath to be populated")
	}
	soStat, err := os.Stat(res.ExtractedSOPath)
	if err != nil || soStat.Size() == 0 {
		t.Fatalf("extracted .so missing or empty: %v", err)
	}
	if soStat.Mode().Perm() != 0o600 {
		t.Fatalf("extracted .so permissions = %o, want 0600", soStat.Mode().Perm())
	}

	// Verify live progress events hit all 6 steps and reached 100%.
	seenSteps := make(map[string]string)
	for _, ev := range events {
		seenSteps[ev.Step] = ev.Status
	}
	for _, wantStep := range []string{StepInspectAPK, StepTLSScan, StepDeobfScan, StepJADXJNI, StepR2Analyze, StepRecordCase} {
		if seenSteps[wantStep] != ProgressDone {
			t.Errorf("step %s final status = %q, want %q", wantStep, seenSteps[wantStep], ProgressDone)
		}
	}
	if len(events) == 0 || events[len(events)-1].Percent != 100 {
		t.Fatalf("expected last progress event at 100%%, got %+v", events)
	}

	// Verify summaries.
	if res.TLSSummary == nil || res.TLSSummary.CertCount < 1 || !res.TLSSummary.HasPinning || res.TLSSummary.PinCount < 1 {
		t.Fatalf("unexpected TLSSummary: %+v", res.TLSSummary)
	}
	if res.DeobfSummary == nil || res.DeobfSummary.SOCount < 1 || res.DeobfSummary.AntiDebugCount < 1 {
		t.Fatalf("unexpected DeobfSummary: %+v", res.DeobfSummary)
	}
	if res.JADXJNISummary == nil || res.JADXJNISummary.TotalNativeMethods < 1 || res.JADXJNISummary.StaticCount < 1 {
		t.Fatalf("unexpected JADXJNISummary: %+v", res.JADXJNISummary)
	}
	if res.R2Summary == nil || res.R2Summary.ExportCount < 2 {
		t.Fatalf("unexpected R2Summary: %+v", res.R2Summary)
	}
	if res.ArtifactsAdded == 0 || res.NotesAdded != 1 {
		t.Fatalf("expected artifacts and summary note added, got arts=%d notes=%d", res.ArtifactsAdded, res.NotesAdded)
	}
	if len(res.Recommendations) == 0 {
		t.Fatalf("expected smart recommendations")
	}

	// Re-running intake on the same case must deduplicate artifacts and preserve existing notes.
	res2, err := mgr.RunAPKIntake(context.Background(), PipelineRunRequest{
		CaseID:  res.CaseID,
		APKPath: apkPath,
	}, nil)
	if err != nil {
		t.Fatalf("second RunAPKIntake failed: %v", err)
	}
	if res2.ArtifactsAdded != 0 {
		t.Fatalf("expected 0 duplicate artifacts on re-run, got %d", res2.ArtifactsAdded)
	}
	c, err := notesMgr.GetCase(res.CaseID)
	if err != nil {
		t.Fatalf("GetCase failed: %v", err)
	}
	if c.TargetSO != res.ExtractedSOPath {
		t.Fatalf("case TargetSO = %q, want %q", c.TargetSO, res.ExtractedSOPath)
	}
	if len(c.Notes) != 2 {
		t.Fatalf("expected 2 notes preserved across re-runs, got %d", len(c.Notes))
	}

	// Verify state.json atomic permissions (0600).
	stInfo, err := os.Stat(filepath.Join(mgr.BaseDir(), stateFileName))
	if err != nil {
		t.Fatalf("stat state.json: %v", err)
	}
	if stInfo.Mode().Perm() != 0o600 {
		t.Fatalf("state.json mode = %o, want 0600", stInfo.Mode().Perm())
	}

	// Verify snapshot stage states in apk-only mode vs live-device mode.
	snapAPK, err := mgr.GetSnapshot(res.CaseID)
	if err != nil {
		t.Fatalf("GetSnapshot failed: %v", err)
	}
	if snapAPK.EntryMode != EntryModeAPKOnly {
		t.Fatalf("EntryMode = %q, want %q", snapAPK.EntryMode, EntryModeAPKOnly)
	}
	if len(snapAPK.Stages) != 5 {
		t.Fatalf("expected 5 pipeline stages, got %d", len(snapAPK.Stages))
	}
	if snapAPK.Stages[0].Status != StageStatusDone {
		t.Errorf("stage 1 status = %q, want done", snapAPK.Stages[0].Status)
	}
	if snapAPK.Stages[1].Status != StageStatusSkipped {
		t.Errorf("stage 2 status in apk-only mode = %q, want skipped", snapAPK.Stages[1].Status)
	}
	if snapAPK.Stages[2].Status != StageStatusDone {
		t.Errorf("stage 3 status in apk-only mode = %q, want done", snapAPK.Stages[2].Status)
	}
	if snapAPK.Stages[3].Status != StageStatusReady {
		t.Errorf("stage 4 status = %q, want ready", snapAPK.Stages[3].Status)
	}

	// Switch to live-device mode: stage-2-traffic should become ready instead of skipped.
	snapLive, err := mgr.SetEntryMode(res.CaseID, EntryModeLiveDevice)
	if err != nil {
		t.Fatalf("SetEntryMode failed: %v", err)
	}
	if snapLive.EntryMode != EntryModeLiveDevice {
		t.Fatalf("EntryMode = %q, want %q", snapLive.EntryMode, EntryModeLiveDevice)
	}
	if snapLive.Stages[1].Status != StageStatusReady {
		t.Errorf("stage 2 status in live-device mode = %q, want ready", snapLive.Stages[1].Status)
	}

	// JSON snake_case contract smoke check.
	rawJSON, err := json.Marshal(snapLive)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	jsonStr := string(rawJSON)
	for _, wantKey := range []string{`"case_id"`, `"entry_mode"`, `"last_intake"`, `"tls_summary"`, `"deobf_summary"`, `"jadx_jni_summary"`, `"r2_summary"`, `"top_bindings"`, `"action_stage"`} {
		if !strings.Contains(jsonStr, wantKey) {
			t.Errorf("snapshot JSON missing key %s", wantKey)
		}
	}
}

func TestVerifyParityExactCaseInsensitiveMismatchAndSigner(t *testing.T) {
	mgr, notesMgr, gwMgr := newTestPipelineManager(t, nil)
	c, err := notesMgr.UpsertCase(notes.UpsertCaseRequest{Name: "Parity Case"})
	if err != nil {
		t.Fatalf("create case: %v", err)
	}

	// 1. Exact match -> records finding note & completes emulate step.
	exact, err := mgr.VerifyParity(context.Background(), ParityVerifyRequest{
		CaseID:         c.ID,
		ExpectedField:  "X-Cap-Sig",
		ExpectedValue:  "deadbeef01234567",
		CandidateValue: "deadbeef01234567",
	})
	if err != nil {
		t.Fatalf("VerifyParity exact failed: %v", err)
	}
	if !exact.Matched || exact.MatchMode != MatchModeExact {
		t.Fatalf("expected exact match, got %+v", exact)
	}

	updatedCase, err := notesMgr.GetCase(c.ID)
	if err != nil {
		t.Fatalf("GetCase: %v", err)
	}
	if len(updatedCase.Notes) != 1 || updatedCase.Notes[0].Category != notes.NoteCategoryFinding {
		t.Fatalf("expected 1 verified finding note, got %+v", updatedCase.Notes)
	}

	// 2. Case-insensitive match.
	ci, err := mgr.VerifyParity(context.Background(), ParityVerifyRequest{
		CaseID:          c.ID,
		ExpectedField:   "X-Cap-Sig",
		ExpectedValue:   "DEADBEEF",
		CandidateValue:  "deadbeef",
		CaseInsensitive: true,
	})
	if err != nil {
		t.Fatalf("VerifyParity case-insensitive failed: %v", err)
	}
	if !ci.Matched || ci.MatchMode != MatchModeCaseInsensitive {
		t.Fatalf("expected case_insensitive match, got %+v", ci)
	}

	// 3. Mismatch -> does not add a new verified note.
	mm, err := mgr.VerifyParity(context.Background(), ParityVerifyRequest{
		CaseID:         c.ID,
		ExpectedField:  "X-Cap-Sig",
		ExpectedValue:  "deadbeef",
		CandidateValue: "dead0000",
	})
	if err != nil {
		t.Fatalf("VerifyParity mismatch failed: %v", err)
	}
	if mm.Matched || mm.MatchMode != MatchModeMismatch || !strings.Contains(mm.DiffSummary, "byte 4") {
		t.Fatalf("unexpected mismatch result: %+v", mm)
	}

	// 4. Signer-backed parity check using built-in HMAC signer (pure Go, zero subprocesses).
	signer, err := gwMgr.SaveSigner(gateway.SignerProvider{
		Name:          "Builtin Test HMAC",
		Kind:          gateway.SignerKindBuiltinHMAC,
		Enabled:       true,
		HMACAlgorithm: "sha256",
		HMACSecret:    "s3cr3t",
	})
	if err != nil {
		t.Fatalf("SaveSigner: %v", err)
	}
	expectedOut, err := gwMgr.TestSigner(context.Background(), signer.ID, gateway.SignerInput{
		Method: "POST",
		Query:  map[string]string{"uid": "1001"},
	})
	if err != nil {
		t.Fatalf("TestSigner: %v", err)
	}
	liveParity, err := mgr.VerifyParity(context.Background(), ParityVerifyRequest{
		CaseID:        c.ID,
		ExpectedField: "sign",
		ExpectedValue: expectedOut.Sign,
		SignerID:      signer.ID,
		TestPayload:   map[string]any{"query": map[string]any{"uid": "1001"}},
	})
	if err != nil {
		t.Fatalf("VerifyParity with signer failed: %v", err)
	}
	if !liveParity.Matched || liveParity.MatchMode != MatchModeExact || liveParity.ActualValue != expectedOut.Sign {
		t.Fatalf("unexpected signer parity result: %+v", liveParity)
	}
}

func TestPromoteToSignerAndFlowBindingSecurity(t *testing.T) {
	sampleFlow := &types.Flow{
		ID:     "flow-1",
		Method: "POST",
		URL:    "https://api.example.local/v1/orders?page=1",
		Host:   "api.example.local",
		Path:   "/v1/orders",
		ReqHeaders: map[string]string{
			"Content-Type": "application/json",
			"User-Agent":   "DemoApp/1.0",
		},
		ReqBody: []byte(`{"sku":"abc"}`),
	}
	mgr, notesMgr, gwMgr := newTestPipelineManager(t, map[string]*types.Flow{"flow-1": sampleFlow})
	c, err := notesMgr.UpsertCase(notes.UpsertCaseRequest{Name: "Promote Case"})
	if err != nil {
		t.Fatalf("create case: %v", err)
	}

	// Reject path traversal slugs and unsupported engines.
	for _, badSlug := range []string{"../evil", "a/b", `a\b`, "foo..bar", "bad slug!"} {
		if _, err := mgr.PromoteToSigner(context.Background(), PromoteSignerRequest{
			CaseID:     c.ID,
			SignerName: "Bad Slug Signer",
			Engine:     EnginePython,
			ScriptCode: "print('hi')",
			RouteSlug:  badSlug,
		}); err == nil {
			t.Errorf("expected rejection for unsafe slug %q", badSlug)
		}
	}
	if _, err := mgr.PromoteToSigner(context.Background(), PromoteSignerRequest{
		CaseID:     c.ID,
		SignerName: "Bad Engine",
		Engine:     "ruby",
		ScriptCode: "puts 1",
	}); err == nil {
		t.Errorf("expected rejection for unsupported engine")
	}

	// Valid script promotion + flow route binding.
	script := "#!/usr/bin/env python3\nimport json, sys\nprint(json.dumps({'sign': 'abc123'}))\n"
	prom, err := mgr.PromoteToSigner(context.Background(), PromoteSignerRequest{
		CaseID:        c.ID,
		SignerName:    "Order Signer",
		Engine:        EnginePython,
		ScriptCode:    script,
		TimeoutSec:    8,
		BindFlowID:    "flow-1",
		RouteSlug:     "orders-sign",
		RouteName:     "Signed Orders API",
		TargetHeader:  "X-Cap-Sig",
		RequireProxy:  true,
		RequireDevice: true,
	})
	if err != nil {
		t.Fatalf("PromoteToSigner failed: %v", err)
	}
	if prom.SignerID == "" || !prom.Bound || prom.RouteSlug != "orders-sign" || prom.EndpointPath != "/gw/orders-sign" {
		t.Fatalf("unexpected PromoteSignerResult: %+v", prom)
	}
	if prom.ScriptPath == "" {
		t.Fatalf("expected ScriptPath to be written")
	}

	// Verify script file permissions (0600) and content.
	fi, err := os.Stat(prom.ScriptPath)
	if err != nil {
		t.Fatalf("stat script path: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("script file mode = %o, want 0600", fi.Mode().Perm())
	}
	gotCode, err := os.ReadFile(prom.ScriptPath)
	if err != nil || string(gotCode) != script {
		t.Fatalf("script content mismatch: err=%v got=%q", err, string(gotCode))
	}

	// Verify gateway signer and route bindings.
	signer, ok := gwMgr.GetSigner(prom.SignerID)
	if !ok || signer.InjectTarget != gateway.InjectTargetHeader || signer.InjectField != "X-Cap-Sig" {
		t.Fatalf("unexpected saved signer: ok=%v signer=%+v", ok, signer)
	}
	route, ok := gwMgr.GetRouteBySlug("orders-sign")
	if !ok || route.SignerID != prom.SignerID || !route.RequireProxy || !route.RequireDevice {
		t.Fatalf("unexpected saved route: ok=%v route=%+v", ok, route)
	}

	// Verify Case artifact pinned and step-6-deliver marked done.
	updatedCase, err := notesMgr.GetCase(c.ID)
	if err != nil {
		t.Fatalf("GetCase: %v", err)
	}
	foundAPI := false
	for _, a := range updatedCase.Artifacts {
		if a.Kind == notes.ArtifactKindAPI && a.Value == "/gw/orders-sign" {
			foundAPI = true
			break
		}
	}
	if !foundAPI {
		t.Fatalf("expected /gw/orders-sign API artifact pinned in case: %+v", updatedCase.Artifacts)
	}
	deliverDone := false
	for _, s := range updatedCase.Steps {
		if s.ID == notes.StepIDDeliver && s.Done {
			deliverDone = true
		}
	}
	if !deliverDone {
		t.Fatalf("expected step-6-deliver marked done")
	}

	snap, err := mgr.GetSnapshot(c.ID)
	if err != nil {
		t.Fatalf("GetSnapshot: %v", err)
	}
	if snap.PromotedSignerID != prom.SignerID || snap.PromotedRouteSlug != "orders-sign" || snap.Stages[4].Status != StageStatusDone {
		t.Fatalf("unexpected snapshot after promotion: %+v", snap)
	}
}

func TestConcurrentSnapshotModeAndCancelRaceSafety(t *testing.T) {
	mgr, notesMgr, _ := newTestPipelineManager(t, nil)
	c, err := notesMgr.UpsertCase(notes.UpsertCaseRequest{Name: "Race Case"})
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	apkPath := buildSyntheticAPK(t, t.TempDir())

	var wg sync.WaitGroup
	// Concurrent readers & mode togglers.
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if _, err := mgr.GetSnapshot(c.ID); err != nil {
					t.Errorf("GetSnapshot error: %v", err)
				}
				if _, err := mgr.ListRecommendations(c.ID); err != nil {
					t.Errorf("ListRecommendations error: %v", err)
				}
				mode := EntryModeAPKOnly
				if (idx+j)%2 == 1 {
					mode = EntryModeLiveDevice
				}
				if _, err := mgr.SetEntryMode(c.ID, mode); err != nil {
					t.Errorf("SetEntryMode error: %v", err)
				}
				_ = mgr.Health()
				_ = mgr.CancelIntake()
			}
		}(i)
	}

	// Concurrent intake runs that may cancel each other cleanly.
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = mgr.RunAPKIntake(context.Background(), PipelineRunRequest{
				CaseID:   c.ID,
				APKPath:  apkPath,
				SkipJADX: true,
			}, func(ev StageProgressEvent) {
				_ = ev.Percent
			})
		}()
	}

	wg.Wait()

	h := mgr.Health()
	if !h.Ready || h.IntakeRunning {
		t.Fatalf("expected healthy idle manager after concurrent operations, got %+v", h)
	}
}

func TestTargetSOMatchingAndPrioritySOPinning(t *testing.T) {
	dir := t.TempDir()
	apkPath := filepath.Join(dir, "commercial-multi-so.apk")

	manifest := []byte(`<?xml version="1.0" encoding="utf-8"?><manifest package="com.youku.bluray.tv"></manifest>`)
	dexBytes := buildSyntheticDEX("Lcom/youku/bluray/tv/GuardBridge;", "signRequest")

	elfCustomArm64 := buildTestELF64SO(t, []synthSym{{name: "Java_custom_arm64_marker", addr: 0x1000, size: 0x20}}, []byte("MARKER_CUSTOM_ARM64\x00"))
	elfCustomArmv7 := buildTestELF64SO(t, []synthSym{{name: "Java_custom_armv7_marker", addr: 0x1000, size: 0x20}}, []byte("MARKER_CUSTOM_ARMV7\x00"))
	elfCustomArmeabi := buildTestELF64SO(t, []synthSym{{name: "Java_custom_armeabi_marker", addr: 0x1000, size: 0x20}}, []byte("MARKER_CUSTOM_ARMEABI\x00"))
	elfOnlyV7 := buildTestELF64SO(t, []synthSym{{name: "Java_v7only_marker", addr: 0x1000, size: 0x20}}, []byte("MARKER_V7ONLY_ARMV7\x00"))
	elfOnlyArmeabi := buildTestELF64SO(t, []synthSym{{name: "Java_v7only_armeabi", addr: 0x1000, size: 0x20}}, []byte("MARKER_V7ONLY_ARMEABI\x00"))
	elfSGMain := buildTestELF64SO(t, []synthSym{{name: "JNI_OnLoad", addr: 0x1000, size: 0x40}}, []byte("MARKER_SGMAIN\x00"))
	elfSGAVMP := buildTestELF64SO(t, []synthSym{{name: "JNI_OnLoad", addr: 0x1000, size: 0x40}}, []byte("MARKER_SGAVMP\x00"))
	elfTnet := buildTestELF64SO(t, []synthSym{{name: "JNI_OnLoad", addr: 0x1000, size: 0x40}}, []byte("MARKER_TNET\x00"))
	elfNoise := buildTestELF64SO(t, []synthSym{{name: "dummy", addr: 0x1000, size: 0x20}}, []byte("MARKER_NOISE\x00"))

	// Write entries in a deliberate order where armeabi appears before arm64-v8a
	// to prove ABI ranking (arm64-v8a > armeabi-v7a > armeabi) does not depend on zip order.
	orderedEntries := []struct {
		name string
		data []byte
	}{
		{"AndroidManifest.xml", manifest},
		{"classes.dex", dexBytes},
		{"lib/armeabi/libEffectsCore.so", elfNoise},
		{"lib/armeabi/libMNN.so", elfNoise},
		{"lib/armeabi/libffmpeg.so", elfNoise},
		{"lib/armeabi/libc++_shared.so", elfNoise},
		{"lib/armeabi/libcustom.so", elfCustomArmeabi},
		{"lib/armeabi-v7a/libcustom.so", elfCustomArmv7},
		{"lib/arm64-v8a/libcustom.so", elfCustomArm64},
		{"lib/armeabi/liblegacy.so", elfOnlyArmeabi},
		{"lib/armeabi-v7a/liblegacy.so", elfOnlyV7},
		{"lib/armeabi/libsgavmpso-6.4.39.so", elfSGAVMP},
		{"lib/armeabi/libsgmainso-6.4.193.so", elfSGMain},
		{"lib/armeabi/libtnet-4.0.0.so", elfTnet},
	}

	f, err := os.Create(apkPath)
	if err != nil {
		t.Fatalf("create apk: %v", err)
	}
	zw := zip.NewWriter(f)
	for _, entry := range orderedEntries {
		w, err := zw.Create(entry.name)
		if err != nil {
			t.Fatalf("zip create %s: %v", entry.name, err)
		}
		if _, err := w.Write(entry.data); err != nil {
			t.Fatalf("zip write %s: %v", entry.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("file close: %v", err)
	}

	mgr, notesMgr, _ := newTestPipelineManager(t, nil)

	t.Run("bare basename extracts preferred arm64-v8a variant", func(t *testing.T) {
		res, err := mgr.RunAPKIntake(context.Background(), PipelineRunRequest{
			CaseName: "Bare Basename Match",
			APKPath:  apkPath,
			TargetSO: "libcustom.so",
			SkipJADX: true,
		}, nil)
		if err != nil {
			t.Fatalf("RunAPKIntake bare basename: %v", err)
		}
		if res.ExtractedSOPath == "" || filepath.Base(res.ExtractedSOPath) != "libcustom.so" {
			t.Fatalf("ExtractedSOPath = %q, want .../libcustom.so", res.ExtractedSOPath)
		}
		gotBytes, err := os.ReadFile(res.ExtractedSOPath)
		if err != nil {
			t.Fatalf("read extracted .so: %v", err)
		}
		if !bytes.Contains(gotBytes, []byte("MARKER_CUSTOM_ARM64")) {
			t.Fatalf("expected arm64-v8a variant of libcustom.so to be extracted")
		}
	})

	t.Run("bare basename prefers armeabi-v7a over armeabi when arm64 absent", func(t *testing.T) {
		extracted, err := mgr.resolveOrExtractTargetSO(apkPath, "case-v7-pref", "liblegacy.so", nil)
		if err != nil {
			t.Fatalf("resolveOrExtractTargetSO: %v", err)
		}
		gotBytes, err := os.ReadFile(extracted)
		if err != nil {
			t.Fatalf("read extracted .so: %v", err)
		}
		if !bytes.Contains(gotBytes, []byte("MARKER_V7ONLY_ARMV7")) {
			t.Fatalf("expected armeabi-v7a variant of liblegacy.so to beat armeabi")
		}
	})

	t.Run("exact archive path honors explicit ABI without arm64 hijack", func(t *testing.T) {
		extracted, err := mgr.resolveOrExtractTargetSO(apkPath, "case-exact-abi", "lib/armeabi/libcustom.so", nil)
		if err != nil {
			t.Fatalf("resolveOrExtractTargetSO exact path: %v", err)
		}
		gotBytes, err := os.ReadFile(extracted)
		if err != nil {
			t.Fatalf("read extracted .so: %v", err)
		}
		if !bytes.Contains(gotBytes, []byte("MARKER_CUSTOM_ARMEABI")) {
			t.Fatalf("expected exact lib/armeabi/libcustom.so to be extracted, not arm64")
		}
	})

	t.Run("unique case-insensitive prefix and substring match cleanly while ambiguous fails", func(t *testing.T) {
		p1, err := mgr.resolveOrExtractTargetSO(apkPath, "case-prefix", "SGMAIN", nil)
		if err != nil || filepath.Base(p1) != "libsgmainso-6.4.193.so" {
			t.Fatalf("prefix match SGMAIN: path=%q err=%v", p1, err)
		}
		p2, err := mgr.resolveOrExtractTargetSO(apkPath, "case-substr", "AVMP", nil)
		if err != nil || filepath.Base(p2) != "libsgavmpso-6.4.39.so" {
			t.Fatalf("substring match AVMP: path=%q err=%v", p2, err)
		}
		if p3, err := mgr.resolveOrExtractTargetSO(apkPath, "case-ambig", "sg", nil); err == nil || p3 != "" {
			t.Fatalf("expected error for ambiguous prefix 'sg', got path=%q err=%v", p3, err)
		}
	})

	t.Run("auto intake selects libsgmainso and pins top 3 high-value candidate SOs", func(t *testing.T) {
		res, err := mgr.RunAPKIntake(context.Background(), PipelineRunRequest{
			CaseName: "Commercial Priority Pinning",
			APKPath:  apkPath,
			SkipJADX: true,
		}, nil)
		if err != nil {
			t.Fatalf("RunAPKIntake auto: %v", err)
		}
		if res.APKInfo == nil || res.APKInfo.SuggestedSO != "lib/armeabi/libsgmainso-6.4.193.so" {
			t.Fatalf("SuggestedSO = %+v, want lib/armeabi/libsgmainso-6.4.193.so", res.APKInfo)
		}
		if filepath.Base(res.ExtractedSOPath) != "libsgmainso-6.4.193.so" {
			t.Fatalf("ExtractedSOPath = %q, want libsgmainso-6.4.193.so", res.ExtractedSOPath)
		}

		c, err := notesMgr.GetCase(res.CaseID)
		if err != nil {
			t.Fatalf("GetCase: %v", err)
		}
		pinnedValues := make(map[string]bool)
		for _, a := range c.Artifacts {
			if a.Kind == notes.ArtifactKindSymbol && a.Module == "pipeline" {
				pinnedValues[a.Value] = true
			}
		}
		for _, want := range []string{
			"lib/armeabi/libsgmainso-6.4.193.so",
			"lib/armeabi/libsgavmpso-6.4.39.so",
			"lib/armeabi/libtnet-4.0.0.so",
		} {
			if !pinnedValues[want] {
				t.Errorf("expected high-value candidate %q pinned in case artifacts, got %+v", want, pinnedValues)
			}
		}
		for _, noise := range []string{
			"lib/armeabi/libEffectsCore.so",
			"lib/armeabi/libMNN.so",
			"lib/armeabi/libffmpeg.so",
			"lib/armeabi/libc++_shared.so",
		} {
			if pinnedValues[noise] {
				t.Errorf("noise library %q should NOT be pinned as high-value candidate", noise)
			}
		}
	})
}
