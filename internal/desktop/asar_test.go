package desktop

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func buildSyntheticASAR(t *testing.T, files map[string][]byte, unpacked map[string]int64) []byte {
	t.Helper()

	type node map[string]any
	root := node{"files": node{}}

	insertNode := func(relPath string, leaf node) {
		parts := strings.Split(relPath, "/")
		cur := root["files"].(node)
		for i := 0; i < len(parts)-1; i++ {
			seg := parts[i]
			next, ok := cur[seg].(node)
			if !ok {
				next = node{"files": node{}}
				cur[seg] = next
			}
			cur = next["files"].(node)
		}
		cur[parts[len(parts)-1]] = leaf
	}

	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var body bytes.Buffer
	for _, k := range keys {
		payload := files[k]
		off := body.Len()
		body.Write(payload)
		insertNode(k, node{
			"size":   len(payload),
			"offset": strconv.Itoa(off),
		})
	}

	unpackedKeys := make([]string, 0, len(unpacked))
	for k := range unpacked {
		unpackedKeys = append(unpackedKeys, k)
	}
	sort.Strings(unpackedKeys)
	for _, k := range unpackedKeys {
		insertNode(k, node{
			"size":     unpacked[k],
			"unpacked": true,
		})
	}

	jsonBytes, err := json.Marshal(root)
	if err != nil {
		t.Fatalf("marshal asar header: %v", err)
	}
	return wrapASARPickle(jsonBytes, body.Bytes())
}

func wrapASARPickle(jsonBytes, body []byte) []byte {
	// Chromium Pickle alignment to 4-byte boundary.
	strLen := uint32(len(jsonBytes))
	pad := (4 - (strLen % 4)) % 4
	headerObjSize := 4 + strLen + pad
	headerSize := 4 + headerObjSize

	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint32(4)) // size pickle payload size
	_ = binary.Write(&out, binary.LittleEndian, headerSize)
	_ = binary.Write(&out, binary.LittleEndian, headerObjSize)
	_ = binary.Write(&out, binary.LittleEndian, strLen)
	out.Write(jsonBytes)
	for i := uint32(0); i < pad; i++ {
		out.WriteByte(0)
	}
	out.Write(body)
	return out.Bytes()
}

func TestASARListReadUnpackAndSecurity(t *testing.T) {
	tmp := t.TempDir()
	pkgJSON := `{"name":"cap-electron-demo","version":"2.4.1","main":"src/main.js"}`
	mainJS := "const { app } = require('electron');\n" + strings.Repeat("console.log('sign');\n", 20)
	preloadJS := "window.bridge = { sign: () => 'ok' };"

	asarBytes := buildSyntheticASAR(t, map[string][]byte{
		"package.json":   []byte(pkgJSON),
		"src/main.js":    []byte(mainJS),
		"src/preload.js": []byte(preloadJS),
	}, map[string]int64{
		"native/addon.node": 4096,
	})

	asarPath := filepath.Join(tmp, "app.asar")
	if err := os.WriteFile(asarPath, asarBytes, 0o644); err != nil {
		t.Fatalf("write app.asar: %v", err)
	}

	if !IsASARFile(asarPath) {
		t.Fatal("expected IsASARFile=true for valid app.asar")
	}

	// 1. ListASARFiles
	entries, err := ListASARFiles(asarPath)
	if err != nil {
		t.Fatalf("ListASARFiles: %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("expected 4 entries, got %d: %+v", len(entries), entries)
	}

	var sawUnpacked bool
	for _, e := range entries {
		if e.Path == "native/addon.node" {
			sawUnpacked = e.Unpacked && e.Size == 4096
		}
	}
	if !sawUnpacked {
		t.Fatalf("expected native/addon.node marked unpacked, entries=%+v", entries)
	}

	// 2. ReadASAREntry: full read, leading slash, bounded truncation, unpacked skip, traversal reject
	gotPkg, err := ReadASAREntry(asarPath, "package.json", 0)
	if err != nil || gotPkg != pkgJSON {
		t.Fatalf("ReadASAREntry(package.json) = %q, err=%v", gotPkg, err)
	}
	gotPreload, err := ReadASAREntry(asarPath, "/src/preload.js", 0)
	if err != nil || gotPreload != preloadJS {
		t.Fatalf("ReadASAREntry(/src/preload.js) = %q, err=%v", gotPreload, err)
	}
	gotTrunc, err := ReadASAREntry(asarPath, "src/main.js", 24)
	if err != nil || len(gotTrunc) != 24 {
		t.Fatalf("ReadASAREntry(maxBytes=24) len=%d err=%v", len(gotTrunc), err)
	}
	if _, err := ReadASAREntry(asarPath, "native/addon.node", 0); err == nil || !strings.Contains(err.Error(), "unpacked") {
		t.Fatalf("expected clear unpacked error for external entry, got err=%v", err)
	}
	if _, err := ReadASAREntry(asarPath, "../secret.txt", 64); err == nil {
		t.Fatal("expected traversal rejection in ReadASAREntry")
	}
	if _, err := ReadASAREntry(asarPath, "does/not/exist.js", 64); err == nil {
		t.Fatal("expected not-found error")
	}

	// 3. UnpackASAR
	outDir := filepath.Join(tmp, "unpacked")
	res, err := UnpackASAR(asarPath, outDir)
	if err != nil {
		t.Fatalf("UnpackASAR: %v", err)
	}
	if res.FileCount != 3 || res.SkippedUnpacked != 1 {
		t.Fatalf("unexpected unpack result: %+v", res)
	}
	if len(res.SampleFiles) != 3 {
		t.Fatalf("expected 3 sample files, got %v", res.SampleFiles)
	}
	gotMainOnDisk, err := os.ReadFile(filepath.Join(outDir, "src", "main.js"))
	if err != nil || string(gotMainOnDisk) != mainJS {
		t.Fatalf("unpacked src/main.js mismatch: err=%v len=%d vs %d", err, len(gotMainOnDisk), len(mainJS))
	}
}

func TestASARPathTraversalAndMalformedRejection(t *testing.T) {
	tmp := t.TempDir()

	// Malicious archive with ".." key inside JSON header.
	evilHeader := `{"files":{"legit.txt":{"size":2,"offset":"0"},"sub":{"files":{"../../escape.txt":{"size":3,"offset":"2"}}}}}`
	evilBytes := wrapASARPickle([]byte(evilHeader), []byte("okpwn"))
	evilPath := filepath.Join(tmp, "evil.asar")
	if err := os.WriteFile(evilPath, evilBytes, 0o644); err != nil {
		t.Fatalf("write evil.asar: %v", err)
	}

	outDir := filepath.Join(tmp, "evil_out")
	if _, err := UnpackASAR(evilPath, outDir); err == nil {
		t.Fatal("expected Zip-slip traversal rejection in UnpackASAR")
	}
	// Pre-validation must prevent even legit.txt from being written.
	if _, err := os.Stat(filepath.Join(outDir, "legit.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected zero files written when archive contains traversal entry")
	}

	// Out-of-bounds offset/size must be rejected.
	oobHeader := `{"files":{"huge.bin":{"size":999999,"offset":"0"}}}`
	oobPath := filepath.Join(tmp, "oob.asar")
	_ = os.WriteFile(oobPath, wrapASARPickle([]byte(oobHeader), []byte("tiny")), 0o644)
	if _, err := ListASARFiles(oobPath); err == nil {
		t.Fatal("expected out-of-bounds entry rejection")
	}

	// Non-ASAR file must fail cleanly.
	notASAR := filepath.Join(tmp, "plain.txt")
	_ = os.WriteFile(notASAR, []byte("hello world not an asar file"), 0o644)
	if IsASARFile(notASAR) {
		t.Fatal("expected IsASARFile=false for plain text")
	}
	if _, err := ListASARFiles(notASAR); err == nil {
		t.Fatal("expected error for non-ASAR file")
	}
}
