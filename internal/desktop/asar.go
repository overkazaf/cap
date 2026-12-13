package desktop

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	maxASARHeaderBytes      = 32 << 20        // 32 MiB header cap
	maxASARFileCount        = 50000           // max indexed files
	maxASARDepth            = 64              // max directory nesting depth
	defaultASARReadMaxBytes = 256 * 1024      // 256 KiB default preview read cap
	hardASARReadMaxBytes    = 4 * 1024 * 1024 // 4 MiB hard cap for ReadASAREntry
	maxASARUnpackTotalBytes = 256 << 20       // 256 MiB total unpack cap
)

type asarRawNode struct {
	Files    map[string]asarRawNode `json:"files"`
	Size     int64                  `json:"size"`
	Offset   json.RawMessage        `json:"offset"`
	Unpacked bool                   `json:"unpacked"`
	Link     string                 `json:"link"`
}

type parsedASAR struct {
	dataBaseOffset int64
	fileSize       int64
	entries        []asarInternalEntry
}

type asarInternalEntry struct {
	ASARFileEntry
	isSymlink bool
}

// IsASARFile reports whether asarPath appears to be a valid Chromium Pickle
// Electron .asar archive by validating its 16-byte header framing and root JSON.
func IsASARFile(asarPath string) bool {
	asarPath = strings.TrimSpace(asarPath)
	if asarPath == "" {
		return false
	}
	f, err := os.Open(asarPath)
	if err != nil {
		return false
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < 16 {
		return false
	}

	var hdr [16]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return false
	}
	sizeField := binary.LittleEndian.Uint32(hdr[0:4])
	headerSize := binary.LittleEndian.Uint32(hdr[4:8])
	headerObjSize := binary.LittleEndian.Uint32(hdr[8:12])
	jsonStrLen := binary.LittleEndian.Uint32(hdr[12:16])

	if sizeField != 4 {
		return false
	}
	if headerSize < 8 || headerSize > maxASARHeaderBytes {
		return false
	}
	if int64(8)+int64(headerSize) > st.Size() {
		return false
	}
	if headerObjSize < 4 || headerObjSize > headerSize-4 {
		return false
	}
	if jsonStrLen < 2 || jsonStrLen > headerObjSize-4 {
		return false
	}

	// Quick peek: JSON header must start with '{' (ignoring optional whitespace).
	peek := make([]byte, min(int(jsonStrLen), 64))
	if _, err := io.ReadFull(f, peek); err != nil {
		return false
	}
	trimmed := strings.TrimSpace(string(peek))
	return strings.HasPrefix(trimmed, "{") && strings.Contains(trimmed, `"files"`)
}

func parseASARFromFile(f *os.File) (*parsedASAR, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("asar: stat archive: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("asar: target is not a regular file")
	}
	if st.Size() < 16 {
		return nil, fmt.Errorf("asar: archive too short (%d bytes)", st.Size())
	}

	var hdr [16]byte
	if _, err := f.ReadAt(hdr[:], 0); err != nil {
		return nil, fmt.Errorf("asar: read pickle header: %w", err)
	}

	sizeField := binary.LittleEndian.Uint32(hdr[0:4])
	headerSize := binary.LittleEndian.Uint32(hdr[4:8])
	headerObjSize := binary.LittleEndian.Uint32(hdr[8:12])
	jsonStrLen := binary.LittleEndian.Uint32(hdr[12:16])

	if sizeField != 4 {
		return nil, fmt.Errorf("asar: invalid pickle size field %d (expected 4)", sizeField)
	}
	if headerSize < 8 || headerSize > maxASARHeaderBytes {
		return nil, fmt.Errorf("asar: header size %d out of valid range [8, %d]", headerSize, maxASARHeaderBytes)
	}
	dataBaseOffset := int64(8) + int64(headerSize)
	if dataBaseOffset > st.Size() {
		return nil, fmt.Errorf("asar: header extends beyond archive size (%d > %d)", dataBaseOffset, st.Size())
	}
	if headerObjSize < 4 || headerObjSize > headerSize-4 {
		return nil, fmt.Errorf("asar: invalid header object size %d for header_size %d", headerObjSize, headerSize)
	}
	if jsonStrLen == 0 || jsonStrLen > headerObjSize-4 {
		return nil, fmt.Errorf("asar: invalid json header length %d for object size %d", jsonStrLen, headerObjSize)
	}
	if int64(16)+int64(jsonStrLen) > dataBaseOffset {
		return nil, errors.New("asar: json header overflows pickle frame")
	}

	jsonBuf := make([]byte, jsonStrLen)
	if _, err := f.ReadAt(jsonBuf, 16); err != nil {
		return nil, fmt.Errorf("asar: read json header: %w", err)
	}

	var root asarRawNode
	if err := json.Unmarshal(jsonBuf, &root); err != nil {
		return nil, fmt.Errorf("asar: decode json header: %w", err)
	}
	if root.Files == nil {
		return nil, errors.New("asar: root json header missing files object")
	}

	parsed := &parsedASAR{
		dataBaseOffset: dataBaseOffset,
		fileSize:       st.Size(),
		entries:        make([]asarInternalEntry, 0, 64),
	}
	if err := walkASARNode("", root, 0, parsed); err != nil {
		return nil, err
	}

	sort.Slice(parsed.entries, func(i, j int) bool {
		return parsed.entries[i].Path < parsed.entries[j].Path
	})
	return parsed, nil
}

func walkASARNode(prefix string, node asarRawNode, depth int, out *parsedASAR) error {
	if depth > maxASARDepth {
		return fmt.Errorf("asar: directory nesting depth exceeds %d", maxASARDepth)
	}

	names := make([]string, 0, len(node.Files))
	for k := range node.Files {
		names = append(names, k)
	}
	sort.Strings(names)

	for _, name := range names {
		child := node.Files[name]
		// Concatenate without path.Clean so traversal segments remain visible for validation.
		fullPath := name
		if prefix != "" {
			fullPath = prefix + "/" + name
		}

		if child.Files != nil {
			if err := walkASARNode(fullPath, child, depth+1, out); err != nil {
				return err
			}
			continue
		}

		if len(out.entries) >= maxASARFileCount {
			return fmt.Errorf("asar: file count exceeds safety cap %d", maxASARFileCount)
		}

		if child.Link != "" {
			out.entries = append(out.entries, asarInternalEntry{
				ASARFileEntry: ASARFileEntry{
					Path:     fullPath,
					Size:     0,
					Offset:   0,
					Unpacked: child.Unpacked,
				},
				isSymlink: true,
			})
			continue
		}

		if child.Size < 0 {
			return fmt.Errorf("asar: negative file size %d for %q", child.Size, fullPath)
		}

		var offset int64
		if !child.Unpacked {
			var err error
			offset, err = parseASAROffset(child.Offset)
			if err != nil {
				return fmt.Errorf("asar: invalid offset for %q: %w", fullPath, err)
			}
			if offset < 0 {
				return fmt.Errorf("asar: negative offset %d for %q", offset, fullPath)
			}
			// Overflow-safe bounds check against archive file size.
			if offset > out.fileSize-out.dataBaseOffset || child.Size > out.fileSize-out.dataBaseOffset-offset {
				return fmt.Errorf("asar: entry %q bounds (offset=%d, size=%d) exceed archive size %d", fullPath, offset, child.Size, out.fileSize)
			}
		}

		out.entries = append(out.entries, asarInternalEntry{
			ASARFileEntry: ASARFileEntry{
				Path:     fullPath,
				Size:     child.Size,
				Offset:   offset,
				Unpacked: child.Unpacked,
			},
		})
	}
	return nil
}

func parseASAROffset(raw json.RawMessage) (int64, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return 0, nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return 0, err
		}
		if strings.TrimSpace(s) == "" {
			return 0, nil
		}
		return strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	}
	return strconv.ParseInt(trimmed, 10, 64)
}

func sanitizeASAREntryPath(raw string) (string, error) {
	if raw == "" || strings.ContainsRune(raw, 0) || strings.Contains(raw, "\\") {
		return "", fmt.Errorf("asar: unsafe entry path %q", raw)
	}
	if strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("asar: absolute entry path rejected %q", raw)
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("asar: path traversal or invalid segment rejected in %q", raw)
		}
	}
	clean := filepath.ToSlash(filepath.Clean(raw))
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("asar: invalid cleaned entry path %q", raw)
	}
	return clean, nil
}

func normalizeASARLookupPath(raw string) (string, error) {
	trimmed := strings.TrimLeft(strings.TrimSpace(raw), "/")
	return sanitizeASAREntryPath(trimmed)
}

// ListASARFiles parses an Electron .asar archive header and returns all indexed
// file entries sorted by path.
func ListASARFiles(asarPath string) ([]ASARFileEntry, error) {
	asarPath = strings.TrimSpace(asarPath)
	if asarPath == "" {
		return nil, errors.New("asar: archive path is required")
	}
	f, err := os.Open(asarPath)
	if err != nil {
		return nil, fmt.Errorf("asar: open archive: %w", err)
	}
	defer f.Close()

	parsed, err := parseASARFromFile(f)
	if err != nil {
		return nil, err
	}

	out := make([]ASARFileEntry, 0, len(parsed.entries))
	for _, e := range parsed.entries {
		out = append(out, e.ASARFileEntry)
	}
	return out, nil
}

// ReadASAREntry safely reads a single file entry from an Electron .asar archive,
// bounded to maxBytes (default 256 KiB, hard cap 4 MiB) with strict path-traversal
// validation. Entries marked unpacked (external to the archive) are skipped with
// an informative error.
func ReadASAREntry(asarPath, entryPath string, maxBytes int) (string, error) {
	asarPath = strings.TrimSpace(asarPath)
	if asarPath == "" {
		return "", errors.New("asar: archive path is required")
	}
	wantClean, err := normalizeASARLookupPath(entryPath)
	if err != nil {
		return "", err
	}

	if maxBytes <= 0 {
		maxBytes = defaultASARReadMaxBytes
	}
	if maxBytes > hardASARReadMaxBytes {
		maxBytes = hardASARReadMaxBytes
	}

	f, err := os.Open(asarPath)
	if err != nil {
		return "", fmt.Errorf("asar: open archive: %w", err)
	}
	defer f.Close()

	parsed, err := parseASARFromFile(f)
	if err != nil {
		return "", err
	}

	for _, e := range parsed.entries {
		clean, cerr := sanitizeASAREntryPath(e.Path)
		if cerr != nil {
			continue
		}
		if clean != wantClean {
			continue
		}
		if e.isSymlink {
			return "", fmt.Errorf("asar: entry %q is a symlink and is skipped for safety", clean)
		}
		if e.Unpacked {
			return "", fmt.Errorf("asar: entry %q is unpacked externally (stored outside archive in %s.unpacked)", clean, filepath.Base(asarPath))
		}
		toRead := e.Size
		if toRead > int64(maxBytes) {
			toRead = int64(maxBytes)
		}
		if toRead == 0 {
			return "", nil
		}
		buf := make([]byte, toRead)
		absOff := parsed.dataBaseOffset + e.Offset
		if _, err := f.ReadAt(buf, absOff); err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("asar: read entry %q: %w", clean, err)
		}
		return string(buf), nil
	}

	return "", fmt.Errorf("asar: entry %q not found in %s", wantClean, filepath.Base(asarPath))
}

// UnpackASAR safely extracts all packed files from an Electron .asar archive
// into outDir, strictly rejecting Zip-slip / path traversal via filepath.Rel
// and enforcing a 256 MiB total unpacked size cap.
func UnpackASAR(asarPath, outDir string) (*ASARUnpackResult, error) {
	asarPath = strings.TrimSpace(asarPath)
	if asarPath == "" {
		return nil, errors.New("asar: archive path is required")
	}
	outDir = strings.TrimSpace(outDir)
	if outDir == "" {
		return nil, errors.New("asar: outDir is required")
	}
	absOut, err := filepath.Abs(outDir)
	if err != nil {
		return nil, fmt.Errorf("asar: resolve outDir: %w", err)
	}

	f, err := os.Open(asarPath)
	if err != nil {
		return nil, fmt.Errorf("asar: open archive: %w", err)
	}
	defer f.Close()

	parsed, err := parseASARFromFile(f)
	if err != nil {
		return nil, err
	}

	// Pre-validate every entry path and total output cap before writing anything to disk.
	type extractPlan struct {
		entry  asarInternalEntry
		clean  string
		target string
	}
	plans := make([]extractPlan, 0, len(parsed.entries))
	skippedUnpacked := 0
	var totalBytes int64

	for _, e := range parsed.entries {
		clean, cerr := sanitizeASAREntryPath(e.Path)
		if cerr != nil {
			return nil, cerr
		}
		target := filepath.Join(absOut, filepath.FromSlash(clean))
		rel, rerr := filepath.Rel(absOut, target)
		if rerr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return nil, fmt.Errorf("asar: path traversal rejected for %q", e.Path)
		}
		if e.isSymlink {
			continue
		}
		if e.Unpacked {
			skippedUnpacked++
			continue
		}
		if e.Size > maxASARUnpackTotalBytes-totalBytes {
			return nil, fmt.Errorf("asar: unpacked total size exceeds %d byte cap", maxASARUnpackTotalBytes)
		}
		totalBytes += e.Size
		plans = append(plans, extractPlan{
			entry:  e,
			clean:  clean,
			target: target,
		})
	}

	if err := os.MkdirAll(absOut, 0o755); err != nil {
		return nil, fmt.Errorf("asar: create outDir %q: %w", absOut, err)
	}

	samples := make([]string, 0, 12)
	for _, p := range plans {
		if err := os.MkdirAll(filepath.Dir(p.target), 0o755); err != nil {
			return nil, fmt.Errorf("asar: mkdir for %q: %w", p.clean, err)
		}
		outFile, err := os.OpenFile(p.target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return nil, fmt.Errorf("asar: create %q: %w", p.clean, err)
		}
		sr := io.NewSectionReader(f, parsed.dataBaseOffset+p.entry.Offset, p.entry.Size)
		written, copyErr := io.Copy(outFile, sr)
		closeErr := outFile.Close()
		if copyErr != nil {
			return nil, fmt.Errorf("asar: write %q: %w", p.clean, copyErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("asar: close %q: %w", p.clean, closeErr)
		}
		if written != p.entry.Size {
			return nil, fmt.Errorf("asar: short write for %q (%d != %d)", p.clean, written, p.entry.Size)
		}
		if len(samples) < 12 {
			samples = append(samples, p.clean)
		}
	}

	return &ASARUnpackResult{
		OutDir:          absOut,
		FileCount:       len(plans),
		SkippedUnpacked: skippedUnpacked,
		SampleFiles:     samples,
	}, nil
}
