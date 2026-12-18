package pkgvault

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type dmPipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
	addr   net.Addr
}

func newDMPipeListener(addr net.Addr) *dmPipeListener {
	return &dmPipeListener{
		ch:     make(chan net.Conn, 32),
		closed: make(chan struct{}),
		addr:   addr,
	}
}

func (l *dmPipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *dmPipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *dmPipeListener) Addr() net.Addr { return l.addr }

func (l *dmPipeListener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case l.ch <- c2:
		return c1, nil
	case <-l.closed:
		_ = c1.Close()
		_ = c2.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = c1.Close()
		_ = c2.Close()
		return nil, ctx.Err()
	}
}

// startLocalDownloadTestServer runs a real httptest.NewServer. When the host
// permits loopback TCP connections, dialFn is nil and real TCP is used. When an
// OS sandbox blocks loopback connect(2), dialFn routes requests through an
// in-memory net.Pipe HTTP/1.1 server for the exact same handler so all SSRF,
// redirect, Range, and streaming code paths execute identically.
func startLocalDownloadTestServer(t *testing.T, handler http.Handler) (string, func(context.Context, string, string) (net.Conn, error)) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	addr := srv.Listener.Addr().String()
	probe, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
	if err == nil {
		_ = probe.Close()
		return srv.URL, nil
	}

	pl := newDMPipeListener(srv.Listener.Addr())
	pipeSrv := &http.Server{Handler: handler}
	go func() {
		_ = pipeSrv.Serve(pl)
	}()
	t.Cleanup(func() {
		_ = pipeSrv.Close()
		_ = pl.Close()
	})

	return srv.URL, func(ctx context.Context, network, target string) (net.Conn, error) {
		if target != addr {
			return nil, fmt.Errorf("unexpected dial target %q (want %q)", target, addr)
		}
		return pl.DialContext(ctx, network, target)
	}
}

func buildSyntheticTestAPK(t *testing.T, paddingSize int) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	w1, err := zw.Create("AndroidManifest.xml")
	if err != nil {
		t.Fatalf("zip create AndroidManifest.xml: %v", err)
	}
	_, _ = w1.Write([]byte("manifest-stub"))

	w2, err := zw.CreateHeader(&zip.FileHeader{
		Name:   "classes.dex",
		Method: zip.Store,
	})
	if err != nil {
		t.Fatalf("zip create classes.dex: %v", err)
	}
	dex := append([]byte("dex\n035\x00"), bytes.Repeat([]byte{0x5a, 0xa5, 0x3c, 0xc3}, paddingSize/4+1)...)
	_, _ = w2.Write(dex)

	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func waitForDownloadStatus(t *testing.T, dm *DownloadManager, id string, want DownloadTaskStatus, timeout time.Duration) DownloadTask {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		task, ok := dm.Get(id)
		if ok && task.Status == want {
			return *task
		}
		time.Sleep(15 * time.Millisecond)
	}
	task, _ := dm.Get(id)
	t.Fatalf("timed out waiting for task %q to reach status %q (last=%+v)", id, want, task)
	return DownloadTask{}
}

func TestDownloadManagerNormalProgressContentDispositionSHA256AndAutoImport(t *testing.T) {
	apkBytes, apkSHA := buildSyntheticTestAPK(t, 64*1024)

	var gotHeader string
	var hdrMu sync.Mutex
	baseURL, dialFn := startLocalDownloadTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			http.Redirect(w, r, "/cdn/download/opaque-id", http.StatusFound)
		case "/cdn/download/opaque-id":
			hdrMu.Lock()
			gotHeader = r.Header.Get("X-Custom-Token")
			hdrMu.Unlock()
			w.Header().Set("Content-Type", "application/vnd.android.package-archive")
			w.Header().Set("Content-Disposition", `attachment; filename="fallback.apk"; filename*=UTF-8''release%20v2.apk`)
			w.Header().Set("Accept-Ranges", "bytes")
			w.Header().Set("Content-Length", strconv.Itoa(len(apkBytes)))
			_, _ = w.Write(apkBytes)
		default:
			http.NotFound(w, r)
		}
	}))

	vault, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	var evMu sync.Mutex
	var events []DownloadTask
	completedEvCh := make(chan DownloadTask, 1)
	dm, err := NewDownloadManager(vault, DownloadManagerConfig{
		MaxConcurrency:   2,
		AllowLoopback:    true,
		ProgressInterval: 10 * time.Millisecond,
		DialContext:      dialFn,
		OnProgress: func(task DownloadTask) {
			evMu.Lock()
			events = append(events, task)
			evMu.Unlock()
			if task.Status == DownloadTaskCompleted {
				select {
				case completedEvCh <- task:
				default:
				}
			}
		},
	})
	if err != nil {
		t.Fatalf("NewDownloadManager: %v", err)
	}
	defer dm.Close()

	task, err := dm.Enqueue(DownloadEnqueueRequest{
		URL:            baseURL + "/latest",
		Platform:       "auto",
		Category:       CategoryDemo,
		ExpectedSHA256: apkSHA,
		Headers: map[string]string{
			"X-Custom-Token": "abc-123",
		},
	})
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if task.Status != DownloadTaskQueued {
		t.Fatalf("initial status = %q, want queued", task.Status)
	}

	var done DownloadTask
	select {
	case done = <-completedEvCh:
	case <-time.After(5 * time.Second):
		cur, _ := dm.Get(task.ID)
		t.Fatalf("timed out waiting for completed progress callback (last=%+v)", cur)
	}

	if done.Filename != "release_v2.apk" {
		t.Errorf("Filename = %q, want %q (from RFC 5987 filename*)", done.Filename, "release_v2.apk")
	}
	if !strings.HasSuffix(done.FinalURL, "/cdn/download/opaque-id") {
		t.Errorf("FinalURL = %q, want redirect destination", done.FinalURL)
	}
	if done.SHA256 != apkSHA {
		t.Errorf("SHA256 = %q, want %q", done.SHA256, apkSHA)
	}
	if done.BytesDone != int64(len(apkBytes)) || done.TotalBytes != int64(len(apkBytes)) || done.Percent != 100 {
		t.Errorf("unexpected progress totals: done=%d total=%d pct=%.1f", done.BytesDone, done.TotalBytes, done.Percent)
	}
	if done.PackageID == "" {
		t.Fatalf("expected AutoImport to populate PackageID, got empty")
	}
	if done.Platform != PlatformAndroid {
		t.Errorf("detected Platform = %q, want %q", done.Platform, PlatformAndroid)
	}
	if done.CompletedAt == "" {
		t.Errorf("expected CompletedAt to be populated")
	}

	// Verify auto-imported package exists in PackageVault.
	pkg, err := vault.Get(done.PackageID)
	if err != nil {
		t.Fatalf("vault.Get(%q): %v", done.PackageID, err)
	}
	if pkg.SHA256 != apkSHA || pkg.Platform != PlatformAndroid || pkg.Source != SourceDownload {
		t.Fatalf("unexpected vaulted package: %+v", pkg)
	}

	// Verify custom header was transmitted without being leaked to downloads.json.
	hdrMu.Lock()
	seenHdr := gotHeader
	hdrMu.Unlock()
	if seenHdr != "abc-123" {
		t.Errorf("custom header = %q, want abc-123", seenHdr)
	}
	rawState, err := os.ReadFile(dm.StatePath())
	if err != nil {
		t.Fatalf("read downloads.json: %v", err)
	}
	if strings.Contains(string(rawState), "abc-123") {
		t.Errorf("downloads.json must not persist request headers")
	}

	// Verify progress events included queued -> downloading -> completed.
	evMu.Lock()
	evCopy := append([]DownloadTask(nil), events...)
	evMu.Unlock()
	seenStatus := map[DownloadTaskStatus]bool{}
	for _, ev := range evCopy {
		if ev.ID == task.ID {
			seenStatus[ev.Status] = true
		}
	}
	for _, st := range []DownloadTaskStatus{DownloadTaskQueued, DownloadTaskDownloading, DownloadTaskCompleted} {
		if !seenStatus[st] {
			t.Errorf("missing progress callback for status %q", st)
		}
	}

	// Verify Remove(id, true) removes the downloaded file without breaking vaulted copy.
	if _, err := os.Stat(done.FilePath); err != nil {
		t.Fatalf("expected downloaded file at %q: %v", done.FilePath, err)
	}
	if !dm.Remove(done.ID, true) {
		t.Fatalf("Remove(%q, true) returned false", done.ID)
	}
	if _, err := os.Stat(done.FilePath); !os.IsNotExist(err) {
		t.Errorf("expected Remove(deleteFile=true) to delete %q, stat err=%v", done.FilePath, err)
	}
	if _, err := os.Stat(pkg.FilePath); err != nil {
		t.Errorf("expected vaulted copy %q to remain intact: %v", pkg.FilePath, err)
	}
}

func TestDownloadManagerSHA256MismatchRejectsAndDeletesCorruptFile(t *testing.T) {
	payload := bytes.Repeat([]byte("corrupt-payload-"), 1024)
	baseURL, dialFn := startLocalDownloadTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		_, _ = w.Write(payload)
	}))

	vault, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	dm, err := NewDownloadManager(vault, DownloadManagerConfig{
		AllowLoopback: true,
		DialContext:   dialFn,
	})
	if err != nil {
		t.Fatalf("NewDownloadManager: %v", err)
	}
	defer dm.Close()

	wrongHash := strings.Repeat("0", 64)
	task, err := dm.Enqueue(DownloadEnqueueRequest{
		URL:            baseURL + "/bad.apk",
		ExpectedSHA256: wrongHash,
	})
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	failed := waitForDownloadStatus(t, dm, task.ID, DownloadTaskFailed, 5*time.Second)
	if !strings.Contains(strings.ToLower(failed.Error), "sha256 mismatch") {
		t.Errorf("expected sha256 mismatch error, got %q", failed.Error)
	}
	if failed.Resumable {
		t.Errorf("corrupt sha256 failure must not be marked resumable")
	}
	if failed.PackageID != "" {
		t.Errorf("failed download must not be auto-imported, got PackageID=%q", failed.PackageID)
	}
	if _, err := os.Stat(dm.partFilePath(task.ID)); !os.IsNotExist(err) {
		t.Errorf("corrupt .part file should be deleted on SHA-256 mismatch")
	}
}

func TestDownloadManagerCancelMidStreamAndHTTP206RangeResume(t *testing.T) {
	apkBytes, apkSHA := buildSyntheticTestAPK(t, 256*1024)
	firstChunkLimit := 64 * 1024

	firstChunkSent := make(chan struct{})
	var firstChunkOnce sync.Once
	var rangeHeaderCount atomic.Int32
	var lastRangeHeader sync.Map

	baseURL, dialFn := startLocalDownloadTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Accept-Ranges", "bytes")
		w.Header().Set("Content-Type", "application/vnd.android.package-archive")

		rangeHdr := r.Header.Get("Range")
		if rangeHdr != "" {
			rangeHeaderCount.Add(1)
			lastRangeHeader.Store("range", rangeHdr)
			if strings.HasPrefix(rangeHdr, "bytes=") && strings.HasSuffix(rangeHdr, "-") {
				offStr := strings.TrimSuffix(strings.TrimPrefix(rangeHdr, "bytes="), "-")
				off, err := strconv.ParseInt(offStr, 10, 64)
				if err == nil && off >= 0 && off < int64(len(apkBytes)) {
					rem := apkBytes[off:]
					w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", off, len(apkBytes)-1, len(apkBytes)))
					w.Header().Set("Content-Length", strconv.Itoa(len(rem)))
					w.WriteHeader(http.StatusPartialContent)
					_, _ = w.Write(rem)
					return
				}
			}
		}

		// Initial request: write firstChunkLimit bytes, flush, then pause until client cancels.
		w.Header().Set("Content-Length", strconv.Itoa(len(apkBytes)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(apkBytes[:firstChunkLimit])
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		firstChunkOnce.Do(func() { close(firstChunkSent) })
		<-r.Context().Done()
	}))

	vault, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	gotBytesProgress := make(chan struct{}, 1)
	dm, err := NewDownloadManager(vault, DownloadManagerConfig{
		MaxConcurrency:   1,
		AllowLoopback:    true,
		ProgressInterval: 10 * time.Millisecond,
		DialContext:      dialFn,
		OnProgress: func(task DownloadTask) {
			if task.Status == DownloadTaskDownloading && task.BytesDone >= int64(firstChunkLimit) {
				select {
				case gotBytesProgress <- struct{}{}:
				default:
				}
			}
		},
	})
	if err != nil {
		t.Fatalf("NewDownloadManager: %v", err)
	}
	defer dm.Close()

	task, err := dm.Enqueue(DownloadEnqueueRequest{
		URL:            baseURL + "/resumable.apk",
		ExpectedSHA256: apkSHA,
	})
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	// Wait until first chunk has been flushed and written into .part.
	select {
	case <-firstChunkSent:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for first chunk to be sent")
	}
	// Poll until .part file actually contains the flushed chunk on disk.
	partDeadline := time.Now().Add(3 * time.Second)
	for dm.partFileSize(task.ID) < int64(firstChunkLimit) && time.Now().Before(partDeadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if sz := dm.partFileSize(task.ID); sz == 0 {
		t.Fatalf("expected non-empty .part file before cancel, got 0")
	}

	if !dm.Cancel(task.ID) {
		t.Fatalf("Cancel(%q) returned false", task.ID)
	}

	// Wait for worker to finish flushing and mark Resumable=true.
	cancelDeadline := time.Now().Add(5 * time.Second)
	var cancelled DownloadTask
	for time.Now().Before(cancelDeadline) {
		cur, ok := dm.Get(task.ID)
		if ok && cur.Status == DownloadTaskCancelled && cur.Resumable && cur.BytesDone > 0 {
			cancelled = *cur
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if cancelled.Status != DownloadTaskCancelled || !cancelled.Resumable || cancelled.BytesDone <= 0 {
		t.Fatalf("expected cancelled resumable partial task, got %+v", cancelled)
	}
	if dm.partFileSize(task.ID) <= 0 {
		t.Fatalf("expected .part file to remain on disk after cancel")
	}

	// Resume via Retry -> server sends 206 Partial Content -> full SHA-256 matches!
	retried, err := dm.Retry(task.ID)
	if err != nil {
		t.Fatalf("Retry(%q): %v", task.ID, err)
	}
	if retried.Status != DownloadTaskQueued && retried.Status != DownloadTaskDownloading {
		t.Fatalf("unexpected status after Retry: %q", retried.Status)
	}

	completed := waitForDownloadStatus(t, dm, task.ID, DownloadTaskCompleted, 5*time.Second)
	if rangeHeaderCount.Load() == 0 {
		t.Fatalf("expected Range header on Retry resume, got 0 Range requests")
	}
	if hdrVal, ok := lastRangeHeader.Load("range"); !ok || !strings.HasPrefix(hdrVal.(string), "bytes=") {
		t.Fatalf("unexpected Range header sent: %v", hdrVal)
	}
	if completed.SHA256 != apkSHA {
		t.Errorf("resumed full-file SHA256 = %q, want %q", completed.SHA256, apkSHA)
	}
	if completed.BytesDone != int64(len(apkBytes)) || completed.PackageID == "" {
		t.Errorf("unexpected completed resumed task: %+v", completed)
	}
}

func TestDownloadManagerRetryFallbackTo200OKWhenRangeUnsupported(t *testing.T) {
	apkBytes, apkSHA := buildSyntheticTestAPK(t, 32*1024)
	var sawRange atomic.Bool

	baseURL, dialFn := startLocalDownloadTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "" {
			sawRange.Store(true)
		}
		// Server ignores Range and always returns 200 OK with full payload.
		w.Header().Set("Content-Length", strconv.Itoa(len(apkBytes)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(apkBytes)
	}))

	vault, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Pre-seed a cancelled task with a partial .part file on disk.
	dlDir := filepath.Join(vault.VaultDir(), "downloads")
	if err := os.MkdirAll(dlDir, 0o700); err != nil {
		t.Fatalf("mkdir downloads: %v", err)
	}
	taskID := "dl_fallback200"
	if err := os.WriteFile(filepath.Join(dlDir, taskID+".part"), apkBytes[:1024], 0o600); err != nil {
		t.Fatalf("write part file: %v", err)
	}
	seed := persistedDownloadsState{
		Version: downloadsStateSchemaVersion,
		Tasks: []DownloadTask{
			{
				ID:             taskID,
				URL:            baseURL + "/full.apk",
				Filename:       "full.apk",
				Status:         DownloadTaskCancelled,
				BytesDone:      1024,
				TotalBytes:     int64(len(apkBytes)),
				ExpectedSHA256: apkSHA,
				AutoImport:     false,
				CreatedAt:      nowRFC3339(),
				UpdatedAt:      nowRFC3339(),
			},
		},
	}
	rawSeed, _ := json.Marshal(seed)
	if err := os.WriteFile(filepath.Join(vault.VaultDir(), downloadsStateFileName), rawSeed, 0o600); err != nil {
		t.Fatalf("write downloads.json: %v", err)
	}

	dm, err := NewDownloadManager(vault, DownloadManagerConfig{
		AllowLoopback: true,
		DialContext:   dialFn,
	})
	if err != nil {
		t.Fatalf("NewDownloadManager: %v", err)
	}
	defer dm.Close()

	if _, err := dm.Retry(taskID); err != nil {
		t.Fatalf("Retry: %v", err)
	}

	done := waitForDownloadStatus(t, dm, taskID, DownloadTaskCompleted, 5*time.Second)
	if !sawRange.Load() {
		t.Errorf("expected manager to attempt Range request first")
	}
	if done.SHA256 != apkSHA || done.BytesDone != int64(len(apkBytes)) {
		t.Errorf("200 OK fallback produced wrong result: %+v", done)
	}
	if done.PackageID != "" {
		t.Errorf("AutoImport=false should not import into vault, got PackageID=%q", done.PackageID)
	}
}

func TestDownloadManagerPersistenceRestartNormalizationAndQueueManagement(t *testing.T) {
	vault, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	dlDir := filepath.Join(vault.VaultDir(), "downloads")
	if err := os.MkdirAll(dlDir, 0o700); err != nil {
		t.Fatalf("mkdir downloads: %v", err)
	}
	// Orphaned downloading task has a 4096-byte .part file on disk.
	if err := os.WriteFile(filepath.Join(dlDir, "dl_orphan_active.part"), bytes.Repeat([]byte{0x11}, 4096), 0o600); err != nil {
		t.Fatalf("write orphan part: %v", err)
	}

	seed := persistedDownloadsState{
		Version: downloadsStateSchemaVersion,
		Tasks: []DownloadTask{
			{
				ID:         "dl_orphan_active",
				URL:        "https://example.com/a.apk",
				Filename:   "a.apk",
				Status:     DownloadTaskDownloading,
				BytesDone:  2048,
				TotalBytes: 8192,
				SpeedBPS:   123456,
				ETASec:     99,
				CreatedAt:  "2026-12-13T10:00:00Z",
				UpdatedAt:  "2026-12-13T10:00:01Z",
			},
			{
				ID:        "dl_orphan_queued",
				URL:       "https://example.com/b.ipa",
				Filename:  "b.ipa",
				Status:    DownloadTaskQueued,
				CreatedAt: "2026-12-13T10:01:00Z",
				UpdatedAt: "2026-12-13T10:01:00Z",
			},
			{
				ID:          "dl_done_old",
				URL:         "https://example.com/c.exe",
				Filename:    "c.exe",
				Status:      DownloadTaskCompleted,
				BytesDone:   1000,
				TotalBytes:  1000,
				Percent:     100,
				CreatedAt:   "2026-12-13T09:00:00Z",
				UpdatedAt:   "2026-12-13T09:00:05Z",
				CompletedAt: "2026-12-13T09:00:05Z",
			},
		},
	}
	rawSeed, _ := json.MarshalIndent(seed, "", "  ")
	if err := os.WriteFile(filepath.Join(vault.VaultDir(), downloadsStateFileName), rawSeed, 0o600); err != nil {
		t.Fatalf("write seed state: %v", err)
	}

	dm, err := NewDownloadManager(vault, DownloadManagerConfig{AllowLoopback: false})
	if err != nil {
		t.Fatalf("NewDownloadManager restart: %v", err)
	}
	defer dm.Close()

	activeOrphan, ok := dm.Get("dl_orphan_active")
	if !ok {
		t.Fatal("missing dl_orphan_active after restart")
	}
	if activeOrphan.Status != DownloadTaskCancelled || activeOrphan.SpeedBPS != 0 || activeOrphan.ETASec != 0 || !activeOrphan.Resumable || activeOrphan.BytesDone != 4096 || activeOrphan.Percent != 50 {
		t.Fatalf("unexpected normalized active orphan: %+v", activeOrphan)
	}

	queuedOrphan, ok := dm.Get("dl_orphan_queued")
	if !ok {
		t.Fatal("missing dl_orphan_queued after restart")
	}
	if queuedOrphan.Status != DownloadTaskCancelled || queuedOrphan.Resumable {
		t.Fatalf("unexpected normalized queued orphan: %+v", queuedOrphan)
	}

	// List should be newest-first among terminal tasks.
	list := dm.List()
	if len(list) != 3 || list[0].ID != "dl_orphan_queued" || list[1].ID != "dl_orphan_active" || list[2].ID != "dl_done_old" {
		t.Fatalf("unexpected List() ordering: %+v", list)
	}

	// ClearCompleted removes all 3 terminal tasks and cleans up orphan .part file.
	cleared := dm.ClearCompleted()
	if cleared != 3 {
		t.Fatalf("ClearCompleted() = %d, want 3", cleared)
	}
	if len(dm.List()) != 0 {
		t.Fatalf("expected empty List() after ClearCompleted()")
	}
	if _, err := os.Stat(filepath.Join(dlDir, "dl_orphan_active.part")); !os.IsNotExist(err) {
		t.Errorf("expected ClearCompleted to remove orphan .part file")
	}
}

func clearProxyEnvForTest(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
		"http_proxy", "https_proxy", "all_proxy", "no_proxy",
	} {
		t.Setenv(k, "")
	}
}

func TestDownloadManagerSSRFBlockingWhenLoopbackDisallowed(t *testing.T) {
	clearProxyEnvForTest(t)
	vault, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Production default: AllowLoopback = false.
	dmProd, err := NewDownloadManager(vault, DownloadManagerConfig{
		AllowLoopback: false,
	})
	if err != nil {
		t.Fatalf("NewDownloadManager prod: %v", err)
	}
	defer dmProd.Close()

	blockedURLs := []string{
		"http://127.0.0.1:8080/app.apk",
		"http://localhost:9000/app.apk",
		"http://[::1]:8080/app.apk",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.5/internal.apk",
		"http://172.16.0.10/internal.apk",
		"http://192.168.1.100/internal.apk",
		"http://metadata.google.internal/computeMetadata/v1/",
		"file:///etc/passwd",
		"ftp://example.com/app.apk",
		"https://user:pass@example.com/app.apk",
	}
	for _, u := range blockedURLs {
		if _, err := dmProd.Enqueue(DownloadEnqueueRequest{URL: u}); err == nil {
			t.Errorf("expected SSRF/scheme block for %q with AllowLoopback=false, got nil", u)
		}
	}

	// Redirect SSRF check: even when AllowLoopback=true permits the initial local
	// test server, redirecting to cloud metadata 169.254.169.254 MUST be blocked!
	baseURL, dialFn := startLocalDownloadTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/iam", http.StatusFound)
	}))
	dmLocal, err := NewDownloadManager(vault, DownloadManagerConfig{
		AllowLoopback: true,
		DialContext:   dialFn,
	})
	if err != nil {
		t.Fatalf("NewDownloadManager local: %v", err)
	}
	defer dmLocal.Close()

	// Metadata IP still rejected directly even with AllowLoopback=true.
	if _, err := dmLocal.Enqueue(DownloadEnqueueRequest{URL: "http://169.254.169.254/latest"}); err == nil {
		t.Errorf("expected metadata IP to stay blocked even when AllowLoopback=true")
	}

	task, err := dmLocal.Enqueue(DownloadEnqueueRequest{URL: baseURL + "/redir-ssrf"})
	if err != nil {
		t.Fatalf("Enqueue redirect test: %v", err)
	}
	failed := waitForDownloadStatus(t, dmLocal, task.ID, DownloadTaskFailed, 5*time.Second)
	if !strings.Contains(strings.ToLower(failed.Error), "ssrf") && !strings.Contains(strings.ToLower(failed.Error), "redirect") {
		t.Errorf("expected SSRF redirect block error, got %q", failed.Error)
	}

	// IPv6 link-local literals with zone IDs must be rejected immediately at enqueue time
	// (even with AllowLoopback=true).
	zoneURLs := []string{
		"http://[fe80::1%25en0]/payload.exe",
		"http://[fe80::1%25lo0]:8080/payload.exe",
		"http://[::1%25lo0]:8080/payload.exe",
	}
	for _, zu := range zoneURLs {
		if _, err := dmProd.Enqueue(DownloadEnqueueRequest{URL: zu}); err == nil {
			t.Errorf("expected prod enqueue SSRF block for IPv6 zone URL %q", zu)
		}
		if _, err := dmLocal.Enqueue(DownloadEnqueueRequest{URL: zu}); err == nil {
			t.Errorf("expected loopback-allowed enqueue SSRF block for IPv6 zone URL %q", zu)
		}
	}
}

func TestDownloadManagerCrossOriginRedirectStripsCustomHeaders(t *testing.T) {
	vault, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	var gotTargetAuth, gotTargetCustom, gotTargetUA string
	targetBase, targetDial := startLocalDownloadTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTargetAuth = r.Header.Get("Authorization")
		gotTargetCustom = r.Header.Get("X-Custom-Token")
		gotTargetUA = r.Header.Get("User-Agent")
		w.Header().Set("Content-Disposition", `attachment; filename="redirected.bin"`)
		_, _ = w.Write([]byte("redirected-payload-bytes"))
	}))

	var gotOrigCustom string
	origBase, origDial := startLocalDownloadTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotOrigCustom = r.Header.Get("X-Custom-Token")
		http.Redirect(w, r, targetBase+"/artifact.bin", http.StatusFound)
	}))

	// Route each host:port to its corresponding pipe dialer if in sandbox mode.
	var combinedDial func(context.Context, string, string) (net.Conn, error)
	if origDial != nil || targetDial != nil {
		origHost := strings.TrimPrefix(origBase, "http://")
		targetHost := strings.TrimPrefix(targetBase, "http://")
		combinedDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			switch addr {
			case origHost:
				if origDial != nil {
					return origDial(ctx, network, addr)
				}
			case targetHost:
				if targetDial != nil {
					return targetDial(ctx, network, addr)
				}
			}
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
	}

	dm, err := NewDownloadManager(vault, DownloadManagerConfig{
		AllowLoopback: true,
		DialContext:   combinedDial,
	})
	if err != nil {
		t.Fatalf("NewDownloadManager: %v", err)
	}
	defer dm.Close()

	autoImportFalse := false
	task, err := dm.Enqueue(DownloadEnqueueRequest{
		URL: origBase + "/start",
		Headers: map[string]string{
			"Authorization":  "Bearer secret-origin-token",
			"X-Custom-Token": "top-secret-header",
		},
		AutoImport: &autoImportFalse,
	})
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	done := waitForDownloadStatus(t, dm, task.ID, DownloadTaskCompleted, 5*time.Second)
	if done.FilePath == "" {
		t.Fatal("expected completed FilePath")
	}
	if gotOrigCustom != "top-secret-header" {
		t.Errorf("origin request X-Custom-Token = %q, want top-secret-header", gotOrigCustom)
	}
	if gotTargetAuth != "" {
		t.Errorf("cross-origin redirect leaked Authorization = %q", gotTargetAuth)
	}
	if gotTargetCustom != "" {
		t.Errorf("cross-origin redirect leaked X-Custom-Token = %q", gotTargetCustom)
	}
	if gotTargetUA == "" {
		t.Errorf("expected default User-Agent preserved after cross-origin redirect")
	}
}

func TestDownloadManagerAutoImportFailureCleansUpFinalFile(t *testing.T) {
	baseDir := t.TempDir()
	vault, err := NewManager(baseDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Create a regular file where vault's "desktop" platform directory would be created
	// so vault.ImportLocal fails after DownloadManager renames .part -> finalPath.
	blockerPath := filepath.Join(baseDir, "packages", PlatformDesktop)
	if err := os.RemoveAll(blockerPath); err != nil {
		t.Fatalf("remove blockerPath: %v", err)
	}
	if err := os.WriteFile(blockerPath, []byte("blocker"), 0o600); err != nil {
		t.Fatalf("create blocker file: %v", err)
	}

	baseURL, dialFn := startLocalDownloadTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Disposition", `attachment; filename="orphan-check.exe"`)
		_, _ = w.Write([]byte("MZ-dummy-payload-bytes"))
	}))

	dm, err := NewDownloadManager(vault, DownloadManagerConfig{
		AllowLoopback: true,
		DialContext:   dialFn,
	})
	if err != nil {
		t.Fatalf("NewDownloadManager: %v", err)
	}
	defer dm.Close()

	autoImport := true
	task, err := dm.Enqueue(DownloadEnqueueRequest{
		URL:        baseURL + "/orphan-check.exe",
		AutoImport: &autoImport,
	})
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	failed := waitForDownloadStatus(t, dm, task.ID, DownloadTaskFailed, 5*time.Second)
	if !strings.Contains(strings.ToLower(failed.Error), "auto-import") {
		t.Errorf("expected auto-import failure error, got %q", failed.Error)
	}
	// Verify no orphaned finalPath or .part file remains in downloads directory.
	entries, err := os.ReadDir(dm.downloadsDir)
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("ReadDir downloadsDir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), task.ID) {
			t.Errorf("found orphaned download file after auto-import failure: %s", e.Name())
		}
	}
}

func TestDownloadManagerOutboundProxyRoutingSSRFAndSelfLoopGuard(t *testing.T) {
	clearProxyEnvForTest(t)

	apkBytes, apkSHA := buildSyntheticTestAPK(t, 24*1024)
	var proxyHits atomic.Int32
	var lastProxiedTarget atomic.Value

	proxySrvURL, proxyDialFn := startLocalDownloadTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		lastProxiedTarget.Store(r.URL.String())

		switch r.URL.Path {
		case "/releases/sample.apk":
			w.Header().Set("Content-Type", "application/vnd.android.package-archive")
			w.Header().Set("Content-Disposition", `attachment; filename="proxied_sample.apk"`)
			w.Header().Set("Content-Length", strconv.Itoa(len(apkBytes)))
			_, _ = w.Write(apkBytes)
		case "/redir-to-loopback":
			http.Redirect(w, r, "http://127.0.0.1:8080/internal-admin.apk", http.StatusFound)
		case "/redir-to-metadata":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/iam", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	proxyAddr := strings.TrimPrefix(proxySrvURL, "http://")

	vault, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// 1. Production AllowLoopback=false with explicit local ProxyURL (e.g. Clash/Surge on 127.0.0.1:port):
	//    public-looking destination routes cleanly through proxy and auto-imports into Vault!
	dm, err := NewDownloadManager(vault, DownloadManagerConfig{
		AllowLoopback: false,
		ProxyURL:      proxySrvURL,
		DialContext:   proxyDialFn,
	})
	if err != nil {
		t.Fatalf("NewDownloadManager(proxy): %v", err)
	}
	defer dm.Close()

	task, err := dm.Enqueue(DownloadEnqueueRequest{
		URL:            "http://downloads.example.test/releases/sample.apk",
		ExpectedSHA256: apkSHA,
	})
	if err != nil {
		t.Fatalf("Enqueue(public via proxy): %v", err)
	}
	done := waitForDownloadStatus(t, dm, task.ID, DownloadTaskCompleted, 5*time.Second)
	if done.SHA256 != apkSHA || done.PackageID == "" || done.Filename != "proxied_sample.apk" {
		t.Fatalf("unexpected proxied download result: %+v", done)
	}
	if proxyHits.Load() < 1 {
		t.Fatalf("expected outbound proxy to receive request, hits=%d", proxyHits.Load())
	}
	if gotTarget, _ := lastProxiedTarget.Load().(string); !strings.Contains(gotTarget, "downloads.example.test/releases/sample.apk") {
		t.Fatalf("proxy received unexpected target URL %q", gotTarget)
	}

	// 2. Destination SSRF URLs MUST STILL be rejected even when an outbound proxy is configured!
	hitsBefore := proxyHits.Load()
	for _, forbidden := range []string{
		"http://127.0.0.1:8080/secret.apk",
		"http://localhost:9000/secret.apk",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.5/internal.apk",
		"http://192.168.1.20/router.bin",
		"http://[fe80::1%25en0]/linklocal.apk",
		"http://127.1/secret.apk",
		"http://2130706433/secret.apk",
		"http://0x7f000001/secret.apk",
		"http://0177.0.0.1/secret.apk",
		"http://0x7f.1/secret.apk",
		"http://127.0.0.1./secret.apk",
	} {
		if _, err := dm.Enqueue(DownloadEnqueueRequest{URL: forbidden}); err == nil {
			t.Errorf("expected SSRF rejection for %q even with ProxyURL configured", forbidden)
		}
	}
	// Also test RoundTrip directly (defense-in-depth bypassing Enqueue).
	rt, closeIdle := newSafeOutboundTransport(false, proxySrvURL, proxyDialFn)
	defer closeIdle()
	for _, bypassURL := range []string{
		"http://127.0.0.1:8080/bypass.apk",
		"http://127.1/bypass.apk",
		"http://2130706433/bypass.apk",
		"http://0x7f000001/bypass.apk",
		"http://0177.0.0.1/bypass.apk",
	} {
		directLoopbackReq, _ := http.NewRequest(http.MethodGet, bypassURL, nil)
		if _, err := rt.RoundTrip(directLoopbackReq); err == nil {
			t.Fatalf("expected safeOutboundRoundTripper.RoundTrip to reject %q even with ProxyURL set", bypassURL)
		}
	}
	if proxyHits.Load() != hitsBefore {
		t.Fatalf("SSRF destination leaked to proxy: hits went %d -> %d", hitsBefore, proxyHits.Load())
	}

	// 3. Redirect from public host to loopback or cloud metadata MUST STILL be blocked over proxy!
	for _, redirPath := range []string{"/redir-to-loopback", "/redir-to-metadata"} {
		redirTask, err := dm.Enqueue(DownloadEnqueueRequest{
			URL: "http://downloads.example.test" + redirPath,
		})
		if err != nil {
			t.Fatalf("Enqueue(%s): %v", redirPath, err)
		}
		failed := waitForDownloadStatus(t, dm, redirTask.ID, DownloadTaskFailed, 5*time.Second)
		lowErr := strings.ToLower(failed.Error)
		if !strings.Contains(lowErr, "ssrf") && !strings.Contains(lowErr, "redirect") {
			t.Fatalf("expected SSRF/redirect block for %s, got %q", redirPath, failed.Error)
		}
	}

	// 4. Environment HTTP_PROXY & ALL_PROXY routing + NO_PROXY bypass + CAP self-proxy loop protection.
	t.Run("env_proxy_and_self_proxy_loop_guard", func(t *testing.T) {
		clearProxyEnvForTest(t)
		t.Setenv("HTTP_PROXY", proxySrvURL)

		envRT, envClose := newSafeOutboundTransportWithConfig(safeOutboundTransportConfig{
			AllowLoopback: false,
			DialContext:   proxyDialFn,
		})
		defer envClose()

		reqPub, _ := http.NewRequest(http.MethodGet, "http://downloads.example.test/releases/sample.apk", nil)
		resolved, err := envRT.resolveProxy(reqPub)
		if err != nil || resolved == nil || resolved.Host != proxyAddr {
			t.Fatalf("resolveProxy(HTTP_PROXY) = (%v, %v), want host %q", resolved, err, proxyAddr)
		}

		// Self-proxy loop: if proxy points to CAP's own MITM listener port (e.g. 0.0.0.0:<port>), ignore it!
		_, proxyPort, _ := net.SplitHostPort(proxyAddr)
		selfRT, selfClose := newSafeOutboundTransportWithConfig(safeOutboundTransportConfig{
			AllowLoopback:  false,
			SelfProxyAddrs: []string{"0.0.0.0:" + proxyPort},
			DialContext:    proxyDialFn,
		})
		defer selfClose()
		selfResolved, err := selfRT.resolveProxy(reqPub)
		if err != nil || selfResolved != nil {
			t.Fatalf("expected self-proxy loop to be ignored (nil), got (%v, %v)", selfResolved, err)
		}

		// ALL_PROXY fallback works when HTTP_PROXY/HTTPS_PROXY are unset.
		clearProxyEnvForTest(t)
		t.Setenv("ALL_PROXY", "socks5://127.0.0.1:7890")
		allReq, _ := http.NewRequest(http.MethodGet, "https://search.f-droid.org/api/search_apps?q=termux", nil)
		allResolved, err := envRT.resolveProxy(allReq)
		if err != nil || allResolved == nil || allResolved.Scheme != "socks5" || allResolved.Host != "127.0.0.1:7890" {
			t.Fatalf("resolveProxy(ALL_PROXY) = (%v, %v), want socks5://127.0.0.1:7890", allResolved, err)
		}

		// NO_PROXY bypasses matching hosts cleanly.
		t.Setenv("NO_PROXY", ".f-droid.org,10.0.0.0/8")
		bypassed, err := envRT.resolveProxy(allReq)
		if err != nil || bypassed != nil {
			t.Fatalf("expected NO_PROXY=.f-droid.org to bypass proxy, got (%v, %v)", bypassed, err)
		}
	})
}

func TestValidateDownloadURLRejectsNonCanonicalNumericIPv4(t *testing.T) {
	blocked := []string{
		"http://127.1/pkg.apk",
		"http://127.0.1/pkg.apk",
		"http://2130706433/pkg.apk",
		"http://0x7f000001/pkg.apk",
		"http://0X7F000001/pkg.apk",
		"http://0177.0.0.1/pkg.apk",
		"http://0x7f.0.0.1/pkg.apk",
		"http://0xa9fea9fe/latest/meta-data/",
		"http://127.0.0.1./pkg.apk",
	}
	for _, raw := range blocked {
		if _, err := ValidateDownloadURL(raw, false); err == nil {
			t.Errorf("ValidateDownloadURL(%q, false) = nil, want SSRF error", raw)
		}
	}

	allowed := []string{
		"https://8.8.8.8/release.apk",
		"https://123.example.com/release.apk",
		"https://1.2.cdn.f-droid.org/repo/app.apk",
	}
	for _, raw := range allowed {
		if _, err := ValidateDownloadURL(raw, false); err != nil {
			t.Errorf("ValidateDownloadURL(%q, false) unexpected error: %v", raw, err)
		}
	}
}
