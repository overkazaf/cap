package pkgvault

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/overkazaf/cap/internal/fsutil"
)

// DownloadTaskStatus describes the lifecycle state of a managed package download.
type DownloadTaskStatus string

const (
	DownloadTaskQueued      DownloadTaskStatus = "queued"
	DownloadTaskDownloading DownloadTaskStatus = "downloading"
	DownloadTaskCompleted   DownloadTaskStatus = "completed"
	DownloadTaskFailed      DownloadTaskStatus = "failed"
	DownloadTaskCancelled   DownloadTaskStatus = "cancelled"
)

const (
	downloadsStateFileName             = "downloads.json"
	downloadsStateSchemaVersion        = 1
	defaultDownloadManagerConcurrency  = 2
	maxDownloadManagerConcurrency      = 8
	DefaultDownloadManagerMaxBytes     = int64(2) << 30 // 2 GiB
	defaultDownloadProgressInterval    = 200 * time.Millisecond
	downloadManagerUserAgent           = "CAP-PackageDownloadManager/1.0"
	downloadManagerStreamBufSize       = 32 * 1024
	downloadManagerConnectTimeout      = 15 * time.Second
	downloadManagerResponseHeadTimeout = 30 * time.Second
)

// Non-public special-purpose IP prefixes blocked by DownloadManager SSRF validation.
var downloadBlockedPrefixes = mustParseDownloadPrefixes(
	"0.0.0.0/8",       // "This" network (RFC 1122)
	"10.0.0.0/8",      // RFC 1918 private
	"100.64.0.0/10",   // CGNAT / Shared Address Space (includes 100.100.100.200 metadata)
	"127.0.0.0/8",     // Loopback
	"169.254.0.0/16",  // Link-local & cloud metadata (AWS/GCP/Azure 169.254.169.254)
	"172.16.0.0/12",   // RFC 1918 private
	"192.0.0.0/24",    // IETF Protocol Assignments
	"192.0.2.0/24",    // TEST-NET-1
	"192.88.99.0/24",  // 6to4 Relay Anycast
	"192.168.0.0/16",  // RFC 1918 private
	"198.18.0.0/15",   // Benchmarking
	"198.51.100.0/24", // TEST-NET-2
	"203.0.113.0/24",  // TEST-NET-3
	"224.0.0.0/4",     // Multicast
	"240.0.0.0/4",     // Reserved / Broadcast
	"::/128",          // Unspecified
	"::1/128",         // Loopback
	"64:ff9b::/96",    // NAT64 well-known
	"64:ff9b:1::/48",  // NAT64 local-use
	"100::/64",        // Discard-Only
	"2001::/32",       // Teredo
	"2001:db8::/32",   // Documentation
	"2002::/16",       // 6to4
	"fc00::/7",        // Unique Local Address (includes fd00:ec2::254)
	"fe80::/10",       // Link-local unicast
	"ff00::/8",        // Multicast
)

func mustParseDownloadPrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, s := range cidrs {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// DownloadEnqueueRequest configures DownloadManager.Enqueue.
// AutoImport defaults to true when nil.
type DownloadEnqueueRequest struct {
	URL            string            `json:"url"`
	Filename       string            `json:"filename,omitempty"`
	Platform       string            `json:"platform,omitempty"`
	Category       string            `json:"category,omitempty"`
	ExpectedSHA256 string            `json:"expected_sha256,omitempty"`
	AutoImport     *bool             `json:"auto_import,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
}

// DownloadTask represents one queued, active, or historical package download.
type DownloadTask struct {
	ID             string             `json:"id"`
	URL            string             `json:"url"`
	FinalURL       string             `json:"final_url,omitempty"`
	Filename       string             `json:"filename"`
	Platform       string             `json:"platform,omitempty"`
	Category       string             `json:"category,omitempty"`
	Status         DownloadTaskStatus `json:"status"`
	BytesDone      int64              `json:"bytes_done"`
	TotalBytes     int64              `json:"total_bytes"`
	Percent        float64            `json:"percent"`
	SpeedBPS       int64              `json:"speed_bps"`
	ETASec         int64              `json:"eta_sec"`
	Resumable      bool               `json:"resumable"`
	SHA256         string             `json:"sha256,omitempty"`
	ExpectedSHA256 string             `json:"expected_sha256,omitempty"`
	FilePath       string             `json:"file_path,omitempty"`
	PackageID      string             `json:"package_id,omitempty"`
	AutoImport     bool               `json:"auto_import"`
	Error          string             `json:"error,omitempty"`
	CreatedAt      string             `json:"created_at"`
	UpdatedAt      string             `json:"updated_at"`
	CompletedAt    string             `json:"completed_at,omitempty"`
}

// DownloadManagerConfig configures a DownloadManager instance.
type DownloadManagerConfig struct {
	MaxConcurrency   int
	MaxBytes         int64
	AllowLoopback    bool
	OnProgress       func(DownloadTask)
	ProgressInterval time.Duration
	DialContext      func(ctx context.Context, network, addr string) (net.Conn, error)
}

type persistedDownloadsState struct {
	Version int            `json:"version"`
	Tasks   []DownloadTask `json:"tasks"`
}

type downloadEntry struct {
	task             DownloadTask
	customFilename   bool
	explicitPlatform bool
	headers          map[string]string // kept in memory only; never persisted to downloads.json
	cancel           context.CancelFunc
	cancelRequested  bool
	removed          bool
	deleteFileOnExit bool
	running          bool
	doneCh           chan struct{}
}

// DownloadManager coordinates concurrent, resumable, SSRF-hardened package
// downloads with streaming SHA-256 verification, atomic persistence under
// <vaultDir>/downloads.json, throttled live progress callbacks, and automatic
// Package Vault import on completion.
type DownloadManager struct {
	vault            *Manager
	downloadsDir     string
	statePath        string
	maxConcurrency   int
	maxBytes         int64
	allowLoopback    bool
	progressInterval time.Duration
	dialContext      func(ctx context.Context, network, addr string) (net.Conn, error)

	fileMu sync.Mutex // lock order: ALWAYS acquire fileMu before mu
	mu     sync.Mutex

	onProgress func(DownloadTask)
	tasks      map[string]*downloadEntry
	queue      []string
	closed     bool

	baseCtx    context.Context
	baseCancel context.CancelFunc
	wakeCh     chan struct{}
	wg         sync.WaitGroup
}

// NewDownloadManager creates a DownloadManager backed by vault, loading and
// normalizing persisted history from <vaultDir>/downloads.json and starting
// its bounded worker pool.
func NewDownloadManager(vault *Manager, cfg DownloadManagerConfig) (*DownloadManager, error) {
	if vault == nil {
		return nil, errors.New("pkgvault: vault manager is required")
	}

	maxConc := cfg.MaxConcurrency
	if maxConc <= 0 {
		maxConc = defaultDownloadManagerConcurrency
	}
	if maxConc > maxDownloadManagerConcurrency {
		maxConc = maxDownloadManagerConcurrency
	}
	maxBytes := cfg.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultDownloadManagerMaxBytes
	}
	progressInterval := cfg.ProgressInterval
	if progressInterval <= 0 {
		progressInterval = defaultDownloadProgressInterval
	}

	vaultDir := vault.VaultDir()
	downloadsDir := filepath.Join(vaultDir, "downloads")
	if err := os.MkdirAll(downloadsDir, 0o700); err != nil {
		return nil, fmt.Errorf("pkgvault: create downloads directory: %w", err)
	}

	baseCtx, baseCancel := context.WithCancel(context.Background())
	dm := &DownloadManager{
		vault:            vault,
		downloadsDir:     downloadsDir,
		statePath:        filepath.Join(vaultDir, downloadsStateFileName),
		maxConcurrency:   maxConc,
		maxBytes:         maxBytes,
		allowLoopback:    cfg.AllowLoopback,
		progressInterval: progressInterval,
		dialContext:      cfg.DialContext,
		onProgress:       cfg.OnProgress,
		tasks:            make(map[string]*downloadEntry),
		baseCtx:          baseCtx,
		baseCancel:       baseCancel,
		wakeCh:           make(chan struct{}, maxConc+1),
	}

	if err := dm.loadState(); err != nil {
		baseCancel()
		return nil, err
	}

	for i := 0; i < dm.maxConcurrency; i++ {
		dm.wg.Add(1)
		go dm.workerLoop()
	}

	return dm, nil
}

// SetOnProgress updates the progress callback invoked on status transitions
// and throttled byte updates.
func (dm *DownloadManager) SetOnProgress(fn func(DownloadTask)) {
	dm.mu.Lock()
	dm.onProgress = fn
	dm.mu.Unlock()
}

// StatePath returns the absolute path to downloads.json.
func (dm *DownloadManager) StatePath() string {
	return dm.statePath
}

// DownloadsDir returns the absolute path to <vaultDir>/downloads.
func (dm *DownloadManager) DownloadsDir() string {
	return dm.downloadsDir
}

// Close cancels all active downloads cleanly, waits for all workers to finish,
// and flushes final persisted state.
func (dm *DownloadManager) Close() {
	dm.mu.Lock()
	if dm.closed {
		dm.mu.Unlock()
		return
	}
	dm.closed = true
	now := nowRFC3339()

	dm.queue = nil
	for _, entry := range dm.tasks {
		if entry.task.Status == DownloadTaskQueued {
			entry.task.Status = DownloadTaskCancelled
			entry.task.SpeedBPS = 0
			entry.task.ETASec = 0
			entry.task.Resumable = dm.partFileSize(entry.task.ID) > 0
			entry.task.UpdatedAt = now
		} else if entry.task.Status == DownloadTaskDownloading {
			entry.cancelRequested = true
			if entry.cancel != nil {
				entry.cancel()
			}
		}
	}
	dm.mu.Unlock()

	dm.baseCancel()
	dm.wg.Wait()
	_ = dm.persistState()
}

// Enqueue validates req, persists a new queued DownloadTask, wakes the worker
// pool, and returns a snapshot of the queued task.
func (dm *DownloadManager) Enqueue(req DownloadEnqueueRequest) (*DownloadTask, error) {
	parsedURL, err := ValidateDownloadURL(req.URL, dm.allowLoopback)
	if err != nil {
		return nil, err
	}

	expectedHash, err := validateExpectedSHA256(req.ExpectedSHA256)
	if err != nil {
		return nil, err
	}

	category, err := normalizeCategory(req.Category, false)
	if err != nil {
		return nil, err
	}

	normPlatform, explicitPlatform, err := normalizeDownloadPlatform(req.Platform)
	if err != nil {
		return nil, err
	}

	autoImport := true
	if req.AutoImport != nil {
		autoImport = *req.AutoImport
	}

	customFilename := false
	filename := strings.TrimSpace(req.Filename)
	if filename != "" {
		filename = sanitizeFilename(filename)
		customFilename = true
	} else {
		filename = filenameFromURLPath(parsedURL.Path)
	}

	if normPlatform == "" {
		normPlatform = inferDownloadPlatform(filename, parsedURL.Path)
	}

	headers := sanitizeDownloadHeaders(req.Headers)

	id, err := generateDownloadTaskID()
	if err != nil {
		return nil, err
	}

	now := nowRFC3339()
	task := DownloadTask{
		ID:             id,
		URL:            parsedURL.String(),
		Filename:       filename,
		Platform:       normPlatform,
		Category:       category,
		Status:         DownloadTaskQueued,
		ExpectedSHA256: expectedHash,
		AutoImport:     autoImport,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	dm.mu.Lock()
	if dm.closed {
		dm.mu.Unlock()
		return nil, errors.New("pkgvault: download manager is closed")
	}
	dm.tasks[id] = &downloadEntry{
		task:             task,
		customFilename:   customFilename,
		explicitPlatform: explicitPlatform,
		headers:          headers,
	}
	dm.queue = append(dm.queue, id)
	dm.mu.Unlock()

	if err := dm.persistState(); err != nil {
		dm.mu.Lock()
		delete(dm.tasks, id)
		dm.removeFromQueueLocked(id)
		dm.mu.Unlock()
		return nil, err
	}

	dm.emitProgress(task)
	dm.signalWake()

	cp := task
	return &cp, nil
}

// List returns snapshots of all tracked download tasks with active downloads
// prioritized (downloading, then queued) followed by terminal tasks, newest first.
func (dm *DownloadManager) List() []DownloadTask {
	dm.mu.Lock()
	out := make([]DownloadTask, 0, len(dm.tasks))
	for _, entry := range dm.tasks {
		out = append(out, entry.task)
	}
	dm.mu.Unlock()

	sortDownloadTasks(out)
	return out
}

// Get returns a snapshot of the task with the given ID, if present.
func (dm *DownloadManager) Get(id string) (*DownloadTask, bool) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, false
	}
	dm.mu.Lock()
	entry, ok := dm.tasks[id]
	if !ok {
		dm.mu.Unlock()
		return nil, false
	}
	cp := entry.task
	dm.mu.Unlock()
	return &cp, true
}

// Cancel cancels an active or queued download task, preserving any `.part` file
// on disk so the task can be resumed later via Retry.
func (dm *DownloadManager) Cancel(id string) bool {
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}

	var (
		cancelFn   context.CancelFunc
		emitSnap   DownloadTask
		shouldEmit bool
		persistNow bool
	)

	dm.mu.Lock()
	entry, ok := dm.tasks[id]
	if !ok {
		dm.mu.Unlock()
		return false
	}

	switch entry.task.Status {
	case DownloadTaskQueued:
		dm.removeFromQueueLocked(id)
		entry.task.Status = DownloadTaskCancelled
		entry.task.SpeedBPS = 0
		entry.task.ETASec = 0
		entry.task.Resumable = dm.partFileSize(id) > 0
		entry.task.UpdatedAt = nowRFC3339()
		emitSnap = entry.task
		shouldEmit = true
		persistNow = true
	case DownloadTaskDownloading:
		entry.cancelRequested = true
		entry.task.Status = DownloadTaskCancelled
		entry.task.SpeedBPS = 0
		entry.task.ETASec = 0
		entry.task.UpdatedAt = nowRFC3339()
		cancelFn = entry.cancel
	default:
		dm.mu.Unlock()
		return false
	}
	dm.mu.Unlock()

	if cancelFn != nil {
		cancelFn()
	}
	if persistNow {
		_ = dm.persistState()
	}
	if shouldEmit {
		dm.emitProgress(emitSnap)
	}
	return true
}

// Retry resets a failed or cancelled task back to queued. If a non-empty `.part`
// file exists on disk, the worker will send a `Range: bytes=<offset>-` header
// and resume seamlessly when the server returns `206 Partial Content`.
func (dm *DownloadManager) Retry(id string) (*DownloadTask, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, errors.New("pkgvault: download id is required")
	}

	// If the task was just cancelled and its worker goroutine is still closing
	// the .part file handle, wait outside dm.mu so there is zero file race.
	dm.mu.Lock()
	if dm.closed {
		dm.mu.Unlock()
		return nil, errors.New("pkgvault: download manager is closed")
	}
	entry, ok := dm.tasks[id]
	if !ok {
		dm.mu.Unlock()
		return nil, fmt.Errorf("pkgvault: download task %q not found", id)
	}
	if entry.task.Status != DownloadTaskFailed && entry.task.Status != DownloadTaskCancelled {
		st := entry.task.Status
		dm.mu.Unlock()
		return nil, fmt.Errorf("pkgvault: cannot retry download task %q in status %q", id, st)
	}
	var waitCh chan struct{}
	if entry.running && entry.doneCh != nil {
		waitCh = entry.doneCh
	}
	dm.mu.Unlock()

	if waitCh != nil {
		<-waitCh
	}

	dm.mu.Lock()
	if dm.closed {
		dm.mu.Unlock()
		return nil, errors.New("pkgvault: download manager is closed")
	}
	entry, ok = dm.tasks[id]
	if !ok {
		dm.mu.Unlock()
		return nil, fmt.Errorf("pkgvault: download task %q not found", id)
	}
	if entry.task.Status != DownloadTaskFailed && entry.task.Status != DownloadTaskCancelled {
		st := entry.task.Status
		dm.mu.Unlock()
		return nil, fmt.Errorf("pkgvault: cannot retry download task %q in status %q", id, st)
	}

	if _, err := ValidateDownloadURL(entry.task.URL, dm.allowLoopback); err != nil {
		dm.mu.Unlock()
		return nil, err
	}

	partSize := dm.partFileSize(id)
	entry.cancelRequested = false
	entry.task.Status = DownloadTaskQueued
	entry.task.Error = ""
	entry.task.SpeedBPS = 0
	entry.task.ETASec = 0
	entry.task.CompletedAt = ""
	entry.task.BytesDone = partSize
	entry.task.Resumable = partSize > 0
	if entry.task.TotalBytes > 0 {
		entry.task.Percent = calcPercent(partSize, entry.task.TotalBytes)
	} else {
		entry.task.Percent = 0
	}
	entry.task.UpdatedAt = nowRFC3339()

	dm.removeFromQueueLocked(id)
	dm.queue = append(dm.queue, id)
	snap := entry.task
	dm.mu.Unlock()

	if err := dm.persistState(); err != nil {
		return nil, err
	}
	dm.emitProgress(snap)
	dm.signalWake()

	return &snap, nil
}

// Remove cancels the task if running, removes it from history, cleans up its
// `.part` file, and deletes the completed downloaded file when deleteFile is
// true and the path is verified safely inside the vault directory.
func (dm *DownloadManager) Remove(id string, deleteFile bool) bool {
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}

	var (
		cancelFn context.CancelFunc
		running  bool
		filePath string
		partPath = dm.partFilePath(id)
	)

	dm.mu.Lock()
	entry, ok := dm.tasks[id]
	if !ok {
		dm.mu.Unlock()
		return false
	}
	entry.removed = true
	entry.deleteFileOnExit = deleteFile
	entry.cancelRequested = true
	running = entry.running
	cancelFn = entry.cancel
	filePath = entry.task.FilePath
	delete(dm.tasks, id)
	dm.removeFromQueueLocked(id)
	dm.mu.Unlock()

	if cancelFn != nil {
		cancelFn()
	}

	_ = dm.persistState()

	if !running {
		_ = os.Remove(partPath)
		if deleteFile && filePath != "" && dm.isSafeDeletePath(filePath) {
			_ = os.Remove(filepath.Clean(filePath))
		}
	}
	return true
}

// ClearCompleted removes all terminal tasks (completed, failed, cancelled) from
// history, cleans up leftover `.part` files for removed cancelled/failed tasks,
// and returns the number of removed entries.
func (dm *DownloadManager) ClearCompleted() int {
	var removedPartPaths []string

	dm.mu.Lock()
	removed := 0
	for id, entry := range dm.tasks {
		switch entry.task.Status {
		case DownloadTaskCompleted, DownloadTaskFailed, DownloadTaskCancelled:
			if !entry.running {
				removedPartPaths = append(removedPartPaths, dm.partFilePath(id))
			} else {
				entry.removed = true
			}
			delete(dm.tasks, id)
			removed++
		}
	}
	dm.mu.Unlock()

	if removed == 0 {
		return 0
	}

	for _, p := range removedPartPaths {
		_ = os.Remove(p)
	}
	_ = dm.persistState()
	return removed
}

// --- Worker Pool & Download Execution ---------------------------------------

func (dm *DownloadManager) signalWake() {
	select {
	case dm.wakeCh <- struct{}{}:
	default:
	}
}

func (dm *DownloadManager) workerLoop() {
	defer dm.wg.Done()
	for {
		entry, taskCtx := dm.dequeueNext()
		if entry != nil {
			dm.runDownload(entry, taskCtx)
			continue
		}

		select {
		case <-dm.baseCtx.Done():
			return
		case <-dm.wakeCh:
		}
	}
}

func (dm *DownloadManager) dequeueNext() (*downloadEntry, context.Context) {
	dm.mu.Lock()
	defer dm.mu.Unlock()

	for len(dm.queue) > 0 {
		if dm.closed {
			return nil, nil
		}
		id := dm.queue[0]
		dm.queue = dm.queue[1:]

		entry, ok := dm.tasks[id]
		if !ok || entry.removed || entry.task.Status != DownloadTaskQueued {
			continue
		}

		taskCtx, cancel := context.WithCancel(dm.baseCtx)
		entry.cancel = cancel
		entry.cancelRequested = false
		entry.running = true
		entry.doneCh = make(chan struct{})
		entry.task.Status = DownloadTaskDownloading
		entry.task.Error = ""
		entry.task.SpeedBPS = 0
		entry.task.ETASec = 0
		entry.task.UpdatedAt = nowRFC3339()

		if len(dm.queue) > 0 {
			dm.signalWake()
		}
		return entry, taskCtx
	}
	return nil, nil
}

func (dm *DownloadManager) runDownload(entry *downloadEntry, taskCtx context.Context) {
	dm.mu.Lock()
	id := entry.task.ID
	rawURL := entry.task.URL
	customFilename := entry.customFilename
	explicitPlatform := entry.explicitPlatform
	initialFilename := entry.task.Filename
	expectedSHA := entry.task.ExpectedSHA256
	autoImport := entry.task.AutoImport
	taskPlatform := entry.task.Platform
	taskCategory := entry.task.Category
	headers := make(map[string]string, len(entry.headers))
	for k, v := range entry.headers {
		headers[k] = v
	}
	doneCh := entry.doneCh
	cancelFn := entry.cancel
	alreadyCancelled := entry.cancelRequested || entry.removed
	startSnap := entry.task
	dm.mu.Unlock()

	partPath := dm.partFilePath(id)
	defer func() {
		if cancelFn != nil {
			cancelFn()
		}
		dm.mu.Lock()
		entry.running = false
		entry.cancel = nil
		wasRemoved := entry.removed
		deleteFile := entry.deleteFileOnExit
		fp := entry.task.FilePath
		dm.mu.Unlock()

		if wasRemoved {
			_ = os.Remove(partPath)
			if deleteFile && fp != "" && dm.isSafeDeletePath(fp) {
				_ = os.Remove(filepath.Clean(fp))
			}
		}
		close(doneCh)
	}()

	if alreadyCancelled || taskCtx.Err() != nil {
		partSize := dm.partFileSize(id)
		dm.mu.Lock()
		if !entry.removed {
			entry.task.Status = DownloadTaskCancelled
			entry.task.SpeedBPS = 0
			entry.task.ETASec = 0
			entry.task.BytesDone = partSize
			entry.task.Resumable = partSize > 0
			entry.task.UpdatedAt = nowRFC3339()
			snap := entry.task
			dm.mu.Unlock()
			_ = dm.persistState()
			dm.emitProgress(snap)
			return
		}
		dm.mu.Unlock()
		return
	}

	_ = dm.persistState()
	dm.emitProgress(startSnap)

	failTask := func(errMsg string, keepPart bool) {
		if !keepPart {
			_ = os.Remove(partPath)
		}
		partSize := dm.partFileSize(id)
		dm.mu.Lock()
		if entry.removed {
			dm.mu.Unlock()
			return
		}
		if entry.cancelRequested || taskCtx.Err() != nil {
			entry.task.Status = DownloadTaskCancelled
			entry.task.Error = ""
			entry.task.SpeedBPS = 0
			entry.task.ETASec = 0
			entry.task.BytesDone = partSize
			entry.task.Resumable = partSize > 0
			if entry.task.TotalBytes > 0 {
				entry.task.Percent = calcPercent(partSize, entry.task.TotalBytes)
			}
			entry.task.UpdatedAt = nowRFC3339()
			snap := entry.task
			dm.mu.Unlock()
			_ = dm.persistState()
			dm.emitProgress(snap)
			return
		}
		entry.task.Status = DownloadTaskFailed
		entry.task.Error = errMsg
		entry.task.SpeedBPS = 0
		entry.task.ETASec = 0
		entry.task.BytesDone = partSize
		entry.task.Resumable = keepPart && partSize > 0
		if entry.task.TotalBytes > 0 {
			entry.task.Percent = calcPercent(partSize, entry.task.TotalBytes)
		}
		entry.task.UpdatedAt = nowRFC3339()
		snap := entry.task
		dm.mu.Unlock()
		_ = dm.persistState()
		dm.emitProgress(snap)
	}

	cancelTask := func(downloaded, total int64, serverForbidsRange bool) {
		dm.mu.Lock()
		if entry.removed {
			dm.mu.Unlock()
			return
		}
		entry.task.Status = DownloadTaskCancelled
		entry.task.Error = ""
		entry.task.BytesDone = downloaded
		if total > 0 {
			entry.task.TotalBytes = total
			entry.task.Percent = calcPercent(downloaded, total)
		}
		entry.task.SpeedBPS = 0
		entry.task.ETASec = 0
		entry.task.Resumable = downloaded > 0 && !serverForbidsRange
		entry.task.UpdatedAt = nowRFC3339()
		snap := entry.task
		dm.mu.Unlock()
		_ = dm.persistState()
		dm.emitProgress(snap)
	}

	parsedURL, err := ValidateDownloadURL(rawURL, dm.allowLoopback)
	if err != nil {
		failTask(err.Error(), false)
		return
	}

	httpClient, closeIdle := dm.buildHTTPClient(headers)
	defer closeIdle()

	resumeOffset := dm.partFileSize(id)
	if resumeOffset > dm.maxBytes {
		_ = os.Remove(partPath)
		resumeOffset = 0
	}

	var resp *http.Response
	for attempt := 0; attempt < 2; attempt++ {
		httpReq, reqErr := http.NewRequestWithContext(taskCtx, http.MethodGet, parsedURL.String(), nil)
		if reqErr != nil {
			failTask(fmt.Sprintf("build request: %v", reqErr), true)
			return
		}
		for k, v := range headers {
			httpReq.Header.Set(k, v)
		}
		if httpReq.Header.Get("User-Agent") == "" {
			httpReq.Header.Set("User-Agent", downloadManagerUserAgent)
		}
		if resumeOffset > 0 {
			httpReq.Header.Set("Range", fmt.Sprintf("bytes=%d-", resumeOffset))
		}

		resp, err = httpClient.Do(httpReq)
		if err != nil {
			if taskCtx.Err() != nil {
				cancelTask(resumeOffset, 0, false)
				return
			}
			failTask(fmt.Sprintf("download request failed: %v", err), true)
			return
		}

		if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && resumeOffset > 0 && attempt == 0 {
			_ = resp.Body.Close()
			_ = os.Remove(partPath)
			resumeOffset = 0
			continue
		}
		break
	}
	defer resp.Body.Close()

	finalURL := parsedURL.String()
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	resumed := false
	var totalBytes int64
	serverForbidsRange := strings.EqualFold(strings.TrimSpace(resp.Header.Get("Accept-Ranges")), "none")
	acceptsRanges := strings.EqualFold(strings.TrimSpace(resp.Header.Get("Accept-Ranges")), "bytes")

	switch resp.StatusCode {
	case http.StatusPartialContent:
		if resumeOffset <= 0 {
			failTask("unexpected HTTP 206 Partial Content without Range request", false)
			return
		}
		rangeStart, rangeTotal, crErr := parseContentRange(resp.Header.Get("Content-Range"))
		if crErr != nil || rangeStart != resumeOffset {
			// Fall back cleanly if server returned mismatched Content-Range.
			failTask(fmt.Sprintf("invalid Content-Range for resume at %d: %q", resumeOffset, resp.Header.Get("Content-Range")), false)
			return
		}
		resumed = true
		acceptsRanges = true
		if rangeTotal > 0 {
			totalBytes = rangeTotal
		} else if resp.ContentLength > 0 {
			totalBytes = resumeOffset + resp.ContentLength
		}

	case http.StatusOK:
		resumeOffset = 0
		resumed = false
		if resp.ContentLength > 0 {
			totalBytes = resp.ContentLength
		}

	default:
		failTask(fmt.Sprintf("HTTP %d %s", resp.StatusCode, http.StatusText(resp.StatusCode)), resumeOffset > 0)
		return
	}

	if totalBytes > dm.maxBytes {
		failTask(fmt.Sprintf("remote file size %d exceeds %d bytes cap", totalBytes, dm.maxBytes), false)
		return
	}

	resolvedFilename := initialFilename
	if !customFilename {
		finalParsed := parsedURL
		if resp.Request != nil && resp.Request.URL != nil {
			finalParsed = resp.Request.URL
		}
		resolvedFilename = extractDownloadFilenameRFC5987(resp, finalParsed)
	}
	if !explicitPlatform {
		if inferred := inferDownloadPlatform(resolvedFilename, finalURL); inferred != "" {
			taskPlatform = inferred
		}
	}

	if err := os.MkdirAll(dm.downloadsDir, 0o700); err != nil {
		failTask(fmt.Sprintf("prepare downloads dir: %v", err), true)
		return
	}

	var partFile *os.File
	hasher := sha256.New()
	var downloaded int64

	if resumed {
		partFile, err = os.OpenFile(partPath, os.O_RDWR, 0o600)
		if err != nil {
			failTask(fmt.Sprintf("open partial file for resume: %v", err), true)
			return
		}
		// Hash the existing prefix bytes so the final SHA-256 covers the entire file.
		hashedBytes, hErr := io.CopyN(hasher, partFile, resumeOffset)
		if hErr != nil || hashedBytes != resumeOffset {
			_ = partFile.Close()
			failTask(fmt.Sprintf("verify existing partial bytes for resume: %v", hErr), false)
			return
		}
		if err := partFile.Truncate(resumeOffset); err != nil {
			_ = partFile.Close()
			failTask(fmt.Sprintf("truncate partial file for resume: %v", err), false)
			return
		}
		if _, err := partFile.Seek(resumeOffset, io.SeekStart); err != nil {
			_ = partFile.Close()
			failTask(fmt.Sprintf("seek partial file for resume: %v", err), false)
			return
		}
		downloaded = resumeOffset
	} else {
		partFile, err = os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			failTask(fmt.Sprintf("create partial file: %v", err), false)
			return
		}
		downloaded = 0
	}

	// Update initial downloading metadata (filename, final_url, total_bytes, resumable).
	dm.mu.Lock()
	if entry.removed {
		dm.mu.Unlock()
		_ = partFile.Close()
		return
	}
	entry.task.FinalURL = finalURL
	entry.task.Filename = resolvedFilename
	entry.task.Platform = taskPlatform
	entry.task.BytesDone = downloaded
	entry.task.TotalBytes = totalBytes
	entry.task.Percent = calcPercent(downloaded, totalBytes)
	entry.task.Resumable = acceptsRanges
	entry.task.UpdatedAt = nowRFC3339()
	metaSnap := entry.task
	dm.mu.Unlock()
	dm.emitProgress(metaSnap)

	buf := make([]byte, downloadManagerStreamBufSize)
	streamStart := time.Now()
	lastEmitTime := streamStart
	var sessionBytes int64
	var lastSampleBytes int64
	lastSampleTime := streamStart
	var smoothedBPS float64

	for {
		if taskCtx.Err() != nil {
			_ = partFile.Sync()
			_ = partFile.Close()
			cancelTask(downloaded, totalBytes, serverForbidsRange)
			return
		}

		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			downloaded += int64(n)
			sessionBytes += int64(n)
			if downloaded > dm.maxBytes {
				_ = partFile.Close()
				failTask(fmt.Sprintf("download exceeded %d bytes cap", dm.maxBytes), false)
				return
			}
			chunk := buf[:n]
			if _, werr := partFile.Write(chunk); werr != nil {
				_ = partFile.Close()
				failTask(fmt.Sprintf("write download file: %v", werr), true)
				return
			}
			_, _ = hasher.Write(chunk)

			now := time.Now()
			if now.Sub(lastEmitTime) >= dm.progressInterval {
				windowDur := now.Sub(lastSampleTime).Seconds()
				if windowDur > 0.01 {
					instBPS := float64(sessionBytes-lastSampleBytes) / windowDur
					if smoothedBPS == 0 {
						smoothedBPS = instBPS
					} else {
						smoothedBPS = smoothedBPS*0.6 + instBPS*0.4
					}
					lastSampleBytes = sessionBytes
					lastSampleTime = now
				} else if totalDur := now.Sub(streamStart).Seconds(); totalDur > 0 {
					smoothedBPS = float64(sessionBytes) / totalDur
				}
				speedBPS := int64(smoothedBPS)
				etaSec := computeDownloadETA(downloaded, totalBytes, speedBPS)

				dm.mu.Lock()
				if entry.removed {
					dm.mu.Unlock()
					_ = partFile.Close()
					return
				}
				entry.task.BytesDone = downloaded
				if totalBytes > 0 {
					entry.task.TotalBytes = totalBytes
				}
				entry.task.Percent = calcPercent(downloaded, totalBytes)
				entry.task.SpeedBPS = speedBPS
				entry.task.ETASec = etaSec
				entry.task.Resumable = acceptsRanges || !serverForbidsRange
				entry.task.UpdatedAt = nowRFC3339()
				progSnap := entry.task
				dm.mu.Unlock()

				lastEmitTime = now
				dm.emitProgress(progSnap)
			}
		}

		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			_ = partFile.Sync()
			_ = partFile.Close()
			if taskCtx.Err() != nil {
				cancelTask(downloaded, totalBytes, serverForbidsRange)
				return
			}
			failTask(fmt.Sprintf("read download stream: %v", rerr), true)
			return
		}
	}

	if err := partFile.Chmod(0o600); err != nil {
		_ = partFile.Close()
		failTask(fmt.Sprintf("chmod download file: %v", err), true)
		return
	}
	if err := partFile.Sync(); err != nil {
		_ = partFile.Close()
		failTask(fmt.Sprintf("sync download file: %v", err), true)
		return
	}
	if err := partFile.Close(); err != nil {
		failTask(fmt.Sprintf("close download file: %v", err), true)
		return
	}

	// Verify ExpectedSHA256 if provided; delete corrupt file on mismatch!
	hashHex := hex.EncodeToString(hasher.Sum(nil))
	if expectedSHA != "" && hashHex != expectedSHA {
		failTask(fmt.Sprintf("sha256 mismatch: expected %s, got %s", expectedSHA, hashHex), false)
		return
	}

	// Check if cancelled or removed right as stream finished.
	dm.mu.Lock()
	if entry.removed {
		dm.mu.Unlock()
		_ = os.Remove(partPath)
		return
	}
	if entry.cancelRequested || taskCtx.Err() != nil {
		dm.mu.Unlock()
		cancelTask(downloaded, downloaded, serverForbidsRange)
		return
	}
	dm.mu.Unlock()

	safeFinalName := sanitizeFilename(resolvedFilename)
	finalPath := filepath.Clean(filepath.Join(dm.downloadsDir, id+"_"+safeFinalName))
	if !isStrictlyInsideDir(dm.downloadsDir, finalPath) {
		failTask("resolved download destination escapes downloads directory", false)
		return
	}
	if err := os.Rename(partPath, finalPath); err != nil {
		failTask(fmt.Sprintf("finalize downloaded file: %v", err), true)
		return
	}

	packageID := ""
	detectedPlatform := taskPlatform
	if autoImport {
		importPlatform := mapDownloadPlatformForVault(taskPlatform, explicitPlatform)
		item, importErr := dm.vault.ImportLocal(ImportRequest{
			FilePath:      finalPath,
			Platform:      importPlatform,
			Category:      taskCategory,
			CopyIntoVault: true,
			Source:        SourceDownload,
			SourceRef:     finalURL,
		})
		if importErr != nil {
			if dm.isSafeDeletePath(finalPath) {
				_ = os.Remove(finalPath)
			}
			failTask(fmt.Sprintf("auto-import into package vault failed: %v", importErr), false)
			return
		}
		if item != nil {
			packageID = item.ID
			if !explicitPlatform || (taskPlatform != "windows" && taskPlatform != "macos") {
				if item.Platform != "" {
					detectedPlatform = item.Platform
				}
			}
		}
	}

	completedAt := nowRFC3339()
	dm.mu.Lock()
	if entry.removed {
		dm.mu.Unlock()
		if dm.isSafeDeletePath(finalPath) {
			_ = os.Remove(finalPath)
		}
		return
	}
	entry.task.Status = DownloadTaskCompleted
	entry.task.FinalURL = finalURL
	entry.task.Filename = safeFinalName
	entry.task.Platform = detectedPlatform
	entry.task.BytesDone = downloaded
	entry.task.TotalBytes = downloaded
	entry.task.Percent = 100
	entry.task.SpeedBPS = 0
	entry.task.ETASec = 0
	entry.task.Resumable = false
	entry.task.SHA256 = hashHex
	entry.task.FilePath = finalPath
	entry.task.PackageID = packageID
	entry.task.Error = ""
	entry.task.CompletedAt = completedAt
	entry.task.UpdatedAt = completedAt
	doneSnap := entry.task
	dm.mu.Unlock()

	_ = dm.persistState()
	dm.emitProgress(doneSnap)
}

// --- SSRF Validation & Hardened HTTP Client ---------------------------------

// ValidateDownloadURL checks that rawURL is a syntactically valid http:// or
// https:// URL without credentials or control characters and blocks non-public
// SSRF target hosts/IPs unless allowLoopback permits loopback addresses.
func ValidateDownloadURL(rawURL string, allowLoopback bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, errors.New("pkgvault: download url is required")
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return nil, errors.New("pkgvault: blocked url containing control characters")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("pkgvault: invalid url: %w", err)
	}
	if err := validateDownloadParsedURL(u, allowLoopback); err != nil {
		return nil, err
	}
	return u, nil
}

func validateDownloadParsedURL(u *url.URL, allowLoopback bool) error {
	if u == nil {
		return errors.New("pkgvault: invalid url")
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("pkgvault: unsupported url scheme %q (only http:// and https:// are allowed)", u.Scheme)
	}
	if u.User != nil {
		return errors.New("pkgvault: blocked url with embedded credentials")
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return errors.New("pkgvault: url host is required")
	}
	for _, r := range host {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return errors.New("pkgvault: blocked url with invalid hostname characters")
		}
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		cleanAddr := addr.WithZone("").Unmap()
		if !(allowLoopback && cleanAddr.IsLoopback() && addr.Zone() == "") {
			if !isAllowedDownloadPublicAddr(cleanAddr) {
				return fmt.Errorf("pkgvault: blocked SSRF target IP %q", host)
			}
		}
		return nil
	}

	if !(allowLoopback && strings.EqualFold(host, "localhost")) {
		if isBlockedDownloadHostname(host) {
			return fmt.Errorf("pkgvault: blocked SSRF hostname %q", host)
		}
	}
	return nil
}

func isAllowedDownloadPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	return isAllowedDownloadPublicAddr(addr)
}

func isAllowedDownloadPublicAddr(addr netip.Addr) bool {
	addr = addr.WithZone("").Unmap()
	if !addr.IsValid() {
		return false
	}
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		!addr.IsGlobalUnicast() {
		return false
	}
	for _, pfx := range downloadBlockedPrefixes {
		if pfx.Contains(addr) {
			return false
		}
	}
	return true
}

func isBlockedDownloadHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return true
	}
	if h == "localhost" ||
		h == "metadata" ||
		h == "metadata.google.internal" ||
		h == "metadata.goog" ||
		strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".local") ||
		strings.HasSuffix(h, ".internal") ||
		strings.HasSuffix(h, ".localdomain") {
		return true
	}
	return false
}

func sameDownloadOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	if !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	effectivePort := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		if strings.EqualFold(u.Scheme, "https") {
			return "443"
		}
		return "80"
	}
	return effectivePort(a) == effectivePort(b)
}

func (dm *DownloadManager) buildHTTPClient(customHeaders map[string]string) (*http.Client, func()) {
	dialer := &net.Dialer{
		Timeout:   downloadManagerConnectTimeout,
		KeepAlive: 30 * time.Second,
	}

	dialTarget := func(ctx context.Context, network, target string) (net.Conn, error) {
		if dm.dialContext != nil {
			return dm.dialContext(ctx, network, target)
		}
		return dialer.DialContext(ctx, network, target)
	}

	safeDialContext := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("pkgvault: invalid dial address %q: %w", addr, err)
		}
		if parsedAddr, parseErr := netip.ParseAddr(host); parseErr == nil {
			cleanAddr := parsedAddr.WithZone("").Unmap()
			if !(dm.allowLoopback && cleanAddr.IsLoopback() && parsedAddr.Zone() == "") {
				if !isAllowedDownloadPublicAddr(cleanAddr) {
					return nil, fmt.Errorf("pkgvault: blocked SSRF dial to non-public IP %q", host)
				}
			}
			return dialTarget(ctx, network, net.JoinHostPort(cleanAddr.String(), port))
		}

		if !(dm.allowLoopback && strings.EqualFold(host, "localhost")) {
			if isBlockedDownloadHostname(host) {
				return nil, fmt.Errorf("pkgvault: blocked SSRF hostname %q", host)
			}
		}

		ips, lookupErr := net.DefaultResolver.LookupIPAddr(ctx, host)
		if lookupErr != nil {
			return nil, fmt.Errorf("pkgvault: resolve host %q: %w", host, lookupErr)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("pkgvault: no IP addresses resolved for %q", host)
		}
		for _, ipAddr := range ips {
			if dm.allowLoopback && ipAddr.IP.IsLoopback() {
				continue
			}
			if !isAllowedDownloadPublicIP(ipAddr.IP) {
				return nil, fmt.Errorf("pkgvault: blocked SSRF resolved non-public IP %s for host %q", ipAddr.IP.String(), host)
			}
		}

		var lastErr error
		for _, ipAddr := range ips {
			conn, dialErr := dialTarget(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}

	transport := &http.Transport{
		DialContext:           safeDialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		ResponseHeaderTimeout: downloadManagerResponseHeadTimeout,
		// Disable proxy bypass so SSRF checks cannot be circumvented via HTTP_PROXY.
		Proxy: nil,
	}

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxDownloadRedirects {
				return fmt.Errorf("pkgvault: stopped after %d redirects", maxDownloadRedirects)
			}
			if err := validateDownloadParsedURL(req.URL, dm.allowLoopback); err != nil {
				return fmt.Errorf("pkgvault: unsafe redirect target: %w", err)
			}
			if len(via) > 0 && !sameDownloadOrigin(via[0].URL, req.URL) {
				for k := range customHeaders {
					req.Header.Del(k)
				}
				if req.Header.Get("User-Agent") == "" {
					req.Header.Set("User-Agent", downloadManagerUserAgent)
				}
			}
			return nil
		},
	}

	return client, transport.CloseIdleConnections
}

// --- Persistence & Helpers --------------------------------------------------

func (dm *DownloadManager) loadState() error {
	dm.fileMu.Lock()
	defer dm.fileMu.Unlock()

	data, err := os.ReadFile(dm.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("pkgvault: read downloads state: %w", err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}

	var st persistedDownloadsState
	if err := json.Unmarshal(data, &st); err != nil {
		return fmt.Errorf("pkgvault: decode downloads state: %w", err)
	}

	normalized := false
	now := nowRFC3339()

	dm.mu.Lock()
	dm.tasks = make(map[string]*downloadEntry, len(st.Tasks))
	for _, t := range st.Tasks {
		id := strings.TrimSpace(t.ID)
		if id == "" {
			continue
		}
		t.ID = id
		// Orphaned in-progress or queued tasks from a previous run normalize
		// cleanly to cancelled so restart state is always truthful.
		if t.Status == DownloadTaskDownloading || t.Status == DownloadTaskQueued {
			t.Status = DownloadTaskCancelled
			t.SpeedBPS = 0
			t.ETASec = 0
			partSize := dm.partFileSize(id)
			if partSize > 0 {
				t.BytesDone = partSize
				t.Resumable = true
				if t.TotalBytes > 0 {
					t.Percent = calcPercent(partSize, t.TotalBytes)
				}
			} else {
				t.Resumable = false
			}
			t.UpdatedAt = now
			normalized = true
		} else if t.Status == DownloadTaskCancelled || t.Status == DownloadTaskFailed {
			t.SpeedBPS = 0
			t.ETASec = 0
			t.Resumable = dm.partFileSize(id) > 0
		}
		dm.tasks[id] = &downloadEntry{
			task: t,
		}
	}
	dm.mu.Unlock()

	if normalized {
		return dm.persistStateLocked()
	}
	return nil
}

func (dm *DownloadManager) persistState() error {
	dm.fileMu.Lock()
	defer dm.fileMu.Unlock()
	return dm.persistStateLocked()
}

func (dm *DownloadManager) persistStateLocked() error {
	dm.mu.Lock()
	list := make([]DownloadTask, 0, len(dm.tasks))
	for _, entry := range dm.tasks {
		list = append(list, entry.task)
	}
	dm.mu.Unlock()

	sortDownloadTasks(list)
	payload := persistedDownloadsState{
		Version: downloadsStateSchemaVersion,
		Tasks:   list,
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("pkgvault: marshal downloads state: %w", err)
	}
	raw = append(raw, '\n')
	if err := fsutil.WriteFileAtomic(dm.statePath, raw, 0o600); err != nil {
		return fmt.Errorf("pkgvault: write downloads state: %w", err)
	}
	return nil
}

func (dm *DownloadManager) emitProgress(task DownloadTask) {
	dm.mu.Lock()
	cb := dm.onProgress
	dm.mu.Unlock()
	if cb != nil {
		cb(task)
	}
}

func (dm *DownloadManager) removeFromQueueLocked(id string) {
	if len(dm.queue) == 0 {
		return
	}
	dst := dm.queue[:0]
	for _, qid := range dm.queue {
		if qid != id {
			dst = append(dst, qid)
		}
	}
	dm.queue = dst
}

func (dm *DownloadManager) partFilePath(id string) string {
	return filepath.Join(dm.downloadsDir, sanitizeFilename(id)+".part")
}

func (dm *DownloadManager) partFileSize(id string) int64 {
	st, err := os.Stat(dm.partFilePath(id))
	if err != nil || !st.Mode().IsRegular() {
		return 0
	}
	return st.Size()
}

func (dm *DownloadManager) isSafeDeletePath(candidate string) bool {
	vaultDir := dm.vault.VaultDir()
	if pathsEqual(filepath.Clean(candidate), filepath.Clean(dm.statePath)) {
		return false
	}
	return isSafeManagedDeletePath(vaultDir, filepath.Join(vaultDir, indexFileName), candidate)
}

func generateDownloadTaskID() (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("pkgvault: generate download id: %w", err)
	}
	return "dl_" + hex.EncodeToString(b[:]), nil
}

func downloadStatusRank(st DownloadTaskStatus) int {
	switch st {
	case DownloadTaskDownloading:
		return 0
	case DownloadTaskQueued:
		return 1
	default:
		return 2
	}
}

func sortDownloadTasks(tasks []DownloadTask) {
	sort.SliceStable(tasks, func(i, j int) bool {
		ri, rj := downloadStatusRank(tasks[i].Status), downloadStatusRank(tasks[j].Status)
		if ri != rj {
			return ri < rj
		}
		if tasks[i].CreatedAt != tasks[j].CreatedAt {
			return tasks[i].CreatedAt > tasks[j].CreatedAt
		}
		if tasks[i].UpdatedAt != tasks[j].UpdatedAt {
			return tasks[i].UpdatedAt > tasks[j].UpdatedAt
		}
		return tasks[i].ID > tasks[j].ID
	})
}

func normalizeDownloadPlatform(raw string) (platform string, explicit bool, err error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	if p == "" || p == "auto" {
		return "", false, nil
	}
	switch p {
	case PlatformAndroid, PlatformIOS, PlatformMiniApp, PlatformWeb, PlatformDesktop, "windows", "macos":
		return p, true, nil
	default:
		return "", false, fmt.Errorf("pkgvault: unsupported download platform %q", raw)
	}
}

func mapDownloadPlatformForVault(platform string, explicit bool) string {
	if !explicit {
		return ""
	}
	switch platform {
	case "windows", "macos":
		return PlatformDesktop
	case PlatformAndroid, PlatformIOS, PlatformMiniApp, PlatformWeb, PlatformDesktop:
		return platform
	default:
		return ""
	}
}

func inferDownloadPlatform(filename, rawPath string) string {
	for _, cand := range []string{filename, rawPath} {
		low := strings.ToLower(strings.TrimSpace(cand))
		if low == "" {
			continue
		}
		// Strip query string if present.
		if q := strings.IndexByte(low, '?'); q >= 0 {
			low = low[:q]
		}
		ext := filepath.Ext(low)
		switch ext {
		case ".apk", ".xapk", ".apks":
			return PlatformAndroid
		case ".ipa":
			return PlatformIOS
		case ".wxapkg":
			return PlatformMiniApp
		case ".har", ".js", ".mjs", ".wasm":
			return PlatformWeb
		case ".exe", ".dll", ".msi", ".msix", ".sys":
			return "windows"
		case ".dmg", ".pkg", ".app", ".dylib", ".asar":
			return "macos"
		case ".so":
			return PlatformDesktop
		}
	}
	return ""
}

func sanitizeDownloadHeaders(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		kt := strings.TrimSpace(k)
		if kt == "" || strings.ContainsAny(kt, "\r\n") || strings.ContainsAny(v, "\r\n") {
			continue
		}
		low := strings.ToLower(kt)
		if low == "host" || low == "content-length" || low == "range" {
			continue
		}
		out[kt] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// extractDownloadFilenameRFC5987 extracts the best sanitized filename from
// Content-Disposition (preferring RFC 5987 filename* over filename), falling
// back to the final response URL path and Content-Type extension hints.
func extractDownloadFilenameRFC5987(resp *http.Response, u *url.URL) string {
	if resp != nil {
		if cd := strings.TrimSpace(resp.Header.Get("Content-Disposition")); cd != "" {
			// Check RFC 5987 filename* explicitly first so it always takes precedence.
			if fnStar := parseRFC5987FilenameStar(cd); fnStar != "" {
				return sanitizeFilename(fnStar)
			}
			if _, params, err := mime.ParseMediaType(cd); err == nil {
				if fn := strings.TrimSpace(params["filename"]); fn != "" {
					return sanitizeFilename(fn)
				}
			}
			if fn := parseFallbackDispositionFilename(cd); fn != "" {
				return sanitizeFilename(fn)
			}
		}
	}
	return extractDownloadFilename(resp, u)
}

func parseRFC5987FilenameStar(cd string) string {
	parts := strings.Split(cd, ";")
	for _, part := range parts {
		kv := strings.TrimSpace(part)
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(kv[:eq]))
		if key != "filename*" {
			continue
		}
		val := strings.TrimSpace(kv[eq+1:])
		val = strings.Trim(val, "\"")
		// Format: charset'language'percent-encoded-value (e.g. UTF-8''my%20app.apk)
		firstTick := strings.IndexByte(val, '\'')
		if firstTick < 0 {
			continue
		}
		rest := val[firstTick+1:]
		secondTick := strings.IndexByte(rest, '\'')
		if secondTick < 0 {
			continue
		}
		encoded := rest[secondTick+1:]
		if decoded, err := url.PathUnescape(encoded); err == nil && strings.TrimSpace(decoded) != "" {
			return decoded
		}
		if strings.TrimSpace(encoded) != "" {
			return encoded
		}
	}
	return ""
}

func parseFallbackDispositionFilename(cd string) string {
	parts := strings.Split(cd, ";")
	for _, part := range parts {
		kv := strings.TrimSpace(part)
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(kv[:eq]))
		if key != "filename" {
			continue
		}
		val := strings.TrimSpace(kv[eq+1:])
		val = strings.Trim(val, "\"'")
		if val != "" {
			return val
		}
	}
	return ""
}

// parseContentRange parses an HTTP Content-Range header of the form
// `bytes <start>-<end>/<total|*>` and returns start and total (0 if `*`).
func parseContentRange(raw string) (start int64, total int64, err error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(s), "bytes ") {
		return 0, 0, fmt.Errorf("unsupported Content-Range unit: %q", raw)
	}
	spec := strings.TrimSpace(s[len("bytes "):])
	slash := strings.IndexByte(spec, '/')
	if slash < 0 {
		return 0, 0, fmt.Errorf("malformed Content-Range: %q", raw)
	}
	rangePart := strings.TrimSpace(spec[:slash])
	totalPart := strings.TrimSpace(spec[slash+1:])

	dash := strings.IndexByte(rangePart, '-')
	if dash <= 0 {
		return 0, 0, fmt.Errorf("malformed Content-Range range: %q", raw)
	}
	start, err = strconv.ParseInt(strings.TrimSpace(rangePart[:dash]), 10, 64)
	if err != nil || start < 0 {
		return 0, 0, fmt.Errorf("invalid Content-Range start: %q", raw)
	}
	if totalPart != "*" {
		total, err = strconv.ParseInt(totalPart, 10, 64)
		if err != nil || total < 0 {
			return 0, 0, fmt.Errorf("invalid Content-Range total: %q", raw)
		}
	}
	return start, total, nil
}

func computeDownloadETA(done, total, speedBPS int64) int64 {
	if total <= 0 || done >= total || speedBPS <= 0 {
		return 0
	}
	rem := total - done
	return (rem + speedBPS - 1) / speedBPS
}
