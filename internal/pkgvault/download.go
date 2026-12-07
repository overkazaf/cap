package pkgvault

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// MaxDownloadBytes caps remote package downloads at 512 MiB.
const (
	MaxDownloadBytes       int64 = 512 << 20
	defaultDownloadTimeout       = 10 * time.Minute
	maxDownloadRedirects         = 10
	progressEmitMinBytes         = 128 * 1024
	progressEmitMinTime          = 100 * time.Millisecond
)

// DownloadFromURL downloads a package from an http:// or https:// URL into the
// managed vault with size capping (512 MiB), live progress callbacks, optional
// SHA-256 verification, and full binary metadata inspection.
func (m *Manager) DownloadFromURL(ctx context.Context, req DownloadRequest, onProgress func(DownloadProgress)) (*PackageItem, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	emit := func(p DownloadProgress) {
		if onProgress != nil {
			onProgress(p)
		}
	}

	rawURL := strings.TrimSpace(req.URL)
	if rawURL == "" {
		err := errors.New("pkgvault: download url is required")
		emit(DownloadProgress{Status: DownloadStatusError, Error: err.Error()})
		return nil, err
	}
	parsedURL, err := validateHTTPURL(rawURL)
	if err != nil {
		emit(DownloadProgress{URL: rawURL, Status: DownloadStatusError, Error: err.Error()})
		return nil, err
	}

	explicitPlatform, err := normalizePlatform(req.Platform)
	if err != nil {
		emit(DownloadProgress{URL: parsedURL.String(), Status: DownloadStatusError, Error: err.Error()})
		return nil, err
	}
	explicitCategory, err := normalizeCategory(req.Category, false)
	if err != nil {
		emit(DownloadProgress{URL: parsedURL.String(), Status: DownloadStatusError, Error: err.Error()})
		return nil, err
	}
	expectedHash, err := validateExpectedSHA256(req.ExpectedSHA256)
	if err != nil {
		emit(DownloadProgress{URL: parsedURL.String(), Status: DownloadStatusError, Error: err.Error()})
		return nil, err
	}

	dlID, err := generatePackageID()
	if err != nil {
		emit(DownloadProgress{URL: parsedURL.String(), Status: DownloadStatusError, Error: err.Error()})
		return nil, err
	}

	initialName := filenameFromURLPath(parsedURL.Path)
	emit(DownloadProgress{
		ID:       dlID,
		URL:      parsedURL.String(),
		Filename: initialName,
		Status:   DownloadStatusStarting,
	})

	reqCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		reqCtx, cancel = context.WithTimeout(ctx, defaultDownloadTimeout)
		defer cancel()
	}

	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodGet, parsedURL.String(), nil)
	if err != nil {
		emit(DownloadProgress{ID: dlID, URL: parsedURL.String(), Filename: initialName, Status: DownloadStatusError, Error: err.Error()})
		return nil, fmt.Errorf("pkgvault: build download request: %w", err)
	}
	httpReq.Header.Set("User-Agent", "CAP-PackageVault/1.0")

	client := m.buildDownloadClient()
	resp, err := client.Do(httpReq)
	if err != nil {
		emit(DownloadProgress{ID: dlID, URL: parsedURL.String(), Filename: initialName, Status: DownloadStatusError, Error: err.Error()})
		return nil, fmt.Errorf("pkgvault: download request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := fmt.Sprintf("HTTP %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
		emit(DownloadProgress{ID: dlID, URL: parsedURL.String(), Filename: initialName, Status: DownloadStatusError, Error: msg})
		return nil, fmt.Errorf("pkgvault: download failed: %s", msg)
	}

	if resp.ContentLength > MaxDownloadBytes {
		msg := fmt.Sprintf("remote file size %d exceeds 512 MiB cap", resp.ContentLength)
		emit(DownloadProgress{ID: dlID, URL: parsedURL.String(), Filename: initialName, TotalBytes: resp.ContentLength, Status: DownloadStatusError, Error: msg})
		return nil, fmt.Errorf("pkgvault: %s", msg)
	}

	fileName := extractDownloadFilename(resp, parsedURL)
	totalBytes := resp.ContentLength
	if totalBytes < 0 {
		totalBytes = 0
	}

	tmpFile, err := os.CreateTemp(m.vaultDir, ".pkgvault-dl-*")
	if err != nil {
		emit(DownloadProgress{ID: dlID, URL: parsedURL.String(), Filename: fileName, TotalBytes: totalBytes, Status: DownloadStatusError, Error: err.Error()})
		return nil, fmt.Errorf("pkgvault: create download temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTemp := true
	defer func() {
		if cleanupTemp {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	buf := make([]byte, 32*1024)
	var downloaded int64
	var lastEmitBytes int64
	lastEmitTime := time.Now()

	emit(DownloadProgress{
		ID:              dlID,
		URL:             parsedURL.String(),
		Filename:        fileName,
		DownloadedBytes: 0,
		TotalBytes:      totalBytes,
		Percent:         0,
		Status:          DownloadStatusDownloading,
	})

	for {
		if err := reqCtx.Err(); err != nil {
			_ = tmpFile.Close()
			emit(DownloadProgress{ID: dlID, URL: parsedURL.String(), Filename: fileName, DownloadedBytes: downloaded, TotalBytes: totalBytes, Percent: calcPercent(downloaded, totalBytes), Status: DownloadStatusError, Error: err.Error()})
			return nil, fmt.Errorf("pkgvault: download canceled: %w", err)
		}

		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			downloaded += int64(n)
			if downloaded > MaxDownloadBytes {
				_ = tmpFile.Close()
				msg := "download exceeded 512 MiB size cap"
				emit(DownloadProgress{ID: dlID, URL: parsedURL.String(), Filename: fileName, DownloadedBytes: downloaded, TotalBytes: totalBytes, Status: DownloadStatusError, Error: msg})
				return nil, fmt.Errorf("pkgvault: %s", msg)
			}
			chunk := buf[:n]
			if _, werr := tmpFile.Write(chunk); werr != nil {
				_ = tmpFile.Close()
				emit(DownloadProgress{ID: dlID, URL: parsedURL.String(), Filename: fileName, DownloadedBytes: downloaded, TotalBytes: totalBytes, Status: DownloadStatusError, Error: werr.Error()})
				return nil, fmt.Errorf("pkgvault: write download temp file: %w", werr)
			}
			_, _ = hasher.Write(chunk)

			if downloaded-lastEmitBytes >= progressEmitMinBytes || time.Since(lastEmitTime) >= progressEmitMinTime {
				lastEmitBytes = downloaded
				lastEmitTime = time.Now()
				emit(DownloadProgress{
					ID:              dlID,
					URL:             parsedURL.String(),
					Filename:        fileName,
					DownloadedBytes: downloaded,
					TotalBytes:      totalBytes,
					Percent:         calcPercent(downloaded, totalBytes),
					Status:          DownloadStatusDownloading,
				})
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			_ = tmpFile.Close()
			emit(DownloadProgress{ID: dlID, URL: parsedURL.String(), Filename: fileName, DownloadedBytes: downloaded, TotalBytes: totalBytes, Percent: calcPercent(downloaded, totalBytes), Status: DownloadStatusError, Error: rerr.Error()})
			return nil, fmt.Errorf("pkgvault: read download stream: %w", rerr)
		}
	}

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		emit(DownloadProgress{ID: dlID, URL: parsedURL.String(), Filename: fileName, DownloadedBytes: downloaded, TotalBytes: totalBytes, Percent: calcPercent(downloaded, totalBytes), Status: DownloadStatusError, Error: err.Error()})
		return nil, fmt.Errorf("pkgvault: chmod download temp file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		emit(DownloadProgress{ID: dlID, URL: parsedURL.String(), Filename: fileName, DownloadedBytes: downloaded, TotalBytes: totalBytes, Percent: calcPercent(downloaded, totalBytes), Status: DownloadStatusError, Error: err.Error()})
		return nil, fmt.Errorf("pkgvault: sync download temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		emit(DownloadProgress{ID: dlID, URL: parsedURL.String(), Filename: fileName, DownloadedBytes: downloaded, TotalBytes: totalBytes, Percent: calcPercent(downloaded, totalBytes), Status: DownloadStatusError, Error: err.Error()})
		return nil, fmt.Errorf("pkgvault: close download temp file: %w", err)
	}

	hashHex := hex.EncodeToString(hasher.Sum(nil))
	if expectedHash != "" && hashHex != expectedHash {
		msg := fmt.Sprintf("sha256 mismatch: expected %s, got %s", expectedHash, hashHex)
		emit(DownloadProgress{ID: dlID, URL: parsedURL.String(), Filename: fileName, DownloadedBytes: downloaded, TotalBytes: downloaded, Percent: 100, Status: DownloadStatusError, Error: msg})
		return nil, fmt.Errorf("pkgvault: %s", msg)
	}

	emit(DownloadProgress{
		ID:              dlID,
		URL:             parsedURL.String(),
		Filename:        fileName,
		DownloadedBytes: downloaded,
		TotalBytes:      downloaded,
		Percent:         100,
		Status:          DownloadStatusInspecting,
	})

	// Deduplicate against existing indexed package with matching SHA-256 on disk.
	if dup := m.findExistingBySHA256(hashHex); dup != nil {
		merged, merr := m.mergeDuplicateImport(dup.ID, tmpPath, ImportRequest{
			Name:          req.Name,
			Platform:      explicitPlatform,
			Category:      explicitCategory,
			Tags:          req.Tags,
			Notes:         req.Notes,
			CopyIntoVault: true,
			Source:        SourceDownload,
			SourceRef:     parsedURL.String(),
		}, explicitPlatform, explicitCategory)
		if merr != nil {
			emit(DownloadProgress{ID: dlID, URL: parsedURL.String(), Filename: fileName, DownloadedBytes: downloaded, TotalBytes: downloaded, Percent: 100, Status: DownloadStatusError, Error: merr.Error()})
			return nil, merr
		}
		emit(DownloadProgress{
			ID:              merged.ID,
			URL:             parsedURL.String(),
			Filename:        merged.FileName,
			DownloadedBytes: downloaded,
			TotalBytes:      downloaded,
			Percent:         100,
			Status:          DownloadStatusDone,
		})
		return merged, nil
	}

	// Inspect downloaded temp file using the extracted filename hint for accurate format/platform detection.
	insp, err := inspectPackageFileWithHint(tmpPath, fileName, explicitPlatform, hashHex, downloaded)
	if err != nil {
		emit(DownloadProgress{ID: dlID, URL: parsedURL.String(), Filename: fileName, DownloadedBytes: downloaded, TotalBytes: downloaded, Percent: 100, Status: DownloadStatusError, Error: err.Error()})
		return nil, fmt.Errorf("pkgvault: inspect downloaded package: %w", err)
	}
	fileName = ensureFilenameExtension(fileName, insp.Format)

	dstPath, err := m.managedTargetPath(insp.Platform, dlID, fileName)
	if err != nil {
		emit(DownloadProgress{ID: dlID, URL: parsedURL.String(), Filename: fileName, DownloadedBytes: downloaded, TotalBytes: downloaded, Percent: 100, Status: DownloadStatusError, Error: err.Error()})
		return nil, err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		emit(DownloadProgress{ID: dlID, URL: parsedURL.String(), Filename: fileName, DownloadedBytes: downloaded, TotalBytes: downloaded, Percent: 100, Status: DownloadStatusError, Error: err.Error()})
		return nil, fmt.Errorf("pkgvault: store downloaded package: %w", err)
	}
	cleanupTemp = false

	category := explicitCategory
	if category == "" {
		category = CategoryOther
	}
	now := nowRFC3339()

	item := &PackageItem{
		ID:                dlID,
		Name:              pickDisplayName(req.Name, insp.AppLabel, insp.PackageName, fileName),
		FileName:          fileName,
		FilePath:          dstPath,
		Managed:           true,
		Platform:          insp.Platform,
		Format:            insp.Format,
		Category:          category,
		Tags:              normalizeTags(req.Tags),
		Notes:             strings.TrimSpace(req.Notes),
		Starred:           false,
		Source:            SourceDownload,
		SourceRef:         parsedURL.String(),
		CaseID:            "",
		SHA256:            insp.SHA256,
		SizeBytes:         insp.SizeBytes,
		PackageName:       insp.PackageName,
		AppLabel:          insp.AppLabel,
		VersionName:       insp.VersionName,
		VersionCode:       insp.VersionCode,
		MinSDK:            insp.MinSDK,
		TargetSDK:         insp.TargetSDK,
		ABIs:              insp.ABIs,
		NativeLibs:        insp.NativeLibs,
		PrimarySO:         insp.PrimarySO,
		DEXCount:          insp.DEXCount,
		PackerHints:       insp.PackerHints,
		TLSPinCount:       insp.TLSPinCount,
		FairPlayEncrypted: insp.FairPlayEncrypted,
		EntryCount:        insp.EntryCount,
		ExtraMeta:         insp.ExtraMeta,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	normalizePackageItem(item)

	m.mu.Lock()
	// Re-check SHA-256 dedup under lock so concurrent downloads/imports of identical
	// bytes never persist duplicate entries.
	for _, existing := range m.items {
		if existing.SHA256 == hashHex && fileExistsRegular(existing.FilePath) {
			existID := existing.ID
			m.mu.Unlock()
			defer os.Remove(dstPath)
			merged, merr := m.mergeDuplicateImport(existID, dstPath, ImportRequest{
				Name:          req.Name,
				Platform:      explicitPlatform,
				Category:      explicitCategory,
				Tags:          req.Tags,
				Notes:         req.Notes,
				CopyIntoVault: true,
				Source:        SourceDownload,
				SourceRef:     parsedURL.String(),
			}, explicitPlatform, explicitCategory)
			if merr != nil {
				emit(DownloadProgress{ID: dlID, URL: parsedURL.String(), Filename: fileName, DownloadedBytes: downloaded, TotalBytes: downloaded, Percent: 100, Status: DownloadStatusError, Error: merr.Error()})
				return nil, merr
			}
			emit(DownloadProgress{
				ID:              merged.ID,
				URL:             parsedURL.String(),
				Filename:        merged.FileName,
				DownloadedBytes: downloaded,
				TotalBytes:      downloaded,
				Percent:         100,
				Status:          DownloadStatusDone,
			})
			return merged, nil
		}
	}
	m.items[item.ID] = item
	if err := m.persistLocked(); err != nil {
		delete(m.items, item.ID)
		m.mu.Unlock()
		_ = os.Remove(dstPath)
		emit(DownloadProgress{ID: dlID, URL: parsedURL.String(), Filename: fileName, DownloadedBytes: downloaded, TotalBytes: downloaded, Percent: 100, Status: DownloadStatusError, Error: err.Error()})
		return nil, err
	}
	out := clonePackageItem(item)
	m.mu.Unlock()

	emit(DownloadProgress{
		ID:              out.ID,
		URL:             parsedURL.String(),
		Filename:        out.FileName,
		DownloadedBytes: downloaded,
		TotalBytes:      downloaded,
		Percent:         100,
		Status:          DownloadStatusDone,
	})
	return out, nil
}

func (m *Manager) buildDownloadClient() *http.Client {
	m.mu.RLock()
	custom := m.httpClient
	m.mu.RUnlock()

	checkRedirect := func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxDownloadRedirects {
			return fmt.Errorf("stopped after %d redirects", maxDownloadRedirects)
		}
		if _, err := validateHTTPURL(req.URL.String()); err != nil {
			return fmt.Errorf("unsafe redirect target: %w", err)
		}
		return nil
	}

	if custom != nil {
		cp := *custom
		if cp.CheckRedirect == nil {
			cp.CheckRedirect = checkRedirect
		}
		return &cp
	}
	return &http.Client{
		CheckRedirect: checkRedirect,
	}
}

func validateHTTPURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("pkgvault: invalid url: %w", err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("pkgvault: unsupported url scheme %q (only http:// and https:// are allowed)", u.Scheme)
	}
	if strings.TrimSpace(u.Host) == "" {
		return nil, errors.New("pkgvault: url host is required")
	}
	return u, nil
}

func extractDownloadFilename(resp *http.Response, u *url.URL) string {
	if resp != nil {
		if cd := strings.TrimSpace(resp.Header.Get("Content-Disposition")); cd != "" {
			if _, params, err := mime.ParseMediaType(cd); err == nil {
				if fn := strings.TrimSpace(params["filename"]); fn != "" {
					return sanitizeFilename(fn)
				}
			}
		}
	}

	name := filenameFromURLPath(u.Path)
	if filepath.Ext(name) == "" && resp != nil {
		if ct := strings.TrimSpace(resp.Header.Get("Content-Type")); ct != "" {
			mediaType, _, _ := mime.ParseMediaType(ct)
			switch strings.ToLower(mediaType) {
			case "application/vnd.android.package-archive":
				name += ".apk"
			case "application/zip":
				name += ".zip"
			case "application/wasm":
				name += ".wasm"
			case "application/javascript", "text/javascript":
				name += ".js"
			}
		}
	}
	return sanitizeFilename(name)
}

func filenameFromURLPath(urlPath string) string {
	unescaped, err := url.PathUnescape(urlPath)
	if err != nil {
		unescaped = urlPath
	}
	base := path.Base(strings.TrimSpace(unescaped))
	if base == "" || base == "." || base == "/" {
		return "download.bin"
	}
	return sanitizeFilename(base)
}

func ensureFilenameExtension(fileName, format string) string {
	if filepath.Ext(fileName) != "" && !strings.EqualFold(filepath.Ext(fileName), ".bin") {
		return fileName
	}
	switch format {
	case "apk", "xapk", "apks", "ipa", "wxapkg", "har", "js", "mjs", "wasm", "zip", "so", "dylib", "dll", "exe":
		stem := strings.TrimSuffix(fileName, ".bin")
		if stem == "" {
			stem = "package"
		}
		return stem + "." + format
	default:
		return fileName
	}
}

func calcPercent(downloaded, total int64) float64 {
	if total <= 0 {
		return 0
	}
	pct := (float64(downloaded) / float64(total)) * 100.0
	if pct > 100 {
		pct = 100
	}
	return math.Round(pct*10) / 10
}
