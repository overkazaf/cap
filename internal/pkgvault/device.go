package pkgvault

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ListDevicePackages enumerates installed Android packages on a connected ADB
// device via `adb [-s serial] shell pm list packages -f [-3]`.
func (m *Manager) ListDevicePackages(ctx context.Context, serial string, thirdPartyOnly bool) ([]DeviceAppInfo, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cleanSerial, err := validateSerial(serial)
	if err != nil {
		return nil, err
	}

	args := make([]string, 0, 8)
	if cleanSerial != "" {
		args = append(args, "-s", cleanSerial)
	}
	args = append(args, "shell", "pm", "list", "packages", "-f")
	if thirdPartyOnly {
		args = append(args, "-3")
	}

	out, err := m.getADBRunner()(ctx, args...)
	if err != nil {
		if out != "" {
			return nil, fmt.Errorf("pkgvault: adb list packages failed: %s (%w)", out, err)
		}
		return nil, fmt.Errorf("pkgvault: adb list packages failed: %w", err)
	}

	return parsePMListPackagesOutput(out, cleanSerial), nil
}

func parsePMListPackagesOutput(out, serial string) []DeviceAppInfo {
	byPkg := make(map[string]*DeviceAppInfo)
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "package:") {
			continue
		}
		rest := strings.TrimPrefix(line, "package:")
		// Split on the LAST '=' because Android 11+ APK paths contain base64 '==' segments.
		eqIdx := strings.LastIndex(rest, "=")
		if eqIdx <= 0 || eqIdx >= len(rest)-1 {
			continue
		}
		apkPath := strings.TrimSpace(rest[:eqIdx])
		pkgName := strings.TrimSpace(rest[eqIdx+1:])
		if pkgName == "" || apkPath == "" {
			continue
		}
		if existing, ok := byPkg[pkgName]; ok {
			existing.SplitCount++
			continue
		}
		byPkg[pkgName] = &DeviceAppInfo{
			PackageName: pkgName,
			APKPath:     apkPath,
			IsSystem:    isSystemAPKPath(apkPath),
			SplitCount:  1,
			Serial:      serial,
		}
	}

	list := make([]DeviceAppInfo, 0, len(byPkg))
	for _, info := range byPkg {
		list = append(list, *info)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].PackageName < list[j].PackageName
	})
	return list
}

func isSystemAPKPath(apkPath string) bool {
	p := strings.TrimSpace(apkPath)
	for _, prefix := range []string{"/system/", "/vendor/", "/product/", "/system_ext/", "/apex/", "/odm/"} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// PullFromDevice extracts an installed Android app (single APK or split APKs
// bundled cleanly into `<pkg>.apks`) from a connected ADB device into the
// managed package vault and inspects its binary metadata.
func (m *Manager) PullFromDevice(ctx context.Context, req PullDeviceRequest) (*PackageItem, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cleanSerial, err := validateSerial(req.Serial)
	if err != nil {
		return nil, err
	}
	pkgName := strings.TrimSpace(req.PackageName)
	if !IsValidAndroidPackageName(pkgName) {
		return nil, fmt.Errorf("pkgvault: invalid Android package_name %q", req.PackageName)
	}
	if _, err := normalizeCategory(req.Category, false); err != nil {
		return nil, err
	}

	runner := m.getADBRunner()
	pathArgs := buildADBArgs(cleanSerial, "shell", "pm", "path", pkgName)
	out, err := runner(ctx, pathArgs...)
	if err != nil {
		if out != "" {
			return nil, fmt.Errorf("pkgvault: adb pm path %s failed: %s (%w)", pkgName, out, err)
		}
		return nil, fmt.Errorf("pkgvault: adb pm path %s failed: %w", pkgName, err)
	}

	remotePaths := parsePMPathOutput(out)
	if len(remotePaths) == 0 {
		return nil, fmt.Errorf("pkgvault: package %q not found on device", pkgName)
	}

	tmpDir, err := os.MkdirTemp("", "cap-pkgvault-pull-*")
	if err != nil {
		return nil, fmt.Errorf("pkgvault: create pull temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	sourceRef := "device:default"
	if cleanSerial != "" {
		sourceRef = "device:" + cleanSerial
	}

	var stagedPath string
	if len(remotePaths) == 1 {
		stagedPath = filepath.Join(tmpDir, pkgName+".apk")
		pullArgs := buildADBArgs(cleanSerial, "pull", remotePaths[0], stagedPath)
		if pullOut, perr := runner(ctx, pullArgs...); perr != nil {
			if pullOut != "" {
				return nil, fmt.Errorf("pkgvault: adb pull %s failed: %s (%w)", remotePaths[0], pullOut, perr)
			}
			return nil, fmt.Errorf("pkgvault: adb pull %s failed: %w", remotePaths[0], perr)
		}
	} else {
		pulledFiles := make([]string, 0, len(remotePaths))
		usedNames := make(map[string]int, len(remotePaths))
		assignedNames := make(map[string]struct{}, len(remotePaths))
		for idx, rp := range remotePaths {
			origBase := sanitizeFilename(filepath.Base(rp))
			if !strings.HasSuffix(strings.ToLower(origBase), ".apk") {
				origBase = fmt.Sprintf("split_%02d.apk", idx)
			}
			count := usedNames[origBase]
			usedNames[origBase] = count + 1
			base := origBase
			if count > 0 || func() bool { _, ok := assignedNames[base]; return ok }() {
				stem := strings.TrimSuffix(origBase, filepath.Ext(origBase))
				suffix := count
				if suffix == 0 {
					suffix = 1
				}
				for {
					candidate := fmt.Sprintf("%s_%d.apk", stem, suffix)
					if _, exists := assignedNames[candidate]; !exists {
						base = candidate
						break
					}
					suffix++
				}
			}
			assignedNames[base] = struct{}{}

			localSplit := filepath.Join(tmpDir, base)
			pullArgs := buildADBArgs(cleanSerial, "pull", rp, localSplit)
			if pullOut, perr := runner(ctx, pullArgs...); perr != nil {
				if pullOut != "" {
					return nil, fmt.Errorf("pkgvault: adb pull split %s failed: %s (%w)", rp, pullOut, perr)
				}
				return nil, fmt.Errorf("pkgvault: adb pull split %s failed: %w", rp, perr)
			}
			pulledFiles = append(pulledFiles, localSplit)
		}

		stagedPath = filepath.Join(tmpDir, pkgName+".apks")
		if err := zipFilesStored(stagedPath, pulledFiles); err != nil {
			return nil, fmt.Errorf("pkgvault: bundle split APKs: %w", err)
		}
	}

	return m.ImportLocal(ImportRequest{
		FilePath:      stagedPath,
		Platform:      PlatformAndroid,
		Category:      req.Category,
		Tags:          req.Tags,
		Notes:         req.Notes,
		CopyIntoVault: true,
		Source:        SourceADBPull,
		SourceRef:     sourceRef,
	})
}

// InstallToDevice installs an indexed Android .apk (via `adb install -r`) or
// split .apks/.xapk bundle (via `adb install-multiple -r`) onto an ADB device.
func (m *Manager) InstallToDevice(ctx context.Context, id, serial string) (*InstallResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cleanSerial, err := validateSerial(serial)
	if err != nil {
		return nil, err
	}

	item, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if !fileExistsRegular(item.FilePath) {
		return nil, fmt.Errorf("pkgvault: package file %q does not exist on disk", item.FilePath)
	}

	format := strings.ToLower(strings.TrimSpace(item.Format))
	if format == "" {
		_, format = DetectPlatformAndFormat(item.FilePath)
	}
	if format != "apk" && format != "apks" && format != "xapk" {
		return nil, fmt.Errorf("pkgvault: install only supports Android .apk, .apks, and .xapk packages (got %q)", format)
	}

	runner := m.getADBRunner()
	start := time.Now()
	var out string
	var runErr error

	if format == "apk" {
		args := buildADBArgs(cleanSerial, "install", "-r", item.FilePath)
		out, runErr = runner(ctx, args...)
	} else {
		tmpDir, merr := os.MkdirTemp("", "cap-pkgvault-install-*")
		if merr != nil {
			return nil, fmt.Errorf("pkgvault: create install staging dir: %w", merr)
		}
		defer os.RemoveAll(tmpDir)

		splits, serr := extractSplitAPKsForInstall(item.FilePath, tmpDir)
		if serr != nil {
			return nil, serr
		}
		cmdArgs := make([]string, 0, len(splits)+2)
		cmdArgs = append(cmdArgs, "install-multiple", "-r")
		cmdArgs = append(cmdArgs, splits...)
		args := buildADBArgs(cleanSerial, cmdArgs...)
		out, runErr = runner(ctx, args...)
	}

	if runErr != nil {
		if errors.Is(runErr, exec.ErrNotFound) {
			return nil, fmt.Errorf("pkgvault: adb binary not found in PATH: %w", runErr)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}

	durationMs := time.Since(start).Milliseconds()
	ok := runErr == nil && !isADBInstallFailureOutput(out)
	output := strings.TrimSpace(out)
	if output == "" && runErr != nil {
		output = runErr.Error()
	}

	return &InstallResult{
		ID:          item.ID,
		PackageName: item.PackageName,
		Serial:      cleanSerial,
		OK:          ok,
		Output:      output,
		DurationMs:  durationMs,
	}, nil
}

func buildADBArgs(serial string, args ...string) []string {
	full := make([]string, 0, len(args)+2)
	if serial != "" {
		full = append(full, "-s", serial)
	}
	full = append(full, args...)
	return full
}

func parsePMPathOutput(out string) []string {
	var paths []string
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "package:") {
			continue
		}
		p := strings.TrimSpace(strings.TrimPrefix(line, "package:"))
		if strings.HasPrefix(p, "/") && !strings.ContainsAny(p, "\r\n\x00") {
			paths = append(paths, p)
		}
	}
	return paths
}

func isADBInstallFailureOutput(out string) bool {
	return strings.Contains(out, "Failure [") || strings.Contains(out, "INSTALL_FAILED_") || strings.Contains(out, "adb: failed to install")
}

func zipFilesStored(dstZip string, files []string) error {
	f, err := os.OpenFile(dstZip, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(f)

	for _, src := range files {
		if err := addFileToZipStored(zw, src); err != nil {
			_ = zw.Close()
			_ = f.Close()
			_ = os.Remove(dstZip)
			return err
		}
	}
	if err := zw.Close(); err != nil {
		_ = f.Close()
		_ = os.Remove(dstZip)
		return err
	}
	return f.Close()
}

func addFileToZipStored(zw *zip.Writer, srcPath string) error {
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()

	st, err := in.Stat()
	if err != nil {
		return err
	}
	hdr, err := zip.FileInfoHeader(st)
	if err != nil {
		return err
	}
	hdr.Name = sanitizeFilename(filepath.Base(srcPath))
	hdr.Method = zip.Store

	w, err := zw.CreateHeader(hdr)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, in)
	return err
}

func extractSplitAPKsForInstall(bundlePath, dstDir string) ([]string, error) {
	zr, err := zip.OpenReader(bundlePath)
	if err != nil {
		return nil, fmt.Errorf("pkgvault: open split bundle %q: %w", bundlePath, err)
	}
	defer zr.Close()

	var apkEntries []*zip.File
	for _, zf := range zr.File {
		clean, ok := validateZipEntry(zf.Name)
		if !ok {
			return nil, fmt.Errorf("pkgvault: rejected unsafe zip entry %q", zf.Name)
		}
		if zf.FileInfo().IsDir() {
			continue
		}
		if strings.HasSuffix(strings.ToLower(clean), ".apk") {
			apkEntries = append(apkEntries, zf)
		}
	}
	if len(apkEntries) == 0 {
		return nil, fmt.Errorf("pkgvault: no embedded .apk entries found in %q", filepath.Base(bundlePath))
	}
	if len(apkEntries) > maxSplitBundleAPKs {
		return nil, fmt.Errorf("pkgvault: split bundle contains %d APKs (exceeds limit %d)", len(apkEntries), maxSplitBundleAPKs)
	}

	sort.SliceStable(apkEntries, func(i, j int) bool {
		return splitAPKPriority(apkEntries[i].Name) < splitAPKPriority(apkEntries[j].Name)
	})

	extracted := make([]string, 0, len(apkEntries))
	var totalBytes int64
	for idx, entry := range apkEntries {
		remaining := maxSplitTotalBytes - totalBytes
		if remaining <= 0 {
			return nil, errors.New("pkgvault: split bundle extraction exceeded 512 MiB limit")
		}
		entryLimit := min(maxSplitAPKBytes, remaining)
		safeBase := sanitizeFilename(filepath.Base(entry.Name))
		if !strings.HasSuffix(strings.ToLower(safeBase), ".apk") {
			safeBase = fmt.Sprintf("split_%02d.apk", idx)
		}
		dstPath := filepath.Join(dstDir, fmt.Sprintf("%02d_%s", idx, safeBase))
		if !isStrictlyInsideDir(dstDir, dstPath) {
			return nil, errors.New("pkgvault: extracted split path escapes temp dir")
		}
		n, err := extractZipEntryToFile(entry, dstPath, entryLimit)
		if err != nil {
			return nil, fmt.Errorf("pkgvault: extract split %q: %w", entry.Name, err)
		}
		totalBytes += n
		extracted = append(extracted, dstPath)
	}
	return extracted, nil
}
