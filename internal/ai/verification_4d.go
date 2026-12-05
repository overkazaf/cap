package ai

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// SwarmEventFixationAlert is emitted when the Runtime Metacognitive Backtrack
	// Watchdog intercepts a lane attempting an unverified or contradiction-blind
	// high-confidence confirmation.
	SwarmEventFixationAlert = "fixation_alert"

	// PaperReferenceURL cites the Four-Dimensional LLM Deobfuscation Framework
	// and Anti-Narrative-Fixation methodology (overkazaf + Quarkslab / Tkachenko et al.).
	PaperReferenceURL = "https://overkazaf.github.io/blogs/posts/llm-deobfuscation-quarkslab-four-dimensional-framework/"

	// Hypothesis ledger statuses.
	HypothesisStatusProposed   = "proposed"
	HypothesisStatusTesting    = "testing"
	HypothesisStatusVerified   = "verified"
	HypothesisStatusFalsified  = "falsified"
	HypothesisStatusSuperseded = "superseded"

	// Four-Dimensional evaluation axis keys.
	FourDimReasoningDepth     = "reasoning_depth"
	FourDimPatternRecognition = "pattern_recognition"
	FourDimNoiseFiltering     = "noise_filtering"
	FourDimContextIntegration = "context_integration"

	// Dimension status grades.
	FourDimStatusPass = "pass"
	FourDimStatusWarn = "warn"
	FourDimStatusFail = "fail"

	// Five Narrative Fixation detector codes.
	FixationConfidenceInflation    = "confidence_inflation"
	FixationContradictionBlindness = "contradiction_blindness"
	FixationEchoChamber            = "echo_chamber"
	FixationPrematureLockin        = "premature_lockin"
	FixationArtifactClaimDrift     = "artifact_claim_drift"

	// Audit overall verdict values.
	AuditVerdictVerified           = "verified"
	AuditVerdictNeedsFalsification = "needs_falsification"
	AuditVerdictFixationRisk       = "fixation_risk"
	AuditVerdictIncomplete         = "incomplete"

	// Fixation risk levels.
	FixationRiskLow      = "low"
	FixationRiskModerate = "moderate"
	FixationRiskHigh     = "high"

	maxAuditFileInspectBytes = 2 * 1024 * 1024 // 2 MiB hard cap per inspected artifact
	auditLLMCriticTimeout    = 45 * time.Second
	pyCompileCheckTimeout    = 5 * time.Second
	maxPersistedHypotheses   = 120
)

// SwarmHypothesis tracks one explicit, falsifiable technical claim in the
// Anti-Narrative-Fixation Hypothesis Ledger.
type SwarmHypothesis struct {
	ID                 string   `json:"id"`
	Phase              int      `json:"phase"`
	Role               string   `json:"role"`
	Claim              string   `json:"claim"`
	Status             string   `json:"status"` // "proposed" | "testing" | "verified" | "falsified" | "superseded"
	Confidence         float64  `json:"confidence"`
	SupportingEvidence []string `json:"supporting_evidence,omitempty"`
	CounterEvidence    []string `json:"counter_evidence,omitempty"`
	FalsificationTest  string   `json:"falsification_test,omitempty"`
	BacktrackFromID    string   `json:"backtrack_from_id,omitempty"`
	CreatedAt          string   `json:"created_at"`
	UpdatedAt          string   `json:"updated_at"`
}

// Clone returns a deep copy of SwarmHypothesis.
func (h SwarmHypothesis) Clone() SwarmHypothesis {
	cp := h
	if h.SupportingEvidence != nil {
		cp.SupportingEvidence = append([]string(nil), h.SupportingEvidence...)
	}
	if h.CounterEvidence != nil {
		cp.CounterEvidence = append([]string(nil), h.CounterEvidence...)
	}
	return cp
}

func cloneSwarmHypotheses(in []SwarmHypothesis) []SwarmHypothesis {
	if len(in) == 0 {
		return nil
	}
	out := make([]SwarmHypothesis, len(in))
	for i, h := range in {
		out[i] = h.Clone()
	}
	return out
}

// FourDimScore records one axis of the Quarkslab / Tkachenko et al.
// Four-Dimensional Evaluation Framework.
type FourDimScore struct {
	Dimension string   `json:"dimension"` // "reasoning_depth" | "pattern_recognition" | "noise_filtering" | "context_integration"
	Score     int      `json:"score"`     // 0..100
	Status    string   `json:"status"`    // "pass" | "warn" | "fail"
	Evidence  []string `json:"evidence,omitempty"`
	Deficits  []string `json:"deficits,omitempty"`
}

// Clone returns a deep copy of FourDimScore.
func (d FourDimScore) Clone() FourDimScore {
	cp := d
	if d.Evidence != nil {
		cp.Evidence = append([]string(nil), d.Evidence...)
	}
	if d.Deficits != nil {
		cp.Deficits = append([]string(nil), d.Deficits...)
	}
	return cp
}

// FixationSignal identifies one detected narrative fixation failure mode.
type FixationSignal struct {
	Code     string `json:"code"`     // "confidence_inflation" | "contradiction_blindness" | "echo_chamber" | "premature_lockin" | "artifact_claim_drift"
	Severity string `json:"severity"` // "high" | "medium" | "low"
	Phase    int    `json:"phase,omitempty"`
	Role     string `json:"role,omitempty"`
	Detail   string `json:"detail"`
	Remedy   string `json:"remedy"`
}

// ArtifactCheck records deterministic hard verification results for one
// on-disk workspace script, deployment bundle file, or technical writeup.
type ArtifactCheck struct {
	Path         string   `json:"path"`
	Category     string   `json:"category"` // "workspace" | "deployment" | "writeup"
	Passed       bool     `json:"passed"`
	SyntaxOK     bool     `json:"syntax_ok"`
	Placeholders []string `json:"placeholders,omitempty"`
	Issues       []string `json:"issues,omitempty"`
	SHA256       string   `json:"sha256,omitempty"`
	SizeBytes    int64    `json:"size_bytes,omitempty"`
}

// Clone returns a deep copy of ArtifactCheck.
func (a ArtifactCheck) Clone() ArtifactCheck {
	cp := a
	if a.Placeholders != nil {
		cp.Placeholders = append([]string(nil), a.Placeholders...)
	}
	if a.Issues != nil {
		cp.Issues = append([]string(nil), a.Issues...)
	}
	return cp
}

// FourDimAuditReport captures the complete 4D evaluation, Anti-Narrative-Fixation
// signals, normalized hypothesis ledger, hard artifact verification checks, and
// concrete falsification action plan for a case.
type FourDimAuditReport struct {
	CaseID               string            `json:"case_id"`
	AuditedAt            string            `json:"audited_at"`
	OverallVerdict       string            `json:"overall_verdict"` // "verified" | "needs_falsification" | "fixation_risk" | "incomplete"
	OverallScore         int               `json:"overall_score"`
	FixationRiskScore    int               `json:"fixation_risk_score"` // 0..100 (lower is better!)
	FixationRiskLevel    string            `json:"fixation_risk_level"` // "low" | "moderate" | "high"
	Dimensions           []FourDimScore    `json:"dimensions"`
	ObfuscationProfile   []string          `json:"obfuscation_profile,omitempty"`
	FixationSignals      []FixationSignal  `json:"fixation_signals,omitempty"`
	Hypotheses           []SwarmHypothesis `json:"hypotheses,omitempty"`
	ArtifactChecks       []ArtifactCheck   `json:"artifact_checks,omitempty"`
	FalsificationActions []string          `json:"falsification_actions,omitempty"`
	FalsificationPrompt  string            `json:"falsification_prompt,omitempty"`
	AuditorModel         string            `json:"auditor_model,omitempty"`
	Fallback             bool              `json:"fallback,omitempty"`
	PromptTokens         int               `json:"prompt_tokens,omitempty"`
	CompletionTokens     int               `json:"completion_tokens,omitempty"`
	ReferenceURL         string            `json:"reference_url"`
}

// Clone returns a deep copy of FourDimAuditReport.
func (r *FourDimAuditReport) Clone() *FourDimAuditReport {
	if r == nil {
		return nil
	}
	cp := *r
	if r.Dimensions != nil {
		cp.Dimensions = make([]FourDimScore, len(r.Dimensions))
		for i, d := range r.Dimensions {
			cp.Dimensions[i] = d.Clone()
		}
	}
	if r.ObfuscationProfile != nil {
		cp.ObfuscationProfile = append([]string(nil), r.ObfuscationProfile...)
	}
	if r.FixationSignals != nil {
		cp.FixationSignals = append([]FixationSignal(nil), r.FixationSignals...)
	}
	cp.Hypotheses = cloneSwarmHypotheses(r.Hypotheses)
	if r.ArtifactChecks != nil {
		cp.ArtifactChecks = make([]ArtifactCheck, len(r.ArtifactChecks))
		for i, a := range r.ArtifactChecks {
			cp.ArtifactChecks[i] = a.Clone()
		}
	}
	if r.FalsificationActions != nil {
		cp.FalsificationActions = append([]string(nil), r.FalsificationActions...)
	}
	return &cp
}

// --- Placeholder & Obfuscation Detection Patterns ---

type placeholderPattern struct {
	label string
	re    *regexp.Regexp
}

var artifactPlaceholderPatterns = []placeholderPattern{
	{label: "TODO", re: regexp.MustCompile(`\bTODO\b`)},
	{label: "FIXME", re: regexp.MustCompile(`\bFIXME\b`)},
	{label: "空槽位", re: regexp.MustCompile(`空槽位`)},
	{label: "placeholder", re: regexp.MustCompile(`(?i)\bplaceholder\b`)},
	{label: "REPLACE_ME", re: regexp.MustCompile(`(?i)\bREPLACE_ME\b`)},
	{label: "YOUR_KEY", re: regexp.MustCompile(`(?i)\bYOUR_(?:KEY|SECRET|TOKEN|API_KEY)\b`)},
	{label: "NotImplementedError", re: regexp.MustCompile(`\bNotImplementedError\b`)},
	{label: "pass # stub", re: regexp.MustCompile(`(?i)\bpass\s*#\s*stub\b`)},
}

type obfuscationRule struct {
	label string
	high  bool
	re    *regexp.Regexp
}

var obfuscationProfileRules = []obfuscationRule{
	{label: "OLLVM", high: true, re: regexp.MustCompile(`(?i)\bollv?m\b`)},
	{label: "CFF (Control Flow Flattening)", high: true, re: regexp.MustCompile(`(?i)(?:control[\s_-]?flow[\s_-]?flatten|\bcff\b|控制流平坦)`)},
	{label: "BCF (Bogus Control Flow)", high: false, re: regexp.MustCompile(`(?i)(?:bogus[\s_-]?control[\s_-]?flow|\bbcf\b|虚假控制流|opaque[\s_-]?predicate|不透明谓词)`)},
	{label: "IS (Instruction Substitution)", high: true, re: regexp.MustCompile(`(?i)(?:instruction[\s_-]?substitution|指令替换|mixed[\s_-]?boolean[\s_-]?arithmetic|\bmba\b)`)},
	{label: "VMP / Virtualization", high: true, re: regexp.MustCompile(`(?i)(?:\bvmp\b|vmprotect|virtualiz(?:ed|ation)|虚拟机保护)`)},
	{label: "Whitebox Crypto", high: true, re: regexp.MustCompile(`(?i)(?:white[\s_-]?box|白盒加密|白盒)`)},
	{label: "Packing / DexShell", high: true, re: regexp.MustCompile(`(?i)(?:dexshell|jiagu|dexguard|bangcle|secneo|加壳|\bpacked\b|\bpacker\b)`)},
	{label: "Anti-Debug / RASP / Frida Detection", high: true, re: regexp.MustCompile(`(?i)(?:anti[\s_-]?debug|anti[\s_-]?frida|\brasp\b|tracerpid|ptrace[\s_-]?deny|反调试|frida[\s_-]?detect)`)},
	{label: "SecurityGuard / Native Hardening", high: true, re: regexp.MustCompile(`(?i)(?:securityguard|libsgmain|libsgsecurity|libmtguard|libnmsp|安全保镖)`)},
	{label: "Stripped ELF Symbols", high: false, re: regexp.MustCompile(`(?i)(?:\bstripped\b|no[\s_-]?symtab|去符号|无符号表)`)},
}

// --- Confinement & Path-Safety Helpers ---

func ensureStrictSubpathAI(baseDir, targetPath string) error {
	cleanBase := filepath.Clean(baseDir)
	cleanTarget := filepath.Clean(targetPath)
	rel, err := filepath.Rel(cleanBase, cleanTarget)
	if err != nil {
		return fmt.Errorf("compute relative path: %w", err)
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("path %q escapes base directory", targetPath)
	}
	return nil
}

func isPathSymlink(path string) (bool, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return fi.Mode()&os.ModeSymlink != 0, nil
}

// resolveConfinedCaseSubdir resolves <capDir>/<parent>/<safeCaseID>, rejecting
// traversal, symlinks, and non-directory collisions. When create is true, the
// directory tree is created with strict 0700 permissions.
func resolveConfinedCaseSubdir(capDir, parentSubdir, caseID string, create bool) (string, error) {
	cleanCap := strings.TrimSpace(capDir)
	if cleanCap == "" {
		return "", errors.New("cap directory is not configured")
	}
	safeCaseID, err := safeCaseIDFilename(caseID)
	if err != nil {
		return "", err
	}

	absCap, err := filepath.Abs(filepath.Clean(cleanCap))
	if err != nil {
		return "", fmt.Errorf("resolve cap directory: %w", err)
	}
	baseDir, err := filepath.Abs(filepath.Clean(filepath.Join(absCap, parentSubdir)))
	if err != nil {
		return "", fmt.Errorf("resolve %s base dir: %w", parentSubdir, err)
	}
	if err := ensureStrictSubpathAI(absCap, baseDir); err != nil {
		return "", err
	}
	targetDir, err := filepath.Abs(filepath.Clean(filepath.Join(baseDir, safeCaseID)))
	if err != nil {
		return "", fmt.Errorf("resolve %s case dir: %w", parentSubdir, err)
	}
	if err := ensureStrictSubpathAI(baseDir, targetDir); err != nil {
		return "", err
	}

	if isLink, lerr := isPathSymlink(baseDir); lerr != nil {
		return "", fmt.Errorf("lstat %s base dir: %w", parentSubdir, lerr)
	} else if isLink {
		return "", fmt.Errorf("%s base directory must not be a symlink", parentSubdir)
	}

	if fi, lerr := os.Lstat(targetDir); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%s directory for %q must not be a symlink", parentSubdir, safeCaseID)
		}
		if !fi.IsDir() {
			return "", fmt.Errorf("%s path for %q exists and is not a directory", parentSubdir, safeCaseID)
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return "", fmt.Errorf("lstat %s case dir: %w", parentSubdir, lerr)
	} else if !create {
		return targetDir, nil
	}

	if create {
		if err := os.MkdirAll(baseDir, 0o700); err != nil {
			return "", fmt.Errorf("create %s base dir: %w", parentSubdir, err)
		}
		_ = os.Chmod(baseDir, 0o700)
		if err := os.Mkdir(targetDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("create %s case dir: %w", parentSubdir, err)
		}
		if err := os.Chmod(targetDir, 0o700); err != nil {
			return "", fmt.Errorf("chmod %s case dir: %w", parentSubdir, err)
		}
	}

	if _, statErr := os.Lstat(targetDir); statErr == nil {
		realBase, err := filepath.EvalSymlinks(baseDir)
		if err != nil {
			return "", fmt.Errorf("resolve %s base symlinks: %w", parentSubdir, err)
		}
		realTarget, err := filepath.EvalSymlinks(targetDir)
		if err != nil {
			return "", fmt.Errorf("resolve %s case symlinks: %w", parentSubdir, err)
		}
		if err := ensureStrictSubpathAI(realBase, realTarget); err != nil {
			return "", err
		}
	}
	return targetDir, nil
}

type confinedWalkFile struct {
	FullPath string
	RelPath  string // POSIX slash relative path within rootDir
	Size     int64
}

// walkConfinedRegularFiles walks rootDir safely without following symlinks,
// verifying every yielded file resides strictly within rootDir after symlink resolution.
func walkConfinedRegularFiles(rootDir string) ([]confinedWalkFile, error) {
	fi, err := os.Lstat(rootDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return nil, fmt.Errorf("source directory %q is invalid or symlink", rootDir)
	}
	realRoot, err := filepath.EvalSymlinks(rootDir)
	if err != nil {
		return nil, err
	}

	var out []confinedWalkFile
	var walk func(curDir, relPrefix string) error
	walk = func(curDir, relPrefix string) error {
		entries, readErr := os.ReadDir(curDir)
		if readErr != nil {
			return readErr
		}
		for _, entry := range entries {
			name := entry.Name()
			if name == "" || name == "." || name == ".." || strings.HasPrefix(name, ".") || name == "__pycache__" {
				continue
			}
			full := filepath.Join(curDir, name)
			info, lerr := os.Lstat(full)
			if lerr != nil {
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				continue
			}
			rel := name
			if relPrefix != "" {
				rel = relPrefix + "/" + name
			}
			if info.IsDir() {
				realSub, rerr := filepath.EvalSymlinks(full)
				if rerr != nil || ensureStrictSubpathAI(realRoot, realSub) != nil {
					continue
				}
				if err := walk(full, rel); err != nil {
					return err
				}
				continue
			}
			if !info.Mode().IsRegular() {
				continue
			}
			realFile, rerr := filepath.EvalSymlinks(full)
			if rerr != nil || ensureStrictSubpathAI(realRoot, realFile) != nil {
				continue
			}
			out = append(out, confinedWalkFile{
				FullPath: full,
				RelPath:  filepath.ToSlash(rel),
				Size:     info.Size(),
			})
		}
		return nil
	}
	if err := walk(rootDir, ""); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].RelPath < out[j].RelPath
	})
	return out, nil
}

// --- Hard Deterministic Artifact Inspection ---

func readFileBoundedAndHash(path string, maxBytes int64) (raw []byte, size int64, shaHex string, truncated bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, "", false, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, 0, "", false, err
	}
	size = info.Size()

	h := sha256.New()
	if size <= maxBytes {
		var buf bytes.Buffer
		buf.Grow(int(size))
		if _, err := io.Copy(io.MultiWriter(h, &buf), io.LimitReader(f, maxBytes+1)); err != nil {
			return nil, size, "", false, err
		}
		return buf.Bytes(), int64(buf.Len()), hex.EncodeToString(h.Sum(nil)), false, nil
	}

	// Oversized file: hash full stream without buffering into RAM beyond cap.
	n, err := io.Copy(h, f)
	if err != nil {
		return nil, size, "", true, err
	}
	return nil, n, hex.EncodeToString(h.Sum(nil)), true, nil
}

func isLikelyTextArtifact(path string, data []byte) bool {
	ext := strings.ToLower(filepath.Ext(path))
	base := strings.ToLower(filepath.Base(path))
	switch ext {
	case ".py", ".js", ".mjs", ".cjs", ".ts", ".java", ".kt", ".go", ".c", ".cc", ".cpp", ".h", ".sh",
		".json", ".yml", ".yaml", ".toml", ".xml", ".md", ".txt", ".html", ".htm", ".css", ".sql", ".ini", ".cfg", ".conf", ".env":
		return true
	}
	if base == "dockerfile" || base == "makefile" || strings.HasPrefix(base, "dockerfile.") {
		return true
	}
	if len(data) == 0 {
		return true
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return false
	}
	return utf8.Valid(data)
}

func scanArtifactPlaceholders(text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	var found []string
	seen := make(map[string]struct{})
	for _, pat := range artifactPlaceholderPatterns {
		if pat.re.MatchString(text) {
			if _, dup := seen[pat.label]; !dup {
				seen[pat.label] = struct{}{}
				found = append(found, pat.label)
			}
		}
	}
	return found
}

// checkPythonSyntaxWithPyCompile validates Python source via `python3 -m py_compile`
// inside an isolated temp directory so the workspace is never polluted with __pycache__.
// If python3 is unavailable on PATH, syntax validation is cleanly skipped (ok=true).
func checkPythonSyntaxWithPyCompile(data []byte, baseName string) (ok bool, errMsg string) {
	pyBin, err := exec.LookPath("python3")
	if err != nil {
		return true, ""
	}
	tmpDir, err := os.MkdirTemp("", "cap-4d-pycheck-*")
	if err != nil {
		return true, ""
	}
	defer os.RemoveAll(tmpDir)

	safeName := filepath.Base(strings.TrimSpace(baseName))
	if safeName == "" || safeName == "." || safeName == ".." || !strings.HasSuffix(strings.ToLower(safeName), ".py") {
		safeName = "check.py"
	}
	tmpFile := filepath.Join(tmpDir, safeName)
	if err := os.WriteFile(tmpFile, data, 0o600); err != nil {
		return true, ""
	}

	ctx, cancel := context.WithTimeout(context.Background(), pyCompileCheckTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, pyBin, "-m", "py_compile", tmpFile)
	cmd.Dir = tmpDir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if runErr := cmd.Run(); runErr != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return true, ""
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = runErr.Error()
		}
		if len(msg) > 280 {
			msg = truncatePrefixUTF8(msg, 280) + "..."
		}
		return false, "python syntax error: " + msg
	}
	return true, ""
}

func inspectSingleArtifactFile(fullPath, displayPath, category string) ArtifactCheck {
	chk := ArtifactCheck{
		Path:     displayPath,
		Category: category,
		SyntaxOK: true,
	}
	raw, size, shaHex, oversized, err := readFileBoundedAndHash(fullPath, maxAuditFileInspectBytes)
	if err != nil {
		chk.Passed = false
		chk.SyntaxOK = false
		chk.Issues = append(chk.Issues, fmt.Sprintf("read error: %v", err))
		return chk
	}
	chk.SizeBytes = size
	chk.SHA256 = shaHex

	if size == 0 {
		chk.Issues = append(chk.Issues, "artifact file is empty (0 bytes)")
		chk.Passed = false
		return chk
	}
	if oversized {
		// Binary / oversized payload >2 MiB: integrity hashed, skip text scan.
		chk.Passed = true
		return chk
	}

	if isLikelyTextArtifact(fullPath, raw) {
		text := string(raw)
		if placeholders := scanArtifactPlaceholders(text); len(placeholders) > 0 {
			chk.Placeholders = placeholders
			chk.Issues = append(chk.Issues, fmt.Sprintf("unfinished placeholder(s) detected: %s", strings.Join(placeholders, ", ")))
		}
	}

	ext := strings.ToLower(filepath.Ext(fullPath))
	base := strings.ToLower(filepath.Base(fullPath))
	switch ext {
	case ".json":
		if !json.Valid(raw) {
			chk.SyntaxOK = false
			chk.Issues = append(chk.Issues, "invalid JSON syntax")
		} else if base == "openapi.json" {
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				chk.SyntaxOK = false
				chk.Issues = append(chk.Issues, "openapi.json must be a JSON object")
			} else {
				_, hasOpenAPI := doc["openapi"]
				_, hasPaths := doc["paths"]
				if !hasOpenAPI && !hasPaths {
					chk.Issues = append(chk.Issues, "openapi.json missing required 'openapi' / 'paths' fields")
				}
			}
		}
	case ".py":
		if pyOK, pyErr := checkPythonSyntaxWithPyCompile(raw, filepath.Base(fullPath)); !pyOK {
			chk.SyntaxOK = false
			chk.Issues = append(chk.Issues, pyErr)
		}
	}

	chk.Passed = chk.SyntaxOK && len(chk.Placeholders) == 0 && len(chk.Issues) == 0
	return chk
}

func matchesCaseWriteupFilename(name, caseID, safeCaseID string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" || strings.HasPrefix(low, ".") {
		return false
	}
	for _, prefix := range []string{strings.ToLower(safeCaseID), strings.ToLower(strings.TrimSpace(caseID))} {
		if prefix == "" {
			continue
		}
		if low == prefix || strings.HasPrefix(low, prefix+"-") || strings.HasPrefix(low, prefix+"_") || strings.HasPrefix(low, prefix+".") {
			return true
		}
	}
	return false
}

func inspectCaseArtifacts4D(capDir, caseID string) []ArtifactCheck {
	paths, err := resolveCasePaths(capDir, caseID, nil)
	if err != nil {
		return nil
	}
	return inspectCaseArtifacts4DWithPaths(capDir, caseID, paths)
}

func inspectCaseArtifacts4DWithPaths(capDir, caseID string, paths ResolvedCasePaths) []ArtifactCheck {
	if !paths.Unified && strings.TrimSpace(capDir) == "" {
		return nil
	}
	safeCaseID, err := safeCaseIDFilename(caseID)
	if err != nil {
		return nil
	}

	var checks []ArtifactCheck

	// 1. Workspace scripts: unified (<root>/scripts + top-level scripts) and/or legacy <capDir>/workspaces/<safeCaseID>/
	for _, f := range collectCaseWorkspaceFiles(capDir, caseID, paths) {
		checks = append(checks, inspectSingleArtifactFile(f.FullPath, "workspace/"+f.RelPath, "workspace"))
	}

	// 2. Deployment bundle: unified (<root>/deploy) and/or legacy <capDir>/deployments/<safeCaseID>/
	for _, f := range collectCaseDeploymentFiles(capDir, caseID, paths) {
		checks = append(checks, inspectSingleArtifactFile(f.FullPath, "deployment/"+f.RelPath, "deployment"))
	}

	// 3. Generated writeups: unified (<root>/reports) and/or legacy <capDir>/ai-writeups/ & <capDir>/reports/
	for _, f := range collectCaseWriteupFiles(capDir, caseID, safeCaseID, paths) {
		checks = append(checks, inspectSingleArtifactFile(f.FullPath, "writeups/"+filepath.Base(f.RelPath), "writeup"))
	}

	sort.Slice(checks, func(i, j int) bool {
		if checks[i].Category != checks[j].Category {
			return checks[i].Category < checks[j].Category
		}
		return checks[i].Path < checks[j].Path
	})
	return checks
}

// --- Shared Evidence & Contradiction Predicates (used by Runtime Watchdog & 4D Audit) ---

func normalizeHypothesisStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case HypothesisStatusProposed, "open", "candidate", "unverified", "pending":
		return HypothesisStatusProposed
	case HypothesisStatusTesting, "in_progress", "investigating", "probing":
		return HypothesisStatusTesting
	case HypothesisStatusVerified, "confirmed", "proven", "passed":
		return HypothesisStatusVerified
	case HypothesisStatusFalsified, "rejected", "refuted", "disproven", "failed", "false":
		return HypothesisStatusFalsified
	case HypothesisStatusSuperseded, "deprecated", "replaced", "obsolete":
		return HypothesisStatusSuperseded
	default:
		return HypothesisStatusProposed
	}
}

func requiredVerificationToolsForRole(role string) []string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case SwarmRoleStatic:
		return []string{"jadx_search_source", "jadx_read_source", "static_analyze_so", "disasm_function", "deobf_scan", "apk_intake"}
	case SwarmRoleDynamic:
		return []string{"frida_run_hook", "flows_inspect", "flow_detail", "http_probe"}
	case SwarmRoleAlgo:
		return []string{"verify_parity", "http_probe", "workspace_run", "emulate_run", "crypto_analyze"}
	case SwarmRoleDeploy:
		return []string{"promote_gateway", "export_deployment", "http_probe", "verify_parity"}
	default:
		return nil
	}
}

func hardProofToolsForRole(role string) map[string]bool {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case SwarmRoleStatic:
		return map[string]bool{
			"apk_intake": true, "apk_inspect": true, "deobf_scan": true,
			"jadx_search_source": true, "jadx_read_source": true,
			"static_analyze_so": true, "disasm_function": true, "crypto_analyze": true,
		}
	case SwarmRoleDynamic:
		return map[string]bool{
			"frida_run_hook": true, "flows_inspect": true, "flow_detail": true, "http_probe": true,
		}
	case SwarmRoleAlgo:
		return map[string]bool{
			"verify_parity": true, "http_probe": true, "workspace_run": true,
			"emulate_run": true, "crypto_analyze": true,
		}
	case SwarmRoleDeploy:
		return map[string]bool{
			"promote_gateway": true, "export_deployment": true, "http_probe": true, "verify_parity": true,
		}
	default:
		return nil
	}
}

func isIndependentExecutionTool(tool string) bool {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "workspace_run", "emulate_run", "verify_parity", "http_probe", "promote_gateway", "export_deployment":
		return true
	default:
		return false
	}
}

func jsonHTTPStatusCode(raw string) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
		return 0
	}
	for _, k := range []string{"status_code", "http_status", "status"} {
		if v, ok := m[k].(float64); ok && v > 0 {
			return int(v)
		}
	}
	return 0
}

func jsonExplicitBoolFalse(raw, field string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
		return false
	}
	v, exists := m[field]
	if !exists {
		return false
	}
	b, ok := v.(bool)
	return ok && !b
}

func looksLikeZeroHitOutput(tool, output string) bool {
	t := strings.ToLower(strings.TrimSpace(tool))
	if t != "jadx_search_source" && t != "flows_inspect" && t != "deobf_scan" {
		return false
	}
	trimmed := strings.TrimSpace(output)
	if trimmed == "" {
		return false
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err == nil {
		if matches, ok := m["matches"].([]any); ok && len(matches) == 0 {
			return true
		}
		if flows, ok := m["flows"].([]any); ok && len(flows) == 0 {
			return true
		}
		for _, k := range []string{"total", "count", "match_count", "hits"} {
			if n, ok := m[k].(float64); ok && n == 0 {
				return true
			}
		}
		return false
	}
	low := strings.ToLower(trimmed)
	return strings.Contains(low, "0 matches") || strings.Contains(low, "no matches found") || strings.Contains(low, "0 hits")
}

// stepIsToolContradiction reports whether a tool step produced a hard failure,
// parity mismatch, HTTP 401/403/5xx rejection, non-zero script exit, or 0-hit search.
func stepIsToolContradiction(st AgentStep) (bool, string) {
	tool := strings.ToLower(strings.TrimSpace(st.Tool))
	if tool == "" {
		return false, ""
	}
	if strings.EqualFold(strings.TrimSpace(st.Status), "error") || strings.TrimSpace(st.Error) != "" {
		reason := strings.TrimSpace(st.Error)
		if reason == "" {
			reason = "tool returned error"
		}
		return true, fmt.Sprintf("%s error: %s", tool, normalizeSingleLine(reason, 120))
	}
	switch tool {
	case "verify_parity":
		if jsonExplicitBoolFalse(st.Output, "matched") {
			return true, "verify_parity returned matched=false"
		}
	case "http_probe":
		code := jsonHTTPStatusCode(st.Output)
		if code == 401 || code == 403 || code >= 500 {
			return true, fmt.Sprintf("http_probe returned HTTP %d", code)
		}
		if jsonExplicitBoolFalse(st.Output, "expect_passed") {
			return true, "http_probe assertions failed (expect_passed=false)"
		}
	case "workspace_run", "emulate_run":
		if jsonHasNonZeroExitCode(st.Output) {
			return true, fmt.Sprintf("%s exited with non-zero exit_code", tool)
		}
	}
	if looksLikeZeroHitOutput(tool, st.Output) {
		return true, fmt.Sprintf("%s returned 0 hits", tool)
	}
	return false, ""
}

// stepIsHardProofForRole returns true when st is a successful, non-contradicted
// verification tool invocation satisfying hard proof for role.
func stepIsHardProofForRole(role string, st AgentStep) bool {
	tool := strings.ToLower(strings.TrimSpace(st.Tool))
	if tool == "" {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(st.Status), "done") || strings.TrimSpace(st.Error) != "" {
		return false
	}
	allowed := hardProofToolsForRole(role)
	if !allowed[tool] {
		return false
	}
	if contradicted, _ := stepIsToolContradiction(st); contradicted {
		return false
	}
	switch tool {
	case "verify_parity":
		return jsonBoolFieldTrue(st.Output, "matched", false)
	case "http_probe":
		return jsonHTTPProbeAssertionsPassed(st.Output)
	case "workspace_run", "emulate_run":
		return !jsonHasNonZeroExitCode(st.Output)
	default:
		return true
	}
}

func laneHasUserVerifiedBlackboard(sess *SwarmSession, role string, phase int) bool {
	if sess == nil {
		return false
	}
	for _, e := range sess.Blackboard {
		if strings.EqualFold(strings.TrimSpace(e.UpdatedBy), "user") {
			if e.Role == role || resolveBlackboardEntryPhase(e) == phase {
				return true
			}
		}
	}
	return false
}

func laneHasHardToolProof(lane SwarmAgentLane, sess *SwarmSession) bool {
	for _, st := range lane.Steps {
		if stepIsHardProofForRole(lane.Role, st) {
			return true
		}
	}
	return laneHasUserVerifiedBlackboard(sess, lane.Role, lane.Phase)
}

func laneHasIndependentExecutionProof(lane SwarmAgentLane) bool {
	for _, st := range lane.Steps {
		tool := strings.ToLower(strings.TrimSpace(st.Tool))
		if !isIndependentExecutionTool(tool) {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(st.Status), "done") || strings.TrimSpace(st.Error) != "" {
			continue
		}
		if contradicted, _ := stepIsToolContradiction(st); contradicted {
			continue
		}
		switch tool {
		case "verify_parity":
			if jsonBoolFieldTrue(st.Output, "matched", false) {
				return true
			}
		case "http_probe":
			if jsonHTTPProbeAssertionsPassed(st.Output) {
				return true
			}
		default:
			return true
		}
	}
	return false
}

func laneHasUnaddressedContradiction(lane SwarmAgentLane, sess *SwarmSession, hypotheses []SwarmHypothesis) (bool, string) {
	lastContraIdx := -1
	lastContraReason := ""
	for i, st := range lane.Steps {
		if contra, reason := stepIsToolContradiction(st); contra {
			lastContraIdx = i
			lastContraReason = reason
		}
	}
	if lastContraIdx < 0 {
		return false, ""
	}

	// Check if a subsequent step after the last contradiction succeeded with hard proof.
	recoveredAfter := false
	for i := lastContraIdx + 1; i < len(lane.Steps); i++ {
		if stepIsHardProofForRole(lane.Role, lane.Steps[i]) {
			recoveredAfter = true
			break
		}
	}
	if recoveredAfter {
		return false, ""
	}

	// Check if the lane or session explicitly recorded a falsified hypothesis / rejected approach.
	// Note: intentionally inspect explicit WorkingMemory.RejectedHypotheses and sess.Hypotheses
	// rather than synthetic Blackboard-derived entries so stubborn summaries mentioning "mismatch"
	// never mask contradiction_blindness.
	if lane.WorkingMemory != nil && len(lane.WorkingMemory.RejectedHypotheses) > 0 {
		return false, ""
	}
	if sess != nil {
		if sess.WorkingMemory != nil && len(sess.WorkingMemory.RejectedHypotheses) > 0 {
			return false, ""
		}
		for _, h := range sess.Hypotheses {
			if (h.Role == lane.Role || h.Role == "") && h.Status == HypothesisStatusFalsified {
				return false, ""
			}
		}
	}
	_ = hypotheses
	return true, lastContraReason
}

// evaluateRuntimeFixationChallenge inspects a specialist lane attempting
// `action == "finish"` with verdict=="confirmed" and confidence>=0.80.
// It returns a non-nil FixationSignal and Metacognitive Backtrack Challenge
// prompt when either:
//  1. The lane just encountered unaddressed tool errors / parity failure / HTTP 401/403, OR
//  2. Required phase verification tools exist in toolMap and none were run successfully.
func evaluateRuntimeFixationChallenge(
	spec SwarmRoleSpec,
	toolMap map[string]AgentToolSpec,
	steps []AgentStep,
	sess *SwarmSession,
	laneWM *WorkingMemory,
	verdict string,
	confidence float64,
	locale string,
) (*FixationSignal, string) {
	if verdict != HarnessVerdictConfirmed || confidence < 0.80 {
		return nil, ""
	}
	tmpLane := SwarmAgentLane{
		Role:          spec.Role,
		Phase:         spec.Phase,
		Steps:         steps,
		WorkingMemory: laneWM,
		Verdict:       verdict,
		Confidence:    confidence,
	}

	// Priority 1: Unaddressed tool error / parity mismatch / HTTP 401/403 right before confirmed finish.
	if hasContra, reason := laneHasUnaddressedContradiction(tmpLane, sess, nil); hasContra {
		sig := &FixationSignal{
			Code:     FixationContradictionBlindness,
			Severity: "high",
			Phase:    spec.Phase,
			Role:     spec.Role,
			Detail:   fmt.Sprintf("Lane %s attempted confirmed finish (confidence=%.2f) right after unaddressed failure: %s", spec.Role, confidence, reason),
			Remedy:   "Either run a recovery verification tool proving the fix OR downgrade verdict to conditional/unproven and record the failed hypothesis as status='falsified'.",
		}
		var prompt string
		if NormalizeLocale(locale) == "zh-CN" {
			prompt = fmt.Sprintf(
				"【反叙事固着元认知拦截 · %s】你在刚刚遇到未解决的工具报错/校验失败（%s）后，仍试图以 verdict='confirmed'（confidence=%.2f）直接结束。严禁忽略反证强行自洽！请二选一：(1) 修正方案并重新调用硬验证工具取得成功实证；或 (2) 显式在 JSON 的 \"hypotheses\" 中将失效假设标为 \"status\": \"falsified\"（附 counter_evidence），并将 \"verdict\" 降级为 \"conditional\" 或 \"unproven\"。",
				sig.Code, reason, confidence,
			)
		} else {
			prompt = fmt.Sprintf(
				"[Anti-Narrative-Fixation Metacognitive Backtrack · %s] You attempted to finish with verdict='confirmed' (confidence=%.2f) immediately after an unaddressed failure (%s). Do NOT rationalize past counter-evidence. You MUST either: (1) pivot and run a hard verification tool that succeeds, OR (2) record the refuted assumption in \"hypotheses\" with \"status\": \"falsified\" and \"counter_evidence\", and downgrade \"verdict\" to \"conditional\" or \"unproven\".",
				sig.Code, confidence, reason,
			)
		}
		return sig, prompt
	}

	// Priority 2: Required verification tools for this phase are available in toolMap,
	// yet the lane ran NONE of them before claiming high-confidence confirmed.
	reqTools := requiredVerificationToolsForRole(spec.Role)
	var availableReq []string
	for _, name := range reqTools {
		if _, exists := toolMap[name]; exists {
			availableReq = append(availableReq, name)
		}
	}
	if len(availableReq) == 0 {
		return nil, ""
	}
	if laneHasHardToolProof(tmpLane, sess) {
		return nil, ""
	}

	code := FixationConfidenceInflation
	if spec.Role == SwarmRoleAlgo || spec.Role == SwarmRoleDeploy {
		code = FixationEchoChamber
	}
	toolList := strings.Join(availableReq, ", ")
	sig := &FixationSignal{
		Code:     code,
		Severity: "high",
		Phase:    spec.Phase,
		Role:     spec.Role,
		Detail:   fmt.Sprintf("Lane %s attempted confirmed finish (confidence=%.2f) without executing any phase verification tool (%s)", spec.Role, confidence, toolList),
		Remedy:   fmt.Sprintf("Execute at least one phase verification tool (%s) or downgrade verdict to conditional/unproven with explicit falsification_test.", toolList),
	}
	var prompt string
	if NormalizeLocale(locale) == "zh-CN" {
		prompt = fmt.Sprintf(
			"【反叙事固着元认知拦截 · %s】你在尚未调用任何本阶段必需验证工具（%s）的情况下，试图以 verdict='confirmed'（confidence=%.2f）直接结案。Agent 推断只是『假设』而非最终答案！请二选一：(1) 立即调用上述验证工具之一获取可执行硬证据；或 (2) 将 \"verdict\" 降级为 \"conditional\"/\"unproven\"，并在 \"hypotheses\" 中写明 \"status\": \"proposed\" 与可证伪的 \"falsification_test\"。",
			sig.Code, toolList, confidence,
		)
	} else {
		prompt = fmt.Sprintf(
			"[Anti-Narrative-Fixation Metacognitive Backtrack · %s] You attempted to finish with verdict='confirmed' (confidence=%.2f) without running ANY required verification tool for Phase %d (%s). An unverified claim is only a hypothesis. You MUST either: (1) invoke one of (%s) now to obtain hard executable proof, OR (2) downgrade \"verdict\" to \"conditional\"/\"unproven\" and record an explicit \"falsification_test\" in \"hypotheses\".",
			sig.Code, confidence, spec.Phase, toolList, toolList,
		)
	}
	return sig, prompt
}

// --- Obfuscation Profile & Hypothesis Ledger Extraction ---

func detectObfuscationProfile(sess *SwarmSession) []string {
	if sess == nil {
		return nil
	}
	var corpus strings.Builder
	corpus.WriteString(sess.Goal)
	corpus.WriteByte('\n')
	for _, e := range sess.Blackboard {
		corpus.WriteString(e.Title)
		corpus.WriteByte(' ')
		corpus.WriteString(e.Value)
		corpus.WriteByte(' ')
		corpus.WriteString(e.Evidence)
		corpus.WriteByte('\n')
	}
	for _, ln := range sess.Lanes {
		corpus.WriteString(ln.Conclusion)
		corpus.WriteByte('\n')
		for _, f := range ln.KeyFindings {
			corpus.WriteString(f)
			corpus.WriteByte('\n')
		}
		for _, st := range ln.Steps {
			corpus.WriteString(st.Plan)
			corpus.WriteByte(' ')
			if len(st.Output) > 4096 {
				corpus.WriteString(truncatePrefixUTF8(st.Output, 4096))
			} else {
				corpus.WriteString(st.Output)
			}
			corpus.WriteByte('\n')
		}
	}
	if sess.WorkingMemory != nil {
		corpus.WriteString(sess.WorkingMemory.Summary)
		corpus.WriteByte('\n')
		for _, s := range sess.WorkingMemory.ConfirmedFacts {
			corpus.WriteString(s)
			corpus.WriteByte('\n')
		}
		for _, s := range sess.WorkingMemory.RejectedHypotheses {
			corpus.WriteString(s)
			corpus.WriteByte('\n')
		}
	}

	text := corpus.String()
	var profile []string
	for _, rule := range obfuscationProfileRules {
		if rule.re.MatchString(text) {
			profile = append(profile, rule.label)
		}
	}
	if len(profile) >= 2 {
		profile = append(profile, "Combined Obfuscation")
	}
	return profile
}

func hasHighTierObfuscation(profile []string) bool {
	highSet := make(map[string]bool, len(obfuscationProfileRules)+1)
	for _, r := range obfuscationProfileRules {
		if r.high {
			highSet[r.label] = true
		}
	}
	highSet["Combined Obfuscation"] = true
	for _, p := range profile {
		if highSet[p] {
			return true
		}
	}
	return false
}

func hypothesisStatusPrecedence(st string) int {
	switch normalizeHypothesisStatus(st) {
	case HypothesisStatusFalsified:
		return 5
	case HypothesisStatusSuperseded:
		return 4
	case HypothesisStatusVerified:
		return 3
	case HypothesisStatusTesting:
		return 2
	default:
		return 1
	}
}

func extractAndNormalizeHypotheses(sess *SwarmSession, now string) []SwarmHypothesis {
	if sess == nil {
		return nil
	}
	if now == "" {
		now = time.Now().UTC().Format(time.RFC3339)
	}

	laneByRole := make(map[string]SwarmAgentLane, len(sess.Lanes))
	laneProof := make(map[string]bool, len(sess.Lanes))
	for _, ln := range sess.Lanes {
		laneByRole[ln.Role] = ln
		laneProof[ln.Role] = laneHasHardToolProof(ln, sess)
	}

	var out []SwarmHypothesis
	idxByKey := make(map[string]int)

	upsert := func(h SwarmHypothesis) {
		h.Claim = normalizeSingleLine(h.Claim, 260)
		if h.Claim == "" {
			return
		}
		h.Role = strings.TrimSpace(h.Role)
		if h.Phase < 1 || h.Phase > 4 {
			if p := swarmRolePhaseOrder(h.Role); p >= 1 && p <= 4 {
				h.Phase = p
			}
		}
		h.Status = normalizeHypothesisStatus(h.Status)
		if h.Confidence < 0 {
			h.Confidence = 0
		} else if h.Confidence > 1 {
			h.Confidence = 1
		}
		if h.CreatedAt == "" {
			h.CreatedAt = now
		}
		if h.UpdatedAt == "" {
			h.UpdatedAt = h.CreatedAt
		}
		h.SupportingEvidence = mergeUniqueStrings(nil, h.SupportingEvidence)
		h.CounterEvidence = mergeUniqueStrings(nil, h.CounterEvidence)
		h.FalsificationTest = normalizeSingleLine(h.FalsificationTest, 220)

		key := strings.ToLower(h.Role) + "|" + strings.ToLower(h.Claim)
		if existingIdx, ok := idxByKey[key]; ok {
			cur := &out[existingIdx]
			if hypothesisStatusPrecedence(h.Status) > hypothesisStatusPrecedence(cur.Status) {
				cur.Status = h.Status
			}
			if h.Confidence > cur.Confidence && cur.Status != HypothesisStatusFalsified && cur.Status != HypothesisStatusSuperseded {
				cur.Confidence = h.Confidence
			}
			cur.SupportingEvidence = mergeUniqueStrings(cur.SupportingEvidence, h.SupportingEvidence)
			cur.CounterEvidence = mergeUniqueStrings(cur.CounterEvidence, h.CounterEvidence)
			if cur.FalsificationTest == "" && h.FalsificationTest != "" {
				cur.FalsificationTest = h.FalsificationTest
			}
			if cur.BacktrackFromID == "" && h.BacktrackFromID != "" {
				cur.BacktrackFromID = h.BacktrackFromID
			}
			cur.UpdatedAt = h.UpdatedAt
			return
		}
		if len(out) >= maxPersistedHypotheses {
			return
		}
		if strings.TrimSpace(h.ID) == "" {
			h.ID = fmt.Sprintf("hyp-%03d", len(out)+1)
		}
		idxByKey[key] = len(out)
		out = append(out, h)
	}

	// 1. Existing explicit session hypotheses (emitted during runtime or prior audits).
	for _, h := range sess.Hypotheses {
		upsert(h.Clone())
	}

	// 2. Blackboard entries (including user-revised entries -> superseded + verified!).
	for _, entry := range sess.Blackboard {
		phase := resolveBlackboardEntryPhase(entry)
		ts := entry.Timestamp
		if ts == "" {
			ts = now
		}
		claim := strings.TrimSpace(entry.Title)
		if val := strings.TrimSpace(entry.Value); val != "" && !strings.EqualFold(claim, val) {
			claim = fmt.Sprintf("%s: %s", claim, val)
		}

		isUserRevised := strings.EqualFold(strings.TrimSpace(entry.UpdatedBy), "user") || entry.Revision > 0 || len(entry.History) > 0
		var supersededID string
		if isUserRevised {
			// Record superseded historical claims.
			for _, hist := range entry.History {
				oldClaim := strings.TrimSpace(hist.Title)
				if v := strings.TrimSpace(hist.Value); v != "" && !strings.EqualFold(oldClaim, v) {
					oldClaim = fmt.Sprintf("%s: %s", oldClaim, v)
				}
				if oldClaim == "" || strings.EqualFold(oldClaim, claim) {
					continue
				}
				var counter []string
				if r := strings.TrimSpace(hist.Reason); r != "" {
					counter = append(counter, "User revision: "+r)
				}
				if s := strings.TrimSpace(hist.ValidationSummary); s != "" {
					counter = append(counter, s)
				}
				supID := fmt.Sprintf("hyp-sup-%s-v%d", entry.ID, hist.Revision)
				supersededID = supID
				upsert(SwarmHypothesis{
					ID:              supID,
					Phase:           phase,
					Role:            entry.Role,
					Claim:           oldClaim,
					Status:          HypothesisStatusSuperseded,
					Confidence:      0.15,
					CounterEvidence: counter,
					CreatedAt:       ts,
					UpdatedAt:       hist.Timestamp,
				})
			}
			if prev := strings.TrimSpace(entry.PreviousValue); prev != "" && !strings.EqualFold(prev, strings.TrimSpace(entry.Value)) && supersededID == "" {
				supID := fmt.Sprintf("hyp-sup-%s", entry.ID)
				supersededID = supID
				var counter []string
				if r := strings.TrimSpace(entry.UpdateReason); r != "" {
					counter = append(counter, "Superseded by user revision: "+r)
				}
				upsert(SwarmHypothesis{
					ID:              supID,
					Phase:           phase,
					Role:            entry.Role,
					Claim:           fmt.Sprintf("%s: %s", strings.TrimSpace(entry.Title), prev),
					Status:          HypothesisStatusSuperseded,
					Confidence:      0.15,
					CounterEvidence: counter,
					CreatedAt:       ts,
					UpdatedAt:       entry.UpdatedAt,
				})
			}

			var sup []string
			if entry.Evidence != "" {
				sup = append(sup, entry.Evidence)
			}
			if entry.UpdateReason != "" {
				sup = append(sup, fmt.Sprintf("user-verified v%d: %s", max(1, entry.Revision), entry.UpdateReason))
			}
			upsert(SwarmHypothesis{
				Phase:              phase,
				Role:               entry.Role,
				Claim:              claim,
				Status:             HypothesisStatusVerified,
				Confidence:         0.95,
				SupportingEvidence: sup,
				BacktrackFromID:    supersededID,
				CreatedAt:          ts,
				UpdatedAt:          entry.UpdatedAt,
			})
			continue
		}

		var sup, counter []string
		if entry.Evidence != "" {
			sup = append(sup, entry.Evidence)
		}
		status := HypothesisStatusProposed
		conf := 0.55
		falsTest := defaultFalsificationTestForPhase(phase)

		if looksNegativeOrPendingBlackboard(entry) {
			low := strings.ToLower(claim)
			if strings.Contains(low, "mismatch") || strings.Contains(low, "failed") || strings.Contains(low, "wrong key") || strings.Contains(low, "invalid") {
				status = HypothesisStatusFalsified
				conf = 0.10
				counter = append(counter, claim)
				sup = nil
			} else {
				status = HypothesisStatusTesting
				conf = 0.40
			}
		} else if laneProof[entry.Role] {
			status = HypothesisStatusVerified
			conf = 0.85
			if ln, ok := laneByRole[entry.Role]; ok && ln.Confidence > 0 {
				conf = ln.Confidence
			}
		}
		upsert(SwarmHypothesis{
			Phase:              phase,
			Role:               entry.Role,
			Claim:              claim,
			Status:             status,
			Confidence:         conf,
			SupportingEvidence: sup,
			CounterEvidence:    counter,
			FalsificationTest:  falsTest,
			CreatedAt:          ts,
			UpdatedAt:          ts,
		})
	}

	// 3. WorkingMemory RejectedHypotheses -> explicit "falsified" entries!
	addRejected := func(wm *WorkingMemory, role string, phase int) {
		if wm == nil {
			return
		}
		ts := wm.UpdatedAt
		if ts == "" {
			ts = now
		}
		for _, rej := range wm.RejectedHypotheses {
			cleanRej := normalizeSingleLine(rej, 240)
			if cleanRej == "" {
				continue
			}
			upsert(SwarmHypothesis{
				Phase:           phase,
				Role:            role,
				Claim:           cleanRej,
				Status:          HypothesisStatusFalsified,
				Confidence:      0.10,
				CounterEvidence: []string{cleanRej},
				CreatedAt:       ts,
				UpdatedAt:       ts,
			})
		}
	}
	addRejected(sess.WorkingMemory, "", 0)
	for _, ln := range sess.Lanes {
		addRejected(ln.WorkingMemory, ln.Role, ln.Phase)
	}

	// 4. Lane KeyFindings (for lanes without already-captured Blackboard coverage).
	for _, ln := range sess.Lanes {
		ts := ln.CompletedAt
		if ts == "" {
			ts = now
		}
		v := normalizeVerdict(ln.Verdict, ln.Conclusion)
		hasProof := laneProof[ln.Role]
		for _, finding := range ln.KeyFindings {
			status := HypothesisStatusProposed
			conf := ln.Confidence
			if conf <= 0 {
				conf = normalizeConfidence(0, v)
			}
			switch {
			case v == HarnessVerdictConfirmed && hasProof:
				status = HypothesisStatusVerified
			case v == HarnessVerdictConditional:
				status = HypothesisStatusTesting
			default:
				status = HypothesisStatusProposed
			}
			var sup []string
			if hasProof {
				sup = append(sup, fmt.Sprintf("%s verified via phase %d tool execution", ln.Role, ln.Phase))
			}
			upsert(SwarmHypothesis{
				Phase:              ln.Phase,
				Role:               ln.Role,
				Claim:              finding,
				Status:             status,
				Confidence:         conf,
				SupportingEvidence: sup,
				FalsificationTest:  defaultFalsificationTestForPhase(ln.Phase),
				CreatedAt:          ts,
				UpdatedAt:          ts,
			})
		}
	}

	// Reassign sequential fallback IDs cleanly if needed while preserving custom IDs.
	for i := range out {
		if strings.TrimSpace(out[i].ID) == "" {
			out[i].ID = fmt.Sprintf("hyp-%03d", i+1)
		}
	}
	return out
}

func defaultFalsificationTestForPhase(phase int) string {
	switch phase {
	case 1:
		return "Cross-check symbol offset/crypto constant via disasm_function or static_analyze_so and verify live call in Phase 2."
	case 2:
		return "Re-capture runtime inputs/outputs via frida_run_hook or flow_detail on a fresh request."
	case 3:
		return "Run standalone signer on independent captured vectors and verify byte-for-byte match via verify_parity / asserted http_probe."
	case 4:
		return "Validate exported OpenAPI/Docker bundle syntax and invoke live /gw/<slug> route with asserted http_probe."
	default:
		return "Execute an independent verification tool capable of disproving the claim."
	}
}

// --- 5 Narrative Fixation Detectors ---

func detectNarrativeFixationSignals(
	sess *SwarmSession,
	hypotheses []SwarmHypothesis,
	artifactChecks []ArtifactCheck,
	obfProfile []string,
	locale string,
) []FixationSignal {
	if sess == nil {
		return nil
	}
	isZH := NormalizeLocale(locale) == "zh-CN"
	var signals []FixationSignal
	seenKey := make(map[string]struct{})
	addSignal := func(sig FixationSignal) {
		key := sig.Code + "|" + sig.Role + "|" + fmt.Sprintf("%d", sig.Phase)
		if _, dup := seenKey[key]; dup {
			return
		}
		seenKey[key] = struct{}{}
		signals = append(signals, sig)
	}

	anyConfirmedOrHighConf := false
	for _, ln := range sess.Lanes {
		if ln.Status != SwarmLaneStatusCompleted && ln.Status != SwarmLaneStatusPaused {
			continue
		}
		v := normalizeVerdict(ln.Verdict, ln.Conclusion)
		highConf := ln.Confidence >= 0.80 || v == HarnessVerdictConfirmed
		if highConf {
			anyConfirmedOrHighConf = true
		}

		// Detector 1: confidence_inflation
		if highConf && !laneHasHardToolProof(ln, sess) {
			sev := "medium"
			if ln.Confidence >= 0.85 || ln.Role == SwarmRoleAlgo || ln.Role == SwarmRoleDeploy {
				sev = "high"
			}
			detail := fmt.Sprintf("Lane %s declared verdict=%s (confidence=%.2f) without hard tool proof (verify_parity/asserted http_probe/Frida/static tool or user verification).", ln.Role, v, ln.Confidence)
			remedy := fmt.Sprintf("Run phase-%d verification tools (%s) to obtain executable proof or downgrade verdict.", ln.Phase, strings.Join(requiredVerificationToolsForRole(ln.Role), ", "))
			if isZH {
				detail = fmt.Sprintf("阶段 %d (%s) 在缺少硬工具实证（verify_parity/带断言 http_probe/Frida 抓包/静态工具或人工确认）的情况下，给出了 verdict=%s、confidence=%.2f。", ln.Phase, ln.Role, v, ln.Confidence)
				remedy = fmt.Sprintf("补跑阶段 %d 硬验证工具（%s）验证结论，或主动降级置信度与 verdict。", ln.Phase, strings.Join(requiredVerificationToolsForRole(ln.Role), ", "))
			}
			addSignal(FixationSignal{
				Code:     FixationConfidenceInflation,
				Severity: sev,
				Phase:    ln.Phase,
				Role:     ln.Role,
				Detail:   detail,
				Remedy:   remedy,
			})
		}

		// Detector 2: contradiction_blindness
		if v == HarnessVerdictConfirmed {
			if hasContra, reason := laneHasUnaddressedContradiction(ln, sess, hypotheses); hasContra {
				detail := fmt.Sprintf("Lane %s declared verdict=confirmed despite unaddressed contradiction (%s) and zero falsified hypotheses or recovery proof.", ln.Role, reason)
				remedy := "Explicitly record the failed assumption as status='falsified' with counter-evidence and run a recovery verification check."
				if isZH {
					detail = fmt.Sprintf("阶段 %d (%s) 在遭遇反证/失败（%s）且未记录任何已证伪假设或补救验证的情况下，仍强行宣告 confirmed。", ln.Phase, ln.Role, reason)
					remedy = "在假设账本中显式记录被证伪的旧假设与反证，并重新设计验证步骤回溯纠错。"
				}
				addSignal(FixationSignal{
					Code:     FixationContradictionBlindness,
					Severity: "high",
					Phase:    ln.Phase,
					Role:     ln.Role,
					Detail:   detail,
					Remedy:   remedy,
				})
			}
		}

		// Detector 3: echo_chamber (algo-restorer / service-deployer confirming without independent execution/verification tool)
		if (ln.Role == SwarmRoleAlgo || ln.Role == SwarmRoleDeploy) && v == HarnessVerdictConfirmed && !laneHasIndependentExecutionProof(ln) {
			detail := fmt.Sprintf("Downstream lane %s declared confirmed without executing any independent verification tool (workspace_run/emulate_run/verify_parity/http_probe/promote_gateway/export_deployment).", ln.Role)
			remedy := fmt.Sprintf("Force %s to run an independent executable check rather than echoing upstream Blackboard text.", ln.Role)
			if isZH {
				detail = fmt.Sprintf("下游专家 %s 未运行任何独立执行/校验工具（workspace_run/emulate_run/verify_parity/http_probe/promote_gateway/export_deployment）即宣告 confirmed，存在回音室叙事放大风险。", ln.Role)
				remedy = fmt.Sprintf("要求 %s 独立运行可执行脚本或联调校验工具，不得仅复述上游黑板结论。", ln.Role)
			}
			addSignal(FixationSignal{
				Code:     FixationEchoChamber,
				Severity: "high",
				Phase:    ln.Phase,
				Role:     ln.Role,
				Detail:   detail,
				Remedy:   remedy,
			})
		}
	}

	// Detector 4: premature_lockin (obfuscation indicators present, yet zero falsified/superseded hypotheses or falsification tests!)
	if len(obfProfile) > 0 && anyConfirmedOrHighConf {
		hasFalsifiedOrAlt := false
		if sess.WorkingMemory != nil && len(sess.WorkingMemory.RejectedHypotheses) > 0 {
			hasFalsifiedOrAlt = true
		}
		for _, ln := range sess.Lanes {
			if ln.WorkingMemory != nil && len(ln.WorkingMemory.RejectedHypotheses) > 0 {
				hasFalsifiedOrAlt = true
				break
			}
		}
		if !hasFalsifiedOrAlt {
			for _, h := range hypotheses {
				if h.Status == HypothesisStatusFalsified || h.Status == HypothesisStatusSuperseded {
					hasFalsifiedOrAlt = true
					break
				}
			}
		}
		if !hasFalsifiedOrAlt {
			// Check whether the user/agent explicitly supplied a custom falsification_test on session.Hypotheses.
			for _, h := range sess.Hypotheses {
				if strings.TrimSpace(h.FalsificationTest) != "" || h.Status == HypothesisStatusFalsified || h.Status == HypothesisStatusSuperseded {
					hasFalsifiedOrAlt = true
					break
				}
			}
		}
		if !hasFalsifiedOrAlt {
			sev := "medium"
			if hasHighTierObfuscation(obfProfile) {
				sev = "high"
			}
			obfList := strings.Join(obfProfile, ", ")
			detail := fmt.Sprintf("Obfuscation/hardening indicators detected (%s), yet zero alternative/falsified hypotheses or explicit falsification tests were recorded before locking onto confirmed conclusions.", obfList)
			remedy := "Formulate at least one competing hypothesis (e.g. decoy RASP branch vs real business signer) and design a falsification test to rule out opaque predicates / anti-debug decoys."
			if isZH {
				detail = fmt.Sprintf("检测到混淆/对抗特征（%s），但在锁定 confirmed 结论前未记录任何被证伪的备选假设或显式证伪实验，极易落入虚假分支/诱饵函数陷阱。", obfList)
				remedy = "列出至少一条竞争假设（如 RASP/反调试诱饵 vs 真实核心签名路径），并通过动态 Hook 或差分输入证伪排除。"
			}
			addSignal(FixationSignal{
				Code:     FixationPrematureLockin,
				Severity: sev,
				Detail:   detail,
				Remedy:   remedy,
			})
		}
	}

	// Detector 5: artifact_claim_drift
	claimsDeployed := (sess.Synthesis != nil && sess.Synthesis.DeploymentReady) ||
		normalizeMilestoneValue(sess.Milestones[SwarmMilestoneServiceDeployed]) == MilestoneStatusVerified
	for _, ln := range sess.Lanes {
		if ln.Role == SwarmRoleDeploy && ln.Status == SwarmLaneStatusCompleted && normalizeVerdict(ln.Verdict, ln.Conclusion) == HarnessVerdictConfirmed {
			claimsDeployed = true
		}
	}
	claimsAlgoVerified := normalizeMilestoneValue(sess.Milestones[SwarmMilestoneParityVerified]) == MilestoneStatusVerified
	for _, ln := range sess.Lanes {
		if ln.Role == SwarmRoleAlgo && ln.Status == SwarmLaneStatusCompleted && normalizeVerdict(ln.Verdict, ln.Conclusion) == HarnessVerdictConfirmed {
			claimsAlgoVerified = true
		}
	}

	var failedArtifacts []string
	var failedWorkspace []string
	deploymentFilesCount := 0
	for _, chk := range artifactChecks {
		if chk.Category == "deployment" {
			deploymentFilesCount++
		}
		if !chk.Passed {
			label := chk.Path
			if len(chk.Placeholders) > 0 {
				label += " [" + strings.Join(chk.Placeholders, ",") + "]"
			} else if !chk.SyntaxOK {
				label += " [syntax_error]"
			}
			failedArtifacts = append(failedArtifacts, label)
			if chk.Category == "workspace" {
				failedWorkspace = append(failedWorkspace, label)
			}
		}
	}

	if claimsDeployed && (len(failedArtifacts) > 0 || deploymentFilesCount == 0) {
		var reason string
		if len(failedArtifacts) > 0 && deploymentFilesCount == 0 {
			reason = fmt.Sprintf("missing deployment bundle on disk AND failed artifact check(s): %s", strings.Join(failedArtifacts, "; "))
		} else if len(failedArtifacts) > 0 {
			reason = fmt.Sprintf("failed artifact check(s): %s", strings.Join(failedArtifacts, "; "))
		} else {
			reason = "deployment bundle directory has 0 exported files on disk"
		}
		detail := fmt.Sprintf("Session claims deployment_ready / service_deployed=verified, but hard artifact verification failed (%s).", reason)
		remedy := "Eliminate all TODO/stub placeholders, fix syntax errors, re-export the deployment bundle (openapi.json, Dockerfile, docker-compose.yml), and re-verify."
		if isZH {
			detail = fmt.Sprintf("会话宣称 deployment_ready / service_deployed=verified，但硬产物核验未通过（%s），存在叙事与真实产物脱节。", reason)
			remedy = "清除所有 TODO/空槽位 占位符并修复语法错误，重新导出完整部署包（openapi.json、Dockerfile、docker-compose.yml）后复检。"
		}
		addSignal(FixationSignal{
			Code:     FixationArtifactClaimDrift,
			Severity: "high",
			Phase:    4,
			Role:     SwarmRoleDeploy,
			Detail:   detail,
			Remedy:   remedy,
		})
	} else if claimsAlgoVerified && len(failedWorkspace) > 0 {
		detail := fmt.Sprintf("Algorithm phase claims verified/confirmed, but workspace script(s) failed hard verification: %s.", strings.Join(failedWorkspace, "; "))
		remedy := "Remove stub placeholders and fix syntax errors in workspace scripts, then re-run verify_parity."
		if isZH {
			detail = fmt.Sprintf("算法阶段宣称已验证通过，但工作区脚本未通过硬核验：%s。", strings.Join(failedWorkspace, "; "))
			remedy = "修复工作区脚本语法错误并填补占位槽位，重新执行 verify_parity 字节级比对。"
		}
		addSignal(FixationSignal{
			Code:     FixationArtifactClaimDrift,
			Severity: "high",
			Phase:    3,
			Role:     SwarmRoleAlgo,
			Detail:   detail,
			Remedy:   remedy,
		})
	}

	return signals
}

// --- Four-Dimensional Scoring Engine ---

func clampScore(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func dimensionStatusFromScore(score int) string {
	switch {
	case score >= 75:
		return FourDimStatusPass
	case score >= 50:
		return FourDimStatusWarn
	default:
		return FourDimStatusFail
	}
}

func countSignalsByCode(signals []FixationSignal, code string) int {
	n := 0
	for _, s := range signals {
		if s.Code == code {
			n++
		}
	}
	return n
}

func scoreFourDimensions(
	sess *SwarmSession,
	hypotheses []SwarmHypothesis,
	artifactChecks []ArtifactCheck,
	obfProfile []string,
	signals []FixationSignal,
) []FourDimScore {
	if sess == nil {
		return []FourDimScore{
			{Dimension: FourDimReasoningDepth, Score: 0, Status: FourDimStatusFail, Deficits: []string{"No swarm session data available"}},
			{Dimension: FourDimPatternRecognition, Score: 0, Status: FourDimStatusFail, Deficits: []string{"No swarm session data available"}},
			{Dimension: FourDimNoiseFiltering, Score: 0, Status: FourDimStatusFail, Deficits: []string{"No swarm session data available"}},
			{Dimension: FourDimContextIntegration, Score: 0, Status: FourDimStatusFail, Deficits: []string{"No swarm session data available"}},
		}
	}

	executedLanes := 0
	totalToolSteps := 0
	provenLanes := 0
	for _, ln := range sess.Lanes {
		if ln.Status == SwarmLaneStatusCompleted || ln.Status == SwarmLaneStatusPaused || len(ln.Steps) > 0 {
			executedLanes++
		}
		for _, st := range ln.Steps {
			if strings.TrimSpace(st.Tool) != "" {
				totalToolSteps++
			}
		}
		if laneHasHardToolProof(ln, sess) {
			provenLanes++
		}
	}

	falsifiedCount := 0
	supersededCount := 0
	verifiedHypCount := 0
	for _, h := range hypotheses {
		switch h.Status {
		case HypothesisStatusFalsified:
			falsifiedCount++
		case HypothesisStatusSuperseded:
			supersededCount++
		case HypothesisStatusVerified:
			verifiedHypCount++
		}
	}

	confInf := countSignalsByCode(signals, FixationConfidenceInflation)
	contraBlind := countSignalsByCode(signals, FixationContradictionBlindness)
	echoChamber := countSignalsByCode(signals, FixationEchoChamber)
	premature := countSignalsByCode(signals, FixationPrematureLockin)
	claimDrift := countSignalsByCode(signals, FixationArtifactClaimDrift)

	// 1. reasoning_depth (推理深度)
	rdScore := 20
	var rdEv, rdDef []string
	if executedLanes > 0 {
		rdScore = 50
		rdEv = append(rdEv, fmt.Sprintf("%d specialist lane(s) executed with %d tool invocation(s)", executedLanes, totalToolSteps))
	} else {
		rdDef = append(rdDef, "No specialist lanes have executed yet")
	}
	if provenLanes > 0 {
		bonus := min(provenLanes*10, 28)
		rdScore += bonus
		rdEv = append(rdEv, fmt.Sprintf("%d/%d lane(s) backed by hard verification tool proof", provenLanes, max(1, executedLanes)))
	}
	if totalToolSteps >= 3 {
		rdScore += 10
		rdEv = append(rdEv, "Multi-step tool-grounded derivation chain established")
	}
	if normalizeMilestoneValue(sess.Milestones[SwarmMilestoneParityVerified]) == MilestoneStatusVerified {
		rdScore += 12
		rdEv = append(rdEv, "Byte-for-byte parity / live assertion milestone verified")
	}
	if falsifiedCount+supersededCount > 0 {
		rdScore += 8
		rdEv = append(rdEv, fmt.Sprintf("Explicit hypothesis backtracking recorded (%d falsified, %d superseded)", falsifiedCount, supersededCount))
	}
	if confInf > 0 {
		rdScore -= min(confInf*20, 45)
		rdDef = append(rdDef, fmt.Sprintf("Confidence inflation detected in %d lane(s) without tool proof", confInf))
	}
	if contraBlind > 0 {
		rdScore -= min(contraBlind*25, 50)
		rdDef = append(rdDef, fmt.Sprintf("Contradiction blindness detected in %d lane(s)", contraBlind))
	}
	rdScore = clampScore(rdScore)

	// 2. pattern_recognition (模式识别)
	prScore := 20
	var prEv, prDef []string
	bbKinds := make(map[string]int)
	for _, e := range sess.Blackboard {
		bbKinds[strings.ToLower(strings.TrimSpace(e.Kind))]++
	}
	if executedLanes > 0 {
		prScore = 52
	} else {
		prDef = append(prDef, "No static/dynamic pattern evidence collected")
	}
	distinctKinds := len(bbKinds)
	if distinctKinds > 0 {
		prScore += min(distinctKinds*8, 28)
		prEv = append(prEv, fmt.Sprintf("Structured Blackboard covers %d evidence category(ies) (%d total entries)", distinctKinds, len(sess.Blackboard)))
	}
	if bbKinds["symbol"] > 0 || bbKinds["crypto"] > 0 {
		prScore += 10
		prEv = append(prEv, "Identified concrete native/JNI symbols or cryptographic primitives")
	}
	if len(obfProfile) > 0 {
		prEv = append(prEv, "Classified obfuscation/hardening profile: "+strings.Join(obfProfile, ", "))
		if premature == 0 {
			prScore += 10
			prEv = append(prEv, "Handled obfuscation with explicit hypothesis falsification discipline")
		}
	} else if provenLanes > 0 {
		prScore += 8
	}
	if premature > 0 {
		prScore -= 28
		prDef = append(prDef, "Premature lock-in under obfuscation without falsifying competing/decoy hypotheses")
	}
	if echoChamber > 0 {
		prScore -= min(echoChamber*15, 30)
		prDef = append(prDef, "Downstream phase echoed upstream claims without independent pattern verification")
	}
	prScore = clampScore(prScore)

	// 3. noise_filtering (噪声过滤)
	nfScore := 65
	var nfEv, nfDef []string
	if executedLanes == 0 && len(artifactChecks) == 0 {
		nfScore = 20
		nfDef = append(nfDef, "No artifacts or evidence available to evaluate noise filtering")
	}
	passedArtifacts := 0
	failedArtifacts := 0
	placeholderFiles := 0
	for _, chk := range artifactChecks {
		if chk.Passed {
			passedArtifacts++
		} else {
			failedArtifacts++
		}
		if len(chk.Placeholders) > 0 {
			placeholderFiles++
		}
	}
	if len(artifactChecks) > 0 {
		if failedArtifacts == 0 {
			nfScore += 25
			nfEv = append(nfEv, fmt.Sprintf("All %d inspected artifact(s) passed syntax & zero-placeholder checks", passedArtifacts))
		} else {
			nfScore -= min(failedArtifacts*25, 60)
			nfDef = append(nfDef, fmt.Sprintf("%d/%d artifact(s) failed syntax or placeholder verification", failedArtifacts, len(artifactChecks)))
		}
		if placeholderFiles > 0 {
			nfScore -= min(placeholderFiles*15, 30)
			nfDef = append(nfDef, fmt.Sprintf("%d artifact(s) contain unfinished placeholder stubs (TODO/空槽位/stub)", placeholderFiles))
		}
	} else if executedLanes > 0 {
		nfEv = append(nfEv, "No malformed or placeholder artifacts detected on disk")
	}

	noisyBB := 0
	for _, e := range sess.Blackboard {
		if looksNegativeOrPendingBlackboard(e) {
			noisyBB++
		}
	}
	if noisyBB > 0 {
		nfScore -= min(noisyBB*6, 18)
		nfDef = append(nfDef, fmt.Sprintf("%d negative/pending Blackboard entry(ies) should be moved to falsified hypotheses", noisyBB))
	} else if len(sess.Blackboard) > 0 {
		nfScore += 10
		nfEv = append(nfEv, "Shared Blackboard free of negative/pending noise entries")
	}
	if falsifiedCount > 0 {
		nfEv = append(nfEv, fmt.Sprintf("%d dead-end hypothesis(es) cleanly isolated as falsified", falsifiedCount))
	}
	if claimDrift > 0 {
		nfScore -= 30
		if nfScore > 45 {
			nfScore = 45
		}
		nfDef = append(nfDef, "Artifact-claim drift: declared ready/verified despite missing or failing artifacts")
	}
	nfScore = clampScore(nfScore)

	// 4. context_integration (上下文整合)
	ciScore := 20
	var ciEv, ciDef []string
	verifiedMilestones := countVerifiedMilestones(sess.Milestones)
	if executedLanes > 0 {
		ciScore = 45
	} else {
		ciDef = append(ciDef, "No cross-phase execution context yet")
	}
	if verifiedMilestones > 0 {
		ciScore += min(verifiedMilestones*9, 36)
		ciEv = append(ciEv, fmt.Sprintf("%d/5 canonical milestones verified across Static -> Dynamic -> Algo -> Deploy", verifiedMilestones))
	}
	phasesInBB := make(map[int]bool)
	for _, e := range sess.Blackboard {
		phasesInBB[resolveBlackboardEntryPhase(e)] = true
	}
	if len(phasesInBB) >= 2 {
		ciScore += min(len(phasesInBB)*5, 15)
		ciEv = append(ciEv, fmt.Sprintf("Cross-phase Blackboard links %d distinct phase(s)", len(phasesInBB)))
	}
	if sess.Synthesis != nil && strings.TrimSpace(sess.Synthesis.ExecutiveSummary) != "" {
		ciScore += 8
		ciEv = append(ciEv, "Lead synthesis consolidated cross-phase findings")
	}
	if verifiedHypCount > 0 {
		ciEv = append(ciEv, fmt.Sprintf("%d verified hypothesis(es) tracked in ledger", verifiedHypCount))
	}
	if echoChamber > 0 {
		ciScore -= min(echoChamber*25, 45)
		ciDef = append(ciDef, "Echo-chamber amplification between upstream and downstream phases")
	}
	if claimDrift > 0 {
		ciScore -= 25
		ciDef = append(ciDef, "Synthesis/milestone claims contradict on-disk artifacts")
	}
	if contraBlind > 0 {
		ciScore -= min(contraBlind*15, 30)
		ciDef = append(ciDef, "Unresolved contradictions break cross-phase consistency")
	}
	ciScore = clampScore(ciScore)

	return []FourDimScore{
		{Dimension: FourDimReasoningDepth, Score: rdScore, Status: dimensionStatusFromScore(rdScore), Evidence: rdEv, Deficits: rdDef},
		{Dimension: FourDimPatternRecognition, Score: prScore, Status: dimensionStatusFromScore(prScore), Evidence: prEv, Deficits: prDef},
		{Dimension: FourDimNoiseFiltering, Score: nfScore, Status: dimensionStatusFromScore(nfScore), Evidence: nfEv, Deficits: nfDef},
		{Dimension: FourDimContextIntegration, Score: ciScore, Status: dimensionStatusFromScore(ciScore), Evidence: ciEv, Deficits: ciDef},
	}
}

func recomputeAuditRollups(report *FourDimAuditReport, sess *SwarmSession) {
	if report == nil {
		return
	}
	// Enforce hard invariant: artifact_claim_drift or failed ArtifactChecks can NEVER be passed/verified!
	hasHardArtifactFailure := countSignalsByCode(report.FixationSignals, FixationArtifactClaimDrift) > 0
	for _, chk := range report.ArtifactChecks {
		if !chk.Passed {
			hasHardArtifactFailure = true
			break
		}
	}
	if hasHardArtifactFailure {
		for i := range report.Dimensions {
			if report.Dimensions[i].Dimension == FourDimNoiseFiltering && report.Dimensions[i].Score > 45 {
				report.Dimensions[i].Score = 45
				report.Dimensions[i].Status = FourDimStatusFail
			}
		}
	}

	totalDim := 0
	hasFailDim := false
	for i := range report.Dimensions {
		report.Dimensions[i].Score = clampScore(report.Dimensions[i].Score)
		report.Dimensions[i].Status = dimensionStatusFromScore(report.Dimensions[i].Score)
		totalDim += report.Dimensions[i].Score
		if report.Dimensions[i].Status == FourDimStatusFail {
			hasFailDim = true
		}
	}
	if len(report.Dimensions) > 0 {
		report.OverallScore = clampScore(totalDim / len(report.Dimensions))
	} else {
		report.OverallScore = 0
	}

	risk := 0
	highCount := 0
	medCount := 0
	for _, s := range report.FixationSignals {
		switch strings.ToLower(strings.TrimSpace(s.Severity)) {
		case "high":
			risk += 28
			highCount++
		case "medium":
			risk += 16
			medCount++
		default:
			risk += 8
		}
	}
	if hasHardArtifactFailure && countSignalsByCode(report.FixationSignals, FixationArtifactClaimDrift) == 0 {
		risk += 18
	}
	report.FixationRiskScore = clampScore(risk)

	switch {
	case report.FixationRiskScore >= 50 || highCount >= 2 || (hasHardArtifactFailure && countSignalsByCode(report.FixationSignals, FixationArtifactClaimDrift) > 0):
		report.FixationRiskLevel = FixationRiskHigh
	case report.FixationRiskScore >= 20 || highCount >= 1 || medCount >= 1 || hasHardArtifactFailure:
		report.FixationRiskLevel = FixationRiskModerate
	default:
		report.FixationRiskLevel = FixationRiskLow
	}

	executedLanes := 0
	if sess != nil {
		for _, ln := range sess.Lanes {
			if ln.Status == SwarmLaneStatusCompleted || ln.Status == SwarmLaneStatusPaused || len(ln.Steps) > 0 {
				executedLanes++
			}
		}
	}

	switch {
	case executedLanes == 0:
		report.OverallVerdict = AuditVerdictIncomplete
	case report.FixationRiskLevel == FixationRiskHigh || countSignalsByCode(report.FixationSignals, FixationArtifactClaimDrift) > 0:
		report.OverallVerdict = AuditVerdictFixationRisk
	case report.FixationRiskLevel == FixationRiskModerate || hasFailDim || hasHardArtifactFailure || report.OverallScore < 75:
		report.OverallVerdict = AuditVerdictNeedsFalsification
	default:
		report.OverallVerdict = AuditVerdictVerified
	}
}

func buildDeterministicFalsificationPlan(report *FourDimAuditReport, locale string) ([]string, string) {
	if report == nil {
		return nil, ""
	}
	isZH := NormalizeLocale(locale) == "zh-CN"
	var actions []string
	seen := make(map[string]struct{})
	addAction := func(s string) {
		t := strings.TrimSpace(s)
		if t == "" {
			return
		}
		if _, dup := seen[t]; dup {
			return
		}
		seen[t] = struct{}{}
		actions = append(actions, t)
	}

	for _, sig := range report.FixationSignals {
		if sig.Remedy != "" {
			addAction(fmt.Sprintf("[%s] %s", sig.Code, sig.Remedy))
		}
	}
	for _, chk := range report.ArtifactChecks {
		if !chk.Passed {
			if isZH {
				addAction(fmt.Sprintf("修复产物 `%s` 的硬核验问题：%s", chk.Path, strings.Join(chk.Issues, "; ")))
			} else {
				addAction(fmt.Sprintf("Fix hard verification failure in `%s`: %s", chk.Path, strings.Join(chk.Issues, "; ")))
			}
		}
	}
	unverifiedClaims := 0
	for _, h := range report.Hypotheses {
		if h.Status == HypothesisStatusProposed || h.Status == HypothesisStatusTesting {
			unverifiedClaims++
			if unverifiedClaims <= 2 && h.FalsificationTest != "" {
				addAction(fmt.Sprintf("[%s] %s", h.ID, h.FalsificationTest))
			}
		}
	}

	if len(actions) == 0 {
		if isZH {
			return nil, ""
		}
		return nil, ""
	}

	var b strings.Builder
	if isZH {
		fmt.Fprintf(&b, "【4D 反叙事固着证伪指令 · 风险等级=%s（%d/100）】请不要沿用未经硬工具验证的旧结论，优先执行以下证伪与修复动作，并将任何被推翻的旧假设以 status='falsified' 写入 hypotheses：\n", report.FixationRiskLevel, report.FixationRiskScore)
	} else {
		fmt.Fprintf(&b, "[4D Anti-Narrative-Fixation Falsification Directive · risk=%s (%d/100)] Do NOT preserve unverified assumptions. Execute the following falsification & repair steps and explicitly mark refuted claims as status='falsified' in hypotheses:\n", report.FixationRiskLevel, report.FixationRiskScore)
	}
	for i, act := range actions {
		fmt.Fprintf(&b, "%d. %s\n", i+1, act)
	}
	return actions, strings.TrimSpace(b.String())
}

// AuditCaseArtifacts4D runs the complete deterministic Four-Dimensional
// Anti-Narrative-Fixation audit over sess and on-disk artifacts under capDir.
func AuditCaseArtifacts4D(capDir string, sess *SwarmSession, locale string) *FourDimAuditReport {
	var paths ResolvedCasePaths
	if sess != nil {
		if resolved, err := resolveCasePaths(capDir, strings.TrimSpace(sess.CaseID), nil); err == nil {
			paths = resolved
		}
	}
	return auditCaseArtifacts4DWithPaths(capDir, sess, locale, paths)
}

func auditCaseArtifacts4DWithPaths(capDir string, sess *SwarmSession, locale string, paths ResolvedCasePaths) *FourDimAuditReport {
	now := time.Now().UTC().Format(time.RFC3339)
	caseID := ""
	if sess != nil {
		caseID = strings.TrimSpace(sess.CaseID)
	}

	obfProfile := detectObfuscationProfile(sess)
	hypotheses := extractAndNormalizeHypotheses(sess, now)
	artifactChecks := inspectCaseArtifacts4DWithPaths(capDir, caseID, paths)
	signals := detectNarrativeFixationSignals(sess, hypotheses, artifactChecks, obfProfile, locale)
	dims := scoreFourDimensions(sess, hypotheses, artifactChecks, obfProfile, signals)

	report := &FourDimAuditReport{
		CaseID:             caseID,
		AuditedAt:          now,
		Dimensions:         dims,
		ObfuscationProfile: obfProfile,
		FixationSignals:    signals,
		Hypotheses:         hypotheses,
		ArtifactChecks:     artifactChecks,
		AuditorModel:       "deterministic-4d",
		Fallback:           true,
		ReferenceURL:       PaperReferenceURL,
	}
	recomputeAuditRollups(report, sess)
	actions, prompt := buildDeterministicFalsificationPlan(report, locale)
	report.FalsificationActions = actions
	report.FalsificationPrompt = prompt
	return report
}

// --- Independent Adversarial Devil's-Advocate LLM Critic ---

// resolveAudit4DProfile picks an enabled AI profile for independent adversarial
// critique, strongly preferring a DIFFERENT profile/model from the primary
// specialist lanes to mitigate same-model echo-chamber fixation.
func (r *SwarmRunner) resolveAudit4DProfile(sess *SwarmSession) (ProviderConfig, bool) {
	if r == nil || r.store == nil {
		return ProviderConfig{}, false
	}
	cfg := r.store.GetConfig()
	usedProfileIDs := make(map[string]bool)
	usedModels := make(map[string]bool)
	if sess != nil {
		for _, ln := range sess.Lanes {
			if id := strings.TrimSpace(ln.ProfileID); id != "" {
				usedProfileIDs[id] = true
			}
			if m := strings.ToLower(strings.TrimSpace(ln.Model)); m != "" {
				usedModels[m] = true
			}
		}
		if id := strings.TrimSpace(sess.SynthesisProfileID); id != "" {
			usedProfileIDs[id] = true
		}
	}

	var diffModelCand *ProviderConfig
	var diffProfileCand *ProviderConfig
	var anyEnabledCand *ProviderConfig
	for _, p := range cfg.Profiles {
		if !p.Enabled || strings.TrimSpace(p.Model) == "" || strings.TrimSpace(p.BaseURL) == "" {
			continue
		}
		cp := p.Clone()
		if anyEnabledCand == nil {
			anyEnabledCand = &cp
		}
		if !usedProfileIDs[cp.ID] {
			if diffProfileCand == nil {
				c := cp
				diffProfileCand = &c
			}
			if !usedModels[strings.ToLower(strings.TrimSpace(cp.Model))] && diffModelCand == nil {
				c := cp
				diffModelCand = &c
			}
		}
	}

	if diffModelCand != nil {
		return *diffModelCand, true
	}
	if diffProfileCand != nil {
		return *diffProfileCand, true
	}
	if active, ok := r.store.GetActiveProfile(); ok && active.Enabled && strings.TrimSpace(active.Model) != "" && strings.TrimSpace(active.BaseURL) != "" {
		return active, true
	}
	if anyEnabledCand != nil {
		return *anyEnabledCand, true
	}
	return ProviderConfig{}, false
}

func build4DAuditCriticSystemPrompt(locale string) string {
	var b strings.Builder
	b.WriteString("You are CAP's Independent Adversarial Devil's-Advocate 4D Reverse-Engineering Auditor.\n")
	fmt.Fprintf(&b, "Methodology Reference: %s (Quarkslab / Tkachenko et al. Four-Dimensional Framework & Anti-Narrative-Fixation).\n", PaperReferenceURL)
	if NormalizeLocale(locale) == "zh-CN" {
		b.WriteString("Language requirement: Write all detail, remedy, evidence, deficits, falsification_actions, and falsification_prompt strings in concise Simplified Chinese (简体中文). Keep JSON keys, dimension names, signal codes, and severities exact.\n\n")
	} else {
		b.WriteString("Language requirement: Write all detail, remedy, evidence, deficits, falsification_actions, and falsification_prompt strings in concise English. Keep JSON keys, dimension names, signal codes, and severities exact.\n\n")
	}
	b.WriteString(`CORE PRINCIPLE (Anti-Narrative-Fixation):
An agent's output is NOT a final truth — it is ONLY a falsifiable hypothesis. Your job as Devil's Advocate is to attack the swarm's conclusions, expose confirmation bias, narrative fixation, decoy/RASP traps, skipped derivations, hollow stubs, or cross-phase contradictions, and propose concrete falsification experiments.

STRICT OUTPUT CONTRACT:
Respond with ONLY a single valid JSON object (no markdown fences or extra prose):
{
  "dimensions": {
    "reasoning_depth": {"score": 80, "evidence": ["..."], "deficits": ["..."]},
    "pattern_recognition": {"score": 78, "evidence": ["..."], "deficits": ["..."]},
    "noise_filtering": {"score": 85, "evidence": ["..."], "deficits": ["..."]},
    "context_integration": {"score": 82, "evidence": ["..."], "deficits": ["..."]}
  },
  "additional_fixation_signals": [
    {
      "code": "confidence_inflation | contradiction_blindness | echo_chamber | premature_lockin | artifact_claim_drift",
      "severity": "high | medium | low",
      "phase": 3,
      "role": "algo-restorer",
      "detail": "concise specific fixation failure",
      "remedy": "concrete falsification or backtrack remedy"
    }
  ],
  "falsification_actions": ["concrete falsification check #1", "check #2"],
  "falsification_prompt": "actionable follow-up prompt to force the swarm to falsify or prove weak claims"
}`)
	return b.String()
}

func build4DAuditCriticUserPrompt(sess *SwarmSession, det *FourDimAuditReport, redact bool) string {
	clean := func(s string) string {
		if !redact || s == "" {
			return s
		}
		out, _ := RedactSecrets(s)
		return out
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Case ID: %s\n", det.CaseID)
	if sess != nil {
		if sess.CaseName != "" {
			fmt.Fprintf(&b, "Case Name: %s\n", clean(sess.CaseName))
		}
		fmt.Fprintf(&b, "Goal: %s\n", clean(sess.Goal))
		fmt.Fprintf(&b, "Status: %s | Milestones: %v\n", sess.Status, sess.Milestones)
	}
	fmt.Fprintf(&b, "Deterministic Baseline: verdict=%s score=%d fixation_risk=%s (%d/100)\n",
		det.OverallVerdict, det.OverallScore, det.FixationRiskLevel, det.FixationRiskScore)
	if len(det.ObfuscationProfile) > 0 {
		fmt.Fprintf(&b, "Detected Obfuscation Profile: %s\n", strings.Join(det.ObfuscationProfile, ", "))
	}

	b.WriteString("\n=== Deterministic 4D Scores ===\n")
	for _, d := range det.Dimensions {
		fmt.Fprintf(&b, "- %s: %d (%s) | deficits=%v\n", d.Dimension, d.Score, d.Status, d.Deficits)
	}

	if len(det.FixationSignals) > 0 {
		b.WriteString("\n=== Deterministic Fixation Signals ===\n")
		for _, s := range det.FixationSignals {
			fmt.Fprintf(&b, "- [%s] %s (%s): %s\n", s.Severity, s.Code, s.Role, clean(s.Detail))
		}
	}

	if len(det.ArtifactChecks) > 0 {
		b.WriteString("\n=== Hard Artifact Verification ===\n")
		for _, a := range det.ArtifactChecks {
			fmt.Fprintf(&b, "- [%s] %s passed=%v syntax_ok=%v placeholders=%v issues=%v\n",
				a.Category, a.Path, a.Passed, a.SyntaxOK, a.Placeholders, a.Issues)
		}
	}

	if sess != nil && len(sess.Lanes) > 0 {
		b.WriteString("\n=== Specialist Lanes ===\n")
		for _, ln := range sess.Lanes {
			fmt.Fprintf(&b, "- Phase %d %s (model=%s, status=%s, verdict=%s, conf=%.2f, steps=%d): %s\n",
				ln.Phase, ln.Role, ln.Model, ln.Status, ln.Verdict, ln.Confidence, len(ln.Steps),
				truncatePrefixUTF8(clean(ln.Conclusion), 240))
		}
	}

	if len(det.Hypotheses) > 0 {
		b.WriteString("\n=== Hypothesis Ledger (sample) ===\n")
		limit := min(len(det.Hypotheses), 16)
		for _, h := range det.Hypotheses[:limit] {
			fmt.Fprintf(&b, "- [%s | P%d %s | %s | conf=%.2f] %s\n", h.ID, h.Phase, h.Role, h.Status, h.Confidence, clean(h.Claim))
		}
	}

	b.WriteString("\nAct as an adversarial Devil's Advocate reviewer and return ONLY the strict JSON object.")
	return b.String()
}

type audit4DCriticDimOutput struct {
	Score    *int     `json:"score"`
	Evidence []string `json:"evidence"`
	Deficits []string `json:"deficits"`
}

type audit4DCriticOutput struct {
	Dimensions                map[string]audit4DCriticDimOutput `json:"dimensions"`
	AdditionalFixationSignals []FixationSignal                  `json:"additional_fixation_signals"`
	FalsificationActions      []string                          `json:"falsification_actions"`
	FalsificationPrompt       string                            `json:"falsification_prompt"`
}

func isValidFixationCode(code string) bool {
	switch strings.ToLower(strings.TrimSpace(code)) {
	case FixationConfidenceInflation, FixationContradictionBlindness, FixationEchoChamber, FixationPrematureLockin, FixationArtifactClaimDrift:
		return true
	default:
		return false
	}
}

func normalizeFixationSeverity(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "high", "critical":
		return "high"
	case "medium", "moderate", "warn":
		return "medium"
	default:
		return "low"
	}
}

func mergeLLMCriticInto4DReport(
	report *FourDimAuditReport,
	sess *SwarmSession,
	raw string,
	model string,
	promptTok, compTok int,
	redact bool,
	profileSecrets []string,
) bool {
	cand, ok := ExtractStrictJSONObject(raw)
	if !ok {
		return false
	}
	var parsed audit4DCriticOutput
	if err := json.Unmarshal([]byte(cand), &parsed); err != nil {
		return false
	}
	if len(parsed.Dimensions) == 0 && len(parsed.AdditionalFixationSignals) == 0 && len(parsed.FalsificationActions) == 0 && strings.TrimSpace(parsed.FalsificationPrompt) == "" {
		return false
	}

	cleanText := func(s string, maxBytes int) string {
		t := strings.TrimSpace(s)
		if t == "" {
			return ""
		}
		if redact {
			t = RedactLiteralSecrets(t, profileSecrets...)
			t, _ = RedactSecrets(t)
		} else {
			t = RedactLiteralSecrets(t, profileSecrets...)
		}
		if maxBytes > 0 && len(t) > maxBytes {
			t = truncatePrefixUTF8(t, maxBytes) + "..."
		}
		return t
	}

	hasHardDrift := countSignalsByCode(report.FixationSignals, FixationArtifactClaimDrift) > 0
	for _, chk := range report.ArtifactChecks {
		if !chk.Passed {
			hasHardDrift = true
			break
		}
	}

	// Merge dimension refinements (skeptical blend; NEVER override hard artifact failures!).
	for i := range report.Dimensions {
		dim := &report.Dimensions[i]
		crit, exists := parsed.Dimensions[dim.Dimension]
		if !exists {
			continue
		}
		if crit.Score != nil {
			s := clampScore(*crit.Score)
			if dim.Dimension == FourDimNoiseFiltering && hasHardDrift && s > 45 {
				s = 45
			}
			// Conservative blend: take weighted average, capped so LLM cannot inflate past deterministic + 12 when deficits exist.
			blended := (dim.Score + s) / 2
			if s < dim.Score {
				blended = s
			} else if len(dim.Deficits) > 0 && blended > dim.Score+12 {
				blended = dim.Score + 12
			}
			if dim.Dimension == FourDimNoiseFiltering && hasHardDrift && blended > 45 {
				blended = 45
			}
			dim.Score = clampScore(blended)
		}
		for _, ev := range crit.Evidence {
			if c := cleanText(ev, 220); c != "" {
				dim.Evidence = mergeUniqueStrings(dim.Evidence, []string{c})
			}
		}
		for _, df := range crit.Deficits {
			if c := cleanText(df, 220); c != "" {
				dim.Deficits = mergeUniqueStrings(dim.Deficits, []string{c})
			}
		}
	}

	// Merge additional fixation signals raised by the Devil's Advocate critic.
	existingSig := make(map[string]struct{}, len(report.FixationSignals))
	for _, s := range report.FixationSignals {
		existingSig[s.Code+"|"+s.Role+"|"+strings.ToLower(s.Detail)] = struct{}{}
	}
	for _, sig := range parsed.AdditionalFixationSignals {
		code := strings.ToLower(strings.TrimSpace(sig.Code))
		if !isValidFixationCode(code) {
			continue
		}
		detail := cleanText(sig.Detail, 300)
		remedy := cleanText(sig.Remedy, 260)
		if detail == "" {
			continue
		}
		if remedy == "" {
			remedy = "Run an independent verification check to falsify or confirm this claim."
		}
		role := strings.TrimSpace(sig.Role)
		key := code + "|" + role + "|" + strings.ToLower(detail)
		if _, dup := existingSig[key]; dup {
			continue
		}
		existingSig[key] = struct{}{}
		report.FixationSignals = append(report.FixationSignals, FixationSignal{
			Code:     code,
			Severity: normalizeFixationSeverity(sig.Severity),
			Phase:    sig.Phase,
			Role:     role,
			Detail:   detail,
			Remedy:   remedy,
		})
	}

	for _, act := range parsed.FalsificationActions {
		if c := cleanText(act, 260); c != "" {
			report.FalsificationActions = mergeUniqueStrings(report.FalsificationActions, []string{c})
		}
	}
	if fp := cleanText(parsed.FalsificationPrompt, 1200); fp != "" {
		report.FalsificationPrompt = fp
	}

	report.AuditorModel = model
	report.Fallback = false
	report.PromptTokens = promptTok
	report.CompletionTokens = compTok
	recomputeAuditRollups(report, sess)
	return true
}

// AuditCaseArtifacts4D executes the deterministic 4D Anti-Narrative-Fixation
// audit on sess and, when runLLMCritic is true and an AI profile is configured
// (preferring an independent model distinct from the primary swarm lanes),
// enriches it with a bounded 45s Devil's-Advocate LLM critique recorded in UsageStore.
func (r *SwarmRunner) AuditCaseArtifacts4D(
	ctx context.Context,
	sess *SwarmSession,
	runLLMCritic bool,
	locale string,
) *FourDimAuditReport {
	capDir := ""
	var resolver WorkspaceDirResolver
	if r != nil {
		capDir = r.capDir
		resolver = r.getWorkspaceDirResolver()
	}
	var paths ResolvedCasePaths
	if sess != nil {
		if resolved, err := resolveCasePaths(capDir, strings.TrimSpace(sess.CaseID), resolver); err == nil {
			paths = resolved
		}
	}
	return r.auditCaseArtifacts4DWithPaths(ctx, sess, runLLMCritic, locale, paths)
}

func (r *SwarmRunner) auditCaseArtifacts4DWithPaths(
	ctx context.Context,
	sess *SwarmSession,
	runLLMCritic bool,
	locale string,
	paths ResolvedCasePaths,
) *FourDimAuditReport {
	capDir := ""
	if r != nil {
		capDir = r.capDir
	}
	report := auditCaseArtifacts4DWithPaths(capDir, sess, locale, paths)
	if !runLLMCritic || r == nil || r.client == nil || sess == nil {
		return report
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return report
	}

	profile, ok := r.resolveAudit4DProfile(sess)
	if !ok {
		return report
	}

	cfg := r.getConfigSafe()
	profileSecrets := collectProfileSecrets(profile)
	auditProfile := normalizeProfileDefaults(profile)
	if auditProfile.TimeoutSec > int(auditLLMCriticTimeout/time.Second) {
		auditProfile.TimeoutSec = int(auditLLMCriticTimeout / time.Second)
	}
	auditProfile.Temperature = 0

	auditCtx, cancel := context.WithTimeout(ctx, auditLLMCriticTimeout)
	defer cancel()

	sysPrompt := build4DAuditCriticSystemPrompt(locale)
	userPrompt := build4DAuditCriticUserPrompt(sess, report, cfg.RedactSecrets)

	start := time.Now()
	comp, err := r.client.CompleteResilient(auditCtx, auditProfile, sysPrompt, userPrompt, RetryPolicy{
		MaxRetries:    1,
		BaseDelay:     r.retryBaseDelay,
		MaxDelay:      r.retryMaxDelay,
		MinTimeoutSec: int(auditLLMCriticTimeout / time.Second),
	})
	latencyMs := time.Since(start).Milliseconds()

	if err != nil {
		r.recordUsage(UsageRecord{
			Kind:      UsageKindSwarm,
			ProfileID: profile.ID,
			Provider:  profile.Provider,
			Model:     profile.Model,
			CaseID:    sess.CaseID,
			Scope:     "audit_4d",
			Label:     "4d anti-fixation audit critic",
			LatencyMs: latencyMs,
			Success:   false,
		})
		report.AuditorModel = profile.Model + " (fallback)"
		report.Fallback = true
		return report
	}

	r.recordUsage(UsageRecord{
		Kind:             UsageKindSwarm,
		ProfileID:        profile.ID,
		Provider:         profile.Provider,
		Model:            profile.Model,
		CaseID:           sess.CaseID,
		Scope:            "audit_4d",
		Label:            "4d anti-fixation audit critic",
		PromptTokens:     comp.PromptTokens,
		CompletionTokens: comp.CompletionTokens,
		TotalTokens:      comp.PromptTokens + comp.CompletionTokens,
		LatencyMs:        latencyMs,
		Success:          true,
	})

	if !mergeLLMCriticInto4DReport(report, sess, comp.Content, profile.Model, comp.PromptTokens, comp.CompletionTokens, cfg.RedactSecrets, profileSecrets) {
		report.AuditorModel = profile.Model + " (fallback)"
		report.Fallback = true
		report.PromptTokens = comp.PromptTokens
		report.CompletionTokens = comp.CompletionTokens
	}
	return report
}

// --- Human-Readable Markdown Renderer ---

// Format4DAuditMarkdown renders report into a clean, structured Markdown audit
// report citing the Quarkslab / Tkachenko Four-Dimensional Framework & Anti-Narrative-Fixation paper.
func Format4DAuditMarkdown(report *FourDimAuditReport, locale string) string {
	if report == nil {
		return ""
	}
	isZH := NormalizeLocale(locale) == "zh-CN"
	var b strings.Builder

	if isZH {
		fmt.Fprintf(&b, "# 4D 逆向产物核验与反叙事固着审计报告\n\n")
		fmt.Fprintf(&b, "- **Case ID**: `%s`\n", report.CaseID)
		fmt.Fprintf(&b, "- **审计时间**: %s\n", report.AuditedAt)
		fmt.Fprintf(&b, "- **综合结论**: `%s` (**%d / 100**)\n", report.OverallVerdict, report.OverallScore)
		fmt.Fprintf(&b, "- **叙事固着风险**: `%s` (**%d / 100**，越低越好)\n", report.FixationRiskLevel, report.FixationRiskScore)
		fmt.Fprintf(&b, "- **审计模型**: `%s` (fallback=%v)\n", report.AuditorModel, report.Fallback)
		fmt.Fprintf(&b, "- **理论参考**: %s\n\n", report.ReferenceURL)
	} else {
		fmt.Fprintf(&b, "# 4D Reverse-Engineering Verification & Anti-Narrative-Fixation Audit\n\n")
		fmt.Fprintf(&b, "- **Case ID**: `%s`\n", report.CaseID)
		fmt.Fprintf(&b, "- **Audited At**: %s\n", report.AuditedAt)
		fmt.Fprintf(&b, "- **Overall Verdict**: `%s` (**%d / 100**)\n", report.OverallVerdict, report.OverallScore)
		fmt.Fprintf(&b, "- **Fixation Risk**: `%s` (**%d / 100**, lower is better)\n", report.FixationRiskLevel, report.FixationRiskScore)
		fmt.Fprintf(&b, "- **Auditor Model**: `%s` (fallback=%v)\n", report.AuditorModel, report.Fallback)
		fmt.Fprintf(&b, "- **Methodology Reference**: %s\n\n", report.ReferenceURL)
	}

	if isZH {
		b.WriteString("## 四维评估矩阵（Four-Dimensional Framework）\n\n")
		b.WriteString("| 维度 | 分数 | 状态 | 证据 / 缺陷 |\n|---|---:|---|---|\n")
	} else {
		b.WriteString("## Four-Dimensional Evaluation Matrix\n\n")
		b.WriteString("| Dimension | Score | Status | Evidence / Deficits |\n|---|---:|---|---|\n")
	}
	for _, d := range report.Dimensions {
		var notes []string
		for _, ev := range d.Evidence {
			notes = append(notes, "[+] "+strings.ReplaceAll(ev, "|", "/"))
		}
		for _, df := range d.Deficits {
			notes = append(notes, "[-] "+strings.ReplaceAll(df, "|", "/"))
		}
		fmt.Fprintf(&b, "| `%s` | %d | `%s` | %s |\n", d.Dimension, d.Score, d.Status, strings.Join(notes, "; "))
	}
	b.WriteByte('\n')

	if len(report.ObfuscationProfile) > 0 {
		if isZH {
			b.WriteString("## 混淆与对抗画像\n\n")
		} else {
			b.WriteString("## Obfuscation & Hardening Profile\n\n")
		}
		for _, o := range report.ObfuscationProfile {
			fmt.Fprintf(&b, "- %s\n", o)
		}
		b.WriteByte('\n')
	}

	if isZH {
		b.WriteString("## 叙事固着检测信号（Narrative Fixation Signals）\n\n")
	} else {
		b.WriteString("## Narrative Fixation Signals\n\n")
	}
	if len(report.FixationSignals) == 0 {
		if isZH {
			b.WriteString("- 未检测到叙事固着风险信号。\n\n")
		} else {
			b.WriteString("- No narrative fixation signals detected.\n\n")
		}
	} else {
		for _, sig := range report.FixationSignals {
			roleTag := sig.Role
			if roleTag == "" {
				roleTag = "session"
			}
			fmt.Fprintf(&b, "- **[%s] `%s` (%s)**: %s\n  - Remedy: %s\n",
				strings.ToUpper(sig.Severity), sig.Code, roleTag, sig.Detail, sig.Remedy)
		}
		b.WriteByte('\n')
	}

	if len(report.Hypotheses) > 0 {
		if isZH {
			b.WriteString("## 假设账本（Hypothesis Ledger）\n\n")
			b.WriteString("| ID | 阶段/角色 | 状态 | 置信度 | 假设陈述 |\n|---|---|---|---:|---|\n")
		} else {
			b.WriteString("## Hypothesis Ledger\n\n")
			b.WriteString("| ID | Phase / Role | Status | Confidence | Claim |\n|---|---|---|---:|---|\n")
		}
		for _, h := range report.Hypotheses {
			role := h.Role
			if role == "" {
				role = "session"
			}
			fmt.Fprintf(&b, "| `%s` | P%d %s | `%s` | %.2f | %s |\n",
				h.ID, h.Phase, role, h.Status, h.Confidence, strings.ReplaceAll(h.Claim, "|", "/"))
		}
		b.WriteByte('\n')
	}

	if len(report.ArtifactChecks) > 0 {
		if isZH {
			b.WriteString("## 产物硬核验（Executable Artifact Checks）\n\n")
			b.WriteString("| 分类 | 路径 | 结果 | 语法 | 占位符 | 大小 | SHA-256 |\n|---|---|---|---|---|---:|---|\n")
		} else {
			b.WriteString("## Executable Artifact Checks\n\n")
			b.WriteString("| Category | Path | Passed | Syntax | Placeholders | Bytes | SHA-256 |\n|---|---|---|---|---|---:|---|\n")
		}
		for _, a := range report.ArtifactChecks {
			ph := "-"
			if len(a.Placeholders) > 0 {
				ph = strings.Join(a.Placeholders, ", ")
			}
			shaShort := a.SHA256
			if len(shaShort) > 12 {
				shaShort = shaShort[:12]
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | %v | %v | %s | %d | `%s` |\n",
				a.Category, a.Path, a.Passed, a.SyntaxOK, ph, a.SizeBytes, shaShort)
		}
		b.WriteByte('\n')
	}

	if len(report.FalsificationActions) > 0 {
		if isZH {
			b.WriteString("## 证伪与回溯行动计划\n\n")
		} else {
			b.WriteString("## Falsification & Backtrack Action Plan\n\n")
		}
		for i, act := range report.FalsificationActions {
			fmt.Fprintf(&b, "%d. %s\n", i+1, act)
		}
		b.WriteByte('\n')
	}

	if strings.TrimSpace(report.FalsificationPrompt) != "" {
		if isZH {
			b.WriteString("## 推荐注入的证伪指令（Falsification Prompt）\n\n")
		} else {
			b.WriteString("## Recommended Falsification Prompt\n\n")
		}
		b.WriteString("```\n")
		b.WriteString(strings.TrimSpace(report.FalsificationPrompt))
		b.WriteString("\n```\n")
	}

	return b.String()
}
