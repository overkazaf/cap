package ai

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/overkazaf/cap/internal/fsutil"
)

const (
	UsageKindAgent    = "agent"
	UsageKindDiagnose = "diagnose"
	UsageKindAutoHeal = "auto_heal"
	UsageKindTest     = "test"

	usageFileName          = "ai-usage.json"
	defaultUsageMaxRecords = 1000
	defaultUsageLimit      = 50
	maxUsageLimit          = 200
)

// UsageRecord captures telemetry for a single completed LLM call.
type UsageRecord struct {
	ID               string `json:"id"`
	Timestamp        string `json:"timestamp"`
	Kind             string `json:"kind"` // "agent" | "diagnose" | "auto_heal" | "test"
	ProfileID        string `json:"profile_id,omitempty"`
	Provider         string `json:"provider,omitempty"`
	Model            string `json:"model,omitempty"`
	CaseID           string `json:"case_id,omitempty"`
	Scope            string `json:"scope,omitempty"`
	Label            string `json:"label,omitempty"`
	PromptTokens     int    `json:"prompt_tokens"`
	CompletionTokens int    `json:"completion_tokens"`
	TotalTokens      int    `json:"total_tokens"`
	LatencyMs        int64  `json:"latency_ms"`
	Success          bool   `json:"success"`
}

// UsageBreakdown aggregates token consumption for one model, kind, or case key.
type UsageBreakdown struct {
	Key              string `json:"key"`
	Calls            int    `json:"calls"`
	PromptTokens     int    `json:"prompt_tokens"`
	CompletionTokens int    `json:"completion_tokens"`
	TotalTokens      int    `json:"total_tokens"`
}

// UsageSummary is the aggregated view returned to CLI and Desktop UI callers.
type UsageSummary struct {
	TotalCalls            int              `json:"total_calls"`
	TotalPromptTokens     int              `json:"total_prompt_tokens"`
	TotalCompletionTokens int              `json:"total_completion_tokens"`
	TotalTokens           int              `json:"total_tokens"`
	TodayCalls            int              `json:"today_calls"`
	TodayTokens           int              `json:"today_tokens"`
	ByModel               []UsageBreakdown `json:"by_model"`
	ByKind                []UsageBreakdown `json:"by_kind"`
	ByCase                []UsageBreakdown `json:"by_case"`
	Recent                []UsageRecord    `json:"recent"`
	UpdatedAt             string           `json:"updated_at"`
}

// EmptyUsageSummary returns an initialized zero-value UsageSummary with non-nil slices.
func EmptyUsageSummary() *UsageSummary {
	return &UsageSummary{
		ByModel: []UsageBreakdown{},
		ByKind:  []UsageBreakdown{},
		ByCase:  []UsageBreakdown{},
		Recent:  []UsageRecord{},
	}
}

type usageArchivedTotals struct {
	Calls            int `json:"calls"`
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

type usageLedgerState struct {
	Version                  int                            `json:"version"`
	ArchivedCalls            int                            `json:"archived_calls"`
	ArchivedPromptTokens     int                            `json:"archived_prompt_tokens"`
	ArchivedCompletionTokens int                            `json:"archived_completion_tokens"`
	ArchivedTotalTokens      int                            `json:"archived_total_tokens,omitempty"`
	ArchivedByModel          map[string]usageArchivedTotals `json:"archived_by_model,omitempty"`
	ArchivedByKind           map[string]usageArchivedTotals `json:"archived_by_kind,omitempty"`
	ArchivedByCase           map[string]usageArchivedTotals `json:"archived_by_case,omitempty"`
	Records                  []UsageRecord                  `json:"records"`
	UpdatedAt                string                         `json:"updated_at"`
}

// UsageStore persists AI token consumption records in <capDir>/ai-usage.json
// with strict 0600 atomic writes, ring-buffer retention of recent records, and
// lossless archived lifetime rollups.
type UsageStore struct {
	mu         sync.RWMutex
	path       string
	maxRecords int
	state      usageLedgerState
}

// NewUsageStore opens or initializes a persistent AI usage ledger in capDir.
func NewUsageStore(capDir string) (*UsageStore, error) {
	return newUsageStoreWithLimit(capDir, defaultUsageMaxRecords)
}

func newUsageStoreWithLimit(capDir string, maxRecords int) (*UsageStore, error) {
	dir := strings.TrimSpace(capDir)
	if dir == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			dir = filepath.Join(home, ".cap")
		} else {
			dir = filepath.Join(os.TempDir(), "cap")
		}
	}
	if maxRecords <= 0 {
		maxRecords = defaultUsageMaxRecords
	}
	s := &UsageStore{
		path:       filepath.Join(dir, usageFileName),
		maxRecords: maxRecords,
		state:      defaultUsageLedgerState(),
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func defaultUsageLedgerState() usageLedgerState {
	return usageLedgerState{
		Version:         1,
		ArchivedByModel: map[string]usageArchivedTotals{},
		ArchivedByKind:  map[string]usageArchivedTotals{},
		ArchivedByCase:  map[string]usageArchivedTotals{},
		Records:         []UsageRecord{},
	}
}

// Path returns the full filesystem path to ai-usage.json.
func (s *UsageStore) Path() string {
	return s.path
}

func (s *UsageStore) load() error {
	data, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read AI usage ledger: %w", err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	st := defaultUsageLedgerState()
	if err := json.Unmarshal(data, &st); err != nil {
		return fmt.Errorf("parse AI usage ledger: %w", err)
	}
	s.state = normalizeUsageLedgerState(st)
	return nil
}

func normalizeUsageLedgerState(st usageLedgerState) usageLedgerState {
	if st.Version <= 0 {
		st.Version = 1
	}
	if st.ArchivedCalls < 0 {
		st.ArchivedCalls = 0
	}
	if st.ArchivedPromptTokens < 0 {
		st.ArchivedPromptTokens = 0
	}
	if st.ArchivedCompletionTokens < 0 {
		st.ArchivedCompletionTokens = 0
	}
	if st.ArchivedTotalTokens <= 0 && (st.ArchivedPromptTokens > 0 || st.ArchivedCompletionTokens > 0) {
		st.ArchivedTotalTokens = st.ArchivedPromptTokens + st.ArchivedCompletionTokens
	}
	if st.ArchivedByModel == nil {
		st.ArchivedByModel = map[string]usageArchivedTotals{}
	}
	if st.ArchivedByKind == nil {
		st.ArchivedByKind = map[string]usageArchivedTotals{}
	}
	if st.ArchivedByCase == nil {
		st.ArchivedByCase = map[string]usageArchivedTotals{}
	}
	if st.Records == nil {
		st.Records = []UsageRecord{}
	}
	for i := range st.Records {
		st.Records[i] = normalizeUsageRecord(st.Records[i])
	}
	return st
}

func normalizeUsageRecord(rec UsageRecord) UsageRecord {
	rec.ID = strings.TrimSpace(rec.ID)
	rec.Timestamp = strings.TrimSpace(rec.Timestamp)
	rec.Kind = normalizeUsageKind(rec.Kind)
	rec.ProfileID = strings.TrimSpace(rec.ProfileID)
	rec.Provider = strings.TrimSpace(rec.Provider)
	rec.Model = strings.TrimSpace(rec.Model)
	rec.CaseID = strings.TrimSpace(rec.CaseID)
	rec.Scope = strings.TrimSpace(rec.Scope)
	rec.Label = strings.TrimSpace(rec.Label)
	if len(rec.Label) > 160 {
		rec.Label = truncatePrefixUTF8(rec.Label, 160)
	}
	if rec.PromptTokens < 0 {
		rec.PromptTokens = 0
	}
	if rec.CompletionTokens < 0 {
		rec.CompletionTokens = 0
	}
	if rec.TotalTokens <= 0 {
		rec.TotalTokens = rec.PromptTokens + rec.CompletionTokens
	}
	if rec.LatencyMs < 0 {
		rec.LatencyMs = 0
	}
	return rec
}

func normalizeUsageKind(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case UsageKindAgent:
		return UsageKindAgent
	case UsageKindDiagnose:
		return UsageKindDiagnose
	case UsageKindAutoHeal:
		return UsageKindAutoHeal
	case UsageKindTest:
		return UsageKindTest
	default:
		if trimmed := strings.ToLower(strings.TrimSpace(kind)); trimmed != "" {
			return trimmed
		}
		return UsageKindDiagnose
	}
}

func cloneUsageLedgerState(st usageLedgerState) usageLedgerState {
	cp := st
	cp.ArchivedByModel = make(map[string]usageArchivedTotals, len(st.ArchivedByModel))
	for k, v := range st.ArchivedByModel {
		cp.ArchivedByModel[k] = v
	}
	cp.ArchivedByKind = make(map[string]usageArchivedTotals, len(st.ArchivedByKind))
	for k, v := range st.ArchivedByKind {
		cp.ArchivedByKind[k] = v
	}
	cp.ArchivedByCase = make(map[string]usageArchivedTotals, len(st.ArchivedByCase))
	for k, v := range st.ArchivedByCase {
		cp.ArchivedByCase[k] = v
	}
	cp.Records = make([]UsageRecord, len(st.Records))
	copy(cp.Records, st.Records)
	return cp
}

func addArchivedTotals(m map[string]usageArchivedTotals, key string, rec UsageRecord) {
	if key == "" {
		return
	}
	cur := m[key]
	cur.Calls++
	cur.PromptTokens += rec.PromptTokens
	cur.CompletionTokens += rec.CompletionTokens
	cur.TotalTokens += rec.TotalTokens
	m[key] = cur
}

func rollRecordIntoArchive(st *usageLedgerState, rec UsageRecord) {
	st.ArchivedCalls++
	st.ArchivedPromptTokens += rec.PromptTokens
	st.ArchivedCompletionTokens += rec.CompletionTokens
	st.ArchivedTotalTokens += rec.TotalTokens

	modelKey := rec.Model
	if modelKey == "" {
		modelKey = "unknown"
	}
	addArchivedTotals(st.ArchivedByModel, modelKey, rec)

	kindKey := rec.Kind
	if kindKey == "" {
		kindKey = "unknown"
	}
	addArchivedTotals(st.ArchivedByKind, kindKey, rec)

	if rec.CaseID != "" {
		addArchivedTotals(st.ArchivedByCase, rec.CaseID, rec)
	}
}

// Record appends one LLM call record, rolls oldest entries into archived totals
// when the ring buffer exceeds maxRecords, and atomically persists ai-usage.json (0600).
func (s *UsageStore) Record(rec UsageRecord) error {
	rec = normalizeUsageRecord(rec)
	if rec.ID == "" {
		rec.ID = generateUsageRecordID()
	}
	if rec.Timestamp == "" {
		rec.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	next := cloneUsageLedgerState(s.state)
	next.Records = append(next.Records, rec)

	if len(next.Records) > s.maxRecords {
		excess := len(next.Records) - s.maxRecords
		for i := 0; i < excess; i++ {
			rollRecordIntoArchive(&next, next.Records[i])
		}
		trimmed := make([]UsageRecord, s.maxRecords)
		copy(trimmed, next.Records[excess:])
		next.Records = trimmed
	}

	next.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if err := s.persistLocked(next); err != nil {
		return err
	}
	s.state = next
	return nil
}

// Summary computes an aggregated UsageSummary. If caseID is non-empty, only
// records matching that caseID are included. Recent records are returned newest
// first, clamped to [1..200] (default 50). Breakdowns are sorted by TotalTokens
// descending, then Key ascending.
func (s *UsageStore) Summary(caseID string, limit int) *UsageSummary {
	return s.summaryAt(caseID, limit, time.Now())
}

func (s *UsageStore) summaryAt(caseID string, limit int, now time.Time) *UsageSummary {
	cleanCaseID := strings.TrimSpace(caseID)
	if limit <= 0 {
		limit = defaultUsageLimit
	}
	if limit > maxUsageLimit {
		limit = maxUsageLimit
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	out := EmptyUsageSummary()
	out.UpdatedAt = s.state.UpdatedAt

	byModel := make(map[string]*UsageBreakdown)
	byKind := make(map[string]*UsageBreakdown)
	byCase := make(map[string]*UsageBreakdown)

	addBreakdown := func(m map[string]*UsageBreakdown, key string, calls, prompt, completion, total int) {
		if key == "" {
			return
		}
		b, ok := m[key]
		if !ok {
			b = &UsageBreakdown{Key: key}
			m[key] = b
		}
		b.Calls += calls
		b.PromptTokens += prompt
		b.CompletionTokens += completion
		b.TotalTokens += total
	}

	if cleanCaseID == "" {
		out.TotalCalls = s.state.ArchivedCalls
		out.TotalPromptTokens = s.state.ArchivedPromptTokens
		out.TotalCompletionTokens = s.state.ArchivedCompletionTokens
		archivedTotal := s.state.ArchivedTotalTokens
		if archivedTotal <= 0 && (s.state.ArchivedPromptTokens > 0 || s.state.ArchivedCompletionTokens > 0) {
			archivedTotal = s.state.ArchivedPromptTokens + s.state.ArchivedCompletionTokens
		}
		out.TotalTokens = archivedTotal

		for k, v := range s.state.ArchivedByModel {
			tot := v.TotalTokens
			if tot <= 0 {
				tot = v.PromptTokens + v.CompletionTokens
			}
			addBreakdown(byModel, k, v.Calls, v.PromptTokens, v.CompletionTokens, tot)
		}
		for k, v := range s.state.ArchivedByKind {
			tot := v.TotalTokens
			if tot <= 0 {
				tot = v.PromptTokens + v.CompletionTokens
			}
			addBreakdown(byKind, k, v.Calls, v.PromptTokens, v.CompletionTokens, tot)
		}
		for k, v := range s.state.ArchivedByCase {
			tot := v.TotalTokens
			if tot <= 0 {
				tot = v.PromptTokens + v.CompletionTokens
			}
			addBreakdown(byCase, k, v.Calls, v.PromptTokens, v.CompletionTokens, tot)
		}
	}

	todayY, todayM, todayD := now.Date()
	nowLoc := now.Location()

	matched := make([]UsageRecord, 0, len(s.state.Records))
	for _, rec := range s.state.Records {
		if cleanCaseID != "" && rec.CaseID != cleanCaseID {
			continue
		}
		matched = append(matched, rec)

		out.TotalCalls++
		out.TotalPromptTokens += rec.PromptTokens
		out.TotalCompletionTokens += rec.CompletionTokens
		out.TotalTokens += rec.TotalTokens

		if ts, ok := parseTimestamp(rec.Timestamp); ok {
			y, m, d := ts.In(nowLoc).Date()
			if y == todayY && m == todayM && d == todayD {
				out.TodayCalls++
				out.TodayTokens += rec.TotalTokens
			}
		}

		modelKey := rec.Model
		if modelKey == "" {
			modelKey = "unknown"
		}
		addBreakdown(byModel, modelKey, 1, rec.PromptTokens, rec.CompletionTokens, rec.TotalTokens)

		kindKey := rec.Kind
		if kindKey == "" {
			kindKey = "unknown"
		}
		addBreakdown(byKind, kindKey, 1, rec.PromptTokens, rec.CompletionTokens, rec.TotalTokens)

		if rec.CaseID != "" {
			addBreakdown(byCase, rec.CaseID, 1, rec.PromptTokens, rec.CompletionTokens, rec.TotalTokens)
		}
	}

	out.ByModel = sortUsageBreakdowns(byModel)
	out.ByKind = sortUsageBreakdowns(byKind)
	out.ByCase = sortUsageBreakdowns(byCase)

	// Newest first, capped at limit.
	nRecent := len(matched)
	if nRecent > limit {
		nRecent = limit
	}
	out.Recent = make([]UsageRecord, 0, nRecent)
	for i := len(matched) - 1; i >= 0 && len(out.Recent) < limit; i-- {
		out.Recent = append(out.Recent, matched[i])
	}

	return out
}

func sortUsageBreakdowns(m map[string]*UsageBreakdown) []UsageBreakdown {
	list := make([]UsageBreakdown, 0, len(m))
	for _, b := range m {
		list = append(list, *b)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].TotalTokens != list[j].TotalTokens {
			return list[i].TotalTokens > list[j].TotalTokens
		}
		return list[i].Key < list[j].Key
	})
	return list
}

// Clear removes persisted usage history. When caseID is empty, all records and
// archived lifetime totals are cleared. When caseID is non-empty, only records
// (and archived case totals) belonging to that case are removed.
func (s *UsageStore) Clear(caseID string) error {
	cleanCaseID := strings.TrimSpace(caseID)

	s.mu.Lock()
	defer s.mu.Unlock()

	var next usageLedgerState
	if cleanCaseID == "" {
		next = defaultUsageLedgerState()
	} else {
		next = cloneUsageLedgerState(s.state)
		kept := make([]UsageRecord, 0, len(next.Records))
		for _, rec := range next.Records {
			if rec.CaseID == cleanCaseID {
				continue
			}
			kept = append(kept, rec)
		}
		next.Records = kept
		if arch, ok := next.ArchivedByCase[cleanCaseID]; ok {
			next.ArchivedCalls = maxInt(0, next.ArchivedCalls-arch.Calls)
			next.ArchivedPromptTokens = maxInt(0, next.ArchivedPromptTokens-arch.PromptTokens)
			next.ArchivedCompletionTokens = maxInt(0, next.ArchivedCompletionTokens-arch.CompletionTokens)
			archTot := arch.TotalTokens
			if archTot <= 0 {
				archTot = arch.PromptTokens + arch.CompletionTokens
			}
			next.ArchivedTotalTokens = maxInt(0, next.ArchivedTotalTokens-archTot)
			delete(next.ArchivedByCase, cleanCaseID)
		}
	}

	next.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if err := s.persistLocked(next); err != nil {
		return err
	}
	s.state = next
	return nil
}

func (s *UsageStore) persistLocked(st usageLedgerState) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("create AI usage directory: %w", err)
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal AI usage ledger: %w", err)
	}
	data = append(data, '\n')
	return fsutil.WriteFileAtomic(s.path, data, 0o600)
}

func generateUsageRecordID() string {
	var buf [6]byte
	_, _ = rand.Read(buf[:])
	return "use-" + hex.EncodeToString(buf[:])
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
