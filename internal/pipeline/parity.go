package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/overkazaf/cap/internal/gateway"
	"github.com/overkazaf/cap/internal/notes"
	"github.com/overkazaf/cap/internal/types"
)

// VerifyParity verifies whether a candidate signature value (or a live
// execution of a registered gateway signer) matches the expected ground-truth
// signature byte-for-byte (or case-insensitively when requested).
func (m *Manager) VerifyParity(ctx context.Context, req ParityVerifyRequest) (*ParityVerifyResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()

	notesMgr, gwMgr, _, flowLookup := m.getDeps()
	expectedField := strings.TrimSpace(req.ExpectedField)
	expectedVal := strings.TrimSpace(req.ExpectedValue)

	var flow *types.Flow
	if fid := strings.TrimSpace(req.FlowID); fid != "" && flowLookup != nil {
		if f, err := flowLookup(fid); err == nil && f != nil {
			flow = f
		}
	}

	if expectedVal == "" && flow != nil && expectedField != "" {
		expectedVal = extractFieldFromFlow(flow, expectedField)
	}
	if expectedVal == "" {
		return nil, errors.New("pipeline: expected_value is required")
	}

	res := &ParityVerifyResult{
		ExpectedField: expectedField,
		ExpectedValue: expectedVal,
		MatchMode:     MatchModeMismatch,
	}

	actualVal := strings.TrimSpace(req.CandidateValue)
	signerID := strings.TrimSpace(req.SignerID)
	if signerID != "" {
		if gwMgr == nil {
			err := errors.New("pipeline: gateway manager is not configured")
			res.Error = err.Error()
			res.LatencyMs = time.Since(start).Milliseconds()
			res.VerifiedAt = nowRFC3339()
			return res, err
		}
		input := buildSignerInputForParity(flow, req.TestPayload)
		out, err := gwMgr.TestSigner(ctx, signerID, input)
		if err != nil {
			res.Error = err.Error()
			res.DiffSummary = "Signer execution failed: " + err.Error()
			res.LatencyMs = time.Since(start).Milliseconds()
			res.VerifiedAt = nowRFC3339()
			m.persistParityResult(notesMgr, req.CaseID, res, false)
			return res, err
		}
		actualVal = extractActualFromSignerOutput(out, expectedField)
	}

	res.ActualValue = actualVal
	switch {
	case expectedVal == actualVal:
		res.Matched = true
		res.MatchMode = MatchModeExact
		res.DiffSummary = fmt.Sprintf("Exact byte-for-byte match (%d bytes)", len(expectedVal))
	case req.CaseInsensitive && strings.EqualFold(expectedVal, actualVal):
		res.Matched = true
		res.MatchMode = MatchModeCaseInsensitive
		res.DiffSummary = fmt.Sprintf("Case-insensitive match (%d bytes; casing differs)", len(expectedVal))
	default:
		res.Matched = false
		res.MatchMode = MatchModeMismatch
		res.DiffSummary = describeValueDiff(expectedVal, actualVal)
	}

	res.LatencyMs = time.Since(start).Milliseconds()
	res.VerifiedAt = nowRFC3339()

	m.persistParityResult(notesMgr, req.CaseID, res, res.Matched)
	cp := *res
	return &cp, nil
}

func (m *Manager) persistParityResult(notesMgr *notes.Manager, caseID string, res *ParityVerifyResult, recordFinding bool) {
	c, err := m.resolveOptionalCase(caseID)
	if err != nil || c == nil {
		return
	}

	m.mu.Lock()
	st := m.ensureCaseStateLocked(c.ID)
	cp := *res
	st.LastParity = &cp
	st.UpdatedAt = res.VerifiedAt
	_ = m.persistStateLocked()
	m.mu.Unlock()

	if !recordFinding || notesMgr == nil {
		return
	}

	fieldLabel := fallbackStr(res.ExpectedField, "signature")
	var content strings.Builder
	fmt.Fprintf(&content, "## Signature Parity Verified (%s)\n\n", res.MatchMode)
	fmt.Fprintf(&content, "- **Field**: `%s`\n", fieldLabel)
	fmt.Fprintf(&content, "- **Match Mode**: `%s`\n", res.MatchMode)
	fmt.Fprintf(&content, "- **Summary**: %s\n", res.DiffSummary)
	fmt.Fprintf(&content, "- **Latency**: %d ms\n", res.LatencyMs)
	fmt.Fprintf(&content, "- **Verified At**: `%s`\n", res.VerifiedAt)

	_, _ = notesMgr.UpsertNote(c.ID, notes.UpsertNoteRequest{
		Title:    fmt.Sprintf("Parity Verified: %s (%s)", fieldLabel, res.MatchMode),
		Category: notes.NoteCategoryFinding,
		Module:   "parity",
		Tags:     []string{"parity", "verified", res.MatchMode},
		Content:  content.String(),
		Pinned:   true,
	})
	_, _ = notesMgr.ToggleStep(c.ID, notes.StepIDEmulate, true)
}

func buildSignerInputForParity(flow *types.Flow, payload map[string]any) gateway.SignerInput {
	in := gateway.SignerInput{
		Method:  "POST",
		Query:   map[string]string{},
		Headers: map[string]string{},
		Input:   map[string]string{},
	}

	if flow != nil {
		if strings.TrimSpace(flow.Method) != "" {
			in.Method = strings.ToUpper(strings.TrimSpace(flow.Method))
		}
		in.URL = flow.URL
		in.Path = flow.Path
		if parsed, err := url.Parse(flow.URL); err == nil {
			if in.Path == "" {
				in.Path = parsed.Path
			}
			for k, vals := range parsed.Query() {
				if len(vals) > 0 {
					in.Query[k] = vals[0]
				}
			}
		}
		for k, v := range flow.ReqHeaders {
			in.Headers[k] = v
		}
		if len(flow.ReqBody) > 0 {
			in.Body = string(flow.ReqBody)
		}
	}

	if len(payload) == 0 {
		return in
	}

	structured := false
	for k, v := range payload {
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "method":
			if s := stringifyAny(v); s != "" {
				in.Method = strings.ToUpper(s)
				structured = true
			}
		case "url":
			if s := stringifyAny(v); s != "" {
				in.URL = s
				structured = true
			}
		case "path":
			if s := stringifyAny(v); s != "" {
				in.Path = s
				structured = true
			}
		case "body":
			in.Body = stringifyAny(v)
			structured = true
		case "query":
			if sub, ok := v.(map[string]any); ok {
				for qk, qv := range sub {
					in.Query[qk] = stringifyAny(qv)
				}
				structured = true
			}
		case "headers":
			if sub, ok := v.(map[string]any); ok {
				for hk, hv := range sub {
					in.Headers[hk] = stringifyAny(hv)
				}
				structured = true
			}
		case "input":
			if sub, ok := v.(map[string]any); ok {
				for ik, iv := range sub {
					in.Input[ik] = stringifyAny(iv)
				}
				structured = true
			}
		default:
			val := stringifyAny(v)
			in.Query[k] = val
			in.Input[k] = val
		}
	}

	if !structured && in.Body == "" {
		if encoded, err := json.Marshal(payload); err == nil {
			in.Body = string(encoded)
		}
	}
	return in
}

func extractFieldFromFlow(flow *types.Flow, field string) string {
	if flow == nil || strings.TrimSpace(field) == "" {
		return ""
	}
	for k, v := range flow.ReqHeaders {
		if strings.EqualFold(k, field) && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	if parsed, err := url.Parse(flow.URL); err == nil {
		for k, vals := range parsed.Query() {
			if strings.EqualFold(k, field) && len(vals) > 0 && strings.TrimSpace(vals[0]) != "" {
				return strings.TrimSpace(vals[0])
			}
		}
	}
	if len(flow.ReqBody) > 0 {
		var bodyObj map[string]any
		if json.Unmarshal(flow.ReqBody, &bodyObj) == nil {
			for k, v := range bodyObj {
				if strings.EqualFold(k, field) {
					if s := strings.TrimSpace(stringifyAny(v)); s != "" {
						return s
					}
				}
			}
		}
	}
	return ""
}

func extractActualFromSignerOutput(out *gateway.SignerOutput, field string) string {
	if out == nil {
		return ""
	}
	f := strings.TrimSpace(field)
	if f != "" {
		for k, v := range out.Headers {
			if strings.EqualFold(k, f) && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
		for k, v := range out.Params {
			if strings.EqualFold(k, f) && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
		for k, v := range out.BodyFields {
			if strings.EqualFold(k, f) {
				if s := strings.TrimSpace(stringifyAny(v)); s != "" {
					return s
				}
			}
		}
		for k, v := range out.Raw {
			if strings.EqualFold(k, f) {
				if s := strings.TrimSpace(stringifyAny(v)); s != "" {
					return s
				}
			}
		}
	}
	if strings.TrimSpace(out.Sign) != "" {
		return strings.TrimSpace(out.Sign)
	}
	for _, v := range out.Headers {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	for _, v := range out.Params {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func describeValueDiff(expected, actual string) string {
	if actual == "" {
		return fmt.Sprintf("Empty actual value (expected %d bytes)", len(expected))
	}
	minLen := min(len(expected), len(actual))
	firstDiff := -1
	for i := 0; i < minLen; i++ {
		if expected[i] != actual[i] {
			firstDiff = i
			break
		}
	}
	if len(expected) != len(actual) {
		if firstDiff >= 0 {
			return fmt.Sprintf("Length mismatch: expected %d bytes, got %d bytes (first diff at byte %d: %q vs %q)",
				len(expected), len(actual), firstDiff, expected[firstDiff], actual[firstDiff])
		}
		return fmt.Sprintf("Length mismatch: expected %d bytes, got %d bytes (common prefix %d bytes)",
			len(expected), len(actual), minLen)
	}
	if firstDiff >= 0 {
		return fmt.Sprintf("Mismatch at byte %d of %d bytes (expected %q, got %q)",
			firstDiff, len(expected), expected[firstDiff], actual[firstDiff])
	}
	return "Mismatch"
}

func stringifyAny(v any) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case []byte:
		return string(t)
	case json.Number:
		return t.String()
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return fmt.Sprintf("%v", t)
		}
		return string(b)
	}
}
