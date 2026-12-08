package intel

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// Canonical external intelligence source identifiers.
	SourceGitHub    = "github"
	SourceArXiv     = "arxiv"
	SourceCodeShare = "codeshare"
	SourceCommunity = "community"

	DefaultMaxPerSource = 5
	MaxPerSourceCap     = 10
	MaxQueryRunes       = 256
)

var (
	reUnixLocalPath = regexp.MustCompile(`(?i)(?:^|[\s"'` + "`" + `(=])(?:/(?:Users|home|var|tmp|private|opt|etc|Volumes|mnt|root|sdcard|data/local/tmp)/[^\s"'` + "`" + `,;)\]]+)`)
	reWinLocalPath  = regexp.MustCompile(`(?i)(?:^|[\s"'` + "`" + `(=])[a-z]:\\[^\s"'` + "`" + `,;)\]]+`)
	reSecretToken   = regexp.MustCompile(`(?i)\b(?:bearer\s+[A-Za-z0-9._~+/=-]{8,}|basic\s+[A-Za-z0-9._~+/=-]{8,}|sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16})\b`)
	reURLCreds      = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@"'` + "`" + `]+):([^/\s@"'` + "`" + `]+)@`)
	reWhitespace    = regexp.MustCompile(`\s+`)

	queryStopwords = map[string]struct{}{
		"the": {}, "and": {}, "for": {}, "with": {}, "from": {}, "into": {},
		"that": {}, "this": {}, "your": {}, "using": {}, "app": {}, "apk": {},
		"analyze": {}, "analysis": {}, "reverse": {}, "restore": {}, "target": {},
	}
)

// DefaultSources returns the canonical default external intel sources.
func DefaultSources() []string {
	return []string{SourceGitHub, SourceArXiv, SourceCodeShare}
}

// AllSources returns all supported canonical external intel sources.
func AllSources() []string {
	return []string{SourceGitHub, SourceArXiv, SourceCodeShare, SourceCommunity}
}

// NormalizeSource maps a raw source identifier or alias to its canonical name,
// returning "" if the source is unsupported.
func NormalizeSource(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case SourceGitHub, "gh", "github.com":
		return SourceGitHub
	case SourceArXiv, "paper", "papers", "academic":
		return SourceArXiv
	case SourceCodeShare, "frida", "frida-codeshare", "frida_codeshare":
		return SourceCodeShare
	case SourceCommunity, "hn", "hackernews", "hacker-news", "writeup", "writeups", "blog":
		return SourceCommunity
	default:
		return ""
	}
}

// NormalizeSources normalizes and deduplicates requested sources, falling back
// to DefaultSources() when none are valid or the slice is empty.
func NormalizeSources(raw []string) []string {
	strict := NormalizeSourcesStrict(raw)
	if len(strict) == 0 {
		return DefaultSources()
	}
	return strict
}

// NormalizeSourcesStrict normalizes and deduplicates requested sources without
// falling back to defaults when empty.
func NormalizeSourcesStrict(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		norm := NormalizeSource(s)
		if norm == "" {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// IntersectSources returns the normalized subset of requested sources that are
// present in allowed. If requested is empty, returns a normalized copy of allowed.
func IntersectSources(requested, allowed []string) []string {
	normAllowed := NormalizeSourcesStrict(allowed)
	if len(normAllowed) == 0 {
		return nil
	}
	if len(requested) == 0 {
		return normAllowed
	}
	allowedSet := make(map[string]struct{}, len(normAllowed))
	for _, s := range normAllowed {
		allowedSet[s] = struct{}{}
	}
	normReq := NormalizeSourcesStrict(requested)
	out := make([]string, 0, len(normReq))
	for _, s := range normReq {
		if _, ok := allowedSet[s]; ok {
			out = append(out, s)
		}
	}
	return out
}

// SearchRequest specifies a multi-source external intelligence search query.
type SearchRequest struct {
	Query      string   `json:"query"`
	Sources    []string `json:"sources,omitempty"`
	MaxPerSrc  int      `json:"max_per_src,omitempty"`
	TargetHint string   `json:"target_hint,omitempty"`
}

// IntelItem represents one normalized external intelligence lead discovered
// from GitHub, arXiv, Frida CodeShare, or technical community sources.
type IntelItem struct {
	ID          string   `json:"id"`
	Source      string   `json:"source"`
	Title       string   `json:"title"`
	URL         string   `json:"url"`
	Summary     string   `json:"summary"`
	Snippet     string   `json:"snippet,omitempty"`
	Author      string   `json:"author,omitempty"`
	Stars       int      `json:"stars,omitempty"`
	Language    string   `json:"language,omitempty"`
	PublishedAt string   `json:"published_at,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Relevance   int      `json:"relevance"` // 0..100
}

// Clone returns a deep copy of IntelItem.
func (it IntelItem) Clone() IntelItem {
	cp := it
	if it.Tags != nil {
		cp.Tags = append([]string(nil), it.Tags...)
	}
	return cp
}

// SearchResponse carries ranked multi-source external intel results and
// per-source counts / non-fatal warnings.
type SearchResponse struct {
	Query        string         `json:"query"`
	Sources      []string       `json:"sources"`
	Items        []IntelItem    `json:"items"`
	SourceCounts map[string]int `json:"source_counts"`
	Warnings     []string       `json:"warnings,omitempty"`
	Cached       bool           `json:"cached"`
	DurationMs   int64          `json:"duration_ms"`
	SearchedAt   string         `json:"searched_at"`
}

// Clone returns a deep copy of SearchResponse.
func (r *SearchResponse) Clone() *SearchResponse {
	if r == nil {
		return nil
	}
	cp := *r
	if r.Sources != nil {
		cp.Sources = append([]string(nil), r.Sources...)
	}
	cp.Items = make([]IntelItem, len(r.Items))
	for i, it := range r.Items {
		cp.Items[i] = it.Clone()
	}
	if r.SourceCounts != nil {
		cp.SourceCounts = make(map[string]int, len(r.SourceCounts))
		for k, v := range r.SourceCounts {
			cp.SourceCounts[k] = v
		}
	}
	if r.Warnings != nil {
		cp.Warnings = append([]string(nil), r.Warnings...)
	}
	return &cp
}

// FetchDocResponse holds bounded, sanitized plain text extracted from an
// external HTTPS document (GitHub README, arXiv abstract, technical writeup).
type FetchDocResponse struct {
	URL         string `json:"url"`
	Title       string `json:"title"`
	Content     string `json:"content"`
	ContentType string `json:"content_type"`
	Truncated   bool   `json:"truncated"`
	BytesRead   int    `json:"bytes_read"`
	FetchedAt   string `json:"fetched_at"`
}

// SanitizeQuery strips local filesystem paths, embedded URL credentials, and
// common API/auth tokens before sending a query to external search APIs.
func SanitizeQuery(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = reURLCreds.ReplaceAllString(s, "${1}")
	s = reSecretToken.ReplaceAllString(s, " ")
	s = reUnixLocalPath.ReplaceAllString(s, " ")
	s = reWinLocalPath.ReplaceAllString(s, " ")
	s = reWhitespace.ReplaceAllString(s, " ")
	s = strings.TrimSpace(s)
	return truncateRunes(s, MaxQueryRunes)
}

// ScoreRelevance computes a deterministic 0..100 relevance score for item
// against query and optional targetHint.
func ScoreRelevance(query, targetHint string, item IntelItem) int {
	tokens := tokenizeRelevance(query + " " + targetHint)
	titleLow := strings.ToLower(item.Title)
	summaryLow := strings.ToLower(item.Summary)
	snippetLow := strings.ToLower(item.Snippet)
	tagsLow := strings.ToLower(strings.Join(item.Tags, " "))
	urlLow := strings.ToLower(item.URL)

	score := 25.0
	if len(tokens) > 0 {
		matchedWeight := 0.0
		maxWeight := 0.0
		for _, tok := range tokens {
			w := 1.0
			if len(tok) >= 6 || strings.ContainsAny(tok, "._-") {
				w = 1.4
			}
			maxWeight += w
			switch {
			case strings.Contains(titleLow, tok):
				matchedWeight += w * 1.0
			case strings.Contains(tagsLow, tok) || strings.Contains(urlLow, tok):
				matchedWeight += w * 0.85
			case strings.Contains(summaryLow, tok):
				matchedWeight += w * 0.7
			case strings.Contains(snippetLow, tok):
				matchedWeight += w * 0.55
			}
		}
		if maxWeight > 0 {
			ratio := matchedWeight / maxWeight
			if ratio > 1.0 {
				ratio = 1.0
			}
			score += ratio * 55.0
		}
	}

	// Exact phrase match bonus.
	cleanQ := strings.ToLower(strings.TrimSpace(query))
	if len(cleanQ) >= 4 && (strings.Contains(titleLow, cleanQ) || strings.Contains(summaryLow, cleanQ)) {
		score += 10.0
	}

	// Logarithmic popularity / signal bonus (up to +12).
	if item.Stars > 0 {
		bonus := math.Log10(float64(item.Stars)+1.0) * 3.0
		if bonus > 12.0 {
			bonus = 12.0
		}
		score += bonus
	}

	// Small richness bonus when snippet/summary is informative.
	if len(strings.TrimSpace(item.Summary)) >= 40 {
		score += 3.0
	}

	rounded := int(math.Round(score))
	if rounded < 0 {
		return 0
	}
	if rounded > 100 {
		return 100
	}
	return rounded
}

func tokenizeRelevance(text string) []string {
	raw := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' && r != '-' && r != '.'
	})
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, tok := range raw {
		tok = strings.Trim(tok, "._-")
		if utf8.RuneCountInString(tok) < 2 {
			continue
		}
		if _, stop := queryStopwords[tok]; stop {
			continue
		}
		if _, dup := seen[tok]; dup {
			continue
		}
		seen[tok] = struct{}{}
		out = append(out, tok)
	}
	return out
}

func makeIntelID(source, key string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(source)) + "|" + strings.ToLower(strings.TrimSpace(key))))
	return source + "-" + hex.EncodeToString(sum[:6])
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	count := 0
	for idx := range s {
		if count == maxRunes {
			return s[:idx]
		}
		count++
	}
	return s
}

func collapseWhitespace(s string) string {
	return strings.TrimSpace(reWhitespace.ReplaceAllString(s, " "))
}
