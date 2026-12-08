package intel

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/overkazaf/cap/internal/unpin"
)

const (
	defaultGitHubAPIBase    = "https://api.github.com"
	defaultArXivAPIBase     = "https://export.arxiv.org/api/query"
	defaultCommunityAPIBase = "https://hn.algolia.com/api/v1/search"

	defaultSearchTimeout    = 12 * time.Second
	defaultCacheTTL         = 10 * time.Minute
	defaultCacheMaxEntries  = 64
	maxProviderBodyBytes    = 2 * 1024 * 1024 // 2 MiB safety cap for provider JSON/XML responses
	maxGitHubReadmeBytes    = 4096            // bounded 4 KiB README preview
	maxGitHubReadmeHits     = 2
	githubReadmeTimeout     = 2500 * time.Millisecond
	intelUserAgent          = "cap-intel/1.0 (+https://github.com/overkazaf/cap)"
)

// CodeShareSearchFunc allows overriding the Frida CodeShare backend in offline tests.
type CodeShareSearchFunc func(ctx context.Context, query string) ([]unpin.CodeShareEntry, error)

// ClientConfig configures optional overrides (primarily for offline httptest tests).
type ClientConfig struct {
	GitHubAPIBase    string
	ArXivAPIBase     string
	CommunityAPIBase string
	CodeShareSearch  CodeShareSearchFunc
	HTTPClient       *http.Client
	SearchTimeout    time.Duration
	CacheTTL         time.Duration
	CacheMaxEntries  int
	SkipGitHubReadme bool
}

type intelCacheEntry struct {
	resp      *SearchResponse
	storedAt  time.Time
	expiresAt time.Time
}

// Client queries public external reverse-engineering intelligence sources
// (GitHub, arXiv, Frida CodeShare, technical community) with bounded TTL
// caching, concurrent fan-out, graceful partial-failure degradation, and
// SSRF-hardened HTTPS document fetching.
type Client struct {
	githubAPIBase    string
	arxivAPIBase     string
	communityAPIBase string
	codeShareSearch  CodeShareSearchFunc
	httpClient       *http.Client
	searchTimeout    time.Duration
	cacheTTL         time.Duration
	cacheMaxEntries  int
	skipGitHubReadme bool

	// Unexported test-only hooks for SSRF / httptest verification.
	// Always false / nil in production construction.
	allowTestHTTP    bool
	allowTestLoopback bool
	testResolveIPs   func(ctx context.Context, host string) ([]net.IPAddr, error)
	testDialAddr     func(ctx context.Context, network, addr string) (net.Conn, error)
	testTLSConfig    *tls.Config
	nowFn            func() time.Time

	cacheMu sync.Mutex
	cache   map[string]intelCacheEntry
}

// NewClient constructs a production external intelligence client.
func NewClient() *Client {
	return NewClientWithConfig(ClientConfig{})
}

// NewClientWithConfig constructs an external intelligence client with custom
// endpoint or cache settings (useful for deterministic offline testing).
func NewClientWithConfig(cfg ClientConfig) *Client {
	ghBase := strings.TrimRight(strings.TrimSpace(cfg.GitHubAPIBase), "/")
	if ghBase == "" {
		ghBase = defaultGitHubAPIBase
	}
	arxivBase := strings.TrimSpace(cfg.ArXivAPIBase)
	if arxivBase == "" {
		arxivBase = defaultArXivAPIBase
	}
	commBase := strings.TrimSpace(cfg.CommunityAPIBase)
	if commBase == "" {
		commBase = defaultCommunityAPIBase
	}
	timeout := cfg.SearchTimeout
	if timeout <= 0 {
		timeout = defaultSearchTimeout
	}
	cacheTTL := cfg.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = defaultCacheTTL
	}
	cacheMax := cfg.CacheMaxEntries
	if cacheMax <= 0 {
		cacheMax = defaultCacheMaxEntries
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Timeout: timeout,
		}
	}
	csFn := cfg.CodeShareSearch
	if csFn == nil {
		csFn = defaultCodeShareSearch
	}

	return &Client{
		githubAPIBase:    ghBase,
		arxivAPIBase:     arxivBase,
		communityAPIBase: commBase,
		codeShareSearch:  csFn,
		httpClient:       hc,
		searchTimeout:    timeout,
		cacheTTL:         cacheTTL,
		cacheMaxEntries:  cacheMax,
		skipGitHubReadme: cfg.SkipGitHubReadme,
		nowFn:            time.Now,
		cache:            make(map[string]intelCacheEntry),
	}
}

func defaultCodeShareSearch(ctx context.Context, query string) ([]unpin.CodeShareEntry, error) {
	type result struct {
		entries []unpin.CodeShareEntry
		err     error
	}
	ch := make(chan result, 1)
	go func() {
		entries, err := unpin.NewCodeShareClient().Search(query)
		ch <- result{entries: entries, err: err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-ch:
		return r.entries, r.err
	}
}

func (c *Client) now() time.Time {
	if c != nil && c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

// Search queries all requested external intel sources concurrently with a
// bounded timeout and returns ranked, deduplicated results. Individual source
// errors are captured in Warnings so partial results degrade gracefully.
func (c *Client) Search(ctx context.Context, req SearchRequest) (*SearchResponse, error) {
	if c == nil {
		c = NewClient()
	}
	if ctx == nil {
		ctx = context.Background()
	}

	cleanQuery := SanitizeQuery(req.Query)
	if cleanQuery == "" {
		return nil, errors.New("search query is required")
	}
	cleanHint := SanitizeQuery(req.TargetHint)
	sources := NormalizeSources(req.Sources)
	maxPerSrc := req.MaxPerSrc
	if maxPerSrc <= 0 {
		maxPerSrc = DefaultMaxPerSource
	}
	if maxPerSrc > MaxPerSourceCap {
		maxPerSrc = MaxPerSourceCap
	}

	cacheKey := buildSearchCacheKey(cleanQuery, cleanHint, sources, maxPerSrc)
	if cached := c.getCached(cacheKey); cached != nil {
		cached.Cached = true
		cached.DurationMs = 0
		return cached, nil
	}

	start := time.Now()
	searchCtx, cancel := context.WithTimeout(ctx, c.searchTimeout)
	defer cancel()

	type srcOutcome struct {
		source string
		items  []IntelItem
		warn   string
	}
	outcomes := make([]srcOutcome, len(sources))
	var wg sync.WaitGroup
	for i, src := range sources {
		wg.Add(1)
		go func(idx int, source string) {
			defer wg.Done()
			items, err := c.searchSingleSource(searchCtx, source, cleanQuery, cleanHint, maxPerSrc)
			if err != nil {
				outcomes[idx] = srcOutcome{
					source: source,
					warn:   fmt.Sprintf("%s: %s", source, sanitizeProviderError(err)),
				}
				return
			}
			outcomes[idx] = srcOutcome{
				source: source,
				items:  items,
			}
		}(i, src)
	}
	wg.Wait()

	sourceCounts := make(map[string]int, len(sources))
	var warnings []string
	var combined []IntelItem
	seenURL := make(map[string]struct{})
	succeededSources := 0

	for _, out := range outcomes {
		if out.warn != "" {
			sourceCounts[out.source] = 0
			warnings = append(warnings, out.warn)
			continue
		}
		succeededSources++
		count := 0
		for _, item := range out.items {
			item.Source = out.source
			item.Title = collapseWhitespace(item.Title)
			item.Summary = collapseWhitespace(item.Summary)
			item.URL = strings.TrimSpace(item.URL)
			if item.Title == "" && item.URL == "" {
				continue
			}
			if item.ID == "" {
				item.ID = makeIntelID(out.source, item.URL+"|"+item.Title)
			}
			urlKey := strings.ToLower(item.URL)
			if urlKey != "" {
				if _, dup := seenURL[urlKey]; dup {
					continue
				}
				seenURL[urlKey] = struct{}{}
			}
			item.Relevance = ScoreRelevance(cleanQuery, cleanHint, item)
			combined = append(combined, item)
			count++
		}
		sourceCounts[out.source] = count
	}

	sort.SliceStable(combined, func(i, j int) bool {
		if combined[i].Relevance != combined[j].Relevance {
			return combined[i].Relevance > combined[j].Relevance
		}
		if combined[i].Stars != combined[j].Stars {
			return combined[i].Stars > combined[j].Stars
		}
		return combined[i].Title < combined[j].Title
	})

	if combined == nil {
		combined = []IntelItem{}
	}

	resp := &SearchResponse{
		Query:        cleanQuery,
		Sources:      sources,
		Items:        combined,
		SourceCounts: sourceCounts,
		Warnings:     warnings,
		Cached:       false,
		DurationMs:   time.Since(start).Milliseconds(),
		SearchedAt:   c.now().UTC().Format(time.RFC3339),
	}

	// Only cache if at least one source succeeded so transient offline failures do not poison the cache.
	if succeededSources > 0 {
		c.putCached(cacheKey, resp)
	}
	return resp.Clone(), nil
}

func buildSearchCacheKey(query, hint string, sources []string, maxPerSrc int) string {
	sortedSrc := append([]string(nil), sources...)
	sort.Strings(sortedSrc)
	return strings.ToLower(query) + "|" + strings.ToLower(hint) + "|" + strings.Join(sortedSrc, ",") + "|" + strconv.Itoa(maxPerSrc)
}

func (c *Client) getCached(key string) *SearchResponse {
	now := c.now()
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	ent, ok := c.cache[key]
	if !ok {
		return nil
	}
	if !now.Before(ent.expiresAt) {
		delete(c.cache, key)
		return nil
	}
	return ent.resp.Clone()
}

func (c *Client) putCached(key string, resp *SearchResponse) {
	now := c.now()
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()

	if len(c.cache) >= c.cacheMaxEntries {
		for k, v := range c.cache {
			if !now.Before(v.expiresAt) {
				delete(c.cache, k)
			}
		}
	}
	for len(c.cache) >= c.cacheMaxEntries {
		var oldestKey string
		var oldestTime time.Time
		first := true
		for k, v := range c.cache {
			if first || v.storedAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.storedAt
				first = false
			}
		}
		if oldestKey == "" {
			break
		}
		delete(c.cache, oldestKey)
	}

	c.cache[key] = intelCacheEntry{
		resp:      resp.Clone(),
		storedAt:  now,
		expiresAt: now.Add(c.cacheTTL),
	}
}

func (c *Client) searchSingleSource(ctx context.Context, source, query, targetHint string, maxPerSrc int) ([]IntelItem, error) {
	switch source {
	case SourceGitHub:
		return c.searchGitHub(ctx, query, maxPerSrc)
	case SourceArXiv:
		return c.searchArXiv(ctx, query, maxPerSrc)
	case SourceCodeShare:
		return c.searchCodeShare(ctx, query, maxPerSrc)
	case SourceCommunity:
		return c.searchCommunity(ctx, query, maxPerSrc)
	default:
		return nil, fmt.Errorf("unsupported source %q", source)
	}
}

// --- GitHub Provider ---

type githubSearchPayload struct {
	Items []githubRepoItem `json:"items"`
}

type githubRepoItem struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	FullName    string   `json:"full_name"`
	HTMLURL     string   `json:"html_url"`
	Description string   `json:"description"`
	Stars       int      `json:"stargazers_count"`
	Language    string   `json:"language"`
	Topics      []string `json:"topics"`
	UpdatedAt   string   `json:"updated_at"`
	Owner       struct {
		Login string `json:"login"`
	} `json:"owner"`
}

func (c *Client) searchGitHub(ctx context.Context, query string, maxPerSrc int) ([]IntelItem, error) {
	u := fmt.Sprintf("%s/search/repositories?q=%s&sort=stars&order=desc&per_page=%d",
		c.githubAPIBase, url.QueryEscape(query), maxPerSrc)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", intelUserAgent)
	token := strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderBodyBytes))
	if err != nil {
		return nil, err
	}

	var payload githubSearchPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("decode github response: %w", err)
	}

	limit := len(payload.Items)
	if limit > maxPerSrc {
		limit = maxPerSrc
	}

	items := make([]IntelItem, 0, limit)
	for i := 0; i < limit; i++ {
		r := payload.Items[i]
		title := strings.TrimSpace(r.FullName)
		if title == "" {
			title = strings.TrimSpace(r.Name)
		}
		summary := strings.TrimSpace(r.Description)
		if summary == "" {
			summary = "GitHub repository"
		}
		tags := make([]string, 0, len(r.Topics)+1)
		for _, t := range r.Topics {
			t = strings.TrimSpace(t)
			if t != "" {
				tags = append(tags, t)
			}
			if len(tags) >= 8 {
				break
			}
		}
		snippet := ""
		if !c.skipGitHubReadme && i < maxGitHubReadmeHits && strings.TrimSpace(r.FullName) != "" {
			snippet = c.fetchGitHubReadmePreview(ctx, r.FullName, token)
		}
		idSeed := r.HTMLURL
		if r.ID > 0 {
			idSeed = strconv.FormatInt(r.ID, 10)
		}
		items = append(items, IntelItem{
			ID:          makeIntelID(SourceGitHub, idSeed),
			Source:      SourceGitHub,
			Title:       title,
			URL:         strings.TrimSpace(r.HTMLURL),
			Summary:     truncateRunes(collapseWhitespace(summary), 360),
			Snippet:     snippet,
			Author:      strings.TrimSpace(r.Owner.Login),
			Stars:       r.Stars,
			Language:    strings.TrimSpace(r.Language),
			PublishedAt: strings.TrimSpace(r.UpdatedAt),
			Tags:        tags,
		})
	}
	return items, nil
}

func (c *Client) fetchGitHubReadmePreview(ctx context.Context, fullName, token string) string {
	parts := strings.Split(strings.TrimSpace(fullName), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	readmeCtx, cancel := context.WithTimeout(ctx, githubReadmeTimeout)
	defer cancel()

	u := fmt.Sprintf("%s/repos/%s/%s/readme", c.githubAPIBase, url.PathEscape(parts[0]), url.PathEscape(parts[1]))
	req, err := http.NewRequestWithContext(readmeCtx, http.MethodGet, u, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Accept", "application/vnd.github.raw+json")
	req.Header.Set("User-Agent", intelUserAgent)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubReadmeBytes))
	if err != nil || len(raw) == 0 {
		return ""
	}
	text := string(raw)
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "html") {
		text = extractReadableHTMLText(text)
	}
	return truncateRunes(collapseWhitespace(text), 600)
}

// --- arXiv Atom XML Provider ---

type arxivAtomFeed struct {
	Entries []arxivAtomEntry `xml:"entry"`
}

type arxivAtomEntry struct {
	ID              string `xml:"id"`
	Title           string `xml:"title"`
	Summary         string `xml:"summary"`
	Published       string `xml:"published"`
	Updated         string `xml:"updated"`
	Authors         []struct {
		Name string `xml:"name"`
	} `xml:"author"`
	PrimaryCategory struct {
		Term string `xml:"term,attr"`
	} `xml:"primary_category"`
	Categories []struct {
		Term string `xml:"term,attr"`
	} `xml:"category"`
	Links []struct {
		Href string `xml:"href,attr"`
		Rel  string `xml:"rel,attr"`
		Type string `xml:"type,attr"`
	} `xml:"link"`
}

func (c *Client) searchArXiv(ctx context.Context, query string, maxPerSrc int) ([]IntelItem, error) {
	sep := "?"
	if strings.Contains(c.arxivAPIBase, "?") {
		sep = "&"
	}
	u := fmt.Sprintf("%s%ssearch_query=all:%s&start=0&max_results=%d&sortBy=relevance",
		c.arxivAPIBase, sep, url.QueryEscape(query), maxPerSrc)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/atom+xml, application/xml, text/xml")
	req.Header.Set("User-Agent", intelUserAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderBodyBytes))
	if err != nil {
		return nil, err
	}

	var feed arxivAtomFeed
	if err := xml.Unmarshal(body, &feed); err != nil {
		return nil, fmt.Errorf("decode arxiv atom xml: %w", err)
	}

	limit := len(feed.Entries)
	if limit > maxPerSrc {
		limit = maxPerSrc
	}

	items := make([]IntelItem, 0, limit)
	for i := 0; i < limit; i++ {
		e := feed.Entries[i]
		title := collapseWhitespace(e.Title)
		abstract := collapseWhitespace(e.Summary)
		absURL := strings.TrimSpace(e.ID)
		for _, lnk := range e.Links {
			if lnk.Rel == "alternate" && strings.TrimSpace(lnk.Href) != "" {
				absURL = strings.TrimSpace(lnk.Href)
				break
			}
		}
		if strings.HasPrefix(strings.ToLower(absURL), "http://arxiv.org/") {
			absURL = "https://" + absURL[len("http://"):]
		}
		var authors []string
		for _, a := range e.Authors {
			name := collapseWhitespace(a.Name)
			if name != "" {
				authors = append(authors, name)
			}
		}
		authorStr := strings.Join(authors, ", ")
		if len(authors) > 4 {
			authorStr = strings.Join(authors[:4], ", ") + " et al."
		}

		tagSeen := make(map[string]struct{})
		var tags []string
		addTag := func(t string) {
			t = strings.TrimSpace(t)
			if t == "" {
				return
			}
			low := strings.ToLower(t)
			if _, ok := tagSeen[low]; ok {
				return
			}
			tagSeen[low] = struct{}{}
			tags = append(tags, t)
		}
		addTag(e.PrimaryCategory.Term)
		for _, cat := range e.Categories {
			addTag(cat.Term)
			if len(tags) >= 6 {
				break
			}
		}

		pub := strings.TrimSpace(e.Published)
		if pub == "" {
			pub = strings.TrimSpace(e.Updated)
		}

		items = append(items, IntelItem{
			ID:          makeIntelID(SourceArXiv, absURL+"|"+title),
			Source:      SourceArXiv,
			Title:       title,
			URL:         absURL,
			Summary:     truncateRunes(abstract, 480),
			Snippet:     truncateRunes(abstract, 800),
			Author:      authorStr,
			PublishedAt: pub,
			Tags:        tags,
		})
	}
	return items, nil
}

// --- Frida CodeShare Provider ---

func (c *Client) searchCodeShare(ctx context.Context, query string, maxPerSrc int) ([]IntelItem, error) {
	entries, err := c.codeShareSearch(ctx, query)
	if err != nil {
		return nil, err
	}
	limit := len(entries)
	if limit > maxPerSrc {
		limit = maxPerSrc
	}
	items := make([]IntelItem, 0, limit)
	for i := 0; i < limit; i++ {
		e := entries[i]
		title := collapseWhitespace(e.Title)
		if title == "" {
			title = strings.Trim(e.Slug, "/")
		}
		desc := collapseWhitespace(e.Description)
		if desc == "" {
			desc = "Frida CodeShare instrumentation script"
		}
		likes := parseApproxInt(e.Likes)
		items = append(items, IntelItem{
			ID:       makeIntelID(SourceCodeShare, e.URL+"|"+e.Slug),
			Source:   SourceCodeShare,
			Title:    title,
			URL:      strings.TrimSpace(e.URL),
			Summary:  truncateRunes(desc, 360),
			Author:   strings.TrimSpace(e.Author),
			Stars:    likes,
			Language: "JavaScript",
			Tags:     []string{"frida", "codeshare"},
		})
	}
	return items, nil
}

func parseApproxInt(raw string) int {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, ",", "")
	if s == "" {
		return 0
	}
	mult := 1.0
	switch {
	case strings.HasSuffix(s, "K"):
		mult = 1000
		s = strings.TrimSuffix(s, "K")
	case strings.HasSuffix(s, "M"):
		mult = 1_000_000
		s = strings.TrimSuffix(s, "M")
	}
	val, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || val < 0 {
		return 0
	}
	return int(val * mult)
}

// --- Community Provider (Algolia HN Technical Search) ---

type algoliaSearchPayload struct {
	Hits []algoliaHit `json:"hits"`
}

type algoliaHit struct {
	ObjectID    string   `json:"objectID"`
	Title       string   `json:"title"`
	StoryTitle  string   `json:"story_title"`
	URL         string   `json:"url"`
	StoryURL    string   `json:"story_url"`
	StoryText   string   `json:"story_text"`
	Author      string   `json:"author"`
	Points      int      `json:"points"`
	NumComments int      `json:"num_comments"`
	CreatedAt   string   `json:"created_at"`
	Tags        []string `json:"_tags"`
}

func (c *Client) searchCommunity(ctx context.Context, query string, maxPerSrc int) ([]IntelItem, error) {
	sep := "?"
	if strings.Contains(c.communityAPIBase, "?") {
		sep = "&"
	}
	u := fmt.Sprintf("%s%squery=%s&tags=story&hitsPerPage=%d",
		c.communityAPIBase, sep, url.QueryEscape(query), maxPerSrc)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", intelUserAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderBodyBytes))
	if err != nil {
		return nil, err
	}

	var payload algoliaSearchPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("decode community response: %w", err)
	}

	limit := len(payload.Hits)
	if limit > maxPerSrc {
		limit = maxPerSrc
	}

	items := make([]IntelItem, 0, limit)
	for i := 0; i < limit; i++ {
		h := payload.Hits[i]
		title := collapseWhitespace(h.Title)
		if title == "" {
			title = collapseWhitespace(h.StoryTitle)
		}
		targetURL := strings.TrimSpace(h.URL)
		if targetURL == "" {
			targetURL = strings.TrimSpace(h.StoryURL)
		}
		if targetURL == "" && strings.TrimSpace(h.ObjectID) != "" {
			targetURL = "https://news.ycombinator.com/item?id=" + url.QueryEscape(strings.TrimSpace(h.ObjectID))
		}
		storyText := collapseWhitespace(html.UnescapeString(extractReadableHTMLText(h.StoryText)))
		summary := storyText
		if summary == "" {
			summary = fmt.Sprintf("Community discussion (%d points, %d comments)", h.Points, h.NumComments)
		}
		var tags []string
		for _, tg := range h.Tags {
			tg = strings.TrimSpace(tg)
			if tg == "" || strings.HasPrefix(tg, "author_") || strings.HasPrefix(tg, "story_") {
				continue
			}
			tags = append(tags, tg)
		}
		if len(tags) == 0 {
			tags = []string{"community"}
		}

		items = append(items, IntelItem{
			ID:          makeIntelID(SourceCommunity, h.ObjectID+"|"+targetURL),
			Source:      SourceCommunity,
			Title:       title,
			URL:         targetURL,
			Summary:     truncateRunes(summary, 360),
			Snippet:     truncateRunes(storyText, 600),
			Author:      strings.TrimSpace(h.Author),
			Stars:       h.Points,
			PublishedAt: strings.TrimSpace(h.CreatedAt),
			Tags:        tags,
		})
	}
	return items, nil
}

func sanitizeProviderError(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	msg = reSecretToken.ReplaceAllString(msg, "[REDACTED]")
	msg = reURLCreds.ReplaceAllString(msg, "${1}[REDACTED]@")
	return truncateRunes(collapseWhitespace(msg), 180)
}
