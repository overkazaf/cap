package cli

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/overkazaf/cap/internal/intel"
	"github.com/overkazaf/cap/internal/tui"
)

// newIntelClientCLI is overridden in unit tests to inject offline httptest-backed clients.
var newIntelClientCLI = func() *intel.Client {
	return intel.NewClient()
}

func newIntelCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "intel",
		Short: "Search and fetch external RE intelligence (GitHub, arXiv, CodeShare, community)",
		Long:  "Query public reverse-engineering resources (GitHub repos, arXiv papers, Frida CodeShare scripts, technical writeups) and safely fetch bounded HTTPS document previews.",
	}

	cmd.AddCommand(
		newIntelSearchCmd(),
		newIntelFetchCmd(),
	)
	return cmd
}

func newIntelSearchCmd() *cobra.Command {
	var (
		sourcesCSV string
		maxPerSrc  int
		targetHint string
		jsonOut    bool
	)

	cmd := &cobra.Command{
		Use:   "search <query>",
		Short: "Search GitHub, arXiv, CodeShare, and technical community writeups",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			query := strings.TrimSpace(strings.Join(args, " "))
			if query == "" {
				return fmt.Errorf("search query is required")
			}

			var sources []string
			if strings.TrimSpace(sourcesCSV) != "" {
				sources = splitCommaListCLI(sourcesCSV)
			}

			client := newIntelClientCLI()
			resp, err := client.Search(cmdBaseContext(cmd), intel.SearchRequest{
				Query:      query,
				Sources:    sources,
				MaxPerSrc:  maxPerSrc,
				TargetHint: strings.TrimSpace(targetHint),
			})
			if err != nil {
				return err
			}

			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(resp)
			}

			fmt.Fprintf(out, "External Intel Search: %q (sources=%s · hits=%d · cached=%v · %dms)\n",
				resp.Query, strings.Join(resp.Sources, ","), len(resp.Items), resp.Cached, resp.DurationMs)
			if len(resp.Warnings) > 0 {
				fmt.Fprintf(out, "Warnings: %s\n", strings.Join(resp.Warnings, "; "))
			}
			if len(resp.Items) == 0 {
				fmt.Fprintln(out, "No external intelligence leads found.")
				return nil
			}
			fmt.Fprintln(out)
			fmt.Fprintf(out, "%-10s %-5s %-7s %-44s %s\n", "SOURCE", "REL", "STARS", "TITLE", "URL")
			for _, it := range resp.Items {
				stars := "-"
				if it.Stars > 0 {
					stars = fmt.Sprintf("%d", it.Stars)
				}
				fmt.Fprintf(out, "%-10s %-5d %-7s %-44s %s\n",
					strings.ToUpper(it.Source),
					it.Relevance,
					stars,
					tui.Truncate(it.Title, 44),
					it.URL)
				if s := strings.TrimSpace(it.Summary); s != "" {
					fmt.Fprintf(out, "           %s\n", tui.Truncate(s, 110))
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&sourcesCSV, "sources", "github,arxiv,codeshare", "comma-separated sources: github,arxiv,codeshare,community")
	cmd.Flags().IntVar(&maxPerSrc, "max", intel.DefaultMaxPerSource, "max results per source (1..10)")
	cmd.Flags().StringVar(&targetHint, "target-hint", "", "optional package name or .so hint for relevance scoring")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}

func newIntelFetchCmd() *cobra.Command {
	var jsonOut bool

	cmd := &cobra.Command{
		Use:   "fetch <https-url>",
		Short: "Safely fetch bounded plain text from an external HTTPS document (SSRF-protected)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			client := newIntelClientCLI()
			doc, err := client.FetchSafeDocument(cmdBaseContext(cmd), args[0])
			if err != nil {
				return err
			}

			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(doc)
			}

			fmt.Fprintf(out, "Title:        %s\n", doc.Title)
			fmt.Fprintf(out, "URL:          %s\n", doc.URL)
			fmt.Fprintf(out, "Content-Type: %s (%d bytes, truncated=%v)\n\n", doc.ContentType, doc.BytesRead, doc.Truncated)
			fmt.Fprintln(out, doc.Content)
			return nil
		},
	}

	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON")
	return cmd
}
