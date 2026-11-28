package notes

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	pemPrivateKeyRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	bearerTokenRe   = regexp.MustCompile(`(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}`)
	jwtTokenRe      = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	apiKeyPrefixRe  = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9_]{8,}|gh[ousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{12,})`)
	unixHomePathRe  = regexp.MustCompile(`/(?:Users|home)/[^/\s"'` + "`" + `)>]+/`)
	winHomePathRe   = regexp.MustCompile(`(?i)[A-Z]:\\Users\\[^\\\s"'` + "`" + `)>]+\\`)
)

// ExportMarkdown generates a clean Markdown investigation report for a Case,
// including metadata, 6-step APK checklist, pinned & all key artifacts, and notes.
func ExportMarkdown(c *Case, opts ExportOptions) string {
	if c == nil {
		return ""
	}

	redact := opts.RedactSecrets
	clean := func(s string) string {
		if !redact {
			return s
		}
		return redactText(s)
	}

	var b strings.Builder

	fmt.Fprintf(&b, "# %s\n\n", clean(c.Name))
	if redact {
		b.WriteString("> **Redaction Enabled**: Secret artifacts, tokens, private keys, and local user path prefixes have been redacted.\n\n")
	}
	if desc := strings.TrimSpace(c.Description); desc != "" {
		fmt.Fprintf(&b, "%s\n\n", clean(desc))
	}

	// Section 1: Case Metadata
	b.WriteString("## Case Metadata\n\n")
	b.WriteString("| Field | Value |\n")
	b.WriteString("| --- | --- |\n")
	writeMetaRow(&b, "Case ID", c.ID)
	writeMetaRow(&b, "Status", c.Status)
	if c.PackageName != "" {
		writeMetaRow(&b, "Package Name", "`"+clean(c.PackageName)+"`")
	}
	if c.TargetAPK != "" {
		writeMetaRow(&b, "Target APK", "`"+clean(c.TargetAPK)+"`")
	}
	if c.TargetSO != "" {
		writeMetaRow(&b, "Target Native Library", "`"+clean(c.TargetSO)+"`")
	}
	if c.TargetDomain != "" {
		writeMetaRow(&b, "Target Domain", "`"+clean(c.TargetDomain)+"`")
	}
	if c.APKSHA256 != "" {
		writeMetaRow(&b, "APK SHA-256", "`"+c.APKSHA256+"`")
	}
	if c.APKSizeBytes > 0 {
		writeMetaRow(&b, "APK Size", formatByteSize(c.APKSizeBytes))
	}
	if len(c.NativeLibs) > 0 {
		writeMetaRow(&b, "Native Libraries", fmt.Sprintf("%d discovered", len(c.NativeLibs)))
	}
	writeMetaRow(&b, "Created At", c.CreatedAt)
	writeMetaRow(&b, "Updated At", c.UpdatedAt)
	b.WriteString("\n")

	// Section 2: 6-Step APK Progress Checklist
	doneCount := 0
	for _, s := range c.Steps {
		if s.Done {
			doneCount++
		}
	}
	fmt.Fprintf(&b, "## APK RE Checklist (%d/%d)\n\n", doneCount, len(c.Steps))
	for _, s := range c.Steps {
		mark := " "
		if s.Done {
			mark = "x"
		}
		line := fmt.Sprintf("- [%s] **Step %d · %s** (`%s`)", mark, s.Order, s.TitleEN, s.TargetPage)
		if s.Done && s.CompletedAt != "" {
			line += fmt.Sprintf(" — completed %s", s.CompletedAt)
		}
		b.WriteString(line + "\n")
		if s.HintEN != "" {
			fmt.Fprintf(&b, "  - %s\n", s.HintEN)
		}
	}
	b.WriteString("\n")

	// Section 3: Key Artifacts
	arts := make([]Artifact, len(c.Artifacts))
	copy(arts, c.Artifacts)
	sortArtifacts(arts)

	var pinnedArts []Artifact
	for _, a := range arts {
		if a.Pinned {
			pinnedArts = append(pinnedArts, a)
		}
	}

	b.WriteString("## Key Artifacts\n\n")
	if len(arts) == 0 {
		b.WriteString("_No artifacts recorded yet._\n\n")
	} else {
		if len(pinnedArts) > 0 {
			b.WriteString("### Pinned Findings\n\n")
			writeArtifactsTable(&b, pinnedArts, redact)
			b.WriteString("\n")
		}
		b.WriteString("### All Artifacts\n\n")
		writeArtifactsTable(&b, arts, redact)
		b.WriteString("\n")
	}

	// Section 4: Investigation Notes
	notesList := make([]NoteEntry, len(c.Notes))
	for i, n := range c.Notes {
		notesList[i] = cloneNote(n)
	}
	sortNotes(notesList)

	b.WriteString("## Investigation Notes\n\n")
	if len(notesList) == 0 {
		b.WriteString("_No investigation notes recorded yet._\n")
	} else {
		for _, n := range notesList {
			pinBadge := ""
			if n.Pinned {
				pinBadge = " [PINNED]"
			}
			fmt.Fprintf(&b, "### %s%s\n\n", clean(n.Title), pinBadge)

			var meta []string
			meta = append(meta, fmt.Sprintf("Category: `%s`", n.Category))
			if n.Module != "" {
				meta = append(meta, fmt.Sprintf("Module: `%s`", n.Module))
			}
			if len(n.Tags) > 0 {
				tags := make([]string, len(n.Tags))
				for i, t := range n.Tags {
					tags[i] = "`#" + clean(t) + "`"
				}
				meta = append(meta, "Tags: "+strings.Join(tags, " "))
			}
			if n.UpdatedAt != "" {
				meta = append(meta, fmt.Sprintf("Updated: %s", n.UpdatedAt))
			}
			b.WriteString("_" + strings.Join(meta, " · ") + "_\n\n")
			if body := strings.TrimSpace(n.Content); body != "" {
				b.WriteString(clean(body) + "\n\n")
			}
		}
	}

	return strings.TrimRight(b.String(), "\n") + "\n"
}

func writeMetaRow(b *strings.Builder, key, val string) {
	fmt.Fprintf(b, "| %s | %s |\n", escapeMarkdownCell(key), escapeMarkdownCell(val))
}

func writeArtifactsTable(b *strings.Builder, arts []Artifact, redact bool) {
	b.WriteString("| Pin | Kind | Label | Value | Module | Note |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
	for _, a := range arts {
		pin := ""
		if a.Pinned {
			pin = "PIN"
		}
		label := a.Label
		val := a.Value
		note := a.Note
		if redact {
			label = redactText(label)
			val = redactArtifactValue(a.Kind, val)
			note = redactText(note)
		}
		fmt.Fprintf(
			b,
			"| %s | `%s` | %s | `%s` | %s | %s |\n",
			pin,
			escapeMarkdownCell(a.Kind),
			escapeMarkdownCell(label),
			escapeMarkdownCell(strings.ReplaceAll(val, "`", "'")),
			escapeMarkdownCell(a.Module),
			escapeMarkdownCell(note),
		)
	}
}

func redactArtifactValue(kind, val string) string {
	if strings.EqualFold(kind, ArtifactKindSecret) {
		if pemPrivateKeyRe.MatchString(val) {
			return "[REDACTED_PRIVATE_KEY]"
		}
		runes := []rune(strings.TrimSpace(val))
		if len(runes) > 12 {
			return string(runes[:4]) + "***" + string(runes[len(runes)-4:])
		}
		return "[REDACTED]"
	}
	return redactText(val)
}

func redactText(s string) string {
	if s == "" {
		return ""
	}
	out := pemPrivateKeyRe.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	out = bearerTokenRe.ReplaceAllString(out, "${1}[REDACTED]")
	out = jwtTokenRe.ReplaceAllString(out, "[REDACTED_JWT]")
	out = apiKeyPrefixRe.ReplaceAllString(out, "[REDACTED_KEY]")
	out = unixHomePathRe.ReplaceAllString(out, "~/")
	out = winHomePathRe.ReplaceAllString(out, `~\`)
	return out
}

func escapeMarkdownCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	return s
}

func formatByteSize(n int64) string {
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case n >= gb:
		return fmt.Sprintf("%.2f GiB (%d B)", float64(n)/float64(gb), n)
	case n >= mb:
		return fmt.Sprintf("%.2f MiB (%d B)", float64(n)/float64(mb), n)
	case n >= kb:
		return fmt.Sprintf("%.2f KiB (%d B)", float64(n)/float64(kb), n)
	default:
		return fmt.Sprintf("%d B", n)
	}
}
