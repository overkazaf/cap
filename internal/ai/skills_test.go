package ai

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestBuiltinRESkills(t *testing.T) {
	builtins := BuiltinRESkills()
	if len(builtins) != 9 {
		t.Fatalf("expected 9 built-in RE skills, got %d", len(builtins))
	}

	expected := map[string]struct {
		category string
		role     string
		format   string
	}{
		"reverse-writeup":           {SkillCategoryWriteup, SkillRoleWriteup, WriteupFormatMarkdown},
		"arxiv-writeup":             {SkillCategoryWriteup, SkillRoleWriteup, WriteupFormatHTMLArxiv},
		"re-planner":                {SkillCategoryStrategy, SkillRoleAgent, ""},
		"radare2-static-elf":        {SkillCategoryStatic, SkillRoleAgent, ""},
		"frida-dynamic-tracer":      {SkillCategoryDynamic, SkillRoleAgent, ""},
		"android-api-protocol":      {SkillCategoryProtocol, SkillRoleAgent, ""},
		"android-emulation-restore": {SkillCategoryEmulation, SkillRoleAgent, ""},
		"crypto-dfa-analysis":       {SkillCategoryStatic, SkillRoleAgent, ""},
		"hardening-defense-audit":   {SkillCategoryStrategy, SkillRoleAgent, ""},
	}

	seen := make(map[string]RESkill, len(builtins))
	for _, sk := range builtins {
		if _, dup := seen[sk.ID]; dup {
			t.Fatalf("duplicate built-in skill id %q", sk.ID)
		}
		seen[sk.ID] = sk

		exp, ok := expected[sk.ID]
		if !ok {
			t.Fatalf("unexpected built-in skill id %q", sk.ID)
		}
		if sk.Category != exp.category {
			t.Errorf("skill %q category = %q, want %q", sk.ID, sk.Category, exp.category)
		}
		if sk.Role != exp.role {
			t.Errorf("skill %q role = %q, want %q", sk.ID, sk.Role, exp.role)
		}
		if sk.OutputFormat != exp.format {
			t.Errorf("skill %q output_format = %q, want %q", sk.ID, sk.OutputFormat, exp.format)
		}
		if !sk.Builtin || !sk.Enabled || sk.Customized {
			t.Errorf("skill %q flags unexpected: builtin=%v enabled=%v customized=%v", sk.ID, sk.Builtin, sk.Enabled, sk.Customized)
		}
		if strings.TrimSpace(sk.Name) == "" || strings.TrimSpace(sk.Description) == "" {
			t.Errorf("skill %q missing name or description", sk.ID)
		}
		if len(strings.TrimSpace(sk.PromptBody)) < 500 {
			t.Errorf("skill %q prompt_body is too short (%d chars); expected rich engineering instructions", sk.ID, len(sk.PromptBody))
		}
	}

	// Verify key domain requirements in reverse-writeup and arxiv-writeup prompts.
	rev := seen["reverse-writeup"]
	for _, needle := range []string{
		"SHA-256",
		"TL;DR",
		"Static Analysis",
		"Frida",
		"Evidence-Confidence",
		"Hardening",
		"```mermaid",
		"flowchart",
		"sequenceDiagram",
		"Target Information",
		"Key Functions",
		"Five-Layer",
		"P0",
		"P1",
		"P2",
	} {
		if !strings.Contains(rev.PromptBody, needle) {
			t.Errorf("reverse-writeup prompt missing expected guidance %q", needle)
		}
	}

	arxiv := seen["arxiv-writeup"]
	for _, needle := range []string{
		"<!DOCTYPE html>",
		".paper",
		"caption-side:bottom",
		".evidence",
		"b{font-weight:400",
		".callout.warn",
		"pre.term",
		".tag.g",
		".proscons",
		".refs",
		".footnotes",
		"@media print",
		"0xAF",
		"viewBox=\"0 0 760 H\"",
		"图 1",
		"图 2",
		"图 3",
		"表 1",
		"表 2",
		"表 3",
		"表 4",
		"表 5",
		"核心结论",
		"RQ1",
		"已验证",
		"条件可行",
		"未证明",
		"已确认",
		"请求成功 ≠ 隐蔽 ≠ 被授权",
		"静态封装分 ≠ 抗逆向难度 ≠ 安全下界",
		"3.5★",
		"P0",
		"Glossary",
		"References",
	} {
		if !strings.Contains(arxiv.PromptBody, needle) {
			t.Errorf("arxiv-writeup prompt missing expected specification %q", needle)
		}
	}

	// Mutating returned slice must not affect subsequent calls.
	builtins[0].Tags[0] = "mutated"
	fresh := BuiltinRESkills()
	if fresh[0].Tags[0] == "mutated" {
		t.Fatal("BuiltinRESkills did not return isolated deep copies")
	}
}

func TestSkillStoreUpsertReloadDeleteAndBuiltinReset(t *testing.T) {
	capDir := t.TempDir()
	store, err := NewSkillStore(capDir)
	if err != nil {
		t.Fatalf("NewSkillStore failed: %v", err)
	}

	// Initially exposes all 9 built-ins deterministically.
	initial := store.List()
	if len(initial) != 9 {
		t.Fatalf("expected 9 initial skills, got %d", len(initial))
	}

	// Upsert custom skill.
	custom, err := store.Upsert(RESkill{
		ID:          "custom-jni-auditor",
		Name:        "Custom JNI Auditor",
		Category:    SkillCategoryStatic,
		Role:        SkillRoleBoth,
		Description: "Checks RegisterNatives tables and JNI boundary sanitization.",
		Tags:        []string{"JNI", " jni ", "Custom"},
		PromptBody:  "Inspect JNI_OnLoad and RegisterNatives bindings for unchecked buffer lengths.",
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("Upsert custom failed: %v", err)
	}
	if custom.Builtin || custom.Customized {
		t.Errorf("custom skill flags wrong: builtin=%v customized=%v", custom.Builtin, custom.Customized)
	}
	if custom.OutputFormat != WriteupFormatMarkdown {
		t.Errorf("role=both custom skill should default output_format to markdown, got %q", custom.OutputFormat)
	}
	if len(custom.Tags) != 2 || custom.Tags[0] != "jni" || custom.Tags[1] != "custom" {
		t.Errorf("unexpected cleaned tags: %#v", custom.Tags)
	}
	if custom.UpdatedAt == "" {
		t.Error("expected UpdatedAt to be populated")
	}

	// Check 0700 directory and 0600 file permissions on Unix.
	skillFile := filepath.Join(capDir, "ai-skills", "custom-jni-auditor.json")
	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(filepath.Join(capDir, "ai-skills"))
		if err != nil {
			t.Fatalf("stat ai-skills dir: %v", err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Errorf("ai-skills dir mode = %04o, want 0700", perm)
		}
		fileInfo, err := os.Stat(skillFile)
		if err != nil {
			t.Fatalf("stat custom skill file: %v", err)
		}
		if perm := fileInfo.Mode().Perm(); perm != 0o600 {
			t.Errorf("custom skill file mode = %04o, want 0600", perm)
		}
	}

	// Customize a built-in skill (disable and edit prompt).
	origPlanner, ok := store.Get("re-planner")
	if !ok {
		t.Fatal("expected re-planner built-in to exist")
	}
	editedPlanner := origPlanner
	editedPlanner.PromptBody = "Custom planner workflow override for internal assessment."
	editedPlanner.Enabled = false
	savedPlanner, err := store.Upsert(editedPlanner)
	if err != nil {
		t.Fatalf("Upsert built-in override failed: %v", err)
	}
	if !savedPlanner.Builtin || !savedPlanner.Customized || savedPlanner.Enabled {
		t.Errorf("unexpected customized built-in flags: %+v", savedPlanner)
	}

	// Reload store from disk and verify persistence.
	reloaded, err := NewSkillStore(capDir)
	if err != nil {
		t.Fatalf("reload NewSkillStore failed: %v", err)
	}
	if got := len(reloaded.List()); got != 10 {
		t.Fatalf("expected 10 skills after reload, got %d", got)
	}
	gotCustom, ok := reloaded.Get("custom-jni-auditor")
	if !ok || gotCustom.PromptBody != custom.PromptBody {
		t.Fatalf("reloaded custom skill mismatch: ok=%v skill=%+v", ok, gotCustom)
	}
	gotPlanner, ok := reloaded.Get("re-planner")
	if !ok || !gotPlanner.Customized || gotPlanner.Enabled || gotPlanner.PromptBody != editedPlanner.PromptBody {
		t.Fatalf("reloaded built-in override mismatch: %+v", gotPlanner)
	}

	// Delete built-in override restores original built-in default cleanly.
	if err := reloaded.Delete("re-planner"); err != nil {
		t.Fatalf("Delete built-in override failed: %v", err)
	}
	restored, ok := reloaded.Get("re-planner")
	if !ok {
		t.Fatal("re-planner missing after reset")
	}
	if !restored.Builtin || restored.Customized || !restored.Enabled {
		t.Errorf("re-planner not restored to default: builtin=%v customized=%v enabled=%v", restored.Builtin, restored.Customized, restored.Enabled)
	}
	if restored.PromptBody != origPlanner.PromptBody {
		t.Error("re-planner prompt body did not reset to built-in default")
	}
	if _, err := os.Stat(filepath.Join(capDir, "ai-skills", "re-planner.json")); !os.IsNotExist(err) {
		t.Errorf("expected re-planner.json override file to be removed, stat err=%v", err)
	}

	// Delete custom skill removes it completely.
	if err := reloaded.Delete("custom-jni-auditor"); err != nil {
		t.Fatalf("Delete custom skill failed: %v", err)
	}
	if _, ok := reloaded.Get("custom-jni-auditor"); ok {
		t.Fatal("custom skill still present after Delete")
	}
	if err := reloaded.Delete("custom-jni-auditor"); err == nil {
		t.Fatal("expected deleting non-existent custom skill to return error")
	}
}

func TestSkillStoreSecurityValidationAndLimits(t *testing.T) {
	store, err := NewSkillStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewSkillStore failed: %v", err)
	}

	badIDs := []string{
		"../evil",
		`..\evil`,
		"/etc/passwd",
		"foo/bar",
		"..",
		".",
		"-leading-dash",
		"has space",
		"dot.in.id",
		"null\x00byte",
		strings.Repeat("a", maxSkillIDLength+1),
	}
	for _, bad := range badIDs {
		if _, err := store.Upsert(RESkill{
			ID:         bad,
			Name:       "Bad",
			PromptBody: "valid body",
			Enabled:    true,
		}); err == nil {
			t.Errorf("expected Upsert to reject unsafe/invalid id %q", bad)
		}
		if err := store.Delete(bad); err == nil {
			t.Errorf("expected Delete to reject unsafe/invalid id %q", bad)
		}
	}

	// Empty prompt body rejected.
	if _, err := store.Upsert(RESkill{
		ID:         "empty-body",
		Name:       "Empty Body",
		PromptBody: "   \n\t ",
		Enabled:    true,
	}); err == nil {
		t.Error("expected empty prompt_body to be rejected")
	}

	// Oversized prompt body (> 256 KiB) rejected.
	if _, err := store.Upsert(RESkill{
		ID:         "too-large",
		Name:       "Too Large",
		PromptBody: strings.Repeat("x", maxSkillPromptBytes+1),
		Enabled:    true,
	}); err == nil {
		t.Error("expected >256 KiB prompt_body to be rejected")
	}

	// Empty ID derives clean slug from Name.
	derived, err := store.Upsert(RESkill{
		Name:       "My Custom DEX Unpacker!",
		PromptBody: "Dump dex bytes after DefineClass.",
		Enabled:    true,
	})
	if err != nil {
		t.Fatalf("expected derived ID from Name to succeed, got: %v", err)
	}
	if derived.ID != "my-custom-dex-unpacker" {
		t.Errorf("derived ID = %q, want %q", derived.ID, "my-custom-dex-unpacker")
	}
}

func TestParseSkillMarkdown(t *testing.T) {
	t.Run("YAMLFrontmatterSingleLine", func(t *testing.T) {
		raw := "---\nname: \"re-writeup\"\ndescription: 'Structured mobile RE report: evidence first'\nversion: 1.0\n---\n\n# Reverse Writeup\n\nFollow the target table.\n"
		name, desc, body := ParseSkillMarkdown(raw, "fallback")
		if name != "re-writeup" {
			t.Errorf("name = %q, want %q", name, "re-writeup")
		}
		if desc != "Structured mobile RE report: evidence first" {
			t.Errorf("description = %q", desc)
		}
		if !strings.HasPrefix(body, "# Reverse Writeup") {
			t.Errorf("unexpected body: %q", body)
		}
	})

	t.Run("YAMLFrontmatterMultilineFoldedAndLiteral", func(t *testing.T) {
		raw := "\uFEFF---\r\nname: arXiv Paper Writer\r\ndescription: >-\r\n  Generates a self-contained academic\r\n  arXiv-style HTML report.\r\n\r\n  Includes RQ1-RQ3 and hardening.\r\n---\r\nBody line 1\r\nBody line 2\r\n"
		name, desc, body := ParseSkillMarkdown(raw, "arxiv-writeup")
		if name != "arXiv Paper Writer" {
			t.Errorf("name = %q", name)
		}
		wantDesc := "Generates a self-contained academic arXiv-style HTML report.\n\nIncludes RQ1-RQ3 and hardening."
		if desc != wantDesc {
			t.Errorf("description = %q, want %q", desc, wantDesc)
		}
		if body != "Body line 1\nBody line 2" {
			t.Errorf("body = %q", body)
		}

		// Literal block scalar and plain indented continuation.
		rawLiteral := "---\nname: Literal Skill\ndescription: |\n  Line A\n  Line B\n---\nPrompt content"
		_, litDesc, litBody := ParseSkillMarkdown(rawLiteral, "lit")
		if litDesc != "Line A\nLine B" || litBody != "Prompt content" {
			t.Errorf("literal parse mismatch: desc=%q body=%q", litDesc, litBody)
		}

		rawPlainCont := "---\nname: Plain Cont\ndescription: First clause\n  second clause\n---\nPrompt body"
		_, contDesc, _ := ParseSkillMarkdown(rawPlainCont, "cont")
		if contDesc != "First clause second clause" {
			t.Errorf("plain continuation mismatch: %q", contDesc)
		}
	})

	t.Run("PlainMarkdownWithoutFrontmatter", func(t *testing.T) {
		raw := "# Custom Frida Unpinning\n\nHook TrustManagerImpl and OkHttp CertificatePinner early.\n\n- Step 1\n- Step 2\n"
		name, desc, body := ParseSkillMarkdown(raw, "frida-unpin")
		if name != "Custom Frida Unpinning" {
			t.Errorf("name = %q, want heading", name)
		}
		if desc != "Hook TrustManagerImpl and OkHttp CertificatePinner early." {
			t.Errorf("description = %q", desc)
		}
		if body != strings.TrimSpace(raw) {
			t.Errorf("body mismatch")
		}
	})

	t.Run("PlainTextFallbackID", func(t *testing.T) {
		raw := "Always check PT_DYNAMIC before section headers."
		name, desc, body := ParseSkillMarkdown(raw, "elf_triage-pro")
		if name != "Elf Triage Pro" {
			t.Errorf("fallback name = %q, want %q", name, "Elf Triage Pro")
		}
		if desc != raw || body != raw {
			t.Errorf("unexpected desc=%q body=%q", desc, body)
		}
	})
}

func TestImportFromMarkdownFileAndDiscoverLocalSkills(t *testing.T) {
	capDir := t.TempDir()
	fakeHome := t.TempDir()

	// Create synthetic local skill dirs across ~/.claude/skills, ~/.gemini/skills, ~/.codex/skills, ~/.agents/skills.
	reWriteupPath := filepath.Join(fakeHome, ".claude", "skills", "re-writeup", "SKILL.md")
	arxivPath := filepath.Join(fakeHome, ".gemini", "skills", "arxiv-writeup", "SKILL.md")
	fridaPath := filepath.Join(fakeHome, ".codex", "skills", "stealth-frida-hooks", "SKILL.md")
	protoPath := filepath.Join(fakeHome, ".agents", "skills", "grpc-proto-mapper", "SKILL.md")

	writeSkill := func(p, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	writeSkill(reWriteupPath, `---
name: RE Writeup Pro
description: Structured reverse-engineering writeup with evidence confidence table.
---
# RE Writeup Pro

Produce a clean Markdown technical writeup with target info, static analysis, and redacted secrets.
`)
	writeSkill(arxivPath, `---
name: arXiv Paper Writeup
description: >
  Self-contained academic arXiv HTML paper template
  with print-to-PDF serif styling.
---
# arXiv Paper Writeup

Render a standalone HTML paper with RQ1-RQ3 and two-scale protection comparison.
`)
	writeSkill(fridaPath, `---
name: Stealth Frida Hooks
description: Spawn-first Frida dynamic hooking helper.
---
Always hook android_dlopen_ext before libtarget.so initializes.
`)
	writeSkill(protoPath, `# gRPC Protobuf Surface Mapper

Capture HTTP/2 frames and reconstruct protobuf schemas.
`)

	store, err := NewSkillStore(capDir)
	if err != nil {
		t.Fatalf("NewSkillStore failed: %v", err)
	}

	// Discover before importing: all 4 candidates found, none marked AlreadyImported yet.
	cands := store.DiscoverLocalSkills(fakeHome)
	if len(cands) != 4 {
		t.Fatalf("expected 4 discovered local skills, got %d: %+v", len(cands), cands)
	}
	candByID := make(map[string]LocalSkillCandidate, len(cands))
	for _, c := range cands {
		candByID[c.ID] = c
		if c.AlreadyImported {
			t.Errorf("candidate %q should not be AlreadyImported before import", c.ID)
		}
	}
	if candByID["re-writeup"].SourceDir != "~/.claude/skills" {
		t.Errorf("re-writeup SourceDir = %q", candByID["re-writeup"].SourceDir)
	}
	if candByID["arxiv-writeup"].SourceDir != "~/.gemini/skills" {
		t.Errorf("arxiv-writeup SourceDir = %q", candByID["arxiv-writeup"].SourceDir)
	}
	if candByID["stealth-frida-hooks"].SourceDir != "~/.codex/skills" {
		t.Errorf("stealth-frida-hooks SourceDir = %q", candByID["stealth-frida-hooks"].SourceDir)
	}
	if candByID["grpc-proto-mapper"].SourceDir != "~/.agents/skills" {
		t.Errorf("grpc-proto-mapper SourceDir = %q", candByID["grpc-proto-mapper"].SourceDir)
	}

	// Import re-writeup/SKILL.md -> infers writeup category, writeup role, markdown format.
	impRe, err := store.ImportFromMarkdownFile(reWriteupPath, "", "")
	if err != nil {
		t.Fatalf("ImportFromMarkdownFile re-writeup failed: %v", err)
	}
	if impRe.ID != "re-writeup" || impRe.Category != SkillCategoryWriteup || impRe.Role != SkillRoleWriteup || impRe.OutputFormat != WriteupFormatMarkdown {
		t.Errorf("unexpected re-writeup import metadata: %+v", impRe)
	}
	if impRe.SourcePath != reWriteupPath {
		t.Errorf("SourcePath = %q, want %q", impRe.SourcePath, reWriteupPath)
	}

	// Import arxiv-writeup/SKILL.md -> infers html_arxiv format and overrides built-in cleanly.
	impArxiv, err := store.ImportFromMarkdownFile(arxivPath, "", "")
	if err != nil {
		t.Fatalf("ImportFromMarkdownFile arxiv-writeup failed: %v", err)
	}
	if impArxiv.ID != "arxiv-writeup" || impArxiv.Category != SkillCategoryWriteup || impArxiv.Role != SkillRoleWriteup || impArxiv.OutputFormat != WriteupFormatHTMLArxiv {
		t.Errorf("unexpected arxiv-writeup import metadata: %+v", impArxiv)
	}
	if !impArxiv.Builtin || !impArxiv.Customized {
		t.Errorf("importing over built-in arxiv-writeup should mark builtin=true customized=true: %+v", impArxiv)
	}

	// Import dynamic agent skill -> infers dynamic category and agent role.
	impFrida, err := store.ImportFromMarkdownFile(fridaPath, "", "")
	if err != nil {
		t.Fatalf("ImportFromMarkdownFile frida failed: %v", err)
	}
	if impFrida.Category != SkillCategoryDynamic || impFrida.Role != SkillRoleAgent {
		t.Errorf("unexpected frida import inference: cat=%q role=%q", impFrida.Category, impFrida.Role)
	}

	// Discover again: imported skills are now flagged AlreadyImported, unimported remains false.
	candsAfter := store.DiscoverLocalSkills(fakeHome)
	afterByID := make(map[string]LocalSkillCandidate, len(candsAfter))
	for _, c := range candsAfter {
		afterByID[c.ID] = c
	}
	if !afterByID["re-writeup"].AlreadyImported {
		t.Error("re-writeup should be AlreadyImported after import")
	}
	if !afterByID["arxiv-writeup"].AlreadyImported {
		t.Error("arxiv-writeup should be AlreadyImported after import")
	}
	if !afterByID["stealth-frida-hooks"].AlreadyImported {
		t.Error("stealth-frida-hooks should be AlreadyImported after import")
	}
	if afterByID["grpc-proto-mapper"].AlreadyImported {
		t.Error("grpc-proto-mapper should remain AlreadyImported=false")
	}

	// Reject non-.md files, missing files, and oversized (>512 KiB) files.
	txtPath := filepath.Join(fakeHome, "not-markdown.txt")
	_ = os.WriteFile(txtPath, []byte("hello"), 0o600)
	if _, err := store.ImportFromMarkdownFile(txtPath, "", ""); err == nil {
		t.Error("expected non-.md import to fail")
	}
	if _, err := store.ImportFromMarkdownFile(filepath.Join(fakeHome, "missing.md"), "", ""); err == nil {
		t.Error("expected missing .md import to fail")
	}
	bigPath := filepath.Join(fakeHome, "huge.md")
	_ = os.WriteFile(bigPath, []byte(strings.Repeat("a", maxSkillImportFileBytes+10)), 0o600)
	if _, err := store.ImportFromMarkdownFile(bigPath, "", ""); err == nil {
		t.Error("expected >512 KiB .md import to fail")
	}
}

func TestResolveEnabledAndFormatSkillsForAgentPrompt(t *testing.T) {
	store, err := NewSkillStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewSkillStore failed: %v", err)
	}

	// Resolve by ID and case-insensitive Name, deduplicated, preserving order.
	resolved := store.ResolveEnabled([]string{
		"frida-dynamic-tracer",
		"hypothesis-driven mobile re planner",
		"FRIDA-DYNAMIC-TRACER",
		"reverse-writeup", // wrong role for agent
		"does-not-exist",
	}, SkillRoleAgent)
	if len(resolved) != 2 {
		t.Fatalf("expected 2 resolved agent skills, got %d: %+v", len(resolved), resolved)
	}
	if resolved[0].ID != "frida-dynamic-tracer" || resolved[1].ID != "re-planner" {
		t.Errorf("unexpected resolution order: %q, %q", resolved[0].ID, resolved[1].ID)
	}

	// Empty ids + role=agent returns all enabled agent skills (7 built-ins).
	allAgent := store.ResolveEnabled(nil, SkillRoleAgent)
	if len(allAgent) != 7 {
		t.Fatalf("expected 7 enabled built-in agent skills, got %d", len(allAgent))
	}

	// Empty ids + role=writeup returns all enabled writeup skills (2 built-ins).
	allWriteup := store.ResolveEnabled(nil, SkillRoleWriteup)
	if len(allWriteup) != 2 {
		t.Fatalf("expected 2 enabled built-in writeup skills, got %d", len(allWriteup))
	}

	// FormatSkillsForAgentPrompt produces structured, token-bounded prompt block.
	prompt := FormatSkillsForAgentPrompt(resolved)
	if !strings.Contains(prompt, "## Active Reverse-Engineering Skills") {
		t.Error("missing prompt section header")
	}
	if !strings.Contains(prompt, "frida-dynamic-tracer") || !strings.Contains(prompt, "re-planner") {
		t.Error("formatted prompt missing resolved skills")
	}

	// Oversized prompt bodies are safely truncated within budget.
	hugeSkills := []RESkill{
		{ID: "s1", Name: "Huge 1", Category: SkillCategoryStatic, Role: SkillRoleAgent, Enabled: true, PromptBody: strings.Repeat("指令", 20000)},
		{ID: "s2", Name: "Huge 2", Category: SkillCategoryDynamic, Role: SkillRoleAgent, Enabled: true, PromptBody: strings.Repeat("测试", 20000)},
	}
	bounded := FormatSkillsForAgentPrompt(hugeSkills)
	if !strings.Contains(bounded, "[truncated to fit prompt budget]") {
		t.Error("expected oversized skill prompt to include truncation marker")
	}
	if len([]rune(bounded)) > maxAgentPromptTotalRunes+512 {
		t.Errorf("formatted prompt exceeded budget: %d runes", len([]rune(bounded)))
	}

	// Disabled / empty list returns empty string.
	if got := FormatSkillsForAgentPrompt([]RESkill{{ID: "off", Enabled: false, PromptBody: "x"}}); got != "" {
		t.Errorf("expected empty prompt for disabled skills, got %q", got)
	}
}

func TestSkillStoreConcurrentAccess(t *testing.T) {
	store, err := NewSkillStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewSkillStore failed: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := fmt.Sprintf("worker-skill-%d", idx)
			if _, err := store.Upsert(RESkill{
				ID:          id,
				Name:        fmt.Sprintf("Worker Skill %d", idx),
				Category:    SkillCategoryProtocol,
				Role:        SkillRoleAgent,
				Description: "Concurrent upsert test.",
				PromptBody:  "Check HTTP headers deterministically.",
				Enabled:     true,
			}); err != nil {
				t.Errorf("concurrent Upsert(%s) failed: %v", id, err)
				return
			}
			_ = store.List()
			_, _ = store.Get(id)
			_ = store.ResolveEnabled([]string{id}, SkillRoleAgent)
			if err := store.Delete(id); err != nil {
				t.Errorf("concurrent Delete(%s) failed: %v", id, err)
			}
		}(i)
	}
	wg.Wait()
}
