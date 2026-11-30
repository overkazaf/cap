package wailsgui

import (
	"fmt"
	"strings"

	"github.com/overkazaf/cap/internal/ai"
	"github.com/overkazaf/cap/internal/notes"
)

// ==================== Configurable RE Skills & Multi-Model RE Harness RPCs ====================

const (
	maxHarnessContextArtifacts = 40
	maxHarnessContextNotes     = 12
	maxHarnessNoteSnippetRunes = 900
	maxHarnessAgentSteps       = 14
	maxHarnessStepOutRunes     = 450
)

func (a *App) emitHarnessEvent(ev ai.HarnessEvent) {
	a.mu.Lock()
	events := a.events
	a.mu.Unlock()
	if events != nil {
		events.Emit(EventAIHarness, ev)
	}
}

// ListRESkills returns all built-in (with overrides) and custom RE skills.
func (a *App) ListRESkills() []ai.RESkill {
	mgr, err := a.ensureAIManager()
	if err != nil || mgr == nil {
		return []ai.RESkill{}
	}
	list := mgr.ListSkills()
	if list == nil {
		return []ai.RESkill{}
	}
	return list
}

// UpsertRESkill validates and saves a custom RE skill or built-in skill override.
func (a *App) UpsertRESkill(s ai.RESkill) (ai.RESkill, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return ai.RESkill{}, err
	}
	return mgr.UpsertSkill(s)
}

// DeleteRESkill deletes a custom RE skill or resets a customized built-in skill.
func (a *App) DeleteRESkill(id string) error {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return err
	}
	return mgr.DeleteSkill(id)
}

// DiscoverLocalRESkills scans local agent skill directories (e.g. ~/.claude/skills)
// for SKILL.md candidates in read-only mode.
func (a *App) DiscoverLocalRESkills() []ai.LocalSkillCandidate {
	mgr, err := a.ensureAIManager()
	if err != nil || mgr == nil {
		return []ai.LocalSkillCandidate{}
	}
	list := mgr.DiscoverLocalSkills()
	if list == nil {
		return []ai.LocalSkillCandidate{}
	}
	return list
}

// ImportLocalRESkill imports a local SKILL.md file into CAP's persistent skill store.
func (a *App) ImportLocalRESkill(path, category, role string) (ai.RESkill, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return ai.RESkill{}, err
	}
	return mgr.ImportLocalSkill(path, category, role)
}

// GetREHarnessRun loads the persisted or live active multi-model harness run for caseID.
func (a *App) GetREHarnessRun(caseID string) (*ai.HarnessRun, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	return mgr.GetHarnessRun(a.resolveAgentCaseID(caseID))
}

// ListREHarnessRuns returns all persisted and active harness runs sorted by UpdatedAt desc.
func (a *App) ListREHarnessRuns() ([]*ai.HarnessRun, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	list, err := mgr.ListHarnessRuns()
	if err != nil {
		return nil, err
	}
	if list == nil {
		return []*ai.HarnessRun{}, nil
	}
	return list, nil
}

// StartREHarness hydrates active case context and executes a multi-model RE harness
// campaign, streaming live EventAIHarness ("ai:harness") events to the frontend.
func (a *App) StartREHarness(req ai.HarnessRunRequest) (*ai.HarnessRun, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	req = a.hydrateHarnessRequest(req)
	toolCtx := newAgentToolContext(ai.AgentRunRequest{
		CaseID:       req.CaseID,
		CaseName:     req.CaseName,
		TargetAPK:    req.TargetAPK,
		PackageName:  req.PackageName,
		TargetSO:     req.TargetSO,
		DeviceSerial: req.DeviceSerial,
	})
	specs := agentToolSpecs()
	handler := a.makeAgentToolHandler(toolCtx)
	return mgr.RunHarness(a.appBaseContext(), req, specs, handler, a.emitHarnessEvent)
}

// CancelREHarness cancels an active multi-model harness run for caseID.
func (a *App) CancelREHarness(caseID string) bool {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return false
	}
	return mgr.CancelHarness(a.resolveAgentCaseID(caseID))
}

// ClearREHarnessRun cancels any active run and deletes the persisted harness cache for caseID.
func (a *App) ClearREHarnessRun(caseID string) error {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return err
	}
	return mgr.ClearHarnessRun(a.resolveAgentCaseID(caseID))
}

// GenerateREWriteup hydrates case metadata, notebook artifacts/notes, and any cached
// single-model AI Agent session into a skill-driven Markdown or arXiv HTML writeup.
func (a *App) GenerateREWriteup(req ai.WriteupGenerateRequest) (*ai.GeneratedWriteup, error) {
	mgr, err := a.ensureAIManager()
	if err != nil {
		return nil, err
	}
	req = a.hydrateWriteupRequest(mgr, req)
	return mgr.GenerateWriteupStream(a.appBaseContext(), req, a.emitHarnessEvent)
}

func (a *App) lookupCaseForHarness(caseID string) *notes.Case {
	notesMgr, err := a.ensureNotesManager()
	if err != nil || notesMgr == nil {
		return nil
	}
	if caseID != "" && caseID != defaultScratchpadCaseID {
		if loaded, getErr := notesMgr.GetCase(caseID); getErr == nil && loaded != nil {
			return loaded
		}
	}
	if caseID == defaultScratchpadCaseID || caseID == "" {
		if active := notesMgr.GetActiveCase(); active != nil {
			return active
		}
	}
	return nil
}

func (a *App) hydrateHarnessRequest(req ai.HarnessRunRequest) ai.HarnessRunRequest {
	req.CaseID = a.resolveAgentCaseID(req.CaseID)
	if strings.TrimSpace(req.Locale) == "" {
		req.Locale = a.GetSetting("locale")
	}
	c := a.lookupCaseForHarness(req.CaseID)
	if c != nil {
		if strings.TrimSpace(req.CaseName) == "" {
			req.CaseName = c.Name
		}
		if strings.TrimSpace(req.TargetAPK) == "" {
			req.TargetAPK = c.TargetAPK
		}
		if strings.TrimSpace(req.PackageName) == "" {
			req.PackageName = c.PackageName
		}
		if strings.TrimSpace(req.TargetSO) == "" {
			req.TargetSO = c.TargetSO
		}
	}
	if strings.TrimSpace(req.CaseContextSummary) == "" {
		req.CaseContextSummary = buildHarnessCaseContextSummary(c, nil)
	}
	return req
}

func (a *App) hydrateWriteupRequest(mgr *ai.Manager, req ai.WriteupGenerateRequest) ai.WriteupGenerateRequest {
	req.CaseID = a.resolveAgentCaseID(req.CaseID)
	if strings.TrimSpace(req.Locale) == "" {
		req.Locale = a.GetSetting("locale")
	}
	c := a.lookupCaseForHarness(req.CaseID)
	if c != nil && strings.TrimSpace(req.CaseName) == "" {
		req.CaseName = c.Name
	}

	var agentSess *ai.AgentSession
	if mgr != nil {
		if sess, err := mgr.GetAgentSession(req.CaseID); err == nil && sess != nil {
			if len(sess.Steps) > 0 || strings.TrimSpace(sess.FinalSummary) != "" || strings.TrimSpace(sess.Goal) != "" {
				agentSess = sess
				if strings.TrimSpace(req.CaseName) == "" && strings.TrimSpace(sess.CaseName) != "" {
					req.CaseName = sess.CaseName
				}
			}
		}
	}

	hydrated := buildHarnessCaseContextSummary(c, agentSess)
	if strings.TrimSpace(req.CaseContextSummary) == "" {
		req.CaseContextSummary = hydrated
	} else if hydrated != "" {
		req.CaseContextSummary = strings.TrimSpace(req.CaseContextSummary) + "\n\n" + hydrated
	}
	return req
}

func buildHarnessCaseContextSummary(c *notes.Case, agentSess *ai.AgentSession) string {
	var b strings.Builder

	if c != nil {
		b.WriteString("## Active RE Case Metadata\n")
		if strings.TrimSpace(c.Name) != "" {
			fmt.Fprintf(&b, "- Case Name: %s\n", strings.TrimSpace(c.Name))
		}
		if strings.TrimSpace(c.PackageName) != "" {
			fmt.Fprintf(&b, "- Package Name: %s\n", strings.TrimSpace(c.PackageName))
		}
		if strings.TrimSpace(c.TargetAPK) != "" {
			fmt.Fprintf(&b, "- Target APK: %s\n", strings.TrimSpace(c.TargetAPK))
		}
		if strings.TrimSpace(c.TargetSO) != "" {
			fmt.Fprintf(&b, "- Target SO: %s\n", strings.TrimSpace(c.TargetSO))
		}
		if strings.TrimSpace(c.TargetDomain) != "" {
			fmt.Fprintf(&b, "- Target Domain: %s\n", strings.TrimSpace(c.TargetDomain))
		}
		if strings.TrimSpace(c.APKSHA256) != "" {
			fmt.Fprintf(&b, "- APK SHA-256: %s\n", strings.TrimSpace(c.APKSHA256))
		}
		if len(c.NativeLibs) > 0 {
			libs := c.NativeLibs
			if len(libs) > 16 {
				libs = libs[:16]
			}
			fmt.Fprintf(&b, "- Native Libraries: %s\n", strings.Join(libs, ", "))
		}
		if strings.TrimSpace(c.Description) != "" {
			fmt.Fprintf(&b, "- Description: %s\n", truncateRunes(strings.TrimSpace(c.Description), 400))
		}

		if len(c.Artifacts) > 0 {
			b.WriteString("\n### Case Key Artifacts\n")
			ordered := make([]notes.Artifact, 0, len(c.Artifacts))
			for _, art := range c.Artifacts {
				if art.Pinned {
					ordered = append(ordered, art)
				}
			}
			for _, art := range c.Artifacts {
				if !art.Pinned {
					ordered = append(ordered, art)
				}
			}
			if len(ordered) > maxHarnessContextArtifacts {
				ordered = ordered[:maxHarnessContextArtifacts]
			}
			for _, art := range ordered {
				pinTag := ""
				if art.Pinned {
					pinTag = "[pinned] "
				}
				modTag := ""
				if strings.TrimSpace(art.Module) != "" {
					modTag = fmt.Sprintf(" (module=%s)", strings.TrimSpace(art.Module))
				}
				fmt.Fprintf(&b, "- %s[%s] %s: `%s`%s", pinTag, strings.TrimSpace(art.Kind), strings.TrimSpace(art.Label), truncateRunes(strings.TrimSpace(art.Value), 220), modTag)
				if strings.TrimSpace(art.Note) != "" {
					fmt.Fprintf(&b, " — %s", truncateRunes(strings.TrimSpace(art.Note), 180))
				}
				b.WriteByte('\n')
			}
		}

		if len(c.Notes) > 0 {
			b.WriteString("\n### Recent Investigation Notes\n")
			ordered := make([]notes.NoteEntry, 0, len(c.Notes))
			for _, n := range c.Notes {
				if n.Pinned {
					ordered = append(ordered, n)
				}
			}
			for _, n := range c.Notes {
				if !n.Pinned {
					ordered = append(ordered, n)
				}
			}
			if len(ordered) > maxHarnessContextNotes {
				ordered = ordered[:maxHarnessContextNotes]
			}
			for _, n := range ordered {
				fmt.Fprintf(&b, "- **%s** [%s", strings.TrimSpace(n.Title), strings.TrimSpace(n.Category))
				if strings.TrimSpace(n.Module) != "" {
					fmt.Fprintf(&b, " / %s", strings.TrimSpace(n.Module))
				}
				b.WriteString("]: ")
				b.WriteString(truncateRunes(strings.TrimSpace(n.Content), maxHarnessNoteSnippetRunes))
				b.WriteByte('\n')
			}
		}
	}

	if agentSess != nil {
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString("## Single-Model AI Agent Session Evidence\n")
		if strings.TrimSpace(agentSess.Model) != "" {
			fmt.Fprintf(&b, "- Agent Model: %s\n", strings.TrimSpace(agentSess.Model))
		}
		if strings.TrimSpace(agentSess.Goal) != "" {
			fmt.Fprintf(&b, "- Agent Goal: %s\n", truncateRunes(strings.TrimSpace(agentSess.Goal), 400))
		}
		if strings.TrimSpace(agentSess.TargetAPK) != "" {
			fmt.Fprintf(&b, "- Target APK: %s\n", strings.TrimSpace(agentSess.TargetAPK))
		}
		if strings.TrimSpace(agentSess.PackageName) != "" {
			fmt.Fprintf(&b, "- Package Name: %s\n", strings.TrimSpace(agentSess.PackageName))
		}
		if strings.TrimSpace(agentSess.TargetSO) != "" {
			fmt.Fprintf(&b, "- Target SO: %s\n", strings.TrimSpace(agentSess.TargetSO))
		}
		if strings.TrimSpace(agentSess.FinalSummary) != "" {
			fmt.Fprintf(&b, "\n### Agent Final Summary\n%s\n", truncateRunes(strings.TrimSpace(agentSess.FinalSummary), 4000))
		}
		if len(agentSess.Steps) > 0 {
			b.WriteString("\n### Agent Tool Steps\n")
			steps := agentSess.Steps
			if len(steps) > maxHarnessAgentSteps {
				steps = steps[len(steps)-maxHarnessAgentSteps:]
			}
			for _, st := range steps {
				fmt.Fprintf(&b, "- Step #%d [%s", st.Index, strings.TrimSpace(st.Status))
				if strings.TrimSpace(st.Tool) != "" {
					fmt.Fprintf(&b, " · tool=%s", strings.TrimSpace(st.Tool))
				}
				b.WriteString("]")
				if strings.TrimSpace(st.Plan) != "" {
					fmt.Fprintf(&b, " %s", truncateRunes(strings.TrimSpace(st.Plan), 180))
				}
				if strings.TrimSpace(st.Output) != "" {
					fmt.Fprintf(&b, " | out: %s", truncateRunes(strings.TrimSpace(st.Output), maxHarnessStepOutRunes))
				}
				if strings.TrimSpace(st.Error) != "" {
					fmt.Fprintf(&b, " | err: %s", truncateRunes(strings.TrimSpace(st.Error), 200))
				}
				b.WriteByte('\n')
			}
		}
	}

	return strings.TrimSpace(b.String())
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || s == "" {
		return ""
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}
