# Antigravity (`agy`) GitHub Issue Automation

This repository includes two GitHub Actions workflows powered by the **Google Antigravity CLI (`agy`)** in headless mode:

1. **Read-Only Auto-Triage** ([`.github/workflows/agy-issue-triage.yml`](../.github/workflows/agy-issue-triage.yml))
   - Triggers on `issues: [opened]` (and manual `workflow_dispatch`).
   - Runs `agy` strictly in `--mode plan` (`contents: read`, no file edits, no shell execution).
   - Posts a root-cause triage note and reminds the maintainer how to trigger auto-fix.
   - Silently skips if no AI credential secret is configured yet.

2. **Maintainer-Gated Auto-Fix -> PR** ([`.github/workflows/agy-issue-autofix.yml`](../.github/workflows/agy-issue-autofix.yml))
   - Triggers **only** when a repository maintainer (`OWNER` / `MEMBER` / `COLLABORATOR` with `write`/`maintain`/`admin` permission):
     - Comments `/ai-fix` (or `/agy-fix`, with optional extra guidance on the same/following lines) on an Issue, **or**
     - Adds the `ai-fix` label to an Issue, **or**
     - Runs the workflow manually via **Actions -> AGY Issue Auto-Fix -> Run workflow**.
   - Checks out the default branch (`master`), creates branch `agy/issue-<N>`, runs `agy -p` to implement the fix and tests, and runs an **independent verification gate**:
     - `make vet test`
     - `CAP_SKIP_NETWORK=1 go test -count=1 ./internal/desktop ./internal/workflow ./internal/pkgvault`
     - `make asset-check`
     - `node --test frontend/src/lib/*.test.mjs`
   - If verification fails, runs one automatic `agy --conversation` repair turn and re-verifies.
   - Opens a Pull Request linking `Fixes #<N>` (as a **Draft PR** if verification still needs attention). **Never auto-merges** — awaits maintainer review.

## One-Time GitHub Repository Setup

### 1. Configure Credentials (choose one)

Go to **Repository Settings -> Secrets and variables -> Actions -> Secrets**:

- **Option 1 (Simplest — Gemini API Key)**:
  - Add secret `GEMINI_API_KEY` (created in [Google AI Studio](https://aistudio.google.com/app/api-keys)).
  - Optional: add `GOOGLE_GEMINI_BASE_URL` (secret or variable) if using a custom Gemini-compatible endpoint.
- **Option 2 (Google Cloud ADC / Enterprise)**:
  - Add secret `GCP_SA_KEY` (service account JSON key).
  - Add repository variables `GOOGLE_CLOUD_QUOTA_PROJECT` and `GOOGLE_CLOUD_LOCATION` (e.g., `us-central1`).

### 2. Optional Model Tuning (Repository Variables)

Under **Settings -> Secrets and variables -> Actions -> Variables**:

- `AGY_MODEL`: Pin a specific model slug from `agy models` (leave unset to use the provider default).
- `AGY_EFFORT`: Reasoning effort (`low`, `medium`, `high`, `xhigh`; defaults to `medium` for triage and `high` for auto-fix).

### 3. Allow GitHub Actions to Open Pull Requests

Go to **Settings -> Actions -> General -> Workflow permissions**:
- Select **Read and write permissions** (or keep default with job-level `permissions`), and
- Check **Allow GitHub Actions to create and approve pull requests**.

### 4. Create the `ai-fix` Label (Optional)

Create a label named `ai-fix` in **Issues -> Labels** if you want to trigger auto-fix by labeling issues in addition to `/ai-fix` comments.

## Security Guardrails

- Public issue authors **cannot** trigger code modifications or shell execution.
- `agy-issue-triage.yml` has `contents: read` only and runs in read-only `--mode plan`.
- `agy-issue-autofix.yml` verifies collaborator permission via the GitHub API, passes untrusted issue content via files/environment variables (never shell-interpolated), reverts any accidental edits to `.github/workflows/`, and never pushes directly to `master` or auto-merges PRs.
