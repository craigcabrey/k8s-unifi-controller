# Dependency Updates & CI Design

**Date:** 2026-12-12
**Repository:** `craigcabrey/k8s-unifi-controller`

## Goal

Keep Rust crates, GitHub Actions, and Docker base images up to date automatically via Dependabot, with CI verification on every PR and automatic rebase-merging for passing minor and patch updates.

## Components

### 1. Dependabot Configuration (`.github/dependabot.yml`)

Configure Dependabot v2 with weekly Monday updates across three ecosystems:

- **`cargo`** (`/`):
  - `open-pull-requests-limit: 10`
  - Group `cargo-minor-patch`: `patterns: ["*"]`, `update-types: ["minor", "patch"]`
- **`github-actions`** (`/`):
  - `open-pull-requests-limit: 5`
  - Group `github-actions-minor-patch`: `patterns: ["*"]`, `update-types: ["minor", "patch"]`
- **`docker`** (`/`):
  - `open-pull-requests-limit: 5`
  - Group `docker-minor-patch`: `patterns: ["*"]`, `update-types: ["minor", "patch"]`

Major version updates remain ungrouped and open as separate PRs for manual review.

### 2. CI Workflow (`.github/workflows/ci.yaml`)

- **Triggers:** `pull_request` (targeting `main`) and `push` (to `main`).
- **Permissions:** `contents: read`.
- **Jobs:**
  - `test`:
    - `actions/checkout@v4`
    - `dtolnay/rust-toolchain@stable`
    - `Swatinem/rust-cache@v2`
    - `cargo test --locked`
    - Intentionally omits `cargo clippy -- -D warnings` and `cargo fmt --check` because existing code has clippy warnings and formatting diffs outside the scope of this change.
  - `docker-build`:
    - `actions/checkout@v4`
    - `redhat-actions/buildah-build@v2` building `./Dockerfile` (matching `.github/workflows/build.yaml`) without pushing to any registry.

### 3. Dependabot Auto-Merge Workflow (`.github/workflows/dependabot-auto-merge.yaml`)

- **Triggers:** `pull_request_target` (default types: `opened`, `synchronize`, `reopened`).
- **Permissions:** `contents: write`, `pull-requests: write`.
- **Security:** Never checks out or executes untrusted PR code. Guarded by `if: github.actor == 'dependabot[bot]'`.
- **Behavior:**
  1. Runs `dependabot/fetch-metadata@v2` to extract `update-type`.
  2. When `update-type` is `version-update:semver-minor` or `version-update:semver-patch`, runs `gh pr merge --auto --rebase "$PR_URL"` using the built-in `GITHUB_TOKEN`.
  3. Major updates (`version-update:semver-major`) are ignored and remain open for manual review.
- **Known limitation:** Because `GITHUB_TOKEN` is used to enable auto-merge, GitHub suppresses downstream `on: push` workflows (including `.github/workflows/build.yaml`) on the resulting merge commit. New container images will be published to `ghcr.io` on the next manual push or `workflow_dispatch`.

### 4. Dockerfile Base-Image Pinning (`Dockerfile`)

Replace floating tags with explicit version tags so Dependabot can detect and propose updates while keeping builder and runtime glibc versions aligned:

- `FROM rust:latest AS builder` → `FROM rust:1.100 AS builder`
- `FROM debian:stable-slim` → `FROM debian:13-slim`

### 5. GitHub Repository Settings

Applied via `gh api` against `craigcabrey/k8s-unifi-controller`:

- Enable `allow_auto_merge: true` and `delete_branch_on_merge: true`.
- Create a branch ruleset on `refs/heads/main` requiring the `test` and `docker-build` status checks on pull requests, with Repository Admin bypass (`role_id: 5`) so direct owner pushes are not blocked.

## Verification

- Validate YAML syntax for `.github/dependabot.yml`, `.github/workflows/ci.yaml`, and `.github/workflows/dependabot-auto-merge.yaml`.
- Run `cargo test --locked` locally.
- Verify GitHub repo settings (`allow_auto_merge`, `delete_branch_on_merge`) and `main` ruleset via `gh api`.
- Verify `.github/workflows/ci.yaml` passes on GitHub after pushing to `main`.
