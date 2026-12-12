# Dependency Updates & CI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add Dependabot configuration, a PR/push CI workflow (`test` + `docker-build`), a rebase auto-merge workflow for minor/patch Dependabot PRs, pinned `Dockerfile` base images, and the matching GitHub repo settings/ruleset.

**Architecture:** Dependabot opens weekly Monday PRs with minor/patch updates grouped per ecosystem (`cargo`, `github-actions`, `docker`) and major updates ungrouped. A `ci.yaml` workflow runs `cargo test --locked` and a no-push `buildah` container build on PRs and pushes to `main`. A `dependabot-auto-merge.yaml` workflow triggers on `pull_request_target` for `dependabot[bot]`, checks `dependabot/fetch-metadata@v2`, and enables `gh pr merge --auto --rebase` for minor/patch PRs, gated by a GitHub branch ruleset requiring the `test` and `docker-build` checks.

**Tech Stack:** GitHub Actions, Dependabot v2, Rust (`cargo test --locked`), Buildah (`redhat-actions/buildah-build@v2`), GitHub CLI (`gh`).

## Global Constraints

- Repository: `craigcabrey/k8s-unifi-controller`, default branch `main`.
- Auto-merge must use **rebase** (`gh pr merge --auto --rebase`), not merge commits or squash.
- Auto-merge must use the built-in `GITHUB_TOKEN` (no PAT).
- CI must run `cargo test --locked` and `docker-build` (no push); do NOT gate CI on `cargo clippy -- -D warnings` or `cargo fmt --check`.
- `Dockerfile` must pin `rust:1.100` (builder) and `debian:13-slim` (runtime).
- `.github/workflows/build.yaml` must remain unchanged.

---

### Task 1: Pin Dockerfile Base Images and Add Dependabot Configuration

**Files:**
- Modify: `Dockerfile:1-24`
- Create: `.github/dependabot.yml`

**Interfaces:**
- Consumes: Existing `Dockerfile` (`FROM rust:latest AS builder`, `FROM debian:stable-slim`).
- Produces: Pinned `Dockerfile` tags (`rust:1.100`, `debian:13-slim`) and `.github/dependabot.yml` tracking `cargo`, `github-actions`, and `docker` weekly on Mondays with `cargo-minor-patch`, `github-actions-minor-patch`, and `docker-minor-patch` groups.

- [ ] **Step 1: Update `Dockerfile` to pin builder and runtime base image versions**

Edit `Dockerfile` so lines 2 and 16 read:

```dockerfile
# Stage 1: Builder
FROM rust:1.100 AS builder

WORKDIR /app

# Copy Cargo.toml and Cargo.lock to leverage Docker cache
COPY Cargo.toml Cargo.lock ./

# Copy the actual source code
COPY src ./src

# Build the application
RUN cargo build --release

# Stage 2: Runtime
FROM debian:13-slim

WORKDIR /app

# Copy the compiled binary from the builder stage
COPY --from=builder /app/target/release/k8s-unifi-controller ./k8s-unifi-controller

# Run the application with debug flag
CMD ["./k8s-unifi-controller", "--debug"]
```

- [ ] **Step 2: Create `.github/dependabot.yml`**

```yaml
version: 2
updates:
  - package-ecosystem: "cargo"
    directory: "/"
    schedule:
      interval: "weekly"
      day: "monday"
    open-pull-requests-limit: 10
    groups:
      cargo-minor-patch:
        patterns:
          - "*"
        update-types:
          - "minor"
          - "patch"

  - package-ecosystem: "github-actions"
    directory: "/"
    schedule:
      interval: "weekly"
      day: "monday"
    open-pull-requests-limit: 5
    groups:
      github-actions-minor-patch:
        patterns:
          - "*"
        update-types:
          - "minor"
          - "patch"

  - package-ecosystem: "docker"
    directory: "/"
    schedule:
      interval: "weekly"
      day: "monday"
    open-pull-requests-limit: 5
    groups:
      docker-minor-patch:
        patterns:
          - "*"
        update-types:
          - "minor"
          - "patch"
```

- [ ] **Step 3: Validate `.github/dependabot.yml` syntax and `Dockerfile` diff**

Run:
```bash
ruby -ryaml -e 'data = YAML.load_file(".github/dependabot.yml"); raise "bad version" unless data["version"] == 2 && data["updates"].length == 3; puts "OK: #{data["updates"].map { |u| u["package-ecosystem"] }.join(", ")}"'
git diff Dockerfile
```
Expected: `OK: cargo, github-actions, docker`, and `git diff Dockerfile` shows only the two `FROM` lines changed to `rust:1.100` and `debian:13-slim`.

- [ ] **Step 4: Commit**

```bash
git add Dockerfile .github/dependabot.yml
git commit -m "chore: pin Dockerfile base images and configure Dependabot"
```

---

### Task 2: Add CI and Dependabot Auto-Merge Workflows

**Files:**
- Create: `.github/workflows/ci.yaml`
- Create: `.github/workflows/dependabot-auto-merge.yaml`

**Interfaces:**
- Consumes: `Cargo.toml`, `Cargo.lock`, `Dockerfile`, and Dependabot PRs from Task 1.
- Produces: Two GitHub Actions check contexts named `test` and `docker-build` (required by Task 3's branch ruleset), plus `dependabot-auto-merge.yaml` enabling `gh pr merge --auto --rebase` for minor/patch Dependabot PRs.

- [ ] **Step 1: Create `.github/workflows/ci.yaml`**

```yaml
name: CI

on:
  pull_request:
    branches:
      - main
  push:
    branches:
      - main

permissions:
  contents: read

jobs:
  test:
    name: test
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - uses: Swatinem/rust-cache@v2
      - name: Run unit tests
        run: cargo test --locked

  docker-build:
    name: docker-build
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Build container image
        uses: redhat-actions/buildah-build@v2
        with:
          image: ${{ github.repository }}
          tags: ci-test
          containerfiles: |
            ./Dockerfile
```

- [ ] **Step 2: Create `.github/workflows/dependabot-auto-merge.yaml`**

```yaml
name: Dependabot auto-merge

on: pull_request_target

permissions:
  contents: write
  pull-requests: write

jobs:
  dependabot:
    runs-on: ubuntu-latest
    if: github.actor == 'dependabot[bot]'
    steps:
      - name: Dependabot metadata
        id: metadata
        uses: dependabot/fetch-metadata@v2
        with:
          github-token: "${{ secrets.GITHUB_TOKEN }}"

      - name: Enable auto-merge for minor and patch updates
        if: >-
          steps.metadata.outputs.update-type == 'version-update:semver-patch' ||
          steps.metadata.outputs.update-type == 'version-update:semver-minor'
        run: gh pr merge --auto --rebase "$PR_URL"
        env:
          PR_URL: ${{ github.event.pull_request.html_url }}
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

- [ ] **Step 3: Validate YAML syntax and run `cargo test --locked` locally**

Run:
```bash
ruby -ryaml -e '%w[.github/workflows/ci.yaml .github/workflows/dependabot-auto-merge.yaml].each { |f| YAML.load_file(f); puts "OK: #{f}" }'
cargo test --locked
```
Expected: Both files print `OK: ...` and all 42 unit tests pass.

- [ ] **Step 4: Commit**

```bash
git add .github/workflows/ci.yaml .github/workflows/dependabot-auto-merge.yaml
git commit -m "ci: add PR test/build workflow and Dependabot rebase auto-merge"
```

---

### Task 3: Configure GitHub Repo Settings, Branch Ruleset, Push, and Verify CI

**Files:**
- None (GitHub repository API configuration + git push + remote CI verification).

**Interfaces:**
- Consumes: Check context names `test` and `docker-build` defined in `.github/workflows/ci.yaml` (Task 2).
- Produces: Enabled `allow_auto_merge` and `delete_branch_on_merge` on `craigcabrey/k8s-unifi-controller`, an active `main` branch ruleset requiring `test` and `docker-build` with Repository Admin bypass, and a green CI run on `main`.

- [ ] **Step 1: Enable auto-merge and automatic branch deletion on the repository**

Run:
```bash
gh api -X PATCH repos/craigcabrey/k8s-unifi-controller \
  -F allow_auto_merge=true \
  -F delete_branch_on_merge=true \
  --jq '{allow_auto_merge, delete_branch_on_merge, allow_rebase_merge}'
```
Expected:
```json
{
  "allow_auto_merge": true,
  "delete_branch_on_merge": true,
  "allow_rebase_merge": true
}
```

- [ ] **Step 2: Create the `main` branch ruleset requiring `test` and `docker-build`**

Run:
```bash
gh api -X POST repos/craigcabrey/k8s-unifi-controller/rulesets \
  --input - <<'EOF'
{
  "name": "Require CI on main",
  "target": "branch",
  "enforcement": "active",
  "conditions": {
    "ref_name": {
      "include": ["refs/heads/main"],
      "exclude": []
    }
  },
  "bypass_actors": [
    {
      "actor_id": 5,
      "actor_type": "RepositoryRole",
      "bypass_mode": "always"
    }
  ],
  "rules": [
    {
      "type": "required_status_checks",
      "parameters": {
        "strict_required_status_checks_policy": false,
        "required_status_checks": [
          { "context": "test" },
          { "context": "docker-build" }
        ]
      }
    }
  ]
}
EOF
```
Expected: HTTP 201 JSON response showing `"enforcement": "active"` and both `test` and `docker-build` in `required_status_checks`.

- [ ] **Step 3: Push commits to `origin/main` and verify CI passes**

Run:
```bash
git push origin main
```
Then wait for the `CI` workflow run on the new HEAD commit and confirm both `test` and `docker-build` succeed:
```bash
RUN_ID=$(gh run list --workflow=ci.yaml --limit 1 --json databaseId --jq '.[0].databaseId')
gh run watch "$RUN_ID" --exit-status
```
Expected: `CI` workflow completes with status `completed` and conclusion `success` (both `test` and `docker-build` jobs green).
