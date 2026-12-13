# Contributing

Thanks for your interest in contributing!

## Getting started

1. Fork the repo
2. Create a feature branch: `git checkout -b feat/your-feature`
3. Commit using [Conventional Commits](https://www.conventionalcommits.org): `feat:`, `fix:`, `chore:`, `docs:`, etc.
4. Open a pull request against `main`

## Test tiers

- **Unit tier (every PR)**: `uv run pytest -q -m "not docker"` — deterministic,
  no Docker images or network required. CI also asserts collection/skip
  accounting (`scripts/check_test_accounting.py`) and runs a seeded subset twice.
- **Docker tier (opt-in, weekly)**: `uv run pytest -q -m docker` via
  `.github/workflows/docker-tier.yml`. Tests skip per-image when the image is
  absent locally; build images with `scripts/image_baseline.py` first.
- Preserved reference suites live in `tests/toolkit_reference/`; dispositions
  (active vs archived) are recorded in `tests/toolkit_reference/DISPOSITIONS.md`.

Every PR should include a regression test + edge case for its change, and name
the test seam it exercises (fake runner/transport, temp DB, AppTest, ...).

## Guidelines

- Keep PRs focused — one logical change per PR
- No commented-out code or leftover debug statements
- Update documentation if behaviour changes
- Secrets must never be committed — TruffleHog scans every PR

## Reporting bugs

Use the [bug report](.github/ISSUE_TEMPLATE/bug_report.md) issue template.
