# Spec 09 - Image cost baseline + smoke matrix (C4.1)

**Menu**: 9 · **Tag**: Streamline · **Exec**: E15 (Wave 3) · **Depends on**: none (schedule serially) · **Blocks**: 11
**Effort**: Medium (2-5 days elapsed, mostly build time) · **Cost**: $0 (disk/network only) · **Machine fit**: multi-GB disk; Docker capped 8 GB/4 cores; serial builds

## Goal
Measure what the 9 Dockerfiles actually cost on this host (cold/warm build time, compressed size, disk delta) and prove each image runs its headline tool - then optimize only what the numbers indict.

## Background / evidence
- Images: `docker/ctf-tools|pwn|re|crypto|forensics|sage|mobile/Dockerfile`, root `Dockerfile.ctf-tools`, `Dockerfile.ctfsolver`. No `ctftoolkit/*` images exist on this host today. Sage ~2.5 GB, lazy-built (`docker_runner.py`); mobile+sage excluded from build-all.
- Docker cache/multi-stage guidance: https://docs.docker.com/build/cache/ , https://docs.docker.com/build/building/multi-stage
- Host: 63.5 GB RAM, ~372 GB free disk, Docker Desktop 29.6.2; WSL template budget 8 GB/4 cores (`docs/toolkit/.wslconfig.example`).

## Scope
In: baseline script (serial builds, timing, `docker images` size capture, one smoke command per image e.g. `nmap --version`), results JSON artifact + short report, marked opt-in smoke tests.
Out: Dockerfile optimization before baseline, parallel builds, publishing/pushing images, deleting images without a prune review.

## Files to touch
New `scripts/image_baseline.py`, new `docs/research/` results file (or `docs/specs/` appendix - decide at E15 start), optional `tests/test_image_smoke.py` behind a `docker` marker. No Dockerfile changes in the baseline commit.

## Implementation steps
1. Record host facts (Docker version, WSL memory cap, free disk) into the results header.
2. Cold-build `ctf-tools` → time + size; warm rebuild (no changes) → time; smoke `Container run --rm <image> <tool> --version`.
3. Repeat serially for pwn, re, crypto, forensics; mobile + sage last and opt-in (sage may be deferred with a recorded reason if disk/time dictates).
4. Write results JSON + 1-page summary (per-image cold/warm/size/smoke pass-fail) to `docs/research/`.
5. Only then, if warm ≥25% of cold or an image >2 GB, propose ONE measured Dockerfile change as a follow-up spec (shared base / layer reorder), re-measure.

## Acceptance criteria
- **Baseline -> Target**: all build facts unknown → baseline table complete for ≥6 images (sage/mobile may be explicitly deferred); every measured image smoke-passes; warm no-change build <10% of cold *or* deviation explained with a follow-up spec.
- **Human Eval**: cold-build one standard image + sage; verify headline binaries; confirm disk recovery path (`docker image prune` review) explained.
- **Agent Eval**: baseline JSON validates against a small schema (image, cold_s, warm_s, size_bytes, smoke_ok); script --check mode re-validates the committed JSON without building.
- **Test Plan**: repro = `docker images` empty today; test type = marked integration smoke (skipped by default in unit CI); edge cases: no network (cache miss), low disk abort, Windows bind-mount path in smoke.

## Risks / Do Not Build
Risk: disk/time blow-up - serial only, stop conditions, sage opt-in last. Never build all images on a normal dev loop.
**Do Not Build**: one monolithic all-tools image, or eager build-all at startup. Keep lazy per-category images.

## Definition of done
- [ ] Baseline JSON + summary committed; [ ] smoke results per image; [ ] follow-up optimization spec only if numbers justify; [ ] disk usage after baseline reported to Bryan.
