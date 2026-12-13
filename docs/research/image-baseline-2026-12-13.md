# Image Baseline - 2026-12-13 (Spec 09)

Measured on this host: Windows 11, Docker Desktop 29.6.2, ~371 GB free disk at
start. Raw data: `image-baseline-2026-12-13.json` (regenerate with
`uv run python scripts/image_baseline.py --image <name>`; `--check` validates).

| Image | Cold build | Warm build | Size (inspect) | Smoke |
|---|---|---|---|---|
| ctftoolkit/ctf-tools | 573s | 2.5s | 1.24 GB | PASS (`python3 --version`) |
| ctftoolkit/ctf-crypto | 275s | 3.9s | 1.65 GB | PASS (`openssl version`) |
| ctftoolkit/ctf-forensics | 760s | 6.0s | 2.94 GB | PASS (`python3 --version`) |
| ctftoolkit/ctf-pwn | 255s (retry, layer cache) | 4.3s | 2.24 GB | PASS (pwntools import) |
| ctftoolkit/ctf-re | >1800s first attempt (tool timeout, completed via cache on retry: 22s) | 17.3s | 1.51 GB | PASS (`rizin -v`; no gdb in this image by design) |
| ctftoolkit/ctf-mobile | 679s | 15.6s | see JSON | PASS (`python3 --version`) |
| ctftoolkit/ctf-sage | deferred | - | ~2.5 GB expected | not measured |

Notes:

- Cold times include base-image pulls and apt/pip downloads; warm no-change
  rebuilds are 0.4-2.3% of cold (well under the 10% Spec 09 target) because
  BuildKit layer cache is hot. No Dockerfile optimization is justified yet.
- `ctf-re` first build exceeded the 30-minute tool window and finished from
  layer cache on retry, so its recorded cold time understates a truly cold
  build. Treat >30 min as its planning figure.
- `ctf-sage` deferred explicitly: lazy-built ~2.5 GB image (excluded from
  build-all by design in `docker_runner.py`); measure separately when a Sage
  challenge actually needs it.
- Total local footprint of the 6 measured images: see `docker images`
  (virtual sizes sum higher due to shared bases).
