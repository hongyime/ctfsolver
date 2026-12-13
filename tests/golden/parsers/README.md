# Parser golden corpus — provenance

All fixtures under `tests/golden/parsers/` are **hand-written synthetic samples**
in the real output shapes of their tools. No live tool was executed, no network
was used, and no real target/challenge data is included.

Each tool directory holds three cases:

- `minimal.*` — smallest valid output that still exercises the parser's shape.
- `rich.*` — multiple records / extra fields, including benign noise where the
  parser is expected to skip it (closed ports, non-JSONL lines, informational
  headers, etc.).
- `malformed.*` — truncated, wrong-type, or garbage input that must produce a
  typed error dict or a documented empty result, never a traceback.

`expectations.json` pins the normalized parse result, the `generate_summary`
substrings, and the `format_for_database` actions (where the parser exposes it).
The sentinel string `"<nonempty-str>"` in an expectation means "assert this is a
non-empty string" — used for parser-generated error text whose exact wording is
owned by a third-party library (e.g. `xmltodict`/expat) and is not a stable
contract.

Fixture shapes were modelled from the documented output formats of each tool
(nmap/masscan `-oX` XML, ffuf `-of json` / `-json`, feroxbuster/nuclei JSONL,
capa/floss `-j` JSON, searchsploit `--json`, and the plain-text status formats of
hashcat, hydra, nikto, sqlmap and volatility). Values are invented placeholders
(`10.0.0.x`, `target.local`, toy hashes/flags) and are not from any real scan.
