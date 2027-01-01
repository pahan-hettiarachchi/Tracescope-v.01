# Next development milestones

1. Introduce `acquisition/` with explicit evidence inventory, hash manifest, WAL-aware snapshot handling and custody logs.
2. Add Firefox `places.sqlite` visit parser with Unix-microsecond timestamps and tests.
3. Parse Chromium `Preferences` / `Secure Preferences` and Firefox `extensions.json`.
4. Add YAML rules and configurable severity, plus repeat-download correlation.
5. Build Streamlit dashboard on top of normalized JSON results; keep localhost-only defaults.
6. Add multi-profile discovery, CSV exports and case metadata.
7. Expand tests to WAL fixtures, malformed DBs, schema differences and timezone edge cases.
