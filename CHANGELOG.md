# Changelog

All notable changes. Dates are UTC.

## 0.1.0 (2026-12-16)

### Added
- `scan`: secrets, sensitive file names, user folders, personal terms, emails and drive letters in the files git would include (or a whole folder, or one file), with `--history`, `--json`, `--all-files` and `--show-accepted`.
- Binary files scanned for readable strings.
- `accept`: a baseline of fingerprints of accepted findings.
- `init`: the user config for personal terms. `rules`: the rule list.
