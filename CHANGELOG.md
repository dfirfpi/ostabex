# Changelog

## [1.1.3]

- Added single-key shortcuts "v" (open/close Unique Values popup) and "g" (toggle Group-By) for the column currently under the mouse pointer.
- Added timestamp detection, UTC normalization, chronological sorting, and Time Slicer support for DD/MM/YYYY and MM/DD/YYYY formats (including comma separators like "DD/MM/YYYY, HH:MM:SS.SSS" and 12-hour AM/PM), with automatic DMY/MDY disambiguation and a toolbar DMY/MDY toggle.
- Added an "Export" button in the Unique Values ([v]) window to export all matching unique values (without counters) to a file.
- Updated Row Inspector to display visible columns first (in grid order), followed by a separator and hidden columns below instead of repeating "(Hidden in Grid)" on every field.

## [1.1.2]

- Added automatic detection and support for pipe ("|") and semicolon (";") CSV delimiters in addition to comma (",") and tab ("\t").
- Extended pre-flight file validation to fall back from 16 KB up to 1 MB for long initial lines (such as large nested JSONL records), logging explicitly whether validation failed due to invalid file format or reaching the 1 MB first-line limit.
- Added deduplicated warning log entries in Logs (N) with row, column, and short reason whenever Row Inspector pretty-printing fails and reverts to raw text.

## [1.1.1]

- Global regex search now also matches comments on tagged rows.
- Added a 1 second debounce delay on global regex search while keeping 120ms on column and time filters.
- Split GitHub Actions workflow into 4 per-OS build files (Linux, Windows, macOS x86_64, macOS ARM64).
- Fixed empty/blank cell filtering in the [v] unique values popup, ^$ regex searches, !~ exclusions, right-click menu, and Grouped Summary.
- Fixed row selection click delay so rows highlight immediately on mouse press.

## [1.1.0]

- Added 3 independent views (View1, View2, View3) with Ctrl+1..3 / Alt+1..3 shortcuts.
- Added 512-character comments on tagged rows, saved in .ostabex_tags and exported in CSV.
- Added Tag Dir working folder selector and Load Tags with row-bounds validation.
- Added pre-flight file format validation to reject binary and non-tabular files before loading.
- Added exception-safe pretty-printing in the Row Inspector (reverts to raw text and disables Pretty button on malformed data).
- Added Unix epoch timestamp detection and UTC normalization (seconds, ms, us, ns, and float epoch values).
- Fixed CSV/TSV loading to read all columns as strings so decimal epoch timestamps are not shown in scientific notation (1.7888e9).
- Disabled gray row-hover highlight in tables.
- Converted ~/.ostabex_views.cfg to plain text.
- Refactored codebase into 7 modules (main, icon, types, formatter, loader, persistence, app) with zero-copy cell reading and lower memory usage.
- Upgraded Polars (0.45.1) and rfd (0.18.0) and trimmed dependencies to pass cargo audit with 0 vulnerabilities.
