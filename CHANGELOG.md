# Changelog

## [1.3.0]

- Refactored the top toolbar for cleaner screen utilization by grouping file/column operations under a **`Main`** menu (`Open`, `Export`, `Tag Dir`, `Load Tags`, and `Hide Empty / Same-Value Columns`, plus `Ctrl+O` / `Ctrl+E` shortcuts) and grouping appearance, search delays, logs, and UI reset under a **`Settings`** menu (`Theme`, `Font` `10–16pt`, search auto-run delays, `Logs (N)`, and `Reset UI`).
- Added configurable search auto-run debounce delays (`0–5000 ms` in `100 ms` increments) in `Settings` for both **Global Regex** (default `1000 ms`) and **Column Regex/Filters** (default `100 ms`, single setting across all columns), where `0 ms` disables live search while typing and waits for `Enter`.
- Added **`Hide Empty / Same-Value Columns`** under `Main` to detect and hide blank or constant-value columns across the active view in near-$O(1)$ / parallel time without overwriting saved schema layouts.
- Updated CSV **`Export`** to default to `<opened_filename>_export.csv` in the currently opened file's directory and export only visible timeline columns (excluding hidden columns and synthetic `TAG` / `TAG_COMMENT` columns).
- Replaced plain-text `~/.ostabex_views.cfg` with a zero-crate JSON **`~/.ostabex.cfg`** configuration file persisting UI settings (`dark_mode`, `font_size`, and search debounce delays) alongside per-schema column layouts (excluding filter queries), with automatic one-time migration from legacy `~/.ostabex_views.cfg`.
- Updated GitHub Actions release workflows (`build-linux.yml`, `build-windows.yml`, `build-macos.yml`) to package audited binaries as `.zip` archives (`ostabex-*.zip`) and populate the GitHub Release notes automatically from the matching `## [<version>]` section of `CHANGELOG.md`.

## [1.2.1]

- Fixed `[TS]` chronological sorting and Time Slicer filtering across multi-row timelines by clearing the reused normalization buffer on entry in `write_normalized_ts_sort_key` and enforcing strict `TsSortKey` ordering (with multi-month/multi-chunk regression test).
- Enabled OS clipboard integration (`eframe` `"clipboard"` feature across Linux X11/Wayland, Windows, and macOS) and fixed Row Inspector field-header right-click sensing so `"Copy Cell Value"`, `"Copy Displayed Value"`, `"Copy Raw Value"`, `"Copy All Logs"`, and `Ctrl+C`/`Ctrl+V` copy and paste directly with the system clipboard instead of an isolated in-app buffer.
- Updated `serde`, `serde_core`, and `serde_derive` in `Cargo.lock` from yanked `1.0.229` to `1.0.230` (`cargo audit` passes with 0 vulnerabilities and 0 warnings).

## [1.2.0]

- Upgraded UI and graphics dependencies to their latest releases (`eframe` / `egui` / `egui_extras` 0.38.0 with `skrifa` font engine, `glow` 0.17, `wgpu` 30.0.2) and trimmed unused default features (`egui_extras` MIME/loader bloat and separate direct `wgpu` pin).
- Replaced `polars-*` (`tokio`/`object_store`/`quick-xml` transitive bloat) and the C `mimalloc` allocator on Windows with a 100% pure-Rust contiguous UTF-8 arena columnar engine (`src/engine.rs`) and zero-churn JSONL scratch buffer built directly on `csv` 1.4, `rayon` 1.12, `regex` 1.13, and `ahash` 0.8 — eliminating ~200 transitive crates and all C dependencies on Windows, passing `cargo audit` with 0 vulnerabilities and 0 unmaintained warnings, halving per-cell index RAM, and representing filtered/sorted views as lightweight 4-byte/row index slices.
- Enabled release ThinLTO (`lto = "thin"`, `codegen-units = 1`) for smaller stripped binaries and faster runtime throughput.
- Expanded system multilingual font validation (`is_valid_scalable_font`) for `egui 0.38`'s `skrifa` engine to support `.ttc` font collections and `.otf` OpenType CFF fonts in addition to `.ttf` for Arabic/Hebrew and CJK scripts while capping CJK fallback memory.
- Added automated unit and headless UI regression tests across `engine`, `loader`, `formatter`, `persistence`, `icon`, and `app` (and fixed `egui 0.38` `TableStyle` row-stride mouse-press selection offset / `Ctrl+Click` release deduplication, escaped `|` column-name parsing in `~/.ostabex_views.cfg`, and truncated `{"` JSON detection in `try_pretty_print_dfir`), enforced before every local `Makefile` and GitHub Actions release build via `cargo test --locked`.

## [1.1.4]

- Fixed column drag-and-drop reordering so columns can be moved left-to-right as well as right-to-left.
- Fixed horizontal scrolling resetting the vertical scroll position back to the top of the table.
- Preserved row selection and centered the table view on the selected row when resetting or updating filters.
- Fixed Windows startup failures on physical GPUs and High-DPI displays (switched default WGPU backend to native DX12 without Vulkan overlay probing, enabled full adapter texture resolution limits, validated system .ttf fonts, and added automatic DX12 -> WARP -> OpenGL Glow fallback).
- Added startup pre-flight checks, CLI flags (`--check`, `--diag`, `--renderer dx12|warp|glow|vulkan`, `--safe-fonts`), Windows parent-console output attachment, and panic/Win32 SEH crash reporting to terminal, `%TEMP%\ostabex_startup_error.log`, and native error dialogs.
- Fixed Windows startup theme mismatch where OS Light Mode overrode the default Dark theme until toggled twice.
- Updated GitHub Actions release workflows to stage assets in a mutable Draft release (auto-publishing as an immutable release once all 4 OS binaries arrive) and merged macOS ARM64 + x86_64 builds onto a single runner.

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
