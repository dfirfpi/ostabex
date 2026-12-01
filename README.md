[![Linux x86_64](https://github.com/dfirfpi/ostabex/actions/workflows/build-linux.yml/badge.svg)](https://github.com/dfirfpi/ostabex/actions/workflows/build-linux.yml)
[![Windows x86_64](https://github.com/dfirfpi/ostabex/actions/workflows/build-windows.yml/badge.svg)](https://github.com/dfirfpi/ostabex/actions/workflows/build-windows.yml)
[![macOS x86_64](https://github.com/dfirfpi/ostabex/actions/workflows/build-macos-x86_64.yml/badge.svg)](https://github.com/dfirfpi/ostabex/actions/workflows/build-macos-x86_64.yml)
[![macOS ARM64](https://github.com/dfirfpi/ostabex/actions/workflows/build-macos-arm64.yml/badge.svg)](https://github.com/dfirfpi/ostabex/actions/workflows/build-macos-arm64.yml)

# ostabex — Open Source TAbular EXplorer

**`ostabex`** (**O**pen **S**ource **TAB**ular **EX**plorer) is a high-performance, native Linux and Windows desktop DFIR timeline explorer for **CSV, TSV, and JSONL (`.jsonl` / `.ndjson`)** files.

Built in 100% safe **Rust** using **`eframe` / `egui`** (OpenGL on Linux, DirectX 12 + `mimalloc` on Windows) and **`Polars`** (`LazyFrame`), `ostabex` slices through large forensic timelines (`MFTECmd`, `EvtxECmd`, `PECmd`, `Hayabusa`, `Chainsaw`, `Velociraptor`, and `Plaso`) at 60 FPS (well...).

---

## Key Features

| Category | Feature | Description |
|---|---|---|
| **Formats** | **Validated CSV/TSV & Streaming JSONL** | Pre-flight format validation rejects binary/unsupported files; zero-rechunk single-pass CSV/TSV loading plus schema-drift-proof streaming `.jsonl` / `.ndjson`. |
| **Multi-View** | **3 Independent Views (`View1`, `View2`, `View3`)** | Switch views instantly (`Ctrl+1..3` / `Alt+1..3`); each view keeps its own filters, global regex, Time Slicer, `TS Norm`, `Pretty`, and Grouping, while Tags and plain-text column layouts (`~/.ostabex_views.cfg`) stay global. |
| **Grid** | **Unified Grid & Fixed Right Scrollbar** | Single unified `TableBuilder` grid with High-DPI physical pixel alignment, 1-line scroll granularity, and a pinned right-edge vertical scrollbar. |
| **Sorting** | **On-the-Fly Numeric (`[#]`) & Timestamp (`[TS]`) Sorting** | $O(1)$ 30-row sample detection badges numeric columns (`[#]`) and sorts them by true mathematical value lazily (`Float64`). |
| **Timestamps** | **Pure-Math UTC Normalization (`TS Norm` & `.ms`)** | Normalizes verified `[TS]` columns to `YYYY-MM-DD HH:MM:SS` (with optional `.ms`), skips already canonical strings, never applies local OS timezone, and converts explicit non-UTC offsets (`+02:00`, `-0500`) to UTC. |
| **Inspector** | **Live-Synced Row Inspector, Tag Comments & Pretty-Printer** | Syncs live on row selection; tagged rows include a 512-char editable `TAG Comment` box at the top; extracts Windows Event `@Name`/`#text` pairs, unescapes PowerShell Event 4104 scripts, and formats JSON/XML/Plaso fields. |
| **UI & Fonts** | **Multilingual Fonts, Themes & `10pt–16pt` Scaling** | Automatic system fallback fonts for Arabic/Hebrew/CJK/Unicode, Dark/Light themes, `Font: 10..16` dropdown, and active-green filter indicators across all controls. |
| **Pivoting** | **Sortable Group-By Summary (`[G]`)** | Multi-column pivot table sortable by any grouped value column or `Count`. |
| **Bookmarks** | **`.ostabex_tags` with Comments, `Tag Dir` & `Load Tags`** | Saves single-line tags + comments (`<id>\|<comment>`) in the file's folder or a custom writable `Tag Dir` working folder, with `Load Tags` bounds verification and a 200-entry `Logs (N)` viewer. |

---

## Building (`Makefile`)

| Command | Description |
|---|---|
| `make setup-cross` | Adds `x86_64-pc-windows-gnu` target to `rustup` |
| `make` *(or `make dist`)* | Builds stripped Linux (`dist/ostabex-linux-x86_64`) and Windows (`dist/ostabex-windows-x86_64.exe`) binaries |
