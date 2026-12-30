# ostabex — Open Source TAbular EXplorer

**`ostabex`** (**O**pen **S**ource **TAB**ular **EX**plorer) is a high-performance, native Linux and Windows desktop DFIR timeline explorer for **CSV, TSV, and JSONL (`.jsonl` / `.ndjson`)** files.

Built in 100% safe **Rust** using **`eframe` / `egui` 0.38** (OpenGL on Linux/macOS, DirectX 12 on Windows) and a custom **zero-copy contiguous columnar engine** (`csv` + `rayon` + `regex` + `ahash`), `ostabex` slices through large forensic timelines (`MFTECmd`, `EvtxECmd`, `PECmd`, `Hayabusa`, `Chainsaw`, `Velociraptor`, and `Plaso`) with minimal RAM and fast parallel execution.

---

## Foreword

I rely on Eric Zimmerman's excellent Timeline Explorer (TLE) every day, but because it is built on WinForms and DevExpress, it only runs on Windows. Since I frequently work on non-Windows systems as well, I wanted a fast, lightweight native alternative that brings TLE's core workflow across platforms. What started as a quick vibe-coding experiment turned out promising enough to develop into a working tool. Although I have already used it successfully, please still consider it a proof of concept (PoC).

---

## Key Features

| Category | Feature | Description |
|---|---|---|
| **Formats** | **Validated CSV/TSV & Streaming JSONL** | Pre-flight format validation rejects binary/unsupported files; zero-rechunk single-pass CSV/TSV loading plus schema-drift-proof streaming `.jsonl` / `.ndjson`. |
| **Multi-View** | **3 Independent Views (`View1`, `View2`, `View3`)** | Switch views instantly (`Ctrl+1..3` / `Alt+1..3`); each view keeps its own filters, global regex, Time Slicer, `TS Norm`, `Pretty`, and Grouping, while Tags and JSON column/UI settings (`~/.ostabex.cfg`) stay global. |
| **Grid** | **Unified Grid & Fixed Right Scrollbar** | Single unified `TableBuilder` grid with High-DPI physical pixel alignment, 1-line scroll granularity, and a pinned right-edge vertical scrollbar. |
| **Sorting** | **On-the-Fly Numeric (`[#]`) & Timestamp (`[TS]`) Sorting** | $O(1)$ 30-row sample detection badges numeric columns (`[#]`) and sorts them by true mathematical value lazily (`Float64`). |
| **Timestamps** | **Pure-Math UTC Normalization (`TS Norm` & `.ms`)** | Normalizes verified `[TS]` columns to `YYYY-MM-DD HH:MM:SS` (with optional `.ms`), skips already canonical strings, never applies local OS timezone, and converts explicit non-UTC offsets (`+02:00`, `-0500`) to UTC. |
| **Inspector** | **Live-Synced Row Inspector, Tag Comments & Pretty-Printer** | Syncs live on row selection; tagged rows include a 512-char editable `TAG Comment` box at the top; extracts Windows Event `@Name`/`#text` pairs, unescapes PowerShell Event 4104 scripts, and formats JSON/XML/Plaso fields. |
| **UI & Settings** | **`Main` & `Settings` Menus, `10pt–16pt` Scaling & Search Delays** | `Main` menu (`Open`, `Export` to `<file>_export.csv`, `Tag Dir`, `Load Tags`, and `Hide Empty / Same-Value Columns`) plus `Settings` menu (Dark/Light themes, `10–16pt` fonts, configurable `0–5000ms` Global & Column search delays where `0` = `Enter` only, `Logs`, and `Reset UI`). |
| **Pivoting** | **Sortable Group-By Summary (`[G]`)** | Multi-column pivot table sortable by any grouped value column or `Count`. |
| **Bookmarks** | **`.ostabex_tags` with Comments, `Tag Dir` & `Load Tags`** | Saves single-line tags + comments (`<id>\|<comment>`) in the file's folder or a custom writable `Tag Dir` working folder, with `Load Tags` bounds verification and a 200-entry `Logs (N)` viewer. |

---

## Command-Line Usage & Startup Options

```text
ostabex [OPTIONS] [FILE]
```

| Flag / Option | Description |
|---|---|
| `[FILE]` | Optional CSV, TSV, or JSONL (`.jsonl` / `.ndjson`) timeline file to open on startup. |
| `--check` | Run startup pre-flight self-checks (environment, procedural icon, GPU adapters/devices, and system `.ttf`/`.ttc`/`.otf` fonts) and exit. |
| `--diag` | Print verbose stage-by-stage startup diagnostics to the terminal and write a trace to `ostabex_diag.log` in the OS temp folder (`%TEMP%\ostabex_diag.log` on Windows, `/tmp/ostabex_diag.log` on Linux/macOS) while launching the UI. |
| `--renderer <MODE>` | Select graphics backend on Windows (`auto`, `dx12`, `warp`, `glow`, or `vulkan`; can also be set via `OSTABEX_RENDERER=<MODE>`). Default `auto` probes native DirectX 12 first and automatically falls back through `warp` (CPU software DX12) and `glow` (OpenGL) if the GPU driver fails. |
| `--software` | Shorthand alias for `--renderer warp` (forces CPU software rendering on Windows). |
| `--safe-fonts` | Skip scanning system fallback fonts and use built-in fonts only. |
| `-h`, `--help` | Print command-line help and exit. |
| `-V`, `--version` | Print version and exit. |

On Windows, launching `ostabex` from `cmd.exe` or `PowerShell` automatically attaches to the parent console to display `--check`, `--diag`, `--help`, and error output without opening a console window when double-clicked from Explorer. Any fatal startup or driver fault is also written to `%TEMP%\ostabex_startup_error.log` (or `/tmp/ostabex_startup_error.log`).

---

## Building & Testing (`Makefile`)

| Command | Description |
|---|---|
| `make test` | Runs the unit and headless UI regression test suite (`cargo test --locked`) |
| `make setup-cross` | Adds `x86_64-pc-windows-gnu` target to `rustup` |
| `make` *(or `make dist`)* | Runs `cargo audit` and `cargo test --locked`, then builds stripped Linux (`dist/ostabex-linux-x86_64`) and Windows (`dist/ostabex-windows-x86_64.exe`) binaries |
