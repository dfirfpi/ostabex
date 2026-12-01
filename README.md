# 🔎 ostabex (`v1.0.3`) — Open Source TAbular EXplorer

**`ostabex`** (**O**pen **S**ource **TA**bular **EX**plorer) is a high-performance, native Linux and Windows desktop DFIR timeline explorer for **CSV, TSV, and JSONL (`.jsonl` / `.ndjson`)** files.

Built in 100% safe **Rust** using **`eframe` / `egui`** (OpenGL on Linux, DirectX 12 + `mimalloc` on Windows) and **`Polars`** (`LazyFrame`), `ostabex` slices through multi-gigabyte forensic timelines (`MFTECmd`, `EvtxECmd`, `PECmd`, `Hayabusa`, `Chainsaw`, `Velociraptor`, and `Plaso`) at 60 FPS.

---

## ✨ Key Features (`v1.0.3`)

| Category | Feature | Description |
|---|---|---|
| **📂 Formats** | **Validated CSV/TSV & Streaming JSONL** | Pre-flight format validation rejects binary/unsupported files; zero-rechunk single-pass CSV/TSV loading plus schema-drift-proof streaming `.jsonl` / `.ndjson`. |
| **🪟 Multi-View** | **3 Independent Views (`View1`, `View2`, `View3`)** | Switch views instantly (`Ctrl+1..3` / `Alt+1..3`); each view keeps its own filters, global regex, Time Slicer, `TS Norm`, `Pretty`, and Grouping, while Tags and plain-text column layouts (`~/.ostabex_views.cfg`) stay global. |
| **⚡ Grid** | **Unified Grid & Fixed Right Scrollbar** | Single unified `TableBuilder` grid with High-DPI physical pixel alignment, 1-line scroll granularity, and a pinned right-edge vertical scrollbar. |
| **🔢 Sorting** | **On-the-Fly Numeric (`[#]`) & Timestamp (`[TS]`) Sorting** | $O(1)$ 30-row sample detection badges numeric columns (`[#]`) and sorts them by true mathematical value lazily (`Float64`). |
| **🕒 Timestamps** | **Pure-Math UTC Normalization (`TS Norm` & `.ms`)** | Normalizes verified `[TS]` columns to `YYYY-MM-DD HH:MM:SS` (with optional `.ms`), skips already canonical strings, never applies local OS timezone, and converts explicit non-UTC offsets (`+02:00`, `-0500`) to UTC. |
| **✨ Inspector** | **Live-Synced Row Inspector, Tag Comments & Pretty-Printer** | Syncs live on row selection; tagged rows include a 512-char editable `TAG Comment` box at the top; extracts Windows Event `@Name`/`#text` pairs, unescapes PowerShell Event 4104 scripts, and formats JSON/XML/Plaso fields. |
| **🎨 UI & Fonts** | **Multilingual Fonts, Themes & `10pt–16pt` Scaling** | Automatic system fallback fonts for Arabic/Hebrew/CJK/Unicode, Dark/Light themes, `Font: 10..16` dropdown, and active-green filter indicators across all controls. |
| **📊 Pivoting** | **Sortable Group-By Summary (`[G]`)** | Multi-column pivot table sortable by any grouped value column or `Count`. |
| **📌 Bookmarks** | **`.ostabex_tags` with Comments, `Tag Dir` & `Load Tags`** | Saves single-line tags + comments (`<id>\|<comment>`) in the file's folder or a custom writable `Tag Dir` working folder, with `Load Tags` bounds verification and a 200-entry `Logs (N)` viewer. |

---

## ⌨️ Keyboard Shortcuts & Gestures

| Shortcut / Gesture | Action |
|---|---|
| **`ostabex <file.csv \| file.jsonl>`** | Launch directly from terminal or OS file association (or Drag & Drop onto window) |
| **`Up` / `Down` / `PgUp` / `PgDn` / `Home` / `End`** | Navigate rows vertically (`Shift` extends selection; syncs Inspector live) |
| **`Left` / `Right`** *(or `Shift + MouseWheel`)* | Scroll unfrozen columns horizontally while locked columns stay fixed |
| **`Ctrl + 1` / `2` / `3`** *(or `Alt + 1` / `2` / `3`)* | Switch between **`View1`**, **`View2`**, and **`View3`** (independent filters/grouping; global tags & columns) |
| **`Ctrl + T`** | Tag / Untag selected rows (saved with optional 512-char Inspector comments in `<file>.ostabex_tags` or `Tag Dir`) |
| **`Ctrl + A`** | Select all rows in current filtered view |
| **`Ctrl + Plus` / `Ctrl + Minus`** | Increase or decrease font size (`10pt` – `16pt`) |
| **`Ctrl + 0`** *(or `Reset UI`)* | Reset **both** Font Size (`13pt`) and Theme/Colors (`Dark`) to default |
| **`Enter`** *(or **Double-Click Row**)* | Open / Close the right-hand **Row Inspector** |
| **`F1`** | Open / Close the Help & Shortcuts modal |
| **Single-Click / Double-Click Header** | Sort column (`[#]` sorts numerically) / Auto-fit column width |
| **Drag Header Left/Right or UP (`> 35px`)** | Move/reorder column position or Hide column (restore via `Hidden (N)`) |
| **Right-Click Any Cell or Inspector Field** | Copy Displayed/Raw value, `Filter ==`, `Exclude !~`, or `Global Search` |

---

## 🛠️ Building (`Makefile`)

| Command | Description |
|---|---|
| `make setup-cross` | Adds `x86_64-pc-windows-gnu` target to `rustup` |
| `make` *(or `make dist`)* | Builds stripped Linux (`dist/ostabex-linux-x86_64`) and Windows (`dist/ostabex-windows-x86_64.exe`) binaries |
