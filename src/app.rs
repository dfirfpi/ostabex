use crate::engine::{self, DataTable, StringColumn, TableView};
use crate::formatter;
use crate::loader;
use crate::persistence::{self, AppConfig, SchemaLayout};
use crate::types::{
    escape_regex_literal, quantize_debounce_ms, DetectedFileFormat, FilterOp, TsDateOrder,
    UiActions, ViewSlot, APP_NAME, APP_VERSION, DEBOUNCE_STEP_MS, DEFAULT_COL_FILTER_DEBOUNCE_MS,
    DEFAULT_FONT_SIZE, DEFAULT_GLOBAL_REGEX_DEBOUNCE_MS, FONT_SIZE_OPTIONS, MAX_DEBOUNCE_MS,
    MAX_FONT_SIZE, MAX_LOG_ENTRIES, MAX_TAG_COMMENT_CHARS, MIN_FONT_SIZE, NUM_VIEWS,
};
use eframe::egui::{
    self, Color32, FontData, FontDefinitions, FontFamily, FontId, RichText, TextStyle,
};
use egui_extras::{Column, TableBuilder};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub struct TimelineApp {
    pub current_csv_path: Option<PathBuf>,
    pub pending_window_title: Option<String>,
    pub raw_df: Option<Arc<DataTable>>,

    // Theme, Dynamic Font Scaling (10pt - 16pt), Search Debounce (0..=5000ms) & Persistent Config
    pub dark_mode: bool,
    pub font_size: f32,
    pub global_regex_debounce_ms: u64,
    pub col_filter_debounce_ms: u64,
    pub app_config: AppConfig,
    pub persist_to_disk: bool,

    // Global Column & Layout State
    pub header_signature: String,
    pub all_columns: Vec<String>,
    pub visible_columns: Vec<String>,
    pub hidden_columns: Vec<String>,
    pub column_widths: HashMap<String, f32>,
    pub widths_dirty: bool,
    pub frozen_data_cols: usize,
    pub h_scroll_col: usize,
    pub file_epoch: u64,
    pub layout_epoch: u64,
    pub applied_layout_epoch: u64,
    pub view_vscroll_offsets: [f32; NUM_VIEWS],

    // Verified Timestamp & Numeric Columns
    pub timestamp_columns: HashMap<String, TsDateOrder>,
    pub numeric_columns: HashSet<String>,

    // Navigation & Scroll Triggers
    pub scroll_to_row: Option<usize>,
    pub reset_vscroll_to_top: bool,

    // Global Tagging State + Comments + Working Folder + One-Time Write Warning
    pub tagged_rows: HashMap<u32, String>,
    pub tags_working_dir: Option<PathBuf>,
    pub tag_write_warned: bool,
    pub tag_write_error_modal: Option<String>,
    pub file_open_error_modal: Option<String>,

    // Bounded In-Memory Log Buffer (Max 200 entries)
    pub app_logs: VecDeque<String>,
    pub show_logs: bool,
    pub log_seq: usize,
    pub logged_pretty_errors: HashSet<(u32, String)>,

    // Multi-View State (View1, View2, View3)
    pub active_view: usize,
    pub views: [ViewSlot; NUM_VIEWS],
    pub detected_profile: String,
    pub status_msg: String,
    pub pending_debounce_until: Option<Instant>,
    pub unapplied_filter_edits: bool,

    // Interactive Gesture & Popup State
    pub dragged_col: Option<(usize, egui::Pos2)>,
    pub press_handled_row: Option<usize>,
    pub hovered_grid_col: Option<String>,
    pub active_popup_col: Option<String>,
    pub popup_distinct_vals: Vec<(String, u32)>,
    pub popup_search: String,
    pub show_help: bool,
    pub startup_frames_rendered: u8,
}

impl Default for TimelineApp {
    fn default() -> Self {
        Self {
            current_csv_path: None,
            pending_window_title: None,
            raw_df: None,
            dark_mode: true,
            font_size: DEFAULT_FONT_SIZE,
            global_regex_debounce_ms: DEFAULT_GLOBAL_REGEX_DEBOUNCE_MS,
            col_filter_debounce_ms: DEFAULT_COL_FILTER_DEBOUNCE_MS,
            app_config: AppConfig::default(),
            persist_to_disk: false,
            header_signature: String::new(),
            all_columns: Vec::new(),
            visible_columns: Vec::new(),
            hidden_columns: Vec::new(),
            column_widths: HashMap::new(),
            widths_dirty: false,
            frozen_data_cols: 0,
            h_scroll_col: 0,
            file_epoch: 0,
            layout_epoch: 0,
            applied_layout_epoch: 0,
            view_vscroll_offsets: [0.0; NUM_VIEWS],
            timestamp_columns: HashMap::new(),
            numeric_columns: HashSet::new(),
            scroll_to_row: None,
            reset_vscroll_to_top: false,
            tagged_rows: HashMap::new(),
            tags_working_dir: None,
            tag_write_warned: false,
            tag_write_error_modal: None,
            file_open_error_modal: None,
            app_logs: VecDeque::new(),
            show_logs: false,
            log_seq: 0,
            logged_pretty_errors: HashSet::new(),
            active_view: 0,
            views: [
                ViewSlot::default(),
                ViewSlot::default(),
                ViewSlot::default(),
            ],
            detected_profile: String::new(),
            status_msg: String::new(),
            pending_debounce_until: None,
            unapplied_filter_edits: false,
            dragged_col: None,
            press_handled_row: None,
            hovered_grid_col: None,
            active_popup_col: None,
            popup_distinct_vals: Vec::new(),
            popup_search: String::new(),
            show_help: false,
            startup_frames_rendered: 0,
        }
    }
}

// ============================================================================
// 1. FONTS, THEME, LOGGING & PERSISTENCE HELPERS
// ============================================================================

impl TimelineApp {
    /// Initializes `TimelineApp` by loading `~/.ostabex.cfg` (or migrating `~/.ostabex_views.cfg` on first run).
    pub fn from_disk_config() -> Self {
        let json_path = persistence::config_file_path();
        let legacy_path = persistence::legacy_views_config_file_path();
        let (cfg, notice) = persistence::load_or_migrate_config_from_paths(&json_path, &legacy_path);
        let mut app = Self {
            dark_mode: cfg.dark_mode,
            font_size: cfg.font_size,
            global_regex_debounce_ms: cfg.global_regex_debounce_ms,
            col_filter_debounce_ms: cfg.col_filter_debounce_ms,
            app_config: cfg,
            persist_to_disk: true,
            ..Default::default()
        };
        if let Some(msg) = notice {
            app.log_info(msg);
        }
        app
    }

    /// Returns an immutable reference to the currently active `ViewSlot` (`View1`, `View2`, or `View3`).
    #[inline]
    pub fn view(&self) -> &ViewSlot {
        &self.views[self.active_view]
    }

    /// Returns a mutable reference to the currently active `ViewSlot`.
    #[inline]
    pub fn view_mut(&mut self) -> &mut ViewSlot {
        &mut self.views[self.active_view]
    }

    /// Returns the theme-aware active-filter green accent color.
    #[inline]
    pub fn active_filter_color(&self) -> Color32 {
        if self.dark_mode {
            Color32::from_rgb(100, 235, 145)
        } else {
            Color32::from_rgb(15, 135, 55)
        }
    }

    /// Validates that a single `sfnt` directory at `sfnt_offset` inside `bytes` has valid table bounds
    /// and contains either TrueType (`glyf`+`loca`) or OpenType CFF (`CFF `/`CFF2`) outlines for `skrifa`.
    fn validate_sfnt_at(bytes: &[u8], sfnt_offset: usize) -> bool {
        let Some(hdr_end) = sfnt_offset.checked_add(12) else {
            return false;
        };
        if hdr_end > bytes.len() {
            return false;
        }
        let magic = &bytes[sfnt_offset..sfnt_offset + 4];
        if magic != [0x00, 0x01, 0x00, 0x00] && magic != b"true" && magic != b"OTTO" {
            return false;
        }
        let num_tables =
            u16::from_be_bytes([bytes[sfnt_offset + 4], bytes[sfnt_offset + 5]]) as usize;
        if num_tables == 0 || num_tables > 128 {
            return false;
        }
        let Some(dir_end) = hdr_end.checked_add(num_tables.saturating_mul(16)) else {
            return false;
        };
        if dir_end > bytes.len() {
            return false;
        }

        let mut core_mask: u8 = 0;
        let mut has_loca = false;
        let mut has_glyf = false;
        let mut has_cff = false;

        for i in 0..num_tables {
            let rec = &bytes[hdr_end + i * 16..hdr_end + (i + 1) * 16];
            let tag = &rec[0..4];
            let offset = u32::from_be_bytes([rec[8], rec[9], rec[10], rec[11]]) as usize;
            let length = u32::from_be_bytes([rec[12], rec[13], rec[14], rec[15]]) as usize;
            let Some(end) = offset.checked_add(length) else {
                return false;
            };
            if end > bytes.len() {
                return false;
            }
            match tag {
                b"cmap" => core_mask |= 1 << 0,
                b"head" => core_mask |= 1 << 1,
                b"hhea" => core_mask |= 1 << 2,
                b"hmtx" => core_mask |= 1 << 3,
                b"maxp" => core_mask |= 1 << 4,
                b"loca" => has_loca = true,
                b"glyf" => has_glyf = true,
                b"CFF " | b"CFF2" => has_cff = true,
                _ => {}
            }
        }
        core_mask == 0x1F && ((has_loca && has_glyf) || has_cff)
    }

    /// Validates that `bytes` is an intact TrueType (`.ttf`), OpenType (`.otf`), or Font Collection (`.ttc`)
    /// supported by `egui 0.38` (`skrifa`), rejecting 0-byte cloud font stubs or truncated files.
    pub fn is_valid_scalable_font(bytes: &[u8]) -> bool {
        if bytes.len() < 16 {
            return false;
        }
        if &bytes[0..4] == b"ttcf" {
            let num_fonts = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
            if num_fonts == 0 || num_fonts > 64 {
                return false;
            }
            let face0_offset =
                u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
            Self::validate_sfnt_at(bytes, face0_offset)
        } else {
            Self::validate_sfnt_at(bytes, 0)
        }
    }

    /// Discovers and registers system `.ttf`/`.ttc`/`.otf` fallback fonts for Arabic, Hebrew, and CJK text
    /// (Latin & Cyrillic are already covered by `egui`'s built-in `Ubuntu-Light` and `Hack` default fonts).
    pub fn configure_multilingual_fonts(&mut self, ctx: &egui::Context) {
        let mut fonts = FontDefinitions::default();
        let mut candidate_paths: Vec<PathBuf> = Vec::new();

        // 1. Lightweight Arabic / Hebrew / broad Unicode fallback candidates
        let rtl_unicode_paths: &[&str] = &[
            "C:\\Windows\\Fonts\\tahoma.ttf",
            "C:\\Windows\\Fonts\\segoeui.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/TTF/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/noto/NotoSansArabic-Regular.ttf",
            "/usr/share/fonts/noto/NotoSansArabic-Regular.ttf",
            "/System/Library/Fonts/GeezaPro.ttc",
            "/System/Library/Fonts/Supplemental/Tahoma.ttf",
        ];
        for s in rtl_unicode_paths {
            let pb = PathBuf::from(s);
            if pb.exists() && !candidate_paths.contains(&pb) {
                candidate_paths.push(pb);
            }
        }

        // 2. CJK (Chinese / Japanese / Korean) fallback candidates — stop after finding up to 2 so RAM stays minimal!
        let cjk_paths: &[&str] = &[
            "C:\\Windows\\Fonts\\msyh.ttc",
            "C:\\Windows\\Fonts\\simhei.ttf",
            "C:\\Windows\\Fonts\\malgun.ttf",
            "C:\\Windows\\Fonts\\msgothic.ttc",
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-microhei.ttf",
            "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttf",
            "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
            "/System/Library/Fonts/PingFang.ttc",
            "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
            "/Library/Fonts/Arial Unicode.ttf",
        ];
        let mut cjk_added = 0usize;
        for s in cjk_paths {
            let pb = PathBuf::from(s);
            if pb.exists() && !candidate_paths.contains(&pb) {
                candidate_paths.push(pb);
                cjk_added += 1;
                if cjk_added >= 2 {
                    break;
                }
            }
        }

        #[cfg(not(windows))]
        {
            for query in ["DejaVu Sans", ":lang=ar", ":lang=zh"] {
                if let Ok(out) = std::process::Command::new("fc-match")
                    .args(["-f", "%{file}", query])
                    .output()
                {
                    let p_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    let lower = p_str.to_ascii_lowercase();
                    if lower.ends_with(".ttf")
                        || lower.ends_with(".ttc")
                        || lower.ends_with(".otf")
                    {
                        let pb = PathBuf::from(p_str);
                        if pb.exists() && !candidate_paths.contains(&pb) {
                            candidate_paths.push(pb);
                        }
                    }
                }
            }
        }

        let mut loaded_names = Vec::new();
        for (idx, path) in candidate_paths.iter().enumerate() {
            if let Ok(bytes) = std::fs::read(path) {
                if !Self::is_valid_scalable_font(&bytes) {
                    self.log_warn(format!(
                        "Skipped non-standard or stub font file '{}'",
                        path.display()
                    ));
                    continue;
                }
                let font_name = format!("sys_fallback_{}", idx);
                fonts
                    .font_data
                    .insert(font_name.clone(), Arc::new(FontData::from_owned(bytes)));
                if let Some(fam) = fonts.families.get_mut(&FontFamily::Proportional) {
                    fam.push(font_name.clone());
                }
                if let Some(fam) = fonts.families.get_mut(&FontFamily::Monospace) {
                    fam.push(font_name);
                }
                loaded_names.push(
                    path.file_name()
                        .map(|f| f.to_string_lossy().to_string())
                        .unwrap_or_default(),
                );
            }
        }

        let set_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ctx.set_fonts(fonts);
        }));
        match set_res {
            Ok(()) => {
                if !loaded_names.is_empty() {
                    self.log_info(format!(
                        "Loaded multilingual fallback fonts: {}",
                        loaded_names.join(", ")
                    ));
                }
            }
            Err(_) => {
                ctx.set_fonts(FontDefinitions::default());
                self.log_warn(
                    "System fallback font parsing failed; reverted safely to built-in fonts.",
                );
            }
        }
    }

    /// Appends a formatted entry to the bounded 200-entry in-memory log ring buffer.
    pub fn push_log(&mut self, level: &str, msg: impl Into<String>) {
        self.log_seq += 1;
        if self.app_logs.len() >= MAX_LOG_ENTRIES {
            self.app_logs.pop_front();
        }
        self.app_logs
            .push_back(format!("#{:04} [{}] {}", self.log_seq, level, msg.into()));
    }

    /// Logs an informational message to the in-memory `Logs (N)` buffer.
    pub fn log_info(&mut self, msg: impl Into<String>) {
        self.push_log("INFO", msg);
    }

    /// Logs a warning message to the in-memory `Logs (N)` buffer.
    pub fn log_warn(&mut self, msg: impl Into<String>) {
        self.push_log("WARN", msg);
    }

    /// Logs an error message to the in-memory `Logs (N)` buffer.
    pub fn log_error(&mut self, msg: impl Into<String>) {
        self.push_log("ERROR", msg);
    }

    /// Applies the current Dark/Light theme and `10pt–16pt` font size to the egui context.
    pub fn apply_theme_and_font(&self, ctx: &egui::Context) {
        let theme = if self.dark_mode {
            egui::Theme::Dark
        } else {
            egui::Theme::Light
        };
        ctx.set_theme(theme);
        ctx.send_viewport_cmd(egui::ViewportCommand::SetTheme(if self.dark_mode {
            egui::SystemTheme::Dark
        } else {
            egui::SystemTheme::Light
        }));

        let mut visuals = if self.dark_mode {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        if self.dark_mode {
            visuals.selection.bg_fill = Color32::from_rgb(35, 85, 145);
            visuals.selection.stroke = egui::Stroke::new(1.0_f32, Color32::from_rgb(160, 215, 255));
            visuals.faint_bg_color = Color32::from_gray(24);
        } else {
            visuals.selection.bg_fill = Color32::from_rgb(175, 215, 255);
            visuals.selection.stroke = egui::Stroke::new(1.0_f32, Color32::from_rgb(0, 60, 130));
            visuals.faint_bg_color = Color32::from_gray(236);
        }

        visuals.table.cell_margin = egui::Margin::symmetric(4, 0);

        let sz = self.font_size.clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
        let mut style = (*ctx.style_of(theme)).clone();
        style.visuals = visuals;
        style.scroll_animation = egui::style::ScrollAnimation::none();
        style
            .text_styles
            .insert(TextStyle::Body, FontId::proportional(sz));
        style
            .text_styles
            .insert(TextStyle::Button, FontId::proportional(sz));
        style
            .text_styles
            .insert(TextStyle::Monospace, FontId::monospace(sz));
        style
            .text_styles
            .insert(TextStyle::Small, FontId::proportional((sz - 1.5).max(9.0)));
        style
            .text_styles
            .insert(TextStyle::Heading, FontId::proportional(sz + 3.0));
        ctx.set_style_of(theme, style);
    }

    /// Computes the High-DPI physical-pixel-aligned row height for zero-bounce 1-line scrolling.
    #[inline]
    pub fn row_height(&self, ctx: &egui::Context) -> f32 {
        let ppp = ctx.pixels_per_point().max(1.0);
        let logical = (self.font_size + 7.0).round();
        (logical * ppp).round() / ppp
    }

    /// Computes the table header height scaled to the active font size.
    #[inline]
    pub fn header_height(&self) -> f32 {
        (self.font_size * 2.5 + 22.0).round()
    }

    /// Adjusts the active font size by `delta` within `[10pt, 16pt]`, returning true if changed.
    pub fn adjust_font_size(&mut self, delta: f32) -> bool {
        let next = (self.font_size + delta).clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
        if (next - self.font_size).abs() > 0.1 {
            self.font_size = next;
            true
        } else {
            false
        }
    }

    /// Resets font size (`13pt`), theme (`Dark`), and search debounce delays (`1000ms` / `100ms`) to defaults (`Ctrl+0` / `Reset UI`).
    pub fn reset_appearance_to_defaults(&mut self) -> bool {
        let changed = (self.font_size - DEFAULT_FONT_SIZE).abs() > 0.1
            || !self.dark_mode
            || self.global_regex_debounce_ms != DEFAULT_GLOBAL_REGEX_DEBOUNCE_MS
            || self.col_filter_debounce_ms != DEFAULT_COL_FILTER_DEBOUNCE_MS;
        self.font_size = DEFAULT_FONT_SIZE;
        self.dark_mode = true;
        self.global_regex_debounce_ms = DEFAULT_GLOBAL_REGEX_DEBOUNCE_MS;
        self.col_filter_debounce_ms = DEFAULT_COL_FILTER_DEBOUNCE_MS;
        changed
    }

    /// Resolves the target `<file>.ostabex_tags` path in either `tags_working_dir` or the file's folder.
    pub fn tags_sidecar_path(&self) -> Option<PathBuf> {
        let csv_path = self.current_csv_path.as_ref()?;
        let file_name = csv_path.file_name()?.to_string_lossy();
        let tag_filename = format!("{}.ostabex_tags", file_name);
        if let Some(work_dir) = &self.tags_working_dir {
            Some(work_dir.join(tag_filename))
        } else {
            let parent = csv_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."));
            Some(parent.join(tag_filename))
        }
    }

    /// Writes all tagged row IDs and single-line escaped comments to `<file>.ostabex_tags`.
    pub fn save_tags_sidecar(&mut self) {
        let Some(path) = self.tags_sidecar_path() else {
            return;
        };
        if self.tagged_rows.is_empty() {
            let _ = std::fs::remove_file(path);
            return;
        }
        match File::create(&path) {
            Ok(mut file) => {
                let mut sorted: Vec<u32> = self.tagged_rows.keys().copied().collect();
                sorted.sort_unstable();
                for id in sorted {
                    let comment = self.tagged_rows.get(&id).map(String::as_str).unwrap_or("");
                    let write_res = if comment.is_empty() {
                        writeln!(file, "{}", id)
                    } else {
                        let escaped = persistence::escape_tag_comment_single_line(comment);
                        writeln!(file, "{}|{}", id, escaped)
                    };
                    if let Err(e) = write_res {
                        self.trigger_tag_write_warning(&path, &e.to_string());
                        break;
                    }
                }
            }
            Err(e) => {
                self.trigger_tag_write_warning(&path, &e.to_string());
            }
        }
    }

    /// Logs a tag write failure and opens the one-time warning modal offering to set a Working Folder.
    fn trigger_tag_write_warning(&mut self, path: &PathBuf, err_msg: &str) {
        self.log_warn(format!(
            "Failed to write tag file '{}': {}",
            path.display(),
            err_msg
        ));
        if !self.tag_write_warned {
            self.tag_write_warned = true;
            self.tag_write_error_modal = Some(format!(
                "Could not write tag file:\n{}\n\nReason: {}\n\nYou can select a writable Working Folder below to save your tag files, or ignore further write errors for this session.",
                path.display(),
                err_msg
            ));
        }
    }

    /// Loads and validates `<file>.ostabex_tags` on file open, checking that row IDs are `< total_rows`.
    pub fn load_tags_sidecar(&mut self, total_rows: usize) -> usize {
        self.tagged_rows.clear();
        let Some(primary_path) = self.tags_sidecar_path() else {
            return 0;
        };
        let path_to_load = if primary_path.exists() {
            primary_path
        } else if let Some(csv_path) = &self.current_csv_path {
            let parent = csv_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."));
            let fname = csv_path
                .file_name()
                .map(|f| f.to_string_lossy().to_string())
                .unwrap_or_default();
            let fallback = parent.join(format!("{}.ostabex_tags", fname));
            if fallback.exists() {
                fallback
            } else {
                return 0;
            }
        } else {
            return 0;
        };

        match persistence::parse_and_validate_tags_file(&path_to_load, total_rows) {
            Ok(map) => {
                self.tagged_rows = map;
            }
            Err(err) => {
                self.log_warn(format!(
                    "Skipped sidecar tag file '{}': {}",
                    path_to_load.display(),
                    err
                ));
                self.file_open_error_modal = Some(format!(
                    "Could not apply tag file:\n{}\n\n{}",
                    path_to_load.display(),
                    err
                ));
            }
        }
        self.tagged_rows.len()
    }

    /// Opens a folder picker to set `tags_working_dir` and immediately saves active tags there.
    pub fn select_tags_working_folder(&mut self) {
        if let Some(folder) = rfd::FileDialog::new()
            .set_title("Select Working Folder for .ostabex_tags Files")
            .pick_folder()
        {
            self.tags_working_dir = Some(folder.clone());
            self.tag_write_warned = false;
            self.tag_write_error_modal = None;
            self.log_info(format!("Set tags working folder to '{}'", folder.display()));
            if self.current_csv_path.is_some() && !self.tagged_rows.is_empty() {
                self.save_tags_sidecar();
                if let Some(saved_path) = self.tags_sidecar_path() {
                    self.status_msg = format!(
                        "Tags working folder set — saved {} tags to {}",
                        self.tagged_rows.len(),
                        saved_path.display()
                    );
                }
            } else {
                self.status_msg = format!("Tags working folder set to {}", folder.display());
            }
        }
    }

    /// Prompts for an external `.ostabex_tags` file, validates row bounds, and applies its tags/comments.
    pub fn apply_external_tag_file(&mut self) -> bool {
        let Some(raw_df) = &self.raw_df else {
            return false;
        };
        let total_rows = raw_df.height();
        let Some(tag_path) = rfd::FileDialog::new()
            .set_title("Apply .ostabex_tags File to Current Timeline")
            .add_filter("ostabex Tags (.ostabex_tags)", &["ostabex_tags", "tags", "txt"])
            .add_filter("All Files (*)", &["*"])
            .pick_file()
        else {
            return false;
        };

        match persistence::parse_and_validate_tags_file(&tag_path, total_rows) {
            Ok(map) => {
                let count = map.len();
                self.tagged_rows = map;
                self.save_tags_sidecar();
                self.mark_other_tagged_views_dirty();
                let msg = format!(
                    "Applied {} tags from '{}' (verified within {} rows)",
                    count,
                    tag_path.display(),
                    total_rows
                );
                self.log_info(&msg);
                self.status_msg = msg;
                self.view().only_show_tagged
            }
            Err(err) => {
                let msg = format!("Rejected tag file '{}': {}", tag_path.display(), err);
                self.log_error(&msg);
                self.status_msg = msg;
                self.file_open_error_modal = Some(format!(
                    "Cannot apply tag file:\n{}\n\n{}",
                    tag_path.display(),
                    err
                ));
                false
            }
        }
    }

    /// Syncs UI settings (`dark_mode`, `font_size`, debounce delays) into `app_config` and writes `~/.ostabex.cfg` if disk persistence is active.
    pub fn save_app_config(&mut self) {
        self.app_config.dark_mode = self.dark_mode;
        self.app_config.font_size = self.font_size.clamp(MIN_FONT_SIZE, MAX_FONT_SIZE).round();
        self.global_regex_debounce_ms = quantize_debounce_ms(self.global_regex_debounce_ms);
        self.col_filter_debounce_ms = quantize_debounce_ms(self.col_filter_debounce_ms);
        self.app_config.global_regex_debounce_ms = self.global_regex_debounce_ms;
        self.app_config.col_filter_debounce_ms = self.col_filter_debounce_ms;

        if self.persist_to_disk {
            let path = persistence::config_file_path();
            if let Err(e) = persistence::save_app_config_to_path(&self.app_config, &path) {
                self.log_warn(format!("Could not save config to {:?}: {}", path, e));
            }
        }
    }

    /// Saves column visibility, order, widths, and lock count (plus global UI settings) to JSON `~/.ostabex.cfg`.
    pub fn save_view_settings(&mut self) {
        if self.header_signature.is_empty() || self.all_columns.is_empty() {
            return;
        }
        self.widths_dirty = false;
        let layout = SchemaLayout {
            visible_columns: self.visible_columns.clone(),
            hidden_columns: self.hidden_columns.clone(),
            column_widths: self.column_widths.clone(),
            frozen_data_cols: self.frozen_data_cols,
        };
        self.app_config
            .layouts
            .insert(self.header_signature.clone(), layout);
        self.save_app_config();
    }

    /// Loads saved column layout for `header_signature` from `self.app_config` (`~/.ostabex.cfg`).
    pub fn load_view_settings(&mut self) -> bool {
        if self.header_signature.is_empty() {
            return false;
        }
        let Some(saved) = self.app_config.layouts.get(&self.header_signature).cloned() else {
            return false;
        };
        if !saved.visible_columns.is_empty()
            && saved
                .visible_columns
                .iter()
                .all(|c| self.all_columns.contains(c))
        {
            self.visible_columns = saved.visible_columns;
            self.hidden_columns = saved
                .hidden_columns
                .into_iter()
                .filter(|c| self.all_columns.contains(c))
                .collect();
            for (k, w) in saved.column_widths {
                if self.all_columns.contains(&k) {
                    self.column_widths.insert(k, w.clamp(70.0, 1200.0));
                }
            }
            self.frozen_data_cols = saved.frozen_data_cols.min(self.visible_columns.len());
            self.layout_epoch = self.layout_epoch.wrapping_add(1);
            return true;
        }
        false
    }

    /// Switches between `View1`, `View2`, and `View3`, reusing cached `view_df` when not dirty.
    pub fn switch_to_view(&mut self, target_idx: usize) {
        if target_idx >= NUM_VIEWS || target_idx == self.active_view {
            return;
        }
        if self.pending_debounce_until.take().is_some() {
            self.recompute_view();
        }
        self.active_view = target_idx;
        self.active_popup_col = None;
        self.layout_epoch = self.layout_epoch.wrapping_add(1);

        if self.raw_df.is_some() {
            if !self.view().dirty && self.view().view_df.is_some() {
                let filtered_h = self.view().view_df.as_ref().map_or(0, |d| d.height());
                let raw_h = self.raw_df.as_ref().map_or(0, |d| d.height());
                self.status_msg = format!(
                    "View {} | Showing {} of {} rows | Tagged: {} | Frozen Cols: {} | Hidden Cols: {} | {}",
                    self.active_view + 1,
                    filtered_h,
                    raw_h,
                    self.tagged_rows.len(),
                    self.frozen_data_cols,
                    self.hidden_columns.len(),
                    self.detected_profile
                );
            } else {
                self.recompute_view();
            }
        }
    }

    /// Marks non-active views that filter by `only_show_tagged` or `global_search` as dirty when global tags/comments change.
    pub fn mark_other_tagged_views_dirty(&mut self) {
        let active = self.active_view;
        for (i, slot) in self.views.iter_mut().enumerate() {
            if i != active && (slot.only_show_tagged || !slot.global_search.trim().is_empty()) {
                slot.dirty = true;
            }
        }
    }

    /// Marks views with an active Global Search as dirty when `visible_columns` changes.
    pub fn mark_views_with_global_search_dirty(&mut self, actions: &mut UiActions) {
        let active = self.active_view;
        for (i, slot) in self.views.iter_mut().enumerate() {
            if !slot.global_search.trim().is_empty() {
                if i == active {
                    actions.trigger_recompute = true;
                } else {
                    slot.dirty = true;
                }
            }
        }
    }
}

// ============================================================================
// 2. POLARS DATA ENGINE & KEYBOARD / SELECTION CONTROLLERS
// ============================================================================

impl TimelineApp {
    /// Validates, loads, fingerprints, and initializes all 3 views for a CSV, TSV, or JSONL file.
    pub fn load_file(&mut self, path: PathBuf) {
        let detected_fmt = match loader::detect_and_validate_file_format(&path) {
            Ok(fmt) => fmt,
            Err(reason) => {
                let err_msg = format!("Cannot open '{}': {}", path.display(), reason);
                self.log_error(&err_msg);
                self.status_msg = err_msg;
                self.file_open_error_modal = Some(format!(
                    "Unsupported or invalid file:\n{}\n\nReason:\n{}\n\nostabex only opens valid UTF-8 CSV, TSV, and JSONL/NDJSON forensic timelines.",
                    path.display(),
                    reason
                ));
                return;
            }
        };

        let is_jsonl = detected_fmt == DetectedFileFormat::Jsonl;
        let load_res = loader::load_table_from_path(&path, detected_fmt);

        match load_res {
            Ok(table) => {
                let orig_cols: Vec<String> = table.column_names();

                let short_filename = path
                    .file_name()
                    .map(|f| f.to_string_lossy().to_string())
                    .unwrap_or_else(|| "timeline".to_string());
                self.pending_window_title =
                    Some(format!("{} {} - {}", APP_NAME, APP_VERSION, short_filename));

                self.current_csv_path = Some(path.clone());
                self.tag_write_warned = false;
                self.tag_write_error_modal = None;
                self.file_open_error_modal = None;
                self.logged_pretty_errors.clear();
                self.pending_debounce_until = None;
                self.unapplied_filter_edits = false;
                persistence::register_os_recent_file(&path);

                self.header_signature = persistence::compute_header_signature(&orig_cols);
                self.detected_profile = formatter::detect_schema(&orig_cols, is_jsonl);

                self.timestamp_columns =
                    formatter::detect_timestamp_columns(&table, &orig_cols);
                self.numeric_columns = formatter::detect_numeric_columns(
                    &table,
                    &orig_cols,
                    &self.timestamp_columns,
                );
                let guessed_time_col =
                    formatter::guess_time_column(&orig_cols, &self.timestamp_columns);

                self.column_widths = orig_cols.iter().map(|c| (c.clone(), 185.0)).collect();
                self.widths_dirty = false;
                self.all_columns = orig_cols.clone();
                self.visible_columns = orig_cols;
                self.hidden_columns.clear();
                self.frozen_data_cols = 1.min(self.visible_columns.len());
                self.h_scroll_col = 0;
                self.scroll_to_row = None;
                self.reset_vscroll_to_top = true;
                self.view_vscroll_offsets = [0.0; NUM_VIEWS];
                self.dragged_col = None;

                let restored_layout = self.load_view_settings();
                let restored_tags = self.load_tags_sidecar(table.height());
                self.file_epoch = self.file_epoch.wrapping_add(1);
                self.layout_epoch = self.layout_epoch.wrapping_add(1);
                self.hovered_grid_col = None;
                self.active_popup_col = None;

                self.log_info(format!(
                    "Loaded '{}' ({} rows, {} cols, profile: {}, TS cols: {:?}, Num cols: {:?})",
                    path.display(),
                    table.height(),
                    self.all_columns.len(),
                    self.detected_profile,
                    self.timestamp_columns,
                    self.numeric_columns
                ));

                self.status_msg = format!(
                    "Loaded {} | Rows: {} | Cols: {} (TS: {}, Num: {}){}{}",
                    short_filename,
                    table.height(),
                    self.all_columns.len(),
                    self.timestamp_columns.len(),
                    self.numeric_columns.len(),
                    if restored_layout {
                        " | Restored Layout"
                    } else {
                        ""
                    },
                    if restored_tags > 0 {
                        format!(" | Restored {} Tags", restored_tags)
                    } else {
                        String::new()
                    }
                );

                let arc_table = Arc::new(table);
                let initial_view = Arc::new(TableView::full(Arc::clone(&arc_table)));
                self.raw_df = Some(arc_table);
                self.active_view = 0;
                let default_slot = ViewSlot {
                    time_col: guessed_time_col,
                    normalize_ts: true,
                    show_ts_ms: false,
                    inspector_pretty: true,
                    group_sort: Some(("Count".to_string(), true)),
                    view_df: Some(initial_view),
                    grouped_df: None,
                    dirty: false,
                    ..Default::default()
                };
                self.views = [
                    default_slot.clone(),
                    default_slot.clone(),
                    default_slot,
                ];
            }
            Err(e) => {
                let err_msg = format!("Error loading file {:?}: {}", path, e);
                self.log_error(&err_msg);
                self.status_msg = err_msg;
            }
        }
    }

    /// Computes matching raw `u32` row IDs for the active view (or `Ok(None)` when unfiltered).
    fn compute_filtered_row_ids(
        &self,
        ignore_checkbox_col: Option<&str>,
        apply_tag_filter: bool,
    ) -> Result<Option<Vec<u32>>, String> {
        let Some(raw) = self.raw_df.as_ref() else {
            return Ok(Some(Vec::new()));
        };
        let v = self.view();
        engine::filter_row_ids(
            raw,
            &v.column_filters,
            ignore_checkbox_col,
            &v.time_col,
            &v.time_from,
            &v.time_to,
            &self.timestamp_columns,
            &v.global_search,
            &self.visible_columns,
            &self.tagged_rows,
            apply_tag_filter && v.only_show_tagged,
        )
    }

    /// Executes the parallel filter, sort, tag mask, and single-pass group-by pipeline for the active view.
    pub fn recompute_view(&mut self) {
        self.pending_debounce_until = None;
        let Some(raw) = self.raw_df.clone() else {
            return;
        };
        let raw_height = raw.height();
        let (had_selection, prev_selected_ids, prev_cursor_id, prev_anchor_id, prev_inspector_id) = {
            let v = self.view();
            let had_sel = !v.selected_rows.is_empty();
            let mut sel_ids = HashSet::new();
            let mut cur_id = None;
            let mut anc_id = None;
            let mut insp_id = None;

            if let Some(old_view) = &v.view_df {
                for &r in &v.selected_rows {
                    if let Some(id) = old_view.row_id(r) {
                        sel_ids.insert(id);
                    }
                }
                cur_id = v
                    .cursor_row
                    .and_then(|r| old_view.row_id(r))
                    .or_else(|| {
                        v.selected_rows
                            .iter()
                            .copied()
                            .min()
                            .and_then(|r| old_view.row_id(r))
                    });
                anc_id = v.anchor_row.and_then(|r| old_view.row_id(r));
                insp_id = v.inspector_row.and_then(|r| old_view.row_id(r));
            }
            (had_sel, sel_ids, cur_id, anc_id, insp_id)
        };

        match self.compute_filtered_row_ids(None, true) {
            Ok(mut opt_ids) => {
                if let Some((scol, desc)) = self.view().sort_col.clone() {
                    if let Some(sorted) = engine::sort_row_ids(
                        &raw,
                        opt_ids.take(),
                        &scol,
                        desc,
                        &self.numeric_columns,
                        &self.timestamp_columns,
                    ) {
                        opt_ids = Some(sorted);
                    }
                }

                let new_view = match opt_ids {
                    Some(ids) => Arc::new(TableView::from_row_ids(Arc::clone(&raw), ids)),
                    None => Arc::new(TableView::full(Arc::clone(&raw))),
                };
                let filtered_height = new_view.height();

                let new_grouped_df = engine::compute_grouped_table(
                    &new_view,
                    &self.view().group_by_cols,
                    self.view().group_sort.as_ref(),
                    &self.numeric_columns,
                    &self.timestamp_columns,
                );

                let mut new_selected_rows = HashSet::new();
                let mut first_selected_new_idx = None;
                let mut new_cursor_row = None;
                let mut new_anchor_row = None;
                let mut new_inspector_row = None;

                if !prev_selected_ids.is_empty()
                    || prev_cursor_id.is_some()
                    || prev_anchor_id.is_some()
                    || prev_inspector_id.is_some()
                {
                    for new_idx in 0..filtered_height {
                        let Some(id) = new_view.row_id(new_idx) else {
                            continue;
                        };
                        if prev_selected_ids.contains(&id) {
                            new_selected_rows.insert(new_idx);
                            if first_selected_new_idx.is_none() {
                                first_selected_new_idx = Some(new_idx);
                            }
                        }
                        if Some(id) == prev_cursor_id {
                            new_cursor_row = Some(new_idx);
                        }
                        if Some(id) == prev_anchor_id {
                            new_anchor_row = Some(new_idx);
                        }
                        if Some(id) == prev_inspector_id {
                            new_inspector_row = Some(new_idx);
                        }
                    }
                }

                self.unapplied_filter_edits = false;
                let v_mut = self.view_mut();
                if had_selection && !new_selected_rows.is_empty() {
                    let target_cursor = new_cursor_row.or(first_selected_new_idx);
                    v_mut.selected_rows = new_selected_rows;
                    v_mut.cursor_row = target_cursor;
                    v_mut.anchor_row = new_anchor_row.or(target_cursor);
                    v_mut.inspector_row = new_inspector_row;
                    v_mut.view_df = Some(new_view);
                    v_mut.grouped_df = new_grouped_df;
                    v_mut.dirty = false;
                    self.scroll_to_row = target_cursor;
                    self.reset_vscroll_to_top = false;
                } else {
                    v_mut.selected_rows.clear();
                    v_mut.anchor_row = None;
                    v_mut.cursor_row = None;
                    v_mut.inspector_row = new_inspector_row;
                    v_mut.view_df = Some(new_view);
                    v_mut.grouped_df = new_grouped_df;
                    v_mut.dirty = false;
                    self.scroll_to_row = None;
                    self.reset_vscroll_to_top = true;
                }

                self.status_msg = format!(
                    "View {} | Showing {} of {} rows | Tagged: {} | Frozen Cols: {} | Hidden Cols: {} | {}",
                    self.active_view + 1,
                    filtered_height,
                    raw_height,
                    self.tagged_rows.len(),
                    self.frozen_data_cols,
                    self.hidden_columns.len(),
                    self.detected_profile
                );
            }
            Err(e) => {
                self.log_warn(format!("Filter/Regex query error: {}", e));
            }
        }
    }

    /// Computes the top 500 distinct values and counts for `col_name` in the current filtered context.
    pub fn populate_distinct_popup(&mut self, col_name: &str) {
        self.popup_distinct_vals.clear();
        self.popup_search.clear();

        let Some(raw) = self.raw_df.clone() else {
            return;
        };
        if let Ok(opt_ids) = self.compute_filtered_row_ids(Some(col_name), false) {
            self.popup_distinct_vals =
                engine::compute_distinct_counts(&raw, opt_ids.as_deref(), col_name, Some(500));
        }
    }

    /// Exports all unique non-empty values (without counters) for `col_name` in the current view,
    /// respecting any active search term in the Unique Values window.
    pub fn export_distinct_values(&mut self, col_name: &str) {
        let Some(raw) = self.raw_df.clone() else {
            return;
        };

        let safe_col: String = col_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let default_name = format!("ostabex_unique_{}.txt", safe_col);

        let Some(path) = rfd::FileDialog::new()
            .set_file_name(&default_name)
            .add_filter("Text (.txt)", &["txt"])
            .add_filter("CSV (.csv)", &["csv"])
            .add_filter("All Files (*)", &["*"])
            .save_file()
        else {
            return;
        };

        let opt_ids = match self.compute_filtered_row_ids(Some(col_name), false) {
            Ok(ids) => ids,
            Err(e) => {
                self.log_error(format!(
                    "Failed to compute unique values for column '{}': {}",
                    col_name, e
                ));
                return;
            }
        };

        let all_unique = engine::compute_distinct_counts(&raw, opt_ids.as_deref(), col_name, None);
        let search_lower = self.popup_search.to_lowercase();
        let is_csv_ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("csv"))
            .unwrap_or(false);

        match File::create(&path) {
            Ok(file) => {
                let mut writer = BufWriter::new(file);
                let mut exported_count = 0usize;

                for (val_str, _) in &all_unique {
                    if val_str.is_empty() {
                        continue;
                    }
                    if !search_lower.is_empty() && !val_str.to_lowercase().contains(&search_lower) {
                        continue;
                    }

                    let write_res = if is_csv_ext
                        && (val_str.contains(',')
                            || val_str.contains('"')
                            || val_str.contains('\n')
                            || val_str.contains('\r'))
                    {
                        writeln!(writer, "\"{}\"", val_str.replace('"', "\"\""))
                    } else if val_str.contains('\n') || val_str.contains('\r') {
                        let single_line = val_str.replace('\r', "").replace('\n', " ");
                        writeln!(writer, "{}", single_line)
                    } else {
                        writeln!(writer, "{}", val_str)
                    };

                    if let Err(e) = write_res {
                        self.log_error(format!(
                            "Error writing unique values to {:?}: {}",
                            path, e
                        ));
                        return;
                    }
                    exported_count += 1;
                }

                if let Err(e) = writer.flush() {
                    self.log_error(format!(
                        "Error flushing unique values file {:?}: {}",
                        path, e
                    ));
                    return;
                }

                let msg = format!(
                    "Exported {} unique values from '{}' to {:?}",
                    exported_count, col_name, path
                );
                self.log_info(&msg);
                self.status_msg = msg;
            }
            Err(e) => {
                self.log_error(format!(
                    "Export File Create Error {:?}: {}",
                    path, e
                ));
            }
        }
    }

    /// Formats a grid cell value with either UTC timestamp normalization or Arabic/BiDi/RTLO shaping.
    pub fn format_cell_text(&self, col_name: &str, raw_clean: &str) -> String {
        let v = self.view();
        if v.normalize_ts {
            if let Some(&order) = self.timestamp_columns.get(col_name) {
                return formatter::normalize_timestamp_with_order(
                    raw_clean,
                    v.show_ts_ms,
                    order.prefers_day_first(),
                );
            }
        }
        formatter::shape_bidi_and_rtlo(raw_clean)
    }

    /// Computes optimal column width from a 250-row sample, counting wide CJK characters as 2 units.
    pub fn auto_fit_column(&mut self, col_name: &str) {
        let visual_width_units = |s: &str| -> usize {
            s.chars()
                .map(|c| if (c as u32) >= 0x2E80 { 2 } else { 1 })
                .sum()
        };

        let mut max_units = visual_width_units(col_name) + 10;
        if let Some(view) = self.view().view_df.as_ref() {
            if let Some(series) = view.raw_table().column(col_name) {
                let sample_len = view.height().min(250);
                for i in 0..sample_len {
                    let raw_s = view.cell(series, i);
                    let disp = self.format_cell_text(col_name, raw_s);
                    max_units = max_units.max(visual_width_units(&disp));
                }
            }
        }
        let char_px = self.font_size * 0.57;
        let optimal_width = ((max_units as f32) * char_px + 28.0).clamp(90.0, 1100.0);
        self.column_widths
            .insert(col_name.to_string(), optimal_width);
        self.layout_epoch = self.layout_epoch.wrapping_add(1);
        self.save_view_settings();
    }

    /// Streams the active view's rows and visible data columns directly to `path` with zero synthetic `TAG` columns.
    pub fn write_view_to_csv(&self, target_view: &TableView, path: &std::path::Path) -> Result<usize, String> {
        let num_rows = target_view.height();
        let raw_table = target_view.raw_table();
        let vis_cols: Vec<(&str, Option<&StringColumn>)> = self
            .visible_columns
            .iter()
            .map(|c| (c.as_str(), raw_table.column(c)))
            .collect();

        let file = File::create(path).map_err(|e| format!("Export File Create Error {:?}: {}", path, e))?;
        let mut wtr = csv::WriterBuilder::new().from_writer(BufWriter::with_capacity(256 * 1024, file));

        wtr.write_record(vis_cols.iter().map(|(name, _)| *name))
            .map_err(|e| format!("CSV Header Write Error {:?}: {}", path, e))?;

        for r in 0..num_rows {
            let rid = target_view.row_id(r).unwrap_or(r as u32);
            wtr.write_record(
                vis_cols
                    .iter()
                    .map(|(_, col_opt)| col_opt.map_or("", |c| c.get(rid as usize))),
            )
            .map_err(|e| format!("CSV Write Error {:?}: {}", path, e))?;
        }

        wtr.flush()
            .map_err(|e| format!("CSV Flush Error {:?}: {}", path, e))?;
        Ok(num_rows)
    }

    /// Opens the OS file dialog to choose and load a CSV/TSV/JSONL timeline (`Main -> Open` / `Ctrl+O`).
    pub fn open_file_dialog(&mut self) {
        if let Some(path) = rfd::FileDialog::new()
            .add_filter(
                "Forensic Timeline (CSV/TSV/JSONL)",
                &["csv", "tsv", "txt", "jsonl", "ndjson"],
            )
            .add_filter("All Files (*)", &["*"])
            .pick_file()
        {
            self.load_file(path);
        }
    }

    /// Computes the default directory (opened file's folder) and `<opened_stem>_export.csv` filename for CSV exports.
    pub fn default_export_target(&self) -> (Option<PathBuf>, String) {
        if let Some(cur_path) = &self.current_csv_path {
            let dir = cur_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(PathBuf::from);
            let stem = cur_path
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("ostabex");
            (dir, format!("{}_export.csv", stem))
        } else {
            (None, "ostabex_export.csv".to_string())
        }
    }

    /// Hides all currently visible columns that are completely empty or contain the exact same value
    /// across all rows of the active view (preserving at least 1 visible column and keeping `.ostabex.cfg` intact).
    pub fn hide_empty_or_constant_columns(&mut self, actions: &mut UiActions) -> usize {
        let Some(view) = self.view().view_df.clone() else {
            return 0;
        };
        if view.height() == 0 || self.visible_columns.len() <= 1 {
            self.status_msg = "No empty or same-value columns hidden.".to_string();
            return 0;
        }

        let mut to_hide = view.find_empty_or_constant_columns(&self.visible_columns);
        if to_hide.is_empty() {
            self.status_msg =
                "No empty or same-value columns found among visible columns.".to_string();
            return 0;
        }

        // Never leave the grid with 0 visible columns
        if to_hide.len() >= self.visible_columns.len() {
            to_hide.remove(0);
        }
        if to_hide.is_empty() {
            return 0;
        }

        let hide_set: HashSet<String> = to_hide.iter().cloned().collect();
        self.visible_columns.retain(|c| !hide_set.contains(c));
        for col in &to_hide {
            if !self.hidden_columns.contains(col) {
                self.hidden_columns.push(col.clone());
            }
        }
        self.frozen_data_cols = self.frozen_data_cols.min(self.visible_columns.len());
        let max_h = self
            .visible_columns
            .len()
            .saturating_sub(self.frozen_data_cols + 1);
        self.h_scroll_col = self.h_scroll_col.min(max_h);
        self.layout_epoch = self.layout_epoch.wrapping_add(1);
        self.mark_views_with_global_search_dirty(actions);

        let hidden_count = to_hide.len();
        let msg = format!(
            "Hid {} empty/same-value column(s) — {} visible, {} hidden (restore via 'Hidden ({})' or 'Reset Layout')",
            hidden_count,
            self.visible_columns.len(),
            self.hidden_columns.len(),
            self.hidden_columns.len()
        );
        self.log_info(&msg);
        self.status_msg = msg;
        hidden_count
    }

    /// Prompts for a destination file (defaulting to `<opened_stem>_export.csv` in the opened file's folder)
    /// and exports the active view's rows and visible columns to CSV.
    pub fn export_csv(&mut self) {
        let Some(target_view) = self.view().view_df.clone() else {
            return;
        };
        let (default_dir, default_name) = self.default_export_target();
        let mut dialog = rfd::FileDialog::new()
            .set_file_name(&default_name)
            .add_filter("CSV", &["csv"]);
        if let Some(dir) = default_dir {
            dialog = dialog.set_directory(dir);
        }
        let Some(path) = dialog.save_file() else {
            return;
        };

        match self.write_view_to_csv(&target_view, &path) {
            Ok(num_rows) => {
                let msg = format!(
                    "Exported {} rows ({} visible columns) to {:?}",
                    num_rows,
                    self.visible_columns.len(),
                    path
                );
                self.log_info(&msg);
                self.status_msg = msg;
            }
            Err(err) => self.log_error(err),
        }
    }

    /// Toggles tags on all currently selected rows (`Ctrl+T`) and persists to `<file>.ostabex_tags`.
    pub fn toggle_tags_on_selection(&mut self) -> bool {
        let Some(df) = self.view().view_df.clone() else {
            return false;
        };

        let selected_ids: Vec<u32> = self
            .view()
            .selected_rows
            .iter()
            .filter_map(|&r_idx| df.row_id(r_idx))
            .collect();

        if selected_ids.is_empty() {
            return false;
        }

        let all_tagged = selected_ids
            .iter()
            .all(|id| self.tagged_rows.contains_key(id));
        for id in selected_ids {
            if all_tagged {
                self.tagged_rows.remove(&id);
            } else {
                self.tagged_rows.entry(id).or_default();
            }
        }
        self.save_tags_sidecar();
        self.mark_other_tagged_views_dirty();
        self.view().only_show_tagged
    }

    /// Updates row selection (single, `Shift` range, or `Ctrl` toggle) and syncs the Row Inspector.
    pub fn handle_row_click(&mut self, row_idx: usize, modifiers: egui::Modifiers) {
        let v = self.view_mut();
        v.cursor_row = Some(row_idx);
        if v.inspector_row.is_some() {
            v.inspector_row = Some(row_idx);
        }

        if modifiers.shift {
            let anchor = v.anchor_row.unwrap_or(row_idx);
            v.anchor_row = Some(anchor);
            let (start, end) = if anchor <= row_idx {
                (anchor, row_idx)
            } else {
                (row_idx, anchor)
            };
            if !modifiers.command && !modifiers.ctrl {
                v.selected_rows.clear();
            }
            v.selected_rows.extend(start..=end);
        } else if modifiers.command || modifiers.ctrl {
            if !v.selected_rows.remove(&row_idx) {
                v.selected_rows.insert(row_idx);
            }
            v.anchor_row = Some(row_idx);
        } else {
            v.selected_rows.clear();
            v.selected_rows.insert(row_idx);
            v.anchor_row = Some(row_idx);
        }
    }

    /// Handles global keyboard shortcuts (`F1`, `Ctrl+T`, `Ctrl+1..3`, `Ctrl+Plus/Minus/0`) and row navigation.
    pub fn handle_keyboard_navigation(
        &mut self,
        ctx: &egui::Context,
        style_changed: &mut bool,
    ) -> bool {
        let mut need_recompute = false;

        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::F1)) {
            self.show_help = !self.show_help;
        }
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::O)) {
            self.open_file_dialog();
        }
        if self.view().view_df.is_some()
            && ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::E))
        {
            self.export_csv();
        }
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::T))
            && self.toggle_tags_on_selection()
        {
            need_recompute = true;
        }

        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::Minus)) {
            if self.adjust_font_size(-1.0) {
                *style_changed = true;
            }
        }
        if ctx.input_mut(|i| {
            i.consume_key(egui::Modifiers::COMMAND, egui::Key::Plus)
                || i.consume_key(egui::Modifiers::COMMAND, egui::Key::Equals)
        }) {
            if self.adjust_font_size(1.0) {
                *style_changed = true;
            }
        }
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::Num0)) {
            if self.reset_appearance_to_defaults() {
                *style_changed = true;
            }
        }
        if ctx.input_mut(|i| {
            i.consume_key(egui::Modifiers::COMMAND, egui::Key::Num1)
                || i.consume_key(egui::Modifiers::ALT, egui::Key::Num1)
        }) {
            self.switch_to_view(0);
        }
        if ctx.input_mut(|i| {
            i.consume_key(egui::Modifiers::COMMAND, egui::Key::Num2)
                || i.consume_key(egui::Modifiers::ALT, egui::Key::Num2)
        }) {
            self.switch_to_view(1);
        }
        if ctx.input_mut(|i| {
            i.consume_key(egui::Modifiers::COMMAND, egui::Key::Num3)
                || i.consume_key(egui::Modifiers::ALT, egui::Key::Num3)
        }) {
            self.switch_to_view(2);
        }

        if ctx.egui_wants_keyboard_input() {
            return need_recompute;
        }

        if self.raw_df.is_some()
            && self.file_open_error_modal.is_none()
            && self.tag_write_error_modal.is_none()
        {
            if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::V)) {
                if let Some(col_name) = self.hovered_grid_col.clone() {
                    if self.active_popup_col.as_deref() == Some(col_name.as_str()) {
                        self.active_popup_col = None;
                    } else {
                        self.populate_distinct_popup(&col_name);
                        self.active_popup_col = Some(col_name);
                    }
                    ctx.request_repaint();
                } else if self.active_popup_col.is_some() {
                    self.active_popup_col = None;
                    ctx.request_repaint();
                }
            }

            if self.active_popup_col.is_none()
                && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::G))
            {
                if let Some(col_name) = self.hovered_grid_col.clone() {
                    if let Some(pos) = self.view().group_by_cols.iter().position(|c| c == &col_name)
                    {
                        self.view_mut().group_by_cols.remove(pos);
                    } else {
                        self.view_mut().group_by_cols.push(col_name);
                    }
                    need_recompute = true;
                    ctx.request_repaint();
                }
            }
        }

        let num_rows = self.view().view_df.as_ref().map_or(0, |df| df.height());
        if num_rows == 0 {
            return need_recompute;
        }

        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::A)) {
            self.view_mut().selected_rows = (0..num_rows).collect();
            return need_recompute;
        }

        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Enter)) {
            let v = self.view_mut();
            if let Some(cur) = v.cursor_row {
                v.inspector_row = if v.inspector_row == Some(cur) {
                    None
                } else {
                    Some(cur)
                };
            }
            return need_recompute;
        }

        let max_h_scroll = self
            .visible_columns
            .len()
            .saturating_sub(self.frozen_data_cols + 1);
        ctx.input(|i| {
            if i.key_pressed(egui::Key::ArrowRight) && self.h_scroll_col < max_h_scroll {
                self.h_scroll_col += 1;
                self.layout_epoch = self.layout_epoch.wrapping_add(1);
            } else if i.key_pressed(egui::Key::ArrowLeft) && self.h_scroll_col > 0 {
                self.h_scroll_col -= 1;
                self.layout_epoch = self.layout_epoch.wrapping_add(1);
            }
        });

        let cur = self.view().cursor_row.unwrap_or(0).min(num_rows - 1);
        let shift_held = ctx.input(|i| i.modifiers.shift);
        let next_row = ctx.input(|i| {
            if i.key_pressed(egui::Key::ArrowDown) {
                Some((cur + 1).min(num_rows - 1))
            } else if i.key_pressed(egui::Key::ArrowUp) {
                Some(cur.saturating_sub(1))
            } else if i.key_pressed(egui::Key::PageDown) {
                Some((cur + 30).min(num_rows - 1))
            } else if i.key_pressed(egui::Key::PageUp) {
                Some(cur.saturating_sub(30))
            } else if i.key_pressed(egui::Key::Home) {
                Some(0)
            } else if i.key_pressed(egui::Key::End) {
                Some(num_rows - 1)
            } else {
                None
            }
        });

        if let Some(target) = next_row {
            self.scroll_to_row = Some(target);
            let v = self.view_mut();
            v.cursor_row = Some(target);

            if shift_held {
                let anchor = v.anchor_row.unwrap_or(cur);
                v.anchor_row = Some(anchor);
                let (start, end) = if anchor <= target {
                    (anchor, target)
                } else {
                    (target, anchor)
                };
                v.selected_rows.clear();
                v.selected_rows.extend(start..=end);
            } else {
                v.selected_rows.clear();
                v.selected_rows.insert(target);
                v.anchor_row = Some(target);
            }

            if v.inspector_row.is_some() {
                v.inspector_row = Some(target);
            }
        }

        need_recompute
    }
}

// ============================================================================
// 3. MODULAR UI RENDERING FUNCTIONS
// ============================================================================

impl TimelineApp {
    /// Renders the top control toolbar (`Main` menu, `View1..3`, `Regex:`, `Tagged`, `TS Norm`, `Pretty`, `Locked`, `Hidden`, `Reset Filters`, `Reset Layout`, `Settings` menu, `Help`).
    pub fn render_top_toolbar(&mut self, ui: &mut egui::Ui, actions: &mut UiActions) {
        let active_col = self.active_filter_color();
        let has_view_df = self.view().view_df.is_some();

        ui.horizontal_wrapped(|ui| {
            let main_label = if self.tags_working_dir.is_some() {
                RichText::new("Main*").color(active_col).strong()
            } else {
                RichText::new("Main").strong()
            };
            ui.menu_button(main_label, |ui| {
                ui.set_min_width(245.0);
                if ui
                    .button("Open... (Ctrl+O)")
                    .on_hover_text("Open a CSV, TSV, or JSONL/NDJSON forensic timeline")
                    .clicked()
                {
                    ui.close();
                    self.open_file_dialog();
                }

                if ui
                    .add_enabled(has_view_df, egui::Button::new("Export... (Ctrl+E)"))
                    .on_hover_text(
                        "Export active view's filtered rows and visible columns to <filename>_export.csv",
                    )
                    .clicked()
                {
                    ui.close();
                    self.export_csv();
                }

                ui.separator();

                let tag_dir_label = if self.tags_working_dir.is_some() {
                    RichText::new("Tag Dir*").color(active_col).strong()
                } else {
                    RichText::new("Tag Dir")
                };
                ui.menu_button(tag_dir_label, |ui| {
                    ui.set_min_width(260.0);
                    ui.label(
                        RichText::new("Working folder for saving .ostabex_tags files:").weak(),
                    );
                    if let Some(dir) = &self.tags_working_dir {
                        ui.colored_label(active_col, format!("Active: {}", dir.display()));
                    } else {
                        ui.weak("Default: Same folder as the opened CSV/TSV/JSONL file");
                    }
                    if let Some(sidecar) = self.tags_sidecar_path() {
                        ui.weak(format!("Target file: {}", sidecar.display()));
                    }
                    ui.separator();
                    if ui.button("Select Working Folder...").clicked() {
                        self.select_tags_working_folder();
                        ui.close();
                    }
                    if self.tags_working_dir.is_some()
                        && ui.button("Reset to Default (CSV Folder)").clicked()
                    {
                        self.tags_working_dir = None;
                        self.tag_write_warned = false;
                        self.log_info("Reset tags working folder to default CSV folder.");
                        self.status_msg =
                            "Tags working folder reset to default CSV folder.".to_string();
                        ui.close();
                    }
                });

                if ui
                    .add_enabled(has_view_df, egui::Button::new("Load Tags..."))
                    .on_hover_text(
                        "Apply an external .ostabex_tags file to the current timeline (verifies row numbers are within bounds)",
                    )
                    .clicked()
                {
                    ui.close();
                    if self.apply_external_tag_file() {
                        actions.trigger_recompute = true;
                    }
                }

                ui.separator();

                if ui
                    .add_enabled(
                        has_view_df,
                        egui::Button::new("Hide Empty / Same-Value Columns"),
                    )
                    .on_hover_text(
                        "Hide all visible columns that are completely empty or contain the exact same value across the active view",
                    )
                    .clicked()
                {
                    actions.hide_empty_or_constant_cols = true;
                    ui.close();
                }
            });

            ui.separator();

            for v_idx in 0..NUM_VIEWS {
                let is_active = self.active_view == v_idx;
                let has_filters = self.views[v_idx].has_active_filters();
                let label_str = if has_filters {
                    format!("View{}*", v_idx + 1)
                } else {
                    format!("View{}", v_idx + 1)
                };
                let label_text = if has_filters {
                    RichText::new(label_str).color(active_col).strong()
                } else if is_active {
                    RichText::new(label_str).strong()
                } else {
                    RichText::new(label_str)
                };
                if ui
                    .selectable_label(is_active, label_text)
                    .on_hover_text(format!(
                        "Switch to View {} (Ctrl+{} or Alt+{}) — independent filters, regex, time slicer, TS Norm, Pretty, and grouping; Tags & column layouts are shared globally",
                        v_idx + 1,
                        v_idx + 1,
                        v_idx + 1
                    ))
                    .clicked()
                {
                    self.switch_to_view(v_idx);
                }
            }

            ui.separator();

            let has_global_regex = !self.view().global_search.trim().is_empty();
            if has_global_regex {
                ui.label(RichText::new("Regex:*").color(active_col).strong());
            } else {
                ui.label("Regex:");
            }
            let regex_tooltip = if self.global_regex_debounce_ms == 0 {
                "Case-insensitive regex search across visible columns and tagged comments (auto-search disabled: press Enter to run)".to_string()
            } else {
                format!(
                    "Case-insensitive regex search across visible columns and tagged comments (waits {} ms after typing or press Enter)",
                    self.global_regex_debounce_ms
                )
            };
            let regex_resp = ui
                .add(
                    egui::TextEdit::singleline(&mut self.view_mut().global_search)
                        .desired_width(135.0),
                )
                .on_hover_text(regex_tooltip);
            if regex_resp.changed() {
                actions.schedule_global_regex_debounce = true;
            }
            if regex_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                self.pending_debounce_until = None;
                actions.schedule_global_regex_debounce = false;
                actions.trigger_recompute = true;
            }

            let only_tagged = self.view().only_show_tagged;
            let tagged_label = if only_tagged {
                RichText::new(format!("Tagged ({})*", self.tagged_rows.len()))
                    .color(active_col)
                    .strong()
            } else {
                RichText::new(format!("Tagged ({})", self.tagged_rows.len()))
            };
            if ui
                .selectable_label(only_tagged, tagged_label)
                .on_hover_text("Press Ctrl+T to tag/untag selected rows (saved in file folder or Tag Dir)")
                .clicked()
            {
                self.view_mut().only_show_tagged = !only_tagged;
                actions.trigger_recompute = true;
            }

            let norm_ts = self.view().normalize_ts;
            if ui
                .selectable_label(norm_ts, "TS Norm")
                .on_hover_text(
                    "Normalize recognized timestamp columns to YYYY-MM-DD HH:MM:SS (converts explicit non-UTC offsets to UTC; never applies local OS timezone)",
                )
                .clicked()
            {
                self.view_mut().normalize_ts = !norm_ts;
            }
            let show_ms = self.view().show_ts_ms;
            if self.view().normalize_ts {
                if ui
                    .selectable_label(show_ms, ".ms")
                    .on_hover_text("Include milliseconds (.SSS) when TS Norm is active")
                    .clicked()
                {
                    self.view_mut().show_ts_ms = !show_ms;
                }
                let year_last_order = self
                    .timestamp_columns
                    .values()
                    .copied()
                    .find(|&o| o != TsDateOrder::YearFirstOrEpoch);
                if let Some(cur_order) = year_last_order {
                    let order_label = if cur_order == TsDateOrder::MonthFirst {
                        "MDY"
                    } else {
                        "DMY"
                    };
                    if ui
                        .button(order_label)
                        .on_hover_text(
                            "Year-last date order (DD/MM/YYYY vs MM/DD/YYYY): auto-detected across timeline; click to flip DMY / MDY",
                        )
                        .clicked()
                    {
                        let next_order = if cur_order == TsDateOrder::MonthFirst {
                            TsDateOrder::DayFirst
                        } else {
                            TsDateOrder::MonthFirst
                        };
                        for ord in self.timestamp_columns.values_mut() {
                            if *ord != TsDateOrder::YearFirstOrEpoch {
                                *ord = next_order;
                            }
                        }
                        for (idx, slot) in self.views.iter_mut().enumerate() {
                            if idx != self.active_view {
                                slot.dirty = true;
                            }
                        }
                        actions.trigger_recompute = true;
                    }
                }
            }

            let inspector_pretty = self.view().inspector_pretty;
            let pp_label = if inspector_pretty {
                RichText::new("Pretty: ON").color(active_col).strong()
            } else {
                RichText::new("Pretty: OFF").color(Color32::GRAY)
            };
            if ui
                .button(pp_label)
                .on_hover_text("Click to enable/disable DFIR Pretty-Print in the Row Inspector for this View")
                .clicked()
            {
                self.view_mut().inspector_pretty = !inspector_pretty;
            }

            ui.separator();

            let lock_label = if self.frozen_data_cols == 0 || self.visible_columns.is_empty() {
                "Locked: TAG".to_string()
            } else {
                let idx = (self.frozen_data_cols - 1).min(self.visible_columns.len() - 1);
                format!("Locked: {}", self.visible_columns[idx])
            };

            ui.menu_button(lock_label, |ui| {
                ui.label(RichText::new("Select column to lock horizontal scroll:").weak());
                ui.separator();
                if ui
                    .selectable_label(self.frozen_data_cols == 0, "None (Only TAG Column Fixed)")
                    .clicked()
                {
                    actions.new_frozen_count = Some(0);
                    ui.close();
                }
                ui.separator();
                egui::ScrollArea::vertical()
                    .max_height(380.0)
                    .show(ui, |ui| {
                        for (idx, col_name) in self.visible_columns.iter().enumerate() {
                            let prefix = if idx < self.frozen_data_cols {
                                "[L]"
                            } else {
                                "   "
                            };
                            if ui
                                .selectable_label(
                                    self.frozen_data_cols == idx + 1,
                                    format!("{} {}. {}", prefix, idx + 1, col_name),
                                )
                                .clicked()
                            {
                                actions.new_frozen_count = Some(idx + 1);
                                ui.close();
                            }
                        }
                    });
            });

            ui.menu_button(format!("Hidden ({})", self.hidden_columns.len()), |ui| {
                if self.hidden_columns.is_empty() {
                    ui.weak("No hidden columns.\nTip: Drag any column header UP to hide it!");
                } else {
                    if ui.button("Restore All Columns").clicked() {
                        let hidden = std::mem::take(&mut self.hidden_columns);
                        self.visible_columns.extend(hidden);
                        self.layout_epoch = self.layout_epoch.wrapping_add(1);
                        self.save_view_settings();
                        self.mark_views_with_global_search_dirty(actions);
                        ui.close();
                    }
                    ui.separator();
                    let mut restore_idx = None;
                    egui::ScrollArea::vertical()
                        .max_height(380.0)
                        .show(ui, |ui| {
                            for (i, hcol) in self.hidden_columns.iter().enumerate() {
                                if ui.button(format!("+ Restore '{}'", hcol)).clicked() {
                                    restore_idx = Some(i);
                                }
                            }
                        });
                    if let Some(idx) = restore_idx {
                        let restored = self.hidden_columns.remove(idx);
                        self.visible_columns.push(restored);
                        self.layout_epoch = self.layout_epoch.wrapping_add(1);
                        self.save_view_settings();
                        self.mark_views_with_global_search_dirty(actions);
                    }
                }
            });

            let filters_active = self.view().has_active_filters();
            let reset_filter_btn = if filters_active {
                let (bg, fg) = if self.dark_mode {
                    (Color32::from_rgb(35, 130, 65), Color32::WHITE)
                } else {
                    (Color32::from_rgb(40, 155, 75), Color32::WHITE)
                };
                egui::Button::new(RichText::new("Reset Filters *").color(fg).strong()).fill(bg)
            } else {
                egui::Button::new("Reset Filters")
            };

            if ui
                .add(reset_filter_btn)
                .on_hover_text(if filters_active {
                    "Active filters are applied to this view! Click to clear all filters."
                } else {
                    "No filters currently active"
                })
                .clicked()
            {
                let v = self.view_mut();
                v.column_filters.clear();
                v.global_search.clear();
                v.time_from.clear();
                v.time_to.clear();
                v.group_by_cols.clear();
                v.sort_col = None;
                v.only_show_tagged = false;
                self.active_popup_col = None;
                self.pending_debounce_until = None;
                self.unapplied_filter_edits = false;
                actions.trigger_recompute = true;
            }

            if ui.button("Reset Layout").clicked() && !self.all_columns.is_empty() {
                self.visible_columns = self.all_columns.clone();
                self.hidden_columns.clear();
                self.frozen_data_cols = 1.min(self.visible_columns.len());
                self.h_scroll_col = 0;
                for c in &self.all_columns {
                    self.column_widths.insert(c.clone(), 185.0);
                }
                self.layout_epoch = self.layout_epoch.wrapping_add(1);
                self.save_view_settings();
                self.mark_views_with_global_search_dirty(actions);
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button(RichText::new("Help (F1)").strong()).clicked() {
                    self.show_help = !self.show_help;
                }

                let has_warn_or_err = self
                    .app_logs
                    .iter()
                    .any(|e| e.contains("[ERROR]") || e.contains("[WARN]"));
                let settings_label = if has_warn_or_err {
                    RichText::new("Settings*")
                        .color(Color32::from_rgb(245, 185, 70))
                        .strong()
                } else {
                    RichText::new("Settings")
                };

                ui.menu_button(settings_label, |ui| {
                    ui.set_min_width(305.0);
                    ui.label(RichText::new("Appearance").strong());

                    let theme_btn = if self.dark_mode {
                        "Theme: Dark (click for Light)"
                    } else {
                        "Theme: Light (click for Dark)"
                    };
                    if ui.button(theme_btn).clicked() {
                        self.dark_mode = !self.dark_mode;
                        actions.style_changed = true;
                        actions.save_config = true;
                    }

                    ui.horizontal(|ui| {
                        ui.label("Font (pt):");
                        for &sz in &FONT_SIZE_OPTIONS {
                            let is_cur = (self.font_size - sz).abs() < 0.1;
                            let is_def = (sz - DEFAULT_FONT_SIZE).abs() < 0.1;
                            let txt = if is_def {
                                format!("{:.0}*", sz)
                            } else {
                                format!("{:.0}", sz)
                            };
                            if ui
                                .selectable_label(is_cur, txt)
                                .on_hover_text(if is_def {
                                    "13pt (Default)"
                                } else {
                                    "Set application font size"
                                })
                                .clicked()
                                && !is_cur
                            {
                                self.font_size = sz;
                                actions.style_changed = true;
                                actions.save_config = true;
                            }
                        }
                    });

                    ui.separator();
                    ui.label(RichText::new("Search Auto-Run Delay (0 = Enter only)").strong());

                    // 1. Global Regex Debounce (0..=5000 ms, 100 ms step)
                    let global_desc = if self.global_regex_debounce_ms == 0 {
                        "Off (press Enter)".to_string()
                    } else {
                        format!("{} ms", self.global_regex_debounce_ms)
                    };
                    ui.horizontal(|ui| {
                        ui.label("Global Regex:");
                        ui.strong(global_desc);
                    });
                    ui.horizontal(|ui| {
                        if ui
                            .small_button("-100")
                            .on_hover_text("Decrease Global Regex delay by 100 ms")
                            .clicked()
                        {
                            self.global_regex_debounce_ms =
                                self.global_regex_debounce_ms.saturating_sub(DEBOUNCE_STEP_MS);
                            actions.save_config = true;
                        }
                        let mut gms = self.global_regex_debounce_ms;
                        if ui
                            .add(
                                egui::Slider::new(&mut gms, 0..=MAX_DEBOUNCE_MS)
                                    .step_by(DEBOUNCE_STEP_MS as f64)
                                    .show_value(false),
                            )
                            .changed()
                        {
                            self.global_regex_debounce_ms = quantize_debounce_ms(gms);
                            actions.save_config = true;
                        }
                        if ui
                            .small_button("+100")
                            .on_hover_text("Increase Global Regex delay by 100 ms (max 5000 ms)")
                            .clicked()
                        {
                            self.global_regex_debounce_ms = (self.global_regex_debounce_ms
                                + DEBOUNCE_STEP_MS)
                                .min(MAX_DEBOUNCE_MS);
                            actions.save_config = true;
                        }
                    });

                    ui.add_space(2.0);

                    // 2. Column Filters Debounce (0..=5000 ms, 100 ms step — 1 setting for all columns)
                    let col_desc = if self.col_filter_debounce_ms == 0 {
                        "Off (press Enter)".to_string()
                    } else {
                        format!("{} ms", self.col_filter_debounce_ms)
                    };
                    ui.horizontal(|ui| {
                        ui.label("Column Regex/Filters:");
                        ui.strong(col_desc);
                    });
                    ui.horizontal(|ui| {
                        if ui
                            .small_button("-100")
                            .on_hover_text("Decrease Column Filter delay by 100 ms")
                            .clicked()
                        {
                            self.col_filter_debounce_ms =
                                self.col_filter_debounce_ms.saturating_sub(DEBOUNCE_STEP_MS);
                            actions.save_config = true;
                        }
                        let mut cms = self.col_filter_debounce_ms;
                        if ui
                            .add(
                                egui::Slider::new(&mut cms, 0..=MAX_DEBOUNCE_MS)
                                    .step_by(DEBOUNCE_STEP_MS as f64)
                                    .show_value(false),
                            )
                            .changed()
                        {
                            self.col_filter_debounce_ms = quantize_debounce_ms(cms);
                            actions.save_config = true;
                        }
                        if ui
                            .small_button("+100")
                            .on_hover_text("Increase Column Filter delay by 100 ms (max 5000 ms)")
                            .clicked()
                        {
                            self.col_filter_debounce_ms = (self.col_filter_debounce_ms
                                + DEBOUNCE_STEP_MS)
                                .min(MAX_DEBOUNCE_MS);
                            actions.save_config = true;
                        }
                    });

                    ui.weak("0 ms disables live search while typing; press Enter to run.");
                    ui.separator();

                    let logs_text = format!("Logs ({})", self.app_logs.len());
                    let logs_rich = if has_warn_or_err {
                        RichText::new(logs_text)
                            .color(Color32::from_rgb(245, 185, 70))
                            .strong()
                    } else {
                        RichText::new(logs_text)
                    };
                    if ui
                        .button(logs_rich)
                        .on_hover_text(
                            "Open bounded in-memory warning/error log buffer (max 200 entries)",
                        )
                        .clicked()
                    {
                        self.show_logs = !self.show_logs;
                        ui.close();
                    }

                    if ui
                        .button("Reset UI (Ctrl+0)")
                        .on_hover_text(
                            "Reset font size (13pt), theme (Dark), and search delays (1000ms / 100ms) to defaults",
                        )
                        .clicked()
                        && self.reset_appearance_to_defaults()
                    {
                        actions.style_changed = true;
                        actions.save_config = true;
                    }
                });
            });
        });
    }

    /// Renders the Time Slicer bar (`Time Slicer:`, `From (>=):`, `To (<=):`, `Clear Time`).
    pub fn render_time_slicer_bar(&mut self, ui: &mut egui::Ui, actions: &mut UiActions) {
        if self.all_columns.is_empty() {
            return;
        }
        let active_col = self.active_filter_color();
        let has_from = !self.view().time_from.trim().is_empty();
        let has_to = !self.view().time_to.trim().is_empty();
        let time_filter_active = has_from || has_to;

        ui.horizontal(|ui| {
            if time_filter_active {
                ui.label(RichText::new("Time Slicer:*").color(active_col).strong());
            } else {
                ui.label(RichText::new("Time Slicer:").strong());
            }

            let cur_time_col = self.view().time_col.clone();
            egui::ComboBox::from_id_salt("time_col_selector")
                .selected_text(if cur_time_col.is_empty() {
                    "(Select Time Column)"
                } else {
                    &cur_time_col
                })
                .show_ui(ui, |ui| {
                    egui::ScrollArea::vertical().max_height(350.0).show(ui, |ui| {
                        for c in &self.all_columns {
                            if ui
                                .selectable_value(&mut self.views[self.active_view].time_col, c.clone(), c)
                                .changed()
                            {
                                actions.trigger_recompute = true;
                            }
                        }
                    });
                });

            if has_from {
                ui.label(RichText::new("From (>=):*").color(active_col).strong());
            } else {
                ui.label("From (>=):");
            }
            let from_resp = ui.add(
                egui::TextEdit::singleline(&mut self.view_mut().time_from)
                    .hint_text("YYYY-MM-DD HH:MM:SS")
                    .desired_width(165.0),
            );
            if from_resp.changed() {
                actions.schedule_debounced_recompute = true;
            }
            if from_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                self.pending_debounce_until = None;
                actions.schedule_debounced_recompute = false;
                actions.trigger_recompute = true;
            }

            if has_to {
                ui.label(RichText::new("To (<=):*").color(active_col).strong());
            } else {
                ui.label("To (<=):");
            }
            let to_resp = ui.add(
                egui::TextEdit::singleline(&mut self.view_mut().time_to)
                    .hint_text("YYYY-MM-DD HH:MM:SS")
                    .desired_width(165.0),
            );
            if to_resp.changed() {
                actions.schedule_debounced_recompute = true;
            }
            if to_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                self.pending_debounce_until = None;
                actions.schedule_debounced_recompute = false;
                actions.trigger_recompute = true;
            }

            if time_filter_active
                && ui
                    .add(egui::Button::new(
                        RichText::new("Clear Time").color(active_col).strong(),
                    ))
                    .clicked()
            {
                let v = self.view_mut();
                v.time_from.clear();
                v.time_to.clear();
                actions.trigger_recompute = true;
            }
        });
    }

    /// Renders the Group-By chip bar showing active grouped columns or usage hints.
    pub fn render_group_by_bar(&mut self, ui: &mut egui::Ui, actions: &mut UiActions) {
        ui.horizontal(|ui| {
            ui.label("Group By:");
            if self.view().group_by_cols.is_empty() {
                ui.weak(
                    "Drag Header UP: Hide Column | Right-Click Cell/Inspector: Copy/Filter/Exclude | Double-Click Row: Inspector | Ctrl+T: Tag",
                );
            } else {
                let mut remove_idx = None;
                for (i, c) in self.view().group_by_cols.iter().enumerate() {
                    if ui.button(format!("{} [x]", c)).clicked() {
                        remove_idx = Some(i);
                    }
                }
                if let Some(i) = remove_idx {
                    self.view_mut().group_by_cols.remove(i);
                    actions.trigger_recompute = true;
                }
            }
        });
    }

    /// Renders the bottom status bar with horizontal scroll controls, row counts, and selection count.
    pub fn render_bottom_status_bar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::bottom("bottom_panel").show(ui, |ui| {
            ui.horizontal(|ui| {
                let frozen_count = self.frozen_data_cols.min(self.visible_columns.len());
                let scrollable_count = self.visible_columns.len().saturating_sub(frozen_count);
                if scrollable_count > 1 {
                    let max_offset = scrollable_count - 1;
                    let mut offset = self.h_scroll_col.min(max_offset);
                    ui.label(RichText::new("Horizontal Scroll:").strong());
                    if ui.small_button("|<").clicked() {
                        offset = 0;
                    }
                    if ui.small_button("<").clicked() {
                        offset = offset.saturating_sub(1);
                    }
                    if ui
                        .add(egui::Slider::new(&mut offset, 0..=max_offset).show_value(false))
                        .changed()
                    {
                        self.h_scroll_col = offset;
                        self.layout_epoch = self.layout_epoch.wrapping_add(1);
                    }
                    if ui.small_button(">").clicked() {
                        offset = (offset + 1).min(max_offset);
                    }
                    if let Some(first_sc_col) = self.visible_columns.get(frozen_count + offset) {
                        ui.weak(format!(
                            "(Col {}/{} — '{}')",
                            frozen_count + offset + 1,
                            self.visible_columns.len(),
                            first_sc_col
                        ));
                    }
                    if offset != self.h_scroll_col {
                        self.h_scroll_col = offset;
                        self.layout_epoch = self.layout_epoch.wrapping_add(1);
                    }
                    ui.separator();
                }

                ui.label(&self.status_msg);
                let sel_len = self.view().selected_rows.len();
                if sel_len > 0 {
                    ui.separator();
                    let sel_color = if self.dark_mode {
                        Color32::from_rgb(130, 200, 255)
                    } else {
                        Color32::from_rgb(0, 90, 180)
                    };
                    ui.colored_label(sel_color, format!("Selected: {} (Ctrl+T to tag)", sel_len));
                }
            });
        });
    }

    /// Renders the floating `Logs (N)` window displaying the 200-entry ring buffer.
    pub fn render_logs_window(&mut self, ctx: &egui::Context) {
        if !self.show_logs {
            return;
        }
        let mut open = true;
        egui::Window::new(format!(
            "Application Logs ({}/{} max in-memory entries)",
            self.app_logs.len(),
            MAX_LOG_ENTRIES
        ))
        .open(&mut open)
        .collapsible(false)
        .resizable(true)
        .default_width(640.0)
        .default_height(360.0)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                if ui.button("Copy All Logs").clicked() {
                    let all_text: String = self
                        .app_logs
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("\n");
                    ctx.copy_text(all_text);
                }
                if ui.button("Clear Logs").clicked() {
                    self.app_logs.clear();
                }
                ui.weak(format!("(Ring buffer capped at {} entries)", MAX_LOG_ENTRIES));
            });
            ui.separator();
            egui::ScrollArea::vertical()
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    if self.app_logs.is_empty() {
                        ui.weak("No warnings or events logged.");
                    } else {
                        for entry in &self.app_logs {
                            let color = if entry.contains("[ERROR]") {
                                Color32::from_rgb(255, 95, 95)
                            } else if entry.contains("[WARN]") {
                                Color32::from_rgb(245, 185, 70)
                            } else if self.dark_mode {
                                Color32::from_gray(210)
                            } else {
                                Color32::from_gray(40)
                            };
                            ui.colored_label(color, entry);
                        }
                    }
                });
        });
        if !open {
            self.show_logs = false;
        }
    }

    /// Renders the warning modal when saving `.ostabex_tags` fails, offering to pick a Working Folder.
    pub fn render_tag_write_warning_modal(&mut self, ctx: &egui::Context) {
        let Some(msg) = self.tag_write_error_modal.clone() else {
            return;
        };
        let mut close_clicked = false;
        let mut pick_folder_clicked = false;
        egui::Window::new("Tag File Write Warning")
            .collapsible(false)
            .resizable(false)
            .default_width(460.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(&msg);
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.button("Select Working Folder for Tags...").clicked() {
                        pick_folder_clicked = true;
                    }
                    if ui.button("Ignore Further Write Errors").clicked() {
                        close_clicked = true;
                    }
                });
            });
        if pick_folder_clicked {
            self.select_tags_working_folder();
        } else if close_clicked {
            self.tag_write_error_modal = None;
        }
    }

    /// Renders the error modal when an invalid/binary file or mismatched tag file is rejected.
    pub fn render_file_open_error_modal(&mut self, ctx: &egui::Context) {
        let Some(msg) = self.file_open_error_modal.clone() else {
            return;
        };
        let mut close_clicked = false;
        egui::Window::new("Invalid or Unsupported File Format")
            .collapsible(false)
            .resizable(false)
            .default_width(460.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(&msg);
                ui.add_space(10.0);
                ui.vertical_centered(|ui| {
                    if ui.button("OK").clicked() {
                        close_clicked = true;
                    }
                });
            });
        if close_clicked {
            self.file_open_error_modal = None;
        }
    }

    /// Renders the `F1` Help & Shortcuts modal window.
    pub fn render_help_modal(&mut self, ctx: &egui::Context) {
        if !self.show_help {
            return;
        }
        let mut open = true;
        let accent = if self.dark_mode {
            Color32::LIGHT_BLUE
        } else {
            Color32::from_rgb(0, 90, 175)
        };
        egui::Window::new(format!("{} {} — Help & Shortcuts", APP_NAME, APP_VERSION))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(570.0)
            .show(ctx, |ui| {
                ui.heading(format!("{} {}", APP_NAME, APP_VERSION));
                ui.label("ostabex - Open Source TABular EXplorer");
                ui.separator();

                ui.label(RichText::new("Keyboard Shortcuts & CLI").strong().color(accent));
                egui::Grid::new("help_kb_grid")
                    .striped(true)
                    .num_columns(2)
                    .show(ui, |ui| {
                        ui.strong("ostabex <file.csv | file.jsonl>");
                        ui.label("Launch directly from terminal or OS file association");
                        ui.end_row();
                        ui.strong("Drag & Drop File");
                        ui.label("Drop any CSV, TSV, or JSONL onto the window to open it");
                        ui.end_row();
                        ui.strong("Ctrl + O / Ctrl + E");
                        ui.label("Open timeline file / Export active view (<filename>_export.csv)");
                        ui.end_row();
                        ui.strong("Up / Down / PgUp / PgDn / Home / End");
                        ui.label("Navigate rows (Hold Shift to select range; syncs Inspector live)");
                        ui.end_row();
                        ui.strong("Left / Right or Shift + MouseWheel");
                        ui.label(
                            "Scroll unfrozen columns horizontally while locked columns stay fixed",
                        );
                        ui.end_row();
                        ui.strong("Ctrl + Plus / Ctrl + Minus");
                        ui.label("Increase or decrease font size (10pt – 16pt)");
                        ui.end_row();
                        ui.strong("Ctrl + 0");
                        ui.label("Reset font size (13pt) AND theme/colors (Dark) to default");
                        ui.end_row();
                        ui.strong("Right-Click Any Cell or Inspector Field");
                        ui.label("Copy value, Filter == value, Exclude !~ value, or Global Search");
                        ui.end_row();
                        ui.strong("Ctrl + 1 / 2 / 3 (or Alt + 1 / 2 / 3)");
                        ui.label(
                            "Switch between View1, View2, and View3 (independent filters/grouping; global tags & columns)",
                        );
                        ui.end_row();
                        ui.strong("Ctrl + T");
                        ui.label(
                            "Tag / Untag selected rows (edit 512-char comment in Inspector; saved in <file>.ostabex_tags or Tag Dir)",
                        );
                        ui.end_row();
                        ui.strong("v / g (with mouse over a column)");
                        ui.label(
                            "Press 'v' to open/close Unique Values popup, or 'g' to toggle Group-By on the hovered column",
                        );
                        ui.end_row();
                        ui.strong("Enter or Double-Click Row");
                        ui.label(
                            "Open Row Inspector (shows TAG Comment if tagged + ALL columns including hidden ones)",
                        );
                        ui.end_row();
                        ui.strong("F1");
                        ui.label("Toggle this Help dialog");
                        ui.end_row();
                    });

                ui.add_space(8.0);
                ui.label(
                    RichText::new("Toolbar, Views & Column Gestures")
                        .strong()
                        .color(accent),
                );
                egui::Grid::new("help_mouse_grid")
                    .striped(true)
                    .num_columns(2)
                    .show(ui, |ui| {
                        ui.strong("Top Menu 'Main'");
                        ui.label(
                            "Open, Export, Tag Dir, Load Tags, and 'Hide Empty / Same-Value Columns'",
                        );
                        ui.end_row();
                        ui.strong("Top Menu 'Settings'");
                        ui.label(
                            "Theme, Font (10–16pt), Global & Column search delays (0–5000ms; 0 = Enter only), Logs, and Reset UI",
                        );
                        ui.end_row();
                        ui.strong("Top Menu 'View1' / 'View2' / 'View3'");
                        ui.label(
                            "Switch between 3 independent filter/time/grouping views while sharing global tags & column layout",
                        );
                        ui.end_row();
                        ui.strong("Top Menu 'Locked: ...'");
                        ui.label("Scrollable dropdown to lock horizontal scrolling at any visible column");
                        ui.end_row();
                        ui.strong("Top Menu 'TS Norm' / '.ms' / 'DMY|MDY'");
                        ui.label(
                            "Normalize ISO, DD/MM/YYYY, MM/DD/YYYY & epoch [TS] columns to UTC YYYY-MM-DD HH:MM:SS (click DMY/MDY to flip slash date order)",
                        );
                        ui.end_row();
                        ui.strong("Single-Click Header ([TS] / [#])");
                        ui.label(
                            "Sort column ([TS] sorts chronologically; [#] & Grouped Summary sort numerically)",
                        );
                        ui.end_row();
                        ui.strong("Double-Click Column Header");
                        ui.label("Auto-fit column width to longest visible data");
                        ui.end_row();
                        ui.strong("Drag Column Header UP (> 35px)");
                        ui.label("Hide column from main grid (still visible in Row Inspector)");
                        ui.end_row();
                        ui.strong("Drag Header Left / Right");
                        ui.label("Move / reorder column position");
                        ui.end_row();
                        ui.strong("Click [v] / [G] (or press v / g)");
                        ui.label(
                            "Filter/Export unique values ([v] / 'v', use 'Export' to save list) or group by column ([G] / 'g')",
                        );
                        ui.end_row();
                    });
            });
        if !open {
            self.show_help = false;
        }
    }

    /// Renders the `[v]` distinct-value checkbox filter window for a column.
    pub fn render_distinct_popup(&mut self, ctx: &egui::Context, actions: &mut UiActions) {
        let Some(popup_col) = self.active_popup_col.clone() else {
            return;
        };
        let mut is_open = true;
        let mut export_clicked = false;
        egui::Window::new(format!("Filter Values (Current View): {}", popup_col))
            .open(&mut is_open)
            .collapsible(false)
            .resizable(true)
            .default_width(350.0)
            .default_height(430.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Search values:");
                    ui.text_edit_singleline(&mut self.popup_search);
                });

                let search_lower = self.popup_search.to_lowercase();
                let distinct_vals = &self.popup_distinct_vals;
                let entry = self.views[self.active_view]
                    .column_filters
                    .entry(popup_col.clone())
                    .or_default();

                ui.horizontal(|ui| {
                    if ui.button("Select All Listed").clicked() {
                        for (val, _) in distinct_vals {
                            if search_lower.is_empty()
                                || val.to_lowercase().contains(&search_lower)
                            {
                                entry.selected_values.insert(val.clone());
                            }
                        }
                        actions.trigger_recompute = true;
                    }
                    if ui.button("Clear All").clicked() {
                        entry.selected_values.clear();
                        actions.trigger_recompute = true;
                    }
                    if ui
                        .button("Export")
                        .on_hover_text(
                            "Export all matching unique values (without counters) to a file",
                        )
                        .clicked()
                    {
                        export_clicked = true;
                    }
                });
                ui.separator();

                egui::ScrollArea::vertical().max_height(310.0).show(ui, |ui| {
                    for (val, count) in distinct_vals {
                        if !search_lower.is_empty() && !val.to_lowercase().contains(&search_lower)
                        {
                            continue;
                        }
                        let mut checked = entry.selected_values.contains(val);
                        let disp_val = formatter::shape_bidi_and_rtlo(val);
                        let label = if disp_val.is_empty() {
                            format!("(Blank / Empty)  [{}]", count)
                        } else {
                            format!("{}  [{}]", disp_val, count)
                        };
                        if ui.checkbox(&mut checked, label).changed() {
                            if checked {
                                entry.selected_values.insert(val.clone());
                            } else {
                                entry.selected_values.remove(val);
                            }
                            actions.trigger_recompute = true;
                        }
                    }
                });
            });

        if export_clicked {
            self.export_distinct_values(&popup_col);
        }

        if !is_open {
            self.active_popup_col = None;
        }
    }

    /// Attaches the right-click forensic context menu (Copy, Filter `==`, Exclude `!~`, Global Search) to a cell or field.
    pub fn attach_cell_context_menu(
        resp: &egui::Response,
        ctx: &egui::Context,
        col_name: &str,
        raw_val: &str,
        displayed_val: Option<&str>,
        actions: &mut UiActions,
    ) {
        resp.context_menu(|ui| {
            ui.label(RichText::new(col_name).strong());
            ui.separator();

            if let Some(pretty) = displayed_val {
                if pretty != raw_val {
                    if ui.button("Copy Displayed Value").clicked() {
                        ctx.copy_text(pretty.to_string());
                        ui.close();
                    }
                    if ui.button("Copy Raw Value").clicked() {
                        ctx.copy_text(raw_val.to_string());
                        ui.close();
                    }
                } else if ui.button("Copy Cell Value").clicked() {
                    ctx.copy_text(raw_val.to_string());
                    ui.close();
                }
            } else if ui.button("Copy Cell Value").clicked() {
                ctx.copy_text(raw_val.to_string());
                ui.close();
            }

            if ui.button(format!("Filter '{}' == Value", col_name)).clicked() {
                if raw_val.is_empty() {
                    actions.context_filter =
                        Some((col_name.to_string(), FilterOp::Regex, "^$".to_string()));
                } else {
                    actions.context_filter =
                        Some((col_name.to_string(), FilterOp::Equals, raw_val.to_string()));
                }
                ui.close();
            }
            if ui
                .button(format!("Exclude '{}' !~ Value", col_name))
                .clicked()
            {
                let pat = if raw_val.is_empty() {
                    "^$".to_string()
                } else {
                    escape_regex_literal(raw_val)
                };
                actions.context_filter =
                    Some((col_name.to_string(), FilterOp::NotContains, pat));
                ui.close();
            }
            if ui.button("Global Search This Value").clicked() {
                actions.context_global = Some(escape_regex_literal(raw_val));
                ui.close();
            }
        });
    }

    /// Renders the Row Inspector showing ALL columns (`self.all_columns`), even if hidden in the main grid.
    /// If pretty-print fails on any column of the inspected row, that column reverts to raw text and the
    /// Inspector's Pretty button becomes non-clickable and RED (only in the Inspector).
    pub fn render_row_inspector(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        actions: &mut UiActions,
    ) {
        let Some(row_idx) = self.view().inspector_row else {
            return;
        };
        let Some(df) = self.view().view_df.clone() else {
            return;
        };
        if row_idx >= df.height() {
            return;
        }

        let accent = if self.dark_mode {
            Color32::LIGHT_BLUE
        } else {
            Color32::from_rgb(0, 90, 175)
        };
        let pp_color = self.active_filter_color();
        let normalize_ts = self.view().normalize_ts;
        let show_ts_ms = self.view().show_ts_ms;
        let inspector_pretty = self.view().inspector_pretty;

        let row_id = df.row_id(row_idx).unwrap_or(row_idx as u32);
        let is_row_tagged = self.tagged_rows.contains_key(&row_id);

        // Pre-format visible fields first (in current grid column order), then hidden fields!
        struct PreparedField {
            col_name: String,
            raw_clean: String,
            formatted: String,
            is_multiline: bool,
            has_rtlo: bool,
            pretty_failed: bool,
        }

        let mut visible_fields = Vec::with_capacity(self.visible_columns.len());
        let mut hidden_fields = Vec::with_capacity(self.hidden_columns.len());
        let mut row_pretty_error: Option<String> = None;
        let mut new_pretty_log_entries: Vec<(String, String)> = Vec::new();

        let ordered_cols = self
            .visible_columns
            .iter()
            .map(|c| (c, false))
            .chain(self.hidden_columns.iter().map(|c| (c, true)));

        let raw_table = df.raw_table();
        for (col_name, is_hidden) in ordered_cols {
            let Some(col_series) = raw_table.column(col_name) else {
                continue;
            };
            let raw_clean = df.cell(col_series, row_idx).to_string();
            let mut pretty_failed = false;

            let pre_formatted = if let Some(&ts_order) = self
                .timestamp_columns
                .get(col_name)
                .filter(|_| normalize_ts)
            {
                formatter::normalize_timestamp_with_order(
                    &raw_clean,
                    show_ts_ms,
                    ts_order.prefers_day_first(),
                )
            } else if inspector_pretty {
                match formatter::try_pretty_print_dfir(&raw_clean) {
                    Ok(pretty_str) => pretty_str,
                    Err(err_reason) => {
                        pretty_failed = true;
                        if row_pretty_error.is_none() {
                            row_pretty_error =
                                Some(format!("Column '{}': {}", col_name, err_reason.clone()));
                        }
                        if !self
                            .logged_pretty_errors
                            .contains(&(row_id, col_name.clone()))
                        {
                            new_pretty_log_entries.push((col_name.clone(), err_reason));
                        }
                        // Revert back to raw string on exception/error!
                        raw_clean.clone()
                    }
                }
            } else {
                raw_clean.clone()
            };

            let formatted = formatter::shape_bidi_and_rtlo(&pre_formatted);
            let is_multiline = formatted.contains('\n');
            let has_rtlo = formatted.contains("[RTLO!]") || formatted.contains("[LTRO!]");

            let field = PreparedField {
                col_name: col_name.clone(),
                raw_clean,
                formatted,
                is_multiline,
                has_rtlo,
                pretty_failed,
            };
            if is_hidden {
                hidden_fields.push(field);
            } else {
                visible_fields.push(field);
            }
        }

        for (col_name, err_reason) in new_pretty_log_entries {
            if self.logged_pretty_errors.insert((row_id, col_name.clone())) {
                self.log_warn(format!(
                    "Pretty-print failed on Row #{} (ID {}), column '{}': {} (reverted to raw)",
                    row_idx + 1,
                    row_id,
                    col_name,
                    err_reason
                ));
            }
        }

        egui::Panel::right("row_inspector")
            .default_size(480.0)
            .resizable(true)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.heading(format!("Row #{}", row_idx + 1));
                    if is_row_tagged {
                        ui.label(RichText::new("[TAGGED]").color(pp_color).strong());
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Close [x]").clicked() {
                            self.view_mut().inspector_row = None;
                        }
                        if let Some(err_msg) = &row_pretty_error {
                            let err_btn = egui::Button::new(
                                RichText::new("Pretty: ERR")
                                    .color(Color32::WHITE)
                                    .strong(),
                            )
                            .fill(Color32::from_rgb(210, 45, 45));
                            ui.add_enabled(false, err_btn).on_disabled_hover_text(format!(
                                "Pretty-Print failed and reverted to raw display ({})",
                                err_msg
                            ));
                        } else {
                            let toggle_text = if inspector_pretty {
                                RichText::new("Pretty: ON").color(pp_color).strong()
                            } else {
                                RichText::new("Pretty: OFF").color(Color32::GRAY)
                            };
                            if ui
                                .button(toggle_text)
                                .on_hover_text(
                                    "Click to toggle Pretty-Print (extracts @Name=#text pairs, JSON, XML, PowerShell)",
                                )
                                .clicked()
                            {
                                self.view_mut().inspector_pretty = !inspector_pretty;
                            }
                        }
                    });
                });
                ui.separator();

                egui::ScrollArea::vertical().show(ui, |ui| {
                    // 1. If the row is tagged, display the editable Analyst Comment box first!
                    if let Some(existing_comment) = self.tagged_rows.get(&row_id).cloned() {
                        let mut comment_buf = existing_comment;
                        let char_count = comment_buf.chars().count();
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("TAG Comment").strong().color(pp_color));
                            ui.weak(format!("({}/{} chars)", char_count, MAX_TAG_COMMENT_CHARS));
                        });
                        let comment_resp = ui.add(
                            egui::TextEdit::multiline(&mut comment_buf)
                                .id_salt(("inspector_tag_comment", row_id))
                                .hint_text(
                                    "Write analyst comment for this tagged row (saved on 1 line in .ostabex_tags)...",
                                )
                                .desired_rows(3)
                                .desired_width(f32::INFINITY),
                        );
                        if comment_resp.changed() {
                            let clamped = persistence::truncate_tag_comment(&comment_buf);
                            self.tagged_rows.insert(row_id, clamped);
                            actions.tags_mutated = true;
                        }
                        ui.add_space(6.0);
                        ui.separator();
                        ui.add_space(4.0);
                    }

                    let render_field =
                        |ui: &mut egui::Ui, field: &PreparedField, actions: &mut UiActions| {
                            let header_resp = ui.horizontal(|ui| {
                                ui.label(RichText::new(&field.col_name).strong().color(accent));
                                if field.pretty_failed {
                                    ui.colored_label(
                                        Color32::from_rgb(235, 70, 70),
                                        "(Pretty Failed — Raw)",
                                    );
                                } else if field.is_multiline && inspector_pretty {
                                    ui.colored_label(pp_color, "(Formatted)");
                                }
                                if field.has_rtlo {
                                    ui.label(
                                        RichText::new(" [RTLO!] ")
                                            .color(Color32::WHITE)
                                            .background_color(Color32::from_rgb(220, 40, 40))
                                            .strong(),
                                    );
                                }
                            });
                            let header_click_resp =
                                header_resp.response.interact(egui::Sense::click());
                            Self::attach_cell_context_menu(
                                &header_click_resp,
                                ctx,
                                &field.col_name,
                                &field.raw_clean,
                                Some(&field.formatted),
                                actions,
                            );

                            let mut display_slice = field.formatted.as_str();
                            let edit_resp = ui.add(
                                egui::TextEdit::multiline(&mut display_slice)
                                    .id_salt(("inspector_field", &field.col_name))
                                    .font(if field.is_multiline {
                                        egui::TextStyle::Monospace
                                    } else {
                                        egui::TextStyle::Body
                                    })
                                    .desired_rows(if field.is_multiline { 6 } else { 1 })
                                    .desired_width(f32::INFINITY),
                            );
                            Self::attach_cell_context_menu(
                                &edit_resp,
                                ctx,
                                &field.col_name,
                                &field.raw_clean,
                                Some(&field.formatted),
                                actions,
                            );

                            ui.add_space(4.0);
                        };

                    // 2. Render visible fields first (in current grid column order)
                    for field in &visible_fields {
                        render_field(ui, field, actions);
                    }

                    // 3. Separator + hidden fields below (if any columns are hidden)
                    if !hidden_fields.is_empty() {
                        ui.add_space(4.0);
                        ui.separator();
                        ui.weak(format!("Hidden Columns ({})", hidden_fields.len()));
                        ui.add_space(4.0);
                        for field in &hidden_fields {
                            render_field(ui, field, actions);
                        }
                    }
                });
            });
    }

    /// Renders the sortable Grouped Summary pivot table panel when `group_by_cols` is non-empty.
    pub fn render_group_summary_panel(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        actions: &mut UiActions,
    ) {
        let Some(gdf) = self.view().grouped_df.clone() else {
            return;
        };
        let row_h = self.row_height(ctx);
        egui::Panel::top("group_summary_panel")
            .resizable(true)
            .default_size(190.0)
            .show(ui, |ui| {
                ui.strong(format!(
                    "Grouped Summary ({} unique groups — Click any column header to sort, or click a value to filter main grid)",
                    gdf.height()
                ));
                let mut g_cols: Vec<String> = gdf.group_cols.clone();
                g_cols.push("Count".to_string());

                TableBuilder::new(ui)
                    .striped(true)
                    .resizable(true)
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .columns(Column::initial(220.0).clip(true), g_cols.len())
                    .column(Column::remainder())
                    .header(row_h + 4.0, |mut h| {
                        for c in &g_cols {
                            h.col(|ui| {
                                let sort_indicator = match &self.view().group_sort {
                                    Some((sc, false)) if sc == c => " [^]",
                                    Some((sc, true)) if sc == c => " [v]",
                                    _ => "",
                                };
                                if ui
                                    .button(RichText::new(format!("{}{}", c, sort_indicator)).strong())
                                    .on_hover_text("Click to sort Grouped Summary by this column")
                                    .clicked()
                                {
                                    let next_desc = match &self.view().group_sort {
                                        Some((sc, desc)) if sc == c => !*desc,
                                        _ => c == "Count",
                                    };
                                    self.view_mut().group_sort = Some((c.clone(), next_desc));
                                    actions.trigger_recompute = true;
                                }
                            });
                        }
                        h.col(|_ui| {});
                    })
                    .body(|body| {
                        body.rows(row_h, gdf.height(), |mut row| {
                            row.set_hovered(false);
                            let r_idx = row.index();
                            let Some((vals, count)) = gdf.rows.get(r_idx) else {
                                return;
                            };
                            for (c_idx, c_name) in gdf.group_cols.iter().enumerate() {
                                row.col(|ui| {
                                    let raw_s = vals.get(c_idx).map(|s| s.as_str()).unwrap_or("");
                                    let disp_txt = if raw_s.is_empty() {
                                        "(Empty / Blank)".to_string()
                                    } else {
                                        formatter::shape_bidi_and_rtlo(raw_s)
                                    };
                                    if ui.link(&disp_txt).clicked() {
                                        let entry = self
                                            .view_mut()
                                            .column_filters
                                            .entry(c_name.clone())
                                            .or_default();
                                        if raw_s.is_empty() {
                                            entry.op = FilterOp::Regex;
                                            entry.query = "^$".to_string();
                                        } else {
                                            entry.op = FilterOp::Equals;
                                            entry.query = raw_s.to_string();
                                        }
                                        actions.trigger_recompute = true;
                                    }
                                });
                            }
                            row.col(|ui| {
                                ui.strong(count.to_string());
                            });
                            row.col(|_ui| {});
                        });
                    });
            });
    }

    /// Renders an individual column header cell (sort button, drag-to-move/hide, `[v]`, `[G]`, and filter input).
    pub fn render_column_header(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        col_idx: usize,
        col_name: &str,
        actions: &mut UiActions,
    ) {
        let current_w = ui.available_width();
        if current_w >= 70.0 {
            let old_w = self.column_widths.get(col_name).copied().unwrap_or(185.0);
            if (current_w - old_w).abs() > 0.5 {
                self.column_widths.insert(col_name.to_string(), current_w);
                self.widths_dirty = true;
            }
        }

        let active_col = self.active_filter_color();
        let type_badge = if self.timestamp_columns.contains_key(col_name) {
            "[TS] "
        } else if self.numeric_columns.contains(col_name) {
            "[#] "
        } else {
            ""
        };

        let (has_text_filter, has_checked_vals) = self
            .view()
            .column_filters
            .get(col_name)
            .map_or((false, false), |cf| {
                (!cf.query.trim().is_empty(), !cf.selected_values.is_empty())
            });
        let col_is_filtered = has_text_filter || has_checked_vals;

        ui.vertical(|ui| {
            ui.horizontal(|ui| {
                let sort_icon = match &self.view().sort_col {
                    Some((sc, false)) if sc == col_name => " [^]",
                    Some((sc, true)) if sc == col_name => " [v]",
                    _ => "",
                };

                let title_text = if col_is_filtered {
                    RichText::new(format!("{}{}*{}", type_badge, col_name, sort_icon))
                        .strong()
                        .color(active_col)
                } else {
                    RichText::new(format!("{}{}{}", type_badge, col_name, sort_icon)).strong()
                };

                let title_resp = ui
                    .add(egui::Button::new(title_text).sense(egui::Sense::click_and_drag()))
                    .on_hover_text(
                        "Click: Sort ([Num] columns sort by numeric value) | Double-Click: Auto-Fit | Drag Left/Right: Move | Drag UP: Hide",
                    );

                if title_resp.double_clicked() {
                    actions.col_to_autofit = Some(col_name.to_string());
                } else if title_resp.clicked() && self.dragged_col.is_none() {
                    let next_desc = match &self.view().sort_col {
                        Some((sc, desc)) if sc == col_name => !*desc,
                        _ => false,
                    };
                    self.view_mut().sort_col = Some((col_name.to_string(), next_desc));
                    actions.trigger_recompute = true;
                }

                if title_resp.drag_started() {
                    if let Some(pos) = ctx
                        .pointer_interact_pos()
                        .or_else(|| ctx.pointer_latest_pos())
                    {
                        self.dragged_col = Some((col_idx, pos));
                    }
                }

                let popup_btn = if has_checked_vals {
                    RichText::new("[v*]").color(active_col).strong()
                } else {
                    RichText::new("[v]")
                };
                if ui
                    .small_button(popup_btn)
                    .on_hover_text(
                        "Filter by unique values in current filtered view (or press 'v' while hovering column)",
                    )
                    .clicked()
                {
                    actions.open_popup_for = Some(col_name.to_string());
                }

                if ui
                    .small_button("[G]")
                    .on_hover_text("Group by this column (or press 'g' while hovering column)")
                    .clicked()
                    && !self.view().group_by_cols.iter().any(|c| c == col_name)
                {
                    self.view_mut().group_by_cols.push(col_name.to_string());
                    actions.trigger_recompute = true;
                }
            });

            ui.horizontal(|ui| {
                let col_debounce_ms = self.col_filter_debounce_ms;
                let entry = self
                    .view_mut()
                    .column_filters
                    .entry(col_name.to_string())
                    .or_default();
                let op_label = if has_text_filter {
                    RichText::new(entry.op.label()).color(active_col).strong()
                } else {
                    RichText::new(entry.op.label())
                };
                if ui.small_button(op_label).clicked() {
                    entry.op = entry.op.next();
                    if !entry.query.is_empty() {
                        actions.trigger_recompute = true;
                    }
                }
                let col_tip = if col_debounce_ms == 0 {
                    "Press Enter to apply filter (live search disabled in Settings)".to_string()
                } else {
                    format!("Waits {} ms after typing or press Enter", col_debounce_ms)
                };
                let mut edit = egui::TextEdit::singleline(&mut entry.query)
                    .hint_text("Filter...")
                    .desired_width(f32::INFINITY);
                if has_text_filter {
                    edit = edit.text_color(active_col);
                }
                let edit_resp = ui.add(edit).on_hover_text(col_tip);
                if edit_resp.changed() {
                    actions.schedule_debounced_recompute = true;
                }
                if edit_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    self.pending_debounce_until = None;
                    actions.schedule_debounced_recompute = false;
                    actions.trigger_recompute = true;
                }
            });
        });
    }

    /// Renders the main unified `TableBuilder` grid with pinned right scrollbar and quantized 1-line scrolling.
    pub fn render_main_grid(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        actions: &mut UiActions,
    ) {
        let row_h = self.row_height(ctx);
        let header_h = self.header_height();
        let cur_font_size = self.font_size;
        self.hovered_grid_col = None;

        egui::CentralPanel::default().show(ui, |ui| {
            let Some(df) = self.view().view_df.clone() else {
                ui.centered_and_justified(|ui| {
                    ui.heading("Drop a Forensic CSV / TSV / JSONL here, run `ostabex file`, or click 'Main -> Open' (Ctrl+O).");
                });
                return;
            };

            let num_rows = df.height();
            let vis_len = self.visible_columns.len();
            let frozen_count = self.frozen_data_cols.min(vis_len);
            let max_h_offset = vis_len.saturating_sub(frozen_count + 1);
            self.h_scroll_col = self.h_scroll_col.min(max_h_offset);

            let table_style = ui.visuals().table;
            let outer_row_stride =
                row_h + table_style.cell_margin.sum().y + table_style.row_stroke.width;

            if ui.rect_contains_pointer(ui.max_rect()) {
                ctx.input_mut(|i| {
                    let h_delta = if i.modifiers.shift && i.smooth_scroll_delta.y.abs() > 0.0 {
                        let d = i.smooth_scroll_delta.y;
                        i.smooth_scroll_delta.y = 0.0;
                        d
                    } else {
                        i.smooth_scroll_delta.x
                    };
                    if h_delta < -10.0 && self.h_scroll_col < max_h_offset {
                        self.h_scroll_col += 1;
                        self.layout_epoch = self.layout_epoch.wrapping_add(1);
                    } else if h_delta > 10.0 && self.h_scroll_col > 0 {
                        self.h_scroll_col -= 1;
                        self.layout_epoch = self.layout_epoch.wrapping_add(1);
                    }

                    if i.smooth_scroll_delta.y.abs() > 0.01 && outer_row_stride > 0.0 {
                        let lines = (i.smooth_scroll_delta.y / outer_row_stride).round();
                        let snapped_lines = if lines == 0.0 {
                            i.smooth_scroll_delta.y.signum()
                        } else {
                            lines
                        };
                        i.smooth_scroll_delta.y = snapped_lines * outer_row_stride;
                    }
                });
            }

            let active_col_names: Vec<String> = (0..frozen_count)
                .chain((frozen_count + self.h_scroll_col)..vis_len)
                .map(|idx| self.visible_columns[idx].clone())
                .collect();
            let active_col_indices: Vec<usize> = (0..frozen_count)
                .chain((frozen_count + self.h_scroll_col)..vis_len)
                .collect();

            let raw_table = df.raw_table();
            let active_series: Vec<Option<&StringColumn>> = active_col_names
                .iter()
                .map(|c| raw_table.column(c))
                .collect();

            let highlight_terms =
                if self.pending_debounce_until.is_some() || self.unapplied_filter_edits {
                    Vec::new()
                } else {
                    formatter::preparse_highlight_terms(&self.view().global_search)
                };
            let has_global_q = !highlight_terms.is_empty();

            let default_text_col = if self.dark_mode {
                Color32::from_gray(225)
            } else {
                Color32::from_gray(25)
            };
            let tagged_text_col = if self.dark_mode {
                Color32::from_rgb(120, 230, 140)
            } else {
                Color32::from_rgb(15, 130, 45)
            };

            let active_col = self.active_filter_color();

            ui.push_id(("unified_ostabex_grid", self.file_epoch, self.active_view), |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                let grid_layer_id = ui.layer_id();

                let grid_full_rect = ui.available_rect_before_wrap();
                let pointer_in_grid_x = if !egui::Popup::is_any_open(ctx)
                    && self.active_popup_col.is_none()
                    && self.file_open_error_modal.is_none()
                    && self.tag_write_error_modal.is_none()
                    && !self.show_help
                    && !self.show_logs
                    && ui.rect_contains_pointer(grid_full_rect)
                {
                    ctx.input(|i| i.pointer.hover_pos())
                        .filter(|p| p.x <= grid_full_rect.right() - 16.0)
                        .map(|p| p.x)
                } else {
                    None
                };

                let body_top_y = ui.cursor().top() + header_h;

                let mut builder = TableBuilder::new(ui)
                    .id_salt(("ostabex_cols", self.layout_epoch))
                    .striped(true)
                    .resizable(true)
                    .vscroll(true)
                    .drag_to_scroll(egui::scroll_area::DragScroll::Never)
                    .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .sense(egui::Sense::click())
                    .column(Column::exact(32.0).clip(true));

                for col_name in &active_col_names {
                    let saved_w = self.column_widths.get(col_name).copied().unwrap_or(185.0);
                    builder = builder.column(Column::initial(saved_w).at_least(70.0).clip(true));
                }

                builder = builder.column(Column::remainder());

                let layout_changed = self.layout_epoch != self.applied_layout_epoch;
                self.applied_layout_epoch = self.layout_epoch;

                if let Some(target_row) = self.scroll_to_row.take() {
                    builder = builder.scroll_to_row(target_row, Some(egui::Align::Center));
                } else if self.reset_vscroll_to_top {
                    self.view_vscroll_offsets[self.active_view] = 0.0;
                    builder = builder.vertical_scroll_offset(0.0);
                    self.reset_vscroll_to_top = false;
                } else if layout_changed {
                    builder =
                        builder.vertical_scroll_offset(self.view_vscroll_offsets[self.active_view]);
                }

                let scroll_out = builder
                    .header(header_h, |mut header| {
                        header.col(|ui| {
                            ui.vertical_centered(|ui| {
                                if ui
                                    .small_button("TAG")
                                    .on_hover_text(
                                        "Click to clear all tags, or press Ctrl+T on selected rows",
                                    )
                                    .clicked()
                                {
                                    self.tagged_rows.clear();
                                    actions.tags_mutated = true;
                                    if self.view().only_show_tagged {
                                        actions.trigger_recompute = true;
                                    }
                                }
                            });
                        });

                        let mut header_col_rects: Vec<(usize, egui::Rect)> =
                            Vec::with_capacity(active_col_indices.len());

                        for (slot_i, &col_idx) in active_col_indices.iter().enumerate() {
                            let col_name = &active_col_names[slot_i];
                            let (used_rect, hdr_resp) = header.col(|ui| {
                                self.render_column_header(ui, ctx, col_idx, col_name, actions);
                            });
                            let col_rect = hdr_resp.rect.union(used_rect);
                            header_col_rects.push((col_idx, col_rect));
                            if let Some(px) = pointer_in_grid_x {
                                if px >= col_rect.left() && px <= col_rect.right() {
                                    self.hovered_grid_col = Some(col_name.clone());
                                }
                            }
                        }

                        header.col(|_ui| {});

                        if let Some((drag_idx, start_pos)) = self.dragged_col {
                            let drag_col_name = self
                                .visible_columns
                                .get(drag_idx)
                                .cloned()
                                .unwrap_or_default();
                            let cur_pos_opt = ctx
                                .pointer_interact_pos()
                                .or_else(|| ctx.pointer_latest_pos());
                            let any_down = ctx.input(|i| i.pointer.any_down());

                            if let Some(cur_pos) = cur_pos_opt {
                                let delta_y = start_pos.y - cur_pos.y;
                                let in_drop_band = cur_pos.y >= grid_full_rect.top() - 35.0
                                    && cur_pos.y <= body_top_y + 45.0;
                                let hovered_target = if in_drop_band && !header_col_rects.is_empty()
                                {
                                    let first_left = header_col_rects[0].1.left() - 8.0;
                                    if cur_pos.x >= first_left
                                        && cur_pos.x <= grid_full_rect.right()
                                    {
                                        header_col_rects
                                            .iter()
                                            .min_by(|(_, ra), (_, rb)| {
                                                let dist_a = if cur_pos.x < ra.left() {
                                                    ra.left() - cur_pos.x
                                                } else if cur_pos.x > ra.right() {
                                                    cur_pos.x - ra.right()
                                                } else {
                                                    0.0
                                                };
                                                let dist_b = if cur_pos.x < rb.left() {
                                                    rb.left() - cur_pos.x
                                                } else if cur_pos.x > rb.right() {
                                                    cur_pos.x - rb.right()
                                                } else {
                                                    0.0
                                                };
                                                dist_a
                                                    .partial_cmp(&dist_b)
                                                    .unwrap_or(std::cmp::Ordering::Equal)
                                            })
                                            .map(|(c_idx, _)| *c_idx)
                                            .filter(|&c_idx| c_idx != drag_idx)
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                };

                                if any_down {
                                    egui::Tooltip::always_open(
                                        ctx.clone(),
                                        grid_layer_id,
                                        egui::Id::unique("drag_col_tip"),
                                        egui::PopupAnchor::Pointer,
                                    )
                                    .show(|ui| {
                                        if delta_y > 35.0 {
                                            ui.colored_label(
                                                Color32::from_rgb(255, 100, 100),
                                                format!("Release to Hide '{}'", drag_col_name),
                                            );
                                        } else if let Some(target_idx) = hovered_target {
                                            let target_name = self
                                                .visible_columns
                                                .get(target_idx)
                                                .map(|s| s.as_str())
                                                .unwrap_or("");
                                            ui.colored_label(
                                                active_col,
                                                format!(
                                                    "Release to Move '{}' -> '{}'",
                                                    drag_col_name, target_name
                                                ),
                                            );
                                        } else {
                                            ui.label(format!(
                                                "Drop onto another column to move '{}' (or drag UP to hide)",
                                                drag_col_name
                                            ));
                                        }
                                    });
                                } else {
                                    if delta_y > 35.0 {
                                        actions.col_to_hide = Some(drag_idx);
                                    } else if let Some(target_idx) = hovered_target {
                                        actions.col_swap = Some((drag_idx, target_idx));
                                    }
                                    self.dragged_col = None;
                                    ctx.request_repaint();
                                }
                            } else if !any_down {
                                self.dragged_col = None;
                                ctx.request_repaint();
                            }
                        }
                    })
                    .body(|mut body| {
                        // Same-frame zero-latency row selection: process primary click BEFORE `body.rows` calls `row.set_selected`,
                        // using `egui_extras 0.38`'s exact `TableBody` stride (`row_h + cell_margin.y + row_stroke`) and `body.max_rect()`.
                        let (primary_pressed, primary_down, primary_double, pointer_pos, mods) =
                            ctx.input(|i| {
                                (
                                    i.pointer.primary_pressed(),
                                    i.pointer.primary_down(),
                                    i.pointer
                                        .button_double_clicked(egui::PointerButton::Primary),
                                    i.pointer.interact_pos(),
                                    i.modifiers,
                                )
                            });
                        if !egui::Popup::is_any_open(ctx)
                            && self.active_popup_col.is_none()
                            && self.file_open_error_modal.is_none()
                            && self.tag_write_error_modal.is_none()
                            && !self.show_help
                            && !self.show_logs
                            && self.dragged_col.is_none()
                            && primary_pressed
                        {
                            if let Some(pos) = pointer_pos {
                                let visible_body_rect = body.max_rect();
                                let tag_col_inner_w = body.widths().first().copied().unwrap_or(32.0);
                                let (layout_rect, row_stride, tag_col_outer_w, contains_pt) = {
                                    let body_ui = body.ui_mut();
                                    let ts = body_ui.visuals().table;
                                    let sep_w = ts
                                        .resize_stroke
                                        .unwrap_or(body_ui.visuals().widgets.noninteractive.bg_stroke)
                                        .width;
                                    let stride =
                                        row_h + ts.cell_margin.sum().y + ts.row_stroke.width;
                                    let tag_w = tag_col_inner_w + ts.cell_margin.sum().x + sep_w;
                                    let pt_rect =
                                        egui::Rect::from_center_size(pos, egui::vec2(2.0, 2.0));
                                    (
                                        body_ui.available_rect_before_wrap(),
                                        stride,
                                        tag_w,
                                        body_ui.rect_contains_pointer(pt_rect),
                                    )
                                };
                                let data_x_min = visible_body_rect.left() + tag_col_outer_w;
                                let data_x_max = visible_body_rect.right();
                                if visible_body_rect.contains(pos)
                                    && pos.x >= data_x_min
                                    && pos.x <= data_x_max
                                    && contains_pt
                                    && row_stride > 0.0
                                {
                                    let rel_y = pos.y - layout_rect.top();
                                    if rel_y >= 0.0 {
                                        let clicked_idx = (rel_y / row_stride).floor() as usize;
                                        if clicked_idx < num_rows {
                                            self.handle_row_click(clicked_idx, mods);
                                            if primary_double {
                                                self.view_mut().inspector_row = Some(clicked_idx);
                                            }
                                            self.press_handled_row = Some(clicked_idx);
                                            ctx.request_repaint();
                                        }
                                    }
                                }
                            }
                        }
                        let suppress_release_row = if primary_down {
                            self.press_handled_row
                        } else {
                            self.press_handled_row.take()
                        };

                        body.rows(row_h, num_rows, |mut row| {
                            let row_idx = row.index();
                            let row_id = df.row_id(row_idx).unwrap_or(row_idx as u32);
                            let is_tagged = self.tagged_rows.contains_key(&row_id);

                            row.set_hovered(false);
                            row.set_selected(self.view().selected_rows.contains(&row_idx));

                            row.col(|ui| {
                                let mut checked = is_tagged;
                                let mut cb_resp = ui.checkbox(&mut checked, "");
                                if let Some(comment) = self.tagged_rows.get(&row_id) {
                                    if !comment.is_empty() {
                                        cb_resp = cb_resp
                                            .on_hover_text(format!("Comment: {}", comment));
                                    }
                                }
                                if cb_resp.changed() {
                                    if checked {
                                        self.tagged_rows.entry(row_id).or_default();
                                    } else {
                                        self.tagged_rows.remove(&row_id);
                                        if self.view().only_show_tagged {
                                            actions.trigger_recompute = true;
                                        }
                                    }
                                    actions.tags_mutated = true;
                                }
                            });

                            for (slot_i, col_name) in active_col_names.iter().enumerate() {
                                let (_, col_resp) = row.col(|ui| {
                                    let Some(col_ref) = active_series[slot_i] else {
                                        return;
                                    };
                                    let raw_s = df.cell(col_ref, row_idx);
                                    let disp_text = self.format_cell_text(col_name, raw_s);

                                    let base_color = if is_tagged {
                                        tagged_text_col
                                    } else {
                                        formatter::cell_color(col_name, raw_s, self.dark_mode)
                                            .unwrap_or(default_text_col)
                                    };

                                    let has_rtlo_marker = disp_text.contains("[RTLO!]")
                                        || disp_text.contains("[LTRO!]");

                                    let cell_resp = if has_global_q || has_rtlo_marker {
                                        let job = formatter::build_highlighted_job(
                                            &disp_text,
                                            &highlight_terms,
                                            base_color,
                                            cur_font_size,
                                        );
                                        ui.add(egui::Label::new(job).sense(egui::Sense::click()))
                                    } else {
                                        let rich = if is_tagged {
                                            RichText::new(&disp_text).color(base_color).strong()
                                        } else {
                                            RichText::new(&disp_text).color(base_color)
                                        };
                                        ui.add(
                                            egui::Label::new(rich)
                                                .truncate()
                                                .sense(egui::Sense::click()),
                                        )
                                    };

                                    Self::attach_cell_context_menu(
                                        &cell_resp,
                                        ctx,
                                        col_name,
                                        raw_s,
                                        Some(&disp_text),
                                        actions,
                                    );

                                    if cell_resp.double_clicked() {
                                        if suppress_release_row == Some(row_idx) {
                                            self.view_mut().inspector_row = Some(row_idx);
                                        } else {
                                            actions.clicked_row =
                                                Some((row_idx, ctx.input(|i| i.modifiers), true));
                                        }
                                    } else if suppress_release_row != Some(row_idx)
                                        && cell_resp.clicked()
                                    {
                                        actions.clicked_row =
                                            Some((row_idx, ctx.input(|i| i.modifiers), false));
                                    }
                                });

                                if col_resp.double_clicked() {
                                    if suppress_release_row == Some(row_idx) {
                                        self.view_mut().inspector_row = Some(row_idx);
                                    } else {
                                        actions.clicked_row =
                                            Some((row_idx, ctx.input(|i| i.modifiers), true));
                                    }
                                } else if suppress_release_row != Some(row_idx)
                                    && col_resp.clicked()
                                {
                                    actions.clicked_row =
                                        Some((row_idx, ctx.input(|i| i.modifiers), false));
                                }
                            }

                            let (_, rem_resp) = row.col(|_ui| {});
                            if rem_resp.double_clicked() {
                                if suppress_release_row == Some(row_idx) {
                                    self.view_mut().inspector_row = Some(row_idx);
                                } else {
                                    actions.clicked_row =
                                        Some((row_idx, ctx.input(|i| i.modifiers), true));
                                }
                            } else if suppress_release_row != Some(row_idx) && rem_resp.clicked() {
                                actions.clicked_row =
                                    Some((row_idx, ctx.input(|i| i.modifiers), false));
                            }
                        });
                    });
                self.view_vscroll_offsets[self.active_view] =
                    scroll_out.state.unclamped_offset().y;
            });
        });
    }

    /// Applies deferred UI actions collected during the frame (recompute, layout save, column hide/swap, popups).
    pub fn apply_ui_actions(&mut self, ctx: &egui::Context, mut actions: UiActions) {
        if actions.style_changed {
            self.apply_theme_and_font(ctx);
            actions.save_config = true;
        }
        if actions.hide_empty_or_constant_cols {
            self.hide_empty_or_constant_columns(&mut actions);
        }
        if let Some((r_idx, mods, is_double)) = actions.clicked_row {
            self.handle_row_click(r_idx, mods);
            if is_double {
                self.view_mut().inspector_row = Some(r_idx);
            }
            ctx.request_repaint();
        }
        if let Some((col_name, op, val)) = actions.context_filter {
            let entry = self.view_mut().column_filters.entry(col_name).or_default();
            entry.op = op;
            entry.query = val;
            self.recompute_view();
            ctx.request_repaint();
            return;
        }
        if let Some(g_val) = actions.context_global {
            self.view_mut().global_search = g_val;
            self.recompute_view();
            ctx.request_repaint();
            return;
        }
        if actions.tags_mutated {
            self.save_tags_sidecar();
            self.mark_other_tagged_views_dirty();
        }
        if let Some(fc) = actions.new_frozen_count {
            self.frozen_data_cols = fc.min(self.visible_columns.len());
            self.h_scroll_col = 0;
            self.layout_epoch = self.layout_epoch.wrapping_add(1);
            self.save_view_settings();
        }
        if let Some(col_name) = actions.open_popup_for.take() {
            self.populate_distinct_popup(&col_name);
            self.active_popup_col = Some(col_name);
        }
        if let Some(col_name) = actions.col_to_autofit.take() {
            self.auto_fit_column(&col_name);
        }
        if let Some(hide_idx) = actions.col_to_hide {
            if hide_idx < self.visible_columns.len() {
                let removed = self.visible_columns.remove(hide_idx);
                self.hidden_columns.push(removed);
                self.frozen_data_cols = self.frozen_data_cols.min(self.visible_columns.len());
                self.layout_epoch = self.layout_epoch.wrapping_add(1);
                self.save_view_settings();
                self.mark_views_with_global_search_dirty(&mut actions);
            }
        }
        if let Some((from_idx, to_idx)) = actions.col_swap {
            if from_idx < self.visible_columns.len() && to_idx < self.visible_columns.len() {
                let item = self.visible_columns.remove(from_idx);
                self.visible_columns.insert(to_idx, item);
                self.layout_epoch = self.layout_epoch.wrapping_add(1);
                self.save_view_settings();
            }
        }
        if actions.save_layout {
            self.save_view_settings();
        } else if actions.save_config {
            self.save_app_config();
        }
        if actions.schedule_global_regex_debounce {
            if self.global_regex_debounce_ms == 0 {
                self.pending_debounce_until = None;
                self.unapplied_filter_edits = true;
            } else {
                self.pending_debounce_until = Some(
                    Instant::now() + Duration::from_millis(self.global_regex_debounce_ms),
                );
            }
        } else if actions.schedule_debounced_recompute {
            if self.col_filter_debounce_ms == 0 {
                self.pending_debounce_until = None;
                self.unapplied_filter_edits = true;
            } else {
                self.pending_debounce_until = Some(
                    Instant::now() + Duration::from_millis(self.col_filter_debounce_ms),
                );
            }
        }
        if actions.trigger_recompute {
            self.pending_debounce_until = None;
            self.recompute_view();
            ctx.request_repaint();
        }
    }
}

// ============================================================================
// 4. MAIN EFRAME APPLICATION LOOP
// ============================================================================

impl eframe::App for TimelineApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        if self.startup_frames_rendered == 0 {
            self.apply_theme_and_font(&ctx);
        }

        if let Some(path) = ctx.input(|i| {
            i.raw
                .dropped_files
                .first()
                .map(|f| f.path().to_path_buf())
                .filter(|p| !p.as_os_str().is_empty())
        }) {
            self.load_file(path);
        }

        if let Some(new_title) = self.pending_window_title.take() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(new_title));
        }

        let mut style_changed = false;
        let trigger_recompute = self.handle_keyboard_navigation(&ctx, &mut style_changed);

        if let Some(deadline) = self.pending_debounce_until {
            let now = Instant::now();
            if now >= deadline {
                self.pending_debounce_until = None;
                self.recompute_view();
            } else {
                ctx.request_repaint_after(deadline - now);
            }
        }

        let save_layout = self.widths_dirty
            && ctx.input(|i| i.pointer.any_released())
            && !self.header_signature.is_empty();

        let mut actions = UiActions {
            trigger_recompute,
            style_changed,
            save_layout,
            ..Default::default()
        };

        egui::Panel::top("top_panel").show(ui, |ui| {
            self.render_top_toolbar(ui, &mut actions);
            self.render_time_slicer_bar(ui, &mut actions);
            self.render_group_by_bar(ui, &mut actions);
        });

        self.render_bottom_status_bar(ui);
        self.render_help_modal(&ctx);
        self.render_logs_window(&ctx);
        self.render_tag_write_warning_modal(&ctx);
        self.render_file_open_error_modal(&ctx);
        self.render_distinct_popup(&ctx, &mut actions);
        self.render_row_inspector(ui, &ctx, &mut actions);
        self.render_group_summary_panel(ui, &ctx, &mut actions);
        self.render_main_grid(ui, &ctx, &mut actions);

        self.apply_ui_actions(&ctx, actions);

        if self.startup_frames_rendered == 0 {
            self.startup_frames_rendered = 1;
            ctx.request_repaint();
        } else if self.startup_frames_rendered == 1 {
            self.startup_frames_rendered = 2;
            crate::notify_ui_ready();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_app() -> TimelineApp {
        let mut hosts = StringColumn::with_capacity("Host", 5, 32);
        for v in ["ws01", "srv01", "ws02", "srv01", "dc01"] {
            hosts.push(v);
        }
        let mut actions = StringColumn::with_capacity("Action", 5, 32);
        for v in ["login", "alert", "logout", "beacon", "audit"] {
            actions.push(v);
        }
        let table = Arc::new(DataTable::new(vec![hosts, actions]).unwrap());
        let view = Arc::new(TableView::full(Arc::clone(&table)));

        let mut app = TimelineApp::default();
        app.raw_df = Some(table);
        app.all_columns = vec!["Host".to_string(), "Action".to_string()];
        app.visible_columns = app.all_columns.clone();
        app.views[0].view_df = Some(view);
        app
    }

    #[test]
    fn test_reset_filters_preserves_and_centers_selected_row() {
        let mut app = sample_app();

        // Filter to Host == "srv01" (rows with internal IDs 1 and 3 -> filtered indices 0 and 1)
        let entry = app.view_mut().column_filters.entry("Host".to_string()).or_default();
        entry.op = FilterOp::Equals;
        entry.query = "srv01".to_string();
        app.recompute_view();
        assert_eq!(app.view().view_df.as_ref().unwrap().height(), 2);

        // Select filtered row index 1 (which corresponds to unfiltered row index 3: "beacon")
        app.view_mut().selected_rows.insert(1);
        app.view_mut().cursor_row = Some(1);
        app.view_mut().anchor_row = Some(1);
        app.view_mut().inspector_row = Some(1);

        // Reset filters -> selected row must map to unfiltered index 3 and center scroll on 3
        app.view_mut().column_filters.clear();
        app.recompute_view();

        assert_eq!(app.view().view_df.as_ref().unwrap().height(), 5);
        assert!(app.view().selected_rows.contains(&3));
        assert_eq!(app.view().selected_rows.len(), 1);
        assert_eq!(app.view().cursor_row, Some(3));
        assert_eq!(app.view().anchor_row, Some(3));
        assert_eq!(app.view().inspector_row, Some(3));
        assert_eq!(app.scroll_to_row, Some(3));
        assert!(!app.reset_vscroll_to_top);
    }

    #[test]
    fn test_reset_filters_without_selection_scrolls_to_top() {
        let mut app = sample_app();
        app.view_mut().global_search = "beacon".to_string();
        app.recompute_view();
        assert_eq!(app.view().view_df.as_ref().unwrap().height(), 1);

        // No row selected -> resetting filter scrolls to top
        app.view_mut().global_search.clear();
        app.recompute_view();

        assert_eq!(app.view().view_df.as_ref().unwrap().height(), 5);
        assert!(app.view().selected_rows.is_empty());
        assert_eq!(app.scroll_to_row, None);
        assert!(app.reset_vscroll_to_top);
    }

    #[test]
    fn test_col_swap_bidirectional() {
        let ctx = egui::Context::default();
        let mut app = TimelineApp::default();
        app.visible_columns = vec![
            "ColA".to_string(),
            "ColB".to_string(),
            "ColC".to_string(),
            "ColD".to_string(),
        ];

        // Left-to-right: move ColA (0) onto ColC (2)
        let mut act = UiActions::default();
        act.col_swap = Some((0, 2));
        app.apply_ui_actions(&ctx, act);
        assert_eq!(app.visible_columns, vec!["ColB", "ColC", "ColA", "ColD"]);

        // Right-to-left: move ColD (3) onto ColC (1)
        let mut act2 = UiActions::default();
        act2.col_swap = Some((3, 1));
        app.apply_ui_actions(&ctx, act2);
        assert_eq!(app.visible_columns, vec!["ColB", "ColD", "ColC", "ColA"]);
    }

    #[test]
    fn test_horizontal_scroll_preserves_vertical_scroll_in_egui_038() {
        let mut cols = Vec::new();
        for c_i in 0..5 {
            let name = format!("Col{}", c_i);
            let mut sc = StringColumn::with_capacity(&name, 200, 2000);
            for r in 0..200 {
                sc.push(&format!("v_{}_{}", c_i, r));
            }
            cols.push(sc);
        }
        let table = Arc::new(DataTable::new(cols).unwrap());
        let view = Arc::new(TableView::full(Arc::clone(&table)));

        let mut app = TimelineApp::default();
        app.raw_df = Some(table);
        app.all_columns = (0..5).map(|i| format!("Col{}", i)).collect();
        app.visible_columns = app.all_columns.clone();
        app.frozen_data_cols = 1;
        app.views[0].view_df = Some(view);

        // Scroll vertically down to row 120
        app.scroll_to_row = Some(120);

        let ctx = egui::Context::default();
        app.apply_theme_and_font(&ctx);
        let raw_input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1200.0, 600.0),
            )),
            ..Default::default()
        };

        // Render 2 frames so `scroll_to_row(120)` settles `ScrollArea` offset
        for _ in 0..2 {
            let mut out = ctx.run_ui(raw_input.clone(), |ui| {
                let mut actions = UiActions::default();
                app.render_main_grid(ui, &ctx.clone(), &mut actions);
            });
            out.textures_delta.clear();
        }

        // Now scroll horizontally (`h_scroll_col` 0 -> 1, incrementing `layout_epoch`)
        app.h_scroll_col = 1;
        app.layout_epoch = app.layout_epoch.wrapping_add(1);

        // Render 2 frames and verify vertical ScrollArea offset is preserved (not reset to 0!)
        for _ in 0..2 {
            let mut out = ctx.run_ui(raw_input.clone(), |ui| {
                let mut actions = UiActions::default();
                app.render_main_grid(ui, &ctx.clone(), &mut actions);
            });
            out.textures_delta.clear();
        }

        assert_eq!(app.h_scroll_col, 1);
        let v_offset = app.view_vscroll_offsets[app.active_view];
        assert!(
            v_offset > 1000.0,
            "Expected vertical scroll offset > 1000px after horizontal scroll, got {}",
            v_offset
        );
    }

    #[test]
    fn test_scalable_font_validation_and_multilingual_rendering() {
        // Reject empty / stub / non-font payloads
        assert!(!TimelineApp::is_valid_scalable_font(&[]));
        assert!(!TimelineApp::is_valid_scalable_font(b"not_a_real_font_header_123456"));

        // Verify `.otf` OpenType CFF validation if system URW font is present
        let sample_otf = std::path::Path::new("/usr/share/fonts/opentype/urw-base35/NimbusSans-Regular.otf");
        if sample_otf.exists() {
            let bytes = std::fs::read(sample_otf).unwrap();
            assert!(TimelineApp::is_valid_scalable_font(&bytes));
        }

        // Verify `configure_multilingual_fonts` + layout of Cyrillic, shaped Arabic, and CJK in egui 0.38
        let ctx = egui::Context::default();
        let mut app = TimelineApp::default();
        app.configure_multilingual_fonts(&ctx);
        app.apply_theme_and_font(&ctx);

        let raw_input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(800.0, 400.0),
            )),
            ..Default::default()
        };
        let mut out = ctx.run_ui(raw_input, |ui| {
            ui.label("Cyrillic: Привет мир");
            ui.label(formatter::shape_bidi_and_rtlo("Arabic: سلام"));
            ui.label("CJK: 取证分析");
        });
        out.textures_delta.clear();
    }

    #[test]
    fn test_scrolled_row_press_hold_and_release_select_exact_same_row() {
        let mut sc = StringColumn::with_capacity("Message", 300, 4000);
        for r in 0..300 {
            sc.push(&format!("event_row_{}", r));
        }
        let table = Arc::new(DataTable::new(vec![sc]).unwrap());
        let view = Arc::new(TableView::full(Arc::clone(&table)));

        let mut app = TimelineApp::default();
        app.raw_df = Some(table);
        app.all_columns = vec!["Message".to_string()];
        app.visible_columns = app.all_columns.clone();
        app.views[0].view_df = Some(view);

        // Scroll deeply down the table (row 150 centered) so any row_stride mismatch amplifies immediately
        app.scroll_to_row = Some(150);

        let ctx = egui::Context::default();
        app.apply_theme_and_font(&ctx);
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1000.0, 600.0));
        let base_input = egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };

        for _ in 0..2 {
            let mut out = ctx.run_ui(base_input.clone(), |ui| {
                let mut actions = UiActions::default();
                app.render_main_grid(ui, &ctx.clone(), &mut actions);
                app.apply_ui_actions(&ctx.clone(), actions);
            });
            out.textures_delta.clear();
        }

        // Click a point well inside the visible data body while holding the button down (`pressed: true`)
        let click_pos = egui::pos2(160.0, 320.0);
        let mut press_input = base_input.clone();
        press_input.events = vec![
            egui::Event::PointerMoved(click_pos),
            egui::Event::PointerButton {
                pos: click_pos,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            },
        ];
        let mut out = ctx.run_ui(press_input, |ui| {
            let mut actions = UiActions::default();
            app.render_main_grid(ui, &ctx.clone(), &mut actions);
            app.apply_ui_actions(&ctx.clone(), actions);
        });
        out.textures_delta.clear();

        assert_eq!(app.view().selected_rows.len(), 1);
        let row_on_press = *app.view().selected_rows.iter().next().unwrap();

        // Now release the left mouse button (`pressed: false`) at the exact same position:
        // egui's own cell widget click fires here — it MUST agree with `row_on_press` (zero 10-line jump)!
        app.press_handled_row = None; // allow egui's release widget hit-test to report its actual row!
        let mut release_input = base_input.clone();
        release_input.events = vec![egui::Event::PointerButton {
            pos: click_pos,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: egui::Modifiers::NONE,
        }];
        let mut out = ctx.run_ui(release_input, |ui| {
            let mut actions = UiActions::default();
            app.render_main_grid(ui, &ctx.clone(), &mut actions);
            app.apply_ui_actions(&ctx.clone(), actions);
        });
        out.textures_delta.clear();

        let row_on_release = *app.view().selected_rows.iter().next().unwrap();
        assert_eq!(
            row_on_press, row_on_release,
            "Row selected on mouse press ({}) differed from actual egui row under cursor on release ({})",
            row_on_press, row_on_release
        );

        // Also verify Ctrl+Click press + release does NOT double-toggle a row off on release!
        let mut ctrl_press = base_input.clone();
        let ctrl_mods = egui::Modifiers {
            ctrl: true,
            command: true,
            ..Default::default()
        };
        let second_pos = egui::pos2(160.0, 360.0);
        ctrl_press.events = vec![
            egui::Event::ModifiersChanged(ctrl_mods),
            egui::Event::PointerMoved(second_pos),
            egui::Event::PointerButton {
                pos: second_pos,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: ctrl_mods,
            },
        ];
        let mut out = ctx.run_ui(ctrl_press, |ui| {
            let mut actions = UiActions::default();
            app.render_main_grid(ui, &ctx.clone(), &mut actions);
            app.apply_ui_actions(&ctx.clone(), actions);
        });
        out.textures_delta.clear();
        assert_eq!(app.view().selected_rows.len(), 2);

        let mut ctrl_release = base_input;
        ctrl_release.events = vec![egui::Event::PointerButton {
            pos: second_pos,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: ctrl_mods,
        }];
        let mut out = ctx.run_ui(ctrl_release, |ui| {
            let mut actions = UiActions::default();
            app.render_main_grid(ui, &ctx.clone(), &mut actions);
            app.apply_ui_actions(&ctx.clone(), actions);
        });
        out.textures_delta.clear();
        assert_eq!(
            app.view().selected_rows.len(),
            2,
            "Ctrl+Click must keep second row selected on mouse release"
        );
    }

    #[test]
    fn test_inspector_copy_cell_value_emits_clipboard_command() {
        let mut sc = StringColumn::with_capacity("CommandLine", 2, 128);
        sc.push("powershell.exe -enc SQBFAFgA");
        sc.push("cmd.exe /c whoami");
        let table = Arc::new(DataTable::new(vec![sc]).unwrap());
        let view = Arc::new(TableView::full(Arc::clone(&table)));

        let mut app = TimelineApp::default();
        app.raw_df = Some(table);
        app.all_columns = vec!["CommandLine".to_string()];
        app.visible_columns = app.all_columns.clone();
        app.views[0].view_df = Some(view);
        app.views[0].inspector_row = Some(0);

        let ctx = egui::Context::default();
        app.apply_theme_and_font(&ctx);
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 600.0));
        let base_input = egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };

        // 1. Render initial frame so Row Inspector (`Panel::right`, default width 430 at x=770..1200) lays out field `TextEdit`
        let mut out = ctx.run_ui(base_input.clone(), |ui| {
            let mut actions = UiActions::default();
            app.render_row_inspector(ui, &ctx.clone(), &mut actions);
            app.render_main_grid(ui, &ctx.clone(), &mut actions);
        });
        out.textures_delta.clear();
        let field_pos = egui::pos2(900.0, 68.0);

        // 2. Right-click (`PointerButton::Secondary` press frame, then release frame) on the Inspector field
        let mut rclick_press = base_input.clone();
        rclick_press.events = vec![
            egui::Event::PointerMoved(field_pos),
            egui::Event::PointerButton {
                pos: field_pos,
                button: egui::PointerButton::Secondary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            },
        ];
        let mut rclick_release = base_input.clone();
        rclick_release.events = vec![egui::Event::PointerButton {
            pos: field_pos,
            button: egui::PointerButton::Secondary,
            pressed: false,
            modifiers: egui::Modifiers::NONE,
        }];
        for inp in [rclick_press, rclick_release, base_input.clone()] {
            let mut out = ctx.run_ui(inp, |ui| {
                let mut actions = UiActions::default();
                app.render_row_inspector(ui, &ctx.clone(), &mut actions);
                app.render_main_grid(ui, &ctx.clone(), &mut actions);
            });
            out.textures_delta.clear();
        }
        assert!(
            egui::Popup::is_any_open(&ctx),
            "Right-clicking Row Inspector field must open context menu"
        );

        let popup_rects: Vec<_> = ctx.memory(|m| {
            m.areas()
                .visible_layer_ids()
                .into_iter()
                .filter(|l| l.order == egui::Order::Foreground || l.order == egui::Order::Tooltip)
                .filter_map(|l| m.area_rect(l.id).map(|r| (l, r)))
                .collect()
        });
        assert!(
            !popup_rects.is_empty(),
            "Expected visible Foreground popup rect, got none"
        );
        let (_, menu_rect) = popup_rects[0];
        let copy_btn_pos = egui::pos2(menu_rect.left() + 30.0, menu_rect.top() + 36.0);
        let mut lclick_press = base_input.clone();
        lclick_press.events = vec![
            egui::Event::PointerMoved(copy_btn_pos),
            egui::Event::PointerButton {
                pos: copy_btn_pos,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            },
        ];
        let mut out_press = ctx.run_ui(lclick_press, |ui| {
            let mut actions = UiActions::default();
            app.render_row_inspector(ui, &ctx.clone(), &mut actions);
            app.render_main_grid(ui, &ctx.clone(), &mut actions);
        });
        out_press.textures_delta.clear();

        let mut lclick_release = base_input;
        lclick_release.events = vec![egui::Event::PointerButton {
            pos: copy_btn_pos,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: egui::Modifiers::NONE,
        }];
        let mut out = ctx.run_ui(lclick_release, |ui| {
            let mut actions = UiActions::default();
            app.render_row_inspector(ui, &ctx.clone(), &mut actions);
            app.render_main_grid(ui, &ctx.clone(), &mut actions);
        });
        out.textures_delta.clear();

        let copied = out
            .platform_output
            .commands
            .iter()
            .find_map(|cmd| match cmd {
                egui::OutputCommand::CopyText(t) => Some(t.as_str()),
                _ => None,
            });
        assert_eq!(copied, Some("powershell.exe -enc SQBFAFgA"));
    }

    #[test]
    fn test_export_csv_excludes_synthetic_tag_columns() {
        let mut c1 = StringColumn::with_capacity("Timestamp", 2, 64);
        c1.push("2026-12-01 10:00:00");
        c1.push("2026-12-01 10:05:00");
        let mut c2 = StringColumn::with_capacity("Process", 2, 32);
        c2.push("cmd.exe");
        c2.push("powershell.exe");

        let table = Arc::new(DataTable::new(vec![c1, c2]).unwrap());
        let view = TableView::from_row_ids(Arc::clone(&table), vec![1]);

        let mut app = TimelineApp::default();
        app.all_columns = vec!["Timestamp".to_string(), "Process".to_string()];
        app.visible_columns = app.all_columns.clone();
        app.tagged_rows.insert(1, "Suspicious shell".to_string());

        let out_path = std::env::temp_dir().join("ostabex_test_clean_export.csv");
        let written = app.write_view_to_csv(&view, &out_path).unwrap();
        assert_eq!(written, 1);

        let content = std::fs::read_to_string(&out_path).unwrap();
        let _ = std::fs::remove_file(&out_path);

        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines, vec!["Timestamp,Process", "2026-12-01 10:05:00,powershell.exe"]);
    }

    #[test]
    fn test_default_export_target_and_visible_columns_only() {
        let mut c1 = StringColumn::with_capacity("Timestamp", 2, 64);
        c1.push("2026-12-01 10:00:00");
        c1.push("2026-12-01 10:05:00");
        let mut c2 = StringColumn::with_capacity("HiddenCol", 2, 32);
        c2.push("secret1");
        c2.push("secret2");
        let mut c3 = StringColumn::with_capacity("Process", 2, 32);
        c3.push("cmd.exe");
        c3.push("powershell.exe");

        let table = Arc::new(DataTable::new(vec![c1, c2, c3]).unwrap());
        let view = TableView::full(Arc::clone(&table));

        let mut app = TimelineApp::default();
        app.current_csv_path = Some(PathBuf::from("/cases/host01/20261201_MFTECmd.csv"));
        let (dir, fname) = app.default_export_target();
        assert_eq!(dir, Some(PathBuf::from("/cases/host01")));
        assert_eq!(fname, "20261201_MFTECmd_export.csv");

        app.current_csv_path = Some(PathBuf::from("/tmp/events.jsonl"));
        let (dir2, fname2) = app.default_export_target();
        assert_eq!(dir2, Some(PathBuf::from("/tmp")));
        assert_eq!(fname2, "events_export.csv");

        // Export only visible columns (`Process`, `Timestamp` in custom grid order), excluding `HiddenCol`
        app.all_columns = vec![
            "Timestamp".to_string(),
            "HiddenCol".to_string(),
            "Process".to_string(),
        ];
        app.visible_columns = vec!["Process".to_string(), "Timestamp".to_string()];
        app.hidden_columns = vec!["HiddenCol".to_string()];

        let out_path = std::env::temp_dir().join("ostabex_test_vis_only_export.csv");
        let written = app.write_view_to_csv(&view, &out_path).unwrap();
        assert_eq!(written, 2);

        let content = std::fs::read_to_string(&out_path).unwrap();
        let _ = std::fs::remove_file(&out_path);
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(
            lines,
            vec![
                "Process,Timestamp",
                "cmd.exe,2026-12-01 10:00:00",
                "powershell.exe,2026-12-01 10:05:00"
            ]
        );
    }

    #[test]
    fn test_hide_empty_and_same_value_columns_preserves_grid_and_config() {
        let mut c_ts = StringColumn::with_capacity("Time", 3, 64);
        let mut c_host = StringColumn::with_capacity("Computer", 3, 48);
        let mut c_blank = StringColumn::with_capacity("UnusedPayload", 3, 8);
        for t in ["10:01", "10:02", "10:03"] {
            c_ts.push(t);
            c_host.push("WKSTN-01");
            c_blank.push_empty();
        }
        let cols = vec![
            "Time".to_string(),
            "Computer".to_string(),
            "UnusedPayload".to_string(),
        ];
        let table = Arc::new(DataTable::new(vec![c_ts, c_host, c_blank]).unwrap());
        let view = Arc::new(TableView::full(Arc::clone(&table)));

        let mut app = TimelineApp::default();
        app.header_signature = persistence::compute_header_signature(&cols);
        app.raw_df = Some(table);
        app.all_columns = cols.clone();
        app.visible_columns = cols;
        app.frozen_data_cols = 2;
        app.views[0].view_df = Some(view);

        let mut actions = UiActions::default();
        let hidden_n = app.hide_empty_or_constant_columns(&mut actions);
        assert_eq!(hidden_n, 2);
        assert_eq!(app.visible_columns, vec!["Time".to_string()]);
        assert_eq!(
            app.hidden_columns,
            vec!["Computer".to_string(), "UnusedPayload".to_string()]
        );
        assert_eq!(app.frozen_data_cols, 1);
        // Must NOT overwrite persistent schema layouts in `app_config`
        assert!(app.app_config.layouts.is_empty());

        // Degenerate case: if all columns are constant/empty, at least 1 column stays visible
        let mut d1 = StringColumn::with_capacity("OnlyA", 2, 16);
        let mut d2 = StringColumn::with_capacity("OnlyB", 2, 16);
        for _ in 0..2 {
            d1.push("same");
            d2.push_empty();
        }
        let deg_cols = vec!["OnlyA".to_string(), "OnlyB".to_string()];
        let deg_table = Arc::new(DataTable::new(vec![d1, d2]).unwrap());
        app.raw_df = Some(Arc::clone(&deg_table));
        app.all_columns = deg_cols.clone();
        app.visible_columns = deg_cols;
        app.hidden_columns.clear();
        app.views[0].view_df = Some(Arc::new(TableView::full(deg_table)));

        let deg_hidden = app.hide_empty_or_constant_columns(&mut actions);
        assert_eq!(deg_hidden, 1);
        assert_eq!(app.visible_columns, vec!["OnlyA".to_string()]);
        assert_eq!(app.hidden_columns, vec!["OnlyB".to_string()]);
    }

    #[test]
    fn test_zero_debounce_disables_live_search_until_enter_and_quantizes_steps() {
        assert_eq!(quantize_debounce_ms(0), 0);
        assert_eq!(quantize_debounce_ms(100), 100);
        assert_eq!(quantize_debounce_ms(249), 200);
        assert_eq!(quantize_debounce_ms(250), 300);
        assert_eq!(quantize_debounce_ms(5000), 5000);
        assert_eq!(quantize_debounce_ms(9500), 5000);

        let mut app = sample_app();
        let ctx = egui::Context::default();
        app.global_regex_debounce_ms = 0;
        app.col_filter_debounce_ms = 0;

        // 1. Typing in Global Regex when delay == 0 must NOT arm timer or recompute until Enter
        app.view_mut().global_search = "beacon".to_string();
        app.apply_ui_actions(
            &ctx,
            UiActions {
                schedule_global_regex_debounce: true,
                ..Default::default()
            },
        );
        assert!(app.pending_debounce_until.is_none());
        assert!(app.unapplied_filter_edits);
        assert_eq!(
            app.view().view_df.as_ref().unwrap().height(),
            5,
            "View must remain unfiltered before pressing Enter when global_regex_debounce_ms == 0"
        );

        // 2. Pressing Enter (`trigger_recompute: true`) runs the search immediately
        app.apply_ui_actions(
            &ctx,
            UiActions {
                trigger_recompute: true,
                ..Default::default()
            },
        );
        assert!(!app.unapplied_filter_edits);
        assert_eq!(app.view().view_df.as_ref().unwrap().height(), 1);

        // 3. Typing in a Column Filter when delay == 0 also waits for Enter
        app.view_mut().global_search.clear();
        let cf = app
            .view_mut()
            .column_filters
            .entry("Host".to_string())
            .or_default();
        cf.op = FilterOp::Regex;
        cf.query = "^srv".to_string();
        app.apply_ui_actions(
            &ctx,
            UiActions {
                schedule_debounced_recompute: true,
                ..Default::default()
            },
        );
        assert!(app.pending_debounce_until.is_none());
        assert!(app.unapplied_filter_edits);
        assert_eq!(app.view().view_df.as_ref().unwrap().height(), 1); // still previous view

        // Pressing Enter applies the column filter (`srv01` has 2 rows)
        app.apply_ui_actions(
            &ctx,
            UiActions {
                trigger_recompute: true,
                ..Default::default()
            },
        );
        assert!(!app.unapplied_filter_edits);
        assert_eq!(app.view().view_df.as_ref().unwrap().height(), 2);

        // 4. `Reset UI` restores default delays (`1000ms` global, `100ms` column)
        assert!(app.reset_appearance_to_defaults());
        assert_eq!(
            app.global_regex_debounce_ms,
            DEFAULT_GLOBAL_REGEX_DEBOUNCE_MS
        );
        assert_eq!(app.col_filter_debounce_ms, DEFAULT_COL_FILTER_DEBOUNCE_MS);
    }

    #[test]
    fn test_main_and_settings_toolbar_menus_render_without_panics() {
        let mut app = sample_app();
        let ctx = egui::Context::default();
        app.apply_theme_and_font(&ctx);
        let raw_input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1280.0, 720.0),
            )),
            ..Default::default()
        };
        let mut out = ctx.run_ui(raw_input, |ui| {
            let mut actions = UiActions::default();
            egui::Panel::top("top_panel").show(ui, |ui| {
                app.render_top_toolbar(ui, &mut actions);
                app.render_time_slicer_bar(ui, &mut actions);
                app.render_group_by_bar(ui, &mut actions);
            });
            app.render_main_grid(ui, &ctx.clone(), &mut actions);
            app.apply_ui_actions(&ctx.clone(), actions);
        });
        out.textures_delta.clear();
    }
}
