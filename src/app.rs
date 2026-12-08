use crate::formatter;
use crate::loader;
use crate::persistence;
use crate::types::{
    escape_regex_literal, get_cell_cow, DetectedFileFormat, FilterOp, TsDateOrder, UiActions,
    ViewSlot, APP_NAME, APP_VERSION, DEFAULT_FONT_SIZE, FILTER_DEBOUNCE_MS, FONT_SIZE_OPTIONS,
    GLOBAL_REGEX_DEBOUNCE_MS, INTERNAL_ID_COL, MAX_FONT_SIZE, MAX_LOG_ENTRIES,
    MAX_TAG_COMMENT_CHARS, MIN_FONT_SIZE, NUM_VIEWS,
};
use eframe::egui::{
    self, Color32, FontData, FontDefinitions, FontFamily, FontId, RichText, TextStyle,
};
use egui_extras::{Column, TableBuilder};
use polars_core::prelude::{
    BooleanChunked, Column as PolarsColumn, DataFrame, DataType, IntoColumn, NamedFrom, Series,
    SortMultipleOptions,
};
use polars_io::csv::write::CsvWriter;
use polars_io::SerWriter;
use polars_lazy::prelude::{col, len, lit, Expr, GetOutput, IntoLazy, LazyFrame};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub struct TimelineApp {
    pub current_csv_path: Option<PathBuf>,
    pub pending_window_title: Option<String>,
    pub raw_df: Option<Arc<DataFrame>>,

    // Theme & Dynamic Font Scaling (10pt - 16pt)
    pub dark_mode: bool,
    pub font_size: f32,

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

    // Interactive Gesture & Popup State
    pub dragged_col: Option<(usize, egui::Pos2)>,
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
            dragged_col: None,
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

    /// Validates that `bytes` is a single-face TrueType (`sfnt`) font with intact required tables
    /// before passing it to `egui`/`ab_glyph` (which panics on `.ttc`, CFF/OTF, or cloud-stub files).
    pub fn is_valid_truetype_sfnt(bytes: &[u8]) -> bool {
        if bytes.len() < 12 {
            return false;
        }
        let magic = &bytes[0..4];
        if magic != [0x00, 0x01, 0x00, 0x00] && magic != b"true" {
            return false;
        }
        let num_tables = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
        if num_tables == 0 || num_tables > 128 {
            return false;
        }
        let Some(dir_end) = 12usize.checked_add(num_tables.saturating_mul(16)) else {
            return false;
        };
        if dir_end > bytes.len() {
            return false;
        }

        let mut required_mask: u8 = 0;
        for i in 0..num_tables {
            let rec = &bytes[12 + i * 16..12 + (i + 1) * 16];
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
                b"cmap" => required_mask |= 1 << 0,
                b"head" => required_mask |= 1 << 1,
                b"hhea" => required_mask |= 1 << 2,
                b"hmtx" => required_mask |= 1 << 3,
                b"maxp" => required_mask |= 1 << 4,
                b"loca" => required_mask |= 1 << 5,
                b"glyf" => required_mask |= 1 << 6,
                _ => {}
            }
        }
        required_mask == 0x7F
    }

    /// Discovers and registers system `.ttf` fallback fonts for Arabic and CJK/Unicode text.
    pub fn configure_multilingual_fonts(&mut self, ctx: &egui::Context) {
        let mut fonts = FontDefinitions::default();
        let mut candidate_paths: Vec<PathBuf> = Vec::new();

        // Pure .ttf files for Arabic (U+0600 / U+FE70) and Chinese/CJK (U+4E00..U+9FFF)
        let static_paths: &[&str] = &[
            "C:\\Windows\\Fonts\\tahoma.ttf",
            "C:\\Windows\\Fonts\\arial.ttf",
            "C:\\Windows\\Fonts\\segoeui.ttf",
            "C:\\Windows\\Fonts\\simhei.ttf",
            "C:\\Windows\\Fonts\\kaiu.ttf",
            "C:\\Windows\\Fonts\\malgun.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/TTF/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
            "/usr/share/fonts/truetype/noto/NotoSansArabic-Regular.ttf",
            "/usr/share/fonts/noto/NotoSansArabic-Regular.ttf",
            "/usr/share/fonts/truetype/wqy/wqy-microhei.ttf",
            "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttf",
            "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
            "/usr/share/fonts/truetype/arphic/uming.ttf",
            "/usr/share/fonts/truetype/arphic/ukai.ttf",
            "/System/Library/Fonts/Supplemental/Tahoma.ttf",
            "/System/Library/Fonts/Supplemental/Arial.ttf",
            "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
            "/Library/Fonts/Arial Unicode.ttf",
        ];

        for s in static_paths {
            let pb = PathBuf::from(s);
            if pb.exists() && !candidate_paths.contains(&pb) {
                candidate_paths.push(pb);
            }
        }

        #[cfg(not(windows))]
        {
            for query in [
                "DejaVu Sans:fontformat=TrueType",
                ":lang=ar:fontformat=TrueType",
                ":lang=zh:fontformat=TrueType",
                ":lang=ja:fontformat=TrueType",
            ] {
                if let Ok(out) = std::process::Command::new("fc-match")
                    .args(["-f", "%{file}", query])
                    .output()
                {
                    let p_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if p_str.to_ascii_lowercase().ends_with(".ttf") {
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
                if !Self::is_valid_truetype_sfnt(&bytes) {
                    self.log_warn(format!(
                        "Skipped non-standard or stub font file '{}'",
                        path.display()
                    ));
                    continue;
                }
                let font_name = format!("sys_fallback_{}", idx);
                fonts
                    .font_data
                    .insert(font_name.clone(), FontData::from_owned(bytes));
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
                        "Loaded multilingual .ttf fallback fonts: {}",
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
        ctx.set_theme(if self.dark_mode {
            egui::ThemePreference::Dark
        } else {
            egui::ThemePreference::Light
        });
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
        ctx.set_visuals(visuals);

        let sz = self.font_size.clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
        let mut style = (*ctx.style()).clone();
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
        ctx.set_style(style);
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

    /// Resets both font size (`13pt`) and theme (`Dark`) to their defaults (`Ctrl+0` / `Reset UI`).
    pub fn reset_appearance_to_defaults(&mut self) -> bool {
        let changed = (self.font_size - DEFAULT_FONT_SIZE).abs() > 0.1 || !self.dark_mode;
        self.font_size = DEFAULT_FONT_SIZE;
        self.dark_mode = true;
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

    /// Saves column visibility, order, widths, and lock count to plain-text `~/.ostabex_views.cfg`.
    pub fn save_view_settings(&mut self) {
        if self.header_signature.is_empty() || self.all_columns.is_empty() {
            return;
        }
        self.widths_dirty = false;
        let path = persistence::config_file_path();
        let prefix = format!("{}|", self.header_signature);
        let mut lines: Vec<String> = vec![
            "# ostabex_views_v1 (plain-text column layouts: sig|visible_cols|hidden_cols|col_widths|frozen_cols)".to_string(),
        ];

        if let Ok(bytes) = std::fs::read(&path) {
            if !bytes.contains(&0) {
                if let Ok(content) = std::str::from_utf8(&bytes) {
                    for line in content.lines() {
                        if persistence::is_valid_views_cfg_line(line) && !line.starts_with(&prefix)
                        {
                            lines.push(line.replace('\x1f', ";"));
                        }
                    }
                } else {
                    self.log_warn(format!(
                        "Ignored non-UTF8 content in {:?} and reinitializing plain-text config.",
                        path
                    ));
                }
            } else {
                self.log_warn(format!(
                    "Ignored binary content in {:?} and reinitializing plain-text config.",
                    path
                ));
            }
        }

        let vis_str: Vec<String> = self
            .visible_columns
            .iter()
            .map(|c| persistence::escape_cfg_item(c))
            .collect();
        let hid_str: Vec<String> = self
            .hidden_columns
            .iter()
            .map(|c| persistence::escape_cfg_item(c))
            .collect();
        let widths_str: Vec<String> = self
            .column_widths
            .iter()
            .map(|(k, v)| format!("{}:{:.1}", persistence::escape_cfg_item(k), v))
            .collect();

        lines.push(format!(
            "{}|{}|{}|{}|{}",
            self.header_signature,
            vis_str.join(";"),
            hid_str.join(";"),
            widths_str.join(";"),
            self.frozen_data_cols
        ));

        match File::create(&path) {
            Ok(mut file) => {
                for l in lines {
                    let _ = writeln!(file, "{}", l);
                }
            }
            Err(e) => {
                self.log_warn(format!("Could not save view layout to {:?}: {}", path, e));
            }
        }
    }

    /// Loads saved column layout for `header_signature` from validated plain-text `~/.ostabex_views.cfg`.
    pub fn load_view_settings(&mut self) -> bool {
        if self.header_signature.is_empty() {
            return false;
        }
        let cfg_path = persistence::config_file_path();
        let Ok(bytes) = std::fs::read(&cfg_path) else {
            return false;
        };
        if bytes.contains(&0) {
            self.log_warn(format!(
                "Rejected {:?}: contains binary NUL bytes (expected plain-text config).",
                cfg_path
            ));
            return false;
        }
        let Ok(content) = std::str::from_utf8(&bytes) else {
            self.log_warn(format!(
                "Rejected {:?}: invalid UTF-8 (expected plain-text config).",
                cfg_path
            ));
            return false;
        };
        let prefix = format!("{}|", self.header_signature);

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if !persistence::is_valid_views_cfg_line(trimmed) {
                self.log_warn(format!(
                    "Skipped malformed line in {:?}: '{}'",
                    cfg_path,
                    trimmed.chars().take(60).collect::<String>()
                ));
                continue;
            }
            if !trimmed.starts_with(&prefix) {
                continue;
            }
            let parts: Vec<&str> = trimmed.splitn(5, '|').collect();
            let saved_vis = persistence::split_cfg_items(parts[1]);
            let saved_hid = persistence::split_cfg_items(parts[2]);

            if !saved_vis.is_empty() && saved_vis.iter().all(|c| self.all_columns.contains(c)) {
                self.visible_columns = saved_vis;
                self.hidden_columns = saved_hid
                    .into_iter()
                    .filter(|c| self.all_columns.contains(c))
                    .collect();

                for kv in persistence::split_cfg_items(parts[3]) {
                    if let Some((k, v_str)) = kv.rsplit_once(':') {
                        if let Ok(w) = v_str.parse::<f32>() {
                            self.column_widths.insert(k.to_string(), w.clamp(70.0, 1200.0));
                        }
                    }
                }
                if let Some(fc_str) = parts.get(4) {
                    if let Ok(fc) = fc_str.parse::<usize>() {
                        self.frozen_data_cols = fc.min(self.visible_columns.len());
                    }
                }
                self.layout_epoch = self.layout_epoch.wrapping_add(1);
                if trimmed.contains('\x1f') {
                    self.save_view_settings();
                }
                return true;
            }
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
        let load_res = loader::load_dataframe_from_path(&path, detected_fmt);

        match load_res {
            Ok(df_with_id) => {
                let orig_cols: Vec<String> = df_with_id
                    .get_column_names()
                    .iter()
                    .filter(|s| ***s != INTERNAL_ID_COL)
                    .map(|s| s.to_string())
                    .collect();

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
                persistence::register_os_recent_file(&path);

                self.header_signature = persistence::compute_header_signature(&orig_cols);
                self.detected_profile = formatter::detect_schema(&orig_cols, is_jsonl);

                self.timestamp_columns =
                    formatter::detect_timestamp_columns(&df_with_id, &orig_cols);
                self.numeric_columns = formatter::detect_numeric_columns(
                    &df_with_id,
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
                self.dragged_col = None;

                let restored_layout = self.load_view_settings();
                let restored_tags = self.load_tags_sidecar(df_with_id.height());
                self.file_epoch = self.file_epoch.wrapping_add(1);
                self.layout_epoch = self.layout_epoch.wrapping_add(1);
                self.hovered_grid_col = None;
                self.active_popup_col = None;

                self.log_info(format!(
                    "Loaded '{}' ({} rows, {} cols, profile: {}, TS cols: {:?}, Num cols: {:?})",
                    path.display(),
                    df_with_id.height(),
                    self.all_columns.len(),
                    self.detected_profile,
                    self.timestamp_columns,
                    self.numeric_columns
                ));

                self.status_msg = format!(
                    "Loaded {} | Rows: {} | Cols: {} (TS: {}, Num: {}){}{}",
                    short_filename,
                    df_with_id.height(),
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

                let arc_df = Arc::new(df_with_id);
                self.raw_df = Some(Arc::clone(&arc_df));
                self.active_view = 0;
                let default_slot = ViewSlot {
                    time_col: guessed_time_col,
                    normalize_ts: true,
                    show_ts_ms: false,
                    inspector_pretty: true,
                    group_sort: Some(("Count".to_string(), true)),
                    view_df: Some(arc_df),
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

    /// Builds the Polars `LazyFrame` filter pipeline for the active view.
    pub fn build_filtered_lazyframe(&self, ignore_checkbox_col: Option<&str>) -> Option<LazyFrame> {
        let raw = self.raw_df.as_ref()?;
        let mut lf = (**raw).clone().lazy();
        let v = self.view();

        for (col_name, cf) in &v.column_filters {
            let str_col = col(col_name).cast(DataType::String).fill_null(lit(""));
            let q = cf.query.trim();
            if !q.is_empty() {
                let expr = match cf.op {
                    FilterOp::Regex => str_col
                        .clone()
                        .str()
                        .contains(lit(format!("(?i){}", q)), false),
                    FilterOp::NotContains => str_col
                        .clone()
                        .str()
                        .contains(lit(format!("(?i){}", q)), false)
                        .not(),
                    FilterOp::Equals => str_col
                        .clone()
                        .str()
                        .to_lowercase()
                        .eq(lit(q.to_lowercase())),
                };
                lf = lf.filter(expr);
            }

            if ignore_checkbox_col != Some(col_name.as_str()) && !cf.selected_values.is_empty() {
                let distinct_expr = cf
                    .selected_values
                    .iter()
                    .map(|val| str_col.clone().eq(lit(val.as_str())))
                    .reduce(|prev, e| prev.or(e));
                if let Some(expr) = distinct_expr {
                    lf = lf.filter(expr);
                }
            }
        }

        if !v.time_col.is_empty() && self.all_columns.contains(&v.time_col) {
            let ts_order = self.timestamp_columns.get(&v.time_col).copied();
            let prefer_dmy = ts_order.map_or(true, |o| o.prefers_day_first());
            let t_col = if let Some(order) = ts_order {
                Self::normalized_ts_expr(&v.time_col, order)
            } else {
                col(&v.time_col).cast(DataType::String)
            };
            if !v.time_from.trim().is_empty() {
                let norm_from =
                    formatter::normalize_timestamp_bound(v.time_from.trim(), false, prefer_dmy);
                lf = lf.filter(t_col.clone().gt_eq(lit(norm_from)));
            }
            if !v.time_to.trim().is_empty() {
                let norm_to =
                    formatter::normalize_timestamp_bound(v.time_to.trim(), true, prefer_dmy);
                lf = lf.filter(t_col.lt_eq(lit(norm_to)));
            }
        }

        let g = v.global_search.trim();
        if !g.is_empty() {
            let pat = format!("(?i){}", g);
            let mut global_expr = self
                .visible_columns
                .iter()
                .map(|c| {
                    col(c)
                        .cast(DataType::String)
                        .str()
                        .contains(lit(pat.clone()), false)
                })
                .reduce(|prev, e| prev.or(e));

            // Also match tagged rows whose analyst comment matches the global regex (`O(tagged_rows)`).
            for matched_id in self.matching_tagged_comment_row_ids(&pat) {
                let id_expr = col(INTERNAL_ID_COL).eq(lit(matched_id));
                global_expr = Some(match global_expr {
                    Some(prev) => prev.or(id_expr),
                    None => id_expr,
                });
            }

            if let Some(expr) = global_expr {
                lf = lf.filter(expr);
            }
        }

        Some(lf)
    }

    /// Evaluates the global regex pattern against non-empty tagged row comments and returns matching row IDs.
    pub fn matching_tagged_comment_row_ids(&self, pat: &str) -> Vec<u32> {
        let mut ids: Vec<u32> = Vec::new();
        let mut comments: Vec<&str> = Vec::new();
        for (&id, comment) in &self.tagged_rows {
            if !comment.is_empty() {
                ids.push(id);
                comments.push(comment.as_str());
            }
        }
        if ids.is_empty() {
            return Vec::new();
        }
        let Ok(df) = DataFrame::new(vec![
            Series::new("id".into(), ids).into(),
            Series::new("comment".into(), comments).into(),
        ]) else {
            return Vec::new();
        };
        let Ok(matched) = df
            .lazy()
            .filter(col("comment").str().contains(lit(pat.to_string()), false))
            .collect()
        else {
            return Vec::new();
        };
        matched
            .column("id")
            .ok()
            .and_then(|c| c.u32().ok())
            .map(|ca| ca.into_no_null_iter().collect())
            .unwrap_or_default()
    }

    /// Builds a Polars `Expr` normalizing `[TS]` strings to canonical `YYYY-MM-DD HH:MM:SS.SSS` for chronological sorting and time slicing.
    fn normalized_ts_expr(col_name: &str, order: TsDateOrder) -> Expr {
        let prefer_dmy = order.prefers_day_first();
        col(col_name).cast(DataType::String).map(
            move |c: PolarsColumn| {
                let ca = c.str()?;
                let out = ca.apply_into_string_amortized(|val, buf| {
                    formatter::write_normalized_ts_sort_key(val, prefer_dmy, buf);
                });
                Ok(Some(out.into_column()))
            },
            GetOutput::from_type(DataType::String),
        )
    }

    /// Executes the Polars filter, sort, tag mask, and single-pass group-by pipeline for the active view.
    pub fn recompute_view(&mut self) {
        self.pending_debounce_until = None;
        let Some(raw) = &self.raw_df else {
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

            if let Some(old_df) = &v.view_df {
                if let Ok(id_col) = old_df.column(INTERNAL_ID_COL).and_then(|c| c.u32()) {
                    for &r in &v.selected_rows {
                        if let Some(id) = id_col.get(r) {
                            sel_ids.insert(id);
                        }
                    }
                    cur_id = v
                        .cursor_row
                        .and_then(|r| id_col.get(r))
                        .or_else(|| v.selected_rows.iter().copied().min().and_then(|r| id_col.get(r)));
                    anc_id = v.anchor_row.and_then(|r| id_col.get(r));
                    insp_id = v.inspector_row.and_then(|r| id_col.get(r));
                }
            }
            (had_sel, sel_ids, cur_id, anc_id, insp_id)
        };

        let Some(mut lf) = self.build_filtered_lazyframe(None) else {
            return;
        };

        if let Some((scol, desc)) = &self.view().sort_col {
            let sort_opts = SortMultipleOptions::default()
                .with_order_descending(*desc)
                .with_nulls_last(true);

            if self.numeric_columns.contains(scol) {
                lf = lf.sort_by_exprs([col(scol).cast(DataType::Float64)], sort_opts);
            } else if let Some(&ts_order) = self.timestamp_columns.get(scol) {
                lf = lf.sort_by_exprs([Self::normalized_ts_expr(scol, ts_order)], sort_opts);
            } else {
                lf = lf.sort([scol.as_str()], sort_opts);
            }
        }

        match lf.collect() {
            Ok(mut filtered) => {
                if self.view().only_show_tagged {
                    if let Ok(id_u32) = filtered.column(INTERNAL_ID_COL).and_then(|c| c.u32()) {
                        let mask: BooleanChunked = id_u32
                            .into_iter()
                            .map(|opt_id| {
                                opt_id.map_or(false, |id| self.tagged_rows.contains_key(&id))
                            })
                            .collect();
                        if let Ok(tagged_df) = filtered.filter(&mask) {
                            filtered = tagged_df;
                        }
                    }
                }

                let filtered_height = filtered.height();

                // Single-pass Group-By: aggregate on already-filtered `filtered` DataFrame instead of scanning `raw_df` twice!
                let new_grouped_df = if !self.view().group_by_cols.is_empty() {
                    let grp_exprs: Vec<Expr> =
                        self.view().group_by_cols.iter().map(|c| col(c)).collect();
                    let (g_sort_col, g_desc) = self
                        .view()
                        .group_sort
                        .clone()
                        .filter(|(sc, _)| sc == "Count" || self.view().group_by_cols.contains(sc))
                        .unwrap_or_else(|| ("Count".to_string(), true));

                    let g_opts = SortMultipleOptions::default()
                        .with_order_descending(g_desc)
                        .with_nulls_last(true);

                    let mut grouped_lf = filtered
                        .clone()
                        .lazy()
                        .group_by(grp_exprs)
                        .agg([len().alias("Count")]);
                    if g_sort_col != "Count" && self.numeric_columns.contains(&g_sort_col) {
                        grouped_lf = grouped_lf
                            .sort_by_exprs([col(&g_sort_col).cast(DataType::Float64)], g_opts);
                    } else if let Some(&ts_order) = self.timestamp_columns.get(&g_sort_col) {
                        grouped_lf = grouped_lf
                            .sort_by_exprs([Self::normalized_ts_expr(&g_sort_col, ts_order)], g_opts);
                    } else {
                        grouped_lf = grouped_lf.sort([g_sort_col.as_str()], g_opts);
                    }

                    grouped_lf.collect().ok().map(Arc::new)
                } else {
                    None
                };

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
                    if let Ok(id_u32) = filtered.column(INTERNAL_ID_COL).and_then(|c| c.u32()) {
                        for (new_idx, opt_id) in id_u32.into_iter().enumerate() {
                            let Some(id) = opt_id else {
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
                }

                let v_mut = self.view_mut();
                if had_selection && !new_selected_rows.is_empty() {
                    let target_cursor = new_cursor_row.or(first_selected_new_idx);
                    v_mut.selected_rows = new_selected_rows;
                    v_mut.cursor_row = target_cursor;
                    v_mut.anchor_row = new_anchor_row.or(target_cursor);
                    v_mut.inspector_row = new_inspector_row;
                    v_mut.view_df = Some(Arc::new(filtered));
                    v_mut.grouped_df = new_grouped_df;
                    v_mut.dirty = false;
                    self.scroll_to_row = target_cursor;
                    self.reset_vscroll_to_top = false;
                } else {
                    v_mut.selected_rows.clear();
                    v_mut.anchor_row = None;
                    v_mut.cursor_row = None;
                    v_mut.inspector_row = new_inspector_row;
                    v_mut.view_df = Some(Arc::new(filtered));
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

        let Some(base_lf) = self.build_filtered_lazyframe(Some(col_name)) else {
            return;
        };

        if let Ok(gdf) = base_lf
            .group_by([col(col_name).cast(DataType::String).fill_null(lit(""))])
            .agg([len().alias("Count")])
            .sort(
                ["Count"],
                SortMultipleOptions::default().with_order_descending(true),
            )
            .limit(500)
            .collect()
        {
            let cols = gdf.get_columns();
            if cols.len() >= 2 {
                let count_u32 = cols[1].u32().ok();
                for i in 0..gdf.height() {
                    let val = get_cell_cow(&cols[0], i)
                        .map(|c| c.into_owned())
                        .unwrap_or_default();
                    let count = count_u32
                        .and_then(|ca| ca.get(i))
                        .or_else(|| {
                            cols[1]
                                .get(i)
                                .ok()
                                .and_then(|v| v.to_string().parse::<u32>().ok())
                        })
                        .unwrap_or(0);
                    self.popup_distinct_vals.push((val, count));
                }
            }
        }
    }

    /// Exports all unique non-empty values (without counters) for `col_name` in the current view,
    /// respecting any active search term in the Unique Values window.
    pub fn export_distinct_values(&mut self, col_name: &str) {
        let Some(base_lf) = self.build_filtered_lazyframe(Some(col_name)) else {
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

        let Ok(gdf) = base_lf
            .group_by([col(col_name).cast(DataType::String).fill_null(lit(""))])
            .agg([len().alias("Count")])
            .sort(
                ["Count"],
                SortMultipleOptions::default().with_order_descending(true),
            )
            .collect()
        else {
            self.log_error(format!(
                "Failed to compute unique values for column '{}'",
                col_name
            ));
            return;
        };

        let Some(val_col) = gdf.get_columns().first() else {
            return;
        };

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

                for i in 0..gdf.height() {
                    let Some(val_cow) = get_cell_cow(val_col, i) else {
                        continue;
                    };
                    if val_cow.is_empty() {
                        continue;
                    }
                    if !search_lower.is_empty() && !val_cow.to_lowercase().contains(&search_lower) {
                        continue;
                    }

                    let write_res = if is_csv_ext
                        && (val_cow.contains(',')
                            || val_cow.contains('"')
                            || val_cow.contains('\n')
                            || val_cow.contains('\r'))
                    {
                        writeln!(writer, "\"{}\"", val_cow.replace('"', "\"\""))
                    } else if val_cow.contains('\n') || val_cow.contains('\r') {
                        let single_line = val_cow.replace('\r', "").replace('\n', " ");
                        writeln!(writer, "{}", single_line)
                    } else {
                        writeln!(writer, "{}", val_cow)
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
        if let Some(series) = self
            .view()
            .view_df
            .as_ref()
            .and_then(|df| df.column(col_name).ok())
        {
            let sample_len = series.len().min(250);
            for i in 0..sample_len {
                if let Some(raw_cow) = get_cell_cow(series, i) {
                    let disp = self.format_cell_text(col_name, &raw_cow);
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

    /// Exports the active view's rows and visible columns (plus `TAG` and `TAG_COMMENT`) to a CSV file.
    pub fn export_csv(&mut self) {
        let Some(target_df) = self.view().view_df.clone() else {
            return;
        };
        let only_tagged = self.view().only_show_tagged;
        let default_name = if only_tagged {
            "ostabex_tagged_export.csv"
        } else {
            "ostabex_filtered_view.csv"
        };
        let Some(path) = rfd::FileDialog::new()
            .set_file_name(default_name)
            .add_filter("CSV", &["csv"])
            .save_file()
        else {
            return;
        };

        let tag_values: Vec<&str> = target_df
            .column(INTERNAL_ID_COL)
            .and_then(|c| c.u32())
            .map(|ca| {
                ca.into_iter()
                    .map(|opt_id| {
                        if opt_id.map_or(false, |id| self.tagged_rows.contains_key(&id)) {
                            "TAGGED"
                        } else {
                            ""
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        let comment_values: Vec<String> = target_df
            .column(INTERNAL_ID_COL)
            .and_then(|c| c.u32())
            .map(|ca| {
                ca.into_iter()
                    .map(|opt_id| {
                        opt_id
                            .and_then(|id| self.tagged_rows.get(&id))
                            .map(|s| persistence::escape_tag_comment_single_line(s))
                            .unwrap_or_default()
                    })
                    .collect()
            })
            .unwrap_or_default();

        let has_any_comments = comment_values.iter().any(|c| !c.is_empty());
        let mut export_series: Vec<PolarsColumn> = Vec::with_capacity(self.visible_columns.len() + 2);
        export_series.push(Series::new("TAG".into(), tag_values).into());
        if has_any_comments || only_tagged {
            export_series.push(Series::new("TAG_COMMENT".into(), comment_values).into());
        }
        for col_name in &self.visible_columns {
            if let Ok(s) = target_df.column(col_name) {
                export_series.push(s.clone());
            }
        }

        match DataFrame::new(export_series) {
            Ok(mut out_df) => match File::create(&path) {
                Ok(mut file) => match CsvWriter::new(&mut file)
                    .include_header(true)
                    .finish(&mut out_df)
                {
                    Ok(_) => {
                        let msg = format!(
                            "Exported {} rows ({} visible columns) to {:?}",
                            out_df.height(),
                            self.visible_columns.len(),
                            path
                        );
                        self.log_info(&msg);
                        self.status_msg = msg;
                    }
                    Err(e) => self.log_error(format!("CSV Write Error {:?}: {}", path, e)),
                },
                Err(e) => self.log_error(format!("Export File Create Error {:?}: {}", path, e)),
            },
            Err(e) => self.log_error(format!("Export DataFrame Error: {}", e)),
        }
    }

    /// Toggles tags on all currently selected rows (`Ctrl+T`) and persists to `<file>.ostabex_tags`.
    pub fn toggle_tags_on_selection(&mut self) -> bool {
        let Some(df) = self.view().view_df.clone() else {
            return false;
        };
        let Some(id_series) = df.column(INTERNAL_ID_COL).ok().and_then(|s| s.u32().ok()) else {
            return false;
        };

        let selected_ids: Vec<u32> = self
            .view()
            .selected_rows
            .iter()
            .filter_map(|&r_idx| id_series.get(r_idx))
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

        if ctx.wants_keyboard_input() {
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
    /// Renders the top control toolbar (File I/O, Tag Dir/Load, View1..3, Regex, TS Norm, Locked, Hidden, Theme, Font).
    pub fn render_top_toolbar(&mut self, ui: &mut egui::Ui, actions: &mut UiActions) {
        let active_col = self.active_filter_color();
        let has_view_df = self.view().view_df.is_some();

        ui.horizontal_wrapped(|ui| {
            if ui.button("Open").clicked() {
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

            if has_view_df
                && ui
                    .button("Export")
                    .on_hover_text("Exports current view (filtered rows and visible columns in current order) to CSV")
                    .clicked()
            {
                self.export_csv();
            }

            let tag_dir_label = if self.tags_working_dir.is_some() {
                RichText::new("Tag Dir*").color(active_col).strong()
            } else {
                RichText::new("Tag Dir")
            };
            ui.menu_button(tag_dir_label, |ui| {
                ui.label(RichText::new("Working folder for saving .ostabex_tags files:").weak());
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
                    ui.close_menu();
                }
                if self.tags_working_dir.is_some()
                    && ui.button("Reset to Default (CSV Folder)").clicked()
                {
                    self.tags_working_dir = None;
                    self.tag_write_warned = false;
                    self.log_info("Reset tags working folder to default CSV folder.");
                    self.status_msg =
                        "Tags working folder reset to default CSV folder.".to_string();
                    ui.close_menu();
                }
            });

            if has_view_df
                && ui
                    .button("Load Tags")
                    .on_hover_text("Apply an external .ostabex_tags file to the current timeline (verifies row numbers are within bounds)")
                    .clicked()
            {
                if self.apply_external_tag_file() {
                    actions.trigger_recompute = true;
                }
            }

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
            let regex_resp = ui
                .add(
                    egui::TextEdit::singleline(&mut self.view_mut().global_search)
                        .desired_width(135.0),
                )
                .on_hover_text("Case-insensitive regex search across all visible columns and tagged event comments (waits 1s after typing or press Enter)");
            if regex_resp.changed() {
                actions.schedule_global_regex_debounce = true;
            }
            if regex_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                self.pending_debounce_until = None;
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
                    ui.close_menu();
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
                                ui.close_menu();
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
                        ui.close_menu();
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

                if ui
                    .selectable_label(self.show_logs, format!("Logs ({})", self.app_logs.len()))
                    .on_hover_text("Open bounded in-memory warning/error log buffer (max 200 entries)")
                    .clicked()
                {
                    self.show_logs = !self.show_logs;
                }

                if ui
                    .button("Reset UI")
                    .on_hover_text("Reset font size (13pt) and theme/colors (Dark) to default (Ctrl+0)")
                    .clicked()
                    && self.reset_appearance_to_defaults()
                {
                    actions.style_changed = true;
                }

                let theme_btn = if self.dark_mode {
                    "Theme: Dark"
                } else {
                    "Theme: Light"
                };
                if ui
                    .button(theme_btn)
                    .on_hover_text("Toggle between Dark and Light theme")
                    .clicked()
                {
                    self.dark_mode = !self.dark_mode;
                    actions.style_changed = true;
                }

                egui::ComboBox::from_id_salt("font_size_dropdown")
                    .width(78.0)
                    .selected_text(format!("Font: {:.0}", self.font_size))
                    .show_ui(ui, |ui| {
                        for &sz in &FONT_SIZE_OPTIONS {
                            let label = if (sz - DEFAULT_FONT_SIZE).abs() < 0.1 {
                                format!("{:.0} (Def)", sz)
                            } else {
                                format!("{:.0}", sz)
                            };
                            if ui.selectable_value(&mut self.font_size, sz, label).changed() {
                                actions.style_changed = true;
                            }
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
            if ui
                .add(
                    egui::TextEdit::singleline(&mut self.view_mut().time_from)
                        .hint_text("YYYY-MM-DD HH:MM:SS")
                        .desired_width(165.0),
                )
                .changed()
            {
                actions.schedule_debounced_recompute = true;
            }

            if has_to {
                ui.label(RichText::new("To (<=):*").color(active_col).strong());
            } else {
                ui.label("To (<=):");
            }
            if ui
                .add(
                    egui::TextEdit::singleline(&mut self.view_mut().time_to)
                        .hint_text("YYYY-MM-DD HH:MM:SS")
                        .desired_width(165.0),
                )
                .changed()
            {
                actions.schedule_debounced_recompute = true;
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
    pub fn render_bottom_status_bar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("bottom_panel").show(ctx, |ui| {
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
                        ui.strong("Top Menu 'Tag Dir' / 'Load Tags'");
                        ui.label(
                            "Set a writable working folder for .ostabex_tags files, or apply an external tag file (with row bounds check)",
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
                        ui.close_menu();
                    }
                    if ui.button("Copy Raw Value").clicked() {
                        ctx.copy_text(raw_val.to_string());
                        ui.close_menu();
                    }
                } else if ui.button("Copy Cell Value").clicked() {
                    ctx.copy_text(raw_val.to_string());
                    ui.close_menu();
                }
            } else if ui.button("Copy Cell Value").clicked() {
                ctx.copy_text(raw_val.to_string());
                ui.close_menu();
            }

            if ui.button(format!("Filter '{}' == Value", col_name)).clicked() {
                if raw_val.is_empty() {
                    actions.context_filter =
                        Some((col_name.to_string(), FilterOp::Regex, "^$".to_string()));
                } else {
                    actions.context_filter =
                        Some((col_name.to_string(), FilterOp::Equals, raw_val.to_string()));
                }
                ui.close_menu();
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
                ui.close_menu();
            }
            if ui.button("Global Search This Value").clicked() {
                actions.context_global = Some(escape_regex_literal(raw_val));
                ui.close_menu();
            }
        });
    }

    /// Renders the Row Inspector showing ALL columns (`self.all_columns`), even if hidden in the main grid.
    /// If pretty-print fails on any column of the inspected row, that column reverts to raw text and the
    /// Inspector's Pretty button becomes non-clickable and RED (only in the Inspector).
    pub fn render_row_inspector(&mut self, ctx: &egui::Context, actions: &mut UiActions) {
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

        let row_id = df
            .column(INTERNAL_ID_COL)
            .ok()
            .and_then(|s| s.u32().ok())
            .and_then(|ca| ca.get(row_idx))
            .unwrap_or(row_idx as u32);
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

        for (col_name, is_hidden) in ordered_cols {
            let Some(col_series) = df.column(col_name).ok() else {
                continue;
            };
            let Some(raw_cow) = get_cell_cow(col_series, row_idx) else {
                continue;
            };
            let raw_clean = raw_cow.into_owned();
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

        egui::SidePanel::right("row_inspector")
            .default_width(480.0)
            .resizable(true)
            .show(ctx, |ui| {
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
                            Self::attach_cell_context_menu(
                                &header_resp.response,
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
    pub fn render_group_summary_panel(&mut self, ctx: &egui::Context, actions: &mut UiActions) {
        let Some(gdf) = self.view().grouped_df.clone() else {
            return;
        };
        let row_h = self.row_height(ctx);
        egui::TopBottomPanel::top("group_summary_panel")
            .resizable(true)
            .default_height(190.0)
            .show(ctx, |ui| {
                ui.strong(format!(
                    "Grouped Summary ({} unique groups — Click any column header to sort, or click a value to filter main grid)",
                    gdf.height()
                ));
                let g_cols: Vec<String> = gdf
                    .get_column_names()
                    .iter()
                    .map(|s| s.to_string())
                    .collect();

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
                        let series = gdf.get_columns();
                        body.rows(row_h, gdf.height(), |mut row| {
                            row.set_hovered(false);
                            let r_idx = row.index();
                            for (c_idx, c_name) in g_cols.iter().enumerate() {
                                row.col(|ui| {
                                    if let Some(raw_cow) = get_cell_cow(&series[c_idx], r_idx) {
                                        let disp_txt = if raw_cow.is_empty() {
                                            "(Empty / Blank)".to_string()
                                        } else {
                                            formatter::shape_bidi_and_rtlo(&raw_cow)
                                        };
                                        if c_name != "Count" {
                                            if ui.link(&disp_txt).clicked() {
                                                let entry = self
                                                    .view_mut()
                                                    .column_filters
                                                    .entry(c_name.clone())
                                                    .or_default();
                                                if raw_cow.is_empty() {
                                                    entry.op = FilterOp::Regex;
                                                    entry.query = "^$".to_string();
                                                } else {
                                                    entry.op = FilterOp::Equals;
                                                    entry.query = raw_cow.into_owned();
                                                }
                                                actions.trigger_recompute = true;
                                            }
                                        } else {
                                            ui.strong(&disp_txt);
                                        }
                                    }
                                });
                            }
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
                let mut edit = egui::TextEdit::singleline(&mut entry.query)
                    .hint_text("Filter...")
                    .desired_width(f32::INFINITY);
                if has_text_filter {
                    edit = edit.text_color(active_col);
                }
                if ui.add(edit).changed() {
                    actions.schedule_debounced_recompute = true;
                }
            });
        });
    }

    /// Renders the main unified `TableBuilder` grid with pinned right scrollbar and quantized 1-line scrolling.
    pub fn render_main_grid(&mut self, ctx: &egui::Context, actions: &mut UiActions) {
        let row_h = self.row_height(ctx);
        let header_h = self.header_height();
        let cur_font_size = self.font_size;
        self.hovered_grid_col = None;

        egui::CentralPanel::default().show(ctx, |ui| {
            let Some(df) = self.view().view_df.clone() else {
                ui.centered_and_justified(|ui| {
                    ui.heading("Drop a Forensic CSV / TSV / JSONL here, run `ostabex file`, or click 'Open'.");
                });
                return;
            };

            let num_rows = df.height();
            let vis_len = self.visible_columns.len();
            let frozen_count = self.frozen_data_cols.min(vis_len);
            let max_h_offset = vis_len.saturating_sub(frozen_count + 1);
            self.h_scroll_col = self.h_scroll_col.min(max_h_offset);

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

                    if i.smooth_scroll_delta.y.abs() > 0.01 {
                        let lines = (i.smooth_scroll_delta.y / row_h).round();
                        let snapped_lines = if lines == 0.0 {
                            i.smooth_scroll_delta.y.signum()
                        } else {
                            lines
                        };
                        i.smooth_scroll_delta.y = snapped_lines * row_h;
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

            let id_series = df.column(INTERNAL_ID_COL).ok().and_then(|s| s.u32().ok());
            let active_series: Vec<Option<&PolarsColumn>> = active_col_names
                .iter()
                .map(|c| df.column(c).ok())
                .collect();

            let highlight_terms = if self.pending_debounce_until.is_some() {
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
                let pointer_in_grid_x = if !ctx.memory(|m| m.any_popup_open())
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
                    .drag_to_scroll(false)
                    .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .sense(egui::Sense::click())
                    .column(Column::exact(32.0).clip(true));

                for col_name in &active_col_names {
                    let saved_w = self.column_widths.get(col_name).copied().unwrap_or(185.0);
                    builder = builder.column(Column::initial(saved_w).at_least(70.0).clip(true));
                }

                builder = builder.column(Column::remainder());

                if let Some(target_row) = self.scroll_to_row.take() {
                    builder = builder.scroll_to_row(target_row, Some(egui::Align::Center));
                } else if self.reset_vscroll_to_top {
                    builder = builder.vertical_scroll_offset(0.0);
                    self.reset_vscroll_to_top = false;
                }

                builder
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
                                    egui::show_tooltip_at_pointer(
                                        ctx,
                                        grid_layer_id,
                                        egui::Id::new("drag_col_tip"),
                                        |ui| {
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
                                        },
                                    );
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
                        // Same-frame zero-latency row selection: process primary click BEFORE `body.rows` calls `row.set_selected`!
                        let mut handled_press_this_frame = false;
                        if !ctx.memory(|m| m.any_popup_open())
                            && self.active_popup_col.is_none()
                            && self.file_open_error_modal.is_none()
                            && self.tag_write_error_modal.is_none()
                            && !self.show_help
                            && !self.show_logs
                        {
                            let (primary_pressed, primary_double, pointer_pos, mods) =
                                ctx.input(|i| {
                                    (
                                        i.pointer.primary_pressed(),
                                        i.pointer
                                            .button_double_clicked(egui::PointerButton::Primary),
                                        i.pointer.interact_pos(),
                                        i.modifiers,
                                    )
                                });
                            if primary_pressed {
                                if let Some(pos) = pointer_pos {
                                    let layout_rect = body.ui_mut().available_rect_before_wrap();
                                    let spacing_x = body.ui_mut().spacing().item_spacing.x;
                                    let data_x_min = layout_rect.left() + 32.0 + spacing_x;
                                    let data_x_max = layout_rect.right() - 16.0;
                                    let pt_rect =
                                        egui::Rect::from_center_size(pos, egui::vec2(2.0, 2.0));
                                    if pos.y >= body_top_y
                                        && pos.x >= data_x_min
                                        && pos.x <= data_x_max
                                        && body.ui_mut().rect_contains_pointer(pt_rect)
                                    {
                                        let rel_y = pos.y - layout_rect.top();
                                        if rel_y >= 0.0 {
                                            let clicked_idx = (rel_y / row_h).floor() as usize;
                                            if clicked_idx < num_rows {
                                                self.handle_row_click(clicked_idx, mods);
                                                if primary_double {
                                                    self.view_mut().inspector_row =
                                                        Some(clicked_idx);
                                                }
                                                handled_press_this_frame = true;
                                                ctx.request_repaint();
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        body.rows(row_h, num_rows, |mut row| {
                            let row_idx = row.index();
                            let row_id = id_series
                                .and_then(|s| s.get(row_idx))
                                .unwrap_or(row_idx as u32);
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
                                    let Some(raw_cow) = get_cell_cow(col_ref, row_idx) else {
                                        return;
                                    };
                                    let disp_text = self.format_cell_text(col_name, &raw_cow);

                                    let base_color = if is_tagged {
                                        tagged_text_col
                                    } else {
                                        formatter::cell_color(col_name, &raw_cow, self.dark_mode)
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
                                        &raw_cow,
                                        Some(&disp_text),
                                        actions,
                                    );

                                    if cell_resp.double_clicked() {
                                        actions.clicked_row =
                                            Some((row_idx, ctx.input(|i| i.modifiers), true));
                                    } else if !handled_press_this_frame && cell_resp.clicked() {
                                        actions.clicked_row =
                                            Some((row_idx, ctx.input(|i| i.modifiers), false));
                                    }
                                });

                                if col_resp.double_clicked() {
                                    actions.clicked_row =
                                        Some((row_idx, ctx.input(|i| i.modifiers), true));
                                } else if !handled_press_this_frame && col_resp.clicked() {
                                    actions.clicked_row =
                                        Some((row_idx, ctx.input(|i| i.modifiers), false));
                                }
                            }

                            let (_, rem_resp) = row.col(|_ui| {});
                            if rem_resp.double_clicked() {
                                actions.clicked_row =
                                    Some((row_idx, ctx.input(|i| i.modifiers), true));
                            } else if !handled_press_this_frame && rem_resp.clicked() {
                                actions.clicked_row =
                                    Some((row_idx, ctx.input(|i| i.modifiers), false));
                            }
                        });
                    });
            });
        });
    }

    /// Applies deferred UI actions collected during the frame (recompute, layout save, column hide/swap, popups).
    pub fn apply_ui_actions(&mut self, ctx: &egui::Context, mut actions: UiActions) {
        if actions.style_changed {
            self.apply_theme_and_font(ctx);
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
        }
        if actions.schedule_global_regex_debounce {
            self.pending_debounce_until =
                Some(Instant::now() + Duration::from_millis(GLOBAL_REGEX_DEBOUNCE_MS));
        } else if actions.schedule_debounced_recompute {
            self.pending_debounce_until =
                Some(Instant::now() + Duration::from_millis(FILTER_DEBOUNCE_MS));
        }
        if actions.trigger_recompute {
            self.recompute_view();
            ctx.request_repaint();
        }
    }
}

// ============================================================================
// 4. MAIN EFRAME APPLICATION LOOP
// ============================================================================

impl eframe::App for TimelineApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.startup_frames_rendered == 0 {
            self.apply_theme_and_font(ctx);
        }

        if let Some(path) =
            ctx.input(|i| i.raw.dropped_files.first().and_then(|f| f.path.clone()))
        {
            self.load_file(path);
        }

        if let Some(new_title) = self.pending_window_title.take() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(new_title));
        }

        let mut style_changed = false;
        let trigger_recompute = self.handle_keyboard_navigation(ctx, &mut style_changed);

        if let Some(deadline) = self.pending_debounce_until {
            let now = Instant::now();
            if now >= deadline {
                self.pending_debounce_until = None;
                self.recompute_view();
            } else {
                ctx.request_repaint_after(deadline - now);
            }
        }

        let save_layout =
            self.widths_dirty && ctx.input(|i| i.pointer.any_released()) && !self.header_signature.is_empty();

        let mut actions = UiActions {
            trigger_recompute,
            style_changed,
            save_layout,
            ..Default::default()
        };

        egui::TopBottomPanel::top("top_panel").show(ctx, |ui| {
            self.render_top_toolbar(ui, &mut actions);
            self.render_time_slicer_bar(ui, &mut actions);
            self.render_group_by_bar(ui, &mut actions);
        });

        self.render_bottom_status_bar(ctx);
        self.render_help_modal(ctx);
        self.render_logs_window(ctx);
        self.render_tag_write_warning_modal(ctx);
        self.render_file_open_error_modal(ctx);
        self.render_distinct_popup(ctx, &mut actions);
        self.render_row_inspector(ctx, &mut actions);
        self.render_group_summary_panel(ctx, &mut actions);
        self.render_main_grid(ctx, &mut actions);

        self.apply_ui_actions(ctx, actions);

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
        let ids = Series::new(INTERNAL_ID_COL.into(), &[0u32, 1, 2, 3, 4]).into_column();
        let hosts = Series::new("Host".into(), &["ws01", "srv01", "ws02", "srv01", "dc01"]).into_column();
        let actions = Series::new(
            "Action".into(),
            &["login", "alert", "logout", "beacon", "audit"],
        )
        .into_column();
        let df = Arc::new(DataFrame::new(vec![ids, hosts, actions]).unwrap());

        let mut app = TimelineApp::default();
        app.raw_df = Some(Arc::clone(&df));
        app.all_columns = vec!["Host".to_string(), "Action".to_string()];
        app.visible_columns = app.all_columns.clone();
        app.views[0].view_df = Some(df);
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
}
