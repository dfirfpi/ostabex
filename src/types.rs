use crate::engine::{GroupedTable, TableView};
use eframe::egui;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

pub const APP_NAME: &str = "ostabex";
pub const APP_VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));
pub const DEFAULT_FONT_SIZE: f32 = 13.0;
pub const MIN_FONT_SIZE: f32 = 10.0;
pub const MAX_FONT_SIZE: f32 = 16.0;
pub const FONT_SIZE_OPTIONS: [f32; 7] = [10.0, 11.0, 12.0, 13.0, 14.0, 15.0, 16.0];
pub const MAX_LOG_ENTRIES: usize = 200;
pub const MAX_TAG_COMMENT_CHARS: usize = 512;
pub const NUM_VIEWS: usize = 3;
pub const DEFAULT_COL_FILTER_DEBOUNCE_MS: u64 = 100;
pub const DEFAULT_GLOBAL_REGEX_DEBOUNCE_MS: u64 = 1000;
pub const MAX_DEBOUNCE_MS: u64 = 5000;
pub const DEBOUNCE_STEP_MS: u64 = 100;

/// Clamps a debounce delay to `0..=5000` ms and snaps it to the nearest `100` ms increment (`0` = disabled / press Enter).
#[inline]
pub fn quantize_debounce_ms(ms: u64) -> u64 {
    let clamped = ms.min(MAX_DEBOUNCE_MS);
    ((clamped + (DEBOUNCE_STEP_MS / 2)) / DEBOUNCE_STEP_MS) * DEBOUNCE_STEP_MS
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum FilterOp {
    #[default]
    Regex,
    NotContains,
    Equals,
}

impl FilterOp {
    /// Returns the compact ASCII symbol for this filter operator (`~`, `!~`, `==`).
    pub fn label(self) -> &'static str {
        match self {
            Self::Regex => "~",
            Self::NotContains => "!~",
            Self::Equals => "==",
        }
    }

    /// Cycles to the next filter operator when clicked in a column header.
    pub fn next(self) -> Self {
        match self {
            Self::Regex => Self::NotContains,
            Self::NotContains => Self::Equals,
            Self::Equals => Self::Regex,
        }
    }
}

#[derive(Default, Clone)]
pub struct ColFilter {
    pub op: FilterOp,
    pub query: String,
    pub selected_values: HashSet<String>,
}

#[derive(Clone)]
pub struct ViewSlot {
    pub column_filters: HashMap<String, ColFilter>,
    pub global_search: String,
    pub only_show_tagged: bool,
    pub time_col: String,
    pub time_from: String,
    pub time_to: String,
    pub normalize_ts: bool,
    pub show_ts_ms: bool,
    pub inspector_pretty: bool,
    pub group_by_cols: Vec<String>,
    pub group_sort: Option<(String, bool)>,
    pub sort_col: Option<(String, bool)>,
    pub selected_rows: HashSet<usize>,
    pub anchor_row: Option<usize>,
    pub cursor_row: Option<usize>,
    pub inspector_row: Option<usize>,
    pub view_df: Option<Arc<TableView>>,
    pub grouped_df: Option<Arc<GroupedTable>>,
    pub dirty: bool,
}

impl Default for ViewSlot {
    fn default() -> Self {
        Self {
            column_filters: HashMap::new(),
            global_search: String::new(),
            only_show_tagged: false,
            time_col: String::new(),
            time_from: String::new(),
            time_to: String::new(),
            normalize_ts: true,
            show_ts_ms: false,
            inspector_pretty: true,
            group_by_cols: Vec::new(),
            group_sort: Some(("Count".to_string(), true)),
            sort_col: None,
            selected_rows: HashSet::new(),
            anchor_row: None,
            cursor_row: None,
            inspector_row: None,
            view_df: None,
            grouped_df: None,
            dirty: false,
        }
    }
}

impl ViewSlot {
    /// Returns true if any filter, regex, time slicer, tag toggle, or group-by is active in this view.
    pub fn has_active_filters(&self) -> bool {
        !self.global_search.trim().is_empty()
            || self.only_show_tagged
            || !self.time_from.trim().is_empty()
            || !self.time_to.trim().is_empty()
            || !self.group_by_cols.is_empty()
            || self
                .column_filters
                .values()
                .any(|cf| !cf.query.trim().is_empty() || !cf.selected_values.is_empty())
    }
}

#[derive(Default)]
pub struct UiActions {
    pub trigger_recompute: bool,
    pub schedule_debounced_recompute: bool,
    pub schedule_global_regex_debounce: bool,
    pub tags_mutated: bool,
    pub save_layout: bool,
    pub save_config: bool,
    pub style_changed: bool,
    pub hide_empty_or_constant_cols: bool,
    pub col_to_hide: Option<usize>,
    pub col_swap: Option<(usize, usize)>,
    pub col_to_autofit: Option<String>,
    pub open_popup_for: Option<String>,
    pub new_frozen_count: Option<usize>,
    pub clicked_row: Option<(usize, egui::Modifiers, bool)>,
    pub context_filter: Option<(String, FilterOp, String)>,
    pub context_global: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DetectedFileFormat {
    Jsonl,
    Delimited(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TsDateOrder {
    /// Unambiguous ISO `YYYY-MM-DD` / `YYYY/MM/DD` or Unix epoch timestamps.
    YearFirstOrEpoch,
    /// Day-first year-last timestamps such as `DD/MM/YYYY, HH:MM:SS.SSS` or `DD.MM.YYYY HH:MM:SS`.
    DayFirst,
    /// Month-first year-last timestamps such as `MM/DD/YYYY, HH:MM:SS PM`.
    MonthFirst,
}

impl TsDateOrder {
    #[inline]
    pub fn prefers_day_first(self) -> bool {
        !matches!(self, Self::MonthFirst)
    }
}

/// Escapes regex metacharacters when a literal cell value is used in a regex filter (`!~` or Global Search).
pub fn escape_regex_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if matches!(
            c,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}
