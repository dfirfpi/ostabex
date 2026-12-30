use crate::formatter;
use crate::types::{ColFilter, FilterOp, TsDateOrder};
use ahash::{AHashMap, AHashSet};
use rayon::prelude::*;
use regex::RegexBuilder;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Contiguous UTF-8 arena column storing `N` string cells in a single `String` buffer
/// plus `N + 1` byte offsets (`8 bytes` per cell, zero per-cell heap allocations).
#[derive(Clone)]
pub struct StringColumn {
    name: String,
    data: String,
    offsets: Vec<u64>,
}

impl StringColumn {
    /// Creates an empty column pre-sized for `row_cap` rows and `byte_cap` UTF-8 bytes.
    pub fn with_capacity(name: impl Into<String>, row_cap: usize, byte_cap: usize) -> Self {
        let mut offsets = Vec::with_capacity(row_cap.saturating_add(1));
        offsets.push(0);
        Self {
            name: name.into(),
            data: String::with_capacity(byte_cap),
            offsets,
        }
    }

    /// Creates a column pre-populated with `leading_empty` blank (`""`) rows (for JSONL schema drift).
    pub fn with_leading_empty(name: impl Into<String>, leading_empty: usize) -> Self {
        Self {
            name: name.into(),
            data: String::new(),
            offsets: vec![0u64; leading_empty.saturating_add(1)],
        }
    }

    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.offsets.len().saturating_sub(1)
    }

    /// Appends a string cell in O(1) amortized time.
    #[inline]
    pub fn push(&mut self, val: &str) {
        self.data.push_str(val);
        self.offsets.push(self.data.len() as u64);
    }

    /// Appends an empty (`""`) cell in O(1) time without touching the string buffer.
    #[inline]
    pub fn push_empty(&mut self) {
        self.offsets.push(self.data.len() as u64);
    }

    /// Replaces the last pushed cell value (used when multiple keys appear or overwrite in a JSONL row).
    #[inline]
    pub fn set_last(&mut self, val: &str) {
        if self.offsets.len() >= 2 {
            let prev_start = self.offsets[self.offsets.len() - 2] as usize;
            self.data.truncate(prev_start);
            self.data.push_str(val);
            if let Some(last) = self.offsets.last_mut() {
                *last = self.data.len() as u64;
            }
        }
    }

    /// Shrinks excess capacity after file ingestion finishes to minimize resident RAM.
    pub fn shrink_to_fit(&mut self) {
        self.data.shrink_to_fit();
        self.offsets.shrink_to_fit();
    }

    /// Zero-copy O(1) cell lookup by raw 0-based row ID.
    #[inline]
    pub fn get(&self, raw_row_idx: usize) -> &str {
        let Some(&start) = self.offsets.get(raw_row_idx) else {
            return "";
        };
        let Some(&end) = self.offsets.get(raw_row_idx + 1) else {
            return "";
        };
        &self.data[start as usize..end as usize]
    }

    /// O(1) check returning true if every cell in this column across the entire file is empty or ASCII whitespace.
    #[inline]
    pub fn is_all_empty_or_whitespace(&self) -> bool {
        !self.data.bytes().any(|b| !b.is_ascii_whitespace())
    }

    /// Near-O(1) check returning true if all `len()` (`>= 2`) rows contain the exact same string value.
    pub fn is_constant_across_all_rows(&self) -> bool {
        let n = self.len();
        if n < 2 {
            return false;
        }
        let first = self.get(0);
        // Instant O(1) total byte-length rejection: if every row equals `first`, total UTF-8 bytes MUST equal `n * first.len()`!
        if self.data.len() != n.saturating_mul(first.len()) {
            return false;
        }
        if first.is_empty() {
            return true;
        }
        (1..n).into_par_iter().all(|r| self.get(r) == first)
    }
}

/// Immutable in-memory columnar timeline table shared across all views via `Arc<DataTable>`.
pub struct DataTable {
    columns: Vec<StringColumn>,
    col_lookup: HashMap<String, usize>,
    num_rows: usize,
}

impl DataTable {
    pub fn new(mut columns: Vec<StringColumn>) -> Result<Self, String> {
        let num_rows = columns.first().map_or(0, |c| c.len());
        let mut col_lookup = HashMap::with_capacity(columns.len());
        for (idx, col) in columns.iter_mut().enumerate() {
            if col.len() != num_rows {
                return Err(format!(
                    "Column '{}' length mismatch ({} vs {})",
                    col.name(),
                    col.len(),
                    num_rows
                ));
            }
            col.shrink_to_fit();
            col_lookup.insert(col.name().to_string(), idx);
        }
        Ok(Self {
            columns,
            col_lookup,
            num_rows,
        })
    }

    #[inline]
    pub fn height(&self) -> usize {
        self.num_rows
    }

    pub fn column_names(&self) -> Vec<String> {
        self.columns.iter().map(|c| c.name().to_string()).collect()
    }

    #[inline]
    pub fn column(&self, name: &str) -> Option<&StringColumn> {
        self.col_lookup.get(name).and_then(|&i| self.columns.get(i))
    }
}

/// Lightweight filtered/sorted view over `Arc<DataTable>`.
/// Uses 0 extra bytes when unfiltered (`row_ids: None`), or `4 bytes/row` (`Vec<u32>`) when filtered/sorted.
pub struct TableView {
    table: Arc<DataTable>,
    row_ids: Option<Vec<u32>>,
}

impl TableView {
    /// Creates an unfiltered identity view (`0..table.height()`) with zero index allocation.
    pub fn full(table: Arc<DataTable>) -> Self {
        Self {
            table,
            row_ids: None,
        }
    }

    /// Creates a filtered/sorted view backed by explicit 0-based `u32` raw row IDs.
    pub fn from_row_ids(table: Arc<DataTable>, row_ids: Vec<u32>) -> Self {
        Self {
            table,
            row_ids: Some(row_ids),
        }
    }

    #[inline]
    pub fn height(&self) -> usize {
        match &self.row_ids {
            Some(ids) => ids.len(),
            None => self.table.height(),
        }
    }

    #[inline]
    pub fn raw_table(&self) -> &Arc<DataTable> {
        &self.table
    }

    /// Maps a 0-based view row index to its immutable 0-based raw `u32` row ID.
    #[inline]
    pub fn row_id(&self, view_row_idx: usize) -> Option<u32> {
        match &self.row_ids {
            Some(ids) => ids.get(view_row_idx).copied(),
            None => (view_row_idx < self.table.height()).then_some(view_row_idx as u32),
        }
    }

    /// Zero-copy cell lookup by column reference and 0-based view row index.
    #[inline]
    pub fn cell<'a>(&'a self, col: &'a StringColumn, view_row_idx: usize) -> &'a str {
        match self.row_id(view_row_idx) {
            Some(rid) => col.get(rid as usize),
            None => "",
        }
    }

    /// Returns the subset of `candidate_cols` (preserving order) whose cells in this view are either:
    /// - all empty / whitespace (`height >= 1`), OR
    /// - all identical (`height >= 2`, avoiding false constant matches on 1-row views).
    pub fn find_empty_or_constant_columns(&self, candidate_cols: &[String]) -> Vec<String> {
        let n = self.height();
        if n == 0 {
            return Vec::new();
        }
        candidate_cols
            .par_iter()
            .filter(|col_name| {
                let Some(col) = self.table.column(col_name) else {
                    return false;
                };
                match &self.row_ids {
                    None => col.is_all_empty_or_whitespace() || col.is_constant_across_all_rows(),
                    Some(ids) => {
                        let all_empty = ids
                            .iter()
                            .all(|&rid| col.get(rid as usize).trim().is_empty());
                        if all_empty {
                            return true;
                        }
                        if n < 2 {
                            return false;
                        }
                        let first = col.get(ids[0] as usize);
                        ids[1..].iter().all(|&rid| col.get(rid as usize) == first)
                    }
                }
            })
            .cloned()
            .collect()
    }
}

/// Multi-column Grouped Summary (`[G]`) result table.
pub struct GroupedTable {
    pub group_cols: Vec<String>,
    pub rows: Vec<(Vec<String>, u32)>,
}

impl GroupedTable {
    #[inline]
    pub fn height(&self) -> usize {
        self.rows.len()
    }
}

// ============================================================================
// PARALLEL FILTER, SORT, DISTINCT & GROUP-BY EXECUTION ENGINE
// ============================================================================

enum CompiledColOp {
    Regex(regex::Regex),
    NotContains(regex::Regex),
    Equals { raw_lower: String, is_ascii: bool },
}

struct CompiledColFilter<'a> {
    col: &'a StringColumn,
    op: Option<CompiledColOp>,
    selected: Option<AHashSet<&'a str>>,
}

struct CompiledTimeFilter<'a> {
    col: &'a StringColumn,
    ts_order: Option<TsDateOrder>,
    norm_from: Option<String>,
    norm_to: Option<String>,
}

#[inline]
fn equals_case_insensitive(val: &str, needle_lower: &str, needle_is_ascii: bool) -> bool {
    if needle_is_ascii && val.is_ascii() {
        val.eq_ignore_ascii_case(needle_lower)
    } else {
        val.to_lowercase() == needle_lower
    }
}

/// Evaluates all active column filters, time slicer bounds, global regex (including tagged comments),
/// and optional `only_show_tagged` in a single parallel Rayon pass, returning matching raw `u32` row IDs
/// in deterministic file order.
pub fn filter_row_ids<'a>(
    raw: &'a DataTable,
    column_filters: &'a HashMap<String, ColFilter>,
    ignore_checkbox_col: Option<&str>,
    time_col: &str,
    time_from: &str,
    time_to: &str,
    timestamp_columns: &HashMap<String, TsDateOrder>,
    global_search: &str,
    visible_columns: &[String],
    tagged_rows: &HashMap<u32, String>,
    only_show_tagged: bool,
) -> Result<Option<Vec<u32>>, String> {
    let total_rows = raw.height();

    // 1. Compile column filters
    let mut compiled_cols: Vec<CompiledColFilter<'a>> = Vec::new();
    for (col_name, cf) in column_filters {
        let q = cf.query.trim();
        let use_selected =
            ignore_checkbox_col != Some(col_name.as_str()) && !cf.selected_values.is_empty();
        if q.is_empty() && !use_selected {
            continue;
        }
        let Some(col_ref) = raw.column(col_name) else {
            continue;
        };

        let op = if !q.is_empty() {
            Some(match cf.op {
                FilterOp::Regex => {
                    let re = RegexBuilder::new(q)
                        .case_insensitive(true)
                        .build()
                        .map_err(|e| format!("Invalid regex in column '{}': {}", col_name, e))?;
                    CompiledColOp::Regex(re)
                }
                FilterOp::NotContains => {
                    let re = RegexBuilder::new(q)
                        .case_insensitive(true)
                        .build()
                        .map_err(|e| format!("Invalid regex in column '{}': {}", col_name, e))?;
                    CompiledColOp::NotContains(re)
                }
                FilterOp::Equals => CompiledColOp::Equals {
                    raw_lower: q.to_lowercase(),
                    is_ascii: q.is_ascii(),
                },
            })
        } else {
            None
        };

        let selected = if use_selected {
            Some(cf.selected_values.iter().map(|s| s.as_str()).collect())
        } else {
            None
        };

        compiled_cols.push(CompiledColFilter {
            col: col_ref,
            op,
            selected,
        });
    }

    // 2. Compile Time Slicer bounds
    let compiled_time = if !time_col.is_empty()
        && (!time_from.trim().is_empty() || !time_to.trim().is_empty())
    {
        raw.column(time_col).map(|col_ref| {
            let ts_order = timestamp_columns.get(time_col).copied();
            let prefer_dmy = ts_order.map_or(true, |o| o.prefers_day_first());
            let norm_from = (!time_from.trim().is_empty()).then(|| {
                formatter::normalize_timestamp_bound(time_from.trim(), false, prefer_dmy)
            });
            let norm_to = (!time_to.trim().is_empty())
                .then(|| formatter::normalize_timestamp_bound(time_to.trim(), true, prefer_dmy));
            CompiledTimeFilter {
                col: col_ref,
                ts_order,
                norm_from,
                norm_to,
            }
        })
    } else {
        None
    };

    // 3. Compile Global Regex across visible columns + tagged row comments
    let g_trim = global_search.trim();
    let compiled_global = if !g_trim.is_empty() {
        let re = RegexBuilder::new(g_trim)
            .case_insensitive(true)
            .build()
            .map_err(|e| format!("Invalid global regex: {}", e))?;
        let vis_cols: Vec<&StringColumn> = visible_columns
            .iter()
            .filter_map(|c| raw.column(c))
            .collect();
        let mut comment_match_ids: AHashSet<u32> = AHashSet::new();
        for (&id, comment) in tagged_rows {
            if !comment.is_empty() && re.is_match(comment) {
                comment_match_ids.insert(id);
            }
        }
        Some((re, vis_cols, comment_match_ids))
    } else {
        None
    };

    // Fast-path: if zero filters are active, return `Ok(None)` (identity view, 0 bytes allocated!)
    if compiled_cols.is_empty()
        && compiled_time.is_none()
        && compiled_global.is_none()
        && !only_show_tagged
    {
        return Ok(None);
    }

    if total_rows == 0 {
        return Ok(Some(Vec::new()));
    }

    // Fast-path when `only_show_tagged` is active: only inspect the O(tagged) candidate row IDs!
    if only_show_tagged {
        let mut candidate_ids: Vec<u32> = tagged_rows
            .keys()
            .copied()
            .filter(|&id| (id as usize) < total_rows)
            .collect();
        candidate_ids.sort_unstable();
        let mut ts_buf = String::with_capacity(32);
        candidate_ids.retain(|&rid| {
            row_matches(
                rid,
                &compiled_cols,
                compiled_time.as_ref(),
                compiled_global.as_ref(),
                &mut ts_buf,
            )
        });
        return Ok(Some(candidate_ids));
    }

    // Parallel chunked scan across `0..total_rows` preserving deterministic file order
    const CHUNK_ROWS: usize = 8192;
    let num_chunks = (total_rows + CHUNK_ROWS - 1) / CHUNK_ROWS;
    let chunk_vecs: Vec<Vec<u32>> = (0..num_chunks)
        .into_par_iter()
        .map(|chunk_i| {
            let start = chunk_i * CHUNK_ROWS;
            let end = (start + CHUNK_ROWS).min(total_rows);
            let mut local_out = Vec::new();
            let mut ts_buf = String::with_capacity(32);
            for r in start..end {
                let rid = r as u32;
                if row_matches(
                    rid,
                    &compiled_cols,
                    compiled_time.as_ref(),
                    compiled_global.as_ref(),
                    &mut ts_buf,
                ) {
                    local_out.push(rid);
                }
            }
            local_out
        })
        .collect();

    let total_matched: usize = chunk_vecs.iter().map(|v| v.len()).sum();
    let mut out = Vec::with_capacity(total_matched);
    for mut cv in chunk_vecs {
        out.append(&mut cv);
    }
    Ok(Some(out))
}

#[inline]
fn row_matches(
    rid: u32,
    compiled_cols: &[CompiledColFilter<'_>],
    compiled_time: Option<&CompiledTimeFilter<'_>>,
    compiled_global: Option<&(regex::Regex, Vec<&StringColumn>, AHashSet<u32>)>,
    ts_buf: &mut String,
) -> bool {
    let r_usize = rid as usize;

    for cf in compiled_cols {
        let val = cf.col.get(r_usize);
        if let Some(sel) = &cf.selected {
            if !sel.contains(val) {
                return false;
            }
        }
        if let Some(op) = &cf.op {
            let ok = match op {
                CompiledColOp::Regex(re) => re.is_match(val),
                CompiledColOp::NotContains(re) => !re.is_match(val),
                CompiledColOp::Equals {
                    raw_lower,
                    is_ascii,
                } => equals_case_insensitive(val, raw_lower, *is_ascii),
            };
            if !ok {
                return false;
            }
        }
    }

    if let Some(tf) = compiled_time {
        let raw_t = tf.col.get(r_usize);
        let cmp_str: &str = if let Some(order) = tf.ts_order {
            formatter::write_normalized_ts_sort_key(raw_t, order.prefers_day_first(), ts_buf);
            ts_buf.as_str()
        } else {
            raw_t
        };
        if let Some(from) = &tf.norm_from {
            if cmp_str < from.as_str() {
                return false;
            }
        }
        if let Some(to) = &tf.norm_to {
            if cmp_str > to.as_str() {
                return false;
            }
        }
    }

    if let Some((re, vis_cols, comment_ids)) = compiled_global {
        if !comment_ids.contains(&rid) && !vis_cols.iter().any(|c| re.is_match(c.get(r_usize))) {
            return false;
        }
    }

    true
}

/// Compact stack-only timestamp sort key (`YYYY-MM-DD HH:MM:SS.SSS` fits in 23 ASCII bytes)
/// avoiding heap allocations when sorting millions of `[TS]` rows!
#[derive(Clone, Copy)]
enum TsSortKey {
    Empty,
    Canonical([u8; 23]),
    RawFallback(u32),
}

/// Sorts `row_ids` (materializing `0..raw.height()` if `None`) numerically, chronologically, or lexically,
/// always placing empty (`""`) values last and breaking ties by original `row_id`.
pub fn sort_row_ids(
    raw: &DataTable,
    opt_ids: Option<Vec<u32>>,
    sort_col: &str,
    desc: bool,
    numeric_columns: &HashSet<String>,
    timestamp_columns: &HashMap<String, TsDateOrder>,
) -> Option<Vec<u32>> {
    let col_ref = raw.column(sort_col)?;
    let mut ids = opt_ids.unwrap_or_else(|| (0..raw.height() as u32).collect());
    if ids.len() <= 1 {
        return Some(ids);
    }

    if numeric_columns.contains(sort_col) {
        let mut keyed: Vec<(Option<f64>, u32)> = ids
            .par_iter()
            .map(|&rid| {
                let s = col_ref.get(rid as usize).trim();
                let num = if s.is_empty() {
                    None
                } else {
                    s.parse::<f64>().ok().filter(|v| !v.is_nan())
                };
                (num, rid)
            })
            .collect();

        keyed.par_sort_unstable_by(|(na, ra), (nb, rb)| match (na, nb) {
            (Some(va), Some(vb)) => {
                let ord = if desc {
                    vb.total_cmp(va)
                } else {
                    va.total_cmp(vb)
                };
                ord.then_with(|| ra.cmp(rb))
            }
            (Some(_), None) => Ordering::Less, // Empty/non-numeric always last
            (None, Some(_)) => Ordering::Greater,
            (None, None) => ra.cmp(rb),
        });

        Some(keyed.into_iter().map(|(_, rid)| rid).collect())
    } else if let Some(&ts_order) = timestamp_columns.get(sort_col) {
        let prefer_dmy = ts_order.prefers_day_first();
        let mut keyed: Vec<(TsSortKey, u32)> = ids
            .par_chunks(4096)
            .flat_map_iter(|chunk| {
                let mut buf = String::with_capacity(32);
                chunk.iter().map(move |&rid| {
                    let s = col_ref.get(rid as usize).trim();
                    let key = if s.is_empty() {
                        TsSortKey::Empty
                    } else {
                        formatter::write_normalized_ts_sort_key(s, prefer_dmy, &mut buf);
                        if buf.len() == 23 && buf.is_ascii() {
                            let mut arr = [0u8; 23];
                            arr.copy_from_slice(buf.as_bytes());
                            TsSortKey::Canonical(arr)
                        } else {
                            TsSortKey::RawFallback(rid)
                        }
                    };
                    (key, rid)
                })
            })
            .collect();

        keyed.par_sort_unstable_by(|(ka, ra), (kb, rb)| match (ka, kb) {
            (TsSortKey::Canonical(sa), TsSortKey::Canonical(sb)) => {
                let ord = if desc { sb.cmp(sa) } else { sa.cmp(sb) };
                ord.then_with(|| ra.cmp(rb))
            }
            (TsSortKey::Canonical(_), TsSortKey::RawFallback(_) | TsSortKey::Empty) => {
                Ordering::Less // Valid timestamps always precede unparseable/empty cells
            }
            (TsSortKey::RawFallback(_) | TsSortKey::Empty, TsSortKey::Canonical(_)) => {
                Ordering::Greater
            }
            (TsSortKey::RawFallback(r1), TsSortKey::RawFallback(r2)) => {
                let sa = col_ref.get(*r1 as usize).trim().as_bytes();
                let sb = col_ref.get(*r2 as usize).trim().as_bytes();
                let ord = if desc { sb.cmp(sa) } else { sa.cmp(sb) };
                ord.then_with(|| ra.cmp(rb))
            }
            (TsSortKey::RawFallback(_), TsSortKey::Empty) => Ordering::Less, // Empty always last
            (TsSortKey::Empty, TsSortKey::RawFallback(_)) => Ordering::Greater,
            (TsSortKey::Empty, TsSortKey::Empty) => ra.cmp(rb),
        });

        Some(keyed.into_iter().map(|(_, rid)| rid).collect())
    } else {
        ids.par_sort_unstable_by(|&ra, &rb| {
            let sa = col_ref.get(ra as usize);
            let sb = col_ref.get(rb as usize);
            match (sa.is_empty(), sb.is_empty()) {
                (false, false) => {
                    let ord = if desc { sb.cmp(sa) } else { sa.cmp(sb) };
                    ord.then_with(|| ra.cmp(&rb))
                }
                (false, true) => Ordering::Less, // Empty always last
                (true, false) => Ordering::Greater,
                (true, true) => ra.cmp(&rb),
            }
        });
        Some(ids)
    }
}

/// Computes distinct values and counts for `col_name` across `opt_ids` (or all rows if `None`),
/// sorted by `Count DESC, value ASC`, optionally capped at `limit`.
pub fn compute_distinct_counts(
    raw: &DataTable,
    opt_ids: Option<&[u32]>,
    col_name: &str,
    limit: Option<usize>,
) -> Vec<(String, u32)> {
    let Some(col_ref) = raw.column(col_name) else {
        return Vec::new();
    };

    let merged: AHashMap<&str, u32> = match opt_ids {
        Some(ids) => ids
            .par_chunks(16_384)
            .map(|chunk| {
                let mut map: AHashMap<&str, u32> = AHashMap::new();
                for &rid in chunk {
                    *map.entry(col_ref.get(rid as usize)).or_insert(0) += 1;
                }
                map
            })
            .reduce(AHashMap::new, |mut a, b| {
                for (k, v) in b {
                    *a.entry(k).or_insert(0) += v;
                }
                a
            }),
        None => {
            let total = raw.height();
            const CHUNK: usize = 16_384;
            let n_chunks = (total + CHUNK - 1) / CHUNK;
            (0..n_chunks)
                .into_par_iter()
                .map(|ci| {
                    let s = ci * CHUNK;
                    let e = (s + CHUNK).min(total);
                    let mut map: AHashMap<&str, u32> = AHashMap::new();
                    for r in s..e {
                        *map.entry(col_ref.get(r)).or_insert(0) += 1;
                    }
                    map
                })
                .reduce(AHashMap::new, |mut a, b| {
                    for (k, v) in b {
                        *a.entry(k).or_insert(0) += v;
                    }
                    a
                })
        }
    };

    let mut pairs: Vec<(&str, u32)> = merged.into_iter().collect();
    pairs.par_sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    if let Some(lim) = limit {
        pairs.truncate(lim);
    }
    pairs
        .into_iter()
        .map(|(s, cnt)| (s.to_string(), cnt))
        .collect()
}

/// Computes a multi-column `GroupedTable` (`[G]`) on the already-filtered `TableView` in a single parallel pass.
pub fn compute_grouped_table(
    view: &TableView,
    group_by_cols: &[String],
    group_sort: Option<&(String, bool)>,
    numeric_columns: &HashSet<String>,
    timestamp_columns: &HashMap<String, TsDateOrder>,
) -> Option<Arc<GroupedTable>> {
    if group_by_cols.is_empty() {
        return None;
    }
    let raw = view.raw_table();
    let col_refs: Vec<&StringColumn> = group_by_cols
        .iter()
        .filter_map(|c| raw.column(c))
        .collect();
    if col_refs.len() != group_by_cols.len() {
        return None;
    }

    let n = view.height();
    const CHUNK: usize = 16_384;
    let n_chunks = (n + CHUNK - 1) / CHUNK;

    let merged: AHashMap<Vec<&str>, u32> = (0..n_chunks)
        .into_par_iter()
        .map(|ci| {
            let s = ci * CHUNK;
            let e = (s + CHUNK).min(n);
            let mut map: AHashMap<Vec<&str>, u32> = AHashMap::new();
            for v_row in s..e {
                let Some(rid) = view.row_id(v_row) else {
                    continue;
                };
                let r_usize = rid as usize;
                let key: Vec<&str> = col_refs.iter().map(|c| c.get(r_usize)).collect();
                *map.entry(key).or_insert(0) += 1;
            }
            map
        })
        .reduce(AHashMap::new, |mut a, b| {
            for (k, v) in b {
                *a.entry(k).or_insert(0) += v;
            }
            a
        });

    let (sort_col, desc) = group_sort
        .filter(|(sc, _)| sc == "Count" || group_by_cols.contains(sc))
        .cloned()
        .unwrap_or_else(|| ("Count".to_string(), true));

    let mut rows: Vec<(Vec<String>, u32)> = merged
        .into_iter()
        .map(|(k, cnt)| (k.into_iter().map(|s| s.to_string()).collect(), cnt))
        .collect();

    if sort_col == "Count" {
        rows.par_sort_unstable_by(|a, b| {
            let ord = if desc { b.1.cmp(&a.1) } else { a.1.cmp(&b.1) };
            ord.then_with(|| a.0.cmp(&b.0))
        });
    } else if let Some(col_pos) = group_by_cols.iter().position(|c| c == &sort_col) {
        if numeric_columns.contains(&sort_col) {
            rows.par_sort_unstable_by(|a, b| {
                let na = a.0[col_pos].trim().parse::<f64>().ok().filter(|v| !v.is_nan());
                let nb = b.0[col_pos].trim().parse::<f64>().ok().filter(|v| !v.is_nan());
                match (na, nb) {
                    (Some(va), Some(vb)) => {
                        let ord = if desc {
                            vb.total_cmp(&va)
                        } else {
                            va.total_cmp(&vb)
                        };
                        ord.then_with(|| b.1.cmp(&a.1))
                    }
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => b.1.cmp(&a.1),
                }
            });
        } else if let Some(&ts_order) = timestamp_columns.get(&sort_col) {
            let prefer_dmy = ts_order.prefers_day_first();
            rows.par_sort_unstable_by(|a, b| {
                let sa = a.0[col_pos].trim();
                let sb = b.0[col_pos].trim();
                match (sa.is_empty(), sb.is_empty()) {
                    (false, false) => {
                        let mut ka = String::with_capacity(28);
                        let mut kb = String::with_capacity(28);
                        formatter::write_normalized_ts_sort_key(sa, prefer_dmy, &mut ka);
                        formatter::write_normalized_ts_sort_key(sb, prefer_dmy, &mut kb);
                        let ord = if desc { kb.cmp(&ka) } else { ka.cmp(&kb) };
                        ord.then_with(|| b.1.cmp(&a.1))
                    }
                    (false, true) => Ordering::Less,
                    (true, false) => Ordering::Greater,
                    (true, true) => b.1.cmp(&a.1),
                }
            });
        } else {
            rows.par_sort_unstable_by(|a, b| {
                let sa = a.0[col_pos].as_str();
                let sb = b.0[col_pos].as_str();
                match (sa.is_empty(), sb.is_empty()) {
                    (false, false) => {
                        let ord = if desc { sb.cmp(sa) } else { sa.cmp(sb) };
                        ord.then_with(|| b.1.cmp(&a.1))
                    }
                    (false, true) => Ordering::Less,
                    (true, false) => Ordering::Greater,
                    (true, true) => b.1.cmp(&a.1),
                }
            });
        }
    }

    Some(Arc::new(GroupedTable {
        group_cols: group_by_cols.to_vec(),
        rows,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_sample_table() -> Arc<DataTable> {
        let mut ts = StringColumn::with_capacity("Timestamp", 4, 96);
        for v in [
            "05/11/2025, 14:20:00.000",
            "",
            "01/11/2025, 08:05:10.500",
            "03/11/2025, 22:15:30.250",
        ] {
            ts.push(v);
        }
        let mut num = StringColumn::with_capacity("Bytes", 4, 32);
        for v in ["100", "25", "", "9"] {
            num.push(v);
        }
        let mut msg = StringColumn::with_capacity("Message", 4, 64);
        for v in ["Alpha event", "", "Beta powershell", "Gamma login"] {
            msg.push(v);
        }
        Arc::new(DataTable::new(vec![ts, num, msg]).unwrap())
    }

    #[test]
    fn test_filter_empty_cells_and_tagged_comments() {
        let raw = build_sample_table();
        let vis = vec![
            "Timestamp".to_string(),
            "Bytes".to_string(),
            "Message".to_string(),
        ];
        let ts_cols = HashMap::from([("Timestamp".to_string(), TsDateOrder::DayFirst)]);

        // 1. Empty cell filter via `^$` regex matches row 1
        let mut cf_map = HashMap::new();
        cf_map.insert(
            "Message".to_string(),
            ColFilter {
                op: FilterOp::Regex,
                query: "^$".to_string(),
                selected_values: HashSet::new(),
            },
        );
        let ids = filter_row_ids(
            &raw,
            &cf_map,
            None,
            "",
            "",
            "",
            &ts_cols,
            "",
            &vis,
            &HashMap::new(),
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(ids, vec![1]);

        // 2. Global regex matches tagged comment even when cell values don't contain needle
        let mut tagged = HashMap::new();
        tagged.insert(3u32, "Analyst note: lateral_movement indicator".to_string());
        let ids_global = filter_row_ids(
            &raw,
            &HashMap::new(),
            None,
            "",
            "",
            "",
            &ts_cols,
            "lateral_movement",
            &vis,
            &tagged,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(ids_global, vec![3]);
    }

    #[test]
    fn test_numeric_and_chronological_sort_empty_last() {
        let raw = build_sample_table();
        let num_cols = HashSet::from(["Bytes".to_string()]);
        let ts_cols = HashMap::from([("Timestamp".to_string(), TsDateOrder::DayFirst)]);

        // Ascending numeric: 9 (row 3), 25 (row 1), 100 (row 0), "" last (row 2)
        let asc_num =
            sort_row_ids(&raw, None, "Bytes", false, &num_cols, &ts_cols).unwrap();
        assert_eq!(asc_num, vec![3, 1, 0, 2]);

        // Descending numeric: 100 (row 0), 25 (row 1), 9 (row 3), "" still last (row 2)
        let desc_num =
            sort_row_ids(&raw, None, "Bytes", true, &num_cols, &ts_cols).unwrap();
        assert_eq!(desc_num, vec![0, 1, 3, 2]);

        // Ascending chronological DMY: 01/11 (row 2), 03/11 (row 3), 05/11 (row 0), "" last (row 1)
        let asc_ts =
            sort_row_ids(&raw, None, "Timestamp", false, &num_cols, &ts_cols).unwrap();
        assert_eq!(asc_ts, vec![2, 3, 0, 1]);
    }

    #[test]
    fn test_multi_month_dmy_timestamp_sort_and_time_slicer_across_chunks() {
        // Specifically exercises >4,096 rows (`par_chunks(4096)`) with `DD/MM/YYYY, HH:MM:SS.SSS`
        // across different days, months, and years so raw lexical DD/MM order opposes chronological order!
        let mut ts_col = StringColumn::with_capacity("Time", 4200, 4200 * 24);
        // Row 0: newer December date with small day (`01/12/2026`)
        ts_col.push("01/12/2026, 19:36:38.000");
        // Rows 1..4150: older October/November dates with LARGER day numbers (`28/10/2026`, `19/11/2026`)
        for i in 1..4150 {
            if i % 2 == 0 {
                ts_col.push("28/10/2026, 08:15:00.000");
            } else {
                ts_col.push("19/11/2026, 22:10:05.500");
            }
        }
        // Row 4150: oldest 2025 entry with day `30` (`30/12/2025`)
        ts_col.push("30/12/2025, 23:59:59.999");
        // Row 4151: newest 2027 entry with day `02` (`02/01/2027`)
        ts_col.push("02/01/2027, 00:00:01.000");
        // Row 4152: empty cell (must stay at very end in both ASC and DESC)
        ts_col.push("");

        let raw = Arc::new(DataTable::new(vec![ts_col]).unwrap());
        let ts_cols = formatter::detect_timestamp_columns(&raw, &["Time".to_string()]);
        assert_eq!(ts_cols.get("Time"), Some(&TsDateOrder::DayFirst));

        let asc = sort_row_ids(&raw, None, "Time", false, &HashSet::new(), &ts_cols).unwrap();
        // Oldest must be row 4150 (`2025-12-30`), followed by all `2026-10-28`, all `2026-11-19`,
        // then row 0 (`2026-12-01`), then row 4151 (`2027-01-02`), and finally empty row 4152!
        assert_eq!(asc[0], 4150);
        assert_eq!(asc[asc.len() - 3], 0);
        assert_eq!(asc[asc.len() - 2], 4151);
        assert_eq!(asc[asc.len() - 1], 4152);

        let desc = sort_row_ids(&raw, None, "Time", true, &HashSet::new(), &ts_cols).unwrap();
        assert_eq!(desc[0], 4151);
        assert_eq!(desc[1], 0);
        assert_eq!(desc[desc.len() - 2], 4150);
        assert_eq!(desc[desc.len() - 1], 4152);

        // Also verify Time Slicer (`row_matches` reused `ts_buf`) across >4,096 rows
        let sliced = filter_row_ids(
            &raw,
            &HashMap::new(),
            None,
            "Time",
            "2026-12-01",
            "2026-12-31",
            &ts_cols,
            "",
            &["Time".to_string()],
            &HashMap::new(),
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(sliced, vec![0]);
    }

    #[test]
    fn test_distinct_and_grouped_table() {
        let raw = build_sample_table();
        let distinct = compute_distinct_counts(&raw, None, "Message", Some(500));
        assert_eq!(distinct.len(), 4);
        assert!(distinct.iter().any(|(v, c)| v.is_empty() && *c == 1));

        let view = TableView::full(Arc::clone(&raw));
        let grouped = compute_grouped_table(
            &view,
            &["Message".to_string()],
            Some(&("Count".to_string(), true)),
            &HashSet::new(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(grouped.height(), 4);
    }

    #[test]
    fn test_find_empty_or_constant_columns_and_single_row_guard() {
        let mut c_vary = StringColumn::with_capacity("Varying", 3, 32);
        let mut c_empty = StringColumn::with_capacity("AllEmpty", 3, 8);
        let mut c_ws = StringColumn::with_capacity("WhitespaceOnly", 3, 8);
        let mut c_const = StringColumn::with_capacity("SameHost", 3, 32);

        for (v, ws) in [("ev1", ""), ("ev2", "   "), ("ev3", "\t")] {
            c_vary.push(v);
            c_empty.push_empty();
            c_ws.push(ws);
            c_const.push("DC01.corp.local");
        }

        let cols = vec![
            "Varying".to_string(),
            "AllEmpty".to_string(),
            "WhitespaceOnly".to_string(),
            "SameHost".to_string(),
        ];
        let raw = Arc::new(DataTable::new(vec![c_vary, c_empty, c_ws, c_const]).unwrap());

        // 1. Full 3-row view: AllEmpty, WhitespaceOnly, and SameHost are detected; Varying stays
        let full_view = TableView::full(Arc::clone(&raw));
        assert_eq!(
            full_view.find_empty_or_constant_columns(&cols),
            vec![
                "AllEmpty".to_string(),
                "WhitespaceOnly".to_string(),
                "SameHost".to_string()
            ]
        );

        // 2. Single-row filtered view (`height == 1`): ONLY truly empty/whitespace columns match
        //    (non-empty columns like Varying and SameHost must NOT be treated as "same-value" on 1 row!)
        let single_row_view = TableView::from_row_ids(Arc::clone(&raw), vec![0]);
        assert_eq!(
            single_row_view.find_empty_or_constant_columns(&cols),
            vec!["AllEmpty".to_string(), "WhitespaceOnly".to_string()]
        );
    }
}
