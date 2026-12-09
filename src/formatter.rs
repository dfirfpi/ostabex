use crate::engine::{DataTable, StringColumn};
use crate::types::TsDateOrder;
use eframe::egui::{text::LayoutJob, Color32, FontId, TextFormat};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as FmtWrite;

/// Identifies the forensic tool profile (MFTECmd, EvtxECmd, Hayabusa, PECmd, Plaso, JSONL, or Generic CSV).
pub fn detect_schema(cols: &[String], is_jsonl: bool) -> String {
    let has = |name: &str| cols.iter().any(|c| c.eq_ignore_ascii_case(name));
    if has("EntryNumber") && has("ParentEntryNumber") && has("InUse") {
        "MFTECmd ($MFT)".to_string()
    } else if has("EventRecordId") && has("Provider") && has("PayloadData1") {
        "EvtxECmd (Event Logs)".to_string()
    } else if has("RuleTitle") && has("Level") && has("Channel") {
        "Hayabusa / Chainsaw Alert Timeline".to_string()
    } else if has("SourceName") && has("LastRun") && has("RunCount") {
        "PECmd (Prefetch)".to_string()
    } else if has("datetime") && has("timestamp_desc") && has("data_type") {
        "Plaso Timeline".to_string()
    } else if is_jsonl {
        "Forensic JSONL Timeline".to_string()
    } else {
        "Generic Forensic CSV".to_string()
    }
}

/// Parses a single JSONL line into top-level `(key, value)` string pairs without external JSON crates.
pub fn parse_flat_json_object_line(line: &str) -> Vec<(String, String)> {
    let mut pool = Vec::new();
    let count = parse_flat_json_object_line_into(line, &mut pool).len();
    pool.truncate(count);
    pool
}

/// Zero-churn JSONL line parser that reuses existing `(String, String)` capacities inside `pool`.
pub fn parse_flat_json_object_line_into<'a>(
    line: &str,
    pool: &'a mut Vec<(String, String)>,
) -> &'a [(String, String)] {
    let trimmed = line.trim();
    let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return &pool[..0];
    };

    let mut used = 0usize;
    let mut chars = inner.char_indices().peekable();

    while let Some((_idx, c)) = chars.next() {
        if c.is_whitespace() || c == ',' {
            continue;
        }
        if c != '"' {
            break;
        }

        if used >= pool.len() {
            pool.push((String::with_capacity(32), String::with_capacity(64)));
        }
        let (key_buf, val_buf) = &mut pool[used];
        key_buf.clear();
        val_buf.clear();

        while let Some((_, kc)) = chars.next() {
            if kc == '\\' {
                if let Some((_, esc)) = chars.next() {
                    key_buf.push(esc);
                }
            } else if kc == '"' {
                break;
            } else {
                key_buf.push(kc);
            }
        }

        let mut found_colon = false;
        for (_, cc) in chars.by_ref() {
            if cc == ':' {
                found_colon = true;
                break;
            }
        }
        if !found_colon {
            break;
        }

        while let Some(&(_, wc)) = chars.peek() {
            if wc.is_whitespace() {
                chars.next();
            } else {
                break;
            }
        }

        let Some(&(val_start, first_vc)) = chars.peek() else {
            break;
        };
        if first_vc == '"' {
            chars.next();
            while let Some((_, vc)) = chars.next() {
                if vc == '\\' {
                    if let Some((_, esc)) = chars.next() {
                        match esc {
                            'n' => val_buf.push('\n'),
                            'r' => {}
                            't' => val_buf.push('\t'),
                            '"' => val_buf.push('"'),
                            '\\' => val_buf.push('\\'),
                            '/' => val_buf.push('/'),
                            other => {
                                val_buf.push('\\');
                                val_buf.push(other);
                            }
                        }
                    }
                } else if vc == '"' {
                    break;
                } else {
                    val_buf.push(vc);
                }
            }
        } else if first_vc == '{' || first_vc == '[' {
            let mut depth = 0usize;
            let mut in_str = false;
            let mut end_byte = inner.len();
            while let Some((b_idx, bc)) = chars.next() {
                if in_str {
                    if bc == '\\' {
                        let _ = chars.next();
                    } else if bc == '"' {
                        in_str = false;
                    }
                } else {
                    match bc {
                        '"' => in_str = true,
                        '{' | '[' => depth += 1,
                        '}' | ']' => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                end_byte = b_idx + bc.len_utf8();
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            }
            val_buf.push_str(inner[val_start..end_byte.min(inner.len())].trim());
        } else {
            let mut end_byte = inner.len();
            while let Some(&(b_idx, bc)) = chars.peek() {
                if bc == ',' {
                    end_byte = b_idx;
                    break;
                }
                chars.next();
            }
            let raw_prim = inner[val_start..end_byte.min(inner.len())].trim();
            if raw_prim != "null" {
                val_buf.push_str(raw_prim);
            }
        }

        used += 1;
    }

    &pool[..used]
}

/// Zero-crate Arabic Contextual Shaper + BiDi Visual Orderer + Forensic RTLO Detector
pub fn shape_bidi_and_rtlo(input: &str) -> String {
    if input.is_ascii() {
        return input.to_string();
    }

    let has_rtl_or_bidi = input.chars().any(|c| {
        let u = c as u32;
        (0x0590..=0x08FF).contains(&u)
            || (0x200E..=0x200F).contains(&u)
            || (0x202A..=0x202E).contains(&u)
            || (0x2066..=0x2069).contains(&u)
            || u == 0xFEFF
    });

    if !has_rtl_or_bidi {
        return input.to_string();
    }

    let mut cleaned = String::with_capacity(input.len() + 8);
    for c in input.chars() {
        match c as u32 {
            0x202E => cleaned.push_str("[RTLO!]"),
            0x202D => cleaned.push_str("[LTRO!]"),
            0x202A..=0x202C | 0x2066..=0x2069 | 0x200E | 0x200F | 0xFEFF => {}
            _ => cleaned.push(c),
        }
    }

    let mut out = String::with_capacity(cleaned.len());
    for (l_idx, line) in cleaned.split('\n').enumerate() {
        if l_idx > 0 {
            out.push('\n');
        }
        let chars: Vec<char> = line.chars().collect();
        let shaped = shape_arabic_chars(&chars);

        let mut i = 0;
        while i < shaped.len() {
            if is_rtl_char(shaped[i]) {
                let start = i;
                while i < shaped.len()
                    && (is_rtl_char(shaped[i])
                        || (shaped[i].is_whitespace()
                            && i + 1 < shaped.len()
                            && is_rtl_char(shaped[i + 1])))
                {
                    i += 1;
                }
                for &rc in shaped[start..i].iter().rev() {
                    out.push(rc);
                }
            } else {
                out.push(shaped[i]);
                i += 1;
            }
        }
    }
    out
}

/// Returns true if `c` belongs to a Right-to-Left Unicode block (Hebrew, Arabic, or Presentation Forms).
#[inline]
fn is_rtl_char(c: char) -> bool {
    let u = c as u32;
    (0x0590..=0x08FF).contains(&u)
        || (0xFB50..=0xFDFF).contains(&u)
        || (0xFE70..=0xFEFF).contains(&u)
}

/// Maps an Arabic character (`U+0621..U+064A`) to its 4 Unicode Presentation Forms-B and left-joining flag.
fn arabic_forms(c: char) -> Option<([char; 4], bool)> {
    let forms: ([u16; 4], bool) = match c {
        '\u{0621}' => ([0xFE80, 0xFE80, 0xFE80, 0xFE80], false),
        '\u{0622}' => ([0xFE81, 0xFE82, 0xFE81, 0xFE82], false),
        '\u{0623}' => ([0xFE83, 0xFE84, 0xFE83, 0xFE84], false),
        '\u{0624}' => ([0xFE85, 0xFE86, 0xFE85, 0xFE86], false),
        '\u{0625}' => ([0xFE87, 0xFE88, 0xFE87, 0xFE88], false),
        '\u{0626}' => ([0xFE89, 0xFE8A, 0xFE8B, 0xFE8C], true),
        '\u{0627}' => ([0xFE8D, 0xFE8E, 0xFE8D, 0xFE8E], false),
        '\u{0628}' => ([0xFE8F, 0xFE90, 0xFE91, 0xFE92], true),
        '\u{0629}' => ([0xFE93, 0xFE94, 0xFE93, 0xFE94], false),
        '\u{062A}' => ([0xFE95, 0xFE96, 0xFE97, 0xFE98], true),
        '\u{062B}' => ([0xFE99, 0xFE9A, 0xFE9B, 0xFE9C], true),
        '\u{062C}' => ([0xFE9D, 0xFE9E, 0xFE9F, 0xFEA0], true),
        '\u{062D}' => ([0xFEA1, 0xFEA2, 0xFEA3, 0xFEA4], true),
        '\u{062E}' => ([0xFEA5, 0xFEA6, 0xFEA7, 0xFEA8], true),
        '\u{062F}' => ([0xFEA9, 0xFEAA, 0xFEA9, 0xFEAA], false),
        '\u{0630}' => ([0xFEAB, 0xFEAC, 0xFEAB, 0xFEAC], false),
        '\u{0631}' => ([0xFEAD, 0xFEAE, 0xFEAD, 0xFEAE], false),
        '\u{0632}' => ([0xFEAF, 0xFEB0, 0xFEAF, 0xFEB0], false),
        '\u{0633}' => ([0xFEB1, 0xFEB2, 0xFEB3, 0xFEB4], true),
        '\u{0634}' => ([0xFEB5, 0xFEB6, 0xFEB7, 0xFEB8], true),
        '\u{0635}' => ([0xFEB9, 0xFEBA, 0xFEBB, 0xFEBC], true),
        '\u{0636}' => ([0xFEBD, 0xFEBE, 0xFEBF, 0xFEC0], true),
        '\u{0637}' => ([0xFEC1, 0xFEC2, 0xFEC3, 0xFEC4], true),
        '\u{0638}' => ([0xFEC5, 0xFEC6, 0xFEC7, 0xFEC8], true),
        '\u{0639}' => ([0xFEC9, 0xFECA, 0xFECB, 0xFECC], true),
        '\u{063A}' => ([0xFECD, 0xFECE, 0xFECF, 0xFED0], true),
        '\u{0641}' => ([0xFED1, 0xFED2, 0xFED3, 0xFED4], true),
        '\u{0642}' => ([0xFED5, 0xFED6, 0xFED7, 0xFED8], true),
        '\u{0643}' => ([0xFED9, 0xFEDA, 0xFEDB, 0xFEDC], true),
        '\u{0644}' => ([0xFEDD, 0xFEDE, 0xFEDF, 0xFEE0], true),
        '\u{0645}' => ([0xFEE1, 0xFEE2, 0xFEE3, 0xFEE4], true),
        '\u{0646}' => ([0xFEE5, 0xFEE6, 0xFEE7, 0xFEE8], true),
        '\u{0647}' => ([0xFEE9, 0xFEEA, 0xFEEB, 0xFEEC], true),
        '\u{0648}' => ([0xFEED, 0xFEEE, 0xFEED, 0xFEEE], false),
        '\u{0649}' => ([0xFEEF, 0xFEF0, 0xFEEF, 0xFEF0], false),
        '\u{064A}' => ([0xFEF1, 0xFEF2, 0xFEF3, 0xFEF4], true),
        _ => return None,
    };
    Some((
        [
            char::from_u32(forms.0[0] as u32)?,
            char::from_u32(forms.0[1] as u32)?,
            char::from_u32(forms.0[2] as u32)?,
            char::from_u32(forms.0[3] as u32)?,
        ],
        forms.1,
    ))
}

/// Applies contextual Arabic glyph shaping (Isolated, Final, Initial, Medial) across a character slice.
fn shape_arabic_chars(chars: &[char]) -> Vec<char> {
    let mut out = Vec::with_capacity(chars.len());
    for i in 0..chars.len() {
        let c = chars[i];
        let Some((forms, _)) = arabic_forms(c) else {
            out.push(c);
            continue;
        };

        let prev_connects = if i > 0 {
            arabic_forms(chars[i - 1]).map_or(false, |(_, conn_left)| conn_left)
        } else {
            false
        };
        let next_connects = if i + 1 < chars.len() {
            arabic_forms(chars[i + 1]).is_some()
        } else {
            false
        };

        let idx = match (prev_connects, next_connects) {
            (false, false) => 0,
            (true, false) => 1,
            (false, true) => 2,
            (true, true) => 3,
        };
        out.push(forms[idx]);
    }
    out
}

/// Samples rows to detect `[TS]` columns (ISO, `DD/MM/YYYY, HH:MM:SS.SSS`, `MM/DD/YYYY`, `DD.MM.YYYY`, and Unix epochs)
/// and disambiguates `DD/MM/YYYY` vs `MM/DD/YYYY` across up to 2,000 stride-sampled rows.
pub fn detect_timestamp_columns(df: &DataTable, cols: &[String]) -> HashMap<String, TsDateOrder> {
    let mut ts_cols = HashMap::new();
    let total_height = df.height();
    let sample_limit = total_height.min(30);
    if sample_limit == 0 {
        return ts_cols;
    }

    for col_name in cols {
        let lower_name = col_name.to_ascii_lowercase();
        let name_hint = lower_name.contains("time")
            || lower_name.contains("date")
            || lower_name.contains("ts")
            || lower_name.contains("epoch")
            || lower_name.contains("created")
            || lower_name.contains("modified")
            || lower_name.contains("accessed")
            || lower_name.contains("changed")
            || lower_name.contains("lastrun")
            || lower_name.contains("born")
            || lower_name.contains("seen");

        let Some(series) = df.column(col_name) else {
            continue;
        };
        let mut non_empty = 0usize;
        let mut valid_ts = 0usize;
        let mut saw_year_last = false;

        for i in 0..sample_limit {
            let clean = series.get(i).trim();
            if clean.is_empty()
                || clean.eq_ignore_ascii_case("null")
                || clean.eq_ignore_ascii_case("n/a")
            {
                continue;
            }
            non_empty += 1;
            if let Some(parsed) =
                parse_flexible_datetime(clean, true).or_else(|| parse_flexible_datetime(clean, false))
            {
                valid_ts += 1;
                if parsed.is_year_last {
                    saw_year_last = true;
                }
            } else if parse_epoch_timestamp(clean, name_hint).is_some() {
                valid_ts += 1;
            }
        }

        if non_empty > 0 {
            let ratio = (valid_ts * 100) / non_empty;
            if ratio >= 80 || (name_hint && ratio >= 60) {
                let order = if !saw_year_last {
                    TsDateOrder::YearFirstOrEpoch
                } else {
                    infer_year_last_date_order(series, total_height)
                };
                ts_cols.insert(col_name.clone(), order);
            }
        }
    }
    ts_cols
}

/// Stride-scans up to 2,000 rows across `series` to disambiguate `DD/MM/YYYY` vs `MM/DD/YYYY`.
fn infer_year_last_date_order(series: &StringColumn, total_height: usize) -> TsDateOrder {
    let step = (total_height / 2000).max(1);
    let mut dmy_evidence = 0usize;
    let mut mdy_evidence = 0usize;
    let mut ampm_evidence = 0usize;

    let mut idx = 0usize;
    while idx < total_height {
        let clean = series.get(idx).trim();
        if let Some(p) =
            parse_flexible_datetime(clean, true).or_else(|| parse_flexible_datetime(clean, false))
        {
            if p.is_year_last {
                if p.first_num > 12 && p.second_num <= 12 {
                    dmy_evidence += 1;
                } else if p.second_num > 12 && p.first_num <= 12 {
                    mdy_evidence += 1;
                }
                if p.had_ampm {
                    ampm_evidence += 1;
                }
            }
        }
        idx += step;
    }

    if dmy_evidence > mdy_evidence {
        TsDateOrder::DayFirst
    } else if mdy_evidence > dmy_evidence {
        TsDateOrder::MonthFirst
    } else if ampm_evidence > 0 {
        TsDateOrder::MonthFirst
    } else {
        TsDateOrder::DayFirst
    }
}

/// Samples up to 30 rows to detect numeric columns (`[#]`) for on-the-fly numerical sorting.
pub fn detect_numeric_columns(
    df: &DataTable,
    cols: &[String],
    ts_cols: &HashMap<String, TsDateOrder>,
) -> HashSet<String> {
    let mut num_cols = HashSet::new();
    let sample_limit = df.height().min(30);
    if sample_limit == 0 {
        return num_cols;
    }

    for col_name in cols {
        if ts_cols.contains_key(col_name) {
            continue;
        }
        let Some(series) = df.column(col_name) else {
            continue;
        };

        let mut non_empty = 0usize;
        let mut valid_num = 0usize;

        for i in 0..sample_limit {
            let clean = series.get(i).trim();
            if clean.is_empty()
                || clean.eq_ignore_ascii_case("null")
                || clean.eq_ignore_ascii_case("n/a")
                || clean == "-"
            {
                continue;
            }
            non_empty += 1;
            if clean.parse::<f64>().is_ok() {
                valid_num += 1;
            }
        }

        if non_empty > 0 && (valid_num * 100) / non_empty >= 85 {
            num_cols.insert(col_name.clone());
        }
    }
    num_cols
}

struct ParsedDateTime {
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    min: i64,
    sec: i64,
    ms_digits: [u8; 3],
    has_explicit_ms: bool,
    tz_offset_secs: Option<i64>,
    is_year_last: bool,
    first_num: u32,
    second_num: u32,
    had_ampm: bool,
}

#[inline]
fn max_days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

#[inline]
fn read_uint_digits(bytes: &[u8], pos: &mut usize, max_digits: usize) -> Option<(u32, usize)> {
    let start = *pos;
    let mut val = 0u32;
    let limit = bytes.len().min(start + max_digits);
    while *pos < limit && bytes[*pos].is_ascii_digit() {
        val = val * 10 + (bytes[*pos] - b'0') as u32;
        *pos += 1;
    }
    let len = *pos - start;
    if len == 0 || (*pos < bytes.len() && bytes[*pos].is_ascii_digit()) {
        return None;
    }
    Some((val, len))
}

/// Parses ISO (`YYYY-MM-DD[T/, ]HH:MM:SS`) and locale (`DD/MM/YYYY, HH:MM:SS.SSS`, `MM/DD/YYYY HH:MM:SS PM`,
/// `DD.MM.YYYY HH:MM:SS`) timestamps without heap allocations.
fn parse_flexible_datetime(s: &str, prefer_day_first: bool) -> Option<ParsedDateTime> {
    let trimmed = s.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 14 || !bytes[0].is_ascii_digit() {
        return None;
    }

    let mut pos = 0usize;
    let (p1, p1_len) = read_uint_digits(bytes, &mut pos, 4)?;
    if pos >= bytes.len() {
        return None;
    }
    let sep = bytes[pos];
    if sep != b'-' && sep != b'/' && sep != b'.' {
        return None;
    }
    pos += 1;

    let (p2, p2_len) = read_uint_digits(bytes, &mut pos, 2)?;
    if pos >= bytes.len() || bytes[pos] != sep {
        return None;
    }
    pos += 1;

    let (p3, p3_len) = read_uint_digits(bytes, &mut pos, 4)?;
    if pos >= bytes.len() {
        return None;
    }

    let (year, month, day, is_year_last) =
        if p1_len == 4 && (1..=2).contains(&p2_len) && (1..=2).contains(&p3_len) {
            (p1 as i64, p2 as i64, p3 as i64, false)
        } else if p3_len == 4 && (1..=2).contains(&p1_len) && (1..=2).contains(&p2_len) {
            let (m, d) = if p1 > 12 && p2 <= 12 {
                (p2 as i64, p1 as i64)
            } else if p2 > 12 && p1 <= 12 {
                (p1 as i64, p2 as i64)
            } else if prefer_day_first {
                (p2 as i64, p1 as i64)
            } else {
                (p1 as i64, p2 as i64)
            };
            (p3 as i64, m, d, true)
        } else {
            return None;
        };

    if !(1970..=2100).contains(&year)
        || !(1..=12).contains(&month)
        || day < 1
        || day > max_days_in_month(year, month)
    {
        return None;
    }

    // Consume date-time separator: 'T'/'t' OR optional ',' followed by >= 1 space
    if bytes[pos] == b'T' || bytes[pos] == b't' {
        pos += 1;
        while pos < bytes.len() && bytes[pos] == b' ' {
            pos += 1;
        }
    } else {
        if bytes[pos] == b',' {
            pos += 1;
        }
        let space_start = pos;
        while pos < bytes.len() && bytes[pos] == b' ' {
            pos += 1;
        }
        if pos == space_start {
            return None;
        }
    }

    let (raw_hour, h_len) = read_uint_digits(bytes, &mut pos, 2)?;
    if !(1..=2).contains(&h_len) || pos >= bytes.len() || bytes[pos] != b':' {
        return None;
    }
    pos += 1;

    let (min_u, min_len) = read_uint_digits(bytes, &mut pos, 2)?;
    if min_len != 2 || min_u > 59 || pos >= bytes.len() || bytes[pos] != b':' {
        return None;
    }
    pos += 1;

    let (sec_u, sec_len) = read_uint_digits(bytes, &mut pos, 2)?;
    if sec_len != 2 || sec_u > 60 {
        return None;
    }

    // Optional fractional seconds (.SSS or ,SSS)
    let mut ms_digits = [b'0'; 3];
    let mut has_explicit_ms = false;
    if pos < bytes.len() && (bytes[pos] == b'.' || bytes[pos] == b',') {
        let frac_sep_pos = pos;
        pos += 1;
        let mut d_idx = 0usize;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            has_explicit_ms = true;
            if d_idx < 3 {
                ms_digits[d_idx] = bytes[pos];
                d_idx += 1;
            }
            pos += 1;
        }
        if !has_explicit_ms {
            pos = frac_sep_pos;
        }
    }

    let mut tail = trimmed[pos..].trim();
    let mut hour = raw_hour as i64;
    let mut had_ampm = false;

    // Optional 12-hour AM / PM indicator
    let tail_bytes = tail.as_bytes();
    if tail_bytes.len() >= 2 {
        let pfx2 = [
            tail_bytes[0].to_ascii_uppercase(),
            tail_bytes[1].to_ascii_uppercase(),
        ];
        if (pfx2 == *b"AM" || pfx2 == *b"PM")
            && (tail_bytes.len() == 2 || !tail_bytes[2].is_ascii_alphabetic())
        {
            if !(1..=12).contains(&hour) {
                return None;
            }
            had_ampm = true;
            if pfx2 == *b"AM" {
                if hour == 12 {
                    hour = 0;
                }
            } else if hour < 12 {
                hour += 12;
            }
            tail = tail[2..].trim();
        }
    }

    if !had_ampm && hour > 23 {
        return None;
    }

    let tz_offset_secs = if tail.is_empty() {
        None
    } else {
        Some(parse_tz_offset_seconds(tail)?)
    };

    Some(ParsedDateTime {
        year,
        month,
        day,
        hour,
        min: min_u as i64,
        sec: sec_u as i64,
        ms_digits,
        has_explicit_ms,
        tz_offset_secs,
        is_year_last,
        first_num: p1,
        second_num: p2,
        had_ampm,
    })
}

impl ParsedDateTime {
    #[inline]
    fn to_utc_components(&self) -> (i64, i64, i64, i64, i64, i64) {
        match self.tz_offset_secs {
            Some(offset) if offset != 0 => {
                let days = civil_to_days(self.year, self.month, self.day);
                let total_secs =
                    days * 86_400 + self.hour * 3_600 + self.min * 60 + self.sec - offset;
                let utc_days = total_secs.div_euclid(86_400);
                let rem_secs = total_secs.rem_euclid(86_400);
                let (uy, um, ud) = days_to_civil(utc_days);
                let uh = rem_secs / 3_600;
                let umin = (rem_secs % 3_600) / 60;
                let usec = rem_secs % 60;
                (uy, um, ud, uh, umin, usec)
            }
            _ => (
                self.year, self.month, self.day, self.hour, self.min, self.sec,
            ),
        }
    }
}

/// Checks if a string is a valid ISO or locale (`DD/MM/YYYY`, `MM/DD/YYYY`) timestamp.
#[allow(dead_code)]
pub fn is_parseable_timestamp(s: &str) -> bool {
    parse_flexible_datetime(s, true).is_some() || parse_flexible_datetime(s, false).is_some()
}

/// Fast-path check returning true if `s` is already formatted as canonical `YYYY-MM-DD HH:MM:SS(.SSS)`.
#[inline]
pub fn is_already_canonical_ts(s: &str, show_ms: bool) -> bool {
    let b = s.as_bytes();
    if !show_ms {
        b.len() == 19
            && b[4] == b'-'
            && b[7] == b'-'
            && b[10] == b' '
            && b[13] == b':'
            && b[16] == b':'
            && b[0..4].iter().all(|c| c.is_ascii_digit())
            && b[5..7].iter().all(|c| c.is_ascii_digit())
            && b[8..10].iter().all(|c| c.is_ascii_digit())
            && b[11..13].iter().all(|c| c.is_ascii_digit())
            && b[14..16].iter().all(|c| c.is_ascii_digit())
            && b[17..19].iter().all(|c| c.is_ascii_digit())
    } else {
        b.len() == 23
            && b[4] == b'-'
            && b[7] == b'-'
            && b[10] == b' '
            && b[13] == b':'
            && b[16] == b':'
            && b[19] == b'.'
            && b[0..4].iter().all(|c| c.is_ascii_digit())
            && b[5..7].iter().all(|c| c.is_ascii_digit())
            && b[8..10].iter().all(|c| c.is_ascii_digit())
            && b[11..13].iter().all(|c| c.is_ascii_digit())
            && b[14..16].iter().all(|c| c.is_ascii_digit())
            && b[17..19].iter().all(|c| c.is_ascii_digit())
            && b[20..23].iter().all(|c| c.is_ascii_digit())
    }
}

/// Parses a Unix epoch timestamp (seconds with fractional milliseconds like `1788800000.123`,
/// 10-digit seconds, 13-digit milliseconds, 16-digit microseconds, or 19-digit nanoseconds)
/// in the forensic range `[2000-01-01 .. 2100-01-01]` (`946684800 ..= 4102444800`).
pub fn parse_epoch_timestamp(s: &str, allow_integer_epoch: bool) -> Option<(i64, [u8; 3])> {
    const MIN_EPOCH_SEC: i64 = 946_684_800; // 2000-01-01 00:00:00 UTC
    const MAX_EPOCH_SEC: i64 = 4_102_444_800; // 2100-01-01 00:00:00 UTC

    let trimmed = s.trim();
    if let Some((sec_part, frac_part)) = trimmed.split_once('.') {
        if (9..=10).contains(&sec_part.len())
            && !frac_part.is_empty()
            && frac_part.len() <= 9
            && sec_part.bytes().all(|b| b.is_ascii_digit())
            && frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            let secs = sec_part.parse::<i64>().ok()?;
            if (MIN_EPOCH_SEC..=MAX_EPOCH_SEC).contains(&secs) {
                let mut ms = [b'0'; 3];
                for (i, b) in frac_part.bytes().take(3).enumerate() {
                    ms[i] = b;
                }
                return Some((secs, ms));
            }
        }
        return None;
    }

    if !allow_integer_epoch || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }

    let ms_from_rem = |rem: i64| -> [u8; 3] {
        let r = rem.unsigned_abs() as u32;
        [
            b'0' + ((r / 100) % 10) as u8,
            b'0' + ((r / 10) % 10) as u8,
            b'0' + (r % 10) as u8,
        ]
    };

    match trimmed.len() {
        9..=10 => {
            let secs = trimmed.parse::<i64>().ok()?;
            if (MIN_EPOCH_SEC..=MAX_EPOCH_SEC).contains(&secs) {
                Some((secs, *b"000"))
            } else {
                None
            }
        }
        12..=13 => {
            let total_ms = trimmed.parse::<i64>().ok()?;
            let secs = total_ms / 1_000;
            let rem_ms = total_ms % 1_000;
            if (MIN_EPOCH_SEC..=MAX_EPOCH_SEC).contains(&secs) {
                Some((secs, ms_from_rem(rem_ms)))
            } else {
                None
            }
        }
        15..=16 => {
            let total_us = trimmed.parse::<i64>().ok()?;
            let secs = total_us / 1_000_000;
            let rem_ms = (total_us / 1_000) % 1_000;
            if (MIN_EPOCH_SEC..=MAX_EPOCH_SEC).contains(&secs) {
                Some((secs, ms_from_rem(rem_ms)))
            } else {
                None
            }
        }
        18..=19 => {
            let total_ns = trimmed.parse::<i128>().ok()?;
            let secs = (total_ns / 1_000_000_000) as i64;
            let rem_ms = ((total_ns / 1_000_000) % 1_000) as i64;
            if (MIN_EPOCH_SEC..=MAX_EPOCH_SEC).contains(&secs) {
                Some((secs, ms_from_rem(rem_ms)))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Normalizes a timestamp string to UTC `YYYY-MM-DD HH:MM:SS` (plus optional `.ms`) using `prefer_day_first` for ambiguous year-last dates.
pub fn normalize_timestamp_with_order(raw: &str, show_ms: bool, prefer_day_first: bool) -> String {
    let s = raw.trim();
    if is_already_canonical_ts(s, show_ms) {
        return s.to_string();
    }
    if let Some(parsed) = parse_flexible_datetime(s, prefer_day_first) {
        let (fy, fm, fd, fh, fmin, fs) = parsed.to_utc_components();
        let ms_str = std::str::from_utf8(&parsed.ms_digits).unwrap_or("000");
        return if show_ms {
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{}",
                fy, fm, fd, fh, fmin, fs, ms_str
            )
        } else {
            format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", fy, fm, fd, fh, fmin, fs)
        };
    }
    if let Some((utc_secs, ms_digits)) = parse_epoch_timestamp(s, true) {
        let utc_days = utc_secs.div_euclid(86_400);
        let rem_secs = utc_secs.rem_euclid(86_400);
        let (uy, um, ud) = days_to_civil(utc_days);
        let uh = rem_secs / 3_600;
        let umin = (rem_secs % 3_600) / 60;
        let usec = rem_secs % 60;
        let ms_str = std::str::from_utf8(&ms_digits).unwrap_or("000");
        return if show_ms {
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{}",
                uy, um, ud, uh, umin, usec, ms_str
            )
        } else {
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                uy, um, ud, uh, umin, usec
            )
        };
    }
    raw.to_string()
}

/// Writes the canonical `YYYY-MM-DD HH:MM:SS.SSS` sort/filter key into a reused `String` buffer with zero per-row allocations.
#[inline]
pub fn write_normalized_ts_sort_key(raw: &str, prefer_day_first: bool, out: &mut String) {
    out.clear();
    let s = raw.trim();
    if is_already_canonical_ts(s, true) {
        out.push_str(s);
        return;
    }
    if is_already_canonical_ts(s, false) {
        out.push_str(s);
        out.push_str(".000");
        return;
    }
    if let Some(parsed) = parse_flexible_datetime(s, prefer_day_first) {
        let (fy, fm, fd, fh, fmin, fs) = parsed.to_utc_components();
        let ms_str = std::str::from_utf8(&parsed.ms_digits).unwrap_or("000");
        let _ = write!(
            out,
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{}",
            fy, fm, fd, fh, fmin, fs, ms_str
        );
        return;
    }
    if let Some((utc_secs, ms_digits)) = parse_epoch_timestamp(s, true) {
        let utc_days = utc_secs.div_euclid(86_400);
        let rem_secs = utc_secs.rem_euclid(86_400);
        let (uy, um, ud) = days_to_civil(utc_days);
        let uh = rem_secs / 3_600;
        let umin = (rem_secs % 3_600) / 60;
        let usec = rem_secs % 60;
        let ms_str = std::str::from_utf8(&ms_digits).unwrap_or("000");
        let _ = write!(
            out,
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{}",
            uy, um, ud, uh, umin, usec, ms_str
        );
        return;
    }
    out.push_str(s);
}

/// Normalizes a Time Slicer `From (>=)` or `To (<=)` user input bound into `YYYY-MM-DD HH:MM:SS.SSS`
/// (supporting ISO, `DD/MM/YYYY`, `MM/DD/YYYY`, date-only `YYYY-MM-DD` / `DD/MM/YYYY`, and Unix epochs).
pub fn normalize_timestamp_bound(raw: &str, is_upper_bound: bool, prefer_day_first: bool) -> String {
    let s = raw.trim();
    if let Some(parsed) = parse_flexible_datetime(s, prefer_day_first) {
        let (fy, fm, fd, fh, fmin, fs) = parsed.to_utc_components();
        let ms_str = if parsed.has_explicit_ms {
            std::str::from_utf8(&parsed.ms_digits).unwrap_or("000")
        } else if is_upper_bound {
            "999"
        } else {
            "000"
        };
        return format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{}",
            fy, fm, fd, fh, fmin, fs, ms_str
        );
    }
    // Support date-only input in Time Slicer (e.g. "2026-12-01" or "01/12/2026")
    let synthetic = if is_upper_bound {
        format!("{} 23:59:59.999", s)
    } else {
        format!("{} 00:00:00.000", s)
    };
    if let Some(parsed) = parse_flexible_datetime(&synthetic, prefer_day_first) {
        let (fy, fm, fd, fh, fmin, fs) = parsed.to_utc_components();
        let ms_str = std::str::from_utf8(&parsed.ms_digits).unwrap_or("000");
        return format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{}",
            fy, fm, fd, fh, fmin, fs, ms_str
        );
    }
    if let Some((utc_secs, ms_digits)) = parse_epoch_timestamp(s, true) {
        let utc_days = utc_secs.div_euclid(86_400);
        let rem_secs = utc_secs.rem_euclid(86_400);
        let (uy, um, ud) = days_to_civil(utc_days);
        let uh = rem_secs / 3_600;
        let umin = (rem_secs % 3_600) / 60;
        let usec = rem_secs % 60;
        let ms_str = std::str::from_utf8(&ms_digits).unwrap_or("000");
        return format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{}",
            uy, um, ud, uh, umin, usec, ms_str
        );
    }
    s.to_string()
}

/// Normalizes a timestamp string to UTC `YYYY-MM-DD HH:MM:SS` (plus optional `.ms`), defaulting to day-first on year-last dates.
#[allow(dead_code)]
pub fn normalize_timestamp_cell(raw: &str, show_ms: bool) -> String {
    normalize_timestamp_with_order(raw, show_ms, true)
}

/// Parses a timezone suffix (`Z`, `UTC`, `+02:00`, `-0500`, `UTC+2`) into an offset in seconds from UTC.
fn parse_tz_offset_seconds(tz: &str) -> Option<i64> {
    if tz.is_empty() {
        return None;
    }
    if tz.eq_ignore_ascii_case("Z")
        || tz.eq_ignore_ascii_case("UTC")
        || tz.eq_ignore_ascii_case("GMT")
    {
        return Some(0);
    }

    let cleaned = tz
        .strip_prefix("UTC")
        .or_else(|| tz.strip_prefix("utc"))
        .or_else(|| tz.strip_prefix("GMT"))
        .or_else(|| tz.strip_prefix("gmt"))
        .unwrap_or(tz)
        .trim();

    let bytes = cleaned.as_bytes();
    if bytes.is_empty() {
        return Some(0);
    }
    let sign: i64 = match bytes[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };

    let digits_part = &cleaned[1..];
    let (hh_str, mm_str) = if let Some((h, m)) = digits_part.split_once(':') {
        (h, m)
    } else if digits_part.len() == 4 {
        (&digits_part[0..2], &digits_part[2..4])
    } else if digits_part.len() <= 2 {
        (digits_part, "0")
    } else {
        return None;
    };

    let hh = hh_str.parse::<i64>().ok()?;
    let mm = mm_str.parse::<i64>().ok()?;
    if hh > 23 || mm > 59 {
        return None;
    }
    Some(sign * (hh * 3_600 + mm * 60))
}

/// Howard Hinnant's algorithm converting a proleptic Gregorian date `(y, m, d)` to days since 1970-01-01.
fn civil_to_days(y: i64, m: i64, d: i64) -> i64 {
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's algorithm converting days since 1970-01-01 back to a Gregorian date `(y, m, d)`.
fn days_to_civil(z: i64) -> (i64, i64, i64) {
    let z_shift = z + 719_468;
    let era = if z_shift >= 0 {
        z_shift
    } else {
        z_shift - 146_096
    } / 146_097;
    let doe = z_shift - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let final_y = if m <= 2 { y + 1 } else { y };
    (final_y, m, d)
}

/// Selects the best default column for the Time Slicer based on verified `[TS]` columns and common DFIR names.
pub fn guess_time_column(
    cols: &[String],
    verified_ts_cols: &HashMap<String, TsDateOrder>,
) -> String {
    let candidates = [
        "TimeCreated",
        "Timestamp",
        "datetime",
        "@timestamp",
        "LastModified0x10",
        "LastModified",
        "LastRun",
        "Date",
        "Time",
    ];
    for cand in candidates {
        if let Some(found) = cols
            .iter()
            .find(|c| c.eq_ignore_ascii_case(cand) && verified_ts_cols.contains_key(*c))
        {
            return found.clone();
        }
    }
    for c in cols {
        if verified_ts_cols.contains_key(c) {
            return c.clone();
        }
    }
    for cand in candidates {
        if let Some(found) = cols.iter().find(|c| c.eq_ignore_ascii_case(cand)) {
            return found.clone();
        }
    }
    String::new()
}

/// Returns semantic forensic text coloring for alert severity (`Level`) and deleted MFT records (`InUse = false`).
pub fn cell_color(col_name: &str, val: &str, dark_mode: bool) -> Option<Color32> {
    if col_name.eq_ignore_ascii_case("Level") {
        if val.eq_ignore_ascii_case("crit") || val.eq_ignore_ascii_case("critical") {
            return Some(if dark_mode {
                Color32::from_rgb(255, 90, 90)
            } else {
                Color32::from_rgb(190, 20, 20)
            });
        } else if val.eq_ignore_ascii_case("high") {
            return Some(if dark_mode {
                Color32::from_rgb(255, 165, 70)
            } else {
                Color32::from_rgb(195, 95, 0)
            });
        } else if val.eq_ignore_ascii_case("med") || val.eq_ignore_ascii_case("medium") {
            return Some(if dark_mode {
                Color32::from_rgb(240, 220, 90)
            } else {
                Color32::from_rgb(150, 120, 0)
            });
        }
    }
    if col_name.eq_ignore_ascii_case("InUse") && val.eq_ignore_ascii_case("false") {
        return Some(if dark_mode {
            Color32::from_rgb(180, 130, 255)
        } else {
            Color32::from_rgb(115, 40, 195)
        });
    }
    None
}

/// Pre-parses global regex search terms once per frame instead of per visible cell.
pub fn preparse_highlight_terms(global_query: &str) -> Vec<String> {
    let q_trim = global_query.trim();
    if q_trim.is_empty() {
        return Vec::new();
    }
    q_trim
        .split('|')
        .map(|t| {
            let raw_t = t.trim_matches(|c| c == '^' || c == '$' || c == '(' || c == ')');
            shape_bidi_and_rtlo(raw_t).to_lowercase()
        })
        .filter(|t| !t.is_empty())
        .collect()
}

/// Renders `[RTLO!]` and `[LTRO!]` spoofing alerts as high-visibility RED badges (`RGB 220, 40, 40`)
/// while also highlighting any Global Regex matches in yellow (`RGB 255, 220, 50`)!
pub fn build_highlighted_job(
    text: &str,
    terms: &[String],
    base_color: Color32,
    font_size: f32,
) -> LayoutJob {
    let mut job = LayoutJob::default();
    job.wrap.max_rows = 1;
    job.wrap.break_anywhere = true;

    let normal_fmt = TextFormat {
        font_id: FontId::proportional(font_size),
        color: base_color,
        ..Default::default()
    };

    let rtlo_fmt = TextFormat {
        font_id: FontId::proportional(font_size),
        color: Color32::WHITE,
        background: Color32::from_rgb(220, 40, 40),
        ..Default::default()
    };

    let highlight_fmt = TextFormat {
        font_id: FontId::proportional(font_size),
        color: Color32::BLACK,
        background: Color32::from_rgb(255, 220, 50),
        ..Default::default()
    };

    let append_segment = |job: &mut LayoutJob, seg: &str| {
        if seg.is_empty() {
            return;
        }
        if terms.is_empty() {
            job.append(seg, 0.0, normal_fmt.clone());
            return;
        }
        let lower_seg = seg.to_lowercase();
        if lower_seg.len() != seg.len() {
            job.append(seg, 0.0, normal_fmt.clone());
            return;
        }
        let mut pos = 0;
        while pos < seg.len() {
            let sub = &lower_seg[pos..];
            let earliest_match = terms
                .iter()
                .filter_map(|term| sub.find(term.as_str()).map(|idx| (idx, term.len())))
                .min_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));

            if let Some((rel_idx, match_len)) = earliest_match {
                let abs_start = pos + rel_idx;
                let abs_end = (abs_start + match_len).min(seg.len());
                if seg.is_char_boundary(abs_start) && seg.is_char_boundary(abs_end) {
                    if abs_start > pos {
                        job.append(&seg[pos..abs_start], 0.0, normal_fmt.clone());
                    }
                    job.append(&seg[abs_start..abs_end], 0.0, highlight_fmt.clone());
                    pos = abs_end;
                } else {
                    job.append(&seg[pos..], 0.0, normal_fmt.clone());
                    break;
                }
            } else {
                job.append(&seg[pos..], 0.0, normal_fmt.clone());
                break;
            }
        }
    };

    let mut cursor = 0;
    while cursor < text.len() {
        let rem = &text[cursor..];
        let next_rtlo = rem.find("[RTLO!]");
        let next_ltro = rem.find("[LTRO!]");
        let next_marker = match (next_rtlo, next_ltro) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        if let Some(rel_idx) = next_marker {
            let abs_start = cursor + rel_idx;
            let abs_end = abs_start + 7;
            if abs_start > cursor {
                append_segment(&mut job, &text[cursor..abs_start]);
            }
            job.append(&text[abs_start..abs_end], 0.0, rtlo_fmt.clone());
            cursor = abs_end;
        } else {
            append_segment(&mut job, &text[cursor..]);
            break;
        }
    }

    job
}

/// Safe Pretty-Printer for the Row Inspector: catches any panic or malformed/truncated
/// JSON/XML/`@Name` structure and returns `Err(reason)` so the Inspector can revert to raw
/// view and mark the Inspector's Pretty button red and disabled.
pub fn try_pretty_print_dfir(raw: &str) -> Result<String, String> {
    std::panic::catch_unwind(|| pretty_print_dfir_inner(raw))
        .map_err(|_| "Pretty-printer exception caught on malformed payload".to_string())?
}

/// Dispatches DFIR payload formatting (`@Name`/`#text`, `<Data Name=...>`, JSON, XML, or key-value pairs).
fn pretty_print_dfir_inner(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() < 10 {
        return Ok(raw.to_string());
    }

    if trimmed.contains("\"@Name\"") {
        return extract_at_name_text_pairs(trimmed)
            .ok_or_else(|| "Malformed @Name/#text JSON structure".to_string());
    }

    if trimmed.contains("<Data Name=\"") {
        return extract_xml_data_name_pairs(trimmed)
            .ok_or_else(|| "Malformed <Data Name=...> XML structure".to_string());
    }

    let looks_like_json = (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
        || trimmed.starts_with("{\"")
        || trimmed.starts_with("[{")
        || (trimmed.starts_with('"') && trimmed.contains("\":{"))
        || (trimmed.contains("\":\"") && (trimmed.contains('{') || trimmed.contains('[')));

    if looks_like_json {
        return format_json_like_checked(trimmed);
    }

    if trimmed.starts_with('<') && trimmed.contains("</") {
        return format_xml_like_checked(trimmed);
    }

    if trimmed.matches("; ").count() >= 2 && (trimmed.contains(": ") || trimmed.contains('=')) {
        return Ok(trimmed.replace("; ", ";\n"));
    }

    Ok(raw.to_string())
}

/// Extracts Windows Event Log `@Name` / `#text` JSON pairs into readable `Key = Value` lines.
fn extract_at_name_text_pairs(input: &str) -> Option<String> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut search_pos = 0;

    while let Some(name_key_rel) = input[search_pos..].find("\"@Name\"") {
        let name_key_pos = search_pos + name_key_rel;
        let after_name_key = &input[name_key_pos + 7..];
        let (key_str, consumed_k) = parse_next_json_string_after_colon(after_name_key)?;

        let cursor = name_key_pos + 7 + consumed_k;
        let next_name_boundary = input[cursor..]
            .find("\"@Name\"")
            .map_or(input.len(), |i| cursor + i);
        let obj_slice = &input[cursor..next_name_boundary];

        let val_str = if let Some(text_key_rel) = obj_slice.find("\"#text\"") {
            let after_text_key = &obj_slice[text_key_rel + 7..];
            parse_next_json_string_after_colon(after_text_key)?.0
        } else {
            String::new()
        };

        pairs.push((key_str, format_extracted_value(&val_str)));
        search_pos = next_name_boundary.max(cursor + 1).min(input.len());
    }

    if pairs.is_empty() {
        return None;
    }

    let mut out = String::new();
    for (k, v) in pairs {
        if v.contains('\n') {
            out.push_str(&format!("{} =\n", k));
            for line in v.lines() {
                out.push_str(&format!("  {}\n", line));
            }
        } else {
            out.push_str(&format!("{} = {}\n", k, v));
        }
    }
    Some(out.trim_end().to_string())
}

/// Parses the next JSON string value following a `:` character, returning the unescaped string and bytes consumed.
fn parse_next_json_string_after_colon(slice: &str) -> Option<(String, usize)> {
    let mut chars = slice.char_indices().peekable();
    let mut found_colon = false;
    while let Some((_, c)) = chars.next() {
        if c == ':' {
            found_colon = true;
            break;
        }
    }
    if !found_colon {
        return None;
    }
    let mut start_quote = None;
    while let Some((idx, c)) = chars.next() {
        if c == '"' {
            start_quote = Some(idx);
            break;
        } else if !c.is_whitespace() {
            return None;
        }
    }
    start_quote?;

    let mut val = String::new();
    while let Some((idx, c)) = chars.next() {
        if c == '\\' {
            if let Some(&(_, next_c)) = chars.peek() {
                chars.next();
                match next_c {
                    'n' => val.push('\n'),
                    'r' => {}
                    't' => val.push_str("    "),
                    '"' => val.push('"'),
                    '\\' => val.push('\\'),
                    '/' => val.push('/'),
                    other => {
                        val.push('\\');
                        val.push(other);
                    }
                }
            } else {
                return None;
            }
        } else if c == '"' {
            return Some((val, idx + 1));
        } else {
            val.push(c);
        }
    }
    // Unclosed JSON string quote -> fail pretty print so Inspector reverts to raw
    None
}

/// Restores multi-line indentation for PowerShell ScriptBlock (Event 4104) payloads flattened into CSV cells.
fn format_extracted_value(val: &str) -> String {
    if val.len() > 40
        && (val.contains(",     ")
            || val.contains(", #")
            || val.contains(", $")
            || val.contains("},         ")
            || val.contains("{,         "))
    {
        val.replace("{, ", "{\n")
            .replace("}, ", "}\n")
            .replace(",             ", "\n            ")
            .replace(",         ", "\n        ")
            .replace(",     ", "\n    ")
            .replace(", # ", "\n# ")
            .replace(", $", "\n$")
            .replace(", Get-", "\nGet-")
            .replace(", Set-", "\nSet-")
            .replace(", Import-", "\nImport-")
            .replace(", Remove-", "\nRemove-")
    } else {
        val.to_string()
    }
}

/// Extracts `<Data Name="Key">Value</Data>` XML elements into `Key = Value` lines.
fn extract_xml_data_name_pairs(input: &str) -> Option<String> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut pos = 0;
    while let Some(rel) = input[pos..].find("<Data Name=\"") {
        let start = pos + rel + 12;
        let quote_end_rel = input[start..].find('"')?;
        let key = &input[start..start + quote_end_rel];
        let after_quote = start + quote_end_rel + 1;
        let gt_rel = input[after_quote..].find('>')?;
        let tag_close = after_quote + gt_rel;

        if input[after_quote..tag_close].ends_with('/') {
            pairs.push((key.to_string(), String::new()));
            pos = tag_close + 1;
            continue;
        }

        let val_start = tag_close + 1;
        let end_tag_rel = input[val_start..].find("</Data>")?;
        let val = &input[val_start..val_start + end_tag_rel];
        pairs.push((key.to_string(), val.to_string()));
        pos = val_start + end_tag_rel + 7;
    }

    if pairs.is_empty() {
        return None;
    }
    let mut out = String::new();
    for (k, v) in pairs {
        out.push_str(&format!("{} = {}\n", k, v));
    }
    Some(out.trim_end().to_string())
}

/// Pretty-prints a JSON object/array with 2-space indentation, returning `Err` if quotes or braces are unbalanced.
fn format_json_like_checked(input: &str) -> Result<String, String> {
    let mut out = String::with_capacity(input.len() + 256);
    let mut indent: usize = 0;
    let mut in_string = false;
    let mut chars = input.chars().peekable();

    let push_indent = |buf: &mut String, level: usize| {
        for _ in 0..level {
            buf.push_str("  ");
        }
    };

    while let Some(c) = chars.next() {
        if in_string {
            if c == '\\' {
                match chars.peek() {
                    Some(&'n') => {
                        chars.next();
                        out.push('\n');
                        push_indent(&mut out, indent + 1);
                    }
                    Some(&'r') => {
                        chars.next();
                    }
                    Some(&'t') => {
                        chars.next();
                        out.push_str("    ");
                    }
                    Some(&'"') => {
                        chars.next();
                        out.push('"');
                    }
                    Some(&'\\') => {
                        chars.next();
                        out.push('\\');
                    }
                    Some(_) => out.push(c),
                    None => return Err("Truncated escape sequence in JSON string".to_string()),
                }
            } else {
                if c == '"' {
                    in_string = false;
                }
                out.push(c);
            }
        } else {
            match c {
                '"' => {
                    in_string = true;
                    out.push('"');
                }
                '{' | '[' => {
                    out.push(c);
                    if chars.peek() != Some(&'}') && chars.peek() != Some(&']') {
                        indent += 1;
                        out.push('\n');
                        push_indent(&mut out, indent);
                    }
                }
                '}' | ']' => {
                    if indent == 0 {
                        return Err("Unbalanced closing brace/bracket in JSON".to_string());
                    }
                    indent -= 1;
                    out.push('\n');
                    push_indent(&mut out, indent);
                    out.push(c);
                }
                ',' => {
                    out.push_str(",\n");
                    push_indent(&mut out, indent);
                    while chars.peek() == Some(&' ') {
                        chars.next();
                    }
                }
                ':' => {
                    out.push_str(": ");
                    while chars.peek() == Some(&' ') {
                        chars.next();
                    }
                }
                _ => out.push(c),
            }
        }
    }

    if in_string || indent != 0 {
        return Err("Unclosed string or unbalanced braces in JSON payload".to_string());
    }
    Ok(out)
}

/// Pretty-prints an XML snippet with 2-space tag indentation, returning `Err` if tags are malformed.
fn format_xml_like_checked(input: &str) -> Result<String, String> {
    let mut out = String::with_capacity(input.len() + 256);
    let mut indent: usize = 0;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '<' {
            let is_closing = chars.peek() == Some(&'/');
            if is_closing {
                if indent == 0 {
                    return Err("Unbalanced closing XML tag".to_string());
                }
                indent -= 1;
            }
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
                for _ in 0..indent {
                    out.push_str("  ");
                }
            }
            out.push('<');
            let mut tag_content = String::new();
            let mut closed_gt = false;
            for nc in chars.by_ref() {
                tag_content.push(nc);
                if nc == '>' {
                    closed_gt = true;
                    break;
                }
            }
            if !closed_gt {
                return Err("Unclosed XML tag '>'".to_string());
            }
            let is_self_closing = tag_content.ends_with("/>") || tag_content.starts_with('?');
            out.push_str(&tag_content);
            if !is_closing && !is_self_closing {
                indent += 1;
            }
        } else {
            out.push(c);
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_flexible_locale_and_comma_timestamps() {
        // DD/MM/YYYY, HH:MM:SS.SSS (e.g. Kibana / en-GB CSV export)
        assert!(is_parseable_timestamp("01/12/2025, 19:48:20.000"));
        assert_eq!(
            normalize_timestamp_with_order("01/12/2025, 19:48:20.000", false, true),
            "2025-12-01 19:48:20"
        );
        assert_eq!(
            normalize_timestamp_with_order("01/12/2025, 19:48:20.125", true, true),
            "2025-12-01 19:48:20.125"
        );

        // MM/DD/YYYY with 12-hour AM/PM
        assert_eq!(
            normalize_timestamp_with_order("12/01/2025, 7:48:20.000 PM", false, false),
            "2025-12-01 19:48:20"
        );
        assert_eq!(
            normalize_timestamp_with_order("12/25/2025, 12:05:00 AM", false, true),
            "2025-12-25 00:05:00"
        );

        // DD.MM.YYYY with explicit timezone offset -> UTC
        assert_eq!(
            normalize_timestamp_with_order("15.06.2025 10:30:00 +02:00", false, true),
            "2025-06-15 08:30:00"
        );

        // Column-wide DMY vs MDY disambiguation
        let mut dmy_col = StringColumn::with_capacity("Time", 2, 64);
        dmy_col.push("01/12/2025, 19:48:20.000");
        dmy_col.push("18/12/2025, 08:00:00.000");
        let dmy_df = DataTable::new(vec![dmy_col]).unwrap();
        let dmy_cols = detect_timestamp_columns(&dmy_df, &["Time".to_string()]);
        assert_eq!(dmy_cols.get("Time"), Some(&TsDateOrder::DayFirst));

        let mut mdy_col = StringColumn::with_capacity("Time", 2, 64);
        mdy_col.push("12/01/2025, 19:48:20.000");
        mdy_col.push("12/18/2025, 08:00:00.000");
        let mdy_df = DataTable::new(vec![mdy_col]).unwrap();
        let mdy_cols = detect_timestamp_columns(&mdy_df, &["Time".to_string()]);
        assert_eq!(mdy_cols.get("Time"), Some(&TsDateOrder::MonthFirst));
    }

    #[test]
    fn test_rtlo_detection_and_exception_safe_pretty_printer() {
        // RTLO spoofing marker U+202E must expand to visible `[RTLO!]`
        let spoofed = "invoice_\u{202E}fdp.exe";
        let shaped = shape_bidi_and_rtlo(spoofed);
        assert!(shaped.contains("[RTLO!]"));

        // Valid JSON object pretty-prints to multiline indented JSON
        let pretty_json = try_pretty_print_dfir("{\"EventID\":4688,\"Process\":\"cmd.exe\"}").unwrap();
        assert!(pretty_json.contains('\n'));
        assert!(pretty_json.contains("\"EventID\""));

        // Malformed / truncated JSON returns `Err` cleanly without panicking
        assert!(try_pretty_print_dfir("{\"EventID\":4688,\"unclosed\":[1,2").is_err());
    }
}
