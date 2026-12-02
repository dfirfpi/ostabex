use crate::formatter;
use crate::types::{DetectedFileFormat, INTERNAL_ID_COL};
use polars_core::prelude::{Column as PolarsColumn, DataFrame, NamedFrom, Series};
use polars_io::csv::read::{CsvParseOptions, CsvReadOptions};
use polars_io::SerReader;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;

const INITIAL_VALIDATION_BYTES: usize = 16 * 1024; // 16 KB fast-path sample
const MAX_FIRST_LINE_BYTES: usize = 1024 * 1024; // 1 MB fallback cap for initial line

enum SampleValidationError {
    InvalidFormat(String),
    TruncatedNeedMoreBytes,
}

/// Counts occurrences of `delim` outside double-quoted CSV/TSV fields.
pub fn count_unquoted_delim(line: &str, delim: u8) -> usize {
    let mut in_quotes = false;
    let mut count = 0usize;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            if in_quotes && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                i += 2;
                continue;
            }
            in_quotes = !in_quotes;
        } else if !in_quotes && b == delim {
            count += 1;
        }
        i += 1;
    }
    count
}

/// Verifies that a single JSONL line is a complete `{ ... }` object with balanced strings, braces, and brackets.
fn is_balanced_json_object(line: &str) -> bool {
    let t = line.trim();
    if !t.starts_with('{') || !t.ends_with('}') {
        return false;
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut chars = t.chars();
    while let Some(c) = chars.next() {
        if in_str {
            if c == '\\' {
                if chars.next().is_none() {
                    return false;
                }
            } else if c == '"' {
                in_str = false;
            }
        } else {
            match c {
                '"' => in_str = true,
                '{' | '[' => depth += 1,
                '}' | ']' => {
                    if depth == 0 {
                        return false;
                    }
                    depth -= 1;
                }
                _ => {}
            }
        }
    }
    !in_str && depth == 0
}

/// Checks for binary magic headers (when `check_magic` is true), NUL bytes, and excessive control characters.
fn check_binary_or_control_bytes(buf: &[u8], check_magic: bool) -> Result<(), String> {
    if check_magic {
        if buf.starts_with(b"\x7fELF") {
            return Err(
                "Invalid file format: unsupported binary file (Linux ELF executable/library)."
                    .to_string(),
            );
        }
        if buf.starts_with(b"ElfFile\0") {
            return Err(
                "Invalid file format: unsupported raw Windows Event Log (.evtx). Please convert to CSV or JSONL first (e.g. via Hayabusa, Chainsaw, or EvtxECmd)."
                    .to_string(),
            );
        }
        if buf.starts_with(b"PK\x03\x04") {
            return Err(
                "Invalid file format: unsupported ZIP archive or Office document (.zip/.xlsx/.docx)."
                    .to_string(),
            );
        }
        if buf.starts_with(b"SQLite format 3\0") {
            return Err("Invalid file format: unsupported SQLite database file.".to_string());
        }
        if buf.starts_with(b"regf") {
            return Err(
                "Invalid file format: unsupported raw Windows Registry hive (regf).".to_string(),
            );
        }
        if buf.starts_with(b"%PDF-") {
            return Err("Invalid file format: unsupported PDF document.".to_string());
        }
        if buf.starts_with(b"\x89PNG\r\n\x1a\n") || buf.starts_with(b"\xff\xd8\xff") {
            return Err("Invalid file format: unsupported image file.".to_string());
        }
        if buf.starts_with(b"\x1f\x8b")
            || buf.starts_with(b"7z\xbc\xaf\x27\x1c")
            || buf.starts_with(b"Rar!")
        {
            return Err(
                "Invalid file format: unsupported compressed archive (.gz/.7z/.rar). Please extract the CSV/TSV/JSONL file first."
                    .to_string(),
            );
        }
        if buf.starts_with(b"\xff\xfe") || buf.starts_with(b"\xfe\xff") {
            return Err(
                "Invalid file format: unsupported UTF-16 encoded file. Please convert to UTF-8 CSV, TSV, or JSONL."
                    .to_string(),
            );
        }
        if buf.starts_with(b"MZ") && buf.iter().take(128).any(|&b| b == 0) {
            return Err(
                "Invalid file format: unsupported Windows PE/MZ executable or DLL.".to_string(),
            );
        }
    }

    let mut ctrl_count = 0usize;
    for &b in buf {
        if b == 0 {
            return Err(
                "Invalid file format: binary file detected (contains NUL bytes). Expected UTF-8 CSV, TSV, or JSONL."
                    .to_string(),
            );
        }
        if b < 0x20 && b != b'\t' && b != b'\n' && b != b'\r' {
            ctrl_count += 1;
        }
    }
    if ctrl_count * 100 > buf.len().max(1) {
        return Err(
            "Invalid file format: binary or non-text file detected (excessive control bytes)."
                .to_string(),
        );
    }

    Ok(())
}

/// Validates a UTF-8 byte sample for JSONL or delimited (`,`, `\t`, `;`, `|`) tabular format.
fn validate_text_sample(
    buf: &[u8],
    is_partial_file: bool,
    ext_str: &str,
) -> Result<DetectedFileFormat, SampleValidationError> {
    let text_sample = match std::str::from_utf8(buf) {
        Ok(s) => s,
        Err(e) => {
            let valid_up_to = e.valid_up_to();
            if is_partial_file && e.error_len().is_none() && valid_up_to > 0 {
                std::str::from_utf8(&buf[..valid_up_to]).unwrap_or("")
            } else {
                return Err(SampleValidationError::InvalidFormat(
                    "file is not valid UTF-8 text (expected UTF-8 CSV, TSV, or JSONL)."
                        .to_string(),
                ));
            }
        }
    };

    let sample_truncated = is_partial_file && !text_sample.ends_with('\n');
    let raw_lines: Vec<&str> = text_sample.lines().collect();
    if sample_truncated && raw_lines.len() <= 1 {
        return Err(SampleValidationError::TruncatedNeedMoreBytes);
    }

    let complete_lines = if sample_truncated && raw_lines.len() > 1 {
        &raw_lines[..raw_lines.len() - 1]
    } else {
        &raw_lines[..]
    };

    let non_empty: Vec<&str> = complete_lines
        .iter()
        .enumerate()
        .map(|(idx, l)| {
            let s = if idx == 0 {
                l.strip_prefix('\u{feff}').unwrap_or(l)
            } else {
                l
            };
            s.trim_matches('\r')
        })
        .filter(|l| !l.trim().is_empty())
        .take(10)
        .collect();

    if non_empty.is_empty() {
        if is_partial_file {
            return Err(SampleValidationError::TruncatedNeedMoreBytes);
        }
        return Err(SampleValidationError::InvalidFormat(
            "file contains no readable non-empty lines.".to_string(),
        ));
    }

    let first_trimmed = non_empty[0].trim();

    // Check for JSONL / NDJSON
    if first_trimmed.starts_with('{') || ext_str == "jsonl" || ext_str == "ndjson" {
        for (idx, line) in non_empty.iter().enumerate() {
            let t = line.trim();
            if !is_balanced_json_object(t) || formatter::parse_flat_json_object_line(t).is_empty() {
                return Err(SampleValidationError::InvalidFormat(format!(
                    "malformed JSONL/NDJSON on sample line {} (expected complete top-level JSON object {{\"key\": value}}).",
                    idx + 1
                )));
            }
        }
        return Ok(DetectedFileFormat::Jsonl);
    }

    // Reject common non-tabular text formats (XML, HTML, YAML, INI, scripts, JSON arrays)
    let first_lower = first_trimmed.to_ascii_lowercase();
    if first_lower.starts_with("<?xml")
        || first_lower.starts_with("<!doctype")
        || first_lower.starts_with("<html")
        || first_lower.starts_with("<events")
        || first_lower == "---"
        || first_lower.starts_with("#!")
        || first_lower.starts_with('[')
    {
        return Err(SampleValidationError::InvalidFormat(
            "unsupported text format (XML/HTML/YAML/INI/JSON array/Script). Expected CSV, TSV, or JSONL."
                .to_string(),
        ));
    }

    // If file has more data beyond buffer and we only have 1 complete line (header), read next line to verify row delimiter consistency
    if is_partial_file && non_empty.len() < 2 {
        let has_any_header_delim = [b'\t', b',', b';', b'|']
            .into_iter()
            .any(|cand| count_unquoted_delim(non_empty[0], cand) >= 1);
        if has_any_header_delim {
            return Err(SampleValidationError::TruncatedNeedMoreBytes);
        }
    }

    // Validate delimited tabular structure (',', '\t', ';', '|')
    let candidates: [u8; 4] = [b'\t', b',', b';', b'|'];
    let header_tabs = count_unquoted_delim(non_empty[0], b'\t');

    let sep = if ext_str == "tsv" && header_tabs >= 1 {
        b'\t'
    } else {
        let best = candidates
            .into_iter()
            .filter_map(|cand| {
                let h_cnt = count_unquoted_delim(non_empty[0], cand);
                if h_cnt == 0 {
                    return None;
                }
                let data_matches = if non_empty.len() > 1 {
                    non_empty[1..]
                        .iter()
                        .filter(|line| count_unquoted_delim(line, cand) >= 1)
                        .count()
                } else {
                    1
                };
                if data_matches == 0 {
                    return None;
                }
                Some((cand, data_matches, h_cnt))
            })
            .max_by_key(|&(_, data_matches, h_cnt)| (data_matches, h_cnt));

        match best {
            Some((chosen_sep, _, _)) => chosen_sep,
            None => {
                return Err(SampleValidationError::InvalidFormat(
                    "header and sample rows do not contain consistent CSV/TSV delimiters (',', '\\t', ';', '|') or JSONL objects."
                        .to_string(),
                ));
            }
        }
    };

    let sep_char = sep as char;
    let approx_cols: Vec<&str> = non_empty[0].split(sep_char).collect();
    if approx_cols.len() < 2 || approx_cols.iter().any(|c| c.len() > 256) {
        return Err(SampleValidationError::InvalidFormat(
            "file header does not match a valid tabular CSV/TSV structure.".to_string(),
        ));
    }

    Ok(DetectedFileFormat::Delimited(sep))
}

/// Inspects the first 16 KB of a file to reject binary/unsupported files and detect JSONL, CSV, or TSV.
/// If the initial 16 KB truncates the first line, falls back to reading the complete initial line up to 1 MB.
pub fn detect_and_validate_file_format(path: &PathBuf) -> Result<DetectedFileFormat, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("Cannot access file: {}", e))?;
    if !meta.is_file() {
        return Err("Invalid file format: selected path is not a regular file.".to_string());
    }
    let file_len = meta.len();
    if file_len == 0 {
        return Err("Invalid file format: file is empty (0 bytes).".to_string());
    }

    let ext_str = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let mut file = File::open(path).map_err(|e| format!("Cannot open file: {}", e))?;
    let mut buf = Vec::with_capacity(INITIAL_VALIDATION_BYTES);
    (&mut file)
        .take(INITIAL_VALIDATION_BYTES as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read file header: {}", e))?;

    // 1. Check binary magic bytes and control characters on the initial 16 KB
    check_binary_or_control_bytes(&buf, true)?;

    // 2. Fast-path validation on the initial 16 KB sample
    match validate_text_sample(&buf, (buf.len() as u64) < file_len, &ext_str) {
        Ok(fmt) => return Ok(fmt),
        Err(SampleValidationError::InvalidFormat(reason)) => {
            return Err(format!("Invalid file format: {}", reason));
        }
        Err(SampleValidationError::TruncatedNeedMoreBytes) => {}
    }

    // 3. Fallback: read the complete initial line(s) up to the 1 MB cap
    let initial_len = buf.len();
    let remaining_budget = MAX_FIRST_LINE_BYTES.saturating_sub(initial_len);
    let mut reader = BufReader::with_capacity(64 * 1024, (&mut file).take(remaining_budget as u64));

    while buf.len() < MAX_FIRST_LINE_BYTES {
        let bytes_read = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| format!("Failed to read initial line during format validation: {}", e))?;
        if bytes_read == 0 {
            break;
        }
        // Check if we now have enough complete lines (1 non-empty line for JSONL, or 2 for CSV/TSV)
        if buf.ends_with(b"\n") {
            if let Ok(s) = std::str::from_utf8(&buf) {
                let non_empty_cnt = s
                    .lines()
                    .filter(|l| !l.trim_matches('\r').trim().is_empty())
                    .take(2)
                    .count();
                let first_non_empty = s
                    .lines()
                    .map(|l| l.strip_prefix('\u{feff}').unwrap_or(l).trim())
                    .find(|l| !l.is_empty())
                    .unwrap_or("");
                if (first_non_empty.starts_with('{') && non_empty_cnt >= 1) || non_empty_cnt >= 2 {
                    break;
                }
            } else {
                break;
            }
        }
    }

    if buf.len() > initial_len {
        check_binary_or_control_bytes(&buf[initial_len..], false)?;
    }

    let still_partial = (buf.len() as u64) < file_len;
    match validate_text_sample(&buf, still_partial, &ext_str) {
        Ok(fmt) => Ok(fmt),
        Err(SampleValidationError::InvalidFormat(reason)) => {
            Err(format!("Invalid file format: {}", reason))
        }
        Err(SampleValidationError::TruncatedNeedMoreBytes) => {
            if buf.len() >= MAX_FIRST_LINE_BYTES && still_partial {
                Err(
                    "First-line 1 MB limit (1,048,576 bytes) reached without finding a complete valid line (file may be a minified single-line JSON dump or non-line-delimited stream)."
                        .to_string(),
                )
            } else {
                Err(
                    "Invalid file format: file does not contain valid CSV, TSV, or JSONL lines."
                        .to_string(),
                )
            }
        }
    }
}

/// Zero-Crate, Schema-Drift-Proof Streaming JSONL (`.jsonl` / `.ndjson`) Reader.
/// Reuses a single byte buffer with lossy UTF-8 decoding so stray non-UTF8 bytes never abort loading.
pub fn parse_jsonl_to_dataframe(path: &PathBuf) -> Result<DataFrame, String> {
    let file = File::open(path).map_err(|e| format!("Failed to open JSONL file: {}", e))?;
    let mut reader = BufReader::with_capacity(256 * 1024, file);

    let mut col_names: Vec<String> = Vec::new();
    let mut col_lookup: HashMap<String, usize> = HashMap::new();
    let mut columns_data: Vec<Vec<String>> = Vec::new();
    let mut num_rows: usize = 0;
    let mut raw_buf: Vec<u8> = Vec::with_capacity(4096);

    loop {
        raw_buf.clear();
        let Ok(bytes_read) = reader.read_until(b'\n', &mut raw_buf) else {
            break;
        };
        if bytes_read == 0 {
            break;
        }
        let line_cow = String::from_utf8_lossy(&raw_buf);
        let trimmed = line_cow.trim();
        if trimmed.is_empty() || !trimmed.starts_with('{') {
            continue;
        }

        let pairs = formatter::parse_flat_json_object_line(trimmed);
        if pairs.is_empty() {
            continue;
        }

        for col_vec in &mut columns_data {
            col_vec.push(String::new());
        }

        for (k, v) in pairs {
            let col_idx = match col_lookup.get(&k) {
                Some(&idx) => idx,
                None => {
                    let new_idx = col_names.len();
                    col_names.push(k.clone());
                    col_lookup.insert(k, new_idx);
                    let mut new_col = vec![String::new(); num_rows + 1];
                    new_col[num_rows] = v;
                    columns_data.push(new_col);
                    continue;
                }
            };
            columns_data[col_idx][num_rows] = v;
        }

        num_rows += 1;
    }

    if num_rows == 0 || col_names.is_empty() {
        return Err("No valid JSON objects found in JSONL file.".to_string());
    }

    let mut series_vec: Vec<PolarsColumn> = Vec::with_capacity(col_names.len() + 1);
    let row_ids: Vec<u32> = (0..num_rows as u32).collect();
    series_vec.push(Series::new(INTERNAL_ID_COL.into(), row_ids).into());

    for (col_name, col_vals) in col_names.into_iter().zip(columns_data.into_iter()) {
        series_vec.push(Series::new(col_name.into(), col_vals).into());
    }

    DataFrame::new(series_vec).map_err(|e| format!("Failed to build DataFrame from JSONL: {}", e))
}

/// Loads a validated JSONL or CSV/TSV file into a Polars DataFrame with the internal row index column.
pub fn load_dataframe_from_path(
    path: &PathBuf,
    fmt: DetectedFileFormat,
) -> Result<DataFrame, String> {
    match fmt {
        DetectedFileFormat::Jsonl => parse_jsonl_to_dataframe(path),
        DetectedFileFormat::Delimited(sep) => {
            let parse_opts = CsvParseOptions::default()
                .with_separator(sep)
                .with_truncate_ragged_lines(true);
            CsvReadOptions::default()
                .with_parse_options(parse_opts)
                .with_infer_schema_length(Some(0))
                .with_ignore_errors(true)
                .with_rechunk(false)
                .with_row_index(Some(polars_io::RowIndex {
                    name: INTERNAL_ID_COL.into(),
                    offset: 0,
                }))
                .try_into_reader_with_file_path(Some(path.clone()))
                .and_then(|r| r.finish())
                .map_err(|e| e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_validation_16kb_to_1mb_fallback_and_errors() {
        let dir = std::env::temp_dir();

        // 1. Valid >16KB JSONL first line (32 KB nested object) succeeds via 1 MB fallback
        let valid_long_jsonl = dir.join("ostabex_test_valid_long.jsonl");
        {
            let mut f = File::create(&valid_long_jsonl).unwrap();
            let big_payload = "x".repeat(32 * 1024);
            writeln!(
                f,
                "{{\"datetime\": \"2025-01-01T00:00:00Z\", \"data\": {{\"blob\": \"{}\"}}}}",
                big_payload
            )
            .unwrap();
        }
        assert!(matches!(
            detect_and_validate_file_format(&valid_long_jsonl),
            Ok(DetectedFileFormat::Jsonl)
        ));
        let df = load_dataframe_from_path(&valid_long_jsonl, DetectedFileFormat::Jsonl).unwrap();
        assert_eq!(df.height(), 1);
        let _ = std::fs::remove_file(&valid_long_jsonl);

        // 2. Wrong format (>16KB malformed JSONL line <1MB) reports "Invalid file format:"
        let bad_format_path = dir.join("ostabex_test_bad_format.jsonl");
        {
            let mut f = File::create(&bad_format_path).unwrap();
            let big_payload = "y".repeat(32 * 1024);
            writeln!(f, "{{\"datetime\": \"2025-01-01\", \"unclosed\": {{\"blob\": \"{}\"}}", big_payload).unwrap();
        }
        let err_fmt = detect_and_validate_file_format(&bad_format_path)
            .err()
            .unwrap();
        assert!(err_fmt.starts_with("Invalid file format:"), "got: {}", err_fmt);
        let _ = std::fs::remove_file(&bad_format_path);

        // 3. Single line exceeding 1 MB without newline reports "First-line 1 MB limit"
        let over_1mb_path = dir.join("ostabex_test_over_1mb.json");
        {
            let mut f = File::create(&over_1mb_path).unwrap();
            let huge = "z".repeat(MAX_FIRST_LINE_BYTES + 4096);
            write!(f, "{{\"events\": [\"{}\"]}}", huge).unwrap();
        }
        let err_1mb = detect_and_validate_file_format(&over_1mb_path)
            .err()
            .unwrap();
        assert!(
            err_1mb.contains("First-line 1 MB limit (1,048,576 bytes) reached"),
            "got: {}",
            err_1mb
        );
        let _ = std::fs::remove_file(&over_1mb_path);
    }
}
