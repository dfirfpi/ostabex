use crate::formatter;
use crate::types::{DetectedFileFormat, INTERNAL_ID_COL};
use polars_core::prelude::{Column as PolarsColumn, DataFrame, NamedFrom, Series};
use polars_io::csv::read::{CsvParseOptions, CsvReadOptions};
use polars_io::SerReader;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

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

/// Inspects the first 16 KB of a file to reject binary/unsupported files and detect JSONL, CSV, or TSV.
pub fn detect_and_validate_file_format(path: &PathBuf) -> Result<DetectedFileFormat, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("Cannot access file: {}", e))?;
    if !meta.is_file() {
        return Err("Selected path is not a regular file.".to_string());
    }
    if meta.len() == 0 {
        return Err("File is empty (0 bytes).".to_string());
    }

    let mut file = File::open(path).map_err(|e| format!("Cannot open file: {}", e))?;
    let mut buf = vec![0u8; 16384];
    let n = std::io::Read::read(&mut file, &mut buf)
        .map_err(|e| format!("Failed to read file header: {}", e))?;
    buf.truncate(n);

    // 1. Check known binary magic bytes
    if buf.starts_with(b"\x7fELF") {
        return Err("Unsupported binary file (Linux ELF executable/library).".to_string());
    }
    if buf.starts_with(b"ElfFile\0") {
        return Err(
            "Unsupported raw Windows Event Log (.evtx). Please convert to CSV or JSONL first (e.g. via Hayabusa, Chainsaw, or EvtxECmd)."
                .to_string(),
        );
    }
    if buf.starts_with(b"PK\x03\x04") {
        return Err("Unsupported ZIP archive or Office document (.zip/.xlsx/.docx).".to_string());
    }
    if buf.starts_with(b"SQLite format 3\0") {
        return Err("Unsupported SQLite database file.".to_string());
    }
    if buf.starts_with(b"regf") {
        return Err("Unsupported raw Windows Registry hive (regf).".to_string());
    }
    if buf.starts_with(b"%PDF-") {
        return Err("Unsupported PDF document.".to_string());
    }
    if buf.starts_with(b"\x89PNG\r\n\x1a\n") || buf.starts_with(b"\xff\xd8\xff") {
        return Err("Unsupported image file.".to_string());
    }
    if buf.starts_with(b"\x1f\x8b")
        || buf.starts_with(b"7z\xbc\xaf\x27\x1c")
        || buf.starts_with(b"Rar!")
    {
        return Err(
            "Unsupported compressed archive (.gz/.7z/.rar). Please extract the CSV/TSV/JSONL file first."
                .to_string(),
        );
    }
    if buf.starts_with(b"\xff\xfe") || buf.starts_with(b"\xfe\xff") {
        return Err(
            "Unsupported UTF-16 encoded file. Please convert to UTF-8 CSV, TSV, or JSONL."
                .to_string(),
        );
    }
    if buf.starts_with(b"MZ") && buf.iter().take(128).any(|&b| b == 0) {
        return Err("Unsupported Windows PE/MZ executable or DLL.".to_string());
    }

    // 2. Reject files containing NUL bytes or binary control characters
    let mut ctrl_count = 0usize;
    for &b in &buf {
        if b == 0 {
            return Err(
                "Binary file detected (contains NUL bytes). Expected UTF-8 CSV, TSV, or JSONL."
                    .to_string(),
            );
        }
        if b < 0x20 && b != b'\t' && b != b'\n' && b != b'\r' {
            ctrl_count += 1;
        }
    }
    if ctrl_count * 100 > buf.len().max(1) {
        return Err("Binary or non-text file detected (excessive control bytes).".to_string());
    }

    // 3. Validate UTF-8 up to the last complete character boundary in the sample
    let text_sample = match std::str::from_utf8(&buf) {
        Ok(s) => s,
        Err(e) => {
            let valid_up_to = e.valid_up_to();
            if e.error_len().is_none() && valid_up_to > 0 {
                std::str::from_utf8(&buf[..valid_up_to]).unwrap_or("")
            } else {
                return Err(
                    "File is not valid UTF-8 text. Expected UTF-8 CSV, TSV, or JSONL.".to_string(),
                );
            }
        }
    };

    let sample_truncated = n == 16384 && !text_sample.ends_with('\n');
    let raw_lines: Vec<&str> = text_sample.lines().collect();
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
        return Err("File contains no readable lines.".to_string());
    }

    let first_trimmed = non_empty[0].trim();

    // 4. Check for JSONL / NDJSON
    let ext_str = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if first_trimmed.starts_with('{') || ext_str == "jsonl" || ext_str == "ndjson" {
        for (idx, line) in non_empty.iter().enumerate() {
            let t = line.trim();
            if !t.starts_with('{')
                || !t.ends_with('}')
                || formatter::parse_flat_json_object_line(t).is_empty()
            {
                return Err(format!(
                    "Invalid JSONL/NDJSON format on sample line {} (expected top-level JSON object {{\"key\": value}}).",
                    idx + 1
                ));
            }
        }
        return Ok(DetectedFileFormat::Jsonl);
    }

    // 5. Reject common non-tabular text formats (XML, HTML, YAML, INI, scripts, JSON arrays)
    let first_lower = first_trimmed.to_ascii_lowercase();
    if first_lower.starts_with("<?xml")
        || first_lower.starts_with("<!doctype")
        || first_lower.starts_with("<html")
        || first_lower.starts_with("<events")
        || first_lower == "---"
        || first_lower.starts_with("#!")
        || first_lower.starts_with('[')
    {
        return Err(
            "Unsupported text format (XML/HTML/YAML/INI/JSON array/Script). Expected CSV, TSV, or JSONL."
                .to_string(),
        );
    }

    // 6. Validate CSV (',') or TSV ('\t') tabular structure
    let header_commas = count_unquoted_delim(non_empty[0], b',');
    let header_tabs = count_unquoted_delim(non_empty[0], b'\t');

    let sep = if ext_str == "tsv" && header_tabs >= 1 {
        b'\t'
    } else if header_tabs > header_commas && header_tabs >= 1 {
        b'\t'
    } else if header_commas >= 1 {
        b','
    } else {
        return Err(
            "Unsupported file format: header line contains neither CSV commas (','), TSV tabs ('\\t'), nor JSONL objects."
                .to_string(),
        );
    };

    let sep_char = sep as char;
    let approx_cols: Vec<&str> = non_empty[0].split(sep_char).collect();
    if approx_cols.len() < 2 || approx_cols.iter().any(|c| c.len() > 256) {
        return Err("File header does not match a valid tabular CSV/TSV structure.".to_string());
    }

    if non_empty.len() > 1 {
        let matching_data_lines = non_empty[1..]
            .iter()
            .filter(|line| count_unquoted_delim(line, sep) >= 1)
            .count();
        if matching_data_lines == 0 {
            return Err(
                "File does not have consistent CSV/TSV rows matching the header delimiter."
                    .to_string(),
            );
        }
    }

    Ok(DetectedFileFormat::Delimited(sep))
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
