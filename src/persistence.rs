use crate::types::{
    quantize_debounce_ms, DEFAULT_COL_FILTER_DEBOUNCE_MS, DEFAULT_FONT_SIZE,
    DEFAULT_GLOBAL_REGEX_DEBOUNCE_MS, MAX_FONT_SIZE, MAX_TAG_COMMENT_CHARS, MIN_FONT_SIZE,
};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

/// Per-schema saved table column layout inside `~/.ostabex.cfg`.
#[derive(Clone, Debug, PartialEq)]
pub struct SchemaLayout {
    pub visible_columns: Vec<String>,
    pub hidden_columns: Vec<String>,
    pub column_widths: HashMap<String, f32>,
    pub frozen_data_cols: usize,
}

/// Global application & per-schema layout configuration persisted as JSON in `~/.ostabex.cfg`.
/// Intentionally excludes filter queries so opening a new file never applies stale filters.
#[derive(Clone, Debug, PartialEq)]
pub struct AppConfig {
    pub dark_mode: bool,
    pub font_size: f32,
    pub global_regex_debounce_ms: u64,
    pub col_filter_debounce_ms: u64,
    pub layouts: BTreeMap<String, SchemaLayout>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            dark_mode: true,
            font_size: DEFAULT_FONT_SIZE,
            global_regex_debounce_ms: DEFAULT_GLOBAL_REGEX_DEBOUNCE_MS,
            col_filter_debounce_ms: DEFAULT_COL_FILTER_DEBOUNCE_MS,
            layouts: BTreeMap::new(),
        }
    }
}

/// Registers the opened file path in the OS Recent Files list (Win32 `SHAddToRecentDocs` on Windows).
pub fn register_os_recent_file(path: &Path) {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "shell32")]
        extern "system" {
            fn SHAddToRecentDocs(uFlags: u32, pv: *const core::ffi::c_void);
        }
        const SHARD_PATHW: u32 = 0x0000_0003;
        let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let mut wide: Vec<u16> = resolved.as_os_str().encode_wide().collect();
        wide.push(0);
        unsafe {
            SHAddToRecentDocs(SHARD_PATHW, wide.as_ptr() as *const core::ffi::c_void);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
}

/// Computes a deterministic 64-bit FNV-1a signature of the ordered column names for layout persistence.
pub fn compute_header_signature(cols: &[String]) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for c in cols {
        for b in c.as_bytes() {
            hash ^= *b as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{:016x}_{}", hash, cols.len())
}

fn home_dir() -> PathBuf {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home)
}

/// Returns the path to `~/.ostabex.cfg` (JSON configuration file) in the user's home/profile directory.
pub fn config_file_path() -> PathBuf {
    home_dir().join(".ostabex.cfg")
}

/// Returns the path to the legacy `< v1.3.0` `~/.ostabex_views.cfg` file for one-time migration.
pub fn legacy_views_config_file_path() -> PathBuf {
    home_dir().join(".ostabex_views.cfg")
}

/// Truncates an analyst tag comment to at most `MAX_TAG_COMMENT_CHARS` (512) Unicode scalar values.
pub fn truncate_tag_comment(s: &str) -> String {
    s.chars().take(MAX_TAG_COMMENT_CHARS).collect()
}

/// Escapes newlines and backslashes so a multi-line tag comment is stored on a single line on disk.
pub fn escape_tag_comment_single_line(comment: &str) -> String {
    let truncated = truncate_tag_comment(comment);
    let mut out = String::with_capacity(truncated.len());
    for c in truncated.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            other => out.push(other),
        }
    }
    out
}

/// Unescapes a single-line tag comment read from `.ostabex_tags` back into multi-line text.
pub fn unescape_tag_comment_single_line(escaped: &str) -> String {
    let mut out = String::with_capacity(escaped.len());
    let mut chars = escaped.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => {}
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else if c != '\r' && c != '\n' {
            out.push(c);
        }
    }
    truncate_tag_comment(&out)
}

/// Parses a `.ostabex_tags` file and verifies that all tagged row numbers are within `0..total_rows`.
pub fn parse_and_validate_tags_file(
    path: &Path,
    total_rows: usize,
) -> Result<HashMap<u32, String>, String> {
    let file = File::open(path).map_err(|e| format!("Cannot open tag file: {}", e))?;
    let mut parsed = HashMap::new();
    for (idx, line_res) in BufReader::new(file).lines().enumerate() {
        let line =
            line_res.map_err(|e| format!("Invalid UTF-8 text on line {}: {}", idx + 1, e))?;
        let trimmed = line.trim_matches(&['\r', '\n'][..]);
        if trimmed.trim().is_empty() {
            continue;
        }
        let (id_part, comment_part) = trimmed.split_once('|').unwrap_or((trimmed, ""));
        let id = id_part.trim().parse::<u32>().map_err(|_| {
            format!(
                "Invalid tag format on line {}: expected integer row number (got '{}').",
                idx + 1,
                id_part.chars().take(32).collect::<String>()
            )
        })?;
        if (id as usize) >= total_rows {
            return Err(format!(
                "Safety check failed on line {}: tag references row #{} (0-based ID {}), which is outside the currently opened file ({} rows).",
                idx + 1,
                id + 1,
                id,
                total_rows
            ));
        }
        let comment = unescape_tag_comment_single_line(comment_part);
        parsed.insert(id, comment);
    }
    Ok(parsed)
}

// ============================================================================
// ZERO-CRATE JSON SERIALIZER & PARSER FOR `~/.ostabex.cfg`
// ============================================================================

fn push_json_escaped_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            ctrl if (ctrl as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", ctrl as u32);
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

/// Serializes `AppConfig` into human-readable, deterministic 2-space indented JSON.
pub fn serialize_app_config_json(cfg: &AppConfig) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(512 + cfg.layouts.len() * 256);
    out.push_str("{\n");
    out.push_str("  \"version\": 1,\n");
    let _ = writeln!(out, "  \"dark_mode\": {},", cfg.dark_mode);
    let _ = writeln!(
        out,
        "  \"font_size\": {:.0},",
        cfg.font_size.clamp(MIN_FONT_SIZE, MAX_FONT_SIZE).round()
    );
    let _ = writeln!(
        out,
        "  \"global_regex_debounce_ms\": {},",
        quantize_debounce_ms(cfg.global_regex_debounce_ms)
    );
    let _ = writeln!(
        out,
        "  \"col_filter_debounce_ms\": {},",
        quantize_debounce_ms(cfg.col_filter_debounce_ms)
    );

    if cfg.layouts.is_empty() {
        out.push_str("  \"layouts\": {}\n");
    } else {
        out.push_str("  \"layouts\": {\n");
        let total_layouts = cfg.layouts.len();
        for (l_idx, (sig, layout)) in cfg.layouts.iter().enumerate() {
            out.push_str("    ");
            push_json_escaped_str(&mut out, sig);
            out.push_str(": {\n");

            // visible_columns
            out.push_str("      \"visible_columns\": [");
            for (i, col) in layout.visible_columns.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                push_json_escaped_str(&mut out, col);
            }
            out.push_str("],\n");

            // hidden_columns
            out.push_str("      \"hidden_columns\": [");
            for (i, col) in layout.hidden_columns.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                push_json_escaped_str(&mut out, col);
            }
            out.push_str("],\n");

            // column_widths (sorted by column name for deterministic output)
            let mut sorted_widths: Vec<(&String, f32)> = layout
                .column_widths
                .iter()
                .filter(|(_, w)| w.is_finite())
                .map(|(k, &w)| (k, w.clamp(70.0, 1200.0)))
                .collect();
            sorted_widths.sort_by(|a, b| a.0.cmp(b.0));

            if sorted_widths.is_empty() {
                out.push_str("      \"column_widths\": {},\n");
            } else {
                out.push_str("      \"column_widths\": {\n");
                let w_len = sorted_widths.len();
                for (w_idx, (col_name, width)) in sorted_widths.into_iter().enumerate() {
                    out.push_str("        ");
                    push_json_escaped_str(&mut out, col_name);
                    let comma = if w_idx + 1 < w_len { "," } else { "" };
                    let _ = writeln!(out, ": {:.1}{}", width, comma);
                }
                out.push_str("      },\n");
            }

            let _ = writeln!(out, "      \"frozen_data_cols\": {}", layout.frozen_data_cols);
            if l_idx + 1 < total_layouts {
                out.push_str("    },\n");
            } else {
                out.push_str("    }\n");
            }
        }
        out.push_str("  }\n");
    }
    out.push_str("}\n");
    out
}

#[derive(Debug)]
enum JsonVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(Vec<(String, JsonVal)>),
}

impl JsonVal {
    fn as_obj(&self) -> Option<&[(String, JsonVal)]> {
        match self {
            Self::Obj(entries) => Some(entries),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&JsonVal> {
        self.as_obj()?
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Num(n) if n.is_finite() => Some(*n),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Arr(items) => Some(items),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(text: &'a str) -> Self {
        let stripped = text.strip_prefix('\u{feff}').unwrap_or(text);
        Self {
            src: stripped.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len()
            && matches!(self.src[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > 16 {
            return Err("JSON nesting depth exceeded limit".to_string());
        }
        self.skip_ws();
        let Some(&b) = self.src.get(self.pos) else {
            return Err("Unexpected end of JSON input".to_string());
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonVal::Str),
            b't' => {
                if self.src[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(JsonVal::Bool(true))
                } else {
                    Err("Invalid token in JSON (expected 'true')".to_string())
                }
            }
            b'f' => {
                if self.src[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(JsonVal::Bool(false))
                } else {
                    Err("Invalid token in JSON (expected 'false')".to_string())
                }
            }
            b'n' => {
                if self.src[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(JsonVal::Null)
                } else {
                    Err("Invalid token in JSON (expected 'null')".to_string())
                }
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!("Unexpected JSON character '{}'", other as char)),
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries = Vec::new();
        if self.src.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(entries));
        }
        loop {
            self.skip_ws();
            if self.src.get(self.pos) != Some(&b'"') {
                return Err("Expected quoted key in JSON object".to_string());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.src.get(self.pos) != Some(&b':') {
                return Err("Expected ':' after JSON object key".to_string());
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.src.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(entries));
                }
                _ => return Err("Expected ',' or '}' in JSON object".to_string()),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.src.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws();
            match self.src.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err("Expected ',' or ']' in JSON array".to_string()),
            }
        }
    }

    fn read_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.src.len() {
            return Err("Truncated \\uXXXX escape in JSON string".to_string());
        }
        let hex_str = std::str::from_utf8(&self.src[self.pos..self.pos + 4])
            .map_err(|_| "Invalid UTF-8 in \\uXXXX escape".to_string())?;
        let code = u16::from_str_radix(hex_str, 16)
            .map_err(|_| format!("Invalid hex digits in \\u{}", hex_str))?;
        self.pos += 4;
        Ok(code)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(&esc) = self.src.get(self.pos) else {
                    return Err("Unterminated escape in JSON string".to_string());
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let u1 = self.read_hex4()?;
                        if (0xD800..=0xDBFF).contains(&u1) {
                            if self.src.get(self.pos..self.pos + 2) == Some(b"\\u") {
                                self.pos += 2;
                                let u2 = self.read_hex4()?;
                                if (0xDC00..=0xDFFF).contains(&u2) {
                                    let combined = 0x10000
                                        + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
                                    if let Some(ch) = char::from_u32(combined) {
                                        out.push(ch);
                                        continue;
                                    }
                                }
                            }
                            out.push('\u{FFFD}');
                        } else if let Some(ch) = char::from_u32(u1 as u32) {
                            out.push(ch);
                        } else {
                            out.push('\u{FFFD}');
                        }
                    }
                    other => return Err(format!("Invalid JSON escape '\\{}'", other as char)),
                }
            } else if b < 0x20 {
                return Err("Unescaped control byte in JSON string".to_string());
            } else {
                let rem = std::str::from_utf8(&self.src[self.pos..])
                    .map_err(|_| "Invalid UTF-8 inside JSON string".to_string())?;
                let ch = rem.chars().next().unwrap();
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("Unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        while self.pos < self.src.len()
            && matches!(
                self.src[self.pos],
                b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
            )
        {
            self.pos += 1;
        }
        let num_str = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| "Invalid UTF-8 in JSON number".to_string())?;
        let val = num_str
            .parse::<f64>()
            .map_err(|_| format!("Invalid JSON number '{}'", num_str))?;
        if !val.is_finite() {
            return Err("Non-finite JSON number".to_string());
        }
        Ok(JsonVal::Num(val))
    }
}

/// Parses and validates an `AppConfig` from JSON text, clamping UI settings and widths safely.
pub fn parse_app_config_json(text: &str) -> Result<AppConfig, String> {
    if text.as_bytes().contains(&0) {
        return Err("Config contains binary NUL bytes".to_string());
    }
    let mut parser = JsonParser::new(text);
    let root = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.src.len() {
        return Err("Trailing characters after root JSON object".to_string());
    }
    if root.as_obj().is_none() {
        return Err("Root JSON value must be an object".to_string());
    }

    let mut cfg = AppConfig::default();
    if let Some(dm) = root.get("dark_mode").and_then(JsonVal::as_bool) {
        cfg.dark_mode = dm;
    }
    if let Some(fs) = root.get("font_size").and_then(JsonVal::as_f64) {
        cfg.font_size = (fs as f32).clamp(MIN_FONT_SIZE, MAX_FONT_SIZE).round();
    }
    if let Some(gms) = root
        .get("global_regex_debounce_ms")
        .and_then(JsonVal::as_f64)
        .filter(|&v| v >= 0.0)
    {
        cfg.global_regex_debounce_ms = quantize_debounce_ms(gms.round() as u64);
    }
    if let Some(cms) = root
        .get("col_filter_debounce_ms")
        .and_then(JsonVal::as_f64)
        .filter(|&v| v >= 0.0)
    {
        cfg.col_filter_debounce_ms = quantize_debounce_ms(cms.round() as u64);
    }

    if let Some(layouts_entries) = root.get("layouts").and_then(JsonVal::as_obj) {
        for (sig, l_val) in layouts_entries {
            if !is_valid_header_signature(sig) || l_val.as_obj().is_none() {
                continue;
            }
            let vis: Vec<String> = l_val
                .get("visible_columns")
                .and_then(JsonVal::as_arr)
                .map(|arr| {
                    arr.iter()
                        .filter_map(JsonVal::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            if vis.is_empty() {
                continue;
            }
            let hid: Vec<String> = l_val
                .get("hidden_columns")
                .and_then(JsonVal::as_arr)
                .map(|arr| {
                    arr.iter()
                        .filter_map(JsonVal::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();

            let mut widths = HashMap::new();
            if let Some(w_entries) = l_val.get("column_widths").and_then(JsonVal::as_obj) {
                for (col_name, w_val) in w_entries {
                    if let Some(w) = w_val.as_f64() {
                        widths.insert(col_name.clone(), (w as f32).clamp(70.0, 1200.0));
                    }
                }
            }
            let frozen = l_val
                .get("frozen_data_cols")
                .and_then(JsonVal::as_f64)
                .filter(|&v| v >= 0.0)
                .map_or(0, |v| (v.round() as usize).min(vis.len()));

            cfg.layouts.insert(
                sig.clone(),
                SchemaLayout {
                    visible_columns: vis,
                    hidden_columns: hid,
                    column_widths: widths,
                    frozen_data_cols: frozen,
                },
            );
        }
    }

    Ok(cfg)
}

fn is_valid_header_signature(sig: &str) -> bool {
    let Some((hash_hex, count_str)) = sig.split_once('_') else {
        return false;
    };
    hash_hex.len() == 16
        && hash_hex.chars().all(|c| c.is_ascii_hexdigit())
        && count_str.parse::<usize>().is_ok()
}

/// Saves `AppConfig` as pretty-printed JSON to `path`.
pub fn save_app_config_to_path(cfg: &AppConfig, path: &Path) -> Result<(), String> {
    let json = serialize_app_config_json(cfg);
    let mut file = File::create(path).map_err(|e| format!("Cannot create {:?}: {}", path, e))?;
    file.write_all(json.as_bytes())
        .map_err(|e| format!("Cannot write {:?}: {}", path, e))
}

/// Loads `AppConfig` from `json_path`, or migrates layouts from `legacy_path` (`~/.ostabex_views.cfg`)
/// on first run if `json_path` does not exist yet. Returns `(AppConfig, optional_log_notice)`.
pub fn load_or_migrate_config_from_paths(
    json_path: &Path,
    legacy_path: &Path,
) -> (AppConfig, Option<String>) {
    if json_path.exists() {
        match std::fs::read(json_path) {
            Ok(bytes) => match std::str::from_utf8(&bytes) {
                Ok(text) => match parse_app_config_json(text) {
                    Ok(cfg) => return (cfg, None),
                    Err(err) => {
                        return (
                            AppConfig::default(),
                            Some(format!(
                                "Ignored malformed config {:?} ({}); using defaults.",
                                json_path, err
                            )),
                        );
                    }
                },
                Err(_) => {
                    return (
                        AppConfig::default(),
                        Some(format!(
                            "Ignored non-UTF8 config {:?}; using defaults.",
                            json_path
                        )),
                    );
                }
            },
            Err(e) => {
                return (
                    AppConfig::default(),
                    Some(format!("Could not read config {:?}: {}", json_path, e)),
                );
            }
        }
    }

    if legacy_path.exists() {
        if let Ok(bytes) = std::fs::read(legacy_path) {
            if !bytes.contains(&0) {
                if let Ok(content) = std::str::from_utf8(&bytes) {
                    let mut cfg = AppConfig::default();
                    for line in content.lines() {
                        if let Some((sig, layout)) = parse_legacy_views_cfg_line(line) {
                            cfg.layouts.insert(sig, layout);
                        }
                    }
                    let count = cfg.layouts.len();
                    let _ = save_app_config_to_path(&cfg, json_path);
                    return (
                        cfg,
                        Some(format!(
                            "Migrated {} saved column layout(s) from {:?} to JSON {:?}",
                            count, legacy_path, json_path
                        )),
                    );
                }
            }
        }
    }

    (AppConfig::default(), None)
}

// ============================================================================
// LEGACY `< v1.3.0` `.ostabex_views.cfg` PARSER HELPERS (FOR ONE-TIME MIGRATION)
// ============================================================================

fn parse_legacy_views_cfg_line(line: &str) -> Option<(String, SchemaLayout)> {
    if !is_valid_views_cfg_line(line) {
        return None;
    }
    let parts = split_views_cfg_fields(line)?;
    let vis = split_cfg_items(parts[1]);
    if vis.is_empty() {
        return None;
    }
    let hid = split_cfg_items(parts[2]);
    let mut widths = HashMap::new();
    for kv in split_cfg_items(parts[3]) {
        if let Some((k, v_str)) = kv.rsplit_once(':') {
            if let Ok(w) = v_str.parse::<f32>() {
                widths.insert(k.to_string(), w.clamp(70.0, 1200.0));
            }
        }
    }
    let frozen = parts[4].parse::<usize>().ok()?.min(vis.len());
    Some((
        parts[0].to_string(),
        SchemaLayout {
            visible_columns: vis,
            hidden_columns: hid,
            column_widths: widths,
            frozen_data_cols: frozen,
        },
    ))
}

/// Escapes special delimiter characters (`\`, `;`, `|`) for legacy `.ostabex_views.cfg` compatibility tests.
#[allow(dead_code)]
pub fn escape_cfg_item(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            '|' => out.push_str("\\|"),
            '\n' | '\r' => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

/// Splits a `;`-delimited (or legacy `\x1f`-delimited) field from `.ostabex_views.cfg` into items.
pub fn split_cfg_items(s: &str) -> Vec<String> {
    if s.is_empty() {
        return Vec::new();
    }
    if s.contains('\x1f') {
        return s
            .split('\x1f')
            .filter(|item| !item.is_empty())
            .map(String::from)
            .collect();
    }
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(esc) = chars.next() {
                cur.push(esc);
            }
        } else if c == ';' {
            if !cur.is_empty() {
                items.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        items.push(cur);
    }
    items
}

/// Splits a `.ostabex_views.cfg` line on unescaped `|` delimiters into its 5 schema fields.
pub fn split_views_cfg_fields(line: &str) -> Option<[&str; 5]> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    if trimmed.bytes().any(|b| b < 0x20 && b != b'\t' && b != 0x1f) {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut splits = [0usize; 4];
    let mut split_count = 0usize;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
        } else if b == b'|' {
            if split_count >= 4 {
                return None;
            }
            splits[split_count] = idx;
            split_count += 1;
        }
    }
    if escaped || split_count != 4 {
        return None;
    }
    Some([
        &trimmed[..splits[0]],
        &trimmed[splits[0] + 1..splits[1]],
        &trimmed[splits[1] + 1..splits[2]],
        &trimmed[splits[2] + 1..splits[3]],
        &trimmed[splits[3] + 1..],
    ])
}

/// Validates that a line from `.ostabex_views.cfg` has the expected 5-part plain-text schema.
pub fn is_valid_views_cfg_line(line: &str) -> bool {
    let Some(parts) = split_views_cfg_fields(line) else {
        return false;
    };
    if !is_valid_header_signature(parts[0]) {
        return false;
    }
    parts[4].parse::<usize>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tag_comment_escaping_truncation_and_bounds_safety() {
        let multiline = "Line 1\\path\nLine 2\r\nLine 3";
        let escaped = escape_tag_comment_single_line(multiline);
        assert!(!escaped.contains('\n') && !escaped.contains('\r'));
        assert_eq!(
            unescape_tag_comment_single_line(&escaped),
            "Line 1\\path\nLine 2\nLine 3"
        );

        let overlong = "a".repeat(700);
        assert_eq!(
            truncate_tag_comment(&overlong).chars().count(),
            MAX_TAG_COMMENT_CHARS
        );

        let tag_file = std::env::temp_dir().join("ostabex_test_tags_bounds.ostabex_tags");
        {
            let mut f = File::create(&tag_file).unwrap();
            writeln!(f, "0|Initial event").unwrap();
            writeln!(f, "4|Suspicious child process").unwrap();
        }
        let ok_map = parse_and_validate_tags_file(&tag_file, 5).unwrap();
        assert_eq!(ok_map.len(), 2);
        assert_eq!(
            ok_map.get(&4).map(|s| s.as_str()),
            Some("Suspicious child process")
        );

        assert!(parse_and_validate_tags_file(&tag_file, 4).is_err());
        let _ = std::fs::remove_file(&tag_file);
    }

    #[test]
    fn test_json_ostabex_cfg_roundtrip_quantization_and_special_chars() {
        let cols = vec![
            "Time\"Stamp".to_string(),
            "Col|Pipe;Semi\\Slash".to_string(),
            "Unicode_取证".to_string(),
        ];
        let sig = compute_header_signature(&cols);

        let mut cfg = AppConfig {
            dark_mode: false,
            font_size: 15.0,
            global_regex_debounce_ms: 0, // disabled (Enter to search)
            col_filter_debounce_ms: 1450, // quantizes to 1500ms
            layouts: BTreeMap::new(),
        };
        let mut widths = HashMap::new();
        widths.insert(cols[0].clone(), 240.0);
        widths.insert(cols[1].clone(), 310.5);
        cfg.layouts.insert(
            sig.clone(),
            SchemaLayout {
                visible_columns: vec![cols[0].clone(), cols[2].clone()],
                hidden_columns: vec![cols[1].clone()],
                column_widths: widths,
                frozen_data_cols: 1,
            },
        );

        let json_str = serialize_app_config_json(&cfg);
        assert!(json_str.contains("\"global_regex_debounce_ms\": 0"));
        assert!(json_str.contains("\"col_filter_debounce_ms\": 1500"));

        let parsed = parse_app_config_json(&json_str).unwrap();
        assert!(!parsed.dark_mode);
        assert_eq!(parsed.font_size, 15.0);
        assert_eq!(parsed.global_regex_debounce_ms, 0);
        assert_eq!(parsed.col_filter_debounce_ms, 1500);

        let restored = parsed.layouts.get(&sig).unwrap();
        assert_eq!(restored.visible_columns, vec![cols[0].clone(), cols[2].clone()]);
        assert_eq!(restored.hidden_columns, vec![cols[1].clone()]);
        assert_eq!(restored.column_widths.get(&cols[1]).copied(), Some(310.5));
        assert_eq!(restored.frozen_data_cols, 1);

        // Reject binary NUL or truncated JSON cleanly
        assert!(parse_app_config_json("{\"dark_mode\": true\0}").is_err());
        assert!(parse_app_config_json("{\"dark_mode\": ").is_err());
    }

    #[test]
    fn test_legacy_views_cfg_migration_to_json_ostabex_cfg() {
        let cols = vec![
            "Time;Stamp".to_string(),
            "Col|Pipe".to_string(),
            "Back\\Slash".to_string(),
        ];
        let sig = compute_header_signature(&cols);
        let escaped_vis: Vec<String> = cols[..2].iter().map(|c| escape_cfg_item(c)).collect();
        let escaped_hid = escape_cfg_item(&cols[2]);
        let legacy_line = format!(
            "{}|{}|{}|Time\\;Stamp:220.0|1",
            sig,
            escaped_vis.join(";"),
            escaped_hid
        );
        assert!(is_valid_views_cfg_line(&legacy_line));

        let tmp = std::env::temp_dir();
        let legacy_path = tmp.join("ostabex_test_legacy_migrate.cfg");
        let json_path = tmp.join("ostabex_test_new_migrated.cfg");
        let _ = std::fs::remove_file(&legacy_path);
        let _ = std::fs::remove_file(&json_path);

        std::fs::write(
            &legacy_path,
            format!("# ostabex_views_v1\n{}\n", legacy_line),
        )
        .unwrap();

        let (migrated_cfg, notice) = load_or_migrate_config_from_paths(&json_path, &legacy_path);
        assert!(notice.is_some());
        assert!(json_path.exists(), "Migration must write new JSON .ostabex.cfg");

        let layout = migrated_cfg.layouts.get(&sig).unwrap();
        assert_eq!(layout.visible_columns, cols[..2].to_vec());
        assert_eq!(layout.hidden_columns, vec![cols[2].clone()]);
        assert_eq!(layout.column_widths.get(&cols[0]).copied(), Some(220.0));
        assert_eq!(layout.frozen_data_cols, 1);

        // Subsequent loads read directly from the new JSON file
        let (reloaded_cfg, second_notice) =
            load_or_migrate_config_from_paths(&json_path, &legacy_path);
        assert!(second_notice.is_none());
        assert_eq!(reloaded_cfg, migrated_cfg);

        let _ = std::fs::remove_file(&legacy_path);
        let _ = std::fs::remove_file(&json_path);
    }
}
