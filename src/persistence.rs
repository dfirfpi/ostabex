use crate::types::MAX_TAG_COMMENT_CHARS;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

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

/// Returns the path to `~/.ostabex_views.cfg` in the user's home/profile directory.
pub fn config_file_path() -> PathBuf {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".ostabex_views.cfg")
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

/// Escapes special delimiter characters (`\`, `;`, `|`) before writing a column name to `.ostabex_views.cfg`.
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
    // Support legacy \x1f separator transparently while using plain-text ';'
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
    let Some((hash_hex, count_str)) = parts[0].split_once('_') else {
        return false;
    };
    if hash_hex.len() != 16 || !hash_hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    if count_str.parse::<usize>().is_err() || parts[4].parse::<usize>().is_err() {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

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

        // Out-of-bounds safety check when total_rows <= 4
        assert!(parse_and_validate_tags_file(&tag_file, 4).is_err());
        let _ = std::fs::remove_file(&tag_file);
    }

    #[test]
    fn test_views_cfg_escaping_and_validation() {
        let cols = vec![
            "Time;Stamp".to_string(),
            "Col|Pipe".to_string(),
            "Back\\Slash".to_string(),
        ];
        let sig = compute_header_signature(&cols);
        let escaped: Vec<String> = cols.iter().map(|c| escape_cfg_item(c)).collect();
        let joined = escaped.join(";");
        assert_eq!(split_cfg_items(&joined), cols);

        let line = format!("{}|{}||Time\\;Stamp:185.0|1", sig, joined);
        assert!(is_valid_views_cfg_line(&line));
        assert!(!is_valid_views_cfg_line("corrupt_line_without_pipes"));
    }
}
