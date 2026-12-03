//! Minimal `.env` reader: looks up one key without touching the process
//! environment.
//!
//! Supported syntax:
//! - `KEY=value` (an optional `export ` prefix is allowed)
//! - blank lines and `#` comments; an unquoted value ends at ` #`
//! - `'single quoted'` values are literal
//! - `"double quoted"` values may span several lines and understand the
//!   escapes `\n`, `\t`, `\"` and `\\`, so a PEM key fits in one entry

/// Reads `.env` in the current directory and returns the value of `key`.
pub fn lookup(key: &str) -> Option<String> {
    let text = std::fs::read_to_string(".env").ok()?;
    find(&text, key)
}

/// Returns the last value assigned to `key` in `text`.
pub fn find(text: &str, key: &str) -> Option<String> {
    let mut found = None;
    let mut rest = text;
    while !rest.is_empty() {
        let (line, after) = rest.split_once('\n').unwrap_or((rest, ""));
        rest = after;
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim_start();
        let parsed = if let Some(quoted) = value.strip_prefix('"') {
            // The value may continue on the following lines.
            let start = quoted.as_ptr() as usize - text.as_ptr() as usize;
            let (value, end) = double_quoted(&text[start..]);
            rest = text[start + end..]
                .split_once('\n')
                .map_or("", |(_, after)| after);
            value
        } else if let Some(quoted) = value.strip_prefix('\'') {
            quoted
                .split_once('\'')
                .map_or(quoted, |(v, _)| v)
                .to_string()
        } else {
            let value = value.split_once(" #").map_or(value, |(v, _)| v);
            value.trim_end_matches('\r').trim().to_string()
        };
        if name.trim() == key {
            found = Some(parsed);
        }
    }
    found
}

/// Parses the body of a double-quoted value. Returns the value and the byte
/// offset just past the closing quote (or the end of `text`).
fn double_quoted(text: &str) -> (String, usize) {
    let mut value = String::new();
    let mut chars = text.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return (value, i + 1),
            '\\' => match chars.next() {
                Some((_, 'n')) => value.push('\n'),
                Some((_, 't')) => value.push('\t'),
                Some((_, 'r')) => value.push('\r'),
                Some((_, other)) => value.push(other),
                None => break,
            },
            '\r' => {}
            _ => value.push(c),
        }
    }
    (value, text.len())
}

#[cfg(test)]
mod tests {
    use super::find;

    #[test]
    fn plain_values_and_comments() {
        let text = "# comment\n\nOTHER=1\nJWT_SECRET=abc # note\n";
        assert_eq!(find(text, "JWT_SECRET").as_deref(), Some("abc"));
        assert_eq!(find(text, "OTHER").as_deref(), Some("1"));
        assert_eq!(find(text, "MISSING"), None);
    }

    #[test]
    fn export_prefix_crlf_and_last_wins() {
        let text = "export JWT_SECRET=one\r\nJWT_SECRET = two\r\n";
        assert_eq!(find(text, "JWT_SECRET").as_deref(), Some("two"));
    }

    #[test]
    fn single_quotes_are_literal() {
        let text = "JWT_SECRET='a #b \\n'\n";
        assert_eq!(find(text, "JWT_SECRET").as_deref(), Some("a #b \\n"));
    }

    #[test]
    fn double_quotes_span_lines_and_unescape() {
        let text =
            "JWT_SECRET=\"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\"\nNEXT=x\n";
        assert_eq!(
            find(text, "JWT_SECRET").as_deref(),
            Some("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----")
        );
        assert_eq!(find(text, "NEXT").as_deref(), Some("x"));
        let escaped = "JWT_SECRET=\"a\\nb \\\"q\\\"\"\n";
        assert_eq!(find(escaped, "JWT_SECRET").as_deref(), Some("a\nb \"q\""));
    }

    #[test]
    fn empty_value() {
        assert_eq!(find("JWT_SECRET=\n", "JWT_SECRET").as_deref(), Some(""));
    }
}
