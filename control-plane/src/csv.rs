//! A small RFC 4180 reader and writer for bulk mailbox files.
//!
//! Fields may be quoted (`"a, b"`, with `""` for a quote) and records end
//! with CRLF or LF; a UTF-8 byte-order mark is ignored. Written fields that
//! a spreadsheet would run as a formula (`=`, `+`, `-`, `@`, tab, carriage
//! return) are prefixed with `'`, which [`unescape_formula`] removes again.

/// One record and the line it starts on (1-based).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub line: usize,
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {message}")]
pub struct CsvError {
    pub line: usize,
    pub message: &'static str,
}

/// Every non-blank record of `text`.
pub fn parse(text: &str) -> Result<Vec<Record>, CsvError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut records = Vec::new();
    let mut chars = text.chars().peekable();
    let mut line = 1;
    let mut record_line = 1;
    let mut fields: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut field_started = false;

    let mut end_record = |fields: &mut Vec<String>, field: &mut String, record_line: usize| {
        fields.push(std::mem::take(field));
        let record = std::mem::take(fields);
        if !(record.len() == 1 && record[0].trim().is_empty()) {
            records.push(Record {
                line: record_line,
                fields: record,
            });
        }
    };

    while let Some(ch) = chars.next() {
        if quoted {
            match ch {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    field.push('"');
                }
                '"' => quoted = false,
                '\n' => {
                    line += 1;
                    field.push('\n');
                }
                _ => field.push(ch),
            }
            continue;
        }
        match ch {
            '"' if !field_started => {
                quoted = true;
                field_started = true;
            }
            '"' => {
                return Err(CsvError {
                    line,
                    message: "a quote inside an unquoted field",
                });
            }
            ',' => {
                fields.push(std::mem::take(&mut field));
                field_started = false;
            }
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' | '\r' => {
                end_record(&mut fields, &mut field, record_line);
                field_started = false;
                line += 1;
                record_line = line;
            }
            _ => {
                field.push(ch);
                field_started = true;
            }
        }
    }
    if quoted {
        return Err(CsvError {
            line: record_line,
            message: "an unterminated quoted field",
        });
    }
    if field_started || !field.is_empty() || !fields.is_empty() {
        end_record(&mut fields, &mut field, record_line);
    }
    Ok(records)
}

/// One field, quoted when needed and neutralised against formulas.
pub fn field(value: &str) -> String {
    let value = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{value}")
    } else {
        value.to_owned()
    };
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value
    }
}

/// One CRLF-terminated record.
pub fn record<I, S>(fields: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut out = fields
        .into_iter()
        .map(|value| field(value.as_ref()))
        .collect::<Vec<_>>()
        .join(",");
    out.push_str("\r\n");
    out
}

/// Undoes the formula guard of [`field`].
pub fn unescape_formula(value: &str) -> &str {
    match value.strip_prefix('\'') {
        Some(rest) if rest.starts_with(['=', '+', '-', '@', '\t', '\r']) => rest,
        _ => value,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quoted_fields_line_endings_and_blank_lines() {
        let text = "\u{feff}address,displayName\r\nann@example.com,\"Ann, \"\"A\"\"\"\n\n\"bob@example.com\",\"two\nlines\"\r\nlast@example.com,";
        let records = parse(text).unwrap();
        assert_eq!(records.len(), 4);
        assert_eq!(records[0].fields, vec!["address", "displayName"]);
        assert_eq!(records[1].fields, vec!["ann@example.com", "Ann, \"A\""]);
        assert_eq!(records[2].line, 4);
        assert_eq!(records[2].fields, vec!["bob@example.com", "two\nlines"]);
        assert_eq!(records[3].line, 6);
        assert_eq!(records[3].fields, vec!["last@example.com", ""]);
    }

    #[test]
    fn rejects_broken_quotes() {
        assert_eq!(parse("a,b\"c\n").unwrap_err().line, 1);
        assert_eq!(parse("a\n\"open,b\n").unwrap_err().line, 2);
    }

    #[test]
    fn writes_fields_that_read_back() {
        let line = record(["a,b", "say \"hi\"", "=SUM(A1)", "plain", "-5"]);
        assert_eq!(line, "\"a,b\",\"say \"\"hi\"\"\",'=SUM(A1),plain,'-5\r\n");
        let parsed = parse(&line).unwrap();
        let fields: Vec<&str> = parsed[0]
            .fields
            .iter()
            .map(|f| unescape_formula(f))
            .collect();
        assert_eq!(fields, vec!["a,b", "say \"hi\"", "=SUM(A1)", "plain", "-5"]);
        assert_eq!(unescape_formula("'quoted"), "'quoted");
    }
}
