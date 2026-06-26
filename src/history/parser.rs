use std::borrow::Cow;
use std::fmt;
use std::str;

use crate::history::format::{
    HistoryFormat,
    candidate_formats_for_line,
    detect_format_from_line,
    has_balanced_json_shape,
};
use crate::history::record::{
    HistoryRecord,
    RecordBatch,
    RecordOrigin,
    SourceLocation,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParseSeverity {
    Info,
    Warning,
    Error,
}

impl ParseSeverity {
    pub fn is_error(self) -> bool {
        matches!(self, ParseSeverity::Error)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ParseSeverity::Info => "info",
            ParseSeverity::Warning => "warning",
            ParseSeverity::Error => "error",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ParseCode {
    EmptyLine,
    InvalidUtf8,
    UnknownFormat,
    MissingField,
    InvalidRank,
    InvalidTimestamp,
    InvalidJsonShape,
    UnsupportedFormat,
    PathMissing,
    ExtraField,
}

impl ParseCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ParseCode::EmptyLine => "empty_line",
            ParseCode::InvalidUtf8 => "invalid_utf8",
            ParseCode::UnknownFormat => "unknown_format",
            ParseCode::MissingField => "missing_field",
            ParseCode::InvalidRank => "invalid_rank",
            ParseCode::InvalidTimestamp => "invalid_timestamp",
            ParseCode::InvalidJsonShape => "invalid_json_shape",
            ParseCode::UnsupportedFormat => "unsupported_format",
            ParseCode::PathMissing => "path_missing",
            ParseCode::ExtraField => "extra_field",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParseIssue {
    pub code: ParseCode,
    pub severity: ParseSeverity,
    pub message: String,
    pub location: Option<SourceLocation>,
}

impl ParseIssue {
    pub fn new(code: ParseCode, severity: ParseSeverity, message: impl Into<String>) -> Self {
        Self {
            code,
            severity,
            message: message.into(),
            location: None,
        }
    }

    pub fn at(mut self, location: SourceLocation) -> Self {
        self.location = Some(location);
        self
    }

    pub fn error(code: ParseCode, message: impl Into<String>) -> Self {
        Self::new(code, ParseSeverity::Error, message)
    }

    pub fn warning(code: ParseCode, message: impl Into<String>) -> Self {
        Self::new(code, ParseSeverity::Warning, message)
    }

    pub fn info(code: ParseCode, message: impl Into<String>) -> Self {
        Self::new(code, ParseSeverity::Info, message)
    }

    pub fn is_error(&self) -> bool {
        self.severity.is_error()
    }
}

impl fmt::Display for ParseIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.location {
            Some(location) => write!(
                f,
                "{} [{}]: {}",
                location.describe(),
                self.code.as_str(),
                self.message
            ),
            None => write!(f, "[{}]: {}", self.code.as_str(), self.message),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ParsedLine {
    pub record: Option<HistoryRecord<'static>>,
    pub issues: Vec<ParseIssue>,
    pub format: HistoryFormat,
    pub raw_len: usize,
}

impl ParsedLine {
    pub fn ok(record: HistoryRecord<'static>, format: HistoryFormat, raw_len: usize) -> Self {
        Self {
            record: Some(record),
            issues: Vec::new(),
            format,
            raw_len,
        }
    }

    pub fn failed(format: HistoryFormat, raw_len: usize, issue: ParseIssue) -> Self {
        Self {
            record: None,
            issues: vec![issue],
            format,
            raw_len,
        }
    }

    pub fn with_issue(mut self, issue: ParseIssue) -> Self {
        self.issues.push(issue);
        self
    }

    pub fn is_ok(&self) -> bool {
        self.record.is_some() && !self.issues.iter().any(ParseIssue::is_error)
    }

    pub fn has_warnings(&self) -> bool {
        self.issues.iter().any(|issue| issue.severity == ParseSeverity::Warning)
    }
}

#[derive(Clone, Debug)]
pub struct ParseOptions {
    pub default_format: Option<HistoryFormat>,
    pub allow_plain_paths: bool,
    pub allow_unknown_format: bool,
    pub trim_lines: bool,
    pub skip_empty_lines: bool,
    pub recover_best_effort: bool,
    pub max_line_len: usize,
}

impl ParseOptions {
    pub fn strict() -> Self {
        Self {
            default_format: None,
            allow_plain_paths: false,
            allow_unknown_format: false,
            trim_lines: true,
            skip_empty_lines: true,
            recover_best_effort: false,
            max_line_len: 64 * 1024,
        }
    }

    pub fn permissive() -> Self {
        Self {
            default_format: None,
            allow_plain_paths: true,
            allow_unknown_format: true,
            trim_lines: true,
            skip_empty_lines: true,
            recover_best_effort: true,
            max_line_len: 1024 * 1024,
        }
    }
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self::permissive()
    }
}

#[derive(Clone, Debug)]
pub struct ParseReport {
    pub parsed: usize,
    pub skipped: usize,
    pub failed: usize,
    pub warnings: usize,
    pub formats_seen: Vec<HistoryFormat>,
    pub issues: Vec<ParseIssue>,
}

impl ParseReport {
    pub fn new() -> Self {
        Self {
            parsed: 0,
            skipped: 0,
            failed: 0,
            warnings: 0,
            formats_seen: Vec::new(),
            issues: Vec::new(),
        }
    }

    pub fn observe(&mut self, line: &ParsedLine) {
        if line.record.is_some() {
            self.parsed += 1;
        } else if line.issues.iter().any(ParseIssue::is_error) {
            self.failed += 1;
        } else {
            self.skipped += 1;
        }

        if line.has_warnings() {
            self.warnings += 1;
        }

        if !self.formats_seen.contains(&line.format) {
            self.formats_seen.push(line.format);
        }

        self.issues.extend(line.issues.iter().cloned());
    }

    pub fn total(&self) -> usize {
        self.parsed + self.skipped + self.failed
    }

    pub fn has_errors(&self) -> bool {
        self.failed > 0 || self.issues.iter().any(ParseIssue::is_error)
    }

    pub fn success_rate(&self) -> f64 {
        let total = self.total();
        if total == 0 {
            1.0
        } else {
            self.parsed as f64 / total as f64
        }
    }
}

impl Default for ParseReport {
    fn default() -> Self {
        Self::new()
    }
}

pub struct HistoryParser {
    options: ParseOptions,
}

impl HistoryParser {
    pub fn new(options: ParseOptions) -> Self {
        Self { options }
    }

    pub fn permissive() -> Self {
        Self::new(ParseOptions::permissive())
    }

    pub fn strict() -> Self {
        Self::new(ParseOptions::strict())
    }

    pub fn parse_bytes(&self, bytes: &[u8], line_num: usize) -> ParsedLine {
        match str::from_utf8(bytes) {
            Ok(line) => self.parse_line(line, line_num),
            Err(err) => ParsedLine::failed(
                HistoryFormat::Unknown,
                bytes.len(),
                ParseIssue::error(ParseCode::InvalidUtf8, format!("invalid UTF-8: {err}"))
                    .at(SourceLocation::anonymous(line_num)),
            ),
        }
    }

    pub fn parse_line(&self, line: &str, line_num: usize) -> ParsedLine {
        let raw_len = line.len();

        if raw_len > self.options.max_line_len {
            return ParsedLine::failed(
                HistoryFormat::Unknown,
                raw_len,
                ParseIssue::error(
                    ParseCode::UnsupportedFormat,
                    format!("line exceeds maximum supported length: {raw_len}"),
                )
                .at(SourceLocation::anonymous(line_num)),
            );
        }

        let line = if self.options.trim_lines {
            line.trim_matches(['\n', '\r'])
        } else {
            line
        };

        let line_for_parse = if self.options.trim_lines { line.trim() } else { line };

        if line_for_parse.is_empty() {
            let issue = ParseIssue::info(ParseCode::EmptyLine, "empty history line")
                .at(SourceLocation::anonymous(line_num));
            return ParsedLine {
                record: None,
                issues: vec![issue],
                format: HistoryFormat::Unknown,
                raw_len,
            };
        }

        let format = self
            .options
            .default_format
            .unwrap_or_else(|| detect_format_from_line(line_for_parse));

        self.parse_line_as(line_for_parse, format, line_num, raw_len)
    }

    pub fn parse_line_as(&self, line: &str, format: HistoryFormat, line_num: usize, raw_len: usize) -> ParsedLine {
        match format {
            HistoryFormat::Z => parse_z_line(line, line_num, raw_len),
            HistoryFormat::Autojump => parse_autojump_line(line, line_num, raw_len),
            HistoryFormat::Fasd => parse_fasd_line(line, line_num, raw_len),
            HistoryFormat::ZLua => parse_z_lua_line(line, line_num, raw_len),
            HistoryFormat::ZshZ => parse_zsh_z_line(line, line_num, raw_len),
            HistoryFormat::AtuinJson => parse_atuin_json_line(line, line_num, raw_len),
            HistoryFormat::PlainPath if self.options.allow_plain_paths => {
                parse_plain_path_line(line, line_num, raw_len)
            }
            HistoryFormat::Unknown if self.options.recover_best_effort => {
                self.recover_unknown_line(line, line_num, raw_len)
            }
            HistoryFormat::PlainPath => ParsedLine::failed(
                format,
                raw_len,
                ParseIssue::error(ParseCode::UnsupportedFormat, "plain path lines are disabled")
                    .at(SourceLocation::anonymous(line_num)),
            ),
            HistoryFormat::Unknown => ParsedLine::failed(
                format,
                raw_len,
                ParseIssue::error(ParseCode::UnknownFormat, "could not identify history format")
                    .at(SourceLocation::anonymous(line_num)),
            ),
        }
    }

    fn recover_unknown_line(&self, line: &str, line_num: usize, raw_len: usize) -> ParsedLine {
        for candidate in candidate_formats_for_line(line) {
            if candidate == HistoryFormat::Unknown {
                continue;
            }

            let parsed = self.parse_line_as(line, candidate, line_num, raw_len);
            if parsed.record.is_some() {
                return parsed.with_issue(
                    ParseIssue::warning(
                        ParseCode::UnknownFormat,
                        format!("recovered by parsing as {candidate}"),
                    )
                    .at(SourceLocation::anonymous(line_num)),
                );
            }
        }

        if self.options.allow_plain_paths {
            return parse_plain_path_line(line, line_num, raw_len).with_issue(
                ParseIssue::warning(
                    ParseCode::UnknownFormat,
                    "line treated as plain path during recovery",
                )
                .at(SourceLocation::anonymous(line_num)),
            );
        }

        ParsedLine::failed(
            HistoryFormat::Unknown,
            raw_len,
            ParseIssue::error(ParseCode::UnknownFormat, "no compatible parser accepted this line")
                .at(SourceLocation::anonymous(line_num)),
        )
    }

    pub fn parse_document(&self, input: &str) -> (RecordBatch, ParseReport) {
        let mut batch = RecordBatch::new();
        let mut report = ParseReport::new();

        for (idx, line) in input.lines().enumerate() {
            let parsed = self.parse_line(line, idx + 1);
            if let Some(record) = parsed.record.clone() {
                batch.push(record);
            }
            report.observe(&parsed);
        }

        (batch, report)
    }

    pub fn parse_bytes_document(&self, input: &[u8]) -> (RecordBatch, ParseReport) {
        let mut batch = RecordBatch::new();
        let mut report = ParseReport::new();

        for (idx, line) in input.split(|byte| *byte == b'\n').enumerate() {
            let parsed = self.parse_bytes(line, idx + 1);
            if let Some(record) = parsed.record.clone() {
                batch.push(record);
            }
            report.observe(&parsed);
        }

        (batch, report)
    }
}

pub fn parse_z_line(line: &str, line_num: usize, raw_len: usize) -> ParsedLine {
    let mut split = line.rsplitn(3, '|');

    let last_accessed = match split.next() {
        Some(value) => value,
        None => return missing_field(HistoryFormat::Z, raw_len, line_num, "last_accessed"),
    };

    let rank = match split.next() {
        Some(value) => value,
        None => return missing_field(HistoryFormat::Z, raw_len, line_num, "rank"),
    };

    let path = match split.next() {
        Some(value) => value,
        None => return missing_field(HistoryFormat::Z, raw_len, line_num, "path"),
    };

    parse_path_rank_time(path, rank, last_accessed, HistoryFormat::Z, line_num, raw_len)
}

pub fn parse_zsh_z_line(line: &str, line_num: usize, raw_len: usize) -> ParsedLine {
    let parsed = parse_z_line(line, line_num, raw_len);
    retag(parsed, HistoryFormat::ZshZ, RecordOrigin::ZshZ)
}

pub fn parse_z_lua_line(line: &str, line_num: usize, raw_len: usize) -> ParsedLine {
    let parsed = parse_z_line(line, line_num, raw_len);
    retag(parsed, HistoryFormat::ZLua, RecordOrigin::ZLua)
}

pub fn parse_fasd_line(line: &str, line_num: usize, raw_len: usize) -> ParsedLine {
    let fields: Vec<&str> = line.split('|').collect();

    if fields.len() < 3 {
        return missing_field(HistoryFormat::Fasd, raw_len, line_num, "path/rank/time");
    }

    let path = fields[0];
    let rank = fields[1];
    let last_accessed = fields[2];

    let mut parsed = parse_path_rank_time(path, rank, last_accessed, HistoryFormat::Fasd, line_num, raw_len);

    if fields.len() > 3 {
        parsed.issues.push(
            ParseIssue::warning(
                ParseCode::ExtraField,
                format!("ignored {} extra field(s)", fields.len() - 3),
            )
            .at(SourceLocation::anonymous(line_num)),
        );
    }

    parsed
}

pub fn parse_autojump_line(line: &str, line_num: usize, raw_len: usize) -> ParsedLine {
    let Some((rank, path)) = line.split_once('\t') else {
        return missing_field(HistoryFormat::Autojump, raw_len, line_num, "rank<TAB>path");
    };

    if path.trim().is_empty() {
        return ParsedLine::failed(
            HistoryFormat::Autojump,
            raw_len,
            ParseIssue::error(ParseCode::PathMissing, "autojump path field is empty")
                .at(SourceLocation::anonymous(line_num)),
        );
    }

    let rank = match parse_rank(rank) {
        Ok(value) => sigmoid(value),
        Err(issue) => {
            return ParsedLine::failed(
                HistoryFormat::Autojump,
                raw_len,
                issue.at(SourceLocation::anonymous(line_num)),
            )
        }
    };

    let record = HistoryRecord::new(
        Cow::Owned(path.to_string()),
        rank,
        0,
        RecordOrigin::Autojump,
    )
    .with_location(SourceLocation::anonymous(line_num));

    ParsedLine::ok(record, HistoryFormat::Autojump, raw_len)
}

pub fn parse_plain_path_line(line: &str, line_num: usize, raw_len: usize) -> ParsedLine {
    let path = line.trim();

    if path.is_empty() {
        return ParsedLine::failed(
            HistoryFormat::PlainPath,
            raw_len,
            ParseIssue::error(ParseCode::PathMissing, "plain path line is empty")
                .at(SourceLocation::anonymous(line_num)),
        );
    }

    let record = HistoryRecord::new(
        Cow::Owned(path.to_string()),
        1.0,
        0,
        RecordOrigin::Manual,
    )
    .with_location(SourceLocation::anonymous(line_num));

    ParsedLine::ok(record, HistoryFormat::PlainPath, raw_len)
}

pub fn parse_atuin_json_line(line: &str, line_num: usize, raw_len: usize) -> ParsedLine {
    if !has_balanced_json_shape(line) {
        return ParsedLine::failed(
            HistoryFormat::AtuinJson,
            raw_len,
            ParseIssue::error(ParseCode::InvalidJsonShape, "JSON object shape is not balanced")
                .at(SourceLocation::anonymous(line_num)),
        );
    }

    let path = extract_json_string_value(line, "cwd")
        .or_else(|| extract_json_string_value(line, "directory"))
        .or_else(|| extract_json_string_value(line, "path"));

    let Some(path) = path else {
        return ParsedLine::failed(
            HistoryFormat::AtuinJson,
            raw_len,
            ParseIssue::error(ParseCode::PathMissing, "could not find cwd/directory/path field")
                .at(SourceLocation::anonymous(line_num)),
        );
    };

    let timestamp = extract_json_number_value(line, "timestamp")
        .or_else(|| extract_json_number_value(line, "time"))
        .unwrap_or(0);

    let record = HistoryRecord::new(
        Cow::Owned(path),
        1.0,
        timestamp,
        RecordOrigin::Atuin,
    )
    .with_location(SourceLocation::anonymous(line_num));

    ParsedLine::ok(record, HistoryFormat::AtuinJson, raw_len)
}

fn parse_path_rank_time(
    path: &str,
    rank: &str,
    last_accessed: &str,
    format: HistoryFormat,
    line_num: usize,
    raw_len: usize,
) -> ParsedLine {
    if path.trim().is_empty() {
        return ParsedLine::failed(
            format,
            raw_len,
            ParseIssue::error(ParseCode::PathMissing, "path field is empty")
                .at(SourceLocation::anonymous(line_num)),
        );
    }

    let rank = match parse_rank(rank) {
        Ok(value) => value,
        Err(issue) => return ParsedLine::failed(format, raw_len, issue.at(SourceLocation::anonymous(line_num))),
    };

    let last_accessed = match parse_timestamp(last_accessed) {
        Ok(value) => value,
        Err(issue) => return ParsedLine::failed(format, raw_len, issue.at(SourceLocation::anonymous(line_num))),
    };

    let record = HistoryRecord::new(
        Cow::Owned(path.to_string()),
        rank,
        last_accessed,
        format.origin(),
    )
    .with_location(SourceLocation::anonymous(line_num));

    ParsedLine::ok(record, format, raw_len)
}

fn retag(mut parsed: ParsedLine, format: HistoryFormat, origin: RecordOrigin) -> ParsedLine {
    parsed.format = format;

    if let Some(record) = parsed.record.as_mut() {
        record.origin = origin;
    }

    parsed
}

fn missing_field(format: HistoryFormat, raw_len: usize, line_num: usize, field: &str) -> ParsedLine {
    ParsedLine::failed(
        format,
        raw_len,
        ParseIssue::error(ParseCode::MissingField, format!("missing required field: {field}"))
            .at(SourceLocation::anonymous(line_num)),
    )
}

fn parse_rank(value: &str) -> Result<f64, ParseIssue> {
    let value = value.trim();

    let parsed = value
        .parse::<f64>()
        .map_err(|_| ParseIssue::error(ParseCode::InvalidRank, format!("invalid rank: {value}")))?;

    if !parsed.is_finite() {
        return Err(ParseIssue::error(ParseCode::InvalidRank, format!("rank is not finite: {value}")));
    }

    if parsed < 0.0 {
        return Err(ParseIssue::error(ParseCode::InvalidRank, format!("rank is negative: {value}")));
    }

    Ok(parsed)
}

fn parse_timestamp(value: &str) -> Result<u64, ParseIssue> {
    let value = value.trim();

    value
        .parse::<u64>()
        .map_err(|_| ParseIssue::error(ParseCode::InvalidTimestamp, format!("invalid timestamp: {value}")))
}

fn sigmoid(value: f64) -> f64 {
    if value <= -700.0 {
        0.0
    } else if value >= 700.0 {
        1.0
    } else {
        1.0 / (1.0 + (-value).exp())
    }
}

fn extract_json_string_value(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let start = line.find(&needle)?;
    let after_key = &line[start + needle.len()..];
    let colon = after_key.find(':')?;
    let after_colon = after_key[colon + 1..].trim_start();

    if !after_colon.starts_with('"') {
        return None;
    }

    let mut out = String::new();
    let mut escaped = false;

    for c in after_colon[1..].chars() {
        if escaped {
            match c {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            }
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            return Some(out);
        } else {
            out.push(c);
        }
    }

    None
}

fn extract_json_number_value(line: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let start = line.find(&needle)?;
    let after_key = &line[start + needle.len()..];
    let colon = after_key.find(':')?;
    let after_colon = after_key[colon + 1..].trim_start();

    let digits: String = after_colon.chars().take_while(|c| c.is_ascii_digit()).collect();

    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_z_line() {
        let parsed = parse_z_line("/tmp/work|10.5|1710000000", 1, 0);
        assert!(parsed.is_ok());
        assert_eq!(parsed.record.unwrap().path, "/tmp/work");
    }

    #[test]
    fn parses_autojump_line() {
        let parsed = parse_autojump_line("25.0\t/tmp/work", 1, 0);
        assert!(parsed.is_ok());
    }

    #[test]
    fn rejects_bad_rank() {
        let parsed = parse_z_line("/tmp/work|nan|1710000000", 1, 0);
        assert!(!parsed.is_ok());
    }

    #[test]
    fn parses_document() {
        let parser = HistoryParser::permissive();
        let (batch, report) = parser.parse_document("/tmp/a|1|2\n3\t/tmp/b\n");
        assert_eq!(batch.len(), 2);
        assert_eq!(report.parsed, 2);
    }
}


