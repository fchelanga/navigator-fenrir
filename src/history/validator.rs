use std::fmt;

use crate::history::record::{
    HistoryRecord,
    PathKind,
    PathRisk,
    RecordOrigin,
    classify_path,
    classify_path_risk,
    path_depth,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValidationLevel {
    Info,
    Warning,
    Error,
}

impl ValidationLevel {
    pub fn is_error(self) -> bool {
        matches!(self, ValidationLevel::Error)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ValidationLevel::Info => "info",
            ValidationLevel::Warning => "warning",
            ValidationLevel::Error => "error",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ValidationCode {
    EmptyPath,
    UnknownPathKind,
    RelativePath,
    SuspiciousPath,
    InvalidRank,
    RankTooLarge,
    MissingTimestamp,
    FutureTimestamp,
    AncientTimestamp,
    UnsupportedOrigin,
    TooShallow,
    TooDeep,
    HiddenSystemPath,
    DuplicateSeparator,
    ContainsShellMeta,
    ContainsWhitespaceEdge,
}

impl ValidationCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ValidationCode::EmptyPath => "empty_path",
            ValidationCode::UnknownPathKind => "unknown_path_kind",
            ValidationCode::RelativePath => "relative_path",
            ValidationCode::SuspiciousPath => "suspicious_path",
            ValidationCode::InvalidRank => "invalid_rank",
            ValidationCode::RankTooLarge => "rank_too_large",
            ValidationCode::MissingTimestamp => "missing_timestamp",
            ValidationCode::FutureTimestamp => "future_timestamp",
            ValidationCode::AncientTimestamp => "ancient_timestamp",
            ValidationCode::UnsupportedOrigin => "unsupported_origin",
            ValidationCode::TooShallow => "too_shallow",
            ValidationCode::TooDeep => "too_deep",
            ValidationCode::HiddenSystemPath => "hidden_system_path",
            ValidationCode::DuplicateSeparator => "duplicate_separator",
            ValidationCode::ContainsShellMeta => "contains_shell_meta",
            ValidationCode::ContainsWhitespaceEdge => "contains_whitespace_edge",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidationIssue {
    pub code: ValidationCode,
    pub level: ValidationLevel,
    pub message: String,
}

impl ValidationIssue {
    pub fn new(code: ValidationCode, level: ValidationLevel, message: impl Into<String>) -> Self {
        Self {
            code,
            level,
            message: message.into(),
        }
    }

    pub fn error(code: ValidationCode, message: impl Into<String>) -> Self {
        Self::new(code, ValidationLevel::Error, message)
    }

    pub fn warning(code: ValidationCode, message: impl Into<String>) -> Self {
        Self::new(code, ValidationLevel::Warning, message)
    }

    pub fn info(code: ValidationCode, message: impl Into<String>) -> Self {
        Self::new(code, ValidationLevel::Info, message)
    }

    pub fn is_error(&self) -> bool {
        self.level.is_error()
    }
}

impl fmt::Display for ValidationIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} [{}]: {}", self.level.as_str(), self.code.as_str(), self.message)
    }
}

#[derive(Clone, Debug)]
pub struct ValidationOptions {
    pub require_absolute_paths: bool,
    pub allow_home_relative: bool,
    pub allow_missing_timestamp: bool,
    pub max_rank: f64,
    pub max_path_depth: usize,
    pub min_path_depth: usize,
    pub now: u64,
    pub future_slack_seconds: u64,
}

impl ValidationOptions {
    pub fn strict(now: u64) -> Self {
        Self {
            require_absolute_paths: true,
            allow_home_relative: true,
            allow_missing_timestamp: false,
            max_rank: 1_000_000.0,
            max_path_depth: 128,
            min_path_depth: 1,
            now,
            future_slack_seconds: 300,
        }
    }

    pub fn permissive(now: u64) -> Self {
        Self {
            require_absolute_paths: false,
            allow_home_relative: true,
            allow_missing_timestamp: true,
            max_rank: 1_000_000_000.0,
            max_path_depth: 256,
            min_path_depth: 0,
            now,
            future_slack_seconds: 86_400,
        }
    }
}

impl Default for ValidationOptions {
    fn default() -> Self {
        Self::permissive(0)
    }
}

#[derive(Clone, Debug)]
pub struct ValidationResult {
    pub accepted: bool,
    pub score: f64,
    pub issues: Vec<ValidationIssue>,
}

impl ValidationResult {
    pub fn new() -> Self {
        Self {
            accepted: true,
            score: 1.0,
            issues: Vec::new(),
        }
    }

    pub fn push(&mut self, issue: ValidationIssue) {
        if issue.is_error() {
            self.accepted = false;
        }

        self.score -= match issue.level {
            ValidationLevel::Info => 0.02,
            ValidationLevel::Warning => 0.10,
            ValidationLevel::Error => 0.35,
        };

        if self.score < 0.0 {
            self.score = 0.0;
        }

        self.issues.push(issue);
    }

    pub fn error_count(&self) -> usize {
        self.issues.iter().filter(|issue| issue.is_error()).count()
    }

    pub fn warning_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|issue| issue.level == ValidationLevel::Warning)
            .count()
    }

    pub fn is_clean(&self) -> bool {
        self.accepted && self.issues.is_empty()
    }
}

impl Default for ValidationResult {
    fn default() -> Self {
        Self::new()
    }
}

pub struct RecordValidator {
    options: ValidationOptions,
}

impl RecordValidator {
    pub fn new(options: ValidationOptions) -> Self {
        Self { options }
    }

    pub fn permissive(now: u64) -> Self {
        Self::new(ValidationOptions::permissive(now))
    }

    pub fn strict(now: u64) -> Self {
        Self::new(ValidationOptions::strict(now))
    }

    pub fn validate(&self, record: &HistoryRecord<'_>) -> ValidationResult {
        let mut result = ValidationResult::new();

        self.validate_path(record, &mut result);
        self.validate_rank(record, &mut result);
        self.validate_timestamp(record, &mut result);
        self.validate_origin(record, &mut result);
        self.validate_path_shape(record, &mut result);

        result
    }

    pub fn validate_all<'a>(&self, records: impl IntoIterator<Item = &'a HistoryRecord<'a>>) -> Vec<ValidationResult> {
        records.into_iter().map(|record| self.validate(record)).collect()
    }

    fn validate_path(&self, record: &HistoryRecord<'_>, result: &mut ValidationResult) {
        let path = record.path.as_ref();

        if path.is_empty() {
            result.push(ValidationIssue::error(
                ValidationCode::EmptyPath,
                "record path is empty",
            ));
            return;
        }

        match classify_path(path) {
            PathKind::Empty => result.push(ValidationIssue::error(
                ValidationCode::EmptyPath,
                "record path is empty",
            )),
            PathKind::Unknown => result.push(ValidationIssue::warning(
                ValidationCode::UnknownPathKind,
                format!("path kind could not be determined: {path}"),
            )),
            PathKind::Relative if self.options.require_absolute_paths => {
                result.push(ValidationIssue::warning(
                    ValidationCode::RelativePath,
                    format!("relative path accepted with reduced confidence: {path}"),
                ));
            }
            PathKind::HomeRelative if !self.options.allow_home_relative => {
                result.push(ValidationIssue::warning(
                    ValidationCode::RelativePath,
                    format!("home-relative path is disabled: {path}"),
                ));
            }
            _ => {}
        }

        match classify_path_risk(path) {
            PathRisk::Clean => {}
            PathRisk::Empty => result.push(ValidationIssue::error(
                ValidationCode::EmptyPath,
                "path is empty",
            )),
            PathRisk::ContainsParentTraversal => result.push(ValidationIssue::warning(
                ValidationCode::SuspiciousPath,
                format!("path contains parent traversal: {path}"),
            )),
            PathRisk::ContainsControlCharacters => result.push(ValidationIssue::error(
                ValidationCode::SuspiciousPath,
                "path contains control characters",
            )),
            PathRisk::ContainsNul => result.push(ValidationIssue::error(
                ValidationCode::SuspiciousPath,
                "path contains NUL byte",
            )),
            PathRisk::SuspiciouslyLong => result.push(ValidationIssue::error(
                ValidationCode::SuspiciousPath,
                format!("path is too long: {} bytes", path.len()),
            )),
        }
    }

    fn validate_rank(&self, record: &HistoryRecord<'_>, result: &mut ValidationResult) {
        if !record.rank.is_finite() {
            result.push(ValidationIssue::error(
                ValidationCode::InvalidRank,
                "rank is not finite",
            ));
            return;
        }

        if record.rank < 0.0 {
            result.push(ValidationIssue::error(
                ValidationCode::InvalidRank,
                format!("rank is negative: {}", record.rank),
            ));
        }

        if record.rank > self.options.max_rank {
            result.push(ValidationIssue::warning(
                ValidationCode::RankTooLarge,
                format!("rank is unusually large: {}", record.rank),
            ));
        }
    }

    fn validate_timestamp(&self, record: &HistoryRecord<'_>, result: &mut ValidationResult) {
        if record.last_accessed == 0 {
            if !self.options.allow_missing_timestamp && record.origin.supports_timestamp() {
                result.push(ValidationIssue::warning(
                    ValidationCode::MissingTimestamp,
                    "timestamp is missing for a timestamp-capable source",
                ));
            }
            return;
        }

        if self.options.now > 0 && record.last_accessed > self.options.now + self.options.future_slack_seconds {
            result.push(ValidationIssue::warning(
                ValidationCode::FutureTimestamp,
                format!("timestamp appears to be in the future: {}", record.last_accessed),
            ));
        }

        if record.last_accessed < 946_684_800 {
            result.push(ValidationIssue::info(
                ValidationCode::AncientTimestamp,
                format!("timestamp predates year 2000: {}", record.last_accessed),
            ));
        }
    }

    fn validate_origin(&self, record: &HistoryRecord<'_>, result: &mut ValidationResult) {
        if record.origin == RecordOrigin::Unknown {
            result.push(ValidationIssue::warning(
                ValidationCode::UnsupportedOrigin,
                "record has unknown origin",
            ));
        }
    }

    fn validate_path_shape(&self, record: &HistoryRecord<'_>, result: &mut ValidationResult) {
        let path = record.path.as_ref();
        let depth = path_depth(path);

        if depth < self.options.min_path_depth {
            result.push(ValidationIssue::warning(
                ValidationCode::TooShallow,
                format!("path depth {depth} is below configured minimum"),
            ));
        }

        if depth > self.options.max_path_depth {
            result.push(ValidationIssue::warning(
                ValidationCode::TooDeep,
                format!("path depth {depth} exceeds configured maximum"),
            ));
        }

        if has_duplicate_separators(path) {
            result.push(ValidationIssue::info(
                ValidationCode::DuplicateSeparator,
                "path contains duplicate separators",
            ));
        }

        if has_shell_metacharacters(path) {
            result.push(ValidationIssue::warning(
                ValidationCode::ContainsShellMeta,
                "path contains shell metacharacters",
            ));
        }

        if path != path.trim() {
            result.push(ValidationIssue::warning(
                ValidationCode::ContainsWhitespaceEdge,
                "path has leading or trailing whitespace",
            ));
        }

        if is_hidden_system_path(path) {
            result.push(ValidationIssue::info(
                ValidationCode::HiddenSystemPath,
                "path appears to point into a hidden/system directory",
            ));
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ValidationSummary {
    pub total: usize,
    pub accepted: usize,
    pub rejected: usize,
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
}

impl ValidationSummary {
    pub fn observe(&mut self, result: &ValidationResult) {
        self.total += 1;

        if result.accepted {
            self.accepted += 1;
        } else {
            self.rejected += 1;
        }

        for issue in &result.issues {
            match issue.level {
                ValidationLevel::Info => self.infos += 1,
                ValidationLevel::Warning => self.warnings += 1,
                ValidationLevel::Error => self.errors += 1,
            }
        }
    }

    pub fn from_results<'a>(results: impl IntoIterator<Item = &'a ValidationResult>) -> Self {
        let mut summary = Self::default();

        for result in results {
            summary.observe(result);
        }

        summary
    }

    pub fn acceptance_rate(&self) -> f64 {
        if self.total == 0 {
            1.0
        } else {
            self.accepted as f64 / self.total as f64
        }
    }
}

pub fn has_duplicate_separators(path: &str) -> bool {
    path.contains("//") || path.contains("\\\\")
}

pub fn has_shell_metacharacters(path: &str) -> bool {
    path.chars().any(|c| matches!(c, ';' | '&' | '|' | '`' | '$' | '<' | '>' | '"' | '\''))
}

pub fn is_hidden_system_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();

    lower.contains("/.git")
        || lower.contains("\\.git")
        || lower.contains("/node_modules")
        || lower.contains("\\node_modules")
        || lower.contains("/target/debug")
        || lower.contains("\\target\\debug")
        || lower.contains("/target/release")
        || lower.contains("\\target\\release")
        || lower.contains("/.cache")
        || lower.contains("\\.cache")
}

pub fn validation_score_for_record(record: &HistoryRecord<'_>, now: u64) -> f64 {
    let validator = RecordValidator::permissive(now);
    validator.validate(record).score
}

pub fn should_import_record(record: &HistoryRecord<'_>, now: u64) -> bool {
    let validator = RecordValidator::permissive(now);
    let result = validator.validate(record);

    result.accepted && result.score >= 0.25
}

pub fn explain_validation(record: &HistoryRecord<'_>, now: u64) -> Vec<String> {
    let validator = RecordValidator::permissive(now);
    let result = validator.validate(record);

    if result.issues.is_empty() {
        return vec!["record accepted without validation issues".to_string()];
    }

    result.issues.into_iter().map(|issue| issue.to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::record::{HistoryRecord, RecordOrigin};

    #[test]
    fn accepts_basic_record() {
        let record = HistoryRecord::new("/tmp/work", 10.0, 1_710_000_000, RecordOrigin::Z);
        let validator = RecordValidator::permissive(1_720_000_000);
        let result = validator.validate(&record);
        assert!(result.accepted);
    }

    #[test]
    fn rejects_empty_path() {
        let record = HistoryRecord::new("", 10.0, 1, RecordOrigin::Z);
        let validator = RecordValidator::strict(1_720_000_000);
        let result = validator.validate(&record);
        assert!(!result.accepted);
    }

    #[test]
    fn detects_shell_meta() {
        assert!(has_shell_metacharacters("/tmp/a;b"));
        assert!(!has_shell_metacharacters("/tmp/abc"));
    }

    #[test]
    fn summarizes_results() {
        let record = HistoryRecord::new("/tmp/work", 10.0, 1, RecordOrigin::Z);
        let validator = RecordValidator::permissive(2);
        let result = validator.validate(&record);
        let summary = ValidationSummary::from_results([&result]);
        assert_eq!(summary.total, 1);
    }
}


