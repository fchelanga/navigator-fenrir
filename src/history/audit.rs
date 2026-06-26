use std::collections::{HashMap, HashSet};

use crate::history::record::{
    HistoryRecord,
    RecordOrigin,
    TimestampValue,
    classify_path_risk,
    normalize_key,
    path_depth,
};
use crate::history::stats::HistoryStats;
use crate::history::validator::RecordValidator;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditSeverity {
    Info,
    Low,
    Medium,
    High,
}

impl AuditSeverity {
    pub fn score_penalty(self) -> f64 {
        match self {
            AuditSeverity::Info => 0.01,
            AuditSeverity::Low => 0.05,
            AuditSeverity::Medium => 0.15,
            AuditSeverity::High => 0.35,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AuditSeverity::Info => "info",
            AuditSeverity::Low => "low",
            AuditSeverity::Medium => "medium",
            AuditSeverity::High => "high",
        }
    }
}

#[derive(Clone, Debug)]
pub enum AuditRule {
    DuplicatePath,
    SuspiciousPath,
    MissingTimestamp,
    ExtremeRank,
    UnknownOrigin,
    TooDeep,
    TooShallow,
    LowValidationScore,
    DominantOriginTooHigh,
    TimestampCoverageTooLow,
}

impl AuditRule {
    pub fn name(&self) -> &'static str {
        match self {
            AuditRule::DuplicatePath => "duplicate_path",
            AuditRule::SuspiciousPath => "suspicious_path",
            AuditRule::MissingTimestamp => "missing_timestamp",
            AuditRule::ExtremeRank => "extreme_rank",
            AuditRule::UnknownOrigin => "unknown_origin",
            AuditRule::TooDeep => "too_deep",
            AuditRule::TooShallow => "too_shallow",
            AuditRule::LowValidationScore => "low_validation_score",
            AuditRule::DominantOriginTooHigh => "dominant_origin_too_high",
            AuditRule::TimestampCoverageTooLow => "timestamp_coverage_too_low",
        }
    }
}

#[derive(Clone, Debug)]
pub struct AuditFinding {
    pub rule: AuditRule,
    pub severity: AuditSeverity,
    pub message: String,
    pub path: Option<String>,
}

impl AuditFinding {
    pub fn new(rule: AuditRule, severity: AuditSeverity, message: impl Into<String>) -> Self {
        Self {
            rule,
            severity,
            message: message.into(),
            path: None,
        }
    }

    pub fn for_path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    pub fn line(&self) -> String {
        match &self.path {
            Some(path) => format!("{} [{}] {}: {}", self.severity.as_str(), self.rule.name(), path, self.message),
            None => format!("{} [{}]: {}", self.severity.as_str(), self.rule.name(), self.message),
        }
    }
}

#[derive(Clone, Debug)]
pub struct AuditOptions {
    pub now: TimestampValue,
    pub max_rank: f64,
    pub max_depth: usize,
    pub min_depth: usize,
    pub max_origin_share: f64,
    pub min_timestamp_coverage: f64,
    pub max_findings: usize,
}

impl AuditOptions {
    pub fn standard(now: TimestampValue) -> Self {
        Self {
            now,
            max_rank: 1_000_000.0,
            max_depth: 128,
            min_depth: 1,
            max_origin_share: 0.95,
            min_timestamp_coverage: 0.20,
            max_findings: 500,
        }
    }

    pub fn strict(now: TimestampValue) -> Self {
        Self {
            now,
            max_rank: 100_000.0,
            max_depth: 64,
            min_depth: 1,
            max_origin_share: 0.90,
            min_timestamp_coverage: 0.50,
            max_findings: 1000,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct AuditReport {
    pub findings: Vec<AuditFinding>,
    pub record_count: usize,
    pub quality_score: f64,
}

impl AuditReport {
    pub fn push(&mut self, finding: AuditFinding) {
        self.quality_score -= finding.severity.score_penalty();

        if self.quality_score < 0.0 {
            self.quality_score = 0.0;
        }

        self.findings.push(finding);
    }

    pub fn finding_count(&self) -> usize {
        self.findings.len()
    }

    pub fn high_count(&self) -> usize {
        self.findings.iter().filter(|finding| finding.severity == AuditSeverity::High).count()
    }

    pub fn medium_count(&self) -> usize {
        self.findings.iter().filter(|finding| finding.severity == AuditSeverity::Medium).count()
    }

    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();

        lines.push(format!("records={}", self.record_count));
        lines.push(format!("quality_score={:.3}", self.quality_score));
        lines.push(format!("findings={}", self.finding_count()));
        lines.push(format!("high={}", self.high_count()));
        lines.push(format!("medium={}", self.medium_count()));

        for finding in &self.findings {
            lines.push(finding.line());
        }

        lines
    }
}

pub struct HistoryAuditor {
    options: AuditOptions,
}

impl HistoryAuditor {
    pub fn new(options: AuditOptions) -> Self {
        Self { options }
    }

    pub fn standard(now: TimestampValue) -> Self {
        Self::new(AuditOptions::standard(now))
    }

    pub fn audit(&self, records: &[HistoryRecord<'static>]) -> AuditReport {
        let mut report = AuditReport {
            findings: Vec::new(),
            record_count: records.len(),
            quality_score: 1.0,
        };

        self.audit_records(records, &mut report);
        self.audit_dataset(records, &mut report);

        if report.findings.len() > self.options.max_findings {
            report.findings.truncate(self.options.max_findings);
        }

        report
    }

    fn audit_records(&self, records: &[HistoryRecord<'static>], report: &mut AuditReport) {
        let validator = RecordValidator::permissive(self.options.now);
        let mut seen_paths = HashSet::new();

        for record in records {
            let key = normalize_key(record.path.as_ref());

            if !seen_paths.insert(key) {
                report.push(
                    AuditFinding::new(
                        AuditRule::DuplicatePath,
                        AuditSeverity::Medium,
                        "normalized path appears more than once",
                    )
                    .for_path(record.path.to_string()),
                );
            }

            let risk = classify_path_risk(record.path.as_ref());
            if risk.is_error() {
                report.push(
                    AuditFinding::new(
                        AuditRule::SuspiciousPath,
                        AuditSeverity::High,
                        format!("path risk is {risk:?}"),
                    )
                    .for_path(record.path.to_string()),
                );
            }

            if record.last_accessed == 0 {
                report.push(
                    AuditFinding::new(
                        AuditRule::MissingTimestamp,
                        AuditSeverity::Low,
                        "record has no access timestamp",
                    )
                    .for_path(record.path.to_string()),
                );
            }

            if !record.rank.is_finite() || record.rank > self.options.max_rank {
                report.push(
                    AuditFinding::new(
                        AuditRule::ExtremeRank,
                        AuditSeverity::Medium,
                        format!("rank is outside expected bounds: {}", record.rank),
                    )
                    .for_path(record.path.to_string()),
                );
            }

            if record.origin == RecordOrigin::Unknown {
                report.push(
                    AuditFinding::new(
                        AuditRule::UnknownOrigin,
                        AuditSeverity::Low,
                        "origin is unknown",
                    )
                    .for_path(record.path.to_string()),
                );
            }

            let depth = path_depth(record.path.as_ref());

            if depth > self.options.max_depth {
                report.push(
                    AuditFinding::new(
                        AuditRule::TooDeep,
                        AuditSeverity::Low,
                        format!("path depth {depth} exceeds {}", self.options.max_depth),
                    )
                    .for_path(record.path.to_string()),
                );
            }

            if depth < self.options.min_depth {
                report.push(
                    AuditFinding::new(
                        AuditRule::TooShallow,
                        AuditSeverity::Info,
                        format!("path depth {depth} is below {}", self.options.min_depth),
                    )
                    .for_path(record.path.to_string()),
                );
            }

            let validation = validator.validate(record);
            if validation.score < 0.25 {
                report.push(
                    AuditFinding::new(
                        AuditRule::LowValidationScore,
                        AuditSeverity::Medium,
                        format!("validation score is {:.3}", validation.score),
                    )
                    .for_path(record.path.to_string()),
                );
            }
        }
    }

    fn audit_dataset(&self, records: &[HistoryRecord<'static>], report: &mut AuditReport) {
        let stats = HistoryStats::from_records(records);

        if let Some((origin, count)) = stats.origins.dominant_origin() {
            let share = if stats.total_records == 0 {
                0.0
            } else {
                count as f64 / stats.total_records as f64
            };

            if share > self.options.max_origin_share {
                report.push(AuditFinding::new(
                    AuditRule::DominantOriginTooHigh,
                    AuditSeverity::Info,
                    format!("origin {origin} accounts for {:.1}% of records", share * 100.0),
                ));
            }
        }

        let timestamp_coverage = 1.0 - stats.time.missing_ratio(stats.total_records);

        if timestamp_coverage < self.options.min_timestamp_coverage {
            report.push(AuditFinding::new(
                AuditRule::TimestampCoverageTooLow,
                AuditSeverity::Low,
                format!("timestamp coverage is {:.1}%", timestamp_coverage * 100.0),
            ));
        }
    }
}

pub fn audit_records(records: &[HistoryRecord<'static>], now: TimestampValue) -> AuditReport {
    HistoryAuditor::standard(now).audit(records)
}

pub fn findings_by_rule(findings: &[AuditFinding]) -> HashMap<String, usize> {
    let mut map = HashMap::new();

    for finding in findings {
        *map.entry(finding.rule.name().to_string()).or_insert(0) += 1;
    }

    map
}

pub fn findings_by_severity(findings: &[AuditFinding]) -> HashMap<String, usize> {
    let mut map = HashMap::new();

    for finding in findings {
        *map.entry(finding.severity.as_str().to_string()).or_insert(0) += 1;
    }

    map
}

pub fn summarize_audit(records: &[HistoryRecord<'static>], now: TimestampValue) -> Vec<String> {
    let report = audit_records(records, now);
    let mut lines = report.lines();

    for (rule, count) in findings_by_rule(&report.findings) {
        lines.push(format!("rule_summary {rule}={count}"));
    }

    for (severity, count) in findings_by_severity(&report.findings) {
        lines.push(format!("severity_summary {severity}={count}"));
    }

    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audits_duplicates() {
        let records = vec![
            HistoryRecord::new("/tmp/a", 1.0, 1, RecordOrigin::Manual).into_owned(),
            HistoryRecord::new("/tmp/a", 2.0, 2, RecordOrigin::Manual).into_owned(),
        ];

        let report = audit_records(&records, 10);
        assert!(report.finding_count() > 0);
    }

    #[test]
    fn summarizes_findings() {
        let finding = AuditFinding::new(AuditRule::MissingTimestamp, AuditSeverity::Low, "missing");
        let map = findings_by_rule(&[finding]);
        assert_eq!(map.get("missing_timestamp"), Some(&1));
    }
}


