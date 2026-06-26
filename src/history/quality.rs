use std::collections::{BTreeMap, HashMap};

use crate::history::audit::{AuditReport, AuditSeverity, audit_records};
use crate::history::dedup::{collect_duplicate_keys, estimate_duplicate_pressure};
use crate::history::record::{
    HistoryRecord,
    RecordOrigin,
    TimestampValue,
    classify_path,
    classify_path_risk,
    normalize_key,
    path_depth,
};
use crate::history::stats::HistoryStats;
use crate::history::validator::RecordValidator;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QualityBand {
    Excellent,
    Good,
    Usable,
    Risky,
    Poor,
}

impl QualityBand {
    pub fn from_score(score: f64) -> Self {
        if score >= 0.90 {
            QualityBand::Excellent
        } else if score >= 0.75 {
            QualityBand::Good
        } else if score >= 0.55 {
            QualityBand::Usable
        } else if score >= 0.35 {
            QualityBand::Risky
        } else {
            QualityBand::Poor
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            QualityBand::Excellent => "excellent",
            QualityBand::Good => "good",
            QualityBand::Usable => "usable",
            QualityBand::Risky => "risky",
            QualityBand::Poor => "poor",
        }
    }

    pub fn should_block_import(self) -> bool {
        matches!(self, QualityBand::Risky | QualityBand::Poor)
    }
}

#[derive(Clone, Debug)]
pub struct QualitySignal {
    pub name: String,
    pub score: f64,
    pub weight: f64,
    pub detail: String,
}

impl QualitySignal {
    pub fn new(name: impl Into<String>, score: f64, weight: f64, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            score: score.clamp(0.0, 1.0),
            weight: weight.max(0.0),
            detail: detail.into(),
        }
    }

    pub fn weighted(&self) -> f64 {
        self.score * self.weight
    }

    pub fn line(&self) -> String {
        format!(
            "{} score={:.3} weight={:.3} {}",
            self.name,
            self.score,
            self.weight,
            self.detail
        )
    }
}

#[derive(Clone, Debug)]
pub struct QualityPolicy {
    pub now: TimestampValue,
    pub min_score: f64,
    pub max_duplicate_pressure: f64,
    pub min_timestamp_coverage: f64,
    pub min_absolute_path_ratio: f64,
    pub max_high_audit_findings: usize,
    pub max_unknown_origin_ratio: f64,
}

impl QualityPolicy {
    pub fn standard(now: TimestampValue) -> Self {
        Self {
            now,
            min_score: 0.55,
            max_duplicate_pressure: 0.25,
            min_timestamp_coverage: 0.30,
            min_absolute_path_ratio: 0.40,
            max_high_audit_findings: 0,
            max_unknown_origin_ratio: 0.20,
        }
    }

    pub fn strict(now: TimestampValue) -> Self {
        Self {
            now,
            min_score: 0.75,
            max_duplicate_pressure: 0.10,
            min_timestamp_coverage: 0.60,
            min_absolute_path_ratio: 0.70,
            max_high_audit_findings: 0,
            max_unknown_origin_ratio: 0.05,
        }
    }
}

#[derive(Clone, Debug)]
pub struct QualityDecision {
    pub accepted: bool,
    pub band: QualityBand,
    pub score: f64,
    pub reasons: Vec<String>,
}

impl QualityDecision {
    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();

        lines.push(format!("accepted={}", self.accepted));
        lines.push(format!("band={}", self.band.as_str()));
        lines.push(format!("score={:.3}", self.score));

        for reason in &self.reasons {
            lines.push(format!("reason: {reason}"));
        }

        lines
    }
}

#[derive(Clone, Debug)]
pub struct QualityProfile {
    pub record_count: usize,
    pub score: f64,
    pub band: QualityBand,
    pub signals: Vec<QualitySignal>,
    pub audit: AuditReport,
    pub duplicate_keys: Vec<String>,
    pub origin_counts: BTreeMap<String, usize>,
    pub risk_counts: BTreeMap<String, usize>,
}

impl QualityProfile {
    pub fn decision(&self, policy: &QualityPolicy) -> QualityDecision {
        let mut accepted = self.score >= policy.min_score && !self.band.should_block_import();
        let mut reasons = Vec::new();

        let duplicate_pressure = if self.record_count == 0 {
            0.0
        } else {
            self.duplicate_keys.len() as f64 / self.record_count as f64
        };

        if duplicate_pressure > policy.max_duplicate_pressure {
            accepted = false;
            reasons.push(format!(
                "duplicate pressure {:.1}% exceeds {:.1}%",
                duplicate_pressure * 100.0,
                policy.max_duplicate_pressure * 100.0
            ));
        }

        if self.audit.high_count() > policy.max_high_audit_findings {
            accepted = false;
            reasons.push(format!(
                "high audit findings {} exceed {}",
                self.audit.high_count(),
                policy.max_high_audit_findings
            ));
        }

        let unknown = self.origin_counts.get("unknown").copied().unwrap_or(0);
        let unknown_ratio = if self.record_count == 0 {
            0.0
        } else {
            unknown as f64 / self.record_count as f64
        };

        if unknown_ratio > policy.max_unknown_origin_ratio {
            accepted = false;
            reasons.push(format!(
                "unknown-origin ratio {:.1}% exceeds {:.1}%",
                unknown_ratio * 100.0,
                policy.max_unknown_origin_ratio * 100.0
            ));
        }

        if self.score < policy.min_score {
            reasons.push(format!(
                "quality score {:.3} is below minimum {:.3}",
                self.score,
                policy.min_score
            ));
        }

        if reasons.is_empty() {
            reasons.push("dataset satisfies quality policy".to_string());
        }

        QualityDecision {
            accepted,
            band: self.band,
            score: self.score,
            reasons,
        }
    }

    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();

        lines.push(format!("records={}", self.record_count));
        lines.push(format!("score={:.3}", self.score));
        lines.push(format!("band={}", self.band.as_str()));
        lines.push(format!("duplicates={}", self.duplicate_keys.len()));
        lines.push(format!("audit_findings={}", self.audit.finding_count()));

        for signal in &self.signals {
            lines.push(signal.line());
        }

        for (origin, count) in &self.origin_counts {
            lines.push(format!("origin {origin}={count}"));
        }

        for (risk, count) in &self.risk_counts {
            lines.push(format!("risk {risk}={count}"));
        }

        lines
    }
}

pub struct QualityInspector {
    policy: QualityPolicy,
}

impl QualityInspector {
    pub fn new(policy: QualityPolicy) -> Self {
        Self { policy }
    }

    pub fn standard(now: TimestampValue) -> Self {
        Self::new(QualityPolicy::standard(now))
    }

    pub fn inspect(&self, records: &[HistoryRecord<'static>]) -> QualityProfile {
        let stats = HistoryStats::from_records(records);
        let audit = audit_records(records, self.policy.now);
        let duplicate_keys = collect_duplicate_keys(records);
        let duplicate_pressure = estimate_duplicate_pressure(records);
        let timestamp_coverage = 1.0 - stats.time.missing_ratio(stats.total_records);
        let absolute_ratio = stats.path.absolute_ratio();
        let validation_score = average_validation_score(records, self.policy.now);
        let rank_score = rank_completeness_score(records);
        let origin_score = origin_diversity_score(records);
        let risk_score = path_risk_score(records);

        let signals = vec![
            QualitySignal::new(
                "validation",
                validation_score,
                0.25,
                "mean record validation score",
            ),
            QualitySignal::new(
                "timestamps",
                timestamp_coverage,
                0.20,
                "share of records with timestamps",
            ),
            QualitySignal::new(
                "absolute_paths",
                absolute_ratio,
                0.15,
                "share of absolute paths",
            ),
            QualitySignal::new(
                "duplicates",
                1.0 - duplicate_pressure,
                0.15,
                "inverse duplicate pressure",
            ),
            QualitySignal::new(
                "origins",
                origin_score,
                0.10,
                "source-origin diversity",
            ),
            QualitySignal::new(
                "ranks",
                rank_score,
                0.10,
                "rank completeness and validity",
            ),
            QualitySignal::new(
                "path_risk",
                risk_score,
                0.05,
                "path safety risk score",
            ),
        ];

        let total_weight: f64 = signals.iter().map(|signal| signal.weight).sum();
        let score = if total_weight == 0.0 {
            0.0
        } else {
            signals.iter().map(QualitySignal::weighted).sum::<f64>() / total_weight
        };

        QualityProfile {
            record_count: records.len(),
            score,
            band: QualityBand::from_score(score),
            signals,
            audit,
            duplicate_keys,
            origin_counts: origin_counts(records),
            risk_counts: risk_counts(records),
        }
    }

    pub fn inspect_and_decide(&self, records: &[HistoryRecord<'static>]) -> (QualityProfile, QualityDecision) {
        let profile = self.inspect(records);
        let decision = profile.decision(&self.policy);
        (profile, decision)
    }
}

pub fn average_validation_score(records: &[HistoryRecord<'static>], now: TimestampValue) -> f64 {
    if records.is_empty() {
        return 0.0;
    }

    let validator = RecordValidator::permissive(now);
    let total: f64 = records.iter().map(|record| validator.validate(record).score).sum();

    total / records.len() as f64
}

pub fn rank_completeness_score(records: &[HistoryRecord<'static>]) -> f64 {
    if records.is_empty() {
        return 0.0;
    }

    let valid = records
        .iter()
        .filter(|record| record.rank.is_finite() && record.rank >= 0.0)
        .count();

    valid as f64 / records.len() as f64
}

pub fn origin_diversity_score(records: &[HistoryRecord<'static>]) -> f64 {
    if records.is_empty() {
        return 0.0;
    }

    let origins = records
        .iter()
        .map(|record| record.origin)
        .collect::<std::collections::HashSet<RecordOrigin>>()
        .len();

    (origins as f64 / 4.0).min(1.0)
}

pub fn path_risk_score(records: &[HistoryRecord<'static>]) -> f64 {
    if records.is_empty() {
        return 0.0;
    }

    let safe = records
        .iter()
        .filter(|record| !classify_path_risk(record.path.as_ref()).is_error())
        .count();

    safe as f64 / records.len() as f64
}

pub fn origin_counts(records: &[HistoryRecord<'static>]) -> BTreeMap<String, usize> {
    let mut map = BTreeMap::new();

    for record in records {
        *map.entry(record.origin.as_str().to_string()).or_insert(0) += 1;
    }

    map
}

pub fn risk_counts(records: &[HistoryRecord<'static>]) -> BTreeMap<String, usize> {
    let mut map = BTreeMap::new();

    for record in records {
        let risk = format!("{:?}", classify_path_risk(record.path.as_ref()));
        *map.entry(risk).or_insert(0) += 1;
    }

    map
}

pub fn path_kind_counts(records: &[HistoryRecord<'static>]) -> BTreeMap<String, usize> {
    let mut map = BTreeMap::new();

    for record in records {
        let kind = format!("{:?}", classify_path(record.path.as_ref()));
        *map.entry(kind).or_insert(0) += 1;
    }

    map
}

pub fn quality_gate(records: &[HistoryRecord<'static>], now: TimestampValue) -> QualityDecision {
    QualityInspector::standard(now).inspect(records).decision(&QualityPolicy::standard(now))
}

pub fn quality_lines(records: &[HistoryRecord<'static>], now: TimestampValue) -> Vec<String> {
    let inspector = QualityInspector::standard(now);
    let (profile, decision) = inspector.inspect_and_decide(records);
    let mut lines = profile.lines();
    lines.extend(decision.lines());
    lines
}

pub fn group_quality_by_origin(records: &[HistoryRecord<'static>], now: TimestampValue) -> Vec<(String, QualityProfile)> {
    let mut groups: HashMap<String, Vec<HistoryRecord<'static>>> = HashMap::new();

    for record in records {
        groups
            .entry(record.origin.as_str().to_string())
            .or_default()
            .push(record.clone());
    }

    let inspector = QualityInspector::standard(now);
    let mut out: Vec<(String, QualityProfile)> = groups
        .into_iter()
        .map(|(origin, records)| (origin, inspector.inspect(&records)))
        .collect();

    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

pub fn weakest_records(records: &[HistoryRecord<'static>], now: TimestampValue, limit: usize) -> Vec<HistoryRecord<'static>> {
    let validator = RecordValidator::permissive(now);
    let mut scored: Vec<(f64, HistoryRecord<'static>)> = records
        .iter()
        .cloned()
        .map(|record| {
            let score = validator.validate(&record).score;
            (score, record)
        })
        .collect();

    scored.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    scored.truncate(limit);
    scored.into_iter().map(|(_, record)| record).collect()
}

pub fn strongest_records(records: &[HistoryRecord<'static>], now: TimestampValue, limit: usize) -> Vec<HistoryRecord<'static>> {
    let validator = RecordValidator::permissive(now);
    let mut scored: Vec<(f64, HistoryRecord<'static>)> = records
        .iter()
        .cloned()
        .map(|record| {
            let score = validator.validate(&record).score;
            (score, record)
        })
        .collect();

    scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    scored.truncate(limit);
    scored.into_iter().map(|(_, record)| record).collect()
}

pub fn explain_record_quality(record: &HistoryRecord<'static>, now: TimestampValue) -> Vec<String> {
    let validator = RecordValidator::permissive(now);
    let result = validator.validate(record);
    let mut lines = Vec::new();

    lines.push(format!("path={}", record.path));
    lines.push(format!("origin={}", record.origin));
    lines.push(format!("rank={:.3}", record.rank));
    lines.push(format!("timestamp={}", record.last_accessed));
    lines.push(format!("path_kind={:?}", classify_path(record.path.as_ref())));
    lines.push(format!("path_risk={:?}", classify_path_risk(record.path.as_ref())));
    lines.push(format!("depth={}", path_depth(record.path.as_ref())));
    lines.push(format!("normalized_key={}", normalize_key(record.path.as_ref())));
    lines.push(format!("validation_score={:.3}", result.score));
    lines.push(format!("accepted={}", result.accepted));

    for issue in result.issues {
        lines.push(format!("issue={issue}"));
    }

    lines
}

pub fn quality_delta(
    before: &[HistoryRecord<'static>],
    after: &[HistoryRecord<'static>],
    now: TimestampValue,
) -> Vec<String> {
    let inspector = QualityInspector::standard(now);
    let before_profile = inspector.inspect(before);
    let after_profile = inspector.inspect(after);
    let mut lines = Vec::new();

    lines.push(format!("before_score={:.3}", before_profile.score));
    lines.push(format!("after_score={:.3}", after_profile.score));
    lines.push(format!("delta={:.3}", after_profile.score - before_profile.score));
    lines.push(format!("before_band={}", before_profile.band.as_str()));
    lines.push(format!("after_band={}", after_profile.band.as_str()));
    lines.push(format!("before_records={}", before_profile.record_count));
    lines.push(format!("after_records={}", after_profile.record_count));

    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_quality_profile() {
        let records = vec![
            HistoryRecord::new("/tmp/a", 1.0, 10, RecordOrigin::Manual).into_owned(),
            HistoryRecord::new("/tmp/b", 2.0, 20, RecordOrigin::Z).into_owned(),
        ];

        let profile = QualityInspector::standard(30).inspect(&records);
        assert_eq!(profile.record_count, 2);
        assert!(profile.score > 0.0);
    }

    #[test]
    fn creates_quality_decision() {
        let records = vec![HistoryRecord::new("/tmp/a", 1.0, 10, RecordOrigin::Manual).into_owned()];
        let decision = quality_gate(&records, 30);
        assert!(!decision.reasons.is_empty());
    }

    #[test]
    fn explains_record() {
        let record = HistoryRecord::new("/tmp/a", 1.0, 10, RecordOrigin::Manual).into_owned();
        let lines = explain_record_quality(&record, 30);
        assert!(lines.iter().any(|line| line.contains("path=/tmp/a")));
    }
}


