use std::collections::HashMap;

use crate::history::dedup::{DedupOptions, Deduplicator};
use crate::history::normalizer::{NormalizeOptions, PathNormalizer};
use crate::history::parser::{HistoryParser, ParseOptions, ParseReport};
use crate::history::record::{HistoryRecord, RecordOrigin, TimestampValue};
use crate::history::stats::HistoryStats;
use crate::history::validator::{RecordValidator, ValidationOptions, ValidationResult, ValidationSummary};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MigrationStage {
    Parse,
    Normalize,
    Validate,
    Deduplicate,
    Score,
    Report,
}

impl MigrationStage {
    pub fn name(self) -> &'static str {
        match self {
            MigrationStage::Parse => "parse",
            MigrationStage::Normalize => "normalize",
            MigrationStage::Validate => "validate",
            MigrationStage::Deduplicate => "deduplicate",
            MigrationStage::Score => "score",
            MigrationStage::Report => "report",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MigrationMode {
    DryRun,
    Apply,
    AuditOnly,
}

#[derive(Clone, Debug)]
pub struct MigrationOptions {
    pub mode: MigrationMode,
    pub parse: ParseOptions,
    pub normalize: NormalizeOptions,
    pub validation: ValidationOptions,
    pub dedup: DedupOptions,
    pub drop_invalid: bool,
    pub keep_rejected_for_report: bool,
    pub now: TimestampValue,
}

impl MigrationOptions {
    pub fn safe(now: TimestampValue) -> Self {
        Self {
            mode: MigrationMode::DryRun,
            parse: ParseOptions::permissive(),
            normalize: NormalizeOptions::portable(),
            validation: ValidationOptions::permissive(now),
            dedup: DedupOptions::safe(now),
            drop_invalid: true,
            keep_rejected_for_report: true,
            now,
        }
    }

    pub fn strict(now: TimestampValue) -> Self {
        Self {
            mode: MigrationMode::DryRun,
            parse: ParseOptions::strict(),
            normalize: NormalizeOptions::portable(),
            validation: ValidationOptions::strict(now),
            dedup: DedupOptions::safe(now),
            drop_invalid: true,
            keep_rejected_for_report: false,
            now,
        }
    }
}

#[derive(Clone, Debug)]
pub struct StageEvent {
    pub stage: MigrationStage,
    pub message: String,
    pub records_before: usize,
    pub records_after: usize,
}

impl StageEvent {
    pub fn new(
        stage: MigrationStage,
        message: impl Into<String>,
        records_before: usize,
        records_after: usize,
    ) -> Self {
        Self {
            stage,
            message: message.into(),
            records_before,
            records_after,
        }
    }

    pub fn delta(&self) -> isize {
        self.records_after as isize - self.records_before as isize
    }
}

#[derive(Clone, Debug)]
pub struct MigrationResult {
    pub records: Vec<HistoryRecord<'static>>,
    pub rejected: Vec<(HistoryRecord<'static>, ValidationResult)>,
    pub parse_report: ParseReport,
    pub validation_summary: ValidationSummary,
    pub stats_before: HistoryStats,
    pub stats_after: HistoryStats,
    pub events: Vec<StageEvent>,
    pub metadata: HashMap<String, String>,
}

impl MigrationResult {
    pub fn accepted_count(&self) -> usize {
        self.records.len()
    }

    pub fn rejected_count(&self) -> usize {
        self.rejected.len()
    }

    pub fn total_seen(&self) -> usize {
        self.accepted_count() + self.rejected_count()
    }

    pub fn has_rejections(&self) -> bool {
        !self.rejected.is_empty()
    }

    pub fn event_lines(&self) -> Vec<String> {
        self.events
            .iter()
            .map(|event| {
                format!(
                    "{}: {} ({} -> {}, delta {})",
                    event.stage.name(),
                    event.message,
                    event.records_before,
                    event.records_after,
                    event.delta()
                )
            })
            .collect()
    }

    pub fn metadata_line(&self, key: &str) -> Option<String> {
        self.metadata.get(key).map(|value| format!("{key}={value}"))
    }
}

pub struct MigrationEngine {
    options: MigrationOptions,
}

impl MigrationEngine {
    pub fn new(options: MigrationOptions) -> Self {
        Self { options }
    }

    pub fn safe(now: TimestampValue) -> Self {
        Self::new(MigrationOptions::safe(now))
    }

    pub fn strict(now: TimestampValue) -> Self {
        Self::new(MigrationOptions::strict(now))
    }

    pub fn migrate_text(&self, input: &str) -> MigrationResult {
        let parser = HistoryParser::new(self.options.parse.clone());
        let (batch, parse_report) = parser.parse_document(input);
        self.migrate_records(batch.into_vec(), parse_report)
    }

    pub fn migrate_bytes(&self, input: &[u8]) -> MigrationResult {
        let parser = HistoryParser::new(self.options.parse.clone());
        let (batch, parse_report) = parser.parse_bytes_document(input);
        self.migrate_records(batch.into_vec(), parse_report)
    }

    pub fn migrate_records(&self, records: Vec<HistoryRecord<'static>>, parse_report: ParseReport) -> MigrationResult {
        let mut events = Vec::new();
        let mut metadata = HashMap::new();

        metadata.insert("mode".to_string(), format!("{:?}", self.options.mode));
        metadata.insert("now".to_string(), self.options.now.to_string());

        let parsed_count = records.len();
        events.push(StageEvent::new(
            MigrationStage::Parse,
            "parsed source records",
            0,
            parsed_count,
        ));

        let stats_before = HistoryStats::from_records(&records);

        let normalizer = PathNormalizer::new(self.options.normalize.clone());
        let normalized: Vec<HistoryRecord<'static>> = records
            .iter()
            .map(|record| normalizer.normalize_record(record))
            .collect();

        events.push(StageEvent::new(
            MigrationStage::Normalize,
            "normalized record paths",
            parsed_count,
            normalized.len(),
        ));

        let validator = RecordValidator::new(self.options.validation.clone());
        let mut accepted = Vec::new();
        let mut rejected = Vec::new();
        let mut validation_results = Vec::new();

        for record in normalized {
            let result = validator.validate(&record);
            validation_results.push(result.clone());

            if result.accepted || !self.options.drop_invalid {
                accepted.push(record);
            } else if self.options.keep_rejected_for_report {
                rejected.push((record, result));
            }
        }

        let validation_summary = ValidationSummary::from_results(validation_results.iter());

        events.push(StageEvent::new(
            MigrationStage::Validate,
            "validated normalized records",
            parsed_count,
            accepted.len(),
        ));

        let deduplicator = Deduplicator::new(self.options.dedup.clone());
        let dedup_result = deduplicator.dedup(accepted);

        events.push(StageEvent::new(
            MigrationStage::Deduplicate,
            "deduplicated accepted records",
            dedup_result.report.input_records,
            dedup_result.report.output_records,
        ));

        let stats_after = HistoryStats::from_records(&dedup_result.records);

        events.push(StageEvent::new(
            MigrationStage::Report,
            "computed final statistics",
            dedup_result.records.len(),
            dedup_result.records.len(),
        ));

        metadata.insert("dedup_removed".to_string(), dedup_result.report.duplicate_records_removed.to_string());
        metadata.insert("quality_before".to_string(), format!("{:.6}", stats_before.quality_score()));
        metadata.insert("quality_after".to_string(), format!("{:.6}", stats_after.quality_score()));

        MigrationResult {
            records: dedup_result.records,
            rejected,
            parse_report,
            validation_summary,
            stats_before,
            stats_after,
            events,
            metadata,
        }
    }
}

pub fn convert_record_origin(record: &mut HistoryRecord<'static>, origin: RecordOrigin) {
    record.origin = origin;
}

pub fn rewrite_prefix(record: &mut HistoryRecord<'static>, from: &str, to: &str) -> bool {
    if let Some(rest) = record.path.strip_prefix(from) {
        record.path = std::borrow::Cow::Owned(format!("{to}{rest}"));
        true
    } else {
        false
    }
}

pub fn bulk_rewrite_prefix(records: &mut [HistoryRecord<'static>], from: &str, to: &str) -> usize {
    let mut changed = 0;

    for record in records {
        if rewrite_prefix(record, from, to) {
            changed += 1;
        }
    }

    changed
}

pub fn apply_rank_floor(records: &mut [HistoryRecord<'static>], floor: f64) -> usize {
    let mut changed = 0;

    for record in records {
        if record.rank.is_finite() && record.rank < floor {
            record.rank = floor;
            changed += 1;
        }
    }

    changed
}

pub fn apply_timestamp_floor(records: &mut [HistoryRecord<'static>], floor: TimestampValue) -> usize {
    let mut changed = 0;

    for record in records {
        if record.last_accessed > 0 && record.last_accessed < floor {
            record.last_accessed = floor;
            changed += 1;
        }
    }

    changed
}

pub fn drop_records_by_prefix(records: Vec<HistoryRecord<'static>>, prefix: &str) -> Vec<HistoryRecord<'static>> {
    records
        .into_iter()
        .filter(|record| !record.path.starts_with(prefix))
        .collect()
}

pub fn drop_records_by_origin(records: Vec<HistoryRecord<'static>>, origin: RecordOrigin) -> Vec<HistoryRecord<'static>> {
    records
        .into_iter()
        .filter(|record| record.origin != origin)
        .collect()
}

pub fn migration_preview(input: &str, now: TimestampValue) -> Vec<String> {
    let engine = MigrationEngine::safe(now);
    let result = engine.migrate_text(input);

    let mut lines = Vec::new();
    lines.push(format!("accepted: {}", result.accepted_count()));
    lines.push(format!("rejected: {}", result.rejected_count()));
    lines.push(format!("parse success: {:.1}%", result.parse_report.success_rate() * 100.0));
    lines.push(format!("quality before: {:.3}", result.stats_before.quality_score()));
    lines.push(format!("quality after: {:.3}", result.stats_after.quality_score()));

    for event in result.event_lines() {
        lines.push(event);
    }

    lines
}

#[derive(Clone, Debug)]
pub struct MigrationPlan {
    pub steps: Vec<MigrationStage>,
    pub expected_input_records: usize,
    pub expected_output_records: Option<usize>,
    pub warnings: Vec<String>,
}

impl MigrationPlan {
    pub fn for_records(records: &[HistoryRecord<'static>], options: &MigrationOptions) -> Self {
        let mut warnings = Vec::new();

        if records.is_empty() {
            warnings.push("migration input is empty".to_string());
        }

        if options.drop_invalid && !options.keep_rejected_for_report {
            warnings.push("invalid records will be dropped without being retained for reports".to_string());
        }

        if options.mode == MigrationMode::Apply {
            warnings.push("migration mode is Apply; caller should persist output carefully".to_string());
        }

        Self {
            steps: vec![
                MigrationStage::Parse,
                MigrationStage::Normalize,
                MigrationStage::Validate,
                MigrationStage::Deduplicate,
                MigrationStage::Report,
            ],
            expected_input_records: records.len(),
            expected_output_records: None,
            warnings,
        }
    }

    pub fn describe(&self) -> Vec<String> {
        let mut lines = Vec::new();

        lines.push(format!("expected input records: {}", self.expected_input_records));

        if let Some(output) = self.expected_output_records {
            lines.push(format!("expected output records: {output}"));
        }

        lines.push(format!(
            "stages: {}",
            self.steps.iter().map(|stage| stage.name()).collect::<Vec<_>>().join(", ")
        ));

        for warning in &self.warnings {
            lines.push(format!("warning: {warning}"));
        }

        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrates_text() {
        let input = "/tmp/a|1|2\n/tmp/a/|2|3\n";
        let result = MigrationEngine::safe(10).migrate_text(input);
        assert_eq!(result.records.len(), 1);
    }

    #[test]
    fn rewrites_prefix() {
        let mut record = HistoryRecord::new("/old/path", 1.0, 1, RecordOrigin::Manual).into_owned();
        assert!(rewrite_prefix(&mut record, "/old", "/new"));
        assert_eq!(record.path, "/new/path");
    }

    #[test]
    fn previews_migration() {
        let lines = migration_preview("/tmp/a|1|2\n", 10);
        assert!(!lines.is_empty());
    }
}


