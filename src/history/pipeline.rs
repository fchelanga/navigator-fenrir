use crate::history::audit::{AuditReport, HistoryAuditor};
use crate::history::dedup::{DedupReport, Deduplicator};
use crate::history::filter::{FilterPlan, FilterReport, apply_with_report};
use crate::history::index::{HistoryIndex, IndexDiagnostics};
use crate::history::migration::{MigrationEngine, MigrationOptions, MigrationResult};
use crate::history::parser::ParseReport;
use crate::history::query::{QueryEngine, QueryOptions, QueryResult};
use crate::history::record::{HistoryRecord, TimestampValue};
use crate::history::report::{ImportReport, ReportBuilder, ReportOptions};
use crate::history::stats::HistoryStats;
use crate::history::storage::{ExportOptions, HistorySnapshot};

#[derive(Clone, Debug)]
pub struct PipelineOptions {
    pub now: TimestampValue,
    pub migration: MigrationOptions,
    pub filter: Option<FilterPlan>,
    pub query: Option<String>,
    pub export: Option<ExportOptions>,
    pub report: ReportOptions,
}

impl PipelineOptions {
    pub fn standard(now: TimestampValue) -> Self {
        Self {
            now,
            migration: MigrationOptions::safe(now),
            filter: None,
            query: None,
            export: None,
            report: ReportOptions::plain(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct PipelineOutput {
    pub records: Vec<HistoryRecord<'static>>,
    pub migration: MigrationResult,
    pub filter_report: Option<FilterReport>,
    pub dedup_report: Option<DedupReport>,
    pub audit_report: AuditReport,
    pub stats: HistoryStats,
    pub index_diagnostics: IndexDiagnostics,
    pub query_results: Vec<QueryResult>,
    pub rendered_report: String,
    pub exported: Option<String>,
}

impl PipelineOutput {
    pub fn accepted_records(&self) -> usize {
        self.records.len()
    }

    pub fn query_count(&self) -> usize {
        self.query_results.len()
    }

    pub fn summary_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();

        lines.push(format!("records={}", self.records.len()));
        lines.push(format!("query_results={}", self.query_results.len()));
        lines.push(format!("audit_findings={}", self.audit_report.finding_count()));
        lines.push(format!("quality={:.3}", self.stats.quality_score()));
        lines.extend(self.index_diagnostics.lines());

        if let Some(filter) = &self.filter_report {
            lines.extend(filter.lines());
        }

        lines
    }
}

pub struct HistoryPipeline {
    options: PipelineOptions,
}

impl HistoryPipeline {
    pub fn new(options: PipelineOptions) -> Self {
        Self { options }
    }

    pub fn standard(now: TimestampValue) -> Self {
        Self::new(PipelineOptions::standard(now))
    }

    pub fn run_text(&self, input: &str) -> PipelineOutput {
        let engine = MigrationEngine::new(self.options.migration.clone());
        let migration = engine.migrate_text(input);
        self.finish(migration)
    }

    pub fn run_bytes(&self, input: &[u8]) -> PipelineOutput {
        let engine = MigrationEngine::new(self.options.migration.clone());
        let migration = engine.migrate_bytes(input);
        self.finish(migration)
    }

    pub fn run_records(&self, records: Vec<HistoryRecord<'static>>, parse_report: ParseReport) -> PipelineOutput {
        let engine = MigrationEngine::new(self.options.migration.clone());
        let migration = engine.migrate_records(records, parse_report);
        self.finish(migration)
    }

    fn finish(&self, migration: MigrationResult) -> PipelineOutput {
        let mut records = migration.records.clone();
        let mut filter_report = None;

        if let Some(filter) = &self.options.filter {
            let (filtered, report) = apply_with_report(filter, &records);
            records = filtered;
            filter_report = Some(report);
        }

        let dedup = Deduplicator::safe(self.options.now).dedup(records);
        let dedup_report = Some(dedup.report.clone());
        records = dedup.records;

        let stats = HistoryStats::from_records(&records);
        let index = HistoryIndex::from_records(records.clone());
        let index_diagnostics = IndexDiagnostics::from_index(&index);
        let audit_report = HistoryAuditor::standard(self.options.now).audit(&records);

        let query_results = if let Some(query) = &self.options.query {
            QueryEngine::new(QueryOptions::interactive(self.options.now)).search(&records, query)
        } else {
            Vec::new()
        };

        let import_report = ImportReport::new()
            .with_parse(migration.parse_report.clone())
            .with_validation(migration.validation_summary.clone())
            .with_stats(stats.clone());

        let rendered_report = ReportBuilder::new(self.options.report.clone()).render(&import_report, &records);

        let exported = self
            .options
            .export
            .as_ref()
            .map(|export_options| HistorySnapshot::new(records.clone(), self.options.now, "pipeline").export(export_options));

        PipelineOutput {
            records,
            migration,
            filter_report,
            dedup_report,
            audit_report,
            stats,
            index_diagnostics,
            query_results,
            rendered_report,
            exported,
        }
    }
}

pub fn run_standard_pipeline(input: &str, now: TimestampValue) -> PipelineOutput {
    HistoryPipeline::standard(now).run_text(input)
}

pub fn run_query_pipeline(input: &str, query: &str, now: TimestampValue) -> PipelineOutput {
    let mut options = PipelineOptions::standard(now);
    options.query = Some(query.to_string());
    HistoryPipeline::new(options).run_text(input)
}

pub fn run_export_pipeline(input: &str, export: ExportOptions, now: TimestampValue) -> PipelineOutput {
    let mut options = PipelineOptions::standard(now);
    options.export = Some(export);
    HistoryPipeline::new(options).run_text(input)
}

pub fn pipeline_health_score(output: &PipelineOutput) -> f64 {
    let stats = output.stats.quality_score();
    let audit = output.audit_report.quality_score;
    let query = if output.query_results.is_empty() { 1.0 } else { 0.90 };
    let filter = output.filter_report.as_ref().map(|report| report.acceptance_rate()).unwrap_or(1.0);

    stats * 0.40 + audit * 0.35 + query * 0.10 + filter * 0.15
}

pub fn explain_pipeline_output(output: &PipelineOutput) -> Vec<String> {
    let mut lines = output.summary_lines();

    lines.push(format!("pipeline_health={:.3}", pipeline_health_score(output)));

    for event in output.migration.event_lines() {
        lines.push(format!("migration {event}"));
    }

    if !output.query_results.is_empty() {
        lines.push("query results:".to_string());
        for result in output.query_results.iter().take(10) {
            lines.push(format!("{:.3} {}", result.score, result.path()));
        }
    }

    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_standard_pipeline() {
        let output = run_standard_pipeline("/tmp/a|1|2\n/tmp/b|2|3\n", 10);
        assert_eq!(output.records.len(), 2);
        assert!(!output.rendered_report.is_empty());
    }

    #[test]
    fn runs_query_pipeline() {
        let output = run_query_pipeline("/tmp/project|1|2\n/tmp/cache|1|2\n", "project", 10);
        assert_eq!(output.query_results.len(), 1);
    }
}


