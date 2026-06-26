use std::fmt::Write;

use crate::history::dedup::DedupReport;
use crate::history::parser::ParseReport;
use crate::history::record::HistoryRecord;
use crate::history::stats::{
    HistoryStats,
    origin_percentages,
    rank_distribution,
    records_per_time_bucket,
};
use crate::history::validator::ValidationSummary;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReportFormat {
    PlainText,
    Markdown,
    JsonLike,
    Csv,
}

#[derive(Clone, Debug)]
pub struct ReportOptions {
    pub format: ReportFormat,
    pub include_paths: bool,
    pub include_histograms: bool,
    pub include_quality_notes: bool,
    pub max_paths: usize,
}

impl ReportOptions {
    pub fn plain() -> Self {
        Self {
            format: ReportFormat::PlainText,
            include_paths: true,
            include_histograms: true,
            include_quality_notes: true,
            max_paths: 25,
        }
    }

    pub fn markdown() -> Self {
        Self {
            format: ReportFormat::Markdown,
            include_paths: true,
            include_histograms: true,
            include_quality_notes: true,
            max_paths: 50,
        }
    }

    pub fn compact() -> Self {
        Self {
            format: ReportFormat::PlainText,
            include_paths: false,
            include_histograms: false,
            include_quality_notes: true,
            max_paths: 0,
        }
    }
}

impl Default for ReportOptions {
    fn default() -> Self {
        Self::plain()
    }
}

#[derive(Clone, Debug, Default)]
pub struct ImportReport {
    pub parse: Option<ParseReport>,
    pub validation: Option<ValidationSummary>,
    pub dedup: Option<DedupReport>,
    pub stats: Option<HistoryStats>,
    pub notes: Vec<String>,
}

impl ImportReport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_parse(mut self, parse: ParseReport) -> Self {
        self.parse = Some(parse);
        self
    }

    pub fn with_validation(mut self, validation: ValidationSummary) -> Self {
        self.validation = Some(validation);
        self
    }

    pub fn with_dedup(mut self, dedup: DedupReport) -> Self {
        self.dedup = Some(dedup);
        self
    }

    pub fn with_stats(mut self, stats: HistoryStats) -> Self {
        self.stats = Some(stats);
        self
    }

    pub fn add_note(&mut self, note: impl Into<String>) {
        self.notes.push(note.into());
    }

    pub fn has_errors(&self) -> bool {
        self.parse.as_ref().is_some_and(|parse| parse.has_errors())
            || self.validation.as_ref().is_some_and(|summary| summary.errors > 0)
    }

    pub fn quality_score(&self) -> f64 {
        let mut score = 1.0;

        if let Some(parse) = &self.parse {
            score *= parse.success_rate();
        }

        if let Some(validation) = &self.validation {
            score *= validation.acceptance_rate();
        }

        if let Some(stats) = &self.stats {
            score *= stats.quality_score().max(0.05);
        }

        score
    }
}

pub struct ReportBuilder {
    options: ReportOptions,
}

impl ReportBuilder {
    pub fn new(options: ReportOptions) -> Self {
        Self { options }
    }

    pub fn plain() -> Self {
        Self::new(ReportOptions::plain())
    }

    pub fn markdown() -> Self {
        Self::new(ReportOptions::markdown())
    }

    pub fn render(&self, report: &ImportReport, records: &[HistoryRecord<'static>]) -> String {
        match self.options.format {
            ReportFormat::PlainText => self.render_plain(report, records),
            ReportFormat::Markdown => self.render_markdown(report, records),
            ReportFormat::JsonLike => self.render_json_like(report, records),
            ReportFormat::Csv => self.render_csv(records),
        }
    }

    fn render_plain(&self, report: &ImportReport, records: &[HistoryRecord<'static>]) -> String {
        let mut out = String::new();

        writeln!(out, "Navigator history import report").ok();
        writeln!(out, "===============================").ok();
        writeln!(out, "quality score: {:.3}", report.quality_score()).ok();

        if report.has_errors() {
            writeln!(out, "status: needs attention").ok();
        } else {
            writeln!(out, "status: ok").ok();
        }

        self.write_parse_plain(&mut out, report);
        self.write_validation_plain(&mut out, report);
        self.write_dedup_plain(&mut out, report);
        self.write_stats_plain(&mut out, report);

        if self.options.include_quality_notes {
            self.write_quality_notes(&mut out, report);
        }

        if self.options.include_paths {
            self.write_record_sample_plain(&mut out, records);
        }

        out
    }

    fn render_markdown(&self, report: &ImportReport, records: &[HistoryRecord<'static>]) -> String {
        let mut out = String::new();

        writeln!(out, "# Navigator history import report").ok();
        writeln!(out).ok();
        writeln!(out, "- Quality score: `{:.3}`", report.quality_score()).ok();
        writeln!(out, "- Status: `{}`", if report.has_errors() { "needs-attention" } else { "ok" }).ok();

        if let Some(parse) = &report.parse {
            writeln!(out).ok();
            writeln!(out, "## Parse summary").ok();
            writeln!(out).ok();
            writeln!(out, "| Metric | Value |").ok();
            writeln!(out, "|---|---:|").ok();
            writeln!(out, "| Parsed | {} |", parse.parsed).ok();
            writeln!(out, "| Failed | {} |", parse.failed).ok();
            writeln!(out, "| Skipped | {} |", parse.skipped).ok();
            writeln!(out, "| Warnings | {} |", parse.warnings).ok();
            writeln!(out, "| Success rate | {:.1}% |", parse.success_rate() * 100.0).ok();
        }

        if let Some(validation) = &report.validation {
            writeln!(out).ok();
            writeln!(out, "## Validation summary").ok();
            writeln!(out).ok();
            writeln!(out, "| Metric | Value |").ok();
            writeln!(out, "|---|---:|").ok();
            writeln!(out, "| Total | {} |", validation.total).ok();
            writeln!(out, "| Accepted | {} |", validation.accepted).ok();
            writeln!(out, "| Rejected | {} |", validation.rejected).ok();
            writeln!(out, "| Errors | {} |", validation.errors).ok();
            writeln!(out, "| Warnings | {} |", validation.warnings).ok();
        }

        if let Some(dedup) = &report.dedup {
            writeln!(out).ok();
            writeln!(out, "## Deduplication summary").ok();
            writeln!(out).ok();
            writeln!(out, "| Metric | Value |").ok();
            writeln!(out, "|---|---:|").ok();
            writeln!(out, "| Input records | {} |", dedup.input_records).ok();
            writeln!(out, "| Output records | {} |", dedup.output_records).ok();
            writeln!(out, "| Duplicate groups | {} |", dedup.duplicate_groups).ok();
            writeln!(out, "| Removed records | {} |", dedup.duplicate_records_removed).ok();
            writeln!(out, "| Reduction ratio | {:.1}% |", dedup.reduction_ratio() * 100.0).ok();
        }

        if let Some(stats) = &report.stats {
            writeln!(out).ok();
            writeln!(out, "## Dataset statistics").ok();
            writeln!(out).ok();
            for line in stats.summarize_lines() {
                writeln!(out, "- {line}").ok();
            }

            if self.options.include_histograms {
                writeln!(out).ok();
                writeln!(out, "### Top leaf names").ok();
                for (leaf, count) in stats.top_leaf_names(10) {
                    writeln!(out, "- `{leaf}`: {count}").ok();
                }
            }
        }

        if self.options.include_paths {
            writeln!(out).ok();
            writeln!(out, "## Sample records").ok();
            for record in records.iter().take(self.options.max_paths) {
                writeln!(
                    out,
                    "- `{}` rank=`{:.3}` time=`{}` origin=`{}`",
                    record.path,
                    record.rank,
                    record.last_accessed,
                    record.origin
                )
                .ok();
            }
        }

        out
    }

    fn render_json_like(&self, report: &ImportReport, records: &[HistoryRecord<'static>]) -> String {
        let mut out = String::new();

        writeln!(out, "{{").ok();
        writeln!(out, "  \"quality_score\": {:.6},", report.quality_score()).ok();
        writeln!(out, "  \"has_errors\": {},", report.has_errors()).ok();

        if let Some(parse) = &report.parse {
            writeln!(out, "  \"parse\": {{").ok();
            writeln!(out, "    \"parsed\": {},", parse.parsed).ok();
            writeln!(out, "    \"failed\": {},", parse.failed).ok();
            writeln!(out, "    \"skipped\": {},", parse.skipped).ok();
            writeln!(out, "    \"warnings\": {}", parse.warnings).ok();
            writeln!(out, "  }},").ok();
        }

        if let Some(stats) = &report.stats {
            writeln!(out, "  \"stats\": {{").ok();
            writeln!(out, "    \"total_records\": {},", stats.total_records).ok();
            writeln!(out, "    \"rank_mean\": {:.6},", stats.rank.mean).ok();
            writeln!(out, "    \"absolute_path_ratio\": {:.6}", stats.path.absolute_ratio()).ok();
            writeln!(out, "  }},").ok();
        }

        writeln!(out, "  \"sample_records\": [").ok();
        for (idx, record) in records.iter().take(self.options.max_paths).enumerate() {
            let comma = if idx + 1 == records.len().min(self.options.max_paths) { "" } else { "," };
            writeln!(
                out,
                "    {{ \"path\": \"{}\", \"rank\": {:.6}, \"last_accessed\": {}, \"origin\": \"{}\" }}{}",
                escape_json(record.path.as_ref()),
                record.rank,
                record.last_accessed,
                record.origin,
                comma
            )
            .ok();
        }
        writeln!(out, "  ]").ok();
        writeln!(out, "}}").ok();

        out
    }

    fn render_csv(&self, records: &[HistoryRecord<'static>]) -> String {
        let mut out = String::new();

        writeln!(out, "path,rank,last_accessed,origin").ok();

        for record in records {
            writeln!(
                out,
                "\"{}\",{:.6},{},{}",
                record.path.replace('"', "\"\""),
                record.rank,
                record.last_accessed,
                record.origin
            )
            .ok();
        }

        out
    }

    fn write_parse_plain(&self, out: &mut String, report: &ImportReport) {
        if let Some(parse) = &report.parse {
            writeln!(out).ok();
            writeln!(out, "Parse").ok();
            writeln!(out, "-----").ok();
            writeln!(out, "parsed: {}", parse.parsed).ok();
            writeln!(out, "failed: {}", parse.failed).ok();
            writeln!(out, "skipped: {}", parse.skipped).ok();
            writeln!(out, "warnings: {}", parse.warnings).ok();
            writeln!(out, "success rate: {:.1}%", parse.success_rate() * 100.0).ok();
        }
    }

    fn write_validation_plain(&self, out: &mut String, report: &ImportReport) {
        if let Some(validation) = &report.validation {
            writeln!(out).ok();
            writeln!(out, "Validation").ok();
            writeln!(out, "----------").ok();
            writeln!(out, "total: {}", validation.total).ok();
            writeln!(out, "accepted: {}", validation.accepted).ok();
            writeln!(out, "rejected: {}", validation.rejected).ok();
            writeln!(out, "errors: {}", validation.errors).ok();
            writeln!(out, "warnings: {}", validation.warnings).ok();
            writeln!(out, "acceptance rate: {:.1}%", validation.acceptance_rate() * 100.0).ok();
        }
    }

    fn write_dedup_plain(&self, out: &mut String, report: &ImportReport) {
        if let Some(dedup) = &report.dedup {
            writeln!(out).ok();
            writeln!(out, "Deduplication").ok();
            writeln!(out, "-------------").ok();
            writeln!(out, "input records: {}", dedup.input_records).ok();
            writeln!(out, "output records: {}", dedup.output_records).ok();
            writeln!(out, "duplicate groups: {}", dedup.duplicate_groups).ok();
            writeln!(out, "removed records: {}", dedup.duplicate_records_removed).ok();
            writeln!(out, "reduction ratio: {:.1}%", dedup.reduction_ratio() * 100.0).ok();
        }
    }

    fn write_stats_plain(&self, out: &mut String, report: &ImportReport) {
        if let Some(stats) = &report.stats {
            writeln!(out).ok();
            writeln!(out, "Statistics").ok();
            writeln!(out, "----------").ok();

            for line in stats.summarize_lines() {
                writeln!(out, "{line}").ok();
            }

            if self.options.include_histograms {
                writeln!(out).ok();
                writeln!(out, "Top leaf names").ok();
                for (leaf, count) in stats.top_leaf_names(10) {
                    writeln!(out, "- {leaf}: {count}").ok();
                }

                writeln!(out).ok();
                writeln!(out, "Origin percentages").ok();
                for (origin, percentage) in origin_percentages(stats) {
                    writeln!(out, "- {origin}: {:.1}%", percentage * 100.0).ok();
                }
            }
        }
    }

    fn write_quality_notes(&self, out: &mut String, report: &ImportReport) {
        writeln!(out).ok();
        writeln!(out, "Quality notes").ok();
        writeln!(out, "-------------").ok();

        for note in quality_notes(report) {
            writeln!(out, "- {note}").ok();
        }

        for note in &report.notes {
            writeln!(out, "- {note}").ok();
        }
    }

    fn write_record_sample_plain(&self, out: &mut String, records: &[HistoryRecord<'static>]) {
        writeln!(out).ok();
        writeln!(out, "Sample records").ok();
        writeln!(out, "--------------").ok();

        for record in records.iter().take(self.options.max_paths) {
            writeln!(
                out,
                "{} | rank={:.3} | time={} | origin={}",
                record.path,
                record.rank,
                record.last_accessed,
                record.origin
            )
            .ok();
        }
    }
}

pub fn quality_notes(report: &ImportReport) -> Vec<String> {
    let mut notes = Vec::new();

    if let Some(parse) = &report.parse {
        if parse.failed > 0 {
            notes.push(format!("{} line(s) failed parsing and should be inspected", parse.failed));
        }

        if parse.success_rate() < 0.80 {
            notes.push("parse success rate is below 80%".to_string());
        }
    }

    if let Some(validation) = &report.validation {
        if validation.errors > 0 {
            notes.push(format!("{} validation error(s) were found", validation.errors));
        }

        if validation.acceptance_rate() < 0.80 {
            notes.push("validation acceptance rate is below 80%".to_string());
        }
    }

    if let Some(dedup) = &report.dedup {
        if dedup.reduction_ratio() > 0.50 {
            notes.push("more than half the input records were duplicates".to_string());
        }
    }

    if let Some(stats) = &report.stats {
        if stats.path.absolute_ratio() < 0.50 {
            notes.push("less than half the paths are absolute".to_string());
        }

        if stats.time.missing_ratio(stats.total_records) > 0.50 {
            notes.push("more than half the records are missing timestamps".to_string());
        }
    }

    if notes.is_empty() {
        notes.push("no major quality concerns detected".to_string());
    }

    notes
}

pub fn escape_json(input: &str) -> String {
    let mut out = String::new();

    for c in input.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                write!(out, "\\u{:04x}", c as u32).ok();
            }
            c => out.push(c),
        }
    }

    out
}

pub fn render_time_buckets(records: &[HistoryRecord<'static>], bucket_seconds: u64) -> Vec<String> {
    records_per_time_bucket(records, bucket_seconds)
        .into_iter()
        .map(|(bucket, count)| format!("{bucket},{count}"))
        .collect()
}

pub fn render_rank_distribution(records: &[HistoryRecord<'static>], buckets: usize) -> Vec<String> {
    rank_distribution(records, buckets)
        .into_iter()
        .map(|(start, end, count)| format!("{start:.3},{end:.3},{count}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::record::{HistoryRecord, RecordOrigin};

    #[test]
    fn renders_plain_report() {
        let records = vec![HistoryRecord::new("/tmp/a", 1.0, 1, RecordOrigin::Z).into_owned()];
        let stats = HistoryStats::from_records(&records);
        let report = ImportReport::new().with_stats(stats);
        let output = ReportBuilder::plain().render(&report, &records);
        assert!(output.contains("Navigator history import report"));
    }

    #[test]
    fn escapes_json() {
        assert_eq!(escape_json("a\"b"), "a\\\"b");
    }
}


