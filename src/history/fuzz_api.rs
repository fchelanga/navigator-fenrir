use crate::history::dedup::Deduplicator;
use crate::history::format::{
    FormatProbe,
    candidate_formats_for_line,
    detect_format_from_line,
    separator_density,
};
use crate::history::matcher::{
    HistoryMatcher,
    explain_match,
    smart_match_score,
};
use crate::history::migration::MigrationEngine;
use crate::history::normalizer::{
    PathNormalizer,
    SlashStyle,
    collapse_separators,
    convert_slashes,
    normalize_rank,
    path_similarity,
    resolve_dot_segments,
};
use crate::history::parser::HistoryParser;
use crate::history::query::{
    QueryEngine,
    QueryOptions,
    QueryPlan,
    split_query,
};
use crate::history::record::{
    HistoryRecord,
    RecordOrigin,
    classify_path,
    classify_path_risk,
    normalize_key,
    stable_record_id,
};
use crate::history::report::{
    ImportReport,
    ReportBuilder,
    ReportOptions,
};
use crate::history::scoring::{
    HistoryScorer,
    combined_record_score,
    pair_similarity_score,
    query_path_score,
};
use crate::history::stats::HistoryStats;
use crate::history::validator::{
    RecordValidator,
    should_import_record,
    validation_score_for_record,
};

#[derive(Clone, Debug, Default)]
pub struct FuzzObservation {
    pub parsed_records: usize,
    pub rejected_records: usize,
    pub detected_formats: usize,
    pub generated_reports: usize,
    pub score_accumulator: u64,
}

impl FuzzObservation {
    pub fn mix_f64(&mut self, value: f64) {
        let bits = value.to_bits();
        self.score_accumulator ^= bits;
        self.score_accumulator = self.score_accumulator.rotate_left(7);
    }

    pub fn mix_usize(&mut self, value: usize) {
        self.score_accumulator ^= value as u64;
        self.score_accumulator = self.score_accumulator.rotate_left(11);
    }

    pub fn observe_record(&mut self, record: &HistoryRecord<'_>) {
        self.parsed_records += 1;
        self.mix_f64(record.rank);
        self.mix_usize(record.path.len());
        self.score_accumulator ^= stable_record_id(record);
    }
}

pub fn fuzz_history_bytes(data: &[u8]) {
    let mut observation = FuzzObservation::default();

    fuzz_format_detection(data, &mut observation);
    fuzz_parser_pipeline(data, &mut observation);
    fuzz_path_tools(data, &mut observation);
    fuzz_query_tools(data, &mut observation);
    fuzz_report_tools(data, &mut observation);

        if let Ok(text) = std::str::from_utf8(data) {
        let output = crate::history::pipeline::run_standard_pipeline(text, 1_800_000_000);
        observation.mix_usize(output.records.len());
        observation.mix_f64(crate::history::pipeline::pipeline_health_score(&output));

        let index = crate::history::index::HistoryIndex::from_records(output.records.clone());
        let diagnostics = crate::history::index::IndexDiagnostics::from_index(&index);
        observation.mix_usize(diagnostics.unique_key_count);
        observation.mix_usize(diagnostics.posting_count);

                let audit = crate::history::audit::audit_records(&output.records, 1_800_000_000);
        let analysis_lines = crate::history::analysis::full_analysis_lines(&output.records, 1_800_000_000);
        observation.mix_usize(analysis_lines.len());
        observation.mix_usize(audit.finding_count());
                observation.mix_f64(audit.quality_score);
        let quality_lines = crate::history::quality::quality_lines(&output.records, 1_800_000_000);
        observation.mix_usize(quality_lines.len());
    }

    std::hint::black_box(observation);
}

pub fn fuzz_format_detection(data: &[u8], observation: &mut FuzzObservation) {
    if let Ok(text) = std::str::from_utf8(data) {
        let mut probe = FormatProbe::new();

        for line in text.lines().take(64) {
            probe.push_line(line);
            let format = detect_format_from_line(line);
            let candidates = candidate_formats_for_line(line);
            let pipe_density = separator_density(line, '|');
            let tab_density = separator_density(line, '\t');

            observation.mix_usize(format as usize);
            observation.mix_usize(candidates.len());
            observation.mix_f64(pipe_density);
            observation.mix_f64(tab_density);
        }

        let ranked = probe.rank_formats();
        observation.detected_formats += ranked.len();

        for score in ranked {
            observation.mix_usize(score.score as usize);
            observation.mix_usize(score.reason.len());
        }
    }
}

pub fn fuzz_parser_pipeline(data: &[u8], observation: &mut FuzzObservation) {
    let parser = HistoryParser::permissive();
    let (batch, report) = parser.parse_bytes_document(data);
    let records = batch.into_vec();

    observation.parsed_records += records.len();
    observation.rejected_records += report.failed;
    observation.mix_f64(report.success_rate());

    let normalizer = PathNormalizer::portable();
    let normalized = normalizer.normalize_records(records.iter().collect::<Vec<_>>());

    let validator = RecordValidator::permissive(1_800_000_000);
    let mut accepted = Vec::new();

    for record in normalized {
        let result = validator.validate(&record);
        observation.mix_f64(result.score);

        if result.accepted {
            observation.observe_record(&record);
            accepted.push(record);
        } else {
            observation.rejected_records += 1;
        }
    }

    let dedup = Deduplicator::safe(1_800_000_000).dedup(accepted);
    observation.mix_usize(dedup.records.len());
    observation.mix_f64(dedup.report.reduction_ratio());

    let stats = HistoryStats::from_records(&dedup.records);
    observation.mix_f64(stats.quality_score());

    let scorer = HistoryScorer::balanced(1_800_000_000);
    for record in dedup.records.iter().take(16) {
        observation.mix_f64(scorer.score(record));
        observation.mix_f64(combined_record_score(record, 1_800_000_000, Some("tmp")));
        observation.mix_f64(validation_score_for_record(record, 1_800_000_000));
        observation.mix_usize(should_import_record(record, 1_800_000_000) as usize);
    }
}

pub fn fuzz_path_tools(data: &[u8], observation: &mut FuzzObservation) {
    if let Ok(text) = std::str::from_utf8(data) {
        for line in text.lines().take(32) {
            let path = line.trim();

            let kind = classify_path(path);
            let risk = classify_path_risk(path);
            let key = normalize_key(path);
            let unix = convert_slashes(path, SlashStyle::Unix);
            let windows = convert_slashes(path, SlashStyle::Windows);
            let collapsed = collapse_separators(path, SlashStyle::Unix);
            let (resolved, changes) = resolve_dot_segments(path, SlashStyle::Unix);

            observation.mix_usize(kind as usize);
            observation.mix_usize(risk as usize);
            observation.mix_usize(key.len());
            observation.mix_usize(unix.len());
            observation.mix_usize(windows.len());
            observation.mix_usize(collapsed.len());
            observation.mix_usize(resolved.len());
            observation.mix_usize(changes.len());
            observation.mix_f64(path_similarity(path, &resolved));
            observation.mix_f64(normalize_rank(path.len() as f64));
        }
    }
}

pub fn fuzz_query_tools(data: &[u8], observation: &mut FuzzObservation) {
    if let Ok(text) = std::str::from_utf8(data) {
        let records = synthetic_records_from_text(text);
        let matcher = HistoryMatcher::smart();
        let engine = QueryEngine::new(QueryOptions::interactive(1_800_000_000));

        for query in text.lines().take(16) {
            let plan = QueryPlan::parse(query);
            let tokens = split_query(query);
            let results = engine.search(&records, query);

            observation.mix_usize(plan.tokens.len());
            observation.mix_usize(tokens.len());
            observation.mix_usize(results.len());

            for record in records.iter().take(8) {
                if let Some((score, reason)) = matcher.match_record(record, query) {
                    observation.mix_f64(score);
                    observation.mix_usize(reason.as_str().len());
                }

                let (score, reason) = smart_match_score(record.path.as_ref(), query, false, true);
                observation.mix_f64(score);
                observation.mix_usize(reason.as_str().len());
                observation.mix_f64(query_path_score(record.path.as_ref(), query));

                for explanation in explain_match(record.path.as_ref(), query) {
                    observation.mix_usize(explanation.len());
                }
            }
        }

        for i in 0..records.len().min(8) {
            for j in (i + 1)..records.len().min(8) {
                observation.mix_f64(pair_similarity_score(&records[i], &records[j]));
            }
        }
    }
}

pub fn fuzz_report_tools(data: &[u8], observation: &mut FuzzObservation) {
    if let Ok(text) = std::str::from_utf8(data) {
        let engine = MigrationEngine::safe(1_800_000_000);
        let result = engine.migrate_text(text);

        let report = ImportReport::new()
            .with_parse(result.parse_report)
            .with_validation(result.validation_summary)
            .with_stats(result.stats_after);

        let plain = ReportBuilder::new(ReportOptions::compact()).render(&report, &result.records);
        let markdown = ReportBuilder::markdown().render(&report, &result.records);

        observation.generated_reports += 2;
        observation.mix_usize(plain.len());
        observation.mix_usize(markdown.len());
        observation.mix_f64(report.quality_score());
    }
}

fn synthetic_records_from_text(text: &str) -> Vec<HistoryRecord<'static>> {
    let mut records = Vec::new();

    for (idx, line) in text.lines().take(32).enumerate() {
        let trimmed = line.trim();

        if trimmed.is_empty() {
            continue;
        }

        let path = if trimmed.starts_with('/') || trimmed.starts_with("~/") {
            trimmed.to_string()
        } else {
            format!("/tmp/{trimmed}")
        };

        records.push(
            HistoryRecord::new(
                path,
                (idx + 1) as f64,
                1_700_000_000 + idx as u64,
                RecordOrigin::Manual,
            )
            .into_owned(),
        );
    }

    if records.is_empty() {
        records.push(
            HistoryRecord::new("/tmp/default", 1.0, 1_700_000_000, RecordOrigin::Manual).into_owned(),
        );
    }

    records
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzz_entry_accepts_bytes() {
        fuzz_history_bytes(b"/tmp/a|1|2\n10\t/tmp/b\n");
    }

    #[test]
    fn synthetic_records_exist() {
        let records = synthetic_records_from_text("alpha\nbeta\n");
        assert_eq!(records.len(), 2);
    }
}





