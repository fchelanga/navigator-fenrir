use crate::history::dedup::Deduplicator;
use crate::history::filter::{
    FilterPlan,
    FilterRule,
    apply_with_report,
    parse_filter_plan,
};
use crate::history::format::{
    FormatProbe,
    candidate_formats_for_line,
    detect_format_from_line,
    separator_density,
};
use crate::history::index::{
    IndexKey,
    build_index_and_diagnostics,
};
use crate::history::matcher::{
    HistoryMatcher,
    MatchOptions,
    explain_match,
    smart_match_score,
};
use crate::history::migration::{
    MigrationEngine,
    MigrationOptions,
    MigrationPlan,
};
use crate::history::normalizer::{
    CaseMode,
    NormalizeOptions,
    PathNormalizer,
    SlashStyle,
    collapse_separators,
    convert_slashes,
    normalize_rank,
    path_similarity,
    resolve_dot_segments,
};
use crate::history::parser::{
    HistoryParser,
    ParseOptions,
};
use crate::history::pipeline::{
    HistoryPipeline,
    PipelineOptions,
    explain_pipeline_output,
    pipeline_health_score,
};
use crate::history::quality::{
    QualityInspector,
    QualityPolicy,
    group_quality_by_origin,
    quality_lines,
    quality_gate,
};
use crate::history::query::{
    QueryEngine,
    QueryOptions,
    QueryPlan,
    query_cache_key,
    split_query,
};
use crate::history::record::{
    HistoryRecord,
    PathKind,
    RecordOrigin,
    TimestampValue,
    classify_path,
    classify_path_risk,
    normalize_key,
    stable_record_id,
};
use crate::history::report::{
    ImportReport,
    ReportBuilder,
    ReportOptions,
    render_rank_distribution,
    render_time_buckets,
};
use crate::history::scoring::{
    HistoryScorer,
    combined_record_score,
    rank_records,
    pair_similarity_score,
    query_path_score,
};
use crate::history::stats::HistoryStats;
use crate::history::storage::{
    ExportFormat,
    ExportOptions,
    HistorySnapshot,
    diff_snapshots,
    origin_to_export_format,
};
use crate::history::validator::{
    RecordValidator,
    ValidationOptions,
    explain_validation,
    should_import_record,
    validation_score_for_record,
};
use crate::history::{
    analysis,
    audit,
    dedup,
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

    fuzz_system_360(data, &mut observation);

    std::hint::black_box(observation);
}

fn fuzz_system_360(data: &[u8], observation: &mut FuzzObservation) {
    let (seed_u64, seed_usize, now) = derive_fuzz_scalars(data);
    let text = std::str::from_utf8(data).unwrap_or("");

    // format detection + probing
    let mut probe = FormatProbe::new();
    for line in text.lines().take(128) {
        probe.push_line(line);
        observation.mix_usize(detect_format_from_line(line) as usize);
        observation.mix_usize(candidate_formats_for_line(line).len());
        observation.mix_f64(separator_density(line, '|'));
        observation.mix_f64(separator_density(line, '\t'));
    }
    for item in probe.rank_formats() {
        observation.mix_usize(item.score as usize);
    }

    // parser with derived options
    let parser = HistoryParser::new(derive_parse_options(seed_u64));
    let (batch, parse_report) = parser.parse_bytes_document(data);
    observation.mix_usize(parse_report.parsed);
    observation.mix_usize(parse_report.failed);
    observation.mix_f64(parse_report.success_rate());
    let records = batch.into_vec();

    // normalizer + validator
    let normalizer = PathNormalizer::new(derive_normalize_options(seed_u64));
    let normalized = normalizer.normalize_records(records.iter().collect::<Vec<_>>());
    let validator = RecordValidator::new(derive_validation_options(now, seed_u64));
    let mut accepted = Vec::new();
    for record in normalized {
        let result = validator.validate(&record);
        observation.mix_f64(result.score);
        observation.mix_usize(result.issues.len());
        if result.accepted || (seed_u64 & 1) == 0 {
            accepted.push(record);
        }
    }
    if accepted.is_empty() {
        accepted.extend(synthetic_records_from_text(text).into_iter().take(8));
    }

    // dedup + stats + scoring
    let dedup_result = Deduplicator::safe(now).dedup(accepted.clone());
    observation.mix_usize(dedup_result.records.len());
    observation.mix_f64(dedup_result.report.reduction_ratio());
    let stats = HistoryStats::from_records(&dedup_result.records);
    observation.mix_f64(stats.quality_score());
    for rr in rank_records(&dedup_result.records, now).into_iter().take(16) {
        observation.mix_f64(rr.score);
    }

    // matcher + query
    let matcher = HistoryMatcher::new(MatchOptions::smart());
    let query_opts = if (seed_u64 & 2) == 0 {
        QueryOptions::interactive(now)
    } else {
        QueryOptions::exhaustive(now)
    };
    let query_engine = QueryEngine::new(query_opts);
    for q in text.lines().take(24) {
        let plan = QueryPlan::parse(q);
        let out = query_engine.search(&dedup_result.records, q);
        observation.mix_usize(plan.tokens.len());
        observation.mix_usize(out.len());
        observation.mix_usize(query_cache_key(q, now / 60).len());
        for rec in dedup_result.records.iter().take(8) {
            if let Some((score, reason)) = matcher.match_record(rec, q) {
                observation.mix_f64(score);
                observation.mix_usize(reason.as_str().len());
            }
            for line in explain_match(rec.path.as_ref(), q) {
                observation.mix_usize(line.len());
            }
        }
    }

    // filter + report + migration
    let parsed_filter = parse_filter_plan(text, now);
    let (filtered_records, filter_report) = apply_with_report(&parsed_filter, &dedup_result.records);
    observation.mix_usize(filtered_records.len());
    observation.mix_f64(filter_report.acceptance_rate());
    let fallback_filter = FilterPlan::all(vec![
        FilterRule::Importable { now },
        FilterRule::MaxDepth((seed_usize % 256).max(1)),
    ]);
    let fallback_records = fallback_filter.apply(&filtered_records);
    observation.mix_usize(fallback_records.len());

    let migration_options = if (seed_u64 & 4) == 0 {
        MigrationOptions::safe(now)
    } else {
        MigrationOptions::strict(now)
    };
    let migration_engine = MigrationEngine::new(migration_options.clone());
    let migration_text = migration_engine.migrate_text(text);
    let migration_bytes = migration_engine.migrate_bytes(data);
    observation.mix_usize(migration_text.records.len());
    observation.mix_usize(migration_bytes.records.len());
    let migration_plan = MigrationPlan::for_records(&migration_text.records, &migration_options);
    observation.mix_usize(migration_plan.steps.len());

    let report = ImportReport::new()
        .with_parse(migration_text.parse_report.clone())
        .with_validation(migration_text.validation_summary.clone())
        .with_stats(migration_text.stats_after.clone());
    let plain = ReportBuilder::new(ReportOptions::plain()).render(&report, &migration_text.records);
    let markdown = ReportBuilder::markdown().render(&report, &migration_text.records);
    observation.mix_usize(plain.len());
    observation.mix_usize(markdown.len());
    for line in render_time_buckets(&migration_text.records, ((seed_u64 % 86_400) + 1).max(1)) {
        observation.mix_usize(line.len());
    }
    for line in render_rank_distribution(&migration_text.records, (seed_usize % 8) + 1) {
        observation.mix_usize(line.len());
    }

    // storage/export
    let mut snapshot = HistorySnapshot::new(migration_text.records.clone(), now, "fuzz-360");
    snapshot.refresh_stats();
    let export_opts = ExportOptions {
        format: match seed_u64 % 6 {
            0 => ExportFormat::Z,
            1 => ExportFormat::Autojump,
            2 => ExportFormat::Plain,
            3 => ExportFormat::Csv,
            4 => ExportFormat::JsonLines,
            _ => ExportFormat::Debug,
        },
        include_header: (seed_u64 & 8) != 0,
        max_records: Some((seed_usize % 128) + 1),
        stable_order: (seed_u64 & 16) != 0,
    };
    let exported = snapshot.export(&export_opts);
    observation.mix_usize(exported.len());
    if let Some(record) = snapshot.records.first() {
        let _ = origin_to_export_format(record.origin);
    }
    let diff = diff_snapshots(
        &snapshot,
        &HistorySnapshot::new(fallback_records.clone(), now.saturating_add(1), "fuzz-360-next"),
    );
    observation.mix_usize(diff.change_count());

    // index
    let (mut index, diagnostics) = build_index_and_diagnostics(fallback_records.clone());
    observation.mix_usize(diagnostics.unique_key_count);
    observation.mix_usize(diagnostics.posting_count);
    if let Some(r) = fallback_records.first() {
        let key = IndexKey::full_path(r.path.as_ref());
        observation.mix_usize(index.ids_for_key(&key).len());
        let _ = index.lookup_path(r.path.as_ref());
        let _ = index.search_text(r.path.as_ref(), now);
        let _ = index.remove_by_path(r.path.as_ref());
    }
    for line in index.compact_summary() {
        observation.mix_usize(line.len());
    }
    index.retain(|record| classify_path(record.path.as_ref()) != PathKind::Empty);

    // audit + quality + analysis
    let audit_report = audit::audit_records(&fallback_records, now);
    observation.mix_usize(audit_report.finding_count());
    observation.mix_f64(audit_report.quality_score);
    let quality_profile = QualityInspector::new(QualityPolicy::standard(now)).inspect(&fallback_records);
    observation.mix_f64(quality_profile.score);
    observation.mix_usize(quality_profile.audit.finding_count());
    observation.mix_usize(quality_gate(&fallback_records, now).reasons.len());
    observation.mix_usize(quality_lines(&fallback_records, now).len());
    observation.mix_usize(group_quality_by_origin(&fallback_records, now).len());
    let analysis_lines = analysis::full_analysis_lines(&fallback_records, now);
    observation.mix_usize(analysis_lines.len());
    observation.mix_usize(analysis::find_similar_roots(&fallback_records, 0.1).len());
    observation.mix_usize(analysis::recommend_queries(&fallback_records, 32).len());

    // pipeline
    let mut pipeline_options = PipelineOptions::standard(now);
    if !text.is_empty() {
        pipeline_options.query = Some(text.lines().next().unwrap_or_default().to_string());
    }
    pipeline_options.export = Some(export_opts);
    let pipeline = HistoryPipeline::new(pipeline_options);
    let output_bytes = pipeline.run_bytes(data);
    let output_text = pipeline.run_text(text);
    observation.mix_usize(output_bytes.records.len());
    observation.mix_usize(output_text.records.len());
    observation.mix_f64(pipeline_health_score(&output_bytes));
    for line in explain_pipeline_output(&output_text) {
        observation.mix_usize(line.len());
    }

    // extra path/validation/scoring mixes with derived options.
    for line in text.lines().take(32) {
        let _ = explain_validation(
            &HistoryRecord::new(line, normalize_rank(line.len() as f64), now, RecordOrigin::Manual),
            now,
        );
        observation.mix_f64(combined_record_score(
            &HistoryRecord::new(line, normalize_rank(line.len() as f64), now, RecordOrigin::Manual),
            now,
            Some(line),
        ));
    }

    // keep dedup helper module hot
    observation.mix_usize(dedup::collect_duplicate_keys(&fallback_records).len());
    observation.mix_f64(dedup::estimate_duplicate_pressure(&fallback_records));
}

fn derive_fuzz_scalars(data: &[u8]) -> (u64, usize, TimestampValue) {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in data.iter().take(512) {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let seed_usize = (hash as usize) ^ data.len();
    let now = 1_600_000_000u64.saturating_add(hash % 600_000_000);
    (hash, seed_usize, now)
}

fn derive_parse_options(seed: u64) -> ParseOptions {
    ParseOptions {
        default_format: None,
        allow_plain_paths: (seed & 1) != 0,
        allow_unknown_format: (seed & 2) != 0,
        trim_lines: (seed & 4) != 0,
        skip_empty_lines: (seed & 8) != 0,
        recover_best_effort: (seed & 16) != 0,
        max_line_len: ((seed as usize % (2 * 1024 * 1024)).max(128)),
    }
}

fn derive_normalize_options(seed: u64) -> NormalizeOptions {
    NormalizeOptions {
        slash_style: match seed % 3 {
            0 => SlashStyle::Preserve,
            1 => SlashStyle::Unix,
            _ => SlashStyle::Windows,
        },
        case_mode: match (seed >> 2) % 3 {
            0 => CaseMode::Preserve,
            1 => CaseMode::Lower,
            _ => CaseMode::Upper,
        },
        trim_whitespace: (seed & 32) != 0,
        collapse_repeated_separators: (seed & 64) != 0,
        remove_trailing_separator: (seed & 128) != 0,
        expand_home: None,
        resolve_dot_segments: (seed & 256) != 0,
        keep_root: (seed & 512) != 0,
    }
}

fn derive_validation_options(now: TimestampValue, seed: u64) -> ValidationOptions {
    ValidationOptions {
        require_absolute_paths: (seed & 1) != 0,
        allow_home_relative: (seed & 2) != 0,
        allow_missing_timestamp: (seed & 4) != 0,
        max_rank: ((seed % 10_000_000) as f64).max(1.0),
        max_path_depth: ((seed as usize % 512).max(1)),
        min_path_depth: (seed as usize) % 8,
        now,
        future_slack_seconds: (seed % 172_800).max(1),
    }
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





