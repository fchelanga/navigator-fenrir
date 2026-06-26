use std::collections::{BTreeMap, HashMap, HashSet};

use crate::history::audit::{AuditReport, audit_records};
use crate::history::dedup::{collect_duplicate_keys, estimate_duplicate_pressure};
use crate::history::filter::{FilterPlan, FilterRule};
use crate::history::index::{HistoryIndex, IndexDiagnostics};
use crate::history::normalizer::{path_similarity, PathNormalizer};
use crate::history::query::{QueryEngine, QueryOptions};
use crate::history::record::{
    HistoryRecord,
    RecordOrigin,
    TimestampValue,
    classify_path,
    normalize_key,
    path_depth,
};
use crate::history::scoring::{HistoryScorer, rank_records};
use crate::history::stats::{HistoryStats, origin_percentages};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HealthLevel {
    Excellent,
    Good,
    Fair,
    Poor,
    Critical,
}

impl HealthLevel {
    pub fn from_score(score: f64) -> Self {
        if score >= 0.90 {
            HealthLevel::Excellent
        } else if score >= 0.75 {
            HealthLevel::Good
        } else if score >= 0.55 {
            HealthLevel::Fair
        } else if score >= 0.30 {
            HealthLevel::Poor
        } else {
            HealthLevel::Critical
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            HealthLevel::Excellent => "excellent",
            HealthLevel::Good => "good",
            HealthLevel::Fair => "fair",
            HealthLevel::Poor => "poor",
            HealthLevel::Critical => "critical",
        }
    }
}

#[derive(Clone, Debug)]
pub struct HealthComponent {
    pub name: String,
    pub score: f64,
    pub weight: f64,
    pub explanation: String,
}

impl HealthComponent {
    pub fn weighted_score(&self) -> f64 {
        self.score * self.weight
    }

    pub fn line(&self) -> String {
        format!(
            "{} score={:.3} weight={:.3}: {}",
            self.name,
            self.score,
            self.weight,
            self.explanation
        )
    }
}

#[derive(Clone, Debug)]
pub struct HealthReport {
    pub level: HealthLevel,
    pub score: f64,
    pub components: Vec<HealthComponent>,
    pub warnings: Vec<String>,
    pub recommendations: Vec<String>,
}

impl HealthReport {
    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();

        lines.push(format!("health={}", self.level.as_str()));
        lines.push(format!("score={:.3}", self.score));

        for component in &self.components {
            lines.push(component.line());
        }

        for warning in &self.warnings {
            lines.push(format!("warning: {warning}"));
        }

        for recommendation in &self.recommendations {
            lines.push(format!("recommendation: {recommendation}"));
        }

        lines
    }
}

#[derive(Clone, Debug)]
pub struct AnalysisOptions {
    pub now: TimestampValue,
    pub top_limit: usize,
    pub stale_after_days: u64,
    pub low_rank_threshold: f64,
    pub high_duplicate_threshold: f64,
    pub min_timestamp_coverage: f64,
}

impl AnalysisOptions {
    pub fn standard(now: TimestampValue) -> Self {
        Self {
            now,
            top_limit: 25,
            stale_after_days: 365,
            low_rank_threshold: 1.0,
            high_duplicate_threshold: 0.25,
            min_timestamp_coverage: 0.40,
        }
    }

    pub fn strict(now: TimestampValue) -> Self {
        Self {
            now,
            top_limit: 50,
            stale_after_days: 180,
            low_rank_threshold: 5.0,
            high_duplicate_threshold: 0.10,
            min_timestamp_coverage: 0.70,
        }
    }
}

#[derive(Clone, Debug)]
pub struct DirectoryCluster {
    pub root: String,
    pub records: Vec<HistoryRecord<'static>>,
    pub total_rank: f64,
    pub newest_access: TimestampValue,
    pub average_depth: f64,
}

impl DirectoryCluster {
    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn score(&self, now: TimestampValue) -> f64 {
        let age = if self.newest_access == 0 || now <= self.newest_access {
            0.0
        } else {
            (now - self.newest_access) as f64 / 86_400.0
        };

        let recency = 1.0 / (1.0 + age / 90.0);
        let size = (self.records.len() as f64).ln_1p() / 5.0;
        let rank = self.total_rank.ln_1p() / 10.0;

        (recency * 0.40 + size * 0.30 + rank * 0.30).clamp(0.0, 1.0)
    }

    pub fn line(&self, now: TimestampValue) -> String {
        format!(
            "{} records={} rank={:.3} newest={} depth={:.2} score={:.3}",
            self.root,
            self.records.len(),
            self.total_rank,
            self.newest_access,
            self.average_depth,
            self.score(now)
        )
    }
}

#[derive(Clone, Debug)]
pub struct AnalysisReport {
    pub stats: HistoryStats,
    pub health: HealthReport,
    pub audit: AuditReport,
    pub index: IndexDiagnostics,
    pub duplicate_keys: Vec<String>,
    pub clusters: Vec<DirectoryCluster>,
    pub stale_records: Vec<HistoryRecord<'static>>,
    pub low_rank_records: Vec<HistoryRecord<'static>>,
    pub suggested_filters: Vec<FilterPlan>,
}

impl AnalysisReport {
    pub fn summary_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();

        lines.extend(self.health.lines());
        lines.push(format!("records={}", self.stats.total_records));
        lines.push(format!("duplicates={}", self.duplicate_keys.len()));
        lines.push(format!("clusters={}", self.clusters.len()));
        lines.push(format!("stale_records={}", self.stale_records.len()));
        lines.push(format!("low_rank_records={}", self.low_rank_records.len()));
        lines.push(format!("index_keys={}", self.index.unique_key_count));

        for cluster in self.clusters.iter().take(10) {
            lines.push(format!("cluster: {}", cluster.line(self.audit.record_count as u64)));
        }

        lines
    }

    pub fn has_concerns(&self) -> bool {
        self.health.level == HealthLevel::Poor
            || self.health.level == HealthLevel::Critical
            || !self.audit.findings.is_empty()
            || !self.duplicate_keys.is_empty()
    }
}

pub struct HistoryAnalyzer {
    options: AnalysisOptions,
}

impl HistoryAnalyzer {
    pub fn new(options: AnalysisOptions) -> Self {
        Self { options }
    }

    pub fn standard(now: TimestampValue) -> Self {
        Self::new(AnalysisOptions::standard(now))
    }

    pub fn analyze(&self, records: &[HistoryRecord<'static>]) -> AnalysisReport {
        let stats = HistoryStats::from_records(records);
        let audit = audit_records(records, self.options.now);
        let index = IndexDiagnostics::from_index(&HistoryIndex::from_records(records.to_vec()));
        let duplicate_keys = collect_duplicate_keys(records);
        let clusters = cluster_records(records, self.options.now, self.options.top_limit);
        let stale_records = stale_records(records, self.options.now, self.options.stale_after_days);
        let low_rank_records = low_rank_records(records, self.options.low_rank_threshold);
        let health = self.health_report(records, &stats, &audit, &index, &duplicate_keys);
        let suggested_filters = self.suggest_filters(records, &stats);

        AnalysisReport {
            stats,
            health,
            audit,
            index,
            duplicate_keys,
            clusters,
            stale_records,
            low_rank_records,
            suggested_filters,
        }
    }

    fn health_report(
        &self,
        records: &[HistoryRecord<'static>],
        stats: &HistoryStats,
        audit: &AuditReport,
        index: &IndexDiagnostics,
        duplicate_keys: &[String],
    ) -> HealthReport {
        let duplicate_pressure = estimate_duplicate_pressure(records);
        let timestamp_coverage = 1.0 - stats.time.missing_ratio(stats.total_records);
        let path_quality = stats.path.absolute_ratio();
        let audit_quality = audit.quality_score;
        let index_quality = if index.record_count == 0 {
            0.0
        } else if index.average_keys_per_record >= 3.0 {
            1.0
        } else {
            index.average_keys_per_record / 3.0
        };

        let duplicate_score = (1.0 - duplicate_pressure).clamp(0.0, 1.0);

        let components = vec![
            HealthComponent {
                name: "path_quality".to_string(),
                score: path_quality,
                weight: 0.20,
                explanation: "share of records with absolute paths".to_string(),
            },
            HealthComponent {
                name: "timestamp_coverage".to_string(),
                score: timestamp_coverage,
                weight: 0.20,
                explanation: "share of records with usable access timestamps".to_string(),
            },
            HealthComponent {
                name: "duplicate_quality".to_string(),
                score: duplicate_score,
                weight: 0.20,
                explanation: "penalty for repeated normalized paths".to_string(),
            },
            HealthComponent {
                name: "audit_quality".to_string(),
                score: audit_quality,
                weight: 0.25,
                explanation: "aggregate audit score".to_string(),
            },
            HealthComponent {
                name: "index_quality".to_string(),
                score: index_quality,
                weight: 0.15,
                explanation: "index richness and searchability".to_string(),
            },
        ];

        let score: f64 = components.iter().map(HealthComponent::weighted_score).sum();
        let level = HealthLevel::from_score(score);
        let mut warnings = Vec::new();
        let mut recommendations = Vec::new();

        if duplicate_pressure > self.options.high_duplicate_threshold {
            warnings.push(format!("duplicate pressure is {:.1}%", duplicate_pressure * 100.0));
            recommendations.push("run safe deduplication before exporting records".to_string());
        }

        if timestamp_coverage < self.options.min_timestamp_coverage {
            warnings.push(format!("timestamp coverage is only {:.1}%", timestamp_coverage * 100.0));
            recommendations.push("prefer sources that include last-accessed timestamps".to_string());
        }

        if !duplicate_keys.is_empty() {
            recommendations.push(format!("inspect {} duplicate normalized path key(s)", duplicate_keys.len()));
        }

        if stats.path.absolute_ratio() < 0.50 {
            recommendations.push("normalize or resolve relative paths before ranking".to_string());
        }

        if audit.high_count() > 0 {
            warnings.push(format!("{} high-severity audit finding(s)", audit.high_count()));
            recommendations.push("remove records with unsafe path shapes before import".to_string());
        }

        if recommendations.is_empty() {
            recommendations.push("dataset is healthy enough for import and search".to_string());
        }

        HealthReport {
            level,
            score,
            components,
            warnings,
            recommendations,
        }
    }

    fn suggest_filters(&self, records: &[HistoryRecord<'static>], stats: &HistoryStats) -> Vec<FilterPlan> {
        let mut plans = Vec::new();

        if stats.time.missing_ratio(stats.total_records) < 0.50 {
            plans.push(FilterPlan::all(vec![FilterRule::HasTimestamp]));
        }

        if stats.rank.mean > self.options.low_rank_threshold {
            plans.push(FilterPlan::all(vec![FilterRule::MinRank(self.options.low_rank_threshold)]));
        }

        if records.iter().any(|record| classify_path(record.path.as_ref()).is_absolute()) {
            plans.push(FilterPlan::all(vec![FilterRule::AbsoluteOnly]));
        }

        plans.push(FilterPlan::all(vec![
            FilterRule::Importable { now: self.options.now },
            FilterRule::MaxDepth(128),
        ]));

        plans
    }
}

pub fn cluster_records(records: &[HistoryRecord<'static>], now: TimestampValue, limit: usize) -> Vec<DirectoryCluster> {
    let mut map: HashMap<String, Vec<HistoryRecord<'static>>> = HashMap::new();

    for record in records {
        let root = cluster_root(record.path.as_ref());
        map.entry(root).or_default().push(record.clone());
    }

    let mut clusters: Vec<DirectoryCluster> = map
        .into_iter()
        .map(|(root, records)| {
            let total_rank = records
                .iter()
                .filter(|record| record.rank.is_finite())
                .map(|record| record.rank.max(0.0))
                .sum();

            let newest_access = records
                .iter()
                .map(|record| record.last_accessed)
                .max()
                .unwrap_or(0);

            let depth_sum: usize = records.iter().map(|record| path_depth(record.path.as_ref())).sum();
            let average_depth = if records.is_empty() {
                0.0
            } else {
                depth_sum as f64 / records.len() as f64
            };

            DirectoryCluster {
                root,
                records,
                total_rank,
                newest_access,
                average_depth,
            }
        })
        .collect();

    clusters.sort_by(|a, b| {
        b.score(now)
            .partial_cmp(&a.score(now))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.records.len().cmp(&a.records.len()))
    });

    clusters.truncate(limit);
    clusters
}

pub fn cluster_root(path: &str) -> String {
    let parts: Vec<&str> = path.split(['/', '\\']).filter(|part| !part.is_empty()).collect();

    if path.starts_with('/') {
        if parts.len() >= 2 {
            format!("/{}/{}", parts[0], parts[1])
        } else if parts.len() == 1 {
            format!("/{}", parts[0])
        } else {
            "/".to_string()
        }
    } else if path.len() >= 3 && path.as_bytes()[1] == b':' {
        if parts.len() >= 2 {
            format!("{}/{}", parts[0], parts[1])
        } else {
            parts.first().copied().unwrap_or(path).to_string()
        }
    } else if parts.len() >= 2 {
        format!("{}/{}", parts[0], parts[1])
    } else {
        parts.first().copied().unwrap_or(path).to_string()
    }
}

pub fn stale_records(records: &[HistoryRecord<'static>], now: TimestampValue, days: u64) -> Vec<HistoryRecord<'static>> {
    let cutoff = now.saturating_sub(days.saturating_mul(86_400));

    records
        .iter()
        .filter(|record| record.last_accessed > 0 && record.last_accessed < cutoff)
        .cloned()
        .collect()
}

pub fn low_rank_records(records: &[HistoryRecord<'static>], threshold: f64) -> Vec<HistoryRecord<'static>> {
    records
        .iter()
        .filter(|record| record.rank.is_finite() && record.rank < threshold)
        .cloned()
        .collect()
}

pub fn origin_matrix(records: &[HistoryRecord<'static>]) -> BTreeMap<String, BTreeMap<String, usize>> {
    let mut matrix = BTreeMap::new();

    for record in records {
        let origin = record.origin.as_str().to_string();
        let kind = format!("{:?}", classify_path(record.path.as_ref()));
        *matrix.entry(origin).or_insert_with(BTreeMap::new).entry(kind).or_insert(0) += 1;
    }

    matrix
}

pub fn compare_record_sets(
    left: &[HistoryRecord<'static>],
    right: &[HistoryRecord<'static>],
) -> Vec<String> {
    let left_keys: HashSet<String> = left.iter().map(|record| normalize_key(record.path.as_ref())).collect();
    let right_keys: HashSet<String> = right.iter().map(|record| normalize_key(record.path.as_ref())).collect();

    let added = right_keys.difference(&left_keys).count();
    let removed = left_keys.difference(&right_keys).count();
    let shared = left_keys.intersection(&right_keys).count();

    vec![
        format!("left_records={}", left.len()),
        format!("right_records={}", right.len()),
        format!("shared_keys={shared}"),
        format!("added_keys={added}"),
        format!("removed_keys={removed}"),
    ]
}

pub fn recommend_roots(records: &[HistoryRecord<'static>], now: TimestampValue, limit: usize) -> Vec<String> {
    cluster_records(records, now, limit)
        .into_iter()
        .map(|cluster| cluster.root)
        .collect()
}

pub fn recommend_queries(records: &[HistoryRecord<'static>], limit: usize) -> Vec<String> {
    let mut leaf_counts = HashMap::new();

    for record in records {
        for part in record.path.split(['/', '\\']).filter(|part| part.len() >= 3) {
            *leaf_counts.entry(part.to_ascii_lowercase()).or_insert(0usize) += 1;
        }
    }

    let mut items: Vec<(String, usize)> = leaf_counts.into_iter().collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    items.truncate(limit);
    items.into_iter().map(|(term, _)| term).collect()
}

pub fn query_recall_probe(records: &[HistoryRecord<'static>], now: TimestampValue) -> Vec<String> {
    let queries = recommend_queries(records, 10);
    let engine = QueryEngine::new(QueryOptions::interactive(now));
    let mut lines = Vec::new();

    for query in queries {
        let results = engine.search(records, &query);
        lines.push(format!("query={query} results={}", results.len()));
    }

    lines
}

pub fn analyze_search_quality(records: &[HistoryRecord<'static>], now: TimestampValue) -> Vec<String> {
    let scorer = HistoryScorer::balanced(now);
    let ranked = rank_records(records, now);
    let mut lines = Vec::new();

    lines.push(format!("ranked_records={}", ranked.len()));

    for item in ranked.iter().take(10) {
        lines.push(format!(
            "top score={:.3} path={} rank={:.3}",
            item.score,
            item.record.path,
            item.record.rank
        ));
    }

    let roots = recommend_roots(records, now, 5);
    for root in roots {
        let root_records: Vec<HistoryRecord<'static>> = records
            .iter()
            .filter(|record| record.path.starts_with(&root))
            .cloned()
            .collect();

        let root_score = root_records
            .iter()
            .map(|record| scorer.score(record))
            .fold(0.0, f64::max);

        lines.push(format!("root={root} best_score={root_score:.3}"));
    }

    lines
}

pub fn find_similar_roots(records: &[HistoryRecord<'static>], threshold: f64) -> Vec<(String, String, f64)> {
    let roots = recommend_roots(records, 0, 100);
    let mut out = Vec::new();

    for i in 0..roots.len() {
        for j in (i + 1)..roots.len() {
            let score = path_similarity(&roots[i], &roots[j]);
            if score >= threshold {
                out.push((roots[i].clone(), roots[j].clone(), score));
            }
        }
    }

    out.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
    out
}

pub fn dataset_fingerprint(records: &[HistoryRecord<'static>]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;

    for record in records {
        for byte in normalize_key(record.path.as_ref()).bytes() {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }

        hash ^= record.rank.to_bits();
        hash = hash.rotate_left(9);
        hash ^= record.last_accessed;
        hash = hash.rotate_left(13);
    }

    hash
}

pub fn rebalance_ranks(records: &[HistoryRecord<'static>]) -> Vec<HistoryRecord<'static>> {
    if records.is_empty() {
        return Vec::new();
    }

    let max_rank = records
        .iter()
        .map(|record| record.rank)
        .filter(|rank| rank.is_finite())
        .fold(0.0, f64::max);

    if max_rank <= 0.0 {
        return records.to_vec();
    }

    records
        .iter()
        .cloned()
        .map(|mut record| {
            record.rank = (record.rank / max_rank * 100.0).clamp(0.0, 100.0);
            record
        })
        .collect()
}

pub fn normalize_for_analysis(records: &[HistoryRecord<'static>]) -> Vec<HistoryRecord<'static>> {
    let normalizer = PathNormalizer::portable();

    records
        .iter()
        .map(|record| normalizer.normalize_record(record))
        .collect()
}

pub fn full_analysis_lines(records: &[HistoryRecord<'static>], now: TimestampValue) -> Vec<String> {
    let analyzer = HistoryAnalyzer::standard(now);
    let normalized = normalize_for_analysis(records);
    let report = analyzer.analyze(&normalized);
    let mut lines = report.summary_lines();

    lines.push(format!("fingerprint={:016x}", dataset_fingerprint(&normalized)));

    for line in query_recall_probe(&normalized, now) {
        lines.push(format!("recall {line}"));
    }

    for line in analyze_search_quality(&normalized, now) {
        lines.push(format!("search {line}"));
    }

    for (origin, percentage) in origin_percentages(&report.stats) {
        lines.push(format!("origin {origin} {:.1}%", percentage * 100.0));
    }

    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_analysis_report() {
        let records = vec![
            HistoryRecord::new("/home/me/project", 10.0, 1_700_000_000, RecordOrigin::Z).into_owned(),
            HistoryRecord::new("/tmp/cache", 1.0, 1_600_000_000, RecordOrigin::Manual).into_owned(),
        ];

        let report = HistoryAnalyzer::standard(1_800_000_000).analyze(&records);
        assert_eq!(report.stats.total_records, 2);
        assert!(!report.health.recommendations.is_empty());
    }

    #[test]
    fn computes_cluster_root() {
        assert_eq!(cluster_root("/home/me/project"), "/home/me");
        assert_eq!(cluster_root("relative/path/item"), "relative/path");
    }

    #[test]
    fn creates_fingerprint() {
        let records = vec![HistoryRecord::new("/a", 1.0, 1, RecordOrigin::Manual).into_owned()];
        assert_ne!(dataset_fingerprint(&records), 0);
    }

    #[test]
    fn compares_sets() {
        let left = vec![HistoryRecord::new("/a", 1.0, 1, RecordOrigin::Manual).into_owned()];
        let right = vec![
            HistoryRecord::new("/a", 1.0, 1, RecordOrigin::Manual).into_owned(),
            HistoryRecord::new("/b", 1.0, 1, RecordOrigin::Manual).into_owned(),
        ];

        let lines = compare_record_sets(&left, &right);
        assert!(lines.iter().any(|line| line.contains("added_keys=1")));
    }
}


