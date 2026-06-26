use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use crate::history::normalizer::{
    PathNormalizer,
    path_similarity,
};
use crate::history::record::{
    HistoryRecord,
    RecordOrigin,
    TimestampValue,
    normalize_key,
    stable_record_id,
};
use crate::history::scoring::{
    HistoryScorer,
    pair_similarity_score,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DedupStrategy {
    ExactPath,
    NormalizedPath,
    LeafAndParent,
    SimilarPath,
    Aggressive,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MergePolicy {
    PreferRecent,
    PreferHighestRank,
    SumRanks,
    WeightedAverage,
    PreserveFirst,
    PreserveLast,
}

#[derive(Clone, Debug)]
pub struct DedupOptions {
    pub strategy: DedupStrategy,
    pub merge_policy: MergePolicy,
    pub similarity_threshold: f64,
    pub normalize_before_dedup: bool,
    pub preserve_origin_details: bool,
    pub now: TimestampValue,
}

impl DedupOptions {
    pub fn safe(now: TimestampValue) -> Self {
        Self {
            strategy: DedupStrategy::NormalizedPath,
            merge_policy: MergePolicy::PreferRecent,
            similarity_threshold: 1.0,
            normalize_before_dedup: true,
            preserve_origin_details: true,
            now,
        }
    }

    pub fn aggressive(now: TimestampValue) -> Self {
        Self {
            strategy: DedupStrategy::Aggressive,
            merge_policy: MergePolicy::WeightedAverage,
            similarity_threshold: 0.82,
            normalize_before_dedup: true,
            preserve_origin_details: true,
            now,
        }
    }
}

#[derive(Clone, Debug)]
pub struct DuplicateGroup {
    pub key: String,
    pub records: Vec<HistoryRecord<'static>>,
}

impl DuplicateGroup {
    pub fn new(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            records: Vec::new(),
        }
    }

    pub fn push(&mut self, record: HistoryRecord<'static>) {
        self.records.push(record);
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_duplicate(&self) -> bool {
        self.records.len() > 1
    }

    pub fn best_by_score(&self, now: TimestampValue) -> Option<HistoryRecord<'static>> {
        let scorer = HistoryScorer::balanced(now);

        self.records
            .iter()
            .cloned()
            .max_by(|a, b| {
                scorer
                    .score(a)
                    .partial_cmp(&scorer.score(b))
                    .unwrap_or(Ordering::Equal)
            })
    }

    pub fn newest(&self) -> Option<HistoryRecord<'static>> {
        self.records
            .iter()
            .cloned()
            .max_by_key(|record| record.last_accessed)
    }

    pub fn highest_ranked(&self) -> Option<HistoryRecord<'static>> {
        self.records
            .iter()
            .cloned()
            .max_by(|a, b| a.rank.partial_cmp(&b.rank).unwrap_or(Ordering::Equal))
    }

    pub fn origins(&self) -> HashSet<RecordOrigin> {
        self.records.iter().map(|record| record.origin).collect()
    }

    pub fn total_rank(&self) -> f64 {
        self.records
            .iter()
            .filter(|record| record.rank.is_finite() && record.rank > 0.0)
            .map(|record| record.rank)
            .sum()
    }

    pub fn newest_timestamp(&self) -> TimestampValue {
        self.records
            .iter()
            .map(|record| record.last_accessed)
            .max()
            .unwrap_or(0)
    }
}

#[derive(Clone, Debug, Default)]
pub struct DedupReport {
    pub input_records: usize,
    pub output_records: usize,
    pub duplicate_groups: usize,
    pub duplicate_records_removed: usize,
    pub exact_groups: usize,
    pub similar_groups: usize,
    pub merge_operations: usize,
}

impl DedupReport {
    pub fn reduction_ratio(&self) -> f64 {
        if self.input_records == 0 {
            0.0
        } else {
            self.duplicate_records_removed as f64 / self.input_records as f64
        }
    }

    pub fn retained_ratio(&self) -> f64 {
        if self.input_records == 0 {
            1.0
        } else {
            self.output_records as f64 / self.input_records as f64
        }
    }
}

#[derive(Clone, Debug)]
pub struct DedupResult {
    pub records: Vec<HistoryRecord<'static>>,
    pub groups: Vec<DuplicateGroup>,
    pub report: DedupReport,
}

impl DedupResult {
    pub fn is_reduced(&self) -> bool {
        self.report.output_records < self.report.input_records
    }

    pub fn duplicate_count(&self) -> usize {
        self.report.duplicate_records_removed
    }
}

pub struct Deduplicator {
    options: DedupOptions,
    normalizer: PathNormalizer,
}

impl Deduplicator {
    pub fn new(options: DedupOptions) -> Self {
        Self {
            options,
            normalizer: PathNormalizer::portable(),
        }
    }

    pub fn safe(now: TimestampValue) -> Self {
        Self::new(DedupOptions::safe(now))
    }

    pub fn aggressive(now: TimestampValue) -> Self {
        Self::new(DedupOptions::aggressive(now))
    }

    pub fn dedup(&self, records: Vec<HistoryRecord<'static>>) -> DedupResult {
        let input_records = records.len();

        let prepared = if self.options.normalize_before_dedup {
            records
                .iter()
                .map(|record| self.normalizer.normalize_record(record))
                .collect()
        } else {
            records
        };

        let groups = match self.options.strategy {
            DedupStrategy::ExactPath => self.group_exact(prepared),
            DedupStrategy::NormalizedPath => self.group_normalized(prepared),
            DedupStrategy::LeafAndParent => self.group_leaf_and_parent(prepared),
            DedupStrategy::SimilarPath => self.group_similar(prepared),
            DedupStrategy::Aggressive => self.group_aggressive(prepared),
        };

        let mut output = Vec::new();
        let mut duplicate_groups = 0;
        let mut duplicate_records_removed = 0;
        let mut merge_operations = 0;
        let mut exact_groups = 0;
        let mut similar_groups = 0;

        for group in &groups {
            if group.is_duplicate() {
                duplicate_groups += 1;
                duplicate_records_removed += group.len().saturating_sub(1);
                merge_operations += 1;

                if group.records.iter().all(|record| normalize_key(record.path.as_ref()) == group.key.as_str()) {
                    exact_groups += 1;
                } else {
                    similar_groups += 1;
                }
            }

            if let Some(merged) = self.merge_group(group) {
                output.push(merged);
            }
        }

        output.sort_by(|a, b| {
            b.last_accessed
                .cmp(&a.last_accessed)
                .then_with(|| b.rank.partial_cmp(&a.rank).unwrap_or(Ordering::Equal))
        });

        let report = DedupReport {
            input_records,
            output_records: output.len(),
            duplicate_groups,
            duplicate_records_removed,
            exact_groups,
            similar_groups,
            merge_operations,
        };

        DedupResult {
            records: output,
            groups,
            report,
        }
    }

    fn group_exact(&self, records: Vec<HistoryRecord<'static>>) -> Vec<DuplicateGroup> {
        let mut map: HashMap<String, DuplicateGroup> = HashMap::new();

        for record in records {
            let key = record.path.to_string();
            map.entry(key.clone())
                .or_insert_with(|| DuplicateGroup::new(key))
                .push(record);
        }

        map.into_values().collect()
    }

    fn group_normalized(&self, records: Vec<HistoryRecord<'static>>) -> Vec<DuplicateGroup> {
        let mut map: HashMap<String, DuplicateGroup> = HashMap::new();

        for record in records {
            let key = normalize_key(record.path.as_ref());
            map.entry(key.clone())
                .or_insert_with(|| DuplicateGroup::new(key))
                .push(record);
        }

        map.into_values().collect()
    }

    fn group_leaf_and_parent(&self, records: Vec<HistoryRecord<'static>>) -> Vec<DuplicateGroup> {
        let mut map: HashMap<String, DuplicateGroup> = HashMap::new();

        for record in records {
            let key = leaf_parent_key(record.path.as_ref());
            map.entry(key.clone())
                .or_insert_with(|| DuplicateGroup::new(key))
                .push(record);
        }

        map.into_values().collect()
    }

    fn group_similar(&self, records: Vec<HistoryRecord<'static>>) -> Vec<DuplicateGroup> {
        let mut groups: Vec<DuplicateGroup> = Vec::new();

        'record_loop: for record in records {
            for group in &mut groups {
                if group.records.iter().any(|existing| {
                    path_similarity(existing.path.as_ref(), record.path.as_ref()) >= self.options.similarity_threshold
                }) {
                    group.push(record);
                    continue 'record_loop;
                }
            }

            let key = normalize_key(record.path.as_ref());
            let mut group = DuplicateGroup::new(key);
            group.push(record);
            groups.push(group);
        }

        groups
    }

    fn group_aggressive(&self, records: Vec<HistoryRecord<'static>>) -> Vec<DuplicateGroup> {
        let normalized_groups = self.group_normalized(records);
        let flattened: Vec<HistoryRecord<'static>> = normalized_groups
            .into_iter()
            .filter_map(|group| self.merge_group(&group))
            .collect();

        self.group_similar(flattened)
    }

    fn merge_group(&self, group: &DuplicateGroup) -> Option<HistoryRecord<'static>> {
        match self.options.merge_policy {
            MergePolicy::PreferRecent => merge_prefer_recent(group),
            MergePolicy::PreferHighestRank => merge_prefer_highest_rank(group),
            MergePolicy::SumRanks => merge_sum_ranks(group),
            MergePolicy::WeightedAverage => merge_weighted_average(group, self.options.now),
            MergePolicy::PreserveFirst => group.records.first().cloned(),
            MergePolicy::PreserveLast => group.records.last().cloned(),
        }
    }
}

pub fn merge_prefer_recent(group: &DuplicateGroup) -> Option<HistoryRecord<'static>> {
    let mut record = group.newest()?;
    record.rank = group
        .records
        .iter()
        .map(|item| item.rank)
        .filter(|rank| rank.is_finite() && *rank >= 0.0)
        .fold(record.rank, f64::max);
    Some(record)
}

pub fn merge_prefer_highest_rank(group: &DuplicateGroup) -> Option<HistoryRecord<'static>> {
    let mut record = group.highest_ranked()?;
    record.last_accessed = group.newest_timestamp();
    Some(record)
}

pub fn merge_sum_ranks(group: &DuplicateGroup) -> Option<HistoryRecord<'static>> {
    let mut record = group.best_by_score(group.newest_timestamp())?;
    record.rank = group.total_rank();
    record.last_accessed = group.newest_timestamp();
    Some(record)
}

pub fn merge_weighted_average(group: &DuplicateGroup, now: TimestampValue) -> Option<HistoryRecord<'static>> {
    let scorer = HistoryScorer::balanced(now);
    let mut best = group.best_by_score(now)?;

    let mut weighted_rank = 0.0;
    let mut total_weight = 0.0;
    let mut newest = 0;

    for record in &group.records {
        let weight = scorer.score(record).max(0.01);
        weighted_rank += record.rank.max(0.0) * weight;
        total_weight += weight;
        newest = newest.max(record.last_accessed);
    }

    if total_weight > 0.0 {
        best.rank = weighted_rank / total_weight;
    }

    best.last_accessed = newest;
    Some(best)
}

pub fn leaf_parent_key(path: &str) -> String {
    let normalized = normalize_key(path);
    let pieces: Vec<&str> = normalized.split('/').filter(|part| !part.is_empty()).collect();

    if pieces.len() >= 2 {
        format!("{}/{}", pieces[pieces.len() - 2], pieces[pieces.len() - 1])
    } else {
        normalized
    }
}

pub fn duplicate_signature(records: &[HistoryRecord<'static>]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;

    for record in records {
        hash ^= stable_record_id(record);
        hash = hash.wrapping_mul(0x100000001b3);
    }

    hash
}

pub fn collect_duplicate_keys(records: &[HistoryRecord<'static>]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut duplicates = HashSet::new();

    for record in records {
        let key = normalize_key(record.path.as_ref());
        if !seen.insert(key.clone()) {
            duplicates.insert(key);
        }
    }

    let mut out: Vec<String> = duplicates.into_iter().collect();
    out.sort();
    out
}

pub fn estimate_duplicate_pressure(records: &[HistoryRecord<'static>]) -> f64 {
    if records.is_empty() {
        return 0.0;
    }

    let unique = records
        .iter()
        .map(|record| normalize_key(record.path.as_ref()))
        .collect::<HashSet<_>>()
        .len();

    1.0 - (unique as f64 / records.len() as f64)
}

pub fn find_near_duplicates(records: &[HistoryRecord<'static>], threshold: f64) -> Vec<(usize, usize, f64)> {
    let mut out = Vec::new();

    for i in 0..records.len() {
        for j in (i + 1)..records.len() {
            let score = pair_similarity_score(&records[i], &records[j]);
            if score >= threshold {
                out.push((i, j, score));
            }
        }
    }

    out.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(Ordering::Equal));
    out
}

pub fn explain_duplicate_group(group: &DuplicateGroup) -> Vec<String> {
    let mut lines = Vec::new();

    lines.push(format!("duplicate key: {}", group.key));
    lines.push(format!("records: {}", group.records.len()));
    lines.push(format!("origins: {:?}", group.origins()));
    lines.push(format!("total rank: {:.3}", group.total_rank()));
    lines.push(format!("newest timestamp: {}", group.newest_timestamp()));

    for record in &group.records {
        lines.push(format!(
            "- {} rank={:.3} time={} origin={}",
            record.path,
            record.rank,
            record.last_accessed,
            record.origin
        ));
    }

    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::record::{HistoryRecord, RecordOrigin};

    #[test]
    fn dedups_normalized_paths() {
        let records = vec![
            HistoryRecord::new("/TMP/Work", 1.0, 1, RecordOrigin::Z).into_owned(),
            HistoryRecord::new("/tmp/work/", 2.0, 2, RecordOrigin::Z).into_owned(),
        ];

        let result = Deduplicator::safe(3).dedup(records);
        assert_eq!(result.records.len(), 1);
    }

    #[test]
    fn finds_duplicate_keys() {
        let records = vec![
            HistoryRecord::new("/tmp/a", 1.0, 1, RecordOrigin::Z).into_owned(),
            HistoryRecord::new("/tmp/a", 2.0, 2, RecordOrigin::Z).into_owned(),
            HistoryRecord::new("/tmp/b", 3.0, 3, RecordOrigin::Z).into_owned(),
        ];

        let keys = collect_duplicate_keys(&records);
        assert_eq!(keys, vec!["/tmp/a"]);
    }
}



