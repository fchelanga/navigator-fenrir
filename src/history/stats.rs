use std::collections::{BTreeMap, HashMap};

use crate::history::record::{
    HistoryRecord,
    PathKind,
    RecordOrigin,
    TimestampValue,
    classify_path,
    path_depth,
};

#[derive(Clone, Debug, Default)]
pub struct NumericSummary {
    pub count: usize,
    pub min: f64,
    pub max: f64,
    pub sum: f64,
    pub mean: f64,
}

impl NumericSummary {
    pub fn from_values(values: &[f64]) -> Self {
        let clean: Vec<f64> = values.iter().copied().filter(|value| value.is_finite()).collect();

        if clean.is_empty() {
            return Self::default();
        }

        let count = clean.len();
        let min = clean.iter().copied().fold(f64::INFINITY, f64::min);
        let max = clean.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let sum: f64 = clean.iter().sum();
        let mean = sum / count as f64;

        Self { count, min, max, sum, mean }
    }

    pub fn range(&self) -> f64 {
        if self.count == 0 {
            0.0
        } else {
            self.max - self.min
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct TimeSummary {
    pub count: usize,
    pub oldest: TimestampValue,
    pub newest: TimestampValue,
    pub missing: usize,
}

impl TimeSummary {
    pub fn from_records(records: &[HistoryRecord<'static>]) -> Self {
        let mut count = 0;
        let mut oldest = u64::MAX;
        let mut newest = 0;
        let mut missing = 0;

        for record in records {
            if record.last_accessed == 0 {
                missing += 1;
                continue;
            }

            count += 1;
            oldest = oldest.min(record.last_accessed);
            newest = newest.max(record.last_accessed);
        }

        if count == 0 {
            oldest = 0;
        }

        Self { count, oldest, newest, missing }
    }

    pub fn span_seconds(&self) -> u64 {
        self.newest.saturating_sub(self.oldest)
    }

    pub fn missing_ratio(&self, total: usize) -> f64 {
        if total == 0 {
            0.0
        } else {
            self.missing as f64 / total as f64
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct PathStats {
    pub total: usize,
    pub absolute_unix: usize,
    pub absolute_windows: usize,
    pub relative: usize,
    pub home_relative: usize,
    pub empty: usize,
    pub unknown: usize,
    pub average_depth: f64,
    pub max_depth: usize,
    pub duplicate_leaf_names: usize,
}

impl PathStats {
    pub fn observe_kind(&mut self, kind: PathKind) {
        match kind {
            PathKind::AbsoluteUnix => self.absolute_unix += 1,
            PathKind::AbsoluteWindows => self.absolute_windows += 1,
            PathKind::Relative => self.relative += 1,
            PathKind::HomeRelative => self.home_relative += 1,
            PathKind::Empty => self.empty += 1,
            PathKind::Unknown => self.unknown += 1,
        }
    }

    pub fn absolute_ratio(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            (self.absolute_unix + self.absolute_windows) as f64 / self.total as f64
        }
    }

    pub fn relative_ratio(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            (self.relative + self.home_relative) as f64 / self.total as f64
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct OriginStats {
    pub counts: HashMap<String, usize>,
}

impl OriginStats {
    pub fn observe(&mut self, origin: RecordOrigin) {
        *self.counts.entry(origin.as_str().to_string()).or_insert(0) += 1;
    }

    pub fn count_for(&self, origin: RecordOrigin) -> usize {
        self.counts.get(origin.as_str()).copied().unwrap_or(0)
    }

    pub fn dominant_origin(&self) -> Option<(String, usize)> {
        self.counts
            .iter()
            .map(|(origin, count)| (origin.clone(), *count))
            .max_by_key(|(_, count)| *count)
    }

    pub fn unique_origins(&self) -> usize {
        self.counts.len()
    }
}

#[derive(Clone, Debug, Default)]
pub struct HistoryStats {
    pub total_records: usize,
    pub rank: NumericSummary,
    pub time: TimeSummary,
    pub path: PathStats,
    pub origins: OriginStats,
    pub depth_histogram: BTreeMap<usize, usize>,
    pub leaf_histogram: HashMap<String, usize>,
}

impl HistoryStats {
    pub fn from_records(records: &[HistoryRecord<'static>]) -> Self {
        let mut stats = Self {
            total_records: records.len(),
            rank: NumericSummary::from_values(
                &records.iter().map(|record| record.rank).collect::<Vec<_>>()
            ),
            time: TimeSummary::from_records(records),
            path: PathStats::default(),
            origins: OriginStats::default(),
            depth_histogram: BTreeMap::new(),
            leaf_histogram: HashMap::new(),
        };

        let mut depth_sum = 0usize;

        for record in records {
            stats.origins.observe(record.origin);

            let kind = classify_path(record.path.as_ref());
            stats.path.observe_kind(kind);
            stats.path.total += 1;

            let depth = path_depth(record.path.as_ref());
            depth_sum += depth;
            stats.path.max_depth = stats.path.max_depth.max(depth);
            *stats.depth_histogram.entry(depth).or_insert(0) += 1;

            if let Some(leaf) = leaf_name(record.path.as_ref()) {
                *stats.leaf_histogram.entry(leaf).or_insert(0) += 1;
            }
        }

        if stats.path.total > 0 {
            stats.path.average_depth = depth_sum as f64 / stats.path.total as f64;
        }

        stats.path.duplicate_leaf_names = stats
            .leaf_histogram
            .values()
            .filter(|count| **count > 1)
            .count();

        stats
    }

    pub fn is_empty(&self) -> bool {
        self.total_records == 0
    }

    pub fn quality_score(&self) -> f64 {
        if self.total_records == 0 {
            return 0.0;
        }

        let absolute = self.path.absolute_ratio();
        let timestamp = 1.0 - self.time.missing_ratio(self.total_records);
        let rank = if self.rank.count == self.total_records { 1.0 } else { 0.5 };
        let origins = (self.origins.unique_origins() as f64 / 3.0).min(1.0);
        let duplicates = 1.0 - (self.path.duplicate_leaf_names as f64 / self.total_records as f64).min(1.0);

        absolute * 0.30 + timestamp * 0.25 + rank * 0.20 + origins * 0.10 + duplicates * 0.15
    }

    pub fn top_leaf_names(&self, limit: usize) -> Vec<(String, usize)> {
        let mut items: Vec<(String, usize)> = self
            .leaf_histogram
            .iter()
            .map(|(leaf, count)| (leaf.clone(), *count))
            .collect();

        items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        items.truncate(limit);
        items
    }

    pub fn depth_percentile(&self, percentile: f64) -> Option<usize> {
        if self.total_records == 0 {
            return None;
        }

        let target = ((self.total_records as f64) * percentile.clamp(0.0, 1.0)).ceil() as usize;
        let mut seen = 0usize;

        for (depth, count) in &self.depth_histogram {
            seen += count;
            if seen >= target {
                return Some(*depth);
            }
        }

        self.depth_histogram.keys().next_back().copied()
    }

    pub fn summarize_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();

        lines.push(format!("records: {}", self.total_records));
        lines.push(format!("rank mean: {:.3}", self.rank.mean));
        lines.push(format!("rank range: {:.3}", self.rank.range()));
        lines.push(format!("timestamp coverage: {:.1}%", 100.0 * (1.0 - self.time.missing_ratio(self.total_records))));
        lines.push(format!("absolute path ratio: {:.1}%", 100.0 * self.path.absolute_ratio()));
        lines.push(format!("average depth: {:.2}", self.path.average_depth));
        lines.push(format!("max depth: {}", self.path.max_depth));
        lines.push(format!("unique origins: {}", self.origins.unique_origins()));
        lines.push(format!("quality score: {:.3}", self.quality_score()));

        if let Some((origin, count)) = self.origins.dominant_origin() {
            lines.push(format!("dominant origin: {origin} ({count})"));
        }

        lines
    }
}

pub struct StatsBuilder {
    records: Vec<HistoryRecord<'static>>,
}

impl StatsBuilder {
    pub fn new() -> Self {
        Self { records: Vec::new() }
    }

    pub fn push(&mut self, record: HistoryRecord<'static>) {
        self.records.push(record);
    }

    pub fn extend(&mut self, records: impl IntoIterator<Item = HistoryRecord<'static>>) {
        self.records.extend(records);
    }

    pub fn build(&self) -> HistoryStats {
        HistoryStats::from_records(&self.records)
    }

    pub fn clear(&mut self) {
        self.records.clear();
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

impl Default for StatsBuilder {
    fn default() -> Self {
        Self::new()
    }
}

pub fn leaf_name(path: &str) -> Option<String> {
    path.split(['/', '\\'])
        .filter(|part| !part.is_empty())
        .last()
        .map(|part| part.to_string())
}

pub fn bucket_timestamp(timestamp: TimestampValue, bucket_seconds: u64) -> TimestampValue {
    if bucket_seconds == 0 {
        timestamp
    } else {
        timestamp / bucket_seconds * bucket_seconds
    }
}

pub fn records_per_time_bucket(records: &[HistoryRecord<'static>], bucket_seconds: u64) -> BTreeMap<TimestampValue, usize> {
    let mut map = BTreeMap::new();

    for record in records {
        if record.last_accessed == 0 {
            continue;
        }

        let bucket = bucket_timestamp(record.last_accessed, bucket_seconds);
        *map.entry(bucket).or_insert(0) += 1;
    }

    map
}

pub fn rank_distribution(records: &[HistoryRecord<'static>], buckets: usize) -> Vec<(f64, f64, usize)> {
    if records.is_empty() || buckets == 0 {
        return Vec::new();
    }

    let ranks: Vec<f64> = records
        .iter()
        .map(|record| record.rank)
        .filter(|rank| rank.is_finite())
        .collect();

    if ranks.is_empty() {
        return Vec::new();
    }

    let min = ranks.iter().copied().fold(f64::INFINITY, f64::min);
    let max = ranks.iter().copied().fold(f64::NEG_INFINITY, f64::max);

    if (max - min).abs() < f64::EPSILON {
        return vec![(min, max, ranks.len())];
    }

    let width = (max - min) / buckets as f64;
    let mut counts = vec![0usize; buckets];

    for rank in ranks {
        let mut index = ((rank - min) / width).floor() as usize;
        if index >= buckets {
            index = buckets - 1;
        }
        counts[index] += 1;
    }

    counts
        .into_iter()
        .enumerate()
        .map(|(index, count)| {
            let start = min + index as f64 * width;
            let end = if index + 1 == buckets { max } else { start + width };
            (start, end, count)
        })
        .collect()
}

pub fn origin_percentages(stats: &HistoryStats) -> Vec<(String, f64)> {
    if stats.total_records == 0 {
        return Vec::new();
    }

    let mut out: Vec<(String, f64)> = stats
        .origins
        .counts
        .iter()
        .map(|(origin, count)| (origin.clone(), *count as f64 / stats.total_records as f64))
        .collect();

    out.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::record::{HistoryRecord, RecordOrigin};

    #[test]
    fn builds_stats() {
        let records = vec![
            HistoryRecord::new("/home/me/a", 1.0, 10, RecordOrigin::Z).into_owned(),
            HistoryRecord::new("/home/me/b", 2.0, 20, RecordOrigin::Autojump).into_owned(),
        ];

        let stats = HistoryStats::from_records(&records);
        assert_eq!(stats.total_records, 2);
        assert!(stats.quality_score() > 0.0);
    }

    #[test]
    fn computes_distribution() {
        let records = vec![
            HistoryRecord::new("/a", 1.0, 1, RecordOrigin::Z).into_owned(),
            HistoryRecord::new("/b", 2.0, 1, RecordOrigin::Z).into_owned(),
            HistoryRecord::new("/c", 3.0, 1, RecordOrigin::Z).into_owned(),
        ];

        let dist = rank_distribution(&records, 2);
        assert_eq!(dist.len(), 2);
    }
}


