use std::cmp::Ordering;

use crate::history::normalizer::path_similarity;
use crate::history::record::{HistoryRecord, PathKind, RecordOrigin, TimestampValue, path_depth};
use crate::history::validator::validation_score_for_record;

#[derive(Clone, Copy, Debug)]
pub struct ScoreWeights {
    pub rank: f64,
    pub recency: f64,
    pub depth: f64,
    pub validation: f64,
    pub origin: f64,
    pub path_quality: f64,
}

impl ScoreWeights {
    pub fn balanced() -> Self {
        Self {
            rank: 0.35,
            recency: 0.25,
            depth: 0.10,
            validation: 0.15,
            origin: 0.10,
            path_quality: 0.05,
        }
    }

    pub fn rank_heavy() -> Self {
        Self {
            rank: 0.55,
            recency: 0.15,
            depth: 0.05,
            validation: 0.10,
            origin: 0.10,
            path_quality: 0.05,
        }
    }

    pub fn recency_heavy() -> Self {
        Self {
            rank: 0.20,
            recency: 0.45,
            depth: 0.05,
            validation: 0.15,
            origin: 0.10,
            path_quality: 0.05,
        }
    }

    pub fn normalize(self) -> Self {
        let total = self.rank
            + self.recency
            + self.depth
            + self.validation
            + self.origin
            + self.path_quality;

        if total <= 0.0 {
            return Self::balanced();
        }

        Self {
            rank: self.rank / total,
            recency: self.recency / total,
            depth: self.depth / total,
            validation: self.validation / total,
            origin: self.origin / total,
            path_quality: self.path_quality / total,
        }
    }
}

impl Default for ScoreWeights {
    fn default() -> Self {
        Self::balanced()
    }
}

#[derive(Clone, Debug)]
pub struct ScoreBreakdown {
    pub rank_component: f64,
    pub recency_component: f64,
    pub depth_component: f64,
    pub validation_component: f64,
    pub origin_component: f64,
    pub path_quality_component: f64,
    pub final_score: f64,
}

impl ScoreBreakdown {
    pub fn as_pairs(&self) -> Vec<(&'static str, f64)> {
        vec![
            ("rank", self.rank_component),
            ("recency", self.recency_component),
            ("depth", self.depth_component),
            ("validation", self.validation_component),
            ("origin", self.origin_component),
            ("path_quality", self.path_quality_component),
            ("final", self.final_score),
        ]
    }
}

pub struct HistoryScorer {
    pub now: TimestampValue,
    pub weights: ScoreWeights,
}

impl HistoryScorer {
    pub fn new(now: TimestampValue, weights: ScoreWeights) -> Self {
        Self { now, weights: weights.normalize() }
    }

    pub fn balanced(now: TimestampValue) -> Self {
        Self::new(now, ScoreWeights::balanced())
    }

    pub fn score(&self, record: &HistoryRecord<'_>) -> f64 {
        self.breakdown(record).final_score
    }

    pub fn breakdown(&self, record: &HistoryRecord<'_>) -> ScoreBreakdown {
        let rank = rank_score(record.rank);
        let recency = recency_score(record.last_accessed, self.now);
        let depth = depth_score(record.path.as_ref());
        let validation = validation_score_for_record(record, self.now);
        let origin = origin_score(record.origin);
        let quality = path_quality_score(record);

        let final_score = rank * self.weights.rank
            + recency * self.weights.recency
            + depth * self.weights.depth
            + validation * self.weights.validation
            + origin * self.weights.origin
            + quality * self.weights.path_quality;

        ScoreBreakdown {
            rank_component: rank,
            recency_component: recency,
            depth_component: depth,
            validation_component: validation,
            origin_component: origin,
            path_quality_component: quality,
            final_score,
        }
    }

    pub fn sort_records(&self, records: &mut [HistoryRecord<'static>]) {
        records.sort_by(|a, b| {
            self.score(b)
                .partial_cmp(&self.score(a))
                .unwrap_or(Ordering::Equal)
                .then_with(|| b.last_accessed.cmp(&a.last_accessed))
        });
    }

    pub fn top_n(
        &self,
        records: &[HistoryRecord<'static>],
        n: usize,
    ) -> Vec<HistoryRecord<'static>> {
        let mut out = records.to_vec();
        self.sort_records(&mut out);
        out.truncate(n);
        out
    }

    pub fn score_with_query(&self, record: &HistoryRecord<'_>, query: &str) -> f64 {
        let base = self.score(record);
        let query_boost = query_path_score(record.path.as_ref(), query);
        base * 0.70 + query_boost * 0.30
    }

    pub fn sort_records_for_query(&self, records: &mut [HistoryRecord<'static>], query: &str) {
        records.sort_by(|a, b| {
            self.score_with_query(b, query)
                .partial_cmp(&self.score_with_query(a, query))
                .unwrap_or(Ordering::Equal)
        });
    }
}

pub fn rank_score(rank: f64) -> f64 {
    if !rank.is_finite() || rank <= 0.0 {
        return 0.0;
    }

    let compressed = rank.ln_1p();
    (compressed / 10.0).clamp(0.0, 1.0)
}

pub fn recency_score(last_accessed: TimestampValue, now: TimestampValue) -> f64 {
    if last_accessed == 0 {
        return 0.25;
    }

    if now == 0 || last_accessed >= now {
        return 1.0;
    }

    let age_seconds = now - last_accessed;
    let age_days = age_seconds as f64 / 86_400.0;

    if age_days <= 1.0 {
        1.0
    } else if age_days <= 7.0 {
        0.90
    } else if age_days <= 30.0 {
        0.75
    } else if age_days <= 180.0 {
        0.50
    } else if age_days <= 365.0 {
        0.30
    } else {
        0.15
    }
}

pub fn depth_score(path: &str) -> f64 {
    let depth = path_depth(path);

    match depth {
        0 => 0.0,
        1 => 0.25,
        2 => 0.55,
        3..=6 => 1.0,
        7..=10 => 0.85,
        11..=20 => 0.60,
        _ => 0.35,
    }
}

pub fn origin_score(origin: RecordOrigin) -> f64 {
    match origin {
        RecordOrigin::Z => 0.95,
        RecordOrigin::Autojump => 0.80,
        RecordOrigin::Fasd => 0.85,
        RecordOrigin::ZLua => 0.90,
        RecordOrigin::ZshZ => 0.90,
        RecordOrigin::Atuin => 0.75,
        RecordOrigin::Manual => 0.65,
        RecordOrigin::Unknown => 0.30,
    }
}

pub fn path_quality_score(record: &HistoryRecord<'_>) -> f64 {
    match record.path_kind() {
        PathKind::AbsoluteUnix | PathKind::AbsoluteWindows => 1.0,
        PathKind::HomeRelative => 0.85,
        PathKind::Relative => 0.60,
        PathKind::Unknown => 0.25,
        PathKind::Empty => 0.0,
    }
}

pub fn query_path_score(path: &str, query: &str) -> f64 {
    let path_lower = path.to_ascii_lowercase();
    let query_lower = query.to_ascii_lowercase();
    let query = query_lower.trim();

    if query.is_empty() {
        return 0.0;
    }

    if path_lower == query {
        return 1.0;
    }

    if path_lower.ends_with(query) {
        return 0.95;
    }

    if path_lower.contains(query) {
        return 0.75;
    }

    let pieces: Vec<&str> = query.split_whitespace().collect();

    if pieces.is_empty() {
        return 0.0;
    }

    let matched = pieces.iter().filter(|piece| path_lower.contains(**piece)).count();

    if matched == pieces.len() {
        0.70
    } else if matched > 0 {
        0.35 * matched as f64 / pieces.len() as f64
    } else {
        fuzzy_subsequence_score(&path_lower, query)
    }
}

pub fn fuzzy_subsequence_score(candidate: &str, query: &str) -> f64 {
    if query.is_empty() {
        return 0.0;
    }

    let mut score = 0.0;
    let mut query_chars = query.chars();
    let mut current = query_chars.next();
    let mut matched_all = false;

    for c in candidate.chars() {
        if Some(c) == current {
            score += 1.0;
            current = query_chars.next();
            if current.is_none() {
                matched_all = true;
                break;
            }
        }
    }

    if matched_all { score / query.chars().count() as f64 } else { 0.0 }
}

pub fn combined_record_score(
    record: &HistoryRecord<'_>,
    now: TimestampValue,
    query: Option<&str>,
) -> f64 {
    let scorer = HistoryScorer::balanced(now);

    match query {
        Some(query) => scorer.score_with_query(record, query),
        None => scorer.score(record),
    }
}

pub fn pair_similarity_score(left: &HistoryRecord<'_>, right: &HistoryRecord<'_>) -> f64 {
    let path = path_similarity(left.path.as_ref(), right.path.as_ref());
    let rank = if left.rank == right.rank {
        1.0
    } else {
        let max = left.rank.max(right.rank).max(1.0);
        let diff = (left.rank - right.rank).abs();
        1.0 - (diff / max).clamp(0.0, 1.0)
    };

    let time = if left.last_accessed == right.last_accessed {
        1.0
    } else {
        let max = left.last_accessed.max(right.last_accessed).max(1);
        let diff = left.last_accessed.abs_diff(right.last_accessed);
        1.0 - (diff as f64 / max as f64).clamp(0.0, 1.0)
    };

    path * 0.70 + rank * 0.15 + time * 0.15
}

#[derive(Clone, Debug)]
pub struct RankedRecord {
    pub record: HistoryRecord<'static>,
    pub score: f64,
    pub breakdown: ScoreBreakdown,
}

pub fn rank_records(records: &[HistoryRecord<'static>], now: TimestampValue) -> Vec<RankedRecord> {
    let scorer = HistoryScorer::balanced(now);

    let mut ranked: Vec<RankedRecord> = records
        .iter()
        .cloned()
        .map(|record| {
            let breakdown = scorer.breakdown(&record);
            RankedRecord { score: breakdown.final_score, breakdown, record }
        })
        .collect();

    ranked.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(Ordering::Equal));
    ranked
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::record::{HistoryRecord, RecordOrigin};

    #[test]
    fn scores_rank() {
        assert_eq!(rank_score(-1.0), 0.0);
        assert!(rank_score(10.0) > rank_score(1.0));
    }

    #[test]
    fn scores_query() {
        assert!(query_path_score("/home/me/project", "project") > 0.5);
        assert!(query_path_score("/home/me/project", "zzz") < 0.5);
    }

    #[test]
    fn fuzzy_score_requires_full_subsequence() {
        assert_eq!(fuzzy_subsequence_score("/tmp/cache", "project"), 0.0);
        assert!(fuzzy_subsequence_score("/home/me/project", "prj") > 0.0);
    }

    #[test]
    fn ranks_records() {
        let records = vec![
            HistoryRecord::new("/tmp/a", 1.0, 1, RecordOrigin::Z).into_owned(),
            HistoryRecord::new("/tmp/b", 100.0, 2, RecordOrigin::Z).into_owned(),
        ];
        let ranked = rank_records(&records, 10);
        assert_eq!(ranked.len(), 2);
    }
}
