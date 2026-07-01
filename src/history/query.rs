use std::cmp::Ordering;
use std::collections::BTreeSet;

use crate::history::matcher::{HistoryMatcher, MatchOptions, MatchReason};
use crate::history::record::{HistoryRecord, TimestampValue, file_name_lossy, normalize_key, path_depth};
use crate::history::scoring::HistoryScorer;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QueryTokenKind {
    Word,
    PathFragment,
    AbsolutePath,
    HomePath,
    Negated,
    Extension,
    DepthConstraint,
    OriginConstraint,
    RankConstraint,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QueryToken {
    pub raw: String,
    pub normalized: String,
    pub kind: QueryTokenKind,
}

impl QueryToken {
    pub fn new(raw: impl Into<String>, kind: QueryTokenKind) -> Self {
        let raw = raw.into();
        let normalized = raw.trim().to_ascii_lowercase();
        Self { raw, normalized, kind }
    }

    pub fn is_negative(&self) -> bool {
        matches!(self.kind, QueryTokenKind::Negated)
    }

    pub fn value_without_prefix(&self) -> &str {
        self.normalized
            .strip_prefix('-')
            .or_else(|| self.normalized.strip_prefix("ext:"))
            .or_else(|| self.normalized.strip_prefix("origin:"))
            .or_else(|| self.normalized.strip_prefix("rank>"))
            .or_else(|| self.normalized.strip_prefix("rank<"))
            .unwrap_or(&self.normalized)
    }
}

#[derive(Clone, Debug)]
pub struct QueryPlan {
    pub original: String,
    pub tokens: Vec<QueryToken>,
    pub positive_terms: Vec<String>,
    pub negative_terms: Vec<String>,
    pub required_extension: Option<String>,
    pub required_origin: Option<String>,
    pub min_depth: Option<usize>,
    pub max_depth: Option<usize>,
    pub min_rank: Option<f64>,
    pub max_rank: Option<f64>,
}

impl QueryPlan {
    pub fn parse(query: &str) -> Self {
        let mut tokens = Vec::new();
        let mut positive_terms = Vec::new();
        let mut negative_terms = Vec::new();
        let mut required_extension = None;
        let mut required_origin = None;
        let mut min_depth = None;
        let mut max_depth = None;
        let mut min_rank = None;
        let mut max_rank = None;

        for raw in split_query(query) {
            let kind = classify_token(&raw);
            let token = QueryToken::new(raw.clone(), kind.clone());

            match kind {
                QueryTokenKind::Negated => {
                    let value = token.value_without_prefix().to_string();
                    if !value.is_empty() {
                        negative_terms.push(value);
                    }
                }
                QueryTokenKind::Extension => {
                    let value = token.value_without_prefix().trim_start_matches('.').to_string();
                    if !value.is_empty() {
                        required_extension = Some(value);
                    }
                }
                QueryTokenKind::OriginConstraint => {
                    let value = token.value_without_prefix().to_string();
                    if !value.is_empty() {
                        required_origin = Some(value);
                    }
                }
                QueryTokenKind::DepthConstraint => {
                    apply_depth_constraint(&token.normalized, &mut min_depth, &mut max_depth);
                }
                QueryTokenKind::RankConstraint => {
                    apply_rank_constraint(&token.normalized, &mut min_rank, &mut max_rank);
                }
                _ => {
                    if !token.normalized.is_empty() {
                        positive_terms.push(token.normalized.clone());
                    }
                }
            }

            tokens.push(token);
        }

        Self {
            original: query.to_string(),
            tokens,
            positive_terms,
            negative_terms,
            required_extension,
            required_origin,
            min_depth,
            max_depth,
            min_rank,
            max_rank,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    pub fn normalized_query(&self) -> String {
        self.positive_terms.join(" ")
    }

    pub fn has_constraints(&self) -> bool {
        self.required_extension.is_some()
            || self.required_origin.is_some()
            || self.min_depth.is_some()
            || self.max_depth.is_some()
            || self.min_rank.is_some()
            || self.max_rank.is_some()
            || !self.negative_terms.is_empty()
    }

    pub fn matches_constraints(&self, record: &HistoryRecord<'_>) -> bool {
        let path = record.path.as_ref();
        let path_lower = path.to_ascii_lowercase();

        for negative in &self.negative_terms {
            if path_lower.contains(negative) {
                return false;
            }
        }

        if let Some(extension) = &self.required_extension {
            if !path_lower.ends_with(&format!(".{extension}")) {
                return false;
            }
        }

        if let Some(origin) = &self.required_origin {
            if record.origin.as_str() != origin {
                return false;
            }
        }

        let depth = path_depth(path);

        if let Some(min_depth) = self.min_depth {
            if depth < min_depth {
                return false;
            }
        }

        if let Some(max_depth) = self.max_depth {
            if depth > max_depth {
                return false;
            }
        }

        if let Some(min_rank) = self.min_rank {
            if record.rank < min_rank {
                return false;
            }
        }

        if let Some(max_rank) = self.max_rank {
            if record.rank > max_rank {
                return false;
            }
        }

        true
    }
}

#[derive(Clone, Debug)]
pub struct QueryResult {
    pub record: HistoryRecord<'static>,
    pub score: f64,
    pub reason: MatchReason,
    pub matched_terms: Vec<String>,
}

impl QueryResult {
    pub fn path(&self) -> &str {
        self.record.path.as_ref()
    }

    pub fn leaf(&self) -> Option<String> {
        file_name_lossy(self.path())
    }
}

#[derive(Clone, Debug)]
pub struct QueryOptions {
    pub limit: usize,
    pub include_constraints_only: bool,
    pub now: TimestampValue,
    pub explain: bool,
}

impl QueryOptions {
    pub fn interactive(now: TimestampValue) -> Self {
        Self {
            limit: 20,
            include_constraints_only: true,
            now,
            explain: false,
        }
    }

    pub fn exhaustive(now: TimestampValue) -> Self {
        Self {
            limit: usize::MAX,
            include_constraints_only: true,
            now,
            explain: true,
        }
    }
}

pub struct QueryEngine {
    matcher: HistoryMatcher,
    scorer: HistoryScorer,
    options: QueryOptions,
}

impl QueryEngine {
    pub fn new(options: QueryOptions) -> Self {
        Self {
            matcher: HistoryMatcher::new(MatchOptions::smart()),
            scorer: HistoryScorer::balanced(options.now),
            options,
        }
    }

    pub fn search(&self, records: &[HistoryRecord<'static>], query: &str) -> Vec<QueryResult> {
        let plan = QueryPlan::parse(query);

        if plan.is_empty() {
            return self.rank_without_query(records);
        }

        let normalized_query = plan.normalized_query();
        let mut results = Vec::new();

        for record in records {
            if !plan.matches_constraints(record) {
                continue;
            }

            if normalized_query.is_empty() && self.options.include_constraints_only {
                let score = self.scorer.score(record);
                results.push(QueryResult {
                    record: record.clone(),
                    score,
                    reason: MatchReason::SmartCombined,
                    matched_terms: Vec::new(),
                });
                continue;
            }

            if let Some((match_score, reason)) = self.matcher.match_record(record, &normalized_query) {
                let base = self.scorer.score_with_query(record, &normalized_query);
                let matched_terms = matched_terms(record.path.as_ref(), &plan.positive_terms);
                let term_bonus = term_coverage_bonus(&matched_terms, &plan.positive_terms);
                let score = match_score * 0.55 + base * 0.35 + term_bonus * 0.10;

                results.push(QueryResult {
                    record: record.clone(),
                    score,
                    reason,
                    matched_terms,
                });
            }
        }

        sort_and_limit(&mut results, self.options.limit);
        results
    }

    fn rank_without_query(&self, records: &[HistoryRecord<'static>]) -> Vec<QueryResult> {
        let mut results: Vec<QueryResult> = records
            .iter()
            .cloned()
            .map(|record| {
                let score = self.scorer.score(&record);
                QueryResult {
                    record,
                    score,
                    reason: MatchReason::SmartCombined,
                    matched_terms: Vec::new(),
                }
            })
            .collect();

        sort_and_limit(&mut results, self.options.limit);
        results
    }

    pub fn best(&self, records: &[HistoryRecord<'static>], query: &str) -> Option<QueryResult> {
        self.search(records, query).into_iter().next()
    }

    pub fn explain(&self, records: &[HistoryRecord<'static>], query: &str) -> Vec<String> {
        let plan = QueryPlan::parse(query);
        let results = self.search(records, query);
        let mut lines = Vec::new();

        lines.push(format!("query: {}", plan.original));
        lines.push(format!("tokens: {}", plan.tokens.len()));
        lines.push(format!("constraints: {}", plan.has_constraints()));
        lines.push(format!("results: {}", results.len()));

        for result in results.iter().take(10) {
            lines.push(format!(
                "{:.3} [{}] {}",
                result.score,
                result.reason.as_str(),
                result.path()
            ));
        }

        lines
    }
}

pub fn split_query(query: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quote = false;
    let mut escaped = false;

    for c in query.chars() {
        if escaped {
            current.push(c);
            escaped = false;
            continue;
        }

        if c == '\\' {
            escaped = true;
            continue;
        }

        if c == '"' {
            in_quote = !in_quote;
            continue;
        }

        if c.is_whitespace() && !in_quote {
            if !current.is_empty() {
                out.push(current.clone());
                current.clear();
            }
        } else {
            current.push(c);
        }
    }

    if !current.is_empty() {
        out.push(current);
    }

    out
}

pub fn classify_token(token: &str) -> QueryTokenKind {
    let lower = token.to_ascii_lowercase();

    if lower.starts_with('-') && lower.len() > 1 {
        QueryTokenKind::Negated
    } else if lower.starts_with("ext:") {
        QueryTokenKind::Extension
    } else if lower.starts_with("origin:") {
        QueryTokenKind::OriginConstraint
    } else if lower.starts_with("depth>") || lower.starts_with("depth<") || lower.starts_with("depth=") {
        QueryTokenKind::DepthConstraint
    } else if lower.starts_with("rank>") || lower.starts_with("rank<") || lower.starts_with("rank=") {
        QueryTokenKind::RankConstraint
    } else if lower.starts_with('/') {
        QueryTokenKind::AbsolutePath
    } else if lower.starts_with("~/") {
        QueryTokenKind::HomePath
    } else if lower.contains('/') || lower.contains('\\') {
        QueryTokenKind::PathFragment
    } else {
        QueryTokenKind::Word
    }
}

fn apply_depth_constraint(token: &str, min_depth: &mut Option<usize>, max_depth: &mut Option<usize>) {
    if let Some(value) = token.strip_prefix("depth>") {
        if let Ok(value) = value.parse::<usize>() {
            *min_depth = Some(value.saturating_add(1));
        }
    } else if let Some(value) = token.strip_prefix("depth<") {
        if let Ok(value) = value.parse::<usize>() {
            *max_depth = value.checked_sub(1);
        }
    } else if let Some(value) = token.strip_prefix("depth=") {
        if let Ok(value) = value.parse::<usize>() {
            *min_depth = Some(value);
            *max_depth = Some(value);
        }
    }
}

fn apply_rank_constraint(token: &str, min_rank: &mut Option<f64>, max_rank: &mut Option<f64>) {
    if let Some(value) = token.strip_prefix("rank>") {
        if let Ok(value) = value.parse::<f64>() {
            *min_rank = Some(value);
        }
    } else if let Some(value) = token.strip_prefix("rank<") {
        if let Ok(value) = value.parse::<f64>() {
            *max_rank = Some(value);
        }
    } else if let Some(value) = token.strip_prefix("rank=") {
        if let Ok(value) = value.parse::<f64>() {
            *min_rank = Some(value);
            *max_rank = Some(value);
        }
    }
}

pub fn matched_terms(path: &str, terms: &[String]) -> Vec<String> {
    let path = path.to_ascii_lowercase();
    let mut out = Vec::new();

    for term in terms {
        if path.contains(term) {
            out.push(term.clone());
        }
    }

    out
}

pub fn term_coverage_bonus(matched: &[String], terms: &[String]) -> f64 {
    if terms.is_empty() {
        0.0
    } else {
        matched.len() as f64 / terms.len() as f64
    }
}

pub fn sort_and_limit(results: &mut Vec<QueryResult>, limit: usize) {
    results.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(Ordering::Equal)
            .then_with(|| b.record.last_accessed.cmp(&a.record.last_accessed))
            .then_with(|| a.record.path.cmp(&b.record.path))
    });

    if results.len() > limit {
        results.truncate(limit);
    }
}

pub fn collect_unique_leaf_names(records: &[HistoryRecord<'static>]) -> Vec<String> {
    let mut names = BTreeSet::new();

    for record in records {
        if let Some(name) = file_name_lossy(record.path.as_ref()) {
            names.insert(name);
        }
    }

    names.into_iter().collect()
}

pub fn query_cache_key(query: &str, now_bucket: u64) -> String {
    format!("{}::{now_bucket}", normalize_key(query))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::record::{HistoryRecord, RecordOrigin};

    #[test]
    fn splits_quotes() {
        assert_eq!(split_query(r#"alpha "beta gamma""#), vec!["alpha", "beta gamma"]);
    }

    #[test]
    fn parses_constraints() {
        let plan = QueryPlan::parse("project -target ext:rs depth>2 rank>10");
        assert!(plan.has_constraints());
        assert_eq!(plan.required_extension.as_deref(), Some("rs"));
    }

    #[test]
    fn depth_constraint_does_not_overflow() {
        // `depth>` values at usize::MAX must not overflow when adding 1.
        let plan = QueryPlan::parse(&format!("depth>{}", usize::MAX));
        assert_eq!(plan.min_depth, Some(usize::MAX));
    }

    #[test]
    fn searches_records() {
        let records = vec![
            HistoryRecord::new("/home/me/project", 10.0, 10, RecordOrigin::Z).into_owned(),
            HistoryRecord::new("/tmp/cache", 1.0, 5, RecordOrigin::Z).into_owned(),
        ];
        let engine = QueryEngine::new(QueryOptions::interactive(20));
        let results = engine.search(&records, "project");
        assert_eq!(results.len(), 1);
    }
}


