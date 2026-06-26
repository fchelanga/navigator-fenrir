use std::cmp::Ordering;

use crate::history::normalizer::{
    canonical_component_list,
    path_similarity,
};
use crate::history::record::{
    HistoryRecord,
    file_name_lossy,
    normalize_key,
    path_depth,
};
use crate::history::scoring::{
    HistoryScorer,
    fuzzy_subsequence_score,
    query_path_score,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MatchMode {
    Exact,
    Prefix,
    Suffix,
    Contains,
    Components,
    Fuzzy,
    Smart,
}

#[derive(Clone, Debug)]
pub struct MatchOptions {
    pub mode: MatchMode,
    pub case_sensitive: bool,
    pub min_score: f64,
    pub include_hidden: bool,
    pub prefer_leaf_name: bool,
    pub max_results: usize,
}

impl MatchOptions {
    pub fn smart() -> Self {
        Self {
            mode: MatchMode::Smart,
            case_sensitive: false,
            min_score: 0.10,
            include_hidden: true,
            prefer_leaf_name: true,
            max_results: 100,
        }
    }

    pub fn exact() -> Self {
        Self {
            mode: MatchMode::Exact,
            case_sensitive: false,
            min_score: 1.0,
            include_hidden: true,
            prefer_leaf_name: false,
            max_results: 100,
        }
    }
}

impl Default for MatchOptions {
    fn default() -> Self {
        Self::smart()
    }
}

#[derive(Clone, Debug)]
pub struct MatchResult {
    pub record: HistoryRecord<'static>,
    pub score: f64,
    pub reason: MatchReason,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MatchReason {
    ExactPath,
    ExactLeaf,
    Prefix,
    Suffix,
    Contains,
    ComponentMatch,
    FuzzySubsequence,
    SimilarPath,
    SmartCombined,
    NoMatch,
}

impl MatchReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            MatchReason::ExactPath => "exact-path",
            MatchReason::ExactLeaf => "exact-leaf",
            MatchReason::Prefix => "prefix",
            MatchReason::Suffix => "suffix",
            MatchReason::Contains => "contains",
            MatchReason::ComponentMatch => "component-match",
            MatchReason::FuzzySubsequence => "fuzzy-subsequence",
            MatchReason::SimilarPath => "similar-path",
            MatchReason::SmartCombined => "smart-combined",
            MatchReason::NoMatch => "no-match",
        }
    }
}

pub struct HistoryMatcher {
    options: MatchOptions,
}

impl HistoryMatcher {
    pub fn new(options: MatchOptions) -> Self {
        Self { options }
    }

    pub fn smart() -> Self {
        Self::new(MatchOptions::smart())
    }

    pub fn match_record(&self, record: &HistoryRecord<'_>, query: &str) -> Option<(f64, MatchReason)> {
        let query = query.trim();

        if query.is_empty() {
            return None;
        }

        if !self.options.include_hidden && is_hidden_path(record.path.as_ref()) {
            return None;
        }

        let (score, reason) = match self.options.mode {
            MatchMode::Exact => exact_match_score(record.path.as_ref(), query, self.options.case_sensitive),
            MatchMode::Prefix => prefix_match_score(record.path.as_ref(), query, self.options.case_sensitive),
            MatchMode::Suffix => suffix_match_score(record.path.as_ref(), query, self.options.case_sensitive),
            MatchMode::Contains => contains_match_score(record.path.as_ref(), query, self.options.case_sensitive),
            MatchMode::Components => component_match_score(record.path.as_ref(), query, self.options.case_sensitive),
            MatchMode::Fuzzy => fuzzy_match_score(record.path.as_ref(), query, self.options.case_sensitive),
            MatchMode::Smart => smart_match_score(record.path.as_ref(), query, self.options.case_sensitive, self.options.prefer_leaf_name),
        };

        if score >= self.options.min_score {
            Some((score, reason))
        } else {
            None
        }
    }

    pub fn search(&self, records: &[HistoryRecord<'static>], query: &str, now: u64) -> Vec<MatchResult> {
        let scorer = HistoryScorer::balanced(now);

        let mut results: Vec<MatchResult> = records
            .iter()
            .filter_map(|record| {
                let (match_score, reason) = self.match_record(record, query)?;
                let history_score = scorer.score_with_query(record, query);
                let score = match_score * 0.65 + history_score * 0.35;

                Some(MatchResult {
                    record: record.clone(),
                    score,
                    reason,
                })
            })
            .collect();

        results.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(Ordering::Equal)
                .then_with(|| b.record.last_accessed.cmp(&a.record.last_accessed))
        });

        results.truncate(self.options.max_results);
        results
    }

    pub fn best_match(&self, records: &[HistoryRecord<'static>], query: &str, now: u64) -> Option<MatchResult> {
        self.search(records, query, now).into_iter().next()
    }
}

fn prepare_pair(path: &str, query: &str, case_sensitive: bool) -> (String, String) {
    if case_sensitive {
        (path.to_string(), query.to_string())
    } else {
        (path.to_ascii_lowercase(), query.to_ascii_lowercase())
    }
}

pub fn exact_match_score(path: &str, query: &str, case_sensitive: bool) -> (f64, MatchReason) {
    let (path, query) = prepare_pair(path, query, case_sensitive);
    let leaf = file_name_lossy(&path).unwrap_or_default();

    if path == query {
        (1.0, MatchReason::ExactPath)
    } else if leaf == query {
        (0.95, MatchReason::ExactLeaf)
    } else {
        (0.0, MatchReason::NoMatch)
    }
}

pub fn prefix_match_score(path: &str, query: &str, case_sensitive: bool) -> (f64, MatchReason) {
    let (path, query) = prepare_pair(path, query, case_sensitive);

    if path.starts_with(&query) {
        (0.85, MatchReason::Prefix)
    } else {
        let leaf = file_name_lossy(&path).unwrap_or_default();
        if leaf.starts_with(&query) {
            (0.80, MatchReason::Prefix)
        } else {
            (0.0, MatchReason::NoMatch)
        }
    }
}

pub fn suffix_match_score(path: &str, query: &str, case_sensitive: bool) -> (f64, MatchReason) {
    let (path, query) = prepare_pair(path, query, case_sensitive);

    if path.ends_with(&query) {
        (0.90, MatchReason::Suffix)
    } else {
        (0.0, MatchReason::NoMatch)
    }
}

pub fn contains_match_score(path: &str, query: &str, case_sensitive: bool) -> (f64, MatchReason) {
    let (path, query) = prepare_pair(path, query, case_sensitive);

    if path.contains(&query) {
        (0.70, MatchReason::Contains)
    } else {
        (0.0, MatchReason::NoMatch)
    }
}

pub fn component_match_score(path: &str, query: &str, case_sensitive: bool) -> (f64, MatchReason) {
    let (path, query) = prepare_pair(path, query, case_sensitive);
    let query_parts: Vec<&str> = query.split(['/', '\\', ' ']).filter(|part| !part.is_empty()).collect();

    if query_parts.is_empty() {
        return (0.0, MatchReason::NoMatch);
    }

    let components = canonical_component_list(&path);
    let mut matched = 0;

    for query_part in &query_parts {
        if components.iter().any(|component| component.contains(query_part)) {
            matched += 1;
        }
    }

    if matched == 0 {
        (0.0, MatchReason::NoMatch)
    } else {
        (matched as f64 / query_parts.len() as f64, MatchReason::ComponentMatch)
    }
}

pub fn fuzzy_match_score(path: &str, query: &str, case_sensitive: bool) -> (f64, MatchReason) {
    let (path, query) = prepare_pair(path, query, case_sensitive);
    let score = fuzzy_subsequence_score(&path, &query);

    if score > 0.0 {
        (score * 0.65, MatchReason::FuzzySubsequence)
    } else {
        (0.0, MatchReason::NoMatch)
    }
}

pub fn smart_match_score(path: &str, query: &str, case_sensitive: bool, prefer_leaf_name: bool) -> (f64, MatchReason) {
    let exact = exact_match_score(path, query, case_sensitive);
    if exact.0 > 0.0 {
        return exact;
    }

    let suffix = suffix_match_score(path, query, case_sensitive);
    if suffix.0 > 0.0 {
        return suffix;
    }

    let prefix = prefix_match_score(path, query, case_sensitive);
    let contains = contains_match_score(path, query, case_sensitive);
    let component = component_match_score(path, query, case_sensitive);
    let fuzzy = fuzzy_match_score(path, query, case_sensitive);

    let query_score = query_path_score(path, query);
    let mut best = [
        prefix,
        contains,
        component,
        fuzzy,
        (query_score, MatchReason::SmartCombined),
    ]
    .into_iter()
    .max_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(Ordering::Equal))
    .unwrap_or((0.0, MatchReason::NoMatch));

    if prefer_leaf_name {
        if let Some(leaf) = file_name_lossy(path) {
            let leaf_score = query_path_score(&leaf, query);
            if leaf_score > best.0 {
                best = (leaf_score, MatchReason::ExactLeaf);
            }
        }
    }

    best
}

pub fn is_hidden_path(path: &str) -> bool {
    path.split(['/', '\\'])
        .filter(|part| !part.is_empty())
        .any(|part| part.starts_with('.') && part.len() > 1)
}

pub fn explain_match(path: &str, query: &str) -> Vec<String> {
    let mut explanations = Vec::new();

    let exact = exact_match_score(path, query, false);
    if exact.0 > 0.0 {
        explanations.push(format!("exact match via {}", exact.1.as_str()));
    }

    let component = component_match_score(path, query, false);
    if component.0 > 0.0 {
        explanations.push(format!("component score {:.3}", component.0));
    }

    let fuzzy = fuzzy_match_score(path, query, false);
    if fuzzy.0 > 0.0 {
        explanations.push(format!("fuzzy score {:.3}", fuzzy.0));
    }

    let similarity = path_similarity(path, query);
    if similarity > 0.0 {
        explanations.push(format!("path similarity {:.3}", similarity));
    }

    if explanations.is_empty() {
        explanations.push("no meaningful match found".to_string());
    }

    explanations
}

pub fn group_matches_by_depth(matches: &[MatchResult]) -> Vec<(usize, Vec<MatchResult>)> {
    let mut grouped: Vec<(usize, Vec<MatchResult>)> = Vec::new();

    for item in matches {
        let depth = path_depth(item.record.path.as_ref());

        match grouped.iter_mut().find(|(existing, _)| *existing == depth) {
            Some((_, records)) => records.push(item.clone()),
            None => grouped.push((depth, vec![item.clone()])),
        }
    }

    grouped.sort_by_key(|(depth, _)| *depth);
    grouped
}

pub fn stable_match_key(record: &HistoryRecord<'_>, query: &str) -> String {
    format!("{}::{}", normalize_key(record.path.as_ref()), query.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::record::{HistoryRecord, RecordOrigin};

    #[test]
    fn exact_leaf_match_works() {
        let (score, reason) = exact_match_score("/home/me/project", "project", false);
        assert!(score > 0.9);
        assert_eq!(reason, MatchReason::ExactLeaf);
    }

    #[test]
    fn smart_search_returns_result() {
        let records = vec![
            HistoryRecord::new("/home/me/project", 10.0, 1, RecordOrigin::Z).into_owned(),
            HistoryRecord::new("/tmp/cache", 1.0, 1, RecordOrigin::Z).into_owned(),
        ];

        let matcher = HistoryMatcher::smart();
        let results = matcher.search(&records, "project", 10);
        assert_eq!(results.len(), 1);
    }

    #[test]
    fn detects_hidden_path() {
        assert!(is_hidden_path("/home/me/.cache/item"));
        assert!(!is_hidden_path("/home/me/project"));
    }
}


