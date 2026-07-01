use crate::history::record::{
    HistoryRecord,
    PathKind,
    RecordOrigin,
    TimestampValue,
    classify_path,
    path_depth,
};
use crate::history::validator::should_import_record;

#[derive(Clone, Debug)]
pub enum FilterRule {
    MinRank(f64),
    MaxRank(f64),
    OriginIs(RecordOrigin),
    OriginNot(RecordOrigin),
    PathContains(String),
    PathNotContains(String),
    PathStartsWith(String),
    PathEndsWith(String),
    MinDepth(usize),
    MaxDepth(usize),
    HasTimestamp,
    AccessedAfter(TimestampValue),
    AccessedBefore(TimestampValue),
    AbsoluteOnly,
    RelativeOnly,
    Importable { now: TimestampValue },
}

impl FilterRule {
    pub fn matches(&self, record: &HistoryRecord<'_>) -> bool {
        match self {
            FilterRule::MinRank(value) => record.rank >= *value,
            FilterRule::MaxRank(value) => record.rank <= *value,
            FilterRule::OriginIs(origin) => record.origin == *origin,
            FilterRule::OriginNot(origin) => record.origin != *origin,
            FilterRule::PathContains(value) => {
                record.path.to_ascii_lowercase().contains(&value.to_ascii_lowercase())
            }
            FilterRule::PathNotContains(value) => {
                !record.path.to_ascii_lowercase().contains(&value.to_ascii_lowercase())
            }
            FilterRule::PathStartsWith(value) => record.path.starts_with(value),
            FilterRule::PathEndsWith(value) => record.path.ends_with(value),
            FilterRule::MinDepth(value) => path_depth(record.path.as_ref()) >= *value,
            FilterRule::MaxDepth(value) => path_depth(record.path.as_ref()) <= *value,
            FilterRule::HasTimestamp => record.last_accessed > 0,
            FilterRule::AccessedAfter(value) => record.last_accessed > *value,
            FilterRule::AccessedBefore(value) => record.last_accessed > 0 && record.last_accessed < *value,
            FilterRule::AbsoluteOnly => classify_path(record.path.as_ref()).is_absolute(),
            FilterRule::RelativeOnly => classify_path(record.path.as_ref()).is_relative(),
            FilterRule::Importable { now } => should_import_record(record, *now),
        }
    }

    pub fn describe(&self) -> String {
        match self {
            FilterRule::MinRank(value) => format!("rank >= {value}"),
            FilterRule::MaxRank(value) => format!("rank <= {value}"),
            FilterRule::OriginIs(origin) => format!("origin == {origin}"),
            FilterRule::OriginNot(origin) => format!("origin != {origin}"),
            FilterRule::PathContains(value) => format!("path contains {value}"),
            FilterRule::PathNotContains(value) => format!("path does not contain {value}"),
            FilterRule::PathStartsWith(value) => format!("path starts with {value}"),
            FilterRule::PathEndsWith(value) => format!("path ends with {value}"),
            FilterRule::MinDepth(value) => format!("depth >= {value}"),
            FilterRule::MaxDepth(value) => format!("depth <= {value}"),
            FilterRule::HasTimestamp => "has timestamp".to_string(),
            FilterRule::AccessedAfter(value) => format!("accessed after {value}"),
            FilterRule::AccessedBefore(value) => format!("accessed before {value}"),
            FilterRule::AbsoluteOnly => "absolute paths only".to_string(),
            FilterRule::RelativeOnly => "relative paths only".to_string(),
            FilterRule::Importable { now } => format!("importable at {now}"),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FilterMode {
    All,
    Any,
    None,
}

#[derive(Clone, Debug)]
pub struct FilterPlan {
    pub mode: FilterMode,
    pub rules: Vec<FilterRule>,
}

impl FilterPlan {
    pub fn all(rules: Vec<FilterRule>) -> Self {
        Self { mode: FilterMode::All, rules }
    }

    pub fn any(rules: Vec<FilterRule>) -> Self {
        Self { mode: FilterMode::Any, rules }
    }

    pub fn none(rules: Vec<FilterRule>) -> Self {
        Self { mode: FilterMode::None, rules }
    }

    pub fn empty() -> Self {
        Self { mode: FilterMode::All, rules: Vec::new() }
    }

    pub fn push(&mut self, rule: FilterRule) {
        self.rules.push(rule);
    }

    pub fn matches(&self, record: &HistoryRecord<'_>) -> bool {
        match self.mode {
            FilterMode::All => self.rules.iter().all(|rule| rule.matches(record)),
            FilterMode::Any => self.rules.iter().any(|rule| rule.matches(record)),
            FilterMode::None => !self.rules.iter().any(|rule| rule.matches(record)),
        }
    }

    pub fn apply(&self, records: &[HistoryRecord<'static>]) -> Vec<HistoryRecord<'static>> {
        records
            .iter()
            .filter(|record| self.matches(record))
            .cloned()
            .collect()
    }

    pub fn reject(&self, records: &[HistoryRecord<'static>]) -> Vec<HistoryRecord<'static>> {
        records
            .iter()
            .filter(|record| !self.matches(record))
            .cloned()
            .collect()
    }

    pub fn describe(&self) -> Vec<String> {
        let header = match self.mode {
            FilterMode::All => "all rules must match",
            FilterMode::Any => "any rule may match",
            FilterMode::None => "no rule may match",
        };

        let mut lines = vec![header.to_string()];
        lines.extend(self.rules.iter().map(FilterRule::describe));
        lines
    }
}

#[derive(Clone, Debug, Default)]
pub struct FilterReport {
    pub input: usize,
    pub accepted: usize,
    pub rejected: usize,
    pub rule_hits: Vec<(String, usize)>,
}

impl FilterReport {
    pub fn acceptance_rate(&self) -> f64 {
        if self.input == 0 {
            1.0
        } else {
            self.accepted as f64 / self.input as f64
        }
    }

    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();

        lines.push(format!("input={}", self.input));
        lines.push(format!("accepted={}", self.accepted));
        lines.push(format!("rejected={}", self.rejected));
        lines.push(format!("acceptance_rate={:.3}", self.acceptance_rate()));

        for (rule, hits) in &self.rule_hits {
            lines.push(format!("rule_hit {rule}={hits}"));
        }

        lines
    }
}

pub fn apply_with_report(plan: &FilterPlan, records: &[HistoryRecord<'static>]) -> (Vec<HistoryRecord<'static>>, FilterReport) {
    let mut accepted = Vec::new();
    let mut rule_hits = vec![0usize; plan.rules.len()];

    for record in records {
        for (idx, rule) in plan.rules.iter().enumerate() {
            if rule.matches(record) {
                rule_hits[idx] += 1;
            }
        }

        if plan.matches(record) {
            accepted.push(record.clone());
        }
    }

    let report = FilterReport {
        input: records.len(),
        accepted: accepted.len(),
        rejected: records.len().saturating_sub(accepted.len()),
        rule_hits: plan
            .rules
            .iter()
            .zip(rule_hits)
            .map(|(rule, hits)| (rule.describe(), hits))
            .collect(),
    };

    (accepted, report)
}

pub fn parse_simple_filter(spec: &str, now: TimestampValue) -> Option<FilterRule> {
    let spec = spec.trim();
    let lower = spec.to_ascii_lowercase();

    if lower == "absolute" {
        return Some(FilterRule::AbsoluteOnly);
    }

    if lower == "relative" {
        return Some(FilterRule::RelativeOnly);
    }

    if lower == "timestamp" || lower == "has_timestamp" {
        return Some(FilterRule::HasTimestamp);
    }

    if lower == "importable" {
        return Some(FilterRule::Importable { now });
    }

    if let Some(value) = lower.strip_prefix("rank>") {
        return value.parse::<f64>().ok().map(FilterRule::MinRank);
    }

    if let Some(value) = lower.strip_prefix("rank<") {
        return value.parse::<f64>().ok().map(FilterRule::MaxRank);
    }

    if let Some(value) = lower.strip_prefix("depth>") {
        return value.parse::<usize>().ok().map(|value| FilterRule::MinDepth(value.saturating_add(1)));
    }

    if let Some(value) = lower.strip_prefix("depth<") {
        return value.parse::<usize>().ok().map(|value| FilterRule::MaxDepth(value.saturating_sub(1)));
    }

    if let Some(value) = spec.strip_prefix("path:") {
        return Some(FilterRule::PathContains(value.to_string()));
    }

    if let Some(value) = spec.strip_prefix("not:") {
        return Some(FilterRule::PathNotContains(value.to_string()));
    }

    if let Some(value) = lower.strip_prefix("origin:") {
        return origin_from_str(value).map(FilterRule::OriginIs);
    }

    None
}

pub fn parse_filter_plan(spec: &str, now: TimestampValue) -> FilterPlan {
    let mut mode = FilterMode::All;
    let mut rules = Vec::new();

    for token in spec.split_whitespace() {
        match token {
            "any:" => mode = FilterMode::Any,
            "all:" => mode = FilterMode::All,
            "none:" => mode = FilterMode::None,
            other => {
                if let Some(rule) = parse_simple_filter(other, now) {
                    rules.push(rule);
                }
            }
        }
    }

    FilterPlan { mode, rules }
}

pub fn origin_from_str(value: &str) -> Option<RecordOrigin> {
    match value {
        "z" => Some(RecordOrigin::Z),
        "autojump" => Some(RecordOrigin::Autojump),
        "fasd" => Some(RecordOrigin::Fasd),
        "z-lua" | "zlua" => Some(RecordOrigin::ZLua),
        "zsh-z" | "zshz" => Some(RecordOrigin::ZshZ),
        "atuin" => Some(RecordOrigin::Atuin),
        "manual" => Some(RecordOrigin::Manual),
        "unknown" => Some(RecordOrigin::Unknown),
        _ => None,
    }
}

pub fn retain_path_kind(records: &[HistoryRecord<'static>], kind: PathKind) -> Vec<HistoryRecord<'static>> {
    records
        .iter()
        .filter(|record| classify_path(record.path.as_ref()) == kind)
        .cloned()
        .collect()
}

pub fn reject_low_quality(records: &[HistoryRecord<'static>], now: TimestampValue) -> Vec<HistoryRecord<'static>> {
    FilterPlan::all(vec![
        FilterRule::Importable { now },
        FilterRule::MinRank(0.0),
    ])
    .apply(records)
}

pub fn keep_recent(records: &[HistoryRecord<'static>], after: TimestampValue) -> Vec<HistoryRecord<'static>> {
    FilterPlan::all(vec![
        FilterRule::HasTimestamp,
        FilterRule::AccessedAfter(after),
    ])
    .apply(records)
}

pub fn keep_roots(records: &[HistoryRecord<'static>], roots: &[String]) -> Vec<HistoryRecord<'static>> {
    records
        .iter()
        .filter(|record| roots.iter().any(|root| record.path.starts_with(root)))
        .cloned()
        .collect()
}

pub fn drop_roots(records: &[HistoryRecord<'static>], roots: &[String]) -> Vec<HistoryRecord<'static>> {
    records
        .iter()
        .filter(|record| !roots.iter().any(|root| record.path.starts_with(root)))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_by_rank() {
        let records = vec![
            HistoryRecord::new("/a", 1.0, 1, RecordOrigin::Manual).into_owned(),
            HistoryRecord::new("/b", 10.0, 1, RecordOrigin::Manual).into_owned(),
        ];

        let plan = FilterPlan::all(vec![FilterRule::MinRank(5.0)]);
        let out = plan.apply(&records);
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn parses_filter() {
        let plan = parse_filter_plan("rank>5 origin:manual absolute", 10);
        assert_eq!(plan.rules.len(), 3);
    }

    #[test]
    fn depth_filter_at_usize_max_does_not_overflow() {
        let spec = format!("depth>{}", usize::MAX);
        let plan = parse_filter_plan(&spec, 10);
        assert_eq!(plan.rules.len(), 1);
        match plan.rules[0] {
            FilterRule::MinDepth(depth) => assert_eq!(depth, usize::MAX),
            ref other => panic!("unexpected rule: {other:?}"),
        }
    }
}


