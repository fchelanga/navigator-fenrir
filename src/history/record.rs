use std::borrow::Cow;
use std::cmp::Ordering;
use std::fmt;
use std::path::{Component, Path, PathBuf};

pub type RankValue = f64;
pub type TimestampValue = u64;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RecordOrigin {
    Z,
    Autojump,
    Fasd,
    ZLua,
    ZshZ,
    Atuin,
    Manual,
    Unknown,
}

impl RecordOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            RecordOrigin::Z => "z",
            RecordOrigin::Autojump => "autojump",
            RecordOrigin::Fasd => "fasd",
            RecordOrigin::ZLua => "z-lua",
            RecordOrigin::ZshZ => "zsh-z",
            RecordOrigin::Atuin => "atuin",
            RecordOrigin::Manual => "manual",
            RecordOrigin::Unknown => "unknown",
        }
    }

    pub fn supports_timestamp(self) -> bool {
        matches!(
            self,
            RecordOrigin::Z | RecordOrigin::Fasd | RecordOrigin::ZLua | RecordOrigin::ZshZ | RecordOrigin::Atuin
        )
    }

    pub fn supports_rank(self) -> bool {
        !matches!(self, RecordOrigin::Unknown)
    }

    pub fn is_file_based(self) -> bool {
        !matches!(self, RecordOrigin::Atuin | RecordOrigin::Manual | RecordOrigin::Unknown)
    }
}

impl fmt::Display for RecordOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum PathKind {
    AbsoluteUnix,
    AbsoluteWindows,
    Relative,
    HomeRelative,
    Empty,
    Unknown,
}

impl PathKind {
    pub fn is_absolute(self) -> bool {
        matches!(self, PathKind::AbsoluteUnix | PathKind::AbsoluteWindows)
    }

    pub fn is_relative(self) -> bool {
        matches!(self, PathKind::Relative | PathKind::HomeRelative)
    }

    pub fn is_usable(self) -> bool {
        !matches!(self, PathKind::Empty | PathKind::Unknown)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum PathRisk {
    Clean,
    ContainsParentTraversal,
    ContainsControlCharacters,
    ContainsNul,
    SuspiciouslyLong,
    Empty,
}

impl PathRisk {
    pub fn severity(self) -> u8 {
        match self {
            PathRisk::Clean => 0,
            PathRisk::Empty => 1,
            PathRisk::ContainsParentTraversal => 2,
            PathRisk::ContainsControlCharacters => 3,
            PathRisk::SuspiciouslyLong => 4,
            PathRisk::ContainsNul => 5,
        }
    }

    pub fn is_error(self) -> bool {
        matches!(
            self,
            PathRisk::ContainsNul | PathRisk::ContainsControlCharacters | PathRisk::SuspiciouslyLong
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct SourceLocation {
    pub file: Option<PathBuf>,
    pub line: usize,
    pub column: usize,
}

impl SourceLocation {
    pub fn new(file: Option<PathBuf>, line: usize, column: usize) -> Self {
        Self { file, line, column }
    }

    pub fn anonymous(line: usize) -> Self {
        Self { file: None, line, column: 0 }
    }

    pub fn describe(&self) -> String {
        match &self.file {
            Some(path) if self.column > 0 => format!("{}:{}:{}", path.display(), self.line, self.column),
            Some(path) => format!("{}:{}", path.display(), self.line),
            None if self.column > 0 => format!("line {}:{}", self.line, self.column),
            None => format!("line {}", self.line),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct HistoryRecord<'a> {
    pub path: Cow<'a, str>,
    pub rank: RankValue,
    pub last_accessed: TimestampValue,
    pub origin: RecordOrigin,
    pub location: Option<SourceLocation>,
}

impl<'a> HistoryRecord<'a> {
    pub fn new(path: impl Into<Cow<'a, str>>, rank: RankValue, last_accessed: TimestampValue, origin: RecordOrigin) -> Self {
        Self { path: path.into(), rank, last_accessed, origin, location: None }
    }

    pub fn with_location(mut self, location: SourceLocation) -> Self {
        self.location = Some(location);
        self
    }

    pub fn into_owned(self) -> HistoryRecord<'static> {
        HistoryRecord {
            path: Cow::Owned(self.path.into_owned()),
            rank: self.rank,
            last_accessed: self.last_accessed,
            origin: self.origin,
            location: self.location,
        }
    }

    pub fn path_kind(&self) -> PathKind {
        classify_path(&self.path)
    }

    pub fn path_risk(&self) -> PathRisk {
        classify_path_risk(&self.path)
    }

    pub fn has_valid_rank(&self) -> bool {
        self.rank.is_finite() && self.rank >= 0.0
    }

    pub fn has_timestamp(&self) -> bool {
        self.last_accessed > 0
    }

    pub fn normalized_key(&self) -> String {
        normalize_key(&self.path)
    }

    pub fn confidence_score(&self) -> f64 {
        let mut score = 0.0;

        if self.path_kind().is_usable() {
            score += 0.35;
        }

        if self.has_valid_rank() {
            score += 0.30;
        }

        if self.has_timestamp() {
            score += 0.20;
        }

        if self.path_risk() == PathRisk::Clean {
            score += 0.15;
        }

        score
    }

    pub fn weighted_score(&self, now: TimestampValue) -> f64 {
        let rank = if self.rank.is_finite() && self.rank >= 0.0 { self.rank } else { 0.0 };
        let age_days = if self.last_accessed == 0 || now <= self.last_accessed {
            0.0
        } else {
            (now - self.last_accessed) as f64 / 86_400.0
        };
        let recency = 1.0 / (1.0 + age_days / 30.0);
        rank * recency * self.confidence_score().max(0.05)
    }

    pub fn merge_prefer_recent(&self, other: &Self) -> HistoryRecord<'static> {
        let mut merged = if other.last_accessed > self.last_accessed {
            other.clone().into_owned()
        } else {
            self.clone().into_owned()
        };

        if self.rank.is_finite() && other.rank.is_finite() {
            merged.rank = self.rank.max(other.rank);
        }

        if self.last_accessed > 0 || other.last_accessed > 0 {
            merged.last_accessed = self.last_accessed.max(other.last_accessed);
        }

        merged
    }

    pub fn as_compact_line(&self) -> String {
        format!("{}|{}|{}|{}", self.origin, self.rank, self.last_accessed, self.path)
    }
}

#[derive(Clone, Debug)]
pub struct RecordBatch {
    records: Vec<HistoryRecord<'static>>,
}

impl RecordBatch {
    pub fn new() -> Self {
        Self { records: Vec::new() }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self { records: Vec::with_capacity(capacity) }
    }

    pub fn push(&mut self, record: HistoryRecord<'static>) {
        self.records.push(record);
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &HistoryRecord<'static>> {
        self.records.iter()
    }

    pub fn into_vec(self) -> Vec<HistoryRecord<'static>> {
        self.records
    }

    pub fn sort_by_score_desc(&mut self, now: TimestampValue) {
        self.records.sort_by(|a, b| {
            b.weighted_score(now)
                .partial_cmp(&a.weighted_score(now))
                .unwrap_or(Ordering::Equal)
        });
    }

    pub fn filter_usable(&self) -> Vec<HistoryRecord<'static>> {
        self.records
            .iter()
            .filter(|record| record.path_kind().is_usable())
            .filter(|record| !record.path_risk().is_error())
            .cloned()
            .collect()
    }

    pub fn total_rank(&self) -> f64 {
        self.records
            .iter()
            .filter_map(|record| record.rank.is_finite().then_some(record.rank.max(0.0)))
            .sum()
    }

    pub fn highest_rank(&self) -> Option<&HistoryRecord<'static>> {
        self.records.iter().max_by(|a, b| {
            a.rank.partial_cmp(&b.rank).unwrap_or(Ordering::Equal)
        })
    }

    pub fn newest(&self) -> Option<&HistoryRecord<'static>> {
        self.records.iter().max_by_key(|record| record.last_accessed)
    }
}

impl Default for RecordBatch {
    fn default() -> Self {
        Self::new()
    }
}

pub fn classify_path(path: &str) -> PathKind {
    if path.is_empty() {
        return PathKind::Empty;
    }

    if path.starts_with("~/") || path == "~" {
        return PathKind::HomeRelative;
    }

    if path.starts_with('/') {
        return PathKind::AbsoluteUnix;
    }

    let bytes = path.as_bytes();
    if bytes.len() >= 3 && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/') && bytes[0].is_ascii_alphabetic() {
        return PathKind::AbsoluteWindows;
    }

    if path.contains('/') || path.contains('\\') || path == "." || path == ".." {
        return PathKind::Relative;
    }

    PathKind::Unknown
}

pub fn classify_path_risk(path: &str) -> PathRisk {
    if path.is_empty() {
        return PathRisk::Empty;
    }

    if path.as_bytes().contains(&0) {
        return PathRisk::ContainsNul;
    }

    if path.len() > 4096 {
        return PathRisk::SuspiciouslyLong;
    }

    if path.chars().any(|c| c.is_control() && c != '\t') {
        return PathRisk::ContainsControlCharacters;
    }

    if path.split(['/', '\\']).any(|part| part == "..") {
        return PathRisk::ContainsParentTraversal;
    }

    PathRisk::Clean
}

pub fn normalize_key(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut prev_sep = false;

    for c in path.chars() {
        let sep = c == '/' || c == '\\';
        if sep {
            if !prev_sep {
                out.push('/');
            }
            prev_sep = true;
        } else {
            out.push(c.to_ascii_lowercase());
            prev_sep = false;
        }
    }

    while out.len() > 1 && out.ends_with('/') {
        out.pop();
    }

    out
}

pub fn path_depth(path: &str) -> usize {
    path.split(['/', '\\']).filter(|part| !part.is_empty()).count()
}

pub fn file_name_lossy(path: &str) -> Option<String> {
    Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
}

pub fn parent_lossy(path: &str) -> Option<String> {
    Path::new(path)
        .parent()
        .map(|parent| parent.to_string_lossy().to_string())
}

pub fn contains_component(path: &str, needle: &str) -> bool {
    Path::new(path).components().any(|component| match component {
        Component::Normal(value) => value.to_string_lossy().eq_ignore_ascii_case(needle),
        _ => false,
    })
}

pub fn stable_record_id(record: &HistoryRecord<'_>) -> u64 {
    let mut hash: u64 = 14_695_981_039_346_656_037;
    for b in record.normalized_key().bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(1_099_511_628_211);
    }
    hash ^= record.origin.as_str().len() as u64;
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_basic_paths() {
        assert_eq!(classify_path("/tmp/project"), PathKind::AbsoluteUnix);
        assert_eq!(classify_path("C:\\Users\\Benjamin"), PathKind::AbsoluteWindows);
        assert_eq!(classify_path("~/work"), PathKind::HomeRelative);
        assert_eq!(classify_path("relative/path"), PathKind::Relative);
    }

    #[test]
    fn normalizes_keys() {
        assert_eq!(normalize_key("/TMP//Work/"), "/tmp/work");
        assert_eq!(normalize_key("C:\\Users\\Bob"), "c:/users/bob");
    }
}


