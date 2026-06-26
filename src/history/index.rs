use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::history::matcher::{HistoryMatcher, MatchOptions};
use crate::history::record::{
    HistoryRecord,
    RecordOrigin,
    TimestampValue,
    file_name_lossy,
    normalize_key,
    path_depth,
};
use crate::history::scoring::HistoryScorer;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum IndexField {
    FullPath,
    LeafName,
    Component,
    Origin,
    Depth,
    RankBucket,
    TimeBucket,
}

impl IndexField {
    pub fn as_str(&self) -> &'static str {
        match self {
            IndexField::FullPath => "full_path",
            IndexField::LeafName => "leaf_name",
            IndexField::Component => "component",
            IndexField::Origin => "origin",
            IndexField::Depth => "depth",
            IndexField::RankBucket => "rank_bucket",
            IndexField::TimeBucket => "time_bucket",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct IndexKey {
    pub field: IndexField,
    pub value: String,
}

impl IndexKey {
    pub fn new(field: IndexField, value: impl Into<String>) -> Self {
        Self {
            field,
            value: value.into(),
        }
    }

    pub fn full_path(path: &str) -> Self {
        Self::new(IndexField::FullPath, normalize_key(path))
    }

    pub fn leaf(value: impl Into<String>) -> Self {
        Self::new(IndexField::LeafName, value.into().to_ascii_lowercase())
    }

    pub fn component(value: impl Into<String>) -> Self {
        Self::new(IndexField::Component, value.into().to_ascii_lowercase())
    }

    pub fn origin(origin: RecordOrigin) -> Self {
        Self::new(IndexField::Origin, origin.as_str())
    }

    pub fn depth(depth: usize) -> Self {
        Self::new(IndexField::Depth, depth.to_string())
    }

    pub fn rank_bucket(bucket: usize) -> Self {
        Self::new(IndexField::RankBucket, bucket.to_string())
    }

    pub fn time_bucket(bucket: u64) -> Self {
        Self::new(IndexField::TimeBucket, bucket.to_string())
    }

    pub fn display(&self) -> String {
        format!("{}:{}", self.field.as_str(), self.value)
    }
}

#[derive(Clone, Debug)]
pub struct IndexedRecord {
    pub id: usize,
    pub record: HistoryRecord<'static>,
    pub keys: Vec<IndexKey>,
}

impl IndexedRecord {
    pub fn new(id: usize, record: HistoryRecord<'static>) -> Self {
        let keys = keys_for_record(&record);
        Self { id, record, keys }
    }

    pub fn contains_key(&self, key: &IndexKey) -> bool {
        self.keys.iter().any(|existing| existing == key)
    }

    pub fn key_strings(&self) -> Vec<String> {
        self.keys.iter().map(IndexKey::display).collect()
    }
}

#[derive(Clone, Debug, Default)]
pub struct HistoryIndex {
    records: Vec<IndexedRecord>,
    postings: BTreeMap<IndexKey, BTreeSet<usize>>,
    path_to_id: HashMap<String, usize>,
}

impl HistoryIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_records(records: Vec<HistoryRecord<'static>>) -> Self {
        let mut index = Self::new();

        for record in records {
            index.insert(record);
        }

        index
    }

    pub fn insert(&mut self, record: HistoryRecord<'static>) -> usize {
        let id = self.records.len();
        let indexed = IndexedRecord::new(id, record);
        let path_key = normalize_key(indexed.record.path.as_ref());

        for key in &indexed.keys {
            self.postings.entry(key.clone()).or_default().insert(id);
        }

        self.path_to_id.insert(path_key, id);
        self.records.push(indexed);
        id
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn records(&self) -> Vec<HistoryRecord<'static>> {
        self.records.iter().map(|item| item.record.clone()).collect()
    }

    pub fn get(&self, id: usize) -> Option<&HistoryRecord<'static>> {
        self.records.get(id).map(|item| &item.record)
    }

    pub fn get_indexed(&self, id: usize) -> Option<&IndexedRecord> {
        self.records.get(id)
    }

    pub fn lookup_path(&self, path: &str) -> Option<&HistoryRecord<'static>> {
        let key = normalize_key(path);
        let id = self.path_to_id.get(&key)?;
        self.get(*id)
    }

    pub fn posting_count(&self) -> usize {
        self.postings.values().map(BTreeSet::len).sum()
    }

    pub fn unique_key_count(&self) -> usize {
        self.postings.len()
    }

    pub fn ids_for_key(&self, key: &IndexKey) -> Vec<usize> {
        self.postings
            .get(key)
            .map(|ids| ids.iter().copied().collect())
            .unwrap_or_default()
    }

    pub fn records_for_key(&self, key: &IndexKey) -> Vec<HistoryRecord<'static>> {
        self.ids_for_key(key)
            .into_iter()
            .filter_map(|id| self.get(id).cloned())
            .collect()
    }

    pub fn search_component(&self, component: &str) -> Vec<HistoryRecord<'static>> {
        self.records_for_key(&IndexKey::component(component))
    }

    pub fn search_leaf(&self, leaf: &str) -> Vec<HistoryRecord<'static>> {
        self.records_for_key(&IndexKey::leaf(leaf))
    }

    pub fn search_origin(&self, origin: RecordOrigin) -> Vec<HistoryRecord<'static>> {
        self.records_for_key(&IndexKey::origin(origin))
    }

    pub fn search_depth(&self, depth: usize) -> Vec<HistoryRecord<'static>> {
        self.records_for_key(&IndexKey::depth(depth))
    }

    pub fn search_text(&self, query: &str, now: TimestampValue) -> Vec<HistoryRecord<'static>> {
        let matcher = HistoryMatcher::new(MatchOptions::smart());
        matcher
            .search(&self.records(), query, now)
            .into_iter()
            .map(|result| result.record)
            .collect()
    }

    pub fn top_ranked(&self, now: TimestampValue, limit: usize) -> Vec<HistoryRecord<'static>> {
        let mut records = self.records();
        let scorer = HistoryScorer::balanced(now);
        scorer.sort_records(&mut records);
        records.truncate(limit);
        records
    }

    pub fn remove_by_path(&mut self, path: &str) -> Option<HistoryRecord<'static>> {
        let key = normalize_key(path);
        let id = *self.path_to_id.get(&key)?;
        let record = self.records.get(id)?.record.clone();

        self.rebuild_without_ids([id].into_iter().collect());
        Some(record)
    }

    pub fn retain<F>(&mut self, mut predicate: F)
    where
        F: FnMut(&HistoryRecord<'static>) -> bool,
    {
        let remove: HashSet<usize> = self
            .records
            .iter()
            .filter(|item| !predicate(&item.record))
            .map(|item| item.id)
            .collect();

        self.rebuild_without_ids(remove);
    }

    fn rebuild_without_ids(&mut self, remove: HashSet<usize>) {
        let records: Vec<HistoryRecord<'static>> = self
            .records
            .iter()
            .filter(|item| !remove.contains(&item.id))
            .map(|item| item.record.clone())
            .collect();

        *self = Self::from_records(records);
    }

    pub fn key_frequency(&self) -> Vec<(IndexKey, usize)> {
        let mut items: Vec<(IndexKey, usize)> = self
            .postings
            .iter()
            .map(|(key, ids)| (key.clone(), ids.len()))
            .collect();

        items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.display().cmp(&b.0.display())));
        items
    }

    pub fn compact_summary(&self) -> Vec<String> {
        let mut lines = Vec::new();

        lines.push(format!("records={}", self.len()));
        lines.push(format!("unique_keys={}", self.unique_key_count()));
        lines.push(format!("postings={}", self.posting_count()));

        for (key, count) in self.key_frequency().into_iter().take(10) {
            lines.push(format!("{}={}", key.display(), count));
        }

        lines
    }
}

pub fn keys_for_record(record: &HistoryRecord<'_>) -> Vec<IndexKey> {
    let mut keys = Vec::new();
    let path = record.path.as_ref();

    keys.push(IndexKey::full_path(path));

    if let Some(leaf) = file_name_lossy(path) {
        keys.push(IndexKey::leaf(leaf));
    }

    for component in components_for_index(path) {
        keys.push(IndexKey::component(component));
    }

    keys.push(IndexKey::origin(record.origin));
    keys.push(IndexKey::depth(path_depth(path)));
    keys.push(IndexKey::rank_bucket(rank_bucket(record.rank)));
    keys.push(IndexKey::time_bucket(time_bucket(record.last_accessed)));

    keys.sort();
    keys.dedup();
    keys
}

pub fn components_for_index(path: &str) -> Vec<String> {
    path.split(['/', '\\'])
        .filter(|part| !part.is_empty())
        .map(|part| part.trim().to_ascii_lowercase())
        .filter(|part| !part.is_empty())
        .filter(|part| part != "." && part != "..")
        .collect()
}

pub fn rank_bucket(rank: f64) -> usize {
    if !rank.is_finite() || rank <= 0.0 {
        0
    } else if rank < 1.0 {
        1
    } else if rank < 10.0 {
        2
    } else if rank < 100.0 {
        3
    } else if rank < 1000.0 {
        4
    } else {
        5
    }
}

pub fn time_bucket(timestamp: TimestampValue) -> u64 {
    if timestamp == 0 {
        0
    } else {
        timestamp / 86_400
    }
}

pub fn intersect_ids(left: &[usize], right: &[usize]) -> Vec<usize> {
    let right: HashSet<usize> = right.iter().copied().collect();
    let mut out: Vec<usize> = left.iter().copied().filter(|id| right.contains(id)).collect();
    out.sort_unstable();
    out.dedup();
    out
}

pub fn union_ids(left: &[usize], right: &[usize]) -> Vec<usize> {
    let mut set: BTreeSet<usize> = left.iter().copied().collect();
    set.extend(right.iter().copied());
    set.into_iter().collect()
}

pub fn difference_ids(left: &[usize], right: &[usize]) -> Vec<usize> {
    let right: HashSet<usize> = right.iter().copied().collect();
    left.iter().copied().filter(|id| !right.contains(id)).collect()
}

#[derive(Clone, Debug, Default)]
pub struct IndexDiagnostics {
    pub record_count: usize,
    pub unique_key_count: usize,
    pub posting_count: usize,
    pub average_keys_per_record: f64,
    pub largest_posting_key: Option<String>,
    pub largest_posting_size: usize,
}

impl IndexDiagnostics {
    pub fn from_index(index: &HistoryIndex) -> Self {
        let mut largest_posting_key = None;
        let mut largest_posting_size = 0;

        for (key, ids) in &index.postings {
            if ids.len() > largest_posting_size {
                largest_posting_size = ids.len();
                largest_posting_key = Some(key.display());
            }
        }

        let record_count = index.len();
        let posting_count = index.posting_count();
        let average_keys_per_record = if record_count == 0 {
            0.0
        } else {
            posting_count as f64 / record_count as f64
        };

        Self {
            record_count,
            unique_key_count: index.unique_key_count(),
            posting_count,
            average_keys_per_record,
            largest_posting_key,
            largest_posting_size,
        }
    }

    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();

        lines.push(format!("record_count={}", self.record_count));
        lines.push(format!("unique_key_count={}", self.unique_key_count));
        lines.push(format!("posting_count={}", self.posting_count));
        lines.push(format!("average_keys_per_record={:.3}", self.average_keys_per_record));

        if let Some(key) = &self.largest_posting_key {
            lines.push(format!("largest_posting_key={key}"));
            lines.push(format!("largest_posting_size={}", self.largest_posting_size));
        }

        lines
    }
}

pub fn build_index_and_diagnostics(records: Vec<HistoryRecord<'static>>) -> (HistoryIndex, IndexDiagnostics) {
    let index = HistoryIndex::from_records(records);
    let diagnostics = IndexDiagnostics::from_index(&index);
    (index, diagnostics)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_index() {
        let records = vec![
            HistoryRecord::new("/home/me/project", 10.0, 10, RecordOrigin::Z).into_owned(),
            HistoryRecord::new("/tmp/cache", 1.0, 5, RecordOrigin::Manual).into_owned(),
        ];

        let index = HistoryIndex::from_records(records);
        assert_eq!(index.len(), 2);
        assert!(!index.search_component("project").is_empty());
    }

    #[test]
    fn computes_id_sets() {
        assert_eq!(intersect_ids(&[1, 2, 3], &[2, 3, 4]), vec![2, 3]);
        assert_eq!(union_ids(&[1, 2], &[2, 3]), vec![1, 2, 3]);
        assert_eq!(difference_ids(&[1, 2, 3], &[2]), vec![1, 3]);
    }
}


