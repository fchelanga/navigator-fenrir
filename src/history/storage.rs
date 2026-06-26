use std::fmt::Write;

use crate::history::parser::HistoryParser;
use crate::history::record::{HistoryRecord, RecordOrigin, TimestampValue};
use crate::history::stats::HistoryStats;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExportFormat {
    Z,
    Autojump,
    Plain,
    Csv,
    JsonLines,
    Debug,
}

impl ExportFormat {
    pub fn extension(self) -> &'static str {
        match self {
            ExportFormat::Z => "z",
            ExportFormat::Autojump => "autojump",
            ExportFormat::Plain => "txt",
            ExportFormat::Csv => "csv",
            ExportFormat::JsonLines => "jsonl",
            ExportFormat::Debug => "debug",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ExportOptions {
    pub format: ExportFormat,
    pub include_header: bool,
    pub max_records: Option<usize>,
    pub stable_order: bool,
}

impl ExportOptions {
    pub fn z() -> Self {
        Self {
            format: ExportFormat::Z,
            include_header: false,
            max_records: None,
            stable_order: true,
        }
    }

    pub fn csv() -> Self {
        Self {
            format: ExportFormat::Csv,
            include_header: true,
            max_records: None,
            stable_order: true,
        }
    }

    pub fn json_lines() -> Self {
        Self {
            format: ExportFormat::JsonLines,
            include_header: false,
            max_records: None,
            stable_order: true,
        }
    }
}

#[derive(Clone, Debug)]
pub struct HistorySnapshot {
    pub records: Vec<HistoryRecord<'static>>,
    pub created_at: TimestampValue,
    pub source_name: String,
    pub stats: HistoryStats,
}

impl HistorySnapshot {
    pub fn new(records: Vec<HistoryRecord<'static>>, created_at: TimestampValue, source_name: impl Into<String>) -> Self {
        let stats = HistoryStats::from_records(&records);
        Self {
            records,
            created_at,
            source_name: source_name.into(),
            stats,
        }
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn refresh_stats(&mut self) {
        self.stats = HistoryStats::from_records(&self.records);
    }

    pub fn export(&self, options: &ExportOptions) -> String {
        export_records(&self.records, options)
    }

    pub fn summary_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();

        lines.push(format!("source={}", self.source_name));
        lines.push(format!("created_at={}", self.created_at));
        lines.push(format!("records={}", self.records.len()));
        lines.extend(self.stats.summarize_lines());

        lines
    }
}

pub fn parse_snapshot_from_text(input: &str, now: TimestampValue, source_name: impl Into<String>) -> HistorySnapshot {
    let parser = HistoryParser::permissive();
    let (batch, _) = parser.parse_document(input);
    HistorySnapshot::new(batch.into_vec(), now, source_name)
}

pub fn export_records(records: &[HistoryRecord<'static>], options: &ExportOptions) -> String {
    let mut records = records.to_vec();

    if options.stable_order {
        records.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| b.last_accessed.cmp(&a.last_accessed)));
    }

    if let Some(limit) = options.max_records {
        records.truncate(limit);
    }

    match options.format {
        ExportFormat::Z => export_z(&records),
        ExportFormat::Autojump => export_autojump(&records),
        ExportFormat::Plain => export_plain(&records),
        ExportFormat::Csv => export_csv(&records, options.include_header),
        ExportFormat::JsonLines => export_json_lines(&records),
        ExportFormat::Debug => export_debug(&records),
    }
}

pub fn export_z(records: &[HistoryRecord<'static>]) -> String {
    let mut out = String::new();

    for record in records {
        writeln!(out, "{}|{}|{}", record.path, record.rank, record.last_accessed).ok();
    }

    out
}

pub fn export_autojump(records: &[HistoryRecord<'static>]) -> String {
    let mut out = String::new();

    for record in records {
        writeln!(out, "{}\t{}", record.rank, record.path).ok();
    }

    out
}

pub fn export_plain(records: &[HistoryRecord<'static>]) -> String {
    let mut out = String::new();

    for record in records {
        writeln!(out, "{}", record.path).ok();
    }

    out
}

pub fn export_csv(records: &[HistoryRecord<'static>], header: bool) -> String {
    let mut out = String::new();

    if header {
        writeln!(out, "path,rank,last_accessed,origin").ok();
    }

    for record in records {
        writeln!(
            out,
            "\"{}\",{:.6},{},{}",
            record.path.replace('"', "\"\""),
            record.rank,
            record.last_accessed,
            record.origin
        )
        .ok();
    }

    out
}

pub fn export_json_lines(records: &[HistoryRecord<'static>]) -> String {
    let mut out = String::new();

    for record in records {
        writeln!(
            out,
            "{{\"path\":\"{}\",\"rank\":{},\"last_accessed\":{},\"origin\":\"{}\"}}",
            escape_json(record.path.as_ref()),
            record.rank,
            record.last_accessed,
            record.origin
        )
        .ok();
    }

    out
}

pub fn export_debug(records: &[HistoryRecord<'static>]) -> String {
    let mut out = String::new();

    for record in records {
        writeln!(out, "{record:?}").ok();
    }

    out
}

pub fn escape_json(input: &str) -> String {
    let mut out = String::new();

    for c in input.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                write!(out, "\\u{:04x}", c as u32).ok();
            }
            c => out.push(c),
        }
    }

    out
}

#[derive(Clone, Debug)]
pub struct SnapshotDiff {
    pub added: Vec<HistoryRecord<'static>>,
    pub removed: Vec<HistoryRecord<'static>>,
    pub changed: Vec<(HistoryRecord<'static>, HistoryRecord<'static>)>,
}

impl SnapshotDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }

    pub fn change_count(&self) -> usize {
        self.added.len() + self.removed.len() + self.changed.len()
    }

    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();

        lines.push(format!("added={}", self.added.len()));
        lines.push(format!("removed={}", self.removed.len()));
        lines.push(format!("changed={}", self.changed.len()));

        for record in &self.added {
            lines.push(format!("+ {}", record.path));
        }

        for record in &self.removed {
            lines.push(format!("- {}", record.path));
        }

        for (old, new) in &self.changed {
            lines.push(format!("~ {} rank {} -> {}", old.path, old.rank, new.rank));
        }

        lines
    }
}

pub fn diff_snapshots(old: &HistorySnapshot, new: &HistorySnapshot) -> SnapshotDiff {
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();

    for new_record in &new.records {
        match old.records.iter().find(|old_record| old_record.path == new_record.path) {
            Some(old_record) => {
                if old_record.rank != new_record.rank || old_record.last_accessed != new_record.last_accessed {
                    changed.push((old_record.clone(), new_record.clone()));
                }
            }
            None => added.push(new_record.clone()),
        }
    }

    for old_record in &old.records {
        if !new.records.iter().any(|new_record| new_record.path == old_record.path) {
            removed.push(old_record.clone());
        }
    }

    SnapshotDiff { added, removed, changed }
}

pub fn origin_to_export_format(origin: RecordOrigin) -> ExportFormat {
    match origin {
        RecordOrigin::Autojump => ExportFormat::Autojump,
        RecordOrigin::Z | RecordOrigin::Fasd | RecordOrigin::ZLua | RecordOrigin::ZshZ => ExportFormat::Z,
        RecordOrigin::Atuin | RecordOrigin::Manual | RecordOrigin::Unknown => ExportFormat::Plain,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_z() {
        let records = vec![HistoryRecord::new("/tmp/a", 1.0, 2, RecordOrigin::Z).into_owned()];
        let out = export_records(&records, &ExportOptions::z());
        assert!(out.contains("/tmp/a|1|2"));
    }

    #[test]
    fn diffs_snapshots() {
        let old = HistorySnapshot::new(
            vec![HistoryRecord::new("/tmp/a", 1.0, 1, RecordOrigin::Manual).into_owned()],
            1,
            "old",
        );
        let new = HistorySnapshot::new(
            vec![HistoryRecord::new("/tmp/a", 2.0, 1, RecordOrigin::Manual).into_owned()],
            2,
            "new",
        );
        let diff = diff_snapshots(&old, &new);
        assert_eq!(diff.changed.len(), 1);
    }
}


