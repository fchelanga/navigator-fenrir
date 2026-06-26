use std::borrow::Cow;
use std::path::{Component, Path, PathBuf};

use crate::history::record::{
    HistoryRecord,
    PathKind,
    RecordOrigin,
    TimestampValue,
    classify_path,
    normalize_key,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SlashStyle {
    Preserve,
    Unix,
    Windows,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaseMode {
    Preserve,
    Lower,
    Upper,
}

#[derive(Clone, Debug)]
pub struct NormalizeOptions {
    pub slash_style: SlashStyle,
    pub case_mode: CaseMode,
    pub trim_whitespace: bool,
    pub collapse_repeated_separators: bool,
    pub remove_trailing_separator: bool,
    pub expand_home: Option<PathBuf>,
    pub resolve_dot_segments: bool,
    pub keep_root: bool,
}

impl NormalizeOptions {
    pub fn conservative() -> Self {
        Self {
            slash_style: SlashStyle::Preserve,
            case_mode: CaseMode::Preserve,
            trim_whitespace: true,
            collapse_repeated_separators: true,
            remove_trailing_separator: true,
            expand_home: None,
            resolve_dot_segments: false,
            keep_root: true,
        }
    }

    pub fn portable() -> Self {
        Self {
            slash_style: SlashStyle::Unix,
            case_mode: CaseMode::Lower,
            trim_whitespace: true,
            collapse_repeated_separators: true,
            remove_trailing_separator: true,
            expand_home: None,
            resolve_dot_segments: true,
            keep_root: true,
        }
    }

    pub fn windows() -> Self {
        Self {
            slash_style: SlashStyle::Windows,
            case_mode: CaseMode::Lower,
            trim_whitespace: true,
            collapse_repeated_separators: true,
            remove_trailing_separator: true,
            expand_home: None,
            resolve_dot_segments: true,
            keep_root: true,
        }
    }
}

impl Default for NormalizeOptions {
    fn default() -> Self {
        Self::portable()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NormalizeChange {
    TrimmedWhitespace,
    ExpandedHome,
    ConvertedSlash,
    CollapsedSeparator,
    RemovedTrailingSeparator,
    ResolvedDot,
    ResolvedParent,
    ChangedCase,
    PreservedRoot,
}

#[derive(Clone, Debug)]
pub struct NormalizeResult {
    pub original: String,
    pub normalized: String,
    pub kind_before: PathKind,
    pub kind_after: PathKind,
    pub changes: Vec<NormalizeChange>,
}

impl NormalizeResult {
    pub fn changed(&self) -> bool {
        self.original != self.normalized
    }

    pub fn change_count(&self) -> usize {
        self.changes.len()
    }

    pub fn stable_key(&self) -> String {
        normalize_key(&self.normalized)
    }
}

pub struct PathNormalizer {
    options: NormalizeOptions,
}

impl PathNormalizer {
    pub fn new(options: NormalizeOptions) -> Self {
        Self { options }
    }

    pub fn portable() -> Self {
        Self::new(NormalizeOptions::portable())
    }

    pub fn conservative() -> Self {
        Self::new(NormalizeOptions::conservative())
    }

    pub fn normalize_path(&self, input: &str) -> NormalizeResult {
        let original = input.to_string();
        let kind_before = classify_path(input);
        let mut changes = Vec::new();
        let mut path = input.to_string();

        if self.options.trim_whitespace {
            let trimmed = path.trim().to_string();
            if trimmed != path {
                changes.push(NormalizeChange::TrimmedWhitespace);
                path = trimmed;
            }
        }

        if let Some(home) = &self.options.expand_home {
            if path == "~" {
                path = home.to_string_lossy().to_string();
                changes.push(NormalizeChange::ExpandedHome);
            } else if let Some(rest) = path.strip_prefix("~/") {
                path = join_home(home, rest);
                changes.push(NormalizeChange::ExpandedHome);
            }
        }

        let converted = convert_slashes(&path, self.options.slash_style);
        if converted != path {
            changes.push(NormalizeChange::ConvertedSlash);
            path = converted;
        }

        if self.options.collapse_repeated_separators {
            let collapsed = collapse_separators(&path, self.options.slash_style);
            if collapsed != path {
                changes.push(NormalizeChange::CollapsedSeparator);
                path = collapsed;
            }
        }

        if self.options.resolve_dot_segments {
            let (resolved, dot_changes) = resolve_dot_segments(&path, self.options.slash_style);
            if resolved != path {
                path = resolved;
                changes.extend(dot_changes);
            }
        }

        if self.options.remove_trailing_separator {
            let trimmed = remove_trailing_separator(&path, self.options.keep_root);
            if trimmed != path {
                changes.push(NormalizeChange::RemovedTrailingSeparator);
                path = trimmed;
            }
        }

        let recased = apply_case(&path, self.options.case_mode);
        if recased != path {
            changes.push(NormalizeChange::ChangedCase);
            path = recased;
        }

        let kind_after = classify_path(&path);

        NormalizeResult {
            original,
            normalized: path,
            kind_before,
            kind_after,
            changes,
        }
    }

    pub fn normalize_record<'a>(&self, record: &HistoryRecord<'a>) -> HistoryRecord<'static> {
        let normalized = self.normalize_path(record.path.as_ref());

        HistoryRecord {
            path: Cow::Owned(normalized.normalized),
            rank: record.rank,
            last_accessed: record.last_accessed,
            origin: record.origin,
            location: record.location.clone(),
        }
    }

    pub fn normalize_records<'r>(&self, records: impl IntoIterator<Item = &'r HistoryRecord<'static>>) -> Vec<HistoryRecord<'static>> {
        records.into_iter().map(|record| self.normalize_record(record)).collect()
    }
}

pub fn convert_slashes(path: &str, style: SlashStyle) -> String {
    match style {
        SlashStyle::Preserve => path.to_string(),
        SlashStyle::Unix => path.replace('\\', "/"),
        SlashStyle::Windows => path.replace('/', "\\"),
    }
}

pub fn collapse_separators(path: &str, style: SlashStyle) -> String {
    let separator = match style {
        SlashStyle::Windows => '\\',
        SlashStyle::Unix | SlashStyle::Preserve => '/',
    };

    let mut out = String::with_capacity(path.len());
    let mut prev_sep = false;
    let mut chars = path.chars().peekable();

    while let Some(c) = chars.next() {
        let is_sep = c == '/' || c == '\\';

        if is_sep {
            if !prev_sep {
                out.push(separator);
            }
            prev_sep = true;
        } else {
            out.push(c);
            prev_sep = false;
        }
    }

    preserve_unc_prefix(path, out, style)
}

fn preserve_unc_prefix(original: &str, collapsed: String, style: SlashStyle) -> String {
    if matches!(style, SlashStyle::Windows) && (original.starts_with("\\\\") || original.starts_with("//")) {
        if collapsed.starts_with('\\') && !collapsed.starts_with("\\\\") {
            return format!("\\{}", collapsed);
        }
    }

    collapsed
}

pub fn remove_trailing_separator(path: &str, keep_root: bool) -> String {
    if path.is_empty() {
        return String::new();
    }

    let mut out = path.to_string();

    while out.len() > 1 && (out.ends_with('/') || out.ends_with('\\')) {
        if keep_root && is_root_like(&out) {
            break;
        }
        out.pop();
    }

    out
}

pub fn is_root_like(path: &str) -> bool {
    path == "/" || path == "\\" || is_windows_drive_root(path)
}

pub fn is_windows_drive_root(path: &str) -> bool {
    let bytes = path.as_bytes();

    bytes.len() == 3
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
        && bytes[0].is_ascii_alphabetic()
}

pub fn apply_case(path: &str, mode: CaseMode) -> String {
    match mode {
        CaseMode::Preserve => path.to_string(),
        CaseMode::Lower => path.to_ascii_lowercase(),
        CaseMode::Upper => path.to_ascii_uppercase(),
    }
}

pub fn resolve_dot_segments(path: &str, style: SlashStyle) -> (String, Vec<NormalizeChange>) {
    let separator = match style {
        SlashStyle::Windows => '\\',
        SlashStyle::Unix | SlashStyle::Preserve => '/',
    };

    let mut changes = Vec::new();
    let mut prefix = String::new();
    let mut stack: Vec<String> = Vec::new();

    let converted = convert_slashes(path, style);
    let absolute = converted.starts_with(separator);

    if absolute {
        prefix.push(separator);
    } else if converted.len() >= 3 {
        let bytes = converted.as_bytes();
        if bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/') {
            prefix.push_str(&converted[0..3]);
        }
    }

    for segment in converted.split(separator) {
        if segment.is_empty() {
            continue;
        }

        if segment == "." {
            changes.push(NormalizeChange::ResolvedDot);
            continue;
        }

        if segment == ".." {
            if stack.pop().is_some() {
                changes.push(NormalizeChange::ResolvedParent);
            } else if !absolute {
                stack.push(segment.to_string());
            }
            continue;
        }

        stack.push(segment.to_string());
    }

    let sep = separator.to_string();
    let body = stack.join(&sep);

    let resolved = if !prefix.is_empty() {
        if body.is_empty() {
            prefix
        } else if prefix.ends_with(separator) {
            format!("{prefix}{body}")
        } else {
            format!("{prefix}{separator}{body}")
        }
    } else {
        body
    };

    (resolved, changes)
}

pub fn join_home(home: &Path, rest: &str) -> String {
    let mut path = PathBuf::from(home);

    for part in rest.split(['/', '\\']) {
        if !part.is_empty() {
            path.push(part);
        }
    }

    path.to_string_lossy().to_string()
}

pub fn canonical_component_list(path: &str) -> Vec<String> {
    Path::new(path)
        .components()
        .filter_map(|component| match component {
            Component::Normal(value) => Some(value.to_string_lossy().to_ascii_lowercase()),
            Component::ParentDir => Some("..".to_string()),
            Component::CurDir => Some(".".to_string()),
            Component::RootDir => Some("/".to_string()),
            Component::Prefix(prefix) => Some(prefix.as_os_str().to_string_lossy().to_ascii_lowercase()),
        })
        .collect()
}

pub fn common_prefix_len(left: &str, right: &str) -> usize {
    let left = canonical_component_list(left);
    let right = canonical_component_list(right);

    left.iter()
        .zip(right.iter())
        .take_while(|(a, b)| a == b)
        .count()
}

pub fn path_similarity(left: &str, right: &str) -> f64 {
    let left_key = normalize_key(left);
    let right_key = normalize_key(right);

    if left_key == right_key {
        return 1.0;
    }

    let left_parts: Vec<&str> = left_key.split('/').filter(|part| !part.is_empty()).collect();
    let right_parts: Vec<&str> = right_key.split('/').filter(|part| !part.is_empty()).collect();

    if left_parts.is_empty() || right_parts.is_empty() {
        return 0.0;
    }

    let common = left_parts
        .iter()
        .zip(right_parts.iter())
        .take_while(|(a, b)| a == b)
        .count();

    let max_len = left_parts.len().max(right_parts.len());
    common as f64 / max_len as f64
}

pub fn normalize_origin_label(origin: RecordOrigin) -> &'static str {
    match origin {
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

pub fn normalize_timestamp(timestamp: TimestampValue) -> TimestampValue {
    if timestamp > 4_102_444_800 {
        timestamp / 1000
    } else {
        timestamp
    }
}

pub fn normalize_rank(rank: f64) -> f64 {
    if !rank.is_finite() || rank <= 0.0 {
        0.0
    } else if rank > 1_000_000.0 {
        rank.log10()
    } else {
        rank
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_slashes() {
        assert_eq!(convert_slashes("a\\b\\c", SlashStyle::Unix), "a/b/c");
        assert_eq!(convert_slashes("a/b/c", SlashStyle::Windows), "a\\b\\c");
    }

    #[test]
    fn collapses_separators() {
        assert_eq!(collapse_separators("/a//b///c", SlashStyle::Unix), "/a/b/c");
    }

    #[test]
    fn resolves_dot_segments() {
        let (path, changes) = resolve_dot_segments("/a/./b/../c", SlashStyle::Unix);
        assert_eq!(path, "/a/c");
        assert!(!changes.is_empty());
    }

    #[test]
    fn computes_similarity() {
        assert!(path_similarity("/a/b/c", "/a/b/d") > 0.5);
        assert_eq!(path_similarity("/a/b", "/a/b"), 1.0);
    }
}




