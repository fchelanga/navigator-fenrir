use std::fmt;

use crate::history::record::RecordOrigin;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum HistoryFormat {
    Z,
    Autojump,
    Fasd,
    ZLua,
    ZshZ,
    AtuinJson,
    PlainPath,
    Unknown,
}

impl HistoryFormat {
    pub fn origin(self) -> RecordOrigin {
        match self {
            HistoryFormat::Z => RecordOrigin::Z,
            HistoryFormat::Autojump => RecordOrigin::Autojump,
            HistoryFormat::Fasd => RecordOrigin::Fasd,
            HistoryFormat::ZLua => RecordOrigin::ZLua,
            HistoryFormat::ZshZ => RecordOrigin::ZshZ,
            HistoryFormat::AtuinJson => RecordOrigin::Atuin,
            HistoryFormat::PlainPath => RecordOrigin::Manual,
            HistoryFormat::Unknown => RecordOrigin::Unknown,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            HistoryFormat::Z => "z",
            HistoryFormat::Autojump => "autojump",
            HistoryFormat::Fasd => "fasd",
            HistoryFormat::ZLua => "z-lua",
            HistoryFormat::ZshZ => "zsh-z",
            HistoryFormat::AtuinJson => "atuin-json",
            HistoryFormat::PlainPath => "plain-path",
            HistoryFormat::Unknown => "unknown",
        }
    }

    pub fn expected_separator(self) -> Option<char> {
        match self {
            HistoryFormat::Z => Some('|'),
            HistoryFormat::Autojump => Some('\t'),
            HistoryFormat::Fasd => Some('|'),
            HistoryFormat::ZLua => Some('|'),
            HistoryFormat::ZshZ => Some('|'),
            HistoryFormat::AtuinJson => None,
            HistoryFormat::PlainPath => None,
            HistoryFormat::Unknown => None,
        }
    }

    pub fn expected_min_fields(self) -> usize {
        match self {
            HistoryFormat::Z => 3,
            HistoryFormat::Autojump => 2,
            HistoryFormat::Fasd => 3,
            HistoryFormat::ZLua => 3,
            HistoryFormat::ZshZ => 3,
            HistoryFormat::AtuinJson => 1,
            HistoryFormat::PlainPath => 1,
            HistoryFormat::Unknown => 0,
        }
    }

    pub fn is_structured(self) -> bool {
        !matches!(self, HistoryFormat::PlainPath | HistoryFormat::Unknown)
    }
}

impl fmt::Display for HistoryFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FormatScore {
    pub format: HistoryFormat,
    pub score: u32,
    pub reason: String,
}

impl FormatScore {
    pub fn new(format: HistoryFormat, score: u32, reason: impl Into<String>) -> Self {
        Self { format, score, reason: reason.into() }
    }
}

#[derive(Clone, Debug)]
pub struct FormatProbe {
    samples: Vec<String>,
}

impl FormatProbe {
    pub fn new() -> Self {
        Self { samples: Vec::new() }
    }

    pub fn push_line(&mut self, line: impl Into<String>) {
        let line = line.into();
        if !line.trim().is_empty() {
            self.samples.push(line);
        }
    }

    pub fn from_lines<'a>(lines: impl IntoIterator<Item = &'a str>) -> Self {
        let mut probe = Self::new();
        for line in lines {
            probe.push_line(line);
        }
        probe
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn best_guess(&self) -> HistoryFormat {
        self.rank_formats()
            .into_iter()
            .max_by_key(|score| score.score)
            .map(|score| score.format)
            .unwrap_or(HistoryFormat::Unknown)
    }

    pub fn rank_formats(&self) -> Vec<FormatScore> {
        let mut scores = vec![
            self.score_z(),
            self.score_autojump(),
            self.score_fasd(),
            self.score_z_lua(),
            self.score_zsh_z(),
            self.score_atuin_json(),
            self.score_plain_path(),
        ];

        scores.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.format.name().cmp(b.format.name())));
        scores
    }

    fn score_z(&self) -> FormatScore {
        let mut score = 0;

        for line in &self.samples {
            if looks_like_z_line(line) {
                score += 10;
            } else if line.contains('|') {
                score += 2;
            }
        }

        FormatScore::new(HistoryFormat::Z, score, "z style path|rank|last_accessed lines")
    }

    fn score_autojump(&self) -> FormatScore {
        let mut score = 0;

        for line in &self.samples {
            if looks_like_autojump_line(line) {
                score += 10;
            } else if line.contains('\t') {
                score += 2;
            }
        }

        FormatScore::new(HistoryFormat::Autojump, score, "autojump style rank<TAB>path lines")
    }

    fn score_fasd(&self) -> FormatScore {
        let mut score = 0;

        for line in &self.samples {
            if looks_like_fasd_line(line) {
                score += 8;
            } else if line.matches('|').count() >= 2 {
                score += 1;
            }
        }

        FormatScore::new(HistoryFormat::Fasd, score, "fasd style path/rank/time lines")
    }

    fn score_z_lua(&self) -> FormatScore {
        let mut score = 0;

        for line in &self.samples {
            if line.contains('|') && line.contains('/') && line.split('|').count() >= 3 {
                score += 5;
            }
            if line.contains("frecent") || line.contains("timestamp") {
                score += 3;
            }
        }

        FormatScore::new(HistoryFormat::ZLua, score, "z.lua-compatible pipe separated lines")
    }

    fn score_zsh_z(&self) -> FormatScore {
        let mut score = 0;

        for line in &self.samples {
            if line.contains('|') && line.split('|').count() == 3 {
                score += 5;
            }
            if line.starts_with('/') || line.starts_with('~') {
                score += 2;
            }
        }

        FormatScore::new(HistoryFormat::ZshZ, score, "zsh-z-compatible history lines")
    }

    fn score_atuin_json(&self) -> FormatScore {
        let mut score = 0;

        for line in &self.samples {
            let trimmed = line.trim_start();
            if trimmed.starts_with('{') && trimmed.contains("\"cwd\"") {
                score += 12;
            } else if trimmed.starts_with('{') && trimmed.contains("\"directory\"") {
                score += 8;
            } else if trimmed.starts_with('{') && trimmed.ends_with('}') {
                score += 2;
            }
        }

        FormatScore::new(HistoryFormat::AtuinJson, score, "atuin JSON event lines")
    }

    fn score_plain_path(&self) -> FormatScore {
        let mut score = 0;

        for line in &self.samples {
            if !line.contains('|') && !line.contains('\t') && !line.trim().is_empty() {
                if line.starts_with('/') || line.starts_with("~/") || line.contains('\\') {
                    score += 4;
                }
            }
        }

        FormatScore::new(HistoryFormat::PlainPath, score, "one path per line")
    }
}

impl Default for FormatProbe {
    fn default() -> Self {
        Self::new()
    }
}

pub fn detect_format_from_line(line: &str) -> HistoryFormat {
    if looks_like_autojump_line(line) {
        return HistoryFormat::Autojump;
    }

    if looks_like_z_line(line) {
        return HistoryFormat::Z;
    }

    if looks_like_fasd_line(line) {
        return HistoryFormat::Fasd;
    }

    let trimmed = line.trim_start();
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        return HistoryFormat::AtuinJson;
    }

    if looks_like_plain_path(line) {
        return HistoryFormat::PlainPath;
    }

    HistoryFormat::Unknown
}

pub fn looks_like_z_line(line: &str) -> bool {
    let mut split = line.rsplitn(3, '|');

    let last_accessed = match split.next() {
        Some(value) => value,
        None => return false,
    };

    let rank = match split.next() {
        Some(value) => value,
        None => return false,
    };

    let path = match split.next() {
        Some(value) => value,
        None => return false,
    };

    !path.is_empty() && rank.parse::<f64>().is_ok() && last_accessed.parse::<u64>().is_ok()
}

pub fn looks_like_autojump_line(line: &str) -> bool {
    let Some((rank, path)) = line.split_once('\t') else {
        return false;
    };

    rank.parse::<f64>().is_ok() && !path.trim().is_empty()
}

pub fn looks_like_fasd_line(line: &str) -> bool {
    let pieces: Vec<&str> = line.split('|').collect();

    if pieces.len() < 3 {
        return false;
    }

    let path = pieces[0];
    let rank = pieces.get(1).copied().unwrap_or_default();
    let time = pieces.get(2).copied().unwrap_or_default();

    !path.is_empty() && rank.parse::<f64>().is_ok() && time.parse::<u64>().is_ok()
}

pub fn looks_like_plain_path(line: &str) -> bool {
    let line = line.trim();

    if line.is_empty() {
        return false;
    }

    if line.contains('|') || line.contains('\t') {
        return false;
    }

    line.starts_with('/') || line.starts_with("~/") || line.contains('\\')
}

pub fn candidate_formats_for_line(line: &str) -> Vec<HistoryFormat> {
    let mut out = Vec::new();

    if looks_like_z_line(line) {
        out.push(HistoryFormat::Z);
        out.push(HistoryFormat::ZshZ);
    }

    if looks_like_autojump_line(line) {
        out.push(HistoryFormat::Autojump);
    }

    if looks_like_fasd_line(line) {
        out.push(HistoryFormat::Fasd);
    }

    if line.trim_start().starts_with('{') {
        out.push(HistoryFormat::AtuinJson);
    }

    if looks_like_plain_path(line) {
        out.push(HistoryFormat::PlainPath);
    }

    if out.is_empty() {
        out.push(HistoryFormat::Unknown);
    }

    out
}

pub fn separator_density(line: &str, separator: char) -> f64 {
    if line.is_empty() {
        return 0.0;
    }

    let count = line.chars().filter(|c| *c == separator).count();
    count as f64 / line.chars().count() as f64
}

pub fn field_count(line: &str, separator: char) -> usize {
    if line.is_empty() {
        0
    } else {
        line.split(separator).count()
    }
}

pub fn has_balanced_json_shape(line: &str) -> bool {
    let trimmed = line.trim();

    trimmed.starts_with('{')
        && trimmed.ends_with('}')
        && trimmed.matches('{').count() == trimmed.matches('}').count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_z() {
        assert_eq!(detect_format_from_line("/tmp/project|10.5|1710000000"), HistoryFormat::Z);
    }

    #[test]
    fn detects_autojump() {
        assert_eq!(detect_format_from_line("12.5\t/tmp/project"), HistoryFormat::Autojump);
    }

    #[test]
    fn ranks_probe() {
        let probe = FormatProbe::from_lines(["/tmp/a|1|2", "/tmp/b|2|3"]);
        assert_eq!(probe.best_guess(), HistoryFormat::Z);
    }
}


