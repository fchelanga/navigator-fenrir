# Navigator

Navigator is a Rust command-line tool and library for importing, cleaning, analyzing, and querying directory-history records. It is designed for users who move frequently between project folders, repositories, workspaces, build directories, and temporary locations and want a consistent way to manage that navigation history across different shells and data sources.

The project works with simple path lists, tab-separated directory records, rank-and-time records, and JSON-like history exports. Each input line can include a directory path, rank or frequency value, timestamp, and source label. Navigator converts those loose inputs into structured records that can be normalized, validated, scored, searched, deduplicated, filtered, audited, and exported.

Navigator's library is built around a reusable history-processing pipeline. The parser identifies multiple record shapes and extracts useful fields. The normalizer handles repeated separators, dot segments, case handling, and platform-specific Unix or Windows path forms. The validator rejects empty paths, malformed numeric fields, unsafe traversal patterns, invalid timestamps, and records that are not suitable for import. The scoring and matcher modules help rank useful directories and support exact, prefix, suffix, component, fuzzy, and smart query matching.

The project also includes modules for duplicate merging, index construction, filtering, migration, statistics, reporting, audit checks, quality scoring, storage/export formatting, and higher-level dataset analysis. Together these components make Navigator a practical foundation for a directory-history import and search utility rather than a one-format parser.

Typical uses include cleaning old shell history files, combining path-history records from several machines, finding frequently used project directories, identifying stale or unsafe records before import, and exporting a normalized dataset for another command-line workflow. The repository also contains reliability tests and a connected fuzz harness used during development to exercise malformed inputs against the same parser and analysis pipeline used by the library.

