use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use navigator::db::Database;

fn main() -> io::Result<()> {
    let out_dir = PathBuf::from("fuzz/corpus/db_focus");
    fs::create_dir_all(&out_dir)?;

    let valid_empty = make_valid_db_seed(&out_dir, "valid_empty", &[])?;
    let valid_small = make_valid_db_seed(
        &out_dir,
        "valid_small",
        &[
            ("/tmp/a", 1.0, 1_700_000_001),
            ("/tmp/b", 3.5, 1_700_000_002),
            ("/tmp/c", 7.25, 1_700_000_003),
        ],
    )?;
    let valid_mixed = make_valid_db_seed(
        &out_dir,
        "valid_mixed_paths",
        &[
            ("/home/user/project", 10.0, 1_710_000_000),
            ("C:\\Users\\Test\\Work", 2.0, 1_610_000_000),
            ("~/workspace/demo", 0.5, 0),
            ("../../relative/path", 1.0, 1),
        ],
    )?;

    // Truncated variants of valid bytes to target split/version/deserialize paths.
    write_truncations(&out_dir, "trunc_empty", &valid_empty, 16)?;
    write_truncations(&out_dir, "trunc_small", &valid_small, 64)?;
    write_truncations(&out_dir, "trunc_mixed", &valid_mixed, 64)?;

    // Header/version corruptions.
    write_with_versions(&out_dir, "version_mutant_small", &valid_small, &[0, 1, 2, 4, u32::MAX])?;
    write_with_versions(&out_dir, "version_mutant_mixed", &valid_mixed, &[5, 6, 10, 99])?;

    // Bitflip corruptions at deterministic positions.
    write_bitflips(&out_dir, "bitflip_small", &valid_small, 48)?;
    write_bitflips(&out_dir, "bitflip_mixed", &valid_mixed, 48)?;

    // Deterministic pseudo-random blobs for deserialize failure behavior.
    write_xorshift_blobs(&out_dir, 0xD1B5EED_u64, &[1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 64, 128, 256, 512, 1024])?;

    println!("generated db-focused corpus at {}", out_dir.display());
    Ok(())
}

fn make_valid_db_seed(out_dir: &Path, name: &str, records: &[(&str, f64, u64)]) -> io::Result<Vec<u8>> {
    let tmp_dir = out_dir.join(format!("__tmp_{name}"));
    if tmp_dir.exists() {
        fs::remove_dir_all(&tmp_dir)?;
    }
    fs::create_dir_all(&tmp_dir)?;

    let mut db = Database::open_dir(&tmp_dir).expect("open temp db");
    if records.is_empty() {
        db.add_unchecked("/tmp/_seed_empty_marker".to_string(), 1.0, 1);
        let _ = db.remove("/tmp/_seed_empty_marker");
    } else {
        for (path, rank, last_accessed) in records {
            db.add_unchecked((*path).to_string(), *rank, *last_accessed);
        }
    }
    db.save().expect("save temp db");

    let db_path = tmp_dir.join("db.zo");
    let bytes = fs::read(&db_path)?;
    fs::write(out_dir.join(name), &bytes)?;
    fs::remove_dir_all(&tmp_dir)?;
    Ok(bytes)
}

fn write_truncations(out_dir: &Path, prefix: &str, bytes: &[u8], max_len: usize) -> io::Result<()> {
    let max = bytes.len().min(max_len);
    for len in 0..=max {
        fs::write(out_dir.join(format!("{prefix}_{len:03}")), &bytes[..len])?;
    }
    Ok(())
}

fn write_with_versions(out_dir: &Path, prefix: &str, bytes: &[u8], versions: &[u32]) -> io::Result<()> {
    if bytes.len() < 4 {
        return Ok(());
    }
    for version in versions {
        let mut mutated = bytes.to_vec();
        mutated[0..4].copy_from_slice(&version.to_le_bytes());
        fs::write(out_dir.join(format!("{prefix}_{version}")), mutated)?;
    }
    Ok(())
}

fn write_bitflips(out_dir: &Path, prefix: &str, bytes: &[u8], limit: usize) -> io::Result<()> {
    let flips = bytes.len().min(limit);
    for i in 0..flips {
        let mut mutated = bytes.to_vec();
        mutated[i] ^= 0xFF;
        fs::write(out_dir.join(format!("{prefix}_idx_{i:03}")), mutated)?;
    }
    Ok(())
}

fn write_xorshift_blobs(out_dir: &Path, mut state: u64, lengths: &[usize]) -> io::Result<()> {
    for (idx, len) in lengths.iter().copied().enumerate() {
        let mut out = vec![0u8; len];
        for b in &mut out {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state & 0xFF) as u8;
        }
        fs::write(out_dir.join(format!("xorshift_{idx:02}_{len:04}")), out)?;
    }
    Ok(())
}
