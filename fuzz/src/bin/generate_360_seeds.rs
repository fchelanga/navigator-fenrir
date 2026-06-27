use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use navigator::db::Database;

fn main() -> io::Result<()> {
    let out_dir = PathBuf::from("fuzz/corpus/full_360");
    if out_dir.exists() {
        fs::remove_dir_all(&out_dir)?;
    }
    fs::create_dir_all(&out_dir)?;

    let mut count = 0usize;

    count += write_path_families(&out_dir)?;
    count += write_record_families(&out_dir)?;
    count += write_query_families(&out_dir)?;
    count += write_mixed_blobs(&out_dir)?;
    count += write_invalid_utf8_blobs(&out_dir)?;
    count += write_db_families(&out_dir)?;
    count += write_xorshift_entropy(&out_dir)?;

    if count < 360 {
        return Err(io::Error::other(format!(
            "seed count below target: {count} (expected >= 360)"
        )));
    }

    println!("generated {count} seeds at {}", out_dir.display());
    Ok(())
}

fn write_path_families(out_dir: &Path) -> io::Result<usize> {
    let mut n = 0usize;
    let mut i = 0usize;

    // empty / whitespace-ish
    for item in ["", " ", "\t", "\n", "\r\n"] {
        write_seed(out_dir, &format!("path_empty_{i:03}"), item.as_bytes())?;
        i += 1;
        n += 1;
    }

    // unix / windows / relative / traversal / repeated slashes / deep paths / long paths
    for depth in 1..=40 {
        let unix = format!("/tmp/{}", "a/".repeat(depth));
        write_seed(out_dir, &format!("path_unix_deep_{depth:03}"), unix.as_bytes())?;
        n += 1;

        let win = format!("C:\\\\Users\\\\tester\\\\{}", "x\\".repeat(depth));
        write_seed(out_dir, &format!("path_windows_deep_{depth:03}"), win.as_bytes())?;
        n += 1;

        let rel = format!("project/{}/src", "mod/".repeat(depth.min(16)));
        write_seed(out_dir, &format!("path_relative_{depth:03}"), rel.as_bytes())?;
        n += 1;

        let traversal = format!("../../{}/etc/passwd", "../".repeat(depth.min(16)));
        write_seed(out_dir, &format!("path_traversal_{depth:03}"), traversal.as_bytes())?;
        n += 1;

        let repeated = format!("//tmp/////a////b////{}////", "z".repeat(depth.min(32)));
        write_seed(out_dir, &format!("path_repeated_slash_{depth:03}"), repeated.as_bytes())?;
        n += 1;
    }

    for len in [128usize, 256, 512, 1024, 2048, 3072, 4096, 8192] {
        let long = format!("/{}", "l".repeat(len));
        write_seed(out_dir, &format!("path_long_{len:05}"), long.as_bytes())?;
        n += 1;
    }

    Ok(n)
}

fn write_record_families(out_dir: &Path) -> io::Result<usize> {
    let mut n = 0usize;

    // z / z.lua / zsh-z / fasd / autojump / malformed tab / rank & timestamp edges
    for i in 0..80usize {
        let z = format!(
            "/tmp/z{i}|{}|{}\n",
            if i % 9 == 0 { "1e309".to_string() } else { (i as f64 * 1.25).to_string() },
            if i % 13 == 0 { "18446744073709551615".to_string() } else { (1_700_000_000u64 + i as u64).to_string() }
        );
        write_seed(out_dir, &format!("record_z_{i:03}"), z.as_bytes())?;
        n += 1;

        let z_lua = format!("/home/u/proj{i}|{}|{}\n", (i + 1) as f64, 1_600_000_000u64 + i as u64);
        write_seed(out_dir, &format!("record_zlua_{i:03}"), z_lua.as_bytes())?;
        n += 1;

        let zshz = format!("~/work/{i}|{}|{}\n", (i + 2) as f64, if i % 7 == 0 { 0 } else { 1_650_000_000 + i as u64 });
        write_seed(out_dir, &format!("record_zshz_{i:03}"), zshz.as_bytes())?;
        n += 1;

        let fasd = format!("/var/tmp/fasd{i}|{}|{}|extra{}\n", i as f64 + 0.1, 1_550_000_000u64 + i as u64, i);
        write_seed(out_dir, &format!("record_fasd_{i:03}"), fasd.as_bytes())?;
        n += 1;

        let autojump = format!(
            "{}\t/tmp/autojump/{i}\n",
            match i % 6 {
                0 => "nan".to_string(),
                1 => "inf".to_string(),
                2 => "-1".to_string(),
                _ => (i as f64 * 10.0).to_string(),
            }
        );
        write_seed(out_dir, &format!("record_autojump_{i:03}"), autojump.as_bytes())?;
        n += 1;

        let malformed_tab = format!("{}\t\t/tmp/malformed/{}\n", "x".repeat(i % 8), i);
        write_seed(out_dir, &format!("record_malformed_tab_{i:03}"), malformed_tab.as_bytes())?;
        n += 1;

        let atuin_json = format!(
            "{{\"cwd\":\"/tmp/atuin/{i}\",\"timestamp\":{},\"query\":\"q{}\"}}\n",
            if i % 11 == 0 { "18446744073709551615".to_string() } else { (1_700_000_000u64 + i as u64).to_string() },
            i
        );
        write_seed(out_dir, &format!("record_atuin_json_{i:03}"), atuin_json.as_bytes())?;
        n += 1;

        let malformed_json = format!("{{\"cwd\":\"/tmp/bad/{i}\",\"timestamp\":{},\n", i);
        write_seed(out_dir, &format!("record_bad_json_{i:03}"), malformed_json.as_bytes())?;
        n += 1;
    }

    // duplicate-heavy multi-line blobs
    for i in 0..24usize {
        let mut blob = String::new();
        for j in 0..16usize {
            let p = if j % 2 == 0 { "/tmp/dup/a" } else { "/tmp/dup/b" };
            blob.push_str(&format!("{p}|{}|{}\n", i + j, 1_700_000_000u64 + j as u64));
        }
        write_seed(out_dir, &format!("record_duplicate_blob_{i:03}"), blob.as_bytes())?;
        n += 1;
    }

    Ok(n)
}

fn write_query_families(out_dir: &Path) -> io::Result<usize> {
    let mut n = 0usize;
    let queries = [
        "project alpha beta",
        "depth>2 rank>10 origin:manual",
        "depth<1 rank<0 ext:rs",
        "C:\\Users\\tester\\work",
        "/tmp/a/b/c",
        "../../etc/passwd",
        "alpha*beta?gamma",
        "name:foo|bar;baz",
        "unicode café 東京 π λ",
        "punctuation !@#$%^&*()[]{}<>",
        "slash / backslash \\\\ mix",
        "\"quoted phrase\" next",
    ];

    for i in 0..96usize {
        let q = queries[i % queries.len()];
        let line = format!("{q} {} {}\n", i, "x".repeat(i % 31));
        write_seed(out_dir, &format!("query_text_{i:03}"), line.as_bytes())?;
        n += 1;
    }

    // invalid-byte query blobs
    for i in 0..24usize {
        let mut bytes = vec![0xff, 0xfe, 0xfd, 0x00, 0x80, 0xc0, 0xaf];
        bytes.extend(format!("query{i}").as_bytes());
        bytes.push(b'\n');
        write_seed(out_dir, &format!("query_invalid_bytes_{i:03}"), &bytes)?;
        n += 1;
    }

    Ok(n)
}

fn write_mixed_blobs(out_dir: &Path) -> io::Result<usize> {
    let mut n = 0usize;
    for i in 0..80usize {
        let autojump_rank = if i % 5 == 0 { "nan".to_string() } else { (i * 7).to_string() };
        let blob = format!(
            "/tmp/mix/{i}|{}|{}\n{}\t/tmp/mix/{i}\n{{\"cwd\":\"/tmp/mix/{i}\",\"timestamp\":{}}}\nrank>{} depth<{}\n",
            i as f64 / 3.0,
            1_600_000_000u64 + i as u64,
            autojump_rank,
            1_700_000_000u64 + i as u64,
            i,
            i % 16
        );
        write_seed(out_dir, &format!("mixed_blob_{i:03}"), blob.as_bytes())?;
        n += 1;
    }
    Ok(n)
}

fn write_invalid_utf8_blobs(out_dir: &Path) -> io::Result<usize> {
    let mut n = 0usize;
    for i in 0..40usize {
        let mut bytes = vec![0xff, 0xfe, 0xfd, (i & 0xff) as u8, 0x80, 0x81, 0x82];
        bytes.extend_from_slice(b"/tmp/");
        bytes.extend_from_slice(format!("bad{i}").as_bytes());
        bytes.push(0);
        write_seed(out_dir, &format!("invalid_utf8_{i:03}"), &bytes)?;
        n += 1;
    }
    Ok(n)
}

fn write_db_families(out_dir: &Path) -> io::Result<usize> {
    let mut n = 0usize;
    let valid_empty = make_valid_db_seed(out_dir, "db_valid_empty", &[])?;
    let valid_small = make_valid_db_seed(
        out_dir,
        "db_valid_small",
        &[
            ("/tmp/a", 1.0, 1_700_000_001),
            ("/tmp/b", 2.0, 1_700_000_002),
            ("/tmp/c", 3.0, 1_700_000_003),
        ],
    )?;
    let valid_mixed = make_valid_db_seed(
        out_dir,
        "db_valid_mixed",
        &[
            ("/home/user/project", 10.0, 1_710_000_000),
            ("C:\\Users\\Test\\Work", 2.0, 1_610_000_000),
            ("../../relative/path", 1.0, 1),
        ],
    )?;
    n += 3;

    n += write_truncations(out_dir, "db_trunc_empty", &valid_empty, 48)?;
    n += write_truncations(out_dir, "db_trunc_small", &valid_small, 96)?;
    n += write_truncations(out_dir, "db_trunc_mixed", &valid_mixed, 96)?;

    n += write_with_versions(
        out_dir,
        "db_version_small",
        &valid_small,
        &[0, 1, 2, 4, 5, 6, 7, 99, u32::MAX],
    )?;
    n += write_with_versions(
        out_dir,
        "db_version_mixed",
        &valid_mixed,
        &[0, 3, 4, 8, 16, 1024, u32::MAX - 1],
    )?;

    n += write_bitflips(out_dir, "db_bitflip_small", &valid_small, 64)?;
    n += write_bitflips(out_dir, "db_bitflip_mixed", &valid_mixed, 64)?;
    Ok(n)
}

fn write_xorshift_entropy(out_dir: &Path) -> io::Result<usize> {
    let mut state = 0x3605EEDu64;
    let mut n = 0usize;
    for i in 0..64usize {
        let len = match i % 8 {
            0 => 1,
            1 => 7,
            2 => 15,
            3 => 32,
            4 => 64,
            5 => 128,
            6 => 256,
            _ => 512,
        };
        let mut out = vec![0u8; len];
        for b in &mut out {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state & 0xff) as u8;
        }
        write_seed(out_dir, &format!("entropy_xorshift_{i:03}_{len:04}"), &out)?;
        n += 1;
    }
    Ok(n)
}

fn write_seed(out_dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    fs::write(out_dir.join(name), bytes)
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

fn write_truncations(out_dir: &Path, prefix: &str, bytes: &[u8], max_len: usize) -> io::Result<usize> {
    let mut count = 0usize;
    let max = bytes.len().min(max_len);
    for len in 0..=max {
        fs::write(out_dir.join(format!("{prefix}_{len:03}")), &bytes[..len])?;
        count += 1;
    }
    Ok(count)
}

fn write_with_versions(out_dir: &Path, prefix: &str, bytes: &[u8], versions: &[u32]) -> io::Result<usize> {
    if bytes.len() < 4 {
        return Ok(0);
    }
    let mut count = 0usize;
    for version in versions {
        let mut mutated = bytes.to_vec();
        mutated[0..4].copy_from_slice(&version.to_le_bytes());
        fs::write(out_dir.join(format!("{prefix}_{version}")), mutated)?;
        count += 1;
    }
    Ok(count)
}

fn write_bitflips(out_dir: &Path, prefix: &str, bytes: &[u8], limit: usize) -> io::Result<usize> {
    let mut count = 0usize;
    let flips = bytes.len().min(limit);
    for i in 0..flips {
        let mut mutated = bytes.to_vec();
        mutated[i] ^= 0xFF;
        fs::write(out_dir.join(format!("{prefix}_{i:03}")), mutated)?;
        count += 1;
    }
    Ok(count)
}
