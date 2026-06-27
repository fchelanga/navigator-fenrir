#[cfg(any(fuzzing, test, debug_assertions))]
pub fn fuzz_import_line_for_fenrir(data: &[u8]) {
    crate::import::fuzz_import_line_for_fenrir(data);
    crate::history::fuzz_api::fuzz_history_bytes(data);
    crate::db::fuzz_db_bytes(data);
}


