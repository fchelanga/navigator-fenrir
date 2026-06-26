#![cfg_attr(not(target_env = "msvc"), no_main)]

use navigator::fuzz_targets::fuzz_import_line_for_fenrir;

#[cfg(not(target_env = "msvc"))]
use libfuzzer_sys::fuzz_target;

#[cfg(not(target_env = "msvc"))]
fuzz_target!(|data: &[u8]| {
    fuzz_import_line_for_fenrir(data);
});

#[cfg(target_env = "msvc")]
fn main() {
    fuzz_import_line_for_fenrir(b"/tmp/project|10|1710000000");
    fuzz_import_line_for_fenrir(b"10\t/tmp/project");
    fuzz_import_line_for_fenrir(b"{\"cwd\":\"/tmp/project\",\"timestamp\":1710000000}");
}


