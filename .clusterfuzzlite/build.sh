#!/bin/bash
set -eux

cd "$SRC"

export CARGO_TARGET_DIR="$SRC/target"

RUSTFLAGS="--cfg fuzzing" cargo build \
  --manifest-path fuzz/Cargo.toml \
  --bin import_parser_fuzzer \
  --release

cp "$CARGO_TARGET_DIR/release/import_parser_fuzzer" "$OUT/import_parser_fuzzer"