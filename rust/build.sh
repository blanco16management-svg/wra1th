#!/bin/sh
# Builds the Rust part on a Mac and puts it in wra1th/. The Windows file that people get is built by GitHub, see .github/workflows/rust.yml.
set -e
cd "$(dirname "$0")"
cargo build --release
cp target/release/libwra1th_fast.dylib ../wra1th/wra1th_fast.dylib
