#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TARGET=aarch64-unknown-linux-musl
if [ "$#" -ne 1 ]; then
    echo "Usage: $0 /output/directory" >&2
    exit 2
fi
command -v aarch64-linux-gnu-gcc >/dev/null 2>&1 || {
    echo "aarch64-linux-gnu-gcc is required (install gcc-aarch64-linux-gnu)" >&2
    exit 2
}
command -v aarch64-linux-gnu-ar >/dev/null 2>&1 || {
    echo "aarch64-linux-gnu-ar is required (install binutils-aarch64-linux-gnu)" >&2
    exit 2
}
command -v sha256sum >/dev/null 2>&1 || {
    echo "sha256sum is required to create the release checksum" >&2
    exit 2
}
OUTPUT_DIR=$1
case "$OUTPUT_DIR" in
    /*) ;;
    *) OUTPUT_DIR=$(CDPATH= cd -- "$(dirname -- "$OUTPUT_DIR")" && pwd)/$(basename -- "$OUTPUT_DIR") ;;
esac
mkdir -p "$OUTPUT_DIR"
cd "$ROOT"
CC_aarch64_unknown_linux_musl=${CC_aarch64_unknown_linux_musl:-aarch64-linux-gnu-gcc}
AR_aarch64_unknown_linux_musl=${AR_aarch64_unknown_linux_musl:-aarch64-linux-gnu-ar}
# The Debian AArch64 GNU compiler is used only to produce target objects;
# rust-lld links them against Rust's bundled musl runtime. SQLite's bundled
# source otherwise enables glibc's *64 entry points, which are not exported by
# musl on 64-bit AArch64. Disable SQLite's large-file compatibility aliases
# (large files are native on AArch64) so the resulting binary remains musl
# compatible and fully static.
CFLAGS_aarch64_unknown_linux_musl=${CFLAGS_aarch64_unknown_linux_musl:--Os -DSQLITE_DISABLE_LFS -U_FILE_OFFSET_BITS -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -USQLITE_ENABLE_FTS3 -USQLITE_ENABLE_FTS3_PARENTHESIS -USQLITE_ENABLE_FTS5 -USQLITE_ENABLE_RTREE -USQLITE_ENABLE_DBSTAT_VTAB -USQLITE_ENABLE_STAT4 -USQLITE_SOUNDEX -USQLITE_ENABLE_JSON1 -DSQLITE_OMIT_DEPRECATED -DSQLITE_OMIT_UTF16 -DSQLITE_OMIT_COMPLETE -DSQLITE_OMIT_EXPLAIN}
export CC_aarch64_unknown_linux_musl AR_aarch64_unknown_linux_musl
export CFLAGS_aarch64_unknown_linux_musl
cargo build --release --target "$TARGET" --locked
install -m 0755 "target/$TARGET/release/meridian" "$OUTPUT_DIR/meridian"
install -m 0755 "target/$TARGET/release/meridian" "$OUTPUT_DIR/meridian-linux-arm64"
(cd "$OUTPUT_DIR" && sha256sum meridian > meridian.sha256 && sha256sum meridian-linux-arm64 > SHA256SUMS)
echo "Built Linux AArch64 single-file Meridian program: $OUTPUT_DIR/meridian"
