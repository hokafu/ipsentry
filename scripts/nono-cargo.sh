#!/usr/bin/env bash
# Run cargo inside nono: no network, and only target/ is writable.
#
#   scripts/nono-cargo.sh                            # test the whole workspace
#   scripts/nono-cargo.sh test -p ipsentry-wire
#   scripts/nono-cargo.sh build --release
set -euo pipefail

if [[ -n "${NONO_CAP_FILE:-}" ]]; then
    echo "error: already inside nono; run this from a normal terminal" >&2
    exit 1
fi

cd "$(dirname "${BASH_SOURCE[0]}")/.."
root=$PWD
toolchain=$(rustc --print sysroot)
cargo_home=${CARGO_HOME:-$HOME/.cargo}

(($#)) || set -- test --workspace

# Needs the network, so it runs outside nono. It downloads and unpacks crates
# (updating Cargo.lock if dependencies changed) but does not run their code.
cargo fetch

mkdir -p target/tmp
export TMPDIR=$root/target/tmp
export CARGO_TARGET_DIR=$root/target

exec nono run --block-net \
    --read "$root" \
    --allow "$root/target" \
    --read "$toolchain" \
    --read "$cargo_home" \
    --read /usr/libexec/gcc \
    --read /usr/include \
    -- cargo --locked --offline "$@"
