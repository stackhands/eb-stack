#!/bin/sh
# Run every cargo-fuzz target with a bounded number of runs.
# EB_STACK_FUZZ_LIMIT is the run count per target, from 1 to 1000000.
# The committed corpus in tests/fuzz_corpus is copied before the run, so
# libFuzzer never writes into it.
set -eu

limit=${EB_STACK_FUZZ_LIMIT:-1000}
case $limit in
'' | *[!0-9]*)
    echo "EB_STACK_FUZZ_LIMIT must be a whole number from 1 to 1000000" >&2
    exit 2
    ;;
esac
if [ "$limit" -lt 1 ] || [ "$limit" -gt 1000000 ]; then
    echo "EB_STACK_FUZZ_LIMIT must be a whole number from 1 to 1000000" >&2
    exit 2
fi

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
toolchain=${EB_STACK_FUZZ_TOOLCHAIN:-nightly}
work="$root/target/fuzz-corpus"
targets="easyconfig easystack cli domain version modulerc patch osv sbom manifest spack wheel pypi cran cargo emit scratch progress"
if [ "$#" -gt 0 ]; then
    targets="$*"
fi

cargo "+$toolchain" fuzz build --fuzz-dir fuzz
for target in $targets; do
    dir="$work/$target"
    mkdir -p "$dir"
    if [ -d "tests/fuzz_corpus/$target" ]; then
        cp "tests/fuzz_corpus/$target/"* "$dir/"
    fi
    cargo "+$toolchain" fuzz run --fuzz-dir fuzz "$target" "$dir" -- \
        -runs="$limit" -max_len=65536 -timeout=10 -rss_limit_mb=2048
done
