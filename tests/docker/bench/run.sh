#!/usr/bin/env bash
# Loopback throughput benchmark of the LinkFuse tunnel server in Docker. See README.md here.
#
#   bash tests/docker/bench/run.sh [--seconds <n>] [--hello none|plain|priority] [--fresh]
#
# Builds crates/linkfuse-server/examples/bench.rs in release mode in the Rust image, then runs
# it three times: down, up and both, for <n> seconds each (default 10).
#
# --seconds  how long each run measures (1 to 600).
# --hello    what the client says after the handshake (default none; see bench.rs).
# --fresh    deletes the cache volumes first (the crates and the build).
#
# Exit code: 0 when all three runs worked, 1 when one failed, 2 when the benchmark could not run
# (no Docker, Docker failed, it did not build, or it refused its options).

set -euo pipefail

# Git Bash on Windows would turn container paths such as /src into Windows paths.
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL='*'

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd -- "${HERE}/../../.." && pwd)"
# Paths given to docker itself must be native ones (C:/... in Git Bash).
REPO_DOCKER="${REPO}"
if command -v cygpath >/dev/null 2>&1; then
    REPO_DOCKER="$(cygpath -m "${REPO}")"
fi

readonly RUST_IMG="rust:1.99.1-bookworm"
readonly VOLUMES=(linkfuse-bench-cargo linkfuse-bench-target)

SECONDS_PER_RUN=10
HELLO=none
FRESH=0
while [ $# -gt 0 ]; do
    case "$1" in
        --seconds) SECONDS_PER_RUN="${2:?--seconds needs a number}"; shift ;;
        --hello) HELLO="${2:?--hello needs none, plain or priority}"; shift ;;
        --fresh) FRESH=1 ;;
        *) echo "usage: bash run.sh [--seconds <n>] [--hello none|plain|priority] [--fresh]" >&2; exit 2 ;;
    esac
    shift
done
case "${SECONDS_PER_RUN}" in
    '' | *[!0-9]*) echo "Error: --seconds must be a number from 1 to 600." >&2; exit 2 ;;
esac
if [ "${SECONDS_PER_RUN}" -lt 1 ] || [ "${SECONDS_PER_RUN}" -gt 600 ]; then
    echo "Error: --seconds must be a number from 1 to 600." >&2
    exit 2
fi
case "${HELLO}" in
    none | plain | priority) ;;
    *) echo "Error: --hello must be none, plain or priority." >&2; exit 2 ;;
esac

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
die() { printf 'Error: %s\n' "$*" >&2; exit 2; }

command -v docker >/dev/null || die "docker is not installed."
docker info >/dev/null 2>&1 || die "Docker is not running."
docker image inspect "${RUST_IMG}" >/dev/null 2>&1 || docker pull -q "${RUST_IMG}" >/dev/null
if [ "${FRESH}" = 1 ]; then
    log "Deleting the cache volumes (--fresh)."
    docker volume rm "${VOLUMES[@]}" >/dev/null 2>&1 || true
fi

# The source is mounted read-only; the build goes to the target volume. The three runs are in
# one container, so they share the same CPUs and the same build.
log "Building and running the benchmark (${SECONDS_PER_RUN} s per direction, hello ${HELLO})."
code=0
docker run --rm \
    -v "${REPO_DOCKER}:/src:ro" \
    -v linkfuse-bench-cargo:/usr/local/cargo/registry \
    -v linkfuse-bench-target:/target \
    -e CARGO_TARGET_DIR=/target \
    -w /src \
    "${RUST_IMG}" bash -c '
        set -eu
        cargo build -q --release --locked -p linkfuse-server --example bench >&2 || exit 3
        bench=/target/release/examples/bench
        echo "cpus: $(nproc); kernel: $(uname -r)"
        status=0
        for direction in down up both; do
            echo "--- direction ${direction}"
            rc=0
            "${bench}" --seconds "$1" --direction "${direction}" --hello "$2" || rc=$?
            # 2: the bench refused its command line; the other runs would too.
            if [ "${rc}" = 2 ]; then exit 4; fi
            if [ "${rc}" != 0 ]; then status=1; fi
        done
        exit "${status}"' bench "${SECONDS_PER_RUN}" "${HELLO}" || code=$?

# 125, 126 and 127 come from Docker itself: the container did not start, or its command could
# not run.
case "${code}" in
    0) ;;
    3) die "the benchmark did not build." ;;
    4) die "the benchmark refused its options." ;;
    125 | 126 | 127) die "Docker could not run the benchmark (exit ${code})." ;;
    *) log "A run failed (exit ${code})."; exit 1 ;;
esac
log "Done."
