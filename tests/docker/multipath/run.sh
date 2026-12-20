#!/usr/bin/env bash
# Multipath simulation of LinkFuse 0.8 in Docker. See README.md in this folder.
#
#   bash tests/docker/multipath/run.sh [--rounds <n>] [--seconds <n>] [--only <case>] [--fresh]
#        [--keep] [--out <folder>]
#
# A server container (the release linkfuse-server on a TUN device), a client container
# (sim_client: the PC's multipath logic on Linux, with a TUN device and one UDP socket per
# network) and a target container (iperf3 and a UDP echo). Two networks between client and
# server are the two lines, each shaped with tc on both sides (rate, delay, loss). For case C6,
# line B is a phone on mobile data with a daily cap: its delay changes all the time.
#
# 7 gated checks run once, and 7 in each round: 28 PASS with the default 3 rounds.
#
# --rounds   how many times every check runs (default 3, 1 to 10).
# --seconds  how long each download is measured (default 20, 5 to 60), after 2 s of warm-up.
# --only     runs one case in each round: B0, C1, U1, C4, C2, C6, C3 or C5 (B0 too when the case
#            compares with it). The checks before the rounds always run.
# --fresh    deletes the cache volumes first (crates and builds).
# --keep     leaves the containers running at the end, for a look inside. Remove them with a
#            second run, or: docker rm -f linkfuse-mpsim-server linkfuse-mpsim-client
#            linkfuse-mpsim-target; docker network rm linkfuse-mpsim-a linkfuse-mpsim-b
#            linkfuse-mpsim-wan
# --out      where the logs and results go (default: a new temp folder).
#
# Exit code: 0 when every gated check passed, 1 when one failed, 2 when the test could not run.

set -euo pipefail

# Git Bash on Windows would turn container paths such as /target into Windows paths.
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL='*'

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd -- "${HERE}/../../.." && pwd)"
# Paths given to docker itself must be native ones (C:/... in Git Bash).
HERE_DOCKER="${HERE}"
REPO_DOCKER="${REPO}"
if command -v cygpath >/dev/null 2>&1; then
    HERE_DOCKER="$(cygpath -m "${HERE}")"
    REPO_DOCKER="$(cygpath -m "${REPO}")"
fi

readonly NET_A="linkfuse-mpsim-a" SUBNET_A="10.231.1.0/24" SERVER_A="10.231.1.2" CLIENT_A="10.231.1.3"
readonly NET_B="linkfuse-mpsim-b" SUBNET_B="10.231.2.0/24" SERVER_B="10.231.2.2" CLIENT_B="10.231.2.3"
readonly NET_WAN="linkfuse-mpsim-wan" SUBNET_WAN="198.51.100.0/24"
readonly SERVER_WAN="198.51.100.10" TARGET_IP="198.51.100.20"
readonly SERVER="linkfuse-mpsim-server" CLIENT="linkfuse-mpsim-client" TARGET="linkfuse-mpsim-target"
readonly BUILDER="linkfuse-mpsim-builder"
readonly IMG="linkfuse-mpsim-img"
readonly RUST_IMG="rust:1.99.1-bookworm"
readonly VOLUMES=(linkfuse-mpsim-cargo linkfuse-mpsim-target)
readonly SIM="/target/release/examples/sim_client"
readonly KEY_FILE="/root/client.key"
readonly PATH_A="${CLIENT_A},${SERVER_A}:443"
readonly PATH_B="${CLIENT_B},${SERVER_B}:443"

# The lines. Rates in kbit/s, round-trip delays in ms (half each way), loss in percent per
# direction. The queue of each side holds the one-way delay plus BUFFER_MS at the line's rate,
# in 1,500-byte packets: what a real line buffers.
readonly FAST_KBIT=20000 FAST_RTT=10
readonly SLOW_KBIT=20000 SLOW_RTT=40
readonly THIN_KBIT=5000
# A phone on mobile data. Its delay also rises by 0 to 15 ms each way (init.sh vary).
readonly MOBILE_KBIT=60000 MOBILE_RTT=30 MOBILE_RISE=15
readonly LOSS_PCT=5
readonly BUFFER_MS=100

# The gates (docs/superpowers/specs/2026-12-14-v0.8-design.md, goals 1, 2 and 5).
readonly BOND_MIN_MBIT=32
# 20 Mbit/s and a phone with 60: four downloads.
readonly MOBILE_MIN_MBIT=40
readonly MOBILE_STREAMS=4
# Line A alone must reach this: below it, the line or the tunnel is not what the others are
# compared with.
readonly SINGLE_MIN_MBIT=17
readonly TWICE_MAX_LOSS_PCT=0.1
# Send twice: the median round trip is at most line A's plus this many ms (README.md, C3).
readonly TWICE_DELAY_MARGIN_MS=2
# Bonding off: at least this share of the single line's speed, and at most this share of the
# bytes on the second line (keep-alives only).
readonly SAME_SHARE=0.95
readonly IDLE_LINE_SHARE=0.01

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
die() { printf 'Error: %s\n' "$*" >&2; exit 2; }

ROUNDS=3
MEASURE=20
ONLY=""
FRESH=0
KEEP=0
OUT=""
while [ $# -gt 0 ]; do
    case "$1" in
        --rounds | --seconds | --only | --out) [ -n "${2:-}" ] || die "$1 needs a value." ;;
    esac
    case "$1" in
        --rounds) ROUNDS="$2"; shift ;;
        --seconds) MEASURE="$2"; shift ;;
        --only) ONLY="$2"; shift ;;
        --fresh) FRESH=1 ;;
        --keep) KEEP=1 ;;
        --out) OUT="$2"; shift ;;
        *)
            echo "usage: bash run.sh [--rounds <n>] [--seconds <n>] [--only <case>] [--fresh] [--keep]" \
                "[--out <folder>]" >&2
            exit 2
            ;;
    esac
    shift
done
case "${ROUNDS}${MEASURE}" in
    *[!0-9]*) die "--rounds and --seconds take numbers." ;;
esac
if [ "${ROUNDS}" -lt 1 ] || [ "${ROUNDS}" -gt 10 ] || [ "${MEASURE}" -lt 5 ] || [ "${MEASURE}" -gt 60 ]; then
    die "--rounds must be 1 to 10, --seconds 5 to 60."
fi
case "${ONLY}" in
    "" | B0 | C1 | U1 | C4 | C2 | C6 | C3 | C5) ;;
    *) die "--only takes B0, C1, U1, C4, C2, C6, C3 or C5." ;;
esac
if [ -z "${OUT}" ]; then
    OUT="$(mktemp -d "${TMPDIR:-/tmp}/linkfuse-mpsim.XXXXXX")" || die "could not make a temp folder."
fi
mkdir -p -- "${OUT}" || die "could not make the folder ${OUT}."
RESULTS="${OUT}/results.tsv"
: >"${RESULTS}" || die "could not write to ${RESULTS}."

# wants <case...>: true when one of these cases runs.
wants() {
    local id
    [ -n "${ONLY}" ] || return 0
    for id in "$@"; do
        [ "${id}" != "${ONLY}" ] || return 0
    done
    return 1
}

# record <id> <PASS|FAIL|INFO> <check> <evidence>
record() {
    local evidence
    evidence="$(printf '%s' "$4" | tr '\t\r\n' '  ' | sed 's/  */ /g' | cut -c1-400)"
    printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "${evidence}" >>"${RESULTS}"
    printf '  %-6s %-4s %s: %s\n' "$1" "$2" "$3" "${evidence}"
}

# gate <id> <check> <true|false> <evidence>
gate() {
    if [ "$3" = true ]; then record "$1" PASS "$2" "$4"; else record "$1" FAIL "$2" "$4"; fi
}

# Decimal numbers. A missing result is "none" (or empty), never 0: no comparison with it is true.
is_number() { [[ "${1:-}" =~ ^-?[0-9]+(\.[0-9]+)?$ ]]; }
compare() { is_number "$1" && is_number "$3" && awk -v a="$1" -v b="$3" "BEGIN { exit !(a $2 b) }"; }
at_least() { compare "$1" ">=" "$2" && echo true || echo false; }
below() { compare "$1" "<" "$2" && echo true || echo false; }
at_most() { compare "$1" "<=" "$2" && echo true || echo false; }
# calc <number> <operator> <number>: two decimals, or "none" when a number is missing.
calc() {
    if is_number "$1" && is_number "$3"; then
        awk -v a="$1" -v b="$3" "BEGIN { printf \"%.2f\", a $2 b }"
    else
        echo none
    fi
}

# idle_line <bytes on A> <bytes on B>: true when B carried less than IDLE_LINE_SHARE of all.
idle_line() {
    if is_number "$1" && is_number "$2" && [ "$1" -gt 0 ] &&
        awk -v a="$1" -v b="$2" -v s="${IDLE_LINE_SHARE}" 'BEGIN { exit !(b < s * (a + b)) }'; then
        echo true
    else
        echo false
    fi
}

cx() { docker exec "${CLIENT}" "$@"; }
sx() { docker exec "${SERVER}" "$@"; }

# shellcheck disable=SC2317,SC2329 # called by the EXIT trap below (SC2317 in shellcheck 0.9)
teardown() {
    local code=$?
    if [ "${KEEP}" = 1 ]; then
        log "--keep: containers left running."
    else
        docker rm -f "${SERVER}" "${CLIENT}" "${TARGET}" "${BUILDER}" >/dev/null 2>&1 || true
        docker network rm "${NET_A}" "${NET_B}" "${NET_WAN}" >/dev/null 2>&1 || true
        docker image rm "${IMG}" >/dev/null 2>&1 || true
    fi
    log "Logs and results: ${OUT}"
    exit "${code}"
}

command -v docker >/dev/null || die "docker is not installed."
docker info >/dev/null 2>&1 || die "Docker is not running."

# Leftovers of an earlier run.
docker rm -f "${SERVER}" "${CLIENT}" "${TARGET}" "${BUILDER}" >/dev/null 2>&1 || true
docker network rm "${NET_A}" "${NET_B}" "${NET_WAN}" >/dev/null 2>&1 || true
if [ "${FRESH}" = 1 ]; then
    log "Deleting the cache volumes (--fresh)."
    docker volume rm "${VOLUMES[@]}" >/dev/null 2>&1 || true
fi
trap teardown EXIT
# A command that fails where failures stop the script means the test could not run: say
# where, and exit 2 (not the command's own code, which could look like a failed check).
set -E
trap '[[ $- == *e* ]] && { echo "run.sh: a command failed at line ${LINENO}" >&2; exit 2; }' ERR

# ===========================================================================================
log "Building the server and sim_client (release)."
docker image inspect "${RUST_IMG}" >/dev/null 2>&1 || docker pull -q "${RUST_IMG}" >/dev/null
docker run --rm --name "${BUILDER}" \
    -v "${REPO_DOCKER}:/src:ro" \
    -v linkfuse-mpsim-cargo:/usr/local/cargo/registry \
    -v linkfuse-mpsim-target:/target \
    -e CARGO_TARGET_DIR=/target -w /src \
    "${RUST_IMG}" cargo build -q --release --locked -p linkfuse-server \
    --bin linkfuse-server --example sim_client \
    >"${OUT}/build.log" 2>&1 || die "the build failed: see ${OUT}/build.log"

log "Setup: image, networks, containers."
docker build -q -t "${IMG}" - >/dev/null <<'EOF'
FROM debian:bookworm-slim
RUN apt-get update -q \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
        iproute2 iperf3 jq nftables procps util-linux \
    && rm -rf /var/lib/apt/lists/*
EOF
docker network create --subnet "${SUBNET_A}" "${NET_A}" >/dev/null
docker network create --subnet "${SUBNET_B}" "${NET_B}" >/dev/null
docker network create --subnet "${SUBNET_WAN}" "${NET_WAN}" >/dev/null
common=(--init -v linkfuse-mpsim-target:/target:ro -v "${HERE_DOCKER}/init.sh:/init.sh:ro")
# NET_ADMIN (tc, the TUN devices, NAT) for the containers' setup only: the server itself runs
# as user linkfuse with no capability (init.sh start-server). Unprivileged ports start at 0
# (Docker's default, made explicit), so it can listen on 443 without CAP_NET_BIND_SERVICE.
docker run -d --name "${SERVER}" --hostname "${SERVER}" "${common[@]}" \
    --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv4.ip_unprivileged_port_start=0 \
    --network "${NET_A}" --ip "${SERVER_A}" "${IMG}" sleep infinity >/dev/null
docker network connect --ip "${SERVER_B}" "${NET_B}" "${SERVER}"
docker network connect --ip "${SERVER_WAN}" "${NET_WAN}" "${SERVER}"
docker run -d --name "${CLIENT}" --hostname "${CLIENT}" "${common[@]}" \
    --cap-add NET_ADMIN --device /dev/net/tun \
    --network "${NET_A}" --ip "${CLIENT_A}" "${IMG}" sleep infinity >/dev/null
docker network connect --ip "${CLIENT_B}" "${NET_B}" "${CLIENT}"
docker run -d --name "${TARGET}" --hostname "${TARGET}" "${common[@]}" \
    --network "${NET_WAN}" --ip "${TARGET_IP}" "${IMG}" sleep infinity >/dev/null

CLIENT_KEY="$(cx "${SIM}" genkey "${KEY_FILE}")"
SERVER_KEY="$(sx sh /init.sh server "${SERVER_WAN}" "${CLIENT_KEY}")"
cx sh /init.sh client "${TARGET_IP}"
docker exec "${TARGET}" sh /init.sh target
cx true >/dev/null
TUNNEL=(--server-key "${SERVER_KEY}" --key-file "${KEY_FILE}")

restart_server() {
    sx sh /init.sh stop-server
    docker exec -d "${SERVER}" sh /init.sh start-server
    # The root of a container may not see the sockets of another user's process (ss -p), so:
    # the server runs, and port 443 listens.
    for _ in $(seq 1 50); do
        if sx pgrep -x linkfuse-server >/dev/null && [ -n "$(sx ss -Huln "sport = :443")" ]; then
            return 0
        fi
        sleep 0.1
    done
    die "the server did not start: see the server log (docker exec ${SERVER} cat /tmp/server.log)"
}

# packets <kbit/s> <one-way ms>: the queue limit of one side of a line.
packets() { echo $((($1 * ($2 + BUFFER_MS) + 11999) / 12000)); }

# shape <A|B> <kbit/s> <rtt ms> <loss %>: both sides of a line.
shape() {
    local c s one_way limit
    if [ "$1" = A ]; then c="${CLIENT_A}"; s="${SERVER_A}"; else c="${CLIENT_B}"; s="${SERVER_B}"; fi
    one_way=$(($3 / 2))
    limit="$(packets "$2" "${one_way}")"
    cx sh /init.sh shape "${c}" "${2}kbit" "${one_way}ms" "${4}%" "${limit}"
    sx sh /init.sh shape "${s}" "${2}kbit" "${one_way}ms" "${4}%" "${limit}"
    printf '%s\tline %s: %s kbit/s, rtt %s ms, loss %s %% each way, queue %s packets\n' \
        "$(date +%H:%M:%S)" "$1" "$2" "$3" "$4" "${limit}" >>"${OUT}/shaping.log"
}

# vary_b: line B's delay changes from now on, on both sides. Its queue gets room for the rise.
vary_b() {
    local one_way=$((MOBILE_RTT / 2)) limit
    limit="$(packets "${MOBILE_KBIT}" $((one_way + MOBILE_RISE)))"
    docker exec -d "${CLIENT}" sh /init.sh vary "${CLIENT_B}" "${one_way}" "${limit}"
    docker exec -d "${SERVER}" sh /init.sh vary "${SERVER_B}" "${one_way}" "${limit}"
    printf '%s\tline B: plus 0 to %s ms each way, queue %s packets\n' \
        "$(date +%H:%M:%S)" "${MOBILE_RISE}" "${limit}" >>"${OUT}/shaping.log"
}

# steady_b: ends vary_b. Fails when a change of the delay failed.
steady_b() {
    local side
    for side in "${CLIENT}" "${SERVER}"; do
        docker exec "${side}" sh /init.sh steady || die "line B's delay did not change all the time."
        [ -z "$(docker exec "${side}" cat /tmp/vary.log)" ] ||
            die "line B's delay did not change: $(docker exec "${side}" head -n 3 /tmp/vary.log)"
    done
}

# start_sim <name> <seconds> <sim_client run options...>: a fresh server, then the client.
start_sim() {
    local name="$1" seconds="$2"
    shift 2
    restart_server
    docker exec -d "${CLIENT}" sh -c 'exec "$@" >/tmp/sim.log 2>&1' sh \
        "${SIM}" run "${TUNNEL[@]}" --tun lfsim --seconds "${seconds}" --stats "$@"
    for _ in $(seq 1 100); do
        if cx grep -q '^INFO READY' /tmp/sim.log 2>/dev/null; then
            cx grep '^INFO READY' /tmp/sim.log >>"${OUT}/${name}.sim.log"
            return 0
        fi
        sleep 0.1
    done
    cx cat /tmp/sim.log >"${OUT}/${name}.sim.log" 2>&1 || true
    die "sim_client did not connect: see ${OUT}/${name}.sim.log"
}

# end_sim <name>: waits for the client to end, keeps its log.
end_sim() {
    for _ in $(seq 1 600); do
        cx pgrep -x sim_client >/dev/null || break
        sleep 0.1
    done
    cx pkill -x sim_client || true
    cx cat /tmp/sim.log >"${OUT}/$1.sim.log"
    sx cat /tmp/server.log >"${OUT}/server.log"
}

# The bytes path <id> received, from the client's TOTAL lines.
received() { awk -v p="$2" '$1 == "INFO" && $2 == "TOTAL" && $4 == p { print $8 }' "${OUT}/$1.sim.log"; }

# left_out <id>: how often and how long path <id> was out of bonding in the run <name>.
left_out() {
    awk -v p="$2" '$1 == "INFO" && $2 == "LEFTOUT" && $4 == p { print $6 " times, " $8 " ms" }' \
        "${OUT}/$1.sim.log"
}

# mbit_of <name> <exit code of iperf3>: what the receiver got, in Mbit/s, or "none" when iperf3
# failed or gave no such number.
mbit_of() {
    local mbit=""
    if [ "$2" = 0 ]; then
        mbit="$(docker exec -i "${CLIENT}" jq -r '.end.sum_received.bits_per_second / 1e6' \
            <"${OUT}/$1.iperf.json" 2>/dev/null || true)"
    fi
    calc "${mbit}" + 0
}

# transfer <name> <down|up> <sim_client run options...>: one TCP stream (or ${STREAMS}) through
# the tunnel; prints the Mbit/s in all after the warm-up, or "none".
STREAMS=1
transfer() {
    local name="$1" code=0 direction=()
    [ "$2" = up ] || direction=(--reverse)
    shift 2
    start_sim "${name}" $((MEASURE + 8)) "$@"
    cx iperf3 --client "${TARGET_IP}" ${direction[@]+"${direction[@]}"} --parallel "${STREAMS}" \
        --time "${MEASURE}" --omit 2 --json >"${OUT}/${name}.iperf.json" 2>&1 || code=$?
    end_sim "${name}"
    mbit_of "${name}" "${code}"
}

# echo_stream <seconds> [rate]: the game-like stream through the tunnel; prints its RESULT.
echo_stream() {
    cx "${SIM}" echo --target "${TARGET_IP}:7" --seconds "$1" --rate "${2:-64}" | grep '^RESULT' || true
}

# field <RESULT line> <name>
field() { printf '%s\n' "$1" | tr ' ' '\n' | sed -n "s/^$2=//p"; }

# ===========================================================================================
log "Checks before the rounds."
restart_server
pid="$(sx pgrep -x linkfuse-server)"
caps="$(sx grep -E '^(CapEff|CapBnd|CapAmb)' "/proc/${pid}/status" | tr '\t\n' '= ')"
user="$(sx ps -o user= -p "${pid}" | tr -d ' ')"
gate S1 "the server runs as linkfuse with no capability" \
    "$([ "${user}" = linkfuse ] && echo "${caps}" | grep -q 'CapEff:=0000000000000000' &&
        echo "${caps}" | grep -q 'CapBnd:=0000000000000000' && echo true || echo false)" \
    "user ${user}; ${caps}"
shape A "${FAST_KBIT}" "${FAST_RTT}" 0
shape B "${SLOW_KBIT}" "${SLOW_RTT}" 0
set +e
out="$(cx "${SIM}" self-test --path "${PATH_A}" --path "${PATH_B}" "${TUNNEL[@]}" 2>&1)"
code=$?
set -e
printf '%s\n' "${out}" >"${OUT}/self-test.log"
while IFS= read -r line; do
    status="${line%% *}"
    rest="${line#* }"
    case "${status}" in
        PASS | FAIL) record S0 "${status}" "self-test ${rest%%: *}" "${rest#*: }" ;;
    esac
done <<<"${out}"
if [ "${code}" -ne 0 ] && ! grep -q '^FAIL' <<<"${out}"; then
    record S0 FAIL "self-test" "sim_client exited with ${code}: ${out}"
fi

# ===========================================================================================
for r in $(seq 1 "${ROUNDS}"); do
    log "Round ${r} of ${ROUNDS}."
    shape A "${FAST_KBIT}" "${FAST_RTT}" 0
    shape B "${SLOW_KBIT}" "${SLOW_RTT}" 0

    # C1, C4 and C2 compare with it.
    if wants B0 C1 C4 C2; then
        single="$(transfer "r${r}-single" down --path "${PATH_A}")"
        is_number "${single}" || die "line A alone gave no result: see ${OUT}/r${r}-single.iperf.json"
        gate "B0.${r}" "line A alone (20 Mbit/s, 10 ms): one TCP download >= ${SINGLE_MIN_MBIT} Mbit/s" \
            "$(at_least "${single}" "${SINGLE_MIN_MBIT}")" "${single} Mbit/s"
    fi

    if wants C1; then
        bond="$(transfer "r${r}-bond-20-20" down --path "${PATH_A}" --path "${PATH_B}" --bond)"
        gate "C1.${r}" "bonding 20 + 20 Mbit/s, 10 / 40 ms: one TCP download >= ${BOND_MIN_MBIT} Mbit/s" \
            "$(at_least "${bond}" "${BOND_MIN_MBIT}")" \
            "${bond} Mbit/s (line A alone ${single}); line B left out $(left_out "r${r}-bond-20-20" 1)"
    fi

    if wants U1; then
        up="$(transfer "r${r}-bond-up" up --path "${PATH_A}" --path "${PATH_B}" --bond)"
        record "U1.${r}" INFO "bonding 20 + 20 Mbit/s, 10 / 40 ms: one TCP upload" \
            "${up} Mbit/s; line B left out $(left_out "r${r}-bond-up" 1)"
    fi

    if wants C4; then
        nobond="$(transfer "r${r}-nobond" down --path "${PATH_A}" --path "${PATH_B}")"
        a="$(received "r${r}-nobond" 0)"
        b="$(received "r${r}-nobond" 1)"
        want="$(calc "${single}" "*" "${SAME_SHARE}")"
        ok=false
        if [ "$(at_least "${nobond}" "${want}")" = true ] && [ "$(idle_line "${a}" "${b}")" = true ]; then
            ok=true
        fi
        gate "C4.${r}" "bonding off, two lines: the line A speed, line B idle" "${ok}" \
            "${nobond} Mbit/s (line A alone ${single}, want >= ${want}); bytes received: line A ${a:-none}, \
line B ${b:-none} (want < ${IDLE_LINE_SHARE} of all)"
    fi

    if wants C2; then
        shape B "${THIN_KBIT}" "${SLOW_RTT}" 0
        thin="$(transfer "r${r}-bond-20-5" down --path "${PATH_A}" --path "${PATH_B}" --bond)"
        gate "C2.${r}" "bonding 20 + 5 Mbit/s: one TCP download >= line A alone" \
            "$(at_least "${thin}" "${single}")" \
            "${thin} Mbit/s (line A alone ${single}); line B left out $(left_out "r${r}-bond-20-5" 1)"
    fi

    if wants C6; then
        shape B "${MOBILE_KBIT}" "${MOBILE_RTT}" 0
        vary_b
        mobile=(--path "${PATH_A}" --path "${PATH_B}" --bond --capped 1)
        four="$(STREAMS="${MOBILE_STREAMS}" transfer "r${r}-mobile-4" down "${mobile[@]}")"
        gate "C6.${r}" "bonding 20 Mbit/s + a phone with 60 (overflow only): ${MOBILE_STREAMS} TCP downloads >= \
${MOBILE_MIN_MBIT} Mbit/s" "$(at_least "${four}" "${MOBILE_MIN_MBIT}")" \
            "${four} Mbit/s; bytes received: line A $(received "r${r}-mobile-4" 0), line B \
$(received "r${r}-mobile-4" 1); line B left out $(left_out "r${r}-mobile-4" 1)"
        one="$(transfer "r${r}-mobile-1" down "${mobile[@]}")"
        record "C6.${r}" INFO "the same with one TCP download" \
            "${one} Mbit/s; bytes received: line A $(received "r${r}-mobile-1" 0), line B \
$(received "r${r}-mobile-1" 1); line B left out $(left_out "r${r}-mobile-1" 1)"
        steady_b
    fi

    if wants C3; then
        shape A "${FAST_KBIT}" "${FAST_RTT}" "${LOSS_PCT}"
        shape B "${SLOW_KBIT}" "${SLOW_RTT}" 0
        start_sim "r${r}-twice" 45 --path "${PATH_A}" --path "${PATH_B}" --twice
        twice="$(echo_stream 30)"
        end_sim "r${r}-twice"
        loss="$(field "${twice}" loss_pct)"
        gate "C3.${r}" "send twice, ${LOSS_PCT} % loss on line A: echo stream (64/s) loses < ${TWICE_MAX_LOSS_PCT} %" \
            "$(below "${loss:-100}" "${TWICE_MAX_LOSS_PCT}")" "${twice:-no result}"
        p50="$(field "${twice}" rtt_ms_p50)"
        want=$((FAST_RTT + TWICE_DELAY_MARGIN_MS))
        gate "C3.${r}" "send twice: the echo stream's p50 round trip <= ${want} ms (line A's ${FAST_RTT} ms)" \
            "$(at_most "${p50}" "${want}")" "p50 ${p50:-none} ms"
        start_sim "r${r}-once" 45 --path "${PATH_A}" --path "${PATH_B}"
        once="$(echo_stream 30)"
        end_sim "r${r}-once"
        record "C3.${r}" INFO "the same stream without send twice" "${once:-no result}"
    fi

    if wants C5; then
        shape A "${FAST_KBIT}" "${FAST_RTT}" 0
        for priority in on off; do
            name="r${r}-priority-${priority}"
            start_sim "${name}" 50 --path "${PATH_A}" --priority "${priority}"
            idle="$(echo_stream 8)"
            cx iperf3 --client "${TARGET_IP}" --reverse --time 25 --json >"${OUT}/${name}.iperf.json" 2>&1 &
            iperf=$!
            sleep 5
            loaded="$(echo_stream 15)"
            code=0
            wait "${iperf}" || code=$?
            end_sim "${name}"
            mbit="$(mbit_of "${name}" "${code}")"
            # A stream with no answers has no times: "none", and the run goes on.
            before="$(field "${idle}" rtt_ms_p50)"
            p50="$(field "${loaded}" rtt_ms_p50)"
            rise="$(calc "${p50}" - "${before}")"
            record "C5.${r}" INFO "priority ${priority}: echo rtt during a full download (line A)" \
                "idle p50 ${before:-none} ms; loaded p50 ${p50:-none} p95 $(field "${loaded}" rtt_ms_p95) \
p99 $(field "${loaded}" rtt_ms_p99) ms (rise ${rise} ms); loaded lost $(field "${loaded}" lost) of \
$(field "${loaded}" sent); download ${mbit} Mbit/s"
        done
    fi
done

# ===========================================================================================
sx tc -s qdisc >"${OUT}/server-qdisc.txt" 2>&1 || true
cx tc -s qdisc >"${OUT}/client-qdisc.txt" 2>&1 || true
pass="$(cut -f2 "${RESULTS}" | grep -c '^PASS' || true)"
fail="$(cut -f2 "${RESULTS}" | grep -c '^FAIL' || true)"
log "Result: ${pass} PASS, ${fail} FAIL (and the INFO lines above)."
if [ "${fail}" != 0 ]; then
    grep $'\tFAIL\t' "${RESULTS}" | sed 's/^/  /'
    exit 1
fi
exit 0
