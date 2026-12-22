#!/usr/bin/env bash
# shellcheck disable=SC2016 # the single-quoted check snippets run in the containers' bash
# Smoke test of the LinkFuse tunnel server in Docker. See README.md in this folder.
#
#   bash tests/docker/server-smoke/run.sh [--package <tar.gz>] [--fresh] [--keep] [--out <folder>]
#
# Layer A installs the server with scripts/server-install.sh in an Ubuntu 26.04 container that
# runs systemd, and checks the install, the service and the uninstall. Layer B runs a real
# tunnel from a Linux client container to an "internet" target container through it.
#
# --package  installs from this server package (scripts/package-server.sh makes it) instead of
#          building the source, and checks that no compiler and no Rust is needed.
# --fresh  deletes the cache volumes first (Rust, crates and builds), so the first install
#          really installs Rust.
# --keep   leaves the containers running at the end, for a look inside. Remove them with a
#          second run, or: docker rm -f linkfuse-smoke-server linkfuse-smoke-target
#          linkfuse-smoke-client; docker network rm linkfuse-smoke
# --out    where the logs and results go (default: a new temp folder).
#
# Exit code: 0 when every check passed, 1 when one failed, 2 when the test could not run.

set -euo pipefail

# Git Bash on Windows would turn container paths such as /etc/linkfuse into Windows paths.
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL='*'

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd -- "${HERE}/../../.." && pwd)"
# Paths given to docker itself must be native ones (C:/... in Git Bash).
HERE_DOCKER="${HERE}"
if command -v cygpath >/dev/null 2>&1; then
    HERE_DOCKER="$(cygpath -m "${HERE}")"
fi

readonly NET="linkfuse-smoke"
readonly SUBNET="203.0.113.0/24"
readonly GATEWAY="203.0.113.1"
readonly SERVER_IP="203.0.113.10"
readonly TARGET_IP="203.0.113.20"
readonly CLIENT_IP="203.0.113.30"
readonly SERVER="linkfuse-smoke-server"
readonly TARGET="linkfuse-smoke-target"
readonly CLIENT="linkfuse-smoke-client"
readonly BUILDER="linkfuse-smoke-builder"
readonly SERVER_IMG="linkfuse-smoke-server-img"
readonly TARGET_IMG="linkfuse-smoke-target-img"
readonly RUST_IMG="rust:1.99.1-bookworm"
readonly VOLUMES=(linkfuse-smoke-cargo linkfuse-smoke-rustup linkfuse-smoke-target
    linkfuse-smoke-client-cargo linkfuse-smoke-client-target)
readonly SMOKE_CLIENT="/target/release/examples/smoke_client"
# Addresses the cloud would let the VM reach (metadata, private networks). The target owns
# them and the server routes them to it, so a leak through the tunnel would be seen there.
readonly LEAK_ADDRS=(10.0.0.1 192.168.1.1 169.254.169.254 172.16.0.1 100.64.0.1)

FRESH=0
KEEP=0
OUT=""
PACKAGE=""
while [ $# -gt 0 ]; do
    case "$1" in
        --fresh) FRESH=1 ;;
        --keep) KEEP=1 ;;
        --package) PACKAGE="${2:?--package needs a file}"; shift ;;
        --out) OUT="${2:?--out needs a folder}"; shift ;;
        *) echo "usage: bash run.sh [--package <tar.gz>] [--fresh] [--keep] [--out <folder>]" >&2; exit 2 ;;
    esac
    shift
done
if [ -z "${OUT}" ]; then
    OUT="$(mktemp -d "${TMPDIR:-/tmp}/linkfuse-smoke.XXXXXX")"
fi
if [ -n "${PACKAGE}" ] && [ ! -f "${PACKAGE}" ]; then
    echo "Error: ${PACKAGE} is not a file." >&2
    exit 2
fi
mkdir -p -- "${OUT}"
RESULTS="${OUT}/results.tsv"
TIMINGS="${OUT}/timings.tsv"
: >"${RESULTS}"
: >"${TIMINGS}"

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
die() { printf 'Error: %s\n' "$*" >&2; exit 2; }

# record <id> <PASS|FAIL|SKIP> <check> <evidence>
record() {
    local evidence
    evidence="$(printf '%s' "$4" | tr '\t\r\n' '  ' | sed 's/  */ /g' | cut -c1-400)"
    printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "${evidence}" >>"${RESULTS}"
    printf '  %-4s %-4s %s: %s\n' "$1" "$2" "$3" "${evidence}"
}

# expect <id> <check> <bash snippet run as root in the server>: PASS when it exits 0.
expect() {
    local out
    if out="$(docker exec "${SERVER}" bash -c "$3" 2>&1)"; then
        record "$1" PASS "$2" "${out}"
    else
        record "$1" FAIL "$2" "${out}"
    fi
}

now_ms() { date +%s%3N; }
TIMER=0
start_timer() { TIMER="$(now_ms)"; }
stop_timer() {
    local ms=$(($(now_ms) - TIMER))
    printf '%s\t%s\n' "$1" "${ms}" >>"${TIMINGS}"
    log "$1: ${ms} ms"
}

sx() { docker exec "${SERVER}" bash -c "$1"; }

# shellcheck disable=SC2317,SC2329 # called by the EXIT trap below (SC2317 in shellcheck 0.9)
teardown() {
    local code=$?
    if [ "${KEEP}" = 1 ]; then
        log "--keep: containers left running."
    else
        docker rm -f "${SERVER}" "${TARGET}" "${CLIENT}" "${BUILDER}" >/dev/null 2>&1 || true
        docker network rm "${NET}" >/dev/null 2>&1 || true
        docker image rm "${SERVER_IMG}" "${TARGET_IMG}" >/dev/null 2>&1 || true
    fi
    log "Logs and results: ${OUT}"
    exit "${code}"
}

command -v docker >/dev/null || die "docker is not installed."
command -v git >/dev/null || die "git is not installed."
docker info >/dev/null 2>&1 || die "Docker is not running."

# Leftovers of an earlier run.
docker rm -f "${SERVER}" "${TARGET}" "${CLIENT}" "${BUILDER}" >/dev/null 2>&1 || true
docker network rm "${NET}" >/dev/null 2>&1 || true
if [ "${FRESH}" = 1 ]; then
    log "Deleting the cache volumes (--fresh)."
    docker volume rm "${VOLUMES[@]}" >/dev/null 2>&1 || true
fi
trap teardown EXIT
# A command that fails where failures stop the script means the test could not run: say
# where, and exit 2 (not the command's own code, which could look like a failed check).
set -E
trap '[[ $- == *e* ]] && { echo "run.sh: a command failed at line ${LINENO}" >&2; exit 2; }' ERR

# Kernel settings that are global, not per container. The server container is privileged, so
# its systemd could change them for every container and WSL distro (see Dockerfile.server).
# They are read from a plain container before and after the run, and must not change.
readonly GLOBAL_SYSCTLS="kernel/sysrq kernel/printk kernel/kptr_restrict kernel/pid_max
    kernel/core_pattern kernel/yama/ptrace_scope vm/max_map_count vm/mmap_min_addr
    fs/protected_regular fs/protected_fifos fs/file-max fs/nr_open"
global_sysctls() {
    # shellcheck disable=SC2086 # one argument per key
    docker run --rm ubuntu:26.04 sh -c \
        'for k in "$@"; do printf "%s=%s\n" "$k" "$(cat "/proc/sys/$k" 2>/dev/null || echo -)"; done' \
        sh ${GLOBAL_SYSCTLS}
}
GLOBAL_BEFORE="$(global_sysctls)"
printf '%s\n' "${GLOBAL_BEFORE}" >"${OUT}/global-sysctls-before.txt"

# The source as the user has it (tracked and new files, not ignored ones), as a tar stream.
source_tar() {
    (cd -- "${REPO}" && git ls-files -z -co --exclude-standard | tar --null -T - -cf -)
}

# ===========================================================================================
log "Setup: images, network, containers."
start_timer
docker build -q -t "${SERVER_IMG}" -f "${HERE_DOCKER}/Dockerfile.server" "${HERE_DOCKER}" >/dev/null
docker build -q -t "${TARGET_IMG}" -f "${HERE_DOCKER}/Dockerfile.target" "${HERE_DOCKER}" >/dev/null
docker image inspect "${RUST_IMG}" >/dev/null 2>&1 || docker pull -q "${RUST_IMG}" >/dev/null
# MTU 9000, as on Oracle's VNICs: the MSS clamp must still give 1380.
docker network create --subnet "${SUBNET}" --gateway "${GATEWAY}" \
    --opt com.docker.network.driver.mtu=9000 "${NET}" >/dev/null

# systemd as PID 1: needs --privileged (cgroups, mounts for the unit's sandbox, /dev/net/tun).
# ip_forward starts at 0, as on a fresh VM. Docker sets it again at every start, so after the
# reboot (A15b) only systemd-sysctl can have turned it on. A new network namespace would
# otherwise copy the 1 of Docker's own. In the same way no group may use ping sockets at the
# start (the kernel's default "1 0"; Docker would allow every group): only the install
# script's 10-linkfuse-ping.conf lets the server measure (B10).
# With --package the server container gets no cache volumes: it must not have Rust.
server_volumes=(-v linkfuse-smoke-cargo:/home/ubuntu/.cargo
    -v linkfuse-smoke-rustup:/home/ubuntu/.rustup
    -v linkfuse-smoke-target:/home/ubuntu/linkfuse/target)
[ -z "${PACKAGE}" ] || server_volumes=()
docker run -d --name "${SERVER}" --hostname "${SERVER}" --privileged --cgroupns=private \
    --sysctl net.ipv4.ip_forward=0 --sysctl "net.ipv4.ping_group_range=1 0" \
    --tmpfs /run --tmpfs /run/lock \
    --network "${NET}" --ip "${SERVER_IP}" \
    ${server_volumes[@]+"${server_volumes[@]}"} \
    "${SERVER_IMG}" >/dev/null
docker run -d --name "${TARGET}" --hostname "${TARGET}" --cap-add NET_ADMIN --cap-add NET_RAW \
    --network "${NET}" --ip "${TARGET_IP}" "${TARGET_IMG}" >/dev/null
for a in "${LEAK_ADDRS[@]}"; do
    docker exec "${TARGET}" ip addr add "${a}/32" dev eth0
done

state=""
for _ in $(seq 1 60); do
    state="$(docker exec "${SERVER}" systemctl is-system-running 2>/dev/null || true)"
    case "${state}" in running | degraded) break ;; esac
    sleep 1
done
case "${state}" in
    running | degraded) ;;
    *) die "systemd did not start in the server container (state: ${state:-none})." ;;
esac
expect A0 "systemd is PID 1" '
p="$(ps -p 1 -o comm=)"; echo "PID 1: ${p}; state: $(systemctl is-system-running);"
echo "failed units: $(systemctl --failed --no-legend --plain | cut -d" " -f1 | tr "\n" " ");"
ls -l /dev/net/tun
[ "${p}" = systemd ] && [ -c /dev/net/tun ]'

# What systemd-sysctl applies: only per-network-namespace keys (see Dockerfile.server).
expect A0b "sysctl.d holds only per-namespace keys at boot" '
c="$(/usr/lib/systemd/systemd-sysctl --cat-config | grep -v "^#" | grep . | sed "s/ *=.*//")"
echo "keys: $(echo "${c}" | tr "\n" " ")"
! echo "${c}" | grep -vxE "net\.ipv4\.conf\.(all|default)\.rp_filter"'

# init.sh made every /proc/sys folder but net read-only before systemd started.
expect A0c "/proc/sys is read-only except net; ip_forward starts at 0" '
ro=""; bad=""
for d in /proc/sys/*; do
    n="${d##*/}"
    o="$(findmnt -no OPTIONS --mountpoint "${d}" | cut -d, -f1)"
    if [ "${n}" = net ]; then
        { [ -z "${o}" ] && [ -w /proc/sys/net/ipv4/ip_forward ]; } || bad="${bad} net"
    elif [ "${o}" = ro ]; then
        ro="${ro} ${n}"
    else
        bad="${bad} ${n}"
    fi
done
f="$(cat /proc/sys/net/ipv4/ip_forward)"
g="$(sysctl -n net.ipv4.ping_group_range | tr "\t" " ")"
echo "read-only:${ro}; net writable; not as expected:${bad:- none}; ip_forward=${f}; ping_group_range=${g}"
[ -z "${bad}" ] && [ -n "${ro}" ] && [ "${f}" = 0 ] && [ "${g}" = "1 0" ]'

# The package or the source, as user ubuntu's own folder (the mount points of the cache volumes
# are root's).
if [ -n "${PACKAGE}" ]; then
    INSTALL='cd ~/linkfuse && sudo bash server-install.sh'
    UPDATE_LINE='^Installing linkfuse-server '
    sx 'install -d -o ubuntu -g ubuntu /home/ubuntu/linkfuse'
    docker exec -i "${SERVER}" runuser -u ubuntu -- \
        tar -xzf - --strip-components=1 -C /home/ubuntu/linkfuse <"${PACKAGE}"
else
    INSTALL='cd ~/linkfuse && sudo bash scripts/server-install.sh'
    UPDATE_LINE='^Updating Rust'
    sx 'chown ubuntu:ubuntu /home/ubuntu/linkfuse /home/ubuntu/linkfuse/target /home/ubuntu/.cargo /home/ubuntu/.rustup'
    source_tar | docker exec -i "${SERVER}" runuser -u ubuntu -- tar -xf - -C /home/ubuntu/linkfuse
fi
stop_timer "setup"

# The client: built in the Rust image, run in a container of the same image.
log "Building the smoke client."
start_timer
source_tar | docker run --rm -i --name "${BUILDER}" \
    -v linkfuse-smoke-client-cargo:/usr/local/cargo/registry \
    -v linkfuse-smoke-client-target:/target -e CARGO_TARGET_DIR=/target \
    "${RUST_IMG}" sh -c 'mkdir -p /src && tar -xf - -C /src && cd /src &&
        cargo build -q --release --locked -p linkfuse-server --example smoke_client' \
    >"${OUT}/client-build.log" 2>&1 || die "the smoke client did not build: see ${OUT}/client-build.log"
docker run -d --name "${CLIENT}" --hostname "${CLIENT}" --network "${NET}" --ip "${CLIENT_IP}" \
    -v linkfuse-smoke-client-target:/target:ro "${RUST_IMG}" sleep infinity >/dev/null
CLIENT_KEY="$(docker exec "${CLIENT}" "${SMOKE_CLIENT}" genkey /root/client.key)"
stop_timer "client build"

# ===========================================================================================
# The socket buffer limits before the install changes them, to put them back after A13d.
# Where the container may change them (a kernel that keeps them per network namespace).
buffers_seen="$(sx '[ -w /proc/sys/net/core/rmem_max ] && echo yes || echo no')"
buffers_before=""
if [ "${buffers_seen}" = yes ]; then
    buffers_before="$(sx 'sysctl -n net.core.rmem_max net.core.wmem_max | tr "\n" " "')"
fi

log "Layer A: install."
start_timer
set +e
docker exec "${SERVER}" runuser -l ubuntu -c "${INSTALL}" \
    >"${OUT}/install-1.log" 2>&1
code=$?
set -e
stop_timer "install 1"
# Whether install 1 wrote the line for wmem_max too (both limits were low): it stays.
buffers_both="$(sx 'grep -qxF "net.core.wmem_max = 4194304" /etc/sysctl.d/10-linkfuse-buffers.conf \
    && echo yes || echo no')"
tail_out="$(tail -n 12 "${OUT}/install-1.log")"
if [ "${code}" = 0 ] &&
    grep -q "^The server's public key (enter it in LinkFuse on the PC):$" "${OUT}/install-1.log" &&
    grep -Eq '^[A-Za-z0-9+/]{43}=$' "${OUT}/install-1.log" &&
    grep -q '^Next: enter this key in LinkFuse on the PC' "${OUT}/install-1.log" &&
    grep -q '^  sudo linkfuse-server set-client <the PC' "${OUT}/install-1.log" &&
    grep -q '^Reminder: in the Oracle Cloud console' "${OUT}/install-1.log"; then
    record A1 PASS "install script ends with the documented output" "exit 0; $(grep -E '^(Installing|Updating) (packages|Rust)' "${OUT}/install-1.log" | tr '\n' ';') last lines: ${tail_out}"
else
    record A1 FAIL "install script ends with the documented output" "exit ${code}; ${tail_out}"
    die "the install failed: see ${OUT}/install-1.log"
fi
if grep -q '^Warning: the iptables FORWARD chain does not end in DROP' "${OUT}/install-1.log"; then
    record A1b PASS "FORWARD warning on an open FORWARD chain" "Docker's FORWARD policy is ACCEPT; the script warned"
else
    record A1b FAIL "FORWARD warning on an open FORWARD chain" "no warning"
fi
SERVER_KEY="$(sx 'linkfuse-server public-key' | tail -n 1)"
if [ -n "${PACKAGE}" ]; then
    built="$(grep -c '^Building linkfuse-server' "${OUT}/install-1.log" || true)"
    expect P1 "a package needs no compiler and no Rust" "built=${built}"'
v="$(linkfuse-server version)"
c="$(command -v cc || echo none)"
r="$(ls -d /home/ubuntu/.cargo /home/ubuntu/.rustup /root/.cargo 2>/dev/null || true)"
echo "installed: ${v}; cc: ${c}; Rust folders: ${r:-none}; builds in the log: ${built}"
[ "${c}" = none ] && [ -z "${r}" ] && [ "${built}" = 0 ] && [ -n "${v}" ]'
fi

expect A2 "/etc/linkfuse and file modes and owners" '
set -e
want="root:linkfuse 750 /etc/linkfuse
root:linkfuse 640 /etc/linkfuse/server.toml
linkfuse:linkfuse 600 /etc/linkfuse/server.key
root:root 600 /etc/linkfuse/nftables.conf
root:root 600 /etc/linkfuse/iptables.sh
root:root 755 /usr/local/bin/linkfuse-server
root:root 644 /etc/systemd/system/linkfuse-server.service
root:root 644 /etc/sysctl.d/90-linkfuse.conf"
got="$(stat -c "%U:%G %a %n" /etc/linkfuse /etc/linkfuse/server.toml /etc/linkfuse/server.key \
    /etc/linkfuse/nftables.conf /etc/linkfuse/iptables.sh /usr/local/bin/linkfuse-server \
    /etc/systemd/system/linkfuse-server.service /etc/sysctl.d/90-linkfuse.conf)"
echo "${got}" | tr "\n" ";"
[ "${got}" = "${want}" ]
[ "$(sysctl -n net.ipv4.ip_forward)" = 1 ]
echo " ip_forward=1;"
gid="$(getent group linkfuse | cut -d: -f3)"
r="$(sysctl -n net.ipv4.ping_group_range | tr "\t" " ")"
echo " ping_group_range=${r} (linkfuse is ${gid});"
[ "${r}" = "${gid} ${gid}" ]
[ "$(cat /etc/sysctl.d/10-linkfuse-ping.conf)" = "net.ipv4.ping_group_range = ${gid} ${gid}" ]
[ "$(stat -c "%U:%G %a" /etc/sysctl.d/10-linkfuse-ping.conf)" = "root:root 644" ]
[ "$(cat /etc/sysctl.d/90-linkfuse.conf)" = "net.ipv4.ip_forward = 1" ]
getent passwd linkfuse | cut -d: -f1,6,7
[ "$(getent passwd linkfuse | cut -d: -f7)" = /usr/sbin/nologin ]
[ "$(ls /etc/linkfuse | tr "\n" " ")" = "iptables.sh nftables.conf server.key server.toml " ]'

expect A2b "after the install, sysctl.d still holds only per-namespace keys" '
c="$(/usr/lib/systemd/systemd-sysctl --cat-config | grep -v "^#" | grep . | sed "s/ *=.*//")"
echo "keys: $(echo "${c}" | tr "\n" " ")"
echo "${c}" | grep -qx "net\.ipv4\.ip_forward" || { echo "net.ipv4.ip_forward is missing"; exit 1; }
echo "${c}" | grep -qx "net\.ipv4\.ping_group_range" || { echo "net.ipv4.ping_group_range is missing"; exit 1; }
! echo "${c}" | grep -vxE "net\.ipv4\.conf\.(all|default)\.rp_filter|net\.ipv4\.(ip_forward|ping_group_range)"'

expect A3 "unit is enabled, not started yet" '
e="$(systemctl is-enabled linkfuse-server)"; a="$(systemctl is-active linkfuse-server)"
echo "is-enabled=${e} is-active=${a}"; [ "${e}" = enabled ] && [ "${a}" = inactive ]'

expect A4 "service waits for the PC key (exit 78, no restart loop)" '
systemctl start linkfuse-server
sleep 6
s="$(systemctl show linkfuse-server -p ActiveState,Result,ExecMainStatus,NRestarts | tr "\n" " ")"
echo "${s}"
journalctl -u linkfuse-server -o cat --no-pager | grep "no PC key" | tail -n 1
echo "leftovers: lf0=$(ip link show lf0 >/dev/null 2>&1 && echo yes || echo no) nft=$(nft list table ip linkfuse >/dev/null 2>&1 && echo yes || echo no) ipt=$(iptables -S | grep -c "lf0\|dport 443")"
systemctl reset-failed linkfuse-server
for want in ActiveState=failed ExecMainStatus=78 NRestarts=0; do echo " ${s} " | grep -q " ${want} " || exit 1; done
! ip link show lf0 >/dev/null 2>&1 && ! nft list table ip linkfuse >/dev/null 2>&1 &&
    [ "$(iptables -S | grep -c "lf0\|dport 443")" = 0 ]'

# Oracle's Ubuntu images reject everything but SSH (from their /etc/iptables/rules.v4). With the
# same rules here, Layer B shows that the script's iptables rules really open the way.
sx 'set -e
iptables -A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
iptables -A INPUT -p icmp -j ACCEPT
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -p udp --sport 123 -j ACCEPT
iptables -A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT
iptables -A INPUT -j REJECT --reject-with icmp-host-prohibited
iptables -A FORWARD -j REJECT --reject-with icmp-host-prohibited
iptables -S >/root/iptables-oracle.txt'
# Test routes: the cloud's private and metadata addresses lead to the target.
for a in "${LEAK_ADDRS[@]}"; do
    sx "ip route add ${a}/32 via ${TARGET_IP} dev eth0"
done

log "Pairing and starting the server."
expect A5 "set-client + restart: the service is active" "
set -e
linkfuse-server set-client '${CLIENT_KEY}'
systemctl restart linkfuse-server
sleep 3
s=\"\$(systemctl show linkfuse-server -p ActiveState,SubState,NRestarts | tr '\n' ' ')\"
echo \"\${s}\"
[ \"\$(systemctl is-active linkfuse-server)\" = active ]
case \"\${s}\" in *NRestarts=0*) ;; *) exit 1 ;; esac
pid=\"\$(systemctl show -p MainPID --value linkfuse-server)\"
echo \"user=\$(ps -o user= -p \"\${pid}\") \$(grep -E '^Cap(Eff|Bnd|Amb)' /proc/\${pid}/status | tr '\t\n' '= ')\"
[ \"\$(ps -o user= -p \"\${pid}\")\" = linkfuse ]
[ \"\$(grep '^CapEff' /proc/\${pid}/status | cut -f2)\" = 0000000000000400 ]
[ \"\$(grep '^CapBnd' /proc/\${pid}/status | cut -f2)\" = 0000000000000400 ]
# The unit's sandbox is in force: no new privileges, a seccomp filter, its own mount namespace.
echo \"\$(grep -E '^(NoNewPrivs|Seccomp):' /proc/\${pid}/status | tr '\t\n' '= ') own-mount-ns=\$([ \"\$(readlink /proc/\${pid}/ns/mnt)\" != \"\$(readlink /proc/1/ns/mnt)\" ] && echo yes || echo no)\"
[ \"\$(grep '^NoNewPrivs' /proc/\${pid}/status | cut -f2)\" = 1 ]
[ \"\$(grep '^Seccomp:' /proc/\${pid}/status | cut -f2)\" = 2 ]
[ \"\$(readlink /proc/\${pid}/ns/mnt)\" != \"\$(readlink /proc/1/ns/mnt)\" ]"

expect A6 "UDP 443 listens" '
s="$(ss -Hulnp "sport = :443")"; echo "${s}"
echo "${s}" | grep -q "0.0.0.0:443" && echo "${s}" | grep -q linkfuse-server'

expect A7 "nft table ip linkfuse and the iptables rules exist" '
set -e
t="$(nft list table ip linkfuse)"
echo "${t}" | grep -q "masquerade"
echo "${t}" | grep -q "tcp option maxseg size set rt mtu"
echo "${t}" | grep -q "169.254.0.0/16"
echo "nft: $(echo "${t}" | grep -c .) lines, has masquerade, MSS clamp, blocked set;"
r="$(iptables -S)"
for want in "-A INPUT -p udp -m udp --dport 443 -j ACCEPT" \
    "-A FORWARD -s 198.18.0.0/30 -i lf0 -o eth0 -j ACCEPT" \
    "-A FORWARD -d 198.18.0.0/30 -i eth0 -o lf0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"; do
    n="$(printf "%s\n" "${r}" | grep -cxF -- "${want}")"
    echo "[${n}x] ${want};"
    [ "${n}" = 1 ]
done
# Inserted before the REJECT rules of the Oracle-like firewall.
iptables -S INPUT | sed -n 2p | grep -q "dport 443"
iptables -S FORWARD | sed -n 2,3p | grep -c lf0 | grep -qx 2
echo "inserted before the REJECT rules"'

expect A8 "lf0: 10.66.0.1/30, MTU 1420, owned by linkfuse" '
set -e
a="$(ip -o -4 addr show dev lf0)"; l="$(ip -d link show lf0)"
echo "${a}" | awk "{print \$2, \$4}"
echo "${l}" | grep -oE "(^| )(mtu [0-9]+|state [A-Z]+|user [a-z]+ group [a-z]+)" | tr "\n" " "
echo "${a}" | grep -q "inet 10.66.0.1/30"
echo "${l}" | grep -qE "(^| )mtu 1420 "
echo "${l}" | grep -q "user linkfuse group linkfuse"
echo "${l}" | grep -q "UP"
echo "; IPv6 on lf0 (not asserted): $(ip -6 -o addr show dev lf0 | awk "{print \$4}" | tr "\n" " ")"'

expect A9 "route 198.18.0.0/30 dev lf0" '
r="$(ip -4 route show 198.18.0.0/30)"; echo "${r}"; echo "${r}" | grep -q "dev lf0"'

score="$(sx 'systemd-analyze security linkfuse-server --no-pager' 2>&1 | tail -n 1 || true)"
sx 'systemd-analyze security linkfuse-server --no-pager' >"${OUT}/systemd-analyze-security.txt" 2>&1 || true
exposure="$(printf '%s' "${score}" | sed -n 's/.*Overall exposure level for linkfuse-server.service: \([0-9.]*\).*/\1/p')"
# The unit scores 1.6 today; anything above 2.0 means hardening was lost.
if [ -n "${exposure}" ] && awk -v e="${exposure}" 'BEGIN { exit !(e <= 2.0) }'; then
    record A10 PASS "systemd-analyze security (at most 2.0)" "${score}"
else
    record A10 FAIL "systemd-analyze security" "${score}"
fi

# ===========================================================================================
log "Layer B: a real tunnel."

# client_test <id prefix> <test>: runs one smoke client test and records its lines.
client_test() {
    local prefix="$1" test="$2" out code line status rest
    set +e
    out="$(docker exec "${CLIENT}" "${SMOKE_CLIENT}" "${test}" --server "${SERVER_IP}:443" \
        --server-key "${SERVER_KEY}" --key-file /root/client.key --target "${TARGET_IP}" 2>&1)"
    code=$?
    set -e
    printf '%s\n' "${out}" >>"${OUT}/client.log"
    while IFS= read -r line; do
        status="${line%% *}"
        rest="${line#* }"
        case "${status}" in
            PASS | FAIL) record "${prefix}" "${status}" "${rest%%: *}" "${rest#*: }" ;;
            INFO) printf '       %s\n' "${line}" ;;
            *) [ -n "${line}" ] && printf '       %s\n' "${line}" ;;
        esac
    done <<<"${out}"
    if [ "${code}" -ne 0 ] && ! grep -q '^FAIL' <<<"${out}"; then
        record "${prefix}" FAIL "${test}" "the client exited with ${code}"
    fi
}

rx() { sx 'cat /sys/class/net/lf0/statistics/rx_packets'; }

start_timer
client_test B1 handshake
client_test B2 udp
client_test B3 icmp
before="$(rx)"
client_test B4 bad-source
delta=$(($(rx) - before))
# The only packet the server may write to lf0 is the good echo at the end of the test.
if [ "${delta}" = 1 ]; then
    record B4 PASS "server wrote nothing from a bad source to lf0" "lf0 rx_packets +${delta} (the one good echo)"
else
    record B4 FAIL "server wrote nothing from a bad source to lf0" "lf0 rx_packets +${delta}, expected +1"
fi
before="$(rx)"
client_test B5 blocked
delta=$(($(rx) - before))
if [ "${delta}" = 1 ]; then
    record B5 PASS "server wrote nothing to a never-tunnelled address to lf0" "lf0 rx_packets +${delta} (the one good echo)"
else
    record B5 FAIL "server wrote nothing to a never-tunnelled address to lf0" "lf0 rx_packets +${delta}, expected +1"
fi
client_test B6 paths
client_test B7 garbage
client_test B9 mss
client_test B10 measure

# What the target saw. The capture must hold the good echo (it works), and nothing of tests 4,
# 5 and 10 (the addresses the server may not measure).
capture() { docker exec "${TARGET}" tcpdump -r /tmp/target.pcap -n "$@" 2>/dev/null || true; }
good="$(capture "udp port 40002" | grep -c . || true)"
leaks="$(capture "udp port 47004 or udp port 47005 or (icmp and icmp[4:2] = 0x4c47) or dst host 10.0.0.1 or dst host 192.168.1.1 or dst host 169.254.169.254 or dst host 172.16.0.1 or dst host 100.64.0.1")"
if [ "${good}" -ge 1 ] && [ -z "${leaks}" ]; then
    record B5 PASS "the target saw nothing of tests 4, 5 and 10" "capture has the good echo (${good} packets
of port 40002) and 0 packets to ports 47004/47005 or to ${LEAK_ADDRS[*]}"
else
    record B5 FAIL "the target saw nothing of tests 4, 5 and 10" "good echo packets: ${good}; leaked: ${leaks}"
fi
# The server's own ping (B10) reached the target from the server's address.
# Its echoes are 36 bytes long (IPv4 20, ICMP 8, "linkfuse" 8): test 3's echo, which the server
# sends on for the client, is longer.
pings="$(capture "icmp[icmptype] = icmp-echo and src host ${SERVER_IP} and ip[2:2] = 36" | grep -c . || true)"
if [ "${pings}" -ge 1 ]; then
    record B10 PASS "the target saw the server's ping" "${pings} echo requests of 36 bytes from ${SERVER_IP}"
else
    record B10 FAIL "the target saw the server's ping" "no echo request of 36 bytes from ${SERVER_IP}"
fi
# The capture file is written as packets come; give the last ones a moment.
syn=""
for _ in 1 2 3 4 5; do
    syn="$(capture -v "tcp dst port 7 and tcp[tcpflags] & tcp-syn != 0" | tr '\n' ' ')"
    [ -n "${syn}" ] && break
    sleep 1
done
mss="$(printf '%s' "${syn}" | grep -o 'mss [0-9]*' | head -n 1 | cut -d' ' -f2 || true)"
if [ -n "${mss}" ] && [ "${mss}" -le 1380 ]; then
    record B9 PASS "mss clamp (to the target)" "SYN sent with MSS 1460 arrived with MSS ${mss}: ${syn}"
else
    record B9 FAIL "mss clamp (to the target)" "SYN at the target: ${syn:-not seen}"
fi
stop_timer "layer B tests 1-7, 9, 10"

log "Test 8: restart the server while the client sends."
: >"${OUT}/restart.log"
docker exec "${CLIENT}" "${SMOKE_CLIENT}" restart --server "${SERVER_IP}:443" \
    --server-key "${SERVER_KEY}" --key-file /root/client.key --target "${TARGET_IP}" \
    >"${OUT}/restart.log" 2>&1 &
restart_pid=$!
for _ in $(seq 1 100); do
    grep -q 'INFO READY' "${OUT}/restart.log" && break
    sleep 0.1
done
start_timer
sx 'systemctl restart linkfuse-server'
stop_timer "systemctl restart"
set +e
wait "${restart_pid}"
set -e
cat "${OUT}/restart.log" >>"${OUT}/client.log"
while IFS= read -r line; do
    status="${line%% *}"
    rest="${line#* }"
    case "${status}" in
        PASS | FAIL) record B8 "${status}" "${rest%%: *}" "${rest#*: }; systemctl restart took $(tail -n 1 "${TIMINGS}" | cut -f2) ms" ;;
        *) printf '       %s\n' "${line}" ;;
    esac
done <"${OUT}/restart.log"
grep -q '^\(PASS\|FAIL\)' "${OUT}/restart.log" || record B8 FAIL "restart" "the client printed no result"

# ===========================================================================================
log "Layer A: stop, broken config, second install, uninstall."

expect A11 "systemctl stop removes lf0, the nft table and the iptables rules" '
systemctl stop linkfuse-server
lf0=$(ip link show lf0 >/dev/null 2>&1 && echo yes || echo no)
nft=$(nft list table ip linkfuse >/dev/null 2>&1 && echo yes || echo no)
ipt=$(iptables -S | grep -c "lf0\|dport 443")
echo "after stop: lf0=${lf0} nft-table=${nft} iptables-rules=${ipt}; other rules kept: $(iptables -S | diff -q - <(grep -v "lf0\|dport 443" /root/iptables-oracle.txt) >/dev/null && echo yes || echo no)"
[ "${lf0}" = no ] && [ "${nft}" = no ] && [ "${ipt}" = 0 ] &&
    iptables -S | diff -q - <(grep -v "lf0\|dport 443" /root/iptables-oracle.txt) >/dev/null'

expect A12 "broken config: exit 78, no restart loop" '
cp -p /etc/linkfuse/server.toml /root/server.toml.good
printf "\nthis is = not [valid toml\n" >>/etc/linkfuse/server.toml
systemctl start linkfuse-server
sleep 7
s="$(systemctl show linkfuse-server -p ActiveState,ExecMainStatus,NRestarts | tr "\n" " ")"
echo "${s}"
journalctl -u linkfuse-server -o cat --no-pager -n 3 | grep linkfuse-server: | tail -n 1
cp -p /root/server.toml.good /etc/linkfuse/server.toml
systemctl reset-failed linkfuse-server
for want in ActiveState=failed ExecMainStatus=78 NRestarts=0; do echo " ${s} " | grep -q " ${want} " || exit 1; done
! ip link show lf0 >/dev/null 2>&1'

expect A12b "config that others could change: exit 78" '
chmod 0666 /etc/linkfuse/server.toml
systemctl start linkfuse-server
sleep 4
s="$(systemctl show linkfuse-server -p ActiveState,ExecMainStatus,NRestarts | tr "\n" " ")"
echo "${s}"
journalctl -u linkfuse-server -o cat --no-pager -n 3 | grep linkfuse-server: | tail -n 1
chmod 0640 /etc/linkfuse/server.toml
systemctl reset-failed linkfuse-server
for want in ActiveState=failed ExecMainStatus=78 NRestarts=0; do echo " ${s} " | grep -q " ${want} " || exit 1; done'

# What a second run must keep as it is (the key, the config, the sysctl files), then the
# binary's change time and inode, which it must replace.
kept() {
    sx 'sha256sum /etc/linkfuse/server.key /etc/linkfuse/server.toml /etc/sysctl.d/90-linkfuse.conf \
        /etc/sysctl.d/10-linkfuse-ping.conf | cut -c1-16; stat -c %Z:%i /usr/local/bin/linkfuse-server'
}
before="$(kept)"
log "Running the install script a second time."
start_timer
set +e
docker exec "${SERVER}" runuser -l ubuntu -c "${INSTALL}" \
    >"${OUT}/install-2.log" 2>&1
code=$?
set -e
stop_timer "install 2"
sleep 2
after="$(kept)"
same_files="$(diff <(printf '%s\n' "${before}" | head -n 4) <(printf '%s\n' "${after}" | head -n 4) \
    >/dev/null && echo yes || echo no)"
new_bin="$([ "$(printf '%s\n' "${before}" | tail -n 1)" != "$(printf '%s\n' "${after}" | tail -n 1)" ] &&
    echo yes || echo no)"
active="$(sx 'systemctl is-active linkfuse-server' || true)"
dups="$(sx 'iptables -S | grep -c "lf0\|dport 443"' || true)"
if [ "${code}" = 0 ] && grep -q '^The server is running' "${OUT}/install-2.log" &&
    grep -q "${UPDATE_LINE}" "${OUT}/install-2.log" &&
    [ "${same_files}" = yes ] && [ "${new_bin}" = yes ] && [ "${active}" = active ] && [ "${dups}" = 3 ]; then
    record A13 PASS "second install run updates in place" "exit 0, '${UPDATE_LINE#^}', 'The server is running';
key, config and sysctl files unchanged; binary replaced; service ${active}; 3 iptables rules (no duplicates)"
else
    record A13 FAIL "second install run updates in place" "exit ${code}; key+config+sysctl same=${same_files};
binary replaced=${new_bin}; service=${active}; iptables rules=${dups}; $(tail -n 5 "${OUT}/install-2.log")"
fi
if grep -q '^Warning: the iptables FORWARD chain' "${OUT}/install-2.log"; then
    record A13b FAIL "no FORWARD warning when FORWARD ends in REJECT" "the script warned"
else
    record A13b PASS "no FORWARD warning when FORWARD ends in REJECT" "no warning with the Oracle-like rules"
fi

if [ -n "${PACKAGE}" ]; then
    # A package that can't run here must change nothing: the installed program and the running
    # service stay. First the real program with the other processor's number in its header, as an
    # emulator might run it, then a text file.
    expect P2 "a package for another processor changes nothing" '
d=/home/ubuntu/wrong; cp -a /home/ubuntu/linkfuse "${d}"
state() { sha256sum /usr/local/bin/linkfuse-server*; systemctl show linkfuse-server -p MainPID,ActiveState; }
before="$(state)"
try() {
    code=0
    out="$(runuser -l ubuntu -c "cd ~/wrong && sudo bash server-install.sh" 2>&1)" || code=$?
    echo "exit ${code}; ${out}"
    [ "${code}" = 1 ] && grep -q "does not run on this machine" <<<"${out}" && [ "$(state)" = "${before}" ]
}
case "$(uname -m)" in x86_64) other="\267" ;; *) other="\076" ;; esac
printf "${other}" | dd of="${d}/linkfuse-server" bs=1 seek=18 conv=notrunc status=none
header=0; try || header=1
printf "not a program\n" >"${d}/linkfuse-server"
text=0; try || text=1
rm -rf "${d}"
[ "${header}${text}" = 00 ] && grep -q ActiveState=active <<<"${before}"'
    expect P5 "a package in a folder that others can write is refused" '
d=/home/ubuntu/shared; cp -a /home/ubuntu/linkfuse "${d}"; chmod o+w "${d}"; code=0
state() { sha256sum /usr/local/bin/linkfuse-server*; systemctl show linkfuse-server -p MainPID,ActiveState; }
before="$(state)"
out="$(runuser -l ubuntu -c "cd ~/shared && sudo bash server-install.sh" 2>&1)" || code=$?
rm -rf "${d}"; echo "exit ${code}; ${out}"
[ "${code}" = 1 ] && grep -q "other users can change ${d}\." <<<"${out}" && [ "$(state)" = "${before}" ]'
    expect P6 "a package of your own inside another user's folder is refused" '
d=/srv/linkfuse-other; install -d -o nobody "${d}"; cp -a /home/ubuntu/linkfuse "${d}/package"; code=0
state() { sha256sum /usr/local/bin/linkfuse-server*; systemctl show linkfuse-server -p MainPID,ActiveState; }
before="$(state)"
out="$(runuser -l ubuntu -c "cd ${d}/package && sudo bash server-install.sh" 2>&1)" || code=$?
rm -rf "${d}"; echo "exit ${code}; ${out}"
[ "${code}" = 1 ] && grep -q "${d} belongs to nobody, not to you" <<<"${out}" && [ "$(state)" = "${before}" ]'
    expect P3 "a package in another user's folder is refused" '
d=/home/ubuntu/other; cp -a /home/ubuntu/linkfuse "${d}"; chown -R nobody "${d}"; code=0
out="$(runuser -l ubuntu -c "cd ~/other && sudo bash server-install.sh" 2>&1)" || code=$?
rm -rf "${d}"; echo "exit ${code}; ${out}"
[ "${code}" = 1 ] && grep -q "belongs to nobody, not to you" <<<"${out}"'
    sx 'mkdir /root/package'
    docker exec -i "${SERVER}" tar -xzf - --strip-components=1 -C /root/package <"${PACKAGE}"
    expect P4 "a package unpacked with sudo installs" '
o="$(stat -c %U:%G /root/package /root/package/linkfuse-server | sort -u | tr "\n" " ")"; code=0
out="$(runuser -l ubuntu -c "sudo bash /root/package/server-install.sh" 2>&1)" || code=$?
rm -rf /root/package; echo "owner ${o}; exit ${code}; $(tail -n 4 <<<"${out}")"
[ "${o}" = "root:root " ] && [ "${code}" = 0 ] && [ "$(systemctl is-active linkfuse-server)" = active ]'
fi

# A ping range that allows some groups, but not linkfuse's: the script must leave it as it is
# and say so. Its own file is put aside for the run and back afterwards, for the reboot (A15b).
# The same run checks the socket buffer limits (A13d). Where the container may change them (a
# kernel that keeps them per network namespace), rmem_max is set lower than the server's 4 MiB
# and wmem_max higher: the script must raise rmem_max alone, and keep the lines it wrote at
# install 1. Elsewhere it must leave them, and say so if low.
if [ "${buffers_seen}" = yes ]; then
    sx 'sysctl -q -w net.core.rmem_max=212992 net.core.wmem_max=8388608'
fi
sx 'mv /etc/sysctl.d/10-linkfuse-ping.conf /root/10-linkfuse-ping.conf.saved
sysctl -q -w net.ipv4.ping_group_range="0 0"'
log "Running the install script a third time, with ping_group_range 0 0."
start_timer
set +e
docker exec "${SERVER}" runuser -l ubuntu -c "${INSTALL}" \
    >"${OUT}/install-3.log" 2>&1
code=$?
set -e
stop_timer "install 3"
note="$(grep -c '^Note: net.ipv4.ping_group_range is 0 0, without the group' "${OUT}/install-3.log" || true)"
expect A13c "a ping range without the group is left as it is" "code=${code}; note=${note}"'
r="$(sysctl -n net.ipv4.ping_group_range | tr "\t" " ")"
w="$([ -e /etc/sysctl.d/10-linkfuse-ping.conf ] && echo written || echo none)"
echo "exit ${code}; ping_group_range ${r}; 10-linkfuse-ping.conf: ${w}; note lines: ${note}"
mv /root/10-linkfuse-ping.conf.saved /etc/sysctl.d/10-linkfuse-ping.conf
sysctl -q -p /etc/sysctl.d/10-linkfuse-ping.conf
[ "${code}" = 0 ] && [ "${r}" = "0 0" ] && [ "${w}" = none ] && [ "${note}" = 1 ]'
if [ "${buffers_seen}" = yes ]; then
    expect A13d "a lower socket buffer limit is raised, a higher one kept" \
        "before=\"${buffers_before}\"; both=${buffers_both}; code=${code}"'
r="$(sysctl -n net.core.rmem_max)"; w="$(sysctl -n net.core.wmem_max)"
f="$(cat /etc/sysctl.d/10-linkfuse-buffers.conf 2>/dev/null || echo none)"
m="$(stat -c "%U:%G %a" /etc/sysctl.d/10-linkfuse-buffers.conf 2>/dev/null || echo none)"
# The comment, the rmem_max line, and the wmem_max line when install 1 wrote it: it stays.
want="# Written by the LinkFuse install script. Put your own values in another file.
net.core.rmem_max = 4194304"
[ "${both}" = yes ] && want="${want}
net.core.wmem_max = 4194304"
echo "limits before install 1: ${before}; after the run: rmem_max ${r}, wmem_max ${w};" \
    "file (${m}): ${f}"
[ "${code}" = 0 ] && [ "${r}" = 4194304 ] && [ "${w}" = 8388608 ] &&
    [ "${f}" = "${want}" ] && [ "${m}" = "root:root 644" ]'
    # Both limits back as they were before install 1.
    sx "sysctl -q -w net.core.rmem_max=$(printf '%s' "${buffers_before}" | cut -d' ' -f1) \
        net.core.wmem_max=$(printf '%s' "${buffers_before}" | cut -d' ' -f2)"
else
    notes="$(grep -cE '^Note: net\.core\.[rw]mem_max is' "${OUT}/install-3.log" || true)"
    expect A13d "socket buffer limits the container can't change are left as they are" \
        "code=${code}; notes=${notes}"'
r="$(sysctl -n net.core.rmem_max)"; w="$(sysctl -n net.core.wmem_max)"
f="$([ -e /etc/sysctl.d/10-linkfuse-buffers.conf ] && echo written || echo none)"
want=0
[ "${r}" -lt 4194304 ] && want=$((want + 1))
[ "${w}" -lt 4194304 ] && want=$((want + 1))
echo "read-only here: rmem_max ${r}, wmem_max ${w}; 10-linkfuse-buffers.conf: ${f};" \
    "exit ${code}; notes ${notes} (want ${want})"
[ "${code}" = 0 ] && [ "${f}" = none ] && [ "${notes}" = "${want}" ]'
fi
# The branches that A13d can't reach here: the same block against a fake sysctl, as a normal user.
if [ -n "${PACKAGE}" ]; then
    record A13e SKIP "the socket buffer block against a fake sysctl (buffers.sh)" "a package doesn't hold the tests"
else
    expect A13e "the socket buffer block against a fake sysctl (buffers.sh)" \
        'runuser -u ubuntu -- bash /home/ubuntu/linkfuse/tests/docker/server-smoke/buffers.sh'
fi
client_test B1 handshake

log "Reboot: restart the server container."
start_timer
docker restart -t 30 "${SERVER}" >/dev/null
state=""
for _ in $(seq 1 60); do
    state="$(docker exec "${SERVER}" systemctl is-system-running 2>/dev/null || true)"
    case "${state}" in running | degraded) break ;; esac
    sleep 1
done
stop_timer "reboot"
expect A15 "the service starts at boot" '
set -e
s="$(systemctl show linkfuse-server -p ActiveState,NRestarts | tr "\n" " ")"; echo "${s}"
[ "$(systemctl is-active linkfuse-server)" = active ]
ip -o -4 addr show dev lf0 | grep -q "10.66.0.1/30"
nft list table ip linkfuse >/dev/null
[ "$(iptables -S | grep -c "lf0\|dport 443")" = 3 ]
echo "lf0, nft table and 3 iptables rules are back"'
# Docker started the new network namespace with ip_forward=0 (A0c), so a 1 now comes from
# systemd-sysctl and the install script's 90-linkfuse.conf; the ping range from its
# 10-linkfuse-ping.conf.
start_fwd="$(docker inspect -f '{{index .HostConfig.Sysctls "net.ipv4.ip_forward"}}' "${SERVER}")"
expect A15b "systemd-sysctl turns on ip_forward and the ping range at boot" "start=${start_fwd}"'
f="$(cat /proc/sys/net/ipv4/ip_forward)"
a="$(systemctl is-active systemd-sysctl)"; r="$(systemctl show -p Result --value systemd-sysctl)"
gid="$(getent group linkfuse | cut -d: -f3)"
read -r lo hi <<<"$(sysctl -n net.ipv4.ping_group_range)"
echo "ip_forward at start (docker): ${start}; after boot: ${f}"
echo "ping_group_range ${lo} ${hi} (linkfuse is ${gid}); systemd-sysctl ${a} (${r})"
[ "${start}" = 0 ] && [ "${f}" = 1 ] && [ "${a}" = active ] && [ "${r}" = success ] &&
    [ "${lo}" -le "${gid}" ] && [ "${gid}" -le "${hi}" ]'
client_test B2 udp
client_test B10 measure

log "Uninstall, with the commands from docs/server.md."
# The code blocks of the "Uninstall" section, up to the next "## " heading.
uninstall="$(awk '/^## /{f = ($0 ~ /^## Uninstall/)} f' "${REPO}/docs/server.md" |
    awk '/^```bash/{c=1; next} /^```/{c=0} c')"
[ -n "${uninstall}" ] || die "no uninstall commands found in docs/server.md."
printf '%s\n' "${uninstall}" >"${OUT}/uninstall-commands.txt"
set +e
docker exec "${SERVER}" runuser -l ubuntu -c "set -e; ${uninstall}" >"${OUT}/uninstall.log" 2>&1
code=$?
set -e
expect A14 "documented uninstall steps" "
[ ${code} = 0 ] || { echo 'the commands failed (exit ${code})'; exit 1; }
left=''
for f in /etc/systemd/system/linkfuse-server.service /usr/local/bin/linkfuse-server /etc/sysctl.d/90-linkfuse.conf \
    /etc/sysctl.d/10-linkfuse-ping.conf /etc/sysctl.d/10-linkfuse-buffers.conf /etc/linkfuse \
    /etc/systemd/system/multi-user.target.wants/linkfuse-server.service; do
    [ -e \"\${f}\" ] && left=\"\${left} \${f}\"
done
id linkfuse >/dev/null 2>&1 && left=\"\${left} user-linkfuse\"
ip link show lf0 >/dev/null 2>&1 && left=\"\${left} lf0\"
nft list table ip linkfuse >/dev/null 2>&1 && left=\"\${left} nft-table\"
[ \"\$(iptables -S | grep -c 'lf0\|dport 443')\" = 0 ] || left=\"\${left} iptables-rules\"
[ -z \"\$(ss -Hulnp 'sport = :443')\" ] || left=\"\${left} udp-443\"
systemctl cat linkfuse-server >/dev/null 2>&1 && left=\"\${left} unit-loaded\"
echo \"$(printf '%s' "${uninstall}" | grep -c .) commands ran; ip_forward=\$(sysctl -n net.ipv4.ip_forward); left over:\${left:- nothing}\"
[ -z \"\${left}\" ]"

GLOBAL_AFTER="$(global_sysctls)"
printf '%s\n' "${GLOBAL_AFTER}" >"${OUT}/global-sysctls-after.txt"
if [ "${GLOBAL_BEFORE}" = "${GLOBAL_AFTER}" ]; then
    record A16 PASS "global kernel settings unchanged" "${GLOBAL_AFTER}"
else
    record A16 FAIL "global kernel settings unchanged" "$(diff "${OUT}/global-sysctls-before.txt" "${OUT}/global-sysctls-after.txt" | grep '^[<>]' || true)"
fi

# ===========================================================================================
pass="$(cut -f2 "${RESULTS}" | grep -c '^PASS' || true)"
fail="$(cut -f2 "${RESULTS}" | grep -c '^FAIL' || true)"
skip="$(cut -f2 "${RESULTS}" | grep -c '^SKIP' || true)"
log "Result: ${pass} PASS, ${fail} FAIL, ${skip} SKIP."
if [ "${fail}" != 0 ]; then
    grep $'\tFAIL\t' "${RESULTS}" | sed 's/^/  /'
    exit 1
fi
exit 0
