#!/usr/bin/env bash
# Installs or updates the LinkFuse tunnel server on Linux (Ubuntu, Oracle Cloud A1 tested in
# design). It works in two places:
#
# - in an unpacked server package (a download), where the ready-made program linkfuse-server is
#   next to this script:   sudo bash server-install.sh
# - in a copy of the LinkFuse source, where it builds the program first:
#                          sudo bash scripts/server-install.sh
#
# What it does:
# - installs the packages it needs (nftables, iproute2, iptables, and a compiler to build) when
#   they are missing;
# - from a package: checks that its program is for this machine and runs, and installs it;
# - from the source: installs Rust with the official rustup installer when it is missing (downloaded over HTTPS,
#   checked, then run), then builds linkfuse-server from this source with stable Rust;
# - creates the system user "linkfuse" and /etc/linkfuse;
# - makes the server's key and config on the first run (never replaces them later);
# - turns on IPv4 forwarding, and writes the nftables rules (NAT, MSS clamp, what the tunnel
#   may reach) and the iptables rules (Oracle's Ubuntu images block everything but SSH). The
#   service loads both when it starts and removes them when it stops;
# - lets the service's group use ping sockets when no group may (net.ipv4.ping_group_range),
#   so the server can measure round-trip times for the PC;
# - raises net.core.rmem_max and wmem_max to 4 MiB when they are lower, for the server's
#   socket buffers;
# - installs and enables the systemd service, and starts it once the PC's key is set.
#
# Running it again updates the server in place: it reinstalls (from the source, it rebuilds
# first) and restarts.
# See docs/server.md.

set -euo pipefail

# Tools are run from these folders only, never from a PATH that a user set.
PATH="/usr/sbin:/usr/bin:/sbin:/bin"
export PATH

# These must match scripts/linkfuse-server.service and the config file. The script refuses a
# config that differs.
readonly PORT=443
readonly TUN_NAME="lf0"
readonly TUN_ADDRESS="10.66.0.1/30"
readonly CLIENT_NET="198.18.0.0/30"
readonly SERVICE_USER="linkfuse"
readonly BIN="/usr/local/bin/linkfuse-server"
readonly ETC_DIR="/etc/linkfuse"
readonly CONFIG="${ETC_DIR}/server.toml"
readonly KEY="${ETC_DIR}/server.key"
readonly NFT_RULES="${ETC_DIR}/nftables.conf"
readonly IPT_SCRIPT="${ETC_DIR}/iptables.sh"
readonly UNIT="/etc/systemd/system/linkfuse-server.service"
readonly SYSCTL_FILE="/etc/sysctl.d/90-linkfuse.conf"
readonly PING_SYSCTL_FILE="/etc/sysctl.d/10-linkfuse-ping.conf"
readonly BUFFER_SYSCTL_FILE="/etc/sysctl.d/10-linkfuse-buffers.conf"
# The socket buffers the server asks for (4 MiB): SOCKET_BUFFER in crates/linkfuse-server.
readonly SOCKET_BUFFER=4194304
readonly BUFFER_COMMENT="# Written by the LinkFuse install script. Put your own values in another file."
readonly IP="/usr/sbin/ip"
readonly NFT="/usr/sbin/nft"
readonly IPTABLES="/usr/sbin/iptables"

say() {
    printf '%s\n' "$*"
}

fail() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

if [ "$(id -u)" -ne 0 ]; then
    fail "run this script with sudo."
fi
if [ "$(uname -s)" != "Linux" ]; then
    fail "the LinkFuse server runs on Linux only."
fi

# The real folders, not links to them: their owner is checked below.
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"
# From a package or from the source? SOURCE_DIR is the folder of the one that is used.
if [ -e "${SCRIPT_DIR}/linkfuse-server" ]; then
    PACKAGED=1
    SOURCE_DIR="${SCRIPT_DIR}"
    SERVER_PROGRAM="${SCRIPT_DIR}/linkfuse-server"
elif [ -f "${REPO_DIR}/crates/linkfuse-server/Cargo.toml" ]; then
    PACKAGED=0
    SOURCE_DIR="${REPO_DIR}"
    SERVER_PROGRAM="${REPO_DIR}/target/release/linkfuse-server"
else
    fail "run this script from an unpacked server package (sudo bash server-install.sh) or from the LinkFuse source folder (sudo bash scripts/server-install.sh)."
fi

# --- Who can change these files --------------------------------------------------------------

# "You" is the user who ran sudo, or root. Whether <path> belongs to someone else (not you and
# not root).
belongs_to_other() {
    local owner
    owner="$(stat -c '%U' -- "$1")" || return 0
    [ "${owner}" != root ] && [ "${owner}" != "${SUDO_USER:-root}" ]
}

# Whether the group of <path> has a member besides you and root: one listed in the group, or a
# user whose own group it is. A group or users that can't be read count as others.
group_has_others() {
    local gid group users members user rest
    gid="$(stat -c '%g' -- "$1")" && group="$(getent group "${gid}")" &&
        users="$(getent passwd)" || return 0
    members="$(cut -d: -f4 <<<"${group}" | tr ',' '\n')"
    while IFS=: read -r user _ _ rest; do
        if [ "${rest%%:*}" = "${gid}" ]; then
            members+=$'\n'"${user}"
        fi
    done <<<"${users}"
    while read -r user; do
        case "${user}" in
            "" | root | "${SUDO_USER:-root}") ;;
            *) return 0 ;;
        esac
    done <<<"${members}"
    return 1
}

# Whether another user can change <path> (absolute, without links) or put another file in its
# place: it, or a folder above it, belongs to someone else, or is writable by everyone or by a
# group with other members. Prints the first such path. In a folder like /tmp (root's, with the
# sticky bit) nobody can replace the files of others, so that is fine for a package. Not for the
# source: anyone can add a .cargo/config.toml there, and Cargo, which reads it from every folder
# above the source, would run what it names.
writable_by_others() {
    local path="$1" mode
    while true; do
        # The owner can always change it, whatever the mode says.
        if belongs_to_other "${path}"; then
            printf '%s\n' "${path}"
            return 0
        fi
        # A path that can't be checked counts as one that others can change.
        mode="$(stat -c '%a' -- "${path}")" || mode=2
        mode=$((8#${mode}))
        if [ "${PACKAGED}" = 0 ] || [ ! -d "${path}" ] || [ $((mode & 8#1000)) = 0 ]; then
            if [ $((mode & 8#2)) != 0 ] ||
                { [ $((mode & 8#20)) != 0 ] && group_has_others "${path}"; }; then
                printf '%s\n' "${path}"
                return 0
            fi
        fi
        [ "${path}" != / ] || return 1
        path="$(dirname -- "${path}")"
    done
}

# Root runs or installs these files, so nobody else may be able to change them.
refuse_shared() {
    local shared
    if [ -L "$1" ] || [ ! -f "$1" ]; then
        fail "$1 is not a regular file."
    fi
    if shared="$(writable_by_others "$1")"; then
        if belongs_to_other "${shared}"; then
            fail "${shared} belongs to $(stat -c '%U' -- "${shared}"), not to you (${SUDO_USER:-root}). Run the script from your own copy, in a folder of your own."
        fi
        fail "other users can change ${shared}. Put these files in a folder that only you can write, for example a new one in your home folder, and run this script again from there."
    fi
}

refuse_shared "${SCRIPT_DIR}/$(basename -- "${BASH_SOURCE[0]}")"
refuse_shared "${SCRIPT_DIR}/linkfuse-server.service"
if [ "${PACKAGED}" = 1 ]; then
    refuse_shared "${SERVER_PROGRAM}"
fi

# --- Packages ------------------------------------------------------------------------------

missing=()
if [ "${PACKAGED}" = 0 ]; then
    command -v cc >/dev/null 2>&1 || missing+=("build-essential")
    command -v curl >/dev/null 2>&1 || missing+=("curl" "ca-certificates")
fi
[ -x "${NFT}" ] || missing+=("nftables")
[ -x "${IP}" ] || missing+=("iproute2")
[ -x "${IPTABLES}" ] || missing+=("iptables")
if [ "${#missing[@]}" -gt 0 ]; then
    say "Installing packages: ${missing[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get update -q
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "${missing[@]}"
fi
for tool in "${IP}" "${NFT}" "${IPTABLES}"; do
    [ -x "${tool}" ] || fail "${tool} is missing. Install it (iproute2, nftables, iptables) and run this script again."
done

# --- Program -------------------------------------------------------------------------------

# Build (or try the package's program) as the owner of the folder, never as root unless root
# owns it. The checks above let only files of the user who ran sudo (or root) through; this one
# is for the folder as a whole.
BUILD_USER="$(stat -c '%U' -- "${SOURCE_DIR}")"
if [ "${BUILD_USER}" != "root" ] && [ "${BUILD_USER}" != "${SUDO_USER:-}" ]; then
    fail "${SOURCE_DIR} belongs to ${BUILD_USER}, not to you (${SUDO_USER:-root}). Run the script from your own copy."
fi
BUILD_HOME="$(getent passwd "${BUILD_USER}" | cut -d: -f6 || true)"
if [ "${PACKAGED}" = 1 ]; then
    BUILD_HOME="${BUILD_HOME:-/}"
elif [ -z "${BUILD_HOME}" ] || [ ! -d "${BUILD_HOME}" ]; then
    fail "the owner of ${SOURCE_DIR} (${BUILD_USER}) has no home folder."
fi
CARGO_BIN="${BUILD_HOME}/.cargo/bin"

as_builder() {
    runuser -u "${BUILD_USER}" -- env -i \
        HOME="${BUILD_HOME}" \
        PATH="${CARGO_BIN}:/usr/local/bin:/usr/bin:/bin" \
        "$@"
}

build_from_source() {
    if [ ! -x "${CARGO_BIN}/rustup" ]; then
        say "Installing Rust for ${BUILD_USER} with the official installer (rustup.rs)..."
        # Download the official installer over HTTPS to a file, check that the whole download
        # worked and that it is a shell script, then run it.
        # shellcheck disable=SC2016 # the inner bash expands these, not this script
        as_builder bash -c '
            set -euo pipefail
            dir="$(mktemp -d)"
            cleanup() { rm -rf -- "${dir}"; }
            trap cleanup EXIT
            curl --proto "=https" --tlsv1.2 -sSf -o "${dir}/rustup-init.sh" https://sh.rustup.rs
            if [ "$(head -c 2 -- "${dir}/rustup-init.sh")" != "#!" ]; then
                echo "Error: the Rust installer download is not a script." >&2
                exit 1
            fi
            sh "${dir}/rustup-init.sh" -y --profile minimal --default-toolchain stable --no-modify-path
        '
    else
        say "Updating Rust..."
        as_builder "${CARGO_BIN}/rustup" toolchain install stable --profile minimal --no-self-update
    fi

    say "Building linkfuse-server (this takes a few minutes the first time)..."
    # "+stable": stable Rust even if the user set another default toolchain.
    # shellcheck disable=SC2016 # $1 is the inner bash's argument (the source folder)
    as_builder bash -c 'cd -- "$1" && cargo +stable build --release --locked -p linkfuse-server' \
        _ "${REPO_DIR}"
}

# Which processor a program is for, from the start of its ELF header: x86_64, aarch64, or
# unknown for anything else (also a program of 32 bits).
elf_machine() {
    local b
    read -r -a b < <(od -An -v -tu1 -w20 -N20 -- "$1") || true
    case "${b[*]:0:6} ${b[*]:18:2}" in
        "127 69 76 70 2 1 62 0") echo x86_64 ;;
        "127 69 76 70 2 1 183 0") echo aarch64 ;;
        *) echo unknown ;;
    esac
}

# Copies a file from that folder to a root-owned file next to <dest>, whose name goes to STAGED.
# From there nobody else can change it, so what is checked is what gets installed. It is read
# with the owner's rights, so a link in the folder cannot make root copy a file the owner cannot
# read.
STAGED=""
trap '[ -z "${STAGED}" ] || rm -f -- "${STAGED}"' EXIT
stage() {
    local src="$1" dest="$2" mode="$3"
    if [ -L "${src}" ] || [ ! -f "${src}" ]; then
        fail "${src} is not a regular file."
    fi
    STAGED="$(mktemp -- "${dest}.XXXXXX")"
    as_builder /usr/bin/cat -- "${src}" >"${STAGED}" || fail "could not read ${src}."
    chown root:root -- "${STAGED}"
    chmod "${mode}" -- "${STAGED}"
}

# Puts the staged copy in its place.
install_staged() {
    mv -f -- "${STAGED}" "$1"
    STAGED=""
}

# Tries the copy of the package's program before anything is replaced: a package for another
# processor (or an older system) stops here, and the installed server keeps running. The
# processor is read from the file: a machine with an emulator would run the wrong one, slowly.
check_package() {
    local version machine wrong
    machine="$(uname -m)"
    wrong="this package does not run on this machine (${machine}). It may be for another processor (download the one for x86_64 or aarch64), or need a newer system (Ubuntu 22.04, Debian 12 or newer)."
    [ "${machine}" != arm64 ] || machine="aarch64"
    [ "$(elf_machine "${STAGED}")" = "${machine}" ] || fail "${wrong}"
    # What the system says about a failure (a missing library) is shown as it is.
    version="$(as_builder "${STAGED}" version)" || fail "${wrong}"
    [[ "${version}" =~ ^linkfuse-server\ [0-9A-Za-z.+-]{1,40}$ ]] ||
        fail "${SERVER_PROGRAM} is not the LinkFuse server."
    say "Installing ${version} from this package."
}

if [ "${PACKAGED}" = 1 ]; then
    if [ ! -x "${SERVER_PROGRAM}" ]; then
        fail "${SERVER_PROGRAM} may not be run (it lost its execute permission). Unpack the archive again on this machine, with tar -xzf."
    fi
    stage "${SERVER_PROGRAM}" "${BIN}" 0755
    check_package
else
    build_from_source
    refuse_shared "${SERVER_PROGRAM}"
    stage "${SERVER_PROGRAM}" "${BIN}" 0755
fi
install_staged "${BIN}"

# --- User, folder, key and config --------------------------------------------------------

if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /nonexistent \
        --shell /usr/sbin/nologin "${SERVICE_USER}"
fi
install -d -o root -g "${SERVICE_USER}" -m 0750 -- "${ETC_DIR}"

# Refuses a config whose settings differ from what this script and the service unit use.
# Sets CLIENT_KEY to "set" or "not set".
CLIENT_KEY=""
check_config() {
    local out listen key_file tun_name tun_address
    out="$("${BIN}" check-config --config "${CONFIG}")" ||
        fail "${CONFIG} is not valid. Fix it and run this script again."
    listen="$(printf '%s\n' "${out}" | sed -n 's/^listen=//p')"
    key_file="$(printf '%s\n' "${out}" | sed -n 's/^key_file=//p')"
    tun_name="$(printf '%s\n' "${out}" | sed -n 's/^tun_name=//p')"
    tun_address="$(printf '%s\n' "${out}" | sed -n 's/^tun_address=//p')"
    CLIENT_KEY="$(printf '%s\n' "${out}" | sed -n 's/^client_key=//p')"
    [ "${listen##*:}" = "${PORT}" ] ||
        fail "${CONFIG} sets listen to ${listen}. This script and the firewall use port ${PORT}."
    [ "${key_file}" = "${KEY}" ] ||
        fail "${CONFIG} sets key_file to ${key_file}. This script supports only ${KEY}."
    [ "${tun_name}" = "${TUN_NAME}" ] ||
        fail "${CONFIG} sets tun_name to ${tun_name}. The service makes the device ${TUN_NAME}."
    [ "${tun_address}" = "${TUN_ADDRESS}" ] ||
        fail "${CONFIG} sets tun_address to ${tun_address}. The service uses ${TUN_ADDRESS}."
}

if [ ! -e "${KEY}" ]; then
    # Check an existing config first, so the key is not written somewhere else.
    if [ -e "${CONFIG}" ]; then
        check_config
    fi
    # Makes the key (mode 0600) and, when missing, the config file.
    "${BIN}" init --config "${CONFIG}"
elif [ ! -e "${CONFIG}" ]; then
    fail "${KEY} exists but ${CONFIG} is missing. Restore the config, or move the key away to make a new one (the PC must then be paired again)."
fi
check_config
# The service reads both. Nobody else may read the key. Only root may change the config.
chown root:"${SERVICE_USER}" -- "${CONFIG}"
chmod 0640 -- "${CONFIG}"
chown "${SERVICE_USER}:${SERVICE_USER}" -- "${KEY}"
chmod 0600 -- "${KEY}"

# --- Forwarding, NAT and firewall --------------------------------------------------------

WAN="$("${IP}" -4 route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }}')"
if ! [[ "${WAN}" =~ ^[A-Za-z0-9_.-]{1,15}$ ]]; then
    fail "could not find the network interface of the default route."
fi
say "Internet interface: ${WAN}"

# Forwarding is turned on for all interfaces. The linkfuse rules only control the tunnel, so
# check that something else stops other forwarded traffic (Oracle's images reject it).
forward_rules="$("${IPTABLES}" -S FORWARD)"
if ! printf '%s\n' "${forward_rules}" | grep -Eq '^-P FORWARD DROP$' &&
    ! printf '%s\n' "${forward_rules}" | grep -E '^-A FORWARD ' | tail -n 1 |
        grep -Eq '^-A FORWARD -j (DROP|REJECT)( |$)'; then
    say "Warning: the iptables FORWARD chain does not end in DROP or REJECT, and its policy is"
    say "not DROP. With IPv4 forwarding on, this machine may forward traffic between its other"
    say "interfaces too. Consider: sudo iptables -P FORWARD DROP"
fi

printf 'net.ipv4.ip_forward = 1\n' >"${SYSCTL_FILE}"
chmod 0644 -- "${SYSCTL_FILE}"
sysctl -q -p "${SYSCTL_FILE}"

# The server measures round-trip times for the PC (for game routes) with a ping socket. That
# needs no extra rights, only the service's group in net.ipv4.ping_group_range. The script
# never changes a range that allows some groups (systemd's default allows every group): only
# an empty range (the kernel's default "1 0") is set, to exactly this group. Its file has a
# low number, so systemd's default and an administrator's own file come after it and win.
# A second run finds the group in the range and changes nothing.
SERVICE_GID="$(getent group "${SERVICE_USER}" | cut -d: -f3 || true)"
if ! [[ "${SERVICE_GID}" =~ ^[0-9]+$ ]]; then
    fail "could not find the group ${SERVICE_USER}."
fi
ping_low=""
ping_high=""
read -r ping_low ping_high <<<"$(sysctl -n net.ipv4.ping_group_range)" || true
if ! [[ "${ping_low}" =~ ^[0-9]+$ && "${ping_high}" =~ ^[0-9]+$ ]]; then
    fail "could not read net.ipv4.ping_group_range."
fi
if [ "${ping_low}" -gt "${ping_high}" ]; then
    # Empty: no group may use ping sockets yet.
    printf 'net.ipv4.ping_group_range = %s %s\n' "${SERVICE_GID}" "${SERVICE_GID}" \
        >"${PING_SYSCTL_FILE}"
    chmod 0644 -- "${PING_SYSCTL_FILE}"
    if ! sysctl -q -p "${PING_SYSCTL_FILE}"; then
        say "Note: net.ipv4.ping_group_range can't be changed here, so the server can't measure"
        say "round-trip times for the PC. Everything else works."
    fi
elif [ "${SERVICE_GID}" -lt "${ping_low}" ] || [ "${SERVICE_GID}" -gt "${ping_high}" ]; then
    say "Note: net.ipv4.ping_group_range is ${ping_low} ${ping_high}, without the group"
    say "${SERVICE_USER} (${SERVICE_GID}). The script leaves it as it is, so the server can't measure"
    say "round-trip times for the PC. To turn that on, add the group to the range yourself."
fi

# The server asks for 4 MiB socket buffers: with the kernel's default a fast upload lost
# datagrams before the server could read them. The kernel gives at most net.core.rmem_max and
# wmem_max. The script raises a lower one to 4 MiB and never lowers one: it sets each low key
# alone, never the whole file. A key that another sysctl file sets is the administrator's: the
# script leaves it, and leaves it out of its own file, also when the script set that key before.
# Otherwise the file with the higher number would win at the next start. Without a key left the
# script removes its file. A container can't change the limits (they belong to the host): there
# the script leaves them and says so. A key the script set before stays in its file when no
# other file sets it, and is raised again when it was lowered since. A second run finds them
# high enough and changes nothing.
# With any line the script didn't write (or as a link), its file is the administrator's too: the
# script never removes or rewrites it.
buffer_lines=""
raise_keys=""
skip_file="${BUFFER_SYSCTL_FILE}"
if [ -L "${BUFFER_SYSCTL_FILE}" ] || { [ -e "${BUFFER_SYSCTL_FILE}" ] \
    && grep -qvxF -e "${BUFFER_COMMENT}" -e "net.core.rmem_max = ${SOCKET_BUFFER}" \
        -e "net.core.wmem_max = ${SOCKET_BUFFER}" -- "${BUFFER_SYSCTL_FILE}"; }; then
    skip_file=""
fi
for key in net.core.rmem_max net.core.wmem_max; do
    line="${key} = ${SOCKET_BUFFER}"
    value="$(sysctl -n "${key}" 2>/dev/null || true)"
    low=no
    if [[ "${value}" =~ ^[0-9]+$ ]] && [ "${value}" -lt "${SOCKET_BUFFER}" ]; then
        low=yes
    fi
    # The key's file: net.core.rmem_max is /proc/sys/net/core/rmem_max.
    writable=no
    [ -w "/proc/sys/${key//.//}" ] && writable=yes
    # The key as a pattern: net.core.rmem_max, or net/core/rmem_max, at the start of a line.
    pattern="^[[:space:]]*-?${key//./[./]}[[:space:]]*="
    others="$(grep -lsE -- "${pattern}" /etc/sysctl.conf /etc/sysctl.d/*.conf /run/sysctl.d/*.conf \
        /usr/local/lib/sysctl.d/*.conf /usr/lib/sysctl.d/*.conf /lib/sysctl.d/*.conf \
        | grep -vxF -- "${skip_file}" || true)"
    kept=no
    if [ -z "${others}" ] && [ -f "${BUFFER_SYSCTL_FILE}" ] \
        && grep -qxF -- "${line}" "${BUFFER_SYSCTL_FILE}"; then
        kept=yes
        buffer_lines+="${line}"$'\n'
    fi
    # High enough, or kept and not readable here: nothing to do.
    if [ "${low}" = no ] && { [ "${kept}" = yes ] || [[ "${value}" =~ ^[0-9]+$ ]]; }; then
        continue
    fi
    if [ -n "${others}" ]; then
        say "Note: ${key} is ${value:-unknown}, set in $(printf '%s' "${others}" | head -n 1)."
        say "The script leaves it. The server works with smaller socket buffers, but a fast"
        say "upload may lose a few packets."
    elif [ "${low}" = yes ] && [ "${writable}" = yes ]; then
        [ "${kept}" = yes ] || buffer_lines+="${line}"$'\n'
        raise_keys+=" ${key}"
    else
        say "Note: ${key} is ${value:-unknown} and can't be changed here, so the script leaves"
        say "it. The server works with smaller socket buffers, but a fast upload may lose a few"
        say "packets."
    fi
done
[ -z "${buffer_lines}" ] || buffer_lines="${BUFFER_COMMENT}"$'\n'"${buffer_lines}"
if [ -z "${skip_file}" ]; then
    say "Note: ${BUFFER_SYSCTL_FILE} was changed by hand, so the script leaves it."
    say "Better put your own values in another file there, and remove this one."
    if [ -n "${raise_keys}" ]; then
        say "Until then, what the script raises now (${raise_keys# }) is lost at a restart."
    fi
elif [ -z "${buffer_lines}" ]; then
    rm -f -- "${BUFFER_SYSCTL_FILE}"
elif ! printf '%s' "${buffer_lines}" | cmp -s - "${BUFFER_SYSCTL_FILE}" 2>/dev/null; then
    printf '%s' "${buffer_lines}" >"${BUFFER_SYSCTL_FILE}"
    chmod 0644 -- "${BUFFER_SYSCTL_FILE}"
fi
for key in ${raise_keys}; do
    if ! sysctl -q -w "${key}=${SOCKET_BUFFER}"; then
        say "Note: ${key} can't be changed here. The server works with smaller socket buffers,"
        say "but a fast upload may lose a few packets."
    fi
done

# Loaded by the service before it starts (ExecStartPre) and removed when it stops.
# - The tunnel may not reach local, private or special addresses: the cloud metadata service
#   (169.254.169.254), the cloud's private networks, loopback, multicast and broadcast.
# - Only packets from the PC's addresses are forwarded, only out to the internet, and only
#   answers come back. The server's own programs cannot start connections into the tunnel.
# - The TCP MSS is clamped to the route's MTU in both directions.
umask 077
cat >"${NFT_RULES}.new" <<EOF
# Written by scripts/server-install.sh. Running the script again rewrites it.
table ip linkfuse
delete table ip linkfuse
table ip linkfuse {
    chain forward {
        type filter hook forward priority mangle; policy accept;
        iifname "${TUN_NAME}" ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 } drop
        iifname "${TUN_NAME}" ip saddr != ${CLIENT_NET} drop
        iifname "${TUN_NAME}" oifname != "${WAN}" drop
        oifname "${TUN_NAME}" ct state != { established, related } drop
        iifname "${TUN_NAME}" tcp flags syn / syn,rst tcp option maxseg size set rt mtu
        oifname "${TUN_NAME}" tcp flags syn / syn,rst tcp option maxseg size set rt mtu
    }
    chain input {
        type filter hook input priority filter; policy accept;
        iifname "${TUN_NAME}" ip protocol icmp accept
        iifname "${TUN_NAME}" drop
    }
    chain output {
        type filter hook output priority filter; policy accept;
        oifname "${TUN_NAME}" ct state != { established, related } drop
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        iifname "${TUN_NAME}" oifname "${WAN}" ip saddr ${CLIENT_NET} masquerade
    }
}
EOF
umask 022
"${NFT}" -c -f "${NFT_RULES}.new"
chown root:root -- "${NFT_RULES}.new"
chmod 0600 -- "${NFT_RULES}.new"
mv -f -- "${NFT_RULES}.new" "${NFT_RULES}"

# Oracle's Ubuntu images reject everything but SSH in iptables (INPUT and FORWARD). The service
# runs this when it starts ("add") and stops ("remove"), so only these rules come and go, and
# nothing else in iptables is saved or changed.
umask 077
cat >"${IPT_SCRIPT}.new" <<EOF
#!/bin/sh
# Written by scripts/server-install.sh. Running the script again rewrites it.
# Adds or removes the iptables rules for the LinkFuse tunnel: sh ${IPT_SCRIPT} add|remove
set -eu
action="\${1:-}"
case "\${action}" in
    add | remove) ;;
    *) echo "usage: sh ${IPT_SCRIPT} add|remove" >&2; exit 2 ;;
esac
rule() {
    chain="\$1"
    shift
    if [ "\${action}" = add ]; then
        ${IPTABLES} -w -C "\${chain}" "\$@" 2>/dev/null || ${IPTABLES} -w -I "\${chain}" 1 "\$@"
    else
        while ${IPTABLES} -w -C "\${chain}" "\$@" 2>/dev/null; do
            ${IPTABLES} -w -D "\${chain}" "\$@"
        done
    fi
}
rule INPUT -p udp --dport ${PORT} -j ACCEPT
rule FORWARD -i ${TUN_NAME} -o ${WAN} -s ${CLIENT_NET} -j ACCEPT
rule FORWARD -i ${WAN} -o ${TUN_NAME} -d ${CLIENT_NET} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
EOF
umask 022
sh -n "${IPT_SCRIPT}.new"
chown root:root -- "${IPT_SCRIPT}.new"
chmod 0600 -- "${IPT_SCRIPT}.new"
# The old helper's rules may name another internet interface (the VM's changed), and the new
# helper would not find them. Remove them with the old helper first (only a root-owned file
# written by this script). The service adds the new rules when it restarts below. If this
# script stops in between, the port stays closed (it fails closed) until the script is run
# again: the new helper is then in place, and the restart adds its rules. Moving the removal
# down to the restart would mean keeping the old helper in a second file until then, which an
# interrupted run could leave behind.
if [ -f "${IPT_SCRIPT}" ] && [ ! -L "${IPT_SCRIPT}" ] &&
    [ "$(stat -c '%u' -- "${IPT_SCRIPT}")" = "0" ] &&
    ! cmp -s -- "${IPT_SCRIPT}" "${IPT_SCRIPT}.new"; then
    say "Removing the old iptables rules. If this script stops before it ends, run it again."
    sh "${IPT_SCRIPT}" remove ||
        say "Warning: could not remove the old iptables rules. Check them with: sudo iptables -S"
fi
mv -f -- "${IPT_SCRIPT}.new" "${IPT_SCRIPT}"

# --- Service -----------------------------------------------------------------------------

stage "${SCRIPT_DIR}/linkfuse-server.service" "${UNIT}" 0644
install_staged "${UNIT}"
systemctl daemon-reload
systemctl enable linkfuse-server.service >/dev/null

say ""
"${BIN}" public-key --config "${CONFIG}"
say ""
if [ "${CLIENT_KEY}" = "set" ]; then
    systemctl restart linkfuse-server.service
    say "The server is running. Check it with: systemctl status linkfuse-server"
else
    say "Next: enter this key in LinkFuse on the PC, then copy the PC's key here and run:"
    say "  sudo linkfuse-server set-client <the PC's public key>"
    say "  sudo systemctl restart linkfuse-server"
fi
say ""
say "Reminder: in the Oracle Cloud console, add an ingress rule to the VM's Security List:"
say "  source 0.0.0.0/0, protocol UDP, destination port ${PORT}. See https://github.com/Zettoch/linkfuse/blob/master/docs/server.md"
