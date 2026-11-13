#!/usr/bin/env bash
# Installs or updates the LinkFuse tunnel server on Linux (Ubuntu, Oracle Cloud A1 tested in
# design). Run it from a copy of the LinkFuse source:
#
#   sudo bash scripts/server-install.sh
#
# What it does:
# - installs the packages it needs (compiler, nftables) when they are missing;
# - installs Rust with the official rustup installer when it is missing (the only download
#   that is piped to a shell), then builds linkfuse-server from this source;
# - creates the system user "linkfuse" and /etc/linkfuse;
# - makes the server's key and config on the first run (never replaces them later);
# - turns on IPv4 forwarding, writes the NAT and MSS clamp rules, and opens UDP port 443 in
#   iptables (Oracle's Ubuntu images block everything but SSH);
# - installs and enables the systemd service, and starts it once the PC's key is set.
#
# Running it again updates the server in place: it rebuilds, reinstalls and restarts.
# See docs/server.md.

set -euo pipefail

readonly PORT=443
readonly TUN_NAME="lf0"
readonly CLIENT_NET="198.18.0.0/30"
readonly SERVICE_USER="linkfuse"
readonly BIN="/usr/local/bin/linkfuse-server"
readonly ETC_DIR="/etc/linkfuse"
readonly CONFIG="${ETC_DIR}/server.toml"
readonly KEY="${ETC_DIR}/server.key"
readonly NFT_RULES="${ETC_DIR}/nftables.conf"
readonly UNIT="/etc/systemd/system/linkfuse-server.service"
readonly SYSCTL_FILE="/etc/sysctl.d/90-linkfuse.conf"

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

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
if [ ! -f "${REPO_DIR}/crates/linkfuse-server/Cargo.toml" ]; then
    fail "run this script from the LinkFuse source folder (sudo bash scripts/server-install.sh)."
fi

# --- Packages ------------------------------------------------------------------------------

missing=()
command -v cc >/dev/null 2>&1 || missing+=("build-essential")
command -v curl >/dev/null 2>&1 || missing+=("curl" "ca-certificates")
[ -x /usr/sbin/nft ] || missing+=("nftables")
[ -x /usr/sbin/ip ] || missing+=("iproute2")
command -v iptables >/dev/null 2>&1 || missing+=("iptables")
if [ "${#missing[@]}" -gt 0 ]; then
    say "Installing packages: ${missing[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get update -q
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "${missing[@]}"
fi

# --- Build ---------------------------------------------------------------------------------

# Build as the owner of the source folder, never as root unless root owns it.
BUILD_USER="$(stat -c '%U' -- "${REPO_DIR}")"
BUILD_HOME="$(getent passwd "${BUILD_USER}" | cut -d: -f6 || true)"
if [ -z "${BUILD_HOME}" ] || [ ! -d "${BUILD_HOME}" ]; then
    fail "the owner of ${REPO_DIR} (${BUILD_USER}) has no home folder."
fi
CARGO_BIN="${BUILD_HOME}/.cargo/bin"

as_builder() {
    runuser -u "${BUILD_USER}" -- env -i \
        HOME="${BUILD_HOME}" \
        PATH="${CARGO_BIN}:/usr/local/bin:/usr/bin:/bin" \
        "$@"
}

if [ ! -x "${CARGO_BIN}/cargo" ]; then
    say "Installing Rust for ${BUILD_USER} with the official installer (rustup.rs)..."
    # The official rustup installer, over HTTPS only. This is the one curl | sh in this script.
    as_builder sh -c \
        "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal"
else
    say "Updating Rust..."
    as_builder "${CARGO_BIN}/rustup" update stable --no-self-update
fi

say "Building linkfuse-server (this takes a few minutes the first time)..."
as_builder bash -c 'cd -- "$1" && cargo build --release --locked -p linkfuse-server' \
    _ "${REPO_DIR}"
install -o root -g root -m 0755 -- "${REPO_DIR}/target/release/linkfuse-server" "${BIN}"

# --- User, folder, key and config --------------------------------------------------------

if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /nonexistent \
        --shell /usr/sbin/nologin "${SERVICE_USER}"
fi
install -d -o root -g "${SERVICE_USER}" -m 0750 -- "${ETC_DIR}"

if [ ! -e "${KEY}" ]; then
    # Makes the key (mode 0600) and, when missing, the config file.
    "${BIN}" init --config "${CONFIG}"
elif [ ! -e "${CONFIG}" ]; then
    fail "${KEY} exists but ${CONFIG} is missing. Restore the config, or move the key away to make a new one (the PC must then be paired again)."
fi
# The service reads both. Nobody else may read the key.
chown root:"${SERVICE_USER}" -- "${CONFIG}"
chmod 0640 -- "${CONFIG}"
chown "${SERVICE_USER}:${SERVICE_USER}" -- "${KEY}"
chmod 0600 -- "${KEY}"

# --- Forwarding, NAT and firewall --------------------------------------------------------

WAN="$(ip -4 route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }}')"
if ! [[ "${WAN}" =~ ^[A-Za-z0-9_.-]{1,15}$ ]]; then
    fail "could not find the network interface of the default route."
fi
say "Internet interface: ${WAN}"

printf 'net.ipv4.ip_forward = 1\n' >"${SYSCTL_FILE}"
chmod 0644 -- "${SYSCTL_FILE}"
sysctl -q -p "${SYSCTL_FILE}"

# Loaded by the service before it starts (ExecStartPre) and removed when it stops.
# Only packets from the tunnel are forwarded, only out to the internet, and only answers come
# back in. The TCP MSS is clamped to the route's MTU in both directions.
umask 077
cat >"${NFT_RULES}.new" <<EOF
# Written by scripts/server-install.sh. Running the script again rewrites it.
table ip linkfuse
delete table ip linkfuse
table ip linkfuse {
    chain forward {
        type filter hook forward priority mangle; policy accept;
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
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        iifname "${TUN_NAME}" oifname "${WAN}" ip saddr ${CLIENT_NET} masquerade
    }
}
EOF
umask 022
/usr/sbin/nft -c -f "${NFT_RULES}.new"
chown root:root -- "${NFT_RULES}.new"
chmod 0600 -- "${NFT_RULES}.new"
mv -f -- "${NFT_RULES}.new" "${NFT_RULES}"

# Oracle's Ubuntu images reject everything but SSH in iptables (INPUT and FORWARD). Open UDP
# port ${PORT} and let tunnel traffic through. Each rule is added once.
add_rule() {
    local chain="$1"
    shift
    if ! iptables -C "${chain}" "$@" 2>/dev/null; then
        iptables -I "${chain}" 1 "$@"
    fi
}
add_rule INPUT -p udp --dport "${PORT}" -j ACCEPT
add_rule FORWARD -i "${TUN_NAME}" -o "${WAN}" -s "${CLIENT_NET}" -j ACCEPT
add_rule FORWARD -i "${WAN}" -o "${TUN_NAME}" -d "${CLIENT_NET}" \
    -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
if command -v netfilter-persistent >/dev/null 2>&1; then
    netfilter-persistent save
else
    say "Warning: netfilter-persistent is not installed, so the iptables rules above are lost"
    say "at the next reboot. Run this script again after a reboot, or install iptables-persistent."
fi

# --- Service -----------------------------------------------------------------------------

install -o root -g root -m 0644 -- "${SCRIPT_DIR}/linkfuse-server.service" "${UNIT}"
systemctl daemon-reload
systemctl enable linkfuse-server.service >/dev/null

say ""
"${BIN}" public-key --config "${CONFIG}"
say ""
if grep -Eq '^[[:space:]]*client_key[[:space:]]*=' -- "${CONFIG}"; then
    systemctl restart linkfuse-server.service
    say "The server is running. Check it with: systemctl status linkfuse-server"
else
    say "Next: enter this key in LinkFuse on the PC, then copy the PC's key here and run:"
    say "  sudo linkfuse-server set-client <the PC's public key>"
    say "  sudo systemctl restart linkfuse-server"
fi
say ""
say "Reminder: in the Oracle Cloud console, add an ingress rule to the VM's Security List:"
say "  source 0.0.0.0/0, protocol UDP, destination port ${PORT}. See docs/server.md."
