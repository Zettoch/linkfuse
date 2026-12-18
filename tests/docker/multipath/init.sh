#!/bin/sh
# Setup inside the containers of the multipath simulation. See README.md in this folder.
# run.sh mounts it at /init.sh and runs it as root in the containers:
#
#   sh /init.sh server <wan address> <PC public key>   the server's user, config, key, TUN, NAT
#   sh /init.sh start-server                           the server, without any capability
#   sh /init.sh stop-server
#   sh /init.sh client <target address>                the client's TUN device and route
#   sh /init.sh target                                 iperf3 and the UDP echo
#   sh /init.sh shape <address> <rate> <delay> <loss> <limit>
#                                                      shape the line of this address (egress)
#   sh /init.sh unshape <address>
#
# The binaries come from the build volume, mounted at /target.
set -eu

readonly SERVER_BIN=/target/release/linkfuse-server
readonly SIM=/target/release/examples/sim_client
readonly CONFIG=/etc/linkfuse/server.toml
readonly KEY=/etc/linkfuse/server.key

fail() {
    echo "init.sh: $*" >&2
    exit 1
}

# The network device that holds <address>.
device_of() {
    dev="$(ip -o -4 addr show | awk -v a="$1" '{ split($4, p, "/"); if (p[1] == a) print $2 }')"
    [ -n "${dev}" ] || fail "no device has the address $1"
    printf '%s\n' "${dev}"
}

case "${1:-}" in
    server)
        wan="$(device_of "${2:?wan address}")"
        pc_key="${3:?PC public key}"
        # As the install script does (scripts/server-install.sh): a system user, the config
        # and key owned as the service expects, and the TUN device made by root for it.
        id linkfuse >/dev/null 2>&1 ||
            useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin linkfuse
        mkdir -p /etc/linkfuse
        chown root:linkfuse /etc/linkfuse
        chmod 0750 /etc/linkfuse
        "${SERVER_BIN}" init --config "${CONFIG}" >/dev/null
        chown linkfuse:linkfuse "${KEY}"
        chown root:linkfuse "${CONFIG}"
        "${SERVER_BIN}" set-client "${pc_key}" --config "${CONFIG}" >/dev/null
        ip tuntap add dev lf0 mode tun user linkfuse group linkfuse
        ip address add 10.66.0.1/30 dev lf0
        ip link set dev lf0 mtu 1420 up
        ip link set dev lf0 gso_max_segs 256 || true
        ip -4 route replace 198.18.0.0/30 dev lf0
        # NAT and the MSS clamp, as the install script's nftables rules.
        nft -f - <<EOF
table ip linkfuse {
    chain forward {
        type filter hook forward priority mangle; policy accept;
        iifname "lf0" tcp flags syn / syn,rst tcp option maxseg size set rt mtu
        oifname "lf0" tcp flags syn / syn,rst tcp option maxseg size set rt mtu
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        iifname "lf0" oifname "${wan}" ip saddr 198.18.0.0/30 masquerade
    }
}
EOF
        "${SERVER_BIN}" public-key --config "${CONFIG}" | tail -n 1
        ;;
    start-server)
        # As user linkfuse, with no capabilities at all (the service keeps only
        # CAP_NET_BIND_SERVICE; here unprivileged ports start at 0, see run.sh).
        exec setpriv --reuid=linkfuse --regid=linkfuse --clear-groups --inh-caps=-all \
            --bounding-set=-all --no-new-privs \
            "${SERVER_BIN}" run --config "${CONFIG}" >>/tmp/server.log 2>&1
        ;;
    stop-server)
        pkill -x linkfuse-server || true
        for _ in $(seq 1 50); do
            pgrep -x linkfuse-server >/dev/null || exit 0
            sleep 0.1
        done
        fail "the server did not stop"
        ;;
    client)
        target="${2:?target address}"
        ip tuntap add dev lfsim mode tun
        ip address add 198.18.0.1/32 dev lfsim
        ip link set dev lfsim mtu 1420 up
        ip -4 route replace "${target}/32" dev lfsim src 198.18.0.1
        ;;
    target)
        iperf3 --server --daemon --logfile /tmp/iperf3.log
        "${SIM}" echo-server --port 7 >/tmp/echo.log 2>&1 &
        ;;
    shape)
        dev="$(device_of "${2:?address}")"
        rate="${3:?rate}"
        delay="${4:?delay}"
        loss="${5:?loss}"
        limit="${6:?limit}"
        # tbf at the root sets the rate. Its bucket holds one packet, so it splits the
        # server's UDP segmentation offload (GSO) runs into single datagrams before they
        # reach netem: netem then delays, drops and counts each datagram, as a real line.
        tc qdisc del dev "${dev}" root 2>/dev/null || true
        tc qdisc add dev "${dev}" root handle 1: tbf rate "${rate}" burst 1600 limit 100000
        tc qdisc add dev "${dev}" parent 1:1 handle 10: netem delay "${delay}" loss "${loss}" \
            limit "${limit}"
        ;;
    unshape)
        dev="$(device_of "${2:?address}")"
        tc qdisc del dev "${dev}" root 2>/dev/null || true
        ;;
    *)
        fail "unknown command ${1:-none}"
        ;;
esac
