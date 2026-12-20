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
#   sh /init.sh vary <address> <delay ms> <limit>      give that line a mobile line's delay,
#                                                      which changes all the time, until:
#   sh /init.sh steady
#
# The binaries come from the build volume, mounted at /target.
set -eu

readonly SERVER_BIN=/target/release/linkfuse-server
readonly SIM=/target/release/examples/sim_client
readonly CONFIG=/etc/linkfuse/server.toml
readonly KEY=/etc/linkfuse/server.key
# While this file is there, `vary` runs.
readonly VARY=/tmp/vary
# What a phone on mobile data added to the lowest delay of each 100 ms, in microseconds: 120
# values in a row, measured on a real phone (`PHONE_RISES` in
# crates/linkfuse-wire/src/multipath/model_tests.rs), at most 15 ms.
readonly RISES="15000 15000 1966 6289 0 15000 4404 489 13043 11185 10594 13053 15000 15000 6900
    14663 14587 4768 2553 4542 15000 5141 9370 15000 1124 399 3499 4678 6099 5389 715 2378 3002
    6793 1027 2782 9392 8207 2372 5167 10088 6634 3616 6331 866 2063 2081 538 5038 813 13727 5830
    4964 0 10731 4119 3675 1737 11478 2598 11694 2887 2252 349 2345 1296 896 1064 916 1070 1528
    1103 1171 1005 1330 1144 1103 4161 10952 9392 1096 1685 1068 8488 1214 10035 1733 1334 4852
    1952 4455 958 8335 1069 9152 1068 1729 15000 4937 1422 170 517 11708 2814 1739 10536 9706
    1704 5834 11140 606 2313 9859 985 601 5089 210 8190 898 1437"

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
    vary)
        dev="$(device_of "${2:?address}")"
        delay="${3:?delay in ms}"
        limit="${4:?limit}"
        # A new netem delay every 100 ms. netem's own jitter is random for each packet, so the
        # lowest delay of 100 ms would hardly change. With a rate, netem sends no packet before
        # the one that came first: the delay falls, but no packet passes another. 1 Gbit/s is
        # far above the line's rate, which tbf sets.
        : >"${VARY}"
        while [ -e "${VARY}" ]; do
            for rise in ${RISES}; do
                [ -e "${VARY}" ] || break
                echo "qdisc change dev ${dev} parent 1:1 handle 10: netem" \
                    "delay $((delay * 1000 + rise))us limit ${limit} rate 1gbit"
                sleep 0.1
            done
        done | tc -batch - >/tmp/vary.log 2>&1
        ;;
    steady)
        # Without this, a `vary` that never ran, or ended early, would look like a good one.
        [ -e "${VARY}" ] || fail "vary did not run"
        pgrep -f "init.sh vary" >/dev/null || fail "vary ended early: $(head -n 3 /tmp/vary.log)"
        rm -f "${VARY}"
        for _ in $(seq 1 50); do
            pgrep -f "init.sh vary" >/dev/null || exit 0
            sleep 0.1
        done
        fail "the line's delay still changes"
        ;;
    *)
        fail "unknown command ${1:-none}"
        ;;
esac
