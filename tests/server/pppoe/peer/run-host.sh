#!/bin/sh
# A third-party PPPoE host dialling NetGet's access concentrator.
#
#   run-host.sh MODE HOST PORT USER PASSWORD [SERVICE]
#
# MODE kernel: pppd 2.5 with its pppoe.so plugin, so discovery is pppd's and the session is
#              the Linux kernel's PPPoE driver (AF_PPPOX).
# MODE rp:     pppd over a pty to rp-pppoe's user-space `pppoe`, which does discovery and the
#              session framing itself.
#
# HOST:PORT is NetGet's `transport: "udp"` socket as the container sees it. pppd runs in the
# foreground and logs every packet (`debug`) to stdout; it exits when the session ends.
set -eu
mode=$1 host=$2 port=$3 user=$4 pass=$5 service=${6:-}

ip link add pe0 type veth peer name pe1
ip link set pe0 up
ip link set pe1 up
ip link set pe1 promisc on
python3 -u /peer/relay.py pe1 connect "$host" "$port" &
relay=$!
trap 'kill $relay 2>/dev/null || true' EXIT

set -- nodetach debug logfd 1 noauth noipdefault usepeerdns nodefaultroute maxfail 1 \
    lcp-echo-interval 0 noaccomp nodeflate nobsdcomp novj nopcomp mru 1492 mtu 1492 \
    lcp-restart 1 user "$user" password "$pass"

case "$mode" in
kernel)
    if [ -n "$service" ]; then set -- "$@" pppoe-service "$service"; fi
    echo "run-host: pppd $(pppd --version 2>&1) with pppoe.so (kernel PPPoE) on pe0"
    pppd plugin pppoe.so nic-pe0 "$@"
    ;;
rp)
    svc=""
    if [ -n "$service" ]; then svc="-S $service"; fi
    echo "run-host: pppd $(pppd --version 2>&1) over a pty to rp-pppoe $(pppoe -V 2>&1 | head -1)"
    pppd pty "pppoe -I pe0 -U $svc" default-asyncmap "$@"
    ;;
*)
    echo "MODE must be kernel or rp" >&2
    exit 2
    ;;
esac
