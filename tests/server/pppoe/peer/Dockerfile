# Third-party PPPoE peers for tests/server/pppoe and tests/client/pppoe.
#
# pppd 2.5 (the Linux kernel's PPPoE driver through pppd's pppoe.so plugin), and rp-pppoe 4
# (its user-space `pppoe` client and its `pppoe-server` access concentrator). None of them is
# NetGet's code. `relay.py` is the only thing here that is: it copies whole Ethernet frames
# between a veth interface and one UDP socket, unmodified, so the peer and NetGet's
# `transport: "udp"` share one Ethernet segment. See tests/server/pppoe/AGENTS.md.
#
# Built by tests/server/pppoe/peer/install.sh as netget-pppoe-peer:1.
FROM alpine:3.20
RUN apk add --no-cache ppp ppp-pppoe rp-pppoe python3 iproute2
COPY relay.py run-host.sh run-ac.sh /peer/
RUN chmod +x /peer/run-host.sh /peer/run-ac.sh
