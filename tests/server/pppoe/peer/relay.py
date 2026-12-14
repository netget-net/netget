"""Copy PPPoE Ethernet frames between a Linux interface and one UDP socket, unmodified.

    relay.py IFACE connect HOST PORT   # send to HOST:PORT; accept datagrams only from it
    relay.py IFACE listen PORT         # bind PORT; answer whoever sent the last datagram

This is the wire between a third-party PPPoE peer (on the other end of IFACE's veth pair) and
NetGet's `transport: "udp"`, which carries one complete Ethernet frame per datagram. It does
not parse, build or alter a frame: what pppd or rp-pppoe put on the veth is what NetGet
receives, and the reverse. Only EtherTypes 0x8863/0x8864 (optionally behind one 802.1Q tag)
are copied, so the veth's own IPv6 chatter stays off the link.
"""

import os
import select
import socket
import sys

ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4
PPPOE_TYPES = (0x8863, 0x8864)


def is_pppoe(frame):
    if len(frame) < 14:
        return False
    ethertype = int.from_bytes(frame[12:14], "big")
    if ethertype == 0x8100 and len(frame) >= 18:
        ethertype = int.from_bytes(frame[16:18], "big")
    return ethertype in PPPOE_TYPES


def main():
    iface, mode = sys.argv[1], sys.argv[2]
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    raw.bind((iface, 0))
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if mode == "connect":
        host, port = sys.argv[3], int(sys.argv[4])
        peer = (socket.gethostbyname(host), port)
        fixed = True
    elif mode == "listen":
        udp.bind(("0.0.0.0", int(sys.argv[3])))
        peer = None
        fixed = False
    else:
        raise SystemExit("mode must be connect or listen")
    print(f"relay: {iface} <-> udp {mode} {peer or sys.argv[3]}", flush=True)
    to_udp = to_eth = 0
    while True:
        ready, _, _ = select.select([raw, udp], [], [])
        if raw in ready:
            frame, address = raw.recvfrom(65535)
            if address[2] != PACKET_OUTGOING and is_pppoe(frame) and peer is not None:
                udp.sendto(frame, peer)
                to_udp += 1
        if udp in ready:
            datagram, sender = udp.recvfrom(65535)
            if fixed and sender != peer:
                continue
            if not fixed:
                peer = sender
            if is_pppoe(datagram):
                raw.send(datagram)
                to_eth += 1
        if os.environ.get("RELAY_VERBOSE") and (to_udp + to_eth) % 50 == 1:
            print(f"relay: {to_udp} frames to udp, {to_eth} to {iface}", flush=True)


if __name__ == "__main__":
    main()
