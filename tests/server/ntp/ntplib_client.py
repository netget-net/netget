# ntplib, the pure-Python SNTP client, querying NetGet's NTP server.
#
# ntplib packs its own request and unpacks the reply with Python's struct module; it shares
# nothing with rsntp (the suite's other client) or with the server's hand-written packet
# builder. The checks are the ones a client computes its clock from: the origin timestamp must
# be the request's own transmit time (so the reply belongs to this query), the reply must be a
# server-mode packet in the version asked for, and the clock offset computed from T1..T4 must be
# near zero, because the server answers from this machine's own clock.
#
# Usage: python3 ntplib_client.py <port> <version> [<version> ...]. Prints "ok <step>" or
# "FAIL <step>" for every check, then "ALL OK", or exits non-zero naming the failed checks.
import sys

import ntplib

port = int(sys.argv[1])
versions = [int(v) for v in sys.argv[2:]]


failures = []


def check(step, cond, detail):
    if not cond:
        print(f"FAIL {step}: {detail}", flush=True)
        failures.append(step)
        return
    print(f"ok {step}", flush=True)


client = ntplib.NTPClient()
for version in versions:
    stats = client.request("127.0.0.1", version=version, port=port, timeout=60)
    tag = f"v{version}"
    print(
        f"{tag}: leap={stats.leap} version={stats.version} mode={stats.mode} "
        f"stratum={stats.stratum} ref_id={stats.ref_id:#010x} orig={stats.orig_timestamp:.6f} "
        f"recv={stats.recv_timestamp:.6f} tx={stats.tx_timestamp:.6f} "
        f"dest={stats.dest_timestamp:.6f} offset={stats.offset:.6f} delay={stats.delay:.6f}",
        flush=True,
    )
    check(f"{tag} mode", stats.mode == 4, f"mode {stats.mode}, not 4 (server)")
    check(f"{tag} version", stats.version == version,
          f"answered in version {stats.version} to a version {version} request")
    check(f"{tag} stratum", 1 <= stats.stratum <= 15,
          f"stratum {stats.stratum} is not a time source (0 is a Kiss-o'-Death)")
    check(f"{tag} leap", stats.leap != 3, "leap indicator 3: the server says it is unsynchronised")
    # The origin timestamp is the request's transmit time, copied back. A zero or fabricated one
    # would not fall inside the round trip.
    round_trip = stats.dest_timestamp - stats.orig_timestamp
    check(f"{tag} origin echo", 0 <= round_trip < 60,
          f"origin {stats.orig_timestamp} is not this request's transmit time "
          f"(destination {stats.dest_timestamp})")
    check(f"{tag} receive before transmit", stats.recv_timestamp <= stats.tx_timestamp,
          f"receive {stats.recv_timestamp} is after transmit {stats.tx_timestamp}")
    # Same machine, same clock: the offset a client would step its clock by must be ~0. A
    # receive timestamp read after the model answered, rather than when the request arrived,
    # puts half the model's latency here.
    check(f"{tag} offset", abs(stats.offset) < 0.5,
          f"offset {stats.offset:.3f}s against this machine's own clock")
    # Sub-second timestamps: a server that zeroes the fraction has one-second resolution.
    check(f"{tag} fraction", (stats.tx_timestamp % 1) != 0 or (stats.recv_timestamp % 1) != 0,
          "receive and transmit carry no fraction of a second")

if failures:
    sys.exit(f"{len(failures)} check(s) failed: {', '.join(failures)}")
print("ALL OK", flush=True)
