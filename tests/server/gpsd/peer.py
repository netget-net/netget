"""Drive one real gpsd client library against a server and print what it understood, as JSON.

Usage: peer.py gpsd-py3 HOST PORT
       peer.py gpsdclient HOST PORT TPV_COUNT

Only each library's public API is used; nothing here parses the wire itself.
"""
import json
import sys

library, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])

if library == "gpsd-py3":
    import gpsd

    # connect() reads the VERSION banner, sends ?WATCH={"enable":true} and reads exactly two
    # objects back (DEVICES and WATCH), raising on anything else.
    gpsd.connect(host=host, port=port)
    device = gpsd.device()
    polls = []
    for _ in range(2):
        # get_current() sends ?POLL; and requires a POLL object with an active device and at
        # least one TPV and one SKY.
        fix = gpsd.get_current()
        polls.append({
            "mode": fix.mode,
            "lat": fix.lat,
            "lon": fix.lon,
            "alt": fix.alt if fix.mode >= 3 else None,
            "position": list(fix.position()) if fix.mode >= 2 else None,
            "time": fix.get_time().isoformat() if fix.mode >= 2 else None,
            "hspeed": fix.hspeed,
            "track": fix.track,
            "sats": fix.sats,
            "sats_valid": fix.sats_valid,
        })
    print(json.dumps({"device": device, "polls": polls}))
elif library == "gpsdclient":
    from gpsdclient import GPSDClient

    want = int(sys.argv[4])
    tpvs, skies = [], []
    with GPSDClient(host=host, port=port, timeout=30) as client:
        # dict_stream() sends ?WATCH={"enable":true,"json":true}, insists the first line is the
        # VERSION banner, and yields every report after it.
        for report in client.dict_stream(convert_datetime=True, filter=["TPV", "SKY"]):
            if report["class"] == "TPV":
                time = report.get("time")
                report["time"] = time.isoformat() if hasattr(time, "isoformat") else time
                tpvs.append(report)
            else:
                skies.append(report)
            if len(tpvs) >= want and skies:
                break
    print(json.dumps({"tpv": tpvs, "sky": skies}))
else:
    sys.exit("unknown library " + library)
