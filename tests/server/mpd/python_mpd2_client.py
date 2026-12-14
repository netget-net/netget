"""python-mpd2 against NetGet's MPD server: password, add, play, status, currentsong, a
command list, an error, album art (binary chunks), and idle answered by a change NetGet
pushes from outside. Prints IDLING when it waits, then one JSON line with what it read.

Usage: python python_mpd2_client.py <port>
"""
import json
import sys

import mpd

client = mpd.MPDClient()
client.timeout = 20
client.connect("127.0.0.1", int(sys.argv[1]))
out = {"version": client.mpd_version}
try:
    client.password("wrong")
except mpd.CommandError as e:
    out["wrong_password"] = str(e)
client.password("s3cret")
client.clear()
client.add("jazz/blue_in_green.flac")
out["addid"] = client.addid("jazz/so_what.flac")
client.play()
out["status"] = client.status()
out["current"] = client.currentsong()
out["queue"] = client.playlistinfo()
client.command_list_ok_begin()
client.setvol(30)
client.random(1)
client.status()
out["list"] = client.command_list_end()
try:
    client.add("jazz/missing.flac")
except mpd.CommandError as e:
    out["missing"] = str(e)
art = client.albumart("jazz/so_what.flac")
out["albumart"] = {"binary": art["binary"].hex()}
# NetGet pushes the change once the server sees idle; see real_client_test.rs.
print("IDLING", flush=True)
out["idle"] = client.idle("mixer")
client.disconnect()
print(json.dumps(out), flush=True)
