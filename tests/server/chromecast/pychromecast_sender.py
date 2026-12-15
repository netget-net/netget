"""A pychromecast sender session against the receiver at argv[1]:argv[2].

Connects (TLS, CONNECT, GET_STATUS, heartbeat), sets the volume, plays a URL through the
Default Media Receiver (LAUNCH, then CONNECT to the app's transportId and LOAD on the media
namespace), pauses it, quits the app (STOP), and prints one JSON line of what pychromecast
saw. Every step waits for the receiver's answer and fails on a timeout.
"""
import json
import sys
import time
import uuid

import pychromecast
from pychromecast.models import CastInfo, HostServiceInfo


def until(check, what, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.05)
    raise SystemExit(f"timed out waiting for {what}")


host, port = sys.argv[1], int(sys.argv[2])
info = CastInfo(
    {HostServiceInfo(host, port)},
    uuid.UUID(int=1),
    "Chromecast",
    "NetGet TV",
    host,
    port,
    "cast",
    "Google Inc.",
)
cast = pychromecast.get_chromecast_from_cast_info(info, None, tries=1, timeout=10)
cast.wait(timeout=20)
out = {"volume_before": cast.status.volume_level, "app_before": cast.app_id}
cast.set_volume(0.3)
until(lambda: abs(cast.status.volume_level - 0.3) < 1e-6, "the new volume")
out["volume_after"] = cast.status.volume_level
mc = cast.media_controller
mc.play_media("http://127.0.0.1:9/song.mp3", "audio/mpeg", title="NetGet Song")
mc.block_until_active(timeout=20)
until(lambda: mc.status.player_state == "PLAYING", "PLAYING")
out["app_playing"] = cast.app_id
out["title"] = mc.status.title
out["content_id"] = mc.status.content_id
out["state_playing"] = mc.status.player_state
mc.pause()
until(lambda: mc.status.player_state == "PAUSED", "PAUSED")
out["state_paused"] = mc.status.player_state
cast.quit_app()
until(lambda: cast.app_id is None, "the app to stop")
out["app_after"] = cast.app_id
cast.disconnect(timeout=10)
print(json.dumps(out), flush=True)
