"""Drive pymumble against a Mumble server and print what it understood, as JSON.

Usage: peer.py HOST PORT USERNAME PASSWORD chat CHANNEL TEXT PRIVATE_TEXT
       peer.py HOST PORT USERNAME PASSWORD login

`chat` logs in, moves into CHANNEL, sends TEXT to it and PRIVATE_TEXT to itself, and waits for
one answer to each. `login` only logs in, and reports a Reject as pymumble raised it.
Only pymumble's public API is used; nothing here reads the wire itself.
"""
import json
import sys
import threading
import time

host, port, username, password, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]

import pymumble_py3 as pymumble
from pymumble_py3.constants import (
    PYMUMBLE_CLBK_TEXTMESSAGERECEIVED,
    PYMUMBLE_CONN_STATE_CONNECTED,
)

# pymumble raises a Reject in its own thread; record it instead of losing it to stderr.
errors = []
threading.excepthook = lambda args: errors.append(
    {"type": args.exc_type.__name__, "message": str(args.exc_value)}
)

received = []
lock = threading.Condition()


def on_text(message):
    with lock:
        received.append({
            "message": message.message,
            "channel_id": list(message.channel_id),
            "session": list(message.session),
        })
        lock.notify_all()


mumble = pymumble.Mumble(host, username, port=port, password=password, reconnect=False)
mumble.callbacks.set_callback(PYMUMBLE_CLBK_TEXTMESSAGERECEIVED, on_text)
mumble.set_receive_sound(False)
mumble.start()
mumble.is_ready()
deadline = time.time() + 5
while mumble.connected != PYMUMBLE_CONN_STATE_CONNECTED and not errors and time.time() < deadline:
    time.sleep(0.05)
result = {"connected": mumble.connected == PYMUMBLE_CONN_STATE_CONNECTED}
time.sleep(0.2)  # the thread's exception, when it was refused
result["errors"] = errors

if result["connected"]:
    myself = mumble.users.myself
    result["myself"] = {"session": myself["session"], "name": myself["name"]}
    result["channels"] = sorted(channel["name"] for channel in mumble.channels.values())
    result["max_message_length"] = mumble.get_max_message_length()

if result["connected"] and mode == "chat":
    channel_name, text, private_text = sys.argv[6], sys.argv[7], sys.argv[8]
    channel = mumble.channels.find_by_name(channel_name)
    channel.move_in()
    deadline = time.time() + 10
    while mumble.users.myself["channel_id"] != channel["channel_id"] and time.time() < deadline:
        time.sleep(0.05)
    result["moved_to"] = mumble.my_channel()["name"]
    channel.send_text_message(text)
    with lock:
        lock.wait_for(lambda: len(received) >= 1, timeout=60)
    mumble.users.myself.send_text_message(private_text)
    with lock:
        lock.wait_for(lambda: len(received) >= 2, timeout=60)
    result["received"] = received

mumble.stop()
print(json.dumps(result))
