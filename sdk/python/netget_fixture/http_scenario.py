"""Record and verify a finite sequence of localhost HTTP exchanges."""

import argparse
import http.client
import json
from pathlib import Path
import re
import tempfile
import time
from urllib.parse import urlsplit

from . import NetGet, NetGetError

TIMEOUT = 10
MAX_STEPS = 64
MAX_BODY = 256 * 1024
MAX_FILE = 32 * 1024 * 1024
EVENT = "http_request"
RESPONSE = "send_http_response"
TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")


def read_json(path):
    with path.open("rb") as file:
        data = file.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ValueError(f"{path} exceeds the {MAX_FILE} byte limit")
    return json.loads(data)


def request_label(index, request):
    return f"step {index} {request.get('method', 'GET')} {request['path']}"


def validate_requests(requests):
    if not isinstance(requests, list) or not 1 <= len(requests) <= MAX_STEPS:
        raise ValueError(f"Supply an array of 1–{MAX_STEPS} requests")
    for index, request in enumerate(requests, 1):
        if not isinstance(request, dict) or request.keys() - {
            "method",
            "path",
            "headers",
            "body",
            "response_headers",
        }:
            raise ValueError(f"Invalid request at step {index}")
        path = request.get("path")
        if (
            not isinstance(path, str)
            or not path.startswith("/")
            or path.startswith("//")
            or "#" in path
            or any(not 33 <= ord(c) <= 126 for c in path)
        ):
            raise ValueError(f"Step {index} requires an origin-form HTTP path")
        method = request.get("method", "GET")
        if method not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
            raise ValueError(f"Unsupported HTTP method in step {index}")
        body = request.get("body", "")
        if not isinstance(body, str) or len(body.encode("utf-8")) > MAX_BODY:
            raise ValueError(
                f"Step {index} requires a UTF-8 body of at most {MAX_BODY} bytes"
            )
        headers = request.get("headers", {})
        if not isinstance(headers, dict) or any(
            not TOKEN.fullmatch(key)
            or key.lower()
            in {"content-length", "transfer-encoding", "connection", "upgrade"}
            or not isinstance(value, str)
            or "\r" in value
            or "\n" in value
            for key, value in headers.items()
        ):
            raise ValueError(f"Invalid HTTP request headers at step {index}")
        headers = request.get("response_headers", ["content-type", "location"])
        if not isinstance(headers, list) or any(
            not isinstance(key, str) or not TOKEN.fullmatch(key) for key in headers
        ):
            raise ValueError(f"Invalid response header selection at step {index}")


def read_event(log, label):
    deadline = time.monotonic() + TIMEOUT
    offset = log.tell()
    while True:
        line = log.readline(MAX_FILE + 1)
        if line.endswith(b"\n") and len(line) <= MAX_FILE:
            return json.loads(line)
        if len(line) > MAX_FILE:
            raise ValueError(f"{label}: access-log entry exceeds the size limit")
        if time.monotonic() >= deadline:
            raise ValueError(f"{label}: no complete {EVENT} access-log entry")
        log.seek(offset)
        time.sleep(0.02)


def exchange(address, request):
    connection = http.client.HTTPConnection(*address, timeout=TIMEOUT)
    try:
        body = request["body"].encode("utf-8") if "body" in request else None
        connection.request(
            request.get("method", "GET"),
            request["path"],
            body=body,
            headers={"Connection": "close", **request.get("headers", {})},
        )
        reply = connection.getresponse()
        data = reply.read(MAX_BODY + 1)
        if len(data) > MAX_BODY:
            raise ValueError(f"HTTP response body exceeds {MAX_BODY} bytes")
        selected = request.get("response_headers", ["content-type", "location"])
        headers = {key.lower(): reply.headers.get_all(key, []) for key in selected}
        return {
            "status": reply.status,
            "headers": headers,
            "body": data.decode("utf-8"),
        }
    finally:
        connection.close()


def require_equal(label, expected, actual):
    if json.dumps(expected, sort_keys=True) != json.dumps(actual, sort_keys=True):
        raise ValueError(f"{label}: expected {expected!r}, got {actual!r}")


def run_scenario(netget, requests, source, expected=None):
    address = netget.address("http")
    if address[0] != "127.0.0.1":
        raise ValueError(
            f"HTTP scenario requires a localhost listener, got {address[0]}"
        )
    steps = []
    with Path(netget.report["access_log_file"]).open("rb") as log:
        for index, request in enumerate(requests, 1):
            label = f"{request_label(index, request)} ({EVENT})"
            try:
                reply = exchange(address, request)
            except (OSError, ValueError, http.client.HTTPException) as error:
                raise ValueError(f"{label}: HTTP exchange failed: {error}") from error
            entry = read_event(log, label)
            require_equal(f"{label} event", EVENT, entry.get("event_type"))
            require_equal(f"{label} answer source", source, entry.get("answered_by"))
            path, separator, query = request["path"].partition("?")
            for key, value in (
                ("method", request.get("method", "GET")),
                ("path", path),
                ("query_string", query if separator else None),
                ("body", request.get("body", "")),
            ):
                require_equal(f"{label} event {key}", value, entry["request"].get(key))
            actions = entry["response"]
            if expected is not None:
                want = expected[index - 1]
                for action, (want_action, got_action) in enumerate(
                    zip(want["actions"], actions), 1
                ):
                    require_equal(f"{label} action {action}", want_action, got_action)
                require_equal(
                    f"{label} action count", len(want["actions"]), len(actions)
                )
                for key in ("status", "headers", "body"):
                    require_equal(
                        f"{label} reply {key}", want["reply"][key], reply[key]
                    )
            if (
                len(actions) != 1
                or actions[0].get("type") != RESPONSE
                or "<redacted>" in json.dumps(actions)
            ):
                raise ValueError(f"{label}: expected one recorded {RESPONSE} action")
            steps.append({"request": request, "actions": actions, "reply": reply})
    return {"scenario_version": 1, "steps": steps}


def launch(directory, requests, binary, *, actions, extra=()):
    return NetGet(
        actions=actions,
        binary=binary,
        max_lifetime=len(requests) * TIMEOUT + 30,
        args=[
            "--no-model",
            "--log-level",
            "error",
            "--exit-after-events",
            str(len(requests)),
            "--access-log-file",
            str(directory / "access.jsonl"),
            "--access-log-max-bytes",
            str(MAX_FILE),
            *extra,
        ],
    )


def publish_recording(destination, config, scenario):
    with tempfile.TemporaryDirectory(
        prefix=".netget-http-scenario-", dir=destination.parent
    ) as directory:
        staging = Path(directory)
        for name, document in (("rules.netget", config), ("scenario.json", scenario)):
            path = staging / name
            with path.open("w", encoding="utf-8") as file:
                json.dump(document, file, indent=2, ensure_ascii=False)
                file.write("\n")
            if path.stat().st_size > MAX_FILE:
                raise ValueError(f"{name} exceeds the {MAX_FILE} byte limit")
        if destination.exists():
            raise ValueError(f"Output directory already exists: {destination}")
        staging.rename(destination)


def record(binary, upstream, requests_file, destination):
    upstream = urlsplit(upstream)
    if (
        upstream.scheme != "http"
        or upstream.hostname != "127.0.0.1"
        or not upstream.port
        or upstream.path not in ("", "/")
        or upstream.username is not None
        or upstream.query
        or upstream.fragment
    ):
        raise ValueError("The recording upstream must be http://127.0.0.1:PORT")
    requests = read_json(requests_file)
    validate_requests(requests)
    if destination.exists():
        raise ValueError(f"Output directory already exists: {destination}")
    action = {
        "type": "open_server",
        "protocol": "HTTP",
        "host": "127.0.0.1",
        "port": 0,
        "instruction": "",
        "event_handlers": [
            {
                "event_pattern": EVENT,
                "handler": {
                    "type": "upstream",
                    "address": f"127.0.0.1:{upstream.port}",
                },
            }
        ],
    }
    with tempfile.TemporaryDirectory() as directory:
        directory = Path(directory)
        export = directory / "rules.netget"
        with launch(
            directory,
            requests,
            binary,
            actions=[action],
            extra=["--export-rules", str(export), "--export-fallback", "fail"],
        ) as recorder:
            scenario = run_scenario(recorder, requests, "upstream")
            recorder.wait(TIMEOUT)
        config = read_json(export)
        # Exercise the exported configuration before offering it to the caller.
        verify_scenario(binary, scenario, config)
        publish_recording(destination, config, scenario)


def verify_scenario(binary, scenario, config):
    if not isinstance(scenario, dict) or scenario.get("scenario_version") != 1:
        raise ValueError("Expected scenario_version 1")
    steps = scenario["steps"]
    requests = [step["request"] for step in steps]
    validate_requests(requests)
    actions = config["actions"] if isinstance(config, dict) else config
    if len(actions) != 1 or actions[0].get("type") != "open_server":
        raise ValueError("An HTTP scenario fixture must open exactly one server")
    action = actions[0]
    protocol = action.get("protocol", action.get("base_stack", ""))
    if protocol.lower() != "http" or any(
        rule["handler"]["type"] not in ("static", "script")
        for rule in action["event_handlers"]
    ):
        raise ValueError(
            "An HTTP scenario fixture requires static or script HTTP handlers"
        )
    if not isinstance(config, dict) or "fixture_version" not in config:
        action["host"] = "127.0.0.1"
        action["port"] = 0
    for attempt in (1, 2):
        try:
            with tempfile.TemporaryDirectory() as directory:
                with launch(
                    Path(directory), requests, binary, actions=config
                ) as replayer:
                    run_scenario(replayer, requests, "rule", expected=steps)
                    replayer.wait(TIMEOUT)
        except (ValueError, NetGetError) as error:
            raise ValueError(f"replay {attempt}: {error}") from error


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--binary", help="NetGet executable (default: NETGET_BIN or netget)"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    capture = commands.add_parser(
        "record", help="Save an HTTP scenario and export its rules"
    )
    capture.add_argument("--upstream", required=True)
    capture.add_argument("--requests", required=True, type=Path)
    capture.add_argument("--output", required=True, type=Path)
    replay = commands.add_parser(
        "verify", help="Verify two runs of one fixture against a scenario"
    )
    replay.add_argument("scenario", type=Path)
    replay.add_argument("fixture", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "record":
            record(args.binary, args.upstream, args.requests, args.output)
            print(f"Recorded and verified two replays in {args.output}")
        else:
            verify_scenario(
                args.binary, read_json(args.scenario), read_json(args.fixture)
            )
            print("Verified two replays with matching HTTP replies and actions")
    except (OSError, ValueError, NetGetError, KeyError, TypeError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
