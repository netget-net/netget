"""Exercise recording and replay with a real binary and a Python HTTP peer."""

import http.server
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from netget_fixture import http_scenario


class Upstream(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        status, body = (
            (200, b'{"answer":42}') if self.path == "/number?item=1" else (404, b"{}")
        )
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class HttpScenarioTest(unittest.TestCase):
    def scenario(self, *args, success=True):
        result = subprocess.run(
            [sys.executable, "-m", "netget_fixture.http_scenario", *map(str, args)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=150,
        )
        self.assertEqual(
            result.returncode == 0, success, result.stderr or result.stdout
        )
        return result

    def test_records_and_replays_rules_and_script_then_reports_first_action_difference(
        self
    ):
        requests = [{"path": "/number?item=1"}, {"path": "/missing"}]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            input_path = directory / "requests.json"
            input_path.write_text(json.dumps(requests), encoding="utf-8")
            output = directory / "recorded"
            with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream) as server:
                thread = threading.Thread(target=server.serve_forever)
                thread.start()
                try:
                    upstream = f"http://127.0.0.1:{server.server_port}"
                    self.scenario(
                        "record",
                        "--upstream",
                        upstream,
                        "--requests",
                        input_path,
                        "--output",
                        output,
                    )
                finally:
                    server.shutdown()
                    thread.join()

            scenario = output / "scenario.json"
            self.scenario("verify", scenario, output / "rules.netget")
            steps = json.loads(scenario.read_text(encoding="utf-8"))["steps"]
            self.assertEqual([step["reply"]["status"] for step in steps], [200, 404])
            self.assertEqual(
                [step["reply"]["body"] for step in steps], ['{"answer":42}', "{}"]
            )
            script = (
                "import json, sys\nevent = json.load(sys.stdin)['event']\n"
                "print(json.dumps({'actions': "
                f"{steps[0]['actions']!r} if event['path'] == '/number' else "
                f"{steps[1]['actions']!r}"
                "}))\n"
            )
            fixture = directory / "script.netget"
            config = {
                "actions": [
                    {
                        "type": "open_server",
                        "protocol": "HTTP",
                        "instruction": "",
                        "event_handlers": [
                            {
                                "event_pattern": "http_request",
                                "handler": {
                                    "type": "script",
                                    "language": "python",
                                    "code": script,
                                },
                            }
                        ],
                    }
                ]
            }
            fixture.write_text(json.dumps(config), encoding="utf-8")
            self.scenario("verify", scenario, fixture)

            config["actions"][0]["event_handlers"][0]["handler"][
                "code"
            ] = script.replace('{"answer":42}', '{"answer":43}')
            fixture.write_text(json.dumps(config), encoding="utf-8")
            failure = self.scenario("verify", scenario, fixture, success=False)
            self.assertIn(
                "replay 1: step 1 GET /number?item=1 (http_request) action 1",
                failure.stderr,
            )
            self.assertNotIn("step 2", failure.stderr)

            steps[1]["reply"]["body"] = "different reply"
            scenario.write_text(
                json.dumps({"scenario_version": 1, "steps": steps}), encoding="utf-8"
            )
            failure = self.scenario(
                "verify", scenario, output / "rules.netget", success=False
            )
            self.assertIn(
                "replay 1: step 2 GET /missing (http_request) reply body",
                failure.stderr,
            )

    def test_portable_fixture_uses_the_same_verifier(self):
        fixtures = Path(__file__).resolve().parents[3] / "tests" / "fixtures"
        self.scenario(
            "verify",
            fixtures / "portable-http-scenario.json",
            fixtures / "portable-http.netget",
        )

    def test_portable_fixture_options_reach_native_preflight(self):
        fixtures = Path(__file__).resolve().parents[3] / "tests" / "fixtures"
        scenario = fixtures / "portable-http-scenario.json"
        fixture = fixtures / "portable-http.netget"
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / "unsupported.netget"
            for field, value in (("host", "0.0.0.0"), ("port", 80)):
                with self.subTest(field=field):
                    config = json.loads(fixture.read_text(encoding="utf-8"))
                    config["actions"][0][field] = value
                    candidate.write_text(json.dumps(config), encoding="utf-8")
                    failed = self.scenario("verify", scenario, candidate, success=False)
                    self.assertIn(f"Unsupported fixture {field}", failed.stderr)

            config = json.loads(fixture.read_text(encoding="utf-8"))
            config["fixture_version"] = 2
            candidate.write_text(json.dumps(config), encoding="utf-8")
            failed = self.scenario("verify", scenario, candidate, success=False)
            self.assertIn("Unsupported fixture_version", failed.stderr)

    def test_oversized_scenario_leaves_no_recording(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            with patch.object(http_scenario, "MAX_FILE", 128):
                with self.assertRaisesRegex(ValueError, "scenario.json exceeds"):
                    http_scenario.publish_recording(
                        parent / "recorded", {}, {"body": "é" * 80}
                    )
            self.assertEqual(list(parent.iterdir()), [])

    def test_write_error_leaves_no_partial_recording(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            with patch.object(
                http_scenario.json, "dump", side_effect=[None, OSError("write failed")]
            ):
                with self.assertRaisesRegex(OSError, "write failed"):
                    http_scenario.publish_recording(parent / "recorded", {}, {})
            self.assertEqual(list(parent.iterdir()), [])

    def test_refuses_a_non_origin_form_request_before_launch(self):
        with self.assertRaisesRegex(ValueError, "origin-form"):
            http_scenario.validate_requests([{"path": "//localhost/port"}])
