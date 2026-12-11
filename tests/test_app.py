import json
import os
import unittest
from unittest import mock
from wsgiref.util import setup_testing_defaults

from app import main


def call(path="/", query="", method="GET"):
    """Run one request through the WSGI app; return (status, headers dict, body text)."""
    environ = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query}
    setup_testing_defaults(environ)
    captured = {}

    def start_response(status, headers):
        captured["status"] = status
        captured["headers"] = dict(headers)

    body = b"".join(main.app(environ, start_response)).decode("utf-8")
    return captured["status"], captured["headers"], body


class AppTest(unittest.TestCase):
    def setUp(self):
        main.reset_counters()

    def test_root_reports_service_and_version(self):
        with mock.patch.dict(os.environ, {"APP_VERSION": "1.2.3"}):
            status, _, body = call("/")
        self.assertEqual(status, "200 OK")
        self.assertEqual(json.loads(body), {"service": "mnmsw-sample-app", "version": "1.2.3"})

    def test_version_defaults_to_dev(self):
        with mock.patch.dict(os.environ, clear=True):
            self.assertEqual(main.version(), "dev")

    def test_healthz(self):
        status, headers, body = call("/healthz")
        self.assertEqual(status, "200 OK")
        self.assertEqual(body, "ok\n")
        self.assertTrue(headers["Content-Type"].startswith("text/plain"))

    def test_greet_default_and_named(self):
        self.assertEqual(json.loads(call("/api/greet")[2]), {"message": "Hello, world!"})
        self.assertEqual(json.loads(call("/api/greet", "name=Ada+Lovelace")[2]), {"message": "Hello, Ada Lovelace!"})

    def test_greet_rejects_bad_names(self):
        for query in ("name=", "name=" + "a" * 41, "name=<script>alert(1)</script>", "name=a%0Ab", "name=abc%0A", "name=a;b"):
            status, _, body = call("/api/greet", query)
            self.assertEqual(status, "400 Bad Request", query)
            self.assertIn("error", json.loads(body))

    def test_greet_accepts_the_longest_name(self):
        self.assertEqual(call("/api/greet", "name=" + "a" * 40)[0], "200 OK")

    def test_unknown_path_is_404(self):
        status, _, body = call("/nope")
        self.assertEqual(status, "404 Not Found")
        self.assertEqual(json.loads(body), {"error": "not found"})

    def test_other_methods_are_405_with_allow(self):
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            status, headers, _ = call("/", method=method)
            self.assertEqual(status, "405 Method Not Allowed", method)
            self.assertEqual(headers["Allow"], "GET, HEAD")

    def test_head_has_headers_and_no_body(self):
        status, headers, body = call("/", method="HEAD")
        self.assertEqual(status, "200 OK")
        self.assertEqual(body, "")
        self.assertGreater(int(headers["Content-Length"]), 0)
        self.assertEqual(call("/healthz", method="HEAD")[2], "")
        self.assertEqual(call("/api/greet", method="HEAD")[2], "")
        self.assertEqual(call("/metrics", method="HEAD")[2], "")

    def test_every_response_carries_the_security_headers(self):
        cases = [call("/"), call("/healthz"), call("/api/greet"), call("/api/greet", "name="),
                 call("/metrics"), call("/nope"), call("/", method="POST")]
        for status, headers, _ in cases:
            for name, value in main.SECURITY_HEADERS:
                self.assertEqual(headers.get(name), value, "%s on %s" % (name, status))

    def test_metrics_count_requests_by_route_and_code(self):
        call("/")
        call("/")
        call("/api/greet", "name=")
        call("/random-probe-1")
        call("/random-probe-2")
        with mock.patch.dict(os.environ, {"APP_VERSION": "9.9"}):
            status, headers, body = call("/metrics")
        self.assertEqual(status, "200 OK")
        self.assertIn("version=0.0.4", headers["Content-Type"])
        self.assertIn('sample_app_requests_total{route="/",code="200"} 2', body)
        self.assertIn('sample_app_requests_total{route="/api/greet",code="400"} 1', body)
        # Unknown paths share one label, so probing cannot grow the series without limit.
        self.assertIn('sample_app_requests_total{route="other",code="404"} 2', body)
        self.assertNotIn("random-probe", body)
        self.assertIn('sample_app_info{version="9.9"} 1', body)
        self.assertTrue(body.endswith("\n"))


if __name__ == "__main__":
    unittest.main()
