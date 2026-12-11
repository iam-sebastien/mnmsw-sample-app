"""mnmsw-sample-app: a small HTTP service whose job is to be built, scanned, signed and deployed.

It is a plain WSGI application (standard library only), served by gunicorn in the container. There is nothing
clever here on purpose: the point of the repository is the pipeline around it (tests with coverage, static
analysis, dependency and image scans, an SBOM, a signature, a staging deploy, a dynamic scan, promotion).

Routes
  GET /            service name and version (the version comes from APP_VERSION, set at image build time)
  GET /healthz     "ok", for liveness and readiness probes
  GET /api/greet   ?name=<text>  a greeting; the name is validated (1-40 of letters, digits, space . _ -)
  GET /metrics     request counters in the Prometheus text format
Every response carries the usual hardening headers, which is what a dynamic scan looks for first.
"""

import json
import os
import re
import threading
from urllib.parse import parse_qs

SERVICE = "mnmsw-sample-app"

# The one input this service accepts. Anything outside it is a 400, not an echo.
_NAME_RE = re.compile(r"[A-Za-z0-9 ._-]{1,40}")

# Sent with every response. The service returns JSON and text only, so the policy can forbid everything.
SECURITY_HEADERS = [
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
    ("Cache-Control", "no-store"),
]

_ROUTES = ("/", "/healthz", "/api/greet", "/metrics")

# Request counts by (route, status code). Unknown paths all count as "other", so a scanner probing random URLs
# cannot grow the label set without limit. One gunicorn worker with threads (see the Dockerfile) keeps this
# per-process counter meaningful; the lock is for those threads.
_lock = threading.Lock()
_requests = {}


def version():
    """The build's version, read at call time so a test can change it."""
    return os.environ.get("APP_VERSION", "dev")


def _count(route, code):
    with _lock:
        _requests[(route, code)] = _requests.get((route, code), 0) + 1


def reset_counters():
    """Empty the request counters (used by the tests)."""
    with _lock:
        _requests.clear()


def _metrics_text():
    with _lock:
        items = sorted(_requests.items())
    lines = [
        "# HELP sample_app_requests_total Requests handled, by route and status code.",
        "# TYPE sample_app_requests_total counter",
    ]
    for (route, code), n in items:
        lines.append('sample_app_requests_total{route="%s",code="%s"} %d' % (route, code, n))
    lines += [
        "# HELP sample_app_info The running version.",
        "# TYPE sample_app_info gauge",
        'sample_app_info{version="%s"} 1' % version().replace("\\", "").replace('"', ""),
    ]
    return "\n".join(lines) + "\n"


def _send(start_response, status, body, content_type, head=False, extra=()):
    data = body.encode("utf-8")
    headers = [("Content-Type", content_type), ("Content-Length", str(len(data)))]
    headers += SECURITY_HEADERS + list(extra)
    start_response(status, headers)
    return [] if head else [data]


def _json(start_response, status, payload, head=False, extra=()):
    return _send(start_response, status, json.dumps(payload) + "\n", "application/json", head, extra)


def app(environ, start_response):
    """The WSGI entry point."""
    method = environ.get("REQUEST_METHOD", "GET")
    path = environ.get("PATH_INFO", "/") or "/"
    route = path if path in _ROUTES else "other"

    if method not in ("GET", "HEAD"):
        _count(route, "405")
        return _json(start_response, "405 Method Not Allowed", {"error": "method not allowed"},
                     extra=[("Allow", "GET, HEAD")])
    head = method == "HEAD"

    if path == "/":
        _count(route, "200")
        return _json(start_response, "200 OK", {"service": SERVICE, "version": version()}, head)

    if path == "/healthz":
        _count(route, "200")
        return _send(start_response, "200 OK", "ok\n", "text/plain; charset=utf-8", head)

    if path == "/api/greet":
        # keep_blank_values: "?name=" is a name that is empty (a 400), not a missing name (the default).
        # fullmatch, not match with ^...$: "$" would also accept a trailing newline.
        name = parse_qs(environ.get("QUERY_STRING", ""), keep_blank_values=True).get("name", ["world"])[0]
        if not _NAME_RE.fullmatch(name):
            _count(route, "400")
            return _json(start_response, "400 Bad Request",
                         {"error": "name must be 1-40 characters: letters, digits, space, '.', '_' or '-'"}, head)
        _count(route, "200")
        return _json(start_response, "200 OK", {"message": "Hello, %s!" % name}, head)

    if path == "/metrics":
        _count(route, "200")
        return _send(start_response, "200 OK", _metrics_text(), "text/plain; version=0.0.4; charset=utf-8", head)

    _count(route, "404")
    return _json(start_response, "404 Not Found", {"error": "not found"}, head)
