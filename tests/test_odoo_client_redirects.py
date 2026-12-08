"""JSON-2 calls never follow a redirect.

A JSON-2 call carries a bearer API key and a request body. Following a 3xx
would re-send the body (307/308) or the call (301/302/303) to wherever the
answer points. These tests use two real local HTTP servers (127.0.0.1,
ephemeral ports): the first answers a redirect to the second, and the second
records anything it receives. Nothing leaves the machine.
"""

from __future__ import annotations

import importlib
import json
import ssl
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


def _module():
    """The live ``odoo_client`` module.

    Other tests reload it (``tests/conftest.py::odoo_client_module``), which
    makes a class imported at collection time a different object from the one
    the client raises. Resolve names at call time instead.
    """
    return importlib.import_module("odoo_mcp.odoo_client")


class _Lazy:
    def __init__(self, name):
        self._name = name

    def __call__(self, *args, **kwargs):
        return getattr(_module(), self._name)(*args, **kwargs)


OdooClient = _Lazy("OdooClient")


def _json2_error():
    return _module().OdooJson2Error


KEY = "redirect-test-key-KEY-LEAK-CANARY-987654"
REDIRECT_CODES = [301, 302, 303, 307, 308]


class Stub:
    """A local HTTP server that records every request it receives."""

    def __init__(self, respond):
        self.requests: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # silence the test output
                return

            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                outer.requests.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "body": body,
                    }
                )
                status, headers, payload = respond(self.path)
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = do_PUT = do_DELETE = _handle

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        )
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def to(self, path_suffix: str) -> list[dict]:
        return [r for r in self.requests if r["path"].endswith(path_suffix)]


def _json(payload) -> tuple[int, dict, bytes]:
    return 200, {"Content-Type": "application/json"}, json.dumps(payload).encode()


@pytest.fixture
def second():
    """The redirect target: answers 200 to anything, and counts what arrives."""
    stub = Stub(lambda path: _json({"landed": True}))
    yield stub
    stub.close()


def make_first(second, code):
    """The Odoo stand-in: the connect probe is fine, every other call redirects."""

    def respond(path):
        if path.endswith("/res.users/context_get"):
            return _json({"uid": 7})
        return code, {"Location": f"{second.url}/landing"}, b""

    stub = Stub(respond)
    return stub


@pytest.fixture
def first_factory(second):
    made = []

    def build(code):
        stub = make_first(second, code)
        made.append(stub)
        return stub

    yield build
    for stub in made:
        stub.close()


def make_client(stub) -> OdooClient:
    return OdooClient(
        url=stub.url,
        db="exampledb",
        username="owner@example.com",
        password="",
        transport="json2",
        api_key=KEY,
        timeout=5,
    )


def text_of(exc: BaseException) -> str:
    """The error, its chain, and its repr: everything a caller could print."""
    parts, seen = [], set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        parts += [str(current), repr(current)]
        current = current.__cause__ or current.__context__
    return " ".join(parts)


# --------------------------------------------------------------------------
# Redirects are refused
# --------------------------------------------------------------------------


@pytest.mark.parametrize("code", REDIRECT_CODES)
def test_a_redirect_is_refused_and_nothing_is_re_sent(code, first_factory, second):
    first = first_factory(code)
    client = make_client(first)  # the probe itself is answered 200
    assert len(first.requests) == 1
    assert first.requests[0]["headers"]["authorization"] == f"bearer {KEY}"

    with pytest.raises(_json2_error()) as raised:
        client._json2_call("res.partner", "write", {"ids": [1], "vals": {"name": "x"}})

    error = raised.value
    assert error.status_code == code
    assert str(code) in str(error)
    assert "redirect" in str(error)
    assert KEY not in text_of(error)
    assert "bearer" not in text_of(error).lower()
    assert "127.0.0.1" not in str(error), "the Location was echoed"

    sent = first.to("/res.partner/write")
    assert len(sent) == 1, "the first server saw the call more than once"
    assert sent[0]["method"] == "POST"
    assert second.requests == [], "the redirect target was contacted"
    assert all("authorization" not in r["headers"] for r in second.requests)


@pytest.mark.parametrize("code", REDIRECT_CODES)
def test_the_key_goes_only_to_the_configured_server(code, first_factory, second):
    first = first_factory(code)
    client = make_client(first)
    with pytest.raises(_json2_error()):
        client._json2_call("res.partner", "read", {"ids": [1]})
    authorized = [
        r for r in first.requests + second.requests if "authorization" in r["headers"]
    ]
    assert authorized and all(r in first.requests for r in authorized)


@pytest.mark.parametrize("method", ["read", "write"])
def test_a_redirect_through_execute_method_is_one_request_and_not_retried(
    method, first_factory, second
):
    # Read-only methods retry on connection errors; a refused redirect is not one.
    first = first_factory(307)
    client = make_client(first)
    kwargs = {"ids": [1]} if method == "read" else {"ids": [1], "vals": {"name": "x"}}
    with pytest.raises(_json2_error()) as raised:
        client.execute_method("res.partner", method, **kwargs)
    assert raised.value.status_code == 307
    assert len(first.to(f"/res.partner/{method}")) == 1
    assert second.requests == []
    assert KEY not in text_of(raised.value)


@pytest.mark.parametrize("code", [300, 304, 305])
def test_any_other_3xx_is_refused_the_same_way(code, first_factory, second):
    first = first_factory(code)
    client = make_client(first)
    with pytest.raises(_json2_error()) as raised:
        client._json2_call("res.partner", "read", {"ids": [1]})
    assert raised.value.status_code == code
    assert second.requests == []


def test_json2_calls_are_post_only(first_factory):
    first = first_factory(302)
    client = make_client(first)
    with pytest.raises(_json2_error()):
        client._json2_call("res.partner", "read", {"ids": [1]})
    assert {r["method"] for r in first.requests} == {"POST"}


# --------------------------------------------------------------------------
# The paths that must keep working
# --------------------------------------------------------------------------


def test_a_normal_200_is_decoded():
    stub = Stub(
        lambda path: _json({"uid": 7} if path.endswith("context_get") else [{"id": 1}])
    )
    try:
        client = make_client(stub)
        assert client._json2_call("res.partner", "read", {"ids": [1]}) == [{"id": 1}]
        assert client.execute_method("res.partner", "read", ids=[1]) == [{"id": 1}]
        last = stub.requests[-1]
        assert last["method"] == "POST"
        assert last["headers"]["authorization"] == f"bearer {KEY}"
        assert json.loads(last["body"]) == {"ids": [1]}
    finally:
        stub.close()


def test_an_empty_200_body_is_none():
    def respond(path):
        if path.endswith("context_get"):
            return _json({"uid": 7})
        return 200, {}, b""

    stub = Stub(respond)
    try:
        assert make_client(stub)._json2_call("res.partner", "read", {}) is None
    finally:
        stub.close()


def test_an_http_error_keeps_its_status_and_the_odoo_message():
    body = json.dumps(
        {"name": "odoo.exceptions.UserError", "message": "no way"}
    ).encode()

    def respond(path):
        if path.endswith("context_get"):
            return _json({"uid": 7})
        return 500, {"Content-Type": "application/json"}, body

    stub = Stub(respond)
    try:
        client = make_client(stub)
        with pytest.raises(_json2_error()) as raised:
            client._json2_call("res.partner", "read", {})
        assert raised.value.status_code == 500
        assert "HTTP 500" in str(raised.value)
        assert "redirect" not in str(raised.value)
        assert KEY not in text_of(raised.value)
    finally:
        stub.close()


def test_a_connection_failure_is_still_a_connection_error():
    stub = Stub(lambda path: _json({"uid": 7}))
    client = make_client(stub)
    stub.close()  # nothing listens on that port now
    with pytest.raises(ConnectionError, match="failed"):
        client._json2_call("res.partner", "read", {})


# --------------------------------------------------------------------------
# TLS handling is unchanged
# --------------------------------------------------------------------------


def _captured_opener(monkeypatch):
    """Record the handlers ``_open_json2`` builds, without opening anything."""
    seen = {}

    class Opener:
        def open(self, request, timeout=None):
            seen["timeout"] = timeout
            return "opened"

    def build_opener(*handlers):
        seen["handlers"] = handlers
        return Opener()

    monkeypatch.setattr(urllib.request, "build_opener", build_opener)
    return seen


def test_the_unverified_context_is_handed_to_the_https_handler(monkeypatch):
    seen = _captured_opener(monkeypatch)
    context = ssl._create_unverified_context()
    request = urllib.request.Request(
        "https://odoo.example.com/json/2/x/y", method="POST"
    )
    assert _module()._open_json2(request, timeout=9, context=context) == "opened"
    https = [h for h in seen["handlers"] if isinstance(h, urllib.request.HTTPSHandler)]
    assert len(https) == 1 and https[0]._context is context
    assert seen["timeout"] == 9
    assert _module()._NoRedirect in seen["handlers"]


def test_no_context_means_the_default_https_handler(monkeypatch):
    seen = _captured_opener(monkeypatch)
    request = urllib.request.Request(
        "https://odoo.example.com/json/2/x/y", method="POST"
    )
    _module()._open_json2(request, timeout=3, context=None)
    https = [h for h in seen["handlers"] if isinstance(h, urllib.request.HTTPSHandler)]
    assert len(https) == 1
    # Verifying: the stdlib default, not the unverified context. Python 3.12+
    # builds the default context in the handler; 3.10 and 3.11 keep None there
    # and http.client creates the same verified default per connection, exactly
    # as urlopen(context=None) does.
    handler_context = https[0]._context
    assert handler_context is None or handler_context.verify_mode == ssl.CERT_REQUIRED


def test_verify_ssl_false_still_builds_an_unverified_context(monkeypatch):
    seen = {}

    def fake_open(request, *, timeout, context):
        seen["context"] = context

        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self):
                return b'{"uid": 7}'

        return Response()

    monkeypatch.setattr(_module(), "_open_json2", fake_open)
    OdooClient(
        url="https://odoo.example.com",
        db="d",
        username="u",
        password="",
        transport="json2",
        api_key=KEY,
        verify_ssl=False,
    )
    assert isinstance(seen["context"], ssl.SSLContext)
    assert seen["context"].verify_mode == ssl.CERT_NONE
