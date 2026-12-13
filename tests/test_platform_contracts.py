"""Hermetic connector contract fixtures for CTFd, rCTF and manual platforms.

No test in this module touches the network: CTFdClient gets an injected
transport, and rCTF's module-level urlopen is replaced with the same fake.
"""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.parse
import urllib.request
from types import SimpleNamespace

import pytest

from ctf_harness_app.ctfd import CTFdClient
from ctf_harness_app.platforms.base import AuthError, ChallengeSummary, SubmitResult
from ctf_harness_app.platforms.ctfd import CTFdConnector
from ctf_harness_app.platforms.manual import ManualConnector
from ctf_harness_app.platforms.rctf import RCTFConnector
from ctf_harness_app.platforms.registry import get_connector
from ctf_harness_app.util import HarnessError

CANARY = "CANARY_7f3a9c_DO_NOT_LEAK"


# ---------------------------------------------------------------------------
# Fake transport
# ---------------------------------------------------------------------------


class FakeResponse:
    def __init__(self, body: bytes, headers: dict | None = None) -> None:
        self._body = body
        self.headers = headers or {}

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False

    def read(self) -> bytes:
        return self._body


class FakeTransport:
    """urlopen stand-in: routes by path+query to queued responses/exceptions."""

    def __init__(self, routes: dict[str, list]) -> None:
        self._routes = {key: list(items) for key, items in routes.items()}
        self.calls: list[urllib.request.Request] = []

    def __call__(self, request, timeout=None):
        self.calls.append(request)
        parsed = urllib.parse.urlparse(request.full_url)
        key = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        if key not in self._routes:
            raise AssertionError(f"unexpected request {request.full_url} (key={key!r})")
        items = self._routes[key]
        outcome = items.pop(0) if len(items) > 1 else items[0]
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def json_resp(payload, headers=None) -> FakeResponse:
    return FakeResponse(
        json.dumps(payload).encode(),
        headers or {"Content-Type": "application/json"},
    )


def raw_resp(body, headers=None) -> FakeResponse:
    return FakeResponse(body if isinstance(body, bytes) else body.encode(), headers or {})


def http_err(code: int, body: bytes = b"", url: str = "https://ctf.example.com/x"):
    return urllib.error.HTTPError(url, code, "error", None, io.BytesIO(body))


def assert_no_canary(caplog, *exceptions) -> None:
    for exc in exceptions:
        assert CANARY not in str(exc)
    assert CANARY not in caplog.text


def make_rctf(monkeypatch, routes: dict[str, list]):
    fake = FakeTransport(routes)
    monkeypatch.setattr(urllib.request, "urlopen", fake)
    return RCTFConnector(), fake


# ---------------------------------------------------------------------------
# Fixtures — payload shapes mirror documented platform APIs, observed 2026-12-13.
# CTFd: https://github.com/CTFd/CTFd (API v1: success/data/meta.pagination, solved_by_me).
# rCTF: https://github.com/redpwn/rctf (API v1: kind/data, points, teamToken/authToken).
# ---------------------------------------------------------------------------

CTFD_LIST = {
    "success": True,
    "data": [
        {"id": 1, "name": "Warmup", "category": "Misc", "value": 100, "solved_by_me": True},
        {"id": 2, "name": "Baby Crypto", "category": "Crypto", "value": 200, "solved_by_me": False},
    ],
    "meta": {"pagination": {"page": 1, "pages": 1}},
}

CTFD_DETAIL = {
    "success": True,
    "data": {
        "id": 1,
        "name": "Warmup",
        "category": "Misc",
        "value": 100,
        "description": "Find the flag",
        "connection_info": "nc ctf 1",
        "files": ["/files/abc/a.txt"],
        "tags": [{"value": "easy"}],
        "hints": [{"content": "look closer", "cost": 0}],
    },
}

RCTF_LOGIN_OK = {"kind": "goodUserToken", "data": {"authToken": "authtoken"}}
RCTF_LIST = {
    "data": [
        {"id": 1, "name": "Warmup", "category": "Misc", "points": 100},
        {"id": 2, "name": "Pwn", "category": "Pwn", "points": 200},
    ]
}
RCTF_DETAIL_ITEM = {
    "id": 1,
    "name": "Warmup",
    "category": "Misc",
    "points": 100,
    "description": "desc",
    "connection_info": "nc x 1",
    "files": ["/files/a.txt"],
    "tags": ["easy"],
}


# ===========================================================================
# CTFd connector (14 cases)
# ===========================================================================


def test_ctfd_list_maps_solved_by_me():
    fake = FakeTransport({"/api/v1/challenges": [json_resp(CTFD_LIST)]})
    client = CTFdClient("https://ctf.example.com", token="t", transport=fake)
    items = client.list_challenges()
    assert [item["id"] for item in items] == [1, 2]
    assert client.solved_challenge_ids() == {1}


def test_ctfd_connector_list_maps_fields(monkeypatch):
    fake = FakeTransport({"/api/v1/challenges": [json_resp(CTFD_LIST)]})
    monkeypatch.setattr(urllib.request, "urlopen", fake)
    conn = CTFdConnector()
    conn.authenticate("https://ctf.example.com", "", "token")
    summaries = conn.list_challenges()
    assert summaries[0] == ChallengeSummary(id=1, name="Warmup", category="Misc", value=100, solved=True)
    assert summaries[1] == ChallengeSummary(id=2, name="Baby Crypto", category="Crypto", value=200, solved=False)


def test_ctfd_detail_maps_files_hints_tags():
    fake = FakeTransport({"/api/v1/challenges/1": [json_resp(CTFD_DETAIL)]})
    client = CTFdClient("https://ctf.example.com", transport=fake)
    chal = client.get_challenge(1)
    assert chal.name == "Warmup"
    assert chal.files == ["/files/abc/a.txt"]
    assert chal.tags == ["easy"]
    assert chal.hints == [{"content": "look closer", "cost": 0}]
    assert chal.connection_info == "nc ctf 1"


def test_ctfd_pagination_cursor():
    page1 = {
        "success": True,
        "data": [{"id": 1, "name": "A", "category": "Misc", "value": 10, "solved_by_me": False}],
        "meta": {"pagination": {"page": 1, "next": "/api/v1/challenges?page=2"}},
    }
    page2 = {
        "success": True,
        "data": [{"id": 2, "name": "B", "category": "Misc", "value": 20, "solved_by_me": True}],
        "meta": {"pagination": {"page": 2, "next": None}},
    }
    fake = FakeTransport({
        "/api/v1/challenges": [json_resp(page1)],
        "/api/v1/challenges?page=2": [json_resp(page2)],
    })
    client = CTFdClient("https://ctf.example.com", transport=fake)
    assert [item["id"] for item in client.list_challenges()] == [1, 2]
    assert len(fake.calls) == 2


def test_ctfd_pagination_meta_pages():
    page1 = {"success": True, "data": [{"id": 1}], "meta": {"pagination": {"page": 1, "pages": 2}}}
    page2 = {"success": True, "data": [{"id": 2}], "meta": {"pagination": {"page": 2, "pages": 2}}}
    fake = FakeTransport({
        "/api/v1/challenges": [json_resp(page1)],
        "/api/v1/challenges?page=2": [json_resp(page2)],
    })
    client = CTFdClient("https://ctf.example.com", transport=fake)
    assert [item["id"] for item in client.list_challenges()] == [1, 2]


def test_ctfd_401_client_typed_error(caplog):
    fake = FakeTransport({"/api/v1/challenges": [http_err(401, b'{"message":"bad token"}')]})
    client = CTFdClient("https://ctf.example.com", token=CANARY, transport=fake)
    with pytest.raises(HarnessError) as exc_info:
        client.api_get("/api/v1/challenges")
    assert "HTTP 401" in str(exc_info.value)
    assert_no_canary(caplog, exc_info.value)


def test_ctfd_401_connector_auth_error(monkeypatch):
    fake = FakeTransport({"/api/v1/challenges": [http_err(401, b'{"message":"bad token"}')]})
    monkeypatch.setattr(urllib.request, "urlopen", fake)
    conn = CTFdConnector()
    with pytest.raises(AuthError) as exc_info:
        conn.authenticate("https://ctf.example.com", "", CANARY)
    assert "HTTP 401" in str(exc_info.value)


def test_ctfd_429_backoff_then_failure(monkeypatch):
    fake = FakeTransport({"/api/v1/x": [http_err(429, b"slow down") for _ in range(3)]})
    client = CTFdClient("https://ctf.example.com", transport=fake)
    sleeps: list[int] = []
    monkeypatch.setattr("time.sleep", lambda seconds: sleeps.append(seconds))
    with pytest.raises(HarnessError) as exc_info:
        client.api_get("/api/v1/x")
    assert "HTTP 429" in str(exc_info.value)
    assert len(fake.calls) == 3
    assert sleeps == [1, 2]


def test_ctfd_429_backoff_then_success(monkeypatch):
    fake = FakeTransport({
        "/api/v1/x": [http_err(429, b"slow down"), json_resp({"success": True, "data": {"ok": 1}})],
    })
    client = CTFdClient("https://ctf.example.com", transport=fake)
    sleeps: list[int] = []
    monkeypatch.setattr("time.sleep", lambda seconds: sleeps.append(seconds))
    assert client.api_get("/api/v1/x") == {"success": True, "data": {"ok": 1}}
    assert len(fake.calls) == 2
    assert sleeps == [1]


def test_ctfd_malformed_json_typed_error(caplog):
    fake = FakeTransport({"/api/v1/x": [raw_resp(b"<html>not json</html>", {"Content-Type": "text/html"})]})
    client = CTFdClient("https://ctf.example.com", token=CANARY, transport=fake)
    with pytest.raises(HarnessError) as exc_info:
        client.api_get("/api/v1/x")
    assert "Invalid JSON" in str(exc_info.value)
    assert "text/html" in str(exc_info.value)
    assert_no_canary(caplog, exc_info.value)


def test_ctfd_download_filename_sanitization(tmp_path):
    disposition = 'attachment; filename="../../etc/passwd file.txt"'
    fake = FakeTransport({"/files/x": [raw_resp(b"data", {"Content-Disposition": disposition})]})
    client = CTFdClient("https://ctf.example.com", transport=fake)
    out = client.download_file("https://ctf.example.com/files/x", tmp_path)
    assert out.parent == tmp_path
    assert out.name == "etc-passwd-file.txt"
    assert ".." not in out.name
    assert "/" not in out.name and "\\" not in out.name


def test_ctfd_download_filename_unicode(tmp_path):
    disposition = "attachment; filename*=UTF-8''caf%C3%A9%20flag.txt"
    fake = FakeTransport({"/files/x": [raw_resp(b"data", {"Content-Disposition": disposition})]})
    client = CTFdClient("https://ctf.example.com", transport=fake)
    out = client.download_file("https://ctf.example.com/files/x", tmp_path)
    assert out.name == "caf-flag.txt"
    assert out.name.isascii()


def test_ctfd_download_duplicate_filenames(tmp_path):
    disposition = 'attachment; filename="a.txt"'
    fake = FakeTransport({
        "/files/x": [
            raw_resp(b"one", {"Content-Disposition": disposition}),
            raw_resp(b"two", {"Content-Disposition": disposition}),
        ]
    })
    client = CTFdClient("https://ctf.example.com", transport=fake)
    first = client.download_file("https://ctf.example.com/files/x", tmp_path)
    second = client.download_file("https://ctf.example.com/files/x", tmp_path)
    assert (first.name, second.name) == ("a.txt", "a-2.txt")
    assert first.read_bytes() == b"one"
    assert second.read_bytes() == b"two"


def test_ctfd_detail_missing_optional_metadata():
    fake = FakeTransport({"/api/v1/challenges/9": [json_resp({"success": True, "data": {"id": 9, "name": "Bare"}})]})
    client = CTFdClient("https://ctf.example.com", transport=fake)
    chal = client.get_challenge(9)
    assert chal.value is None
    assert chal.connection_info is None
    assert chal.files == [] and chal.tags == [] and chal.hints == []
    assert chal.category == ""


def test_ctfd_submit_flag_stub_contract():
    result = CTFdConnector().submit_flag(1, "flag{}")
    assert result.accepted is False
    assert result.message == "Submit via browser"


def test_ctfd_canary_absent_from_logs_and_errors(caplog):
    fake = FakeTransport({
        "/api/v1/challenges": [http_err(401, b'{"message":"denied"}')],
        "/api/v1/bad": [raw_resp(b"<html>oops</html>", {"Content-Type": "text/html"})],
    })
    client = CTFdClient("https://ctf.example.com", token=CANARY, transport=fake)
    errors = []
    with pytest.raises(HarnessError) as first:
        client.api_get("/api/v1/challenges")
    errors.append(first.value)
    with pytest.raises(HarnessError) as second:
        client.api_get("/api/v1/bad")
    errors.append(second.value)
    assert_no_canary(caplog, *errors)
    assert any(req.headers.get("Authorization") == f"Token {CANARY}" for req in fake.calls)


# ===========================================================================
# rCTF connector (13 cases)
# ===========================================================================


def test_rctf_authenticate_success(monkeypatch):
    conn, fake = make_rctf(monkeypatch, {"/api/v1/auth/login": [json_resp(RCTF_LOGIN_OK)]})
    conn.authenticate("https://rctf.example.com", "", "team-token")
    assert conn._auth_token == "authtoken"
    assert fake.calls[0].get_method() == "POST"


def test_rctf_list_maps_fields(monkeypatch):
    conn, fake = make_rctf(monkeypatch, {
        "/api/v1/auth/login": [json_resp(RCTF_LOGIN_OK)],
        "/api/v1/challs": [json_resp(RCTF_LIST)],
    })
    conn.authenticate("https://rctf.example.com", "", "t")
    summaries = conn.list_challenges()
    assert summaries[0] == ChallengeSummary(id="1", name="Warmup", category="Misc", value=100, solved=False)
    assert summaries[1].value == 200


def test_rctf_detail_maps_fields(monkeypatch):
    conn, fake = make_rctf(monkeypatch, {
        "/api/v1/auth/login": [json_resp(RCTF_LOGIN_OK)],
        "/api/v1/challs": [json_resp({"data": [RCTF_DETAIL_ITEM]})],
    })
    conn.authenticate("https://rctf.example.com", "", "t")
    chal = conn.get_challenge(1)
    assert chal.name == "Warmup"
    assert chal.files == ["/files/a.txt"]
    assert chal.tags == ["easy"]
    assert chal.connection_info == "nc x 1"
    assert chal.hints == []


def test_rctf_download_files(monkeypatch, tmp_path):
    conn, fake = make_rctf(monkeypatch, {"/files/a.txt": [raw_resp(b"payload")]})
    chal = SimpleNamespace(files=["https://rctf.example.com/files/a.txt"])
    paths = conn.download_files(chal, tmp_path)
    assert len(paths) == 1
    assert paths[0].name == "a.txt"
    assert paths[0].read_bytes() == b"payload"


def test_rctf_401_auth_error(monkeypatch):
    conn, fake = make_rctf(monkeypatch, {"/api/v1/auth/login": [http_err(401, b"unauthorized")]})
    with pytest.raises(AuthError) as exc_info:
        conn.authenticate("https://rctf.example.com", "", "bad")
    assert "HTTP 401" in str(exc_info.value)


def test_rctf_401_json_auth_error(monkeypatch):
    conn, fake = make_rctf(monkeypatch, {
        "/api/v1/auth/login": [json_resp({"kind": "bad", "message": "nope"})],
    })
    with pytest.raises(AuthError) as exc_info:
        conn.authenticate("https://rctf.example.com", "", "bad")
    assert "nope" in str(exc_info.value)


def test_rctf_429_typed_error(monkeypatch):
    conn, fake = make_rctf(monkeypatch, {
        "/api/v1/auth/login": [json_resp(RCTF_LOGIN_OK)],
        "/api/v1/challs": [http_err(429, b"rate limited")],
    })
    conn.authenticate("https://rctf.example.com", "", "t")
    with pytest.raises(AuthError) as exc_info:
        conn.list_challenges()
    assert "HTTP 429" in str(exc_info.value)
    chall_calls = [c for c in fake.calls if urllib.parse.urlparse(c.full_url).path == "/api/v1/challs"]
    assert len(chall_calls) == 1  # rCTF has no retry loop; typed failure is immediate


def test_rctf_malformed_json_typed_error(monkeypatch, caplog):
    conn, fake = make_rctf(monkeypatch, {
        "/api/v1/auth/login": [json_resp(RCTF_LOGIN_OK)],
        "/api/v1/challs": [raw_resp(b"<html>broken</html>", {"Content-Type": "text/html"})],
    })
    conn.authenticate("https://rctf.example.com", "", "t")
    with pytest.raises(HarnessError) as exc_info:
        conn.list_challenges()
    assert "Invalid JSON" in str(exc_info.value)
    assert_no_canary(caplog, exc_info.value)


def test_rctf_filename_sanitization(monkeypatch, tmp_path):
    urls = [
        "https://rctf.example.com/files/../evil.txt",
        "https://rctf.example.com/files/my file.txt",
        "https://rctf.example.com/files/caf%C3%A9.txt",
    ]
    conn, fake = make_rctf(monkeypatch, {
        "/files/../evil.txt": [raw_resp(b"a")],
        "/files/my file.txt": [raw_resp(b"b")],
        "/files/caf%C3%A9.txt": [raw_resp(b"c")],
    })
    paths = conn.download_files(SimpleNamespace(files=urls), tmp_path)
    assert [path.name for path in paths] == ["evil.txt", "my file.txt", "caf%C3%A9.txt"]
    for path in paths:
        assert path.parent == tmp_path
        assert ".." not in path.name
        assert "/" not in path.name and "\\" not in path.name


def test_rctf_duplicate_filenames(monkeypatch, tmp_path):
    conn, fake = make_rctf(monkeypatch, {"/files/a.txt": [raw_resp(b"one"), raw_resp(b"two")]})
    chal = SimpleNamespace(files=[
        "https://rctf.example.com/files/a.txt",
        "https://rctf.example.com/files/a.txt",
    ])
    paths = conn.download_files(chal, tmp_path)
    assert [path.name for path in paths] == ["a.txt", "a-2.txt"]
    assert paths[0].read_bytes() == b"one"
    assert paths[1].read_bytes() == b"two"


def test_rctf_missing_optional_metadata(monkeypatch):
    conn, fake = make_rctf(monkeypatch, {
        "/api/v1/auth/login": [json_resp(RCTF_LOGIN_OK)],
        "/api/v1/challs": [json_resp({"data": [{"id": 7, "name": "Bare"}]})],
    })
    conn.authenticate("https://rctf.example.com", "", "t")
    summary = conn.list_challenges()[0]
    assert summary.value is None and summary.category == ""
    chal = conn.get_challenge(7)
    assert chal.value is None
    assert chal.files == [] and chal.tags == [] and chal.description == ""


def test_rctf_canary_absent_from_logs_and_errors(monkeypatch, caplog):
    conn, fake = make_rctf(monkeypatch, {
        "/api/v1/auth/login": [http_err(401, b"denied")],
        "/api/v1/challs": [raw_resp(b"<html>bad</html>")],
    })
    errors = []
    with pytest.raises(AuthError) as first:
        conn.authenticate("https://rctf.example.com", "", CANARY)
    errors.append(first.value)
    conn._auth_token = CANARY
    with pytest.raises(HarnessError) as second:
        conn.list_challenges()
    errors.append(second.value)
    assert_no_canary(caplog, *errors)
    assert any(req.headers.get("Authorization") == f"Bearer {CANARY}" for req in fake.calls)


def test_rctf_submit_flag_contract(monkeypatch):
    conn, fake = make_rctf(monkeypatch, {
        "/api/v1/auth/login": [json_resp(RCTF_LOGIN_OK)],
        "/api/v1/challs/1/submit": [json_resp({"kind": "goodFlag", "message": "Correct!"})],
    })
    conn.authenticate("https://rctf.example.com", "", "t")
    assert conn.submit_flag(1, "flag{}") == SubmitResult(True, "Correct!")


# ===========================================================================
# Manual connector (12 cases) — in-memory, no HTTP seam needed
# ===========================================================================


def test_manual_add_and_list():
    conn = ManualConnector()
    conn.add_challenge({"id": "m1", "name": "Alpha", "category": "Web", "value": 100, "solved": True})
    conn.add_challenge({"id": "m2", "name": "Beta", "category": "Crypto", "value": 50, "solved": False})
    summaries = conn.list_challenges()
    assert summaries[0] == ChallengeSummary(id="m1", name="Alpha", category="Web", value=100, solved=True)
    assert summaries[1].solved is False


def test_manual_get_challenge_detail():
    conn = ManualConnector()
    conn.add_challenge({
        "id": 1, "name": "Alpha", "category": "Web", "value": 100,
        "description": "desc", "connection_info": "nc x 1",
        "files": ["a.txt"], "tags": ["easy"], "hints": ["hint"],
    })
    chal = conn.get_challenge(1)
    assert chal.name == "Alpha"
    assert chal.files == ["a.txt"]
    assert chal.tags == ["easy"]
    assert chal.hints == ["hint"]
    assert chal.connection_info == "nc x 1"


def test_manual_missing_optional_metadata():
    conn = ManualConnector()
    conn.add_challenge({"id": "bare", "name": "Bare"})
    chal = conn.get_challenge("bare")
    assert chal.category == ""
    assert chal.value is None
    assert chal.description == ""
    assert chal.connection_info == ""
    assert chal.files == [] and chal.tags == [] and chal.hints == []
    summary = conn.list_challenges()[0]
    assert summary.value is None and summary.solved is False


def test_manual_download_files_empty(tmp_path):
    conn = ManualConnector()
    assert conn.download_files(SimpleNamespace(files=["a.txt"]), tmp_path) == []


def test_manual_solved_ids_empty():
    conn = ManualConnector()
    conn.add_challenge({"id": 1, "solved": True})
    assert conn.solved_ids() == set()


def test_manual_authenticate_noop():
    conn = ManualConnector()
    assert conn.authenticate("ignored", "ignored", "ignored") is None


def test_manual_submit_flag_contract():
    assert ManualConnector().submit_flag(1, "flag{}") == SubmitResult(False, "Manual mode: check flag locally")


def test_manual_get_missing_raises_keyerror():
    conn = ManualConnector()
    with pytest.raises(KeyError) as exc_info:
        conn.get_challenge("missing")
    assert "missing" in str(exc_info.value)


def test_manual_duplicate_ids_first_wins():
    conn = ManualConnector()
    conn.add_challenge({"id": 1, "name": "First"})
    conn.add_challenge({"id": 1, "name": "Second"})
    assert conn.get_challenge(1).name == "First"
    assert len(conn.list_challenges()) == 2


def test_manual_value_type_coercion():
    conn = ManualConnector()
    conn.add_challenge({"id": 2, "name": "X", "value": "100"})
    assert conn.list_challenges()[0].value is None
    assert conn.get_challenge(2).value is None


def test_manual_canary_absent_from_logs_and_errors(caplog):
    conn = ManualConnector()
    conn.add_challenge({"id": "x", "name": CANARY})
    with pytest.raises(KeyError) as exc_info:
        conn.get_challenge("missing")
    assert_no_canary(caplog, exc_info.value)
    assert conn.get_challenge("x").name == CANARY


def test_manual_registry_lookup():
    assert isinstance(get_connector("manual"), ManualConnector)
