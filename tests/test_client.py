from __future__ import annotations

from typing import Any

import pytest

from aikido_report.client import AikidoAuthError, AikidoClient, AikidoError


class FakeResponse:
    def __init__(self, status: int = 200, body: Any = None, headers: dict | None = None):
        self.status_code = status
        self._body = body
        self.headers = headers or {}
        self.text = "" if body is None else str(body)

    def json(self) -> Any:
        return self._body


class FakeSession:
    """Records requests and replays queued responses (or calls a handler)."""

    def __init__(self, handler):
        self.handler = handler
        self.calls: list[tuple[str, str, dict]] = []
        self.headers: dict = {}

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return self.handler(method, url, kwargs)


def token_ok(method, url):
    return method == "POST" and url.endswith("/api/oauth/token")


def make_client(handler, **kw) -> tuple[AikidoClient, FakeSession]:
    session = FakeSession(handler)
    client = AikidoClient(
        client_id="id", client_secret="secret", session=session, sleep=lambda _: None, **kw
    )
    return client, session


def test_requires_credentials():
    with pytest.raises(AikidoAuthError):
        AikidoClient()


def test_token_exchange_uses_basic_auth_and_bearer():
    def handler(method, url, kw):
        if token_ok(method, url):
            assert kw["auth"] == ("id", "secret")
            assert kw["json"] == {"grant_type": "client_credentials"}
            return FakeResponse(200, {"access_token": "tok", "expires_in": 3600})
        assert kw["headers"]["Authorization"] == "Bearer tok"
        return FakeResponse(200, [])

    client, session = make_client(handler)
    assert client.list_containers(name="api") == []
    assert sum(1 for c in session.calls if c[0] == "POST") == 1


def test_bad_credentials_raise_auth_error():
    client, _ = make_client(lambda m, u, kw: FakeResponse(401, {"error": "invalid_client"}))
    with pytest.raises(AikidoAuthError):
        client.list_containers()


def test_export_batches_15_ids_and_paginates():
    seen_batches: list[list[str]] = []

    def handler(method, url, kw):
        if token_ok(method, url):
            return FakeResponse(200, {"access_token": "tok"})
        params = kw["params"]
        assert params["filter_issue_type"] == "docker_container"
        assert params["format"] == "json"
        ids = params["filter_container_repo_ids"].split(",")
        if params["page"] == 0:
            seen_batches.append(ids)
            # Pretend each batch has exactly per_page rows on page 0 so we must paginate.
            return FakeResponse(200, [{"id": f"{ids[0]}-{n}"} for n in range(params["per_page"])])
        if params["page"] == 1:
            return FakeResponse(200, [{"id": f"{ids[0]}-tail"}])
        if params["page"] == 2:
            return FakeResponse(200, [])
        raise AssertionError("should stop after an empty page")

    client, _ = make_client(handler)
    import aikido_report.client as mod

    original = mod.EXPORT_PER_PAGE
    mod.EXPORT_PER_PAGE = 3
    try:
        rows = client.export_issues(list(range(1, 33)), status="open")
    finally:
        mod.EXPORT_PER_PAGE = original

    assert [len(b) for b in seen_batches] == [15, 15, 2]
    assert len(rows) == 3 * (3 + 1)


def test_pagination_stops_on_repeated_page():
    def handler(method, url, kw):
        if token_ok(method, url):
            return FakeResponse(200, {"access_token": "tok"})
        return FakeResponse(200, [{"id": n} for n in range(kw["params"]["per_page"])])

    client, session = make_client(handler)
    rows = client.list_containers()
    assert len(rows) == 100
    assert sum(1 for c in session.calls if c[0] == "GET") == 2


def test_pagination_survives_clamped_per_page():
    """Real API: asking for 5 containers returns 20; a short page is not the last page."""
    data = [{"id": n} for n in range(45)]

    def handler(method, url, kw):
        if token_ok(method, url):
            return FakeResponse(200, {"access_token": "tok"})
        page = kw["params"]["page"]
        return FakeResponse(200, data[page * 20 : (page + 1) * 20])

    client, _ = make_client(handler)
    assert len(client.list_containers()) == 45


def test_retries_on_429_then_succeeds():
    state = {"n": 0}

    def handler(method, url, kw):
        if token_ok(method, url):
            return FakeResponse(200, {"access_token": "tok"})
        state["n"] += 1
        if state["n"] == 1:
            return FakeResponse(429, None, {"Retry-After": "1"})
        return FakeResponse(200, {"containers": [{"id": 1, "name": "x"}]})

    client, _ = make_client(handler)
    assert client.list_containers() == [{"id": 1, "name": "x"}]


def test_403_explains_plan_requirement():
    def handler(method, url, kw):
        if token_ok(method, url):
            return FakeResponse(200, {"access_token": "tok"})
        return FakeResponse(403, {"error": "forbidden"})

    client, _ = make_client(handler)
    with pytest.raises(AikidoError, match="Pro or Scale"):
        client.export_issues([1])


def test_static_token_skips_exchange():
    def handler(method, url, kw):
        assert method == "GET"
        assert kw["headers"]["Authorization"] == "Bearer static"
        return FakeResponse(200, [])

    session = FakeSession(handler)
    client = AikidoClient(token="static", session=session, sleep=lambda _: None)
    assert client.list_containers() == []
