"""Thin client for the Aikido public API (https://apidocs.aikido.dev).

Only the endpoints the report needs are wrapped:

* ``POST /api/oauth/token``             client-credentials token exchange
* ``GET  /api/public/v1/containers``    container (image) lookup, used as scan evidence
* ``GET  /api/public/v1/issues/export`` issue export, filtered by container ids
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Sequence
from typing import Any

import requests

from . import __version__

DEFAULT_BASE_URL = "https://app.aikido.dev"
TOKEN_PATH = "/api/oauth/token"
API_PREFIX = "/api/public/v1"

# The issues export accepts at most 15 container ids per call (Pro / Scale plans).
MAX_CONTAINERS_PER_EXPORT = 15
EXPORT_PER_PAGE = 5000
CONTAINERS_PER_PAGE = 100
MAX_PAGES = 1000  # hard stop so a misbehaving API can never loop us forever

RETRY_STATUSES = {429, 500, 502, 503, 504}


class AikidoError(Exception):
    """Any failure talking to the Aikido API."""


class AikidoAuthError(AikidoError):
    """Missing or rejected credentials."""


def _extract_list(payload: Any, keys: Sequence[str]) -> list[dict]:
    """Accept either a bare JSON array or an object wrapping one."""
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in keys:
            value = payload.get(key)
            if isinstance(value, list):
                return value
    raise AikidoError(f"Unexpected response shape from Aikido API: {type(payload).__name__}")


def chunked(items: Sequence[Any], size: int) -> Iterable[Sequence[Any]]:
    for start in range(0, len(items), size):
        yield items[start : start + size]


class AikidoClient:
    """Authenticated access to the Aikido public API.

    Supply either ``client_id`` + ``client_secret`` (preferred; the token is fetched and
    refreshed automatically) or a pre-issued bearer ``token``.
    """

    def __init__(
        self,
        *,
        client_id: str | None = None,
        client_secret: str | None = None,
        token: str | None = None,
        base_url: str = DEFAULT_BASE_URL,
        session: requests.Session | None = None,
        timeout: float = 60.0,
        max_retries: int = 3,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if not token and not (client_id and client_secret):
            raise AikidoAuthError(
                "No Aikido credentials supplied. Set AIKIDO_CLIENT_ID and AIKIDO_CLIENT_SECRET "
                "(create them under Settings -> API in Aikido) or AIKIDO_TOKEN."
            )
        self._client_id = client_id
        self._client_secret = client_secret
        self._access_token = token
        self._expires_at: float | None = None
        self._can_refresh = bool(client_id and client_secret)
        self.base_url = base_url.rstrip("/")
        self.session = session or requests.Session()
        self.session.headers.update(
            {"User-Agent": f"aikido-report/{__version__}", "Accept": "application/json"}
        )
        self.timeout = timeout
        self.max_retries = max_retries
        self._sleep = sleep

    # ------------------------------------------------------------------ transport

    def _request(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        last_exc: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                resp = self.session.request(method, url, timeout=self.timeout, **kwargs)
            except requests.RequestException as exc:  # network-level failure
                last_exc = exc
                if attempt == self.max_retries:
                    break
                self._sleep(2**attempt)
                continue
            if resp.status_code in RETRY_STATUSES and attempt < self.max_retries:
                self._sleep(self._retry_delay(resp, attempt))
                continue
            return resp
        raise AikidoError(f"Request to {url} failed: {last_exc}")

    @staticmethod
    def _retry_delay(resp: requests.Response, attempt: int) -> float:
        header = resp.headers.get("Retry-After") if resp.headers else None
        if header:
            try:
                return min(float(header), 60.0)
            except ValueError:
                pass
        return float(2**attempt)

    def _ensure_token(self) -> str:
        fresh = self._expires_at is None or time.time() < self._expires_at - 30
        if self._access_token and fresh:
            return self._access_token
        if not self._can_refresh:
            if self._access_token:
                return self._access_token
            raise AikidoAuthError("Access token expired and no client credentials to refresh it.")

        resp = self._request(
            "POST",
            f"{self.base_url}{TOKEN_PATH}",
            auth=(self._client_id, self._client_secret),
            json={"grant_type": "client_credentials"},
        )
        if resp.status_code in (400, 401, 403):
            raise AikidoAuthError(
                f"Aikido rejected the client credentials (HTTP {resp.status_code}). "
                "Check AIKIDO_CLIENT_ID / AIKIDO_CLIENT_SECRET and the region (--base-url)."
            )
        self._raise_for_status(resp)
        body = resp.json()
        token = body.get("access_token")
        if not token:
            raise AikidoAuthError("Token response did not contain an access_token.")
        self._access_token = token
        expires_in = body.get("expires_in")
        self._expires_at = time.time() + float(expires_in) if expires_in else None
        return token

    @staticmethod
    def _raise_for_status(resp: requests.Response) -> None:
        if resp.status_code < 400:
            return
        hint = ""
        if resp.status_code == 401:
            hint = " Check your credentials."
        elif resp.status_code == 403:
            hint = (
                " Your API client may be missing the required scope, or your plan does not "
                "include this endpoint (multi-container issue export needs Pro or Scale)."
            )
        elif resp.status_code == 404:
            hint = " Endpoint not found; check --base-url for your Aikido region."
        snippet = (resp.text or "")[:300].replace("\n", " ")
        raise AikidoError(f"Aikido API returned HTTP {resp.status_code}.{hint} {snippet}".strip())

    def _get(self, path: str, params: dict[str, Any]) -> Any:
        url = f"{self.base_url}{API_PREFIX}{path}"
        resp: requests.Response | None = None
        for retried_auth in (False, True):
            headers = {"Authorization": f"Bearer {self._ensure_token()}"}
            resp = self._request("GET", url, params=params, headers=headers)
            if resp.status_code == 401 and not retried_auth and self._can_refresh:
                self._access_token = None  # force a fresh token once
                continue
            break
        if resp is None:  # unreachable, but never rely on assert for control flow
            raise AikidoError(f"No response for {path}")
        self._raise_for_status(resp)
        try:
            return resp.json()
        except ValueError as exc:
            raise AikidoError(f"Aikido API returned non-JSON content for {path}.") from exc

    def _paginate(
        self, path: str, params: dict[str, Any], per_page: int, keys: Sequence[str]
    ) -> list[dict]:
        """Walk ``page`` (0-based) until an empty or fully repeated page.

        The API may clamp ``per_page`` (asking for 5 containers returns 20), so a page
        shorter than requested is not proof it was the last one. Rows are de-duplicated
        on ``id`` as a guard against overlapping pages.
        """
        out: list[dict] = []
        seen: set[Any] = set()
        for page in range(MAX_PAGES):
            payload = self._get(path, {**params, "page": page, "per_page": per_page})
            rows = _extract_list(payload, keys)
            new = 0
            for row in rows:
                rid = row.get("id")
                if rid is not None:
                    if rid in seen:
                        continue
                    seen.add(rid)
                out.append(row)
                new += 1
            if not rows or new == 0:
                break
        return out

    # ------------------------------------------------------------------ endpoints

    def list_containers(
        self, *, name: str | None = None, tag: str | None = None, status: str = "all"
    ) -> list[dict]:
        """List container repos. Each row is the scan evidence for an image."""
        params: dict[str, Any] = {"filter_status": status}
        if name:
            params["filter_name"] = name
        if tag:
            params["filter_tag"] = tag
        return self._paginate("/containers", params, CONTAINERS_PER_PAGE, ("containers", "data"))

    def export_issues(
        self,
        container_ids: Sequence[int | str],
        *,
        status: str = "open",
        severities: Sequence[str] | None = None,
        include_cvss_vector: bool = False,
        include_more_info: bool = False,
    ) -> list[dict]:
        """Export container issues for the given ids, batching 15 ids per call."""
        ids = list(dict.fromkeys(str(i) for i in container_ids))  # stable de-dupe
        results: list[dict] = []
        seen: set[Any] = set()
        for batch in chunked(ids, MAX_CONTAINERS_PER_EXPORT):
            params: dict[str, Any] = {
                "filter_container_repo_ids": ",".join(batch),
                "filter_issue_type": "docker_container",
                "filter_status": status,
                "format": "json",
            }
            if severities:
                params["filter_severities"] = ",".join(severities)
            if include_cvss_vector:
                params["include_cvss_vector"] = "true"
            if include_more_info:
                params["include_more_info"] = "true"
            pages = self._paginate("/issues/export", params, EXPORT_PER_PAGE, ("issues", "data"))
            for row in pages:
                rid = row.get("id")
                if rid is not None:
                    if rid in seen:
                        continue
                    seen.add(rid)
                results.append(row)
        return results
