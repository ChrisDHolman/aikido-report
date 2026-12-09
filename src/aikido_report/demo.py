"""Offline sample data so the report can be previewed without an Aikido account.

The output is marked "SAMPLE DATA". CVE ids are real public advisories, but the
package/version pairings and scan metadata are illustrative only.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from typing import Any

_NOW = datetime.now(timezone.utc)


def _ts(days_ago: float) -> int:
    return int((_NOW - timedelta(days=days_ago)).timestamp())


CONTAINERS = [
    {"id": 101, "name": "acme/api", "tag": "2.4.0", "registry_name": "ghcr.io",
     "last_scanned_at": _ts(0.3), "last_scanned_tag": "2.4.0",
     "last_scanned_digest": "sha256:9f2c1e7a4b6d8c0e3f5a7b9d1c3e5f7a9b1d3c5e7f9a1b3c5d7e9f1a3b5c7d9e",
     "is_active": True},
    {"id": 102, "name": "acme/worker", "tag": "2.4.0", "registry_name": "ghcr.io",
     "last_scanned_at": _ts(1.2), "last_scanned_tag": "2.4.0-rc2",
     "last_scanned_digest": "sha256:1a3b5c7d9e1f3a5b7c9d1e3f5a7b9c1d3e5f7a9b1c3d5e7f9a1b3c5d7e9f1a3b",
     "is_active": True},
    {"id": 103, "name": "acme/web", "tag": "2.4.0", "registry_name": "ghcr.io",
     "last_scanned_at": _ts(12), "last_scanned_tag": "2.4.0",
     "last_scanned_digest": "sha256:7e9f1a3b5c7d9e1f3a5b7c9d1e3f5a7b9c1d3e5f7a9b1c3d5e7f9a1b3c5d7e9f",
     "is_active": True},
]

_ISSUES: list[tuple[int, str, str, str, str, str | None, str, int, str, float]] = [
    # container, cve, title, package, installed, fixed, severity, score, status, days ago
    (101, "CVE-2024-6387", "OpenSSH signal handler race condition (regreSSHion)", "openssh-client", "1:9.2p1-2", "1:9.2p1-2+deb12u3", "critical", 92, "open", 40),
    (101, "CVE-2023-44487", "HTTP/2 Rapid Reset denial of service", "libnghttp2-14", "1.52.0-1", "1.52.0-1+deb12u1", "high", 78, "open", 120),
    (101, "CVE-2023-38545", "curl SOCKS5 heap buffer overflow", "libcurl4", "7.88.1-10", "7.88.1-10+deb12u4", "high", 75, "open", 95),
    (101, "CVE-2023-5363", "OpenSSL incorrect cipher key and IV length processing", "libssl3", "3.0.11-1", "3.0.13-1~deb12u1", "high", 72, "open", 80),
    (101, "CVE-2023-29491", "ncurses memory corruption via malformed terminfo", "libncursesw6", "6.4-4", None, "medium", 55, "open", 200),
    (101, "CVE-2022-40897", "setuptools ReDoS in package_index", "setuptools", "65.5.0", "65.5.1", "medium", 48, "ignored", 300),
    (102, "CVE-2024-2961", "glibc iconv ISO-2022-CN-EXT out-of-bounds write", "libc6", "2.36-9", "2.36-9+deb12u7", "high", 80, "open", 30),
    (102, "CVE-2023-4911", "glibc ld.so GLIBC_TUNABLES buffer overflow (Looney Tunables)", "libc6", "2.36-9", "2.36-9+deb12u3", "critical", 91, "open", 90),
    (102, "CVE-2023-45853", "zlib MiniZip integer overflow", "zlib1g", "1:1.2.13.dfsg-1", None, "medium", 52, "open", 150),
    (102, "CVE-2023-44487", "HTTP/2 Rapid Reset denial of service", "libnghttp2-14", "1.52.0-1", "1.52.0-1+deb12u1", "high", 78, "open", 120),
    (103, "CVE-2023-38545", "curl SOCKS5 heap buffer overflow", "libcurl4", "7.88.1-10", "7.88.1-10+deb12u4", "high", 75, "closed", 95),
    (103, "CVE-2023-29491", "ncurses memory corruption via malformed terminfo", "libncursesw6", "6.4-4", None, "low", 30, "open", 200),
]

NAMES = {c["id"]: c["name"] for c in CONTAINERS}

ISSUES = [
    {
        "id": 5000 + i,
        "container_repo_id": cid,
        "container_repo_name": NAMES[cid],
        "cve_id": cve,
        "rule": title,
        "affected_package": pkg,
        "installed_version": inst,
        "patched_versions": [fix] if fix else [],
        "severity": sev,
        "severity_score": score,
        "status": status,
        "first_detected_at": _ts(days),
        "type": "docker_container",
    }
    for i, (cid, cve, title, pkg, inst, fix, sev, score, status, days) in enumerate(_ISSUES)
]

DEFAULT_IMAGES = ["ghcr.io/acme/api:2.4.0", "ghcr.io/acme/worker:2.4.0", "ghcr.io/acme/web:2.4.0"]


class DemoClient:
    base_url = "https://app.aikido.dev"

    def list_containers(
        self, *, name: str | None = None, tag: str | None = None, status: str = "all"
    ) -> list[dict]:
        rows = CONTAINERS
        if name:
            rows = [c for c in rows if name.lower() in c["name"].lower()]
        if tag:
            rows = [c for c in rows if tag in (c["tag"], c["last_scanned_tag"])]
        return rows

    def export_issues(
        self,
        container_ids: Sequence[Any],
        *,
        status: str = "open",
        severities: Sequence[str] | None = None,
        **_: Any,
    ) -> list[dict]:
        ids = {int(i) for i in container_ids}
        rows = [r for r in ISSUES if r["container_repo_id"] in ids]
        if status != "all":
            rows = [r for r in rows if r["status"] == status]
        if severities:
            rows = [r for r in rows if r["severity"] in severities]
        return rows
