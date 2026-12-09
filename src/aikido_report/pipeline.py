"""Resolve images -> export issues -> join. This replaces the manual spreadsheet step."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Protocol

from . import __version__
from .model import Container, Finding, ImageResult, ImageSpec, Report

log = logging.getLogger(__name__)


class IssueSource(Protocol):
    base_url: str

    def list_containers(
        self, *, name: str | None = None, tag: str | None = None, status: str = "all"
    ) -> list[dict]: ...

    def export_issues(
        self,
        container_ids: Sequence[Any],
        *,
        status: str = "open",
        severities: Sequence[str] | None = None,
        include_cvss_vector: bool = False,
        include_more_info: bool = False,
    ) -> list[dict]: ...


@dataclass
class ReportOptions:
    title: str = "Container Vulnerability Report"
    customer: str | None = None
    prepared_by: str | None = None
    status: str = "open"
    severities: tuple[str, ...] = ()
    stale_days: int = 7
    include_cvss_vector: bool = False
    include_more_info: bool = False
    demo: bool = False


def _norm(name: str) -> str:
    """Docker Hub official images appear both as ``nginx`` and ``library/nginx``."""
    n = name.lower()
    for prefix in ("docker.io/", "index.docker.io/"):
        if n.startswith(prefix):
            n = n[len(prefix) :]
    return n[len("library/") :] if n.startswith("library/") else n


def resolve_image(client: IssueSource, spec: ImageSpec) -> tuple[list[Container], list[str]]:
    """Find the Aikido container rows for one requested image.

    ``filter_name`` is a substring match and container rows may have an empty ``tag``
    with only ``last_scanned_tag`` set, so the server is asked by name only and the
    narrowing (exact name, then tag, then active) happens here.
    """
    rows = client.list_containers(name=spec.short_name, status="all")
    candidates = [Container.from_api(r) for r in rows]
    warnings: list[str] = []
    wanted = spec.name.lower()

    # 1. Name tiers, tried in order: exact, Docker Hub "library/" equivalence, then a
    #    registry-prefix suffix (ghcr.io/acme/api vs acme/api). Within each tier, the tag
    #    must match the repo's configured tag or the tag it last scanned; the first tier
    #    with a match wins, so "nginx:1.25.3" can fall through to "library/nginx".
    def tag_ok(c: Container) -> bool:
        return not spec.tag or spec.tag in (c.tag, c.last_scanned_tag)

    tiers = (
        lambda c: c.name.lower() == wanted,
        lambda c: _norm(c.name) == _norm(wanted),
        lambda c: wanted.endswith("/" + c.name.lower()) or c.name.lower().endswith("/" + wanted),
    )
    containers: list[Container] = []
    for name_ok in tiers:
        containers = [c for c in candidates if name_ok(c) and tag_ok(c)]
        if containers:
            break

    # 2. Untagged request matching several tags: prefer the default ("latest") tag.
    if not spec.tag and len(containers) > 1:
        default = [c for c in containers if (c.tag or "latest") == "latest"]
        if default:
            containers = default

    # 3. Prefer active repos over inactive duplicates (e.g. the same image in a cluster).
    active = [c for c in containers if c.is_active is not False]
    if active:
        containers = active

    if len(containers) > 1:
        ids = ", ".join(f"#{c.id}" for c in containers)
        warnings.append(
            f"'{spec}' matched {len(containers)} container repos in Aikido ({ids}); "
            "all are included. Use --container-id to pick one."
        )
    return containers, warnings


def build_report(
    client: IssueSource,
    specs: Sequence[ImageSpec],
    options: ReportOptions,
    container_ids: Sequence[Any] = (),
    now: datetime | None = None,
) -> Report:
    now = now or datetime.now(timezone.utc)
    images: list[ImageResult] = []

    for spec in specs:
        containers, warnings = resolve_image(client, spec)
        if not containers:
            images.append(ImageResult(spec=spec, container=None))
        for i, c in enumerate(containers):
            # Attach spec-level warnings once, not to every matching repo.
            images.append(
                ImageResult(spec=spec, container=c, warnings=list(warnings) if i == 0 else [])
            )
        log.info("Resolved %s -> %d container repo(s)", spec, len(containers))

    if container_ids:
        wanted = {str(i) for i in container_ids}
        by_id = {str(r.get("id")): r for r in client.list_containers(status="all")}
        for cid in wanted:
            row = by_id.get(cid)
            if row is None:
                images.append(
                    ImageResult(
                        spec=ImageSpec(name=f"container #{cid}"),
                        container=None,
                    )
                )
                continue
            c = Container.from_api(row)
            images.append(ImageResult(spec=ImageSpec(name=c.name, tag=c.tag), container=c))

    # De-duplicate images that resolved to the same container repo.
    unique: dict[Any, ImageResult] = {}
    ordered: list[ImageResult] = []
    for img in images:
        key = img.container.id if img.container else ("missing", str(img.spec))
        if key in unique:
            unique[key].warnings.extend(w for w in img.warnings if w not in unique[key].warnings)
            continue
        unique[key] = img
        ordered.append(img)

    ids = [img.container.id for img in ordered if img.container]
    raw_issues = (
        client.export_issues(
            ids,
            status=options.status,
            severities=options.severities or None,
            include_cvss_vector=options.include_cvss_vector,
            include_more_info=options.include_more_info,
        )
        if ids
        else []
    )

    by_id = {str(img.container.id): img for img in ordered if img.container}
    by_name = {img.container.name: img for img in ordered if img.container}
    unmatched = 0
    for raw in raw_issues:
        finding = Finding.from_api(raw)
        target = by_id.get(str(finding.container_id)) or by_name.get(finding.container_name or "")
        if target is None:
            unmatched += 1
            continue
        target.findings.append(finding)

    for img in ordered:
        img.evaluate(now, options.stale_days)

    notes = []
    if unmatched:
        notes.append(f"{unmatched} exported issue(s) could not be matched to a requested image.")

    return Report(
        title=options.title,
        images=ordered,
        generated_at=now,
        customer=options.customer,
        prepared_by=options.prepared_by,
        status_filter=options.status,
        severity_filter=options.severities,
        stale_days=options.stale_days,
        base_url=client.base_url,
        tool_version=__version__,
        demo=options.demo,
        notes=notes,
    )
