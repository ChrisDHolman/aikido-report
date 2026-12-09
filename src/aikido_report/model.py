"""Report data model: image specs, normalised findings and the joined report."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
STATUSES = ("open", "snoozed", "ignored", "closed")


# --------------------------------------------------------------------------- helpers


def parse_timestamp(value: Any) -> datetime | None:
    """Parse unix seconds/millis or ISO-8601 into an aware UTC datetime."""
    if value in (None, "", 0, "0"):
        return None
    if isinstance(value, str):
        text = value.strip()
        if text.lstrip("-").isdigit():
            return parse_timestamp(int(text))
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        if value <= 0:  # Aikido uses -1 for "never scanned"
            return None
        seconds = value / 1000 if value > 1e12 else value
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    return None


def _first(data: dict, *keys: str, default: Any = None) -> Any:
    for key in keys:
        value = data.get(key)
        if value not in (None, "", []):
            return value
    return default


def severity_from_score(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 90:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


# --------------------------------------------------------------------------- image spec


@dataclass(frozen=True)
class ImageSpec:
    """An image the user asked about, e.g. ``ghcr.io/acme/api:1.4.2``."""

    name: str
    tag: str | None = None

    @classmethod
    def parse(cls, text: str) -> ImageSpec:
        ref = text.strip()
        if not ref:
            raise ValueError("Empty image reference")
        ref = ref.split("@", 1)[0]  # digests are not filterable; match on name/tag only
        slash, colon = ref.rfind("/"), ref.rfind(":")
        if colon > slash:  # a colon after the last slash is a tag, not a registry port
            name, tag = ref[:colon], ref[colon + 1 :] or None
        else:
            name, tag = ref, None
        return cls(name=name, tag=tag)

    @property
    def short_name(self) -> str:
        return self.name.rsplit("/", 1)[-1]

    def __str__(self) -> str:
        return f"{self.name}:{self.tag}" if self.tag else self.name


# --------------------------------------------------------------------------- findings


@dataclass
class Finding:
    id: Any
    cve: str | None
    title: str | None
    package: str | None
    installed_version: str | None
    fixed_version: str | None
    severity: str
    score: float | None
    status: str
    first_detected: datetime | None
    remediate_by: datetime | None
    container_id: Any
    container_name: str | None
    cvss_vector: str | None = None
    more_info: str | None = None
    exploitability: str | None = None
    group_id: Any = None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_api(cls, data: dict) -> Finding:
        score_raw = _first(data, "severity_score", "score")
        try:
            score = float(score_raw) if score_raw is not None else None
        except (TypeError, ValueError):
            score = None
        severity = str(_first(data, "severity", default="")).lower() or severity_from_score(score)
        fixed = _first(data, "patched_versions", "fixed_version", "fixed_versions")
        if isinstance(fixed, (list, tuple)):
            fixed = ", ".join(str(v).strip() for v in fixed if str(v).strip()) or None
        return cls(
            id=data.get("id"),
            cve=_first(data, "cve_id", "cve", "vulnerability_id"),
            title=_first(data, "rule", "title", "summary"),
            package=_first(data, "affected_package", "package_name", "package"),
            installed_version=_first(data, "installed_version", "current_version"),
            fixed_version=fixed,
            severity=severity,
            score=score,
            status=str(_first(data, "status", default="open")).lower(),
            first_detected=parse_timestamp(_first(data, "first_detected_at", "created_at")),
            remediate_by=parse_timestamp(_first(data, "sla_remediate_by")),
            container_id=_first(data, "container_repo_id", "container_id"),
            container_name=_first(data, "container_repo_name", "container_name"),
            cvss_vector=_first(data, "cvss_vector", "cvss"),
            more_info=_first(data, "more_info", "description"),
            exploitability=_first(data, "exploitability"),
            group_id=data.get("group_id"),
            raw=data,
        )

    @property
    def sort_key(self) -> tuple:
        return (
            not self.actively_exploited,
            SEVERITY_RANK.get(self.severity, len(SEVERITIES)),
            -(self.score or 0),
            self.package or "",
            self.cve or "",
        )

    @property
    def actively_exploited(self) -> bool:
        return (self.exploitability or "").lower() == "actively_exploited"

    @property
    def advisory_url(self) -> str | None:
        if not self.cve:
            return None
        if self.cve.upper().startswith("CVE-"):
            return f"https://nvd.nist.gov/vuln/detail/{self.cve.upper()}"
        if self.cve.upper().startswith("GHSA-"):
            return f"https://github.com/advisories/{self.cve}"
        return None


# --------------------------------------------------------------------------- containers


@dataclass
class Container:
    """One Aikido container repo row: the scan evidence for an image."""

    id: Any
    name: str
    tag: str | None
    registry: str | None
    last_scanned_at: datetime | None
    last_scanned_tag: str | None
    last_scanned_digest: str | None
    is_active: bool | None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_api(cls, data: dict) -> Container:
        active = data.get("is_active")
        return cls(
            id=data.get("id"),
            name=str(_first(data, "name", default="")),
            tag=_first(data, "tag"),
            registry=_first(data, "registry_name", "registry"),
            last_scanned_at=parse_timestamp(data.get("last_scanned_at")),
            last_scanned_tag=_first(data, "last_scanned_tag"),
            last_scanned_digest=_first(data, "last_scanned_digest"),
            is_active=None if active is None else bool(active),
            raw=data,
        )


@dataclass
class ImageResult:
    spec: ImageSpec
    container: Container | None
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        if self.container:
            c = self.container
            tag = self.spec.tag or c.tag or c.last_scanned_tag
            return f"{c.name}:{tag}" if tag else c.name
        return str(self.spec)

    @property
    def anchor(self) -> str:
        cid = self.container.id if self.container else "missing"
        return f"image-{cid}"

    def counts(self, status: str | None = "open") -> dict[str, int]:
        c = Counter(f.severity for f in self.findings if status is None or f.status == status)
        return {s: c.get(s, 0) for s in SEVERITIES}

    def group_count(self, status: str | None = "open") -> int:
        """Aikido issue groups (roughly one per package to upgrade), as the UI counts them."""
        return len({
            f.group_id
            for f in self.findings
            if f.group_id is not None and (status is None or f.status == status)
        })

    @property
    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: f.sort_key)

    def evaluate(self, now: datetime, stale_days: int) -> None:
        """Attach evidence warnings (tag drift, stale or missing scans, inactive repo)."""
        c = self.container
        if c is None:
            self.warnings.append("Image not found in Aikido; no scan evidence available.")
            return
        if self.spec.tag and c.last_scanned_tag and c.last_scanned_tag != self.spec.tag:
            self.warnings.append(
                f"Last scanned tag '{c.last_scanned_tag}' differs from requested tag "
                f"'{self.spec.tag}'."
            )
        if c.last_scanned_at is None:
            self.warnings.append("No scan recorded for this image.")
        elif now - c.last_scanned_at > timedelta(days=stale_days):
            age = (now - c.last_scanned_at).days
            self.warnings.append(f"Last scan is {age} days old (threshold {stale_days}).")
        if c.is_active is False:
            self.warnings.append("Container repo is inactive in Aikido.")


# --------------------------------------------------------------------------- report


@dataclass
class Report:
    title: str
    images: list[ImageResult]
    generated_at: datetime
    customer: str | None = None
    prepared_by: str | None = None
    status_filter: str = "open"
    severity_filter: tuple[str, ...] = ()
    stale_days: int = 7
    base_url: str = ""
    tool_version: str = ""
    demo: bool = False
    notes: list[str] = field(default_factory=list)

    @property
    def severities_in_scope(self) -> tuple[str, ...]:
        return self.severity_filter or SEVERITIES

    @property
    def findings(self) -> list[Finding]:
        return [f for img in self.images for f in img.findings]

    def counts(self, status: str | None = "open") -> dict[str, int]:
        total: Counter[str] = Counter()
        for img in self.images:
            total.update(img.counts(status))
        return {s: total.get(s, 0) for s in SEVERITIES}

    @property
    def status_counts(self) -> dict[str, int]:
        c = Counter(f.status for f in self.findings)
        ordered = {s: c.pop(s, 0) for s in STATUSES}
        ordered.update(c)
        return ordered

    @property
    def open_total(self) -> int:
        return sum(self.counts("open").values())

    @property
    def unique_cves(self) -> int:
        return len({f.cve for f in self.findings if f.cve and f.status == "open"})

    @property
    def open_groups(self) -> int:
        return sum(img.group_count("open") for img in self.images)

    @property
    def exploited_open(self) -> int:
        return sum(1 for f in self.findings if f.status == "open" and f.actively_exploited)

    @property
    def fixable_open(self) -> int:
        return sum(1 for f in self.findings if f.status == "open" and f.fixed_version)

    @property
    def images_with_warnings(self) -> list[ImageResult]:
        return [img for img in self.images if img.warnings]

    @property
    def max_image_open(self) -> int:
        return max((sum(img.counts().values()) for img in self.images), default=0)
