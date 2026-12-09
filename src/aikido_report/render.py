"""Render a Report as branded HTML, plus machine-readable JSON and CSV."""

from __future__ import annotations

import base64
import csv
import io
import json
import mimetypes
import re
from datetime import datetime
from importlib import resources
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader

from .model import SEVERITIES, Report

DEFAULT_BRAND_COLOR = "#6551F3"
_HEX_COLOR = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")


def _fmt_dt(value: datetime | None, fmt: str = "%d %b %Y %H:%M UTC") -> str:
    return value.strftime(fmt) if value else "—"


def _short_digest(value: str | None, length: int = 19) -> str:
    if not value:
        return "—"
    return value if len(value) <= length else value[:length] + "…"


def file_to_data_uri(path: str | Path) -> str:
    p = Path(path)
    mime = mimetypes.guess_type(p.name)[0] or "application/octet-stream"
    if not mime.startswith("image/"):
        raise ValueError(f"{p} does not look like an image file")
    return f"data:{mime};base64,{base64.b64encode(p.read_bytes()).decode('ascii')}"


def bundled_vendor_logo() -> str | None:
    """Embed the bundled Aikido logo (assets/aikido-logo.svg or .png) if present."""
    assets = resources.files("aikido_report").joinpath("assets")
    for filename, mime in (("aikido-logo.svg", "image/svg+xml"), ("aikido-logo.png", "image/png")):
        asset = assets.joinpath(filename)
        if asset.is_file():
            return f"data:{mime};base64," + base64.b64encode(asset.read_bytes()).decode("ascii")
    return None


def _env() -> Environment:
    env = Environment(
        loader=PackageLoader("aikido_report", "templates"),
        autoescape=True,  # only HTML templates live here
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["dt"] = _fmt_dt
    env.filters["digest"] = _short_digest
    return env


def render_html(
    report: Report,
    *,
    customer_logo: str | Path | None = None,
    vendor_logo: str | Path | None = None,
    brand_color: str = DEFAULT_BRAND_COLOR,
) -> str:
    if not _HEX_COLOR.match(brand_color):
        raise ValueError(f"--brand-color must be a hex colour like #6551F3, got {brand_color!r}")
    template = _env().get_template("report.html.j2")
    return template.render(
        r=report,
        severities=SEVERITIES,
        customer_logo=file_to_data_uri(customer_logo) if customer_logo else None,
        vendor_logo=file_to_data_uri(vendor_logo) if vendor_logo else bundled_vendor_logo(),
        brand_color=brand_color,
    )


# --------------------------------------------------------------------------- JSON / CSV


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def report_to_dict(report: Report) -> dict[str, Any]:
    return {
        "title": report.title,
        "customer": report.customer,
        "prepared_by": report.prepared_by,
        "generated_at": _iso(report.generated_at),
        "tool_version": report.tool_version,
        "filters": {
            "status": report.status_filter,
            "severities": list(report.severity_filter) or None,
            "stale_days": report.stale_days,
        },
        "summary": {
            "open_by_severity": report.counts("open"),
            "by_status": report.status_counts,
            "unique_open_cves": report.unique_cves,
            "open_with_fix": report.fixable_open,
            "open_actively_exploited": report.exploited_open,
            "open_issue_groups": report.open_groups,
        },
        "notes": report.notes,
        "images": [
            {
                "requested": str(img.spec),
                "container": None
                if img.container is None
                else {
                    "id": img.container.id,
                    "name": img.container.name,
                    "tag": img.container.tag,
                    "registry": img.container.registry,
                    "last_scanned_at": _iso(img.container.last_scanned_at),
                    "last_scanned_tag": img.container.last_scanned_tag,
                    "last_scanned_digest": img.container.last_scanned_digest,
                    "is_active": img.container.is_active,
                },
                "warnings": img.warnings,
                "open_by_severity": img.counts("open"),
                "open_issue_groups": img.group_count("open"),
                "findings": [
                    {
                        "id": f.id,
                        "cve": f.cve,
                        "title": f.title,
                        "package": f.package,
                        "installed_version": f.installed_version,
                        "fixed_version": f.fixed_version,
                        "severity": f.severity,
                        "score": f.score,
                        "status": f.status,
                        "first_detected": _iso(f.first_detected),
                        "remediate_by": _iso(f.remediate_by),
                        "cvss_vector": f.cvss_vector,
                        "exploitability": f.exploitability,
                        "group_id": f.group_id,
                    }
                    for f in img.sorted_findings
                ],
            }
            for img in report.images
        ],
    }


def render_json(report: Report) -> str:
    return json.dumps(report_to_dict(report), indent=2, default=str)


CSV_COLUMNS = [
    "requested_image",
    "container_id",
    "container_name",
    "registry",
    "tag",
    "last_scanned_tag",
    "last_scanned_digest",
    "last_scanned_at",
    "is_active",
    "cve",
    "package",
    "installed_version",
    "fixed_version",
    "severity",
    "score",
    "status",
    "first_detected",
    "remediate_by",
    "exploitability",
    "title",
]


def render_csv(report: Report) -> str:
    """One row per finding with the container's scan evidence joined on."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    for img in report.images:
        c = img.container
        evidence = {
            "requested_image": str(img.spec),
            "container_id": c.id if c else "",
            "container_name": c.name if c else "",
            "registry": (c.registry or "") if c else "",
            "tag": (c.tag or "") if c else "",
            "last_scanned_tag": (c.last_scanned_tag or "") if c else "",
            "last_scanned_digest": (c.last_scanned_digest or "") if c else "",
            "last_scanned_at": _iso(c.last_scanned_at) or "" if c else "",
            "is_active": "" if not c or c.is_active is None else str(c.is_active).lower(),
        }
        if not img.findings:
            writer.writerow(_sanitize_row(evidence))
            continue
        for f in img.sorted_findings:
            writer.writerow(_sanitize_row(
                {
                    **evidence,
                    "cve": f.cve or "",
                    "package": f.package or "",
                    "installed_version": f.installed_version or "",
                    "fixed_version": f.fixed_version or "",
                    "severity": f.severity,
                    "score": "" if f.score is None else f.score,
                    "status": f.status,
                    "first_detected": _iso(f.first_detected) or "",
                    "remediate_by": _iso(f.remediate_by) or "",
                    "exploitability": f.exploitability or "",
                    "title": f.title or "",
                }
            ))
    return buf.getvalue()


_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _sanitize_row(row: dict[str, Any]) -> dict[str, Any]:
    """Neutralise spreadsheet formula injection in any text cell (CWE-1236)."""
    return {
        k: "'" + v if isinstance(v, str) and v.startswith(_FORMULA_PREFIXES) else v
        for k, v in row.items()
    }
