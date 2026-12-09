from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone

import pytest

from aikido_report.demo import DEFAULT_IMAGES, DemoClient
from aikido_report.model import Finding, ImageSpec, parse_timestamp
from aikido_report.pipeline import ReportOptions, build_report
from aikido_report.render import render_csv, render_html, render_json


@pytest.mark.parametrize(
    "ref, name, tag",
    [
        ("nginx", "nginx", None),
        ("nginx:1.27", "nginx", "1.27"),
        ("ghcr.io/acme/api:2.4.0", "ghcr.io/acme/api", "2.4.0"),
        ("registry:5000/acme/api", "registry:5000/acme/api", None),
        ("registry:5000/acme/api:1.0", "registry:5000/acme/api", "1.0"),
        ("acme/api@sha256:abc", "acme/api", None),
    ],
)
def test_image_spec_parse(ref, name, tag):
    spec = ImageSpec.parse(ref)
    assert (spec.name, spec.tag) == (name, tag)


def test_parse_timestamp_variants():
    assert parse_timestamp(1700000000).year == 2023
    assert parse_timestamp(1700000000000).year == 2023
    assert parse_timestamp("2024-05-01T10:00:00Z").tzinfo is not None
    assert parse_timestamp("2024-05-01 10:00:00").tzinfo is not None
    assert parse_timestamp(None) is None
    assert parse_timestamp("garbage") is None


def test_finding_tolerates_missing_fields_and_derives_severity():
    f = Finding.from_api({"id": 1, "severity_score": 95, "patched_versions": ["1.2", "2.0"]})
    assert f.severity == "critical"
    assert f.fixed_version == "1.2, 2.0"
    assert f.status == "open"


def _demo_report(**opts):
    specs = [ImageSpec.parse(s) for s in DEFAULT_IMAGES]
    now = datetime.now(timezone.utc)
    return build_report(DemoClient(), specs, ReportOptions(demo=True, **opts), now=now)


def test_join_and_evidence_warnings():
    report = _demo_report(status="open")
    labels = [img.label for img in report.images]
    assert labels == ["acme/api:2.4.0", "acme/worker:2.4.0", "acme/web:2.4.0"]

    worker = report.images[1]
    assert any("differs from requested tag" in w for w in worker.warnings)
    web = report.images[2]
    assert any("days old" in w for w in web.warnings)
    assert report.images[0].warnings == []

    assert all(f.status == "open" for f in report.findings)
    assert report.counts()["critical"] == 2


def test_status_all_includes_closed_and_ignored():
    report = _demo_report(status="all")
    assert report.status_counts["closed"] == 1
    assert report.status_counts["ignored"] == 1


def test_missing_image_is_reported_not_dropped():
    specs = [ImageSpec.parse("ghcr.io/acme/nope:1.0")]
    report = build_report(DemoClient(), specs, ReportOptions())
    assert report.images[0].container is None
    assert "not found" in report.images[0].warnings[0]
    assert "not found in Aikido" in render_html(report)


def test_html_escapes_untrusted_text():
    report = _demo_report()
    report.images[0].findings[0].title = "<script>alert(1)</script>"
    html = render_html(report, brand_color="#123456")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert "SAMPLE DATA" in html


def test_brand_color_is_validated():
    with pytest.raises(ValueError):
        render_html(_demo_report(), brand_color="red;}</style><script>")


def test_csv_has_evidence_columns_and_blocks_formulas():
    report = _demo_report()
    report.images[0].findings[0].package = "=HYPERLINK(\"http://evil\")"
    rows = list(csv.DictReader(io.StringIO(render_csv(report))))
    assert rows[0]["last_scanned_digest"].startswith("sha256:")
    assert any(r["package"].startswith("'=") for r in rows)


def test_json_roundtrip():
    data = json.loads(render_json(_demo_report()))
    assert data["summary"]["open_by_severity"]["critical"] == 2
    assert len(data["images"]) == 3


def test_bundled_logo_is_embedded():
    html = render_html(_demo_report())
    assert 'alt="Aikido Security"' in html
    assert "data:image/png;base64," in html
