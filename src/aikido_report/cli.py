"""Command line entry point: ``aikido-report``."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

from . import __version__
from .client import DEFAULT_BASE_URL, AikidoClient, AikidoError
from .model import SEVERITIES, ImageSpec
from .pipeline import ReportOptions, build_report
from .render import DEFAULT_BRAND_COLOR, render_csv, render_html, render_json

STATUS_CHOICES = ("open", "all", "ignored", "snoozed", "closed")

EPILOG = """\
credentials (environment variables, never pass secrets as arguments):
  AIKIDO_CLIENT_ID / AIKIDO_CLIENT_SECRET   OAuth client from Aikido: Settings -> API
  AIKIDO_TOKEN                               alternatively, a pre-issued bearer token
  AIKIDO_BASE_URL                            region base URL (default {DEFAULT_BASE_URL})

examples:
  aikido-report --demo -o sample.html
  aikido-report -i ghcr.io/acme/api:2.4.0 -i ghcr.io/acme/worker:2.4.0 \\
      --title "Release 2.4.0" --customer "Globex" --customer-logo globex.png \\
      -o release-2.4.0.html --csv release-2.4.0.csv
  aikido-report --images-file release.txt --severities critical,high --status all
"""


def _severities(value: str) -> tuple[str, ...]:
    items = tuple(s.strip().lower() for s in value.split(",") if s.strip())
    bad = [s for s in items if s not in SEVERITIES]
    if bad:
        raise argparse.ArgumentTypeError(
            f"unknown severity {', '.join(bad)}; choose from {', '.join(SEVERITIES)}"
        )
    return items


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="aikido-report",
        description="Build a branded container vulnerability report from the Aikido public API.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    src = p.add_argument_group("what to report on")
    src.add_argument("-i", "--image", action="append", default=[], metavar="NAME[:TAG]",
                     help="image to include, e.g. ghcr.io/acme/api:2.4.0 (repeatable)")
    src.add_argument("--images-file", type=Path, metavar="PATH",
                     help="file with one image per line (# comments allowed)")
    src.add_argument("--container-id", action="append", default=[], metavar="ID",
                     help="Aikido container repo id to include directly (repeatable)")
    src.add_argument("--demo", action="store_true",
                     help="use built-in sample data instead of calling the API")

    flt = p.add_argument_group("filters")
    flt.add_argument("--status", choices=STATUS_CHOICES, default="open",
                     help="issue status to include (default: open = current exposure)")
    flt.add_argument("--severities", type=_severities, default=(), metavar="LIST",
                     help="comma-separated, e.g. critical,high")
    flt.add_argument("--stale-days", type=int, default=7,
                     help="warn when an image's last scan is older than this (default 7)")
    flt.add_argument("--include-cvss-vector", action="store_true",
                     help="request and show CVSS vectors")
    flt.add_argument("--include-more-info", action="store_true",
                     help="request extended issue details")

    brand = p.add_argument_group("branding")
    brand.add_argument("--title", default="Container Vulnerability Report")
    brand.add_argument("--customer", help="who the report is prepared for")
    brand.add_argument("--prepared-by", help="your name or team")
    brand.add_argument("--customer-logo", type=Path, metavar="PATH",
                       help="PNG/SVG/JPG logo shown on the cover")
    brand.add_argument("--vendor-logo", type=Path, metavar="PATH",
                       help="override the Aikido wordmark with a logo file")
    brand.add_argument("--brand-color", default=DEFAULT_BRAND_COLOR, metavar="HEX",
                       help=f"accent colour (default {DEFAULT_BRAND_COLOR})")

    out = p.add_argument_group("output")
    out.add_argument("-o", "--output", type=Path, default=Path("aikido-report.html"),
                     help="HTML report path (default aikido-report.html)")
    out.add_argument("--json", type=Path, metavar="PATH", help="also write joined data as JSON")
    out.add_argument("--csv", type=Path, metavar="PATH",
                     help="also write one row per finding with scan evidence as CSV")

    conn = p.add_argument_group("connection")
    conn.add_argument("--env-file", type=Path, metavar="PATH",
                      help="load AIKIDO_* variables from a dotenv file (keep it out of git)")
    conn.add_argument("--base-url", default=None,
                      help=f"API base URL (default $AIKIDO_BASE_URL or {DEFAULT_BASE_URL})")
    conn.add_argument("--timeout", type=float, default=60.0)
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def load_env_file(path: Path) -> None:
    """Minimal dotenv loader: KEY=VALUE lines; existing environment variables win."""
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().removeprefix("export ").strip()
        value = value.strip().strip('"').strip("'")
        if key.startswith("AIKIDO_"):
            os.environ.setdefault(key, value)


def _read_images_file(path: Path) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return [ln.split("#", 1)[0].strip() for ln in lines if ln.split("#", 1)[0].strip()]


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(levelname)s %(message)s")

    if args.env_file:
        try:
            load_env_file(args.env_file)
        except OSError as exc:
            parser.error(f"cannot read --env-file: {exc}")
    base_url = args.base_url or os.environ.get("AIKIDO_BASE_URL") or DEFAULT_BASE_URL

    raw_images = list(args.image)
    if args.images_file:
        raw_images += _read_images_file(args.images_file)

    if args.demo:
        from .demo import DEFAULT_IMAGES, DemoClient

        client = DemoClient()
        raw_images = raw_images or DEFAULT_IMAGES
    else:
        if not raw_images and not args.container_id:
            parser.error("give at least one --image, --images-file or --container-id (or --demo)")
        try:
            client = AikidoClient(
                client_id=os.environ.get("AIKIDO_CLIENT_ID"),
                client_secret=os.environ.get("AIKIDO_CLIENT_SECRET"),
                token=os.environ.get("AIKIDO_TOKEN"),
                base_url=base_url,
                timeout=args.timeout,
            )
        except AikidoError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    try:
        specs = [ImageSpec.parse(s) for s in raw_images]
    except ValueError as exc:
        parser.error(str(exc))

    options = ReportOptions(
        title=args.title,
        customer=args.customer,
        prepared_by=args.prepared_by,
        status=args.status,
        severities=args.severities,
        stale_days=args.stale_days,
        include_cvss_vector=args.include_cvss_vector,
        include_more_info=args.include_more_info,
        demo=args.demo,
    )

    try:
        report = build_report(client, specs, options, container_ids=args.container_id)
        html = render_html(
            report,
            customer_logo=args.customer_logo,
            vendor_logo=args.vendor_logo,
            brand_color=args.brand_color,
        )
    except (AikidoError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    args.output.write_text(html, encoding="utf-8")
    written = [args.output]
    if args.json:
        args.json.write_text(render_json(report), encoding="utf-8")
        written.append(args.json)
    if args.csv:
        args.csv.write_text(render_csv(report), encoding="utf-8", newline="")
        written.append(args.csv)

    open_counts = report.counts("open")
    summary = ", ".join(f"{open_counts[s]} {s}" for s in SEVERITIES)
    print(f"{len(report.images)} image(s), {report.open_total} open findings ({summary})")
    for img in report.images_with_warnings:
        for w in img.warnings:
            print(f"  warning: {img.label}: {w}", file=sys.stderr)
    for path in written:
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
