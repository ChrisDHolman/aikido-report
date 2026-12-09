# aikido-report

Generate a clean, branded **container vulnerability report** from your [Aikido Security](https://www.aikido.dev) account, for a release, a customer or an audit.

Give it a list of images (for example everything in a release) and it will:

1. **Resolve each image** to its Aikido container repo and record the scan evidence: last scanned time, the tag and digest that were actually scanned, and whether the repo is active.
2. **Export the CVEs** for all of them through the issues export API. It batches 15 containers per call and paginates automatically.
3. **Join the two** and render a single HTML report you can print to PDF, plus optional CSV/JSON. You no longer need to build this in a spreadsheet by hand.

It also flags evidence problems that a reviewer would otherwise miss:

- the **scanned tag differs** from the tag you asked about
- the **scan is stale** (older than `--stale-days`)
- the image was **not found** or its container repo is **inactive**

> Each user runs the tool with **their own** Aikido API credentials. Nothing is sent anywhere except the Aikido API.

## Quick start

```bash
pip install git+https://github.com/ChrisDHolman/aikido-report   # or: pip install -e . from a clone

# Preview with built-in sample data, no account needed
aikido-report --demo -o sample.html
```

Open `sample.html` in a browser and use **Print → Save as PDF** to get a PDF (A4 print styles are built in).

## Credentials

In Aikido, go to **Settings → API**, create an API client and copy its client ID and secret. Then:

```bash
export AIKIDO_CLIENT_ID=...
export AIKIDO_CLIENT_SECRET=...
# PowerShell:  $env:AIKIDO_CLIENT_ID="..."; $env:AIKIDO_CLIENT_SECRET="..."
```

Or put them in a `.env` file (already git-ignored) and pass `--env-file .env`. Only `AIKIDO_*` keys are read, and variables already set in the environment take precedence.

The tool exchanges these for a short-lived OAuth token (`POST /api/oauth/token`) and refreshes it as needed. You can set `AIKIDO_TOKEN` to an existing bearer token instead. Secrets are read only from the environment, never from command-line flags, so they don't end up in shell history.

If your workspace is hosted in a different Aikido region, set `AIKIDO_BASE_URL` or pass `--base-url`.

**Plan requirement:** filtering the issue export by container ids (`filter_container_repo_ids`) is available on the **Pro and Scale** plans.

## Usage

```bash
# A release made of three images, for a customer, with their logo on the cover
aikido-report \
  -i ghcr.io/acme/api:2.4.0 \
  -i ghcr.io/acme/worker:2.4.0 \
  -i ghcr.io/acme/web:2.4.0 \
  --title "Release 2.4.0 – Security Report" \
  --customer "Globex Corp" --customer-logo globex.png \
  --prepared-by "Acme Security" \
  -o release-2.4.0.html --csv release-2.4.0.csv --json release-2.4.0.json

# Images from a file (one per line, # comments allowed), critical/high only
aikido-report --images-file release.txt --severities critical,high

# Include closed / ignored / snoozed issues for an audit trail
aikido-report --images-file release.txt --status all
```

| Option | Purpose |
| --- | --- |
| `-i, --image NAME[:TAG]` | Image to include (repeatable). Registry prefixes and ports are fine. |
| `--images-file PATH` | One image per line. |
| `--container-id ID` | Include an Aikido container repo by id directly (repeatable). |
| `--status` | `open` (default, current exposure), `all`, `ignored`, `snoozed`, `closed`. |
| `--severities` | e.g. `critical,high`. |
| `--stale-days N` | Warn when the last scan is older than N days (default 7). |
| `--include-cvss-vector` | Fetch and show CVSS vectors. |
| `--title`, `--customer`, `--prepared-by` | Cover page text. |
| `--customer-logo PATH` | Customer logo (PNG/SVG/JPG), embedded in the HTML. |
| `--vendor-logo PATH` | Replace the Aikido wordmark with a logo file. |
| `--brand-color HEX` | Accent colour (default Aikido purple `#6551F3`). |
| `-o`, `--csv`, `--json` | Output paths. The HTML is fully self-contained (no external requests). |

## How findings are counted

The report counts **individual CVE findings per image**, as returned by the issues export. The Aikido UI groups related findings into **issue groups** (roughly one per package to upgrade), so its numbers are smaller. For example, an image with 316 CVE findings may show as 43 groups. The report gives the group count next to each image so the two can be reconciled. Findings that Aikido flags as **actively exploited** get a badge and are listed first.

## How images are matched

`filter_name` is a substring match, and some container repos have an empty `tag` with only `last_scanned_tag` set. The tool therefore asks the API by name and narrows the results itself:

1. Exact name first, then Docker Hub equivalence (`nginx` = `library/nginx`), then a registry-prefix suffix (`ghcr.io/acme/api` matches `acme/api`). For each tier, the tag must equal the repo's `tag` or its `last_scanned_tag`.
2. With no tag given, `latest` (or an empty tag) is preferred.
3. Active repos are preferred over inactive duplicates.
4. If several repos still match, all are included with a warning. Use `--container-id` to pick one.

## What's in the report

- **Cover:** branding, title, customer and logo, generation time, scope.
- **Executive summary:** open findings by severity, unique CVEs, how many have a fix available.
- **Scan evidence warnings:** tag drift, stale or missing scans, inactive repos.
- **Open findings by image:** a stacked severity bar per image.
- **Scan evidence table:** registry, requested tag, scanned tag, digest and scan time for every image.
- **Per-image findings:** severity, CVE (linked to NVD/GHSA), package, installed version, fixed version, Aikido score, status and first seen.
- **Methodology:** the exact API calls and filters used, so the report can be reproduced.

The CSV has one row per finding with the image's scan evidence joined on. Text cells are protected against spreadsheet formula injection.

## API calls used

| Step | Endpoint |
| --- | --- |
| Auth | `POST /api/oauth/token` (client credentials) |
| Find images | `GET /api/public/v1/containers?filter_name=&filter_tag=&filter_status=all&per_page=100` |
| Export CVEs | `GET /api/public/v1/issues/export?filter_container_repo_ids=1,2,…(≤15)&filter_issue_type=docker_container&filter_status=…&format=json` |

The client retries `429`/`5xx` responses with backoff (it honours `Retry-After`) and refreshes the token once on `401`.

## Development

```bash
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
ruff check .
```

Layout:

```
src/aikido_report/
  client.py      Aikido API client (auth, retries, pagination, 15-id batching)
  model.py       ImageSpec, Container, Finding, ImageResult, Report
  pipeline.py    resolve images -> export issues -> join -> evidence warnings
  render.py      HTML (Jinja2), JSON and CSV output
  templates/     report.html.j2: all styling lives here
  demo.py        offline sample data for --demo
  cli.py         argparse entry point
```

## Roadmap

- [ ] Native PDF output (e.g. via Playwright / headless Chromium)
- [ ] Code repository and cloud findings, not just containers
- [ ] Diff between two releases ("new since 2.3.0", "fixed in 2.4.0")
- [ ] SBOM / VEX attachment
- [ ] Theming file (`--theme theme.toml`) for full white-labelling

## Branding note

"Aikido" and the Aikido logo are trademarks of Aikido Security. The default theme uses Aikido's accent colour and the official inverted logo (`src/aikido_report/assets/aikido-logo.png`), embedded in each report. Override it with `--vendor-logo`. Use the official logo only in line with Aikido's brand guidelines. Unless this project is published by Aikido itself, say clearly that it is a community tool.

## License

MIT
