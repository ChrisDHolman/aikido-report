from __future__ import annotations

from aikido_report.cli import main


def test_demo_end_to_end(tmp_path):
    html = tmp_path / "r.html"
    csv_path = tmp_path / "r.csv"
    json_path = tmp_path / "r.json"
    rc = main(["--demo", "-o", str(html), "--csv", str(csv_path), "--json", str(json_path),
               "--customer", "Globex", "--title", "Release 2.4.0"])
    assert rc == 0
    text = html.read_text(encoding="utf-8")
    assert "Release 2.4.0" in text and "Globex" in text
    assert csv_path.stat().st_size > 0 and json_path.stat().st_size > 0


def test_missing_credentials_exit_code(monkeypatch, capsys):
    for var in ("AIKIDO_CLIENT_ID", "AIKIDO_CLIENT_SECRET", "AIKIDO_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    assert main(["-i", "acme/api:1.0"]) == 2
    assert "AIKIDO_CLIENT_ID" in capsys.readouterr().err
