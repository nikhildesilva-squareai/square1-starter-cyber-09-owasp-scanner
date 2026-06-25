"""Contract tests — fail against the starter stubs; make them pass.

These test the pure functions on tiny in-test response strings (and a tiny corpus
written to a temp dir). No server is started and the big dataset is never read.
"""
import json

from scanner import (
    load_corpus,
    parse_response,
    detect_missing_security_headers,
    detect_reflected_xss,
)

# A tiny saved-response string in the same on-the-wire shape as the corpus.
HARDENED = (
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: text/html; charset=utf-8\r\n"
    "Content-Security-Policy: default-src 'self'\r\n"
    "Strict-Transport-Security: max-age=63072000\r\n"
    "X-Frame-Options: DENY\r\n"
    "\r\n"
    "<p>You searched for: &lt;script&gt;alert(1)&lt;/script&gt;</p>"
)

VULNERABLE = (
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: text/html; charset=utf-8\r\n"
    "\r\n"
    "<p>You searched for: <script>alert(1)</script></p>"
)


def test_load_corpus(tmp_path):
    # Build a minimal corpus: labels.json (with a manifest) + one .http file.
    resp_dir = tmp_path / "responses"
    resp_dir.mkdir()
    (resp_dir / "root.http").write_text(HARDENED, encoding="utf-8")
    labels = {
        "manifest": [{"file": "responses/root.http", "path": "/"}],
        "planted": [],
    }
    (tmp_path / "labels.json").write_text(json.dumps(labels), encoding="utf-8")

    records = load_corpus(str(tmp_path))
    assert len(records) == 1
    rec = records[0]
    assert rec["path"] == "/"
    assert rec["status"] == 200
    # body is parsed out and the escaped echo survives as text
    assert "&lt;script&gt;" in rec["body"]


def test_detect_missing_security_headers():
    # Vulnerable response (no CSP/HSTS/X-Frame-Options) -> a finding.
    vuln = parse_response(VULNERABLE)
    finding = detect_missing_security_headers(vuln)
    assert finding is not None
    # Fully-hardened response -> no finding.
    hardened = parse_response(HARDENED)
    assert detect_missing_security_headers(hardened) is None


def test_detect_reflected_xss():
    # Live, unescaped <script> reflected into the body -> a finding.
    vuln = parse_response(VULNERABLE)
    assert detect_reflected_xss(vuln) is not None
    # HTML-escaped echo is inert -> no finding (precision matters).
    hardened = parse_response(HARDENED)
    assert detect_reflected_xss(hardened) is None
