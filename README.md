# OWASP Vulnerability Scanner — Square 1 AI starter

**Part of [Square 1 AI](https://square1-tutor.vercel.app) · Cybersecurity · Project 9.**

✅ **Data included.** The dataset is committed in [`dataset/`](dataset/) and is the **same standardized dataset every learner uses** — so results are comparable. It is 100% synthetic and Square 1-owned (no third-party or personal data). You can also download it as a single file from the project page on Square 1.

🛡️ **Defensive & self-contained.** The core task runs offline on the included synthetic data (or a bundled local app on `127.0.0.1`) — no live targets, cloud, or network needed, and **no answer key ships**. All techniques are for **authorized testing on the provided material only**. The named heavy tool is a **stretch goal**.

MIT licensed — fork it, build on it, put it in your portfolio.

---

# OWASP Vulnerability Scanner — starter

Starter for Square 1 AI **Cybersecurity · Project 9**. Build a web vulnerability scanner that crawls a bundled, deliberately-vulnerable app, detects six OWASP Top 10 issue classes from the responses, and emits a professional findings report — scored on a saved, offline response corpus.

> 🔒 **Authorized use only.** Everything here is a self-contained, offline lab. The bundled `target/app.py` is **deliberately vulnerable** and exists solely as your local scan target. Run it on your own machine, scan **only this app and the provided corpus**, never expose it beyond `127.0.0.1`, and never point the scanner at any website, server, or host you don't own or have written permission to test. Unauthorized scanning is the line between security work and a crime. This is a *defensive* exercise — you learn to find the bug so you can get it fixed.

## Setup
```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## The data
The data ships in `dataset/`: `responses/*.http` — a corpus of 14 saved HTTP responses (status + headers + body) from a fictional target, plus `labels.json`, the planted vulnerability inventory mapped to the OWASP Top 10 (used to **score** your scanner). It's **synthetic, Square 1-owned, free**. The vulnerable responses carry a real, recoverable signal; the clean ones include realistic look-alikes (an escaped-query search page, prose that mentions "SQL", a normal file index, docs that mention `.env`, hardened pages) designed to fool a naive scanner. The planted `.env` "secret" is obviously fake. See `dataset/data_dictionary.md`.

## Your task
Three tests define the contract — they fail until you implement the stubs in `scanner/`:
```bash
pytest -q
```
- `test_load_corpus` — read the saved corpus (manifest + `responses/*.http`) into parsed records with status, headers, and body.
- `test_detect_missing_security_headers` — flag a response missing `Content-Security-Policy` / `Strict-Transport-Security` / `X-Frame-Options`, and pass a fully-hardened response.
- `test_detect_reflected_xss` — flag a parameter reflected **live** into the body (`<script>…`), and **not** flag one that's HTML-escaped (`&lt;script&gt;…`).

Tests run on tiny in-test response strings — **no server needed and the big dataset is never read.** Make them pass, then run the scanner end to end:
```bash
python target/app.py     # serves the deliberately-vulnerable app on http://127.0.0.1:5000
python cli.py --target http://127.0.0.1:5000     # crawl + scan the live local target
python cli.py --corpus dataset                    # crawl + scan the offline corpus, then score
```
1. **Crawl** — from a seed page, follow in-app links, stay on-origin, dedupe, collect each response.
2. **Detect** — run the six detectors over every response (headers + body).
3. **Map & report** — emit a findings report (Markdown + JSON): per finding, the OWASP category, severity, evidence, and remediation.
4. **Measure** — score against `dataset/labels.json` and report **recall** (planted found / total) and **precision** (no false positives on the clean dirt).

Full brief, rubric, and references are on your Square 1 project page. MIT licensed.
