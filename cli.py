"""
OWASP Vulnerability Scanner — command-line entry point.

  python cli.py --target http://127.0.0.1:5000   # crawl + scan the LOCAL target
  python cli.py --corpus dataset                  # scan the offline corpus + score

AUTHORIZED USE ONLY. --target must be the bundled local app on 127.0.0.1. The
scanner is for that target and the provided corpus ONLY — never a third-party host.

This wires together the pieces you implement in scanner/: crawl/load_corpus ->
scan_response over every record -> build_report (Markdown + JSON) -> score against
labels.json. The stubs raise NotImplementedError until you fill them in.
"""
from __future__ import annotations

import argparse
import json
import os

from scanner import (
    load_corpus,
    crawl,
    scan_response,
    build_report,
    score,
)

LOCAL_TARGET_PREFIXES = ("http://127.0.0.1", "http://localhost")


def main() -> None:
    ap = argparse.ArgumentParser(description="OWASP Vulnerability Scanner (offline lab)")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--target", help="Base URL of the LOCAL bundled app (127.0.0.1)")
    src.add_argument("--corpus", help="Path to the dataset/ folder (offline corpus)")
    ap.add_argument("--out", default="outputs", help="Where to write the report")
    args = ap.parse_args()

    if args.target and not args.target.startswith(LOCAL_TARGET_PREFIXES):
        ap.error("--target must be the bundled LOCAL app on 127.0.0.1 "
                 "(authorized-use scope). Refusing to scan a non-local host.")

    if args.target:
        records = crawl(args.target)
        labels_path = None
    else:
        records = load_corpus(args.corpus)
        labels_path = os.path.join(args.corpus, "labels.json")

    findings = []
    for rec in records:
        findings.extend(scan_response(rec))

    os.makedirs(args.out, exist_ok=True)
    report_md = build_report(findings)
    with open(os.path.join(args.out, "report.md"), "w", encoding="utf-8") as f:
        f.write(report_md)
    with open(os.path.join(args.out, "report.json"), "w", encoding="utf-8") as f:
        json.dump(findings, f, indent=2)

    print(report_md)
    print(f"\n{len(findings)} finding(s). Report written to {args.out}/")

    if labels_path and os.path.exists(labels_path):
        metrics = score(findings, labels_path)
        print(f"Recall = {metrics['recall']:.3f}   "
              f"Precision = {metrics['precision']:.3f}   "
              f"(tp={metrics['tp']} fp={metrics['fp']} fn={metrics['fn']})")


if __name__ == "__main__":
    main()
