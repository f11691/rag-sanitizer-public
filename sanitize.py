#!/usr/bin/env python3
"""Sanitize (pseudonymize) exported project data before it goes into the RAG index.

  python sanitize.py run  --input RAW --output CLEAN [--sample 30] [--workers 4] [--no-ner]
  python sanitize.py scan --input CLEAN            # second pass: what personal data is left?

See README.md in this folder.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sanitizer.config import load_config            # noqa: E402
from sanitizer.handlers import classify, extract_office, read_text  # noqa: E402
from sanitizer.pipeline import build_sanitizer, run  # noqa: E402

HERE = Path(__file__).resolve().parent
_PLACEHOLDER = re.compile(r"^<[A-Z_]+(?:_\d+)?>$")


def _mask(s: str) -> str:
    s = s.replace("\n", " ")
    return s[:2] + "*" * max(0, min(len(s) - 2, 12))


def cmd_run(a, cfg):
    use_ner = cfg["ner"]["enabled"] and not a.no_ner
    if not use_ner:
        print("WARNING: NER is off. Names in free text are only found when they also appear\n"
              "         in metadata, label lines or the known-persons list. Test runs only.")
    summary = run(Path(a.input), Path(a.output), Path(a.report_dir), cfg, use_ner=use_ner,
                  sample=a.sample, seed=a.seed, workers=a.workers, resume=a.resume,
                  offline=not a.allow_network)
    print(json.dumps(summary, indent=2, ensure_ascii=False))


def cmd_scan(a, cfg):
    """Look for personal data that is still in the sanitized output."""
    use_ner = cfg["ner"]["enabled"] and not a.no_ner
    if not a.allow_network:
        from sanitizer.netguard import block_network
        block_network()
    san = build_sanitizer(cfg, use_ner)
    root = Path(a.input).resolve()
    rows = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        kind, _ = classify(p, cfg)
        if kind == "excluded":
            rows.append({"file": p.relative_to(root).as_posix(), "line": "", "type": "EXCLUDED_TYPE_IN_CLEAN_ZONE",
                         "source": "", "masked": ""})
            continue
        text = extract_office(p)[0] if kind == "office" else read_text(p)
        ctx = san.new_document()
        for sp in san._resolve(san.find(text, ctx, "prose" if kind in ("json", "office") else kind), len(text)):
            surface = sp.text(text)
            if _PLACEHOLDER.match(surface.strip()):
                continue
            if sp.etype in ("PERSON", "MENTION") and san.keep.is_kept(surface.lstrip("@")):
                continue
            rows.append({"file": p.relative_to(root).as_posix(),
                         "line": text.count("\n", 0, sp.start) + 1, "type": sp.etype,
                         "source": sp.source, "masked": _mask(surface)})
    report_dir = Path(a.report_dir)
    report_dir.mkdir(parents=True, exist_ok=True)
    out = report_dir / f"residual_findings_{time.strftime('%Y%m%d_%H%M%S')}.csv"
    with open(out, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["file", "line", "type", "source", "masked"])
        w.writeheader()
        w.writerows(rows)
    by_type = {}
    for r in rows:
        by_type[r["type"]] = by_type.get(r["type"], 0) + 1
    print(json.dumps({"ner_used": use_ner, "findings": len(rows), "by_type": by_type,
                      "report": str(out)}, indent=2))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=str(HERE / "config.yaml"))
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="sanitize a raw export into the clean zone")
    r.add_argument("--input", required=True, help="raw export folder")
    r.add_argument("--output", required=True, help="clean zone folder (new or empty)")
    r.add_argument("--report-dir", default=str(HERE / "reports"),
                   help="report folder; keep it OUT of the clean zone (it lists raw file names)")
    r.add_argument("--sample", type=int, help="only N random files per top-level source folder")
    r.add_argument("--seed", type=int, default=0)
    r.add_argument("--workers", type=int, default=1)
    r.add_argument("--resume", action="store_true", help="continue an interrupted run")

    s = sub.add_parser("scan", help="check sanitized output for personal data that is left")
    s.add_argument("--input", required=True, help="clean zone folder")
    s.add_argument("--report-dir", default=str(HERE / "reports"))

    for p in (r, s):
        p.add_argument("--no-ner", action="store_true", help="rules only (test runs, not for real use)")
        p.add_argument("--allow-network", action="store_true", help="do not block sockets (not recommended)")

    a = ap.parse_args(argv)
    cfg = load_config(a.config)
    {"run": cmd_run, "scan": cmd_scan}[a.cmd](a, cfg)


if __name__ == "__main__":
    main()
