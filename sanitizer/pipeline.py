"""Walk the raw export, sanitize every file, write it to the clean zone, write a report.

The report goes to a SEPARATE folder (not the clean zone): it lists the original file
names, which can themselves contain personal data.
"""
from __future__ import annotations

import csv
import fnmatch
import json
import random
import time
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from .handlers import classify, process
from .text import TextSanitizer

CODE_DIR = Path(__file__).resolve().parent.parent
_SKIP_DIRS = {".git", ".svn", ".hg", "__pycache__", ".DS_Store", "node_modules", ".venv"}

_WORKER: dict = {}


def build_sanitizer(cfg: dict, use_ner: bool) -> TextSanitizer:
    ner = None
    if use_ner:
        from .ner import NerEngine
        ner = NerEngine(cfg["ner"])
    return TextSanitizer(cfg, ner=ner)


def _init_worker(cfg, use_ner, offline):
    if offline:
        from .netguard import block_network
        block_network()
    _WORKER["san"] = build_sanitizer(cfg, use_ner)
    _WORKER["cfg"] = cfg


def discover(input_dir: Path, skip: list[Path], globs: list[str]) -> list[Path]:
    skip = [p.resolve() for p in skip]
    files = []
    for p in sorted(input_dir.rglob("*")):
        if not p.is_file() or p.name == ".DS_Store":
            continue
        rel = p.relative_to(input_dir)
        if any(part in _SKIP_DIRS for part in rel.parts):
            continue
        rp = p.resolve()
        if any(rp == s or s in rp.parents for s in skip):
            continue
        if any(fnmatch.fnmatch(rel.as_posix(), g) for g in globs):
            continue
        files.append(p)
    return files


def output_relpath(rel: Path, kind: str, out_ext: str, san: TextSanitizer, suffix: str) -> Path:
    parts = [san.sanitize_name(p) for p in rel.parts[:-1]]
    stem, ext = rel.stem, rel.suffix
    if not ext and rel.name.startswith("."):
        stem, ext = rel.name, ""
    stem = san.sanitize_name(stem)
    if kind == "office":                       # report.pdf -> report__pdf__sanitized.md
        name = f"{stem}__{ext.lstrip('.').lower()}{suffix}{out_ext}"
    else:
        name = f"{stem}{suffix}{ext}"
    return Path(*parts, name)


def _write_exclusive(target: Path, text: str) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    candidate, n = target, 1
    while True:
        try:
            with open(candidate, "x", encoding="utf-8", newline="") as fh:
                fh.write(text)
            return candidate
        except FileExistsError:
            n += 1
            candidate = target.with_name(f"{target.stem}__{n}{target.suffix}")


def _process_one(job):
    src, rel, out_root = job
    san, cfg = _WORKER["san"], _WORKER["cfg"]
    rec = {"source": rel, "output": "", "status": "", "kind": "", "reason": "",
           "extractor": "", "replaced": "{}", "review_flags": "", "persons_kept": ""}
    src = Path(src)
    kind, reason = classify(src, cfg)
    rec["kind"] = kind
    if kind == "excluded":
        rec.update(status="excluded", reason=reason)
        return rec
    try:
        text, out_ext, ctx, extractor = process(src, kind, san, cfg)
    except Exception as exc:                   # noqa: BLE001 - record and keep going
        rec.update(status="error", reason=f"{type(exc).__name__}: {exc}"[:300])
        return rec
    out_rel = output_relpath(Path(rel), kind, out_ext, san, cfg["output_suffix"])
    try:
        written = _write_exclusive(Path(out_root) / out_rel, text)
    except OSError as exc:                     # e.g. path too long on Windows, disk full
        rec.update(status="error", reason=f"write_failed: {type(exc).__name__}: {exc}"[:300])
        return rec
    rec.update(status="sanitized", output=written.relative_to(out_root).as_posix(),
               extractor=extractor, replaced=json.dumps(dict(sorted(ctx.replaced.items()))),
               review_flags=";".join(sorted(ctx.flags)),
               persons_kept=";".join(sorted(ctx.kept)))
    return rec


def run(input_dir: Path, output_dir: Path, report_dir: Path, cfg: dict, *, use_ner: bool,
        sample: int | None = None, seed: int = 0, workers: int = 1, resume: bool = False,
        offline: bool = True) -> dict:
    input_dir, output_dir, report_dir = (p.resolve() for p in (input_dir, output_dir, report_dir))
    if output_dir == input_dir or output_dir in input_dir.parents:
        raise SystemExit("output must be a different folder than input")
    if output_dir.exists() and any(output_dir.iterdir()) and not resume:
        raise SystemExit(f"{output_dir} is not empty. Use a new folder, or --resume.")
    report_dir.mkdir(parents=True, exist_ok=True)
    done_file = report_dir / "processed_sources.txt"
    done = set(done_file.read_text(encoding="utf-8").splitlines()) if resume and done_file.exists() else set()

    files = discover(input_dir, [output_dir, report_dir, CODE_DIR], cfg.get("exclude_path_globs", []))
    if sample:
        by_source = defaultdict(list)
        for f in files:
            rel = f.relative_to(input_dir)
            by_source[rel.parts[0] if len(rel.parts) > 1 else "."].append(f)
        rng = random.Random(seed)
        files = sorted(f for group in by_source.values()
                       for f in rng.sample(group, min(sample, len(group))))
    jobs = [(str(f), f.relative_to(input_dir).as_posix(), str(output_dir)) for f in files]
    jobs = [j for j in jobs if j[1] not in done]

    started = time.time()
    records = []
    stamp = time.strftime("%Y%m%d_%H%M%S")
    with open(done_file, "a", encoding="utf-8") as done_fh:
        if workers > 1:
            with ProcessPoolExecutor(workers, initializer=_init_worker,
                                     initargs=(cfg, use_ner, offline)) as pool:
                for rec in pool.map(_process_one, jobs, chunksize=8):
                    records.append(rec)
                    done_fh.write(rec["source"] + "\n")
        else:
            _init_worker(cfg, use_ner, offline)
            for i, job in enumerate(jobs, 1):
                rec = _process_one(job)
                records.append(rec)
                done_fh.write(rec["source"] + "\n")
                if i % 500 == 0:
                    print(f"  {i}/{len(jobs)} files", flush=True)

    report_csv = report_dir / f"report_{stamp}.csv"
    with open(report_csv, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(records[0].keys()) if records else ["source"])
        w.writeheader()
        w.writerows(records)

    status = Counter(r["status"] for r in records)
    excluded = Counter(r["reason"] for r in records if r["status"] == "excluded")
    errors = Counter(r["reason"].split(":")[0] for r in records if r["status"] == "error")
    replaced = Counter()
    for r in records:
        replaced.update(json.loads(r["replaced"]))
    summary = {
        "input": str(input_dir), "output": str(output_dir), "report_csv": str(report_csv),
        "ner_used": use_ner, "network_blocked": offline, "sample_per_source": sample,
        "files_seen": len(records), "status": dict(status),
        "excluded_by_reason": dict(excluded.most_common()), "errors_by_type": dict(errors),
        "replacements": dict(replaced.most_common()),
        "files_with_review_flags": sum(1 for r in records if r["review_flags"]),
        "files_with_persons_kept": sum(1 for r in records if r["persons_kept"]),
        "seconds": round(time.time() - started, 1),
    }
    (report_dir / f"summary_{stamp}.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary
