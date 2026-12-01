"""Per-file-type handling: JSON exports (Jira, Confluence, Jama, ...), text and code,
office documents and PDFs (MarkItDown, local only), and excluded types (images, audio, ...)."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

from .names import clean_person_value
from .text import DocContext, TextSanitizer

_DROP = object()
_NAME_KEYS = ("displayname", "display_name", "fullname", "full_name", "name", "username",
              "login", "user")


def _norm(key) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def classify(path: Path, cfg: dict) -> tuple[str, str]:
    """Return (kind, reason). kind: json | prose | code | codeowners | office | excluded."""
    ext_cfg = cfg["extensions"]
    name, ext = path.name, path.suffix.lower()
    if name in ext_cfg["codeowners_names"]:
        return "codeowners", ""
    if name in ext_cfg["code_names"] or name.endswith(".gitlab-ci.yml"):
        return "code", ""
    for reason, exts in ext_cfg["excluded"].items():
        if ext in exts:
            return "excluded", reason
    for kind in ("json", "prose", "code", "office"):
        if ext in ext_cfg[kind]:
            return kind, ""
    try:
        head = path.read_bytes()[:8192]
    except OSError as exc:
        return "excluded", f"unreadable: {exc}"
    if b"\x00" in head:
        return "excluded", "binary_unknown_type"
    return ("code", "") if not ext else ("excluded", f"unknown_type{ext}")


def read_text(path: Path) -> str:
    data = path.read_bytes()
    for enc in ("utf-8-sig", "cp1252"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1")


# ---------------------------------------------------------------- JSON exports
def _person_names(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [n for v in value for n in _person_names(v)]
    if isinstance(value, dict):
        norm = {_norm(k): v for k, v in value.items()}
        for k in _NAME_KEYS:
            if isinstance(norm.get(k), str) and norm[k].strip():
                return [norm[k]]
    return []


def sanitize_json(obj, san: TextSanitizer, ctx: DocContext, cfg: dict):
    person_fields = {_norm(f) for f in cfg["person_fields"]}
    drop_fields = {_norm(f) for f in cfg["drop_fields"]}
    ph = ctx.placeholders

    def collect(o, key):
        if _norm(key) in person_fields:
            for n in _person_names(o):
                ctx.add_name(clean_person_value(n))
                ph.person(n)                       # fixes numbering by metadata order
        elif isinstance(o, dict):
            for k, v in o.items():
                collect(v, k)
        elif isinstance(o, list):
            for v in o:
                collect(v, key)

    def person_value(o):
        if isinstance(o, list):
            return [person_value(v) for v in o]
        names = _person_names(o)
        if not names:
            return None
        name = names[0]
        rep = ph.person(name)
        if rep is None:
            ctx.kept.add(name)
            ctx.replaced["KEPT_PERSON"] += 1
            return clean_person_value(name) if isinstance(o, dict) else name
        ctx.replaced["PERSON"] += 1
        if isinstance(o, dict):                     # link username / e-mail to same person
            for k, v in o.items():
                if isinstance(v, str) and _norm(k) in _NAME_KEYS + ("emailaddress", "email", "key"):
                    ph.person(v, link_to=rep)
        return rep

    def walk(o, key=""):
        k = _norm(key)
        if k in drop_fields:
            ctx.replaced["DROPPED_FIELD"] += 1
            return _DROP
        if k in person_fields:
            return person_value(o)
        if isinstance(o, dict):
            out = {}
            for kk, v in o.items():
                nv = walk(v, kk)
                if nv is not _DROP:
                    out[kk] = nv
            return out
        if isinstance(o, list):
            return [x for x in (walk(v, key) for v in o) if x is not _DROP]
        if isinstance(o, str):
            return san.sanitize(o, ctx, kind="prose")
        return o

    collect(obj, "")
    return walk(obj)


# ---------------------------------------------------------------- office / PDF
def extract_office(path: Path) -> tuple[str, str]:
    """Return (markdown_text, extractor). MarkItDown without plugins, LLM or cloud OCR."""
    try:
        from markitdown import MarkItDown
    except ImportError:
        MarkItDown = None
    if MarkItDown is not None:
        md = MarkItDown(enable_plugins=False)      # no llm_client, no docintel_endpoint
        conv = md.convert_local if hasattr(md, "convert_local") else md.convert
        return conv(str(path)).text_content or "", "markitdown"
    if path.suffix.lower() == ".pdf" and shutil.which("pdftotext"):
        res = subprocess.run(["pdftotext", "-enc", "UTF-8", "-nopgbrk", str(path), "-"],
                             capture_output=True, check=True, timeout=300)
        return res.stdout.decode("utf-8", errors="replace"), "pdftotext"
    raise RuntimeError("markitdown is not installed (pip install -r requirements.txt)")


# ---------------------------------------------------------------- entry point
def process(path: Path, kind: str, san: TextSanitizer, cfg: dict) -> tuple[str, str, DocContext, str]:
    """Return (sanitized_text, output_extension, ctx, extractor)."""
    ctx = san.new_document()
    if kind == "office":
        raw, extractor = extract_office(path)
        if len(re.sub(r"\s", "", raw)) < 20:
            raise ValueError("no_text_extracted (scanned or image-only document)")
        return san.sanitize(raw, ctx, kind="prose"), ".md", ctx, extractor
    if path.stat().st_size > cfg["max_text_bytes"]:
        raise ValueError("too_large_for_text_handler")
    raw = read_text(path)
    if kind == "json":
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            return san.sanitize(raw, ctx, kind="prose"), path.suffix, ctx, "text(fallback)"
        clean = sanitize_json(obj, san, ctx, cfg)
        if isinstance(clean, dict):
            clean["sanitization"] = {
                "pseudonymized": True,
                "placeholders_consistent_within_this_document_only": True,
                "replaced": {k: v for k, v in sorted(ctx.replaced.items())},
                "review_flags": sorted(ctx.flags),
                "persons_in_charge_kept": sorted(ctx.kept),
            }
        return json.dumps(clean, ensure_ascii=False, indent=2), path.suffix, ctx, "json"
    return san.sanitize(raw, ctx, kind=kind), path.suffix, ctx, "text"
