"""TextSanitizer: finds personal data and secrets in a string and replaces them.

Order: rules (secrets, personal URLs, e-mail, mentions, label lines, names already known
for this document or from the known-persons list, phone, IP, serials, custom terms),
then Presidio NER. Overlaps are resolved by priority. Timestamps are reduced last.
"""
from __future__ import annotations

import csv
import re
from collections import Counter
from dataclasses import dataclass, field

from . import detectors as D
from .names import KeepList, Placeholders, fold, name_key, name_variants, username_variants
from .ner import FUNCTION_WORDS, TITLES, guess_language

# Comments in code: NER runs only here (identifiers would give many false names).
_CODE_COMMENT = re.compile(
    r"(?<!:)//[^\n]*|/\*[\s\S]*?\*/|<!--[\s\S]*?-->|\"\"\"[\s\S]*?\"\"\"|"
    r"(?:^|(?<=\s))#(?!include|define|if|ifdef|ifndef|endif|else|elif|pragma|undef|!)[^\n]*|"
    r"^\s*--[^\n]*|^\s*;[^\n]*", re.MULTILINE)

_LETTER_BOUND_L = r"(?<![^\W\d_])"       # not preceded by a letter
_LETTER_BOUND_R = r"(?![^\W\d_])"        # not followed by a letter


@dataclass
class DocContext:
    """Everything that belongs to one document. Thrown away after the file is written."""
    placeholders: Placeholders
    doc_names: list[str] = field(default_factory=list)
    replaced: Counter = field(default_factory=Counter)
    flags: set[str] = field(default_factory=set)
    kept: set[str] = field(default_factory=set)
    lang: str | None = None             # language of the document, for short strings
    _regex_cache: tuple | None = None

    def add_name(self, name: str) -> None:
        if name and name not in self.doc_names and "@" not in name and "://" not in name:
            self.doc_names.append(name)
            self._regex_cache = None


def _alternation(terms: set[str], flags=0) -> re.Pattern | None:
    terms = sorted({t for t in terms if t}, key=len, reverse=True)
    if not terms:
        return None
    body = "|".join(re.escape(t) for t in terms)
    return re.compile(f"{_LETTER_BOUND_L}(?:{body}){_LETTER_BOUND_R}", flags)


class TextSanitizer:
    def __init__(self, cfg: dict, ner=None):
        self.cfg = cfg
        self.ner = ner
        self.keep = KeepList(cfg.get("keep_persons"))
        self.allow = {fold(t) for t in cfg.get("allowlist_terms", [])}
        self.stop = {fold(t) for t in cfg.get("name_stopwords", [])}
        self.keep_localparts = {x.lower() for x in cfg.get("keep_email_localparts", [])}
        self.serials = [re.compile(p) for p in cfg.get("serial_number_patterns", [])]
        self.custom = {label.upper(): _alternation(set(terms), re.IGNORECASE)
                       for label, terms in (cfg.get("custom_terms") or {}).items() if terms}
        self.review = {cat: r"\b(?:" + "|".join(words) + ")"
                       for cat, words in (cfg.get("review_keywords") or {}).items() if words}
        self._known_full, self._known_last, self._known_usernames = self._load_known()

    # ---------------------------------------------------------------- setup helpers
    def _load_known(self):
        path = self.cfg.get("known_persons_file")
        full, last, users = set(), set(), set()
        if not path:
            return None, None, None
        with open(path, encoding="utf-8-sig", newline="") as fh:
            for row in csv.reader(fh):
                if not row or not row[0].strip() or row[0].strip().lower() == "name":
                    continue
                name = row[0].strip()
                full |= name_variants(name)
                toks = name.split()
                if self.cfg.get("match_surnames_from_known_list") and len(toks[-1]) >= 4:
                    if fold(toks[-1]) not in self.allow | self.stop:
                        last.add(toks[-1])
                for u in row[1:]:
                    if u.strip() and len(u.strip()) >= 3:
                        users.add(u.strip())
        return (_alternation(full, re.IGNORECASE), _alternation(last),
                _alternation(users, re.IGNORECASE))

    def new_document(self) -> DocContext:
        return DocContext(Placeholders(self.keep))

    def _doc_regexes(self, ctx: DocContext):
        if ctx._regex_cache is None:
            full, single_ci, parts_cs = set(), set(), set()
            for n in ctx.doc_names:
                toks = n.split()
                if len(toks) >= 2:
                    full |= name_variants(n)
                    single_ci |= username_variants(n)
                    for i, t in enumerate(toks):
                        t = t.strip(".,")
                        min_len = 3 if i == 0 else 4
                        if len(t) >= min_len and fold(t) not in self.allow | self.stop:
                            parts_cs |= {t, t.translate(str.maketrans(
                                {"ä": "ae", "ö": "oe", "ü": "ue", "ß": "ss"}))}
                elif len(n) >= 3 and fold(n) not in self.allow:
                    single_ci.add(n)                      # a username such as "mmustermann"
            ctx._regex_cache = (_alternation(full | single_ci, re.IGNORECASE),
                                _alternation(parts_cs))
        return ctx._regex_cache

    # ---------------------------------------------------------------- detection
    def find(self, text: str, ctx: DocContext, kind: str = "prose") -> list[D.Span]:
        spans: list[D.Span] = []
        spans += D.find_secrets(text)
        spans += D.find_personal_urls(text)
        spans += D.find_emails(text, self.keep_localparts)
        spans += D.find_mentions(text, at_mentions=kind in ("prose", "codeowners"))
        labels = D.find_label_persons(text)
        for s in labels:
            ctx.add_name(s.text(text))
        spans += labels
        for rx in (*self._doc_regexes(ctx), self._known_full, self._known_last,
                   self._known_usernames):
            if rx is not None:
                spans += [D.Span(m.start(), m.end(), "PERSON", "known", D.PRIORITY["PERSON"])
                          for m in rx.finditer(text)]
        spans += D.find_phones(text)
        spans += D.find_ips(text, self.cfg.get("ip_policy", "redact_public"))
        spans += D.find_patterns(text, self.serials, "SERIAL")
        for label, rx in self.custom.items():
            spans += D.find_patterns(text, [rx], label)
        if self.ner is not None:
            spans += self._ner_spans(text, ctx, kind)
        return spans

    def _ner_spans(self, text: str, ctx: DocContext, kind: str) -> list[D.Span]:
        on_code = self.cfg["ner"].get("on_code", "comments")
        if kind == "code" and not on_code:
            return []
        if kind != "code" and ctx.lang is None and len(text) >= 200:
            ctx.lang = guess_language(text, self.ner.languages)
        fallback = None if kind == "code" else ctx.lang
        if kind == "code" and on_code == "comments":
            parts = [(m.start(), m.group(0)) for m in _CODE_COMMENT.finditer(text)]
        else:
            parts = [(0, text)]
        spans = []
        for offset, part in parts:
            for s, e, etype, _score in self.ner.find(part, fallback):
                if etype == "PERSON":
                    m = re.match(r"(?:(?:%s)\.?\s+)+" % "|".join(TITLES), part[s:e], re.IGNORECASE)
                    if m:
                        s += m.end()
                    if not self._plausible_person(part[s:e]):
                        continue
                spans.append(D.Span(offset + s, offset + e, etype, "ner", D.PRIORITY["NER"]))
        return spans

    def _plausible_person(self, surface: str) -> bool:
        s = surface.strip()
        if len(s) < 3 or not re.search(r"[A-ZÄÖÜ]", s) or re.search(r"[\d_/<>=@{}()\[\]]", s):
            return False
        if s.isupper() and len(s) <= 6:
            return False
        toks = [fold(t) for t in re.findall(r"[^\W\d_]+", s)]
        return bool(toks) and not any(t in self.allow or t in FUNCTION_WORDS or t in D.LABEL_WORDS
                                      for t in toks)

    @staticmethod
    def _resolve(spans: list[D.Span], length: int) -> list[D.Span]:
        taken = bytearray(length)
        chosen = []
        for sp in sorted(spans, key=lambda x: (-x.priority, -(x.end - x.start), x.start)):
            if sp.end <= sp.start or taken.find(1, sp.start, sp.end) != -1:
                continue
            taken[sp.start:sp.end] = b"\x01" * (sp.end - sp.start)
            chosen.append(sp)
        return sorted(chosen, key=lambda x: x.start)

    # ---------------------------------------------------------------- replacement
    def _replacement(self, sp: D.Span, surface: str, ctx: DocContext) -> str | None:
        ph = ctx.placeholders
        if sp.etype == "SECRET":
            return "<SECRET>"
        if sp.etype in ("PERSONAL_URL", "PERSONAL_SPACE"):
            return f"<{sp.etype}>"
        if sp.etype == "MENTION":
            user = D.mention_user(surface)
            return ph.person(user)
        if sp.etype == "PERSON":
            return ph.person(surface)
        return ph.other(sp.etype, surface)

    def sanitize(self, text: str, ctx: DocContext, kind: str = "prose") -> str:
        if not text:
            return text
        spans = self._resolve(self.find(text, ctx, kind), len(text))
        out, pos = [], 0
        for sp in spans:
            surface = sp.text(text)
            rep = self._replacement(sp, surface, ctx)
            out.append(text[pos:sp.start])
            if rep is None:                      # person in charge: keep on purpose
                ctx.kept.add(surface)
                ctx.replaced["KEPT_PERSON"] += 1
                out.append(surface)
            else:
                ctx.replaced[sp.etype] += 1
                out.append(rep)
            pos = sp.end
        out.append(text[pos:])
        result = "".join(out)

        if not self.cfg.get("keep_ticket_ids_and_urls", True):
            result = D.strip_urls_and_tickets(result)
        result, n_ts = D.reduce_timestamps(result, self.cfg.get("timestamp_precision", "day"))
        ctx.replaced["TIMESTAMP"] += n_ts
        return self._review(result, ctx)

    def _review(self, text: str, ctx: DocContext) -> str:
        """Absence, health (Art. 9 GDPR) and evaluative remarks: flag or drop the sentence."""
        for cat, body in self.review.items():
            if not re.search(body, text, re.IGNORECASE):
                continue
            ctx.flags.add(cat)
            if self.cfg.get("review_keywords_action") == "redact_sentence":
                def drop(m):
                    ctx.replaced[f"SENTENCE_{cat.upper()}"] += 1
                    return f"<REMOVED_{cat.upper()}_SENTENCE>"
                text = re.sub(r"[^.!?\n]*" + body + r"[^.!?\n]*[.!?]?", drop, text,
                              flags=re.IGNORECASE)
        return text

    # ---------------------------------------------------------------- file names
    def sanitize_name(self, name: str) -> str:
        """For file and folder names: no numbering, no <> (not allowed on Windows)."""
        ctx = self.new_document()
        clean = self.sanitize(name, ctx, kind="prose")
        clean = re.sub(r"<([A-Z_]+?)(?:_\d+)?>", r"\1", clean)
        return re.sub(r'[<>:"|?*\\/]', "_", clean)
