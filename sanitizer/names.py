"""Name normalisation, the keep-list for persons in charge, and per-document placeholders.

Placeholders are consistent inside ONE document only (security feedback, section 2):
a new `Placeholders` object is created for every file, and no mapping table is stored.
"""
from __future__ import annotations

import re
import unicodedata
from collections import Counter

_UMLAUT = str.maketrans({"ä": "ae", "ö": "oe", "ü": "ue", "ß": "ss",
                         "Ä": "Ae", "Ö": "Oe", "Ü": "Ue"})
_BRACKETED = re.compile(r"<[^>]*>|\([^)]*\)|\[[^\]]*\]")


def fold(text: str) -> str:
    """Lower-case, umlauts as ae/oe/ue, accents removed: 'Jörg' and 'Joerg' fold the same."""
    text = text.translate(_UMLAUT)
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if not unicodedata.combining(c))
    return text.casefold()


def clean_person_value(value: str) -> str:
    """'Mustermann, Max <mm@x.de>' -> 'Max Mustermann'."""
    value = _BRACKETED.sub(" ", value).strip(" \t,;")
    if value.count(",") == 1:
        last, first = (p.strip() for p in value.split(","))
        if last and first:
            value = f"{first} {last}"
    return " ".join(value.split())


def name_key(value: str) -> str:
    """Comparable key of a name: folded alphabetic tokens joined by one space."""
    return " ".join(re.findall(r"[a-z]+", fold(clean_person_value(value))))


def name_variants(name: str) -> set[str]:
    """Surface forms of a full name that may appear in text."""
    name = clean_person_value(name)
    tokens = name.split()
    out = {name}
    if len(tokens) >= 2:
        first, last = tokens[0], tokens[-1]
        out |= {f"{last}, {first}", f"{first}.{last}", f"{first}_{last}", f"{last} {first}"}
    # Jörg <-> Joerg
    out |= {v.translate(_UMLAUT) for v in list(out)}
    back = {"ae": "ä", "oe": "ö", "ue": "ü"}
    for v in list(out):
        w = v
        for a, b in back.items():
            w = w.replace(a, b)
        out.add(w)
    return {v for v in out if v.strip()}


def username_variants(name: str) -> set[str]:
    """Likely usernames of a full name: emusterfrau, musterfraue, erikamusterfrau, erika.musterfrau."""
    toks = name_key(name).split()
    if len(toks) < 2:
        return set()
    first, last = toks[0], toks[-1]
    out = {f"{first[0]}{last}", f"{last}{first[0]}", f"{first}{last}", f"{first}.{last}",
           f"{first}_{last}", f"{last}.{first}", f"{first[:2]}{last}", f"{last}{first[:2]}"}
    return {u for u in out if len(u) >= 5}


class KeepList:
    """Persons in charge (project owners) whose names stay in the output on purpose."""

    def __init__(self, entries: list[dict] | None):
        self.records = []
        self._full: set[str] = set()
        self._tokens: set[str] = set()
        self._aliases: set[str] = set()
        for e in entries or []:
            if isinstance(e, str):
                e = {"name": e}
            name = (e.get("name") or "").strip()
            if not name:
                continue
            self.records.append({"name": name, "role": e.get("role", "")})
            key = name_key(name)
            self._full.add(key)
            self._tokens |= set(key.split())
            self._aliases |= username_variants(name)
            for a in e.get("aliases", []) or []:
                self._aliases.add(fold(a).strip())
                if name_key(a):
                    self._full.add(name_key(a))

    def is_kept(self, surface: str) -> bool:
        if not self.records:
            return False
        if fold(surface).strip().lstrip("@~[").rstrip("]") in self._aliases:
            return True
        key = name_key(surface)
        if not key:
            return False
        if key in self._full:
            return True
        parts = key.split()
        return len(parts) == 1 and parts[0] in self._tokens and len(parts[0]) >= 3


class Placeholders:
    """Numbered placeholders for one document: same person -> same <PERSON_n> in this file."""

    def __init__(self, keep: KeepList):
        self.keep = keep
        self.distinct = Counter()          # how many different entities per type
        self._persons: list[tuple[set[str], str]] = []
        self._aliases: dict[str, str] = {}
        self._other: dict[tuple[str, str], str] = {}

    def _new(self, etype: str) -> str:
        self.distinct[etype] += 1
        return f"<{etype}_{self.distinct[etype]}>"

    def person(self, surface: str, link_to: str | None = None) -> str | None:
        """Placeholder for a person, or None if the person is on the keep-list."""
        if self.keep.is_kept(surface):
            return None
        alias = fold(surface).strip()
        if alias in self._aliases:
            return self._aliases[alias]
        if link_to:
            self._aliases[alias] = link_to
            return link_to
        key = name_key(surface)
        if not key:
            return self.other("PERSON", surface)
        toks = set(key.split())
        for known, ph in self._persons:
            if toks <= known or known <= toks:
                self._aliases[alias] = ph
                return ph
        ph = self._new("PERSON")
        self._persons.append((toks, ph))
        self._aliases[alias] = ph
        for u in username_variants(surface):           # [~emusterfrau] -> same person
            self._aliases.setdefault(u, ph)
        return ph

    def other(self, etype: str, surface: str) -> str:
        k = (etype, fold(surface).strip())
        if k not in self._other:
            self._other[k] = self._new(etype)
        return self._other[k]
