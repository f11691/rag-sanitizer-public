"""Rule-based detectors for company-specific patterns (security feedback, sections 1, 2 and 5).

Each detector returns Span objects on the ORIGINAL text. text.py resolves overlaps and replaces.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

# Higher wins when two spans overlap.
PRIORITY = {"SECRET": 100, "PERSONAL_URL": 90, "PERSONAL_SPACE": 85, "EMAIL": 80,
            "MENTION": 70, "PERSON": 60, "PHONE": 55, "IP_ADDRESS": 50, "SERIAL": 50,
            "CUSTOM": 50, "NER": 40}


@dataclass
class Span:
    start: int
    end: int
    etype: str          # PERSON, EMAIL, SECRET, ... (for custom terms: the configured label)
    source: str         # which detector found it: label, known, ner, regex, ...
    priority: int

    def text(self, s: str) -> str:
        return s[self.start:self.end]


def _span(m, etype, source, group=0, prio=None):
    return Span(m.start(group), m.end(group), etype, source,
                prio if prio is not None else PRIORITY.get(etype, 50))


# --- secrets (not personal data, but must go: feedback section 1) -------------------
_SECRET_RES = [re.compile(p) for p in [
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    r"\bglpat-[A-Za-z0-9_-]{20,}", r"\bgl(?:dt|rt|ptt|cbt|imt|ft|soat)-[A-Za-z0-9_-]{16,}",
    r"\bgh[pousr]_[A-Za-z0-9]{30,}", r"\bgithub_pat_[A-Za-z0-9_]{30,}",
    r"\bAKIA[0-9A-Z]{16}\b", r"\bxox[abprs]-[A-Za-z0-9-]{10,}",
    r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}",
    r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*", r"(?i)\bBasic\s+[A-Za-z0-9+/]{16,}=*",
    r"(?i)AccountKey=[^;\s\"']+", r"(?i)SharedAccessSignature=[^;\s\"']+",
    r"(?i)(?<=[?&])sig=[^&\s\"']+", r"\bAIza[0-9A-Za-z_-]{35}\b", r"\bsk-[A-Za-z0-9_-]{20,}",
    r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)",           # https://user:password@host
]]
_SECRET_KV = re.compile(
    r"""(?ix)(?<![A-Za-z])
    (?:password|passwd|pwd|passwort|kennwort|secret|client[_-]?secret|token|access[_-]?token
      |auth[_-]?token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|secret[_-]?key
      |connection[_-]?string)
    ["']?\s*(?:=|:|=>)\s*(?P<q>["']?)(?P<val>[^\s"',;}{)(]{4,})(?P=q)""")
_PLACEHOLDER_VALUES = {"null", "none", "true", "false", "required", "optional", "string",
                       "xxx", "xxxx", "changeme", "example", "dummy", "placeholder"}


def find_secrets(text: str) -> list[Span]:
    spans = [_span(m, "SECRET", "secret") for r in _SECRET_RES for m in r.finditer(text)]
    for m in _SECRET_KV.finditer(text):
        val = m.group("val")
        if val[0] in "$<%{*" or val.lower() in _PLACEHOLDER_VALUES or val.startswith("<SECRET"):
            continue
        quoted = bool(m.group("q"))
        strong = len(val) >= 8 and (re.search(r"\d", val) or re.search(r"[^A-Za-z0-9]", val))
        if quoted or strong:
            spans.append(_span(m, "SECRET", "secret", group="val"))
    return spans


# --- personal URLs, personal Confluence spaces, profile/avatar links --------------------
_URL_CHARS = r"[^\s<>()\[\]|\"']"
_PERSONAL_URL = re.compile(
    rf"(?i)\b(?:https?://|www\.){_URL_CHARS}*?"
    r"(?:/~|%7E|/display/~|spaceKey=~|ViewProfile\.jspa|useravatar|/avatar|/people/|"
    rf"/profile/|secure/ViewProfile){_URL_CHARS}*")
_PERSONAL_SPACE = re.compile(r"(?<![\w\[/])~[A-Za-z][\w.-]*(?:@[\w-]+(?:\.[\w-]+)+)?")


def find_personal_urls(text: str) -> list[Span]:
    return ([_span(m, "PERSONAL_URL", "regex") for m in _PERSONAL_URL.finditer(text)] +
            [_span(m, "PERSONAL_SPACE", "regex") for m in _PERSONAL_SPACE.finditer(text)])


# --- e-mail --------------------------------------------------------------------------
_EMAIL = re.compile(r"(?<![\w.+-])([A-Za-z0-9._%+-]+)@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*"
                    r"\.[A-Za-z]{2,}(?![\w-])")


def find_emails(text: str, keep_localparts: set[str]) -> list[Span]:
    return [_span(m, "EMAIL", "regex") for m in _EMAIL.finditer(text)
            if m.group(1).lower() not in keep_localparts]


# --- @-mentions and Jira [~user] -----------------------------------------------------
_JIRA_MENTION = re.compile(r"\[~(?:accountid:)?([^\]\s]+)\]")
_AT_MENTION = re.compile(r"(?<![\w.@/\\])@([A-Za-z][A-Za-z0-9._-]{1,38})(?![\w@/.-])")
_AT_IGNORE = {
    "author", "param", "return", "returns", "throws", "throw", "see", "since", "version",
    "brief", "file", "details", "note", "todo", "deprecated", "override", "here", "channel",
    "all", "everyone", "link", "code", "inheritdoc", "exception", "class", "fn", "var",
    "property", "dataclass", "staticmethod", "classmethod", "pytest", "test", "before",
    "after", "media", "import", "keyframes", "font-face", "charset", "supports", "page",
}


def find_mentions(text: str, at_mentions: bool) -> list[Span]:
    spans = [_span(m, "MENTION", "jira_mention") for m in _JIRA_MENTION.finditer(text)]
    if at_mentions:
        spans += [_span(m, "MENTION", "at_mention") for m in _AT_MENTION.finditer(text)
                  if m.group(1).lower() not in _AT_IGNORE]
    return spans


def mention_user(surface: str) -> str:
    m = _JIRA_MENTION.fullmatch(surface)
    return m.group(1) if m else surface.lstrip("@")


# --- label lines: "Assignee: Max Mustermann", "@author ...", "Signed-off-by: ..." ----
_LABEL_WORDS = (
    r"Author|Autor|Authors|Assignee|Bearbeiter|Zugewiesen an|Reporter|Melder|Creator|"
    r"Ersteller|Erstellt von|Created by|Last updated by|Updated by|Ge(?:ä|ae)ndert von|"
    r"Modified by|Owner|Verantwortlich|Responsible|Reviewer|Reviewers|Reviewed-by|"
    r"Signed-off-by|Co-authored-by|Acked-by|Tested-by|Committer|Watchers?|Approver|"
    r"Approvers|Approved by|Freigegeben von|Gepr(?:ü|ue)ft von|Contact|Ansprechpartner|"
    r"Kontakt|Participants|Teilnehmer")
# The label words themselves are never a name (NER sometimes tags "Assignee" as a person).
LABEL_WORDS = {w.lower() for w in re.findall(r"[A-Za-zäöüÄÖÜ]+", _LABEL_WORDS.replace("(?:ä|ae)", "ae")
                                                .replace("(?:ü|ue)", "ue"))}
_LABEL = re.compile(
    rf"(?im)^[ \t>*#/\-|!;]*(?:(?:@author|\\author)[ \t]+|(?:{_LABEL_WORDS})[ \t]*:[ \t]*)"
    r"(?P<val>[^\n\r]+?)[ \t]*$")
_NOT_A_NAME = {"unassigned", "none", "null", "-", "n/a", "na", "tbd", "nobody", "system",
               "automation for jira", "unknown", "anonymous", "jira", "gitlab"}
_TRAILING_ADDR = re.compile(r"\s*(?:<[^>]*>|\([^)]*@[^)]*\))\s*$")
_IS_PLACEHOLDER = re.compile(r"^<[A-Z_]+(?:_\d+)?>$")


def find_label_persons(text: str) -> list[Span]:
    spans = []
    for m in _LABEL.finditer(text):
        val_start, val = m.start("val"), m.group("val")
        if len(val) > 120:
            continue
        # several people: "A; B", "A, B, C", "A and B", or "First Last, First Last".
        # One comma between single words stays one name: "Mustermann, Max".
        sides = val.split(",")
        several = (";" in val or val.count(",") >= 2 or re.search(r"\s(?:and|und|&)\s", val)
                   or (len(sides) == 2 and all(len(x.split()) >= 2 for x in sides)))
        sep = re.compile(r"\s*(?:;|,|&|\s(?:and|und)\s)\s*") if several else re.compile(r"(?!)")
        parts, pos = [], 0
        for sm in list(sep.finditer(val)) + [None]:
            end = sm.start() if sm else len(val)
            parts.append((pos, val[pos:end]))
            pos = sm.end() if sm else pos
        for p_start, piece in parts:
            piece_wo = _TRAILING_ADDR.sub("", piece)        # e-mail handled by EMAIL
            core = piece_wo.strip(" \t\"'*`")
            if not core or core.lower() in _NOT_A_NAME or _IS_PLACEHOLDER.match(core):
                continue
            if re.fullmatch(r"[\d\W_]+", core) or "@" in core or "://" in core:
                continue
            if len(core.split()) > 5:
                continue
            s = val_start + p_start + piece_wo.find(core)
            spans.append(Span(s, s + len(core), "PERSON", "label", PRIORITY["PERSON"] + 5))
    return spans


# --- phone numbers -------------------------------------------------------------------
_PHONE_INTL = re.compile(r"(?<![\w+])\+[1-9]\d{0,2}[\s./-]?(?:\(0\)[\s./-]?)?\(?\d{1,5}\)?"
                         r"(?:[\s./-]?\d{2,}){1,4}(?!\w)")
_PHONE_LABEL = re.compile(r"(?i)\b(?:tel|telefon|phone|mobil|mobile|handy|fax|durchwahl)"
                          r"\.?\s*[:.]?\s*(?P<num>\+?[\d][\d\s()/.-]{4,}\d)")


def find_phones(text: str) -> list[Span]:
    return ([_span(m, "PHONE", "regex") for m in _PHONE_INTL.finditer(text)] +
            [_span(m, "PHONE", "regex", group="num") for m in _PHONE_LABEL.finditer(text)])


# --- IP addresses --------------------------------------------------------------------
_IPV4 = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)"
                   r"(?![\w.])")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}(?![\w:])")
_VERSION_CTX = re.compile(r"(?i)(?:version|firmware|release|build|ver\.?|fw|sw)\s*[:=]?\s*$")


def find_ips(text: str, policy: str) -> list[Span]:
    if policy == "keep":
        return []
    spans = []
    for m in list(_IPV4.finditer(text)) + list(_IPV6.finditer(text)):
        if _VERSION_CTX.search(text[max(0, m.start() - 20):m.start()]):
            continue
        try:
            ip = ipaddress.ip_address(m.group(0))
        except ValueError:
            continue
        if policy == "redact_public" and (ip.is_private or ip.is_loopback or ip.is_link_local
                                          or ip.is_multicast or ip.is_unspecified):
            continue
        spans.append(_span(m, "IP_ADDRESS", "regex"))
    return spans


# --- serial numbers and custom terms (customers, suppliers, ...) ---------------------
def find_patterns(text: str, patterns: list[re.Pattern], etype: str) -> list[Span]:
    return [Span(m.start(), m.end(), etype, "config", PRIORITY["CUSTOM"])
            for r in patterns for m in r.finditer(text)]


# --- timestamps (reduce to day or month) ---------------------------------------------
_ISO_TS = re.compile(r"(?<!\d)(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::\d{2}(?:[.,]\d+)?)?"
                     r"(?:Z|[+-]\d{2}:?\d{2})?(?![\d:])")
_ISO_DATE = re.compile(r"(?<![\d-])(\d{4})-(\d{2})-(\d{2})(?![\d-])")
_DE_DATE = re.compile(r"(?<![\d.])(\d{1,2})\.(\d{1,2})\.(\d{4})(?![\d.])")
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
_GIT_TS = re.compile(r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (" + "|".join(_MONTHS) +
                     r") +(\d{1,2}) \d{2}:\d{2}:\d{2} (\d{4})(?: [+-]\d{4})?")


def reduce_timestamps(text: str, precision: str) -> tuple[str, int]:
    if precision == "keep":
        return text, 0
    n = 0

    def iso(m):
        nonlocal n
        n += 1
        return f"{m[1]}-{m[2]}-{m[3]}" if precision == "day" else f"{m[1]}-{m[2]}"

    def git(m):
        nonlocal n
        n += 1
        mon = _MONTHS.index(m[1]) + 1
        return f"{m[3]}-{mon:02d}-{int(m[2]):02d}" if precision == "day" else f"{m[3]}-{mon:02d}"

    text = _ISO_TS.sub(iso, text)
    text = _GIT_TS.sub(git, text)
    if precision == "month":
        def iso_d(m):
            nonlocal n
            n += 1
            return f"{m[1]}-{m[2]}"

        def de_d(m):
            nonlocal n
            n += 1
            return f"{int(m[2]):02d}.{m[3]}"
        text = _ISO_DATE.sub(iso_d, text)
        text = _DE_DATE.sub(de_d, text)
    return text, n


# --- when ticket IDs / URLs are not allowed in the index -----------------------------
_ANY_URL = re.compile(rf"\b(?:https?://|www\.){_URL_CHARS}+")
_TICKET = re.compile(r"\b[A-Z][A-Z0-9]{1,9}-\d+\b")


def strip_urls_and_tickets(text: str) -> str:
    return _TICKET.sub("<TICKET>", _ANY_URL.sub("<URL>", text))
