"""Default settings. config.yaml overrides any of these (deep merge)."""
from __future__ import annotations

import copy
from pathlib import Path

import yaml

DEFAULTS: dict = {
    "output_suffix": "__sanitized",
    "timestamp_precision": "day",          # day | month | keep
    "keep_persons": [],                    # persons in charge whose names stay
    "known_persons_file": None,            # optional CSV: name[,username]
    "match_surnames_from_known_list": False,
    "allowlist_terms": [],
    "name_stopwords": ["Will", "May", "Mark", "Long", "Bill", "Frank", "Grant"],
    "person_fields": [
        "assignee", "reporter", "author", "creator", "created_by", "createdby",
        "last_updated_by", "updated_by", "modified_by", "lastmodifiedby",
        "watcher", "watchers", "reviewer", "reviewers", "committer", "committer_name",
        "author_name", "owner", "approver", "approvers", "participants", "mentions",
        "comment_author", "resolver", "contributors", "displayname", "display_name",
    ],
    "drop_fields": [
        "avatar", "avatar_url", "avatarurl", "avatarurls", "account_id", "accountid",
        "user_key", "userkey", "key_user", "email", "emailaddress", "email_address",
        "author_email", "committer_email", "employee_id", "personnel_number",
        "phone", "mobile", "profile_url", "profileurl", "timezone", "time_zone",
    ],
    "keep_email_localparts": ["git", "noreply", "no-reply", "donotreply"],
    "keep_ticket_ids_and_urls": True,
    "ip_policy": "redact_public",          # redact_all | redact_public | keep
    "serial_number_patterns": [],
    "custom_terms": {},                    # e.g. {CUSTOMER: [Acme GmbH], SUPPLIER: [...]}
    "review_keywords": {
        "health": [r"krank\w*", r"arzt\w*", r"klinik\w*", r"reha\b", r"schwanger\w*",
                   r"mutterschutz", r"therapie\w*", r"sick leave", r"sick note",
                   r"illness", r"hospital\w*", r"pregnan\w*", r"medical leave"],
        "absence": [r"urlaub\w*", r"abwesen\w*", r"elternzeit", r"out of office",
                    r"vacation", r"on leave", r"parental leave", r"\bOOO\b"],
        "evaluation": [r"unzuverl[aä]ssig\w*", r"inkompetent\w*", r"abmahnung\w*",
                       r"schlechte leistung", r"mitarbeitergespr[aä]ch\w*",
                       r"incompetent", r"poor performance",
                       r"performance review", r"\blazy\b"],
    },
    "review_keywords_action": "flag",      # flag | redact_sentence
    "exclude_path_globs": [],
    "max_text_bytes": 20_000_000,
    "ner": {
        "enabled": True,
        "languages": ["de", "en"],
        "models": {"de": "de_core_news_lg", "en": "en_core_web_lg"},
        "score_threshold": 0.6,
        "entities": ["PERSON", "PHONE_NUMBER", "IBAN_CODE", "CREDIT_CARD"],   # e-mail: own rules
        "on_code": "comments",               # false | comments | true
        "chunk_chars": 20000,
    },
    "extensions": {
        "json": [".json"],
        "prose": [".md", ".markdown", ".txt", ".rst", ".adoc", ".csv", ".tsv", ".log"],
        "code": [".c", ".h", ".cpp", ".hpp", ".cc", ".cxx", ".hh", ".cs", ".java", ".kt",
                 ".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".rb", ".php", ".swift",
                 ".m", ".mm", ".scala", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd",
                 ".cmake", ".gradle", ".groovy", ".sql", ".yml", ".yaml", ".toml", ".ini",
                 ".cfg", ".conf", ".properties", ".xml", ".lua", ".pl", ".r", ".vue",
                 ".proto", ".mk", ".env", ".diff", ".patch", ".qml", ".ui", ".pro", ".pri"],
        "office": [".pdf", ".docx", ".pptx", ".xlsx", ".xls", ".html", ".htm", ".epub", ".msg"],
        "excluded": {
            "image": [".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".webp",
                      ".svg", ".ico", ".heic", ".emf", ".wmf"],
            "audio_video": [".mp3", ".wav", ".m4a", ".ogg", ".flac", ".mp4", ".avi",
                            ".mov", ".mkv", ".wmv", ".webm"],
            "archive": [".zip", ".7z", ".tar", ".gz", ".tgz", ".rar", ".bz2", ".xz"],
            "binary": [".exe", ".dll", ".so", ".dylib", ".bin", ".hex", ".elf", ".o", ".a",
                       ".lib", ".obj", ".pyc", ".class", ".jar", ".dat", ".db", ".sqlite"],
            "model_or_drawing": [".eap", ".eapx", ".qea", ".qeax", ".vsd", ".vsdx",
                                 ".drawio", ".dwg", ".dxf", ".step", ".stp", ".stl"],
            "legacy_office": [".doc", ".ppt", ".rtf", ".odt", ".odp", ".ods"],
        },
        "codeowners_names": ["CODEOWNERS"],
        "code_names": ["Makefile", "Dockerfile", "Jenkinsfile", "CMakeLists.txt",
                       "Vagrantfile", "Gemfile", "Rakefile"],
    },
}


def _merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if v is None and k in out and k != "known_persons_file":
            continue                               # empty YAML key -> keep the default
        if isinstance(v, dict) and isinstance(out.get(k), dict) and k != "custom_terms":
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config(path: str | Path | None) -> dict:
    data = {}
    if path:
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    cfg = _merge(DEFAULTS, data)
    if path and cfg.get("known_persons_file"):
        p = Path(cfg["known_persons_file"])
        if not p.is_absolute():
            cfg["known_persons_file"] = str((Path(path).parent / p).resolve())
    return cfg
