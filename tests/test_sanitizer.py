"""Tests on made-up data only. Run: python -m unittest discover -s tests (from anonymizer/)."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sanitizer.config import load_config            # noqa: E402
from sanitizer.handlers import process              # noqa: E402
from sanitizer.pipeline import run                  # noqa: E402
from sanitizer.text import TextSanitizer            # noqa: E402

CFG = load_config(Path(__file__).resolve().parents[1] / "config.yaml")
CFG["keep_persons"] = [{"name": "Anna Beispiel", "role": "Project owner",
                        "aliases": ["abeispiel"]}]

JIRA = {
    "content": ("# Jira issue: XY-7 - Login fails\n\nAssignee: Erika Musterfrau\n"
                "Reporter: Anna Beispiel\nCreated: 2023-07-07T13:58:57.000+0200\n\n"
                "## Description\nHi Erika, please check with [~mmustermann] and @jdoe. "
                "Max Mustermann said Musterfrau is on vacation until Friday.\n"
                "Contact: erika.musterfrau@example.com, Tel. +49 7681 202-1234\n"
                "Profile https://jira.example.com/secure/ViewProfile.jspa?name=emu\n"
                "Space https://wiki.example.com/display/~erika.musterfrau@example.com\n"
                "Device at 8.8.4.4 and 192.168.0.1, firmware version 1.0.0.12\n"
                "token: glpat-AbCdEfGhIjKlMnOpQrSt12\npassword = \"S3cret!pw\"\n"
                "Ask Anna Beispiel or Beispiel about it.\n"),
    "metadata": {
        "assignee": "Erika Musterfrau",
        "reporter": "Anna Beispiel",
        "created": "2023-07-07T13:58:57.000+0200",
        "comments": [{"author": "Max Mustermann", "body": "Done, Erika.",
                      "created": "2023-08-01T09:41:43.161+0200"}],
        "attachments": [{"filename": "shot.png", "author": {"displayName": "Max Mustermann",
                         "emailAddress": "max@example.com", "accountId": "557058:abc"}}],
        "watchers": ["Erika Musterfrau", "Max Mustermann"],
    },
}


class SanitizerTests(unittest.TestCase):
    def setUp(self):
        self.san = TextSanitizer(CFG)

    def sanitize_json(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "XY-7.json"
            p.write_text(json.dumps(JIRA), encoding="utf-8")
            text, ext, ctx, _ = process(p, "json", self.san, CFG)
        return json.loads(text), text, ctx

    def test_names_gone_and_consistent_within_document(self):
        obj, text, _ = self.sanitize_json()
        for leaked in ["Erika", "Musterfrau", "Mustermann", "mmustermann", "jdoe",
                       "erika.musterfrau", "max@example.com", "557058"]:
            self.assertNotIn(leaked, text, leaked)
        md = obj["metadata"]
        self.assertEqual(md["assignee"], "<PERSON_1>")
        self.assertEqual(md["comments"][0]["author"], "<PERSON_2>")
        self.assertEqual(md["attachments"][0]["author"], "<PERSON_2>")
        self.assertIn("Hi <PERSON_1>", obj["content"])
        self.assertIn("Assignee: <PERSON_1>", obj["content"])

    def test_person_in_charge_is_kept(self):
        obj, _, ctx = self.sanitize_json()
        self.assertEqual(obj["metadata"]["reporter"], "Anna Beispiel")
        self.assertIn("Reporter: Anna Beispiel", obj["content"])
        self.assertIn("Ask Anna Beispiel or Beispiel", obj["content"])
        self.assertEqual(obj["sanitization"]["persons_in_charge_kept"], ["Anna Beispiel", "Beispiel"])

    def test_urls_secrets_ips_phone_timestamps(self):
        obj, text, ctx = self.sanitize_json()
        c = obj["content"]
        self.assertIn("<PERSONAL_URL>", c)
        self.assertNotIn("ViewProfile", c)
        self.assertNotIn("glpat-", c)
        self.assertNotIn("S3cret", c)
        self.assertIn("<IP_ADDRESS_1>", c)            # public IP
        self.assertIn("192.168.0.1", c)               # private IP stays
        self.assertIn("version 1.0.0.12", c)          # not an IP
        self.assertNotIn("202-1234", c)
        self.assertIn("Created: 2023-07-07\n", c)
        self.assertEqual(obj["metadata"]["created"], "2023-07-07")
        self.assertIn("absence", obj["sanitization"]["review_flags"])

    def test_placeholders_restart_per_document(self):
        a, b = self.san.new_document(), self.san.new_document()
        self.assertEqual(self.san.sanitize("Author: Max Mustermann", a), "Author: <PERSON_1>")
        self.san.sanitize("Author: Erika Musterfrau", b)
        self.assertEqual(self.san.sanitize("Author: Max Mustermann", b), "Author: <PERSON_2>")

    def test_code_file(self):
        ctx = self.san.new_document()
        src = ("/**\n * @author Max Mustermann <max@example.com>\n * @param x value\n */\n"
               "@Override\nint f(int x) { return x; }  // Mustermann's fix\n"
               "db_password: 'hunter2hunter2'\nurl: https://bot:pa55word@git.example.com/r.git\n")
        out = self.san.sanitize(src, ctx, kind="code")
        self.assertIn("@author <PERSON_1> <<EMAIL_1>>", out)
        self.assertIn("@param x value", out)
        self.assertIn("@Override", out)
        self.assertIn("<PERSON_1>'s fix", out)
        self.assertNotIn("hunter2", out)
        self.assertNotIn("pa55word", out)

    def test_git_log_and_codeowners(self):
        ctx = self.san.new_document()
        log = ("commit abc123\nAuthor: Erika Musterfrau <erika@example.com>\n"
               "Date:   Mon Jul 7 13:58:57 2023 +0200\n\n    Fix scanner\n\n"
               "    Signed-off-by: Max Mustermann <max@example.com>\n")
        out = self.san.sanitize(log, ctx, kind="prose")
        self.assertNotIn("Erika", out)
        self.assertNotIn("Mustermann", out)
        self.assertIn("Date:   2023-07-07", out)
        owners = self.san.sanitize("/src/ @emusterfrau @team/devices\n", self.san.new_document(),
                                   kind="codeowners")
        self.assertEqual(owners, "/src/ <PERSON_1> @team/devices\n")

    def test_pipeline_names_and_exclusions(self):
        with tempfile.TemporaryDirectory() as d:
            raw, clean, rep = Path(d, "raw"), Path(d, "clean"), Path(d, "rep")
            (raw / "jira").mkdir(parents=True)
            (raw / "jira" / "XY-7.json").write_text(json.dumps(JIRA), encoding="utf-8")
            (raw / "jira" / "shot.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00")
            (raw / "git").mkdir()
            (raw / "git" / "CODEOWNERS").write_text("* @emusterfrau\n", encoding="utf-8")
            (raw / "confluence" / "~erika.musterfrau").mkdir(parents=True)
            (raw / "confluence" / "~erika.musterfrau" / "notes.md").write_text("private", encoding="utf-8")
            summary = run(raw, clean, rep, CFG, use_ner=False, offline=False)
            outs = sorted(p.relative_to(clean).as_posix() for p in clean.rglob("*") if p.is_file())
            self.assertEqual(outs, ["git/CODEOWNERS__sanitized", "jira/XY-7__sanitized.json"])
            self.assertEqual(summary["status"], {"sanitized": 2, "excluded": 1})
            self.assertEqual(summary["excluded_by_reason"], {"image": 1})

    def test_write_error_does_not_stop_the_run(self):
        from unittest import mock
        import sanitizer.pipeline as pl
        real = pl._write_exclusive

        def failing(target, text):
            if "bad" in target.name:
                raise OSError("path too long")
            return real(target, text)
        with tempfile.TemporaryDirectory() as d, mock.patch.object(pl, "_write_exclusive", failing):
            raw = Path(d, "raw")
            raw.mkdir()
            (raw / "bad.md").write_text("Author: Max Mustermann", encoding="utf-8")
            (raw / "good.md").write_text("Author: Max Mustermann", encoding="utf-8")
            summary = run(raw, Path(d, "clean"), Path(d, "rep"), CFG, use_ner=False, offline=False)
            self.assertEqual(summary["status"], {"error": 1, "sanitized": 1})
            self.assertEqual(summary["errors_by_type"], {"write_failed": 1})


if __name__ == "__main__":
    unittest.main()
