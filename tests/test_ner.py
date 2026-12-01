"""NER tests on made-up data. Skipped when Presidio or the spaCy models are not installed."""
import importlib.util
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sanitizer.config import load_config            # noqa: E402

HAVE_NER = all(importlib.util.find_spec(m) for m in
               ("presidio_analyzer", "de_core_news_lg", "en_core_web_lg"))


@unittest.skipUnless(HAVE_NER, "Presidio / spaCy models not installed")
class NerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from sanitizer.netguard import block_network
        from sanitizer.pipeline import build_sanitizer
        block_network()                    # the NER path must work with no network at all
        cfg = load_config(Path(__file__).resolve().parents[1] / "config.yaml")
        cfg["keep_persons"] = [{"name": "Anna Beispiel", "role": "Project owner"}]
        cls.san = build_sanitizer(cfg, use_ner=True)

    def clean(self, text, kind="prose"):
        return self.san.sanitize(text, self.san.new_document(), kind)

    def test_free_text_english(self):
        out = self.clean("The process was discussed with Daniel Musterberg. The page was shared "
                         "with Klaus Beispielmann. A decision is needed from Mr. Beispielmann. "
                         "Ask Anna Beispiel about the Axivion and Conan findings.")
        for name in ("Musterberg", "Klaus", "Beispielmann"):
            self.assertNotIn(name, out)
        self.assertIn("Mr. <PERSON_2>", out)          # same person, same placeholder
        self.assertIn("Ask Anna Beispiel", out)        # person in charge stays
        self.assertIn("Axivion and Conan", out)        # tools stay

    def test_free_text_german(self):
        out = self.clean("Herr Gerhard Fantasiewald hat die Messprotokolle geprüft, Frau Sabine "
                         "Erfundenheim war im Urlaub. Das Gerät X100 nutzt Conan und Jama.")
        self.assertNotIn("Fantasiewald", out)
        self.assertNotIn("Erfundenheim", out)
        self.assertIn("Herr <PERSON_1>", out)          # title kept, name replaced
        self.assertIn("X100 nutzt Conan und Jama", out)

    def test_short_german_text_has_no_false_names(self):
        self.assertEqual(self.clean("Ich bin ab Montag nicht da."), "Ich bin ab Montag nicht da.")

    def test_code_comments_only(self):
        src = ('// TODO(kbeispielmann): ask Sabine Erfundenheim\n'
               '#include "Lib.h"\nclass August { int Erika = 1; };\n')
        out = self.clean(src, kind="code")
        self.assertNotIn("Erfundenheim", out)
        self.assertIn("class August { int Erika = 1; }", out)   # identifiers untouched

    def test_username_linked_to_person(self):
        ctx = self.san.new_document()
        ctx.add_name("Erika Musterfrau")
        self.san.sanitize("Assignee: Erika Musterfrau", ctx)
        self.assertEqual(self.san.sanitize("[~emusterfrau] please check", ctx),
                         "<PERSON_1> please check")

    def test_email_text_needs_no_network(self):
        out = self.clean("Rückfragen an theodora.probefrau@example.com, Theodora Probefrau.")
        self.assertNotIn("probefrau", out.lower())


if __name__ == "__main__":
    unittest.main()
