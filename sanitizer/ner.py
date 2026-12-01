"""Presidio + spaCy (German and English), local only. No cloud recognizers (feedback section 5)."""
from __future__ import annotations

import logging
import re

_DE = set("der die das und ist nicht mit für ein eine auf dem den zu von im wird werden auch "
          "sich bei oder wir sie es als nach wenn kann muss sind über noch ich bin ab du hat "
          "habe haben war bitte danke ja nein aber schon jetzt dann noch mal hier dort wie was "
          "wer warum weil dass des eines einer zum zur am vom ins durch gegen ohne um".split())
_EN = set("the and is not with for a an on of to in will be also it as after if can must "
          "are this that which from by or we you have has was please thanks yes no but now "
          "then here there how what who why because".split())
# A "name" containing one of these is not a name ("Ich bin", "ab Montag").
FUNCTION_WORDS = _DE | _EN | set(
    "montag dienstag mittwoch donnerstag freitag samstag sonntag monday tuesday wednesday "
    "thursday friday saturday sunday team".split())
# Cut off the start of a detected name: "Herr Max Weber" -> "Max Weber".
TITLES = set("herr frau hr fr mr mrs ms dr prof hallo hi hello hey liebe lieber dear".split())

NER_TO_TYPE = {"PERSON": "PERSON", "PHONE_NUMBER": "PHONE", "EMAIL_ADDRESS": "EMAIL",
               "IBAN_CODE": "IBAN", "CREDIT_CARD": "CREDIT_CARD"}


def guess_language(text: str, languages: list[str]) -> str | None:
    """'de' / 'en', or None when the text gives no evidence (too short)."""
    sample = text.lower()[:5000]
    words = re.findall(r"[a-zäöüß]+", sample)
    de = sum(w in _DE for w in words) + len(re.findall(r"[äöüß]", sample)) / 3
    en = sum(w in _EN for w in words)
    if de == en:
        return None
    lang = "de" if de > en else "en"
    return lang if lang in languages else None


def _chunks(text: str, size: int):
    start = 0
    while start < len(text):
        end = min(len(text), start + size)
        if end < len(text):
            cut = text.rfind("\n", start + size // 2, end)
            end = cut + 1 if cut != -1 else end
        yield start, text[start:end]
        start = end


def _tldextract_offline() -> None:
    """Make any later tldextract use the snapshot shipped with the package, never the web."""
    try:
        import tldextract
        tldextract.tldextract.TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
    except Exception:                          # noqa: BLE001 - tldextract not installed
        pass


class NerEngine:
    def __init__(self, ner_cfg: dict):
        try:
            from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
            from presidio_analyzer.nlp_engine import NlpEngineProvider
        except ImportError as exc:
            raise RuntimeError(
                "Presidio is not installed. Run `pip install -r requirements.txt` and the "
                "spaCy models (see README), or start with --no-ner for a rules-only test run."
            ) from exc
        logging.getLogger("presidio-analyzer").setLevel(logging.ERROR)
        self.languages = list(ner_cfg["languages"])
        self.threshold = float(ner_cfg["score_threshold"])
        self.entities = set(ner_cfg["entities"])
        self.chunk = int(ner_cfg.get("chunk_chars", 20000))
        models = [{"lang_code": l, "model_name": ner_cfg["models"][l]} for l in self.languages]
        nlp_engine = NlpEngineProvider(
            nlp_configuration={"nlp_engine_name": "spacy", "models": models}).create_engine()
        registry = RecognizerRegistry(supported_languages=self.languages)
        registry.load_predefined_recognizers(languages=self.languages, nlp_engine=nlp_engine)
        # These two use tldextract, which downloads the public suffix list from the internet.
        # E-mails and URLs are handled by our own rules, so they are not needed here.
        for name in ("EmailRecognizer", "UrlRecognizer"):
            try:
                registry.remove_recognizer(name)
            except Exception:                  # noqa: BLE001 - not loaded in this version
                pass
        _tldextract_offline()
        self.analyzer = AnalyzerEngine(nlp_engine=nlp_engine, registry=registry,
                                       supported_languages=self.languages)

    def find(self, text: str, fallback_language: str | None = None):
        """Yield (start, end, our_type, score).

        Language: guessed from the text; for short text the document's language; if that is
        unknown too (short code comments, titles), all models run and the results are joined.
        """
        for offset, chunk in _chunks(text, self.chunk):
            if not chunk.strip():
                continue
            lang = (guess_language(chunk, self.languages) if len(chunk) >= 40 else None) \
                or fallback_language
            for l in ([lang] if lang else self.languages):
                for r in self.analyzer.analyze(text=chunk, language=l,
                                               score_threshold=self.threshold):
                    if r.entity_type in self.entities and r.entity_type in NER_TO_TYPE:
                        yield offset + r.start, offset + r.end, NER_TO_TYPE[r.entity_type], r.score
