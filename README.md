# Sanitizer for the review-agent RAG (phase 4: data anonymization)

Reads the raw exports (Jira, Confluence, GitLab, Jama, Axivion), replaces personal
data and secrets, and writes each file to the clean zone under a new name:

| raw file | sanitized file |
| --- | --- |
| `UC-24__Uebernahme....json` | `UC-24__Uebernahme...__sanitized.json` |
| `KnowledgeLetter.pdf` | `KnowledgeLetter__pdf__sanitized.md` |
| `src/main.c` | `src/main__sanitized.c` |
| `CODEOWNERS` | `CODEOWNERS__sanitized` |
| `shot.png` | not written; listed in the report as `excluded: image` |

The suffix is set by `output_suffix` in `config.yaml`. Only files with that suffix go into
the index.

The output is **pseudonymized** data, not anonymous data (feedback, section 2). Ticket IDs
and URLs stay, so GDPR still applies.

## Running it

```bash
cd anonymizer
pip install -r requirements.txt
python -m spacy download de_core_news_lg
python -m spacy download en_core_web_lg

# 1. pilot: 30 random files per source folder (jira/, confluence/, gitlab/, jama/, axivion/)
python sanitize.py run --input /data/raw --output /data/clean_pilot --sample 30
# 2. look for personal data that is still there, then read some files by hand
python sanitize.py scan --input /data/clean_pilot
# 3. full run (use --resume if it stops)
python sanitize.py run --input /data/raw --output /data/clean --workers 4
```

For real data, use the container (`Dockerfile`) and run it with `--network none`. The script
also blocks network sockets itself; `--allow-network` turns that off.

The report goes to `reports/` and is kept apart from the clean zone, because it lists the
raw file names:
- `report_*.csv`: one line per file with status, the replacement counts, review flags, and the persons in charge that were kept
- `summary_*.json`: totals, including how many files were excluded by type
- `residual_findings_*.csv`: what `scan` found in the clean zone, with the values masked

## What gets replaced

| What | How |
| --- | --- |
| Names in metadata fields (assignee, reporter, author, comment author, watcher, reviewer, committer, last_updated_by, …) | `<PERSON_n>` |
| Names in free text | Names from this file's metadata, label lines (`Author:`, `@author`, `Signed-off-by:`, `Assignee:`, …), the optional known-persons list, and Presidio NER (German and English) |
| `[~user]` and `@user` mentions | `<PERSON_n>`. Group mentions (`@team/devices`) stay |
| E-mail addresses and phone numbers | `<EMAIL_n>`, `<PHONE_n>` |
| Account IDs, avatar URLs, e-mail fields, user keys | The field is removed from the JSON |
| Personal Confluence spaces (`~first.last@…`) and profile or avatar URLs | `<PERSONAL_SPACE>`, `<PERSONAL_URL>`. Folders named `~…` are not processed |
| Secrets (GitLab/GitHub tokens, AWS keys, JWTs, Bearer tokens, private keys, `password=…`, `user:pass@` in URLs, Azure keys) | `<SECRET>` |
| Public IP addresses | `<IP_ADDRESS_n>`. Private ranges stay, and so do version numbers |
| Timestamps | Cut to the day (`timestamp_precision: month` is also possible) |
| Customers, suppliers, serial numbers | `custom_terms` and `serial_number_patterns` in the config |
| Absence, health and evaluative remarks | The file is flagged in the report. With `review_keywords_action: redact_sentence` the sentence is removed instead |
| Images, audio, video, archives, binaries, EA models, `.doc` | Not processed; listed with the reason |

Placeholders are numbered **per document**. `<PERSON_1>` in one file is unrelated to
`<PERSON_1>` in another file, and no mapping table is written (feedback, section 2).

## Persons in charge

The names listed under `keep_persons` in `config.yaml` stay in the output, so a developer
knows whom to ask. This goes against the feedback rule "names in metadata must always be
removed". Before the real run, record it in the legitimate-interest weighing and get the data
protection officer's OK. Keep the list short and give each name its role.

## Known limits

- Without NER (`--no-ner`), names that appear only in free text are **not** found.
  `scan --no-ner` is blind to them too. Use `--no-ner` for tests only.
- NER detection is never complete. Measure the recall on the pilot sample (section 5 of the
  feedback): for each sampled file, count the names that were replaced and the names that
  were missed, then write the rate down before the full run.
- In code, NER reads the comments only (`ner.on_code: comments`), because it marks too many
  identifiers as names. A name inside an identifier (`mustermann_config`) is found only through
  the known-persons list, so a `known_persons.csv` from the GitLab/Jira user list helps a lot.
- `scan` uses the same detectors as `run`, so it cannot find what `run` missed. It is a
  check against mistakes in the run, not a replacement for reading samples by hand.
- When a short text such as a comment or title has no clear language, both the German and
  the English model run on it.
- Presidio's own e-mail and URL recognizers are switched off: they download a domain list
  from the internet. E-mails are found by the pipeline's own rules.
- Images inside PDF and Office files are skipped (MarkItDown without an LLM or OCR). Scanned
  PDFs come out as `error: no_text_extracted`.
- This script does not delete the raw export. Delete it yourself after you have checked
  the run.

Tests on made-up data: `python -m unittest discover -s tests`. The NER tests
(`tests/test_ner.py`) run only where Presidio and both spaCy models are installed; the GitLab CI
job skips them.
