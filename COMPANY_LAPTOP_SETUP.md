# RAG sanitizer: from GitHub to the company GitLab, step by step

The commands below are for **Windows PowerShell**. Where Mac or Linux is different, it is
shown on the next line. Replace everything in `<...>` with your own value.

---

## 0. Download the code (on the company laptop, no login needed)

1. Open https://github.com/f11691/rag-sanitizer-public in the browser.
2. Click the green **Code** button, then **Download ZIP**.
3. If the company network blocks GitHub, ask IT how to bring in a small code file.
   Do not try to get around the block.

## 1. Check the company laptop

Open PowerShell (Mac: Terminal) and type:

```
git --version
python --version
```

- You need git, and Python 3.10, 3.11 or 3.12. Python 3.11 is the safest choice.
- If one of them is missing, install it from the company software center, or ask IT.
- On Windows, if `python` opens the Microsoft Store, try `py --version` instead and use
  `py -3.11` wherever this guide says `python`.

## 2. Unzip

1. Move the downloaded `rag-sanitizer-public-main.zip`, for example to `C:\Users\<you>\code\`.
2. Right-click the file, choose **Extract All**. Rename the extracted folder to `rag-sanitizer`
   (inside the ZIP it is called `rag-sanitizer-public-main`).
3. Go into the folder:

```
cd C:\Users\<you>\code\rag-sanitizer
# Mac/Linux: cd ~/code/rag-sanitizer
```

You should see `sanitize.py`, `config.yaml`, `README.md`, `sanitizer\` and `tests\`.

## 3. Create the project in the company GitLab (browser)

1. Open the company GitLab and click **New project**, then **Create blank project**.
2. Project name: `rag-sanitizer`. Group: your team's group, or your own namespace.
3. Visibility: **Private**.
4. **Untick "Initialize repository with a README"**. The project must be empty, or the
   first push fails.
5. Click **Create project**. Copy the HTTPS URL that GitLab shows, for example
   `https://gitlab.<company>.net/<group>/rag-sanitizer.git`.

## 4. Turn the folder into a git repo and push it

Run these in the `rag-sanitizer` folder:

```
git init -b main
git config user.name "<your name>"
git config user.email "<your work e-mail>"
git add .
git commit -m "Add RAG sanitizer pipeline"
git remote add origin <the GitLab URL from step 3>
git push -u origin main
```

**When git asks for a password:** many company GitLabs use single sign-on, so your normal
password does not work for git. In that case create a token in GitLab:
avatar, then **Edit profile**, then **Access tokens**, then **Add new token**. Give it the
scopes `read_repository` and `write_repository`. Paste the token when git asks for the
password. Your user name is your GitLab user name.

`git add .` also adds this guide, so it is kept in the company repo.

Afterwards, reload the project page in the browser. You should see 19 files (18 code files and this guide).

**CI:** GitLab runs `.gitlab-ci.yml` (the unit tests) by itself. If the pipeline fails
because it cannot download the `python:3.11-slim` image, your GitLab has no access to
Docker Hub. That does not matter for running the tool; ask the GitLab admins which image
to use instead, or delete `.gitlab-ci.yml`.

## 5. Install the Python packages (one time, about 1 GB)

```
python -m venv .venv
.venv\Scripts\activate
# Mac/Linux: source .venv/bin/activate
pip install -r requirements.txt
python -m spacy download de_core_news_lg
python -m spacy download en_core_web_lg
```

- If `activate` is blocked on Windows ("running scripts is disabled"), leave it out and
  write `.venv\Scripts\python.exe` instead of `python` in every later command.
- If pip or spaCy fail with a connection or SSL error, the company network probably needs
  a proxy. Ask IT for the proxy address and set it before installing:

```
$env:HTTPS_PROXY = "http://<proxy>:<port>"
# Mac/Linux: export HTTPS_PROXY=http://<proxy>:<port>
```

`.venv` is listed in `.gitignore`, so it is never committed.

## 6. Check that everything works

```
python -m unittest discover -s tests -v
```

**All 13 tests must pass.** On the laptop the 6 NER tests run too; in CI they are skipped.

## 7. Set the config (`config.yaml`)

- `keep_persons`: the project owners whose names stay. Give each one a name, role and
  username. Get the DPO's OK for this list first.
- `known_persons_file`: optional CSV of employee names and usernames (column 1 = name,
  further columns = usernames). Keep it **outside** the repo; `.gitignore` blocks
  `known_persons*` and `*.csv`.
- `allowlist_terms`: add your company, product and tool names that must never be treated
  as names (this public copy contains only general tool names).
- `custom_terms`: customer and supplier names.

Commit config changes **without** names in them if the repo is shared. A safer way is to
keep the real `keep_persons` list in a copy of the config outside the repo and run with
`python sanitize.py --config <path to that copy> run ...`.

## 8. Pilot run (one folder per source)

Put the raw exports in a folder **outside** the repo, for example:

```
C:\data\raw\jira\       C:\data\raw\confluence\     C:\data\raw\gitlab\
C:\data\raw\jama\       C:\data\raw\axivion\
```

Then:

```
python sanitize.py run  --input C:\data\raw --output C:\data\clean_pilot --report-dir C:\data\reports --sample 30
python sanitize.py scan --input C:\data\clean_pilot --report-dir C:\data\reports
```

- `--sample 30` takes 30 random files from each source folder.
- The output folder must be new or empty.
- Then open about 20 sanitized files and the matching raw files side by side. Count the
  names that were replaced and the names that were missed, and write the detection rate
  down. The data-protection feedback asks for this before the full run.

## 9. Full run

```
python sanitize.py run --input C:\data\raw --output C:\data\clean --report-dir C:\data\reports --workers 4
```

- If it stops, start the same command again with `--resume` added.
- `C:\data\reports` lists the raw file names, so never index it and never commit it.
- Only files whose names end in `__sanitized` go into the RAG index.
- After you have checked the run, delete the raw exports. The tool never does that itself.

## 10. Later changes

From now on, the company GitLab is the main copy. Work on the laptop:

```
git add <changed files>
git commit -m "<what you changed>"
git push
```

The GitHub copy you downloaded the code from is then no longer needed.
