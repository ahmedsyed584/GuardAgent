# Uploading the project to GitHub

## 1. Before you upload

1. Fill in the placeholders in `paper/guardagent_ieee.tex` (university, e-mail) and, if you want your
   own copyright line, in `LICENSE`.
2. Run the checks locally:
   ```bash
   pip install -r requirements.txt && pip install -e .
   pytest -q
   python experiments/run_experiments.py
   cd paper && pdflatex guardagent_ieee.tex && pdflatex guardagent_ieee.tex && cd ..
   ```
   The experiment run rewrites `results/` and `figures/`. Latency values will differ slightly from the
   paper (they depend on your machine). If you want the paper to match exactly, update the latency
   sentence in Section V-D from `results/latency.json`.
3. Confirm no secrets are present (`.env` is already in `.gitignore`; this project needs no API key
   for the reported results).

## 2. Create the repository

On github.com: **New repository**, name it `guardagent`, leave it empty (no README, no license, no
.gitignore, since the project already has them), choose Public or Private as your instructor requires.

## 3. Push from the command line

```bash
cd guardagent
git init -b main
git add .
git status                      # check that results/, figures/, paper/*.pdf are included
git commit -m "GuardAgent: runtime controls for tool-using agents (course project)"
git remote add origin https://github.com/<your-username>/guardagent.git
git push -u origin main
```

GitHub no longer accepts account passwords for `git push` over HTTPS. Use a personal access token, the
GitHub CLI (`gh auth login`), or an SSH remote (`git@github.com:<your-username>/guardagent.git`).

## 4. Or upload through the web interface

Unzip the archive, open the empty repository, choose **uploading an existing file**, and drag the
folder contents in. The web upload does not keep empty directories and limits a single upload to 100
files; the archive has fewer than that except for `results/logs/` (30 small files), so upload that
folder in a second commit if needed. The `.github/` folder is hidden on some systems: make sure it is
included if you want the CI workflow.

## 5. After pushing

- Open the **Actions** tab and check that the `tests` workflow passes.
- Optionally tag the submission: `git tag -a v0.1.0 -m "course submission" && git push origin v0.1.0`.
- Put the repository URL in the report or on the submission form, as the instructor asks.

## Suggested commit order if you prefer several commits

1. `src/`, `policies/`, `pyproject.toml`, `requirements.txt`, `LICENSE`, `.gitignore`
2. `tests/`, `.github/`, `Makefile`
3. `data/`, `scripts/`, `experiments/`, `examples/`
4. `results/`, `figures/`
5. `paper/`, `README.md`, `docs/`
