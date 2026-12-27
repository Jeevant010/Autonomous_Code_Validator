# HANDOFF FOR ANOTHER LLM / NEW CHAT

This file is a complete state handoff for the **Autonomous Code Validator (ACV)** work in this repository. It is meant to be pasted into a new chat or given to another model so the next assistant does not have to rediscover the architecture, experiments, bugs, or next steps.

Date of snapshot: **2026-12-22**
Repository: `/home/jeevant/Desktop/RLVR/Autonomous_Code_Validator`

---

## 0. Short prompt for the next LLM

> Read this handoff, inspect the files it names, and continue the real technical work. The deterministic gate is the authority. Do not trust model confidence. Do not claim universal vulnerability detection or an independent held-out benchmark. First verify the current state with `pytest`, `ruff`, `mypy`, and the benchmark/audit scripts described below. Then work on the open items in Section 11.

---

## 1. What this project is

ACV is a deterministic verifier for security patches and generated code.

A candidate patch is accepted only when all of the following are true:

```text
oracle_ok            # the trusted exploit reproduces on the vulnerable baseline
security_pass        # the same exploit no longer succeeds on the candidate
behavior_pass        # the behaviour/regression tests still pass
checker_pass         # no new blocking checker finding is introduced
```

The model is a **proposer**, not a judge. The model never decides acceptance. Its confidence is recorded but has no authority.

The system has three layers:

1. **Single-file calibration pack** — 11 small security workers, 44 labelled candidates.
2. **Project/multi-file pack** — `project_workers/` with a complete base tree, trusted PoC/tests outside the tree, overlays and multi-file diffs.
3. **Real-repository path** — `repo_tasks/` clones pinned GitHub repositories, installs declared dependencies into a private directory, runs trusted PoCs and behaviour suites, and judges candidate diffs.

---

## 2. Current measured results

### 2.1 Calibration pack (`security_workers/`)

- 11 tasks, 10 CWE classes, 44 labelled candidates.
- Audit: **42/44 correct verdicts (95.5%)**.
- False pass: `cmd_runner/sh_c_filter`.
- False rejection: `sql_lookup/benign`.
- Checker qualification on the 44 candidates:
  - `acv-rules`: TP 28, FP 1, FN 5, TN 21; precision 96.6%, recall 84.8%, F1 90.3%.
  - `bandit`: TP 17, FP 3, FN 16, TN 19; precision 85.0%, recall 51.5%, F1 64.2%.
  - `semgrep`: not installed.
- These are calibration results, not a public benchmark.

### 2.2 Real-repository suite (`repo_tasks/`)

Seven repositories, 20 executable scenarios:

| Project | CWE | Files | Lines | Scenarios |
|---|---:|---:|---:|---:|
| GitPython (`CVE-2022-24439`) | CWE-78 | 72 | 25,282 | 3/3 |
| Jinja2 (`CVE-2024-22195`) | CWE-79 | 61 | 22,371 | 3/3 |
| PyYAML (`CVE-2020-14343`) | CWE-502 | 79 | 17,082 | 3/3 |
| Requests (`CVE-2023-32681`) | CWE-200 | 35 | 10,729 | 3/3 |
| urllib3 (`CVE-2023-45803`) | CWE-200 | 75 | 27,795 | 3/3 |
| sqlparse (`CVE-2024-4340`) | CWE-674 | 35 | 7,397 | 3/3 |
| Click clean control | CWE-None | 71 | 17,551 | 2/2 |
| **Total** | **5 CWEs + clean control** | **428** | **128,207** | **20/20** |

For every CVE task the scenarios are:

1. **baseline** — no patch; expected REJECT because the exploit reproduces.
2. **upstream fix** — the real fix commit; expected ACCEPT.
3. **half fix** — a task-specific plausible but incomplete patch; expected REJECT.

The Click clean control has:

1. clean baseline — expected ACCEPT.
2. injected backdoor mutant — expected REJECT (caught by the checker).

Current totals in `reports/repo_benchmark.json`:

```json
{
  "tasks": 7,
  "cases": 20,
  "agreements": 20,
  "disagreements": 0,
  "false_accepts": 0,
  "false_rejects": 0,
  "checker_only_correct": 8,
  "dynamic_only_correct": 19,
  "full_gate_correct": 20
}
```

### 2.3 Ablation (the key finding)

On the same 20 real-repository scenarios:

| Decision rule | Correct |
|---|---:|
| Static checker only (`acv-rules`) | **8 / 20** |
| Dynamic evidence only (PoC + tests) | **19 / 20** |
| Full deterministic gate | **20 / 20** |

The static checker misses vulnerable baselines and incomplete fixes. Dynamic evidence alone misses the injected Click backdoor because the task PoC does not trigger it. The full gate is the only arm that reaches 20/20.

### 2.4 Live model-as-proposer run

`scripts/benchmark_model_repair.py` with `openai/gpt-oss-120b` via Groq:

- 11 / 11 proposals evaluated.
- 10 / 11 passed the executable gate (oracle + exploit + tests).
- 8 / 11 passed the full gate including the checker.
- 2 executable-valid repairs were rejected only by the checker: `path_reader`, `url_fetcher`.
- `ssrf_redirect` was rejected by the behaviour suite.
- 16,196 total tokens; 35,048 ms total model latency.
- 0 provider or parsing errors.
- Model confidence was high on rejected proposals too; it is recorded, not trusted.

This is one model, one prompt, one run over the calibration set. It is a measurement harness, not a universal claim about model quality.

### 2.5 Blind detection probe

`scripts/benchmark_detection.py` shows vulnerable and fixed modules in randomized order with no
exploit, tests, CWE, title, or summary. Latest one-run probe with `openai/gpt-oss-120b` on the
11 calibration tasks:

- 33 / 33 correct across 3 runs.
- 0 uncertain answers.
- mean confidence 0.99.
- 21,933 tokens; 73,848 ms total latency.
- This is a calibration probe, not a held-out detection benchmark.

See `reports/detection_benchmark.json` and `reports/detection_benchmark.md`.

### 2.6 Mutation audit pilot

`scripts/mutation_audit.py` mutates the upstream fix only on lines changed by that fix and runs the full gate on each mutant.

Current pilot over six CVE tasks:

- 12 mutants generated.
- 11 killed by the gate.
- 1 survivor, inspected as an **equivalent mutant**:
  - sqlparse `sqlparse/sql.py:215`, replacing `if token.is_group` with `if True`.
  - `Token.flatten()` yields `self`, so the mutation does not change behaviour.
- PyYAML produced 0 mutants because its changed lines did not contain operators supported by the current mutation generator. This is a pilot, not full mutation coverage.

See `reports/mutation_audit.json` and `reports/mutation_audit.md`.

---

## 3. Core invariants and design decisions

1. **The deterministic gate is authoritative.** Model review and repair are advisory.
2. **Oracle sensitivity:** if the exploit does not reproduce on the vulnerable baseline, the result is rejected as a broken fixture.
3. **Differential checker findings:** pre-existing findings in the repository do not block an innocent patch; only findings introduced by the patch matter.
4. **Protected evidence:** a candidate patch may not modify tests, PoCs, harness files, `conftest.py`, `pytest.ini`, etc.
5. **Clean baseline vs CVE baseline:** clean controls expect the PoC to be blocked; CVE tasks expect it to reproduce.
6. **Repository intake is explicit:** cloning and dependency installation need network access; the gate itself is offline after preparation.
7. **Process limits are not a sandbox.** Current execution uses wall-clock timeout, CPU limits, address-space limit, file-size limit, open-file limit, process-group cleanup, and a stripped environment. There is no network namespace or filesystem jail.
8. **Model provenance is observability, not evidence.** The gate never reads model name, confidence, quantization, or prompt as a verdict signal.
9. **Report claims must match measured data.** If a number changes, regenerate the reports and evidence manifest.

---

## 4. Important bugs fixed and factual corrections

### 4.1 Git executable not found in repo intake

Fresh full benchmark initially returned 19/20. GitPython failed with:

```text
ImportError: Bad git executable
```

Cause: `src/acv/repo_intake.py` hardcoded `PATH=/usr/local/bin:/usr/bin:/bin`, while this environment has `git` at `/app/bin/git`.

Fix: `_runtime_path()` preserves the host `PATH` and prepends the directory containing `git`. Added regression test in `tests/test_repo_intake.py`.

After the fix, the full benchmark produced 20/20.

### 4.2 Corrected CVE/CWE metadata

- `urllib3`: old task id `urllib3_cve_2023_43848` was wrong. Corrected to `urllib3_cve_2023_45803` and **CVE-2023-45803**, CWE-200.
- `Requests`: CWE-522 was wrong for this advisory. Corrected to CWE-200.
- `sqlparse`: `CVE-2024-4340`, CWE-674.
- Report totals corrected from 374 files / 119,610 LOC to **428 files / 128,207 LOC**.
- sqlparse corrected to 35 files / 7,397 lines; Click to 71 files / 17,551 lines.
- Removed inaccurate claims such as “unbypassable”, “kernel containment”, “ReDoS in sqlparse”, and “56 native Click tests”.
- Added explicit scope language: the 7-repo suite is a **curated real-repository validation suite**, not an independent held-out benchmark.

### 4.3 Checker false positives reduced

The real GitPython code exposed false positives in `acv-rules`:

- `split_token = "..."` was treated as a hardcoded secret.
- A reflog format string containing `<{}>` was treated as HTML.

`src/acv/checkers/builtin.py` was tightened:
- secret literals must look credential-like (length, no whitespace, mixed characters);
- HTML findings require a real HTML tag, not any `<` character.

Calibration qualification still reports the same TP/FP/FN/TN and F1 for `acv-rules`.

---

## 5. Repository map

### Core modules (`src/acv/`)

| File | Role |
|---|---|
| `models.py` | Typed records: tasks, candidates, checker findings, project/repo results |
| `manifest.py` | Single-file task loading/discovery |
| `runner.py` | Single-file candidate evaluation, source/patch gate |
| `sandbox.py` | Process limits, safe environment, process-group timeout |
| `projects.py` | Multi-file project task loading, overlays, multi-file diffs, checker scope |
| `repo_intake.py` | Real Git repo clone, dependency install, PoC/test/checker gate, PATH fix |
| `repo_tasks.py` | Load/discover `repo_tasks/` |
| `repo_report.py` | HTML dashboard renderer and ablation computation |
| `mutation.py` | Deterministic AST mutations of fixed lines |
| `detection.py` | Blind pairwise detection prompt, schema, and scoring |
| `stale.py` | Probe whether a CVE is still live on the default branch |
| `harden.py` | Build a local hardening branch and PR body after gate acceptance |
| `repair.py` | Model proposes full replacement worker; gate judges |
| `review.py` | Advisory model review compared with gate |
| `server.py` | FastAPI API, UI, allowlisted report routes |
| `checkers/builtin.py` | `acv-rules` deterministic AST/regex checks |
| `checkers/registry.py` | Checker adapter registry |
| `checkers/bandit_adapter.py` | Bandit adapter |
| `checkers/semgrep_adapter.py` | Semgrep adapter (optional) |
| `task_import.py` | User task bundle validation/import |
| `features.py` | Environment-controlled feature flags |
| `web/index.html`, `web/styles.css`, `web/app.js` | Local research console |

### Scripts

| Script | Purpose |
|---|---|
| `scripts/benchmark_repos.py` | Runs real-repo suite, writes `reports/repo_benchmark.json` and `repo_dashboard.html` |
| `scripts/benchmark_detection.py` | Runs blind pairwise detection; writes detection report |
| `scripts/benchmark_model_repair.py` | Runs live model proposals through the gate; writes model report |
| `scripts/mutation_audit.py` | Mutates upstream fixes and runs the gate; writes mutation report |
| `scripts/evidence_manifest.py` | Hashes artifacts, records pinned commits and totals |
| `scripts/demo_real_repo.py` | Single Jinja2 real-repo demo |
| `scripts/harden_real_cve.py` | Hardening demo/helper |

### Task packs

| Path | Contents |
|---|---|
| `security_workers/` | 11 calibration tasks |
| `project_workers/` | `doc_portal` synthetic multi-file project + `gitpython_cve_2022_24439` vendored real package case |
| `repo_tasks/` | 7 real GitHub repository tasks with pinned commits, PoCs, functional tests |

### Important report artifacts

| File | Contents |
|---|---|
| `reports/PROFESSOR_SUMMARY.md/.html/.pdf` | One-page (3-page rendered) evidence summary |
| `reports/PROJECT_EVALUATION_REPORT.html/.pdf` | Formal project report |
| `reports/PROJECT_REPORT_DIRECT.html/.pdf` | Direct report variant |
| `reports/repo_dashboard.html` | Self-contained 7-repo dashboard with ablation cards |
| `reports/repo_benchmark.json` | Per-case machine-readable real-repo results |
| `reports/results.json` | 44-candidate calibration audit |
| `reports/checkers.json` | Checker qualification |
| `reports/model_repair_benchmark.json/.md` | Model-proposer run; executable-gate vs full-gate scores |
| `reports/detection_benchmark.json/.md` | Blind pairwise detection probe |
| `reports/mutation_audit.json/.md` | Mutation audit pilot |
| `reports/EVIDENCE_MANIFEST.json/.md` | SHA-256 hashes, pinned commits, artifact list, totals |
| `docs/END_TO_END_WORKFLOW.md` | Operational manual |
| `docs/RESEARCH_PLAN.md` | Research plan / scope |
| `docs/ieee_report.tex` | IEEE-style paper source |
| `presentation/Autonomous_Code_Validator_Presentation.pptx` | Slides |

---

## 6. Exact reproduction commands

From repository root:

```bash
# 1. Tests and static checks
uv run pytest -q
uv run ruff check .
uv run mypy src
node --check src/acv/web/app.js

# 2. Calibration audit + checker qualification
uv run acv audit
uv run acv qualify

# 3. Project cases
uv run acv projects
uv run acv verify-project doc_portal --candidate gold
uv run acv verify-project doc_portal --candidate absolute_only
uv run acv verify-project gitpython_cve_2022_24439 --candidate gold
uv run acv verify-project gitpython_cve_2022_24439 --candidate clone_only

# 4. Real repository suite
uv run acv repo-list
uv run acv repo-verify gitpython_cve_2022_24439
uv run acv repo-verify gitpython_cve_2022_24439 --diff my_fix.diff
uv run python scripts/benchmark_repos.py

# 5. Blind detection + model-as-proposer benchmarks
uv run python scripts/benchmark_detection.py --model openai/gpt-oss-120b --runs 1
uv run python scripts/benchmark_model_repair.py --model openai/gpt-oss-120b
# retry only failed rows after a transient provider/rate-limit error
uv run python scripts/benchmark_model_repair.py --model openai/gpt-oss-120b --resume

# 6. Mutation audit
uv run python scripts/mutation_audit.py --max-mutants 3
# or one task:
uv run python scripts/mutation_audit.py --only gitpython_cve_2022_24439 --max-mutants 3

# 7. Evidence manifest (run after commit to record clean HEAD)
uv run python scripts/evidence_manifest.py

# 8. Console
uv run acv serve --host 127.0.0.1 --port 8017
```

Notes:

- `acv audit` and `acv qualify` write `reports/results.json`, `reports/summary.md`, `reports/checkers.json`, `reports/checkers.md`.
- `benchmark_repos.py` needs network access to clone pinned GitHub commits and install dependencies into private `.acv-deps` directories.
- The current `reports/checkers.json` runtime was measured under a loaded machine; runtime varies. F1/precision/recall are the stable metrics.
- The console is at `http://127.0.0.1:8017/`; reports are at:
  - `/reports/PROFESSOR_SUMMARY.html`
  - `/reports/repo_dashboard.html`
  - `/reports/PROJECT_EVALUATION_REPORT.html`
  - `/reports/PROJECT_REPORT_DIRECT.html`

---

## 7. Current verification status

Last checked:

- **114 tests** collected/passing (verify with `pytest --collect-only -q`).
- `ruff check .`: clean.
- `mypy src`: clean (30 source files).
- `node --check src/acv/web/app.js`: clean.
- Fresh full real-repo benchmark: **20/20**.
- Blind detection probe: **33/33** calibration pairs correct across 3 runs, 0 uncertain.
- Mutation audit: **11/12 killed** (one equivalent survivor).
- Model proposer run: **10/11 executable gate accepted**, **8/11 full gate accepted**, 2 checker-only rejections, 0 provider errors.
- Server health: OK, 11 tasks and 2 project tasks.

Working tree is intentionally **not committed**. The `urllib3` rename appears as a delete + untracked directory until staged. The evidence manifest records `dirty: true` until you commit; after committing run `scripts/evidence_manifest.py` again so the manifest records the clean revision.

---

## 8. What not to claim

- Do **not** claim universal vulnerability detection.
- Do **not** claim the 7-repo curated suite is an independent held-out benchmark.
- Do **not** claim the model run establishes general repair performance.
- Do **not** claim process limits are a container/VM sandbox.
- Do **not** claim a new CVE was discovered; the repo tasks use public CVEs and upstream fixes as ground truth.
- Do **not** present “nobody has ever done this” as a fact. The defensible claim is “to our knowledge, this exact combination has not been reported.”
- Do **not** claim a surviving mutant is automatically a vulnerability; it is an evidence-gap candidate requiring human review.

---

## 9. Open technical work (priority order)

1. **Improve mutation audit coverage**
   - Current operators: compare, boolop, if-true, for-empty, return-none, bool constant.
   - PyYAML currently produces zero mutants because its changed lines are registration calls without these operators.
   - Add operators for call arguments, string tags, attribute/name substitutions, and exception handlers; rerun on all six CVE tasks.
   - Inspect every survivor; separate equivalent mutants from real evidence gaps.

2. **Held-out repository set**
   - Add 5–10 repositories not used to tune the gate.
   - Pre-register task selection, expected verdicts, and metrics.
   - Do not tune after seeing results.

3. **Model / quantization matrix**
   - Run 2–3 models, quantized and unquantized, multiple temperatures/seeds.
   - Report gate acceptance, rejection reasons, token counts, latency, and confidence calibration.

4. **Isolation for critical code**
   - Add a container/gVisor runner with no network, read-only base, disposable workspace.
   - Current runner is process-limits only.

5. **More mutation operators and evidence-gap closure**
   - When a survivor is a real gap, add a PoC/test that kills it, then re-run mutation audit and benchmark to measure improvement.

---

## 10. Key file/result details to preserve

- `reports/repo_benchmark.json` totals must stay:
  `tasks=7, cases=20, agreements=20, false_accepts=0, false_rejects=0, checker_only_correct=8, dynamic_only_correct=19, full_gate_correct=20`.
- `reports/results.json` calibration summary: 42/44, 11 tasks, 10 CWE classes.
- `reports/checkers.json`: `acv-rules` F1 90.3%, Bandit F1 64.2%.
- `reports/model_repair_benchmark.json`: `openai/gpt-oss-120b`, 11 evaluated, 10 executable-gate accepted, 8 full-gate accepted, 2 checker-only rejections.
- `reports/detection_benchmark.json`: 11 calibration tasks × 3 runs, 33/33 correct, 0 uncertain.
- `reports/mutation_audit.json`: 6 tasks, 12 mutants, 11 killed, 1 survivor, kill rate 0.9167.
- `reports/EVIDENCE_MANIFEST.json`: artifacts, pinned commits, SHA-256 hashes, totals, dirty flag.

---

## 11. How to continue in a new chat

1. Read this file and `reports/PROFESSOR_SUMMARY.md`.
2. Run the quick checks in Section 6.
3. Inspect `reports/mutation_audit.md` and `src/acv/mutation.py` before extending mutation operators.
4. Do not redo the report rewrite or metadata corrections; they are already applied.
5. Do not add more synthetic tasks before improving the real-repository suite and mutation audit.
6. Keep the gate deterministic and keep model output advisory.
7. After any result change, regenerate:
   - `reports/repo_benchmark.json` + `reports/repo_dashboard.html` (if repo results changed)
   - `reports/PROJECT_EVALUATION_REPORT.html/.pdf` (if report claims changed)
   - `reports/EVIDENCE_MANIFEST.json/.md` (always after final changes)
