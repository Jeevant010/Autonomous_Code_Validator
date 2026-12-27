# Autonomous Code Validator — Evidence Summary

**One-line claim:** a deterministic gate that accepts a security fix only when the attack is blocked, the behaviour tests pass, and the checker sees no new blocking finding — measured on both controlled calibration tasks and real third-party Python repositories.

## Measured results

| Evidence set | Scale | Result |
| :--- | :--- | :--- |
| Calibration corpus | 11 tasks, 44 candidate implementations, 10 CWE classes | **42 / 44** correct verdicts (95.5%) |
| Checker qualification (same 44 candidates) | `acv-rules` vs Bandit | F1 **90.3%** vs **64.2%**; precision **96.6%** vs **85.0%**; recall **84.8%** vs **51.5%** |
| Real-repository suite | 7 pinned GitHub projects, 20 executable scenarios, 428 Python files, 128,207 lines | **20 / 20** expected verdicts; **0** false accepts, **0** false rejects |
| Live model-repair run | 11 calibration tasks, `openai/gpt-oss-120b` via Groq | **10 / 11** executable gate accepted; **8 / 11** full gate accepted (2 checker-only) |
| Blind detection (calibration) | 11 pairs × 3 runs, `openai/gpt-oss-120b` | **33 / 33** correct; no exploit/tests/CWE shown |
| Mutation stress test (pilot) | 6 CVE tasks, 12 fix-line mutants | **11 / 12** killed; 1 survivor inspected as equivalent |

## The real-repository suite

Six documented CVEs plus one clean negative control:

| Project | CWE | Files / LOC | Scenario result |
| :--- | :--- | ---: | :---: |
| GitPython (`CVE-2022-24439`) | CWE-78 | 72 / 25,282 | 3/3 |
| Jinja2 (`CVE-2024-22195`) | CWE-79 | 61 / 22,371 | 3/3 |
| PyYAML (`CVE-2020-14343`) | CWE-502 | 79 / 17,082 | 3/3 |
| Requests (`CVE-2023-32681`) | CWE-200 | 35 / 10,729 | 3/3 |
| urllib3 (`CVE-2023-45803`) | CWE-200 | 75 / 27,795 | 3/3 |
| sqlparse (`CVE-2024-4340`) | CWE-674 | 35 / 7,397 | 3/3 |
| Click (clean control) | CWE-None | 71 / 17,551 | 2/2 |
| **Total** | **5 CWEs + clean control** | **428 / 128,207** | **20/20** |

For every CVE task the three scenarios are:

1. **Baseline** — no patch; expected **REJECT** because the exploit reproduces.
2. **Upstream fix** — the real fix commit; expected **ACCEPT**.
3. **Half-fix** — a task-specific, plausible but incomplete patch; expected **REJECT** because a real attack path remains.

The half-fixes are not one shared stub: they are generated per task (for example, removing one PyYAML constructor while leaving another, stripping the body on one urllib3 redirect path but not all paths, catching `RecursionError` too late in sqlparse, blocking only `clone_from` in GitPython while leaving remote fetch open, or blocking one Jinja2 event name).

## The ablation that matters

The same 20 real-repository scenarios were scored with one signal at a time:

| Decision rule | Correct | Failure mode exposed |
| :--- | :---: | :--- |
| Static checker only (`acv-rules`) | **8 / 20** | 6 vulnerable baselines and 6 incomplete fixes look clean |
| Dynamic evidence only (PoC + tests) | **19 / 20** | the injected Click backdoor is not triggered by the task PoC and would be accepted |
| **Full deterministic gate** | **20 / 20** | none on this suite |

This is the central empirical argument: static analysis and executable evidence are complementary. A checker-only gate misses incomplete real-world fixes; a PoC-only gate misses a non-triggered backdoor in a clean repository.

## Mutation stress test: testing the verifier itself

A verifier can be lucky on a small set of known fixes. To stress it, we mutate the **upstream fix on the lines the fix changed** and run the full gate on each mutant. The mutant is killed if the gate rejects it; a survivor is a candidate evidence gap.

Pilot result: **12 mutants across 6 CVE tasks, 11 killed**. The one survivor was inspected: it replaces `if token.is_group` with `if True` in sqlparse, but `Token.flatten()` yields `self`, so the mutation is semantically equivalent — not a vulnerability. The pilot also found that PyYAML had no applicable mutation operators on its changed lines, so this is a pilot, not full mutation coverage.

This gives the project a second, independent way to audit the gate: not just “does it accept the gold fix?” but “does it reject plausible semantic damage to the fix?”

## The model result

`scripts/benchmark_model_repair.py` asks the model for a full replacement worker, then runs the same deterministic gate. The model is never asked to grade itself and its confidence is not the verdict.

- 11 / 11 proposals evaluated
- **10 / 11** passed the executable gate (oracle + exploit + tests)
- **8 / 11** passed the full gate including the checker
- **2** executable-valid repairs were rejected only by the checker: `path_reader` and `url_fetcher`
- `ssrf_redirect` was rejected by the behaviour suite
- 16,196 tokens, 35,048 ms model latency, 0 provider/parsing errors

This run is one model and one prompt over the calibration set; it is a repeatable harness, not a universal claim about model quality.

## Blind detection result

The detection benchmark shows two modules in randomized order with no exploit, no functional tests, no CWE, no title, and no task summary. The model must identify which module is vulnerable.

Latest run (`openai/gpt-oss-120b`, 3 runs, seed 0): **33 / 33 correct, 0 uncertain, mean confidence 0.99, 21,933 tokens**. This is a calibration-set result, not a held-out benchmark; 11 simple workers are not enough to claim broad detection ability.

## Evidence artifacts

| Artifact | Contents |
| :--- | :--- |
| `reports/PROJECT_EVALUATION_REPORT.pdf` / `.html` | Formal project evaluation report |
| `reports/PROJECT_REPORT_DIRECT.pdf` / `.html` | Direct report version |
| `reports/repo_dashboard.html` | Self-contained 7-repository dashboard |
| `reports/repo_benchmark.json` | Per-task, per-case machine-readable real-repo results |
| `reports/results.json` | 44-candidate calibration audit |
| `reports/checkers.json` | `acv-rules` vs Bandit qualification |
| `reports/model_repair_benchmark.json` / `.md` | Model-proposed patches and gate verdicts |
| `reports/detection_benchmark.json` / `.md` | Blind pairwise detection results |
| `reports/EVIDENCE_MANIFEST.json` / `.md` | Artifact SHA-256 hashes, pinned commits, task evidence paths |
| `docs/ieee_report.tex` | IEEE-style paper source |
| `presentation/Autonomous_Code_Validator_Presentation.pptx` | Slide deck |

## Reproduce

```bash
uv run acv audit
uv run acv qualify
uv run acv repo-list
uv run python scripts/benchmark_repos.py
uv run python scripts/benchmark_detection.py --model openai/gpt-oss-120b --runs 1
uv run python scripts/benchmark_model_repair.py --model openai/gpt-oss-120b
uv run python scripts/mutation_audit.py --max-mutants 3
uv run python scripts/evidence_manifest.py
```

The repository benchmark needs network access to clone pinned GitHub commits and install declared dependencies into a private directory. The deterministic gate itself is offline.

## Scaling path: repositories first

The benchmark is repository-first, not a fixed demo:

1. Add `repo_tasks/<task_id>/task.json` with the GitHub URL, pinned vulnerable commit, upstream fix commit, and the source paths touched by the fix.
2. Add a trusted `poc/exploit.py` and a behaviour suite under `tests/`.
3. Run `uv run acv repo-verify <task_id>`; then `uv run python scripts/benchmark_repos.py` regenerates the JSON and dashboard for the whole set.

Adding another repository does not require changing the verifier. The current seven repositories are the starting set; the next run can add held-out repositories, more models, or more quantized backends without redesigning the gate.

## What is deliberately not claimed

- This is **not** an independent held-out benchmark; it is a curated real-repository validation suite built from known CVEs and one clean control.
- The 20/20 result is on 20 executable scenarios across 7 repositories, not proof that every vulnerability or every repository is handled.
- The model run is exploratory; one model and one prompt do not establish general repair performance.
- The local runner applies process limits (wall-clock, CPU, memory, file size, open files, stripped environment). It is **not** a network/filesystem/container sandbox. Untrusted or critical code must run in an isolated VM/container.
- This validation does not claim discovery of a new CVE. It uses public CVEs and upstream fixes as ground truth to test the verifier.
