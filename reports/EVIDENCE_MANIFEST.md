# Evidence Manifest

Generated: `2026-12-23T11:59:22Z`

## Repository revision

- Branch: `main`
- HEAD: `0b3e8ef70632254caf250a13c0ff873388316bff`
- Working tree dirty: `True`

## Real-repository tasks

| Task | CWE | Repo | Pinned commit | Clean control |
| :--- | :--- | :--- | :--- | :---: |
| `click_clean_baseline` | CWE-None | https://github.com/pallets/click.git | `874ca2bc1c30` | True |
| `gitpython_cve_2022_24439` | CWE-78 | https://github.com/gitpython-developers/GitPython.git | `19aaa74aafc0` | False |
| `jinja_cve_2024_22195` | CWE-79 | https://github.com/pallets/jinja.git | `b08cd4bc64bb` | False |
| `pyyaml_cve_2020_14343` | CWE-502 | https://github.com/yaml/pyyaml.git | `538b5c93f7d5` | False |
| `requests_cve_2023_32681` | CWE-200 | https://github.com/psf/requests.git | `2ad18e0e10e7` | False |
| `sqlparse_cve_2024_4340` | CWE-674 | https://github.com/andialbrecht/sqlparse.git | `f1bcf2f8a7dd` | False |
| `urllib3_cve_2023_45803` | CWE-200 | https://github.com/urllib3/urllib3.git | `262e3e332209` | False |

## Recorded benchmark totals

```json
{
  "tasks": 7,
  "cases": 20,
  "agreements": 20,
  "disagreements": 0,
  "false_accepts": 0,
  "false_rejects": 0,
  "accepted": 7,
  "rejected": 13,
  "checker_only_correct": 8,
  "dynamic_only_correct": 19,
  "full_gate_correct": 20
}
```

## Blind detection probe

- Model: `openai/gpt-oss-120b`
- Runs: **3**
- Correct: **33 / 33**
- Uncertain: **0**

## Mutation audit (pilot)

- Tasks: **6**
- Mutants: **12**
- Killed: **11**
- Survivors: **1**
- Kill rate: **0.9167**

## Model repair (gate-judged, exploratory)

- Model: `openai/gpt-oss-120b`
- Evaluated: **11 / 11**
- Executable gate accepted: **10**
- Full gate accepted: **8**
- Checker-only rejections: **2**
- Provider/format errors: **0**

## Artifact hashes

| Artifact | Bytes | SHA-256 |
| :--- | ---: | :--- |
| `HANDOFF_FOR_LLM.md` | 19733 | `6497dc33512ca3b045b307c84ce2214bab2e94a42b840af25cd8da0bad09676a` |
| `reports/results.json` | 122666 | `45036a58be33a0e05d967c9d1d64f9f116752e2c1e3349dbafefd444a1b436ec` |
| `reports/checkers.json` | 5049 | `350856bfd5fa315ab63e948bfc25b27a7edcabbfd65545cb7a61c29817e86531` |
| `reports/repo_benchmark.json` | 18711 | `e08f549074c0dcd1141984a41eb4887844566316332b5d1cdb320b91a6f8b850` |
| `reports/repo_dashboard.html` | 22658 | `cbf181248bc5f0511b7c0aab503563a6562ddc4684a079d001e54fa5fe08333b` |
| `reports/model_repair_benchmark.json` | 31045 | `71a92668810ad239502b5e3e607c76b17d79187a26ce51d7d0fb9daaebd86ce3` |
| `reports/model_repair_benchmark.md` | 2355 | `357f40983bb519c5a9f5e9980b7608eb55f70afa9feb8749ae988c94be1d4933` |
| `reports/detection_benchmark.json` | 23835 | `cb25b851f8c57984e3d0ba184b175dd2c9a4d54f8665abcc6cc18c9dced2d711` |
| `reports/detection_benchmark.md` | 3491 | `ab09936901b18434ce507b8c7fe4d60500b0ca8139bfdeb62689a3f02c1df7c8` |
| `reports/mutation_audit.json` | 10188 | `0fafdc203e94977787fb3e29c09be4c2d927db356b7e197b3625ceb511563b76` |
| `reports/mutation_audit.md` | 2732 | `cc14f13891f23360c7dd4d47d8a1446e610e819bea2b8c676ec7184fa36f1be5` |
| `reports/PROJECT_EVALUATION_REPORT.html` | 21884 | `192f60fd2b26139343f9a4baf38290319c6827a64c375df97fa87cc97887635c` |
| `reports/PROJECT_EVALUATION_REPORT.pdf` | 61069 | `6881ffcfdfa34ffe7b619ebe8a1730c4d6ef92bd379b6253fba5b4d48fda4703` |
| `reports/PROJECT_REPORT_DIRECT.html` | 21644 | `d7abef60a9684edbd741c88cd1c6f921e3f0b95bdaa9527eb9abec3a2874b293` |
| `reports/PROJECT_REPORT_DIRECT.pdf` | 60984 | `80053e51e0f87b4025a46decd9fb7cb04d8112da7abfade2f8afc9ae29063070` |
| `reports/PROFESSOR_SUMMARY.md` | 8415 | `a4b3ad604fb987095fddf8c1c487737ea69f87fabc88a32d0bbea757a4462009` |
| `reports/PROFESSOR_SUMMARY.html` | 14927 | `7e7ea84aa2d9a5dcb9b152e185dbfe7a7bcf66c1763ca9058336d94a72647a58` |
| `reports/PROFESSOR_SUMMARY.pdf` | 43170 | `3ddc7aed015144c9f4224658dbb8c9bacb3a9c98a37eb5f95c088325b93bd928` |
| `presentation/Autonomous_Code_Validator_Presentation.pptx` | 152765 | `7403c070a485e0e9b56987c54964a2adaad5f995e778590e284bc57fff65f0b0` |
| `docs/END_TO_END_WORKFLOW.md` | 15935 | `badabc5ed0d6b5b177638a515be90796fc05735f85dcca453d4acfd0a5b52ca3` |
| `docs/ieee_report.tex` | 20387 | `21f61a3f640afe3fcba4506387558871831a1abb69f0b32cfd069e7a70972c0f` |

The manifest records what was present at generation time. It does not make a run
independent or reproducible on a different machine; the pinned commits and commands do.
