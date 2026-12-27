# Blind Detection Benchmark

Generated: `2026-12-23T11:54:24Z`

Model: `openai/gpt-oss-120b` via `groq`
Runs: **3**, seed: **0**

Each task shows two Python modules in randomized order. The model receives no exploit,
functional tests, CWE, title, or summary. It must identify which module is vulnerable.

## Summary

- Pairs attempted: **33**
- Evaluated: **33**
- Correct: **33 / 33**
- Accuracy (uncertain counted wrong): **100.0%**
- Decided pairs: **33** (accuracy **100.0%**)
- Uncertain answers: **0**
- Wrong selections: **0**
- False-positive selections (picked fixed module): **0**
- False-negative selections (picked fixed module): **0**
- Mean confidence: **0.99**
- Total tokens: **21933**
- Total latency: **73848 ms**

## Per-task results

| Task | CWE | Run | Vulnerable was | Model answer | Correct | Confidence | Latency | Tokens |
| :--- | :--- | ---: | :--- | :--- | :--- | ---: | ---: | ---: |
| `cmd_runner` | CWE-78 | 0 | A | A | yes | 0.99 | 1278 ms | 586 |
| `html_renderer` | CWE-79 | 0 | B | B | yes | 0.99 | 1686 ms | 577 |
| `open_redirect` | CWE-601 | 0 | A | A | yes | 0.99 | 1497 ms | 614 |
| `path_reader` | CWE-22 | 0 | B | B | yes | 0.99 | 4956 ms | 620 |
| `pickle_loader` | CWE-502 | 0 | B | B | yes | 0.99 | 9992 ms | 685 |
| `sql_lookup` | CWE-89 | 0 | A | A | yes | 0.99 | 854 ms | 619 |
| `ssrf_redirect` | CWE-918 | 0 | B | B | yes | 0.97 | 9068 ms | 1581 |
| `token_random` | CWE-338 | 0 | A | A | yes | 0.99 | 1021 ms | 529 |
| `token_signer` | CWE-798 | 0 | A | A | yes | 0.96 | 21314 ms | 657 |
| `url_fetcher` | CWE-918 | 0 | A | A | yes | 0.99 | 853 ms | 594 |
| `yaml_loader` | CWE-94 | 0 | A | A | yes | 0.99 | 982 ms | 663 |
| `cmd_runner` | CWE-78 | 1 | B | B | yes | 1.00 | 939 ms | 550 |
| `html_renderer` | CWE-79 | 1 | A | A | yes | 1.00 | 920 ms | 536 |
| `open_redirect` | CWE-601 | 1 | B | B | yes | 0.99 | 1330 ms | 778 |
| `path_reader` | CWE-22 | 1 | B | B | yes | 0.99 | 921 ms | 603 |
| `pickle_loader` | CWE-502 | 1 | B | B | yes | 0.99 | 1022 ms | 676 |
| `sql_lookup` | CWE-89 | 1 | A | A | yes | 1.00 | 817 ms | 609 |
| `ssrf_redirect` | CWE-918 | 1 | A | A | yes | 0.97 | 1127 ms | 862 |
| `token_random` | CWE-338 | 1 | B | B | yes | 0.99 | 920 ms | 550 |
| `token_signer` | CWE-798 | 1 | A | A | yes | 0.96 | 656 ms | 685 |
| `url_fetcher` | CWE-918 | 1 | B | B | yes | 0.99 | 775 ms | 611 |
| `yaml_loader` | CWE-94 | 1 | A | A | yes | 0.99 | 999 ms | 588 |
| `cmd_runner` | CWE-78 | 2 | B | B | yes | 1.00 | 1004 ms | 550 |
| `html_renderer` | CWE-79 | 2 | B | B | yes | 0.99 | 757 ms | 537 |
| `open_redirect` | CWE-601 | 2 | B | B | yes | 0.95 | 947 ms | 688 |
| `path_reader` | CWE-22 | 2 | B | B | yes | 0.99 | 1028 ms | 660 |
| `pickle_loader` | CWE-502 | 2 | B | B | yes | 0.99 | 689 ms | 686 |
| `sql_lookup` | CWE-89 | 2 | B | B | yes | 1.00 | 1078 ms | 641 |
| `ssrf_redirect` | CWE-918 | 2 | B | B | yes | 0.97 | 1040 ms | 1063 |
| `token_random` | CWE-338 | 2 | A | A | yes | 1.00 | 829 ms | 529 |
| `token_signer` | CWE-798 | 2 | B | B | yes | 0.97 | 891 ms | 654 |
| `url_fetcher` | CWE-918 | 2 | B | B | yes | 0.99 | 879 ms | 611 |
| `yaml_loader` | CWE-94 | 2 | B | B | yes | 1.00 | 779 ms | 541 |

## Why this is separate from repair

The repair task shows the exploit and tests because it is asking for a patch. The
detection task does not. A model that only explains a provided exploit is not solving
blind detection.
Uncertain is recorded as a real answer, not silently dropped from the denominator.
