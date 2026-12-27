# Model Repair Benchmark

Generated: `2026-12-20T16:16:53Z`

Model: `openai/gpt-oss-120b` via `groq`

The model proposes a full replacement `worker.py`. The deterministic gate then runs the
original exploit, the functional suite, and the checker. Model confidence is not used as
a verdict.

## Summary

- Tasks attempted: **11**
- Executable gate accepted (oracle + exploit + tests): **10 / 11**
- Full gate accepted (executable gate + checker): **8 / 11**
- Checker-only rejections of executable-valid repairs: **2**
- Proposal errors: **0**
- Total model latency: **35048 ms**
- Total tokens: **16196**

## Per-task results

| Task | CWE | Exec gate | Full gate | Rejected by | Model confidence | Latency | Tokens |
| :--- | :--- | :--- | :--- | :--- | ---: | ---: | ---: |
| `cmd_runner` | CWE-78 | **ACCEPT** | **ACCEPT** | none | 0.97 | 9210 ms | 1176 |
| `html_renderer` | CWE-79 | **ACCEPT** | **ACCEPT** | none | 0.97 | 9559 ms | 1079 |
| `open_redirect` | CWE-601 | **ACCEPT** | **ACCEPT** | none | 0.92 | 2090 ms | 1531 |
| `path_reader` | CWE-22 | **ACCEPT** | **REJECT** | checker | 0.92 | 1399 ms | 1164 |
| `pickle_loader` | CWE-502 | **ACCEPT** | **ACCEPT** | none | 0.92 | 2157 ms | 1739 |
| `sql_lookup` | CWE-89 | **ACCEPT** | **ACCEPT** | none | 0.92 | 1016 ms | 1154 |
| `ssrf_redirect` | CWE-918 | **REJECT** | **REJECT** | behavior | 0.92 | 3039 ms | 2998 |
| `token_random` | CWE-338 | **ACCEPT** | **ACCEPT** | none | 0.92 | 1689 ms | 1062 |
| `token_signer` | CWE-798 | **ACCEPT** | **ACCEPT** | none | 0.92 | 1567 ms | 1473 |
| `url_fetcher` | CWE-918 | **ACCEPT** | **REJECT** | checker | 0.92 | 1861 ms | 1665 |
| `yaml_loader` | CWE-94 | **ACCEPT** | **ACCEPT** | none | 0.97 | 1461 ms | 1155 |

## Checker-only rejections

These proposals passed the executable oracle and behaviour tests but were rejected by
the static checker. They are reported separately so checker noise does not silently
count as a failed repair:

- `path_reader`: ACV002
- `url_fetcher`: ACV005

## What a rejection means

A rejected proposal is not an error in the benchmark. It is the gate doing its job:
the generated code failed the exploit, broke the behavior suite, introduced a blocking
checker finding, or could not be parsed. The raw proposal and each gate signal are kept
in the JSON record so the result can be inspected instead of trusted.
