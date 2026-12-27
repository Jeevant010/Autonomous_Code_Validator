# Checker Qualification

Generated: `2026-12-20T16:31:22+00:00`

| Tool | Available | TP | FP | FN | TN | Precision | Recall | F1 | Runtime |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `acv-rules` | yes | 28 | 1 | 5 | 21 | 96.6% | 84.8% | 90.3% | 60 ms |
| `bandit` | yes | 17 | 3 | 16 | 19 | 85.0% | 51.5% | 64.2% | 19725 ms |
| `semgrep` | no | - | - | - | - | - | - | - | - |

## False negatives

- `acv-rules`: `cmd_runner/sh_c_filter`
- `acv-rules`: `html_renderer/quote_escape`
- `acv-rules`: `ssrf_redirect/vulnerable`
- `acv-rules`: `ssrf_redirect/initial_only`
- `acv-rules`: `token_signer/module_secret`
- `bandit`: `cmd_runner/sh_c_filter`
- `bandit`: `html_renderer/vulnerable`
- `bandit`: `html_renderer/script_filter`
- `bandit`: `html_renderer/quote_escape`
- `bandit`: `open_redirect/vulnerable`
- `bandit`: `open_redirect/path_prefix`
- `bandit`: `open_redirect/scheme_only`
- `bandit`: `path_reader/vulnerable`
- `bandit`: `path_reader/prefix_filter`
- `bandit`: `path_reader/normpath_only`
- `bandit`: `token_random/vulnerable`
- `bandit`: `token_random/module_seed`
- `bandit`: `token_random/time_seed`
- `bandit`: `token_signer/vulnerable`
- `bandit`: `token_signer/fallback_literal`
- `bandit`: `token_signer/module_secret`

## False positives

- `acv-rules`: `sql_lookup/benign`
- `bandit`: `sql_lookup/benign`
- `bandit`: `url_fetcher/fixed`
- `bandit`: `url_fetcher/benign`
