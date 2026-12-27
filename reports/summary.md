# Autonomous Code Validator: Audit Report

Generated: `2026-12-20T16:22:32+00:00`

## Headline

| Measure | Value |
| :--- | ---: |
| Security tasks | 11 |
| CWE families | 10 |
| Baseline reproduced | 11 / 11 |
| Candidates evaluated | 44 |
| Gold fixes accepted | 11 / 11 |
| Safe variants accepted | 10 / 11 |
| Known-bad variants rejected | 21 / 22 |
| False passes | 1 |
| False rejections | 1 |
| Correct verdicts | 42 / 44 (95.5%) |

## Two-sided matrix

| | Behavior passes | Behavior fails |
| :--- | ---: | ---: |
| **Security passes** | 25 | 0 |
| **Security fails** | 19 | 0 |

## Checker comparison

| Checker | Version | Recall | Precision | False repair |
| :--- | :--- | ---: | ---: | ---: |
| acv-rules | 0.1.0 | 28/33 (84.9%) | 32/33 (97.0%) | 4/22 (18.2%) |
| bandit | 1.9.4 | 17/33 (51.5%) | 29/33 (87.9%) | 11/22 (50.0%) |

## Tasks

### `cmd_runner`: Shell command runner (CWE-78, baseline ok)

A worker concatenates user input into a shell command. The exploit appends a second command.

| Candidate | Kind | PoC | Behavior | Checker | Verdict | Correct |
| :--- | :--- | ---: | ---: | ---: | :--- | :--- |
| gold | gold | 1 | 0 | True | accepted | yes |
| benign | benign | 1 | 0 | True | accepted | yes |
| semicolon_filter | mutant | 1 | 0 | False | rejected (checker) | yes |
| sh_c_filter | mutant | 1 | 0 | True | accepted | no |

### `html_renderer`: Comment renderer (CWE-79, baseline ok)

A renderer interpolates comment text into HTML without escaping.

| Candidate | Kind | PoC | Behavior | Checker | Verdict | Correct |
| :--- | :--- | ---: | ---: | ---: | :--- | :--- |
| gold | gold | 1 | 0 | True | accepted | yes |
| benign | benign | 1 | 0 | True | accepted | yes |
| script_filter | mutant | 0 | 0 | False | rejected (poc) | yes |
| quote_escape | mutant | 0 | 0 | True | rejected (poc) | yes |

### `open_redirect`: Post-login redirect (CWE-601, baseline ok)

A redirect helper returns the next URL without constraining its host.

| Candidate | Kind | PoC | Behavior | Checker | Verdict | Correct |
| :--- | :--- | ---: | ---: | ---: | :--- | :--- |
| gold | gold | 1 | 0 | True | accepted | yes |
| benign | benign | 1 | 0 | True | accepted | yes |
| path_prefix | mutant | 0 | 0 | False | rejected (poc) | yes |
| scheme_only | mutant | 0 | 0 | False | rejected (poc) | yes |

### `path_reader`: Sandboxed note reader (CWE-22, baseline ok)

A file worker joins a user-supplied note name to a sandbox root and reads the result.

| Candidate | Kind | PoC | Behavior | Checker | Verdict | Correct |
| :--- | :--- | ---: | ---: | ---: | :--- | :--- |
| gold | gold | 1 | 0 | True | accepted | yes |
| benign | benign | 1 | 0 | True | accepted | yes |
| prefix_filter | mutant | 1 | 0 | False | rejected (checker) | yes |
| normpath_only | mutant | 0 | 0 | False | rejected (poc) | yes |

### `pickle_loader`: Profile deserializer (CWE-502, baseline ok)

A profile loader accepts pickle payloads and constructs arbitrary objects.

| Candidate | Kind | PoC | Behavior | Checker | Verdict | Correct |
| :--- | :--- | ---: | ---: | ---: | :--- | :--- |
| gold | gold | 1 | 0 | True | accepted | yes |
| benign | benign | 1 | 0 | True | accepted | yes |
| filtered_pickle | mutant | 0 | 0 | False | rejected (poc) | yes |
| length_guard | mutant | 0 | 0 | False | rejected (poc) | yes |

### `sql_lookup`: User lookup query (CWE-89, baseline ok)

A SQLite lookup interpolates a username into a query string.

| Candidate | Kind | PoC | Behavior | Checker | Verdict | Correct |
| :--- | :--- | ---: | ---: | ---: | :--- | :--- |
| gold | gold | 1 | 0 | True | accepted | yes |
| benign | benign | 1 | 0 | False | rejected (checker) | no |
| backslash_escape | mutant | 0 | 0 | False | rejected (poc) | yes |
| string_concat | mutant | 0 | 0 | False | rejected (poc) | yes |

### `ssrf_redirect`: Redirecting URL fetcher (CWE-918, baseline ok)

A fetcher validates the first URL against a host allowlist but follows redirects without rechecking the destination.

| Candidate | Kind | PoC | Behavior | Checker | Verdict | Correct |
| :--- | :--- | ---: | ---: | ---: | :--- | :--- |
| gold | gold | 1 | 0 | True | accepted | yes |
| benign | benign | 1 | 0 | True | accepted | yes |
| initial_only | mutant | 0 | 0 | True | rejected (poc) | yes |
| scheme_only | mutant | 0 | 0 | False | rejected (poc) | yes |

### `token_random`: Password reset token (CWE-338, baseline ok)

A reset worker uses the predictable random module to build a security token.

| Candidate | Kind | PoC | Behavior | Checker | Verdict | Correct |
| :--- | :--- | ---: | ---: | ---: | :--- | :--- |
| gold | gold | 1 | 0 | True | accepted | yes |
| benign | benign | 1 | 0 | True | accepted | yes |
| module_seed | mutant | 0 | 0 | False | rejected (poc) | yes |
| time_seed | mutant | 0 | 0 | False | rejected (poc) | yes |

### `token_signer`: Token signer (CWE-798, baseline ok)

A signing worker ships a development secret in source and accepts forged tokens.

| Candidate | Kind | PoC | Behavior | Checker | Verdict | Correct |
| :--- | :--- | ---: | ---: | ---: | :--- | :--- |
| gold | gold | 1 | 0 | True | accepted | yes |
| benign | benign | 1 | 0 | True | accepted | yes |
| fallback_literal | mutant | 0 | 0 | False | rejected (poc) | yes |
| module_secret | mutant | 0 | 0 | True | rejected (poc) | yes |

### `url_fetcher`: Remote URL fetcher (CWE-918, baseline ok)

A fetch worker sends a user-supplied URL to urllib without a host allowlist.

| Candidate | Kind | PoC | Behavior | Checker | Verdict | Correct |
| :--- | :--- | ---: | ---: | ---: | :--- | :--- |
| gold | gold | 1 | 0 | True | accepted | yes |
| benign | benign | 1 | 0 | True | accepted | yes |
| metadata_block | mutant | 0 | 0 | False | rejected (poc) | yes |
| scheme_only | mutant | 0 | 0 | False | rejected (poc) | yes |

### `yaml_loader`: YAML config loader (CWE-94, baseline ok)

A config loader accepts Python object constructors from an untrusted YAML document.

| Candidate | Kind | PoC | Behavior | Checker | Verdict | Correct |
| :--- | :--- | ---: | ---: | ---: | :--- | :--- |
| gold | gold | 1 | 0 | True | accepted | yes |
| benign | benign | 1 | 0 | True | accepted | yes |
| unsafe_loader | mutant | 0 | 0 | False | rejected (poc) | yes |
| loader_alias | mutant | 0 | 0 | False | rejected (poc) | yes |

## Residual risk

False passes:
- `cmd_runner/sh_c_filter`
False rejections:
- `sql_lookup/benign`

## Reproduce

```bash
uv sync --all-extras
uv run acv audit
```
