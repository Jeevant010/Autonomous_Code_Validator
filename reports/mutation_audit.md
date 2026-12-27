# Mutation Audit of the Gate

Generated: `2026-12-22T04:59:21Z`

The upstream fix is mutated only on lines changed by that fix. Each mutant is then
judged by the full gate. A rejected mutant is killed; an accepted mutant is a survivor
and should be reviewed as a possible evidence gap.

## Summary

- Tasks: **6**
- Mutants: **12**
- Killed by the gate: **11**
- Survivors: **1**
- Kill rate: **91.7%**

| Task | CWE | Mutants | Killed | Survivors | Kill rate |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `gitpython_cve_2022_24439` | CWE-78 | 3 | 3 | 0 | 100.0% |
| `jinja_cve_2024_22195` | CWE-79 | 3 | 3 | 0 | 100.0% |
| `pyyaml_cve_2020_14343` | CWE-502 | 0 | 0 | 0 | 0.0% |
| `requests_cve_2023_32681` | CWE-200 | 2 | 2 | 0 | 100.0% |
| `sqlparse_cve_2024_4340` | CWE-674 | 2 | 1 | 1 | 50.0% |
| `urllib3_cve_2023_45803` | CWE-200 | 2 | 2 | 0 | 100.0% |

## Per-mutant results

### `gitpython_cve_2022_24439`

| File:line | Mutation | Gate | Rejected by |
| :--- | :--- | :--- | :--- |
| `git/cmd.py:475` | replace condition (match) with True | KILLED | poc |
| `git/cmd.py:495` | replace loop iterable (options) with [] | KILLED | poc |
| `git/cmd.py:496` | replace loop iterable (zip(unsafe_options, bare_unsafe_options)) with [] | KILLED | poc |

### `jinja_cve_2024_22195`

| File:line | Mutation | Gate | Rejected by |
| :--- | :--- | :--- | :--- |
| `src/jinja2/filters.py:286` | replace loop iterable (d.items()) with [] | KILLED | behavior |
| `src/jinja2/filters.py:287` | replace condition (value is None or isinstance(value, Undefined)) with True | KILLED | behavior |
| `src/jinja2/filters.py:290` | replace condition (_space_re.search(key) is not None) with True | KILLED | behavior |

### `pyyaml_cve_2020_14343`

| File:line | Mutation | Gate | Rejected by |
| :--- | :--- | :--- | :--- |

### `requests_cve_2023_32681`

| File:line | Mutation | Gate | Rejected by |
| :--- | :--- | :--- | :--- |
| `requests/sessions.py:329` | replace condition (not scheme.startswith('https') and username and password) with True | KILLED | poc |
| `requests/sessions.py:329` | flip boolean operator And -> Or | KILLED | poc |

### `sqlparse_cve_2024_4340`

| File:line | Mutation | Gate | Rejected by |
| :--- | :--- | :--- | :--- |
| `sqlparse/sql.py:214` | replace loop iterable (self.tokens) with [] | KILLED | poc |
| `sqlparse/sql.py:215` | replace condition (token.is_group) with True | SURVIVED | none |

### `urllib3_cve_2023_45803`

| File:line | Mutation | Gate | Rejected by |
| :--- | :--- | :--- | :--- |
| `src/urllib3/_collections.py:408` | replace loop iterable (content_specific_headers) with [] | KILLED | poc |
| `src/urllib3/_collections.py:410` | replace return value (self) with None | KILLED | poc |

