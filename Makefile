.PHONY: sync test lint format audit demo list show verify tools qualify serve projects project-demo model-demo detect benchmark mutation-audit evidence

sync:
	uv sync --all-extras

test:
	uv run pytest

lint:
	uv run ruff check .
	uv run mypy src

format:
	uv run ruff format src tests
	uv run ruff check --fix src tests

audit:
	uv run acv audit

list:
	uv run acv list

projects:
	uv run acv projects

show:
	uv run acv show cmd_runner

verify:
	uv run acv verify cmd_runner semicolon_filter

tools:
	uv run acv tools

qualify:
	uv run acv qualify

serve:
	uv run acv serve

model-demo:
	uv run python scripts/benchmark_model_repair.py --model openai/gpt-oss-120b

detect:
	uv run python scripts/benchmark_detection.py --model openai/gpt-oss-120b --runs 3 --delay 7

benchmark:
	uv run python scripts/benchmark_repos.py

mutation-audit:
	uv run python scripts/mutation_audit.py --max-mutants 3

evidence:
	uv run python scripts/evidence_manifest.py

project-demo: projects
	uv run acv verify-project doc_portal --candidate gold
	uv run acv verify-project doc_portal --candidate absolute_only
	uv run acv verify-project gitpython_cve_2022_24439 --candidate gold
	uv run acv verify-project gitpython_cve_2022_24439 --candidate clone_only

demo: sync list show verify tools
