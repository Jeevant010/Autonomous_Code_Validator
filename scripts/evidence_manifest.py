"""Build a reproducible evidence manifest for the evaluation artifacts.

The manifest is not a new result. It is a traceability record: which commit was
evaluated, which files were judged, which evidence scripts and reports existed,
and the SHA-256 of each artifact. That lets a reviewer check that a number in a
report came from the run that is actually present in the repository.

Usage:
    uv run python scripts/evidence_manifest.py
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"
REPO_TASKS = ROOT / "repo_tasks"
PROJECT_TASKS = ROOT / "project_workers"

ARTIFACT_PATHS = [
    "HANDOFF_FOR_LLM.md",
    "reports/results.json",
    "reports/checkers.json",
    "reports/repo_benchmark.json",
    "reports/repo_dashboard.html",
    "reports/model_repair_benchmark.json",
    "reports/model_repair_benchmark.md",
    "reports/detection_benchmark.json",
    "reports/detection_benchmark.md",
    "reports/mutation_audit.json",
    "reports/mutation_audit.md",
    "reports/PROJECT_EVALUATION_REPORT.html",
    "reports/PROJECT_EVALUATION_REPORT.pdf",
    "reports/PROJECT_REPORT_DIRECT.html",
    "reports/PROJECT_REPORT_DIRECT.pdf",
    "reports/PROFESSOR_SUMMARY.md",
    "reports/PROFESSOR_SUMMARY.html",
    "reports/PROFESSOR_SUMMARY.pdf",
    "presentation/Autonomous_Code_Validator_Presentation.pptx",
    "docs/END_TO_END_WORKFLOW.md",
    "docs/ieee_report.tex",
]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _file_record(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    return {
        "path": path.relative_to(ROOT).as_posix(),
        "bytes": path.stat().st_size,
        "sha256": _sha256(path),
    }


def _git(*args: str) -> str:
    try:
        return subprocess.run(
            ["git", *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def build_manifest() -> dict[str, Any]:
    artifacts = [
        record
        for rel in ARTIFACT_PATHS
        if (record := _file_record(ROOT / rel)) is not None
    ]

    repo_tasks: list[dict[str, Any]] = []
    for task_dir in sorted(REPO_TASKS.iterdir()) if REPO_TASKS.is_dir() else []:
        task_file = task_dir / "task.json"
        if not task_file.is_file():
            continue
        spec = _load_json(task_file)
        evidence: dict[str, Any] = {}
        evidence_paths = (
            "task.json",
            str(spec.get("poc", "poc/exploit.py")),
            str(spec.get("functional", "tests/test_functional.py")),
        )
        for rel in evidence_paths:
            record = _file_record(task_dir / rel)
            if record:
                evidence[rel] = record
        repo_tasks.append(
            {
                "id": spec.get("id"),
                "title": spec.get("title"),
                "cwe": spec.get("cwe"),
                "repo_url": spec.get("repo_url"),
                "commit": spec.get("commit"),
                "fix_commit": spec.get("fix_commit", ""),
                "clean_baseline": bool(spec.get("clean_baseline", False)),
                "evidence": evidence,
            }
        )

    project_tasks: list[dict[str, Any]] = []
    for task_dir in sorted(PROJECT_TASKS.iterdir()) if PROJECT_TASKS.is_dir() else []:
        task_file = task_dir / "task.json"
        if task_file.is_file():
            spec = _load_json(task_file)
            project_tasks.append(
                {
                    "id": spec.get("id"),
                    "title": spec.get("title"),
                    "cwe": spec.get("cwe"),
                    "task_sha256": _sha256(task_file),
                }
            )

    benchmark_path = REPORTS / "repo_benchmark.json"
    calibration_path = REPORTS / "results.json"
    checkers_path = REPORTS / "checkers.json"
    benchmark = _load_json(benchmark_path) if benchmark_path.is_file() else {}
    calibration = _load_json(calibration_path) if calibration_path.is_file() else {}
    checkers = _load_json(checkers_path) if checkers_path.is_file() else {}
    model_path = REPORTS / "model_repair_benchmark.json"
    model = _load_json(model_path) if model_path.is_file() else {}
    model_rows = model.get("results", [])
    model_ok = [row for row in model_rows if row.get("status") == "ok"]
    mutation_path = REPORTS / "mutation_audit.json"
    mutation = _load_json(mutation_path) if mutation_path.is_file() else {}
    detection_path = REPORTS / "detection_benchmark.json"
    detection = _load_json(detection_path) if detection_path.is_file() else {}

    return {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "git": {
            "head": _git("rev-parse", "HEAD"),
            "branch": _git("rev-parse", "--abbrev-ref", "HEAD"),
            "dirty": bool(_git("status", "--porcelain")),
        },
        "artifacts": artifacts,
        "repo_tasks": repo_tasks,
        "project_tasks": project_tasks,
        "benchmark_totals": benchmark.get("totals", {}),
        "model_repair": {
            "model": model.get("model", ""),
            "attempted": len(model_rows),
            "evaluated": len(model_ok),
            "executable_gate_accepted": sum(
                1
                for row in model_ok
                if row.get("executable_gate_accepted")
                or (
                    row.get("gate", {}).get("oracle_ok")
                    and row.get("gate", {}).get("security_pass")
                    and row.get("gate", {}).get("behavior_pass")
                )
            ),
            "full_gate_accepted": sum(
                1 for row in model_ok if row.get("gate", {}).get("accepted")
            ),
            "checker_only_rejections": sum(
                1
                for row in model_ok
                if row.get("checker_only_rejection")
            ),
            "errors": len(model_rows) - len(model_ok),
        },
        "detection": {
            "model": detection.get("model", ""),
            "runs": detection.get("runs", 0),
            "summary": detection.get("summary", {}),
        },
        "mutation_audit": mutation.get("totals", {}),
        "calibration": {
            "summary": calibration.get("summary", {}),
            "checker_qualification": [
                {
                    "tool": item.get("tool"),
                    "tp": item.get("tp"),
                    "fp": item.get("fp"),
                    "fn": item.get("fn"),
                    "tn": item.get("tn"),
                    "precision": item.get("precision"),
                    "recall": item.get("recall"),
                    "f1": item.get("f1"),
                }
                for item in checkers.get("tools", [])
            ],
        },
    }


def render_markdown(manifest: dict[str, Any]) -> str:
    lines = [
        "# Evidence Manifest",
        "",
        f"Generated: `{manifest['generated_at']}`",
        "",
        "## Repository revision",
        "",
        f"- Branch: `{manifest['git']['branch']}`",
        f"- HEAD: `{manifest['git']['head']}`",
        f"- Working tree dirty: `{manifest['git']['dirty']}`",
        "",
        "## Real-repository tasks",
        "",
        "| Task | CWE | Repo | Pinned commit | Clean control |",
        "| :--- | :--- | :--- | :--- | :---: |",
    ]
    for task in manifest["repo_tasks"]:
        lines.append(
            f"| `{task['id']}` | {task['cwe']} | {task['repo_url']} | "
            f"`{str(task['commit'])[:12]}` | {task['clean_baseline']} |"
        )
    lines += [
        "",
        "## Recorded benchmark totals",
        "",
        "```json",
        json.dumps(manifest["benchmark_totals"], indent=2),
        "```",
        "",
    ]
    detection = manifest.get("detection") or {}
    if detection:
        summary = detection.get("summary") or {}
        lines += [
            "## Blind detection probe",
            "",
            f"- Model: `{detection.get('model')}`",
            f"- Runs: **{detection.get('runs')}**",
            f"- Correct: **{summary.get('correct')} / {summary.get('evaluated')}**",
            f"- Uncertain: **{summary.get('uncertain')}**",
            "",
        ]
    mutation = manifest.get("mutation_audit") or {}
    if mutation:
        lines += [
            "## Mutation audit (pilot)",
            "",
            f"- Tasks: **{mutation.get('tasks')}**",
            f"- Mutants: **{mutation.get('mutants')}**",
            f"- Killed: **{mutation.get('killed')}**",
            f"- Survivors: **{mutation.get('survivors')}**",
            f"- Kill rate: **{mutation.get('kill_rate')}**",
            "",
        ]
    model = manifest.get("model_repair") or {}
    if model:
        lines += [
            "## Model repair (gate-judged, exploratory)",
            "",
            f"- Model: `{model.get('model')}`",
            f"- Evaluated: **{model.get('evaluated')} / {model.get('attempted')}**",
            f"- Executable gate accepted: **{model.get('executable_gate_accepted')}**",
            f"- Full gate accepted: **{model.get('full_gate_accepted')}**",
            f"- Checker-only rejections: **{model.get('checker_only_rejections')}**",
            f"- Provider/format errors: **{model.get('errors')}**",
            "",
        ]
    lines += ["## Artifact hashes", "", "| Artifact | Bytes | SHA-256 |", "| :--- | ---: | :--- |"]
    for artifact in manifest["artifacts"]:
        lines.append(f"| `{artifact['path']}` | {artifact['bytes']} | `{artifact['sha256']}` |")
    lines += [
        "",
        "The manifest records what was present at generation time. It does not make a run",
        "independent or reproducible on a different machine; the pinned commits and commands do.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    manifest = build_manifest()
    REPORTS.mkdir(exist_ok=True)
    (REPORTS / "EVIDENCE_MANIFEST.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    (REPORTS / "EVIDENCE_MANIFEST.md").write_text(
        render_markdown(manifest), encoding="utf-8"
    )
    print("wrote reports/EVIDENCE_MANIFEST.json")
    print("wrote reports/EVIDENCE_MANIFEST.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
