"""Stress-test the gate by mutating a known-good real fix.

For each selected repository task we apply the upstream fix, mutate only lines
that the fix changed, turn each mutant back into a unified diff against the
vulnerable commit, and ask the full gate whether it still accepts the patch.

A rejected mutant is evidence that the gate can detect that semantic change.
An accepted mutant is a *survivor*: a concrete patch that changed a fix line
and passed the gate. Survivors are evidence-gap candidates for human review,
not automatically vulnerabilities.

Usage:
    uv run python scripts/mutation_audit.py --only gitpython_cve_2022_24439 --max-mutants 4
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from acv.mutation import changed_new_lines, mutate_fixed_file
from acv.repo_intake import RepoIntakeError, RepoSpec, apply_patch, clone, evaluate_repo
from acv.repo_tasks import discover_repo_tasks

REPORTS = Path("reports")


def upstream_diff(spec: RepoSpec, work: Path) -> str:
    if not spec.fix_commit:
        raise RepoIntakeError(f"{spec.task_id} has no fix_commit")
    bare = work / f"upstream-{spec.task_id}"
    subprocess.run(
        [
            "git",
            "clone",
            "--quiet",
            "--filter=blob:none",
            "--no-checkout",
            spec.repo_url,
            str(bare),
        ],
        check=True,
        capture_output=True,
        timeout=900,
    )
    for revision in (spec.commit, spec.fix_commit):
        subprocess.run(
            ["git", "fetch", "--quiet", "--depth", "1", "origin", revision],
            cwd=bare,
            check=True,
            capture_output=True,
            timeout=900,
        )
    command = ["git", "diff", spec.commit, spec.fix_commit]
    if spec.diff_paths:
        command += ["--", *spec.diff_paths]
    return subprocess.run(
        command,
        cwd=bare,
        capture_output=True,
        text=True,
        check=True,
        timeout=300,
    ).stdout


def _mutants_for_task(
    spec: RepoSpec,
    work: Path,
    max_mutants: int,
) -> tuple[list[dict[str, Any]], Path, dict[str, str]]:
    tree = clone(spec)
    fix_diff = upstream_diff(spec, work)
    apply_patch(tree, fix_diff, spec)
    changed = changed_new_lines(fix_diff)
    fixed_sources: dict[str, str] = {}
    mutants: list[dict[str, Any]] = []
    for relative in sorted(changed):
        target = tree / relative
        if not target.is_file():
            continue
        fixed_sources[relative] = target.read_text(encoding="utf-8")
        for mutation in mutate_fixed_file(target, relative, changed[relative]):
            if len(mutants) >= max_mutants:
                break
            target.write_text(mutation.source, encoding="utf-8")
            diff = subprocess.run(
                ["git", "diff", "--", relative],
                cwd=tree,
                capture_output=True,
                text=True,
                check=True,
                timeout=120,
            ).stdout
            target.write_text(fixed_sources[relative], encoding="utf-8")
            if diff.strip():
                mutants.append(
                    {
                        "path": mutation.path,
                        "line": mutation.line,
                        "operator": mutation.operator,
                        "description": mutation.description,
                        "sha256": mutation.sha256,
                        "diff": diff,
                    }
                )
        if len(mutants) >= max_mutants:
            break
    return mutants, tree, fixed_sources


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pack", type=Path, default=Path("repo_tasks"))
    parser.add_argument("--only", action="append", default=[])
    parser.add_argument("--max-mutants", type=int, default=4)
    args = parser.parse_args()

    tasks = discover_repo_tasks(args.pack)
    if args.only:
        tasks = [task for task in tasks if task.task_id in set(args.only)]
    tasks = [task for task in tasks if not task.clean_baseline]
    if not tasks:
        raise SystemExit("no non-clean repo tasks selected")

    work = Path(tempfile.mkdtemp(prefix="acv-mutation-audit-"))
    rows: list[dict[str, Any]] = []
    try:
        for spec in tasks:
            print(f"\n{'=' * 72}\n{spec.task_id} ({spec.cwe})\n{'=' * 72}", flush=True)
            tree: Path | None = None
            try:
                mutants, tree, _ = _mutants_for_task(spec, work, args.max_mutants)
            except (RepoIntakeError, subprocess.SubprocessError, OSError) as exc:
                print(f"  could not generate mutants: {exc}")
                rows.append({"task": spec.task_id, "cwe": spec.cwe, "error": str(exc)})
                if tree is not None:
                    shutil.rmtree(tree, ignore_errors=True)
                continue

            print(f"  generated {len(mutants)} mutants", flush=True)
            records: list[dict[str, Any]] = []
            for index, mutant in enumerate(mutants, start=1):
                try:
                    result = evaluate_repo(spec, diff=mutant["diff"])
                    base = {
                        key: mutant[key]
                        for key in ("path", "line", "operator", "description", "sha256")
                    }
                    record = {
                        **base,
                        "accepted": result.accepted,
                        "rejected_by": result.rejected_by,
                        "poc_verdict": result.poc_verdict,
                        "behavior_exit": result.behavior_exit,
                        "checker_pass": result.checker_pass,
                        "reasons": result.reasons,
                        "elapsed_ms": result.elapsed_ms,
                    }
                except (RepoIntakeError, OSError) as exc:
                    base = {
                        key: mutant[key]
                        for key in ("path", "line", "operator", "description", "sha256")
                    }
                    record = {
                        **base,
                        "accepted": None,
                        "rejected_by": "error",
                        "error": str(exc)[:1000],
                    }
                records.append(record)
                state = "KILLED" if record.get("accepted") is False else "SURVIVED"
                print(
                    f"  [{index}/{len(mutants)}] {state:8} {mutant['path']}:{mutant['line']} "
                    f"{mutant['description']} ({record.get('rejected_by')})",
                    flush=True,
                )

            killed = [record for record in records if record.get("accepted") is False]
            survivors = [record for record in records if record.get("accepted") is True]
            errors = [record for record in records if record.get("accepted") is None]
            rows.append(
                {
                    "task": spec.task_id,
                    "title": spec.title,
                    "cwe": spec.cwe,
                    "repo_url": spec.repo_url,
                    "commit": spec.commit,
                    "fix_commit": spec.fix_commit,
                    "mutants": records,
                    "total": len(records),
                    "killed": len(killed),
                    "survivors": len(survivors),
                    "errors": len(errors),
                    "kill_rate": round(len(killed) / len(records), 4) if records else 0.0,
                }
            )
            if tree is not None:
                shutil.rmtree(tree, ignore_errors=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    total = sum(row.get("total", 0) for row in rows)
    killed = sum(row.get("killed", 0) for row in rows)
    survivors = sum(row.get("survivors", 0) for row in rows)
    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "max_mutants_per_task": args.max_mutants,
        "tasks": rows,
        "totals": {
            "tasks": len([row for row in rows if "mutants" in row]),
            "mutants": total,
            "killed": killed,
            "survivors": survivors,
            "kill_rate": round(killed / total, 4) if total else 0.0,
        },
    }
    REPORTS.mkdir(exist_ok=True)
    (REPORTS / "mutation_audit.json").write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8"
    )

    lines = [
        "# Mutation Audit of the Gate",
        "",
        f"Generated: `{payload['generated_at']}`",
        "",
        "The upstream fix is mutated only on lines changed by that fix. Each mutant is then",
        "judged by the full gate. A rejected mutant is killed; an accepted mutant is a survivor",
        "and should be reviewed as a possible evidence gap.",
        "",
        "## Summary",
        "",
        f"- Tasks: **{payload['totals']['tasks']}**",
        f"- Mutants: **{total}**",
        f"- Killed by the gate: **{killed}**",
        f"- Survivors: **{survivors}**",
        f"- Kill rate: **{payload['totals']['kill_rate'] * 100:.1f}%**",
        "",
        "| Task | CWE | Mutants | Killed | Survivors | Kill rate |",
        "| :--- | :--- | ---: | ---: | ---: | ---: |",
    ]
    for row in rows:
        if "mutants" not in row:
            continue
        lines.append(
            f"| `{row['task']}` | {row['cwe']} | {row['total']} | {row['killed']} | "
            f"{row['survivors']} | {row['kill_rate'] * 100:.1f}% |"
        )
    lines += ["", "## Per-mutant results", ""]
    for row in rows:
        if "mutants" not in row:
            continue
        lines += [
            f"### `{row['task']}`",
            "",
            "| File:line | Mutation | Gate | Rejected by |",
            "| :--- | :--- | :--- | :--- |",
        ]
        for record in row["mutants"]:
            verdict = "KILLED" if record.get("accepted") is False else (
                "SURVIVED" if record.get("accepted") is True else "ERROR"
            )
            lines.append(
                f"| `{record['path']}:{record['line']}` | {record['description']} | "
                f"{verdict} | {record.get('rejected_by')} |"
            )
        lines.append("")
    (REPORTS / "mutation_audit.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("\n" + json.dumps(payload["totals"], indent=2))
    print("\nwrote reports/mutation_audit.json")
    print("wrote reports/mutation_audit.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
