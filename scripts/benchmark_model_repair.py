"""Measure a live model as a patch proposer, with the gate as the judge.

This script does not grade the model by asking it to review itself. It asks the
configured model for a complete replacement worker, then runs the same
deterministic gate used everywhere else. The output records the model, token
usage, latency, the proposed source, and the gate verdict separately.

Usage:
    uv run python scripts/benchmark_model_repair.py [--limit N] [--model ID]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path
from typing import Any

from acv.llm import GroqClient, GroqError
from acv.manifest import discover_tasks
from acv.repair import RepairError, propose_repair

TASKS = Path("security_workers")
REPORTS = Path("reports")


def _record(task: Any, client: GroqClient) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        result = propose_repair(task, client)
    except (RepairError, GroqError) as exc:
        return {
            "task_id": task.task_id,
            "title": task.title,
            "cwe": task.cwe,
            "status": "error",
            "error": str(exc)[:1000],
            "elapsed_ms": int((time.perf_counter() - started) * 1000),
        }

    code = result.proposal.code
    gate = result.gate
    return {
        "task_id": task.task_id,
        "title": task.title,
        "cwe": task.cwe,
        "status": "ok",
        "model": result.model,
        "provider": result.provider,
        "latency_ms": result.latency_ms,
        "usage": result.usage.model_dump(mode="json"),
        "proposal_confidence": result.proposal.confidence,
        "proposal_summary": result.proposal.summary,
        "assumptions": result.proposal.assumptions,
        "test_gaps": result.proposal.test_gaps,
        "code_sha256": hashlib.sha256(code.encode("utf-8")).hexdigest(),
        "code": code,
        "executable_gate_accepted": gate.executable_gate_accepted,
        "checker_only_rejection": gate.executable_gate_accepted and not gate.checker_pass,
        "full_gate_accepted": gate.accepted,
        "gate": {
            "accepted": gate.accepted,
            "executable_gate_accepted": gate.executable_gate_accepted,
            "rejected_by": gate.rejected_by,
            "oracle_ok": gate.oracle_ok,
            "security_pass": gate.security_pass,
            "behavior_pass": gate.behavior_pass,
            "checker_pass": gate.checker_pass,
            "reasons": gate.reasons,
            "findings": [
                {
                    "rule_id": finding.rule_id,
                    "cwe": finding.cwe,
                    "severity": finding.severity,
                    "message": finding.message,
                    "line": finding.line,
                }
                for finding in gate.findings
            ],
            "poc_exit": gate.poc_exit,
            "behavior_exit": gate.behavior_exit,
        },
        "elapsed_ms": int((time.perf_counter() - started) * 1000),
    }


def _markdown(payload: dict[str, Any]) -> str:
    rows = payload["results"]
    ok = [row for row in rows if row.get("status") == "ok"]

    def executable_ok(row: dict[str, Any]) -> bool:
        gate = row["gate"]
        return bool(
            row.get(
                "executable_gate_accepted",
                gate.get("executable_gate_accepted")
                or (
                    gate.get("oracle_ok")
                    and gate.get("security_pass")
                    and gate.get("behavior_pass")
                ),
            )
        )

    accepted = [row for row in ok if row["gate"]["accepted"]]
    executable_accepted = [row for row in ok if executable_ok(row)]
    checker_only = [
        row for row in ok if executable_ok(row) and not row["gate"]["checker_pass"]
    ]
    lines = [
        "# Model Repair Benchmark",
        "",
        f"Generated: `{payload['generated_at']}`",
        "",
        f"Model: `{payload['model']}` via `{payload['provider']}`",
        "",
        "The model proposes a full replacement `worker.py`. The deterministic gate then runs the",
        "original exploit, the functional suite, and the checker. Model confidence is not used as",
        "a verdict.",
        "",
        "## Summary",
        "",
        f"- Tasks attempted: **{len(rows)}**",
        f"- Executable gate accepted (oracle + exploit + tests): "
        f"**{len(executable_accepted)} / {len(ok)}**",
        f"- Full gate accepted (executable gate + checker): **{len(accepted)} / {len(ok)}**",
        f"- Checker-only rejections of executable-valid repairs: **{len(checker_only)}**",
        f"- Proposal errors: **{len(rows) - len(ok)}**",
        f"- Total model latency: **{sum(int(row.get('latency_ms', 0)) for row in ok)} ms**",
        f"- Total tokens: **{sum(
            int((row.get('usage') or {}).get('total_tokens', 0)) for row in ok
        )}**",
        "",
        "## Per-task results",
        "",
        "| Task | CWE | Exec gate | Full gate | Rejected by | "
        "Model confidence | Latency | Tokens |",
        "| :--- | :--- | :--- | :--- | :--- | ---: | ---: | ---: |",
    ]
    for row in rows:
        if row.get("status") != "ok":
            lines.append(
                f"| `{row['task_id']}` | {row['cwe']} | ERROR | "
                f"{row.get('error', '')[:80]} | — | — | — |"
            )
            continue
        gate = row["gate"]
        exec_verdict = "ACCEPT" if executable_ok(row) else "REJECT"
        full_verdict = "ACCEPT" if gate["accepted"] else "REJECT"
        lines.append(
            f"| `{row['task_id']}` | {row['cwe']} | **{exec_verdict}** | **{full_verdict}** | "
            f"{gate['rejected_by']} | {row['proposal_confidence']:.2f} | "
            f"{row['latency_ms']} ms | {row['usage']['total_tokens']} |"
        )
    if checker_only:
        lines += [
            "",
            "## Checker-only rejections",
            "",
            "These proposals passed the executable oracle and behaviour tests but were rejected by",
            "the static checker. They are reported separately so checker noise does not silently",
            "count as a failed repair:",
            "",
        ]
        for row in checker_only:
            ids = (
                ", ".join(
                    sorted({finding["rule_id"] for finding in row["gate"]["findings"]})
                )
                or "checker"
            )
            lines.append(f"- `{row['task_id']}`: {ids}")
    lines += [
        "",
        "## What a rejection means",
        "",
        "A rejected proposal is not an error in the benchmark. It is the gate doing its job:",
        "the generated code failed the exploit, broke the behavior suite, introduced a blocking",
        "checker finding, or could not be parsed. The raw proposal and each gate signal are kept",
        "in the JSON record so the result can be inspected instead of trusted.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=0, help="Evaluate at most N tasks (0 = all).")
    parser.add_argument("--model", default="", help="Override the configured Groq model.")
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Keep successful rows from the existing report and retry failures.",
    )
    args = parser.parse_args()

    try:
        client = GroqClient.from_env(model=args.model or None)
    except GroqError as exc:
        raise SystemExit(str(exc)) from exc

    tasks = discover_tasks(TASKS)
    if args.limit:
        tasks = tasks[: args.limit]

    existing: dict[str, dict[str, Any]] = {}
    report_path = REPORTS / "model_repair_benchmark.json"
    if args.resume and report_path.is_file():
        try:
            previous = json.loads(report_path.read_text(encoding="utf-8"))
            existing = {
                row["task_id"]: row
                for row in previous.get("results", [])
                if row.get("status") == "ok"
            }
        except (OSError, ValueError, KeyError):
            existing = {}

    results: list[dict[str, Any]] = []
    for task in tasks:
        if task.task_id in existing:
            print(f"[model-repair] {task.task_id} (kept from previous run)", flush=True)
            results.append(existing[task.task_id])
            continue
        print(f"[model-repair] {task.task_id} ({task.cwe})", flush=True)
        result = _record(task, client)
        results.append(result)
        if result.get("status") == "ok":
            gate = result["gate"]
            executable = bool(
                result.get("executable_gate_accepted", gate.get("executable_gate_accepted"))
            )
            print(
                f"  -> full={'ACCEPT' if gate['accepted'] else 'REJECT'} "
                f"exec={'ACCEPT' if executable else 'REJECT'} "
                f"(rejected by {gate['rejected_by']}, {result['latency_ms']} ms)",
                flush=True,
            )
        else:
            print(f"  -> ERROR: {result.get('error', '')[:200]}", flush=True)

    payload: dict[str, Any] = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "model": client.model,
        "provider": "groq",
        "results": results,
    }
    REPORTS.mkdir(exist_ok=True)
    report_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    (REPORTS / "model_repair_benchmark.md").write_text(_markdown(payload), encoding="utf-8")
    accepted = sum(
        1 for result in results if result.get("status") == "ok" and result["gate"]["accepted"]
    )
    executable = sum(
        1
        for result in results
        if result.get("status") == "ok"
        and result.get("executable_gate_accepted", result["gate"].get("executable_gate_accepted"))
    )
    print(
        f"\nwrote reports/model_repair_benchmark.json "
        f"(executable={executable}, full_gate={accepted})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
