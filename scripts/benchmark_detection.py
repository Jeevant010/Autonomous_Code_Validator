"""Run blind pairwise vulnerability detection over the calibration tasks.

Each task presents two modules in randomized order with no exploit, tests, CWE,
title, or summary. The model must say which module is vulnerable. The saved
result includes raw answers, confidence, latency, tokens, and run order.

Usage:
    uv run python scripts/benchmark_detection.py --model openai/gpt-oss-120b --runs 1
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any

from acv.detection import DetectionError, detect_pair
from acv.llm import GroqClient, GroqError
from acv.manifest import discover_tasks

TASKS = Path("security_workers")
REPORTS = Path("reports")


def _summary(results: list[dict[str, Any]]) -> dict[str, Any]:
    ok = [row for row in results if row.get("status") == "ok"]
    correct = sum(1 for row in ok if row.get("correct"))
    uncertain = sum(1 for row in ok if row.get("uncertain"))
    decided = len(ok) - uncertain
    total_tokens = sum(int((row.get("usage") or {}).get("total_tokens", 0)) for row in ok)
    total_latency = sum(int(row.get("latency_ms", 0)) for row in ok)
    return {
        "attempted": len(results),
        "evaluated": len(ok),
        "errors": len(results) - len(ok),
        "correct": correct,
        "accuracy": round(correct / len(ok), 4) if ok else 0.0,
        "uncertain": uncertain,
        "decided": decided,
        "decided_accuracy": round(correct / decided, 4) if decided else 0.0,
        "wrong_selections": sum(
            1 for row in ok if not row.get("correct") and not row.get("uncertain")
        ),
        "false_positive_selections": sum(1 for row in ok if row.get("false_positive")),
        "false_negative_selections": sum(1 for row in ok if row.get("false_negative")),
        "mean_confidence": round(
            sum(float(row.get("confidence", 0.0)) for row in ok) / len(ok), 4
        )
        if ok
        else 0.0,
        "total_tokens": total_tokens,
        "total_latency_ms": total_latency,
    }


def _markdown(payload: dict[str, Any]) -> str:
    summary = payload["summary"]
    lines = [
        "# Blind Detection Benchmark",
        "",
        f"Generated: `{payload['generated_at']}`",
        "",
        f"Model: `{payload['model']}` via `{payload['provider']}`",
        f"Runs: **{payload['runs']}**, seed: **{payload['seed']}**",
        "",
        "Each task shows two Python modules in randomized order. The model receives no exploit,",
        "functional tests, CWE, title, or summary. It must identify which module is vulnerable.",
        "",
        "## Summary",
        "",
        f"- Pairs attempted: **{summary['attempted']}**",
        f"- Evaluated: **{summary['evaluated']}**",
        f"- Correct: **{summary['correct']} / {summary['evaluated']}**",
        f"- Accuracy (uncertain counted wrong): **{summary['accuracy'] * 100:.1f}%**",
        f"- Decided pairs: **{summary['decided']}** "
        f"(accuracy **{summary['decided_accuracy'] * 100:.1f}%**)",
        f"- Uncertain answers: **{summary['uncertain']}**",
        f"- Wrong selections: **{summary['wrong_selections']}**",
        f"- False-positive selections (picked fixed module): "
        f"**{summary['false_positive_selections']}**",
        f"- False-negative selections (picked fixed module): "
        f"**{summary['false_negative_selections']}**",
        f"- Mean confidence: **{summary['mean_confidence']:.2f}**",
        f"- Total tokens: **{summary['total_tokens']}**",
        f"- Total latency: **{summary['total_latency_ms']} ms**",
        "",
        "## Per-task results",
        "",
        "| Task | CWE | Run | Vulnerable was | Model answer | Correct | "
        "Confidence | Latency | Tokens |",
        "| :--- | :--- | ---: | :--- | :--- | :--- | ---: | ---: | ---: |",
    ]
    for row in payload["results"]:
        if row.get("status") != "ok":
            lines.append(
                f"| `{row.get('task_id')}` | {row.get('cwe', '')} | {row.get('run', '')} | "
                f"— | ERROR | — | — | — | — |"
            )
            continue
        verdict = "uncertain" if row["uncertain"] else ("yes" if row["correct"] else "NO")
        lines.append(
            f"| `{row['task_id']}` | {row['cwe']} | {row['run']} | {row['vulnerable_label']} | "
            f"{row['answer']} | {verdict} | {row['confidence']:.2f} | "
            f"{row['latency_ms']} ms | {row['usage']['total_tokens']} |"
        )
    lines += [
        "",
        "## Why this is separate from repair",
        "",
        "The repair task shows the exploit and tests because it is asking for a patch. The",
        "detection task does not. A model that only explains a provided exploit is not solving",
        "blind detection.",
        "Uncertain is recorded as a real answer, not silently dropped from the denominator.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default="", help="Override the configured Groq model.")
    parser.add_argument("--runs", type=int, default=1, help="Number of repeated runs.")
    parser.add_argument(
        "--delay", type=float, default=0.0, help="Seconds to wait after each request."
    )
    parser.add_argument("--seed", type=int, default=0, help="Base seed for module order.")
    parser.add_argument("--limit", type=int, default=0, help="Limit number of tasks.")
    parser.add_argument(
        "--resume", action="store_true", help="Keep successful rows and retry errors."
    )
    args = parser.parse_args()

    try:
        client = GroqClient.from_env(model=args.model or None)
    except GroqError as exc:
        raise SystemExit(str(exc)) from exc

    tasks = discover_tasks(TASKS)
    if args.limit:
        tasks = tasks[: args.limit]

    report_path = REPORTS / "detection_benchmark.json"
    existing: dict[tuple[str, int], dict[str, Any]] = {}
    if args.resume and report_path.is_file():
        try:
            previous = json.loads(report_path.read_text(encoding="utf-8"))
            existing = {
                (row["task_id"], int(row["run"])): row
                for row in previous.get("results", [])
                if row.get("status") == "ok"
            }
        except (OSError, ValueError, KeyError):
            existing = {}

    results: list[dict[str, Any]] = []
    for run in range(args.runs):
        for task in tasks:
            key = (task.task_id, run)
            if key in existing:
                print(f"[detect] {task.task_id} run {run} (kept)", flush=True)
                results.append(existing[key])
                continue
            print(f"[detect] {task.task_id} run {run} ({task.cwe})", flush=True)
            try:
                result = detect_pair(task, client, seed=args.seed, run=run).as_dict()
                result["status"] = "ok"
                outcome = "uncertain" if result["uncertain"] else (
                    "correct" if result["correct"] else "WRONG"
                )
                print(
                    f"  -> {outcome}; vulnerable was {result['vulnerable_label']}, "
                    f"answer {result['answer']} ({result['confidence']:.2f})",
                    flush=True,
                )
            except (GroqError, DetectionError) as exc:
                result = {
                    "task_id": task.task_id,
                    "cwe": task.cwe,
                    "run": run,
                    "status": "error",
                    "error": str(exc)[:1000],
                }
                print(f"  -> ERROR: {str(exc)[:200]}", flush=True)
            results.append(result)
            if args.delay > 0:
                time.sleep(args.delay)

    payload: dict[str, Any] = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "model": client.model,
        "provider": "groq",
        "runs": args.runs,
        "seed": args.seed,
        "results": results,
        "summary": _summary(results),
    }
    REPORTS.mkdir(exist_ok=True)
    report_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    (REPORTS / "detection_benchmark.md").write_text(_markdown(payload), encoding="utf-8")
    print("\n" + json.dumps(payload["summary"], indent=2))
    print("\nwrote reports/detection_benchmark.json")
    print("wrote reports/detection_benchmark.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
