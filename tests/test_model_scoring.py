from __future__ import annotations

from acv.models import SourceResult


def test_executable_gate_and_checker_are_separate_signals() -> None:
    result = SourceResult(
        task_id="demo",
        task_title="Demo",
        cwe="CWE-22",
        poc_exit=1,
        behavior_exit=0,
        poc_output="blocked",
        behavior_output="passed",
        security_pass=True,
        behavior_pass=True,
        checker_pass=False,
        accepted=False,
        reasons=["checker findings: ACV007"],
        findings=[],
        checker_tool="acv-rules",
        executable_gate_accepted=True,
    )

    assert result.executable_gate_accepted is True
    assert result.accepted is False
    assert result.rejected_by == "checker"
