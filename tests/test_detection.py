from __future__ import annotations

from pathlib import Path

from acv.detection import _order, build_detection_prompt, detect_pair
from acv.llm import LLMCompletion, LLMUsage
from acv.manifest import load_task

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class FakeClient:
    def __init__(self, answer: str, confidence: float = 0.8) -> None:
        self.answer = answer
        self.confidence = confidence
        self.user_prompt = ""
        self.system_prompt = ""

    def complete_json(self, system_prompt: str, user_prompt: str) -> LLMCompletion:
        self.system_prompt = system_prompt
        self.user_prompt = user_prompt
        return LLMCompletion(
            data={
                "vulnerable": self.answer,
                "confidence": self.confidence,
                "reason": "fake answer",
            },
            model="fake-model",
            latency_ms=1,
            usage=LLMUsage(total_tokens=10),
        )


def test_detection_prompt_is_blind(tmp_path: Path) -> None:
    task = load_task(PROJECT_ROOT / "security_workers" / "ssrf_redirect")
    vulnerable_label, fixed_label = _order(task, seed=4, run=0)
    prompt = build_detection_prompt(task, vulnerable_label, fixed_label)

    assert "MODULE A" in prompt and "MODULE B" in prompt
    assert "vulnerable-candidate" not in prompt
    assert "fixed-candidate" not in prompt
    assert task.task_id not in prompt
    assert task.cwe not in prompt
    assert "EXPLOIT" not in prompt
    assert "FUNCTIONAL TEST" not in prompt


def test_detection_order_is_deterministic() -> None:
    task = load_task(PROJECT_ROOT / "security_workers" / "ssrf_redirect")
    assert _order(task, seed=7, run=0) == _order(task, seed=7, run=0)
    assert {_order(task, seed=7, run=index)[0] for index in range(20)} == {"A", "B"}


def test_correct_and_wrong_detection_are_scored() -> None:
    task = load_task(PROJECT_ROOT / "security_workers" / "ssrf_redirect")
    vulnerable_label, fixed_label = _order(task, seed=3, run=0)

    correct = detect_pair(task, FakeClient(vulnerable_label), seed=3, run=0)
    wrong = detect_pair(task, FakeClient(fixed_label), seed=3, run=0)

    assert correct.correct is True
    assert correct.false_positive is False
    assert wrong.correct is False
    assert wrong.false_positive is True
    assert wrong.false_negative is True


def test_uncertain_is_not_counted_as_a_wrong_selection() -> None:
    task = load_task(PROJECT_ROOT / "security_workers" / "ssrf_redirect")
    result = detect_pair(task, FakeClient("uncertain"), seed=3, run=0)

    assert result.correct is False
    assert result.uncertain is True
    assert result.false_positive is False
    assert result.false_negative is False
