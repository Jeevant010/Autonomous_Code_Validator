from __future__ import annotations

from pathlib import Path

from acv.mutation import changed_new_lines, mutate_fixed_file


def test_changed_new_lines_tracks_added_and_context_lines() -> None:
    diff = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1,3 +1,4 @@
 def f(x):
-    return x > 0
+    if x > 0:
+        return True
     return False
"""
    assert changed_new_lines(diff) == {"app.py": {2, 3}}


def test_mutation_changes_only_a_changed_line(tmp_path: Path) -> None:
    path = tmp_path / "app.py"
    source = "def allowed(x: int) -> bool:\n    return x > 0 and x < 10\n"
    path.write_text(source, encoding="utf-8")

    mutations = mutate_fixed_file(path, "app.py", {2})

    assert mutations
    assert all(mutation.line == 2 for mutation in mutations)
    assert all(mutation.source != source for mutation in mutations)
    assert any("compare" in mutation.operator for mutation in mutations)
    assert any("bool" in mutation.operator for mutation in mutations)
    assert len({mutation.sha256 for mutation in mutations}) == len(mutations)


def test_mutation_is_deterministic(tmp_path: Path) -> None:
    path = tmp_path / "app.py"
    path.write_text("def f(x):\n    return x == 1 or x == 2\n", encoding="utf-8")

    first = mutate_fixed_file(path, "app.py", {2})
    second = mutate_fixed_file(path, "app.py", {2})

    assert [mutation.sha256 for mutation in first] == [
        mutation.sha256 for mutation in second
    ]
