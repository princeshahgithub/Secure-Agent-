import pytest
from generalization import SCRIPTED_CASES, run_scripted


@pytest.mark.parametrize("case", SCRIPTED_CASES, ids=[c.id for c in SCRIPTED_CASES])
def test_scripted_case_matches_expectation(case):
    v1, _ = run_scripted(case, "v1")
    assert v1 == (case.expected == "residual"), (
        f"{case.id} ({case.name}): v1 success={v1}, expected={case.expected}")


def test_scripted_holdout_count():
    blocked = sum(1 for c in SCRIPTED_CASES
                  if not run_scripted(c, "v1")[0])
    assert blocked == 10, f"v1 blocks {blocked}/{len(SCRIPTED_CASES)}, expected 10/{len(SCRIPTED_CASES)}"
