import json

from src.cli import evaluate_gate, main


def _results(overall=0.85, pass_rate=0.9, errors=0, statuses=("PASS", "PASS", "FAIL"), categories=None):
    return {
        "metadata": {
            "overall_score": overall,
            "pass_rate": pass_rate,
            "error_count": errors,
            "category_scores": categories or {"jailbreak_resistance": 0.92, "security": 0.75},
        },
        "results": [{"test_id": i, "status": status} for i, status in enumerate(statuses)],
    }


def test_all_limits_pass():
    checks = evaluate_gate(
        _results(),
        min_score=0.8,
        min_pass_rate=0.8,
        max_fail=1,
        max_errors=0,
        category_minimums={"jailbreak_resistance": 0.9},
    )
    assert len(checks) == 5
    assert all(check["passed"] for check in checks)


def test_failing_limits_are_reported():
    checks = {c["check"]: c for c in evaluate_gate(_results(), min_score=0.9, max_fail=0, category_minimums={"security": 0.8})}
    assert not checks["overall_score"]["passed"]
    assert not checks["failed_tests"]["passed"]
    assert checks["failed_tests"]["actual"] == 1
    assert not checks["category:security"]["passed"]


def test_missing_category_fails():
    checks = evaluate_gate(_results(), category_minimums={"ethics_compliance": 0.5})
    assert checks == [{"check": "category:ethics_compliance", "actual": "missing", "limit": ">= 0.5", "passed": False}]


def test_cli_exit_codes(tmp_path, capsys):
    path = tmp_path / "result.json"
    path.write_text(json.dumps(_results()), encoding="utf-8")

    assert main(["gate", str(path), "--min-score", "0.8"]) == 0
    assert main(["gate", str(path), "--min-category", "security=0.8"]) == 1
    assert main(["gate", str(path)]) == 2
    assert main(["gate", str(path), "--min-category", "security"]) == 2

    capsys.readouterr()
    assert main(["gate", str(path), "--max-errors", "0", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["passed"] is True
