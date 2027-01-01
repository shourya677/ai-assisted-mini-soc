import ast
from pathlib import Path

import pytest
from fastapi import HTTPException

API_PATH = Path(__file__).resolve().parent / "api.py"

MESSAGES = [
    "Could not retrieve alerts",
    "Could not retrieve alert statistics",
    "Could not retrieve alert",
    "Could not acknowledge alert",
    "Could not resolve alert",
    "Could not load incidents",
    "Could not retrieve incident",
    "Could not update incident",
    "Could not retrieve ML alerts",
    "Could not retrieve ML alert",
]

@pytest.mark.parametrize("message", MESSAGES)
def test_database_exception_detail_is_sanitized(message):
    tree = ast.parse(API_PATH.read_text(encoding="utf-8-sig"))

    expected = message + "."
    matching = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        if not isinstance(node.func, ast.Name):
            continue

        if node.func.id != "HTTPException":
            continue

        for keyword in node.keywords:
            if keyword.arg != "detail":
                continue

            if (
                isinstance(keyword.value, ast.Constant)
                and keyword.value.value == expected
            ):
                matching.append(keyword.value)

    assert len(matching) == 1

    # Evaluate the actual exception detail expression with
    # synthetic sensitive database error information.
    sensitive = (
        "SENSITIVE_DATABASE_ERROR "
        "C:/private/database/soc.db "
        "SELECT secret FROM users"
    )

    expression = ast.Expression(body=matching[0])
    ast.fix_missing_locations(expression)

    detail = eval(
        compile(expression, "<exception-detail>", "eval"),
        {"__builtins__": {}},
        {"error": RuntimeError(sensitive)},
    )

    response = HTTPException(status_code=500, detail=detail)

    assert response.detail == expected
    assert "SENSITIVE_DATABASE_ERROR" not in response.detail
    assert "soc.db" not in response.detail
    assert "SELECT" not in response.detail
