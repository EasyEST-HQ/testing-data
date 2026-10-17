"""The case model and its rules."""

from dataclasses import dataclass, field

from .codes import CODES

RESULTS = ("pass", "fail", "input_error")
REASONS = (
    "truncated",
    "trailing_bytes",
    "indefinite_length",
    "too_deep",
    "wrong_label",
    "multiple_blocks",
    "trailing_text",
    "legacy_label",
)


@dataclass
class Case:
    """One fixture. Every file of the case is derived from this row."""

    name: str
    kind: str  # "csr" or "cert"
    check: str
    policy: str
    result: str
    description: str
    codes: list = field(default_factory=list)
    reason: str = ""
    at: str = ""
    request: object = None  # a Request (encode.py); None when `raw` supplies the bytes
    raw: object = None  # a callable returning the whole input file as bytes
    extension: str = "pem"


def _problem(case, seen):
    if case.name in seen:
        return "duplicate name"
    if case.result not in RESULTS:
        return "unknown result"
    if (case.result == "pass") != case.name.endswith("-ok"):
        return "the name must end in -ok if and only if the case passes"
    return _result_problem(case)


def _result_problem(case):
    if case.result == "pass" and case.codes:
        return "a passing case lists violations"
    if case.result == "fail" and not case.codes:
        return "a failing case lists no code"
    if case.result == "input_error":
        return _input_error_problem(case)
    unknown = [code for code in case.codes if code not in CODES]
    return f"unknown code {unknown[0]}" if unknown else None


def _input_error_problem(case):
    if case.reason not in REASONS or case.check != "input" or case.codes:
        return "an input_error needs a reason, the input check and no codes"
    return None


def validate(cases):
    seen = set()
    for case in cases:
        problem = _problem(case, seen)
        if problem:
            raise ValueError(f"{case.name}: {problem}")
        seen.add(case.name)
