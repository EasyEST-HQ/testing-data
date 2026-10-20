"""Helpers that keep the case modules short."""

from dataclasses import replace

from ..encode import Request
from ..model import Case

BASE = Request(subject=[("common-name", "a.example.com")])


def make(name, kind, check, policy, request, codes=(), *, description, at=""):
    result = "fail" if codes else "pass"
    return Case(name, kind, check, policy, result, description, list(codes), at=at, request=request)


def both(name, check, policy, request, *codes, description, at=""):
    """A CSR case and a certificate case with one request and one result, for the shared checks."""
    stem, ok = (name[:-3], "-ok") if name.endswith("-ok") else (name, "")
    return [
        make(name, "csr", check, policy, request, codes, description=description, at=at),
        make(
            f"{stem}-cert{ok}",
            "cert",
            check,
            policy,
            request,
            codes,
            description=description,
            at=at,
        ),
    ]


def varied(request=BASE, **changes):
    return replace(request, **changes)


def plus_hours(instant, hours):
    from datetime import datetime, timedelta

    when = datetime.strptime(instant, "%Y-%m-%dT%H:%M:%SZ") + timedelta(hours=hours)
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")
