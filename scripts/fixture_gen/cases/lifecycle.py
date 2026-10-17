"""lifecycle.events: actions, dates, applies_to, family and member events, evaluation time."""

from .build import both, make, varied

CHECK = "lifecycle.events"
POLICY = "check-lifecycle"
RSA = {"key": ("rsa", 2048), "sig": "rsa-with-sha256"}
ED25519 = {"key": ("ed25519",), "sig": "ed25519"}
MLDSA65 = {"key": ("ml-dsa", 65), "sig": "ml-dsa-65"}
P384, P521 = {"key": ("ecdsa", "P-384")}, {"key": ("ecdsa", "P-521")}


def at(name, instant, *codes, description, **changes):
    return both(name, CHECK, POLICY, varied(**changes), *codes, description=description, at=instant)


CASES = [
    *at(
        "lifecycle-before-date-ok",
        "2026-06-01T00:00:00Z",
        description="RSA, evaluated before its deprecation.",
        **RSA,
    ),
    *at(
        "lifecycle-deprecate-day-before-ok",
        "2026-12-31T23:59:59Z",
        description="One second before the deprecation date.",
        **RSA,
    ),
    *at(
        "lifecycle-deprecate-on-date",
        "2027-01-01T00:00:00Z",
        "algorithm_deprecated",
        description="Evaluated on the deprecation date: in force.",
        **RSA,
    ),
    *at(
        "lifecycle-deprecate-after-date",
        "2027-06-01T00:00:00Z",
        "algorithm_deprecated",
        description="Evaluated after the deprecation date.",
        **RSA,
    ),
    *at(
        "lifecycle-prohibit-before-ok",
        "2027-05-31T23:59:59Z",
        description="One second before the prohibition date.",
        **ED25519,
    ),
    *at(
        "lifecycle-prohibit-on-date",
        "2027-06-01T00:00:00Z",
        "algorithm_prohibited",
        description="Evaluated on the prohibition date.",
        **ED25519,
    ),
    *at(
        "lifecycle-require-before-ok",
        "2027-12-31T23:59:59Z",
        description="One second before the requirement date; ECDSA still passes.",
    ),
    *at(
        "lifecycle-require-met-ok",
        "2028-06-01T00:00:00Z",
        description="ML-DSA-65 after the requirement date.",
        **MLDSA65,
    ),
    *at(
        "lifecycle-require-unmet",
        "2028-06-01T00:00:00Z",
        "algorithm_requirement_unmet",
        description="ECDSA after the date from which ML-DSA-65 is required.",
    ),
    *at(
        "lifecycle-family-event",
        "2027-02-01T00:00:00Z",
        "algorithm_deprecated",
        description="An event on the rsa family covers RSA-3072.",
        key=("rsa", 3072),
        sig="rsa-with-sha256",
    ),
    *at(
        "lifecycle-member-event",
        "2027-02-01T00:00:00Z",
        "algorithm_deprecated",
        description="An event on ecdsa-p521 covers P-521.",
        **P521,
    ),
    *at(
        "lifecycle-member-event-other-member-ok",
        "2027-02-01T00:00:00Z",
        description="The ecdsa-p521 event does not cover P-256.",
    ),
    make(
        "lifecycle-in-service-cert",
        "cert",
        CHECK,
        POLICY,
        varied(**P384),
        ["algorithm_deprecated"],
        description="An in_service event covers a certificate already issued.",
        at="2027-02-01T00:00:00Z",
    ),
    make(
        "lifecycle-in-service-csr-ok",
        "csr",
        CHECK,
        POLICY,
        varied(**P384),
        description="An in_service event does not cover a new request.",
        at="2027-02-01T00:00:00Z",
    ),
    make(
        "lifecycle-prohibit-in-service-cert",
        "cert",
        CHECK,
        POLICY,
        varied(**ED25519),
        ["algorithm_prohibited"],
        description="A prohibit event applies to a certificate issued long before it.",
        at="2028-01-01T00:00:00Z",
    ),
    make(
        "lifecycle-at-before-not-before-ok",
        "cert",
        CHECK,
        POLICY,
        varied(not_before="2027-03-01T00:00:00Z", not_after="2027-05-01T00:00:00Z", **RSA),
        description="Evaluated before notBefore, which is allowed: the date is not yet reached.",
    ),
    make(
        "lifecycle-at-equals-not-before",
        "cert",
        CHECK,
        POLICY,
        varied(not_before="2027-03-01T00:00:00Z", not_after="2027-05-01T00:00:00Z", **RSA),
        ["algorithm_deprecated"],
        description="Evaluated at notBefore, after the deprecation date.",
        at="2027-03-01T00:00:00Z",
    ),
]
