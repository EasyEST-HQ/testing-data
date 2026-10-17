"""subject.common_name: must_match_san and the empty subject rule."""

from .build import both, varied

CHECK = "subject.common_name"
DNS = [("dns_name", "a.example.com")]


def one(name, subject, *codes, policy="check-common-name", description):
    request = varied(subject=subject, san=DNS)
    return both(name, CHECK, policy, request, *codes, description=description)


CASES = [
    *one(
        "common-name-in-san-ok",
        [("common_name", "a.example.com")],
        description="The common name appears in the SAN.",
    ),
    *one(
        "common-name-not-in-san",
        [("common_name", "b.example.com")],
        "subject_common_name_not_in_san",
        description="The common name is not in the SAN.",
    ),
    *one(
        "empty-subject-ok",
        [],
        policy="check-empty-subject",
        description="Empty subject: no attribute required, a SAN type required, SAN present.",
    ),
    *one(
        "empty-subject-no-required-san",
        [],
        "subject_empty_not_allowed",
        description="Empty subject, but the policy requires no SAN type.",
    ),
    *one(
        "empty-subject-attribute-required",
        [],
        "subject_empty_not_allowed",
        policy="check-empty-subject-attribute",
        description="Empty subject, but the policy requires an attribute. Reported once.",
    ),
]
