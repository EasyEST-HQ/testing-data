"""subject.attributes: presence, values, pattern, length, occurrences, unlisted, string type."""

from .build import both, varied

CHECK = "subject.attributes"
GOOD = [("organization", "Acme Ltd"), ("country", "IE")]


def one(name, subject, *codes, policy="check-subject", description):
    return both(name, CHECK, policy, varied(subject=subject), *codes, description=description)


CASES = [
    *one("subject-valid-ok", GOOD, description="Required attributes present with allowed values."),
    *one(
        "subject-required-missing",
        [("country", "IE")],
        "subject_attribute_missing",
        description="The required organization is missing.",
    ),
    *one(
        "subject-forbidden-present",
        [*GOOD, ("email-address", "a@example.com")],
        "subject_attribute_forbidden",
        description="email-address is forbidden and present.",
    ),
    *one(
        "subject-value-not-allowed",
        [("organization", "Acme Ltd"), ("country", "FR")],
        "subject_value_not_allowed",
        description="country FR is not in the allowed values.",
    ),
    *one(
        "subject-value-blocked",
        [*GOOD, ("organizational-unit", "Test")],
        "subject_value_blocked",
        description="organizational-unit Test is a blocked value.",
    ),
    *one(
        "subject-pattern-mismatch",
        [("organization", "A"), ("country", "IE")],
        "subject_pattern_mismatch",
        description="organization is shorter than the pattern allows.",
    ),
    *one(
        "subject-too-long",
        [*GOOD, ("common-name", "c" * 25)],
        "subject_length_limit_exceeded",
        description="common-name is one character over max_length 24.",
    ),
    *one(
        "subject-too-many-occurrences",
        [*GOOD, ("organizational-unit", "One"), ("organizational-unit", "Two")],
        "subject_occurrence_limit_exceeded",
        description="organizational-unit occurs twice, max_occurs is 1.",
    ),
    *one(
        "subject-unlisted-attribute",
        [*GOOD, ("title", "Dr")],
        "subject_unlisted_attribute",
        description="title has no rule and unlisted_attributes is reject.",
    ),
    *one(
        "subject-unlisted-allowed-ok",
        [*GOOD, ("title", "Dr")],
        policy="check-subject-open",
        description="title has no rule and unlisted_attributes is allow.",
    ),
    *one(
        "subject-string-type-mismatch",
        [("organization", "Acme Ltd"), ("country", "IE", "utf8")],
        "subject_string_type_mismatch",
        description="country is a UTF8String, the dictionary says PrintableString.",
    ),
    *one(
        "subject-nfc-equal-ok",
        [*GOOD, ("locality", "Zürich")],
        description="A decomposed value equals the allowed value after NFC normalisation.",
    ),
    *one(
        "subject-case-differs",
        [*GOOD, ("locality", "dublin")],
        "subject_value_not_allowed",
        description="Values are case sensitive: dublin is not Dublin.",
    ),
    *one(
        "subject-case-insensitive-ok",
        [*GOOD, ("domain-component", "EXAMPLE")],
        description="domain-component is case insensitive in the dictionary.",
    ),
]
