"""The hostile set: input a check must reject, and DER rejected before any check."""

from .. import der, encode
from ..dictionary import UNKNOWN_OID
from ..model import Case
from .build import BASE, make, varied

POLICY = "check-hostile"
BAD = "a\x00b.example.com"
HOMOGLYPH = "аdmin.example.com".encode("idna").decode("ascii")  # Cyrillic a, as an A-label


def violation(name, check, request, *codes, description):
    return make(name, "csr", check, POLICY, request, codes, description=description)


def subject(*items):
    return varied(subject=list(items))


def rejected(name, reason, build, *, description):
    """A .der input rejected before any check. `build` maps a valid CSR to the damaged bytes."""
    raw = lambda: build(encode.der_of("csr", BASE, name))  # noqa: E731
    return Case(
        name,
        "csr",
        "input",
        POLICY,
        "input_error",
        description,
        reason=reason,
        raw=raw,
        extension="der",
    )


def _indefinite(data):
    header = 2 + (data[1] & 0x7F if data[1] & 0x80 else 0)
    return b"\x30\x80" + data[header:] + b"\x00\x00"


def _nested(_data):
    value = der.null()
    for _ in range(70):
        value = der.sequence(value)
    return value


CASES = [
    violation(
        "hostile-subject-null-byte",
        "subject.attributes",
        subject(("common_name", BAD)),
        "subject_value_invalid_character",
        description="A NUL byte inside a subject value.",
    ),
    violation(
        "hostile-subject-control-chars",
        "subject.attributes",
        subject(("common_name", "a\x1b[31m.example.com")),
        "subject_value_invalid_character",
        description="Terminal control characters in a subject value.",
    ),
    violation(
        "hostile-san-control-chars",
        "san.names",
        varied(san=[("dns_name", "a\x07.example.com")]),
        "san_name_invalid",
        description="A control character in a SAN name.",
    ),
    violation(
        "hostile-san-homoglyph",
        "san.names",
        varied(san=[("dns_name", HOMOGLYPH)]),
        "san_name_not_allowed",
        description="A Cyrillic a, as an A-label, against an allowlist of admin.example.com.",
    ),
    violation(
        "hostile-subject-multi-valued-rdn",
        "subject.attributes",
        subject([("organization", "A"), ("organizational_unit", "B")]),
        "subject_multi_valued_rdn",
        description="Two attributes in one RDN.",
    ),
    violation(
        "hostile-key-unknown-oid",
        "key.algorithm",
        varied(key=("oid", UNKNOWN_OID)),
        "algorithm_not_allowed",
        description="A public key algorithm OID the dictionary does not know.",
    ),
    violation(
        "hostile-signature-unknown-oid",
        "signature.algorithm",
        varied(sig=UNKNOWN_OID),
        "signature_algorithm_not_allowed",
        description="A signature algorithm OID the dictionary does not know.",
    ),
    violation(
        "hostile-subject-string-type-mismatch",
        "subject.attributes",
        subject(("country", "I*")),
        "subject_string_type_mismatch",
        description="A PrintableString that contains a character outside its alphabet.",
    ),
    violation(
        "hostile-san-undecodable-type",
        "san.types",
        varied(san=[("undecodable", "x")]),
        "san_entry_undecodable",
        description="A SAN entry whose tag is not a GeneralName choice.",
    ),
    violation(
        "hostile-san-empty-extension",
        "san.types",
        varied(san=[]),
        "san_empty",
        description="A SAN extension with no entries.",
    ),
    violation(
        "hostile-san-oversize-list",
        "san.types",
        varied(san=[("dns_name", "admin.example.com")] * 1000),
        "san_items_limit_exceeded",
        description=(
            "A SAN list of 1,000 entries. Story 10 may make this an input error at its limit."
        ),
    ),
    rejected(
        "hostile-der-deeply-nested", "too_deep", _nested, description="DER nested 70 levels deep."
    ),
    rejected(
        "hostile-der-truncated", "truncated", lambda d: d[:-10], description="A CSR cut short."
    ),
    rejected(
        "hostile-der-trailing-bytes",
        "trailing_bytes",
        lambda d: d + b"\x00\x00",
        description="A complete CSR followed by extra bytes.",
    ),
    rejected(
        "hostile-der-indefinite-length",
        "indefinite_length",
        _indefinite,
        description="BER indefinite length, which DER forbids.",
    ),
]
