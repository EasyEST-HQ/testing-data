"""san.types and san.names: presence, counts, unlisted types, patterns, wildcards, name forms."""

from .build import both, varied

TYPES = "san.types"
NAMES = "san.names"
DNS = ("dns-name", "a.example.com")


def one(name, check, entries, *codes, policy="check-san", description):
    return both(name, check, policy, varied(san=entries), *codes, description=description)


def dns(*names):
    return [("dns-name", n) for n in names]


CASES = [
    *one("san-valid-ok", TYPES, [DNS], description="One allowed DNS name."),
    *one(
        "san-type-required-missing",
        TYPES,
        [("rfc822-name", "a@example.com")],
        "san_type_missing",
        description="dns-name is required and absent.",
    ),
    *one(
        "san-type-forbidden",
        TYPES,
        [DNS, ("ip-address", "10.0.0.1")],
        "san_type_forbidden",
        description="ip-address is forbidden and present.",
    ),
    *one(
        "san-type-too-many",
        TYPES,
        [DNS, ("rfc822-name", "a@example.com"), ("rfc822-name", "b@example.com")],
        "san_type_limit_exceeded",
        description="rfc822-name occurs twice, max_occurs is 1.",
    ),
    *one(
        "san-too-many",
        TYPES,
        [*dns("a.example.com", "b.example.com", "c.example.com"), ("rfc822-name", "a@example.com")],
        "san_items_limit_exceeded",
        description="Four entries, max_total is 3, no single type is over its own limit.",
    ),
    *one(
        "san-unlisted-type",
        TYPES,
        [DNS, ("directory-name", [("common-name", "x")])],
        "san_unlisted_type",
        description="directory-name has no rule and unlisted_types is reject.",
    ),
    *one(
        "san-name-not-allowed",
        NAMES,
        dns("a.other.org"),
        "san_name_not_allowed",
        description="The name matches no allowed pattern.",
    ),
    *one(
        "san-name-blocked",
        NAMES,
        dns("admin.example.com"),
        "san_name_blocked",
        description="The name matches an allowed pattern and a blocked one: blocks win.",
    ),
    *one(
        "san-wildcard-not-allowed",
        NAMES,
        dns("*.example.com"),
        "san_wildcard_not_allowed",
        description="A wildcard name under wildcard none.",
    ),
    *one(
        "san-name-uppercase-ok",
        NAMES,
        dns("A.EXAMPLE.COM"),
        description="DNS comparison is case insensitive.",
    ),
    *one(
        "san-name-trailing-dot-ok",
        NAMES,
        dns("a.example.com."),
        description="A trailing dot is removed.",
    ),
    *one(
        "san-name-a-label-ok",
        NAMES,
        dns("xn--bcher-kva.example.com"),
        description="An A-label matches the pattern after conversion.",
    ),
    *one(
        "san-name-empty-label",
        NAMES,
        dns("a..example.com"),
        "san_name_invalid",
        description="A name with an empty label.",
    ),
    *one(
        "san-name-idn-invalid",
        NAMES,
        dns("xn--.example.com"),
        "san_name_invalid",
        description="An A-label that does not convert.",
    ),
    *one(
        "san-single-label-ok",
        NAMES,
        dns("x.example.com"),
        policy="check-san-wildcard",
        description="One label under a single label wildcard pattern.",
    ),
    *one(
        "san-two-labels-not-allowed",
        NAMES,
        dns("x.y.example.com"),
        "san_name_not_allowed",
        policy="check-san-wildcard",
        description="Two labels do not match a single label pattern.",
    ),
    *one(
        "san-wildcard-single-label-ok",
        NAMES,
        dns("*.example.com"),
        policy="check-san-wildcard",
        description="A wildcard name is allowed under single_label.",
    ),
    *one(
        "san-wildcard-not-leftmost",
        NAMES,
        dns("a.*.example.com"),
        "san_wildcard_not_allowed",
        policy="check-san-wildcard",
        description="A * that is not the whole leftmost label.",
    ),
]
