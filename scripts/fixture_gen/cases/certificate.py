"""cert.binding_reference, cert.validity and cert.eku: the checks for certificates only."""

from .. import encode
from .build import make, plus_hours, varied

BINDING, VALIDITY, EKU = "cert.binding_reference", "cert.validity", "cert.eku"
UUID = "123e4567-e89b-12d3-a456-426614174000"


def cert(name, check, policy, request, *codes, description):
    return make(name, "cert", check, policy, request, codes, description=description)


def binding(name, ext, *codes, description):
    exts = [ext] if ext else []
    return cert(name, BINDING, "check-binding", varied(exts=exts), *codes, description=description)


def ttl(name, policy, issued, hours, *codes, description):
    request = varied(not_before=issued, not_after=plus_hours(issued, hours))
    return cert(name, VALIDITY, policy, request, *codes, description=description)


def eku(name, names, *codes, description):
    exts = [("extended_key_usage", False, encode.eku_value(names))] if names else []
    return cert(name, EKU, "check-eku", varied(exts=exts), *codes, description=description)


SCHEDULE = "check-ttl-schedule"
TOO_LONG = "validity_too_long"

CASES = [
    binding(
        "cert-binding-reference-valid-ok",
        encode.binding_reference(UUID),
        description="Present once, a lowercase UUID in a UTF8String, not critical.",
    ),
    binding(
        "cert-binding-reference-critical",
        encode.binding_reference(UUID, critical=True),
        "binding_reference_critical",
        description="The binding reference is marked critical.",
    ),
    binding(
        "cert-binding-reference-wrong-type",
        encode.binding_reference(UUID, as_octet_string=True),
        "binding_reference_invalid",
        description="Encoded as an OCTET STRING, not a UTF8String.",
    ),
    binding(
        "cert-binding-reference-uppercase",
        encode.binding_reference(UUID.upper()),
        "binding_reference_invalid",
        description="The UUID is upper case.",
    ),
    binding(
        "cert-binding-reference-missing",
        None,
        "required_extension_missing",
        description="The policy requires the binding reference and the certificate has none.",
    ),
    ttl(
        "cert-validity-720h-ok",
        "check-validity",
        "2026-01-01T00:00:00Z",
        720,
        description="Exactly max_ttl_hours.",
    ),
    ttl(
        "cert-validity-721h",
        "check-validity",
        "2026-01-01T00:00:00Z",
        721,
        TOO_LONG,
        description="One hour over max_ttl_hours.",
    ),
    ttl(
        "cert-schedule-first-limit-ok",
        SCHEDULE,
        "2026-03-14T00:00:00Z",
        9552,
        description="Issued before the first boundary, at the first limit.",
    ),
    ttl(
        "cert-schedule-first-limit-over",
        SCHEDULE,
        "2026-03-14T00:00:00Z",
        9553,
        TOO_LONG,
        description="Issued before the first boundary, one hour over.",
    ),
    ttl(
        "cert-schedule-day-before-boundary-ok",
        SCHEDULE,
        "2026-03-14T23:59:59Z",
        9552,
        description="One second before the boundary, the old limit still applies.",
    ),
    ttl(
        "cert-schedule-second-limit-ok",
        SCHEDULE,
        "2026-03-15T00:00:00Z",
        4800,
        description="Issued on the boundary, at the new limit.",
    ),
    ttl(
        "cert-schedule-second-limit-over",
        SCHEDULE,
        "2026-03-15T00:00:00Z",
        4801,
        TOO_LONG,
        description="Issued on the boundary, one hour over the new limit.",
    ),
    ttl(
        "cert-schedule-old-limit-after-boundary",
        SCHEDULE,
        "2026-03-15T00:00:00Z",
        9552,
        TOO_LONG,
        description="Issued on the boundary with the old limit: too long.",
    ),
    ttl(
        "cert-schedule-third-limit-ok",
        SCHEDULE,
        "2027-03-15T00:00:00Z",
        2400,
        description="Issued on the third boundary, at the third limit.",
    ),
    ttl(
        "cert-schedule-third-limit-over",
        SCHEDULE,
        "2027-03-15T00:00:00Z",
        2401,
        TOO_LONG,
        description="Issued on the third boundary, one hour over.",
    ),
    ttl(
        "cert-schedule-before-third-boundary-ok",
        SCHEDULE,
        "2027-03-14T23:59:59Z",
        4800,
        description="One second before the third boundary, the second limit applies.",
    ),
    eku("cert-eku-present-ok", ["server_auth"], description="The required EKU is present."),
    eku("cert-eku-missing", None, "required_eku_missing", description="No EKU extension."),
    eku(
        "cert-eku-other-only",
        ["client_auth"],
        "required_eku_missing",
        description="An EKU extension without the required purpose.",
    ),
]
