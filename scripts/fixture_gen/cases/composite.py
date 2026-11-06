"""composite.keys: the composite table of the parent spec and the alternative key cases."""

from .build import make, varied

CHECK = "composite.keys"
RSA_COMPOSITE = {"key": ("oid", "test-mldsa65-rsa3072"), "sig": "test-mldsa65-rsa3072"}
EC_COMPOSITE = {"key": ("oid", "test-mldsa65-ecdsa-p256"), "sig": "test-mldsa65-ecdsa-p256"}
RSA = {"key": ("rsa", 3072), "sig": "rsa-with-sha256"}
LATE = {"not_before": "2031-01-01T00:00:00Z", "not_after": "2031-03-01T00:00:00Z"}
LATE_AT = "2031-06-01T00:00:00Z"
REQUIRED_AT = "2028-06-01T00:00:00Z"
ALT_MLDSA = (("ml-dsa", 65), "ml-dsa-65")
ALT_RSA = (("rsa", 3072), "rsa-with-sha256")
PROFILE_AT = "2032-06-01T00:00:00Z"
PROFILE_DATES = {"not_before": "2032-01-01T00:00:00Z", "not_after": "2032-03-01T00:00:00Z"}


def cert(name, policy, request, *codes, description, at=""):
    return make(name, "cert", CHECK, policy, request, codes, description=description, at=at)


CASES = [
    cert(
        "composite-rsa-prohibited-composite-listed-ok",
        "check-composite-prohibit",
        varied(**RSA_COMPOSITE, **LATE),
        at=LATE_AT,
        description=(
            "rsa prohibited from 2030; a listed composite with an "
            "RSA component, issued 2031, passes."
        ),
    ),
    cert(
        "composite-not-in-allowed",
        "check-composite-prohibit",
        varied(**EC_COMPOSITE, **LATE),
        "algorithm_not_allowed",
        at=LATE_AT,
        description="A composite not named in allowed is rejected, whatever its components.",
    ),
    cert(
        "composite-pure-mldsa-require-composite",
        "check-composite-require",
        varied(key=("ml-dsa", 65), sig="ml-dsa-65"),
        "algorithm_requirement_unmet",
        at=REQUIRED_AT,
        description="Pure ML-DSA-65 where the requirement is mode composite.",
    ),
    cert(
        "composite-require-met-ok",
        "check-composite-require",
        varied(**EC_COMPOSITE),
        at=REQUIRED_AT,
        description="A composite key meets a require event in mode composite.",
    ),
    cert(
        "composite-alt-key-mldsa-rsa-prohibited-ok",
        "check-alternative-key",
        varied(alt=ALT_MLDSA, **RSA, **LATE),
        at=LATE_AT,
        description="Primary RSA with an ML-DSA alternative key passes a prohibition of rsa.",
    ),
    cert(
        "composite-alt-key-rsa-rsa-prohibited",
        "check-alternative-key",
        varied(alt=ALT_RSA, **RSA, **LATE),
        "algorithm_prohibited",
        at=LATE_AT,
        description="Primary RSA with an RSA alternative key does not pass a prohibition of rsa.",
    ),
    cert(
        "composite-hash-sha1-blocked-sha512-ok",
        "check-composite-hash",
        varied(**RSA_COMPOSITE),
        description="SHA-1 is blocked; the composite entry states SHA-512, so it passes.",
    ),
    cert(
        "composite-alt-key-malformed",
        "check-alternative-key",
        varied(alt=ALT_MLDSA, alt_value=b"\x05\x00", **RSA, **LATE),
        "algorithm_prohibited",
        "alternative_key_invalid",
        at=LATE_AT,
        description=(
            "Malformed alternative key extensions: a violation, and the rule 4 exemption is lost."
        ),
    ),
    cert(
        "composite-alt-sig-malformed",
        "check-alternative-key",
        varied(alt=ALT_MLDSA, alt_signature_value=b"\x05\x00", **RSA, **LATE),
        "algorithm_prohibited",
        "alternative_key_invalid",
        at=LATE_AT,
        description=(
            "Malformed altSignatureAlgorithm: a violation, and the rule 4 exemption is lost."
        ),
    ),
    cert(
        "composite-eu-profile-alt-key-ok",
        "check-eu-profile-alternative-key",
        varied(alt=ALT_MLDSA, **RSA, **PROFILE_DATES),
        at=PROFILE_AT,
        description=(
            "EU profile prohibits RSA from 2031; an ML-DSA alternative key keeps primary RSA valid."
        ),
    ),
    cert(
        "composite-eu-profile-alt-key-rsa",
        "check-eu-profile-alternative-key",
        varied(alt=ALT_RSA, **RSA, **PROFILE_DATES),
        "algorithm_prohibited",
        at=PROFILE_AT,
        description="EU profile: an RSA alternative key does not earn the exemption.",
    ),
    cert(
        "composite-cnsa2-profile-composite-ok",
        "check-cnsa2-profile-composite",
        varied(**EC_COMPOSITE),
        description="CNSA 2.0 profile with the test composite named in allowed.",
    ),
    cert(
        "composite-cnsa2-profile-composite-not-named",
        "check-cnsa2-profile-plain",
        varied(**EC_COMPOSITE),
        "algorithm_not_allowed",
        description="CNSA 2.0 profile: a composite that is not named is rejected.",
    ),
]
