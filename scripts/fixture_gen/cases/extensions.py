"""extensions.unlisted, extensions.required and csr.ra_populated."""

from .. import encode
from .build import both, make, varied

UNLISTED, REQUIRED, RA = "extensions.unlisted", "extensions.required", "csr.ra_populated"
UUID = "123e4567-e89b-12d3-a456-426614174000"
KEY_USAGE = ("key-usage", False, encode.key_usage_value())
POLICIES_EXT = ("certificate-policies", False, encode.opaque_extension("certificate-policies"))


def one(name, check, policy, exts, *codes, description):
    return both(name, check, policy, varied(exts=exts), *codes, description=description)


CASES = [
    *one(
        "extensions-valid-ok",
        REQUIRED,
        "check-extensions",
        [KEY_USAGE],
        description="The required extension is present and listed.",
    ),
    *one(
        "extensions-required-missing",
        REQUIRED,
        "check-extensions",
        [],
        "required_extension_missing",
        description="key-usage is required and absent.",
    ),
    *one(
        "extensions-unlisted",
        UNLISTED,
        "check-extensions",
        [KEY_USAGE, POLICIES_EXT],
        "unlisted_extension",
        description="certificate-policies is not listed and unlisted is reject.",
    ),
    *one(
        "extensions-unlisted-allowed-ok",
        UNLISTED,
        "check-extensions-open",
        [KEY_USAGE, POLICIES_EXT],
        description="certificate-policies is not listed and unlisted is allow.",
    ),
    make(
        "csr-ra-populated",
        "csr",
        RA,
        "check-binding",
        varied(exts=[encode.binding_reference(UUID)]),
        ["ra_populated_extension_in_csr"],
        description="A CSR carries the policy binding reference, which only the RA may set.",
    ),
    make(
        "csr-ra-absent-ok",
        "csr",
        RA,
        "check-binding",
        varied(),
        description="A CSR without the binding reference; the RA adds it at issuance.",
    ),
    make(
        "cert-ra-populated-ok",
        "cert",
        RA,
        "check-binding",
        varied(exts=[encode.binding_reference(UUID)]),
        description="The same extension in an issued certificate is expected.",
    ),
]
