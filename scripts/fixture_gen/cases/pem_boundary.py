"""The PEM boundary: one block, the wrong label, two blocks, trailing text, legacy labels."""

from .. import encode
from ..model import Case
from .build import BASE, make

POLICY = "check-hostile"
CHECK = "input"
CSR, CERT = "CERTIFICATE REQUEST", "CERTIFICATE"


def rejected(name, kind, reason, build, *, description):
    """A PEM input rejected before any check runs. `build` returns the whole file."""
    return Case(
        name,
        kind,
        CHECK,
        POLICY,
        "input_error",
        description,
        reason=reason,
        raw=lambda: build(name),
    )


def csr_pem(name, label=CSR):
    return encode.pem(label, encode.der_of("csr", BASE, name))


def cert_pem(name):
    return encode.pem(CERT, encode.der_of("cert", BASE, name))


CASES = [
    make(
        "pem-one-block-ok",
        "csr",
        CHECK,
        POLICY,
        BASE,
        description="Exactly one block with the right label.",
    ),
    make(
        "csr-no-extension-request-ok",
        "csr",
        "extensions.required",
        POLICY,
        BASE,
        description="A CSR with no extension request is valid; extension checks see an empty list.",
    ),
    rejected(
        "pem-cert-as-csr",
        "csr",
        "wrong_label",
        cert_pem,
        description="A CERTIFICATE block where a CSR is expected.",
    ),
    rejected(
        "pem-csr-as-cert",
        "cert",
        "wrong_label",
        csr_pem,
        description="A CERTIFICATE REQUEST block where a certificate is expected.",
    ),
    rejected(
        "pem-two-blocks",
        "csr",
        "multiple_blocks",
        lambda n: csr_pem(n) + csr_pem(n),
        description="Two PEM blocks in one input.",
    ),
    rejected(
        "pem-trailing-text",
        "csr",
        "trailing_text",
        lambda n: csr_pem(n) + b"trailing text\n",
        description="Text after the end of the block.",
    ),
    rejected(
        "pem-legacy-label",
        "csr",
        "legacy_label",
        lambda n: csr_pem(n, "NEW CERTIFICATE REQUEST"),
        description="The legacy label NEW CERTIFICATE REQUEST, which is not accepted.",
    ),
]
