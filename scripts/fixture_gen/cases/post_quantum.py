"""key.algorithm over ML-DSA, SLH-DSA and ML-KEM keys, one parameter set at a time."""

from .build import both, make, varied

CHECK = "key.algorithm"
REFUSED = "algorithm_not_allowed"


def signing(name, policy, family, parameters, *codes, description):
    """A CSR and a certificate, each signed with the algorithm of its own key."""
    request = varied(key=(family, parameters), sig=f"{family}-{parameters}")
    return both(name, CHECK, policy, request, *codes, description=description)


def establishing(name, level, *codes, description):
    """A certificate only: an ML-KEM key cannot sign a CSR. The issuer signs with ML-DSA-87."""
    request = varied(key=("ml-kem", level), sig="ml-dsa-87")
    return make(name, "cert", CHECK, "check-ml-kem", request, codes, description=description)


CASES = [
    *signing(
        "key-ml-dsa-87-cnsa2-ok",
        "check-cnsa2-profile-plain",
        "ml-dsa",
        87,
        description="CNSA 2.0 profile: ML-DSA-87 has the Level V parameters it asks for.",
    ),
    *signing(
        "key-ml-dsa-65-cnsa2",
        "check-cnsa2-profile-plain",
        "ml-dsa",
        65,
        REFUSED,
        description="CNSA 2.0 profile: ML-DSA-65 is level 3, below Level V.",
    ),
    *signing(
        "key-ml-dsa-44-cnsa2",
        "check-cnsa2-profile-plain",
        "ml-dsa",
        44,
        REFUSED,
        description="CNSA 2.0 profile: ML-DSA-44 is level 2, below Level V.",
    ),
    *signing(
        "key-slh-dsa-sha2-128s-ok",
        "check-slh-dsa",
        "slh-dsa",
        "sha2-128s",
        description="SLH-DSA-SHA2-128s is allowed.",
    ),
    *signing(
        "key-slh-dsa-sha2-192s-ok",
        "check-slh-dsa",
        "slh-dsa",
        "sha2-192s",
        description="SLH-DSA-SHA2-192s is allowed.",
    ),
    *signing(
        "key-slh-dsa-sha2-256s-ok",
        "check-slh-dsa",
        "slh-dsa",
        "sha2-256s",
        description="SLH-DSA-SHA2-256s is allowed.",
    ),
    *signing(
        "key-slh-dsa-sha2-128f",
        "check-slh-dsa",
        "slh-dsa",
        "sha2-128f",
        REFUSED,
        description="SLH-DSA-SHA2-128f is not among the allowed parameter sets.",
    ),
    establishing("key-ml-kem-768-cert-ok", 768, description="ML-KEM-768 is allowed."),
    establishing("key-ml-kem-1024-cert-ok", 1024, description="ML-KEM-1024 is allowed."),
    establishing(
        "key-ml-kem-512-cert",
        512,
        REFUSED,
        description="ML-KEM-512 is not among the allowed parameter sets.",
    ),
]
