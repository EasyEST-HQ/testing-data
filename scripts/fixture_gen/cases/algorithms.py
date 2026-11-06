"""key.algorithm, signature.algorithm and hash.algorithm."""

from .build import both, varied

KEY, SIGNATURE, HASH = "key.algorithm", "signature.algorithm", "hash.algorithm"
RSA3072 = {"key": ("rsa", 3072), "sig": "rsa-with-sha256"}
RSA2048 = {"key": ("rsa", 2048), "sig": "rsa-with-sha256"}
ED25519 = {"key": ("ed25519",), "sig": "ed25519"}
MLDSA65 = {"key": ("ml-dsa", 65), "sig": "ml-dsa-65"}
RSA_PSS_SHA256 = {"key": ("rsa", 3072), "sig": "rsassa-pss-sha256"}
RSA_PSS_SHA1 = {"key": ("rsa", 3072), "sig": "rsassa-pss-sha1"}


def one(name, check, policy, *codes, description, **changes):
    return both(name, check, policy, varied(**changes), *codes, description=description)


CASES = [
    *one("key-ecdsa-p256-ok", KEY, "check-key", description="ECDSA on P-256 is allowed."),
    *one(
        "key-rsa-3072-ok",
        KEY,
        "check-key",
        description="RSA at the minimum of 3072 bits.",
        **RSA3072,
    ),
    *one(
        "key-blocked",
        KEY,
        "check-key",
        "algorithm_blocked",
        description="Ed25519 is blocked.",
        **ED25519,
    ),
    *one(
        "key-below-minimum",
        KEY,
        "check-key",
        "key_size_below_minimum",
        description="RSA-2048 is below min_bits 3072.",
        **RSA2048,
    ),
    *one(
        "key-parameters-absent",
        KEY,
        "check-key",
        "algorithm_parameters_invalid",
        description="An ECDSA key with no curve parameters.",
        key=("ecdsa_no_params",),
    ),
    *one(
        "key-parameters-malformed",
        KEY,
        "check-key",
        "algorithm_parameters_invalid",
        description="An ECDSA key whose parameters are NULL, not a curve.",
        key=("ecdsa_bad_params",),
    ),
    *one(
        "key-not-listed",
        KEY,
        "check-key",
        "algorithm_not_allowed",
        description="ML-DSA-65 is not among the allowed key algorithms.",
        **MLDSA65,
    ),
    *one(
        "signature-allowed-ok",
        SIGNATURE,
        "check-signature",
        description="ecdsa-with-sha256 is the allowed signature algorithm.",
    ),
    *one(
        "signature-not-allowed",
        SIGNATURE,
        "check-signature",
        "signature_algorithm_not_allowed",
        description="ecdsa-with-sha384 is not the allowed signature algorithm.",
        sig="ecdsa-with-sha384",
    ),
    *one("hash-ok", HASH, "check-hash", description="SHA-256 is not blocked."),
    *one(
        "hash-blocked",
        HASH,
        "check-hash",
        "hash_blocked",
        description="SHA-1 is a blocked hash.",
        sig="ecdsa-with-sha1",
    ),
    *one("hash-allowed-ok", HASH, "check-hash-allowed", description="SHA-256 is the allowed hash."),
    *one(
        "hash-not-allowed",
        HASH,
        "check-hash-allowed",
        "hash_not_allowed",
        description="SHA-384 is not the allowed hash.",
        sig="ecdsa-with-sha384",
    ),
    *one(
        "hash-pss-sha256-ok",
        HASH,
        "check-hash-pss",
        description="RSASSA-PSS with SHA-256 as its hash and its MGF1 hash.",
        **RSA_PSS_SHA256,
    ),
    *one(
        "hash-pss-sha1-blocked",
        HASH,
        "check-hash-pss",
        "hash_blocked",
        description="RSASSA-PSS with SHA-1, which is blocked, as hashAlgorithm; MGF1 uses SHA-256.",
        **RSA_PSS_SHA1,
    ),
]
