"""Synthetic keys and signatures: correct framing, bytes derived from a label, no private key.

These are encodings of nothing. No key pair exists, and the validator never verifies a
signature, so the material only has to parse.
"""

import hashlib

from . import der
from .dictionary import oid_of

CURVE_OIDS = {
    "P-192": "1.2.840.10045.3.1.1",
    "P-224": "1.3.132.0.33",
    "P-256": "1.2.840.10045.3.1.7",
    "P-384": "1.3.132.0.34",
    "P-521": "1.3.132.0.35",
}
POINT_BYTES = {"P-192": 24, "P-224": 28, "P-256": 32, "P-384": 48, "P-521": 66}
# Sizes in bytes: RFC 9881 appendix B, RFC 9909 appendix B, RFC 9935 appendix B.
POST_QUANTUM_KEY = {
    "ml-dsa-44": 1312,
    "ml-dsa-65": 1952,
    "ml-dsa-87": 2592,
    "ml-kem-512": 800,
    "ml-kem-768": 1184,
    "ml-kem-1024": 1568,
    "slh-dsa-sha2-128s": 32,
    "slh-dsa-sha2-128f": 32,
    "slh-dsa-sha2-192s": 48,
    "slh-dsa-sha2-256s": 64,
}
POST_QUANTUM_SIGNATURE = {
    "ml-dsa-44": 2420,
    "ml-dsa-65": 3309,
    "ml-dsa-87": 4627,
    "slh-dsa-sha2-128s": 7856,
    "slh-dsa-sha2-128f": 17088,
    "slh-dsa-sha2-192s": 16224,
    "slh-dsa-sha2-256s": 29792,
}
ML_KEM_Q = 3329
OPAQUE_KEY_BYTES = 1200


def blob(label, size):
    out, counter = b"", 0
    while len(out) < size:
        out += hashlib.sha256(f"{label}/{counter}".encode()).digest()
        counter += 1
    return out[:size]


def ml_kem_key(level, label):
    """An ML-KEM public key: pairs of coefficients below q in three bytes, then a 32-byte seed."""
    pairs = (POST_QUANTUM_KEY[f"ml-kem-{level}"] - 32) // 3
    raw, out = blob(label, 4 * pairs), b""
    for i in range(0, len(raw), 4):
        first = int.from_bytes(raw[i : i + 2], "big") % ML_KEM_Q
        second = int.from_bytes(raw[i + 2 : i + 4], "big") % ML_KEM_Q
        out += (first | second << 12).to_bytes(3, "little")
    return out + blob(label + "/seed", 32)


def _rsa(bits, label):
    modulus = int.from_bytes(blob(label, bits // 8), "big") | (1 << (bits - 1)) | 1
    return der.sequence(der.integer(modulus), der.integer(65537))


def _point(curve, label):
    return b"\x04" + blob(label, 2 * POINT_BYTES[curve])


def _algorithm(oid, params=None):
    return der.sequence(der.oid(oid_of(oid)), *([] if params is None else [params]))


def spki(key, label):
    """A SubjectPublicKeyInfo for a key spec: ("rsa", bits), ("ecdsa", curve), ("ed25519",),
    ("ml-dsa", level), ("ml-kem", level), ("slh-dsa", parameter set), ("oid", dotted) for an
    opaque key, or a damaged ECDSA form."""
    kind = key[0]
    if kind == "rsa":
        return der.sequence(_algorithm("rsa", der.null()), der.bit_string(_rsa(key[1], label)))
    if kind == "ecdsa":
        return _ec(_algorithm("ecdsa", der.oid(CURVE_OIDS[key[1]])), key[1], label)
    if kind in ("ecdsa_no_params", "ecdsa_bad_params"):
        params = der.null() if kind == "ecdsa_bad_params" else None
        return _ec(_algorithm("ecdsa", params), "P-256", label)
    if kind == "ed25519":
        return der.sequence(_algorithm("ed25519"), der.bit_string(blob(label, 32)))
    if kind in ("ml-dsa", "ml-kem", "slh-dsa"):
        name = f"{kind}-{key[1]}"
        ml_kem = kind == "ml-kem"
        data = ml_kem_key(key[1], label) if ml_kem else blob(label, POST_QUANTUM_KEY[name])
        return der.sequence(_algorithm(name), der.bit_string(data))
    return der.sequence(_algorithm(key[1]), der.bit_string(blob(label, OPAQUE_KEY_BYTES)))


def _ec(algorithm, curve, label):
    return der.sequence(algorithm, der.bit_string(_point(curve, label)))


RSASSA_PSS = "1.2.840.113549.1.1.10"
MGF1 = "1.2.840.113549.1.1.8"
HASH_OIDS = {"sha1": "1.3.14.3.2.26", "sha256": "2.16.840.1.101.3.4.2.1"}
# RSASSA-PSS signatures by name: the hash and the MGF1 hash that the parameters state.
PSS = {"rsassa-pss-sha256": ("sha256", "sha256"), "rsassa-pss-sha1": ("sha1", "sha256")}


def _hash(name):
    return der.sequence(der.oid(HASH_OIDS[name]), der.null())


def _pss_parameters(hash_name, mask_hash_name):
    return der.sequence(
        der.context(0, _hash(hash_name)),
        der.context(1, der.sequence(der.oid(MGF1), _hash(mask_hash_name))),
        der.context(2, der.integer(32)),
    )


def signature_algorithm(name):
    """An AlgorithmIdentifier: NULL parameters for RSA PKCS#1 v1.5, RSASSA-PSS parameters for a
    PSS name, none otherwise."""
    if name in PSS:
        return _algorithm(RSASSA_PSS, _pss_parameters(*PSS[name]))
    return _algorithm(name, der.null() if name.startswith("rsa-with-") else None)


def signature_value(name, label):
    if name.startswith("rsa-with-") or name in PSS:
        return blob(label, 384)
    if name.startswith("ecdsa-with-"):
        return der.sequence(der.integer(int.from_bytes(blob(label + "/r", 32), "big")),
                            der.integer(int.from_bytes(blob(label + "/s", 32), "big")))  # fmt: skip
    if name in POST_QUANTUM_SIGNATURE:
        return blob(label, POST_QUANTUM_SIGNATURE[name])
    return blob(label, 64)
