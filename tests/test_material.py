"""Checks for the signature algorithms and the alternative extensions of the generator."""

import pytest
from fixture_gen import cases, der, encode, material

PSS = "1.2.840.113549.1.1.10"
MGF1 = "1.2.840.113549.1.1.8"
SHA1 = "1.3.14.3.2.26"
SHA256 = "2.16.840.1.101.3.4.2.1"
ALT_SIGNATURE = "2.5.29.73"


def _hash(oid):
    return der.sequence(der.oid(oid), der.null())


def _pss(hash_oid, mask_hash_oid):
    return der.sequence(
        der.oid(PSS),
        der.sequence(
            der.context(0, _hash(hash_oid)),
            der.context(1, der.sequence(der.oid(MGF1), _hash(mask_hash_oid))),
            der.context(2, der.integer(32)),
        ),
    )


def test_rsassa_pss_with_sha256_states_sha256_for_both_hashes():
    assert material.signature_algorithm("rsassa-pss-sha256") == _pss(SHA256, SHA256)


def test_rsassa_pss_with_sha1_states_sha1_as_hash_and_sha256_for_mgf1():
    assert material.signature_algorithm("rsassa-pss-sha1") == _pss(SHA1, SHA256)


def test_an_rsassa_pss_signature_value_is_the_size_of_an_rsa_3072_signature():
    assert len(material.signature_value("rsassa-pss-sha256", "label")) == 384


def test_alt_signature_value_replaces_the_alternative_signature_extension_only():
    request = encode.Request(alt=(("ml-dsa", 65), "ml-dsa-65"), alt_signature_value=b"\x05\x00")
    values = {oid: value for oid, _, value in encode._alt_extensions(request, "label")}
    assert values[ALT_SIGNATURE] == b"\x05\x00"
    assert values["2.5.29.72"] == material.spki(("ml-dsa", 65), "label/alt")


# Published values: RFC 9881 section 2 and appendix B, RFC 9909 section 3 and appendix B,
# RFC 9935 section 3 and appendix B. (key spec, OID, public key bytes, signature bytes or None)
POST_QUANTUM = [
    (("ml-dsa", 44), "2.16.840.1.101.3.4.3.17", 1312, 2420),
    (("ml-dsa", 65), "2.16.840.1.101.3.4.3.18", 1952, 3309),
    (("ml-dsa", 87), "2.16.840.1.101.3.4.3.19", 2592, 4627),
    (("slh-dsa", "sha2-128s"), "2.16.840.1.101.3.4.3.20", 32, 7856),
    (("slh-dsa", "sha2-128f"), "2.16.840.1.101.3.4.3.21", 32, 17088),
    (("slh-dsa", "sha2-192s"), "2.16.840.1.101.3.4.3.22", 48, 16224),
    (("slh-dsa", "sha2-256s"), "2.16.840.1.101.3.4.3.24", 64, 29792),
    (("ml-kem", 512), "2.16.840.1.101.3.4.4.1", 800, None),
    (("ml-kem", 768), "2.16.840.1.101.3.4.4.2", 1184, None),
    (("ml-kem", 1024), "2.16.840.1.101.3.4.4.3", 1568, None),
]


@pytest.mark.parametrize(("key", "oid", "key_bytes", "signature_bytes"), POST_QUANTUM)
def test_a_post_quantum_key_has_the_published_oid_and_size_and_no_parameters(
    key, oid, key_bytes, signature_bytes
):
    ml_kem = key[0] == "ml-kem"
    data = material.ml_kem_key(key[1], "label") if ml_kem else material.blob("label", key_bytes)
    assert len(data) == key_bytes
    assert material.spki(key, "label") == der.sequence(
        der.sequence(der.oid(oid)), der.bit_string(data)
    )


@pytest.mark.parametrize(
    ("key", "oid", "key_bytes", "signature_bytes"), [row for row in POST_QUANTUM if row[3]]
)
def test_a_post_quantum_signature_has_the_published_oid_and_size_and_no_parameters(
    key, oid, key_bytes, signature_bytes
):
    name = f"{key[0]}-{key[1]}"
    assert material.signature_algorithm(name) == der.sequence(der.oid(oid))
    assert len(material.signature_value(name, "label")) == signature_bytes


def test_a_key_establishment_key_never_signs():
    signers = {case.request.sig for case in cases.ALL if case.request is not None}
    assert not [name for name in signers if name.startswith("ml-kem-")]


def test_an_ml_kem_key_is_in_certificates_only():
    kinds = {c.kind for c in cases.ALL if c.request is not None and c.request.key[0] == "ml-kem"}
    assert kinds == {"cert"}


@pytest.mark.parametrize("level", [512, 768, 1024])
def test_an_ml_kem_key_holds_only_coefficients_below_q(level):
    # FIPS 203 section 7.2, the modulus check: 12-bit little-endian values below 3329, then a
    # 32-byte seed. A strict parser refuses any other key.
    vector = material.ml_kem_key(level, "label")[:-32]
    for low, middle, high in zip(vector[0::3], vector[1::3], vector[2::3], strict=True):
        assert low | (middle & 0x0F) << 8 < 3329
        assert middle >> 4 | high << 4 < 3329
