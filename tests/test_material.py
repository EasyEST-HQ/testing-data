"""Checks for the signature algorithms and the alternative extensions of the generator."""

from fixture_gen import der, encode, material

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
