"""CSRs and certificates from a Request."""

import base64
from dataclasses import dataclass, field

from . import der, material
from .dictionary import BINDING_REFERENCE_OID, oid_of

ISSUER = [("common-name", "EasyEST Test Fixture CA - not for use")]
EXTENSION_REQUEST_OID = "1.2.840.113549.1.9.14"
ALT_KEY_OIDS = ("2.5.29.72", "2.5.29.73", "2.5.29.74")
STRING_TAGS = {
    "utf8": 0x0C,
    "printable": 0x13,
    "ia5": 0x16,
    "t61": 0x14,
    "numeric": 0x12,
    "bmp": 0x1E,
}
DEFAULT_STRING = {
    "country": "printable",
    "serial-number": "printable",
    "email-address": "ia5",
    "domain-component": "ia5",
}
LABELS = {"csr": "CERTIFICATE REQUEST", "cert": "CERTIFICATE"}


@dataclass
class Request:
    subject: list = field(default_factory=list)
    san: object = None  # list of (type, value), or None for no SAN extension
    key: tuple = ("ecdsa", "P-256")
    sig: str = "ecdsa-with-sha256"
    exts: list = field(default_factory=list)  # (name or OID, critical, extnValue bytes)
    not_before: str = "2026-01-01T00:00:00Z"
    not_after: str = "2026-03-01T00:00:00Z"
    alt: object = None  # (key, signature algorithm name) of an alternative key
    alt_value: object = None  # raw bytes that replace the alternative key extension values
    alt_signature_value: object = None  # raw bytes that replace the altSignatureAlgorithm value


def string(kind, value):
    payload = value.encode("utf-16-be" if kind == "bmp" else "utf-8")
    return der.tlv(STRING_TAGS[kind], payload)


def _attribute(item):
    attr, value, *kind = item
    kind = kind[0] if kind else DEFAULT_STRING.get(attr, "utf8")
    return der.sequence(der.oid(oid_of(attr)), string(kind, value))


def name(subject):
    """A Name. An item is one attribute tuple, or a list of tuples for a multi-valued RDN."""
    rdns = []
    for item in subject:
        members = item if isinstance(item, list) else [item]
        rdns.append(der.set_of(*[_attribute(member) for member in members]))
    return der.sequence(*rdns)


def ip_bytes(text):
    return bytes(int(part) for part in text.split("."))


def general_name(entry):
    kind, value = entry
    if kind == "ip-address":
        return der.implicit(7, ip_bytes(value))
    if kind == "directory-name":
        return der.context(4, name(value))
    if kind == "other-name":
        return der.context(0, der.oid(value[0]) + der.context(0, der.utf8(value[1])))
    tags = {"rfc822-name": 1, "dns-name": 2, "uri": 6, "undecodable": 9}
    return der.implicit(tags[kind], value.encode("utf-8"))


def extension(oid, critical, value):
    parts = [der.oid(oid_of(oid))] + ([der.boolean(True)] if critical else [])
    return der.sequence(*parts, der.octet_string(value))


def san_value(entries):
    return der.sequence(*[general_name(entry) for entry in entries])


def eku_value(names):
    return der.sequence(*[der.oid(oid_of(n)) for n in names])


def binding_reference(uuid, critical=False, as_octet_string=False):
    value = der.octet_string(uuid.encode()) if as_octet_string else der.utf8(uuid)
    return (BINDING_REFERENCE_OID, critical, value)


def opaque_extension(label, critical=False):
    """A harmless extension body, for cases about extensions the policy does or does not list."""
    return der.octet_string(material.blob(label, 20))


def _alt_extensions(req, label):
    key, sig = req.alt
    values = (
        material.spki(key, label + "/alt"),
        material.signature_algorithm(sig),
        der.bit_string(material.signature_value(sig, label + "/alt")),
    )
    if req.alt_value is not None:
        values = (req.alt_value,) * 3
    if req.alt_signature_value is not None:
        values = (values[0], req.alt_signature_value, values[2])
    return list(zip(ALT_KEY_OIDS, (False,) * 3, values, strict=True))


def all_extensions(req, label):
    exts = [] if req.san is None else [("subject-alt-name", False, san_value(req.san))]
    exts += req.exts
    exts += _alt_extensions(req, label) if req.alt else []
    return [extension(*ext) for ext in exts]


def csr(req, label):
    exts = all_extensions(req, label)
    attrs = []
    if exts:
        attrs = [der.sequence(der.oid(EXTENSION_REQUEST_OID), der.set_of(der.sequence(*exts)))]
    info = der.sequence(
        der.integer(0),
        name(req.subject),
        material.spki(req.key, label),
        der.context(0, b"".join(attrs)),
    )
    return der.sequence(info, material.signature_algorithm(req.sig),
                        der.bit_string(material.signature_value(req.sig, label)))  # fmt: skip


def certificate(req, label):
    serial = int.from_bytes(material.blob(label + "/serial", 8), "big") >> 1
    exts = all_extensions(req, label)
    parts = [
        der.context(0, der.integer(2)),
        der.integer(serial or 1),
        material.signature_algorithm(req.sig),
        name(ISSUER),
        der.sequence(der.time(req.not_before), der.time(req.not_after)),
        name(req.subject),
        material.spki(req.key, label),
    ] + ([der.context(3, der.sequence(*exts))] if exts else [])
    tbs = der.sequence(*parts)
    return der.sequence(tbs, material.signature_algorithm(req.sig),
                        der.bit_string(material.signature_value(req.sig, label)))  # fmt: skip


def der_of(kind, req, label):
    return (csr if kind == "csr" else certificate)(req, label)


def pem(label, data):
    body = base64.b64encode(data).decode("ascii")
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return (
        "\n".join([f"-----BEGIN {label}-----", *lines, f"-----END {label}-----"]).encode() + b"\n"
    )


def key_usage_value():
    """digitalSignature and keyEncipherment; a harmless, well formed extension body."""
    return der.tlv(0x03, b"\x05\xa0")
