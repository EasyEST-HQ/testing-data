"""A small DER writer, standard library only."""

from datetime import datetime

UTC_TIME, GENERALIZED_TIME = 0x17, 0x18


def length(size):
    if size < 0x80:
        return bytes([size])
    body = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag, content):
    return bytes([tag]) + length(len(content)) + content


def sequence(*parts):
    return tlv(0x30, b"".join(parts))


def set_of(*parts):
    return tlv(0x31, b"".join(sorted(parts)))


def integer(value):
    body = value.to_bytes(value.bit_length() // 8 + 1, "big")
    return tlv(0x02, body)


def boolean(value):
    return tlv(0x01, b"\xff" if value else b"\x00")


def null():
    return tlv(0x05, b"")


def octet_string(data):
    return tlv(0x04, data)


def bit_string(data):
    return tlv(0x03, b"\x00" + data)


def _base128(arc):
    chunks = [arc & 0x7F]
    arc >>= 7
    while arc:
        chunks.append(0x80 | (arc & 0x7F))
        arc >>= 7
    return bytes(reversed(chunks))


def oid(dotted):
    arcs = [int(part) for part in dotted.split(".")]
    body = _base128(arcs[0] * 40 + arcs[1]) + b"".join(_base128(a) for a in arcs[2:])
    return tlv(0x06, body)


def utf8(text):
    return tlv(0x0C, text.encode("utf-8"))


def printable(text):
    return tlv(0x13, text.encode("ascii"))


def ia5(text):
    return tlv(0x16, text.encode("ascii"))


def context(number, content, constructed=True):
    return tlv((0xA0 if constructed else 0x80) | number, content)


def implicit(number, content):
    return context(number, content, constructed=False)


def time(instant):
    when = datetime.strptime(instant, "%Y-%m-%dT%H:%M:%SZ")
    if 1950 <= when.year <= 2049:
        return tlv(UTC_TIME, when.strftime("%y%m%d%H%M%SZ").encode("ascii"))
    return tlv(GENERALIZED_TIME, when.strftime("%Y%m%d%H%M%SZ").encode("ascii"))
