"""Strict ASN.1 DER encoder and definite-length parser for X.509 and CMS SignedData."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

TAG_BOOLEAN = 0x01
TAG_INTEGER = 0x02
TAG_BIT_STRING = 0x03
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_UTF8_STRING = 0x0C
TAG_PRINTABLE_STRING = 0x13
TAG_IA5_STRING = 0x16
TAG_UTC_TIME = 0x17
TAG_GENERALIZED_TIME = 0x18
TAG_SEQUENCE = 0x30
TAG_SET = 0x31


@dataclass(frozen=True)
class DerNode:
    tag: int
    value: bytes
    raw: bytes


def der_len(length: int) -> bytes:
    if length < 0:
        raise ValueError("DER length must be non-negative")
    if length < 0x80:
        return bytes((length,))
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    if len(encoded) >= 0x7F:
        raise ValueError("DER length exceeds encoding limit")
    return bytes((0x80 | len(encoded),)) + encoded


def der_tlv(tag: int, content: bytes) -> bytes:
    if not 0 <= tag <= 0xFF:
        raise ValueError("Only single-byte DER tags are supported for encoding")
    return bytes((tag,)) + der_len(len(content)) + content


def der_integer(value: int) -> bytes:
    if value == 0:
        return b"\x02\x01\x00"
    if value > 0:
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
        return der_tlv(TAG_INTEGER, raw)
    # Two's-complement negative minimal representation
    bit_len = (-value - 1).bit_length() + 1
    byte_len = (bit_len + 7) // 8
    raw = value.to_bytes(byte_len, "big", signed=True)
    return der_tlv(TAG_INTEGER, raw)


def der_boolean(value: bool) -> bytes:
    return der_tlv(TAG_BOOLEAN, b"\xff" if value else b"\x00")


def der_null() -> bytes:
    return b"\x05\x00"


def _encode_oid_subid(num: int) -> bytes:
    if num < 0:
        raise ValueError("OID component must be non-negative")
    if num == 0:
        return b"\x00"
    chunks = []
    while num:
        chunks.append(num & 0x7F)
        num >>= 7
    chunks.reverse()
    for i in range(len(chunks) - 1):
        chunks[i] |= 0x80
    return bytes(chunks)


def der_oid(dotted: str) -> bytes:
    parts_str = dotted.split(".")
    if len(parts_str) < 2:
        raise ValueError(f"Invalid OID: {dotted}")
    parts = [int(part) for part in parts_str]
    first, second = parts[0], parts[1]
    if not 0 <= first <= 2 or (first < 2 and not 0 <= second < 40) or second < 0:
        raise ValueError(f"Invalid OID root: {dotted}")
    out = bytearray(_encode_oid_subid(first * 40 + second))
    for sub in parts[2:]:
        out.extend(_encode_oid_subid(sub))
    return der_tlv(TAG_OID, bytes(out))


def der_octet_string(data: bytes) -> bytes:
    return der_tlv(TAG_OCTET_STRING, data)


def der_bit_string(data: bytes, unused_bits: int = 0) -> bytes:
    if not 0 <= unused_bits <= 7:
        raise ValueError("unused_bits must be between 0 and 7")
    if not data and unused_bits != 0:
        raise ValueError("empty bit string cannot have unused bits")
    return der_tlv(TAG_BIT_STRING, bytes((unused_bits,)) + data)


def der_utf8_string(text: str) -> bytes:
    return der_tlv(TAG_UTF8_STRING, text.encode("utf-8"))


def der_printable_string(text: str) -> bytes:
    return der_tlv(TAG_PRINTABLE_STRING, text.encode("ascii"))


def der_time(dt: datetime) -> bytes:
    utc = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    if 1950 <= utc.year <= 2049:
        return der_tlv(TAG_UTC_TIME, utc.strftime("%y%m%d%H%M%SZ").encode("ascii"))
    return der_tlv(TAG_GENERALIZED_TIME, utc.strftime("%Y%m%d%H%M%SZ").encode("ascii"))


def der_sequence(*items: bytes) -> bytes:
    return der_tlv(TAG_SEQUENCE, b"".join(items))


def der_set(*items: bytes) -> bytes:
    # X.690 §11.6: SET OF elements in DER must be sorted lexicographically by encoded bytes.
    return der_tlv(TAG_SET, b"".join(sorted(items)))


def der_explicit(tag_num: int, content: bytes) -> bytes:
    if not 0 <= tag_num <= 30:
        raise ValueError("Explicit context tag number must be 0..30")
    return der_tlv(0xA0 | tag_num, content)


def der_implicit(tag_num: int, content: bytes, constructed: bool = False) -> bytes:
    if not 0 <= tag_num <= 30:
        raise ValueError("Implicit context tag number must be 0..30")
    base = 0xA0 if constructed else 0x80
    return der_tlv(base | tag_num, content)


def parse_der_node(data: bytes, offset: int = 0) -> tuple[DerNode, int]:
    total = len(data)
    if offset < 0 or offset >= total:
        raise ValueError("Unexpected end of DER input")
    start = offset
    first_tag = data[offset]
    offset += 1
    if (first_tag & 0x1F) == 0x1F:
        raise ValueError("High-tag-number DER tags are not supported")
    if offset >= total:
        raise ValueError("Truncated DER length")
    len_byte = data[offset]
    offset += 1
    if len_byte == 0x80:
        raise ValueError("Indefinite-length encoding is invalid in DER")
    if len_byte < 0x80:
        length = len_byte
    else:
        num_bytes = len_byte & 0x7F
        if offset + num_bytes > total:
            raise ValueError("Truncated multi-byte DER length")
        if data[offset] == 0:
            raise ValueError("Non-minimal DER length encoding")
        length = int.from_bytes(data[offset : offset + num_bytes], "big")
        if length < 0x80:
            raise ValueError("Non-canonical long-form DER length")
        offset += num_bytes
    end = offset + length
    if end > total:
        raise ValueError("Truncated DER value")
    return DerNode(tag=first_tag, value=data[offset:end], raw=data[start:end]), end


def parse_der_exact(data: bytes) -> DerNode:
    node, end = parse_der_node(data, 0)
    if end != len(data):
        raise ValueError("Trailing bytes after DER object")
    return node


def parse_der_children(value: bytes) -> list[DerNode]:
    children: list[DerNode] = []
    offset = 0
    while offset < len(value):
        node, offset = parse_der_node(value, offset)
        children.append(node)
    return children


def decode_der_oid(value: bytes) -> str:
    if not value:
        raise ValueError("Empty DER OID")
    subids: list[int] = []
    current = 0
    in_vlq = False
    for byte in value:
        if not in_vlq and byte == 0x80:
            raise ValueError("Non-minimal OID subidentifier")
        current = (current << 7) | (byte & 0x7F)
        if byte & 0x80:
            in_vlq = True
        else:
            subids.append(current)
            current = 0
            in_vlq = False
    if in_vlq:
        raise ValueError("Truncated DER OID")
    first_sub = subids[0]
    if first_sub < 40:
        first, second = 0, first_sub
    elif first_sub < 80:
        first, second = 1, first_sub - 40
    else:
        first, second = 2, first_sub - 80
    return ".".join(str(part) for part in (first, second, *subids[1:]))


def decode_der_integer(value: bytes) -> int:
    if not value:
        raise ValueError("Empty DER integer")
    if len(value) > 1:
        if value[0] == 0x00 and not (value[1] & 0x80):
            raise ValueError("Non-minimal positive DER integer")
        if value[0] == 0xFF and (value[1] & 0x80):
            raise ValueError("Non-minimal negative DER integer")
    return int.from_bytes(value, "big", signed=True)


def decode_der_time(node: DerNode) -> datetime:
    text = node.value.decode("ascii")
    if node.tag == TAG_UTC_TIME:
        if len(text) != 13 or not text.endswith("Z"):
            raise ValueError("UTCTime must be YYMMDDHHMMSSZ")
        year = int(text[:2])
        full_year = 1900 + year if year >= 50 else 2000 + year
        parsed = datetime.strptime(f"{full_year:04d}{text[2:-1]}", "%Y%m%d%H%M%S")
        return parsed.replace(tzinfo=timezone.utc)
    if node.tag == TAG_GENERALIZED_TIME:
        if len(text) != 15 or not text.endswith("Z"):
            raise ValueError("GeneralizedTime must be YYYYMMDDHHMMSSZ")
        parsed = datetime.strptime(text[:-1], "%Y%m%d%H%M%S")
        return parsed.replace(tzinfo=timezone.utc)
    raise ValueError("Unsupported DER time tag")
