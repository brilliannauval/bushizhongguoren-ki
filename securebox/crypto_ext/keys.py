"""RSA-2048 key generation, self-signed X.509 v3 certificates, and KEY_KEK_V1 sealing."""

from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15

from ..envelope import EnvelopeError, open_payload, seal_payload
from .asn1 import (
    TAG_BIT_STRING,
    TAG_INTEGER,
    TAG_SEQUENCE,
    TAG_SET,
    decode_der_integer,
    decode_der_oid,
    decode_der_time,
    der_bit_string,
    der_boolean,
    der_explicit,
    der_implicit,
    der_integer,
    der_null,
    der_octet_string,
    der_oid,
    der_sequence,
    der_set,
    der_time,
    der_utf8_string,
    parse_der_children,
    parse_der_exact,
)
from .contexts import UserKeyContext, user_key_aad
from .errors import KeyGenerationError, KeyWrapError

RSA_KEY_BITS = 2048
RSA_PUBLIC_EXPONENT = 65537
ENCRYPTION_ALGORITHM = "RSA-OAEP-SHA256"
SIGNING_ALGORITHM = "RSASSA-PKCS1-v1_5-SHA256"
KEY_KEK_VERSION = "KEY_KEK_V1"

OID_SHA256_WITH_RSA = "1.2.840.113549.1.1.11"
OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_COMMON_NAME = "2.5.4.3"
OID_ORGANIZATION_NAME = "2.5.4.10"
OID_SUBJECT_KEY_IDENTIFIER = "2.5.29.14"
OID_KEY_USAGE = "2.5.29.15"
OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_AUTHORITY_KEY_IDENTIFIER = "2.5.29.35"


@dataclass(frozen=True)
class GeneratedKeyPair:
    purpose: str
    algorithm: str
    key_size: int
    public_key_pem: str
    private_key_der: bytes
    certificate_der: bytes | None
    fingerprint: str
    created_at: datetime
    expires_at: datetime

    def __repr__(self) -> str:
        return (
            f"GeneratedKeyPair(purpose={self.purpose!r}, algorithm={self.algorithm!r}, "
            f"key_size={self.key_size!r}, fingerprint={self.fingerprint!r}, "
            "private_key_der=<redacted>)"
        )


def _safe_owner_cn(owner_label: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "", owner_label.strip())[:48]
    if not cleaned:
        raise KeyGenerationError("Owner identifier for certificate subject is invalid.")
    return f"SecureBox User {cleaned}"


def _subject_key_id_from_spki(spki_der: bytes) -> bytes:
    spki_node = parse_der_exact(spki_der)
    if spki_node.tag != TAG_SEQUENCE:
        raise ValueError("Invalid SPKI structure")
    children = parse_der_children(spki_node.value)
    if len(children) != 2 or children[1].tag != TAG_BIT_STRING or len(children[1].value) < 2:
        raise ValueError("Invalid SPKI public key bit string")
    key_bits = children[1].value[1:]
    return hashlib.sha256(key_bits).digest()[:20]


def _rdn_name(cn: str, organization: str) -> bytes:
    cn_attr = der_sequence(der_oid(OID_COMMON_NAME), der_utf8_string(cn))
    org_attr = der_sequence(der_oid(OID_ORGANIZATION_NAME), der_utf8_string(organization))
    return der_sequence(der_set(org_attr), der_set(cn_attr))


def _x509_extension(oid: str, critical: bool, value_der: bytes) -> bytes:
    parts = [der_oid(oid)]
    if critical:
        parts.append(der_boolean(True))
    parts.append(der_octet_string(value_der))
    return der_sequence(*parts)


def build_self_signed_certificate(
    rsa_key: RSA.RsaKey,
    *,
    owner_label: str,
    not_before: datetime,
    not_after: datetime,
) -> bytes:
    """Build a DER-encoded X.509 v3 end-entity signing certificate with no private profile data."""
    if not rsa_key.has_private() or rsa_key.size_in_bits() < RSA_KEY_BITS:
        raise KeyGenerationError("Signing certificate requires a 2048-bit or larger private RSA key.")
    spki_der = rsa_key.public_key().export_key("DER")
    key_id = _subject_key_id_from_spki(spki_der)
    serial = secrets.randbits(159) | (1 << 158)
    sig_alg = der_sequence(der_oid(OID_SHA256_WITH_RSA), der_null())
    subject = _rdn_name(_safe_owner_cn(owner_label), "SecureBox Educational Lab")
    validity = der_sequence(der_time(not_before), der_time(not_after))

    extensions = der_sequence(
        _x509_extension(OID_BASIC_CONSTRAINTS, True, der_sequence()),
        _x509_extension(OID_KEY_USAGE, True, der_bit_string(b"\x80", unused_bits=7)),
        _x509_extension(OID_SUBJECT_KEY_IDENTIFIER, False, der_octet_string(key_id)),
        _x509_extension(
            OID_AUTHORITY_KEY_IDENTIFIER,
            False,
            der_sequence(der_implicit(0, key_id, constructed=False)),
        ),
    )

    tbs_cert = der_sequence(
        der_explicit(0, der_integer(2)),
        der_integer(serial),
        sig_alg,
        subject,
        validity,
        subject,
        spki_der,
        der_explicit(3, extensions),
    )
    signature = pkcs1_15.new(rsa_key).sign(SHA256.new(tbs_cert))
    return der_sequence(tbs_cert, sig_alg, der_bit_string(signature, unused_bits=0))


def generate_user_keypair(
    purpose: str,
    *,
    owner_label: str,
    valid_days: int = 365,
    now: datetime | None = None,
) -> GeneratedKeyPair:
    """Generate a scoped RSA-2048 keypair for either encryption delivery or PDF signing."""
    if purpose not in {"encryption", "signing"}:
        raise KeyGenerationError("Unsupported key purpose.")
    if not isinstance(valid_days, int) or not 1 <= valid_days <= 3650:
        raise KeyGenerationError("Key validity period is out of range.")

    created_at = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    expires_at = created_at + timedelta(days=valid_days)

    key = RSA.generate(RSA_KEY_BITS, e=RSA_PUBLIC_EXPONENT)
    spki_der = key.public_key().export_key("DER")
    public_key_pem = key.public_key().export_key("PEM").decode("ascii")
    private_key_der = key.export_key("DER", pkcs=8)

    if purpose == "encryption":
        return GeneratedKeyPair(
            purpose=purpose,
            algorithm=ENCRYPTION_ALGORITHM,
            key_size=RSA_KEY_BITS,
            public_key_pem=public_key_pem,
            private_key_der=private_key_der,
            certificate_der=None,
            fingerprint=hashlib.sha256(spki_der).hexdigest(),
            created_at=created_at,
            expires_at=expires_at,
        )

    certificate_der = build_self_signed_certificate(
        key,
        owner_label=owner_label,
        not_before=created_at,
        not_after=expires_at,
    )
    return GeneratedKeyPair(
        purpose=purpose,
        algorithm=SIGNING_ALGORITHM,
        key_size=RSA_KEY_BITS,
        public_key_pem=public_key_pem,
        private_key_der=private_key_der,
        certificate_der=certificate_der,
        fingerprint=hashlib.sha256(certificate_der).hexdigest(),
        created_at=created_at,
        expires_at=expires_at,
    )


def seal_private_key(
    private_key_der: bytes,
    key_kek: bytes,
    context: UserKeyContext,
) -> tuple[bytes, bytes, str]:
    """Seal private RSA PKCS#8 bytes at rest with KEY_KEK_V1 and purpose-scoped AAD."""
    if not isinstance(private_key_der, (bytes, bytearray)) or not private_key_der:
        raise KeyWrapError("Invalid private key material.")
    if not isinstance(key_kek, (bytes, bytearray)) or len(key_kek) != 32:
        raise KeyWrapError("KEY_KEK_V1 must be 32 bytes.")
    envelope, wrapped_dek = seal_payload(bytes(private_key_der), bytes(key_kek), user_key_aad(context))
    return envelope, wrapped_dek, KEY_KEK_VERSION


def open_private_key(
    envelope: bytes,
    wrapped_dek: bytes,
    key_kek: bytes,
    context: UserKeyContext,
) -> bytes:
    """Authenticate and recover private RSA PKCS#8 bytes sealed under KEY_KEK_V1."""
    if not isinstance(key_kek, (bytes, bytearray)) or len(key_kek) != 32:
        raise KeyWrapError("KEY_KEK_V1 must be 32 bytes.")
    try:
        return open_payload(envelope, wrapped_dek, bytes(key_kek), user_key_aad(context))
    except EnvelopeError as exc:
        raise KeyWrapError("Private key decryption failed.") from exc


def extract_x509_info(cert_der: bytes) -> dict[str, object]:
    """Parse key public metadata from a DER-encoded X.509 certificate."""
    root = parse_der_exact(cert_der)
    if root.tag != TAG_SEQUENCE:
        raise ValueError("Certificate must be a DER SEQUENCE")
    top = parse_der_children(root.value)
    if len(top) != 3 or top[0].tag != TAG_SEQUENCE or top[1].tag != TAG_SEQUENCE or top[2].tag != TAG_BIT_STRING:
        raise ValueError("Malformed X.509 Certificate fields")

    tbs = parse_der_children(top[0].value)
    idx = 0
    if tbs and tbs[0].tag == 0xA0:
        idx = 1
    if len(tbs) < idx + 6:
        raise ValueError("Malformed TBSCertificate")

    serial_node = tbs[idx]
    tbs_sig_alg = tbs[idx + 1]
    issuer_node = tbs[idx + 2]
    validity_node = tbs[idx + 3]
    subject_node = tbs[idx + 4]
    spki_node = tbs[idx + 5]
    if serial_node.tag != TAG_INTEGER or validity_node.tag != TAG_SEQUENCE or spki_node.tag != TAG_SEQUENCE:
        raise ValueError("Unexpected TBSCertificate field types")

    validity_children = parse_der_children(validity_node.value)
    if len(validity_children) != 2:
        raise ValueError("Malformed certificate Validity")

    tbs_alg_oid = decode_der_oid(parse_der_children(tbs_sig_alg.value)[0].value)
    outer_alg_oid = decode_der_oid(parse_der_children(top[1].value)[0].value)

    subject_cn = None
    for rdn in parse_der_children(subject_node.value):
        if rdn.tag != TAG_SET:
            continue
        for attr in parse_der_children(rdn.value):
            if attr.tag != TAG_SEQUENCE:
                continue
            pair = parse_der_children(attr.value)
            if len(pair) == 2 and decode_der_oid(pair[0].value) == OID_COMMON_NAME:
                subject_cn = pair[1].value.decode("utf-8", errors="replace")

    if len(top[2].value) < 1 or top[2].value[0] != 0:
        raise ValueError("Unsupported certificate signature BIT STRING padding")

    return {
        "fingerprint_sha256": hashlib.sha256(cert_der).hexdigest(),
        "serial_number": decode_der_integer(serial_node.value),
        "subject_cn": subject_cn,
        "issuer_der": issuer_node.raw,
        "subject_der": subject_node.raw,
        "not_before": decode_der_time(validity_children[0]),
        "not_after": decode_der_time(validity_children[1]),
        "spki_der": spki_node.raw,
        "tbs_der": top[0].raw,
        "signature_oid": outer_alg_oid,
        "tbs_signature_oid": tbs_alg_oid,
        "signature_bytes": top[2].value[1:],
    }
