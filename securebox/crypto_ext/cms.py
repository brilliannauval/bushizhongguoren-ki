"""Group-written RFC 5652 detached CMS SignedData builder and verifier."""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from datetime import datetime, timezone

from Crypto.PublicKey import RSA

from .asn1 import (
    TAG_INTEGER,
    TAG_OCTET_STRING,
    TAG_OID,
    TAG_SEQUENCE,
    TAG_SET,
    decode_der_integer,
    decode_der_oid,
    decode_der_time,
    der_explicit,
    der_implicit,
    der_integer,
    der_null,
    der_octet_string,
    der_oid,
    der_sequence,
    der_set,
    der_time,
    der_tlv,
    parse_der_children,
    parse_der_exact,
)
from .errors import PdfSigningError, UnsupportedPdfError
from .keys import extract_x509_info
from .rsa_sig import rsassa_pkcs1_v1_5_sign_sha256, rsassa_pkcs1_v1_5_verify_sha256

OID_ID_DATA = "1.2.840.113549.1.7.1"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_SHA256_WITH_RSA = "1.2.840.113549.1.1.11"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SIGNING_TIME = "1.2.840.113549.1.9.5"


@dataclass(frozen=True)
class CmsVerificationResult:
    digest_match: bool
    cryptographic_signature_valid: bool
    certificate_info: dict[str, object]
    claimed_signing_time: str | None


def build_detached_cms(
    content_digest_sha256: bytes,
    private_key_der: bytes,
    certificate_der: bytes,
    *,
    signing_time: datetime | None = None,
) -> bytes:
    """Build a DER-encoded RFC 5652 detached CMS SignedData ContentInfo using SHA-256 and RSA."""
    if not isinstance(content_digest_sha256, (bytes, bytearray)) or len(content_digest_sha256) != 32:
        raise PdfSigningError("Content digest must be a 32-byte SHA-256 value.")

    try:
        rsa_key = RSA.import_key(private_key_der)
    except Exception as exc:
        raise PdfSigningError("Signing private key could not be loaded.") from exc
    if not rsa_key.has_private() or rsa_key.size_in_bits() < 2048:
        raise PdfSigningError("PDF signing requires a 2048-bit or larger RSA private key.")

    try:
        cert_info = extract_x509_info(certificate_der)
    except Exception as exc:
        raise PdfSigningError("Signing X.509 certificate could not be parsed.") from exc

    if rsa_key.public_key().export_key("DER") != cert_info["spki_der"]:
        raise PdfSigningError("Signing private key does not match the provided certificate.")

    ts = (signing_time or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    sha256_alg = der_sequence(der_oid(OID_SHA256), der_null())

    attr_content_type = der_sequence(der_oid(OID_CONTENT_TYPE), der_set(der_oid(OID_ID_DATA)))
    attr_signing_time = der_sequence(der_oid(OID_SIGNING_TIME), der_set(der_time(ts)))
    attr_message_digest = der_sequence(
        der_oid(OID_MESSAGE_DIGEST),
        der_set(der_octet_string(bytes(content_digest_sha256))),
    )
    sorted_attrs = b"".join(sorted((attr_content_type, attr_signing_time, attr_message_digest)))

    # RFC 5652 §5.4: sign the DER SET encoding (tag 0x31) of signedAttrs, then embed as [0] IMPLICIT (0xA0).
    signed_attrs_for_hash = der_tlv(TAG_SET, sorted_attrs)
    signature = rsassa_pkcs1_v1_5_sign_sha256(rsa_key, signed_attrs_for_hash)

    issuer_and_serial = der_sequence(
        bytes(cert_info["issuer_der"]),
        der_integer(int(cert_info["serial_number"])),
    )
    signer_info = der_sequence(
        der_integer(1),
        issuer_and_serial,
        sha256_alg,
        der_implicit(0, sorted_attrs, constructed=True),
        der_sequence(der_oid(OID_RSA_ENCRYPTION), der_null()),
        der_octet_string(signature),
    )

    signed_data = der_sequence(
        der_integer(1),
        der_set(sha256_alg),
        der_sequence(der_oid(OID_ID_DATA)),
        der_implicit(0, certificate_der, constructed=True),
        der_set(signer_info),
    )
    return der_sequence(der_oid(OID_SIGNED_DATA), der_explicit(0, signed_data))


def _alg_oid(alg_node) -> str:
    if alg_node.tag != TAG_SEQUENCE:
        raise ValueError("AlgorithmIdentifier must be a SEQUENCE")
    parts = parse_der_children(alg_node.value)
    if not parts or parts[0].tag != TAG_OID:
        raise ValueError("AlgorithmIdentifier missing OID")
    return decode_der_oid(parts[0].value)


def verify_detached_cms(cms_der: bytes, computed_content_digest: bytes) -> CmsVerificationResult:
    """Strictly parse and verify a detached RFC 5652 CMS SignedData blob."""
    if not isinstance(computed_content_digest, (bytes, bytearray)) or len(computed_content_digest) != 32:
        raise ValueError("Computed digest must be 32 bytes")

    root = parse_der_exact(cms_der)
    if root.tag != TAG_SEQUENCE:
        raise ValueError("CMS ContentInfo must be a SEQUENCE")
    ci_children = parse_der_children(root.value)
    if len(ci_children) != 2 or ci_children[0].tag != TAG_OID or ci_children[1].tag != 0xA0:
        raise ValueError("Malformed CMS ContentInfo")
    if decode_der_oid(ci_children[0].value) != OID_SIGNED_DATA:
        raise UnsupportedPdfError("Unsupported CMS content type.")

    sd_children = parse_der_children(ci_children[1].value)
    if len(sd_children) != 1 or sd_children[0].tag != TAG_SEQUENCE:
        raise ValueError("Malformed SignedData wrapper")
    sd = parse_der_children(sd_children[0].value)
    if len(sd) < 4 or sd[0].tag != TAG_INTEGER or sd[1].tag != TAG_SET or sd[2].tag != TAG_SEQUENCE:
        raise ValueError("Malformed SignedData fields")

    sd_version = decode_der_integer(sd[0].value)
    if sd_version != 1:
        raise UnsupportedPdfError("Unsupported CMS SignedData version.")

    encap_children = parse_der_children(sd[2].value)
    if not encap_children or encap_children[0].tag != TAG_OID:
        raise ValueError("Malformed EncapsulatedContentInfo")
    if decode_der_oid(encap_children[0].value) != OID_ID_DATA:
        raise UnsupportedPdfError("Unsupported encapsulated content type.")
    if len(encap_children) != 1:
        raise UnsupportedPdfError("Embedded non-detached CMS content is not supported.")

    idx = 3
    certificates: list[dict[str, object]] = []
    if idx < len(sd) and sd[idx].tag == 0xA0:
        cert_nodes = parse_der_children(sd[idx].value)
        if not cert_nodes:
            raise ValueError("Empty certificate set in SignedData")
        for cert_node in cert_nodes:
            if cert_node.tag != TAG_SEQUENCE:
                raise UnsupportedPdfError("Unsupported certificate choice in CMS.")
            certificates.append(extract_x509_info(cert_node.raw))
        idx += 1
    if idx < len(sd) and sd[idx].tag == 0xA1:
        idx += 1
    if idx != len(sd) - 1 or sd[idx].tag != TAG_SET:
        raise ValueError("Malformed SignerInfos position in SignedData")

    signer_infos = parse_der_children(sd[idx].value)
    if not signer_infos:
        raise ValueError("CMS SignedData has no SignerInfo")
    if len(signer_infos) > 1:
        raise UnsupportedPdfError("Multiple CMS signers are not supported.")
    if signer_infos[0].tag != TAG_SEQUENCE:
        raise ValueError("SignerInfo must be a SEQUENCE")

    si = parse_der_children(signer_infos[0].value)
    if len(si) < 5 or si[0].tag != TAG_INTEGER:
        raise ValueError("Malformed SignerInfo")
    if decode_der_integer(si[0].value) != 1:
        raise UnsupportedPdfError("Unsupported SignerInfo version.")

    if si[1].tag != TAG_SEQUENCE:
        raise UnsupportedPdfError("Unsupported SignerIdentifier choice.")
    ias_children = parse_der_children(si[1].value)
    if len(ias_children) != 2 or ias_children[0].tag != TAG_SEQUENCE or ias_children[1].tag != TAG_INTEGER:
        raise ValueError("Malformed IssuerAndSerialNumber")
    si_issuer_der = ias_children[0].raw
    si_serial = decode_der_integer(ias_children[1].value)

    matched_cert = None
    for cert in certificates:
        if cert["issuer_der"] == si_issuer_der and cert["serial_number"] == si_serial:
            matched_cert = cert
            break
    if matched_cert is None:
        raise ValueError("No embedded certificate matches SignerIdentifier")

    if _alg_oid(si[2]) != OID_SHA256:
        raise UnsupportedPdfError("Only SHA-256 CMS digests are supported.")

    if si[3].tag != 0xA0:
        raise UnsupportedPdfError("CMS signedAttrs are required for verification.")
    signed_attrs_node = si[3]

    seen_oids: set[str] = set()
    content_type_oid = None
    attr_digest = None
    claimed_signing_time = None
    for attr_node in parse_der_children(signed_attrs_node.value):
        if attr_node.tag != TAG_SEQUENCE:
            raise ValueError("Malformed signed attribute")
        pair = parse_der_children(attr_node.value)
        if len(pair) != 2 or pair[0].tag != TAG_OID or pair[1].tag != TAG_SET:
            raise ValueError("Malformed Attribute structure")
        attr_oid = decode_der_oid(pair[0].value)
        values = parse_der_children(pair[1].value)
        if attr_oid in {OID_CONTENT_TYPE, OID_MESSAGE_DIGEST, OID_SIGNING_TIME}:
            if attr_oid in seen_oids or len(values) != 1:
                raise ValueError("Duplicate or multi-valued standard signed attribute")
            seen_oids.add(attr_oid)
        if attr_oid == OID_CONTENT_TYPE:
            if values[0].tag != TAG_OID:
                raise ValueError("contentType attribute must be an OID")
            content_type_oid = decode_der_oid(values[0].value)
        elif attr_oid == OID_MESSAGE_DIGEST:
            if values[0].tag != TAG_OCTET_STRING or len(values[0].value) != 32:
                raise ValueError("messageDigest attribute must be a 32-byte OCTET STRING")
            attr_digest = values[0].value
        elif attr_oid == OID_SIGNING_TIME:
            dt = decode_der_time(values[0])
            claimed_signing_time = dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    if content_type_oid != OID_ID_DATA or attr_digest is None:
        raise ValueError("Required contentType or messageDigest signed attribute missing")

    digest_match = hmac.compare_digest(attr_digest, bytes(computed_content_digest))

    if len(si) < 6:
        raise ValueError("SignerInfo missing signatureAlgorithm or signature")
    sig_alg_oid = _alg_oid(si[4])
    if sig_alg_oid not in {OID_RSA_ENCRYPTION, OID_SHA256_WITH_RSA}:
        raise UnsupportedPdfError("Unsupported CMS signature algorithm.")
    if si[5].tag != TAG_OCTET_STRING or not si[5].value:
        raise ValueError("Malformed CMS signature value")
    if len(si) > 7 or (len(si) == 7 and si[6].tag != 0xA1):
        raise ValueError("Unexpected trailing fields in SignerInfo")

    # Verify RSA PKCS#1 v1.5 signature over DER SET encoding of signedAttrs.
    signed_attrs_der = der_tlv(TAG_SET, signed_attrs_node.value)
    try:
        pub_rsa = RSA.import_key(bytes(matched_cert["spki_der"]))
        sig_valid = rsassa_pkcs1_v1_5_verify_sha256(pub_rsa, signed_attrs_der, si[5].value)
    except (ValueError, TypeError):
        sig_valid = False

    return CmsVerificationResult(
        digest_match=digest_match,
        cryptographic_signature_valid=sig_valid,
        certificate_info=matched_cert,
        claimed_signing_time=claimed_signing_time,
    )
