"""Own RFC 8017 RSASSA-PKCS1-v1_5 (SHA-256) signing and verification without signature libraries."""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets

from Crypto.PublicKey import RSA

from .asn1 import der_null, der_octet_string, der_oid, der_sequence

OID_SHA256 = "2.16.840.1.101.3.4.2.1"
MIN_RSA_SIG_BITS = 2048


def emsa_pkcs1_v1_5_encode_sha256(message: bytes, em_len: int) -> bytes:
    """RFC 8017 section 9.2 EMSA-PKCS1-v1_5 encoding using SHA-256."""
    if not isinstance(message, (bytes, bytearray)):
        raise ValueError("Message must be bytes.")
    if type(em_len) is not int or em_len <= 0:
        raise ValueError("em_len must be a positive integer.")

    digest = hashlib.sha256(bytes(message)).digest()
    digest_info = der_sequence(
        der_sequence(der_oid(OID_SHA256), der_null()),
        der_octet_string(digest),
    )
    if em_len < len(digest_info) + 11:
        raise ValueError("Intended encoded message length is too short.")

    ps_len = em_len - len(digest_info) - 3
    return b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + digest_info


def rsassa_pkcs1_v1_5_sign_sha256(rsa_key: RSA.RsaKey, message: bytes) -> bytes:
    """RFC 8017 section 8.2.1 RSASSA-PKCS1-v1_5 signature generation with blinded CRT and fault check."""
    if not isinstance(rsa_key, RSA.RsaKey) or not rsa_key.has_private():
        raise ValueError("A private RSA key is required for signing.")
    if rsa_key.size_in_bits() < MIN_RSA_SIG_BITS:
        raise ValueError("Signing requires an RSA key of at least 2048 bits.")

    n = int(rsa_key.n)
    e = int(rsa_key.e)
    d = int(rsa_key.d)
    k = (n.bit_length() + 7) // 8

    em = emsa_pkcs1_v1_5_encode_sha256(message, k)
    m = int.from_bytes(em, "big")

    # Multiplicative base blinding defends CRT exponentiation against timing/side-channel leaks.
    while True:
        r = secrets.randbelow(n - 2) + 2
        if math.gcd(r, n) == 1:
            break

    m_blind = (m * pow(r, e, n)) % n

    p = int(getattr(rsa_key, "p", 0) or 0)
    q = int(getattr(rsa_key, "q", 0) or 0)
    if p > 1 and q > 1 and p * q == n:
        dp = d % (p - 1)
        dq = d % (q - 1)
        qinv = pow(q, -1, p)
        s1 = pow(m_blind % p, dp, p)
        s2 = pow(m_blind % q, dq, q)
        h = (qinv * (s1 - s2)) % p
        s_blind = s2 + h * q
    else:
        s_blind = pow(m_blind, d, n)

    s = (s_blind * pow(r, -1, n)) % n

    # Bellcore countermeasure: verify before releasing CRT signature bytes.
    if pow(s, e, n) != m:
        raise ValueError("RSA signature consistency fault check failed.")

    return s.to_bytes(k, "big")


def rsassa_pkcs1_v1_5_verify_sha256(rsa_pub_key: RSA.RsaKey, message: bytes, signature: bytes) -> bool:
    """RFC 8017 section 8.2.2 RSASSA-PKCS1-v1_5 verification via full-block constant-time check."""
    if not isinstance(rsa_pub_key, RSA.RsaKey):
        raise ValueError("An RSA public key is required for verification.")
    if rsa_pub_key.size_in_bits() < MIN_RSA_SIG_BITS:
        raise ValueError("Verification requires an RSA key of at least 2048 bits.")
    if not isinstance(message, (bytes, bytearray)):
        raise ValueError("Message must be bytes.")
    if not isinstance(signature, (bytes, bytearray)):
        return False

    n = int(rsa_pub_key.n)
    e = int(rsa_pub_key.e)
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False

    s = int.from_bytes(bytes(signature), "big")
    if s >= n:
        return False

    em_actual = pow(s, e, n).to_bytes(k, "big")
    em_expected = emsa_pkcs1_v1_5_encode_sha256(message, k)
    return hmac.compare_digest(em_actual, em_expected)
