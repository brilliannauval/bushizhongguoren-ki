from __future__ import annotations

import ast
import base64
import hashlib
import json
import secrets
import shutil
import subprocess
from pathlib import Path

import pytest
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15

from securebox.crypto_ext import (
    ENCRYPTION_ALGORITHM,
    GRANT_KEY_BYTES,
    KEY_KEK_VERSION,
    MAX_SBKEY_PACKAGE_BYTES,
    RSA_KEY_BITS,
    SBKEY_ALGORITHM,
    SBKEY_FIELDS,
    SBKEY_VERSION,
    SIGNING_ALGORITHM,
    ContentAuthenticationError,
    GeneratedKeyPair,
    GrantContext,
    GrantSealResult,
    InvalidPackageError,
    KeyWrapError,
    PdfVerificationReport,
    SignedArtifactContext,
    SignerReport,
    UserKeyContext,
    extract_x509_info,
    emsa_pkcs1_v1_5_encode_sha256,
    generate_user_keypair,
    grant_content_aad,
    grant_key_aad,
    grant_package_label,
    open_grant_content,
    open_grant_key_at_rest,
    open_private_key,
    open_signed_artifact,
    parse_sbkey_package,
    rsassa_pkcs1_v1_5_sign_sha256,
    rsassa_pkcs1_v1_5_verify_sha256,
    seal_grant_content,
    seal_grant_key_at_rest,
    seal_private_key,
    seal_signed_artifact,
    signed_artifact_aad,
    unwrap_and_verify_sbkey,
    user_key_aad,
)


def _sample_grant_context(**overrides) -> GrantContext:
    data = {
        "owner_id": "owner-uuid-0001",
        "requester_id": "requester-uuid-0002",
        "grant_id": "grant-uuid-0003",
        "publication_id": "pub-uuid-0004",
        "publication_version": 1,
        "recipient_key_id": "key-uuid-0005",
    }
    data.update(overrides)
    return GrantContext(**data)


def test_keygen_produces_separate_scoped_rsa2048_pairs_and_openssl_valid_cert(tmp_path):
    enc = generate_user_keypair("encryption", owner_label="budi_demo")
    sig = generate_user_keypair("signing", owner_label="ayu_demo")

    assert enc.purpose == "encryption"
    assert enc.algorithm == ENCRYPTION_ALGORITHM
    assert enc.key_size == RSA_KEY_BITS
    assert enc.certificate_der is None
    assert enc.public_key_pem != sig.public_key_pem
    assert enc.private_key_der != sig.private_key_der

    enc_spki_der = RSA.import_key(enc.public_key_pem).export_key("DER")
    assert enc.fingerprint == hashlib.sha256(enc_spki_der).hexdigest()

    assert sig.purpose == "signing"
    assert sig.algorithm == SIGNING_ALGORITHM
    assert sig.key_size == RSA_KEY_BITS
    assert sig.certificate_der is not None
    assert sig.fingerprint == hashlib.sha256(sig.certificate_der).hexdigest()

    cert_info = extract_x509_info(sig.certificate_der)
    assert cert_info["subject_cn"] == "SecureBox User ayu_demo"
    assert cert_info["fingerprint_sha256"] == sig.fingerprint
    assert cert_info["issuer_der"] == cert_info["subject_der"]
    assert b"@" not in cert_info["subject_der"]  # no email/private profile fields in subject

    # Verify self-signature in Python
    pub_rsa = RSA.import_key(sig.public_key_pem)
    pkcs1_15.new(pub_rsa).verify(SHA256.new(cert_info["tbs_der"]), cert_info["signature_bytes"])

    # Cross-check with OpenSSL if installed
    openssl = shutil.which("openssl")
    if openssl:
        cert_file = tmp_path / "signer.cer"
        pub_file = tmp_path / "signer.pub.pem"
        tbs_file = tmp_path / "tbs.der"
        sig_file = tmp_path / "sig.bin"
        cert_file.write_bytes(sig.certificate_der)
        pub_file.write_text(sig.public_key_pem, encoding="ascii")
        tbs_file.write_bytes(cert_info["tbs_der"])
        sig_file.write_bytes(cert_info["signature_bytes"])

        x509_out = subprocess.run(
            [openssl, "x509", "-inform", "DER", "-in", str(cert_file), "-noout", "-fingerprint", "-sha256", "-subject", "-issuer", "-text"],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        ).stdout
        expected_colon_fp = ":".join(sig.fingerprint[i : i + 2].upper() for i in range(0, 64, 2))
        assert expected_colon_fp in x509_out
        assert "CN=SecureBox User ayu_demo" in x509_out.replace(" = ", "=")
        assert "CA:FALSE" in x509_out
        assert "Digital Signature" in x509_out

        verify_out = subprocess.run(
            [
                openssl,
                "dgst",
                "-sha256",
                "-verify",
                str(pub_file),
                "-signature",
                str(sig_file),
                str(tbs_file),
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        assert "Verified OK" in verify_out.stdout


def test_private_key_and_grant_key_at_rest_sealing_and_context_binding():
    key_kek = secrets.token_bytes(32)
    other_kek = secrets.token_bytes(32)
    pair = generate_user_keypair("encryption", owner_label="budi")
    uk_ctx = UserKeyContext("encryption", "owner-1", "key-1")

    env, dek, ver = seal_private_key(pair.private_key_der, key_kek, uk_ctx)
    assert ver == KEY_KEK_VERSION
    assert open_private_key(env, dek, key_kek, uk_ctx) == pair.private_key_der

    for bad_ctx in (
        UserKeyContext("signing", "owner-1", "key-1"),
        UserKeyContext("encryption", "owner-2", "key-1"),
        UserKeyContext("encryption", "owner-1", "key-2"),
    ):
        with pytest.raises(KeyWrapError):
            open_private_key(env, dek, key_kek, bad_ctx)
    with pytest.raises(KeyWrapError):
        open_private_key(env, dek, other_kek, uk_ctx)
    tampered_env = env[:-1] + bytes([env[-1] ^ 0x01])
    with pytest.raises(KeyWrapError):
        open_private_key(tampered_env, dek, key_kek, uk_ctx)

    g_ctx = _sample_grant_context()
    grant_key = secrets.token_bytes(GRANT_KEY_BYTES)
    g_env, g_dek, g_ver = seal_grant_key_at_rest(grant_key, key_kek, g_ctx)
    assert g_ver == KEY_KEK_VERSION
    assert open_grant_key_at_rest(g_env, g_dek, key_kek, g_ctx) == grant_key

    for bad_g_ctx in (
        _sample_grant_context(owner_id="other-owner"),
        _sample_grant_context(requester_id="other-req"),
        _sample_grant_context(grant_id="other-grant"),
        _sample_grant_context(publication_version=2),
        _sample_grant_context(recipient_key_id="other-key"),
    ):
        with pytest.raises(KeyWrapError):
            open_grant_key_at_rest(g_env, g_dek, key_kek, bad_g_ctx)
    with pytest.raises(KeyWrapError):
        open_grant_key_at_rest(g_env, g_dek, other_kek, g_ctx)


def test_domain_separation_and_context_validation():
    uk_ctx = UserKeyContext("encryption", "user-1", "key-1")
    g_ctx = _sample_grant_context()
    sa_ctx = SignedArtifactContext("user-1", "item-1", "sig-1", "skey-1")

    domains = {
        user_key_aad(uk_ctx),
        grant_key_aad(g_ctx),
        grant_package_label(g_ctx),
        grant_content_aad(g_ctx),
        signed_artifact_aad(sa_ctx),
    }
    assert len(domains) == 5

    with pytest.raises(ValueError):
        UserKeyContext("encryption", "bad:owner", "key-1")
    with pytest.raises(ValueError):
        GrantContext("o", "r", "g", "p", 0, "k")
    with pytest.raises(ValueError):
        GrantContext("o", "r", "g", "p", True, "k")  # type: ignore[arg-type]


def test_sbkey_grant_roundtrip_and_uniform_negative_rejections():
    recipient = generate_user_keypair("encryption", owner_label="budi")
    other_recipient = generate_user_keypair("encryption", owner_label="charlie")
    context = _sample_grant_context()

    for payload in (b"\x89PNG\r\n\x1a\nfake-png-bytes\x00\xff", b"%PDF-1.7\nfake-pdf-body\n%%EOF\n"):
        sealed = seal_grant_content(payload, context, recipient.public_key_pem)
        assert len(sealed.grant_key) == GRANT_KEY_BYTES
        assert sealed.content_size_bytes == len(payload)
        assert set(sealed.sbkey_package.keys()) == SBKEY_FIELDS
        assert sealed.sbkey_package["version"] == SBKEY_VERSION
        assert sealed.sbkey_package["algorithm"] == SBKEY_ALGORITHM

        unwrapped = unwrap_and_verify_sbkey(
            sealed.sbkey_bytes,
            context,
            recipient.private_key_der,
            sealed.grant_key,
        )
        assert unwrapped == sealed.grant_key
        assert open_grant_content(sealed.encrypted_content, unwrapped, context) == payload

    # Negative controls must all collapse to the exact same InvalidPackageError message.
    sealed = seal_grant_content(b"secret synthetic document", context, recipient.public_key_pem)
    expected_msg = InvalidPackageError().args[0]

    # 1. Wrong recipient keypair
    with pytest.raises(InvalidPackageError) as err_wrong_key:
        unwrap_and_verify_sbkey(sealed.sbkey_bytes, context, other_recipient.private_key_der, sealed.grant_key)
    assert str(err_wrong_key.value) == expected_msg

    # 2. Tampered RSA ciphertext byte
    tampered_pkg = dict(sealed.sbkey_package)
    raw_ct = bytearray(base64.b64decode(str(tampered_pkg["encrypted_key"])))
    raw_ct[10] ^= 0x40
    tampered_pkg["encrypted_key"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
    with pytest.raises(InvalidPackageError) as err_tampered_ct:
        unwrap_and_verify_sbkey(tampered_pkg, context, recipient.private_key_der, sealed.grant_key)
    assert str(err_tampered_ct.value) == expected_msg

    # 3. Context mismatches (wrong grant_id, publication_id, version, or recipient_key_id)
    for mismatched_ctx in (
        _sample_grant_context(grant_id="other-grant"),
        _sample_grant_context(publication_id="other-pub"),
        _sample_grant_context(publication_version=2),
        _sample_grant_context(recipient_key_id="other-rec-key"),
    ):
        with pytest.raises(InvalidPackageError) as err_ctx:
            unwrap_and_verify_sbkey(sealed.sbkey_bytes, mismatched_ctx, recipient.private_key_der, sealed.grant_key)
        assert str(err_ctx.value) == expected_msg

    # 4. Expected stored grant key mismatch
    with pytest.raises(InvalidPackageError) as err_key_mismatch:
        unwrap_and_verify_sbkey(sealed.sbkey_bytes, context, recipient.private_key_der, secrets.token_bytes(32))
    assert str(err_key_mismatch.value) == expected_msg

    # 5. Strict base64 & schema rejections (urlsafe, whitespace, extra field, bool int, NaN, >16 KiB)
    urlsafe_pkg = dict(sealed.sbkey_package)
    urlsafe_pkg["encrypted_key"] = str(urlsafe_pkg["encrypted_key"]).replace("+", "-").replace("/", "_")
    whitespace_pkg = dict(sealed.sbkey_package)
    whitespace_pkg["encrypted_key"] = str(whitespace_pkg["encrypted_key"]) + "\n"
    extra_pkg = {**sealed.sbkey_package, "extra": 1}
    missing_pkg = {k: v for k, v in sealed.sbkey_package.items() if k != "algorithm"}
    bool_ver_pkg = {**sealed.sbkey_package, "version": True}
    bool_pubver_pkg = {**sealed.sbkey_package, "publication_version": True}

    for bad_input in (
        urlsafe_pkg,
        whitespace_pkg,
        extra_pkg,
        missing_pkg,
        bool_ver_pkg,
        bool_pubver_pkg,
        '{"version":1,"grant_id":"g","publication_id":"p","publication_version":NaN,"recipient_key_id":"r","algorithm":"RSA-OAEP-SHA256","encrypted_key":"AAAA"}',
        b" " * (MAX_SBKEY_PACKAGE_BYTES + 1),
    ):
        with pytest.raises(InvalidPackageError):
            parse_sbkey_package(bad_input)


def test_grant_content_aead_and_signed_artifact_authentication():
    recipient = generate_user_keypair("encryption", owner_label="budi")
    context = _sample_grant_context()
    sealed = seal_grant_content(b"confidential pdf bytes", context, recipient.public_key_pem)

    # Corrupt IV, ciphertext body, and tag
    for index in (0, 14, len(sealed.encrypted_content) - 1):
        mutated = bytearray(sealed.encrypted_content)
        mutated[index] ^= 0x01
        with pytest.raises(ContentAuthenticationError):
            open_grant_content(bytes(mutated), sealed.grant_key, context)

    with pytest.raises(ContentAuthenticationError):
        open_grant_content(sealed.encrypted_content[:20], sealed.grant_key, context)
    with pytest.raises(ContentAuthenticationError):
        open_grant_content(sealed.encrypted_content, sealed.grant_key, _sample_grant_context(publication_version=2))

    # Signed artifact KEK_V1 sealing
    kek_v1 = secrets.token_bytes(32)
    sa_ctx = SignedArtifactContext("owner-1", "item-1", "sig-1", "skey-1")
    pdf_bytes = b"%PDF-1.7\n%signed\n%%EOF\n"
    env, dek = seal_signed_artifact(pdf_bytes, kek_v1, sa_ctx)
    assert open_signed_artifact(env, dek, kek_v1, sa_ctx) == pdf_bytes
    with pytest.raises(ContentAuthenticationError):
        open_signed_artifact(env, dek, kek_v1, SignedArtifactContext("owner-1", "item-1", "sig-2", "skey-1"))


def test_secrets_redacted_in_repr_and_report_dto_contract():
    pair = generate_user_keypair("encryption", owner_label="ayu")
    assert isinstance(pair, GeneratedKeyPair)
    assert "<redacted>" in repr(pair)
    assert pair.private_key_der.hex() not in repr(pair)

    context = _sample_grant_context()
    sealed = seal_grant_content(b"hello", context, pair.public_key_pem)
    assert isinstance(sealed, GrantSealResult)
    assert "<redacted>" in repr(sealed)
    assert sealed.grant_key.hex() not in repr(sealed)

    unsigned = PdfVerificationReport("unsigned", None, None, None, None, None, False).to_dict()
    assert unsigned == {
        "status": "unsigned",
        "digest_match": None,
        "cryptographic_signature_valid": None,
        "covers_entire_document": None,
        "signer": None,
        "claimed_signing_time": None,
        "trusted_timestamp": False,
    }

    signed = PdfVerificationReport(
        "valid",
        True,
        True,
        True,
        SignerReport(
            certificate_fingerprint="a" * 64,
            claimed_name="SecureBox User ayu",
            identity_status="known_securebox_key",
            key_status="active",
        ),
        "2026-12-01T00:00:00Z",
        False,
    ).to_dict()
    assert signed["signer"]["identity_status"] == "known_securebox_key"


def test_crypto_ext_has_no_database_or_http_dependencies():
    package_dir = Path(__file__).resolve().parents[1] / "securebox" / "crypto_ext"
    forbidden = ("sqlalchemy", "fastapi", "starlette", "securebox.models", "securebox.database", "securebox.api")
    for py_file in package_dir.glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith(forbidden), f"{py_file.name} imports {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith(forbidden), f"{py_file.name} imports {node.module}"


def test_crypto_ext_uses_no_external_signature_libraries():
    package_dir = Path(__file__).resolve().parents[1] / "securebox" / "crypto_ext"
    forbidden = (
        "Crypto.Signature",
        "Cryptodome.Signature",
        "cryptography",
        "pyhanko",
        "endesive",
        "asn1crypto",
        "oscrypto",
        "OpenSSL",
        "ssl",
    )
    for py_file in package_dir.glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith(forbidden), f"{py_file.name} imports {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith(forbidden), f"{py_file.name} imports {node.module}"
                for alias in node.names:
                    full = f"{node.module}.{alias.name}"
                    assert not full.startswith(forbidden), f"{py_file.name} imports {full}"


def test_own_rsassa_pkcs1_v1_5_matches_reference_and_rejects_forgeries():
    from securebox.crypto_ext.asn1 import der_null, der_octet_string, der_oid, der_sequence

    sig = generate_user_keypair("signing", owner_label="rfc8017_test")
    priv_rsa = RSA.import_key(sig.private_key_der)
    pub_rsa = RSA.import_key(sig.public_key_pem)
    msg = b"SecureBox Assignment 3 RFC 8017 test payload\nwith binary \x00\xff bytes"

    own_sig = rsassa_pkcs1_v1_5_sign_sha256(priv_rsa, msg)
    ref_sig = pkcs1_15.new(priv_rsa).sign(SHA256.new(msg))
    assert own_sig == ref_sig
    assert rsassa_pkcs1_v1_5_verify_sha256(pub_rsa, msg, own_sig) is True

    # Negative controls: wrong message, flipped bit, wrong length, s >= n.
    assert rsassa_pkcs1_v1_5_verify_sha256(pub_rsa, msg + b"!", own_sig) is False
    mutated = bytearray(own_sig)
    mutated[0] ^= 0x01
    assert rsassa_pkcs1_v1_5_verify_sha256(pub_rsa, msg, bytes(mutated)) is False
    assert rsassa_pkcs1_v1_5_verify_sha256(pub_rsa, msg, own_sig[:-1]) is False
    assert rsassa_pkcs1_v1_5_verify_sha256(pub_rsa, msg, own_sig + b"\x00") is False
    assert rsassa_pkcs1_v1_5_verify_sha256(pub_rsa, msg, int(pub_rsa.n).to_bytes(256, "big")) is False
    assert rsassa_pkcs1_v1_5_verify_sha256(pub_rsa, msg, b"\xff" * 256) is False

    # Synthetic Bleichenbacher e=3 prefix-match forgery (short PS + non-zero trailing garbage) must fail.
    digest_info = der_sequence(
        der_sequence(der_oid("2.16.840.1.101.3.4.2.1"), der_null()),
        der_octet_string(hashlib.sha256(msg).digest()),
    )
    forged_prefix = b"\x00\x01" + (b"\xff" * 8) + b"\x00" + digest_info
    base = int.from_bytes(forged_prefix + b"\x00" * (256 - len(forged_prefix)), "big")
    # Ceiling integer cube root via binary search
    lo, hi = 0, 1 << 700
    while lo < hi:
        mid = (lo + hi) // 2
        if mid**3 < base:
            lo = mid + 1
        else:
            hi = mid
    forged_s = lo
    e3_mod = (1 << 2047) | 3
    assert forged_s**3 < e3_mod
    forged_em = (forged_s**3).to_bytes(256, "big")
    assert forged_em.startswith(forged_prefix)
    assert forged_em != emsa_pkcs1_v1_5_encode_sha256(msg, 256)
    e3_pub = RSA.construct((e3_mod, 3))
    assert rsassa_pkcs1_v1_5_verify_sha256(e3_pub, msg, forged_s.to_bytes(256, "big")) is False
