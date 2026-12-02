"""Dynamic, in-memory A2/A3 positive and negative test fixtures (zero committed secrets)."""

from __future__ import annotations

import base64
import io
import re
import secrets
import struct
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from pypdf import PdfWriter

from .asn1 import parse_der_node
from .contexts import (
    GrantContext,
    SignedArtifactContext,
    grant_content_aad,
    grant_key_aad,
    grant_package_label,
)
from .keys import GeneratedKeyPair, generate_user_keypair
from .pdf_sig import PdfSignResult, sign_pdf, verify_pdf
from .sharing import (
    MAX_SBKEY_PACKAGE_BYTES,
    GrantSealResult,
    build_sbkey_package,
    seal_grant_content,
    seal_grant_key_at_rest,
    serialize_sbkey_package,
)


def make_sample_png_bytes(width: int = 4, height: int = 4) -> bytes:
    """Create minimal valid RGB PNG bytes dynamically without external asset files."""
    if width < 1 or height < 1:
        raise ValueError("PNG dimensions must be positive")

    def _chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)  # Filter type 0 (None)
        for x in range(width):
            raw_rows.extend(((x * 40) % 256, (y * 60) % 256, 180))

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), level=6)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def make_sample_pdf_bytes(
    *,
    title: str = "SecureBox Synthetic Lab Report Specimen",
    status_marker: str = "ORIGINAL",
    target_min_bytes: int = 0,
) -> bytes:
    """Build a valid single-page PDF 1.4 with readable uncompressed text and optional padding."""
    safe_title = "".join(ch if 0x20 <= ord(ch) <= 0x7E and ch not in "()\\" else " " for ch in title)
    safe_marker = "".join(ch if 0x20 <= ord(ch) <= 0x7E and ch not in "()\\" else " " for ch in status_marker)

    stream_lines = [
        "BT",
        "/F1 14 Tf",
        "56 760 Td",
        f"({safe_title}) Tj",
        "0 -24 Td",
        "/F1 11 Tf",
        f"(Specimen Status: {safe_marker} - No Real Personal Data) Tj",
        "ET",
    ]
    if target_min_bytes > 0:
        comment_line = "% " + ("S" * 76)
        current_bytes = len("\n".join(stream_lines))
        # Estimate base PDF overhead (~500 bytes) + stream body
        needed = max(0, target_min_bytes - current_bytes - 550)
        if needed > 0:
            lines_needed = (needed + len(comment_line)) // (len(comment_line) + 1)
            stream_lines.extend([comment_line] * lines_needed)

    stream_data = ("\n".join(stream_lines) + "\n").encode("ascii")
    objects = [
        (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
        (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
        (
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        ),
        (4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"),
        (
            5,
            f"<< /Length {len(stream_data)} >>\nstream\n".encode("ascii")
            + stream_data
            + b"endstream",
        ),
    ]

    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj_num, body in objects:
        offsets.append(len(buf))
        buf.extend(f"{obj_num} 0 obj\n".encode("ascii"))
        buf.extend(body)
        buf.extend(b"\nendobj\n")

    xref_offset = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode("ascii")
    )
    return bytes(buf)


def _extract_byterange_and_cms(pdf_bytes: bytes) -> tuple[list[int], bytes]:
    match = re.search(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]", pdf_bytes)
    if match is None:
        raise ValueError("Signed PDF fixture missing /ByteRange")
    br = [int(match.group(i)) for i in range(1, 5)]
    gap = pdf_bytes[br[1] : br[2]]
    if not (gap.startswith(b"<") and gap.endswith(b">")):
        raise ValueError("Signed PDF fixture /Contents gap malformed")
    raw = bytes.fromhex(gap[1:-1].decode("ascii"))
    node, _end = parse_der_node(raw, 0)
    return br, node.raw


def _make_encrypted_pdf() -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.encrypt("synthetic-test-password")
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


@dataclass(frozen=True)
class A2FixtureBundle:
    """In-memory Assignment 2 grant/package fixture bundle with zero persisted secrets."""

    key_kek_v1: bytes
    owner_id: str
    requester_id: str
    grant_id: str
    publication_id: str
    publication_version: int
    recipient_key_id: str
    recipient_keypair: GeneratedKeyPair
    wrong_recipient_keypair: GeneratedKeyPair
    grant_context: GrantContext
    sample_pdf_bytes: bytes
    sample_png_bytes: bytes
    sealed_pdf: GrantSealResult
    sealed_png: GrantSealResult
    grant_key_aad_bytes: bytes
    grant_package_label_bytes: bytes
    grant_content_aad_bytes: bytes
    wrapped_grant_key_envelope: bytes
    wrapped_grant_key_dek: bytes
    tampered_encrypted_content: bytes
    negative_packages: dict[str, bytes]

    def __repr__(self) -> str:
        return (
            f"A2FixtureBundle(owner_id={self.owner_id!r}, requester_id={self.requester_id!r}, "
            f"grant_id={self.grant_id!r}, publication_id={self.publication_id!r}, "
            f"publication_version={self.publication_version}, recipient_key_id={self.recipient_key_id!r}, "
            "key_kek_v1=<redacted>, recipient_keypair=<redacted>, wrong_recipient_keypair=<redacted>, "
            "sealed_pdf=<redacted>, sealed_png=<redacted>, "
            f"negative_packages={sorted(self.negative_packages)!r})"
        )


@dataclass(frozen=True)
class A3FixtureBundle:
    """In-memory Assignment 3 PDF signing & verification fixture bundle."""

    owner_id: str
    signing_key_id: str
    signing_keypair: GeneratedKeyPair
    other_keypair: GeneratedKeyPair
    signed_artifact_context: SignedArtifactContext
    original_pdf_bytes: bytes
    signing_time: datetime
    signed_result: PdfSignResult
    specimens: dict[str, bytes]
    expected_reports: dict[str, dict[str, object]]

    def __repr__(self) -> str:
        return (
            f"A3FixtureBundle(owner_id={self.owner_id!r}, signing_key_id={self.signing_key_id!r}, "
            f"fingerprint={self.signed_result.certificate_fingerprint!r}, "
            "signing_keypair=<redacted>, other_keypair=<redacted>, "
            f"specimens={sorted(self.specimens)!r})"
        )


def build_a2_fixtures() -> A2FixtureBundle:
    """Build fresh deterministic-schema, ephemeral-key A2 fixtures for Backend/Frontend tests."""
    owner_id = "user-ayu-synthetic"
    requester_id = "user-budi-synthetic"
    grant_id = "grant-fixture-001"
    publication_id = "pub-fixture-001"
    publication_version = 1
    recipient_key_id = "ekey-budi-001"

    key_kek_v1 = secrets.token_bytes(32)
    recipient_keypair = generate_user_keypair("encryption", owner_label="budi_synthetic")
    wrong_recipient_keypair = generate_user_keypair("encryption", owner_label="citra_synthetic")

    grant_context = GrantContext(
        owner_id=owner_id,
        requester_id=requester_id,
        grant_id=grant_id,
        publication_id=publication_id,
        publication_version=publication_version,
        recipient_key_id=recipient_key_id,
    )

    sample_pdf_bytes = make_sample_pdf_bytes()
    sample_png_bytes = make_sample_png_bytes()

    sealed_pdf = seal_grant_content(sample_pdf_bytes, grant_context, recipient_keypair.public_key_pem)
    sealed_png = seal_grant_content(sample_png_bytes, grant_context, recipient_keypair.public_key_pem)
    wrapped_env, wrapped_dek, _kek_ver = seal_grant_key_at_rest(sealed_pdf.grant_key, key_kek_v1, grant_context)

    tampered_content = bytearray(sealed_pdf.encrypted_content)
    tampered_content[-1] ^= 0xFF

    # Negative .sbkey controls
    tampered_ct_bytes = bytearray(base64.b64decode(str(sealed_pdf.sbkey_package["encrypted_key"])))
    tampered_ct_bytes[16] ^= 0xFF
    tampered_pkg = build_sbkey_package(grant_context, bytes(tampered_ct_bytes))

    wrong_ctx = GrantContext(
        owner_id=owner_id,
        requester_id=requester_id,
        grant_id=grant_id,
        publication_id=publication_id,
        publication_version=publication_version + 1,
        recipient_key_id=recipient_key_id,
    )
    rsa_pub = RSA.import_key(recipient_keypair.public_key_pem)
    wrong_label_ct = PKCS1_OAEP.new(rsa_pub, hashAlgo=SHA256, label=grant_package_label(wrong_ctx)).encrypt(
        sealed_pdf.grant_key
    )
    wrong_version_pkg = build_sbkey_package(grant_context, wrong_label_ct)

    # Ensure urlsafe_b64 encoding deterministically uses URL-safe '-' / '_' characters.
    urlsafe_source = bytearray(sealed_pdf.package_encrypted_key)
    urlsafe_source[0:3] = b"\xfb\xef\xbf"
    urlsafe_pkg = dict(sealed_pdf.sbkey_package)
    urlsafe_pkg["encrypted_key"] = base64.urlsafe_b64encode(bytes(urlsafe_source)).decode("ascii")

    extra_field_pkg = dict(sealed_pdf.sbkey_package)
    extra_field_pkg["extra_claim"] = "unexpected"

    oversized_pkg = b'{"version":1,"padding":"' + (b"A" * (MAX_SBKEY_PACKAGE_BYTES + 64)) + b'"}'

    negative_packages = {
        "tampered_ciphertext": serialize_sbkey_package(tampered_pkg),
        "wrong_version_context": serialize_sbkey_package(wrong_version_pkg),
        "urlsafe_base64": serialize_sbkey_package(urlsafe_pkg),
        "extra_field": serialize_sbkey_package(extra_field_pkg),
        "oversized": oversized_pkg,
    }

    return A2FixtureBundle(
        key_kek_v1=key_kek_v1,
        owner_id=owner_id,
        requester_id=requester_id,
        grant_id=grant_id,
        publication_id=publication_id,
        publication_version=publication_version,
        recipient_key_id=recipient_key_id,
        recipient_keypair=recipient_keypair,
        wrong_recipient_keypair=wrong_recipient_keypair,
        grant_context=grant_context,
        sample_pdf_bytes=sample_pdf_bytes,
        sample_png_bytes=sample_png_bytes,
        sealed_pdf=sealed_pdf,
        sealed_png=sealed_png,
        grant_key_aad_bytes=grant_key_aad(grant_context),
        grant_package_label_bytes=grant_package_label(grant_context),
        grant_content_aad_bytes=grant_content_aad(grant_context),
        wrapped_grant_key_envelope=wrapped_env,
        wrapped_grant_key_dek=wrapped_dek,
        tampered_encrypted_content=bytes(tampered_content),
        negative_packages=negative_packages,
    )


def build_a3_fixtures() -> A3FixtureBundle:
    """Build fresh positive and negative A3 PDF signing/verification fixtures."""
    owner_id = "user-ayu-synthetic"
    signing_key_id = "skey-ayu-001"
    signing_keypair = generate_user_keypair("signing", owner_label="ayu_synthetic")
    other_keypair = generate_user_keypair("signing", owner_label="budi_synthetic")
    signed_artifact_context = SignedArtifactContext(
        owner_id=owner_id,
        item_id="item-fixture-001",
        signature_id="sig-fixture-001",
        signing_key_id=signing_key_id,
    )

    signing_time = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
    original_pdf_bytes = make_sample_pdf_bytes(status_marker="ORIGINAL")
    signed_result = sign_pdf(
        original_pdf_bytes,
        signing_keypair.private_key_der,
        signing_keypair.certificate_der,
        reason="Lab report integrity fixture",
        signing_time=signing_time,
    )
    signed_bytes = signed_result.signed_pdf_bytes

    # 1. Tamper covered byte inside revision 1 body (preserves length & offsets).
    modified_body = bytearray(signed_bytes)
    marker_idx = modified_body.find(b"ORIGINAL")
    if marker_idx == -1 or marker_idx >= len(original_pdf_bytes):
        raise AssertionError("Expected covered status marker inside original PDF body")
    modified_body[marker_idx : marker_idx + len(b"ORIGINAL")] = b"TAMPERED"

    # 2. Appended trailing bytes outside /ByteRange.
    modified_appended = signed_bytes + b"\n% appended uncovered trailing edit\n"

    # 3. Corrupted RSA signature octet inside embedded CMS SignerInfo.
    br, cms_der = _extract_byterange_and_cms(signed_bytes)
    invalid_sig = bytearray(signed_bytes)
    sig_hex_pos = br[1] + 1 + (len(cms_der) - 10) * 2
    orig_hex = invalid_sig[sig_hex_pos : sig_hex_pos + 2]
    invalid_sig[sig_hex_pos : sig_hex_pos + 2] = b"00" if orig_hex != b"00" else b"FF"

    # 4. Smuggled non-zero byte inside trailing /Contents 00 padding.
    invalid_padding = bytearray(signed_bytes)
    pad_pos = br[2] - 3
    invalid_padding[pad_pos : pad_pos + 2] = b"AA"

    # 5. Unsupported /SubFilter profile + encrypted PDF.
    unsupported_subfilter = signed_bytes.replace(b"/adbe.pkcs7.detached", b"/adbe.pkcs7.sha1    ", 1)
    unsupported_encrypted = _make_encrypted_pdf()

    specimens: dict[str, bytes] = {
        "valid": signed_bytes,
        "unsigned": original_pdf_bytes,
        "modified_body": bytes(modified_body),
        "modified_appended": modified_appended,
        "invalid_signature": bytes(invalid_sig),
        "invalid_padding": bytes(invalid_padding),
        "unsupported_subfilter": unsupported_subfilter,
        "unsupported_encrypted": unsupported_encrypted,
    }

    expected_fp = signing_keypair.fingerprint

    def _lookup_with(key_status: str):
        def _lookup(fp: str) -> tuple[str, str]:
            if fp == expected_fp:
                return ("known_securebox_key", key_status)
            return ("untrusted", "unknown")

        return _lookup

    lookup_active = _lookup_with("active")

    expected_reports: dict[str, dict[str, object]] = {
        "valid_known_active": verify_pdf(specimens["valid"], lookup_signer=lookup_active).to_dict(),
        "valid_known_revoked": verify_pdf(specimens["valid"], lookup_signer=_lookup_with("revoked")).to_dict(),
        "valid_known_expired": verify_pdf(specimens["valid"], lookup_signer=_lookup_with("expired")).to_dict(),
        "valid_untrusted": verify_pdf(specimens["valid"]).to_dict(),
        "unsigned": verify_pdf(specimens["unsigned"]).to_dict(),
        "modified_body": verify_pdf(specimens["modified_body"], lookup_signer=lookup_active).to_dict(),
        "modified_appended": verify_pdf(specimens["modified_appended"], lookup_signer=lookup_active).to_dict(),
        "invalid_signature": verify_pdf(specimens["invalid_signature"], lookup_signer=lookup_active).to_dict(),
        "unsupported_subfilter": verify_pdf(specimens["unsupported_subfilter"]).to_dict(),
        "unsupported_encrypted": verify_pdf(specimens["unsupported_encrypted"]).to_dict(),
    }

    return A3FixtureBundle(
        owner_id=owner_id,
        signing_key_id=signing_key_id,
        signing_keypair=signing_keypair,
        other_keypair=other_keypair,
        signed_artifact_context=signed_artifact_context,
        original_pdf_bytes=original_pdf_bytes,
        signing_time=signing_time,
        signed_result=signed_result,
        specimens=specimens,
        expected_reports=expected_reports,
    )
