from __future__ import annotations

import hashlib
import io
import re
import secrets
import shutil
import struct
import subprocess
from datetime import datetime, timezone

import pytest
from pypdf import PdfReader, PdfWriter

from securebox.crypto_ext import (
    MAX_SOURCE_PDF_BYTES,
    MAX_VERIFY_PDF_BYTES,
    GrantContext,
    MalformedPdfError,
    PdfSigningError,
    PdfSizeLimitError,
    SignedArtifactContext,
    UnsupportedPdfError,
    build_a3_fixtures,
    generate_user_keypair,
    open_grant_content,
    open_signed_artifact,
    seal_grant_content,
    seal_signed_artifact,
    sign_pdf,
    unwrap_and_verify_sbkey,
    verify_pdf,
)
from securebox.crypto_ext.asn1 import parse_der_node


def _make_classic_pdf(page_count: int = 1) -> bytes:
    writer = PdfWriter()
    for _ in range(page_count):
        writer.add_blank_page(width=200, height=200)
    stream = io.BytesIO()
    writer.write(stream)
    return stream.getvalue()


def _make_xref_stream_pdf() -> bytes:
    """Build a valid PDF 1.5 document using a /Type /XRef cross-reference stream."""
    objects = [
        (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
        (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
        (3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>"),
    ]
    buf = bytearray(b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[tuple[int, int]] = []
    for obj_num, body in objects:
        offsets.append((obj_num, len(buf)))
        buf.extend(f"{obj_num} 0 obj\n".encode("ascii"))
        buf.extend(body)
        buf.extend(b"\nendobj\n")

    xref_obj_num = 4
    xref_offset = len(buf)
    offsets.append((xref_obj_num, xref_offset))
    stream_data = bytearray(struct.pack(">BQH", 0, 0, 65535))
    for _num, off in offsets:
        stream_data.extend(struct.pack(">BQH", 1, off, 0))
    xref_header = (
        f"{xref_obj_num} 0 obj\n"
        f"<< /Type /XRef /Size 5 /Root 1 0 R /W [1 8 2] /Length {len(stream_data)} >>\n"
        "stream\n"
    ).encode("ascii")
    buf.extend(xref_header)
    buf.extend(stream_data)
    buf.extend(b"\nendstream\nendobj\n")
    buf.extend(f"startxref\n{xref_offset}\n%%EOF\n".encode("ascii"))
    return bytes(buf)


def _extract_byterange_and_cms(pdf_bytes: bytes) -> tuple[list[int], bytes]:
    match = re.search(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]", pdf_bytes)
    assert match is not None
    br = [int(match.group(i)) for i in range(1, 5)]
    gap = pdf_bytes[br[1] : br[2]]
    assert gap.startswith(b"<") and gap.endswith(b">")
    raw = bytes.fromhex(gap[1:-1].decode("ascii"))
    node, _end = parse_der_node(raw, 0)
    return br, node.raw


def test_classic_and_xref_stream_pdf_signing_and_openssl_verification(tmp_path):
    signer = generate_user_keypair("signing", owner_label="ayu_demo")
    ts = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)

    for pdf_builder, expected_xref_stream in (
        (_make_classic_pdf, False),
        (_make_xref_stream_pdf, True),
    ):
        original = pdf_builder()
        signed = sign_pdf(
            original,
            signer.private_key_der,
            signer.certificate_der,
            reason="Lab 4 report approval",
            signing_time=ts,
        )

        # Original PDF bytes remain intact as the leading revision.
        assert signed.signed_pdf_bytes[: len(original)] == original
        assert signed.size_bytes == len(signed.signed_pdf_bytes)
        assert signed.signed_file_sha256 == hashlib.sha256(signed.signed_pdf_bytes).hexdigest()
        assert signed.certificate_fingerprint == signer.fingerprint

        reader = PdfReader(io.BytesIO(signed.signed_pdf_bytes))
        assert len(reader.pages) == 1
        appended = signed.signed_pdf_bytes[len(original) :]
        if expected_xref_stream:
            assert b"/Type /XRef" in appended
            assert b"\nxref\n" not in appended
        else:
            assert b"\nxref\n" in appended

        report = verify_pdf(signed.signed_pdf_bytes)
        assert report.status == "valid"
        assert report.digest_match is True
        assert report.cryptographic_signature_valid is True
        assert report.covers_entire_document is True
        assert report.trusted_timestamp is False
        assert report.claimed_signing_time == "2026-12-01T12:00:00Z"
        assert report.signer is not None
        assert report.signer.certificate_fingerprint == signer.fingerprint
        assert report.signer.claimed_name == "SecureBox User ayu_demo"
        assert report.signer.identity_status == "untrusted"
        assert report.signer.key_status == "unknown"

        # Independent OpenSSL verification of the embedded detached CMS SignedData
        openssl = shutil.which("openssl")
        if openssl:
            br, cms_der = _extract_byterange_and_cms(signed.signed_pdf_bytes)
            ranged = (
                signed.signed_pdf_bytes[br[0] : br[0] + br[1]]
                + signed.signed_pdf_bytes[br[2] : br[2] + br[3]]
            )
            cms_file = tmp_path / f"sig_{expected_xref_stream}.p7s"
            content_file = tmp_path / f"content_{expected_xref_stream}.bin"
            cms_file.write_bytes(cms_der)
            content_file.write_bytes(ranged)
            res = subprocess.run(
                [
                    openssl,
                    "cms",
                    "-verify",
                    "-binary",
                    "-inform",
                    "DER",
                    "-in",
                    str(cms_file),
                    "-content",
                    str(content_file),
                    "-noverify",
                    "-out",
                    "/dev/null",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            assert res.returncode == 0, res.stderr

        # Independent Poppler pdfsig third-party PDF reader verification
        pdfsig = shutil.which("pdfsig")
        if pdfsig:
            signed_pdf_path = tmp_path / f"signed_{expected_xref_stream}.pdf"
            signed_pdf_path.write_bytes(signed.signed_pdf_bytes)
            ps_nocert = subprocess.run(
                [pdfsig, "-nocert", str(signed_pdf_path)],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            assert ps_nocert.returncode == 0, ps_nocert.stdout + ps_nocert.stderr
            assert "Signature Type: adbe.pkcs7.detached" in ps_nocert.stdout
            assert "Signing Hash Algorithm: SHA-256" in ps_nocert.stdout
            assert "Total document signed" in ps_nocert.stdout
            assert "Signature Validation: Signature is Valid." in ps_nocert.stdout

            if not expected_xref_stream:
                ps_full = subprocess.run(
                    [pdfsig, str(signed_pdf_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                )
                assert "Signature Validation: Signature is Valid." in ps_full.stdout
                assert "Certificate issuer is unknown." in ps_full.stdout


def test_signer_identity_and_key_status_are_separate_from_validity():
    signer = generate_user_keypair("signing", owner_label="ayu")
    signed = sign_pdf(_make_classic_pdf(), signer.private_key_der, signer.certificate_der)

    for id_status, key_status in (
        ("known_securebox_key", "active"),
        ("known_securebox_key", "revoked"),
        ("known_securebox_key", "expired"),
        ("untrusted", "unknown"),
    ):
        report = verify_pdf(
            signed.signed_pdf_bytes,
            lookup_signer=lambda fp, i=id_status, k=key_status: (i, k),
        )
        assert report.status == "valid"
        assert report.cryptographic_signature_valid is True
        assert report.signer is not None
        assert report.signer.identity_status == id_status
        assert report.signer.key_status == key_status


def test_combined_a2_and_a3_signed_pdf_sharing_roundtrip():
    owner_signing = generate_user_keypair("signing", owner_label="ayu")
    recipient_enc = generate_user_keypair("encryption", owner_label="budi")
    kek_v1 = secrets.token_bytes(32)

    original = _make_classic_pdf(page_count=2)
    signed = sign_pdf(original, owner_signing.private_key_der, owner_signing.certificate_der)
    sa_ctx = SignedArtifactContext("owner-ayu", "item-1", "sig-1", "skey-1")
    sealed_env, sealed_dek = seal_signed_artifact(signed.signed_pdf_bytes, kek_v1, sa_ctx)
    authorized_signed_bytes = open_signed_artifact(sealed_env, sealed_dek, kek_v1, sa_ctx)
    assert authorized_signed_bytes == signed.signed_pdf_bytes

    grant_ctx = GrantContext(
        owner_id="owner-ayu",
        requester_id="user-budi",
        grant_id="grant-1",
        publication_id="pub-1",
        publication_version=1,
        recipient_key_id="ekey-1",
    )
    grant_sealed = seal_grant_content(authorized_signed_bytes, grant_ctx, recipient_enc.public_key_pem)
    unwrapped_key = unwrap_and_verify_sbkey(
        grant_sealed.sbkey_bytes,
        grant_ctx,
        recipient_enc.private_key_der,
        grant_sealed.grant_key,
    )
    received_bytes = open_grant_content(grant_sealed.encrypted_content, unwrapped_key, grant_ctx)

    assert received_bytes == signed.signed_pdf_bytes
    assert hashlib.sha256(received_bytes).hexdigest() == signed.signed_file_sha256
    assert verify_pdf(received_bytes).status == "valid"


def test_pdf_verification_negative_and_unsupported_controls():
    signer = generate_user_keypair("signing", owner_label="ayu")
    other_signer = generate_user_keypair("signing", owner_label="budi")
    original = _make_classic_pdf()

    # 1. Unsigned PDF
    unsigned_report = verify_pdf(original).to_dict()
    assert unsigned_report == {
        "status": "unsigned",
        "digest_match": None,
        "cryptographic_signature_valid": None,
        "covers_entire_document": None,
        "signer": None,
        "claimed_signing_time": None,
        "trusted_timestamp": False,
    }

    signed = sign_pdf(original, signer.private_key_der, signer.certificate_der).signed_pdf_bytes

    # 2. Modified byte inside covered revision 1
    modified_doc = bytearray(signed)
    box_idx = modified_doc.find(b"200 200")
    assert box_idx != -1 and box_idx < len(original)
    modified_doc[box_idx : box_idx + 7] = b"201 200"
    mod_report = verify_pdf(bytes(modified_doc))
    assert mod_report.status == "modified"
    assert mod_report.digest_match is False
    assert mod_report.cryptographic_signature_valid is True
    assert mod_report.covers_entire_document is True

    # 3. Appended trailing bytes after %%EOF (uncovered revision / trailing edit)
    appended_report = verify_pdf(signed + b"\n% appended revision\n")
    assert appended_report.status == "modified"
    assert appended_report.digest_match is True
    assert appended_report.cryptographic_signature_valid is True
    assert appended_report.covers_entire_document is False

    # 4. Corrupted RSA signature byte inside embedded CMS
    br, cms_der = _extract_byterange_and_cms(signed)
    corrupt_sig_pdf = bytearray(signed)
    # Flip a byte near the end of the embedded CMS DER (inside SignerInfo signature octet string)
    sig_hex_pos = br[1] + 1 + (len(cms_der) - 10) * 2
    orig_hex = corrupt_sig_pdf[sig_hex_pos : sig_hex_pos + 2]
    corrupt_sig_pdf[sig_hex_pos : sig_hex_pos + 2] = b"00" if orig_hex != b"00" else b"FF"
    invalid_sig_report = verify_pdf(bytes(corrupt_sig_pdf))
    assert invalid_sig_report.status == "invalid"
    assert invalid_sig_report.cryptographic_signature_valid is False

    # 5. Smuggled non-zero byte inside /Contents trailing zero padding
    smuggled_pdf = bytearray(signed)
    pad_pos = br[2] - 3  # inside trailing 00 padding before '>'
    smuggled_pdf[pad_pos : pad_pos + 2] = b"AA"
    assert verify_pdf(bytes(smuggled_pdf)).status == "invalid"

    # 6. Corrupted /ByteRange gap mismatch
    br_tampered = signed.replace(f"[0 {br[1]} ".encode("ascii"), f"[0 {br[1] - 2} ".encode("ascii"), 1)
    assert verify_pdf(br_tampered).status == "invalid"

    # 7. Unsupported SubFilter
    unsupported_sf = signed.replace(b"/adbe.pkcs7.detached", b"/adbe.pkcs7.sha1    ")
    assert verify_pdf(unsupported_sf).status == "unsupported"

    # 8. Encrypted PDF -> unsupported on verify, UnsupportedPdfError on sign
    enc_writer = PdfWriter()
    enc_writer.add_blank_page(100, 100)
    enc_writer.encrypt("secret")
    enc_buf = io.BytesIO()
    enc_writer.write(enc_buf)
    assert verify_pdf(enc_buf.getvalue()).status == "unsupported"
    with pytest.raises(UnsupportedPdfError):
        sign_pdf(enc_buf.getvalue(), signer.private_key_der, signer.certificate_der)

    # 9. Multiple signature fields -> unsupported; orphan /Type /Sig without AcroForm -> invalid
    from pypdf.generic import ArrayObject, ByteStringObject, DictionaryObject, NameObject, NumberObject

    writer = PdfWriter()
    writer.add_blank_page(100, 100)
    sig_field_1 = DictionaryObject({NameObject("/FT"): NameObject("/Sig"), NameObject("/V"): DictionaryObject({NameObject("/Type"): NameObject("/Sig")})})
    sig_field_2 = DictionaryObject({NameObject("/FT"): NameObject("/Sig"), NameObject("/V"): DictionaryObject({NameObject("/Type"): NameObject("/Sig")})})
    writer._root_object[NameObject("/AcroForm")] = DictionaryObject(
        {NameObject("/Fields"): ArrayObject([sig_field_1, sig_field_2])}
    )
    multi_buf = io.BytesIO()
    writer.write(multi_buf)
    assert verify_pdf(multi_buf.getvalue()).status == "unsupported"

    orphan_writer = PdfWriter()
    orphan_writer.add_blank_page(100, 100)
    orphan_sig = DictionaryObject({
        NameObject("/Type"): NameObject("/Sig"),
        NameObject("/ByteRange"): ArrayObject([NumberObject(0), NumberObject(10), NumberObject(20), NumberObject(10)]),
        NameObject("/Contents"): ByteStringObject(b"\x00"),
    })
    orphan_writer._add_object(orphan_sig)
    orphan_buf = io.BytesIO()
    orphan_writer.write(orphan_buf)
    assert verify_pdf(orphan_buf.getvalue()).status == "invalid"

    # 10. Malformed, oversized, double-signing, and key/cert mismatch rejections
    with pytest.raises(MalformedPdfError):
        verify_pdf(b"not a pdf")
    with pytest.raises(MalformedPdfError):
        verify_pdf(b"%PDF-1.7\ntruncated")
    with pytest.raises(PdfSizeLimitError):
        sign_pdf(b"%PDF-1.7\n" + b"0" * MAX_SOURCE_PDF_BYTES, signer.private_key_der, signer.certificate_der)
    with pytest.raises(PdfSizeLimitError):
        verify_pdf(b"%PDF-1.7\n" + b"0" * MAX_VERIFY_PDF_BYTES)
    with pytest.raises(PdfSigningError):
        sign_pdf(signed, signer.private_key_der, signer.certificate_der)
    with pytest.raises(PdfSigningError):
        sign_pdf(original, signer.private_key_der, other_signer.certificate_der)


def test_trailer_id_preserved_during_incremental_signing():
    from pypdf.generic import ArrayObject, ByteStringObject

    signer = generate_user_keypair("signing", owner_label="id_test")

    # Classic PDF with explicit /ID array in trailer
    classic_with_id = _make_classic_pdf()
    classic_with_id = classic_with_id.replace(
        b"/Root 1 0 R",
        b"/Root 1 0 R\n/ID [<0123456789ABCDEF0123456789ABCDEF> <FEDCBA9876543210FEDCBA9876543210>]",
        1,
    )
    if b"/ID [" not in classic_with_id:
        # Fallback if Writer formatted trailer differently
        writer = PdfWriter()
        writer.add_blank_page(200, 200)
        writer._ID = ArrayObject(
            [
                ByteStringObject(bytes.fromhex("0123456789ABCDEF0123456789ABCDEF")),
                ByteStringObject(bytes.fromhex("FEDCBA9876543210FEDCBA9876543210")),
            ]
        )
        buf = io.BytesIO()
        writer.write(buf)
        classic_with_id = buf.getvalue()

    orig_reader = PdfReader(io.BytesIO(classic_with_id))
    orig_id = list(orig_reader.trailer["/ID"])
    signed = sign_pdf(classic_with_id, signer.private_key_der, signer.certificate_der)
    signed_reader = PdfReader(io.BytesIO(signed.signed_pdf_bytes))
    assert list(signed_reader.trailer["/ID"]) == orig_id
    assert verify_pdf(signed.signed_pdf_bytes).status == "valid"

    # XRef-stream PDF with explicit /ID array
    objects = [
        (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
        (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
        (3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>"),
    ]
    buf = bytearray(b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[tuple[int, int]] = []
    for obj_num, body in objects:
        offsets.append((obj_num, len(buf)))
        buf.extend(f"{obj_num} 0 obj\n".encode("ascii"))
        buf.extend(body)
        buf.extend(b"\nendobj\n")
    xref_obj_num = 4
    xref_offset = len(buf)
    offsets.append((xref_obj_num, xref_offset))
    stream_data = bytearray(struct.pack(">BQH", 0, 0, 65535))
    for _num, off in offsets:
        stream_data.extend(struct.pack(">BQH", 1, off, 0))
    buf.extend(
        (
            f"{xref_obj_num} 0 obj\n"
            f"<< /Type /XRef /Size 5 /Root 1 0 R /ID [<1111222233334444> <5555666677778888>] "
            f"/W [1 8 2] /Length {len(stream_data)} >>\nstream\n"
        ).encode("ascii")
    )
    buf.extend(stream_data)
    buf.extend(b"\nendstream\nendobj\n")
    buf.extend(f"startxref\n{xref_offset}\n%%EOF\n".encode("ascii"))
    xref_with_id = bytes(buf)
    xref_orig_id = list(PdfReader(io.BytesIO(xref_with_id)).trailer["/ID"])
    xref_signed = sign_pdf(xref_with_id, signer.private_key_der, signer.certificate_der)
    assert list(PdfReader(io.BytesIO(xref_signed.signed_pdf_bytes)).trailer["/ID"]) == xref_orig_id
    assert verify_pdf(xref_signed.signed_pdf_bytes).status == "valid"


def test_pdfsig_third_party_detects_tamper_append_invalid_and_unsigned(tmp_path):
    pdfsig = shutil.which("pdfsig")
    if pdfsig is None:
        pytest.skip("pdfsig not installed")

    a3 = build_a3_fixtures()
    cases = (
        ("valid", 0, ("Signature is Valid.", "Total document signed")),
        ("modified_body", 1, ("Digest Mismatch.",)),
        ("modified_appended", 0, ("Not total document signed",)),
        ("invalid_signature", 1, ("Signature is Invalid.",)),
        ("unsigned", 2, ("does not contain any signatures",)),
    )
    for name, expected_rc, expected_phrases in cases:
        pdf_file = tmp_path / f"{name}.pdf"
        pdf_file.write_bytes(a3.specimens[name])
        proc = subprocess.run(
            [pdfsig, "-nocert", str(pdf_file)],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        assert proc.returncode == expected_rc, f"{name}: {proc.stdout}\n{proc.stderr}"
        combined = proc.stdout + proc.stderr
        for phrase in expected_phrases:
            assert phrase in combined, f"{name}: missing {phrase!r} in {combined!r}"
