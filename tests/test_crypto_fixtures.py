from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from securebox.crypto_ext import (
    ContentAuthenticationError,
    InvalidPackageError,
    build_a2_fixtures,
    build_a3_fixtures,
    open_grant_content,
    open_grant_key_at_rest,
    unwrap_and_verify_sbkey,
    verify_pdf,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_a2_fixture_bundle_positive_negative_and_redaction():
    a2 = build_a2_fixtures()

    bundle_repr = repr(a2)
    assert "key_kek_v1=<redacted>" in bundle_repr
    assert "recipient_keypair=<redacted>" in bundle_repr
    assert "sealed_pdf=<redacted>" in bundle_repr
    assert a2.key_kek_v1.hex() not in bundle_repr
    assert "PRIVATE KEY" not in bundle_repr

    assert len({a2.grant_key_aad_bytes, a2.grant_package_label_bytes, a2.grant_content_aad_bytes}) == 3

    # At-rest wrapped grant key round-trip
    opened_gk = open_grant_key_at_rest(
        a2.wrapped_grant_key_envelope,
        a2.wrapped_grant_key_dek,
        a2.key_kek_v1,
        a2.grant_context,
    )
    assert opened_gk == a2.sealed_pdf.grant_key

    # Positive PDF and PNG grant sharing round-trips
    for sealed, expected_plain in ((a2.sealed_pdf, a2.sample_pdf_bytes), (a2.sealed_png, a2.sample_png_bytes)):
        unwrapped = unwrap_and_verify_sbkey(
            sealed.sbkey_bytes,
            a2.grant_context,
            a2.recipient_keypair.private_key_der,
            sealed.grant_key,
        )
        assert unwrapped == sealed.grant_key
        assert open_grant_content(sealed.encrypted_content, unwrapped, a2.grant_context) == expected_plain

    # Wrong recipient key rejects package
    with pytest.raises(InvalidPackageError):
        unwrap_and_verify_sbkey(
            a2.sealed_pdf.sbkey_bytes,
            a2.grant_context,
            a2.wrong_recipient_keypair.private_key_der,
            a2.sealed_pdf.grant_key,
        )

    # Required negative .sbkey controls
    assert set(a2.negative_packages) >= {
        "tampered_ciphertext",
        "wrong_version_context",
        "urlsafe_base64",
        "extra_field",
        "oversized",
    }
    for label, pkg_bytes in a2.negative_packages.items():
        with pytest.raises(InvalidPackageError, match="."):
            unwrap_and_verify_sbkey(
                pkg_bytes,
                a2.grant_context,
                a2.recipient_keypair.private_key_der,
                a2.sealed_pdf.grant_key,
            )

    # Tampered AEAD ciphertext rejects decryption without partial output
    with pytest.raises(ContentAuthenticationError):
        open_grant_content(a2.tampered_encrypted_content, a2.sealed_pdf.grant_key, a2.grant_context)


def test_a3_fixture_bundle_specimens_expected_reports_and_redaction():
    a3 = build_a3_fixtures()

    bundle_repr = repr(a3)
    assert "signing_keypair=<redacted>" in bundle_repr
    assert "other_keypair=<redacted>" in bundle_repr
    assert "PRIVATE KEY" not in bundle_repr

    assert a3.signed_result.signed_file_sha256 == hashlib.sha256(a3.specimens["valid"]).hexdigest()
    assert a3.signed_result.signed_file_sha256 != hashlib.sha256(a3.original_pdf_bytes).hexdigest()

    expected_report_keys = {
        "status",
        "digest_match",
        "cryptographic_signature_valid",
        "covers_entire_document",
        "signer",
        "claimed_signing_time",
        "trusted_timestamp",
    }
    for name, rep in a3.expected_reports.items():
        assert set(rep.keys()) == expected_report_keys, name
        assert rep["trusted_timestamp"] is False, name

    expected_fp = a3.signing_keypair.fingerprint

    def _lookup_with(key_status: str):
        return lambda fp: ("known_securebox_key", key_status) if fp == expected_fp else ("untrusted", "unknown")

    assert verify_pdf(a3.specimens["valid"], lookup_signer=_lookup_with("active")).to_dict() == a3.expected_reports["valid_known_active"]
    assert verify_pdf(a3.specimens["valid"], lookup_signer=_lookup_with("revoked")).to_dict() == a3.expected_reports["valid_known_revoked"]
    assert verify_pdf(a3.specimens["valid"], lookup_signer=_lookup_with("expired")).to_dict() == a3.expected_reports["valid_known_expired"]
    assert verify_pdf(a3.specimens["valid"]).to_dict() == a3.expected_reports["valid_untrusted"]
    assert verify_pdf(a3.specimens["unsigned"]).to_dict() == a3.expected_reports["unsigned"]
    assert verify_pdf(a3.specimens["modified_body"], lookup_signer=_lookup_with("active")).to_dict() == a3.expected_reports["modified_body"]
    assert verify_pdf(a3.specimens["modified_appended"], lookup_signer=_lookup_with("active")).to_dict() == a3.expected_reports["modified_appended"]
    assert verify_pdf(a3.specimens["invalid_signature"], lookup_signer=_lookup_with("active")).to_dict() == a3.expected_reports["invalid_signature"]
    assert verify_pdf(a3.specimens["invalid_padding"]).status == "invalid"
    assert verify_pdf(a3.specimens["unsupported_subfilter"]).to_dict() == a3.expected_reports["unsupported_subfilter"]
    assert verify_pdf(a3.specimens["unsupported_encrypted"]).to_dict() == a3.expected_reports["unsupported_encrypted"]


def test_benchmark_script_json_and_acrobat_export(tmp_path: Path):
    export_dir = tmp_path / "acrobat_specimens"
    script_path = PROJECT_ROOT / "scripts" / "benchmark_crypto_a2_a3.py"
    proc = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--samples",
            "1",
            "--json",
            "--export-acrobat-dir",
            str(export_dir),
        ],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr

    payload = json.loads(proc.stdout)
    assert payload["all_trd_latency_targets_met"] is True
    assert payload["digest_preservation"]["exact_signed_bytes_preserved"] is True
    assert payload["digest_preservation"]["shared_verification_status"] == "valid"
    assert "pdfsig_checks" in payload
    if payload["pdfsig_checks"].get("available"):
        assert payload["pdfsig_checks"]["intact_signature_valid"] is True
        assert payload["pdfsig_checks"]["intact_total_document"] is True
        assert payload["pdfsig_checks"]["modified_digest_mismatch"] is True
        assert payload["pdfsig_checks"]["unsigned_no_signatures"] is True
    assert "keygen_encryption_rsa2048" in payload["timings"]
    assert "a3_pdf_sign_small" in payload["timings"]
    assert "a3_pdf_verify_small" in payload["timings"]

    intact_pdf = export_dir / "securebox_signed_intact.pdf"
    modified_pdf = export_dir / "securebox_signed_modified.pdf"
    unsigned_pdf = export_dir / "securebox_unsigned.pdf"
    cert_file = export_dir / "securebox_signer_cert.cer"
    readme_file = export_dir / "README_ACROBAT_CHECK.txt"

    for path in (intact_pdf, modified_pdf, unsigned_pdf, cert_file, readme_file):
        assert path.is_file(), f"Missing exported specimen: {path}"

    assert verify_pdf(intact_pdf.read_bytes()).status == "valid"
    assert verify_pdf(modified_pdf.read_bytes()).status == "modified"
    assert verify_pdf(unsigned_pdf.read_bytes()).status == "unsigned"
