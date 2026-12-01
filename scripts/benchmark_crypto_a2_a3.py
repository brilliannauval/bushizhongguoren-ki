"""Reproducible local benchmark, digest-preservation, and OpenSSL check script for A2/A3 crypto."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import secrets
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from securebox.crypto_ext import (
    GrantContext,
    SignedArtifactContext,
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
from securebox.crypto_ext.fixtures import make_sample_pdf_bytes


def _cpu_model() -> str:
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.lower().startswith("model name"):
                _, _, value = line.partition(":")
                return value.strip()
    return platform.processor() or platform.machine()


def _percentile(sorted_values: list[float], p: float) -> float:
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = max(1, math.ceil(p * len(sorted_values)))
    return sorted_values[rank - 1]


def _measure(fn: Callable[[], object], samples: int, target_ms: float | None = None) -> dict[str, object]:
    fn()  # Single warmup outside timed samples.
    durations_ms: list[float] = []
    for _ in range(samples):
        start = time.perf_counter_ns()
        fn()
        elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000.0
        durations_ms.append(round(elapsed_ms, 3))
    ordered = sorted(durations_ms)
    p95 = round(_percentile(ordered, 0.95), 3)
    return {
        "samples": samples,
        "min_ms": ordered[0],
        "median_ms": round(statistics.median(ordered), 3),
        "p95_ms": p95,
        "max_ms": ordered[-1],
        "target_ms": target_ms,
        "meets_target": (ordered[-1] <= target_ms) if target_ms is not None else None,
    }


def _extract_byterange_and_cms(pdf_bytes: bytes) -> tuple[list[int], bytes]:
    match = re.search(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]", pdf_bytes)
    if match is None:
        raise RuntimeError("Signed PDF missing /ByteRange entry")
    br = [int(match.group(i)) for i in range(1, 5)]
    gap = pdf_bytes[br[1] : br[2]]
    raw = bytes.fromhex(gap[1:-1].decode("ascii"))
    node, _end = parse_der_node(raw, 0)
    return br, node.raw


def _run_openssl_checks(signed_pdf_bytes: bytes, modified_pdf_bytes: bytes, cert_der: bytes, expected_fp: str) -> dict[str, object]:
    openssl_bin = shutil.which("openssl")
    if openssl_bin is None:
        return {"available": False, "status": "skipped"}

    ver_proc = subprocess.run([openssl_bin, "version"], capture_output=True, text=True, check=False, timeout=10)
    version_str = ver_proc.stdout.strip()

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        cert_path = tmp / "signer.cer"
        cms_path = tmp / "sig.cms"
        intact_covered_path = tmp / "intact_covered.bin"
        modified_covered_path = tmp / "modified_covered.bin"

        cert_path.write_bytes(cert_der)
        x509_proc = subprocess.run(
            [openssl_bin, "x509", "-inform", "DER", "-in", str(cert_path), "-noout", "-text", "-fingerprint", "-sha256"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        fp_normalized = ""
        for line in x509_proc.stdout.splitlines():
            if "Fingerprint=" in line:
                fp_normalized = line.split("=", 1)[1].replace(":", "").strip().lower()

        br, cms_der = _extract_byterange_and_cms(signed_pdf_bytes)
        cms_path.write_bytes(cms_der)
        intact_covered = signed_pdf_bytes[br[0] : br[0] + br[1]] + signed_pdf_bytes[br[2] : br[2] + br[3]]
        intact_covered_path.write_bytes(intact_covered)

        mod_covered = modified_pdf_bytes[br[0] : br[0] + br[1]] + modified_pdf_bytes[br[2] : br[2] + br[3]]
        modified_covered_path.write_bytes(mod_covered)

        cms_intact = subprocess.run(
            [
                openssl_bin,
                "cms",
                "-verify",
                "-binary",
                "-inform",
                "DER",
                "-in",
                str(cms_path),
                "-content",
                str(intact_covered_path),
                "-noverify",
                "-out",
                "/dev/null",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        cms_modified = subprocess.run(
            [
                openssl_bin,
                "cms",
                "-verify",
                "-binary",
                "-inform",
                "DER",
                "-in",
                str(cms_path),
                "-content",
                str(modified_covered_path),
                "-noverify",
                "-out",
                "/dev/null",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )

    return {
        "available": True,
        "openssl_version": version_str,
        "x509_exit_code": x509_proc.returncode,
        "x509_ca_false": "CA:FALSE" in x509_proc.stdout,
        "x509_fingerprint_matches": fp_normalized == expected_fp,
        "cms_intact_exit_code": cms_intact.returncode,
        "cms_tampered_exit_code": cms_modified.returncode,
    }


def _run_pdfsig_checks(
    signed_pdf_bytes: bytes,
    modified_pdf_bytes: bytes,
    unsigned_pdf_bytes: bytes,
) -> dict[str, object]:
    pdfsig_bin = shutil.which("pdfsig")
    if pdfsig_bin is None:
        return {"available": False, "status": "skipped"}

    ver_proc = subprocess.run([pdfsig_bin, "-v"], capture_output=True, text=True, check=False, timeout=10)
    ver_lines = [line.strip() for line in (ver_proc.stdout + "\n" + ver_proc.stderr).splitlines() if line.strip()]
    version_str = ver_lines[0] if ver_lines else "pdfsig"

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        intact_path = tmp / "intact.pdf"
        modified_path = tmp / "modified.pdf"
        unsigned_path = tmp / "unsigned.pdf"
        intact_path.write_bytes(signed_pdf_bytes)
        modified_path.write_bytes(modified_pdf_bytes)
        unsigned_path.write_bytes(unsigned_pdf_bytes)

        ps_intact_nocert = subprocess.run(
            [pdfsig_bin, "-nocert", str(intact_path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        ps_intact_full = subprocess.run(
            [pdfsig_bin, str(intact_path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        ps_mod = subprocess.run(
            [pdfsig_bin, "-nocert", str(modified_path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        ps_unsigned = subprocess.run(
            [pdfsig_bin, "-nocert", str(unsigned_path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )

    return {
        "available": True,
        "pdfsig_version": version_str,
        "intact_nocert_exit_code": ps_intact_nocert.returncode,
        "intact_signature_valid": "Signature is Valid." in ps_intact_nocert.stdout,
        "intact_total_document": "Total document signed" in ps_intact_nocert.stdout,
        "intact_cert_issuer_unknown": (
            "Signature is Valid." in ps_intact_full.stdout
            and "Certificate issuer is unknown." in ps_intact_full.stdout
        ),
        "modified_nocert_exit_code": ps_mod.returncode,
        "modified_digest_mismatch": "Digest Mismatch." in ps_mod.stdout,
        "unsigned_nocert_exit_code": ps_unsigned.returncode,
        "unsigned_no_signatures": "does not contain any signatures" in (ps_unsigned.stdout + ps_unsigned.stderr),
    }


def _export_acrobat_specimens(
    out_dir: Path,
    *,
    unsigned_pdf: bytes,
    signed_intact: bytes,
    signed_modified: bytes,
    cert_der: bytes,
    fingerprint: str,
) -> dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    files = {
        "intact_pdf": out_dir / "securebox_signed_intact.pdf",
        "modified_pdf": out_dir / "securebox_signed_modified.pdf",
        "unsigned_pdf": out_dir / "securebox_unsigned.pdf",
        "certificate": out_dir / "securebox_signer_cert.cer",
        "instructions": out_dir / "README_ACROBAT_CHECK.txt",
    }
    files["intact_pdf"].write_bytes(signed_intact)
    files["modified_pdf"].write_bytes(signed_modified)
    files["unsigned_pdf"].write_bytes(unsigned_pdf)
    files["certificate"].write_bytes(cert_der)
    files["instructions"].write_text(
        "\n".join(
            [
                "SecureBox A3-B1 External PDF Verifier Checklist (Synthetic Ephemeral Keys)",
                "=========================================================================",
                f"Signer Certificate SHA-256 Fingerprint: {fingerprint}",
                "",
                "1. Open securebox_signed_intact.pdf in Adobe Acrobat Reader (or PDF viewer):",
                "   - Expect: Embedded PKCS#7 detached signature over the full file revision is detected.",
                "   - Expect: Cryptographic integrity is valid, while trust status shows unknown/untrusted",
                "     unless securebox_signer_cert.cer is explicitly imported into trusted identities.",
                "   - Expect: No trusted RFC 3161 timestamp authority token is present (claimed signing time only).",
                "2. Open securebox_signed_modified.pdf:",
                "   - Expect: Document shows modified/invalidated bytes after signing.",
                "3. Open securebox_unsigned.pdf:",
                "   - Expect: No digital signature present.",
                "",
                "Note: These files are generated with synthetic sample content and ephemeral test keys.",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return {key: str(path) for key, path in files.items()}


def run_benchmark(samples: int, export_acrobat_dir: Path | None = None) -> dict[str, object]:
    """Execute A2/A3 crypto benchmarks, digest checks, OpenSSL checks, and optional Acrobat export."""
    timings: dict[str, dict[str, object]] = {}

    timings["keygen_encryption_rsa2048"] = _measure(
        lambda: generate_user_keypair("encryption", owner_label="bench_enc"),
        samples=samples,
        target_ms=5000.0,
    )
    timings["keygen_signing_rsa2048"] = _measure(
        lambda: generate_user_keypair("signing", owner_label="bench_sig"),
        samples=samples,
        target_ms=5000.0,
    )

    enc_kp = generate_user_keypair("encryption", owner_label="bench_recipient")
    sig_kp = generate_user_keypair("signing", owner_label="bench_signer")
    signing_ts = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)

    grant_ctx = GrantContext(
        owner_id="bench-owner",
        requester_id="bench-requester",
        grant_id="bench-grant",
        publication_id="bench-pub",
        publication_version=1,
        recipient_key_id="bench-ekey",
    )

    for label, byte_size in (("10KiB", 10 * 1024), ("1MiB", 1024 * 1024), ("5MiB", 5 * 1024 * 1024)):
        payload = os.urandom(byte_size)
        timings[f"a2_grant_seal_{label}"] = _measure(
            lambda p=payload: seal_grant_content(p, grant_ctx, enc_kp.public_key_pem),
            samples=samples,
        )
        pre_sealed = seal_grant_content(payload, grant_ctx, enc_kp.public_key_pem)
        timings[f"a2_sbkey_unwrap_{label}"] = _measure(
            lambda s=pre_sealed: unwrap_and_verify_sbkey(
                s.sbkey_bytes, grant_ctx, enc_kp.private_key_der, s.grant_key
            ),
            samples=samples,
        )
        timings[f"a2_grant_open_{label}"] = _measure(
            lambda s=pre_sealed: open_grant_content(s.encrypted_content, s.grant_key, grant_ctx),
            samples=samples,
        )

    pdf_specimens = {
        "small": make_sample_pdf_bytes(status_marker="ORIGINAL", target_min_bytes=0),
        "1MiB": make_sample_pdf_bytes(status_marker="ORIGINAL", target_min_bytes=1024 * 1024),
        "5MiB": make_sample_pdf_bytes(status_marker="ORIGINAL", target_min_bytes=5 * 1024 * 1024),
    }

    signed_small = None
    for label, pdf_bytes in pdf_specimens.items():
        timings[f"a3_pdf_sign_{label}"] = _measure(
            lambda pb=pdf_bytes: sign_pdf(
                pb, sig_kp.private_key_der, sig_kp.certificate_der, signing_time=signing_ts
            ),
            samples=samples,
            target_ms=5000.0,
        )
        pre_signed = sign_pdf(
            pdf_bytes, sig_kp.private_key_der, sig_kp.certificate_der, signing_time=signing_ts
        )
        if label == "small":
            signed_small = pre_signed
        timings[f"a3_pdf_verify_{label}"] = _measure(
            lambda sp=pre_signed.signed_pdf_bytes: verify_pdf(sp),
            samples=samples,
            target_ms=3000.0,
        )

    assert signed_small is not None
    small_pdf = pdf_specimens["small"]
    kek_v1 = secrets.token_bytes(32)
    sa_ctx = SignedArtifactContext("bench-owner", "bench-item", "bench-sig", "bench-skey")
    env, wrapped_dek = seal_signed_artifact(signed_small.signed_pdf_bytes, kek_v1, sa_ctx)
    authorized_signed = open_signed_artifact(env, wrapped_dek, kek_v1, sa_ctx)
    grant_sealed = seal_grant_content(authorized_signed, grant_ctx, enc_kp.public_key_pem)
    unwrapped_gk = unwrap_and_verify_sbkey(
        grant_sealed.sbkey_bytes, grant_ctx, enc_kp.private_key_der, grant_sealed.grant_key
    )
    shared_received = open_grant_content(grant_sealed.encrypted_content, unwrapped_gk, grant_ctx)
    shared_report = verify_pdf(shared_received)

    modified_small = bytearray(signed_small.signed_pdf_bytes)
    marker_idx = modified_small.find(b"ORIGINAL")
    if marker_idx == -1 or marker_idx >= len(small_pdf):
        raise RuntimeError("Could not locate covered marker inside small PDF")
    modified_small[marker_idx : marker_idx + len(b"ORIGINAL")] = b"MODIFIED"

    digest_preservation = {
        "original_pdf_bytes": len(small_pdf),
        "original_pdf_sha256": hashlib.sha256(small_pdf).hexdigest(),
        "signed_pdf_bytes": signed_small.size_bytes,
        "signed_pdf_sha256": signed_small.signed_file_sha256,
        "byte_range_digest_sha256": signed_small.byte_range_digest,
        "signed_artifact_unsealed_sha256": hashlib.sha256(authorized_signed).hexdigest(),
        "shared_received_signed_pdf_sha256": hashlib.sha256(shared_received).hexdigest(),
        "exact_signed_bytes_preserved": signed_small.signed_file_sha256
        == hashlib.sha256(shared_received).hexdigest(),
        "shared_verification_status": shared_report.status,
    }

    openssl_checks = _run_openssl_checks(
        signed_small.signed_pdf_bytes,
        bytes(modified_small),
        sig_kp.certificate_der,
        sig_kp.fingerprint,
    )
    pdfsig_checks = _run_pdfsig_checks(
        signed_small.signed_pdf_bytes,
        bytes(modified_small),
        small_pdf,
    )

    exported_files: dict[str, str] | None = None
    if export_acrobat_dir is not None:
        exported_files = _export_acrobat_specimens(
            export_acrobat_dir,
            unsigned_pdf=small_pdf,
            signed_intact=signed_small.signed_pdf_bytes,
            signed_modified=bytes(modified_small),
            cert_der=sig_kp.certificate_der,
            fingerprint=sig_kp.fingerprint,
        )

    target_checks = [entry["meets_target"] for entry in timings.values() if entry["meets_target"] is not None]
    all_targets_met = all(bool(item) for item in target_checks)

    return {
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "cpu": _cpu_model(),
            "samples": samples,
            "warmup": 1,
        },
        "timings": timings,
        "all_trd_latency_targets_met": all_targets_met,
        "digest_preservation": digest_preservation,
        "openssl_checks": openssl_checks,
        "pdfsig_checks": pdfsig_checks,
        "acrobat_export": exported_files,
    }


def _print_human_report(report: dict[str, object]) -> None:
    env = report["environment"]
    print(f"Environment: Python {env['python']} | {env['cpu']} | {env['platform']}")
    print(f"Methodology: {env['warmup']} warmup + {env['samples']} measured samples (ms)")
    print()
    print(f"{'Operation':34} {'Min':>9} {'Med':>9} {'P95':>9} {'Max':>9} {'Target':>9} {'OK':>4}")
    print("-" * 89)
    timings = report["timings"]
    assert isinstance(timings, dict)
    for name, metrics in timings.items():
        tgt = f"{metrics['target_ms']:.0f}" if metrics["target_ms"] is not None else "-"
        ok = "YES" if metrics["meets_target"] is True else ("NO" if metrics["meets_target"] is False else "-")
        print(
            f"{name:34} {metrics['min_ms']:9.3f} {metrics['median_ms']:9.3f} "
            f"{metrics['p95_ms']:9.3f} {metrics['max_ms']:9.3f} {tgt:>9} {ok:>4}"
        )

    dp = report["digest_preservation"]
    assert isinstance(dp, dict)
    print()
    print("Digest Preservation (Original -> Signed -> Sealed A3 -> Shared A2 -> Unwrapped Verified):")
    print(f"  original_pdf_sha256:              {dp['original_pdf_sha256']} ({dp['original_pdf_bytes']} B)")
    print(f"  signed_pdf_sha256:                {dp['signed_pdf_sha256']} ({dp['signed_pdf_bytes']} B)")
    print(f"  byte_range_digest_sha256:         {dp['byte_range_digest_sha256']}")
    print(f"  shared_received_signed_pdf_sha256:{dp['shared_received_signed_pdf_sha256']}")
    print(f"  exact_signed_bytes_preserved:     {dp['exact_signed_bytes_preserved']}")
    print(f"  shared_verification_status:       {dp['shared_verification_status']}")

    oc = report["openssl_checks"]
    assert isinstance(oc, dict)
    print()
    if oc.get("available"):
        print(f"OpenSSL Cross-Check ({oc['openssl_version']}):")
        print(
            f"  x509 exit={oc['x509_exit_code']}, CA:FALSE={oc['x509_ca_false']}, "
            f"fp_match={oc['x509_fingerprint_matches']}"
        )
        print(
            f"  cms_intact_exit={oc['cms_intact_exit_code']}, "
            f"cms_tampered_exit={oc['cms_tampered_exit_code']}"
        )
    else:
        print("OpenSSL Cross-Check: skipped (openssl binary not found)")

    pc = report["pdfsig_checks"]
    assert isinstance(pc, dict)
    print()
    if pc.get("available"):
        print(f"Poppler pdfsig Third-Party Check ({pc['pdfsig_version']}):")
        print(
            f"  intact_exit={pc['intact_nocert_exit_code']}, valid={pc['intact_signature_valid']}, "
            f"total_doc={pc['intact_total_document']}, cert_issuer_unknown={pc['intact_cert_issuer_unknown']}"
        )
        print(
            f"  modified_exit={pc['modified_nocert_exit_code']}, digest_mismatch={pc['modified_digest_mismatch']}, "
            f"unsigned_exit={pc['unsigned_nocert_exit_code']}, no_sig={pc['unsigned_no_signatures']}"
        )
    else:
        print("Poppler pdfsig Third-Party Check: skipped (pdfsig binary not found)")

    if report.get("acrobat_export"):
        print()
        print("Exported Acrobat Specimen Bundle:")
        for key, path in report["acrobat_export"].items():
            print(f"  {key}: {path}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark SecureBox A2/A3 crypto primitives cleanly.")
    parser.add_argument("--samples", type=int, default=5, help="Measured samples per operation (1..20, default: 5).")
    parser.add_argument("--export-acrobat-dir", type=Path, default=None, help="Optional directory to export unsigned/intact/modified PDF specimens and signer cert for Acrobat Reader check.")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output instead of text table.")
    args = parser.parse_args(argv)

    if not 1 <= args.samples <= 20:
        parser.error("--samples must be between 1 and 20")

    report = run_benchmark(samples=args.samples, export_acrobat_dir=args.export_acrobat_dir)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_human_report(report)

    dp = report["digest_preservation"]
    oc = report["openssl_checks"]
    pc = report["pdfsig_checks"]
    ok = bool(dp["exact_signed_bytes_preserved"]) and dp["shared_verification_status"] == "valid"
    if oc.get("available"):
        ok = ok and (
            oc["x509_exit_code"] == 0
            and oc["x509_ca_false"] is True
            and oc["x509_fingerprint_matches"] is True
            and oc["cms_intact_exit_code"] == 0
            and oc["cms_tampered_exit_code"] != 0
        )
    if pc.get("available"):
        ok = ok and (
            pc["intact_nocert_exit_code"] == 0
            and pc["intact_signature_valid"] is True
            and pc["intact_total_document"] is True
            and pc["intact_cert_issuer_unknown"] is True
            and pc["modified_nocert_exit_code"] != 0
            and pc["modified_digest_mismatch"] is True
            and pc["unsigned_nocert_exit_code"] != 0
            and pc["unsigned_no_signatures"] is True
        )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
