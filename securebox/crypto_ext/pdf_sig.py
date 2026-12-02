"""Embedded PDF incremental-update signing (/adbe.pkcs7.detached) and verification."""

from __future__ import annotations

import hashlib
import hmac
import io
import re
import struct
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from pypdf import PdfReader
from pypdf.generic import (
    ArrayObject,
    ByteStringObject,
    DictionaryObject,
    IndirectObject,
    NameObject,
    NumberObject,
    TextStringObject,
)

from .asn1 import parse_der_node
from .cms import build_detached_cms, verify_detached_cms
from .contexts import PdfVerificationReport, SignerReport
from .errors import MalformedPdfError, PdfSigningError, PdfSizeLimitError, UnsupportedPdfError
from .keys import extract_x509_info

MAX_SOURCE_PDF_BYTES = 10 * 1024 * 1024
MAX_VERIFY_PDF_BYTES = 11 * 1024 * 1024
RESERVED_CMS_BYTES = 8192
MAX_REASON_LENGTH = 200
SUBFILTER_DETACHED = "/adbe.pkcs7.detached"
_HEX_RE = re.compile(rb"^[0-9A-Fa-f]+$")
_STARTXREF_RE = re.compile(rb"startxref\s+(\d+)\s+%%EOF\s*\Z", re.DOTALL)

SignerLookup = Callable[[str], tuple[str, str]]


@dataclass(frozen=True)
class PdfSignResult:
    signed_pdf_bytes: bytes
    signed_file_sha256: str
    byte_range_digest: str
    certificate_fingerprint: str
    signing_time: str
    size_bytes: int

    def __repr__(self) -> str:
        return (
            f"PdfSignResult(size_bytes={self.size_bytes}, "
            f"signed_file_sha256={self.signed_file_sha256!r}, "
            f"certificate_fingerprint={self.certificate_fingerprint!r})"
        )


def _escape_pdf_literal(text: str) -> bytes:
    cleaned = "".join(ch for ch in text if 0x20 <= ord(ch) <= 0x7E)
    escaped = cleaned.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    return escaped.encode("ascii")


def _pdf_date_literal(dt: datetime) -> bytes:
    utc = dt.astimezone(timezone.utc)
    return utc.strftime("D:%Y%m%d%H%M%S+00'00'").encode("ascii")


def _parse_pdf_date(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if raw.startswith("D:"):
        raw = raw[2:]
    match = re.match(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(Z|\+00'00'|-00'00')?$", raw)
    if not match:
        return None
    try:
        dt = datetime(
            int(match.group(1)),
            int(match.group(2)),
            int(match.group(3)),
            int(match.group(4)),
            int(match.group(5)),
            int(match.group(6)),
            tzinfo=timezone.utc,
        )
    except ValueError:
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _find_last_startxref(pdf_bytes: bytes) -> int:
    tail = pdf_bytes[-4096:] if len(pdf_bytes) > 4096 else pdf_bytes
    match = _STARTXREF_RE.search(tail)
    if not match:
        raise MalformedPdfError("PDF is missing a valid startxref/EOF trailer.")
    offset = int(match.group(1))
    if not 0 < offset < len(pdf_bytes):
        raise MalformedPdfError("PDF startxref offset is out of bounds.")
    return offset


def _validate_pdf_container(pdf_bytes: bytes, *, max_bytes: int) -> PdfReader:
    if not isinstance(pdf_bytes, (bytes, bytearray)):
        raise MalformedPdfError("PDF input must be bytes.")
    if len(pdf_bytes) > max_bytes:
        raise PdfSizeLimitError("PDF exceeds maximum supported size.")
    if len(pdf_bytes) < 16 or not pdf_bytes.startswith(b"%PDF-") or b"%%EOF" not in pdf_bytes[-4096:]:
        raise MalformedPdfError("Input is not a valid PDF container.")
    try:
        return PdfReader(io.BytesIO(pdf_bytes), strict=False)
    except Exception as exc:
        raise MalformedPdfError("PDF structure could not be parsed.") from exc


def _collect_sig_fields(reader: PdfReader) -> list[DictionaryObject]:
    collected: list[DictionaryObject] = []
    seen_refs: set[tuple[int, int]] = set()
    seen_ids: set[int] = set()

    def _visit_field(node: object, depth: int) -> None:
        if depth > 16:
            return
        if isinstance(node, IndirectObject):
            ref = (node.idnum, node.generation)
            if ref in seen_refs:
                return
            seen_refs.add(ref)
            obj = node.get_object()
        else:
            obj = node
        if not isinstance(obj, DictionaryObject):
            return
        if id(obj) in seen_ids:
            return
        seen_ids.add(id(obj))

        ft = dict.get(obj, "/FT")
        if hasattr(ft, "get_object"):
            ft = ft.get_object()
        if str(ft) == "/Sig":
            if "/V" in obj and dict.get(obj, "/V") is not None:
                collected.append(obj)
        kids = dict.get(obj, "/Kids")
        if kids is not None:
            if hasattr(kids, "get_object"):
                kids = kids.get_object()
            if isinstance(kids, ArrayObject):
                for kid in kids:
                    _visit_field(kid, depth + 1)

    acroform = reader.trailer["/Root"].get_object().get("/AcroForm")
    if acroform is not None:
        if hasattr(acroform, "get_object"):
            acroform = acroform.get_object()
        if isinstance(acroform, DictionaryObject):
            fields = acroform.get("/Fields")
            if isinstance(fields, ArrayObject):
                for field in fields:
                    _visit_field(field, 0)

    for page in reader.pages:
        annots = page.get("/Annots")
        if isinstance(annots, ArrayObject):
            for annot in annots:
                _visit_field(annot, 0)

    return collected


def _has_orphan_sig_object(reader: PdfReader) -> bool:
    for table in reader.xref.values():
        for obj_num in table:
            try:
                obj = reader.get_object(IndirectObject(obj_num, 0, reader))
            except Exception:
                continue
            if isinstance(obj, DictionaryObject):
                if str(obj.get("/Type", "")) == "/Sig" and ("/ByteRange" in obj or "/Contents" in obj):
                    return True
    return False


def _serialize_pdf_object(obj: object) -> bytes:
    buf = io.BytesIO()
    obj.write_to_stream(buf)
    return buf.getvalue()


def _max_object_number(reader: PdfReader) -> int:
    highest = int(reader.trailer.get("/Size", 1)) - 1
    for table in reader.xref.values():
        if table:
            highest = max(highest, max(table.keys()))
    for table in getattr(reader, "xref_objStm", {}).values():
        if table:
            highest = max(highest, max(table.keys()))
    return highest


def _build_classic_xref_and_trailer(
    *,
    entries: list[tuple[int, int]],
    total_size: int,
    prev_xref: int,
    root_ref: IndirectObject,
    info_ref: IndirectObject | None,
    doc_id: ArrayObject | None,
    xref_offset: int,
) -> bytes:
    out = bytearray(b"xref\n")
    for obj_num, offset in sorted(entries):
        out.extend(f"{obj_num} 1\n{offset:010d} 00000 n \n".encode("ascii"))
    trailer = DictionaryObject(
        {
            NameObject("/Size"): NumberObject(total_size),
            NameObject("/Prev"): NumberObject(prev_xref),
            NameObject("/Root"): IndirectObject(root_ref.idnum, root_ref.generation, root_ref.pdf),
        }
    )
    if info_ref is not None:
        trailer[NameObject("/Info")] = IndirectObject(info_ref.idnum, info_ref.generation, info_ref.pdf)
    if doc_id is not None:
        trailer[NameObject("/ID")] = doc_id
    out.extend(b"trailer\n")
    out.extend(_serialize_pdf_object(trailer))
    out.extend(f"\nstartxref\n{xref_offset}\n%%EOF\n".encode("ascii"))
    return bytes(out)


def _build_xref_stream(
    *,
    entries: list[tuple[int, int]],
    xref_obj_num: int,
    xref_offset: int,
    total_size: int,
    prev_xref: int,
    root_ref: IndirectObject,
    info_ref: IndirectObject | None,
    doc_id: ArrayObject | None,
) -> bytes:
    all_entries = sorted([*entries, (xref_obj_num, xref_offset)])
    index_arr = ArrayObject()
    stream_bytes = bytearray()
    for obj_num, offset in all_entries:
        index_arr.append(NumberObject(obj_num))
        index_arr.append(NumberObject(1))
        stream_bytes.extend(struct.pack(">BQH", 1, offset, 0))

    xref_dict = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/XRef"),
            NameObject("/Size"): NumberObject(total_size),
            NameObject("/Prev"): NumberObject(prev_xref),
            NameObject("/Root"): IndirectObject(root_ref.idnum, root_ref.generation, root_ref.pdf),
            NameObject("/W"): ArrayObject([NumberObject(1), NumberObject(8), NumberObject(2)]),
            NameObject("/Index"): index_arr,
            NameObject("/Length"): NumberObject(len(stream_bytes)),
        }
    )
    if info_ref is not None:
        xref_dict[NameObject("/Info")] = IndirectObject(info_ref.idnum, info_ref.generation, info_ref.pdf)
    if doc_id is not None:
        xref_dict[NameObject("/ID")] = doc_id

    out = bytearray()
    out.extend(f"{xref_obj_num} 0 obj\n".encode("ascii"))
    out.extend(_serialize_pdf_object(xref_dict))
    out.extend(b"\nstream\n")
    out.extend(stream_bytes)
    out.extend(b"\nendstream\nendobj\n")
    out.extend(f"startxref\n{xref_offset}\n%%EOF\n".encode("ascii"))
    return bytes(out)


def sign_pdf(
    pdf_bytes: bytes,
    private_key_der: bytes,
    certificate_der: bytes,
    *,
    reason: str | None = None,
    signing_time: datetime | None = None,
) -> PdfSignResult:
    """Embed a single detached CMS RSA-SHA256 signature via incremental PDF update and self-verify it."""
    reader = _validate_pdf_container(pdf_bytes, max_bytes=MAX_SOURCE_PDF_BYTES)
    if reader.is_encrypted:
        raise UnsupportedPdfError("Encrypted PDFs cannot be signed.")
    if len(reader.pages) < 1:
        raise MalformedPdfError("PDF contains no pages.")
    if _collect_sig_fields(reader) or _has_orphan_sig_object(reader):
        raise PdfSigningError("PDF already contains a signature.")

    clean_reason = None
    if reason is not None:
        if not isinstance(reason, str):
            raise PdfSigningError("Signature reason must be text.")
        stripped = "".join(ch for ch in reason.strip() if 0x20 <= ord(ch) <= 0x7E)[:MAX_REASON_LENGTH]
        if stripped:
            clean_reason = stripped

    try:
        cert_info = extract_x509_info(certificate_der)
    except Exception as exc:
        raise PdfSigningError("Signing certificate is invalid.") from exc
    signer_name = str(cert_info.get("subject_cn") or "SecureBox Signer")

    prev_xref = _find_last_startxref(pdf_bytes)
    uses_xref_stream = (
        str(reader.trailer.get("/Type", "")) == "/XRef"
        or not pdf_bytes[prev_xref:].lstrip().startswith(b"xref")
    )

    root_ref = dict.__getitem__(reader.trailer, "/Root")
    info_ref = dict.get(reader.trailer, "/Info") if isinstance(dict.get(reader.trailer, "/Info"), IndirectObject) else None
    raw_id = dict.get(reader.trailer, "/ID")
    if hasattr(raw_id, "get_object"):
        raw_id = raw_id.get_object()
    doc_id = raw_id if isinstance(raw_id, ArrayObject) and len(raw_id) == 2 else None
    page0_ref = reader.pages[0].indirect_reference
    if not isinstance(root_ref, IndirectObject) or page0_ref is None:
        raise MalformedPdfError("PDF catalog or first page reference is missing.")

    next_obj = _max_object_number(reader) + 1
    sig_obj_num = next_obj
    widget_obj_num = next_obj + 1
    xref_obj_num = next_obj + 2
    total_size = xref_obj_num + 1 if uses_xref_stream else next_obj + 2

    ts = (signing_time or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)

    # Preserve original PDF bytes byte-for-byte as revision 1.
    buf = bytearray(pdf_bytes)
    if not buf.endswith(b"\n"):
        buf.extend(b"\n")

    # 1. Signature value object with fixed-width /ByteRange and /Contents placeholders.
    sig_offset = len(buf)
    br_placeholder = b"[0 0000000000 0000000000 0000000000]"
    contents_placeholder = b"<" + (b"00" * RESERVED_CMS_BYTES) + b">"
    reason_line = b"/Reason (" + _escape_pdf_literal(clean_reason) + b")\n" if clean_reason else b""

    sig_prefix = (
        f"{sig_obj_num} 0 obj\n<<\n"
        f"/Type /Sig\n"
        f"/Filter /Adobe.PPKLite\n"
        f"/SubFilter {SUBFILTER_DETACHED}\n"
        f"/Name ("
    ).encode("ascii") + _escape_pdf_literal(signer_name) + (
        b")\n/M (" + _pdf_date_literal(ts) + b")\n" + reason_line + b"/ByteRange "
    )
    buf.extend(sig_prefix)
    br_pos = len(buf)
    buf.extend(br_placeholder)
    buf.extend(b"\n/Contents ")
    contents_start = len(buf)
    buf.extend(contents_placeholder)
    contents_end = len(buf)
    buf.extend(b"\n>>\nendobj\n")

    # 2. Signature widget annotation object.
    widget_offset = len(buf)
    widget_dict = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Annot"),
            NameObject("/Subtype"): NameObject("/Widget"),
            NameObject("/FT"): NameObject("/Sig"),
            NameObject("/T"): TextStringObject("SecureBoxSignature1"),
            NameObject("/V"): IndirectObject(sig_obj_num, 0, reader),
            NameObject("/P"): IndirectObject(page0_ref.idnum, page0_ref.generation, reader),
            NameObject("/Rect"): ArrayObject([NumberObject(0), NumberObject(0), NumberObject(0), NumberObject(0)]),
            NameObject("/F"): NumberObject(132),
        }
    )
    buf.extend(f"{widget_obj_num} 0 obj\n".encode("ascii"))
    buf.extend(_serialize_pdf_object(widget_dict))
    buf.extend(b"\nendobj\n")

    # 3. Updated Page 1 object preserving all existing entries and appending our widget reference.
    page_orig = page0_ref.get_object()
    page_updated = DictionaryObject({k: v for k, v in dict.items(page_orig)})
    annots_val = dict.get(page_orig, "/Annots")
    if hasattr(annots_val, "get_object"):
        annots_val = annots_val.get_object()
    annots_list = list(annots_val) if isinstance(annots_val, ArrayObject) else []
    annots_list.append(IndirectObject(widget_obj_num, 0, reader))
    page_updated[NameObject("/Annots")] = ArrayObject(annots_list)
    page_offset = len(buf)
    buf.extend(f"{page0_ref.idnum} {page0_ref.generation} obj\n".encode("ascii"))
    buf.extend(_serialize_pdf_object(page_updated))
    buf.extend(b"\nendobj\n")

    # 4. Updated Catalog (/Root) adding /AcroForm /Fields and /SigFlags 3.
    root_orig = root_ref.get_object()
    root_updated = DictionaryObject({k: v for k, v in dict.items(root_orig)})
    existing_acro = dict.get(root_orig, "/AcroForm")
    if hasattr(existing_acro, "get_object"):
        existing_acro = existing_acro.get_object()
    if isinstance(existing_acro, DictionaryObject):
        acro_updated = DictionaryObject({k: v for k, v in dict.items(existing_acro)})
        fields_val = dict.get(existing_acro, "/Fields")
        if hasattr(fields_val, "get_object"):
            fields_val = fields_val.get_object()
        fields_list = list(fields_val) if isinstance(fields_val, ArrayObject) else []
    else:
        acro_updated = DictionaryObject()
        fields_list = []
    fields_list.append(IndirectObject(widget_obj_num, 0, reader))
    acro_updated[NameObject("/Fields")] = ArrayObject(fields_list)
    acro_updated[NameObject("/SigFlags")] = NumberObject(3)
    root_updated[NameObject("/AcroForm")] = acro_updated
    root_offset = len(buf)
    buf.extend(f"{root_ref.idnum} {root_ref.generation} obj\n".encode("ascii"))
    buf.extend(_serialize_pdf_object(root_updated))
    buf.extend(b"\nendobj\n")

    # 5. Append xref/trailer matching original PDF's xref type.
    xref_offset = len(buf)
    entries = [
        (sig_obj_num, sig_offset),
        (widget_obj_num, widget_offset),
        (page0_ref.idnum, page_offset),
        (root_ref.idnum, root_offset),
    ]
    if uses_xref_stream:
        buf.extend(
            _build_xref_stream(
                entries=entries,
                xref_obj_num=xref_obj_num,
                xref_offset=xref_offset,
                total_size=total_size,
                prev_xref=prev_xref,
                root_ref=root_ref,
                info_ref=info_ref,
                doc_id=doc_id,
            )
        )
    else:
        buf.extend(
            _build_classic_xref_and_trailer(
                entries=entries,
                total_size=total_size,
                prev_xref=prev_xref,
                root_ref=root_ref,
                info_ref=info_ref,
                doc_id=doc_id,
                xref_offset=xref_offset,
            )
        )

    total_len = len(buf)
    if total_len > MAX_VERIFY_PDF_BYTES:
        raise PdfSizeLimitError("Signed PDF exceeds maximum supported size.")

    # 6. Patch exact fixed-width /ByteRange in place without shifting any offset.
    br_formatted = f"[0 {contents_start} {contents_end} {total_len - contents_end}".encode("ascii")
    padded_br = br_formatted + b" " * (len(br_placeholder) - len(br_formatted) - 1) + b"]"
    if len(padded_br) != len(br_placeholder):
        raise PdfSigningError("Could not fit ByteRange into reserved placeholder.")
    buf[br_pos : br_pos + len(br_placeholder)] = padded_br

    # 7. Compute SHA-256 over the two covered byte ranges and embed DER CMS into /Contents.
    ranged_digest = hashlib.sha256(bytes(buf[:contents_start]) + bytes(buf[contents_end:])).digest()
    cms_der = build_detached_cms(
        ranged_digest,
        private_key_der,
        certificate_der,
        signing_time=ts,
    )
    if len(cms_der) > RESERVED_CMS_BYTES:
        raise PdfSigningError("CMS signature exceeded reserved PDF /Contents capacity.")

    hex_cms = cms_der.hex().upper().encode("ascii")
    padded_hex = hex_cms + b"0" * (2 * RESERVED_CMS_BYTES - len(hex_cms))
    buf[contents_start + 1 : contents_end - 1] = padded_hex

    signed_bytes = bytes(buf)

    # 8. Mandatory self-verification before returning signed bytes to caller.
    verification = verify_pdf(signed_bytes)
    if (
        verification.status != "valid"
        or verification.digest_match is not True
        or verification.cryptographic_signature_valid is not True
        or verification.covers_entire_document is not True
        or verification.signer is None
        or verification.signer.certificate_fingerprint != cert_info["fingerprint_sha256"]
    ):
        raise PdfSigningError("Signed PDF failed internal self-verification.")

    return PdfSignResult(
        signed_pdf_bytes=signed_bytes,
        signed_file_sha256=hashlib.sha256(signed_bytes).hexdigest(),
        byte_range_digest=ranged_digest.hex(),
        certificate_fingerprint=str(cert_info["fingerprint_sha256"]),
        signing_time=ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        size_bytes=len(signed_bytes),
    )


def verify_pdf(
    pdf_bytes: bytes,
    *,
    lookup_signer: SignerLookup | None = None,
) -> PdfVerificationReport:
    """Verify embedded PDF CMS signature structure, coverage, digest, and RSA signature."""
    reader = _validate_pdf_container(pdf_bytes, max_bytes=MAX_VERIFY_PDF_BYTES)
    if reader.is_encrypted:
        return PdfVerificationReport("unsupported", None, None, None, None, None, False)

    sig_fields = _collect_sig_fields(reader)
    if not sig_fields:
        if _has_orphan_sig_object(reader):
            return PdfVerificationReport("invalid", False, False, False, None, None, False)
        return PdfVerificationReport("unsigned", None, None, None, None, None, False)
    if len(sig_fields) > 1:
        return PdfVerificationReport("unsupported", None, None, None, None, None, False)

    sig_val = sig_fields[0].get("/V")
    if hasattr(sig_val, "get_object"):
        sig_val = sig_val.get_object()
    if not isinstance(sig_val, DictionaryObject):
        return PdfVerificationReport("invalid", False, False, False, None, None, False)

    subfilter = sig_val.get("/SubFilter")
    if subfilter is None:
        return PdfVerificationReport("invalid", False, False, False, None, None, False)
    if str(subfilter) != SUBFILTER_DETACHED:
        return PdfVerificationReport("unsupported", None, None, None, None, None, False)

    byte_range_obj = sig_val.get("/ByteRange")
    if not isinstance(byte_range_obj, ArrayObject) or len(byte_range_obj) != 4:
        return PdfVerificationReport("invalid", False, False, False, None, None, False)
    try:
        off0, len0, off1, len1 = (int(item) for item in byte_range_obj)
    except Exception:
        return PdfVerificationReport("invalid", False, False, False, None, None, False)

    total_len = len(pdf_bytes)
    if off0 != 0 or len0 <= 0 or off1 <= len0 + 2 or len1 <= 0 or off1 + len1 > total_len:
        return PdfVerificationReport("invalid", False, False, False, None, None, False)

    covers_entire_document = (off1 + len1) == total_len

    gap = pdf_bytes[len0:off1]
    if not gap.startswith(b"<") or not gap.endswith(b">"):
        return PdfVerificationReport("invalid", False, False, covers_entire_document, None, None, False)
    hex_body = gap[1:-1]
    if not hex_body or len(hex_body) % 2 != 0 or not _HEX_RE.fullmatch(hex_body):
        return PdfVerificationReport("invalid", False, False, covers_entire_document, None, None, False)

    gap_bytes = bytes.fromhex(hex_body.decode("ascii"))
    raw_contents = sig_val.get("/Contents")
    if not isinstance(raw_contents, (bytes, ByteStringObject)):
        return PdfVerificationReport("invalid", False, False, covers_entire_document, None, None, False)
    if not hmac.compare_digest(gap_bytes, bytes(raw_contents)):
        return PdfVerificationReport("invalid", False, False, covers_entire_document, None, None, False)

    try:
        cms_node, cms_end = parse_der_node(gap_bytes, 0)
    except ValueError:
        return PdfVerificationReport("invalid", False, False, covers_entire_document, None, None, False)

    if any(byte != 0 for byte in gap_bytes[cms_end:]):
        return PdfVerificationReport("invalid", False, False, covers_entire_document, None, None, False)

    computed_digest = hashlib.sha256(pdf_bytes[0:len0] + pdf_bytes[off1 : off1 + len1]).digest()
    try:
        cms_result = verify_detached_cms(cms_node.raw, computed_digest)
    except UnsupportedPdfError:
        return PdfVerificationReport("unsupported", None, None, None, None, None, False)
    except Exception:
        return PdfVerificationReport("invalid", False, False, covers_entire_document, None, None, False)

    cert_fp = str(cms_result.certificate_info["fingerprint_sha256"])
    claimed_name = cms_result.certificate_info.get("subject_cn")
    if not isinstance(claimed_name, str) or not claimed_name:
        pdf_name = sig_val.get("/Name")
        claimed_name = str(pdf_name) if isinstance(pdf_name, str) and pdf_name else None

    claimed_time = cms_result.claimed_signing_time or _parse_pdf_date(sig_val.get("/M"))
    identity_status, key_status = lookup_signer(cert_fp) if lookup_signer is not None else ("untrusted", "unknown")

    signer_report = SignerReport(
        certificate_fingerprint=cert_fp,
        claimed_name=claimed_name,
        identity_status=identity_status,
        key_status=key_status,
    )

    if not cms_result.cryptographic_signature_valid:
        status = "invalid"
    elif not cms_result.digest_match or not covers_entire_document:
        status = "modified"
    else:
        status = "valid"

    return PdfVerificationReport(
        status=status,
        digest_match=cms_result.digest_match,
        cryptographic_signature_valid=cms_result.cryptographic_signature_valid,
        covers_entire_document=covers_entire_document,
        signer=signer_report,
        claimed_signing_time=claimed_time,
        trusted_timestamp=False,
    )
