# SecureBox A2 & A3 Cryptographic Contract & Evidence Handoff

**Owner:** Crypto  
**Scope:** Assignments 2 (Controlled Cross-User Data Sharing) and 3 (Embedded PDF Signing & Integrity Verification)  
**Module:** `securebox.crypto_ext` (strictly DB-free, HTTP-free, bytes-in / dataclasses-and-typed-errors-out)

---

## 1. Adapter Boundary & Public Import Surface

`securebox.crypto_ext` (`errors.py`, `contexts.py`, `keys.py`, `sharing.py`, `asn1.py`, `rsa_sig.py`, `cms.py`, `pdf_sig.py`, `fixtures.py`) has **no dependencies** on `sqlalchemy`, `fastapi`, `starlette`, `securebox.models`, `securebox.database`, or `securebox.api`, and uses **no external signature or PDF-signing libraries** (`Crypto.Signature`, `Cryptodome.Signature`, `cryptography`, `pyhanko`, `endesive`, `asn1crypto`, `oscrypto`, `OpenSSL`, `ssl`) — both boundaries are enforced via AST tests in `tests/test_crypto_ext.py`. Backend callers pass bytes + immutable context dataclasses (`UserKeyContext`, `GrantContext`, `SignedArtifactContext`) and receive typed dataclasses or `CryptoExtError` subclasses.

```python
from securebox.crypto_ext import (
    # Constants
    ENCRYPTION_ALGORITHM,        # "RSA-OAEP-SHA256"
    SIGNING_ALGORITHM,           # "RSASSA-PKCS1-v1_5-SHA256"
    KEY_KEK_VERSION,             # "KEY_KEK_V1"
    RSA_KEY_BITS,                # 2048
    GRANT_KEY_BYTES,             # 32
    MAX_SBKEY_PACKAGE_BYTES,     # 16384 (16 KiB)
    MAX_SOURCE_PDF_BYTES,        # 10485760 (10 MiB)
    MAX_VERIFY_PDF_BYTES,        # 11534336 (11 MiB)
    SBKEY_VERSION,               # 1
    SBKEY_ALGORITHM,             # "RSA-OAEP-SHA256"
    SBKEY_FIELDS,
    # Contexts & Reports
    UserKeyContext,
    GrantContext,
    SignedArtifactContext,
    SignerReport,
    PdfVerificationReport,
    SignerLookup,                # Callable[[str], tuple[str, str]]
    # Keys & At-Rest Wrapping (KEY_KEK_V1)
    GeneratedKeyPair,
    generate_user_keypair,
    extract_x509_info,
    seal_private_key,
    open_private_key,
    # Grant Sealing, .sbkey Packaging & Storage Wrapping
    GrantSealResult,
    seal_grant_content,
    open_grant_content,
    unwrap_and_verify_sbkey,
    parse_sbkey_package,
    build_sbkey_package,
    serialize_sbkey_package,
    seal_grant_key_at_rest,
    open_grant_key_at_rest,
    seal_signed_artifact,
    open_signed_artifact,
    # Own RFC 8017 RSASSA-PKCS1-v1_5 Primitives & Embedded PDF Signing / Verification
    emsa_pkcs1_v1_5_encode_sha256,
    rsassa_pkcs1_v1_5_sign_sha256,
    rsassa_pkcs1_v1_5_verify_sha256,
    PdfSignResult,
    sign_pdf,
    verify_pdf,
    # Ephemeral Positive/Negative Fixtures
    A2FixtureBundle,
    A3FixtureBundle,
    build_a2_fixtures,
    build_a3_fixtures,
    # Typed Errors
    CryptoExtError,
    KeyGenerationError,
    KeyWrapError,
    InvalidPackageError,
    ContentAuthenticationError,
    PdfSigningError,
    MalformedPdfError,
    PdfSizeLimitError,
    UnsupportedPdfError,
)
```

---

## 2. Error-to-HTTP Status Mapping Contract

All exceptions inherit from `CryptoExtError` with a stable `.code` attribute and user-safe message (never containing key bytes, `.sbkey` secrets, or PDF plaintext):

| Exception Class | `.code` | Recommended HTTP Status | When Raised |
| --- | --- | --- | --- |
| `InvalidPackageError` | `"invalid_package"` | `422 Unprocessable Entity` | `.sbkey` JSON invalid, > 16 KiB, URL-safe base64, extra/missing fields, wrong recipient key, wrong OAEP context label, corrupted RSA block, or unwrapped key mismatch against grant key |
| `MalformedPdfError` | `"invalid_file"` | `422 Unprocessable Entity` | Empty bytes, missing `%PDF-` header, missing/invalid `startxref`/`%%EOF`, corrupted PDF structure |
| `PdfSizeLimitError` | `"file_too_large"` | `413 Payload Too Large` | Input PDF exceeds `10 MiB` (`sign_pdf`) or `11 MiB` (`verify_pdf` / post-sign size) |
| `UnsupportedPdfError` | `"unsupported_pdf"` | `415 Unsupported Media Type` | `sign_pdf` called on password-encrypted PDF |
| `PdfSigningError` | `"pdf_signing_failed"` | `422 Unprocessable Entity` / `500` | PDF already contains a signature, non-string `/Reason` (valid strings are ASCII-sanitized and truncated to 200 chars), key/certificate mismatch, CMS slot overflow, or mandatory post-sign self-verification failure |
| `ContentAuthenticationError` | `"content_authentication_failed"` | `500 Internal Server Error` | Grant AES-256-GCM tag failure, malformed envelope layout, or wrong `GrantContext` AAD |
| `KeyWrapError` | `"key_wrap_failed"` | `500` / `503` (missing `KEY_KEK_V1`) | Wrapping/unwrapping private keys or grant keys under `KEY_KEK_V1` fails |
| `KeyGenerationError` | `"key_generation_failed"` | `500 Internal Server Error` | Invalid key purpose (`"encryption"` \| `"signing"`), validity, or keypair generation error |

> Note: Encrypted PDFs, multi-signature PDFs, and non-`/adbe.pkcs7.detached` SubFilters passed to `verify_pdf` do **not** raise; they return `PdfVerificationReport(status="unsupported", ...)` so the Frontend renders the structured report panel cleanly.

---

## 3. Domain Separation & Wrapping Keys

Identifier fields inside contexts (`owner_id`, `requester_id`, `grant_id`, `publication_id`, `recipient_key_id`, `key_id`, `item_id`, `signature_id`, `signing_key_id`) must be 1–128 printable ASCII non-whitespace characters excluding `:` (`0x21..0x7E`), and `publication_version` must be a positive `int`.

| Purpose | Wrapping Key / Primitive | Domain-Separated AAD / OAEP Label |
| --- | --- | --- |
| User private keys at rest | `KEY_KEK_V1` (`seal_payload` / `open_payload`) | `securebox:user-key:v1:{purpose}:{owner_id}:{key_id}:schema1` |
| Grant symmetric key at rest | `KEY_KEK_V1` (`seal_payload` / `open_payload`) | `securebox:grant-key:v1:{owner_id}:{requester_id}:{grant_id}:{recipient_key_id}:{publication_id}:v{publication_version}:schema1` |
| Out-of-band `.sbkey` delivery | Recipient RSA-2048 OAEP-SHA256 (MGF1-SHA256) | OAEP Label: `securebox:sbkey:v1:{grant_id}:{publication_id}:v{publication_version}:{recipient_key_id}` |
| Grant-specific content (`A2`) | 32-byte grant key via AES-256-GCM (96-bit IV, 128-bit tag) | `securebox:grant-content:v1:{grant_id}:{publication_id}:v{publication_version}:{recipient_key_id}:schema1` |
| Signed PDF copy at rest (`A3`) | `KEK_V1` (`seal_payload` / `open_payload`) | `securebox:signed-pdf:v1:{owner_id}:{item_id}:{signature_id}:{signing_key_id}:schema1` |

**Ciphertext layouts:**
- `seal_grant_content` emits `iv (12 B) || ciphertext || gcm_tag (16 B)` and never returns plaintext before tag verification succeeds.
- `KEY_KEK_V1` functions (`seal_private_key`, `seal_grant_key_at_rest`) delegate to `securebox.envelope.seal_payload` / `open_payload` and tag outputs with `KEY_KEK_V1`. Backend should configure a separate 32-byte `KEY_KEK_V1` secret distinct from Assignment 1's `KEK_V1`.

---

## 4. `.sbkey` Package Contract (Assignment 2)

- **Format:** UTF-8 JSON object (`<= 16384` bytes), strict JSON (rejects `NaN`/`Infinity`).
- **Required fields (exact set, no extras):**
  - `version`: integer `1`
  - `grant_id`: string matching active grant
  - `publication_id`: string matching publication
  - `publication_version`: positive integer matching active publication version
  - `recipient_key_id`: string matching requester's target encryption key ID
  - `algorithm`: `"RSA-OAEP-SHA256"`
  - `encrypted_key`: strict **standard** Base64 string (`[A-Za-z0-9+/=]` with canonical padding) decoding to exactly `256` bytes (RSA-2048 ciphertext). URL-safe `-`/`_` characters, missing padding, or trailing whitespace are rejected with `InvalidPackageError`.

### Synthetic Example (redacted placeholder ciphertext)

```json
{
  "algorithm": "RSA-OAEP-SHA256",
  "encrypted_key": "<344-char standard base64 of 256-byte RSA-OAEP-SHA256 ciphertext>",
  "grant_id": "grant-fixture-001",
  "publication_id": "pub-fixture-001",
  "publication_version": 1,
  "recipient_key_id": "ekey-budi-001",
  "version": 1
}
```

### Key Generation & Fingerprints

- **Encryption keys (`purpose="encryption"`):** RSA-2048 (`RSA-OAEP-SHA256`), `certificate_der=None`. Fingerprint = lowercase SHA-256 hex of SubjectPublicKeyInfo (SPKI) DER.
- **Signing keys (`purpose="signing"`):** RSA-2048 (`RSASSA-PKCS1-v1_5-SHA256`) + self-signed X.509 v3 certificate (`CA:FALSE` critical, `KeyUsage: digitalSignature` critical, Subject/Issuer CN & O sanitized without private profile fields, 365-day default validity). Fingerprint = lowercase SHA-256 hex of certificate DER.

---

## 5. PDF Signing & Verification Contract (Assignment 3)

- **Own RFC 8017 signing/verification core (`rsa_sig.py`):** Asymmetric signature generation and verification for both self-signed X.509 certificates and CMS `SignerInfo` are implemented in-house from modular RSA primitives (`pow`, multiplicative base blinding + CRT `RSASP1` with Bellcore fault verification `pow(s, e, n) == m`, DER `DigestInfo` for SHA-256, and constant-time full-block `hmac.compare_digest` `RSAVP1` defeating Bleichenbacher's `e=3` partial-padding forgery), without calling `Crypto.Signature` or third-party signing libraries.
- **Signing profile:** Single incremental PDF revision appending `/FT /Sig` AcroForm field + `/Type /Sig` value dictionary with `/Filter /Adobe.PPKLite`, `/SubFilter /adbe.pkcs7.detached`, finalized `[0 len0 off1 len1]` `/ByteRange`, reserved `/Contents` hex slot (`RESERVED_CMS_BYTES = 8192` bytes / `16384` hex digits), and RFC 5652 detached CMS `SignedData` (`SHA-256` digest OID `2.16.840.1.101.3.4.2.1` + `RSASSA-PKCS1-v1_5`).
- **Containers supported:** Classic `xref` tables and PDF 1.5 `/Type /XRef` streams, preserving original `/Root`, `/Info`, and `/ID` trailer entries in the appended update.
- **Mandatory self-check:** `sign_pdf` calls `verify_pdf` on the assembled signed bytes and verifies `status == "valid"`, `digest_match is True`, `cryptographic_signature_valid is True`, `covers_entire_document is True`, and matching signer fingerprint before returning `PdfSignResult`.

### `lookup_signer` Backend Callback Contract

```python
def lookup_signer(certificate_fingerprint: str) -> tuple[str, str]:
    """
    Map SHA-256 hex certificate fingerprint -> (identity_status, key_status)
    identity_status in {"known_securebox_key", "untrusted", "unknown"}
    key_status examples: "active", "revoked", "expired", "unknown"
    """
```

### `PdfVerificationReport` Schema & Representative Outcomes

All reports serialize via `.to_dict()` to:

```json
{
  "status": "valid | modified | invalid | unsigned | unsupported",
  "digest_match": true,
  "cryptographic_signature_valid": true,
  "covers_entire_document": true,
  "signer": {
    "certificate_fingerprint": "<64-char sha256 hex>",
    "claimed_name": "ayu_synthetic",
    "identity_status": "known_securebox_key | untrusted | unknown",
    "key_status": "active | revoked | expired | unknown"
  },
  "claimed_signing_time": "2026-12-01T12:00:00Z",
  "trusted_timestamp": false
}
```

| Scenario | `status` | `digest_match` | `cryptographic_signature_valid` | `covers_entire_document` | `signer.identity_status` / `key_status` |
| --- | --- | --- | --- | --- | --- |
| Intact signed PDF, active SecureBox key | `"valid"` | `true` | `true` | `true` | `"known_securebox_key"` / `"active"` |
| Intact signed PDF, revoked key | `"valid"` | `true` | `true` | `true` | `"known_securebox_key"` / `"revoked"` |
| Intact signed PDF, expired key | `"valid"` | `true` | `true` | `true` | `"known_securebox_key"` / `"expired"` |
| Intact signed PDF, external/unknown cert | `"valid"` | `true` | `true` | `true` | `"untrusted"` / `"unknown"` |
| Unsigned PDF | `"unsigned"` | `null` | `null` | `null` | `null` |
| Byte tampered inside covered revision | `"modified"` | `false` | `true` | `true` | signer populated |
| Bytes appended outside `/ByteRange` | `"modified"` | `true` | `true` | `false` | signer populated |
| Corrupted RSA signature or non-zero `/Contents` padding | `"invalid"` | `null`/`false` | `false` (or `false` on padding) | `true`/bool | signer populated if CMS parsed, else `null` |
| Encrypted PDF / multi-sig / unsupported SubFilter | `"unsupported"` | `null` | `null` | `null` | `null` |

---

## 6. Dynamic Fixtures & Acrobat Bonus Export

Tests and UI/Backend prototypes should use the in-memory fixture factories instead of committing `.sbkey`, `.cer`, or signed PDFs to Git:

```python
from securebox.crypto_ext import build_a2_fixtures, build_a3_fixtures

a2 = build_a2_fixtures()
# a2.sealed_pdf, a2.sealed_png, a2.negative_packages[
#   "tampered_ciphertext" | "wrong_version_context" | "urlsafe_base64" | "extra_field" | "oversized"
# ], a2.tampered_encrypted_content

a3 = build_a3_fixtures()
# a3.specimens["valid" | "unsigned" | "modified_body" | "modified_appended" |
#              "invalid_signature" | "invalid_padding" | "unsupported_subfilter" | "unsupported_encrypted"]
# a3.expected_reports["valid_known_active" | "valid_known_revoked" | "valid_known_expired" |
#                     "valid_untrusted" | "unsigned" | "modified_body" | "modified_appended" |
#                     "invalid_signature" | "unsupported_subfilter" | "unsupported_encrypted"]
```

To export a temporary specimen bundle for manual Adobe Acrobat Reader inspection (`A3-B1`) outside Git-tracked paths (e.g. under gitignored `var/acrobat_check`):

```fish
.venv/bin/python scripts/benchmark_crypto_a2_a3.py --samples 1 --export-acrobat-dir var/acrobat_check
```

---

## 7. Measured Machine Benchmarks & Independent Verification Evidence

**Machine & Runtime:**
- Python `3.11.16`
- CPU: `Intel(R) Core(TM) Ultra 9 185H`
- OS: `Linux-7.3.0-4-cachyos-x86_64-with-glibc2.44`
- OpenSSL: `OpenSSL 3.6.5 29 Sep 2026 (Library: OpenSSL 3.6.5 29 Sep 2026)`
- Poppler third-party PDF verifier: `pdfsig version 26.10.0`
- Command run: `.venv/bin/python scripts/benchmark_crypto_a2_a3.py --samples 5` (`1` warmup + `5` measured samples via `time.perf_counter_ns()`)

### Latency Measurements (milliseconds)

| Operation | Min (ms) | Median (ms) | P95 (ms) | Max (ms) | TRD Target (ms) | Status |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `keygen_encryption_rsa2048` | 238.407 | 1322.837 | 1986.611 | 1986.611 | 5000 | PASS |
| `keygen_signing_rsa2048` | 273.010 | 849.081 | 1825.012 | 1825.012 | 5000 | PASS |
| `a2_grant_seal_10KiB` | 1.315 | 1.341 | 1.633 | 1.633 | - | - |
| `a2_sbkey_unwrap_10KiB` | 105.932 | 132.384 | 162.911 | 162.911 | - | - |
| `a2_grant_open_10KiB` | 0.336 | 0.382 | 0.927 | 0.927 | - | - |
| `a2_grant_seal_1MiB` | 9.428 | 11.408 | 13.942 | 13.942 | - | - |
| `a2_sbkey_unwrap_1MiB` | 95.853 | 113.493 | 119.302 | 119.302 | - | - |
| `a2_grant_open_1MiB` | 3.533 | 4.156 | 5.901 | 5.901 | - | - |
| `a2_grant_seal_5MiB` | 19.259 | 23.107 | 23.948 | 23.948 | - | - |
| `a2_sbkey_unwrap_5MiB` | 88.413 | 120.579 | 136.750 | 136.750 | - | - |
| `a2_grant_open_5MiB` | 13.252 | 15.866 | 26.754 | 26.754 | - | - |
| `a3_pdf_sign_small` | 60.594 | 121.018 | 158.563 | 158.563 | 5000 | PASS |
| `a3_pdf_verify_small` | 21.060 | 23.004 | 37.639 | 37.639 | 3000 | PASS |
| `a3_pdf_sign_1MiB` | 152.459 | 189.677 | 209.814 | 209.814 | 5000 | PASS |
| `a3_pdf_verify_1MiB` | 29.134 | 33.517 | 40.579 | 40.579 | 3000 | PASS |
| `a3_pdf_sign_5MiB` | 99.026 | 209.996 | 249.777 | 249.777 | 5000 | PASS |
| `a3_pdf_verify_5MiB` | 12.123 | 14.444 | 16.026 | 16.026 | 3000 | PASS |

### Digest Preservation Across A3 Signing -> Storage -> A2 Sharing

- `original_pdf_sha256` (`695 B`): `d8c6e2d4853d50c9a118405f9e1be1a41658ba133312a7f7f61108e19d1e40d5`
- `signed_pdf_sha256` (`17828 B`): `71a14347935f540531e2c8f3f1ff805c47fde22ca6298e4602c170e9095651eb`
- `byte_range_digest_sha256`: `4600ec07eb222e1d917e3ed637a012c2747c977b935a5b596e66efc81d710ab1`
- `shared_received_signed_pdf_sha256` (`17828 B`): `71a14347935f540531e2c8f3f1ff805c47fde22ca6298e4602c170e9095651eb`
- **Byte-for-byte preservation confirmed:** `exact_signed_bytes_preserved = True`, recipient verification `status = "valid"`.

### Independent OpenSSL & Third-Party PDF Reader (`Poppler pdfsig`) Cross-Check Results

- `openssl x509 -inform DER ... -text -fingerprint -sha256`: exit `0`, `CA:FALSE` present, fingerprint matches Python `extract_x509_info()`.
- `openssl cms -verify -binary -inform DER ... -noverify`: exit `0` on covered bytes of signed PDF (`-binary` is required so OpenSSL does not normalize PDF `\n` line endings to `\r\n`), and exit `4` on covered bytes with 1 mutated word (`ORIGINAL` -> `MODIFIED`).
- `Poppler pdfsig 26.10.0` (third-party C++/NSS PDF signature reader, tested in `tests/test_pdf_signing.py` and `scripts/benchmark_crypto_a2_a3.py`):
  - Intact classic & XRef-stream signed PDFs (`pdfsig -nocert`): exit `0`, `Signature Type: adbe.pkcs7.detached`, `Signing Hash Algorithm: SHA-256`, `Total document signed`, `Signature Validation: Signature is Valid.`
  - Intact signed PDF (`pdfsig` with certificate trust check): `Signature Validation: Signature is Valid.`, `Certificate Validation: Certificate issuer is unknown.`
  - Tampered body (`pdfsig -nocert`): exit `1`, `Signature Validation: Digest Mismatch.`
  - Appended trailing bytes outside `/ByteRange` (`pdfsig -nocert`): `Not total document signed`
  - Corrupted RSA signature (`pdfsig -nocert`): exit `1`, `Signature Validation: Signature is Invalid.`
  - Unsigned PDF (`pdfsig -nocert`): exit `2`, `does not contain any signatures`
- **Adobe Acrobat Reader GUI check (`A3-B1`):** Optional GUI check not yet run on a desktop Acrobat binary from this Linux workstation; use `--export-acrobat-dir` above if GUI screenshots are desired for the report/demo.

---

## 8. Explicit Security Limitations & Design Tradeoffs (For A2/A3 Reports)

1. **Server-held private keys (`KEY_KEK_V1`):** For usability in a web app without browser keystores or hardware tokens, encryption and signing private keys are generated on the server and sealed at rest using AES-GCM under `KEY_KEK_V1`. A host compromise with access to both `KEY_KEK_V1` and the database/wrapped records can unwrap user keys.
2. **Self-signed X.509 certificates (integrity vs. third-party CA trust):** `verify_pdf` separates cryptographic integrity (`status`, `digest_match`, `cryptographic_signature_valid`, `covers_entire_document`) from signer trust (`identity_status`, `key_status`). External PDF readers without the certificate imported treat signatures as unknown/untrusted signer identity even when document integrity is cryptographically valid.
3. **Key rotation / revocation scope:** Revoking or marking a signing key expired surfaces `key_status` during verification, while already-created signatures remain cryptographically intact; no CRL/OCSP responder exists.
4. **Absence of trusted timestamps:** `trusted_timestamp` is always `false`. Both `/M` in the PDF dictionary and `signingTime` in CMS `signedAttrs` are self-asserted clock claims at signing time, not RFC 3161 Time Stamp Authority proofs.
5. **Grant sharing model:** Out-of-band `.sbkey` delivery separates the wrapped key channel from the server-stored encrypted grant blob, preventing server-only delivery from disclosing the symmetric grant key to an eavesdropper without the requester's private encryption key; however, an authenticated session still unwraps the requester's server-held private key via `KEY_KEK_V1` during import.
