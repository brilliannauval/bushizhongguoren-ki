"""Typed, secret-free exceptions for the Assignment 2 & 3 cryptographic engine."""

from __future__ import annotations


class CryptoExtError(RuntimeError):
    """Base exception carrying a safe, machine-readable error code."""

    default_code = "internal_error"

    def __init__(self, message: str = "Cryptographic operation failed.", code: str | None = None):
        super().__init__(message)
        self.code = code or self.default_code


class KeyGenerationError(CryptoExtError):
    default_code = "key_generation_failed"


class KeyWrapError(CryptoExtError):
    default_code = "key_wrap_failed"


class InvalidPackageError(CryptoExtError):
    """Uniform failure for malformed, tampered, or mismatched .sbkey packages."""

    default_code = "invalid_package"

    def __init__(
        self,
        message: str = "The key package could not be verified for this account and grant.",
        code: str | None = None,
    ):
        super().__init__(message, code=code)


class ContentAuthenticationError(CryptoExtError):
    default_code = "content_authentication_failed"


class PdfSigningError(CryptoExtError):
    default_code = "pdf_signing_failed"


class MalformedPdfError(CryptoExtError):
    default_code = "invalid_file"


class PdfSizeLimitError(CryptoExtError):
    default_code = "file_too_large"


class UnsupportedPdfError(CryptoExtError):
    default_code = "unsupported_pdf"
