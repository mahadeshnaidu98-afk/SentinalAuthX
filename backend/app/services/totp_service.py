"""
SentinelAuth X — Cryptographic RFC 6238 Time-Based One-Time Password (TOTP) Service
Strictly follows RFC 6238 / RFC 4226 standards.
Zero external library dependencies (uses Python standard hashlib, hmac, secrets, time).
Compatible with standard authenticator applications (Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden).
"""

import base64
import hashlib
import hmac
import secrets
import struct
import time
import urllib.parse
from typing import Optional


class TOTPService:
    DEFAULT_INTERVAL = 30
    DEFAULT_DIGITS = 6
    DEFAULT_WINDOW = 1  # Allows +/- 1 step (current, previous, next) for clock drift tolerance

    @classmethod
    def generate_secret(cls, byte_length: int = 20) -> str:
        """
        Generates a cryptographically secure random base32 encoded secret.
        20 bytes = 160 bits (recommended by RFC 4226).
        """
        raw_bytes = secrets.token_bytes(byte_length)
        return base64.b32encode(raw_bytes).decode("ascii").rstrip("=")

    @classmethod
    def generate_totp_code(
        cls,
        secret: str,
        for_time: Optional[int] = None,
        interval: int = DEFAULT_INTERVAL,
        digits: int = DEFAULT_DIGITS,
    ) -> str:
        """
        Generates a 6-digit TOTP code for a given base32 secret at a given timestamp.
        """
        t = int(for_time if for_time is not None else time.time())
        counter = t // interval

        # Normalize and pad base32 secret
        normalized = secret.strip().upper().replace(" ", "")
        missing_padding = len(normalized) % 8
        if missing_padding:
            normalized += "=" * (8 - missing_padding)

        key = base64.b32decode(normalized, casefold=True)

        # Counter packed as 8-byte big-endian unsigned integer
        msg = struct.pack(">Q", counter)
        digest = hmac.new(key, msg, hashlib.sha1).digest()

        # Dynamic truncation (RFC 4226 Section 5.4)
        offset = digest[19] & 0x0F
        code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
        return str(code_int % (10 ** digits)).zfill(digits)

    @classmethod
    def verify_code(
        cls,
        secret: str,
        code: str,
        interval: int = DEFAULT_INTERVAL,
        digits: int = DEFAULT_DIGITS,
        window: int = DEFAULT_WINDOW,
    ) -> bool:
        """
        Verifies a user-supplied TOTP code against the secret.
        Checks current interval, plus previous and next steps within the window.
        Uses constant-time comparison to prevent timing side-channel attacks.
        """
        if not secret or not code:
            return False

        clean_code = code.strip().replace(" ", "").replace("-", "")
        if not clean_code.isdigit() or len(clean_code) != digits:
            return False

        current_time = int(time.time())

        for step in range(-window, window + 1):
            check_time = current_time + (step * interval)
            try:
                expected_code = cls.generate_totp_code(
                    secret=secret,
                    for_time=check_time,
                    interval=interval,
                    digits=digits,
                )
                if hmac.compare_digest(expected_code, clean_code):
                    return True
            except Exception:
                continue

        return False

    @classmethod
    def get_provisioning_uri(
        cls,
        secret: str,
        user_email: str,
        issuer: str = "SentinelAuth X",
    ) -> str:
        """
        Constructs a standard otpauth:// URI for QR code generation in authenticator apps.
        """
        normalized_secret = secret.strip().upper().replace(" ", "")
        label = urllib.parse.quote(f"{issuer}:{user_email.strip().lower()}")
        encoded_issuer = urllib.parse.quote(issuer)
        return (
            f"otpauth://totp/{label}?secret={normalized_secret}&issuer={encoded_issuer}"
            f"&algorithm=SHA1&digits={cls.DEFAULT_DIGITS}&period={cls.DEFAULT_INTERVAL}"
        )
