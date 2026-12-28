"""DAC token generation and validation (Section 4.6)."""

from __future__ import annotations

import base64
import re
import secrets

from domkin.errors import RecordError

# RFC 4648 base32, lowercase, no padding. 128 bits -> 26 chars; 160 bits -> 32.
TOKEN_RE = re.compile(r"^[a-z2-7]{26,52}$")
MIN_TOKEN_BITS = 128
DEFAULT_TOKEN_BITS = 160
MAX_TOKEN_BITS = 260  # 52 base32 characters


def generate_token(*, bits: int = DEFAULT_TOKEN_BITS) -> str:
    """Return a cryptographically random DAC token.

    Tokens contain at least 128 bits from ``secrets`` and are encoded as
    unpadded lowercase base32, which is also a valid DNS label.
    """
    if bits < MIN_TOKEN_BITS or bits > MAX_TOKEN_BITS:
        raise RecordError(
            f"token entropy must be between {MIN_TOKEN_BITS} and {MAX_TOKEN_BITS} bits"
        )
    nbytes = (bits + 7) // 8
    raw = secrets.token_bytes(nbytes)
    token = base64.b32encode(raw).decode("ascii").lower().rstrip("=")
    if not is_valid_token(token):
        raise RecordError("generated token is not a valid DAC token")
    if len(token) > 63:
        raise RecordError("generated token exceeds the DNS label limit")
    return token


def is_valid_token(value: str) -> bool:
    """Return True if *value* matches the ``t-value`` rule."""
    return bool(isinstance(value, str) and TOKEN_RE.fullmatch(value))


def validate_token(value: str) -> str:
    """Return *value* if it is a well-formed DAC token."""
    if not is_valid_token(value):
        raise RecordError(
            "token must be 26-52 lowercase base32 characters (a-z, 2-7) and a valid DNS label"
        )
    return value
