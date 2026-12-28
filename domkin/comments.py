"""Cloudflare DNS record comments for domain-set publications."""

from __future__ import annotations

from domkin.errors import CliError

MAX_COMMENT_LENGTH = 100
PREFIX = "[verif/domain-set]"

_DETAILS = {
    "en": {
        "members": ("members", "inline domain set membership"),
        "uri": ("uri", "Domain Set Manifest reference"),
        "complete": ("complete", "single-domain complete set"),
        "subtree": ("subtree", "TLD subtree membership"),
    },
    "sv": {
        "members": ("members", "inline medlemskap i domänmängd"),
        "uri": ("uri", "referens till Domain Set Manifest"),
        "complete": ("complete", "komplett mängd med en domän"),
        "subtree": ("subtree", "medlemskap för TLD-underträd"),
    },
}


def cloudflare_comment(kind: str, lang: str = "en") -> str:
    """Return a Cloudflare comment of at most 100 characters, without a trailing period."""
    if lang not in _DETAILS:
        raise CliError(f"unsupported comment language {lang!r}; use en or sv")
    if kind not in _DETAILS[lang]:
        raise CliError(f"unknown comment kind {kind!r}")
    detail, explanation = _DETAILS[lang][kind]
    comment = f"{PREFIX} TXT {detail}: {explanation}"
    comment = comment.rstrip(".")
    if len(comment) > MAX_COMMENT_LENGTH:
        comment = comment[:MAX_COMMENT_LENGTH].rstrip(" .")
    return comment
