"""Cloudflare DNS record comments for domain-set and DAC publications."""

from __future__ import annotations

from domkin.errors import CliError

MAX_COMMENT_LENGTH = 100
PREFIX = "[verif/domain-set]"
DAC_PREFIX = "[info/dac]"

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

_DAC_DETAILS = {
    "en": {
        "marker": ("marker", "confirming-domain participation marker"),
        "claim": ("claim", "affiliated-domain confirming claim"),
        "confirmation": ("confirmation", "token-bound affiliation confirmation"),
        "combined": ("combined", "claim and marker in one record"),
    },
    "sv": {
        "marker": ("marker", "markör för bekräftande domän"),
        "claim": ("claim", "anspråk från affilierad domän"),
        "confirmation": ("confirmation", "tokenbunden bekräftelse av affiliation"),
        "combined": ("combined", "anspråk och markör i samma post"),
    },
}


def cloudflare_comment(kind: str, lang: str = "en") -> str:
    """Return a Cloudflare comment of at most 100 characters, without a trailing period."""
    return _comment(PREFIX, _DETAILS, kind, lang)


def dac_cloudflare_comment(kind: str, lang: str = "en") -> str:
    """Return a DAC Cloudflare comment of at most 100 characters."""
    return _comment(DAC_PREFIX, _DAC_DETAILS, kind, lang)


def _comment(
    prefix: str,
    table: dict[str, dict[str, tuple[str, str]]],
    kind: str,
    lang: str,
) -> str:
    if lang not in table:
        raise CliError(f"unsupported comment language {lang!r}; use en or sv")
    if kind not in table[lang]:
        raise CliError(f"unknown comment kind {kind!r}")
    detail, explanation = table[lang][kind]
    comment = f"{prefix} TXT {detail}: {explanation}"
    comment = comment.rstrip(".")
    if len(comment) > MAX_COMMENT_LENGTH:
        comment = comment[:MAX_COMMENT_LENGTH].rstrip(" .")
    return comment
