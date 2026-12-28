"""Domain-name canonicalization and strict validation."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable

from domkin.errors import DomainError

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_REL_RE = re.compile(r"^[A-Za-z0-9-]{1,32}$")
_DIGEST_RE = re.compile(r"^sha256:[A-Za-z0-9_-]{43}$")


def canonicalize_domain(name: str, *, allow_tld: bool = False) -> str:
    """Return the canonical A-label form of *name*.

    Canonicalization follows draft-barrett-domain-set-00 Section 6.1:
    lowercase, IDNA A-labels, and strip a trailing root separator.
    Malformed names, including those containing ``/`` or whitespace, are
    rejected.
    """
    if not isinstance(name, str):
        raise DomainError("domain name must be a string")
    raw = name.strip()
    if not raw:
        raise DomainError("domain name is empty")
    if any(ch.isspace() for ch in raw):
        raise DomainError(f"domain name contains whitespace: {name!r}")
    if "/" in raw or "\\" in raw or ":" in raw or "@" in raw:
        raise DomainError(f"domain name is not a hostname: {name!r}")
    if raw.startswith("*") or "*" in raw:
        raise DomainError(f"wildcard domain names are not allowed: {name!r}")
    if raw.endswith("."):
        raw = raw[:-1]
        if raw.endswith("."):
            raise DomainError(f"domain name has an empty label: {name!r}")
    if not raw:
        raise DomainError("domain name is empty")

    try:
        ascii_name = raw.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise DomainError(f"domain name is not valid IDNA: {name!r}") from exc

    if ascii_name.endswith("."):
        ascii_name = ascii_name[:-1]
    _validate_ascii_name(ascii_name, original=name, allow_tld=allow_tld)
    return ascii_name


def canonicalize_member(name: str) -> str:
    """Canonicalize a member identifier, allowing a bare TLD label."""
    return canonicalize_domain(name, allow_tld=True)


def is_tld_label(name: str) -> bool:
    """Return True if *name* is a single canonical DNS label."""
    try:
        canonical = canonicalize_domain(name, allow_tld=True)
    except DomainError:
        return False
    return "." not in canonical


def validate_rel_value(value: str) -> str:
    """Validate a ``rel-value`` token (Section 5.2)."""
    if not isinstance(value, str) or not _REL_RE.fullmatch(value):
        raise DomainError(
            f"invalid rel value {value!r}; expected 1-32 characters of A-Z, a-z, 0-9, or '-'"
        )
    return value


def validate_digest(value: str) -> str:
    """Validate a ``digest=sha256:<unpadded-base64url>`` value."""
    if not isinstance(value, str) or not _DIGEST_RE.fullmatch(value):
        raise DomainError(
            "digest must be sha256: followed by 43 unpadded base64url characters"
        )
    return value


def unique_canonical(names: Iterable[str], *, allow_tld: bool = False) -> list[str]:
    """Canonicalize *names*, preserving order and dropping duplicates."""
    seen: set[str] = set()
    result: list[str] = []
    for name in names:
        canonical = canonicalize_domain(name, allow_tld=allow_tld)
        if canonical not in seen:
            seen.add(canonical)
            result.append(canonical)
    return result


def split_csv_names(value: str) -> list[str]:
    """Split a comma-separated domain list, rejecting empty entries."""
    if value is None:
        return []
    parts = [part.strip() for part in value.split(",")]
    if any(part == "" for part in parts):
        raise DomainError("domain list contains an empty entry")
    return parts


def host_in_registrable_domain(host: str, domain: str) -> bool:
    """Return True if *host* is *domain* or a subdomain of it."""
    host_c = canonicalize_domain(host, allow_tld=True)
    domain_c = canonicalize_domain(domain, allow_tld=True)
    return host_c == domain_c or host_c.endswith("." + domain_c)


def _validate_ascii_name(name: str, *, original: str, allow_tld: bool) -> None:
    if len(name) > 253:
        raise DomainError(f"domain name exceeds 253 characters: {original!r}")
    if name.startswith(".") or name.endswith(".") or ".." in name:
        raise DomainError(f"domain name has an empty label: {original!r}")
    labels = name.split(".")
    if not allow_tld and len(labels) < 2:
        raise DomainError(
            f"domain name is not a registrable domain or TLD label: {original!r}"
        )
    if allow_tld and len(labels) == 1:
        _validate_label(labels[0], original)
        return
    for label in labels:
        _validate_label(label, original)
    try:
        ipaddress.ip_address(name)
    except ValueError:
        pass
    else:
        raise DomainError(f"IP addresses are not domain names: {original!r}")
    if all(label.isdigit() for label in labels):
        raise DomainError(f"domain name is not registrable: {original!r}")


def _validate_label(label: str, original: str) -> None:
    if not label:
        raise DomainError(f"domain name has an empty label: {original!r}")
    if len(label) > 63:
        raise DomainError(f"domain label exceeds 63 characters: {original!r}")
    if not _LABEL_RE.fullmatch(label):
        raise DomainError(f"domain name contains an invalid label: {original!r}")
