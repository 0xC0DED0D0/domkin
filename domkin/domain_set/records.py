"""Domain-set TXT record formatting and ABNF parsing."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse

from domkin.domains import (
    canonicalize_member,
    validate_digest,
    validate_rel_value,
)
from domkin.errors import DomainError, RecordError

VERSION_TAG = "v=domainset1"
# Match v=domainset1 as a version tag, not a prefix of another version such as
# v=domainset10. A tag followed by whitespace and invalid syntax is still a
# domain-set record and is rejected later as malformed.
_VERSION_RE = re.compile(r"^v=domainset1(?:$|[\s;])")
_EXT_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,31}$")
_EXT_VALUE_RE = re.compile(r"^[\x21-\x3A\x3C-\x7E]*$")
_KNOWN_FIELDS = {
    "members",
    "uri",
    "primary",
    "scope",
    "rel",
    "verified",
    "expires",
    "digest",
    "complete",
    "contact",
}


@dataclass
class DomainSetRecord:
    """Parsed or constructed domain-set record."""

    members: list[str] | None = None
    uri: str | None = None
    primary: str | None = None
    scope: str | None = None
    rel: str | None = None
    verified: str | None = None
    expires: str | None = None
    digest: str | None = None
    complete: bool = False
    contact: str | None = None
    extras: dict[str, str] = field(default_factory=dict)
    raw: str = ""

    @property
    def is_single_domain_complete(self) -> bool:
        return self.complete and self.members is None and self.uri is None


def is_domainset_txt(value: str) -> bool:
    """Return True if *value* is a domain-set record (not e.g. v=domainset10)."""
    return bool(_VERSION_RE.match(value))


def parse_rfc3339(value: str) -> datetime:
    """Parse an RFC 3339 timestamp into an aware UTC datetime."""
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise RecordError(f"invalid RFC 3339 timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        raise RecordError(f"RFC 3339 timestamp requires a timezone: {value!r}")
    return parsed.astimezone(timezone.utc)


def format_now() -> str:
    """Return the current UTC time as an RFC 3339 timestamp."""
    return datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_timestamp(value: str | None) -> str | None:
    """Accept an RFC 3339 timestamp or the token ``now``."""
    if value is None:
        return None
    if value == "now":
        return format_now()
    parse_rfc3339(value)
    return value


def parse_record(value: str) -> DomainSetRecord:
    """Parse and validate a concatenated TXT value as a domain-set record."""
    if not is_domainset_txt(value):
        raise RecordError("TXT value is not a v=domainset1 record")
    rest = value[len(VERSION_TAG) :]
    fields = _split_fields(rest)
    record = DomainSetRecord(raw=value)
    seen: set[str] = set()
    for name, raw_value in fields:
        if name in _KNOWN_FIELDS:
            if name in seen:
                raise RecordError(f"duplicate field {name!r}")
            seen.add(name)
            _assign_known(record, name, raw_value)
        else:
            if not _EXT_NAME_RE.fullmatch(name):
                raise RecordError(f"invalid extension field name {name!r}")
            if not _EXT_VALUE_RE.fullmatch(raw_value):
                raise RecordError(f"invalid extension field value for {name!r}")
            record.extras[name] = raw_value
    _validate_record_shape(record)
    return record


def format_record(record: DomainSetRecord) -> str:
    """Serialize *record* to a TXT value."""
    _validate_record_shape(record)
    parts = [VERSION_TAG]
    if record.scope:
        parts.append(f"scope={record.scope}")
    if record.primary:
        parts.append(f"primary={record.primary}")
    if record.members is not None:
        parts.append("members=" + ",".join(record.members))
    if record.uri:
        parts.append(f"uri={record.uri}")
    if record.digest:
        parts.append(f"digest={record.digest}")
    if record.rel:
        parts.append(f"rel={record.rel}")
    if record.verified:
        parts.append(f"verified={record.verified}")
    if record.expires:
        parts.append(f"expires={record.expires}")
    if record.complete:
        parts.append("complete=yes")
    if record.contact:
        parts.append(f"contact={record.contact}")
    for name, value in record.extras.items():
        parts.append(f"{name}={value}")
    return "; ".join(parts)


def record_expired(record: DomainSetRecord, now: datetime | None = None) -> bool:
    if not record.expires:
        return False
    current = now or datetime.now(timezone.utc)
    return parse_rfc3339(record.expires) <= current


def _split_fields(rest: str) -> list[tuple[str, str]]:
    text = rest.strip()
    if not text:
        return []
    if not text.startswith(";"):
        raise RecordError("record fields must follow v=domainset1 with ';'")
    fields: list[tuple[str, str]] = []
    chunks = text.split(";")
    for chunk in chunks[1:]:
        item = chunk.strip()
        if not item:
            continue
        if "=" not in item:
            raise RecordError(f"malformed field {item!r}")
        name, value = item.split("=", 1)
        name = name.strip()
        value = value.strip()
        if not name:
            raise RecordError("empty field name")
        fields.append((name, value))
    return fields


def _assign_known(record: DomainSetRecord, name: str, value: str) -> None:
    try:
        if name == "members":
            record.members = _parse_members(value)
        elif name == "uri":
            record.uri = _parse_https_uri(value)
        elif name == "primary":
            record.primary = canonicalize_member(value)
        elif name == "scope":
            if value != "subtree":
                raise RecordError(f"unsupported scope {value!r}")
            record.scope = value
        elif name == "rel":
            record.rel = validate_rel_value(value)
        elif name == "verified":
            parse_rfc3339(value)
            record.verified = value
        elif name == "expires":
            parse_rfc3339(value)
            record.expires = value
        elif name == "digest":
            record.digest = validate_digest(value)
        elif name == "complete":
            if value != "yes":
                raise RecordError("complete must be 'yes'")
            record.complete = True
        elif name == "contact":
            record.contact = _parse_contact(value)
    except DomainError as exc:
        raise RecordError(str(exc)) from exc


def _parse_members(value: str) -> list[str]:
    if not value:
        raise RecordError("members list is empty")
    members: list[str] = []
    seen: set[str] = set()
    for item in value.split(","):
        token = item.strip()
        if not token:
            raise RecordError("members list contains an empty entry")
        canonical = canonicalize_member(token)
        if canonical not in seen:
            seen.add(canonical)
            members.append(canonical)
    if not members:
        raise RecordError("members list is empty")
    return members


def _parse_https_uri(value: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.netloc:
        raise RecordError("uri must be an HTTPS URI")
    if parsed.username or parsed.password:
        raise RecordError("uri must not contain userinfo")
    return value


def _parse_contact(value: str) -> str:
    parsed = urlparse(value)
    if not parsed.scheme:
        raise RecordError("contact must be a URI")
    return value


def _validate_record_shape(record: DomainSetRecord) -> None:
    has_members = record.members is not None
    has_uri = record.uri is not None
    if has_members and has_uri:
        raise RecordError("record must not contain both members and uri")
    if not has_members and not has_uri:
        if not record.complete:
            raise RecordError("record must contain members or uri, or complete=yes")
    if record.digest and not has_uri:
        raise RecordError("digest is valid only with uri")
    if record.primary and record.members is not None and record.primary not in record.members:
        raise RecordError("primary must appear in members")
    if record.scope and record.scope != "subtree":
        raise RecordError("scope must be subtree")
