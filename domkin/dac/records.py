"""DAC TXT record formatting and ABNF parsing (Section 4)."""

from __future__ import annotations

import calendar
import encodings.idna
import re
from dataclasses import dataclass, field
from datetime import date, datetime, time, timezone
from urllib.parse import urlparse

from domkin.dac.tokens import TOKEN_RE
from domkin.domains import canonicalize_domain
from domkin.errors import DomainError, RecordError

VERSION = "DAC1"
# After leading SP/TAB, a DAC record begins with v, optional WSP, =, optional
# WSP, DAC1, then WSP, ';', or the end of the text (Section 4.1).
_DAC_DETECT_RE = re.compile(r"^v[ \t]*=[ \t]*DAC1(?:$|[ \t;])")
_TAG_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_TVAL_RE = re.compile(r"^[\x21-\x3A\x3C-\x7E]+$")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DATE_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_KNOWN_TAGS = {"v", "p", "t", "c", "r", "m", "d", "s", "rel", "x", "f"}
SUPPORTED_CHANNELS = frozenset({"dns", "https"})
KNOWN_RELATIONSHIPS = frozenset({"same-entity", "third-party"})


@dataclass
class DacRecord:
    """A parsed or constructed DAC record."""

    tags: dict[str, str] = field(default_factory=dict)
    extras: dict[str, str] = field(default_factory=dict)
    raw: str = ""

    def get(self, name: str) -> str | None:
        if name in self.tags:
            return self.tags[name]
        return self.extras.get(name)

    @property
    def has_claim(self) -> bool:
        return "p" in self.tags or "t" in self.tags

    @property
    def has_marker_tags(self) -> bool:
        return any(name in self.tags for name in ("c", "r", "m", "f"))

    @property
    def is_claim(self) -> bool:
        return "p" in self.tags and "t" in self.tags

    @property
    def is_marker_only(self) -> bool:
        return not self.has_claim

    @property
    def channel(self) -> str:
        return self.tags.get("c", "dns")

    @property
    def mode(self) -> str:
        value = self.tags.get("m")
        if value is None or value == "enforce":
            return "enforce"
        return "test"

    @property
    def contact(self) -> str | None:
        value = self.tags.get("r")
        if value is None:
            return None
        return value if abuse_contact_ok(value) else None

    @property
    def report_uri(self) -> str | None:
        return self.tags.get("f")

    @property
    def confirming(self) -> str | None:
        return self.tags.get("p")

    @property
    def token(self) -> str | None:
        return self.tags.get("t")

    @property
    def affiliated(self) -> str | None:
        return self.tags.get("d")

    @property
    def scope(self) -> str | None:
        return "subtree" if self.tags.get("s") == "subtree" else None

    @property
    def relationship(self) -> str | None:
        value = self.tags.get("rel")
        if value in KNOWN_RELATIONSHIPS:
            return value
        return None

    @property
    def expiry(self) -> str | None:
        return self.tags.get("x")


def is_dac_txt(value: str) -> bool:
    """Return True if *value* is a DAC record (not e.g. v=DAC10)."""
    if not isinstance(value, str):
        return False
    return bool(_DAC_DETECT_RE.match(value.lstrip(" \t")))


def parse_record(value: str) -> DacRecord:
    """Parse and validate a concatenated TXT value as a DAC record."""
    if not is_dac_txt(value):
        raise RecordError("TXT value is not a v=DAC1 record")
    text = value.lstrip(" \t").rstrip(" \t")
    record = DacRecord(raw=value)
    seen: set[str] = set()
    parts = _split_tags(text)
    if not parts:
        raise RecordError("DAC record is empty")
    first_name, first_value = parts[0]
    if first_name != "v" or first_value != VERSION:
        raise RecordError("DAC record must start with v=DAC1")
    seen.add("v")
    record.tags["v"] = VERSION
    for name, raw_value in parts[1:]:
        if name in seen:
            raise RecordError(f"duplicate tag {name!r}")
        seen.add(name)
        if name in _KNOWN_TAGS:
            record.tags[name] = _validate_known(name, raw_value)
        else:
            if not _TAG_NAME_RE.fullmatch(name):
                raise RecordError(f"invalid tag name {name!r}")
            if not _TVAL_RE.fullmatch(raw_value):
                raise RecordError(f"invalid tag value for {name!r}")
            record.extras[name] = raw_value
    return record


def format_record(tags: dict[str, str], extras: dict[str, str] | None = None) -> str:
    """Serialize tags to a DAC TXT value, always starting with v=DAC1."""
    ordered = ["v"]
    for name in ("p", "t", "c", "m", "r", "f", "d", "s", "rel", "x"):
        if name in tags and name != "v":
            ordered.append(name)
    parts = ["v=DAC1"]
    for name in ordered:
        if name == "v":
            continue
        parts.append(f"{name}={tags[name]}")
    if extras:
        for name, value in extras.items():
            parts.append(f"{name}={value}")
    text = "; ".join(parts)
    parse_record(text)
    return text


def parse_dac_domain(value: str) -> str:
    """Validate a domain name in a DAC record. Verifiers do not repair names."""
    if not isinstance(value, str) or not value:
        raise RecordError("domain name is empty")
    if value != value.lower():
        raise RecordError(f"domain name is not lowercase: {value!r}")
    if value.endswith(".") or value.startswith(".") or ".." in value:
        raise RecordError(f"domain name is not canonical: {value!r}")
    if len(value) > 253:
        raise RecordError(f"domain name exceeds 253 octets: {value!r}")
    labels = value.split(".")
    for label in labels:
        if not _LABEL_RE.fullmatch(label):
            raise RecordError(f"domain name contains an invalid label: {value!r}")
        if len(label) >= 4 and label[2:4] == "--" and not _valid_a_label(label):
            raise RecordError(f"domain name has an invalid A-label: {value!r}")
    if labels[-1].isdigit():
        raise RecordError(f"domain name last label is entirely numeric: {value!r}")
    return value


def canonicalize_dac_name(name: str) -> str:
    """Canonicalize a verifier input name (Section 6.1), allowing a single label."""
    try:
        canonical = canonicalize_domain(name, allow_tld=True)
    except DomainError as exc:
        raise DomainError(str(exc)) from exc
    parse_dac_domain(canonical)
    return canonical


def parse_expiry_date(value: str) -> date:
    """Parse an ``x`` full-date and reject impossible calendar dates."""
    match = _DATE_RE.fullmatch(value)
    if not match:
        raise RecordError(f"invalid expiry date {value!r}")
    year, month, day = (int(part) for part in match.groups())
    if month < 1 or month > 12 or day < 1 or day > calendar.monthrange(year, month)[1]:
        raise RecordError(f"invalid calendar date {value!r}")
    return date(year, month, day)


def confirmation_expired(expiry: str, now: datetime | None = None) -> bool:
    """Return True if *now* is after 23:59:59 UTC on the expiry date."""
    expires_on = parse_expiry_date(expiry)
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    current = current.astimezone(timezone.utc)
    end = datetime.combine(expires_on, time(23, 59, 59), tzinfo=timezone.utc)
    return current > end


def seconds_until_expiry(expiry: str, now: datetime | None = None) -> int:
    expires_on = parse_expiry_date(expiry)
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    current = current.astimezone(timezone.utc)
    end = datetime.combine(expires_on, time(23, 59, 59), tzinfo=timezone.utc)
    remaining = int((end - current).total_seconds())
    return max(0, remaining)


def abuse_contact_ok(value: str) -> bool:
    parsed = urlparse(value)
    return parsed.scheme in {"mailto", "https"} and bool(parsed.scheme)


def report_uri_ok(value: str, confirming: str) -> bool:
    """Return True if an ``f`` tag meets Section 4.4; otherwise the tag is ignored."""
    if not value or any(ch.isspace() or ch == ";" for ch in value):
        return False
    if value.startswith("https://"):
        parsed = urlparse(value)
        if parsed.scheme != "https" or not parsed.hostname:
            return False
        if parsed.username or parsed.password or parsed.port is not None:
            return False
        if parsed.query or parsed.fragment or parsed.params:
            return False
        host = parsed.hostname
        if host != host.lower() or host.endswith("."):
            return False
        try:
            parse_dac_domain(host)
        except RecordError:
            return False
        return host == confirming or host.endswith("." + confirming)
    if value.startswith("mailto:"):
        rest = value[len("mailto:") :]
        if not rest or "?" in rest or "," in rest or ":" in rest.split("@")[0]:
            return False
        if rest.count("@") != 1:
            return False
        local, domain = rest.split("@", 1)
        if not local or not domain:
            return False
        if any(ch in local for ch in "<>()[]\\,;:@"):
            return False
        try:
            parse_dac_domain(domain)
        except RecordError:
            return False
        return domain == confirming or domain.endswith("." + confirming)
    return False


def https_confirmation_url(confirming: str, token: str) -> str:
    return f"https://{confirming}/.well-known/affiliation/{token}"


def claim_owner(domain: str) -> str:
    return f"_affiliation.{domain}."


def marker_owner(domain: str) -> str:
    return f"_affiliation.{domain}."


def confirmation_owner(token: str, confirming: str) -> str:
    return f"{token}._affiliation.{confirming}."


def _split_tags(text: str) -> list[tuple[str, str]]:
    if not text:
        raise RecordError("DAC record is empty")
    tags: list[tuple[str, str]] = []
    i = 0
    n = len(text)
    while i < n:
        while i < n and text[i] in " \t":
            i += 1
        if i >= n:
            break
        start = i
        while i < n and text[i] not in " \t=":
            i += 1
        name = text[start:i]
        if not name or not _TAG_NAME_RE.fullmatch(name):
            raise RecordError(f"invalid tag name {name!r}")
        while i < n and text[i] in " \t":
            i += 1
        if i >= n or text[i] != "=":
            raise RecordError(f"malformed tag {name!r}")
        i += 1
        while i < n and text[i] in " \t":
            i += 1
        start = i
        while i < n and text[i] not in " \t;":
            i += 1
        value = text[start:i]
        if not value or not _TVAL_RE.fullmatch(value):
            raise RecordError(f"invalid tag value for {name!r}")
        tags.append((name, value))
        while i < n and text[i] in " \t":
            i += 1
        if i >= n:
            break
        if text[i] != ";":
            raise RecordError("tags must be separated by ';'")
        i += 1
        while i < n and text[i] in " \t":
            i += 1
        if i >= n:
            break  # optional trailing ';'
    return tags


def _validate_known(name: str, value: str) -> str:
    if name == "v":
        if value != VERSION:
            raise RecordError("version must be DAC1")
        return value
    if name in {"p", "d"}:
        return parse_dac_domain(value)
    if name == "t":
        if not TOKEN_RE.fullmatch(value):
            raise RecordError("token does not match the t-value rule")
        return value
    if name == "x":
        parse_expiry_date(value)
        return value
    if name in {"c", "m", "r", "s", "rel", "f"}:
        if not _TVAL_RE.fullmatch(value):
            raise RecordError(f"invalid {name} value")
        return value
    raise RecordError(f"unknown known-tag {name!r}")


def _valid_a_label(label: str) -> bool:
    if not label.startswith("xn--"):
        return False
    try:
        decoded = encodings.idna.ToUnicode(label)
    except Exception:
        return False
    try:
        encoded = encodings.idna.ToASCII(decoded).decode("ascii").lower()
    except Exception:
        return False
    return encoded == label
