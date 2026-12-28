"""Domain Set Manifest builder, parser, validator, and SHA-256 digest."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from domkin.domain_set.records import parse_rfc3339
from domkin.domains import canonicalize_member, validate_rel_value
from domkin.errors import DomainError, ManifestError, RecordError

MANIFEST_VERSION = "domainset1"
MAX_MANIFEST_BYTES = 65536
_GLUE_RE_AUTHORITY = re.compile(r"^[a-z0-9]+$")


@dataclass
class ManifestMember:
    domain: str
    rel: str | None = None
    identifiers: list[dict[str, Any]] | None = None

    def as_json(self) -> str | dict[str, Any]:
        if self.rel is None and not self.identifiers:
            return self.domain
        obj: dict[str, Any] = {"domain": self.domain}
        if self.rel is not None:
            obj["rel"] = self.rel
        if self.identifiers:
            obj["identifiers"] = self.identifiers
        return obj


@dataclass
class DomainSetManifest:
    members: list[ManifestMember]
    primary: str | None = None
    verified: str | None = None
    expires: str | None = None
    complete: bool = False
    entity: dict[str, Any] = field(default_factory=dict)
    extras: dict[str, Any] = field(default_factory=dict)

    def member_domains(self) -> list[str]:
        return [member.domain for member in self.members]

    def member_map(self) -> dict[str, ManifestMember]:
        return {member.domain: member for member in self.members}


def sha256_digest(data: bytes) -> str:
    """Return ``sha256:<unpadded-base64url>`` for *data*."""
    digest = hashlib.sha256(data).digest()
    encoded = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return f"sha256:{encoded}"


def digest_matches(expected: str, data: bytes) -> bool:
    return sha256_digest(data) == expected


def dumps_manifest(manifest: DomainSetManifest) -> bytes:
    """Serialize *manifest* to deterministic UTF-8 JSON bytes."""
    payload: dict[str, Any] = {
        "version": MANIFEST_VERSION,
        "members": [member.as_json() for member in manifest.members],
    }
    if manifest.primary:
        payload["primary"] = manifest.primary
    if manifest.verified:
        payload["verified"] = manifest.verified
    if manifest.expires:
        payload["expires"] = manifest.expires
    if manifest.complete:
        payload["complete"] = True
    if manifest.entity:
        payload["entity"] = manifest.entity
    for key, value in manifest.extras.items():
        if key not in payload:
            payload[key] = value
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    return text.encode("utf-8")


def load_manifest_bytes(data: bytes) -> DomainSetManifest:
    """Parse and validate exact manifest bytes."""
    if len(data) > MAX_MANIFEST_BYTES:
        raise ManifestError("manifest body exceeds 65536 octets")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ManifestError("manifest is not valid UTF-8") from exc
    try:
        parsed = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except ManifestError:
        raise
    except json.JSONDecodeError as exc:
        raise ManifestError(f"manifest is not valid JSON: {exc}") from exc
    return parse_manifest(parsed)


def load_manifest_path(path: str | Path) -> tuple[DomainSetManifest, bytes]:
    data = Path(path).read_bytes()
    return load_manifest_bytes(data), data


def parse_manifest(obj: Any) -> DomainSetManifest:
    """Validate a decoded JSON object as a Domain Set Manifest."""
    if not isinstance(obj, dict):
        raise ManifestError("manifest must be a JSON object")
    version = obj.get("version")
    if version != MANIFEST_VERSION:
        raise ManifestError("manifest version must be 'domainset1'")
    if "members" not in obj:
        raise ManifestError("manifest members is required")
    members = _parse_members(obj["members"])
    domains = [member.domain for member in members]
    if len(domains) != len(set(domains)):
        raise ManifestError("manifest members contains duplicate domains")

    primary = None
    if "primary" in obj and obj["primary"] is not None:
        if not isinstance(obj["primary"], str):
            raise ManifestError("primary must be a string")
        try:
            primary = canonicalize_member(obj["primary"])
        except DomainError as exc:
            raise ManifestError(str(exc)) from exc
        if primary not in domains:
            raise ManifestError("primary must appear in members")

    verified = _optional_timestamp(obj, "verified")
    expires = _optional_timestamp(obj, "expires")

    complete = False
    if "complete" in obj:
        if obj["complete"] is not True:
            raise ManifestError("complete must be the JSON value true")
        complete = True

    entity: dict[str, Any] = {}
    if "entity" in obj and obj["entity"] is not None:
        if not isinstance(obj["entity"], dict):
            raise ManifestError("entity must be an object")
        entity = dict(obj["entity"])
        if "identifiers" in entity:
            _validate_identifiers(entity["identifiers"], context="entity.identifiers")

    extras = {
        key: value
        for key, value in obj.items()
        if key
        not in {"version", "members", "primary", "verified", "expires", "complete", "entity"}
    }
    return DomainSetManifest(
        members=members,
        primary=primary,
        verified=verified,
        expires=expires,
        complete=complete,
        entity=entity,
        extras=extras,
    )


def build_manifest(
    members: list[str],
    *,
    member_rels: dict[str, str] | None = None,
    primary: str | None = None,
    verified: str | None = None,
    expires: str | None = None,
    complete: bool = False,
    entity_name: str | None = None,
    entity_ids: list[str] | None = None,
) -> DomainSetManifest:
    """Construct a manifest from CLI-style inputs."""
    rels = member_rels or {}
    built: list[ManifestMember] = []
    seen: set[str] = set()
    for name in members:
        domain = canonicalize_member(name)
        if domain in seen:
            continue
        seen.add(domain)
        rel = rels.get(domain)
        if rel is not None:
            rel = validate_rel_value(rel)
        built.append(ManifestMember(domain=domain, rel=rel))
    if not built:
        raise ManifestError("at least one member is required")
    primary_c = canonicalize_member(primary) if primary else None
    if primary_c and primary_c not in seen:
        raise ManifestError("primary must appear in members")
    entity: dict[str, Any] = {}
    if entity_name:
        entity["name"] = entity_name
    if entity_ids:
        identifiers = [{"id": item} for item in entity_ids]
        _validate_identifiers(identifiers, context="entity.identifiers")
        entity["identifiers"] = identifiers
    manifest = DomainSetManifest(
        members=built,
        primary=primary_c,
        verified=verified,
        expires=expires,
        complete=complete,
        entity=entity,
    )
    # Round-trip through the validator to catch remaining issues.
    return parse_manifest(json.loads(dumps_manifest(manifest).decode("utf-8")))


def manifest_expired(manifest: DomainSetManifest, now: datetime | None = None) -> bool:
    if not manifest.expires:
        return False
    current = now or datetime.now(timezone.utc)
    try:
        return parse_rfc3339(manifest.expires) <= current
    except RecordError as exc:
        raise ManifestError(str(exc)) from exc


def effective_expiry(
    record_expires: str | None,
    manifest_expires: str | None,
) -> str | None:
    """Return the earlier of two optional RFC 3339 expiry timestamps."""
    values = [value for value in (record_expires, manifest_expires) if value]
    if not values:
        return None
    parsed = [(parse_rfc3339(value), value) for value in values]
    parsed.sort(key=lambda item: item[0])
    return parsed[0][1]


def parse_glue_uri(value: str) -> tuple[str, str]:
    """Parse a GLUE URI into ``(authority, identifier)``."""
    if not isinstance(value, str) or not value.startswith("glue:"):
        raise ManifestError(f"identifier is not a GLUE URI: {value!r}")
    rest = value[5:]
    if ":" not in rest:
        raise ManifestError(f"GLUE URI is missing an authority: {value!r}")
    authority, ident = rest.split(":", 1)
    if not _GLUE_RE_AUTHORITY.fullmatch(authority) or not ident:
        raise ManifestError(f"GLUE URI is not syntactically valid: {value!r}")
    if any(ch.isspace() for ch in ident):
        raise ManifestError(f"GLUE URI is not syntactically valid: {value!r}")
    return authority, ident


def _parse_members(raw: Any) -> list[ManifestMember]:
    if not isinstance(raw, list) or not raw:
        raise ManifestError("members must be a non-empty array")
    members: list[ManifestMember] = []
    for entry in raw:
        if isinstance(entry, str):
            try:
                domain = canonicalize_member(entry)
            except DomainError as exc:
                raise ManifestError(str(exc)) from exc
            members.append(ManifestMember(domain=domain))
            continue
        if not isinstance(entry, dict):
            raise ManifestError("member entries must be strings or objects")
        if "domain" not in entry or not isinstance(entry["domain"], str):
            raise ManifestError("member objects require a domain string")
        try:
            domain = canonicalize_member(entry["domain"])
        except DomainError as exc:
            raise ManifestError(str(exc)) from exc
        rel = None
        if "rel" in entry and entry["rel"] is not None:
            if not isinstance(entry["rel"], str):
                raise ManifestError("member rel must be a string")
            try:
                rel = validate_rel_value(entry["rel"])
            except DomainError as exc:
                raise ManifestError(str(exc)) from exc
        identifiers = None
        if "identifiers" in entry and entry["identifiers"] is not None:
            identifiers = entry["identifiers"]
            _validate_identifiers(identifiers, context=f"members[{domain}].identifiers")
        members.append(ManifestMember(domain=domain, rel=rel, identifiers=identifiers))
    return members


def _optional_timestamp(obj: dict[str, Any], key: str) -> str | None:
    if key not in obj or obj[key] is None:
        return None
    value = obj[key]
    if not isinstance(value, str):
        raise ManifestError(f"{key} must be an RFC 3339 string")
    try:
        parse_rfc3339(value)
    except RecordError as exc:
        raise ManifestError(str(exc)) from exc
    return value


def _validate_identifiers(raw: Any, *, context: str) -> None:
    if not isinstance(raw, list):
        raise ManifestError(f"{context} must be an array")
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, dict) or "id" not in item:
            raise ManifestError(f"{context} entries require an id")
        authority, _ident = parse_glue_uri(item["id"])
        if authority in seen:
            raise ManifestError(f"{context} contains duplicate GLUE authority {authority!r}")
        seen.add(authority)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ManifestError(f"duplicate JSON member name {key!r}")
        obj[key] = value
    return obj
