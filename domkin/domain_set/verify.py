"""Section 6 link validation and result-state machine."""

from __future__ import annotations

import gzip
import http.client
import io
import ipaddress
import socket
import ssl
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlparse

from domkin.dnslookup import LookupFn, TxtLookupResult, lookup_txt
from domkin.domain_set.manifest import (
    MAX_MANIFEST_BYTES,
    digest_matches,
    effective_expiry,
    load_manifest_bytes,
    manifest_expired,
)
from domkin.domain_set.records import (
    DomainSetRecord,
    is_domainset_txt,
    parse_record,
    parse_rfc3339,
)
from domkin.domains import canonicalize_domain, canonicalize_member, host_in_registrable_domain
from domkin.errors import DomainError, ManifestError, RecordError

RESULT_ORDER = ("temperror", "permerror", "confirmed", "asserted", "none")
MAX_REDIRECTS = 3
HTTP_TIMEOUT = 10.0

FetchFn = Callable[[str], "FetchResult"]


@dataclass
class FetchResult:
    url: str
    status: int | None
    body: bytes = b""
    final_url: str = ""
    error: str | None = None
    kind: str = "ok"  # ok, temperror, permerror, none


@dataclass
class Publication:
    """A retrieved domain-set publication for one domain."""

    domain: str
    state: str  # ok, none, temperror, permerror, absent
    members: list[str] = field(default_factory=list)
    primary: str | None = None
    rel: str | None = None
    complete: bool = False
    scope: str | None = None
    expires: str | None = None
    verified: str | None = None
    authenticated: bool = False
    channel: str = "none"
    direction_label: str = "none"
    warnings: list[str] = field(default_factory=list)
    error: str | None = None
    source: str = "dns"


@dataclass
class LinkResult:
    a: str
    b: str
    result: str
    authentication: str
    warnings: list[str] = field(default_factory=list)
    directions: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "a": self.a,
            "b": self.b,
            "result": self.result,
            "authentication": self.authentication,
            "warnings": self.warnings,
            "directions": self.directions,
        }


@dataclass
class VerifyReport:
    domains: list[str]
    links: list[LinkResult]
    publications: dict[str, Publication]
    complete: bool | None = None
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "domains": self.domains,
            "complete": self.complete,
            "warnings": self.warnings,
            "links": [link.as_dict() for link in self.links],
            "publications": {
                domain: {
                    "state": pub.state,
                    "members": pub.members,
                    "primary": pub.primary,
                    "rel": pub.rel,
                    "complete": pub.complete,
                    "scope": pub.scope,
                    "authenticated": pub.authenticated,
                    "channel": pub.channel,
                    "direction_label": pub.direction_label,
                    "warnings": pub.warnings,
                    "error": pub.error,
                    "source": pub.source,
                }
                for domain, pub in self.publications.items()
            },
        }

    def exit_code(self) -> int:
        if len(self.domains) == 1:
            pub = self.publications[self.domains[0]]
            if (
                pub.state == "ok"
                and pub.complete
                and pub.authenticated
                and not _expired(pub.expires)
            ):
                return 0
            return 1
        if self.links and all(link.result == "confirmed" for link in self.links):
            return 0
        return 1


class Verifier:
    """Live or mocked DSDP validator."""

    def __init__(
        self,
        lookup: LookupFn | None = None,
        fetch: FetchFn | None = None,
        now: datetime | None = None,
        allow_well_known: bool = True,
    ) -> None:
        self.lookup = lookup or lookup_txt
        self.fetch = fetch or fetch_https
        self.now = now or datetime.now(timezone.utc)
        self.allow_well_known = allow_well_known
        self._pub_cache: dict[str, Publication] = {}

    def verify(self, domains: list[str], pair: tuple[str, str] | None = None) -> VerifyReport:
        if pair:
            names = [canonicalize_member(pair[0]), canonicalize_member(pair[1])]
        else:
            names = [canonicalize_member(item) for item in domains]
        if not names:
            raise DomainError("at least one domain is required")
        publications = {name: self.publication_for(name) for name in names}
        links: list[LinkResult] = []
        if pair or len(names) >= 2:
            pairs = [tuple(names)] if pair else _unique_pairs(names)
            for left, right in pairs:
                links.append(self.evaluate_link(left, right, publications))
        warnings: list[str] = []
        for pub in publications.values():
            warnings.extend(pub.warnings)
        complete = None
        if len(names) == 1:
            pub = publications[names[0]]
            complete = bool(
                pub.state == "ok"
                and pub.complete
                and pub.authenticated
                and not _expired(pub.expires)
            )
        return VerifyReport(
            domains=names,
            links=links,
            publications=publications,
            complete=complete,
            warnings=_unique(warnings),
        )

    def publication_for(self, domain: str) -> Publication:
        if domain not in self._pub_cache:
            self._pub_cache[domain] = self._retrieve_publication(domain)
        return self._pub_cache[domain]

    def evaluate_link(
        self,
        a: str,
        b: str,
        publications: dict[str, Publication] | None = None,
    ) -> LinkResult:
        pubs = publications or {}
        pub_a = pubs.get(a) or self.publication_for(a)
        pub_b = pubs.get(b) or self.publication_for(b)
        warnings = _unique(pub_a.warnings + pub_b.warnings)

        if pub_a.primary and pub_b.primary and pub_a.primary != pub_b.primary:
            warnings.append(
                f"primary disagreement: {a} names {pub_a.primary}, {b} names {pub_b.primary}"
            )
        _rel_primary_warning(pub_a, warnings)
        _rel_primary_warning(pub_b, warnings)

        states = []
        if pub_a.state == "temperror" or pub_b.state == "temperror":
            states.append("temperror")
        if pub_a.state == "permerror" or pub_b.state == "permerror":
            states.append("permerror")

        a_names_b = pub_a.state == "ok" and _names_member(pub_a, b)
        b_names_a = pub_b.state == "ok" and _names_member(pub_b, a)
        mutual = a_names_b and b_names_a
        either = a_names_b or b_names_a
        expired = _expired(pub_a.expires, self.now) or _expired(pub_b.expires, self.now)
        if expired:
            warnings.append("expired record")
        authenticated = pub_a.authenticated and pub_b.authenticated

        if mutual and authenticated and not expired:
            states.append("confirmed")
        elif either or (mutual and (not authenticated or expired)):
            states.append("asserted")
        else:
            states.append("none")

        result = _first_state(states)
        authentication = "none"
        if result == "confirmed":
            authentication = _link_authentication(pub_a, pub_b)
        elif pub_a.authenticated or pub_b.authenticated:
            authentication = _link_authentication(pub_a, pub_b)

        return LinkResult(
            a=a,
            b=b,
            result=result,
            authentication=authentication if result in {"confirmed", "asserted"} else "none",
            warnings=_unique(warnings),
            directions={
                "a_to_b": _direction_dict(pub_a, names=a_names_b),
                "b_to_a": _direction_dict(pub_b, names=b_names_a),
            },
        )

    def _retrieve_publication(self, domain: str) -> Publication:
        owner = _owner_name(domain)
        lookup = self.lookup(owner)
        domain_for_owner = domain
        both_subtree_locations = False
        if _is_tld(domain):
            nic_lookup = self.lookup(_owner_name(f"nic.{domain}"))
            apex_has = lookup.status == "ok" and any(is_domainset_txt(r) for r in lookup.records)
            nic_has = nic_lookup.status == "ok" and any(
                is_domainset_txt(r) for r in nic_lookup.records
            )
            if apex_has and nic_has:
                both_subtree_locations = True
            elif not apex_has and nic_has:
                lookup = nic_lookup
                domain_for_owner = f"nic.{domain}"
            elif lookup.status in {"nxdomain", "nodata"} and nic_lookup.status == "temperror":
                lookup = nic_lookup
        if lookup.unverifiable or lookup.status == "temperror":
            return Publication(
                domain=domain,
                state="temperror",
                error=lookup.error or "DNS lookup failed",
                warnings=[],
            )
        if lookup.status == "permerror":
            return Publication(domain=domain, state="permerror", error=lookup.error)

        matching = [record for record in lookup.records if is_domainset_txt(record)]
        if lookup.status in {"nxdomain", "nodata"} or (lookup.status == "ok" and not matching):
            if lookup.stale_nxdomain:
                return Publication(
                    domain=domain,
                    state="temperror",
                    error="stale NXDOMAIN cannot corroborate absence",
                )
            if self.allow_well_known:
                return self._well_known_publication(domain)
            return Publication(domain=domain, state="none", source="dns")

        if len(matching) > 1:
            return Publication(
                domain=domain,
                state="permerror",
                error="multiple v=domainset1 TXT records",
            )

        try:
            record = parse_record(matching[0])
        except RecordError as exc:
            return Publication(domain=domain, state="permerror", error=str(exc))

        if record.scope == "subtree" and not _subtree_owner_ok(domain_for_owner, owner):
            return Publication(
                domain=domain,
                state="permerror",
                error="scope=subtree is valid only at the TLD apex or registry anchor",
            )

        pub = self._publication_from_record(domain, record, lookup)
        if both_subtree_locations:
            pub.warnings.append("subtree records found at both the TLD apex and registry anchor")
        if record.scope == "subtree" and domain_for_owner.startswith("nic."):
            if not lookup.dnssec and pub.channel != "webpki":
                pub.authenticated = False
                pub.channel = "none"
                pub.warnings.append(
                    "registry anchor record is neither DNSSEC-validated nor hosted at nic.<tld>"
                )
        return pub

    def _publication_from_record(
        self,
        domain: str,
        record: DomainSetRecord,
        lookup: TxtLookupResult,
    ) -> Publication:
        warnings: list[str] = []
        members: list[str] = []
        primary = record.primary
        complete = record.complete
        expires = record.expires
        verified = record.verified
        rel = record.rel
        authenticated = False
        channel = "none"
        direction_label = "none"
        source = "dns"

        if record.is_single_domain_complete:
            members = [domain]
        elif record.members is not None:
            members = list(record.members)
            if domain not in members and not (
                record.scope == "subtree" and _tld_label(domain) in members
            ):
                return Publication(
                    domain=domain,
                    state="absent",
                    warnings=["record omits the publishing domain"],
                    source="dns",
                )
        elif record.uri:
            fetched = self.fetch(record.uri)
            digest_failure = _digest_mismatch_publication(domain, record, fetched)
            if digest_failure is not None:
                return digest_failure
            manifest_pub = self._members_from_fetch(
                domain,
                fetched,
                record=record,
                dnssec=lookup.dnssec,
            )
            if manifest_pub.state != "ok":
                return manifest_pub
            members = manifest_pub.members
            primary = manifest_pub.primary or primary
            complete = complete or manifest_pub.complete
            expires = effective_expiry(record.expires, manifest_pub.expires)
            verified = verified or manifest_pub.verified
            warnings.extend(manifest_pub.warnings)
            authenticated = manifest_pub.authenticated
            channel = manifest_pub.channel
            direction_label = manifest_pub.direction_label
            source = "manifest"

        if record.members is not None:
            if lookup.dnssec:
                authenticated = True
                channel = "dnssec"
                direction_label = "dnssec-inline"
            else:
                authenticated = False
                channel = "none"
                direction_label = "none"
        elif record.is_single_domain_complete:
            # Sections 5.1 and 6.8: complete=yes with neither members nor uri
            # declares that the publishing domain is the only member. Membership
            # MUST NOT be widened from a well-known manifest.
            members = [domain]
            if lookup.dnssec:
                authenticated = True
                channel = "dnssec"
                direction_label = "dnssec-inline"
            else:
                authenticated = False
                channel = "none"
                direction_label = "none"

        if record.uri and lookup.dnssec and record.digest and direction_label == "none":
            direction_label = "dnssec-digest"
            channel = "dnssec"
            authenticated = True
        elif record.uri and lookup.dnssec and not record.digest:
            direction_label = "dnssec-pointer"
            channel = "dnssec"
            authenticated = True

        if expires and _expired(expires, self.now):
            warnings.append("expired record")

        if rel == "primary" and primary and primary != domain and primary != _tld_label(domain):
            warnings.append(f"rel=primary conflict on {domain}")

        return Publication(
            domain=domain,
            state="ok",
            members=members,
            primary=primary,
            rel=rel,
            complete=complete,
            scope=record.scope,
            expires=expires,
            verified=verified,
            authenticated=authenticated,
            channel=channel,
            direction_label=direction_label,
            warnings=_unique(warnings),
            source=source,
        )

    def _members_from_fetch(
        self,
        domain: str,
        fetched: FetchResult,
        *,
        record: DomainSetRecord | None,
        dnssec: bool,
        direct: bool = False,
    ) -> Publication:
        if fetched.kind == "temperror":
            return Publication(
                domain=domain,
                state="temperror",
                error=fetched.error or "manifest retrieval failed",
                source="manifest" if not direct else "well-known",
            )
        if fetched.kind == "permerror":
            state = "none" if direct else "permerror"
            return Publication(
                domain=domain,
                state=state,
                error=fetched.error or "manifest retrieval failed",
                source="well-known" if direct else "manifest",
            )
        if fetched.status != 200:
            if direct:
                return Publication(domain=domain, state="none", source="well-known")
            return Publication(
                domain=domain,
                state="permerror",
                error=f"manifest HTTP {fetched.status}",
                source="manifest",
            )
        try:
            manifest = load_manifest_bytes(fetched.body)
        except ManifestError as exc:
            if direct:
                return Publication(
                    domain=domain,
                    state="none",
                    error=str(exc),
                    source="well-known",
                )
            return Publication(
                domain=domain,
                state="permerror",
                error=str(exc),
                source="manifest",
            )

        members = manifest.member_domains()
        publisher_id = domain if domain in members else _tld_label(domain)
        if publisher_id not in members:
            return Publication(
                domain=domain,
                state="absent",
                warnings=["manifest omits the publishing domain"],
                source="well-known" if direct else "manifest",
            )

        host = urlparse(fetched.final_url or fetched.url).hostname or ""
        hosted_here = _hosted_on_publisher(host, domain)
        warnings: list[str] = []
        authenticated = False
        channel = "none"
        direction_label = "none"
        if direct:
            if hosted_here:
                authenticated = True
                channel = "webpki"
                direction_label = "webpki-direct"
        elif dnssec:
            authenticated = True
            channel = "dnssec"
            if record and record.digest:
                direction_label = "dnssec-digest"
            else:
                direction_label = "dnssec-pointer"
        elif hosted_here:
            authenticated = True
            channel = "webpki"
            direction_label = "webpki-uri"
        else:
            warnings.append("manifest is not hosted at the publishing domain")

        if manifest.expires and manifest_expired(manifest, self.now):
            warnings.append("expired record")

        return Publication(
            domain=domain,
            state="ok",
            members=members,
            primary=manifest.primary,
            complete=manifest.complete,
            expires=manifest.expires,
            verified=manifest.verified,
            authenticated=authenticated,
            channel=channel,
            direction_label=direction_label,
            warnings=warnings,
            source="well-known" if direct else "manifest",
        )

    def _well_known_publication(self, domain: str, required: bool = True) -> Publication:
        host = domain if "." in domain or not _is_tld(domain) else domain
        # TLD apex well-known is unusual; still attempt https://<tld>/.well-known/domain-set
        url = f"https://{host}/.well-known/domain-set"
        fetched = self.fetch(url)
        if fetched.kind == "temperror":
            if required:
                return Publication(
                    domain=domain,
                    state="temperror",
                    error=fetched.error,
                    source="well-known",
                )
            return Publication(domain=domain, state="none", source="well-known")
        pub = self._members_from_fetch(
            domain,
            fetched,
            record=None,
            dnssec=False,
            direct=True,
        )
        if pub.state == "ok":
            return pub
        if not required:
            return Publication(domain=domain, state="none", source="well-known")
        if pub.state in {"temperror", "permerror"}:
            # Direct retrieval failures listed as permerror become none (§6.1).
            if pub.state == "permerror":
                return Publication(domain=domain, state="none", source="well-known")
            return pub
        return Publication(domain=domain, state="none", source="well-known")


def decode_http_body(body: bytes, content_encoding: str | None) -> bytes:
    """Return HTTP body octets after removing Content-Encoding, such as gzip."""
    if not content_encoding:
        return body
    encoding = content_encoding.strip().lower()
    if encoding in {"", "identity"}:
        return body
    if encoding == "gzip":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as gz:
                decoded = gz.read(MAX_MANIFEST_BYTES + 1)
        except OSError as exc:
            raise ValueError(f"invalid gzip content coding: {exc}") from exc
        return decoded
    raise ValueError(f"unsupported content coding {content_encoding!r}")


def fetch_https(url: str) -> FetchResult:
    """Retrieve an HTTPS resource with bounded size, redirects, and SSRF checks."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return FetchResult(url=url, status=None, kind="permerror", error="HTTPS only")
    origin_host = parsed.hostname
    current = url
    context = ssl.create_default_context()
    for _ in range(MAX_REDIRECTS + 1):
        checked = _resolve_global_host(urlparse(current).hostname or "")
        if isinstance(checked, str):
            return FetchResult(
                url=url, status=None, kind="permerror", error=checked, final_url=current
            )
        # Connect to the address that passed the RFC 6890 check. urllib's default
        # HTTPS handler would resolve the hostname again and could be rebound.
        opener = urllib.request.build_opener(
            _PinnedHTTPSHandler(checked[0], context),
            _NoRedirect,
        )
        request = urllib.request.Request(
            current,
            headers={"Accept": "application/json"},
            method="GET",
        )
        try:
            with opener.open(request, timeout=HTTP_TIMEOUT) as response:
                status = getattr(response, "status", 200)
                raw_body = response.read(MAX_MANIFEST_BYTES + 1)
                encoding = response.headers.get("Content-Encoding")
                final_url = response.geturl()
                try:
                    body = decode_http_body(raw_body, encoding)
                except ValueError as exc:
                    return FetchResult(
                        url=url,
                        status=status,
                        kind="permerror",
                        error=str(exc),
                        final_url=final_url,
                    )
        except urllib.error.HTTPError as exc:
            status = exc.code
            if status in {301, 302, 303, 307, 308}:
                location = exc.headers.get("Location")
                if not location:
                    return FetchResult(
                        url=url,
                        status=status,
                        kind="permerror",
                        error="redirect without Location",
                        final_url=current,
                    )
                nxt = urljoin(current, location)
                nxt_parsed = urlparse(nxt)
                if nxt_parsed.scheme != "https" or not nxt_parsed.hostname:
                    return FetchResult(
                        url=url,
                        status=status,
                        kind="permerror",
                        error="redirect to non-HTTPS URI",
                        final_url=current,
                    )
                if not host_in_registrable_domain(nxt_parsed.hostname, origin_host):
                    return FetchResult(
                        url=url,
                        status=status,
                        kind="permerror",
                        error="redirect leaves the original registrable domain",
                        final_url=current,
                    )
                current = nxt
                continue
            kind = _http_status_kind(status)
            return FetchResult(
                url=url,
                status=status,
                kind=kind,
                error=f"HTTP {status}",
                final_url=current,
            )
        except TimeoutError:
            return FetchResult(url=url, status=None, kind="temperror", error="timeout")
        except urllib.error.URLError as exc:
            reason = str(getattr(exc, "reason", exc))
            if "timed out" in reason.lower():
                return FetchResult(url=url, status=None, kind="temperror", error=reason)
            return FetchResult(url=url, status=None, kind="temperror", error=reason)
        except ssl.SSLError as exc:
            return FetchResult(url=url, status=None, kind="permerror", error=str(exc))

        if len(body) > MAX_MANIFEST_BYTES:
            return FetchResult(
                url=url,
                status=status,
                kind="permerror",
                error="manifest body exceeds 65536 octets",
                final_url=final_url,
            )
        if status != 200:
            return FetchResult(
                url=url,
                status=status,
                body=body,
                kind=_http_status_kind(status),
                error=f"HTTP {status}",
                final_url=final_url,
            )
        return FetchResult(url=url, status=status, body=body, final_url=final_url, kind="ok")

    return FetchResult(url=url, status=None, kind="permerror", error="too many redirects")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """Open HTTPS connections to a previously checked address."""

    def __init__(self, pinned_ip: str, context: ssl.SSLContext) -> None:
        super().__init__(context=context)
        self._pinned_ip = pinned_ip

    def https_open(self, req: urllib.request.Request):  # noqa: ANN201
        pinned_ip = self._pinned_ip

        def connection_factory(host: str, **kwargs):  # noqa: ANN003, ANN202
            return _PinnedHTTPSConnection(host, pinned_ip, **kwargs)

        return self.do_open(connection_factory, req, context=self._context)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect to a previously checked address while validating the certificate name."""

    def __init__(self, host: str, pinned_ip: str, **kwargs):  # noqa: ANN003
        super().__init__(host, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        if self._tunnel_host:
            super().connect()
            return
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        context = self._context or ssl.create_default_context()
        self.sock = context.wrap_socket(sock, server_hostname=self.host)


def _digest_mismatch_publication(
    domain: str,
    record: DomainSetRecord,
    fetched: FetchResult,
) -> Publication | None:
    """Check digest on decoded body bytes before JSON parsing (Section 5.1)."""
    if not record.digest:
        return None
    if fetched.kind != "ok" or fetched.status != 200:
        return None
    if digest_matches(record.digest, fetched.body):
        return None
    return Publication(
        domain=domain,
        state="none",
        warnings=["digest mismatch"],
        error="digest mismatch",
        source="manifest",
    )


def _http_status_kind(status: int) -> str:
    if status in {408, 429} or status >= 500:
        return "temperror"
    return "permerror"


def _resolve_global_host(host: str) -> list[str] | str:
    if not host:
        return "missing host"
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return f"DNS resolution failed: {exc}"
    addresses: list[str] = []
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return f"unrecognized address {addr}"
        if not ip.is_global:
            return f"address {addr} is not globally reachable"
        if addr not in addresses:
            addresses.append(addr)
    if not addresses:
        return "host has no globally reachable address"
    return addresses


def _owner_name(domain: str) -> str:
    return f"_domain-set.{domain}."


def _is_tld(domain: str) -> bool:
    return "." not in domain


def _tld_label(domain: str) -> str:
    return domain.split(".")[-1] if "." in domain else domain


def _subtree_owner_ok(domain: str, owner: str) -> bool:
    return _is_tld(domain) or domain.startswith("nic.")


def _hosted_on_publisher(host: str, domain: str) -> bool:
    if not host:
        return False
    try:
        host_c = canonicalize_domain(host, allow_tld=True)
        domain_c = canonicalize_member(domain)
    except DomainError:
        return False
    if domain_c.startswith("nic."):
        return host_in_registrable_domain(host_c, domain_c)
    if _is_tld(domain_c):
        return host_c == domain_c or host_c.endswith("." + domain_c) or host_c == f"nic.{domain_c}"
    return host_in_registrable_domain(host_c, domain_c)


def _names_member(pub: Publication, other: str) -> bool:
    if other in pub.members:
        return True
    if pub.scope == "subtree" and _is_tld(pub.domain):
        return other == pub.domain or other.endswith("." + pub.domain)
    if _is_tld(other) and other in pub.members:
        return True
    return False


def _expired(value: str | None, now: datetime | None = None) -> bool:
    if not value:
        return False
    current = now or datetime.now(timezone.utc)
    return parse_rfc3339(value) <= current


def _first_state(states: list[str]) -> str:
    for candidate in RESULT_ORDER:
        if candidate in states:
            return candidate
    return "none"


def _link_authentication(a: Publication, b: Publication) -> str:
    labels = {a.direction_label, b.direction_label}
    if labels <= {"dnssec-inline", "dnssec-digest"} and a.authenticated and b.authenticated:
        return "dnssec"
    if a.authenticated or b.authenticated:
        return "webpki"
    return "none"


def _direction_dict(pub: Publication, *, names: bool) -> dict[str, Any]:
    return {
        "state": pub.state,
        "names_counterpart": names,
        "authenticated": pub.authenticated,
        "channel": pub.channel,
        "direction_label": pub.direction_label,
        "source": pub.source,
    }


def _rel_primary_warning(pub: Publication, warnings: list[str]) -> None:
    if pub.rel == "primary" and pub.primary and pub.primary != pub.domain:
        warnings.append(f"rel=primary conflict on {pub.domain}")


def _unique(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _unique_pairs(names: list[str]) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for i, left in enumerate(names):
        for right in names[i + 1 :]:
            pairs.append((left, right))
    return pairs
