"""Local DNSSEC validation against the IANA root trust anchors."""

from __future__ import annotations

import base64
from collections.abc import Callable
from dataclasses import dataclass

import dns.dnssec
import dns.exception
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rdtypes.dnskeybase
import dns.rdtypes.util
import dns.resolver
import dns.rrset

# IANA root KSK DS records (SHA-256). Source: https://data.iana.org/root-anchors/
ROOT_TRUST_ANCHORS: tuple[tuple[int, int, int, str], ...] = (
    (20326, 8, 2, "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"),
    (38696, 8, 2, "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"),
)

SECURE = "secure"
INSECURE = "insecure"
BOGUS = "bogus"
INDETERMINATE = "indeterminate"

QueryFn = Callable[[dns.name.Name, dns.rdatatype.RdataType], dns.message.Message]
MAX_LABELS = 128
MAX_CNAME = 8
MAX_NSEC3_ITERATIONS = 150
NSEC3_OPTOUT = 1

_B32HEX_TO_NORMAL = bytes.maketrans(
    b"0123456789ABCDEFGHIJKLMNOPQRSTUV", b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
)


class DnssecTempError(Exception):
    """A DNSSEC lookup failed temporarily."""


@dataclass
class ValidationResult:
    status: str
    error: str | None = None

    @property
    def secure(self) -> bool:
        return self.status == SECURE

    @property
    def bogus(self) -> bool:
        return self.status == BOGUS


@dataclass
class _ZoneState:
    zone: dns.name.Name
    keys: dns.rrset.RRset | None

    @property
    def signed(self) -> bool:
        return self.keys is not None


def dnssec_available() -> bool:
    try:
        import dns._features

        return bool(dns._features.have("dnssec"))
    except Exception:
        return False


def authenticate_txt_response(
    response: dns.message.Message | None,
    qname: str | dns.name.Name,
    query: QueryFn,
    *,
    trust_anchors: tuple[tuple[int, int, int, str], ...] | None = None,
) -> ValidationResult:
    """Return whether *response* is a DNSSEC-secure answer for *qname*."""
    if response is None:
        return ValidationResult(INSECURE)
    if not dnssec_available():
        return ValidationResult(INSECURE, "DNSSEC validation requires cryptography")
    owner = qname if isinstance(qname, dns.name.Name) else dns.name.from_text(qname)
    validator = _Validator(query, trust_anchors or ROOT_TRUST_ANCHORS)
    try:
        return validator.authenticate(response, owner)
    except DnssecTempError as exc:
        return ValidationResult(INDETERMINATE, str(exc))
    except _Bogus as exc:
        return ValidationResult(BOGUS, str(exc))
    except _Insecure:
        return ValidationResult(INSECURE)


def resolver_query(resolver: dns.resolver.Resolver) -> QueryFn:
    """Build a query callback that uses *resolver* with the DO and CD bits."""

    def query(qname: dns.name.Name, rdtype: dns.rdatatype.RdataType) -> dns.message.Message:
        try:
            answer = resolver.resolve(qname, rdtype, raise_on_no_answer=False)
            return answer.response
        except dns.resolver.NXDOMAIN as exc:
            response = exception_response(exc, qname)
            if response is None:
                raise DnssecTempError("NXDOMAIN without a DNS response") from exc
            return response
        except dns.resolver.NoAnswer as exc:
            response = exception_response(exc, qname)
            if response is None:
                raise DnssecTempError("NODATA without a DNS response") from exc
            return response
        except (
            dns.resolver.LifetimeTimeout,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
        ) as exc:
            raise DnssecTempError(str(exc)) from exc
        except dns.exception.DNSException as exc:
            raise DnssecTempError(str(exc)) from exc

    return query


class _Bogus(Exception):
    pass


class _Insecure(Exception):
    pass


class _Validator:
    def __init__(
        self,
        query: QueryFn,
        trust_anchors: tuple[tuple[int, int, int, str], ...],
    ) -> None:
        self.query = query
        self.trust_anchors = trust_anchors
        self._zones: dict[dns.name.Name, _ZoneState] = {}

    def authenticate(self, response: dns.message.Message, qname: dns.name.Name) -> ValidationResult:
        current = qname
        seen: set[dns.name.Name] = set()
        for _ in range(MAX_CNAME):
            if current in seen:
                raise _Bogus("CNAME loop")
            seen.add(current)
            dname = _find_dname(response, current)
            if dname is not None:
                self._validate_rrset(response, dname)
                raise _Insecure()
            cname = _find_rrset(response, current, dns.rdatatype.CNAME)
            if cname is not None:
                self._validate_rrset(response, cname)
                current = _absolute_name(cname[0].target)
                continue
            txt = _find_rrset(response, current, dns.rdatatype.TXT)
            if txt is not None and response.rcode() == dns.rcode.NOERROR:
                self._validate_rrset(response, txt)
                return ValidationResult(SECURE)
            return self.authenticate_denial(response, current)
        raise _Bogus("CNAME chain too long")

    def authenticate_denial(
        self, response: dns.message.Message, qname: dns.name.Name
    ) -> ValidationResult:
        zone = self._zone_state(qname)
        if not zone.signed:
            return ValidationResult(INSECURE)
        nsec_rrsets = _records_of_type(response, dns.rdatatype.NSEC)
        nsec3_rrsets = _records_of_type(response, dns.rdatatype.NSEC3)
        if not nsec_rrsets and not nsec3_rrsets:
            raise _Bogus("signed zone returned a denial without NSEC or NSEC3")
        for rrset in nsec_rrsets + nsec3_rrsets:
            self._validate_denial_rrset(response, rrset, zone)
        soa = _find_soa(response, qname)
        if soa is not None:
            self._validate_rrset(response, soa, section_hint=response.authority)
        nxdomain = response.rcode() == dns.rcode.NXDOMAIN
        if nsec_rrsets:
            proved = (
                _nsec_proves_nxdomain(nsec_rrsets, qname)
                if nxdomain
                else _nsec_proves_nodata(nsec_rrsets, qname, dns.rdatatype.TXT)
            )
        else:
            proved = (
                _nsec3_proves_nxdomain(nsec3_rrsets, qname, zone.zone)
                if nxdomain
                else _nsec3_proves_nodata(nsec3_rrsets, qname, dns.rdatatype.TXT, zone.zone)
            )
        if not proved:
            raise _Bogus("NSEC/NSEC3 records do not prove the negative answer")
        return ValidationResult(SECURE)

    def _validate_rrset(
        self,
        response: dns.message.Message,
        rrset: dns.rrset.RRset,
        section_hint: list | None = None,
    ) -> None:
        rrsig = _find_rrsig(response, rrset.name, rrset.rdtype, section_hint)
        if rrsig is None:
            zone = self._zone_state(rrset.name)
            if zone.signed:
                raise _Bogus(f"signed zone omitted RRSIG for {rrset.name}")
            raise _Insecure()
        signer = _signer_name(rrsig)
        zone = self._zone_state(signer)
        if not _name_in_zone(rrset.name, signer):
            raise _Bogus(f"{rrset.name} is not in the signer zone {signer}")
        if not zone.signed:
            raise _Insecure()
        if signer != zone.zone:
            raise _Bogus(f"RRSIG signer {signer} is not the zone cut {zone.zone}")
        to_validate = _rrset_for_signature(rrset, rrsig)
        try:
            dns.dnssec.validate(to_validate, rrsig, {zone.zone: zone.keys})
        except dns.dnssec.ValidationFailure as exc:
            raise _Bogus(f"RRSIG validation failed for {rrset.name}") from exc

    def _validate_denial_rrset(
        self,
        response: dns.message.Message,
        rrset: dns.rrset.RRset,
        zone: _ZoneState,
    ) -> None:
        rrsig = _find_rrsig(response, rrset.name, rrset.rdtype)
        if rrsig is None:
            raise _Bogus(f"unsigned denial record at {rrset.name}")
        signer = _signer_name(rrsig)
        if signer != zone.zone:
            raise _Bogus("denial proof is not signed by the authoritative zone")
        if not _name_in_zone(rrset.name, zone.zone):
            raise _Bogus(f"denial record {rrset.name} is outside zone {zone.zone}")
        try:
            dns.dnssec.validate(rrset, rrsig, {zone.zone: zone.keys})
        except dns.dnssec.ValidationFailure as exc:
            raise _Bogus(f"denial proof validation failed for {rrset.name}") from exc

    def _zone_state(self, name: dns.name.Name) -> _ZoneState:
        name = name.canonicalize()
        state = self._root_state()
        for candidate in _delegation_candidates(name):
            cached = self._zones.get(candidate)
            if cached is not None:
                state = cached
                continue
            state = self._advance_zone(state, candidate)
            self._zones[candidate] = state
        return state

    def _root_state(self) -> _ZoneState:
        cached = self._zones.get(dns.name.root)
        if cached is not None:
            return cached
        dnskey, dnskey_sig, _msg = self._fetch_rrset(dns.name.root, dns.rdatatype.DNSKEY)
        if dnskey is None or dnskey_sig is None:
            raise _Bogus("root DNSKEY RRset is missing or unsigned")
        matched = _keys_matching_trust_anchors(dnskey, self.trust_anchors)
        if not matched:
            raise _Bogus("root DNSKEY RRset does not match a trust anchor")
        _validate_dnskey_rrset(dns.name.root, dnskey, dnskey_sig, matched)
        state = _ZoneState(dns.name.root, dnskey)
        self._zones[dns.name.root] = state
        return state

    def _advance_zone(self, parent: _ZoneState, candidate: dns.name.Name) -> _ZoneState:
        ds, ds_sig, ds_msg = self._fetch_rrset(candidate, dns.rdatatype.DS)
        if ds is None and _find_rrset(ds_msg, candidate, dns.rdatatype.CNAME) is not None:
            # A CNAME owner is not a zone cut; DS queries may chase the alias.
            return _ZoneState(parent.zone, parent.keys)
        if ds is None:
            if not parent.signed:
                return _ZoneState(parent.zone, None)
            kind = self._prove_no_ds(ds_msg, candidate, parent)
            if kind == "delegation":
                return _ZoneState(candidate, None)
            return _ZoneState(parent.zone, parent.keys)
        if not parent.signed:
            return _ZoneState(candidate, None)
        if ds_sig is None:
            raise _Bogus(f"DS RRset at {candidate} is unsigned")
        try:
            dns.dnssec.validate(ds, ds_sig, {parent.zone: parent.keys})
        except dns.dnssec.ValidationFailure as exc:
            raise _Bogus(f"DS RRSIG validation failed for {candidate}") from exc
        dnskey, dnskey_sig, _msg = self._fetch_rrset(candidate, dns.rdatatype.DNSKEY)
        if dnskey is None or dnskey_sig is None:
            raise _Bogus(f"signed delegation {candidate} is missing DNSKEY")
        matched = _keys_matching_ds(candidate, dnskey, ds)
        if not matched:
            raise _Bogus(f"no DNSKEY at {candidate} matches a DS record")
        _validate_dnskey_rrset(candidate, dnskey, dnskey_sig, matched)
        return _ZoneState(candidate, dnskey)

    def _prove_no_ds(
        self, response: dns.message.Message, candidate: dns.name.Name, parent: _ZoneState
    ) -> str:
        nsec_rrsets = _records_of_type(response, dns.rdatatype.NSEC)
        nsec3_rrsets = _records_of_type(response, dns.rdatatype.NSEC3)
        if not nsec_rrsets and not nsec3_rrsets:
            raise _Bogus(f"missing DS at {candidate} without an authenticated denial proof")
        for rrset in nsec_rrsets + nsec3_rrsets:
            self._validate_parent_denial_rrset(response, rrset, parent)
        if nsec_rrsets:
            return _nsec_ds_absence(nsec_rrsets, candidate)
        return _nsec3_ds_absence(nsec3_rrsets, candidate, parent.zone)

    def _validate_parent_denial_rrset(
        self,
        response: dns.message.Message,
        rrset: dns.rrset.RRset,
        parent: _ZoneState,
    ) -> None:
        rrsig = _find_rrsig(response, rrset.name, rrset.rdtype)
        if rrsig is None:
            raise _Bogus(f"unsigned denial record at {rrset.name}")
        signer = _signer_name(rrsig)
        if signer != parent.zone:
            raise _Bogus("denial proof is not signed by the parent zone")
        if not _name_in_zone(rrset.name, parent.zone):
            raise _Bogus(f"denial record {rrset.name} is outside zone {parent.zone}")
        try:
            dns.dnssec.validate(rrset, rrsig, {parent.zone: parent.keys})
        except dns.dnssec.ValidationFailure as exc:
            raise _Bogus(f"denial proof validation failed for {rrset.name}") from exc

    def _fetch_rrset(
        self, qname: dns.name.Name, rdtype: dns.rdatatype.RdataType
    ) -> tuple[dns.rrset.RRset | None, dns.rrset.RRset | None, dns.message.Message]:
        response = self.query(qname, rdtype)
        rrset = _find_rrset(response, qname, rdtype)
        if rrset is None:
            rrset = _find_rrset(response, qname, rdtype, response.authority)
        rrsig = _find_rrsig(response, qname, rdtype)
        return rrset, rrsig, response


def _validate_dnskey_rrset(
    zone: dns.name.Name,
    dnskey: dns.rrset.RRset,
    dnskey_sig: dns.rrset.RRset,
    matched: list,
) -> None:
    trusted = dns.rrset.from_rdata_list(zone, dnskey.ttl, matched)
    try:
        dns.dnssec.validate(dnskey, dnskey_sig, {zone: trusted})
    except dns.dnssec.ValidationFailure as exc:
        raise _Bogus(f"DNSKEY RRSIG validation failed for {zone}") from exc


def _keys_matching_trust_anchors(
    dnskey: dns.rrset.RRset,
    trust_anchors: tuple[tuple[int, int, int, str], ...],
) -> list:
    matched = []
    for key in dnskey:
        if not isinstance(key, dns.rdtypes.dnskeybase.DNSKEYBase):
            continue
        if int(key.flags) & dns.rdtypes.dnskeybase.Flag.REVOKE:
            continue
        for tag, algorithm, digest_type, digest in trust_anchors:
            if dns.dnssec.key_id(key) != tag or int(key.algorithm) != algorithm:
                continue
            ds = dns.dnssec.make_ds(dns.name.root, key, digest_type, validating=True)
            if ds.digest.hex().upper() == digest.upper():
                matched.append(key)
                break
    return matched


def _delegation_candidates(name: dns.name.Name) -> list[dns.name.Name]:
    labels = list(name.canonicalize().labels)
    if labels and labels[-1] == b"":
        labels = labels[:-1]
    if len(labels) > MAX_LABELS:
        raise _Bogus("DNS name has too many labels")
    candidates: list[dns.name.Name] = []
    suffix = dns.name.root
    for label in reversed(labels):
        suffix = dns.name.Name((label,)) + suffix
        candidates.append(suffix)
    return candidates


def exception_response(
    exc: Exception, qname: str | dns.name.Name | None = None
) -> dns.message.Message | None:
    """Return the DNS message carried by a resolver exception, if any."""
    if isinstance(exc, dns.resolver.NXDOMAIN):
        name = None
        if qname is not None:
            name = qname if isinstance(qname, dns.name.Name) else dns.name.from_text(qname)
        if name is not None:
            try:
                return exc.response(name)
            except Exception:
                pass
        try:
            responses = exc.responses()
        except Exception:
            responses = {}
        if name is not None and name in responses:
            return responses[name]
        return next(iter(responses.values()), None)
    if hasattr(exc, "response"):
        try:
            return exc.response()
        except Exception:
            return None
    return None


def _absolute_name(name: dns.name.Name) -> dns.name.Name:
    if name.is_absolute():
        return name
    return name.concatenate(dns.name.root)


def _name_in_zone(name: dns.name.Name, zone: dns.name.Name) -> bool:
    return name.canonicalize().is_subdomain(zone.canonicalize())


def _records_of_type(
    response: dns.message.Message, rdtype: dns.rdatatype.RdataType
) -> list[dns.rrset.RRset]:
    found: list[dns.rrset.RRset] = []
    for section in (response.answer, response.authority):
        for rrset in section:
            if rrset.rdtype == rdtype:
                found.append(rrset)
    return found


def _find_rrset(
    response: dns.message.Message,
    name: dns.name.Name,
    rdtype: dns.rdatatype.RdataType,
    section: list | None = None,
) -> dns.rrset.RRset | None:
    sections = [section] if section is not None else [response.answer, response.authority]
    for sect in sections:
        for rrset in sect:
            if rrset.rdtype == rdtype and rrset.name == name:
                return rrset
    return None


def _find_rrsig(
    response: dns.message.Message,
    name: dns.name.Name,
    covers: dns.rdatatype.RdataType,
    section_hint: list | None = None,
) -> dns.rrset.RRset | None:
    sections = [response.answer, response.authority]
    if section_hint is not None:
        sections.insert(0, section_hint)
    for sect in sections:
        for rrset in sect:
            if (
                rrset.rdtype == dns.rdatatype.RRSIG
                and rrset.name == name
                and rrset.covers == covers
            ):
                return rrset
    return None


def _find_dname(response: dns.message.Message, qname: dns.name.Name) -> dns.rrset.RRset | None:
    for rrset in response.answer:
        if rrset.rdtype == dns.rdatatype.DNAME and qname.is_subdomain(rrset.name):
            return rrset
    return None


def _find_soa(response: dns.message.Message, qname: dns.name.Name) -> dns.rrset.RRset | None:
    current = qname
    while True:
        soa = _find_rrset(response, current, dns.rdatatype.SOA, response.authority)
        if soa is not None:
            return soa
        try:
            current = current.parent()
        except dns.name.NoParent:
            return None


def _signer_name(rrsig: dns.rrset.RRset) -> dns.name.Name:
    return _absolute_name(rrsig[0].signer).canonicalize()


def _rrset_for_signature(rrset: dns.rrset.RRset, rrsig: dns.rrset.RRset) -> dns.rrset.RRset:
    labels = int(rrsig[0].labels)
    owner_labels = len(rrset.name) - 1
    if labels == owner_labels:
        return rrset
    if labels > owner_labels or labels < 0:
        raise _Bogus("RRSIG labels field is invalid")
    _prefix, suffix = rrset.name.split(labels + 1)
    wildcard = dns.name.from_text("*", suffix)
    rewritten = dns.rrset.from_rdata_list(wildcard, rrset.ttl, list(rrset))
    rewritten.rdclass = rrset.rdclass
    return rewritten


def _keys_matching_ds(zone: dns.name.Name, dnskey: dns.rrset.RRset, ds: dns.rrset.RRset) -> list:
    matched = []
    for key in dnskey:
        if int(getattr(key, "flags", 0)) & dns.rdtypes.dnskeybase.Flag.REVOKE:
            continue
        for ds_rdata in ds:
            try:
                computed = dns.dnssec.make_ds(zone, key, ds_rdata.digest_type, validating=True)
            except (dns.dnssec.ValidationFailure, dns.exception.DNSException, ValueError):
                continue
            if (
                computed.key_tag == ds_rdata.key_tag
                and computed.algorithm == ds_rdata.algorithm
                and computed.digest == ds_rdata.digest
            ):
                matched.append(key)
                break
    return matched


def _bitmap_types(rdata: object) -> set[int]:
    windows = getattr(rdata, "windows", ())
    types: set[int] = set()
    bitmap = dns.rdtypes.util.Bitmap(windows)
    for window, octets in bitmap.windows:
        for i, byte in enumerate(octets):
            for bit in range(8):
                if byte & (0x80 >> bit):
                    types.add(window * 256 + i * 8 + bit)
    return types


def _canonical(name: dns.name.Name) -> dns.name.Name:
    return name.canonicalize()


def _nsec_covers(owner: dns.name.Name, nxt: dns.name.Name, qname: dns.name.Name) -> bool:
    owner_c = _canonical(owner)
    next_c = _canonical(nxt)
    qname_c = _canonical(qname)
    if owner_c < next_c:
        return owner_c < qname_c < next_c
    return qname_c > owner_c or qname_c < next_c


def _nsec_proves_nxdomain(nsec_rrsets: list[dns.rrset.RRset], qname: dns.name.Name) -> bool:
    covered = False
    for rrset in nsec_rrsets:
        if rrset.name == qname:
            return False
        for rdata in rrset:
            if _nsec_covers(rrset.name, rdata.next, qname) and not _nsec_next_is_ent(
                rdata.next, qname
            ):
                covered = True
    return covered


def _nsec_next_is_ent(nxt: dns.name.Name, qname: dns.name.Name) -> bool:
    next_c = _canonical(nxt)
    qname_c = _canonical(qname)
    return next_c != qname_c and next_c.is_subdomain(qname_c)


def _nsec_proves_nodata(
    nsec_rrsets: list[dns.rrset.RRset], qname: dns.name.Name, rdtype: dns.rdatatype.RdataType
) -> bool:
    for rrset in nsec_rrsets:
        if rrset.name != qname:
            continue
        for rdata in rrset:
            types = _bitmap_types(rdata)
            if rdtype in types or dns.rdatatype.CNAME in types:
                return False
            return True
    for rrset in nsec_rrsets:
        for rdata in rrset:
            if _nsec_covers(rrset.name, rdata.next, qname) and _nsec_next_is_ent(rdata.next, qname):
                return True
    return False


def _nsec_ds_absence(nsec_rrsets: list[dns.rrset.RRset], candidate: dns.name.Name) -> str:
    for rrset in nsec_rrsets:
        if rrset.name != candidate:
            continue
        for rdata in rrset:
            types = _bitmap_types(rdata)
            if dns.rdatatype.DS in types:
                raise _Bogus(f"NSEC at {candidate} claims a DS record")
            if dns.rdatatype.NS in types and dns.rdatatype.SOA not in types:
                return "delegation"
            return "in-zone"
    for rrset in nsec_rrsets:
        for rdata in rrset:
            if _nsec_covers(rrset.name, rdata.next, candidate):
                return "in-zone"
    raise _Bogus(f"NSEC records do not prove DS absence at {candidate}")


def _nsec3_params(rrset: dns.rrset.RRset) -> object:
    rdata = rrset[0]
    if int(rdata.algorithm) != 1:
        raise _Bogus("unsupported NSEC3 hash algorithm")
    if int(rdata.iterations) > MAX_NSEC3_ITERATIONS:
        raise _Bogus("NSEC3 iterations exceed validator limit")
    return rdata


def _nsec3_hash(name: dns.name.Name, nsec3: object) -> bytes:
    encoded = dns.dnssec.nsec3_hash(name, nsec3.salt, int(nsec3.iterations), int(nsec3.algorithm))
    return _b32hex_decode(encoded)


def _nsec3_owner_hash(rrset: dns.rrset.RRset) -> bytes:
    label = rrset.name[0]
    if isinstance(label, bytes):
        text = label.decode("ascii")
    else:
        text = str(label)
    return _b32hex_decode(text)


def _b32hex_decode(text: str) -> bytes:
    cleaned = text.rstrip("=").upper().encode("ascii")
    padded = cleaned + b"=" * ((8 - (len(cleaned) % 8)) % 8)
    return base64.b32decode(padded.translate(_B32HEX_TO_NORMAL))


def _nsec3_covers(owner_hash: bytes, next_hash: bytes, target: bytes) -> bool:
    if owner_hash < next_hash:
        return owner_hash < target < next_hash
    return target > owner_hash or target < next_hash


def _nsec3_proves_nodata(
    nsec3_rrsets: list[dns.rrset.RRset],
    qname: dns.name.Name,
    rdtype: dns.rdatatype.RdataType,
    zone: dns.name.Name,
) -> bool:
    for rrset in nsec3_rrsets:
        nsec3 = _nsec3_params(rrset)
        if _nsec3_owner_hash(rrset) != _nsec3_hash(qname, nsec3):
            continue
        types = _bitmap_types(nsec3)
        if rdtype in types or dns.rdatatype.CNAME in types:
            return False
        return True
    return False


def _nsec3_closest_encloser(
    nsec3_rrsets: list[dns.rrset.RRset], qname: dns.name.Name, zone: dns.name.Name
) -> tuple[dns.name.Name, dns.rrset.RRset] | None:
    if not nsec3_rrsets:
        return None
    nsec3 = _nsec3_params(nsec3_rrsets[0])
    current = qname
    while True:
        digest = _nsec3_hash(current, nsec3)
        if any(_nsec3_owner_hash(rrset) == digest for rrset in nsec3_rrsets):
            if current == qname:
                return None
            next_closer = qname
            while next_closer.parent() != current:
                next_closer = next_closer.parent()
            nc_hash = _nsec3_hash(next_closer, nsec3)
            for rrset in nsec3_rrsets:
                if _nsec3_covers(_nsec3_owner_hash(rrset), rrset[0].next, nc_hash):
                    return current, rrset
            return None
        if current == zone:
            return None
        try:
            current = current.parent()
        except dns.name.NoParent:
            return None


def _nsec3_proves_nxdomain(
    nsec3_rrsets: list[dns.rrset.RRset], qname: dns.name.Name, zone: dns.name.Name
) -> bool:
    proof = _nsec3_closest_encloser(nsec3_rrsets, qname, zone)
    if proof is None:
        return False
    closest, _covering = proof
    nsec3 = _nsec3_params(nsec3_rrsets[0])
    wildcard = dns.name.from_text("*", closest)
    wc_hash = _nsec3_hash(wildcard, nsec3)
    return any(
        _nsec3_covers(_nsec3_owner_hash(rrset), rrset[0].next, wc_hash) for rrset in nsec3_rrsets
    )


def _nsec3_ds_absence(
    nsec3_rrsets: list[dns.rrset.RRset], candidate: dns.name.Name, zone: dns.name.Name
) -> str:
    for rrset in nsec3_rrsets:
        nsec3 = _nsec3_params(rrset)
        if _nsec3_owner_hash(rrset) != _nsec3_hash(candidate, nsec3):
            continue
        types = _bitmap_types(nsec3)
        if dns.rdatatype.DS in types or dns.rdatatype.CNAME in types:
            raise _Bogus(f"NSEC3 at {candidate} claims a DS or CNAME record")
        if dns.rdatatype.NS in types and dns.rdatatype.SOA not in types:
            return "delegation"
        return "in-zone"
    proof = _nsec3_closest_encloser(nsec3_rrsets, candidate, zone)
    if proof is None:
        raise _Bogus(f"NSEC3 records do not prove DS absence at {candidate}")
    _closest, covering = proof
    if int(covering[0].flags) & NSEC3_OPTOUT:
        return "delegation"
    return "in-zone"
