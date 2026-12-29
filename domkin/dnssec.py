"""Local DNSSEC validation against the IANA root trust anchors."""

from __future__ import annotations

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
MAX_CHAIN = 16
MAX_CNAME = 8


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
        if response.rcode() == dns.rcode.NXDOMAIN or not _has_txt_answer(response, owner):
            return validator.authenticate_denial(response, owner)
        return validator.authenticate_positive(response, owner)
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
            response = _exception_response(exc)
            if response is None:
                raise DnssecTempError("NXDOMAIN without a DNS response") from exc
            return response
        except dns.resolver.NoAnswer as exc:
            response = _exception_response(exc)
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
        self._keys: dict[dns.name.Name, dns.rrset.RRset | None] = {}

    def authenticate_positive(
        self, response: dns.message.Message, qname: dns.name.Name
    ) -> ValidationResult:
        current = qname
        seen: set[dns.name.Name] = set()
        for _ in range(MAX_CNAME):
            if current in seen:
                raise _Bogus("CNAME loop")
            seen.add(current)
            cname = _find_rrset(response, current, dns.rdatatype.CNAME)
            dname = _find_dname(response, current)
            txt = _find_rrset(response, current, dns.rdatatype.TXT)
            if dname is not None:
                # DNAME synthesis is uncommon for these owner names; fail closed.
                self._validate_rrset(response, dname)
                raise _Insecure()
            if cname is not None:
                self._validate_rrset(response, cname)
                current = cname[0].target
                continue
            if txt is None:
                raise _Insecure()
            self._validate_rrset(response, txt)
            return ValidationResult(SECURE)
        raise _Bogus("CNAME chain too long")

    def authenticate_denial(
        self, response: dns.message.Message, qname: dns.name.Name
    ) -> ValidationResult:
        nsec_rrsets = [
            rrset
            for rrset in list(response.answer) + list(response.authority)
            if rrset.rdtype == dns.rdatatype.NSEC
        ]
        if not nsec_rrsets:
            # NSEC3 and unsigned denials are left unauthenticated.
            if _section_has_rrsig(response):
                soa = _find_soa(response, qname)
                if soa is not None:
                    self._validate_rrset(response, soa, section_hint=response.authority)
            return ValidationResult(INSECURE)
        for nsec in nsec_rrsets:
            self._validate_rrset(response, nsec, section_hint=response.authority)
        soa = _find_soa(response, qname)
        if soa is not None:
            self._validate_rrset(response, soa, section_hint=response.authority)
        if response.rcode() == dns.rcode.NXDOMAIN:
            if not _nsec_proves_nxdomain(nsec_rrsets, qname):
                raise _Bogus("NSEC records do not prove NXDOMAIN")
        elif not _nsec_proves_nodata(nsec_rrsets, qname, dns.rdatatype.TXT):
            raise _Bogus("NSEC records do not prove NODATA")
        return ValidationResult(SECURE)

    def _validate_rrset(
        self,
        response: dns.message.Message,
        rrset: dns.rrset.RRset,
        section_hint: list | None = None,
    ) -> None:
        rrsig = _find_rrsig(response, rrset.name, rrset.rdtype, section_hint)
        if rrsig is None:
            raise _Insecure()
        signer = _signer_name(rrsig)
        keys = self._authenticated_keys(signer)
        if keys is None:
            raise _Insecure()
        to_validate = _rrset_for_signature(rrset, rrsig)
        try:
            dns.dnssec.validate(to_validate, rrsig, {signer: keys})
        except dns.dnssec.ValidationFailure as exc:
            raise _Bogus(f"RRSIG validation failed for {rrset.name}") from exc

    def _authenticated_keys(self, zone: dns.name.Name) -> dns.rrset.RRset | None:
        zone = zone.canonicalize()
        if zone in self._keys:
            return self._keys[zone]
        if len(self._keys) > MAX_CHAIN:
            raise _Bogus("DNSSEC chain too long")
        dnskey, dnskey_sig, _dnskey_msg = self._fetch_rrset(zone, dns.rdatatype.DNSKEY)
        if dnskey is None:
            self._keys[zone] = None
            return None
        if dnskey_sig is None:
            raise _Bogus(f"DNSKEY RRset at {zone} is unsigned")
        if zone == dns.name.root:
            self._authenticate_root(dnskey, dnskey_sig)
            self._keys[zone] = dnskey
            return dnskey
        parent = zone.parent()
        parent_keys = self._authenticated_keys(parent)
        if parent_keys is None:
            self._keys[zone] = None
            return None
        ds, ds_sig, _ds_msg = self._fetch_rrset(zone, dns.rdatatype.DS)
        if ds is None:
            # Secure parent with no DS is an insecure delegation.
            self._keys[zone] = None
            return None
        if ds_sig is None:
            raise _Bogus(f"DS RRset at {zone} is unsigned")
        try:
            dns.dnssec.validate(ds, ds_sig, {parent: parent_keys})
        except dns.dnssec.ValidationFailure as exc:
            raise _Bogus(f"DS RRSIG validation failed for {zone}") from exc
        matched = _keys_matching_ds(zone, dnskey, ds)
        if not matched:
            raise _Bogus(f"no DNSKEY at {zone} matches a DS record")
        try:
            dns.dnssec.validate(dnskey, dnskey_sig, {zone: dnskey})
        except dns.dnssec.ValidationFailure as exc:
            raise _Bogus(f"DNSKEY RRSIG validation failed for {zone}") from exc
        self._keys[zone] = dnskey
        return dnskey

    def _authenticate_root(self, dnskey: dns.rrset.RRset, dnskey_sig: dns.rrset.RRset) -> None:
        matched = []
        for key in dnskey:
            if not isinstance(key, dns.rdtypes.dnskeybase.DNSKEYBase):
                continue
            if int(key.flags) & dns.rdtypes.dnskeybase.Flag.REVOKE:
                continue
            for tag, algorithm, digest_type, digest in self.trust_anchors:
                if dns.dnssec.key_id(key) != tag or int(key.algorithm) != algorithm:
                    continue
                ds = dns.dnssec.make_ds(dns.name.root, key, digest_type, validating=True)
                if ds.digest.hex().upper() == digest.upper():
                    matched.append(key)
                    break
        if not matched:
            raise _Bogus("root DNSKEY RRset does not match a trust anchor")
        try:
            dns.dnssec.validate(dnskey, dnskey_sig, {dns.name.root: dnskey})
        except dns.dnssec.ValidationFailure as exc:
            raise _Bogus("root DNSKEY RRSIG validation failed") from exc

    def _fetch_rrset(
        self, qname: dns.name.Name, rdtype: dns.rdatatype.RdataType
    ) -> tuple[dns.rrset.RRset | None, dns.rrset.RRset | None, dns.message.Message]:
        response = self.query(qname, rdtype)
        rrset = _find_rrset(response, qname, rdtype)
        if rrset is None:
            rrset = _find_rrset(response, qname, rdtype, response.authority)
        rrsig = _find_rrsig(response, qname, rdtype)
        return rrset, rrsig, response


def _exception_response(exc: Exception) -> dns.message.Message | None:
    if hasattr(exc, "response"):
        try:
            return exc.response()
        except Exception:
            return None
    return None


def _has_txt_answer(response: dns.message.Message, qname: dns.name.Name) -> bool:
    current = qname
    for _ in range(MAX_CNAME):
        if _find_rrset(response, current, dns.rdatatype.TXT) is not None:
            return True
        cname = _find_rrset(response, current, dns.rdatatype.CNAME)
        if cname is None:
            return False
        current = cname[0].target
    return False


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


def _section_has_rrsig(response: dns.message.Message) -> bool:
    for sect in (response.answer, response.authority):
        for rrset in sect:
            if rrset.rdtype == dns.rdatatype.RRSIG:
                return True
    return False


def _signer_name(rrsig: dns.rrset.RRset) -> dns.name.Name:
    signer = rrsig[0].signer
    if not signer.is_absolute():
        signer = signer.concatenate(dns.name.root)
    return signer.canonicalize()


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


def _nsec_types(nsec_rdata: object) -> set[int]:
    windows = getattr(nsec_rdata, "windows", ())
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
            if _nsec_covers(rrset.name, rdata.next, qname):
                covered = True
    return covered


def _nsec_proves_nodata(
    nsec_rrsets: list[dns.rrset.RRset], qname: dns.name.Name, rdtype: dns.rdatatype.RdataType
) -> bool:
    for rrset in nsec_rrsets:
        if rrset.name != qname:
            continue
        for rdata in rrset:
            types = _nsec_types(rdata)
            if rdtype in types or dns.rdatatype.CNAME in types:
                return False
            return True
    return False
