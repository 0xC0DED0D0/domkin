"""DNS TXT lookup with EDNS0, the DO bit, local DNSSEC validation, and RFC 8914 EDE."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

import dns.exception
import dns.flags
import dns.rdatatype
import dns.resolver

from domkin.dnssec import INDETERMINATE, authenticate_txt_response, resolver_query

# RFC 8914 codes that make a lookup unverifiable (draft-barrett-domain-set-00 §6.1).
UNVERIFIABLE_EDE = frozenset({4, 15, 16, 17, 18})
STALE_NXDOMAIN_EDE = 19


@dataclass
class TxtLookupResult:
    """Outcome of a TXT lookup at an underscored owner name."""

    qname: str
    status: str
    records: list[str] = field(default_factory=list)
    dnssec: bool = False
    ede_codes: list[int] = field(default_factory=list)
    error: str | None = None
    cname: bool = False
    dname: bool = False
    ttl: int | None = None
    rcode: str | None = None

    @property
    def unverifiable(self) -> bool:
        return any(code in UNVERIFIABLE_EDE for code in self.ede_codes)

    @property
    def stale_nxdomain(self) -> bool:
        return STALE_NXDOMAIN_EDE in self.ede_codes


LookupFn = Callable[[str], TxtLookupResult]


def lookup_txt(qname: str, *, lifetime: float = 5.0) -> TxtLookupResult:
    """Query TXT records for *qname* using EDNS0 and the DNSSEC OK bit."""
    owner = qname if qname.endswith(".") else f"{qname}."
    resolver = _make_resolver(lifetime)
    try:
        answer = resolver.resolve(owner, dns.rdatatype.TXT, raise_on_no_answer=True)
    except dns.resolver.NXDOMAIN as exc:
        return _from_exception(owner, "nxdomain", exc, resolver)
    except dns.resolver.NoAnswer as exc:
        return _from_exception(owner, "nodata", exc, resolver)
    except dns.resolver.LifetimeTimeout as exc:
        return TxtLookupResult(qname=owner, status="temperror", error=str(exc))
    except dns.resolver.NoNameservers as exc:
        return TxtLookupResult(qname=owner, status="temperror", error=str(exc))
    except dns.exception.Timeout as exc:
        return TxtLookupResult(qname=owner, status="temperror", error=str(exc))
    except dns.resolver.YXDOMAIN as exc:
        return TxtLookupResult(qname=owner, status="permerror", error=str(exc))
    except dns.exception.DNSException as exc:
        return TxtLookupResult(qname=owner, status="temperror", error=str(exc))

    response = answer.response
    ede_codes = _ede_codes(response)
    records = [_concat_txt(rdata) for rdata in answer]
    cname, dname = _alias_flags(response)
    result = TxtLookupResult(
        qname=owner,
        status="ok",
        records=records,
        dnssec=False,
        ede_codes=ede_codes,
        cname=cname,
        dname=dname,
        ttl=_answer_ttl(answer, response),
        rcode="noerror",
    )
    if result.unverifiable:
        result.status = "temperror"
        result.error = f"unverifiable DNS response (EDE {ede_codes})"
        return result
    return _apply_dnssec(result, response, owner, resolver)


def _make_resolver(lifetime: float) -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver()
    resolver.use_edns(edns=0, ednsflags=dns.flags.DO)
    resolver.lifetime = lifetime
    # CD lets a validating stub return the raw RRsets so this process can
    # check signatures itself instead of trusting the resolver AD bit.
    if hasattr(resolver, "set_flags"):
        resolver.set_flags(dns.flags.RD | dns.flags.CD)
    return resolver


def _apply_dnssec(
    result: TxtLookupResult,
    response: object,
    owner: str,
    resolver: dns.resolver.Resolver,
) -> TxtLookupResult:
    validation = authenticate_txt_response(response, owner, resolver_query(resolver))
    if validation.bogus or validation.status == INDETERMINATE:
        result.status = "temperror"
        result.dnssec = False
        result.error = validation.error or "DNSSEC validation failed"
        return result
    result.dnssec = validation.secure
    return result


def _from_exception(
    qname: str, status: str, exc: Exception, resolver: dns.resolver.Resolver
) -> TxtLookupResult:
    response = None
    if hasattr(exc, "response"):
        try:
            response = exc.response()
        except Exception:
            response = None
    ede_codes = _ede_codes(response) if response is not None else []
    cname, dname = _alias_flags(response)
    rcode = "nxdomain" if status == "nxdomain" else "noerror" if status == "nodata" else status
    result = TxtLookupResult(
        qname=qname,
        status=status,
        dnssec=False,
        ede_codes=ede_codes,
        error=str(exc),
        cname=cname,
        dname=dname,
        ttl=_negative_ttl(response),
        rcode=rcode,
    )
    if result.unverifiable:
        result.status = "temperror"
        result.error = f"unverifiable DNS response (EDE {ede_codes})"
        return result
    if result.stale_nxdomain and status == "nxdomain":
        result.status = "temperror"
        result.error = "stale NXDOMAIN (EDE 19) cannot corroborate absence"
        return result
    if response is None:
        return result
    return _apply_dnssec(result, response, qname, resolver)


def _ede_codes(response: object) -> list[int]:
    if response is None or not hasattr(response, "extended_errors"):
        return []
    codes: list[int] = []
    try:
        errors = response.extended_errors()
    except Exception:
        return []
    for option in errors:
        code = getattr(option, "code", None)
        if code is None:
            continue
        codes.append(int(code))
    return codes


def _concat_txt(rdata: object) -> str:
    strings = getattr(rdata, "strings", ())
    joined = b"".join(strings)
    return joined.decode("utf-8", errors="replace")


def _alias_flags(response: object) -> tuple[bool, bool]:
    """Return whether the answer section contains CNAME or DNAME records."""
    if response is None or not hasattr(response, "answer"):
        return False, False
    cname = False
    dname = False
    try:
        for rrset in response.answer:
            rdtype = getattr(rrset, "rdtype", None)
            if rdtype == dns.rdatatype.CNAME:
                cname = True
            elif rdtype == dns.rdatatype.DNAME:
                dname = True
    except Exception:
        return False, False
    return cname, dname


def _answer_ttl(answer: object, response: object) -> int | None:
    ttl = getattr(getattr(answer, "rrset", None), "ttl", None)
    if ttl is not None:
        return int(ttl)
    if response is None or not hasattr(response, "answer"):
        return None
    ttls = [int(rrset.ttl) for rrset in response.answer if hasattr(rrset, "ttl")]
    return min(ttls) if ttls else None


def _negative_ttl(response: object) -> int | None:
    """Return the RFC 2308 negative TTL from the SOA MINIMUM/TTL, if present."""
    if response is None or not hasattr(response, "authority"):
        return None
    try:
        for rrset in response.authority:
            if getattr(rrset, "rdtype", None) != dns.rdatatype.SOA:
                continue
            soa_ttl = int(rrset.ttl)
            minimum = None
            for rdata in rrset:
                minimum = getattr(rdata, "minimum", None)
                break
            if minimum is None:
                return soa_ttl
            return min(soa_ttl, int(minimum))
    except Exception:
        return None
    return None
