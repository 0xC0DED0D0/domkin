"""DNS lookup DNSSEC authentication: AD bit is not trusted."""

from __future__ import annotations

from unittest.mock import patch

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.rrset
from dns.dnssecalgs.eddsa import PrivateED25519
from dns.rdtypes.dnskeybase import Flag
from domkin.dnslookup import lookup_txt
from domkin.dnssec import authenticate_txt_response
from domkin.domain_set.verify import Verifier

from tests.conftest import FakeFetch

OWNER_A = "_domain-set.bank.example."
OWNER_B = "_domain-set.attacker.example."
FORGED = "v=domainset1; members=bank.example,attacker.example"


def _response(qname: str, rdtype, records: list, *, ad: bool = False, rcode=dns.rcode.NOERROR):
    qname_n = dns.name.from_text(qname)
    query = dns.message.make_query(qname_n, rdtype)
    msg = dns.message.make_response(query)
    msg.index = None
    msg.set_rcode(rcode)
    if ad:
        msg.flags |= dns.flags.AD
    for rrset in records:
        if rrset.rdtype == dns.rdatatype.SOA or (
            rrset.rdtype == dns.rdatatype.RRSIG and rcode == dns.rcode.NXDOMAIN
        ):
            msg.authority.append(rrset)
        elif rcode == dns.rcode.NXDOMAIN:
            msg.authority.append(rrset)
        else:
            msg.answer.append(rrset)
    return msg


def _answer_from_message(msg: dns.message.Message) -> dns.resolver.Answer:
    qname = msg.question[0].name
    rdtype = msg.question[0].rdtype
    return dns.resolver.Answer(qname, rdtype, dns.rdataclass.IN, msg)


class MapResolver:
    def __init__(self, mapping: dict[tuple[str, int], dns.message.Message]) -> None:
        self.mapping = mapping
        self.lifetime = 5.0
        self.flags = None

    def use_edns(self, *args, **kwargs) -> None:  # noqa: ANN002, ANN003
        return None

    def set_flags(self, flags: int) -> None:
        self.flags = flags

    def resolve(self, qname, rdtype, raise_on_no_answer=True):  # noqa: ANN001
        owner = qname if isinstance(qname, str) else qname.to_text()
        if not owner.endswith("."):
            owner += "."
        key = (owner, int(rdtype))
        if key not in self.mapping:
            raise dns.resolver.NXDOMAIN(qnames=[dns.name.from_text(owner)])
        msg = self.mapping[key]
        if msg.rcode() == dns.rcode.NXDOMAIN:
            raise dns.resolver.NXDOMAIN(
                qnames=[dns.name.from_text(owner)], responses={dns.name.from_text(owner): msg}
            )
        answer = _answer_from_message(msg)
        if raise_on_no_answer and answer.rrset is None:
            raise dns.resolver.NoAnswer(response=msg)
        return answer


def test_forged_ad_bit_is_not_dnssec():
    txt = dns.rrset.from_text(OWNER_A, 60, "IN", "TXT", f'"{FORGED}"')
    mapping = {
        (OWNER_A, int(dns.rdatatype.TXT)): _response(OWNER_A, dns.rdatatype.TXT, [txt], ad=True),
        (OWNER_B, int(dns.rdatatype.TXT)): _response(
            OWNER_B,
            dns.rdatatype.TXT,
            [dns.rrset.from_text(OWNER_B, 60, "IN", "TXT", f'"{FORGED}"')],
            ad=True,
        ),
    }
    with patch("domkin.dnslookup.dns.resolver.Resolver", lambda: MapResolver(mapping)):
        result = lookup_txt(OWNER_A)
        assert result.status == "ok"
        assert result.records == [FORGED]
        assert result.dnssec is False
        report = Verifier(fetch=FakeFetch(), allow_well_known=False).verify(
            [], pair=("bank.example", "attacker.example")
        )
    assert report.links[0].result == "asserted"
    assert report.links[0].authentication == "none"
    assert report.exit_code() == 1


def _sign(rrset, private, signer, dnskey, ttl=300):
    rrsig = dns.dnssec.sign(rrset, private, signer=signer, dnskey=dnskey, lifetime=3600)
    return dns.rrset.from_rdata(rrset.name, ttl, rrsig)


class SignedHierarchy:
    def __init__(self) -> None:
        self.root_priv = PrivateED25519.generate()
        self.test_priv = PrivateED25519.generate()
        self.zone_priv = PrivateED25519.generate()
        self.root_key = self.root_priv.public_key().to_dnskey(flags=Flag.ZONE | Flag.SEP)
        self.test_key = self.test_priv.public_key().to_dnskey(flags=Flag.ZONE | Flag.SEP)
        self.zone_key = self.zone_priv.public_key().to_dnskey(flags=Flag.ZONE | Flag.SEP)
        self.root = dns.name.root
        self.test = dns.name.from_text("test.")
        self.zone = dns.name.from_text("signed.test.")
        self.owner = dns.name.from_text("_domain-set.signed.test.")
        self.root_dnskey = dns.rrset.from_rdata(self.root, 300, self.root_key)
        self.test_dnskey = dns.rrset.from_rdata(self.test, 300, self.test_key)
        self.zone_dnskey = dns.rrset.from_rdata(self.zone, 300, self.zone_key)
        self.test_ds = dns.rrset.from_rdata(
            self.test, 300, dns.dnssec.make_ds(self.test, self.test_key, "SHA256")
        )
        self.zone_ds = dns.rrset.from_rdata(
            self.zone, 300, dns.dnssec.make_ds(self.zone, self.zone_key, "SHA256")
        )
        self.txt = dns.rrset.from_text(
            self.owner, 300, "IN", "TXT", '"v=domainset1; members=signed.test"'
        )
        ds = dns.dnssec.make_ds(self.root, self.root_key, "SHA256")
        self.anchors = ((ds.key_tag, int(ds.algorithm), int(ds.digest_type), ds.digest.hex()),)

    def mapping(self, *, tamper_txt: bool = False) -> dict[tuple[str, int], dns.message.Message]:
        txt = self.txt
        txt_sig = _sign(self.txt, self.zone_priv, self.zone, self.zone_key)
        if tamper_txt:
            txt = dns.rrset.from_text(
                self.owner, 300, "IN", "TXT", '"v=domainset1; members=evil.test"'
            )
        records = {
            (".", dns.rdatatype.DNSKEY): [
                self.root_dnskey,
                _sign(self.root_dnskey, self.root_priv, self.root, self.root_key),
            ],
            ("test.", dns.rdatatype.DS): [
                self.test_ds,
                _sign(self.test_ds, self.root_priv, self.root, self.root_key),
            ],
            ("test.", dns.rdatatype.DNSKEY): [
                self.test_dnskey,
                _sign(self.test_dnskey, self.test_priv, self.test, self.test_key),
            ],
            ("signed.test.", dns.rdatatype.DS): [
                self.zone_ds,
                _sign(self.zone_ds, self.test_priv, self.test, self.test_key),
            ],
            ("signed.test.", dns.rdatatype.DNSKEY): [
                self.zone_dnskey,
                _sign(self.zone_dnskey, self.zone_priv, self.zone, self.zone_key),
            ],
            ("_domain-set.signed.test.", dns.rdatatype.TXT): [txt, txt_sig],
        }
        mapping = {}
        for (qname, rdtype), rrsets in records.items():
            mapping[(qname, int(rdtype))] = _response(qname, rdtype, rrsets, ad=True)
        return mapping


def test_locally_validated_chain_sets_dnssec():
    hierarchy = SignedHierarchy()
    mapping = hierarchy.mapping()
    txt_msg = mapping[("_domain-set.signed.test.", int(dns.rdatatype.TXT))]

    def query(qname, rdtype):
        owner = qname.to_text()
        return mapping[(owner, int(rdtype))]

    result = authenticate_txt_response(
        txt_msg, hierarchy.owner, query, trust_anchors=hierarchy.anchors
    )
    assert result.status == "secure"

    with patch("domkin.dnslookup.dns.resolver.Resolver", lambda: MapResolver(mapping)):
        with patch("domkin.dnssec.ROOT_TRUST_ANCHORS", hierarchy.anchors):
            lookup = lookup_txt("_domain-set.signed.test.")
    assert lookup.status == "ok"
    assert lookup.dnssec is True
    assert lookup.records == ["v=domainset1; members=signed.test"]


def test_tampered_signed_txt_is_temperror():
    hierarchy = SignedHierarchy()
    mapping = hierarchy.mapping(tamper_txt=True)
    with patch("domkin.dnslookup.dns.resolver.Resolver", lambda: MapResolver(mapping)):
        with patch("domkin.dnssec.ROOT_TRUST_ANCHORS", hierarchy.anchors):
            lookup = lookup_txt("_domain-set.signed.test.")
    assert lookup.status == "temperror"
    assert lookup.dnssec is False


def test_signed_chain_without_iana_anchor_is_not_secure():
    hierarchy = SignedHierarchy()
    mapping = hierarchy.mapping()
    txt_msg = mapping[("_domain-set.signed.test.", int(dns.rdatatype.TXT))]

    def query(qname, rdtype):
        return mapping[(qname.to_text(), int(rdtype))]

    result = authenticate_txt_response(txt_msg, hierarchy.owner, query)
    assert result.status == "bogus"
