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
from domkin.dnssec import authenticate_txt_response, exception_response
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
        assert result.dnssec is False
        report = Verifier(fetch=FakeFetch(), allow_well_known=False).verify(
            [], pair=("bank.example", "attacker.example")
        )
    assert report.links[0].result != "confirmed"
    assert report.links[0].authentication != "dnssec"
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
        nsec = dns.rrset.from_text(
            self.owner,
            300,
            "IN",
            "NSEC",
            "signed.test. TXT RRSIG NSEC",
        )
        mapping[(self.owner.to_text(), int(dns.rdatatype.DS))] = _response(
            self.owner.to_text(),
            dns.rdatatype.DS,
            [nsec, _sign(nsec, self.zone_priv, self.zone, self.zone_key)],
            ad=True,
        )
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


def _query_from(mapping):
    def query(qname, rdtype):
        key = (qname.to_text(), int(rdtype))
        if key in mapping:
            return mapping[key]
        return _response(qname.to_text(), rdtype, [], ad=True)

    return query


def _validate(hierarchy, mapping, owner=None, message=None):
    owner = owner or hierarchy.owner
    message = message or mapping[(owner.to_text(), int(dns.rdatatype.TXT))]
    return authenticate_txt_response(
        message, owner, _query_from(mapping), trust_anchors=hierarchy.anchors
    )


def test_forged_root_dnskey_rrset_is_rejected():
    hierarchy = SignedHierarchy()
    mapping = hierarchy.mapping()
    attacker = PrivateED25519.generate()
    attacker_key = attacker.public_key().to_dnskey(flags=Flag.ZONE | Flag.SEP)
    forged_root = dns.rrset.from_rdata_list(hierarchy.root, 300, [hierarchy.root_key, attacker_key])
    mapping[(".", int(dns.rdatatype.DNSKEY))] = _response(
        ".",
        dns.rdatatype.DNSKEY,
        [forged_root, _sign(forged_root, attacker, hierarchy.root, attacker_key)],
        ad=True,
    )
    result = _validate(hierarchy, mapping)
    assert result.status == "bogus"
    assert result.secure is False


def test_forged_child_dnskey_rrset_is_rejected():
    hierarchy = SignedHierarchy()
    mapping = hierarchy.mapping()
    attacker = PrivateED25519.generate()
    attacker_key = attacker.public_key().to_dnskey(flags=Flag.ZONE | Flag.SEP)
    forged_dnskey = dns.rrset.from_rdata_list(
        hierarchy.zone, 300, [hierarchy.zone_key, attacker_key]
    )
    mapping[("signed.test.", int(dns.rdatatype.DNSKEY))] = _response(
        "signed.test.",
        dns.rdatatype.DNSKEY,
        [forged_dnskey, _sign(forged_dnskey, attacker, hierarchy.zone, attacker_key)],
        ad=True,
    )
    forged_txt = dns.rrset.from_text(
        hierarchy.owner, 300, "IN", "TXT", '"v=domainset1; members=evil.test"'
    )
    mapping[("_domain-set.signed.test.", int(dns.rdatatype.TXT))] = _response(
        "_domain-set.signed.test.",
        dns.rdatatype.TXT,
        [forged_txt, _sign(forged_txt, attacker, hierarchy.zone, attacker_key)],
        ad=True,
    )
    result = _validate(hierarchy, mapping)
    assert result.status == "bogus"
    assert result.secure is False


def test_stripped_txt_rrsig_on_signed_zone_is_bogus():
    hierarchy = SignedHierarchy()
    mapping = hierarchy.mapping()
    mapping[("_domain-set.signed.test.", int(dns.rdatatype.TXT))] = _response(
        "_domain-set.signed.test.",
        dns.rdatatype.TXT,
        [hierarchy.txt],
        ad=True,
    )
    result = _validate(hierarchy, mapping)
    assert result.status == "bogus"


def test_stripped_ds_without_denial_proof_is_bogus():
    hierarchy = SignedHierarchy()
    mapping = hierarchy.mapping()
    mapping[("signed.test.", int(dns.rdatatype.DS))] = _response(
        "signed.test.", dns.rdatatype.DS, [], ad=True
    )
    result = _validate(hierarchy, mapping)
    assert result.status == "bogus"


def test_stripped_ds_with_nsec_proof_is_insecure():
    hierarchy = SignedHierarchy()
    mapping = hierarchy.mapping()
    nsec = dns.rrset.from_text("signed.test.", 300, "IN", "NSEC", "z.test. NS RRSIG NSEC")
    mapping[("signed.test.", int(dns.rdatatype.DS))] = _response(
        "signed.test.",
        dns.rdatatype.DS,
        [nsec, _sign(nsec, hierarchy.test_priv, hierarchy.test, hierarchy.test_key)],
        ad=True,
    )
    mapping[("_domain-set.signed.test.", int(dns.rdatatype.TXT))] = _response(
        "_domain-set.signed.test.",
        dns.rdatatype.TXT,
        [hierarchy.txt],
        ad=True,
    )
    result = _validate(hierarchy, mapping)
    assert result.status == "insecure"
    assert result.secure is False


def _nsec3_for(name, zone, nxt_name, types, flags=0, salt=b"", iterations=0):
    owner_hash = dns.dnssec.nsec3_hash(name, salt, iterations, 1).rstrip("=").lower()
    next_hash = dns.dnssec.nsec3_hash(nxt_name, salt, iterations, 1).rstrip("=").lower()
    return _nsec3_from_hashes(owner_hash, next_hash, zone, types, flags, iterations)


def _nsec3_from_hashes(owner_hash, next_hash, zone, types, flags=0, iterations=0):
    owner = dns.name.from_text(owner_hash, zone)
    type_text = " ".join(dns.rdatatype.to_text(item) for item in types)
    return dns.rrset.from_text(
        owner,
        300,
        "IN",
        "NSEC3",
        f"1 {flags} {iterations} - {next_hash} {type_text}",
    )


def _covering_nsec3(zone, types, flags=0):
    """Return an NSEC3 that covers every hash except its owner hash."""
    return _nsec3_from_hashes(
        "0" * 32,
        "v" * 32,
        zone,
        types,
        flags=flags,
    )


def test_stripped_ds_with_nsec3_proof_is_insecure():
    hierarchy = SignedHierarchy()
    mapping = hierarchy.mapping()
    nsec3 = _nsec3_for(
        hierarchy.zone,
        hierarchy.test,
        dns.name.from_text("z.test."),
        [dns.rdatatype.NS, dns.rdatatype.RRSIG],
    )
    mapping[("signed.test.", int(dns.rdatatype.DS))] = _response(
        "signed.test.",
        dns.rdatatype.DS,
        [nsec3, _sign(nsec3, hierarchy.test_priv, hierarchy.test, hierarchy.test_key)],
        ad=True,
    )
    mapping[("_domain-set.signed.test.", int(dns.rdatatype.TXT))] = _response(
        "_domain-set.signed.test.",
        dns.rdatatype.TXT,
        [hierarchy.txt],
        ad=True,
    )
    result = _validate(hierarchy, mapping)
    assert result.status == "insecure"
    assert result.secure is False


def test_ent_delegation_walk_validates_signed_child():
    root_priv = PrivateED25519.generate()
    test_priv = PrivateED25519.generate()
    zone_priv = PrivateED25519.generate()
    root_key = root_priv.public_key().to_dnskey(flags=Flag.ZONE | Flag.SEP)
    test_key = test_priv.public_key().to_dnskey(flags=Flag.ZONE | Flag.SEP)
    zone_key = zone_priv.public_key().to_dnskey(flags=Flag.ZONE | Flag.SEP)
    root = dns.name.root
    test = dns.name.from_text("test.")
    zone = dns.name.from_text("leaf.ent.test.")
    owner = dns.name.from_text("_domain-set.leaf.ent.test.")
    root_dnskey = dns.rrset.from_rdata(root, 300, root_key)
    test_dnskey = dns.rrset.from_rdata(test, 300, test_key)
    zone_dnskey = dns.rrset.from_rdata(zone, 300, zone_key)
    test_ds = dns.rrset.from_rdata(test, 300, dns.dnssec.make_ds(test, test_key, "SHA256"))
    zone_ds = dns.rrset.from_rdata(zone, 300, dns.dnssec.make_ds(zone, zone_key, "SHA256"))
    txt = dns.rrset.from_text(owner, 300, "IN", "TXT", '"v=domainset1; members=leaf.ent.test"')
    anchors = (
        (
            dns.dnssec.make_ds(root, root_key, "SHA256").key_tag,
            15,
            2,
            dns.dnssec.make_ds(root, root_key, "SHA256").digest.hex(),
        ),
    )
    ent_nsec = dns.rrset.from_text("ent.test.", 300, "IN", "NSEC", "leaf.ent.test. RRSIG NSEC")
    owner_nsec = dns.rrset.from_text(owner, 300, "IN", "NSEC", "leaf.ent.test. TXT RRSIG NSEC")
    records = {
        (".", dns.rdatatype.DNSKEY): [root_dnskey, _sign(root_dnskey, root_priv, root, root_key)],
        ("test.", dns.rdatatype.DS): [test_ds, _sign(test_ds, root_priv, root, root_key)],
        ("test.", dns.rdatatype.DNSKEY): [
            test_dnskey,
            _sign(test_dnskey, test_priv, test, test_key),
        ],
        ("ent.test.", dns.rdatatype.DS): [ent_nsec, _sign(ent_nsec, test_priv, test, test_key)],
        ("leaf.ent.test.", dns.rdatatype.DS): [
            zone_ds,
            _sign(zone_ds, test_priv, test, test_key),
        ],
        ("leaf.ent.test.", dns.rdatatype.DNSKEY): [
            zone_dnskey,
            _sign(zone_dnskey, zone_priv, zone, zone_key),
        ],
        ("_domain-set.leaf.ent.test.", dns.rdatatype.TXT): [
            txt,
            _sign(txt, zone_priv, zone, zone_key),
        ],
        ("_domain-set.leaf.ent.test.", dns.rdatatype.DS): [
            owner_nsec,
            _sign(owner_nsec, zone_priv, zone, zone_key),
        ],
    }
    mapping = {
        (qname, int(rdtype)): _response(qname, rdtype, rrsets, ad=True)
        for (qname, rdtype), rrsets in records.items()
    }
    txt_msg = mapping[("_domain-set.leaf.ent.test.", int(dns.rdatatype.TXT))]
    result = authenticate_txt_response(txt_msg, owner, _query_from(mapping), trust_anchors=anchors)
    assert result.status == "secure"


def test_cname_nsec_nodata_uses_canonical_target():
    hierarchy = SignedHierarchy()
    mapping = hierarchy.mapping()
    alias = dns.name.from_text("alias.signed.test.")
    target = dns.name.from_text("www.signed.test.")
    cname = dns.rrset.from_text(alias, 300, "IN", "CNAME", "www.signed.test.")
    nsec = dns.rrset.from_text(target, 300, "IN", "NSEC", "signed.test. A RRSIG NSEC")
    message = _response(
        alias.to_text(),
        dns.rdatatype.TXT,
        [
            cname,
            _sign(cname, hierarchy.zone_priv, hierarchy.zone, hierarchy.zone_key),
            nsec,
            _sign(nsec, hierarchy.zone_priv, hierarchy.zone, hierarchy.zone_key),
        ],
        ad=True,
    )
    mapping[(alias.to_text(), int(dns.rdatatype.TXT))] = message
    alias_nsec = dns.rrset.from_text(alias, 300, "IN", "NSEC", "signed.test. CNAME RRSIG NSEC")
    mapping[(alias.to_text(), int(dns.rdatatype.DS))] = _response(
        alias.to_text(),
        dns.rdatatype.DS,
        [alias_nsec, _sign(alias_nsec, hierarchy.zone_priv, hierarchy.zone, hierarchy.zone_key)],
        ad=True,
    )
    target_nsec = dns.rrset.from_text(target, 300, "IN", "NSEC", "signed.test. A RRSIG NSEC")
    mapping[(target.to_text(), int(dns.rdatatype.DS))] = _response(
        target.to_text(),
        dns.rdatatype.DS,
        [
            target_nsec,
            _sign(target_nsec, hierarchy.zone_priv, hierarchy.zone, hierarchy.zone_key),
        ],
        ad=True,
    )
    result = authenticate_txt_response(
        message, alias, _query_from(mapping), trust_anchors=hierarchy.anchors
    )
    assert result.status == "secure"


def test_nxdomain_exception_preserves_authority_and_validates():
    hierarchy = SignedHierarchy()
    mapping = hierarchy.mapping()
    missing = dns.name.from_text("missing.signed.test.")
    nsec = dns.rrset.from_text(
        "signed.test.", 300, "IN", "NSEC", "z.signed.test. SOA NS RRSIG NSEC DNSKEY"
    )
    # Cover missing.signed.test. by spanning from apex to a later name.
    nsec = dns.rrset.from_text(
        "aaa.signed.test.", 300, "IN", "NSEC", "zzz.signed.test. A RRSIG NSEC"
    )
    soa = dns.rrset.from_text(
        "signed.test.",
        300,
        "IN",
        "SOA",
        "ns.signed.test. hostmaster.signed.test. 1 3600 600 86400 300",
    )
    nx_msg = _response(
        missing.to_text(),
        dns.rdatatype.TXT,
        [
            soa,
            _sign(soa, hierarchy.zone_priv, hierarchy.zone, hierarchy.zone_key),
            nsec,
            _sign(nsec, hierarchy.zone_priv, hierarchy.zone, hierarchy.zone_key),
        ],
        ad=True,
        rcode=dns.rcode.NXDOMAIN,
    )
    mapping[(missing.to_text(), int(dns.rdatatype.TXT))] = nx_msg
    miss_nsec = dns.rrset.from_text(
        "aaa.signed.test.", 300, "IN", "NSEC", "zzz.signed.test. A RRSIG NSEC"
    )
    mapping[(missing.to_text(), int(dns.rdatatype.DS))] = _response(
        missing.to_text(),
        dns.rdatatype.DS,
        [miss_nsec, _sign(miss_nsec, hierarchy.zone_priv, hierarchy.zone, hierarchy.zone_key)],
        ad=True,
        rcode=dns.rcode.NXDOMAIN,
    )
    extracted = dns.resolver.NXDOMAIN(qnames=[missing], responses={missing: nx_msg})
    preserved = exception_response(extracted, missing)
    assert preserved is not None
    assert any(rrset.rdtype == dns.rdatatype.NSEC for rrset in preserved.authority)

    with patch("domkin.dnslookup.dns.resolver.Resolver", lambda: MapResolver(mapping)):
        with patch("domkin.dnssec.ROOT_TRUST_ANCHORS", hierarchy.anchors):
            lookup = lookup_txt(missing.to_text())
    assert lookup.status == "nxdomain"
    assert lookup.dnssec is True


def test_nsec3_denial_validates_against_signer_zone():
    hierarchy = SignedHierarchy()
    mapping = hierarchy.mapping()
    missing = dns.name.from_text("gone.signed.test.")
    apex = _nsec3_for(
        hierarchy.zone,
        hierarchy.zone,
        dns.name.from_text("www.signed.test."),
        [dns.rdatatype.SOA, dns.rdatatype.NS, dns.rdatatype.RRSIG, dns.rdatatype.DNSKEY],
    )
    cover = _covering_nsec3(
        hierarchy.zone,
        [dns.rdatatype.A, dns.rdatatype.RRSIG, dns.rdatatype.NSEC3],
    )
    soa = dns.rrset.from_text(
        "signed.test.",
        300,
        "IN",
        "SOA",
        "ns.signed.test. hostmaster.signed.test. 1 3600 600 86400 300",
    )
    message = _response(
        missing.to_text(),
        dns.rdatatype.TXT,
        [
            soa,
            _sign(soa, hierarchy.zone_priv, hierarchy.zone, hierarchy.zone_key),
            apex,
            _sign(apex, hierarchy.zone_priv, hierarchy.zone, hierarchy.zone_key),
            cover,
            _sign(cover, hierarchy.zone_priv, hierarchy.zone, hierarchy.zone_key),
        ],
        ad=True,
        rcode=dns.rcode.NXDOMAIN,
    )
    mapping[(missing.to_text(), int(dns.rdatatype.TXT))] = message
    mapping[(missing.to_text(), int(dns.rdatatype.DS))] = _response(
        missing.to_text(),
        dns.rdatatype.DS,
        [
            apex,
            _sign(apex, hierarchy.zone_priv, hierarchy.zone, hierarchy.zone_key),
            cover,
            _sign(cover, hierarchy.zone_priv, hierarchy.zone, hierarchy.zone_key),
        ],
        ad=True,
        rcode=dns.rcode.NXDOMAIN,
    )
    result = authenticate_txt_response(
        message, missing, _query_from(mapping), trust_anchors=hierarchy.anchors
    )
    assert result.status == "secure"


def test_nsec3_unsigned_child_ds_absence_without_optout():
    hierarchy = SignedHierarchy()
    mapping = hierarchy.mapping()
    child = dns.name.from_text("unsigned.test.")
    nsec3 = _nsec3_for(
        child,
        hierarchy.test,
        dns.name.from_text("z.test."),
        [dns.rdatatype.NS, dns.rdatatype.RRSIG],
        flags=0,
    )
    mapping[("unsigned.test.", int(dns.rdatatype.DS))] = _response(
        "unsigned.test.",
        dns.rdatatype.DS,
        [nsec3, _sign(nsec3, hierarchy.test_priv, hierarchy.test, hierarchy.test_key)],
        ad=True,
    )
    owner = dns.name.from_text("_domain-set.unsigned.test.")
    txt = dns.rrset.from_text(owner, 300, "IN", "TXT", '"v=domainset1; members=unsigned.test"')
    mapping[(owner.to_text(), int(dns.rdatatype.TXT))] = _response(
        owner.to_text(), dns.rdatatype.TXT, [txt], ad=True
    )
    mapping[(owner.to_text(), int(dns.rdatatype.DS))] = _response(
        owner.to_text(), dns.rdatatype.DS, [], ad=True
    )
    result = authenticate_txt_response(
        mapping[(owner.to_text(), int(dns.rdatatype.TXT))],
        owner,
        _query_from(mapping),
        trust_anchors=hierarchy.anchors,
    )
    assert result.status == "insecure"
    assert result.secure is False


def test_nsec3_ent_or_missing_intermediate_without_optout():
    hierarchy = SignedHierarchy()
    mapping = hierarchy.mapping()
    apex = _nsec3_for(
        hierarchy.zone,
        hierarchy.zone,
        dns.name.from_text("zzz.signed.test."),
        [dns.rdatatype.SOA, dns.rdatatype.NS, dns.rdatatype.RRSIG, dns.rdatatype.DNSKEY],
    )
    cover = _covering_nsec3(
        hierarchy.zone,
        [dns.rdatatype.A, dns.rdatatype.RRSIG, dns.rdatatype.NSEC3],
    )
    ent = dns.name.from_text("ent.signed.test.")
    mapping[(ent.to_text(), int(dns.rdatatype.DS))] = _response(
        ent.to_text(),
        dns.rdatatype.DS,
        [
            apex,
            _sign(apex, hierarchy.zone_priv, hierarchy.zone, hierarchy.zone_key),
            cover,
            _sign(cover, hierarchy.zone_priv, hierarchy.zone, hierarchy.zone_key),
        ],
        ad=True,
    )
    owner = dns.name.from_text("_domain-set.leaf.ent.signed.test.")
    # leaf is a signed cut under the ENT; DS for leaf is published in signed.test.
    leaf = dns.name.from_text("leaf.ent.signed.test.")
    leaf_priv = PrivateED25519.generate()
    leaf_key = leaf_priv.public_key().to_dnskey(flags=Flag.ZONE | Flag.SEP)
    leaf_dnskey = dns.rrset.from_rdata(leaf, 300, leaf_key)
    leaf_ds = dns.rrset.from_rdata(leaf, 300, dns.dnssec.make_ds(leaf, leaf_key, "SHA256"))
    mapping[(leaf.to_text(), int(dns.rdatatype.DS))] = _response(
        leaf.to_text(),
        dns.rdatatype.DS,
        [leaf_ds, _sign(leaf_ds, hierarchy.zone_priv, hierarchy.zone, hierarchy.zone_key)],
        ad=True,
    )
    mapping[(leaf.to_text(), int(dns.rdatatype.DNSKEY))] = _response(
        leaf.to_text(),
        dns.rdatatype.DNSKEY,
        [leaf_dnskey, _sign(leaf_dnskey, leaf_priv, leaf, leaf_key)],
        ad=True,
    )
    txt = dns.rrset.from_text(
        owner, 300, "IN", "TXT", '"v=domainset1; members=leaf.ent.signed.test"'
    )
    mapping[(owner.to_text(), int(dns.rdatatype.TXT))] = _response(
        owner.to_text(),
        dns.rdatatype.TXT,
        [txt, _sign(txt, leaf_priv, leaf, leaf_key)],
        ad=True,
    )
    owner_nsec3 = _nsec3_for(
        owner,
        leaf,
        leaf,
        [dns.rdatatype.TXT, dns.rdatatype.RRSIG],
    )
    mapping[(owner.to_text(), int(dns.rdatatype.DS))] = _response(
        owner.to_text(),
        dns.rdatatype.DS,
        [owner_nsec3, _sign(owner_nsec3, leaf_priv, leaf, leaf_key)],
        ad=True,
    )
    result = authenticate_txt_response(
        mapping[(owner.to_text(), int(dns.rdatatype.TXT))],
        owner,
        _query_from(mapping),
        trust_anchors=hierarchy.anchors,
    )
    assert result.status == "secure"


def test_nsec_ent_nodata_proof():
    hierarchy = SignedHierarchy()
    mapping = hierarchy.mapping()
    ent = dns.name.from_text("ent.signed.test.")
    nsec = dns.rrset.from_text(
        "aaa.signed.test.", 300, "IN", "NSEC", "child.ent.signed.test. A RRSIG NSEC"
    )
    mapping[(ent.to_text(), int(dns.rdatatype.DS))] = _response(
        ent.to_text(),
        dns.rdatatype.DS,
        [nsec, _sign(nsec, hierarchy.zone_priv, hierarchy.zone, hierarchy.zone_key)],
        ad=True,
    )
    message = _response(
        ent.to_text(),
        dns.rdatatype.TXT,
        [nsec, _sign(nsec, hierarchy.zone_priv, hierarchy.zone, hierarchy.zone_key)],
        ad=True,
    )
    mapping[(ent.to_text(), int(dns.rdatatype.TXT))] = message
    result = authenticate_txt_response(
        message, ent, _query_from(mapping), trust_anchors=hierarchy.anchors
    )
    assert result.status == "secure"
