"""Section 6 verification procedure and Appendix C test vectors."""

from datetime import datetime, timezone

import pytest
from domkin.dac.https import HttpsFetchResult
from domkin.dac.records import confirmation_owner, marker_owner
from domkin.dac.verify import Verifier
from domkin.dnslookup import TxtLookupResult

TOKEN = "mfrggzdfmztwq2lknnwg23tpobyxe43u"
TOKEN26 = "mfrggzdfmztwq2lknnwg23tpob"
NOW = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
CLAIM = f"v=DAC1; p=bank.example; t={TOKEN}"
MARKER = "v=DAC1; r=mailto:abuse@bank.example"
CONFIRM = "v=DAC1; d=embank.example"


class FakeLookup:
    def __init__(self, mapping=None):
        self.mapping = mapping or {}

    def __call__(self, qname: str) -> TxtLookupResult:
        owner = qname if qname.endswith(".") else f"{qname}."
        if owner in self.mapping:
            return self.mapping[owner]
        if qname in self.mapping:
            return self.mapping[qname]
        return TxtLookupResult(qname=owner, status="nxdomain", rcode="nxdomain")


class FakeFetch:
    def __init__(self, mapping=None, default=None):
        self.mapping = mapping or {}
        self.default = default or HttpsFetchResult(
            url="", status=404, kind="not-confirmed", error="HTTP 404"
        )
        self.urls = []

    def __call__(self, url: str) -> HttpsFetchResult:
        self.urls.append(url)
        if url in self.mapping:
            result = self.mapping[url]
            result.url = url
            return result
        self.default.url = url
        return self.default


def txt_ok(qname, records, *, dnssec=False, cname=False, dname=False, ttl=3600):
    return TxtLookupResult(
        qname=qname if qname.endswith(".") else f"{qname}.",
        status="ok",
        records=records,
        dnssec=dnssec,
        cname=cname,
        dname=dname,
        ttl=ttl,
        rcode="noerror",
    )


def nodata(qname):
    return TxtLookupResult(qname=qname, status="nodata", rcode="noerror")


def temperror(qname):
    return TxtLookupResult(qname=qname, status="temperror", error="SERVFAIL")


def https_ok(body: str, *, content_type="text/plain", cache_control=None, freshness=3600):
    return HttpsFetchResult(
        url="",
        status=200,
        body=body.encode("ascii"),
        content_type=content_type,
        cache_control=cache_control,
        kind="ok",
        freshness=freshness,
    )


def base_zone(
    *,
    claim=CLAIM,
    marker=MARKER,
    confirm=CONFIRM,
    token=TOKEN,
    affiliated="embank.example",
):
    mapping = {
        marker_owner(affiliated): txt_ok(marker_owner(affiliated), [claim] if claim else []),
        marker_owner("bank.example"): txt_ok(
            marker_owner("bank.example"), [marker] if marker else []
        ),
        confirmation_owner(token, "bank.example"): txt_ok(
            confirmation_owner(token, "bank.example"), [confirm] if confirm else []
        ),
    }
    if claim is None:
        mapping[marker_owner(affiliated)] = TxtLookupResult(
            qname=marker_owner(affiliated), status="nxdomain"
        )
    if marker is None:
        mapping[marker_owner("bank.example")] = TxtLookupResult(
            qname=marker_owner("bank.example"), status="nxdomain"
        )
    if confirm is None:
        mapping[confirmation_owner(token, "bank.example")] = TxtLookupResult(
            qname=confirmation_owner(token, "bank.example"), status="nxdomain"
        )
    return mapping


def verify(mapping=None, fetch=None, affiliated="embank.example", **kwargs):
    lookup = FakeLookup(mapping if mapping is not None else base_zone())
    return Verifier(lookup=lookup, fetch=fetch or FakeFetch(), now=NOW, **kwargs).verify(affiliated)


def test_vector_1_confirmed():
    result = verify()
    assert result.result == "confirmed"
    assert result.confirming == "bank.example"
    assert result.channel == "dns"
    assert result.mode == "enforce"
    assert result.contact == "mailto:abuse@bank.example"
    assert result.authenticated is False


def test_vector_2_no_claim():
    assert verify(base_zone(claim=None)).result == "none"


def test_vector_3_spf_only():
    mapping = base_zone()
    mapping[marker_owner("embank.example")] = txt_ok(
        marker_owner("embank.example"), ["v=spf1 -all"]
    )
    assert verify(mapping).result == "none"


def test_vector_4_dac10_ignored():
    mapping = base_zone(claim=f"v=DAC10; p=bank.example; t={TOKEN}")
    mapping[marker_owner("embank.example")] = txt_ok(
        marker_owner("embank.example"), [f"v=DAC10; p=bank.example; t={TOKEN}"]
    )
    assert verify(mapping).result == "none"


def test_vector_5_no_marker():
    assert verify(base_zone(marker=None)).result == "not-confirmed"


def test_vector_6_copied_claim():
    mapping = base_zone()
    mapping[marker_owner("embank-login.example")] = txt_ok(
        marker_owner("embank-login.example"), [CLAIM]
    )
    result = verify(mapping, affiliated="embank-login.example")
    assert result.result == "not-confirmed"
    assert result.reason == "different-child"


def test_vector_7_unissued_token():
    other = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
    mapping = base_zone(claim=f"v=DAC1; p=bank.example; t={other}", token=other, confirm=None)
    mapping[confirmation_owner(other, "bank.example")] = TxtLookupResult(
        qname=confirmation_owner(other, "bank.example"), status="nxdomain"
    )
    result = verify(mapping)
    assert result.result == "not-confirmed"
    assert result.reason == "unconfirmed-token"


def test_vector_8_confirmation_deleted():
    assert verify(base_zone(confirm=None)).result == "not-confirmed"


def test_vector_9_marker_empty_nonterminal():
    mapping = base_zone()
    mapping[marker_owner("bank.example")] = nodata(marker_owner("bank.example"))
    assert verify(mapping).result == "not-confirmed"


def test_vector_10_and_11_marker_cname():
    mapping = base_zone()
    mapping[marker_owner("bank.example")] = txt_ok(
        marker_owner("bank.example"), [MARKER], cname=True
    )
    assert verify(mapping).result == "permerror"
    mapping[marker_owner("bank.example")] = TxtLookupResult(
        qname=marker_owner("bank.example"), status="nodata", cname=True, rcode="noerror"
    )
    assert verify(mapping).result == "permerror"


def test_vector_12_claim_cname_confirmed():
    mapping = base_zone()
    mapping[marker_owner("embank.example")] = txt_ok(
        marker_owner("embank.example"), [CLAIM], cname=True
    )
    assert verify(mapping).result == "confirmed"


def test_vector_13_confirmation_cname_confirmed():
    mapping = base_zone()
    mapping[confirmation_owner(TOKEN, "bank.example")] = txt_ok(
        confirmation_owner(TOKEN, "bank.example"), [CONFIRM], cname=True
    )
    assert verify(mapping).result == "confirmed"


def test_vector_14_two_claim_records():
    mapping = base_zone()
    mapping[marker_owner("embank.example")] = txt_ok(marker_owner("embank.example"), [CLAIM, CLAIM])
    assert verify(mapping).result == "permerror"


def test_vector_15_two_confirmation_records():
    mapping = base_zone()
    mapping[confirmation_owner(TOKEN, "bank.example")] = txt_ok(
        confirmation_owner(TOKEN, "bank.example"), [CONFIRM, CONFIRM]
    )
    assert verify(mapping).result == "permerror"


def test_vector_16_repeated_d_tag():
    mapping = base_zone(confirm="v=DAC1; d=embank.example; d=embank.example")
    mapping[confirmation_owner(TOKEN, "bank.example")] = txt_ok(
        confirmation_owner(TOKEN, "bank.example"), ["v=DAC1; d=embank.example; d=embank.example"]
    )
    assert verify(mapping).result == "permerror"


def test_vector_17_missing_d_tag():
    mapping = base_zone()
    mapping[confirmation_owner(TOKEN, "bank.example")] = txt_ok(
        confirmation_owner(TOKEN, "bank.example"), ["v=DAC1"]
    )
    assert verify(mapping).result == "permerror"


def test_vector_18_uppercase_token():
    mapping = base_zone()
    mapping[marker_owner("embank.example")] = txt_ok(
        marker_owner("embank.example"),
        ["v=DAC1; p=bank.example; t=MFRGGZDFMZTQW2LKNNWG23TPOBYXE43U"],
    )
    assert verify(mapping).result == "permerror"


def test_vector_19_short_token():
    mapping = base_zone()
    mapping[marker_owner("embank.example")] = txt_ok(
        marker_owner("embank.example"), ["v=DAC1; p=bank.example; t=abcdefgh"]
    )
    assert verify(mapping).result == "permerror"


def test_vector_20_token_26_confirmed():
    mapping = {
        marker_owner("embank.example"): txt_ok(
            marker_owner("embank.example"), [f"v=DAC1; p=bank.example; t={TOKEN26}"]
        ),
        marker_owner("bank.example"): txt_ok(marker_owner("bank.example"), [MARKER]),
        confirmation_owner(TOKEN26, "bank.example"): txt_ok(
            confirmation_owner(TOKEN26, "bank.example"), [CONFIRM]
        ),
    }
    assert verify(mapping).result == "confirmed"


def test_vector_21_noncanonical_p():
    mapping = base_zone()
    mapping[marker_owner("embank.example")] = txt_ok(
        marker_owner("embank.example"), [f"v=DAC1; p=Bank.Example.; t={TOKEN}"]
    )
    assert verify(mapping).result == "permerror"


def test_vector_22_unknown_claim_tag():
    mapping = base_zone()
    mapping[marker_owner("embank.example")] = txt_ok(
        marker_owner("embank.example"), [CLAIM + "; z=future"]
    )
    assert verify(mapping).result == "confirmed"


def test_vector_23_repeated_p():
    mapping = base_zone()
    mapping[marker_owner("embank.example")] = txt_ok(
        marker_owner("embank.example"), [f"v=DAC1; p=bank.example; p=bank.example; t={TOKEN}"]
    )
    assert verify(mapping).result == "permerror"


def test_vector_24_self_claim():
    mapping = base_zone()
    mapping[marker_owner("embank.example")] = txt_ok(
        marker_owner("embank.example"), [f"v=DAC1; p=embank.example; t={TOKEN}"]
    )
    assert verify(mapping).result == "permerror"


def test_vector_25_single_label_confirming():
    mapping = {
        marker_owner("embank.example"): txt_ok(
            marker_owner("embank.example"), [f"v=DAC1; p=bank; t={TOKEN}"]
        ),
        marker_owner("bank"): txt_ok(marker_owner("bank"), ["v=DAC1"]),
        confirmation_owner(TOKEN, "bank"): txt_ok(confirmation_owner(TOKEN, "bank"), [CONFIRM]),
    }
    result = verify(mapping)
    assert result.result == "confirmed"
    assert result.confirming == "bank"


def test_vector_26_ip_confirming():
    mapping = base_zone()
    mapping[marker_owner("embank.example")] = txt_ok(
        marker_owner("embank.example"), [f"v=DAC1; p=192.0.2.1; t={TOKEN}"]
    )
    assert verify(mapping).result == "permerror"


def test_vector_27_and_28_mode():
    mapping = base_zone()
    mapping[marker_owner("bank.example")] = txt_ok(marker_owner("bank.example"), ["v=DAC1; m=test"])
    result = verify(mapping)
    assert result.result == "confirmed"
    assert result.mode == "test"
    mapping[marker_owner("bank.example")] = txt_ok(
        marker_owner("bank.example"), ["v=DAC1; m=other"]
    )
    result = verify(mapping)
    assert result.result == "confirmed"
    assert result.mode == "test"


def test_vector_29_and_30_scope():
    mapping = base_zone()
    mapping[confirmation_owner(TOKEN, "bank.example")] = txt_ok(
        confirmation_owner(TOKEN, "bank.example"), ["v=DAC1; d=embank.example; s=subtree"]
    )
    result = verify(mapping)
    assert result.result == "confirmed"
    assert result.covers_subtree is True
    mapping[confirmation_owner(TOKEN, "bank.example")] = txt_ok(
        confirmation_owner(TOKEN, "bank.example"), ["v=DAC1; d=embank.example; s=other"]
    )
    result = verify(mapping)
    assert result.result == "confirmed"
    assert result.covers_subtree is False


def test_vector_31_to_35_expiry_and_scope():
    mapping = base_zone()
    mapping[confirmation_owner(TOKEN, "bank.example")] = txt_ok(
        confirmation_owner(TOKEN, "bank.example"), ["v=DAC1; d=embank.example; x=2099-12-31"]
    )
    assert verify(mapping).result == "confirmed"
    mapping[confirmation_owner(TOKEN, "bank.example")] = txt_ok(
        confirmation_owner(TOKEN, "bank.example"), ["v=DAC1; d=embank.example; x=2020-01-01"]
    )
    result = verify(mapping)
    assert result.result == "not-confirmed"
    assert result.reason == "expired"
    mapping[confirmation_owner(TOKEN, "bank.example")] = txt_ok(
        confirmation_owner(TOKEN, "bank.example"), ["v=DAC1; d=embank.example; x=2027-02-30"]
    )
    assert verify(mapping).result == "permerror"
    mapping[confirmation_owner(TOKEN, "bank.example")] = txt_ok(
        confirmation_owner(TOKEN, "bank.example"), ["v=DAC1; d=embank.example; x=2026-12-28"]
    )
    assert verify(mapping).result == "confirmed"
    mapping[confirmation_owner(TOKEN, "bank.example")] = txt_ok(
        confirmation_owner(TOKEN, "bank.example"),
        ["v=DAC1; d=embank.example; s=subtree; x=2099-12-31"],
    )
    result = verify(mapping)
    assert result.result == "confirmed"
    assert result.covers_subtree is True


def test_vector_36_to_40_report_uri():
    other = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
    mapping = base_zone(claim=f"v=DAC1; p=bank.example; t={other}")
    mapping[marker_owner("embank.example")] = txt_ok(
        marker_owner("embank.example"), [f"v=DAC1; p=bank.example; t={other}"]
    )
    mapping[marker_owner("bank.example")] = txt_ok(
        marker_owner("bank.example"), ["v=DAC1; f=mailto:dac-reports@bank.example"]
    )
    result = verify(mapping)
    assert result.result == "not-confirmed"
    assert result.reason == "unconfirmed-token"
    assert result.report_uri == "mailto:dac-reports@bank.example"

    mapping[marker_owner("bank.example")] = txt_ok(
        marker_owner("bank.example"), ["v=DAC1; f=mailto:reports@other.example"]
    )
    result = verify(mapping)
    assert result.result == "not-confirmed"
    assert result.report_uri is None

    mapping[marker_owner("bank.example")] = txt_ok(
        marker_owner("bank.example"),
        ["v=DAC1; f=mailto:r@bank.example?cc=x@other.example"],
    )
    assert verify(mapping).report_uri is None

    mapping[marker_owner("bank.example")] = txt_ok(
        marker_owner("bank.example"), ["v=DAC1; f=https://user@bank.example/r"]
    )
    assert verify(mapping).report_uri is None

    mapping[marker_owner("bank.example")] = txt_ok(
        marker_owner("bank.example"),
        ["v=DAC1; c=https; f=https://reports.bank.example/dac"],
    )
    result = verify(mapping)
    assert result.result == "not-confirmed"
    assert result.reason == "unconfirmed-token"
    assert result.report_uri == "https://reports.bank.example/dac"


def test_vector_41_malformed_confirmation_report_reason():
    mapping = base_zone()
    mapping[marker_owner("bank.example")] = txt_ok(
        marker_owner("bank.example"), ["v=DAC1; f=mailto:dac-reports@bank.example"]
    )
    mapping[confirmation_owner(TOKEN, "bank.example")] = txt_ok(
        confirmation_owner(TOKEN, "bank.example"),
        ["v=DAC1; d=embank.example; d=embank.example"],
    )
    result = verify(mapping)
    assert result.result == "permerror"
    assert result.reason == "malformed-confirmation"


def test_vector_42_marker_only_at_affiliated():
    mapping = base_zone()
    mapping[marker_owner("embank.example")] = txt_ok(
        marker_owner("embank.example"), ["v=DAC1; r=mailto:abuse@embank.example"]
    )
    assert verify(mapping).result == "none"


def test_vector_43_claim_and_marker_tags():
    mapping = base_zone()
    mapping[marker_owner("embank.example")] = txt_ok(
        marker_owner("embank.example"),
        [CLAIM + "; r=mailto:abuse@embank.example"],
    )
    mapping[marker_owner("child.example")] = txt_ok(
        marker_owner("child.example"),
        [f"v=DAC1; p=embank.example; t={TOKEN26}"],
    )
    mapping[confirmation_owner(TOKEN26, "embank.example")] = txt_ok(
        confirmation_owner(TOKEN26, "embank.example"),
        ["v=DAC1; d=child.example"],
    )
    assert verify(mapping).result == "confirmed"
    child = verify(mapping, affiliated="child.example")
    assert child.result == "confirmed"
    assert child.confirming == "embank.example"


def test_vector_44_claim_missing_token():
    mapping = base_zone()
    mapping[marker_owner("embank.example")] = txt_ok(
        marker_owner("embank.example"), ["v=DAC1; p=bank.example"]
    )
    assert verify(mapping).result == "permerror"


def test_vector_45_ignored_contact_scheme():
    mapping = base_zone()
    mapping[marker_owner("bank.example")] = txt_ok(
        marker_owner("bank.example"), ["v=DAC1; r=ftp://x.example"]
    )
    result = verify(mapping)
    assert result.result == "confirmed"
    assert result.contact is None


def test_vector_46_unsupported_channel():
    mapping = base_zone()
    mapping[marker_owner("bank.example")] = txt_ok(
        marker_owner("bank.example"), ["v=DAC1; c=future"]
    )
    assert verify(mapping).result == "not-confirmed"
    mapping[marker_owner("bank.example")] = txt_ok(
        marker_owner("bank.example"), ["v=DAC1; c=HTTPS"]
    )
    assert verify(mapping).result == "not-confirmed"


def test_vector_47_temperror():
    mapping = base_zone()
    mapping[marker_owner("embank.example")] = temperror(marker_owner("embank.example"))
    assert verify(mapping).result == "temperror"
    mapping = base_zone()
    mapping[marker_owner("bank.example")] = temperror(marker_owner("bank.example"))
    assert verify(mapping).result == "temperror"
    mapping = base_zone()
    mapping[confirmation_owner(TOKEN, "bank.example")] = temperror(
        confirmation_owner(TOKEN, "bank.example")
    )
    assert verify(mapping).result == "temperror"


def test_vector_48_confirmation_nodata():
    mapping = base_zone()
    mapping[confirmation_owner(TOKEN, "bank.example")] = nodata(
        confirmation_owner(TOKEN, "bank.example")
    )
    assert verify(mapping).result == "not-confirmed"


def _https_zone(marker="v=DAC1; c=https"):
    mapping = base_zone(marker=marker, confirm=None)
    mapping[marker_owner("bank.example")] = txt_ok(marker_owner("bank.example"), [marker])
    return mapping


def https_url():
    return f"https://bank.example/.well-known/affiliation/{TOKEN}"


def test_vector_49_to_52_https_channel():
    fetch = FakeFetch({https_url(): https_ok(CONFIRM)})
    result = verify(_https_zone(), fetch=fetch)
    assert result.result == "confirmed"
    assert result.channel == "https"

    fetch = FakeFetch({https_url(): https_ok(CONFIRM, content_type="text/plain; charset=utf-8")})
    assert verify(_https_zone(), fetch=fetch).result == "confirmed"

    fetch = FakeFetch({https_url(): https_ok(CONFIRM, cache_control="no-store", freshness=0)})
    result = verify(_https_zone(), fetch=fetch)
    assert result.result == "confirmed"
    assert result.reuse_seconds == 0

    fetch = FakeFetch({https_url(): HttpsFetchResult(url="", status=404, kind="not-confirmed")})
    assert verify(_https_zone(), fetch=fetch).result == "not-confirmed"


def test_vector_53_to_59_https_errors():
    fetch = FakeFetch(
        {https_url(): HttpsFetchResult(url="", status=301, kind="permerror", error="redirect")}
    )
    assert verify(_https_zone(), fetch=fetch).result == "permerror"

    fetch = FakeFetch({https_url(): https_ok(CONFIRM, content_type="text/html")})
    assert verify(_https_zone(), fetch=fetch).result == "permerror"

    fetch = FakeFetch({https_url(): https_ok("v=DAC1; d=embank.example; " + ("x" * 1100))})
    # body length checked in interpret via fetched.body; craft oversized body
    big = HttpsFetchResult(
        url="",
        status=200,
        body=b"v=DAC1; d=embank.example" + b"a" * 1100,
        content_type="text/plain",
        kind="ok",
    )
    assert verify(_https_zone(), fetch=FakeFetch({https_url(): big})).result == "permerror"

    two = https_ok("v=DAC1; d=embank.example\nv=DAC1; d=embank.example")
    assert verify(_https_zone(), fetch=FakeFetch({https_url(): two})).result == "permerror"

    bad = https_ok("v=DAC1; d=Embank.Example")
    assert verify(_https_zone(), fetch=FakeFetch({https_url(): bad})).result == "permerror"

    fetch = FakeFetch(
        {https_url(): HttpsFetchResult(url="", status=503, kind="temperror", error="HTTP 503")}
    )
    assert verify(_https_zone(), fetch=fetch).result == "temperror"

    fetch = FakeFetch(
        {
            https_url(): HttpsFetchResult(
                url="",
                status=None,
                kind="permerror",
                error="confirming domain has no globally reachable address",
            )
        }
    )
    assert verify(_https_zone(), fetch=fetch).result == "permerror"


def test_vector_60_https_channel_ignores_dns_confirmation():
    mapping = base_zone(marker="v=DAC1; c=https")
    mapping[marker_owner("bank.example")] = txt_ok(
        marker_owner("bank.example"), ["v=DAC1; c=https"]
    )
    fetch = FakeFetch({https_url(): HttpsFetchResult(url="", status=404, kind="not-confirmed")})
    assert verify(mapping, fetch=fetch).result == "not-confirmed"


def test_vector_61_to_63_relationship():
    mapping = base_zone()
    mapping[confirmation_owner(TOKEN, "bank.example")] = txt_ok(
        confirmation_owner(TOKEN, "bank.example"),
        ["v=DAC1; d=embank.example; rel=same-entity"],
    )
    result = verify(mapping)
    assert result.result == "confirmed"
    assert result.relationship == "same-entity"
    mapping[confirmation_owner(TOKEN, "bank.example")] = txt_ok(
        confirmation_owner(TOKEN, "bank.example"),
        ["v=DAC1; d=embank.example; rel=third-party"],
    )
    assert verify(mapping).relationship == "third-party"
    mapping[confirmation_owner(TOKEN, "bank.example")] = txt_ok(
        confirmation_owner(TOKEN, "bank.example"),
        ["v=DAC1; d=embank.example; rel=other"],
    )
    result = verify(mapping)
    assert result.result == "confirmed"
    assert result.relationship is None


def test_vector_64_no_marker_https_fallback():
    fetch = FakeFetch({https_url(): https_ok(CONFIRM)})
    result = verify(base_zone(marker=None), fetch=fetch)
    assert result.result == "confirmed"
    assert result.channel == "https"
    assert result.authentication == "webpki"


def test_vector_65_deleted_dns_https_fallback():
    fetch = FakeFetch({https_url(): https_ok(CONFIRM)})
    result = verify(base_zone(confirm=None), fetch=fetch)
    assert result.result == "confirmed"
    assert result.authentication == "webpki"


def test_vector_66_secure_marker_skips_https_fallback():
    mapping = base_zone(confirm=None)
    mapping[marker_owner("bank.example")] = txt_ok(
        marker_owner("bank.example"), [MARKER], dnssec=True
    )
    fetch = FakeFetch({https_url(): https_ok(CONFIRM)})
    assert verify(mapping, fetch=fetch).result == "not-confirmed"


def test_vector_67_https_webpki():
    mapping = _https_zone()
    fetch = FakeFetch({https_url(): https_ok(CONFIRM)})
    result = verify(mapping, fetch=fetch)
    assert result.result == "confirmed"
    assert result.authentication == "webpki"


def test_vector_68_dnssec_webpki():
    mapping = _https_zone()
    mapping[marker_owner("embank.example")] = txt_ok(
        marker_owner("embank.example"), [CLAIM], dnssec=True
    )
    mapping[marker_owner("bank.example")] = txt_ok(
        marker_owner("bank.example"), ["v=DAC1; c=https"], dnssec=True
    )
    fetch = FakeFetch({https_url(): https_ok(CONFIRM)})
    result = verify(mapping, fetch=fetch)
    assert result.result == "confirmed"
    assert result.authentication == "dnssec+webpki"


def test_vector_69_dnssec():
    mapping = base_zone()
    for key in list(mapping):
        mapping[key] = txt_ok(key, mapping[key].records, dnssec=True)
    result = verify(mapping)
    assert result.result == "confirmed"
    assert result.authentication == "dnssec"


def test_vector_70_no_marker_https_404():
    assert verify(base_zone(marker=None)).result == "not-confirmed"


def test_vector_71_marker_cname_https_fallback():
    mapping = base_zone()
    mapping[marker_owner("bank.example")] = txt_ok(
        marker_owner("bank.example"), [MARKER], cname=True
    )
    fetch = FakeFetch({https_url(): https_ok(CONFIRM)})
    result = verify(mapping, fetch=fetch)
    assert result.result == "confirmed"
    assert result.authentication == "webpki"
    assert result.mode == "enforce"
    assert result.contact is None


def test_vector_72_unsupported_channel_https_fallback():
    mapping = base_zone()
    mapping[marker_owner("bank.example")] = txt_ok(
        marker_owner("bank.example"), ["v=DAC1; c=future"]
    )
    fetch = FakeFetch({https_url(): https_ok(CONFIRM)})
    result = verify(mapping, fetch=fetch)
    assert result.result == "confirmed"
    assert result.authentication == "webpki"


def test_vector_73_dns_confirmed_ignores_https_mismatch():
    fetch = FakeFetch({https_url(): https_ok("v=DAC1; d=other.example")})
    result = verify(base_zone(), fetch=fetch)
    assert result.result == "confirmed"
    assert result.channel == "dns"
    assert result.authenticated is False
    assert fetch.urls == []


def test_vector_74_https_expired_without_marker():
    fetch = FakeFetch({https_url(): https_ok("v=DAC1; d=embank.example; x=2020-01-01")})
    assert verify(base_zone(marker=None), fetch=fetch).result == "not-confirmed"


def test_no_https_disables_fallback():
    fetch = FakeFetch({https_url(): https_ok(CONFIRM)})
    result = verify(base_zone(marker=None), fetch=fetch, allow_https=False)
    assert result.result == "not-confirmed"
    assert fetch.urls == []


def test_lookup_parses_claim():
    lookup = FakeLookup(base_zone())
    payload = Verifier(lookup=lookup, fetch=FakeFetch()).lookup_records("embank.example")
    assert payload["records"][0]["role"] == "claim"


@pytest.mark.parametrize("name", ["embank.example", "Embank.Example."])
def test_verify_canonicalizes_input(name):
    result = Verifier(lookup=FakeLookup(base_zone()), fetch=FakeFetch(), now=NOW).verify(name)
    assert result.result == "confirmed"
    assert result.affiliated == "embank.example"
