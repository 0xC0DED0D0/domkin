"""Section 6 verification: authentication, EDE, expiry, fallback, attestation."""

import gzip
import io
import socket
import ssl
from datetime import datetime, timezone
from unittest.mock import patch

from domkin.dnslookup import TxtLookupResult
from domkin.domain_set.manifest import build_manifest, dumps_manifest, sha256_digest
from domkin.domain_set.verify import FetchResult, Verifier, decode_http_body, fetch_https

from tests.conftest import FakeFetch, FakeLookup, txt_ok

NOW = datetime(2026, 12, 28, tzinfo=timezone.utc)


def _inline(a_members, b_members, *, dnssec=True, extra_a="", extra_b=""):
    rec_a = f"v=domainset1; members={a_members}{extra_a}"
    rec_b = f"v=domainset1; members={b_members}{extra_b}"
    lookup = FakeLookup(
        {
            "_domain-set.example.com.": txt_ok("_domain-set.example.com.", [rec_a], dnssec=dnssec),
            "_domain-set.example.org.": txt_ok("_domain-set.example.org.", [rec_b], dnssec=dnssec),
        }
    )
    return Verifier(lookup=lookup, fetch=FakeFetch(), now=NOW, allow_well_known=False)


def test_mutual_dnssec_inline_confirmed():
    verifier = _inline("example.com,example.org", "example.com,example.org", dnssec=True)
    report = verifier.verify(["example.com", "example.org"])
    assert report.links[0].result == "confirmed"
    assert report.links[0].authentication == "dnssec"
    assert report.exit_code() == 0


def test_unsigned_inline_cannot_confirm():
    verifier = _inline("example.com,example.org", "example.com,example.org", dnssec=False)
    report = verifier.verify(["example.com"], pair=("example.com", "example.org"))
    assert report.links[0].result == "asserted"
    assert report.exit_code() == 1


def test_one_way_asserted():
    lookup = FakeLookup(
        {
            "_domain-set.example.com.": txt_ok(
                "_domain-set.example.com.",
                ["v=domainset1; members=example.com,example.org"],
                dnssec=True,
            ),
            "_domain-set.example.org.": TxtLookupResult(
                qname="_domain-set.example.org.", status="nxdomain"
            ),
        }
    )
    report = Verifier(lookup=lookup, fetch=FakeFetch(), now=NOW, allow_well_known=False).verify(
        [], pair=("example.com", "example.org")
    )
    assert report.links[0].result == "asserted"


def test_neither_none():
    lookup = FakeLookup()
    report = Verifier(lookup=lookup, fetch=FakeFetch(), now=NOW, allow_well_known=False).verify(
        [], pair=("example.com", "example.org")
    )
    assert report.links[0].result == "none"


def test_v_domainset10_ignored():
    lookup = FakeLookup(
        {
            "_domain-set.example.com.": txt_ok(
                "_domain-set.example.com.",
                ["v=domainset10; members=example.com,example.org"],
                dnssec=True,
            ),
            "_domain-set.example.org.": TxtLookupResult(
                qname="_domain-set.example.org.", status="nxdomain"
            ),
        }
    )
    report = Verifier(lookup=lookup, fetch=FakeFetch(), now=NOW, allow_well_known=False).verify(
        [], pair=("example.com", "example.org")
    )
    assert report.links[0].result == "none"


def test_multiple_records_permerror():
    lookup = FakeLookup(
        {
            "_domain-set.example.com.": txt_ok(
                "_domain-set.example.com.",
                [
                    "v=domainset1; members=example.com,example.org",
                    "v=domainset1; members=example.com,example.net",
                ],
                dnssec=True,
            ),
            "_domain-set.example.org.": txt_ok(
                "_domain-set.example.org.",
                ["v=domainset1; members=example.com,example.org"],
                dnssec=True,
            ),
        }
    )
    report = Verifier(lookup=lookup, fetch=FakeFetch(), now=NOW, allow_well_known=False).verify(
        [], pair=("example.com", "example.org")
    )
    assert report.links[0].result == "permerror"


def test_ede_blocked_is_temperror_without_fallback():
    lookup = FakeLookup(
        {
            "_domain-set.example.com.": TxtLookupResult(
                qname="_domain-set.example.com.",
                status="nxdomain",
                ede_codes=[15],
            ),
            "_domain-set.example.org.": TxtLookupResult(
                qname="_domain-set.example.org.", status="nxdomain"
            ),
        }
    )
    fetch = FakeFetch(
        {
            "https://example.com/.well-known/domain-set": FetchResult(
                url="https://example.com/.well-known/domain-set",
                status=200,
                body=dumps_manifest(build_manifest(["example.com", "example.org"])),
                final_url="https://example.com/.well-known/domain-set",
            )
        }
    )
    report = Verifier(lookup=lookup, fetch=fetch, now=NOW, allow_well_known=True).verify(
        [], pair=("example.com", "example.org")
    )
    assert report.links[0].result == "temperror"
    assert "https://example.com/.well-known/domain-set" not in fetch.urls


def test_ede_codes_4_16_17_18_temperror():
    for code in (4, 16, 17, 18):
        lookup = FakeLookup(
            {
                "_domain-set.example.com.": TxtLookupResult(
                    qname="_domain-set.example.com.",
                    status="ok",
                    records=["v=domainset1; members=example.com,example.org"],
                    dnssec=True,
                    ede_codes=[code],
                )
            }
        )
        pub = Verifier(lookup=lookup, fetch=FakeFetch(), now=NOW).publication_for("example.com")
        assert pub.state == "temperror"


def test_stale_nxdomain_ede19_not_absence():
    lookup = FakeLookup(
        {
            "_domain-set.example.com.": TxtLookupResult(
                qname="_domain-set.example.com.",
                status="nxdomain",
                ede_codes=[19],
            )
        }
    )
    verifier = Verifier(lookup=lookup, fetch=FakeFetch(), now=NOW, allow_well_known=True)
    pub = verifier.publication_for("example.com")
    assert pub.state == "temperror"


def test_well_known_fallback_webpki():
    body = dumps_manifest(build_manifest(["example.com", "example.org"], primary="example.com"))
    lookup = FakeLookup()
    fetch = FakeFetch(
        {
            "https://example.com/.well-known/domain-set": FetchResult(
                url="https://example.com/.well-known/domain-set",
                status=200,
                body=body,
                final_url="https://example.com/.well-known/domain-set",
                kind="ok",
            ),
            "https://example.org/.well-known/domain-set": FetchResult(
                url="https://example.org/.well-known/domain-set",
                status=200,
                body=body,
                final_url="https://example.org/.well-known/domain-set",
                kind="ok",
            ),
        }
    )
    report = Verifier(lookup=lookup, fetch=fetch, now=NOW, allow_well_known=True).verify(
        [], pair=("example.com", "example.org")
    )
    assert report.links[0].result == "confirmed"
    assert report.links[0].authentication == "webpki"


def test_well_known_invalid_is_none():
    lookup = FakeLookup()
    fetch = FakeFetch(
        {
            "https://example.com/.well-known/domain-set": FetchResult(
                url="https://example.com/.well-known/domain-set",
                status=200,
                body=b"<html>not a manifest</html>",
                final_url="https://example.com/.well-known/domain-set",
                kind="ok",
            )
        }
    )
    pub = Verifier(lookup=lookup, fetch=fetch, now=NOW, allow_well_known=True).publication_for(
        "example.com"
    )
    assert pub.state == "none"


def test_digest_mismatch_warning_not_permerror():
    body = dumps_manifest(build_manifest(["example.com", "example.org"]))
    bad = "sha256:" + ("A" * 43)
    lookup = FakeLookup(
        {
            "_domain-set.example.com.": txt_ok(
                "_domain-set.example.com.",
                ["v=domainset1; uri=https://example.com/.well-known/domain-set; digest=" + bad],
                dnssec=True,
            ),
            "_domain-set.example.org.": txt_ok(
                "_domain-set.example.org.",
                ["v=domainset1; members=example.com,example.org"],
                dnssec=True,
            ),
        }
    )
    fetch = FakeFetch(
        {
            "https://example.com/.well-known/domain-set": FetchResult(
                url="https://example.com/.well-known/domain-set",
                status=200,
                body=body,
                final_url="https://example.com/.well-known/domain-set",
                kind="ok",
            )
        }
    )
    report = Verifier(lookup=lookup, fetch=fetch, now=NOW, allow_well_known=False).verify(
        [], pair=("example.com", "example.org")
    )
    assert report.links[0].result != "permerror"
    assert any("digest mismatch" in w for w in report.links[0].warnings)


def test_digest_match_dnssec():
    body = dumps_manifest(build_manifest(["example.com", "example.org"]))
    digest = sha256_digest(body)
    lookup = FakeLookup(
        {
            "_domain-set.example.com.": txt_ok(
                "_domain-set.example.com.",
                [f"v=domainset1; uri=https://cdn.example.net/domain-set; digest={digest}"],
                dnssec=True,
            ),
            "_domain-set.example.org.": txt_ok(
                "_domain-set.example.org.",
                [f"v=domainset1; uri=https://cdn.example.net/domain-set; digest={digest}"],
                dnssec=True,
            ),
        }
    )
    fetch = FakeFetch(
        {
            "https://cdn.example.net/domain-set": FetchResult(
                url="https://cdn.example.net/domain-set",
                status=200,
                body=body,
                final_url="https://cdn.example.net/domain-set",
                kind="ok",
            )
        }
    )
    report = Verifier(lookup=lookup, fetch=fetch, now=NOW, allow_well_known=False).verify(
        [], pair=("example.com", "example.org")
    )
    assert report.links[0].result == "confirmed"
    assert report.links[0].authentication == "dnssec"


def test_webpki_uri_on_own_origin():
    body = dumps_manifest(build_manifest(["example.com", "example.org"]))
    lookup = FakeLookup(
        {
            "_domain-set.example.com.": txt_ok(
                "_domain-set.example.com.",
                ["v=domainset1; uri=https://example.com/.well-known/domain-set"],
                dnssec=False,
            ),
            "_domain-set.example.org.": txt_ok(
                "_domain-set.example.org.",
                ["v=domainset1; uri=https://example.org/.well-known/domain-set"],
                dnssec=False,
            ),
        }
    )
    fetch = FakeFetch(
        {
            "https://example.com/.well-known/domain-set": FetchResult(
                url="https://example.com/.well-known/domain-set",
                status=200,
                body=body,
                final_url="https://example.com/.well-known/domain-set",
                kind="ok",
            ),
            "https://example.org/.well-known/domain-set": FetchResult(
                url="https://example.org/.well-known/domain-set",
                status=200,
                body=body,
                final_url="https://example.org/.well-known/domain-set",
                kind="ok",
            ),
        }
    )
    report = Verifier(lookup=lookup, fetch=fetch, now=NOW, allow_well_known=False).verify(
        [], pair=("example.com", "example.org")
    )
    assert report.links[0].result == "confirmed"
    assert report.links[0].authentication == "webpki"


def test_third_party_manifest_unsigned_not_confirmed():
    body = dumps_manifest(build_manifest(["example.com", "example.org"]))
    lookup = FakeLookup(
        {
            "_domain-set.example.com.": txt_ok(
                "_domain-set.example.com.",
                ["v=domainset1; uri=https://cdn.example.net/domain-set"],
                dnssec=False,
            ),
            "_domain-set.example.org.": txt_ok(
                "_domain-set.example.org.",
                ["v=domainset1; members=example.com,example.org"],
                dnssec=True,
            ),
        }
    )
    fetch = FakeFetch(
        {
            "https://cdn.example.net/domain-set": FetchResult(
                url="https://cdn.example.net/domain-set",
                status=200,
                body=body,
                final_url="https://cdn.example.net/domain-set",
                kind="ok",
            )
        }
    )
    report = Verifier(lookup=lookup, fetch=fetch, now=NOW, allow_well_known=False).verify(
        [], pair=("example.com", "example.org")
    )
    assert report.links[0].result == "asserted"


def test_expired_record_not_confirmed():
    verifier = _inline(
        "example.com,example.org",
        "example.com,example.org",
        extra_a="; expires=2020-01-01T00:00:00Z",
        extra_b="; expires=2020-01-01T00:00:00Z",
    )
    report = verifier.verify([], pair=("example.com", "example.org"))
    assert report.links[0].result == "asserted"
    assert any("expired" in w for w in report.links[0].warnings)


def test_self_membership_omission_treated_absent():
    lookup = FakeLookup(
        {
            "_domain-set.example.com.": txt_ok(
                "_domain-set.example.com.",
                ["v=domainset1; members=example.org,example.net"],
                dnssec=True,
            )
        }
    )
    verifier = Verifier(lookup=lookup, fetch=FakeFetch(), now=NOW, allow_well_known=False)
    pub = verifier.publication_for("example.com")
    assert pub.state == "absent"


def test_primary_disagreement_warning():
    lookup = FakeLookup(
        {
            "_domain-set.example.com.": txt_ok(
                "_domain-set.example.com.",
                ["v=domainset1; primary=example.com; members=example.com,example.org"],
                dnssec=True,
            ),
            "_domain-set.example.org.": txt_ok(
                "_domain-set.example.org.",
                ["v=domainset1; primary=example.org; members=example.com,example.org"],
                dnssec=True,
            ),
        }
    )
    report = Verifier(lookup=lookup, fetch=FakeFetch(), now=NOW, allow_well_known=False).verify(
        [], pair=("example.com", "example.org")
    )
    assert report.links[0].result == "confirmed"
    assert any("primary disagreement" in w for w in report.links[0].warnings)


def test_scope_subtree_names_descendants():
    lookup = FakeLookup(
        {
            "_domain-set.example.": txt_ok(
                "_domain-set.example.",
                ["v=domainset1; scope=subtree; members=example,example.com"],
                dnssec=True,
            ),
            "_domain-set.example.com.": txt_ok(
                "_domain-set.example.com.",
                ["v=domainset1; members=example,example.com"],
                dnssec=True,
            ),
        }
    )
    report = Verifier(lookup=lookup, fetch=FakeFetch(), now=NOW, allow_well_known=False).verify(
        [], pair=("example", "example.com")
    )
    assert report.links[0].result == "confirmed"


def test_single_domain_complete_exit_code():
    lookup = FakeLookup(
        {
            "_domain-set.example.com.": txt_ok(
                "_domain-set.example.com.",
                ["v=domainset1; complete=yes; expires=2027-10-30T00:00:00Z"],
                dnssec=True,
            )
        }
    )
    report = Verifier(lookup=lookup, fetch=FakeFetch(), now=NOW, allow_well_known=False).verify(
        ["example.com"]
    )
    assert report.complete is True
    assert report.exit_code() == 0


def test_temperror_beats_permerror_priority():
    lookup = FakeLookup(
        {
            "_domain-set.example.com.": TxtLookupResult(
                qname="_domain-set.example.com.", status="temperror", error="timeout"
            ),
            "_domain-set.example.org.": txt_ok(
                "_domain-set.example.org.",
                [
                    "v=domainset1; members=example.com,example.org",
                    "v=domainset1; members=example.org",
                ],
            ),
        }
    )
    report = Verifier(lookup=lookup, fetch=FakeFetch(), now=NOW, allow_well_known=False).verify(
        [], pair=("example.com", "example.org")
    )
    assert report.links[0].result == "temperror"


def test_invalid_domain_rejected():
    verifier = Verifier(lookup=FakeLookup(), fetch=FakeFetch(), now=NOW)
    try:
        verifier.verify(["example.com/path"])
    except Exception as exc:
        assert "hostname" in str(exc) or "domain" in str(exc)
    else:
        raise AssertionError("expected invalid domain to fail")


def test_unsigned_complete_does_not_widen_from_well_known():
    body = dumps_manifest(build_manifest(["example.com", "example.org", "example.net"]))
    lookup = FakeLookup(
        {
            "_domain-set.example.com.": txt_ok(
                "_domain-set.example.com.",
                ["v=domainset1; complete=yes; expires=2027-10-30T00:00:00Z"],
                dnssec=False,
            )
        }
    )
    fetch = FakeFetch(
        {
            "https://example.com/.well-known/domain-set": FetchResult(
                url="https://example.com/.well-known/domain-set",
                status=200,
                body=body,
                final_url="https://example.com/.well-known/domain-set",
                kind="ok",
            )
        }
    )
    pub = Verifier(lookup=lookup, fetch=fetch, now=NOW, allow_well_known=True).publication_for(
        "example.com"
    )
    assert pub.state == "ok"
    assert pub.members == ["example.com"]
    assert pub.complete is True
    assert pub.authenticated is False
    assert fetch.urls == []


def test_complete_respects_no_well_known():
    lookup = FakeLookup(
        {
            "_domain-set.example.com.": txt_ok(
                "_domain-set.example.com.",
                ["v=domainset1; complete=yes"],
                dnssec=False,
            )
        }
    )
    fetch = FakeFetch()
    pub = Verifier(lookup=lookup, fetch=fetch, now=NOW, allow_well_known=False).publication_for(
        "example.com"
    )
    assert pub.members == ["example.com"]
    assert fetch.urls == []


def test_digest_mismatch_on_non_json_body_is_warning():
    bad = "sha256:" + ("A" * 43)
    lookup = FakeLookup(
        {
            "_domain-set.example.com.": txt_ok(
                "_domain-set.example.com.",
                ["v=domainset1; uri=https://example.com/.well-known/domain-set; digest=" + bad],
                dnssec=True,
            ),
            "_domain-set.example.org.": txt_ok(
                "_domain-set.example.org.",
                ["v=domainset1; members=example.com,example.org"],
                dnssec=True,
            ),
        }
    )
    fetch = FakeFetch(
        {
            "https://example.com/.well-known/domain-set": FetchResult(
                url="https://example.com/.well-known/domain-set",
                status=200,
                body=b"not-json",
                final_url="https://example.com/.well-known/domain-set",
                kind="ok",
            )
        }
    )
    report = Verifier(lookup=lookup, fetch=fetch, now=NOW, allow_well_known=False).verify(
        [], pair=("example.com", "example.org")
    )
    assert report.links[0].result != "permerror"
    assert any("digest mismatch" in w for w in report.links[0].warnings)


def test_gzip_body_is_decoded_before_digest():
    plain = dumps_manifest(build_manifest(["example.com", "example.org"]))
    compressed = gzip.compress(plain)
    assert decode_http_body(compressed, "gzip") == plain
    digest = sha256_digest(plain)
    lookup = FakeLookup(
        {
            "_domain-set.example.com.": txt_ok(
                "_domain-set.example.com.",
                [f"v=domainset1; uri=https://example.com/.well-known/domain-set; digest={digest}"],
                dnssec=True,
            ),
            "_domain-set.example.org.": txt_ok(
                "_domain-set.example.org.",
                ["v=domainset1; members=example.com,example.org"],
                dnssec=True,
            ),
        }
    )
    fetch = FakeFetch(
        {
            "https://example.com/.well-known/domain-set": FetchResult(
                url="https://example.com/.well-known/domain-set",
                status=200,
                body=plain,
                final_url="https://example.com/.well-known/domain-set",
                kind="ok",
            )
        }
    )
    report = Verifier(lookup=lookup, fetch=fetch, now=NOW, allow_well_known=False).verify(
        [], pair=("example.com", "example.org")
    )
    assert report.links[0].result == "confirmed"


def test_malformed_domainset1_txt_is_permerror():
    lookup = FakeLookup(
        {
            "_domain-set.example.com.": txt_ok(
                "_domain-set.example.com.",
                ["v=domainset1 foo"],
                dnssec=True,
            ),
            "_domain-set.example.org.": txt_ok(
                "_domain-set.example.org.",
                ["v=domainset1; members=example.com,example.org"],
                dnssec=True,
            ),
        }
    )
    report = Verifier(lookup=lookup, fetch=FakeFetch(), now=NOW, allow_well_known=False).verify(
        [], pair=("example.com", "example.org")
    )
    assert report.links[0].result == "permerror"


class _FakeTLSSock:
    def __init__(self, payload: bytes) -> None:
        self._r = io.BytesIO(payload)
        self.sent = b""

    def sendall(self, data: bytes) -> None:
        self.sent += data

    def send(self, data: bytes) -> int:
        self.sent += data
        return len(data)

    def recv(self, n: int) -> bytes:
        return self._r.read(n)

    def makefile(self, mode: str = "r", buffering: int | None = None):
        return self._r

    def close(self) -> None:
        return None

    def settimeout(self, timeout: float | None) -> None:
        return None


def _addrinfo(addr: str, port: int = 443):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr, port))]


def test_fetch_https_rejects_non_global_address_before_connect():
    connects: list[tuple[str, int]] = []

    def fake_gai(host, port, *args, **kwargs):
        return _addrinfo("127.0.0.1", port or 443)

    def fake_create_connection(address, timeout=None, source_address=None):
        connects.append(address)
        raise AssertionError("must not connect to a non-global address")

    with (
        patch("socket.getaddrinfo", fake_gai),
        patch("socket.create_connection", fake_create_connection),
    ):
        result = fetch_https("https://internal.example/manifest")

    assert result.kind == "permerror"
    assert result.error == "address 127.0.0.1 is not globally reachable"
    assert connects == []


def test_fetch_https_pins_checked_address_against_dns_rebinding():
    gai_calls = {"n": 0}
    connects: list[tuple[str, int]] = []
    wrapped: list[str | None] = []

    def fake_gai(host, port, *args, **kwargs):
        gai_calls["n"] += 1
        addr = "8.8.8.8" if gai_calls["n"] == 1 else "127.0.0.1"
        return _addrinfo(addr, port or 443)

    def fake_create_connection(address, timeout=None, source_address=None):
        connects.append(address)
        return _FakeTLSSock(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")

    def fake_wrap(self, sock, server_hostname=None):
        wrapped.append(server_hostname)
        return sock

    with (
        patch("socket.getaddrinfo", fake_gai),
        patch("socket.create_connection", fake_create_connection),
        patch.object(ssl.SSLContext, "wrap_socket", fake_wrap),
    ):
        result = fetch_https("https://rebind.attacker.example/manifest")

    assert result.kind == "ok"
    assert result.body == b"{}"
    assert gai_calls["n"] == 1
    assert connects == [("8.8.8.8", 443)]
    assert wrapped == ["rebind.attacker.example"]


def test_fetch_https_pins_checked_address_on_redirect_hop():
    hosts = {"example.com": "8.8.8.8", "cdn.example.com": "1.1.1.1"}
    sockets = {
        ("8.8.8.8", 443): _FakeTLSSock(
            b"HTTP/1.1 302 Found\r\n"
            b"Location: https://cdn.example.com/manifest\r\n"
            b"Content-Length: 0\r\nConnection: close\r\n\r\n"
        ),
        ("1.1.1.1", 443): _FakeTLSSock(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
        ),
    }
    connects: list[tuple[str, int]] = []
    wrapped: list[str | None] = []
    resolved: list[str] = []

    def fake_gai(host, port, *args, **kwargs):
        resolved.append(host)
        return _addrinfo(hosts[host], port or 443)

    def fake_create_connection(address, timeout=None, source_address=None):
        connects.append(address)
        return sockets[address]

    def fake_wrap(self, sock, server_hostname=None):
        wrapped.append(server_hostname)
        return sock

    with (
        patch("socket.getaddrinfo", fake_gai),
        patch("socket.create_connection", fake_create_connection),
        patch.object(ssl.SSLContext, "wrap_socket", fake_wrap),
    ):
        result = fetch_https("https://example.com/manifest")

    assert result.kind == "ok"
    assert result.final_url == "https://cdn.example.com/manifest"
    assert resolved == ["example.com", "cdn.example.com"]
    assert connects == [("8.8.8.8", 443), ("1.1.1.1", 443)]
    assert wrapped == ["example.com", "cdn.example.com"]


def test_fetch_https_rejects_redirect_to_non_global_address():
    sockets = {
        ("8.8.8.8", 443): _FakeTLSSock(
            b"HTTP/1.1 302 Found\r\n"
            b"Location: https://internal.example.com/manifest\r\n"
            b"Content-Length: 0\r\nConnection: close\r\n\r\n"
        )
    }
    connects: list[tuple[str, int]] = []

    def fake_gai(host, port, *args, **kwargs):
        addr = "8.8.8.8" if host == "example.com" else "10.0.0.1"
        return _addrinfo(addr, port or 443)

    def fake_create_connection(address, timeout=None, source_address=None):
        connects.append(address)
        if address not in sockets:
            raise AssertionError(f"must not connect to rebound address {address}")
        return sockets[address]

    def fake_wrap(self, sock, server_hostname=None):
        return sock

    with (
        patch("socket.getaddrinfo", fake_gai),
        patch("socket.create_connection", fake_create_connection),
        patch.object(ssl.SSLContext, "wrap_socket", fake_wrap),
    ):
        result = fetch_https("https://example.com/manifest")

    assert result.kind == "permerror"
    assert result.error == "address 10.0.0.1 is not globally reachable"
    assert connects == [("8.8.8.8", 443)]
