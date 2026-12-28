"""Shared fakes for DNS and HTTPS retrieval."""

from __future__ import annotations

from domkin.dnslookup import TxtLookupResult
from domkin.domain_set.verify import FetchResult


class FakeLookup:
    def __init__(self, mapping: dict[str, TxtLookupResult] | None = None) -> None:
        self.mapping = mapping or {}
        self.queries: list[str] = []

    def __call__(self, qname: str) -> TxtLookupResult:
        owner = qname if qname.endswith(".") else f"{qname}."
        self.queries.append(owner)
        if owner in self.mapping:
            return self.mapping[owner]
        if qname in self.mapping:
            return self.mapping[qname]
        return TxtLookupResult(qname=owner, status="nxdomain")


class FakeFetch:
    def __init__(self, mapping: dict[str, FetchResult] | None = None) -> None:
        self.mapping = mapping or {}
        self.urls: list[str] = []

    def __call__(self, url: str) -> FetchResult:
        self.urls.append(url)
        if url in self.mapping:
            return self.mapping[url]
        return FetchResult(url=url, status=404, kind="permerror", error="HTTP 404", final_url=url)


def txt_ok(qname: str, records: list[str], *, dnssec: bool = False, ede: list[int] | None = None):
    return TxtLookupResult(
        qname=qname if qname.endswith(".") else f"{qname}.",
        status="ok",
        records=records,
        dnssec=dnssec,
        ede_codes=ede or [],
    )
