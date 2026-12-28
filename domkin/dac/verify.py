"""Section 6 DAC verification procedure and result states."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from domkin.dac.https import FetchFn, HttpsFetchResult, fetch_confirmation, interpret_https_result
from domkin.dac.records import (
    SUPPORTED_CHANNELS,
    DacRecord,
    canonicalize_dac_name,
    confirmation_expired,
    confirmation_owner,
    is_dac_txt,
    marker_owner,
    parse_record,
    report_uri_ok,
    seconds_until_expiry,
)
from domkin.dnslookup import LookupFn, TxtLookupResult, lookup_txt
from domkin.errors import DomainError, RecordError

MAX_REUSE_SECONDS = 86400
Lookup = LookupFn


@dataclass
class VerifyResult:
    """Structured output of the Section 6 procedure."""

    affiliated: str
    result: str
    confirming: str | None = None
    token: str | None = None
    channel: str | None = None
    authentication: str | None = None
    authenticated: bool = False
    covers_subtree: bool = False
    relationship: str | None = None
    mode: str | None = None
    contact: str | None = None
    expiry: str | None = None
    reuse_seconds: int | None = None
    reusable: bool = True
    reason: str | None = None
    report_uri: str | None = None
    expected_confirming: str | None = None
    error: str | None = None
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "affiliated": self.affiliated,
            "result": self.result,
            "confirming": self.confirming,
            "token": self.token,
            "channel": self.channel,
            "authentication": self.authentication,
            "authenticated": self.authenticated,
            "covers_subtree": self.covers_subtree,
            "relationship": self.relationship,
            "mode": self.mode,
            "contact": self.contact,
            "expiry": self.expiry,
            "reuse_seconds": self.reuse_seconds,
            "reusable": self.reusable,
            "reason": self.reason,
            "report_uri": self.report_uri,
            "expected_confirming": self.expected_confirming,
            "error": self.error,
            "warnings": self.warnings,
        }

    def exit_code(self) -> int:
        return 0 if self.result == "confirmed" else 1


@dataclass
class _Answer:
    lookup: TxtLookupResult
    records: list[DacRecord]
    malformed: bool = False
    error: str | None = None


class Verifier:
    """Live or mocked DAC verifier."""

    def __init__(
        self,
        lookup: Lookup | None = None,
        fetch: FetchFn | None = None,
        now: datetime | None = None,
        allow_https: bool = True,
    ) -> None:
        self.lookup = lookup or lookup_txt
        self.fetch = fetch
        self.now = now
        self.allow_https = allow_https

    def verify(
        self,
        affiliated: str,
        *,
        confirming: str | None = None,
        token: str | None = None,
    ) -> VerifyResult:
        try:
            affiliated_c = canonicalize_dac_name(affiliated)
        except (DomainError, RecordError):
            return VerifyResult(
                affiliated=affiliated,
                result="permerror",
                error="affiliated domain cannot be converted to canonical form",
            )
        expected = None
        if confirming:
            try:
                expected = canonicalize_dac_name(confirming)
            except (DomainError, RecordError):
                return VerifyResult(
                    affiliated=affiliated_c,
                    result="permerror",
                    expected_confirming=confirming,
                    error="confirming domain cannot be converted to canonical form",
                )

        if token and expected:
            return self._verify_from_claim(
                affiliated_c,
                expected,
                token,
                expected_confirming=expected,
                claim_lookup=None,
            )

        claim_answer = self._query(marker_owner(affiliated_c))
        if claim_answer.lookup.status == "temperror":
            return self._temperror(affiliated_c, claim_answer.lookup.error, expected)
        if claim_answer.lookup.status == "permerror":
            return VerifyResult(
                affiliated=affiliated_c,
                result="permerror",
                expected_confirming=expected,
                error=claim_answer.lookup.error,
            )
        if claim_answer.malformed:
            return VerifyResult(
                affiliated=affiliated_c,
                result="permerror",
                expected_confirming=expected,
                error=claim_answer.error or "malformed claim",
            )
        if not claim_answer.records:
            return VerifyResult(
                affiliated=affiliated_c,
                result="none",
                expected_confirming=expected,
                reuse_seconds=_reuse((claim_answer.lookup,), self.now),
            )
        if len(claim_answer.records) > 1:
            return VerifyResult(
                affiliated=affiliated_c,
                result="permerror",
                expected_confirming=expected,
                error="more than one DAC record at the claim name",
            )
        claim = claim_answer.records[0]
        if not claim.has_claim:
            return VerifyResult(
                affiliated=affiliated_c,
                result="none",
                expected_confirming=expected,
                reuse_seconds=_reuse((claim_answer.lookup,), self.now),
            )
        if "p" not in claim.tags or "t" not in claim.tags:
            return VerifyResult(
                affiliated=affiliated_c,
                result="permerror",
                confirming=claim.confirming,
                token=claim.token,
                expected_confirming=expected,
                error="claim must contain both p and t",
            )
        if claim.confirming == affiliated_c:
            return VerifyResult(
                affiliated=affiliated_c,
                result="permerror",
                confirming=claim.confirming,
                token=claim.token,
                expected_confirming=expected,
                error="confirming domain must not be the affiliated domain",
            )
        if expected and claim.confirming != expected:
            return VerifyResult(
                affiliated=affiliated_c,
                result="not-confirmed",
                confirming=claim.confirming,
                token=claim.token,
                expected_confirming=expected,
                error="claim does not name the expected confirming domain",
            )
        return self._verify_from_claim(
            affiliated_c,
            claim.confirming or "",
            claim.token or "",
            expected_confirming=expected,
            claim_lookup=claim_answer.lookup,
        )

    def lookup_records(self, domain: str) -> dict[str, Any]:
        """Inspect live ``_affiliation.<domain>`` TXT records."""
        canonical = canonicalize_dac_name(domain)
        owner = marker_owner(canonical)
        lookup = self.lookup(owner)
        payload: dict[str, Any] = {
            "domain": canonical,
            "qname": owner,
            "status": lookup.status,
            "dnssec": lookup.dnssec,
            "cname": lookup.cname,
            "dname": lookup.dname,
            "records": [],
            "error": lookup.error,
        }
        if lookup.status == "temperror":
            return payload
        parsed = []
        for raw in lookup.records:
            item: dict[str, Any] = {"raw": raw, "dac": is_dac_txt(raw)}
            if item["dac"]:
                try:
                    record = parse_record(raw)
                    item["well_formed"] = True
                    item["tags"] = {**record.tags, **record.extras}
                    item["role"] = _record_role(record)
                except RecordError as exc:
                    item["well_formed"] = False
                    item["error"] = str(exc)
            parsed.append(item)
        payload["records"] = parsed
        payload["txt"] = list(lookup.records)
        return payload

    def _verify_from_claim(
        self,
        affiliated: str,
        confirming: str,
        token: str,
        *,
        expected_confirming: str | None,
        claim_lookup: TxtLookupResult | None,
    ) -> VerifyResult:
        used: list[TxtLookupResult] = []
        if claim_lookup is not None:
            used.append(claim_lookup)

        marker_lookup = self.lookup(marker_owner(confirming))
        used.append(marker_lookup)
        marker_secure = bool(marker_lookup.dnssec) and marker_lookup.status != "temperror"
        marker_answer_ok = marker_lookup.status in {"ok", "nxdomain", "nodata"}
        https_used_in_step3 = False
        marker: DacRecord | None = None
        marker_usable = False
        channel = "dns"
        mode = "enforce"
        contact = None
        confirmation_secure = False
        dns_ttls = used[:]

        def finish(
            result: str,
            *,
            error: str | None = None,
            reason: str | None = None,
            confirmation: DacRecord | None = None,
            used_channel: str | None = None,
            https_fetch: HttpsFetchResult | None = None,
            reusable: bool = True,
        ) -> VerifyResult:
            covers = bool(
                confirmation and confirmation.scope == "subtree" and result == "confirmed"
            )
            rel = confirmation.relationship if confirmation and result == "confirmed" else None
            expiry = confirmation.expiry if confirmation else None
            dns_answers_secure = (
                (claim_lookup is None or bool(claim_lookup.dnssec))
                and marker_secure
                and (used_channel != "dns" or confirmation_secure or result != "confirmed")
            )
            if used_channel == "dns" and result == "confirmed":
                dns_answers_secure = (
                    (claim_lookup is None or bool(claim_lookup.dnssec))
                    and marker_secure
                    and confirmation_secure
                )
            auth = _authentication(
                result=result,
                dns_answers_secure=dns_answers_secure,
                claim_secure=bool(claim_lookup.dnssec) if claim_lookup is not None else False,
                marker_secure=marker_secure and marker_usable,
                marker_present=marker_usable,
                https_used=used_channel == "https" and https_fetch is not None,
                marker_selected_https=channel == "https" and https_used_in_step3,
            )
            reuse = _reuse(tuple(dns_ttls), self.now, expiry=expiry, https=https_fetch)
            report = None
            if (
                marker_usable
                and marker is not None
                and marker.tags.get("f")
                and report_uri_ok(marker.tags["f"], confirming)
            ):
                report = marker.tags["f"]
            return VerifyResult(
                affiliated=affiliated,
                result=result,
                confirming=confirming,
                token=token,
                channel=used_channel if result == "confirmed" else used_channel or channel,
                authentication=auth,
                authenticated=auth is not None,
                covers_subtree=covers,
                relationship=rel,
                mode=mode,
                contact=contact,
                expiry=expiry,
                reuse_seconds=reuse if reusable else None,
                reusable=reusable,
                reason=reason,
                report_uri=report,
                expected_confirming=expected_confirming,
                error=error,
            )

        step_result = "not-confirmed"
        step_error: str | None = None
        step_reason: str | None = None
        confirmation: DacRecord | None = None
        used_channel: str | None = None

        if marker_lookup.status == "temperror":
            return self._temperror(
                affiliated, marker_lookup.error, expected_confirming, confirming, token
            )
        if marker_lookup.status == "permerror":
            step_result = "permerror"
            step_error = marker_lookup.error
        elif marker_lookup.cname or marker_lookup.dname:
            step_result = "permerror"
            step_error = "marker answer contains a CNAME or DNAME record"
        else:
            marker_answer = self._parse_answer(marker_lookup)
            if marker_answer.malformed:
                step_result = "permerror"
                step_error = marker_answer.error or "malformed marker"
            elif len(marker_answer.records) > 1:
                step_result = "permerror"
                step_error = "more than one DAC record at the marker name"
            elif not marker_answer.records:
                step_result = "not-confirmed"
                step_error = "no marker at the confirming domain"
                step_reason = "unconfirmed-token"
            else:
                marker = marker_answer.records[0]
                marker_usable = True
                mode = marker.mode
                contact = marker.contact
                channel = marker.channel
                if channel not in SUPPORTED_CHANNELS or (
                    channel == "https" and not self.allow_https
                ):
                    step_result = "not-confirmed"
                    step_error = f"unsupported confirmation channel {channel!r}"
                    step_reason = None
                elif channel == "https":
                    https_used_in_step3 = True
                    https_outcome = self._https_confirmation(confirming, token, affiliated)
                    if https_outcome[0] == "temperror":
                        return finish(
                            "temperror",
                            error=https_outcome[1],
                            used_channel="https",
                            https_fetch=https_outcome[3],
                            reusable=False,
                        )
                    step_result, step_error, step_reason, confirmation = https_outcome[:4]
                    used_channel = "https"
                    https_fetch = https_outcome[4]
                    if step_result == "confirmed":
                        return finish(
                            "confirmed",
                            confirmation=confirmation,
                            used_channel="https",
                            https_fetch=https_fetch,
                        )
                    return self._maybe_step5(
                        finish,
                        affiliated=affiliated,
                        confirming=confirming,
                        token=token,
                        step_result=step_result,
                        step_error=step_error,
                        step_reason=step_reason,
                        confirmation=confirmation,
                        used_channel=used_channel,
                        https_fetch=https_fetch,
                        marker_answer_ok=marker_answer_ok,
                        marker_secure=marker_secure,
                        https_used_in_step3=True,
                    )
                else:
                    conf_lookup = self.lookup(confirmation_owner(token, confirming))
                    dns_ttls.append(conf_lookup)
                    confirmation_secure = bool(conf_lookup.dnssec)
                    if conf_lookup.status == "temperror":
                        return self._temperror(
                            affiliated, conf_lookup.error, expected_confirming, confirming, token
                        )
                    if conf_lookup.status == "permerror":
                        step_result = "permerror"
                        step_error = conf_lookup.error
                        step_reason = "malformed-confirmation"
                    else:
                        conf_answer = self._parse_answer(conf_lookup)
                        if conf_answer.malformed or len(conf_answer.records) > 1:
                            step_result = "permerror"
                            step_error = conf_answer.error or "malformed or duplicate confirmation"
                            step_reason = "malformed-confirmation"
                        elif not conf_answer.records:
                            step_result = "not-confirmed"
                            step_error = "no confirmation for the claim token"
                            step_reason = "unconfirmed-token"
                        else:
                            confirmation = conf_answer.records[0]
                            step_result, step_error, step_reason = _examine_confirmation(
                                confirmation, affiliated, self.now
                            )
                            if step_result == "confirmed":
                                return finish(
                                    "confirmed",
                                    confirmation=confirmation,
                                    used_channel="dns",
                                )
                            used_channel = "dns"

        https_fetch = None
        return self._maybe_step5(
            finish,
            affiliated=affiliated,
            confirming=confirming,
            token=token,
            step_result=step_result,
            step_error=step_error,
            step_reason=step_reason,
            confirmation=confirmation,
            used_channel=used_channel,
            https_fetch=https_fetch,
            marker_answer_ok=marker_answer_ok,
            marker_secure=marker_secure,
            https_used_in_step3=https_used_in_step3,
        )

    def _maybe_step5(
        self,
        finish: Callable[..., VerifyResult],
        *,
        affiliated: str,
        confirming: str,
        token: str,
        step_result: str,
        step_error: str | None,
        step_reason: str | None,
        confirmation: DacRecord | None,
        used_channel: str | None,
        https_fetch: HttpsFetchResult | None,
        marker_answer_ok: bool,
        marker_secure: bool,
        https_used_in_step3: bool,
    ) -> VerifyResult:
        apply_step5 = (
            self.allow_https
            and marker_answer_ok
            and not marker_secure
            and not https_used_in_step3
            and step_result != "confirmed"
        )
        if not apply_step5:
            return finish(
                step_result,
                error=step_error,
                reason=step_reason,
                confirmation=confirmation,
                used_channel=used_channel,
                https_fetch=https_fetch,
            )
        https_outcome = self._https_confirmation(confirming, token, affiliated)
        https_status, https_error, https_reason, https_record, fetched = https_outcome
        if https_status == "confirmed":
            return finish(
                "confirmed",
                confirmation=https_record,
                used_channel="https",
                https_fetch=fetched,
            )
        reusable = https_status != "temperror"
        return finish(
            step_result,
            error=step_error,
            reason=step_reason,
            confirmation=confirmation,
            used_channel=used_channel,
            https_fetch=fetched,
            reusable=reusable,
        )

    def _https_confirmation(
        self, confirming: str, token: str, affiliated: str
    ) -> tuple[str, str | None, str | None, DacRecord | None, HttpsFetchResult]:
        fetched = fetch_confirmation(confirming, token, fetch=self.fetch)
        status, error, record = interpret_https_result(fetched)
        if status == "ok" and isinstance(record, DacRecord):
            result, examine_error, reason = _examine_confirmation(record, affiliated, self.now)
            return result, examine_error, reason, record, fetched
        reason = "malformed-confirmation" if status == "permerror" else "unconfirmed-token"
        if status == "temperror":
            reason = None
        return status, error, reason, None, fetched

    def _query(self, qname: str) -> _Answer:
        lookup = self.lookup(qname)
        if lookup.status in {"temperror", "permerror"}:
            return _Answer(lookup=lookup, records=[])
        return self._parse_answer(lookup)

    def _parse_answer(self, lookup: TxtLookupResult) -> _Answer:
        records: list[DacRecord] = []
        if lookup.status in {"nxdomain", "nodata"}:
            return _Answer(lookup=lookup, records=[])
        for raw in lookup.records:
            if not is_dac_txt(raw):
                continue
            try:
                records.append(parse_record(raw))
            except RecordError as exc:
                return _Answer(lookup=lookup, records=[], malformed=True, error=str(exc))
        return _Answer(lookup=lookup, records=records)

    def _temperror(
        self,
        affiliated: str,
        error: str | None,
        expected: str | None,
        confirming: str | None = None,
        token: str | None = None,
    ) -> VerifyResult:
        return VerifyResult(
            affiliated=affiliated,
            result="temperror",
            confirming=confirming,
            token=token,
            expected_confirming=expected,
            error=error or "temporary DNS failure",
            reusable=False,
            authenticated=False,
            authentication=None,
        )


def _examine_confirmation(
    confirmation: DacRecord, affiliated: str, now: datetime | None
) -> tuple[str, str | None, str | None]:
    if "d" not in confirmation.tags:
        return "permerror", "confirmation is missing the d tag", "malformed-confirmation"
    if confirmation.affiliated != affiliated:
        return (
            "not-confirmed",
            "confirmation names a different affiliated domain",
            "different-child",
        )
    if confirmation.expiry and confirmation_expired(confirmation.expiry, now):
        return "not-confirmed", "confirmation has expired", "expired"
    return "confirmed", None, None


def _authentication(
    *,
    result: str,
    dns_answers_secure: bool,
    claim_secure: bool,
    marker_secure: bool,
    marker_present: bool,
    https_used: bool,
    marker_selected_https: bool,
) -> str | None:
    if result == "temperror":
        return None
    if https_used and result == "confirmed":
        if marker_selected_https and claim_secure and marker_secure and marker_present:
            return "dnssec+webpki"
        return "webpki"
    if https_used:
        return None
    if result == "confirmed" and dns_answers_secure:
        return "dnssec"
    return None


def _reuse(
    lookups: tuple[TxtLookupResult, ...] | list[TxtLookupResult],
    now: datetime | None,
    *,
    expiry: str | None = None,
    https: HttpsFetchResult | None = None,
) -> int:
    values = [MAX_REUSE_SECONDS]
    for lookup in lookups:
        if lookup.ttl is not None:
            values.append(max(0, lookup.ttl))
    if https is not None:
        values.append(https.freshness)
    if expiry:
        values.append(seconds_until_expiry(expiry, now))
    return min(values)


def _record_role(record: DacRecord) -> str:
    if record.is_claim and record.has_marker_tags:
        return "claim+marker"
    if record.is_claim:
        return "claim"
    if "d" in record.tags:
        return "confirmation"
    return "marker"
