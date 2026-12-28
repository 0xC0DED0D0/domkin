"""Generate DAC claim, marker, and confirmation publications."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from domkin.comments import dac_cloudflare_comment
from domkin.dac.records import (
    canonicalize_dac_name,
    claim_owner,
    confirmation_owner,
    format_record,
    https_confirmation_url,
    parse_expiry_date,
    report_uri_ok,
)
from domkin.dac.tokens import generate_token, validate_token
from domkin.errors import CliError
from domkin.output import DnsRecord


@dataclass
class AffiliationPlan:
    confirming: str
    affiliated: str
    token: str
    confirmation: str
    claim: str
    https_url: str | None = None


@dataclass
class GenerateResult:
    records: list[DnsRecord]
    plans: list[AffiliationPlan] = field(default_factory=list)
    https_files: dict[str, str] = field(default_factory=dict)
    marker: str = ""


def build_publications(
    *,
    confirming: str,
    affiliated: list[str],
    token: str | None = None,
    tokens: dict[str, str] | None = None,
    channel: str = "dns",
    mode: str | None = None,
    contact: str | None = None,
    report_uri: str | None = None,
    rel: str | None = None,
    scope: str | None = None,
    expires: str | None = None,
    ttl: int = 3600,
    cf_comments: bool = False,
    comment_lang: str = "en",
    include_marker: bool = True,
    confirming_claim_parent: str | None = None,
    confirming_claim_token: str | None = None,
) -> GenerateResult:
    confirming_c = canonicalize_dac_name(confirming)
    if channel not in {"dns", "https"}:
        raise CliError("channel must be dns or https")
    if mode is not None and mode not in {"enforce", "test"}:
        raise CliError("mode must be enforce or test")
    if rel is not None and rel not in {"same-entity", "third-party"}:
        raise CliError("rel must be same-entity or third-party")
    if scope is not None and scope != "subtree":
        raise CliError("scope must be subtree")
    if expires:
        parse_expiry_date(expires)
    if token and len(affiliated) != 1:
        raise CliError("--token is valid only with a single affiliated domain")
    if not affiliated:
        raise CliError("generate requires at least one --affiliated domain")

    affiliated_c = [canonicalize_dac_name(name) for name in affiliated]
    if confirming_c in affiliated_c:
        raise CliError(
            "confirming domain must not also be an affiliated domain in the same generate"
        )
    if len(set(affiliated_c)) != len(affiliated_c):
        raise CliError("duplicate affiliated domain")

    assigned: dict[str, str] = {}
    used_tokens: set[str] = set()
    for name in affiliated_c:
        if tokens and name in tokens:
            value = validate_token(tokens[name])
        elif token:
            value = validate_token(token)
        else:
            value = generate_token()
        if value in used_tokens:
            raise CliError("each affiliated domain must have a distinct token")
        used_tokens.add(value)
        assigned[name] = value

    marker_tags: dict[str, str] = {}
    if confirming_claim_parent and confirming_claim_token:
        marker_tags["p"] = canonicalize_dac_name(confirming_claim_parent)
        marker_tags["t"] = validate_token(confirming_claim_token)
        if marker_tags["p"] == confirming_c:
            raise CliError("confirming domain cannot claim itself")
    if channel == "https":
        marker_tags["c"] = "https"
    if mode and mode != "enforce":
        marker_tags["m"] = mode
    if contact:
        marker_tags["r"] = contact
    if report_uri:
        if not report_uri_ok(report_uri, confirming_c):
            raise CliError(
                "report URI must be mailto or https at the confirming domain or below it"
            )
        marker_tags["f"] = report_uri
    marker_value = format_record(marker_tags)

    records: list[DnsRecord] = []
    if include_marker:
        kind = "combined" if "p" in marker_tags else "marker"
        records.append(
            _dns_record(
                marker_owner_fqdn=f"_affiliation.{confirming_c}.",
                value=marker_value,
                ttl=ttl,
                domain=confirming_c,
                kind=kind,
                cf_comments=cf_comments,
                comment_lang=comment_lang,
            )
        )

    plans: list[AffiliationPlan] = []
    https_files: dict[str, str] = {}
    for name in affiliated_c:
        tok = assigned[name]
        claim_value = format_record({"p": confirming_c, "t": tok})
        conf_tags = {"d": name}
        if scope:
            conf_tags["s"] = scope
        if rel:
            conf_tags["rel"] = rel
        if expires:
            conf_tags["x"] = expires
        conf_value = format_record(conf_tags)
        records.append(
            _dns_record(
                marker_owner_fqdn=claim_owner(name),
                value=claim_value,
                ttl=ttl,
                domain=name,
                kind="claim",
                cf_comments=cf_comments,
                comment_lang=comment_lang,
            )
        )
        https_url = None
        if channel == "dns":
            records.append(
                _dns_record(
                    marker_owner_fqdn=confirmation_owner(tok, confirming_c),
                    value=conf_value,
                    ttl=ttl,
                    domain=confirming_c,
                    kind="confirmation",
                    cf_comments=cf_comments,
                    comment_lang=comment_lang,
                )
            )
        else:
            https_url = https_confirmation_url(confirming_c, tok)
            https_files[tok] = conf_value + "\n"
        plans.append(
            AffiliationPlan(
                confirming=confirming_c,
                affiliated=name,
                token=tok,
                confirmation=conf_value,
                claim=claim_value,
                https_url=https_url,
            )
        )
    return GenerateResult(
        records=records, plans=plans, https_files=https_files, marker=marker_value
    )


def write_https_files(directory: str | Path, files: dict[str, str]) -> list[Path]:
    root = Path(directory) / ".well-known" / "affiliation"
    root.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for token, content in files.items():
        path = root / token
        path.write_text(content, encoding="utf-8")
        written.append(path)
    return written


def _dns_record(
    *,
    marker_owner_fqdn: str,
    value: str,
    ttl: int,
    domain: str,
    kind: str,
    cf_comments: bool,
    comment_lang: str,
) -> DnsRecord:
    comment = dac_cloudflare_comment(kind, comment_lang) if cf_comments else None
    return DnsRecord(
        fqdn=marker_owner_fqdn,
        ttl=ttl,
        value=value,
        comment=comment,
        domain=domain,
        stem=marker_owner_fqdn.rstrip("."),
    )
