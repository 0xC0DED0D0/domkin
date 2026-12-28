"""Command-line interface for domkin."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from domkin import __version__
from domkin.comments import cloudflare_comment
from domkin.dac.generate import build_publications, write_https_files
from domkin.dac.tokens import DEFAULT_TOKEN_BITS, generate_token
from domkin.dac.verify import Verifier as DacVerifier
from domkin.domain_set.manifest import (
    build_manifest,
    dumps_manifest,
    load_manifest_path,
    sha256_digest,
)
from domkin.domain_set.records import DomainSetRecord, format_record, resolve_timestamp
from domkin.domain_set.verify import Verifier
from domkin.domains import (
    canonicalize_domain,
    canonicalize_member,
    split_csv_names,
    unique_canonical,
    validate_digest,
    validate_rel_value,
)
from domkin.errors import CliError, DomainError, DomkinError, ManifestError, RecordError
from domkin.output import DnsRecord, write_output


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not getattr(args, "command", None):
        parser.print_help()
        return 2
    try:
        return args.func(args)
    except (CliError, DomainError, RecordError, ManifestError, DomkinError) as exc:
        print(f"domkin: {exc}", file=sys.stderr)
        return 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="domkin",
        description=(
            "Experimental Domain Set Discovery Protocol (DSDP) and "
            "Domain Affiliation Confirmation (DAC) CLI"
        ),
    )
    parser.add_argument("--version", action="version", version=f"domkin {__version__}")
    sub = parser.add_subparsers(dest="command")

    domain_set = sub.add_parser(
        "domain-set",
        aliases=["ds"],
        help="Domain Set Discovery Protocol commands",
    )
    ds_sub = domain_set.add_subparsers(dest="ds_command")

    generate = ds_sub.add_parser("generate", help="Generate _domain-set TXT records")
    _add_generate_args(generate)
    generate.set_defaults(func=cmd_generate)

    manifest = ds_sub.add_parser("manifest", help="Generate or validate a Domain Set Manifest")
    _add_manifest_args(manifest)
    manifest.set_defaults(func=cmd_manifest)

    verify = ds_sub.add_parser("verify", help="Verify domain-set publications")
    _add_verify_args(verify)
    verify.set_defaults(func=cmd_verify)

    domain_set.set_defaults(func=_missing_ds_command)

    dac = sub.add_parser(
        "dac",
        help=(
            "Domain Affiliation Confirmation commands "
            "(experimental, draft-manelidis-dnsop-domain-affiliation-01)"
        ),
        description=(
            "Domain Affiliation Confirmation commands "
            "(experimental, draft-manelidis-dnsop-domain-affiliation-01)"
        ),
    )
    dac_sub = dac.add_subparsers(dest="dac_command")

    dac_token = dac_sub.add_parser(
        "token",
        help=("Generate a DAC token (experimental, draft-manelidis-dnsop-domain-affiliation-01)"),
    )
    dac_token.add_argument(
        "--bits",
        type=int,
        default=DEFAULT_TOKEN_BITS,
        help="Token entropy in bits (default 160, minimum 128)",
    )
    dac_token.set_defaults(func=cmd_dac_token)

    dac_generate = dac_sub.add_parser(
        "generate",
        help=(
            "Generate DAC TXT records (experimental, draft-manelidis-dnsop-domain-affiliation-01)"
        ),
    )
    _add_dac_generate_args(dac_generate)
    dac_generate.set_defaults(func=cmd_dac_generate)

    dac_verify = dac_sub.add_parser(
        "verify",
        help=(
            "Verify a DAC affiliation (experimental, draft-manelidis-dnsop-domain-affiliation-01)"
        ),
    )
    _add_dac_verify_args(dac_verify)
    dac_verify.set_defaults(func=cmd_dac_verify)

    dac_lookup = dac_sub.add_parser(
        "lookup",
        help=(
            "Inspect _affiliation TXT records "
            "(experimental, draft-manelidis-dnsop-domain-affiliation-01)"
        ),
    )
    dac_lookup.add_argument("domain", help="Domain whose _affiliation records to inspect")
    dac_lookup.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    dac_lookup.set_defaults(func=cmd_dac_lookup)

    dac.set_defaults(func=_missing_dac_command)
    return parser


def _missing_ds_command(args: argparse.Namespace) -> int:
    print("domkin: specify a domain-set subcommand: generate, manifest, or verify", file=sys.stderr)
    return 2


def _missing_dac_command(args: argparse.Namespace) -> int:
    print(
        "domkin: specify a dac subcommand: token, generate, verify, or lookup "
        "(experimental, draft-manelidis-dnsop-domain-affiliation-01)",
        file=sys.stderr,
    )
    return 2


def _add_generate_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--members", help="Comma-separated inline membership")
    parser.add_argument("--member", action="append", default=[], help="Inline member (repeatable)")
    parser.add_argument("--uri", help="HTTPS URI of a Domain Set Manifest")
    parser.add_argument("--domains", help="Comma-separated publishing domains for --uri")
    parser.add_argument(
        "--domain", action="append", default=[], help="Publishing domain (repeatable)"
    )
    parser.add_argument("--digest", help="Manifest digest sha256:<unpadded-base64url>")
    parser.add_argument("--manifest-file", help="Compute digest from exact file bytes")
    parser.add_argument("--primary", help="Primary domain of the set")
    parser.add_argument("--scope", choices=["subtree"], help="Record scope")
    parser.add_argument(
        "--registry-anchor",
        action="store_true",
        help="Publish a subtree record at _domain-set.nic.<tld>",
    )
    parser.add_argument("--rel", help="Default relation type for generated records")
    parser.add_argument(
        "--member-rel",
        action="append",
        default=[],
        help="Per-domain relation override as domain=value (repeatable)",
    )
    parser.add_argument("--verified", help="RFC 3339 timestamp or 'now'")
    parser.add_argument("--expires", help="RFC 3339 expiry timestamp")
    parser.add_argument("--complete", action="store_true", help="Emit complete=yes")
    parser.add_argument("--contact", help="Contact URI")
    parser.add_argument(
        "--ttl", type=int, help="Record TTL (default 3600, or 1 with --cf-comments)"
    )
    parser.add_argument("--format", choices=["bind", "csv", "json"], default="bind")
    parser.add_argument("--output", help="Write combined output to a file")
    parser.add_argument("--outdir", help="Write one file per domain")
    parser.add_argument("--cf-comments", action="store_true", help="Add Cloudflare DNS comments")
    parser.add_argument("--comment-lang", choices=["en", "sv"], default="en")


def _add_manifest_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--members", help="Comma-separated membership")
    parser.add_argument("--member", action="append", default=[], help="Member domain (repeatable)")
    parser.add_argument(
        "--member-rel",
        action="append",
        default=[],
        help="Per-domain relation as domain=value (repeatable)",
    )
    parser.add_argument("--primary", help="Primary domain")
    parser.add_argument("--verified", help="RFC 3339 timestamp or 'now'")
    parser.add_argument("--expires", help="RFC 3339 expiry timestamp")
    parser.add_argument("--complete", action="store_true", help="Set complete to true")
    parser.add_argument("--entity-name", help="Entity display name")
    parser.add_argument("--entity-id", action="append", default=[], help="GLUE URI (repeatable)")
    parser.add_argument("--output", help="Write the manifest to a file")
    parser.add_argument(
        "--print-digest",
        action="store_true",
        help="Print digest=sha256:<unpadded-base64url> of the exact JSON bytes",
    )
    parser.add_argument("--validate", help="Validate an existing manifest JSON file")


def _add_verify_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("domains", nargs="*", help="Domains to verify")
    parser.add_argument(
        "--domain", action="append", default=[], help="Domain to verify (repeatable)"
    )
    parser.add_argument(
        "--pair", nargs=2, metavar=("A", "B"), help="Verify the link between A and B"
    )
    parser.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    parser.add_argument(
        "--no-well-known",
        action="store_true",
        help="Disable .well-known/domain-set fallback",
    )


def cmd_generate(args: argparse.Namespace) -> int:
    records = generate_records(args)
    include_comment = bool(args.cf_comments)
    rendered = write_output(
        records,
        args.format,
        include_comment=include_comment,
        output=args.output,
        outdir=args.outdir,
    )
    if rendered is not None:
        sys.stdout.write(rendered)
    return 0


def generate_records(args: argparse.Namespace) -> list[DnsRecord]:
    if args.output and args.outdir:
        raise CliError("cannot use --output and --outdir together")
    if args.ttl is not None and args.ttl < 0:
        raise CliError("--ttl must be a non-negative integer")

    inline_members = _collect_names(args.members, args.member, allow_tld=True)
    publishing = _collect_names(args.domains, args.domain, allow_tld=True)
    member_rels = _parse_member_rels(args.member_rel)
    default_rel = validate_rel_value(args.rel) if args.rel else None
    verified = resolve_timestamp(args.verified)
    expires = resolve_timestamp(args.expires) if args.expires else None
    if args.expires:
        resolve_timestamp(args.expires)
    primary = canonicalize_member(args.primary) if args.primary else None
    digest = None
    if args.digest:
        digest = validate_digest(args.digest)
    if args.manifest_file:
        data = Path(args.manifest_file).read_bytes()
        computed = sha256_digest(data)
        if digest and digest != computed:
            raise CliError("--digest does not match --manifest-file")
        digest = computed

    ttl = args.ttl
    if ttl is None:
        ttl = 1 if args.cf_comments else 3600

    mode = _generate_mode(args, inline_members, publishing)
    records: list[DnsRecord] = []

    if mode == "complete":
        domain = publishing[0]
        if args.scope:
            raise CliError("--scope is not valid with a single-domain complete record")
        if not expires:
            print(
                "domkin: warning: --complete without --expires is discouraged (Section 5.1 SHOULD)",
                file=sys.stderr,
            )
        record = DomainSetRecord(
            complete=True,
            primary=primary,
            rel=_rel_for(domain, default_rel, member_rels),
            verified=verified,
            expires=expires,
            contact=args.contact,
        )
        records.append(_dns_record(domain, record, ttl, args, kind="complete"))
        return records

    if args.registry_anchor and args.scope != "subtree":
        raise CliError("--registry-anchor requires --scope subtree")

    if mode == "inline":
        publishers = inline_members
        if publishing:
            publishers = publishing
            for domain in publishers:
                if domain not in inline_members:
                    raise CliError(f"publishing domain {domain} is not in --members")
        if args.scope:
            if not publishing:
                raise CliError("--scope subtree requires --domain <tld>")
            _validate_scope_generate(args, publishing)
            publishers = publishing
        if not inline_members:
            raise CliError("inline mode requires --members or --member")
        if primary and primary not in inline_members:
            raise CliError("--primary must appear in membership when --members is used")
        for domain in publishers:
            members = list(inline_members)
            self_id = domain
            if self_id not in members:
                raise CliError(f"publishing domain {domain} must appear in its own members list")
            record = DomainSetRecord(
                members=members,
                primary=primary,
                scope=args.scope,
                rel=_rel_for(domain, default_rel, member_rels),
                verified=verified,
                expires=expires,
                complete=bool(args.complete),
                contact=args.contact,
            )
            kind = "subtree" if args.scope == "subtree" else "members"
            records.append(_dns_record(domain, record, ttl, args, kind=kind))
        return records

    if mode == "uri":
        if not publishing:
            raise CliError("manifest mode requires --domains or --domain")
        if digest and not args.uri:
            raise CliError("--digest is valid only with --uri")
        if args.uri and not args.uri.startswith("https://"):
            raise CliError("--uri must be an HTTPS URI")
        if args.scope:
            _validate_scope_generate(args, publishing)
            publishing = publishing[:1]
        for domain in publishing:
            record = DomainSetRecord(
                uri=args.uri,
                digest=digest,
                primary=primary,
                scope=args.scope,
                rel=_rel_for(domain, default_rel, member_rels),
                verified=verified,
                expires=expires,
                complete=bool(args.complete),
                contact=args.contact,
            )
            kind = "subtree" if args.scope == "subtree" else "uri"
            records.append(_dns_record(domain, record, ttl, args, kind=kind))
        return records

    raise CliError("specify inline --members, --uri with --domains, or --complete with --domain")


def cmd_manifest(args: argparse.Namespace) -> int:
    if args.validate:
        manifest, data = load_manifest_path(args.validate)
        digest = sha256_digest(data)
        print(f"valid domain-set manifest ({len(manifest.members)} members)")
        print(digest)
        return 0

    members = _collect_names(args.members, args.member, allow_tld=True)
    if not members:
        raise CliError("manifest generation requires --members or --member")
    rels = _parse_member_rels(args.member_rel)
    verified = resolve_timestamp(args.verified)
    expires = resolve_timestamp(args.expires) if args.expires else None
    manifest = build_manifest(
        members,
        member_rels=rels,
        primary=args.primary,
        verified=verified,
        expires=expires,
        complete=bool(args.complete),
        entity_name=args.entity_name,
        entity_ids=list(args.entity_id),
    )
    data = dumps_manifest(manifest)
    digest_line = f"digest={sha256_digest(data)}"
    if args.output:
        Path(args.output).write_bytes(data)
        if args.print_digest:
            print(digest_line)
    else:
        sys.stdout.write(data.decode("utf-8"))
        if args.print_digest:
            print(digest_line, file=sys.stderr)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    names = list(args.domains) + list(args.domain)
    pair = tuple(args.pair) if args.pair else None
    if pair and names:
        raise CliError("use either positional/--domain names or --pair, not both")
    if not pair and not names:
        raise CliError("verify requires one or more domains or --pair A B")
    verifier_kwargs = {}
    if getattr(args, "lookup", None) is not None:
        verifier_kwargs["lookup"] = args.lookup
    if getattr(args, "fetch", None) is not None:
        verifier_kwargs["fetch"] = args.fetch
    verifier = Verifier(allow_well_known=not args.no_well_known, **verifier_kwargs)
    report = verifier.verify(names, pair=pair)
    if args.json:
        sys.stdout.write(json.dumps(report.as_dict(), indent=2) + "\n")
    else:
        _print_report(report)
    return report.exit_code()


def _print_report(report) -> None:  # noqa: ANN001
    if len(report.domains) == 1 and not report.links:
        domain = report.domains[0]
        pub = report.publications[domain]
        print(f"{domain}: {pub.state}")
        print(f"  authentication: {pub.channel}")
        print(f"  complete: {bool(report.complete)}")
        if pub.members:
            print(f"  members: {', '.join(pub.members)}")
        for warning in pub.warnings:
            print(f"  warning: {warning}")
        if pub.error:
            print(f"  error: {pub.error}")
        return
    for link in report.links:
        print(f"{link.a} <-> {link.b}: {link.result} ({link.authentication})")
        for warning in link.warnings:
            print(f"  warning: {warning}")


def _generate_mode(
    args: argparse.Namespace,
    inline_members: list[str],
    publishing: list[str],
) -> str:
    has_inline = bool(inline_members)
    has_uri = bool(args.uri)
    complete_only = bool(args.complete) and not has_inline and not has_uri
    if has_inline and has_uri:
        raise CliError("--members/--member and --uri are mutually exclusive")
    if complete_only:
        if len(publishing) != 1:
            raise CliError("--complete without members or uri requires a single --domain")
        return "complete"
    if has_inline:
        return "inline"
    if has_uri:
        return "uri"
    if args.complete and (has_inline or has_uri):
        return "inline" if has_inline else "uri"
    raise CliError("specify inline --members, --uri with --domains, or --complete with --domain")


def _collect_names(csv_value: str | None, repeated: list[str], *, allow_tld: bool) -> list[str]:
    names: list[str] = []
    if csv_value:
        names.extend(split_csv_names(csv_value))
    names.extend(repeated)
    if not names:
        return []
    return unique_canonical(names, allow_tld=allow_tld)


def _parse_member_rels(items: list[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise CliError(f"--member-rel must be domain=value, got {item!r}")
        domain, value = item.split("=", 1)
        canonical = canonicalize_member(domain)
        result[canonical] = validate_rel_value(value)
    return result


def _rel_for(domain: str, default: str | None, overrides: dict[str, str]) -> str | None:
    return overrides.get(domain, default)


def _validate_scope_generate(args: argparse.Namespace, publishers: list[str]) -> None:
    if len(publishers) != 1:
        raise CliError("--scope subtree requires a single bare TLD --domain")
    tld = publishers[0]
    if "." in tld:
        raise CliError("--scope subtree is valid only for a bare TLD label")
    canonicalize_domain(tld, allow_tld=True)


def _dns_record(
    domain: str,
    record: DomainSetRecord,
    ttl: int,
    args: argparse.Namespace,
    *,
    kind: str,
) -> DnsRecord:
    owner_domain = domain
    if args.scope == "subtree" and args.registry_anchor:
        owner_domain = f"nic.{domain}"
    fqdn = f"_domain-set.{owner_domain}."
    comment = None
    if args.cf_comments:
        comment = cloudflare_comment(kind, args.comment_lang)
    return DnsRecord(
        fqdn=fqdn,
        ttl=ttl,
        value=format_record(record),
        comment=comment,
        domain=owner_domain,
    )


def _add_dac_generate_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--confirming", required=True, help="Confirming domain")
    parser.add_argument(
        "--affiliated",
        action="append",
        default=[],
        help="Affiliated domain (repeatable)",
    )
    parser.add_argument(
        "--token", help="Explicit token; valid only with a single affiliated domain"
    )
    parser.add_argument("--channel", choices=["dns", "https"], default="dns")
    parser.add_argument(
        "--rel", choices=["same-entity", "third-party"], help="Confirmation relationship"
    )
    parser.add_argument("--scope", choices=["subtree"], help="Confirmation scope")
    parser.add_argument("--expires", help="Confirmation expiry date YYYY-MM-DD")
    parser.add_argument("--mode", choices=["enforce", "test"], help="Confirming-domain mode")
    parser.add_argument("--contact", help="Abuse contact URI (mailto or https)")
    parser.add_argument("--report-uri", help="Failure-report URI for the marker f tag")
    parser.add_argument(
        "--https-dir",
        "--https-file",
        dest="https_dir",
        help="Write HTTPS confirmation files under DIR/.well-known/affiliation/",
    )
    parser.add_argument(
        "--ttl", type=int, help="Record TTL (default 3600, or 1 with --cf-comments)"
    )
    parser.add_argument("--format", choices=["bind", "csv", "json"], default="bind")
    parser.add_argument("--output", help="Write combined output to a file")
    parser.add_argument("--outdir", help="Write one file per record")
    parser.add_argument("--cf-comments", action="store_true", help="Add Cloudflare DNS comments")
    parser.add_argument("--comment-lang", choices=["en", "sv"], default="en")


def _add_dac_verify_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("affiliated", help="Affiliated domain to verify")
    parser.add_argument("--confirming", help="Require this confirming domain")
    parser.add_argument("--token", help="Use this token with --confirming, skipping the claim")
    parser.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    parser.add_argument(
        "--no-https", action="store_true", help="Disable the HTTPS confirmation channel"
    )


def cmd_dac_token(args: argparse.Namespace) -> int:
    print(generate_token(bits=args.bits))
    return 0


def cmd_dac_generate(args: argparse.Namespace) -> int:
    if args.output and args.outdir:
        raise CliError("cannot use --output and --outdir together")
    if args.ttl is not None and args.ttl < 0:
        raise CliError("--ttl must be a non-negative integer")
    ttl = args.ttl
    if ttl is None:
        ttl = 1 if args.cf_comments else 3600
    affiliated = list(args.affiliated)
    result = build_publications(
        confirming=args.confirming,
        affiliated=affiliated,
        token=args.token,
        channel=args.channel,
        mode=args.mode,
        contact=args.contact,
        report_uri=args.report_uri,
        rel=args.rel,
        scope=args.scope,
        expires=args.expires,
        ttl=ttl,
        cf_comments=bool(args.cf_comments),
        comment_lang=args.comment_lang,
    )
    if args.channel == "https" and not args.https_dir:
        print(
            "domkin: warning: HTTPS channel selected; pass --https-dir to write confirmation files",
            file=sys.stderr,
        )
    if args.https_dir:
        write_https_files(
            args.https_dir,
            result.https_files or {plan.token: plan.confirmation + "\n" for plan in result.plans},
        )
    rendered = write_output(
        result.records,
        args.format,
        include_comment=bool(args.cf_comments),
        output=args.output,
        outdir=args.outdir,
    )
    if rendered is not None:
        sys.stdout.write(rendered)
    for plan in result.plans:
        print(f"domkin: {plan.affiliated} token={plan.token}", file=sys.stderr)
    return 0


def cmd_dac_verify(args: argparse.Namespace) -> int:
    if args.token and not args.confirming:
        raise CliError("--token requires --confirming")
    verifier_kwargs = {}
    if getattr(args, "lookup", None) is not None:
        verifier_kwargs["lookup"] = args.lookup
    if getattr(args, "fetch", None) is not None:
        verifier_kwargs["fetch"] = args.fetch
    if getattr(args, "now", None) is not None:
        verifier_kwargs["now"] = args.now
    verifier = DacVerifier(allow_https=not args.no_https, **verifier_kwargs)
    report = verifier.verify(args.affiliated, confirming=args.confirming, token=args.token)
    if args.json:
        sys.stdout.write(json.dumps(report.as_dict(), indent=2) + "\n")
    else:
        _print_dac_report(report)
    return report.exit_code()


def cmd_dac_lookup(args: argparse.Namespace) -> int:
    verifier_kwargs = {}
    if getattr(args, "lookup", None) is not None:
        verifier_kwargs["lookup"] = args.lookup
    payload = DacVerifier(**verifier_kwargs).lookup_records(args.domain)
    if args.json:
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        print(f"{payload['qname']}: {payload['status']}")
        if payload.get("dnssec"):
            print("  dnssec: yes")
        if payload.get("cname") or payload.get("dname"):
            print("  alias: CNAME/DNAME present")
        if payload.get("error") and payload["status"] == "temperror":
            print(f"  error: {payload['error']}")
        for item in payload.get("records", []):
            if not item.get("dac"):
                print(f"  ignored: {item['raw']}")
                continue
            if not item.get("well_formed"):
                print(f"  malformed: {item['raw']} ({item.get('error')})")
                continue
            print(f"  {item.get('role')}: {item['raw']}")
    if payload["status"] == "temperror":
        return 1
    return 0


def _print_dac_report(report) -> None:  # noqa: ANN001
    print(f"{report.affiliated}: {report.result}")
    if report.confirming:
        print(f"  confirming: {report.confirming}")
    if report.channel:
        print(f"  channel: {report.channel}")
    auth = report.authentication or "none"
    print(f"  authentication: {auth}")
    if report.mode:
        print(f"  mode: {report.mode}")
    if report.covers_subtree:
        print("  scope: subtree")
    if report.relationship:
        print(f"  relationship: {report.relationship}")
    if report.contact:
        print(f"  contact: {report.contact}")
    if report.expiry:
        print(f"  expires: {report.expiry}")
    if report.reuse_seconds is not None:
        print(f"  reuse_seconds: {report.reuse_seconds}")
    if report.reason:
        print(f"  reason: {report.reason}")
    if report.error:
        print(f"  error: {report.error}")
    for warning in report.warnings:
        print(f"  warning: {warning}")


if __name__ == "__main__":
    raise SystemExit(main())
