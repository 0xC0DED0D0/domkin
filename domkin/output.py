"""BIND, CSV, and JSON emitters for generated DNS records."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass
from pathlib import Path

from domkin.errors import CliError

TXT_STRING_MAX = 255


@dataclass(frozen=True)
class DnsRecord:
    """One generated TXT record ready for output."""

    fqdn: str
    ttl: int
    value: str
    comment: str | None = None
    domain: str = ""
    stem: str = ""

    @property
    def owner(self) -> str:
        return self.fqdn if self.fqdn.endswith(".") else f"{self.fqdn}."


def split_txt_strings(value: str, max_len: int = TXT_STRING_MAX) -> list[str]:
    """Split *value* into DNS character-strings of at most *max_len* bytes.

    Splits on UTF-8 byte boundaries without inserting spaces. Concatenating
    the chunks yields the original value.
    """
    data = value.encode("utf-8")
    if not data:
        return [""]
    chunks: list[str] = []
    start = 0
    while start < len(data):
        end = min(start + max_len, len(data))
        while end > start and end < len(data) and (data[end] & 0xC0) == 0x80:
            end -= 1
        if end == start:
            end = min(start + max_len, len(data))
        chunks.append(data[start:end].decode("utf-8"))
        start = end
    return chunks


def escape_txt_string(value: str) -> str:
    """Escape a character-string for BIND TXT presentation."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def format_bind(record: DnsRecord) -> str:
    """Format one record as a BIND zone line."""
    chunks = split_txt_strings(record.value)
    quoted = " ".join(f'"{escape_txt_string(chunk)}"' for chunk in chunks)
    line = f"{record.owner} {record.ttl} IN TXT {quoted}"
    if record.comment:
        line = f"{line} ; {record.comment} cf_tags="
    return line


def format_csv(records: list[DnsRecord], *, include_comment: bool) -> str:
    """Format records as CSV."""
    buf = io.StringIO()
    fieldnames = ["name", "ttl", "type", "value"]
    if include_comment:
        fieldnames.append("comment")
    writer = csv.DictWriter(buf, fieldnames=fieldnames, lineterminator="\n")
    writer.writeheader()
    for record in records:
        row = {
            "name": record.owner,
            "ttl": str(record.ttl),
            "type": "TXT",
            "value": record.value,
        }
        if include_comment:
            row["comment"] = record.comment or ""
        writer.writerow(row)
    return buf.getvalue()


def format_json(records: list[DnsRecord], *, include_comment: bool) -> str:
    """Format records as a JSON array."""
    payload = []
    for record in records:
        item = {
            "name": record.owner,
            "ttl": record.ttl,
            "type": "TXT",
            "value": record.value,
        }
        if include_comment:
            item["comment"] = record.comment or ""
        payload.append(item)
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render_records(
    records: list[DnsRecord],
    fmt: str,
    *,
    include_comment: bool,
) -> str:
    if fmt == "bind":
        return "".join(format_bind(record) + "\n" for record in records)
    if fmt == "csv":
        return format_csv(records, include_comment=include_comment)
    if fmt == "json":
        return format_json(records, include_comment=include_comment)
    raise CliError(f"unsupported output format {fmt!r}")


def write_output(
    records: list[DnsRecord],
    fmt: str,
    *,
    include_comment: bool,
    output: str | None,
    outdir: str | None,
) -> str | None:
    """Write records to stdout, a combined file, or one file per domain.

    Returns the rendered text when writing to stdout; otherwise ``None``.
    """
    if output and outdir:
        raise CliError("cannot use --output and --outdir together")
    rendered = render_records(records, fmt, include_comment=include_comment)
    if output:
        Path(output).write_text(rendered, encoding="utf-8")
        return None
    if outdir:
        directory = Path(outdir)
        directory.mkdir(parents=True, exist_ok=True)
        suffix = {"bind": "zone", "csv": "csv", "json": "json"}[fmt]
        for record in records:
            if record.stem:
                filename = f"{record.stem}.{suffix}"
            else:
                name = record.domain or record.owner.rstrip(".")
                filename = f"_domain-set.{name}.{suffix}"
            path = directory / filename
            path.write_text(
                render_records([record], fmt, include_comment=include_comment),
                encoding="utf-8",
            )
        return None
    return rendered
