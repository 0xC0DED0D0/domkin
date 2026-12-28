"""BIND splitting, CSV/JSON output, and Cloudflare comments."""

import json

from domkin.cli import main
from domkin.comments import MAX_COMMENT_LENGTH, cloudflare_comment
from domkin.output import DnsRecord, format_bind, split_txt_strings


def test_txt_split_at_255_bytes_without_spaces():
    value = "v=domainset1; members=" + ",".join(f"d{i:03d}.example" for i in range(40))
    chunks = split_txt_strings(value)
    assert all(len(chunk.encode("utf-8")) <= 255 for chunk in chunks)
    assert "".join(chunks) == value
    assert len(chunks) > 1


def test_bind_includes_split_strings():
    value = "a" * 300
    line = format_bind(DnsRecord(fqdn="_domain-set.example.com.", ttl=3600, value=value))
    assert line.count('"') == 4
    assert " " + "a" * 10 not in line.split("TXT", 1)[1][:20]


def test_cloudflare_comments_limits():
    for lang in ("en", "sv"):
        for kind in ("members", "uri", "complete", "subtree"):
            comment = cloudflare_comment(kind, lang)
            assert comment.startswith("[verif/domain-set] TXT ")
            assert len(comment) <= MAX_COMMENT_LENGTH
            assert not comment.endswith(".")


def test_cf_comments_bind_and_ttl(capsys):
    rc = main(
        [
            "domain-set",
            "generate",
            "--members",
            "example.com,example.org",
            "--cf-comments",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert " 1 IN TXT " in out
    assert "; [verif/domain-set]" in out
    assert " cf_tags=" in out


def test_csv_and_json_comment_fields(capsys):
    rc = main(
        [
            "ds",
            "generate",
            "--members",
            "example.com,example.org",
            "--cf-comments",
            "--comment-lang",
            "sv",
            "--format",
            "json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload[0]["comment"]
    assert len(payload[0]["comment"]) <= 100


def test_output_and_outdir_conflict(capsys):
    rc = main(
        [
            "domain-set",
            "generate",
            "--members",
            "example.com,example.org",
            "--output",
            "out.zone",
            "--outdir",
            "zones",
        ]
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "--output" in err and "--outdir" in err
