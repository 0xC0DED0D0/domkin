"""CLI generation of DAC records and output formats."""

import json

from domkin.cli import main
from domkin.comments import MAX_COMMENT_LENGTH, dac_cloudflare_comment
from domkin.dac.records import parse_record
from domkin.dac.tokens import is_valid_token

TOKEN = "mfrggzdfmztwq2lknnwg23tpobyxe43u"


def test_dac_help_marks_experimental(capsys):
    try:
        main(["dac", "--help"])
    except SystemExit as exc:
        assert exc.code == 0
    out = capsys.readouterr().out
    collapsed = " ".join(out.split())
    assert "experimental" in collapsed
    assert "draft-manelidis-dnsop-domain-affiliation-01" in collapsed.replace("draft- ", "draft-")


def test_token_command(capsys):
    rc = main(["dac", "token"])
    assert rc == 0
    token = capsys.readouterr().out.strip()
    assert is_valid_token(token)
    assert len(token) == 32


def test_generate_complete_dns_set(capsys):
    rc = main(
        [
            "dac",
            "generate",
            "--confirming",
            "bank.example",
            "--affiliated",
            "embank.example",
            "--token",
            TOKEN,
            "--contact",
            "mailto:abuse@bank.example",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert '_affiliation.bank.example. 3600 IN TXT "v=DAC1; r=mailto:abuse@bank.example"' in out
    assert f'_affiliation.embank.example. 3600 IN TXT "v=DAC1; p=bank.example; t={TOKEN}"' in out
    assert f'{TOKEN}._affiliation.bank.example. 3600 IN TXT "v=DAC1; d=embank.example"' in out
    for line in out.splitlines():
        value = line.split(" IN TXT ", 1)[1].strip('"')
        parse_record(value)


def test_generate_multiple_affiliated_distinct_tokens(capsys):
    rc = main(
        [
            "dac",
            "generate",
            "--confirming",
            "bank.example",
            "--affiliated",
            "embank.example",
            "--affiliated",
            "other.example",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    tokens = []
    for line in captured.err.splitlines():
        if "token=" in line:
            tokens.append(line.split("token=", 1)[1])
    assert len(tokens) == 2
    assert tokens[0] != tokens[1]
    assert all(is_valid_token(token) for token in tokens)


def test_explicit_token_rejected_for_multiple_domains(capsys):
    rc = main(
        [
            "dac",
            "generate",
            "--confirming",
            "bank.example",
            "--affiliated",
            "embank.example",
            "--affiliated",
            "other.example",
            "--token",
            TOKEN,
        ]
    )
    assert rc == 2


def test_generate_optional_tags_and_https_files(tmp_path, capsys):
    rc = main(
        [
            "dac",
            "generate",
            "--confirming",
            "bank.example",
            "--affiliated",
            "embank.example",
            "--token",
            TOKEN,
            "--channel",
            "https",
            "--rel",
            "same-entity",
            "--scope",
            "subtree",
            "--expires",
            "2099-12-31",
            "--mode",
            "test",
            "--https-dir",
            str(tmp_path),
            "--format",
            "json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    values = [item["value"] for item in payload]
    assert any("c=https" in value and "m=test" in value for value in values)
    assert any(item["name"].startswith("_affiliation.embank.example.") for item in payload)
    https_body = (tmp_path / ".well-known" / "affiliation" / TOKEN).read_text(encoding="utf-8")
    record = parse_record(https_body.strip())
    assert record.affiliated == "embank.example"
    assert record.relationship == "same-entity"
    assert record.scope == "subtree"
    assert record.expiry == "2099-12-31"


def test_cf_comments_and_csv(capsys):
    rc = main(
        [
            "dac",
            "generate",
            "--confirming",
            "bank.example",
            "--affiliated",
            "embank.example",
            "--token",
            TOKEN,
            "--cf-comments",
            "--comment-lang",
            "sv",
            "--format",
            "csv",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "[info/dac]" in out
    assert " 1 IN TXT " not in out  # csv uses a ttl column
    assert ",1,TXT," in out


def test_dac_comment_limits():
    for lang in ("en", "sv"):
        for kind in ("marker", "claim", "confirmation", "combined"):
            comment = dac_cloudflare_comment(kind, lang)
            assert comment.startswith("[info/dac] TXT ")
            assert len(comment) <= MAX_COMMENT_LENGTH
            assert not comment.endswith(".")


def test_bind_cf_comment_suffix(capsys):
    rc = main(
        [
            "dac",
            "generate",
            "--confirming",
            "bank.example",
            "--affiliated",
            "embank.example",
            "--token",
            TOKEN,
            "--cf-comments",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert " 1 IN TXT " in out
    assert "; [info/dac]" in out
    assert " cf_tags=" in out
