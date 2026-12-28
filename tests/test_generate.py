"""CLI generation modes for domain-set records."""


from domkin.cli import main
from domkin.domain_set.manifest import sha256_digest
from domkin.domain_set.records import parse_record
from domkin.output import split_txt_strings


def _txt_values(bind_text: str) -> list[str]:
    values = []
    for line in bind_text.splitlines():
        if " IN TXT " not in line:
            continue
        body = line.split(" IN TXT ", 1)[1]
        if " ; " in body:
            body = body.split(" ; ", 1)[0]
        parts = []
        current = []
        in_quote = False
        escape = False
        for ch in body:
            if escape:
                current.append(ch)
                escape = False
                continue
            if ch == "\\":
                escape = True
                continue
            if ch == '"':
                if in_quote:
                    parts.append("".join(current))
                    current = []
                    in_quote = False
                else:
                    in_quote = True
                continue
            if in_quote:
                current.append(ch)
        values.append("".join(parts))
    return values


def test_inline_generate_includes_self(capsys):
    rc = main(["domain-set", "generate", "--members", "example.com,example.org"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "_domain-set.example.com. 3600 IN TXT" in out
    assert "_domain-set.example.org. 3600 IN TXT" in out
    for value in _txt_values(out):
        record = parse_record(value)
        assert "example.com" in record.members
        assert "example.org" in record.members


def test_repeatable_member(capsys):
    rc = main(
        [
            "domain-set",
            "generate",
            "--member",
            "example.com",
            "--member",
            "example.org",
            "--primary",
            "example.com",
            "--rel",
            "operating",
            "--member-rel",
            "example.org=defensive",
        ]
    )
    assert rc == 0
    values = _txt_values(capsys.readouterr().out)
    records = [parse_record(v) for v in values]
    rels = sorted(r.rel for r in records)
    assert rels == ["defensive", "operating"]


def test_uri_mode_with_digest(tmp_path, capsys):
    manifest = tmp_path / "domain-set"
    manifest.write_bytes(b'{"version":"domainset1","members":["example.com"]}\n')
    rc = main(
        [
            "domain-set",
            "generate",
            "--uri",
            "https://example.com/.well-known/domain-set",
            "--domains",
            "example.com,example.org",
            "--manifest-file",
            str(manifest),
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    digest = sha256_digest(manifest.read_bytes())
    assert digest in out
    assert "uri=https://example.com/.well-known/domain-set" in out


def test_complete_single_domain_warns_without_expires(capsys):
    rc = main(["domain-set", "generate", "--complete", "--domain", "example.com"])
    assert rc == 0
    captured = capsys.readouterr()
    assert "complete=yes" in captured.out
    assert "members=" not in captured.out
    assert "expires" in captured.err


def test_scope_subtree_and_registry_anchor(capsys):
    rc = main(
        [
            "domain-set",
            "generate",
            "--scope",
            "subtree",
            "--domain",
            "example",
            "--members",
            "example,example.com",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert out.startswith("_domain-set.example. ")
    rc = main(
        [
            "domain-set",
            "generate",
            "--scope",
            "subtree",
            "--registry-anchor",
            "--domain",
            "example",
            "--members",
            "example,example.com",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert out.startswith("_domain-set.nic.example. ")


def test_outdir_writes_one_file_per_domain(tmp_path):
    rc = main(
        [
            "domain-set",
            "generate",
            "--members",
            "example.com,example.org",
            "--outdir",
            str(tmp_path),
        ]
    )
    assert rc == 0
    files = sorted(p.name for p in tmp_path.iterdir())
    assert files == ["_domain-set.example.com.zone", "_domain-set.example.org.zone"]
    text = (tmp_path / "_domain-set.example.com.zone").read_text(encoding="utf-8")
    assert "example.com" in text


def test_long_record_splits_in_bind(capsys):
    members = ",".join(["example.com"] + [f"n{i:03d}.example" for i in range(30)])
    rc = main(["domain-set", "generate", "--members", members, "--domain", "example.com"])
    assert rc == 0
    line = capsys.readouterr().out.splitlines()[0]
    quoted = line.split(" IN TXT ", 1)[1]
    assert quoted.count('"') >= 4
    value = _txt_values(line + "\n")[0]
    assert all(len(chunk.encode("utf-8")) <= 255 for chunk in split_txt_strings(value))


def test_http_uri_rejected(capsys):
    rc = main(
        [
            "domain-set",
            "generate",
            "--uri",
            "http://example.com/.well-known/domain-set",
            "--domain",
            "example.com",
        ]
    )
    assert rc == 2
