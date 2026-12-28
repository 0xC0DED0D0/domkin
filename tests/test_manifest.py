"""Manifest generation, validation, and digest matching."""

import json
from pathlib import Path

import pytest
from domkin.cli import main
from domkin.domain_set.manifest import (
    digest_matches,
    load_manifest_bytes,
    sha256_digest,
)
from domkin.errors import ManifestError


def test_manifest_plain_and_rel_objects(capsys):
    rc = main(
        [
            "domain-set",
            "manifest",
            "--members",
            "example.com,example.org,example.net",
            "--member-rel",
            "example.net=defensive",
            "--primary",
            "example.com",
            "--entity-name",
            "Example Org",
            "--entity-id",
            "glue:lei:examplelei0000000000",
            "--print-digest",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["version"] == "domainset1"
    assert payload["members"][0] == "example.com"
    assert payload["members"][2] == {"domain": "example.net", "rel": "defensive"}
    assert payload["entity"]["identifiers"][0]["id"].startswith("glue:lei:")
    assert captured.err.startswith("digest=sha256:")


def test_duplicate_glue_authority_rejected(capsys):
    rc = main(
        [
            "domain-set",
            "manifest",
            "--member",
            "example.com",
            "--entity-id",
            "glue:lei:aaaaaaaaaaaaaaaaaaaa",
            "--entity-id",
            "glue:lei:bbbbbbbbbbbbbbbbbbbb",
        ]
    )
    assert rc == 2
    assert "duplicate GLUE authority" in capsys.readouterr().err


def test_validate_and_digest(tmp_path, capsys):
    path = tmp_path / "manifest.json"
    rc = main(
        [
            "domain-set",
            "manifest",
            "--members",
            "example.com,example.org",
            "--output",
            str(path),
        ]
    )
    assert rc == 0
    data = path.read_bytes()
    rc = main(["domain-set", "manifest", "--validate", str(path)])
    assert rc == 0
    out = capsys.readouterr().out
    assert sha256_digest(data) in out
    manifest = load_manifest_bytes(data)
    assert manifest.member_domains() == ["example.com", "example.org"]


def test_digest_mismatch():
    data = b'{"version":"domainset1","members":["example.com"]}\n'
    digest = sha256_digest(data)
    assert digest_matches(digest, data)
    assert not digest_matches(digest, data + b" ")


def test_duplicate_json_keys_rejected():
    raw = b'{"version":"domainset1","version":"domainset1","members":["example.com"]}'
    with pytest.raises(ManifestError):
        load_manifest_bytes(raw)


def test_invalid_manifest_file(tmp_path, capsys):
    path = Path(tmp_path / "bad.json")
    path.write_text('{"version":"nope","members":[]}', encoding="utf-8")
    rc = main(["domain-set", "manifest", "--validate", str(path)])
    assert rc == 2
