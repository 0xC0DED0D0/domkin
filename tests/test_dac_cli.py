"""DAC CLI verify/lookup wiring with injected DNS and HTTPS."""

import json

from domkin.cli import main

from tests.test_dac_verify import TOKEN, FakeFetch, FakeLookup, base_zone


def test_cli_verify_json_confirmed(monkeypatch, capsys):
    from domkin.dac import verify as dac_verify

    original = dac_verify.Verifier.__init__

    def init(self, lookup=None, fetch=None, now=None, allow_https=True):
        original(
            self,
            lookup=lookup or FakeLookup(base_zone()),
            fetch=fetch or FakeFetch(),
            now=now,
            allow_https=allow_https,
        )

    monkeypatch.setattr(dac_verify.Verifier, "__init__", init)
    rc = main(["dac", "verify", "embank.example", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["result"] == "confirmed"
    assert payload["confirming"] == "bank.example"


def test_cli_verify_confirming_mismatch(monkeypatch, capsys):
    from domkin.dac import verify as dac_verify

    original = dac_verify.Verifier.__init__

    def init(self, lookup=None, fetch=None, now=None, allow_https=True):
        original(
            self,
            lookup=FakeLookup(base_zone()),
            fetch=FakeFetch(),
            now=now,
            allow_https=allow_https,
        )

    monkeypatch.setattr(dac_verify.Verifier, "__init__", init)
    rc = main(["dac", "verify", "embank.example", "--confirming", "other.example"])
    assert rc == 1
    assert "not-confirmed" in capsys.readouterr().out


def test_cli_lookup(monkeypatch, capsys):
    from domkin.dac import verify as dac_verify

    original = dac_verify.Verifier.__init__

    def init(self, lookup=None, fetch=None, now=None, allow_https=True):
        original(
            self,
            lookup=FakeLookup(base_zone()),
            fetch=FakeFetch(),
            now=now,
            allow_https=allow_https,
        )

    monkeypatch.setattr(dac_verify.Verifier, "__init__", init)
    rc = main(["dac", "lookup", "embank.example"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "claim:" in out
    assert TOKEN in out


def test_existing_domain_set_still_works(capsys):
    rc = main(["domain-set", "generate", "--members", "example.com,example.org"])
    assert rc == 0
    assert "_domain-set.example.com." in capsys.readouterr().out
