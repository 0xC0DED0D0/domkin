"""DAC record parsing, ABNF, and token rules."""

import pytest
from domkin.dac.records import (
    confirmation_expired,
    format_record,
    is_dac_txt,
    parse_dac_domain,
    parse_record,
    report_uri_ok,
)
from domkin.dac.tokens import generate_token, is_valid_token, validate_token
from domkin.errors import RecordError

TOKEN = "mfrggzdfmztwq2lknnwg23tpobyxe43u"


def test_detects_dac_records_strictly():
    assert is_dac_txt("v=DAC1")
    assert is_dac_txt("  v = DAC1 ; p=bank.example")
    assert is_dac_txt("v=DAC1; p=bank.example; t=" + TOKEN)
    assert not is_dac_txt("v=DAC10; p=bank.example; t=" + TOKEN)
    assert not is_dac_txt("v=DAC1x")
    assert not is_dac_txt("v=spf1 -all")
    assert not is_dac_txt("v=dac1")


def test_parse_claim_and_unknown_tag():
    record = parse_record(f"v=DAC1; p=bank.example; t={TOKEN}; z=future")
    assert record.confirming == "bank.example"
    assert record.token == TOKEN
    assert record.extras["z"] == "future"


def test_parse_allows_optional_trailing_semicolon_and_wsp():
    record = parse_record("v=DAC1 ; d=embank.example ;")
    assert record.affiliated == "embank.example"


def test_duplicate_tag_is_malformed():
    with pytest.raises(RecordError):
        parse_record(f"v=DAC1; p=bank.example; p=bank.example; t={TOKEN}")


def test_uppercase_token_is_malformed():
    with pytest.raises(RecordError):
        parse_record("v=DAC1; p=bank.example; t=MFRGGZDFMZTQW2LKNNWG23TPOBYXE43U")


def test_short_token_is_malformed():
    with pytest.raises(RecordError):
        parse_record("v=DAC1; p=bank.example; t=abcdefgh")


def test_token_of_26_characters_is_accepted():
    token = "a" * 26
    record = parse_record(f"v=DAC1; p=bank.example; t={token}")
    assert record.token == token


def test_record_domain_is_not_repaired():
    with pytest.raises(RecordError):
        parse_record(f"v=DAC1; p=Bank.Example.; t={TOKEN}")


def test_ip_confirming_domain_is_malformed():
    with pytest.raises(RecordError):
        parse_record(f"v=DAC1; p=192.0.2.1; t={TOKEN}")


def test_single_label_confirming_domain():
    assert parse_dac_domain("bank") == "bank"


def test_invalid_calendar_date():
    with pytest.raises(RecordError):
        parse_record("v=DAC1; d=embank.example; x=2027-02-30")


def test_mode_other_than_enforce_is_test():
    assert parse_record("v=DAC1; m=test").mode == "test"
    assert parse_record("v=DAC1; m=other").mode == "test"
    assert parse_record("v=DAC1").mode == "enforce"


def test_unknown_scope_and_rel_are_ignored_for_reporting():
    record = parse_record("v=DAC1; d=embank.example; s=other; rel=other")
    assert record.scope is None
    assert record.relationship is None


def test_expiry_end_of_day():
    from datetime import datetime, timezone

    end = datetime(2026, 12, 28, 23, 59, 59, tzinfo=timezone.utc)
    nxt = datetime(2026, 12, 29, 0, 0, 0, tzinfo=timezone.utc)
    assert not confirmation_expired("2026-12-28", end)
    assert confirmation_expired("2026-12-28", nxt)


def test_report_uri_rules():
    assert report_uri_ok("mailto:dac-reports@bank.example", "bank.example")
    assert not report_uri_ok("mailto:reports@other.example", "bank.example")
    assert not report_uri_ok("mailto:r@bank.example?cc=x@other.example", "bank.example")
    assert not report_uri_ok("https://user@bank.example/r", "bank.example")
    assert not report_uri_ok("https://bank.example:8443/r", "bank.example")
    assert report_uri_ok("https://reports.bank.example/dac", "bank.example")


def test_format_roundtrip():
    raw = format_record({"p": "bank.example", "t": TOKEN})
    record = parse_record(raw)
    assert record.confirming == "bank.example"
    assert record.token == TOKEN


def test_generated_token_meets_section_4_6():
    token = generate_token()
    assert is_valid_token(token)
    assert len(token) == 32
    assert token == token.lower()
    validate_token(token)
    short = generate_token(bits=128)
    assert len(short) == 26
    with pytest.raises(RecordError):
        generate_token(bits=64)
