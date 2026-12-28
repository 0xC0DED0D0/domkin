"""Record parser and formatter edge cases."""

import pytest
from domkin.domain_set.records import format_record, is_domainset_txt, parse_record
from domkin.errors import RecordError


def test_version_prefix_strict():
    assert is_domainset_txt("v=domainset1")
    assert is_domainset_txt("v=domainset1; members=example.com,example.org")
    assert is_domainset_txt("v=domainset1 ; members=example.com,example.org")
    assert not is_domainset_txt("v=domainset10")
    assert not is_domainset_txt("v=domainset1x")
    assert not is_domainset_txt("v=spf1")
    assert is_domainset_txt("v=domainset1 foo")


def test_malformed_domainset1_syntax_is_record_error():
    with pytest.raises(RecordError):
        parse_record("v=domainset1 foo")


def test_parse_inline_record():
    record = parse_record(
        "v=domainset1; primary=example.com; members=example.com,example.org; rel=operating"
    )
    assert record.members == ["example.com", "example.org"]
    assert record.primary == "example.com"
    assert record.rel == "operating"


def test_parse_concatenated_whitespace():
    record = parse_record("v=domainset1;  uri=https://example.com/.well-known/domain-set")
    assert record.uri == "https://example.com/.well-known/domain-set"


def test_both_members_and_uri_is_malformed():
    with pytest.raises(RecordError):
        parse_record(
            "v=domainset1; members=example.com,example.org; uri=https://example.com/ds"
        )


def test_neither_members_nor_uri_without_complete():
    with pytest.raises(RecordError):
        parse_record("v=domainset1; primary=example.com")


def test_single_domain_complete():
    record = parse_record("v=domainset1; complete=yes; expires=2027-10-30T00:00:00Z")
    assert record.is_single_domain_complete


def test_unknown_fields_ignored():
    record = parse_record("v=domainset1; members=example.com,example.org; future=abc")
    assert record.extras["future"] == "abc"


def test_http_uri_rejected():
    with pytest.raises(RecordError):
        parse_record("v=domainset1; uri=http://example.com/.well-known/domain-set")


def test_digest_requires_uri():
    digest = "sha256:" + ("A" * 43)
    with pytest.raises(RecordError):
        parse_record(f"v=domainset1; members=example.com,example.org; digest={digest}")


def test_format_roundtrip():
    raw = (
        "v=domainset1; primary=example.com; members=example.com,example.org; "
        "verified=2026-08-05T00:00:00Z"
    )
    record = parse_record(raw)
    again = parse_record(format_record(record))
    assert again.members == record.members
    assert again.primary == record.primary
