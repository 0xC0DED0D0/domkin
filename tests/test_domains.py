"""Domain canonicalization and validation."""

import pytest
from domkin.domains import canonicalize_domain, canonicalize_member, validate_rel_value
from domkin.errors import DomainError


def test_canonicalizes_case_and_trailing_dot():
    assert canonicalize_domain("Example.COM.") == "example.com"


def test_idna_a_label():
    assert canonicalize_domain("Bücher.Example") == "xn--bcher-kva.example"


@pytest.mark.parametrize(
    "value",
    [
        "example.com/path",
        "example.com /x",
        "exa mple.com",
        "http://example.com",
        "-bad.example",
        "example..com",
        "localhost",
        "192.0.2.1",
        "*.example.com",
        "",
    ],
)
def test_rejects_malformed_domains(value):
    with pytest.raises(DomainError):
        canonicalize_domain(value)


def test_tld_label_allowed_for_members():
    assert canonicalize_member("Example") == "example"
    with pytest.raises(DomainError):
        canonicalize_domain("example")


def test_rel_value():
    assert validate_rel_value("operating") == "operating"
    with pytest.raises(DomainError):
        validate_rel_value("not valid")
