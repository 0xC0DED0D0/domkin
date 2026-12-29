"""CLI help text and version."""

from domkin import __version__
from domkin.cli import main


def _collapsed_help(capsys, argv):
    try:
        main(argv)
    except SystemExit as exc:
        assert exc.code == 0
    collapsed = " ".join(capsys.readouterr().out.split())
    return collapsed.replace("draft- ", "draft-").replace("Internet- Draft", "Internet-Draft")


def test_cli_help_describes_both_protocols_symmetrically(capsys):
    top = _collapsed_help(capsys, ["--help"])
    assert "experimental individual Internet-Drafts" in top
    assert "Domain Set Discovery Protocol (DSDP)" in top
    assert "Domain Affiliation Confirmation (DAC)" in top

    dsdp = _collapsed_help(capsys, ["domain-set", "--help"])
    assert "Experimental individual Internet-Draft" in dsdp
    assert "draft-barrett-domain-set-00" in dsdp

    dac = _collapsed_help(capsys, ["dac", "--help"])
    assert "Experimental individual Internet-Draft" in dac
    assert "draft-manelidis-dnsop-domain-affiliation-01" in dac


def test_cli_version(capsys):
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert __version__ == "0.2.3"
    assert capsys.readouterr().out.strip() == "domkin 0.2.3"
