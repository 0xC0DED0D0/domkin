"""Shared exception types for CLI and library callers."""


class DomkinError(Exception):
    """Base error for user-facing failures."""


class DomainError(DomkinError):
    """A domain name failed canonicalization or validation."""


class RecordError(DomkinError):
    """A domain-set TXT record is malformed."""


class ManifestError(DomkinError):
    """A Domain Set Manifest is malformed or inconsistent."""


class CliError(DomkinError):
    """Invalid command-line arguments or conflicting options."""
