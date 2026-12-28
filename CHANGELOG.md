# Changelog

## 0.1.0 - 2026-12-28

- Initial experimental implementation of the Domain Set Discovery Protocol
  (`draft-barrett-domain-set-00`).
- CLI subcommands: `domkin domain-set generate`, `manifest`, and `verify`
  (`ds` alias).
- BIND, CSV, and JSON record output, including 255-byte TXT splitting and
  optional Cloudflare DNS comments in English and Swedish.
- Domain Set Manifest generation, validation, and SHA-256 digest helpers.
- Live verification with DNSSEC / Web PKI authentication reporting, RFC 8914
  Extended DNS Error handling, digest checks, expiry, `.well-known` fallback,
  `scope=subtree`, and mutual-attestation result states.
