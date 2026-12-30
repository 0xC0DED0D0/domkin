# Changelog

## 0.2.3 - 2026-12-30

- Declare the MIT license as a PEP 639 SPDX expression with
  `license-files = ["LICENSE"]`, drop the deprecated `License ::`
  classifier, and require `setuptools>=77.0.0` to build.

## 0.2.2 - 2026-12-29

- Validate DNSSEC locally against embedded IANA root trust anchors instead
  of trusting the stub resolver's AD bit. Forged AD bits no longer produce
  DSDP `confirmed` or DAC `authentication: dnssec`. Bogus signatures yield
  `temperror`. Requires `cryptography>=41`.
- Validate DNSKEY RRsets only with trust-anchor or DS-matched keys, require
  authenticated denial proofs for missing DS or stripped RRSIGs, walk zone
  cuts label by label, and check CNAME negative answers against the
  canonical target name.
- Preserve NXDOMAIN authority records, validate NSEC/NSEC3 against the
  signer zone, accept non-opt-out NSEC3 DS-absence proofs, and recognize
  NSEC empty-non-terminal NODATA proofs.
- Pin DSDP HTTPS fetches and redirects to the RFC 6890-checked IP address
  while preserving TLS hostname verification, preventing DNS rebinding.

## 0.2.1 - 2026-12-28

- Describe Domain Set Discovery Protocol (DSDP) and Domain Affiliation
  Confirmation (DAC) symmetrically as experimental individual
  Internet-Drafts in the README and CLI help.
- `draft-barrett-domain-set-00` and
  `draft-manelidis-dnsop-domain-affiliation-01` have the same IETF
  standing: neither is an adopted Working Group draft or an RFC.

## 0.2.0 - 2026-12-28

- Experimental Domain Affiliation Confirmation (DAC) support for
  `draft-manelidis-dnsop-domain-affiliation-01`.
- CLI subcommands: `domkin dac token`, `generate`, `verify`, and `lookup`.
- Claim, marker, and confirmation TXT records, DNS and HTTPS channels,
  Section 6 verification states, and Appendix C test vectors.
- BIND, CSV, and JSON output with optional Cloudflare DNS comments
  (`[info/dac]`) in English and Swedish.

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
