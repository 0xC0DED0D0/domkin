# domkin

**Experimental** command-line tool for the Domain Set Discovery Protocol
(DSDP) defined in [`draft-barrett-domain-set-00`](https://datatracker.ietf.org/doc/html/draft-barrett-domain-set-00)
(10 December 2026).

domkin generates `_domain-set` DNS TXT records and Domain Set Manifests, and
verifies mutual attestation between domains. It never modifies DNS.

Domain Affiliation Confirmation (DAC, `draft-manelidis-dnsop-domain-affiliation-01`)
is planned as a sibling subpackage (`domkin dac ...`) in a later release.

This project implements an Internet-Draft. The draft may change, and this
tool is not a production validator.

## Requirements

- Python 3.10 or later
- Runtime dependency: `dnspython>=2.6`

HTTP, TLS, JSON, and hashing use the Python standard library.

## Install

```bash
python3 -m pip install -e .
```

Development extras:

```bash
python3 -m pip install -e ".[dev]"
pytest
ruff check domkin tests
```

## CLI

```text
domkin domain-set generate ...
domkin ds generate ...
domkin domain-set manifest ...
domkin domain-set verify ...
```

Examples below use RFC 2606 names (`example.com`, `example.org`, `example.net`).

### Generate TXT records

Inline membership (each publishing domain appears in its own `members=` list):

```bash
domkin domain-set generate \
  --members example.com,example.org \
  --primary example.com \
  --verified now
```

Manifest reference (HTTPS only):

```bash
domkin domain-set generate \
  --uri https://example.com/.well-known/domain-set \
  --domains example.com,example.org \
  --manifest-file ./domain-set.json
```

Single-domain complete record (Section 6.8):

```bash
domkin domain-set generate --complete --domain example.com --expires 2027-12-31T00:00:00Z
```

Subtree-scoped TLD record:

```bash
domkin domain-set generate \
  --scope subtree \
  --domain example \
  --members example,example.com
```

Output formats: `--format bind|csv|json` (default `bind`). BIND output splits
TXT values into character-strings of at most 255 bytes. Use `--output` for a
combined file or `--outdir` for one file per domain.

`--cf-comments` adds Cloudflare DNS comments (`en` or `sv`) of at most 100
characters. In BIND output the comment is followed by ` cf_tags=` so the
Cloudflare BIND importer can read it. When `--cf-comments` is set and `--ttl`
is omitted, TTL defaults to `1` (Cloudflare automatic TTL).

### Manifest

Recommended publication location: `https://example.com/.well-known/domain-set`.

```bash
domkin domain-set manifest \
  --members example.com,example.org \
  --member-rel example.org=defensive \
  --primary example.com \
  --output domain-set.json \
  --print-digest

domkin domain-set manifest --validate domain-set.json
```

### Verify

```bash
domkin domain-set verify --pair example.com example.org
domkin domain-set verify example.com example.org --json
```

Verification follows Section 6 of the draft:

- Canonicalizes names (lowercase, IDNA A-labels, strip trailing dot).
- Queries TXT with EDNS0 and the DO bit; reports DNSSEC via the AD flag.
- Treats RFC 8914 EDE codes 4, 15, 16, 17, and 18 as `temperror`.
- Concatenates multi-string TXT RDATA; ignores records that are not
  `v=domainset1`.
- Retrieves manifests over HTTPS only, with bounded size and redirects.
- Checks optional `digest=sha256:...` over the exact response body.
- Falls back to `https://<domain>/.well-known/domain-set` only after DNS
  NXDOMAIN/NODATA.
- Reports `temperror`, `permerror`, `confirmed`, `asserted`, or `none`, plus
  the authentication channel (`dnssec`, `webpki`, or `none`).

Exit code 0 means every evaluated link is `confirmed`, or a single-domain
`complete=yes` publication is valid and authenticated.

## Package layout

```text
domkin/
  cli.py
  domains.py
  comments.py
  output.py
  dnslookup.py
  domain_set/     # DSDP (this release)
  dac/            # reserved for Domain Affiliation Confirmation
```

## License

MIT. See [LICENSE](LICENSE).
