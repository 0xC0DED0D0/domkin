# domkin

Command-line tool for:

- Domain Set Discovery Protocol (DSDP),
  [`draft-barrett-domain-set-00`](https://datatracker.ietf.org/doc/html/draft-barrett-domain-set-00)
  (10 December 2026)
- Domain Affiliation Confirmation (DAC),
  [`draft-manelidis-dnsop-domain-affiliation-01`](https://datatracker.ietf.org/doc/html/draft-manelidis-dnsop-domain-affiliation-01)
  (31 October 2026)

Both protocols are defined in experimental individual Internet-Drafts.
Neither draft is an adopted Working Group draft or an RFC.

domkin generates `_domain-set` and `_affiliation` DNS TXT records, Domain Set
Manifests, and HTTPS DAC confirmations, and verifies publications. It never
modifies DNS.

This project implements Internet-Drafts. The drafts may change, and this tool
is not a production validator.

## Requirements

- Python 3.10 or later
- Runtime dependencies: `dnspython>=2.6`, `cryptography>=41`

HTTP, TLS, JSON, CSV, and token generation use the Python standard library.

## Install

```bash
python3 -m pip install -e .
```

Development extras:

```bash
python3 -m pip install -e ".[dev]"
pytest
ruff check domkin tests
ruff format --check domkin tests
```

## CLI

```text
domkin domain-set generate ...
domkin ds generate ...
domkin domain-set manifest ...
domkin domain-set verify ...
domkin dac token
domkin dac generate ...
domkin dac verify ...
domkin dac lookup ...
```

Examples below use RFC 2606 names (`example.com`, `example.org`, `example.net`)
and the draft DAC example names (`bank.example`, `embank.example`).

DSDP support implements `draft-barrett-domain-set-00`, an experimental
individual Internet-Draft.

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
- Queries TXT with EDNS0 and the DO bit; reports DNSSEC only after local
  validation of the RRSIG chain against the IANA root trust anchors.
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

## Domain Affiliation Confirmation

DAC support implements `draft-manelidis-dnsop-domain-affiliation-01`, an
experimental individual Internet-Draft. The affiliated domain publishes a
claim at `_affiliation.<affiliated>`. The
confirming domain publishes a marker at `_affiliation.<confirming>` and a
confirmation either in DNS at `<token>._affiliation.<confirming>` or over
HTTPS at `https://<confirming>/.well-known/affiliation/<token>`.

### Token

```bash
domkin dac token
```

Tokens use at least 128 bits (160 by default) from a CSPRNG, encoded as
unpadded lowercase base32 (Section 4.6).

### Generate DAC records

```bash
domkin dac generate \
  --confirming bank.example \
  --affiliated embank.example \
  --contact mailto:abuse@bank.example
```

Multiple `--affiliated` domains receive distinct tokens. `--token` is accepted
only with a single affiliated domain. Optional tags: `--rel same-entity|third-party`,
`--scope subtree`, `--expires YYYY-MM-DD`, `--mode test|enforce`, `--channel dns|https`,
and `--report-uri`. `--https-dir` / `--https-file` writes HTTPS confirmation
files. `--format`, `--output`, `--outdir`, `--ttl`, `--cf-comments`, and
`--comment-lang en|sv` work as for domain-set. DAC Cloudflare comments use the
`[info/dac]` prefix.

### Verify and lookup

```bash
domkin dac verify embank.example
domkin dac verify embank.example --confirming bank.example --json
domkin dac lookup bank.example
```

Verification follows Section 6, including the HTTPS channel and the Section 6.5
authentication values `dnssec`, `webpki`, and `dnssec+webpki`. `--no-https`
disables HTTPS. Results are `confirmed`, `not-confirmed`, `none`, `temperror`,
or `permerror`. Exit code 0 means `confirmed`.

## Package layout

```text
domkin/
  cli.py
  domains.py
  comments.py
  output.py
  dnslookup.py
  domain_set/     # DSDP (draft-barrett-domain-set-00)
  dac/            # DAC (draft-manelidis-dnsop-domain-affiliation-01)
```

## License

MIT. See [LICENSE](LICENSE).
