# Changelog

All notable changes to `pqc-scan` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.2] - 2026-12-16

Mostly here so the PyPI package stops pointing at a repo that doesn't exist. The
0.1.0 upload's project links were dead, and this is the first release published
from the right URLs. It also carries a detection fix and some output cleanup.

### Fixed

- Project links pointed at `github.com/pqc-scan/pqc-scan`, which doesn't exist.
  The package metadata, SARIF `informationUri`, rule `helpUri`, the `init` config
  template and the docs now point at `github.com/sachhg/pqc-scan`, and the Action
  example pins `sachhg/pqc-scan@v0.2.2`.
- **Python key generation was matched on the receiver's name, not on where it
  was imported from** ([#2](https://github.com/sachhg/pqc-scan/issues/2)).
  `from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key`
  followed by a bare `generate_private_key(...)` wasn't flagged at all, while any local object called `rsa` with a
  `generate_private_key` method was reported as RSA key generation. Calls are now
  resolved through the file's imports (aliases, `import a.b.c` and star imports
  included) and only pyca/cryptography's own functions match. The same fix
  covers `ec`, `dsa` and `dh`, and `.generate()` on the X25519, X448, Ed25519 and
  Ed448 key classes. A call with no import behind it is no longer flagged. RSA
  keygen with a positional key size now reports `RSA-2048` instead of `RSA-?`.

### Changed

- No more em dashes in anything the tool prints. Console and Markdown headings,
  the `--show-suppressed` header, finding descriptions, context hints, migration
  text, dependency descriptions and the `init` template now use plain
  punctuation. Same fields, severities and exit codes, so nothing that parses the
  output needs to change. The README samples were regenerated to match.
- The README leads with `pip install pqc-scan`. Installing from a clone is still
  documented as the second option.

## [0.2.1] - 2026-09-11

Four bugs found by deliberately trying to break 0.2.0. All of them were reachable
from ordinary use, and two failed silently.

### Fixed

- **A suppression directive on the closing line of a multi-line call did
  nothing.** Directives were only matched against a finding's first line, so a
  trailing `# pqc-scan: ignore` after a multi-line
  `rsa.generate_private_key(...)`, which is where most people put it, had no
  effect. Findings now carry `end_line_number`, and a directive anywhere in the
  span counts. Across the fixture corpus 177 of 180 findings are single-line and
  the largest spans 5 lines, so the wider match can't swallow unrelated code.
  SARIF also gained `endLine` for multi-line findings, so GitHub highlights the
  whole construct.
- **A package name quoted in a `requirements.txt` comment was reported as a
  declared dependency** (`requests==2.31.0  # replaces 'rsa' eventually` gave
  `PQC014 rsa`). The quoted-name scan is meant for `setup.py` and `Pipfile`, where
  names really are string literals. `requirements*.txt` now reads only the name at
  the start of the line and skips pip options and includes.
- **A snippet containing a run of backticks escaped its Markdown code block.**
  `hashlib.md5(b"```")` is valid Python, and it would spill the snippet and
  everything after it into the surrounding document, wrecking the whole PR
  comment. Fences are now sized to be longer than any backtick run in the
  content, the `<details>` summary is HTML-escaped, and table cells strip
  carriage returns.
- **Quadratic blowup on files with many PEM markers.** An unterminated `BEGIN`
  made the block regex scan to the end of the file, and `_position` counted
  newlines from byte 0 on every match. 0.56 MB of bare `BEGIN` lines took about
  39 seconds. That's well under the walker's 2 MB limit, so one file could stall
  a CI run. Markers are now paired in a single linear pass and line starts are
  indexed once per file. The same file now takes 0.014s, and a 500-certificate
  chain or 5,000 SSH public keys scan in about 0.05s.

### Added

- A PyPI trusted-publishing workflow. The build job validates the distribution,
  smoke-tests the wheel in a clean venv, and rejects a tag that doesn't match the
  version in `pyproject.toml`.

## [0.2.0] - 2026-09-10

This release is about making a scan something you can live with in a real repo.
You can now accept findings you've decided not to fix yet, gate CI on new crypto
without clearing the backlog first, and scan more of what counts as your
cryptography: Rust code, six more package ecosystems, and the keys and
certificates you've already deployed.

### Added

**Inline suppressions.** Waive a finding next to the code, with a reason:

```python
key = rsa.generate_private_key(...)   # pqc-scan: ignore[PQC001] -- legacy peer, JIRA-42
# pqc-scan: ignore-next-line[PQC004]
# pqc-scan: ignore-file
```

The parser doesn't care about comment syntax, so the same directive works in
source, configs and manifests. Suppressed findings never gate CI, but they don't
vanish either. SARIF emits them with a `suppressions` array that GitHub code
scanning honors, JSON lists them separately, the console summary counts them
(`--show-suppressed` lists them with their reasons), and the CBOM still
inventories them. `--no-suppress` or `suppressions: false` forces a full audit
run.

**Baselines.** `pqc-scan baseline` snapshots today's findings, and
`scan --baseline` then reports only what's new. Fingerprints don't depend on line
numbers, so adding an import above a finding doesn't invalidate the baseline.
Identical findings are tracked by count, so one more occurrence still shows up. A
missing or malformed baseline exits `2` instead of quietly treating everything as
new.

**Rust support**, the fifth language. Covers RustCrypto (`rsa`,
`p256`/`p384`/`p521`/`k256`, `ed25519-dalek`, `x25519-dalek`, `sha1`, `md-5`,
`des`), `ring`, the `openssl` bindings and `jsonwebtoken`. Idiomatic Rust writes
`use rsa::RsaPrivateKey;` and then calls `RsaPrivateKey::new(..)`, so the analyzer
resolves `use` declarations (aliases, brace lists, globs) and matches the resolved
path. That's also what keeps it precise: a bare `Sha1::new()` that doesn't trace
back to a known crate isn't flagged.

**Dependency scanning for six more ecosystems:** `Cargo.toml`, `go.mod`,
`pom.xml`, `build.gradle(.kts)`, `Gemfile` / `*.gemspec` and `composer.json`. Each
is parsed in its own format against its own list of flagged libraries. Go module
paths match by longest prefix (`.../jwt/v5` matches `.../jwt`), and Maven
coordinates fall back from `group:artifact` to the bare `group`.

**Key material and certificates (`PQC015` and `PQC016`).** Covers PEM private and
public keys (PKCS#1, PKCS#8, SEC1, OpenSSH), X.509 certificates and CSRs, SSH
public keys (`id_*.pub`, `authorized_keys`, `known_hosts`), DH parameters, and
PEM blocks inlined into config files. Findings report the real parameters
(`RSA-3072`, `ECDSA-P-384`, `Ed25519`) plus a certificate's subject CN, signature
algorithm and expiry. A certificate signed with SHA-1 or MD5 is raised to
`critical`, because that signature can be forged today. Keys are identified by
reading the DER with a small bounded ASN.1 reader instead of trusting the PEM
label, so a PKCS#8 block holding an ML-DSA key is correctly left alone.

**Markdown output** (`-o markdown`) for PR comments and CI job summaries. Table
rows and detail blocks have separate caps so the report stays under GitHub's
limits, and it says what it left out.

**`pqc-scan explain PQC0xx`** prints the full rule plus the before/after
migration example that console and SARIF output don't have room for. `--json` on
both `explain` and `rules` exposes the registry to other tools.

**`scan --fail-on <severity>`** splits reporting from gating, so you can report
from `medium` up and block only on `critical`.

**New GitHub Action inputs:** `fail-on`, `changed-only`, `baseline`, `config`,
`upload-sarif`, `job-summary`, `python-version`. The Action now writes the
Markdown report to the job summary page and exposes `total-findings` as an
output.

### Changed

- The CBOM is now a full inventory. Suppressed and baselined findings are
  included, because an accepted risk is still a deployed algorithm.
- `_helpers` gained `field_expression`, `generic_type` / `generic_function`
  (turbofish stripping) and `string_literal`, so the shared node accessors cover
  the Rust grammar.
- The file router is additive for key material. A config file can enable a weak
  cipher suite and inline a private key at the same time, and both get reported.

## [0.1.0]

Initial release: tree-sitter AST analysis for Python, JavaScript/TypeScript, Java
and Go; config-file and dependency-manifest scanning; rules PQC001 to PQC014;
console, SARIF, CycloneDX CBOM and JSON output; `.pqcscan.yml` configuration; and
a composite GitHub Action that uploads SARIF to code scanning.
