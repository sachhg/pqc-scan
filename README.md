# pqc-scan

pqc-scan finds cryptography that a quantum computer will break, in source code,
configs, dependency manifests, and keys and certificates checked into the repo.
Each finding points at its NIST post-quantum replacement. It runs as a CLI or as a
GitHub Action that annotates PRs through code scanning.

Code is parsed with tree-sitter and the analyzers resolve what's actually being
called, so `rsa.generate_private_key(...)` is matched through import aliases and
odd formatting, and the same text in a comment or string doesn't fire. Configs and
manifests have no common syntax tree, so those are matched line by line.

```bash
pqc-scan scan .
```

```text

  pqc-scan  ·  Post-Quantum Cryptography scan

  ✖  CRITICAL  PQC001 · RSA Key Generation   [high confidence]
  ┌─ app/keys.py:3:15   (RSA-2048)
  │  rsa.generate_private_key(
  │      public_exponent=65537,
  │      key_size=2048,
  │  )
  └─ RSA key generation detected. RSA is broken by Shor's algorithm on a 
cryptographically relevant quantum computer, regardless of key size.
       Migrate to: ML-KEM-768 (CRYSTALS-Kyber) for encryption / key 
establishment, or ML-DSA-65 (C…  ·  FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA)
       liboqs-python (requires the compiled liboqs C library, not a pure pip 
install: `pip install liboqs`…
       see: https://csrc.nist.gov/pubs/fips/203/final


────────────────────────────────────────────────────────────────────────────────
  Critical: 1  High: 0  Medium: 0  Low: 0   |  Total findings: 1
  Files scanned: 1  |  Time: 0.00s

```

Shor's algorithm breaks RSA, elliptic-curve crypto and finite-field DH/DSA at any
key size, and traffic recorded today can be decrypted once the hardware exists.
NIST published the replacements in August 2024:
[FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final),
[FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) and
[FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final).

## Install

You need Python 3.10 or newer. Install from PyPI:

```bash
pip install pqc-scan
```

```bash
pqc-scan --version
# pqc-scan 0.2.2
```

Or install from a clone, if you want to run unreleased code:

```bash
git clone https://github.com/sachhg/pqc-scan.git
cd pqc-scan
pip install -e .
```

For development (from the clone):

```bash
pip install -e ".[dev]"
pytest
```

The tree-sitter grammars (Python, JavaScript, Java, Go, Rust), Typer, Rich and
PyYAML all come in as regular wheels, so there's nothing native to build. Keys and
certificates are parsed by a small built-in DER reader, so you don't need OpenSSL
or a Rust toolchain either.

## Quickstart

```bash
pqc-scan scan .                       # scan the current tree, pretty console report
pqc-scan scan src/ -s high            # only report HIGH and CRITICAL findings
pqc-scan scan . -o sarif -f out.sarif # write SARIF for GitHub code scanning
pqc-scan scan . -o markdown           # a report you can paste into a PR comment
pqc-scan scan . --changed-only        # only files changed in the current git diff
pqc-scan scan . -s medium --fail-on critical   # report widely, block narrowly
pqc-scan baseline .                    # accept today's findings; gate on new ones
pqc-scan explain PQC001                # full rule + before/after migration example
pqc-scan rules                         # list every detection rule
pqc-scan init                          # write a starter .pqcscan.yml
```

There are six commands: `scan`, `report`, `baseline`, `init`, `rules` and
`explain`.

### `scan`

```text
pqc-scan scan [PATH] [OPTIONS]
```

`PATH` can be a file or a directory and defaults to `.`.

| Flag | Alias | Description |
| --- | --- | --- |
| `--output` | `-o` | Output format: `console` (default), `sarif`, `cbom`, `json`, `markdown`. |
| `--output-file` | `-f` | Write output to this file instead of stdout. |
| `--severity` | `-s` | Minimum severity to report: `critical`, `high`, `medium`, `low`. |
| `--exclude` | | Glob pattern to exclude. Repeatable. |
| `--changed-only` | | Only scan files changed in the current git diff (fast PR scans). |
| `--config` | | Path to a `.pqcscan.yml` config file. |
| `--no-color` | | Disable colored output (auto-disabled when writing to a file). |
| `--fail-on-findings` | | Exit with code `1` if any findings are reported. |
| `--fail-on SEV` | | Exit with code `1` only when a finding is at least this severe. |
| `--baseline FILE` | | Report only findings that are **not** in this baseline. |
| `--no-baseline` | | Ignore a baseline configured in `.pqcscan.yml`. |
| `--no-suppress` | | Ignore inline `pqc-scan: ignore` directives (audit mode). |
| `--show-suppressed` | | Also list suppressed findings, with their reasons. |
| `--limit N` | | Show at most `N` findings in console output (`0` = all). |
| `--summary` | | Console output: totals and a per-file breakdown only, no per-finding detail. |
| `--group-by` | | Console grouping: `severity` (default) or `file`. |

```bash
# Skip tests and vendored code.
pqc-scan scan . --exclude "**/tests/**" --exclude "**/third_party/**"

# Big repo: get the overview, then work through it file by file.
pqc-scan scan . --summary
pqc-scan scan . --group-by file --limit 50
```

### `report`

Runs a scan and writes the result to a file. The format defaults to `cbom` and
`--output-file` is required.

```text
pqc-scan report [PATH] --output-file FILE [--format cbom|sarif|json|markdown] [--config FILE]
```

```bash
pqc-scan report . --output-file cbom.json
pqc-scan report . --format sarif --output-file results.sarif
```

### `baseline`

```text
pqc-scan baseline [PATH] [--output-file FILE] [--severity SEV] [--exclude GLOB] [--config FILE]
```

Writes `.pqcscan-baseline.json` (next to `PATH` by default). Commit it and point
`scan` at it, and you'll only hear about new findings. See [Baselines](#baselines).

### `explain`

```text
pqc-scan explain PQC001 [--json]
```

Prints the rule, its severity and category, the post-quantum replacement, and a
before/after code example. Console and SARIF output don't have room for the
example, so this is where to find it.

```text
PQC001  RSA Key Generation  critical  (key-generation · pke)

RSA key generation detected. RSA is broken by Shor's algorithm on a 
cryptographically relevant quantum computer, regardless of key size.

Migrate to
  ML-KEM-768 (CRYSTALS-Kyber) for encryption / key establishment, or ML-DSA-65 
(CRYSTALS-Dilithium) if the key is used for signing
  FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA)
...
```

### `init`

```text
pqc-scan init [PATH] [--force]
```

Writes a starter `.pqcscan.yml` to `PATH` (default `.`). It won't overwrite an
existing file unless you pass `--force`.

```bash
pqc-scan init
# Created .pqcscan.yml
```

### `rules`

```bash
pqc-scan rules          # table
pqc-scan rules --json   # the registry, for your own tooling
```

Prints every rule with its ID, name, severity, category and description.

## Rules

There are 16 rules:

| ID | Name | Severity | Category |
| --- | --- | --- | --- |
| **PQC001** | RSA Key Generation | `critical` | key-generation |
| **PQC002** | RSA Encryption / Padding | `high` | encryption |
| **PQC003** | RSA Signature | `critical` | signing |
| **PQC004** | ECDSA Key Generation or Signing | `critical` | signing |
| **PQC005** | ECDH / X25519 Key Exchange | `high` | key-exchange |
| **PQC006** | Ed25519 / Ed448 Key Generation | `high` | signing |
| **PQC007** | Diffie-Hellman Key Exchange | `high` | key-exchange |
| **PQC008** | DSA Key Generation or Signing | `critical` | signing |
| **PQC009** | SHA-1 Usage | `medium` | hashing |
| **PQC010** | MD5 Usage | `high` | hashing |
| **PQC011** | Weak JWT Algorithm (RS/ES/PS) | `high` | signing |
| **PQC012** | Weak TLS Configuration | `medium` | configuration |
| **PQC013** | DES / 3DES Usage | `high` | encryption |
| **PQC014** | Quantum-Vulnerable Dependency | `medium` | dependency |
| **PQC015** | Quantum-Vulnerable Key Material | `high` | key-material |
| **PQC016** | Quantum-Vulnerable Certificate | `high` | certificate |

`pqc-scan rules` prints the full descriptions for the version you have installed.

### What gets scanned

Code: Python, JavaScript/TypeScript, Java, Go and Rust.

Dependency manifests: `requirements*.txt`, `setup.py`, `pyproject.toml`,
`Pipfile`, `package.json`, `Cargo.toml`, `go.mod`, `pom.xml`,
`build.gradle` / `build.gradle.kts`, `Gemfile` / `*.gemspec`, `composer.json`.
Each one is parsed in its own format, so a version string or repository URL that
happens to contain a library name won't fire. Lock files are skipped on purpose.
They repeat the manifest plus the whole transitive closure, and the direct
declaration in the manifest is the one you can act on.

Configs: YAML, JSON, TOML, `.conf`, `.ini` and `.env` (TLS, JWT, cipher lists,
protocol versions).

Key material: `.pem`, `.crt`, `.cer`, `.key`, `.pub`, `.csr`, `id_*`,
`authorized_keys`, `known_hosts`, and PEM blocks pasted into config files.

### Libraries covered

Beyond each language's standard library:

- Python: `cryptography` (hazmat), pycryptodome/pycrypto (`RSA.generate`,
  `pkcs1_15`, `pss`, `DSS`, `PKCS1_OAEP`), pyOpenSSL (`TYPE_RSA`), paramiko,
  PyJWT / python-jose, `ssl`, and `hashlib`. That includes `hashlib.new("sha1")`,
  and `usedforsecurity=False` drops a finding to `low`.
- JavaScript: Node `crypto` (`generateKeyPair`, `createDiffieHellman`,
  `publicEncrypt`, `createSign`), WebCrypto `SubtleCrypto`, `jsonwebtoken`,
  `jose` (`setProtectedHeader`), node-forge, and AWS KMS asymmetric `KeySpec`s.
- Java: the JCA factories (`KeyPairGenerator`, `Signature`, `Cipher`,
  `MessageDigest`, `KeyAgreement`), the Bouncy Castle lightweight API
  (`RSAKeyGenerationParameters`, `ECDSASigner`, `Ed25519Signer`, …), and
  `SSLContext.getInstance` with legacy protocols.
- Go: `crypto/rsa`, `crypto/ecdsa`, `crypto/ecdh`, `crypto/ed25519`,
  `crypto/dsa`, `crypto/tls` config (`MinVersion` pins and weak `CipherSuites`),
  `x/crypto/curve25519`, and golang-jwt signing methods.
- Rust: RustCrypto (`rsa`, `p256`/`p384`/`p521`/`k256`, `ed25519-dalek`,
  `x25519-dalek`, `sha1`, `md-5`, `des`), `ring` (`signature::*`,
  `agreement::*`, `digest::SHA1_*`), the `openssl` bindings (`Rsa::generate`,
  `EcKey`, `Dsa`, `Dh`, `MessageDigest::sha1`, DES `Cipher`s, legacy
  `SslVersion`), and `jsonwebtoken`.

### Context hints

Findings in code that looks like crypto-library plumbing (paths containing
`hazmat`, `_internal`, `backends`, `vendor`, …) or inside a
`generate_*_key()`-style wrapper get a `context_hint` saying whether the call site
is yours to fix or belongs to a library you consume. It shows up in the console,
in SARIF as `properties.contextHint` and in JSON as `context_hint`.

### Keys and certificates

`PQC015` and `PQC016` read the DER instead of trusting the PEM label, so a
finding names the real parameters (`RSA-3072`, `ECDSA-P-384`, `Ed25519`), plus a
certificate's subject CN, signature algorithm and expiry. It also means a PKCS#8
`PRIVATE KEY` block holding an ML-DSA key isn't flagged: only OIDs on a known
quantum-vulnerable list produce a finding. A certificate signed with SHA-1 or MD5
is raised to `critical`, since that signature can be forged today.

## Suppressions and baselines

If your repo already has crypto in it, these two keep the build from going red
forever while you work through it.

### Inline suppressions

Put the waiver next to the code, with a reason:

```python
key = rsa.generate_private_key(...)   # pqc-scan: ignore[PQC001] -- legacy peer, JIRA-42

# pqc-scan: ignore-next-line[PQC004,PQC005]
key = ec.generate_private_key(ec.SECP256R1())
```

```go
// pqc-scan: ignore-file[PQC014] -- vendored reference implementation
```

| Directive | Applies to |
| --- | --- |
| `pqc-scan: ignore` | the line it appears on |
| `pqc-scan: ignore-next-line` | the following line |
| `pqc-scan: ignore-file` | every finding in the file |

A bracketed list limits the waiver to those rules (`ignore[PQC001,PQC009]`);
without one it covers every rule. Rule IDs are case-insensitive, and anything
after `--` is recorded as the reason. Any comment syntax works (`#`, `//`,
`/* */`, `<!-- -->`, YAML), in source, configs and manifests. The catch is that a
directive inside a string literal counts too.

Suppressed findings never gate CI and aren't counted in `total`, but they're
still recorded. SARIF marks them with `suppressions: [{ "kind": "inSource" }]`,
which GitHub honors by not opening an alert. JSON lists them under
`suppressed_findings`, the console summary shows `(+N suppressed)`, and
`--show-suppressed` prints them with their reasons. The CBOM keeps them, because
an accepted risk is still a deployed algorithm.

`--no-suppress` (or `suppressions: false` in config) ignores every directive.

### Baselines

A baseline records the debt you already have so the scan only reports new
findings.

```bash
# 1. Snapshot the current findings and commit the file.
pqc-scan baseline .
git add .pqcscan-baseline.json

# 2. In CI, gate on new crypto only.
pqc-scan scan . --baseline .pqcscan-baseline.json --fail-on high
```

Or set it once in `.pqcscan.yml`:

```yaml
baseline: .pqcscan-baseline.json
```

Fingerprints hash the rule ID, the file path relative to the baseline, the
algorithm and the whitespace-normalized snippet, but not the line number. Adding
an import above a finding or reformatting the file won't invalidate the baseline.
Identical findings are tracked by count, so if two `hashlib.sha1()` calls are
baselined and someone adds a third, the third gets reported. Each hash is stored
with its `rule_id`, `path` and `algorithm` so baseline diffs are reviewable, and
regenerating prints what changed.

Baselined findings are left out of SARIF so old debt stops annotating PRs. They
stay in the CBOM and in the JSON `baselined_findings` array. A missing or
malformed baseline file exits `2` instead of quietly treating everything as new.

## Output formats

Pick one with `-o`/`--output` on `scan`, or `--format` on `report`.

### `console` (default)

Colored terminal output with the severity, the code snippet, the migration target
and the NIST standard. Color turns off when writing to a file or with
`--no-color`.

### `sarif`

SARIF 2.1.0. Upload it with the CodeQL action and findings show up as inline
annotations in pull requests and under Security → Code scanning.

```bash
pqc-scan scan . -o sarif -f pqc-scan.sarif
```

### `cbom`

A CycloneDX 1.6 CBOM listing every cryptographic asset found as a
`cryptographic-asset` component. Hand it to compliance, or diff it over time to
track the migration.

```bash
pqc-scan report . --format cbom --output-file cbom.json
```

### `markdown`

For PR comments or `$GITHUB_STEP_SUMMARY`. You get a counts table, one row per
finding, and the migration guidance folded into `<details>` blocks so the comment
stays short until someone expands it.

```bash
pqc-scan scan . -o markdown -f pqc-scan.md
```

```markdown
## 🔐 pqc-scan: Post-Quantum Cryptography scan

| Critical | High | Medium | Low | Total |
| ---: | ---: | ---: | ---: | ---: |
| 2 | 2 | 0 | 0 | **4** |

_1 file(s) scanned · 0.00s_

### Findings

| Severity | Rule | Name | Location | Algorithm |
| --- | --- | --- | --- | --- |
| 🔴 critical | `PQC001` | RSA Key Generation | `app/keys.py:10` | RSA-2048 |
| 🔴 critical | `PQC001` | RSA Key Generation | `app/keys.py:19` | RSA-4096 |
| 🟠 high | `PQC002` | RSA Encryption / Padding | `app/keys.py:26` | RSA-OAEP |
| 🟠 high | `PQC002` | RSA Encryption / Padding | `app/keys.py:38` | RSA-PKCS1v15 |
```

Table rows and detail blocks have separate caps (100 and 20 by default) so the
output fits under GitHub's 65,536-character comment limit. Anything cut is called
out in the report. The GitHub Action writes this to the job summary for you.

### `json`

Scan metadata plus every finding with its full migration data.

```bash
pqc-scan scan . -o json | jq '.findings[] | {rule_id, severity, file_path, line_number, algorithm}'
```

The top level has `tool`, `version`, `generated_at`, `paths` and a `summary`
(totals by severity, files scanned, duration, suppressed and baselined counts,
errors), then `findings`, `suppressed_findings` and `baselined_findings`. Each
finding carries its location, algorithm, severity, confidence, rule ID, snippet,
`context_hint` and a `migration_suggestion` object.

## GitHub Action

Save this as `.github/workflows/pqc-scan.yml`:

```yaml
name: pqc-scan

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write   # required to upload SARIF to code scanning

jobs:
  pqc-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0                  # only needed for changed-only

      - name: Run pqc-scan
        uses: sachhg/pqc-scan@v0.2.2
        with:
          path: .
          severity: medium                # report from medium up...
          fail-on: critical               # ...but only block the PR on a critical
          changed-only: ${{ github.event_name == 'pull_request' }}
```

The Action uploads the SARIF itself, so you don't need a separate `upload-sarif`
step. Inside this repo you can use `uses: ./` instead.

Inputs:

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | File or directory to scan. |
| `severity` | `medium` | Minimum severity to **report**. |
| `fail-on` | `''` | Fail the job only when a finding is at least this severe. |
| `fail-on-findings` | `false` | Fail the job if **any** finding is reported. |
| `changed-only` | `false` | Only scan files changed in this PR (needs `fetch-depth: 0`). |
| `baseline` | `''` | Baseline file of accepted findings; report only what is new. |
| `config` | `''` | Path to a `.pqcscan.yml` config file. |
| `output-sarif` | `pqc-scan.sarif` | Path to write the SARIF report. |
| `upload-sarif` | `true` | Upload the SARIF to GitHub code scanning. |
| `job-summary` | `true` | Write the Markdown report to the job summary page. |
| `python-version` | `3.12` | Python used to run pqc-scan. |

Outputs:

| Output | Description |
| --- | --- |
| `sarif-file` | Path of the SARIF report that was written. |
| `total-findings` | Number of findings reported by the scan. |

`severity` and `fail-on` are separate on purpose. The usual setup reports
everything from `medium` up, so it all shows in annotations and the job summary,
and only a `critical` blocks the PR. The SARIF is written before the step fails,
so annotations still show up on a red build.

To skip the Action and call the CLI yourself:

```yaml
      - run: pip install pqc-scan && pqc-scan scan . -o sarif -f pqc-scan.sarif -s high
```

Add `--changed-only` in PR jobs to scan just the diff.

## Configuration

pqc-scan reads `.pqcscan.yml`. It finds the file by walking up from the scanned
path, or you can pass `--config`. `pqc-scan init` writes a starter. All the keys:

```yaml
# .pqcscan.yml: configuration for pqc-scan
# Docs: https://github.com/sachhg/pqc-scan

exclude:
  - "**/tests/**"
  - "**/*.test.py"
  - "**/vendor/**"
  - "**/node_modules/**"

# Minimum severity to report: critical | high | medium | low
severity_threshold: medium

languages:
  - python
  - javascript
  - java
  - go
  - rust

scan_configs: true        # Scan YAML/JSON/TOML/.conf config files
scan_dependencies: true   # Scan dependency manifests (requirements.txt, package.json, ...)
scan_certificates: true   # Scan PEM/OpenSSH keys and X.509 certificates (PQC015/PQC016)

# Honor inline "pqc-scan: ignore" directives (set false for an audit run).
suppressions: true

# Path to a baseline of accepted findings, relative to this file. Generate it
# with `pqc-scan baseline`; later scans then report only NEW findings.
# baseline: .pqcscan-baseline.json

rules:
  disable: []             # e.g. [PQC010] to silence a specific rule

output:
  default_format: console
  cbom_path: cbom.json
```

- CLI flags win over config (`-s high` beats `severity_threshold`).
- `rules.disable` takes rule IDs (`PQC001` … `PQC016`), case-insensitive.
- `baseline` is resolved relative to the config file, so the same config works
  from any directory. `--no-baseline` turns it off.
- With no config file, the default excludes are `**/tests/**`,
  `**/node_modules/**`, `**/.venv/**`, `**/venv/**`, `**/vendor/**`, `**/dist/**`
  and `**/build/**`. The `tests` glob matches at any depth. The walker never goes
  into `.git`, `site-packages`, caches or IDE directories.
- A broken file passed with `--config` exits `2`. A broken file that was
  discovered automatically prints a warning and falls back to the defaults.

## Migration guidance

Every finding comes with migration guidance and a before/after code example
(`pqc-scan explain` shows it). The short version:

| Vulnerable today | Migrate to | NIST standard |
| --- | --- | --- |
| RSA key generation / encryption (PQC001/002) | **ML-KEM-768** (CRYSTALS-Kyber) | FIPS 203 |
| RSA signatures (PQC003) | **ML-DSA-65** (CRYSTALS-Dilithium) | FIPS 204 |
| ECDSA / EC keys (PQC004) | **ML-DSA-65** | FIPS 204 |
| ECDH / ECDHE / X25519 (PQC005) | **ML-KEM-768** | FIPS 203 |
| Ed25519 / Ed448 (PQC006) | **ML-DSA-65** (or SLH-DSA) | FIPS 204 / 205 |
| Diffie-Hellman (PQC007) | **ML-KEM-768** | FIPS 203 |
| DSA (PQC008) | **ML-DSA-65** | FIPS 204 |
| SHA-1 (PQC009) | **SHA-256 / SHA3-256** | FIPS 180-4 / 202 |
| MD5 (PQC010) | **SHA-256 / SHA3-256** | FIPS 180-4 / 202 |
| Weak JWT RS/ES/PS256 (PQC011) | HS256 internally; track IETF JOSE for PQC | n/a |
| Weak TLS config (PQC012) | TLS 1.3 + hybrid **X25519MLKEM768** | FIPS 203 |
| DES / 3DES (PQC013) | **AES-256-GCM** | FIPS 197 |
| Stored key material (PQC015) | **ML-KEM-768** / **ML-DSA-65**: inventory, reissue, revoke | FIPS 203 / 204 |
| Certificates (PQC016) | **ML-DSA-65** or hybrid/composite certificates | FIPS 204 |

A note on liboqs: the Python post-quantum library `oqs` (liboqs-python) isn't a
plain `pip install`. It wraps the compiled liboqs C library, which has to be
there first. `pip install liboqs` builds it from source with CMake, or you can
use a distro package or build it from <https://github.com/open-quantum-safe/liboqs>.
The hash and symmetric replacements (SHA-256, AES-256-GCM) are already in
`hashlib` and the `cryptography` package.

## Limitations

- A finding means the crypto is there, not that it's exploitable. A `PQC014`
  match means a vulnerable library is declared, not that you call the vulnerable
  path. Treat the output as an inventory to triage.
- Algorithms picked at runtime, built from string concatenation or hidden behind
  heavy indirection can be missed, and so can in-house wrappers around uncommon
  crypto APIs.
- Config detection is pattern-based and can over- or under-match unusual
  layouts. Tune it with `rules.disable` and `exclude`.
- Rust calls are only flagged when they trace back to a known crate through a
  `use` declaration. A bare `Sha1::new()` could just as well be a local type, so
  it's left alone.
- Encrypted private keys are skipped. Without the passphrase you can't tell the
  algorithm, and guessing from the PEM label would be wrong about as often as
  right.

## Changelog

See [CHANGELOG.md](CHANGELOG.md). The current release is 0.2.2.

## License

Apache-2.0. See `pyproject.toml`.
