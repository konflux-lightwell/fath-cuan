# fath-cuan

CLI tool to convert PNC build metadata (`gav-index.json`) into [OSV](https://ossf.github.io/osv-schema/) and VEX vulnerability records for the Lightwell remediated packages feed.

## Installation

```bash
pip install -e .

# With development dependencies
pip install -e ".[dev]"
```

## Quick Start

```bash
# Generate OSV files from a PNC gav-index.json
fath-cuan process gav-index.json --format osv --output-dir output/

# Enrich vulnerability metadata from OSIDB (requires a Kerberos ticket or OSIDB_TOKEN)
fath-cuan process gav-index.json --format osv --osidb --output-dir output/

# Enrich Lightwell (LW-) novels from JIRA as well (requires JIRA_TOKEN)
fath-cuan process gav-index.json --format osv --osidb --jira --output-dir output/

# Generate to stdout (for piping)
fath-cuan process gav-index.json --format osv --stdout

# Read from stdin
cat gav-index.json | fath-cuan process - --format osv --stdout

# Build a unified build-index for a remediated build and attach it to its image
fath-cuan index create --gav org.example:lib:1.0.0.rhlw-00001 \
  --version-local 1.0.0.rhlw-00001 --vuln CVE-2026-1234 \
  --attach-to quay.io/light-castle/secure-pnc:lw-BUILD --output build-index.json

# Regenerate OSV from a build-index already attached to an image (no local file)
fath-cuan refresh quay.io/light-castle/secure-pnc:lw-BUILD --osidb --output-dir output/

# Convert a legacy PNC gav-index.json into the unified build-index format
fath-cuan index migrate --source-legacy-index gav-index.json --output build-index.json
```

## CLI Reference

### Global options

```
Usage: fath-cuan [OPTIONS] COMMAND [ARGS]...

Options:
  -v, --verbose   Increase verbosity (repeat for more: -vvv → WARNING/INFO/DEBUG).
  --version       Show the version and exit.
  --help          Show this message and exit.
```

### `fath-cuan process`

Convert a PNC `gav-index.json` into OSV and/or VEX files.

```
Usage: fath-cuan process [OPTIONS] [INPUT]

  Process INPUT JSON into OSV and/or VEX files.

Arguments:
  INPUT   Path to input JSON file, or "-" for stdin (default: -)

Options:
  --output-dir PATH           Directory for output files (default: .)
  --stdout                    Print output to stdout instead of writing files
  --format [osv|vex|all]      Which output format to generate (default: all)
  --embargo                   Generate pre-disclosure embargo stubs (empty affected)
  --jira                      Enrich LW- novels from JIRA (requires JIRA_TOKEN)
  --osidb                     Enrich from OSIDB (requires Kerberos ticket or OSIDB_TOKEN)
  --osidb-url TEXT            OSIDB base URL (default: $OSIDB_URL or production)
  --redact-embargoed          Redact embargoed OSIDB flaws to stubs (for public feeds)
  --upstream-sbom FILE        PNC CycloneDX SBOM of the primary module (Maven); its
                              pedigree.ancestors gives the upstream base version
  --help                      Show this message and exit.
```

#### Flags in detail

| Flag | Effect |
|------|--------|
| `--output-dir PATH` | Directory to write output files (default: current dir). One file per record: `x_RHLW-{VULN_ID}-{base_version}.json`. |
| `--stdout` | Print records to stdout instead of files (useful for piping/inspection). |
| `--format [osv\|vex\|all]` | Which format(s) to emit. `vex` is not yet implemented. Default `all`. |
| `--embargo` | Emit **pre-disclosure embargo stubs** for *every* vuln — a valid OSV skeleton with empty `affected` and `database_specific.lightwell.embargo_status: pre-disclosure`. Use when metadata must not be revealed yet. Does not contact OSIDB/osv.dev/JIRA. |
| `--jira` | Enable JIRA enrichment for Lightwell `LW-` novel IDs (pulls summary/details/severity from the ticket). Requires `JIRA_TOKEN` (see Environment Variables). Only consulted for `LW-` IDs and only when OSIDB did not already supply the data. |
| `--osidb` | Enable OSIDB enrichment (the primary source). Authenticates via Kerberos negotiate to obtain a JWT, or uses `OSIDB_TOKEN` if set. If OSIDB is unreachable, it logs a warning and falls back to the next source. |
| `--osidb-url TEXT` | Override the OSIDB base URL. Defaults to `$OSIDB_URL`, or the production instance if unset. Point at the stage instance for testing. |
| `--redact-embargoed` | When an OSIDB flaw is marked `embargoed`, emit a redacted stub instead of full content. Use when generating for a public or less-trusted distribution; the default (protected, content-guarded Pulp feed) keeps full records. |
| `--upstream-sbom FILE` | Maven only. Take the upstream base from the primary module's PNC SBOM (`pedigree.ancestors`) instead of stripping the `rhlw` suffix, which gives the OSGi form (`20.0.0` for `20.0`, `32.1.2.jre` for `32.1.2-jre`). The base applies to the modules released at the primary's version; a module with a version of its own keeps the base derived from its version. An upstream version set deliberately in the index is kept. Status lines go to stderr. Also accepted by `refresh`, `index create` and `index migrate`. |

### `fath-cuan refresh`

Regenerate OSV records from a build-index **attached to an OCI image** as a referrer (produced by `index create --attach-to`), without needing a local index file — useful for re-enriching an already-published build in place.

```
Usage: fath-cuan refresh [OPTIONS] IMAGE_REF

  Generate OSV records from the build-index attached to IMAGE_REF.

Arguments:
  IMAGE_REF   OCI image reference whose attached build-index referrer to read

Options:
  --output-dir PATH     Directory for output files (default: .)
  --stdout              Print output to stdout instead of writing files
  --jira                Enrich LW- novels from JIRA (requires JIRA_TOKEN)
  --osidb               Enrich from OSIDB (requires Kerberos ticket or OSIDB_TOKEN)
  --osidb-url TEXT      OSIDB base URL (default: $OSIDB_URL or production)
  --redact-embargoed    Redact embargoed OSIDB flaws to stubs (for public feeds)
  --upstream-sbom FILE  PNC CycloneDX SBOM of the primary module (Maven), as for process
  --help                Show this message and exit.
```

The enrichment flags (`--jira`, `--osidb`, `--osidb-url`, `--redact-embargoed`) and `--upstream-sbom` behave identically to `process`. `refresh` only emits OSV — it has no `--format` or `--embargo`.

### `fath-cuan index create`

Build a unified **`build-index.json`** for a remediated build (Maven **or** PyPI), optionally attaching it to an OCI image as a referrer. This is the modern build-metadata format that `refresh` reads; it supersedes the legacy PNC `gav-index.json`.

```
Usage: fath-cuan index create [OPTIONS]

  Create a build-index.json for a remediated build.

Options:
  --ecosystem [pypi|maven]   Package ecosystem (inferred from --purl/--gav if omitted)
  --purl TEXT                Package URL (mutually exclusive with --gav)
  --gav TEXT                 Maven GAV (mutually exclusive with --purl)
  --version-upstream TEXT    Upstream base version (derived from --version-local if unset)
  --version-local TEXT       [required] Full remediated version — Maven e.g.
                             '1.0.0.rhlw-00001', PyPI e.g. '1.0.0+rhlw.1'
  --b INTEGER                Backport count (default: 0)
  --n INTEGER                Novel count (default: 0)
  --vuln TEXT                Vulnerability ID (repeatable)
  --git-dir PATH             Repo to inspect for vuln IDs when none are passed explicitly
  --build-id TEXT            Build identifier to record in the index
  --require-vuln             Fail if no vuln IDs resolve (remediation build)
  --attach-to TEXT           Image ref to attach the build-index to as an OCI referrer
  --output TEXT              Output path, or '-' for stdout (default: -)
  --upstream-sbom FILE       PNC CycloneDX SBOM of the primary module (Maven); its
                             pedigree.ancestors becomes version.upstream
  --help                     Show this message and exit.
```

Provide the package with **either** `--purl` (PyPI or Maven) **or** `--gav` (Maven) — the `--ecosystem` is inferred from whichever you pass. The document is always written to `--output` (stdout by default); `--attach-to` is *additive*, also attaching it to the image as an OCI referrer (deduplicated if already present).

#### Vulnerability-ID resolution (`--vuln` / `--git-dir` / `$VULN_IDS`)

When `--vuln` is not given, `index create` resolves the vuln list in priority order:

1. Explicit `--vuln` flags, or the `$VULN_IDS` env var (comma/space separated).
2. ADR-0005 `Lightwell-Fix:` git trailers on the HEAD commit (requires `--git-dir`).
3. Standard `Resolves:` / `Fixes:` / `Closes:` git trailers.
4. Regex scan of recent commit messages + branch name.
5. Default: no vulns — treated as a clean / validated build.

`--require-vuln` turns "no vulns resolved" into an error (use for remediation builds that must remediate something); by default a clean build is allowed.

### `fath-cuan index migrate`

Convert a legacy PNC `gav-index.json` into the unified build-index format.

```
Usage: fath-cuan index migrate [OPTIONS]

  Convert a legacy PNC gav-index into a unified build-index.json.

Options:
  --source-legacy-index TEXT  [required] Legacy PNC gav-index.json path, or '-' for stdin
  --attach-to TEXT            Image ref to attach the migrated build-index to as an OCI referrer
  --output TEXT               Output path, or '-' for stdout (default: -)
  --upstream-sbom FILE        PNC CycloneDX SBOM of the primary module; its
                              pedigree.ancestors becomes version.upstream
  --help                      Show this message and exit.
```

### Environment Variables

| Variable | Used by | Description |
|----------|---------|-------------|
| `OSIDB_URL` | `--osidb` | OSIDB base URL. Default: `https://osidb.lightwell.redhat.com` (production). Stage: `https://osidb.stage.lightwell.redhat.com`. |
| `OSIDB_TOKEN` | `--osidb` | Pre-obtained JWT access token — skips Kerberos. If unset, a token is fetched via `curl --negotiate` using your current Kerberos ticket (`kinit`). |
| `JIRA_TOKEN` | `--jira` | JIRA API token. Required for JIRA enrichment. |
| `JIRA_EMAIL` | `--jira` | JIRA account email (optional). |
| `JIRA_SERVER` | `--jira` | JIRA base URL (optional). |
| `VULN_IDS` | `index create` | Comma/space-separated vulnerability IDs, used when `--vuln` is not passed (Tier 1 of vuln resolution). |

### Output

**OSV format** (`--format osv`): Generates one JSON file per vulnerability ID listed in the input's `vulns` array — both CVEs (`CVE-…`) and Lightwell novel IDs (`LW-…`). Each file follows the [OSV 1.9.2 schema](https://ossf.github.io/osv-schema/) and matches the format published by balor-fianna to the Lightwell Pulp OSV repository.

Output filenames follow the pattern: `x_RHLW-{VULN_ID}-{base_version}.json`

**VEX format** (`--format vex`): Not yet implemented.

### Examples

```bash
# Generate OSV files to a directory
$ fath-cuan process gav-index.json --format osv --output-dir output/osv/
Wrote output/osv/x_RHLW-CVE-2024-25710-4.0.4.json
Wrote output/osv/x_RHLW-CVE-2024-26308-4.0.4.json

# Generate to stdout (single CVE)
$ fath-cuan process gav-index.json --format osv --stdout
{
  "schema_version": "1.9.2",
  "id": "x_RHLW-CVE-2024-25710-4.0.4",
  ...
}

# Pipe from another command
$ oras pull quay.io/light-castle/secure-pnc:idx-BQA6SUOGYCIAA -o /tmp/idx
$ fath-cuan process /tmp/idx/gav-index.json --format osv --output-dir output/
```

## Input Format

`fath-cuan process` accepts two shapes: the legacy PNC `gav-index.json` (below) and the unified `build-index.json` produced by `index create` / `index migrate`. The build-index adds PyPI support (via `--purl`) alongside Maven and is what `refresh` reads from an image's OCI referrer; use `index migrate` to convert a legacy gav-index into it.

The legacy PNC build metadata file (`gav-index.json`) has this structure:

```json
{
  "buildId": "BQA6SUOGYCIAA",
  "created": "2026-07-15T14:02:27+00:00",
  "vulns": ["CVE-2024-25710", "CVE-2024-26308", "LW-2026-0468"],
  "evidence": {
    "additionalTags": ["com.sun.xml.bind.external_relaxng-datatype_4.0.4.rhlw-dp-00002"],
    "digestRef": "quay.io/light-castle/secure-pnc@sha256:2c511d...",
    "ref": "quay.io/light-castle/secure-pnc:lw-BQA6SUOGYCIAA"
  },
  "gavCount": 17,
  "gavIndexTag": "idx-BQA6SUOGYCIAA",
  "gavs": [
    "com.sun.xml.bind.external:relaxng-datatype:4.0.4.rhlw-dp-00002",
    "org.glassfish.jaxb:jaxb-runtime:4.0.4.rhlw-dp-00002"
  ],
  "primaryGav": "com.sun.xml.bind.external:relaxng-datatype:4.0.4.rhlw-dp-00002"
}
```

| Field | Description |
|-------|-------------|
| `buildId` | PNC build identifier |
| `created` | Build timestamp (ISO 8601) |
| `vulns` | List of vulnerability IDs remediated by this build — CVEs (`CVE-…`) and/or Lightwell novel IDs (`LW-…`). One OSV record is produced per ID. |
| `evidence` | OCI artifact references (digest, tag) |
| `gavCount` | Number of GAVs produced by the build |
| `gavIndexTag` | The `idx-<buildId>` OCI tag holding this gav-index |
| `gavs` | All Maven GAV coordinates produced by the build |
| `primaryGav` | The primary Maven coordinate (used for the OSV `affected` package) |
| `upstreamVersion` | *(optional)* Explicit upstream base version; otherwise derived by stripping the `rhlw` qualifier (`.rhlw-…` or `-rhlw-…`) |

## OSV Output Format

Each generated OSV record contains:

| Field | Source |
|-------|--------|
| `id` | `x_RHLW-{VULN_ID}-{base_version}` (VULN_ID = CVE or `LW-…`) |
| `schema_version` | `1.9.2` |
| `modified` / `published` | From input `created` timestamp |
| `severity` | CVSS vector — from OSIDB, else osv.dev/NVD (CVEs), else JIRA (novels). May be empty when no CVSS exists (e.g., novels with a qualitative `impact` only). |
| `summary` | OSIDB flaw title → osv.dev/NVD → JIRA ticket title |
| `details` | OSIDB description → osv.dev/NVD → JIRA ticket description |
| `references` | OSIDB references → osv.dev advisory/patch URLs; NVD link added for CVEs |
| `aliases` | The vuln ID + CVE/GHSA aliases (when available) |
| `affected[].package` | Maven coordinate from `primaryGav` with PURL |
| `affected[].ranges[].events[].fixed` | Full version from GAV (e.g., `4.0.4.rhlw-00001`) |
| `credits` | Red Hat Lightwell as `REMEDIATION_DEVELOPER` |
| `database_specific.lightwell` | `source` (`pnc-build` for CVEs, `novel-pipeline` for `LW-`), `backport_base_version`, plus `lw_id` / `vulnerability_class` (CWE) when known |

The `fixed` version uses the exact version string from the PNC build GAV — Pulp is the source of truth for version naming.

## Data Enrichment & Source Priority

For each vulnerability ID, the converter enriches metadata from the first available source, in priority order:

1. **OSIDB** (`--osidb`) — the primary, structured source for both CVEs and Lightwell `LW-` novels. Authenticates via Kerberos negotiate to obtain a JWT (or uses `OSIDB_TOKEN`).
2. **osv.dev** — *CVE IDs only*.
3. **NVD** — *CVE IDs only*; fallback for missing `summary`/`severity`.
4. **JIRA** (`--jira`) — *`LW-` novel IDs only*; pulls summary/details/severity from the Lightwell ticket.

### Behavior when a source has no record

The converter **never fails or drops a record** — it always emits a schema-valid OSV file, degrading gracefully:

- **CVE with no OSIDB record** → falls back to osv.dev, then NVD. If all miss, the record still carries an NVD advisory reference and the fixed-version data; `summary`/`details`/`severity` may be empty.
- **`LW-` novel with no OSIDB record** → osv.dev/NVD are skipped (CVE-only); it tries JIRA. If JIRA also has nothing, the result is a **valid but content-empty stub**: `id`, `aliases`, `affected` package/PURL/fixed, `credits`, and `database_specific.lightwell` are populated, while `summary`/`details`/`severity`/`references` are empty.
- **Missing/invalid credentials or unreachable services degrade cleanly.** If OSIDB is unreachable it logs a warning and falls through. If the JIRA secret is absent, the (unauthenticated) request returns `401`/`URLError`/timeout, which is caught — a warning is logged and enrichment simply yields nothing. No exception propagates.

> Note: JIRA enrichment is attempted for `LW-` IDs when OSIDB supplied nothing, even without `--jira` (using a default client). Without a valid `JIRA_TOKEN` this call fails and is caught — harmless, but it makes a failing network hop per novel unless egress is blocked.

### Intentional stub modes

- `--embargo` — emit pre-disclosure embargo stubs for *every* vuln (empty `affected`, `embargo_status: pre-disclosure`); no external lookups.
- `--redact-embargoed` — when an OSIDB flaw is flagged `embargoed`, redact it to a stub. Use for public/less-trusted feeds; omit for the protected, content-guarded Pulp feed where full records are appropriate.

## Development

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run tests
pytest

# Run linting
ruff check .

# Run type checking
mypy fath_cuan/

# Run all checks via tox
tox
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).

## Tekton build-index task

The [attach-build-index task](tekton/task/README.md) generates a build index from
source history and an optional wheel manifest, then attaches it to the wheels
image. It runs `fath-cuan-attach-build-index`, with trusted-artifact restoration
handled by separate Tekton steps.
