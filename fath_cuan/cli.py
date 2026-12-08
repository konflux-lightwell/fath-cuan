from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

import click

import fath_cuan
from fath_cuan.index_builder import build_index_document, migrate_document
from fath_cuan.io.reader import read_input
from fath_cuan.io.writer import write_to_file, write_to_stdout
from fath_cuan.jira.client import JiraClient
from fath_cuan.oci import OciError, Registry, attach_build_index, fetch_build_index
from fath_cuan.workflow import (
    SBOM_UPSTREAM_APPLIED,
    SBOM_UPSTREAM_EXPLICIT_KEPT,
    SBOM_UPSTREAM_NO_SBOM,
    SBOM_UPSTREAM_NO_USABLE_ANCESTOR,
    SBOM_UPSTREAM_NOT_MAVEN,
    SBOM_UPSTREAM_UNPARSEABLE_INDEX,
    process_osv,
    process_vex,
    with_sbom_upstream_version,
)


def _build_registry() -> Registry:
    """Construct the OCI registry client (patch point for tests)."""
    from fath_cuan.oci_oras import OrasRegistry

    return OrasRegistry()


def _canonical_index_bytes(data: dict[str, Any]) -> bytes:
    """Deterministic build-index serialization for a stable referrer digest."""
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def _emit_index(data: dict[str, Any], output: str, attach_to: str | None) -> None:
    """Write/echo a build-index and, if requested, attach it as an OCI referrer.

    The document is always emitted (stdout or file) even when ``--attach-to`` is
    given — attaching is additive, not a replacement for producing the file.
    """
    payload = json.dumps(data, indent=2)
    if output == "-":
        click.echo(payload)
    else:
        out_path = Path(output)
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(payload + "\n")
        except OSError as e:
            raise click.UsageError(f"could not write {output}: {e}") from e
        click.echo(f"Wrote {output}", err=True)

    if attach_to:
        try:
            result = attach_build_index(_build_registry(), attach_to, _canonical_index_bytes(data))
        except OciError as e:
            raise click.ClickException(str(e)) from e
        if result.deduplicated:
            click.echo(f"Build-index already attached to {attach_to} (deduplicated)", err=True)
        else:
            click.echo(f"Attached build-index to {attach_to} ({result.referrer_digest})", err=True)


def _build_jira_client() -> JiraClient | None:
    """Create a JiraClient from environment variables, if configured."""
    token = os.environ.get("JIRA_TOKEN")
    if not token:
        return None
    email = os.environ.get("JIRA_EMAIL", "")
    server = os.environ.get("JIRA_SERVER", "")
    kwargs: dict[str, str] = {"token": token}
    if email:
        kwargs["email"] = email
    if server:
        kwargs["server"] = server
    return JiraClient(**kwargs)


_LOG_LEVELS = [logging.WARNING, logging.INFO, logging.DEBUG]


_upstream_sbom_option = click.option(
    "--upstream-sbom",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help=(
        "PNC CycloneDX SBOM of the primary module (Maven); its pedigree.ancestors "
        "gives the upstream base version."
    ),
)


def _apply_upstream_sbom(raw: dict[str, Any], upstream_sbom: Path | None) -> dict[str, Any]:
    """Apply ``--upstream-sbom`` to an index and say what happened, on stderr.

    stderr, because ``--stdout`` and ``--output -`` put JSON on stdout.
    """
    if upstream_sbom is None:
        return raw
    try:
        sbom = json.loads(upstream_sbom.read_text())
    except (OSError, ValueError) as e:  # ValueError: JSONDecodeError, UnicodeDecodeError
        raise click.ClickException(f"cannot read --upstream-sbom {upstream_sbom}: {e}") from e
    if not isinstance(sbom, dict):
        raise click.ClickException(f"--upstream-sbom {upstream_sbom} is not a JSON object")
    result = with_sbom_upstream_version(raw, sbom)
    messages = {
        SBOM_UPSTREAM_APPLIED: f"Upstream base from the SBOM pedigree: {result.pedigree_base}",
        SBOM_UPSTREAM_NOT_MAVEN: (
            "--upstream-sbom ignored: only Maven builds take the base from an SBOM pedigree"
        ),
        SBOM_UPSTREAM_NO_SBOM: "--upstream-sbom ignored: no SBOM",
        SBOM_UPSTREAM_UNPARSEABLE_INDEX: (
            "WARNING: --upstream-sbom ignored: the index has no parseable primary module "
            f"({result.detail})"
        ),
        SBOM_UPSTREAM_NO_USABLE_ANCESTOR: (
            f"WARNING: no usable pedigree ancestor in {upstream_sbom}; "
            "keeping the base from the index"
        ),
        SBOM_UPSTREAM_EXPLICIT_KEPT: (
            "WARNING: keeping the upstream version set in the index; "
            f"the SBOM pedigree names {result.pedigree_base}"
        ),
    }
    click.echo(messages[result.status], err=True)
    return result.index_data


@click.group()
@click.version_option(version=fath_cuan.__version__)
@click.option("-v", "--verbose", count=True, help="Increase verbosity (repeat for more: -vvv).")
def main(verbose: int) -> None:
    """fath-cuan: Convert JSON into OSV and VEX files."""
    level = _LOG_LEVELS[min(verbose, len(_LOG_LEVELS) - 1)]
    logging.basicConfig(format="%(levelname)s: %(name)s: %(message)s")
    logging.root.setLevel(level)


@main.command()
@click.argument("input", default="-")
@click.option(
    "--output-dir",
    type=click.Path(path_type=Path),
    default=Path("."),
    help="Directory for output files.",
)
@click.option("--stdout", "use_stdout", is_flag=True, help="Print output to stdout.")
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["osv", "vex", "all"]),
    default="all",
    help="Which output format to generate.",
)
@click.option("--embargo", is_flag=True, help="Generate pre-disclosure embargo stubs.")
@click.option("--jira", is_flag=True, help="Enrich from JIRA (requires JIRA_TOKEN).")
@click.option("--osidb", is_flag=True, help="Enrich from OSIDB (requires Kerberos or OSIDB_TOKEN).")
@click.option(
    "--osidb-url",
    default=None,
    help="OSIDB base URL (default: env OSIDB_URL or production).",
)
@click.option(
    "--redact-embargoed",
    is_flag=True,
    help="Redact embargoed OSIDB flaws to stubs (for public feeds).",
)
@_upstream_sbom_option
def process(
    input: str,
    output_dir: Path,
    use_stdout: bool,
    output_format: str,
    embargo: bool,
    jira: bool,
    osidb: bool,
    osidb_url: str | None,
    redact_embargoed: bool,
    upstream_sbom: Path | None,
) -> None:
    """Process INPUT JSON into OSV and/or VEX files."""
    source = None if input == "-" else input
    raw = _apply_upstream_sbom(read_input(source), upstream_sbom)

    osidb_client = None
    if osidb:
        from fath_cuan.osidb import OsidbClient

        osidb_client = OsidbClient(base_url=osidb_url)
        if osidb_client.available:
            click.echo("OSIDB enrichment enabled", err=True)
        else:
            click.echo(
                "WARNING: OSIDB unavailable — falling back to OSV/NVD",
                err=True,
            )

    jira_client = None
    if jira:
        jira_client = _build_jira_client()
        if jira_client is not None:
            click.echo("JIRA enrichment enabled", err=True)
        else:
            click.echo(
                "WARNING: JIRA unavailable — set JIRA_TOKEN to enable",
                err=True,
            )

    if output_format in ("osv", "all"):
        osv_records = process_osv(
            raw,
            embargo=embargo,
            osidb_client=osidb_client,
            jira_client=jira_client,
            redact_embargoed=redact_embargoed,
        )
        for record in osv_records:
            if use_stdout:
                write_to_stdout(record)
            else:
                filename = f"{record['id']}.json"
                path = write_to_file(record, output_dir, filename)
                click.echo(f"Wrote {path}")

    if output_format in ("vex", "all"):
        try:
            vex_result = process_vex(
                raw,
                osidb_client=osidb_client,
                embargo=embargo,
                redact_embargoed=redact_embargoed,
            )
        except (ValueError, NotImplementedError) as e:
            if output_format == "all":
                click.echo(f"WARNING: skipping VEX — {e}", err=True)
            else:
                raise click.ClickException(str(e)) from e
        else:
            if use_stdout:
                for _cve_id, doc in vex_result.per_cve:
                    write_to_stdout(doc)
                if vex_result.multi_cve:
                    write_to_stdout(vex_result.multi_cve)
            else:
                for cve_id, doc in vex_result.per_cve:
                    filename = f"{cve_id}.vex.bom.json"
                    path = write_to_file(doc, output_dir, filename)
                    click.echo(f"Wrote {path}")
                if vex_result.multi_cve:
                    path = write_to_file(
                        vex_result.multi_cve,
                        output_dir,
                        "vex.bom.json",
                    )
                    click.echo(f"Wrote {path}")


@main.command()
@click.argument("image_ref")
@click.option(
    "--output-dir",
    type=click.Path(path_type=Path),
    default=Path("."),
    help="Directory for output files.",
)
@click.option("--stdout", "use_stdout", is_flag=True, help="Print output to stdout.")
@click.option("--jira", is_flag=True, help="Enrich from JIRA (requires JIRA_TOKEN).")
@click.option("--osidb", is_flag=True, help="Enrich from OSIDB (requires Kerberos or OSIDB_TOKEN).")
@click.option("--osidb-url", default=None, help="OSIDB base URL (default: env or production).")
@click.option(
    "--redact-embargoed",
    is_flag=True,
    help="Redact embargoed OSIDB flaws to stubs (for public feeds).",
)
@_upstream_sbom_option
def refresh(
    image_ref: str,
    output_dir: Path,
    use_stdout: bool,
    jira: bool,
    osidb: bool,
    osidb_url: str | None,
    redact_embargoed: bool,
    upstream_sbom: Path | None,
) -> None:
    """Generate OSV records from the build-index attached to IMAGE_REF."""
    try:
        raw = fetch_build_index(_build_registry(), image_ref)
    except OciError as e:
        raise click.ClickException(str(e)) from e
    if raw is None:
        raise click.ClickException(f"no build-index referrer attached to {image_ref}")
    raw = _apply_upstream_sbom(raw, upstream_sbom)

    osidb_client = None
    if osidb:
        from fath_cuan.osidb import OsidbClient

        osidb_client = OsidbClient(base_url=osidb_url)
        if not osidb_client.available:
            click.echo("WARNING: OSIDB unavailable — falling back to OSV/NVD", err=True)

    jira_client = None
    if jira:
        jira_client = _build_jira_client()
        if jira_client is None:
            click.echo("WARNING: JIRA unavailable — set JIRA_TOKEN to enable", err=True)

    osv_records = process_osv(
        raw,
        osidb_client=osidb_client,
        jira_client=jira_client,
        redact_embargoed=redact_embargoed,
    )
    for record in osv_records:
        if use_stdout:
            write_to_stdout(record)
        else:
            path = write_to_file(record, output_dir, f"{record['id']}.json")
            click.echo(f"Wrote {path}")


@main.group()
def index() -> None:
    """Create and manage build-index metadata."""


@index.command("create")
@click.option(
    "--ecosystem",
    type=click.Choice(["pypi", "maven"]),
    default=None,
    help="Package ecosystem (inferred from --purl/--gav if omitted).",
)
@click.option("--purl", default=None, help="Package URL (mutually exclusive with --gav).")
@click.option("--gav", default=None, help="Maven GAV (mutually exclusive with --purl).")
@click.option(
    "--produced-purl",
    "produced_purls",
    multiple=True,
    help=(
        "Additional PURL produced by this build (repeatable, monorepo companions); "
        "drives OSV attribution and release scope."
    ),
)
@click.option(
    "--extra-purl",
    "extra_purls",
    multiple=True,
    help=(
        "Ride-along PURL not produced by this build (repeatable); "
        "release-scope only, never drives OSV attribution."
    ),
)
@click.option("--version-upstream", default=None, help="Upstream base version (derived if unset).")
@click.option(
    "--version-local",
    required=True,
    help=(
        "Full remediated version — Maven e.g. '1.0.0.rhlw-00001' or "
        "'1.0.0.Final-rhlw-00001', PyPI e.g. '1.0.0+rhlw.1'."
    ),
)
@click.option("--b", "b_count", type=int, default=0, help="Backport count.")
@click.option("--n", "n_count", type=int, default=0, help="Novel count.")
@click.option("--vuln", "vulns", multiple=True, help="Vulnerability ID (repeatable).")
@click.option(
    "--git-dir",
    type=click.Path(),
    default=None,
    help="Repo to inspect for vuln IDs when none are passed explicitly.",
)
@click.option("--build-id", default="", help="Build identifier to record in the index.")
@click.option(
    "--require-vuln",
    is_flag=True,
    help="Fail if no vuln IDs resolve (remediation build); default allows a clean build.",
)
@click.option(
    "--attach-to",
    default=None,
    help="Image reference to attach the build-index to as an OCI referrer.",
)
@click.option("--output", default="-", help="Output path, or '-' for stdout.")
@_upstream_sbom_option
def index_create(
    ecosystem: str | None,
    purl: str | None,
    gav: str | None,
    produced_purls: tuple[str, ...],
    extra_purls: tuple[str, ...],
    version_upstream: str | None,
    version_local: str,
    b_count: int,
    n_count: int,
    vulns: tuple[str, ...],
    git_dir: str | None,
    build_id: str,
    require_vuln: bool,
    attach_to: str | None,
    output: str,
    upstream_sbom: Path | None,
) -> None:
    """Create a build-index.json for a remediated build."""
    try:
        data = build_index_document(
            version_local=version_local,
            ecosystem=ecosystem,
            purl=purl,
            gav=gav,
            version_upstream=version_upstream,
            b=b_count,
            n=n_count,
            vulns=list(vulns),
            git_dir=git_dir,
            build_id=build_id,
            require_vuln=require_vuln,
            produced_purls=list(produced_purls) if produced_purls else None,
            extra_purls=list(extra_purls) if extra_purls else None,
        )
    except ValueError as e:
        raise click.UsageError(str(e)) from e

    _emit_index(_apply_upstream_sbom(data, upstream_sbom), output, attach_to)


@index.command("migrate")
@click.option(
    "--source-legacy-index",
    required=True,
    help="Legacy PNC gav-index.json path, or '-' for stdin.",
)
@click.option(
    "--attach-to",
    default=None,
    help="Image reference to attach the migrated build-index to as an OCI referrer.",
)
@click.option("--output", default="-", help="Output path, or '-' for stdout.")
@_upstream_sbom_option
def index_migrate(
    source_legacy_index: str, attach_to: str | None, output: str, upstream_sbom: Path | None
) -> None:
    """Convert a legacy PNC gav-index into a unified build-index.json."""
    raw = read_input(None if source_legacy_index == "-" else source_legacy_index)
    if not isinstance(raw, dict) or "primaryGav" not in raw:
        # Cheap pre-check: migrate is the command most likely pointed at the
        # wrong file (e.g. an already-migrated build-index). Fail with a clear
        # line instead of a multi-line pydantic ValidationError dump.
        raise click.UsageError(
            "input is not a legacy PNC gav-index (no 'primaryGav' field); "
            "index migrate expects a gav-index.json, not a build-index"
        )
    raw = _apply_upstream_sbom(raw, upstream_sbom)
    try:
        data = migrate_document(raw)
    except ValueError as e:
        raise click.UsageError(str(e)) from e

    _emit_index(data, output, attach_to)
