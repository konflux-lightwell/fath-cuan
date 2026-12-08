from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any, NamedTuple

from fath_cuan.converters import osv as osv_converter
from fath_cuan.converters import vex as vex_converter
from fath_cuan.converters.vex import VEXResult
from fath_cuan.ecosystems import (
    Coordinate,
    coordinate_from_purl,
    maven_base_version,
    maven_coordinate,
)
from fath_cuan.jira.client import JiraClient
from fath_cuan.models.build_index import BuildIndex
from fath_cuan.models.input import InputDocument
from fath_cuan.osidb import OsidbClient
from fath_cuan.sbom import pedigree_base_version

logger = logging.getLogger(__name__)


def _start_build(osidb_client: OsidbClient | None) -> None:
    """Empty the lookup caches before a build (see ``osv.clear_caches``).

    A process that handles more than one build must never reuse an earlier
    answer, such as an osv.dev 404 for a CVE that wasn't imported yet.
    """
    osv_converter.clear_caches()
    clear_osidb = getattr(osidb_client, "clear_cache", None)
    if clear_osidb is not None:
        clear_osidb()


def _is_build_index(input_json: dict[str, Any]) -> bool:
    """Distinguish a unified build-index from a legacy PNC gav-index.

    A build-index carries ``purls``/``ecosystem``; the legacy gav-index
    is keyed by ``primaryGav`` and has neither.
    """
    return "purls" in input_json or "ecosystem" in input_json


def _index_coordinates(input_json: dict[str, Any]) -> tuple[Coordinate, list[Coordinate]]:
    """Return the primary coordinate and the built module coordinates of an index."""
    if _is_build_index(input_json):
        bi = BuildIndex.from_dict(input_json)
        upstream = bi.version.upstream
        coord = coordinate_from_purl(
            bi.primary_purl, ecosystem=bi.ecosystem, upstream_version=upstream
        )
        built = osv_converter._purl_built_coords(bi.purls, bi.ecosystem, upstream, coord.version)
        return coord, built
    doc = InputDocument.from_dict(input_json)
    coord = maven_coordinate(doc.primary_gav, doc.upstream_version)
    built = osv_converter._maven_built_coords(doc.gavs, doc.upstream_version, coord.version)
    return coord, built


def primary_coordinate(input_json: dict[str, Any]) -> Coordinate:
    """The primary module of a build-index or gav-index.

    Raises ``ValueError`` (or ``TypeError``/``KeyError`` for a malformed
    document) when the index has no parseable primary module.
    """
    return _index_coordinates(input_json)[0]


SBOM_UPSTREAM_APPLIED = "applied"
SBOM_UPSTREAM_NO_SBOM = "no_sbom"
SBOM_UPSTREAM_NOT_MAVEN = "not_maven"
SBOM_UPSTREAM_UNPARSEABLE_INDEX = "unparseable_index"
SBOM_UPSTREAM_NO_USABLE_ANCESTOR = "no_usable_ancestor"
SBOM_UPSTREAM_EXPLICIT_KEPT = "explicit_upstream_kept"


class SbomUpstream(NamedTuple):
    """Result of :func:`with_sbom_upstream_version`.

    *index_data* is the index to use; *status* is one of the ``SBOM_UPSTREAM_*``
    values; *pedigree_base* is the base the SBOM pedigree names, when usable
    (the index carries it only for ``SBOM_UPSTREAM_APPLIED``); *detail* says
    why an index couldn't be parsed (``SBOM_UPSTREAM_UNPARSEABLE_INDEX``).
    """

    index_data: dict[str, Any]
    status: str
    pedigree_base: str | None = None
    detail: str = ""


def _index_upstream(input_json: dict[str, Any]) -> str | None:
    """The upstream version the index states, if any."""
    if _is_build_index(input_json):
        return (input_json.get("version") or {}).get("upstream") or None
    return input_json.get("upstreamVersion") or input_json.get("upstream_version") or None


def with_sbom_upstream_version(
    input_json: dict[str, Any], upstream_sbom: Mapping[str, Any] | None
) -> SbomUpstream:
    """Take a Maven build's upstream base from its PNC SBOM pedigree (LWLP-5842).

    *upstream_sbom* is the PNC CycloneDX SBOM of the primary module. When its
    ``pedigree.ancestors`` names a valid base (see
    :func:`fath_cuan.sbom.pedigree_base_version`), the result holds a copy of
    the index with that base as its upstream version (``upstreamVersion`` of a
    gav-index, ``version.upstream`` of a build-index). Every consumer of the
    index (OSV advisories, ``index migrate``, the enriched SBOM pedigree, VEX)
    reads the base from that field. It applies to the modules released at the
    primary's version; a module with a version of its own keeps a base derived
    from that version (:func:`fath_cuan.ecosystems.module_upstream_version`).

    The SBOM base replaces an upstream version the index doesn't state or that
    equals the version without its ``rhlw`` suffix (a derived value). An upstream
    version set deliberately to something else is kept, and the disagreement is
    logged: an SBOM made before the PNC fix still names the OSGi form, which
    would undo a hand correction. Non-Maven indexes are returned unchanged.
    """
    if upstream_sbom is None:
        return SbomUpstream(input_json, SBOM_UPSTREAM_NO_SBOM)
    if _is_build_index(input_json) and str(input_json.get("ecosystem", "")).lower() != "maven":
        return SbomUpstream(input_json, SBOM_UPSTREAM_NOT_MAVEN)
    try:
        primary = primary_coordinate(input_json)
    except (ValueError, TypeError, KeyError) as e:
        detail = " ".join(f"{type(e).__name__}: {e}".split())
        logger.warning("No upstream base from the SBOM: the index can't be parsed (%s)", detail)
        return SbomUpstream(input_json, SBOM_UPSTREAM_UNPARSEABLE_INDEX, detail=detail)
    if primary.ecosystem != "maven":
        return SbomUpstream(input_json, SBOM_UPSTREAM_NOT_MAVEN)
    group_id, artifact_id = primary.name.split(":", 1)
    version = primary.version
    gav = f"{group_id}:{artifact_id}:{version}"

    base = pedigree_base_version(upstream_sbom, group_id, artifact_id, version)
    if base is None:
        return SbomUpstream(input_json, SBOM_UPSTREAM_NO_USABLE_ANCESTOR)
    current = _index_upstream(input_json)
    if current and current != base:
        if current != maven_base_version(version):
            logger.warning(
                "Keeping the upstream version %s set in the index of %s; "
                "the SBOM pedigree names %s",
                current,
                gav,
                base,
            )
            return SbomUpstream(input_json, SBOM_UPSTREAM_EXPLICIT_KEPT, base)
        logger.info(
            "Upstream version %s of %s replaced by %s from the SBOM pedigree", current, gav, base
        )
    if _is_build_index(input_json):
        version_info = {**(input_json.get("version") or {}), "upstream": base}
        return SbomUpstream({**input_json, "version": version_info}, SBOM_UPSTREAM_APPLIED, base)
    updated = {k: v for k, v in input_json.items() if k != "upstream_version"}
    updated["upstreamVersion"] = base
    return SbomUpstream(updated, SBOM_UPSTREAM_APPLIED, base)


def resolve_module_vulns(
    input_json: dict[str, Any],
    osidb_client: OsidbClient | None = None,
) -> dict[str, list[str]]:
    """Place the build's vulnerabilities on the modules that fix them (LWLP-5917).

    Returns ``{module name: [vuln IDs]}`` (Maven ``group:artifact``), the
    primary module first, one entry per module that has a fix. Pass the
    result to :func:`process_osv` and :func:`process_vex` (and use it to
    choose the SBOMs to enrich) so the OSV advisories, SBOMs and VEX
    documents name exactly the same modules. See
    :func:`fath_cuan.converters.osv.place_vulnerabilities` for the rules.

    This is the first step for a build, so it starts with empty lookup
    caches (osv.dev, NVD and *osidb_client*'s flaws; LWLP-6012).
    """
    _start_build(osidb_client)
    vulns = list(input_json.get("vulns") or [])
    if not vulns:
        return {}
    coord, built = _index_coordinates(input_json)
    # Placement needs package names only: skip NVD (CVSS comes later, in
    # process_osv / process_vex).
    prefetched = osv_converter._prefetch_all(vulns, osidb_client, with_nvd=False)
    placement = osv_converter.place_vulnerabilities(vulns, coord, built, prefetched)
    logger.info(
        "Placed %d vulnerabilities on %d module(s): %s",
        len(vulns),
        len(placement),
        "; ".join(f"{m}: {', '.join(ids)}" for m, ids in placement.items()),
    )
    return placement


def process_osv(
    input_json: dict[str, Any],
    embargo: bool = False,
    osidb_client: OsidbClient | None = None,
    jira_client: JiraClient | None = None,
    redact_embargoed: bool = False,
    module_vulns: dict[str, list[str]] | None = None,
    repository_url: str | None = None,
) -> list[dict[str, Any]]:
    """Convert input JSON into OSV records.

    Dispatches to build-index or legacy gav-index path. With an advisory ID,
    one advisory per module that has a fix (*module_vulns* from
    :func:`resolve_module_vulns`, or computed). *repository_url* overrides
    the repository recorded in the advisories (default: predisclosure for a
    build with ``LW-`` IDs, remediated otherwise).

    Without *module_vulns* this is the build's first step, so it starts with
    empty lookup caches; with them, it reuses the answers of
    :func:`resolve_module_vulns`. :func:`process_vex` follows on the same build.
    """
    if module_vulns is None:
        _start_build(osidb_client)
    if _is_build_index(input_json):
        logger.info(
            "Processing OSV from build-index (%s)",
            input_json.get("ecosystem", ""),
        )
        bi = BuildIndex.from_dict(input_json)
        osv_docs = osv_converter.convert_build_index(
            bi,
            embargo=embargo,
            osidb_client=osidb_client,
            jira_client=jira_client,
            redact_embargoed=redact_embargoed,
            module_vulns=module_vulns,
            repository_url=repository_url,
        )
    else:
        logger.info(
            "Processing OSV for %s",
            input_json.get("primaryGav", ""),
        )
        doc = InputDocument.from_dict(input_json)
        osv_docs = osv_converter.convert(
            doc,
            embargo=embargo,
            osidb_client=osidb_client,
            jira_client=jira_client,
            redact_embargoed=redact_embargoed,
            module_vulns=module_vulns,
            repository_url=repository_url,
        )
    logger.info("Converted %d OSV records", len(osv_docs))
    return [d.model_dump(exclude_none=True) for d in osv_docs]


def process_vex(
    input_json: dict[str, Any],
    osidb_client: OsidbClient | None = None,
    sbom_serial_numbers: dict[str, str] | None = None,
    embargo: bool = False,
    redact_embargoed: bool = False,
    sbom_components: dict[str, dict[str, Any]] | None = None,
    module_vulns: dict[str, list[str]] | None = None,
) -> VEXResult:
    """Generate CycloneDX 1.7 VEX documents from input JSON.

    Dispatches to build-index or legacy gav-index path. Returns a
    VEXResult with per-CVE and multi-CVE documents.

    Production SBOM cross-referencing (sbom_serial_numbers, and
    optionally sbom_components for the VEX metadata.component) is wired
    by slan-cuan, not the CLI.
    """
    if _is_build_index(input_json):
        logger.info(
            "Processing VEX from build-index (%s)",
            input_json.get("ecosystem", ""),
        )
        bi = BuildIndex.from_dict(input_json)
        return vex_converter.convert_build_index(
            bi,
            osidb_client=osidb_client,
            sbom_serial_numbers=sbom_serial_numbers,
            embargo=embargo,
            redact_embargoed=redact_embargoed,
            sbom_components=sbom_components,
            module_vulns=module_vulns,
        )

    logger.info(
        "Processing VEX for %s",
        input_json.get("primaryGav", ""),
    )
    doc = InputDocument.from_dict(input_json)
    return vex_converter.convert(
        doc,
        osidb_client=osidb_client,
        sbom_serial_numbers=sbom_serial_numbers,
        embargo=embargo,
        redact_embargoed=redact_embargoed,
        sbom_components=sbom_components,
        module_vulns=module_vulns,
    )
