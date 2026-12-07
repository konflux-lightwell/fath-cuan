"""Upstream base version from the PNC SBOM pedigree (LWLP-5842)."""

import logging
from typing import Any
from unittest.mock import patch

import pytest

from fath_cuan.converters import vex as vex_converter
from fath_cuan.index_builder import migrate_document
from fath_cuan.models.build_index import BuildIndex
from fath_cuan.models.input import InputDocument
from fath_cuan.sbom import pedigree_base_version
from fath_cuan.workflow import (
    SBOM_UPSTREAM_APPLIED,
    SBOM_UPSTREAM_EXPLICIT_KEPT,
    SBOM_UPSTREAM_NO_SBOM,
    SBOM_UPSTREAM_NO_USABLE_ANCESTOR,
    SBOM_UPSTREAM_NOT_MAVEN,
    SBOM_UPSTREAM_UNPARSEABLE_INDEX,
    primary_coordinate,
    process_osv,
    resolve_module_vulns,
    with_sbom_upstream_version,
)


def _pnc_sbom(group: str, name: str, version: str, ancestors: list[dict[str, Any]] | None) -> dict:
    """Shape of a PNC per-artifact SBOM: the build is components[0]."""
    comp: dict[str, Any] = {
        "bom-ref": f"pkg:maven/{group}/{name}@{version}?type=jar",
        "group": group,
        "name": name,
        "version": version,
        "type": "library",
        "purl": f"pkg:maven/{group}/{name}@{version}?type=jar",
    }
    if ancestors is not None:
        comp["pedigree"] = {"ancestors": ancestors}
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {}, "components": [comp]}


def _ancestor(group: str, name: str, version: str) -> dict[str, str]:
    return {
        "group": group,
        "name": name,
        "purl": f"pkg:maven/{group}/{name}@{version}?type=jar",
        "type": "library",
        "version": version,
    }


G, A = "com.google.guava", "guava"


# Published builds whose OSV advisories had the stripped base (LWLP-6380).
@pytest.mark.parametrize(
    ("group", "name", "version", "base"),
    [
        (G, A, "20.0.0.rhlw-00001", "20.0"),
        (G, A, "19.0.0.rhlw-00001", "19.0"),
        (G, A, "33.2.1.jre-rhlw-00001", "33.2.1-jre"),
        (G, A, "30.1.1.android-rhlw-00002", "30.1.1-android"),
        ("org.apache.commons", "commons-compress", "1.9.0.rhlw-00008", "1.9"),
        ("com.esotericsoftware.yamlbeans", "yamlbeans", "1.13.0.rhlw-00005", "1.13"),
        ("org.jsoup", "jsoup", "1.22.1.rhlw-00002", "1.22.1"),
    ],
)
def test_pedigree_base_version_exact_maven_central_version(
    group: str, name: str, version: str, base: str
) -> None:
    sbom = _pnc_sbom(group, name, version, [_ancestor(group, name, base)])
    assert pedigree_base_version(sbom, group, name, version) == base


def test_pedigree_base_version_pre_fix_sbom_keeps_osgi_form() -> None:
    """An SBOM made before the PNC fix names the OSGi form, the same as stripping."""
    sbom = _pnc_sbom(G, A, "32.1.2.jre-rhlw-00001", [_ancestor(G, A, "32.1.2.jre")])
    assert pedigree_base_version(sbom, G, A, "32.1.2.jre-rhlw-00001") == "32.1.2.jre"


def test_pedigree_base_version_ancestor_from_purl_only() -> None:
    sbom = _pnc_sbom(G, A, "20.0.0.rhlw-00001", [{"purl": "pkg:maven/com.google.guava/guava@20.0"}])
    assert pedigree_base_version(sbom, G, A, "20.0.0.rhlw-00001") == "20.0"


def test_pedigree_base_version_subject_in_metadata_component() -> None:
    sbom = _pnc_sbom(G, A, "20.0.0.rhlw-00001", [_ancestor(G, A, "20.0")])
    sbom["metadata"]["component"] = sbom["components"].pop()
    assert pedigree_base_version(sbom, G, A, "20.0.0.rhlw-00001") == "20.0"


@pytest.mark.parametrize(
    "ancestors",
    [
        None,  # no pedigree
        [],  # no ancestors
        [_ancestor(G, "guava-testlib", "20.0")],  # another package
        [_ancestor(G, A, "")],  # no version
    ],
)
def test_pedigree_base_version_without_usable_ancestor(ancestors: Any) -> None:
    sbom = _pnc_sbom(G, A, "20.0.0.rhlw-00001", ancestors)
    assert pedigree_base_version(sbom, G, A, "20.0.0.rhlw-00001") is None


@pytest.mark.parametrize(
    "ancestor_versions",
    [
        ["21.0"],  # another upstream release
        ["20.0", "21.0"],  # ambiguous
        ["20.0.0.rhlw-00001"],  # the build itself
        ["20.0.0.rhlw-00000"],  # another Lightwell build
    ],
)
def test_pedigree_base_version_rejects_ancestor_that_cannot_be_the_base(
    ancestor_versions: list[str], caplog: pytest.LogCaptureFixture
) -> None:
    sbom = _pnc_sbom(G, A, "20.0.0.rhlw-00001", [_ancestor(G, A, v) for v in ancestor_versions])
    with caplog.at_level(logging.WARNING, logger="fath_cuan.sbom"):
        assert pedigree_base_version(sbom, G, A, "20.0.0.rhlw-00001") is None
    assert "guava:20.0.0.rhlw-00001" in caplog.text


def test_pedigree_base_version_other_build_in_sbom() -> None:
    sbom = _pnc_sbom(G, A, "20.0.0.rhlw-00001", [_ancestor(G, A, "20.0")])
    assert pedigree_base_version(sbom, G, A, "19.0.0.rhlw-00001") is None
    assert pedigree_base_version(None, G, A, "20.0.0.rhlw-00001") is None


# ── with_sbom_upstream_version ───────────────────────────────────────────────

_GUAVA_GAV_INDEX = {
    "buildId": "B1",
    "created": "2026-11-27T10:00:00+00:00",
    "primaryGav": "com.google.guava:guava:20.0.0.rhlw-00001",
    "gavs": ["com.google.guava:guava:20.0.0.rhlw-00001"],
    "vulns": ["CVE-2023-2976"],
}
_GUAVA_SBOM = _pnc_sbom(G, A, "20.0.0.rhlw-00001", [_ancestor(G, A, "20.0")])


def test_with_sbom_upstream_version_gav_index() -> None:
    result = with_sbom_upstream_version(_GUAVA_GAV_INDEX, _GUAVA_SBOM)
    assert (result.status, result.pedigree_base) == (SBOM_UPSTREAM_APPLIED, "20.0")
    assert result.index_data == {**_GUAVA_GAV_INDEX, "upstreamVersion": "20.0"}
    assert "upstreamVersion" not in _GUAVA_GAV_INDEX  # input not mutated
    # index migrate (SBOM and VEX generation) carries the same base.
    assert migrate_document(result.index_data)["version"]["upstream"] == "20.0"


def test_with_sbom_upstream_version_build_index() -> None:
    build_index = migrate_document(_GUAVA_GAV_INDEX)
    assert build_index["version"]["upstream"] == "20.0.0"  # derived by stripping
    result = with_sbom_upstream_version(build_index, _GUAVA_SBOM)
    assert result.status == SBOM_UPSTREAM_APPLIED
    assert result.index_data["version"] == {**build_index["version"], "upstream": "20.0"}


def test_with_sbom_upstream_version_replaces_derived_value() -> None:
    """A stated upstream version equal to the version without its suffix is derived."""
    result = with_sbom_upstream_version(
        {**_GUAVA_GAV_INDEX, "upstream_version": "20.0.0"}, _GUAVA_SBOM
    )
    assert result.status == SBOM_UPSTREAM_APPLIED
    assert result.index_data["upstreamVersion"] == "20.0"
    assert "upstream_version" not in result.index_data


def test_with_sbom_upstream_version_keeps_explicit_value(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A hand-set upstream version survives a stale (pre-fix) SBOM ancestor."""
    gav = "com.google.guava:guava:32.1.2.jre-rhlw-00001"
    index = {**_GUAVA_GAV_INDEX, "primaryGav": gav, "gavs": [gav], "upstreamVersion": "32.1.2-jre"}
    stale = _pnc_sbom(G, A, "32.1.2.jre-rhlw-00001", [_ancestor(G, A, "32.1.2.jre")])
    with caplog.at_level(logging.WARNING, logger="fath_cuan.workflow"):
        result = with_sbom_upstream_version(index, stale)
    assert result.status == SBOM_UPSTREAM_EXPLICIT_KEPT
    assert result.index_data == index
    assert result.pedigree_base == "32.1.2.jre"
    assert "32.1.2-jre" in caplog.text


_PYPI_BUILD_INDEX = {
    "buildId": "P1",
    "ecosystem": "pypi",
    "version": {"upstream": "7.6.12", "full": "7.6.12+rhlw.1", "b": 1, "n": 0},
    "primaryPurl": "pkg:pypi/coverage@7.6.12%2Brhlw.1",
    "purls": ["pkg:pypi/coverage@7.6.12%2Brhlw.1"],
    "vulns": ["CVE-2024-25710"],
}


@pytest.mark.parametrize(
    ("index", "sbom", "status"),
    [
        (_GUAVA_GAV_INDEX, None, SBOM_UPSTREAM_NO_SBOM),
        (
            _GUAVA_GAV_INDEX,
            _pnc_sbom(G, A, "20.0.0.rhlw-00001", None),
            SBOM_UPSTREAM_NO_USABLE_ANCESTOR,
        ),
        (_GUAVA_GAV_INDEX, [], SBOM_UPSTREAM_NO_USABLE_ANCESTOR),  # SBOM JSON that isn't an object
        (_PYPI_BUILD_INDEX, _GUAVA_SBOM, SBOM_UPSTREAM_NOT_MAVEN),
        ({"buildId": "X", "vulns": []}, _GUAVA_SBOM, SBOM_UPSTREAM_UNPARSEABLE_INDEX),
        ({**_GUAVA_GAV_INDEX, "primaryGav": 42}, _GUAVA_SBOM, SBOM_UPSTREAM_UNPARSEABLE_INDEX),
    ],
)
def test_with_sbom_upstream_version_unchanged(index: dict, sbom: Any, status: str) -> None:
    result = with_sbom_upstream_version(index, sbom)
    assert (result.index_data, result.status) == (index, status)


def test_with_sbom_upstream_version_says_why_the_index_is_unparseable() -> None:
    result = with_sbom_upstream_version({"buildId": "X", "vulns": []}, _GUAVA_SBOM)
    assert result.status == SBOM_UPSTREAM_UNPARSEABLE_INDEX
    assert "primaryGav" in result.detail


def test_conflicting_upstream_version_keys_are_rejected() -> None:
    """Both spellings with different values: pydantic would silently keep one."""
    index = {**_GUAVA_GAV_INDEX, "upstreamVersion": "20.0", "upstream_version": "20.0.0"}
    with pytest.raises(ValueError, match="both set"):
        InputDocument.from_dict(index)
    result = with_sbom_upstream_version(index, _GUAVA_SBOM)
    assert result.status == SBOM_UPSTREAM_UNPARSEABLE_INDEX
    assert "upstreamVersion and upstream_version" in result.detail
    # The same value under both spellings is fine.
    same = {**_GUAVA_GAV_INDEX, "upstreamVersion": "20.0", "upstream_version": "20.0"}
    assert InputDocument.from_dict(same).upstream_version == "20.0"


def test_pedigree_base_version_strips_whitespace() -> None:
    sbom = _pnc_sbom(G, A, "20.0.0.rhlw-00001", [_ancestor(G, A, "20.0 ")])
    assert pedigree_base_version(sbom, G, A, "20.0.0.rhlw-00001") == "20.0"


def test_primary_coordinate() -> None:
    assert primary_coordinate(_GUAVA_GAV_INDEX).name == "com.google.guava:guava"
    built = primary_coordinate(migrate_document(_GUAVA_GAV_INDEX))
    assert (built.name, built.version) == ("com.google.guava:guava", "20.0.0.rhlw-00001")
    with pytest.raises(ValueError):
        primary_coordinate({"buildId": "X", "vulns": []})


@patch("fath_cuan.converters.osv._fetch_nvd", return_value=None)
@patch("fath_cuan.converters.osv._fetch_upstream_osv", return_value=None)
def test_osv_advisory_names_the_sbom_base(mock_osv: object, mock_nvd: object) -> None:
    """guava 20.0.0.rhlw-00001: the advisory names 20.0, not 20.0.0 (LWLP-6380)."""
    index = with_sbom_upstream_version(
        {**_GUAVA_GAV_INDEX, "advisoryId": "RHLW-2026-0000000000000001"}, _GUAVA_SBOM
    ).index_data
    (record,) = process_osv(index)
    affected = record["affected"][0]
    assert affected["database_specific"]["lightwell"]["backport_base_version"] == "20.0"
    assert affected["versions"] == ["20.0"]
    assert affected["ranges"][0]["events"] == [{"introduced": "0"}, {"fixed": "20.0.0.rhlw-00001"}]
    assert "com.google.guava:guava 20.0 from" in record["details"]


# ── multi-module builds: the SBOM base belongs to the primary's version ─────

_MULTI_GAV_INDEX = {
    "buildId": "M1",
    "created": "2026-12-04T10:00:00+00:00",
    "advisoryId": "RHLW-2026-0000000000000002",
    "primaryGav": "a:x:2.0.0.rhlw-00001",
    "gavs": ["a:x:2.0.0.rhlw-00001", "a:y:1.5.0.rhlw-00001", "a:z:2.0.0.rhlw-00001"],
    "vulns": ["CVE-2024-25710"],
}
_MULTI_SBOM = _pnc_sbom("a", "x", "2.0.0.rhlw-00001", [_ancestor("a", "x", "2.0")])
# a:x and a:z share the primary's version (2.0.0.rhlw-00001): base 2.0 from the
# SBOM. a:y has a version of its own: its base comes from 1.5.0.rhlw-00001.
_MULTI_BASES = {"a:x": "2.0", "a:y": "1.5.0", "a:z": "2.0"}


@pytest.mark.parametrize("module", sorted(_MULTI_BASES))
@patch("fath_cuan.converters.osv._fetch_nvd", return_value=None)
@patch("fath_cuan.converters.osv._fetch_upstream_osv", return_value=None)
def test_osv_multi_module_base(mock_osv: object, mock_nvd: object, module: str) -> None:
    index = with_sbom_upstream_version(_MULTI_GAV_INDEX, _MULTI_SBOM).index_data
    (record,) = process_osv(index, module_vulns={module: ["CVE-2024-25710"]})
    affected = record["affected"][0]
    assert affected["package"]["name"] == module
    assert (
        affected["database_specific"]["lightwell"]["backport_base_version"] == _MULTI_BASES[module]
    )


@pytest.mark.parametrize("shape", ["gav-index", "build-index"])
def test_vex_multi_module_base(shape: str) -> None:
    index = with_sbom_upstream_version(_MULTI_GAV_INDEX, _MULTI_SBOM).index_data
    with patch.object(vex_converter, "_build_vex_documents") as build:
        if shape == "gav-index":
            vex_converter.convert(InputDocument.from_dict(index))
        else:
            vex_converter.convert_build_index(BuildIndex.from_dict(migrate_document(index)))
    coords = build.call_args.args[1]
    assert {c.name: c.base_version for c in coords} == _MULTI_BASES


@patch("fath_cuan.converters.osv._fetch_nvd", return_value=None)
@patch("fath_cuan.converters.osv._fetch_upstream_osv", return_value=None)
def test_placement_unaffected_by_module_bases(mock_osv: object, mock_nvd: object) -> None:
    """Placement matches module names only; the per-module base doesn't change it."""
    index = with_sbom_upstream_version(_MULTI_GAV_INDEX, _MULTI_SBOM).index_data
    assert resolve_module_vulns(index) == resolve_module_vulns(_MULTI_GAV_INDEX)
