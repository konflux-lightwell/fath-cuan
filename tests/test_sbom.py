"""Upstream base version from the PNC SBOM pedigree (LWLP-5842)."""

import logging
from typing import Any
from unittest.mock import patch

import pytest

from fath_cuan.index_builder import migrate_document
from fath_cuan.sbom import pedigree_base_version
from fath_cuan.workflow import process_osv, with_sbom_upstream_version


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
    index, base = with_sbom_upstream_version(_GUAVA_GAV_INDEX, _GUAVA_SBOM)
    assert base == "20.0"
    assert index == {**_GUAVA_GAV_INDEX, "upstreamVersion": "20.0"}
    assert "upstreamVersion" not in _GUAVA_GAV_INDEX  # input not mutated
    # index migrate (SBOM and VEX generation) carries the same base.
    assert migrate_document(index)["version"]["upstream"] == "20.0"


def test_with_sbom_upstream_version_build_index() -> None:
    build_index = migrate_document(_GUAVA_GAV_INDEX)
    assert build_index["version"]["upstream"] == "20.0.0"  # stripped
    index, base = with_sbom_upstream_version(build_index, _GUAVA_SBOM)
    assert base == "20.0"
    assert index["version"] == {**build_index["version"], "upstream": "20.0"}


def test_with_sbom_upstream_version_replaces_index_value(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="fath_cuan.workflow"):
        index, base = with_sbom_upstream_version(
            {**_GUAVA_GAV_INDEX, "upstream_version": "20.0.0"}, _GUAVA_SBOM
        )
    assert base == "20.0"
    assert index["upstreamVersion"] == "20.0"
    assert "upstream_version" not in index
    assert "20.0.0" in caplog.text


@pytest.mark.parametrize(
    ("index", "sbom"),
    [
        (_GUAVA_GAV_INDEX, None),
        (_GUAVA_GAV_INDEX, _pnc_sbom(G, A, "20.0.0.rhlw-00001", None)),
        (
            {
                "buildId": "P1",
                "ecosystem": "pypi",
                "version": {"upstream": "7.6.12", "full": "7.6.12+rhlw.1", "b": 1, "n": 0},
                "primaryPurl": "pkg:pypi/coverage@7.6.12%2Brhlw.1",
                "purls": ["pkg:pypi/coverage@7.6.12%2Brhlw.1"],
                "vulns": ["CVE-2024-25710"],
            },
            _GUAVA_SBOM,
        ),
    ],
)
def test_with_sbom_upstream_version_unchanged(index: dict, sbom: dict | None) -> None:
    assert with_sbom_upstream_version(index, sbom) == (index, None)


@patch("fath_cuan.converters.osv._fetch_nvd", return_value=None)
@patch("fath_cuan.converters.osv._fetch_upstream_osv", return_value=None)
def test_osv_advisory_names_the_sbom_base(mock_osv: object, mock_nvd: object) -> None:
    """guava 20.0.0.rhlw-00001: the advisory names 20.0, not 20.0.0 (LWLP-6380)."""
    index, _ = with_sbom_upstream_version(
        {**_GUAVA_GAV_INDEX, "advisoryId": "RHLW-2026-0000000000000001"}, _GUAVA_SBOM
    )
    (record,) = process_osv(index)
    affected = record["affected"][0]
    assert affected["database_specific"]["lightwell"]["backport_base_version"] == "20.0"
    assert affected["versions"] == ["20.0"]
    assert affected["ranges"][0]["events"] == [{"introduced": "0"}, {"fixed": "20.0.0.rhlw-00001"}]
    assert "com.google.guava:guava 20.0 from" in record["details"]
