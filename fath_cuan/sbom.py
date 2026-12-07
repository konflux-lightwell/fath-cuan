"""The upstream base version of a Maven build, from its PNC CycloneDX SBOM (LWLP-5842).

PME/GME publish a Lightwell build in OSGi form: ``20.0`` builds as
``20.0.0.rhlw-00001`` and ``32.1.2-jre`` as ``32.1.2.jre-rhlw-00001``. Stripping
the ``rhlw`` suffix therefore gives the OSGi form (``20.0.0``, ``32.1.2.jre``),
which is not the version Maven Central publishes. PNC records the exact
upstream version in the SBOM subject's ``pedigree.ancestors``; it is the base
the OSV advisory, the VEX and the enriched SBOM name.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

from packageurl import PackageURL

from fath_cuan.ecosystems import maven_base_version, osgi_version

logger = logging.getLogger(__name__)


def _subject(sbom: Mapping[str, Any], group_id: str, artifact_id: str, version: str) -> Any:
    """The SBOM component describing the build (PNC: ``components[0]``)."""
    candidates = [(sbom.get("metadata") or {}).get("component"), *(sbom.get("components") or [])]
    for comp in candidates:
        if not isinstance(comp, Mapping):
            continue
        if (comp.get("group"), comp.get("name"), comp.get("version")) == (
            group_id,
            artifact_id,
            version,
        ):
            return comp
    return None


def _ancestor_gav(ancestor: Mapping[str, Any]) -> tuple[Any, Any, Any]:
    """(group, name, version) of an ancestor, from its fields or else its purl."""
    group, name, version = ancestor.get("group"), ancestor.get("name"), ancestor.get("version")
    purl = ancestor.get("purl")
    if (not group or not name or not version) and isinstance(purl, str):
        try:
            parsed = PackageURL.from_string(purl)
        except ValueError:
            return group, name, version
        if parsed.type == "maven":
            group = group or parsed.namespace
            name = name or parsed.name
            version = version or parsed.version
    return group, name, version


def pedigree_base_version(
    sbom: Mapping[str, Any] | None, group_id: str, artifact_id: str, version: str
) -> str | None:
    """The upstream version a Maven build was made from, as its SBOM pedigree records it.

    Reads ``pedigree.ancestors`` of the SBOM component for
    ``group_id:artifact_id:version`` and returns the version of the ancestor
    that is the same package. Returns ``None`` (the caller keeps the stripped
    base) when the SBOM has no such component or ancestor, or when the
    ancestor can't be the base of this build:

    - more than one ancestor version for the package (ambiguous);
    - the ancestor is the build itself or another Lightwell build;
    - its OSGi form differs from the build version without its ``rhlw``
      suffix, so it names another upstream release.

    An SBOM made before the PNC fix records the OSGi form as the ancestor
    (``32.1.2.jre``); that is returned as is and equals the stripped base.
    """
    if not isinstance(sbom, Mapping):
        return None
    subject = _subject(sbom, group_id, artifact_id, version)
    if subject is None:
        logger.debug("SBOM has no component %s:%s:%s", group_id, artifact_id, version)
        return None
    ancestors = (subject.get("pedigree") or {}).get("ancestors") or []
    found = {
        v.strip()
        for g, n, v in (_ancestor_gav(a) for a in ancestors if isinstance(a, Mapping))
        if (g, n) == (group_id, artifact_id) and isinstance(v, str) and v.strip()
    }
    if not found:
        return None
    gav = f"{group_id}:{artifact_id}:{version}"
    if len(found) > 1:
        logger.warning("SBOM pedigree of %s names several ancestor versions %s", gav, sorted(found))
        return None
    (base,) = found
    try:
        stripped = maven_base_version(version)
    except ValueError:
        return None
    try:
        is_lightwell_build = base == version or maven_base_version(base) != base
    except ValueError:
        is_lightwell_build = True
    if is_lightwell_build:
        logger.warning("SBOM pedigree ancestor %s of %s is a Lightwell build", base, gav)
        return None
    if osgi_version(base) != osgi_version(stripped):
        logger.warning(
            "SBOM pedigree ancestor %s of %s doesn't match the build's upstream version %s",
            base,
            gav,
            stripped,
        )
        return None
    return base
