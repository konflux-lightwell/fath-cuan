"""Ecosystem-specific coordinate handling for OSV/VEX generation.

fath-cuan started life as a Maven-only converter. This module isolates the
per-ecosystem rules (coordinate parsing, PURL construction, upstream base
version derivation, and the OSV ``package.ecosystem`` label) behind a single
:class:`Coordinate` value object so the OSV converter can serve both Maven and
PyPI from one code path.

The Maven helpers here are the canonical implementations that
``fath_cuan.converters.osv`` re-exports (``_parse_gav`` / ``_base_version``)
so their behaviour — and the exact Java OSV output — is unchanged.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from packageurl import PackageURL

# Normalized (lowercase) ecosystem key -> OSV `package.ecosystem` label.
# OSV uses "Maven" and "PyPI" as its canonical ecosystem names.
_OSV_ECOSYSTEM = {
    "maven": "Maven",
    "pypi": "PyPI",
}

SUPPORTED_ECOSYSTEMS = frozenset(_OSV_ECOSYSTEM)


@dataclass(frozen=True)
class Coordinate:
    """A resolved package coordinate, ecosystem-agnostic for the converter.

    Attributes:
        ecosystem: Normalized lowercase key (``"maven"`` | ``"pypi"``).
        name: OSV ``package.name`` — ``"group:artifact"`` for Maven, the
            PEP 503-normalized project name for PyPI.
        version: The full remediated version — becomes the OSV ``fixed`` event.
        base_version: The upstream base version — becomes the OSV id suffix,
            ``versions[]`` entry, and ``backport_base_version`` metadata.
        purl: The Package URL at the full remediated version.
    """

    ecosystem: str
    name: str
    version: str
    base_version: str
    purl: str

    @property
    def osv_ecosystem(self) -> str:
        """The OSV ``package.ecosystem`` label (e.g. ``"Maven"``, ``"PyPI"``)."""
        return _OSV_ECOSYSTEM[self.ecosystem]


# ---------------------------------------------------------------------------
# Maven
# ---------------------------------------------------------------------------


def parse_gav(gav: str) -> tuple[str, str, str]:
    """Split a Maven GAV string ('group:artifact:version') into its parts."""
    parts = gav.split(":")
    if len(parts) != 3:
        raise ValueError(f"Invalid GAV format, expected 'group:artifact:version': {gav}")
    return parts[0], parts[1], parts[2]


_RHLW_SUFFIX_RE = re.compile(r"^(?P<base>.+?)[.-]rhlw-(?:\w+-)?\d+(?:-n-\d+)?$")
# A Red Hat Enterprise Maven rebuild qualifier (e.g. "4.4.8.redhat-00001").
# Stacking one under an rhlw suffix ("1.0.0.redhat-00001-rhlw-00001") is
# discussed as a hypothetical future form in the security-identity ADR but is
# not part of the grammar this parser enumerates; see the raise below.
_REDHAT_QUALIFIER_RE = re.compile(r"[-.]redhat-\d+$")


def maven_base_version(version: str) -> str:
    """Strip the rhlw qualifier from a Maven version to get the upstream base.

    The separator before ``rhlw`` is positional, not fixed: an OSGi-qualified
    upstream version (``major.minor.micro.qualifier``, e.g. ``1.0.0.Final``)
    already occupies the fourth dot segment, so the suffix attaches with a
    hyphen (``1.0.0.Final-rhlw-00002``); unqualified versions use a dot
    (``1.0.0.rhlw-00001``). Once the suffix starts, dashes are used throughout,
    including the optional novel marker (``-n-00001``), so the full version
    stays OSGi-compatible by construction. An optional intermediate tag
    (e.g. ``rhlw-dp-00002``) is also accepted.

    Counter width is not fixed either: any number of digits is accepted, since
    zero-padding is a producer convention that must not become a parser
    requirement.

    Raises:
        ValueError: When the version carries stacked rhlw suffixes. Stripping
            one layer would yield a "base" that is itself a Lightwell build,
            which would silently defeat downstream base-vs-full guards.
        ValueError: When the resolved base carries a Red Hat Enterprise Maven
            rebuild qualifier (``redhat-NNNNN``). That stacking is a
            hypothetical future form outside this parser's enumerated grammar;
            resolving it to the rebuild version would silently mis-base
            advisories, so it fails loudly pending a deliberate grammar
            extension.
    """
    m = _RHLW_SUFFIX_RE.match(version)
    if not m:
        return version
    base = m.group("base")
    if _RHLW_SUFFIX_RE.match(base):
        raise ValueError(
            f"version {version!r} carries stacked rhlw suffixes; the upstream "
            f"base would itself be a Lightwell build ({base!r})"
        )
    if _REDHAT_QUALIFIER_RE.search(base):
        raise ValueError(
            f"version {version!r} stacks an rhlw suffix on a Red Hat "
            f"Enterprise rebuild ({base!r}); this form is not part of the "
            f"enumerated grammar — extend the parser deliberately if it "
            f"becomes real"
        )
    return base


_OSGI_RE = re.compile(r"^(\d+)(?:[.\-_]?(\d+))?(?:[.\-_]?(\d+))?(?:[.\-_]?(.+))?$")


def osgi_version(version: str) -> str:
    """The OSGi form PME/GME give a Maven version (their default ``versionOsgi=true``).

    Pads to three numbers and joins the qualifier with ``.``, other separators
    in the qualifier becoming ``-``: ``9.7`` -> ``9.7.0``, ``32.1.2-jre`` ->
    ``32.1.2.jre``, ``1.0M10`` -> ``1.0.0.M10``, ``2.4.0-b180830.0359`` ->
    ``2.4.0.b180830-0359``. A Lightwell build carries its upstream version in
    this form, so stripping the ``rhlw`` suffix yields the OSGi form, which is
    not always the version Maven Central publishes (LWLP-5842). Returns the
    version unchanged when it doesn't start with a number.
    """
    m = _OSGI_RE.match(version)
    if not m:
        return version
    major, minor, micro, qualifier = m.groups()
    out = f"{major}.{minor or 0}.{micro or 0}"
    return f"{out}.{re.sub(r'[^A-Za-z0-9_-]', '-', qualifier)}" if qualifier else out


def module_upstream_version(
    module_version: str, primary_version: str, upstream_version: str | None
) -> str | None:
    """The build's upstream version, for a module released at the primary's version.

    A build index carries one upstream version, that of its primary module. A
    module released at the same version comes from the same upstream release
    and shares it. A module with a version of its own gets ``None``, so its base
    comes from its own version and a multi-module build never names the
    primary's upstream release for it.
    """
    if upstream_version and module_version == primary_version:
        return upstream_version
    return None


def maven_coordinate(primary_gav: str, upstream_version: str | None = None) -> Coordinate:
    """Resolve a Maven GAV (+ optional explicit upstream version) to a Coordinate.

    Without *upstream_version* the base is the version without its ``rhlw``
    suffix: the OSGi form of the upstream version (``20.0.0`` for ``20.0``,
    ``32.1.2.jre`` for ``32.1.2-jre``). Callers that know the exact upstream
    version, such as the PNC SBOM pedigree (:mod:`fath_cuan.sbom`), pass it.
    """
    group_id, artifact_id, version = parse_gav(primary_gav)
    base = upstream_version if upstream_version else maven_base_version(version)
    name = f"{group_id}:{artifact_id}"
    purl = PackageURL(
        type="maven", namespace=group_id, name=artifact_id, version=version
    ).to_string()
    return Coordinate(
        ecosystem="maven",
        name=name,
        version=version,
        base_version=base,
        purl=purl,
    )


# ---------------------------------------------------------------------------
# PyPI
# ---------------------------------------------------------------------------


def pep503_normalize(name: str) -> str:
    """Normalize a Python project name per PEP 503.

    Lowercase and collapse any run of ``-``, ``_`` or ``.`` to a single ``-``.
    OSV scanners (pip-audit, osv-scanner, Dependabot) match on the normalized
    name, so an un-normalized PURL would silently fail to match the fix.
    """
    return re.sub(r"[-_.]+", "-", name).lower()


def pypi_base_version(version: str) -> str:
    """Return the upstream base of a PEP 440 version by stripping the local segment.

    The remediated local version uses ``+`` as the local-version delimiter
    (e.g. ``7.6.12+rhlw.1`` -> ``7.6.12``).
    """
    return version.split("+", 1)[0]


def pypi_coordinate(name: str, version: str, upstream_version: str | None = None) -> Coordinate:
    """Resolve a PyPI project name + version (+ optional upstream) to a Coordinate.

    The PURL is built with ``packageurl`` so the PEP 440 local-version ``+`` is
    percent-encoded to ``%2B`` (canonical PURL serialization).
    """
    norm = pep503_normalize(name)
    base = upstream_version if upstream_version else pypi_base_version(version)
    purl = PackageURL(type="pypi", name=norm, version=version).to_string()
    return Coordinate(
        ecosystem="pypi",
        name=norm,
        version=version,
        base_version=base,
        purl=purl,
    )


# ---------------------------------------------------------------------------
# PURL parsing (for the unified build-index path)
# ---------------------------------------------------------------------------


def parse_purl(purl: str) -> tuple[str, str, str]:
    """Parse a PURL into ``(ecosystem, coordinate, version)``.

    ``coordinate`` is the type-specific coordinate string with qualifiers and
    subpath removed: ``"group/artifact"`` for Maven, ``"name"`` for PyPI. The
    version is percent-decoded (so ``%2B`` becomes ``+``). Raises ``ValueError``
    on a malformed or versionless PURL.
    """
    try:
        parsed = PackageURL.from_string(purl)
    except ValueError as e:
        raise ValueError(f"Invalid PURL '{purl}': {e}") from e
    if not parsed.version:
        raise ValueError(f"Invalid PURL, missing '@version': {purl}")
    ecosystem = parsed.type.lower()
    coord = f"{parsed.namespace}/{parsed.name}" if parsed.namespace else parsed.name
    return ecosystem, coord, parsed.version


def coordinate_from_purl(
    purl: str, ecosystem: str | None = None, upstream_version: str | None = None
) -> Coordinate:
    """Resolve a Coordinate from a PURL, validating against an expected ecosystem.

    If ``ecosystem`` is provided it must match the PURL's type (case-insensitive);
    a mismatch is a ``ValueError`` so a mislabeled build-index fails loudly.
    """
    purl_ecosystem, coord, version = parse_purl(purl)
    if ecosystem is not None and purl_ecosystem != ecosystem.lower():
        raise ValueError(
            f"PURL ecosystem '{purl_ecosystem}' does not match expected '{ecosystem}': {purl}"
        )
    if purl_ecosystem == "maven":
        # coord is "group/artifact"; OSV name is "group:artifact".
        if coord.count("/") != 1:
            raise ValueError(f"Invalid Maven PURL coordinate '{coord}': {purl}")
        return maven_coordinate(f"{coord.replace('/', ':')}:{version}", upstream_version)
    if purl_ecosystem == "pypi":
        return pypi_coordinate(coord, version, upstream_version)
    raise ValueError(f"Unsupported PURL ecosystem '{purl_ecosystem}': {purl}")
