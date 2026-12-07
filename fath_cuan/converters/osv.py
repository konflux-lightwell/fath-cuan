from __future__ import annotations

import concurrent.futures
import contextlib
import copy
import http.client
import json
import logging
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from typing import Any

from packageurl import PackageURL
from packaging.version import InvalidVersion, Version

from fath_cuan.advisory_id import derive_advisory_id
from fath_cuan.ecosystems import (
    Coordinate,
    coordinate_from_purl,
    maven_base_version,
    maven_coordinate,
    module_upstream_version,
    parse_gav,
    parse_purl,
    pep503_normalize,
)
from fath_cuan.jira.client import JiraClient
from fath_cuan.jira.models import VulnerabilityData
from fath_cuan.models.build_index import BuildIndex
from fath_cuan.models.input import InputDocument
from fath_cuan.models.osv import (
    AffectedEntry,
    Credit,
    DatabaseSpecific,
    Event,
    LightwellMeta,
    OSVDocument,
    Package,
    Range,
    Reference,
    Severity,
)
from fath_cuan.osidb import OsidbClient, extract_osidb_metadata

_OSV_ID_PREFIX = "x_RHLW-"
_OSV_API = "https://api.osv.dev/v1/vulns"
_NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# osv.dev lookups decide module placement, so a failed lookup must not be
# mistaken for "no package data". Transient failures (429, 5xx, network,
# timeout) are retried; if they persist, UpstreamFetchError is raised.
_OSV_FETCH_ATTEMPTS = 3
_OSV_RETRY_BASE_DELAY = 1.0
_OSV_RETRY_MAX_DELAY = 10.0

logger = logging.getLogger(__name__)


# Per-run caches (LWLP-6012): one generate-security-metadata run builds the
# placement, the OSV advisories and the VEX from the same lookups, so each ID is
# fetched once. Only definitive answers are cached (a record, or "not found");
# failed lookups never are. Callers get copies, so they cannot change the cache.
_CACHE_LOCK = threading.Lock()
_UPSTREAM_CACHE: dict[str, dict[str, Any] | None] = {}
_ADVISORY_CACHE: dict[tuple[str, str], list[dict[str, Any]]] = {}
_NVD_CACHE: dict[str, dict[str, Any] | None] = {}


# Safety bound for the paginated advisory query (one page holds many records).
_OSV_QUERY_MAX_PAGES = 20


def clear_caches() -> None:
    """Forget every cached osv.dev and NVD lookup.

    The caches serve one build: placement, OSV and VEX ask for the same IDs.
    They are per process, so a process handles one build at a time. Each
    build starts with empty caches: :func:`fath_cuan.workflow.resolve_module_vulns`
    clears them, and so does :func:`fath_cuan.workflow.process_osv` when the
    caller didn't place the vulnerabilities first. Tests clear them around
    every test.
    """
    with _CACHE_LOCK:
        _UPSTREAM_CACHE.clear()
        _ADVISORY_CACHE.clear()
        _NVD_CACHE.clear()


class UpstreamFetchError(RuntimeError):
    """An osv.dev lookup failed for a reason other than "record not found".

    Raised instead of returning None so that callers placing vulnerabilities
    on modules fail the release rather than fall back to the primary module
    (the LWLP-5917 misattribution).
    """


_ADVISORY_PATTERNS = (
    "/advisories/",
    "/advisory/",
    "nvd.nist.gov/vuln/detail/",
    "GHSA-",
    "security.netapp.com/advisory/",
    "access.redhat.com/errata/",
    "access.redhat.com/security/cve/",
)

_CVSS_TYPE_RANK = {"CVSS_V3": 3, "CVSS_V4": 2, "CVSS_V2": 1}

_REPOSITORY_URLS: dict[str, str] = {
    "maven": os.environ.get(
        "FATH_CUAN_REPOSITORY_URL_MAVEN",
        "https://packages.redhat.com/lightwell/java/remediated/",
    ),
    "pypi": os.environ.get(
        "FATH_CUAN_REPOSITORY_URL_PYPI",
        "https://packages.redhat.com/lightwell/python/remediated/",
    ),
}

# Builds carrying a Lightwell novel fix (``LW-`` ID) are released only to
# the predisclosure repositories (ADR-0055).
_PREDISCLOSURE_REPOSITORY_URLS: dict[str, str] = {
    "maven": os.environ.get(
        "FATH_CUAN_REPOSITORY_URL_MAVEN_PREDISCLOSURE",
        "https://packages.redhat.com/lightwell/java/predisclosure/",
    ),
    "pypi": os.environ.get(
        "FATH_CUAN_REPOSITORY_URL_PYPI_PREDISCLOSURE",
        "https://packages.redhat.com/lightwell/python/predisclosure/",
    ),
}


def _repository_url(ecosystem: str, vulns: list[str], override: str | None = None) -> str:
    """Repository the build is released to: *override*, else derived from *vulns*.

    A build with any ``LW-`` ID is predisclosure content; otherwise it is
    remediated content. The value is only written into the records
    (``database_specific.lightwell.repository_url``); it doesn't decide where
    they are published. slan-cuan's publish gate sends a build with any ``LW-``
    ID only to predisclosure distributions, whatever this value says. For such
    a build an *override* (slan-cuan's ``--repository-url``, empty in the
    release pipeline) must point to predisclosure, or the records name the
    wrong repository.
    """
    if override:
        return override
    if any(v.startswith("LW-") for v in vulns):
        return _PREDISCLOSURE_REPOSITORY_URLS.get(ecosystem, "")
    return _REPOSITORY_URLS.get(ecosystem, "")


_REGISTRY_NAMES: dict[str, str] = {
    "maven": "Maven Central",
    "pypi": "PyPI",
}

_PUBLIC_HOST_SUFFIXES = (
    "nvd.nist.gov",
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "osv.dev",
    "spring.io",
    "apache.org",
    "cve.org",
    "access.redhat.com",
    "packages.redhat.com",
)


# Backward-compatible aliases. The canonical implementations now live in
# fath_cuan.ecosystems; these names are kept because tests and the Java OSV
# behaviour they pin import them from this module.
_parse_gav = parse_gav
_base_version = maven_base_version


_OSV_QUERY = "https://api.osv.dev/v1/query"

# osv.dev CVE records usually carry only GIT ranges; the Maven/PyPI package
# names and ECOSYSTEM ranges live on the GHSA aliases. Cap the alias fan-out.
_ALIAS_PREFIXES = ("GHSA-",)
_MAX_ALIAS_FETCHES = 5


def _fetch_lightwell_advisories(package_name: str, osv_ecosystem: str) -> list[dict[str, Any]]:
    """Fetch published Lightwell advisories for a package from osv.dev.

    POSTs to the OSV query API scoped to the ``Red Hat Lightwell:<ecosystem>``
    ecosystem, following ``next_page_token`` until the last page, and returns
    the full advisory records (typically 0-5 per package). The range-overlap guard
    (:func:`_nonoverlapping_introduced`) depends on this answer, so a failed
    query is retried and then raised as :class:`UpstreamFetchError`; it is never
    read as "no advisories", which would leave the new advisory at
    ``introduced: 0`` and overlap other release lines (LWLP-6012).
    """
    key = (package_name, osv_ecosystem)
    with _CACHE_LOCK:
        if key in _ADVISORY_CACHE:
            return copy.deepcopy(_ADVISORY_CACHE[key])
    ecosystem = f"Red Hat Lightwell:{osv_ecosystem}"
    what = f"osv.dev query for {package_name} advisories"
    logger.debug("Fetching Lightwell advisories for %s in %s", package_name, ecosystem)
    results: list[dict[str, Any]] = []
    query: dict[str, Any] = {"package": {"name": package_name, "ecosystem": ecosystem}}
    for _page in range(_OSV_QUERY_MAX_PAGES):
        req = urllib.request.Request(
            _OSV_QUERY,
            data=json.dumps(query).encode(),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        answer = _osv_request(req, what, none_on_404=False) or {}
        results.extend(answer.get("vulns", []))
        token = answer.get("next_page_token")
        if not token:
            break
        query = {**query, "page_token": token}
    else:
        raise UpstreamFetchError(f"{what} failed: more than {_OSV_QUERY_MAX_PAGES} pages")
    logger.debug("Found %d existing advisory/ies for %s", len(results), package_name)
    with _CACHE_LOCK:
        _ADVISORY_CACHE[key] = results
    return copy.deepcopy(results)


def _nonoverlapping_introduced(
    current_fixed: str,
    cve_ids: list[str],
    existing_advisories: list[dict[str, Any]],
    package_name: str,
    fallback_introduced: str,
    base_version: str | None = None,
    osv_ecosystem: str = "",
) -> str:
    """Compute a non-overlapping ``introduced`` version.

    When multiple advisories fix the same CVE across different version
    branches of a package, their ECOSYSTEM ranges must not overlap.

    Uses the scope-to-own-base strategy: sets ``introduced`` to the
    advisory's own ``base_version``, which sorts below every lower
    branch's remediated build. This avoids the tiling bug where
    ``introduced`` set to a previous sibling's ``fixed`` still reports
    that build as affected (because ``introduced`` is inclusive per the
    OSV spec).

    Safety rule: only raise ``introduced`` when every sibling
    remediated build that would drop out of the range already fixes
    ALL of this advisory's CVEs. If any excluded build is missing
    even one CVE, keep ``fallback_introduced`` to avoid a false
    negative.

    The lowest branch (no siblings below it) keeps the fallback
    unchanged.

    The scoped bound must sort below the advisory's own build. An exact
    upstream base with a qualifier (``32.1.2-jre``, from the PNC SBOM
    pedigree) sorts above its OSGi-form Lightwell build
    (``32.1.2.jre-rhlw-00001``) in Maven order, so a range starting there
    would be empty (LWLP-5842). The bound is then the build's version without
    its ``rhlw`` suffix (``32.1.2.jre``, the base in OSGi form), which sorts
    below every build of that line. The upstream release itself
    (``32.1.2-jre``) still sorts above the build and stays outside the range;
    only ``versions[]`` names it. That holds for the ``"0"`` fallback too: it
    follows from the OSGi-form versions PNC keeps (LWLP-6380).
    """
    if not base_version:
        return fallback_introduced
    if _version_cmp(base_version, current_fixed) >= 0:
        try:
            line_base = _base_version(current_fixed)
        except ValueError as e:
            logger.debug(
                "introduced stays %s for %s: base %s sorts at or above the fix (%s)",
                fallback_introduced,
                current_fixed,
                base_version,
                e,
            )
            return fallback_introduced
        if _version_cmp(line_base, current_fixed) >= 0:
            logger.debug(
                "introduced stays %s for %s: neither base %s nor %s sorts below the fix",
                fallback_introduced,
                current_fixed,
                base_version,
                line_base,
            )
            return fallback_introduced
        base_version = line_base

    current_cves = set(cve_ids)

    # Collect all advisories for this package (not just same-CVE
    # siblings). The safety rule must check every remediated build
    # that would drop out of the range, regardless of CVE overlap.
    pkg_ecosystem = f"Red Hat Lightwell:{osv_ecosystem}" if osv_ecosystem else ""
    pkg_advisories: list[dict[str, Any]] = []
    for adv in existing_advisories:
        for aff in adv.get("affected", []):
            pkg = aff.get("package", {})
            name_match = pkg.get("name") == package_name
            eco_match = not pkg_ecosystem or pkg.get("ecosystem") == pkg_ecosystem
            if name_match and eco_match:
                pkg_advisories.append(adv)
                break

    if not pkg_advisories:
        return fallback_introduced

    # Determine which remediated builds would be excluded by
    # raising introduced from fallback to base_version.
    excluded_builds: list[tuple[str, set[str]]] = []
    for adv in pkg_advisories:
        adv_cves = set(adv.get("upstream", []))
        for aff in adv.get("affected", []):
            pkg = aff.get("package", {})
            if pkg.get("name") != package_name:
                continue
            if pkg_ecosystem and pkg.get("ecosystem") != pkg_ecosystem:
                continue
            lw = (aff.get("database_specific") or {}).get("lightwell") or {}
            remediated = lw.get("remediated_version")
            if not remediated:
                for rng in aff.get("ranges", []):
                    for ev in rng.get("events", []):
                        if ev.get("fixed"):
                            remediated = ev["fixed"]
            if not remediated or remediated == current_fixed:
                continue
            # Is this build inside the current range
            # [fallback_introduced, current_fixed) but outside the
            # proposed range [base_version, current_fixed)?
            in_current = (
                fallback_introduced in ("0", None)
                or _version_cmp(remediated, fallback_introduced) >= 0
            ) and _version_cmp(remediated, current_fixed) < 0
            in_proposed = (
                _version_cmp(remediated, base_version) >= 0
                and _version_cmp(remediated, current_fixed) < 0
            )
            if in_current and not in_proposed:
                excluded_builds.append((remediated, adv_cves))

    # Deduplicate: same build may appear from multiple affected entries.
    seen: set[str] = set()
    deduped: list[tuple[str, set[str]]] = []
    for build, cves in excluded_builds:
        if build not in seen:
            seen.add(build)
            deduped.append((build, cves))
    excluded_builds = deduped

    if not excluded_builds:
        # No sibling builds excluded — lowest branch keeps fallback (Rule 3).
        return fallback_introduced

    # Safety rule: every excluded build must fix ALL of this
    # advisory's CVEs. Check per-build, not against the union.
    for _build, build_cves in excluded_builds:
        if not (current_cves <= build_cves):
            return fallback_introduced

    return base_version


def _retry_delay(err: Exception, attempt: int) -> float:
    """Seconds to wait before retrying *attempt* (1-based) after *err*."""
    delay = _OSV_RETRY_BASE_DELAY * (2 ** (attempt - 1))
    if isinstance(err, urllib.error.HTTPError) and err.headers is not None:
        retry_after = err.headers.get("Retry-After")
        if retry_after:
            with contextlib.suppress(ValueError):
                delay = max(delay, float(retry_after))
    return float(min(delay, _OSV_RETRY_MAX_DELAY))


def _osv_request(req: urllib.request.Request, what: str, none_on_404: bool) -> Any:
    """Send an osv.dev request with retries; return the decoded JSON answer.

    Returns None only for HTTP 404 when *none_on_404* is set ("no record").
    Transient failures (429, 5xx, network errors, timeouts, connections
    dropped mid-response, and a body that isn't JSON, such as a proxy's error
    page) are retried up to ``_OSV_FETCH_ATTEMPTS`` times; other 4xx errors are
    not. When they persist, :class:`UpstreamFetchError` is raised.
    """
    last_err: Exception | None = None
    for attempt in range(1, _OSV_FETCH_ATTEMPTS + 1):
        logger.debug("%s (attempt %d)", what, attempt)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            if e.code == 404 and none_on_404:
                return None
            last_err = e
            # Other 4xx errors (except 429) will not change on retry.
            if 400 <= e.code < 500 and e.code != 429:
                break
        except (OSError, http.client.HTTPException, ValueError) as e:
            # URLError, timeouts, resets, connections dropped mid-response
            # (RemoteDisconnected, IncompleteRead), which urllib does not wrap,
            # and a body that isn't JSON (JSONDecodeError is a ValueError).
            last_err = e
        if attempt < _OSV_FETCH_ATTEMPTS:
            delay = _retry_delay(last_err, attempt)
            logger.warning("%s failed (%s); retrying in %.0fs", what, last_err, delay)
            time.sleep(delay)
    raise UpstreamFetchError(f"{what} failed: {last_err}") from last_err


def _fetch_upstream_osv(cve_id: str) -> dict[str, Any] | None:
    """Fetch the upstream OSV record for a CVE or GHSA ID from osv.dev.

    Returns None only when osv.dev has no record (HTTP 404). Any other
    failure is retried (see :func:`_osv_request`) and then raised as
    :class:`UpstreamFetchError`: module placement treats None as "no package
    data" and would otherwise put the CVE on the primary module. Answers are
    cached for the run.
    """
    with _CACHE_LOCK:
        if cve_id in _UPSTREAM_CACHE:
            return copy.deepcopy(_UPSTREAM_CACHE[cve_id])
    url = f"{_OSV_API}/{urllib.parse.quote(cve_id, safe='')}"
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    record: dict[str, Any] | None = _osv_request(
        req, f"osv.dev lookup for {cve_id}", none_on_404=True
    )
    if record is None:
        logger.debug("No upstream OSV record for %s", cve_id)
    with _CACHE_LOCK:
        _UPSTREAM_CACHE[cve_id] = record
    return copy.deepcopy(record)


def _fetch_nvd(cve_id: str) -> dict[str, Any] | None:
    """Fetch CVE data from NVD as a fallback for missing summary/severity.

    An answer (data or "no vulnerabilities") is cached for the run, so the OSV
    and VEX conversions don't both call the rate-limited NVD API. A failed
    request returns None and is not cached.
    """
    with _CACHE_LOCK:
        if cve_id in _NVD_CACHE:
            return copy.deepcopy(_NVD_CACHE[cve_id])
    url = f"{_NVD_API}?cveId={urllib.parse.quote(cve_id, safe='')}"
    logger.debug("Fetching NVD data for %s", cve_id)
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError) as e:
        logger.warning("NVD fetch failed for %s: %s", cve_id, e)
        return None
    vulns = data.get("vulnerabilities", [])
    result: dict[str, Any] | None = vulns[0].get("cve", {}) if vulns else None
    logger.debug(
        "Received NVD data for %s" if result else "No NVD vulnerabilities found for %s", cve_id
    )
    with _CACHE_LOCK:
        _NVD_CACHE[cve_id] = result
    return copy.deepcopy(result)


def _fetch_jira(lw_id: str, client: JiraClient | None = None) -> VulnerabilityData | None:
    """Fetch vulnerability data from JIRA for a Lightwell identifier."""
    jira = client or JiraClient()
    logger.debug("Fetching JIRA vulnerability data for %s", lw_id)
    try:
        result = jira.fetch_vulnerability(lw_id)
        if result:
            logger.debug("Found JIRA ticket %s for %s", result.key, lw_id)
        else:
            logger.debug("No matching JIRA ticket found for %s", lw_id)
        return result
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, ValueError) as e:
        logger.warning("JIRA fetch failed for %s: %s", lw_id, e)
        return None


def _jira_severity(severity_value: str) -> list[Severity]:
    """Convert a JIRA severity value to OSV Severity entries."""
    if not severity_value:
        return []
    if severity_value.startswith("CVSS:4"):
        return [Severity(type="CVSS_V4", score=severity_value)]
    if severity_value.startswith("CVSS:3"):
        return [Severity(type="CVSS_V3", score=severity_value)]
    if severity_value.startswith("CVSS:2"):
        return [Severity(type="CVSS_V2", score=severity_value)]
    return []


def _extract_severity(upstream: dict[str, Any], nvd: dict[str, Any] | None) -> list[Severity]:
    """Extract CVSS severity from upstream OSV and NVD, preferring V3.

    V3 is placed first in the returned list so that consumers which read
    only the primary entry always get the most widely-used baseline.  V4
    and V2 are included as secondary entries when available.
    """
    result: list[Severity] = []
    seen_types: set[str] = set()

    for s in upstream.get("severity", []):
        score_type = s.get("type", "")
        score = s.get("score", "")
        if score_type and score and score_type not in seen_types:
            result.append(Severity(type=score_type, score=score))
            seen_types.add(score_type)

    if nvd and "CVSS_V3" not in seen_types:
        metrics = nvd.get("metrics", {})
        for v31 in metrics.get("cvssMetricV31", []):
            vector = v31.get("cvssData", {}).get("vectorString", "")
            if vector:
                result.append(Severity(type="CVSS_V3", score=vector))
                seen_types.add("CVSS_V3")
                break

    if nvd and "CVSS_V4" not in seen_types:
        metrics = nvd.get("metrics", {})
        for v40 in metrics.get("cvssMetricV40", []):
            vector = v40.get("cvssData", {}).get("vectorString", "")
            if vector:
                result.append(Severity(type="CVSS_V4", score=vector))
                seen_types.add("CVSS_V4")
                break

    # Sort V3 to the front so the primary entry is consistent across runs.
    result.sort(key=lambda s: _CVSS_TYPE_RANK.get(s.type, 0), reverse=True)

    return result


def _classify_reference_type(url: str, original_type: str) -> str:
    """Classify a reference URL as FIX, ADVISORY, or pass through the original type."""
    if "/commit/" in url or "/commits/" in url:
        return "FIX"
    for pattern in _ADVISORY_PATTERNS:
        if pattern in url:
            return "ADVISORY"
    return original_type


def _extract_references(upstream: dict[str, Any], cve_id: str) -> list[Reference]:
    """Extract references from upstream OSV with proper type classification."""
    refs: list[Reference] = []
    seen: set[str] = set()
    for r in upstream.get("references", []):
        url = r.get("url", "")
        if not url or url in seen:
            continue
        seen.add(url)
        ref_type = _classify_reference_type(url, r.get("type", "WEB"))
        refs.append(Reference(url=url, type=ref_type))

    nvd_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    if nvd_url not in seen:
        refs.append(Reference(url=nvd_url, type="ADVISORY"))
    return refs


def _introduced_from_entry(affected: dict[str, Any]) -> str | None:
    """Return the introduced version from an affected entry's ECOSYSTEM range."""
    for r in affected.get("ranges", []):
        if r.get("type") != "ECOSYSTEM":
            continue
        for e in r.get("events", []):
            if "introduced" in e:
                return str(e["introduced"])
    return None


def _extract_introduced(
    upstream: dict[str, Any], coordinates: str, osv_ecosystem: str = "Maven"
) -> str:
    """Extract the introduced version from upstream OSV ECOSYSTEM range.

    Searches the upstream affected entries for a package in the given OSV
    ecosystem (e.g. "Maven", "PyPI") whose name matches ``coordinates``. An
    **exact** name match is always preferred. For non-normalized ecosystems a
    substring match is used as a fallback when no exact entry exists; for PyPI
    the substring fallback is **disabled** so a bare ``requests`` cannot bind to
    ``requests-oauthlib`` — exact match is authoritative there.

    For PyPI, both sides are PEP 503-normalized before comparison, so an
    upstream name in any casing/separator form (``Coverage``, ``zope.interface``)
    still matches our already-normalized coordinate — otherwise the lookup would
    silently miss and emit an over-broad ``introduced: "0"``. Falls back to "0"
    if no match yields an introduced version.
    """

    def _norm(name: str) -> str:
        return pep503_normalize(name) if osv_ecosystem == "PyPI" else name

    target = _norm(coordinates)
    entries = [
        a
        for a in upstream.get("affected", [])
        if a.get("package", {}).get("ecosystem") == osv_ecosystem
    ]
    for a in entries:  # exact match first
        if _norm(a.get("package", {}).get("name", "")) == target:
            v = _introduced_from_entry(a)
            if v is not None:
                return v
    # Substring fallback is unsafe for exact-normalized ecosystems (PyPI): a
    # single-token name like 'requests' would bind to any advisory package that
    # merely contains it (e.g. 'requests-oauthlib'). PyPI names are PEP 503-
    # normalized on both sides, so the exact pass above is authoritative — skip
    # the fallback there. Keep it only for ecosystems without such normalization.
    if osv_ecosystem != "PyPI":
        for a in entries:  # substring fallback (non-normalized ecosystems only)
            if target in _norm(a.get("package", {}).get("name", "")):
                v = _introduced_from_entry(a)
                if v is not None:
                    return v
    return "0"


def _extract_versions(
    upstream: dict[str, Any], coordinates: str, osv_ecosystem: str = "Maven"
) -> list[str]:
    """Extract the affected versions list from a matching upstream entry.

    Uses the same name-matching logic as ``_extract_introduced``. Returns the
    upstream ``versions[]`` array when found, or an empty list if no match or
    the upstream entry has no explicit version enumeration.
    """

    def _norm(name: str) -> str:
        return pep503_normalize(name) if osv_ecosystem == "PyPI" else name

    target = _norm(coordinates)
    entries = [
        a
        for a in upstream.get("affected", [])
        if a.get("package", {}).get("ecosystem") == osv_ecosystem
    ]
    for a in entries:
        if _norm(a.get("package", {}).get("name", "")) == target:
            versions = a.get("versions")
            if isinstance(versions, list) and versions:
                return [str(v) for v in versions]
    return []


def _norm_name(name: str, osv_ecosystem: str) -> str:
    """Normalize a package name for cross-source matching.

    * **PyPI** — PEP 503 (lowercase + collapse ``-_.`` runs).
    * **Maven** — casefold ``group:artifact``. Maven coordinates are
      conventionally lowercase but not guaranteed to be, and an upstream
      advisory's Maven name isn't guaranteed to use the same casing as our
      gav-index entry. Casefolding both sides before the compare stops a mere
      casing divergence from missing the match (which, for a CVE, would leave
      ``strict`` True and drop an otherwise-correct record).
    """
    return pep503_normalize(name) if osv_ecosystem == "PyPI" else name.casefold()


def _candidate_index(built_coords: list[Coordinate]) -> dict[str, Coordinate]:
    """Map normalized package name -> the Coordinate actually built for it.

    These are the artifacts the build produced (the gav-index ``gavs[]`` /
    build-index ``purls[]``). The affected module resolved from the upstream
    advisory or OSIDB is matched against this set so the OSV names the module
    that was really shipped — not the build's arbitrary primary coordinate.
    """
    index: dict[str, Coordinate] = {}
    for c in built_coords:
        index.setdefault(_norm_name(c.name, c.osv_ecosystem), c)
    return index


def _upstream_affected_names(
    upstream: dict[str, Any] | list[dict[str, Any]] | None, osv_ecosystem: str
) -> list[str]:
    """Affected package names for ``osv_ecosystem`` from upstream OSV record(s).

    *upstream* is the CVE record, or the CVE record and its GHSA alias
    records (the package names usually live on the GHSA records).
    """
    if not upstream:
        return []
    records = [upstream] if isinstance(upstream, dict) else upstream
    names: list[str] = []
    for record in records:
        for a in record.get("affected", []):
            pkg = a.get("package", {})
            if pkg.get("ecosystem") == osv_ecosystem:
                name = pkg.get("name", "")
                if name and name not in names:
                    names.append(name)
    return names


def _resolve_affected(
    upstream: dict[str, Any] | list[dict[str, Any]] | None,
    osidb_meta: dict[str, Any] | None,
    candidates: dict[str, Coordinate],
    osv_ecosystem: str,
) -> tuple[list[Coordinate], bool]:
    """Resolve a vuln's true affected module(s) to the coordinate(s) actually built.

    Returns ``(matched, strict)``:

    * **CVE (upstream advisory)** is authoritative. When it names affected
      packages in this ecosystem and at least one was built, ``strict`` is True
      and only the matched built modules are emitted. If it names packages but
      none were built, OSIDB ``components`` are consulted as a fallback before
      giving up; only when neither source can place a built module does it
      return ``([], strict=True)`` so the caller DROPS the record rather than
      fall back to the build's arbitrary primary coordinate (the ``primaryGav``
      mis-attribution this fix exists to eliminate). Upstream matching is exact
      (case-normalized per ecosystem).
    * **Novel (OSIDB components)** is advisory but fuzzy (Red Hat component names
      do not always map 1:1 to Maven coordinates), so ``strict`` is False: a
      match is used when found (incl. an unambiguous bare-artifactId), otherwise
      the caller falls back.

    A build with no enumerated modules (empty ``candidates``) is never strict —
    it falls back to the primary coordinate, preserving prior behaviour when the
    build manifest itself is unavailable.
    """
    if not candidates:
        return [], False

    def _collect(names: list[str], fuzzy: bool) -> list[Coordinate]:
        out: list[Coordinate] = []
        seen: set[str] = set()
        for n in names:
            key = _norm_name(str(n), osv_ecosystem)
            cand = candidates.get(key)
            if cand is None and fuzzy:
                # Bare-artifactId fallback (OSIDB component names don't always
                # carry the groupId). Collect ALL built modules whose artifactId
                # matches and fail closed when more than one does: a build
                # producing both org.a:widget and org.b:widget must not silently
                # bind a bare 'widget' component to whichever hashed first.
                artifact_matches = [
                    c
                    for cand_key, c in candidates.items()
                    if key == cand_key.rsplit(":", 1)[-1].rsplit("/", 1)[-1]
                ]
                if len(artifact_matches) == 1:
                    cand = artifact_matches[0]
                elif len(artifact_matches) > 1:
                    logger.warning(
                        "Ambiguous artifactId %r matches multiple built modules %s; "
                        "refusing to bind (failing closed)",
                        n,
                        sorted(c.name for c in artifact_matches),
                    )
            if cand is not None and cand.name not in seen:
                seen.add(cand.name)
                out.append(cand)
        return out

    osidb_comps = [str(c) for c in (osidb_meta.get("components") or [])] if osidb_meta else []

    upstream_names = _upstream_affected_names(upstream, osv_ecosystem)
    if upstream_names:
        matched = _collect(upstream_names, fuzzy=False)
        if matched:
            return matched, True
        # Upstream named affected module(s) but none were built here. Before
        # committing to the strict drop, fall through to OSIDB — it may name the
        # correct, buildable module even when the upstream coordinate doesn't
        # match this build's gavs. Only if OSIDB also can't place it do we drop.
        if osidb_comps:
            osidb_matched = _collect(osidb_comps, fuzzy=True)
            if osidb_matched:
                return osidb_matched, False
        return [], True

    if osidb_comps:
        return _collect(osidb_comps, fuzzy=True), False

    return [], False


def _affected_entry(
    c: Coordinate,
    upstream: dict[str, Any] | None,
    cve_ids: list[str] | None = None,
) -> AffectedEntry:
    """Build an OSV AffectedEntry for a built coordinate.

    When *cve_ids* is provided, queries existing Lightwell advisories
    to avoid overlapping ranges (LWLP-3883).
    """
    introduced = _extract_introduced(upstream, c.name, c.osv_ecosystem) if upstream else "0"
    if cve_ids:
        existing = _fetch_lightwell_advisories(c.name, c.osv_ecosystem)
        introduced = _nonoverlapping_introduced(
            c.version,
            cve_ids,
            existing,
            c.name,
            introduced,
            base_version=c.base_version,
            osv_ecosystem=c.osv_ecosystem,
        )
    return AffectedEntry(
        package=Package(name=c.name, purl=c.purl, ecosystem=c.osv_ecosystem),
        versions=[c.base_version],
        ranges=[Range(events=[Event(introduced=introduced), Event(fixed=c.version)])],
    )


def _extract_aliases(upstream: dict[str, Any], cve_id: str) -> list[str]:
    """Extract aliases from upstream OSV, ensuring the CVE is included."""
    aliases = list(upstream.get("aliases", []))
    if cve_id not in aliases:
        aliases.append(cve_id)
    return aliases


_USELESS_SUMMARIES = frozenset(
    {
        "fixed",
        "fixed.",
        "update",
        "update.",
        "patch",
        "patch.",
        "security fix",
        "security fix.",
        "bug fix",
        "bug fix.",
    }
)


def _is_useful_summary(text: str) -> bool:
    """Return False for summaries that are too short or generic to be informative."""
    stripped = text.strip()
    if not stripped or len(stripped) < 5:
        return False
    return stripped.lower() not in _USELESS_SUMMARIES


def _extract_summary_details(
    upstream: dict[str, Any] | None, nvd: dict[str, Any] | None
) -> tuple[str, str]:
    """Extract summary and details, falling back to NVD if upstream is missing."""
    summary = ""
    details = ""

    if upstream:
        candidate = upstream.get("summary", "")
        if _is_useful_summary(candidate):
            summary = candidate
        details = upstream.get("details", "")

    if not summary and details and _is_useful_summary(details):
        summary = details.split("\n", 1)[0]

    if not summary and nvd:
        descriptions = nvd.get("descriptions", [])
        for desc in descriptions:
            if desc.get("lang") == "en":
                summary = desc.get("value", "")
                if not details:
                    details = summary
                break

    return summary, details


def _maven_built_coords(
    gavs: list[str], upstream_version: str | None = None, primary_version: str | None = None
) -> list[Coordinate]:
    """Resolve each gav-index GAV to a Coordinate (skipping unparseable entries).

    The index's ``upstream_version`` belongs to the primary module. It applies
    to every module released at *primary_version*, so they name the same base
    as the primary record; a module with a version of its own derives its base
    from that version (:func:`fath_cuan.ecosystems.module_upstream_version`).
    Without *primary_version* the upstream version applies to every module.
    """
    coords: list[Coordinate] = []
    for gav in gavs:
        try:
            upstream = upstream_version
            if primary_version is not None:
                module_version = parse_gav(gav)[2]
                upstream = module_upstream_version(
                    module_version, primary_version, upstream_version
                )
            coords.append(maven_coordinate(gav, upstream))
        except ValueError:
            logger.debug("Skipping unparseable gav %r", gav)
    return coords


def _purl_built_coords(
    purls: list[str],
    ecosystem: str,
    upstream_version: str | None = None,
    primary_version: str | None = None,
) -> list[Coordinate]:
    """Resolve each build-index PURL to a Coordinate (skipping unparseable entries).

    ``upstream_version`` applies to the modules released at *primary_version*,
    as in :func:`_maven_built_coords`.
    """
    coords: list[Coordinate] = []
    for purl in purls:
        try:
            upstream = upstream_version
            if primary_version is not None:
                module_version = parse_purl(purl)[2]
                upstream = module_upstream_version(
                    module_version, primary_version, upstream_version
                )
            coords.append(
                coordinate_from_purl(purl, ecosystem=ecosystem, upstream_version=upstream)
            )
        except ValueError:
            logger.debug("Skipping unparseable purl %r", purl)
    return coords


def _is_public_url(url: str) -> bool:
    """Return True only for URLs on known public hosts."""
    try:
        host = urllib.parse.urlparse(url).hostname or ""
    except ValueError:
        return False
    return any(host == suffix or host.endswith("." + suffix) for suffix in _PUBLIC_HOST_SUFFIXES)


def _classify_advisory_reference(url: str, original_type: str) -> str:
    """Classify a reference URL for the per-release (advisory) path.

    Commits become FIX, issue tracker links become REPORT, NVD detail
    pages become ADVISORY, everything else keeps its original type.
    """
    if "/commit/" in url or "/commits/" in url:
        return "FIX"
    if "/issues/" in url:
        return "REPORT"
    if "nvd.nist.gov/vuln/detail/" in url:
        return "ADVISORY"
    if "/advisories/" in url or "/advisory/" in url:
        return "ADVISORY"
    return original_type


def _versionless_purl(coord: Coordinate) -> str:
    """Construct a versionless Package URL from a Coordinate."""
    if coord.ecosystem == "maven":
        group, artifact = coord.name.split(":")
        return PackageURL(type="maven", namespace=group, name=artifact).to_string()
    if coord.ecosystem == "pypi":
        return PackageURL(type="pypi", name=coord.name).to_string()
    raise ValueError(f"Unsupported ecosystem for versionless PURL: {coord.ecosystem}")


def _synthesize_details(
    coord: Coordinate,
    per_cve_descriptions: list[tuple[str, str]],
) -> str:
    """Build the ``details`` text for a per-release advisory record."""
    name = coord.name
    version = coord.version
    base_version = coord.base_version
    cve_ids = [cid for cid, _ in per_cve_descriptions]

    if len(cve_ids) == 1:
        fix_desc = "a backported security fix"
    elif len(cve_ids) == 2:
        fix_desc = f"backported fixes for {cve_ids[0]} and {cve_ids[1]}"
    else:
        fix_desc = "backported fixes for " + ", ".join(cve_ids[:-1]) + f", and {cve_ids[-1]}"

    lead = f"Red Hat Lightwell has released {name} {version} with {fix_desc}."

    cve_descs = []
    for cve_id, desc in per_cve_descriptions:
        if desc:
            cve_descs.append(f"{cve_id}: {desc}")

    registry = _REGISTRY_NAMES.get(coord.ecosystem, "the upstream registry")
    dropin = (
        f"This patched artifact is a drop-in replacement for {name} {base_version} from {registry}."
    )

    return "\n\n".join([lead, *cve_descs, dropin])


def _version_key(v: str) -> tuple[int, Any]:
    """Sort key: parsed Version when possible, lexicographic fallback."""
    try:
        return (0, Version(v))
    except InvalidVersion:
        return (1, v)


# ── Maven ComparableVersion ──────────────────────────────────────────
# Faithful port of org.apache.maven.artifact.versioning.ComparableVersion.
# Handles all Maven qualifier semantics: alpha < beta < milestone < rc
# < snapshot < "" (release) < sp, plus aliases (ga/final/release → "").

_MV_QUALIFIERS = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"]
_MV_RELEASE_IDX = str(_MV_QUALIFIERS.index(""))
_MV_ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}


def _mv_comparable_qualifier(q: str) -> str:
    q = _MV_ALIASES.get(q, q)
    if q in _MV_QUALIFIERS:
        return str(_MV_QUALIFIERS.index(q))
    return f"{len(_MV_QUALIFIERS)}-{q}"


class _MvInt:
    __slots__ = ("v",)

    def __init__(self, v: int) -> None:
        self.v = v

    def is_null(self) -> bool:
        return self.v == 0

    def cmp(self, other: _MvInt | _MvStr | _MvList | None) -> int:
        if other is None:
            return 0 if self.v == 0 else 1
        if isinstance(other, _MvInt):
            return (self.v > other.v) - (self.v < other.v)
        return 1  # int > string, int > list


class _MvStr:
    __slots__ = ("v",)

    def __init__(self, v: str, followed_by_digit: bool = False) -> None:
        if followed_by_digit and len(v) == 1:
            v = {"a": "alpha", "b": "beta", "m": "milestone"}.get(v, v)
        self.v = _MV_ALIASES.get(v, v)

    def is_null(self) -> bool:
        return _mv_comparable_qualifier(self.v) == _MV_RELEASE_IDX

    def cmp(self, other: _MvInt | _MvStr | _MvList | None) -> int:
        if other is None:
            a = _mv_comparable_qualifier(self.v)
            return (a > _MV_RELEASE_IDX) - (a < _MV_RELEASE_IDX)
        if isinstance(other, _MvInt):
            return -1
        if isinstance(other, _MvStr):
            a = _mv_comparable_qualifier(self.v)
            b = _mv_comparable_qualifier(other.v)
            return (a > b) - (a < b)
        return -1  # string < list


class _MvList:
    __slots__ = ("items",)

    def __init__(self) -> None:
        self.items: list[_MvInt | _MvStr | _MvList] = []

    def add(self, it: _MvInt | _MvStr | _MvList) -> None:
        self.items.append(it)

    def is_null(self) -> bool:
        return len(self.items) == 0

    def normalize(self) -> None:
        i = len(self.items)
        while i > 0 and self.items[i - 1].is_null():
            i -= 1
        del self.items[i:]

    def cmp(self, other: _MvInt | _MvStr | _MvList | None) -> int:
        if other is None:
            return 0 if not self.items else self.items[0].cmp(None)
        if isinstance(other, _MvInt):
            return -1
        if isinstance(other, _MvStr):
            return 1
        a, b = self.items, other.items
        for i in range(max(len(a), len(b))):
            left = a[i] if i < len(a) else None
            right = b[i] if i < len(b) else None
            c = (0 if right is None else -1 * right.cmp(None)) if left is None else left.cmp(right)
            if c != 0:
                return c
        return 0


def _parse_maven(version: str) -> _MvList:
    version = version.lower()
    root = _MvList()
    stack = [root]
    cur = root
    is_digit = False
    start = 0

    def _item(isdig: bool, buf: str) -> _MvInt | _MvStr:
        if isdig:
            return _MvInt(int(buf.lstrip("0") or "0"))
        return _MvStr(buf)

    n = len(version)
    for i in range(n):
        c = version[i]
        if c == ".":
            cur.add(_MvInt(0) if i == start else _item(is_digit, version[start:i]))
            start = i + 1
        elif c == "-":
            cur.add(_MvInt(0) if i == start else _item(is_digit, version[start:i]))
            start = i + 1
            new = _MvList()
            cur.add(new)
            cur = new
            stack.append(new)
        elif c.isdigit():
            if not is_digit and i > start:
                cur.add(_MvStr(version[start:i], followed_by_digit=True))
                start = i
                new = _MvList()
                cur.add(new)
                cur = new
                stack.append(new)
            is_digit = True
        else:
            if is_digit and i > start:
                cur.add(_item(True, version[start:i]))
                start = i
                new = _MvList()
                cur.add(new)
                cur = new
                stack.append(new)
            is_digit = False
    if n > start:
        cur.add(_item(is_digit, version[start:]))
    for lst in reversed(stack):
        lst.normalize()
    return root


def _maven_cmp(a: str, b: str) -> int:
    return _parse_maven(a).cmp(_parse_maven(b))


# ── Version comparison ───────────────────────────────────────────────


def _version_cmp(a: str, b: str) -> int:
    """Compare two version strings using Maven ComparableVersion.

    Uses a faithful port of Maven's ComparableVersion, which handles
    all qualifier semantics (alpha < beta < rc < release < sp, OSGi
    qualifiers like .Final/.RELEASE/.GA as release-equivalent, etc.).

    For PyPI local versions (``X.Y.Z+rhlw.N``), falls back to PEP 440
    via ``packaging.version.Version``.

    Limitation: PEP 440 pre-release forms such as ``1.0.dev1`` are not
    used in Lightwell builds today. If they appear, ``1.0.dev1`` would
    sort below ``1.0`` (correct per PEP 440) but only when the ``+``
    branch is taken; the Maven path would sort them incorrectly.
    Pass the ecosystem through and select the comparator explicitly if
    this ever becomes a concern.
    """
    if "+" in a or "+" in b:
        try:
            va, vb = Version(a), Version(b)
            return (va > vb) - (va < vb)
        except InvalidVersion:
            pass
    return _maven_cmp(a, b)


def _fetch_alias_records(upstream: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Fetch the osv.dev records for an upstream record's GHSA aliases.

    osv.dev CVE records often carry only GIT ranges; the Maven/PyPI package
    names live on the GHSA aliases. Fetched concurrently (order preserved),
    capped at ``_MAX_ALIAS_FETCHES`` per CVE.
    """
    if not upstream:
        return []
    aliases = [a for a in upstream.get("aliases", []) if a.startswith(_ALIAS_PREFIXES)]
    aliases = aliases[:_MAX_ALIAS_FETCHES]
    if not aliases:
        return []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(aliases)) as pool:
        records = list(pool.map(_fetch_upstream_osv, aliases))
    return [r for r in records if r]


def _prefetch_cve(
    cve_id: str, osidb_client: OsidbClient | None, with_nvd: bool = True
) -> dict[str, Any]:
    """Fetch OSIDB, upstream OSV (with GHSA aliases), and NVD data for one vuln.

    NVD supplies the CVSS severity and description fallback of the OSV
    advisory. Module placement needs only package names, so it passes
    *with_nvd* False to avoid extra calls to the slow, rate-limited NVD API.
    """
    osidb_meta: dict[str, Any] | None = None
    if osidb_client and osidb_client.available:
        flaw = osidb_client.get_flaw(cve_id)
        if flaw:
            osidb_meta = extract_osidb_metadata(flaw)
    upstream = _fetch_upstream_osv(cve_id) if cve_id.startswith("CVE-") else None
    upstream_aliases = _fetch_alias_records(upstream)
    nvd = _fetch_nvd(cve_id) if with_nvd and cve_id.startswith("CVE-") else None
    return {
        "osidb_meta": osidb_meta,
        "upstream": upstream,
        "upstream_aliases": upstream_aliases,
        "nvd": nvd,
    }


def _prefetch_all(
    vulns: list[str], osidb_client: OsidbClient | None, with_nvd: bool = True
) -> dict[str, dict[str, Any]]:
    """Prefetch :func:`_prefetch_cve` data for each distinct vuln, in parallel."""
    unique = list(dict.fromkeys(vulns))
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futures = {v: pool.submit(_prefetch_cve, v, osidb_client, with_nvd) for v in unique}
        return {v: fut.result() for v, fut in futures.items()}


def is_embargo_excluded(vuln_id: str, osidb_meta: dict[str, Any] | None) -> bool:
    """True when *vuln_id* is left out of OSV advisories and VEX documents.

    This only decides which IDs the documents name; fath-cuan doesn't decide
    where they are published. One rule for both formats (ADR-0055 §3,
    LWLP-6111): embargo is decided by the ``LW-`` ID. The publication gate is in
    slan-cuan's publish step: a build with any ``LW-`` ID (in its GAV index or
    in any generated record) is published only to Pulp distributions served at
    a predisclosure path, and never to the public GitHub OSV repository. So
    ``LW-`` IDs are never left out here, embargoed or not.

    A CVE that OSIDB marks as embargoed is left out of both: under ADR-0005 an
    embargoed vulnerability is Novel and should carry an ``LW-`` ID, so this
    only guards against a misclassification and never adds data.

    The rule covers the default mode, the only one the release pipeline uses.
    The CLI stub modes (``--embargo``, ``--redact-embargoed``) are separate: OSV
    falls back to the legacy ``x_RHLW-`` records there, which slan-cuan never
    publishes. IDs are validated on input (``VULN_ID_PATTERNS``), so an ``LW-``
    ID is always upper case here.
    """
    if vuln_id.startswith("LW-"):
        return False
    return bool(osidb_meta and osidb_meta.get("embargoed"))


def place_vulnerabilities(
    vulns: list[str],
    coord: Coordinate,
    built_coords: list[Coordinate],
    prefetched: dict[str, dict[str, Any]],
) -> dict[str, list[str]]:
    """Place each vulnerability on the built module(s) it fixes (LWLP-5917).

    Returns ``{module name: [vuln IDs]}``: one entry per module that has a
    fix, the primary module (*coord*) first and then the build's module
    order (*built_coords*), IDs in build order. This is the
    single placement used for the OSV advisories, the enriched SBOMs and the
    VEX documents, so all three always name the same modules.

    Per vulnerability (``prefetched[vuln]`` as returned by
    :func:`_prefetch_cve`):

    * **Public CVE with osv.dev/GHSA package data** in the build's
      ecosystem: the matching built module(s), exact name match. If none of
      the named packages was built, OSIDB component names are tried; if
      those place nothing either, the CVE is not placed (another build fixes
      it).
    * **CVE without upstream package data, ``LW-`` ID, or anything else**:
      OSIDB component names; if they place nothing, the primary module
      (``primaryGav``).

    A build without enumerated modules places everything on *coord*.
    *prefetched* must come from a successful fetch: :func:`_fetch_upstream_osv`
    raises :class:`UpstreamFetchError` on a failed osv.dev lookup rather than
    returning None, so an outage fails the release instead of reaching the
    primary-module fallback. A public CVE that does reach the fallback is
    logged as a warning.
    Embargo does not affect placement; :func:`is_embargo_excluded` decides
    which IDs the OSV and the VEX leave out (embargoed CVEs, never ``LW-`` IDs).
    """
    candidates = _candidate_index(built_coords)
    placed: dict[str, list[str]] = {}

    def _add(module: str, vuln: str) -> None:
        ids = placed.setdefault(module, [])
        if vuln not in ids:
            ids.append(vuln)

    for vuln in dict.fromkeys(vulns):
        data = prefetched.get(vuln) or {}
        records = [r for r in (data.get("upstream"), *data.get("upstream_aliases", [])) if r]
        matched, strict = _resolve_affected(
            records, data.get("osidb_meta"), candidates, coord.osv_ecosystem
        )
        if matched:
            for mc in matched:
                _add(mc.name, vuln)
        elif strict:
            logger.warning(
                "%s: upstream names no module built by %s %s; not placed",
                vuln,
                coord.name,
                coord.version,
            )
        else:
            if vuln.startswith("CVE-"):
                # A public CVE normally carries package data. Landing here
                # means neither osv.dev/GHSA nor OSIDB named a built module,
                # so the primary module is a guess worth surfacing.
                logger.warning(
                    "%s: no upstream or OSIDB package data names a module built by "
                    "%s %s; placed on the primary module by fallback",
                    vuln,
                    coord.name,
                    coord.version,
                )
            _add(coord.name, vuln)

    # Stable module order, independent of the order of the vuln list: the
    # primary module first, then the build's module order. Callers that
    # number the modules (slan-cuan's per-module VEX datetime) rely on it.
    order = [coord.name, *(c.name for c in built_coords)]
    rank = {name: i for i, name in reversed(list(enumerate(order)))}
    return dict(sorted(placed.items(), key=lambda item: rank.get(item[0], len(order))))


def _build_advisory_record(
    advisory_id: str,
    module: Coordinate,
    vulns: list[str],
    published: str,
    modified: str,
    prefetched: dict[str, dict[str, Any]],
    repository_url: str,
) -> list[OSVDocument]:
    """Build the OSV advisory for ONE module and the vulns placed on it.

    Every ID in *vulns* has already been placed on *module* by
    :func:`place_vulnerabilities`; IDs excluded by :func:`is_embargo_excluded`
    (embargoed CVEs) are left out, ``LW-`` IDs always stay. Returns an empty list
    when nothing remains to publish.
    """
    cve_ids: list[str] = []
    ghsa_ids: list[str] = []
    all_cwe_ids: list[str] = []
    best_severity: list[Severity] = []
    per_cve_descriptions: list[tuple[str, str]] = []
    all_refs: list[Reference] = []
    upstream_cache: dict[str, dict[str, Any] | None] = {}

    for cve_id in dict.fromkeys(vulns):
        data = prefetched.get(cve_id) or {}
        osidb_meta: dict[str, Any] | None = data.get("osidb_meta")
        upstream: dict[str, Any] | None = data.get("upstream")
        nvd: dict[str, Any] | None = data.get("nvd")

        if is_embargo_excluded(cve_id, osidb_meta):
            logger.warning("Skipping embargoed %s in advisory %s", cve_id, advisory_id)
            continue

        cve_ids.append(cve_id)
        upstream_cache[cve_id] = upstream

        # Collect GHSA aliases from upstream
        if upstream:
            for alias in upstream.get("aliases", []):
                if alias.startswith("GHSA-") and alias not in ghsa_ids:
                    ghsa_ids.append(alias)

        # CWE IDs from OSIDB
        if osidb_meta:
            cwe = osidb_meta.get("cwe_id", "")
            if cwe and cwe not in all_cwe_ids:
                all_cwe_ids.append(cwe)

        # Severity: keep the highest CVSS type found across CVEs
        sev: list[Severity] = []
        if osidb_meta:
            for cv in osidb_meta.get("cvss_vectors", []):
                sev.append(Severity(type=cv["type"], score=cv["score"]))
        if not sev:
            sev = _extract_severity(upstream or {}, nvd)
        if sev:
            new_rank = max(_CVSS_TYPE_RANK.get(s.type, 0) for s in sev)
            old_rank = max((_CVSS_TYPE_RANK.get(s.type, 0) for s in best_severity), default=-1)
            if new_rank > old_rank:
                best_severity = sev

        # Per-CVE description: prefer public sources to avoid internal
        # analysis text (comment_zero) leaking into the advisory.
        desc = ""
        if upstream:
            desc = upstream.get("summary", "") or upstream.get("details", "")
        if not desc and nvd:
            for d in nvd.get("descriptions", []):
                if d.get("lang") == "en":
                    desc = d.get("value", "")
                    break
        if not desc and osidb_meta:
            desc = osidb_meta.get("title", "")
        per_cve_descriptions.append((cve_id, desc))

        # Public references from upstream (filtered)
        if upstream:
            for r in upstream.get("references", []):
                url = r.get("url", "")
                if url and _is_public_url(url):
                    ref_type = _classify_advisory_reference(url, r.get("type", "WEB"))
                    all_refs.append(Reference(url=url, type=ref_type))
        if cve_id.startswith("CVE-"):
            all_refs.append(
                Reference(url=f"https://nvd.nist.gov/vuln/detail/{cve_id}", type="ADVISORY")
            )

        # GHSA advisory references
        if upstream:
            for alias in upstream.get("aliases", []):
                if alias.startswith("GHSA-"):
                    all_refs.append(
                        Reference(
                            url=f"https://github.com/advisories/{alias}",
                            type="ADVISORY",
                        )
                    )

    if not cve_ids:
        logger.warning(
            "No publishable vulnerabilities for %s %s (advisory %s); no record",
            module.name,
            module.version,
            advisory_id,
        )
        return []

    # upstream IDs: CVEs first, then GHSAs, deduplicated
    all_upstream_ids = list(dict.fromkeys(cve_ids + ghsa_ids))

    introduced_versions: list[str] = []
    upstream_versions: list[str] = []
    for ups in upstream_cache.values():
        if ups:
            v = _extract_introduced(ups, module.name, module.osv_ecosystem)
            if v != "0":
                introduced_versions.append(v)
            upstream_versions.extend(_extract_versions(ups, module.name, module.osv_ecosystem))
    introduced = min(introduced_versions, key=_version_key) if introduced_versions else "0"

    # Avoid overlapping ranges when the same CVE is fixed across
    # multiple version branches of the same package (LWLP-3883).
    existing = _fetch_lightwell_advisories(module.name, module.osv_ecosystem)
    introduced = _nonoverlapping_introduced(
        module.version,
        cve_ids,
        existing,
        module.name,
        introduced,
        base_version=module.base_version,
        osv_ecosystem=module.osv_ecosystem,
    )

    versions = sorted(set(upstream_versions), key=_version_key) or [module.base_version]

    # Affected entry: exactly one package per advisory (LWLP-5917).
    affected = [
        AffectedEntry(
            package=Package(
                ecosystem=f"Red Hat Lightwell:{module.osv_ecosystem}",
                name=module.name,
                purl=_versionless_purl(module),
            ),
            versions=versions,
            ranges=[Range(events=[Event(introduced=introduced), Event(fixed=module.version)])],
            database_specific=DatabaseSpecific(
                lightwell=LightwellMeta(
                    source=None,
                    backport_base_version=module.base_version,
                    remediated_version=module.version,
                    repository_url=repository_url,
                )
            ),
        )
    ]

    # References: deduplicated per-CVE refs (NVD as ADVISORY)
    refs: list[Reference] = []
    seen_urls: set[str] = set()
    for r in all_refs:
        if r.url not in seen_urls:
            seen_urls.add(r.url)
            refs.append(r)

    summary = f"Lightwell Security Advisory: {module.name.split(':')[-1]} {module.version}"
    details = _synthesize_details(module, per_cve_descriptions)

    # TODO(LWLP-2370): re-enable advisory-level database_specific when CSAF
    # and cwe_ids enrichment are reliably wired up.
    # from fath_cuan.models.osv import AdvisoryDatabaseSpecific, AdvisoryLevelMeta
    # db_specific = AdvisoryDatabaseSpecific(
    #     lightwell=AdvisoryLevelMeta(
    #         cwe_ids=all_cwe_ids,
    #     )
    # )
    # ... and pass database_specific=db_specific to OSVDocument below.

    record = OSVDocument(
        id=advisory_id,
        published=published,
        modified=modified,
        severity=best_severity,
        references=refs,
        summary=summary,
        details=details,
        upstream=all_upstream_ids,
        affected=affected,
        credits=[Credit(name="Red Hat Lightwell", type="REMEDIATION_DEVELOPER")],
    )
    logger.info(
        "Generated advisory record %s for %s with %d vuln(s)",
        advisory_id,
        module.name,
        len(cve_ids),
    )
    return [record]


def _build_module_advisories(
    advisory_id: str,
    coord: Coordinate,
    vulns: list[str],
    created: datetime,
    published: str,
    modified: str,
    built_coords: list[Coordinate],
    osidb_client: OsidbClient | None,
    module_vulns: dict[str, list[str]] | None,
    repository_url: str,
) -> list[OSVDocument]:
    """One OSV advisory per module that has a fix (LWLP-5917).

    The primary module keeps *advisory_id* (derived, or an explicit
    override); every other module gets the ID derived from its own name and
    version, the ID it would have as a primary module.
    """
    prefetched = _prefetch_all(vulns, osidb_client)
    placement = (
        module_vulns
        if module_vulns is not None
        else place_vulnerabilities(vulns, coord, built_coords, prefetched)
    )
    by_name = {c.name: c for c in built_coords}
    records: list[OSVDocument] = []
    for name, ids in placement.items():
        module = coord if name == coord.name else by_name.get(name)
        if module is None:
            logger.error("Placement names %s, which this build did not produce; skipped", name)
            continue
        module_id = (
            advisory_id
            if name == coord.name
            else derive_advisory_id(module.osv_ecosystem, module.name, module.version, created)
        )
        records.extend(
            _build_advisory_record(
                module_id, module, ids, published, modified, prefetched, repository_url
            )
        )
    if not records:
        logger.error("No resolvable modules for advisory %s; dropping record", advisory_id)
    return records


def convert(
    doc: InputDocument,
    embargo: bool = False,
    osidb_client: OsidbClient | None = None,
    jira_client: JiraClient | None = None,
    redact_embargoed: bool = False,
    module_vulns: dict[str, list[str]] | None = None,
    repository_url: str | None = None,
) -> list[OSVDocument]:
    """Convert a PNC (Maven) gav-index into one OSV record per CVE.

    Thin adapter over :func:`_build_records`: resolves the Maven coordinate
    from the gav-index and delegates. See :func:`_build_records` for the data
    source priority and embargo semantics.
    """
    coord = maven_coordinate(doc.primary_gav, doc.upstream_version)
    # Mirror the BuildIndex remediation guard: a remediation build (one that
    # carries vulns) must resolve an upstream base distinct from the full
    # version, otherwise the OSV ``fixed`` event would equal the affected
    # version and a scanner would read the advisory as "no fix exists".
    if doc.vulns and coord.base_version == coord.version:
        raise ValueError(
            f"remediation build with {len(doc.vulns)} vuln(s) did not resolve an "
            f"upstream base distinct from the full version "
            f"('{coord.version}'); pass upstreamVersion or use a recognized "
            f"rhlw suffix"
        )
    built_coords = _maven_built_coords(doc.gavs, doc.upstream_version, coord.version)
    return _build_records(
        coord,
        doc.vulns,
        doc.created,
        embargo=embargo,
        osidb_client=osidb_client,
        jira_client=jira_client,
        redact_embargoed=redact_embargoed,
        built_coords=built_coords,
        advisory_id=doc.advisory_id,
        module_vulns=module_vulns,
        repository_url=repository_url,
    )


def convert_build_index(
    bi: BuildIndex,
    embargo: bool = False,
    osidb_client: OsidbClient | None = None,
    jira_client: JiraClient | None = None,
    redact_embargoed: bool = False,
    module_vulns: dict[str, list[str]] | None = None,
    repository_url: str | None = None,
) -> list[OSVDocument]:
    """Convert a unified build-index into one OSV record per vulnerability.

    Supports both Maven and PyPI ecosystems. The affected package is resolved
    from the build-index's ``primaryPurl`` and its ``version.upstream``.
    Delegates to the shared :func:`_build_records` core, so Maven and Python
    records share identical enrichment, embargo, and formatting behaviour.
    """
    coord = coordinate_from_purl(
        bi.primary_purl,
        ecosystem=bi.ecosystem,
        upstream_version=bi.version.upstream,
    )
    # OSV affected-module matching uses ONLY ``purls`` -- the modules this
    # build produced from its (patched) source. ``bi.extra_purls`` (ride-along
    # artifacts: validated-cache deps, closure content) is deliberately NOT
    # passed here: a CVE naming such a package must be attributed by that
    # package's own remediated build index, never this one. Guarded by
    # tests/converters/test_osv_affected_resolution.py
    # (test_extra_purls_*); do not widen this call to include extras.
    built_coords = _purl_built_coords(bi.purls, bi.ecosystem, bi.version.upstream, coord.version)
    created = bi.created if bi.created else datetime.now(UTC)
    return _build_records(
        coord,
        bi.vulns,
        created,
        embargo=embargo,
        osidb_client=osidb_client,
        jira_client=jira_client,
        redact_embargoed=redact_embargoed,
        built_coords=built_coords,
        advisory_id=bi.advisory_id,
        module_vulns=module_vulns,
        repository_url=repository_url,
    )


def _build_records(
    coord: Coordinate,
    vulns: list[str],
    created: datetime,
    embargo: bool = False,
    osidb_client: OsidbClient | None = None,
    jira_client: JiraClient | None = None,
    redact_embargoed: bool = False,
    built_coords: list[Coordinate] | None = None,
    advisory_id: str | None = None,
    module_vulns: dict[str, list[str]] | None = None,
    repository_url: str | None = None,
) -> list[OSVDocument]:
    """Build OSV records for a resolved coordinate and vulnerability list.

    When ``advisory_id`` is set and neither ``embargo`` nor
    ``redact_embargoed`` is active, the per-release path produces one
    ``RHLW-`` advisory per module that has a fix (LWLP-5917), each listing
    only that module's vulnerabilities, and nothing else: the legacy per-CVE
    ``x_RHLW-`` records are no longer emitted beside it (LWLP-5093). The
    placement comes from *module_vulns* when the caller computed it (see
    :func:`place_vulnerabilities`), otherwise it is computed here. A module
    whose vulnerabilities are all embargoed CVEs yields no record; ``LW-`` IDs
    are always kept (:func:`is_embargo_excluded`).

    The legacy per-CVE loop only runs without an ``advisory_id`` or in the
    ``embargo`` / ``redact_embargoed`` stub modes (fath-cuan CLI).
    """
    coordinates = coord.name
    version = coord.version
    base_ver = coord.base_version
    osv_ecosystem = coord.osv_ecosystem
    logger.debug("Converting %s (%s) with %d vulns", coordinates, version, len(vulns))

    created_utc = created if created.tzinfo else created.replace(tzinfo=UTC)
    published = created_utc.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    modified = published

    if advisory_id and not embargo and not redact_embargoed:
        return _build_module_advisories(
            advisory_id,
            coord,
            vulns,
            created_utc,
            published,
            modified,
            built_coords or [],
            osidb_client,
            module_vulns,
            _repository_url(coord.ecosystem, vulns, repository_url),
        )

    candidates = _candidate_index(built_coords or [])

    records: list[OSVDocument] = []
    seen_cves: set[str] = set()

    for cve_id in vulns:
        if cve_id in seen_cves:
            logger.debug("Skipping duplicate %s", cve_id)
            continue
        seen_cves.add(cve_id)

        osv_id = f"{_OSV_ID_PREFIX}{cve_id}-{base_ver}"

        if embargo:
            logger.debug("Generating embargo stub for %s", cve_id)
            record = OSVDocument(
                id=osv_id,
                published=published,
                modified=modified,
                aliases=[],
                affected=[
                    AffectedEntry(
                        package=Package(name="", purl=None, ecosystem=osv_ecosystem),
                        ranges=[],
                    )
                ],
                credits=[Credit(name="Red Hat Lightwell", type="REMEDIATION_DEVELOPER")],
                database_specific=DatabaseSpecific(
                    lightwell=LightwellMeta(
                        backport_base_version=base_ver,
                        embargo_status="pre-disclosure",
                    )
                ),
            )
            records.append(record)
            continue

        osidb_meta: dict[str, Any] | None = None
        if osidb_client and osidb_client.available:
            flaw = osidb_client.get_flaw(cve_id)
            if flaw:
                osidb_meta = extract_osidb_metadata(flaw)

        # Embargo redaction is opt-in. The current Pulp OSV repo is
        # protected by a content guard (not public), so full records are
        # safe for authenticated consumers. Enable redact_embargoed when
        # generating for a public or less-trusted feed.
        if redact_embargoed and osidb_meta and osidb_meta.get("embargoed"):
            record = OSVDocument(
                id=osv_id,
                published=published,
                modified=modified,
                aliases=[],
                affected=[
                    AffectedEntry(
                        package=Package(name="", purl=None, ecosystem=osv_ecosystem),
                        ranges=[],
                    )
                ],
                credits=[Credit(name="Red Hat Lightwell", type="REMEDIATION_DEVELOPER")],
                database_specific=DatabaseSpecific(
                    lightwell=LightwellMeta(
                        source="novel-pipeline",
                        backport_base_version=base_ver,
                        embargo_status="pre-disclosure",
                    )
                ),
            )
            records.append(record)
            continue

        upstream = _fetch_upstream_osv(cve_id) if cve_id.startswith("CVE-") else None
        nvd = None

        severity: list[Severity] = []
        references: list[Reference] = []
        aliases: list[str] = [cve_id]
        summary = ""
        details = ""
        lw_meta_extra: dict[str, str] = {}

        if osidb_meta:
            summary = osidb_meta.get("title", "")
            details = osidb_meta.get("description", "")

            for cv in osidb_meta.get("cvss_vectors", []):
                severity.append(Severity(type=cv["type"], score=cv["score"]))

            for ref in osidb_meta.get("references", []):
                if _is_public_url(ref["url"]):
                    references.append(Reference(url=ref["url"], type=ref["type"]))

            osidb_cve = osidb_meta.get("cve_id")
            if osidb_cve and osidb_cve not in aliases:
                aliases.append(osidb_cve)

            vuln_id = osidb_meta.get("vulnerability_id", "")
            if vuln_id:
                lw_meta_extra["lw_id"] = vuln_id

            cwe = osidb_meta.get("cwe_id", "")
            if cwe:
                lw_meta_extra["vulnerability_class"] = cwe

        if upstream:
            if not references:
                references = _extract_references(upstream, cve_id)
            aliases = _extract_aliases(upstream, cve_id)
            if not summary:
                summary = upstream.get("summary", "")
            if not details:
                details = upstream.get("details", "")

        if not _is_useful_summary(summary) or not severity:
            logger.debug("Missing summary/severity, falling back to NVD for %s", cve_id)
            nvd = _fetch_nvd(cve_id) if cve_id.startswith("CVE-") else None

        if not severity:
            severity = _extract_severity(upstream or {}, nvd)

        summary, details = (
            _extract_summary_details(
                upstream if not osidb_meta else None,
                nvd,
            )
            if not _is_useful_summary(summary)
            else (summary, details)
        )

        if not osidb_meta and cve_id.startswith("LW-"):
            jira_data = _fetch_jira(cve_id, jira_client)
            if jira_data:
                if not _is_useful_summary(summary):
                    summary = jira_data.summary
                if not details:
                    details = jira_data.details
                if not severity:
                    severity = _jira_severity(jira_data.severity)

        if not references and cve_id.startswith("CVE-"):
            references.append(
                Reference(
                    url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    type="ADVISORY",
                )
            )

        source = "novel-pipeline" if cve_id.startswith("LW-") else "pnc-build"

        if cve_id.startswith("LW-") and "lw_id" not in lw_meta_extra:
            lw_meta_extra["lw_id"] = cve_id

        # Resolve the affected module(s) to what was actually built, instead of
        # stamping the build's arbitrary primary coordinate on every vuln.
        matched, strict = _resolve_affected(upstream, osidb_meta, candidates, osv_ecosystem)
        if matched:
            affected_entries = [_affected_entry(mc, upstream, [cve_id]) for mc in matched]
        elif strict:
            # Reached only when an authoritative source (upstream advisory, with
            # OSIDB consulted as a fallback in _resolve_affected) named affected
            # module(s) that this build demonstrably did not produce. Emitting the
            # primary coordinate here would re-introduce the primaryGav
            # mis-attribution this fix exists to eliminate (a false positive: a
            # scanner told the wrong component is fixed). For a remediation feed a
            # dropped record (false negative) is the safer failure, so we drop and
            # log loudly rather than guess. Note: a build with NO enumerated
            # modules is not strict (see _resolve_affected), so it still falls
            # back to the primary rather than vanishing.
            logger.error(
                "Skipping %s: authoritative affected package(s) not among this "
                "build's modules (built: %s); refusing to attribute to primary "
                "coordinate %s",
                cve_id,
                sorted(candidates) or "<none>",
                coordinates,
            )
            continue
        else:
            affected_entries = [_affected_entry(coord, upstream, [cve_id])]

        lw_meta = LightwellMeta(
            source=source,
            backport_base_version=base_ver,
            **lw_meta_extra,
        )

        record = OSVDocument(
            id=osv_id,
            published=published,
            modified=modified,
            severity=severity,
            references=references,
            summary=summary,
            details=details,
            aliases=aliases,
            affected=affected_entries,
            credits=[Credit(name="Red Hat Lightwell", type="REMEDIATION_DEVELOPER")],
            database_specific=DatabaseSpecific(lightwell=lw_meta),
        )
        records.append(record)

    if advisory_id and records:
        for r in records:
            r.related = [advisory_id]

    logger.info("Generated %d OSV records", len(records))
    return records
