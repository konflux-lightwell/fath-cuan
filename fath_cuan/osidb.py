"""OSIDB client for fetching vulnerability metadata.

Authenticates via Kerberos negotiate to obtain a JWT, then uses the JWT
for subsequent API calls. Falls back gracefully when OSIDB is unreachable.

Requires a valid Kerberos ticket (kinit) for the target realm.

Environment variables:
    OSIDB_URL       — Base URL (default: https://osidb.lightwell.redhat.com)
    OSIDB_TOKEN     — Skip Kerberos and use a pre-obtained JWT access token
"""

from __future__ import annotations

import copy
import json
import logging
import os
import threading
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

log = logging.getLogger(__name__)

_DEFAULT_URL = "https://osidb.lightwell.redhat.com"
_TOKEN_PATH = "/auth/token"
_FLAWS_PATH = "/osidb/api/v1/flaws"
# ``search`` is a text search, so other flaws can rank above the exact match;
# fetch enough results to find it when the exact-ID query finds nothing.
_SEARCH_LIMIT = "50"

_FLAW_FIELDS = (
    "uuid,vulnerability_id,cve_id,title,impact,source,cwe_id,"
    "cvss_scores,cve_description,comment_zero,references,affects,"
    "components,embargoed,visibility"
)


def _get_base_url() -> str:
    return os.environ.get("OSIDB_URL", _DEFAULT_URL).rstrip("/")


def _obtain_token(base_url: str, *, proxy: str | None = None) -> str | None:
    env_token = os.environ.get("OSIDB_TOKEN", "")
    if env_token:
        return env_token

    url = f"{base_url}{_TOKEN_PATH}"
    try:
        import subprocess

        args = ["curl", "-s", "--negotiate", "-u", ":"]
        if proxy:
            args.extend(["--proxy", proxy])
        result = subprocess.run(
            [*args, url],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if result.returncode == 0 and result.stdout.strip():
            data = json.loads(result.stdout)
            token: str | None = data.get("access")
            return token
    except Exception as e:
        log.warning("OSIDB token acquisition failed: %s", e)
    return None


class OsidbClient:
    """Lightweight OSIDB API client."""

    def __init__(
        self, base_url: str | None = None, token: str | None = None, *, proxy: str | None = None
    ):
        self._base_url = base_url or _get_base_url()
        self._opener = (
            urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy, "https": proxy})
            )
            if proxy
            else None
        )
        self._token = token or (
            _obtain_token(self._base_url, proxy=proxy) if proxy else _obtain_token(self._base_url)
        )
        if not self._token:
            log.warning("No OSIDB token available — OSIDB enrichment disabled")
        # Flaw lookups for this client's run (LWLP-6012): placement, OSV and VEX
        # ask for the same IDs. Only answers are cached, never failed requests.
        self._flaws: dict[str, dict[str, Any] | None] = {}
        self._flaws_lock = threading.Lock()

    def clear_cache(self) -> None:
        """Forget the cached flaw lookups (a new build starts)."""
        with self._flaws_lock:
            self._flaws.clear()

    @property
    def available(self) -> bool:
        return self._token is not None

    def _get(self, path: str, params: dict[str, str] | None = None) -> dict[str, Any] | None:
        if not self._token:
            return None

        url = f"{self._base_url}{path}"
        if params:
            url = f"{url}?{urllib.parse.urlencode(params)}"

        req = urllib.request.Request(
            url,
            headers={"Authorization": f"Bearer {self._token}"},
        )
        try:
            open_url = self._opener.open if self._opener is not None else urllib.request.urlopen
            with open_url(req, timeout=15) as resp:
                result: dict[str, Any] = json.loads(resp.read())
                return result
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError) as e:
            log.warning("OSIDB request failed (%s): %s", path, e)
            return None

    def get_flaw(self, vuln_id: str) -> dict[str, Any] | None:
        """Fetch the flaw whose ``vulnerability_id`` or ``cve_id`` is *vuln_id*.

        Asks with an exact-ID filter first (``vulnerability_id`` for ``LW-``
        IDs, ``cve_id`` otherwise), then, if that finds no match, with the text
        ``search`` (which can rank other flaws first, or return one flaw with a
        different ID). The text search stays as the fallback in case the
        instance ignores the exact filter. Either way, only a flaw whose
        ``vulnerability_id`` or ``cve_id`` equals *vuln_id* is returned;
        otherwise None, with a warning (LWLP-6012). A wrong flaw would carry the
        wrong embargo state and component names into module placement and the
        security data. Answers are cached per client; a failed request returns
        None and is not cached.
        """
        with self._flaws_lock:
            if vuln_id in self._flaws:
                return copy.deepcopy(self._flaws[vuln_id])
        exact_field = "vulnerability_id" if vuln_id.startswith("LW-") else "cve_id"
        queries = (
            {exact_field: vuln_id, "include_fields": _FLAW_FIELDS, "limit": "5"},
            {"search": vuln_id, "include_fields": _FLAW_FIELDS, "limit": _SEARCH_LIMIT},
        )
        match: dict[str, Any] | None = None
        results: list[dict[str, Any]] = []
        for params in queries:
            data = self._get(_FLAWS_PATH, params)
            if data is None:
                return None
            results = data.get("results") or []
            match = next(
                (r for r in results if vuln_id in (r.get("vulnerability_id"), r.get("cve_id"))),
                None,
            )
            if match is not None:
                break
        if match is None and results:
            others = sorted(
                {str(r.get("vulnerability_id") or r.get("cve_id") or "?") for r in results}
            )
            log.warning(
                "OSIDB search for %s returned %d flaw(s), none with that ID (%s); ignoring them",
                vuln_id,
                len(results),
                ", ".join(others),
            )
        with self._flaws_lock:
            self._flaws[vuln_id] = match
        return copy.deepcopy(match)


def extract_osidb_metadata(flaw: dict[str, Any]) -> dict[str, Any]:
    """Extract OSV-relevant fields from an OSIDB flaw record."""
    meta: dict[str, Any] = {}

    meta["title"] = flaw.get("title", "")
    meta["vulnerability_id"] = flaw.get("vulnerability_id", "")
    meta["cve_id"] = flaw.get("cve_id")
    meta["impact"] = flaw.get("impact", "")
    meta["cwe_id"] = flaw.get("cwe_id", "")

    desc = flaw.get("cve_description", "") or ""
    if not desc:
        comment_zero = flaw.get("comment_zero", "") or ""
        if "## Description" in comment_zero:
            parts = comment_zero.split("## Description", 1)
            if len(parts) > 1:
                desc_section = parts[1].split("##", 1)[0].strip()
                desc = desc_section
        elif comment_zero:
            desc = comment_zero
    meta["description"] = desc

    cvss_scores = flaw.get("cvss_scores", [])
    meta["cvss_vectors"] = []
    for cs in cvss_scores:
        vector = cs.get("vector", "")
        version = cs.get("cvss_version", "")
        if vector:
            osv_type = "CVSS_V4" if version == "V4" else "CVSS_V3"
            entry: dict[str, Any] = {"type": osv_type, "score": vector}
            numeric = cs.get("score")
            if isinstance(numeric, (int, float)) and numeric > 0:
                entry["numeric_score"] = float(numeric)
            meta["cvss_vectors"].append(entry)

    _OSIDB_TYPE_MAP: dict[str, str | None] = {
        "ARTICLE": "WEB",
        "EXTERNAL": "WEB",
        "UPSTREAM": "FIX",
        "SOURCE": "WEB",
        "CUSTOMER_REPORT": None,
    }

    meta["references"] = []
    for ref in flaw.get("references", []):
        url = ref.get("url", "")
        ref_type = ref.get("type", "")
        if not url:
            continue

        mapped = _OSIDB_TYPE_MAP.get(ref_type, "WEB")
        if mapped is None:
            continue
        osv_type = mapped

        if "/commit/" in url or "/commits/" in url:
            osv_type = "FIX"
        elif osv_type == "FIX" and "/commit" not in url:
            osv_type = "WEB"

        if osv_type == "WEB" and (
            "nvd.nist.gov" in url
            or "cve.mitre.org" in url
            or "/advisories/" in url
            or "/advisory/" in url
        ):
            osv_type = "ADVISORY"

        meta["references"].append({"url": url, "type": osv_type})

    meta["components"] = flaw.get("components", [])

    meta["embargoed"] = flaw.get("embargoed", False)
    meta["visibility"] = flaw.get("visibility", "")

    return meta
