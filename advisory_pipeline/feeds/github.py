"""GitHub Advisory Database.

Uses the real npm and PyPI package names, so it settles cases where NVD has no
versions or a different name. It is asked only about packages your projects use,
and returns old advisories as well as new ones.

Note: this sends the names of your packages (not versions or code) to GitHub.
"""
import os
from urllib.parse import urlencode

from ..http import get_page
from ..models import Advisory
from .nvd import parse_range

API = "https://api.github.com/advisories"
ECOSYSTEMS = {"npm": "npm", "pypi": "pip"}
BATCH = 100
MAX_PAGES = 50


class GitHubFeed:
    name = "github"

    def __init__(self, fetch=get_page):
        self.fetch = fetch
        token = os.environ.get("GITHUB_TOKEN", "")
        self.headers = {"Accept": "application/vnd.github+json",
                        **({"Authorization": f"Bearer {token}"} if token else {})}

    def poll(self, projects):
        """Every reviewed and malware advisory for the packages in use. Any failed
        page raises, so an incomplete answer never replaces the stored one."""
        found = {}
        for ours, theirs in ECOSYSTEMS.items():
            names = sorted({d.name for p in projects for d in p.dependencies if d.ecosystem == ours})
            for i in range(0, len(names), BATCH):
                for kind in ("reviewed", "malware"):
                    url = f"{API}?" + urlencode({"ecosystem": theirs, "type": kind, "per_page": 100,
                                                 "affects": ",".join(names[i:i + BATCH])})
                    for _ in range(MAX_PAGES):
                        items, url = self.fetch(url, self.headers)
                        for item in items:
                            if not item.get("withdrawn_at"):
                                found[item["ghsa_id"]] = parse_advisory(item)
                        if not url:
                            break
                    else:
                        raise ValueError("too many pages from GitHub")
        return list(found.values())


def parse_advisory(item):
    severity = (item.get("severity") or "").upper()
    adv = Advisory(item["ghsa_id"], "github", item.get("summary") or item["ghsa_id"], item.get("html_url", ""),
                   item.get("published_at") or "", item.get("description") or "",
                   {"UNKNOWN": ""}.get(severity, severity), cve=item.get("cve_id") or "")
    names = {theirs: ours for ours, theirs in ECOSYSTEMS.items()}
    for v in item.get("vulnerabilities") or []:
        package = v["package"]
        if package["ecosystem"] in names:
            adv.ranges.append(parse_range(package["name"], names[package["ecosystem"]],
                                          v.get("vulnerable_version_range") or ""))
            fixed = v.get("first_patched_version") or ""
            adv.ranges[-1].fixed = fixed.get("identifier", "") if isinstance(fixed, dict) else str(fixed)
    scores = item.get("cvss_severities") or {}
    for score in (scores.get("cvss_v4"), scores.get("cvss_v3"), item.get("cvss")):
        if score and score.get("score") and score.get("vector_string"):
            adv.cvss_score, adv.cvss_vector = float(score["score"]), score["vector_string"]
            break
    adv.cwes = [c["cwe_id"] for c in item.get("cwes") or [] if c.get("cwe_id")]
    adv.references = [r for r in item.get("references") or [] if isinstance(r, str)][:10]
    return adv
