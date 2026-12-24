"""NVD CVE API 2.0 client and parser."""
import os
import time
from datetime import timedelta
from urllib.parse import urlencode

from ..http import get_json
from ..models import Advisory, AffectedRange

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
MAX_WINDOW = timedelta(days=119)           # NVD refuses windows over 120 days
ECOSYSTEMS = {"node.js": "npm", "nodejs": "npm", "python": "pypi"}


class NvdFeed:
    name = "nvd"

    def __init__(self, fetch=get_json, sleep=time.sleep):
        self.fetch, self.sleep = fetch, sleep
        self.key = os.environ.get("NVD_API_KEY", "")
        self.delay = 0.7 if self.key else 6.5   # stays under NVD's published limits

    def _get(self, params):
        headers = {"apiKey": self.key} if self.key else {}
        return self.fetch(f"{API}?{urlencode(params)}", headers)

    def poll(self, since, until):
        """All CVEs modified in the window. Raises on any failed page, so the
        caller keeps its old checkpoint and nothing is skipped."""
        out, start = [], since
        while start < until:
            end, index = min(start + MAX_WINDOW, until), 0
            while True:
                data = self._get({"lastModStartDate": start.isoformat(timespec="milliseconds"),
                                  "lastModEndDate": end.isoformat(timespec="milliseconds"),
                                  "startIndex": index, "resultsPerPage": PAGE})
                items = data["vulnerabilities"]
                out += [parse_cve(i["cve"]) for i in items]
                index += len(items)
                self.sleep(self.delay)
                if index >= data["totalResults"]:
                    break
                if not items:
                    raise ValueError("NVD returned an empty page before the end")
            start = end
        return out

    def by_id(self, cve_id):
        items = self._get({"cveId": cve_id})["vulnerabilities"]
        self.sleep(self.delay)
        return parse_cve(items[0]["cve"]) if items else None


def parse_cve(cve):
    text = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    advisory = Advisory(cve["id"], "nvd", cve["id"], f"https://nvd.nist.gov/vuln/detail/{cve['id']}",
                        cve.get("published", ""), text, _severity(cve.get("metrics", {})))
    if cve.get("vulnStatus") == "Rejected":
        return advisory
    for config in cve.get("configurations", []):
        nodes = config.get("nodes", [])
        combined = len(nodes) > 1 and config.get("operator") == "AND"
        negated = config.get("negate") or any(n.get("negate") for n in nodes)
        for node in nodes:
            for m in node.get("cpeMatch", []):
                if m.get("vulnerable"):
                    rng = _range(m)
                    if rng:
                        rng.parseable = rng.parseable and not negated
                        advisory.ranges.append(rng)
                        advisory.conditional |= combined
    if not advisory.ranges and not cve.get("configurations"):
        advisory.unresolved = "NVD has not published affected versions yet"
    return advisory


def _range(m):
    parts = m["criteria"].replace("\\:", "\0").split(":")
    if len(parts) < 13 or parts[2] != "a":
        return None                        # operating systems and hardware are out of scope
    clean = [p.replace("\0", ":").replace("\\", "") for p in parts]
    version, update, target = clean[5], clean[6], clean[10].lower()
    rng = AffectedRange(clean[4], ECOSYSTEMS.get(target, "" if target in ("*", "-") else target))
    rng.start = m.get("versionStartIncluding") or m.get("versionStartExcluding") or ""
    rng.start_inclusive = "versionStartExcluding" not in m
    rng.end = m.get("versionEndExcluding") or m.get("versionEndIncluding") or ""
    rng.end_inclusive = "versionEndIncluding" in m
    if version not in ("*", "-"):
        rng.exact = version
    rng.parseable = version != "-" and update in ("*", "-")
    return rng


def _severity(metrics):
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        if metrics.get(key):
            return metrics[key][0].get("cvssData", {}).get("baseSeverity", "")
    v2 = metrics.get("cvssMetricV2")
    return v2[0].get("baseSeverity", "") if v2 else ""
