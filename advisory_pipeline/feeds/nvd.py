"""NVD CVE API 2.0 client and parser."""
import os
import re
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


def parse_cve(cve):
    text = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    advisory = Advisory(cve["id"], "nvd", cve["id"], f"https://nvd.nist.gov/vuln/detail/{cve['id']}",
                        cve.get("published", ""), text, _severity(cve.get("metrics", {})))
    advisory.cvss_score, advisory.cvss_vector = _score(cve.get("metrics", {}))
    advisory.cwes = sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])
                            if re.fullmatch(r"CWE-\d+", d.get("value", ""))})
    advisory.references = [r["url"] for r in cve.get("references", []) if r.get("url")][:10]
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
        # NVD has not analysed it, but the reporter (for example GitHub) may state versions
        advisory.ranges, stated = _reported(cve.get("affected", []))
        advisory.unresolved = "NVD has not analysed this yet. " + (
            f"The reporter says affected: {'; '.join(stated)[:300]}" if stated
            else "No affected versions are stated")
    return advisory


def _reported(affected):
    """Reads the reporter's own version data. Unknown formats become unparseable
    ranges, so they can never rule a project out."""
    ranges, stated = [], []
    for product in (p for a in affected for p in a.get("affectedData", [])):
        name = product.get("packageName") or product.get("product") or ""
        registry = product.get("collectionURL", "").lower()
        ecosystem = "npm" if "npmjs" in registry else "pypi" if "pypi" in registry else ""
        if not name:
            continue
        # "affected by default" means versions outside the list may be affected too
        if product.get("defaultStatus") == "affected" or not product.get("versions"):
            ranges.append(AffectedRange(name, ecosystem, parseable=False))
        for v in product.get("versions", []):
            if v.get("status") == "unaffected":
                continue
            text = str(v.get("version", ""))
            limit = v.get("lessThan") or v.get("lessThanOrEqual")
            stated.append(f"{name} {text}" + (f" up to {limit}" if limit else ""))
            if v.get("status") != "affected" or v.get("changes"):
                ranges.append(AffectedRange(name, ecosystem, parseable=False))
            elif limit:
                start = "" if text in ("", "0", "*", "unspecified") else text
                ranges.append(AffectedRange(name, ecosystem, start=start, end=limit,
                                            end_inclusive=not v.get("lessThan"), parseable="*" not in limit))
            else:
                ranges.append(parse_range(name, ecosystem, text))
    return ranges, stated


def parse_range(name, ecosystem, text):
    """Reads text such as ">= 13.0.5, < 14.0.6"."""
    rng = AffectedRange(name, ecosystem)
    for part in text.split(","):
        m = re.fullmatch(r"\s*(>=|<=|<|>|=)?\s*(v?\d[\w.+-]*)\s*", part)
        op = m and (m.group(1) or "=")
        slot = {">": "start", ">=": "start", "<": "end", "<=": "end", "=": "exact"}.get(op)
        if not m or getattr(rng, slot):
            rng.parseable = False          # not understood, or two limits of the same kind
            continue
        setattr(rng, slot, m.group(2))
        if slot == "start":
            rng.start_inclusive = op == ">="
        elif slot == "end":
            rng.end_inclusive = op == "<="
            rng.fixed = "" if rng.end_inclusive else rng.end
    if rng.exact and (rng.start or rng.end):
        rng.parseable = False
    return rng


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
    rng.fixed = m.get("versionEndExcluding", "")
    rng.parseable = version != "-" and update in ("*", "-")
    return rng


def _score(metrics):
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key, [])[:1]:
            data = m.get("cvssData", {})
            vector = data.get("vectorString", "")
            # leaves out the optional metrics that were not set, which only add length
            vector = "/".join(p for p in vector.split("/") if not p.endswith(":X"))
            return float(data.get("baseScore") or 0), vector
    return 0.0, ""


def _severity(metrics):
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        if metrics.get(key):
            return metrics[key][0].get("cvssData", {}).get("baseSeverity", "")
    v2 = metrics.get("cvssMetricV2")
    return v2[0].get("baseSeverity", "") if v2 else ""
