"""Checks the matcher against a Snyk report for the same project.

    python scripts/compare_with_snyk.py

Downloads each CVE in the report from a public GitHub mirror of NVD data.
"""
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from advisory_pipeline.feeds.nvd import parse_cve  # noqa: E402
from advisory_pipeline.http import get_json  # noqa: E402
from advisory_pipeline.inventory import load_project  # noqa: E402
from advisory_pipeline.matcher import match  # noqa: E402
from advisory_pipeline.pipeline import unanalysed  # noqa: E402

MIRROR = "https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/main"

report = json.loads((ROOT / "pipeline/reports/Snyk_report.json").read_text(encoding="utf-8"))
project = load_project("shop", ROOT / "vulnerable-shopping-app")
expected = sorted({(c, v["packageName"], v["version"])
                   for v in report["vulnerabilities"] for c in v["identifiers"].get("CVE", [])})
records, counts = {}, Counter()
for cve, package, version in expected:
    if cve not in records:
        _, year, number = cve.split("-")
        records[cve] = parse_cve(get_json(f"{MIRROR}/CVE-{year}/CVE-{year}-{number[:-2]}xx/{cve}.json"))
    advisory = records[cve]
    found = [f for f in match(advisory, project) if (f.package, f.version) == (package, version)]
    if found:
        result = found[0].status.value
    else:
        result = "listed for a person to read" if unanalysed([advisory], [project]) else "missed"
    counts[result] += 1
    if result != "affected":
        print(f"{result:30} {cve:16} {package} {version}")
print(f"\n{len(expected)} Snyk findings with a CVE: {dict(counts)}")
