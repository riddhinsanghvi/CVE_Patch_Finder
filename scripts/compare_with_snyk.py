"""Checks the results against a Snyk report for the same project.

    python scripts/compare_with_snyk.py

Reads the live GitHub Advisory Database, and NVD records from a public GitHub mirror.
"""
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from advisory_pipeline.feeds.github import GitHubFeed  # noqa: E402
from advisory_pipeline.feeds.nvd import parse_cve  # noqa: E402
from advisory_pipeline.http import get_json  # noqa: E402
from advisory_pipeline.inventory import load_project  # noqa: E402
from advisory_pipeline.pipeline import evaluate  # noqa: E402
from advisory_pipeline.store import Store  # noqa: E402

MIRROR = "https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/main"


def main():
    report = json.loads((ROOT / "pipeline/reports/Snyk_report.json").read_text(encoding="utf-8"))
    project = load_project("shop", ROOT / "vulnerable-shopping-app")
    expected = sorted({(c, v["packageName"], v["version"])
                       for v in report["vulnerabilities"] for c in v["identifiers"].get("CVE", [])})
    store = Store(":memory:")
    store.save_advisories(GitHubFeed().poll([project]))
    for cve in sorted({c for c, _, _ in expected}):
        _, year, number = cve.split("-")
        store.save_advisories([parse_cve(get_json(f"{MIRROR}/CVE-{year}/CVE-{year}-{number[:-2]}xx/{cve}.json"))])
    evaluate(store, "compare", [project])
    status = {(f.advisory_id, f.package, f.version): f.status.value for f in store.findings()}
    counts = Counter()
    for key in expected:
        result = status.get(key, "missed")
        counts[result] += 1
        if result != "affected":
            print(f"{result:15} {' '.join(key)}")
    print(f"\n{len(expected)} Snyk findings with a CVE: {dict(counts)}")


if __name__ == "__main__":
    main()
