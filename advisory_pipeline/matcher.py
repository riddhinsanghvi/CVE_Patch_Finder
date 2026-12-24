"""Three-tier version matching.

Tier 1  exact     Same ecosystem, exact resolved version from a lockfile or pin.
Tier 2  declared  Same ecosystem, but only a declared range such as ^4.17.0 is known.
Tier 3  name      Name matches but the source does not state an ecosystem.
                  This tier can never say "affected" by itself.

Rule for every tier: "not affected" needs every range to be understood and to
exclude the dependency. One unknown range makes the result NEEDS_REVIEW.
Blog posts can raise a finding but can never rule one out, because an article is
not a complete list of affected versions. The same goes for NVD records that list
only single versions and no range: those are often just the versions someone tested.
"""
import re

from .models import Finding, Status
from .versions import declared_interval, in_range, interval_overlap


NAME_HIT = "name and version match, but the advisory does not state the ecosystem"


def normalise(name):
    return re.sub(r"[-_.]+", "-", (name or "").lower())


def match(advisory, project):
    findings = []
    names = {normalise(r.package) for r in advisory.ranges}
    for dep in project.dependencies:
        if normalise(dep.name) not in names:
            continue
        ranges = [r for r in advisory.ranges
                  if normalise(r.package) == normalise(dep.name)
                  and r.ecosystem in ("", dep.ecosystem)]
        if ranges:
            findings.append(_decide(advisory, project, dep, ranges))
    return findings


def _decide(advisory, project, dep, ranges):
    known = [r for r in ranges if r.ecosystem]
    if dep.version:
        checks = [(r, in_range(dep.version, r, dep.ecosystem)) for r in ranges]
        hit = any(result is True for r, result in checks if r.ecosystem)
        weak = any(result is True for r, result in checks if not r.ecosystem)
        unknown = any(result is None for _, result in checks)
        tier = 1 if known else 3
        shown = dep.version
    else:
        interval = declared_interval(dep.declared)
        checks = [(r, interval_overlap(interval, r, dep.ecosystem)) for r in ranges]
        hit = any(result == "inside" for r, result in checks if r.ecosystem)
        weak = any(result == "partial" or (result == "inside" and not r.ecosystem)
                   for r, result in checks)
        unknown = any(result is None for _, result in checks)
        tier = 2 if known else 3
        shown = dep.declared or "unknown"

    if advisory.source != "github":        # GitHub reviews its version lists, the others are partial
        unknown = unknown or advisory.source != "nvd" or all(r.exact for r in ranges)
    if hit:
        status, reason = Status.AFFECTED, f"{shown} is inside an affected range"
    elif weak:
        status = Status.NEEDS_REVIEW
        reason = (f"{shown} may resolve to an affected version" if known
                  else NAME_HIT)
    elif unknown:
        status, reason = Status.NEEDS_REVIEW, f"{shown} could not be safely ruled out"
    else:
        status, reason = Status.NOT_AFFECTED, f"{shown} is outside every affected range"
    return Finding(advisory.id, project.name, dep.name, shown, status, tier, reason,
                   advisory.severity, advisory.url, source=advisory.source)


def combine(findings):
    """One answer from several sources about the same CVE, project and version.

    Affected wins over everything. "Not affected" from GitHub may settle a "needs
    review" that comes from missing data, because it knows the exact package. It never
    overrides "affected", or a review where another source lists this version."""
    best = {}
    for f in findings:
        best.setdefault(f.status, f)
    clear = next((f for f in findings if f.status is Status.NOT_AFFECTED and f.source == "github"), None)
    listed = next((f for f in findings if f.reason == NAME_HIT), None)
    pick = (best.get(Status.AFFECTED) or listed or clear or best.get(Status.NEEDS_REVIEW) or findings[0])
    if pick.status is Status.AFFECTED and Status.NOT_AFFECTED in best:
        pick.reason += f" according to {pick.source}, but {best[Status.NOT_AFFECTED].source} says it is not"
    pick.severity = pick.severity or next((f.severity for f in findings if f.severity), "")
    pick.source = " + ".join(sorted({f.source for f in findings}))
    return pick
