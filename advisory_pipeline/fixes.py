"""Turn AFFECTED findings into a fix list the patcher can consume.

This is the bridge that makes find-and-fix one flow. The pipeline finds and
triages; `export-fixes` writes the confirmed-affected findings, each with the
first safe version where the advisory gives one, to a JSON file that
`pipeline/cve_patch_finder.py --format pipeline` reads and acts on.

Only findings the pipeline marked AFFECTED are written. PROPOSED_SAFE,
NEEDS_REVIEW and FALSE_ALARM are left out on purpose: the first still needs a
human to agree, the second is unknown, and the third was already ruled out.
"""
import json
from datetime import datetime, timezone

from .matcher import normalise
from .models import Status
from .pipeline import grouped, merged
from .versions import parse as parse_version


def _fix_version(advisory, package, ecosystem):
    """Highest first-safe version the advisory lists for this package.

    Uses `fixed` when the source gives it, otherwise the exclusive end of an
    affected range (the first version outside it). Picks the highest across
    ranges so the result clears every affected span. Returns "" when none is
    given, which leaves the patcher to fall back to the npm latest.
    """
    if advisory is None:
        return ""
    best, best_key = "", None
    for r in advisory.ranges:
        if normalise(r.package) != normalise(package):
            continue
        if ecosystem and r.ecosystem and r.ecosystem != ecosystem:
            continue
        candidate = r.fixed or (r.end if r.end and not r.end_inclusive else "")
        if not candidate:
            continue
        key = parse_version(candidate, ecosystem or r.ecosystem)
        if key is not None:
            if best_key is None or key > best_key:
                best, best_key = candidate, key
        elif not best:
            best = candidate            # keep something even if it will not parse
    return best


def fix_items(store):
    """One dict per AFFECTED finding, joined to its advisory for the fix version."""
    advisories = {i: merged(i, g) for i, g in grouped(store.advisories()).items()}
    items = []
    for f in store.findings():
        if f.status is not Status.AFFECTED:
            continue
        advisory = advisories.get(f.advisory_id)
        items.append({
            "cve":       f.advisory_id,
            "package":   f.package,
            "ecosystem": f.ecosystem,
            "installed": f.version,
            "fixed":     _fix_version(advisory, f.package, f.ecosystem),
            "direct":    f.direct,
            "via":       f.via,
            "severity":  f.severity or (advisory.severity if advisory else ""),
            "title":     advisory.title if advisory else f.package,
            "url":       f.url or (advisory.url if advisory else ""),
        })
    return items


def export(store, path):
    """Write the fix list to `path`. Returns the findings written."""
    items = fix_items(store)
    payload = {
        "source": "advisory_pipeline",
        "generated": datetime.now(timezone.utc).isoformat(),
        "findings": items,
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return items
