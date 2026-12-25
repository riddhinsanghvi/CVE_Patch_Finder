"""Strict version parsing. Anything not fully understood returns None, and
callers must treat None as "unknown", never as "not affected"."""
import re

_SEMVER = re.compile(r"^[v=]?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")
_PLAIN = re.compile(r"^v?\d+(?:\.\d+)*$")


def parse(version, ecosystem=""):
    v = str(version or "").strip()
    if ecosystem == "pypi":
        # PEP 440 pre, post and dev releases are deliberately left as unknown
        if not _PLAIN.match(v):
            return None
        parts = [int(p) for p in v.lstrip("v").split(".")]
        while parts and parts[-1] == 0:
            parts.pop()
        return (tuple(parts), (1,))
    m = _SEMVER.match(v)
    if not m:
        return None
    core = [int(m.group(i) or 0) for i in (1, 2, 3)]
    while core and core[-1] == 0:
        core.pop()
    if not m.group(4):
        return (tuple(core), (1,))         # a release sorts after its pre-releases
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in m.group(4).split("."))
    return (tuple(core), (0, ids))


def in_range(version, rng, ecosystem=""):
    """True, False, or None when the comparison cannot be trusted."""
    v = parse(version, ecosystem)
    if v is None or not rng.parseable:
        return None
    if rng.exact:
        e = parse(rng.exact, ecosystem)
        return None if e is None else v == e
    if rng.start:
        s = parse(rng.start, ecosystem)
        if s is None:
            return None
        if v < s or (v == s and not rng.start_inclusive):
            return False
    if rng.end:
        e = parse(rng.end, ecosystem)
        if e is None:
            return None
        if v > e or (v == e and not rng.end_inclusive):
            return False
    return True


def declared_interval(spec):
    """Turn a simple npm range into (low, high_exclusive). None if not simple."""
    m = re.match(r"^([~^])\s*v?(\d+)\.(\d+)\.(\d+)$", (spec or "").strip())
    if not m:
        return None
    op, a, b, c = m.group(1), int(m.group(2)), int(m.group(3)), int(m.group(4))
    if op == "~":
        high = (a, b + 1, 0)
    elif a:
        high = (a + 1, 0, 0)
    elif b:
        high = (0, b + 1, 0)
    else:
        high = (0, 0, c + 1)
    return f"{a}.{b}.{c}", ".".join(map(str, high))


def interval_overlap(interval, rng, ecosystem=""):
    """'inside', 'outside', 'partial', or None when unknown."""
    if interval is None or not rng.parseable:
        return None
    lo, hi = (parse(x, ecosystem) for x in interval)
    if rng.exact:
        e = parse(rng.exact, ecosystem)
        if e is None:
            return None
        return "partial" if lo <= e < hi else "outside"
    s = parse(rng.start, ecosystem) if rng.start else None
    e = parse(rng.end, ecosystem) if rng.end else None
    if (rng.start and s is None) or (rng.end and e is None):
        return None
    if s is not None and s >= hi:
        return "outside"
    if e is not None and (e < lo or (e == lo and not rng.end_inclusive)):
        return "outside"
    starts_before = s is None or s < lo or (s == lo and rng.start_inclusive)
    ends_after = e is None or e >= hi
    return "inside" if starts_before and ends_after else "partial"
