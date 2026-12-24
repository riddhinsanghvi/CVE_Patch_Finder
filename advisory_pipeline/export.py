"""The downloadable vulnerability assessment report.

html       For people. Also the source of the PDF.
pdf        The same report, printed by a Chrome, Edge or Chromium already installed.
cyclonedx  For other security tools: CycloneDX 1.6 JSON with vulnerability details.
"""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import uuid
from collections import Counter
from datetime import datetime
from html import escape
from pathlib import Path
from urllib.parse import quote

from .matcher import normalise
from .models import Status
from .versions import in_range, parse

VERSION = "1.0"
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", ""]
FORMATS = {"html": ("html", "text/html"), "pdf": ("pdf", "application/pdf"),
           "cyclonedx": ("cdx.json", "application/json")}
BROWSERS = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
]


class ExportError(Exception):
    pass


def rank(severity):
    return SEVERITIES.index(severity) if severity in SEVERITIES else len(SEVERITIES) - 1


def word(severity):
    return severity.capitalize() if severity in SEVERITIES[:4] else "Not rated"


class Report:
    """Everything the formats share, for one project or for all of them."""
    def __init__(self, context, findings, advisories, project="", prepared_by=""):
        names = [p["name"] for p in context["projects"]]
        if project and project not in names:
            raise ExportError("this project is not in the last run")
        self.context, self.project = context, project
        self.prepared_by = prepared_by.strip()[:100]
        self.projects = [p for p in context["projects"] if not project or p["name"] == project]
        self.advisories = {a.id: a for a in advisories}
        self.findings = sorted((f for f in findings if not project or f.project == project),
                               key=lambda f: (rank(f.severity), f.advisory_id, f.project, f.package, f.version))
        self.created = datetime.fromisoformat(context["created"])
        slug = re.sub(r"[^A-Za-z0-9]+", "-", project).strip("-").lower() or "all-projects"
        self.id = f"VAR-{context['run_id']}-{slug}"
        self.name = f"vulnerability-report-{slug}-{self.created:%Y-%m-%d}"
        # Affected ranges by exact package, to check that a suggested version is itself clean
        self.ranges = {}
        for a in advisories:
            for r in a.ranges:
                if r.ecosystem:
                    self.ranges.setdefault((r.ecosystem, normalise(r.package)), []).append(r)

    def having(self, status):
        return [f for f in self.findings if f.status is status]

    def _hit(self, finding):
        """The affected ranges that the installed version is in."""
        advisory = self.advisories.get(finding.advisory_id)
        return [r for r in (advisory.ranges if advisory else [])
                if r.ecosystem in ("", finding.ecosystem) and normalise(r.package) == normalise(finding.package)
                and in_range(finding.version, r, finding.ecosystem)]

    def fixed_in(self, finding):
        """The first fixed version, or "above X" if the source only gives the last affected one."""
        hit, eco = self._hit(finding), finding.ecosystem
        known = [r.fixed for r in hit if r.fixed and parse(r.fixed, eco)]
        if known:
            return max(known, key=lambda v: parse(v, eco))
        last = [r.end for r in hit if r.end and r.end_inclusive and parse(r.end, eco)]
        return "above " + max(last, key=lambda v: parse(v, eco)) if last and len(last) == len(hit) else ""

    def target(self, ecosystem, package, installed):
        """Lowest fixed version above the installed one with no known affected range."""
        ranges, now = self.ranges.get((ecosystem, normalise(package)), []), parse(installed, ecosystem)
        if now is None:
            return ""
        options = {r.fixed for r in ranges if r.fixed and parse(r.fixed, ecosystem) and parse(r.fixed, ecosystem) > now}
        for version in sorted(options, key=lambda v: parse(v, ecosystem)):
            if not any(_may_affect(version, r, ecosystem) for r in ranges):
                return version
        return ""

    def plan(self):
        """One action for each installed package, most urgent first."""
        groups = {}
        for f in self.having(Status.AFFECTED):
            groups.setdefault((f.project, f.ecosystem, f.package, f.version), []).append(f)
        out = []
        for (project, ecosystem, package, version), items in groups.items():
            target, above = self.target(ecosystem, package, version), ""
            if not target:
                fixes = [self.fixed_in(f) for f in items]
                above = fixes[0] if len(set(fixes)) == 1 and fixes[0].startswith("above ") else ""
            out.append({"project": project, "package": package, "version": version, "target": target, "above": above,
                        "major": bool(target) and _series(target) != _series(version),
                        "count": len(items), "worst": min((f.severity for f in items), key=rank),
                        "direct": items[0].direct, "dev": items[0].dev, "via": items[0].via})
        return sorted(out, key=lambda p: (rank(p["worst"]), p["dev"], not p["direct"], -p["count"], p["package"]))


def _may_affect(version, r, ecosystem):
    """True if the version is affected or we cannot tell. A record for one unusual
    build, such as 5.0.0 alpha 1, only matters for that version number."""
    if r.exact and not r.parseable and parse(r.exact, ecosystem):
        return parse(r.exact, ecosystem) == parse(version, ecosystem)
    return in_range(version, r, ecosystem) is not False


def _series(version):
    """Versions in the same series should be compatible: 1.x, or 0.4.x before 1.0."""
    parts = re.findall(r"\d+", version)
    return tuple(parts[:2]) if parts[:1] == ["0"] else tuple(parts[:1])


# ---------------------------------------------------------------- web page and PDF

CSS = """
@page { size: A4; margin: 18mm 16mm 20mm;
  @bottom-left { content: "Confidential"; font: 9pt sans-serif; color: #555; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font: 9pt sans-serif; color: #555; } }
* { box-sizing: border-box; }
body { font: 11pt/1.5 system-ui, "Helvetica Neue", Arial, sans-serif; color: #191919; background: #fff; max-width: 900px; margin: 0 auto; padding: 32px 20px; }
@media print { body { max-width: none; padding: 0; } a { color: inherit; } }
h1 { font-size: 24pt; line-height: 1.2; margin: 6px 0 4px; }
h2 { font-size: 16pt; margin: 32px 0 8px; padding-top: 8px; border-top: 2px solid #191919; break-after: avoid; }
h3 { font-size: 12pt; margin: 20px 0 6px; break-after: avoid; }
p { margin: 6px 0; } ul { margin: 6px 0; padding-left: 20px; } li { margin: 3px 0; }
.mark { font-weight: 700; } .soft { color: #555; }
table { width: 100%; border-collapse: collapse; margin: 8px 0 14px; font-size: 10pt; }
th, td { text-align: left; vertical-align: top; padding: 5px 7px; border: 1px solid #ccc; overflow-wrap: break-word; }
th { background: #f0f0f0; font-weight: 600; } thead { display: table-header-group; } tr { break-inside: avoid; }
.facts th { width: 150px; } .num { white-space: nowrap; }
h1, h2, h3, .intro { break-inside: avoid; } .intro { break-after: avoid; }
.findings, .plan { table-layout: fixed; } .findings { font-size: 9.5pt; }
.findings th:nth-child(1) { width: 8%; } .findings th:nth-child(3) { width: 17%; } .findings th:nth-child(4) { width: 16%; } .findings th:nth-child(5) { width: 10%; }
.plan th:nth-child(1) { width: 17%; } .plan th:nth-child(3) { width: 13%; } .plan th:nth-child(4) { width: 11%; } .plan th:nth-child(5) { width: 12%; } .plan th:nth-child(6) { width: 11%; } .plan th:nth-child(7) { width: 10%; }
.vector { font-size: 7.5pt; color: #555; overflow-wrap: anywhere; }
.sev { display: inline-block; padding: 0 7px; border-radius: 4px; border: 1px solid #191919; font-weight: 600; white-space: nowrap; }
.sev.critical { background: #a31621; color: #fff; border-color: #a31621; } .sev.high { background: #f6c3ae; }
.sev.medium { background: #fde6a8; } .sev.low { background: #e6e6e6; }
.sign td { height: 34px; }
"""


def e(value):
    return escape(str(value), quote=True)


def a(url, text=None):
    return f'<a href="{e(url)}">{e(text or url)}</a>' if str(url).startswith("https://") else e(text or url)


def badge(severity):
    return f'<span class="sev {severity.lower()}">{word(severity)}</span>'


def table(head, body, css=""):
    """Cells must already be escaped."""
    rows = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in body)
    return f'<table class="{css}"><thead><tr>' + "".join(f"<th>{h}</th>" for h in head) + f"</tr></thead><tbody>{rows}</tbody></table>"


def facts(pairs):
    return '<table class="facts"><tbody>' + "".join(f"<tr><th>{k}</th><td>{v}</td></tr>" for k, v in pairs if v) + "</tbody></table>"


def bullets(items):
    return "<ul>" + "".join(f"<li>{i}</li>" for i in items) + "</ul>"


def plural(n, one, many=None):
    return f"{n} {one if n == 1 else many or one + 's'}"


def _used(f):
    if f.direct:
        text = "Direct dependency"
    else:
        text = "Indirect, brought in by " + ", ".join(f.via[:5]) if f.via else "Indirect dependency"
    return text + (". Development tools only" if f.dev else "")


def to_html(r):
    affected, plan = r.having(Status.AFFECTED), r.plan()
    review, proposed = r.having(Status.NEEDS_REVIEW), r.having(Status.PROPOSED_SAFE)
    alarms, ruled_out = r.having(Status.FALSE_ALARM), r.having(Status.NOT_AFFECTED)
    counts = Counter(f.severity if f.severity in SEVERITIES else "" for f in affected)
    where = r.project or plural(len(r.projects), "project")
    place = {(p["project"], p["package"], p["version"]): i for i, p in enumerate(plan)}
    affected.sort(key=lambda f: place[(f.project, f.package, f.version)])   # keeps severity order inside a package
    ids = {f.key: f"F-{i:03}" for i, f in enumerate(affected, 1)}
    out = []
    add = out.append

    add(f'<p class="mark">CONFIDENTIAL</p><h1>Vulnerability Assessment Report</h1><p class="soft">Known vulnerabilities in third-party packages: {e(where)}</p>')
    add(facts([("Report ID", e(r.id)), ("Results from", f"{r.created:%Y-%m-%d %H:%M} UTC"),
               ("Projects", e(", ".join(p["name"] for p in r.projects))),
               ("Prepared by", e(r.prepared_by) or "Not stated"),
               ("Tool", f"CVE Patch Finder advisory pipeline {VERSION}"),
               ("Status", "Draft until signed in section 10"),
               ("Handling", "This report lists weaknesses. Share it only with people who need it to fix them.")]))

    # 1
    add("<h2>1. Executive summary</h2>")
    packages = len({(f.project, f.package, f.version) for f in affected})
    if affected:
        add(f"<p><strong>{plural(len(affected), 'finding')} in {plural(packages, 'installed package version')} "
            f"{'needs' if len(affected) == 1 else 'need'} action</strong> in {e(where)}. "
            f"{plural(len(review) + len(proposed), 'more finding')} still {'needs' if len(review) + len(proposed) == 1 else 'need'} a person to decide.</p>")
    else:
        add(f"<p><strong>No installed version was found in a known affected range</strong> in {e(where)}. "
            f"{plural(len(review) + len(proposed), 'finding')} still {'needs' if len(review) + len(proposed) == 1 else 'need'} a person to decide. This does not prove that the project is secure. See section 8.</p>")
    add(table(["Severity", "Affected findings"], [[badge(s), counts[s]] for s in SEVERITIES if s or counts[""]]))
    if r.context["errors"]:
        add("<p><strong>Results may be incomplete:</strong> at least one data source failed. See section 8.</p>")
    if plan:
        add("<p><strong>Do these first:</strong></p>")
        add(bullets(f"{e(p['project'])}: {_action(p)} ({word(p['worst']).lower()}, {plural(p['count'], 'finding')})" for p in plan[:5]))
    add("<p>Severity shows how bad a vulnerability can be in general. This assessment did not test whether each one can be exploited in these projects.</p>")

    # 2
    add("<h2>2. Scope</h2>")
    add(table(["Project", "Packages checked"], [[e(p["name"]), p["packages"]] for p in r.projects]))
    add("<p><strong>Included:</strong> the exact package versions in package-lock.json, and the versions stated in requirements.txt.</p>"
        "<p><strong>Not included:</strong> the projects' own code, server settings, containers, operating systems, live systems and secrets.</p>")

    # 3
    add("<h2>3. Method</h2>")
    add(bullets(["Installed packages are read from the project files. No project code is run.",
                 "Advisories come from the GitHub Advisory Database, for every installed npm and PyPI package, and from the NVD, for CVEs changed since shortly before the first run.",
                 "<strong>Tier 1:</strong> the exact installed version is compared with the affected range for the same package.",
                 "<strong>Tier 2:</strong> only a declared version range is known, so the two ranges are compared.",
                 "<strong>Tier 3:</strong> the name matches, but the advisory does not say which package system it means. This is never reported as affected without a person.",
                 "If sources disagree, affected wins and the reason says so. Anything that cannot be compared goes to a person."]))
    add(table(["Severity", "CVSS score (version 3 and 4)"], [[badge("CRITICAL"), "9.0 to 10.0"], [badge("HIGH"), "7.0 to 8.9"], [badge("MEDIUM"), "4.0 to 6.9"], [badge("LOW"), "0.1 to 3.9"]]))
    add('<p class="soft">The severity label is the one published by the source. It can differ from the score if the source rated it another way.</p>')

    # 4
    add("<h2>4. Remediation plan</h2>")
    if plan:
        add("<p>One action for each package. The suggested version is the lowest fixed version that is not in any other affected range known to this tool. Test each upgrade before release.</p>")
        add(table(["Project", "Action", "Worst", "Findings", "Used as", "Owner", "Due date"],
                  [[e(p["project"]), _action(p), badge(p["worst"]), p["count"],
                    ("Direct" if p["direct"] else "Indirect") + (", dev tools only" if p["dev"] else ""), "", ""] for p in plan], "plan"))
        add("<p>For an indirect package, first upgrade the package that brings it in. If that is not possible, npm can force the version with the overrides section of package.json.</p>")
    else:
        add("<p>No upgrades are needed for the findings in this report.</p>")

    # 5
    add("<h2>5. Affected findings</h2>")
    add("<p>Grouped by installed package, in the same order as the plan above.</p>" if affected else "<p>None.</p>")
    for p in plan:
        items = [f for f in affected if (f.project, f.package, f.version) == (p["project"], p["package"], p["version"])]
        add(f'<div class="intro"><h3>{e(p["package"])} {e(p["version"])}{"" if r.project else " in " + e(p["project"])}</h3>'
            f"<p>{e(_used(items[0]))}. {_action(p)}.</p></div>")
        add(table(["ID", "Vulnerability", "Severity", "Affected versions", "Fixed in"],
                  [_finding(r, f, ids[f.key]) for f in items], "findings"))

    # 6
    add("<h2>6. Findings that need a decision</h2>")
    if review or proposed:
        add("<p>There is not enough data to say that these are safe. Treat them as open.</p>")
        add(table(["Advisory", "Project", "Package", "Severity", "Status", "Reason"],
                  [[a(f.url, f.advisory_id), e(f.project), f"{e(f.package)} {e(f.version)}", badge(f.severity),
                    "Proposed safe" if f.status is Status.PROPOSED_SAFE else "Needs review",
                    e(f.reason) + "".join(f"<br>Proof: {e(p['path'])} line {p['line']}: {e(p['quote'])}" for p in f.evidence)]
                   for f in review + proposed]))
    else:
        add("<p>None.</p>")

    # 7
    add("<h2>7. False alarms and ruled out findings</h2>")
    if alarms:
        add("<p>A person marked these as false alarms:</p>")
        add(table(["Advisory", "Project", "Package", "Date", "Reason"],
                  [[a(f.url, f.advisory_id), e(f.project), f"{e(f.package)} {e(f.version)}",
                    f'<span class="num">{e(f.decision["at"][:10])}</span>', e(f.decision["reason"])] for f in alarms]))
    else:
        add("<p>No findings were marked as false alarms.</p>")
    add(f"<p>{plural(len(ruled_out), 'other finding')} {'was' if len(ruled_out) == 1 else 'were'} ruled out because the installed version is outside every affected range. The CycloneDX file lists each one.</p>")

    # 8
    add("<h2>8. Limits and gaps</h2>")
    add("<h3>In this run</h3>")
    gaps = [f"Data source failed: {e(x)}" for x in r.context["errors"]]
    gaps += [f"{e(p['name'])}: {e(w)}" for p in r.projects for w in p["warnings"]]
    if r.context["unread"]:
        gaps.append("These CVEs mention an installed package in any scanned project but could not be matched, and a person should read them: "
                    + "; ".join(f"{a(u['url'], u['title'])}" for u in r.context["unread"]))
    add(bullets(gaps) if gaps else "<p>No data source failed and no project file was unreadable.</p>")
    add("<h3>Always true</h3>")
    add(bullets(["Only published advisories can be found. Unknown vulnerabilities and some issues without a CVE are not listed.",
                 "Exploitability was not tested. A finding means that the installed version is in an affected range.",
                 "NVD records are read from the date of the first run. Older NVD records that are not in GitHub's database are not included.",
                 "A CVE can be missed if the sources use a different package name.",
                 "The results are from the date on the first page. New advisories appear every day, so run the tool again before relying on an old report."]))

    # 9
    add("<h2>9. Standards used</h2>")
    add(table(["Standard", "How it is used here"], [
        ["CVE and GHSA", "Names each vulnerability"], ["CVSS (FIRST)", "Score, vector and severity scale, as published by the sources"],
        ["CWE (MITRE)", "Type of weakness, where the source gives it"], ["CycloneDX 1.6 (OWASP)", "Format of the file for other tools"],
        ["NIST SP 800-115", "Guided the layout: scope, method, findings and recommendations"]]))
    add("<p>This report does not certify that a project or an organization complies with any standard.</p>")

    # 10
    add("<h2>10. Review and approval</h2>")
    add(table(["Role", "Name", "Signature", "Date"], [["Prepared by", e(r.prepared_by), "", ""], ["Reviewed by", "", "", ""], ["Approved by", "", "", ""]], "sign"))

    digest = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()
    return (f'<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
            f"<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'sha256-{digest}'\">"
            f'<meta name="viewport" content="width=device-width, initial-scale=1"><title>{e(r.id)}</title>'
            f"<style>{CSS}</style></head><body>" + "\n".join(out) + "</body></html>\n")


def _finding(r, f, number):
    adv = r.advisories.get(f.advisory_id)
    stated = [_range_text(x) for x in adv.ranges if normalise(x.package) == normalise(f.package)
              and x.ecosystem in ("", f.ecosystem)] if adv else []
    score = (f"<br>CVSS {adv.cvss_score:.1f}<br><span class='vector'>{e(adv.cvss_vector)}</span>"
             if adv and adv.cvss_score else "<br>No CVSS score given")
    facts_line = [", ".join(adv.cwes) if adv and adv.cwes else "No weakness type given", f"Tier {f.tier}", f"Source: {f.source}"]
    extra = "" if re.fullmatch(r"\S+ is inside an affected range", f.reason) else f"<br>{e(f.reason)}"
    text = (f"<strong>{e(adv.title if adv else f.advisory_id)}</strong><br>{e(_short(adv.summary, 260)) if adv else ''}{extra}"
            f"<br><span class='soft'>{e('. '.join(facts_line))}. </span>" + " ".join(a(u, n) for u, n in _named_links(f, adv)))
    return [number, text, badge(f.severity) + score, "<br>".join(e(x) for x in dict.fromkeys(stated)), e(r.fixed_in(f).capitalize()) or "Not listed"]


def _named_links(f, adv):
    url = adv.url if adv else f.url
    links = [(url, "GitHub advisory" if url.startswith("https://github.com/") else "Advisory")] if url else []
    nvd = f"https://nvd.nist.gov/vuln/detail/{f.advisory_id}"
    if re.fullmatch(r"CVE-\d{4}-\d+", f.advisory_id):
        links = [x for x in links if x[0] != nvd] + [(nvd, "NVD record")]
    return links


def _action(p):
    if p["above"]:
        return f"Upgrade {e(p['package'])} from {e(p['version'])} to a version {e(p['above'])}. The source does not name the fixed version, so check the advisory"
    if not p["target"]:
        return f"{e(p['package'])} {e(p['version'])}: the sources do not list a version that fixes everything. Check the advisories below"
    return f"Upgrade {e(p['package'])} from {e(p['version'])} to {e(p['target'])} or later" + (" (major version change)" if p["major"] else "")


def _range_text(r):
    if not r.parseable:
        return "stated in a form this tool cannot read"
    parts = [r.exact and f"= {r.exact}", r.start and f"{'>=' if r.start_inclusive else '>'} {r.start}",
             r.end and f"{'<=' if r.end_inclusive else '<'} {r.end}"]
    return ", ".join(p.replace(" ", "\u00a0") for p in parts if p) or "all versions"


def _short(text, limit=600):
    """Plain text from an advisory. Many are written in Markdown."""
    text = re.sub(r"```.*?(```|$)", " ", text, flags=re.S)
    text = re.sub(r"^\s*#+\s*(summary|impact|details|description|overview)?\s*:?\s*$", " ", text, flags=re.M | re.I)
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"^\s*(#+|[-*>])\s+", " ", text, flags=re.M)
    text = re.sub(r"\s+", " ", re.sub(r"[`]|\*\*|</?\w+[^>]*>", "", text)).strip()
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + " ..."


def _links(f, adv):
    links = [f.url] if f.url else []
    if re.fullmatch(r"CVE-\d{4}-\d+", f.advisory_id):
        links.append(f"https://nvd.nist.gov/vuln/detail/{f.advisory_id}")
    links += [u for u in (adv.references if adv else []) if u.startswith("https://")][:3]
    return list(dict.fromkeys(links))


def to_pdf(html):
    browser = os.environ.get("REPORT_BROWSER") or next((b for b in BROWSERS if Path(b).exists()), None) or next(
        filter(None, map(shutil.which, ("google-chrome", "chromium", "chromium-browser", "microsoft-edge"))), None)
    if not browser:
        raise ExportError("a PDF needs Chrome, Edge or Chromium. Download the web page instead and print it to PDF")
    tmp = tempfile.mkdtemp()
    try:
        return _print(browser, html, Path(tmp))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)   # the browser may still hold a file for a moment


def _print(browser, html, tmp):
    source, target = tmp / "report.html", tmp / "report.pdf"
    source.write_text(html, encoding="utf-8")
    try:
        process = subprocess.Popen(
            [browser, "--headless", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-extensions",
             f"--user-data-dir={tmp / 'profile'}", "--no-pdf-header-footer", f"--print-to-pdf={target}", source.as_uri()],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as exc:
        raise ExportError("the browser could not be started. Download the web page instead and print it to PDF") from exc
    try:                                   # some versions print the file but do not exit, so watch the file
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            ended = process.poll() is not None
            raw = target.read_bytes() if target.exists() else b""
            if raw.startswith(b"%PDF") and raw.rstrip().endswith(b"%%EOF"):
                return raw
            if ended:
                break
            time.sleep(0.2)
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    raise ExportError("the browser could not make the PDF. Download the web page instead and print it to PDF")


# ---------------------------------------------------------------- CycloneDX

def _purl(f):
    kind = {"npm": "npm", "pypi": "pypi"}.get(f.ecosystem)
    if not kind or not parse(f.version, f.ecosystem):
        return ""
    name = normalise(f.package) if kind == "pypi" else "/".join(quote(p, safe="") for p in f.package.split("/"))
    return f"pkg:{kind}/{name}@{quote(f.version, safe='')}"


ANALYSIS = {
    Status.AFFECTED: ("in_triage", "affected"), Status.PROPOSED_SAFE: ("in_triage", "unknown"),
    Status.NEEDS_REVIEW: ("in_triage", "unknown"), Status.FALSE_ALARM: ("false_positive", "unaffected"),
    Status.NOT_AFFECTED: ("not_affected", "unaffected"),
}


def to_cyclonedx(r):
    components, vulnerabilities = {}, []
    for f in r.findings:
        ref = f"{f.project}|{f.ecosystem}|{f.package}|{f.version}"
        component = {"type": "library", "bom-ref": ref, "name": f.package, "version": f.version,
                     "properties": [{"name": "cve-patch-finder:project", "value": f.project}]}
        if _purl(f):
            component["purl"] = _purl(f)
        components[ref] = component
        adv, (state, version_state) = r.advisories.get(f.advisory_id), ANALYSIS[f.status]
        detail = f.reason
        if f.status is Status.AFFECTED and f.decision:
            state = "exploitable"          # a person confirmed that it needs fixing
        elif f.status is Status.AFFECTED:
            detail += ". Whether it can be exploited in this project has not been tested"
        v = {"bom-ref": f.key, "id": f.advisory_id, "analysis": {"state": state, "detail": detail},
             "affects": [{"ref": ref, "versions": [{"version": f.version, "status": version_state}]}]}
        if f.url:
            v["source"] = {"name": f.source, "url": f.url}
        rating = {"severity": f.severity.lower() if f.severity in SEVERITIES[:4] else "unknown"}
        if adv and adv.cvss_score:
            version = re.match(r"CVSS:(4\.0|3\.1|3\.0)", adv.cvss_vector)
            rating.update(score=adv.cvss_score, vector=adv.cvss_vector, method={
                "4.0": "CVSSv4", "3.1": "CVSSv31", "3.0": "CVSSv3"}[version.group(1)] if version else "CVSSv2")
        v["ratings"] = [rating]
        if adv:
            v["description"] = _short(adv.summary, 2000) or adv.title
            v["cwes"] = [int(c[4:]) for c in adv.cwes if re.fullmatch(r"CWE-[1-9]\d*", c)]
            v["advisories"] = [{"url": u} for u in _links(f, adv)]
        if f.status is Status.AFFECTED:
            fixed = r.fixed_in(f)
            v["recommendation"] = f"Upgrade {f.package} to {fixed if not fixed.startswith('above') else 'a version ' + fixed}" if fixed else "No fixed version is listed"
        vulnerabilities.append(v)
    meta = {"timestamp": r.created.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": "CVE Patch Finder advisory pipeline", "version": VERSION}]},
            "component": {"type": "application", "bom-ref": "subject", "name": r.project or "all projects"},
            "properties": [{"name": "cve-patch-finder:report-id", "value": r.id}]
            + [{"name": "cve-patch-finder:gap", "value": x} for x in r.context["errors"]
               + [f"{p['name']}: {w}" for p in r.projects for w in p["warnings"]]]}
    if r.prepared_by:
        meta["authors"] = [{"name": r.prepared_by}]
    return json.dumps({"$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX",
                       "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1, "metadata": meta,
                       "components": list(components.values()), "vulnerabilities": vulnerabilities}, indent=2) + "\n"


def export(report, kind):
    """Returns (file name, media type, bytes)."""
    if kind not in FORMATS:
        raise ExportError("unknown report format")
    extension, media = FORMATS[kind]
    if kind == "cyclonedx":
        raw = to_cyclonedx(report).encode()
    else:
        html = to_html(report)
        raw = to_pdf(html) if kind == "pdf" else html.encode()
    return f"{report.name}.{extension}", media, raw
