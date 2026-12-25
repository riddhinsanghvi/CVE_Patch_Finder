# CVE Patch Finder

A security pipeline for the software development life cycle (SDLC). It has two parts:

1. **Advisory pipeline** (`advisory_pipeline/`): reads new security advisories, finds which of your projects are affected, and sends the decisions to a GitLab merge request for a person to review.
2. **Patcher** (`pipeline/cve_patch_finder.py`): fixes the vulnerable packages in a Node.js project and rolls back if the tests fail.

Python 3.9+ and no pip packages.

---

# Part 1: Advisory pipeline

```
 GitHub --+-> three-tier match -> Claude agent -> report and dashboard
 NVD -----+    (all projects)     (if enabled)      |
                                                    v
                      kill switch -> GitLab merge request
                                  -> GitLab issues (off by default)
```

## Try it in one minute, no keys needed

```
python -m advisory_pipeline import-nvd tests/fixtures/nvd/CVE-2019-10744.json tests/fixtures/nvd/CVE-2024-45590.json
python -m advisory_pipeline run --no-poll
```

Open `state/dashboard.html` in a browser to see the results. A Markdown report is also written to `state/reports/`. To read the live feeds, leave out `--no-poll`.

## Dashboard

![Dashboard showing findings for the demo app](docs/dashboard.png)

The example shows the demo app checked against GitHub advisories and NVD records from December 2026.

Every run writes `state/dashboard.html`, a single file that works offline. You can filter findings by status, project and severity, and open each one to see the reason and any proof the agent quoted. Feed errors and blind spots are shown too.

### Mark findings true or false

The file is read only. To decide on "needs review" findings, open the same page with buttons:

```
python -m advisory_pipeline serve
```

- **True, needs fixing** moves the finding to Affected.
- **False alarm** moves it out of the way. It needs a short reason.
- Both can be undone. They are saved in `decisions.json` in your config folder and used in later runs.
- If the advisory or your installed version changes, the finding goes back to review.
- Only "needs review" findings can be marked, so a mark can never hide one that the version check calls affected.

The page is only reachable from your own computer. If the decisions file is damaged, no decision is used and the run reports an error.

### Download a report

The dashboard opened with `serve` has a "Download report" section. It uses the Project filter. The same reports can be saved from the command line:

```
python -m advisory_pipeline report --project vulnerable-shopping-app --format pdf --prepared-by "Your name"
```

| Format | For |
|---|---|
| `pdf` | People. Needs Chrome, Edge or Chromium on your computer |
| `html` | People. The same report as a web page |
| `cyclonedx` | Other security tools. CycloneDX 1.6 JSON |

The report has a summary, scope, method, remediation plan, all affected findings, open decisions, false alarms with reasons, limits, and a sign-off table. It uses CVE, CVSS and CWE data as published by the sources, and its layout is guided by NIST SP 800-115. It does not certify compliance with any standard.

**Do not publish the dashboard or reports for real projects.** They list weaknesses.

## The three matching tiers

| Tier | What is known | Strongest answer it can give |
|---|---|---|
| 1 Exact | Exact version from a lockfile or pin, same ecosystem | Affected or not affected |
| 2 Declared | Only a range such as `^4.17.0` | Affected or not affected if the whole range agrees, otherwise needs review |
| 3 Name | The advisory does not state the ecosystem | Needs review or not affected, never affected |

## Never guess safe

"Not affected" is the dangerous answer, because it hides a real problem. So:

- A version that cannot be parsed or compared gives **needs review**.
- NVD records that list only single versions cannot rule other versions out.
- A failed feed is reported, keeps its old checkpoint, and makes the run exit with code 2.
- A missing or outdated lockfile is shown in the report as a blind spot.

## The Claude agent

Some CVEs depend on how a package is used. For example, CVE-2024-45590 in body-parser needs URL encoding to be enabled. For these, the agent reads the project with read-only tools and gives a verdict.

It cannot mark anything safe by itself. A "not affected" answer becomes **proposed safe** only if the code confirms that:

- every quoted line exists at the stated file and line, and is not just a comment
- the package is a direct dependency and no other package also uses it

A person must then approve it in the merge request. An error, timeout, refusal or missing proof leaves the finding as affected.

The agent cannot leave the project folder or open files that look like secrets (`.env`, keys, credentials). Advisory text and project files are treated as untrusted. **Turning the agent on sends source code from your projects to the Claude API.**

## Flags and kill switch

`config/flags.json`, all off by default:

| Flag | Effect |
|---|---|
| `agent` | Claude triage. Needs `ANTHROPIC_API_KEY` |
| `gitlab_mr` | One merge request per run with new or changed findings |
| `auto_ticket` | GitLab issues for affected findings that were already in a merge request. At most 5 per run, no duplicates |

A flag alone is not enough to write to GitLab. Writes also need a time-limited permit, which is checked before every write:

```
python -m advisory_pipeline allow-writes --hours 8
python -m advisory_pipeline stop-writes
```

If the permit is missing, expired or damaged, writes stop.

## Set up

1. List your projects in `config/projects.json`. Supported: `package-lock.json` (v2, v3) and `requirements.txt`.
2. Set environment variables as needed: `ANTHROPIC_API_KEY`, `ADVISORY_MODEL`, `NVD_API_KEY`, `GITHUB_TOKEN`, `GITLAB_URL`, `GITLAB_PROJECT`, `GITLAB_TOKEN`, `GITLAB_TARGET_BRANCH`.
3. For hourly runs, use the schedule described in `.gitlab-ci.yml`.

`python -m advisory_pipeline metrics` prints real counts from your own database.

## How well does it match?

Checked against the Snyk report in this repo, using GitHub's published advisory files and NVD records from December 2026. `scripts/compare_with_snyk.py` repeats the check with current data. Of 47 Snyk findings that have a CVE:

| Result | Count |
|---|---|
| Affected, same as Snyk | 45 |
| Different answer | 2 |

- CVE-2024-11831 (serialize-javascript 1.7.0): GitHub's affected range does not include this version.
- CVE-2019-16772 (serialize-javascript 1.7.0): NVD names a different package, `serialize-to-js`.

With NVD alone, only 40 of the 47 were marked affected.

## Where the data comes from

- **GitHub Advisory Database:** asked about every package you use, so it returns old and new advisories. It uses the real npm and PyPI names. This sends your package names to GitHub, but not your versions or code.
- **NVD:** new and changed CVEs since the last run. Most new CVEs have not been analysed by NVD yet, so the pipeline then uses the versions stated by the reporter in the same record.

When sources disagree about a CVE, "affected" wins and the reason says who disagrees.

## Known limits

- Snyk also reported 5 issues without a CVE. This pipeline does not list them.
- If a CVE is not in GitHub's database and NVD uses a different package name, it can be missed. If the description opens with an installed package name, it is listed for a person to read.
- GitHub allows 60 requests an hour without a token. Set `GITHUB_TOKEN` if you have many projects.
- The agent checks at most 20 findings per run to limit cost. The rest stay affected and are checked on later runs.

## Tests

```
python -m unittest discover -s tests
```

---

# Part 2: Patcher

An automated CVE remediation pipeline for Node.js projects. Give it a Snyk or npm audit report and it looks up every vulnerability on NVD, checks GitHub Advisories and the official library changelog for the latest safe version, detects whether each vulnerable package is a direct or transitive dependency, and patches your package.json accordingly. After patching it runs your test suite and rolls back if anything breaks.

No API key needed. No paid services. Just Python and public APIs.

---

## What it does

Most developers know their dependencies are vulnerable but fixing them manually is tedious. CVE Patch Finder handles the entire process in one command:

1. Parses the vulnerability report and extracts every CVE ID, affected package, and installed version
2. Prints a table so you can see the full picture before anything changes
3. Looks up each CVE on NVD to get the CVSS score and severity
4. For each vulnerable package, finds the latest safe version by checking three sources
5. Detects whether the package is a direct or transitive dependency and traces which parent brought it in
6. Patches package.json directly for direct deps, or writes to the overrides section for transitive deps
7. Runs your test suite after patching and restores the backup if tests fail

---

## How the latest safe version is picked

The pipeline does not just use the minimum fix version the scanner recommends. It starts at the latest published version and walks backwards, checking each candidate across three layers before accepting it:

**Layer 1: NVD:** checks whether the candidate version falls inside the affected version range of any known CVE.

**Layer 2: GitHub Advisory Database:** catches advisories that maintainers file on GitHub before NVD processes them, and advisories NVD never picks up at all. This is the same source npm audit itself uses.

**Layer 3: Official changelog:** fetches the CHANGELOG and release notes from the official GitHub repo and scans for security-specific keywords. This catches vulnerabilities that maintainers fix quietly without ever filing a CVE or advisory.

The first candidate that is clean across all three layers gets chosen. If nothing is clean above the minimum fix version, the pipeline falls back to the fix version itself. If a source cannot be reached, the version counts as unconfirmed: the pipeline uses the minimum fix version and marks it for review. Results are memoized so the same package version is never checked twice in a single run.

---

## How transitive dependencies are handled

A transitive dependency is a package that was pulled in by one of your dependencies rather than being listed in your package.json directly. For example `qs` comes in through `express`: it is never in your package.json but your project is still vulnerable if `qs` has a CVE.

The pipeline detects this by checking whether the vulnerable package appears in your `dependencies` or `devDependencies`. If it does not, it runs `npm ls` to walk the full installed dependency tree and identify which of your direct dependencies is responsible for pulling it in.

For the fix, since you cannot patch a transitive dep directly in package.json, the pipeline writes it to the `overrides` section instead:

```json
"overrides": {
    "qs": "6.15.0"
}
```

npm reads this section during installation and forces that version throughout the entire dependency tree, regardless of what any parent package originally declared.

---

## Project structure

```
CVE_Patch_Finder/
├── advisory_pipeline/        <- part 1
├── config/                   <- projects and feature flags
├── scripts/                  <- comparison with Snyk
├── tests/                    <- Python tests
├── .gitlab-ci.yml            <- tests and hourly run
├── vulnerable-shopping-app/
│   ├── package.json          <- deliberately old/vulnerable versions
│   ├── server.js             <- Express API
│   ├── public/index.html     <- served at /shop
│   └── tests/app.test.js     <- Jest tests (8 tests)
├── pipeline/
│   ├── cve_patch_finder.py   <- the pipeline
│   └── reports/              <- put your scan reports here
├── scan.sh
└── README.md
```

---

## Requirements

- Python 3.9+
- Node.js 16+

No pip packages needed. The pipeline uses only the Python standard library.

---

## Running the project

**Step 1: install app dependencies**

```cmd
cd vulnerable-shopping-app
npm install
cd ..
```

**Step 2: generate a Snyk report**

```cmd
cd vulnerable-shopping-app
snyk auth
snyk test --json > ..\pipeline\reports\Snyk_report.json
cd ..
```

If you do not have Snyk, use npm audit instead:

```cmd
cd vulnerable-shopping-app
npm audit --json > ..\pipeline\reports\npm_audit_report.json
cd ..
```

**Step 3: run the pipeline**

```cmd
python pipeline\cve_patch_finder.py --format snyk --report pipeline\reports\Snyk_report.json --app-dir vulnerable-shopping-app --patch-all
```

The patcher installs the new versions and runs the tests itself.

**Step 4: verify**

```cmd
cd vulnerable-shopping-app
npm audit
npm test
```

---

## Command options

```
--report PATH       path to the scan report JSON
--format            snyk or npm (auto-detected from filename)
--app-dir PATH      folder containing package.json
--severity          severity levels to include, e.g. critical,high,medium
                    default is critical,high
--patch-all         apply everything including packages flagged for review
--dry-run           show what would change without touching any files
```

---

## Why Snyk over npm audit

Snyk reports include the real CVE ID directly in an `identifiers.CVE` field, a CVSS score per vulnerability, and the exact fix version in `fixedIn`. npm audit uses GHSA IDs rather than CVE IDs and its severity scale differs from NVD: the same vulnerability that npm audit calls critical, Snyk often classifies as high. Both formats are supported but Snyk gives cleaner data.

---

## Confidence scoring

After looking up a CVE on NVD the pipeline maps the CVSS score to a confidence value using NVD's own severity bands:

| CVSS range | NVD severity | Confidence | Decision |
|---|---|---|---|
| 9.0 - 10.0 | Critical | 90% | AUTO_PATCH |
| 7.0 - 8.9  | High     | 70% | REVIEW     |
| 4.0 - 6.9  | Medium   | 50% | REVIEW     |
| 0.1 - 3.9  | Low      | 30% | MANUAL     |
| unknown    | -        | 60% | REVIEW     |

A score of 80 or above gets auto-patched if the new version was confirmed clean. Between 50 and 79 gets flagged for review. Below 50 is left for manual handling. The `--patch-all` flag overrides all of this and patches everything.

---

## Safety mechanisms

Before modifying anything the pipeline saves a backup of your package.json as `package.json.bak_run1`. After patching it runs `npm install` and `npm test`. If either fails or cannot run, the original package.json and package-lock.json are restored. The `--dry-run` flag lets you preview everything without touching any files.

---

## Output reports

Every run writes two files to `pipeline/patches/`:

- `remediation_report_run1_TIMESTAMP.md`: human readable, includes CVE details, CVSS scores, dependency type, chosen version, whether it is the npm latest, and what was patched
- `remediation_report_run1_TIMESTAMP.json`: same data in JSON for downstream tooling

---

## The demo app

`vulnerable-shopping-app` is a simple Express shopping API with dependencies pinned to old versions that have real CVEs. It exists so you have something to actually run the pipeline against.

| Package | Version | CVE | Type |
|---|---|---|---|
| lodash | 4.17.4 | CVE-2019-10744 | Prototype pollution |
| axios | 0.18.0 | CVE-2023-45857 | Cookie exposure |
| serialize-javascript | 1.7.0 | CVE-2019-16769 | XSS |
| minimist | 1.2.0 | CVE-2020-7598 | Prototype pollution |
| jsonwebtoken | 8.3.0 | CVE-2022-23529 | RCE |
| ejs | 3.1.6 | CVE-2022-29078 | Template injection |
| node-fetch | 2.6.0 | CVE-2022-0235 | SSRF |
| body-parser | 1.18.0 | CVE-2024-45590 | DoS |

To start the app:

```cmd
cd vulnerable-shopping-app
node server.js
```

API runs at `http://localhost:3000` and the UI at `http://localhost:3000/shop`.

To run the tests:

```cmd
npm test
```

---

## APIs used

All three are free and require no account or API key.

`services.nvd.nist.gov/rest/json/cves/2.0`: the NVD CVE database. Rate limited to 5 requests per 30 seconds without an API key so the pipeline waits 6.5 seconds between lookups.

`registry.npmjs.org/{package}`: the npm package registry. Returns every published version of a package so the pipeline can find the highest version that is still above the minimum fix version.

`api.github.com/advisories`: the GitHub Advisory Database. Returns security advisories filed by package maintainers. Rate limited to 60 requests per hour unauthenticated.

---

## Notes

- `pipeline/patches/` and `*.bak_*` files are excluded from git via `.gitignore`
- All file reads and writes use explicit UTF-8 encoding to avoid crashes on Windows
- Paths are resolved to absolute before use to prevent issues with relative paths on Windows
- The `overrides` section in package.json is created automatically if it does not exist
