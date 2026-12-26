# CVE Patch Finder

[![tests](https://github.com/riddhinsanghvi/CVE_Patch_Finder/actions/workflows/tests.yml/badge.svg)](https://github.com/riddhinsanghvi/CVE_Patch_Finder/actions/workflows/tests.yml)

Finds which of your projects use packages with known vulnerabilities, tells you what to upgrade, and asks a person when the data is not clear.

- Checks npm and Python projects against the **GitHub Advisory Database** and **NVD**
- Matched Snyk on **45 of 47** CVE findings in the demo app ([details](#how-accurate-is-it))
- Shows results in a local dashboard where you can mark unclear findings true or false
- Makes PDF and CycloneDX 1.6 reports
- Python 3.9 or later, with no packages to install

![Dashboard with 133 affected findings for the demo app](docs/dashboard.png)

*The demo app is vulnerable on purpose.*

## Quick start

On Windows, use `python` instead of `python3`.

```
git clone https://github.com/riddhinsanghvi/CVE_Patch_Finder.git
cd CVE_Patch_Finder
python3 -m advisory_pipeline run
python3 -m advisory_pipeline serve
```

`run` checks the demo app against live data. It can take a few minutes, because NVD limits how fast it can be read. `serve` opens the dashboard in your browser.

To try it offline, load the two sample records first:

```
python3 -m advisory_pipeline import-nvd tests/fixtures/nvd/CVE-2019-10744.json tests/fixtures/nvd/CVE-2024-45590.json
python3 -m advisory_pipeline run --no-poll
```

## Check your own projects

Make a private config folder outside this repo, so you do not publish which projects you scan:

```
mkdir -p ~/cve-config
```

Save this as `~/cve-config/projects.json`:

```json
{
  "projects": [
    {"name": "my-app", "path": "/full/path/to/my-app"}
  ]
}
```

Then run it with that folder:

```
python3 -m advisory_pipeline --config ~/cve-config run
python3 -m advisory_pipeline serve
```

Each project needs a `package-lock.json` (version 2 or 3) or a `requirements.txt`. npm workspaces are supported.

## How it works

```mermaid
flowchart TD
    P["Your projects<br>package-lock.json or requirements.txt"] --> M
    G["GitHub Advisory Database"] --> M
    N["NVD"] --> M
    M{"Match in three tiers"} -->|"version is in an affected range"| A["Affected"]
    M -->|"not clear enough"| R["Needs review"]
    M -->|"version is outside every range"| O["Ruled out"]
    R --> H{"A person decides"}
    H -->|"true"| A
    H -->|"false, with a reason"| F["False alarm"]
    A --> D["Dashboard and reports"]
    F --> D
    O --> D
```

Until a person decides, a finding stays open in the dashboard and in every report. The Claude agent and GitLab are optional and off by default, so they are not shown here.

### Three matching tiers

| Tier | What is known | Possible answers |
|---|---|---|
| 1 Exact | The exact installed version, and the advisory names the same package | Affected, not affected, or needs review |
| 2 Declared | Only a range such as `^4.17.0` | Affected or not affected if the whole range agrees, otherwise needs review |
| 3 Name | The name matches, but the advisory does not say if it means npm, Python or something else | Needs review or not affected, never affected |

Tier 3 exists because the same name can mean different software. A CVE for GNU `tar`, the Linux command, also matches the npm package `tar`.

### Never guess safe

A wrong "not affected" hides a real problem and nobody notices. So:

- If two sources disagree, **affected** wins, and the reason says who disagrees.
- A version that cannot be compared goes to a person.
- An NVD record that lists only single versions cannot rule out the others. NVD lists only axios 1.5.1 for CVE-2023-45857, but older versions are affected too.
- If a data source fails, the run says so and exits with code 2.
- A missing or outdated lockfile is shown as a blind spot.

### A person decides the unclear ones

In the dashboard opened with `serve`, you can mark a "needs review" finding:

- **True, needs fixing** moves it to Affected.
- **False alarm** needs a written reason.
- The decision is kept for later runs, and can be undone.
- If the advisory or your installed version changes, the finding opens again.
- A finding that the version check calls affected cannot be marked, so it cannot be hidden.

The page can only be reached from your own computer.

## Reports

<img src="docs/report.png" alt="First page of the vulnerability assessment report" width="480">

Use the "Download report" section of the dashboard, or the command line:

```
python3 -m advisory_pipeline report --project vulnerable-shopping-app --format pdf --prepared-by "Your name"
```

| Format | For |
|---|---|
| `pdf` | People. Needs Chrome, Edge or Chromium on your computer |
| `html` | People. The same report as a web page |
| `cyclonedx` | Other security tools. CycloneDX 1.6 JSON |

The report has a summary, scope, method, upgrade plan, every affected finding, open decisions, false alarms with their reasons, known gaps, and a sign-off table. It uses CVE, CVSS and CWE data from the sources, and NIST SP 800-115 guided the layout. It does not certify compliance with any standard.

**Do not publish dashboards or reports for real projects.** They list weaknesses.

## How accurate is it?

Compared with the Snyk report in this repo, using GitHub and NVD data from December 2026. Of 47 Snyk findings that have a CVE:

| Result | Count |
|---|---|
| Affected, same as Snyk | 45 |
| Different answer | 2 |

- **CVE-2024-11831:** GitHub's affected range does not include the installed version, serialize-javascript 1.7.0.
- **CVE-2019-16772:** NVD names a different package, `serialize-to-js`.

With NVD alone, only 40 of the 47 were marked affected. Run `python3 scripts/compare_with_snyk.py` to repeat the check with current data.

This is one app and one scanner, so it shows that the matching works. It is not a general accuracy score.

## What has been tested

| Part | Status |
|---|---|
| GitHub and NVD data, matching, dashboard, reports | Used on live data |
| Claude agent | Automated tests with a stand-in only. Off by default |
| GitLab merge requests and issues | Automated tests with a stand-in only. Off by default |

## Known limits

- Only published advisories can be found. Snyk also reported 5 issues without a CVE that this tool does not list.
- It does not test whether a vulnerability can be exploited in your project.
- The first run reads the last 7 days of NVD changes. GitHub covers older advisories.
- A CVE can be missed if it is not in GitHub's database and NVD uses a different package name.
- The names of your packages are sent to GitHub. Your versions and code are not.
- GitHub allows 60 requests an hour without a token. Set `GITHUB_TOKEN` if you have many projects.

## Optional features

All of these are off in `config/flags.json`.

### Claude agent

Some CVEs only matter if a package is used in a certain way. For example, CVE-2024-45590 in body-parser needs URL encoding to be enabled. The `agent` flag lets Claude read the project with read-only tools and give an opinion on these affected findings.

- It cannot mark anything safe alone. It can only propose it, and a person must agree.
- A proposal counts only if every line it quotes exists in the project files, and no other package also uses the vulnerable one.
- An error, a refusal or missing proof leaves the finding as affected.
- It cannot leave the project folder or open files that look like secrets.
- It checks at most 20 findings per run, to limit cost.

It needs `ANTHROPIC_API_KEY`, costs money per use, and **sends source code from your projects to the Claude API**.

### GitLab

| Flag | Effect |
|---|---|
| `gitlab_mr` | One merge request per run with new or changed findings |
| `auto_ticket` | Issues for affected findings that were already in a merge request. At most 5 per run, no duplicates |

A flag alone is not enough. Writing to GitLab also needs a permit that expires, and it is checked before every write:

```
python3 -m advisory_pipeline allow-writes --hours 8
python3 -m advisory_pipeline stop-writes
```

Set `GITLAB_PROJECT` and `GITLAB_TOKEN`. `GITLAB_URL` and `GITLAB_TARGET_BRANCH` are optional. For hourly runs, see `.gitlab-ci.yml`.

## The patcher

`pipeline/cve_patch_finder.py` is a separate, older tool. It reads a Snyk or npm audit report, upgrades the vulnerable packages in a Node.js project, runs the tests, and puts the old files back if they fail. See [docs/patcher.md](docs/patcher.md).

To run find and fix as one flow, export this tool's affected findings and hand them to the patcher:

```
python3 -m advisory_pipeline export-fixes
python3 pipeline/cve_patch_finder.py --format pipeline --report state/fixes.json --app-dir vulnerable-shopping-app --patch-all
```

`export-fixes` writes the findings marked affected to `state/fixes.json`, each with the first safe version. See [docs/patcher.md](docs/patcher.md) for details.

## Project structure

```
advisory_pipeline/         the main tool
config/                    demo project list and feature flags
docs/                      patcher guide and screenshots
pipeline/                  the patcher and the Snyk report used for comparison
scripts/                   comparison with Snyk
tests/                     automated tests
vulnerable-shopping-app/   demo app with old packages, do not deploy it
```

Run the tests with `python3 -m unittest discover -s tests`. GitHub runs them on Python 3.9 and 3.13 for every change.
