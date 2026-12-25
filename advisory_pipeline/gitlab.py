"""GitLab output: a merge request per run (the audit trail) and optional issues."""
import hashlib
import json
import os
from urllib.parse import quote, urlencode, urlparse

from .http import get_json
from .models import Status

MAX_TICKETS_PER_RUN = 5


class GitLab:
    def __init__(self, url, project, token, kill_switch, target="main", fetch=get_json):
        parsed = urlparse(url)
        if parsed.scheme != "https" and parsed.hostname not in ("127.0.0.1", "localhost"):
            raise ValueError("GITLAB_URL must use https")
        self.base = f"{url.rstrip('/')}/api/v4/projects/{quote(project, safe='')}"
        self.headers, self.kill_switch = {"PRIVATE-TOKEN": token}, kill_switch
        self.target, self.fetch = target, fetch

    @classmethod
    def from_env(cls, kill_switch):
        project, token = os.environ.get("GITLAB_PROJECT"), os.environ.get("GITLAB_TOKEN")
        if not project or not token:
            return None
        return cls(os.environ.get("GITLAB_URL", "https://gitlab.com"), project, token, kill_switch,
                   os.environ.get("GITLAB_TARGET_BRANCH", "main"))

    def _write(self, path, body):
        self.kill_switch.check()           # before every single write
        return self.fetch(self.base + path, self.headers, body)

    def open_review(self, run_id, findings, markdown):
        """Puts decisions on a branch and opens a merge request. It never merges."""
        branch = f"advisory-run/{run_id}"
        self._write("/repository/commits", {
            "branch": branch, "start_branch": self.target,
            "commit_message": f"Advisory decisions for run {run_id}",
            "actions": [
                {"action": "create", "file_path": f"decisions/{run_id}.md", "content": markdown},
                {"action": "create", "file_path": f"decisions/{run_id}.json",
                 "content": json.dumps([f.to_dict() for f in findings], indent=2)}]})
        safe = sum(f.status is Status.PROPOSED_SAFE for f in findings)
        return self._write("/merge_requests", {
            "source_branch": branch, "target_branch": self.target,
            "title": f"Advisory review {run_id}: {len(findings)} new or changed",
            "description": f"{safe} finding(s) are proposed as safe and need your check of the quoted evidence.\n\n"
                           "Merging this records your approval."})["web_url"]

    def open_ticket(self, finding):
        """Creates one issue, unless one with the same marker already exists."""
        marker = "advisory-" + hashlib.sha256(finding.key.encode()).hexdigest()[:16]
        found = self.fetch(f"{self.base}/issues?{urlencode({'labels': marker, 'state': 'all'})}", self.headers)
        if found:
            return found[0]["web_url"], False
        issue = self._write("/issues", {
            "title": f"{finding.advisory_id}: {finding.package} {finding.version} in {finding.project}"[:250],
            "description": f"{finding.reason}\n\nSeverity: {finding.severity or 'unknown'}\n\n{finding.url}",
            "labels": f"security,{marker}"})
        return issue["web_url"], True
