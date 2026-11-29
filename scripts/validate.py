import json
import os
import subprocess
import sys

from common import PREFIX, parse_issue


def gh(*args: str) -> None:
    subprocess.run(["gh", *args], check=True)


issue = json.load(open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8"))["issue"]
n, title = str(issue["number"]), issue["title"]

if not title.startswith(PREFIX):
    sys.exit(0)

try:
    parse_issue(title, issue["body"] or "")
except ValueError as e:
    gh("issue", "close", n, "--reason", "not planned", "--comment", f"Rejected: {e}")
    sys.exit(0)

gh("label", "create", "verified", "--color", "0e8a16", "--force")
gh("issue", "edit", n, "--add-label", "verified")
gh("workflow", "run", "build.yml")
