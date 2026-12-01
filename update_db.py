import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey
from pydantic import BaseModel, Field

PREFIX = "[updates from "
TITLE_RE = re.compile(
    r"\[updates from ([A-Za-z0-9_-]{1,64})\] "
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}) "
    r"([0-9a-f]{128})"
)
MAX_BYTES = 64 * 1024
MAX_LINES = 100

RED = "d73a4a"
GREEN = "0e8a16"
LABELS: dict[str, tuple[str, str]] = {
    "bad title format": (RED, "Issue title does not match [updates from <server>] <uuid> <sig>"),
    "unknown server": (RED, "Server name is not listed in trusted_servers.json"),
    "body too large": (RED, f"Issue body exceeds the {MAX_BYTES // 1024} KiB size limit"),
    "bad signature": (RED, "Ed25519 signature verification failed"),
    "invalid event count": (RED, f"Expected 1..{MAX_LINES} non-empty JSONL event lines"),
    "invalid event": (RED, "One or more event lines failed JSON schema validation"),
    "processed": (GREEN, "Update batch has been processed"),
}

TRUSTED_SERVERS = Path("trusted_servers.json")
DIST = Path("dist")
DB = DIST / "accounts.sqlite"
SHA = DIST / "accounts.sqlite.sha256"
RELEASE_TAG = "db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS players (
    player TEXT PRIMARY KEY,
    elo INTEGER NOT NULL DEFAULT 1000,
    matches INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS batches (
    nonce TEXT PRIMARY KEY
) WITHOUT ROWID;
"""

UPSERT = """
INSERT INTO players (player, elo, matches) VALUES (?, MAX(0, 1000 + ?), 1)
ON CONFLICT(player) DO UPDATE SET elo = MAX(0, elo + ?), matches = matches + 1
"""


class Event(BaseModel):
    player: str = Field(pattern=r"^[A-Za-z0-9+/=_-]{32,128}$")
    elo: int = Field(ge=-500, le=500)


class RejectError(ValueError):
    """Issue validation error carrying the GitHub rejection label name."""

    def __init__(self, label: str, message: str | None = None) -> None:
        super().__init__(message or label)
        self.label = label


def parse_issue(title: str, body: str, trusted: dict[str, str]) -> tuple[str, list[Event]]:
    """Validate issue title, Ed25519 signature, and JSONL event lines."""
    m = TITLE_RE.fullmatch(title.strip())
    if not m:
        raise RejectError("bad title format")
    server, nonce, sig = m.groups()

    if server not in trusted:
        raise RejectError("unknown server", f"unknown server '{server}'")

    body = body.replace("\r\n", "\n").strip()
    raw = body.encode()
    if len(raw) > MAX_BYTES:
        raise RejectError("body too large")
    payload = f"{server}|{nonce}|{hashlib.sha256(raw).hexdigest()}".encode()
    try:
        VerifyKey(bytes.fromhex(trusted[server])).verify(payload, bytes.fromhex(sig))
    except BadSignatureError:
        raise RejectError("bad signature") from None

    lines = [l.strip() for l in body.split("\n")]
    lines = [l for l in lines if l and not l.startswith("```")]
    if not 1 <= len(lines) <= MAX_LINES:
        raise RejectError("invalid event count", f"expected 1..{MAX_LINES} event lines")

    events = []
    for i, line in enumerate(lines, 1):
        try:
            events.append(Event.model_validate_json(line))
        except ValueError:
            raise RejectError("invalid event", f"line {i}: invalid event") from None
    return nonce, events


def gh(*args: str, capture: bool = False) -> str:
    res = subprocess.run(
        ["gh", *args],
        check=True,
        stdout=subprocess.PIPE if capture else None,
        text=True,
    )
    return res.stdout or ""


def ensure_label(name: str, ensured: set[str]) -> None:
    """Create or update a GitHub label once per run."""
    if name in ensured:
        return
    color, description = LABELS[name]
    gh("label", "create", name, "--color", color, "--description", description, "--force")
    ensured.add(name)


def close_with_label(issue_number: int, label: str, reason: str, ensured: set[str]) -> None:
    """Apply a status label and close the issue without leaving a comment."""
    ensure_label(label, ensured)
    n = str(issue_number)
    gh("issue", "edit", n, "--add-label", label)
    gh("issue", "close", n, "--reason", reason)


def prepare_db(init_db: bool) -> None:
    """Download existing DB from release or initialize release on first run."""
    DIST.mkdir(exist_ok=True)
    if not init_db:
        gh("release", "download", RELEASE_TAG, "--pattern", DB.name, "--dir", str(DIST))
        return

    res = subprocess.run(
        ["gh", "release", "view", RELEASE_TAG, "--json", "assets"],
        capture_output=True, text=True,
    )
    if res.returncode == 0:
        assets = {a["name"] for a in json.loads(res.stdout).get("assets", [])}
        if DB.name in assets:
            sys.exit(f"DB already exists in release '{RELEASE_TAG}', refusing to re-init")
        return

    target = os.environ.get("GITHUB_SHA")
    args = [
        "release", "create", RELEASE_TAG,
        "--title", "BelaGuesser Accounts DB",
        "--notes", "Auto-updated by update-db.yml",
        "--latest=false",
    ]
    if target:
        args.extend(["--target", target])
    gh(*args)


def collect(ensured: set[str] | None = None) -> list[tuple[int, str, list[Event]]]:
    """Fetch open update issues, close invalid ones, and return verified batches."""
    if ensured is None:
        ensured = set()
    trusted = json.loads(TRUSTED_SERVERS.read_text("utf-8"))
    issues = json.loads(gh(
        "issue", "list", "--state", "open",
        "--limit", "1000", "--json", "number,title,body",
        capture=True,
    ))
    batches = []
    for it in sorted(issues, key=lambda i: i["number"]):
        if not it["title"].startswith(PREFIX):
            continue
        try:
            nonce, events = parse_issue(it["title"], it["body"] or "", trusted)
        except RejectError as e:
            print(f"Rejected #{it['number']}: {e}")
            close_with_label(it["number"], e.label, "not planned", ensured)
            continue
        batches.append((it["number"], nonce, events))
    return batches


def update_db() -> None:
    init_db = os.environ.get("INIT_DB") == "true"
    ensured: set[str] = set()
    batches = collect(ensured)
    if not batches and not init_db:
        print("Nothing to do: no pending update issues")
        return

    prepare_db(init_db)
    applied_events = 0

    with closing(sqlite3.connect(DB)) as conn, conn:
        conn.executescript(SCHEMA)

        for _, nonce, events in batches:
            if not conn.execute("INSERT OR IGNORE INTO batches VALUES (?)", (nonce,)).rowcount:
                continue
            conn.executemany(UPSERT, [(e.player, e.elo, e.elo) for e in events])
            applied_events += len(events)

        players_cnt = conn.execute("SELECT COUNT(*) FROM players").fetchone()[0]

    if init_db or applied_events:
        sha = hashlib.sha256(DB.read_bytes()).hexdigest()
        SHA.write_text(f"{sha}  {DB.name}\n", "utf-8")
        gh("release", "upload", RELEASE_TAG, str(DB), str(SHA), "--clobber")

    for n, _, _ in batches:
        close_with_label(n, "processed", "completed", ensured)

    print(f"OK: {players_cnt} players, {applied_events} new event(s) from {len(batches)} issue(s)")


if __name__ == "__main__":
    update_db()
