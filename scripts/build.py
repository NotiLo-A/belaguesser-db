import hashlib
import json
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

from common import Event, parse_issue

DIST = Path("dist")
DB = DIST / "leaderboard.sqlite"
APPLIED = Path(".applied.json")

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


def gh(*args: str) -> str:
    return subprocess.run(["gh", *args], check=True, capture_output=True, text=True).stdout


def collect() -> list[tuple[int, str, list[Event]]]:
    issues = json.loads(gh(
        "issue", "list", "--label", "verified", "--state", "open",
        "--limit", "1000", "--json", "number,title,body",
    ))
    batches = []
    for it in sorted(issues, key=lambda i: i["number"]):
        try:
            nonce, events = parse_issue(it["title"], it["body"] or "")
        except ValueError as e:
            gh("issue", "close", str(it["number"]), "--reason", "not planned",
               "--comment", f"Rejected on build: {e}")
            continue
        batches.append((it["number"], nonce, events))
    return batches


def build() -> None:
    DIST.mkdir(exist_ok=True)
    batches = collect()
    applied_events = 0

    with closing(sqlite3.connect(DB)) as conn, conn:
        conn.executescript(SCHEMA)

        for _, nonce, events in batches:
            if not conn.execute("INSERT OR IGNORE INTO batches VALUES (?)", (nonce,)).rowcount:
                continue
            conn.executemany(UPSERT, [(e.player, e.elo, e.elo) for e in events])
            applied_events += len(events)

        players_cnt = conn.execute("SELECT COUNT(*) FROM players").fetchone()[0]

    APPLIED.write_text(json.dumps([n for n, _, _ in batches]), "utf-8")

    sha = hashlib.sha256(DB.read_bytes()).hexdigest()
    (DIST / "leaderboard.sqlite.sha256").write_text(f"{sha}  leaderboard.sqlite\n", "utf-8")
    print(f"OK: {players_cnt} players, {applied_events} new event(s) from {len(batches)} issue(s)")


def close_applied() -> None:
    for n in json.loads(APPLIED.read_text("utf-8")):
        gh("issue", "close", str(n), "--reason", "completed", "--comment", "Processed.")


if __name__ == "__main__":
    close_applied() if "--close" in sys.argv else build()
