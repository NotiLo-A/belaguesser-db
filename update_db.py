import hashlib
import itertools
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from typing import Any, NamedTuple

PREFIX = "[updates from "
TITLE_RE = re.compile(
    r"\[updates from ([A-Za-z0-9_-]{1,64})\] "
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}) "
    r"([0-9a-f]{128})"
)
PLAYER_RE = re.compile(r"[A-Za-z0-9+/=_-]{32,128}")
USERNAME_RE = re.compile(r"[A-Za-z0-9]{1,10}")
INT_RE = re.compile(r"-?[0-9]+")
ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")
MAX_BYTES = 64 * 1024
API_WORKERS = 8

RED, GREEN = "d73a4a", "0e8a16"
LABELS = {
    "bad title format": (RED, "Issue title does not match [updates from <server>] <uuid> <sig>"),
    "unknown server": (RED, "Server name is not listed in trusted_servers.json"),
    "body too large": (RED, f"Issue body exceeds the {MAX_BYTES // 1024} KiB size limit"),
    "bad signature": (RED, "Ed25519 signature verification failed"),
    "invalid event count": (RED, "Expected at least 1 non-empty event line"),
    "invalid event": (RED, "One or more event lines failed format or value validation"),
    "duplicate player": (RED, "The same player appears more than once in the issue"),
    "impossible event": (RED, "One or more events conflict with the current database state"),
    "processed": (GREEN, "Update batch has been processed"),
}

ROOT = Path(__file__).resolve().parent
TRUSTED_SERVERS = ROOT / "trusted_servers.json"
DIST = ROOT / "dist"
DB = DIST / "accounts.sqlite"
SHA = DIST / "accounts.sqlite.sha256"
RELEASE_TAG = "db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS players (
    player TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    elo INTEGER NOT NULL DEFAULT 1000,
    matches INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS batches (
    nonce TEXT PRIMARY KEY
) WITHOUT ROWID;
"""
CREATE_SQL = "INSERT OR IGNORE INTO players (player, username, elo, matches) VALUES (?, ?, MAX(0, 1000 + ?), ?)"
RENAME_SQL = "UPDATE players SET username = ? WHERE player = ?"
ELO_SQL = "UPDATE players SET elo = MAX(0, elo + ?), matches = matches + ? WHERE player = ?"
DELETE_SQL = "DELETE FROM players WHERE player = ?"


class Event(NamedTuple):
    op: str
    player: str
    username: str | None = None
    matches: int | None = None
    elo: int | None = None


class Batch(NamedTuple):
    issue: dict[str, Any]
    nonce: str
    events: list[Event]


class CloseItem(NamedTuple):
    issue: dict[str, Any]
    label: str
    reason: str
    comment: str | None = None


class RejectError(ValueError):
    def __init__(self, label: str, message: str | None = None, comment: str | None = None) -> None:
        super().__init__(message or label)
        self.label = label
        self.comment = comment


class ApiError(RuntimeError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def verify_ed25519(pubkey_hex: str, payload: bytes, sig_hex: str) -> bool:
    try:
        pubkey, sig = bytes.fromhex(pubkey_hex), bytes.fromhex(sig_hex)
    except ValueError:
        return False
    if len(pubkey) != 32 or len(sig) != 64:
        return False

    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        (tmp / "k.der").write_bytes(ED25519_PREFIX + pubkey)
        (tmp / "m").write_bytes(payload)
        (tmp / "s").write_bytes(sig)
        cmd = [
            "openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
            "-inkey", str(tmp / "k.der"), "-rawin", "-in", str(tmp / "m"), "-sigfile", str(tmp / "s"),
        ]
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def parse_int(token: str, lo: int, hi: int, name: str) -> int:
    if not INT_RE.fullmatch(token):
        raise ValueError(f"invalid {name}")
    value = int(token)
    if not lo <= value <= hi:
        raise ValueError(f"{name} out of range")
    return value


def parse_event(line: str) -> Event:
    parts = line.split(" ")
    if len(parts) < 2 or not PLAYER_RE.fullmatch(parts[1]):
        raise ValueError("invalid player")
    op, player = parts[0], parts[1]

    if op == "+" and len(parts) == 5:
        username = parts[2]
        if not USERNAME_RE.fullmatch(username):
            raise ValueError("invalid username")
        matches = parse_int(parts[3], 1, 100, "matches")
        elo = parse_int(parts[4], -500, 500, "elo")
        return Event("create", player, username=username, matches=matches, elo=elo)

    if op == "~" and len(parts) == 3:
        username = parts[2]
        if not USERNAME_RE.fullmatch(username):
            raise ValueError("invalid username")
        return Event("rename", player, username=username)

    if op == "~" and len(parts) == 4:
        matches = parse_int(parts[2], 0, 100, "matches")
        elo = parse_int(parts[3], -500, 500, "elo")
        return Event("elo", player, matches=matches, elo=elo)

    if op == "-" and len(parts) == 2:
        return Event("delete", player)

    raise ValueError("invalid event format")


def format_comment(header: str, items: list[str]) -> str:
    lines = [header]
    size = len(header)
    for idx, item in enumerate(items):
        line = f"- {item}"
        remaining = len(items) - idx - 1
        reserve = len(f"\n... and {remaining + 1} more") if remaining else 0
        if size + 1 + len(line) + reserve > MAX_BYTES:
            lines.append(f"... and {len(items) - idx} more")
            break
        lines.append(line)
        size += 1 + len(line)
    return "\n".join(lines)


def parse_issue(title: str, body: str, trusted: dict[str, str]) -> tuple[str, list[Event]]:
    """Validate issue title, Ed25519 signature, and event lines."""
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
    if not verify_ed25519(trusted[server], payload, sig):
        raise RejectError("bad signature")

    lines = [l for l in (s.strip() for s in body.split("\n")) if l and not l.startswith("```")]
    if not lines:
        raise RejectError("invalid event count", "expected at least 1 event line")

    seen_players: set[str] = set()
    dup_players: dict[str, None] = {}
    events: list[Event] = []
    for i, line in enumerate(lines, 1):
        try:
            event = parse_event(line)
        except ValueError as e:
            raise RejectError("invalid event", f"line {i}: {e}") from None
        if event.player in seen_players:
            dup_players[event.player] = None
        else:
            seen_players.add(event.player)
        events.append(event)
    if dup_players:
        dups = list(dup_players)
        comment = format_comment("Duplicate player(s):", [f"`{p}`" for p in dups])
        raise RejectError("duplicate player", f"duplicate player(s): {', '.join(dups)}", comment)
    return nonce, events


def apply_events(conn: sqlite3.Connection, events: list[Event]) -> None:
    """Apply all events in a batch or raise RejectError listing all state conflicts."""
    problems: list[tuple[str, str]] = []
    for ev in events:
        if ev.op == "create":
            cur = conn.execute(CREATE_SQL, (ev.player, ev.username, ev.elo, ev.matches))
            if cur.rowcount != 1:
                problems.append((ev.player, "already exists"))
        elif ev.op == "rename":
            cur = conn.execute(RENAME_SQL, (ev.username, ev.player))
            if cur.rowcount != 1:
                problems.append((ev.player, "does not exist"))
        elif ev.op == "elo":
            cur = conn.execute(ELO_SQL, (ev.elo, ev.matches, ev.player))
            if cur.rowcount != 1:
                problems.append((ev.player, "does not exist"))
        elif ev.op == "delete":
            cur = conn.execute(DELETE_SQL, (ev.player,))
            if cur.rowcount != 1:
                problems.append((ev.player, "does not exist"))
        else:
            raise AssertionError(f"unexpected op: {ev.op}")
    if problems:
        summary = ", ".join(f"{p} ({reason})" for p, reason in problems)
        comment = format_comment("Impossible event(s):", [f"`{p}` ({reason})" for p, reason in problems])
        raise RejectError("impossible event", f"impossible event(s): {summary}", comment)


def gh(*args: str, capture: bool = False) -> str:
    return subprocess.run(["gh", *args], check=True, stdout=subprocess.PIPE if capture else None, text=True).stdout or ""


def gh_env() -> tuple[str, str, str]:
    api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or gh("auth", "token", capture=True).strip()
    repo = os.environ.get("GH_REPO") or os.environ.get("GITHUB_REPOSITORY") or gh(
        "repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner", capture=True
    ).strip()
    return api_url, repo, token


def gh_api(cfg: tuple[str, str, str], method: str, path: str, body: dict[str, Any] | None = None) -> Any:
    api_url, repo, token = cfg
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "belaguesser-db",
    }
    data = json.dumps(body).encode("utf-8") if body is not None else None
    if data is not None:
        headers["Content-Type"] = "application/json"

    url = f"{api_url}/repos/{repo}{path}"
    for attempt in range(3):
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            with e:
                err_body = e.read().decode("utf-8", "replace")
                retry_after = e.headers.get("Retry-After") if e.headers else None
            if attempt < 2 and (e.code in (429, 500, 502, 503, 504) or (e.code == 403 and retry_after)):
                delay = int(retry_after) if retry_after and retry_after.isdigit() else 2 ** attempt
                time.sleep(min(max(delay, 1), 30))
                continue
            raise ApiError(e.code, f"GitHub API {method} {path} failed ({e.code}): {err_body}") from None
        except urllib.error.URLError as e:
            if attempt < 2:
                time.sleep(2 ** attempt)
                continue
            raise RuntimeError(f"GitHub API {method} {path} failed: {e.reason}") from None


def api_pages(cfg: tuple[str, str, str], path: str) -> list[dict[str, Any]]:
    sep = "&" if "?" in path else "?"
    out: list[dict[str, Any]] = []
    for page in itertools.count(1):
        items = gh_api(cfg, "GET", f"{path}{sep}per_page=100&page={page}")
        out.extend(items)
        if len(items) < 100:
            break
    return out


def run_parallel(fn: Callable[[Any], None], items: list[Any]) -> None:
    if len(items) == 1:
        fn(items[0])
    elif items:
        with ThreadPoolExecutor(max_workers=min(API_WORKERS, len(items))) as pool:
            list(pool.map(fn, items))


def ensure_labels(cfg: tuple[str, str, str], names: set[str], existing: set[str]) -> None:
    missing = [n for n in names if n not in existing]

    def create(name: str) -> None:
        color, desc = LABELS[name]
        try:
            gh_api(cfg, "POST", "/labels", {"name": name, "color": color, "description": desc})
        except ApiError as e:
            if e.status != 422:
                raise

    run_parallel(create, missing)
    existing.update(missing)


def close_issues(cfg: tuple[str, str, str], items: list[CloseItem], existing: set[str]) -> None:
    """Post optional comment, apply status label, and close each issue in parallel."""
    if not items:
        return
    ensure_labels(cfg, {item.label for item in items}, existing)

    def close_one(item: CloseItem) -> None:
        if item.comment:
            gh_api(cfg, "POST", f"/issues/{item.issue['number']}/comments", {"body": item.comment})
        labels = sorted({*(l["name"] for l in item.issue.get("labels", []) if l["name"] not in LABELS), item.label})
        gh_api(cfg, "PATCH", f"/issues/{item.issue['number']}", {"state": "closed", "state_reason": item.reason, "labels": labels})

    run_parallel(close_one, items)


def prepare_db(cfg: tuple[str, str, str], init_db: bool) -> None:
    """Download existing DB from release or initialize release on first run."""
    DIST.mkdir(exist_ok=True)
    _, repo, _ = cfg
    if not init_db:
        gh("release", "download", RELEASE_TAG, "-R", repo, "--pattern", DB.name, "--dir", str(DIST), "--clobber")
        return

    try:
        rel = gh_api(cfg, "GET", f"/releases/tags/{RELEASE_TAG}")
    except ApiError as e:
        if e.status != 404:
            raise
        payload: dict[str, Any] = {
            "tag_name": RELEASE_TAG,
            "name": "BelaGuesser Accounts DB",
            "body": "Auto-updated by update-db.yml",
            "make_latest": "false",
        }
        if target := os.environ.get("GITHUB_SHA"):
            payload["target_commitish"] = target
        gh_api(cfg, "POST", "/releases", payload)
    else:
        if any(a["name"] == DB.name for a in rel.get("assets", [])):
            sys.exit(f"DB already exists in release '{RELEASE_TAG}', refusing to re-init")
    DB.unlink(missing_ok=True)


def collect(cfg: tuple[str, str, str]) -> tuple[list[Batch], set[str]]:
    """Fetch open update issues, close invalid ones in parallel, and return verified batches."""
    with ThreadPoolExecutor(max_workers=2) as pool:
        issues_fut = pool.submit(api_pages, cfg, "/issues?state=open&sort=created&direction=asc")
        labels_fut = pool.submit(api_pages, cfg, "/labels")
        issues = [it for it in issues_fut.result() if "pull_request" not in it and it["title"].startswith(PREFIX)]
        existing_labels = {it["name"] for it in labels_fut.result()}

    if not issues:
        return [], existing_labels

    trusted = json.loads(TRUSTED_SERVERS.read_text("utf-8"))
    batches: list[Batch] = []
    rejected: list[CloseItem] = []
    for it in sorted(issues, key=lambda i: i["number"]):
        try:
            nonce, events = parse_issue(it["title"], it["body"] or "", trusted)
            batches.append(Batch(it, nonce, events))
        except RejectError as e:
            print(f"Rejected #{it['number']}: {e}")
            rejected.append(CloseItem(it, e.label, "not_planned", e.comment))

    close_issues(cfg, rejected, existing_labels)
    return batches, existing_labels


def update_db() -> None:
    init_db = os.environ.get("INIT_DB") == "true"
    cfg = gh_env()
    batches, existing_labels = collect(cfg)
    if not batches and not init_db:
        print("Nothing to do: no pending update issues")
        return

    prepare_db(cfg, init_db)
    if init_db:
        ensure_labels(cfg, set(LABELS), existing_labels)
    applied_events = 0
    processed: list[Batch] = []
    rejected: list[CloseItem] = []
    with closing(sqlite3.connect(DB, isolation_level=None)) as conn:
        conn.executescript(SCHEMA)
        for batch in batches:
            conn.execute("BEGIN")
            try:
                if conn.execute("INSERT OR IGNORE INTO batches VALUES (?)", (batch.nonce,)).rowcount:
                    apply_events(conn, batch.events)
                    applied_events += len(batch.events)
                conn.execute("COMMIT")
                processed.append(batch)
            except RejectError as e:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                print(f"Rejected #{batch.issue['number']}: {e}")
                rejected.append(CloseItem(batch.issue, e.label, "not_planned", e.comment))
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        players_cnt = conn.execute("SELECT COUNT(*) FROM players").fetchone()[0]

    if init_db or applied_events:
        with DB.open("rb") as f:
            sha = hashlib.file_digest(f, "sha256").hexdigest()
        SHA.write_text(f"{sha}  {DB.name}\n", "utf-8")
        gh("release", "upload", RELEASE_TAG, str(DB), str(SHA), "-R", cfg[1], "--clobber")

    to_close = [CloseItem(b.issue, "processed", "completed") for b in processed] + rejected
    close_issues(cfg, to_close, existing_labels)
    print(
        f"OK: {players_cnt} players, {applied_events} new event(s) from {len(processed)} issue(s)"
        + (f", {len(rejected)} rejected" if rejected else "")
    )


if __name__ == "__main__":
    update_db()
