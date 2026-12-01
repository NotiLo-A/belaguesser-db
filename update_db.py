import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, NamedTuple

PREFIX = "[updates from "
TITLE_RE = re.compile(
    r"\[updates from ([A-Za-z0-9_-]{1,64})\] "
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}) "
    r"([0-9a-f]{128})"
)
PLAYER_RE = re.compile(r"[A-Za-z0-9+/=_-]{32,128}")
ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")
MAX_BYTES = 64 * 1024
MAX_LINES = 100
API_WORKERS = 8

RED, GREEN = "d73a4a", "0e8a16"
LABELS = {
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


class Batch(NamedTuple):
    issue: dict[str, Any]
    nonce: str
    events: list[tuple[str, int]]


class RejectError(ValueError):
    def __init__(self, label: str, message: str | None = None) -> None:
        super().__init__(message or label)
        self.label = label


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


def parse_event(line: str) -> tuple[str, int]:
    obj = json.loads(line)
    if not isinstance(obj, dict):
        raise ValueError("event must be a JSON object")
    player, elo = obj.get("player"), obj.get("elo")
    if not isinstance(player, str) or not PLAYER_RE.fullmatch(player):
        raise ValueError("invalid player")
    if isinstance(elo, bool) or not isinstance(elo, int) or not -500 <= elo <= 500:
        raise ValueError("invalid elo")
    return player, elo


def parse_issue(title: str, body: str, trusted: dict[str, str]) -> tuple[str, list[tuple[str, int]]]:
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
    if not verify_ed25519(trusted[server], payload, sig):
        raise RejectError("bad signature")

    lines = [l for l in (s.strip() for s in body.split("\n")) if l and not l.startswith("```")]
    if not 1 <= len(lines) <= MAX_LINES:
        raise RejectError("invalid event count", f"expected 1..{MAX_LINES} event lines")

    events = []
    for i, line in enumerate(lines, 1):
        try:
            events.append(parse_event(line))
        except ValueError:
            raise RejectError("invalid event", f"line {i}: invalid event") from None
    return nonce, events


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

    req = urllib.request.Request(f"{api_url}/repos/{repo}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"GitHub API {method} {path} failed ({e.code}): {e.read().decode('utf-8', 'replace')}") from None


def api_pages(cfg: tuple[str, str, str], path: str, max_pages: int = 10) -> list[dict[str, Any]]:
    sep = "&" if "?" in path else "?"
    out: list[dict[str, Any]] = []
    for page in range(1, max_pages + 1):
        items = gh_api(cfg, "GET", f"{path}{sep}per_page=100&page={page}")
        out.extend(items)
        if len(items) < 100:
            break
    return out


def run_parallel(fn: Callable[[Any], None], items: list[Any]) -> None:
    if items:
        with ThreadPoolExecutor(max_workers=min(API_WORKERS, len(items))) as pool:
            list(pool.map(fn, items))


def ensure_labels(cfg: tuple[str, str, str], names: set[str], existing: set[str]) -> None:
    missing = [n for n in sorted(names) if n not in existing and n in LABELS]

    def create(name: str) -> None:
        color, desc = LABELS[name]
        try:
            gh_api(cfg, "POST", "/labels", {"name": name, "color": color, "description": desc})
        except RuntimeError as e:
            if "(422)" not in str(e):
                raise

    run_parallel(create, missing)
    existing.update(missing)


def close_issues(cfg: tuple[str, str, str], items: list[tuple[dict[str, Any], str, str]], existing: set[str]) -> None:
    """Apply status label and close each issue in a single parallel REST PATCH."""
    if not items:
        return
    ensure_labels(cfg, {label for _, label, _ in items}, existing)

    def close_one(item: tuple[dict[str, Any], str, str]) -> None:
        issue, label, reason = item
        labels = sorted({*(l["name"] for l in issue.get("labels", [])), label})
        gh_api(cfg, "PATCH", f"/issues/{issue['number']}", {"state": "closed", "state_reason": reason, "labels": labels})

    run_parallel(close_one, items)


def prepare_db(init_db: bool) -> None:
    """Download existing DB from release or initialize release on first run."""
    DIST.mkdir(exist_ok=True)
    if not init_db:
        gh("release", "download", RELEASE_TAG, "--pattern", DB.name, "--dir", str(DIST))
        return

    res = subprocess.run(["gh", "release", "view", RELEASE_TAG, "--json", "assets"], capture_output=True, text=True)
    if res.returncode == 0:
        if any(a["name"] == DB.name for a in json.loads(res.stdout).get("assets", [])):
            sys.exit(f"DB already exists in release '{RELEASE_TAG}', refusing to re-init")
        return

    args = [
        "release", "create", RELEASE_TAG,
        "--title", "BelaGuesser Accounts DB", "--notes", "Auto-updated by update-db.yml", "--latest=false",
    ]
    if target := os.environ.get("GITHUB_SHA"):
        args.extend(["--target", target])
    gh(*args)


def collect(cfg: tuple[str, str, str]) -> tuple[list[Batch], set[str]]:
    """Fetch open update issues, close invalid ones in parallel, and return verified batches."""
    trusted = json.loads(TRUSTED_SERVERS.read_text("utf-8"))
    with ThreadPoolExecutor(max_workers=2) as pool:
        issues_fut = pool.submit(api_pages, cfg, "/issues?state=open&sort=created&direction=asc")
        labels_fut = pool.submit(api_pages, cfg, "/labels")
        issues = [it for it in issues_fut.result() if "pull_request" not in it and it["title"].startswith(PREFIX)]
        existing_labels = {it["name"] for it in labels_fut.result()}

    batches: list[Batch] = []
    rejected: list[tuple[dict[str, Any], str, str]] = []
    for it in sorted(issues, key=lambda i: i["number"]):
        try:
            nonce, events = parse_issue(it["title"], it["body"] or "", trusted)
            batches.append(Batch(it, nonce, events))
        except RejectError as e:
            print(f"Rejected #{it['number']}: {e}")
            rejected.append((it, e.label, "not_planned"))

    close_issues(cfg, rejected, existing_labels)
    return batches, existing_labels


def update_db() -> None:
    init_db = os.environ.get("INIT_DB") == "true"
    cfg = gh_env()
    batches, existing_labels = collect(cfg)
    if init_db:
        ensure_labels(cfg, set(LABELS), existing_labels)
    if not batches and not init_db:
        print("Nothing to do: no pending update issues")
        return

    prepare_db(init_db)
    applied_events = 0
    with closing(sqlite3.connect(DB)) as conn, conn:
        conn.executescript(SCHEMA)
        for _, nonce, events in batches:
            if conn.execute("INSERT OR IGNORE INTO batches VALUES (?)", (nonce,)).rowcount:
                conn.executemany(UPSERT, [(p, e, e) for p, e in events])
                applied_events += len(events)
        players_cnt = conn.execute("SELECT COUNT(*) FROM players").fetchone()[0]

    if init_db or applied_events:
        sha = hashlib.sha256(DB.read_bytes()).hexdigest()
        SHA.write_text(f"{sha}  {DB.name}\n", "utf-8")
        gh("release", "upload", RELEASE_TAG, str(DB), str(SHA), "--clobber")

    close_issues(cfg, [(b.issue, "processed", "completed") for b in batches], existing_labels)
    print(f"OK: {players_cnt} players, {applied_events} new event(s) from {len(batches)} issue(s)")


if __name__ == "__main__":
    update_db()
