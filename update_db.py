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
from typing import Any, NamedTuple

PREFIX = "[updates from "
TITLE_RE = re.compile(
    r"\[updates from ([A-Za-z0-9_-]{1,64})\] "
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}) "
    r"([0-9a-f]{128})"
)
PLAYER_RE = re.compile(r"[A-Za-z0-9+/=_-]{32,128}")
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
MAX_BYTES = 64 * 1024
MAX_LINES = 100
MAX_ISSUE_PAGES = 10
API_WORKERS = 8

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


class Event(NamedTuple):
    player: str
    elo: int


class RejectError(ValueError):
    """Issue validation error carrying the GitHub rejection label name."""

    def __init__(self, label: str, message: str | None = None) -> None:
        super().__init__(message or label)
        self.label = label


def parse_event(line: str) -> Event:
    """Validate and parse one JSONL event line without external dependencies."""
    obj = json.loads(line)
    if not isinstance(obj, dict):
        raise ValueError("event must be a JSON object")
    player = obj.get("player")
    elo = obj.get("elo")
    if not isinstance(player, str) or not PLAYER_RE.fullmatch(player):
        raise ValueError("invalid player")
    if isinstance(elo, bool) or not isinstance(elo, int) or not -500 <= elo <= 500:
        raise ValueError("invalid elo")
    return Event(player=player, elo=elo)


def verify_ed25519(
    pubkey_hex: str,
    payload: bytes,
    sig_hex: str,
    tmp_dir: Path | None = None,
    key_cache: dict[str, Path] | None = None,
) -> bool:
    """Verify an Ed25519 signature using system OpenSSL."""
    try:
        pubkey = bytes.fromhex(pubkey_hex)
        sig = bytes.fromhex(sig_hex)
    except ValueError:
        return False
    if len(pubkey) != 32 or len(sig) != 64:
        return False

    if tmp_dir is None:
        with tempfile.TemporaryDirectory() as d:
            return verify_ed25519(pubkey_hex, payload, sig_hex, Path(d), key_cache)

    key_path = key_cache.get(pubkey_hex) if key_cache is not None else None
    if key_path is None:
        key_id = hashlib.sha256(pubkey).hexdigest()[:16]
        key_path = tmp_dir / f"pub-{key_id}.der"
        key_path.write_bytes(ED25519_SPKI_PREFIX + pubkey)
        if key_cache is not None:
            key_cache[pubkey_hex] = key_path

    msg_path = tmp_dir / "msg.bin"
    sig_path = tmp_dir / "sig.bin"
    msg_path.write_bytes(payload)
    sig_path.write_bytes(sig)

    res = subprocess.run(
        [
            "openssl", "pkeyutl", "-verify",
            "-pubin", "-keyform", "DER", "-inkey", str(key_path),
            "-rawin", "-in", str(msg_path), "-sigfile", str(sig_path),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return res.returncode == 0


def parse_issue(
    title: str,
    body: str,
    trusted: dict[str, str],
    tmp_dir: Path | None = None,
    key_cache: dict[str, Path] | None = None,
) -> tuple[str, list[Event]]:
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
    if not verify_ed25519(trusted[server], payload, sig, tmp_dir=tmp_dir, key_cache=key_cache):
        raise RejectError("bad signature")

    lines = [l.strip() for l in body.split("\n")]
    lines = [l for l in lines if l and not l.startswith("```")]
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
    res = subprocess.run(
        ["gh", *args],
        check=True,
        stdout=subprocess.PIPE if capture else None,
        text=True,
    )
    return res.stdout or ""


class GitHubClient:
    """Minimal stdlib GitHub REST client for fast issue/label operations."""

    def __init__(self, repo: str, token: str, api_url: str) -> None:
        self.repo = repo
        self.token = token
        self.api_url = api_url.rstrip("/")

    @classmethod
    def from_env(cls) -> "GitHubClient":
        token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
        if not token:
            token = gh("auth", "token", capture=True).strip()
        repo = os.environ.get("GH_REPO") or os.environ.get("GITHUB_REPOSITORY")
        if not repo:
            repo = gh("repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner", capture=True).strip()
        api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com")
        return cls(repo=repo, token=token, api_url=api_url)

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "belaguesser-db",
        }
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(f"{self.api_url}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"GitHub API {method} {path} failed ({e.code}): {detail}") from None

    def list_open_issues(self) -> list[dict[str, Any]]:
        issues: list[dict[str, Any]] = []
        for page in range(1, MAX_ISSUE_PAGES + 1):
            items = self.request(
                "GET",
                f"/repos/{self.repo}/issues?state=open&per_page=100&sort=created&direction=asc&page={page}",
            )
            for it in items:
                if "pull_request" not in it:
                    issues.append(it)
            if len(items) < 100:
                break
        return issues

    def list_labels(self) -> set[str]:
        labels: set[str] = set()
        for page in range(1, 10):
            items = self.request("GET", f"/repos/{self.repo}/labels?per_page=100&page={page}")
            labels.update(it["name"] for it in items)
            if len(items) < 100:
                break
        return labels

    def ensure_labels(self, names: set[str], existing: set[str]) -> None:
        missing = [n for n in sorted(names) if n not in existing and n in LABELS]
        if not missing:
            return

        def create_one(name: str) -> None:
            color, description = LABELS[name]
            try:
                self.request(
                    "POST",
                    f"/repos/{self.repo}/labels",
                    {"name": name, "color": color, "description": description},
                )
            except RuntimeError as e:
                if "(422)" not in str(e):
                    raise

        with ThreadPoolExecutor(max_workers=min(API_WORKERS, len(missing))) as pool:
            list(pool.map(create_one, missing))
        existing.update(missing)

    def close_issues(
        self,
        items: list[tuple[int, list[str], str, str]],
        existing_labels: set[str],
    ) -> None:
        """Apply status label and close each issue in a single parallel REST PATCH."""
        if not items:
            return
        self.ensure_labels({label for _, _, label, _ in items}, existing_labels)

        def close_one(item: tuple[int, list[str], str, str]) -> None:
            number, cur_labels, label, reason = item
            self.request(
                "PATCH",
                f"/repos/{self.repo}/issues/{number}",
                {
                    "state": "closed",
                    "state_reason": reason,
                    "labels": sorted({*cur_labels, label}),
                },
            )

        with ThreadPoolExecutor(max_workers=min(API_WORKERS, len(items))) as pool:
            list(pool.map(close_one, items))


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


def collect(
    client: GitHubClient,
) -> tuple[list[tuple[int, list[str], str, list[Event]]], set[str]]:
    """Fetch open update issues, close invalid ones in parallel, and return verified batches."""
    trusted = json.loads(TRUSTED_SERVERS.read_text("utf-8"))
    with ThreadPoolExecutor(max_workers=2) as pool:
        issues_fut = pool.submit(client.list_open_issues)
        labels_fut = pool.submit(client.list_labels)
        issues = issues_fut.result()
        existing_labels = labels_fut.result()

    batches: list[tuple[int, list[str], str, list[Event]]] = []
    rejected: list[tuple[int, list[str], str, str]] = []
    key_cache: dict[str, Path] = {}

    with tempfile.TemporaryDirectory() as d:
        tmp_dir = Path(d)
        for it in sorted(issues, key=lambda i: i["number"]):
            if not it["title"].startswith(PREFIX):
                continue
            cur_labels = [lbl["name"] for lbl in it.get("labels", [])]
            try:
                nonce, events = parse_issue(
                    it["title"],
                    it["body"] or "",
                    trusted,
                    tmp_dir=tmp_dir,
                    key_cache=key_cache,
                )
            except RejectError as e:
                print(f"Rejected #{it['number']}: {e}")
                rejected.append((it["number"], cur_labels, e.label, "not_planned"))
                continue
            batches.append((it["number"], cur_labels, nonce, events))

    client.close_issues(rejected, existing_labels)
    return batches, existing_labels


def update_db() -> None:
    init_db = os.environ.get("INIT_DB") == "true"
    client = GitHubClient.from_env()
    batches, existing_labels = collect(client)
    if init_db:
        client.ensure_labels(set(LABELS), existing_labels)
    if not batches and not init_db:
        print("Nothing to do: no pending update issues")
        return

    prepare_db(init_db)
    applied_events = 0

    with closing(sqlite3.connect(DB)) as conn, conn:
        conn.executescript(SCHEMA)

        for _, _, nonce, events in batches:
            if not conn.execute("INSERT OR IGNORE INTO batches VALUES (?)", (nonce,)).rowcount:
                continue
            conn.executemany(UPSERT, [(e.player, e.elo, e.elo) for e in events])
            applied_events += len(events)

        players_cnt = conn.execute("SELECT COUNT(*) FROM players").fetchone()[0]

    if init_db or applied_events:
        sha = hashlib.sha256(DB.read_bytes()).hexdigest()
        SHA.write_text(f"{sha}  {DB.name}\n", "utf-8")
        gh("release", "upload", RELEASE_TAG, str(DB), str(SHA), "--clobber")

    client.close_issues(
        [(n, cur_labels, "processed", "completed") for n, cur_labels, _, _ in batches],
        existing_labels,
    )

    print(f"OK: {players_cnt} players, {applied_events} new event(s) from {len(batches)} issue(s)")


if __name__ == "__main__":
    update_db()
