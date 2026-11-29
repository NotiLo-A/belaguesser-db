import hashlib
import json
import re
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


class Event(BaseModel):
    player: str = Field(pattern=r"^[A-Za-z0-9+/=_-]{32,128}$")
    elo: int = Field(ge=-500, le=500)


def parse_issue(title: str, body: str) -> tuple[str, list[Event]]:
    """Проверяет название, подпись и тело. Возвращает (nonce, события).
    При любой проблеме бросает ValueError."""
    m = TITLE_RE.fullmatch(title.strip())
    if not m:
        raise ValueError("bad title format")
    server, nonce, sig = m.groups()

    trusted = json.loads(Path("trusted_servers.json").read_text("utf-8"))
    if server not in trusted:
        raise ValueError(f"unknown server '{server}'")

    body = body.replace("\r\n", "\n").strip()
    raw = body.encode()
    if len(raw) > MAX_BYTES:
        raise ValueError("body too large")
    payload = f"{server}|{nonce}|{hashlib.sha256(raw).hexdigest()}".encode()
    try:
        VerifyKey(bytes.fromhex(trusted[server])).verify(payload, bytes.fromhex(sig))
    except BadSignatureError:
        raise ValueError("bad signature") from None

    lines = [l.strip() for l in body.split("\n")]
    lines = [l for l in lines if l and not l.startswith("```")]
    if not 1 <= len(lines) <= MAX_LINES:
        raise ValueError(f"expected 1..{MAX_LINES} event lines")

    events = []
    for i, line in enumerate(lines, 1):
        try:
            events.append(Event.model_validate_json(line))
        except ValueError:
            raise ValueError(f"line {i}: invalid event") from None
    return nonce, events
