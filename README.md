# belaguesser-db

Shared player Elo database for BelaGuesser servers.

The database is published as `accounts.sqlite` in the [`db` release](https://github.com/NotiLo-A/belaguesser-db/releases/tag/db). Servers push rating updates by opening signed GitHub issues.

## Reading

Download the database and its checksum from the `db` release:

- `https://github.com/NotiLo-A/belaguesser-db/releases/download/db/accounts.sqlite`
- `https://github.com/NotiLo-A/belaguesser-db/releases/download/db/accounts.sqlite.sha256`

Check `accounts.sqlite.sha256` (or the `ETag` header) before downloading `accounts.sqlite` to skip unchanged snapshots, and verify the SHA-256 checksum before reading the file.

### Schema

```sql
CREATE TABLE players (
    player TEXT PRIMARY KEY,
    elo INTEGER NOT NULL DEFAULT 1000,
    matches INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE TABLE batches (
    nonce TEXT PRIMARY KEY
) WITHOUT ROWID;
```

- Players with no applied events are absent from `players` - treat them as `elo = 1000`, `matches = 0`.
- Each applied event adds `elo` delta to the player's rating (clamped to `>= 0`) and increments `matches` by `1`.
- `batches` stores processed batch UUIDs (`nonce`).

## Writing

Your server needs its name and 32-byte Ed25519 public key (64 hex chars) added to [trusted_servers.json](trusted_servers.json).

To submit match results, open a GitHub issue in this repository.

### Title

```text
[updates from <server>] <nonce> <signature>
```

- `<server>` - registered server name (`1..64` chars, `[A-Za-z0-9_-]`)
- `<nonce>` - lowercase UUID (`8-4-4-4-12` hex), unique per batch
- `<signature>` - 64-byte Ed25519 signature in lowercase hex (`128` chars)

Sign the UTF-8 bytes of:

```text
<server>|<nonce>|<sha256>
```

`<sha256>` is the lowercase hex SHA-256 digest of the UTF-8 issue body (with `\r\n` normalized to `\n` and leading/trailing whitespace trimmed).

### Body

Plain JSONL, `1` to `100` lines, max `65536` UTF-8 bytes total:

```jsonl
{"player":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","elo":18}
{"player":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=","elo":-18}
```

- `player` — string matching `^[A-Za-z0-9+/=_-]{32,128}$`
- `elo` — integer delta in `[-500, 500]`

Use `\n` line endings and avoid Markdown code fences or leading/trailing whitespace - the raw body text is hashed as-is after trimming.

### Status

Open update issues are processed sequentially in the background and closed with one of these labels:

| Label | Meaning |
| --- | --- |
| `processed` | Applied (or skipped if `nonce` already exists in `batches`) |
| `bad title format` | Title does not match `[updates from <server>] <nonce> <signature>` |
| `unknown server` | `<server>` is not in `trusted_servers.json` |
| `body too large` | Body exceeds `65536` bytes |
| `bad signature` | Ed25519 signature verification failed |
| `invalid event count` | Event count is not between `1` and `100` |
| `invalid event` | Invalid JSON or `player` / `elo` validation failed |
