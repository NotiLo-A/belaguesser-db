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
    username TEXT NOT NULL,
    elo INTEGER NOT NULL DEFAULT 1000,
    matches INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE TABLE batches (
    nonce TEXT PRIMARY KEY
) WITHOUT ROWID;
```

- Accounts are explicitly created via `+` events (starting from `elo = MAX(0, 1000 + elo_delta)` and initial `matches`), updated via `~` events (`elo` clamped to `>= 0`), and removed via `-` events.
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

Plain text, one space-separated event per line, at least `1` line, max `65536` UTF-8 bytes total:

```text
+ AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= Alice 1 15
~ BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB= Bob123
~ CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC= 5 115
- DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=
```

Event formats:

- `+ <player> <username> <matches> <elo>` - create a new account (requires at least 1 match; fails if `<player>` already exists)
- `~ <player> <username>` - change username (fails if `<player>` does not exist)
- `~ <player> <matches> <elo>` - apply match/Elo delta (fails if `<player>` does not exist)
- `- <player>` - delete account (fails if `<player>` does not exist)

Field constraints:

- `<player>` - string matching `^[A-Za-z0-9+/=_-]{32,128}$`
- `<username>` - ASCII Latin letters and digits only, length `1..10` (`^[A-Za-z0-9]{1,10}$`)
- `<matches>` - integer delta in `[1, 100]` for `+` (account creation requires at least one game), `[0, 100]` for `~`
- `<elo>` - integer delta in `[-500, 500]`

Batch rules:

- A `<player>` may appear at most once per issue.
- Processing is atomic per issue: if any event fails validation or conflicts with the current database state, the entire issue is rejected and no changes from it are applied.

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
| `invalid event count` | Issue body contains no event lines |
| `invalid event` | Invalid event syntax or `<player>` / `<username>` / `<matches>` / `<elo>` validation failed |
| `duplicate player` | The same `<player>` appears more than once in the issue (affected players are posted in a comment) |
| `impossible event` | An event conflicts with the current database state (affected players are posted in a comment) |
