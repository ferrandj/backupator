# AGENTS.md

Guide for coding agents (and humans) working on Backupator. Read it before changing anything.

Backupator makes post-quantum encrypted, incremental, deduplicated backups of NAS folders to pCloud, Google Drive or Proton Drive (beta), and restores them
anywhere with only the key file. **Backup ↔ restore reliability is priority number one**: a change that could make a
restore fail, or silently restore a wrong byte, is never acceptable, whatever else it improves.

## Commands

```sh
cargo fmt                                             # formatting (rustfmt.toml: max_width 160)
cargo clippy --all-targets --locked -- -D warnings    # CI uses the latest stable clippy: no warnings allowed
cargo test --locked                                   # unit + integration tests (about 30 s)
cargo build && (cd e2e && npm ci && npx playwright test)   # browser tests against target/debug/backupator
docker build -t backupator:test . && bash scripts/container-smoke.sh backupator:test   # the real image
cargo run -- serve                                    # the app on :8080 (DATA_DIR defaults to /data: set it)
```

Run all of fmt, clippy and the tests before every commit. Change the web UI → run the Playwright tests too.
Change the Dockerfile, the entrypoint or anything about `/data` → run the container smoke test.

## Layout

| Path | What |
| --- | --- |
| `src/webpush.rs` | Web Push: RFC 8291 payload encryption (checked against the RFC example), VAPID ES256 tokens, allow-list of push services |
| `src/crypto.rs` | Master key, key derivation (BLAKE3 with fixed contexts), hybrid ML-KEM-1024 + X25519 per object, XChaCha20-Poly1305 sealing, known-answer tests |
| `src/keyfile.rs` | Text key file (armor + checksum), optional passphrase (Argon2id + XChaCha20-Poly1305) |
| `src/repo.rs` | Repository format: config, keycheck, packs, index, trees, snapshots; `Repo` (open, fetch with retries, index cache) |
| `src/backup.rs` | Scan, keyed FastCDC chunking, dedup, packs, upload pool, pending-packs journal and encrypted checkpoint (resume) |
| `src/restore.rs` | Resumable restore: `.name.bkp-part` files, journal in `<target>/.backupator-restore/`, pack cache, compare phase |
| `src/check.rs` | Quick and deep verification of a destination |
| `src/backend/` | `Backend` trait, `Folders` (browse/create folders of an account from its root, for the folder picker), `Retry`, `local.rs` (atomic writes), `pcloud.rs` (pCloud HTTP API), `gdrive.rs` (Google Drive API v3), `rclone.rs` (Proton Drive through `rclone rcd`) |
| `src/app/` | Web app: `store.rs` (settings, keys in `/data`), `runner.rs` (one task at a time, history; refuses backups of a job still `draft`), `schedule.rs` (cron, catch-up; skips drafts), `server.rs` (axum routes, auth, CSRF header, CSP), `mcp.rs` (MCP server on `/mcp`: tokens, JSON-RPC, tools), `push.rs` (notifications when a task ends, sent on a background thread) |
| `src/main.rs` | CLI: `serve`, `keygen`, `snapshots`, `restore`, `backup`, `check` |
| `web/` | Static UI (vanilla JS, French), embedded in the binary with `include_str!`; installable web app (`manifest.webmanifest`, `sw.js` shows push notifications, PNG icons) |
| `tests/` | `backup_restore.rs` (reliability), `api.rs`, `mcp.rs` (everything through MCP only), `pcloud.rs` (fake pCloud server in `common/`), `gdrive.rs` (fake Google Drive in `common/`, and the CLI), `rclone.rs` (real rclone, local storage), `rclone_faults.rs` (fake rclone: damage, failures, hangs), `format_fixture.rs` |
| `tests/fixtures/repo-v1/` | A frozen v1 repository + its key: **every version must restore it byte for byte** |
| `e2e/` | Playwright tests of the UI against the real binary, on the full Chromium (`channel: chromium`: the headless shell refuses notifications) |
| `scripts/container-smoke.sh` | Smoke test of the built image (backup, restore, kill + resume, recreate, permissions) |
| `docs/` | Logo and README screenshots |

## Rules that must never be broken

1. **The on-disk format is frozen.** Never change how existing objects are written or read (header layout, key
   derivation contexts, AEAD associated data, chunk ids, pack/index/tree/snapshot encoding). Old backups must stay
   readable forever. `tests/fixtures/repo-v1` and the known-answer tests in `crypto.rs` enforce it: if one of them
   fails, your change is wrong, not the test. A new format means a new version number, with v1 still readable. Never
   regenerate the fixture (`BACKUPATOR_WRITE_FIXTURE=1`) to make a test pass.
2. **Nothing is trusted that was not verified.** Every object is authenticated; every restored file is checked against
   its hash before it gets its final name; a part file is re-verified on resume. Do not add a "fast path" that skips it.
3. **Crash safety.** Objects are immutable and content-addressed; the snapshot is written last; local files are written
   atomically (temp file, fsync, rename, fsync of the folder). An interruption at any point must leave every earlier
   snapshot restorable and the next run able to complete. A checkpoint only lists files whose every chunk is in the
   index, and is re-checked against the index when used: keep both checks. A stop of the app (SIGTERM) is never a
   failure: `Runner::shutdown` pauses the task and `resume.json` continues it at the next start.
4. **No secret leaves the NAS in clear.** Not file names, not sizes in clear, not the key. The pCloud password is never
   stored, and only sent once inside TLS in a POST body (never in a URL). Keys and settings in `/data` are `0600`. Never log secrets or tokens.
5. **Restore anywhere.** A restore must only need the key file and access to the destination, never `/data` or the cache.
6. **Do not weaken the crypto choices** (ML-KEM-1024 + X25519 hybrid, XChaCha20-Poly1305, 256-bit keys) or replace
   crates with unreviewed ones.

## Tests

- Every behaviour change comes with a test; every bug fix starts with a test that reproduces it.
- Reliability tests use the `Faulty` backend (`tests/common/mod.rs`) to fail or corrupt puts and gets after N calls.
  Keys are random in each run, so chunk and pack layouts change: write assertions that hold for any layout (and stress
  a new test by running it 30+ times in a loop before trusting it).
- Tests must also pass as a non-root user (GitHub runners are not root); root-only behaviour is guarded with `geteuid`.
- Never skip, ignore or loosen a test to get CI green.
- The pCloud client is tested against the fake server in `tests/common/mod.rs`. It mirrors how the **real** pCloud
  behaves, which differs from its documentation: the digest login always answers `1000 Log in required`, and a `PUT`
  upload never gets an answer. Login is `POST userinfo` (form body), upload is `POST uploadfile` (multipart).
  Two-factor accounts: `userinfo` answers `1022` without a token, so the client calls `POST login`, which answers
  `2297` with `token`, `tfatype` (2 = authenticator app) and `hasdevices`; the code goes to `tfa_login` (or
  `tfa_loginwithrecoverycode`) with `token` + `code`; `tfa_sendcodeviasms` / `tfa_sendcodeviasysnotification` resend it.
  This mirrors pCloud's own web app (undocumented API). Check any
  new call against the real API (with a fake token, wrong credentials give 2000, an unknown method gives HTTP 404)
  and keep the fake faithful.
- Google Drive (`src/backend/gdrive.rs`) uses the user's own OAuth client (type *TVs and Limited Input devices*), the
  device flow (`/device/code`, then `/token` until approved) and the `drive.file` scope; only the refresh token is
  stored. Drive allows several files with the same name in a folder: listings deduplicate, `delete` removes every copy,
  and after a verified upload (size + `sha256Checksum`) the same-name copies with other contents are deleted (a damaged
  copy left behind made restores fail: see `damaged_and_duplicated_uploads`). The fake (`fake_gdrive`) pages listings
  by 7 to exercise `nextPageToken`.
- Proton Drive (`src/backend/rclone.rs`, beta) runs `rclone rcd` (from the `rclone/rclone` image pinned in the
  Dockerfile; CI copies the same binary). Facts that shaped it, from rclone's `backend/protondrive` source:
  - the session (`client_uid`, tokens, `client_salted_key_pass`) is kept in package-level variables and written back
    to the config file on refresh: **one process per account**, shared (`Rcd::shared`); never two processes or two
    accounts on one file;
  - with a cached session the password is not used: `connect` erases `password`, `2fa` and `mailbox_password`, clears
    rclone's cache and must succeed again without them, or the account is refused;
  - an interrupted upload leaves a draft that blocks the next one unless `replace_existing_draft = true`;
  - after too many logins Proton answers 429 with a one-hour Retry-After and rclone waits silently: every call has a
    time limit, past it the process is killed and restarted at the next call;
  - do not use `PR_SET_PDEATHSIG` on rclone: it fires when the *thread* that spawned it exits (pool threads do).
  Uploads go through a temporary local file (`operations/copyfile` with `NoCheckDest`) and are read back and compared.
  rc errors carry an `input` field that echoes the call's parameters: only ever read `error`.

## Web UI

- French text, plain JavaScript, no framework, no build step. Elements are built with `h()` and `fill()` in `web/app.js`.
- Strict CSP: no inline scripts or `style="…"` attributes (set `el.style.cssText` through `h()`'s `style`), no external
  resources. New static files must be embedded and routed in `src/app/server.rs`.
- Every write request sends the `X-Backupator` header (CSRF protection); keep that for new endpoints.
- Storage providers are listed in `PROVIDERS` (`web/app.js`); a new provider needs a backend in `src/backend/`, a
  connect form, a logo in `web/` and fake-server tests.

## MCP server

- `src/app/mcp.rs` serves MCP (Streamable HTTP, JSON responses, no SSE) on `POST /mcp`. Access is a token from the
  MCP tab in `Authorization: Bearer`, `X-API-Key` or `X-Auth-Token`; tokens are stored as BLAKE3 hashes in
  `settings.json` and never open `/api`. The web password and the browser header never open `/mcp`.
- Tools call the `/api` routes in-process (`api_routes()` in `server.rs`), so the web app and MCP behave the same.
  **Every new API feature gets an MCP tool** in `tools()` + `call_tool()`, with honest `readOnlyHint`/`destructiveHint`, and
  (only exception: exporting a key and the download password are routed outside `api_routes()`, for humans only; keep them there)
  is exercised in `tests/mcp.rs` (`complete_management_through_mcp_only` must keep managing everything through MCP alone).
- Claude's connectors send static headers only from an allowlist (`authorization`, `x-api-key`, `x-auth-token`): do not
  move the token elsewhere. Keep `Origin` checking (DNS rebinding) and the `MCP-Protocol-Version` check.

## Releases and commits

- Commit directly on `master` with a clear message. Every push to `master` that passes CI becomes a release: patch by
  default, `[minor]` or `[major]` in the first line of the commit message for bigger changes (new feature = `[minor]`).
- CI (`.github/workflows/docker.yml`): Rust (fmt, clippy, tests) → Playwright → container smoke test → multi-arch image
  on `ghcr.io/ferrandj/backupator` + GitHub release.
- `docker-compose.yml` must never contain a `build:` line (it is pasted as is on the NAS).
- Keep `README.md` in sync with user-visible changes; refresh `docs/screenshots/` when the UI changes noticeably.

## Before every commit: no personal data, no secrets

Mandatory for every commit, in every branch, without being asked. Check **everything** the commit publishes: the staged
diff, new files (images and their metadata, fixtures, screenshots, logs), the commit message, the branch name.

1. Read the whole staged diff (`git diff --cached`), then scan it: `gitleaks git --staged --redact` if available,
   otherwise search for the patterns below.
2. Nothing of this may be committed: API keys, tokens, passwords, private keys, cookies, manifest or webhook URLs that
   embed a token; `.env` files, databases, key files, real user data; real names, e-mail addresses, phone numbers,
   postal addresses; private IP addresses, internal host names, paths that contain a user name.
3. Use fictional values in tests and docs (`example.com`, `user@example.com`, `192.0.2.1`).
4. Something found, or a doubt: do not commit. Remove it, or ask the owner. Report the file and line, never the value.
5. A secret that was already pushed is compromised: tell the owner to revoke it. Deleting it in a new commit is not enough.
