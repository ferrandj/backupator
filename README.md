<div align="center">

<img src="docs/logo.svg" alt="Backupator logo" width="128" height="128">

# Backupator

**Post-quantum encrypted, incremental backups of your NAS folders to pCloud, Google Drive or Proton Drive (beta).**
<br>
Set it up once in a small web app, forget it, and restore anywhere with nothing but your key file.

[![CI](https://github.com/ferrandj/backupator/actions/workflows/docker.yml/badge.svg)](https://github.com/ferrandj/backupator/actions/workflows/docker.yml)
[![Release](https://img.shields.io/github/v/release/ferrandj/backupator?label=release&color=1f4e79)](https://github.com/ferrandj/backupator/releases/latest)
[![Image](https://img.shields.io/badge/ghcr.io-ferrandj%2Fbackupator-2d6aa3?logo=docker&logoColor=white)](https://github.com/ferrandj/backupator/pkgs/container/backupator)
![Platforms](https://img.shields.io/badge/platforms-amd64%20%7C%20arm64-17bed0)
![Rust](https://img.shields.io/badge/made%20with-Rust-b7410e?logo=rust)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

[Quick start](#quick-start-nas--any-docker-host) ·
[Encryption](#encryption) ·
[Restore anywhere](#restore) ·
[Reliability](#reliability-guarantees) ·
[MCP / Claude](#manage-it-from-claude-mcp) ·
[Phone notifications](#phone-app--notifications) ·
[For contributors & agents](AGENTS.md)

<img src="docs/screenshots/jobs.png" alt="Backupator: list of scheduled backups" width="860">

</div>

## Why Backupator

| | |
| --- | --- |
| 🔐 **Post-quantum encryption** | Hybrid **ML-KEM-1024 + X25519** (FIPS 203), then XChaCha20-Poly1305. Contents, file names and folder structure are encrypted on the NAS before anything leaves it. |
| ⚡ **Incremental & deduplicated** | After the first run only what changed is read and uploaded. Moved, renamed and duplicated files are stored once. zstd compression when it helps. |
| ⏯️ **Resumable, verified restores** | Interrupted? Run it again: it continues where it stopped, even inside a big file. Every file is checked against its hash before it gets its name. |
| 🌍 **Restore anywhere** | Another NAS, a laptop, a fresh container: the key file and your pCloud login are all you need, from the web app or with one `docker run`. |
| 🗓️ **Scheduled, many folders** | One backup per folder, each with its own schedule (daily, weekly, every N hours, any cron). Missed runs are caught up after downtime. |
| 🤖 **Manage it from Claude (MCP)** | A built-in MCP server: ask Claude on your phone, on Desktop or in Claude Code to create a backup, run it, check it or restore it. Access with a revocable token sent in a header. |
| 🧪 **Tested like it matters** | Interruptions at every step, corrupted data, wrong keys, random histories, a frozen format fixture, a real browser and the real container in CI. |

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/restore.png" alt="Restore: pick a version, browse it, choose what to restore"><br><sub><b>Restore</b>: pick a version, browse it, tick what you need.</sub></td>
    <td width="50%"><img src="docs/screenshots/job-edit.png" alt="Editing a backup: folder, provider, key, schedule"><br><sub><b>A backup</b>: folder, provider, key and schedule.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/providers.png" alt="Providers: connected accounts and available providers"><br><sub><b>Providers</b>: click a logo to connect an account.</sub></td>
    <td><img src="docs/screenshots/keys.png" alt="Encryption keys"><br><sub><b>Keys</b>: create, download, import.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/history.png" alt="History of runs"><br><sub><b>History</b> of every backup, restore and check.</sub></td>
    <td align="center"><img src="docs/screenshots/phone.png" alt="Phone layout" width="220"><br><sub>Works on a phone too.</sub></td>
  </tr>
</table>

## How it works

```mermaid
flowchart LR
  subgraph NAS["Your NAS (Docker)"]
    direction TB
    S["/sources/photos<br>/sources/documents<br>…"] --> C["Chunking<br>(FastCDC, keyed)"]
    C --> D{"Already<br>stored?"}
    D -- no --> Z["zstd"] --> E["ML-KEM-1024 + X25519<br>XChaCha20-Poly1305"]
    D -- yes --> SKIP["skipped"]
  end
  E -- "packs of ~16 MB,<br>opaque names" --> P[("pCloud")]
  P -- "anywhere, with<br>the key file" --> R["Restore<br>(verified, resumable)"]
```

Backupator runs as a single small Docker container (one static Rust binary, about 9 MB compressed) with a French web
interface, and keeps its settings in one folder you mount from your NAS. The image `ghcr.io/ferrandj/backupator` is
published for `linux/amd64` and `linux/arm64` by GitHub Actions for every change on the default branch that passes all
tests (see [Releases & CI](#releases--ci)).

## Quick start (NAS / any Docker host)

1. Create the data folder, e.g. `/volume1/docker/backupator/data`.
2. Take [`docker-compose.yml`](docker-compose.yml) from this repository (no secrets in it) and edit the `volumes:` lines:
   mount each folder you want to back up **read-only** under `/sources/...`, and a folder for restores on `/restore`.
   On a Synology NAS: *Container Manager → Project → Create* and paste it, or over SSH `docker compose up -d`.
3. Open `http://<nas-address>:10458`, then:
   1. **Clés** → *Créer une clé*, then **download it** (*Télécharger*) and keep it **off the NAS** (password manager,
      USB stick in a drawer, printed). Without this file nobody, including you, can read the backups.
   2. **Providers** → click the pCloud logo and connect your account (e-mail + password, region EU or US). The password is not stored: pCloud returns an
      access token, which is kept in `/data`. Two-factor authentication is supported: the next screen asks for the code
      (authenticator app, pCloud notification or SMS, or a recovery code).
      Or click the **Google Drive** logo: see [Google Drive](#google-drive) below (one-time setup of your own Google
      client, then a code to enter on Google's page).
      Or **Proton Drive (beta)**: see [Proton Drive](#proton-drive-beta) below.
   3. **Sauvegardes** → *Nouvelle sauvegarde*: a folder (`/sources/photo`), a destination (pCloud, Google Drive or Proton Drive) and
      a folder there (`/Backupator/Photos`: type it, or *Parcourir* to browse the account, see which folders already
      hold a backup and create one; a folder that does not exist is created by the first backup),
      the key, and a schedule (every day at 02:30, every week, every N hours, or any cron expression). Create as many
      backups as you have folders; several can share a key and an account.
      *Enregistrer* never starts anything: the backup is saved **en préparation**, even incomplete, so you can
      prepare it now and finish it later. Nothing is backed up or scheduled until you start it; its card lists what
      is still missing.
   4. *Démarrer* on its card: everything is checked, the schedule becomes active and the first backup runs. Then
      *Sauvegarder maintenant* runs one on demand.

Update to the latest version:

```sh
docker compose pull && docker compose up -d
```

> **First pull from GHCR:** packages published by Actions start out private. Either make the package public once
> (GitHub → your profile → *Packages* → `backupator` → *Package settings* → *Change visibility*), or
> `docker login ghcr.io` on the NAS with a personal access token that has `read:packages`.

The container runs as root **inside** the container by default: a backup must be able to read every file of the folders
you mount, and a restore must be able to give files back their owner. Mount the sources `:ro` and the app cannot change
them. To run as another user, set `PUID` / `PGID` (that user must be able to read the sources and write `/data`).
Schedules are read in the container's `TZ` (set it, e.g. `Europe/Paris`).

Optional password for the whole web app: `AUTH_USER` + `AUTH_PASSWORD` (otherwise keep it behind your VPN / reverse
proxy; it can read everything you mounted).

## Google Drive

Backupator talks to Google Drive with **your own Google OAuth client** (free, five minutes, once). It only gets the
`drive.file` permission: it sees the files it created itself, nothing else of your Drive. No password is involved: you
approve the access on Google's page, and only the renewal token is kept in `/data`.

1. On [console.cloud.google.com](https://console.cloud.google.com/), create a project, then *APIs & Services* →
   *Library* → enable **Google Drive API**.
2. *OAuth consent screen*: user type **External**, fill in the app name and your e-mail, then **Publish app**
   (*In production*). Left in *Testing*, Google expires the access after 7 days and backups stop. `drive.file` is not a
   sensitive scope, so publishing needs no review from Google.
3. *Credentials* → *Create credentials* → *OAuth client ID* → type **TVs and Limited Input devices**. Copy the client ID
   and the client secret.
4. In Backupator: **Providers** → Google Drive, paste both, *Continuer*. Open the page shown (`google.com/device`, on any
   device), sign in to the Google account to use and enter the code. The account appears by itself.

Folders are created as needed (`/Backupator/Photos` lives at *My Drive › Backupator › Photos*). Every upload is checked
against the SHA-256 Google computes, and a damaged or duplicated file is replaced or removed.

## Proton Drive (beta)

Proton has **no public API for other applications yet** (its official SDK is announced, not available). Backupator
goes through [rclone](https://rclone.org/protondrive/), which ships in the image and includes the most used,
unofficial, Proton Drive client. It works, but a change on Proton's side can stop it until rclone is updated: for what
matters, **keep a second destination** (pCloud, Google Drive, a disk). Backupator switches to the official SDK once
there is one.

**Providers** → Proton Drive: e-mail, password, the current two-factor code if the account has one (and, in
*Compte à deux mots de passe*, the mailbox password of accounts with two passwords).

What Backupator does to keep it as safe and reliable as the other destinations:

- **The password is not kept.** It is used once to open a session; the password, the code and the mailbox password
  are then erased from rclone's configuration, and the session is tried again without them: if Proton did not keep
  it, the account is refused rather than storing the password. What stays is Proton's session, in
  `/data/proton/<account>.conf` (0600, folder 0700). Like the pCloud and Google tokens, it gives access to the Proton
  Drive: protect `/data`. *Retirer* erases it.
- Your files are encrypted by Backupator **before** rclone sees them (Proton then encrypts them again).
- **Every upload is read back and compared** byte for byte; a copy that differs is removed and sent again.
- rclone runs as a separate process reachable only from inside the container, with a random password; one process
  per account (rclone's Proton client must not share a session between processes).
- Every call has a time limit: after too many logins, Proton answers "retry in an hour" and rclone would wait
  silently; Backupator stops it, reports the error and tries again at the next run.

If the session ends (password changed, session revoked on proton.me), backups fail with "connect Proton Drive
again": remove the account and add it again (the backups stay; point the job to the new account).

## Manage it from Claude (MCP)

Backupator has an [MCP](https://modelcontextprotocol.io) server at **`/mcp`** (Streamable HTTP). Everything the web
app can do is available as a tool, so Claude can manage your backups: *"back up `/sources/photos` to pCloud every night
at 2:30"*, *"is everything up to date?"*, *"restore last week's version of `2024/holidays` into `/restore`"*.

**1. Create a token:** in the **MCP** tab, *Créer un jeton*. It looks like `bkp_…` and is shown **once**. Create one per
device or app; revoke it there at any time. Tokens are stored hashed and only open `/mcp`, never the web app.

**2. Connect a client.** The token goes in a header: `Authorization: Bearer bkp_…` (also accepted: `X-API-Key: bkp_…`).

| Client | How |
| --- | --- |
| **Claude on the web, mobile and Desktop** (custom connector) | *Settings → Connectors → Add custom connector*: URL `https://backup.example.com/mcp`, authentication *No sign-in* with the request header `Authorization: Bearer bkp_…` (or *API key* sent as `Authorization: Bearer`, then paste the token). The connector then works on every device of the account. |
| **Claude Code** | `claude mcp add --transport http backupator https://backup.example.com/mcp --header "Authorization: Bearer bkp_…"` |
| **Any stdio client** (`claude_desktop_config.json`, …) | `{"mcpServers": {"backupator": {"command": "npx", "args": ["-y", "mcp-remote", "https://backup.example.com/mcp", "--header", "Authorization: Bearer bkp_…"]}}}` |

The MCP tab shows these snippets ready to copy, with your address and token.

> [!IMPORTANT]
> Claude's connectors (web, mobile, Desktop) are called **from Anthropic's servers**, so `/mcp` must be reachable from
> the internet over **HTTPS** (a reverse proxy with a certificate, or a tunnel such as Cloudflare Tunnel or Tailscale
> Funnel). Claude Code and `mcp-remote` run on your computer and can also use a LAN address. Expose only what you
> need: `/mcp` needs no other path, and it rejects any request without a valid token.

**Tools**

| Area | Tools |
| --- | --- |
| Overview | `get_overview` (everything at once), `get_status`, `get_history`, `wait_until_idle` |
| Backups | `create_job` (`draft` to prepare one, incomplete, that runs nothing), `start_job`, `update_job` (only the fields given), `delete_job` (the backed-up data stays), `run_backup`, `check_backup` (`deep` to decrypt everything), `cancel_task`, `test_destination`, `browse_folders` |
| Versions & restore | `list_snapshots`, `browse_snapshot`, `restore` (a version, all or part of it, to any folder; resumes if interrupted) |
| Keys | `create_key`, `import_key`, `delete_key` (no export: a key is only downloaded from the web page, with the download password) |
| Providers & access | `add_pcloud_account`, `remove_pcloud_account`, `revoke_mcp_token` |

Each tool says whether it is read-only or destructive, so clients can ask you before deleting anything. The tools use the
same code as the web app: same checks, same queue, same history.

## Phone app & notifications

Backupator installs on an Android phone as an app (a web app: nothing to download from a store) and sends a
notification when a backup, a restore or a check ends: success, warnings or failure, **even when the app is closed**.

1. Open Backupator on the phone **through its https address** (e.g. your Cloudflare tunnel). Browsers only allow
   notifications on https pages (or on the machine itself), not on `http://NAS-address:port`.
2. **Notifications** tab → *Installer l’application* (or Chrome menu ⋮ → *Installer l’application*).
3. *Activer les notifications sur cet appareil*, allow them: a test notification arrives at once.
4. Per device, choose *Réussites* and/or *Échecs et avertissements*. *Tester* sends a test notification at any time.

How it works and what it protects:

- Standard **Web Push**: the NAS sends the message to the phone's push service (Google's on Android), which wakes the
  phone. The app does not need to be open, and there is nothing to poll.
- Each message is **encrypted for that phone only** (RFC 8291: a fresh P-256 key pair and salt per message,
  AES-128-GCM), so Google relays it without being able to read it. It is checked against the RFC's own example.
- Requests are signed with Backupator's own **VAPID** key (RFC 8292, ES256, `/data/vapid.key`, 0600), so nobody else
  can push to your devices.
- The NAS only ever posts to the https endpoints of the known push services (Google, Mozilla, Apple, Microsoft): a
  subscription cannot make it call another address. The page never gets a device's endpoint or keys back.
- Sending happens in the background: a slow or unreachable push service never delays a backup. A busy service is
  tried again; a device that uninstalled the app is forgotten.
- The notification says what the history says (backup name, result, number of files): no key, no password, no
  file content.
- Behind Cloudflare Access, the manifest is fetched with your login cookie. The notifications themselves do not go
  through Cloudflare.
- If nothing arrives while the app is closed: Android Settings → Apps → Chrome → Battery → *Unrestricted*.

## Encryption

Everything that leaves the NAS (file contents, file **names**, sizes, folder structure, dates) is encrypted. pCloud
only sees opaque objects of a few MB with random-looking names, and one small `config` file that holds nothing secret
(format version and the key's public fingerprint).

| Piece | Choice | Why |
| --- | --- | --- |
| Key exchange | **Hybrid ML-KEM-1024 + X25519**, a fresh encapsulation for **every** object | ML-KEM (FIPS 203, Kyber) at its highest level (NIST category 5) resists quantum computers ("harvest now, decrypt later"); X25519 keeps the classical security if a flaw were ever found in the newer algorithm. An attacker must break **both**. |
| Combiner | SHA3-256 over both shared secrets, the full object header and both public keys | The standard way to bind a hybrid KEM (as in X-Wing / TLS hybrid key exchange). |
| Data encryption | **XChaCha20-Poly1305** (256-bit key, random 192-bit nonce) | Symmetric 256-bit encryption is already post-quantum (Grover only halves it to 128-bit). Authenticated: any modified bit is detected, never silently restored. Fast on NAS CPUs without AES instructions. |
| Bound to the context | Object kind and label are part of the authenticated data | An object cannot be swapped for another one (a pack for an index, one snapshot for another) without detection. |
| Compression | **zstd** before encryption (level 6 by default, 1–19 per backup), only kept when it actually shrinks the data | Best size: already-compressed photos and videos are stored as is, text and documents shrink a lot. |
| Deduplication | Content-defined chunking (FastCDC, average 1 MB) with a **secret** seed; chunk ids are a **keyed** BLAKE3 hash | Moved, renamed or duplicated files are not sent twice, and the chunk boundaries and ids reveal nothing about the content to someone without the key. |
| Grouping | Chunks are grouped into packs of about 16 MB | Few large objects: efficient on pCloud, and the per-object post-quantum overhead (1.6 KB) is negligible (about 0.01 %). |
| Key file | A 512-bit secret; every key used above is derived from it with BLAKE3 | One small text file is all you need to keep. Optionally protected with a passphrase (Argon2id 64 MB, then XChaCha20-Poly1305). |
| Transport | HTTPS with rustls, post-quantum key exchange (X25519MLKEM768) offered to pCloud | Defence in depth; the data is already encrypted end to end. |

The format is versioned and frozen by a test: a repository written by v1 ([`tests/fixtures/repo-v1`](tests/fixtures/repo-v1))
must be restored byte for byte by every future version.

### Keep your key safe

- The key **never leaves your NAS** unless you download it. Download it right after creating it (the app reminds you
  until you do), and store a copy **off the NAS**: if the NAS dies, the key in `/data` dies with it.
- Anyone who has the key file and access to your pCloud folder can read the backups. Protect the file with a passphrase
  when you download it if it is stored somewhere shared.
- The key is kept unencrypted on the NAS (`/data/keys`, readable by the app's user only), because scheduled backups must
  run without you. Whoever administers the NAS can read it, as they can read the original files.
- **Download password:** downloading a key from the web page always asks for a password you choose (stored as an
  Argon2id hash). Choose it as soon as the app is installed: the first person to open the page can. MCP clients cannot
  export keys at all, and the `keys` folder is never included in a backup, even if you back up the folder that holds
  `/data`. Forgotten? Delete the file `key-password` in `/data`, then choose a new one.
- This does not replace a password on the app itself (`AUTH_USER` / `AUTH_PASSWORD`): whoever opens the page can still
  restore files to a folder of the NAS.
- There is no recovery: a lost key means the backups are unreadable, by design.

## Incremental, deduplicated, resumable

- **Incremental:** after the first backup, only new or modified files are read (a file whose size, modification time and
  change time are unchanged is not even opened), and only chunks that are not yet at the destination are uploaded.
  An unchanged folder costs a few KB per run.
- **Every version is complete:** each backup is a full snapshot you can restore on its own; unchanged data is shared
  between them. Nothing is ever deleted at the destination (there is no automatic pruning yet: see
  [Limitations](#limitations)).
- **Interrupted backup** (container stopped, NAS rebooted, network down): the next run picks up where it stopped. The
  packs that were already uploaded are not sent again, and the files that were completely saved are not even read again
  (a local, encrypted checkpoint lists them; it is checked against the destination's index before it is trusted). A
  backup only becomes visible once it is complete.
- **Failed backup → tried again by itself:** 5 min, 30 min, 2 h and 4 h later, each attempt continuing where the
  previous one stopped. The card shows the time of the next attempt (« Ne pas réessayer » calls it off) and a
  **« Reprendre »** button. The phone gets one notification, replaced by the final result.
- **Container update / restart in the middle of a backup:** never a failure. On `docker stop` the backup stops cleanly
  (in-flight uploads finish, the checkpoint is written), it appears as « Interrompue, reprend toute seule », and it
  continues by itself when the new container starts. Even a hard kill loses nothing that was uploaded (`resume.json` in
  `/data` remembers what was running). An interrupted restore or check is started again the same way. Give the app
  time to stop cleanly with `stop_grace_period: 2m` (in the compose file).
- **Interrupted restore:** start the same restore again and it continues where it stopped, even in the middle of a large
  file. Files are written to a hidden `.name.bkp-part` file and only get their real name once **verified** against
  their hash; what was already written is checked again on resume (a damaged part is redone, never trusted).
  Restoring again into a folder that is already complete downloads nothing and changes nothing.

## Restore

**From the app:** *Restaurer* → choose the backup and the version, browse it, tick what you want (or everything),
choose the target folder (e.g. `/restore/photos`), *Restaurer*. An existing folder is never overwritten unless you
ask for it.

**Anywhere else (new NAS, laptop, the NAS burned down):** you need Docker, the key file and your pCloud login (or your
Google account and the client ID / secret of your Google OAuth client).

- With the app: start a new container, *Clés* → *Importer une clé*, add the account, create a backup pointing to
  the same folder with that key and save it without starting it, then *Restaurer*.
- Without the app, one command:

```sh
docker run --rm -it \
  -v "$PWD/backupator.key:/key.txt:ro" -v "$PWD/restored:/restore" \
  -e PCLOUD_USERNAME='you@example.com' -e PCLOUD_PASSWORD='...' -e PCLOUD_REGION=eu \
  ghcr.io/ferrandj/backupator:latest \
  restore --key /key.txt --pcloud /Backupator/Photos --to /restore
```

Other commands: `snapshots` (list the versions), `restore --snapshot <name>` (an older version),
`restore --include 2024/holidays` (only part of it), `check --deep` (download and verify everything), `keygen`,
`backup`. Run with `--help` for details. A key protected with a passphrase reads it from `BACKUPATOR_KEY_PASSPHRASE`;
`PCLOUD_TOKEN` can replace the username and password (needed for an account with two-factor authentication).

From Google Drive: `-e GDRIVE_CLIENT_ID='…' -e GDRIVE_CLIENT_SECRET='…'` and `--gdrive /Backupator/Photos` instead of
the `PCLOUD_*` variables and `--pcloud`; the command shows a code to enter on `google.com/device`.

From Proton Drive: `-e PROTON_USERNAME='…' -e PROTON_PASSWORD='…'` (plus `-e PROTON_2FA=123456`, the current code,
and `PROTON_MAILBOX_PASSWORD` if needed) and `--proton /Backupator/Photos`. The session lives in a private temporary
folder for the duration of the command and is erased at the end.

## Check

*Vérifier* on a backup confirms that every object it needs exists at the destination. *Vérification complète*
downloads and decrypts everything and checks every chunk against its hash (slow, uses bandwidth: once in a while is
enough).

## Reliability guarantees

Backup ↔ restore must be 100 % reliable; this is what the tests prove on every change:

| Risk | Protection | Test |
| --- | --- | --- |
| Restore on another machine | Only the key file is needed; the local cache and settings are never required | `full_roundtrip_of_every_edge_case_restored_elsewhere`, container smoke test (CLI) |
| Wrong key | Refused with a clear message, nothing is written | `wrong_key_cannot_restore` |
| Backup interrupted at any point | Snapshot written last, objects immutable and content-addressed; the next run completes and every earlier version stays restorable | `interrupted_backup_resumes_without_uploading_again` |
| Backup interrupted again and again | Each attempt continues the previous ones (checkpoint), files changed meanwhile are read again, the result restores exactly | `interrupted_backup_continues_where_it_stopped`, `backup_interrupted_many_times_*` |
| Damaged, foreign or stale checkpoint | Authenticated with the key, tied to the repository and job, every file re-checked against the index: never a wrong file | `bad_checkpoints_are_ignored_and_never_give_a_wrong_file` |
| Failure, container update, hard kill | Tried again later / paused and continued at the next start, never reported as failed | `tests/resume.rs`, browser tests (SIGTERM in the middle of a backup) |
| Restore interrupted at any point | Journal + verified part files; resumes to an identical result, without downloading again what is done | `restore_interrupted_anywhere_resumes_to_an_identical_tree`, `resumed_restore_does_not_download_again_*`, container smoke test (process killed) |
| Damaged part file / file deleted meanwhile | Re-verified on resume, redone | `big_file_restore_continues_inside_the_file_*`, `resume_restores_a_file_deleted_*` |
| Data damaged at the destination or in transit | Authenticated encryption + hashes: detected, retried, reported, never restored silently | `corrupted_destination_*`, `damage_in_transit_*`, crypto bit-flip tests |
| Lost local cache | Rebuilt from the destination | `interrupted_backup_with_local_cache_lost_still_correct` |
| Files that change during the backup | Reported, picked up again next time | backup tests |
| Unreadable file | Reported as a warning, the rest is saved | `unreadable_file_is_reported_not_fatal` |
| Many versions with random changes | Every version restores exactly (contents, permissions, dates, symlinks, empty folders, odd names) | `randomized_history_every_snapshot_restores_exactly` |
| Future versions | The v1 format is frozen by a fixture | `format_fixture` |

### What is in `/data`

```text
settings.json     accounts (pCloud and Google tokens), backup jobs, key names   (0600)
proton/           Proton Drive sessions, one rclone config per account           (0700, files 0600)
keys/<id>.key     the encryption keys                                        (0600)
key-password      hash of the download password (delete it to choose a new one) (0600)
history.json      the last runs and their results
schedule.json     when each schedule last ran (missed runs are caught up after downtime)
resume.json       tasks to continue by themselves (after a failure, or stopped by an update); absent when there is none
cache/            local copy of the destinations' indexes (rebuilt automatically if lost), and the encrypted
                  checkpoints of interrupted backups
```

Settings survive restarts, updates and re-creating the container. **The backups themselves do not depend on
`/data`**: with the key file you can restore without it.

## Releases & CI

[`.github/workflows/docker.yml`](.github/workflows/docker.yml) runs on every push:

1. **Rust:** `cargo fmt`, `clippy -D warnings`, and all the tests: cryptography (known answers, every bit flip,
   truncation, wrong key, swapped objects), backup ↔ restore reliability (above), the pCloud client against a fake
   pCloud server (login, uploads, downloads, errors, damaged transfers), the HTTP API, the scheduler.
2. **End-to-end:** a real browser (Playwright) against the real binary: create a key, a backup, run it, browse a
   version, restore it and compare; create, use and revoke an MCP token.
3. **Container smoke test** ([`scripts/container-smoke.sh`](scripts/container-smoke.sh)) on the real image: backup through
   the API, no plaintext at the destination, settings survive restart and recreate, an unchanged folder uploads nothing,
   restore through the API and through the CLI with only the key, MCP with a token, a restore killed in the middle of a file resumes to an
   identical result, deep check, wrong key and unwritable data folder are explained, optional password.
4. **Image:** on the default branch, a new version (patch by default; put `[minor]` or `[major]` in the first line of
   the commit message, or run the workflow manually), a multi-arch image on ghcr.io tagged `latest`, `X.Y.Z`, `X.Y`, `X`,
   and a GitHub Release.

Run the tests locally:

```sh
cargo test                                   # everything except the browser and container tests
cd e2e && npm ci && npx playwright test      # needs `cargo build` first
docker build -t backupator:test . && bash scripts/container-smoke.sh backupator:test
```

## Limitations

- **No pruning yet:** every version is kept forever at the destination (deduplication keeps that cheap, but the space
  is never reclaimed). Deleting old versions safely is the next feature.
- **pCloud, Google Drive and Proton Drive (beta)** for now (plus a local / mounted folder as a destination, used by the
  tests and useful for a USB disk).
- **Proton Drive is beta**: it relies on rclone's unofficial client (see [Proton Drive](#proton-drive-beta)). It is
  tested through a real rclone with local storage and a fake rclone that damages, fails and hangs; logging in to Proton
  itself cannot be tested without an account. Uploads are slower than elsewhere (each one is read back).
- The pCloud and Google Drive clients are tested against fake servers that mirror the real APIs (pCloud's login and
  upload formats were checked against pCloud itself); use *Tester la destination* once after adding your account.
- One task runs at a time (backups, restores and checks queue up), to spare the NAS's CPU, disk and bandwidth.

## License

[MIT](LICENSE)
