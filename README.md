<div align="center">

<img src="packages/client/public/logo.svg" width="88" alt="H-Vault" />

# H-Vault

**A self-hostable, zero-knowledge password manager, secret store and encrypted notebook.**

Your master password never leaves your device. Neither does anything you encrypt with it.

[![Release](https://img.shields.io/github/v/release/Hiprax/h-vault?display_name=tag&sort=semver&color=6d28d9)](https://github.com/Hiprax/h-vault/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-3b82f6.svg)](LICENSE)
[![Node](https://img.shields.io/badge/node-%E2%89%A5%2024-43853d)](https://nodejs.org)
[![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178c6)](tsconfig.base.json)
[![Coverage](https://img.shields.io/badge/coverage-%E2%89%A5%2090%25%20enforced-16a34a)](#testing)
[![Zero-knowledge](https://img.shields.io/badge/architecture-zero--knowledge-8b5cf6)](#security-architecture)

[Quick start](#quick-start) · [Security architecture](#security-architecture) · [API](#api-reference) · [Deploy](#docker-deployment-recommended) · [Threat model](SECURITY.md#threat-model) · [Contributing](CONTRIBUTING.md)

</div>

---

H-Vault is a production-grade password manager you run yourself. Every vault item — its
contents **and its name** — is encrypted in the browser with AES-256-GCM before it is sent
anywhere. The server stores ciphertext it has no key for, and is built on the assumption
that it will one day be breached.

It is not a toy. It ships with two-factor authentication, refresh-token rotation with reuse
detection, encrypted off-site backups, an audit log, breach detection, a hardened Docker
stack that publishes exactly one loopback port, and a test suite that gates every push.

> [!IMPORTANT]
> Zero-knowledge means the server never _needs_ your plaintext. It does not mean it
> _couldn't_ serve you malicious JavaScript that steals it. That, and every other limit of
> this design, is written down plainly in the [threat model](SECURITY.md#threat-model).
> Read it before you trust anything with your passwords — including this.

## Table of contents

- [Features](#features)
- [Security architecture](#security-architecture)
- [Tech stack](#tech-stack)
- [Quick start](#quick-start)
- [Docker deployment](#docker-deployment-recommended)
- [Deployment security checklist](#deployment-security-checklist)
- [Configuration](#configuration)
- [API reference](#api-reference)
- [Rate limiting](#rate-limiting)
- [Project structure](#project-structure)
- [Testing](#testing)
- [The pipeline runs locally](#the-pipeline-runs-locally)
- [Running the whole gauntlet on a remote machine](#running-the-whole-gauntlet-on-a-remote-machine)
- [Releases](#releases)
- [Contributing](#contributing)
- [License](#license)

---

## Features

### Vault

|                        |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Five item types**    | Logins (with optional 2FA recovery codes), secrets, notes, cards (with expiry warnings in the list, on the card and in a vault reminder, a Luhn typo warning, notes, custom fields and an optional two-line billing address) and identities (a two-line address with courier delivery notes, plus company, Social Security and passport numbers — both masked — notes and custom fields) — with search, folders, tags, favorites and a trash.                                                                                                                                                                                                                                                                                               |
| **Reuse an address**   | A card's billing address can be filled from any identity that has one, chosen from a searchable list with an undo. Delivery notes stay on the identity — a card cannot hold them. Runs entirely on already-decrypted items in the browser; nothing is sent anywhere.                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| **Client-side crypto** | AES-256-GCM under a vault key the server never sees. Item and folder names are ciphertext too — so search runs entirely in the browser, over data only you can decrypt.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| **Password generator** | Character-set and passphrase modes (2048-word EFF-based list, exactly 11 bits per word). Strength is reported as **exact entropy**, not a heuristic score — see [below](#honest-strength-metering).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| **Vault health**       | Finds weak, reused, old (90+ days) and breached passwords, and logins with no TOTP configured.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| **Password history**   | The last 10 passwords per login, each individually encrypted, decrypted on demand.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| **Built-in TOTP**      | Generate 2FA codes for your stored logins, with a clipboard that clears itself.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| **Key rotation**       | Re-key the entire vault on demand. The server raises a write fence for the duration, so a second session can't write ciphertext under the old key and silently lose it. Your other signed-in browsers and devices load the new key at their next unlock, and one left open locks itself and asks for the master password once. A rotation cut short by a crash is kept, and Settings offers to finish it with the key it was moving to. **Re-seal Entries** rewrites every entry under the key you already have, bound to its own entry. A save made on another device while a rotation commits is refused rather than stored under the retired key, and a rotation refuses to overwrite an entry edited elsewhere after it read the vault. |

### Security

|                                              |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Two-factor authentication**                | TOTP with bcrypt-hashed backup codes, regeneration, replay protection, and brute-force throttling on the 2FA step itself — a temp token can't be used for unlimited guessing, and it is single-use: one correct password buys one sign-in.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| **Session management**                       | Refresh-token rotation with reuse detection and family revocation, recorded in the audit log as a stolen session: the entry shows the address and browser that presented the spent token, and its details (returned by the audit-log API) name the browser the sign-in was issued to. Access tokens are invalidated the instant a password changes. An unverified or pending-deletion account cannot mint new ones; a lockout never touches a session that already exists. Ending a session also ends one that renews at that very moment, and turning 2FA on or off signs out your other devices. `MAX_SESSIONS` (50) is an enforced per-account cap: a new sign-in evicts your oldest _live_ session, never a reuse-detection record.                                                                                                     |
| **Remember me / trusted devices**            | Opt-in per login. A remembered session lasts 30 days across a browser restart, and on a 2FA account the device may skip the _2FA step_ — never the master password, which is still typed on every unlock. Trust is granted only against a TOTP code: completing the 2FA step with a single-use _backup code_ signs you in and still gives you the 30-day session, but registers no device, because a recovery credential is kept where the authenticator app is not. Trust is a server-side record (only a SHA-256 of an opaque token, revocable centrally), checked strictly _after_ the password succeeds, rotated on use, and dropped on password change/reset, 2FA enable/disable, backup-code regeneration, "log out everywhere", stolen-token reuse detection, and account deletion. Manage or revoke devices from the Sessions page. |
| **Little to learn about who has an account** | A registration, a sign-in with a wrong password, a lockout, a password reset and a request for a new verification mail give the same answer whether or not the account exists, with similar response times. One way to tell remains, and [SECURITY.md](SECURITY.md) names it: whoever registers an address and signs in with the password they chose is asked to verify the e-mail address only if it was new.                                                                                                                                                                                                                                                                                                                                                                                                                              |
| **Account lockout**                          | Per factor: 10 wrong passwords lock new sign-ins for 30 minutes, renewed while the guessing goes on, and 10 wrong codes lock the 2FA step. A locked sign-in answers a right and a wrong password identically, so it never confirms a guess; existing sessions are never locked out, and a browser holding a live device proof (left by a completed sign-in on this version, kept for 30 days of use) signs in normally. Progressive delays and an unlock email that also proves the browser that follows it.                                                                                                                                                                                                                                                                                                                                |
| **Registration control**                     | `REGISTRATION_MODE` makes registration `open` (the default, warned about at every production boot), `invite` (only an address holding an invitation minted for it, by the operator's CLI or by an account listed in `REGISTRATION_INVITERS`, single-use, 7 days, handed over as a link and never mailed) or `closed`; `REGISTRATION_ALLOWED_DOMAINS` restricts it to your domains.                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| **CSRF + rate limiting**                     | HMAC-SHA256 double-submit tokens with constant-time verification, and [twenty-two rate-limit tiers](#rate-limiting), all but two backed by MongoDB, keyed per IP or per account, with IPv6 `/64` aggregation.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| **Breach detection**                         | HaveIBeenPwned via k-anonymity — only a 5-character SHA-1 prefix ever leaves the server.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| **Audit log**                                | A searchable security log covering **55 distinct operations**, with TTL-based retention and a size bound per account: routine vault activity is capped at 100,000 entries (oldest removed first, and a run of identical edits counted into one entry), while security events are never trimmed (failed sign-ins and other entries a stranger can cause are capped separately at 5,000).                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| **Security emails**                          | Email to the owner when something security-relevant happens: a correct master password entered during a lockout, a password reset or change, two-factor changes, a trusted browser, backup recipient changes, a copied session, the account being deleted. Only to a verified address, never with a link or a token, the same email never twice in a row within an hour, except the email saying security emails were turned off, which is always sent. You choose which in Settings; turning off the ones about a stolen password or session needs the master password and is itself emailed.                                                                                                                                                                                                                                              |
| **Account deletion**                         | GDPR-complete and password-confirmed: every collection is erased, the bulk in batches and the rest in one small final transaction, an interrupted erasure is finished by the next run, and the record kept of it masks the address. What it does not reach, such as downloaded backups and database dumps, is listed in [SECURITY.md](SECURITY.md).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |

### Data

- **Encrypted backups.** Scheduled or on-demand backups. The names and contents of your entries stay
  encrypted in them, also for the server that makes them; tags, entry types and dates are readable. A
  _separate_ backup password protects the copy of the vault key they carry. Downloads are signed with
  HMAC-SHA256 and restore checks the signature against your account's own backup key: a file it
  verifies restores directly, a file that is unsigned or verifies only under the key it carries
  itself restores only once you confirm it, and a file no key verifies is refused.
  Restores are safe to repeat: a restore **never replaces your vault key** — the client
  re-encrypts incoming rows to the key you already have — and previously-restored content is
  matched by provenance, so re-running the same backup doesn't accumulate duplicates. Any
  folder cycle a malicious file plants is detected and broken.
- **Full backup, documents included.** **Full Backup** saves your vault and every document outside
  the trash, with its name, note, tags, folder and favorite, to your device as one signed file, in
  which the names and contents of everything stay encrypted. It is made in your browser and never
  emailed, and **Restore from File** takes it like any backup, documents included. See [Documents and your backups](#documents-and-your-backups).
- **Backup recipients are proven.** Changing where mailed backups go requires your master
  password, and every address other than your own must confirm, through a single-use link
  emailed to it, before it receives a backup. A password reset, a password change or signing out
  everywhere suspends every other address until you approve the list again. With no recipients
  listed, backups go to your account address; when recipients are listed but none has confirmed,
  nothing is sent and you are told. The backup feature sends at most 30 emails per account per day.
- **Import / export.** Import from Bitwarden, LastPass, KeePass, Chrome/Edge, Firefox, 1Password
  and generic CSV (whose column mapping includes a 2FA recovery-codes target), with
  skip / overwrite / keep-both conflict strategies. Duplicates are decided
  by an item's **content**, not its name: a login is identified by its site and username, so ten
  accounts on one site stay ten items and re-importing the same file changes nothing. That
  site-and-username match ignores case and how an accented letter is encoded; every other
  comparison is exact. A username or password made only of spaces is imported as it is. A CSV file
  may hold up to 1,000 columns, 10,000 rows and 1,000,000 cells. `skip` (the
  default) never modifies anything; `overwrite` updates a matched item in place — replacing its
  name and content, keeping the previous password in that item's history — and always asks for
  confirmation first; `keep both` never matches, so it always adds. Matching runs once over the
  whole file before anything is sent, so how a large import is split into requests cannot change
  the result, and under `skip` or `overwrite` re-running an import that failed part-way through
  is safe: it simply performs whatever is left. (Under `keep both` a re-run adds the rows that
  already landed a second time — that is what "keep both" means.) Every source is
  parsed and encrypted **in the browser** before upload, so no credential, note or field value
  ever reaches the server in the clear. Source folders/groups are
  carried over as tags — and tags, as always, are stored in plaintext so the server can index
  them, so your source folder names are visible to it. Export is encrypted JSON and requires
  re-entering your master password. The file carries each item's ciphertext, type, tags and favorite
  flag, each folder's ciphertext, icon, color and order, the folder references, and every row's id
  (kept because every encrypted field is sealed to it, so an edited id only makes that row refuse
  to open), and none of the database's own bookkeeping (no account id, version counter or row
  timestamps).
- **Portable plaintext export ("Leave H-Vault").** A separate `/settings/export-data` page exports
  your whole vault to another password manager as an **unencrypted plaintext file** — Bitwarden JSON,
  Bitwarden CSV, or Chrome/Edge CSV. It is deliberately kept apart from the encrypted `.enc` export
  and the backup system — its own route, entry-point card and confirmation dialog — so "leave the
  app" can never be mistaken for "back up my vault". You re-enter your master password (verified
  server-side before any plaintext is produced), accept an explicit unencrypted-data warning, and the
  file is generated **entirely in the browser** and never uploaded. Anything that cannot be decoded,
  or that the chosen format cannot represent, is reported as skipped/omitted rather than silently
  dropped. Each format carries what it can: **Bitwarden JSON** is the most complete (logins, secure
  notes, cards, identities, folders, TOTP, custom fields and password history, with a login's 2FA
  recovery codes carried as a hidden custom field, an address's second street line in Bitwarden's own
  `address2` field, and an identity's delivery notes as a plain custom field); **Bitwarden CSV** keeps only logins and notes
  (cards, identities and secrets are omitted, and custom fields and recovery codes travel as text,
  arriving in the notes when imported back into H-Vault, a hidden field's value included); and
  **Chrome/Edge CSV** is logins-only, dropping even a login's TOTP, recovery codes, custom fields
  and folder. Folder paths re-import as tags,
  as they do for import. CSV values are quoted per RFC 4180 but **never altered** — see
  [SECURITY.md](SECURITY.md).
- **File encryption tool.** A standalone, entirely client-side tool: pick any file, set a
  password, download a self-contained `.enc` container — Argon2id envelope encryption, the
  filename and MIME type sealed _inside_, and an integrity hash re-verified on decrypt. It is
  **account-agnostic**: it never touches your vault key or master password, so a file encrypted
  while signed in as one user decrypts with the same password on any machine, as anyone, or as
  nobody. Lose the password and the file is gone — the UI says so, plainly.
- **Import from Authenticator.** Google Authenticator gives you one way out: a set of QR codes on
  the phone, and no export file at all. Hold the phone up to your webcam and this reads them, one
  part at a time for a batched export, and shows you every account it found with a live code beside
  it. Nothing is attached to a login for you. Matching an imported code to a vault item by name
  would be guessing, and a code on the wrong account is worse than one not imported, so you place
  each one yourself: copy the key, create a login from it, or add it to a login you pick from a
  list. Replacing an existing code keeps the old one in a hidden field by default, because a TOTP
  key cannot be recovered once it is overwritten. The decoded set can be saved into the encrypted
  document store in one action, as plain `otpauth://` links so the file is a real escape hatch.
  Pasting an export link and reading a photo of the code both work, for a machine with no camera
  or a camera too coarse for a dense code. The QR decoder itself runs inside the isolated
  document, never in the page that holds your unlocked vault key.
- **Soft delete.** A 30-day trash with restore, purged by a nightly job.

### Documents

An encrypted document store, **optional and off unless the operator configured object
storage** — a deployment without it looks exactly as it did before, with no Documents entry in
the sidebar and nothing to switch off.

- **Any file, sealed in your browser.** Each document gets its own random 256-bit key, wrapped
  under a key derived from your vault key and bound to that document's id, and the file is
  encrypted in segments that each seal to exactly 8 MiB — every segment carrying its own position
  and an end-of-file marker inside its nonce, so a hostile server cannot reorder, truncate, or
  splice one document into another without the decryption failing. What the server stores is ciphertext, a wrapped key and
  sizes: **no filename, no MIME type, no tag, no note, no content**. The name, the file's original
  name, type, tags, note and a whole-file SHA-256 live in their own sealed blob, and a download is checked against that
  digest on the way out — so what comes back is byte-identical or it is discarded and you are
  told.
- **Any file type uploads.** `DOCUMENT_ALLOWED_EXTENSIONS` is a **browser-side convenience**, not
  a control: the server receives ciphertext and cannot see a filename, so it cannot enforce an
  extension and does not pretend to. Set it and the upload panel will steer your users; leave it
  empty — the default — and every type uploads. Either way, a determined client can upload
  anything, and the docs say so rather than implying a server-side check that does not exist.
- **Filed, favorited and findable.** Documents share the vault's folders, and the Documents page
  has the same rail the vault does: all documents, favorites, the trash, and the folder tree with
  a count per folder. A file uploaded while a folder is open is filed there. Search reaches a
  document's name, its original name, its type, its tags and its note — every one of which is
  decrypted in your browser, so what you searched for never leaves it.
- **Named and described before it is sent.** The upload panel takes a name, tags and a note
  beside the chosen file, the name filled in from the file's own, checked against the same limits
  Edit details applies before a byte is read; a start the server refuses keeps the file and
  everything typed. Tags are edited exactly as a vault item's are, in the upload panel and in Edit
  details alike: each one a chip with its own remove button, added with Enter or Add, a duplicate or
  a twenty-first refused with a sentence saying so, and a tag still typed in the box when you press
  Upload or Save saved with the rest. **The file type is fixed when a document is added**: Edit details renames only
  the part before the extension, shown beside the field, because the preview, the renderer and the
  download all follow it. The **original name**, the file's name when it was added, is sealed with
  the rest, shown on the document's page and never changed by a rename; documents added before
  0.19.0 have none recorded and say so. A tab still running an earlier version does not know the
  field and drops it if it edits a new document's details, so reload tabs opened before an update.
- **Uploads wait out a lost connection.** An upload that goes offline, or cannot reach the
  server, pauses and carries on by itself when the connection returns, as long as the tab stays
  open and the vault unlocked; the row says why it is waiting, and **Retry now** tries at once.
  Progress never moves backwards and counts a part only once the server has stored it. The limits
  are stated rather than hidden: a part the server keeps cutting off part-way (a connection that
  keeps dropping, or one too slow for the server's per-part deadline) gets four attempts, the
  server's own allowance, and then stops with the parts already sent kept for **Retry**; and on a
  link that is "connected" but reaches nothing, an attempt already in flight ends only when the
  browser or the operating system gives up (Retry now shortens a wait for the connection, and a retry that has not
  sent anything yet, but not a first attempt or one already sending). Closing the tab, Cancel or a
  lock ends the upload.
- **Select several and act on them at once.** Each row has a checkbox, as in the vault; while any is
  ticked a bar above the list offers Delete, Move and Tag, and in the trash Restore and Delete
  forever, with Select all and Clear. Every action is one request per document, paced, and reports
  exactly what happened: the documents that could not be changed stay selected, with the reason, so
  trying again is one click. If the server stops answering (no answer, a 5xx, or a rate limit
  that is not a short pause the app waits out by itself), the run stops there and says how many were not sent, rather than leaving every remaining
  document marked as being deleted. A selection belongs to the list it was made in, survives a search that
  hides some of it (only what is visible is acted on) and is cleared when you change list.
- **A trash you can actually open.** Deleting a document keeps it for thirty days, where it can be
  restored or destroyed for good, and it still occupies storage until it is. Emptying the trash
  tells you how many were destroyed, and says so plainly when the storage engine could not remove
  every file. If the engine refuses several files in a row it stops there rather than spending hours
  on a service that is plainly down, reports what it actually attempted, and reloads the trash so
  what you see is what is really still in it. Nothing is destroyed on that path and nothing is lost.
- **Take them all with you, as one ZIP archive.** "Download all" on the Documents page saves every
  document the list is showing as **one ZIP file**, which makes the folder, favorites, trash and
  search filters part of the export. While documents are selected it becomes "Download selected"
  and archives just those. Each document goes through **the same four integrity checks a single
  download makes** and is added only after it has matched the digest sealed with it, so the archive
  never holds a partial or altered file. Your folders become folders in the archive (so their names
  appear in it; a document whose folder cannot be read, or lies more than 50 levels deep, goes at
  the top level), names are cleaned of
  separators, control characters and the names and characters Windows refuses, and made unique,
  and nothing is compressed: the archive is written by a small stored-only writer in this codebase
  that copies each verified file as it is and never interprets its contents, in the page that holds
  your vault key. A very deep folder tree can still exceed Windows' default 260-character path
  limit, so extract such an archive near the top of a drive. In desktop Chrome and Edge the save
  dialog opens on your click and the archive is written straight into the file you choose, document
  by document; other browsers build it in memory and hand it to their downloads, in archives of
  about 512 MiB (a larger single document gets one of its own). You get a progress line as it goes,
  **one failure never stops the rest**, and it ends by naming every document it could not save and
  why: a missing stored file, a document whose key will not unwrap, a checksum that did not match. A
  short wait from a rate-limiting proxy is sat out; if the server's per-user read budget runs out,
  the archive reaches its size limit or you press **Stop**, the archive is finished with the
  documents already verified and **Continue** saves the rest in a new archive (named
  `…-part-2.zip` and so on), starting with the document that was interrupted, and quoting the wait
  the server asked for. If the vault locks or you leave the page, the archive is finished the same
  way; run Download all again, narrowed with a filter or a selection, for the rest.
- **Rotating your vault key does not re-upload anything.** A rotation rewraps **32 bytes per
  document** instead of rewriting every file, which is the only way rotation stays possible once
  an account holds gigabytes. The request must name every item, folder and document the account
  has, and is refused if it does not, so a row created while you were preparing the rotation
  cannot be left behind under the superseded key. Whether this server stores documents at all is
  re-read from it at the moment of the rotation; if that answer cannot be obtained the rotation
  stops before it sends anything, rather than claiming there are none.
- **Format and repair before uploading, optionally.** Two checkboxes on the upload panel tidy a
  document before it is encrypted — **format** for `json`, `jsonc`, `json5`, `jsonl`, `ndjson`,
  `md`, `markdown`, `yaml` and `yml`, and **repair** for the JSON family only (a heuristic that
  guessed at YAML indentation would change meaning silently, and Markdown has no parse failure to
  repair — both still get a parse check through the formatter). Nothing is rewritten silently: you
  see the byte delta, the lines added and removed, and a unified diff, and confirm before the
  upload starts. A file that cannot be repaired **stops** the upload and names the line, the
  column and the offending text, and offers to upload the original untouched. Both run on files up
  to 5 MB, and both run inside the isolated frame described below rather than in the page.
- **A viewer that cannot reach your vault.** Documents are displayed inside an isolated frame
  with an **opaque origin**: it holds no key, no token, no cookie and no storage, it cannot read
  the page that embeds it, its own content-security policy lets a document load nothing from any
  host but this one, and the API refuses every request it makes. (`SECURITY.md` says what a script
  that got past the frame's defences could still send out: the one file it was given.) Your browser
  decrypts and verifies the file, and only then hands the frame the bytes — never the document key, the
  vault key, an access token, the document's id or even its name. The title, the toolbar and the
  download button are drawn outside the frame, so nothing a document renders can forge them, and
  a link inside a document asks for confirmation and shows you the destination's origin before it
  opens. **The frame never writes a word of the app's interface either**: when it declines a
  preview, a format-and-repair or a photo, it names which of a fixed set of refusals it is and the
  app supplies every sentence you read, so a compromised parser cannot put text of its own beside
  the Download button. The one exception is quoting the line of your own file that a failed repair
  or format points at. **Full screen expands the whole panel, never the frame alone** — the name and the
  Download button stay outside it in both states, and the browser keeps its own address bar, which
  is the one piece of chrome a document can never draw.

#### What renders, and what is download-only

Every renderer below emits DOM nodes directly and never assigns HTML to the page, and before any
of them runs the file's **leading bytes are compared with what its name claims** — a PDF renamed
`.md` is refused, and the refusal says what the file actually looks like.

| Mode       | Extensions                                                                                                                                                                                                                                                                                                | How it is shown                                                                                                                                                                                                                    |
| ---------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `image`    | `png` `jpg` `jpeg` `gif` `webp` `avif` `bmp` `ico` `svg`                                                                                                                                                                                                                                                  | Through `<img>`. **SVG is never inlined**, because an `<img>` cannot run the script an inline SVG can; it opens as its source, with a button that shows the drawing                                                                |
| `markdown` | `md` `markdown` `mdown` `mkd`                                                                                                                                                                                                                                                                             | The way GitHub renders a README — headings, tables, task lists, strikethrough, autolinks, footnotes, fenced code with highlighting — sanitized with a GitHub-derived schema. Formatted at once up to 5 KB, on request up to 200 KB |
| `html`     | `html` `htm` `xhtml`                                                                                                                                                                                                                                                                                      | The same sanitizing pipeline. Script, `on*` handlers and `javascript:` URLs do not survive it. A page that grows past 100,000 elements, or 512 levels deep, is shown as source                                                     |
| `text`     | `txt` `text` `log` `csv` `tsv`                                                                                                                                                                                                                                                                            | Text nodes, never HTML; `csv` and `tsv` as a table whose cells are text, so a formula-shaped cell is shown verbatim rather than interpreted, up to 100,000 cells                                                                   |
| `code`     | `sh` `bash` `zsh` `fish` `ps1` `bat` `cmd` `py` `rb` `pl` `lua` `sql` `r` `js` `mjs` `cjs` `ts` `tsx` `jsx` `c` `h` `cpp` `hpp` `cs` `java` `kt` `go` `rs` `php` `swift` `diff` `patch` `conf` `cfg` `properties` `env` `service` `json` `jsonc` `json5` `jsonl` `ndjson` `yaml` `yml` `toml` `xml` `ini` | Text nodes with syntax highlighting: at once up to 10 KB, on request up to 200 KB. An extension with no matching grammar simply reads as plain text                                                                                |
| `media`    | `mp4` `m4v` `webm` `ogv` `mp3` `m4a` `aac` `wav` `flac` `opus` `ogg` `oga`                                                                                                                                                                                                                                | `<video controls>` / `<audio controls>`, from a blob URL the frame mints itself                                                                                                                                                    |

Everything else is **download-only, and each case is a decision rather than a gap**:

| Not rendered                                                              | Why                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`pdf`**                                                                 | Deliberate. A PDF viewer is a large third-party parser, and the best-known one had arbitrary JavaScript execution _in the hosting page_ (CVE-2024-4367 in pdf.js) — which here would be the page holding your unlocked vault key. It is also the only renderer that would have needed network access and a WebAssembly module, which would have had to be opened up for every other format too. Download it and open it in the viewer your computer already has |
| **Office formats** — `docx`, `xlsx`, `pptx`                               | The same reason, plus fidelity a preview could not honestly claim                                                                                                                                                                                                                                                                                                                                                                                               |
| **Files with no extension** — `Dockerfile`, `Makefile`, `.bashrc`, `.env` | The renderer is chosen from the lowercased segment after the **last dot**, so a name with no dot — or whose only dot is leading — has nothing to choose from. Recognising them would take a second lookup keyed by whole filename, which is a second source of truth for one question. (`prod.env` has the extension `env` and does render; the file `.env` does not)                                                                                           |
| **Anything over 25 MB**                                                   | A memory budget before a UI one: the page holds the whole decrypted file, hands the same buffer to the frame, and the renderer builds its own representation on top, so the peak is a multiple of the file                                                                                                                                                                                                                                                      |
| **Anything else**                                                         | Unrecognised rather than refused. Adding an extension to the table above is cheap and safe, so the list grows when someone asks                                                                                                                                                                                                                                                                                                                                 |

The sizes in the table exist because colouring and formatting can take far longer than a file's
size suggests, and the page waits for them. Past the first size the plain text is there at once and
a button does the rest; past the second there is no button. The code blocks of one document share a
single 10 KB of colour, and a document that would grow out of proportion when formatted is shown as
its source, with a notice. JSON is indented down to 100 levels and shown as written past them. A
large web page can still take several seconds, and longer in Safari when a single list or paragraph
holds tens of thousands of parts.

Two consequences worth stating plainly. A preview is **not redacted in any way** — which is right
for a store whose whole content is sensitive by definition, but it does mean a previewed
`prod.env` shows its secrets on screen exactly as a revealed password field would. And a document
whose key will not unwrap cannot be renamed or downloaded at all: its name, type, tags and note
live in a sealed blob that will not open, so there is nothing to rewrite and no key to rewrite it
with, and the file's own bytes are sealed under a key derived from the same document key, so there
is nothing to hand back either. It stays movable, favoritable, trashable,
restorable and deletable, and the app says so instead of failing quietly.

#### Documents and your backups

This is the one thing to know before you rely on either. The vault backup (scheduled, emailed, or
saved with **Download Latest**) carries your vault and **not** your documents: it is a single JSON
file of about 25 MiB, and uploaded files do not fit in one. What it carries instead is a count, so
a restored account says "this account had 43 documents" rather than looking complete when it is
not.

**Full Backup**, on the Backup Settings page, is the backup that carries them. It is made in your
browser and saved on your device, never emailed: one `.hvbackup` file holding the vault backup and
every document the account has outside the trash, each with its name, note, tags, folder and
favorite. Every document travels as the very ciphertext the server stores, and is decrypted and
checked against the checksum sealed inside it while the file is written, so a document that cannot
be read is listed as left out instead of being saved broken. The file is signed with your backup
password, exactly like a download.

**Restore from File** takes it: the vault comes back as from any backup, then each document is
uploaded again under the same conflict choice (a document still in the trash is taken out of it).
A restored document shows the restore as the day it was added, and keeps its original capture time.
Running the same restore again with **Skip** adds nothing, and finishes one that stopped. While a
full backup or a full restore runs in a visible tab, the idle auto-lock waits for it; locking the
vault or leaving the page stops it, and a full backup that was stopped saves nothing. A restore of
either kind also belongs to the session that started it: lock, sign out or leave the page while it
is still being prepared, and it is cancelled with nothing changed. A browser
without a save dialog builds the file in memory, up to 512 MB; desktop Chrome and Edge save
straight to disk.

For a self-hosted deployment, the **object storage volume is the server's only copy of every
uploaded file**, and it has to be captured together with the database and the deployment's `.env`
— the wrapped keys are in the database, the ciphertext is in the storage service, and neither half
is usable without the other. The procedure, the volume names and why a file-level copy of a
running storage engine is not a backup are in
[Back up the database AND the document storage](#back-up-the-database-and-the-document-storage).

That is the operator's answer, and it is not available to somebody who merely _uses_ an instance
someone else runs. Theirs is **Full Backup**, above, and, for readable copies, **Download all** (or
**Download selected**) on the Documents page: one ZIP archive of plain decrypted files on their own
device, verified on the way out, owing nothing to the server afterwards. Neither is a substitute
for the operator's backup — it is a copy of what one account can see at one moment, and it lands
where that browser puts downloads (or where its save dialog was pointed) rather than anywhere the
account controls — but it does mean
no user of a shared deployment is stuck inside it.

### Experience

- **Progressive Web App** — installable, with offline read access from an encrypted IndexedDB
  cache and automatic re-sync when connectivity returns.
- **Accessible by construction** — focus traps, `aria-activedescendant` roving focus in menus,
  live regions, and correct ARIA roles on virtualized lists (`react-window` above 50 items).
  Every page has one `main` landmark and one `h1` (a loading screen has only the `main`), headings
  never skip a level, and the `a11y` gate fails on any axe finding above minor (moderate, serious,
  critical, or one axe gives no impact) in the forty-one views it scans.
- **Keyboard-first** — `Ctrl`+`L` lock, `Ctrl`+`N` new item, `Ctrl`+`K` search, `Ctrl`+`↑`/`↓`
  reorder folders (`Cmd` on macOS).
- **Auto-lock on a wall-clock deadline** — the vault locks when your configured idle timeout has
  actually elapsed, measured against the clock rather than against a timer. Browsers throttle timers
  in background tabs and stop them entirely while a machine sleeps, so a timer alone can only fire
  late: come back from an hour's sleep and the vault re-checks the deadline immediately instead of
  waiting out the remainder. The one exception is a full backup or a full restore you started:
  while it runs in a visible tab and keeps making progress, the idle timeout waits for it, and it
  runs again one timeout after the job's last progress (a hidden tab, a lost connection or a
  stalled transfer never holds the vault open). Locking as soon as the tab is hidden is available as a separate,
  opt-in setting with its own delay — off by default, because the timeout you configured should be
  the one that governs.
- **Clipboard hygiene** — a single shared deadline erases copied secrets from the OS clipboard, on
  that deadline, on lock and on sign-out. Switching tabs or minimising deliberately does **not**
  erase it: that is how you go somewhere to paste. If the browser refuses the erase while the
  window is in the background, it is retried the moment the window can write again rather than
  being abandoned.
- **Degrades honestly** — one corrupt item never breaks the list. It is flagged, a banner offers
  a re-sync, and the item stays deletable instead of crashing the page.

### Updates and release notes

- **The version you run, where you can see it.** The sidebar shows the version the server runs.
  It opens **What's new**, and **Settings, About H-Vault** has the version, the full release
  history (searchable, and filterable by kind of change) and a link to each release on GitHub.
  The version reaches the browser only after sign-in, through `GET /api/v1/releases/status`: no
  unauthenticated response and no public script carries it.
- **What's new, once, after each update.** The first time you sign in after the server is
  updated, H-Vault shows what changed in plain words, with every release you missed marked
  "New for you" and older releases below. Closing it records that you read it, on the server, so
  it does not open again on another device. A new account starts caught up, so it is never shown
  history it did not live through. You can turn the automatic opening off; the notes then stay
  one click away, and a dot on the version tells you something is unread.
- **Told when a newer release exists.** Twice a day the server asks the GitHub API for the newest
  published release of H-Vault (a fixed request: no user data, not even the running version).
  When one is newer, the server's administrators see a notice with the update steps, the version
  in the sidebar says "New release", the server logs it, and, when `UPDATE_NOTIFY_EMAILS` and email
  are configured, each administrator is emailed once per release. "You are up to date" is only
  said after a successful check within the last 72 hours; otherwise H-Vault says it could not
  check. `UPDATE_CHECK_ENABLED=false` turns the check off.
- **The update prompt names the version.** When the server moves to a new version while a tab is
  open, the tab fetches the new build at once and its prompt says which version is ready.

---

## Security architecture

### The key hierarchy

Everything below the dashed line is derived on your device and never crosses it.

```mermaid
flowchart TD
    subgraph client["YOUR DEVICE — the only place plaintext exists"]
        MP["Master password"]
        EM["Email<br/>(used as the KDF salt)"]
        MP --> KDF["PBKDF2-SHA256<br/>600,000 iterations → 512 bits"]
        EM --> KDF
        KDF --> MEK["Master Encryption Key<br/>first 256 bits"]
        KDF --> AM["Auth material<br/>last 256 bits"]
        AM --> AH["Auth hash<br/>PBKDF2, 1 iteration"]
        VK["Vault Key<br/>random 256-bit"]
        MEK -->|"AES-256-GCM wraps"| EVK["Encrypted vault key"]
        VK --> EVK
        VK -->|"AES-256-GCM<br/>unique IV per field,<br/>bound to its entry"| CT["Encrypted items,<br/>names and folders"]
    end

    subgraph server["THE SERVER — only ever sees ciphertext"]
        BH["bcrypt hash<br/>of the auth hash"]
        SEVK["Encrypted vault key<br/>+ IV + auth tag"]
        SCT["Encrypted items<br/>+ IV + auth tag"]
    end

    AH -->|"sent over TLS"| BH
    EVK --> SEVK
    CT --> SCT

    classDef secret fill:#f3e8ff,stroke:#7c3aed,color:#111
    classDef opaque fill:#e5e7eb,stroke:#6b7280,color:#111
    class MP,EM,MEK,AM,VK secret
    class BH,SEVK,SCT opaque
```

The server can verify you know your password (it bcrypts the auth hash) and hand back your
encrypted vault key — but it cannot unwrap that key, because the MEK that wraps it is derived
from a password it never receives. The browser holds the MEK as a non-extractable key, and it
always derives it with its own iteration count, never one the server supplies, so a server cannot
talk it into a weaker derivation.

**Row binding.** Every vault field (an item's name, its data, each password-history entry, and a
folder's name) is sealed with AES-GCM additional data naming the field and the entry's id, and for
an item's data its type as well, so ciphertext a server moves to another entry or another field
fails to decrypt instead of showing the wrong secret. A new entry's id is derived on both sides
from a nonce the browser sends, so it can be bound before it exists. **Re-seal Entries** in
Settings rewrites older entries in this format under the key you already have. What the binding
cannot stop, a server putting back an older value of the same field or deleting an entry, is set
out in [SECURITY.md](SECURITY.md).

**Why the email is the salt.** The client must derive the _same_ MEK on every device before it
has spoken to the server, so the salt has to be something it already knows. A per-user random
salt would have to be fetched first — and an endpoint that returns a salt for an email is an
account-enumeration oracle. This is the standard trade-off for browser-based zero-knowledge
vaults; the iteration count is what carries the cost of an offline attack.

### Backup encryption

A backup carries a copy of your vault key under a second, independent password. Whoever holds the
file can read what is not encrypted in it, such as tags, entry types and dates, but not the names
and contents of your entries. Those are as safe as the weaker of your two passwords: both can be
guessed at offline (see [SECURITY.md](SECURITY.md)).

```mermaid
flowchart LR
    BP["Backup password"] --> BEK["PBKDF2-SHA256<br/>600,000 iterations"]
    SALT["Random salt<br/>16 bytes"] --> BEK
    BEK --> BEKK["Backup Encryption Key"]
    BWK["Backup Wrapping Key<br/>random 256-bit"] --> WRAP["AES-256-GCM"]
    BEKK --> WRAP
    WRAP --> OUT["Encrypted BWK + IV + tag + salt<br/>stored on the server, opaque without the password"]

    classDef secret fill:#f3e8ff,stroke:#7c3aed,color:#111
    class BP,BEKK,BWK secret
```

The backup file also carries an HMAC-SHA256 signature computed under a key separated from the
BWK by HKDF, so tampering is detected at restore time rather than discovered later. Restore
offers that signature to **your account's own** wrapping key first, and to the copy carried
inside the file only after your own key has disagreed. A file this account cannot authenticate —
one carrying no signature, or one only the file's own copy of the key accepts, which is what a
backup from another account looks like — is restored only after you confirm it explicitly.

A download is signed only once the browser has checked that the file carries the vault key your
session holds and was made under the backup password you entered; otherwise nothing is saved.

**A restore tries every key it has on each entry.** A backup can hold entries sealed under two
vault keys, for example after a password reset. Each entry and folder is opened with the first
key that fits: the vault key sealed under your master key, then the copy sealed under the backup
password, then the key your session holds. What was not already under your current key is sealed
again under it before it is sent, and what no key opens is left out and counted. Entries
from before a reset that are still in your account, unreadable, are left as they are by **Skip**
(except one in the trash that the backup holds too: a restore brings it back). Recover them with
**Unreadable Entries** in Settings, or restore with **Overwrite**, which puts every matching entry back to the
backup's version, newer changes included. The documents of a full backup are opened with one key
only, the first of those the file provides. After a password reset the copy under the backup password
can still be the earlier key, and a full backup made then restores its documents only to the same
account while its master password stays the same. Before you make one, recover the entries under
**Unreadable Entries**, then use **Change Backup Password**.

**A copy of the vault key, and what it is for after a password reset.** Setting up backup
encryption also stores a copy of the vault key sealed under the BWK. A master password reset
replaces the vault key (the old one is sealed under a master key nobody can derive any more) and
keeps every entry, so the entries sealed before it stay stored, hidden and counted against your
storage, and that copy, untouched by the reset, is the earlier key. **Unreadable Entries** in
Settings finds them (the vault banner's **Review** link opens it): it proves the key your session
holds is the account's, judges every entry in the browser, and then either **recovers** them with
your backup password (it opens the copy, re-seals under your current key only what that copy
opens, and leaves every other entry exactly as it is) or **deletes** them for good once you enter
your master password. A key rotation given the backup password recovers what the copy opens as
well; one without it stops and asks first. The server cannot forge that copy (it never has the
backup password), only hand back an older one.

**A key rotation removes the copy of the key it replaces**, in the same write that stores the new
key, and with your backup password the browser then saves a copy of the new one. If it could not,
or you gave no backup password, Settings says so: use **Change Backup Password** on the Backup page
(the same password may be entered again). Until then your backups restore to this account only.

**A backup is not delivered when its keys change while it is being made**: a download is refused, or
cut off when it has already begun, and a mailed backup is not sent. The backup history shows a mailed
backup or a cut-off download as failed. While a key rotation is
running or was left unfinished, a backup is refused with what to do about it. Entries that were
already unreadable are backed up as they are.

### Document encryption

A document is not encrypted under the vault key directly. Each one gets its own key, and the
vault key only ever **wraps** it — which is what makes a rotation 32 bytes per document instead of
a re-upload of every file.

```mermaid
flowchart TD
    subgraph client["YOUR DEVICE"]
        VK["Vault Key"]
        ID["Document id<br/>(assigned before the first byte is sealed)"]
        DEK["Document key<br/>random 256-bit"]
        VK --> HK["HKDF-SHA256<br/>info binds the document id"]
        ID --> HK
        HK --> WK["Wrapping key"]
        WK -->|"AES-256-GCM wraps"| WDEK["Wrapped document key"]
        DEK --> WDEK
        SALT["Stream salt<br/>random 32 bytes"] --> HK2["HKDF-SHA256"]
        DEK --> HK2
        ID --> HK2
        HK2 --> SK["Segment key"]
        HK2 --> MK["Metadata key"]
        SK -->|"AES-256-GCM<br/>nonce = prefix + index + last-flag"| SEG["Sealed 8 MiB segments"]
        MK -->|"AES-256-GCM<br/>fresh IV on every seal"| META["Sealed metadata:<br/>name · original name · type · tags · note · SHA-256"]
    end

    subgraph server["THE SERVER"]
        SW["Wrapped document key<br/>+ IV + auth tag"]
        SM["Sealed metadata blob"]
        SF["Framing: salt, nonce prefix,<br/>chunk size, chunk count, byte counts"]
        SO["Ciphertext object<br/>in the storage service"]
    end

    WDEK --> SW
    META --> SM
    SEG --> SO
    SALT --> SF

    classDef secret fill:#f3e8ff,stroke:#7c3aed,color:#111
    classDef opaque fill:#e5e7eb,stroke:#6b7280,color:#111
    class VK,DEK,WK,SK,MK secret
    class SW,SM,SO opaque
```

Four properties follow from putting the segment's **position** and an **end-of-file flag** inside
its nonce, and the document id inside every key derivation. A hostile server cannot reorder
segments, cannot truncate the file, cannot substitute a segment from another document, and cannot
swap the framing parameters it stores in plaintext — every one of those makes the decryption fail
rather than producing plausible bytes. The framing is stored twice on purpose: once in the columns
the server needs for range arithmetic, and once inside the authenticated metadata blob. **A client
must compare the two and refuse on a mismatch**, which is what turns a plaintext copy the server
could edit into one it cannot.

Content is immutable after upload — a segment is never rewritten, so a nonce is never reused under
a segment key — and replacing bytes means a new document. A resumed upload re-reads the file, and
ends unless every slice is byte-identical (by SHA-256) to the one first read at its position. Renaming or retagging re-seals only the
metadata blob, under a freshly generated IV each time, and carries the original name forward
unchanged.

### Cryptographic parameters

| Parameter                 | Value                                                                                                                                            |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| Key derivation            | PBKDF2-SHA256, **600,000 iterations** (a registration below 500,000 is rejected)                                                                 |
| Master-key salt           | The account email — see the note above                                                                                                           |
| Backup-key salt           | 16 random bytes                                                                                                                                  |
| Encryption                | AES-256-GCM                                                                                                                                      |
| Key size                  | 256 bits                                                                                                                                         |
| IV                        | 12 bytes, freshly random for **every** field                                                                                                     |
| Authentication tag        | 16 bytes                                                                                                                                         |
| Field binding             | AES-GCM additional data naming the field and the entry's id (and an item's type), so ciphertext moved to another entry or field fails to decrypt |
| Server-side password hash | bcrypt, 12 rounds (configurable, 4–31)                                                                                                           |
| File encryption tool      | Argon2id (32 MiB, t=3, p=1) wrapping a random per-file key                                                                                       |
| Document key              | Random 256-bit per document, wrapped under HKDF-SHA256(vault key, info bound to the document id)                                                 |
| Document segment          | AES-256-GCM over 8,388,592 bytes of plaintext, sealing to exactly 8 MiB; nonce = 7 random bytes ‖ big-endian segment index ‖ last-segment flag   |

### Honest strength metering

The generator's output is uniform-random, so its strength is reported as **exact
information-theoretic entropy** — `length × log₂(charset)`, or `words × 11` for a passphrase —
against five bands anchored on NIST SP 800-131A's 112-bit minimum. Crack times are quoted as an
average case against a single high-end GPU and computed entirely in log space, so they never
overflow to "infinity" for a long password.

zxcvbn — which saturates its score at roughly 33 bits and assumes a human chose the password — is
used only where it is actually the right tool: for the **human-chosen** master password, and for
the stored passwords the vault-health check grades.

> A default 5-word passphrase honestly reads **55 bits — "Weak"** here. Most generators would
> paint it green.

---

## Tech stack

<table>
<tr><td valign="top" width="33%">

**Backend**

- Node.js 24 · TypeScript 7 (strict)
- Express 5
- MongoDB 7+ · Mongoose 9
- Passport JWT (access + refresh rotation)
- Zod 4 validation
- Helmet · CSRF · `express-rate-limit`<br/>(first-party MongoDB store) · hppx · bcryptjs
- Nodemailer · node-cron
- `@hiprax/crypto` · `@hiprax/logger` · `@hiprax/errors`

</td><td valign="top" width="33%">

**Frontend**

- React 19 · Vite 8 (Rolldown)
- TypeScript 7 (strict)
- Zustand 5 (auth · vault · ui · documents)
- React Router 8, lazy-loaded
- Tailwind CSS 4 · shadcn/ui-inspired
- React Hook Form + Zod
- **Web Crypto API** — PBKDF2, AES-256-GCM, HMAC
- `@hiprax/crypto` + hash-wasm (Argon2id)
- vite-plugin-pwa · IndexedDB offline cache

</td><td valign="top" width="33%">

**Shared**

- Zod schemas for every request,<br/>response and decrypted payload
- TypeScript types for every model
- Crypto parameters and limits<br/>as single-source constants
- Built **first** — both other<br/>packages depend on it

</td></tr>
</table>

---

## Quick start

**Prerequisites:** Node.js **24+** (pinned in `.nvmrc`) and Docker (for MongoDB).

```bash
git clone https://github.com/Hiprax/h-vault.git
cd h-vault
npm install

cp .env.example .env
# Set JWT_ACCESS_SECRET, JWT_REFRESH_SECRET and SESSION_SECRET — 32+ chars each, all different:
#   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"

docker compose -f docker-compose.dev.yml up -d hvault-db   # MongoDB only
npm run build:shared                                        # shared must be built first
npm run dev
```

|                    |                                  |
| ------------------ | -------------------------------- |
| Frontend           | <http://localhost:5173>          |
| API                | <http://localhost:5000/api/v1>   |
| API docs (Swagger) | <http://localhost:5000/api/docs> |

> **Prefer not to run Node on the host?** Drop the service name — `docker compose -f
docker-compose.dev.yml up -d` — and the same file also starts a hot-reload **app** container
> serving those two ports, so you skip `npm run dev` entirely. Start only one of the two: the
> container publishes 5173 and 5000, so running both collides on the ports.

---

## Docker deployment (recommended)

The stack is **self-contained**: the API, the SPA, MongoDB, the S3-compatible object storage the
document store writes ciphertext to, and the Nginx that fronts them all live inside it. It
publishes exactly **one** host port, bound to loopback, and your machine's own system Nginx
terminates TLS and proxies to it.

```mermaid
flowchart TD
    NET["Internet"] -->|":443 TLS"| SYS["System Nginx<br/>on the host"]
    SYS -->|"127.0.0.1:8080 — the stack's ONLY published port"| NGX

    subgraph stack["docker compose stack"]
        direction TB
        NGX["hvault-nginx<br/>SPA assets · routes /api"]
        APP["hvault-app<br/>Express API + SPA shell"]
        BOOT["hvault-bootstrap<br/>one-shot: MongoDB indexes"]
        DB["hvault-db<br/>MongoDB, single-node rs0"]
        S3["hvault-s3<br/>object storage: document ciphertext"]

        NGX -->|"edge"| APP
        APP -->|"data"| DB
        APP -->|"data"| S3
        BOOT -->|"data"| DB
        BOOT -.->|"must exit 0 first"| APP
    end

    classDef edge fill:#dbeafe,stroke:#2563eb,color:#111
    classDef data fill:#dcfce7,stroke:#16a34a,color:#111
    class NGX,APP edge
    class DB,BOOT,S3 data
```

`data` is an **internal** network: no published port, and no route to the internet. Nginx is not
on it at all, and no other machine can reach the database or the object storage, or be reached by
them. **The host itself is not kept out.** On an ordinary Docker installation any process on the
host, under any account, can open a connection to a container's address, on an internal network too,
and what stops it there are the credentials that both of them ask for. With
[rootless Docker](https://docs.docker.com/engine/security/rootless/) the host has no route to them.
The other way round, a container on an ordinary installation can reach the services of the host that
listen on all its addresses, or on that network's own, unless the host's firewall stops it.

The storage engine is [Garage](https://garagehq.deuxfleurs.fr) (AGPL-3.0), pinned by digest and
running as a separate container — one static binary, about 6 MiB idle. `docker compose up` brings
it up **already provisioned**: the bucket and the access key are created on first boot from the
values you put in `.env`, so there is no storage step in this guide. Everything it holds is
ciphertext sealed in the browser, so it never sees a filename, a MIME type, a tag, a note or any
content. Its volume is also the **only** place on the server your users' document bytes exist — read
[the backup boundary](#back-up-the-database-and-the-document-storage) before you rely on backups.

### 0. Host prerequisites

Nothing on the host but Docker. MongoDB, the object storage, Node and the routing Nginx all live
**inside** the stack — the only thing you install yourself is the system Nginx that terminates TLS
in front of it (step 3).

- **Docker Engine** with the **Compose plugin ≥ 2.24** (`docker compose version`). The stack uses
  the `env_file` long syntax, which older Compose rejects with a parse error. The **buildx** plugin
  that Docker Engine installs with it (`docker buildx version`) builds the small local database
  image.
- `sudo systemctl enable --now docker`, or the stack does **not** come back after a reboot.
- The host's system Nginx (step 3) plus `sudo ufw allow 80,443/tcp`. Do **not** open the stack's
  port: it is bound to `127.0.0.1` and must stay that way. A Docker port published without a host
  IP is reachable from the whole internet **even behind an active `ufw deny`** — Docker's iptables
  rules are evaluated before `INPUT`.
- A **64-bit CPU that MongoDB 8 supports** (x86 with AVX, or ARMv8.2-A: a Raspberry Pi 5 works, a
  Pi 4 does not), **4 GB of RAM** for everything the stack may use at its limits (**1 GB** is
  enough for a personal or family vault) and about **3 GB of disk** for the images. Nothing is
  compiled on the server: every release publishes ready-built images for 64-bit x86 and 64-bit ARM.
  Building them yourself instead (`--build`) needs about **1 GB of free memory**, RAM plus swap.
  [Running on a small server](#running-on-a-small-server) has the details.

> **Building images on WSL2.** The published images are not affected by any of this: installing them
> compiles nothing. Building **from source** (`--build`) under WSL2 is **untested** on the current base,
> `node:24-alpine3.25`. An earlier base stayed on Alpine 3.23 because `npm` crashed at launch
> (SIGSEGV, so `npm ci` died with exit 139) on Alpine 3.24 under recent WSL2 kernels, and the 3.23
> variant no longer receives Node's security releases. If the build stops that way, use the published images.
> The WSL2 6.18 kernel series also has separate known Node instability; if you meet it, pin the WSL2
> kernel to the 6.6 LTS series via `%UserProfile%\.wslconfig` (`[wsl2]` `kernel=<path to a 6.6 microsoft-standard
bzImage>`), then `wsl --shutdown`. Do not pick a kernel from 6.19.0 to 7.0.13: MongoDB 8
> needs a workaround there, which this stack sets (see the MongoDB row in [Troubleshooting](#troubleshooting)).

### 1. Configure

Check out the latest release, so the compose file and the images it runs belong to the same one:

```bash
git clone https://github.com/Hiprax/h-vault.git
cd h-vault
git checkout "$(git describe --tags --abbrev=0)"   # the newest release tag
```

One `.env` at the repo root configures every package. Compose hands it to the app container
wholesale, so there is no per-package env file to maintain. The one-shot that builds the indexes
gets only the seven settings it reads (the database URI, the two pool sizes, the three retention
settings and the mode), never the whole file.

```bash
cp .env.example .env
chmod 600 .env          # it holds every secret the deployment has
```

At minimum:

| Variable                                                                 | Notes                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `JWT_ACCESS_SECRET`, `JWT_REFRESH_SECRET`, `SESSION_SECRET`              | 32+ chars, all different. `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `TWO_FACTOR_ENCRYPTION_KEY`                                              | Set it on day one. Unset, 2FA secrets are encrypted under `SESSION_SECRET` — which means rotating `SESSION_SECRET` later breaks 2FA.                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `MONGO_ROOT_PASSWORD`                                                    | Ships **empty**, and the stack refuses to start until you set it. Must be **URL-safe** (it goes into a URI): `openssl rand -hex 32`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `S3_BUCKET`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `S3_RPC_SECRET` | The document store's object storage. All four ship **empty** and the stack refuses to start until you set them, exactly like the database passwords — a placeholder would be a working bucket credential published in this repository. The bucket and the key are created for you on first boot, so the bucket name must be a **valid S3 bucket name** (3–63 characters, lower case; the engine refuses to start otherwise) and the access key id must be **at least 8 characters**. `openssl rand -hex 32` for the two secrets. Leave `S3_ENDPOINT` empty: the stack points the app at its own storage container. |
| `APP_URL`, `CORS_ORIGIN`                                                 | Your public HTTPS URL. The app **refuses to boot** in production with a non-HTTPS `CORS_ORIGIN`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `HVAULT_HTTP_PORT`                                                       | The single loopback port to publish (default `8080`). One per stack if the host runs several.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `TRUST_PROXY_HOPS`                                                       | `2` with the system Nginx in front (the default); `1` if you expose the loopback port directly.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `HVAULT_STACK_NAME`                                                      | Namespaces the Compose project, containers, networks and volumes. Change it **only** for a second stack on the same host.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `HVAULT_EDGE_SUBNET`, `HVAULT_DATA_SUBNET`                               | Only if `172.31.24x` is already taken here. An overlap is fatal: Docker refuses to create the network.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `HVAULT_VERSION`                                                         | The release whose published images the stack pulls, and the tag a source build is given. `.env.example` names the release you checked out; keep the two equal (a test holds the Compose default to `package.json`).                                                                                                                                                                                                                                                                                                                                                                                                |

> **Running two H-Vaults on one host?** Give the second its own `HVAULT_STACK_NAME`,
> `HVAULT_HTTP_PORT` and subnets. The stack name matters most: two stacks sharing it do not fail
> loudly — Compose treats them as the **same project**, so the second `up` recreates the first
> one's containers and adopts its volumes.

### 2. Start

```bash
docker compose pull            # this release's published images: nothing is compiled here
docker compose up -d --wait
```

`pull` downloads `ghcr.io/hiprax/hvault-app`, `hvault-web` and `hvault-bootstrap` for this
release, for 64-bit x86 or ARM, whichever the server is, and the object storage engine. The
database image is built locally from the pinned MongoDB image in a few seconds (it only adds two
scripts; nothing compiles). `pull` stops with an error when a download fails, where `up` alone
would quietly fall back to compiling the images on the server, so run it first. Each image
carries a signed build provenance you can check before you run it; see SECURITY.md, "Release
integrity".

**Rather build from source?** `docker compose up -d --build --wait` builds the same three images
from this checkout instead. It needs about 1 GB of free memory (RAM plus swap) and a few minutes.

`--wait` blocks until every service reports **healthy** and **exits non-zero if any does not** —
that is the gate. A green `docker compose config` proves nothing. Afterwards `docker compose ps`
should show four services `healthy` — `hvault-nginx`, `hvault-app`, `hvault-db` and `hvault-s3` —
and the two one-shots, `hvault-bootstrap` and `hvault-db-init`, `Exited (0)`.

On a first or clean deployment that is the whole story. The one case where `--wait` reports a
failure the stack does not have is **re-running it to recover from an app outage longer than about
75 seconds** — see the `hvault-nginx is unhealthy` row in [Troubleshooting](#troubleshooting).

That is the whole deployment. Indexes are created automatically by the one-shot bootstrap
container before the API is allowed to start, so there is no manual index step. (Production runs
Mongoose with `autoIndex` off, and the indexes are not merely a performance matter: the
`users.email` unique index is what refuses a second account for one address, and the audit-log
and refresh-token TTLs are what bound those collections, together with the
audit log's per-account caps.)

### 3. Put your system Nginx in front

The host's nginx is never hand-written: it is the ecosystem's golden nginx policy (TLS, HSTS,
the security-header floor that yields to helmet's own headers, host-wide rate limits, the ACME
path) rendered for this site. `docker/nginx/` holds that render for the placeholder
`vault.example.com`: `system.docker.example.conf` (the site, with the policy inlined, proxying
to `127.0.0.1:8080`) and the two files a host installs ONCE however many sites it carries
(`00-newapp-http.conf`, the http-context names every site references, and
`000-acme-catchall.conf`, the only `default_server` on :80 and :443, which also serves the ACME
challenge for a name that has no site yet). Replace the domain, then install in this order, as
root, from that directory (host files and the ACME path first, the certificate second, the site
last):

```bash
sed -i 's/vault\.example\.com/your-domain/g' system.docker.example.conf
install -m 644 00-newapp-http.conf    /etc/nginx/conf.d/00-newapp-http.conf
install -m 644 000-acme-catchall.conf /etc/nginx/sites-available/000-acme-catchall
ln -sfn /etc/nginx/sites-available/000-acme-catchall /etc/nginx/sites-enabled/000-acme-catchall
rm -f /etc/nginx/sites-enabled/default        # a second default_server on :80 is [emerg]
mkdir -p /var/www/acme/.well-known/acme-challenge
nginx -t && systemctl reload nginx
certbot certonly --webroot -w /var/www/acme -d your-domain
install -m 644 system.docker.example.conf /etc/nginx/sites-available/your-domain
ln -sfn /etc/nginx/sites-available/your-domain /etc/nginx/sites-enabled/your-domain
nginx -t && systemctl reload nginx
```

On a host provisioned with the ecosystem's `provision.sh`, one command does the same:
`sudo newapp your-domain --proxy 127.0.0.1:8080 --body-size 32M --read-timeout 300s --request-buffering off --gzip off`.
Regenerate the rendered files rather than editing them (`--gzip off` is deliberate: every
response from this stack is dynamic and secret-bearing, and the bundle is already compressed by
the in-container nginx). Running under PM2 instead? Use `system.pm2.example.conf`, rendered the
same way against Express on `127.0.0.1:5000`, after installing `includes/hvault-pm2.conf` (the
bundle's one-year lifetime, from `hvault-pm2.locations.conf`) at
`/etc/nginx/sites-local/hvault-pm2.conf`, and set `TRUST_PROXY=loopback`.

> **Get `TRUST_PROXY_HOPS` right.** Express trusts the last _N_ entries of `X-Forwarded-For`. Too
> high and any client can spoof its own IP by sending the header — defeating the IP-keyed rate
> limits and poisoning the audit log. Too low, and every request is attributed to the proxy. With
> the system Nginx **and** the stack's Nginx there are exactly two proxies, so `2` is correct.

### What the stack does for you

- **One exposed surface.** Only Nginx publishes a port, on `127.0.0.1`. Neither MongoDB nor the
  object storage has a published port; both sit on an internal network with no route to the
  internet, so the storage engine's S3 API — which authenticates with a static key pair and has
  none of the app's rate limiting, CSRF or session handling in front of it — is out of reach of
  other machines, and only the app holds its key pair. Processes on the host itself can still open a
  connection to both, unless Docker runs rootless (see the note under the diagram above).
- **Security headers stay intact.** Nginx serves the content-hashed `/assets/*` straight from disk
  (immutable caching, gzip, `nosniff`), but every **HTML document** is proxied to Express, which
  owns its CSP: helmet's, with a per-request nonce, `X-Frame-Options` and `Referrer-Policy`, for the
  application, and a far stricter one of its own for the isolated document viewer, whose file is
  kept outside every directory either server serves from disk. Express also sends its own
  `Permissions-Policy` (the golden list, but with the camera allowed on this origin for the
  authenticator import's scan; the viewer's document denies it too), because the Nginx header floor
  it replaces denies the camera outright. HSTS belongs to the outer Nginx
  alone.
- **API responses are never compressed.** Gzipping a response that mixes a secret (a CSRF or
  bearer token) with attacker-influenced content is the precondition for a BREACH-style
  compression oracle. The payloads are base64 ciphertext, which barely compresses anyway.
- **Transactions work.** MongoDB runs as a single-node replica set (`rs0`), so vault-key rotation,
  refresh-token rotation and the final step of an account deletion take their atomic paths. (The
  deletion erases an account's bulk in batches first, so its transaction stays small however large
  the account grew.)
- **Hardened by default.** `no-new-privileges` everywhere; all Linux capabilities dropped (MongoDB
  keeps only the five its entrypoint needs to drop to an unprivileged user); read-only root
  filesystems on the app, Nginx, the bootstrap **and** the storage engine; memory, CPU and
  `pids_limit` bounds; log rotation; and healthcheck probes that leak nothing into
  `docker inspect`. The one image the stack does not build — the storage engine — is pinned by
  **digest** as well as by tag, so a moved tag cannot change what runs.
- **Documents cost the vault nothing when storage is unwell.** The app waits for the storage
  container to _start_, never for it to be _healthy_: documents are an optional feature, and a
  storage problem must not be able to hold a password manager's login down. A storage outage
  degrades documents alone, through the boot preflight and per-request errors.

### Running on a small server

Running H-Vault is light; compiling it is the heavy part, and with the published images a server
never compiles anything. Measured on a fresh stack after a sign-in and one saved item, and again
after a quiet minute, the running stack uses about **230 MiB** of memory:

| Service                      | Memory in use | Its limit |
| ---------------------------- | ------------- | --------- |
| `hvault-db` (MongoDB)        | about 120 MiB | 2 GiB     |
| `hvault-app`                 | about 100 MiB | 1 GiB     |
| `hvault-s3` (object storage) | about 5 MiB   | 512 MiB   |
| `hvault-nginx`               | about 5 MiB   | 256 MiB   |

The limits are ceilings, not reservations. All four together are **3.75 GiB**: 2 for the database, 1
for the app, and 0.75 for the storage engine and Nginx. A host with 4 GB of RAM covers that whatever
the stack is doing.

**A smaller server keeps working**, and one with **1 GB of RAM and a little swap** suits a personal
or family vault. What it cannot do is rotate the vault key of a very large vault. A rotation rewrites
every entry in one database transaction, which MongoDB has to hold in its cache, and MongoDB takes
that cache from the memory it finds: 256 MB with 1 GB of memory, 512 MB with 2 GB. Measured with an
account at its limits (10,000 entries, 500 folders, 5,000 documents, a request of just under 30 MB):
with 2 GB the rotation goes through, with 1 GB the database gives it up (a request of 20 MB still went
through there). The app then says so after three attempts, and the vault stays as it was, under the
key it had. Two more limits hold on any server:

- **30 MB for one rotation.** A vault that would need a larger request is refused in the browser,
  before anything is sent, with its size in the message.
- **A vault whose entries carry very many long tags** takes far more room in the database than in the
  request, and can be too much for 2 GB as well. Raise `mem_limit` of `hvault-db` to `3g` in a
  `docker-compose.override.yml`, start the stack again and repeat the rotation.

The images take about 3 GB of disk, most of it MongoDB's own image (1.3 GB) and the index bootstrap
(1 GB), which carries the build toolchain its index script runs with; then add your data.

**The CPU has to suit MongoDB 8**, or the database exits as it starts. From MongoDB's
[production notes for 8.0](https://www.mongodb.com/docs/v8.0/administration/production-notes/):

- **64-bit x86**: an Intel Haswell or newer Core, a Tiger Lake or newer Celeron or Pentium, or an
  AMD Bulldozer or newer. That list is the authority. MongoDB needs AVX among other things, so
  `grep -m1 -o -w avx /proc/cpuinfo` printing nothing rules a machine out, but printing `avx` does
  not rule it in: older Intel CPUs (Sandy Bridge, Ivy Bridge) have AVX and are still below the
  floor. A **virtual machine** must pass AVX through: on Proxmox or KVM choose the
  `host` CPU type (or `x86-64-v3`) rather than a generic default.
- **64-bit ARM**: ARMv8.2-A or newer. A **Raspberry Pi 5 works; a Raspberry Pi 4 or older does
  not.**
- **32-bit systems are not supported**: there are no images for them, and no MongoDB.

**Keep a little swap** (a 1 to 2 GB swap file) on a 1 GB server, as a cushion for the heaviest
things the app does: restoring a large backup and rotating the key of a large vault.
`swapon --show` lists it; a `/dev/zram…` entry is compressed RAM rather than disk, which helps, but
shrinks exactly when memory runs out.

**Building from source on a small server.** If you build anyway (`--build`, or a platform with no
published image), a cold build of all three images needs about **1 GB of free memory** at its
peak (measured at 0.9 GiB; the server and client compiles run one after the other, each with one
type checker). With less RAM it leans on swap and gets slow, and on a slow disk the kernel can
stop it even though swap is still free: the build then ends with `npm error signal SIGKILL` (or
just `Killed`). Making the kernel start swapping earlier gets it through, slowly:

```bash
sysctl vm.swappiness vm.watermark_scale_factor          # note the current values
sudo sysctl vm.swappiness=100 vm.watermark_scale_factor=500
docker compose up -d --build --wait
sudo sysctl vm.swappiness=60 vm.watermark_scale_factor=10   # or the values noted above
```

Put the values back afterwards: these settings exist for the build, and MongoDB itself recommends
a host that swaps as little as possible. Or build on any machine with the same CPU architecture
and copy the images across, in the same release checkout on both sides. The build machine needs a
`.env` too, because Compose resolves the whole file before it builds and refuses one without the
required passwords. Nothing in it reaches the images, so give it throwaway values rather than a
copy of the server's secrets: `cp .env.example .env`, then fill `MONGO_ROOT_PASSWORD`,
`MONGO_APP_PASSWORD` and the four `S3_*` values with anything (`openssl rand -hex 16` will do).

```bash
docker compose build hvault-app hvault-nginx hvault-bootstrap        # on the build machine
docker save ghcr.io/hiprax/hvault-app:<version> ghcr.io/hiprax/hvault-web:<version> \
  ghcr.io/hiprax/hvault-bootstrap:<version> | ssh <server> docker load
```

then `docker compose up -d --wait` on the server, which builds only the database image.

<details>
<summary><b>Updating, rolling back, and backing up your data</b></summary>

#### Update

Save the database and the document storage first (see below). An update cannot always be undone
without them: see [Roll back](#roll-back).

```bash
git fetch --tags
git checkout v<new version>
# set HVAULT_VERSION=<new version> in .env, then:
docker compose pull && docker compose up -d --wait
```

**Settings, About H-Vault** shows these steps with the version filled in whenever a newer release
is published, and the release check can email you about it (see `UPDATE_NOTIFY_EMAILS`). A source
build replaces the last line with `docker compose up -d --build --wait`.

**Running a fork?** These steps, and the update steps the app shows, pull this project's images
from `ghcr.io/hiprax`. A fork that changes the code builds it (`--build`), or publishes its own
images and points the `image:` lines in `docker-compose.yml`, `scripts/ci/lib/images.mjs` and the
attestation steps' `subject-name` in `.github/workflows/release.yml` at its own registry namespace.

**Coming from 0.19.x or earlier?** Those releases built their images locally, under the names
`hvault-app`, `hvault-web`, `hvault-bootstrap` and `hvault-db:8.0`. The stack now runs the
published `ghcr.io/hiprax/...` images and a per-release `hvault-db:8.0-<version>`, so once the
update is up, `docker image rm hvault-app:<old> hvault-web:<old> hvault-bootstrap:<old>
hvault-db:8.0` frees their disk.

The bootstrap re-runs (creating any index a new release added), and Nginx re-resolves the app
through Docker's DNS, so it follows the new container even if its IP changes. There is a **brief
downtime window** while the containers are recreated.

#### Roll back

> **Read this before you go back to a version before 0.24.0: it cannot open every vault.** Since 0.24.0
> a vault key is stored in a form that older versions do not know: for every account created since
> then, and for every account whose vault key was rotated, or whose master password was changed or
> reset, since then. On an older version such a vault does not open, even with the right master
> password. Nothing is lost by that alone. There are two ways out:
>
> - **Update to 0.24.0 or newer again.** Every vault opens as before. If you kept the newer storage engine
>   as described below, 0.24.0 needs it too.
> - **Go back to the database and the document storage, both saved before the update.** Everything saved
>   since is left out. Do this **before** you switch to the older version, because older versions lack the
>   command that ends the restored sessions: with 0.24.0 or newer checked out and named in
>   `HVAULT_VERSION` (switch back to it first if you have already left it), run the block under
>   [Restore](#restore) without the `docker compose up -d --wait` line of its step 4 (under PM2, without
>   the `pm2 start` line). Then switch to the older version, as described below.
>
> Until then, on the older version, **nobody should reset their master password**: a reset gives the
> account a new vault key, and the entries under the old one are lost. And **nobody should abandon an
> interrupted vault key rotation there**, even if that version says that it cannot be finished:
> update again and finish it then. Abandoning it can lose the entries it had already re-encrypted.

> **The document storage does not go back to 0.24.0 or older by itself.** Those versions run Garage 2.3,
> and Garage's developers rule out opening its storage with an older release once 2.5 or newer has
> opened it. Keep the newer engine instead, as shown here: the older version works with it. Do this
> **even if you go back to the document storage saved before the update**, because the restore starts the
> newer engine on it.

To keep the newer storage engine, do this **before** you check out the older version: copy the
`image:` line of `hvault-s3` from `docker-compose.yml` into a file named `docker-compose.override.yml`
beside it, which Compose loads by itself (add it to that file if you already have one). Delete it only
when you run a release **newer than 0.24.0** again: 0.24.0 itself still brings the old engine.

```yaml
services:
  hvault-s3:
    image: dxflrs/garage:<the version and digest you copied>
```

If you run the engine as a non-root user (possible since 0.16.0), copy the `FROM` line of
`docker/garage.Dockerfile` instead. After the checkout and the change to `.env` below, replace the
`FROM` line in that file with it and run `docker compose build hvault-s3` **before** the last line:
without the build, Compose starts the old engine from an image that is still on the host. Before you
check out another version, undo the change with `git checkout -- docker/garage.Dockerfile`; if that
version is 0.24.0 or older, make the change and the build again there.

Releases before 0.10.0 have no document storage and need none of this, until you update from there to
0.10.0 or later, up to 0.24.0: then make the change above first.

Then switch to the older version:

```bash
git checkout v0.20.0           # the release you want back
# set HVAULT_VERSION=0.20.0 in .env, then:
docker compose pull && docker compose up -d --wait
```

Images are tagged with `HVAULT_VERSION`, so the previous release's images are still in the
registry, and usually still on the host, under their own tag, and `docker compose ps` names the
version actually serving. Releases before 0.20.0 published no images: to go back to one of them,
use `docker compose up -d --build --wait` instead. A rollback does **not** roll the database
back.

**Under PM2** there are no images, and `HVAULT_VERSION` means nothing: switching to another version, in
either direction, is `pm2 stop ecosystem.config.cjs`, `git checkout v<version>`, `npm ci`, and then the
block under [PM2](#pm2-production-clustering) from `npm run build` on, which builds that version, copies
the web app and the viewer, creates the indexes and starts it. A checkout alone changes nothing: PM2 goes
on running what was built before. If you are switching back to 0.24.0 or newer only to run the restore
above, stop before the `pm2 start` line.

#### Back up the database AND the document storage

> **Read this before you trust a backup.** The backups H-Vault's server makes — the encrypted
> archive it emails and the one **Download Latest** saves — **do not contain documents**. They are
> not meant to: such a backup is a single JSON document capped at about 25 MiB, and uploaded files
> do not fit in one. What a backup carries instead is a `documentSummary` breadcrumb saying how many
> documents and how many bytes the account held when it was taken, precisely so that a restore can
> say "this account had 43 documents; documents are not part of a backup" rather than looking
> complete. A user can also save a **Full Backup** in their own browser, which does carry their
> documents, but that file is theirs, on their device, and is no operator's backup. An operator who
> takes H-Vault's backups faithfully and never captures the storage volume still has **nothing**
> after losing it. The volume is the server's only copy.

Your data lives in **three** places, and a backup that captures fewer than all three is not a
backup:

| What                | Where                                       | Holds                                                                               |
| ------------------- | ------------------------------------------- | ----------------------------------------------------------------------------------- |
| The vault           | volume `hvault-db-data`                     | Every item, folder, user and — for documents — the **wrapped keys** and the framing |
| Document ciphertext | volumes `hvault-s3-data` + `hvault-s3-meta` | The sealed bytes of every uploaded file, and the storage engine's index of them     |
| The configuration   | the root `.env`                             | `TWO_FACTOR_ENCRYPTION_KEY`, the database and bucket credentials                    |

**Capture them together, or not at all.** A document's key is wrapped and stored in MongoDB while
its bytes sit in the storage engine, so neither half is usable alone: Mongo without the storage
volumes is a list of documents whose files are gone, and the storage volumes without Mongo are
opaque bytes nobody holds a key for. Snapshots taken minutes apart are fine — an uploaded document
is immutable, so a row that arrived after the storage snapshot is the only thing that can be
missing, and that is the failure mode the client already renders as a document whose object is
missing. Snapshots taken **days** apart are not.

The database half is a `mongodump`, taken **with the application stopped**. It reads the collections
at different moments, so a dump of a database in use can hold a vault key from before a change and
items from after it, and those items would not open again. (`--oplog`, which exists for that, cannot
be combined with `--db`.) Paste the block as a whole into **bash**; the site is down until it ends:

```bash
(
  umask 077          # the file is for your account only
  set -o pipefail
  docker compose stop hvault-nginx hvault-app || exit
  docker compose exec -T hvault-db sh -c '
    umask 077 && printf "password: \"%s\"\n" "$MONGO_INITDB_ROOT_PASSWORD" > /tmp/hvault-tools.yml &&
    mongodump --config /tmp/hvault-tools.yml --username "$MONGO_INITDB_ROOT_USERNAME" \
      --authenticationDatabase admin --db hvault --archive
    status=$?; rm -f /tmp/hvault-tools.yml; exit $status' | gzip > "hvault-$(date +%F).gz"
  dumped=$?
  docker compose up -d --wait || exit          # after a failed dump too
  [ "$dumped" -eq 0 ] && echo "Dump finished."
)
```

**Keep the dump only if `Dump finished.` is the last line.** If it is not, put the cause right, make
sure that the site is up again (`docker compose up -d --wait`), and run the block once more: it
replaces the file. Nginx is stopped together with the application on purpose: left running without it,
it turns unhealthy after about a minute, and the `up` at the end would then report a failure.

The block never puts the root password on a command line: the single-quoted script runs inside the
database container, where `printf` (a shell builtin, so no new process) writes it from the
container's own environment into a file only root can read, and `mongodump --config` reads it
from there. A password given to `mongodump` as a command-line flag would sit in the argv of the
host's `docker` client and of `mongodump`, which every account on the host can read
(`/proc/<pid>/cmdline`).

A dump holds every password hash, two-factor secret and session, and the storage archive below every
stored file, so both are written for one account only (`umask 077`). A file that already exists keeps
the permissions it has. Close the ones made by earlier versions of these commands, wherever you keep
them, with `sudo chmod 600 hvault-*.gz hvault-*.tgz`; `sudo` because an archive made on an ordinary
Docker installation belongs to root.

**Under PM2** the same dump is taken with `mongo-tools.yml`, a file that holds one line,
`uri: "<your MONGODB_URI>"`, so that the password is on no command line. Create it with `chmod 600`
and delete it afterwards. Run `pm2 stop ecosystem.config.cjs`, then
`(umask 077; set -o pipefail; mongodump --config mongo-tools.yml --archive | gzip > "hvault-$(date +%F).gz" && echo "Dump finished.")`,
then `pm2 start ecosystem.config.cjs --env production`. If you use object storage, copy the bucket at
the same time.

The storage half is the two volumes, and here the method matters more than the destination:

> **A file-level copy of a running storage engine is not a backup.** `docker cp`, `rsync` or `tar`
> over a live `hvault-s3-meta` reads a database that is being written to, and what comes back can
> be a metadata store that will not open — with nothing to tell you until the day you restore it.
> Either **stop the stack first**, or take a filesystem/block-level **snapshot** (LVM, ZFS, btrfs,
> your hypervisor or your cloud provider's volume snapshot), which is atomic.

Stopped, it is an ordinary archive of both volumes:

```bash
(
  # Compose prefixes every volume with the project name. The $( ) keeps the values of .env
  # out of your terminal, where they would outrank the file at the next update.
  STACK=$(. ./.env; printf %s "${HVAULT_STACK_NAME:-hvault}")
  docker volume inspect "${STACK}_hvault-s3-meta" "${STACK}_hvault-s3-data" > /dev/null || exit
  docker compose stop || exit
  docker run --rm -e ARCHIVE="hvault-storage-$(date +%F).tgz" \
    -v "${STACK}_hvault-s3-meta":/meta:ro \
    -v "${STACK}_hvault-s3-data":/data:ro \
    -v "$PWD":/out alpine \
    sh -c 'umask 077 && tar czf "/out/$ARCHIVE" -C / meta data'
  archived=$?
  docker compose up -d --wait || exit          # after a failed archive too
  [ "$archived" -eq 0 ] && echo "Archive finished."
)
```

Here too, keep the file only if `Archive finished.` is the last line. `no such volume` means that the
stack has another name than the one read from `.env` (`hvault` if there is none): `docker volume ls`
shows the right one.

On an ordinary Docker installation the archive then belongs to root, and nobody else can read it. To
copy it elsewhere under your own account, run `sudo chown "$USER" hvault-storage-<date>.tgz`. With
rootless Docker it is yours already.

To take both halves in one stop, leave out the line with `docker compose up` in the first block and
run the second block straight after it. If either of them fails, the site can be left down: start it
with `docker compose up -d --wait`.

(`docker compose down` does **not** remove the volumes; only `down -v` does, and that is the command
that destroys every uploaded document.)

#### Restore

**Nothing but the database may run while the dump loads.** The storage goes back first, then the
database, then every session is ended, and the application starts only after that. If only one of the
two is lost, read the cases below the block first: the block replaces both.

Go to the directory of `docker-compose.yml`, with the two backup files in it, put their names in, and
paste the block as a whole into **bash**. It stops at the first step that fails, and it reads both
files through before it deletes or loads anything.

```bash
(
  set -eo pipefail
  STORAGE=hvault-storage-2026-07-14.tgz
  DUMP=hvault-2026-07-14.gz
  STACK=$(docker compose ps --all --format '{{.Project}}' hvault-s3)
  : "${STACK:?no containers here: go to the directory of docker-compose.yml, or run docker compose up --no-start}"
  echo "Restoring the stack $STACK"
  gunzip -t "$DUMP"
  docker compose stop

  # 1. The storage volumes. Both are emptied, so no newer file is left among the old.
  docker run --rm -e STORAGE="$STORAGE" \
    -v "${STACK}_hvault-s3-meta":/meta \
    -v "${STACK}_hvault-s3-data":/data \
    -v "$PWD":/in:ro alpine sh -c '
      tar tzf "/in/$STORAGE" > /dev/null &&
      find /meta /data -mindepth 1 -delete &&
      tar xzf "/in/$STORAGE" -C /'

  # 2. The database, alone. `--wait` matters: its health check creates the replica
  #    set, and a restore started earlier meets a server that is not ready.
  docker compose up -d --wait hvault-db
  gunzip -c "$DUMP" | docker compose exec -T hvault-db sh -c '
    umask 077 && printf "password: \"%s\"\n" "$MONGO_INITDB_ROOT_PASSWORD" > /tmp/hvault-tools.yml &&
    mongorestore --config /tmp/hvault-tools.yml --username "$MONGO_INITDB_ROOT_USERNAME" \
      --authenticationDatabase admin --archive --drop
    status=$?; rm -f /tmp/hvault-tools.yml; exit $status'

  # 3. The dump brought back the sessions and trusted devices of its day, those ended
  #    since among them. End them all before the application can serve one.
  docker compose run --rm hvault-app node packages/server/dist/cli/endSessions.js --all

  # 4. Everything else.
  echo "Everything is in place, starting."
  docker compose up -d --wait
  echo "Restore finished."
)
```

If `Restore finished.` is not the last line, a step failed. What to do depends on how far it came:

- **`Everything is in place, starting.` is missing:** put the cause right and run exactly what you ran
  before again, leaving out what you had left out. Do not start the application before that. If step 3
  cannot find `endSessions.js`, `HVAULT_VERSION` in `.env` names a release older than that command:
  check out 0.24.0 or newer and set it to that release. (Under PM2, a missing `end-sessions` script
  means the same: switch to 0.24.0 or newer.) If you are on your way back to an older version, switch
  to it afterwards, as [Roll back](#roll-back) describes.
- **`Everything is in place, starting.` is there:** do **not** run the block again. The application may
  already be in use, and a second run would throw away what was saved and uploaded since. Put the cause
  right and run only `docker compose up -d --wait`.

**Everything else about the accounts is back at the date of the dump too:** the master passwords, the
two-factor settings, the backup recipients, and accounts deleted since. Everybody signs in with the
master password they had on that day. Step 3 signs everybody out, but it cannot know that somebody
has changed a password since because it was no longer a secret. Tell your users the date of the dump,
and that whatever they changed after it has to be changed again. A storage archive from before a
change of the storage key brings the old key back in the same way: delete it again (see "Rotating
secrets").

**A device that has used a newer vault key refuses the restored one, once.** This concerns accounts
whose vault key was rotated, or whose master password was changed or reset, after the date of the dump
and with version 0.24.0 or newer. A browser that has opened such a vault since, and still has its site
data, normally says that the server sent an older vault key than the device has already used. (One that
first saw the account after a password reset may not: it does not know the earlier key.) Its user then
chooses **My server was restored from a backup** on the sign-in or unlock screen and confirms it, once
in each browser. Tell your users to do that **only because you really restored the server**. If nobody
did, the message means that the server shows an old copy of the vault: nobody should confirm it before
you have found out why.

Four cases differ:

- **On a new host**, put `.env` in place and run `docker compose pull && docker compose up --no-start`
  first: it creates the volumes without starting anything.
- **If you took a snapshot** of the storage volumes instead of an archive, stop the stack, roll the
  snapshot back, and leave out step 1.
- **If only the storage is lost**, the database is intact and newer: leave out steps 2 and 3 and the
  `gunzip -t` line, or everything saved since the dump is lost. Documents uploaded after the archive
  stay listed, without their file. If the application has been running on new, empty storage since,
  putting the old one back also deletes what was uploaded to that: have users download it first.
- **If only the database is lost**, the stored files are intact: leave out step 1, which would replace
  them with older ones, and use the newest dump you have. Files uploaded after that dump cannot be
  opened again, because their keys were in the lost database, and the clean-up described below may stop
  because of them. Never use `docker compose down -v` to get an empty database: it deletes the
  documents too.

**Under PM2** the order is the same, and MongoDB, which PM2 does not run, stays up. First run
`pm2 stop ecosystem.config.cjs` and check the dump with `gunzip -t`. Then, if you use object storage,
put it back to the date of the dump, unless only the database was lost or the clean-up has stopped: the
storage is then the good half and stays as it is. (If only the storage was lost, read that case above,
put it back, leave the database alone and run only the `pm2 start` line below.) Then load the dump,
with `mongo-tools.yml` as described under the backup above:

```bash
(
  set -eo pipefail
  DUMP=hvault-2026-07-14.gz
  gunzip -t "$DUMP"
  pm2 stop ecosystem.config.cjs
  gunzip -c "$DUMP" | mongorestore --config mongo-tools.yml --archive --drop
  npm run create-indexes -w packages/server   # the dump may be older than this version
  npm run end-sessions -w packages/server -- --all   # those of the dump's day are back
  echo "Everything is in place, starting."
  pm2 start ecosystem.config.cjs --env production
  echo "Restore finished."
)
```

The two rules above hold here too, and so does what is said there about passwords; the command to
repeat alone is the `pm2 start` line.

> **Never start the application on storage that is NEWER than the database while a newer dump
> exists.** Once an hour it deletes stored files, more than a day old, that no database entry names:
> that is what reclaims the debris of an abandoned upload. A file whose entry is missing because the
> dump is older looks the same, and a deleted file cannot be recovered. The clean-up therefore stops
> itself when it is about to delete such files while the database holds no document at all, or when,
> among the up to 1,000 files of one hourly run, at least three and more than half have no entry
> (a file less than about a day old counts only if it has none; longer, if you raised
> `DOCUMENT_UPLOAD_TTL_HOURS`). **That is a safety net, not a reason to skip the order above.** A dump
> that lacks only a few files, or no more than half of any such run, is not recognised, and those files
> are deleted. That is the usual case when last night's dump goes back into an installation with many
> documents.

**If the clean-up has stopped**, the log says so every hour, at half past: look for
`Document cleanup refused` in `docker compose logs hvault-app` (under PM2 in `logs/`, or with
`pm2 logs hvault --lines 1000`). The clean-up deletes none of those files until you decide. A restart
does not end that, and neither do new uploads.

1. **Find out whether the database and the storage belong together.** Was a dump loaded lately, or a
   volume replaced? Do `MONGODB_URI`, `S3_ENDPOINT` or `S3_BUCKET` point somewhere else than before, or
   does another installation use the same bucket? (A bucket must belong to one installation only:
   otherwise each deletes the files of the other.) **Your own account cannot tell you.** It shows your
   documents only, and the missing ones may belong to another user, or to an account that an older
   database does not know at all.
2. **If the database may be an older one, stop the application now**, and only the application
   (`docker compose stop hvault-nginx hvault-app`, or `pm2 stop ecosystem.config.cjs`), until this is
   settled. Only the hourly clean-up has stopped: the trash is still emptied and accounts that look
   unverified are still removed, each with its files, and an older database can be wrong about both.
3. **If a setting is wrong**, there is no dump to load, but what was saved and uploaded meanwhile is
   only where the wrong setting points. With the application stopped:
   - **`MONGODB_URI`:** the keys of the files uploaded meanwhile are only in the wrong database. Once
     the right one is back, the clean-up deletes those files, because it finds no entry for them. So
     **before you correct the setting, keep both halves** as described in step 4 (`mongo-tools.yml`
     then names the wrong database: delete it afterwards).
   - **`S3_ENDPOINT` or `S3_BUCKET`:** correct the setting, and copy the files uploaded meanwhile from
     the wrong bucket to the right one. If the wrong bucket belongs to another installation, stop that
     one until the files are copied, because it would delete them.
   - **Two installations share a bucket:** stop both and give each a full copy of it, because each
     would go on deleting the files of the other.

   Then start the application (`docker compose up -d --wait`, or
   `pm2 start ecosystem.config.cjs --env production`), ask **every** user whether their documents open,
   and go to step 6.

4. **If an older or incomplete dump was loaded**, load the newest complete one that was taken before
   that. **Leave the storage alone** (under Docker: the block above without step 1): the files that were
   about to be deleted are still there, and an older archive would replace them. Loading it discards
   what users have saved since the older one was loaded. Files uploaded since then lose their keys, and
   the clean-up deletes them later.

   **To keep that state, keep both halves of it first**, because a dump holds the keys but not the
   files. The application stays stopped meanwhile. Under Docker run the two backup blocks above, the dump
   first, and **leave out the line with `docker compose up` in both**, because it would start the
   application; if one of them fails, run it again without starting the application in between. Under
   PM2 dump with
   `(umask 077; set -o pipefail; mongodump --config mongo-tools.yml --archive | gzip > hvault-before-reload.gz && echo "Dump finished.")`
   and copy the bucket to another place. **Give both files new names**, such
   as `hvault-before-reload.gz` and `hvault-storage-before-reload.tgz`, because the commands above name
   their files by the day and would overwrite good ones of today, and check that neither is nearly empty
   (`ls -l`).

   A second installation on another host, restored from the two, opens those documents again, so that
   users can download them there. Under Docker it takes the same `.env`, because the database and the
   storage are its own. Under PM2 it takes the same secrets, but its `MONGODB_URI`, `S3_ENDPOINT` and
   `S3_BUCKET`, and its `mongo-tools.yml`, must name an empty database of its own (with the same
   database name) and the copied bucket, **never the live ones**: loading the dump would replace the
   live database, and its clean-up would delete live files. Either way leave its `SMTP_*` and `GMAIL_*`
   settings out, so that it does not mail old backups to anyone.

   After loading the complete dump here, ask **every** user whether their documents are back.

5. **If nothing was loaded, replaced or moved**, what is left are abandoned uploads. A small
   installation can get here with three of them beside two documents that are more than a day old. **If
   only the storage was put back from an older archive**, they are files of documents deleted since. **If
   the database was lost and no newer dump, snapshot or old host exists**, nobody can open them any more.
   In all three cases nothing is lost with them.
6. With the application running, wait for the next half past and look at the lines after it. If neither
   `Document cleanup refused` nor `Document cleanup job failed` is among them, there is nothing to do.
   The stop is kept in the database, in the collection `document_sweep_state`, so loading a dump can
   change it: one taken while it was set brings it back, one taken by this version while it was not
   removes it (the clean-up then checks again), and one from an older version leaves it as it is.
7. If it still says so, and step 3, 4 or 5 has settled the cause, set
   `DOCUMENT_ORPHAN_SWEEP_FORCE=true` in `.env` and run `docker compose up -d --wait`
   (`pm2 restart ecosystem.config.cjs --env production` under PM2). The clean-up starts over and now
   deletes **every** file without an entry that is more than about a day old, without checking.
8. Leave it on until the log says `the orphan sweep reached the end of the bucket` and tells you to
   remove the setting: one hourly run for each 1,000 files. Then remove it and run the same command
   again. Younger files were left alone, so the clean-up can stop once more when they are old enough; if
   nothing else has changed since, repeat steps 7 and 8.

**The direction matters.** Restoring MongoDB **without** the storage volumes is not corruption and
does not fail loudly: every item and folder comes back, and every document row comes back too,
pointing at objects that no longer exist. The app renders those as documents whose file is missing;
the metadata, the name and the tags are still there, and only the bytes are gone. Restoring the
storage volumes **without** MongoDB leaves objects nobody holds a key for, which is unrecoverable —
the wrapped key is the only way in, and it lives in the database.

Keep a backup of `.env` **with** the data. The vault is decryptable only with each user's master
password, but `TWO_FACTOR_ENCRYPTION_KEY` is what makes the stored 2FA secrets readable, and
`S3_ACCESS_KEY_ID` / `S3_SECRET_ACCESS_KEY` are what let the restored stack open its own bucket. Copy
it again whenever you rotate a secret: with a storage key that has been deleted since, the storage
engine does not start.

</details>

<details>
<summary><b>Rotating secrets</b></summary>

| Secret                                     | Effect of rotating it                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | How                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `JWT_ACCESS_SECRET`, `JWT_REFRESH_SECRET`  | Access tokens already issued stop working at once, and so do links already mailed (verification, password reset, unlock, backup recipient) and open invitations and sign-ins waiting for a second factor. **It signs nobody out:** what keeps a browser signed in is a random value that the database knows by its hash, and no secret signs it, so its next renewal goes through. After a suspected exposure, change both secrets **and** end every session.                                                                                                                        | Edit `.env`, `docker compose up -d --wait`. To end every session: `docker compose exec hvault-app node packages/server/dist/cli/endSessions.js --all`, or `npm run end-sessions -w packages/server -- --all` outside Docker (the `--` before the option is required). `--email someone@example.com` instead of `--all` does it for one account. Trusted devices, recognised browsers and sign-ins waiting for a second factor go too. Run on its own, without new secrets, it leaves access tokens already issued valid until they expire (`JWT_ACCESS_EXPIRY`, 5 minutes by default).                                                                                                                                      |
| `SESSION_SECRET`                           | In-flight CSRF tokens are rejected once (the client re-fetches automatically). **Also the fallback 2FA key** — read the next row first.                                                                                                                                                                                                                                                                                                                                                                                                                                              | Edit `.env`, `docker compose up -d`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `TWO_FACTOR_ENCRYPTION_KEY`                | **Destructive.** It decrypts the stored TOTP secrets. Rotate it and every 2FA user is locked out of their authenticator and must use a one-time backup code.                                                                                                                                                                                                                                                                                                                                                                                                                         | Don't, unless you must. Set a dedicated key on day one so you never have to.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `MONGO_ROOT_PASSWORD`                      | `MONGO_INITDB_ROOT_*` only creates the user on the **first** boot against an empty data dir; changing `.env` later just breaks authentication.                                                                                                                                                                                                                                                                                                                                                                                                                                       | Rotate it inside the database first, with the new value passed by NAME so it is on no command line: `export NEW_ROOT_PASSWORD="$(openssl rand -hex 32)"`, then `docker compose exec -e NEW_ROOT_PASSWORD hvault-db mongosh --quiet --eval 'db.getSiblingDB("admin").auth(process.env.MONGO_INITDB_ROOT_USERNAME, process.env.MONGO_INITDB_ROOT_PASSWORD); db.getSiblingDB("admin").changeUserPassword(process.env.MONGO_INITDB_ROOT_USERNAME, process.env.NEW_ROOT_PASSWORD)'`. Then set `MONGO_ROOT_PASSWORD` in `.env` to the same value (`echo "$NEW_ROOT_PASSWORD"` prints it) and run `docker compose up -d --wait`, which recreates the two services that hold it.                                                    |
| `MONGO_APP_PASSWORD`                       | `hvault-db-init` reconciles the user's **roles** on every `up` but never rewrites an existing password, so changing `.env` alone breaks the app's authentication on the next deploy — the same trap as the root password.                                                                                                                                                                                                                                                                                                                                                            | Rotate inside the database first: `export NEW_APP_PASSWORD="$(openssl rand -hex 32)"`, then `docker compose exec -e NEW_APP_PASSWORD hvault-db mongosh --quiet --eval 'db.getSiblingDB("admin").auth(process.env.MONGO_INITDB_ROOT_USERNAME, process.env.MONGO_INITDB_ROOT_PASSWORD); db.getSiblingDB("hvault").changeUserPassword("hvault_app", process.env.NEW_APP_PASSWORD)'`. Then set `MONGO_APP_PASSWORD` in `.env` to that value (`echo "$NEW_APP_PASSWORD"` prints it) and run `docker compose up -d`.                                                                                                                                                                                                              |
| `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY` | Rotate the two **together**, always. Measured against the pinned engine: changing the **secret alone** makes it exit 1 on the next `up` with `Access key <id> is associated with a secret key different than the one given in GARAGE_DEFAULT_SECRET_KEY` — it refuses to adopt the new secret rather than rewriting the key, and `restart: unless-stopped` turns that into a crash loop. Changing **both** mints a new key that reads and writes the pre-existing bucket. Documents themselves are unaffected either way: they are sealed with keys the storage service never holds. | Edit **both** values in `.env`, `docker compose up -d --wait`, and confirm that `docker compose ps` shows `hvault-s3` healthy and that a document opens. Only then delete the superseded key with `docker compose exec hvault-s3 /garage key delete --yes <old-id>` (without `--yes` nothing is deleted), and check with `docker compose exec hvault-s3 /garage key list` that it is gone. **That is final:** the engine refuses a deleted id for ever, so an older `.env` that names it stops the storage from starting. Do not go back to one; mint a new pair instead. Copy the new `.env` to your backup. A storage archive made before the deletion brings the old key back when it is restored: delete it again then. |
| `S3_RPC_SECRET`                            | The storage engine's cluster RPC secret. Single-node, so nothing else holds it and rotating it is safe.                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | Edit `.env`, `docker compose up -d`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |

</details>

<details>
<summary><b id="troubleshooting">Troubleshooting</b></summary>

| Symptom                                                                                                                      | Cause and fix                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| ---------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| MongoDB crash-loops on a Linux kernel from 6.19.0 to 7.0.13                                                                  | SERVER-121912. MongoDB 8.0 moved TCMalloc to per-CPU caches that violate the rseq ABI as it changed in kernel 6.19, so mongod refuses to start and `restart: unless-stopped` loops forever. Kernel 7.0.14 resolved it (`cat /proc/version_signature` names the real version on Ubuntu, whose kernels report `7.0.0-NN`), and the workaround for the kernels before it ships in the stack — `GLIBC_TUNABLES=glibc.pthread.rseq=1`, set at **every** mongod launch site (both compose files, the server test harness, the E2E harness, the smoke gate and the sandbox gate). If you hit this, something removed it. **Never set it to `0`**, although mongod's startup warning suggests it: that is precisely the value that breaks.                                                                 |
| The image build stops with `npm error signal SIGKILL` (or just `Killed`)                                                     | The kernel's out-of-memory killer stopped the compiler; `sudo dmesg -T \| grep -i 'out of memory'` names it. Use the published images, which compile nothing: `docker compose pull && docker compose up -d --wait`. To build on a small machine anyway, see [Running on a small server](#running-on-a-small-server): it needs about 1 GB of free memory, and when the build is killed although swap is free, making the kernel swap earlier gets it through.                                                                                                                                                                                                                                                                                                                                       |
| `docker compose pull` fails with `denied`, `manifest unknown`, `not found` or a network error                                | Nothing has been changed or started yet. Check that `HVAULT_VERSION` in `.env` names a release that publishes images (0.20.0 or later, written without a `v`) and that the server can reach `ghcr.io`. Releases before 0.20.0 have to be built: `docker compose up -d --build --wait`. Run `pull` before `up` for exactly this reason: on its own, `up` treats a failed download as a reason to compile the images on the server instead.                                                                                                                                                                                                                                                                                                                                                          |
| `docker compose up` fails: "Pool overlaps with other one on this address space"                                              | Another Docker network already owns `172.31.240.0/24` or `172.31.241.0/24`. Set `HVAULT_EDGE_SUBNET` / `HVAULT_DATA_SUBNET` to free blocks, and give each stack its own `HVAULT_HTTP_PORT`. If free blocks keep getting taken, narrow Docker's own auto-allocation range instead — it carves bridges out of `172.17.0.0/12` from the bottom up — by setting `default-address-pools` in `/etc/docker/daemon.json`.                                                                                                                                                                                                                                                                                                                                                                                  |
| `up -d --wait` exits 1 saying `container hvault-nginx is unhealthy`, but the port answers `200`                              | Only after an app outage longer than ~75 s. Nginx's health probe runs **through** the proxy to `/api/v1/health`, so while the app is down nginx fails its five retries and is marked unhealthy; Compose treats an already-unhealthy container as terminal instead of waiting for its next probe. The stack is fine — confirm with `curl -fsS http://127.0.0.1:${HVAULT_HTTP_PORT:-8080}/api/v1/health`, then re-run the command (nginx clears itself on its first good probe, ≤15 s). The deep probe is deliberate: it is what proves the whole single-port path at deploy time.                                                                                                                                                                                                                   |
| Upgrading an **existing** deployment from `mongo:7.0`                                                                        | mongod 8.0 starts on a 7.0 data directory as-is. Then raise the compatibility version once, or 8.0 keeps behaving like 7.0: `docker compose exec hvault-db mongosh --quiet --eval 'db.getSiblingDB("admin").auth(process.env.MONGO_INITDB_ROOT_USERNAME, process.env.MONGO_INITDB_ROOT_PASSWORD); db.adminCommand({setFeatureCompatibilityVersion:"8.0", confirm:true})'`. Take a `mongodump` first — it is not reversible without a restore.                                                                                                                                                                                                                                                                                                                                                      |
| `up -d --wait` exits 1 saying `container hvault-app is unhealthy` on the first start after an upgrade                        | Startup migrations run before the server listens, and on a large database they can outlast the app's health check; `hvault-nginx`, which waits for a healthy app, is then not started. Nothing is wrong and nothing is lost: the migrations keep running (one interrupted part-way carries on at the next start). Wait until `docker compose logs hvault-app` shows `All migrations applied`, then run `docker compose up -d --wait` again, which starts the rest of the stack.                                                                                                                                                                                                                                                                                                                    |
| App exits with code 0 and no log output                                                                                      | Almost always a config error thrown before the app installs its error handling. `docker compose logs hvault-app`, and check `.env` has every required secret.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `MongoParseError` / auth failures on boot                                                                                    | `MONGO_ROOT_PASSWORD` or `MONGO_APP_PASSWORD` contains a character that is URI syntax (`@ : / ? #`). Regenerate it with `openssl rand -hex 32`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Upgrading an existing deployment: `docker compose up` aborts with `S3_BUCKET is required` (or one of the other three `S3_*`) | Expected, and it fails **before** any container is created. The stack now runs an object storage service (`hvault-s3`) for the document store, and it guards its four values the same way it guards the database passwords — a placeholder would be a working bucket credential published in this repository. Add `S3_BUCKET`, `S3_ACCESS_KEY_ID` (8+ characters), `S3_SECRET_ACCESS_KEY` and `S3_RPC_SECRET` to `.env`, leave `S3_ENDPOINT` empty, then `docker compose pull && docker compose up -d --wait` (or `docker compose up -d --build --wait` for a source build). The bucket and key are created on that first `up`; existing data is untouched.                                                                                                                                        |
| `hvault-s3` crash-loops after you change `S3_SECRET_ACCESS_KEY`                                                              | You changed the secret without changing the id. Measured: the engine exits 1 with `Access key <id> is associated with a secret key different than the one given in GARAGE_DEFAULT_SECRET_KEY` rather than adopting the new secret, and `restart: unless-stopped` retries forever. Set a **new `S3_ACCESS_KEY_ID` as well**, `docker compose up -d --wait`, and once the stack is healthy drop the old one with `docker compose exec hvault-s3 /garage key delete --yes <old-id>`, as described under "Rotating secrets". Going back to the previous secret works too, but only until the old key is deleted: the engine refuses a deleted id for ever. Documents are unharmed either way — the bytes are sealed with keys the storage engine never holds.                                          |
| Uploads fail, or the Documents page reports storage unavailable, while the vault works fine                                  | By design the app depends on the storage container having **started**, never on it being **healthy**, so the stack comes up and serves the vault even when storage does not. Check `docker compose ps hvault-s3` and `docker compose logs hvault-s3`. If the deployment is not meant to have documents at all, that is not this stack: leave the feature to a PM2 deployment, which has no storage engine.                                                                                                                                                                                                                                                                                                                                                                                         |
| Upgrading an existing deployment: `docker compose up` aborts with `MONGO_APP_PASSWORD is required`                           | Expected, and it fails **before** any container is created. The app no longer authenticates as database root — it uses a least-privilege `readWrite`-on-`hvault` user that the new one-shot `hvault-db-init` provisions. Add `MONGO_APP_USERNAME` / `MONGO_APP_PASSWORD` (URL-safe, `openssl rand -hex 32`) to `.env`, then `docker compose pull && docker compose up -d --wait` (or `docker compose up -d --build --wait` for a source build). The user is created on that first `up`; existing data is untouched.                                                                                                                                                                                                                                                                                |
| `hvault-db` goes **unhealthy after you change `MONGO_ROOT_PASSWORD`**                                                        | `MONGO_INITDB_ROOT_*` only creates the user on the first boot against an empty data directory, so changing it later does not rotate the existing user. Rotate the existing user to the new value, signing in with the OLD one, typed at a prompt so it is on no command line: `read -rs OLD_ROOT_PASSWORD && export OLD_ROOT_PASSWORD`, then `docker compose exec -e OLD_ROOT_PASSWORD hvault-db mongosh --quiet --eval 'db.getSiblingDB("admin").auth(process.env.MONGO_INITDB_ROOT_USERNAME, process.env.OLD_ROOT_PASSWORD); db.getSiblingDB("admin").changeUserPassword(process.env.MONGO_INITDB_ROOT_USERNAME, process.env.MONGO_INITDB_ROOT_PASSWORD)'` (the container already holds the new value from `.env`; this assumes the user name is unchanged), then `docker compose up -d --wait`. |
| App boots in dev but the container exits complaining about `CORS_ORIGIN`                                                     | Compose forces `NODE_ENV=production`, where a non-HTTPS `CORS_ORIGIN` is a hard boot failure by design. Set `CORS_ORIGIN` and `APP_URL` to your real `https://` URL — that value is valid for local `npm run dev` too, since the Vite dev server proxies `/api` same-origin.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |

</details>

### PM2 (production clustering)

```bash
chmod 600 .env
npm run build
cp -r packages/client/dist/.        packages/server/public/          # the SPA
cp -r packages/client/dist-sandbox/. packages/server/sandbox-document/ # the isolated viewer
npm run create-indexes -w packages/server   # nothing does this for you here
pm2 start ecosystem.config.cjs --env production
```

`chmod 600` is there because `.env` holds every secret of the installation: run it as the account that
runs PM2, which is the only one that has to read the file.

The build compiles on the host, so it needs about 1 GB of free memory, RAM plus swap (every compile
runs one type checker, which keeps the peak there); a small server is better served by the Docker
deployment's published images, which compile nothing.

**Give MongoDB a cache of at least 512 MB** (`storage.wiredTiger.engineConfig.cacheSizeGB: 0.5`, or
a machine with 2 GB of memory or more, where that is what it takes by itself). A vault key rotation
is one transaction that has to fit in that cache: with less, everything works except the rotation of
a large vault, which is refused and changes nothing. It also has to be a replica set (one member is
enough) for the rotation to be one transaction at all.

Two workers in cluster mode, each restarted past 768 MB (the limit is per worker, sized for one
worker's full 64 MB breach-range cache plus its ordinary heap), structured logs in `logs/`. Background jobs take
distributed MongoDB locks, so they never double-run across instances. Startup migrations run before
the server listens: upgrading to a version with a new one (the one that bounds the audit log builds
its two new page indexes, then drops the two they replace; the one for the lists builds one index
each over `vault_items` and `documents`) can make that first start take as long
as building an index over your largest collection, and a server that waits longer than 45 seconds
for one index gives up and exits, so a large deployment should run `create-indexes` first. Run `create-indexes` again after every upgrade and after changing a
retention setting (`AUDIT_LOG_RETENTION_DAYS`, `BACKUP_RETENTION_DAYS`, `BREACH_CACHE_TTL_DAYS`):
it builds new indexes (the breach-cache cap reads through one, and its hourly step fails and logs
until it exists) and rebuilds an expiry index whose retention changed. Express serves the SPA
itself in this mode (there is no internal Nginx), so front it with
`docker/nginx/system.pm2.example.conf` (rendered from the ecosystem's golden nginx policy; install
`docker/nginx/includes/hvault-pm2.conf` at `/etc/nginx/sites-local/hvault-pm2.conf` first) and set
`TRUST_PROXY=loopback`: that trusts the proxy by its ADDRESS. Never a bare hop count such as `1`
here, which trusts whatever peer connected, so anyone reaching the port directly would choose the
client address every rate limit and audit entry is keyed on. The server listens on `HOST`,
`127.0.0.1` by default, so only processes on this machine (the local Nginx among them) can reach it; leave it there. A production server
that receives `X-Forwarded-For` from a local address while `TRUST_PROXY` is unset (or `0`) says so once in
its log and on `/api/v1/metrics`.

**Without PM2**, start the built server with `NODE_ENV=production npm start`. The variable is not
optional: without it the server runs in development mode, with every rate limit off and session
cookies without `Secure`/`SameSite=Strict`, and it logs a warning saying so at startup
(`/api/v1/metrics` reports the mode too). The ecosystem file sets it for `--env production`.

**The two copy steps are not optional and nothing else performs them.** The build writes the
application into `packages/client/dist` and the document viewer into
`packages/client/dist-sandbox`, and the server reads them from `packages/server/public` and
`packages/server/sandbox-document`. They are two directories on purpose: the viewer is served with
its own, far stricter policy, and keeping it outside every static root is what stops an alternative
spelling of its URL being answered off disk under the application's policy instead. The Docker image
does both copies for you; here, the server refuses to start until they are done, and says which one
is missing.

**There is no storage engine here**, so the document store is simply **off** unless you point
`S3_ENDPOINT`, `S3_BUCKET`, `S3_ACCESS_KEY_ID` and `S3_SECRET_ACCESS_KEY` at storage of your own —
any S3-compatible service, self-hosted or hosted. All four or none: a partial set is a startup
error in production. Nothing else changes if you leave them empty; the API reports the feature as
unavailable and the app hides it. (`S3_RPC_SECRET` belongs to the Docker stack's storage container
and is not read here at all.) If you do configure storage under PM2, its data is yours to back up,
and the boundary above still holds: documents are not in the backups H-Vault's server makes.

---

## Deployment security checklist

**Secrets**

- [ ] `JWT_ACCESS_SECRET`, `JWT_REFRESH_SECRET`, `SESSION_SECRET` — unique, random, 32+ chars each
- [ ] `TWO_FACTOR_ENCRYPTION_KEY` — set explicitly, so 2FA does not depend on `SESSION_SECRET`
- [ ] `MONGO_ROOT_PASSWORD` — strong, and URL-safe
- [ ] `MONGO_APP_PASSWORD` — strong, and URL-safe (the app authenticates as this user, not as root)
- [ ] `S3_ACCESS_KEY_ID` (8+ chars) and `S3_SECRET_ACCESS_KEY` — strong, and rotated only as a pair
- [ ] `S3_RPC_SECRET` — strong; it is the storage engine's cluster secret, not its bucket key
- [ ] No secret starts with `dev-` (the app refuses to boot in production if one does)
- [ ] `.env` and every copy of it can be read by your account only: `chmod 600 .env`

**Network**

- [ ] TLS terminated by a reverse proxy; HTTPS enforced for all clients
- [ ] The domain has no other hosts you do not trust: one of them can disturb sign-in in a browser that
      visits it, though it gets no access to a vault (SECURITY.md)
- [ ] `CORS_ORIGIN` is your production `https://` origin
- [ ] `TRUST_PROXY_HOPS` equals the real number of proxies in front of the app
- [ ] PM2 / bare metal: `NODE_ENV=production`, `HOST` left at `127.0.0.1`, and `TRUST_PROXY=loopback`
      (never a bare `1`); no startup warning about the mode or an untrusted proxy in the log
- [ ] The stack publishes exactly one port, bound to `127.0.0.1`; MongoDB and the object storage publish none
- [ ] Optional: the object storage engine runs as root inside its container by default (an accepted, bounded
      residual, see SECURITY.md); to run it as a non-root user instead, use the commented
      `docker-compose.override.yml` block under `hvault-s3` in `docker-compose.yml` (`docker/garage.Dockerfile`)
- [ ] Only 80/443 open to the internet; MongoDB's 27017 and the storage API's 3900 unreachable from outside
- [ ] Nobody you do not trust can run programs on the host: without rootless Docker, any of them can
      connect to the database and the object storage, where only the credentials stop it
- [ ] Outbound: the app reaches `api.pwnedpasswords.com` (breach checks), `api.github.com` (the
      release check, twice a day; `UPDATE_CHECK_ENABLED=false` turns it off) and your mail server

**Accounts**

- [ ] `REGISTRATION_MODE` is `invite` or `closed` unless you really mean anyone who can reach the
      server to be able to create an account (`open` is the default, and the log says so at every boot)
- [ ] `REGISTRATION_ALLOWED_DOMAINS` lists your domains, if accounts should only come from them

**Email** — required for verification, password reset, account unlock, backups and backup-recipient
confirmations, security notices and update notices

- [ ] `EMAIL_PROVIDER` set, and either all three SMTP fields or both Gmail fields configured
      (a partial configuration is a startup error in production)

**Database**

- [ ] Indexes exist — automatic in the Docker stack (the bootstrap container), manual under PM2
      via `npm run create-indexes -w packages/server`, because `autoIndex` is off in production
- [ ] A replica set, if you want the transactional paths (the Docker stack gives you one)
- [ ] Database backups scheduled independently of H-Vault's own backup feature
- [ ] **The document storage volumes are backed up too, alongside the database and `.env`.**
      Documents are not in the backups H-Vault's server makes: `hvault-s3-data` is the server's
      only copy of every uploaded file, and its wrapped keys live in MongoDB, so the two are only useful together.
      Snapshot or stop-then-copy — a file-level copy of a running storage engine is not a backup

---

## Configuration

One `.env` at the repo root. Every value is validated by Zod at boot, and the app **fails to
start** rather than run misconfigured.

<details open>
<summary><b>Application variables</b></summary>

| Variable                             | Required | Default                            | Notes                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| ------------------------------------ | -------- | ---------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `JWT_ACCESS_SECRET`                  | **Yes**  | —                                  | Min 32 chars                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `JWT_REFRESH_SECRET`                 | **Yes**  | —                                  | Min 32 chars. Use a different value from the access secret                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `SESSION_SECRET`                     | **Yes**  | —                                  | Min 32 chars. Signs the CSRF token; also the 2FA key fallback                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `PORT`                               | No       | `5000`                             | 1–65535                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `HOST`                               | No       | `127.0.0.1`                        | The address to listen on; an IP address only. `0.0.0.0` or `::` listens on every interface (the containers set `0.0.0.0`; a server behind a proxy on the same machine never needs it)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `NODE_ENV`                           | No       | `development`                      | `development` · `production` · `test`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `HTTP_REQUEST_TIMEOUT_MS`            | No       | `240000`                           | 5000–600000, and must be ≥ `HTTP_HEADERS_TIMEOUT_MS` and `DOCUMENT_PART_BODY_TIMEOUT_MS` or the app will not boot. How long the server will spend RECEIVING one request (never handling one). 240 s is the largest body any route accepts, 30 MB, at 128 KiB/s                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `HTTP_HEADERS_TIMEOUT_MS`            | No       | `60000`                            | 1000–600000, and must be ≤ `HTTP_REQUEST_TIMEOUT_MS` or the app will not boot. The document part route carries its own, much tighter body deadline, `DOCUMENT_PART_BODY_TIMEOUT_MS`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `DOCUMENT_PART_BODY_TIMEOUT_MS`      | No       | `64000`                            | 5000–600000, and must be ≤ `HTTP_REQUEST_TIMEOUT_MS`. How long the server waits for the body of ONE upload piece once that piece holds one of the few upload slots. 64 s is one 8 MiB piece at 128 KiB/s; raise it when users upload several files at once over slow links, since those transfers share one uplink                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `APP_URL`                            | No       | `http://localhost:5000`            | Public base URL used in emailed links. Must be `http://` or `https://`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `APP_NAME`                           | No       | `H-Vault`                          | Used in email subjects and the TOTP issuer                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `MONGODB_URI`                        | No       | `mongodb://localhost:27017/hvault` | Overridden inside the Docker stack                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `JWT_ACCESS_EXPIRY`                  | No       | `5m`                               | Access token lifetime                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `REFRESH_TOKEN_DAYS`                 | No       | `7`                                | Standard refresh-token (session) lifetime, in whole days. 1–90                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `REFRESH_TOKEN_REMEMBER_DAYS`        | No       | `30`                               | "Remember me" session lifetime, in whole days. 1–365, and must be ≥ `REFRESH_TOKEN_DAYS`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `TRUSTED_DEVICE_DAYS`                | No       | `30`                               | How long a device may skip the 2FA step, in whole days. 1–365, and must be ≥ `REFRESH_TOKEN_REMEMBER_DAYS`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `CORS_ORIGIN`                        | No       | `http://localhost:5173`            | **Must be HTTPS in production** or the app will not boot                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `TWO_FACTOR_ENCRYPTION_KEY`          | No       | falls back to `SESSION_SECRET`     | Min 32 chars. An empty assignment is treated as unset                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `BCRYPT_ROUNDS`                      | No       | `12`                               | 4–31                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `EMAIL_PROVIDER`                     | No       | `smtp`                             | `smtp` or `gmail`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `SMTP_HOST` / `USER` / `PASS`        | No       | —                                  | All three together, or none. Partial config is a startup error in production                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `SMTP_PORT`                          | No       | `587`                              | —                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `SMTP_SECURE`                        | No       | auto                               | Auto-detected from the port (`true` for 465)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `SMTP_REQUIRE_TLS`                   | No       | empty                              | Must the connection be encrypted (STARTTLS)? Empty: yes, unless `SMTP_HOST` is a loopback IP address (`127.0.0.1`, `::1`; a name, even `localhost`, is resolved through DNS and is not exempt). `true`: yes, for every relay. `false`: no, ONLY for a plaintext relay you control. A relay that cannot satisfy it gets no mail and is reported at startup                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `SMTP_TLS_CA`                        | No       | —                                  | PEM of the CA that issued the relay certificate, for a private CA: one or more certificates on one double-quoted line with `\n` line breaks (`.env.example` shows a one-line conversion). Setting it REPLACES the public roots for SMTP; unset, the public roots are used. Always verified, TLS 1.2 or later; not used with Gmail                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `SMTP_FROM`                          | No       | —                                  | Unset, the From address is derived: `APP_NAME <GMAIL_USERNAME>` for Gmail, else `APP_NAME <noreply@SMTP_HOST>`, else `APP_NAME <noreply@hvault.local>`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `GMAIL_USERNAME` / `PASSWORD`        | No       | —                                  | Both or neither. Use an [App Password](https://myaccount.google.com/apppasswords)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `BACKUP_MAX_SIZE_MB`                 | No       | `25`                               | 1–100. A restore accepts at most 25 MB, so a larger value is lowered to `25` at startup, with a warning in the log                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `BACKUP_RETENTION_DAYS`              | No       | `30`                               | 1–365                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `EXPORT_MAX_SIZE_MB`                 | No       | `25`                               | 1–100                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `FILE_ENCRYPTION_MAX_SIZE_MB`        | No       | `100`                              | 1–1024. A client-side guardrail advertised via `GET /config` — the file is never uploaded, so it cannot be enforced server-side                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `CUSTOM_FIELDS_LIMIT`                | No       | `30`                               | 1–100. Custom fields an entry may have: the editor stops at it, and every import (H-Vault's own exports too) keeps that many, moves extra text and yes/no fields into the notes and drops extra hidden ones, warning before and after. Entries over it keep theirs. Changing it can make a re-import add a second copy of a cut non-login entry. Advisory, via `GET /config`: the fields are encrypted, so the server cannot count them                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `S3_ENDPOINT`                        | No       | —                                  | S3-compatible endpoint URL, `http://` or `https://`. In production a plain `http://` endpoint is accepted only for a loopback address, an RFC 1918 private address or a single-label host (an in-stack service name); anything else must be `https://`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `S3_REGION`                          | No       | `us-east-1`                        | Matches the bundled storage configuration, so the default works untouched                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `S3_BUCKET`                          | No       | —                                  | The bucket that holds the encrypted documents                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `S3_ACCESS_KEY_ID`                   | No       | —                                  | Min 8 chars (a shorter id is refused by the storage engine itself). All four `S3_*` connection variables together, or none: a partial set is a startup error in production, and a warning that disables the document store in development                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `S3_SECRET_ACCESS_KEY`               | No       | —                                  | Min 16 chars                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `S3_FORCE_PATH_STYLE`                | No       | `true`                             | Path-style addressing (bucket in the URL path). Only the exact value `false` turns it off                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `MAX_DOCUMENT_SIZE_MB`               | No       | `100`                              | 1–1024. Largest single document a client may upload                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `DOCUMENT_STORAGE_QUOTA_MB_PER_USER` | No       | `2048`                             | 1–1048576, and must be ≥ `MAX_DOCUMENT_SIZE_MB` or the app will not boot. Counts stored documents plus the declared size of uploads in flight. The bucket can hold more: an unfinished upload keeps every copy of a piece sent again, about four times its declared size (more if the storage service keeps failing), until it finishes, is cancelled or is cleaned up after it expires. `SECURITY.md` says how much to allow for                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `DOCUMENT_UPLOAD_TTL_HOURS`          | No       | `24`                               | 1–168. How long an unfinished upload is kept before it is abandoned                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `DOCUMENT_ORPHAN_SWEEP_FORCE`        | No       | `false`                            | Leave it out in normal use. Only the exact value `true` turns it on, and the server warns at startup while it is on. The hourly clean-up of stored files that no database entry names stops itself when the database looks like an older one restored under newer files, logs an error every hour and stays stopped, restarts included, until this setting ends it. It then starts over and deletes every such file **without checking**, so if a restore is the cause, load the complete dump **first**, and do not judge by your own account: the missing files may be another user's. Leave it on until the log says that the sweep reached the end of the bucket (one hourly run for each 1,000 files), then remove it. Files less than about a day old (longer with a higher `DOCUMENT_UPLOAD_TTL_HOURS`) are left alone, so the clean-up can stop once more when they are old enough. The check is not perfect. A dump that lacks one or two files, or no more than half of the 1,000 files one run looks at, is not recognised, which is the usual case with a recent dump of an installation that has many documents. With no document in the database at all, abandoned uploads stay until you use this setting; a small installation (two documents and three abandoned uploads, say) is stopped as well, sooner with a short `DOCUMENT_UPLOAD_TTL_HOURS`, and so is a large one when the last run through its files finds three abandoned uploads and at most two documents more than a day old. While it is stopped, abandoned uploads elsewhere wait too. See [Restore](#restore) |
| `DOCUMENT_ALLOWED_EXTENSIONS`        | No       | — (all allowed)                    | Comma-separated extension allowlist, e.g. `pdf,md,png`. Advisory and enforced in the browser only: the server receives ciphertext and cannot see a filename                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `AUDIT_LOG_RETENTION_DAYS`           | No       | `365`                              | 1–3650                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `REGISTRATION_MODE`                  | No       | `open`                             | Who may create an account: `open` (anyone who can reach the server; warned about at every production boot), `invite` (only an address holding an invitation minted for it) or `closed` (registration answers 403). Anything else refuses to boot                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `REGISTRATION_ALLOWED_DOMAINS`       | No       | — (any domain)                     | Comma-separated e-mail domains an address must belong to, matched exactly (a subdomain is a different domain). An address outside the list is answered exactly as a registered one is, and nothing is created or mailed. A filter, not a secret: a sign-in after the registration can tell which domains are listed                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `REGISTRATION_INVITERS`              | No       | (unset)                            | Up to 10 comma-separated account e-mails that may mint invitations in Settings while `REGISTRATION_MODE=invite`, with their master password, at most 10 a day each. The operator's `invite` command needs no listing                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `VAULT_STORAGE_QUOTA_MB_PER_USER`    | No       | `512`                              | 1–1048576. The bytes one account's vault items and folders may occupy, trashed ones included until they are purged. A change that would cross it is refused with 400; deleting, purging and key rotation never are. Documents have their own quota                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `UNVERIFIED_ACCOUNT_TTL_DAYS`        | No       | `7`                                | 1–365. Days an account whose address was never verified is kept; the token cleanup job (every 6 hours) then erases it, unless it owns vault, folder, document or in-progress upload data                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `LOG_DIRECTORY`                      | No       | `<cwd>/logs`                       | Where the rotating log files go. Relative values resolve against the process's working directory; a blank value is treated as unset. No file transports under `NODE_ENV=test`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `LOG_MODULE_FILES`                   | No       | off in production, on elsewhere    | `true` or `false`: whether each module also writes a rotating file of its own beside the one global file. Every file is bounded by count (a new one every 4 MB or day, at most 3 kept: 12 MB for the global file per server process). The Docker stack pins it to `false` in the app, whose log directory is a 64 MB tmpfs; the index bootstrap is given no such key (it loads no logger), and its 16 MB log tmpfs fits the production default                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `BREACH_CACHE_TTL_DAYS`              | No       | `30`                               | 1–365. Freshness window for on-demand HIBP breach-range cache entries. An on-demand entry is deleted after four windows (until then it is the fallback when HIBP is unreachable), and at most 20,000 are kept, oldest removed first; seed-imported entries are exempt from both. Run `create-indexes` after changing it                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `BREACH_SEED_AUTO`                   | No       | `false`                            | When `true`, the refresh cron may fetch missing/stale ranges from HIBP (tens of GB over a full corpus). Off by default                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `BREACH_SEED_REFRESH_CRON`           | No       | —                                  | Cron expression (UTC) for the breach-range refresh job. Unset disables it. Requires `BREACH_SEED_AUTO=true` to fetch                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `HIBP_CACHE_MAX_BYTES`               | No       | `67108864`                         | ≥ 1048576 (1 MiB). Byte ceiling for the in-memory HIBP range cache, per worker process (a real range is ~36 KB); the binding memory bound, alongside the 10,000-entry cap                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `MONGO_MAX_POOL_SIZE`                | No       | `10`                               | 1–100, and must be ≥ the min pool size                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `MONGO_MIN_POOL_SIZE`                | No       | `2`                                | 0–50                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `TRUST_PROXY`                        | No       | `false`                            | `false` · `true` · `1` · a named range · a subnet list · a hop count (0–10). Behind a proxy on the same machine use `loopback`, never a bare `1`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `ENABLE_SWAGGER`                     | No       | `false`                            | Serves **unauthenticated** API docs in production when on. Always on in dev/test                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `METRICS_TOKEN`                      | No       | —                                  | Min 16 chars. Enables `GET /api/v1/metrics`; unset, that endpoint 404s                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `UPDATE_CHECK_ENABLED`               | No       | `true`                             | Whether the server asks the GitHub API, twice a day, for the newest published release ([Updates and release notes](#updates-and-release-notes)). Only `false` turns it off; any value other than `true`, `false` or empty refuses to boot                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `UPDATE_CHECK_REPOSITORY`            | No       | `Hiprax/h-vault`                   | The repository whose releases are read, as `owner/name`; point it at your fork. Only this path is configurable: the host is always `api.github.com`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `UPDATE_NOTIFY_EMAILS`               | No       | (unset)                            | Up to 10 comma-separated account emails that are this server's administrators for release news. Set: only they see update information and the administrator-only release notes, and each is emailed once per newer release (needs email configured). Unset: every signed-in account sees update information and nobody is emailed                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |

</details>

> **Inviting an account (`REGISTRATION_MODE=invite`).** Mint an invitation for one address with
> `npm run invite -w packages/server -- someone@example.com`, or inside the production image with
> `docker compose exec hvault-app node packages/server/dist/cli/invite.js someone@example.com`. It
> prints the invitation link once: hand it over yourself, because H-Vault never mails an invitation.
> The link carries the invitation in its fragment (`/register#invite=…`, which browsers never send
> to a server or write to an access log), works for 7 days, admits that one address, and only once.
> An account listed in `REGISTRATION_INVITERS` can mint one in Settings the same way.

> **Seeding the breach corpus (optional, for offline breach checks).** Password-breach
> lookups fall back to on-demand Have I Been Pwned queries until you pre-seed the full
> Pwned Passwords corpus into the local `pwned_range_cache`. The seed is heavy (tens of GB
> transferred, ~15–25 GB on disk after compression), idempotent and resumable. Run it
> locally with `npm run seed-breaches -w packages/server` (add `-- --concurrency=24`,
> `-- --from=00000 --to=00FFF` for a slice, `-- --force`, or `-- --stale-days=30`). Inside
> the production Docker stack the app image ships **no `npm` and no `tsx`**, so run the
> compiled entry point instead:
>
> ```bash
> docker compose exec hvault-app node packages/server/dist/cli/seedBreaches.js
> ```
>
> Ctrl-C (SIGINT) or SIGTERM stops a run cleanly: downloads in flight finish, what was fetched is
> stored, and the seed's lock is released. Running the same command again continues where it
> stopped, because ranges already stored are skipped. After an interrupted `--force` (or
> `--stale-days=0`), continue with `--stale-days=1` instead, which fetches every range stored more
> than a day ago: the same command would start over, and a plain run would leave the older copies as
> they are. A second Ctrl-C, more than a second after the first, exits at once without cleaning up,
> and the next run can then be refused for up to 24 hours. Send a SIGTERM to the `node` process: sent
> to `npm`, it can end `npm` alone and leave the seed running.
>
> | Exit status    | Meaning                                                                                                                                                |
> | -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
> | `0`            | Every range asked for is stored                                                                                                                        |
> | `1`            | Something went wrong: a bad flag, another run holding the lock, an error, or ranges that failed after their retries (the output says how to fill them) |
> | `130` or `143` | Interrupted by SIGINT or SIGTERM before it was complete. This comes before `1`, so read the output for errors reported along the way                   |
>
> A scheduled refresh of missing/stale ranges is available through `BREACH_SEED_REFRESH_CRON`
> and `BREACH_SEED_AUTO` (see the table above).

<details>
<summary><b>Docker Compose variables</b> — read by Compose, not by the app</summary>

| Variable               | Default           | Notes                                                                                                                                              |
| ---------------------- | ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| `HVAULT_HTTP_PORT`     | `8080`            | The one host port published, always bound to `127.0.0.1`                                                                                           |
| `HVAULT_STACK_NAME`    | `hvault`          | Namespaces the project, containers, networks and volumes                                                                                           |
| `HVAULT_VERSION`       | `0.24.0`          | The release whose published images the stack pulls, and the tag a source build gets. Keep it equal to the checked-out release                      |
| `HVAULT_EDGE_SUBNET`   | `172.31.240.0/24` | Nginx ↔ app, plus the app's egress                                                                                                                 |
| `HVAULT_DATA_SUBNET`   | `172.31.241.0/24` | App ↔ MongoDB and the object storage. Internal: no published port, no route to the internet                                                        |
| `TRUST_PROXY_HOPS`     | `2`               | Becomes the app's `TRUST_PROXY`. Must match reality exactly                                                                                        |
| `MONGO_ROOT_USERNAME`  | `hvault`          | Created on the database's first boot only. Held by `hvault-db` and `hvault-db-init` only                                                           |
| `MONGO_ROOT_PASSWORD`  | — (**required**)  | Ships empty; the stack refuses to start without it. Must be URL-safe                                                                               |
| `MONGO_APP_USERNAME`   | `hvault_app`      | The least-privilege account the app and index bootstrap authenticate as                                                                            |
| `MONGO_APP_PASSWORD`   | — (**required**)  | Ships empty; the stack refuses to start without it. Must be URL-safe                                                                               |
| `S3_BUCKET`            | — (**required**)  | Read by Compose as well as by the app: the storage container CREATES this bucket on first boot. Ships empty; the stack refuses to start without it |
| `S3_ACCESS_KEY_ID`     | — (**required**)  | Likewise: Compose hands it to the storage container, which mints the key. Min 8 characters — the engine rejects a shorter id at boot               |
| `S3_SECRET_ACCESS_KEY` | — (**required**)  | Likewise. Rotate it only together with the id above, or the storage container crash-loops (see "Rotating secrets")                                 |
| `S3_RPC_SECRET`        | — (**required**)  | The storage engine's own cluster RPC secret, read by the storage container and never by the app — the app's `environment:` blanks it back out      |

</details>

---

## API reference

Every endpoint is under `/api/v1` (except the Swagger UI at `/api/docs`). The vault, document, folder, user,
tools, backup (except `POST /backup/recipients/confirm`, which is public and carries its own token)
and releases routes all require a Bearer JWT, as do five `/auth` routes — `lock`, `logout`,
`logout-all`, `invitations` and `verify-unlock`. The rest of `/auth`, plus health, config and the CSRF token, are
public; metrics is gated by a header token rather than a JWT. The **Auth** column below is
authoritative. Every `/api/v1` response the application sends, errors included, carries
`Cache-Control: no-store` and `Pragma: no-cache`, so a compliant cache keeps no copy of it. A
request a browser marks `Sec-Fetch-Site: cross-site` is refused with `403` before any route runs,
whatever it asks for; the application's own requests are same-origin, and a client that sends no
such header (a probe, a scraper, `curl`) is unaffected.

<details open>
<summary><b>Authentication</b> — <code>/api/v1/auth</code></summary>

| Method | Endpoint                    | Auth | Description                                                        |
| ------ | --------------------------- | ---- | ------------------------------------------------------------------ |
| POST   | `/auth/register`            | No   | Create an account with an encrypted vault key                      |
| POST   | `/auth/login`               | No   | Authenticate (optional `rememberMe`); may return a 2FA temp token  |
| POST   | `/auth/login/2fa`           | No   | Complete 2FA with a TOTP or backup code                            |
| POST   | `/auth/refresh`             | No   | Rotate the access token (httpOnly refresh cookie)                  |
| POST   | `/auth/lock`                | Yes  | Lock the vault (records a `vault_lock` audit event)                |
| POST   | `/auth/logout`              | Yes  | Revoke this session                                                |
| POST   | `/auth/logout-all`          | Yes  | Revoke every other session                                         |
| POST   | `/auth/invitations`         | Yes  | Mint an invitation link (invite mode, listed inviters, `authHash`) |
| POST   | `/auth/verify-unlock`       | Yes  | Verify an unlock; answers with the current wrapped vault key       |
| POST   | `/auth/verify-email`        | No   | Verify an email with a token                                       |
| POST   | `/auth/forgot-password`     | No   | Request a password-reset email                                     |
| POST   | `/auth/reset-password`      | No   | Reset the password with a token                                    |
| POST   | `/auth/unlock-account`      | No   | Unlock a locked-out account with a token                           |
| POST   | `/auth/resend-verification` | No   | Resend the verification email                                      |

</details>

<details>
<summary><b>Vault items</b> — <code>/api/v1/vault</code></summary>

| Method | Endpoint                        | Description                                                                                                                                         |
| ------ | ------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| GET    | `/vault/items`                  | List (paginated, max 200; filter by type, folder, favorite or `trash`; sortable)                                                                    |
| GET    | `/vault/items/trash`            | List soft-deleted items (paginated, max 200; newest deletion first by default; sortable)                                                            |
| GET    | `/vault/items/:id`              | Fetch one item                                                                                                                                      |
| POST   | `/vault/items`                  | Create                                                                                                                                              |
| PUT    | `/vault/items/:id`              | Update (encrypted payload, or metadata only)                                                                                                        |
| DELETE | `/vault/items/:id`              | Soft delete                                                                                                                                         |
| DELETE | `/vault/items/:id/permanent`    | Delete permanently from the trash                                                                                                                   |
| POST   | `/vault/items/restore/:id`      | Restore from the trash                                                                                                                              |
| POST   | `/vault/items/bulk-delete`      | Bulk soft delete (max 100)                                                                                                                          |
| POST   | `/vault/items/bulk-move`        | Bulk move to a folder (max 100)                                                                                                                     |
| POST   | `/vault/items/bulk-reencrypt`   | **Vault key rotation** — re-key every item, folder and document at once, and the request must name them all                                         |
| POST   | `/vault/items/purge-unreadable` | Permanently delete the entries no key the account stores opens: master password, the wrapper they were judged under, and each entry's IVs as judged |
| DELETE | `/vault/items/trash/empty`      | Empty the trash                                                                                                                                     |

</details>

<details>
<summary><b>Folders</b> — <code>/api/v1/folders</code></summary>

| Method | Endpoint            | Description                                                    |
| ------ | ------------------- | -------------------------------------------------------------- |
| GET    | `/folders`          | List every folder                                              |
| POST   | `/folders`          | Create (409 when its derived id is already taken)              |
| PUT    | `/folders/:id`      | Update, re-parent — with cycle and depth checks on the subtree |
| DELETE | `/folders/:id`      | Delete, moving or deleting the contents                        |
| PUT    | `/folders/:id/sort` | Reorder                                                        |

</details>

<details>
<summary><b>User</b> — <code>/api/v1/user</code></summary>

| Method | Endpoint                            | Description                                                  |
| ------ | ----------------------------------- | ------------------------------------------------------------ |
| GET    | `/user/profile`                     | Profile, settings and vault storage used                     |
| PUT    | `/user/settings`                    | Update settings                                              |
| PUT    | `/user/notifications`               | Choose security emails (password to turn some off)           |
| PUT    | `/user/change-password`             | Change the master password (re-wraps the vault key)          |
| POST   | `/user/2fa/setup`                   | Begin 2FA setup (returns a QR code)                          |
| POST   | `/user/2fa/verify`                  | Finish 2FA setup (returns backup codes, ends other sessions) |
| DELETE | `/user/2fa`                         | Disable 2FA (password + TOTP, ends other sessions)           |
| POST   | `/user/2fa/regenerate-backup-codes` | Replace every backup code (password required)                |
| GET    | `/user/sessions`                    | List active sessions                                         |
| DELETE | `/user/sessions/:id`                | Revoke a session                                             |
| GET    | `/user/trusted-devices`             | List devices allowed to skip the 2FA step                    |
| DELETE | `/user/trusted-devices/:id`         | Revoke one trusted device (forces 2FA next login)            |
| DELETE | `/user/trusted-devices`             | Revoke every trusted device                                  |
| GET    | `/user/audit-log`                   | Audit log (paginated, filterable)                            |
| DELETE | `/user`                             | Delete the account and all its data                          |

</details>

<details>
<summary><b>Releases</b> — <code>/api/v1/releases</code></summary>

| Method | Endpoint                 | Description                                                                                                                |
| ------ | ------------------------ | -------------------------------------------------------------------------------------------------------------------------- |
| GET    | `/releases/status`       | The running version, this account's unread release notes and its preference, and (for the update audience) what GitHub has |
| GET    | `/releases/notes`        | Every release's notes, newest first; administrator-only items only for the update audience                                 |
| POST   | `/releases/seen`         | Acknowledge the notes up to a version (forward only, never past the running version)                                       |
| POST   | `/releases/update-check` | Check GitHub now (update audience only; at most one request to GitHub every five minutes)                                  |

</details>

<details>
<summary><b>Documents</b> — <code>/api/v1/documents</code></summary>

Available only where object storage is configured; every route answers **503** otherwise, and
`GET /config` says which it is so the app can hide the feature rather than probe for it. Behind the
Docker stack's inner Nginx, any `502`, `503` or `504` from `/api/` (this one, and a part upload's
`503` with `Retry-After`, among them) reaches the client as that Nginx's own JSON `502`, without
`Retry-After`. The app retries an upload piece on any 5xx, so a transfer carries on, and asks once
more, a second later, for a list page answered 502 or 503; anywhere else it shows that Nginx's "the
application is not reachable" in place of the server's own message. A document
is encrypted in the browser before a byte leaves it: the server stores ciphertext, a wrapped key and
sizes, and never sees a filename, a type, a tag or a note.

Because it never sees a filename, the server cannot enforce a file-type restriction either:
`DOCUMENT_ALLOWED_EXTENSIONS` is applied by the browser and **any** type reaches these endpoints.
Treat it as a nudge for your own users, not as a control at the API boundary.

| Method | Endpoint                                   | Description                                                                                                    |
| ------ | ------------------------------------------ | -------------------------------------------------------------------------------------------------------------- |
| GET    | `/documents`                               | Active documents (paginated; filter by folder or favorite, sort by created/updated/favorite)                   |
| GET    | `/documents/trash`                         | Trashed documents (paginated); they still occupy storage until permanently deleted                             |
| GET    | `/documents/usage`                         | Document count and bytes stored, with the per-user quota and per-document size cap                             |
| GET    | `/documents/uploads`                       | Transfers in progress, with the parts already received                                                         |
| POST   | `/documents/uploads`                       | Open a transfer; returns the id the browser encrypts against                                                   |
| GET    | `/documents/uploads/:id`                   | One transfer and its part ledger, so an interrupted upload resumes                                             |
| DELETE | `/documents/uploads/:id`                   | Cancel a transfer and release what the storage engine holds                                                    |
| PUT    | `/documents/uploads/:id/parts/:partNumber` | Store one sealed segment (`application/octet-stream`, `Content-Length` required, `x-hv-part-sha256` verified)  |
| POST   | `/documents/uploads/:id/complete`          | Commit the document; sizes are derived from what the storage engine holds, never from the request              |
| GET    | `/documents/:id`                           | One document row: the wrapped key, the framing and the sealed metadata blob                                    |
| GET    | `/documents/:id/segments/:index`           | One sealed segment as raw bytes (`no-store`); the byte range is computed server-side, never sent by the client |
| PUT    | `/documents/:id`                           | Re-seal the metadata blob, set favorite, move between folders; content and framing are immutable               |
| DELETE | `/documents/:id`                           | Move to the trash; the object stays and the quota is unchanged until it is permanently deleted                 |
| POST   | `/documents/:id/restore`                   | Restore from the trash                                                                                         |
| DELETE | `/documents/:id/permanent`                 | Destroy a trashed document: mark, delete the object, then delete the row that holds its only wrapped key       |
| DELETE | `/documents/trash/empty`                   | Destroy every document that was in the trash when the request arrived                                          |

</details>

<details>
<summary><b>Tools and backup</b> — <code>/api/v1/tools</code>, <code>/api/v1/backup</code></summary>

| Method | Endpoint                             | Description                                                                                           |
| ------ | ------------------------------------ | ----------------------------------------------------------------------------------------------------- |
| POST   | `/tools/check-password-breach`       | HaveIBeenPwned k-anonymity check (5-char hash prefix)                                                 |
| POST   | `/tools/check-password-breach/batch` | Batched HaveIBeenPwned check (many 5-char prefixes)                                                   |
| POST   | `/tools/export`                      | Encrypted JSON export (master password required)                                                      |
| POST   | `/tools/import`                      | Execute already-resolved import operations (see below)                                                |
| POST   | `/backup/setup`                      | Configure backup encryption (master password required)                                                |
| PUT    | `/backup/settings`                   | Schedule and on/off switch (a `backupEmails` field is refused with 400; use `PUT /backup/recipients`) |
| PUT    | `/backup/recipients`                 | Replace the recipients (master password required)                                                     |
| POST   | `/backup/recipients/confirm`         | A recipient confirms its address (public, token)                                                      |
| POST   | `/backup/trigger`                    | Create a backup and email it                                                                          |
| GET    | `/backup/download`                   | Download an encrypted backup file                                                                     |
| GET    | `/backup/history`                    | Backup history (paginated)                                                                            |
| PUT    | `/backup/change-password`            | Change the backup password                                                                            |
| POST   | `/backup/restore`                    | Restore from an encrypted backup                                                                      |

`POST /tools/import` takes `{ format, conflictStrategy, operations: { inserts, updates } }`, plus
an optional `vaultKeyVersion` and an `idNonce` on each insert, and answers
`{ insertedCount, updatedCount, insertedIds }`, the ids in insertion order so the client can
check that each entry landed under the id it was sealed to. The client parses the source (Bitwarden, LastPass,
KeePass, Chrome, Firefox, 1Password, generic CSV, or a native H-Vault export), decides what is a
duplicate against its own decrypted vault, and encrypts every item before the call — so each update
names the id of the item it replaces and **the server matches nothing**. `format` and
`conflictStrategy` are recorded for the audit log only. It answers `400` when the body fails schema
validation or when an update names an item that is unknown, trashed or someone else's, and `409`
while a vault-key rotation or another import for the same account is running, when the client's
vault key is out of date (the body then carries the current `vaultKeyVersion`), when an insert's
derived id is already taken, or when an item an update targeted was changed or removed
mid-request. Nothing is written on any `400`, nor on the rotation, already-running, out-of-date
or id-taken `409`: those are all refused before the first write. The
changed-mid-request `409` is the one exception: on a replica set the whole request rolls back, but
on a standalone MongoDB (the default `MONGODB_URI`) earlier operations in that same request may
already have committed. Re-running is safe under `skip` and `overwrite`, which re-resolve against
the current vault and send only what is left.

</details>

<details>
<summary><b>Public and operational</b></summary>

| Method | Endpoint             | Auth  | Description                                                                                                                                                                                    |
| ------ | -------------------- | ----- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| GET    | `/api/v1/csrf-token` | No    | Fetch a CSRF token for state-changing requests                                                                                                                                                 |
| GET    | `/api/v1/config`     | No    | Public config (the File Encryption guardrail, the document-store limits, the registration mode and the custom-field limit)                                                                     |
| GET    | `/api/v1/health`     | No    | Health check: status and database connectivity, the same fields in every mode (no uptime, no version)                                                                                          |
| GET    | `/api/v1/metrics`    | Token | Server metrics (uptime, memory, database, object storage, deployment mode, proxy-misconfiguration flag, vault storage snapshot) — `x-metrics-token` header; 404s unless `METRICS_TOKEN` is set |
| GET    | `/api/docs`          | No    | Swagger UI (dev/test, or `ENABLE_SWAGGER=true`)                                                                                                                                                |
| GET    | `/api/v1/docs.json`  | No    | The OpenAPI 3.0.3 document                                                                                                                                                                     |

</details>

The `storage` block `/api/v1/metrics` reports is a **boot-time reading, not a live probe**:
one `HeadBucket` runs per worker process once the port is open, and the result is held for
the life of that process. `lastProbeOk: false` therefore keeps reading `false` after a bucket
is repaired until the process restarts, and `lastProbeAt: null` means the probe has not
answered yet rather than that it answered badly. `/api/v1/health` deliberately does not probe
storage at all, so it still answers while storage is down.

### Response format

```jsonc
// Success
{ "success": true, "data": { }, "message": "..." }

// Success, paginated
{ "success": true, "data": [], "pagination": { "page": 1, "limit": 50, "total": 120, "totalPages": 3 } }

// Error — every 4xx and 5xx, from one error middleware
{ "success": false, "message": "Vault item not found", "statusCode": 404, "statusText": "Not Found" }
```

Error responses carry an additional `stack` field outside production. In production, 5xx messages
are replaced with the generic status text, so an internal failure cannot leak its details.

---

## Rate limiting

Twenty-two tiers, all but the two diagnostic ones backed by MongoDB so they hold across a PM2
cluster. IP-keyed limiters collapse an IPv6 address to its `/64` prefix, so rotating the source
address inside one allocation does not buy an attacker a fresh bucket.

Four rules govern where a limiter goes, and all four were learned the hard way:

- **A budget for credential attempts is never shared with session maintenance.** The auth tier counts
  what a person deliberately submits — a password, or a request for an email link. Token refresh and
  vault unlock are what the app does on its own, continuously, and they have their own tiers. Sharing
  one bucket meant a few ordinary lock-and-unlock cycles exhausted the login budget, and the next
  sign-in was refused before it was even tried.
- **No budget ahead of a handler is keyed on something the caller chose.** A header, a cookie, a
  rotating token or a submitted e-mail is chosen by the client, so keying on one lets that client mint
  a fresh bucket per request and never be counted, and keying on a victim's e-mail lets anyone spend
  that victim's budget. There used to be a per-account tier on sign-in, keyed on the submitted e-mail:
  twenty requests naming an address from anywhere refused its owner's correct password on every
  device for the rest of the window, and an over-long "e-mail" became an over-long key. It is gone.
  Guessing one account across many addresses is braked where it can be braked safely, inside the
  sign-in handler after the account is found: the account lockout, which answers every unproven
  sign-in identically and never refuses a browser holding a live device proof for the account (see
  [SECURITY.md](SECURITY.md)). The refresh tier keys on the address alone.
- **A limiter runs before the body it protects is read.** Backup restore and vault-key rotation accept
  up to 30 MB each, and their limiter once sat behind the parser, so a request past the budget was
  refused only after the whole body had been received and parsed. The limiter now runs first, then a
  slot in a small budget of each server process (two at a time, one per account), then the parser.
  Creating or updating an entry, importing, and deleting unreadable entries accept up to 2 MB and work
  the same way, with twelve slots per process and three per account, taken only by a request over
  64 KB: an ordinary save never waits. Every other JSON or form body stops at 64 KB, a compressed one
  is refused, and a body made of an extreme number of values, or with a field named by a number, is refused before
  anything is built from it.
  The route table test reads the real router stack and fails on any body parser that runs ahead of a
  limiter or of its slot, because checking that a limiter is merely present on a route cannot see
  this.
- **A response that reads a whole vault takes a slot.** A backup download, a backup mailed on
  demand and a vault export are admitted two at a time per server process and one per account (a
  second one from the same account is refused with 409, and the scheduled backup queues for the same
  slots), and the download and the export are streamed with an absolute send deadline, so a client
  that stops reading gives its slot back.

| Tier             | Limit         | Window | Applied to                                                                                                                                                                                                                                                                                                                                                                                       |
| ---------------- | ------------- | ------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Auth             | 20 / IP       | 15 min | register, login, 2FA login, forgot-password, resend-verification — credential attempts only                                                                                                                                                                                                                                                                                                      |
| Token verify     | 20 / IP       | 15 min | verify-email, reset-password, unlock-account, 2FA login, backup recipient confirmation                                                                                                                                                                                                                                                                                                           |
| Refresh          | 200 / IP      | 15 min | token refresh — keyed by IP alone (the one identity an unauthenticated caller cannot forge), so it is shared by everyone behind one egress address; sized for ~60 open tabs                                                                                                                                                                                                                      |
| Unlock           | 5 / user      | 5 min  | vault unlock verification                                                                                                                                                                                                                                                                                                                                                                        |
| Password verify  | 10 / user     | 15 min | every re-authentication: change password, 2FA setup/disable/regenerate, delete account, export, vault key rotation, deleting unreadable entries, backup setup/restore/change-password/recipients, security email preferences, invitation minting                                                                                                                                                 |
| Breach check     | 30 / user     | 15 min | HaveIBeenPwned lookups (single prefix)                                                                                                                                                                                                                                                                                                                                                           |
| Breach batch     | 300 / user    | 15 min | batched HaveIBeenPwned lookups — sized to cover a full-vault scan (many prefixes per request) without a partial result                                                                                                                                                                                                                                                                           |
| General auth     | 60 / user     | 1 min  | profile, settings, sessions, trusted devices, audit log, folder list, document list, document trash, document usage, one document's metadata, the transfers in progress and one transfer, backup settings and history, the four release routes, lock, logout, logout-all                                                                                                                         |
| Heavy Ops        | 10 / user     | 15 min | empty trash (vault and documents), bulk delete, bulk move, export, backup trigger, backup download; keyed by account, so two people behind one address never share it                                                                                                                                                                                                                            |
| Import           | 60 / user     | 15 min | vault import — a dedicated, larger budget because a big migration is sent as several encrypted batches                                                                                                                                                                                                                                                                                           |
| Vault item write | 20,000 / user | 15 min | creating, editing, trashing, restoring and permanently deleting a vault item. Derived: two passes over the most items an account may hold, because the app sends one request per item for a bulk tag or a trash purge, and a smaller budget would stop one part-way through                                                                                                                      |
| Folder write     | 1,000 / user  | 15 min | creating, renaming or re-parenting, deleting and re-sorting a folder. Derived the same way: two drags that re-sort every folder an account may hold                                                                                                                                                                                                                                              |
| Document write   | 10,006 / user | 15 min | renaming, retagging or re-noting, favouriting or moving, trashing, restoring and permanently deleting one document. Derived the same way: two passes over the most documents an account can hold, because the app sends one request per document for a bulk action                                                                                                                               |
| Vault list       | 3,100 / user  | 15 min | listing vault items and the trash, one page (up to 200 rows) per request. Derived: the fifty pages the largest vault takes at 200 a page, 62 times over: the app re-reads the whole vault, and the first page of the trash, every time the vault page opens, so this allows one visit to the largest vault every fifteen seconds for the whole window. Not the general tier, which logout shares |
| Vault item read  | 3,100 / user  | 15 min | reading one vault item by its id. The number of the vault list tier in a bucket of its own, so neither can use up the other                                                                                                                                                                                                                                                                      |
| 2FA setup        | 20 / user     | 15 min | confirming the code that finishes 2FA setup                                                                                                                                                                                                                                                                                                                                                      |
| Document upload  | 120 / user    | 15 min | opening, completing and cancelling a document transfer — three requests per document whatever its size                                                                                                                                                                                                                                                                                           |
| Document part    | derived       | 15 min | one sealed segment per request. Sized from the operator's own `MAX_DOCUMENT_SIZE_MB`: parts per document x 3 concurrent transfers x 4 attempts, floored at 120 (156 at the default 100 MB cap). A budget that ignored the concurrency or the retries would refuse a legitimate transfer part-way through                                                                                         |
| Document read    | derived       | 15 min | one segment per request on the way back, at twice the part budget because a document is read more often than it is written (floor 240; 312 at the default cap)                                                                                                                                                                                                                                   |
| CSRF             | 100 / IP      | 15 min | the CSRF token endpoint — every token refresh invalidates the token in every open tab, so re-fetches are routine                                                                                                                                                                                                                                                                                 |
| Health           | 60 / IP       | 1 min  | health and public config — counted **in memory**, per process (see below)                                                                                                                                                                                                                                                                                                                        |
| Metrics          | 60 / IP       | 1 min  | the metrics endpoint — counted **in memory**, per process (see below)                                                                                                                                                                                                                                                                                                                            |

Every tier on an authenticated route keys on the account, not the address: the account id comes
from a verified token, so people sharing an office or household connection never spend each
other's budget, and moving to another address buys nobody a fresh one.

**Breach lookups also spend a fetch budget.** Beyond the two breach tiers above, each breach lookup
that the server's shared range cache cannot answer, and that it therefore fetches from
HaveIBeenPwned, is charged to the account: **10,000 per 15 minutes** (a full check of the largest
vault an account may hold, on an empty cache) and **30,000 per day**. Lookups the cache answers are
free. Past either budget a lookup is answered from a stale cached range when there is one, and
otherwise both breach endpoints answer 429 with a `Retry-After` for that budget
(the `RateLimit-*` headers such a response may also carry describe the request tier, not the
budget); a refused batch is refused whole, and the ranges it fetched first are kept, so the retry
gets them free. It is not one of the tiers: it counts
fetches, not requests, and it applies in development too, because it bounds a shared store and an
outside service rather than throttling requests.

Exceeding a limit returns **429** with a JSON body. Responses carry the IETF standard headers —
`RateLimit-Policy`, `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset`, and `Retry-After`
on a 429.

In front of all of these, the golden host Nginx limits every address to 40 requests a second with a
burst of 40, host-wide, and answers anything past that with its own 429 and `Retry-After: 5`. The
app's bulk actions (tagging, permanent deletion and folder reordering in the vault, and every bulk
action on documents, which send one request per row) therefore keep at most four requests in flight and wait out a 429 that asks for ten seconds or
less by themselves, up to three times, which costs a large action about five seconds for every forty
entries past the first forty; a longer wait is the app's own budget running out, and is reported.
Where many people share one address, render the site with `newapp --burst N` to raise that burst.

> Rate limiters are **pass-through no-ops outside production**, so development and the test suite
> are never throttled. They are exercised against a real MongoDB by a dedicated test suite that
> forces them on.

> The Health and Metrics limiters are the two exceptions to the MongoDB-backed store: they count in
> process memory instead. They guard the endpoints whose whole job is to report on the database, so
> a shared store made them fail on the very outage they exist to describe — the request stalled for
> the driver's full server-selection timeout and then failed closed, turning the intended
> `503 {"database":"disconnected"}` into a generic 500 that both container health probes timed out
> on. In exchange their counters are per process rather than cluster-wide, which is immaterial for
> three endpoints that perform no I/O.

---

## Project structure

```text
h-vault/
├── packages/
│   ├── shared/                  # @hvault/shared — built FIRST, both others depend on it
│   │   └── src/
│   │       ├── constants/       #   Crypto parameters, limits, enums, audit actions
│   │       ├── schemas/         #   Zod: auth, vault, folder, document, user, config, common
│   │       ├── types/           #   TypeScript interfaces for every model + the sandbox protocol
│   │       ├── utils/           #   maskEmail, formatBytes, generateId, deriveRowId
│   │       ├── zod.ts           #   The one Zod every browser schema is built from (no eval probe)
│   │       └── generated/       #   APP_VERSION, injected from package.json at build time
│   │
│   ├── server/                  # @hvault/server
│   │   ├── src/
│   │   │   ├── config/          #   Zod-validated env, Mongo connection, OpenAPI spec
│   │   │   ├── content/         #   releaseNotes: the curated release notes, one entry per release
│   │   │   ├── controllers/     #   auth, vault, folder, document, user, backup, tools, health, config, metrics, releases
│   │   │   ├── middleware/      #   JWT auth, validation, CSRF, rate limiting (+ its Mongo store),
│   │   │   │                    #   body sanitising, upload and 30 MB request admission
│   │   │   ├── models/          #   User, VaultItem, Folder, Document, DocumentUpload,
│   │   │   │                    #   DocumentUploadAbort, RefreshToken, TrustedDevice,
│   │   │   │                    #   AuditLog, BackupLog, JobLock, Migration,
│   │   │   │                    #   PwnedRangeCache, UpdateCheckState,
│   │   │   │                    #   DocumentSweepRefusal, Invitation,
│   │   │   │                    #   Challenge, DeviceProof
│   │   │   ├── routes/          #   Express routers
│   │   │   ├── services/        #   auditService
│   │   │   ├── jobs/            #   backup scheduler, token cleanup, trash purge, document GC, release check,
│   │   │   │                    #   hourly maintenance (audit-log caps, breach-cache cap,
│   │   │   │                    #   vault storage recount, late rows of erased accounts,
│   │   │   │                    #   recipient confirmations)
│   │   │   └── utils/           #   tokens, email, job locks, folder graph, graceful shutdown
│   │   ├── sandbox-document/    #   (build output) the viewer document, copied from client/dist-sandbox
│   │   └── tests/               #   Vitest + Supertest + mongodb-memory-server
│   │
│   └── client/                  # @hvault/client
│       ├── src/
│       │   ├── components/
│       │   │   ├── auth/        #   Login, Register, ForgotPassword, UnlockScreen
│       │   │   ├── documents/   #   DocumentList, DocumentDetail, DocumentSandbox,
│       │   │   │                #   DocumentUploadPanel, DocumentTransfers
│       │   │   ├── folders/     #   FolderRail, shared by /vault and /documents
│       │   │   ├── releases/    #   VersionBadge, WhatsNewDialog, ReleaseHistory, UpdateStatusCard
│       │   │   ├── layout/      #   AppLayout, RailLayout, ProtectedRoute,
│       │   │   │                #   PublicOnlyRoute, ErrorBoundary, OnboardingGuide,
│       │   │   │                #   OnboardingGuideDialog, ReloadPrompt
│       │   │   ├── vault/       #   VaultList, VaultItemForm, VaultItemDetail,
│       │   │   │                #   SearchBar, SavedAddressPicker, PasswordGenerator
│       │   │   ├── tools/       #   FileEncryptPanel, FileDecryptPanel
│       │   │   └── ui/          #   Button, Card, Input, Dialog, Toast, Tabs, Badge…
│       │   ├── sandbox/         #   the isolated viewer: renderers, decode/sniff, format-and-repair, QR scan
│       │   ├── pages/           #   22 route pages, all lazy-loaded
│       │   ├── hooks/           #   useAutoLock, useClipboardGuard, useClipboardCountdown,
│       │   │                    #   useKeyboardShortcuts, useUserSettings,
│       │   │                    #   useConnectionStatus, useFavicon
│       │   ├── stores/          #   Zustand: auth, vault, ui, documents, release + the encrypted storage adapter
│       │   ├── services/
│       │   │   ├── api/         #   Axios client (CSRF, refresh, retry interceptors)
│       │   │   ├── clipboard/   #   clipboardService (copy + erase-deadline state machine)
│       │   │   └── crypto/      #   cryptoService (vault) + fileCryptoService (isolated by design)
│       │   ├── utils/           #   passwordEntropy, deviceFingerprint, favicon
│       │   ├── constants/       #   the 2048-word passphrase list
│       │   └── lib/             #   logger, lazyZxcvbn, vaultSearch, cn
│       ├── dist-sandbox/        #   (build output) the viewer document, outside every static root
│       ├── public/              #   PWA icons and favicons
│       └── tests/               #   Vitest + jsdom
│
├── e2e/                         # Playwright specs + helpers + in-memory Mongo harness
├── tests/harness/               # Shared test harness: seed/shuffle, clock, storage container
├── scripts/ci/                  # THE PIPELINE — local-ci, docker-gate, sast-gate, secret-scan
├── docker/
│   ├── Dockerfile               # One file, four targets: app | web | bootstrap | development
│   ├── mongo.Dockerfile         # MongoDB + the replica-set key file its entrypoint generates
│   ├── garage.Dockerfile        # OPTIONAL: the storage engine as a non-root user (not the default)
│   └── nginx/                   # nginx.conf + internal.conf + snippets/ (in-container); system.*.example.conf + host files (the host's)
├── .github/workflows/release.yml  # The ONLY workflow: tag + publish a Release
├── .husky/                      # pre-commit: secret scan + lint-staged │ pre-push: the full pipeline
├── docker-compose.yml           # Production stack, one loopback port
├── docker-compose.dev.yml       # Development MongoDB + hot-reload app
└── ecosystem.config.cjs         # PM2 cluster config
```

**Build order:** `shared → server` and `shared → client`. The shared package must be built first.

---

## Testing

```bash
npm run test                    # every workspace
npm run test -w packages/server # one workspace
npm run test:e2e                # Playwright
```

| Suite      | Files | What it covers                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| ---------- | ----- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Server** | 282   | Supertest against an in-memory MongoDB: auth, refresh reuse detection, vault and folder CRUD, cycle and depth guards, 2FA, backup/restore atomicity and cross-account restore, import/export, cross-user isolation, concurrent operations, rate limiters, background jobs, CSRF, config validation, and the Docker/pipeline invariants                                                                                                                                                                                                                                           |
| **Client** | 264   | jsdom: crypto round-trips (IV uniqueness, tamper detection), stores, hooks, Axios interceptors, offline cache, accessibility, entropy metering, the import parsers + identity/conflict resolution + client-side import encryption, and the file-encryption tool against the **real** crypto library                                                                                                                                                                                                                                                                              |
| **Shared** | 23    | Schemas, constants, utilities, barrel exports                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| **E2E**    | 32    | Playwright, Chromium over all of it plus a Firefox leg over the clipboard and auto-lock specs: full auth, vault, folder, 2FA, import/export, backup/restore, lock/unlock, a vault key changed in another browser, address-field and file-encryption journeys, plus the encrypted document store — upload, byte-exact download, the format-and-repair review, trash/restore/purge, a quota refusal — the full backup and its restore after a permanent delete, identity phone numbers, the isolated preview frame, and the app shell as the only scroller on every signed-in page |

**Files** counts every test file each suite owns on disk, which is not the same as the number the
command above runs: the server's default Vitest config excludes `tests/resource/**` and
`tests/storage/**`, so `npm run test -w packages/server` collects fewer than the 282 on disk and
those two directories run under their own gates (`test:resource`, `test:storage`). The number of
test _cases_ is a third figure again, and it is ratcheted rather than written down here —
`.testfortress/baseline.json`'s `tests.count` is a floor fed from the JUnit reports, and it only
ever moves up.

**Coverage** is measured with `@vitest/coverage-v8` and enforced as a build gate — a regression
fails the push rather than being quietly absorbed. `server` and `client` must clear **90%** on all
four metrics; `shared` is held to **95%** on statements, functions and lines (90% on branches).

Exclusions are limited to true process entry points (`server.ts`, `main.tsx`) and code with no
runtime behavior of its own (shared's type-only `src/types/**` and its generated `src/generated/**`).
Everything else is measured — the Passport JWT strategy, the rate
limiters, the env config, the Mongo retry logic, the migration runner and the client's whole API
layer. An exclusion list is the easiest way to inflate a coverage number, so it is kept
deliberately small.

---

## The pipeline runs locally

There is **no CI workflow that tests this repository.** Everything a hosted runner would check
runs on your machine, in the `pre-push` hook, before the commits leave it — so a red X can no
longer appear on a push that was already broken when it left your laptop, and no repository
minutes are spent discovering it.

There are three entry points, one per tier, and **tiers are cumulative**: `verify` is a superset of
`verify:fast`, and `verify:full` a superset of both. A gate therefore cannot be quietly demoted out
of the push gate by moving it down a tier.

```bash
npm run verify:fast             # the fast tier (T0) — cheap enough to run constantly
npm run ci                      # T0 + T1 — exactly what pre-push runs
npm run verify:full             # T0 + T1 + T2 — the above plus the release tier
npm run ci -- --list            # what each gate is, its tier, and which CI job it replaces
npm run ci -- --only=lint,test  # a subset, while iterating
npm run ci -- --bail            # stop at the first failure instead of running them all
npm run ci -- --json            # one JSON document describing the run
```

Each tier has a stated time budget on the reference machine:

| Tier   | Entry point           | Budget        | Why that number                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| ------ | --------------------- | ------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **T0** | `npm run verify:fast` | **90 s**      | It is meant to be run without thinking about it, and it fits — on a machine doing nothing else. Measured with the type-check build info warm: on an idle four-core box, **1m 18s**, over five runs spanning a single second. On the same four cores running unrelated work, 1m 19s to 2m 44s over ten. The spread is contention, not the tree — `lint` and `format` are 61 s of the idle 78 s and 1m 42s to 2m 00s of a busy run, more than this whole budget between them, while a COLD `type-check` adds about a minute more. Twelve seconds of headroom is what is left to spend before a gate is added here. |
| **T1** | `npm run ci`          | **12 min**    | Playwright alone is ~10.5 minutes since it gained its second engine, CodeQL is about 5 and the server suite 3.5 to 4.5, and the tier measured 29m 07s on the run that added the Firefox leg (22 to 24 before it). Twelve rather than a rounder ten, because a budget nobody meets is a budget nobody respects — and the gap between the budget and the measurement is what the tier's own summary line prints as OVER on every run.                                                                                                                                                                              |
| **T2** | `npm run verify:full` | **unbounded** | `mutation` re-runs the whole suite once per mutant. Any number written here would be fiction.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |

The budgets are **design budgets, not gates**, and both halves of that are deliberate. They are not
gates because the wall clock of the machine you happen to be on is not a property of this
repository, and failing a push over it would only teach people to reach for `--no-verify`. They are
not decoration either: every run records `budgetSeconds` beside its own `durationMs` in
`summary.json` and prints the comparison, so "T0 is still cheap enough to run constantly" is a
measurement you can check rather than a claim from the day it was written. They live in
`scripts/ci/lib/tiers.mjs`, and `docs-sync.test.ts` fails if this table and that file disagree.

| Gate               | Tier | What it runs                                                                                                                                                                                                                                                                                                                                                                                                                   | Replaces                   |
| ------------------ | ---- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------- |
| `engines`          | T0   | Node satisfies `engines.node`; warns if it is not the `.nvmrc` version                                                                                                                                                                                                                                                                                                                                                         | the CI Node matrix's floor |
| `secrets`          | T0   | Every tracked **and untracked-not-ignored** text file scanned for credential patterns, a short exclusion list (tests and some documents, for example) apart                                                                                                                                                                                                                                                                    | _new_                      |
| `lint`             | T0   | ESLint + `eslint-plugin-security`, `--max-warnings=0`, emitting SARIF                                                                                                                                                                                                                                                                                                                                                          | `ci` job                   |
| `format`           | T0   | `prettier --check .`                                                                                                                                                                                                                                                                                                                                                                                                           | _new_                      |
| `type-check`       | T0   | `tsc --noEmit` across all three packages, **plus their tests and `e2e/`**                                                                                                                                                                                                                                                                                                                                                      | `ci` job                   |
| `integrity`        | T0   | Every marker that weakens a check, against the suppression ledger                                                                                                                                                                                                                                                                                                                                                              | _new_                      |
| `ratchet`          | T0   | The cheap numbers: suppression counts, the scan's own fingerprints, the registered task list                                                                                                                                                                                                                                                                                                                                   | _new_                      |
| `build`            | T1   | `npm run build` (shared → server → client)                                                                                                                                                                                                                                                                                                                                                                                     | `ci` job                   |
| `test`             | T1   | The shared and client Vitest suites + their coverage thresholds                                                                                                                                                                                                                                                                                                                                                                | `ci` job                   |
| `test-integration` | T1   | The server Vitest suite against a real `mongod` + its coverage thresholds                                                                                                                                                                                                                                                                                                                                                      | `ci` job                   |
| `storage`          | T1   | The storage port against the pinned engine in a container: the same contract the double passes, plus what only a real engine can answer                                                                                                                                                                                                                                                                                        | _new_                      |
| `security`         | T1   | The cross-user authorization matrix over the whole route table                                                                                                                                                                                                                                                                                                                                                                 | _new_                      |
| `observability`    | T1   | Log, audit-row and error-body redaction                                                                                                                                                                                                                                                                                                                                                                                        | _new_                      |
| `property`         | T1   | The generated-input invariants, run in two timezones                                                                                                                                                                                                                                                                                                                                                                           | _new_                      |
| `snapshot`         | T1   | The three export formats against their verified goldens, and the export/import round trip                                                                                                                                                                                                                                                                                                                                      | _new_                      |
| `smoke`            | T1   | Boots the **built artifact** in production mode and completes one vault journey against it, then sends it hostile request bodies under production's heap limit                                                                                                                                                                                                                                                                 | _new_                      |
| `audit`            | T1   | `npm audit --audit-level=moderate --omit=dev`                                                                                                                                                                                                                                                                                                                                                                                  | `ci` job                   |
| `osv`              | T1   | `osv-scanner` over **every package in `package-lock.json`**, dev tooling included, against the OSV advisory database: any vulnerability of any severity fails unless a dated, reviewed `VULN-ACCEPT` ledger entry names its exact advisory and version, no `osv-scanner.toml` is honoured, and a scan that read no package is could-not-run (about 2.5 s)                                                                      | _new_                      |
| `licenses`         | T1   | Every production dependency against the committed licence allowlist; any copyleft fails                                                                                                                                                                                                                                                                                                                                        | _new_                      |
| `secrets-full`     | T1   | The text files of the working tree **and of the whole git history** scanned for credential patterns, the same exclusion list apart                                                                                                                                                                                                                                                                                             | _new_                      |
| `gitleaks`         | T1   | gitleaks' provider-specific rule corpus over **every commit in git history**; its only allowlist is `.gitleaksignore`, one commit-pinned fingerprint per line and one ledger entry per fingerprint (about 2.5 s)                                                                                                                                                                                                               | _new_                      |
| `deadcode`         | T1   | `knip` (unused files, exports, types, dependencies) + `jscpd` duplication against a committed ceiling                                                                                                                                                                                                                                                                                                                          | _new_                      |
| `config`           | T1   | `actionlint` on the workflow, `hadolint` on the three Dockerfiles, `spectral` on the generated OpenAPI document                                                                                                                                                                                                                                                                                                                | _new_                      |
| `openapi`          | T1   | `oasdiff` against the committed contract snapshot: a breaking API change fails unless the version's MAJOR component was raised in the same commit                                                                                                                                                                                                                                                                              | _new_                      |
| `e2e`              | T1   | Playwright against an auto-started stack (dev server, in-memory MongoDB, the pinned storage engine in a container): Chromium over every spec, and a second Firefox project over the two whose answers depend on the engine — clipboard hygiene and auto-lock                                                                                                                                                                   | `e2e` job                  |
| `a11y`             | T1   | axe-core over forty-one primary views and modals in the real authenticated DOM, plus the focus behaviours a scanner cannot infer                                                                                                                                                                                                                                                                                               | _new_                      |
| `sandbox`          | T1   | A real browser renders every preview mode and the committed hostile corpus under the **built artifact's** own headers, and the engine refuses nothing but images named by address                                                                                                                                                                                                                                              | _new_                      |
| `docker`           | T1   | Builds all 4 images, `nginx -t`, `docker compose config`, 3 × Trivy scans (fails on new fixable CRITICAL/HIGH; see the baseline below)                                                                                                                                                                                                                                                                                         | `docker-build` job         |
| `bundle`           | T1   | The built client's initial payload and every chunk against a committed size budget, so a deliberately lazy library cannot become a static import                                                                                                                                                                                                                                                                               | _new_                      |
| `fuzz`             | T2   | Arbitrary bytes, the committed hostile corpus and generated documents through all seven import parsers and the restore path, under a wall-clock deadline                                                                                                                                                                                                                                                                       | _new_                      |
| `resource`         | T2   | Volume and memory budgets at the per-user ceilings: streaming backup collection, a full-vault key rotation, a 25 MiB restore, the cleanup sweeps' query plans, a max-size document sent part by part, a full document list walked page by page                                                                                                                                                                                 | _new_                      |
| `deploy`           | T2   | The Compose stack from nothing: every service healthy, one loopback port, a vault item and a document round-tripped through it, every preview rendered by a browser behind its Nginx under the served policy, a restart, an idempotent redeploy, the storage credential trap, no secret on a `mongosh` command line in the database container, an index bootstrap holding no application secret (only its scoped database URI) | _new_                      |
| `upgrade`          | T2   | A vault and a `.env` written by the PREVIOUS release, read by this one: every item still decrypts and parses to what that release parsed it to                                                                                                                                                                                                                                                                                 | _new_                      |
| `recovery`         | T2   | A backup restored into a second, empty database, and a real process SIGKILLed mid-rotation, mid-import, mid-upload, mid-completion and mid-purge                                                                                                                                                                                                                                                                               | _new_                      |
| `dst`              | T2   | The whole suite again in a DST-observing zone, so an assertion that is right only because local time and UTC agree fails here rather than on a user's machine                                                                                                                                                                                                                                                                  | _new_                      |
| `flake`            | T2   | Ten complete runs of every suite in ten different shuffled orders, plus the Playwright suite three times over with retries off                                                                                                                                                                                                                                                                                                 | _new_                      |
| `mutation`         | T2   | The oracle: Stryker mutates every file in the declared scope and the suite must kill the recorded share of them, per leg, overall and per core module                                                                                                                                                                                                                                                                          | _new_                      |
| `mutation-diff`    | T1   | The oracle's cheap half: the mutants on the lines this change touched, from scratch, held to a committed floor; a change owning more than a leg's committed budget is sampled, disclosed and verified                                                                                                                                                                                                                          | _new_                      |
| `sast`             | T1   | CodeQL `security-and-quality` suite, or Semgrep CE / OpenGrep when the CodeQL CLI is absent — the gate names the engine that answered                                                                                                                                                                                                                                                                                          | `sast` job                 |
| `coverage`         | T1   | Each package against its recorded line/branch/function coverage, and 100% of the production lines the change touched                                                                                                                                                                                                                                                                                                           | _new_                      |
| `ratchet-full`     | T1   | Every measured number against `baseline.json`, including coverage denominators and the measured file set                                                                                                                                                                                                                                                                                                                       | _new_                      |

Eight gates sit in **T2** — `fuzz`, `resource`, `upgrade`, `recovery`, `dst`, `deploy`, `flake` and
`mutation` — so they run in `npm run verify:full`, which is started by hand, and not on every push. Each
parking is deliberate rather than a quiet retirement: the fuzz, upgrade, recovery and DST suites all
run inside the ordinary test gates on every push, so only the separately-reported, deadline-bounded
run waits; the deployment drill's fast sibling `smoke` covers the built artifact on every push; and
the volume budgets measure wall-clock time and peak memory while building accounts at the per-user
ceilings, which takes a minute and is only meaningful in a process running nothing else, so measuring
them beside three other workers would turn a budget into a coin toss. The last two are the long ones:
`flake` runs the whole suite ten times plus the Playwright suite three times over, measured at
84 minutes, and `mutation` re-runs it once per mutant, which is hours. One more command sits outside the tiers entirely:

```bash
npm run ci:local                # a temporary worktree at HEAD + `npm ci` + verify:full
```

`ci:local` is the clean room. It distrusts this machine: a `node_modules` carried over from another
platform, a tool cache that no longer matches the pinned version, a file mode inherited from the
checkout. Uncommitted work is not in it — the subject is the commit — and it says so before it starts.

Gates run in the order `npm run ci -- --list` prints (the order they are registered in, not this
table's) and the runner **aggregates**: every selected gate runs and every
failure is reported, rather than the run stopping at the first one. Exit `0` is a pass, `1` means
a gate failed, and `2` means a gate **could not run** — a missing prerequisite, a misconfiguration,
or a gate that passed without writing the report it declares.

Each gate leaves a machine-readable report in `.testfortress/reports/`: JUnit XML from every suite
and from Playwright, Cobertura coverage beside the existing lcov, SARIF from ESLint, JSON from the
secret scan, `summary.json` for the run, and each gate's own transcript. `.testfortress/verify.json`
is the registry the pipeline validates itself against on every run. Nothing there is uploaded
anywhere, and nothing there is committed.

#### Keeping the gates honest

A green run only means something if the definition of green cannot be edited to reach it, so three
things guard the gates themselves.

**`.testfortress/suppressions.json` is the complete, honest list of everything exempt from a gate.**
The `integrity` gate scans every tracked and untracked file for the markers that weaken a check — a
skipped or focused test, a silenced type checker or linter, an inline coverage pragma, a mutation-testing disable comment, a swallowed
error, a retry that hides a race, a `sleep` used as synchronisation — and fails unless each one is
either gone or written down with an owner, a reason, an expiry and the exact rule it excuses. Some
patterns cannot be written down at all: a neutered exit code, a committed test filter, a strictness
downgrade, a tautological assertion or a hook bypass **inside a file that defines a gate** is a
defect, not a debt. Outside gate files the same pattern needs an entry pinned to the exact
occurrence. Documentation is exempt, so this README can describe the patterns it forbids.

**What an entry costs, before you reach for one.** A ledger entry is not a free pass; it is a debt
recorded against four separate limits, and the limits are the point:

- **It expires.** Every entry carries an `expires` date, at most **90 days** out (**30** for a
  type-checker or linter suppression). The day it lapses, `integrity` fails — so an entry buys time,
  never permission. Renewing one means re-arguing it, in writing.
- **It is pinned to one occurrence.** An entry names the exact rule id — never the looser `kind`,
  because several rules share a kind and kind-matching would let one entry excuse every other marker
  in the same file — plus the file and a `symbol` anchor, and covers at most **3** occurrences.
  Move the code and the anchor stops matching, which is a failure, not a silent renewal.
- **The totals only go down.** `suppressions.count` and `suppressions.totalHits` are ratcheted
  fields. Adding an entry today lowers the ceiling you may hold tomorrow: once the count falls it
  cannot rise again without an explicit, reasoned `--accept`. There is a ceiling of **26** on top of
  that, and the sanctioned escape valves (`DEFERRED-ROW`, `EQUIV-MUTANT`, `BASELINE-REDUCTION`,
  `COV-DIFF-EXEMPT`) are exempt from it only so the ceiling cannot block the mechanism that lowers it.
- **Five families cannot be written down at all**, inside a file that defines a gate: a neutered exit
  code, a narrowed gate, a strictness downgrade, a tautological assertion and a swallowed failure.
  Those are defects. Coverage and mutation **scope** is not ledgerable anywhere — it is policed by
  the ratchet's absolute denominators and measured file sets instead.

**`.testfortress/baseline.json` records the current high-water mark of every gated number**, and the
`ratchet` gates compare against it. Each field declares a direction — coverage and test counts may
only rise, warnings and suppressions may only fall — and an unlisted field is a hard error rather
than an unchecked one. A number can be moved only by
`node scripts/ci/ratchet-check.mjs --accept --reason "..."`, which moves each field in its improving
direction only and refuses while anything is failing or unmeasured; there is no flag that worsens a
number. A family the baseline has **never** recorded is a separate act with its own flag —
`--accept --seed <family> --reason "..."` — because that one writes a floor without comparing it to
anything; it refuses a half-present family, refuses any path `meta.fields` still names, and reports
what it wrote under `seeded` rather than as an improvement. The baseline records absolute denominators (`linesTotal`) and the **measured file set**
beside every percentage, because a percentage whose denominator can shrink is not a gate: dropping a
file from coverage raises the number while covering less code. A field that is absent from the
baseline has no gate at all — which is the quieter half of the same mistake, so the baseline's own
sorted field list is pinned too, and deleting a field is itself a regression.

**`npm run verify:selftest` proves every registered gate can still fail.** It copies the working
tree to a temporary directory, plants exactly one defect per registered gate — an explicit `any` for
lint, a false assertion for the test suites, a broken Nginx directive for the container gate, a
dependency with a known advisory for the audit — and requires each gate to return non-zero for a
reason its own report can be shown to attribute to that defect. A gate registered with no
defect-injection case is a hard error naming it. A gate whose prerequisite is missing on this
machine — an absent CodeQL CLI, a stopped Docker daemon — is reported **BLOCKED** and counted on its
own line, never folded into the proven total: the run says how many gates it actually proved, so a
missing tool cannot read as a clean sheet. It is the release tier, not the push gate, because it
runs the whole pipeline once per gate.

**A full run takes 15–30 minutes, plus `mutation-diff`**, which adds seconds for a shared-only
change, several minutes for each server or client leg it has to mutate, and about twenty
minutes on a very large branch (21m 00s over this one's 104 changed files). That is the deliberate trade: time spent before the push
instead of minutes billed after it. Two escape hatches exist:

```bash
HVAULT_SKIP_GATES=docker,e2e git push   # skip named gates for one push
git push --no-verify                    # skip the hook entirely
```

**Two gates need tools the repository cannot ship, and they behave differently on purpose:**

- **Docker** must be running for the `docker` gate. If it is not, the gate reports **COULD NOT RUN**
  (exit 2) — with the command to skip it — rather than pretending it passed. Container hardening is not
  optional here.
- **CodeQL** is optional, and the `sast` gate degrades in stated steps rather than silently. With a
  usable CLI it runs the `security-and-quality` suite. Without one it falls back to Semgrep CE or
  OpenGrep and **says so in its report** — a different engine and rule corpus, explicitly not a
  CodeQL equivalent — and it reports **SKIPPED** only when no analyser is available at all, naming
  each one it looked for. Read the gate's first lines to see which engine answered; a run that
  passed on the fallback has not exercised the CodeQL baseline below. To install the real thing,
  unpack the bundle into `.cache/codeql` (gitignored):

  ```bash
  gh release download -R github/codeql-action <latest-tag> \
    -p 'codeql-bundle-linux64.tar.gz' -D .cache/codeql
  tar -xzf .cache/codeql/codeql-bundle-linux64.tar.gz -C .cache/codeql
  .cache/codeql/codeql/codeql version --format=terse   # probe it before trusting it
  ```

  **Match the asset to the machine** — `linux64`, `osx64` or `win64`. A bundle for another platform
  extracts without complaint and only fails at first use, because the launcher resolves a JRE under
  `tools/<platform>/java` that the archive never contained. Separately, an extraction that dropped
  the execute bit leaves the launcher unrunnable; `chmod +x .cache/codeql/codeql/codeql` fixes that
  one. The gate distinguishes the two and prints the applicable fix rather than a bare exit code.

  CodeQL currently reports 5 accepted error-severity findings, every one of them reviewed:

  - 2 `js/sql-injection` on the audit-log page and its count, whose filter carries the action the
    request asks for. The query flags them because it cannot see that the Zod schema admits only a
    listed action, that the `$`-stripping middleware covers the query string, or that the handler
    copies the action and nothing else into the filter.
  - 1 `js/user-controlled-bypass` on the trusted-device 2FA skip, where the real authorization is
    the server-side hashed-token lookup rather than the cookie's presence.
  - 2 `js/invalid-prototype-value` in `packages/client/tests/fuzz/parsers.fuzz.test.ts`, where the
    fixture writes `{ ['__proto__']: 'name' }`. The query does not distinguish the COMPUTED key
    from the literal one, and the distinction is the whole point of the fixture: a computed
    `['__proto__']` creates an ordinary own data property (`Reflect.ownKeys` returns
    `['__proto__']`) and never reaches the prototype setter. The app reaches that same own key by
    a route worth knowing: the auto-map ASSIGNS (`mapping[header] = ...`), which hits the inherited
    setter and creates nothing, but changing one column's dropdown rebuilds the mapping as
    `{ ...prev, [header]: value }` — a computed key, which does create it. The row side never
    produces it, because `rowsToRecords` assigns too, so the mapping is the one place an own
    `__proto__` can arrive — and it is handled: the cell is read through the lower-keyed record,
    where that name still resolves to `Object.prototype`, and a value that is not a string is
    skipped. Nothing is used as a prototype, so there is no defect to fix — rewriting correct,
    commented test code to satisfy a query that mis-models the computed form would cost more than
    it buys.

  They are recorded in `scripts/ci/codeql-baseline.json`, keyed by content hash, so the gate fails
  only on **new** findings. Refresh it with `npm run ci:sast -- --update-baseline`, and review what
  it adds — the refresh accepts everything currently reported.

- **Trivy** scans the three application images and fails the gate only on findings that have a fix,
  so an unpatched upstream CRITICAL cannot wall off the repository — a gate nobody can satisfy gets
  bypassed, and then it protects nothing. `scripts/ci/trivy-baseline.json` extends that to the case
  where a fix exists for the _library_ but not in anything installable here. **Nothing is currently
  accepted under it**: its `findings` list is empty. It held one entry — a denial-of-service
  advisory against `brace-expansion` inside **npm's own bundled dependency tree** in the
  `hvault-bootstrap` image, which no lockfile or `overrides` entry of this project can reach — and
  that entry named its own removal condition, which has now been met: the bootstrap image stopped
  shipping npm. It runs one script, so it invokes that script directly instead of through a package
  manager, and four advisories in npm's vendored tree went with it. An entry accepts a finding only
  when the CVE, the image, the package **and** the path all match, so the same CVE appearing in this
  project's own dependencies still fails the gate; the file keeps a `history` of what was accepted,
  why, and what retired it.

**Known gap, stated plainly:** the old CI ran the unit tests on a Node 22 + 24 matrix. The local
pipeline runs them on your Node only. The project pins Node 24 everywhere that matters (`.nvmrc`,
`node:24-alpine3.25` in every production image), so the 22 leg was testing a runtime nothing here ships
on, and `engines.node` was tightened to `>=24` to say so honestly.

### Scripts

| Command                        | Description                                                               |
| ------------------------------ | ------------------------------------------------------------------------- |
| `npm run dev`                  | Server + client together, hot-reloading                                   |
| `npm run build`                | Build all packages (shared → server → client)                             |
| `npm run start`                | Start the built server (`NODE_ENV=production npm start` in production)    |
| `npm run test`                 | Every workspace's tests                                                   |
| `npm run test:unit`            | The hermetic suites (shared, client)                                      |
| `npm run test:integration`     | The server suite, against a real `mongod`                                 |
| `npm run test:e2e`             | Playwright E2E tests                                                      |
| `npm run test:sandbox`         | Every preview in a browser under the built app's headers                  |
| `npm run test:mutation:diff`   | Mutants on the lines this change touched, vs its floor                    |
| `npm run lint`                 | ESLint, warnings are errors                                               |
| `npm run type-check`           | Type-check all packages, tests and `e2e/`                                 |
| `npm run format`               | Prettier — write                                                          |
| `npm run format:check`         | Prettier — verify only                                                    |
| `npm run ci`                   | The whole pipeline (what `pre-push` runs)                                 |
| `npm run verify:fast`          | The fast tier only (1m 18s idle, 1m 19s-2m 44s busy)                      |
| `npm run verify:full`          | The whole pipeline plus the release tier                                  |
| `npm run ci:list`              | List the pipeline's gates and their tiers                                 |
| `npm run ci:docker`            | The container gate on its own                                             |
| `npm run ci:sast`              | The static-analysis gate on its own                                       |
| `npm run audit:bundle`         | The client bundle size budgets on their own                               |
| `npm run test:resource`        | The volume and memory budgets on their own                                |
| `npm run test:upgrade`         | The previous release's vault and `.env`, read                             |
| `npm run test:recovery`        | The backup-restore and crash-consistency drills                           |
| `npm run test:dst`             | The whole suite again, in a DST-observing zone                            |
| `npm run test:flake`           | Ten shuffled runs, plus E2E three times over                              |
| `npm run report`               | Collect the gates' warning counts                                         |
| `npm run verify:selftest`      | Prove every registered gate can still fail                                |
| `npm run audit:integrity`      | Markers that weaken a gate, against the ledger                            |
| `npm run audit:ratchet`        | The cheap gated numbers, against the baseline                             |
| `npm run audit:ratchet:full`   | Every gated number, against the baseline                                  |
| `npm run secret-scan`          | Scan the text files for committed secrets, exclusion list apart           |
| `npm run audit:prod`           | Dependency audit, production deps only                                    |
| `npm run release:next-version` | Compute the next release tag                                              |
| `npm run clean`                | Remove `dist/`, `dist-sandbox/`, `node_modules/`, `logs/`, tsc build info |

---

## Running the whole gauntlet on a remote machine

The push gate is about half an hour on an ordinary change and close to an hour on a very large
branch (49m 22s for this 104-file one), because `mutation-diff` grows with the change. The release tier is a working day, and most of
that day is one gate: `mutation` re-runs the entire test suite once per mutant. That
is not something to run on the machine you are working on, so the full gauntlet
usually belongs on a spare box you can start and walk away from.

Nothing about it is cloud-specific and nothing about it needs a runner. Every gate is
one local command against locally installed tooling, so "run it elsewhere" means
exactly what it sounds like: SSH in, start it detached, log out, come back.

This section assumes the machine already exists and you can SSH to it. Everything
below is what to install **on** it, how to start a run that outlives your connection,
how to tell from the other side of the world whether it is working or wedged, and what
to do with the answer.

### What you are signing up for

Measured on the reference machine, from the reports each run leaves behind. The `ci` row is one
green `npm run ci` of this whole branch on 2026-09-25, after `mutation-diff` began visiting test
files killer-first. The `verify:full` row comes from one run of it on 2026-09-24, and that run exited 1:
`flake` failed 4 of its 10 shuffled runs on test-isolation defects fixed the same day, and
`mutation-diff` was stopped by the flat guard this change replaced, at 74m 02s. Both runs predate
the two security scanners, `gitleaks` and `osv`, which joined the push tier later at about 2.5 s
each; the Gates column counts them:

| Command               | Gates | Measured                            | What dominates it                                                                                                                                                                                                                                                                                                                              |
| --------------------- | ----- | ----------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `npm run verify:fast` | 7     | **1m 18s idle, 1m 19s-2m 44s busy** | ESLint at 39.6 s idle and up to 1m 20s busy, Prettier at 21.8 s idle and up to 47 s busy; the type check is 13 to 32 s with build info                                                                                                                                                                                                         |
| `npm run ci`          | 33    | **49m 22s** of T0+T1 gate time      | `mutation-diff` at 21m 00s over a 104-file branch diff (63 to 67 minutes before; the killer-first file order alone made it 30m 26s, the one-location sample and four static survivors now killed did the rest), then Playwright at ~10.5 min and CodeQL at ~6 min, against a 12-minute design budget; 12m 01s for the other twenty-eight gates |
| `npm run verify:full` | 41    | **232m 00s** without `mutation`     | `flake` at 112m 22s, then `mutation-diff`; `mutation` itself has no honest estimate (see below)                                                                                                                                                                                                                                                |

**The fast tier fits its own budget on a machine doing nothing else, and not
otherwise. The table is the honest number rather than the target.** T0's design
budget is 90 seconds. Across fifteen runs on the same tree and the same gates, the
answer splits cleanly by what else the four cores were doing:

- **idle: 1m 18s**, five runs spanning a single second — `lint` 39.4 to 39.7 s,
  `format` 21.7 to 21.8 s, `type-check` 12.9 to 13.3 s, everything else 3.8 s.
  Twelve seconds of headroom.
- **busy: 1m 19s to 2m 44s**, over the other ten — the same gates measuring `lint` at
  1m 05s to 1m 16s and `format` at 36.7 to 44.1 s, which is more than the whole budget
  between them.

The runner prints `OVER` or does not, accordingly, exiting 0 either way because the
budget is a design budget and not a gate. Twenty-five phases of new source is what took
the headroom down to twelve seconds; the machine you are on decides whether you have it.
All fifteen had the type check's build info warm; a cold one — a fresh clone, or the
clean room — adds about a minute to every figure here.

Making `lint` cheaper has been tried and rejected on measurement, which is worth knowing
before you try it again: ESLint's `concurrency: 'auto'` was measured over eight
interleaved pairs of whole-repository runs and finished 4-4 on wall clock while costing
+37.5 % CPU and +0.95 GB of peak memory in every single run, because `projectService: true`
makes each worker thread build its own TypeScript program. That trade is backwards for
this tier twice over: the extra CPU only converts into wall clock when cores are idle,
which is exactly when the tier already fits, and it costs the most when the machine is
busy, which is the only time the tier needs the help. The reasoning and the numbers are
recorded beside the constructor in `scripts/ci/lint-gate.mjs`. Take the twelve seconds
as what is left before a gate is added here, not as a licence to raise the number.

The push tier is a range for the same reason every figure here is a measurement rather
than a constant: two clean runs of it on the same commit came in at 22m 12s and 24m 16s,
and the whole 124-second difference sat in the datastore and analyser gates while a
browser was open on the same four cores. Quote the range, run the gauntlet on a machine
doing nothing else, and treat any single number as the floor.

`verify:full` is cumulative: it is `npm run ci` plus the eight release-tier gates, so
the push tier's time is inside the number rather than beside it. Six of the
release-tier gates are cheap, and three separate measurements of them are quoted for the
same reason the push tier is quoted as a range — none is a constant:
`dst` 6m52s / 4m56s / 7m56s, `deploy` 1m25s / 1m33s / 1m46s, `resource` 1m06s / 47s / 1m04s,
`fuzz` 41s / 32s / 39s, `recovery` 20s / 14s / 21s, `upgrade` 13s / 10s / 17s. Eight to
twelve minutes for the six. `flake` is the seventh and it is nearly two hours by itself:
**112m22s** on the latest run (78m46s before the suites grew), being ten shuffled runs of
all three package suites, about eight minutes each, and then the E2E suite three times
over, 672 executions taking 31 minutes. (That run failed 4 of the 10 on test-isolation
defects; the duration is what the gate costs either way.)

`mutation` is the eighth, and it is the one gate this page will not give you a day for.
Measured on the four-core reference machine, idle: the `shared` leg finishes in
**17m14s** from scratch (2,633 mutants, 88.64 % killed, banked on 2026-09-24; 13m30s over
2,469 on 2026-09-08, before Stryker 10's extra mutators). The `server` leg is a different
animal — 12,174 mutants of which **4,977, 41 %, are static**. A static mutant executes
while its module is being loaded, so it has no per-test coverage and is run against the
_whole_ suite; on that package the whole suite is 3,224 tests, each file booting a real
mongod, 5m58s end to end. `bail` does its job and keeps a mutant that dies cheap, and the
leg still moves at roughly **one mutant per minute per runner** at its pinned concurrency
of 2, which puts it at **120-130 hours**. Budget a week on four cores, or run it
somewhere with more of them, and do not plan around a finish time.

The tempting shortcut is `ignoreStatic: true`, and it is the one thing not to do. It does
not make the gate faster so much as make the number smaller: it removes those mutants from
the score's **denominator**. Measured on the first `shared` run, it discarded 684 of 2,008
mutants, 249 of them in `schemas/vault.ts` and 212 in `schemas/user.ts` — and since every
Zod bound in this project is built at module scope, a 90 % score over a tenth of the
schemas is not a measurement of anything. Raising `concurrency` past its pinned value is
the other one: a suite starved of CPU fails on a 30-second test timeout that has nothing to
do with the mutation, and Stryker records a timeout as a **kill**, so the floor you bank
would be inflated by exactly the contention you introduced.

**What the oracle holds between campaigns.** Each leg banks a floor of its own
(`mutation.legs.<leg>` in the baseline), so a leg is held to its own floor without
waiting for the others. Today the `shared` leg holds one (88.64 % of 2,633); the
`client` leg (about 24,000 mutants, roughly twenty hours from scratch) and the `server`
leg (120-130 hours) do not yet, because each needs an idle machine for longer than any
unattended session here is allowed to run, and a leg measured beside other work banks a
score inflated by its own timeouts. The merged floor waits for the first run in which
all three complete. Between campaigns, `mutation-diff` runs on every push: the same Stryker
configuration, from scratch, over only the mutants on the lines a change touched. Its
cost is the dry run over the tests related to the changed files, plus the static mutants:
seconds for a change inside `shared`, several minutes once a widely imported client or
server module is involved, and **21m 00s** over the 104 changed files of this branch. A
static mutant (module-scope code, which here means every Zod bound and every route table)
has no per-test coverage, so it runs every test related to its file, one file at a time,
until one fails. The mutation configs therefore visit those files killer-first: the file
that killed the module's previous mutant, then the files that import it, then the cheapest.
That order changes no verdict: on this branch it alone took the gate from 63 to 67 minutes
down to 30m 26s on the same plans, and sampling one location per changed file and killing four
static survivors did the rest. A static mutant that SURVIVES still runs every one of
them, so the assertion that kills it is also what makes the gate fast. Each changed file's
guaranteed sample is one code location's mutants, never the whole block nested under it.

Two commands are **not registered gates**, so `verify:full` does not run them, and both are worth
knowing about before you plan the day. `npm run verify:selftest` proves every gate can still fail,
by planting one defect per gate into a temporary copy of the tree: one case per registered task,
forty-one of them, each running that gate's real command until it fails for the declared reason.
`npm run ci:local` is the clean room, and it is not a quick extra: its body **is** `verify:full`,
run inside a fresh worktree after its own `npm ci`, so it costs a whole second run plus an install.
Run either separately, and budget for it separately.

**`verify:selftest`'s `mutation` case needs a recorded leg to compare against**, and the
coupling is worth stating because it arrives looking like an unrelated failure. The case plants
an extra `!` pattern in the shared leg's declared scope and expects the gate's cheap pre-flight
to refuse it, naming the directory that left the scope. That pre-flight compares the declared
globs against every file a recorded floor names — merged or per leg — so with no floor at all
there is nothing to compare against: the pre-flight passes, the case's failure comes from
somewhere else, and the harness correctly refuses to credit it. That is how every sweep before
the shared leg was banked ended — **36 proven, 1 unproven**, in **33m 56s** and again in
**50m** on a busier machine — and the second of those is also the run that found the `.cache`
sandbox-copy defect described under `mutation` above, which is what a selftest is for. With the
shared leg holding a floor, the case is the millisecond pre-flight it was designed to be.

That is also the honest duration to plan against: the sweep is **34 to 50 minutes**, not the whole
day `verify:full` needs, because each case runs its gate only until it fails. Three cases carry a
time cap: `flake` at five minutes and `mutation` at two, so that a defect which failed to land
cannot leave the harness waiting on an hours-long gate, and `mutation-diff` at ten, whose planted
lines are measured by the cheap shared leg in well under a minute.

### Provision the machine, once

**Node 24 and a full clone.** `engines.node` is `>=24.0.0` and `.nvmrc` pins 24; the
`engines` gate fails the run on anything older. Clone with history — **not**
`--depth 1`. Two gates read history, and they fail in opposite directions. `coverage`
computes patch coverage against `main` or `origin/main`, detects a shallow clone
outright and stops with the fix in the message. `secrets-full` is the quiet one, and
therefore the worse one: `git rev-list --objects --all` succeeds in a shallow clone and
returns a single commit's objects, so the gate **passes** having scanned almost nothing.
If your trunk ref is neither `main` nor `origin/main` — a feature branch cut from a
fork, say — set `HVAULT_DIFF_BASE` to the ref this branch forked from.

```bash
git clone https://github.com/Hiprax/h-vault.git
cd h-vault
npm ci                     # all three workspaces
npm run build:shared       # T0 excludes `build`, so verify:fast consumes shared/dist
```

**Playwright's browser is the one prerequisite nothing checks**, and what makes it a trap
is the classification rather than the message. Every other external tool is declared per
gate and reports **could not run**, which is exit 2 and a verdict of "unknown". The
browser is declared by nothing, so `e2e`, `a11y`, `sandbox`, the E2E leg of `flake` and
the browser step of `deploy` report a **failure** instead, exit 1, the same verdict a real
defect gets. Declaring `docker` does not help here: those gates check the daemon, which
is present, and then fail inside Playwright. Pointed at an empty browser cache, Playwright
itself is clear enough (Playwright 1.63.0):

```text
browserType.launch: Executable doesn't exist at
  .../chromium_headless_shell-1243/chrome-headless-shell-linux64/chrome-headless-shell
╔════════════════════════════════════════════════════════════╗
║ Looks like Playwright was just installed or updated.       ║
║ Please run the following command to download new browsers: ║
║                                                            ║
║     npx playwright install                                 ║
║                                                            ║
║ <3 Playwright Team                                         ║
╚════════════════════════════════════════════════════════════╝
```

So the cost is not that the transcript is unreadable; it is that the summary table says
`✖ e2e` and nothing there distinguishes a missing browser from broken code. **Two
projects are declared, so two browsers are needed** — Chromium runs every spec, and a
Firefox project runs the clipboard-hygiene and auto-lock specs, whose answers depend on
the engine's clipboard and visibility rules rather than on this application. (`a11y`,
`sandbox` and the browser step of `deploy` pin Chromium alone, so a Chromium-only cache
passes those three and still fails `e2e` and `flake`.)

```bash
npx playwright install --with-deps chromium firefox
```

> Installing only Chromium fails exactly as an empty cache does, seven tests at a time
> and with the same message — the missing browser is named in the path it printed, so
> read the whole line rather than the banner under it. The same applies after a
> Playwright upgrade: browsers are pinned per version, and a cache holding a NEWER
> build than the installed Playwright wants is, to the runner, an empty one.

> **Neither half of that takes `sudo`.** `--with-deps` elevates its own `apt-get` call
> and prompts you. Prefixing the whole command with `sudo` puts the browser in
> **root's** cache where the gate cannot see it, and on a machine whose Node comes from
> a version manager it usually does not get that far: `sudo` replaces `PATH` with
> `secure_path` from `/etc/sudoers`, the `#!/usr/bin/env node` shebang cannot find
> Node, and the error names neither Playwright nor the cause —
> `env: 'node': no such file or directory`. Do not "fix" that by symlinking Node into
> `/usr/local/bin`; a version manager's path is specific to the installed version and
> the symlink dangles the next time it changes.

**Six binaries on `PATH`, pinned to the versions the release workflow installs.**
Pin them rather than taking the newest: several gates ratchet counts that a different
scanner version reports differently, which reads as a regression no code caused.

| Tool          | Version | Gate it feeds | Install                                                                                                             |
| ------------- | ------- | ------------- | ------------------------------------------------------------------------------------------------------------------- |
| `actionlint`  | 1.7.12  | `config`      | [release archive](https://github.com/rhysd/actionlint/releases)                                                     |
| `hadolint`    | 2.17.0  | `config`      | [release binary](https://github.com/hadolint/hadolint/releases)                                                     |
| `oasdiff`     | 1.46.0  | `openapi`     | [release archive](https://github.com/oasdiff/oasdiff/releases)                                                      |
| `diff-cover`  | 10.4.1  | `coverage`    | hash-locked `scripts/ci/requirements-diff-cover.txt` (see CONTRIBUTING.md), or `uv tool install diff-cover==10.4.1` |
| `gitleaks`    | 8.30.1  | `gitleaks`    | [release archive](https://github.com/gitleaks/gitleaks/releases)                                                    |
| `osv-scanner` | 2.8.1   | `osv`         | [release binary](https://github.com/google/osv-scanner/releases)                                                    |

`~/.local/bin` is enough for all six; none of them needs root. If you append that
directory to `PATH` in a shell profile, **start the run from a fresh login shell**:
launched from the shell that appended the line without re-reading it, the tools are
invisible and the run collects six "could not run" verdicts several minutes in.

The two security scanners are push-tier gates and **neither has a fallback**: an absent
`gitleaks` or `osv-scanner` is exit 2, "could not run", never a skip and never a pass. Each
also needs something from the machine beyond the binary. `gitleaks` reads the whole
history, so a shallow clone is "could not run" too (`git fetch --unshallow` first).
`osv-scanner` asks the OSV database about every package in the lockfile, so the box needs
outbound HTTPS to `api.osv.dev`; a failed fetch is "could not run", never a clean result.

**Then check what you actually installed, because a drifted tool is invisible.** Those
versions are the ones `.github/workflows/release.yml` installs, and nothing in the
pipeline compares the binary on your `PATH` with the pin. A scanner one minor release
ahead reports a ratcheted count differently, and that arrives as a regression no code
caused, so ask:

```bash
actionlint -version                # 1.7.12
hadolint --version                 # Haskell Dockerfile Linter 2.17.0
oasdiff --version                  # oasdiff version 1.46.0
diff-cover --version               # diff-cover 10.4.1
gitleaks version                   # 8.30.1
osv-scanner --version              # osv-scanner version: 2.8.1
```

For the record, the durations published in this section were measured on a machine
carrying hadolint **2.15.1** while the pin was 2.14.0. Nothing in the run noticed, which
is the point of the paragraph.

**Docker, for seven gates and no fallback.** `docker` (push tier) builds all four images
and Trivy-scans three of them — the database image is built and deliberately not scanned;
`storage` (push tier) runs the storage port against the pinned engine in a container;
`e2e` and `a11y` (push tier) drive a harness that starts that same engine, because the
document store is switched off without it and its journeys and nine of its scanned views
would fail for a reason that is not about them; `sandbox` (push tier) starts the same
engine beside the built artifact for the same reason; `flake` (release tier) runs the
Playwright suite three times over and so inherits the same need; and `deploy` (release
tier) stands the whole Compose stack up from nothing. All seven declare the daemon as a prerequisite and
report **could not run** without it, which is exit 2 and not a pass. Trivy is optional: absent from `PATH`, the container
gate runs the digest-pinned `aquasec/trivy:0.77.0` against a named cache volume instead, which needs the
daemon socket: under rootless Docker that is `$XDG_RUNTIME_DIR/docker.sock`, not
`/var/run/docker.sock`.

**The first run pulls about 1.7 GB of images**, and it is worth doing before you walk
away rather than discovering it inside the first container gate. Four are needed for the
image builds and the harnesses, and a fifth only when `trivy` is not on `PATH`:

| Image                                                        | Size    | Pulled for                                               |
| ------------------------------------------------------------ | ------- | -------------------------------------------------------- |
| `mongo:8.0` (digest-pinned)                                  | 1.29 GB | the `FROM` of `docker/mongo.Dockerfile`                  |
| `aquasec/trivy:0.77.0` (digest-pinned)                       | 260 MB  | only when `trivy` is absent from `PATH`                  |
| `node:24-alpine3.25` (digest-pinned)                         | 244 MB  | the `base` stage every image built here is built through |
| `dxflrs/garage:v2.6.0` (digest-pinned)                       | 100 MB  | `storage`, `e2e`, `a11y`, `sandbox`, `flake`, `deploy`   |
| `nginx/nginx-unprivileged:1.30.9-alpine3.24` (digest-pinned) | 90 MB   | the `web` stage                                          |

Trivy's vulnerability database is a further download on its first scan, into the named
cache volume the container gate keeps for it. Note what a warm cache does to one number
in the duration table below: `docker` measured 14.5 s here because all four images
already existed with identical layers. On a fresh machine that gate is four image builds
and three scans, which is minutes.

**And a warm cache does something worse than distort a duration: it can hide a finding.**
Both Alpine bases here are rebuilt on their own project's release schedule rather than on
Alpine's security releases, which is why the Dockerfile runs `apk upgrade --no-cache` in
the `base` and the `web` stage. That instruction is only as fresh as its layer. Measured
in one sitting: the container gate passed, Trivy then refreshed its database mid-run, and
the next gate failed on `libexpat 2.8.3-r0 -> 2.8.4-r0` in the web image, whose cached
upgrade layer had been built while the branch was still on Alpine 3.23.4 (the app image,
built from a stage whose cache had turned over, was already on 3.23.5 and clean). Nothing
in the source had changed. The remedy is to re-resolve those two stages rather than to
prune the whole builder:

```bash
docker build --no-cache-filter base,web -f docker/Dockerfile --target web -t hvault-web:local-ci .
```

So when the container gate reports a fixable OS-package finding, check the age of that
layer before you go looking for a change that caused it, and expect the same class of
finding on a box whose builder cache has been sitting for a while. Never answer it by
pinning a package revision in the Dockerfile: that breaks every build the day Alpine
drops the revision.

**CodeQL is optional and degrades in stated steps**, so an unequipped machine still
gets an answer, just a smaller one. Install the bundle into `.cache/codeql` per
[Keeping the gates honest](#keeping-the-gates-honest) above, or point at an existing
one with `HVAULT_CODEQL=/path/to/codeql`. Without it the `sast` gate falls back to
Semgrep CE or OpenGrep and says so in its report; with no analyser at all it reports
**SKIPPED**, the one gate allowed to.

**Budget about 20 GB on the filesystem holding the checkout.** Almost none of it is the
project. Measured on this checkout after a full pass on 2026-09-24: `.cache/` holds
**7.1 GB** (the CodeQL bundle at 2.5 GB plus the database it builds at 4.6 GB, alongside
the type-checker's incremental build info in `.cache/tsbuildinfo/` at 1.8 MB),
`node_modules` is **615 MB**, the three `packages/*/dist` directories come to 9 MB, `.git`
is 8.5 MB, and the working directory is about **8.6 GB** before `mutation` runs. The
mutation gate's Stryker sandboxes then land in `.stryker-tmp/` inside the repository and
measured **8.9 GB** after one complete run, which is where the rest of the twenty
gigabytes goes. A release-tier run's reports come to about 56 MB. All of it is gitignored
and all of it is disposable, but it has to fit while the run is happening. One directory
is reclaimed by nothing: the E2E suite's development server writes rotating log files into
`packages/server/logs`, about 10 MB per pass of the suite, and `flake` makes three passes.
It measured **6.2 GB** on this checkout, most of it dated from a single earlier day, so
look at it before a run and empty it when it has grown.

**Then give the run a `TMPDIR` on a real disk, and check it rather than assuming.** Two
more large things go to `os.tmpdir()` instead: the clean room's worktree with its
~600 MB of `node_modules`, and the data path of every `mongod` a gate spawns. The server
suite starts one per worker, about 10 MB each while empty (570 MB for the whole suite at
its peak with 47 workers); the browser and smoke gates start one each, at roughly 200 MB.
On many hosts `/tmp` is a **tmpfs sized at half of RAM**, so
that is a RAM budget wearing a disk's clothes, and it fails late and in disguise: the
datastore suites die at their first index build, which the runner reports as ordinary
test failures rather than as a machine that ran out of room.

This is not hypothetical. The machine these numbers were measured on has `/tmp` as a
16 GB tmpfs on 31 GB of RAM, and it was carrying **ten stranded `mongo-mem-*` data paths
totalling 2.0 GB of resident memory** from earlier killed runs before the sweep further
down reclaimed them. With `TMPDIR` exported by the launcher below, `~/hvault-tmp` grew to
**422 MB** during the server integration gate while the tmpfs stayed flat, which is the
redirect doing its job.

```bash
df -h /tmp .              # a small tmpfs on /tmp means redirect it
free -m                   # `shared` counts anything already living in that tmpfs
mkdir -p ~/hvault-tmp     # on the real disk; the launch command below exports it
```

Scratch on a real disk is slower than on a tmpfs. That is the right trade: the
datastore gates take longer, and they run.

**Free ports 27017 and 5000.** The E2E harness binds an in-memory MongoDB to 27017 and
the API to 5000 — two of the four ports `docker-compose.dev.yml` publishes on loopback.
If something is already on 27017 the harness **adopts it** rather than failing —
`port 27017 is busy — assuming a real MongoDB is running` — and writes into that server's
`hvault` database, which on a box that also runs the dev stack is a live database rather
than a fixture. Stop the dev stack before starting a run. The client's 5173 is the
exception and is reusable on purpose: Playwright reuses a dev server that is already
listening, which is why the gate deliberately does not set `CI`. `VITE_PORT` moves that
port and Playwright's base URL together; the Mongo port is fixed, so free it.

**There is no third port to free, despite the object-storage engine.** The harness
publishes it as `-p 127.0.0.1:0:3900`, so the daemon picks the host port and has already
bound it by the time `docker run` returns. Nothing probes for a free one, so nothing
collides, and 3900 on the host is not involved.

**Leave the server's receive deadlines at their defaults, and out of the environment.**
Three settings bound how long the server waits for a request to arrive:
`HTTP_REQUEST_TIMEOUT_MS` (240000 by default, the whole request), `HTTP_HEADERS_TIMEOUT_MS`
(60000, the headers alone) and `DOCUMENT_PART_BODY_TIMEOUT_MS` (64000, one document part's
body). No gate reads or sets any of them, and a run needs none of them set: every gate runs
on the defaults `.env.example` documents. The trap is inheriting one. The server refuses to
start when either of the other two is greater than `HTTP_REQUEST_TIMEOUT_MS`, and the part
deadline has a default of its own, so lowering `HTTP_REQUEST_TIMEOUT_MS` below 64 seconds
on its own is enough. A value exported in the shell that starts the run reaches every gate
that boots the server, `smoke` and `sandbox` included, because their production environment
starts from the runner's. A value in a root `.env` on the box — which a machine that also
hosts a deployment has — reaches the server suites and the E2E dev server, because the
configuration reads that file for every key the environment leaves unset. Either way it
arrives as ordinary test failures rather than as a missing prerequisite. Measured, with
`HTTP_REQUEST_TIMEOUT_MS=60000` exported and one server suite run on its own:

```text
$ HTTP_REQUEST_TIMEOUT_MS=60000 npx vitest run tests/health.test.ts    # in packages/server
 FAIL  tests/health.test.ts [ tests/health.test.ts ]
Error: Invalid environment configuration:
  DOCUMENT_PART_BODY_TIMEOUT_MS: DOCUMENT_PART_BODY_TIMEOUT_MS cannot be greater than HTTP_REQUEST_TIMEOUT_MS
 ❯ loadConfig src/config/index.ts:574:11

 Test Files  1 failed (1)
      Tests  no tests
```

So check the environment you are about to launch from, and expect no output:

```bash
env | grep -E '^(HTTP_REQUEST_TIMEOUT_MS|HTTP_HEADERS_TIMEOUT_MS|DOCUMENT_PART_BODY_TIMEOUT_MS)='
```

**The first run needs outbound network.** The unit tier blocks egress on purpose, with
exactly one hole punched: `mongodb-memory-server` fetching the `mongod` binary on a
machine that has not cached it yet. Beyond that first fetch the run needs the network
for `npm ci`, the Playwright download, `npm audit`, Trivy's vulnerability database and
the Docker base images. After those are cached the gauntlet is offline apart from three
gates. The dependency audit asks the registry every time, and the two that build images
(`ci:docker` and `test:deploy`) need Docker Hub on every run even with every layer cached:
BuildKit asks the registry for image metadata before each build, the Dockerfiles'
`# syntax=` frontend (`docker/dockerfile:1.29.0`, pinned by digest) first. `ci:docker` also needs Trivy's database
registry whenever its cached database has passed its `NextUpdate`, a day after it was
built. A resolver that cannot answer therefore fails those gates at their first build
(`resolve image config for docker-image://docker.io/docker/dockerfile:…`, then `failed
to resolve source metadata for docker.io/docker/dockerfile:…`, with a `dial tcp: lookup
registry-1.docker.io` error underneath); that is the network, not the images, and
re-running once DNS answers again is the remedy.

### Confirm the machine before spending a day on it

A missing prerequisite is reported honestly, but it is reported **when the run reaches
the gate that declares it**, and for the container and coverage gates that is deep into
the run. Ask everything up front instead. Keep the check outside the repository: both
the secret scan and the integrity scan enumerate untracked-but-not-ignored files, so a
helper left in the working tree is itself a finding.

```bash
cat > ~/hvault-preflight.sh <<'EOF'
#!/bin/sh
for probe in "node --version" "npm --version" "docker version" \
             "actionlint -version" "hadolint --version" \
             "oasdiff --version" "diff-cover --version" \
             "gitleaks version" "osv-scanner --version"; do
  if $probe >/dev/null 2>&1; then echo "  ok       $probe"
  else echo "  MISSING  $probe"; fi
done
for browser in chromium firefox; do
  loc=$(npx playwright install --dry-run "$browser" 2>/dev/null | awk '/Install location/ {print $3; exit}')
  [ -d "$loc" ] && echo "  ok       playwright $browser" || echo "  MISSING  playwright $browser"
done
echo; df -h /tmp "$HOME"; echo; free -m
EOF
sh ~/hvault-preflight.sh
```

Then run the real thing once, because seventy-eight seconds of truth beats any probe:

```bash
npm run verify:fast
```

If that is green, the machine can build, lint, type-check and read its own ledger. What
it has not yet proved is Docker, Playwright and the datastore, and the launch below
will.

### Start it so a lost connection cannot kill it

`nohup` is enough for the common case, and it has one real weakness worth naming
rather than hiding: it gives you no terminal back, so the log file is your only view.
Start with it anyway — the run is entirely non-interactive and every result is written
to disk — and reach for the alternatives further down when the machine calls for them.

Write the launcher into a run directory outside the repository, so each run keeps its
own log, PID and verdict, and so nothing you create is scanned by a gate:

```bash
RUN="$HOME/hvault-runs/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$RUN" "$HOME/hvault-tmp"

cat > "$RUN/run.sh" <<EOF
#!/bin/sh
echo \$\$ > "$RUN/run.pid"
cd "$PWD" || { echo 2 > "$RUN/exit-code"; exit 2; }
export TMPDIR="$HOME/hvault-tmp"
export NO_COLOR=1
npm run verify:full
echo \$? > "$RUN/exit-code"
EOF
chmod +x "$RUN/run.sh"

setsid --fork nohup "$RUN/run.sh" > "$RUN/run.log" 2>&1 < /dev/null &
sleep 1 && echo "started: $RUN (pid $(cat "$RUN/run.pid"))"
```

Five details in there are load-bearing, and each one is a way runs get lost:

- **`echo $? > exit-code` is the only thing that records the verdict**, and the failing
  `cd` writes it too. A background job that ends while nobody is waiting on it discards
  its exit status, so without this file there is no way, afterwards, to tell a run that
  failed from a run that was killed. An early exit that skipped the file would be
  reported as a kill, which is the exact misdiagnosis the file exists to prevent.
- **`setsid --fork` gives the run its own session and process group**, so it is not a
  child of your login shell and you can later signal the whole tree rather than one
  process. `--fork` is not decoration: bare `setsid` forks only when it is _already_ a
  process-group leader, which is true under an interactive shell's job control and false
  inside a script, so the plain form behaves differently depending on how you launched it.
- **The wrapper records its own `$$`; the launching shell must not record `$!`.** With
  the fork, `$!` names the `setsid` parent, which exits immediately — probe it later and
  you learn nothing, or worse, you learn about whatever recycled that PID. Written from
  the inside, the pidfile names the session leader, which is what you signal and probe.
  It is written by the run rather than by the launcher, hence the one-second pause before
  reading it back.
- **`< /dev/null` detaches stdin.** Anything that decides to prompt gets EOF and fails
  fast instead of blocking forever against a terminal that no longer exists.
- **`TMPDIR` is exported for the whole run, not one gate**, because the gates that need
  the space are spread across it.

`NO_COLOR=1` is comfort rather than correctness, and it only reaches half the output.
The runner's own step and verdict lines come out plain, and the per-gate transcripts it
writes are stripped of ANSI, but the child tools inside a gate do not honour it: measured
on one run, `run.log` still carried 9,472 escape sequences, all of them from Vite's
carriage-return progress redraw and the application's own request logger inside the test
children.

**Then verify it is actually detached before you log out**, because discovering
otherwise costs a day:

```bash
ps -o pid,pgid,sid,tty,cmd -p "$(cat "$RUN/run.pid")"   # TTY should read `?`
tail -f "$RUN/run.log"                                  # Ctrl-C stops watching, not the run
```

**Two situations where `nohup` alone is the wrong tool:**

- **You want to watch it, scroll back, and re-attach later.** Use tmux. It costs one
  line and solves the thing `nohup` cannot: `tmux new -s verify`, run the command
  normally inside it, detach with `Ctrl-b d`, and `tmux attach -t verify` from any
  later connection. Keep the `exit-code` file anyway — a pane you scrolled past is not
  a record.
- **The host kills user processes at logout.** Some systems set
  `KillUserProcesses=yes` in `logind.conf`, and there `nohup`, `setsid` and tmux all
  die when your session ends. Either allow your user to keep processes after logout
  with `loginctl enable-linger "$USER"`, or start the run as a transient user unit,
  which is managed by systemd rather than by your session:

  ```bash
  systemd-run --user --unit=hvault-verify --same-dir --collect \
    --setenv=TMPDIR="$HOME/hvault-tmp" sh -c 'npm run verify:full; echo $? > ~/hvault-exit-code'
  journalctl --user -u hvault-verify -f
  ```

**If the "spare machine" is a laptop, stop it sleeping.** A closing lid suspends the host
rather than killing the run, and which deadlines that breaks is not obvious. The per-gate
leg deadlines in the table below are Node timers on a **monotonic** clock, which stops
while the machine is asleep, so none of them is charged for the nap. Three things are
measured with `Date.now()` and are: the deployment drill's 120-second health and restart
waits, the 45-second boot deadline the `smoke` and `sandbox` gates share, and every budget
in `resource`. A suspend inside one of those fails a healthy run, and it does not even fail
as a hang — it reports "no healthy response within 120000ms", or a blown volume budget,
for a reason that is nowhere in the code. Run it under
`systemd-inhibit --what=handle-lid-switch:sleep:idle`, or disable suspend for the
duration. A run you already started can be covered after the fact, by an inhibitor that
lets go when the verdict is written:

```bash
setsid --fork systemd-inhibit --what=handle-lid-switch:sleep:idle --why="h-vault gauntlet" \
  sh -c "until [ -f '$RUN/exit-code' ]; do sleep 30; done" < /dev/null > /dev/null 2>&1 &
systemd-inhibit --list | grep h-vault     # the lock is held while the run is
```

### Watch it from anywhere

The runner streams. It prints a `[n/41]` step line for each gate as it starts, the
gate's own output beneath it, and a pass or fail line with a duration when it ends. A
boxed summary table and the tier budget comparison come last.

```bash
tail -f "$RUN/run.log"                                       # live
grep -oE '^\[[0-9]+/[0-9]+\]' "$RUN/run.log" | tail -1       # which gate it is on
grep -cE 'passed in|failed after' "$RUN/run.log"             # how many have finished
ls -lt .testfortress/reports/ | head -20                     # what has been written
```

That last one is a progress bar by accident, and it is reliable for exactly one class of
file: a gate's **declared** reports and its own `<gate>.log` are deleted before that gate
runs, so their presence means it has at least begun. Nothing else in the directory is
cleared, because the runner is handed a gate's declared list and nothing more. The
per-leg JUnit documents several gates write as a side effect therefore survive from
earlier runs: `test:flake` declares `flake.json` alone, and on this machine
`junit-flake-server.xml` sat in that directory eighteen days old while `flake` had not
yet started. The same holds for `junit-fuzz-*.xml`, `junit-upgrade*.xml`,
`junit-storage.xml`, `junit-recovery.xml`, `junit-resource.xml`, `openapi.json`,
`a11y-scans.json` and `diff-cover.json`. Read the mtime, not the name.

**`summary.json` is the exception, and do not use its existence as a finish signal.** It
is declared by the tier entry points rather than by any gate, so nothing clears it, and on
a machine that has run before it is sitting there from the last run for the whole of this
one. Read its `startedAt` — or its mtime — before believing it. The `exit-code` file from
the launcher is the only unambiguous signal that this run is over.

**The step counter is not a clock either.** Gates run in the order `npm run ci -- --list`
prints, which interleaves the tiers rather than running T0, then T1, then T2 — and the three
longest gates in the repository sit at positions 36, 37 and 38 of 41 (`flake`, `mutation`,
`mutation-diff`). A `verify:full` that has been on `[37/41]` for four hours is not stuck; it
is doing the thing you asked for. The same run reaching `[34/41]` in half an hour is
likewise normal, and tells you almost nothing about how much is left. A gate skipped by
name prints no step line at all, so a run with `mutation` skipped goes straight from
`[36/41]` to `[38/41]`; the skip appears in the summary table and in `summary.json`.

**Distinguishing slow from stuck** needs one number: how long the gate named on the
last step line is expected to take. These are the longest, measured on one `verify:full`
of the whole branch (`mutation-diff` on the `npm run ci` above, which is what it is expected to
cost inside `verify:full` too), except `deploy` and `resource`, re-measured on their own on
2026-10-16, and `smoke`, measured on 2026-12-31; everything else in the run finishes within about half a minute.

| Gate               | Measured | Its own deadline, if it has one                                                         |
| ------------------ | -------- | --------------------------------------------------------------------------------------- |
| `mutation`         | hours    | none, deliberately                                                                      |
| `mutation-diff`    | 21m 00s  | per leg, the larger of an hour and 30 min + 2 min per planned mutant; a hang guard only |
| `flake`            | 112m 22s | 30 min per suite leg, 90 min for the E2E leg                                            |
| `e2e`              | 10m 57s  | 180 s just to boot the stack                                                            |
| `dst`              | 7m 56s   | 15 min per leg                                                                          |
| `test-integration` | 6m 29s   | none                                                                                    |
| `sast`             | 5m 41s   | none                                                                                    |
| `test`             | 5m 01s   | none                                                                                    |
| `type-check`       | 1m 24s   | none                                                                                    |
| `deploy`           | 2m 38s   | 120 s per health wait                                                                   |
| `resource`         | 1m 32s   | 15 min                                                                                  |
| `a11y`             | 1m 12s   | none                                                                                    |
| `lint`             | 50s      | none                                                                                    |
| `fuzz`             | 39s      | 5 min per leg                                                                           |
| `property`         | 38s      | none                                                                                    |
| `smoke`            | 36s      | 45 s to boot the server                                                                 |

`type-check` is the one row that depends on what the machine already knows: **1m 24s is a
COLD run**, which is what a fresh clone and the clean room always get. Every one of its
seven tsc invocations keeps incremental build information in `.cache/tsbuildinfo/`, so a
run over an unchanged tree measured **25s** when the gate was timed on its own, and 13s to
32s inside whole `verify:fast` runs — the spread being what else the machine was doing.

Everything else in the run measured under half a minute, and three of those are worth
a word. `docker` came in at 14.5 s only because its layer cache and Trivy's database
were warm, as the pull table above says. `build` (24 s), `recovery` (20 s), `upgrade`
(13 s) and `storage` (10 s) are genuinely that cheap. `format` at 25 s and the 50 s in
the `lint` row above it are cheap **on a quiet machine only**: like `type-check`, both
are single figures from one idle run, and on contended cores they measure 22 to 47 s and
40 s to 1m 20s respectively — which is the whole reason the fast tier overruns its budget
on a busy box while every row here still reads as cheap. Take the two figures in the tier
section, not these, as what they cost you in practice. The datastore gates are
the ones contention moves: `test-integration` measured 3m 16s on an idle box and 4m 53s
on the same commit while something else was reading the tree, which is the whole argument
for a machine doing nothing else.

A gate that owns a deadline enforces it itself: exceeding it is a **SIGKILL and a
failure**, reported as _a hang, not a slow machine_, never as a skip. The one exception is
`mutation-diff`, whose per-leg hang guard reports **could not run** (exit 2), because an
expired leg says nothing either way about the change. A gate with no
deadline can only be judged by whether the log is still growing:

```bash
stat -c '%y  %n' "$RUN/run.log"      # last write; compare against `date`
```

If the log has not moved in materially longer than the figure above for the gate it is
on, it is wedged rather than slow. On a shared or heavily loaded box the two blur, so
run the gauntlet on a machine doing nothing else — the volume budgets in `resource`
measure wall-clock time and peak memory, and measuring those beside three other
workers turns a budget into a coin toss.

### Tell "finished" from "died"

The exit-code file is the authority. A PID is not: the pidfile outlives the run, and a
recycled PID will happily report a stranger's process as your job.

```bash
if [ -f "$RUN/exit-code" ]; then
  echo "finished, exit $(cat "$RUN/exit-code")"
elif pgrep -g "$(cat "$RUN/run.pid")" >/dev/null 2>&1; then
  echo "still running"
else
  echo "killed: no verdict was written"
fi
```

**If it was killed**, the run itself left no explanation, so look outside it. The two
answers that cover almost every case:

```bash
sudo dmesg -T | tail -40             # the OOM killer names the process it chose
journalctl -k --since '-1 day' | grep -i -e oom -e killed
journalctl --user --since '-1 day' | grep -i 'stopping user manager'
```

`dmesg` needs `sudo` wherever `kernel.dmesg_restrict` is on, which is most
distributions now; `journalctl -k` reads the same ring buffer and usually does not.

An OOM kill means the box needs more RAM or fewer concurrent workers; a user-manager
stop at the moment your session ended means `KillUserProcesses`, and the fix is the
transient unit or `enable-linger` above.

**If it finished, the exit code carries meaning and all three values matter:**

- **`0`** — every selected gate passed, or legitimately skipped.
- **`1`** — a gate **failed**. The code is broken, and that is definite.
- **`2`** — nothing failed, but a gate **could not run**: a missing prerequisite, a
  manifest that disagrees with the runner, or a gate that passed without writing the
  report it declares. The verdict is unknown, which is a different problem from a
  known-bad one. Never read a `2` as a soft pass.

Two codes you will see inside gate output rather than as the run's own: **78**, which
only `sast` may emit and which means SKIPPED, and **124**, a wall-clock deadline kill,
which is always a failure.

One more thing about a `1` on a first full run: read the failing gate names before
reading the code as a verdict on your change. On the **earlier** reference run these
numbers come from — kept because its three failures are three different lessons, and
superseded on the counts by every later run —
34 of the 37 gates it then had passed and three did not. `mutation` was **stopped at a time limit**
after 114 seconds, so by the rule further down it is reported as **not run**, not as red,
and the 2h 3m the run took therefore excludes a real mutation leg. `ratchet-full` failed
because reports were invalidated by an edit made mid-run, which is the paragraph on a
frozen checkout further down. `flake` was the only genuine defect of the three: one
order-dependent client test, failing in one of ten shuffled orders, which is precisely
what that gate is for.

### Read the verdict

`.testfortress/reports/summary.json` is the machine-readable form of the whole run —
every task's status, duration, gate criterion, declared reports and a one-line summary.
The same document goes to stdout if you add `--json` to the command.

```bash
node -e '
const s = require("./.testfortress/reports/summary.json");
console.log("exit", s.exitCode, JSON.stringify(s.counts),
            "in", Math.round(s.durationMs / 60000) + " min");
for (const t of s.tasks.filter((t) => t.status !== "pass"))
  console.log(`${t.status.padEnd(6)} ${t.id.padEnd(18)} ${t.summary}\n       ${t.report.join(" ")}`);
'
```

Every gate also tees its own full transcript into `.testfortress/reports/<gate>.log`,
with two exceptions to that naming: `type-check` writes `tsc.log` and `audit` writes
`deps.log`. `npm run report` re-derives `warnings.json` from the artifacts already on
disk, without running anything again.

Read `ratchet-full` last and read it properly. It runs after every other gate because
it grades what they measured against `.testfortress/baseline.json`, and it is the gate
that turns "green" into "green and not by having measured less".

### Banking the `mutation` floor, one leg at a time

`mutation`'s floors live in `.testfortress/baseline.json`, not in a threshold inside the
tool, and there are two kinds: one per **leg** (`mutation.legs.shared`, `.client`,
`.server`) and one for the **merged** campaign over all three. Every leg that completes
writes its own evidence to `.testfortress/reports/mutation-<leg>.json` and is held to its
own floor; the merged figures are written to `mutation.json` only by a run in which all
three legs completed, and are held to theirs. A leg, or the merged campaign, with **no**
floor yet fails the run rather than passing — a gate that passes while holding no floor is
not a gate — and it fails after writing its evidence, so the report you need in order to
record the first floor exists by the time you read the failure. The failure message prints
the exact commands.

Record a leg from the machine that measured it, from a **from-scratch** run, once the rest
of the run is clean:

```bash
npm run test:mutation -- --leg=shared --full
npm run audit:ratchet:full
node scripts/ci/ratchet-check.mjs --accept --seed mutation --reason "shared leg, measured on <host> at <sha>"
```

The first leg ever recorded is seeded as `--seed mutation`. Every later one names itself —
`--seed mutation.legs.client` — because once one leg is recorded the `mutation` family is
partly present, and seeding refuses a partly present family by design. The merged figures
are seeded the same way, from the first run in which all three legs complete:
`--seed mutation.overall,mutation.totalMutants,mutation.filesMutated,mutation.modules`.

**`--full` is not optional when banking.** Stryker's incremental mode reuses a mutant's
earlier result whenever its code and its killing test are unchanged — including a timeout
recorded while the machine was busy, which counts as a kill — so the ratchet refuses to
record or raise any `mutation.*` field from a report that does not say
`incremental: false`, which is what `--full` writes. An incremental run is still compared
against the floor; it simply cannot move one.

**`--seed` is the load-bearing half of the accept, and leaving it off records nothing.**
The ratchet's comparison loop is driven by the baseline's own keys — that is what makes
every direction check work — so a family the baseline has never carried is measured, and
then never compared against anything, and `--accept` writes only the fields it compared.
Naming the family is what tells it to record a floor that has no predecessor. It is
deliberately explicit: seeding is the one operation here that writes a number without
comparing it, so it refuses a family that is only half present, refuses any path
`meta.fields` still names (deleting a floor and re-seeding it from a worse run would
otherwise be a reduction with no `BASELINE-REDUCTION` entry and no sign-off), refuses a
family this run measured nothing for, refuses to write a unit that would lack its measured
file set, and blocks on a measured field with no declared direction. Seeded fields are
reported under `seeded` rather than folded into `accepted`, because a floor compared
against nothing and a floor that moved up are different claims.

Everything else about `--accept` is unchanged: it moves every field in its improving
direction only, refuses without a `--reason`, and refuses while anything is failing or
unmeasured, so it can only ever be run from a tree that has just gone green. It also
**refuses a `--tier` argument**: accepting demands the full comparison, because a partial
one would write a floor from numbers it never looked at. Read the baseline back afterwards
and confirm the fields are there; if they are not, nothing was armed.

Two things about a leg's first run are easy to plan around badly, and both were measured
the hard way.

**A leg banks nothing until it finishes.** Stryker writes its report — and, on an
incremental run, its incremental file — only when a leg **completes**. A killed leg
leaves its sandbox copies in `.stryker-tmp/` and nothing else: measured on a run stopped
after two minutes, 3.6 GB of sandboxes and three lines in the log reading
`No incremental result file found`. A leg that fails writes no `mutation-<leg>.json`, and
a run in which any leg failed writes no `mutation.json`, because a report missing a
package would be read as a shrunken scope rather than as a broken run. That is also why a
`mutation` you stopped at a time limit must be reported as **not run**, never as red and
never as a pass.

**Budget each leg against its whole scope.** Measured as each leg started: the shared leg
is about **2,500 mutants across 11 files** and finishes in minutes; the client leg
**about 24,000**, whose last complete run (15,322 mutants, before the document store) took
12h35m; the server leg **about 12,900**, of which roughly 41 % are static — run against
the whole suite, every file of which boots a real mongod — which is **120-130 hours** on
four cores. Stryker's own estimate for the shared leg explains where the hours go:
_"Detected 1033 static mutants (42% of total) that are estimated to take 96% of the time
running the tests"_, which is the price of `ignoreStatic: false` and the reason that
setting is not negotiable.

> **`.testfortress/baseline.json` is the one file a run produces that belongs in git.**
> Commit and push it from the machine that measured it, never after copying reports
> between hosts.

### When the machine is yours for hours, not a week

Most spare machines are borrowed for an evening, not a week, and a `verify:full` that
starts `mutation` cannot end inside an evening: the gate runs its three legs one after
another, and after the shared leg's quarter of an hour comes the client leg's day and the
server leg's week. Stopping it part-way is worse than not starting it. A leg you kill
banks nothing, the gate records the kill as a **failure** — so the run exits 1, the verdict
a real defect gets — and killing only the Stryker process does not even stop the gate: it
counts that leg as failed and moves on to the next one, which is the server's.

So in a bounded window, skip the gate by name and measure the leg that fits separately.
Add one line to the launcher's `run.sh`, above the `npm run verify:full` line:

```bash
export HVAULT_SKIP_GATES=mutation
```

Three things follow from it, all by design. The skip is printed in the summary table and
recorded in `summary.json` as `skip` with the detail `HVAULT_SKIP_GATES`, and it does not
change the exit code, so report the run as "`verify:full` with `mutation` skipped", never as
a full pass. The gate's reports are still cleared when the run starts, skipped or not, so
the last `mutation-shared.json` is deleted with them. And `ratchet-full` then finds no
mutation evidence, and **defers** every `mutation.*` field to the gate that owns it rather
than failing on it. Once the `exit-code` file exists, give the one leg that fits the idle
machine, from scratch, and let the ratchet compare it:

```bash
npm run test:mutation -- --leg=shared --full
npm run audit:ratchet:full
```

Measured on the reference machine on 2026-09-24, from scratch, with another project's
Compose stack and the desktop's file indexer running beside it: **88.64 % of 2,633
mutants in 20m 06s**, exactly the banked floor, so `audit:ratchet:full` recorded no change
and there was nothing to accept. The idle run that banked it took 17m 14s; the three
extra minutes are the neighbours, and they are why a leg is banked only from an idle
machine.

The other two legs need the idle machine for longer than a bounded window has, so each is a
campaign of its own, started with nothing else running and read the next day, or the next
week. Use the same launcher with the command changed, one leg per run:

```bash
npm run test:mutation -- --leg=client --full     # about 24,000 mutants, about twenty hours
npm run audit:ratchet:full
node scripts/ci/ratchet-check.mjs --accept --seed mutation.legs.client --reason "client leg, measured on <host> at <sha>"

npm run test:mutation -- --leg=server --full     # about 12,900 mutants, 41 % static, 120-130 hours
npm run audit:ratchet:full
node scripts/ci/ratchet-check.mjs --accept --seed mutation.legs.server --reason "server leg, measured on <host> at <sha>"
```

Each leg is seeded under its own name because the `mutation` family is already partly
present. Seeding also refuses a family the run measured nothing for, so running the accept
without the leg's evidence changes nothing; the refusal exits 2 and reads:

```text
ratchet-check: --seed mutation.legs.client: nothing under "mutation.legs.client" was measured by this run, so there is no evidence to record. Run the gate that produces it, then seed from the same tree.
```

The merged floor is seeded only by a run in which all three legs complete.

### Re-running only what failed

Three failures out of forty-one gates should not cost another day. The runner takes an
explicit gate list, and it **overrides the tier filter** rather than intersecting with
it, so a release-tier gate can be re-run on its own:

```bash
npm run ci -- --only=fuzz,recovery       # exactly these, whatever tier they live in
npm run ci -- --skip=docker,e2e          # everything else in the tier
HVAULT_SKIP_GATES=docker,e2e npm run ci  # the same thing, from the environment
```

Three things to know before leaning on it:

- **A subset run is triage, not verification.** The verdict of record is a full run.
  Re-run the failures until they are understood and fixed, then re-run everything.
- **`--only` brings no dependencies with it.** `--only=e2e` does not run `build`, and
  the gate declares a built `packages/shared/dist` as a prerequisite; without one it
  reports could not run. Run `npm run build` first, or name `build` in the list.
- **A subset run rewrites `summary.json` to describe the subset.** Copy the full run's
  summary somewhere first if you want to keep it.

`--bail` stops at the first failure. It is the wrong flag for an unattended run: the
runner aggregates by default precisely so that one overnight run tells you about every
broken gate rather than the first one.

### What to do when it goes wrong

**Your connection dropped.** Nothing happened to the run. Reconnect, and read
`"$RUN/run.log"`; the launch above deliberately gives the run its own session so your
terminal is not part of it.

**The gate says COULD NOT RUN.** A tool it declared is not on `PATH`, and the runner
prints which one and how to install it. Install it and re-run that gate alone with
`--only`. This is exit 2, and it is never a pass — the whole point of the distinction
is that "we did not check" and "we checked and it is fine" must not look the same.

**`e2e` fails with "Executable doesn't exist".** A browser was never installed, was
installed as root, or only one of the two was.
`npx playwright install --with-deps chromium firefox`, without `sudo`, as the user who
will run the gauntlet. The path in the message names which engine is missing.

**`e2e`, `a11y` or `storage` fail inside setup code** rather than on an assertion: a
rejected TOTP code, an empty CSRF response, or `the storage engine was not ready within
60000ms`. Suspect resource contention before suspecting a regression. Playwright runs
single-worker with **retries off**, so a starved server surfaces as a hard failure rather
than a flake, and the storage harness gives its engine a 60-second readiness deadline that
a busy machine can lose. Measured, in one sitting: `storage` passed four times at 6.2 s,
9.6 s, 6 s and 6.2 s, and failed once with its conformance file taking **63 s** instead of
3.7 s and the second file's engine never answering, while every one of the 23 conformance
assertions in the failing run still passed. Re-run it alone with nothing else competing,
and if it passes, what you saw was the machine. Do not answer it by raising the deadline:
a timeout lifted to win a race stops being a deadline.

**Scratch space is full, or the datastore gates die for no stated reason.** A killed run
strands its `mongod` data paths: `mongodb-memory-server` deliberately keeps them "for
investigation" when a start fails, and after a `SIGKILL` nothing is left that can reach
them. Each is about 10 MB when the server suite left it and roughly 200 MB when a browser
or smoke gate did, and on a tmpfs all of it is RAM. They live under
`os.tmpdir()`, so they follow the `TMPDIR` the launcher exported — look there, not
reflexively in `/tmp`:

```bash
T="${TMPDIR:-/tmp}"
df -h "$T"; free -m
ls -d "$T"/mongo-mem-* 2>/dev/null | wc -l
du -sh --total "$T"/mongo-mem-* 2>/dev/null | tail -1
pgrep -a mongod                     # must be empty before you delete anything
rm -rf "$T"/mongo-mem-*
```

Do not automate that sweep. Concurrent Vitest runs are supported deliberately — they get
disjoint mongod port bands and separate coverage directories via `VITEST_COVERAGE_DIR` —
so a blind sweep can delete a live sibling's database.

**A gate was SIGKILLed at its deadline (exit 124).** The message says to treat it as a
hang rather than a slow machine, and on a dedicated box that is usually right — the
deadlines carry about three times the measured cost of what they bound. On a shared box, check what else was running
before believing it.

**Port 27017 was already answering.** The harness adopted it instead of starting its
own, and wrote into that server's `hvault` database. Stop the other MongoDB, or move
the gauntlet to a machine that is not also a database host.

**The Docker daemon is unreachable.** The `docker` and `deploy` gates report could not
run. Start it; if you cannot, and you accept a smaller answer,
`HVAULT_SKIP_GATES=docker,deploy` skips them by name and prints the skip in the
summary. A skip is visible; a silent pass would not be.

**The deployment drill left containers behind.** It runs under its own Compose project
name, so cleanup is scoped by label and cannot touch a real deployment. Prefer the
label form over `docker compose -p hvault-drill down -v`: the latter has to interpolate
`docker-compose.yml`, which refuses to parse without `MONGO_ROOT_PASSWORD` set.

```bash
docker ps -aq  --filter label=com.docker.compose.project=hvault-drill | xargs -r docker rm -f
docker volume ls -q --filter label=com.docker.compose.project=hvault-drill | xargs -r docker volume rm
docker network ls -q --filter label=com.docker.compose.project=hvault-drill | xargs -r docker network rm
```

**A killed `mutation` left `.stryker-tmp`.** It holds Stryker's sandbox copies of the
whole checkout, measured at **8.9 GB** after one complete run and at **3.6 GB** after one
stopped two minutes in, and nothing reclaims it on the next run. Deleting it costs
nothing a killed run had earned, because the incremental state a later run resumes from is
written only by a leg that finished, and a killed leg leaves sandboxes without one:
`rm -rf .stryker-tmp`. It does cost what FINISHED legs left there: each completed leg's
`incremental-<leg>.json` and `report-<leg>.json`, and `mutation-diff`'s plans and reports.
The next plain `test:mutation` of that leg then starts from scratch — which banking needs
anyway, since a floor is only recorded from a `--full` run.

**A killed `ci:local` left a registered worktree.** `git worktree list` shows it;
`git worktree prune` clears the bookkeeping and `git worktree remove --force <path>`
removes the tree.

**A killed `verify:selftest` left a copy of the tree.** It plants its defects into a
temporary copy under `$TMPDIR/hvault-selftest-*` rather than into the working tree, so a
kill costs disk rather than a dirty checkout. Delete the copy. Running `git status`
before you copy or commit anything after any abnormal end is still worth the two seconds.

**Two runs at once.** Do not. Two gauntlets collide on `.testfortress/reports/`, on port
27017 and on the Docker stack names. The realistic version of this is not two gauntlets:
it is someone running `git commit` on that checkout mid-run and firing the `pre-commit`
hook into the same tree. Treat the checkout as frozen for the duration: no commit, no
checkout, no pull, no push until the run ends.

**Editing a file counts, and `ratchet-full` is where it surfaces.** Freshness is not a
wall clock: `ratchet-check` takes the newest mtime across every tracked and
untracked-but-not-ignored file outside `.testfortress/`, and any report older than that
describes a different tree, so it is reported **STALE**. Edit one line of one file three
minutes into a two-hour run and the last gate fails naming every report the first
half-hour wrote, having compared almost nothing. It is behaving exactly as designed, and
there is no way to talk it round: re-run the gates whose reports it rejected. So make
your edits before you start it or after it ends, and if you must change something
mid-run, expect to spend another `npm run ci` on the verdict.

Measured, on the run these numbers come from: 22 reports were rejected as stale, and
because `flake.json` was one of them the ratchet **deferred** `flake.failures` rather
than comparing that run's 1 against the recorded 0. The gate that owns the number had
already failed on it, so nothing escaped, but that is the shape of what an edit mid-run
costs you: not a wrong answer, an unavailable one.

### Bring the results home

Only one file a run produces is version-controlled, and it is the real deliverable:
**`.testfortress/baseline.json`**. Everything under `.testfortress/reports/` is
gitignored and exists only on that host.

**Copying the evidence** is a plain file transfer; a release-tier run's reports come to
roughly 15 MB, dominated by `dst.log` at 3.3 MB and the flake JUnit documents at 3.2 MB
between them:

```bash
# on the remote box
tar -czf ~/hvault-reports-$(date -u +%Y%m%d).tgz -C /path/to/h-vault .testfortress/reports

# from your machine
scp user@host:hvault-reports-*.tgz .
rsync -avz --delete user@host:/path/to/h-vault/.testfortress/reports/ ./reports/
```

> **Read them before you forward them.** The transcripts carry absolute home paths,
> the machine's environment, dependency inventories and the secret scan's own findings.
> They are diagnostic output, not a publishable artifact, and sharing them is a
> decision rather than a formality. They are also **not** input to another run: never
> `git add -f` them, and never copy them onto a second machine and accept a baseline
> there.

**Pushing** is the other half, and one thing about it will surprise you. `git push`
from that box fires the `pre-push` hook, which runs the whole T0+T1 gauntlet — twenty
minutes during which git holds a single SSH connection open and idle, having already
taken the ref advertisement and not yet sent the pack. Many servers close it. The
symptom is a gate that passes, an exit that looks unremarkable and a branch still
sitting ahead; `git ls-remote` and `--dry-run` both succeed, because neither leaves a
gap, which makes it read like a permissions problem it is not. Add a keepalive to
`~/.ssh/config` on that machine:

```text
Host github.com
  ServerAliveInterval 30
```

or use `GIT_SSH_COMMAND='ssh -o ServerAliveInterval=30' git push` for one push. HTTPS
remotes are unaffected: they open a separate request for the transfer, so the hook's
duration never spans a connection.

Pushing with `--no-verify` skips the hook and the twenty minutes with it. That is
defensible on exactly one occasion — the same commit has just passed `npm run ci` on
that box, minutes earlier — and it is worth saying what it costs the rest of the time:
nothing is checked, and `.github/workflows/release.yml` re-running the gauntlet on the
hosted runner is what catches it.

### When it is over

Aborting a run means signalling the **process group**, not the shell that started it,
so nothing survives as an orphan:

```bash
kill -TERM -"$(cat "$RUN/run.pid")"
```

Then, once no run is in flight, reclaim the space. A full pass leaves twelve gigabytes
or so across four places, none of them tracked:

```bash
rm -rf .stryker-tmp        # mutation sandboxes — 8.9 GB measured
rm -rf .cache/codeql-db    # the CodeQL database, rebuilt on demand
rm -rf ~/hvault-tmp/*      # clean-room worktrees and mongod data paths
git worktree prune         # bookkeeping a killed clean room leaves behind
git status --short         # must be clean before you commit anything
```

Then the drill's containers, volumes and networks, with the three label-scoped commands
above.

**The object-storage engine leaves nothing on disk to reclaim, and that is by design.**
The test and end-to-end harnesses run it with `--rm` and three tmpfs mounts, mounting
only the committed `garage.toml` read-only, so a killed run can leave a container and
never a volume:

```bash
docker ps -aq --filter label=hvault-test=storage-harness | xargs -r docker rm -f
```

The named volumes, `hvault-s3-meta` and `hvault-s3-data`, exist only under the deployment
drill's own Compose project, which itself ends in `down -v --remove-orphans`; the
label-scoped commands above are the fallback for a drill killed before it got there. On a
real deployment those two volumes are the server's only copy of every uploaded document, so never
point a cleanup command at them by name.

Keep the run directories themselves; they are kilobytes, and `run.log` plus `exit-code`
are the only durable record that a given commit was measured on a given day.

---

## Releases

`.github/workflows/release.yml` is the only workflow in the repository. In order:

1. **`verify`** runs `npm run ci` — the same T0 + T1 gates the pre-push hook runs, not a narrower
   set — on a clean checkout. The pipeline having already run locally is not a substitute: the
   hook has documented escape hatches (see [The pipeline runs locally](#the-pipeline-runs-locally)),
   so an unverified commit can reach `main`, and re-running the gauntlet on a hosted runner costs
   nothing on a public repository.
2. **`plan`** decides whether this commit is a release, and so whether images are built.
3. **`images-amd64`** and **`images-arm64`**, each on a native runner, build `hvault-app`,
   `hvault-web` and `hvault-bootstrap` in one bake, push them by digest with no tag, pull them
   back, scan them with a digest-pinned Trivy and run them: the real `docker-compose.yml` and a real
   user journey through its one port.
4. **`publish-images`**, only once both platforms passed, joins each image's two digests into one
   multi-platform index tagged with the release version on `ghcr.io/hiprax`, and attaches a
   signed build-provenance attestation to each.
5. **`release`** checks that an anonymous client can pull every tag (a package the workflow creates
   takes the repository's visibility, but one made any other way starts private), then tags the
   commit and publishes the Release.

The logic of steps 2 to 5 lives in `scripts/ci/release-images.mjs` and `scripts/ci/lib/`, where it is
unit-tested, not in the workflow file.

**A release happens when the version says so.** `package.json` is the version of truth —
`scripts/inject-version.js` compiles it into `APP_VERSION`, which the OpenAPI document and the
signed-in release status both serve — so the tag follows it and never leads it:

```text
push to main, version unchanged     → nothing published; the workflow says so and exits green
bump package.json to 0.2.0, push    → v0.2.0 tagged and released
tags ahead of package.json          → refused, rather than releasing a version nothing reports
```

To cut a release: bump the version everywhere it appears, rename `## [Unreleased]` in
[CHANGELOG.md](CHANGELOG.md) to `## [X.Y.Z] - <date>`, and push. The Release body is that section,
verbatim; a release whose section is missing or empty fails rather than publishing empty notes.

**A named runner image.** Every job runs on `ubuntu-26.04`, named outright and never as
`ubuntu-latest`, so the image only changes when this file does; the ARM images are built on the
same release's native ARM image, `ubuntu-26.04-arm`, and only they are. The pinned `actionlint`
predates both labels, so `.github/actionlint.yaml` declares them, and nothing else; delete the
file once an `actionlint` release knows them.

**Rehearsing a release.** Dispatching the workflow by hand with `stage_images` ticked runs the
gauntlet and both image jobs, and pushes the images by digest only: no tag, no attestation, no
Release, from any branch. It is how a change to the image build is tried before it ships. Its
digests carry no tag, but anyone who can see the packages can pull them the moment they are
pushed. A dispatch tags and releases nothing from any branch but `main`.

**Least privilege, and pinned tools.** Only the `release` job can write to the repository, and
only the image jobs can write packages: the gauntlet job, which installs every dependency and runs
third-party code, gets a read-only token and does not keep it in its checkout, and the image jobs
run nothing on the host but this repository's own scripts and, to sign the images' provenance,
GitHub's own attestation action. The BuildKit image they build with is
pinned by digest. Every action is pinned to a full commit SHA, every tool the
workflow downloads itself (`actionlint`, `hadolint`, `oasdiff`, `gitleaks`, `osv-scanner`) is checked against a SHA-256
committed in the workflow, `diff-cover` comes from a hash-locked requirements file, and the npm
tree is pinned by the lockfile's integrity hashes. Moving any of those pins is a deliberate edit;
CONTRIBUTING.md, "Refreshing the release workflow's pins", is the procedure. Some things the
gauntlet fetches are NOT pinned by a hash committed here, and SECURITY.md lists them: the runner
image, the Node toolchain, the Playwright browsers and the system packages they install, the
Alpine packages `apk upgrade` pulls into the images the image gate and the release build (their
base images are pinned by digest), the vulnerability database Trivy fetches (the scanner itself is
pinned by digest), and the MongoDB binary the tests download.

Tags are ordered numerically, not lexically (`v1.10.0` is above `v1.9.0`). If HEAD is already
tagged, no second tag is minted but the Release is still reconciled, so a run interrupted between
the two heals on the retry. The workflow never commits back to the repository, and it cannot
trigger itself.

**Mind the job's 90-minute limit when merging a large branch.** On `main` the per-change gates
measure `HEAD~1..HEAD`, so a merge or squash commit that carries a whole long-lived branch makes
`mutation-diff` measure all of it: this 104-file branch measured 21m 00s for that gate alone and
49m 22s for the whole `npm run ci` on a four-core machine, and a hosted runner may be slower. Merge such a branch fast-forward (its last commit is the subject),
or raise `timeout-minutes` for that release, rather than letting the job be cut off mid-gate.

Every user-visible change is recorded in the **[changelog](CHANGELOG.md)**
([Keep a Changelog](https://keepachangelog.com/en/1.1.0/), [SemVer](https://semver.org/)).

---

## Contributing

Contributions are welcome — start with **[CONTRIBUTING.md](CONTRIBUTING.md)**.

The short version: fork, branch, write the change **with tests**, run `npm run ci` until it is
green, and open a pull request. The `pre-push` hook will run the full pipeline for you whether you
remember to or not.

**Found a vulnerability?** Do not open an issue. Follow **[SECURITY.md](SECURITY.md)** and report
it privately.

---

## License

[MIT](LICENSE) © Hiprax

<div align="center">
<br/>

**H-Vault** — because the server should never need to read your passwords.

</div>
