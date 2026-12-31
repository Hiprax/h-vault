# Security Policy

H-Vault stores passwords, secrets and private notes. Security reports are the most
valuable contribution this project can receive, and they are treated accordingly.

## Reporting a vulnerability

**Please do not open a public issue for a security vulnerability.**

Report it privately through GitHub Security Advisories:

**[→ Report a vulnerability](https://github.com/Hiprax/h-vault/security/advisories/new)**

(Repository → **Security** → **Advisories** → **Report a vulnerability**.)

The report stays private between you and the maintainers until a fix is published.

Please include, as far as you can:

- The version, commit or tag you tested.
- How the instance was deployed (Docker stack, PM2, local dev) and anything unusual
  about the configuration.
- A description of the impact — what an attacker gains, and what they need in order
  to get it.
- Reproduction steps, a proof of concept, or the specific code path you believe is
  wrong. A pointer to the exact file and line is worth more than a scanner export.

### What to expect

| Stage              | Target                                                       |
| ------------------ | ------------------------------------------------------------ |
| Acknowledgement    | Within 72 hours                                              |
| Initial assessment | Within 7 days — severity, whether it is accepted, next steps |
| Fix and disclosure | Coordinated with you; critical issues are prioritised        |

You will be credited in the advisory and the release notes unless you ask not to be.
There is no bug bounty — this is an unfunded open-source project — but genuine reports
are always welcomed, investigated, and answered.

## Supported versions

H-Vault is pre-1.0. Only the latest release receives security fixes; there are no
long-term support branches.

| Version | Supported |
| ------- | --------- |
| 0.25.x  | Yes       |
| < 0.25  | No        |

## Threat model

Being explicit about what the design does and does not defend against is part of the
security posture, not a disclaimer.

### What H-Vault protects against

- **A compromised or hostile server, and a stolen database.** Vault items, item names,
  folder names and password history are encrypted client-side with AES-256-GCM under a
  key the server never sees. The master password never leaves the browser: the server
  stores only a bcrypt hash of a derived auth value, and the vault key only as ciphertext
  it cannot unwrap. A full database dump yields ciphertext. Stored documents are the same
  bargain in a different shape: the bytes are sealed in the browser under a per-document
  key the vault key only ever wraps, and the filename (and the original one), type, tags and
  note are sealed with them, so a dump of the database and the storage service together yields ciphertext, a
  wrapped key and a set of sizes. **A hostile server cannot reorder, truncate, or splice one
  document into another either** — a segment's position and an end-of-file marker are inside
  its nonce, and the document's id is inside every key derivation, so each of those
  tamperings makes the decryption fail rather than producing plausible bytes. Because a
  segment's nonce is derived from its position, a resumed upload re-reads the file and stops
  unless every slice is byte-identical (by SHA-256) to the one first encrypted at its
  position, so one nonce never encrypts two different plaintexts. **Vault
  entries are bound the same way**: every entry field the app writes (a restore is the one
  exception, below) is sealed to its entry,
  its field and its item type, so one moved elsewhere is refused (the limits of that are under
  _What it cannot protect against_). **No keyed hash of an item's or a folder's name is
  stored**: a name exists on the server only as ciphertext under a fresh random IV, so the
  stored rows do not show which entries share a name. An earlier release stored such a hash;
  migration v5 removes it from every row and drops every index over it when this release
  first starts. What it cannot reach: a backup or export made before the upgrade still
  carries the old hashes (a restore or import ignores them); so does any copy of the database
  taken before the upgrade (a dump, a volume snapshot), and so does a replica set's operation
  log (the Docker stack runs one), which keeps the recent writes that stored them until it wraps;
  and an entry written in
  the seconds of a rolling restart by a server process still running the earlier release keeps
  the hash it was given, at rest, until the entry is deleted (no list, read, update answer,
  export or backup returns it).
- **A passive network attacker.** All traffic is expected to run over TLS terminated by
  your reverse proxy, and the vault payloads are already ciphertext underneath it.
- **Copies of API answers kept by a cache.** Every response the application sends under
  `/api/v1`, refusals included, carries `Cache-Control: no-store` (with `Pragma: no-cache` for
  HTTP/1.0 caches), so neither the browser's disk cache nor a compliant proxy between it and
  the server keeps a profile, a page of ciphertext or a wrapped key after the tab is closed.
  This holds on the PM2 path too, which has no inner Nginx to add it. (Answers Node or a proxy
  produce before the request reaches the application, such as a malformed-request 400 or a
  gateway error, carry no account data.)
- **API requests caused by another site's pages, or by the isolated document viewer.** The API
  refuses, with 403 and before any handler runs, every request a browser marks
  `Sec-Fetch-Site: cross-site`, whatever it asks for: an image, a script, a stylesheet, a form,
  a navigation. Every request the document viewer's sandboxed frame causes is marked that way,
  since its origin is opaque. The application's own requests are `same-origin`; a client that
  is not a browser (a health probe, a metrics scraper) sends no such header and is not affected,
  and a browser too old to send it falls back on the session cookies being `SameSite=Strict`
  and on the CSRF token, as before. Browsers send this header only over HTTPS (or to the
  local machine), so this protection, like the opener isolation described under the document
  viewer, depends on the TLS this guide already requires.
- **Mail intercepted between this server and its SMTP relay.** The connection to the relay
  must be encrypted (STARTTLS, TLS 1.2 or later, certificate verified against the public roots
  or the CA in `SMTP_TLS_CA`) before the server authenticates or sends a message, so a relay
  that offers no TLS, or a network attacker who strips its STARTTLS advertisement, gets
  neither the SMTP password nor a verification, password-reset or unlock link: the send fails
  and the server reports the relay at startup (a relay that starts failing later shows up as
  failed sends in the log). **What this does not cover:** a relay whose `SMTP_HOST` is a
  loopback IP address (`127.0.0.1`, `::1`) is exempt by default, because that connection cannot
  leave the machine (`SMTP_REQUIRE_TLS=true` removes the exemption); a NAME is never exempt,
  `localhost` included, because the mail library resolves a name through DNS first, so whoever
  answers that query would decide where the connection goes. `SMTP_REQUIRE_TLS=false` switches
  the requirement off entirely, `NODE_TLS_REJECT_UNAUTHORIZED=0` in the environment turns
  certificate checks off for the whole process (the server warns at startup when it sees it),
  and what the relay does with the message after it (onward delivery to the recipient's
  provider) is outside this server's control.
- **One-time tokens in logs and history.** The verification, password-reset, unlock and
  backup-recipient confirmation links carry their token in the URL fragment (`#token=…`), which
  a browser never sends to a server: it appears in no request line, so neither Nginx tier's
  access log nor this server's request log receives it, and it is never forwarded in a
  `Referer`. The page reads it, removes it from the address bar (so the session-history entry
  and a later bookmark no longer hold it; a browser's own record of visited URLs may still hold
  the link as first opened, on that device only) and sends it in the body of one POST, where the
  request logger masks it. A link in the older form, with the token in the query string, is no longer
  accepted: the page removes the token from the address bar and sends nothing.
- **Going round the proxy, and deployments that silently run with their brakes off.** Outside
  Docker the server listens on `127.0.0.1` unless `HOST` says otherwise, so on the PM2 path only
  processes on the same machine (the local Nginx among them) can reach it, and the documented
  `TRUST_PROXY=loopback` trusts that proxy by its address rather than by a hop count a direct
  client could exploit to choose its own address. A process on that same machine has a loopback
  address as well, so it can go round Nginx and state any client address it likes, for the rate
  limits and the audit log alike: only run the application where you trust the local accounts. Two misconfigurations are detected rather than
  guessed at: a start in development mode (`NODE_ENV` unset or `development`: every rate limit
  off, weaker cookies) and a production server receiving proxied requests from a local or private
  address with `TRUST_PROXY` unset or `0` (every client sharing one rate-limit bucket and audit
  address). Each is logged once and reported on the token-gated `/api/v1/metrics`; the public
  `/api/v1/health` answers with the same fields in every mode, so it names neither the mode nor
  the version. **They are reported, not refused:** the server still starts and serves in both
  cases, and an operator who sets `HOST=0.0.0.0` or a numeric `TRUST_PROXY` outside Docker is
  trusted to mean it. The detector sees only a proxy on a loopback or private address, and under
  PM2's cluster mode each worker keeps its own gauge.
- **Credential stuffing and online guessing.** Rate limiting, account lockout with progressive
  delays, and 2FA — with the lockout and 2FA paths deliberately built so they do not leak
  whether an account exists (registering an address can still tell; see _What it cannot protect
  against_). **An attempt is counted before it is checked.** The count goes up
  first, in one database write, and is taken back if the password or code turns out right, so
  guesses sent at the same moment share one budget like guesses sent one after another. Two
  costs are accepted: when the wrong passwords already counted and the sign-ins being checked at the
  same moment together exceed ten, a right password among them can be refused as if it were wrong
  (after a lockout that has only been waited out, two at once are enough); and a server that stops
  between the two writes leaves one attempt counted.
  **A sign-in does not show in the delay.** The delay follows the tries at an address that were
  refused as a wrong password, whether or not the address is registered, and ends 15 minutes after
  the last one: no sign-in shortens it, and a browser with a live device proof for the account
  neither waits nor adds to it. **Each factor has its own lockout.** Ten wrong passwords lock the
  password step; ten wrong two-factor codes, counted at every place a code is checked (the 2FA
  sign-in step, turning 2FA off, regenerating backup codes, deleting the account), lock the
  second-factor step. A wrong password never counts against the second factor and a wrong code
  never counts against the password, so ten wrong codes can no longer turn the password step
  into an oracle that confirms the password. Short of a lockout, a sign-in clears a counter only when it actually
  **completes**, never merely by a correct password (which would let anyone already holding one
  reset the second factor's brake between batches of guesses), and never while that factor's own
  lockout is running; other things clear one too. A lockout that has genuinely been waited out is
  discharged at its own step: the password's by the next correct password, the second factor's
  by the next code check after a proven master password, before that code is read (so a wrong
  code there is the first of a fresh ten); reaching either costs the full lockout duration.
  That factor's emailed unlock link clears it, a password reset clears the password's, and
  turning two-factor off or enrolling a new authenticator clears the second factor's.

  **Guessing the master password from inside a session.** The requests that re-check the master
  password (changing it, 2FA changes, deleting the account, export, a key rotation, deleting
  unreadable entries, backup setup and changes, security email preferences, invitations) share
  one budget per account of 10 per fifteen minutes, 960 a day, with every request counted;
  unlocking the vault allows 5 per five minutes, 1,440 a day. Neither feeds the sign-in lockout,
  so someone holding a stolen, live session can make about 2,400 online guesses a day between
  the two, each costing them a full key derivation, and every wrong one on a re-check is audited
  (`password_verification_failed`). The re-check budget was 5 until 0.19.0; it was raised because
  counting successful requests stopped ordinary use, and a mistyped password now costs one attempt
  rather than two (the app no longer refreshes the session and sends the same wrong proof again).

  **What a password lockout costs a stranger, and what it costs you.** While the password is
  locked, every sign-in that does not present a live device proof for the account gets exactly
  the answer a wrong password gets — the same status, message, delay and audit row — **whether
  or not the password was right**, so no answer during a lockout tells the guesser that a guess was correct
  (the account owner is told, by email only; see "Security emails to the account owner"). Each
  such attempt is counted and audited, and the accounting is bounded: the counter stops at the
  threshold, the deadline is pushed out at most once a minute while the attempts continue, and
  the attempts of one minute are recorded as **one** audit row with a count (carrying the first
  attempt's address and browser). The honest bound on
  the denial of service is therefore this: **someone who knows your address can keep new,
  unrecognised browsers out of your account for as long as they keep guessing**, in thirty-minute
  windows that are renewed while the guessing goes on. It costs them very little: one attempt
  during a lockout, once its first minute has passed, pushes the deadline out to thirty minutes
  from then, and the ten failures that started it do not expire on their own, so after a lockout
  lapses unused a single wrong password locks the account again at once. About one request every
  half hour keeps it locked, until a correct password reaches the account while it is not locked,
  the unlock link is used, or the password is reset. What they cannot do: learn from any
  answer whether a password is correct (the one residual is timing measured after the answer,
  described under "Security emails to the account owner"), end or freeze a session you already have (a lockout never refuses a
  session refresh), or lock out a browser that holds a live device proof for the account (one
  left by a completed sign-in on this version and used within the last 30 days, not since
  revoked). Such a browser holds a **device proof** (the `__hv_device` cookie, described below) and signs in
  normally during a lockout, without clearing it. And the emailed **unlock link** does two
  things: it ends the lockout, and it hands the browser that follows it a single-use proof valid
  for ten minutes, so that browser can sign in even if the guessing re-locks the account a
  second later. The link is tied to the **lock episode** rather than to the moment the lockout is
  due to end, so the link already sent keeps working however long an attacker grinds, and a
  fresh one is sent only when the outstanding link would expire before the lockout it covers —
  at most one new link about every half hour, which stops that guarantee from becoming a
  mail-flood vector. The link a replacement supersedes stays valid until its own hour is up, so
  two can verify at once; that is harmless, because links naming one episode are one capability,
  and spending either ends the episode and kills the rest.

  **A second-factor lockout** is reachable only by someone who has the master password, so it
  is answered differently: the 2FA step says the account is locked (the password is already
  proven there, so the answer confirms nothing new), the owner is emailed that their master
  password was entered and the code then failed, and the remedy that actually evicts such a
  person — changing the master password from a session you already have — keeps working,
  because a second-factor lockout never refuses a session refresh either. Its own link unlocks
  the second factor only. A browser trusted to skip the two-factor step (see "Remember me and
  trusted devices") never reaches that step, so it still signs in during a second-factor
  lockout.

  **A proven password buys one sign-in.** For an account with 2FA, a correct password is answered
  with a challenge that lives five minutes, and each sign-in gets its own. The first exchange of
  a challenge that presents a correct code consumes it. Presented again afterwards, the spent
  challenge is refused before its code is even read, so nothing is counted and no code is spent.
  Of two exchanges sent at once on the same challenge, both can pass that check and have their
  codes checked, but only one can consume the challenge; the other is refused before its code is consumed, so it spends no backup
  code (a wrong code sent in that race is counted like any other). One correct password
  therefore yields one session, never several, whoever holds the challenge. Using one challenge
  does not cancel another that was never used; that one still works until it expires. A password
  reset or change, "log out everywhere" and a detected copy of a session cookie do cancel every
  challenge open at that moment, so a correct password proven before them can no longer be turned
  into a session minutes later. A sign-in already under way at that moment can still complete: one
  whose password check is running can still be handed a challenge, and one that has already
  consumed its challenge can still be handed its session, as a sign-in on an account without 2FA can. A code that
  another sign-in spends in the moment between this exchange consuming its
  challenge and spending the code leaves the challenge spent, and the answer says so (start the
  sign-in again), not "wrong code". A wrong
  code does not consume a challenge, so a typo costs nothing but the retry. A six-digit code is
  checked only as an authenticator code and anything else only as a backup code, so a wrong
  authenticator code costs the server no backup-code hashing.

  This matters more here than it would elsewhere, because resetting the master password mints a
  new vault key, so "just reset it" is not a recovery path: nothing stored before the reset opens
  afterwards, unless encrypted backups were set up first (see
  [After a master password reset](#after-a-master-password-reset)); the sign-in page,
  the forgot-password page and the lockout mail all point at the unlock link instead. The
  credential budget is kept separate from the budgets for token refresh and vault unlock, so that
  ordinary use of the app can never spend the allowance you need in order to sign in. No budget
  ahead of a handler is keyed on anything the caller chose (a header, a cookie, a rotating token,
  a submitted e-mail): a key the caller picks is a fresh bucket per request, and a key naming a
  victim is a budget anyone can spend on the victim's behalf. That is why there is no per-account
  limit on sign-in any more: keyed on the submitted e-mail, it let twenty requests from anywhere
  refuse the owner's correct password on every device, and it braked nothing the handler's own
  lockout does not. The sign-in tiers are keyed on the address, and the refresh tier on the
  address alone. Every tier on an authenticated route keys on the account instead, because the account id comes from a
  verified token: neighbours behind one address never spend each other's budget, and an attacker
  holding a session cannot buy a fresh budget by moving to another address. That covers the
  heavy-operation tier and the confirmation of a new 2FA setup. It also covers every vault-item,
  folder and document write: each one leaves an audit row, so each is bounded per account, at a
  ceiling sized for the app's own one-request-per-row bulk actions. That sizing is a trade, stated
  here: a session can trash and then permanently delete every document an account holds within
  one fifteen-minute window (as it already could every vault item), and documents are not in the
  backups the server makes, so a stolen session is enough to destroy the server's copy, whether or
  not the vault is unlocked: deleting a document needs no key. Only a full backup the owner saved
  earlier still holds them. A smaller budget would
  only make the app's own bulk Delete forever stop part-way through for a legitimate user. That bounds how fast one account can
  grow the log; how large it can grow is bounded separately (see **The audit log's size** below).
  Getting the key wrong on any of these tiers turns a limiter into a lockout of the legitimate
  user, an open door for the attacker, or both. Every IP-keyed tier buckets IPv6 by its **`/64` prefix** rather than by
  the individual address, because a single routed IPv6 allocation hands one attacker 18
  quintillion addresses: keyed on the full `/128`, an IP-keyed limiter is not a limiter at all,
  it is a counter that never reaches two. That aggregation happens inside the library that
  parses the address, so it is a dependency this project deliberately keeps current — the
  advisory that stood in exactly that code path (`ip-address`, reachable from every rate-limit
  key) is cleared, and the `/64` bucketing is pinned by a test rather than left to a default.

- **A copied session cookie.** The refresh cookie is httpOnly and is replaced at every refresh,
  which spends the old value. When a spent value is presented again (the browser it was issued to
  and a copy of it both refreshing), the server treats that sign-in as stolen: it ends every
  session of that sign-in, revokes every trusted device and device proof on the account, cancels
  every sign-in still waiting for its two-factor code, emails the owner (unless they turned that
  email off, which takes the master password), and writes a security audit entry,
  `token_reuse_detected` (shown as "Stolen Session
  Detected"), with the address and browser that presented the spent value, the browser the
  sign-in was issued to, and how many sessions and trusted devices it revoked. The entry never
  holds a token, a hash of one or the sign-in's identifier (only a short hash of it). A detected
  replay is recorded even when replays race: the same value replayed twice at once records one
  entry, and two different spent values of one sign-in replayed at the same moment can record one
  each; an entry's counts may miss what a replay racing it revoked first. What can still leave no
  entry: a failure to write the audit row itself (it is logged), and the spent values being gone
  because the sign-in was ended first, by the owner or by whoever holds the copy (next point). A
  spent value is remembered for 7 days unless that happens; one presented after it is forgotten is
  simply refused, with no entry, no mail and nothing revoked.
  An access token already issued to the copy is not revoked: it keeps working until it expires
  (`JWT_ACCESS_EXPIRY`, five minutes by default).
- **Ending a session ends all of it.** A session changes its cookie at every renewal, so what is
  ended is the sign-in and not one cookie, including a session that has renewed since the page was
  read and one that is renewing at that very moment.
  - **Revoking an entry** on the Sessions page ends that sign-in and no other. **Signing out** ends
    the browser's own sign-in, together with any copy of its cookie that has been renewed elsewhere.
  - **"Log out everywhere" and turning two-factor sign-in on or off** end every other sign-in. They
    spare the browser that asks, but only while its own cookie is unspent: if a copy of that cookie
    has been renewed elsewhere, the copy's session ends with the rest, and the browser's next
    renewal is reported as a stolen session, as above.
  - **A password change and a reset** end every session, the asking browser's included.
  - **The operator's command `end-sessions`** ends every session of one account or of all, together
    with trusted devices, device proofs and sign-ins waiting for a second factor, and leaves one
    entry in the audit log of each account. New JWT secrets do not do that: they end access tokens,
    not sessions. It belongs into every restore of a database dump, because a dump brings back the
    sessions of its day, those ended since included (README, "Restore").

  Ending a sign-in also forgets its spent cookies, and with them the means to recognise a copy
  later. So a sign-in that a copy had been renewed from, once it is signed out or revoked, is over
  for the copy as well, but no theft is reported, whoever ended it: the audit log then shows only
  the sign-out or the revocation, and trusted devices and device proofs stay as they were. One
  spent cookie is kept, so that the report still comes: the asking browser's own, when it ends
  the copy's session from the Sessions page, with "log out everywhere" or by turning two-factor
  sign-in on or off. If you were signed out and cannot say why, look at the audit log, and change
  your master password if it shows a sign-out or a revocation that was not yours.

  What else remains: a copy of the asking browser's cookie that has not been renewed yet, or whose
  renewal is still under way, is spared with that browser by "log out everywhere" and by turning
  two-factor sign-in on or off. It stays usable until the browser next renews, which is then
  reported as above when the copy was renewed first, within the 7 days a spent value is remembered. A sign-in that read the account just before
  two-factor sign-in was turned on, and completes just after, keeps its session. If another tab
  renews the session in the very moment you ask, the asking browser can be signed out as well and
  signs in again. Access tokens already issued work until they expire; only a password change or a
  reset ends them at once.

- **Signing out beside a second account.** All tabs of a browser profile share one refresh cookie,
  so after a second account signs in from another tab the cookie is that account's session. A
  sign-out ends a session only when it belongs to the account signing out; when the cookie is
  another account's, that session and both cookies are left as they are. The other tabs are told
  which account signed out by a hash of its id, and only that account's tabs sign out. The first
  account's own session then stays valid on the server until it expires, although the browser no
  longer holds its cookie. To end it sooner, sign in to that account again and revoke it on the
  Sessions page. A tab still open for the first account learns of the switch the next time it
  renews its access token (they last `JWT_ACCESS_EXPIRY`, five minutes by default): the new token
  names the other account, so the tab drops it, signs out locally and says why. Until then it
  works with the token it already has, which is its own. The accounts share one browser profile
  and its storage, so the other account's tab can still be sent to the sign-in page by a reload.
  Deleting an account follows the same rule for the cookies: it ends every session of the deleted
  account and leaves another account's cookies in place.
- **A sign-out the server never hears of.** Ending a session on the server takes a valid access
  token, which a page never stores and which lasts `JWT_ACCESS_EXPIRY` (five minutes by
  default). A page that holds none, after a reload for example, renews it first and then signs
  out. It waits at most five seconds for the server and then signs out in the browser only: the
  keys and the vault are gone from the page, but the session stays valid until it expires (7
  days after its last renewal, or up to 30 days when remembered), for anyone who holds its
  cookie: a copy of it, or this browser itself, which can still have it (worth knowing on a
  shared computer). That is what happens when the server cannot be reached or refuses, when a
  renewal in this tab or another is not answered within a few seconds, when the computer's clock
  is more than a minute behind, when the page can no longer tell which account it is signed in
  to, or when another tab of the account signs out at the same moment and is itself not heard.
  A renewal already on its way is not called back, because its answer may carry the browser's only
  valid cookie: when the server answers it after those five seconds, the session it renewed goes on
  as a new one that nothing ended, valid just as long.
  To end such a session, sign in again and revoke it on the Sessions page. Signing in, signing
  out and renewing all change the one session cookie, so the tabs of a browser send these
  requests one at a time. The wait is limited (ten seconds; three for a sign-out that holds a
  valid token) and then the request goes ahead: a renewal stalled for longer, or a sign-out sent
  beside a slow sign-in, can still replace or clear the cookie of that sign-in, which then ends
  when it next has to be renewed. It cannot hand that tab another account's session, because the
  owner of every renewed token is checked.
- **The audit log's size.** A rate bounds how fast the log grows, not how large it gets, so the
  log is also bounded by size, and its entries come in two classes. **Activity** entries (what an
  account did to its own items, folders, documents and backups, and each vault lock and unlock) are capped at **100,000 per
  account**, oldest removed first: an hourly maintenance job trims every account back to the cap,
  and the server also trims an account on every hundredth such entry, so an account can sit above
  the cap by at most about an hour of its write ceilings (longer only on an instance so large that
  one pass over every account takes more than its nine-minute budget). A run of identical metadata-only edits (a
  favourite toggled, a folder moved or reordered) from one address and user agent, each within a
  minute of the last, is recorded as one entry with a count; an edit that changes an item's or a
  folder's encrypted contents always gets an entry of its own, and edits from two different
  addresses or user agents never share one (two browsers behind one address that send an identical
  user-agent string can). **Security** entries (sign-ins and sign-outs, password, 2FA, session and trusted-device
  events, among them a replayed refresh token, recorded with the address that replayed it and the
  browser the sign-in was issued to, exports and imports, backup setup, download and restore, settings) are never trimmed and
  never merged, so flooding edits can push out only older activity (older vault lock and unlock
  entries among it), never a sign-in or any other security entry. The exceptions are the entries a stranger can cause, which are capped
  separately at 5,000 per account and trimmed the same way. The residual, stated at its size:
  every other security entry takes the account's password or a signed-in session, and is bounded
  only by its route's rate limit and the retention period (365 days by default), not by a cap. A
  session can write, without re-entering the master password, sign-outs, session and
  trusted-device revocations and settings changes (one shared budget of 60 a minute, up to 86,400
  a day), imports (60 per 15 minutes, 5,760 a day), backup downloads (10 per 15 minutes, shared
  with the other heavy operations, 960 a day), backup restores and failed password checks (one
  budget of 10 per 15 minutes, 960 a day) and failed unlocks (5 per 5 minutes, 1,440 a day): about
  95,500 entries a day at most. Their details hold only short fixed words, setting names, counts or an id, and the
  browser's user agent is cut at 512 characters, so such an entry takes about half a kilobyte with an
  ordinary browser and about 2 KB at most: about 50 MB a day, 200 MB at worst, before the database's
  compression and its indexes. Anyone who knows the master password can also write sign-in
  entries, and those are limited per client address (20 per 15 minutes), not per account, so an
  attacker who holds the password and many addresses can grow an account's log further. Both are
  stated here rather than closed: capping them would mean trimming records of how the account was
  used.

  How large one entry can be is limited as well: its details take at most 8,192 bytes, and larger
  ones are replaced by a note that they were left out, with the item or folder the entry is about
  if it names one. A restore records how many entries it skipped for each reason, and no text from
  the uploaded file. Earlier versions listed every skipped entry, some of them with whatever id the
  file gave them, which could make one audit entry as large as 16 MB. The audit log page still
  shows those audit entries, without the lists; the lists stay in the database until the retention
  period ends.

- **One account reading or changing another's data.** Every route that takes an id scopes its query
  to the authenticated user, and that is asserted **exhaustively rather than by sampling**: the
  route table is built from the real Express router — so a route added tomorrow appears in it
  automatically and cannot be forgotten — and every id-taking route is driven with a second
  account's credentials against the first account's resource. Both halves are checked, because only
  the second one is the security property: the request is refused, **and** the target is unchanged
  afterwards. A 404 that deleted the row on the way out would pass the first check on its own.
- **A value you control selecting a code path on the server.** Cookies are decoded before they
  reach the application, and a specially shaped value arrives as a number or an object rather than
  the text that was sent — so a cookie is treated as a value only where it is genuinely text, and
  that narrowing has exactly one definition that every reader goes through. A cookie the server
  cannot read behaves **exactly as an absent one**, everywhere: not as a server error, and not as a
  distinguishable rejection that would confirm the probe was understood.
- **Backup theft.** Emailed and downloaded backups carry no name or content of an entry, and no
  folder name, in readable form: those are ciphertext under the vault key, and the copy of that vault
  key they carry for a cross-account restore is sealed under a _separate_ backup password. Tags, entry
  types, favorites, dates and the folder structure are readable in the file, as they are in the
  database (see _Metadata_ below). The file also carries the
  vault key sealed under your master key, so whoever holds a copy can attack either password
  offline (see _A weak master or backup password_): a backup file is as strong as the weaker of
  the two. A backup you
  **download from the browser** additionally carries an HMAC-SHA256 integrity signature,
  computed under a key separated from the backup wrapping key by HKDF, and only after the
  browser has checked that the file carries the vault key the session holds and the backup
  key block the entered password opened. A backup that
  **arrives by email** — the scheduled one, and the one the Back Up Now button sends — does
  not: it is assembled on the server, which has neither the backup password nor the key
  derived from it, so there is nothing there to sign with. That is why restoring an emailed
  backup asks for confirmation; see the next bullet for what the confirmation means.
  A **full backup**, saved from the browser, carries the account's documents in the same form
  (each still sealed under its own key, wrapped under the vault key) and is signed the same way;
  see **Full backup**.
- **A stolen session redirecting your backups.** Where mailed backups go changes only with your
  master password, and no address other than your own receives one before it has confirmed; see
  [Where mailed backups go](#where-mailed-backups-go).
- **The wrong file.** A file that holds no list of items or folders is no backup, and the page
  refuses it as soon as it is read, before anything is sent. Of any other, the page sends the version, the date and the fields
  of each item and folder that a restore stores, each by name, so readable text somebody added to
  the file as a field of its own never leaves the browser.
- **Tampered backup files.** Restore rejects dangling and self-referential folder links,
  and breaks any folder cycle a malicious file plants. It also checks the integrity
  signature before anything is sent — but the sentence that matters is **which key it is
  checked against**, because a signature is only evidence if the key that verifies it is
  one the file did not supply. A backup file carries a copy of the wrapping-key block it
  was written with, and restore genuinely needs that copy — a backup from another account
  seals its vault key under it and nothing else can open that — so both are unwrapped
  wherever the entered password opens them, and **the order the signature is offered to
  them is the control**: the account's own stored key first, and the copy carried inside
  the file only after the account's key has disagreed. That gives three outcomes, and only
  the first is silent.
  A signature that verifies under the account's own key restores unremarked. A file
  carrying **no** signature, and a file whose signature verifies **only** under key
  material the file itself carried — a backup from another account, or one taken before
  the backup password was changed — are both restored only after an **explicit
  confirmation** that names which of the two it is; until that is answered, nothing is
  sent. None of this decides which key opens the rows: once the file is accepted, each row is
  tried with the vault key from the file's master-key wrapper, then the one from its backup
  copy, then the session's own, and AES-GCM refuses a wrong one. A key taken from a file only
  ever opens that file's rows; it never becomes the account's.
  A signature that no available key agrees with is refused outright, and the refusal
  deliberately does not claim tampering, because a file signed under a backup password
  other than the one entered fails in exactly the same way and nothing in the browser can
  tell those two apart. Two limits, stated rather than implied. The account's key anchors
  this only because the **file** cannot influence it: it reaches the browser from the
  server over an authenticated session, so a server that is itself hostile is outside what
  this defends — see the first bullet under "What it cannot protect against". And the whole
  control is **client-side** by necessity, because the restore request carries only a
  conflict strategy, the rows, the file's version and date, and the vault-key generation, and a server that cannot see
  your backup password cannot verify a signature keyed from it. What it protects is a file
  you were handed; what it does not protect is an account whose credentials someone else is
  already driving the API with.
- **Irreversible loss of your own data through the app itself.** This is an availability
  property, and zero knowledge is precisely what makes it a security concern: because the
  server holds no plaintext, a decrypted blob the client overwrites incorrectly is gone —
  there is nothing to restore it from and nothing to diff it against. Three controls stand
  in the way, all three on the **editing and import paths** specifically. An item's
  contents are validated against their format before being encrypted, so a value the
  vault would not be able to read back is refused at the save rather than stored and
  discovered on the next read — and the same limits are now applied in the editor as
  well, so the common cases are caught against the field being typed into rather than
  at the moment of saving. Saving an item preserves every stored field the editor does
  not itself render, instead of rewriting the item from just the fields on screen; that
  preservation stays in place even though the fields that motivated it now have editors
  of their own, because it is what makes the next field added to an item type safe by
  default. And an item whose contents cannot be decoded is read-only in the sense that
  matters: nothing offered for it rewrites the contents. Move, favourite, delete and
  restore rewrite no ciphertext at all; rename rewrites only the separately-encrypted
  name and does not put the contents in the request; and the editor — which would
  rewrite all of it from a placeholder — is unavailable.
  An import also removes data on purpose in a few stated places (a value longer than its field
  can hold, as before), and the custom-field limit is the largest of them, so it does so in the
  open: when an entry has more custom fields than `CUSTOM_FIELDS_LIMIT` allows, the extra text and
  yes/no fields become lines in the entry's notes, extra HIDDEN fields (and a hidden value too
  long to store) are dropped rather than written out in clear (their names, never their values,
  are reported), and the import lists exactly what it will move or drop before anything is saved
  (it can be cancelled) and again afterwards. The limit never cuts an entry an import overwrites
  below the custom fields it already has; the overwrite itself still replaces the entry with the
  file's version. It applies to H-Vault's own export files too; backup restore is not an import
  and is never cut.
  Two limits, stated rather than implied. This is not a vault-wide integrity check:
  backup restore and vault-key rotation re-encrypt your data as an opaque blob and
  deliberately do not inspect its format, because they must carry through content this
  version may not understand. And none of it substitutes for the encrypted backups
  described above — keep them.
- **One account denying the file store to every other account.** An upload is sent in 8 MiB
  pieces, and the server buffers only a small fixed number of them at a time, because that
  product is the memory a single process spends on uploads and it has to fit the container it
  runs in. The slot is taken **before** the piece is read, which is the only order in which
  the bound means anything — a slot taken after 8 MiB has been buffered bounds nothing — and
  it was also what made the budget cheap to exhaust: a request that declared a length and
  then sent nothing held a slot without a file, an upload, a byte of storage or a unit of
  quota, and enough of them from one account made every other account's uploads wait. Two
  bounds now stand in the way, and they are different in kind. **A share**: one account may
  hold at most three of the four slots, so it can never be every other account's reason for
  waiting; anything past its share is refused at once with a retry-in-a-second rather than
  queued, because queueing a caller past its own share is how one account turns a refusal it
  earned into a pile of sockets. That share is the number of transfers the server lets one
  account open, and a transfer sends its pieces one at a time, so the app can never reach it.
  **And a deadline**: a piece whose bytes have not all arrived within sixty-four seconds by
  default is dropped (one piece at the slowest upload speed this deployment stands behind;
  operators can raise it with `DOCUMENT_PART_BODY_TIMEOUT_MS`, never past the server-wide
  receive deadline) rather than being waited on for the runtime's five-minute default. The
  deadline covers only the **arrival** of the data; a piece already delivered is never
  interrupted while it is being stored, so a slow storage service costs throughput rather than
  transfers. A piece's slot is given back only when the server has **finished** with it, not
  when the connection closes: a piece whose sender disconnects while it is being stored is
  still in memory until the storage call returns, and releasing its slot at that point would
  let one account keep more pieces in memory than its share by disconnecting. The share is per
  account, so it does not stop **two accounts acting together**: at three slots each they can
  hold all four between them, one piece after another for as long as their rate limits allow.
  Neither bound is a substitute for the reverse proxy in front of the application, and neither
  is a defence against a distributed flood: what they bound is what **one authenticated
  account** can cost everyone else.
- **One account exhausting the server's memory through the two large uploads.** A backup
  restore and a vault-key rotation each accept a body of up to 30 MB, which the server must
  hold and parse whole. Both were rate limited per account per fifteen minutes (then five
  attempts, now ten, one budget with every request that re-checks the master password), but the
  limit ran **after** the body had been read, so it bounded how many were
  answered rather than how many were buffered. The limit now runs first, and the process
  admits only **two** of these requests at a time, with the rest waiting before their body is
  read. What one of them can cost is bounded as well, before it is parsed (next point), because the
  memory a body takes depends more on how many values it holds than on its length. Two of them at
  those limits, beside many smaller requests at theirs, fit the memory the Docker stack gives the
  application; a gate that runs before every push sends such a mix to the built server. **One account may hold one** of
  those two, so one account's request that declares a length and sends nothing cannot keep
  every other account from restoring or rotating. **Two accounts acting together can**: each
  holding one slot with a body it never finishes sending, they keep everyone else waiting for
  as long as the server-wide receive deadline allows, four minutes by default. A second
  request from the same account is refused at once, with the same status the per-account
  rotation lock gave it after the fact. A slot is
  given back only when the operation has **finished**, not when the connection closes: the
  server keeps working on a request whose client has gone away, and releasing its slot at
  that point would let one account keep many of them in memory at once by disconnecting.
- **Anyone exhausting the server's memory with requests.** What a JSON body costs once it
  is read depends on how many values it holds more than on its length, and the parser runs
  before sign-in. So the server decompresses no request body, reads JSON only as UTF-8, and
  counts its nesting, objects, arrays and commas **before** parsing it, refusing a body past the
  limits of its route; the backup file inside a restore is counted the same way. A list in a request that is
  longer than its limit is refused before its entries are read, and a restored entry whose
  lists are too long is skipped the same way. A field named
  by a number, which can cost far more memory than its length, is refused in JSON, forms and
  queries. From a sender who is not signed in, the server parses no body of more than **64 KB**.
  Restores, key rotations and document parts are larger and have slots of their own (above).
  Creating or updating an entry, an import, and deleting unreadable entries may take up to 2 MB:
  they are read only after sign-in and the rate limit, and above 64 KB only in one of **twelve**
  slots per process, at most **three** per account. The largest body of every kind a full
  account produces is tested to fit. What this leaves: four accounts together that send large
  bodies slowly can hold all twelve slots until the receive deadline
  (`HTTP_REQUEST_TIMEOUT_MS`), which delays other accounts' large saves and imports; requests
  of up to 64 KB are not affected. And it bounds what each request costs, not how many arrive:
  that remains the reverse proxy's job.

### What it cannot protect against

- **A compromised client, or a malicious build served to the browser.** Zero-knowledge
  means the server never _needs_ the plaintext — it does not mean the server _cannot_
  serve JavaScript that steals it. Anyone who can modify the code the browser runs (a
  compromised host, a hostile CDN, a malicious dependency, a stored XSS) can exfiltrate
  the master password or the vault key at the moment they are in memory. This is inherent
  to every browser-based zero-knowledge application, H-Vault included. Self-host it, pin
  the version you deploy, and treat the served bundle as security-critical. A modified
  build can do anything the genuine one can, so nothing below holds against one. The
  release images are such a build: check their provenance before you run them, or build
  them from source yourself (see [Release integrity](#release-integrity-the-published-images)). What the
  genuine build does narrow is script injected into its page: the master encryption key
  derived from your master password is held by the browser as non-extractable, so such
  script can use it while the vault is unlocked but cannot read it out. That matters because
  a vault-key rotation seals the new vault key under that same key, so a copy of it would
  open every later vault key until the master password changed. A copy of the vault key itself
  opens nothing that is written after a rotation, with one exception (and unless a device goes on
  using that key, or is brought back to it, see
  [below](#an-earlier-vault-key-put-back-by-the-server)). A document keeps its own key for as long as
  it exists, and a rotation only seals that key again under the new vault key: somebody who also has
  an earlier copy of the document's sealed key can open its name, tags and note as they are edited
  later. And the copied vault key still opens whatever was sealed before the rotation, wherever a
  copy of that was kept. Script still present when you next unlock can capture the master password as
  you type it and derive the key again.
- **A hostile server rearranging your vault items, beyond what the binding refuses.** A vault
  item's name, its contents, each of its previous passwords and a folder's name are each sealed
  with AES-256-GCM, and every one of them the app writes is sealed to the entry and the field it
  belongs to (and an item's contents to its item type): the entry's id, the field's role and the
  type are part of what the authentication tag covers. So a server that moves one entry's sealed
  bytes onto another entry, into another field of the same entry, or under another item type is
  **refused**: the field does not decrypt, and the app shows it as unreadable rather than showing
  you the wrong password under the right name. This is the property already claimed for
  **documents** above. Four things it does not refuse, stated so it is not taken for more:
  - **Putting back an older version of the same field.** Every version of an entry's name, say,
    is sealed to the same place, so a server that replays a superseded copy onto the entry it came
    from is not refused (you would see the password you already replaced, under a modification
    date the server chose). Refusing it needs a version the client can check, which the format
    does not carry.
  - **Removing an entry, or reordering, dropping or repeating an entry's previous passwords.** They
    share one binding on purpose: their positions move every time a password changes.
  - **Entries still in the older, unbound format, and copies of them.** An entry written before
    this release, or by a restore (whose entries the server stores under ids it chooses, so they
    are written unbound and bound at the next re-seal), or by a page loaded before this release,
    is unbound and opens wherever it is placed. **Settings → Re-seal Entries** rewrites every
    entry bound, under the key you already have; but a server that kept copies of the unbound
    versions (an earlier database snapshot, a downloaded backup) can still present them, because
    they are genuine ciphertext under that same key. **Rotating the vault key** also writes every
    entry bound, under a new key that opens no copy made before it. A server that put back the
    earlier vault key as well could still present such copies; a device that has accepted the new
    key refuses that (see
    [An earlier vault key put back by the server](#an-earlier-vault-key-put-back-by-the-server),
    which also says where that protection ends). When it matters to you that no older copy can be
    substituted, rotate, and unlock once on each of your devices afterwards.
  - **Plain metadata.** Which folder an entry is in, its tags, whether it is a favorite and when
    each previous password was replaced are stored in the clear (see _Metadata_ below), so a server
    can change them.

  **Documents have limits of the same kind.** The server can put back an earlier version of a
  document's sealed details (its name, tags and note), and it can leave a document out of the list
  altogether. It cannot change the file. Nor can it show another document's
  file under this name, as long as it gave each document an id of its own when it was uploaded.

  An entry you did not change but that now reads differently, or says it cannot be read, is
  something to check against a backup rather than something to trust.

- **A server that chooses the salt when a session is resumed.** Your e-mail address is the salt of
  the key derived from your master password. At a sign-in you type it. When the app is opened again
  on a remembered session, it takes the address from the account the server describes, and the
  unlock after that uses it. A hostile server can therefore give many accounts one salt and test a
  guess against all of them at once. A single guess costs it as much as before, because the number of
  rounds is fixed in the app and never read from the server, and a strong master password stays out
  of reach either way.

- **A weak master or backup password.** The master password is the root of the entire key
  hierarchy. The database holds your vault key sealed under a key derived from it (and a bcrypt
  hash of a value derived from it), and every backup file carries that same sealed vault key
  plus a second copy sealed under your backup password, with that password's salt. Anyone holding
  a database dump or a backup file can therefore test guesses at either password **offline**,
  with no rate limit, lockout or notice; a guess that opens the sealed key is confirmed by it.
  Each guess costs 600,000 rounds of PBKDF2-SHA256 (salted with the account email for the master
  password, with a random salt for the backup password). That raises the cost of every guess; it
  does not rescue a guessable password. Use a long, unique master password and a different,
  equally strong backup password.
- **A password typed in another way.** The master and the backup password are used exactly as they
  arrive from the keyboard. Some letters, such as an accented one, can be written in two ways that look
  the same on the screen, and another keyboard or operating system may send the other one; the
  password is then refused although it looks right. The app does not convert between them, because
  that would change the keys of existing accounts. If you use several devices, prefer characters that
  every keyboard has.
- **A lost master password.** The server cannot decrypt the vault for you, by design, and a
  reset keeps your entries but not the key that opens them. The one way back is the backup
  password, and only if encrypted backups were set up before the reset (see
  [After a master password reset](#after-a-master-password-reset)). The file encryption tool's
  password and the backup password themselves have no recovery path at all.
- **Someone who controls your mailbox.** A password reset asks for the link that was mailed and
  nothing else; two-factor sign-in is not checked at that point. It does not open the vault, because
  the old vault key does not open with the new password, and a sign-in afterwards still asks for the
  second factor where one is set up. (Without one, they can also sign in and delete what is stored.)
  And it ends every session and leaves your entries unreadable, for you too. If encrypted backups
  were set up before, the backup password usually recovers them (see
  [After a master password reset](#after-a-master-password-reset)). Protect the mailbox as well as the vault, and set up encrypted backups.
- **Someone finding out whether an address has an account.** The answers to a registration, a sign-in
  with a wrong password, a password reset and a request for a new verification mail do not depend
  on whether the address is registered. One way round remains: whoever registers an address and then
  signs in with the password they chose is told to verify the e-mail address if the address was
  new, and is refused like any wrong password if it was not. The hint is kept because new users need
  it. Each try counts against the sign-in limit of the sender's network address and, unless the
  address is outside the domains the server admits, sends a mail to it. A try on a new address
  inside them also leaves an account that is never verified (removed later, see
  [below](#accounts-whose-address-is-never-verified)). Response times are made similar, not
  proven equal. With `REGISTRATION_MODE` set to `closed` or `invite`, a stranger cannot do this.
- **Another website under your domain.** A host under the same registrable domain
  (`other.example.org` beside `vault.example.org`) can set cookies for the whole domain, and the
  app's cookie names do not carry the `__Host-` prefix that would make a browser refuse them. Such a host
  can therefore disturb sign-in in a browser that visits it, until the cookies are cleared. It gets no
  access to a session, a key or a vault that way. Run H-Vault under a domain whose other hosts you
  trust.
- **A browser that still runs an earlier version.** The app is installed in the browser and keeps
  working from its own copy. After the server is updated, a security fix in the browser code reaches
  a person only when they accept the "Update available" message, or close every tab of the app and open
  it again after the new version was downloaded. The server refuses an outdated page only where the
  data formats differ. After an update that names a security fix, tell your users to accept it.
- **Malware on the device.** A keylogger, a hostile browser extension, or an attacker with
  the unlocked machine defeats any password manager.
- **Metadata.** The server necessarily learns what it must in order to function, and stores
  this in the clear: your email; when you signed in, and the address and browser of every audited
  action; how many items, folders and documents you have and roughly how large each stored entry
  is; each item's type, the folder it is in, its tags, whether it is a favorite, whether and when
  it was put in the trash, how many previous passwords it keeps and when each was replaced; when
  items, folders and documents were created and changed; your folder tree (each folder's parent,
  icon, colour and position); each document's exact size, folder and favorite flag; the
  addresses your backups are mailed to; for each session and trusted device, the browser's user
  agent, address and the fingerprint the app sends; and, for an entry created by restoring a
  backup, the id it had in that file. Item _contents_ and _names_, folder names, and document
  names and contents are encrypted; their _existence_ is not. No keyed hash of an item's or a
  folder's name is stored any more, so the database no longer shows which entries share a name
  (a server process from the previous release, during a rolling upgrade, can still write one, and
  database copies taken before the upgrade and a replica set's operation log, until it wraps,
  still hold the old ones).
  **Tags are stored in plaintext**, so a tag is a label the server can read. Importing from another password manager
  converts that export's folder/group names into tags, which means the server learns your
  source folder taxonomy (for example `Banking`, `Work SSO`). Do not put anything sensitive
  in a tag; use the item's name or a field instead, both of which are encrypted.
  Import decides what is a duplicate **in your browser**, from decrypted content — a login is
  identified by its site and username — and that identity is never transmitted and never stored,
  so the server never learns it. One nuance is worth stating plainly rather than claiming the
  server simply learns less: under the `overwrite` strategy it does see _which of your own items_
  an import updates — an equivalence between imported entries and stored items it could not
  previously compute. That never leaves your own vault and exposes no plaintext, and `skip` (the
  default) and `keep both` send no updates at all.
  For **documents** the same rule applies with one addition that is accepted rather than
  mitigated: the server learns how many you have, when each was uploaded and last changed,
  which folder it is in, whether it is a favourite, whether it is in the trash — and **its
  size**, because the byte count is what range arithmetic and the storage quota are computed
  from. It does not learn the filename, the original filename, the extension, the MIME type, the
  tags, the note or a byte of content: all seven are sealed in one blob alongside the file's own
  SHA-256. Length is a
  real leak and it is worth naming: a size can identify a well-known file, and a set of sizes can
  characterise an account. Padding the ciphertext would hide it and is deliberately not done in
  this version, because it would cost every user storage and bandwidth on every document.
  `DOCUMENT_ALLOWED_EXTENSIONS` does **not** mitigate any of this, and is not a security control
  at all: the server receives ciphertext and cannot see a filename, so the allowlist is applied
  by the browser and any file type reaches the API.
  Finally, some of the document store's own configuration is deliberately **public**.
  `GET /api/v1/config` is unauthenticated — it always was, so a browser can size the File
  Encryption tool's guardrail before anyone signs in — and it now also reports whether the
  document store is enabled and, where it is, the per-document size cap, the per-user quota, the
  document ceiling and the extension allowlist. Those are operator limits rather than user data,
  and they are published to anonymous callers exactly as the File Encryption cap already was. If
  the extension list would tell a stranger something about your organisation, leave it empty; it
  buys no enforcement in exchange. The custom-field limit (`CUSTOM_FIELDS_LIMIT`) is published
  the same way and is advisory in the same sense: custom fields are inside the encrypted item
  data, so only the browser can count them, and a client that ignores the limit is refused
  nothing by the server. Card expiry warnings are likewise worked out only in the browser, after
  unlock, from the card's own month and year; no expiry date reaches the server in readable
  form, only inside the encrypted card data it already held.
- **Your deployment.** An exposed MongoDB port, a `TRUST_PROXY` set higher than the number
  of proxies actually in front of the app, secrets committed to a repository, or a missing
  TLS certificate will undo the guarantees above. The deployment checklist in the README
  exists for this reason.

### Known gaps

These are open. They are listed so that nobody has to find them out, and none of them is described
elsewhere in this document as closed.

- **A save from an older copy undoes a newer one.** When the same entry is open on two devices or in
  two tabs, the later save wins, even if it was made from a copy that did not have the other's
  change yet. The earlier change, a new password included, is then gone without a message, and is not in the
  entry's history either. The same holds for the name of a folder, for the name, tags and note of a document, and
  for an import that overwrites entries. Nobody else can use this against you. Reload an entry before
  you change it if you work on several devices.
- **A sign-in that is under way while the password changes.** One that proved the old password just
  before can still complete just after (see _A proven password buys one sign-in_ and _Ending a session
  ends all of it_ above). Turning two-factor sign-in off, setting it up, making new backup codes and
  deleting the account check the master password first, but do not check again at the moment they
  write that it is still the current one.
- **The storage engine contains libraries with known flaws.** The stack ships Garage 2.6.0. On
  2026-12-31 the OSV database listed advisories for 13 libraries in the lock file of that release, two
  of them with a high rating (`quick-xml` and `rustls-webpki`); it listed 38 for Garage 2.3.0, which
  H-Vault 0.24.0 ships. Which of them the image contains and can reach was not determined. An engine
  that has run 2.5 or newer does not go back to an older release (README, "Roll back"). The image
  scan before every push leaves this image out: it is pulled rather than built here, and holds one
  static program that the scanner cannot look into. What limits it is described under
  [The object storage service](#the-object-storage-service): no published port, a key pair that only
  the application is given to use it with, and nothing but ciphertext inside.
- **A restored database is as old as its dump.** It brings back the passwords, two-factor settings
  and revocations of its day. `end-sessions` ends the sessions that come back; everything else has to be
  changed again by its owner (README, "Restore").
- **A MongoDB without transactions costs the server more memory.** A few operations then keep whole
  rows in memory so that they can put them back, bounded by the account's storage quota. The Docker stack
  runs a replica set, which has transactions.
- **A hostile `.hvbackup` file can freeze the tab that opens it.** Its table of contents is read before
  its signature is checked, because the signature covers it. No data is exposed; close the tab.
- **An encrypted export can be too large to import again.** `EXPORT_MAX_SIZE_MB` allows 25 MB by
  default, the import page takes files of up to 8 MB. A backup has no such difference.
- **Closing the browser does not remove the offline copy.** The browser keeps a copy of the encrypted
  entries for reading without a connection. A lock and a sign-out clear it; closing the browser
  does not, nor does the lock screen that a reload shows. It then stays until the same account signs
  in, locks or signs out there, or the site's data is cleared: another account's sign-in leaves it.
  Names and contents in it are encrypted; the rest of each row, such as tags, types and dates, is
  not. On a computer that is not yours, sign out before you close the browser.
- **Outdated pages are refused only by format.** Apart from the checks on how data is sealed and
  which vault key it names, the server does not ask which version of the app sends a request.
- **Two limits of the checks themselves.** The API compatibility gate compares with a snapshot from
  0.8.0, so it does not see a breaking change to anything added since. And the complete set of
  checks takes hours, so the slowest part is started by hand, on demand: neither a push nor the
  release workflow runs it.

### Remember me and trusted devices

"Remember me on this device" is **opt-in per login** and changes authentication only — never
cryptography. The master password is still typed on every unlock and is never stored; the vault
key is re-derived from it each time and is never persisted. Choosing it does two things:

- **Extends the session.** A remembered session lasts `REFRESH_TOKEN_REMEMBER_DAYS` (default 30)
  instead of the standard `REFRESH_TOKEN_DAYS` (default 7), and survives a full browser restart:
  on the next launch the app silently refreshes and lands on the **Unlock** screen (master
  password only), not the login screen. The 30-day deadline is **absolute** — token rotation
  carries it forward and never slides it — so a remembered session expires 30 days after it began,
  full stop. A non-remembered session keeps the previous sliding 7-day behaviour exactly.
- **Lets a 2FA device skip the second factor.** On an account with 2FA, a remembered login also
  registers the device as trusted so it can skip the _2FA step_ on later logins. It never skips the
  password step.

The trusted-device model is built to fail safely:

- **Trust is a server-side record, never a client claim.** The browser holds only a random 32-byte
  opaque token; the server stores just its **SHA-256** and can revoke it centrally. The raw token
  appears only in the `Set-Cookie` header — scoped to `/api/v1/auth`, `httpOnly`, `secure` and
  `sameSite=strict` in production — and never in a response body, a log, or the database. A
  client-asserted "I am trusted" flag would be forgeable; a stored hash is not.
- **Granted only against a real second factor.** A remembered login that completes the 2FA step with
  a **backup code** registers no trusted device. A TOTP code proves the second factor is on the
  device right now; a backup code proves the opposite, since the batch of eight is kept precisely
  where the authenticator app is not — printed, in another password manager, mailed to yourself.
  Granting trust from one turned a single line off that sheet into a 30-day skip of the second
  factor on that browser, and, because each trusted-device login mints a fresh remembered session
  while the record keeps its own expiry, into up to 60 days without a TOTP code being presented
  again. The remembered **session** is unaffected: signing in with a backup code and "Remember me"
  still gives you the full 30 days. Only the 2FA skip is withheld. Spending a code is also audited
  as `2fa_backup_code_used`, and the audit log shows how many codes are left beside that entry, so
  you can see it happened and regenerate before the last one is gone.
- **Checked only after the password.** The trusted-device cookie is read **strictly after** the
  bcrypt comparison and lockout evaluation succeed, and only when the cookie is actually present.
  Checking it earlier would turn the cookie into an authentication bypass and an
  account-enumeration oracle; a wrong password never reaches the check.
- **Rotated on use, expiry never extended.** A recognised token is consumed and replaced, carrying
  the **original** absolute expiry forward, so a stolen cookie stops working the moment the
  legitimate user next logs in, and the trust window is never lengthened by use. The record has a
  hard TTL at that expiry, and grants are capped per account (`MAX_TRUSTED_DEVICES` = 10, oldest
  evicted first).
- **Fail closed to 2FA.** Any anomaly — an unknown, expired, replayed, or another user's cookie —
  falls through to the normal 2FA prompt, clears the stale cookie, and audits
  `trusted_device_rejected`. It does **not** revoke the account's other trusted devices, because the
  attacker still needs the password and global revocation on a benign race would be user-hostile.
- **Revoked on every change of authentication footing.** A trusted device's 2FA-skip is dropped
  automatically — through one shared helper that every path calls — on a password change or reset,
  enabling or disabling 2FA, regenerating backup codes, "log out everywhere", **stolen-refresh-token
  reuse detection**, and account deletion. So trust can never outlive the second factor it was
  granted against, and an attacker who steals a refresh cookie cannot then skip 2FA. Ordinary
  single-session logout deliberately does **not** revoke trust — that would defeat the feature — and
  you can revoke any or all trusted devices yourself from the Sessions page. Because that revocation
  is what makes the sentence above true, turning off the second factor **reads everything the
  request carries before it changes anything**, so nothing you send can interrupt the switch-off
  between the setting and the revocations that must accompany it — which is what used to leave an
  account with the second factor off and every device it had been granted against still skipping
  it. That is a statement about your input, and deliberately not a claim of atomicity: the four
  writes are sequential rather than a single transaction, so a database failure part-way through
  can still leave the setting cleared ahead of the revocations. If that happens, "log out
  everywhere" on the Sessions page drops every other session and every trusted device on its own.
  Turning the second factor **on** ends every other session too, because those were opened with the
  password alone. If the database fails there, the second factor stays on, the backup codes are
  still shown, and the page says that the other devices could not be signed out.

**The real time bound.** Because a trusted-device login mints a fresh 30-day session while the trust
record keeps its own 30-day expiry, a user who keeps returning can go up to
`REFRESH_TOKEN_REMEMBER_DAYS + TRUSTED_DEVICE_DAYS` days (60 by default) without re-entering a TOTP.
This is intended: the master password is still required on every unlock, and either window lapsing
lands the user back at a full login.

### Device proofs (why a lockout does not lock you out)

Every sign-in that completes, and every use of an emailed unlock link, leaves the browser a
**device proof**: a random token in an httpOnly cookie (`__hv_device`, `Secure` and
`SameSite=Strict` in production, sent only to the `/api/v1/auth` routes, of which sign-in,
unlock, refresh and log-out-everywhere read it). The server stores only its
SHA-256, bound to one account. A sign-in that presents a live proof for the account it names is not
braked by that account's password lockout; everything else is. So a stranger holding your account
locked keeps out browsers that have not signed in to it (or whose proof has lapsed or been revoked),
not the ones you keep using.

- **Minted on completion, replaced at every sign-in, kept alive while used.** A proof is issued when
  a sign-in completes (password only, the 2FA step, or a trusted-device skip) and replaced at every
  later completed sign-in, so a copied cookie keeps working until you next sign in in that browser
  (or run "log out everywhere", below), and not after. It lasts 30
  days from its last use: every session refresh in that browser pushes its expiry out again, so a
  proof does not lapse while you keep using a remembered session (a refresh only extends a proof the
  browser already holds; it never mints one). An account holds at most 50 (the one issued longest
  ago is dropped first, however recently it was used), and the database removes each at its expiry.
- **Its own failure budget.** A wrong password presented with a proof counts against the proof, not
  against the account, so a typo on your own laptop does not lock out your other new devices. It is
  counted before the password is checked, as on the account, and once the budget is used up a further
  attempt counts on the account like any unrecognised browser's. Five
  wrong passwords inside one fifteen-minute window revoke the proof, and that is audited as
  `device_proof_revoked` (the window is fixed and opens at the first wrong password, so up to
  seven can land in quick succession across its boundary without revoking it); the browser is then an ordinary unrecognised one.
- **The unlock link proves the browser that follows it.** Using the link sets a **single-use** proof
  that lasts ten minutes, spent by the first correct password it accompanies (even if a second
  factor is still owed; of two requests racing with it, only one is proven), so the owner can get
  in even when the guessing re-locks the account seconds after the link is used. A browser that
  already holds a live proof keeps it instead.
- **Revoked when the footing changes.** A password change or reset, refresh-token reuse detection (a
  stolen-cookie signal) and "log out everywhere" revoke every proof on the account, including any
  copy of the proof in the browser you run them from; "log out everywhere" then hands that browser a
  fresh proof, so it stays recognised while the copies stop working. Account deletion erases them.
  A password change or reset hands out no proof of its own, so afterwards no browser is recognised
  until it next completes a sign-in: if strangers keep the password step locked at that moment,
  sign in through the unlock link.
- **What it does not do.** A proof never skips the password: it only decides whether a password
  lockout applies. It does not skip the second factor either (that is what a trusted device is
  for), and a second-factor lockout still refuses the 2FA step whatever proof is presented.
- **The residual it accepts.** Someone holding a live proof (a stolen cookie, or a shared computer
  left signed out but not cleared) can try four wrong passwords every fifteen minutes without ever
  starting the account's lockout or its mail; the fifth revokes the proof and puts them back under
  the lockout like anyone else, and a copy stays usable for as long as its source browser keeps
  using its session. That is the device-cookie protocol's trade-off, chosen so that a typo on your
  own laptop never locks out your other new devices. "Log out everywhere", a password change or a
  reset revokes every proof and every copy of one.

### Who can create an account

Registration is **open by default**, and that default is kept for compatibility, not because it
is safe on the open internet: on a server anyone can reach, anyone can create accounts, and each
account can store data up to its own limits. The server logs a warning about it at every production
boot. The operator closes it with `REGISTRATION_MODE`:

- **`closed`**: every registration is refused with a 403 and a fixed message. The refusal is
  decided before any account lookup, so it says nothing about whether an address is registered.
- **`invite`**: a registration must present an **invitation minted for its exact address**. An
  invitation is minted only by the operator's command-line tool or by an account the operator lists
  in `REGISTRATION_INVITERS`, and the latter must prove its master password to do it (at most 10 in
  any 24 hours each, audited as `invitation_create` with the address masked; the operator's
  command-line tool is not capped). Never by any account: an
  account that could invite anyone would let every invitee invite others in turn. An invitation is
  32 random bytes, stored only as a keyed hash (a copy of the database admits nobody), works for 7
  days, and is spent by the first registration of its address; of two registrations racing for it,
  exactly one wins. A registration without a valid invitation is refused with a 403 and one fixed
  message whatever was wrong with it, again before any account lookup. **H-Vault never mails an
  invitation**: the link (`/register#invite=…`) is handed over by the inviter, and it carries the
  invitation in the URL fragment, which browsers never send to a server or write to an access log;
  the register page moves it into the form and removes it from the address bar at once. Anyone who
  obtains a link before its invitee does can register that address (the account is still unverified
  until someone controlling the mailbox confirms it), so send it only to the person invited.
- **`REGISTRATION_ALLOWED_DOMAINS`** restricts every mode that registers anyone to addresses in the
  listed domains, matched exactly (a subdomain is a different domain). An address outside them is
  answered exactly as a registered address is: the same generic success, after the same password
  hashing, with nothing created and nothing mailed, so the answer to a registration does not reveal
  the list. A sign-in afterwards can: an address that was registered in a listed domain is
  asked to verify the e-mail address, one outside the list is refused like a wrong password. The
  response time is equalised only by that password hashing (an address inside the list also costs an
  account lookup, and a new one an account write). Treat the list as a filter, not as a secret.

`GET /config` publishes the mode (so the register page can say "closed" before the form is filled),
never the domain list or the inviters.

### Accounts whose address is never verified

A registration holds its address before anyone has shown they control the mailbox: the account
cannot sign in until the address is verified, but nobody else can register that address while it
exists. So an account whose address is still unverified **`UNVERIFIED_ACCOUNT_TTL_DAYS` (default 7)
days after it was created is erased** by the token cleanup job, which runs every 6 hours and reaps
oldest first for at most five minutes per run; whatever is left waits for the next run. The erasure
is the same cascade an account deletion runs, and it leaves one system audit entry
(`unverified_account_reaped`) naming the account by id with the address masked; if that erasure
fails part way, the cleanup job finishes it on a later run and the entry then says
`deletion_cleanup`. Two kinds of account are never erased this way: one that holds any vault,
folder, document or in-progress upload data, and one whose stored record has no verification field at all (an erasure
is not the place to guess). An invitation still open for the reaped address is removed with it, as
every erasure removes the invitations naming its address, so the inviter mints a new one.

Each account is claimed by one conditional write before it is erased, and a verification is stored
only while no erasure has claimed the account, so a verification link followed at the moment the
reaper picks the account either wins (the account is kept) or is refused (the erasure finishes);
an account is never verified while its data is being deleted.

Until then, the mailbox's owner can take the address back at once: a password reset and an unlock
link are still mailed for an unverified account, deliberately, because the mailbox is the rightful
claimant, and a reset replaces the password whoever chose it. A verification link is not offered in
their place, since following one would activate the password the first registrant chose.

### Security emails to the account owner

The owner is emailed when something security-relevant happens to the account: the correct master
password entered from an unrecognised browser during a password lockout, a password reset or
change, two-factor authentication turned on or off, new backup codes, a browser trusted to skip the
two-factor step, a recognised browser losing that status after wrong passwords, a two-factor
lockout, the backup recipient list changed or suspended, a backup that could not be sent, a copied
session detected, and an account deletion. Every one of these goes through one sender with a fixed
text per event. A notice carries **no token, no link and no secret** (where to choose which emails
arrive is named in words: Settings in H-Vault), recipient addresses appear masked, and the only thing taken
from the request is its IP address, shown only when it is one (never the browser's user agent,
which anyone can set to any text, a link included). A two-factor lockout therefore sends two
emails: the notice, and the separate unlock link that is the remedy.

Notices go only to a **verified** address, never when email is not configured, and never for an
account being erased (except the deletion notice, written from the address read before the erasure
began). The same notice is not sent twice in a row within an hour; any notice that reads differently is,
and so is a change to a different recipient list even when the masked addresses read the same. The
email saying security emails were turned off is never held back: a second one within the hour is sent
too, since it may not be the owner's. That makes a repeated event (the
password guessed right again and again during a lockout, say) one email an hour, but it does not
bound alternating events: someone able to cause two different events in turn causes an email each
time. Almost every one of those events needs the master password, a signed-in session, a stolen
session token, a browser that signed in before or a link mailed to the owner; a backup that could
not be sent is the server's own. A notice whose sending fails is not retried within that hour. Notices do not count
against the daily backup email budget, except the one about a backup that was not sent.

The owner chooses which notices arrive. Turning one back on, and turning off the optional ones
(new backup codes, a trusted browser, a browser no longer recognised, recipients suspended, a
backup not sent), needs no password; turning off any other needs the
master password, and the account is then emailed once to say which were turned off. That email
and the deletion notice cannot be turned off. A password reset turns every notice that needs the
master password back on. A stolen session alone therefore cannot silence the notices about a stolen
password or session, and someone holding the password who silences them causes an email saying so
(subject to the same limits as every notice: a verified address, email configured and the relay
accepting it; the hourly repeat rule does not apply to it).

**A correct password during a lockout is never readable through the API.** The sign-in is refused
with exactly the answer, the delay, the stored writes and the audit entry a wrong password gets,
and the email is started only after the response has gone. Nothing it stores is returned by any
endpoint: the record of the last notice is never part of a reply, and writing it does not move the
account's `updatedAt`, which the profile returns. Two residuals remain. Whoever reads the account's
mailbox learns that the password was guessed, which is the point of telling the owner. And the
email's own work (one account read, one write and, at most once an hour, the delivery) runs in the
same server process after the response, so a client measuring the server's response times to later
requests could in principle tell the two apart; it is not equalised.

### Heavy responses and list pages

A backup download, a backup mailed on demand, a vault export and the scheduled backup each read a
whole vault (up to the 25 MB backup limit). They are admitted through **one budget per server
process: two at a time, one per account**; a second request from an account that has one running
is refused, and one past the process budget waits. The download and the export are **streamed**
from the database with backpressure, so the server holds one small database batch (16 rows) at a
time rather than the whole file, the size limit is decided before the first byte, and a client that has not taken the file
within a deadline derived from its size (128 KiB/s plus 30 seconds) is cut off, so a client that
stops reading cannot hold a slot for longer than that. What this does not bound: two accounts can
still occupy both slots of a process for up to that deadline each, which delays other accounts'
downloads without refusing them. A transfer that is cut off or fails is recorded in the audit log
as not completed; part of the file may still have reached the client. The vault's lists are limited to 3,100 pages per account per 15 minutes: the app
re-reads the whole vault each time its vault page opens, so that is one visit to the largest
vault every fifteen seconds. Reading a single item has a budget of the same size, of its own.

The four lists (vault items, documents and both trashes) have **a budget of their own for how many
pages are sent at once: 40 per server process, eight per account**. A page past the account's
share is refused with 503 and `Retry-After`, and so is one that waited ten seconds for the
process's; behind the Docker stack's inner Nginx that answer arrives as a 502 without the header, and
the app asks once more after a second on either. A page is read in two steps, its ids from an index
and then its rows four at a time, each batch written before the next is read, so a page costs the
database its own rows rather than the whole vault, and a client that reads slowly keeps four rows in
the server's memory. A client that
stops reading is cut off once 60 seconds, plus the time the bytes it has taken need at 128 KiB/s,
have passed since its page began: about a minute for an ordinary page, and about 25 minutes for one
filled with the largest entries the app can write. Those figures hold only for entries the app
itself wrote. An account that stores others through the API can make pages that keep a slot for many
hours, each holding tens of megabytes in memory or more, instead of the 3.6 MB of four of the app's
largest entries. What this does not bound: five or more accounts acting together can hold all 40
slots until those deadlines pass, and other accounts' lists are refused meanwhile. The folder
list (at most 500 small rows) is answered whole and holds no slot.

### How much one account can store

Every account's vault items and folders count against **one storage quota**
(`VAULT_STORAGE_QUOTA_MB_PER_USER`, 512 MB by default), trashed ones included until they are
purged; documents have their own. A change that would grow the vault past it is refused (400,
"Storage limit reached"), except a vault key rotation or re-seal (see below). A change that adds
no item or folder and makes none larger never is, however far over the quota the account is:
deleting, purging, emptying the trash, shrinking an entry, and every read keep working. A backup
restore that runs out of room restores what fits and reports the rest as `storage_limit`.

The server keeps a running count per account and decides each growing write against it with one
conditional update before the first row is written, so concurrent requests cannot together take
an account past the quota. What this does not bound exactly:

- **A rotation or re-seal is never refused for the quota**, so each one can take an account above
  it, or further above it, by its own growth (at most one request body, 30 MB). The app's own
  rotations write the same entries again and add at most a few bytes for each field still in the
  older format. A client other than the app can send larger entries and can repeat this: the names
  and contents of all entries must fit in one request, but the old passwords kept with them can
  add up over several, to the limit of each entry. Every other change that adds an entry or makes
  one larger is checked against the quota before it is written.
- **A rotation or re-seal can be too large for the server**, whatever the quota says. One whose
  request would exceed 30 MB is refused in the browser before anything is sent. On a database with
  transactions the whole rewrite has to fit in the database's memory at once: with the Docker stack's default
  of 2 GB, a vault with as many entries, folders and documents as an account may have went through when its
  request was just under 30 MB, while one whose entries carry very many long tags takes far more room in the database than in the
  request and can be refused, and two large rotations at the same moment can make one of them fail.
  The server gives up after three attempts, answers 409 with what to do, and the vault stays as it
  was, under the key it had. README, "Running on a small server", has the figures.
- **The count can drift** when the server stops between writing a row and counting it, or when a
  write's outcome is unknown (the count then keeps the reservation, which errs towards refusing
  early). An hourly job recounts accounts that have been quiet for ten minutes from what the
  database stores, at most 200 accounts a run and the longest-unrecounted first, so on a large
  instance one account's correction can wait many hours; until it runs, an account may be refused
  slightly early or admitted slightly late.
- **During a rolling upgrade**, a worker still running the previous release writes without
  counting. The recount corrects those accounts once the upgrade has finished.

The same conditional update decides the **item and folder limits** (10,000 items, trashed ones
included, and 500 folders). The account carries a running count of each beside the byte count, and
a create, an import or a restore reserves its rows in it before writing, so requests sent together,
from one endpoint or from several, cannot take an account past either limit: whichever reservation
lands first takes the last place and the others are refused (a restore skips the rows that no longer
fit as `storage_limit`). Only an insert adds to the count and only a permanent removal (deleting from
the trash, emptying it, the nightly purge, deleting a folder) takes from it. The drift and rolling
upgrade caveats above apply to these counts too, and the same hourly recount corrects them.

Documents have a quota of their own (`DOCUMENT_STORAGE_QUOTA_MB_PER_USER`), measured from stored
documents plus the declared size of the uploads in progress. The storage service, however, keeps
every copy of a piece it is sent until the upload finishes or is cancelled, and a piece sent again
replaces the earlier one in the server's own record. So the server also counts, with one
conditional update before anything reaches the storage service, the bytes each upload sends over
all its attempts, and refuses it past four times its declared size. A piece sent again with
exactly the same bytes as the copy on record is acknowledged without being stored a second time,
and a count is given back only when the storage service refused the request or could not be reached.
What remains is stated rather than hidden:

- **Uploads in progress** can together hold **about four times the document quota** of their account.
- **Abandoned uploads add to that.** An upload stops counting against the quota the moment it
  expires (`DOCUMENT_UPLOAD_TTL_HOURS`), but the hourly cleanup removes its pieces one to two hours
  later (longer when very many uploads are unfinished at once), and new uploads can be opened in
  between. Allow **at least twice the figure above** for each account, or three times if you set the
  expiry to one hour, when you size the storage volume of an instance whose users you do not know.
- **A file small enough to be sent in one piece** (8 MB) keeps a single copy, but an abandoned one can
  stay about a day, longer on a very large bucket. With an expiry of a few hours and a small quota
  these add up to more than the figures above: allow up to about 650 MB more for each account.
- **The hourly cleanup can be stopped, and then these single copies stay.** It deletes a stored file
  because no database entry names it, which is also true of every file an older, restored database
  does not know. So it stops before it deletes any when there is no document entry at all, or when at
  least three and more than half of the files one run looks at have no entry (the files of a deleted
  account do not count, and one less than about a day old, or longer with a raised `DOCUMENT_UPLOAD_TTL_HOURS`, counts only if it
  has no entry). It then logs an error
  every hour, restarts included, until the operator sets `DOCUMENT_ORPHAN_SWEEP_FORCE`. Abandoned
  uploads can cause this too, mostly on a small installation, and add up until then. The check
  is a safety net: a database that lacks only a few files, or no more than half of the up to 1,000
  one run looks at, is not recognised, and those files are deleted; with a recent dump of a large
  installation that is the usual case. README, "Restore", has the order that avoids it.
- **One count covers one request to the storage service**, which the server's storage client may
  repeat up to twice by itself when it gets no answer or a server error. A storage service that keeps
  failing that way can be left holding more than the count says.
- **The details of documents count towards neither quota.** A document's name, tags, note and file
  facts are sealed together and kept in the database, at most 51,200 characters for each document. With
  the limit of 5,000 documents that is up to about 256 MB for one account, beside its vault quota.

### Log files

The full log stream is the server's console output, which the Docker stack's container runtime
keeps and rotates (PM2 writes it to `logs/out.log` and `logs/error.log` and does not rotate them
unless `pm2-logrotate` is installed). The rotating log files the server also writes are bounded by **count**: a new file
every 4 MB or day, at most 3 kept. Under `NODE_ENV=production` only the one shared file is written
(each module's own file is off unless `LOG_MODULE_FILES=true`), so the files hold at most 12 MB
per server process (PM2's two workers write the same file, each keeping its own count, so somewhat
more there).
In the Docker stack they live in a memory-backed directory of 64 MB (16 MB for the bootstrap
one-shot), and a test holds the total every module's logger can open below that size. The bound
is what keeps the directory from filling. A failure the logging library reports is written once to
the console; a failed write to the file itself (the directory full after all, a permissions error)
is not intercepted by the logging library in use and ends the process; Docker's restart policy
starts the app again (the bootstrap one-shot then fails and is re-run by the next `up`). It is a
defect written up for the library's owner. What this does not bound: the rotator removes the
oldest file when it opens a new one, and a burst of more than 4 MB of log lines written in one
uninterrupted run of code can open files faster than it removes them; a file it missed that way
is never removed later, and stays until the directory is cleared (for the container's in-memory
directory, a restart). No request logs anywhere near that much in one run.

### Where mailed backups go

A mailed backup is a copy of every entry outside the trash, leaving the server as an attachment.
Names and contents are encrypted in it; tags, entry types and dates are readable. So the list of
addresses it goes to is guarded like a credential:

- **Only the master password changes the list.** A session alone (a stolen access token, an
  unlocked browser left behind) cannot add, remove or re-approve a recipient: the list is saved
  through its own request, which re-checks your master password, and the settings request that
  used to carry it now refuses it.
- **Every address other than your own confirms before it receives anything.** Saving the list
  emails each new address a link that works once and for 24 hours; the address receives no backup
  until it follows it. The link is bound to your account, that address and a random value that
  changes every time the address changes state, and it carries its token in the part of the URL
  that is never sent to a server, so the token reaches no access log. Your own verified address is
  confirmed at once.
- **Nothing is rerouted.** With no recipients listed, backups go to your account address, as they
  always did. When recipients are listed and none has confirmed, nothing is sent: the run is
  recorded as failed and you are emailed about it at most once (within the daily budget below) until the list changes or a backup is delivered.
  The list is read again, fresh, immediately before a backup is mailed, so a suspension that lands
  while it is being built stops the mail to that address.
- **Recovery cuts every other address off.** A password reset, a password change and "log out
  everywhere" suspend every recipient except your own address, and every confirmation link already
  sent stops working. You approve the list again with your master password: an address that had
  confirmed is then confirmed again without a new email (its consent was never in question, and the
  links sent before stay dead), and one that never confirmed is sent a new link. A save that
  carried a proof of your old password is refused once the new one is stored, so it cannot undo
  the suspension.
- **Outbound backup email is budgeted: 30 messages per account per UTC day**, counting every
  mailed backup once per recipient, every confirmation and every "backup not sent" notice. A
  confirmation the mail relay refuses is sent at most three times in all (the first attempt and two retries).
  A backup run claims the budget for all its recipients at once: a run the remaining budget cannot
  cover is sent to nobody and recorded as failed, without a "backup not sent" email (that email is
  for a list with no confirmed recipient).
- **Addresses from before this control wait for you.** Recipients stored by an earlier version are
  carried over unconfirmed and are NOT emailed: a recipient's click proves the recipient agrees,
  never that you put the address there, so nothing is sent to them until you save the list again.
  A list you already saved on this version is kept as you saved it, and the old addresses are dropped.

What this does not protect against:

- **Somebody who knows your master password** can add their own address and confirm it. The
  confirmation proves the recipient agrees, not that you do. The remedy is to change the master
  password, which suspends every recipient but your own; then review the list before approving it
  again.
- **The budget is per account, not per server.** Every account can make the server send up to 30
  of these messages a day, and with open registration anybody can create accounts; the
  registration settings in [Who can create an account](#who-can-create-an-account) are what bound
  that.
- **A session can pause your off-site copies.** "Log out everywhere" needs only a session and
  suspends every third-party recipient; while your own address is on the list it keeps receiving,
  so no "not sent" notice follows. A session can likewise spend the day's email budget on manual
  backups, delaying that day's scheduled one.
- **A mail already handed to the relay is not recalled.** The list is re-read just before the
  budget is claimed; a suspension that lands while the messages are being sent does not stop the
  ones already handed over.
- **A confirmation mail is delivered at most once.** A server that stops between claiming a
  confirmation and sending it leaves that address unmailed until you save the list again once its
  link would have expired.
- **Refresh-token reuse and turning two-factor authentication off do not suspend recipients.** A
  reused refresh token is a stolen session, which could never change recipients; turning 2FA off
  needs the master password and a code, and is an owner's action.
- **The confirmation is recorded in your audit log without the recipient's network address or
  browser**, which are a third party's.
- **Rolling back to 0.15.x** after this version has started once mails backups to the account
  address only: the older version does not read the new list.

### Password breach checking (Have I Been Pwned)

Vault Health checks passwords against the Have I Been Pwned Pwned Passwords corpus using
**k-anonymity**: the browser SHA-1-hashes each password and sends only the first **5 hex
characters** of the hash to the server, which proxies the query to HIBP and returns the
list of matching hash suffixes; the full-suffix comparison happens **in the browser**. A
password, or a hash that could identify one, never reaches the server. Outbound requests
to HIBP set `Add-Padding` (so the queried prefix cannot be inferred from the response
size on the wire), follow no redirects, and are **size-bounded**: the reply is capped at
1 MiB — roughly ten times the largest legitimate padded range — enforced incrementally so
the connection is dropped on the chunk that crosses the cap rather than after the body is
already resident. This is one of the two outbound HTTP calls the server makes (the other
is the release check, below, bounded the same way), its reply is buffered whole before
anything parses it, and the batch endpoint opens eight at once, so
an unbounded reply from an unhealthy or hostile upstream would be a memory-exhaustion
vector against a container with a 1 GB limit. An oversized reply is refused and reported
as a failed check — never as a "not breached" result. The stored copy carries the same
bound.

- **Server-side breach cache (`pwned_range_cache`).** To avoid re-querying the third
  party, the server persists the range responses it fetches, keyed by that 5-char prefix,
  and shares them across all accounts. Everything stored here is **public HIBP data** —
  identical for everyone and fetchable by anyone — so it is stored in plaintext;
  encrypting public data adds no confidentiality. Crucially there is **no per-user linkage
  and no stored record of which suffix matched**, so the cache cannot reveal whose
  password, or which password, produced a lookup, and the zero-knowledge model is
  preserved. An operator may optionally pre-seed the full corpus for offline /
  zero-third-party-dependency operation — locally with `npm run seed-breaches -w
packages/server`, or inside the production image (which has no `npm`) with
  `docker compose exec hvault-app node packages/server/dist/cli/seedBreaches.js` (and set
  `UPDATE_CHECK_ENABLED=false` too, for a server that contacts no third party at all). The cache is **fail-safe**: a miss
  falls through to HIBP, and an upstream failure with no cached fallback surfaces as an
  error, never as a "not breached" result.
- **The cache is bounded, and each account's lookups behind it are budgeted.** A range fetched on demand
  is deleted four freshness windows (`BREACH_CACHE_TTL_DAYS`) after it was fetched; until
  then a stale range remains the fallback when HIBP is unreachable. At most 20,000 on-demand
  ranges are kept (about 720 MB at the typical ~36 KB per range), the oldest removed first,
  hourly and after every 500th range a server process inserts, so between evictions the
  collection can run a few hundred rows per process over the cap. Seeded ranges are never
  expired or evicted (a lookup never overwrites a seeded range): seeding the whole corpus
  (about 37 GB) is the operator's decision. Both bounds use indexes that `create-indexes` builds;
  until it has run on an upgraded deployment, the hourly eviction fails and logs instead.
  Each fetch the cache could not avoid is charged to the account that caused it: 10,000
  per 15 minutes (one full check of the largest vault an account may hold) and 30,000 per
  day. Past either, a request that needs a fetch is refused (429) as a whole unless a stale
  cached range can answer it, while a request the cache answers entirely still succeeds. What this does not bound, stated plainly:
  - The worst case of the cap is set by the size of a range, not by the typical one: the
    per-range fetch bound (1 MiB) allows about 20 GB if the upstream ever sent maximal
    ranges.
  - The budget is per account, so the total the server fetches grows with the number of
    accounts, and registration is open by default.
  - One account's daily budget exceeds the cap, so an account can push other accounts'
    ranges out of the cache. That costs them extra fetches, never a wrong answer.
  - An account past its budget sees a cached prefix answered and an uncached one refused,
    so it can tell which prefixes are in the cache, that is, which prefixes someone on this
    instance looked up recently. The cache records no account, and response timing already
    told cached from fetched.
- **On-device saved results.** The breach findings and weak-password scores shown on the
  Vault Health page are cached in the browser (IndexedDB) **encrypted with your vault key**,
  so they survive a page refresh or browser close without forcing a re-scan. They stay
  encrypted at rest across a lock — exactly as safe as the wrapped vault key already
  persisted for unlock — and are erased on logout when the browser allows it. They are
  not erased when the browser refuses or cannot complete the clear, for example when
  another tab is holding the database up or the browser never answers: logout then
  finishes without erasing them rather than hanging, and the encrypted results stay
  until a later logout clears them. The same holds for the encrypted offline copy of
  the vault, which a lock clears too. The results, and the names and contents in that copy, are not
  readable without the vault key, which logout discards; the rest of each entry, such as its tags
  and type, is, as it is on the server.

### The release check, and who sees which version

**What the server sends.** Unless `UPDATE_CHECK_ENABLED=false`, the server asks the GitHub
API twice a day (and once shortly after it starts, when the last check is stale) for the
newest published release of the repository in `UPDATE_CHECK_REPOSITORY`. The request is
fixed: a `GET` to `https://api.github.com/repos/<owner>/<name>/releases/latest` with only
fixed headers (`User-Agent: H-Vault-Update-Check`, GitHub's JSON `Accept` type, the API
version, and the HTTP client's own `Host`, `Connection` and `Accept-Encoding`) and no
credentials. It carries no user data, no account count and **not the running version**; what
GitHub learns is that a server at that IP address runs H-Vault. The host cannot be
configured, only the repository path, so no setting can aim this request at another server.

**How the answer is treated.** Like the breach check, the request follows no redirect (a
renamed repository is reported in the log instead), is capped at 1 MiB and at a 15-second
deadline even when data trickles in, and never throws. Only a tag that is exactly
`v` followed by a plain release version, on a release that is neither a draft nor a
prerelease, is recorded; the link the app shows is built by the server from its own
configuration, and the browser refuses to render one that is not an `https://github.com/`
address. "Up to date" (or "a newer release is available") is claimed only when the last
successful check is less than 72 hours old; when there is no such check, the app says it
could not check, however recently a check failed. "Check now" asks GitHub at most once every
five minutes however often, and by however many people, it is pressed.

**Who is told.** With `UPDATE_NOTIFY_EMAILS` unset, every signed-in account is shown update
information, which on a typical self-hosted installation is its one owner. With it set, only
the listed accounts see it (and the administrator-only release notes), and each receives one
email per newer release when email is configured.

**The running version.** The version reaches the browser only through the authenticated
`GET /api/v1/releases/status` and `GET /api/v1/releases/notes`: no unauthenticated response
carries it, and the client bundle does not contain it (a lint rule refuses to import it in
browser code). "Authenticated" means any account that can sign in, which on an installation
with open registration is anyone who registers. The one pre-existing exception is unchanged:
with `ENABLE_SWAGGER=true` in production, the unauthenticated OpenAPI document states the
version, which is one more reason to leave it off.

### What an encrypted export or backup file carries

The encrypted vault export (`Settings → Data → Export Vault`, an `.enc` file) and the encrypted
backup (downloaded, or mailed on a schedule) carry each row's ciphertext, what is stored readable
beside it (such as tags, the entry's type, the favorite flag, a folder's icon and colour) and the
references an import or restore needs, and none of the database's own bookkeeping: no account id (`userId`) and
no document version counter (`__v`). The export file additionally leaves out the row timestamps,
which no import reads. Each row keeps its **`_id`**, and that is not bookkeeping: every encrypted
field of a row is sealed with AES-GCM additional data that names the row's id, so the id is what
opens it. Editing an id in the file does not redirect anything; it makes that one row fail its
authentication check, and the import drops it and says so. Folder references (`folderId`,
`parentId`) stay so items return to their folders; a reference to a folder the importing account
does not own is discarded by the server. Nothing in such a file is trusted for identity: an import
inserts under ids derived for the signed-in account, takes the owner from the session, lets the
server set every timestamp, and updates only rows it matched in the live vault. Files written by
earlier releases, which still carry `userId`, `__v` and the timestamps, import and restore exactly
as before; those fields were never read.

A **full backup** (`.hvbackup`) carries that same vault backup, plus each document's row as the
document list returns it (its wrapped key, its sealed details, its sizes and its folder and
favorite, again without `userId` or `__v`) and the document's stored ciphertext; see **Full
backup**.

### Portable plaintext export ("Leave H-Vault")

The `/settings/export-data` page exports your whole vault to another password manager
(Bitwarden JSON/CSV, Chrome/Edge CSV). Unlike every other export in the app, the file it
produces is **unencrypted plaintext** — it deliberately contains every password, TOTP
secret, backup code, card number and note in the clear, because that is what a competing
manager needs to import. That makes it the single most dangerous artifact H-Vault can
create, and the threat model reflects that:

- **It is a physically separate surface from the encrypted `.enc` export and the backup
  system.** It has its own route, its own entry-point card, and its own confirmation
  dialog, and shares no control or code path with them. The separation is itself a safety
  control: it prevents a user from reaching for "back up my vault" and instead handing out
  every password in cleartext.
- **The plaintext never leaves the browser.** The server is still asked only for the
  encrypted vault (the same `POST /tools/export` ciphertext response); the client decrypts,
  serializes and downloads locally. No plaintext is transmitted, and none is written to any
  store, `localStorage`, `sessionStorage`, or the console.
- **Master-password re-verification gates the export.** The server bcrypt-verifies your
  master password (via the export endpoint's auth hash) before any plaintext is produced,
  and the download only happens after you accept an explicit unencrypted-data warning.
  Cancelling produces no file.
- **Completeness is reported, not assumed.** The client decrypts the server's authoritative
  complete item set; any item it cannot decrypt, or that the chosen format cannot represent,
  is reported as skipped/omitted rather than silently dropped — a silently short export is
  indistinguishable from a complete one, and a user doing this is often about to delete
  their account.
- **CSV values are quoted per RFC 4180 but never altered.** H-Vault does **not** apply the
  common "formula-injection" mitigation of prefixing cells that begin with `=`, `+`, `-` or
  `@`: that would corrupt passwords which legitimately start with those characters, and RFC
  4180 quoting does not stop a spreadsheet from evaluating formulas anyway. For a password
  manager, fidelity wins. The mitigation is instead operational: the page warns you **not to
  open the file in a spreadsheet**, and to **securely delete it** as soon as you have
  imported it elsewhere. Treat the file exactly as you would a sheet of every password you
  own.

### Downloading a login's backup codes

A login's 2FA recovery codes can be downloaded from the item as a plain `.txt` file. It is the
one other place H-Vault writes secret material to disk in the clear, and it carries the same
caveat as the plaintext export in miniature: the file is not encrypted, it is generated
entirely in the browser and never uploaded, it is offered only from the saved item (never from
an unsaved form, so a cancelled edit cannot leave codes on disk with nothing in the vault),
and it takes a separate confirmation that states the file is unencrypted before anything is
written. Delete it once you have stored the codes wherever you intended them to go.

### Displaying a stored document

A document store means arbitrary attacker-chosen files meeting third-party parsers — a markdown
pipeline, an HTML sanitizer, a syntax highlighter, a formatter. The precedent that shaped this
design is **CVE-2024-4367 in Mozilla's pdf.js**: opening a malicious PDF ran the document's own
JavaScript _in the context of the hosting page_. In a password manager the hosting page is the one
holding your unlocked vault key.

So the answer here is structural rather than a promise that the parsers are correct: **no byte of
a stored document is ever parsed in the application's own origin** — not when it is displayed, and
not when the optional format-and-repair transforms run before an upload. Both happen inside one
isolated document, embedded as

```html
<iframe src="/sandbox.html" sandbox="allow-scripts" referrerpolicy="no-referrer" allow=""></iframe>
```

- **`allow-scripts` without `allow-same-origin` gives it an opaque origin.** It fails every
  same-origin check: it cannot read the embedding page's DOM, its `sessionStorage`, its IndexedDB,
  `document.cookie`, or anything the application holds in memory. The two flags must never appear
  together — that pair lets the framed document remove its own sandbox and is worth nothing. No
  other flag is granted: no popups, forms, modals, downloads or top-level navigation, and `allow=""`
  denies every delegated permission.
- **It is served from outside every document root, so only that route can hand it out.** Its
  containment IS the policy below, and a policy attached by a route is only as good as the route
  being the one thing that answers. It is not, on its own: Express matches the raw URL while the
  static file server underneath it decodes and normalises first, so `/sandbox%2Ehtml`,
  `//sandbox.html`, `/sandbox.htm%6C` and `/%73andbox.html` each missed the route and were answered
  off disk under the application's own, far more permissive policy — the viewer working perfectly
  while the isolation was simply absent. The document is therefore built into a directory that is
  neither the application's static root nor Nginx's document root, so no spelling of any URL can
  reach a copy of it; those addresses now return the ordinary SPA shell, like any other unknown
  path. Nginx has been handled the same way from the start, by deleting the file from its root.
- **It carries its own, far stricter policy.** A document fetched from an `http(s)` URL does not
  inherit its embedder's CSP, so the route that serves it attaches one of its own:
  `default-src 'none'`, `connect-src 'none'`, `worker-src 'none'`, `object-src 'none'`,
  `base-uri 'none'`, `form-action 'none'`, and `sandbox allow-scripts` repeated as a directive so
  the document sandboxes itself even if a future embedder forgets the attribute. **It is worth being
  exact about what `connect-src 'none'` buys**: it blocks
  `fetch`, `XMLHttpRequest`, WebSockets, `EventSource` and `sendBeacon`, so a compromised renderer
  can read no answer to any of these, and no directive in the policy names another host. **It does
  not cover WebRTC**, and no browser implements the policy directive proposed for that, so the frame
  is not cut off from the network for a script that already runs in it (residual risk 1 below).
  Images and fonts have no same-origin source either: `img-src` is
  `blob:` and `data:` only (pictures the frame decodes from the bytes it was handed, and pictures a
  page carries inline in a `srcset`; one carried inline in `src` is left out, without a
  notice) and `font-src` is `data:`, because inside a sandboxed document CSP
  resolves `'self'` from the response's URL rather than from the document's opaque origin, so
  `'self'` would name this server. A document that points an image at any address, this server's
  included, has that image refused in the browser and is shown a notice saying so. What the
  policy cannot do is stop every packet: `script-src` and `style-src` keep `'self'` for the frame's
  own code, and nothing stops a document navigating itself. Every such request leaves an opaque
  origin, so the browser marks it `Sec-Fetch-Site: cross-site`, and **the API refuses every request
  marked that way, with 403, before any handler runs** (whatever it asks for: a script, a
  stylesheet, a navigation). The honest bound is therefore about what a document can make the frame
  load: **no host but this one, no readable answer, and no API handler** (that last part over HTTPS
  only: browsers send `Sec-Fetch-Site` only to a trustworthy origin). It is not "no network at all":
  a request still reaches the reverse proxy's access log, and a script running in the frame has at
  least the two ways out that residual risk 1 below describes. All of it is
  affordable only because there is no PDF renderer; see below.
- **It is handed bytes and nothing else.** The application decrypts the file, verifies every
  segment's authentication tag and the whole-file digest, and only then posts the plaintext, a
  render mode, an extension hint and the current theme. Never the document key, the vault key, an
  access token, the document's id, or its name. `referrerpolicy="no-referrer"` is there so the
  embedder's URL — which contains the document id — is not handed over in `document.referrer`.
- **The channel is one-shot.** The frame announces itself once on the window; the application
  accepts that handshake **at most once per frame** and removes the listener at that moment,
  then transfers a `MessagePort` and says everything else over it. The frame, in turn, takes a port
  only from the window that embeds it: a port posted by any other window (a page that opened the
  viewer's address, a sibling frame) is ignored, and a page on another origin that opens that
  address keeps no handle to it at all, because it is served with
  `Cross-Origin-Opener-Policy: same-origin`. One frame per document, created
  fresh and destroyed when you navigate away, so one document can never observe the next. A link
  clicked inside the frame is delivered as a message, checked against the same URL allowlist the
  rest of the app uses (http, https and mailto only), and opened only after you confirm a dialog
  showing the destination's origin — an unchecked `javascript:` URL opened by the application would
  run in the application's origin, which is the whole compromise in one message.
- **What a file can cost the page is bounded.** The frame shares the page's processor time, so a file
  built to be slow would hold the application too. Three rules apply. Work whose cost grows faster than
  the file is done unasked only for small files: colours up to 10 KB, for all the code blocks of a
  document together, and Markdown up to 5 KB; a button offers it up to 200 KB. A document that grows
  while it is read is counted as it grows, inside the HTML parser itself, and shown as its source
  past 100,000 elements (50,000 for Markdown formatted unasked), 500,000 nodes, 1,000,000
  attributes, 512 levels of nesting (a page put together past them can end the tab), or attribute
  text out of proportion to the file; Markdown tables and JSON indentation are counted before they
  are built, and so is the grid that the tables of a page would make, by `colspan` and `rowspan` or
  without them. And an SVG is drawn only when its button is pressed, because a kilobyte of it can
  take longer than anyone waits and no rule recognises the harmless ones; one embedded in a
  document's `srcset` is left out. What remains: time still grows with size, so a web page near these
  limits, or an ordinary one of several megabytes, takes seconds, and WebKit (Safari) can take half a
  minute or more for one list, or one paragraph of quotations, of 80,000 parts; a file you ask to
  have formatted can take longer, and a drawing you ask for can hold the page until you close the
  tab. Your stored data is not affected by either.
- **PDF and Office formats are download-only, deliberately.** Carrying a PDF renderer would have
  meant a large parser with the history above, plus a worker and a WebAssembly module fetched by
  URL — which would have forced `connect-src` and `worker-src` open for every other format too.
  Downloading a PDF and opening it in the viewer the operating system already has is the better
  trade, and the interface says exactly that rather than showing a broken frame.

**Four residual risks, named rather than implied.** Isolation is a boundary, not a proof of
correctness, and these are the things it does not buy:

1. **A compromised renderer can leak the one file it was handed, by navigating itself away or over
   WebRTC.** Both take a script that already runs in the frame. A document cannot bring one: the
   sanitizer removes it, and `script-src` admits only files this server serves. So it takes a flaw in
   both, or a compromised release of a library the frame uses. Such a script can open a WebRTC
   connection to any host and send the file over it; no setting that every supported browser knows
   would prevent that. (Chromium has a response header that would, there only. It is not used,
   because Safari does not know it and the viewer was not tested with it.) And no
   sandbox flag and no CSP directive stops a document navigating _itself_, so bytes can be put in
   a URL and carried out. The sandbox flags follow the navigation — the new document is still
   sandboxed and still opaque — so it reaches no vault data and no other document. But a navigated
   document carries **no CSP** (a policy is per-response and does not survive a navigation), so it
   does have network access, and it would be an exfiltration endpoint if the application ever spoke
   to it again. What stops that is the one-shot handshake above: the port died with the previous
   document and the listener that could grant a new one is gone. `window.name` survives a
   navigation and is a second channel of the same shape and the same bounded impact — one file.
2. **It can draw a convincing fake interface inside its own rectangle.** Nothing prevents a
   renderer painting something that looks like a prompt. This is why the master password is asked
   for **only on the full-page lock screen** and nowhere else, and why the document's title, its
   toolbar and its download button are drawn by the application _outside_ the frame, where a
   renderer cannot forge them. It cannot put words _outside_ its rectangle either: every refusal
   the frame reports — for a preview, a format-and-repair, or a photo read by the authenticator
   import — is a code from a closed list, the application writes every sentence shown for it, and
   a code it does not recognise is described generically and never repeated. The provenance labels
   of a reformatted upload are required to be exactly the pair the application's own request
   produces. The one frame-supplied string the application shows about a refusal is a transform
   failure's excerpt: at most 200 characters of the offending line, shown as a quotation, and
   taken from the application's own copy of the file whenever the line refers to text it holds —
   so only a formatter failure _after_ a repair, which points into repaired text only the frame
   has, quotes the frame. (What a frame returns as its RESULT is a different thing — the
   transformed document you review as a diff before it is uploaded, or the export link a photo
   contained — and is treated as data: compared, parsed and validated, never shown as the
   application's own words.)
3. **Isolation does nothing about a renderer that displays something other than the file.** A bug
   that renders the wrong text is invisible to every boundary described here, and it matters most
   for exactly the documents someone reads in order to act on them — a recovery sheet, a set of
   backup codes, a key. When the contents matter that much, download the file and check it.
4. **The application still decrypts every byte in its own origin** before posting it to the frame.
   The property this design buys is that untrusted input is never _parsed_ there — not that it
   never exists there. A flaw in the application's own code is still a flaw in the application.

### An earlier vault key put back by the server

After a rotation, the sealed copy of the earlier vault key still opens with the same master password.
So a server that presented it again, because an old database was restored or because it is in the
wrong hands, used to go unnoticed: the vault of that time would open, and new entries would be
sealed under a key that was meant to be retired.

Since 0.24.0 a vault key is sealed together with its number: a counter that every rotation and
password change raises, and a random value that starts anew at registration and at a password
reset. The sealed key opens only with exactly the number it was sealed with. Each device remembers the newest
number it has accepted, in the browser's storage and also after you sign out, and refuses an earlier
key when you sign in, enter a second factor or unlock, and before Settings uses the vault key. After a
restore that really happened, the owner chooses **My server was restored from a backup** on the
sign-in or unlock screen and confirms it. The server can neither trigger that nor fill it in.

What this gives is one thing: **a device refuses a vault key older than one it has already
accepted.** It says nothing about older entries sealed under the same key (see _A hostile server
rearranging your vault items_ above), and it ends here:

- **A device believes the first key it sees.** One that has never opened the account, or whose
  memory was cleared, has nothing to compare with: a private window, cleared site data, a browser
  that allows no storage, or Safari after seven days without a visit.
- **An account is protected from its first numbered key on:** the one stored at registration, or at
  the next new rotation, password change or reset by version 0.24.0 or newer. Until then a password
  change that follows a rotation on another device seals whatever key without a number the server
  shows.
- **Keys that were sent but never came into use.** One from a reset the server refused can be shown to
  any device, because its random value is new to all of them; nothing was ever sealed under it. One from an
  abandoned rotation can be shown to a device that has not seen a later key, together with the
  entries that rotation sent. A repeated registration of an address that has an account also shows
  the server one more sealed key.
- **After a reset to the same password**, a device that never saw the numbered keys from before
  the reset accepts them.
- **A rotation takes the entries as the server presents them.** If they are earlier versions sealed
  under the current key, it seals them again under the new one.
- **The copy of the vault key kept for backups carries no number.** A rotation that is given the
  backup password also opens entries with the key in that copy, so a hostile server that kept an
  earlier copy and earlier entries can have them sealed again under the new key.
- **The number given to a new key** is compared with what the device remembers, but the key it
  replaces is not judged a second time at that moment. A server that withholds the answer to a
  rotation in one tab can let another tab number the replaced key above it.
- **During an upgrade that restarts several server processes one by one**, an old process and an
  old page together can store a key without a number over a numbered one. Updated devices refuse it
  until the owner confirms. And a backup that the old process makes of an account with a numbered key
  carries a sealed key that nothing opens.
- **What stays on the device** is that number, a few values of the same kind and a hash of the sealed
  key, under a hash of the e-mail address. Somebody with
  access to the browser's storage can test a guessed address against it.

### Rotating your vault key while another session is open

Rotating your vault key does not sign out your other sessions, and that is deliberate: it is a
key operation, not a credential change, and forcing every device to re-authenticate would make a
routine hygiene step feel like a breach. The consequence is that a browser tab left open
elsewhere goes on holding the key it was given when it signed in until something tells it the
account has moved past that key, as described below.

Everything encrypted under the vault key is re-encrypted by the rotation itself, so an older
session can no longer READ the vault either: every entry the rotation rewrote is sealed under a
key it does not hold. Such a session used to keep deriving that key from the copy of the wrapped
key its browser cached at sign-in, which still opens under the same master key, so the vault read
as empty on every unlock and every reload until the user signed out. Each unlock now takes the
account's current wrapped key from the server, in the answer to the password check, so the
session recovers at its next unlock; a session that stays unlocked notices when entries will not
open, checks its key against the account's, and locks itself with an explanation if the account
has moved on. It never switches keys mid-session on its own.

Taking the wrapped key from the server at unlock adds no trust that signing in did not already
give it. The wrapper opens only under a key derived from the master password, so a server can at
most hand back a wrapper this account's own browsers once sent it, an older one or one from a
rotation that never finished, bringing that vault key back into use for new writes. It could
already try exactly that at every sign-in and every cold-start resume, which have always taken the
wrapper from the server. A device that has accepted a newer key now refuses an earlier one in all of
these places, within the limits that
[An earlier vault key put back by the server](#an-earlier-vault-key-put-back-by-the-server) lists.

An older session matters when it writes, too. Each sign-in and each unlock is therefore told which
generation of the vault key it received, and a write that seals anything under that key says
which one it used; if that is no longer the current one the write is refused and the browser is
handed the current generation so it can recover rather than guess.

Every such write is that case: creating or editing an item, creating or renaming a folder,
importing, restoring a backup, uploading a document, setting up backup encryption or changing
the backup password (both store a copy of the vault key sealed under the backup key), changing
your master password, and rotating or re-sealing the vault key itself. A rotation from a
superseded key is the most destructive of them: it re-encrypts what that key opens, passes every
entry it cannot open through unchanged, and then replaces the account's key, so every entry it
passed through would be sealed under a key nothing stores any more. A page left open from before
this check existed has to update before it can rotate an account that has rotated before. The
check fails closed — a request that names no generation at all is refused too, on any account
that has rotated at least once, because a client that cannot say which key it used may be
holding the superseded one. An account that has never rotated has no superseded key for anyone
to hold and is unaffected. Operations with an endpoint of their own that seal nothing are
deliberately left alone, because a rotation neither reads nor rewrites what they touch: moving
several entries at once, trashing, restoring from the trash, reordering folders and deleting a
folder all continue to work. Changing one entry's folder, favourite or tags is not among them —
it is sent to the same address as changing that entry's contents, and is refused with the rest.
The check belongs to the address rather than to which fields a request happens to carry, because
a check decided from the sender's own choice of fields is one the sender can step around. For an
import and for a restore the check is made immediately before the first entry is written rather
than when the request arrives, because both spend a noticeable time being validated first and a
rotation can commit inside that gap.

Without it, such a write was stranded the instant it landed rather than refused: the rotation had
listed the account's entries before that one existed, so no key the account holds can open it and
no later rotation can repair it. It read back afterwards as an entry whose content could not be
recovered, and nothing at the time said so.

Two of those writes are worth naming separately, because their remedy differs from the rest.

Uploading a document is the first, because a document's own key is wrapped in the browser under
the vault key the browser holds. A refused upload is retried after the browser fetches the
current key and re-wraps the document's key — without re-sending the file. The server checks the
key and saves the entry under a lock that keeps a rotation out, so that a document is not stored under
a key the account no longer has. Two rare cases escape it: a completion that takes longer than the
five minutes the lock lasts, usually because the storage service is that slow to join a large file,
and an entry the database saves late, after its answer was lost (see **An upload whose answer is lost**
below).

**Changing your master password is the second, and it is the one that could cost the whole vault.**
That operation does not create a wrapper beside the existing one; it replaces it. It re-wraps the
account's vault key (the one the browser holds, or, after a rotation made elsewhere, the current one
read from the account) under a key derived from the new password, and the result becomes the
account's only stored copy. A wrapper is opaque to the server, so a wrapper built from a superseded
vault key is indistinguishable from a correct one by inspection: stored, it destroys the only copy
of the live key and every item, folder, note and document in the account becomes permanently
undecryptable, with no recovery anywhere. The generation check is what makes that refusable. A
change attempted while a rotation is still being processed is refused as well, and the two controls
in the interface hold each other back so neither can be started while the other runs.

The two also replace the same stored value from opposite directions — one re-wraps the existing
vault key under a new password, the other stores a new vault key wrapped under the current one —
so started together they could once interleave such that whichever finished second overwrote the
other's work. They are now held apart for their whole duration by a per-user lock, and because a
rotation reads the account before it takes that lock, it also checks at the moment it stores the
key that the master password has not moved since; if it has, it undoes what it re-encrypted and
asks you to sign in again. Whichever of the two loses is told so and can be retried. The cost of
that lock is that a rotation interrupted by a crash holds it until its timeout lapses, during
which a master password cannot be changed — which is not a new limit, because the same crash also
leaves the write fence raised, and only signing in lowers that, which cannot happen any sooner.

### Where the key is held steady, and what it costs

The generation check is a read, and a read is only worth the distance to the write that trusts it.
Four operations have real work between the two: an import parses and validates a whole file, a
restore counts four collections (its file is parsed and its structure checked before any of this,
so a malformed one is refused without waiting on the lock), a document upload waits for the storage
service to assemble the file, and a master-password change revokes every session. A rotation
starting inside one of those gaps had already listed the vault without the arriving entries, so
they were sealed under a key the account was in the middle of replacing — unreadable from the
moment they landed, and silent about it. For a document the consequence went further: an
unreadable document cannot be re-keyed, and a rotation refuses to run unless it covers every
entry, so one badly timed upload permanently ended that account's ability to rotate at all.

All four now hold the account's vault key steady, with the same per-user lock, from their check
until their last write, and a rotation arriving meanwhile is asked to wait. The cost is stated
rather than left to be discovered: of several document uploads finishing at the very same
instant, one goes through and the others are refused, to be retried. An upload refused this way
keeps every byte it has already uploaded; retrying re-reads the staging ledger, skips the parts the server already holds, and
re-sends none of them. A document completion takes that lock a step earlier than its key check
needs, before it measures the account's storage quota, so the quota's read and the insert it
permits are one decision per account: uploads finishing together can no longer each see room
for themselves and all be kept past the limit. The lock lasts five minutes. Only the document
completion depends on another service for its length, and one that takes longer loses both
protections: a rotation can then run beside it, and another upload can be counted without it.

For every other write the remedy is deliberately blunter. The refusal carries the generation the
account is on, but the application does not use it to fetch the current key and carry on: the
entries already on screen were read with the key this session holds, so adopting a different one
partway through a session would leave it working with two. It says instead that your vault key
was changed on another device, and offers to sign out — which starts again from a single
consistent state. An unlock does too now, because it loads the account's current wrapped key
(before this, the browser kept its own copy of the replaced key, so a reload asked for your master
password and then handed back the same superseded key); signing out stays the offered remedy
because it works against every server version. That notice cannot be dismissed, because a session
in which nothing can be saved and nothing says so is the state it exists to prevent.

A rotation whose answer never arrives (a dropped connection, a proxy timing out on the large
request) may still have been saved. The page that started it now checks the account's stored
wrapped key and, if it is the one the rotation sent, continues on the new key rather than staying
on the replaced one.

If you would rather not rely on any of this, sign out of your other devices from the Sessions
page before rotating.

### A save that races a rotation, and an edit a rotation would overwrite

The generation check runs when a save arrives, and the saves that take no lock (creating or
editing one entry or folder) kept a narrow window between that check and their write: a rotation
committing inside it left the save's ciphertext stored under the key it had just retired. Such a
save is now checked again once its write is decided. An edit re-reads the fence and the generation
after its entry is pinned for writing; a rotation's rewrite of that entry always changes what it is
pinned on, so an edit that raced one is measured again and sees the new state. A create re-reads
both right after its insert and, if they moved, withdraws the entry it has just inserted (and its
share of the storage quota) and answers exactly as a refused save does. Nothing is acknowledged
that this second check did not pass, and saves still take no lock, so one account's saves keep
running side by side.

The opposite window was wider. A rotation re-encrypts what its page READ, so an entry edited on
another device after that read was silently overwritten with the older content when the rotation
committed. Every entry a rotation sends now carries the IVs it had when the page read it, and since
every save seals with fresh IVs, the server rewrites an entry only while those are still the
stored ones; otherwise the whole rotation is refused (re-read the vault and retry), no entry is
changed and the fence comes down. On a server without transactions, a refusal that arrives once
the rotation has started writing also leaves its new key stored as an interrupted rotation, which
Finish Rotation completes. Moving, favouriting, tagging and reordering never change an IV,
so they never refuse a rotation. A page from an earlier release sends no IVs and behaves as before.

Every read that decides one of these writes, or hands a session the wrapped key it unlocks with,
is made against the primary of a replica set, so a deployment whose connection string prefers
secondaries cannot answer it from a node that has not yet seen the latest rotation.

### A rotation while a backup is being made

A backup carries the account's wrapped vault key, and a copy of that key under the backup key, next
to entries sealed under it. The keys and the entries are read at different moments, so a rotation
in between used to give a file whose own keys did not open its entries, mailed or saved as a
success. Every backup (a download, a manual one, a scheduled one) now reads its keys once, from the
primary database, refuses to start while a rotation is running or unfinished, and reads them again
after the last entry: if the vault key, the master password or the backup password changed, a
download is refused, or cut off before its end when it has already begun, and a mailed one is not
sent. The backup history says why for a backup that was to be mailed and for a download that was cut
off; a download refused before it began leaves no entry there, only the message.

A rotation also removes the stored copy of the key it replaces, in the write that stores the new
one. Only the browser can make a copy of the new key, and only with the backup password; it used to
be the browser's request that replaced the old copy, and when that request failed, every later
backup carried a copy that opened nothing in it. A rotation made from this version on leaves either
a copy of the new key or none, and Settings says when it leaves none (unless the page is closed
before it can, or both the rotation's answer and the check after it are lost). A re-seal keeps the key and so the
copy, and a password reset keeps the copy of the earlier key on purpose (see
[After a master password reset](#after-a-master-password-reset)).

**A copy that was already out of date before this version cannot be detected.** The server cannot
open it, and nothing recorded that the browser's request had failed, so backups go on carrying it:
they restore to this account while its master password is unchanged, but not to another one. The next rotation removes it, and Change
Backup Password replaces it with a copy of the current key. If Settings lists unreadable entries,
recover them first: that copy may be the only key that opens them.

What this does not promise is that every entry in a backup opens. Entries that were already
unreadable are carried as they are. On a database without transactions, a password reset that
lands while a rotation is running discards the key that rotation is still moving entries to, and a
backup made after it can hold entries under either key. A backup can also hold an entry whose
creation was withdrawn a moment later because a rotation had begun, sealed under a key that is no
longer the account's. And on a replica set, the primary's answer is not proof against a failover
that rolls a write back.

### A rotation stopped part way through

A rotation re-encrypts every entry and then swaps the vault key, and on a database that cannot
give it a transaction it does so one entry at a time. A crash, a lost connection or a restart in
the middle therefore leaves entries on both sides of the swap: some sealed under the key the
rotation was moving to, the rest under the key the account still uses.

An interruption at the very last step — after the entries were re-encrypted, while the new key was
being stored — is a case of its own, because the server cannot tell whether that write landed. It
used to assume it had not and restore every entry to its previous encryption, which was the right
answer half the time and, the other half, was itself what destroyed the vault: the key HAD been
swapped, so the restored entries were readable only with a key the account no longer had. It now
asks what actually landed before undoing anything, undoes nothing when it cannot tell, and still
restores in full when the key genuinely was not stored.

That key is kept. It is stored wrapped under your master password, exactly as the live one is, so
the server holds something it cannot open and nobody else can either — and it is the only copy
there is, because the browser that generated it is gone. Your account reports that an
interrupted rotation is outstanding, and finishing it re-encrypts everything under that same key
rather than generating a third one. Until a rotation commits, nothing removes the stored key: not
signing in, and not a rotation that fails or is refused. The one exception is a password reset,
which replaces the vault key outright and discards the outstanding one, so whatever the crashed
rotation had already re-sealed under it is lost for good. What was still sealed under the old
live key may be recovered with the backup's copy of that key (see
[After a master password reset](#after-a-master-password-reset)).

Two consequences follow, and both are deliberate:

- **While that key is outstanding, the server refuses a rotation to any other key.** It cannot see
  which entries are sealed under the outstanding one, and neither can your browser, so a rotation
  to a third key would leave them unreadable for ever behind an apparent success. Abandoning the
  interrupted rotation is still possible, but it has to be asked for in so many words and the
  interface says what it costs.
- **Changing your master password while one is outstanding carries it across.** The stored key
  is wrapped under the password that was in force when the rotation ran, so the browser re-wraps
  it under the new password and sends it with the change, and the server stores both wrappers in
  the same write. A change that does not carry it is refused and nothing is written, so a
  password change cannot leave that key sealed under a password nobody has. A password _reset_ is
  different: it replaces the vault key outright and drops the outstanding key with it.

An entry that cannot be decrypted at all — by the live key or by an outstanding one — no longer
stops a rotation. Its stored ciphertext is carried across untouched and the result says how many entries of
each kind were left unchanged,
because such an entry is already unreadable and letting one of them block every future rotation
would leave the whole account unable to change its key.

**A re-seal stopped part way through has nothing to finish.** Settings → Re-seal Entries runs the
same machinery under the key the vault already uses, so an interruption leaves some entries in the
new format and the rest in the old one, all of them under the key the account still stores, and
no second key is kept, because there is none. The next sign-in lowers the write fence as it does
after any interrupted rotation, and running the re-seal again completes it. The server refuses a
re-seal that names a key or a key generation other than the account's current one, so a page that
has not seen a rotation made elsewhere cannot rewrite entries under a key the account has retired.

### After a master password reset

A reset cannot keep the vault key, because that key is sealed under a key derived from the password
being replaced. It mints a new one and keeps every entry, so everything sealed before it stays
stored but no longer opens: the vault hides those entries, and they still count against the
storage quota.

**A reset replaces only the password its link was mailed for.** The new password, the new wrapped
vault key and the end of any unfinished rotation are one write, applied only while the stored
password is still that one and the account is not being deleted. If the same link is submitted
twice at once, or a password change finishes first, one of them is applied and the other is refused.
A master-password change is held to the same condition, and a vault key rotation is applied only
while the password it proved is still the stored one, so a request that proved the old password can
put back neither that password nor a wrapped key. Setting up backup encryption and changing the
backup password are held to it as well: a request that proved the old master password stores
nothing once a reset or a change has replaced it. With transactions, a refused reset or change
alters nothing. Without them (a standalone MongoDB), the check is repeated before anything
is revoked, but one overtaken after that check has already ended every session, a new one included,
forgotten every trusted device and recognised browser, and suspended the other backup recipients (a
refused reset leaves no audit entry for that): the owner signs in again and approves the list again.

That does not cover a tab left open since before a reset or a password change, in which the owner
then types the new password: the vault key's version number has not moved, so the server cannot tell
that the tab still holds the earlier keys. The browser checks that itself, against the wrapped key
the account stores at that moment, and sends neither a master-password change nor a rotation that
would store a wrapped key the account's password does not open, or one holding a vault key the
account has replaced. It checks the vault key the same way before it sets up backup encryption or
changes the backup password, since both store a copy of it. The check and the request are two
steps, so a reset that lands between them is not seen, and a page from an earlier release does not
check at all. **Ordinary saves are not covered.** A tab that still holds the key from before a reset
can go on saving entries and documents, importing and restoring under it, until it locks or reads an
entry saved since; the account's current key does not open what it saves meanwhile. After a reset,
close or reload every other open tab.

**One copy of the earlier key usually survives.** Setting up backup encryption stores a copy of the
vault key sealed under the backup wrapping key, which only the backup password opens, and a reset
does not touch it. Unless a rotation made since then removed it, that copy is the key in use before
the reset. Settings, **Unreadable Entries**, offers to recover with it: the browser opens the copy
with your backup password, re-seals under your current key exactly the entries only that copy opens
(for a document, by re-wrapping its key), and sends that as an ordinary re-seal. Your current key does
not change, an entry it already opens is carried byte for byte, and your other devices keep working.
Only once the server reports every entry written, and a fresh read proves the key is unchanged, is
the backup's copy replaced with your current key; after any failure it stays as it was, to try
again. A rotation given the backup password recovers the same way before it moves to its new key; a
rotation without it, whose commit would remove that copy, stops and asks first; and changing the
backup password, which also replaces it, says so.

Recovery trusts the server no further than restoring a backup does. The server cannot forge the
copy, since it never has the backup password, only hand back an older one, and recovery re-seals
only what that copy actually opens. That is also its limit: it cannot tell an entry a reset left
behind from an older version of an entry that a server put back, sealed under an earlier key this
account once used. Either way it restores the content that key opens, the same rollback the row
binding cannot prevent.

**What is left can be deleted.** The server cannot tell which entries are unreadable, so the check
runs in your browser, only after it proves that the key the session holds is the account's current
one, and never while an interrupted rotation, whose key may open them, is outstanding. An entry is
offered for deletion only when every field the check reads fails AES-GCM authentication under that
key; one that partly opens, or is malformed, is reported as damaged and never offered. Deleting
needs your master password, checked in the browser first, so a typo sends nothing and spends none
of the re-authentication budget. The request names the wrapped key the entries were judged under,
and the server refuses it if the account's key has changed since, while an interrupted rotation is
outstanding, or while a rotation runs. It deletes each entry only while its IVs are still the ones
judged, so anything saved since the check is kept and counted as such, and it records one audit
entry with the counts, also when a later row fails after some were deleted. A stolen session without the master password cannot use it. Documents that
no key opens are listed, and deleted, on the Documents page as before.

**What stays lost.** Entries sealed before the reset when no copy was stored, or when a later
rotation had removed it (a backup file made before the reset, or after it while the copy was still stored,
may still restore them, restored with Overwrite, which also puts every other matching entry back to
the backup's version); and entries a crashed rotation had already re-sealed under the key it was moving to,
because a reset discards that key.

### Deleting a document, and why it cannot be undone

A stored document is two things: an entry in the database and a file of ciphertext in object
storage. The entry holds the server's only wrapped copy of the key that decrypts that file — on
the server the key exists nowhere else, and it is not in the browser once the vault is locked. It
is not in a vault backup either, because **documents are not part of the backups the server
makes** (their bytes cannot fit a backup file, and metadata without bytes would restore entries
pointing at files that do not exist; such a backup therefore carries only a count, so a restored
account cannot quietly look complete). The one other place a document can exist is a **full
backup** the owner saved in their browser before deleting it (see **Full backup** below): that
file holds the document's ciphertext and wrapped key exactly as the server did, and restoring it
uploads the document again under a new id. Deleting the entry is therefore the act that destroys
the server's copy. Any file that somehow survives it on the server is ciphertext under a key the
server no longer holds.

That shapes the order every deletion path uses, and it is worth stating because the two
orders look interchangeable and are not:

- **Deleting one document permanently** marks the entry, deletes the file, then deletes the
  entry. A crash in the middle leaves a marker the hourly clean-up finishes; the reverse
  order would leave a file that nothing is left to name. Emptying the document trash and the
  nightly purge of documents trashed beyond `TRASH_AUTO_PURGE_DAYS` do exactly the same
  thing, one document at a time, and a file the storage service refuses to delete leaves its
  entry marked for the next run rather than removing an entry whose file is still there.
- **Deleting an account** is the one path that runs the other way round: every entry is
  removed with the rest of the account's data first, and only then are the account's files
  swept from storage by prefix. A file is never swept while an attempt that failed part-way could
  have left an entry naming it: the sweep runs only once the whole erasure has finished. Because
  the entries are already gone, a file the sweep cannot reach is already unreadable rather than a
  document still standing. The erasure is reported as complete in that case — it is — and the
  failure is logged for the operator, with the remainder reclaimed by the scheduled clean-up (once
  that has been allowed to go on, if it had stopped itself). On a
  deployment with no document store configured the sweep does nothing at all.

The erasure is **forward-only rather than all-or-nothing**. An account's history can be large (a
year of audit entries, thousands of items, a stale session record per refresh), and a single
database transaction sized by all of it is one the database aborts at its time limit, which would
leave the account impossible to delete. So the bulk of the account is removed in small batches
first, and only a short final step (anything written while the batches ran, the trusted devices
and the account itself) runs as one transaction. A failure part-way therefore leaves some of the
account's data already gone and the account still there, marked, and the next run finishes it.
The erasure leaves one record of its own, which names the account by id and keeps the address only **masked**
(the first and last character of the part before the `@`, and the domain), together with the
address and browser the deletion was requested from. A local part of one or two characters is
shown in full by that mask. Records written by earlier versions, which kept the address in clear,
are rewritten to the masked form when the server first starts on this version. A very large
account can take long enough to erase that the request asking for it times out at a proxy first;
the erasure carries on, and the marker below covers the time it takes. A scheduled backup that is
already being mailed when an erasure begins can still finish; a backup for an account already
marked is never started.

What the erasure does not reach, so that "erased" is not taken for more than it is:

- **Rows that belong to other accounts.** Another account's list of backup recipients, and its backup
  history, can name the address. Invitations made for it are deleted with the account; one made for it
  afterwards names it for up to 7 days. The inviter's audit entry holds the address masked.
- **Counters and logs.** Rate-limit counters named by the account's id expire by themselves, within a
  day at most.
  The log files hold ids, masked addresses and network addresses until they are rotated away.
- **Copies.** Backup files that were downloaded or mailed, a dump or snapshot of the database, and, on a
  replica set such as the Docker stack's, the database's operation log until it wraps.
- **The owner's own browsers.** The number of the last vault key a device accepted stays in the
  browser's storage under a hash of the address, until the site's data is cleared. A browser that was
  closed without a sign-out also keeps the encrypted result of its last vault health check, the
  record of its session (the address and the sealed vault key among it, encrypted under a key that
  the browser normally drops with the tab) and, unless the vault was locked first, its offline copy
  of the entries (see [Known gaps](#known-gaps)). The session record normally goes when the app is next
  opened there, the rest when the site's data is cleared. If the browser brings the closed tab back,
  the app shows its lock screen instead, and all three go when somebody signs out there or tries to
  unlock. A few markers stay as well, some of them with a hash made from the account's id; none holds
  the address or any of the vault's contents.

A request that was already running can store something for the account **after** the erasure has
swept: an audit entry, a backup's log entry, which names the recipients, a session. An import checks
the account again once its rows are written and takes them back. For everything else, the hourly
maintenance reads the erasures recorded in the last 24 hours and deletes whatever is stored under an
account that no longer exists. It never touches an account that does, whatever a record says. Two
things escape it: rows it does not get to within those 24 hours, because the server is down, its
maintenance keeps failing, or more accounts were erased than it can go through, and rows of an
account whose erasure could not be recorded, because that write failed (the server's log then says so)
or the server stopped at that very moment.

An account whose erasure did not finish keeps the marker that says so, and that marker is the
only durable record that its data still needs removing — which is why nothing clears it before
the erasure it guards is done. For as long as it stands, **the account cannot be served**: an
existing session is refused, a token refresh is refused, and signing in afresh is refused too,
with the same answer a wrong password gets so that nothing new is revealed about the address.
No session row and no audit row is written by any of those three, because the scheduled clean-up
must find the record exactly as the failed erasure left it. The emailed links are refused the
same way: completing a password reset, spending an unlock link and verifying an address all answer
such an account as they answer a dead link, before anything is written (and a reset whose account
is claimed for erasure between its read and its write records nothing further). None of them could
help: the account can no longer be signed in to whatever its password or lockout says. Requesting a
reset link or a new verification link for such an account mails nothing and answers as it does for
any address, so the answer reveals nothing either. A
document upload that completes while its own account is being erased (the owner deleting the
account in another tab) is taken back, its row and its stored file, rather than left behind (a file
the storage service refuses to delete at that moment is left to the hourly storage clean-up). An
entry the database saves late is the exception, described next.

**An upload whose answer is lost.** When the database restarts, times out or cannot confirm its
copies while an upload is being completed, the server cannot know whether the entry was saved. It
deletes the file only when the entry was certainly not saved, because the file may be the only copy
of a document that now exists. What follows depends on what the database did:

- **The entry was never saved.** Nothing names the file, and the hourly clean-up removes it once it
  can prove that, after about a day with the default settings, unless it has stopped itself.
- **The entry was saved.** The browser's next attempt is answered with the document once the entry is
  there; an attempt that comes before that ends the upload, and the document appears in the list later.
  If the entry
  landed only while a vault key rotation was running, or after it, that rotation may not have
  carried it, and the document can be sealed under a key the account no longer has: it is listed and
  does not open.
- **The entry was saved after an erasure of the account had finished.** The hourly maintenance
  deletes that entry with everything else stored late for the account (above), and the hourly
  clean-up then removes the file like any other that no entry names, unless it has stopped itself.
  Until then, and in the two cases that maintenance misses, the contents stay encrypted: the entry
  holds the document's key only sealed under the vault key, and the erasure deleted the server's
  sealed copies of that vault key.

On the server neither deletion is recoverable, and restoring a vault backup undoes neither; a
full backup saved before it brings back the documents it holds, as new uploads. The same fact
has an operational consequence that belongs to whoever runs the server rather than to whoever
uses it: because documents are not in the backups the server makes, the **storage volume is the
server's only copy of every uploaded file**, and it must be captured alongside the database and the deployment's `.env` —
the wrapped keys live in the database, the ciphertext lives in the storage service, and neither
half is usable without the other. The README's backup section gives the volumes and the
procedure, including why a file-level copy of a running storage engine is not a backup.

That answer is only available to the operator, and on a shared deployment the operator and the
account holder are not the same person. **Download all**, on the Documents page, is the half that
belongs to the account holder: it saves every document the list is showing (or, while some are
selected, just those, as **Download selected**) to their own device as **one ZIP archive**, each
document through the same four checks a single download makes: the row is the one asked for, the
framing agrees with the sealed copy, every segment authenticates, and the whole-file digest matches
BEFORE a byte of that
document is written into the archive. A document that fails any check is not in the archive at
all, and is named in the summary with its reason.

The archive is built in the page that holds the unlocked vault key, and that is the one place this
design refuses to PARSE a document's bytes. Building a ZIP does not parse them: the writer
(`services/documents/zipArchive.ts`, a few hundred lines in this repository with no dependency)
stores each file uncompressed, copies its bytes verbatim, and frames them with headers built from
numbers it was handed; the only computation over the bytes is CRC-32, which branches on no byte
value, exactly like the AES-GCM and SHA-256 that already run over the same bytes in the same page.
There is no compressor and no format interpreter. The part a document's author does control and
that becomes structure, its name and the names of the folders above it, is made safe segment by
segment before it becomes a path: separators and their look-alikes, control and direction-changing
characters, Windows-reserved characters and device names, dot-only names and over-long names are
all neutralised, so no entry can climb out of the folder it is extracted into or use a name Windows
reserves. Every path is unique, ignoring case. No entry name can outgrow the 16-bit field a ZIP
header records it in: the writer refuses such a name outright, and a folder chain deeper than the
50 levels the folder editor allows (which a restored, hand-edited backup or a server inventing
folders can still produce) is treated as unreadable, its documents going to the top of the archive. What is NOT bounded is the length of a
whole path, so a very deep folder tree can exceed Windows' default 260-character path limit; extract
such an archive near the top of a drive, or with long paths enabled.

The run reads each document with the row the list already validated, so it spends nothing from the
per-account request budget that lock and sign-out also draw on; only the segment reads count, against
their own budget. A short `Retry-After` from a rate-limiting proxy is waited out, as every paced bulk
action here does; a long one ends the run and is quoted.

Five limits are worth being plain about, because an export that is trusted for more than it is is
worse than none:

- **It is a copy, not a backup, and it is plaintext.** What lands on the device is the decrypted
  files, protected by nothing this application controls: the same trade the plaintext vault export
  makes, and it deserves the same handling. The archive also carries the account's **folder names**
  in plaintext, as its directory names.
- **It is one account's view at one moment.** It carries what that account can list: not another
  account's documents, not a row whose sealed metadata will not open (there is no key left to open
  it with, so there is nothing to hand back), and not a row already claimed for permanent deletion.
  Each of those is named in the summary rather than quietly omitted, and the panel says how many
  rows the view could not read at all.
- **An interrupted archive is still saved, with what it holds.** Stop, a vault lock (the idle
  auto-lock included, which a long run cannot postpone), leaving the page, the server's read limit
  and the archive's size limit all FINISH the archive with the documents already verified, as the
  separate files of the earlier design stayed saved. After Stop or a limit, Continue saves the rest
  in a further archive; after a lock or leaving the page the panel is gone, so the rest is taken by
  running Download all again (its names are chosen afresh and can repeat the earlier archive's).
  Nothing read after a lock or a sign-out is kept: the run checks the documents store's generation,
  which both move, before each document and inside each segment write, and drops the document in
  flight (a segment already on the wire may still arrive; it is discarded). What it does NOT do is
  withhold what was already verified, so after a lock or a sign-out the archive appears in the
  browser's downloads (or at the path chosen in the save dialog) just after it rather than before
  it. Closing the tab while an interrupted archive is still being finished loses that archive;
  while a run is active the page asks before it is closed.
- **Without a save dialog the archive is held in memory until it is saved.** Desktop Chrome and Edge
  write it straight into the file chosen in their save dialog, holding about one document at a time.
  Other browsers keep the archive's parts as Blobs until it is finished, up to about 512 MiB (or one
  larger document on its own), where the per-file design held one document at a time; a browser may
  spill such Blobs to its profile directory.
- **It cannot always confirm where the file went.** An archive handed to the browser's downloads is
  the last thing the page can observe, so the summary says it was _handed to your browser's
  downloads_ and points at the browser's own download list. An archive written through the save
  dialog is reported as saved only once the browser has committed the file.

The export changes nothing on the server: it is the same authenticated read of the same rows,
under the same per-user rate limits, and it is not audited for the same reason no other read is.

### Full backup

**Full Backup**, on the Backup Settings page, saves the account's vault backup AND every document
outside the trash, with its name, note, tags, folder and favorite, to the owner's device as one
file (`.hvbackup`). It is built in the browser and never emailed. What it is, and what it is not:

- **Names and contents are ciphertext.** Each document travels as the stored object, verbatim, with its row:
  the document key is still wrapped under the vault key, and the vault key is in the file only
  wrapped under the master encryption key and under the backup wrapping key, exactly as in a vault
  backup. The file is therefore exactly as zero-knowledge as the server. What is readable in it is
  what the server already holds: the tags, types, favorites, dates and folder structure of your
  entries, as in a vault backup, and each document's sizes, folder, favorite flag and timestamps. It
  carries no document name, tag or note in the clear.
- **Its confidentiality rests on two passwords.** Whoever holds the file can try to guess the
  master password (against the PBKDF2 copy of the vault key, 600,000 iterations) or the backup
  password (against the backup wrapping key, the same work factor; setup requires a strong one).
  Treat the file like a vault backup.
- **It is checked while it is written.** Every document is decrypted and verified (the row is the
  one asked for, its framing agrees with the sealed copy, every segment authenticates, the
  whole-file digest matches) before it is written, and one that fails is left out and named rather
  than saved broken. Before the file is finished the account's vault key is checked again: a key
  changed by a rotation or a master password change during the run refuses the file. An
  interrupted run (Stop, a lock, sign-out, leaving the page, or a server that stopped answering)
  saves nothing, because a backup that might pass for complete is the one thing this must not
  write.
- **Its integrity is signed.** The table of contents is signed with HMAC-SHA256 under a key derived
  from the backup wrapping key with HKDF and a label of its own (`hvault-full-backup-hmac-v1`), so
  a vault backup's signature can never verify it, and every document segment is AES-GCM bound to
  its document, its position and whether it is the last. A restore judges the signature with the
  rule a downloaded vault backup gets: verified by the account's own backup key, restored;
  verified only by the key the file carries, restored only once you confirm; verified by no key,
  refused. Unlike an emailed vault backup, a full backup is never unsigned: the reader refuses a
  file without a signature before anything is restored.
- **A restore never adopts the file's key, and reads it with fixed rules.** The reader parses only
  the container (a fixed header and footer and a bounded table of contents, every entry
  contiguous and of the size its row states), never a document's bytes, which are only
  decrypted. The vault part is restored exactly like a vault backup; each document is then
  decrypted with the backup's vault key, verified, and uploaded again through the ordinary upload
  path, so it is sealed afresh under this account's key and a new id. Which document it came from
  is sealed inside its own encrypted details (`restoredFrom`), so the server learns nothing new,
  and a repeated restore with Skip finds it there instead of uploading it twice.

Residuals, stated so the feature is not trusted for more than it does:

- **It is only as complete as the server's list.** The browser saves the documents the server says
  the account has. A hostile or damaged server can leave some out, and the file is then finished and
  signed without a warning. When it is saved, the page says how many items, folders and documents it holds:
  compare that with what you expect.
- **The idle auto-lock waits for it** while it runs in a visible tab (see **Auto-lock** below).
- **A lock or a sign-out while a restore is being sent** cannot take it back: it may still be
  stored, and nothing reports the result afterwards. Before that, a
  restore of either kind (vault backup or full backup) checks that the session and the vault key it
  was started under are still the ones in use, and is not sent when they are not.
- **Pace.** A restore re-uploads every document, so it spends the account's upload and part
  budgets: roughly sixty documents per fifteen minutes. A large restore waits these out; it can
  stop, and running it again with Skip finishes it.
- **A favorite is set after its upload,** so a restore that stops between the two leaves that
  document restored without its favorite.
- **Leaving the page through the app stops a running job,** because the router has no navigation
  guard; the page says so before the start, and closing or reloading the tab asks first.
- **A browser tab still on an older version** that edits a restored document's details drops the
  sealed `restoredFrom`, so a later repeated restore uploads that document again.
- **A server that answers with rate limits** can keep a visible job, and so the auto-lock pause,
  going for up to six waits of fifteen minutes per request. That server already serves the code
  this page runs, so it gains nothing it did not have.
- **Its documents are opened with one key, not with every key the file holds:** the vault key sealed
  under your master password when that opens, otherwise the copy sealed under the backup password,
  and the key your session holds only when neither opens.
  After a password reset that copy can still be the earlier key, and a full backup made then restores
  its documents only to the same account, and only while its master password stays the same; on
  another account, or after a password change, none of them opens, and each is reported as not
  restored. Before making one after a reset, recover the entries listed under Unreadable Entries
  in Settings, and then use Change Backup Password, in that order: the second step replaces the copy
  the first one needs.
- **A full backup made before a permanent delete or an account erasure still holds that
  document,** encrypted, for as long as the file is kept.

The hourly clean-up referred to above is the only thing in the system that deletes a stored
file without a request having asked for it, so the rule it works to is stated in the negative:
it deletes a file only when it can prove nothing refers to it. A file is left where it is
whenever its name is not one this system wrote, whenever the storage service does not report
how old it is, whenever it is less than a day old, whenever any entry at all names it —
active, in the trash, or part-way through being purged — and whenever the transfer that
created it could still be completed. Every one of those is a reason to do nothing, because an
unreclaimed file costs storage while a file deleted in error costs a document the server cannot
bring back. It also leaves alone the files of an account whose deletion is still running, which that
deletion removes itself. The clean-up also stops early once the storage service has refused
several operations in a row, so a failing service produces one short run an hour rather than a
run that never ends. And it stops deleting such files altogether, until the operator decides, when the
database looks like an older one restored under newer files.

### Importing codes from Google Authenticator

Reading an authenticator export happens entirely in your browser. The QR code is decoded, the
payload inside it is parsed, and the keys are turned into `otpauth://` links without any of it
reaching the server. The server is involved only if you then choose to create a vault item or
save the set into the document store, and by then the value is encrypted like anything else.

Three things about it are worth stating plainly.

**The decoder runs in the isolated document, not in the page that holds your vault key.** A QR
decoder is third-party code being fed pixels from whatever a camera was pointed at, which is the
one kind of input this application takes from outside the machine. It therefore runs in the same
sandboxed frame the document viewer uses: an opaque origin, no vault key beside it, no token, no
storage, and a policy that allows no `fetch` and no other host in a request. Running it in the application's own origin would
put it next to the unlocked vault with a full network available to it.

**The residual risk that frame does leave.** A compromised release of that decoder would run as a
script in the frame, and such a script can send out what the frame holds: the picture it was given,
and so the authenticator keys in it. It can do that by navigating the frame to another site or over
WebRTC, which the policy does not cover (see residual risk 1 under
[Displaying a stored document](#displaying-a-stored-document)). It could also make GET requests
without cookies to this server; the API refuses each one aimed at `/api/v1` before any handler runs,
because a request from the frame is marked as coming from another site, but its URL would land in
the reverse proxy's access log. These ways out cannot be closed for an iframe in every browser. They
are much smaller than the alternative, where the same compromise would have the vault key in reach.
The decoder is a small, zero-dependency package and is pinned like everything else.

**What the decoded keys are while they are on screen.** They are unwrapped TOTP secrets, which is
the plainest secret this application ever holds. They live in one module-level map, never in a
component's props or in a store, and they are overwritten with zeros when you leave the page, when
the vault locks, when you sign out, and when you press Start over. Strings derived from them for
display cannot be overwritten, because JavaScript strings are immutable; those are built at the
moment of use and not kept. Auto-lock is deliberately not suspended while the page is open, so a
long import can be interrupted by the lock, and the page says so rather than holding the vault
open for convenience.

### The file encryption tool

The file encryption tool turns any file and a password into a self-contained `.enc` file, and
back, entirely in your browser: neither the file nor the password is sent anywhere, and neither
touches your vault key. It works signed in or signed out, and a file it produces opens with the
same password on any machine.

**What an encrypted file controls before its password is checked.** An `.enc` file records the
key-derivation settings that sealed it (how much memory and how many passes the password
stretching used), and those bytes have to be read before the password can be tried, so at that
moment nothing has authenticated them. Until the cryptography library this project uses added a
bound, a crafted file of a few hundred bytes could demand far more memory-hard work than any
legitimate file needs, enough to freeze a browser tab for a very long time, and the only way to
find out was to start. The server's stored two-factor secrets record their iteration count the
same way; the server only ever reads rows it wrote itself, so its bound is defence in depth
against a tampered database rather than a path an outsider can feed.

**Both of H-Vault's decryption paths are now bounded before any key derivation starts.** The
file tool and the server's encrypted two-factor secrets each check the recorded settings against
a fixed budget first, and refuse anything above it without deriving a key. The browser budget is
deliberately tighter than the server's, because in the browser the memory-hard derivation runs on
the page's own thread: a file over budget would not merely be slow, it would freeze the tab until
the derivation finished. A named refusal is the better outcome, so a foreign `.enc` sealed above
the browser budget is refused with a message saying so, rather than a "try again" that can never
succeed. H-Vault's own settings sit comfortably inside both budgets, and every budget widens to
cover whatever the reading side itself would use to write, so **no file this tool has produced,
and no two-factor secret this server has stored, is affected**. Files made elsewhere with
unusually heavy settings are the only ones refused; a file sealed with the library's default Node
profile still opens.

The budgets are the library's defaults and H-Vault does not configure them in either direction.
Widening one would trade the refusal for a frozen tab. Narrowing one toward H-Vault's own cost
would refuse files that other runtimes legitimately produce, which would break exactly the
cross-machine use the tool exists for.

**A minimum must never be configured on the server's two-factor decryption.** The library also
supports a floor, refusing ciphertext sealed more cheaply than a set cost (on this path the
iteration floor is the one that binds; the memory-work floor is excluded as well, so that the
rule stays one rule), and from its 1.9.0
release that floor applies to ciphertext with no recorded settings as well. Two-factor secrets
stored by releases before the header format existed have no recorded settings and decrypt at a
fixed fallback cost, so a floor above that cost makes every one of them unreadable and locks the
accounts that hold them out of two-factor sign-in, and a floor above the lower count current releases
write does the same to every secret stored at that count. Raising the fallback cost to meet the floor
does not help: it changes the derived key, so the old secrets then fail their authentication tag
instead. Nothing in the running code prevents a floor from being added; the project's tests pin
both floors at zero next to a genuine pre-header ciphertext, and this paragraph exists so the
reason is not rediscovered the hard way.

### Your password generator settings are stored in the clear

The length, character types and minimum counts the generator uses are saved on your account as
ordinary settings, beside your auto-lock timeout and theme. They are not encrypted, so an operator
with database access, or anyone who obtains a copy of it, can see the policy behind the passwords
you generate.

This does not weaken a password in the way it may first appear. The strength figure this
application reports already assumes an attacker who knows the policy, which is the conservative
assumption and the correct one; a generated password's strength comes from the random choice
within that policy, not from the policy being secret. It is recorded here because it is
nonetheless a thing the server learns about you, and the threat model above should not have to be
read between the lines.

### Auto-lock

The vault locks after `autoLockTimeout` minutes without interaction (1 to 1440, default 15).
Locking discards the vault key and the master encryption key, clears decrypted data from memory and
clears the offline copy of the encrypted entries, unless the browser refuses that. Discarding means
dropping every reference the app holds, not overwriting the key: a browser-held key does not live in
memory page script can write to, so the app lets go of it rather than claiming to zero it. The
session itself stays alive, so unlocking needs only the master password, not a full sign-in.

Three properties of that timer are worth stating plainly, because the obvious implementation
gets them wrong:

- **The deadline is wall-clock, not elapsed timer time.** A `setTimeout` measures how long the
  page has been _running_, and browsers do not run a hidden tab on schedule: they throttle its
  timers to roughly one wake per minute after a few minutes hidden, may freeze a discarded tab
  entirely, and stop the clock outright while the machine sleeps. A timer can therefore only
  fire LATE — which for a lock means staying unlocked longer than you asked. H-Vault stores the
  deadline as an absolute instant and re-checks it against the clock whenever the page could
  have missed a wake: on becoming visible, on focus, on a bfcache restore, and on a coarse
  interval. Returning from an hour's sleep locks immediately rather than after the remainder of
  a stale timer.
- **Hiding the tab does not, by itself, lock the vault.** It stops resetting the idle deadline —
  nothing generates activity in a hidden tab — so a hidden tab still locks exactly on schedule.
  Locking sooner _because_ the tab is hidden is a separate opt-in setting (`lockOnHidden`, with
  its own delay in minutes), off by default. Earlier versions did this unconditionally after 30
  seconds regardless of the configured timeout, which meant switching tabs to look something up
  locked the vault; if you want that behaviour, turn it on and choose the delay.
- **A full backup or a full restore holds the idle deadline while it makes progress.** Both are
  long jobs the owner starts and watches, so each records its own progress (a verified segment, a
  stored part, a finished document, a wait the server asked for), and the deadline counts from the
  later of the last interaction and the last progress. Only while the tab is visible: progress in a
  hidden tab is not recorded, and a gap between two checks longer than a minute (a machine that
  slept, a frozen tab) credits nothing. There is nothing to release, so a job that stops making
  progress (finished, stopped, offline, waiting on a server it cannot reach, stuck on a request
  that never answers) lets the normal deadline run again one timeout after its last progress.
  `lockOnHidden`, a manual lock and signing out are unchanged, and an ordinary upload is still not
  activity.

The lock is a client-side control over key material in one browser. It is not an
authentication boundary: the server-side session, its refresh token and its absolute deadline
are what actually bound access, and `POST /auth/verify-unlock` — rate-limited per user — is what
checks the master password on unlock, so clearing browser storage cannot bypass it.

Two limits of it:

- **The time can be changed without the master password.** It is an ordinary setting of the account,
  so whoever holds a signed-in session can raise it, up to the maximum of a day.
- **A notification can stay visible over the lock screen for some seconds.** Messages such as
  "Created" or "Items moved to" name the entry, folder, tag or file they are about, and locking or
  signing out does not remove one already shown. Most disappear after five seconds, the longest
  after fifteen.

### The OS clipboard

Copying a secret puts it on the operating-system clipboard, which is shared with every
application on the machine and, on some systems, with clipboard-history tools and with other
devices via clipboard sync. H-Vault reduces the exposure window but cannot eliminate it.

- Every copy of secret material goes through one guard, which erases the clipboard after
  the `clipboardClearTimeout` setting (5 to 300 seconds, default 30) and on vault lock or
  logout. Closing the tab for good also asks for an erase, but only as a best effort: a page
  that is going away may never get to run it, so lock the vault before closing the tab if a
  copied secret matters.
- **A lock or logout during a copy erases that copy too.** If the browser is still writing the
  secret, or the copy is waiting for an earlier erase to finish, the write completes and the
  erase follows it at once. One further limit: H-Vault stops waiting for a write the browser
  has not answered after ten seconds and erases then, so a write that lands even later leaves
  the secret on the clipboard with nothing scheduled to remove it.
- **Backgrounding the window deliberately does not erase it.** Switching tabs, minimising,
  or being covered by another window is how you get to the application you are pasting
  into, so the deadline, not the visibility change, decides when the secret goes.
- **The browser decides whether a page may erase the clipboard at all, and no engine
  guarantees it.** Chromium rejects a clipboard write from an unfocused document, so if the
  deadline passes while H-Vault is in the background the erase physically cannot happen at
  that moment. Firefox and Safari state a stricter rule: they require a user gesture for
  _every_ clipboard write, which means a purely timer-driven erase can never succeed on
  those engines, foreground or background. **Do not read that contrast as "the timed erase
  is reliable on Chromium".** This project's own browser tests drive the real deadline on
  both engines it runs, with the page in front and — on Chromium — with the clipboard
  permission granted, and the write is refused on **both**. Whatever the underlying rule
  turns out to be on a given build, the design does not depend on knowing it: a timer-driven
  erase is treated as something that may be refused anywhere, and the retry below is what
  actually lands it.
  H-Vault does not abandon a refused erase. It retries on the next moment the engine will
  accept one: returning to the window, and — the trigger that also works on Firefox and
  Safari — your next click or keypress in H-Vault. In practice that means the erase lands
  the next time you interact with the app. Until then the secret is still on the clipboard.
  Locking or logging out _yourself_ (a real click, or `Ctrl`+`L`) erases it immediately on
  every engine, because that write happens inside your own keypress; when a copy is still being
  written, the erase follows it and may need that next interaction. An **idle auto-lock** is
  timer-driven, so on Firefox and Safari its erase is retried at your next interaction like
  any other.
- **The erase is unconditional and cannot verify what it is erasing.** Confirming that the
  clipboard still holds H-Vault's secret would require clipboard _read_ access, which would
  mean the page could read anything you had copied from any other application. The guard
  writes an empty string blind instead, which needs write access only. The consequence is
  that a pending erase can clear something you copied elsewhere in the meantime.
- Clipboard state is per browser tab. A lock or logout in one tab does not erase a secret a
  different tab copied, because only the focused tab can write to the clipboard and a tab
  that never copied anything cannot know what the clipboard holds.
- The clipboard is outside the encryption boundary entirely. Nothing H-Vault does protects
  a secret you have pasted somewhere and left there.

## Security practices in this repository

- Every push runs `npm run ci` locally through the `pre-push` hook — thirty-three gates,
  including a dependency audit at moderate and above over the production tree, an OSV
  advisory scan (osv-scanner) over every package in the lockfile, development tooling
  included (an advisory can be accepted only through a reviewed ledger entry that expires within
  thirty days and fails the scan once it no longer matches; none is accepted at present), ESLint with `eslint-plugin-security`, static analysis (CodeQL where the CLI is
  installed, otherwise Semgrep CE or OpenGrep, and the gate reports which engine answered),
  container builds scanned with Trivy (zero fixable CRITICAL/HIGH), a secret scan over the
  text files of the repository **and of its whole git history**, except for a short list of paths
  (among them the tests, `.env.example`, the lockfile and this document), gitleaks'
  provider-specific rule set over
  every commit (each allowlisted fixture pinned to one commit and recorded in the
  suppression ledger), the cross-user authorization matrix over the whole
  route table, a conformance run of the storage port against the real object-storage engine
  in a container, and a redaction suite that asserts no request value, audit row or
  production error body carries a secret. Eight further gates form the release tier, run on
  demand with `npm run verify:full` rather than by the release workflow, among them a fuzz run
  over the seven import parsers, a crash-consistency drill that SIGKILLs a real process
  mid-write, the mutation oracle (which today holds a floor for the `shared` leg only), and the
  deployment clean room.
- The gates are themselves guarded, because a security gate that can be edited to pass is
  not a control. Every marker that weakens a check — a skipped test, a silenced analyzer, a
  swallowed error — must be absent or written down in `.testfortress/suppressions.json`
  with an owner, a reason and an expiry; every gated number is ratcheted in one direction
  only against `.testfortress/baseline.json`; and `npm run verify:selftest` plants one
  defect per registered gate and requires each to go red for a reason its own report
  attributes to that defect. A gate whose prerequisite is missing on the machine — an
  absent CodeQL CLI, a stopped Docker daemon, an absent gitleaks or osv-scanner — is
  reported BLOCKED and counted separately, never as proven. In the pipeline itself an
  absent scanner is "could not run" (exit 2), which fails the push; only the static-analysis
  gate may report itself skipped, and only when neither CodeQL nor its fallback engine is
  installed.
- Every container sets `no-new-privileges` and drops all Linux capabilities, and every
  one but the database runs on a read-only root filesystem; the application, Nginx and
  bootstrap images run as a numeric non-root user. The object storage engine runs as root inside
  its container (an accepted residual, see "The object storage service" below), and so does the
  short-lived database-user provisioning one-shot. The database container is the exception to
  the capability and read-only rules: its entrypoint starts as root to fix volume ownership, adds
  back exactly five capabilities and keeps a writable root filesystem. The Compose stack publishes exactly one
  loopback-bound port; the database and the object storage have no published port and no route to
  the internet. That shuts out other machines, not the host: on an ordinary Docker installation any
  process on the host can connect to a container's address, `internal: true` or not, and what stops
  it there are the credentials both services require. With rootless Docker the host has no route to
  them. In the other direction, a container on an ordinary installation can reach the services of the
  host that listen on all its addresses, or on that network's own, unless the host's firewall stops
  it.
- Secrets reach only the containers that use them. The application gets the root `.env`; the
  index-building one-shot, which runs the stack's largest image (its whole development toolchain),
  gets only the database URI, the pool sizes, the three retention settings and the mode, never a
  JWT, session, 2FA, mail or storage secret; and the database root credential exists only in the
  database and its user-provisioning one-shot. A test holds the one-shot's settings to exactly the
  keys it reads, and the deployment drill checks the environment it actually ran with.
- Secrets are validated at boot: the app refuses to start in production with a
  placeholder secret, a non-HTTPS origin, or a partial mail configuration.
- Dependency install scripts are reviewed rather than trusted by default: the root
  `package.json` `allowScripts` list approves the two the tooling needs, each pinned to the
  reviewed version, and denies the rest, including an install-telemetry script, which
  `scarfSettings` also opts out of. Be precise about its strength: current npm releases treat
  the list as advisory, still running every install script, denied ones included, and only
  reporting the ones it does not cover; a later npm release enforces it. That is why the
  telemetry opt-out is set separately. The production images install with scripts disabled
  either way.
- The release workflow gives write access only to the jobs that publish. The job that
  installs dependencies and runs the gauntlet holds a read-only token and does not keep it in
  its checkout, so a compromised dependency or tool running there cannot push to the
  repository, publish an image or move a release tag. The two image jobs may push packages,
  the job that tags the images may also sign their provenance, and only the release job may
  push a git tag or publish a Release; each checks the commit out afresh and runs only this
  repository's own scripts on the host (plus, in the job that tags the images, GitHub's own
  attestation action). Every GitHub Action is pinned to a full commit SHA, the
  five downloaded tools (actionlint, hadolint, oasdiff, gitleaks and osv-scanner) are checked
  against SHA-256 values committed in the workflow, and
  `diff-cover` is installed from a hash-locked requirements file. Be precise about the limit:
  code that runs in the gauntlet job can still read what that job can read and make it fail
  or pass, and these things it fetches are not pinned by a hash committed here: the runner
  image itself (`ubuntu-26.04`, named outright so it changes only with the workflow, but not
  pinned to a digest); the Node toolchain `actions/setup-node` downloads; the
  Playwright browsers and the system packages `playwright install --with-deps` installs
  through apt; the Alpine packages `apk upgrade` pulls into the images the image gate and the
  release build (their base images, `node:24-alpine3.25`, `mongo:8.0`, Nginx and Garage, are
  all pinned by digest, as are the Dockerfile frontend and the BuildKit the release builds
  with, and the development stack's database names the same digest); the vulnerability
  database Trivy fetches (the scanner itself, `aquasec/trivy:0.77.0`, is pinned by digest:
  Trivy's own releases were compromised in March 2026, GHSA-69fq-xp46-6x23); and the MongoDB
  server binary the test harness downloads, which is checked only against a checksum served
  from the same host. The npm dependency tree is pinned by the lockfile's integrity hashes.

## Hardening your own deployment

Work through the **Deployment security checklist** in the [README](README.md) before you
put an instance in front of real data — in particular: set a dedicated
`TWO_FACTOR_ENCRYPTION_KEY`, generate every secret randomly, terminate TLS, set
`TRUST_PROXY_HOPS` to the true number of proxies, and keep the single published port bound
to `127.0.0.1`. If the server must make no request to a third party it was not asked to,
set `UPDATE_CHECK_ENABLED=false`; the release check is then off, and the app says so.

### Release integrity: the published images

Every release from 0.20.0 on publishes three images to GitHub's container registry,
`ghcr.io/hiprax/hvault-app`, `hvault-web` and `hvault-bootstrap`, under one tag per release
(`X.Y.Z`, never `latest`), each holding a `linux/amd64` and a `linux/arm64` image. `docker
compose pull` fetches them. Nothing else in the stack is published: the database image is built
on your server from the pinned MongoDB image, and the storage engine is pulled from its upstream
by digest.

What stands behind each image:

- **It was built from the release commit, after the gauntlet passed on it**, by
  `.github/workflows/release.yml` on GitHub-hosted runners (native x86 and native ARM), from
  this repository's `docker/Dockerfile`, with every base image, the Dockerfile frontend and the
  BuildKit that runs the build pinned by digest.
- **The bytes behind each tag were scanned and run first.** Each platform's images are
  pushed untagged (an untagged digest can already be pulled, like anything in a public
  package, but no install or update step names one), pulled back, scanned with the
  digest-pinned Trivy (a fixable CRITICAL or HIGH finding outside the reviewed baseline fails
  the release), and stood up with the real `docker-compose.yml` for one real user journey
  through its single port. Only after both platforms passed are they tagged. The registry
  token never reaches the build containers, the scanner (which is handed a saved tarball, with
  no Docker socket and no credential, after the job has signed out) or the smoke-test stack.
- **A signed build provenance.** Each tag's index carries a SLSA provenance attestation, signed
  through Sigstore by GitHub's own attestation action, naming the repository, workflow, commit
  and run that built it. Check it before you run an image (GitHub CLI 2.68 or later, the first
  with `--source-ref`):

  ```bash
  gh attestation verify oci://ghcr.io/hiprax/hvault-app:0.20.0 --repo Hiprax/h-vault \
    --signer-workflow Hiprax/h-vault/.github/workflows/release.yml \
    --source-ref refs/heads/main --deny-self-hosted-runners
  ```

- **A released tag is not moved.** The workflow tags a version's images only while that
  version has no git tag, refuses to replace them once it has, and tags from `main` only.
  The registry itself would let the repository's owner move a tag, though, so a deployment that
  must never change underneath you pins the digests, in a `docker-compose.override.yml` beside
  the compose file (the keys are the SERVICE names; the web image runs as `hvault-nginx`):

  ```yaml
  services:
    hvault-app:
      image: ghcr.io/hiprax/hvault-app:<version>@sha256:<digest>
    hvault-nginx:
      image: ghcr.io/hiprax/hvault-web:<version>@sha256:<digest>
    hvault-bootstrap:
      image: ghcr.io/hiprax/hvault-bootstrap:<version>@sha256:<digest>
  ```

  For each `<digest>`, take the `Digest:` line of
  `docker buildx imagetools inspect ghcr.io/hiprax/<image>:<version>`. The override then
  outranks every update: the documented and in-app update steps move the compose file and the
  database image to the new release, but these three stay on their pinned digests until you
  edit them, so change them in the same step as `HVAULT_VERSION`.

What it does not cover. Running the published images means trusting this repository's release
workflow, GitHub Actions and the registry, on top of the source. A compromised build dependency
could alter the image it builds: the gauntlet ran first on the same commit and lockfile, and the
published bytes were scanned and run, but neither proves the absence of a well-hidden change.
The way out of that trust is to build from source on your own machine:
`docker compose up -d --build --wait` builds the very same Dockerfile from your checkout. The
release build also pulls things no hash here pins: the runner images, the Alpine packages
`apk upgrade` installs at build time, and Trivy's vulnerability database.

### The database's root credential

The root password reaches two containers through their environment: the database, and the
one-shot that provisions the application's own database user. A command line
(`/proc/<pid>/cmdline`) can be read by every account on the Docker host under the default
`hidepid=0`, while a process's environment can be read only by the account that owns it. So the
database healthcheck reads the password from its environment and signs in from inside its script,
and the README's backup, restore and rotation commands do the same. A test fails if any service's
healthcheck, entrypoint or command expands a password or secret, or if a documented command
passes one as an argument; and once the stack is up, the deployment drill watches the command
lines of the database container's `mongosh` processes across two healthcheck runs for every
secret it generated.

One exposure is outside this repository's control. On the **first** start against an empty data
volume, the official MongoDB image's initialisation passes the root user name and password to its
`jq` helper as arguments, for a few milliseconds, while it creates the root user; later starts skip
that step. Nothing this repository runs or documents does so otherwise.

Releases up to and including 0.15.0 passed the password to `mongosh` as `-p` in that healthcheck,
every ten seconds, and the README's earlier command for rotating `MONGO_APP_PASSWORD` put the new
application password on the command line once. **If other people have accounts on your Docker
host, rotate `MONGO_ROOT_PASSWORD`** (and `MONGO_APP_PASSWORD`, if you rotated it with that earlier
command): inside the database first, then in `.env`, then `docker compose up -d --wait` (the
README's "Rotating secrets" table has the exact commands, which keep the new value off the command
line). Changing `.env` alone does not rotate it: the database creates the root user only on its
first start, so the healthcheck would then fail to sign in and the stack would not come up. On a
host where only you and the Docker daemon's account log in, rotating it is optional.

### The object storage service

The bundled Docker stack runs an S3-compatible storage service for the document store. Three
properties of it are load-bearing. The first two are asserted by the test suite rather than
left to a reviewer's eye; the third is a measured behaviour of the engine, so it is written
down and covered by the deployment drill rather than by a unit test:

- **It publishes no port and sits on the internal network.** Its S3 API authenticates with a
  static key pair and has none of the application's rate limiting, CSRF handling or session
  management in front of it, so no other machine can reach it, and only the app holds its key pair.
  Processes on the host can reach it unless Docker runs rootless, and then that key pair is what
  stops them. Do not publish it "for tooling"; use `docker compose exec` instead.
- **Its image is pinned by digest.** It is the one image in the stack this repository does not
  build, and a tag is a mutable pointer (the base images the others are built from are pinned the
  same way).
- **Its bucket credentials rotate as a pair.** Measured against the pinned engine: changing
  the secret alone makes the service exit 1 and refuse to start rather than adopt the new
  value, which under a restart policy is a crash loop. Change the access key id and the secret
  together, then delete the superseded key and check that it is gone: until then the old pair still
  opens the bucket. A deleted id is refused for ever. The README's secret-rotation table carries
  the procedure.

The service holds nothing but ciphertext: documents are sealed in the browser under a key the
server never sees, so it holds no filename, no MIME type, no tag, no note and no content. That
is what makes it safe for it to be a separate service at all — but it is also why its volume,
and only its volume, holds your users' files. See the backup boundary above.

**It runs as root inside its container: an accepted residual.** The engine's image declares no
user, so in the default stack its process runs as root inside its container. That is bounded. The
test suite holds these parts of the bound: it sits on the internal network only, with no published
port; every capability is dropped and `no-new-privileges` is set; and it has a read-only root
filesystem. The remaining part is the document store's design rather than the stack's: it holds
nothing but ciphertext, sealed in the browser. Within the internal network it can still connect to the
database and the application like any process there, and to services of the host that listen where
that network reaches them, so a compromise of it is a foothold on that
network; using its root on the host would take a container-runtime escape, and where Docker runs
rootless, the container's root is an unprivileged account on the host. It is not closed by
default because the volumes an existing deployment's engine wrote are owned by root, and an engine
started as another user on them refuses to start (a crash loop under the restart policy; measured
against the pinned image). An operator who wants it closed can switch to the optional non-root
image, `docker/garage.Dockerfile` (the same pinned image plus a numeric non-root user), with a
one-shot that first hands both volumes to that user; the compose wiring for both is shipped
commented out in `docker-compose.yml`, with the instructions, and was validated against a fresh
volume and against one the stock image had filled. Going back to the stock image needs the volumes
handed back to root first; the same comment gives that command.
