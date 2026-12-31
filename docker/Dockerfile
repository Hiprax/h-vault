# syntax=docker/dockerfile:1.28.0@sha256:bb22d9815c728170f72750f4e5b0d672e06176142e1d602c7e66c050100b7e5b
# =============================================================================
# H-Vault — single multi-target image definition
# =============================================================================
# One Dockerfile builds every first-party image in the stack:
#
#   target: app          Express API + the SPA fallback (node, non-root)
#   target: web          Nginx serving the SPA bundle + proxying /api -> app
#   target: bootstrap    One-shot: creates the MongoDB indexes, then exits
#   target: development  Hot-reload image used by docker-compose.dev.yml
#
# Keeping `app` and `web` in ONE Dockerfile is load-bearing, not cosmetic. Both
# consume the client bundle, and they MUST consume the *same* bundle: `app`
# serves `index.html` (Express injects the per-request CSP nonce and helmet's
# security headers into it), while `web` serves the content-hashed `/assets/*`
# that this exact `index.html` references. Two independent builds could emit two
# different sets of asset hashes, and the app would 404 every script it asks for.
# Because both targets `COPY --from=build-client`, BuildKit builds that stage
# once and both images share the identical layer — divergence is impossible.
#
# Build context is the repo ROOT (see docker-compose.yml), not this directory.
#
# The `# syntax=` line above is pinned by digest for the same reason as every
# FROM below: BuildKit pulls that frontend image and hands it this whole file,
# so a floating `dockerfile:1` would be a mutable pointer at the code that
# decides what the published images contain. docker/mongo.Dockerfile names the
# same digest (docker-hardening.test.ts holds the two equal).

# Base tag is pinned to the Alpine 3.25 variant, NOT the floating `node:24-alpine`,
# which moves onto the next Alpine release whenever its publisher decides so.
# It carries Node v24.24.0 (the security release of 2026-12-09) and npm 11.21.3, both
# read from inside the image. The 3.23 variant used before is no longer published: its
# last build holds v24.23.0, so refreshing that pin can never bring the fixes in.
# 3.23 had been chosen because `npm` crashed at launch (SIGSEGV, exit 139) on Alpine
# 3.24 under a WSL2 kernel. Building FROM SOURCE under WSL2 is UNTESTED on this base;
# the published images are not affected, because installing them compiles nothing.
#
# Pinned by DIGEST as well as by tag: a tag is a mutable pointer the publisher can
# move onto different bytes, and the digest is what Docker enforces. It is the
# multi-platform index digest, read from the registry on 2026-12-25 (both
# `docker buildx imagetools inspect` and the registry's Docker-Content-Digest
# header agreed); move it deliberately, by reading the new one the same way, and check
# the Node version INSIDE the image too (CONTRIBUTING, "Refreshing the release
# workflow's pins"): a dropped tag reports the same digest for ever.
# `apk upgrade` below still pulls current Alpine fixes into every build.
FROM node:24-alpine3.25@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS base
WORKDIR /app
# Patch the base image's OS packages before anything is built on top of them, for
# the same reason and by the same means as the `web` stage below.
#
# node:24-alpine is rebuilt when NODE releases, not when Alpine publishes a
# security release, so it lags its own branch: the 3.23 variant once shipped openssl
# 3.5.7-r0 while Alpine v3.23/main carried 3.5.8-r0, and Trivy flagged libcrypto3/libssl3 as a
# fixable HIGH (CVE-2026-14456, an unbounded pending-connection queue in the QUIC
# listener) in BOTH `app` and `bootstrap`. Nothing here is a QUIC server, and
# Node's prebuilt musl binary bundles its own OpenSSL — these two packages are
# present because the Alpine rootfs itself needs them — but the fix is one apk
# transaction away, so it is taken rather than argued about.
#
# It lives in `base` so every derived image inherits it from ONE instruction. It
# cannot cross Alpine releases: /etc/apk/repositories in this base points at the
# v3.25 branch, so the upgrade stays inside 3.25 (see the tag pin above).
# Deliberately NOT
# `apk add --upgrade <pkg>=<version>`: hadolint DL3018 would demand the pinned
# revision, and a pinned apk revision breaks every build on the day Alpine
# publishes the next one — a red gate for a reason that has nothing to do with
# this repository.
RUN apk upgrade --no-cache
# mongodb-memory-server (a server devDependency) downloads a ~150 MB mongod
# binary in its postinstall. Nothing in any image runs it — the unit tests do,
# and they never run in a container — so skip the download entirely.
ENV MONGOMS_DISABLE_POSTINSTALL=1

# -----------------------------------------------------------------------------
# development — hot-reload image (docker-compose.dev.yml)
# -----------------------------------------------------------------------------
FROM base AS development
ENV NODE_ENV=development
# Same directory-mode trap as the `deps` stage below.
RUN mkdir -p packages/shared packages/server packages/client
COPY --chmod=0644 package.json package-lock.json* ./
COPY --chmod=0644 packages/shared/package.json ./packages/shared/
COPY --chmod=0644 packages/server/package.json ./packages/server/
COPY --chmod=0644 packages/client/package.json ./packages/client/
RUN npm ci && npm cache clean --force
COPY . .
# Same host-mode normalisation as the build stages. This image runs as root
# today, so it is not broken by a 0600 checkout — but it is one `USER` directive
# away from being, and a dev image that only works for the person who built it is
# the same defect wearing a different hat.
# One RUN, not two: hadolint's DL3059 counts consecutive RUN instructions, and
# the config gate ratchets its below-error findings downward.
RUN chmod -R a+rX,go-w package.json tsconfig.base.json packages && npm run build:shared
CMD ["npm", "run", "dev"]

# -----------------------------------------------------------------------------
# deps — every build-time dependency, in one install
# -----------------------------------------------------------------------------
# The install is deliberately NOT scoped with --workspace. `tsc` (which every
# package's build script invokes) and `husky` both live in the ROOT
# devDependencies, and `npm ci --workspace=<pkg>` does not install the root
# workspace unless --include-workspace-root is passed — so a scoped install here
# produces a tree with no `tsc` in it and every build fails on "not found".
#
# --ignore-scripts serves two purposes at once:
#   * it skips the root `"prepare": "husky"` lifecycle script, which cannot work in
#     an image (the .git directory is excluded from the build context);
#   * it skips @hiprax/crypto's optional native `argon2` build, so Alpine needs no
#     python/make/g++ toolchain. Nothing here needs argon2 — the server uses only
#     the sync PBKDF2/AES-GCM path, and the client's Argon2id is WebAssembly via
#     hash-wasm. Optional dependencies are still INSTALLED (they carry the
#     platform binaries for Rolldown, esbuild and Tailwind's oxide, which the
#     client build and `tsx` need); only their install scripts are skipped.
#
# -----------------------------------------------------------------------------
# HOST FILE MODES MUST NOT ENTER THE IMAGE — the rule for every stage below.
# -----------------------------------------------------------------------------
#
# `COPY` PRESERVES the source file's mode. On a checkout created with a
# restrictive umask — which this one is, at 0600 — every file copied from the
# build context lands root-owned and unreadable by anyone else, and both runtime
# images drop to `USER 1000:1000` — the `node` account. Measured on the images
# this repository builds today: `/app/package.json` arrived `-rw-------`, so
# `hvault-app` died at launch with "Cannot find package '/app/node_modules/@hvault/shared/index.js'"
# (Node cannot read a workspace's package.json to resolve it) and
# `hvault-bootstrap` died with `npm error EACCES ... open '/app/package.json'`.
# The app gates on the bootstrap completing, so the whole stack stays down — and
# no gate sees it, because the image gate builds and scans the images without
# ever running one.
#
# Two shapes, and they are not interchangeable:
#   * a FILE copy takes `--chmod=0644` directly;
#   * a DIRECTORY copy is normalised afterwards with `chmod -R a+rX,go-w`, never with
#     `--chmod`. `--chmod` applies ONE mode to files and directories alike, so
#     `--chmod=0644` on a tree strips the execute bit every directory needs and
#     reproduces the `dr--r--r--` EACCES trap docker/mongo.Dockerfile:43-49
#     documents. `a+rX,go-w` adds read for everyone and execute only where it
#     already applies (directories, and files that were already executable), then
#     removes group and other WRITE — because `a+rX` alone never takes anything
#     away, so a `umask 000` host would ship a world-writable source tree instead
#     of an unreadable one. The mode is then decided by this file in both
#     directions, which is what "hermetic" has to mean.
#
# `docker-hardening.test.ts` asserts this statically, so the class cannot return.
FROM base AS deps
# The parent directories are created FIRST, and that is not tidiness.
# `COPY --chmod=0644 packages/shared/package.json ./packages/shared/` into a
# directory that does not exist yet makes BuildKit create `packages` and
# `packages/shared` WITH THAT MODE — `drw-r--r--`, no execute bit, so uid 1000
# cannot traverse into it and every path below is EACCES. That is the exact trap
# docker/mongo.Dockerfile:43-49 records, and it was reproduced here on the first
# attempt at this fix. `mkdir -p` leaves them 0755 and the COPY then sets only
# the file's mode.
RUN mkdir -p packages/shared packages/server packages/client
COPY --chmod=0644 package.json package-lock.json* ./
COPY --chmod=0644 packages/shared/package.json ./packages/shared/
COPY --chmod=0644 packages/server/package.json ./packages/server/
COPY --chmod=0644 packages/client/package.json ./packages/client/
RUN npm ci --ignore-scripts && npm cache clean --force

# -----------------------------------------------------------------------------
# prod-deps — runtime dependencies only (no dev, no optional)
# -----------------------------------------------------------------------------
#
# --ignore-scripts is required, not cosmetic. The root package.json declares
# `"prepare": "husky"`, and npm runs `prepare` on every install — including this
# one. With --omit=dev, husky (a devDependency) is not installed, so the script
# exits 127 and takes the whole build down. Nothing in the RUNTIME dependency tree
# has an install script worth running anyway: the only native module in play is
# @hiprax/crypto's optional `argon2`, which --omit=optional already excludes.
FROM base AS prod-deps
# Same directory-mode trap as the `deps` stage above.
RUN mkdir -p packages/shared packages/server
COPY --chmod=0644 package.json package-lock.json* ./
COPY --chmod=0644 packages/shared/package.json ./packages/shared/
COPY --chmod=0644 packages/server/package.json ./packages/server/
RUN npm ci --workspace=packages/shared --workspace=packages/server \
      --omit=dev --omit=optional --ignore-scripts \
 && npm cache clean --force

# -----------------------------------------------------------------------------
# build-shared / build-server / build-client
# -----------------------------------------------------------------------------
FROM deps AS build-shared
COPY --chmod=0644 tsconfig.base.json ./
COPY packages/shared ./packages/shared
RUN chmod -R a+rX,go-w packages/shared && npm run build -w packages/shared

FROM build-shared AS build-server
COPY packages/server ./packages/server
RUN chmod -R a+rX,go-w packages/server && npm run build -w packages/server

# The client compile waits for the server compile. Both stages derive from
# build-shared, so BuildKit would otherwise run them at the same time and their
# memory peaks would ADD: the server type-check plus the client bundle is what got
# a 1.6 GiB host's build killed by the OOM killer. Binding one file from
# build-server makes this RUN wait until that stage is complete. BuildKit keys the
# mount by the bound file's CONTENT, and the server's package.json changes only
# with its dependencies, its scripts or a release's version bump, so an ordinary
# server code change still leaves this step cached. The cost on a large machine is the server compile's few seconds no
# longer overlapping this one.
FROM build-shared AS build-client
COPY packages/client ./packages/client
RUN --mount=type=bind,from=build-server,source=/app/packages/server/package.json,target=/tmp/after-build-server chmod -R a+rX,go-w packages/client && npm run build -w packages/client

# -----------------------------------------------------------------------------
# bootstrap — one-shot MongoDB index creation, then exits
# -----------------------------------------------------------------------------
# In production Mongoose runs with `autoIndex: false` (config/database.ts), so
# indexes are NEVER created implicitly. They are not merely a performance
# concern here: the `users.email` UNIQUE index is what refuses a second account
# for one address, and the AuditLog / RefreshToken
# TTL indexes are what bound their collections' growth. Without this step the
# stack boots and *appears* healthy while silently losing those guarantees — so
# compose gates the app on this container completing successfully.
#
# It reuses the existing, drift-tested `scripts/create-indexes.ts` (whose model
# list, scripts/indexedModels.ts, a unit test asserts covers every model) rather
# than duplicating the registry. That script is TypeScript run through `tsx`, so
# this target derives from `build-server`, which already carries the dev
# dependencies and the sources. The container runs for a second or two and exits;
# its layers are shared with the build stages, so it costs no extra disk.
FROM build-server AS bootstrap
ENV NODE_ENV=production

# THIS IMAGE SHIPS NO PACKAGE MANAGER.
#
# It used to `npm install -g npm@12` purely so that `npm run create-indexes -w
# packages/server` worked at runtime, and npm's own BUNDLED dependency tree then
# became the largest source of findings in the whole stack: undici
# (CVE-2026-12151), brace-expansion twice (CVE-2026-14257, then CVE-2026-69152)
# and ip-address (CVE-2026-69192, inconsistent parsing leading to SSRF and a
# trust-boundary bypass). None of them is reachable here — this one-shot runs a
# fixed command against the local database and exits, on the internal `data`
# network with no egress and no published port — but each one had to be argued
# about in scripts/ci/trivy-baseline.json, and npm ships no release that clears
# them: `npm@12` already resolves to the newest 12.x, and the vulnerable copies
# live under /usr/local/lib/node_modules/npm/node_modules, which this project's
# root `overrides` provably cannot reach.
#
# So the script is invoked through its own binary instead, exactly as the `app`
# stage does and for the same reason. `npm run create-indexes -w packages/server`
# was only ever an indirection for `tsx scripts/create-indexes.ts` with
# cwd = /app/packages/server; the WORKDIR below supplies that cwd, which is
# load-bearing twice over — the script's own relative path, and @hiprax/logger's
# eager `<cwd>/logs` mkdir described below.
#
# THIS IMAGE SHIPS NO TYPESCRIPT COMPILER EITHER, for the same reason. It inherits
# every dev dependency from `build-server`, and since the build moved to
# TypeScript 7 that includes a NATIVE compiler (`@typescript/typescript-linux-x64`,
# a Go binary) whose embedded Go standard library the image scan reports as
# carrying fixable HIGH findings. Nothing here runs it: `tsx` transpiles through
# esbuild and never loads the `typescript` package, and the compile already
# happened in the stage this one derives from. So `@typescript/*`, the
# `typescript` compatibility package and their three `.bin` links are removed in
# the same layer as npm, and the image scan judges what the container can
# actually execute.
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx \
      /app/node_modules/@typescript /app/node_modules/typescript \
      /app/node_modules/.bin/tsc /app/node_modules/.bin/tsc6 /app/node_modules/.bin/tsserver

# The log directory MUST exist and be owned by `node` before the drop to that user.
# This was the difference between a stack that comes up on a fresh clone and one
# that does not, and it is kept although the script no longer opens a log file:
#   * `npm run <script> -w packages/server` runs with cwd = /app/packages/server
#     (the script is `tsx scripts/create-indexes.ts`, a relative path that only
#     resolves from there);
#   * the script used to import src/config, which calls createLogger() at MODULE
#     SCOPE. It now reads only src/config/indexConfig.ts, which loads no logger
#     (F-20: the one-shot is given no secret, so it cannot load the application
#     configuration), but any later import that reaches the logger brings the
#     next point back;
#   * @hiprax/logger eagerly mkdirs `<cwd>/logs` and THROWS if it cannot;
#   * /app/packages/server was created by COPY as root (0755), so uid 1000 cannot
#     create anything inside it -> EACCES -> the bootstrap exits non-zero -> the
#     app's `service_completed_successfully` gate never opens -> nginx never starts.
#
# It is easy to miss because a developer's machine usually HAS packages/server/logs
# lying around from a local `npm run dev`; with a bare `logs` in .dockerignore that
# directory was copied in, and mkdir on an existing directory succeeds even without
# write permission. A fresh clone has no such directory, and the stack dies.
RUN mkdir -p /app/packages/server/logs && chown -R node:node /app/packages/server/logs

# `1000:1000`, not `node`. It is the SAME account — the base image's
# /etc/passwd carries `node:x:1000:1000`, and a numeric USER is still resolved
# through it, so $HOME is /home/node either way (measured on
# node:24-alpine3.25). Written numerically because that is the form the OTHER
# half of this contract is written in: docker-compose.yml pins every tmpfs this
# container mounts to `uid=1000,gid=1000`, and a tmpfs whose owner disagrees with
# the process is the failure the app service's tmpfs comment in docker-compose.yml
# records as an app that exits 0 silently and never restarts. Two spellings of
# one uid is how those two drift apart.
# hadolint DL3066 asks for the same thing for its own reason: a name has to be
# resolvable, a number always is.
USER 1000:1000
# The cwd every line of the comment above depends on. Set as its own directive
# rather than assumed, so a reader does not have to trace it back to `base`.
WORKDIR /app/packages/server
CMD ["/app/node_modules/.bin/tsx", "scripts/create-indexes.ts"]

# -----------------------------------------------------------------------------
# app — production API server (also serves the SPA when hit directly)
# -----------------------------------------------------------------------------
FROM base AS app
ENV NODE_ENV=production
# Listen on every interface INSIDE the container: the server's own default is
# 127.0.0.1 (right for a bare-metal host), which would refuse every connection
# from outside the container, the stack's Nginx included. Compose pins the same
# value; this keeps an image run on its own reachable too.
ENV HOST=0.0.0.0

# The production runtime executes `node` directly (see CMD and HEALTHCHECK) and
# never invokes npm. Remove the global npm CLI: the Alpine base ships it with a
# bundled undici that Trivy flags as a fixable HIGH (CVE-2026-12151), and a
# runtime image has no reason to carry a package manager. Removing it eliminates
# the finding at the source and shrinks the attack surface to Node plus the app.
# The COPY below only touches /app, so it never restores /usr/local npm.
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx

# The production dependency tree exactly as npm laid it out: the hoisted root
# node_modules, whichever per-package node_modules npm's hoisting decided to
# create (today: none — but that is an npm implementation detail that changes with
# the dependency graph), the workspace symlinks that point node_modules/@hvault/*
# back at packages/*, and the package.json files those symlinks resolve through.
# Copying the tree wholesale instead of cherry-picking directories means the image
# cannot silently lose a path when the graph shifts.
COPY --from=prod-deps /app/ ./

COPY --from=build-shared /app/packages/shared/dist ./packages/shared/dist
COPY --from=build-server /app/packages/server/dist ./packages/server/dist
# The client bundle. Express serves `/` and `/index.html` from here (through
# helmet, so the document keeps its CSP and its other security headers) and falls
# back to index.html for deep-linked SPA routes. Nginx serves `/assets/*` from its
# own copy of this identical build; this one is both the SPA-shell source and a
# complete standalone fallback if the app is ever run without Nginx in front.
COPY --from=build-client /app/packages/client/dist ./packages/server/public
# The isolated render document, and it lands OUTSIDE the directory above on
# purpose. `packages/server/public` is the `express.static` root, and the
# sandbox document's entire containment is the per-response
# Content-Security-Policy Express attaches to it
# (packages/server/src/config/sandboxCsp.ts). A copy inside the static root is
# one `express.static` could answer off disk under helmet's APPLICATION policy
# instead — measured: Express 5 matches the raw pathname while `send` decodes
# and normalises it, so /sandbox%2Ehtml, //sandbox.html, /sandbox.htm%6C and
# /%73andbox.html all miss the route that was supposed to claim the document.
# The client build therefore emits it into its own `dist-sandbox/`, and this is
# where that directory lands. `packages/server/src/config/clientArtifacts.ts`
# is the one place the server names either path. Same argument as the `web-root`
# stage below makes for Nginx, from the other side.
COPY --from=build-client /app/packages/client/dist-sandbox ./packages/server/sandbox-document

EXPOSE 5000

# Exits explicitly on success rather than waiting for the event loop to drain: an
# unconsumed fetch body keeps undici's pooled socket ref'd, so the process would
# linger for as long as the keep-alive timer says, and a probe that overruns
# --timeout is recorded as a FAILURE. (Compose overrides this healthcheck with its
# own; this one is what `docker run` of the image alone gets, so it must agree.)
#
# Exec form (a JSON array), never the shell form: the shell form wraps the probe
# in `/bin/sh -c`, which adds a process to every 30-second check and makes the
# shell — not node — the process whose exit status Docker records. It also
# matches the CMD below, so both entry points into this image are read the same
# way. hadolint DL3025 asks for it; the reason to want it is the extra process.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:5000/api/v1/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]

# The `node` account, numerically — see the bootstrap stage above for why the
# number rather than the name.
USER 1000:1000

CMD ["node", "packages/server/dist/server.js"]

# -----------------------------------------------------------------------------
# web-root — the SPA bundle, minus its two HTML documents
# -----------------------------------------------------------------------------
# The HTML document is ALWAYS served by Express, never by Nginx, because helmet
# (inside Express) is what attaches the Content-Security-Policy with its
# per-request nonce, X-Frame-Options, Referrer-Policy and COOP to it. A copy of
# index.html sitting in Nginx's document root would be a header-free version of
# the app one URL away, so the file is removed here: Nginx cannot serve what it
# does not have, no matter how a future `try_files` edit is worded.
#
# sandbox.html is removed for the same reason and with a sharper consequence. It
# is the isolated document every stored file is rendered inside, and its whole
# isolation IS the per-response policy Express attaches to it
# (packages/server/src/config/sandboxCsp.ts). Served off this disk it would
# instead carry the doc-root's `default-src 'self'` and none of the sandbox's own
# directives — no `connect-src 'none'`, no `worker-src 'none'`, no `sandbox
# allow-scripts` — which is the one way this isolation quietly stops existing
# while every renderer keeps working. With the file absent, `try_files` falls
# through to `@app`.
#
# That deletion is now DEFENCE IN DEPTH, and saying so is the point of this
# paragraph: the client build no longer emits the document into `dist/` at all
# (it writes `dist-sandbox/sandbox.html`, see the app stage above), so there is
# normally nothing here to remove. It is kept because `emptyOutDir` is false for
# that build — a stale copy from a tree built before the split survives every
# later build — and because the whole class of defect is a file reappearing in a
# document root where nothing would notice it.
FROM build-client AS web-root
RUN rm -f /app/packages/client/dist/index.html /app/packages/client/dist/sandbox.html

# -----------------------------------------------------------------------------
# web — Nginx: the stack's single serving surface
# -----------------------------------------------------------------------------
# nginx-unprivileged runs as uid 101 and listens on 8080, so the container needs
# neither root nor NET_BIND_SERVICE. The routing config is BAKED IN rather than
# bind-mounted, which keeps the image self-contained and portable across host OSes
# (no Windows/WSL bind-mount permission or line-ending surprises).
FROM nginx/nginx-unprivileged:1.30.9-alpine3.24@sha256:b21a4fb0c5ab736b3f6f6f268d1b99880a1e5b3d45bab58791280ec317aaa25d AS web
# Digest-pinned: the tag alone is re-published in place, so two builds of one tag are two images.
# The multi-platform index digest, read from the registry on 2026-12-25 (`docker buildx imagetools
# inspect` and the registry's Docker-Content-Digest header agreed). 1.30.9 is nginx's security
# release of 2026-12-09 (CVE-2026-137663, -141128, -141132, -141133, -141135, -141138). The image is
# published as nginx/nginx-unprivileged since 2026-10-20 (upstream PR #428): nginxinc/nginx-unprivileged
# stopped at 1.30.6 and gets no further fixes.
# The OS packages are still upgraded (Trivy gates fixable HIGH/CRITICAL in `audit:image`), as root,
# because apk needs it; the runtime user is put back before anything else happens.
USER 0
RUN apk upgrade --no-cache
USER 101
COPY --from=web-root /app/packages/client/dist /srv/hvault
# The ecosystem's golden nginx: nginx.conf REPLACES the image's own (it carries the explicit
# worker count the `cpus: '0.5'` service needs, the /tmp paths a read-only rootfs needs, the JSON
# access log, the MIME fixes and the header-floor maps); internal.conf is this project's routing.
# Every file gets an explicit mode: COPY preserves the source mode, and a 0600 checkout would
# leave uid 101 unable to read its own configuration.
COPY --chmod=0444 docker/nginx/nginx.conf     /etc/nginx/nginx.conf
COPY --chmod=0444 docker/nginx/internal.conf  /etc/nginx/conf.d/default.conf
# The directory first, or `COPY --chmod=0444` creates it 0444 and nginx cannot traverse it.
RUN mkdir -p /etc/nginx/snippets
COPY --chmod=0444 docker/nginx/snippets/headers.conf docker/nginx/snippets/proxy.conf /etc/nginx/snippets/
EXPOSE 8080
