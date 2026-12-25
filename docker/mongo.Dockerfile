# syntax=docker/dockerfile:1.28.0@sha256:bb22d9815c728170f72750f4e5b0d672e06176142e1d602c7e66c050100b7e5b
# =============================================================================
# H-Vault — MongoDB image
# =============================================================================
# The stock mongo image plus one thing it cannot do on its own: provision the
# replica-set key file that mongod demands whenever authentication and a replica
# set are enabled together (see docker/mongo/keyfile-entrypoint.sh for the full
# reasoning). Everything else — root-user creation, the gosu drop to the
# `mongodb` user, signal handling — is left to the official entrypoint, which
# this wrapper execs.
#
# Pinned to the 8.0 series: the current MongoDB LTS, supported until 2029-10-31
# (the previous LTS, 7.0, runs out on 2027-08-31). Mongoose 9 / the Node driver 7.x
# this app ships speak it natively.
#
# 8.0 is also a line affected by SERVER-121912: its TCMalloc's per-CPU caches are
# incompatible with the restartable sequences (rseq) of Linux 6.19.0 to 7.0.13. The
# fault was resolved in the KERNEL, in 7.0.14; this mongod recognises a fixed kernel
# (Ubuntu's `7.0.0-NN` ones included, since 8.0.37), but on an affected one it still
# refuses to start unless `GLIBC_TUNABLES=glibc.pthread.rseq=1` is set, which turns
# those caches off. That variable is set on EVERY mongod launch site in this repo,
# and there are six: the two compose files (docker-compose.yml,
# docker-compose.dev.yml) set it in the container's environment, and four Node
# programs set it in their own before spawning one, because mongodb-memory-server
# downloads and spawns a real mongod — packages/server/tests/mongoHarness.ts (the
# server suite), e2e/start-server.ts, scripts/ci/smoke-gate.mjs and
# scripts/ci/sandbox-gate.mjs. Those four share one merge implementation,
# scripts/ci/lib/mongo-rseq.mjs, and packages/server/tests/docker-hardening.test.ts
# enumerates the launch sites rather than listing them, so a seventh cannot be added
# without it. Never set it to 0: that is this base image's own default, and on
# an affected kernel it is the value that crash-loops.
#
# Pinned by DIGEST as well as by tag, like every image this repository pulls: the
# multi-platform index digest of `mongo:8.0`, read from the registry on 2026-12-25
# (`docker buildx imagetools inspect` and the registry's Docker-Content-Digest
# header agreed). It holds mongod 8.0.40, read from inside the image: the first public
# release with the fixes for four faults that need no credentials (CVE-2026-147583,
# -147581, -120828 and -118383). docker-compose.dev.yml names the same reference. Move
# both together, deliberately, by reading the new digest the same way, and add the one
# you replace to the superseded list in packages/server/tests/docker-hardening.test.ts.
FROM mongo:8.0@sha256:409c6c0c62512e19f2b24460e17d5114ed147d555ef4b782d72c902cb816c81c

# 0755 is set explicitly rather than inherited: the repo may be checked out on a
# filesystem that does not carry the executable bit (Windows/WSL, a zip export),
# and an entrypoint that is not executable turns into an unbootable stack.
COPY --chmod=0755 docker/mongo/keyfile-entrypoint.sh /usr/local/bin/hvault-mongo-entrypoint.sh

# The least-privilege user provisioner, baked in rather than bind-mounted for the
# same reason the Nginx config is: a bind mount makes the stack non-portable and
# deploys mutable. It is read-only (0444) — nothing in the stack should be able to
# rewrite the script that hands out database grants.
#
# NOT placed in /docker-entrypoint-initdb.d/. That directory is honoured ONLY on a
# first boot against an empty data directory (the official entrypoint probes for
# /data/db/WiredTiger and friends and skips initialisation if any exists), so on
# any existing deployment the script would be silently ignored, the app user would
# never be created, and the app would crash-loop on authentication. It is instead
# run explicitly by the `hvault-db-init` one-shot, which overrides `entrypoint:`
# and therefore bypasses the key-file wrapper below.
#
# The directory is created FIRST, deliberately. A `COPY --chmod=0444` into a path
# whose parent does not exist applies that same mode to the directory BuildKit
# creates for it, producing `dr--r--r--` — no execute bit, so the directory cannot
# be traversed and every non-root user gets EACCES on the file inside. The image
# runs as `mongodb`, so the one-shot failed with "permission denied" while `ls` as
# root still showed a world-readable file. Creating the directory up front leaves
# it 0755 and COPY then only sets the mode of the file itself.
RUN mkdir -p /usr/local/share/hvault
COPY --chmod=0444 docker/mongo/provision-app-user.js /usr/local/share/hvault/provision-app-user.js

ENTRYPOINT ["/usr/local/bin/hvault-mongo-entrypoint.sh"]
CMD ["mongod"]
