/**
 * Request bodies built to exhaust the server's heap, sent to the BUILT artifact.
 *
 * `JSON.parse` turns a dense body into a heap many times its size: 24 bytes of
 * brotli, or 2 MB of plain brackets, once ended the one worker that serves every
 * account, before authentication and before any rate limiter. The controls are in
 * the server (`middleware/jsonStructureGuard.ts`, `middleware/accountBodyAdmission.ts`,
 * `middleware/largeBodyAdmission.ts`, the 64 KB default); this file is what shows,
 * over the wire and under production's own heap ceiling, that they hold TOGETHER.
 *
 * ---------------------------------------------------------------------------
 * LOAD-BEARING DECISIONS
 * ---------------------------------------------------------------------------
 *
 *  a. THE HEAP IS CAPPED at what Node chooses inside the container
 *     (`HEAP_CEILING_MB`). On a development machine Node takes gigabytes, every
 *     body below is survived, and the gate would prove nothing.
 *
 *  b. EVERY PROBE ASSERTS THE ANSWER, not merely that the server lived. The guard,
 *     the schemas and the restore's entry count all answer 400, so a status alone
 *     cannot say which one refused: each probe names the sentence it expects, and
 *     a body AT a limit must get the route's own sentence, never the guard's.
 *
 *  c. A PROBE THAT ENDS THE WORKER IS ONE FAILURE, NOT TEN. The artifact is booted
 *     again, with the same secrets so the signed-in accounts stay signed in, and
 *     the next probe is judged on its own. On a correct build that never happens:
 *     the last check requires the process that answered the last probe to be the
 *     one that was started for the first.
 *
 *  d. NO RATE LIMITER ANSWERS IN THE PARSER'S PLACE. The instance trusts its
 *     loopback peer, and every request carries a client address of its own.
 *
 *  e. NOTHING HERE MEASURES TIME. The deadline on a request is a hang guard.
 *
 *  f. EVERY REQUEST OPENS ITS OWN CONNECTION. Building sixty 2 MB bodies blocks this
 *     process for seconds, and on a loaded host for longer than the server keeps an
 *     idle connection (5 s). A request sent on a reused one then dies of EPIPE before
 *     the server has read a byte, which says nothing about the server.
 */
import { brotliCompressSync, constants as zlibConstants } from 'node:zlib';
import { bootArtifact, freePort, productionEnv, stopArtifact as stopProcess } from './artifact.mjs';
import { csrfTokenFor, createClient, runVaultFlow } from './vault-flow.mjs';

/** The old-space ceiling Node 24 picks under the app container's `mem_limit: 1g`. */
export const HEAP_CEILING_MB = 560;

/**
 * The server's limits, restated because a gate script cannot import a TypeScript
 * module. `packages/server/tests/hostile-bodies.test.ts` compares every number and
 * sentence with the ones the server enforces, so neither side can drift.
 */
export const BODY_LIMITS = Object.freeze({
  default: Object.freeze({ bytes: 65_536, containers: 2_000, commas: 5_000 }),
  account: Object.freeze({ bytes: 2 * 1024 * 1024, containers: 21_000, commas: 145_000 }),
  large: Object.freeze({ bytes: 30 * 1024 * 1024, containers: 136_503, commas: 1_000_000 }),
  restoreDataBytes: 26_214_400,
});

export const REFUSALS = Object.freeze({
  tooDeep: 'Request body is nested too deeply',
  tooDense: 'Request body holds too many values',
  numberedField: 'Request body uses a number as a field name',
  numberedParameter: 'Request parameters use a number as a field name',
  restoreNumberedField: 'Invalid backup data: it uses a number as a field name',
  restoreTooDense: 'Invalid backup data: it holds too many values',
  accountBusy:
    'Wait for the large saves or imports already in progress on this account to finish, then try again.',
});

/** A hang guard for one request, generous because a small, busy host runs this too. */
const REQUEST_DEADLINE_MS = 180_000;
/** How long a dying worker may take to be reaped after its sockets closed. */
const EXIT_GRACE_MS = 20_000;

const MIB = 1024 * 1024;

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

const occurrences = (text, pattern) => (text.match(pattern) ?? []).length;

/** A short name for `number` that is never itself a number, which the server refuses. */
const letters = (number) =>
  number.toString(36).replace(/\d/g, (digit) => 'ABCDEFGHIJ'.charAt(Number(digit)));

/**
 * A JSON object with EXACTLY `containers` objects and arrays, `commas` commas and
 * `bytes` bytes. Every member it adds has a key of its own, because distinct keys
 * are what a parsed body costs most: each one is an interned string and a slot in a
 * dictionary, where ten thousand equal elements are ten thousand pointers. The
 * keys are numbered from `firstKey`, so bodies sent at once can hold different ones:
 * the engine keeps ONE copy of a string that many bodies share, and a sender who
 * means harm shares none.
 *
 * `lead` is a run of members to start with, for a body whose schema has to reach
 * something. Its strings must hold no bracket, brace or comma: it is counted, not
 * parsed.
 */
export function sizedObject({ containers, commas, bytes, lead = '', firstKey = 0 }) {
  const parts = lead === '' ? [] : [lead];
  let containersLeft = containers - 1 - occurrences(lead, /[[{]/g);
  // Each member after the first adds one comma, and the padding is a member.
  const membersToAdd = commas - occurrences(lead, /,/g) - (lead === '' ? 0 : 1);
  if (containersLeft < 0 || membersToAdd < containersLeft) {
    throw new Error('sizedObject: the lead does not fit the counts asked for');
  }
  for (let index = 0; index < membersToAdd; index += 1) {
    let value = '0';
    if (containersLeft > 0) {
      value = containersLeft % 2 === 0 ? '{}' : '[]';
      containersLeft -= 1;
    }
    parts.push(`"${letters(firstKey + index)}":${value}`);
  }
  const body = parts.join(',');
  const separator = body === '' ? '' : ',';
  const padding = bytes - body.length - separator.length - '{"pad":""}'.length;
  if (padding < 0)
    throw new Error(`sizedObject: ${String(-padding)} bytes over the size asked for`);
  return `{${body}${separator}"pad":"${'x'.repeat(padding)}"}`;
}

/** An array of `bytes` bytes at most, made of nothing but brackets, 31 levels deep. */
export function denseArray(bytes) {
  const group = `${'['.repeat(30)}${']'.repeat(30)}`;
  const count = Math.floor((bytes - 1) / (group.length + 1));
  return `[${Array.from({ length: count }, () => group).join(',')}]`;
}

/** `count` bodies at the same limits, no key of one occurring in another. */
export const distinctObjects = (count, limits) =>
  Array.from({ length: count }, (_, index) =>
    Buffer.from(sizedObject({ ...limits, firstKey: index * limits.commas })),
  );

/**
 * `count` objects that each hold one field named 1023. Anything that rebuilds such an
 * object pays for slots 0 to 1023 (V8 keeps small numbers in an array), so eleven bytes
 * of JSON become 12 KB: none of the counts sees it.
 */
export const numberedObjects = (count) =>
  `[${Array.from({ length: count }, () => '{"1023":0}').join(',')}]`;

/**
 * `count` parameters, for a form or a query string, each nested 19 levels deep in
 * `segment`: `.a` nests as densely as is allowed, `.1023` and `[1023]` the numbered ones.
 */
export const nestedParameters = (count, segment, first = 0) =>
  Array.from(
    { length: count },
    (_, index) => `k${(first + index).toString(36)}${segment.repeat(19)}=`,
  ).join('&');

/** `levels` arrays inside one another. */
export const nested = (levels) => `${'['.repeat(levels)}${']'.repeat(levels)}`;

const emptyObjects = (count) => `[${Array.from({ length: count }, () => '{}').join(',')}]`;

/** 1.9 MB of brackets in a few dozen bytes: what a decompressing parser would inflate. */
const compressedBody = () => {
  const source = Buffer.from(denseArray(1.9 * MIB));
  return brotliCompressSync(source, {
    params: { [zlibConstants.BROTLI_PARAM_LGWIN]: zlibConstants.BROTLI_MAX_WINDOW_BITS },
  });
};

const restoreRequest = (data) => JSON.stringify({ conflictStrategy: 'skip', data });

/**
 * The backup file a restore carries, at `limits`. Its containers sit in `items`, one
 * more than a backup may hold, so the route's own answer is the entry count: a file
 * of unknown keys alone would be a valid, empty backup.
 */
const restoreFileAt = (limits) =>
  sizedObject({ ...limits, lead: `"items":${emptyObjects(10_001)}` });

/** A rotation at `limits`, whose rows the schema refuses one by one. */
const rotationAt = (limits) => sizedObject({ ...limits, lead: `"items":${emptyObjects(10_000)}` });

// ---------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------

/** A client address of its own for every request (d), from the benchmarking range. */
function createAddressPool() {
  let next = 0;
  return () => {
    next += 1;
    return `198.18.${String(Math.floor(next / 250))}.${String((next % 250) + 1)}`;
  };
}

const describe = (answer) =>
  answer.status === 0
    ? `no answer (${answer.text})`
    : `${String(answer.status)} ${answer.text.slice(0, 160)}`;

/** The first answer that is not one of `allowed`, as a sentence, or `null`. */
function unexpected(answers, allowed) {
  for (const answer of answers) {
    const fits = allowed.some(
      ({ status, says, omits, maxBytes }) =>
        answer.status === status &&
        (says === undefined || answer.text.includes(says)) &&
        (omits === undefined || !omits.some((sentence) => answer.text.includes(sentence))) &&
        (maxBytes === undefined || Buffer.byteLength(answer.text) < maxBytes),
    );
    if (!fits) return `${describe(answer)} (${String(Buffer.byteLength(answer.text))} bytes)`;
  }
  return null;
}

const guardRefusals = [
  REFUSALS.tooDeep,
  REFUSALS.tooDense,
  REFUSALS.restoreTooDense,
  REFUSALS.numberedField,
  REFUSALS.numberedParameter,
  REFUSALS.restoreNumberedField,
];
/** The answer of a route that READ the body and refused what it said. */
const routeRefusal = (says) => ({ status: 400, says, omits: guardRefusals });

/**
 * Boots an instance of its own and sends it every class of hostile body.
 *
 * @param {object} options
 * @param {string} options.workspace  the staged workspace (`stageArtifact`)
 * @param {string} options.artifact
 * @param {string} options.mongoUri   a database of its own
 * @param {string} options.origin
 * @param {(email: string) => Promise<void>} options.verifyEmail
 * @param {(name: string, ok: boolean, detail: string) => unknown} options.record
 * @param {(child: import('node:child_process').ChildProcess | undefined) => void} options.onSpawn
 */
export async function runHostileBodyProbes({
  workspace,
  artifact,
  mongoUri,
  origin,
  verifyEmail,
  record,
  onSpawn,
}) {
  // ONE environment for every boot of this run (c): it holds the signing secrets.
  const env = productionEnv({
    port: await freePort(),
    mongoUri,
    origin,
    extra: {
      TRUST_PROXY: 'loopback',
      NODE_OPTIONS: `--max-old-space-size=${String(HEAP_CEILING_MB)}`,
      // Accounts sign in once; a slow host must not outlive a five-minute token.
      JWT_ACCESS_EXPIRY: '60m',
    },
  });
  const nextAddress = createAddressPool();
  let instance;
  let restarts = 0;

  const boot = async () => {
    instance = await bootArtifact({ workspace, artifact, env, onSpawn });
    if (!instance.health.ok) {
      throw new Error(
        `the capped instance did not boot: ${instance.health.detail}\n${instance.output()}`,
      );
    }
  };

  /** `fetch` with an address of its own and this file's deadline. */
  const fetchAs = (url, init = {}) =>
    fetch(url, {
      ...init,
      headers: { ...init.headers, 'x-forwarded-for': nextAddress(), connection: 'close' },
      signal: AbortSignal.timeout(REQUEST_DEADLINE_MS),
    });

  /** One request's answer. A dropped connection is `status: 0`, never a throw. */
  const settle = async (pending) => {
    try {
      const { status, text } = await pending;
      return { status, text };
    } catch (error) {
      const cause = error?.cause?.code ?? error?.cause?.message;
      return {
        status: 0,
        text: `${String(error?.message ?? error)}${cause ? `: ${String(cause)}` : ''}`,
      };
    }
  };

  const ended = () => instance.child.exitCode !== null || instance.child.signalCode !== null;

  /** Whether the worker still answers, waiting for a dying one to be reaped. */
  const alive = async () => {
    const health = await settle(
      fetchAs(new URL('/api/v1/health', instance.baseUrl)).then(async (response) => ({
        status: response.status,
        text: await response.text(),
      })),
    );
    if (health.status === 200 && !ended()) return { ok: true };
    const deadline = Date.now() + EXIT_GRACE_MS;
    while (!ended() && health.status === 0 && Date.now() < deadline) {
      await new Promise((resolve) => {
        setTimeout(resolve, 100);
      });
    }
    return {
      ok: false,
      detail: ended()
        ? `the worker ENDED (${instance.child.signalCode ?? `code ${String(instance.child.exitCode)}`})`
        : `/health answered ${describe(health)}`,
    };
  };

  /**
   * Sends everything at once, judges every answer, then asks the worker whether it
   * is still there. `groups` pairs requests with the answers they may get, and
   * `atLeast` says how many must be the FIRST of those: where a busy slot is a legal
   * answer, a server that called every request busy would otherwise pass.
   */
  const probe = async (name, what, groups) => {
    const answers = await Promise.all(
      groups.map(({ send }) => Promise.all(send.map((start) => settle(start())))),
    );
    const problems = [];
    groups.forEach(({ allowed, atLeast = 0, label = 'answer' }, index) => {
      const problem = unexpected(answers[index], allowed);
      if (problem) problems.push(`${label}: ${problem}`);
      const first = answers[index].filter((one) => unexpected([one], [allowed[0]]) === null);
      if (first.length < atLeast) {
        problems.push(
          `${label}: only ${String(first.length)} of ${String(atLeast)} were read and refused by the route`,
        );
      }
    });
    const worker = await alive();
    if (!worker.ok) problems.unshift(worker.detail);
    record(
      `hostile-${name}`,
      problems.length === 0,
      problems.length === 0 ? what : problems.join('; '),
    );
    if (ended()) {
      restarts += 1;
      await boot();
    }
  };

  const times = (count, start) => Array.from({ length: count }, () => start);

  try {
    await boot();
    const firstPid = instance.child.pid;

    // One anonymous CSRF pair serves every anonymous probe: it is bound to no caller.
    const visitor = createClient(instance.baseUrl, { fetchImpl: fetchAs });
    const visitorToken = await csrfTokenFor(visitor, 'hostile bodies');
    const anonymous =
      (body, headers = {}, query = '') =>
      () =>
        fetchAs(new URL(`/api/v1/auth/login${query}`, instance.baseUrl), {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'x-csrf-token': visitorToken,
            cookie: visitor.jar.header() ?? '',
            ...headers,
          },
          body,
        }).then(async (response) => ({ status: response.status, text: await response.text() }));

    // Each account is registered and signed in by the journey the smoke gate runs.
    const signedIn = async () => {
      const { client } = await runVaultFlow({
        baseUrl: instance.baseUrl,
        verifyEmail,
        fetchImpl: fetchAs,
      });
      const csrfToken = await csrfTokenFor(client, 'hostile bodies, signed in');
      return (path, body) => () =>
        client.request('POST', path, {
          rawBody: body,
          csrfToken,
          extraHeaders: { 'content-type': 'application/json' },
        });
    };
    const accounts = await Promise.all(times(5, signedIn).map((start) => start()));
    const [first, second, third, fourth, fifth] = accounts;

    // ── Anonymous ────────────────────────────────────────────────────────
    await probe(
      'compressed',
      '12 compressed bodies of 1.9 MB of brackets are refused unread: 415',
      [
        {
          send: times(12, anonymous(compressedBody(), { 'content-encoding': 'br' })),
          allowed: [{ status: 415 }],
        },
      ],
    );
    await probe('charset', 'a charset that hides its brackets from the scan is refused: 415', [
      {
        send: [
          // `+AFs-` is `[` and `+AF0-` is `]` in UTF-7: decoded, this is `[[[1]]]`.
          anonymous('+AFsAWwBb-1+AF0AXQBd-', {
            'content-type': 'application/json; charset=utf-7',
          }),
        ],
        allowed: [{ status: 415 }],
      },
    ]);
    await probe('depth', '33 levels are refused by name: 400', [
      { send: [anonymous(nested(33))], allowed: [{ status: 400, says: REFUSALS.tooDeep }] },
    ]);
    const defaultLimits = BODY_LIMITS.default;
    await probe('default-size', 'one byte over 64 KB without signing in: 413', [
      {
        send: [
          anonymous(sizedObject({ containers: 1, commas: 1, bytes: defaultLimits.bytes + 1 })),
        ],
        allowed: [{ status: 413 }],
      },
    ]);
    await probe('default-density', 'one comma over the default limit, inside 64 KB: 400', [
      {
        send: [anonymous(sizedObject({ ...defaultLimits, commas: defaultLimits.commas + 1 }))],
        allowed: [{ status: 400, says: REFUSALS.tooDense }],
      },
    ]);
    const largestAnonymous = distinctObjects(300, defaultLimits).map((body) => anonymous(body));
    const loginRefusal = [routeRefusal('authHash')];
    await probe(
      'default-admitted',
      '200 at once of the largest body anyone may send all reach the sign-in form: its own 400 each',
      [{ send: largestAnonymous.slice(0, 200), allowed: loginRefusal }],
    );
    const formType = { 'content-type': 'application/x-www-form-urlencoded' };
    await probe(
      'form-admitted',
      '200 at once of the densest form anyone may send all reach the sign-in form: its own 400 each',
      [
        {
          // No name of one form occurs in another, as in the JSON bodies above.
          send: Array.from({ length: 200 }, (_, index) =>
            anonymous(nestedParameters(250, '.a', index * 250), formType),
          ),
          allowed: loginRefusal,
        },
      ],
    );
    await probe('numbered-json', '60 at once of 1,998 objects with a numbered field: 400 each', [
      {
        send: times(60, anonymous(`{"rows":${numberedObjects(1_998)}}`)),
        allowed: [{ status: 400, says: REFUSALS.numberedField }],
      },
    ]);
    for (const [label, segment] of [
      ['dotted', '.1023'],
      ['bracketed', '[1023]'],
    ]) {
      const parameters = nestedParameters(100, segment);
      await probe(`numbered-${label}`, `60 ${label} forms and 60 such queries at once: 400 each`, [
        {
          label: 'form',
          send: times(60, anonymous(parameters, formType)),
          allowed: [{ status: 400, says: REFUSALS.numberedParameter }],
        },
        {
          label: 'query',
          send: times(60, anonymous('{}', {}, `?${parameters}`)),
          allowed: [{ status: 400, says: REFUSALS.numberedParameter }],
        },
      ]);
    }
    await probe('anonymous-2mb', '60 plain 1.93 MB bodies at once, nobody signed in: 413 each', [
      {
        send: distinctObjects(60, { containers: 20_000, commas: 185_000, bytes: 1_930_000 }).map(
          (body) => anonymous(body),
        ),
        allowed: [{ status: 413 }],
      },
    ]);

    // ── Signed in, the routes that accept 2 MB ───────────────────────────
    const importsAtLimit = distinctObjects(20, {
      ...BODY_LIMITS.account,
      lead: `"format":"json","operations":{"inserts":${emptyObjects(10_000)}}`,
    });
    const accountAnswers = [
      routeRefusal('operations'),
      { status: 409, says: REFUSALS.accountBusy, omits: ['"data"'] },
    ];
    // Three of each account's four hold a slot, so at least that many are read.
    const importsRead = 3 * accounts.length;
    const importsAtOnce = () =>
      importsAtLimit.map((body, index) =>
        accounts[index % accounts.length]('/api/v1/tools/import', body),
      );
    await probe(
      'account-admitted',
      'five accounts sending four imports each, all at the limit: the schema’s 400 or the slot’s 409',
      [{ send: importsAtOnce(), allowed: accountAnswers, atLeast: importsRead }],
    );

    // ── Signed in, the two routes that accept 30 MB ──────────────────────
    const ROTATE = '/api/v1/vault/items/bulk-reencrypt';
    const RESTORE = '/api/v1/backup/restore';
    const { large, restoreDataBytes } = BODY_LIMITS;
    const rotationLimits = { ...large, bytes: 29 * MIB };
    const restoreLimits = { ...large, bytes: restoreDataBytes };
    const tooDense = [{ status: 400, says: REFUSALS.tooDense }];
    const restoreTooDense = [{ status: 400, says: REFUSALS.restoreTooDense }];

    await probe('rotation-dense', '29 MB of brackets as a key rotation: 400', [
      { send: [first(ROTATE, denseArray(29 * MIB))], allowed: tooDense },
    ]);
    await probe('restore-dense', '24 MB of brackets INSIDE a restore’s file: 400', [
      {
        send: [second(RESTORE, restoreRequest(denseArray(24 * MIB)))],
        allowed: restoreTooDense,
      },
    ]);
    await probe('rotation-numbered', '1.5 MB of numbered fields as a key rotation: 400', [
      {
        send: [first(ROTATE, `{"items":${numberedObjects(130_000)}}`)],
        allowed: [{ status: 400, says: REFUSALS.numberedField }],
      },
    ]);
    await probe('restore-numbered', '10,000 such rows INSIDE a restore’s file: 400', [
      {
        send: [second(RESTORE, restoreRequest(`{"items":${numberedObjects(10_000)}}`))],
        allowed: [{ status: 400, says: REFUSALS.restoreNumberedField }],
      },
    ]);
    const rotationAtLimit = Buffer.from(rotationAt(rotationLimits));
    const restoreAtLimit = Buffer.from(restoreRequest(restoreFileAt(restoreLimits)));
    const rotationRefusal = [routeRefusal('items')];
    const restoreRefusal = [routeRefusal('Restore exceeds the maximum allowed item count')];
    await probe('large-admitted', 'both at their limits reach their own refusal: 400 each', [
      { label: 'rotation', send: [first(ROTATE, rotationAtLimit)], allowed: rotationRefusal },
      { label: 'restore', send: [second(RESTORE, restoreAtLimit)], allowed: restoreRefusal },
    ]);
    for (const [field, label] of [
      ['containers', 'one object'],
      ['commas', 'one comma'],
    ]) {
      const rotation = rotationAt({ ...rotationLimits, [field]: large[field] + 1 });
      const file = restoreFileAt({ ...restoreLimits, [field]: large[field] + 1 });
      await probe(`large-${field}`, `${label} over the limit on both routes: 400 each`, [
        { label: 'rotation', send: [third(ROTATE, rotation)], allowed: tooDense },
        {
          label: 'restore',
          send: [fourth(RESTORE, restoreRequest(file))],
          allowed: restoreTooDense,
        },
      ]);
    }
    const emptyHistories = `{"items":[${Array.from(
      { length: 10_000 },
      () => `{"passwordHistory":${emptyObjects(10)}}`,
    ).join(',')}]}`;
    await probe(
      'long-refusal',
      '10,000 rotation rows of ten empty history entries each: 400, in an answer under 4 KB',
      [
        {
          send: [third(ROTATE, emptyHistories)],
          allowed: [{ ...routeRefusal('items'), maxBytes: 4_096 }],
        },
      ],
    );

    // One row of a restore, whole but for one field. No schema sees inside a row, and
    // one bad row costs only that row: 200, and the row named among those skipped. Each
    // from an account of its own, because a worker that dies in a restore leaves that
    // account's restore lock behind.
    const row = (encryptedData) => ({
      itemType: 'note',
      encryptedName: 'bmFtZQ==',
      nameIv: 'aXYtaXYtaXYtaXY=',
      nameTag: 'dGFnLXRhZy10YWctdGE=',
      encryptedData,
      dataIv: 'aXYtaXYtaXYtaXY=',
      dataTag: 'dGFnLXRhZy10YWctdGE=',
    });
    for (const [name, account, what, file] of [
      [
        'history',
        fifth,
        'one restored entry with 130,000 old passwords',
        { items: [{ ...row('ZGF0YQ=='), passwordHistory: Array(130_000).fill({}) }] },
      ],
      [
        'tags',
        fourth,
        'one restored entry with 900,000 tags',
        { items: [{ ...row('ZGF0YQ=='), tags: Array(900_000).fill('a') }] },
      ],
    ]) {
      await probe(`restore-${name}`, `${what} is skipped: 200`, [
        {
          send: [account(RESTORE, restoreRequest(JSON.stringify(file)))],
          allowed: [{ status: 200, says: 'invalid_item_data' }],
        },
      ]);
    }

    // ── Honest bodies ────────────────────────────────────────────────────
    await probe('honest-item', 'an ordinary entry of 490 KB is stored: 201', [
      {
        send: [first('/api/v1/vault/items', JSON.stringify(row('d'.repeat(490_000))))],
        allowed: [{ status: 201, says: 'd'.repeat(490_000) }],
      },
    ]);
    await probe('honest-import', 'an import of 4,000 rows is stored: 201', [
      {
        send: [
          second(
            '/api/v1/tools/import',
            JSON.stringify({
              format: 'json',
              operations: { inserts: Array.from({ length: 4_000 }, () => row('ZGF0YQ==')) },
            }),
          ),
        ],
        allowed: [{ status: 201, says: '4000 items imported' }],
      },
    ]);

    // ── Everything the server admits, at once ────────────────────────────
    await probe(
      'all-admitted',
      '300 anonymous, 20 account-sized, one rotation and one restore, all at their limits and all at once: answered as each is alone',
      [
        {
          label: 'anonymous',
          send: largestAnonymous,
          allowed: loginRefusal,
        },
        {
          label: 'import',
          send: importsAtOnce(),
          allowed: accountAnswers,
          atLeast: importsRead,
        },
        { label: 'rotation', send: [first(ROTATE, rotationAtLimit)], allowed: rotationRefusal },
        { label: 'restore', send: [second(RESTORE, restoreAtLimit)], allowed: restoreRefusal },
      ],
    );

    const samePid = restarts === 0 && instance.child.pid === firstPid;
    record(
      'hostile-one-process',
      samePid,
      samePid
        ? `one process (heap capped at ${String(HEAP_CEILING_MB)} MB) answered every probe`
        : `the worker had to be started again ${String(restarts)} time(s)`,
    );
  } finally {
    await stopProcess(instance?.child);
    onSpawn(undefined);
  }
}
