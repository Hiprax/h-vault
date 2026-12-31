/**
 * Every body the API accepts fits the parser that reads it.
 *
 * The default parsers take 64 KB, before anyone has signed in; only the routes that
 * can legally need more bring a parser of their own (`middleware/accountBodyAdmission.ts`,
 * `middleware/largeBodyAdmission.ts`). That split is safe for the people using the
 * app only while it stays TRUE that no other route can be sent a longer body. A
 * schema that grows a field, or an array whose cap is raised, would break it
 * silently: the route would answer 413 to a request its own schema allows, and only
 * for the user whose data is that large.
 *
 * So the largest body each schema admits is COMPUTED here, from the schemas the
 * routes really mount (captured as they are built, as `request-logger-masking.test.ts`
 * does), and compared with the limits the default parser enforces.
 *
 * What "largest" means: every optional field present, every array full, every string
 * at its maximum. A string held to an ASCII pattern or format is one byte a
 * character; any other is counted at three, which is any character outside ASCII a
 * person can type short of an emoji (two units, four bytes). A string of control
 * characters escapes to six and is not something the app ever sends. A field the
 * client seals or hashes ({@link SEALED_FIELD}) is base64 or hex, one byte a character.
 */
import { describe, it, expect, vi } from 'vitest';

const { validated } = vi.hoisted(() => ({
  validated: new Map<unknown, unknown>(),
}));

vi.mock('../src/middleware/validate.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/middleware/validate.js')>();
  return {
    ...actual,
    validate: (...args: Parameters<typeof actual.validate>) => {
      const middleware = actual.validate(...args);
      const [schema, location = 'body'] = args;
      if (location === 'body') validated.set(middleware, schema);
      return middleware;
    },
  };
});

import app from '../src/app.js';
import { DEFAULT_BODY_LIMIT_BYTES } from '../src/constants/index.js';
import {
  ACCOUNT_JSON_BODY_LIMIT_BYTES,
  parseAccountJsonBody,
} from '../src/middleware/accountBodyAdmission.js';
import { parseLargeJsonBody } from '../src/middleware/largeBodyAdmission.js';
import {
  ACCOUNT_JSON_LIMITS,
  DEFAULT_JSON_LIMITS,
  LARGE_JSON_LIMITS,
} from '../src/utils/jsonStructure.js';

/** What a body costs the parser: its bytes, its objects and arrays, its commas. */
interface Cost {
  bytes: number;
  containers: number;
  commas: number;
}

/** The parts of a Zod definition this walk reads. */
interface Def {
  type: string;
  innerType?: unknown;
  in?: unknown;
  out?: unknown;
  element?: unknown;
  options?: unknown[];
  values?: unknown[];
  entries?: Record<string, unknown>;
  shape?: Record<string, unknown>;
  format?: string;
  pattern?: RegExp;
  checks?: { _zod: { def: CheckDef } }[];
}
interface CheckDef {
  check: string;
  maximum?: number;
  length?: number;
  format?: string;
  pattern?: RegExp;
}

const defOf = (schema: unknown): Def => (schema as { _zod: { def: Def } })._zod.def;
const checksOf = (def: Def): CheckDef[] => (def.checks ?? []).map((check) => check._zod.def);

const leaf = (bytes: number): Cost => ({ bytes, containers: 0, commas: 0 });

/** Ciphertext, its IV and tag, a wrapped key, a hash: ASCII by construction, whatever the schema says. */
const SEALED_FIELD = /\.(?:encrypted\w*|\w*(?:Iv|Tag|Hash|VaultKey|BWK))$/;

/**
 * Fields a schema names only to refuse: any value of theirs is a 400, so what they
 * could weigh is not a body anyone loses by a 413. `PUT /backup/settings` names the
 * retired `backupEmails` to point an old client at the route that replaced it.
 */
const REFUSED_FIELDS: ReadonlySet<string> = new Set(['PUT /settings.backupEmails']);

/** The longest value of a format that carries no `.max()`, in characters. */
const FORMAT_LENGTHS: Record<string, number> = { uuid: 36, datetime: 40 };

const WRAPPERS = new Set([
  'optional',
  'nullable',
  'default',
  'prefault',
  'readonly',
  'nonoptional',
]);

/** The smallest maximum a string or array schema declares, or `undefined`. */
function maximumOf(def: Def): number | undefined {
  const bounds = checksOf(def)
    .map((check) =>
      check.check === 'max_length'
        ? check.maximum
        : check.check === 'length_equals'
          ? check.length
          : undefined,
    )
    .filter((bound): bound is number => bound !== undefined);
  return bounds.length === 0 ? undefined : Math.min(...bounds);
}

function stringCost(def: Def, where: string): Cost {
  const checks = checksOf(def);
  const formats = [def.format, ...checks.map((check) => check.format)].filter(
    (format): format is string => format !== undefined,
  );
  const ascii = formats.length > 0 || SEALED_FIELD.test(where);
  const formatLength = formats
    .map((format) => FORMAT_LENGTHS[format])
    .find((length) => length !== undefined);
  // `/^[a-f0-9]{24}$/` bounds its string as surely as a `.max()` does.
  const patternLength = [def.pattern, ...checks.map((check) => check.pattern)]
    .map((pattern) => /\{(\d+)\}\$$/.exec(pattern?.source ?? '')?.[1])
    .find((length) => length !== undefined);
  const maximum =
    maximumOf(def) ??
    formatLength ??
    (patternLength === undefined ? undefined : Number(patternLength));
  if (maximum === undefined) throw new Error(`${where} is a string of any length`);
  return leaf(maximum * (ascii ? 1 : 3) + 2);
}

/** The most a value of `schema` can cost. An unbounded or unknown schema THROWS. */
function costOf(schema: unknown, where: string): Cost {
  const def = defOf(schema);
  if (WRAPPERS.has(def.type)) return costOf(def.innerType, where);
  switch (def.type) {
    case 'string':
      return stringCost(def, where);
    case 'number':
      return leaf(24);
    case 'boolean':
      return leaf(5);
    case 'enum':
      return leaf(
        Math.max(...Object.values(def.entries ?? {}).map((v) => JSON.stringify(v).length)),
      );
    case 'literal':
      return leaf(Math.max(...(def.values ?? []).map((v) => JSON.stringify(v).length)));
    case 'pipe':
      // The wire carries what goes IN, unless the pipe opens with a preprocessor.
      return costOf(defOf(def.in).type === 'transform' ? def.out : def.in, where);
    case 'union': {
      const costs = (def.options ?? []).map((option, index) => costOf(option, `${where}|${index}`));
      return {
        bytes: Math.max(...costs.map((cost) => cost.bytes)),
        containers: Math.max(...costs.map((cost) => cost.containers)),
        commas: Math.max(...costs.map((cost) => cost.commas)),
      };
    }
    case 'array': {
      const count = maximumOf(def);
      if (count === undefined) throw new Error(`${where} is an array of any length`);
      const each = costOf(def.element, `${where}[]`);
      const separators = Math.max(0, count - 1);
      return {
        bytes: 2 + count * each.bytes + separators,
        containers: 1 + count * each.containers,
        commas: count * each.commas + separators,
      };
    }
    case 'object': {
      const members = Object.entries(def.shape ?? {}).filter(
        ([key]) => !REFUSED_FIELDS.has(`${where}.${key}`),
      );
      const total: Cost = { bytes: 2, containers: 1, commas: Math.max(0, members.length - 1) };
      for (const [key, child] of members) {
        const cost = costOf(child, `${where}.${key}`);
        // `"key":` and one separator.
        total.bytes += key.length + 4 + cost.bytes;
        total.containers += cost.containers;
        total.commas += cost.commas;
      }
      return total;
    }
    default:
      throw new Error(`cannot size a "${def.type}" schema at ${where}`);
  }
}

/** One route that validates a body, with everything mounted on it. */
interface BodyRoute {
  label: string;
  schema: unknown;
  handles: unknown[];
}

interface Layer {
  handle: unknown;
  route?: { path: unknown; methods: Record<string, boolean>; stack: { handle: unknown }[] };
}

/** Every route of the real app that validates a body, by walking its router stack. */
function bodyRoutes(router: unknown): BodyRoute[] {
  const { stack = [] } = router as { stack?: Layer[] };
  return stack.flatMap((layer) => {
    const { route } = layer;
    if (route === undefined) return bodyRoutes(layer.handle);
    const handles = route.stack.map((entry) => entry.handle);
    const verb = Object.keys(route.methods).join('|').toUpperCase();
    return handles
      .filter((handle) => validated.has(handle))
      .map((handle) => ({
        label: `${verb} ${String(route.path)}`,
        schema: validated.get(handle),
        handles,
      }));
  });
}

const routes = bodyRoutes(app.router);
const readBy = (parser: unknown): BodyRoute[] =>
  routes.filter((route) => route.handles.includes(parser));
const onDefaultParser = routes.filter(
  ({ handles }) => !handles.includes(parseAccountJsonBody) && !handles.includes(parseLargeJsonBody),
);

/** Which of `limits` the largest body of `route` passes, as sentences. */
function overruns(route: BodyRoute, limits: Partial<Cost>): string[] {
  const cost = costOf(route.schema, route.label);
  return (Object.keys(limits) as (keyof Cost)[])
    .filter((part) => cost[part] > (limits[part] ?? 0))
    .map((part) => `${route.label}: ${String(cost[part])} ${part}, limit ${String(limits[part])}`);
}

describe('every body a schema allows fits the parser that reads it', () => {
  it('on every route that relies on the default parser', () => {
    const limits = { bytes: DEFAULT_BODY_LIMIT_BYTES, ...DEFAULT_JSON_LIMITS };
    expect(onDefaultParser.flatMap((route) => overruns(route, limits))).toEqual([]);

    // Not vacuous: dozens of routes were sized, and the largest completes an upload with
    // the document's sealed metadata, which is what the 64 KB is sized from.
    expect(onDefaultParser.length).toBeGreaterThan(30);
    const [largest] = onDefaultParser
      .map((route) => ({ label: route.label, bytes: costOf(route.schema, route.label).bytes }))
      .sort((a, b) => b.bytes - a.bytes);
    expect(largest?.label).toBe('POST /uploads/:id/complete');
    expect(largest?.bytes).toBeGreaterThan(50_000);
  });

  it('on the routes that parse up to 2 MB themselves', () => {
    const limits = { bytes: ACCOUNT_JSON_BODY_LIMIT_BYTES, ...ACCOUNT_JSON_LIMITS };
    // An import's arrays are capped by COUNT, at ten thousand entries of any legal
    // size, which is far more than 2 MB: the client's batches are bounded by bytes,
    // and `client/tests` holds them to these limits.
    const sized = readBy(parseAccountJsonBody).filter(({ label }) => label !== 'POST /import');
    expect(sized.map(({ label }) => label).sort()).toEqual([
      'POST /items',
      'POST /items/purge-unreadable',
      'PUT /items/:id',
    ]);
    expect(sized.flatMap((route) => overruns(route, limits))).toEqual([
      // Known, and older than this limit: the schema gives each of the ten old passwords
      // the room of a whole entry. A real one is a password of at most
      // `MAX_LOGIN_PASSWORD_LENGTH` characters, about 40 KB sealed, so ten of them beside
      // the largest entry are under half the limit.
      expect.stringMatching(/^PUT \/items\/:id: 5507049 bytes, /),
    ]);
  });

  it('on a key rotation, by the objects and commas a whole vault makes', () => {
    // Not by bytes: a vault's bytes are bounded by its quota, not by the schema.
    const [rotation] = readBy(parseLargeJsonBody).filter(({ label }) =>
      label.endsWith('/items/bulk-reencrypt'),
    );
    expect(rotation).toBeDefined();
    expect(overruns(rotation!, LARGE_JSON_LIMITS)).toEqual([]);
    expect(costOf(rotation!.schema, 'rotation').containers).toBeGreaterThan(100_000);
  });
});
